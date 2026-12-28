// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin x86-64 libpthread startup registration. */
#include <linux/bitfield.h>
#include <linux/cpumask.h>
#include <linux/darwin_state.h>
#include <linux/err.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/macho_cred.h>
#include <linux/macho_memory.h>
#include <linux/macho_pthread.h>
#include <linux/macho_sched.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_pressure.h>
#include <linux/macho_signal.h>
#include <linux/macho_time.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/random.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <asm/processor-flags.h>

#include "proc_internal.h"

#define MACHO_PTHREAD_MAX_SIZE	SZ_64K
#define MACHO_PTHREAD_STACK_HINT	0x700000000000UL
#define MACHO_PTHREAD_REGISTERING ERR_PTR(-EINPROGRESS)

/* Assignment waits hold no locks. Ordinary signals must not tear down a
 * parked pthread, but the PM freezer must be able to suspend it in place.
 */
#define MACHO_WORKQ_IDLE_STATE (TASK_KILLABLE | TASK_NOLOAD | TASK_FREEZABLE)

/* The pinned x86-64 libSystem sends the layout before the final field. */
#define MACHO_PTHREAD_INIT_LEGACY_SIZE \
	offsetof(struct macho_pthread_init, wq_quantum_expiry_offset)

static_assert(MACHO_PTHREAD_INIT_LEGACY_SIZE == 52);
static_assert(sizeof(struct macho_pthread_init) == 56);

static bool macho_pthread_executable(struct mm_struct *mm, unsigned long addr)
{
	struct vm_area_struct *vma = vma_lookup(mm, addr);

	return addr && vma && (vma->vm_flags & VM_EXEC);
}

static bool macho_pthread_executable_rcu(struct mm_struct *mm, unsigned long addr,
					 bool *resolved)
{
	struct vm_area_struct *vma;
	bool executable;

	if (!addr) {
		*resolved = true;
		return false;
	}
	vma = lock_vma_under_rcu(mm, addr);
	if (likely(vma)) {
		executable = !!(vma->vm_flags & VM_EXEC);
		vma_end_read(vma);
		*resolved = true;
		return executable;
	}
	*resolved = false;
	return false;
}

static bool macho_pthread_executable_fast(struct mm_struct *mm, unsigned long addr)
{
	bool resolved, executable;

	executable = macho_pthread_executable_rcu(mm, addr, &resolved);
	if (likely(resolved))
		return executable;
	mmap_read_lock(mm);
	executable = macho_pthread_executable(mm, addr);
	mmap_read_unlock(mm);
	return executable;
}

static bool macho_pthread_offsets_valid(const struct macho_pthread_init *data, u32 size)
{
	u32 max_offset;

	if (size < sizeof(u64) || size > MACHO_PTHREAD_MAX_SIZE ||
	    data->tsd_offset > size - sizeof(u64))
		return false;

	max_offset = size - data->tsd_offset - sizeof(u64);
	return data->dispatch_queue_offset <= max_offset &&
		data->return_to_kernel_offset <= max_offset &&
		data->mach_thread_self_offset <= max_offset &&
		data->wq_quantum_expiry_offset <= max_offset &&
		data->joinable_offset_bits < size * BITS_PER_BYTE;
}

/* Version negotiation for the ordinary QoS worker and bound workloop ABIs. */
#define DARWIN_PTHREAD_FINE_PRIO		0x00000002U
#define DARWIN_PTHREAD_CTL		0x00000004U
#define DARWIN_PTHREAD_SET_SELF		0x00000008U
#define DARWIN_PTHREAD_MAINTENANCE	0x00000010U
#define DARWIN_PTHREAD_WORKLOOP		0x00000080U
#define DARWIN_PTHREAD_DEFAULT_QOS	0x40000000U

static unsigned long macho_pthread_stack_hint(void)
{
	unsigned long hint = MACHO_PTHREAD_STACK_HINT;

	if (current->flags & PF_RANDOMIZE)
		hint += get_random_u32_below(SZ_256M) & PAGE_MASK;
	return hint;
}

/*
 * Limit the number of named workloops retained by each mm independently
 * of how many currently have a worker.
 */
#define MACHO_WORKLOOP_QUEUE_LIMIT 65536U

struct macho_workq_request {
	struct list_head link;
	struct macho_qos qos;
	u32 upcall;
	u32 count;
};

struct macho_workq_create {
	struct list_head link;
	struct macho_workq *queue;
	const struct macho_qos *qos;
	u32 upcall;
	long result;
	bool finished;
};

struct macho_workloop {
	wait_queue_head_t wait;
	struct macho_workq *manager;
	struct macho_workq *queue;
	raw_spinlock_t ready_lock;
	struct list_head watches, ready_watches, sync_notes;
	DECLARE_HASHTABLE(watch_hash, 6);
	struct macho_workq_timers *timers;
	u64 id;
	atomic64_t generation;
	unsigned int watch_count, proc_count;
	struct macho_kevent async_event;
	struct macho_qos async_qos;
	bool async_pending, processing_watch, overcommit;
	bool ctl_released;
	u32 owner_port;
};

/* A dynamic workloop borrows the servicer's task, port and pthread stack. */
struct macho_workloop_worker {
	struct macho_workq *queue;
	struct list_head idle;
	wait_queue_head_t assigned;
	unsigned long stack, size, idle_until;
	struct macho_qos qos;
	u32 port;
	bool started, overcommit;
};

static void macho_bound_queue_put(struct macho_workq *queue);
static void macho_bound_queue_reap_locked(struct macho_workq *queue);

static void macho_workq_init(struct macho_workq *queue)
{
	*queue = (struct macho_workq){ .pool_slot = -1 };
	mutex_init(&queue->lock);
	init_waitqueue_head(&queue->requests);
}

static void macho_pthread_init_queues(struct macho_pthread *registered)
{
	registered->ordinary = (struct macho_workq_pool){};
	mutex_init(&registered->ordinary.lock);
	INIT_LIST_HEAD(&registered->ordinary.pending);
	INIT_LIST_HEAD(&registered->ordinary.creates);
	init_waitqueue_head(&registered->ordinary.available);
	atomic_set(&registered->ordinary.generation, 0);
	macho_workq_init(&registered->manager);
	macho_workq_init(&registered->mach_events);
	mutex_init(&registered->mach_route_lock);
	xa_init(&registered->bound_queues);
	mutex_init(&registered->bound_lock);
	raw_spin_lock_init(&registered->bound_pending_lock);
	INIT_LIST_HEAD(&registered->bound_pending);
	INIT_LIST_HEAD(&registered->bound_retry);
	registered->bound_count = 0;
	xa_init(&registered->named_workers);
	mutex_init(&registered->named_idle_lock);
	INIT_LIST_HEAD(&registered->named_idle);
	registered->named_idle_count = 0;
	registered->bound_closed = false;
}

long macho_bsdthread_register(unsigned long thread, unsigned long workq, u32 size,
			     void __user *data, size_t data_size)
{
	struct mm_struct *mm = current->mm;
	struct darwin_mm *dmm = darwin_mm_ensure(mm);
	struct macho_pthread_init init = {};
	struct macho_pthread *registered;
	bool executable;

	if (!dmm)
		return -ENOMEM;
	if (!thread_group_leader(current) || READ_ONCE(dmm->pthread))
		return -EINVAL;
	if (data_size != MACHO_PTHREAD_INIT_LEGACY_SIZE && data_size != sizeof(init))
		return -EINVAL;
	if (copy_from_user(&init, data, data_size))
		return -EFAULT;
	if (init.version != data_size || !macho_pthread_offsets_valid(&init, size))
		return -EINVAL;

	mmap_read_lock(mm);
	executable = macho_pthread_executable(mm, thread) &&
		     macho_pthread_executable(mm, workq);
	mmap_read_unlock(mm);
	if (!executable)
		return -EINVAL;

	registered = kmalloc(sizeof(*registered), GFP_KERNEL_ACCOUNT);
	if (!registered)
		return -ENOMEM;

	if (cmpxchg(&dmm->pthread, NULL, MACHO_PTHREAD_REGISTERING)) {
		kfree(registered);
		return -EINVAL;
	}

	init.version = sizeof(init);
	init.main_qos = READ_ONCE(darwin_task_ro(current)->qos_priority);
	init.stack_addr_hint = macho_pthread_stack_hint();
	init.mutex_default_policy = 0;

	if (copy_to_user(data, &init, data_size)) {
		WRITE_ONCE(dmm->pthread, NULL);
		kfree(registered);
		return -EINVAL;
	}

	registered->thread = thread;
	registered->workq = workq;
	registered->size = size;
	registered->layout = init;
	macho_pthread_init_queues(registered);
	smp_store_release(&dmm->pthread, registered);
	return DARWIN_PTHREAD_FINE_PRIO | DARWIN_PTHREAD_CTL | DARWIN_PTHREAD_SET_SELF |
	       DARWIN_PTHREAD_MAINTENANCE | DARWIN_PTHREAD_WORKLOOP | DARWIN_PTHREAD_DEFAULT_QOS;
}

static void macho_workloop_free(struct macho_workloop *loop);
static void macho_workloop_wake(struct macho_workloop *loop);
static void macho_workloop_wake_locked(struct macho_workloop *loop, bool allow_direct);
static void macho_workloop_owner_exit(struct macho_workq *queue, u32 port);
struct macho_workq_users {
	struct list_head entries;
	struct list_head ready;
	DECLARE_HASHTABLE(hash, 6);
	atomic_t pending;
};

struct macho_workq_user {
	struct list_head link;
	struct list_head ready;
	struct hlist_node hash_node;
	struct macho_kevent event;
	bool triggered, enabled;
};

static void macho_workq_users_free(struct macho_workq_users *users)
{
	struct macho_workq_user *note, *next;

	if (!users)
		return;
	list_for_each_entry_safe(note, next, &users->entries, link) {
		list_del(&note->ready);
		hash_del(&note->hash_node);
		list_del(&note->link);
		kfree(note);
	}
	kfree(users);
}

struct macho_workq_timers {
	raw_spinlock_t lock;
	struct list_head entries;
	struct macho_workloop *loop;
	wait_queue_head_t *requests;
	atomic_t fired;
	unsigned int count;
};

struct macho_workq_timer {
	struct hrtimer alarm;
	struct macho_kevent event;
	struct macho_qos qos;
	struct macho_workq_timers *timers;
	struct list_head link;
	u64 mach_deadline;
	ktime_t period;
	u64 expirations;
	u32 saved_fflags;
	bool enabled, oneshot, continuous, fired;
};

static void macho_workq_timers_free(struct macho_workq_timers *timers)
{
	struct macho_workq_timer *timer, *next;

	if (!timers)
		return;
	list_for_each_entry_safe(timer, next, &timers->entries, link) {
		hrtimer_cancel(&timer->alarm);
		kfree(timer);
	}
	kfree(timers);
}

void macho_pthread_exit(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_pthread *registered = dmm ? dmm->pthread : NULL;
	struct macho_workq_request *request, *next;
	struct macho_workq *queue;
	unsigned int i;
	unsigned long id;

	if (IS_ERR_OR_NULL(registered))
		return;
	/* The creator has exited. Stop publication before cancelling callbacks. */
	scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock)
		registered->bound_closed = true;
	for (i = 0; i < registered->ordinary.count; i++)
		kfree(registered->ordinary.workers[i]);
	list_for_each_entry_safe(request, next, &registered->ordinary.pending, link)
		kfree(request);
	xa_for_each(&registered->bound_queues, id, queue) {
		list_del_init(&queue->dispatch_link);
		macho_workloop_free(queue->loop);
		kfree(queue);
	}
	xa_destroy(&registered->bound_queues);
	/* Each servicer removes its port from the index in mm_release. */
	WARN_ON_ONCE(!xa_empty(&registered->named_workers));
	xa_destroy(&registered->named_workers);
	macho_workq_users_free(registered->manager.user_events);
	macho_workq_timers_free(registered->manager.user_timers);
	macho_workq_read_free(registered->manager.read_queue);
	macho_workloop_free(registered->manager.loop);
	macho_workloop_free(registered->mach_events.loop);
	kfree(registered);
	dmm->pthread = NULL;
}

#define DARWIN_START_CUSTOM		0x01000000
#define DARWIN_START_SETSCHED		0x02000000
#define DARWIN_START_SCHED_POLICY	GENMASK(23, 16)
#define DARWIN_START_SCHED_PRIORITY	GENMASK(15, 0)
#define DARWIN_START_QOSCLASS		0x08000000
#define DARWIN_START_QOSCLASS_MASK	GENMASK(23, 0)
#define DARWIN_START_TSD_SET		0x10000000

static long macho_spawn(struct macho_user_thread *start, u64 __user *port_slot,
			struct macho_workq *queue, struct macho_workloop_worker *worker)
{
	const struct darwin_clone_args dargs = {
		.start = start,
	};
	struct kernel_clone_args args = {
		.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
			 CLONE_THREAD | CLONE_SYSVSEM,
		.stack = start->sp,
		.stack_size = start->sp - start->stack_low,
		.darwin = &dargs,
	};
	struct mm_struct *mm = current->mm;
	long ret;
	int port;

	port = macho_thread_port_reserve(mm);
	if (port < 0)
		return port;

	if (put_user((u64)port, port_slot)) {
		ret = -EFAULT;
		goto release;
	}
	start->port = port;
	start->args[1] = port;
	if (worker) {
		worker->port = port;
		ret = xa_insert(&queue->bound_owner->named_workers, port, worker,
				GFP_KERNEL_ACCOUNT);
		if (ret)
			goto clear_slot;
		guard(mutex)(&queue->lock);
		worker->queue = queue;
		queue->servicer = worker;
		refcount_inc(&queue->bound_refs);
	} else if (queue) {
		guard(mutex)(&queue->lock);
		queue->port = port;
	}
	ret = kernel_clone(&args);
	if (ret >= 0)
		return ret;

	/* The caller has not received a child, so remove the unpublished slot. */
	if (worker) {
		xa_erase(&queue->bound_owner->named_workers, port);
		scoped_guard(mutex, &queue->lock) {
			queue->servicer = NULL;
			worker->queue = NULL;
		}
		macho_bound_queue_put(queue);
	} else if (queue) {
		guard(mutex)(&queue->lock);
		queue->port = 0;
	}
clear_slot:
	put_user(0, port_slot);
release:
	macho_thread_port_release(mm, port);
	return ret;
}

long macho_user_thread_spawn(struct macho_user_thread *start, u64 __user *port_slot)
{
	return macho_spawn(start, port_slot, NULL, NULL);
}

static struct macho_pthread *macho_pthread_registered(struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_pthread *registered;

	if (!dmm)
		return NULL;
	/* Paired with publication of the initialized per-mm record. */
	registered = smp_load_acquire(&dmm->pthread);
	return IS_ERR_OR_NULL(registered) ? NULL : registered;
}

int macho_pthread_fork(struct mm_struct *parent, struct mm_struct *child)
{
	struct macho_pthread *original = macho_pthread_registered(parent);
	struct darwin_mm *child_dmm;
	struct macho_pthread *registered;

	if (!original)
		return 0;
	child_dmm = darwin_mm_ensure(child);
	if (!child_dmm)
		return -ENOMEM;
	registered = kmalloc_obj(*registered, GFP_KERNEL_ACCOUNT);
	if (!registered)
		return -ENOMEM;

	/* Inherit the registration and offsets, while workqueue state starts fresh. */
	registered->thread = original->thread;
	registered->workq = original->workq;
	registered->size = original->size;
	registered->layout = original->layout;
	registered->layout.stack_addr_hint = macho_pthread_stack_hint();
	macho_pthread_init_queues(registered);
	mutex_lock(&original->ordinary.lock);
	registered->ordinary.serialno_offset = original->ordinary.serialno_offset;
	registered->ordinary.label_offset = original->ordinary.label_offset;
	mutex_unlock(&original->ordinary.lock);
	smp_store_release(&child_dmm->pthread, registered);
	return 0;
}

static bool macho_workq_matches(struct macho_workq *queue, u32 port)
{
	bool worker;

	mutex_lock(&queue->lock);
	worker = queue->state != MACHO_WQ_IDLE && queue->port && queue->port == port;
	mutex_unlock(&queue->lock);
	return worker;
}

static struct macho_workq *macho_ordinary_worker(struct macho_workq_pool *pool, u32 port)
{
	const struct darwin_task *dt = darwin_task_ro(current);
	unsigned int i;

	if (!port)
		return NULL;
	if (port == dt->thread_port) {
		struct macho_workq *queue;
		s16 slot = dt->workq_slot;

		if (dt->worker_kind != MACHO_WORKER_ORDINARY || slot < 0 ||
		    (unsigned int)slot >= smp_load_acquire(&pool->count))
			return NULL;
		queue = READ_ONCE(pool->workers[slot]);
		return queue && macho_workq_matches(queue, port) ? queue : NULL;
	}
	/* Slots stay allocated until the mm exits, including while idle. */
	guard(mutex)(&pool->lock);
	for (i = 0; i < pool->count; i++)
		if (macho_workq_matches(pool->workers[i], port))
			return pool->workers[i];
	return NULL;
}

DEFINE_FREE(macho_bound_queue, struct macho_workq *,
	if (!IS_ERR_OR_NULL(_T))
		macho_bound_queue_put(_T))

/* The registry and each caller hold references. */
static struct macho_workq *macho_bound_queue_get(struct macho_pthread *registered, u64 id,
						 bool create, bool must_not_exist)
{
	struct macho_workq *queue;
	int result;

	guard(mutex)(&registered->bound_lock);
	queue = xa_load(&registered->bound_queues, id);
	if (queue) {
		if (must_not_exist)
			return ERR_PTR(-EEXIST);
		refcount_inc(&queue->bound_refs);
		return queue;
	}
	if (!create)
		return ERR_PTR(-ENOENT);
	if (registered->bound_count == MACHO_WORKLOOP_QUEUE_LIMIT) {
		pr_warn_ratelimited("macho-workloop: queue limit pid=%d id=%#llx count=%u\n",
				    task_tgid_nr(current), id, registered->bound_count);
		return ERR_PTR(-ENOMEM);
	}
	queue = kmalloc_obj(*queue, GFP_KERNEL_ACCOUNT);
	if (!queue)
		return ERR_PTR(-ENOMEM);
	macho_workq_init(queue);
	queue->bound_owner = registered;
	queue->bound_id = id;
	INIT_LIST_HEAD(&queue->dispatch_link);
	queue->worker_sigmask = current->blocked;
	refcount_set(&queue->bound_refs, 2);
	queue->open = true;
	result = xa_insert(&registered->bound_queues, id, queue, GFP_KERNEL_ACCOUNT);
	if (result) {
		kfree(queue);
		return ERR_PTR(result);
	}
	registered->bound_count++;
	return queue;
}

static struct macho_workq *macho_bound_queue(struct macho_pthread *registered, u64 id,
					     bool create)
{
	return macho_bound_queue_get(registered, id, create, false);
}

static bool macho_workq_port_is_worker(struct mm_struct *mm, u32 port)
{
	struct macho_pthread *registered = macho_pthread_registered(mm);
	const struct darwin_task *dt = darwin_task_ro(current);

	if (!registered)
		return false;
	if (mm == current->mm && port && port == dt->thread_port &&
	    dt->worker_kind == MACHO_WORKER_NONE)
		return false;
	return xa_load(&registered->named_workers, port) ||
		macho_ordinary_worker(&registered->ordinary, port) ||
		macho_workq_matches(&registered->manager, port) ||
		macho_workq_matches(&registered->mach_events, port);
}

#define DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_START 0x40U
#define DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_END	0x80U
#define DARWIN_PRIORITY_SCHED_PRI	0x20000000U
#define DARWIN_PRIORITY_EVENT_MANAGER	0x02000000U
#define DARWIN_PRIORITY_CLASS_MASK	GENMASK(13, 8)
#define DARWIN_BSDTHREAD_CTL_SET_SELF	0x100U
#define DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_RESET		0x200U
#define DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH	0x400U
#define DARWIN_SET_SELF_QOS		0x01UL
#define DARWIN_SET_SELF_VOUCHER		0x02UL
#define DARWIN_SET_SELF_KEVENT_UNBIND	0x10UL

static int macho_workq_set_self_qos(unsigned long priority);

static int macho_workq_kevent_unbind(void)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workq *queue;
	u32 port = darwin_task_ro(current)->thread_port;

	if (!registered || !port)
		return -EINVAL;
	queue = &registered->mach_events;
	scoped_guard(mutex, &queue->lock) {
		if (queue->port == port && queue->state == MACHO_WQ_RUNNING) {
			if (!queue->kevent_bound)
				return -EALREADY;
			queue->kevent_bound = false;
			return 0;
		}
	}

	return macho_ordinary_worker(&registered->ordinary, port) ? -EALREADY : -EINVAL;
}

/* XNU uses the first valid class bit of a pthread priority. */
static u8 macho_pthread_qos_class(unsigned long priority)
{
	u32 classes = (priority & DARWIN_PRIORITY_CLASS_MASK) >> 8;

	if (priority & (DARWIN_PRIORITY_SCHED_PRI | DARWIN_PRIORITY_EVENT_MANAGER))
		return 0;
	return classes & -classes;
}

noinline int macho_bsdthread_ctl(unsigned long command, unsigned long arg1,
				 unsigned long arg2, unsigned long arg3)
{
	int unbind_error = 0, qos_error = 0, voucher_error = 0;
	u8 tier;

	switch (command) {
	case DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_START:
		tier = macho_pthread_qos_class(arg2);
		return tier ? macho_pthread_override(arg1, arg3, tier) : -EINVAL;
	case DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_END:
		return arg3 ? -EINVAL : macho_pthread_override(arg1, arg2, 0);
	case DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH:
		tier = macho_pthread_qos_class(arg2);
		return tier ? macho_dispatch_override(arg1, tier, (const u32 __user *)arg3) :
		       -EINVAL;
	case DARWIN_BSDTHREAD_CTL_QOS_OVERRIDE_RESET:
		return macho_sched_dispatch_override(current, 0, 0, NULL);
	case DARWIN_BSDTHREAD_CTL_SET_SELF:
		break;
	default:
		return -EINVAL;
	}
	if (!arg3 ||
	    (arg3 & ~(DARWIN_SET_SELF_QOS | DARWIN_SET_SELF_VOUCHER |
		       DARWIN_SET_SELF_KEVENT_UNBIND)))
		return -EINVAL;
	if (arg3 & DARWIN_SET_SELF_KEVENT_UNBIND)
		unbind_error = macho_workq_kevent_unbind();
	if (arg3 & DARWIN_SET_SELF_QOS)
		qos_error = macho_workq_set_self_qos(arg1);
	if (arg3 & DARWIN_SET_SELF_VOUCHER)
		voucher_error = macho_thread_set_voucher(arg2);
	if (qos_error && voucher_error)
		return -EBADMSG;
	return unbind_error ?: qos_error ?: voucher_error;
}

/* Find the stack base for sizing the child's shadow stack. */
static bool macho_pthread_stack(struct mm_struct *mm, struct macho_user_thread *start)
{
	struct vm_area_struct *vma = vma_lookup(mm, start->sp - 1);
	struct vm_area_struct *guard;

	if (!vma || !vma_is_anonymous(vma) || !(vma->vm_flags & VM_WRITE))
		return false;
	start->stack_low = vma->vm_start;
	if (vma->vm_start < PAGE_SIZE)
		return true;

	guard = vma_lookup(mm, vma->vm_start - PAGE_SIZE);
	if (guard && vma_is_anonymous(guard) &&
	    !(guard->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) &&
	    guard->vm_start == vma->vm_start - PAGE_SIZE &&
	    guard->vm_end == vma->vm_start)
		start->stack_low = guard->vm_start;
	return true;
}

long macho_bsdthread_create(unsigned long func, unsigned long arg, unsigned long sp,
			    unsigned long pthread, u32 flags)
{
	struct mm_struct *mm = current->mm;
	const struct darwin_mm *dmm = darwin_mm(mm);
	/* Pairs with publication of the immutable registration record. */
	const struct macho_pthread *registered = dmm ? smp_load_acquire(&dmm->pthread) : NULL;
	struct macho_user_thread start = {
		.sp = sp,
		.args = { pthread, 0, func, arg, sp, flags | DARWIN_START_TSD_SET },
	};
	struct vm_area_struct *vma;
	u64 __user *port_slot;
	bool valid;
	long ret;

	if (IS_ERR_OR_NULL(registered) || !sp || !IS_ALIGNED(sp, 16) || !pthread ||
	    !access_ok((void __user *)pthread, registered->size))
		return -EINVAL;
	if ((flags & ~(DARWIN_START_SCHED_POLICY | DARWIN_START_SCHED_PRIORITY)) ==
	    (DARWIN_START_CUSTOM | DARWIN_START_SETSCHED)) {
		start.sched_policy = FIELD_GET(DARWIN_START_SCHED_POLICY, flags);
		start.sched_priority = FIELD_GET(DARWIN_START_SCHED_PRIORITY, flags);
		if (start.sched_policy != MACHO_SCHED_TIMESHARE &&
		    start.sched_policy != MACHO_SCHED_ROUND_ROBIN &&
		    start.sched_policy != MACHO_SCHED_FIFO)
			return -EINVAL;
	} else if (flags != DARWIN_START_CUSTOM) {
		if ((flags & ~DARWIN_START_QOSCLASS_MASK) !=
		    (DARWIN_START_CUSTOM | DARWIN_START_QOSCLASS))
			return -EOPNOTSUPP;
		ret = macho_sched_decode_qos(flags & DARWIN_START_QOSCLASS_MASK, &start.qos);
		if (ret)
			return ret;
		start.set_qos = true;
	}

	start.ip = registered->thread;
	start.gs = pthread + registered->layout.tsd_offset;
	port_slot = (u64 __user *)(start.gs + registered->layout.mach_thread_self_offset);

	mmap_read_lock(mm);
	vma = vma_lookup(mm, pthread);
	valid = vma && (vma->vm_flags & VM_WRITE) &&
		registered->size <= vma->vm_end - pthread &&
		macho_pthread_executable(mm, start.ip) &&
		macho_pthread_executable(mm, func) &&
		macho_pthread_stack(mm, &start);
	mmap_read_unlock(mm);
	if (!valid)
		return -EFAULT;

	ret = macho_user_thread_spawn(&start, port_slot);
	return ret < 0 ? ret : pthread;
}

long macho_bsdthread_terminate(unsigned long addr, unsigned long size, u32 port, u32 sem)
{
	if (!port || port != darwin_task_ro(current)->thread_port)
		return -EINVAL;
	/*
	 * exec owns the initial stack. Darwin's main-thread range is only
	 * a reuse hint and may extend beyond the mapped stack. Leave it in
	 * the mm for surviving threads and let exit_mmap reclaim it.
	 */
	if (thread_group_leader(current) && macho_pthread_registered(current->mm))
		goto terminate;
	/*
	 * libpthread supplies the VM range to release. A failed deallocation
	 * does not prevent exit. Workqueue exit reclaims its own allocation.
	 */
	if (addr && size && !macho_workq_port_is_worker(current->mm, port))
		macho_vm_deallocate_current(addr, size);
terminate:
	/* Wake any custom-stack pthread_join() waiter after unmapping our stack. */
	if (sem)
		macho_ipc_semaphore_signal(current->mm, sem);
	macho_thread_port_deallocate(current->mm, port);
	do_exit(0);
}

#define DARWIN_WQ_THREAD_RETURN		0x004
#define DARWIN_WQ_NEWSPISUPP		0x010
#define DARWIN_WQ_REQUEST		0x020
#define DARWIN_WQ_REQUEST_COOPERATIVE	0x030
#define DARWIN_WQ_SET_MANAGER_PRIORITY	0x080
#define DARWIN_WQ_SHOULD_NARROW		0x200
#define DARWIN_WQ_SETUP			0x400
#define DARWIN_WQ_DEFAULT_BUCKET	4U
#define DARWIN_WQ_MAX_BUCKET		6U
#define DARWIN_WQ_PRIO_MASK		0xfffU
#define DARWIN_WQ_START_FLAGS		0x244004
#define DARWIN_WQ_RESUME_FLAGS		0x064004
#define DARWIN_UPCALL_OVERCOMMIT		0x10000U
#define DARWIN_UPCALL_COOPERATIVE	0x01000000U
#define DARWIN_PRIORITY_OVERCOMMIT	0x80000000U
#define DARWIN_PRIORITY_COOPERATIVE	0x08000000U
#define DARWIN_PRIORITY_FALLBACK	0x04000000U
#define DARWIN_PRIORITY_OVERRIDE_QOS	0x00800000U
#define DARWIN_PRIORITY_FLAGS_MASK	0xff000000U
#define DARWIN_PRIORITY_SCHED_MASK	0x0000ffffU
#define DARWIN_PRIORITY_OVERRIDE_MASK	GENMASK(21, 14)
#define DARWIN_WQ_EXIT_COUNT		((u32)-1)
#define MACHO_WORKQ_STACK_SIZE		SZ_512K
/* Match XNU WQ_REDUCE_POOL_WINDOW_USECS (5s) for warm anonymous and workloop workers. */
#define MACHO_WORKQ_IDLE_MS		5000
#define MACHO_WORKQ_MIN_IDLE_MS		250
#define MACHO_WORKQ_DECAY_SPAN		(MACHO_WORKQ_WORKER_LIMIT / 8)
#define MACHO_WORKLOOP_PARK_MS		5000
/* Cap retained idle stacks without restricting ready named workloops. */
#define MACHO_WORKLOOP_PARK_LIMIT	16

static inline unsigned int macho_workq_warm_workers(void)
{
	return clamp_t(unsigned int, num_online_cpus() * 2U, 8U, 16U);
}

static int macho_workq_set_self_qos(unsigned long priority)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	bool cooperative = priority & DARWIN_PRIORITY_COOPERATIVE;
	bool overcommit = priority & DARWIN_PRIORITY_OVERCOMMIT;
	u32 port = darwin_task_ro(current)->thread_port;
	struct macho_workq_pool *pool;
	struct macho_workq *queue;
	struct macho_qos qos;
	u32 upcall;
	int ret;

	if (cooperative && overcommit)
		return -EINVAL;
	ret = macho_sched_decode_qos(priority & ~(unsigned long)(DARWIN_PRIORITY_COOPERATIVE |
				     DARWIN_PRIORITY_OVERCOMMIT | DARWIN_PRIORITY_FALLBACK), &qos);
	if (ret)
		return ret;

	pool = registered ? &registered->ordinary : NULL;
	queue = pool ? macho_ordinary_worker(pool, port) : NULL;
	if (!queue) {
		if (cooperative && macho_workq_port_is_worker(current->mm, port))
			return -EINVAL;
		return macho_sched_set_qos(&qos);
	}

	guard(mutex)(&pool->lock);
	guard(mutex)(&queue->lock);
	if (queue->state != MACHO_WQ_RUNNING || queue->port != port ||
	    cooperative != !!(queue->request_upcall & DARWIN_UPCALL_COOPERATIVE))
		return -EINVAL;

	ret = macho_sched_set_qos(&qos);
	if (ret)
		return ret;
	upcall = qos.bucket;
	if (cooperative)
		upcall |= DARWIN_UPCALL_COOPERATIVE;
	else if (overcommit)
		upcall |= DARWIN_UPCALL_OVERCOMMIT;
	if (upcall != queue->request_upcall) {
		queue->request_upcall = upcall;
		if (cooperative) {
			atomic_inc(&pool->generation);
			wake_up(&pool->available);
		}
	}
	return 0;
}

struct macho_workq_config {
	u32 version, flags;
	u64 serialno_offset, label_offset;
};

static_assert(sizeof(struct macho_workq_config) == 24);

static int macho_workq_creator(void *data);
static bool macho_workloop_dispatch(struct macho_pthread *registered);

long macho_workq_open(void)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	const struct darwin_clone_args dargs = {
		.internal_thread = true,
	};
	struct kernel_clone_args args = {
		.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
			 CLONE_THREAD | CLONE_SYSVSEM,
		.darwin = &dargs,
		.fn = macho_workq_creator,
		.fn_arg = registered,
	};
	long ret;

	if (!registered)
		return -EINVAL;
	mutex_lock(&registered->ordinary.lock);
	if (!registered->ordinary.creator_started) {
		registered->ordinary.worker_sigmask = current->blocked;
		/* A process-owned kernel context can retry creation even when the
		 * last ordinary worker exits. It never enters user space and has
		 * no Darwin thread port, but shares mm, files and group credentials.
		 */
		ret = kernel_clone(&args);
		if (ret < 0) {
			mutex_unlock(&registered->ordinary.lock);
			return ret;
		}
		registered->ordinary.creator_started = true;
	}
	WRITE_ONCE(registered->ordinary.open, true);
	mutex_unlock(&registered->ordinary.lock);
	mutex_lock(&registered->manager.lock);
	registered->manager.open = true;
	mutex_unlock(&registered->manager.lock);
	mutex_lock(&registered->mach_events.lock);
	registered->mach_events.open = true;
	mutex_unlock(&registered->mach_events.lock);
	wake_up(&registered->ordinary.available);
	return 0;
}

static long macho_workq_setup(struct macho_workq_pool *pool, const void __user *item,
			     u32 size)
{
	struct macho_workq_config config = {};
	size_t copy_len = min_t(size_t, sizeof(config), (unsigned long)(s64)(s32)size);

	if (copy_len && copy_from_user(&config, item, copy_len))
		return -EFAULT;
	if (config.flags || config.version < 1)
		return -ENOTSUPP;

	mutex_lock(&pool->lock);
	pool->serialno_offset = config.serialno_offset;
	if (config.version >= 2)
		pool->label_offset = config.label_offset;
	mutex_unlock(&pool->lock);
	return 0;
}

/* Pending lists borrow the registry reference until the creator takes a slot. */
static __always_inline bool macho_workloop_enqueue_locked(struct macho_workq *queue)
{
	struct macho_pthread *registered = queue->bound_owner;
	bool wake;

	lockdep_assert_held(&registered->bound_pending_lock);
	if (registered->bound_closed || queue->bound_closed ||
	    READ_ONCE(queue->state) != MACHO_WQ_IDLE || !list_empty(&queue->dispatch_link))
		return false;
	wake = list_empty(&registered->bound_pending);
	list_add_tail(&queue->dispatch_link, &registered->bound_pending);
	return wake;
}

/* queue->lock precedes named_idle_lock. The idle list never owns a queue. */
static bool macho_workloop_unbind(struct macho_pthread *registered,
				  struct macho_workloop_worker *worker,
				  unsigned long deadline, const s64 *empty_generation)
{
	struct macho_workq *queue = worker->queue;
	bool wake = false, parked = false;

	if (!queue)
		return false;
	{
		guard(mutex)(&queue->lock);
		queue->servicer = NULL;
		scoped_guard(mutex, &registered->named_idle_lock) {
			WRITE_ONCE(worker->queue, NULL);
			if (empty_generation && time_before(jiffies, deadline) &&
			    READ_ONCE(registered->ordinary.open) &&
			    registered->named_idle_count < MACHO_WORKLOOP_PARK_LIMIT) {
				worker->idle_until = deadline;
				list_add(&worker->idle, &registered->named_idle);
				registered->named_idle_count++;
				parked = true;
			}
		}

		/*
		 * Producers advance generation before checking IDLE under this lock.
		 * A notification suppressed while RUNNING needs a new readiness check
		 * if it raced the empty scan. An exiting task has no scan to rely on.
		 */
		guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
		WRITE_ONCE(queue->state, MACHO_WQ_IDLE);
		if (!empty_generation ||
		    atomic64_read(&queue->loop->generation) != *empty_generation)
			wake = macho_workloop_enqueue_locked(queue);
	}
	if (wake)
		wake_up(&registered->ordinary.available);
	macho_bound_queue_put(queue);
	return parked;
}

static void macho_workloop_remove_idle(struct macho_pthread *registered,
				      struct macho_workloop_worker *worker)
{
	lockdep_assert_held(&registered->named_idle_lock);
	list_del_init(&worker->idle);
	registered->named_idle_count--;
}

static int macho_workq_set_worker_qos(struct mm_struct *mm, u32 port,
				      const struct macho_qos *qos, enum macho_qos_update update)
{
	struct pid *pid = macho_thread_find(mm, port);
	struct task_struct *worker = get_pid_task(pid, PIDTYPE_PID);
	int result;

	put_pid(pid);
	if (!worker)
		return -ESRCH;
	result = macho_sched_set_task_qos(worker, qos, update);
	put_task_struct(worker);
	return result;
}

static bool macho_workloop_reuse(struct macho_workq *queue, const struct macho_qos *qos)
{
	struct macho_pthread *registered = queue->bound_owner;
	struct macho_workloop_worker *worker;

	lockdep_assert_held(&queue->lock);
	guard(mutex)(&registered->named_idle_lock);
	list_for_each_entry(worker, &registered->named_idle, idle) {
		if (time_after_eq(jiffies, worker->idle_until) ||
		    macho_workq_set_worker_qos(current->mm, worker->port, qos, MACHO_QOS_ASSIGN))
			continue;
		macho_workloop_remove_idle(registered, worker);
		queue->servicer = worker;
		refcount_inc(&queue->bound_refs);
		WRITE_ONCE(worker->queue, queue);
		wake_up(&worker->assigned);
		return true;
	}
	return false;
}

static void macho_workloop_retry_pending(struct macho_pthread *registered)
{
	guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
	list_splice_tail_init(&registered->bound_retry, &registered->bound_pending);
}

static void macho_workq_reset(struct macho_workq *queue)
{
	mutex_lock(&queue->lock);
	queue->port = 0;
	queue->stack = 0;
	queue->size = 0;
	queue->kevent_bound = false;
	queue->teardown_failed = false;
	WRITE_ONCE(queue->state, MACHO_WQ_IDLE);
	mutex_unlock(&queue->lock);
	wake_up_all(&queue->requests);
	if (queue->pool) {
		atomic_inc(&queue->pool->generation);
		wake_up_all(&queue->pool->available);
	}
}

static void macho_workq_drop_dispatch_override(void)
{
	if (READ_ONCE(darwin_task_ro(current)->dispatch_override))
		macho_sched_dispatch_override(current, 0, 0, NULL);
}

static long macho_workq_spawn(struct macho_pthread *registered, struct macho_workq *queue,
			      const struct macho_qos *qos, u32 upcall)
{
	struct macho_workloop_worker *worker = NULL;
	struct macho_user_thread start = {};
	unsigned long size = PAGE_SIZE + MACHO_WORKQ_STACK_SIZE + PAGE_ALIGN(registered->size);
	unsigned long base, bottom, self;
	u64 __user *slot;
	long ret;

	if (queue->bound_owner) {
		worker = kzalloc_obj(*worker, GFP_KERNEL_ACCOUNT);
		if (!worker) {
			ret = -ENOMEM;
			goto reset;
		}
		INIT_LIST_HEAD(&worker->idle);
		init_waitqueue_head(&worker->assigned);
	}

	/* Protect the allocation before making the child runnable. */
	base = vm_mmap(NULL, registered->layout.stack_addr_hint, size, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(base)) {
		ret = base;
		goto reset;
	}
	bottom = base + PAGE_SIZE;
	self = bottom + MACHO_WORKQ_STACK_SIZE;
	ret = macho_mprotect(bottom, size - PAGE_SIZE, PROT_READ | PROT_WRITE, false);
	if (ret)
		goto unmap;

	if (worker) {
		worker->stack = base;
		worker->size = size;
	} else {
		guard(mutex)(&queue->lock);
		queue->stack = base;
		queue->size = size;
	}
	start.ip = registered->workq;
	start.sp = self;
	start.gs = self + registered->layout.tsd_offset;
	start.args[0] = self;
	start.args[2] = bottom;
	start.args[4] = (DARWIN_WQ_START_FLAGS & ~DARWIN_WQ_PRIO_MASK) | upcall;
	if (qos) {
		start.set_qos = true;
		start.qos = *qos;
	}
	if (worker) {
		start.worker_kind = MACHO_WORKER_NAMED_WORKLOOP;
	} else if (queue->pool) {
		start.worker_kind = MACHO_WORKER_ORDINARY;
		start.workq_slot = queue->pool_slot;
	} else if (queue == &registered->manager) {
		start.worker_kind = MACHO_WORKER_MANAGER;
	} else if (queue == &registered->mach_events) {
		start.worker_kind = MACHO_WORKER_MACH_EVENTS;
	}
	start.stack_low = base;
	slot = (u64 __user *)(start.gs + registered->layout.mach_thread_self_offset);
	ret = macho_spawn(&start, slot, queue, worker);
	if (ret >= 0)
		return 0;

unmap:
	/* Keep the slot reserved on an exceptional unmap failure. */
	if (vm_munmap(base, size)) {
		if (worker || queue->pool) {
			guard(mutex)(&queue->lock);
			queue->stack = base;
			queue->size = size;
			WRITE_ONCE(queue->state, MACHO_WQ_RETIRING);
			queue->teardown_failed = true;
		}
		kfree(worker);
		return ret;
	}
reset:
	kfree(worker);
	macho_workq_reset(queue);
	return ret;
}

static int macho_workq_validate_entry(struct macho_pthread *registered)
{
	if (current->personality & READ_IMPLIES_EXEC)
		return -EOPNOTSUPP;

	return macho_pthread_executable_fast(current->mm, registered->workq) ? 0 : -EFAULT;
}

/* The caller holds queue->lock while assigning the parked worker. */
static int macho_workq_reuse(struct macho_workq *queue, const struct macho_qos *qos,
			     u32 upcall)
{
	int ret;

	if (qos) {
		ret = macho_workq_set_worker_qos(current->mm, queue->port, qos, MACHO_QOS_ASSIGN);
		if (ret)
			return ret;
	}
	queue->request_upcall = upcall;
	WRITE_ONCE(queue->state, MACHO_WQ_REQUESTED);
	return 0;
}

/* The caller keeps the queue and the provisional kevent change alive. */
static long macho_workq_create(struct macho_pthread *registered, struct macho_workq *queue,
			       const struct macho_qos *qos, u32 upcall)
{
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq_create request = {
		.queue = queue,
		.qos = qos,
		.upcall = upcall,
	};

	scoped_guard(mutex, &queue->lock)
		queue->worker_sigmask = current->blocked;
	mutex_lock(&pool->lock);
	if (!pool->open) {
		mutex_unlock(&pool->lock);
		macho_workq_reset(queue);
		return -EINTR;
	}
	list_add_tail(&request.link, &pool->creates);
	atomic_inc(&pool->generation);
	mutex_unlock(&pool->lock);
	wake_up_all(&pool->available);

	/*
	 * A signal cannot unwind this stack request while the creator owns it.
	 * Creator exit completes outstanding requests, including on group exit.
	 */
	/* Paired with the release in macho_workq_complete_create(). */
	wait_event(pool->available, smp_load_acquire(&request.finished));
	return request.result;
}

static void macho_workq_complete_create(struct macho_workq_create *request, long result)
{
	list_del(&request->link);
	request->result = result;
	/* Publish the result and relinquish the caller's stack request. */
	smp_store_release(&request->finished, true);
}

static void macho_workq_creator_exit(struct macho_pthread *registered)
{
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq_create *request, *next;
	struct macho_workloop_worker *worker;

	guard(mutex)(&pool->lock);
	WRITE_ONCE(pool->creator, NULL);
	WRITE_ONCE(pool->open, false);
	scoped_guard(mutex, &registered->named_idle_lock) {
		list_for_each_entry(worker, &registered->named_idle, idle)
			wake_up(&worker->assigned);
	}
	pool->creator_started = false;
	macho_workloop_retry_pending(registered);
	list_for_each_entry_safe(request, next, &pool->creates, link) {
		macho_workq_reset(request->queue);
		macho_workq_complete_create(request, -EINTR);
	}
	wake_up_all(&pool->available);
}

static bool macho_workq_clone_interrupted(long result)
{
	return result == -ERESTARTSYS || result == -ERESTARTNOINTR ||
	       result == -ERESTARTNOHAND || result == -ERESTART_RESTARTBLOCK;
}

/* Only the creator removes requests; other threads can append while it forks. */
static bool macho_workq_dispatch_create(struct macho_pthread *registered)
{
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq_create *request;
	struct macho_workq *queue;
	bool retry = false;
	long result;

	lockdep_assert_held(&pool->lock);
	request = list_first_entry(&pool->creates, struct macho_workq_create, link);
	queue = request->queue;
	mutex_unlock(&pool->lock);
	result = macho_workq_spawn(registered, queue, request->qos, request->upcall);
	if (macho_workq_clone_interrupted(result)) {
		result = -EINTR;
		if (!fatal_signal_pending(current)) {
			guard(mutex)(&queue->lock);
			/* Failed teardown must not cause a second stack allocation. */
			if (queue->state == MACHO_WQ_IDLE) {
				queue->state = MACHO_WQ_RUNNING;
				retry = true;
			} else {
				result = -EIO;
			}
		}
	}
	mutex_lock(&pool->lock);
	if (retry)
		return false;

	macho_workq_complete_create(request, result);
	wake_up_all(&pool->available);
	return true;
}

static long macho_workq_request(struct macho_pthread *registered, struct macho_workq *queue,
			       const struct macho_qos *qos, u32 flags)
{
	u32 upcall = flags | (qos ? qos->bucket : DARWIN_WQ_DEFAULT_BUCKET);
	int ret = macho_workq_validate_entry(registered);

	if (ret)
		return ret;

	mutex_lock(&queue->lock);
	if (!queue->open) {
		mutex_unlock(&queue->lock);
		return -EINVAL;
	}
	if (!queue->loop) {
		mutex_unlock(&queue->lock);
		return -EAGAIN;
	}
	if (queue->state == MACHO_WQ_PARKED) {
		ret = macho_workq_reuse(queue, qos, upcall);
		mutex_unlock(&queue->lock);
		if (!ret)
			wake_up(&queue->requests);
		return ret;
	}
	if (queue->state != MACHO_WQ_IDLE) {
		mutex_unlock(&queue->lock);
		return -EAGAIN;
	}
	queue->request_upcall = upcall;
	queue->state = MACHO_WQ_RUNNING;
	mutex_unlock(&queue->lock);

	return macho_workq_create(registered, queue, qos, upcall);
}

/* An assigned cooperative worker counts even while blocked in its callback. */
static struct macho_workq_request *macho_workq_select_request(struct macho_workq_pool *pool)
{
	struct macho_workq_request *cooperative[DARWIN_WQ_MAX_BUCKET + 1] = {};
	unsigned int scheduled[DARWIN_WQ_MAX_BUCKET + 1] = {};
	struct macho_workq_request *request, *ordinary = NULL;
	unsigned int at_or_above = 0, bucket, i;
	unsigned int width = num_present_cpus();
	bool has_cooperative = false;

	lockdep_assert_held(&pool->lock);
	list_for_each_entry(request, &pool->pending, link) {
		if (request->upcall & DARWIN_UPCALL_COOPERATIVE) {
			bucket = request->qos.bucket;
			if (!cooperative[bucket])
				cooperative[bucket] = request;
			has_cooperative = true;
		} else if (!ordinary || request->qos.bucket > ordinary->qos.bucket ||
			   (request->qos.bucket == ordinary->qos.bucket &&
			    (request->upcall & DARWIN_UPCALL_OVERCOMMIT) &&
			    !(ordinary->upcall & DARWIN_UPCALL_OVERCOMMIT))) {
			ordinary = request;
		}
	}
	if (!has_cooperative)
		return ordinary;

	for (i = 0; i < pool->count; i++) {
		struct macho_workq *worker = pool->workers[i];

		guard(mutex)(&worker->lock);
		if ((worker->state == MACHO_WQ_RUNNING ||
		     worker->state == MACHO_WQ_REQUESTED) &&
		    (worker->request_upcall & DARWIN_UPCALL_COOPERATIVE))
			scheduled[worker->request_upcall & DARWIN_WQ_PRIO_MASK]++;
	}

	for (bucket = DARWIN_WQ_MAX_BUCKET; bucket; bucket--) {
		at_or_above += scheduled[bucket];
		/* A pending bucket gets one worker even when higher QoS fills the pool. */
		if (cooperative[bucket] && (!scheduled[bucket] || at_or_above < width)) {
			if (ordinary && ordinary->qos.bucket > bucket)
				return ordinary;
			return cooperative[bucket];
		}
	}
	return ordinary;
}

static void macho_workq_consume_request(struct macho_workq_request *request)
{
	if (!--request->count) {
		list_del(&request->link);
		kfree(request);
	}
}

/* The caller holds pool->lock. A request stays queued until an upcall is owned. */
static long macho_ordinary_dispatch(struct macho_pthread *registered)
{
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq *idle = NULL, *worker;
	struct macho_workq_request *request, *claimed;
	unsigned int i;
	long ret;

	request = macho_workq_select_request(pool);
	if (!request)
		return -ENOSPC;
	for (i = 0; i < pool->count; i++) {
		worker = pool->workers[i];
		guard(mutex)(&worker->lock);
		if (worker->state == MACHO_WQ_PARKED) {
			ret = macho_workq_reuse(worker, &request->qos, request->upcall);
			if (!ret) {
				macho_workq_consume_request(request);
				wake_up(&worker->requests);
				return 0;
			}
			if (ret != -ESRCH)
				return ret;
			continue;
		}
		if (worker->state == MACHO_WQ_IDLE && !idle)
			idle = worker;
	}
	if (!idle) {
		if (pool->count == MACHO_WORKQ_WORKER_LIMIT)
			return -ENOSPC;
		idle = kmalloc_obj(*idle, GFP_KERNEL_ACCOUNT);
		if (!idle)
			return -ENOMEM;
		macho_workq_init(idle);
		idle->pool = pool;
		idle->pool_slot = pool->count;
		WRITE_ONCE(pool->workers[pool->count], idle);
		smp_store_release(&pool->count, pool->count + 1);
	}
	claimed = request;
	if (request->count > 1) {
		claimed = kmalloc_obj(*claimed, GFP_KERNEL_ACCOUNT);
		if (!claimed)
			return -ENOMEM;
		claimed->qos = request->qos;
		claimed->upcall = request->upcall;
		claimed->count = 1;
	}
	scoped_guard(mutex, &idle->lock) {
		idle->request_upcall = claimed->upcall;
		idle->state = MACHO_WQ_RUNNING;
	}
	/* Keep ownership of this upcall while spawning without the pool lock. */
	if (claimed == request)
		list_del(&request->link);
	else
		request->count--;
	mutex_unlock(&pool->lock);
	ret = macho_workq_spawn(registered, idle, &claimed->qos, claimed->upcall);
	mutex_lock(&pool->lock);
	if (ret)
		list_add(&claimed->link, &pool->pending);
	else
		kfree(claimed);
	return ret;
}

static int macho_workq_creator(void *data)
{
	static const char name[TASK_COMM_LEN] = "darwin-workq";
	struct macho_pthread *registered = data;
	struct macho_workq_pool *pool = &registered->ordinary;
	struct list_head *pending = &registered->bound_pending;
	sigset_t blocked;
	unsigned long workloop_retry_at = 0;
	bool retry_workloops = false;

	WRITE_ONCE(pool->creator, current);
	set_task_comm(current, name);
	if (unlikely(darwin_task_ro(current)->cred_assumed))
		macho_cred_revert_assumed(macho_get_task_cred(current));
	/* Leave process-directed signals to user threads. The ordinary worker's
	 * first-run hook restores its original mask before entering userspace.
	 */
	siginitsetinv(&blocked, sigmask(SIGKILL) | sigmask(SIGSTOP));
	set_current_blocked(&blocked);
	for (;;) {
		struct ksignal signal;
		long remaining = MAX_SCHEDULE_TIMEOUT;
		long ret;
		int generation;

		if (fatal_signal_pending(current) || atomic_read(&current->signal->live) == 1)
			do_exit(0);
		if (signal_pending(current))
			get_signal(&signal);
		/* Workqueue creation runs without returning through the user entry path. */
		if (macho_cred_refresh()) {
			schedule_timeout_killable(msecs_to_jiffies(50));
			continue;
		}
		if (READ_ONCE(pool->open) && !fatal_signal_pending(current)) {
			if (retry_workloops && time_after_eq(jiffies, workloop_retry_at)) {
				macho_workloop_retry_pending(registered);
				retry_workloops = false;
			}
			if (!list_empty(pending) &&
			    macho_workloop_dispatch(registered) && !retry_workloops) {
				workloop_retry_at = jiffies + msecs_to_jiffies(50);
				retry_workloops = true;
			}
		}

		mutex_lock(&pool->lock);
		generation = atomic_read(&pool->generation);
		if (!list_empty(&pool->creates) && !fatal_signal_pending(current)) {
			if (macho_workq_dispatch_create(registered)) {
				mutex_unlock(&pool->lock);
				continue;
			}
			remaining = msecs_to_jiffies(50);
			generation = atomic_read(&pool->generation);
		} else if (!list_empty(&pool->pending) && !fatal_signal_pending(current)) {
			ret = macho_ordinary_dispatch(registered);
			if (ret && ret != -ENOSPC) {
				/* Also retry transient allocation/clone failures without
				 * requiring another userspace poke or a worker return.
				 */
				remaining = msecs_to_jiffies(50);
				generation = atomic_read(&pool->generation);
			} else if (!ret) {
				mutex_unlock(&pool->lock);
				continue;
			}
		}
		mutex_unlock(&pool->lock);
		if (retry_workloops)
			remaining = min(remaining, max(1L, (long)(workloop_retry_at - jiffies)));
		___wait_event(pool->available,
			___wait_cond_timeout(atomic_read(&pool->generation) != generation ||
					     (READ_ONCE(pool->open) && !list_empty(pending)) ||
					     atomic_read(&current->signal->live) == 1),
			TASK_INTERRUPTIBLE, 0, remaining,
			__ret = schedule_timeout(__ret));
	}
}

static long macho_ordinary_request(struct macho_pthread *registered, const struct macho_qos *qos,
				   u32 flags, u32 count)
{
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq_request *request;
	u32 upcall = flags | qos->bucket;
	int ret = macho_workq_validate_entry(registered);

	if (ret)
		return ret;
	scoped_guard(mutex, &pool->lock) {
		if (!pool->open)
			return -EINVAL;
		if (list_empty(&pool->pending) && !(flags & DARWIN_UPCALL_COOPERATIVE)) {
			for (unsigned int i = 0; i < pool->count && count; i++) {
				struct macho_workq *worker = pool->workers[i];

				guard(mutex)(&worker->lock);
				if (worker->state == MACHO_WQ_PARKED &&
				    !macho_workq_reuse(worker, qos, upcall)) {
					wake_up(&worker->requests);
					count--;
				}
			}
			if (!count)
				return 0;
		}
	}
	request = kmalloc_obj(*request, GFP_KERNEL_ACCOUNT);
	if (!request)
		return -ENOMEM;
	request->qos = *qos;
	request->upcall = upcall;
	request->count = count;
	scoped_guard(mutex, &pool->lock) {
		if (!pool->open) {
			kfree(request);
			return -EINVAL;
		}
		/* libdispatch keeps dgq_pending until a worker upcall, so capacity
		 * and transient spawn failures must not discard accepted requests.
		 */
		list_add_tail(&request->link, &pool->pending);
		atomic_inc(&pool->generation);
	}
	wake_up(&pool->available);
	return 0;
}

#define DARWIN_WORKQ_USER_FILTER	(-10)
#define DARWIN_EV_ADD			0x0001U
#define DARWIN_EV_DELETE		0x0002U
#define DARWIN_EV_ENABLE		0x0004U
#define DARWIN_EV_DISABLE		0x0008U
#define DARWIN_EV_ONESHOT		0x0010U
#define DARWIN_EV_CLEAR			0x0020U
#define DARWIN_EV_RECEIPT		0x0040U
#define DARWIN_EV_DISPATCH		0x0080U
#define DARWIN_EV_UDATA_SPECIFIC	0x0100U
#define DARWIN_EV_VANISHED		0x0200U
#define DARWIN_EV_ERROR			0x4000U
#define DARWIN_EV_SYSFLAGS		0xf000U
#define DARWIN_WORKQ_MANAGER_QOS	0x02000000U
#define DARWIN_WORKQ_NOTE_TRIGGER	0x01000000U
#define DARWIN_WORKQ_NOTE_DATA_MASK	0x00ffffffU
#define DARWIN_WORKQ_NOTE_CTRL_MASK	0xc0000000U

static u32 macho_workq_user_fflags(u32 old, u32 input)
{
	u32 bits = input & DARWIN_WORKQ_NOTE_DATA_MASK;

	switch (input & DARWIN_WORKQ_NOTE_CTRL_MASK) {
	case 0x40000000U: return old & bits;
	case 0x80000000U: return old | bits;
	case 0xc0000000U: return bits;
	default: return old;
	}
}

static void macho_manager_apply_sched_pri(struct mm_struct *mm, u32 port, u32 pri)
{
	struct pid *pid = macho_thread_find(mm, port);
	struct task_struct *worker = get_pid_task(pid, PIDTYPE_PID);

	put_pid(pid);
	if (!worker)
		return;
	macho_sched_set_timeshare(worker, (s32)(pri & DARWIN_PRIORITY_SCHED_MASK) - 31);
	put_task_struct(worker);
}

static int macho_manager_start(struct macho_pthread *registered, struct macho_workq *queue)
{
	u32 pri = READ_ONCE(queue->event_manager_priority);
	struct macho_qos qos;
	int ret;

	if ((current->personality & READ_IMPLIES_EXEC) ||
	    !macho_pthread_executable_fast(current->mm, registered->workq)) {
		macho_workq_reset(queue);
		return -EFAULT;
	}
	if (pri & DARWIN_PRIORITY_SCHED_PRI) {
		ret = macho_workq_create(registered, queue, NULL, DARWIN_WQ_MAX_BUCKET);
		if (!ret) {
			u32 port = READ_ONCE(queue->port);

			if (port)
				macho_manager_apply_sched_pri(current->mm, port, pri);
		}
		return ret;
	}
	if (pri && !macho_sched_decode_qos(pri, &qos))
		return macho_workq_create(registered, queue, &qos, qos.bucket);
	return macho_workq_create(registered, queue, NULL, DARWIN_WQ_DEFAULT_BUCKET);
}

static struct macho_workq_user *macho_workq_user_find(struct macho_workq_users *users,
						      const struct macho_kevent *change)
{
	struct macho_workq_user *note;

	if (!users)
		return NULL;
	hash_for_each_possible(users->hash, note, hash_node, change->ident) {
		if (note->event.ident == change->ident &&
		    !((note->event.flags ^ change->flags) & DARWIN_EV_UDATA_SPECIFIC) &&
		    (!(change->flags & DARWIN_EV_UDATA_SPECIFIC) ||
		     note->event.udata == change->udata))
			return note;
	}
	return NULL;
}

static void macho_workq_user_drop(struct macho_workq_users *users, struct macho_workq_user *note)
{
	if (!list_empty(&note->ready)) {
		list_del_init(&note->ready);
		atomic_dec(&users->pending);
	}
	hash_del(&note->hash_node);
	list_del(&note->link);
	kfree(note);
}

static bool macho_workq_user_take(struct macho_workq_users *users, struct macho_kevent *out)
{
	struct macho_workq_user *note;

	if (!users || !atomic_read(&users->pending))
		return false;
	note = list_first_entry_or_null(&users->ready, struct macho_workq_user, ready);
	if (!note)
		return false;
	*out = note->event;
	if (note->event.flags & DARWIN_EV_ONESHOT) {
		macho_workq_user_drop(users, note);
	} else {
		if (note->event.flags & DARWIN_EV_CLEAR)
			note->triggered = false;
		if (note->event.flags & DARWIN_EV_DISPATCH)
			note->enabled = false;
		if (note->enabled && note->triggered) {
			list_move_tail(&note->ready, &users->ready);
		} else {
			list_del_init(&note->ready);
			atomic_dec(&users->pending);
		}
	}
	return true;
}

static int macho_workq_user_change(const struct macho_kevent *change)
{
	const u16 allowed = DARWIN_EV_ADD | DARWIN_EV_DELETE | DARWIN_EV_ENABLE |
			    DARWIN_EV_DISABLE | DARWIN_EV_ONESHOT | DARWIN_EV_CLEAR |
			    DARWIN_EV_RECEIPT | DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC;
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workq_users *users;
	struct macho_workq_user *note;
	struct macho_kevent previous = {};
	struct macho_workq *queue;
	u16 flags = change->flags;
	bool trigger = !!(change->fflags & DARWIN_WORKQ_NOTE_TRIGGER);
	bool is_new = false, prev_enabled = false, prev_triggered = false, prev_ready = false;
	bool want_ready;
	int ret = 0;

	if (!registered)
		return -EINVAL;
	if (change->filter != DARWIN_WORKQ_USER_FILTER)
		return -EINVAL;
	if (flags & ~allowed)
		return -EINVAL;
	if (flags & DARWIN_EV_DELETE)
		flags &= ~DARWIN_EV_ADD;
	if (flags & DARWIN_EV_DISABLE)
		flags &= ~DARWIN_EV_ENABLE;

	queue = &registered->manager;
	mutex_lock(&queue->lock);
	if (!queue->open) {
		ret = -EINVAL;
		goto unlock;
	}
	if (queue->user_starting) {
		ret = -EAGAIN;
		goto unlock;
	}
	users = queue->user_events;
	note = macho_workq_user_find(users, change);
	if (flags & DARWIN_EV_DELETE) {
		if (!note) {
			ret = -ENOENT;
			goto unlock;
		}
		macho_workq_user_drop(users, note);
		goto unlock;
	}
	if (!note) {
		if (!(flags & DARWIN_EV_ADD)) {
			ret = -ENOENT;
			goto unlock;
		}
		want_ready = !(flags & DARWIN_EV_DISABLE) && trigger;
		if (want_ready && queue->state != MACHO_WQ_IDLE &&
		    (queue->state != MACHO_WQ_RUNNING || !queue->port)) {
			ret = -EAGAIN;
			goto unlock;
		}
		if (!users) {
			users = kzalloc_obj(*users, GFP_KERNEL_ACCOUNT);
			if (!users) {
				ret = -ENOMEM;
				goto unlock;
			}
			INIT_LIST_HEAD(&users->entries);
			INIT_LIST_HEAD(&users->ready);
			hash_init(users->hash);
			atomic_set(&users->pending, 0);
			/* Pairs with smp_load_acquire() in macho_manager_ready(). */
			smp_store_release(&queue->user_events, users);
		}
		note = kzalloc_obj(*note, GFP_KERNEL_ACCOUNT);
		if (!note) {
			ret = -ENOMEM;
			goto unlock;
		}
		INIT_LIST_HEAD(&note->link);
		INIT_LIST_HEAD(&note->ready);
		note->event = *change;
		note->event.flags = flags & (DARWIN_EV_ADD | DARWIN_EV_ONESHOT |
					     DARWIN_EV_CLEAR | DARWIN_EV_DISPATCH |
					     DARWIN_EV_UDATA_SPECIFIC | DARWIN_EV_RECEIPT);
		note->enabled = !(flags & DARWIN_EV_DISABLE);
		note->triggered = trigger;
		list_add_tail(&note->link, &users->entries);
		hash_add(users->hash, &note->hash_node, note->event.ident);
		is_new = true;
	} else {
		bool next_enabled = note->enabled;
		bool next_triggered = note->triggered || trigger;

		if (flags & DARWIN_EV_ENABLE)
			next_enabled = true;
		else if (flags & DARWIN_EV_DISABLE)
			next_enabled = false;
		want_ready = next_enabled && next_triggered;
		if (want_ready && queue->state != MACHO_WQ_IDLE &&
		    (queue->state != MACHO_WQ_RUNNING || !queue->port)) {
			ret = -EAGAIN;
			goto unlock;
		}
		previous = note->event;
		prev_enabled = note->enabled;
		prev_triggered = note->triggered;
		prev_ready = !list_empty(&note->ready);
		if (flags & DARWIN_EV_ADD)
			note->event.udata = change->udata;
		note->event.fflags = macho_workq_user_fflags(note->event.fflags, change->fflags);
		note->event.data = change->data;
		note->enabled = next_enabled;
		note->triggered = next_triggered;
	}

	if (!want_ready) {
		if (!list_empty(&note->ready)) {
			list_del_init(&note->ready);
			atomic_dec(&users->pending);
		}
		goto unlock;
	}
	if (list_empty(&note->ready)) {
		list_add_tail(&note->ready, &users->ready);
		atomic_inc(&users->pending);
	}
	if (queue->state != MACHO_WQ_IDLE) {
		wake_up(&queue->requests);
		goto unlock;
	}

	WRITE_ONCE(queue->user_starting, true);
	queue->state = MACHO_WQ_RUNNING;
	mutex_unlock(&queue->lock);
	ret = macho_manager_start(registered, queue);
	mutex_lock(&queue->lock);
	if (ret) {
		if (is_new) {
			macho_workq_user_drop(users, note);
		} else {
			note->event = previous;
			note->enabled = prev_enabled;
			note->triggered = prev_triggered;
			if (!prev_ready && !list_empty(&note->ready)) {
				list_del_init(&note->ready);
				atomic_dec(&users->pending);
			}
		}
	}
	WRITE_ONCE(queue->user_starting, false);
	if (!ret)
		wake_up(&queue->requests);
unlock:
	mutex_unlock(&queue->lock);
	return ret;
}

#define DARWIN_EVFILT_TIMER			(-7)
#define DARWIN_EVFILT_PROC			(-5)
#define DARWIN_NOTE_SECONDS			0x00000001U
#define DARWIN_NOTE_USECONDS			0x00000002U
#define DARWIN_NOTE_NSECONDS			0x00000004U
#define DARWIN_NOTE_ABSOLUTE			0x00000008U
#define DARWIN_NOTE_LEEWAY			0x00000010U
#define DARWIN_NOTE_CRITICAL			0x00000020U
#define DARWIN_NOTE_BACKGROUND			0x00000040U
#define DARWIN_NOTE_MACH_CONTINUOUS_TIME	0x00000080U
#define DARWIN_NOTE_MACHTIME			0x00000100U
#define DARWIN_NOTE_TIMER_UNITS			(DARWIN_NOTE_SECONDS | DARWIN_NOTE_USECONDS | \
						 DARWIN_NOTE_NSECONDS | DARWIN_NOTE_MACHTIME)
#define DARWIN_NOTE_TIMER_ALL			(DARWIN_NOTE_TIMER_UNITS | DARWIN_NOTE_ABSOLUTE | \
						 DARWIN_NOTE_LEEWAY | DARWIN_NOTE_CRITICAL | \
						 DARWIN_NOTE_BACKGROUND | \
						 DARWIN_NOTE_MACH_CONTINUOUS_TIME)

struct macho_workq_timer_spec {
	s64 delay;
	ktime_t period;
	u64 slack;
	u64 mach_deadline;
	u64 abs_wall_ns;
	bool absolute;
	bool continuous;
	bool walltime;
	bool oneshot;
};

static u64 macho_workq_timer_forward(struct hrtimer *timer, ktime_t period)
{
	ktime_t soft = hrtimer_get_softexpires(timer);
	ktime_t slack = ktime_sub(hrtimer_get_expires(timer), soft);
	u64 count;

	if (!slack)
		return hrtimer_forward_now(timer, period);
	hrtimer_set_expires(timer, soft);
	count = hrtimer_forward_now(timer, period);
	hrtimer_set_expires_range(timer, hrtimer_get_expires(timer), slack);
	return count;
}

static enum hrtimer_restart macho_workq_timer_expire(struct hrtimer *alarm)
{
	struct macho_workq_timer *timer = container_of(alarm, struct macho_workq_timer, alarm);
	struct macho_workq_timers *timers = timer->timers;
	enum hrtimer_restart restart = HRTIMER_NORESTART;
	unsigned long flags;
	u64 count = 1;
	bool notify;

	if (timer->mach_deadline) {
		u64 raw = ktime_get_raw_ns();
		u64 now = raw;

		if (timer->continuous)
			now += ktime_mono_to_any(0, TK_OFFS_BOOT);
		if (timer->mach_deadline > now) {
			/* The callback can run before the hard end of its leeway range. */
			hrtimer_set_expires(alarm, ktime_add_safe(hrtimer_cb_get_time(alarm),
						timer->mach_deadline - now));
			return HRTIMER_RESTART;
		}
		macho_publish_raw_time(raw);
	}

	if (!READ_ONCE(timer->oneshot) && ktime_to_ns(timer->period) > 0) {
		count = macho_workq_timer_forward(alarm, timer->period);
		if (!count)
			count = 1;
		restart = HRTIMER_RESTART;
	}

	raw_spin_lock_irqsave(&timers->lock, flags);
	if (timer->oneshot || ktime_to_ns(timer->period) <= 0)
		timer->expirations = 1;
	else
		timer->expirations += count;
	notify = timer->enabled;
	if (notify && !timer->fired) {
		timer->fired = true;
		atomic_inc(&timers->fired);
	}
	raw_spin_unlock_irqrestore(&timers->lock, flags);

	if (notify) {
		if (timers->loop)
			macho_workloop_wake(timers->loop);
		else
			wake_up(timers->requests);
	}
	return restart;
}

static struct macho_workq_timer *macho_workq_timer_find(struct macho_workq_timers *timers,
							const struct macho_kevent *change)
{
	struct macho_workq_timer *timer;

	if (!timers)
		return NULL;
	list_for_each_entry(timer, &timers->entries, link) {
		if (timer->event.ident == change->ident &&
		    !((timer->event.flags ^ change->flags) & DARWIN_EV_UDATA_SPECIFIC) &&
		    (!(change->flags & DARWIN_EV_UDATA_SPECIFIC) ||
		     timer->event.udata == change->udata))
			return timer;
	}
	return NULL;
}

/* Caller holds queue->lock. */
static struct macho_workq_timer *macho_workq_timer_alloc(struct macho_workq_timers **set,
							 wait_queue_head_t *requests,
							 struct macho_workloop *loop)
{
	struct macho_workq_timers *timers = *set;
	struct macho_workq_timer *timer;

	if (!timers) {
		timers = kzalloc_obj(*timers, GFP_KERNEL_ACCOUNT);
		if (!timers)
			return ERR_PTR(-ENOMEM);
		raw_spin_lock_init(&timers->lock);
		INIT_LIST_HEAD(&timers->entries);
		atomic_set(&timers->fired, 0);
		timers->loop = loop;
		timers->requests = requests;
		/* Pairs with smp_load_acquire() in macho_manager_ready(). */
		smp_store_release(set, timers);
	}
	if (timers->count == UINT_MAX)
		return ERR_PTR(-ENOMEM);
	timer = kzalloc_obj(*timer, GFP_KERNEL_ACCOUNT);
	if (!timer)
		return ERR_PTR(-ENOMEM);
	timer->timers = timers;
	hrtimer_setup(&timer->alarm, macho_workq_timer_expire, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	list_add_tail(&timer->link, &timers->entries);
	timers->count++;
	return timer;
}

static void macho_workq_timer_drop(struct macho_workq_timer *timer)
{
	struct macho_workq_timers *timers = timer->timers;
	unsigned long flags;

	hrtimer_cancel(&timer->alarm);
	raw_spin_lock_irqsave(&timers->lock, flags);
	if (timer->fired) {
		timer->fired = false;
		atomic_dec(&timers->fired);
	}
	raw_spin_unlock_irqrestore(&timers->lock, flags);
	list_del(&timer->link);
	timers->count--;
	kfree(timer);
}

static int macho_workq_timer_parse(const struct macho_kevent *change,
				   struct macho_workq_timer_spec *spec)
{
	bool absolute = !!(change->fflags & DARWIN_NOTE_ABSOLUTE);
	bool continuous = !!(change->fflags & DARWIN_NOTE_MACH_CONTINUOUS_TIME);
	bool machtime = !!(change->fflags & DARWIN_NOTE_MACHTIME);
	bool critical = !!(change->fflags & DARWIN_NOTE_CRITICAL);
	s64 multiplier, delay = 0;
	u64 slack = 0, mach_deadline = 0, abs_wall_ns = 0;
	bool walltime = false;

	if (change->fflags & ~DARWIN_NOTE_TIMER_ALL)
		return -EINVAL;
	switch (change->fflags & DARWIN_NOTE_TIMER_UNITS) {
	case 0:
		multiplier = NSEC_PER_MSEC;
		break;
	case DARWIN_NOTE_SECONDS:
		multiplier = NSEC_PER_SEC;
		break;
	case DARWIN_NOTE_USECONDS:
		multiplier = NSEC_PER_USEC;
		break;
	case DARWIN_NOTE_NSECONDS:
	case DARWIN_NOTE_MACHTIME:
		multiplier = 1;
		break;
	default:
		return -EINVAL;
	}
	if (change->fflags & DARWIN_NOTE_LEEWAY) {
		u64 leeway_ns;

		if (check_mul_overflow(change->ext[1], (u64)multiplier, &leeway_ns))
			return -ERANGE;
		slack = min_t(u64, leeway_ns, S64_MAX);
	}
	if (absolute) {
		if (change->data <= 0) {
			delay = 0;
		} else {
			u64 target_ns, now_ns;

			if (check_mul_overflow((u64)change->data, (u64)multiplier, &target_ns))
				return -ERANGE;
			if (machtime) {
				u64 raw = ktime_get_raw_ns();

				now_ns = raw;
				if (continuous)
					now_ns += ktime_mono_to_any(0, TK_OFFS_BOOT);
				if (target_ns <= now_ns)
					macho_publish_raw_time(raw);
				mach_deadline = target_ns;
				delay = target_ns > now_ns ?
					(s64)min_t(u64, target_ns - now_ns, S64_MAX) : 0;
			} else {
				now_ns = ktime_get_real_ns();
				if (target_ns > now_ns) {
					walltime = true;
					abs_wall_ns = min_t(u64, target_ns, S64_MAX);
					delay = (s64)min_t(u64, target_ns - now_ns, S64_MAX);
				} else {
					delay = 0;
				}
			}
		}
	} else if (change->data < 0) {
		delay = 0;
	} else {
		u64 interval_ns;

		if (check_mul_overflow((u64)change->data, (u64)multiplier, &interval_ns) ||
		    interval_ns > S64_MAX)
			return -ERANGE;
		delay = (s64)interval_ns;
	}

	/*
	 * XNU gives CRITICAL precedence over BACKGROUND. As with timer_call
	 * coalescing, an explicit NOTE_LEEWAY only widens the task's coalescing
	 * window (slop = max(coalescing, leeway)); it never narrows it.
	 */
	if (!critical && (change->fflags & DARWIN_NOTE_BACKGROUND))
		slack = max_t(u64, slack, current->timer_slack_ns);
	if (!critical && delay > 0)
		slack = max_t(u64, slack, macho_task_timer_slack(delay));

	*spec = (struct macho_workq_timer_spec){
		.delay = delay,
		.oneshot = absolute || !!(change->flags & DARWIN_EV_ONESHOT) || change->data < 0,
		.period = ns_to_ktime((absolute || (change->flags & DARWIN_EV_ONESHOT) ||
				       change->data < 0) ? 0 : delay),
		.slack = slack,
		.mach_deadline = mach_deadline,
		.abs_wall_ns = abs_wall_ns,
		.absolute = absolute,
		.continuous = continuous,
		.walltime = walltime,
	};
	return 0;
}

static bool macho_workq_timer_arm(struct macho_workq_timer *timer,
				  const struct macho_kevent *change,
				  const struct macho_workq_timer_spec *spec,
				  u16 flags, bool is_new)
{
	struct macho_workq_timers *timers = timer->timers;
	unsigned long irq_flags;
	bool enabled, immediate_ready = false;

	hrtimer_cancel(&timer->alarm);
	raw_spin_lock_irqsave(&timers->lock, irq_flags);
	if (timer->fired) {
		timer->fired = false;
		atomic_dec(&timers->fired);
	}
	timer->expirations = 0;
	if (is_new)
		enabled = !(flags & DARWIN_EV_DISABLE);
	else if (flags & DARWIN_EV_ENABLE)
		enabled = true;
	else if (flags & DARWIN_EV_DISABLE)
		enabled = false;
	else
		enabled = timer->enabled;
	timer->enabled = enabled;
	timer->oneshot = spec->oneshot;
	timer->period = spec->period;
	timer->mach_deadline = spec->mach_deadline;
	timer->continuous = spec->continuous;
	timer->saved_fflags = change->fflags;
	timer->event = *change;
	timer->event.flags = (flags & (DARWIN_EV_ADD | DARWIN_EV_ENABLE | DARWIN_EV_ONESHOT |
				       DARWIN_EV_CLEAR | DARWIN_EV_DISPATCH |
				       DARWIN_EV_UDATA_SPECIFIC)) |
			     DARWIN_EV_CLEAR | (spec->absolute ? DARWIN_EV_ONESHOT : 0);
	timer->event.fflags = 0;
	timer->event.data = 1;
	timer->event.ext[0] = 0;
	if (!spec->delay) {
		timer->expirations = 1;
		if (enabled) {
			timer->fired = true;
			atomic_inc(&timers->fired);
			immediate_ready = true;
		}
	}
	raw_spin_unlock_irqrestore(&timers->lock, irq_flags);

	if (spec->delay) {
		if (spec->walltime) {
			hrtimer_setup(&timer->alarm, macho_workq_timer_expire,
				      CLOCK_REALTIME, HRTIMER_MODE_ABS);
			hrtimer_start_range_ns(&timer->alarm, ns_to_ktime(spec->abs_wall_ns),
					       spec->slack, HRTIMER_MODE_ABS);
		} else {
			hrtimer_setup(&timer->alarm, macho_workq_timer_expire,
				      spec->continuous ? CLOCK_BOOTTIME : CLOCK_MONOTONIC,
				      HRTIMER_MODE_REL);
			hrtimer_start_range_ns(&timer->alarm, ns_to_ktime(spec->delay),
					       spec->slack, HRTIMER_MODE_REL);
		}
	}
	return immediate_ready;
}

static bool macho_workq_timer_set_enabled(struct macho_workq_timer *timer, bool enable)
{
	struct macho_workq_timers *timers = timer->timers;
	unsigned long irq_flags;
	bool notify = false;

	raw_spin_lock_irqsave(&timers->lock, irq_flags);
	timer->enabled = enable;
	if (!enable) {
		if (timer->fired) {
			timer->fired = false;
			atomic_dec(&timers->fired);
		}
	} else if (timer->expirations && !timer->fired) {
		timer->fired = true;
		atomic_inc(&timers->fired);
		notify = true;
	}
	raw_spin_unlock_irqrestore(&timers->lock, irq_flags);
	return notify;
}

static int macho_workq_timer_change(const struct macho_kevent *change)
{
	const u16 allowed = DARWIN_EV_ADD | DARWIN_EV_DELETE | DARWIN_EV_ENABLE |
			    DARWIN_EV_DISABLE | DARWIN_EV_ONESHOT | DARWIN_EV_CLEAR |
			    DARWIN_EV_RECEIPT | DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC;
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workq_timer_spec spec;
	struct macho_workq_timer *timer;
	struct macho_workq *queue;
	struct macho_qos qos;
	u16 flags = change->flags;
	bool add, is_new = false;
	int ret = 0;

	if (!registered)
		return -EINVAL;
	if (flags & ~allowed)
		return -EINVAL;
	if (flags & DARWIN_EV_DELETE)
		flags &= ~DARWIN_EV_ADD;
	if (flags & DARWIN_EV_DISABLE)
		flags &= ~DARWIN_EV_ENABLE;
	add = !!(flags & DARWIN_EV_ADD);

	if (add) {
		if (change->qos && (u32)change->qos != DARWIN_WORKQ_MANAGER_QOS &&
		    macho_sched_decode_qos((u32)change->qos & 0x0000ffffU, &qos))
			return -EINVAL;
		ret = macho_workq_timer_parse(change, &spec);
		if (ret)
			return ret;
	}

	queue = &registered->manager;
	mutex_lock(&queue->lock);
	if (!queue->open) {
		ret = -EINVAL;
		goto unlock;
	}
	timer = macho_workq_timer_find(queue->user_timers, change);
	if (flags & DARWIN_EV_DELETE) {
		if (!timer) {
			ret = -ENOENT;
			goto unlock;
		}
		macho_workq_timer_drop(timer);
		goto unlock;
	}
	if (!add) {
		if (!timer) {
			ret = -ENOENT;
			goto unlock;
		}
		if (flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) {
			if (macho_workq_timer_set_enabled(timer, !!(flags & DARWIN_EV_ENABLE)))
				wake_up(&queue->requests);
		}
		goto unlock;
	}
	if (timer && ((timer->saved_fflags ^ change->fflags) & DARWIN_NOTE_ABSOLUTE)) {
		ret = -EINVAL;
		goto unlock;
	}
	if (queue->user_starting || (queue->state != MACHO_WQ_IDLE &&
	    (queue->state != MACHO_WQ_RUNNING || !queue->port))) {
		ret = -EAGAIN;
		goto unlock;
	}
	if (!timer) {
		timer = macho_workq_timer_alloc(&queue->user_timers, &queue->requests, NULL);
		if (IS_ERR(timer)) {
			ret = PTR_ERR(timer);
			goto unlock;
		}
		is_new = true;
	}
	if (queue->state == MACHO_WQ_IDLE) {
		WRITE_ONCE(queue->user_starting, true);
		queue->state = MACHO_WQ_RUNNING;
		mutex_unlock(&queue->lock);
		ret = macho_manager_start(registered, queue);
		mutex_lock(&queue->lock);
		WRITE_ONCE(queue->user_starting, false);
		if (ret) {
			if (is_new)
				macho_workq_timer_drop(timer);
			goto unlock;
		}
	}

	macho_workq_timer_arm(timer, change, &spec, flags, is_new);
	wake_up(&queue->requests);
unlock:
	mutex_unlock(&queue->lock);
	return ret;
}

static bool macho_workq_timer_take(struct macho_workq_timers *timers, struct macho_kevent *event,
				   struct macho_qos *qos)
{
	struct macho_workq_timer *timer, *next;

	if (!timers || !atomic_read(&timers->fired))
		return false;
	list_for_each_entry_safe(timer, next, &timers->entries, link) {
		unsigned long irq_flags;
		u64 count = 0;
		bool drop = false, hit = false;

		raw_spin_lock_irqsave(&timers->lock, irq_flags);
		if (timer->fired) {
			hit = true;
			count = timer->expirations ?: 1;
			timer->expirations = 0;
			timer->fired = false;
			atomic_dec(&timers->fired);
			drop = timer->oneshot;
			if (!drop && (timer->event.flags & DARWIN_EV_DISPATCH))
				timer->enabled = false;
		}
		raw_spin_unlock_irqrestore(&timers->lock, irq_flags);
		if (!hit)
			continue;
		*event = timer->event;
		event->fflags = 0;
		event->data = count;
		event->ext[0] = 0;
		if (qos)
			*qos = timer->qos;
		if (drop)
			macho_workq_timer_drop(timer);
		else
			list_move_tail(&timer->link, &timers->entries);
		return true;
	}
	return false;
}

static int macho_workq_read_change(const struct macho_kevent *change)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workq *queue;
	struct macho_kqueue *reads;
	int ret;

	if (!registered)
		return -EINVAL;
	/* The anonymous queue's event manager drains both muxed and direct notes. */
	if (change->xflags || change->ext[0] || change->ext[1] || change->ext[2] || change->ext[3])
		return -EOPNOTSUPP;

	queue = &registered->manager;
	mutex_lock(&queue->lock);
	if (!queue->open || queue->user_starting) {
		ret = queue->open ? -EAGAIN : -EINVAL;
		goto out;
	}
	reads = queue->read_queue;
	if (!reads) {
		reads = macho_workq_read_queue(&queue->requests);
		if (!reads) {
			ret = -ENOMEM;
			goto out;
		}
		smp_store_release(&queue->read_queue, reads);
	}
	ret = macho_workq_read_update(reads, change);
	if (ret || !(change->flags & DARWIN_EV_ADD) || queue->state != MACHO_WQ_IDLE)
		goto out;

	WRITE_ONCE(queue->user_starting, true);
	queue->state = MACHO_WQ_RUNNING;
	mutex_unlock(&queue->lock);
	ret = macho_manager_start(registered, queue);
	mutex_lock(&queue->lock);
	if (ret) {
		struct macho_kevent drop = *change;

		drop.flags = DARWIN_EV_DELETE;
		drop.fflags = 0;
		macho_workq_read_update(reads, &drop);
	}
	WRITE_ONCE(queue->user_starting, false);
	wake_up(&queue->requests);
out:
	mutex_unlock(&queue->lock);
	return ret;
}

static int macho_workq_machport_change(const struct macho_kevent *change);
static int macho_workq_direct_change(const struct macho_kevent *change);

#define DARWIN_EVFILT_VNODE		(-4)
#define DARWIN_EVFILT_SIGNAL		(-6)

int macho_workq_kevent_change(const struct macho_kevent *change)
{
	int ret;

	if (change->filter == -8) /* EVFILT_MACHPORT */
		ret = macho_workq_machport_change(change);
	else if (macho_is_io_filter(change->filter) || change->filter == MACHO_EVFILT_FS)
		ret = macho_workq_read_change(change);
	else if (change->filter == DARWIN_EVFILT_TIMER)
		ret = macho_workq_timer_change(change);
	else if (change->filter == DARWIN_EVFILT_VNODE || change->filter == DARWIN_EVFILT_PROC ||
		 change->filter == DARWIN_EVFILT_SIGNAL ||
		 change->filter == MACHO_EVFILT_MEMORYSTATUS)
		ret = macho_workq_direct_change(change);
	else
		ret = macho_workq_user_change(change);
	return ret;
}

void macho_workq_task_release(struct mm_struct *mm, u32 port)
{
	struct macho_pthread *registered;
	struct macho_workloop_worker *worker;
	struct macho_workq *queue;
	struct macho_workq *entry;
	struct macho_workloop *loop = NULL;
	unsigned long base, size, id;
	bool ordinary = false;

	if (!mm)
		return;
	registered = macho_pthread_registered(mm);
	if (!registered)
		return;
	/* mm_release also calls this for the creator and non-workqueue threads.
	 * Wake the creator so it cannot keep an otherwise empty group alive.
	 */
	atomic_inc(&registered->ordinary.generation);
	wake_up(&registered->ordinary.available);
	if (READ_ONCE(registered->ordinary.creator) == current) {
		macho_workq_creator_exit(registered);
		return;
	}
	if (!port)
		return;
	scoped_guard(mutex, &registered->bound_lock) {
		xa_for_each(&registered->bound_queues, id, entry) {
			macho_workloop_owner_exit(entry, port);
			macho_bound_queue_reap_locked(entry);
		}
	}
	worker = xa_erase(&registered->named_workers, port);
	if (worker) {
		scoped_guard(mutex, &registered->named_idle_lock) {
			if (!list_empty(&worker->idle))
				macho_workloop_remove_idle(registered, worker);
		}
		macho_workloop_unbind(registered, worker, 0, NULL);
		if (atomic_read(&mm->mm_users) > 1 && vm_munmap(worker->stack, worker->size))
			pr_warn_ratelimited("macho-workloop: failed to unmap a servicer stack\n");
		kfree(worker);
		return;
	}
	queue = NULL;
	if (macho_workq_matches(&registered->mach_events, port))
		queue = &registered->mach_events;
	if (!queue && macho_workq_matches(&registered->manager, port))
		queue = &registered->manager;
	if (!queue) {
		queue = macho_ordinary_worker(&registered->ordinary, port);
		if (!queue)
			return;
		ordinary = true;
	}
	mutex_lock(&queue->lock);
	if (queue->state == MACHO_WQ_IDLE || queue->port != port) {
		mutex_unlock(&queue->lock);
		return;
	}
	if (ordinary) {
		/* Retain the slot until its mapping is gone, but retire the port now. */
		WRITE_ONCE(queue->state, MACHO_WQ_RETIRING);
		queue->port = 0;
	} else {
		queue->state = MACHO_WQ_RETIRING;
	}
	/* An in-flight registration still owns its provisional watch. */
	if (!queue->loop_starting) {
		loop = queue->loop;
		queue->loop = NULL;
	}
	base = queue->stack;
	size = queue->size;
	mutex_unlock(&queue->lock);
	if (ordinary) {
		atomic_inc(&registered->ordinary.generation);
		wake_up(&registered->ordinary.available);
	}
	macho_workloop_free(loop);

	if (atomic_read(&mm->mm_users) > 1 && vm_munmap(base, size)) {
		scoped_guard(mutex, &queue->lock)
			queue->teardown_failed = true;
		wake_up_all(&queue->requests);
		return;
	}
	macho_workq_reset(queue);
}

static unsigned long macho_workq_idle_ms(const struct macho_workq_pool *pool)
{
	unsigned int warm = macho_workq_warm_workers();
	unsigned int parked = 0, excess;

	lockdep_assert_held(&pool->lock);
	for (unsigned int i = 0; i < pool->count; i++)
		if (READ_ONCE(pool->workers[i]->state) == MACHO_WQ_PARKED)
			parked++;
	if (parked <= warm)
		return MACHO_WORKQ_IDLE_MS;
	excess = parked - warm;
	if (excess >= MACHO_WORKQ_DECAY_SPAN)
		return MACHO_WORKQ_MIN_IDLE_MS;
	return max_t(unsigned long, MACHO_WORKQ_MIN_IDLE_MS,
		     (unsigned long)MACHO_WORKQ_IDLE_MS *
		     (MACHO_WORKQ_DECAY_SPAN - excess) / MACHO_WORKQ_DECAY_SPAN);
}

static long macho_workq_park(struct macho_pthread *registered, struct pt_regs *regs,
			    bool *upcall)
{
	struct mm_struct *mm = current->mm;
	struct macho_workq_pool *pool = &registered->ordinary;
	struct macho_workq_request *request;
	u32 port = darwin_task_ro(current)->thread_port;
	struct macho_workq *queue = macho_ordinary_worker(&registered->ordinary, port);
	unsigned long bottom, self;
	long remaining;
	u32 request_upcall;
	bool reuse;
	int ret;

	if (!queue)
		return -EINVAL;
	mutex_lock(&pool->lock);
	mutex_lock(&queue->lock);
	if (queue->port != port || queue->state != MACHO_WQ_RUNNING) {
		mutex_unlock(&queue->lock);
		mutex_unlock(&pool->lock);
		return -EINVAL;
	}
	/* Drop this callback's reservation before selecting its replacement. */
	WRITE_ONCE(queue->state, MACHO_WQ_PARKED);
	mutex_unlock(&queue->lock);
	request = macho_workq_select_request(pool);
	mutex_lock(&queue->lock);
	if (request) {
		ret = macho_workq_reuse(queue, &request->qos, request->upcall);
		if (ret) {
			WRITE_ONCE(queue->state, MACHO_WQ_RUNNING);
			mutex_unlock(&queue->lock);
			mutex_unlock(&pool->lock);
			return ret;
		}
		macho_workq_consume_request(request);
	} else {
		macho_workq_drop_dispatch_override();
	}
	bottom = queue->stack + PAGE_SIZE;
	mutex_unlock(&queue->lock);
	remaining = msecs_to_jiffies(macho_workq_idle_ms(pool));
	if (!list_empty(&pool->pending)) {
		atomic_inc(&pool->generation);
		wake_up(&pool->available);
	}
	mutex_unlock(&pool->lock);
	macho_thread_set_voucher(0);

	___wait_event(queue->requests,
		___wait_cond_timeout(READ_ONCE(queue->state) == MACHO_WQ_REQUESTED),
		MACHO_WORKQ_IDLE_STATE, 0, remaining,
		__ret = schedule_timeout(__ret));
	macho_touch_approx_time();
	if (fatal_signal_pending(current))
		return -EINTR;

	/* The same lock decides a request racing the idle deadline. */
	mutex_lock(&queue->lock);
	reuse = queue->state == MACHO_WQ_REQUESTED;
	request_upcall = queue->request_upcall;
	queue->state = reuse ? MACHO_WQ_RUNNING : MACHO_WQ_RETIRING;
	mutex_unlock(&queue->lock);

	if (!macho_pthread_executable_fast(mm, registered->workq))
		do_exit(0);

	/* Resume the registered trampoline on the original stack and TSD. */
	self = bottom + MACHO_WORKQ_STACK_SIZE;
	regs->ip = registered->workq;
	regs->sp = self;
	regs->di = self;
	regs->si = port;
	regs->dx = bottom;
	regs->cx = 0;
	regs->r8 = (DARWIN_WQ_RESUME_FLAGS & ~DARWIN_WQ_PRIO_MASK) | request_upcall;
	regs->r9 = reuse ? 0 : DARWIN_WQ_EXIT_COUNT;
	regs->flags = X86_EFLAGS_FIXED | X86_EFLAGS_IF;
	*upcall = true;
	return 0;
}

/*
 * One thread-bound workloop per task, with independent EV_DISPATCH notes.
 * The worker is created by the owner and waits in kernel context so a
 * sender in another mm never needs to enter the receiver's address space.
 */
#define DARWIN_WQ_WORKLOOP_RETURN	0x100
#define DARWIN_WQ_WORKLOOP_FLAGS		0x480000U
#define DARWIN_WQ_KEVENT_FLAGS		0x090000U
#define DARWIN_KEVENT_IMMEDIATE		0x00001U
#define DARWIN_KEVENT_ERROR_EVENTS	0x00002U
#define DARWIN_KEVENT_STACK_DATA	0x00008U
#define DARWIN_KEVENT_WORKQ		0x00020U
#define DARWIN_KEVENT_WORKLOOP		0x00400U
#define DARWIN_KEVENT_MUST_EXIST	0x20000U
#define DARWIN_KEVENT_MUST_NOT_EXIST	0x40000U
#define DARWIN_KEVENT_FLAG_USER		(DARWIN_KEVENT_IMMEDIATE | DARWIN_KEVENT_ERROR_EVENTS | \
					 DARWIN_KEVENT_STACK_DATA | DARWIN_KEVENT_WORKQ | \
					 DARWIN_KEVENT_WORKLOOP | DARWIN_KEVENT_MUST_EXIST | \
					 DARWIN_KEVENT_MUST_NOT_EXIST)
#define DARWIN_EV_WORKLOOP_ADD		0x0385U
#define DARWIN_EV_WORKLOOP_ADD_CLEAR	0x03a1U
#define DARWIN_EV_WORKLOOP_ENABLE	0x0184U
#define DARWIN_EV_WORKLOOP_VANISHED	0x0390U
#define DARWIN_EVFILT_WORKLOOP		(-17)
#define DARWIN_WL_THREAD_REQUEST		0x01U
#define DARWIN_WL_SYNC_WAIT		0x04U
#define DARWIN_WL_SYNC_WAKE		0x08U
#define DARWIN_WL_SYNC_IPC		0x80000000U
#define DARWIN_WL_UPDATE_QOS		0x10U
#define DARWIN_WL_END_OWNERSHIP		0x20U
#define DARWIN_WL_DISCOVER_OWNER		0x80U
#define DARWIN_WL_IGNORE_STALE		0x100U
#define DARWIN_EVFILT_MACHPORT		(-8)
#define DARWIN_EVFILT_READ		(-1)
#define DARWIN_WORKLOOP_QOS_BITS		0x0000ffffU
#define DARWIN_WORKLOOP_QOS_LEGACY	0x19000000U
#define DARWIN_WORKLOOP_QOS_STOCK	0x84000000U
#define DARWIN_WORKLOOP_RECEIVE		0x0700000eU
#define DARWIN_WORKLOOP_RECEIVE_OPTIONS	(MACHO_KEVENT_VOUCHER | MACHO_KEVENT_STRICT_REPLY | \
					 MACHO_KEVENT_GUARDED_DESC)
#define DARWIN_WORKLOOP_MAX_CHANGES	16U
#define DARWIN_WORKLOOP_BUFFER		SZ_32K	/* WQ_KEVENT_DATA_SIZE */

#define DARWIN_KQ_WORKLOOP_CREATE		1U
#define DARWIN_KQ_WORKLOOP_DESTROY		2U
#define DARWIN_KQ_WORKLOOP_SCHED_PRI		0x01U
#define DARWIN_KQ_WORKLOOP_SCHED_POL		0x02U
#define DARWIN_KQ_WORKLOOP_CPU_PERCENT		0x04U
#define DARWIN_KQ_WORKLOOP_WORK_INTERVAL		0x08U
#define DARWIN_KQ_WORKLOOP_BOUND_THREAD		0x10U
#define DARWIN_KQ_WORKLOOP_MAX_USER_PRI		63

struct macho_workloop_params {
	u32 version, flags;
	u64 id;
	s32 sched_pri, sched_pol, cpu_percent, cpu_refillms;
	u32 work_interval;
} __packed;

static_assert(sizeof(struct macho_workloop_params) == 36);

struct macho_workloop_sync {
	struct list_head link;
	wait_queue_head_t wait;
	refcount_t refs;
	u64 ident;
	struct pid *thread;
	struct macho_endpoint *ipc_port;
	int result;
	bool done;
};

static void macho_workloop_sync_put(struct macho_workloop_sync *note)
{
	if (refcount_dec_and_test(&note->refs)) {
		if (note->ipc_port)
			macho_sync_ipc_detach(note->ipc_port, note);
		put_pid(note->thread);
		kfree(note);
	}
}

static void macho_workloop_sync_wake(struct macho_workloop_sync *note, int result)
{
	if (!READ_ONCE(note->done)) {
		note->result = result;
		smp_store_release(&note->done, true);
		wake_up(&note->wait);
	}
}

struct macho_workloop_watch {
	struct list_head link, ready_link;
	struct hlist_node hash_node;
	struct macho_workloop *loop;
	wait_queue_entry_t wait;
	struct macho_endpoint *endpoint;
	struct macho_sync_ipc_stash sync_ipc_stash;
	struct macho_vnode_watch *vnode;
	struct macho_fs_watch *fs;
	struct macho_proc_watch *proc;
	struct macho_read_watch *read;
	struct macho_signal_watch *signal;
	struct macho_pressure_note *pressure;
	struct macho_kevent event;
	struct macho_qos qos;
	refcount_t refs;
	bool enabled, deleting, active, unlinked;
};

static void macho_workloop_watch_put(struct macho_workloop_watch *watch)
{
	if (refcount_dec_and_test(&watch->refs)) {
		if (watch->vnode)
			macho_vnode_detach(watch->vnode, &watch->wait);
		else if (watch->fs)
			macho_fs_watch_detach(watch->fs, &watch->wait);
		else if (watch->proc)
			macho_proc_detach(watch->proc, &watch->wait);
		else if (watch->read)
			macho_read_detach(watch->read);
		else if (watch->signal)
			macho_signal_watch_detach(watch->signal);
		else if (watch->pressure)
			macho_pressure_note_detach(watch->pressure);
		else {
			macho_sync_ipc_unstash(&watch->sync_ipc_stash);
			macho_kevent_detach(watch->endpoint, &watch->wait);
		}
		kfree(watch);
	}
}

static void macho_workloop_unlink(struct macho_workloop_watch *watch)
{
	struct macho_workloop *loop = watch->loop;
	unsigned long flags;

	raw_spin_lock_irqsave(&loop->ready_lock, flags);
	watch->unlinked = true;
	watch->enabled = false;
	list_del_init(&watch->ready_link);
	raw_spin_unlock_irqrestore(&loop->ready_lock, flags);

	hash_del(&watch->hash_node);
	list_del_init(&watch->link);
	if (watch->proc)
		loop->proc_count--;
	else
		loop->watch_count--;
	macho_workloop_watch_put(watch);
}

static void macho_workloop_free(struct macho_workloop *loop)
{
	struct macho_workloop_watch *watch, *next;
	struct macho_workloop_sync *note, *next_note;

	if (!loop)
		return;
	macho_workq_timers_free(loop->timers);
	list_for_each_entry_safe(watch, next, &loop->watches, link)
		macho_workloop_unlink(watch);
	list_for_each_entry_safe(note, next_note, &loop->sync_notes, link) {
		list_del(&note->link);
		macho_workloop_sync_wake(note, -EOWNERDEAD);
		macho_workloop_sync_put(note);
	}
	kfree(loop);
}

static struct macho_workloop *macho_workloop_alloc(struct macho_workq *queue, bool manager)
{
	struct macho_workloop *loop = kzalloc_obj(*loop, GFP_KERNEL_ACCOUNT);

	if (loop) {
		init_waitqueue_head(&loop->wait);
		raw_spin_lock_init(&loop->ready_lock);
		INIT_LIST_HEAD(&loop->watches);
		INIT_LIST_HEAD(&loop->ready_watches);
		hash_init(loop->watch_hash);
		INIT_LIST_HEAD(&loop->sync_notes);
		loop->id = queue->bound_id;
		loop->queue = queue;
		loop->manager = manager ? queue : NULL;
	}
	return loop;
}

static void macho_workloop_wake(struct macho_workloop *loop)
{
	struct macho_pthread *registered = loop->queue->bound_owner;
	bool wake;

	if (loop->manager) {
		atomic_inc(&loop->manager->mach_generation);
		macho_sched_note_interactive_sync(current, NULL);
		wake_up(&loop->manager->requests);
		return;
	}
	atomic64_inc_return_release(&loop->generation);
	if (!registered) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up(&loop->wait);
		return;
	}
	scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock)
		wake = macho_workloop_enqueue_locked(loop->queue);
	if (wake) {
		macho_sched_note_interactive_sync(current, NULL);
		/* A parked servicer can check readiness in the target mm itself.
		 * Only this wake may be consumed ahead of the creator.
		 */
		__wake_up(&registered->ordinary.available, TASK_NORMAL, 1,
			  &registered->bound_pending);
	}
}

static void macho_workloop_owner_exit(struct macho_workq *queue, u32 port)
{
	if (!port)
		return;
	guard(mutex)(&queue->lock);
	if (queue->loop && queue->loop->owner_port == port) {
		queue->loop->owner_port = 0;
		macho_workloop_wake_locked(queue->loop, false);
	}
}

static void macho_workloop_mark_watch_ready(struct macho_workloop_watch *watch, bool wake)
{
	struct macho_workloop *loop = watch->loop;
	unsigned long flags;
	bool do_wake = false;

	raw_spin_lock_irqsave(&loop->ready_lock, flags);
	if (!watch->unlinked) {
		watch->active = true;
		if (watch->enabled) {
			if (list_empty(&watch->ready_link))
				list_add_tail(&watch->ready_link, &loop->ready_watches);
			do_wake = wake;
		}
	}
	raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
	if (do_wake)
		macho_workloop_wake(loop);
}

static int macho_workloop_notify(wait_queue_entry_t *entry, unsigned int mode,
				 int sync, void *key)
{
	struct macho_workloop_watch *watch =
		container_of(entry, struct macho_workloop_watch, wait);

	macho_workloop_mark_watch_ready(watch, true);
	return 0;
}

static void macho_workloop_pressure_notify(void *context)
{
	macho_workloop_mark_watch_ready(context, true);
}

static u64 macho_workloop_watch_key(s16 filter, u64 ident)
{
	if (filter == MACHO_EVFILT_MEMORYSTATUS)
		ident = 0;
	return ident ^ ((u64)(u16)filter << 48);
}

static struct macho_workloop_watch *macho_workloop_find(struct macho_workloop *loop,
						       const struct macho_kevent *event)
{
	u64 key = macho_workloop_watch_key(event->filter, event->ident);
	struct macho_workloop_watch *watch;

	hash_for_each_possible(loop->watch_hash, watch, hash_node, key) {
		if (watch->pressure) {
			if (event->filter == MACHO_EVFILT_MEMORYSTATUS &&
			    macho_pressure_note_matches(watch->pressure, event))
				return watch;
			continue;
		}
		if (watch->event.filter == event->filter && watch->event.ident == event->ident &&
		    watch->event.udata == event->udata)
			return watch;
	}
	return NULL;
}

/*
 * All Mach workloop notes use EV_DISPATCH2. Each explicit rearm checks
 * the queue again, even if EV_CLEAR reported the same head before.
 */
static int macho_workloop_mach_ready(struct macho_workloop_watch *watch, u32 *member)
{
	return macho_kevent_ready(watch->endpoint, watch->event.ident, NULL, member);
}

static bool macho_workloop_watch_is_ready(struct macho_workloop_watch *watch)
{
	if (watch->pressure)
		return macho_pressure_note_take(watch->pressure, NULL) != 0;
	if (!watch->enabled)
		return false;
	if (watch->deleting)
		return true;
	if (watch->vnode)
		return macho_vnode_ready(watch->vnode) || macho_vnode_closed(watch->vnode);
	if (watch->fs)
		return macho_fs_watch_ready(watch->fs);
	if (watch->proc)
		return macho_proc_ready(watch->proc);
	if (watch->read)
		return macho_read_poll(watch->read, &watch->event, NULL) != 0;
	if (watch->signal)
		return macho_signal_watch_ready(watch->signal);

	/* A vanished receive right is also an event. */
	return macho_workloop_mach_ready(watch, NULL) != 0;
}

static struct macho_workloop_watch *macho_workloop_ready(struct macho_workloop *loop)
{
	for (;;) {
		struct macho_workloop_watch *watch;
		unsigned long flags;

		raw_spin_lock_irqsave(&loop->ready_lock, flags);
		watch = list_first_entry_or_null(&loop->ready_watches,
						 struct macho_workloop_watch, ready_link);
		if (watch) {
			list_del_init(&watch->ready_link);
			watch->active = false;
		}
		raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
		if (!watch)
			return NULL;
		if (!watch->enabled)
			continue;
		if (macho_workloop_watch_is_ready(watch)) {
			raw_spin_lock_irqsave(&loop->ready_lock, flags);
			if (!watch->unlinked) {
				watch->active = true;
				if (watch->enabled)
					list_move(&watch->ready_link, &loop->ready_watches);
			}
			raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
			return watch;
		}
	}
}

/* Probe in the target mm without consuming a note or writing user memory. */
static bool macho_workloop_request_ready(struct macho_workloop *loop, struct macho_qos *qos)
{
	struct macho_workloop_watch *watch;
	struct macho_workq_timer *timer;

	lockdep_assert_held(&loop->queue->lock);
	if (loop->owner_port || loop->processing_watch)
		return false;
	if (loop->async_pending) {
		*qos = loop->async_qos;
		return true;
	}
	if (loop->timers && atomic_read(&loop->timers->fired)) {
		unsigned long irq_flags;
		bool found = false;

		raw_spin_lock_irqsave(&loop->timers->lock, irq_flags);
		list_for_each_entry(timer, &loop->timers->entries, link) {
			if (timer->fired) {
				*qos = timer->qos;
				found = true;
				break;
			}
		}
		raw_spin_unlock_irqrestore(&loop->timers->lock, irq_flags);
		if (found)
			return true;
	}
	watch = macho_workloop_ready(loop);
	if (!watch)
		return false;
	*qos = watch->qos;
	return true;
}

static void macho_workloop_wake_locked(struct macho_workloop *loop, bool allow_direct)
{
	struct macho_workq *queue = loop->queue;
	struct macho_pthread *registered = queue->bound_owner;
	struct macho_qos qos;
	bool wake = false, resolved = false;

	lockdep_assert_held(&queue->lock);
	if (loop->manager || !registered || !current->mm ||
	    macho_pthread_registered(current->mm) != registered) {
		macho_workloop_wake(loop);
		return;
	}
	atomic64_inc_return_release(&loop->generation);
	if (queue->state != MACHO_WQ_IDLE || queue->loop != loop ||
	    !macho_workloop_request_ready(loop, &qos))
		return;
	if (allow_direct &&
	    READ_ONCE(registered->named_idle_count) > 0 &&
	    READ_ONCE(registered->ordinary.open) &&
	    !(current->flags & PF_EXITING) &&
	    !(current->personality & READ_IMPLIES_EXEC) &&
	    macho_pthread_executable_rcu(current->mm, registered->workq, &resolved) &&
	    resolved) {
		scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock) {
			if (!registered->bound_closed && !queue->bound_closed &&
			    queue->state == MACHO_WQ_IDLE) {
				list_del_init(&queue->dispatch_link);
				WRITE_ONCE(queue->state, MACHO_WQ_RUNNING);
			}
		}
		if (queue->state == MACHO_WQ_RUNNING) {
			if (macho_workloop_reuse(queue, &qos)) {
				macho_sched_note_interactive_sync(current, NULL);
				return;
			}
			scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock) {
				WRITE_ONCE(queue->state, MACHO_WQ_IDLE);
				wake = macho_workloop_enqueue_locked(queue);
			}
			if (wake) {
				macho_sched_note_interactive_sync(current, NULL);
				wake_up(&registered->ordinary.available);
			}
			return;
		}
	}
	scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock)
		wake = macho_workloop_enqueue_locked(queue);
	if (wake) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up(&registered->ordinary.available);
	}
}

static __always_inline struct macho_workq *macho_workloop_next(struct macho_pthread *registered,
					      struct list_head *pending)
{
	struct macho_workq *queue;

	guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
	queue = list_first_entry_or_null(pending, struct macho_workq, dispatch_link);
	if (queue) {
		refcount_inc(&queue->bound_refs);
		list_del_init(&queue->dispatch_link);
	}
	return queue;
}

static bool macho_workloop_defer(struct macho_workq *queue)
{
	struct macho_pthread *registered = queue->bound_owner;

	guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
	/* A failed unmap leaves its slot reserved and cannot be retried. */
	if (READ_ONCE(queue->state) != MACHO_WQ_IDLE)
		return false;
	list_move_tail(&queue->dispatch_link, &registered->bound_retry);
	return true;
}

/*
 * Producer notifications may originate under a spinlock or in another mm.
 * The creator checks readiness in the target mm and holds one reference
 * through admission. A batch gives ordinary requests a turn even when new
 * workloop notifications keep arriving.
 */
static bool macho_workloop_dispatch(struct macho_pthread *registered)
{
	LIST_HEAD(pending);
	bool retry = false;
	int entry_err;

	scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock)
		list_splice_init(&registered->bound_pending, &pending);
	if (list_empty(&pending))
		return false;
	entry_err = macho_workq_validate_entry(registered);
	while (!fatal_signal_pending(current)) {
		struct macho_workq *queue __free(macho_bound_queue) =
			macho_workloop_next(registered, &pending);
		struct macho_qos qos;
		long result;

		if (!queue)
			break;
		{
			guard(mutex)(&queue->lock);
			if (queue->state != MACHO_WQ_IDLE || !queue->loop ||
			    !macho_workloop_request_ready(queue->loop, &qos))
				continue;
			if (entry_err) {
				retry |= macho_workloop_defer(queue);
				continue;
			}
			/* An event posted during the readiness check joins this reservation. */
			scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock) {
				list_del_init(&queue->dispatch_link);
				WRITE_ONCE(queue->state, MACHO_WQ_RUNNING);
			}
			if (macho_workloop_reuse(queue, &qos))
				continue;
		}
		result = macho_workq_spawn(registered, queue, &qos, qos.bucket);
		if (result)
			retry |= macho_workloop_defer(queue);
	}
	if (!list_empty(&pending)) {
		guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
		list_splice_init(&pending, &registered->bound_pending);
	}
	return retry;
}

/* The caller has resolved any existing note under queue->lock. */
static int macho_workloop_add(struct macho_workloop *loop, const struct macho_kevent *event,
			      const struct macho_qos *qos, bool *ready_out)
{
	struct macho_workloop_watch *watch;
	bool proc = event->filter == DARWIN_EVFILT_PROC;
	unsigned long flags;
	int err;

	lockdep_assert_held(&loop->queue->lock);
	/* Guard the count representation without imposing a watch quota. */
	if (proc && loop->proc_count == UINT_MAX)
		return -ENOMEM;
	/* Anonymous queues share these allocated notes across all XPC peers. */
	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch)
		return -ENOMEM;
	INIT_LIST_HEAD(&watch->ready_link);
	INIT_HLIST_NODE(&watch->hash_node);
	watch->loop = loop;
	watch->event = *event;
	watch->qos = *qos;
	refcount_set(&watch->refs, 1);
	watch->enabled = event->filter == MACHO_EVFILT_MEMORYSTATUS ||
			 !(event->flags & DARWIN_EV_DISABLE);
	watch->active = !watch->enabled;
	init_waitqueue_func_entry(&watch->wait, macho_workloop_notify);

	if (event->filter == DARWIN_EVFILT_VNODE) {
		watch->vnode = macho_vnode_attach(event->ident, event->fflags, &watch->wait);
		err = PTR_ERR_OR_ZERO(watch->vnode);
	} else if (event->filter == MACHO_EVFILT_FS) {
		watch->fs = macho_fs_watch_attach(event, &watch->wait);
		watch->event.flags |= DARWIN_EV_CLEAR;
		watch->event.data = 0;
		err = PTR_ERR_OR_ZERO(watch->fs);
	} else if (proc) {
		watch->proc = macho_proc_attach(event, &watch->wait);
		err = PTR_ERR_OR_ZERO(watch->proc);
	} else if (macho_is_io_filter(event->filter)) {
		watch->read = macho_read_attach(event, &watch->wait);
		err = PTR_ERR_OR_ZERO(watch->read);
	} else if (event->filter == DARWIN_EVFILT_SIGNAL) {
		watch->signal = macho_signal_watch_attach(event->ident, &watch->wait);
		watch->event.flags |= DARWIN_EV_CLEAR;
		watch->event.fflags = 0;
		err = PTR_ERR_OR_ZERO(watch->signal);
	} else if (event->filter == MACHO_EVFILT_MEMORYSTATUS) {
		watch->pressure = macho_pressure_note_attach(current->mm, event,
							     macho_workloop_pressure_notify, watch);
		err = PTR_ERR_OR_ZERO(watch->pressure);
	} else {
		watch->endpoint = macho_kevent_attach(event->ident, &watch->wait);
		err = PTR_ERR_OR_ZERO(watch->endpoint);
	}
	if (err) {
		kfree(watch);
		return err;
	}
	list_add_tail(&watch->link, &loop->watches);
	hash_add(loop->watch_hash, &watch->hash_node,
		 macho_workloop_watch_key(watch->event.filter, watch->event.ident));
	if (proc)
		loop->proc_count++;
	else
		loop->watch_count++;
	/* XNU retains overcommit on the named workloop after registration. */
	if (loop->id && (event->qos & DARWIN_PRIORITY_OVERCOMMIT))
		WRITE_ONCE(loop->overcommit, true);
	if (watch->enabled && macho_workloop_watch_is_ready(watch))
		macho_workloop_mark_watch_ready(watch, false);
	if (ready_out) {
		raw_spin_lock_irqsave(&loop->ready_lock, flags);
		*ready_out = watch->enabled && watch->active;
		raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
	}
	return 0;
}

static bool macho_workloop_delete(const struct macho_kevent *event)
{
	u16 modifiers = DARWIN_EV_DISPATCH | DARWIN_EV_ENABLE | DARWIN_EV_DISABLE |
			DARWIN_EV_CLEAR | DARWIN_EV_RECEIPT | DARWIN_EV_ONESHOT;

	if ((event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return false;
	return (event->flags & ~modifiers) == (DARWIN_EV_DELETE | DARWIN_EV_UDATA_SPECIFIC);
}

static bool macho_workloop_mach_control(const struct macho_kevent *event)
{
	const u16 required = DARWIN_EV_UDATA_SPECIFIC;
	const u16 allowed = required | DARWIN_EV_DISPATCH | DARWIN_EV_ENABLE | DARWIN_EV_DISABLE |
			    DARWIN_EV_CLEAR | DARWIN_EV_ONESHOT | DARWIN_EV_RECEIPT;
	u16 flags = event->flags;

	if ((flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return false;
	return (flags & required) == required && !(flags & ~allowed) &&
	       (flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE));
}

static bool macho_workloop_mach_add(u16 flags)
{
	const u16 required = DARWIN_EV_ADD | DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC;
	const u16 allowed = required | DARWIN_EV_ENABLE | DARWIN_EV_DISABLE |
			    DARWIN_EV_CLEAR | DARWIN_EV_ONESHOT | DARWIN_EV_VANISHED |
			    DARWIN_EV_RECEIPT;

	if ((flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return false;
	return (flags & required) == required && !(flags & ~allowed);
}

static bool macho_workloop_note_control(const struct macho_kevent *event)
{
	u16 allowed = DARWIN_EV_UDATA_SPECIFIC | DARWIN_EV_DISPATCH |
		      DARWIN_EV_ENABLE | DARWIN_EV_DISABLE | DARWIN_EV_DELETE |
		      DARWIN_EV_CLEAR | DARWIN_EV_RECEIPT | DARWIN_EV_ONESHOT;

	if ((event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return false;
	return !(event->flags & ~allowed) &&
	       (event->flags & DARWIN_EV_UDATA_SPECIFIC) &&
	       (event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE | DARWIN_EV_DELETE));
}

static int macho_workloop_read_validate(const struct macho_kevent *event)
{
	const u16 specific = DARWIN_EV_UDATA_SPECIFIC;
	const u16 add = DARWIN_EV_WORKLOOP_ADD & ~DARWIN_EV_ENABLE;
	const u16 control = DARWIN_EV_ENABLE | DARWIN_EV_DISABLE | DARWIN_EV_DELETE;
	u16 flags = event->flags & ~(DARWIN_EV_RECEIPT | 0x3000U /* EV_POLL | EV_OOBAND */);
	u32 fflags_mask = event->filter == MACHO_EVFILT_SOCK ?
			  MACHO_EVFILT_SOCK_ALL_MASK : MACHO_NOTE_LOWAT;

	if ((event->fflags & ~fflags_mask) ||
	    (event->filter != MACHO_EVFILT_SOCK &&
	     !(event->fflags & MACHO_NOTE_LOWAT) && event->data) ||
	    (flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return -EINVAL;
	if (flags & DARWIN_EV_ADD) {
		if ((flags & add) != add ||
		    (flags & ~(add | DARWIN_EV_ENABLE | DARWIN_EV_DISABLE |
			       DARWIN_EV_ONESHOT | DARWIN_EV_CLEAR)))
			return -EOPNOTSUPP;
	} else if (!(flags & specific) || !(flags & control) ||
		   (flags & ~(specific | DARWIN_EV_DISPATCH | DARWIN_EV_CLEAR | control))) {
		return -EOPNOTSUPP;
	}
	return 0;
}

/* The caller holds queue->lock on entry and return. */
static int macho_workloop_update_watch(struct macho_workq *queue, const struct macho_kevent *event,
				       const struct macho_qos *new_qos, bool allow_direct)
{
	struct macho_workloop *loop;
	struct macho_workloop_watch *watch;
	u16 deletion = DARWIN_EV_ADD | DARWIN_EV_DELETE;
	bool pressure_delete = queue->bound_owner && event->filter == MACHO_EVFILT_MEMORYSTATUS &&
		(event->flags & deletion) == deletion;
	DEFINE_WAIT(wait);

	/* Serialize updates with a Mach receive that is already in progress. */
	while ((loop = queue->loop) && loop->processing_watch) {
		prepare_to_wait(&queue->requests, &wait, TASK_UNINTERRUPTIBLE);
		mutex_unlock(&queue->lock);
		schedule();
		finish_wait(&queue->requests, &wait);
		mutex_lock(&queue->lock);
	}
	if (!loop)
		return pressure_delete && queue->loop_registered ? 0 : -ENOENT;
	if (queue->loop_starting)
		return -EAGAIN;
	if (queue->bound_owner && queue->teardown_failed && !(event->flags & DARWIN_EV_DELETE))
		return -EIO;
	watch = macho_workloop_find(loop, event);
	if (!watch)
		return pressure_delete ? 0 : -ENOENT;
	if (watch->pressure) {
		bool ready;
		int result = macho_pressure_note_change(watch->pressure, event, &ready);

		if (result == MACHO_PRESSURE_NOTE_DROP) {
			macho_workloop_unlink(watch);
			return 0;
		}
		if (ready)
			macho_workloop_mark_watch_ready(watch, true);
		return result;
	}

	if (((watch->vnode || watch->fs || watch->proc || watch->read || watch->signal) &&
	     (event->flags & DARWIN_EV_DELETE)) ||
	    macho_workloop_delete(event)) {
		/* EV_ENABLE makes deleting a disabled EV_DISPATCH2 note immediate. */
		if (!watch->enabled && !(event->flags & DARWIN_EV_ENABLE)) {
			watch->deleting = true;
			return -EINPROGRESS;
		}
		macho_workloop_unlink(watch);
		return 0;
	}

	{
		bool mark_active = false, need_wake = false;
		bool new_enabled = watch->enabled;
		unsigned long flags;

		if (watch->vnode || watch->fs || watch->proc || watch->read || watch->signal) {
			if (event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
				new_enabled = !!(event->flags & DARWIN_EV_ENABLE);
			if (!watch->deleting) {
				if (watch->read) {
					macho_read_touch(watch->read, event);
					watch->event.fflags = event->fflags;
					watch->event.data = event->data;
					if (new_enabled) {
						raw_spin_lock_irqsave(&loop->ready_lock, flags);
						watch->active = false;
						raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
						mark_active = macho_read_poll(watch->read,
									      &watch->event,
									      NULL) != 0;
					}
				} else if (watch->vnode) {
					int err = macho_vnode_set_notes(watch->vnode, event->fflags);

					if (err)
						return err;
					watch->event.fflags = event->fflags;
					if (event->flags & DARWIN_EV_CLEAR)
						macho_vnode_clear(watch->vnode);
					mark_active = macho_vnode_ready(watch->vnode) ||
						      macho_vnode_closed(watch->vnode);
				} else if (watch->fs) {
					u32 cleared;

					macho_fs_watch_set_notes(watch->fs, event->fflags);
					watch->event.fflags = event->fflags;
					if (event->flags & DARWIN_EV_CLEAR)
						macho_fs_watch_take(watch->fs, &cleared);
					mark_active = macho_fs_watch_ready(watch->fs);
				} else if (watch->proc) {
					int err = macho_proc_set_notes(watch->proc, event->fflags);

					if (err)
						return err;
					mark_active = macho_proc_ready(watch->proc);
				} else {
					mark_active = macho_signal_watch_ready(watch->signal);
				}
				if (new_qos) {
					watch->event.qos = event->qos;
					watch->qos = *new_qos;
					if (event->qos & DARWIN_PRIORITY_OVERCOMMIT)
						WRITE_ONCE(loop->overcommit, true);
				}
			}
		} else {
			if (event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
				new_enabled = !!(event->flags & DARWIN_EV_ENABLE);
			if (!watch->deleting) {
				u32 changed = event->fflags ^ watch->event.fflags;

				if (changed & (MACHO_KEVENT_RECEIVE | MACHO_KEVENT_SYNC_PEEK))
					return -EINVAL;
				if (changed & ~DARWIN_WORKLOOP_RECEIVE_OPTIONS)
					return -EOPNOTSUPP;
				watch->event.fflags = event->fflags;
				if (event->flags & DARWIN_EV_ENABLE)
					macho_sync_ipc_unstash(&watch->sync_ipc_stash);
				if (new_enabled && !watch->active)
					mark_active = macho_workloop_mach_ready(watch, NULL) != 0;
			}
		}

		raw_spin_lock_irqsave(&loop->ready_lock, flags);
		if (mark_active)
			watch->active = true;
		watch->enabled = new_enabled;
		if (!new_enabled) {
			list_del_init(&watch->ready_link);
		} else if (watch->deleting || watch->active) {
			if (list_empty(&watch->ready_link))
				list_add_tail(&watch->ready_link, &loop->ready_watches);
			need_wake = true;
		}
		raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
		if (need_wake)
			macho_workloop_wake_locked(loop, allow_direct);
	}
	return 0;
}

static int macho_workq_direct_change(const struct macho_kevent *event)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	const u16 required = DARWIN_EV_UDATA_SPECIFIC | DARWIN_EV_DISPATCH;
	const u16 control = DARWIN_EV_ENABLE | DARWIN_EV_DISABLE | DARWIN_EV_DELETE;
	struct macho_workloop *loop, *free_loop = NULL;
	struct macho_workloop_watch *watch;
	struct macho_workq *queue;
	const struct macho_qos qos = {};
	u16 flags = event->flags;
	bool add = flags & DARWIN_EV_ADD;
	u16 allowed = required | control | DARWIN_EV_ADD | DARWIN_EV_CLEAR |
		      DARWIN_EV_ONESHOT | DARWIN_EV_RECEIPT |
		      (add ? DARWIN_EV_VANISHED : 0);
	bool vnode = event->filter == DARWIN_EVFILT_VNODE;
	bool signal = event->filter == DARWIN_EVFILT_SIGNAL;
	bool pressure = event->filter == MACHO_EVFILT_MEMORYSTATUS;
	bool ready = false;
	int err;

	if (!registered)
		return -EINVAL;
	if (pressure) {
		add = add && !(flags & DARWIN_EV_DELETE);
	} else {
		if (vnode && event->ident > INT_MAX)
			return -EBADF;
		if ((!vnode && (!event->ident || event->ident > INT_MAX)) ||
		    (flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
		    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
			return -EINVAL;
		if ((flags & required) != required || (flags & ~allowed) ||
		    (add ? flags & DARWIN_EV_DELETE : !(flags & control)) ||
		    event->xflags || (!signal && event->data) ||
		    memchr_inv(event->ext, 0, sizeof(event->ext)))
			return -EOPNOTSUPP;
	}

	/* The anonymous queue's event manager already drains direct notes. */
	queue = &registered->manager;
	mutex_lock(&queue->lock);
	if (!queue->open || queue->loop_starting || queue->user_starting ||
	    (queue->state != MACHO_WQ_IDLE &&
	     (queue->state != MACHO_WQ_RUNNING || !queue->port))) {
		err = queue->open ? -EAGAIN : -EINVAL;
		goto unlock;
	}
	loop = queue->loop;
	if (!add || (loop && macho_workloop_find(loop, event))) {
		err = macho_workloop_update_watch(queue, event, NULL, false);
		goto unlock;
	}
	if (!loop) {
		loop = macho_workloop_alloc(queue, true);
		if (!loop) {
			err = -ENOMEM;
			goto unlock;
		}
		free_loop = loop;
	}
	err = macho_workloop_add(loop, event, &qos, &ready);
	if (err)
		goto unlock;
	queue->loop = loop;
	if (queue->state == MACHO_WQ_IDLE) {
		queue->loop_starting = true;
		WRITE_ONCE(queue->user_starting, true);
		queue->state = MACHO_WQ_RUNNING;
		mutex_unlock(&queue->lock);
		err = macho_manager_start(registered, queue);
		mutex_lock(&queue->lock);
		queue->loop_starting = false;
		WRITE_ONCE(queue->user_starting, false);
		if (!err && !queue->port)
			err = -EAGAIN;
		if (err) {
			if (free_loop) {
				queue->loop = NULL;
			} else {
				watch = macho_workloop_find(loop, event);
				macho_workloop_unlink(watch);
			}
			macho_workloop_wake(loop);
			goto unlock;
		}
		ready = true;
	}
	free_loop = NULL;
	if (ready)
		macho_workloop_wake(loop);
unlock:
	mutex_unlock(&queue->lock);
	macho_workloop_free(free_loop);
	return err;
}

static int macho_workq_machport_change(const struct macho_kevent *event)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workq *queue;
	struct macho_workloop *loop;
	struct macho_qos qos = {};
	int err;
	bool manager = (u32)event->qos == DARWIN_WORKQ_MANAGER_QOS;
	bool add = macho_workloop_mach_add(event->flags);

	if (!registered || !event->ident || event->ident > U32_MAX ||
	    (event->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
	    (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE))
		return -EINVAL;
	if (event->xflags || event->data || memchr_inv(event->ext, 0, sizeof(event->ext)))
		return -EOPNOTSUPP;
	if (!add && !macho_workloop_delete(event) && !macho_workloop_mach_control(event))
		return -EOPNOTSUPP;

	/* Both worker classes share one kqueue. A repeated EV_ADD touches the
	 * original note even when the caller omits or changes the priority.
	 * Only a new attachment selects a worker class and decodes its QoS.
	 */
	guard(mutex)(&registered->mach_route_lock);
	if (!add) {
		queue = manager ? &registered->manager : &registered->mach_events;
		scoped_guard(mutex, &queue->lock) {
			err = macho_workloop_update_watch(queue, event, NULL, false);
			if (err != -ENOENT)
				return err;
		}
		queue = manager ? &registered->mach_events : &registered->manager;
		guard(mutex)(&queue->lock);
		return macho_workloop_update_watch(queue, event, NULL, false);
	}
	queue = manager ? &registered->mach_events : &registered->manager;
	scoped_guard(mutex, &queue->lock) {
		if (queue->loop && macho_workloop_find(queue->loop, event))
			return macho_workloop_update_watch(queue, event, NULL, false);
	}
	queue = manager ? &registered->manager : &registered->mach_events;
	mutex_lock(&queue->lock);
	loop = queue->loop;
	if (!queue->open || queue->loop_starting || (manager && queue->user_starting)) {
		err = queue->open ? -EAGAIN : -EINVAL;
		goto unlock;
	}
	if (loop && macho_workloop_find(loop, event)) {
		err = macho_workloop_update_watch(queue, event, NULL, false);
		goto unlock;
	}
	/* A dispatch MACH_RECV source watches readiness without receiving. */
	if (event->fflags &&
	    (event->fflags & ~DARWIN_WORKLOOP_RECEIVE_OPTIONS) != DARWIN_WORKLOOP_RECEIVE) {
		err = -EOPNOTSUPP;
		goto unlock;
	}
	if (!manager) {
		u32 qos_flags = (u32)event->qos & ~DARWIN_WORKLOOP_QOS_BITS;

		/* libdispatch encodes these independent priority flags on replies. */
		if (qos_flags & ~(DARWIN_PRIORITY_OVERCOMMIT | DARWIN_PRIORITY_FALLBACK)) {
			err = -EOPNOTSUPP;
			goto unlock;
		}
		err = macho_sched_decode_qos(event->qos & DARWIN_WORKLOOP_QOS_BITS, &qos);
		if (err)
			goto unlock;
	}
	if (manager && queue->state != MACHO_WQ_IDLE &&
	    (queue->state != MACHO_WQ_RUNNING || !queue->port)) {
		err = -EAGAIN;
		goto unlock;
	}
	if (loop) {
		bool ready = false;

		err = macho_workloop_add(loop, event, &qos, &ready);
		if (!err && ready)
			macho_workloop_wake(loop);
		goto unlock;
	}
	if (!manager && queue->state != MACHO_WQ_IDLE) {
		err = -EAGAIN;
		goto unlock;
	}
	loop = macho_workloop_alloc(queue, manager);
	if (!loop) {
		err = -ENOMEM;
		goto unlock;
	}
	{
		bool ready = false;

		err = macho_workloop_add(loop, event, &qos, &ready);
		if (err) {
			macho_workloop_free(loop);
			goto unlock;
		}

		queue->loop = loop;
		if (manager && queue->state == MACHO_WQ_RUNNING) {
			if (ready)
				macho_workloop_wake(loop);
			goto unlock;
		}
	}
	queue->loop_starting = true;
	if (manager) {
		WRITE_ONCE(queue->user_starting, true);
		queue->state = MACHO_WQ_RUNNING;
	}
	mutex_unlock(&queue->lock);
	err = manager ? macho_manager_start(registered, queue) :
			macho_workq_request(registered, queue, &qos, 0);
	mutex_lock(&queue->lock);
	queue->loop_starting = false;
	if (manager)
		WRITE_ONCE(queue->user_starting, false);
	if (!err && !queue->port)
		err = -EAGAIN;
	if (err)
		queue->loop = NULL;
	else
		macho_workloop_wake(loop);
	mutex_unlock(&queue->lock);
	if (err)
		macho_workloop_free(loop);
	return err;

unlock:
	mutex_unlock(&queue->lock);
	return err;
}

static int macho_workloop_error(int result)
{
	switch (result) {
	case -EPERM:
		return 1;
	case -EINTR:
		return 4;
	case -EEXIST:
		return 17;
	case -EXDEV:
		return 18;
	case -ENOSPC:
		return 28;
	case -ERANGE:
		return 34;
	case -ESTALE:
		return 70;
	case -EOWNERDEAD:
		return 105;
	case -EFAULT:
		return 14;
	case -EIO:
		return 5;
	case -EDEADLK:
		return 11;
	case -ENOMEM:
		return 12;
	case -EBADF:
		return 9;
	case -EACCES:
		return 13;
	case -ENOENT:
		return 2;
	case -ESRCH:
		return 3;
	case -EBUSY:
		return 16;
	case -EAGAIN:
		return 35;
	case -EINPROGRESS:
		return 36;
	case -ENOTSUPP:
		return 45;
	case -EOPNOTSUPP:
		return 102;
	default:
		return 22;
	}
}

static bool macho_workloop_owner_live(u32 port)
{
	struct pid *pid = macho_thread_find(current->mm, port);
	struct task_struct *task = get_pid_task(pid, PIDTYPE_PID);
	bool live = false;

	put_pid(pid);
	if (task) {
		/* Once owner_exit has run, the exiting thread cannot rebind. */
		live = READ_ONCE(task->mm) == current->mm &&
		       !(READ_ONCE(task->flags) & PF_EXITING);
		put_task_struct(task);
	}
	return live;
}

/*
 * Compare the dispatch queue state at registration time under the queue lock.
 * Return one for ignored changes, which must not publish a new loop.
 */
static int macho_workloop_update_owner(struct macho_workloop *loop,
				       struct macho_kevent *change)
{
	u64 expected = change->ext[3], observed = 0;
	u32 owner = loop->owner_port;
	bool stale = false;
	if (change->ext[1]) {
		if (!IS_ALIGNED(change->ext[1], sizeof(observed)) ||
		    get_user(observed, (u64 __user *)u64_to_user_ptr(change->ext[1])))
			return -EFAULT;
		change->ext[3] = observed;
		stale = (observed ^ expected) & change->ext[2];
	}
	if (!stale && (change->fflags & DARWIN_WL_DISCOVER_OWNER)) {
		u32 name = (u32)observed & ~3U;

		if (!change->ext[1])
			return -EINVAL;
		if (name && !macho_workloop_owner_live(name | 3U))
			return -EOWNERDEAD;
		owner = name ? name | 3U : 0;
	}
	if ((change->fflags & DARWIN_WL_END_OWNERSHIP) &&
	    owner == darwin_task_ro(current)->thread_port)
		owner = 0;
	if (loop->owner_port != owner) {
		loop->owner_port = owner;
		macho_workloop_wake_locked(loop, false);
	}
	return stale ? (change->fflags & DARWIN_WL_IGNORE_STALE ? 1 : -ESTALE) : 0;
}

static int macho_workloop_request_change(struct macho_workloop *loop,
					 struct macho_kevent *change)
{
	bool attached = loop->async_event.filter;
	bool drop = change->flags & DARWIN_EV_DELETE;
	bool update = change->fflags & DARWIN_WL_UPDATE_QOS;
	struct macho_qos qos;
	u32 priority = change->qos;
	int error;

	/* EV_ADD|EV_DELETE is a soft delete of an absent workloop request. */
	if (drop && !attached)
		return change->flags & DARWIN_EV_ADD ? 1 : -ENOENT;
	if (drop && (update || (change->fflags & DARWIN_WL_DISCOVER_OWNER)))
		return -EINVAL;
	if (!drop && (!attached || update)) {
		u8 tier = macho_pthread_qos_class(priority);

		if (!tier)
			return -ERANGE;
		if (!attached && !(change->flags & DARWIN_EV_ADD))
			return -ENOENT;
		/* _pthread_priority_normalize retains the class and resets
		 * out-of-range relative priorities to zero.
		 */
		priority &= DARWIN_PRIORITY_OVERCOMMIT | DARWIN_PRIORITY_FALLBACK |
			    GENMASK(21, 0);
		if ((u8)priority < 0xf0)
			priority |= 0xff;
		error = macho_sched_decode_qos((tier << 8) | (u8)priority, &qos);
		if (error)
			return error;
	}
	error = macho_workloop_update_owner(loop, change);
	if (error)
		return error;
	if (drop) {
		loop->async_event.filter = 0;
		loop->async_pending = false;
	} else {
		/* A successful touch reactivates the request. Only an explicit
		 * NOTE_WL_UPDATE_QOS replaces its registered priority.
		 */
		if (!attached) {
			if (priority & DARWIN_PRIORITY_OVERCOMMIT)
				WRITE_ONCE(loop->overcommit, true);
			loop->async_event = *change;
			loop->async_event.flags |= DARWIN_EV_CLEAR;
		} else {
			loop->async_event.udata = change->udata;
			loop->async_event.fflags = change->fflags;
			memcpy(loop->async_event.ext, change->ext, sizeof(change->ext));
		}
		if (!attached || update) {
			loop->async_event.qos = priority;
			loop->async_qos = qos;
		}
		loop->async_pending = true;
	}
	return 0;
}

static struct macho_workloop_sync *macho_workloop_sync_find(struct macho_workloop *loop,
							    u64 ident)
{
	struct macho_workloop_sync *note;

	list_for_each_entry(note, &loop->sync_notes, link)
		if (note->ident == ident)
			return note;
	return NULL;
}

/* A workloop may retain its notes and owner after the explicit reference ends. */
static bool macho_workloop_empty(struct macho_workloop *loop)
{
	if (loop->async_event.filter || loop->async_pending || loop->processing_watch ||
	    loop->owner_port ||
	    !list_empty(&loop->watches) || !list_empty(&loop->sync_notes))
		return false;
	if (loop->timers && !list_empty(&loop->timers->entries))
		return false;
	return true;
}

/* The registry owns the last reference only after every syscall has left. */
static void macho_bound_queue_reap_locked(struct macho_workq *queue)
{
	struct macho_pthread *registered = queue->bound_owner;
	struct macho_workloop *loop;

	lockdep_assert_held(&registered->bound_lock);
	{
		guard(mutex)(&queue->lock);
		if (refcount_read(&queue->bound_refs) != 1 || queue->state != MACHO_WQ_IDLE ||
		    queue->servicer || queue->loop_registered ||
		    (queue->loop && !macho_workloop_empty(queue->loop)))
			return;
		scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock) {
			/* The creator can take a reference independently of bound_lock. */
			if (refcount_read(&queue->bound_refs) != 1)
				return;
			queue->bound_closed = true;
			list_del_init(&queue->dispatch_link);
		}
		loop = queue->loop;
		queue->loop = NULL;
		xa_erase(&registered->bound_queues, queue->bound_id);
		registered->bound_count--;
	}
	macho_workloop_free(loop);
	kfree(queue);
}

static void macho_bound_queue_put(struct macho_workq *queue)
{
	struct macho_pthread *registered = queue->bound_owner;

	if (!registered)
		return;
	guard(mutex)(&registered->bound_lock);
	refcount_dec(&queue->bound_refs);
	macho_bound_queue_reap_locked(queue);
}

long macho_kqueue_workloop_ctl(unsigned long command, const void __user *arg, size_t size)
{
	const u32 sched_flags = DARWIN_KQ_WORKLOOP_SCHED_PRI | DARWIN_KQ_WORKLOOP_SCHED_POL |
				DARWIN_KQ_WORKLOOP_CPU_PERCENT | DARWIN_KQ_WORKLOOP_WORK_INTERVAL;
	const u32 unsupported = DARWIN_KQ_WORKLOOP_BOUND_THREAD;
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workloop_params params = {};
	struct macho_workq *queue __free(macho_bound_queue) = NULL;
	bool create = command == DARWIN_KQ_WORKLOOP_CREATE;
	int result = 0;

	if (!registered || (!create && command != DARWIN_KQ_WORKLOOP_DESTROY) ||
	    size < offsetofend(struct macho_workloop_params, id) || size > INT_MAX)
		return -EINVAL;
	if (copy_from_user(&params, arg, min(size, sizeof(params))))
		return -EFAULT;
	if (params.version != size || !params.id || params.id == U64_MAX)
		return -EINVAL;
	if (create) {
		if (!params.flags || (params.flags & ~(sched_flags | unsupported)))
			return -EINVAL;
		if ((params.flags & DARWIN_KQ_WORKLOOP_SCHED_PRI) &&
		    (size < offsetofend(struct macho_workloop_params, sched_pri) ||
		     params.sched_pri < 1 || params.sched_pri > DARWIN_KQ_WORKLOOP_MAX_USER_PRI))
			return -EINVAL;
		if ((params.flags & DARWIN_KQ_WORKLOOP_SCHED_POL) &&
		    (size < offsetofend(struct macho_workloop_params, sched_pol) ||
		     (params.sched_pol != MACHO_SCHED_TIMESHARE &&
		      params.sched_pol != MACHO_SCHED_ROUND_ROBIN && params.sched_pol != MACHO_SCHED_FIFO)))
			return -EINVAL;
		if ((params.flags & DARWIN_KQ_WORKLOOP_CPU_PERCENT) &&
		    (size < offsetofend(struct macho_workloop_params, cpu_refillms) ||
		     params.cpu_percent < 1 || params.cpu_percent > 100 ||
		     params.cpu_refillms < 1 || params.cpu_refillms > 0x00ffffff))
			return -EINVAL;
		if ((params.flags & DARWIN_KQ_WORKLOOP_WORK_INTERVAL) &&
		    (size < sizeof(params) || !params.work_interval || params.work_interval == U32_MAX ||
		     !macho_work_interval_port_valid(params.work_interval)))
			return -EINVAL;
		if (params.flags & unsupported)
			return -ENOTSUPP;
	}

	queue = macho_bound_queue(registered, params.id, create);
	if (IS_ERR(queue))
		return PTR_ERR(queue);
	mutex_lock(&queue->lock);

	if (create) {
		if (queue->teardown_failed) {
			result = -EIO;
		} else if (queue->loop || queue->loop_registered) {
			result = -EEXIST;
		} else if (queue->state != MACHO_WQ_IDLE) {
			result = -EBUSY;
		} else {
			/* Worker scheduling continues to follow the kevent QoS. */
			queue->loop = macho_workloop_alloc(queue, false);
			if (queue->loop)
				queue->loop_registered = true;
			else
				result = -ENOMEM;
		}
	} else if (!queue->loop_registered) {
		result = queue->loop ? -EINVAL : -ENOENT;
	} else {
		queue->loop_registered = false;
		if (queue->loop) {
			WRITE_ONCE(queue->loop->ctl_released, true);
			macho_workloop_wake_locked(queue->loop, false);
		}
	}
	mutex_unlock(&queue->lock);
	return result;
}

static int macho_workloop_sync_ipc_update(struct macho_kevent *change,
					  struct macho_workloop_sync *new_note)
{
	struct macho_endpoint *endpoint;
	u64 expected = change->ext[3], observed;

	if (change->ext[1]) {
		if (!IS_ALIGNED(change->ext[1], sizeof(observed)))
			return -EINVAL;
		if (get_user(observed, (u64 __user *)u64_to_user_ptr(change->ext[1])))
			return -EFAULT;
		change->ext[3] = observed;
		if ((observed ^ expected) & change->ext[2])
			return change->fflags & DARWIN_WL_IGNORE_STALE ? 1 : -ESTALE;
	}
	if (new_note) {
		endpoint = macho_sync_ipc_attach((u32)change->ident, new_note);
		if (IS_ERR(endpoint))
			return PTR_ERR(endpoint);
		new_note->ipc_port = endpoint;
	}
	return 0;
}

static int macho_workloop_sync_change(struct macho_pthread *registered, u64 id, u32 flags,
				      struct macho_kevent *change, bool can_wait)
{
	struct macho_workloop_sync *note, *new_note = NULL;
	const u32 allowed = DARWIN_WL_SYNC_WAIT | DARWIN_WL_SYNC_WAKE |
			    DARWIN_WL_END_OWNERSHIP | DARWIN_WL_DISCOVER_OWNER |
			    DARWIN_WL_IGNORE_STALE;
	bool waiting = change->fflags & DARWIN_WL_SYNC_WAIT;
	bool wake = change->fflags & DARWIN_WL_SYNC_WAKE;
	bool ipc = change->fflags & DARWIN_WL_SYNC_IPC;
	bool drop = change->flags & DARWIN_EV_DELETE;
	bool add = change->flags & DARWIN_EV_ADD;
	struct macho_workq *queue __free(macho_bound_queue) = NULL;
	struct macho_workloop *loop, *new_loop = NULL;
	bool create = add && !drop && !(flags & DARWIN_KEVENT_MUST_EXIST);
	int result;

	if (ipc) {
		if (change->fflags & ~(DARWIN_WL_SYNC_IPC | DARWIN_WL_END_OWNERSHIP |
				       DARWIN_WL_IGNORE_STALE))
			return -EINVAL;
	} else if (waiting == wake || change->ident == id || (change->fflags & ~allowed)) {
		return -EINVAL;
	}
	if (change->ext[0] ||
	    (change->flags & ~(DARWIN_EV_ADD | DARWIN_EV_DELETE |
			       DARWIN_EV_DISABLE | DARWIN_EV_RECEIPT | DARWIN_EV_ENABLE)) ||
	    ((change->flags & DARWIN_EV_ENABLE) && !drop &&
	     !(ipc && (change->flags & DARWIN_EV_DISABLE))) ||
	    (waiting && (change->fflags & DARWIN_WL_END_OWNERSHIP)) ||
	    (drop && (change->fflags & DARWIN_WL_DISCOVER_OWNER)))
		return -EINVAL;
	if (waiting && !drop && !can_wait)
		return -ENOTSUPP;

	queue = macho_bound_queue(registered, id, create);
	if (IS_ERR(queue)) {
		if (ipc && drop && add && !(flags & DARWIN_KEVENT_MUST_EXIST) &&
		    PTR_ERR(queue) == -ENOENT)
			return 0;
		return PTR_ERR(queue);
	}
	/*
	 * A sync note can be the first registration, with a userspace owner
	 * but no worker to drain the workloop.
	 */
	mutex_lock(&queue->lock);
	/* Allow removals and wakeups of a preexisting synchronous waiter. */
	if (queue->teardown_failed && !drop && (add || waiting)) {
		result = -EIO;
		goto unlock;
	}
	loop = queue->loop;
	if (!loop) {
		if (!create && !(queue->loop_registered && add && !drop)) {
			result = ipc && drop && add && !(flags & DARWIN_KEVENT_MUST_EXIST) ?
				 0 : -ENOENT;
			goto unlock;
		}
		loop = new_loop = macho_workloop_alloc(queue, false);
		if (!loop) {
			result = -ENOMEM;
			goto unlock;
		}
	}
	if (loop->async_event.filter && loop->async_event.ident == change->ident) {
		result = -EINVAL;
		goto unlock;
	}
	note = macho_workloop_sync_find(loop, change->ident);
	if (note && (!!note->ipc_port != ipc)) {
		result = -EINVAL;
		goto unlock;
	}
	if (!note) {
		if (drop || !add) {
			result = drop && add ? 0 : -ENOENT;
			goto unlock;
		}
		if (!(change->flags & DARWIN_EV_DISABLE)) {
			result = -EINVAL;
			goto unlock;
		}
		new_note = kzalloc_obj(*new_note, GFP_KERNEL_ACCOUNT);
		if (!new_note) {
			result = -ENOMEM;
			goto unlock;
		}
		new_note->ident = change->ident;
		init_waitqueue_head(&new_note->wait);
		refcount_set(&new_note->refs, 1);
		note = new_note;
	}
	result = ipc ? macho_workloop_sync_ipc_update(change, new_note) :
		       macho_workloop_update_owner(loop, change);
	if (result) {
		kfree(new_note);
		if (result == 1)
			result = 0;
		goto unlock;
	}
	if (new_loop) {
		queue->loop = new_loop;
		new_loop = NULL;
		macho_workloop_wake_locked(loop, false);
	}
	if (new_note)
		list_add_tail(&new_note->link, &loop->sync_notes);
	if (!ipc && (drop || wake))
		macho_workloop_sync_wake(note, 0);
	if (drop) {
		list_del(&note->link);
		macho_workloop_sync_put(note);
		if (!queue->loop_registered)
			macho_workloop_wake_locked(loop, false);
	}
	if (ipc || drop || wake || READ_ONCE(note->done))
		goto unlock;
	if (note->thread && note->thread != task_pid(current)) {
		result = -EXDEV;
		goto unlock;
	}
	if (!note->thread)
		note->thread = get_task_pid(current, PIDTYPE_PID);
	refcount_inc(&note->refs);
	mutex_unlock(&queue->lock);

	scoped_guard(no_notify_signal) {
		/* Acquire the result published by macho_workloop_sync_wake(). */
		result = wait_event_interruptible(note->wait, smp_load_acquire(&note->done));
	}

	if (result)
		result = -EINTR;
	else
		result = note->result;
	macho_workloop_sync_put(note);
	return result;
unlock:
	mutex_unlock(&queue->lock);
	macho_workloop_free(new_loop);
	return result;
}

static int macho_workloop_timer_change(struct macho_pthread *registered, u64 id, u32 options,
				       const struct macho_kevent *change, bool allow_direct)
{
	const u16 allowed = DARWIN_EV_ADD | DARWIN_EV_DELETE | DARWIN_EV_ENABLE |
			    DARWIN_EV_DISABLE | DARWIN_EV_ONESHOT | DARWIN_EV_CLEAR |
			    DARWIN_EV_RECEIPT | DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC;
	struct macho_workq_timer_spec spec;
	struct macho_workq_timer *timer;
	struct macho_workq *queue __free(macho_bound_queue) = NULL;
	struct macho_workloop *loop;
	u16 flags = change->flags;
	bool add, soft_delete, is_new = false, have_qos = false;
	struct macho_qos qos = {};
	int ret;

	if (flags & ~allowed)
		return -EINVAL;
	soft_delete = (flags & (DARWIN_EV_ADD | DARWIN_EV_DELETE)) ==
		      (DARWIN_EV_ADD | DARWIN_EV_DELETE) &&
		      !(options & DARWIN_KEVENT_MUST_EXIST);
	if (flags & DARWIN_EV_DELETE)
		flags &= ~DARWIN_EV_ADD;
	if (flags & DARWIN_EV_DISABLE)
		flags &= ~DARWIN_EV_ENABLE;
	add = !!(flags & DARWIN_EV_ADD);

	if (add) {
		ret = macho_workq_timer_parse(change, &spec);
		if (ret)
			return ret;
		if (change->qos) {
			u32 qos_bits = (u32)change->qos & DARWIN_WORKLOOP_QOS_BITS;

			if (!macho_pthread_qos_class((u32)change->qos))
				return -ERANGE;
			ret = macho_sched_decode_qos(qos_bits, &qos);
			if (ret)
				return ret;
			have_qos = true;
		}
	}

	queue = macho_bound_queue(registered, id, add && !(options & DARWIN_KEVENT_MUST_EXIST));
	if (IS_ERR(queue)) {
		if (PTR_ERR(queue) == -ENOENT && soft_delete)
			return 0;
		return PTR_ERR(queue);
	}

	guard(mutex)(&queue->lock);
	if (add && queue->teardown_failed)
		return -EIO;
	loop = queue->loop;
	if (!loop) {
		if (!add || ((options & DARWIN_KEVENT_MUST_EXIST) && !queue->loop_registered))
			return soft_delete ? 0 : -ENOENT;
		if (!have_qos && !(flags & DARWIN_EV_DISABLE))
			return -ERANGE;
		loop = macho_workloop_alloc(queue, false);
		if (!loop)
			return -ENOMEM;
	}

	timer = macho_workq_timer_find(loop->timers, change);
	if (flags & DARWIN_EV_DELETE) {
		if (!timer)
			return soft_delete ? 0 : -ENOENT;
		macho_workq_timer_drop(timer);
		macho_workloop_wake_locked(loop, allow_direct);
		return 0;
	}
	if (!add) {
		if (!timer)
			return -ENOENT;
		if ((flags & DARWIN_EV_ENABLE) && !timer->qos.bucket)
			return -ERANGE;
		if (flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) {
			if (macho_workq_timer_set_enabled(timer, !!(flags & DARWIN_EV_ENABLE)))
				macho_workloop_wake_locked(loop, allow_direct);
		}
		return 0;
	}
	if (timer && ((timer->saved_fflags ^ change->fflags) & DARWIN_NOTE_ABSOLUTE))
		return -EINVAL;
	if (!timer && !have_qos && !(flags & DARWIN_EV_DISABLE)) {
		if (!queue->loop)
			macho_workloop_free(loop);
		return -ERANGE;
	}
	if (timer && !have_qos && !(flags & DARWIN_EV_DISABLE) && !timer->qos.bucket)
		return -ERANGE;
	if (!timer) {
		timer = macho_workq_timer_alloc(&loop->timers, NULL, loop);
		if (IS_ERR(timer)) {
			if (!queue->loop)
				macho_workloop_free(loop);
			return PTR_ERR(timer);
		}
		is_new = true;
	}
	queue->loop = loop;
	if (have_qos) {
		timer->qos = qos;
		if (change->qos & DARWIN_PRIORITY_OVERCOMMIT)
			WRITE_ONCE(loop->overcommit, true);
	}
	if (macho_workq_timer_arm(timer, change, &spec, flags, is_new))
		macho_workloop_wake_locked(loop, allow_direct);
	return 0;
}

static long macho_workloop_change(struct macho_pthread *registered, u64 id, u32 flags,
				  struct macho_kevent *change, bool can_wait, bool allow_direct)
{
	struct macho_workq *queue __free(macho_bound_queue) = NULL;
	struct macho_workloop *loop;
	bool new_loop, soft_delete;
	struct macho_qos qos;
	u32 qos_flags = (u32)change->qos & ~DARWIN_WORKLOOP_QOS_BITS;
	bool qos_valid = !qos_flags || qos_flags == DARWIN_WORKLOOP_QOS_LEGACY ||
		qos_flags == DARWIN_WORKLOOP_QOS_STOCK || qos_flags == DARWIN_PRIORITY_OVERCOMMIT ||
		qos_flags == DARWIN_PRIORITY_FALLBACK;
	bool async = change->filter == DARWIN_EVFILT_WORKLOOP;
	bool mach = change->filter == DARWIN_EVFILT_MACHPORT;
	bool vnode = change->filter == DARWIN_EVFILT_VNODE;
	bool fs = change->filter == MACHO_EVFILT_FS;
	bool proc = change->filter == DARWIN_EVFILT_PROC;
	bool read = macho_is_io_filter(change->filter);
	bool signal = change->filter == DARWIN_EVFILT_SIGNAL;
	bool pressure = change->filter == MACHO_EVFILT_MEMORYSTATUS;
	int result;

	if (change->filter == DARWIN_EVFILT_TIMER)
		return macho_workloop_timer_change(registered, id, flags, change, allow_direct);
	if (!pressure && (change->xflags || (!read && !signal && !fs && change->data)))
		return -EINVAL;
	if (async && (change->fflags & (DARWIN_WL_SYNC_WAIT | DARWIN_WL_SYNC_WAKE |
					DARWIN_WL_SYNC_IPC)))
		return macho_workloop_sync_change(registered, id, flags, change, can_wait);
	if (async) {
		const u32 modifiers = DARWIN_WL_THREAD_REQUEST | DARWIN_WL_UPDATE_QOS |
				      DARWIN_WL_END_OWNERSHIP | DARWIN_WL_DISCOVER_OWNER |
				      DARWIN_WL_IGNORE_STALE;

		if (change->ident != id)
			return -EINVAL;
		if (change->ext[0] ||
		    (change->fflags & ~modifiers) || !(change->fflags & DARWIN_WL_THREAD_REQUEST))
			return -EOPNOTSUPP;
		if (change->flags & ~(DARWIN_EV_ADD | DARWIN_EV_ENABLE | DARWIN_EV_DELETE |
				      DARWIN_EV_RECEIPT))
			return -EOPNOTSUPP;
	} else if (!pressure) {
		if ((vnode || read) && change->ident > INT_MAX)
			return -EBADF;
		if ((!vnode && !fs && !proc && !read && !signal &&
		     (change->filter != DARWIN_EVFILT_MACHPORT || !change->ident)) ||
		    ((proc || signal) && (!change->ident || change->ident > INT_MAX)) ||
		    ((change->flags & (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ==
		     (DARWIN_EV_ENABLE | DARWIN_EV_DISABLE)) ||
		    (!fs && change->ident > U32_MAX) ||
		    memchr_inv(change->ext, 0, sizeof(change->ext)))
			return -EINVAL;

		if (read) {
			result = macho_workloop_read_validate(change);
			if (result)
				return result;
		}
		if (read ? !(change->flags & DARWIN_EV_ADD) :
		    (vnode || fs || proc || signal) ? macho_workloop_note_control(change) :
		    (macho_workloop_delete(change) || macho_workloop_mach_control(change))) {
			queue = macho_bound_queue(registered, id, false);
			if (IS_ERR(queue))
				return PTR_ERR(queue);
			guard(mutex)(&queue->lock);
			return macho_workloop_update_watch(queue, change, NULL, allow_direct);
		}
		if (vnode || fs || proc || signal) {
			const u16 required = DARWIN_EV_ADD | DARWIN_EV_DISPATCH | DARWIN_EV_UDATA_SPECIFIC;
			u16 allowed = required | DARWIN_EV_ENABLE | DARWIN_EV_DISABLE |
				      DARWIN_EV_CLEAR | DARWIN_EV_ONESHOT | DARWIN_EV_RECEIPT |
				      DARWIN_EV_VANISHED;

			if ((change->flags & required) != required || (change->flags & ~allowed))
				return -EOPNOTSUPP;
		} else if (mach && !macho_workloop_mach_add(change->flags)) {
			return -EOPNOTSUPP;
		}
		if (!mach && !qos_valid)
			return -EOPNOTSUPP;
	}
	if (pressure && (!(change->flags & DARWIN_EV_ADD) || (change->flags & DARWIN_EV_DELETE))) {
		queue = macho_bound_queue(registered, id, false);
		if (IS_ERR(queue)) {
			if (PTR_ERR(queue) == -ENOENT && (change->flags & DARWIN_EV_ADD) &&
			    !(flags & DARWIN_KEVENT_MUST_EXIST))
				return 0;
			return PTR_ERR(queue);
		}
		guard(mutex)(&queue->lock);
		return macho_workloop_update_watch(queue, change, NULL, allow_direct);
	}
	if (pressure || async || mach)
		qos = (struct macho_qos){};
	else {
		result = macho_sched_decode_qos((u32)change->qos & DARWIN_WORKLOOP_QOS_BITS, &qos);
		if (result)
			return result;
	}
	queue = macho_bound_queue(registered, id, !(flags & DARWIN_KEVENT_MUST_EXIST) &&
				  !(change->flags & DARWIN_EV_DELETE));
	soft_delete = async && (change->flags & DARWIN_EV_ADD) &&
		      (change->flags & DARWIN_EV_DELETE) && !(flags & DARWIN_KEVENT_MUST_EXIST);
	if (IS_ERR(queue)) {
		if (PTR_ERR(queue) == -ENOENT && soft_delete)
			return 0;
		return PTR_ERR(queue);
	}
	mutex_lock(&queue->lock);
	if (queue->teardown_failed && !(change->flags & DARWIN_EV_DELETE)) {
		result = -EIO;
		goto unlock;
	}
	loop = queue->loop;
	new_loop = !loop;
	if (pressure || mach) {
		/* XNU kevent_register() calls f_touch for an existing Mach key.
		 * Keep its endpoint, registration flags and requested QoS intact.
		 */
		if (loop && macho_workloop_find(loop, change)) {
			result = macho_workloop_update_watch(queue, change, NULL, allow_direct);
			goto unlock;
		}
		if (!qos_valid || (mach && change->fflags && change->fflags != MACHO_KEVENT_SYNC_PEEK &&
				   (change->fflags & ~DARWIN_WORKLOOP_RECEIVE_OPTIONS) !=
				   DARWIN_WORKLOOP_RECEIVE)) {
			result = -EOPNOTSUPP;
			goto unlock;
		}
		result = macho_sched_decode_qos((u32)change->qos & DARWIN_WORKLOOP_QOS_BITS, &qos);
		if (result)
			goto unlock;
	}
	if (new_loop) {
		if ((change->flags & DARWIN_EV_DELETE) ||
		    ((flags & DARWIN_KEVENT_MUST_EXIST) && !queue->loop_registered)) {
			result = soft_delete ? 0 : -ENOENT;
			goto unlock;
		}
		loop = macho_workloop_alloc(queue, false);
		if (!loop) {
			result = -ENOMEM;
			goto unlock;
		}
	}
	if (!new_loop && (vnode || fs || proc || read || signal) && macho_workloop_find(loop, change)) {
		result = macho_workloop_update_watch(queue, change, &qos, allow_direct);
		goto unlock;
	}
	{
		bool need_wake = true;

		if (async)
			result = macho_workloop_request_change(loop, change);
		else
			result = macho_workloop_add(loop, change, &qos, &need_wake);
		if (!result) {
			queue->loop = loop;
			if (need_wake)
				macho_workloop_wake_locked(loop, allow_direct);
		} else if (new_loop) {
			macho_workloop_free(loop);
		}
	}
	if (result == 1)
		result = 0;

unlock:
	mutex_unlock(&queue->lock);
	return result;
}

static int macho_workloop_event(struct macho_workloop_watch *watch,
				 unsigned long buffer, u32 capacity, struct macho_kevent *event,
				 u16 *importance, bool *has_more)
{
	struct macho_sync_ipc_stash *stash = watch->loop->id ? &watch->sync_ipc_stash : NULL;

	if (watch->proc) {
		if (!macho_proc_take(watch->proc, event))
			return 0;
		goto ready;
	}
	if (watch->vnode) {
		int ret = macho_vnode_take(watch->vnode, &event->fflags, true);

		if (ret < 0)
			goto vanished;
		if (!ret)
			return 0;
		event->flags &= ~(DARWIN_EV_DISABLE | DARWIN_EV_RECEIPT);
		goto ready;
	}
	if (watch->fs) {
		if (!macho_fs_watch_take(watch->fs, &event->fflags))
			return 0;
		event->flags &= ~(DARWIN_EV_DISABLE | DARWIN_EV_RECEIPT);
		goto ready;
	}

	if (watch->read) {
		int ret = macho_read_poll(watch->read, &watch->event, event);

		if (ret < 0)
			goto vanished;
		if (!ret)
			return 0;
		event->flags &= ~(DARWIN_EV_DISABLE | DARWIN_EV_RECEIPT);
		goto ready;
	}
	if (watch->signal) {
		event->data = macho_signal_watch_take(watch->signal);
		if (!event->data)
			return 0;
		event->flags &= ~(DARWIN_EV_DISABLE | DARWIN_EV_RECEIPT);
		goto ready;
	}

	/* Without MACH_RCV_MSG, XNU reports the ready receive right and
	 * leaves the message for its service, including for SYNC_PEEK.
	 */
	if (!(event->fflags & MACHO_KEVENT_RECEIVE)) {
		u32 member;
		int ready = macho_workloop_mach_ready(watch, &member);

		if (ready < 0)
			goto vanished;
		if (!ready)
			return 0;
		event->fflags = 0;
		event->data = member;
		goto ready;
	}
	event->fflags = macho_kevent_receive(watch->endpoint, event, (void __user *)buffer,
					     capacity, importance, stash, has_more);
	if (event->fflags == MACHO_KEVENT_TIMED_OUT)
		return 0;
	if (event->fflags == MACHO_KEVENT_INVALID_NAME || event->fflags == MACHO_KEVENT_PORT_DIED)
		goto vanished;
	if (event->fflags != MACHO_KEVENT_TOO_LARGE)
		event->ext[0] = buffer;
ready:
	/* VANISHED in EV_ADD requests a future terminal event. */
	event->flags &= ~DARWIN_EV_VANISHED;
	if (!watch->loop->manager)
		event->qos &= DARWIN_WORKLOOP_QOS_BITS | DARWIN_PRIORITY_OVERCOMMIT;
	return 1;
vanished:
	*event = (struct macho_kevent) {
		.ident = watch->event.ident,
		.filter = watch->event.filter,
		.flags = DARWIN_EV_WORKLOOP_VANISHED,
		.udata = watch->event.udata,
	};
	if (watch->loop->manager)
		event->qos = watch->event.qos;
	else if (watch->vnode || watch->read)
		event->qos = watch->event.qos &
			     (DARWIN_WORKLOOP_QOS_BITS | DARWIN_PRIORITY_OVERCOMMIT);
	return 1;
}

/* Only the thread bound to this workloop drains it. */
static bool macho_workloop_take(struct macho_workq *queue, unsigned long buffer, u32 capacity,
				struct macho_kevent *event, struct macho_qos *qos, u16 *importance)
{
	struct macho_workloop *loop;
	struct macho_workloop_watch *watch;

	for (;;) {
		bool delivered, has_more = false, still_active = false;
		unsigned long flags;

		mutex_lock(&queue->lock);
next_watch:
		has_more = false;
		still_active = false;
		loop = queue->loop;
		if (!loop || queue->loop_starting || loop->owner_port)
			goto empty;
		if (loop->async_pending) {
			*event = loop->async_event;
			*qos = loop->async_qos;
			loop->async_pending = false;
			mutex_unlock(&queue->lock);
			return true;
		}
		if (macho_workq_timer_take(loop->timers, event, qos)) {
			mutex_unlock(&queue->lock);
			return true;
		}

		raw_spin_lock_irqsave(&loop->ready_lock, flags);
		watch = list_first_entry_or_null(&loop->ready_watches,
						 struct macho_workloop_watch, ready_link);
		if (watch) {
			list_del_init(&watch->ready_link);
			watch->active = false;
		}
		raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
		if (!watch)
			goto empty;
		if (!watch->enabled)
			goto next_watch;

		if (watch->pressure) {
			enum macho_pressure_note_result result;

			result = macho_pressure_note_take(watch->pressure, event);
			if (!result)
				goto next_watch;
			*qos = watch->qos;
			if (!loop->manager)
				event->qos &= DARWIN_WORKLOOP_QOS_BITS | DARWIN_PRIORITY_OVERCOMMIT;
			if (result == MACHO_PRESSURE_NOTE_DROP) {
				macho_workloop_unlink(watch);
			} else {
				list_move_tail(&watch->link, &loop->watches);
				if (macho_pressure_note_take(watch->pressure, NULL))
					macho_workloop_mark_watch_ready(watch, false);
			}
			mutex_unlock(&queue->lock);
			return true;
		}
		if (watch->deleting) {
			*event = (struct macho_kevent) {
				.ident = watch->event.ident,
				.filter = watch->event.filter,
				.flags = DARWIN_EV_UDATA_SPECIFIC | DARWIN_EV_DISPATCH |
					 DARWIN_EV_ONESHOT | DARWIN_EV_DELETE,
				.qos = loop->manager ? watch->event.qos :
				       watch->event.qos &
				       (DARWIN_WORKLOOP_QOS_BITS | DARWIN_PRIORITY_OVERCOMMIT),
				.udata = watch->event.udata,
			};
			*qos = watch->qos;
			macho_workloop_unlink(watch);
			mutex_unlock(&queue->lock);
			return true;
		}
		loop->processing_watch = true;
		refcount_inc(&watch->refs);
		list_move_tail(&watch->link, &loop->watches);
		*event = watch->event;
		*qos = watch->qos;
		mutex_unlock(&queue->lock);
		delivered = macho_workloop_event(watch, buffer, capacity, event, importance,
						 &has_more);
		mutex_lock(&queue->lock);
		if (delivered) {
			if (watch->endpoint)
				still_active = (watch->event.fflags & MACHO_KEVENT_RECEIVE) ?
					       has_more : !(watch->event.flags & DARWIN_EV_CLEAR);
			else if (watch->read)
				still_active = !(watch->event.flags & DARWIN_EV_CLEAR);

			raw_spin_lock_irqsave(&loop->ready_lock, flags);
			watch->enabled = false;
			list_del_init(&watch->ready_link);
			if (still_active && !watch->unlinked)
				watch->active = true;
			raw_spin_unlock_irqrestore(&loop->ready_lock, flags);
			/* A terminal EV_DISPATCH2 note is retained until deletion. */
			watch->deleting = event->flags & (DARWIN_EV_VANISHED | DARWIN_EV_ONESHOT);
		}
		loop->processing_watch = false;
		wake_up_all(&queue->requests);
		mutex_unlock(&queue->lock);
		macho_workloop_watch_put(watch);
		if (delivered)
			return true;
	}

empty:
	mutex_unlock(&queue->lock);
	return false;
}

long macho_kevent_id(const struct pt_regs *regs)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_kevent __user *out = (void __user *)regs->r10;
	struct macho_kevent change;
	const struct macho_kevent __user *in = (void __user *)regs->si;
	u64 id = regs->di, remaining = 0, initial, buffer = regs->r9;
	struct macho_workq *queue __free(macho_bound_queue) = NULL;
	struct macho_workloop_worker *worker;
	struct { u64 available, flags; } args;
	s32 nchanges = (s32)regs->dx, nevents = (s32)regs->r8;
	u32 flags;
	int result, count = 0;
	bool poll, bound_match = false;

	if (!registered || !READ_ONCE(registered->ordinary.open) || !id || id == U64_MAX)
		return -EINVAL;
	if (regs->sp >= TASK_SIZE_MAX - sizeof(args) - sizeof(u64) ||
	    copy_from_user(&args, (void __user *)(regs->sp + sizeof(u64)), sizeof(args)))
		return -EFAULT;
	flags = (u32)args.flags & DARWIN_KEVENT_FLAG_USER;
	if ((flags & (DARWIN_KEVENT_WORKQ | DARWIN_KEVENT_WORKLOOP)) != DARWIN_KEVENT_WORKLOOP)
		return -EINVAL;
	if (nchanges < 0 || nevents < 0)
		return -EINVAL;
	if (buffer && args.available &&
	    get_user(remaining, (u64 __user *)u64_to_user_ptr(args.available)))
		return -EFAULT;
	initial = remaining;
	if ((remaining && !access_ok(u64_to_user_ptr(buffer), remaining)) ||
	    (nevents && !access_ok(out, (size_t)nevents * sizeof(*out))) ||
	    (nchanges && !access_ok(in, (size_t)nchanges * sizeof(*in))))
		return -EFAULT;

	poll = nevents > 0 && !(flags & DARWIN_KEVENT_ERROR_EVENTS);
	worker = xa_load(&registered->named_workers, darwin_task_ro(current)->thread_port);
	if (worker) {
		struct macho_workq *bound = READ_ONCE(worker->queue);

		if (bound && bound->bound_id == id)
			bound_match = true;
	}
	if (bound_match) {
		if (flags & DARWIN_KEVENT_MUST_NOT_EXIST)
			return -EEXIST;
		queue = macho_bound_queue(registered, id, false);
		if (IS_ERR(queue))
			return PTR_ERR(queue);
	} else if (poll) {
		return -EXDEV;
	} else {
		queue = macho_bound_queue_get(registered, id,
					      !(flags & DARWIN_KEVENT_MUST_EXIST),
					      !!(flags & DARWIN_KEVENT_MUST_NOT_EXIST));
		if (IS_ERR(queue))
			return PTR_ERR(queue);
	}
	if (poll) {
		guard(mutex)(&queue->lock);
		if (queue->teardown_failed)
			return -EIO;
		if (!queue->loop && !queue->loop_registered)
			return -ENOENT;
		if (!queue->servicer ||
		    queue->servicer->port != darwin_task_ro(current)->thread_port)
			return -EXDEV;
	}

	for (int i = 0; i < nchanges; i++) {
		bool final_change = i + 1 == nchanges;
		bool can_wait = final_change && (flags & DARWIN_KEVENT_ERROR_EVENTS) &&
				count < nevents;

		if (copy_from_user(&change, &in[i], sizeof(change)))
			return -EFAULT;
		change.flags &= ~DARWIN_EV_SYSFLAGS;
		result = macho_workloop_change(registered, id, flags, &change,
					       can_wait, final_change && !poll);
		if (result >= 0 && !(change.flags & DARWIN_EV_RECEIPT))
			continue;
		if (result >= 0 && count == nevents)
			continue;
		if (count == nevents)
			return result;
		change.flags |= DARWIN_EV_ERROR;
		change.data = result < 0 ? macho_workloop_error(result) : 0;
		if (copy_to_user(&out[count++], &change, sizeof(change)))
			return -EFAULT;
	}
	if (count || !poll)
		return count;

	while (count < nevents) {
		struct macho_qos qos;
		u32 capacity = min_t(u64, remaining, U32_MAX);

		if (!macho_workloop_take(queue, buffer, capacity, &change, &qos, NULL))
			break;
		if (change.filter == DARWIN_EVFILT_MACHPORT && !change.fflags) {
			u64 size = change.ext[1] + change.ext[3];

			buffer += size;
			remaining -= size;
		}
		if (copy_to_user(&out[count++], &change, sizeof(change)))
			return -EFAULT;
	}
	if (remaining != initial && put_user(remaining, (u64 __user *)u64_to_user_ptr(args.available)))
		return -EFAULT;
	return count;
}

struct macho_workloop_frame {
	unsigned long bottom, self, events, sp;
};

static struct macho_workloop_frame macho_workloop_frame(unsigned long stack)
{
	struct macho_workloop_frame frame;

	frame.bottom = stack + PAGE_SIZE;
	frame.self = frame.bottom + MACHO_WORKQ_STACK_SIZE;
	/* libdispatch appends deferred changes in-place, up to the ABI limit. */
	frame.events = frame.self - DARWIN_WORKLOOP_MAX_CHANGES * sizeof(struct macho_kevent);
	frame.sp = round_down(frame.events - sizeof(u64) - DARWIN_WORKLOOP_BUFFER - 16, 16);
	return frame;
}

static void macho_workloop_upcall(struct macho_pthread *registered, struct pt_regs *regs,
				 const struct macho_workloop_frame *frame, u32 port,
				 bool reuse, u32 flags, u32 count)
{
	regs->ip = registered->workq;
	regs->sp = frame->sp;
	regs->di = frame->self;
	regs->si = port;
	regs->dx = frame->bottom;
	regs->cx = count == DARWIN_WQ_EXIT_COUNT ? 0 : frame->events;
	regs->r8 = ((reuse ? DARWIN_WQ_RESUME_FLAGS : DARWIN_WQ_START_FLAGS) &
		    ~DARWIN_WQ_PRIO_MASK) | flags;
	regs->r9 = count;
	regs->flags = X86_EFLAGS_FIXED | X86_EFLAGS_IF;
}

/* 1: upcall prepared, 0: named worker completed an empty scan, negative: abort. */
static int macho_workloop_deliver(struct macho_pthread *registered, struct macho_workq *queue,
				  struct macho_workloop_worker *worker, struct pt_regs *regs,
				  bool returning, const struct macho_kevent *receipts,
				  u32 nreceipts, s64 *empty_generation)
{
	unsigned long stack = worker ? worker->stack : queue->stack;
	struct macho_workloop_frame frame = macho_workloop_frame(stack);
	struct macho_qos *callback_qos = worker ? &worker->qos : &queue->callback_qos;
	enum macho_qos_update update = worker && returning ? MACHO_QOS_REBIND : MACHO_QOS_UPDATE;
	struct macho_workloop *loop = queue->loop;
	struct macho_kevent event;
	struct macho_qos qos, sender_qos;
	u32 flags = worker ? DARWIN_WQ_WORKLOOP_FLAGS : DARWIN_WQ_KEVENT_FLAGS;
	u16 importance = 0;
	s64 generation;
	int err;

	if (returning) {
		err = macho_sched_set_qos(callback_qos);
		if (err)
			return err;
	}
	if (nreceipts) {
		qos = *callback_qos;
		goto copyout;
	}
	for (;;) {
		generation = atomic64_read_acquire(&loop->generation);
		if (macho_workloop_take(queue, frame.sp + 16, DARWIN_WORKLOOP_BUFFER, &event, &qos,
					&importance))
			break;
		if (worker) {
			*empty_generation = generation;
			return 0;
		}
		macho_workq_drop_dispatch_override();
		/* A fresh assignment still resumes the initialized pthread. */
		update = MACHO_QOS_ASSIGN;
		err = wait_event_state(loop->wait,
				       atomic64_read_acquire(&loop->generation) != generation,
				       MACHO_WORKQ_IDLE_STATE);
		if (err)
			return err;
	}
	*callback_qos = qos;
	if (event.filter == DARWIN_EVFILT_MACHPORT && event.ext[2] &&
	    !macho_sched_decode_qos(lower_32_bits(event.ext[2]), &sender_qos) &&
	    sender_qos.bucket > qos.bucket)
		qos = sender_qos;
	/* Importance changes callback weight, without claiming a different QoS. */
	if (importance && !macho_sched_decode_qos(importance, &sender_qos) &&
	    sender_qos.bucket > qos.bucket)
		qos.penalty = min(qos.penalty, sender_qos.penalty);
	err = macho_sched_set_task_qos(current, &qos, update);
	if (err)
		return err;
	receipts = &event;
copyout:
	if ((worker && put_user(loop->id, (u64 __user *)(frame.events - sizeof(u64)))) ||
	    copy_to_user((void __user *)frame.events, receipts,
			 max(1U, nreceipts) * sizeof(event)))
		return -EFAULT;
	if (READ_ONCE(loop->overcommit))
		flags |= DARWIN_UPCALL_OVERCOMMIT;
	flags |= qos.bucket;
	if (worker) {
		macho_workloop_upcall(registered, regs, &frame, worker->port,
				     worker->started, flags, max(1U, nreceipts));
		worker->started = true;
		worker->overcommit = !!(flags & DARWIN_UPCALL_OVERCOMMIT);
		return 1;
	}
	if (!nreceipts) {
		guard(mutex)(&queue->lock);
		queue->kevent_bound = true;
	}
	macho_workloop_upcall(registered, regs, &frame, queue->port,
			     returning, flags, max(1U, nreceipts));
	return 1;
}

struct macho_workloop_waiter {
	wait_queue_entry_t entry;
	struct list_head *pending;
	bool notified;
};

static int macho_workloop_notify_idle(wait_queue_entry_t *entry, unsigned int mode,
				      int flags, void *key)
{
	struct macho_workloop_waiter *waiter =
		container_of(entry, struct macho_workloop_waiter, entry);

	if (key != waiter->pending)
		return 0;
	WRITE_ONCE(waiter->notified, true);
	return default_wake_function(entry, mode, flags, key);
}

/* The producer may hold a port spinlock or be in another mm. Only the
 * servicer takes a queue reference and probes its watches. Race the creator
 * and local assignments under the same locks as ordinary pool reuse.
 */
static void macho_workloop_claim_pending(struct macho_pthread *registered,
					 struct macho_workloop_worker *worker)
{
	struct macho_workq *queue __free(macho_bound_queue) =
		macho_workloop_next(registered, &registered->bound_pending);
	struct macho_qos qos;

	if (!queue)
		return;
	guard(mutex)(&queue->lock);
	if (queue->state != MACHO_WQ_IDLE || !queue->loop ||
	    !macho_workloop_request_ready(queue->loop, &qos))
		return;
	guard(mutex)(&registered->named_idle_lock);
	if (worker->queue || time_after_eq(jiffies, worker->idle_until) ||
	    !READ_ONCE(registered->ordinary.open) || fatal_signal_pending(current) ||
	    macho_sched_set_task_qos(current, &qos, MACHO_QOS_ASSIGN)) {
		guard(raw_spinlock_irqsave)(&registered->bound_pending_lock);
		macho_workloop_enqueue_locked(queue);
		return;
	}
	scoped_guard(raw_spinlock_irqsave, &registered->bound_pending_lock) {
		list_del_init(&queue->dispatch_link);
		WRITE_ONCE(queue->state, MACHO_WQ_RUNNING);
	}
	macho_workloop_remove_idle(registered, worker);
	queue->servicer = worker;
	/* Transfer the pending reference to the servicer until unbind. */
	WRITE_ONCE(worker->queue, no_free_ptr(queue));
}

static bool macho_workloop_wait_for_assignment(struct macho_pthread *registered,
					      struct macho_workloop_worker *worker,
					      unsigned long deadline)
{
	wait_queue_head_t *available = &registered->ordinary.available;

	for (;;) {
		struct macho_workloop_waiter waiter = { .pending = &registered->bound_pending };
		long remaining = max(0L, (long)(deadline - jiffies));
		bool first;

		init_waitqueue_entry(&waiter.entry, current);
		waiter.entry.func = macho_workloop_notify_idle;
		first = !add_wait_queue_priority_exclusive(available, &waiter.entry);
		___wait_event(worker->assigned,
			      ___wait_cond_timeout(READ_ONCE(worker->queue) ||
						   READ_ONCE(waiter.notified) ||
						   !READ_ONCE(registered->ordinary.open)),
			      MACHO_WORKQ_IDLE_STATE, 0, remaining,
			      __ret = schedule_timeout(__ret));
		if (first)
			remove_wait_queue(available, &waiter.entry);
		macho_touch_approx_time();
		if (!waiter.notified)
			break;
		if (!READ_ONCE(worker->queue) && !fatal_signal_pending(current) &&
		    time_before(jiffies, deadline) && READ_ONCE(registered->ordinary.open) &&
		    !macho_workq_validate_entry(registered))
			macho_workloop_claim_pending(registered, worker);
		/* The first pending insertion was responsible for waking the
		 * creator. Pass the wake on for any remaining or unclaimed work.
		 */
		if (!list_empty(&registered->bound_pending))
			wake_up(available);
		if (READ_ONCE(worker->queue) || fatal_signal_pending(current) ||
		    !time_before(jiffies, deadline) || !READ_ONCE(registered->ordinary.open))
			break;
	}
	guard(mutex)(&registered->named_idle_lock);
	/* The idle lock decides a claim racing expiry or a fatal signal. */
	if (!list_empty(&worker->idle))
		macho_workloop_remove_idle(registered, worker);
	return worker->queue && !fatal_signal_pending(current);
}

static bool macho_workloop_run(struct macho_pthread *registered,
			       struct macho_workloop_worker *worker, struct pt_regs *regs,
			       bool returning, const struct macho_kevent *receipts, u32 nreceipts)
{
	struct macho_workloop_frame frame;
	u32 flags;

	for (;;) {
		struct macho_workq *queue = worker->queue;
		unsigned long park_ms, deadline;
		s64 empty_generation;
		int result;

		if (!returning)
			set_current_blocked(&queue->worker_sigmask);
		result = macho_workloop_deliver(registered, queue, worker, regs, returning,
						receipts, nreceipts, &empty_generation);
		if (result)
			return result > 0;

		set_current_blocked(&queue->worker_sigmask);
		macho_workq_drop_dispatch_override();
		park_ms = READ_ONCE(registered->named_idle_count) < macho_workq_warm_workers() ?
			  MACHO_WORKQ_IDLE_MS : MACHO_WORKLOOP_PARK_MS;
		deadline = jiffies + msecs_to_jiffies(park_ms);
		if (!macho_workloop_unbind(registered, worker, deadline, &empty_generation) ||
		    !macho_workloop_wait_for_assignment(registered, worker, deadline))
			break;
		if (macho_workq_validate_entry(registered))
			return false;
		returning = false;
		nreceipts = 0;
	}
	/* Only an initialized pthread needs the user-space retirement upcall. */
	if (!worker->started || fatal_signal_pending(current) ||
	    macho_workq_validate_entry(registered))
		return false;
	frame = macho_workloop_frame(worker->stack);
	flags = DARWIN_WQ_WORKLOOP_FLAGS | worker->qos.bucket;
	if (worker->overcommit)
		flags |= DARWIN_UPCALL_OVERCOMMIT;
	macho_workloop_upcall(registered, regs, &frame, worker->port, true, flags,
			     DARWIN_WQ_EXIT_COUNT);
	return true;
}

#define DARWIN_WQ_KEVENT_RETURN		0x40U
#define DARWIN_WQ_MANAGER_START		0x3c4008U
#define DARWIN_WQ_MANAGER_REUSE		0x1e4008U
#define DARWIN_WQ_MANAGER_EVENT_GAP	0x480UL

static unsigned long macho_manager_event_addr(const struct macho_workq *queue)
{
	return queue->stack + PAGE_SIZE + MACHO_WORKQ_STACK_SIZE - DARWIN_WQ_MANAGER_EVENT_GAP;
}

static bool macho_manager_ready(struct macho_workq *queue, u64 sequence, int mach_generation)
{
	/* Pairs with smp_store_release() in macho_workq_user_change()/timer_alloc(). */
	struct macho_workq_users *users = smp_load_acquire(&queue->user_events);
	struct macho_workq_timers *timers = smp_load_acquire(&queue->user_timers);

	return !READ_ONCE(queue->user_starting) &&
		((users && atomic_read(&users->pending)) || (timers && atomic_read(&timers->fired)) ||
		 macho_workq_read_sequence(smp_load_acquire(&queue->read_queue)) != sequence ||
		 atomic_read(&queue->mach_generation) != mach_generation);
}

static bool macho_manager_deliver(struct macho_pthread *registered, struct pt_regs *regs,
				  bool reuse, const struct macho_kevent *receipts, u32 count)
{
	struct macho_workq *queue = &registered->manager;
	struct macho_kevent event;
	unsigned long bottom = queue->stack + PAGE_SIZE;
	unsigned long self = bottom + MACHO_WORKQ_STACK_SIZE;
	unsigned long event_addr = macho_manager_event_addr(queue);
	unsigned long buffer = round_down(event_addr - DARWIN_WORKLOOP_BUFFER, 16);
	unsigned long sp = event_addr;
	struct macho_qos qos;
	bool waited = false;
	int err;

	while (!count) {
		int mach_generation;
		u64 sequence;

		mutex_lock(&queue->lock);
		sequence = macho_workq_read_sequence(queue->read_queue);
		mach_generation = atomic_read(&queue->mach_generation);
		if (!queue->user_starting &&
		    macho_workq_timer_take(queue->user_timers, &event, NULL)) {
			mutex_unlock(&queue->lock);
			break;
		}
		if (!queue->user_starting &&
		    macho_workq_user_take(queue->user_events, &event)) {
			mutex_unlock(&queue->lock);
			break;
		}
		if (!queue->user_starting && macho_workq_read_take(queue->read_queue, &event)) {
			mutex_unlock(&queue->lock);
			break;
		}
		mutex_unlock(&queue->lock);
		if (macho_workloop_take(queue, buffer, DARWIN_WORKLOOP_BUFFER, &event, &qos, NULL)) {
			/* Keep callback stack writes below the message and event list. */
			sp = buffer;
			break;
		}
		waited = true;
		macho_workq_drop_dispatch_override();
		err = wait_event_state(queue->requests,
				macho_manager_ready(queue, sequence, mach_generation),
				MACHO_WORKQ_IDLE_STATE);
		if (err)
			return false;
	}
	if (waited)
		macho_workq_drop_dispatch_override();
	if (!count) {
		receipts = &event;
		count = 1;
	}
	if (copy_to_user((void __user *)event_addr, receipts, count * sizeof(event)))
		return false;
	regs->ip = registered->workq;
	regs->sp = sp;
	regs->di = self;
	regs->si = queue->port;
	regs->dx = bottom;
	regs->cx = event_addr;
	regs->r8 = reuse ? DARWIN_WQ_MANAGER_REUSE : DARWIN_WQ_MANAGER_START;
	regs->r9 = count;
	regs->flags = X86_EFLAGS_FIXED | X86_EFLAGS_IF;
	return true;
}

static long macho_manager_return(struct macho_pthread *registered, struct pt_regs *regs,
				 bool *upcall)
{
	u32 self_port = darwin_task_ro(current)->thread_port;
	bool anonymous = macho_workq_matches(&registered->mach_events, self_port);
	struct macho_workq *queue = anonymous ? &registered->mach_events : &registered->manager;
	const struct macho_kevent __user *changes = (const void __user *)regs->si;
	struct macho_kevent receipts[DARWIN_WORKLOOP_MAX_CHANGES];
	u32 count = regs->dx, nreceipts = 0;
	bool delivered;

	static_assert(sizeof(receipts) <= DARWIN_WQ_MANAGER_EVENT_GAP);

	if (!macho_workq_matches(queue, self_port) || (u32)regs->r10)
		return -EINVAL;
	if (count > ARRAY_SIZE(receipts))
		return -EOPNOTSUPP;
	for (u32 i = 0; i < count; i++) {
		struct macho_kevent change;
		int ret;

		if (copy_from_user(&change, &changes[i], sizeof(change)))
			return -EFAULT;
		ret = macho_workq_kevent_change(&change);
		if (ret || (change.flags & DARWIN_EV_RECEIPT)) {
			change.flags |= DARWIN_EV_ERROR;
			change.data = ret ? macho_workloop_error(ret) : 0;
			receipts[nreceipts++] = change;
		}
	}
	macho_thread_set_voucher(0);
	if (anonymous)
		delivered = macho_workloop_deliver(registered, queue, NULL, regs, true,
						  receipts, nreceipts, NULL) > 0;
	else
		delivered = macho_manager_deliver(registered, regs, true, receipts, nreceipts);
	if (!delivered)
		do_exit(0);
	*upcall = true;
	return 0;
}

void macho_workloop_first_run(struct pt_regs *regs)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);
	struct macho_workloop_worker *worker;
	u32 port = darwin_task_ro(current)->thread_port;

	if (!registered)
		return;
	worker = xa_load(&registered->named_workers, port);
	if (worker) {
		if (!macho_workloop_run(registered, worker, regs, false, NULL, 0))
			do_exit(0);
		return;
	}
	if (macho_ordinary_worker(&registered->ordinary, port)) {
		set_current_blocked(&registered->ordinary.worker_sigmask);
		return;
	}
	if (macho_workq_matches(&registered->manager, port)) {
		set_current_blocked(&registered->manager.worker_sigmask);
		if (!macho_manager_deliver(registered, regs, false, NULL, 0))
			do_exit(0);
		return;
	}
	if (macho_workq_matches(&registered->mach_events, port)) {
		set_current_blocked(&registered->mach_events.worker_sigmask);
		if (macho_workloop_deliver(registered, &registered->mach_events, NULL, regs,
					   false, NULL, 0, NULL) <= 0)
			do_exit(0);
	}
}

static long macho_workloop_return(struct macho_pthread *registered, struct pt_regs *regs,
				   bool *upcall)
{
	struct macho_workloop_worker *worker = xa_load(&registered->named_workers,
						       darwin_task_ro(current)->thread_port);
	const struct macho_kevent __user *changes = (void __user *)regs->si;
	struct macho_kevent receipts[DARWIN_WORKLOOP_MAX_CHANGES];
	u32 count = regs->dx, nreceipts = 0, i;
	u64 id;
	int result;

	/* Only this task may unbind its running servicer. */
	if (!worker || !worker->queue || regs->r10)
		return -EINVAL;
	if (count > DARWIN_WORKLOOP_MAX_CHANGES)
		return -EOPNOTSUPP;
	id = worker->queue->bound_id;

	/* A failing copy ends the scan, preserving already applied changes. */
	for (i = 0; i < count; i++) {
		struct macho_kevent change;

		if (copy_from_user(&change, &changes[i], sizeof(change)))
			return -EFAULT;
		result = macho_workloop_change(registered, id, DARWIN_KEVENT_MUST_EXIST, &change,
					       false, false);
		if (result || (change.flags & DARWIN_EV_RECEIPT)) {
			change.flags |= DARWIN_EV_ERROR;
			change.data = result ? macho_workloop_error(result) : 0;
			receipts[nreceipts++] = change;
		}
	}
	macho_thread_set_voucher(0);
	if (!macho_workloop_run(registered, worker, regs, true, receipts, nreceipts))
		do_exit(0);
	*upcall = true;
	return 0;
}

static long macho_workq_set_manager_priority(struct macho_pthread *registered, u32 pri)
{
	struct macho_qos qos = {};
	u32 port = 0;

	if (!READ_ONCE(registered->ordinary.open))
		return -EINVAL;
	if (pri & DARWIN_PRIORITY_SCHED_PRI) {
		pri &= DARWIN_PRIORITY_SCHED_PRI | DARWIN_PRIORITY_SCHED_MASK;
	} else {
		int err = macho_sched_decode_qos(pri & ~DARWIN_PRIORITY_FLAGS_MASK, &qos);

		if (err)
			return err;
		pri &= ~DARWIN_PRIORITY_FLAGS_MASK;
	}

	scoped_guard(mutex, &registered->manager.lock) {
		if (registered->manager.event_manager_priority < pri) {
			WRITE_ONCE(registered->manager.event_manager_priority, pri);
			if (registered->manager.state == MACHO_WQ_RUNNING)
				port = registered->manager.port;
		}
	}
	if (port) {
		if (pri & DARWIN_PRIORITY_SCHED_PRI)
			macho_manager_apply_sched_pri(current->mm, port, pri);
		else
			macho_workq_set_worker_qos(current->mm, port, &qos, MACHO_QOS_UPDATE);
	}
	return 0;
}

long macho_workq_return(struct pt_regs *regs, bool *upcall)
{
	struct macho_pthread *registered = macho_pthread_registered(current->mm);

	if (!registered)
		return -EINVAL;
	switch ((u32)regs->di) {
	case DARWIN_WQ_NEWSPISUPP:
		scoped_guard(mutex, &registered->ordinary.lock)
			registered->ordinary.serialno_offset = (u64)(s64)(s32)regs->dx;
		return 0;
	case DARWIN_WQ_SETUP:
		return macho_workq_setup(&registered->ordinary, (const void __user *)regs->si,
					regs->dx);
	case DARWIN_WQ_SET_MANAGER_PRIORITY:
		return macho_workq_set_manager_priority(registered, (u32)regs->dx);
	case DARWIN_WQ_SHOULD_NARROW: {
		struct macho_workq *queue;
		struct macho_qos qos;

		if (!READ_ONCE(registered->ordinary.open))
			return -EINVAL;
		queue = macho_ordinary_worker(&registered->ordinary,
					      darwin_task_ro(current)->thread_port);
		if (!queue || (READ_ONCE(queue->request_upcall) & DARWIN_UPCALL_OVERCOMMIT))
			return -EINVAL;
		if (macho_sched_decode_qos((u32)regs->dx & ~DARWIN_PRIORITY_FLAGS_MASK, &qos))
			return -EINVAL;
		return 0;
	}
	case DARWIN_WQ_REQUEST:
	case DARWIN_WQ_REQUEST_COOPERATIVE: {
		bool cooperative = (u32)regs->di == DARWIN_WQ_REQUEST_COOPERATIVE;
		unsigned long priority = regs->r10;
		s32 reqcount = regs->dx;
		u32 count = regs->dx;
		struct macho_qos qos;
		u32 flags = priority & DARWIN_PRIORITY_OVERCOMMIT ? DARWIN_UPCALL_OVERCOMMIT : 0;
		int err;

		if (current->policy != SCHED_NORMAL && current->policy != SCHED_FIFO)
			return -EOPNOTSUPP;
		if (cooperative) {
			if (!count || count > U16_MAX)
				return -EINVAL;
			priority &= ~(unsigned long)DARWIN_PRIORITY_COOPERATIVE;
		} else {
			if (reqcount <= 0)
				return -EINVAL;
			count = min_t(u32, reqcount, U16_MAX);
		}
		/* As in XNU, the request uses the base QoS even with an encoded override. */
		if (priority & DARWIN_PRIORITY_OVERRIDE_QOS)
			priority &= ~(DARWIN_PRIORITY_OVERRIDE_QOS | DARWIN_PRIORITY_OVERRIDE_MASK);
		priority &= ~(unsigned long)(DARWIN_PRIORITY_OVERCOMMIT | DARWIN_PRIORITY_FALLBACK);
		err = macho_sched_decode_qos(priority, &qos);
		if (err)
			return err;
		if (cooperative) {
			if (count != 1)
				return -ENOTSUPP;
			if (flags & DARWIN_UPCALL_OVERCOMMIT)
				return -EINVAL;
			flags = DARWIN_UPCALL_COOPERATIVE;
		}
		return macho_ordinary_request(registered, &qos, flags, count);
	}
	case DARWIN_WQ_KEVENT_RETURN:
		return macho_manager_return(registered, regs, upcall);
	case DARWIN_WQ_WORKLOOP_RETURN:
		return macho_workloop_return(registered, regs, upcall);
	case DARWIN_WQ_THREAD_RETURN:
		if (regs->si || (u32)regs->dx || (u32)regs->r10)
			return -EINVAL;
		if (macho_workq_matches(&registered->mach_events,
					darwin_task_ro(current)->thread_port))
			return macho_manager_return(registered, regs, upcall);
		return macho_workq_park(registered, regs, upcall);
	default:
		return -EINVAL;
	}
}
