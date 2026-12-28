// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Task-local Mach port names and bounded message endpoints. */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/capability.h>
#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/cred.h>
#include <linux/darwin_proc.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/fsnotify.h>
#include <linux/hrtimer.h>
#include <linux/idr.h>
#include <linux/jiffies.h>
#include <linux/kernel_stat.h>
#include <linux/list.h>
#include <linux/macho_audit.h>
#include <linux/macho_cred.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_host.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_memory.h>
#include <linux/macho_persona.h>
#include <linux/macho_proc.h>
#include <linux/macho_pthread.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sched.h>
#include <linux/macho_signal.h>
#include <linux/macho_time.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/pid_namespace.h>
#include <linux/processor.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/utsname.h>
#include <linux/resume_user_mode.h>
#include <linux/sched.h>
#include <linux/sched/cputime.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/mm.h>
#include <linux/sched/rt.h>
#include <linux/sched/signal.h>
#include <linux/sched/stat.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/sched/wake_q.h>
#include <linux/security.h>
#include <linux/seqlock.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/sort.h>
#include <linux/tick.h>
#include <linux/timekeeping.h>
#include <linux/topology.h>
#include <linux/uaccess.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmstat.h>
#include <linux/wait.h>
#include <linux/wait_bit.h>
#include <linux/workqueue.h>
#include <asm/cpufeature.h>
#include <asm/fpu/api.h>
#include <asm/fsgsbase.h>
#include <asm/macho_thread_state.h>
#include <asm/processor.h>

#include "macho_ipc_internal.h"
#include "macho_ioregistry.h"
#include "macho_kext_catalog.h"
#include "macho_plist_xml.h"

struct macho_host_info_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 flavor, count;
};


struct macho_host_priority_info {
	s32 kernel, system, server, user;
	s32 depress, idle, minimum, maximum;
};

struct macho_host_sched_info {
	s32 min_timeout, min_quantum;
};

struct macho_host_info_reply {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 result, count;
	union {
		struct macho_host_basic_info basic;
		struct macho_host_priority_info priority;
		struct macho_host_sched_info sched;
		u8 purgable[272];
	} info;
};

static_assert(sizeof(struct macho_host_info_request) == 40);
static_assert(sizeof(struct macho_host_info_reply) == 312);
static_assert(offsetof(struct macho_host_info_reply, info) == 40);
static_assert(sizeof(struct macho_host_priority_info) == 32);
static_assert(sizeof(struct macho_host_sched_info) == 8);


static atomic64_t macho_work_interval_id = ATOMIC64_INIT(0);

static void macho_work_interval_put(struct macho_work_interval *interval)
{
	if (interval && refcount_dec_and_test(&interval->refs))
		kfree(interval);
}

/* Acquired after an endpoint lock, never before it. */
static DEFINE_MUTEX(macho_watch_lock);

static int macho_port_table_grow(struct macho_ipc *ipc, unsigned int minimum)
{
	unsigned int next = max(minimum, min_t(u32, ipc->port_table_end * 2,
						 MACH_PORT_TABLE_MAX));
	u8 *expanded;

	lockdep_assert_held(&ipc->lock);
	expanded = kvrealloc(ipc->generations, next, GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!expanded)
		return -ENOMEM;
	ipc->generations = expanded;
	ipc->port_table_end = next;
	return 0;
}

#define MACHO_PORT_OBJ_SPECIAL_REPLY	U32_MAX
#define MACHO_WATCH_PENALTY_NONE	U8_MAX

static bool macho_thread_kind(enum macho_port_kind kind)
{
	return kind == MACHO_PORT_THREAD || kind == MACHO_PORT_THREAD_READ ||
	       kind == MACHO_PORT_THREAD_INSPECT;
}

static bool macho_port_kind_is_task(enum macho_port_kind kind)
{
	return kind == MACHO_PORT_TASK || kind == MACHO_PORT_TASK_NAME ||
	       kind == MACHO_PORT_TASK_READ || kind == MACHO_PORT_TASK_INSPECT;
}

static inline u64 macho_port_obj_hash(u32 tag, u64 key)
{
	return key ^ ((u64)tag * GOLDEN_RATIO_64);
}

static bool macho_port_obj_key(const struct macho_ipc_port *port, u32 *tag, u64 *key)
{
	if (port->special_reply) {
		if (!port->thread)
			return false;
		*tag = MACHO_PORT_OBJ_SPECIAL_REPLY;
		*key = (unsigned long)port->thread;
		return true;
	}
	if (port->kind == MACHO_PORT_LOCAL) {
		if (!port->endpoint || port->send_once)
			return false;
		*tag = MACHO_PORT_LOCAL;
		*key = (unsigned long)port->endpoint;
		return true;
	}
	if (macho_port_kind_is_task(port->kind) ||
	    port->kind == MACHO_PORT_TASK_IDENTITY_TOKEN) {
		if (!port->target_task)
			return false;
		*tag = port->kind;
		*key = (unsigned long)port->target_task;
		return true;
	}
	if (port->kind == MACHO_PORT_BANK_VOUCHER) {
		if (!port->bank_account)
			return false;
		*tag = MACHO_PORT_BANK_VOUCHER;
		*key = (unsigned long)port->bank_account->holder;
		return true;
	}
	if (port->kind == MACHO_PORT_AUDIT_SESSION) {
		if (!port->audit_session)
			return false;
		*tag = MACHO_PORT_AUDIT_SESSION;
		*key = (unsigned long)port->audit_session;
		return true;
	}
	if (port->kind == MACHO_PORT_IO_SERVICE) {
		if (!port->io_service)
			return false;
		*tag = MACHO_PORT_IO_SERVICE;
		*key = (unsigned long)port->io_service;
		return true;
	}
	if (macho_io_registry_port(port->kind)) {
		*tag = port->kind;
		*key = port->fb_cookie;
		return true;
	}
	if (macho_thread_kind(port->kind)) {
		if (!port->thread_object)
			return false;
		*tag = port->kind;
		*key = (unsigned long)port->thread_object;
		return true;
	}
	return false;
}

static void macho_port_hash_add(struct macho_ipc *ipc, struct macho_ipc_port *port)
{
	u32 tag;
	u64 key;

	lockdep_assert_held(&ipc->lock);
	if (WARN_ON_ONCE(!hlist_unhashed(&port->obj_node)))
		return;
	if (macho_port_obj_key(port, &tag, &key))
		hash_add(ipc->port_by_obj, &port->obj_node, macho_port_obj_hash(tag, key));
}

static void macho_port_hash_del(struct macho_ipc_port *port)
{
	if (!hlist_unhashed(&port->obj_node))
		hlist_del_init(&port->obj_node);
}

static void macho_port_publish_slot(struct macho_ipc *ipc, struct macho_ipc_port *port, u32 index)
{
	lockdep_assert_held(&ipc->lock);
	idr_replace(&ipc->ports, port, index);
	macho_port_hash_add(ipc, port);
}

/*
 * A Mach name identifies both a table slot and its generation. Keep the
 * indices compact for callers that use MACH_PORT_INDEX(name) as an array
 * index. Empty reservations occupy a slot but cannot be used until published.
 */
static int macho_port_alloc(struct macho_ipc *ipc, struct macho_ipc_port *port, bool publish)
{
	int index;
	u8 *generation;

	lockdep_assert_held(&ipc->lock);
	for (;;) {
		index = idr_alloc_cyclic(&ipc->ports, NULL,
					 MACH_PORT_FIRST_INDEX, ipc->port_table_end, GFP_KERNEL_ACCOUNT);
		if (index != -ENOSPC || ipc->port_table_end == MACH_PORT_TABLE_MAX)
			break;
		if (macho_port_table_grow(ipc, 0))
			return -ENOMEM;
	}
	if (index < 0)
		return index;

	generation = &ipc->generations[index];
	/* libpthread stores flags in the low two bits of thread names. */
	WRITE_ONCE(port->name, (index << MACH_PORT_INDEX_SHIFT) | (*generation | 3));
	*generation += 4;
	if (publish)
		macho_port_publish_slot(ipc, port, index);
	return port->name;
}

/*
 * Membership belongs to this IPC namespace. The member's endpoint lock
 * protects its reverse list, which senders can walk from other namespaces.
 * No membership operation holds two endpoint locks.
 */
static void macho_set_wake(struct macho_endpoint *set)
{
	atomic64_inc(&set->set_generation);
	wake_up_interruptible_all(&set->readable);
}

static void __macho_member_wake_sets(struct macho_endpoint *member)
{
	struct macho_port_membership *link;
	bool ready = !member->dead && member->queued;

	lockdep_assert_held(&member->lock);
	list_for_each_entry(link, &member->sets, member_link) {
		struct macho_endpoint *set = link->set;

		spin_lock(&set->set_ready_lock);
		if (ready) {
			if (list_empty(&link->ready_link))
				list_add_tail(&link->ready_link, &set->ready_members);
		} else {
			list_del_init(&link->ready_link);
		}
		spin_unlock(&set->set_ready_lock);
		macho_set_wake(set);
	}
}

static inline void macho_member_wake_sets(struct macho_endpoint *member)
{
	lockdep_assert_held(&member->lock);
	if (unlikely(!list_empty(&member->sets)))
		__macho_member_wake_sets(member);
}

static void macho_member_unready_sets(struct macho_endpoint *member)
{
	struct macho_port_membership *link;

	lockdep_assert_held(&member->lock);
	list_for_each_entry(link, &member->sets, member_link) {
		spin_lock(&link->set->set_ready_lock);
		list_del_init(&link->ready_link);
		spin_unlock(&link->set->set_ready_lock);
	}
}

static void macho_membership_remove(struct macho_port_membership *link)
{
	struct macho_endpoint *set = link->set;

	lockdep_assert_held(&link->member->lock);
	spin_lock(&set->set_ready_lock);
	list_del_init(&link->ready_link);
	spin_unlock(&set->set_ready_lock);
	list_del(&link->member_link);
	list_del(&link->set_link);
	macho_set_wake(set);
	kfree(link);
}

static void macho_endpoint_unlink(struct macho_ipc *ipc, struct macho_endpoint *endpoint)
{
	struct macho_port_membership *link, *next;

	lockdep_assert_held(&ipc->lock);
	if (endpoint->port_set) {
		list_for_each_entry_safe(link, next, &endpoint->members, set_link) {
			struct macho_endpoint *member = link->member;

			mutex_lock(&member->lock);
			macho_membership_remove(link);
			mutex_unlock(&member->lock);
		}
	} else {
		mutex_lock(&endpoint->lock);
		list_for_each_entry_safe(link, next, &endpoint->sets, member_link)
			macho_membership_remove(link);
		mutex_unlock(&endpoint->lock);
	}
}

static int macho_port_membership_space(struct macho_ipc *ipc, long nr,
				       u32 name, u32 set_name)
{
	struct macho_ipc_port *entry;
	struct macho_endpoint *member, *set = NULL;
	struct macho_port_membership *match = NULL, *link, *next;

	lockdep_assert_held(&ipc->lock);
	if (!name || name == U32_MAX || set_name == U32_MAX ||
	    (!set_name && nr != MACH_TRAP_PORT_MOVE_MEMBER))
		return KERN_INVALID_RIGHT;

	entry = macho_port_find(ipc, name);
	if (!entry)
		return KERN_INVALID_NAME;
	if (!entry->receive || entry->special_reply)
		return KERN_INVALID_RIGHT;
	member = entry->endpoint;
	if (set_name) {
		struct macho_ipc_port *set_entry = macho_port_find(ipc, set_name);

		if (!set_entry)
			return KERN_INVALID_NAME;
		if (!set_entry->endpoint || !set_entry->endpoint->port_set)
			return KERN_INVALID_RIGHT;
		set = set_entry->endpoint;
	}

	guard(mutex)(&member->lock);
	if (member->dead)
		return KERN_INVALID_RIGHT;
	if (!set && list_empty(&member->sets))
		return KERN_NOT_IN_SET;
	list_for_each_entry(link, &member->sets, member_link) {
		if (link->set == set) {
			match = link;
			break;
		}
	}

	if (nr == MACH_TRAP_PORT_EXTRACT_MEMBER) {
		if (!match)
			return KERN_NOT_IN_SET;
		macho_membership_remove(match);
		return KERN_SUCCESS;
	}
	if (nr == MACH_TRAP_PORT_INSERT_MEMBER && match)
		return KERN_ALREADY_IN_SET;

	if (set && !match) {
		match = kzalloc_obj(*match, GFP_KERNEL_ACCOUNT);
		if (!match)
			return KERN_RESOURCE_SHORTAGE;
		INIT_LIST_HEAD(&match->ready_link);
		match->set = set;
		match->member = member;
		match->name = name;
		match->entry = entry;
		list_add_tail(&match->set_link, &set->members);
		list_add_tail(&match->member_link, &member->sets);
		if (member->queued) {
			spin_lock(&set->set_ready_lock);
			list_add_tail(&match->ready_link, &set->ready_members);
			spin_unlock(&set->set_ready_lock);
		}
		macho_set_wake(set);
	}
	if (nr == MACH_TRAP_PORT_MOVE_MEMBER) {
		list_for_each_entry_safe(link, next, &member->sets, member_link) {
			if (link != match)
				macho_membership_remove(link);
		}
	}
	return KERN_SUCCESS;
}

static int macho_port_membership(struct macho_ipc *ipc, long nr, u32 task,
				 u32 name, u32 set_name)
{
	guard(mutex)(&ipc->lock);
	if (task != MACH_TASK_SELF_NAME || !ipc->task_refs)
		return MACH_SEND_INVALID_DEST;
	return macho_port_membership_space(ipc, nr, name, set_name);
}

struct macho_endpoint *macho_endpoint_alloc(void)
{
	struct macho_endpoint *endpoint;

	endpoint = kzalloc(sizeof(*endpoint), GFP_KERNEL_ACCOUNT);
	if (endpoint) {
		refcount_set(&endpoint->refs, 1);
		mutex_init(&endpoint->lock);
		spin_lock_init(&endpoint->set_ready_lock);
		init_waitqueue_head(&endpoint->readable);
		init_waitqueue_head(&endpoint->writable);
		INIT_LIST_HEAD(&endpoint->messages);
		INIT_LIST_HEAD(&endpoint->notifications);
		mutex_init(&endpoint->notify_lock);
		mutex_init(&endpoint->send_lock);
		INIT_LIST_HEAD(&endpoint->members);
		INIT_LIST_HEAD(&endpoint->ready_members);
		INIT_LIST_HEAD(&endpoint->sets);
		atomic64_set(&endpoint->set_generation, 0);
		endpoint->qlimit = MACH_QUEUE_LIMIT_DEFAULT;
	}
	return endpoint;
}

static struct macho_endpoint *macho_endpoint_get(struct macho_endpoint *endpoint)
{
	if (endpoint)
		refcount_inc(&endpoint->refs);
	return endpoint;
}

static void macho_service_identity_put(struct macho_service_identity *service)
{
	if (service && refcount_dec_and_test(&service->refs))
		kfree(service);
}

void macho_endpoint_put(struct macho_endpoint *endpoint)
{
	if (endpoint && refcount_dec_and_test(&endpoint->refs)) {
		WARN_ON_ONCE(!list_empty(&endpoint->messages));
		WARN_ON_ONCE(endpoint->no_senders);
		WARN_ON_ONCE(endpoint->port_destroyed);
		WARN_ON_ONCE(!list_empty(&endpoint->members) ||
			     !list_empty(&endpoint->ready_members) ||
			     !list_empty(&endpoint->sets));
		macho_service_identity_put(endpoint->service);
		macho_service_identity_put(endpoint->forward_service);
		macho_work_interval_put(endpoint->work_interval);
		if (endpoint->fileport)
			fput(endpoint->fileport);
		if (endpoint->kobject_release)
			endpoint->kobject_release(endpoint->kobject);
		kfree_rcu(endpoint, rcu);
	}
}

/* The active mm owns a notification object, separate from message endpoints. */
static struct macho_endpoint *macho_task_lifetime_get(struct macho_ipc *ipc)
{
	struct macho_endpoint *lifetime = smp_load_acquire(&ipc->task_lifetime);

	if (!lifetime) {
		lifetime = macho_endpoint_alloc();
		if (!lifetime)
			return NULL;
		/* Publish initialized locks and lists to the acquire loads above and below. */
		if (cmpxchg_release(&ipc->task_lifetime, NULL, lifetime)) {
			macho_endpoint_put(lifetime);
			lifetime = smp_load_acquire(&ipc->task_lifetime);
		}
	}
	return macho_endpoint_get(lifetime);
}

/* Keep the most favorable live synchronous donor within native fair QoS. */
static void macho_watch_update(struct macho_watch_target *target)
{
	unsigned int penalty = UINT_MAX;
	struct task_struct *task;
	u8 effective;

	lockdep_assert_held(&macho_watch_lock);
	if (!target || !target->thread)
		return;
	for (unsigned int i = 0; i < target->count; i++) {
		struct macho_endpoint *port = target->ports[i];

		if (!port || port->watch != target)
			continue;
		for (unsigned int j = 0; j < min(penalty, (unsigned int)MACHO_WATCH_QOS_LEVELS); j++) {
			if (port->watch_waiters[j]) {
				penalty = j;
				break;
			}
		}
	}
	effective = penalty == UINT_MAX ? MACHO_WATCH_PENALTY_NONE : penalty;
	if (target->effective_penalty == effective)
		return;
	target->effective_penalty = effective;
	task = get_pid_task(target->thread, PIDTYPE_PID);
	if (task) {
		macho_sched_set_watch_qos(task, target->mm, penalty);
		put_task_struct(task);
	}
}

static __always_inline struct macho_ipc *darwin_mm_ipc(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return dmm ? smp_load_acquire(&dmm->ipc) : NULL;
}

static void macho_watch_apply_assertions(struct macho_watch_target *target, bool force)
{
	const struct darwin_mm *dmm = darwin_mm_ro(target->mm);
	struct macho_ipc *ipc = READ_ONCE(dmm->ipc);
	u32 prev = ipc->watch_assertions;
	u32 next = target->assertions;

	lockdep_assert_held(&macho_watch_lock);
	if (next && !prev)
		ipc->watch_transitions++;
	WRITE_ONCE(ipc->watch_assertions, next);
	if ((force || !prev != !next) &&
	    READ_ONCE(dmm->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE) {
		struct task_struct *task = get_pid_task(target->thread, PIDTYPE_PID);

		if (task) {
			macho_sched_set_watch_assertions(task, target->mm, next);
			put_task_struct(task);
		}
	}
}

static void macho_watch_assertions_delta(struct macho_watch_target *target, s64 delta)
{
	lockdep_assert_held(&macho_watch_lock);
	if (target && delta) {
		target->assertions += delta;
		macho_watch_apply_assertions(target, false);
	}
}

static void macho_importance_unbind_locked(struct macho_endpoint *port)
{
	struct macho_watch_target *target = port->importance_watch;

	lockdep_assert_held(&macho_watch_lock);
	port->importance_watch = NULL;
	macho_watch_assertions_delta(target, -(s64)port->boost_count);
}

static void macho_watch_unbind(struct macho_endpoint *port)
{
	struct macho_watch_target *target;

	guard(mutex)(&macho_watch_lock);
	target = port->watch;
	WRITE_ONCE(port->watch, NULL);
	macho_watch_update(target);
	macho_importance_unbind_locked(port);
}

static void macho_watch_free(struct macho_watch_target *target)
{
	if (!target)
		return;
	for (unsigned int i = 0; i < target->count; i++) {
		struct macho_endpoint *port = target->ports[i];

		if (!port)
			continue;
		scoped_guard(mutex, &macho_watch_lock) {
			if (port->watch == target)
				WRITE_ONCE(port->watch, NULL);
			if (port->importance_watch == target)
				port->importance_watch = NULL;
		}
		macho_endpoint_put(port);
	}
	put_pid(target->thread);
	kfree(target);
}

static void macho_watch_begin(struct macho_endpoint *port, struct macho_watch_wait *wait)
{
	struct macho_qos qos;

	if (!wait || !READ_ONCE(port->watch))
		return;
	if (macho_sched_decode_qos(macho_sched_current_priority(), &qos))
		return;
	if (WARN_ON_ONCE(qos.penalty >= MACHO_WATCH_QOS_LEVELS))
		return;
	guard(mutex)(&macho_watch_lock);
	if (!port->watch)
		return;
	wait->port = macho_endpoint_get(port);
	wait->penalty = qos.penalty;
	port->watch_waiters[qos.penalty]++;
	macho_watch_update(port->watch);
}

static void macho_watch_end(struct macho_watch_wait *wait)
{
	struct macho_endpoint *port = wait->port;

	if (!port)
		return;
	scoped_guard(mutex, &macho_watch_lock) {
		port->watch_waiters[wait->penalty]--;
		if (port->watch)
			macho_watch_update(port->watch);
	}
	macho_endpoint_put(port);
}

struct macho_no_senders {
	struct work_struct delivery;
	struct macho_msg *msg;
};

#define MACH_NOTIFY_PORT_DELETED 65
#define MACH_NOTIFY_SEND_POSSIBLE 66
#define MACH_NOTIFY_PORT_DESTROYED 69
#define MACH_NOTIFY_NO_SENDERS 70
#define MACH_NOTIFY_SEND_ONCE 71
#define MACH_NOTIFY_DEAD_NAME 72

static void macho_no_senders_queue(struct macho_endpoint *endpoint, u32 id)
{
	struct macho_no_senders *request = endpoint->no_senders;
	struct macho_msg_header *header;

	lockdep_assert_held(&endpoint->send_lock);
	if (!request)
		return;
	endpoint->no_senders = NULL;
	header = (void *)request->msg->data;
	header->id = id;
	if (id == MACH_NOTIFY_NO_SENDERS)
		request->msg->data[8] = (u32)atomic_read(&endpoint->make_send_count);
	else
		header->size = request->msg->size = sizeof(*header);
	/*
	 * Rights can be released under the observed endpoint's lock or a lock
	 * protecting another message. Unlink here and enqueue without either
	 * lock so self-notifications cannot recurse into endpoint locking.
	 */
	schedule_work(&request->delivery);
}

static void macho_send_acquire(struct macho_endpoint *endpoint, bool make)
{
	if (likely(!make) && atomic_inc_not_zero(&endpoint->send_holders))
		return;
	guard(mutex)(&endpoint->send_lock);
	if (make)
		atomic_inc(&endpoint->make_send_count);
	atomic_inc(&endpoint->send_holders);
}

static void macho_send_release(struct macho_endpoint *endpoint)
{
	if (likely(atomic_add_unless(&endpoint->send_holders, -1, 1)))
		return;
	guard(mutex)(&endpoint->send_lock);
	if (atomic_dec_and_test(&endpoint->send_holders) && !endpoint->dead)
		macho_no_senders_queue(endpoint, MACH_NOTIFY_NO_SENDERS);
}

struct macho_endpoint *macho_send_hold(struct macho_endpoint *endpoint)
{
	if (endpoint)
		macho_send_acquire(endpoint, false);
	return macho_endpoint_get(endpoint);
}

struct macho_endpoint *macho_make_send_hold(struct macho_endpoint *endpoint)
{
	macho_send_acquire(endpoint, true);
	return macho_endpoint_get(endpoint);
}

void macho_send_drop(struct macho_endpoint *endpoint)
{
	if (endpoint)
		macho_send_release(endpoint);
	macho_endpoint_put(endpoint);
}

static void macho_send_once_release(struct macho_endpoint *endpoint)
{
	if (endpoint->exception_reply) {
		if (atomic_dec_and_test(&endpoint->send_once_holders))
			wake_up_interruptible_all(&endpoint->readable);
	} else {
		atomic_dec(&endpoint->send_once_holders);
	}
}

static void macho_entry_set_refs(struct macho_ipc_port *port, u16 refs)
{
	if (port->endpoint && !port->special_reply && !!port->refs != !!refs) {
		if (port->send_once) {
			if (refs)
				atomic_inc(&port->endpoint->send_once_holders);
			else
				macho_send_once_release(port->endpoint);
		} else if (refs) {
			macho_send_acquire(port->endpoint, false);
		} else {
			macho_send_release(port->endpoint);
		}
	}
	WRITE_ONCE(port->refs, refs);
}

static bool macho_destination_send_once(u32 disposition)
{
	return disposition == MACH_MSG_TYPE_PORT_SEND_ONCE ||
	       disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

static void macho_msg_hold_destination(struct macho_msg *msg,
				       struct macho_endpoint *endpoint, u32 disposition)
{
	msg->destination_once = macho_destination_send_once(disposition);
	if (msg->destination_once) {
		atomic_inc(&endpoint->send_once_holders);
		msg->destination_right = macho_endpoint_get(endpoint);
	} else if (disposition == MACH_MSG_TYPE_MAKE_SEND) {
		msg->destination_right = macho_make_send_hold(endpoint);
	} else {
		msg->destination_right = macho_send_hold(endpoint);
	}
}

static bool macho_inline_is_send_once(const struct macho_inline_right *right)
{
	return right->disposition == MACH_MSG_TYPE_PORT_SEND_ONCE ||
	       right->disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

static void macho_inline_send_once_dispose(struct macho_inline_right *right);

/* Arrays, registered task ports and spawn plans own the same send capability. */
struct macho_pthread_boost {
	struct hlist_node node;
	u64 resource;
	u32 count;
	u8 tier;
};

struct macho_thread_object {
	refcount_t refs;
	struct rcu_head rcu;
	struct pid *pid, *tgid;
	struct macho_task_generation generation;
	struct macho_endpoint *lifetime;
	u64 id;
	u32 owner_name;
	u32 time_constraint[4];
	u32 timeshare;
	s32 precedence;
	u32 affinity_tag;
	u32 background_priority;
	u32 latency_qos;
	u32 throughput_qos;
	struct mutex boost_lock;
	struct hlist_head boosts;
	bool time_constraint_set;
	bool timeshare_set;
	struct macho_exception_action actions[MACHO_EXCEPTION_TYPES];
};

static struct macho_thread_object *macho_thread_object_get(struct macho_thread_object *object)
{
	if (object)
		refcount_inc(&object->refs);
	return object;
}

static void macho_thread_object_free_rcu(struct rcu_head *rcu)
{
	struct macho_thread_object *object =
		container_of(rcu, struct macho_thread_object, rcu);

	put_pid(object->pid);
	put_pid(object->tgid);
	kfree(object);
}

static void macho_thread_clear_boosts(struct macho_thread_object *object)
{
	struct macho_pthread_boost *boost;
	struct hlist_node *tmp;

	hlist_for_each_entry_safe(boost, tmp, &object->boosts, node) {
		hlist_del(&boost->node);
		kfree(boost);
	}
}

static void macho_thread_object_put(struct macho_thread_object *object)
{
	if (object && refcount_dec_and_test(&object->refs)) {
		macho_thread_clear_boosts(object);
		for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++)
			macho_send_drop(object->actions[i].port);
		macho_endpoint_put(object->lifetime);
		call_rcu(&object->rcu, macho_thread_object_free_rcu);
	}
}

static void macho_ool_right_get(const struct macho_ool_right *right)
{
	macho_thread_object_get(right->thread.object);
	macho_send_hold(right->endpoint);
	macho_io_service_get(right->service);
	macho_audit_session_get(right->audit_session);
}

static void macho_ool_right_put(const struct macho_ool_right *right)
{
	macho_thread_object_put(right->thread.object);
	macho_send_drop(right->endpoint);
	macho_io_service_put(right->service);
	macho_audit_session_put(right->audit_session);
}

static void macho_msg_release_rights(struct macho_msg *msg)
{
	if (unlikely(msg->transferred_value)) {
		macho_io_abort_transfer(msg->transferred_kind, msg->transferred_value);
		if (msg->transferred_kind == MACHO_PORT_MEMORY_ENTRY)
			macho_memory_entry_put((void *)(unsigned long)msg->transferred_value);
	}
	if (unlikely(msg->hid_owner))
		mmdrop(msg->hid_owner);
	if (msg->reply_send) {
		macho_send_drop(msg->reply_endpoint);
	} else if (msg->reply_endpoint) {
		macho_send_once_release(msg->reply_endpoint);
		macho_endpoint_put(msg->reply_endpoint);
	}
	if (msg->destination_once) {
		macho_send_once_release(msg->destination_right);
		macho_endpoint_put(msg->destination_right);
	} else if (likely(msg->destination_right)) {
		macho_send_drop(msg->destination_right);
	}
	if (unlikely(msg->registration_send))
		macho_send_drop(msg->registration_send);
	if (unlikely(msg->transfer_endpoint)) {
		if (msg->transfer_send) {
			macho_send_drop(msg->transfer_endpoint);
		} else {
			macho_send_once_release(msg->transfer_endpoint);
			macho_endpoint_put(msg->transfer_endpoint);
		}
	}
	if (unlikely(msg->notification_destination)) {
		macho_send_once_release(msg->notification_destination);
		macho_endpoint_put(msg->notification_destination);
	}
	if (likely(msg->sender))
		put_cred(msg->sender);
	if (likely(msg->sender_pid))
		put_pid(msg->sender_pid);
	if (unlikely(msg->inline_count)) {
		for (u32 i = 0; i < msg->inline_count; i++) {
			struct macho_inline_right *right = &msg->inline_ports[i];

			if (right->disposition == MACH_MSG_TYPE_PORT_RECEIVE)
				macho_endpoint_put(right->endpoint);
			else if (macho_inline_is_send_once(right))
				macho_inline_send_once_dispose(right);
			else
				macho_send_drop(right->endpoint);
			macho_endpoint_put(right->task_lifetime);
			put_pid(right->task);
			macho_thread_object_put(right->thread.object);
			if (right->object_kind == MACHO_PORT_IO_SERVICE)
				macho_io_service_put(right->registry_service);
			if (right->object_kind == MACHO_PORT_AUDIT_SESSION)
				macho_audit_session_put(right->audit_session);
		}
	}
	if (unlikely(msg->inline_ports && !msg->inline_ports_embedded))
		kfree(msg->inline_ports);
	if (unlikely(msg->bank_reply))
		macho_bank_account_put(msg->bank_reply);
	if (unlikely(msg->bank_origin))
		macho_bank_account_put(msg->bank_origin);
	if (unlikely(msg->ool_count)) {
		for (u32 i = 0; i < msg->ool_count; i++)
			macho_ool_right_put(&msg->ool_ports[i]);
	}
	if (unlikely(msg->ool_ports))
		kvfree(msg->ool_ports);
	if (unlikely(msg->ool_data))
		kvfree(msg->ool_data);
	if (unlikely(msg->registered_reply)) {
		for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
			macho_ool_right_put(&msg->registered_reply[i]);
		kfree(msg->registered_reply);
	}
	if (unlikely(msg->aux && !msg->aux_embedded))
		kfree(msg->aux);
}

static void macho_msg_release(struct macho_msg *msg)
{
	macho_msg_release_rights(msg);
	if (likely(!is_vmalloc_addr(msg)))
		kfree(msg);
	else
		kvfree(msg);
}

static void macho_msg_abandon(struct macho_msg *msg);
static bool macho_service_holds_leaf_receivers(const struct macho_endpoint *service,
					       const struct macho_msg *msg);

/* The port name owns the request storage; the observed endpoint owns the
 * lock and the live subscription list, including names in other tasks.
 * Delivery never needs the observing task's IPC namespace lock. */
struct macho_name_request {
	struct list_head link;
	struct macho_msg *notification;
	bool dead_uref, send_possible, armed;
};

static struct macho_msg *macho_notification_take(struct macho_name_request *request, u32 id)
{
	struct macho_msg *msg = request->notification;
	struct macho_msg_header *header = (void *)msg->data;

	list_del_init(&request->link);
	request->notification = NULL;
	header->id = id;
	return msg;
}

/*
 * Pending requests hold send-once rights, not queue slots. The request
 * and its message are already charged to the allocator. Account for queue
 * capacity only at delivery, when the kernel message is actually queued.
 */
static void macho_notification_deliver(struct macho_msg *msg)
{
	if (macho_endpoint_enqueue(msg->notification_destination, msg, false, NULL))
		macho_msg_release(msg);
}

static void macho_notifications_deliver(struct list_head *ready)
{
	struct macho_msg *msg, *next;

	list_for_each_entry_safe(msg, next, ready, list) {
		list_del(&msg->list);
		macho_notification_deliver(msg);
	}
}

/* Both the arm decision and the capacity transition use endpoint->lock.
 * Deliver after dropping those locks: the same endpoint can receive its own
 * notification, and observers in different namespaces can notify each other.
 */
static void macho_send_possible_collect(struct macho_endpoint *endpoint,
					 struct list_head *ready)
{
	struct macho_name_request *request, *next;
	struct macho_msg *msg;

	lockdep_assert_held(&endpoint->lock);
	if (endpoint->dead || endpoint->slots_used >= endpoint->qlimit)
		return;

	guard(mutex)(&endpoint->notify_lock);
	list_for_each_entry_safe(request, next, &endpoint->notifications, link) {
		if (!request->armed)
			continue;
		msg = macho_notification_take(request, MACH_NOTIFY_SEND_POSSIBLE);
		list_add_tail(&msg->list, ready);
	}
}

static void macho_no_senders_deliver(struct work_struct *delivery)
{
	struct macho_no_senders *request = container_of(delivery, struct macho_no_senders,
						       delivery);
	struct macho_msg *msg = request->msg;

	if (macho_endpoint_enqueue(msg->notification_destination, msg, false, NULL))
		macho_msg_release(msg);
	kfree(request);
}

/* Called with receive-side serialization before dropping message-held rights. */
static void macho_no_senders_close(struct macho_endpoint *endpoint)
{
	lockdep_assert_held(&endpoint->lock);
	guard(mutex)(&endpoint->send_lock);
	WRITE_ONCE(endpoint->dead, true);
	macho_no_senders_queue(endpoint, MACH_NOTIFY_SEND_ONCE);
}

static void macho_collect_dead_names(struct macho_endpoint *endpoint, struct list_head *ready)
{
	struct macho_name_request *request, *next;

	lockdep_assert_held(&endpoint->notify_lock);
	list_for_each_entry_safe(request, next, &endpoint->notifications, link) {
		struct macho_msg *msg;

		request->dead_uref = true;
		msg = macho_notification_take(request, MACH_NOTIFY_DEAD_NAME);
		list_add_tail(&msg->list, ready);
	}
}

static void macho_notify_endpoint_death(struct macho_endpoint *endpoint)
{
	LIST_HEAD(ready);

	scoped_guard(mutex, &endpoint->notify_lock)
		macho_collect_dead_names(endpoint, &ready);
	macho_notifications_deliver(&ready);
}

static void macho_task_lifetime_close(struct macho_endpoint *lifetime)
{
	LIST_HEAD(ready);

	if (!lifetime)
		return;
	/* Order death and removal of a watched name on the same lock. */
	scoped_guard(mutex, &lifetime->notify_lock) {
		WRITE_ONCE(lifetime->dead, true);
		macho_collect_dead_names(lifetime, &ready);
	}
	macho_notifications_deliver(&ready);
	macho_endpoint_put(lifetime);
}

/* Releasing a name consumes its outstanding interest. A dead-name message
 * also carries a dead-name user reference, independently of existing refs. */
static bool macho_notify_remove_name(struct macho_ipc_port *port, bool destroying)
{
	struct macho_name_request *request = port->request;
	struct macho_endpoint *endpoint = port->endpoint ?: port->task_lifetime;
	struct macho_msg *msg = NULL;
	bool retain;

	if (!request)
		return false;
	scoped_guard(mutex, &endpoint->notify_lock) {
		if (request->notification)
			msg = macho_notification_take(request, MACH_NOTIFY_PORT_DELETED);
		retain = request->dead_uref && !destroying;
		if (retain)
			macho_entry_set_refs(port, 1);
		port->request = NULL;
	}
	kfree(request);
	if (msg)
		macho_notification_deliver(msg);
	return retain;
}

static bool macho_task_name_fold_dead_ref(struct macho_ipc_port *port)
{
	struct macho_endpoint *lifetime = port->task_lifetime;

	guard(mutex)(&lifetime->notify_lock);
	/* Account for the notification's extra uref before changing the count. */
	if (port->request && port->request->dead_uref) {
		port->request->dead_uref = false;
		if (port->refs < U16_MAX)
			port->refs++;
	}
	return lifetime->dead;
}

/*
 * The carrier message holds the destination alive until the moved receive
 * right is installed or destroyed. Backups can themselves be backed up.
 * Donations follow the chain of in-transit receivers all the way to its
 * current owner, including changes while either receive right is in transit.
 * macho_watch_lock serializes cross-endpoint changes to these counts.
 */
static void macho_importance_delta(struct macho_endpoint *endpoint, s64 delta)
{
	lockdep_assert_held(&macho_watch_lock);
	for (; endpoint; endpoint = endpoint->importance_destination) {
		endpoint->boost_count += delta;
		macho_watch_assertions_delta(endpoint->importance_watch, delta);
	}
}

static void macho_importance_detach(struct macho_endpoint *endpoint)
{
	struct macho_endpoint *destination;

	guard(mutex)(&macho_watch_lock);
	destination = endpoint->importance_destination;
	if (destination) {
		endpoint->importance_destination = NULL;
		macho_importance_delta(destination, -(s64)endpoint->boost_count);
	}
}

static void macho_importance_discard(struct macho_endpoint *endpoint)
{
	struct macho_msg *msg;
	unsigned int donations = 0;

	lockdep_assert_held(&endpoint->lock);
	list_for_each_entry(msg, &endpoint->messages, list)
		donations += msg->importance_donation;
	if (donations) {
		guard(mutex)(&macho_watch_lock);
		macho_importance_delta(endpoint, -(int)donations);
	}
}

static void macho_host_special_dead(struct macho_endpoint *endpoint);

static void macho_endpoint_retire(struct macho_endpoint *endpoint, struct list_head *discard)
{
	struct macho_msg *notification;

	mutex_lock(&endpoint->lock);
	notification = endpoint->port_destroyed;
	endpoint->port_destroyed = NULL;
	macho_importance_detach(endpoint);
	macho_watch_unbind(endpoint);
	if (notification) {
		/* Retire the old receive ownership before publishing the carrier. */
		endpoint->receive_in_transit = true;
		WRITE_ONCE(endpoint->receive_epoch, endpoint->receive_epoch + 1);
		endpoint->sequence = 0;
		scoped_guard(mutex, &endpoint->send_lock)
			atomic_set(&endpoint->make_send_count, 0);
		notification->inline_ports[0].endpoint = macho_endpoint_get(endpoint);
		notification->move_receive = true;
		mutex_unlock(&endpoint->lock);
		wake_up_interruptible_all(&endpoint->readable);
		if (!macho_endpoint_enqueue(notification->notification_destination,
					    notification, false, NULL))
			return;
		/* Delivery failed. The request is consumed and the port is destroyed. */
		macho_msg_release(notification);
		mutex_lock(&endpoint->lock);
	}
	endpoint->receive_in_transit = false;
	macho_no_senders_close(endpoint);
	macho_importance_discard(endpoint);
	list_splice_init(&endpoint->messages, discard);
	WRITE_ONCE(endpoint->slots_used, endpoint->slots_used - endpoint->queued);
	endpoint->queued = 0;
	macho_member_wake_sets(endpoint);
	mutex_unlock(&endpoint->lock);
	wake_up_interruptible_all(&endpoint->readable);
	wake_up_interruptible_all(&endpoint->writable);
	macho_notify_endpoint_death(endpoint);
	macho_host_special_dead(endpoint);
}

static void macho_retire_receivers(struct macho_msg *msg, struct list_head *discard)
{
	msg->move_receive = false;
	for (u32 i = 0; i < msg->inline_count; i++) {
		struct macho_inline_right *right = &msg->inline_ports[i];

		if (right->endpoint && right->disposition == MACH_MSG_TYPE_PORT_RECEIVE)
			macho_endpoint_retire(right->endpoint, discard);
	}
}

/*
 * Keep carriers alive behind their children, without recursing through a
 * chain of undelivered port-destroyed notifications on the kernel stack.
 */
static void macho_discard_messages(struct list_head *discard)
{
	struct macho_msg *msg;

	while ((msg = list_first_entry_or_null(discard, struct macho_msg, list))) {
		if (msg->move_receive) {
			macho_retire_receivers(msg, discard);
			continue;
		}
		list_del(&msg->list);
		macho_msg_abandon(msg);
	}
}

static void macho_endpoint_kill(struct macho_endpoint *endpoint)
{
	LIST_HEAD(discard);

	macho_endpoint_retire(endpoint, &discard);
	macho_discard_messages(&discard);
}

static void macho_msg_drop_receive(struct macho_msg *msg)
{
	if (msg->move_receive) {
		LIST_HEAD(discard);

		macho_retire_receivers(msg, &discard);
		macho_discard_messages(&discard);
	}
}

void macho_msg_free(struct macho_msg *msg)
{
	if (unlikely(msg->move_receive))
		macho_msg_drop_receive(msg);
	macho_msg_release(msg);
}

/* The notification takes ownership of an already accounted send-once right. */
static void macho_send_once_notify(struct macho_msg *msg, struct macho_endpoint *endpoint)
{
	struct macho_msg_header *header = (void *)msg->data;

	msg->size = sizeof(*header);
	msg->destination_right = endpoint;
	msg->destination_once = true;
	header->bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
	header->size = msg->size;
	header->id = MACH_NOTIFY_SEND_ONCE;
	if (macho_endpoint_enqueue(endpoint, msg, true, NULL))
		macho_msg_release(msg);
}

static void macho_inline_send_once_dispose(struct macho_inline_right *right)
{
	struct macho_endpoint *endpoint = right->endpoint;
	unsigned int words = (sizeof(struct macho_msg_header) +
			      sizeof(struct macho_av_trailer)) / sizeof(u32);
	struct macho_msg *notification;

	if (!endpoint)
		return;
	/* Failed copyin retains the sender's right; successful copyout owns it. */
	if (right->committed && !right->output && !endpoint->exception_reply &&
	    !READ_ONCE(endpoint->dead)) {
		notification = kzalloc(struct_size(notification, data, words), GFP_KERNEL_ACCOUNT);
		if (notification) {
			macho_send_once_notify(notification, endpoint);
			return;
		}
	}
	macho_send_once_release(endpoint);
	macho_endpoint_put(endpoint);
}

/* Taking a right out of the namespace for a send or transfer uses set_refs. */
static void macho_entry_destroy_refs(struct macho_ipc_port *port)
{
	unsigned int words = (sizeof(struct macho_msg_header) +
			      sizeof(struct macho_av_trailer)) / sizeof(u32);
	struct macho_endpoint *endpoint = port->endpoint;
	struct macho_msg *msg;

	if (port->refs && port->send_once && !endpoint->exception_reply &&
	    !READ_ONCE(endpoint->dead)) {
		msg = kzalloc(struct_size(msg, data, words), GFP_KERNEL_ACCOUNT);
		if (msg) {
			WRITE_ONCE(port->refs, 0);
			macho_send_once_notify(msg, macho_endpoint_get(endpoint));
			return;
		}
	}
	macho_entry_set_refs(port, 0);
}

/*
 * An accepted request's unclaimed reply right becomes the notification's
 * destination. The original allocation already has room for its trailer.
 * Queue only after releasing the destroyed endpoint's lock.
 */
static void macho_msg_abandon(struct macho_msg *msg)
{
	struct macho_endpoint *reply = msg->reply_endpoint;
	struct macho_msg_header *header = (void *)msg->data;

	if (!reply || msg->reply_send || reply->exception_reply || READ_ONCE(reply->dead)) {
		macho_msg_free(msg);
		return;
	}

	macho_msg_drop_receive(msg);
	msg->reply_endpoint = NULL;
	macho_msg_release_rights(msg);
	memset(msg, 0, sizeof(*msg));
	memset(msg->data, 0, sizeof(*header) + sizeof(struct macho_av_trailer));
	macho_send_once_notify(msg, reply);
}

static int macho_bootstrap_open(struct inode *inode, struct file *file)
{
	file->private_data = macho_endpoint_alloc();
	return file->private_data ? 0 : -ENOMEM;
}

static int macho_bootstrap_send_release(struct inode *inode, struct file *file)
{
	macho_send_drop(file->private_data);
	return 0;
}

static const struct file_operations macho_bootstrap_send_fops = {
	.release = macho_bootstrap_send_release,
};

static int macho_bootstrap_receive_release(struct inode *inode, struct file *file)
{
	struct macho_endpoint *endpoint = file->private_data;

	/* Final fput cannot race with a claim holding a reference to file. */
	if (!endpoint->claimed)
		macho_endpoint_kill(endpoint);
	macho_endpoint_put(endpoint);
	return 0;
}

static long macho_bootstrap_pid_send_fd(int __user *upid)
{
	struct macho_endpoint *endpoint = NULL;
	struct task_struct *task;
	struct mm_struct *mm;
	struct macho_ipc *ipc;
	int pid_nr, fd;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (get_user(pid_nr, upid))
		return -EFAULT;
	if (pid_nr <= 0)
		return -EINVAL;

	rcu_read_lock();
	task = pid_task(find_vpid(pid_nr), PIDTYPE_TGID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm)
		return -ENOENT;

	ipc = darwin_mm_ipc(mm);
	if (ipc) {
		mutex_lock(&ipc->lock);
		endpoint = macho_send_hold(ipc->bootstrap);
		mutex_unlock(&ipc->lock);
	}
	mmput(mm);
	if (!endpoint)
		return -ENOENT;

	fd = anon_inode_getfd("[macho-bootstrap-send]", &macho_bootstrap_send_fops,
			      endpoint, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		macho_send_drop(endpoint);
	return fd;
}

static long macho_bootstrap_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct macho_endpoint *endpoint = file->private_data;
	int fd;

	if (cmd == MACHO_BOOTSTRAP_PID_SEND_FD)
		return macho_bootstrap_pid_send_fd((int __user *)arg);
	if (cmd != MACHO_BOOTSTRAP_SEND_FD)
		return -ENOTTY;
	if (arg)
		return -EINVAL;
	macho_send_hold(endpoint);
	fd = anon_inode_getfd("[macho-bootstrap-send]", &macho_bootstrap_send_fops,
			      endpoint, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		macho_send_drop(endpoint);
	return fd;
}

static const struct file_operations macho_bootstrap_receive_fops = {
	.open = macho_bootstrap_open,
	.unlocked_ioctl = macho_bootstrap_ioctl,
	.release = macho_bootstrap_receive_release,
};

static struct miscdevice macho_bootstrap_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "macho-bootstrap",
	.fops = &macho_bootstrap_receive_fops,
	.mode = 0600,
};

static int __init macho_bootstrap_init(void)
{
	return misc_register(&macho_bootstrap_device);
}
device_initcall(macho_bootstrap_init);

static struct macho_endpoint *macho_bootstrap_snapshot(void)
{
	CLASS(fd_raw, f)(MACHO_BOOTSTRAP_FD);
	struct file *file = fd_file(f);

	if (fd_empty(f) || file->f_op != &macho_bootstrap_send_fops)
		return NULL;
	return macho_send_hold(file->private_data);
}

/* ipc->lock precedes any endpoint lock. Each entry owns an endpoint reference. */
static unsigned int macho_endpoint_copyout_locked(struct macho_ipc *ipc,
						  struct macho_endpoint *endpoint,
						  bool receive, bool send_once, bool *added)
{
	struct macho_ipc_port *port;
	int name;

	lockdep_assert_held(&ipc->lock);
	if (added)
		*added = false;
	if (endpoint->kobject && (receive || send_once))
		return 0;
	if (endpoint->fileport &&
	    (receive || send_once || (!macho_is_memory_entry(endpoint->fileport) &&
				     security_file_receive(endpoint->fileport))))
		return 0;
	/* Ordinary send rights for one endpoint share a name in each task. */
	if (!receive && !send_once) {
		u64 hash = macho_port_obj_hash(MACHO_PORT_LOCAL, (unsigned long)endpoint);

		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->endpoint != endpoint || port->send_once)
				continue;
			if (port->refs < U16_MAX) {
				macho_entry_set_refs(port, port->refs + 1);
				if (added)
					*added = true;
			}
			return port->name;
		}
	}
	port = kzalloc(sizeof(*port), GFP_KERNEL_ACCOUNT);
	if (!port)
		return 0;
	port->endpoint = macho_endpoint_get(endpoint);
	port->receive = receive;
	port->send_once = send_once;
	macho_entry_set_refs(port, !receive);
	name = macho_port_alloc(ipc, port, true);
	if (name < 0) {
		macho_entry_set_refs(port, 0);
		macho_endpoint_put(port->endpoint);
		kfree(port);
		return 0;
	}
	if (added)
		*added = !receive;
	return name;
}

unsigned int macho_endpoint_name_locked(struct macho_ipc *ipc,
					      struct macho_endpoint *endpoint,
					      bool receive, bool send_once)
{
	return macho_endpoint_copyout_locked(ipc, endpoint, receive, send_once, NULL);
}

static u32 macho_bootstrap_claim(struct macho_ipc *ipc, unsigned int fd)
{
	CLASS(fd_raw, f)(fd);
	struct file *file = fd_file(f);
	struct macho_endpoint *endpoint;
	u32 name = 0;

	if (fd_empty(f) || file->f_op != &macho_bootstrap_receive_fops)
		return 0;
	endpoint = file->private_data;
	mutex_lock(&ipc->lock);
	mutex_lock(&endpoint->lock);
	if (!endpoint->claimed && !endpoint->dead) {
		name = macho_endpoint_name_locked(ipc, endpoint, true, false);
		if (name)
			endpoint->claimed = true;
	}
	mutex_unlock(&endpoint->lock);
	mutex_unlock(&ipc->lock);
	return name;
}

struct macho_spawn_exception_entry {
	u32 mask;
	struct macho_exception_action action;
};

struct macho_spawn_special_ports {
	struct macho_endpoint *bootstrap;
	struct macho_endpoint *task_access;
	struct macho_endpoint *debug_control;
	bool has_bootstrap, has_task_access, has_debug_control;
	unsigned int exception_count;
	struct macho_spawn_exception_entry exceptions[MACHO_EXCEPTION_TYPES];
};

struct macho_spawn_bootstrap {
	struct macho_spawn_special_ports special;
};

struct macho_spawn_ports {
	struct macho_spawn_special_ports special;
	struct macho_ool_right rights[MACH_REGISTERED_PORT_COUNT];
	struct macho_audit_session *audit;
	unsigned int registered, watched;
	struct macho_endpoint *watch[];
};

/* Publish a fresh namespace with a coherent snapshot of inherited rights. */
static struct macho_ipc *macho_ipc_install(struct mm_struct *mm, struct macho_ipc *parent,
					   bool inherit_launcher_fd,
					   const struct macho_spawn_special_ports *special,
					   const struct macho_ool_right *registered_override,
					   bool inherit_exceptions)
{
	static atomic_t next_pidversion = ATOMIC_INIT(0);
	static atomic64_t next_ledger_id = ATOMIC64_INIT(0);
	struct darwin_mm *dmm = darwin_mm_ensure(mm);
	struct macho_ipc *ipc, *existing;

	if (!dmm)
		return NULL;
	ipc = kzalloc(sizeof(*ipc), GFP_KERNEL_ACCOUNT);
	if (!ipc)
		return NULL;
	ipc->port_table_end = MACH_PORT_TABLE_INITIAL;
	ipc->generations = kvzalloc(ipc->port_table_end, GFP_KERNEL_ACCOUNT);
	if (!ipc->generations) {
		kfree(ipc);
		return NULL;
	}
	mutex_init(&ipc->lock);
	INIT_LIST_HEAD(&ipc->owned_semaphores);
	macho_task_control_init(ipc);
	idr_init(&ipc->ports);
	hash_init(ipc->port_by_obj);
	if (parent) {
		mutex_lock(&parent->lock);
		memcpy(ipc->executable_uuid, parent->executable_uuid, sizeof(ipc->executable_uuid));
		if (!special || !special->has_bootstrap)
			ipc->bootstrap = macho_send_hold(parent->bootstrap);
		if (!special || !special->has_task_access)
			ipc->task_access = macho_send_hold(parent->task_access);
		if (!registered_override) {
			for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++) {
				ipc->registered_ports[i] = parent->registered_ports[i];
				macho_ool_right_get(&ipc->registered_ports[i]);
			}
		}
		mutex_unlock(&parent->lock);
	} else if (inherit_launcher_fd && (!special || !special->has_bootstrap)) {
		ipc->bootstrap = macho_bootstrap_snapshot();
	}
	if (registered_override) {
		for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++) {
			ipc->registered_ports[i] = registered_override[i];
			macho_ool_right_get(&ipc->registered_ports[i]);
		}
	}
	if (special) {
		if (special->has_bootstrap)
			ipc->bootstrap = macho_send_hold(special->bootstrap);
		if (special->has_task_access)
			ipc->task_access = macho_send_hold(special->task_access);
		if (special->has_debug_control)
			ipc->debug_control = macho_send_hold(special->debug_control);
	}
	if (parent && inherit_exceptions)
		macho_task_exception_inherit(ipc, parent);
	if (special) {
		for (unsigned int i = 0; i < special->exception_count; i++)
			macho_task_exception_install(ipc, special->exceptions[i].mask,
						     &special->exceptions[i].action);
	}

	/* Each Mach fork or exec gets a new identity for its PID. */
	do {
		ipc->pidversion = atomic_inc_return_relaxed(&next_pidversion);
	} while (!ipc->pidversion);
	ipc->ledger_id = atomic64_inc_return_relaxed(&next_ledger_id);

	existing = cmpxchg(&dmm->ipc, NULL, ipc);
	if (existing) {
		macho_task_control_destroy(ipc);
		macho_send_drop(ipc->debug_control);
		macho_send_drop(ipc->task_access);
		macho_send_drop(ipc->bootstrap);
		for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
			macho_ool_right_put(&ipc->registered_ports[i]);
		idr_destroy(&ipc->ports);
		kvfree(ipc->generations);
		kfree(ipc);
		return existing;
	}
	return ipc;
}

/* These units belong to the Darwin task's conclave ledger. Conventional
 * process memory and Linux resource limits are separate accounting domains.
 */
void macho_spawn_conclave_limit(u32 megabytes)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);

	if (darwin_mm_is_macho(current->mm) && ipc)
		WRITE_ONCE(ipc->conclave_mb, megabytes);
}

#define MACHO_MEMORYSTATUS_GET_PRIORITY_LIST		1
#define MACHO_MEMORYSTATUS_GET_MEMLIMIT_PROPERTIES	8
#define MACHO_MEMORYSTATUS_GET_CONCLAVE_LIMIT		38
#define MACHO_MEMORYSTATUS_TRACKED			0x008
#define MACHO_MEMORYSTATUS_DIRTY			0x020
#define MACHO_MEMORYSTATUS_ACTIVE			0x080

struct macho_memorystatus_priority {
	s32 pid, band;
	u64 user_data;
	s32 limit;
	u32 state;
};

struct macho_memorystatus_memlimits {
	s32 active;
	u32 active_flags;
	s32 inactive;
	u32 inactive_flags;
	u32 increase;
	u32 increase_bytes;
};

static_assert(sizeof(struct macho_memorystatus_priority) == 24);
static_assert(sizeof(struct macho_memorystatus_memlimits) == 24);

static bool macho_thread_has_live_mm(struct task_struct *thread);
static struct task_struct *macho_lock_live_thread(struct task_struct *task);

long macho_memorystatus(u32 command, pid_t pid, void __user *buffer, size_t buffer_size)
{
	struct user_namespace *owner = task_active_pid_ns(current)->user_ns;
	struct task_struct *target, *thread;
	struct mm_struct *mm = NULL;
	long result;

	if (!uid_eq(current_euid(), make_kuid(owner, 0)) || !ns_capable(owner, CAP_SYS_RESOURCE))
		return -EPERM;
	if (buffer_size > SZ_64K)
		return -EINVAL;
	switch (command) {
	case MACHO_MEMORYSTATUS_GET_PRIORITY_LIST:
		if (!pid) {
			struct pid_namespace *ns = task_active_pid_ns(current);
			struct macho_memorystatus_priority *entries __free(kvfree) = NULL;
			struct task_struct *p;
			size_t max_entries = buffer ? buffer_size / sizeof(*entries) : 0;
			size_t count = 0;

			if (buffer && !max_entries)
				return 0;
			if (buffer) {
				entries = kvcalloc(max_entries, sizeof(*entries),
						   GFP_KERNEL_ACCOUNT);
				if (!entries)
					return -ENOMEM;
			}
			rcu_read_lock();
			for_each_process(p) {
				struct mm_struct *pmm;
				pid_t ppid;

				if ((READ_ONCE(p->flags) & PF_KTHREAD) ||
				    task_active_pid_ns(p) != ns ||
				    !atomic_read(&p->signal->live))
					continue;
				task_lock(p);
				pmm = p->mm;
				if (pmm && darwin_mm_is_macho(pmm)) {
					const struct darwin_mm *dmm = darwin_mm_ro(pmm);
					u8 dirty_state = READ_ONCE(dmm->dirty_state);
					u32 active_limit = READ_ONCE(dmm->memlimit_active_mb);
					u32 inactive_limit = READ_ONCE(dmm->memlimit_inactive_mb);
					bool active = active_limit != inactive_limit ?
						macho_memlimit_uses_active(dirty_state) :
						(!(dirty_state & MACHO_PROC_DIRTY_TRACKED) ||
						 (dirty_state & MACHO_PROC_DIRTY_IS_DIRTY));

					ppid = task_tgid_nr_ns(p, ns);
					if (ppid > 0) {
						if (entries && count < max_entries) {
							entries[count] = (struct macho_memorystatus_priority) {
								.pid = ppid,
								.band = READ_ONCE(dmm->jetsam_band) ?:
									MACHO_JETSAM_PRIORITY_DEFAULT,
								.limit = (active ? active_limit : inactive_limit) ?: -1,
								.state = active ? MACHO_MEMORYSTATUS_ACTIVE : 0,
							};
							if (dirty_state & MACHO_PROC_DIRTY_TRACKED) {
								entries[count].state |= MACHO_MEMORYSTATUS_TRACKED;
								if (dirty_state & MACHO_PROC_DIRTY_IS_DIRTY)
									entries[count].state |= MACHO_MEMORYSTATUS_DIRTY;
							}
						}
						count++;
					}
				}
				task_unlock(p);
				if (entries && count >= max_entries)
					break;
			}
			rcu_read_unlock();
			if (!buffer)
				return (long)(count * sizeof(*entries));
			if (count && copy_to_user(buffer, entries, count * sizeof(*entries)))
				return -EFAULT;
			return (long)(count * sizeof(*entries));
		}
		if (!buffer)
			return sizeof(struct macho_memorystatus_priority);
		if (buffer_size != sizeof(struct macho_memorystatus_priority))
			return -EINVAL;
		break;
	case MACHO_MEMORYSTATUS_GET_MEMLIMIT_PROPERTIES:
		if (!pid || !buffer ||
		    (buffer_size != offsetof(struct macho_memorystatus_memlimits, increase) &&
		     buffer_size != sizeof(struct macho_memorystatus_memlimits)))
			return -EINVAL;
		break;
	case MACHO_MEMORYSTATUS_GET_CONCLAVE_LIMIT:
		break;
	default:
		return -EINVAL;
	}

	target = find_get_task_by_vpid(pid);
	if (!target)
		return -ESRCH;
	result = down_read_killable(&target->signal->exec_update_lock);
	if (result)
		goto put_task;
	if (task_pid_vnr(target) != pid) {
		result = -ESRCH;
		goto unlock_exec;
	}
	if (task_tgid_vnr(target) == pid) {
		/*
		 * A process PID can outlive its initial thread. Pin the mm
		 * while its representative still holds task_lock.
		 */
		thread = macho_lock_live_thread(target);
		if (!thread) {
			result = -ESRCH;
			goto unlock_exec;
		}
		get_task_struct(thread);
		mm = thread->mm;
		mmget(mm);
		task_unlock(thread);
		if (!ptrace_may_access(thread, PTRACE_MODE_READ_FSCREDS)) {
			result = -EPERM;
		} else {
			/*
			 * A thread that detached its mm before the access check
			 * no longer supplies the image's dumpability check.
			 */
			task_lock(thread);
			if (thread->mm != mm || !macho_thread_has_live_mm(thread))
				result = -ESRCH;
			task_unlock(thread);
		}
		put_task_struct(thread);
	} else if (command != MACHO_MEMORYSTATUS_GET_CONCLAVE_LIMIT) {
		result = -ESRCH;
	} else if (!ptrace_may_access(target, PTRACE_MODE_READ_FSCREDS)) {
		result = -EPERM;
	} else {
		mm = get_task_mm(target);
	}
unlock_exec:
	up_read(&target->signal->exec_update_lock);
	if (!mm) {
		result = result ?: -ESRCH;
		goto put_task;
	}
	if (result)
		goto put_mm;

	result = -ESRCH;
	/* The Mach-O loader publishes the initialized image and its policy. */
	if (!darwin_mm_is_macho(mm))
		goto put_mm;

	switch (command) {
	case MACHO_MEMORYSTATUS_GET_PRIORITY_LIST: {
		const struct darwin_mm *dmm = darwin_mm_ro(mm);
		u8 dirty_state = READ_ONCE(dmm->dirty_state);
		u32 active_limit = READ_ONCE(dmm->memlimit_active_mb);
		u32 inactive_limit = READ_ONCE(dmm->memlimit_inactive_mb);
		bool active = active_limit != inactive_limit ? macho_memlimit_uses_active(dirty_state) :
			(!(dirty_state & MACHO_PROC_DIRTY_TRACKED) ||
			 (dirty_state & MACHO_PROC_DIRTY_IS_DIRTY));
		struct macho_memorystatus_priority entry = {
			.pid = pid,
			.band = READ_ONCE(dmm->jetsam_band) ?: MACHO_JETSAM_PRIORITY_DEFAULT,
			.limit = (active ? active_limit : inactive_limit) ?: -1,
			.state = active ? MACHO_MEMORYSTATUS_ACTIVE : 0,
		};

		if (dirty_state & MACHO_PROC_DIRTY_TRACKED) {
			entry.state |= MACHO_MEMORYSTATUS_TRACKED;
			if (dirty_state & MACHO_PROC_DIRTY_IS_DIRTY)
				entry.state |= MACHO_MEMORYSTATUS_DIRTY;
		}
		result = copy_to_user(buffer, &entry, sizeof(entry)) ? -EFAULT :
			 (long)sizeof(entry);
		break;
	}
	case MACHO_MEMORYSTATUS_GET_MEMLIMIT_PROPERTIES: {
		const struct darwin_mm *dmm = darwin_mm_ro(mm);
		const struct macho_memorystatus_memlimits entry = {
			.active = READ_ONCE(dmm->memlimit_active_mb) ?: -1,
			.inactive = READ_ONCE(dmm->memlimit_inactive_mb) ?: -1,
		};

		result = copy_to_user(buffer, &entry, buffer_size) ? -EFAULT : 0;
		break;
	}
	case MACHO_MEMORYSTATUS_GET_CONCLAVE_LIMIT: {
		struct macho_ipc *ipc = darwin_mm_ipc(mm);

		/* The x86 getter narrows the byte limit before converting to MiB. */
		if (ipc)
			result = READ_ONCE(ipc->conclave_mb) & 0xfff;
		break;
	}
	}

put_mm:
	mmput(mm);
put_task:
	put_task_struct(target);
	return result;
}

static struct macho_endpoint *macho_bootstrap_ref(struct macho_ipc *ipc)
{
	struct macho_endpoint *endpoint;

	mutex_lock(&ipc->lock);
	endpoint = macho_endpoint_get(ipc->bootstrap);
	mutex_unlock(&ipc->lock);
	return endpoint;
}

int macho_ipc_inherit_bootstrap(struct mm_struct *old, struct mm_struct *new)
{
	struct macho_ipc *parent = darwin_mm_ipc(old);
	struct macho_ipc *ipc = macho_ipc_install(new, parent, true, NULL, NULL, true);

	if (!ipc)
		return -ENOMEM;
	if (parent)
		ipc->record_event = READ_ONCE(parent->record_event);
	return 0;
}

static void macho_retired_thread_times(struct signal_struct *signal, u64 *user, u64 *system)
{
	unsigned int seq;

	do {
		seq = read_seqbegin(&signal->stats_lock);
		*user = signal->utime;
		*system = signal->stime;
	} while (read_seqretry(&signal->stats_lock, seq));
}

int macho_ipc_exec(struct mm_struct *old, struct mm_struct *new,
		   const struct macho_spawn_bootstrap *bootstrap, bool secure)
{
	const struct darwin_task *dt = darwin_task_ro(current);
	const struct macho_spawn_ports *ports = old ? dt->spawn_ports : NULL;
	const struct macho_spawn_special_ports *special =
		bootstrap ? &bootstrap->special : (ports ? &ports->special : NULL);
	const struct macho_ool_right *registered =
		ports && ports->registered ? ports->rights : NULL;
	struct macho_ipc *parent = darwin_mm_ipc(old);
	struct macho_watch_target *target = NULL;
	struct macho_ipc *ipc;

	if (ports && ports->watched) {
		target = kzalloc_flex(*target, ports, ports->watched, GFP_KERNEL_ACCOUNT);
		if (!target)
			return -ENOMEM;
		target->mm = new;
		target->count = ports->watched;
		target->effective_penalty = MACHO_WATCH_PENALTY_NONE;
		for (unsigned int i = 0; i < target->count; i++)
			target->ports[i] = macho_endpoint_get(ports->watch[i]);
	}
	ipc = macho_ipc_install(new, parent, old && !secure, special,
				registered, !secure);
	if (!ipc) {
		if (target) {
			for (unsigned int i = 0; i < target->count; i++)
				macho_endpoint_put(target->ports[i]);
			kfree(target);
		}
		return -ENOMEM;
	}
	/* The new image begins its retired-thread accounting after de_thread(). */
	macho_retired_thread_times(current->signal, &ipc->retired_utime_base,
				   &ipc->retired_stime_base);
	if (dt->spawn_clone) {
		struct pid *parent_pid;

		rcu_read_lock();
		parent_pid = task_tgid(rcu_dereference(current->real_parent));
		if (pid_vnr(parent_pid))
			ipc->parent_uniqueid = parent_pid->ino;
		rcu_read_unlock();
	}
	/* Only same-process exec replaces the watched task's address space. */
	if (target) {
		guard(mutex)(&macho_watch_lock);
		ipc->watch_target = target;
	} else if (parent && !dt->spawn_clone && !dt->vm_shared_fork) {
		guard(mutex)(&macho_watch_lock);
		ipc->watch_target = parent->watch_target;
		parent->watch_target = NULL;
		if (ipc->watch_target) {
			ipc->watch_target->mm = new;
			WRITE_ONCE(ipc->watch_assertions, ipc->watch_target->assertions);
			ipc->watch_transitions = parent->watch_transitions;
			WRITE_ONCE(parent->watch_assertions, 0);
		}
	}
	return 0;
}

void macho_ipc_restore_watch_qos(struct mm_struct *mm)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_watch_target *target = ipc->watch_target;

	if (!target)
		return;
	scoped_guard(mutex, &macho_watch_lock) {
		put_pid(target->thread);
		target->thread = get_task_pid(current, PIDTYPE_PID);
		target->effective_penalty = MACHO_WATCH_PENALTY_NONE;
		if (target->bound) {
			macho_watch_update(target);
			macho_watch_apply_assertions(target, true);
			return;
		}
		target->bound = true;
	}
	for (unsigned int i = 0; i < target->count; i++) {
		struct macho_endpoint *port = target->ports[i];
		struct macho_watch_target *previous;

		if (!port)
			continue;
		guard(mutex)(&port->lock);
		guard(mutex)(&macho_watch_lock);
		if (port->dead || port->receive_in_transit)
			continue;
		previous = port->watch;
		WRITE_ONCE(port->watch, target);
		if (previous != target)
			macho_watch_update(previous);

		/* Importance ownership is separate from the synchronous watch. */
		if (darwin_mm_ro(mm)->process_type == MACHO_SPAWN_DAEMON_ADAPTIVE &&
		    port->temporary_owner && port->importance_watch != target) {
			previous = port->importance_watch;
			port->importance_watch = target;
			macho_watch_assertions_delta(previous, -(s64)port->boost_count);
			target->assertions += port->boost_count;
		}
	}
	guard(mutex)(&macho_watch_lock);
	macho_watch_update(target);
	macho_watch_apply_assertions(target, true);
}

u32 macho_ipc_watch_assertions(struct mm_struct *mm)
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc ? READ_ONCE(ipc->watch_assertions) : 0;
}

void macho_ipc_record_fork(struct mm_struct *mm, u64 parent_uniqueid)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);

	ipc->parent_uniqueid = parent_uniqueid;
}

/* The caller holds the exec update lock for this live Mach-O image. */
void macho_copy_executable_uuid(struct mm_struct *mm, u8 uuid[16])
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	memcpy(uuid, ipc->executable_uuid, sizeof(ipc->executable_uuid));
}

void macho_ipc_record_exec(struct mm_struct *mm, const u8 uuid[16], bool record_event,
			   bool system_mount_authority, bool recovery_image, bool recovery_proxy,
			   enum macho_recovery_service_role service_receiver)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct pid *parent;

	memcpy(ipc->executable_uuid, uuid, sizeof(ipc->executable_uuid));
	ipc->record_event = record_event;
	ipc->system_mount_authority = system_mount_authority;
	ipc->recovery_image = recovery_image;
	ipc->service_receiver = service_receiver;
	if (recovery_proxy)
		ipc->recovery_proxy_uniqueid = task_tgid(current)->ino;
	rcu_read_lock();
	parent = task_tgid(rcu_dereference(current->real_parent));
	if (pid_vnr(parent))
		ipc->parent_uniqueid = parent->ino;
	rcu_read_unlock();
}

bool macho_ipc_is_recovery_image(struct mm_struct *mm)
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc && READ_ONCE(ipc->recovery_image);
}

bool macho_ipc_is_recovery_proxy(struct mm_struct *mm)
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc && READ_ONCE(ipc->recovery_proxy_uniqueid) == task_tgid(current)->ino;
}

bool macho_ipc_has_system_mount_authority(struct mm_struct *mm)
{
	/* Pairs with publication of the IPC state by macho_ipc_install(). */
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc && READ_ONCE(ipc->system_mount_authority);
}

long macho_record_system_event(u8 type, u8 subsystem, const char __user *user_event,
			       const char __user *user_payload)
{
	static const char *const types[] = { NULL, "INFO", "ERROR" };
	static const char *const subsystems[] = {
		NULL, "launchd", "test", "nvram", "process", "iopmrd",
	};
	const struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	char event[64], payload[96];
	long event_len, payload_len;

	if (!ipc || !READ_ONCE(ipc->record_event))
		return -EPERM;

	event_len = strncpy_from_user(event, user_event, sizeof(event));
	if (event_len < 0)
		return event_len;
	if (event_len == sizeof(event))
		return -ENAMETOOLONG;
	payload_len = strncpy_from_user(payload, user_payload, sizeof(payload));
	if (payload_len < 0)
		return payload_len;
	if (payload_len == sizeof(payload))
		return -ENAMETOOLONG;

	pr_info("[System Event] [%llu] [%s] [Subsystem: %s] [Event: %*pE] %*pE\n",
		ktime_get_boottime_ns(), type && type < ARRAY_SIZE(types) ? types[type] : "UNKNOWN",
		subsystem && subsystem < ARRAY_SIZE(subsystems) ? subsystems[subsystem] : "UNKNOWN",
		(int)event_len, event, (int)payload_len, payload);
	return 0;
}

bool macho_task_importance_donor(struct mm_struct *mm)
{
	/* The supported app roles run unsuppressed. Requests to background
	 * or suppress a Darwin task require additional scheduling policy.
	 */
	switch (darwin_mm_ro(mm)->process_type) {
	case MACHO_SPAWN_APP_DEFAULT:
	case MACHO_SPAWN_DAEMON_STANDARD:
	case MACHO_SPAWN_DAEMON_INTERACTIVE:
		return true;
	default:
		return false;
	}
}

/* The caller owns a live mm reference or stabilizes task->mm. */
u32 macho_mm_pidversion(struct mm_struct *mm)
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc ? ipc->pidversion : 0;
}

u64 macho_mm_ledger_id(struct mm_struct *mm)
{
	const struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc ? ipc->ledger_id : 0;
}

/* Caller holds tasklist_lock and has selected the real parent at fork. */
u32 macho_ipc_task_version(struct task_struct *task)
{
	u32 version;

	task_lock(task);
	version = task->mm ? macho_mm_pidversion(task->mm) : 0;
	task_unlock(task);
	return version;
}

static_assert(sizeof(struct macho_proc_identity) == 56);

/* A Mach task remains live when its initial pthread has exited. */
static bool macho_thread_has_live_mm(struct task_struct *thread)
{
	return macho_thread_is_user(thread) && thread->mm && pid_alive(thread) &&
	       !READ_ONCE(thread->exit_state) && !(READ_ONCE(thread->flags) & PF_EXITING);
}

/* Return with task_lock held, as in find_lock_task_mm(). */
static struct task_struct *macho_lock_live_thread(struct task_struct *task)
{
	struct task_struct *thread;

	guard(rcu)();
	for_each_thread(task, thread) {
		task_lock(thread);
		if (macho_thread_has_live_mm(thread))
			return thread;
		task_unlock(thread);
	}
	return NULL;
}

struct task_struct *macho_get_live_thread(struct task_struct *task)
{
	struct task_struct *thread = macho_lock_live_thread(task);

	if (thread) {
		get_task_struct(thread);
		task_unlock(thread);
	}
	return thread;
}

/* The caller stabilizes the task's Mach-O image against exec. */
int macho_fill_proc_identity(struct task_struct *task, struct mm_struct *mm,
			     struct macho_proc_identity *identity)
{
	const struct macho_ipc *ipc;
	struct pid *tgid;

	if (!mm)
		return -ESRCH;
	ipc = darwin_mm_is_macho(mm) ? darwin_mm_ipc(mm) : NULL;
	if (!ipc)
		return -EOPNOTSUPP;
	tgid = get_task_pid(task, PIDTYPE_TGID);
	if (!tgid)
		return -ESRCH;
	memcpy(identity->uuid, ipc->executable_uuid, sizeof(identity->uuid));
	identity->uniqueid = tgid->ino;
	identity->parent_uniqueid = ipc->parent_uniqueid;
	identity->pidversion = ipc->pidversion;
	identity->original_parent_version = darwin_proc_ro(task->signal)->original_parent_version;
	put_pid(tgid);
	return 0;
}

int macho_read_proc_identity(pid_t pid, struct macho_proc_identity *identity)
{
	struct task_struct *task, *thread;
	int ret;

	task = find_get_task_by_vpid(pid);
	if (!task)
		return -ESRCH;

	ret = down_read_killable(&task->signal->exec_update_lock);
	if (ret)
		goto out_task;
	ret = -ESRCH;
	if (!thread_group_leader(task) || task_tgid_vnr(task) != pid)
		goto unlock;
	thread = macho_get_live_thread(task);
	if (!thread)
		goto unlock;
	ret = -EPERM;
	if (!ptrace_may_access(thread, PTRACE_MODE_READ_REALCREDS))
		goto out_thread;

	task_lock(thread);
	ret = macho_thread_has_live_mm(thread) ?
		macho_fill_proc_identity(thread, thread->mm, identity) : -ESRCH;
	task_unlock(thread);
out_thread:
	put_task_struct(thread);
unlock:
	up_read(&task->signal->exec_update_lock);
out_task:
	put_task_struct(task);
	return ret;
}

static struct macho_ipc *macho_ipc_get(struct mm_struct *mm)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);

	return ipc ?: macho_ipc_install(mm, NULL, true, NULL, NULL, false);
}

static bool macho_fileport_sendable(struct file *file)
{
	struct inode *inode = file_inode(file);

	if (IS_ANON_FILE(inode))
		return false;

	/* Darwin shares vnodes, sockets, pipes and POSIX shared memory. */
	switch (inode->i_mode & S_IFMT) {
	case S_IFREG: /* Includes the tmpfs backing for Darwin POSIX shm. */
	case S_IFDIR:
	case S_IFCHR:
	case S_IFBLK:
	case S_IFIFO:
	case S_IFSOCK:
		return true;
	default:
		return false;
	}
}

long macho_fileport_makeport(unsigned int fd, u32 __user *out)
{
	struct macho_fd_guard fd_guard = {};
	CLASS(fd_guard, f)(fd, &fd_guard);
	struct macho_ipc_port *port;
	struct macho_ipc *ipc;
	int name, error;

	if (fd_empty(f))
		return -EBADF;
	if (fd_guard.flags & (MACHO_GUARD_FILEPORT | MACHO_FD_CONFINED))
		return -EPERM;
	if (!macho_fileport_sendable(fd_file(f)))
		return -EINVAL;

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -EAGAIN;
	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return -EAGAIN;
	port->endpoint = macho_endpoint_alloc();
	if (!port->endpoint) {
		kfree(port);
		return -EAGAIN;
	}
	port->endpoint->fileport = get_file(fd_file(f));
	scoped_guard(mutex, &ipc->lock)
		name = macho_port_alloc(ipc, port, false);
	error = -EAGAIN;
	if (name >= 0) {
		error = put_user((u32)name, out);
		scoped_guard(mutex, &ipc->lock) {
			if (!error) {
				macho_entry_set_refs(port, 1);
				macho_port_publish_slot(ipc, port, name >> MACH_PORT_INDEX_SHIFT);
				return 0;
			}
			idr_remove(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
		}
	}
	macho_endpoint_put(port->endpoint);
	kfree(port);
	return error;
}

static struct file *macho_send_right_file(const struct macho_ipc_port *port)
{
	if (!port || !port->refs || port->send_once || !port->endpoint ||
	    READ_ONCE(port->endpoint->dead))
		return NULL;
	return port->endpoint->fileport;
}

/* Count names in this space only. A queued right need not have a name. */
struct darwin_surface_rights darwin_surface_rights_snapshot(struct mm_struct *mm)
{
	struct darwin_surface_rights rights = {};
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_ipc_port *port;
	int id;

	if (!ipc)
		return rights;
	guard(mutex)(&ipc->lock);
	idr_for_each_entry(&ipc->ports, port, id) {
		if (!macho_is_surface_port(macho_send_right_file(port)))
			continue;
		rights.names++;
		rights.urefs += port->refs;
	}
	return rights;
}

static struct file *macho_port_file(const struct macho_ipc_port *port)
{
	struct file *file = macho_send_right_file(port);

	if (!file || macho_is_memory_entry(file) || macho_is_surface_port(file))
		return NULL;
	return file;
}

struct file *macho_proc_fileport_get(struct mm_struct *mm, u32 name)
{
	/* Pair with namespace publication; a lookup never needs to allocate one. */
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct file *file;

	if (!ipc)
		return ERR_PTR(-EINVAL);
	guard(mutex)(&ipc->lock);
	file = macho_port_file(macho_port_find(ipc, name));
	return file ? get_file(file) : ERR_PTR(-EINVAL);
}

int macho_proc_fileports_snapshot(struct mm_struct *mm, struct macho_proc_fileport *entries,
				  u32 capacity, u32 *count)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_ipc_port *port;
	u32 captured = 0;
	int id;

	if (!ipc) {
		*count = 0;
		return 0;
	}
	guard(mutex)(&ipc->lock);
	idr_for_each_entry(&ipc->ports, port, id) {
		struct file *file = macho_port_file(port);

		if (!file)
			continue;
		if (capacity) {
			entries[captured].name = port->name;
			entries[captured].file = get_file(file);
		}
		if (++captured == capacity)
			break;
	}
	*count = captured;
	return 0;
}

long macho_fileport_makefd(u32 name)
{
	struct file *file = macho_proc_fileport_get(current->mm, name);
	int fd;

	if (IS_ERR(file))
		return PTR_ERR(file);
	fd = receive_fd(file, NULL, O_CLOEXEC);
	fput(file);
	return fd;
}

#define DARWIN_SPAWN_SPECIAL_PORT 0
#define DARWIN_SPAWN_EXCEPTION_PORT 1
#define DARWIN_SPAWN_AU_SESSION 2
#define DARWIN_SPAWN_REGISTERED_PORT 4
#define DARWIN_SPAWN_WATCHPORT 3

struct macho_spawn_port_action {
	u32 kind, mask, name, behavior, flavor, selector;
};

struct macho_spawn_port_actions {
	u32 capacity, count;
	struct macho_spawn_port_action actions[];
};

static_assert(sizeof(struct macho_spawn_port_action) == 24);
static_assert(sizeof(struct macho_spawn_port_actions) == 8);

static struct macho_spawn_port_actions *
macho_spawn_read_port_actions(const void __user *data, size_t size)
{
	struct macho_spawn_port_actions *actions;

	if (size < sizeof(*actions) + sizeof(actions->actions[0]) || size > PAGE_SIZE)
		return ERR_PTR(-EINVAL);
	actions = memdup_user(data, size);
	if (!IS_ERR(actions) && size != struct_size(actions, actions, actions->count)) {
		kfree(actions);
		return ERR_PTR(-EINVAL);
	}
	return actions;
}

/* With ipc->lock held, copy a movable send right for a special port. */
static struct macho_endpoint *macho_special_port_send(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port = macho_port_find(ipc, name);
	struct macho_endpoint *endpoint;

	lockdep_assert_held(&ipc->lock);
	if (!port || !port->endpoint || !port->refs || port->send_once)
		return NULL;
	endpoint = port->endpoint;
	guard(mutex)(&endpoint->lock);
	if (endpoint->dead || endpoint->immovable_send)
		return NULL;
	return macho_send_hold(endpoint);
}

static void macho_spawn_special_ports_cleanup(struct macho_spawn_special_ports *special)
{
	macho_send_drop(special->bootstrap);
	macho_send_drop(special->task_access);
	macho_send_drop(special->debug_control);
	for (unsigned int i = 0; i < special->exception_count; i++)
		macho_send_drop(special->exceptions[i].action.port);
}

static int macho_spawn_validate_special_selector(u32 selector)
{
	switch (selector) {
	case MACH_TASK_BOOTSTRAP_PORT:
	case MACH_TASK_ACCESS_PORT:
	case MACH_TASK_DEBUG_CONTROL_PORT:
		return 0;
	default:
		return -EINVAL;
	}
}

static int macho_spawn_special_port_prepare(struct macho_ipc *ipc,
					    const struct macho_spawn_port_action *action,
					    struct macho_spawn_special_ports *special)
{
	struct macho_endpoint *endpoint = NULL;

	lockdep_assert_held(&ipc->lock);
	if (action->name) {
		endpoint = macho_special_port_send(ipc, action->name);
		if (!endpoint)
			return -EINVAL;
	}
	switch (action->selector) {
	case MACH_TASK_BOOTSTRAP_PORT:
		macho_send_drop(special->bootstrap);
		special->bootstrap = endpoint;
		special->has_bootstrap = true;
		return 0;
	case MACH_TASK_ACCESS_PORT:
		if (ipc->task_access || special->task_access) {
			macho_send_drop(endpoint);
			return -EINVAL;
		}
		special->task_access = endpoint;
		special->has_task_access = true;
		return 0;
	case MACH_TASK_DEBUG_CONTROL_PORT:
		macho_send_drop(special->debug_control);
		special->debug_control = endpoint;
		special->has_debug_control = true;
		return 0;
	default:
		macho_send_drop(endpoint);
		return -EINVAL;
	}
}

static int macho_spawn_exception_port_prepare(struct macho_ipc *ipc,
					      const struct macho_spawn_port_action *action,
					      struct macho_spawn_special_ports *special)
{
	struct macho_spawn_exception_entry *exc =
		&special->exceptions[special->exception_count];
	struct macho_ipc_port *port;
	struct macho_endpoint *endpoint;
	u32 name = action->name;

	lockdep_assert_held(&ipc->lock);
	if (!name || name == U32_MAX) {
		exc->mask = action->mask;
		exc->action = (struct macho_exception_action) {
			.behavior = action->behavior,
			.flavor = action->flavor,
			.dead = name == U32_MAX,
		};
		special->exception_count++;
		return 0;
	}
	port = macho_port_find(ipc, name);
	if (!port || !port->endpoint || port->send_once || !port->refs)
		return -EINVAL;
	endpoint = port->endpoint;
	mutex_lock(&endpoint->lock);
	if (endpoint->dead || endpoint->port_set || endpoint->fileport ||
	    endpoint->timer_port || endpoint->reply_port ||
	    endpoint->special_reply || endpoint->work_interval ||
	    endpoint->immovable_send) {
		mutex_unlock(&endpoint->lock);
		return -EINVAL;
	}
	exc->mask = action->mask;
	exc->action = (struct macho_exception_action) {
		.port = macho_send_hold(endpoint),
		.behavior = action->behavior,
		.flavor = action->flavor,
	};
	mutex_unlock(&endpoint->lock);
	special->exception_count++;
	return 0;
}

void macho_spawn_bootstrap_free(struct macho_spawn_bootstrap *bootstrap)
{
	if (bootstrap) {
		macho_spawn_special_ports_cleanup(&bootstrap->special);
		kfree(bootstrap);
	}
}

/* Copy the session capability without consuming the caller's send right. */
static int macho_spawn_audit_prepare(struct macho_ipc *ipc, u32 name,
				      struct macho_audit_session **audit)
{
	struct macho_ipc_port *port;
	struct macho_audit_session *session;

	lockdep_assert_held(&ipc->lock);
	if (!name || name == U32_MAX)
		return -EINVAL;
	port = macho_port_find(ipc, name);
	if (!port || !port->refs || port->send_once ||
	    port->kind != MACHO_PORT_AUDIT_SESSION || !port->audit_session)
		return -EINVAL;

	session = macho_audit_session_get(port->audit_session);
	macho_audit_session_put(*audit);
	*audit = session;
	return 0;
}

int macho_spawn_setexec_ports_prepare(const void __user *data, size_t size,
				      struct macho_spawn_bootstrap **out,
				      struct macho_audit_session **audit)
{
	struct macho_spawn_port_actions *actions __free(kfree) = NULL;
	struct macho_spawn_bootstrap *bootstrap = NULL;
	struct macho_ipc *ipc;
	unsigned int exceptions = 0;
	bool has_special = false;
	int error = 0;

	*out = NULL;
	*audit = NULL;
	if (!size)
		return 0;
	actions = macho_spawn_read_port_actions(data, size);
	if (IS_ERR(actions))
		return PTR_ERR(no_free_ptr(actions));
	for (u32 i = 0; i < actions->count; i++) {
		const struct macho_spawn_port_action *action = &actions->actions[i];

		switch (action->kind) {
		case DARWIN_SPAWN_AU_SESSION:
			break;
		case DARWIN_SPAWN_SPECIAL_PORT:
			error = macho_spawn_validate_special_selector(action->selector);
			if (error)
				return error;
			has_special = true;
			break;
		case DARWIN_SPAWN_EXCEPTION_PORT:
			if (action->selector ||
			    macho_exception_action_validate(action->mask, action->name,
							    action->behavior, action->flavor))
				return -EINVAL;
			if (++exceptions > MACHO_EXCEPTION_TYPES)
				return -EINVAL;
			has_special = true;
			break;
		default:
			return -EOPNOTSUPP;
		}
	}

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -ENOMEM;
	if (has_special) {
		bootstrap = kzalloc_obj(*bootstrap, GFP_KERNEL_ACCOUNT);
		if (!bootstrap)
			return -ENOMEM;
	}

	mutex_lock(&ipc->lock);
	for (u32 i = 0; i < actions->count; i++) {
		const struct macho_spawn_port_action *action = &actions->actions[i];

		if (action->kind == DARWIN_SPAWN_AU_SESSION)
			error = macho_spawn_audit_prepare(ipc, action->name, audit);
		else if (action->kind == DARWIN_SPAWN_SPECIAL_PORT)
			error = macho_spawn_special_port_prepare(ipc, action,
								 &bootstrap->special);
		else
			error = macho_spawn_exception_port_prepare(ipc, action,
								   &bootstrap->special);
		if (error)
			break;
	}
	mutex_unlock(&ipc->lock);
	if (error) {
		macho_spawn_bootstrap_free(bootstrap);
		macho_audit_session_put(*audit);
		*audit = NULL;
	} else {
		*out = bootstrap;
	}
	return error;
}

void macho_spawn_ports_free(struct macho_spawn_ports *plan)
{
	if (!plan)
		return;
	macho_spawn_special_ports_cleanup(&plan->special);
	macho_audit_session_put(plan->audit);
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
		macho_ool_right_put(&plan->rights[i]);
	for (unsigned int i = 0; i < plan->watched; i++)
		macho_endpoint_put(plan->watch[i]);
	kfree(plan);
}

int macho_spawn_ports_prepare(const void __user *data, size_t size,
			      struct macho_spawn_ports **out)
{
	struct macho_spawn_port_actions *actions __free(kfree) = NULL;
	struct macho_spawn_ports *plan;
	struct macho_ipc *ipc;
	unsigned int registered = 0, watched = 0, exceptions = 0;
	int error = 0;

	*out = NULL;
	if (!size)
		return 0;
	actions = macho_spawn_read_port_actions(data, size);
	if (IS_ERR(actions))
		return PTR_ERR(no_free_ptr(actions));
	for (u32 i = 0; i < actions->count; i++) {
		const struct macho_spawn_port_action *action = &actions->actions[i];

		switch (action->kind) {
		case DARWIN_SPAWN_SPECIAL_PORT:
			error = macho_spawn_validate_special_selector(action->selector);
			if (error)
				return error;
			break;
		case DARWIN_SPAWN_EXCEPTION_PORT:
			if (action->selector ||
			    macho_exception_action_validate(action->mask, action->name,
							    action->behavior, action->flavor))
				return -EINVAL;
			exceptions++;
			break;
		case DARWIN_SPAWN_AU_SESSION:
			break;
		case DARWIN_SPAWN_REGISTERED_PORT:
			registered++;
			break;
		case DARWIN_SPAWN_WATCHPORT:
			if (action->mask || action->behavior || action->flavor || action->selector)
				return -EINVAL;
			watched++;
			break;
		default:
			return -EOPNOTSUPP;
		}
	}
	if (registered > MACH_REGISTERED_PORT_COUNT || watched > MACHO_WATCHPORT_LIMIT ||
	    exceptions > MACHO_EXCEPTION_TYPES)
		return -EINVAL;

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -ENOMEM;
	plan = kzalloc_flex(*plan, watch, watched, GFP_KERNEL_ACCOUNT);
	if (!plan)
		return -ENOMEM;
	mutex_lock(&ipc->lock);
	for (u32 i = 0; i < actions->count; i++) {
		const struct macho_spawn_port_action *action = &actions->actions[i];
		u32 name = action->name;
		bool watch = action->kind == DARWIN_SPAWN_WATCHPORT;
		unsigned int slot;
		struct macho_ipc_port *port;
		struct macho_endpoint *endpoint;

		if (action->kind == DARWIN_SPAWN_AU_SESSION) {
			error = macho_spawn_audit_prepare(ipc, name, &plan->audit);
			if (error)
				break;
			continue;
		}
		if (action->kind == DARWIN_SPAWN_SPECIAL_PORT) {
			error = macho_spawn_special_port_prepare(ipc, action, &plan->special);
			if (error)
				break;
			continue;
		}
		if (action->kind == DARWIN_SPAWN_EXCEPTION_PORT) {
			error = macho_spawn_exception_port_prepare(ipc, action, &plan->special);
			if (error)
				break;
			continue;
		}
		slot = watch ? plan->watched++ : plan->registered++;
		if (!name || name == U32_MAX) {
			if (!watch)
				plan->rights[slot].name = name;
			continue;
		}
		port = macho_port_find(ipc, name);
		if (!port || !port->refs) {
			error = -EINVAL;
			break;
		}
		if (!watch && port->kind == MACHO_PORT_IO_SERVICE &&
		    port->io_service && !port->send_once) {
			plan->rights[slot].service = port->io_service;
			macho_io_service_get(port->io_service);
			continue;
		}
		endpoint = port->endpoint;
		if (port->kind != MACHO_PORT_LOCAL || !endpoint || port->send_once ||
		    port->timer || endpoint->port_set || endpoint->reply_port) {
			error = -EOPNOTSUPP;
			break;
		}
		mutex_lock(&endpoint->lock);
		if (endpoint->dead)
			error = -EINVAL;
		else if (watch)
			plan->watch[slot] = macho_endpoint_get(endpoint);
		else
			plan->rights[slot].endpoint = macho_send_hold(endpoint);
		mutex_unlock(&endpoint->lock);
		if (error)
			break;
	}
	mutex_unlock(&ipc->lock);
	if (error)
		macho_spawn_ports_free(plan);
	else
		*out = plan;
	return error;
}

/* The caller keeps the plan until the child has completed exec. */
struct macho_audit_session *macho_spawn_ports_audit(const struct macho_spawn_ports *plan)
{
	return plan ? plan->audit : NULL;
}

static struct macho_semaphore *macho_semaphore_get(struct macho_semaphore *sem)
{
	if (sem)
		refcount_inc(&sem->refs);
	return sem;
}

static void macho_semaphore_put(struct macho_semaphore *sem)
{
	if (!sem || !refcount_dec_and_test(&sem->refs))
		return;
	kfree_rcu(sem, rcu);
}

static void macho_semaphore_kobject_release(void *object)
{
	macho_semaphore_put(object);
}

static struct task_struct *
macho_semaphore_detach(struct macho_semaphore_waiter *waiter, int result)
{
	struct task_struct *task = get_task_struct(waiter->task);

	list_del_init(&waiter->link);
	waiter->task = NULL;
	smp_store_release(&waiter->result, result);
	return task;
}

static void macho_semaphore_terminate(struct macho_semaphore *sem)
{
	struct macho_semaphore_waiter *waiter, *next;
	DEFINE_WAKE_Q(wake_q);
	bool woke = false;

	spin_lock(&sem->lock);
	WRITE_ONCE(sem->destroyed, true);
	sem->count = 0;
	list_for_each_entry_safe(waiter, next, &sem->waiters, link) {
		wake_q_add_safe(&wake_q,
				macho_semaphore_detach(waiter, KERN_TERMINATED));
		woke = true;
	}
	spin_unlock(&sem->lock);
	if (woke)
		wake_up_q(&wake_q);
}

static u32 macho_port_entry_type(const struct macho_ipc_port *port);

static struct macho_semaphore *macho_semaphore_lookup_rcu(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port;
	struct macho_endpoint *ep;
	struct macho_semaphore *sem;

	guard(rcu)();
	port = macho_port_find_send_rcu(ipc, name);
	if (!port || (port->kind != MACHO_PORT_LOCAL && port->kind != MACHO_PORT_SEMAPHORE))
		return NULL;
	ep = READ_ONCE(port->endpoint);
	if (!ep || READ_ONCE(ep->dead) || ep->port_set ||
	    ep->kobject_kind != MACHO_PORT_SEMAPHORE)
		return NULL;
	sem = READ_ONCE(ep->kobject);
	if (!sem || READ_ONCE(sem->destroyed) || !refcount_inc_not_zero(&sem->refs))
		return NULL;
	return sem;
}

static int macho_semaphore_lookup_locked(struct macho_ipc *ipc, u32 name,
					 struct macho_semaphore **out)
{
	struct macho_ipc_port *port;

	lockdep_assert_held(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port) {
		if ((name == MACH_TASK_SELF_NAME && ipc->task_refs) ||
		    (name == MACH_HOST_SELF_NAME && ipc->host_refs))
			return KERN_INVALID_CAPABILITY;
		return KERN_INVALID_NAME;
	}
	if (!(macho_port_entry_type(port) & MACH_PORT_TYPE_SEND))
		return KERN_INVALID_RIGHT;
	if (!port->endpoint || port->endpoint->kobject_kind != MACHO_PORT_SEMAPHORE ||
	    !port->endpoint->kobject)
		return KERN_INVALID_CAPABILITY;
	*out = macho_semaphore_get(port->endpoint->kobject);
	return KERN_SUCCESS;
}

static int macho_semaphore_lookup(struct macho_ipc *ipc, u32 name,
				  struct macho_semaphore **out)
{
	struct macho_semaphore *sem = macho_semaphore_lookup_rcu(ipc, name);

	if (likely(sem)) {
		*out = sem;
		return KERN_SUCCESS;
	}
	guard(mutex)(&ipc->lock);
	return macho_semaphore_lookup_locked(ipc, name, out);
}

static bool macho_thread_port_task_rcu(struct macho_ipc *ipc, u32 name,
				       struct task_struct **out)
{
	struct macho_thread_object *object;
	struct macho_ipc_port *port;
	struct macho_endpoint *lifetime;

	if (name < (MACH_PORT_FIRST_INDEX << MACH_PORT_INDEX_SHIFT) || name == U32_MAX)
		return false;
	guard(rcu)();
	port = idr_find(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
	if (!port || READ_ONCE(port->name) != name ||
	    !READ_ONCE(port->refs) || READ_ONCE(port->send_once) ||
	    READ_ONCE(port->rpc_detached) || port->kind != MACHO_PORT_THREAD)
		return false;
	lifetime = READ_ONCE(port->task_lifetime);
	object = READ_ONCE(port->thread_object);
	if (!lifetime || READ_ONCE(lifetime->dead) || !object)
		return false;
	*out = get_pid_task(smp_load_acquire(&object->pid), PIDTYPE_PID);
	return true;
}

/* Return a referenced task for a live thread control send right. */
struct task_struct *macho_thread_port_get(struct mm_struct *mm, u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct task_struct *task = NULL;

	if (ipc)
		macho_thread_port_task_rcu(ipc, name, &task);
	return task;
}

static int macho_semaphore_signal_one(struct macho_semaphore *sem, bool all,
				      bool by_thread, bool has_target,
				      struct task_struct *target_task,
				      bool caller_sleeping)
{
	struct macho_semaphore_waiter *waiter, *next;
	struct task_struct *sync_task = NULL;
	DEFINE_WAKE_Q(wake_q);
	bool woke_all = false;
	int result = KERN_SUCCESS;

	spin_lock(&sem->lock);
	if (sem->destroyed) {
		result = KERN_TERMINATED;
		goto unlock;
	}
	if (all) {
		if (!list_empty(&sem->waiters)) {
			sem->count = 0;
			list_for_each_entry_safe(waiter, next, &sem->waiters, link) {
				wake_q_add_safe(&wake_q,
						macho_semaphore_detach(waiter, KERN_SUCCESS));
				woke_all = true;
			}
		}
		goto unlock;
	}
	if (by_thread) {
		if (!has_target) {
			if (list_empty(&sem->waiters)) {
				result = KERN_NOT_WAITING;
				goto unlock;
			}
			waiter = list_first_entry(&sem->waiters,
						  struct macho_semaphore_waiter, link);
			sync_task = macho_semaphore_detach(waiter, KERN_SUCCESS);
			goto unlock;
		}
		if (!target_task) {
			result = KERN_NOT_WAITING;
			goto unlock;
		}
		list_for_each_entry_safe(waiter, next, &sem->waiters, link) {
			if (waiter->task == target_task) {
				sync_task = macho_semaphore_detach(waiter, KERN_SUCCESS);
				goto unlock;
			}
		}
		result = KERN_NOT_WAITING;
		goto unlock;
	}
	if (!list_empty(&sem->waiters)) {
		waiter = list_first_entry(&sem->waiters,
					  struct macho_semaphore_waiter, link);
		sync_task = macho_semaphore_detach(waiter, KERN_SUCCESS);
		goto unlock;
	}
	if (sem->count == INT_MAX)
		result = KERN_RESOURCE_SHORTAGE;
	else
		sem->count++;
unlock:
	spin_unlock(&sem->lock);
	if (sync_task) {
		macho_sched_wake_task(sync_task, caller_sleeping);
		put_task_struct(sync_task);
	} else if (woke_all) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up_q(&wake_q);
	}
	return result;
}

static bool macho_semaphore_signal_rcu(struct macho_ipc *ipc, u32 name,
				       bool all, int *out_result)
{
	struct macho_semaphore_waiter *waiter, *next;
	struct task_struct *sync_task = NULL;
	struct macho_ipc_port *port;
	struct macho_endpoint *ep;
	struct macho_semaphore *sem;
	DEFINE_WAKE_Q(wake_q);
	bool woke_all = false;
	int result = KERN_SUCCESS;

	rcu_read_lock();
	port = macho_port_find_send_rcu(ipc, name);
	if (!port || (port->kind != MACHO_PORT_LOCAL &&
		      port->kind != MACHO_PORT_SEMAPHORE)) {
		rcu_read_unlock();
		return false;
	}
	ep = READ_ONCE(port->endpoint);
	if (!ep || READ_ONCE(ep->dead) || ep->port_set ||
	    ep->kobject_kind != MACHO_PORT_SEMAPHORE) {
		rcu_read_unlock();
		return false;
	}
	sem = READ_ONCE(ep->kobject);
	if (!sem || READ_ONCE(sem->destroyed)) {
		rcu_read_unlock();
		return false;
	}
	spin_lock(&sem->lock);
	if (unlikely(sem->destroyed)) {
		spin_unlock(&sem->lock);
		rcu_read_unlock();
		return false;
	}
	if (all) {
		if (!list_empty(&sem->waiters)) {
			sem->count = 0;
			list_for_each_entry_safe(waiter, next, &sem->waiters, link) {
				wake_q_add_safe(&wake_q,
						macho_semaphore_detach(waiter, KERN_SUCCESS));
				woke_all = true;
			}
		}
	} else if (!list_empty(&sem->waiters)) {
		waiter = list_first_entry(&sem->waiters,
					  struct macho_semaphore_waiter, link);
		sync_task = macho_semaphore_detach(waiter, KERN_SUCCESS);
	} else if (unlikely(sem->count == INT_MAX)) {
		result = KERN_RESOURCE_SHORTAGE;
	} else {
		sem->count++;
	}
	spin_unlock(&sem->lock);
	rcu_read_unlock();

	if (sync_task) {
		macho_sched_wake_task(sync_task, false);
		put_task_struct(sync_task);
	} else if (woke_all) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up_q(&wake_q);
	}
	*out_result = result;
	return true;
}

static int macho_semaphore_signal_trap(struct macho_ipc *ipc, u32 name,
				       bool all, bool by_thread, u32 thread_name)
{
	struct macho_semaphore *sem = NULL;
	struct task_struct *target_task = NULL;
	int result;

	if (likely(!by_thread) && macho_semaphore_signal_rcu(ipc, name, all, &result))
		return result;

	result = macho_semaphore_lookup(ipc, name, &sem);
	if (!result && unlikely(by_thread && thread_name)) {
		if (!macho_thread_port_task_rcu(ipc, thread_name, &target_task)) {
			guard(mutex)(&ipc->lock);
			struct macho_ipc_port *tport = macho_port_find(ipc, thread_name);

			if (!tport)
				result = KERN_INVALID_ARGUMENT;
			else if (!(macho_port_entry_type(tport) & MACH_PORT_TYPE_SEND))
				result = KERN_INVALID_RIGHT;
			else if (tport->kind != MACHO_PORT_THREAD || !tport->thread_object)
				result = KERN_INVALID_CAPABILITY;
			else
				target_task = get_pid_task(tport->thread_object->pid, PIDTYPE_PID);
		}
	}
	if (!result)
		result = macho_semaphore_signal_one(sem, all, by_thread,
						    by_thread && thread_name,
						    target_task, false);
	if (target_task)
		put_task_struct(target_task);
	macho_semaphore_put(sem);
	return result;
}

void macho_ipc_semaphore_signal(struct mm_struct *mm, u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);

	if (ipc && name)
		macho_semaphore_signal_trap(ipc, name, false, false, 0);
}

static int macho_semaphore_sleep(struct macho_semaphore_waiter *waiter,
				 ktime_t timeout)
{
	bool timed = timeout != KTIME_MAX;
	ktime_t expires = timed ? ktime_add_safe(ktime_get(), timeout) : 0;
	struct hrtimer_sleeper timer;
	u64 slack;
	int ret = 0;

	if (smp_load_acquire(&waiter->result) >= 0)
		return 0;

	if (macho_sched_can_adaptive_spin() &&
	    (!timed || ktime_before(ktime_get(), expires))) {
		unsigned int spins = 128U;

		do {
			cpu_relax();
			if (smp_load_acquire(&waiter->result) >= 0)
				return 0;
		} while (--spins &&
			 ((spins & 15U) || single_task_running()) &&
			 !need_resched() && !signal_pending(current));
	}

	set_current_state(TASK_INTERRUPTIBLE);
	if (smp_load_acquire(&waiter->result) >= 0) {
		__set_current_state(TASK_RUNNING);
		return 0;
	}
	if (!timed) {
		for (;;) {
			if (smp_load_acquire(&waiter->result) >= 0)
				break;
			if (signal_pending(current)) {
				ret = -EINTR;
				break;
			}
			schedule();
			set_current_state(TASK_INTERRUPTIBLE);
		}
		__set_current_state(TASK_RUNNING);
		return ret;
	}
	if (expires <= ktime_get()) {
		__set_current_state(TASK_RUNNING);
		return -ETIME;
	}

	slack = macho_sched_task_is_interactive(current) ?
		0 : current->timer_slack_ns;
	hrtimer_setup_sleeper_on_stack(&timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
	hrtimer_set_expires_range_ns(&timer.timer, expires, slack);
	hrtimer_sleeper_start_expires(&timer, HRTIMER_MODE_ABS);
	for (;;) {
		if (smp_load_acquire(&waiter->result) >= 0) {
			ret = 0;
			break;
		}
		if (signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		if (!READ_ONCE(timer.task) || expires <= ktime_get()) {
			ret = -ETIME;
			break;
		}
		schedule();
		set_current_state(TASK_INTERRUPTIBLE);
	}
	__set_current_state(TASK_RUNNING);
	hrtimer_cancel(&timer.timer);
	destroy_hrtimer_on_stack(&timer.timer);
	return ret;
}

static bool macho_semaphore_try_wait_rcu(struct macho_ipc *ipc, u32 name,
					 ktime_t timeout, int *out_result)
{
	struct macho_ipc_port *port;
	struct macho_endpoint *ep;
	struct macho_semaphore *sem;
	bool handled = false;
	int result = KERN_SUCCESS;

	guard(rcu)();
	port = macho_port_find_send_rcu(ipc, name);
	if (!port || (port->kind != MACHO_PORT_LOCAL &&
		      port->kind != MACHO_PORT_SEMAPHORE))
		return false;
	ep = READ_ONCE(port->endpoint);
	if (!ep || READ_ONCE(ep->dead) || ep->port_set ||
	    ep->kobject_kind != MACHO_PORT_SEMAPHORE)
		return false;
	sem = READ_ONCE(ep->kobject);
	if (!sem || READ_ONCE(sem->destroyed))
		return false;
	if (!READ_ONCE(sem->count) && timeout)
		return false;
	spin_lock(&sem->lock);
	if (unlikely(sem->destroyed)) {
		handled = false;
	} else if (sem->count) {
		sem->count--;
		result = KERN_SUCCESS;
		handled = true;
	} else if (!timeout) {
		result = KERN_OPERATION_TIMED_OUT;
		handled = true;
	}
	spin_unlock(&sem->lock);
	if (handled)
		*out_result = result;
	return handled;
}

static int macho_semaphore_wait_signal_op(struct macho_ipc *ipc, u32 wait_name,
					  bool has_signal, u32 signal_name,
					  ktime_t timeout)
{
	struct macho_semaphore *wait_sem = NULL, *sig_sem = NULL;
	struct macho_semaphore_waiter waiter = {};
	bool queued = false;
	int result;

	if (likely(!has_signal) &&
	    macho_semaphore_try_wait_rcu(ipc, wait_name, timeout, &result))
		return result;

	if (has_signal) {
		result = macho_semaphore_lookup(ipc, signal_name, &sig_sem);
		if (result)
			return result;
	}
	result = macho_semaphore_lookup(ipc, wait_name, &wait_sem);
	if (result) {
		macho_semaphore_put(sig_sem);
		return result;
	}

	spin_lock(&wait_sem->lock);
	if (wait_sem->destroyed) {
		result = KERN_TERMINATED;
	} else if (wait_sem->count) {
		wait_sem->count--;
		result = KERN_SUCCESS;
	} else if (!timeout) {
		result = KERN_OPERATION_TIMED_OUT;
	} else {
		waiter.task = current;
		waiter.result = -1;
		if (wait_sem->lifo)
			list_add(&waiter.link, &wait_sem->waiters);
		else
			list_add_tail(&waiter.link, &wait_sem->waiters);
		queued = true;
		result = KERN_SUCCESS;
	}
	spin_unlock(&wait_sem->lock);

	if (sig_sem) {
		int sig_kr = macho_semaphore_signal_one(sig_sem, false, false,
							false, NULL, false);

		if (sig_kr == KERN_TERMINATED) {
			if (queued) {
				spin_lock(&wait_sem->lock);
				if (!list_empty(&waiter.link)) {
					list_del_init(&waiter.link);
					waiter.task = NULL;
					result = KERN_TERMINATED;
				} else {
					result = waiter.result;
				}
				spin_unlock(&wait_sem->lock);
				queued = false;
			} else if (result != KERN_SUCCESS) {
				result = KERN_TERMINATED;
			}
		}
	}

	if (queued) {
		int wret = macho_semaphore_sleep(&waiter, timeout);
		int observed = smp_load_acquire(&waiter.result);

		if (likely(observed >= 0)) {
			result = observed;
		} else {
			spin_lock(&wait_sem->lock);
			if (list_empty(&waiter.link)) {
				result = waiter.result;
			} else {
				list_del_init(&waiter.link);
				waiter.task = NULL;
				result = wret == -ETIME ?
					 KERN_OPERATION_TIMED_OUT : KERN_ABORTED;
			}
			spin_unlock(&wait_sem->lock);
		}
	}

	macho_semaphore_put(wait_sem);
	macho_semaphore_put(sig_sem);
	return result;
}

static long macho_wait_until_trap(u64 deadline)
{
	for (;;) {
		u64 now = ktime_get_raw_ns();
		ktime_t rem;

		if (deadline <= now)
			return KERN_SUCCESS;
		if (signal_pending(current))
			return KERN_ABORTED;
		rem = ns_to_ktime(min_t(u64, deadline - now, KTIME_MAX));
		set_current_state(TASK_INTERRUPTIBLE);
		if (!schedule_hrtimeout(&rem, HRTIMER_MODE_REL))
			return KERN_SUCCESS;
		if (signal_pending(current))
			return KERN_ABORTED;
	}
}

long macho_semwait_nocancel(u32 name, u32 mutex_name, int timed, int relative,
			   s64 seconds, s32 nanoseconds)
{
	struct macho_ipc *ipc;
	ktime_t timeout = KTIME_MAX;
	bool truncated = false;
	int kr;

	if (timed) {
		if (nanoseconds < 0 || nanoseconds >= NSEC_PER_SEC)
			return -EINVAL;
		if (((u64)seconds & 0xffffffff00000000ULL) != 0) {
			seconds = U32_MAX;
			nanoseconds = 0;
			truncated = true;
		}
		if (relative) {
			timeout = ktime_set(seconds, nanoseconds);
		} else {
			struct timespec64 now;

			ktime_get_real_ts64(&now);
			if (now.tv_sec > seconds ||
			    (now.tv_sec == seconds && now.tv_nsec > nanoseconds)) {
				timeout = 0;
			} else {
				s64 dsec = seconds - now.tv_sec;
				s64 dnsec = (s64)nanoseconds - now.tv_nsec;

				if (dnsec < 0) {
					dnsec += NSEC_PER_SEC;
					dsec--;
				}
				timeout = ktime_set(dsec, dnsec);
			}
		}
	}
	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -ENOMEM;

	kr = macho_semaphore_wait_signal_op(ipc, name, mutex_name != 0, mutex_name, timeout);
	if (kr == KERN_SUCCESS)
		return truncated ? -EINTR : 0;
	switch (kr) {
	case KERN_ABORTED:
		return -EINTR;
	case KERN_OPERATION_TIMED_OUT:
		return -ETIMEDOUT;
	default:
		return -EINVAL;
	}
}


static void macho_timer_free(struct macho_timer *timer)
{
	if (!timer)
		return;
	hrtimer_cancel(&timer->clock);
	cancel_work_sync(&timer->delivery);
	kfree(timer);
}

void macho_bank_account_put(struct macho_bank_account *account)
{
	if (!account || !refcount_dec_and_test(&account->refs))
		return;
	put_cred(account->holder_cred);
	put_cred(account->merchant_cred);
	put_pid(account->holder);
	put_pid(account->merchant);
	kfree(account);
}

void macho_ipc_exit(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_ipc *ipc = dmm ? dmm->ipc : NULL;
	struct macho_ipc_port *port;
	int name;

	if (!ipc)
		return;
	macho_io_audio_owner_exit(mm);
	macho_task_control_destroy(ipc);
	macho_task_lifetime_close(ipc->task_lifetime);
	mutex_lock(&ipc->lock);
	{
		struct macho_semaphore *sem, *next_sem;

		list_for_each_entry_safe(sem, next_sem, &ipc->owned_semaphores, owner_node) {
			list_del_init(&sem->owner_node);
			sem->owner = NULL;
			macho_semaphore_terminate(sem);
			macho_semaphore_put(sem);
		}
	}
	idr_for_each_entry(&ipc->ports, port, name) {
		if (port->receive || (port->endpoint && port->endpoint->port_set)) {
			macho_endpoint_unlink(ipc, port->endpoint);
			macho_endpoint_kill(port->endpoint);
		}
		macho_notify_remove_name(port, true);
		macho_timer_free(port->timer);
		macho_entry_destroy_refs(port);
		macho_endpoint_put(port->endpoint);
		macho_endpoint_put(port->task_lifetime);
		macho_send_drop(port->registration_send);
		put_pid(port->thread);
		macho_thread_object_put(port->thread_object);
		put_pid(port->target_task);
		macho_audit_session_put(port->audit_session);
		macho_bank_account_put(port->bank_account);
		macho_io_port_destroy(port, NULL);
		if (port->kind == MACHO_PORT_MEMORY_ENTRY)
			macho_memory_entry_put(port->memory_entry);
		kfree(port);
	}
	idr_destroy(&ipc->ports);
	mutex_unlock(&ipc->lock);
	macho_watch_free(ipc->watch_target);
	macho_send_drop(ipc->bootstrap);
	macho_send_drop(ipc->debug_control);
	macho_send_drop(ipc->task_access);
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
		macho_ool_right_put(&ipc->registered_ports[i]);
	kfree(ipc->restartable);
	kvfree(ipc->generations);
	dmm->ipc = NULL;
	kfree(ipc);
}

/*
 * Return a local name, or a negated kern_return_t. Reply ports are returned
 * directly in %eax; ordinary receive allocation publishes through copyout.
 */
enum macho_alloc_kind {
	MACHO_ALLOC_RECEIVE, MACHO_ALLOC_PORT_SET, MACHO_ALLOC_SPECIAL_REPLY,
	MACHO_ALLOC_DEAD_NAME,
};

static enum macho_recovery_service_role macho_recovery_named_service(const char *name)
{
	static const struct {
		const char *name;
		enum macho_recovery_service_role role;
	} services[] = {
		{ "com.apple.iokit.powerdxpc", MACHO_RECOVERY_SERVICE_POWERD },
		{ "com.apple.cfprefsd.daemon", MACHO_RECOVERY_SERVICE_CF },
		{ "com.apple.hidpreferenceshelper", MACHO_RECOVERY_SERVICE_HID },
		{ "com.apple.runningboard", MACHO_RECOVERY_SERVICE_RUNNINGBOARD },
		{ "com.apple.coreservices.launchservicesd", MACHO_RECOVERY_SERVICE_LAUNCHSERVICES },
		{ "com.apple.tccd.system", MACHO_RECOVERY_SERVICE_TCC },
	};

	/* The user domain uses @Uv3; system domains use numbered aliases. */
	if (str_has_prefix(name, "com.apple.distributed_notifications@"))
		return MACHO_RECOVERY_SERVICE_DISTNOTED;

	for (unsigned int i = 0; i < ARRAY_SIZE(services); i++)
		if (!strcmp(name, services[i].name))
			return services[i].role;
	return MACHO_RECOVERY_SERVICE_NONE;
}

static int macho_port_create(struct macho_ipc *ipc, bool reply, u32 task,
			     u32 __user *out, const struct macho_port_options *options,
			     u64 context, enum macho_alloc_kind kind,
			     const struct macho_service_info *service,
			     struct macho_service_identity *forward_service)
{
	struct macho_ipc_port *port;
	bool special_reply = kind == MACHO_ALLOC_SPECIAL_REPLY;
	int name, result = KERN_SUCCESS;

	port = kzalloc(sizeof(*port), GFP_KERNEL_ACCOUNT);
	if (!port)
		return -KERN_RESOURCE_SHORTAGE;
	port->endpoint = macho_endpoint_alloc();
	if (!port->endpoint) {
		kfree(port);
		return -KERN_RESOURCE_SHORTAGE;
	}
	if (service) {
		struct macho_service_identity *identity;

		identity = kzalloc_obj(*identity, GFP_KERNEL_ACCOUNT);
		if (!identity) {
			macho_endpoint_put(port->endpoint);
			kfree(port);
			return -KERN_RESOURCE_SHORTAGE;
		}
		refcount_set(&identity->refs, 1);
		identity->info = *service;
		if (macho_recovery_service_compat_enabled() &&
		    service->domain == MACH_SERVICE_DOMAIN_SYSTEM) {
			identity->receiver_role = macho_recovery_named_service(service->name);
			if (identity->receiver_role && macho_recovery_spawn_parent())
				identity->receiver_role = MACHO_RECOVERY_SERVICE_NONE;
		}
		port->endpoint->service = identity;
	}
	if (forward_service) {
		refcount_inc(&forward_service->refs);
		port->endpoint->forward_service = forward_service;
	}
	port->endpoint->port_set = kind == MACHO_ALLOC_PORT_SET;
	port->endpoint->dead = kind == MACHO_ALLOC_DEAD_NAME;
	port->receive = kind == MACHO_ALLOC_RECEIVE || special_reply;
	port->special_reply = special_reply;
	port->endpoint->special_reply = special_reply;
	port->refs = special_reply || kind == MACHO_ALLOC_DEAD_NAME;
	if (options) {
		port->endpoint->reply_port = !!(options->flags & MACH_PORT_REPLY);
		port->endpoint->temporary_owner = options->flags & MACH_PORT_TEMPOWNER;
		port->endpoint->importance_receiver =
			options->flags & (MACH_PORT_IMPORTANCE_RECEIVER | MACH_PORT_DENAP_RECEIVER |
					  MACH_PORT_TEMPOWNER);
		port->endpoint->immovable_receive = options->flags & MACH_PORT_IMMOVABLE_RECEIVE;
		port->endpoint->immovable_send = options->flags & (MACH_PORT_CONNECTION | MACH_PORT_REPLY);
		port->endpoint->connection_move_once = (options->flags & MACH_PORT_CONNECTION) &&
			(forward_service ||
			 lower_32_bits(options->reserved[0]) == MACH_PORT_ANONYMOUS_SERVICE);
		port->endpoint->enforce_reply = options->flags & MACH_PORT_ENFORCE_REPLY;
		macho_entry_set_refs(port, !!(options->flags & MACH_PORT_INSERT_SEND_RIGHT));
		if (port->refs)
			atomic_set(&port->endpoint->make_send_count, 1);
		if (options->flags & MACH_PORT_QLIMIT)
			port->endpoint->qlimit = options->qlimit;
		port->guarded = !!(options->flags & MACH_PORT_CONTEXT_AS_GUARD);
		port->strict_guard = port->guarded && (options->flags & MACH_PORT_STRICT_GUARD);
		port->context = context;
	}

	mutex_lock(&ipc->lock);
	if (special_reply) {
		struct pid *self_pid = task_pid(current);
		u64 hash = macho_port_obj_hash(MACHO_PORT_OBJ_SPECIAL_REPLY,
					       (unsigned long)self_pid);
		struct macho_ipc_port *old;

		hash_for_each_possible(ipc->port_by_obj, old, obj_node, hash) {
			if (old->special_reply && old->thread == self_pid) {
				struct pid *old_pid = old->thread;

				macho_port_hash_del(old);
				WRITE_ONCE(old->thread, NULL);
				put_pid(old_pid);
				break;
			}
		}
		port->thread = get_task_pid(current, PIDTYPE_PID);
	}
	if (!reply && (task != MACH_TASK_SELF_NAME || !ipc->task_refs)) {
		result = MACH_SEND_INVALID_DEST;
		goto unlock_free;
	}
	/* When copying out the name, reserve it until the copyout succeeds. */
	name = macho_port_alloc(ipc, port, reply);
	if (name < 0) {
		result = KERN_RESOURCE_SHORTAGE;
		goto unlock_free;
	}
	if (service && port->guarded) {
		port->endpoint->service->launchd_name = name;
		port->endpoint->service->launchd_pidversion = ipc->pidversion;
		port->endpoint->service->launchd_context = port->context;
	}
	mutex_unlock(&ipc->lock);
	if (reply)
		return name;

	if (put_user(name, out))
		result = KERN_INVALID_ADDRESS;
	mutex_lock(&ipc->lock);
	if (!result) {
		macho_port_publish_slot(ipc, port, name >> MACH_PORT_INDEX_SHIFT);
		mutex_unlock(&ipc->lock);
		return name;
	}
	idr_remove(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);

unlock_free:
	mutex_unlock(&ipc->lock);
	put_pid(port->thread);
	macho_endpoint_put(port->endpoint);
	kfree(port);
	return -result;
}

static int macho_connection_service(struct macho_ipc *ipc, u32 name, bool receive_channel,
				    struct macho_service_identity **forward_service)
{
	struct macho_ipc_port *port;
	struct macho_endpoint *endpoint;

	if (!name)
		return KERN_INVALID_ARGUMENT;
	if (name == MACH_PORT_ANONYMOUS_SERVICE)
		return KERN_SUCCESS;

	guard(mutex)(&ipc->lock);
	port = name == U32_MAX ? NULL : macho_port_find(ipc, name);
	if (!port)
		return KERN_INVALID_NAME;
	if (!port->refs || port->send_once || !port->endpoint)
		return KERN_INVALID_RIGHT;

	endpoint = port->endpoint;
	guard(mutex)(&endpoint->lock);
	if (endpoint->dead)
		return KERN_INVALID_RIGHT;
	if (!endpoint->service)
		return KERN_INVALID_CAPABILITY;
	/* The backward channel needs a service right but no derived identity. */
	if (receive_channel)
		return KERN_SUCCESS;

	/*
	 * Keep the identity, without retaining a service endpoint that could
	 * queue this connection's receive right. Sending uses the connection's
	 * Mach rights. XNU's optional service-derived message filter is deferred.
	 */
	refcount_inc(&endpoint->service->refs);
	*forward_service = endpoint->service;
	return KERN_SUCCESS;
}

static bool macho_launchd_owner(void)
{
	struct user_namespace *owner = task_active_pid_ns(current)->user_ns;

	return task_tgid_vnr(current) == 1 && uid_eq(current_euid(), make_kuid(owner, 0));
}

static struct macho_work_interval *macho_work_interval_from_port(struct macho_ipc *ipc, u32 name);

static int macho_port_check_block_tracking(struct macho_ipc *ipc, u32 name)
{
	struct macho_work_interval *interval;
	int result;

	if (READ_ONCE(darwin_mm_ro(current->mm)->task_role) != MACH_TASK_GRAPHICS_SERVER)
		return KERN_DENIED;

	interval = macho_work_interval_from_port(ipc, name);
	if (!interval)
		return KERN_INVALID_ARGUMENT;
	result = (interval->flags & WORK_INTERVAL_TYPE_MASK) == WORK_INTERVAL_TYPE_RENDER ?
		 KERN_SUCCESS : KERN_INVALID_ARGUMENT;
	macho_work_interval_put(interval);
	/* Intel XNU has no scheduler thread-group tracking callbacks. */
	return result;
}

static int macho_port_construct(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	const u32 ordinary = MACH_PORT_CONTEXT_AS_GUARD | MACH_PORT_QLIMIT |
		MACH_PORT_INSERT_SEND_RIGHT | MACH_PORT_STRICT_GUARD | MACH_PORT_REPLY |
		MACH_PORT_TEMPOWNER | MACH_PORT_IMMOVABLE_RECEIVE |
		MACH_PORT_IMPORTANCE_RECEIVER | MACH_PORT_DENAP_RECEIVER;
	const u32 service = MACH_PORT_SERVICE | MACH_PORT_ENFORCE_REPLY |
		MACH_PORT_IMMOVABLE_RECEIVE | MACH_PORT_CONTEXT_AS_GUARD | MACH_PORT_STRICT_GUARD;
	const u32 service_optional = MACH_PORT_QLIMIT | MACH_PORT_INSERT_SEND_RIGHT;
	const u32 movable_service = MACH_PORT_SERVICE | MACH_PORT_CONTEXT_AS_GUARD |
		MACH_PORT_QLIMIT | MACH_PORT_TEMPOWNER | MACH_PORT_INSERT_SEND_RIGHT |
		MACH_PORT_STRICT_GUARD;
	const u32 xpc_listener = MACH_PORT_CONTEXT_AS_GUARD | MACH_PORT_QLIMIT |
		MACH_PORT_IMPORTANCE_RECEIVER | MACH_PORT_INSERT_SEND_RIGHT |
		MACH_PORT_STRICT_GUARD | MACH_PORT_ENFORCE_REPLY;
	const u32 xpc_receiver = (xpc_listener & ~MACH_PORT_INSERT_SEND_RIGHT) |
		MACH_PORT_IMMOVABLE_RECEIVE;
	const u32 connection_features = MACH_PORT_IMPORTANCE_RECEIVER | MACH_PORT_ENFORCE_REPLY;
	const u32 xpc_connection = (xpc_receiver & ~connection_features) | MACH_PORT_CONNECTION;
	const u32 xpc_sender = xpc_listener | MACH_PORT_TEMPOWNER;
	const u32 xpc_connection_send = (xpc_sender & ~connection_features) | MACH_PORT_CONNECTION;
	struct macho_port_options options;
	struct macho_service_info info;
	const struct macho_service_info *service_info = NULL;
	struct macho_service_identity *forward_service = NULL;
	u32 connection_flags;
	int name;
	bool own_task;

	mutex_lock(&ipc->lock);
	own_task = (u32)regs->di == MACH_TASK_SELF_NAME && ipc->task_refs;
	mutex_unlock(&ipc->lock);
	if (!own_task)
		return MACH_SEND_INVALID_DEST;
	if (copy_from_user(&options, (void __user *)regs->si, sizeof(options)))
		return KERN_INVALID_ADDRESS;
	connection_flags = options.flags & ~connection_features;
	if (options.flags & MACH_PORT_TG_BLOCK_TRACKING) {
		int result;

		/* The options union carries an interval name only on an ordinary port. */
		if (options.flags & ~((ordinary & ~MACH_PORT_REPLY) | MACH_PORT_TG_BLOCK_TRACKING))
			return KERN_INVALID_ARGUMENT;
		if ((options.flags & MACH_PORT_QLIMIT) && options.qlimit > MACH_QUEUE_LIMIT_MAX)
			return KERN_INVALID_VALUE;
		result = macho_port_check_block_tracking(ipc, lower_32_bits(options.reserved[0]));
		if (result)
			return result;
	} else if (options.flags & MACH_PORT_SERVICE) {
		bool bootstrap = (options.flags & ~MACH_PORT_ENFORCE_REPLY) != movable_service;

		if (bootstrap &&
		    ((options.flags & ~(service | service_optional)) ||
		     (options.flags & service) != service))
			return KERN_INVALID_ARGUMENT;
		if (!macho_launchd_owner())
			return KERN_DENIED;
		if (!options.reserved[0])
			return KERN_INVALID_ARGUMENT;
		if (copy_from_user(&info, u64_to_user_ptr(options.reserved[0]), sizeof(info)))
			return KERN_MEMORY_ERROR;
		/* Only the bootstrap port has a reserved domain label. */
		if (!memchr(info.name, '\0', sizeof(info.name)) ||
		    (info.domain == MACH_SERVICE_DOMAIN_BOOTSTRAP) != bootstrap)
			return KERN_INVALID_ARGUMENT;
		service_info = &info;
	} else if (connection_flags == xpc_connection || connection_flags == xpc_connection_send) {
		int result = macho_connection_service(ipc, lower_32_bits(options.reserved[0]),
						      connection_flags == xpc_connection,
						      &forward_service);

		if (result)
			return result;
	} else if (options.flags & MACH_PORT_CONNECTION_PORT_ARRAY) {
		/* Port-array descriptors already use the ordinary right-transfer path. */
		if (options.flags & ~((ordinary & ~MACH_PORT_REPLY) |
				      MACH_PORT_CONNECTION_PORT_ARRAY))
			return KERN_INVALID_ARGUMENT;
		options.flags |= MACH_PORT_IMMOVABLE_RECEIVE;
	} else if ((options.flags & ~ordinary) &&
		   options.flags != xpc_listener && options.flags != xpc_receiver &&
		   options.flags != xpc_sender) {
		return KERN_INVALID_ARGUMENT;
	}
	if ((options.flags & MACH_PORT_REPLY) && (options.flags & MACH_PORT_TEMPOWNER))
		name = -KERN_INVALID_ARGUMENT;
	else if ((options.flags & MACH_PORT_QLIMIT) && options.qlimit > MACH_QUEUE_LIMIT_MAX)
		name = -KERN_INVALID_VALUE;
	else
		name = macho_port_create(ipc, false, regs->di, (u32 __user *)regs->r10,
					 &options, regs->dx, MACHO_ALLOC_RECEIVE,
					 service_info, forward_service);
	if (name >= 0 && forward_service) {
		const struct macho_service_info *info = &forward_service->info;

		pr_debug_ratelimited("macho-debug: %s[%d] constructed forward connection for %*pE domain=%u\n",
				     current->comm, task_tgid_vnr(current),
				     (int)strlen(info->name), info->name, info->domain);
	}
	macho_service_identity_put(forward_service);
	return name < 0 ? -name : KERN_SUCCESS;
}

static u32 macho_self_port(struct macho_ipc *ipc, bool host)
{
	u16 *refs = host ? &ipc->host_refs : &ipc->task_refs;

	mutex_lock(&ipc->lock);
	if (*refs < U16_MAX)
		(*refs)++;
	mutex_unlock(&ipc->lock);
	return host ? MACH_HOST_SELF_NAME : MACH_TASK_SELF_NAME;
}

static void macho_port_free_rcu(struct rcu_head *rcu)
{
	struct macho_ipc_port *port = container_of(rcu, struct macho_ipc_port, rcu);

	put_pid(port->thread);
	kfree(port);
}

static void macho_port_release(struct macho_ipc *ipc, struct macho_ipc_port *port)
{
	struct mm_struct *mm = current->mm;

	macho_timer_free(port->timer);
	macho_endpoint_put(port->endpoint);
	macho_endpoint_put(port->task_lifetime);
	macho_send_drop(port->registration_send);
	macho_thread_object_put(port->thread_object);
	put_pid(port->target_task);
	macho_audit_session_put(port->audit_session);
	macho_bank_account_put(port->bank_account);
	macho_io_port_destroy(port, mm && darwin_mm_ipc(mm) == ipc ? mm : NULL);
	if (port->kind == MACHO_PORT_MEMORY_ENTRY)
		macho_memory_entry_put(port->memory_entry);
	if (port->thread)
		call_rcu(&port->rcu, macho_port_free_rcu);
	else
		kfree_rcu(port, rcu);
}

void macho_port_remove(struct macho_ipc *ipc, struct macho_ipc_port *port,
			      u32 name)
{
	if (macho_notify_remove_name(port, false))
		return;
	if (port->receive_pending || port->thread_owner) {
		macho_entry_set_refs(port, 0);
		return;
	}
	if (port->kind > MACHO_PORT_LOCAL && port->kind < MACHO_PORT_CLOCK_END)
		ipc->clock_names[port->kind] = 0;
	macho_entry_set_refs(port, 0);
	macho_port_hash_del(port);
	if (port->rpc_users) {
		/* Keep the index reserved until all accepted calls release the object. */
		macho_io_port_detach(port);
		WRITE_ONCE(port->rpc_detached, true);
		idr_replace(&ipc->ports, NULL, name >> MACH_PORT_INDEX_SHIFT);
		return;
	}
	idr_remove(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
	macho_port_release(ipc, port);
}

static void macho_rpc_destination_put(struct macho_ipc *ipc, struct macho_ipc_port *port)
{
	if (!port)
		return;

	guard(mutex)(&ipc->lock);
	if (!--port->rpc_users && port->rpc_detached) {
		idr_remove(&ipc->ports, port->name >> MACH_PORT_INDEX_SHIFT);
		macho_port_release(ipc, port);
	}
}

static u32 macho_task_name_thread_version(struct task_struct *thread)
{
	lockdep_assert_held(&thread->alloc_lock);
	if (!macho_thread_has_live_mm(thread) || !darwin_mm_is_macho(thread->mm))
		return 0;
	return macho_mm_pidversion(thread->mm);
}

static u32 macho_task_name_version(struct task_struct *task)
{
	struct task_struct *thread = macho_lock_live_thread(task);
	u32 version = 0;

	if (thread) {
		version = macho_task_name_thread_version(thread);
		task_unlock(thread);
	}
	return version;
}

static bool macho_task_right_allows(enum macho_port_kind kind, enum macho_port_kind required)
{
	switch (required) {
	case MACHO_PORT_TASK:
		return kind == MACHO_PORT_TASK;
	case MACHO_PORT_TASK_READ:
		return kind == MACHO_PORT_TASK || kind == MACHO_PORT_TASK_READ;
	case MACHO_PORT_TASK_INSPECT:
		return kind == MACHO_PORT_TASK || kind == MACHO_PORT_TASK_READ ||
		       kind == MACHO_PORT_TASK_INSPECT;
	case MACHO_PORT_TASK_NAME:
		return macho_port_kind_is_task(kind);
	default:
		return false;
	}
}

void macho_task_target_put(struct macho_task_target *target)
{
	up_read(&target->leader->signal->exec_update_lock);
	mmput(target->mm);
	put_task_struct(target->thread);
	put_task_struct(target->leader);
}

/* A NULL generation is used only for initial, separately authorized PID acquisition. */
static u32 macho_task_target_resolve(struct pid *pid,
				     const struct macho_task_generation *generation,
				     struct macho_task_target *target)
{
	struct task_struct *leader = get_pid_task(pid, PIDTYPE_TGID);
	struct task_struct *thread;
	struct macho_ipc *ipc;
	struct mm_struct *mm = NULL;
	u32 result = KERN_INVALID_TASK;

	if (!leader)
		return result;
	if (darwin_wait_exec_ready(leader) ||
	    down_read_killable(&leader->signal->exec_update_lock)) {
		result = KERN_ABORTED;
		goto put_leader;
	}
	if (!thread_group_leader(leader) || task_tgid(leader) != pid ||
	    (generation && READ_ONCE(leader->self_exec_id) != generation->exec_id))
		goto unlock_exec;
	thread = macho_lock_live_thread(leader);
	if (!thread)
		goto unlock_exec;
	get_task_struct(thread);
	mm = thread->mm;
	mmget(mm);
	task_unlock(thread);
	if (!darwin_mm_is_macho(mm))
		goto put_thread;
	ipc = darwin_mm_ipc(mm);
	if (!ipc || (generation && ipc->pidversion != generation->pidversion))
		goto put_thread;

	*target = (struct macho_task_target) {
		.leader = leader,
		.thread = thread,
		.mm = mm,
		.ipc = ipc,
	};
	return KERN_SUCCESS;

put_thread:
	put_task_struct(thread);
unlock_exec:
	up_read(&leader->signal->exec_update_lock);
	if (mm)
		mmput(mm);
put_leader:
	put_task_struct(leader);
	return result;
}

u32 macho_task_target_get(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			  u32 name, enum macho_port_kind required,
			  struct macho_task_target *target)
{
	struct macho_task_generation generation;
	struct macho_ipc_port *port;
	struct pid *pid;
	u32 result;

	if (rpc)
		name = rpc->source;
	scoped_guard(mutex, &ipc->lock) {
		if (name == MACH_TASK_SELF_NAME) {
			if (!ipc->task_refs || !macho_task_right_allows(MACHO_PORT_TASK, required))
				return KERN_INVALID_TASK;
			pid = get_pid(task_tgid(current));
			generation.pidversion = ipc->pidversion;
			generation.exec_id = READ_ONCE(current->group_leader->self_exec_id);
		} else {
			port = rpc ? rpc->destination : macho_port_find(ipc, name);
			if (!port || (!rpc && !port->refs) ||
			    !macho_task_right_allows(port->kind, required))
				return KERN_INVALID_TASK;
			pid = get_pid(port->target_task);
			generation = port->task_name;
		}
	}
	if (!pid)
		return KERN_INVALID_TASK;
	result = macho_task_target_resolve(pid, &generation, target);
	put_pid(pid);
	return result;
}

static bool macho_task_name_live(const struct macho_ipc_port *port)
{
	struct task_struct *task = get_pid_task(port->target_task, PIDTYPE_TGID);
	u32 version;
	bool live;

	if (!task)
		return false;
	version = macho_task_name_version(task);
	live = version && version == port->task_name.pidversion &&
	       READ_ONCE(task->self_exec_id) == port->task_name.exec_id;
	put_task_struct(task);
	return live;
}

static bool macho_task_name_cred_matches(struct task_struct *task, const struct cred *cred)
{
	guard(rcu)();
	return macho_task_cred_rcu(task) == cred;
}

bool macho_task_name_thread_matches(struct task_struct *thread, const struct cred *cred,
					   u32 version)
{
	bool matches;

	task_lock(thread);
	matches = macho_task_name_thread_version(thread) == version &&
		  macho_task_name_cred_matches(thread, cred);
	task_unlock(thread);
	return matches;
}

/* Apply the Darwin UID rule together with Linux's ptrace and LSM policy. */
bool macho_task_name_allowed(struct task_struct *task, const struct cred *target)
{
	const struct cred *caller = current_cred();

	if (target->user_ns != caller->user_ns)
		return false;
	if (task != current && !uid_eq(caller->euid, GLOBAL_ROOT_UID) &&
	    (!uid_eq(caller->euid, target->euid) || !uid_eq(caller->uid, target->uid)))
		return false;
	return ptrace_may_access(task, PTRACE_MODE_READ_REALCREDS) &&
	       macho_task_name_cred_matches(task, target);
}

static u32 macho_task_acquisition_check(const struct macho_task_target *target,
					enum macho_port_kind kind)
{
	const struct cred *cred = macho_get_task_cred(target->thread);
	u32 result = KERN_SUCCESS;

	if (!macho_task_name_allowed(target->thread, cred) ||
	    ((kind == MACHO_PORT_TASK || kind == MACHO_PORT_TASK_READ) &&
	     !ptrace_may_access(target->thread, PTRACE_MODE_ATTACH_REALCREDS)))
		result = KERN_DENIED;
	else if (!macho_task_name_thread_matches(target->thread, cred, target->ipc->pidversion))
		result = KERN_INVALID_TASK;
	put_cred(cred);
	return result;
}

static int macho_task_name_for_pid(struct macho_ipc *ipc, u32 control, pid_t pid,
				  u32 __user *out)
{
	struct macho_ipc_port *port;
	const struct cred *cred;
	struct task_struct *task, *thread;
	struct mm_struct *mm = NULL;
	struct pid *target_pid = NULL;
	struct macho_ipc *target_ipc;
	int result = KERN_FAILURE, name;
	u32 version;
	u64 exec_id;

	if (put_user(0, out) || control != MACH_TASK_SELF_NAME || pid <= 0)
		return KERN_FAILURE;
	task = find_get_task_by_vpid(pid);
	if (!task)
		return KERN_FAILURE;
	if (darwin_wait_exec_ready(task) ||
	    down_read_killable(&task->signal->exec_update_lock))
		goto put_task;
	if (!thread_group_leader(task) || task_tgid_vnr(task) != pid)
		goto unlock_exec;
	thread = macho_get_live_thread(task);
	if (!thread)
		goto unlock_exec;
	cred = macho_get_task_cred(thread);
	if (!macho_task_name_allowed(thread, cred))
		goto put_cred;
	mm = get_task_mm(thread);
	if (!mm || !darwin_mm_is_macho(mm))
		goto put_cred;
	target_ipc = darwin_mm_ipc(mm);
	if (!target_ipc)
		goto put_cred;
	version = target_ipc->pidversion;
	target_pid = get_task_pid(task, PIDTYPE_TGID);
	if (!target_pid || pid_vnr(target_pid) != pid)
		goto put_cred;
	if (macho_sandbox_check_target(MACHO_SB_OP_MACH_TASK_NAME,
				       same_thread_group(current, task)))
		goto put_cred;
	exec_id = READ_ONCE(task->self_exec_id);

	scoped_guard(mutex, &ipc->lock) {
		u64 hash = macho_port_obj_hash(MACHO_PORT_TASK_NAME, (unsigned long)target_pid);

		if (!ipc->task_refs || !macho_task_name_thread_matches(thread, cred, version))
			break;
		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->kind == MACHO_PORT_TASK_NAME &&
			    port->target_task == target_pid &&
			    port->task_name.pidversion == version && port->task_name.exec_id == exec_id)
				goto copyout;
		}
		port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
		if (!port) {
			result = KERN_RESOURCE_SHORTAGE;
			break;
		}
		port->kind = MACHO_PORT_TASK_NAME;
		port->task_lifetime = macho_task_lifetime_get(target_ipc);
		if (!port->task_lifetime) {
			kfree(port);
			result = KERN_RESOURCE_SHORTAGE;
			break;
		}
		port->target_task = get_pid(target_pid);
		port->task_name.pidversion = version;
		port->task_name.exec_id = exec_id;
		name = macho_port_alloc(ipc, port, true);
		if (name < 0) {
			put_pid(port->target_task);
			macho_endpoint_put(port->task_lifetime);
			kfree(port);
			result = KERN_RESOURCE_SHORTAGE;
			break;
		}
copyout:
		pagefault_disable();
		result = put_user(port->name, out) ? KERN_FAILURE : KERN_SUCCESS;
		pagefault_enable();
		if (!result) {
			if (port->refs < U16_MAX)
				port->refs++;
		} else if (!port->refs) {
			macho_port_remove(ipc, port, port->name);
		}
	}
put_cred:
	put_pid(target_pid);
	put_cred(cred);
	put_task_struct(thread);
unlock_exec:
	up_read(&task->signal->exec_update_lock);
	if (mm)
		mmput(mm);
put_task:
	put_task_struct(task);
	return result;
}

void macho_work_interval_leave(struct task_struct *task)
{
	struct darwin_task *dt = darwin_task(task);
	struct macho_work_interval *interval;

	if (!dt)
		return;
	interval = dt->work_interval;
	dt->work_interval = NULL;
	macho_work_interval_put(interval);
}

static int macho_work_interval_create(struct macho_ipc *ipc, void __user *arg, size_t len)
{
	struct darwin_task *dt;
	struct macho_work_interval_params params;
	struct macho_work_interval *interval;
	struct macho_ipc_port *port;
	u32 type;
	int name, ret = 0;

	if (!arg || len < sizeof(params))
		return -EINVAL;
	if (copy_from_user(&params, arg, sizeof(params)))
		return -EFAULT;

	type = params.flags & WORK_INTERVAL_TYPE_MASK;
	if (type != WORK_INTERVAL_TYPE_DEFAULT &&
	    type != WORK_INTERVAL_TYPE_COREAUDIO &&
	    type != WORK_INTERVAL_TYPE_RENDER &&
	    type != WORK_INTERVAL_TYPE_CA_CLIENT &&
	    type != WORK_INTERVAL_TYPE_HID &&
	    type != WORK_INTERVAL_TYPE_COREMEDIA &&
	    type != WORK_INTERVAL_TYPE_ARKIT &&
	    type != WORK_INTERVAL_TYPE_FRAME_COMPOSITOR)
		return -EINVAL;
	if (params.flags & ~(WORK_INTERVAL_TYPE_MASK | WORK_INTERVAL_CREATE_FLAGS_MASK))
		return -EINVAL;
	if ((params.flags & WORK_INTERVAL_ENABLE_DEFERRED_FINISH) &&
	    !(params.flags & WORK_INTERVAL_ENABLE_AUTO_JOIN))
		return -EINVAL;
	if (type == WORK_INTERVAL_TYPE_CA_CLIENT &&
	    (params.flags & WORK_INTERVAL_GROUP))
		return -EALREADY;
	if (params.flags & (WORK_INTERVAL_UNRESTRICTED | WORK_INTERVAL_HAS_WORKLOAD_ID)) {
		if (type != WORK_INTERVAL_TYPE_DEFAULT &&
		    type != WORK_INTERVAL_TYPE_COREAUDIO &&
		    type != WORK_INTERVAL_TYPE_CA_CLIENT)
			return -EINVAL;
	} else if (type != WORK_INTERVAL_TYPE_CA_CLIENT &&
		   !uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
		   !darwin_mm_ro(current->mm)->work_interval_access) {
		return -EPERM;
	}
	dt = darwin_task_ensure(current);
	if (!dt)
		return -ENOMEM;
	if (!(params.flags & WORK_INTERVAL_JOINABLE) && dt->work_interval)
		return -EALREADY;

	interval = kzalloc_obj(*interval, GFP_KERNEL_ACCOUNT);
	if (!interval)
		return -ENOMEM;
	refcount_set(&interval->refs, 1);
	mutex_init(&interval->lock);
	interval->id = atomic64_inc_return(&macho_work_interval_id);
	interval->creator = task_tgid(current)->ino;
	interval->creator_version = ipc->pidversion;
	interval->flags = params.flags;
	params.id = interval->id;
	params.port = 0;

	if (params.flags & WORK_INTERVAL_JOINABLE) {
		port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
		if (!port) {
			macho_work_interval_put(interval);
			return -ENOMEM;
		}
		port->endpoint = macho_endpoint_alloc();
		if (!port->endpoint) {
			macho_work_interval_put(interval);
			kfree(port);
			return -ENOMEM;
		}
		port->endpoint->work_interval = interval;
		scoped_guard(mutex, &ipc->lock)
			name = macho_port_alloc(ipc, port, false);
		if (name < 0) {
			ret = -ENOMEM;
			goto free_port;
		}

		params.port = name;
		if (copy_to_user(arg, &params, sizeof(params)))
			ret = -EFAULT;
		scoped_guard(mutex, &ipc->lock) {
			if (!ret) {
				macho_entry_set_refs(port, 1);
				macho_port_publish_slot(ipc, port, name >> MACH_PORT_INDEX_SHIFT);
				return 0;
			}
			idr_remove(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
		}
free_port:
		macho_endpoint_put(port->endpoint);
		kfree(port);
		return ret;
	}

	if (copy_to_user(arg, &params, sizeof(params))) {
		macho_work_interval_put(interval);
		return -EFAULT;
	}
	interval->joined = true;
	dt->work_interval = interval;
	return 0;
}

static struct macho_work_interval *macho_work_interval_from_port(struct macho_ipc *ipc, u32 name)
{
	struct macho_work_interval *interval;
	struct macho_ipc_port *port;

	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || !port->refs || port->send_once || !port->endpoint ||
	    READ_ONCE(port->endpoint->dead) || !port->endpoint->work_interval)
		return NULL;
	interval = port->endpoint->work_interval;
	refcount_inc(&interval->refs);
	return interval;
}

long macho_work_interval_ctl(u32 operation, u64 id, void __user *arg, size_t len)
{
	struct macho_work_interval *interval = darwin_task_ro(current)->work_interval;
	struct macho_work_interval_params params;
	struct macho_work_interval_notification notification;
	char name[WORK_INTERVAL_NAME_MAX];
	struct macho_ipc *ipc;
	long ret;

	if (operation == WORK_INTERVAL_DESTROY) {
		if (arg || !interval || interval->id != id)
			return -EINVAL;
		macho_work_interval_leave(current);
		return 0;
	}

	if (operation == WORK_INTERVAL_JOIN && !id && !arg) {
		macho_work_interval_leave(current);
		return 0;
	}

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -ENOMEM;

	switch (operation) {
	case WORK_INTERVAL_CREATE2:
		return id ? -EINVAL : macho_work_interval_create(ipc, arg, len);
	case WORK_INTERVAL_NOTIFY:
		if (!arg || len < sizeof(notification))
			return -EINVAL;
		if (copy_from_user(&notification, arg, sizeof(notification)))
			return -EFAULT;
		if (!interval || interval->id != id ||
		    interval->creator != task_tgid(current)->ino ||
		    interval->creator_version != ipc->pidversion)
			return -EINVAL;
		scoped_guard(mutex, &interval->lock)
			interval->last_notification = notification;
		return 0;
	case WORK_INTERVAL_JOIN: {
		struct darwin_task *dt;

		if (arg)
			return -EINVAL;
		dt = darwin_task_ensure(current);
		if (!dt)
			return -ENOMEM;
		interval = macho_work_interval_from_port(ipc, id);
		if (!interval)
			return -EINVAL;
		scoped_guard(mutex, &interval->lock)
			interval->joined = true;
		macho_work_interval_leave(current);
		dt->work_interval = interval;
		return 0;
	}
	case WORK_INTERVAL_START:
	case WORK_INTERVAL_UPDATE:
	case WORK_INTERVAL_FINISH: {
		static atomic64_t macho_work_interval_instance_id = ATOMIC64_INIT(0);
		struct macho_work_interval_instance inst;

		if (!arg || len < sizeof(inst))
			return -EINVAL;
		if (copy_from_user(&inst, arg, sizeof(inst)))
			return -EFAULT;
		if (!interval || interval->id != id || inst.wi_id != id ||
		    interval->creator != task_tgid(current)->ino ||
		    interval->creator_version != ipc->pidversion)
			return -EINVAL;
		scoped_guard(mutex, &interval->lock) {
			if (operation == WORK_INTERVAL_START) {
				inst.instance_id = atomic64_inc_return(&macho_work_interval_instance_id);
				interval->last_notification.start = inst.start;
				interval->last_notification.deadline = inst.deadline;
			} else if (operation == WORK_INTERVAL_UPDATE) {
				interval->last_notification.deadline = inst.deadline;
			} else {
				interval->last_notification.finish = inst.finish;
				inst.instance_id = 0;
			}
		}
		return copy_to_user(arg, &inst, sizeof(inst)) ? -EFAULT : 0;
	}
	case WORK_INTERVAL_GET_FLAGS:
		if (!arg || len < sizeof(params))
			return -EINVAL;
		interval = macho_work_interval_from_port(ipc, id);
		if (!interval)
			return -EINVAL;
		params = (struct macho_work_interval_params){
			.port = id,
			.flags = interval->flags,
		};
		macho_work_interval_put(interval);
		return copy_to_user(arg, &params, sizeof(params)) ? -EFAULT : 0;
	case WORK_INTERVAL_SET_NAME:
		if (!arg || len < sizeof(name))
			return -EINVAL;
		ret = strncpy_from_user(name, arg, sizeof(name));
		if (ret < 0)
			return ret;
		if (ret == sizeof(name))
			return -ENAMETOOLONG;
		interval = macho_work_interval_from_port(ipc, id);
		if (!interval)
			return -EINVAL;
		scoped_guard(mutex, &interval->lock) {
			ret = interval->joined ? -EINVAL : 0;
			if (!ret && name[0] && (interval->flags & WORK_INTERVAL_GROUP))
				strscpy(interval->name, name);
		}
		macho_work_interval_put(interval);
		return ret;
	case WORK_INTERVAL_SET_WORKLOAD_ID: {
		struct macho_work_interval_workload_id_params wlid = {};
		char wlname[WORK_INTERVAL_WORKLOAD_ID_NAME_MAX];

		if (!arg || len < sizeof(wlid))
			return -EINVAL;
		if (copy_from_user(&wlid, arg, sizeof(wlid)))
			return -EFAULT;
		if ((wlid.flags & ~WORK_INTERVAL_WORKLOAD_ID_INPUT_FLAGS_MASK) || !wlid.name_ptr)
			return -EINVAL;
		ret = strncpy_from_user(wlname, u64_to_user_ptr(wlid.name_ptr), sizeof(wlname));
		if (ret < 0)
			return ret;
		if (!ret || ret == sizeof(wlname))
			return -EINVAL;
		interval = macho_work_interval_from_port(ipc, id);
		if (!interval)
			return -EINVAL;
		scoped_guard(mutex, &interval->lock) {
			u32 req_type = wlid.create_flags & WORK_INTERVAL_TYPE_MASK;
			u32 wi_type = interval->flags & WORK_INTERVAL_TYPE_MASK;

			if (!(interval->flags & WORK_INTERVAL_JOINABLE) ||
			    !(interval->flags & WORK_INTERVAL_HAS_WORKLOAD_ID) ||
			    (wlid.create_flags && req_type != wi_type &&
			     !(req_type == WORK_INTERVAL_TYPE_RENDER &&
			       wi_type == WORK_INTERVAL_TYPE_FRAME_COMPOSITOR))) {
				ret = -EINVAL;
			} else if (!interval->wlid_flags) {
				if (interval->joined) {
					ret = -EINVAL;
				} else {
					ret = 0;
					interval->wlid_flags =
						WORK_INTERVAL_WORKLOAD_ID_HAS_ID |
						WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED |
						(wlid.flags & WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED);
					strscpy(interval->wlid_name, wlname);
					/* XNU leaves HAS_ID clear on initial assignment; set only on repeat calls. */
					wlid.flags &= WORK_INTERVAL_WORKLOAD_ID_SET_FLAGS_MASK;
				}
			} else {
				ret = 0;
				wlid.flags = interval->wlid_flags;
			}
			if (!ret) {
				wlid.name_ptr = 0;
				wlid.create_flags = interval->flags;
				memset(wlid.syscall_mask, 0xff, sizeof(wlid.syscall_mask));
			}
		}
		macho_work_interval_put(interval);
		if (ret)
			return ret;
		return copy_to_user(arg, &wlid, sizeof(wlid)) ? -EFAULT : 0;
	}
	default:
		return -EOPNOTSUPP;
	}
}

bool macho_work_interval_port_valid(u32 name)
{
	struct macho_ipc *ipc = macho_ipc_get(current->mm);
	struct macho_work_interval *interval;

	if (!ipc || !name || name == U32_MAX)
		return false;
	interval = macho_work_interval_from_port(ipc, name);
	if (!interval)
		return false;
	macho_work_interval_put(interval);
	return true;
}

/* Look up or allocate the namespace's original, unbound BANK value. */
static struct macho_ipc_port *macho_bank_default_port(struct macho_ipc *ipc)
{
	struct macho_ipc_port *port = macho_port_find(ipc, ipc->bank_voucher);
	int name;

	lockdep_assert_held(&ipc->lock);
	if (port && port->kind == MACHO_PORT_BANK_VOUCHER && !port->bank_account)
		return port;
	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return NULL;
	port->kind = MACHO_PORT_BANK_VOUCHER;
	name = macho_port_alloc(ipc, port, true);
	if (name < 0) {
		kfree(port);
		return NULL;
	}
	ipc->bank_voucher = name;
	return port;
}

static struct macho_ipc_port *macho_bank_send_right(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port = macho_port_find(ipc, name);

	if (!port || !port->refs || port->kind != MACHO_PORT_BANK_VOUCHER)
		return NULL;
	if (port->bank_account && (port->bank_account->merchant != task_tgid(current) ||
				   port->bank_account->merchant_version != ipc->pidversion))
		return NULL;
	return port;
}

static long macho_host_voucher_create(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	struct {
		u32 key, command, previous, content_size;
	} recipe;
	struct {
		u32 persona_id, pad;
		u64 unique_pid;
	} pmi = {};
	struct macho_ipc_port *port = NULL, *prev;
	u32 __user *out = (u32 __user *)regs->r10;
	s32 size = regs->dx;
	bool valid_host, new_port = false;
	int error;

	static_assert(sizeof(pmi) == 16);

	mutex_lock(&ipc->lock);
	valid_host = (u32)regs->di == MACH_HOST_SELF_NAME && ipc->host_refs;
	mutex_unlock(&ipc->lock);
	if (!valid_host)
		return MACH_SEND_INVALID_DEST;
	if (size < 0)
		return KERN_INVALID_ARGUMENT;
	if (size > MACH_VOUCHER_RECIPE_MAX)
		return MACH_VOUCHER_ARRAY_TOO_LARGE;
	if (!size)
		return put_user(0, out) ? KERN_MEMORY_ERROR : KERN_SUCCESS;
	if (size < sizeof(recipe))
		return KERN_INVALID_ARGUMENT;
	if (copy_from_user(&recipe, (void __user *)regs->si, sizeof(recipe)))
		return KERN_MEMORY_ERROR;
	if (recipe.content_size > size - sizeof(recipe))
		return KERN_INVALID_ARGUMENT;
	if (recipe.key != MACH_VOUCHER_KEY_BANK)
		return KERN_NOT_SUPPORTED;
	if (size != sizeof(recipe) + recipe.content_size)
		return KERN_NOT_SUPPORTED;

	switch (recipe.command) {
	case MACH_VOUCHER_BANK_CREATE:
		if (recipe.previous || recipe.content_size)
			return KERN_NOT_SUPPORTED;
		break;
	case MACH_VOUCHER_ATTR_COPY:
	case MACH_VOUCHER_ATTR_AUTO_REDEEM:
	case MACH_VOUCHER_ATTR_SEND_PREPROCESS:
		if (recipe.content_size)
			return KERN_INVALID_ARGUMENT;
		if (!recipe.previous)
			return put_user(0, out) ? KERN_MEMORY_ERROR : KERN_SUCCESS;
		break;
	case MACH_VOUCHER_BANK_MODIFY_PERSONA: {
		static const char ent[] = "com.apple.private.persona.modify";

		if (!recipe.previous)
			return put_user(0, out) ? KERN_MEMORY_ERROR : KERN_SUCCESS;
		if (macho_sandbox_entitlement(current->mm, ent, sizeof(ent) - 1) != 1)
			return KERN_NO_ACCESS;
		if (recipe.content_size != sizeof(pmi))
			return KERN_INVALID_ARGUMENT;
		if (copy_from_user(&pmi, (const char __user *)regs->si + sizeof(recipe),
				   sizeof(pmi)))
			return KERN_MEMORY_ERROR;
		if (!macho_persona_exists(pmi.persona_id))
			return KERN_INVALID_ARGUMENT;
		break;
	}
	default:
		return KERN_INVALID_ARGUMENT;
	}

	/* Resolve ordinary user faults before taking the IPC namespace lock. */
	if (fault_in_safe_writeable((char __user *)out, sizeof(*out)))
		return KERN_MEMORY_ERROR;
	guard(mutex)(&ipc->lock);

	if (recipe.command == MACH_VOUCHER_BANK_CREATE) {
		port = macho_bank_default_port(ipc);
		if (!port)
			return KERN_RESOURCE_SHORTAGE;
	} else if (recipe.command == MACH_VOUCHER_BANK_MODIFY_PERSONA) {
		const struct cred *cred = current_cred();
		struct pid *self_pid = task_tgid(current);
		u32 proc_persona = READ_ONCE(darwin_proc_ro(current->signal)->persona_id);
		struct macho_bank_account *account;
		u64 hash;

		prev = macho_bank_send_right(ipc, recipe.previous);
		if (!prev)
			return KERN_INVALID_CAPABILITY;
		if (prev->bank_account)
			return KERN_INVALID_ARGUMENT;
		if (pmi.unique_pid != self_pid->ino)
			return KERN_INVALID_CAPABILITY;
		if (proc_persona != MACHO_PERSONA_ID_NONE &&
		    proc_persona != pmi.persona_id) {
			static const char adopt_ent[] =
				"com.apple.private.persona.adopt.any";

			if (macho_sandbox_entitlement(current->mm, adopt_ent,
						      sizeof(adopt_ent) - 1) != 1)
				return KERN_INVALID_ARGUMENT;
		}
		if (proc_persona == pmi.persona_id) {
			port = macho_bank_default_port(ipc);
			if (!port)
				return KERN_RESOURCE_SHORTAGE;
		} else {
			hash = macho_port_obj_hash(MACHO_PORT_BANK_VOUCHER,
						   (unsigned long)self_pid);
			hash_for_each_possible(ipc->port_by_obj, prev, obj_node, hash) {
				if (prev->kind != MACHO_PORT_BANK_VOUCHER)
					continue;
				account = prev->bank_account;
				if (account && account->holder == self_pid &&
				    account->holder_version == ipc->pidversion &&
				    account->holder_persona_id == pmi.persona_id &&
				    account->holder_cred == cred &&
				    account->merchant == self_pid &&
				    account->merchant_version == ipc->pidversion &&
				    account->merchant_cred == cred) {
					port = prev;
					break;
				}
			}
			if (!port) {
				port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
				if (!port)
					return KERN_RESOURCE_SHORTAGE;
				account = kzalloc_obj(*account, GFP_KERNEL_ACCOUNT);
				if (!account) {
					kfree(port);
					return KERN_RESOURCE_SHORTAGE;
				}
				refcount_set(&account->refs, 1);
				account->holder = get_pid(self_pid);
				account->holder_cred = get_cred(cred);
				account->holder_version = ipc->pidversion;
				account->holder_persona_id = pmi.persona_id;
				memcpy(account->holder_uuid, ipc->executable_uuid,
				       sizeof(account->holder_uuid));
				account->merchant = get_pid(self_pid);
				account->merchant_cred = get_cred(cred);
				account->merchant_version = ipc->pidversion;
				port->kind = MACHO_PORT_BANK_VOUCHER;
				port->bank_account = account;
				if (macho_port_alloc(ipc, port, true) < 0) {
					macho_bank_account_put(account);
					kfree(port);
					return KERN_RESOURCE_SHORTAGE;
				}
				new_port = true;
			}
		}
	} else {
		port = macho_bank_send_right(ipc, recipe.previous);
		if (!port)
			return KERN_INVALID_CAPABILITY;
	}

	pagefault_disable();
	error = put_user(port->name, out);
	pagefault_enable();
	if (error) {
		if (new_port || !port->refs)
			macho_port_remove(ipc, port, port->name);
		return KERN_MEMORY_ERROR;
	}
	if (port->refs < U16_MAX)
		port->refs++;
	return KERN_SUCCESS;
}

static u32 macho_bank_receive(struct macho_ipc *ipc, const struct macho_msg *msg, bool *added)
{
	const struct cred *cred = current_cred();
	const struct macho_bank_account *origin = msg->bank_origin;
	struct pid *holder = origin ? origin->holder : msg->sender_pid;
	const struct cred *holder_cred = origin ? origin->holder_cred : msg->sender;
	u32 holder_version = origin ? origin->holder_version : msg->sender_version;
	u32 holder_persona_id = origin ? origin->holder_persona_id :
					 msg->sender_persona_id;
	const u8 *holder_uuid = origin ? origin->holder_uuid : msg->sender_uuid;
	struct pid *merchant = task_tgid(current);
	struct macho_bank_account *account;
	struct macho_ipc_port *port;
	u64 hash;

	guard(mutex)(&ipc->lock);
	if (holder == merchant && holder_version == ipc->pidversion &&
	    holder_cred == cred &&
	    holder_persona_id == READ_ONCE(darwin_proc_ro(current->signal)->persona_id)) {
		port = macho_bank_default_port(ipc);
		if (!port)
			return 0;
		goto found;
	}

	hash = macho_port_obj_hash(MACHO_PORT_BANK_VOUCHER, (unsigned long)holder);
	hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
		if (port->kind != MACHO_PORT_BANK_VOUCHER)
			continue;
		account = port->bank_account;
		if (account && account->holder == holder &&
		    account->holder_version == holder_version &&
		    account->holder_persona_id == holder_persona_id &&
		    account->holder_cred == holder_cred && account->merchant == merchant &&
		    account->merchant_version == ipc->pidversion && account->merchant_cred == cred)
			goto found;
	}

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return 0;
	account = kzalloc_obj(*account, GFP_KERNEL_ACCOUNT);
	if (!account) {
		kfree(port);
		return 0;
	}
	refcount_set(&account->refs, 1);
	account->holder = get_pid(holder);
	account->holder_cred = get_cred(holder_cred);
	account->holder_version = holder_version;
	account->holder_persona_id = holder_persona_id;
	memcpy(account->holder_uuid, holder_uuid, sizeof(account->holder_uuid));
	account->merchant = get_pid(merchant);
	account->merchant_cred = get_cred(cred);
	account->merchant_version = ipc->pidversion;
	port->kind = MACHO_PORT_BANK_VOUCHER;
	port->bank_account = account;
	if (macho_port_alloc(ipc, port, true) < 0) {
		macho_bank_account_put(account);
		kfree(port);
		return 0;
	}
found:
	*added = port->refs < U16_MAX;
	if (*added)
		port->refs++;
	return port->name;
}

static u32 macho_bank_reply_name(struct macho_ipc *ipc, struct macho_bank_account *account,
				 bool *added)
{
	struct macho_ipc_port *port;
	u64 hash;

	guard(mutex)(&ipc->lock);
	if (!account) {
		port = macho_bank_default_port(ipc);
		if (!port)
			return 0;
		goto found;
	}
	hash = macho_port_obj_hash(MACHO_PORT_BANK_VOUCHER, (unsigned long)account->holder);
	hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash)
		if (port->kind == MACHO_PORT_BANK_VOUCHER && port->bank_account == account)
			goto found;

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return 0;
	port->kind = MACHO_PORT_BANK_VOUCHER;
	port->bank_account = account;
	if (macho_port_alloc(ipc, port, true) < 0) {
		kfree(port);
		return 0;
	}
	refcount_inc(&account->refs);
found:
	*added = port->refs < U16_MAX;
	if (*added)
		port->refs++;
	return port->name;
}

int macho_bank_voucher_hold(u32 name, struct macho_bank_account **account)
{
	struct macho_ipc *ipc;
	struct macho_ipc_port *port;

	*account = NULL;
	if (!name)
		return 0;
	ipc = darwin_mm_ipc(current->mm);
	if (!ipc)
		return -ENOENT;

	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || !port->refs || port->kind != MACHO_PORT_BANK_VOUCHER)
		return -ENOENT;
	if (port->bank_account) {
		if (port->bank_account->merchant != task_tgid(current) ||
		    port->bank_account->merchant_version != ipc->pidversion)
			return -ENOENT;
		refcount_inc(&port->bank_account->refs);
		*account = port->bank_account;
	}
	return 0;
}

/* One name holds one object reference regardless of its send urefs. */
static int macho_audit_port_get(struct macho_ipc *ipc, struct macho_audit_session *session)
{
	u64 hash = macho_port_obj_hash(MACHO_PORT_AUDIT_SESSION, (unsigned long)session);
	struct macho_ipc_port *port;
	int name;

	lockdep_assert_held(&ipc->lock);
	hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
		if (port->kind == MACHO_PORT_AUDIT_SESSION && port->audit_session == session) {
			if (port->refs == U16_MAX)
				return -EOVERFLOW;
			port->refs++;
			return port->name;
		}
	}
	port = kzalloc(sizeof(*port), GFP_KERNEL_ACCOUNT);
	if (!port)
		return -ENOMEM;
	port->kind = MACHO_PORT_AUDIT_SESSION;
	port->audit_session = session;
	name = macho_port_alloc(ipc, port, true);
	if (name < 0) {
		kfree(port);
		return name;
	}
	macho_audit_session_get(session);
	port->refs = 1;
	return name;
}

/* Consumes the session reference. The self trap returns the name directly. */
static long macho_audit_make_port(struct macho_audit_session *session, u32 __user *out)
{
	struct macho_ipc *ipc;
	struct macho_ipc_port *port;
	int name, error;

	if (!session)
		return -EINVAL;
	ipc = macho_ipc_get(current->mm);
	if (!ipc) {
		macho_audit_session_put(session);
		return -ENOMEM;
	}
	mutex_lock(&ipc->lock);
	name = macho_audit_port_get(ipc, session);
	if (name < 0)
		goto out;
	macho_audit_session_init_port_mask(session);
	if (out) {
		pagefault_disable();
		error = put_user((u32)name, out);
		pagefault_enable();
		if (error) {
			port = macho_port_find(ipc, name);
			if (!--port->refs)
				macho_port_remove(ipc, port, name);
			name = error;
			goto out;
		}
		name = 0;
	}
out:
	mutex_unlock(&ipc->lock);
	macho_audit_session_put(session);
	return name;
}

static u32 macho_audit_port_copyout(struct macho_ipc *ipc,
				    struct macho_audit_session *session)
{
	int name;

	guard(mutex)(&ipc->lock);
	name = macho_audit_port_get(ipc, session);
	return name < 0 ? 0 : name;
}

long macho_audit_session_join(u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_audit_session *session;
	struct macho_ipc_port *port;
	u32 asid;

	if (!ipc)
		return -EINVAL;
	scoped_guard(mutex, &ipc->lock) {
		port = macho_port_find(ipc, name);
		if (!port || port->kind != MACHO_PORT_AUDIT_SESSION ||
		    !port->refs || !port->audit_session)
			return -EINVAL;
		session = macho_audit_session_get(port->audit_session);
	}
	asid = macho_audit_session_id(session);
	macho_audit_session_install(session);
	macho_audit_session_put(session);
	return asid;
}

long macho_audit_session_self(void)
{
	return macho_audit_make_port(macho_audit_session_current(), NULL);
}

long macho_audit_session_port(u32 asid, u32 __user *out)
{
	struct macho_audit_session *session = macho_audit_session_for_port(asid);

	if (IS_ERR(session))
		return PTR_ERR(session);
	if (!out || fault_in_safe_writeable((char __user *)out, sizeof(*out))) {
		macho_audit_session_put(session);
		return -EFAULT;
	}
	return macho_audit_make_port(session, out);
}

static u32 macho_transfer_port_get(struct macho_ipc *ipc, enum macho_port_kind kind,
				   u64 value, const struct macho_inline_right *task_right,
				   struct macho_endpoint *registration_send, bool *added)
{
	const bool clock = kind < MACHO_PORT_CLOCK_END;
	struct pid *target_task = task_right ? task_right->task : NULL;
	struct macho_ipc_port *port;
	int name;

	*added = false;
	mutex_lock(&ipc->lock);
	if (kind == MACHO_PORT_HOST_SELF) {
		if (ipc->host_refs == U16_MAX)
			goto failed;
		ipc->host_refs++;
		*added = true;
		name = MACH_HOST_SELF_NAME;
		goto out;
	}
	if (kind == MACHO_PORT_TASK && target_task == task_tgid(current) &&
	    task_right->generation.pidversion == ipc->pidversion &&
	    task_right->generation.exec_id == READ_ONCE(current->group_leader->self_exec_id)) {
		if (ipc->task_refs == U16_MAX)
			goto failed;
		ipc->task_refs++;
		*added = true;
		name = MACH_TASK_SELF_NAME;
		goto out;
	}
	if (target_task) {
		u64 hash = macho_port_obj_hash(kind, (unsigned long)target_task);

		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->kind == kind && port->target_task == target_task &&
			    (kind != MACHO_PORT_TASK_IDENTITY_TOKEN ||
			     port->task_lifetime == task_right->task_lifetime) &&
			    port->task_name.pidversion == task_right->generation.pidversion &&
			    port->task_name.exec_id == task_right->generation.exec_id) {
				name = port->name;
				goto reuse;
			}
		}
	} else if (kind == MACHO_PORT_IO_SERVICE) {
		u64 hash = macho_port_obj_hash(MACHO_PORT_IO_SERVICE, value);

		/* A name owns one object reference, independently of its send urefs. */
		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->kind == kind &&
			    port->io_service == (void *)(unsigned long)value) {
				name = port->name;
				goto reuse;
			}
		}
	} else if (macho_io_registry_port(kind)) {
		u64 hash = macho_port_obj_hash(kind, value);

		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->kind == kind && port->fb_cookie == value) {
				name = port->name;
				goto reuse;
			}
		}
	} else if (clock && ipc->clock_names[kind]) {
		name = ipc->clock_names[kind];
		port = macho_port_find(ipc, name);
		goto reuse;
	}
	port = kzalloc(sizeof(*port), GFP_KERNEL_ACCOUNT);
	if (!port)
		goto failed;
	port->refs = 1;
	port->kind = kind;
	if (kind == MACHO_PORT_MEMORY_ENTRY) {
		port->memory_entry = (void *)(unsigned long)value;
	} else if (macho_io_port_init(port, kind, value)) {
		kfree(port);
		goto failed;
	}
	port->target_task = get_pid(target_task);
	if (task_right) {
		port->task_name = task_right->generation;
		port->task_lifetime = macho_endpoint_get(task_right->task_lifetime);
	}
	name = macho_port_alloc(ipc, port, true);
	if (name < 0) {
		put_pid(port->target_task);
		macho_endpoint_put(port->task_lifetime);
		macho_io_port_abort(port);
		kfree(port);
		goto failed;
	}
	port->registration_send = registration_send;
	macho_io_port_publish(port);
	*added = true;
	if (clock)
		ipc->clock_names[kind] = name;
	goto out;
reuse:
	if (port->refs < U16_MAX) {
		port->refs++;
		*added = true;
	} else if (!macho_io_registry_port(kind)) {
		goto failed;
	}
out:
	mutex_unlock(&ipc->lock);
	return name;
failed:
	name = 0;
	goto out;
}

static int macho_thread_port_reserve_locked(struct macho_ipc *ipc)
{
	struct macho_thread_object *object;
	struct macho_ipc_port *port;
	int ret;

	lockdep_assert_held(&ipc->lock);
	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return -ENOMEM;
	object = kzalloc_obj(*object, GFP_KERNEL_ACCOUNT);
	if (!object) {
		kfree(port);
		return -ENOMEM;
	}
	object->lifetime = macho_endpoint_alloc();
	if (!object->lifetime) {
		kfree(object);
		kfree(port);
		return -ENOMEM;
	}
	refcount_set(&object->refs, 1);
	mutex_init(&object->boost_lock);
	port->kind = MACHO_PORT_THREAD;
	port->thread_owner = true;
	port->thread_object = object;
	port->task_lifetime = macho_endpoint_get(object->lifetime);

	ret = macho_port_alloc(ipc, port, true);
	if (ret < 0)
		macho_port_release(ipc, port);
	return ret == -ENOSPC ? -EMFILE : ret;
}

int macho_thread_port_reserve(struct mm_struct *mm)
{
	struct macho_ipc *ipc = macho_ipc_get(mm);

	if (!ipc)
		return -ENOMEM;
	guard(mutex)(&ipc->lock);
	return macho_thread_port_reserve_locked(ipc);
}

/* The namespace lock serializes owner publication and same-space copyout. */
static int macho_thread_owner(struct macho_ipc *ipc, struct mm_struct *mm,
			      struct task_struct *task, bool bootstrap,
			      struct macho_thread_object **out)
{
	static atomic64_t next_id = ATOMIC64_INIT(0);
	struct darwin_task *dt;
	struct macho_ipc_port *port;
	int name, reserved = 0;

	if (!macho_thread_is_user(task))
		return -ESRCH;
	dt = darwin_task_ensure(task);
	if (!dt)
		return -ENOMEM;
	guard(mutex)(&ipc->lock);
	name = READ_ONCE(dt->thread_port);
	if (!name) {
		reserved = macho_thread_port_reserve_locked(ipc);
		if (reserved < 0)
			return reserved;
		name = reserved;
	}
	port = macho_port_find(ipc, name);
	scoped_guard(task_lock, task) {
		if (!port || !port->thread_owner || task->mm != mm ||
		    !macho_thread_has_live_mm(task) ||
		    (port->thread_object->pid && port->thread_object->pid != task_pid(task)) ||
		    READ_ONCE(dt->thread_port) != (reserved ? 0 : name))
			break;
		if (!port->thread_object->pid) {
			struct pid *pid = get_task_pid(task, PIDTYPE_PID);

			port->thread_object->tgid = get_task_pid(task, PIDTYPE_TGID);
			port->thread_object->generation.pidversion = ipc->pidversion;
			port->thread_object->generation.exec_id = READ_ONCE(task->group_leader->self_exec_id);
			port->thread_object->id = atomic64_inc_return_relaxed(&next_id);
			port->thread_object->owner_name = name;
			smp_store_release(&port->thread_object->pid, pid);
			smp_store_release(&port->thread, get_pid(pid));
		}
		WRITE_ONCE(dt->thread_port, name);
		/* libpthread receives this send right as a startup argument. */
		if (bootstrap && port->refs < U16_MAX)
			WRITE_ONCE(port->refs, port->refs + 1);
		if (out)
			*out = macho_thread_object_get(port->thread_object);
		return name;
	}
	if (reserved) {
		WRITE_ONCE(port->thread_owner, false);
		macho_port_remove(ipc, port, name);
	}
	return -ESRCH;
}

void macho_thread_port_bind(struct task_struct *task)
{
	struct mm_struct *mm = task->mm;

	macho_thread_owner(darwin_mm_ipc(mm), mm, task, true, NULL);
}

void macho_thread_port_release(struct mm_struct *mm, u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_endpoint *lifetime = NULL;
	struct macho_thread_object *object;
	struct macho_ipc_port *port;

	if (!ipc)
		return;
	scoped_guard(mutex, &ipc->lock) {
		port = macho_port_find(ipc, name);
		if (!port || !port->thread_owner)
			return;
		WRITE_ONCE(port->thread_owner, false);
		object = macho_thread_object_get(port->thread_object);
		lifetime = macho_endpoint_get(port->task_lifetime);
		scoped_guard(mutex, &lifetime->notify_lock)
			WRITE_ONCE(lifetime->dead, true);
		macho_bank_account_put(port->bank_account);
		port->bank_account = NULL;
		port->voucher_adopted = false;
		if (!port->refs)
			macho_port_remove(ipc, port, name);
	}
	/* Dead rights may outlive the thread. Drop its resources on exit. */
	scoped_guard(mutex, &object->boost_lock)
		macho_thread_clear_boosts(object);
	macho_thread_object_put(object);
	macho_task_lifetime_close(lifetime);
}

struct pid *macho_thread_find(struct mm_struct *mm, u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_ipc_port *port;

	if (!ipc || name < (MACH_PORT_FIRST_INDEX << MACH_PORT_INDEX_SHIFT) ||
	    name == U32_MAX)
		return NULL;
	guard(rcu)();
	port = idr_find(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
	if (!port || READ_ONCE(port->name) != name ||
	    !READ_ONCE(port->thread_owner) || READ_ONCE(port->rpc_detached))
		return NULL;
	return get_pid(smp_load_acquire(&port->thread));
}

static int macho_current_thread_name(void)
{
	struct mm_struct *mm = current->mm;
	struct macho_ipc *ipc = macho_ipc_get(mm);

	if (!ipc)
		return -ENOMEM;
	return macho_thread_owner(ipc, mm, current, false, NULL);
}

long macho_thread_selfid(void)
{
	struct macho_thread_object *object;
	struct mm_struct *mm = current->mm;
	struct macho_ipc *ipc = macho_ipc_get(mm);
	long result;

	if (!ipc)
		return -ENOMEM;
	result = macho_thread_owner(ipc, mm, current, false, &object);
	if (result < 0)
		return result;
	result = object->id;
	macho_thread_object_put(object);
	return result;
}

static bool macho_thread_right_capture(const struct macho_ipc_port *port,
				       struct macho_thread_right *right)
{
	if (!port->refs || READ_ONCE(port->task_lifetime->dead))
		return false;
	right->object = macho_thread_object_get(port->thread_object);
	right->kind = port->kind;
	return true;
}

static u32 macho_thread_right_copyout(struct macho_ipc *ipc,
				      const struct macho_thread_right *right, bool *added)
{
	struct macho_thread_object *object = right->object;
	u64 hash = macho_port_obj_hash(right->kind, (unsigned long)object);
	struct macho_ipc_port *port;
	int name;

	*added = false;
	guard(mutex)(&ipc->lock);
	guard(mutex)(&object->lifetime->notify_lock);
	if (object->lifetime->dead)
		return U32_MAX;
	hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
		if (port->thread_object != object || port->kind != right->kind)
			continue;
		if (port->refs == U16_MAX)
			return 0;
		port->refs++;
		*added = true;
		return port->name;
	}

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return 0;
	port->kind = right->kind;
	port->thread_object = macho_thread_object_get(object);
	port->task_lifetime = macho_endpoint_get(object->lifetime);
	port->refs = 1;
	name = macho_port_alloc(ipc, port, true);
	if (name < 0) {
		macho_port_release(ipc, port);
		return 0;
	}
	*added = true;
	return name;
}

/* The thread holds the voucher object independently of user-space send rights. */
int macho_thread_set_voucher(u32 name)
{
	struct macho_bank_account *account, *previous;
	struct darwin_task *dt;
	struct macho_ipc *ipc;
	struct macho_ipc_port *thread;
	int error, thread_name;

	if (!name && !darwin_task_ro(current)->thread_port) {
		dt = darwin_task(current);
		if (dt)
			WRITE_ONCE(dt->has_adopted_persona, false);
		return 0;
	}
	error = macho_bank_voucher_hold(name, &account);
	if (error)
		return error;
	dt = darwin_task_ensure(current);
	thread_name = macho_current_thread_name();
	if (thread_name < 0) {
		macho_bank_account_put(account);
		return thread_name;
	}
	ipc = darwin_mm_ipc(current->mm);
	mutex_lock(&ipc->lock);
	thread = macho_port_find(ipc, thread_name);
	if (WARN_ON_ONCE(!thread || thread->kind != MACHO_PORT_THREAD)) {
		mutex_unlock(&ipc->lock);
		macho_bank_account_put(account);
		return -ESRCH;
	}
	previous = thread->bank_account;
	thread->bank_account = account;
	thread->voucher_adopted = !!name;
	if (dt) {
		if (name && account) {
			WRITE_ONCE(dt->adopted_persona_id, account->holder_persona_id);
			WRITE_ONCE(dt->has_adopted_persona, true);
		} else {
			WRITE_ONCE(dt->has_adopted_persona, false);
		}
	}
	mutex_unlock(&ipc->lock);
	macho_bank_account_put(previous);
	return 0;
}

static u32 macho_thread_self(struct macho_ipc *ipc)
{
	struct macho_thread_right right = { .kind = MACHO_PORT_THREAD };
	bool added;
	u32 result;

	if (macho_thread_owner(ipc, current->mm, current, false, &right.object) < 0)
		return 0;
	result = macho_thread_right_copyout(ipc, &right, &added);
	macho_thread_object_put(right.object);
	return result;
}

/* Undo one actual copyout increment, including an increment to U16_MAX. */
void macho_transfer_port_put(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port;

	mutex_lock(&ipc->lock);
	if (name == MACH_TASK_SELF_NAME) {
		if (ipc->task_refs)
			ipc->task_refs--;
	} else if (name == MACH_HOST_SELF_NAME) {
		if (ipc->host_refs)
			ipc->host_refs--;
	} else {
		port = macho_port_find(ipc, name);
		if (port && port->refs) {
			macho_entry_set_refs(port, port->refs - 1);
			if (!port->refs && !port->receive)
				macho_port_remove(ipc, port, name);
		}
	}
	mutex_unlock(&ipc->lock);
}

static int macho_task_for_pid(struct macho_ipc *ipc, u32 control, pid_t pid, u32 __user *out)
{
	struct macho_inline_right right = {};
	struct macho_task_target target;
	u32 result, name;
	bool added;

	if (put_user(0, out) || pid <= 0)
		return KERN_FAILURE;
	if (macho_task_target_get(ipc, NULL, control, MACHO_PORT_TASK, &target))
		return KERN_FAILURE;
	macho_task_target_put(&target);

	right.task = find_get_pid(pid);
	result = macho_task_target_resolve(right.task, NULL, &target);
	if (result)
		goto put_pid;
	if (right.task != task_tgid(current)) {
		result = macho_task_acquisition_check(&target, MACHO_PORT_TASK);
		if (result)
			goto put_target;
	}
	if (macho_sandbox_check_target(MACHO_SB_OP_MACH_PRIV_TASK_PORT,
				       right.task == task_tgid(current))) {
		result = KERN_FAILURE;
		goto put_target;
	}
	right.generation.pidversion = target.ipc->pidversion;
	right.generation.exec_id = READ_ONCE(target.leader->self_exec_id);
	right.task_lifetime = macho_task_lifetime_get(target.ipc);
	if (!right.task_lifetime) {
		result = KERN_RESOURCE_SHORTAGE;
		goto put_target;
	}
	name = macho_transfer_port_get(ipc, MACHO_PORT_TASK, 0, &right, NULL, &added);
	macho_endpoint_put(right.task_lifetime);
	macho_task_target_put(&target);
	if (!name) {
		result = KERN_RESOURCE_SHORTAGE;
	} else if (put_user(name, out)) {
		if (added)
			macho_transfer_port_put(ipc, name);
		result = KERN_FAILURE;
	}
	goto put_pid;

put_target:
	macho_task_target_put(&target);
put_pid:
	put_pid(right.task);
	return result == KERN_DENIED || result == KERN_INVALID_TASK ? KERN_FAILURE : result;
}

long macho_task_right_for_pid(u32 control, pid_t pid, u32 __user *out,
			      bool read_right)
{
	enum macho_port_kind kind = read_right ? MACHO_PORT_TASK_READ :
						 MACHO_PORT_TASK_INSPECT;
	unsigned int sb_op = read_right ? MACHO_SB_OP_MACH_TASK_READ :
					  MACHO_SB_OP_MACH_TASK_INSPECT;
	struct macho_inline_right right = {};
	struct macho_task_target target;
	struct macho_ipc *ipc;
	u32 status, name;
	bool added;
	long ret = 0;

	if (out && put_user(0, out))
		return -EFAULT;
	if (pid == 0)
		return -EPERM;

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return -ENOMEM;
	if (macho_task_target_get(ipc, NULL, control, MACHO_PORT_TASK, &target))
		return -EINVAL;
	macho_task_target_put(&target);

	if (pid < 0)
		return -ESRCH;
	right.task = find_get_pid(pid);
	status = macho_task_target_resolve(right.task, NULL, &target);
	if (status) {
		ret = -ESRCH;
		goto put_pid;
	}
	if (right.task != task_tgid(current)) {
		status = macho_task_acquisition_check(&target, kind);
		if (status) {
			ret = status == KERN_INVALID_TASK ? -ESRCH : -EPERM;
			goto put_target;
		}
	}
	ret = macho_sandbox_check_target(sb_op, right.task == task_tgid(current));
	if (ret)
		goto put_target;

	right.generation.pidversion = target.ipc->pidversion;
	right.generation.exec_id = READ_ONCE(target.leader->self_exec_id);
	right.task_lifetime = macho_task_lifetime_get(target.ipc);
	if (!right.task_lifetime) {
		ret = -ENOMEM;
		goto put_target;
	}
	name = macho_transfer_port_get(ipc, kind, 0, &right, NULL, &added);
	macho_endpoint_put(right.task_lifetime);
	macho_task_target_put(&target);
	if (!name) {
		ret = -ENOMEM;
	} else if (!out || put_user(name, out)) {
		if (added)
			macho_transfer_port_put(ipc, name);
		ret = -EFAULT;
	}
	goto put_pid;

put_target:
	macho_task_target_put(&target);
put_pid:
	put_pid(right.task);
	return ret;
}

/* Saturated user references stay pegged until explicitly dropped as a group. */
static int macho_send_ref_delta(struct macho_ipc_port *port, s32 delta)
{
	if (!port->refs || port->send_once)
		return KERN_INVALID_RIGHT;
	if (delta > U16_MAX || delta < -(s32)port->refs)
		return KERN_INVALID_VALUE;
	if (port->refs != U16_MAX || delta == -(s32)U16_MAX)
		macho_entry_set_refs(port, min_t(s32, (s32)port->refs + delta, U16_MAX));
	return KERN_SUCCESS;
}

static int macho_port_insert_name_valid(struct macho_ipc *ipc, u32 name)
{
	u32 index = name >> MACH_PORT_INDEX_SHIFT;
	struct macho_ipc_port *occupant;

	if (!name || name == U32_MAX)
		return KERN_INVALID_VALUE;
	if (index >= MACH_PORT_TABLE_MAX)
		return KERN_NO_SPACE;
	if ((name & 3) != 3)
		return KERN_INVALID_VALUE;
	if (!index)
		return KERN_FAILURE;
	if (index == (MACH_HOST_SELF_NAME >> MACH_PORT_INDEX_SHIFT) &&
	    ipc->host_refs && name != MACH_HOST_SELF_NAME)
		return KERN_FAILURE;
	occupant = idr_find(&ipc->ports, index);
	if (occupant && occupant->name != name)
		return KERN_FAILURE;
	return KERN_SUCCESS;
}

/* Install a right after copyin. The temporary right remains owned by the caller. */
static int macho_port_insert_endpoint(struct macho_ipc *ipc, u32 name,
				      struct macho_endpoint *endpoint, bool once)
{
	u32 index = name >> MACH_PORT_INDEX_SHIFT;
	struct macho_ipc_port *port;
	int ret;

	if (index < MACH_PORT_FIRST_INDEX || idr_find(&ipc->ports, index))
		return KERN_NAME_EXISTS;
	if (index >= ipc->port_table_end && macho_port_table_grow(ipc, index + 1))
		return KERN_RESOURCE_SHORTAGE;

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return KERN_RESOURCE_SHORTAGE;
	WRITE_ONCE(port->name, name);
	port->send_once = once;
	port->endpoint = macho_endpoint_get(endpoint);
	ret = idr_alloc(&ipc->ports, NULL, index, index + 1, GFP_KERNEL_ACCOUNT);
	if (ret >= 0) {
		/* ipc->lock hides the slot until copyout has committed. */
		scoped_guard(mutex, &endpoint->lock) {
			if (!endpoint->dead) {
				ipc->generations[index] = (name & 0xfc) + 4;
				macho_entry_set_refs(port, 1);
				macho_port_publish_slot(ipc, port, index);
				return KERN_SUCCESS;
			}
		}
		idr_remove(&ipc->ports, index);
		ret = -ENOENT;
	}
	macho_endpoint_put(port->endpoint);
	kfree(port);
	if (ret == -ENOENT)
		return KERN_INVALID_CAPABILITY;
	return ret == -ENOSPC ? KERN_NAME_EXISTS : KERN_RESOURCE_SHORTAGE;
}

static int macho_port_insert_send(struct macho_ipc *ipc, struct macho_ipc_port *port,
				  u32 name, u32 disposition)
{
	struct macho_endpoint *endpoint = port->endpoint;
	bool once = disposition == MACH_MSG_TYPE_PORT_SEND_ONCE ||
		    disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE;
	bool move = disposition == MACH_MSG_TYPE_PORT_SEND ||
		    disposition == MACH_MSG_TYPE_PORT_SEND_ONCE;
	bool canonical;
	int result;

	if (move && name == port->name) {
		/* A last send uref or a send-once name is deleted at copyin. */
		if (port->refs == 1 && !port->receive)
			macho_notify_remove_name(port, false);
		return KERN_SUCCESS;
	}

	/* Keep the in-flight right alive even if copyin removes its source name. */
	if (once) {
		macho_endpoint_get(endpoint);
		atomic_inc(&endpoint->send_once_holders);
	} else if (disposition == MACH_MSG_TYPE_MAKE_SEND) {
		macho_make_send_hold(endpoint);
	} else {
		macho_send_hold(endpoint);
	}
	if (move) {
		if (once)
			macho_entry_set_refs(port, 0);
		else
			macho_send_ref_delta(port, -1);
	}
	canonical = !once && (port->receive || port->refs);
	if (move && !port->refs && !port->receive)
		macho_port_remove(ipc, port, port->name);

	result = macho_port_insert_name_valid(ipc, name);
	if (!result) {
		if (READ_ONCE(endpoint->dead))
			result = KERN_INVALID_CAPABILITY;
		else if (canonical)
			result = KERN_RIGHT_EXISTS;
		else
			result = macho_port_insert_endpoint(ipc, name, endpoint, once);
	}
	if (once) {
		struct macho_inline_right right = {
			.endpoint = endpoint,
			.committed = true,
			.output = !result,
		};

		macho_inline_send_once_dispose(&right);
	} else {
		macho_send_drop(endpoint);
	}
	return result;
}

static int macho_port_insert_right(struct macho_ipc *ipc, u32 name, u32 source,
				   u32 disposition, bool message)
{
	struct macho_ipc_port *port;
	u16 *special_refs = NULL;
	u32 type;
	int invalid_right = message ? MACH_SEND_INVALID_RIGHT : KERN_INVALID_RIGHT;
	int invalid_name = message ? MACH_SEND_INVALID_RIGHT : KERN_INVALID_NAME;

	lockdep_assert_held(&ipc->lock);
	if (disposition < MACH_MSG_TYPE_PORT_RECEIVE || disposition > MACH_MSG_TYPE_MAKE_SEND_ONCE)
		return message ? MACH_SEND_INVALID_RIGHT : KERN_INVALID_VALUE;
	/* A Mach message carries null and dead sentinels without a name lookup. */
	if (message && (!source || source == U32_MAX))
		return KERN_INVALID_CAPABILITY;
	if (source == MACH_TASK_SELF_NAME)
		special_refs = &ipc->task_refs;
	else if (source == MACH_HOST_SELF_NAME)
		special_refs = &ipc->host_refs;
	if (special_refs) {
		if (!*special_refs)
			return invalid_name;
		if (disposition != MACH_MSG_TYPE_COPY_SEND)
			return invalid_right;
		if (name != source)
			return macho_port_insert_name_valid(ipc, name) ?: KERN_RIGHT_EXISTS;
		if (*special_refs < U16_MAX)
			(*special_refs)++;
		return KERN_SUCCESS;
	}
	port = macho_port_find(ipc, source);
	if (!port)
		return invalid_name;
	/* A special reply entry has a kernel pin, not a send right. */
	if (port->special_reply)
		return invalid_right;
	type = macho_port_entry_type(port);
	if (type & MACH_PORT_TYPE_DEAD_NAME)
		return KERN_INVALID_CAPABILITY;

	switch (disposition) {
	case MACH_MSG_TYPE_COPY_SEND:
	case MACH_MSG_TYPE_PORT_SEND:
		if (!(type & MACH_PORT_TYPE_SEND))
			return invalid_right;
		break;
	case MACH_MSG_TYPE_MAKE_SEND:
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
	case MACH_MSG_TYPE_PORT_RECEIVE:
		if (!port->receive || port->timer || port->endpoint->reply_port)
			return invalid_right;
		break;
	case MACH_MSG_TYPE_PORT_SEND_ONCE:
		if (!port->send_once || !port->refs)
			return invalid_right;
		break;
	}

	if (name == source && disposition == MACH_MSG_TYPE_COPY_SEND)
		return macho_send_ref_delta(port, 1);
	if (name == source && disposition == MACH_MSG_TYPE_MAKE_SEND) {
		macho_make_send_hold(port->endpoint);
		if (port->refs < U16_MAX)
			macho_entry_set_refs(port, port->refs + 1);
		macho_send_drop(port->endpoint);
		return KERN_SUCCESS;
	}

	/* Named receive transfer needs a receive-owner transaction. */
	if (disposition == MACH_MSG_TYPE_PORT_RECEIVE)
		return KERN_NOT_SUPPORTED;
	if (port->kind != MACHO_PORT_LOCAL || !port->endpoint || port->timer ||
	    port->endpoint->reply_port || port->receive_pending) {
		if (disposition == MACH_MSG_TYPE_COPY_SEND)
			return macho_port_insert_name_valid(ipc, name) ?: KERN_RIGHT_EXISTS;
		return KERN_NOT_SUPPORTED;
	}
	return macho_port_insert_send(ipc, port, name, disposition);
}

static int macho_port_deallocate_entry(struct macho_ipc *ipc, struct macho_ipc_port *port)
{
	lockdep_assert_held(&ipc->lock);
	if (!port->refs)
		return KERN_INVALID_RIGHT;
	if (port->task_lifetime)
		macho_task_name_fold_dead_ref(port);
	if ((port->kind == MACHO_PORT_AUDIT_SESSION ||
	     port->kind == MACHO_PORT_BANK_VOUCHER ||
	     macho_io_registry_port(port->kind) ||
	     port->task_lifetime ||
	     (port->kind == MACHO_PORT_LOCAL && port->endpoint && !port->send_once)) &&
	    port->refs == U16_MAX)
		return KERN_SUCCESS;
	if (port->send_once && port->refs == 1)
		macho_entry_destroy_refs(port);
	else
		macho_entry_set_refs(port, port->refs - 1);
	if (!port->receive && !port->refs)
		macho_port_remove(ipc, port, port->name);
	return KERN_SUCCESS;
}

/* The terminating pthread returns its cached send right to the kernel. */
void macho_thread_port_deallocate(struct mm_struct *mm, u32 name)
{
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	struct macho_ipc_port *port;

	if (!ipc)
		return;
	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (port && port->thread_owner)
		macho_port_deallocate_entry(ipc, port);
}

/* A surviving send name does not retain the previous receiver's guard. */
static void macho_clear_receiver(struct macho_ipc_port *port)
{
	port->receive = false;
	port->service_handoff = false;
	port->guarded = false;
	port->strict_guard = false;
	port->context = 0;
}

static int macho_port_control_space(struct macho_ipc *ipc, bool trap, long nr,
				    u32 task, u32 name, u32 arg, u64 value)
{
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	mutex_lock(&ipc->lock);
	if (trap && (task != MACH_TASK_SELF_NAME || !ipc->task_refs)) {
		result = MACH_SEND_INVALID_DEST;
		goto out;
	}
	if (nr == MACH_TRAP_PORT_INSERT_RIGHT) {
		result = macho_port_insert_right(ipc, name, arg, value, false);
		goto out;
	}
	if (nr == MACH_TRAP_PORT_MOD_REFS && (!name || name == U32_MAX)) {
		/* Null and dead sentinels carry no send reference to change. */
		if (arg >= MACH_RIGHT_NUMBER)
			result = KERN_INVALID_VALUE;
		else if (arg != MACH_RIGHT_SEND && arg != MACH_RIGHT_SEND_ONCE)
			result = KERN_INVALID_NAME;
		goto out;
	}
	if (nr == MACH_TRAP_PORT_DEALLOCATE) {
		if (name == MACH_TASK_SELF_NAME) {
			if (ipc->task_refs)
				ipc->task_refs--;
			else
				result = KERN_INVALID_NAME;
			goto out;
		}
		if (name == MACH_HOST_SELF_NAME) {
			if (ipc->host_refs)
				ipc->host_refs--;
			else
				result = KERN_INVALID_NAME;
			goto out;
		}
	}

	port = macho_port_find(ipc, name);
	if (!port) {
		result = KERN_INVALID_NAME;
		goto out;
	}
	switch (nr) {
	case MACH_TRAP_PORT_GUARD:
		if (!port->receive)
			result = KERN_INVALID_RIGHT;
		else if (port->context)
			result = KERN_INVALID_ARGUMENT;
		else {
			port->guarded = true;
			port->strict_guard = !!arg;
			port->context = value;
		}
		goto out;
	case MACH_TRAP_PORT_UNGUARD:
		if (!port->receive)
			result = KERN_INVALID_RIGHT;
		else if (!port->guarded || port->context != value)
			result = KERN_INVALID_ARGUMENT;
		else {
			const struct macho_service_identity *service = port->endpoint->service;

			port->guarded = false;
			port->strict_guard = false;
			port->context = 0;
			/* The creator's entry authorizes the first weak-service check-in. */
			port->service_handoff = service &&
				!port->endpoint->immovable_receive &&
				service->launchd_pidversion == ipc->pidversion &&
				service->launchd_name == name;
		}
		goto out;
	case MACH_TRAP_PORT_DEALLOCATE:
		result = macho_port_deallocate_entry(ipc, port);
		goto out;
	case MACH_TRAP_PORT_MOD_REFS:
		if (arg == MACH_RIGHT_SEND_ONCE && port->send_once) {
			if (!port->refs || READ_ONCE(port->endpoint->dead))
				result = KERN_INVALID_RIGHT;
			else if ((s32)value == -1)
				macho_entry_destroy_refs(port);
			else if ((s32)value != 0)
				result = KERN_INVALID_VALUE;
			if (result)
				goto out;
			break;
		}
		if (port->task_lifetime) {
			u32 right = macho_task_name_fold_dead_ref(port) ?
				    MACH_RIGHT_DEAD_NAME : MACH_RIGHT_SEND;

			if (arg >= MACH_RIGHT_NUMBER)
				result = KERN_INVALID_VALUE;
			else if (arg != right)
				result = KERN_INVALID_RIGHT;
			else
				result = macho_send_ref_delta(port, (s32)value);
			if (result)
				goto out;
			break;
		}
		if (port->kind == MACHO_PORT_AUDIT_SESSION ||
		    port->kind == MACHO_PORT_BANK_VOUCHER ||
		    port->kind == MACHO_PORT_IO_REIMS_CLIENT ||
		    port->kind == MACHO_PORT_IO_REIMS_PIPE ||
		    port->kind == MACHO_PORT_IO_NOTIFICATION ||
		    port->kind == MACHO_PORT_IO_SERVICE_ITERATOR ||
		    port->kind == MACHO_PORT_IO_MEDIA_MATCH_ITERATOR ||
		    port->kind == MACHO_PORT_IO_MEDIA_DEVICE_MATCH_ITERATOR ||
		    port->kind == MACHO_PORT_IO_EMPTY_SERVICE_NOTIFICATION ||
		    macho_io_registry_port(port->kind)) {
			if (arg >= MACH_RIGHT_NUMBER)
				result = KERN_INVALID_VALUE;
			else if (arg != MACH_RIGHT_SEND)
				result = KERN_INVALID_RIGHT;
			else
				result = macho_send_ref_delta(port, (s32)value);
			if (result)
				goto out;
			break;
		}
		if (arg == MACH_RIGHT_SEND && port->kind == MACHO_PORT_LOCAL &&
		    port->endpoint && !port->special_reply) {
			guard(mutex)(&port->endpoint->lock);
			if (port->endpoint->dead || port->endpoint->port_set)
				result = KERN_INVALID_RIGHT;
			else
				result = macho_send_ref_delta(port, (s32)value);
			if (result)
				goto out;
			break;
		}
		if (port->endpoint && port->endpoint->port_set) {
			if (arg != MACH_RIGHT_PORT_SET)
				result = KERN_INVALID_RIGHT;
			else if ((s32)value == -1) {
				macho_endpoint_unlink(ipc, port->endpoint);
				macho_endpoint_kill(port->endpoint);
				macho_port_remove(ipc, port, name);
			} else if ((s32)value != 0)
				result = KERN_INVALID_VALUE;
			goto out;
		}
		if (arg != MACH_RIGHT_RECEIVE || !port->receive) {
			result = KERN_INVALID_RIGHT;
			goto out;
		}
		if ((s32)value != -1) {
			result = KERN_INVALID_VALUE;
			goto out;
		}
		if (port->guarded) {
			result = KERN_INVALID_RIGHT;
			goto out;
		}
		macho_clear_receiver(port);
		if (!port->refs)
			macho_notify_remove_name(port, false);
		macho_endpoint_unlink(ipc, port->endpoint);
		macho_endpoint_kill(port->endpoint);
		break;
	case MACH_TRAP_PORT_DESTRUCT:
		if (!port->receive || (arg && !port->refs)) {
			result = KERN_INVALID_RIGHT;
			goto out;
		}
		if ((s32)arg > 0 || -(s64)(s32)arg > port->refs) {
			result = KERN_INVALID_VALUE;
			goto out;
		}
		if (port->guarded && port->context != value) {
			result = KERN_INVALID_ARGUMENT;
			goto out;
		}
		macho_entry_set_refs(port, port->refs + (s32)arg);
		macho_clear_receiver(port);
		if (!port->refs)
			macho_notify_remove_name(port, false);
		macho_endpoint_unlink(ipc, port->endpoint);
		macho_endpoint_kill(port->endpoint);
		break;
	}

	if (!port->receive && !port->refs)
		macho_port_remove(ipc, port, name);
out:
	mutex_unlock(&ipc->lock);
	return result;
}

static int macho_port_control(struct macho_ipc *ipc, long nr, u32 task,
			      u32 name, u32 arg, u64 value)
{
	return macho_port_control_space(ipc, true, nr, task, name, arg, value);
}

#define MACHO_INLINE_PORTS_EMBED_MAX 4U

static_assert(__alignof__(struct macho_inline_right) == 8);

static size_t macho_msg_ports_offset(unsigned int words)
{
	return ALIGN(offsetof(struct macho_msg, data) + (size_t)words * sizeof(u32),
		     __alignof__(struct macho_inline_right));
}

static struct macho_msg *macho_msg_alloc_raw(unsigned int size, bool zero_body,
					     u32 embed_ports, u32 aux_size,
					     struct macho_msg_aux_header **embedded_aux)
{
	unsigned int words = DIV_ROUND_UP(size + sizeof(struct macho_av_trailer), sizeof(u32));
	struct macho_msg *msg;
	size_t base_bytes = struct_size(msg, data, words);
	size_t payload_end, total_bytes, aux_off = 0;
	bool has_aux = false;

	if (unlikely(base_bytes == SIZE_MAX))
		return NULL;
	if (likely(!embed_ports && !aux_size)) {
		if (size <= 256 || zero_body) {
			msg = base_bytes <= PAGE_SIZE ?
				kzalloc(base_bytes, GFP_KERNEL_ACCOUNT) :
				kvzalloc(base_bytes, GFP_KERNEL_ACCOUNT);
		} else {
			msg = base_bytes <= PAGE_SIZE ?
				kmalloc(base_bytes, GFP_KERNEL_ACCOUNT) :
				kvmalloc(base_bytes, GFP_KERNEL_ACCOUNT);
			if (msg) {
				memset(msg, 0, sizeof(*msg));
				memset((u8 *)msg->data + size, 0,
				       (size_t)words * sizeof(u32) - size);
			}
		}
		if (likely(msg)) {
			msg->size = size;
			msg->transferred_kind = MACHO_PORT_LOCAL;
			msg->sender_persona_id = MACHO_PERSONA_ID_NONE;
		}
		return msg;
	}
	payload_end = offsetof(struct macho_msg, data) + (size_t)words * sizeof(u32);
	total_bytes = max(base_bytes, payload_end);
	if (embed_ports) {
		size_t ports_off = macho_msg_ports_offset(words);
		size_t ports_bytes = array_size(embed_ports, sizeof(struct macho_inline_right));
		size_t next_bytes;

		if (!check_add_overflow(ports_off, ports_bytes, &next_bytes) &&
		    (base_bytes > PAGE_SIZE || next_bytes <= PAGE_SIZE)) {
			payload_end = next_bytes;
			total_bytes = max(total_bytes, next_bytes);
		} else {
			embed_ports = 0;
		}
	}
	if (aux_size && embedded_aux) {
		size_t next_bytes;

		aux_off = ALIGN(payload_end, __alignof__(struct macho_msg_aux_header));
		if (!check_add_overflow(aux_off, (size_t)aux_size, &next_bytes) &&
		    (base_bytes > PAGE_SIZE || next_bytes <= PAGE_SIZE)) {
			total_bytes = max(total_bytes, next_bytes);
			has_aux = true;
		}
	}

	if (size <= 256 || zero_body) {
		msg = total_bytes <= PAGE_SIZE ?
			kzalloc(total_bytes, GFP_KERNEL_ACCOUNT) :
			kvzalloc(total_bytes, GFP_KERNEL_ACCOUNT);
	} else {
		msg = total_bytes <= PAGE_SIZE ?
			kmalloc(total_bytes, GFP_KERNEL_ACCOUNT) :
			kvmalloc(total_bytes, GFP_KERNEL_ACCOUNT);
		if (msg) {
			memset(msg, 0, sizeof(*msg));
			memset((u8 *)msg->data + size, 0,
			       (size_t)words * sizeof(u32) - size);
		}
	}
	if (msg) {
		msg->size = size;
		msg->transferred_kind = MACHO_PORT_LOCAL;
		msg->sender_persona_id = MACHO_PERSONA_ID_NONE;
		msg->inline_ports_cap = embed_ports;
		if (has_aux)
			*embedded_aux = (void *)((u8 *)msg + aux_off);
	}
	return msg;
}

/* A NULL sender selects the kernel security and audit tokens at receive. */
struct macho_msg *macho_msg_alloc_kernel(unsigned int size)
{
	return macho_msg_alloc_raw(size, true, 0, 0, NULL);
}

static struct macho_msg *macho_msg_alloc_user(unsigned int size, bool zero_body,
					      u32 embed_ports, u32 aux_size,
					      struct macho_msg_aux_header **embedded_aux)
{
	const struct macho_ipc *sender_ipc;
	struct macho_msg *msg = macho_msg_alloc_raw(size, zero_body, embed_ports,
						    aux_size, embedded_aux);

	if (msg) {
		msg->sender = unlikely(darwin_task_ro(current)->cred_assumed) ?
			      macho_get_task_cred(current) : get_current_cred();
		msg->sender_pid = get_task_pid(current, PIDTYPE_TGID);
		msg->sender_persona_id = macho_current_persona_id();
		macho_audit_token(&msg->login_uid, &msg->session);
		sender_ipc = darwin_mm_ipc(current->mm);
		if (sender_ipc) {
			msg->sender_version = sender_ipc->pidversion;
			memcpy(msg->sender_uuid, sender_ipc->executable_uuid,
			       sizeof(msg->sender_uuid));
		}
	}
	return msg;
}

struct macho_msg *macho_msg_alloc(unsigned int size)
{
	return macho_msg_alloc_user(size, true, 0, 0, NULL);
}

static int macho_request_no_senders(struct macho_ipc *ipc, bool from_rpc, u32 name,
				    u32 sync, u32 notify_name,
				    struct macho_endpoint **rpc_notifyp,
				    u32 __user *previousp,
				    struct macho_endpoint **previous_out,
				    bool *previous_dead)
{
	struct macho_no_senders *request = NULL, *old = NULL;
	struct macho_ipc_port *watched, *notify;
	struct macho_endpoint *endpoint;
	struct macho_msg_header *header;
	u32 previous = 0, mscount;
	int result;

	if (!name || name == U32_MAX)
		return KERN_INVALID_ARGUMENT;
	if (notify_name == U32_MAX)
		return KERN_INVALID_CAPABILITY;
	if (notify_name) {
		request = kzalloc_obj(*request, GFP_KERNEL_ACCOUNT);
		if (!request)
			return KERN_RESOURCE_SHORTAGE;
		request->msg = macho_msg_alloc_kernel(36);
		if (!request->msg) {
			kfree(request);
			return KERN_RESOURCE_SHORTAGE;
		}
		INIT_WORK(&request->delivery, macho_no_senders_deliver);
		header = (void *)request->msg->data;
		header->bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		header->size = request->msg->size;
		memcpy(header + 1, macho_ndr, sizeof(macho_ndr));
		if (from_rpc) {
			request->msg->notification_destination = *rpc_notifyp;
			*rpc_notifyp = NULL;
		}
	}

	mutex_lock(&ipc->lock);
	result = KERN_INVALID_TASK;
	if (!from_rpc && !ipc->task_refs)
		goto unlock;
	result = KERN_INVALID_NAME;
	watched = macho_port_find(ipc, name);
	if (!watched)
		goto unlock;
	result = KERN_INVALID_RIGHT;
	if (!watched->receive || !watched->endpoint || watched->timer ||
	    watched->special_reply || watched->endpoint->reply_port || watched->endpoint->port_set)
		goto unlock;
	if (!from_rpc && request) {
		notify = macho_port_find(ipc, notify_name);
		if (!notify) {
			result = KERN_INVALID_NAME;
			goto unlock;
		}
		if (!notify->receive || !notify->endpoint || notify->timer ||
		    notify->special_reply || notify->endpoint->reply_port || notify->endpoint->port_set)
			goto unlock;
		request->msg->notification_destination = macho_endpoint_get(notify->endpoint);
		atomic_inc(&notify->endpoint->send_once_holders);
	}

	endpoint = watched->endpoint;
	mutex_lock(&endpoint->send_lock);
	if (endpoint->dead)
		goto unlock_send;
	if (endpoint->no_senders) {
		struct macho_endpoint *destination =
			endpoint->no_senders->msg->notification_destination;

		if (from_rpc) {
			if (READ_ONCE(destination->dead)) {
				*previous_dead = true;
			} else {
				*previous_out = macho_endpoint_get(destination);
				atomic_inc(&destination->send_once_holders);
			}
		} else {
			if (READ_ONCE(destination->dead))
				previous = U32_MAX;
			else
				previous = macho_endpoint_name_locked(ipc, destination, false, true);
			if (!previous) {
				result = KERN_RESOURCE_SHORTAGE;
				goto unlock_send;
			}
		}
	}
	if (!from_rpc && put_user(previous, previousp)) {
		if (previous && previous != U32_MAX)
			macho_port_remove(ipc, macho_port_find(ipc, previous), previous);
		result = KERN_INVALID_ADDRESS;
		goto unlock_send;
	}

	old = endpoint->no_senders;
	endpoint->no_senders = NULL;
	mscount = (u32)atomic_read(&endpoint->make_send_count);
	if (request && !atomic_read(&endpoint->send_holders) && sync <= mscount) {
		header = (void *)request->msg->data;
		header->id = MACH_NOTIFY_NO_SENDERS;
		request->msg->data[8] = mscount;
	} else {
		endpoint->no_senders = request;
		request = NULL;
	}
	result = KERN_SUCCESS;
unlock_send:
	mutex_unlock(&endpoint->send_lock);
unlock:
	mutex_unlock(&ipc->lock);
	if (old) {
		macho_msg_release(old->msg);
		kfree(old);
	}
	if (request) {
		if (!result)
			macho_no_senders_deliver(&request->delivery);
		else {
			macho_msg_release(request->msg);
			kfree(request);
		}
	}
	return result;
}

static u32 macho_service_backup_owner(const struct macho_ipc_port *notify)
{
	const struct macho_endpoint *dest = notify->endpoint;

	if (notify->receive && dest->service && dest->immovable_receive &&
	    dest->service->info.domain == MACH_SERVICE_DOMAIN_BOOTSTRAP)
		return dest->service->launchd_pidversion;
	return 0;
}

static int macho_request_port_destroyed(struct macho_ipc *ipc, bool from_rpc, u32 name,
					u32 sync, u32 notify_name,
					struct macho_endpoint **rpc_notifyp,
					u32 notify_pd_pidversion,
					u32 __user *previous)
{
	struct macho_ipc_port *watched, *notify;
	struct macho_endpoint *endpoint, *destination = NULL;
	struct macho_msg *msg = NULL, *queued;
	struct macho_port_reply *body;
	int result;

	if (!name || name == U32_MAX)
		return KERN_INVALID_ARGUMENT;
	if (notify_name == U32_MAX)
		return KERN_INVALID_CAPABILITY;
	if (sync)
		return KERN_INVALID_VALUE;

	guard(mutex)(&ipc->lock);
	if (!from_rpc && !ipc->task_refs)
		return KERN_INVALID_TASK;
	watched = macho_port_find(ipc, name);
	if (!watched)
		return KERN_INVALID_NAME;
	endpoint = watched->endpoint;
	if (!watched->receive || !endpoint || watched->timer || watched->special_reply ||
	    endpoint->reply_port || endpoint->port_set)
		return KERN_INVALID_RIGHT;
	/* Only service receivers carry a launchd name and guard to restore. */
	if (endpoint->service &&
	    (!macho_launchd_owner() || endpoint->service->launchd_name != name ||
	     endpoint->service->launchd_pidversion != ipc->pidversion))
		return KERN_INVALID_RIGHT;

	if (notify_name) {
		if (from_rpc) {
			destination = *rpc_notifyp;
		} else {
			notify = macho_port_find(ipc, notify_name);
			if (!notify)
				return KERN_INVALID_NAME;
			destination = notify->endpoint;
			if (!notify->receive || !destination || notify->timer ||
			    notify->special_reply || destination->reply_port ||
			    destination->port_set)
				return KERN_INVALID_RIGHT;
			notify_pd_pidversion = macho_service_backup_owner(notify);
		}
		if (endpoint->service && (!notify_pd_pidversion ||
					  notify_pd_pidversion != ipc->pidversion))
			return KERN_INVALID_RIGHT;
	}

	guard(mutex)(&endpoint->lock);
	if (endpoint->immovable_receive || endpoint->dead || endpoint->receive_in_transit)
		return KERN_INVALID_RIGHT;
	if (endpoint->port_destroyed)
		return KERN_FAILURE;
	if (!notify_name)
		return (!from_rpc && put_user(0, previous)) ?
		       KERN_INVALID_ADDRESS : KERN_SUCCESS;
	if (endpoint->service) {
		if (endpoint->pending_receive_transfers)
			return KERN_INVALID_RIGHT;
		list_for_each_entry(queued, &endpoint->messages, list)
			if (queued->move_receive &&
			    !macho_service_holds_leaf_receivers(endpoint, queued))
				return KERN_INVALID_RIGHT;
	}

	msg = macho_msg_alloc_kernel(sizeof(*body));
	if (!msg)
		return KERN_RESOURCE_SHORTAGE;
	msg->inline_ports = kzalloc_obj(*msg->inline_ports, GFP_KERNEL_ACCOUNT);
	result = KERN_RESOURCE_SHORTAGE;
	if (!msg->inline_ports)
		goto release;
	if (from_rpc) {
		msg->notification_destination = destination;
		*rpc_notifyp = NULL;
	} else {
		msg->notification_destination = macho_endpoint_get(destination);
		atomic_inc(&destination->send_once_holders);
	}
	msg->inline_count = 1;
	msg->inline_ports[0].disposition = MACH_MSG_TYPE_PORT_RECEIVE;
	msg->port_destroyed_notification = true;
	body = (void *)msg->data;
	body->header.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND_ONCE << 8);
	body->header.size = msg->size;
	body->header.id = MACH_NOTIFY_PORT_DESTROYED;
	body->count = 1;
	body->descriptor.disposition = MACH_MSG_TYPE_PORT_RECEIVE;
	if (!from_rpc && put_user(0, previous)) {
		result = KERN_INVALID_ADDRESS;
		goto release;
	}
	endpoint->port_destroyed = msg;
	return KERN_SUCCESS;

release:
	macho_msg_release(msg);
	return result;
}

static int macho_request_name_notification(struct macho_ipc *ipc, bool from_rpc, u32 name,
					   u32 id, u32 sync, u32 notify_name,
					   bool move_once,
					   struct macho_endpoint **rpc_notifyp,
					   u32 __user *previousp,
					   struct macho_endpoint **previous_out,
					   bool *previous_dead)
{
	struct macho_ipc_port *watched, *notify = NULL;
	struct macho_name_request *request = NULL, *old = NULL;
	struct macho_endpoint *endpoint;
	struct macho_msg *ready = NULL;
	u32 previous = 0;
	int result;

	if (!name || name == U32_MAX)
		return KERN_INVALID_ARGUMENT;
	if (notify_name == U32_MAX)
		return KERN_INVALID_CAPABILITY;
	if (notify_name) {
		struct macho_msg_header *header;

		request = kzalloc_obj(*request, GFP_KERNEL_ACCOUNT);
		if (!request)
			return KERN_RESOURCE_SHORTAGE;
		request->notification = macho_msg_alloc_kernel(36);
		if (!request->notification) {
			kfree(request);
			return KERN_RESOURCE_SHORTAGE;
		}
		header = (void *)request->notification->data;
		header->bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8;
		header->size = request->notification->size;
		memcpy(header + 1, macho_ndr, sizeof(macho_ndr));
		request->notification->data[8] = name;
		INIT_LIST_HEAD(&request->link);
		request->send_possible = id == MACH_NOTIFY_SEND_POSSIBLE;
		request->armed = request->send_possible && sync;
		if (from_rpc) {
			request->notification->notification_destination = *rpc_notifyp;
			*rpc_notifyp = NULL;
		}
	}

	mutex_lock(&ipc->lock);
	result = KERN_INVALID_TASK;
	if (!from_rpc && !ipc->task_refs)
		goto unlock;
	watched = macho_port_find(ipc, name);
	result = KERN_INVALID_NAME;
	if (!watched)
		goto unlock;
	if (!request && !watched->request) {
		result = (!from_rpc && put_user(0, previousp)) ?
			 KERN_INVALID_ADDRESS : KERN_SUCCESS;
		goto unlock;
	}
	result = KERN_INVALID_RIGHT;
	endpoint = watched->endpoint;
	/* Both name requests track death. An unarmed SEND_POSSIBLE on a
	 * kernel right must stay registered until the object goes away.
	 */
	if (!endpoint && watched->refs)
		endpoint = watched->task_lifetime;
	if (!endpoint || endpoint->port_set || (endpoint->forward_service && watched->send_once) ||
	    endpoint->reply_port || watched->special_reply || watched->timer)
		goto unlock;

	if (!from_rpc && request) {
		notify = macho_port_find(ipc, notify_name);
		result = KERN_INVALID_NAME;
		if (!notify)
			goto unlock;
		result = KERN_INVALID_RIGHT;
		if (!notify->endpoint || notify->endpoint->port_set ||
		    notify->endpoint->reply_port || notify->endpoint->forward_service ||
		    notify->special_reply || notify->timer ||
		    (move_once ? notify == watched || !notify->send_once || !notify->refs :
				 !notify->receive) || READ_ONCE(notify->endpoint->dead))
			goto unlock;
		request->notification->notification_destination = macho_endpoint_get(notify->endpoint);
		atomic_inc(&notify->endpoint->send_once_holders);
	}

	mutex_lock(&endpoint->lock);
	mutex_lock(&endpoint->notify_lock);
	if (endpoint->dead && request) {
		result = KERN_INVALID_ARGUMENT;
		if (!request->send_possible && !sync)
			goto unlock_endpoint;
		result = KERN_INVALID_ADDRESS;
		if (!from_rpc && put_user(0, previousp))
			goto unlock_endpoint;
		if (watched->refs < U16_MAX)
			macho_entry_set_refs(watched, watched->refs + 1);
		ready = macho_notification_take(request, MACH_NOTIFY_DEAD_NAME);
		kfree(request);
		request = NULL;
		result = KERN_SUCCESS;
		goto unlock_endpoint;
	}
	if (watched->request && watched->request->notification && !endpoint->dead) {
		struct macho_endpoint *destination =
			watched->request->notification->notification_destination;

		if (from_rpc) {
			if (READ_ONCE(destination->dead)) {
				*previous_dead = true;
			} else {
				*previous_out = macho_endpoint_get(destination);
				atomic_inc(&destination->send_once_holders);
			}
		} else {
			previous = READ_ONCE(destination->dead) ? U32_MAX :
				macho_endpoint_name_locked(ipc, destination, false, true);
			if (!previous) {
				result = KERN_RESOURCE_SHORTAGE;
				goto unlock_endpoint;
			}
		}
	}
	if (!from_rpc && put_user(previous, previousp)) {
		result = KERN_INVALID_ADDRESS;
		goto unlock_endpoint;
	}
	/* Endpoint death, rather than cancellation, owns any pending dead-name
	 * delivery once the receive right has been destroyed.
	 */
	if (!endpoint->dead) {
		old = watched->request;
		if (old)
			list_del_init(&old->link);
		watched->request = request;
		if (request) {
			if (request->armed && (watched->send_once || !watched->endpoint ||
			    endpoint->slots_used < endpoint->qlimit))
				ready = macho_notification_take(request, MACH_NOTIFY_SEND_POSSIBLE);
			else
				list_add_tail(&request->link, &endpoint->notifications);
			request = NULL;
		}
	}
	result = KERN_SUCCESS;
unlock_endpoint:
	mutex_unlock(&endpoint->notify_lock);
	mutex_unlock(&endpoint->lock);
	if (!from_rpc) {
		if (result && previous && previous != U32_MAX)
			macho_port_remove(ipc, macho_port_find(ipc, previous), previous);
		if (!result && notify && move_once)
			macho_port_remove(ipc, notify, notify_name);
	}
unlock:
	mutex_unlock(&ipc->lock);
	if (old) {
		if (old->notification)
			macho_msg_release(old->notification);
		kfree(old);
	}
	if (request) {
		macho_msg_release(request->notification);
		kfree(request);
	}
	if (ready)
		macho_notification_deliver(ready);
	return result;
}

static int macho_request_notification(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	u64 slot, pointer;
	bool move_once = regs->r9 == MACH_MSG_TYPE_PORT_SEND_ONCE;

	if (regs->di != MACH_TASK_SELF_NAME ||
	    (!move_once && regs->r9 != MACH_MSG_TYPE_MAKE_SEND_ONCE))
		return MACH_SEND_INVALID_DEST;
	if (check_add_overflow(regs->sp, 8UL, &slot) || get_user(pointer, (u64 __user *)slot))
		return KERN_INVALID_ADDRESS;
	switch (regs->dx) {
	case MACH_NOTIFY_NO_SENDERS:
	case MACH_NOTIFY_PORT_DESTROYED:
		if (move_once)
			return MACH_SEND_INVALID_DEST;
		if (regs->dx == MACH_NOTIFY_NO_SENDERS)
			return macho_request_no_senders(ipc, false, regs->si, regs->r10,
							regs->r8, NULL,
							u64_to_user_ptr(pointer),
							NULL, NULL);
		return macho_request_port_destroyed(ipc, false, regs->si, regs->r10,
						    regs->r8, NULL, 0,
						    u64_to_user_ptr(pointer));
	case MACH_NOTIFY_DEAD_NAME:
	case MACH_NOTIFY_SEND_POSSIBLE:
		return macho_request_name_notification(ipc, false, regs->si, regs->dx,
						       regs->r10, regs->r8, move_once,
						       NULL, u64_to_user_ptr(pointer),
						       NULL, NULL);
	default:
		return KERN_INVALID_ARGUMENT;
	}
}

/*
 * A backup destination can itself be in transit. Its carrier pins the next
 * endpoint, and every receive transfer installs a link even without a QoS
 * donation. Check and link under the same lock, before changing any counts.
 */
static bool macho_receive_cycle(struct macho_endpoint *dest, const struct macho_msg *msg)
{
	lockdep_assert_held(&macho_watch_lock);
	for (; dest; dest = dest->importance_destination) {
		for (u32 i = 0; i < msg->inline_count; i++) {
			const struct macho_inline_right *right = &msg->inline_ports[i];

			if (right->disposition == MACH_MSG_TYPE_PORT_RECEIVE &&
			    right->endpoint == dest)
				return true;
		}
	}
	return false;
}

static bool macho_importance_enqueue(struct macho_endpoint *endpoint, struct macho_msg *msg)
{
	unsigned int donations = msg->importance_donation;
	unsigned int retained = 0;

	if (!donations && !msg->move_receive)
		return true;

	guard(mutex)(&macho_watch_lock);
	if (msg->move_receive) {
		if (endpoint->receive_in_transit && macho_receive_cycle(endpoint, msg))
			return false;
		for (u32 i = 0; i < msg->inline_count; i++) {
			const struct macho_inline_right *right = &msg->inline_ports[i];
			struct macho_endpoint *moved = right->endpoint;

			if (!moved || right->disposition != MACH_MSG_TYPE_PORT_RECEIVE)
				continue;
			moved->importance_destination = endpoint;
			donations += moved->boost_count;
			/* The same task can watch both ends of the transfer. */
			if (moved->importance_watch == endpoint->importance_watch)
				retained += moved->boost_count;
			else
				macho_watch_assertions_delta(moved->importance_watch,
							     -(s64)moved->boost_count);
			moved->importance_watch = NULL;
		}
	}
	endpoint->boost_count += donations;
	macho_watch_assertions_delta(endpoint->importance_watch, donations - retained);
	macho_importance_delta(endpoint->importance_destination, donations);
	return true;
}

/*
 * An RPC receiver may finish its wait and reuse the reply port on another
 * CPU before the sender returns from the scheduler. For a lone interruptible
 * wait_event reader, detach under the queue lock and wake after unlocking.
 * A timeout may end the wait concurrently, so pin the task and never access
 * the stack entry after unlink. macho_endpoint_take() is the only plain
 * wait_event user of this queue and always sleeps interruptibly. All other
 * readers (kevents, workloops, exceptions) use their own callbacks.
 */
static void macho_wake_readable(struct macho_endpoint *ep, bool sync)
{
	wait_queue_head_t *head = &ep->readable;
	wait_queue_entry_t *wait;
	unsigned long flags;

	/*
	 * Pair wq_has_sleeper()'s smp_mb() with wait_event / add_wait_queue
	 * on ep->readable so uncontended buffered sends avoid head->lock.
	 */
	if (!wq_has_sleeper(head))
		return;

	spin_lock_irqsave(&head->lock, flags);
	if (list_is_singular(&head->head)) {
		wait = list_first_entry(&head->head, wait_queue_entry_t, entry);
		if (wait->func == autoremove_wake_function && !wait->flags) {
			struct task_struct *task = get_task_struct(wait->private);

			list_del_init_careful(&wait->entry);
			/* As in raw_spin_unlock_wake(), don't defer a detached wake. */
			preempt_disable();
			spin_unlock_irqrestore(&head->lock, flags);
			macho_sched_wake_interruptible(task, sync);
			preempt_enable();
			put_task_struct(task);
			return;
		}
	}
	{
		bool woke = waitqueue_active(head);

		if (woke) {
			if (sync)
				__wake_up_locked_sync_key(head, TASK_INTERRUPTIBLE, NULL);
			else
				__wake_up_locked(head, TASK_INTERRUPTIBLE, 1);
		}
		spin_unlock_irqrestore(&head->lock, flags);
		if (woke)
			macho_sched_note_interactive_sync(current, NULL);
	}
}

/* The sender has accounted for this slot before making the message readable. */
static bool macho_endpoint_append_locked(struct macho_endpoint *endpoint, struct macho_msg *msg,
					 struct macho_watch_wait *wait)
{
	lockdep_assert_held(&endpoint->lock);
	if (!macho_importance_enqueue(endpoint, msg))
		return false;
	list_add_tail(&msg->list, &endpoint->messages);
	endpoint->queued++;
	endpoint->generation++;
	macho_watch_begin(endpoint, wait);
	macho_member_wake_sets(endpoint);
	return true;
}

int macho_endpoint_enqueue(struct macho_endpoint *endpoint, struct macho_msg *msg,
				  bool bypass_qlimit, struct macho_watch_wait *wait)
{
	int result = KERN_SUCCESS;

	mutex_lock(&endpoint->lock);
	if (endpoint->dead || endpoint->fileport)
		result = MACH_SEND_INVALID_DEST;
	else if (msg->hid_owner && (endpoint->receive_in_transit || endpoint->service))
		result = MACH_SEND_INVALID_REPLY;
	else if (endpoint->receive_in_transit && msg->move_receive &&
		 !msg->port_destroyed_notification)
		result = MACH_SEND_INVALID_RIGHT;
	else if (endpoint->slots_used >= MACH_QUEUE_LIMIT_KERNEL)
		result = MACH_SEND_NO_BUFFER;
	else if (!bypass_qlimit && !msg->notification_destination &&
		 endpoint->slots_used >= endpoint->qlimit)
		result = MACH_SEND_TIMED_OUT;
	else {
		WRITE_ONCE(endpoint->slots_used, endpoint->slots_used + 1);
		if (!macho_endpoint_append_locked(endpoint, msg, wait)) {
			WRITE_ONCE(endpoint->slots_used, endpoint->slots_used - 1);
			result = MACH_SEND_INVALID_RIGHT;
		}
	}
	mutex_unlock(&endpoint->lock);
	if (!result)
		macho_wake_readable(endpoint, false);
	return result;
}

static void macho_timer_enqueue_expiry(struct macho_endpoint *endpoint)
{
	struct macho_msg_header *header;
	struct macho_msg *msg;
	unsigned int size = sizeof(*header) + 3 * sizeof(u64);

	msg = macho_msg_alloc_kernel(size);
	if (!msg)
		return;

	/* The expiry is a kernel notification with no reply right. */
	header = (void *)msg->data;
	header->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	header->size = size;
	macho_publish_raw_time(ktime_get_raw_ns());
	if (macho_endpoint_enqueue(endpoint, msg, false, NULL))
		macho_msg_free(msg);
}

static void macho_timer_deliver(struct work_struct *delivery)
{
	struct macho_timer *timer = container_of(delivery, struct macho_timer, delivery);

	macho_timer_enqueue_expiry(timer->endpoint);
	atomic_set_release(&timer->work_active, 0);
}

static enum hrtimer_restart macho_timer_fire(struct hrtimer *clock)
{
	struct macho_timer *timer = container_of(clock, struct macho_timer, clock);
	u64 now = ktime_get_raw_ns();

	/* mach_absolute_time is based on raw monotonic time. */
	if (timer->deadline > now) {
		hrtimer_forward_now(clock, min_t(u64, timer->deadline - now, KTIME_MAX));
		return HRTIMER_RESTART;
	}
	atomic_set_release(&timer->work_active, 1);
	if (!queue_work(system_highpri_wq, &timer->delivery))
		atomic_set_release(&timer->work_active, 0);
	return HRTIMER_NORESTART;
}

static u32 macho_timer_create(struct macho_ipc *ipc)
{
	struct macho_ipc_port *port;
	struct macho_timer *timer;
	int name;

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return 0;
	timer = kzalloc_obj(*timer, GFP_KERNEL_ACCOUNT);
	if (!timer)
		goto free_port;
	port->endpoint = macho_endpoint_alloc();
	if (!port->endpoint)
		goto free_timer;

	port->endpoint->qlimit = 1;
	port->endpoint->timer_port = true;
	port->receive = true;
	port->timer = timer;
	timer->endpoint = port->endpoint;
	INIT_WORK(&timer->delivery, macho_timer_deliver);
	hrtimer_setup(&timer->clock, macho_timer_fire, CLOCK_MONOTONIC, HRTIMER_MODE_REL);

	mutex_lock(&ipc->lock);
	name = macho_port_alloc(ipc, port, true);
	mutex_unlock(&ipc->lock);
	if (name > 0)
		return name;

	macho_endpoint_put(port->endpoint);
free_timer:
	kfree(timer);
free_port:
	kfree(port);
	return 0;
}

static int macho_timer_control(struct macho_ipc *ipc, u32 name, long nr, u64 value)
{
	struct macho_endpoint *deliver_now = NULL;
	struct macho_ipc_port *port;
	struct macho_timer *timer;
	u64 deadline = 0, now;
	int result = KERN_SUCCESS;

	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || !port->receive) {
		result = KERN_INVALID_NAME;
		goto out;
	}
	timer = port->timer;
	if (!timer) {
		result = KERN_INVALID_ARGUMENT;
		goto out;
	}
	if (nr == MACH_TRAP_TIMER_DESTROY) {
		macho_endpoint_unlink(ipc, port->endpoint);
		macho_endpoint_kill(port->endpoint);
		macho_port_remove(ipc, port, name);
		goto out;
	}
	if (hrtimer_cancel(&timer->clock))
		deadline = timer->deadline;
	/* Preserve a notification which has already fired. */
	if (unlikely(atomic_read_acquire(&timer->work_active)))
		flush_work(&timer->delivery);
	if (nr == MACH_TRAP_TIMER_ARM) {
		now = ktime_get_raw_ns();
		timer->deadline = value;
		if (value <= now) {
			deliver_now = macho_endpoint_get(timer->endpoint);
		} else {
			hrtimer_start(&timer->clock,
				      min_t(u64, value - now, KTIME_MAX),
				      HRTIMER_MODE_REL);
		}
	}
out:
	mutex_unlock(&ipc->lock);
	if (deliver_now) {
		macho_timer_enqueue_expiry(deliver_now);
		macho_endpoint_put(deliver_now);
	}
	if (!result && nr == MACH_TRAP_TIMER_CANCEL && value &&
	    put_user(deadline, (u64 __user *)value))
		result = KERN_INVALID_ADDRESS;
	return result;
}

int macho_rpc_publish(const struct macho_rpc *rpc, struct macho_msg *msg)
{
	struct macho_endpoint *reply = *rpc->reply;

	if (reply) {
		*rpc->reply = NULL;
		msg->destination_once = true;
		msg->destination_right = reply;
		if (!macho_endpoint_enqueue(reply, msg, true, NULL))
			return KERN_SUCCESS;
	}
	/* The request was accepted even if the kernel reply could not be delivered. */
	macho_msg_free(msg);
	return KERN_SUCCESS;
}


/*
 * A service may have ordinary receive rights or connection handshakes queued
 * before or during check-in and backup. Ordinary receivers cannot move with
 * nested receive rights and forward queues cannot accept them. Neither can
 * acquire new children through user sends while in transit. Service receivers
 * are not leaves and must not be nested here.
 */
static bool macho_service_holds_leaf_receivers(const struct macho_endpoint *service,
					       const struct macho_msg *msg)
{
	if (!service->service)
		return false;
	for (u32 i = 0; i < msg->inline_count; i++) {
		const struct macho_inline_right *right = &msg->inline_ports[i];

		if (right->disposition != MACH_MSG_TYPE_PORT_RECEIVE)
			continue;
		if (!right->endpoint || right->endpoint->service)
			return false;
		if (right->endpoint->forward_service &&
		    right->endpoint->forward_service != service->service)
			return false;
	}
	return true;
}

static bool macho_receive_move_begin(struct macho_endpoint *endpoint)
{
	struct macho_msg *msg;
	bool movable = false;

	mutex_lock(&endpoint->lock);
	if (endpoint->immovable_receive || endpoint->claimed || endpoint->dead ||
	    endpoint->receive_in_transit ||
	    endpoint->receiving || endpoint->pending_receive_transfers)
		goto out;
	list_for_each_entry(msg, &endpoint->messages, list)
		if (msg->hid_owner ||
		    (msg->move_receive && !macho_service_holds_leaf_receivers(endpoint, msg)))
			goto out;

	endpoint->receive_in_transit = true;
	movable = true;
out:
	mutex_unlock(&endpoint->lock);
	return movable;
}

static void macho_receive_move_end(struct macho_endpoint *endpoint, bool moved)
{
	mutex_lock(&endpoint->lock);
	if (moved) {
		macho_watch_unbind(endpoint);
		macho_importance_detach(endpoint);
		endpoint->sequence = 0;
		endpoint->temporary_owner = false;
		endpoint->sync_linked = false;
		endpoint->sync_ipc_note = NULL;
		if (endpoint->connection_move_once)
			endpoint->immovable_receive = true;
	}
	endpoint->receive_in_transit = false;
	mutex_unlock(&endpoint->lock);
}

static u8 *macho_descriptors(struct macho_msg *msg)
{
	struct macho_inline_port_body *body = (void *)msg->data;

	return (u8 *)body->descriptors;
}

/* The type counts and wire bounds are established by macho_prepare_descriptors. */
static struct macho_port_descriptor *macho_advance_descriptor(u8 **next)
{
	struct macho_port_descriptor *descriptor = (void *)*next;

	*next += descriptor->type == MACH_MSG_PORT_DESCRIPTOR ?
		sizeof(*descriptor) : sizeof(struct macho_ool_data_descriptor);
	return descriptor;
}

static void *macho_next_descriptor(u8 **next, u8 type)
{
	struct macho_port_descriptor *descriptor;

	do {
		descriptor = macho_advance_descriptor(next);
	} while (descriptor->type != type);

	return descriptor;
}

static bool macho_move_ref_saturates(const struct macho_ipc_port *port)
{
	return port->endpoint || port->thread_object || macho_io_registry_port(port->kind);
}

static bool macho_send_ref_available(const struct macho_ipc_port *port, u32 moved)
{
	return port && (moved < port->refs ||
			(port->refs == U16_MAX &&
			 macho_move_ref_saturates(port)));
}

/* Capture without changing the namespace, but apply earlier moves to its budget. */
static bool macho_msg_send_ref_available(const struct macho_ipc_port *entry,
					 const struct macho_msg *msg, u32 inline_copied,
					 u32 ool_copied, u32 name, u32 header_moves)
{
	u32 moved = header_moves;

	for (u32 i = 0; i < inline_copied; i++)
		if (msg->inline_ports[i].source == name &&
		    msg->inline_ports[i].disposition == MACH_MSG_TYPE_PORT_SEND)
			moved++;
	for (u32 i = 0; i < ool_copied; i++)
		if (msg->ool_ports[i].name == name && msg->ool_ports[i].move_send)
			moved++;
	return macho_send_ref_available(entry, moved);
}

/* A captured receive move does not clear the source entry until commit. */
static bool macho_msg_receive_available(const struct macho_ipc_port *entry,
					const struct macho_msg *msg, u32 inline_copied)
{
	if (!entry->receive)
		return false;
	if (msg->move_receive)
		for (u32 i = 0; i < inline_copied; i++)
			if (msg->inline_ports[i].endpoint == entry->endpoint &&
			    msg->inline_ports[i].disposition == MACH_MSG_TYPE_PORT_RECEIVE)
				return false;
	return true;
}

static int macho_capture_inline_port(struct macho_ipc *ipc, struct macho_msg *msg,
				     struct macho_port_descriptor *desc,
				     const struct macho_ipc_port *destination, u32 remote,
				     const struct macho_ipc_port *reply_port, u32 local,
				     u32 inline_copied, u32 ool_copied)
{
	struct macho_inline_right *right = &msg->inline_ports[inline_copied];
	bool destination_once = macho_destination_send_once(remote);
	bool destination_moved = remote == MACH_MSG_TYPE_PORT_SEND;
	bool reply_moved = local == MACH_MSG_TYPE_PORT_SEND;
	struct macho_ipc_port *entry;
	struct pid *task;
	u32 name = desc->name;
	u8 disposition = desc->disposition;

	lockdep_assert_held(&ipc->lock);
	right->disposition = disposition;
	right->source = name;
	desc->name = 0;
	desc->pad = 0;
	desc->pad2 = 0;
	switch (disposition) {
	case MACH_MSG_TYPE_PORT_RECEIVE:
		break;
	case MACH_MSG_TYPE_MAKE_SEND:
	case MACH_MSG_TYPE_PORT_SEND:
	case MACH_MSG_TYPE_COPY_SEND:
		desc->disposition = MACH_MSG_TYPE_PORT_SEND;
		break;
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
	case MACH_MSG_TYPE_PORT_SEND_ONCE:
		desc->disposition = MACH_MSG_TYPE_PORT_SEND_ONCE;
		break;
	default:
		if (name)
			return MACH_SEND_INVALID_RIGHT;
		desc->disposition = 0;
		break;
	}
	/* NULL and DEAD are inline values without rights to look up. */
	if (!name || name == U32_MAX)
		return KERN_SUCCESS;

	entry = macho_port_find(ipc, name);
	if (entry && (disposition == MACH_MSG_TYPE_PORT_SEND ||
		      disposition == MACH_MSG_TYPE_COPY_SEND) &&
	    !macho_msg_send_ref_available(entry, msg, inline_copied, ool_copied, name,
					 (entry == destination && destination_moved) +
					 (entry == reply_port && reply_moved)))
		return MACH_SEND_INVALID_RIGHT;
	if (entry && macho_thread_kind(entry->kind)) {
		if ((disposition != MACH_MSG_TYPE_COPY_SEND &&
		     disposition != MACH_MSG_TYPE_PORT_SEND) ||
		    !macho_thread_right_capture(entry, &right->thread))
			return MACH_SEND_INVALID_RIGHT;
		return KERN_SUCCESS;
	}
	if (entry && entry->kind == MACHO_PORT_AUDIT_SESSION) {
		if (!entry->audit_session || (disposition != MACH_MSG_TYPE_COPY_SEND &&
					      disposition != MACH_MSG_TYPE_PORT_SEND))
			return MACH_SEND_INVALID_RIGHT;
		right->object_kind = MACHO_PORT_AUDIT_SESSION;
		right->audit_session = macho_audit_session_get(entry->audit_session);
		return KERN_SUCCESS;
	}
	if (name == MACH_TASK_SELF_NAME ||
	    (entry && (macho_port_kind_is_task(entry->kind) ||
		       entry->kind == MACHO_PORT_TASK_IDENTITY_TOKEN))) {
		if (disposition != MACH_MSG_TYPE_COPY_SEND &&
		    disposition != MACH_MSG_TYPE_PORT_SEND)
			return MACH_SEND_INVALID_RIGHT;
		if (!entry && (disposition == MACH_MSG_TYPE_PORT_SEND ||
			       disposition == MACH_MSG_TYPE_COPY_SEND)) {
			u32 moved = 0;

			for (u32 i = 0; i < inline_copied; i++)
				if (msg->inline_ports[i].source == name &&
				    msg->inline_ports[i].disposition == MACH_MSG_TYPE_PORT_SEND)
					moved++;
			if (ipc->task_refs != U16_MAX && moved >= ipc->task_refs)
				return MACH_SEND_INVALID_RIGHT;
		}
		task = entry ? (entry->refs ? entry->target_task : NULL) :
			       (ipc->task_refs ? msg->sender_pid : NULL);
		if (!task)
			return MACH_SEND_INVALID_RIGHT;
		right->task_lifetime = entry ? macho_endpoint_get(entry->task_lifetime) :
				       macho_task_lifetime_get(ipc);
		if (!right->task_lifetime)
			return MACH_SEND_NO_BUFFER;
		right->task = get_pid(task);
		right->task_kind = entry ? entry->kind : MACHO_PORT_TASK;
		if (entry) {
			right->generation = entry->task_name;
		} else {
			right->generation.pidversion = ipc->pidversion;
			right->generation.exec_id =
				READ_ONCE(current->group_leader->self_exec_id);
		}
		return KERN_SUCCESS;
	}
	if (entry && (entry->kind == MACHO_PORT_IO_SERVICE ||
		      macho_io_registry_port(entry->kind))) {
		if (entry->send_once ||
		    (entry->kind == MACHO_PORT_IO_SERVICE && !entry->io_service) ||
		    (disposition != MACH_MSG_TYPE_COPY_SEND &&
		     disposition != MACH_MSG_TYPE_PORT_SEND))
			return MACH_SEND_INVALID_RIGHT;
		right->object_kind = entry->kind;
		if (entry->kind == MACHO_PORT_IO_SERVICE) {
			/* Keep the real registry object alive across sender teardown. */
			right->registry_service = entry->io_service;
			macho_io_service_get(right->registry_service);
		} else {
			/* Legacy stateless builtins retain their kind/cookie identity. */
			right->registry_cookie = entry->fb_cookie;
		}
		return KERN_SUCCESS;
	}
	if (!entry || !entry->endpoint || entry->timer ||
	    entry->special_reply || entry->endpoint->reply_port)
		return MACH_SEND_INVALID_RIGHT;
	if (entry->send_once != (disposition == MACH_MSG_TYPE_PORT_SEND_ONCE))
		return MACH_SEND_INVALID_RIGHT;

	switch (disposition) {
	case MACH_MSG_TYPE_PORT_RECEIVE: {
		const struct macho_service_identity *forward;

		/*
		 * Keep forward queues free of nested receive rights until
		 * in-transit receive rights support a general cycle check.
		 */
		if (destination->endpoint->forward_service)
			return MACH_SEND_INVALID_RIGHT;
		forward = entry->endpoint->forward_service;
		if (forward && (destination_once ||
				destination->endpoint->service != forward))
			return MACH_SEND_INVALID_RIGHT;
		/* Ordinary non-strict guards are removed when the move commits.
		 * Strict guards retain the existing connection-only support.
		 */
		if (!entry->receive ||
		    (entry->guarded && entry->strict_guard &&
		     !entry->endpoint->connection_move_once) ||
		    (entry->endpoint->service && (!entry->service_handoff ||
		     !destination_once)) ||
		    entry->endpoint == destination->endpoint || entry->endpoint == msg->reply_endpoint ||
		    !macho_receive_move_begin(entry->endpoint))
			return MACH_SEND_INVALID_RIGHT;
		right->endpoint = macho_endpoint_get(entry->endpoint);
		msg->move_receive = true;
		return KERN_SUCCESS;
	}
	case MACH_MSG_TYPE_PORT_SEND:
	case MACH_MSG_TYPE_COPY_SEND:
		if (entry->endpoint->immovable_send)
			return MACH_SEND_INVALID_RIGHT;
		break;
	case MACH_MSG_TYPE_MAKE_SEND:
		if (!macho_msg_receive_available(entry, msg, inline_copied))
			return MACH_SEND_INVALID_RIGHT;
		/* Copyin makes the right even if a later descriptor fails. */
		right->endpoint = macho_make_send_hold(entry->endpoint);
		return KERN_SUCCESS;
	case MACH_MSG_TYPE_PORT_SEND_ONCE:
		if (!entry->refs || entry == destination ||
		    (entry == reply_port && local == MACH_MSG_TYPE_PORT_SEND_ONCE))
			return MACH_SEND_INVALID_RIGHT;
		for (u32 j = 0; j < inline_copied; j++)
			if (msg->inline_ports[j].source == name &&
			    msg->inline_ports[j].disposition == MACH_MSG_TYPE_PORT_SEND_ONCE)
				return MACH_SEND_INVALID_RIGHT;
		break;
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
		if (!macho_msg_receive_available(entry, msg, inline_copied))
			return MACH_SEND_INVALID_RIGHT;
		break;
	default:
		return MACH_SEND_INVALID_RIGHT;
	}
	if (macho_inline_is_send_once(right)) {
		atomic_inc(&entry->endpoint->send_once_holders);
		right->endpoint = macho_endpoint_get(entry->endpoint);
	} else {
		right->endpoint = macho_send_hold(entry->endpoint);
	}
	return KERN_SUCCESS;
}

static void macho_commit_move_send(struct macho_ipc_port *port)
{
	/* Moving one send right also leaves a saturated reference count pegged. */
	if (macho_move_ref_saturates(port))
		macho_send_ref_delta(port, -1);
	else
		macho_entry_set_refs(port, port->refs - 1);
}

int macho_exception_port_copyin(struct macho_ipc *ipc,
				const struct macho_port_descriptor *desc,
				struct macho_exception_action *action)
{
	bool make = desc->disposition == MACH_MSG_TYPE_MAKE_SEND;
	bool move = desc->disposition == MACH_MSG_TYPE_PORT_SEND;
	struct macho_ipc_port *port;
	struct macho_endpoint *endpoint;

	if (!make && !move && desc->disposition != MACH_MSG_TYPE_COPY_SEND)
		return MACH_SEND_INVALID_RIGHT;
	if (!desc->name || desc->name == U32_MAX) {
		action->dead = desc->name == U32_MAX;
		return KERN_SUCCESS;
	}

	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, desc->name);
	if (!port || !port->endpoint || port->send_once ||
	    (make ? !port->receive : !port->refs))
		return MACH_SEND_INVALID_RIGHT;
	endpoint = port->endpoint;
	if (READ_ONCE(endpoint->dead) || endpoint->port_set || endpoint->fileport ||
	    endpoint->timer_port || endpoint->reply_port || endpoint->special_reply ||
	    endpoint->work_interval || endpoint->immovable_send)
		return MACH_SEND_INVALID_RIGHT;

	action->port = make ? macho_make_send_hold(endpoint) : macho_send_hold(endpoint);
	if (move) {
		macho_commit_move_send(port);
		if (!port->refs && !port->receive)
			macho_port_remove(ipc, port, port->name);
	}
	return KERN_SUCCESS;
}

static void macho_finish_inline_send(struct macho_ipc *ipc, struct macho_msg *msg, bool commit)
{
	for (u32 i = 0; i < msg->inline_count; i++) {
		struct macho_inline_right *right = &msg->inline_ports[i];
		struct macho_ipc_port *entry;

		if (!right->endpoint && !right->task && !right->object_kind && !right->thread.object)
			continue;
		if (!commit) {
			if (right->disposition == MACH_MSG_TYPE_PORT_RECEIVE)
				macho_receive_move_end(right->endpoint, false);
			continue;
		}
		if (macho_inline_is_send_once(right))
			right->committed = true;
		if (right->disposition != MACH_MSG_TYPE_PORT_RECEIVE &&
		    right->disposition != MACH_MSG_TYPE_PORT_SEND &&
		    right->disposition != MACH_MSG_TYPE_PORT_SEND_ONCE)
			continue;

		entry = macho_port_find(ipc, right->source);
		if (!entry) {
			if (right->source == MACH_TASK_SELF_NAME &&
			    right->disposition == MACH_MSG_TYPE_PORT_SEND &&
			    ipc->task_refs && ipc->task_refs < U16_MAX)
				ipc->task_refs--;
			continue;
		}
		if (right->disposition == MACH_MSG_TYPE_PORT_RECEIVE) {
			scoped_guard(mutex, &right->endpoint->send_lock)
				atomic_set(&right->endpoint->make_send_count, 0);
			macho_clear_receiver(entry);
			macho_endpoint_unlink(ipc, entry->endpoint);
			wake_up_interruptible(&entry->endpoint->readable);
		} else if (right->disposition == MACH_MSG_TYPE_PORT_SEND) {
			macho_commit_move_send(entry);
		} else {
			macho_entry_set_refs(entry, entry->refs - 1);
		}
		if (!entry->refs && !entry->receive)
			macho_port_remove(ipc, entry, right->source);
	}

	if (!commit)
		msg->move_receive = false;
}

/* Copy and remove the same sender mapping, even when another thread remaps
 * the address. Fault the bytes in before taking the exclusive mmap lock.
 */
int macho_take_ool_bytes(u8 *data, const struct macho_ool_data_descriptor *d)
{
	const void __user *source = u64_to_user_ptr(d->address);
	unsigned long start = d->address & PAGE_MASK;
	struct mm_struct *mm = current->mm;
	int result = MACH_SEND_INVALID_MEMORY;
	LIST_HEAD(uf);

	if (fault_in_readable(source, d->size))
		return result;
	if (mmap_write_lock_killable(mm))
		return MACH_SEND_INTERRUPTED;
	if (!copy_from_user_nofault(data, source, d->size)) {
		size_t span = offset_in_page(d->address) + d->size;

		if (!do_munmap(mm, start, span, &uf))
			result = KERN_SUCCESS;
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	return result;
}

static int macho_capture_ool_data(struct macho_msg *msg, size_t total)
{
	u8 *next = macho_descriptors(msg);
	size_t offset = 0;

	if (!total)
		return KERN_SUCCESS;
	msg->ool_data = kvmalloc(total, GFP_KERNEL_ACCOUNT);
	if (!msg->ool_data)
		return MACH_SEND_NO_BUFFER;

	for (u32 i = 0; i < msg->ool_data_count; i++) {
		const struct macho_ool_data_descriptor *d =
			macho_next_descriptor(&next, MACH_MSG_OOL_DESCRIPTOR);

		if (!d->size)
			continue;
		if (d->deallocate) {
			int result = macho_take_ool_bytes(msg->ool_data + offset, d);

			if (result)
				return result;
		} else if (copy_from_user(msg->ool_data + offset, u64_to_user_ptr(d->address),
					  d->size)) {
			return MACH_SEND_INVALID_MEMORY;
		}
		offset += d->size;
	}
	return KERN_SUCCESS;
}

struct macho_ool_port_unmap {
	unsigned long address, length;
};

/* Validate all wire lengths before searching the descriptor list by type. */
static noinline int macho_prepare_descriptors(struct macho_msg *msg,
					      struct macho_ool_port_unmap **unmaps)
{
	const struct macho_inline_port_body *body = (void *)msg->data;
	u32 inline_count = 0, data_count = 0, port_count = 0, rights_count = 0;
	bool unmap_ports = false, ool_too_large = false;
	const u8 *next = macho_descriptors(msg);
	u8 *cursor;
	size_t remaining, ool_bytes = 0;
	u32 copied = 0;

	remaining = msg->size - sizeof(*body);
	for (u32 i = 0; i < body->count; i++) {
		const struct macho_port_descriptor *port = (const void *)next;
		const struct macho_ool_data_descriptor *data = (const void *)next;
		const struct macho_ool_ports_descriptor *ports = (const void *)next;
		size_t length;

		if (remaining < sizeof(*port))
			return MACH_SEND_INVALID_HEADER;
		switch (port->type) {
		case MACH_MSG_PORT_DESCRIPTOR:
			if (inline_count == MACH_INLINE_PORT_LIMIT)
				return MACH_SEND_INVALID_HEADER;
			inline_count++;
			length = sizeof(*port);
			break;
		case MACH_MSG_OOL_DESCRIPTOR:
			if (remaining < sizeof(*data) || data_count == MACH_OOL_DATA_DESCRIPTOR_LIMIT ||
			    data->copy > MACH_MSG_VIRTUAL_COPY || data->deallocate > 1)
				return MACH_SEND_INVALID_HEADER;
			if (data->size > MACH_OOL_DATA_LIMIT - ool_bytes)
				ool_too_large = true;
			else
				ool_bytes += data->size;
			data_count++;
			length = sizeof(*data);
			break;
		case MACH_MSG_OOL_PORTS_DESCRIPTOR:
			if (remaining < sizeof(*ports) || ports->deallocate > 1 ||
			    ports->copy > MACH_MSG_VIRTUAL_COPY ||
			    (ports->disposition != MACH_MSG_TYPE_MAKE_SEND &&
			     ports->disposition != MACH_MSG_TYPE_PORT_SEND &&
			     ports->disposition != MACH_MSG_TYPE_COPY_SEND))
				return MACH_SEND_INVALID_HEADER;
			if (ports->count > MACH_OOL_PORT_LIMIT - rights_count)
				return MACH_SEND_TOO_LARGE;
			rights_count += ports->count;
			port_count++;
			unmap_ports |= ports->deallocate && ports->count;
			length = sizeof(*ports);
			break;
		default:
			return MACH_SEND_INVALID_HEADER;
		}
		next += length;
		remaining -= length;
	}
	if (ool_too_large)
		return MACH_SEND_TOO_LARGE;
	if (inline_count) {
		if (inline_count <= msg->inline_ports_cap) {
			unsigned int words = DIV_ROUND_UP(msg->size +
							  sizeof(struct macho_av_trailer),
							  sizeof(u32));

			msg->inline_ports = (void *)((u8 *)msg + macho_msg_ports_offset(words));
			memset(msg->inline_ports, 0, inline_count * sizeof(*msg->inline_ports));
			msg->inline_ports_embedded = true;
		} else {
			msg->inline_ports = kcalloc(inline_count, sizeof(*msg->inline_ports),
						    GFP_KERNEL_ACCOUNT);
			if (!msg->inline_ports)
				return MACH_SEND_NO_BUFFER;
		}
		msg->inline_count = inline_count;
	}
	if (rights_count) {
		msg->ool_ports = kcalloc(rights_count, sizeof(*msg->ool_ports), GFP_KERNEL_ACCOUNT);
		if (!msg->ool_ports)
			return MACH_SEND_NO_BUFFER;
		msg->ool_count = rights_count;
	}
	if (unmap_ports) {
		*unmaps = kvcalloc(port_count, sizeof(**unmaps), GFP_KERNEL_ACCOUNT);
		if (!*unmaps)
			return MACH_SEND_NO_BUFFER;
	}
	msg->ool_data_count = data_count;
	msg->ool_port_count = port_count;

	/* Snapshot array names and OOL data before taking IPC locks. */
	cursor = macho_descriptors(msg);
	for (u32 i = 0; i < port_count; i++) {
		struct macho_ool_ports_descriptor *ports =
			macho_next_descriptor(&cursor, MACH_MSG_OOL_PORTS_DESCRIPTOR);
		u32 names[MACH_OOL_PORT_LIMIT];
		size_t length = ports->count * sizeof(*names);
		unsigned long end;

		if (length) {
			if (check_add_overflow((unsigned long)ports->address, length, &end) ||
			    end > TASK_SIZE ||
			    copy_from_user(names, u64_to_user_ptr(ports->address), length))
				return MACH_SEND_INVALID_MEMORY;
			for (u32 j = 0; j < ports->count; j++) {
				struct macho_ool_right *right = &msg->ool_ports[copied++];

				right->name = names[j];
				right->move_send = ports->disposition == MACH_MSG_TYPE_PORT_SEND;
			}
			if (ports->deallocate) {
				struct macho_ool_port_unmap *unmap = &(*unmaps)[i];

				unmap->address = ports->address & PAGE_MASK;
				unmap->length = PAGE_ALIGN(end) - unmap->address;
			}
		}
		ports->address = 0;
		ports->deallocate = 1;
		ports->copy = MACH_MSG_VIRTUAL_COPY;
	}
	if (data_count)
		return macho_capture_ool_data(msg, ool_bytes);
	return KERN_SUCCESS;
}

static int macho_capture_ool_port(struct macho_ipc *ipc, struct macho_msg *msg,
				  const struct macho_ipc_port *destination, u32 remote,
				  const struct macho_ipc_port *reply_port, u32 local,
				  u32 inline_copied, u32 ool_copied, bool make_send)
{
	struct macho_ool_right *right = &msg->ool_ports[ool_copied];
	struct macho_ipc_port *port;

	lockdep_assert_held(&ipc->lock);
	if (!right->name || right->name == U32_MAX)
		return KERN_SUCCESS;
	port = macho_port_find(ipc, right->name);
	if (!make_send &&
	    !macho_msg_send_ref_available(port, msg, inline_copied, ool_copied, right->name,
					 (port == destination && remote == MACH_MSG_TYPE_PORT_SEND) +
					 (port == reply_port && local == MACH_MSG_TYPE_PORT_SEND)))
		return MACH_SEND_INVALID_RIGHT;
	if (port && macho_thread_kind(port->kind)) {
		if (make_send || !macho_thread_right_capture(port, &right->thread))
			return MACH_SEND_INVALID_RIGHT;
		return KERN_SUCCESS;
	}
	if (port && port->kind == MACHO_PORT_AUDIT_SESSION) {
		if (make_send || !port->refs || !port->audit_session)
			return MACH_SEND_INVALID_RIGHT;
		right->audit_session = macho_audit_session_get(port->audit_session);
		return KERN_SUCCESS;
	}
	if (!make_send && port && port->kind == MACHO_PORT_IO_SERVICE &&
	    port->io_service && port->refs && !port->send_once) {
		right->service = port->io_service;
		macho_io_service_get(right->service);
		return KERN_SUCCESS;
	}
	if (!port || !port->endpoint || port->send_once || port->timer || port->special_reply ||
	    port->endpoint->reply_port ||
	    (make_send ? !macho_msg_receive_available(port, msg, inline_copied) :
			 !port->refs || port->endpoint->immovable_send))
		return MACH_SEND_INVALID_RIGHT;
	right->endpoint = make_send ? macho_make_send_hold(port->endpoint) :
				     macho_send_hold(port->endpoint);
	return KERN_SUCCESS;
}

/* Check source refs against all earlier moves in wire order. */
static int macho_capture_message_ports(struct macho_ipc *ipc, struct macho_msg *msg,
				       const struct macho_ipc_port *destination, u32 remote,
				       const struct macho_ipc_port *reply_port, u32 local,
				       u32 *ool_port_started)
{
	const struct macho_inline_port_body *body = (void *)msg->data;
	u8 *next = macho_descriptors(msg);
	u32 inline_copied = 0, ool_copied = 0;

	for (u32 i = 0; i < body->count; i++) {
		struct macho_port_descriptor *desc = macho_advance_descriptor(&next);
		int result;

		if (desc->type == MACH_MSG_PORT_DESCRIPTOR) {
			result = macho_capture_inline_port(ipc, msg, desc, destination, remote,
							   reply_port, local,
							   inline_copied++, ool_copied);
			if (result)
				return result;
		} else if (desc->type == MACH_MSG_OOL_PORTS_DESCRIPTOR) {
			struct macho_ool_ports_descriptor *ports = (void *)desc;
			bool make_send = ports->disposition == MACH_MSG_TYPE_MAKE_SEND;

			++*ool_port_started;
			for (u32 j = 0; j < ports->count; j++) {
				result = macho_capture_ool_port(ipc, msg, destination, remote,
								reply_port, local,
								inline_copied, ool_copied++, make_send);
				if (result)
					return result;
			}
			ports->disposition = MACH_MSG_TYPE_PORT_SEND;
		}
	}
	return KERN_SUCCESS;
}

static void macho_commit_ool_send(struct macho_ipc *ipc, struct macho_msg *msg)
{
	for (u32 i = 0; i < msg->ool_count; i++) {
		struct macho_ool_right *right = &msg->ool_ports[i];
		struct macho_ipc_port *port;

		if (!right->move_send || !right->name || right->name == U32_MAX)
			continue;
		port = macho_port_find(ipc, right->name);
		macho_commit_move_send(port);
		if (!port->refs && !port->receive)
			macho_port_remove(ipc, port, right->name);
	}
}

/* Reserve capacity before capturing transferred rights. Other threads in the
 * same task must be able to receive while this sender is waiting for space.
 */
static int macho_send_reserve(struct macho_ipc *ipc, struct macho_endpoint *ep,
			      u32 name, bool send_once, bool notify, long remaining,
			      bool *waited)
{
	lockdep_assert_held(&ipc->lock);
	if (waited)
		*waited = false;
	for (;;) {
		unsigned int count;

		mutex_lock(&ep->lock);
		if (ep->dead) {
			mutex_unlock(&ep->lock);
			return MACH_SEND_INVALID_DEST;
		}
		count = ep->slots_used;
		if (count < (send_once ? MACH_QUEUE_LIMIT_KERNEL : ep->qlimit)) {
			WRITE_ONCE(ep->slots_used, count + 1);
			mutex_unlock(&ep->lock);
			return KERN_SUCCESS;
		}
		if (notify && !send_once) {
			struct macho_ipc_port *port = macho_port_find(ipc, name);

			if (port && port->endpoint == ep && port->refs && port->request) {
				guard(mutex)(&ep->notify_lock);
				if (port->request->notification && port->request->send_possible)
					port->request->armed = true;
			}
		}
		mutex_unlock(&ep->lock);
		if (!remaining)
			return MACH_SEND_TIMED_OUT;
		if (count >= MACH_QUEUE_LIMIT_KERNEL)
			return MACH_SEND_NO_BUFFER;
		if (waited)
			*waited = true;
		mutex_unlock(&ipc->lock);
		remaining = wait_event_interruptible_timeout(ep->writable,
			READ_ONCE(ep->dead) ||
			READ_ONCE(ep->slots_used) < READ_ONCE(ep->qlimit),
			remaining);
		mutex_lock(&ipc->lock);
		if (remaining < 0)
			return MACH_SEND_INTERRUPTED;
	}
}

/* Return true when dropping one slot makes room for blocked ordinary senders. */
static bool macho_release_queue_slot(struct macho_endpoint *endpoint, struct list_head *ready)
{
	unsigned int used = endpoint->slots_used;

	lockdep_assert_held(&endpoint->lock);
	WRITE_ONCE(endpoint->slots_used, used - 1);
	if (used != endpoint->qlimit)
		return false;
	macho_send_possible_collect(endpoint, ready);
	return true;
}

/*
 * Accept the send before retiring source rights. Until the message is
 * published, prevent a receive-right move from overlooking the accepted
 * transfers. The queue reservation continues to account for capacity.
 */
static int macho_user_send_accept(struct macho_endpoint *destination,
				  const struct macho_msg *msg)
{
	int result = KERN_SUCCESS;

	guard(mutex)(&destination->lock);
	if (destination->dead)
		result = MACH_SEND_INVALID_DEST;
	else if (msg->move_receive) {
		/*
		 * An interrupted peer can send the next connection while the
		 * service receive right is still inside a backup or check-in
		 * message. Apply the same leaf rule as for a queued connection
		 * at move time, including after the backup request was consumed.
		 */
		if ((destination->receive_in_transit ||
		     (destination->service && destination->port_destroyed)) &&
		    !macho_service_holds_leaf_receivers(destination, msg))
			result = MACH_SEND_INVALID_RIGHT;
		else
			destination->pending_receive_transfers++;
	}
	return result;
}

static void macho_user_send_publish(struct macho_endpoint *destination, struct macho_msg *msg,
				    struct macho_watch_wait *wait, bool sync_wake)
{
	bool dropped;

	mutex_lock(&destination->lock);
	if (msg->move_receive)
		destination->pending_receive_transfers--;
	dropped = destination->dead || !macho_endpoint_append_locked(destination, msg, wait);
	if (dropped)
		WRITE_ONCE(destination->slots_used, destination->slots_used - 1);
	mutex_unlock(&destination->lock);

	if (dropped) {
		macho_msg_abandon(msg);
	} else {
		macho_sched_note_interactive_sync(current, NULL);
		macho_wake_readable(destination, sync_wake);
	}
}

static bool macho_owns_special_reply(const struct macho_ipc_port *port)
{
	return port && port->receive && port->special_reply &&
	       port->thread == task_pid(current);
}

static bool macho_valid_destination(const struct macho_ipc_port *port, u32 disposition)
{
	if (!port || !port->endpoint || port->endpoint->work_interval ||
	    port->endpoint->fileport || port->endpoint->port_set)
		return false;

	switch (disposition) {
	case MACH_MSG_TYPE_MAKE_SEND:
		return port->receive && !port->endpoint->timer_port && !port->endpoint->reply_port &&
		       !port->special_reply;
	case MACH_MSG_TYPE_MAKE_SEND_ONCE:
		return port->receive && !port->endpoint->timer_port &&
		       (!port->special_reply || macho_owns_special_reply(port));
	default:
		return port->refs && port->send_once == macho_destination_send_once(disposition);
	}
}

static bool macho_can_send_reply(const struct macho_ipc_port *port, bool strict_vector,
				 u32 options)
{
	/* An asynchronous request makes a send-once right on a typed reply port. */
	if (strict_vector && !(options & MACH_SEND_SYNC_OVERRIDE))
		return port && port->receive && port->endpoint && port->endpoint->reply_port &&
		       !port->special_reply && !port->timer;
	if (macho_owns_special_reply(port))
		return true;
	/*
	 * A split send can make a send-once right on behalf of the thread
	 * that owns this receive right. Only that thread can link or wait on
	 * the port in the separate synchronous receive.
	 */
	return strict_vector && port && port->receive && port->special_reply &&
	       port->thread && pid_has_task(port->thread, PIDTYPE_PID);
}

static void macho_special_reply_link(struct macho_endpoint *endpoint)
{
	guard(mutex)(&endpoint->lock);
	if (!endpoint->dead)
		endpoint->sync_linked = true;
}

static int macho_msg_send_size(u32 size)
{
	if (size < sizeof(struct macho_msg_header) || !IS_ALIGNED(size, sizeof(u32)))
		return MACH_SEND_MSG_TOO_SMALL;
	if (size > MACH_INLINE_LIMIT)
		return MACH_SEND_TOO_LARGE;
	return KERN_SUCCESS;
}

static int macho_msg_send_layout(const struct macho_msg_header *header, u32 descriptors)
{
	const size_t base = sizeof(struct macho_inline_port_body);

	if (header->bits & MACH_MSGH_BITS_COMPLEX) {
		if (header->size < base ||
		    descriptors > (header->size - base) / sizeof(struct macho_port_descriptor))
			return MACH_SEND_MSG_TOO_SMALL;
	} else if (descriptors) {
		return MACH_SEND_TOO_LARGE;
	}
	return KERN_SUCCESS;
}

static int macho_msg_import(void *request, const void __user *buffer,
			   const struct macho_msg_header *header, u32 descriptors,
			   const void *prefetched)
{
	size_t prefix = sizeof(*header);

	*(struct macho_msg_header *)request = *header;
	if (header->bits & MACH_MSGH_BITS_COMPLEX) {
		struct macho_inline_port_body *body = request;

		body->count = descriptors;
		prefix = sizeof(*body);
	}
	if (header->size > prefix) {
		if (prefetched)
			memcpy(request + prefix, prefetched + prefix,
			       header->size - prefix);
		else if (copy_from_user(request + prefix, buffer + prefix,
					header->size - prefix))
			return MACH_SEND_INVALID_DATA;
	}
	return KERN_SUCCESS;
}

bool macho_rpc_read(const struct macho_rpc *rpc, size_t offset, void *out, size_t size)
{
	if (offset > rpc->request_size || size > rpc->request_size - offset)
		return true;
	memcpy(out, rpc->request + offset, size);
	return false;
}

void *macho_rpc_memdup(const struct macho_rpc *rpc, size_t offset, size_t size)
{
	void *data;

	if (offset > rpc->request_size || size > rpc->request_size - offset)
		return ERR_PTR(-EFAULT);
	data = kmemdup(rpc->request + offset, size, GFP_KERNEL_ACCOUNT);
	return data ?: ERR_PTR(-ENOMEM);
}

static bool macho_port_any_send(u32 disposition)
{
	return disposition >= MACH_MSG_TYPE_PORT_SEND &&
	       disposition <= MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

static bool macho_valid_reply(const struct macho_ipc_port *reply,
			      const struct macho_ipc_port *destination,
			      u32 local, u32 remote, bool strict,
			      bool strict_vector, u32 options)
{
	const struct macho_endpoint *ep;
	bool dead;

	if (!reply || !reply->endpoint || reply->timer ||
	    reply->endpoint->work_interval || reply->endpoint->fileport ||
	    reply->endpoint->port_set)
		return false;
	ep = reply->endpoint;
	if ((reply->special_reply || strict) &&
	    (local != MACH_MSG_TYPE_MAKE_SEND_ONCE ||
	     !macho_can_send_reply(reply, strict_vector, options)))
		return false;
	if (destination->endpoint->enforce_reply &&
	    (local != MACH_MSG_TYPE_MAKE_SEND_ONCE ||
	     (!reply->special_reply && !ep->reply_port)))
		return false;
	if (ep->reply_port && !macho_destination_send_once(local))
		return false;

	if (local == MACH_MSG_TYPE_MAKE_SEND_ONCE ||
	    local == MACH_MSG_TYPE_MAKE_SEND)
		return reply->receive && !ep->timer_port &&
		       (local == MACH_MSG_TYPE_MAKE_SEND_ONCE || !reply->special_reply);

	if (local == MACH_MSG_TYPE_PORT_SEND_ONCE)
		return reply->refs && (READ_ONCE(ep->dead) || reply->send_once);
	if (local != MACH_MSG_TYPE_PORT_SEND && local != MACH_MSG_TYPE_COPY_SEND)
		return false;

	dead = READ_ONCE(ep->dead);
	if (!dead && (reply->send_once || reply->special_reply || ep->immovable_send))
		return false;
	return macho_send_ref_available(reply, reply == destination &&
					      remote == MACH_MSG_TYPE_PORT_SEND);
}

static int macho_msg_send(struct macho_ipc *ipc, void __user *buffer, u32 size,
			  const struct macho_msg_header *packed, u32 descriptors, u32 options,
			  u32 timeout, struct macho_watch_wait *wait,
			  const struct macho_msg_vectors *vectors, const void *prefetched)
{
	const struct macho_msg_vector *aux = vectors ? &vectors->aux : NULL;
	u32 aux_size = (aux && aux->send_size) ? aux->send_size : 0;
	u32 embed_ports = (packed->bits & MACH_MSGH_BITS_COMPLEX) &&
			  descriptors <= MACHO_INLINE_PORTS_EMBED_MAX ? descriptors : 0;
	struct macho_msg_aux_header *embedded_aux = NULL;
	struct macho_endpoint *destination;
	struct macho_msg_header *header;
	struct macho_ipc_port *port, *reply = NULL, *voucher = NULL;
	struct macho_msg *msg;
	LIST_HEAD(ready);
	u32 remote, local, name, reply_name, disposition;
	struct macho_ool_port_unmap *unmaps __free(kvfree) = NULL;
	u32 ool_port_started = 0;
	bool complex, destination_once, reply_once, reply_dead = false;
	bool wake_writers, waited = false;
	bool strict = (options & (MACH_MSG_STRICT_REPLY | MACH_RCV_MSG)) ==
		      MACH_MSG_STRICT_REPLY;
	bool strict_vector = strict && vectors;
	int result = KERN_SUCCESS;

	msg = macho_msg_alloc_user(size, false, embed_ports, aux_size, &embedded_aux);
	if (!msg)
		return MACH_SEND_NO_BUFFER;

	result = macho_msg_import(msg->data, buffer, packed, descriptors, prefetched);
	if (result)
		goto out;
	header = (struct macho_msg_header *)msg->data;
	complex = header->bits & MACH_MSGH_BITS_COMPLEX;
	if (aux_size) {
		struct macho_msg_aux_header *hdr = embedded_aux;

		if (hdr) {
			msg->aux_embedded = true;
		} else {
			hdr = kmalloc(aux_size, GFP_KERNEL_ACCOUNT);
			if (!hdr) {
				result = MACH_SEND_NO_BUFFER;
				goto out;
			}
		}
		msg->aux = hdr;
		*hdr = (struct macho_msg_aux_header){ .size = aux_size };
		if (aux_size > sizeof(*hdr) &&
		    copy_from_user(hdr + 1, u64_to_user_ptr(aux->data) + sizeof(*hdr),
				   aux_size - sizeof(*hdr))) {
			result = MACH_SEND_INVALID_DATA;
			goto out;
		}
	}
	if (vectors && (options & MACH_SEND_OVERRIDE)) {
		msg->priority = vectors->priority;
		msg->override_priority = vectors->override_priority;
	} else if (options & MACH_SEND_PROPAGATE_QOS) {
		msg->priority = macho_sched_current_priority();
		msg->override_priority = msg->priority | 0xff;
	}
	remote = header->bits & 0xff;
	destination_once = macho_destination_send_once(remote);
	local = (header->bits >> 8) & 0xff;
	reply_once = macho_destination_send_once(local);
	disposition = (header->bits & MACH_MSG_VOUCHER_MASK) >> MACH_MSG_VOUCHER_SHIFT;
	if (header->bits & ~(0x1f1fU | MACH_MSG_VOUCHER_MASK | MACH_MSGH_BITS_COMPLEX) ||
	    !macho_port_any_send(remote) ||
	    (local ? !macho_port_any_send(local) : header->local != 0)) {
		result = MACH_SEND_INVALID_HEADER;
		goto out;
	}
	/* With no disposition, this legacy reserved field round-trips unchanged. */
	if (disposition && (header->voucher == U32_MAX ||
			    (disposition != MACH_MSG_TYPE_COPY_SEND &&
			     disposition != MACH_MSG_TYPE_PORT_SEND))) {
		result = MACH_SEND_INVALID_VOUCHER;
		goto out;
	}
	name = header->remote;
	reply_name = header->local;
	if (!name || name == U32_MAX ||
	    (disposition && header->voucher && name == header->voucher &&
	     remote != MACH_MSG_TYPE_PORT_SEND && remote != MACH_MSG_TYPE_COPY_SEND) ||
	    (local && name == reply_name &&
	     (remote == MACH_MSG_TYPE_PORT_SEND_ONCE || local == MACH_MSG_TYPE_PORT_SEND_ONCE))) {
		result = MACH_SEND_INVALID_DEST;
		goto out;
	}
	if ((strict && (!local || !reply_name || reply_name == U32_MAX)) ||
	    (disposition && header->voucher && reply_name == header->voucher)) {
		result = MACH_SEND_INVALID_REPLY;
		goto out;
	}

	if (unlikely(complex)) {
		result = macho_prepare_descriptors(msg, &unmaps);
		if (result)
			goto out;
	}
	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!macho_valid_destination(port, remote)) {
		result = MACH_SEND_INVALID_DEST;
		goto unlock;
	}
	if (disposition && header->voucher) {
		voucher = macho_bank_send_right(ipc, header->voucher);
		if (!voucher) {
			result = MACH_SEND_INVALID_VOUCHER;
			goto unlock;
		}
	}
	if (local && reply_name && reply_name != U32_MAX) {
		reply = macho_port_find(ipc, reply_name);
		if (!macho_valid_reply(reply, port, local, remote,
				       strict, strict_vector, options)) {
			result = MACH_SEND_INVALID_REPLY;
			goto unlock;
		}
	}
	destination = port->endpoint;
	msg->importance_donation = READ_ONCE(destination->importance_receiver) &&
		!(options & MACH_SEND_NOIMPORTANCE) && macho_task_importance_donor(current->mm);
	/* A donated message may also lend the handling callback its sender's QoS. */
	if (unlikely(msg->importance_donation))
		msg->importance = macho_sched_current_priority();

	/*
	 * Single-lock fast path for non-complex, non-moving sends to a live,
	 * non-full queue: folds reserve + accept + publish into one endpoint->lock
	 * acquisition and avoids redundant port lookups and refcounts.
	 */
	if (likely(!complex &&
		   remote != MACH_MSG_TYPE_PORT_SEND &&
		   remote != MACH_MSG_TYPE_PORT_SEND_ONCE &&
		   (!disposition || disposition != MACH_MSG_TYPE_PORT_SEND) &&
		   (!local || (local != MACH_MSG_TYPE_PORT_SEND &&
			       local != MACH_MSG_TYPE_PORT_SEND_ONCE)) &&
		   !(reply && reply->endpoint->special_reply))) {
		unsigned int limit;

		mutex_lock(&destination->lock);
		limit = destination_once ? MACH_QUEUE_LIMIT_KERNEL : destination->qlimit;
		if (likely(!destination->dead && destination->slots_used < limit)) {
			bool sync_wake = (options & MACH_RCV_MSG) || destination_once ||
					 destination->reply_port || destination->special_reply;

			if (voucher) {
				msg->bank_origin = voucher->bank_account;
				if (msg->bank_origin)
					refcount_inc(&msg->bank_origin->refs);
				msg->bank_voucher = true;
			}
			if (local) {
				if (!reply_name || reply_name == U32_MAX) {
					reply_dead = reply_name == U32_MAX;
				} else if (READ_ONCE(reply->endpoint->dead)) {
					reply_dead = true;
				} else if (reply_once) {
					msg->reply_endpoint = macho_endpoint_get(reply->endpoint);
					atomic_inc(&reply->endpoint->send_once_holders);
				} else {
					msg->reply_endpoint = local == MACH_MSG_TYPE_MAKE_SEND ?
						macho_make_send_hold(reply->endpoint) :
						macho_send_hold(reply->endpoint);
					msg->reply_send = true;
				}
			}
			WRITE_ONCE(destination->slots_used, destination->slots_used + 1);
			header->bits = (destination_once ? MACH_MSG_TYPE_PORT_SEND_ONCE :
					MACH_MSG_TYPE_PORT_SEND) << 8;
			if (local)
				header->bits |= reply_once ? MACH_MSG_TYPE_PORT_SEND_ONCE :
							     MACH_MSG_TYPE_PORT_SEND;
			header->remote = reply_dead ? U32_MAX : 0;
			header->local = 0;
			if (disposition)
				header->voucher = 0;
			macho_msg_hold_destination(msg, destination, remote);
			WARN_ON_ONCE(!macho_endpoint_append_locked(destination, msg, wait));
			mutex_unlock(&destination->lock);
			macho_sched_note_interactive_sync(current, NULL);
			macho_wake_readable(destination, sync_wake);
			mutex_unlock(&ipc->lock);
			return KERN_SUCCESS;
		}
		mutex_unlock(&destination->lock);
	}

	destination = macho_endpoint_get(destination);
	result = macho_send_reserve(ipc, destination, name, destination_once,
				    options & MACH_SEND_NOTIFY,
				    options & MACH_SEND_TIMEOUT ? msecs_to_jiffies(timeout) :
								  MAX_SCHEDULE_TIMEOUT,
				    &waited);
	if (result)
		goto put_destination;
	if (unlikely(waited)) {
		port = macho_port_find(ipc, name);
		if (!macho_valid_destination(port, remote) || port->endpoint != destination) {
			result = MACH_SEND_INVALID_DEST;
			goto release_slot;
		}
		voucher = (disposition && header->voucher) ?
			  macho_bank_send_right(ipc, header->voucher) : NULL;
		reply = (local && reply_name && reply_name != U32_MAX) ?
			macho_port_find(ipc, reply_name) : NULL;
	}
	if (disposition && header->voucher) {
		if (!voucher) {
			result = MACH_SEND_INVALID_VOUCHER;
			goto release_slot;
		}
		/* Forward accounting provenance only. Audit trailers retain the sender's identity. */
		msg->bank_origin = voucher->bank_account;
		if (msg->bank_origin)
			refcount_inc(&msg->bank_origin->refs);
		msg->bank_voucher = true;
	}
	if (local) {
		if (!reply_name || reply_name == U32_MAX) {
			reply_dead = reply_name == U32_MAX;
		} else {
			if (unlikely(waited) &&
			    !macho_valid_reply(reply, port, local, remote, strict,
					       strict_vector, options)) {
				result = MACH_SEND_INVALID_REPLY;
				goto release_slot;
			}
			if (READ_ONCE(reply->endpoint->dead)) {
				reply_dead = true;
			} else if (reply_once) {
				msg->reply_endpoint = macho_endpoint_get(reply->endpoint);
				atomic_inc(&reply->endpoint->send_once_holders);
			} else {
				msg->reply_endpoint = local == MACH_MSG_TYPE_MAKE_SEND ?
					macho_make_send_hold(reply->endpoint) :
					macho_send_hold(reply->endpoint);
				msg->reply_send = true;
			}
		}
	}

	if (unlikely(complex)) {
		result = macho_capture_message_ports(ipc, msg, port, remote, reply, local,
						     &ool_port_started);
		if (result)
			goto release_slot;
	}

	header->bits = (destination_once ? MACH_MSG_TYPE_PORT_SEND_ONCE :
			MACH_MSG_TYPE_PORT_SEND) << 8;
	if (local)
		header->bits |= reply_once ? MACH_MSG_TYPE_PORT_SEND_ONCE :
					     MACH_MSG_TYPE_PORT_SEND;
	if (complex)
		header->bits |= MACH_MSGH_BITS_COMPLEX;
	header->remote = reply_dead ? U32_MAX : 0;
	header->local = 0;
	if (disposition)
		header->voucher = 0;
	if (unlikely(msg->move_receive)) {
		result = macho_user_send_accept(destination, msg);
		if (result)
			goto release_slot;
	}

	/* As in XNU, the special reply header links even on a split send. */
	if (msg->reply_endpoint && msg->reply_endpoint->special_reply)
		macho_special_reply_link(msg->reply_endpoint);

	/* Hold the copied-in destination before retiring any aliased source right. */
	macho_msg_hold_destination(msg, destination, remote);
	if (voucher && disposition == MACH_MSG_TYPE_PORT_SEND && voucher->refs < U16_MAX) {
		voucher->refs--;
		if (!voucher->refs)
			macho_port_remove(ipc, voucher, voucher->name);
	}
	if (remote == MACH_MSG_TYPE_PORT_SEND_ONCE) {
		macho_port_remove(ipc, port, name);
	} else if (remote == MACH_MSG_TYPE_PORT_SEND) {
		macho_commit_move_send(port);
		if (!port->refs && !port->receive)
			macho_port_remove(ipc, port, name);
	}
	if (reply && (local == MACH_MSG_TYPE_PORT_SEND_ONCE ||
		      local == MACH_MSG_TYPE_PORT_SEND)) {
		reply = macho_port_find(ipc, reply_name);
		if (reply->send_once) {
			macho_port_remove(ipc, reply, reply_name);
		} else {
			macho_commit_move_send(reply);
			if (!reply->refs && !reply->receive)
				macho_port_remove(ipc, reply, reply_name);
		}
	}
	macho_finish_inline_send(ipc, msg, true);
	macho_commit_ool_send(ipc, msg);
	macho_user_send_publish(destination, msg, wait,
				(options & MACH_RCV_MSG) || destination_once ||
				destination->reply_port || destination->special_reply);
	goto put_destination;

release_slot:
	macho_finish_inline_send(ipc, msg, false);
	mutex_lock(&destination->lock);
	wake_writers = macho_release_queue_slot(destination, &ready);
	mutex_unlock(&destination->lock);
	if (wake_writers)
		wake_up_interruptible(&destination->writable);
put_destination:
	macho_endpoint_put(destination);
unlock:
	mutex_unlock(&ipc->lock);
	macho_notifications_deliver(&ready);
	/* XNU discards arrays reached during copyin even if a later right fails. */
	if (unmaps)
		for (u32 i = 0; i < ool_port_started; i++)
			if (unmaps[i].length)
				vm_munmap(unmaps[i].address, unmaps[i].length);
out:
	if (result)
		macho_msg_free(msg);
	return result;
}

static unsigned int macho_trailer_size(u32 options)
{
	switch (options & MACHO_KEVENT_TRAILER_MASK) {
	case MACHO_KEVENT_TRAILER_AV:
		return sizeof(struct macho_av_trailer);
	case MACH_RCV_TRAILER_CTX:
		return offsetofend(struct macho_av_trailer, context);
	case MACH_RCV_TRAILER_AUDIT:
		return sizeof(struct macho_audit_trailer);
	case MACH_RCV_TRAILER_SENDER:
		return offsetofend(struct macho_audit_trailer, sender);
	case MACH_RCV_TRAILER_SEQNO:
		return offsetofend(struct macho_audit_trailer, sequence);
	default:
		return sizeof(struct macho_msg_trailer);
	}
}

static long macho_receive_timeout(u32 options, u32 timeout_ms)
{
	return options & MACH_RCV_TIMEOUT ? msecs_to_jiffies(timeout_ms) :
	       options & MACH_RCV_MSG ? MAX_SCHEDULE_TIMEOUT : 0;
}

static bool macho_receive_too_large(const struct macho_msg *msg, u32 size, u32 capacity,
				    const struct macho_receive_aux *aux)
{
	u32 aux_size = msg->aux ? msg->aux->size : 0;

	if (aux && aux->linear)
		return capacity < size + aux_size;
	return capacity < size || (aux && aux->capacity < aux_size);
}

static int macho_endpoint_take_locked(struct macho_endpoint *endpoint, struct macho_msg **out,
				      u32 options, u32 capacity, u32 *actual,
				      struct macho_receive_aux *aux, struct list_head *ready)
{
	struct macho_msg *msg;
	bool wake_writers;

	lockdep_assert_held(&endpoint->lock);
	if (list_empty(&endpoint->messages))
		return endpoint->dead ? MACH_RCV_PORT_DIED : MACH_RCV_TIMED_OUT;

	msg = list_first_entry(&endpoint->messages, struct macho_msg, list);
	if (actual && (options & MACHO_KEVENT_LARGE) &&
	    macho_receive_too_large(msg, msg->size + macho_trailer_size(options), capacity, aux)) {
		*actual = msg->size;
		if (aux)
			aux->actual = msg->aux ? msg->aux->size : 0;
		return MACH_RCV_TOO_LARGE;
	}
	list_del(&msg->list);
	endpoint->queued--;
	if (!endpoint->queued && !list_empty(&endpoint->sets))
		macho_member_unready_sets(endpoint);
	wake_writers = macho_release_queue_slot(endpoint, ready);
	if (msg->importance_donation) {
		guard(mutex)(&macho_watch_lock);
		macho_importance_delta(endpoint, -1);
	}
	if (wake_writers)
		wake_up_interruptible(&endpoint->writable);
	msg->sequence = endpoint->sequence++;
	*out = msg;
	return KERN_SUCCESS;
}

static bool macho_receive_cancel_pending(void)
{
	u8 flags = READ_ONCE(darwin_task_ro(current)->cancel_flags);

	return (flags & (MACHO_CANCEL_INTERRUPT | MACHO_CANCEL_DISABLED)) ==
		MACHO_CANCEL_INTERRUPT;
}

void macho_set_cancel_waiting(bool waiting)
{
	struct darwin_task *dt = darwin_task(current);
	u8 flags;

	if (!dt)
		return;
	guard(task_lock)(current);
	flags = dt->cancel_flags;
	if (waiting)
		flags |= MACHO_CANCEL_WAITING;
	else
		flags &= ~MACHO_CANCEL_WAITING;
	WRITE_ONCE(dt->cancel_flags, flags);
}

/* A kernel abort is one-shot; pthread_testcancel consumes the pending request. */
bool macho_wait_cancelled(void)
{
	struct darwin_task *dt;

	if (likely(!macho_receive_cancel_pending()))
		return false;
	dt = darwin_task(current);
	if (!dt)
		return false;
	guard(task_lock)(current);
	if (!macho_receive_cancel_pending())
		return false;
	WRITE_ONCE(dt->cancel_flags,
		   dt->cancel_flags & ~MACHO_CANCEL_INTERRUPT);
	return true;
}

static int macho_endpoint_take(struct macho_endpoint *endpoint, struct macho_msg **out,
			       u32 receive_epoch, u32 options, u32 timeout_ms, u32 capacity,
			       u32 *actual, struct macho_receive_aux *aux)
{
	long remaining = macho_receive_timeout(options, timeout_ms);

	for (;;) {
		LIST_HEAD(ready);
		int result;

		mutex_lock(&endpoint->lock);
		if (receive_epoch != endpoint->receive_epoch)
			result = MACH_RCV_PORT_CHANGED;
		else
			result = macho_endpoint_take_locked(endpoint, out, options, capacity,
							    actual, aux, &ready);
		mutex_unlock(&endpoint->lock);
		macho_notifications_deliver(&ready);
		if (result != MACH_RCV_TIMED_OUT || !remaining)
			return result;
		if (macho_wait_cancelled())
			return MACH_RCV_INTERRUPTED;
		macho_set_cancel_waiting(true);
		remaining = wait_event_interruptible_timeout(endpoint->readable,
			READ_ONCE(endpoint->queued) || READ_ONCE(endpoint->dead) ||
			READ_ONCE(endpoint->receive_epoch) != receive_epoch ||
			macho_receive_cancel_pending(), remaining);
		macho_set_cancel_waiting(false);
		macho_touch_approx_time();
		if (macho_wait_cancelled() || remaining < 0)
			return MACH_RCV_INTERRUPTED;
	}
}

static unsigned int macho_message_trailer(struct macho_msg *msg, u32 options, u64 context)
{
	struct macho_audit_trailer *trailer = (void *)((u8 *)msg->data + msg->size);
	struct user_namespace *ns = current_user_ns();
	const struct cred *sender = msg->sender;

	trailer->header.type = 0;
	trailer->header.size = macho_trailer_size(options);
	if (trailer->header.size == sizeof(trailer->header))
		return trailer->header.size;
	if (trailer->header.size >= offsetofend(struct macho_av_trailer, context)) {
		struct macho_av_trailer *av = (void *)trailer;

		memcpy(av->context, &context, sizeof(context));
	}
	trailer->sequence = msg->sequence;
	if (trailer->header.size == offsetofend(struct macho_audit_trailer, sequence))
		return trailer->header.size;
	if (!sender) {
		/* Darwin kernel-origin messages carry security token {0, 1}. */
		trailer->sender[1] = 1;
		return trailer->header.size;
	}
	trailer->sender[0] = from_kuid_munged(ns, sender->euid);
	trailer->sender[1] = from_kgid_munged(ns, sender->egid);
	if (trailer->header.size == offsetofend(struct macho_audit_trailer, sender))
		return trailer->header.size;
	trailer->audit[0] = from_kuid(ns, msg->login_uid);
	trailer->audit[1] = trailer->sender[0];
	trailer->audit[2] = trailer->sender[1];
	trailer->audit[3] = from_kuid_munged(ns, sender->uid);
	trailer->audit[4] = from_kgid_munged(ns, sender->gid);
	trailer->audit[5] = pid_nr_ns(msg->sender_pid, task_active_pid_ns(current));
	trailer->audit[6] = msg->session;
	trailer->audit[7] = msg->sender_version;
	return trailer->header.size;
}

u32 macho_endpoint_send_name(struct macho_ipc *ipc, struct macho_endpoint *endpoint,
			     bool send_once, bool *added)
{
	u32 name;

	mutex_lock(&ipc->lock);
	name = macho_endpoint_copyout_locked(ipc, endpoint, false, send_once, added);
	mutex_unlock(&ipc->lock);
	return name;
}

/*
 * The receiver and ordinary send rights share a name. Reserve that name
 * without exposing receive rights, including across a faulting copyout.
 */
static int macho_receive_move_reserve(struct macho_ipc *ipc,
				      struct macho_endpoint *endpoint,
				      bool backup,
				      struct macho_ipc_port **reserved)
{
	struct macho_ipc_port *port;
	u32 required = 0;
	int index, name;

	guard(mutex)(&ipc->lock);
	/* Only the initial connection handoff targets the service receiver. */
	if (!backup && endpoint->forward_service &&
	    endpoint->forward_service->receiver_role != MACHO_RECOVERY_SERVICE_NONE &&
	    ipc->service_receiver != endpoint->forward_service->receiver_role)
		return -EACCES;
	if (backup && endpoint->service) {
		const struct macho_service_identity *service = endpoint->service;

		if (!service || service->launchd_pidversion != ipc->pidversion)
			return -EINVAL;
		required = service->launchd_name;
		if (!required)
			return -EINVAL;
	}
	{
		u64 hash = macho_port_obj_hash(MACHO_PORT_LOCAL, (unsigned long)endpoint);

		hash_for_each_possible(ipc->port_by_obj, port, obj_node, hash) {
			if (port->endpoint != endpoint || port->send_once)
				continue;
			if (port->receive_pending || port->receive ||
			    (required && port->name != required))
				return -EINVAL;
			port->receive_pending = true;
			*reserved = port;
			return port->name;
		}
	}
	port = kzalloc(sizeof(*port), GFP_KERNEL_ACCOUNT);
	if (!port)
		return -ENOMEM;
	port->endpoint = macho_endpoint_get(endpoint);
	WRITE_ONCE(port->receive_pending, true);
	if (required) {
		index = required >> MACH_PORT_INDEX_SHIFT;
		/* Reuse the original empty slot only if it hasn't been recycled. */
		if (index >= ipc->port_table_end ||
		    ipc->generations[index] != (u8)((required & 0xfc) + 4))
			name = -EINVAL;
		else {
			WRITE_ONCE(port->name, required);
			name = idr_alloc(&ipc->ports, port, index, index + 1, GFP_KERNEL_ACCOUNT);
		}
		if (name >= 0) {
			macho_port_hash_add(ipc, port);
			name = required;
		}
	} else {
		name = macho_port_alloc(ipc, port, true);
	}
	if (name < 0) {
		macho_endpoint_put(port->endpoint);
		kfree(port);
		return name;
	}
	*reserved = port;
	return name;
}

static void macho_receive_move_complete(struct macho_ipc *ipc,
					struct macho_ipc_port *port,
					bool publish, bool backup,
					struct macho_endpoint **stash)
{
	guard(mutex)(&ipc->lock);
	port->receive_pending = false;
	if (publish) {
		if (backup && port->endpoint->service) {
			port->guarded = true;
			port->strict_guard = true;
			port->context = port->endpoint->service->launchd_context;
		}
		port->receive = true;
		macho_receive_move_end(port->endpoint, true);
		if (stash) {
			struct macho_endpoint *endpoint = port->endpoint;

			guard(mutex)(&endpoint->lock);
			endpoint->sync_linked = true;
			endpoint->sync_ipc_note = stash;
			*stash = macho_endpoint_get(endpoint);
		}
	} else if (!port->refs) {
		macho_port_remove(ipc, port, port->name);
	}
}

static struct macho_endpoint *macho_receive_port_locked(struct macho_ipc *ipc, u32 name, u64 *context)
{
	struct macho_ipc_port *port = macho_port_find(ipc, name);

	if (!port || !port->receive)
		return NULL;
	if (context)
		*context = port->context;
	return port->endpoint;
}

struct macho_endpoint *macho_kevent_attach(u32 name, wait_queue_entry_t *wait)
{
	struct macho_ipc *ipc = macho_ipc_get(current->mm);
	struct macho_ipc_port *port;
	struct macho_endpoint *endpoint;

	if (!ipc)
		return ERR_PTR(-ENOMEM);
	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || !port->endpoint || (!port->receive && !port->endpoint->port_set))
		endpoint = ERR_PTR(-ENOENT);
	else if (port->special_reply)
		endpoint = ERR_PTR(-ENOTSUPP);
	else {
		endpoint = macho_endpoint_get(port->endpoint);
		add_wait_queue(&endpoint->readable, wait);
	}
	mutex_unlock(&ipc->lock);
	return endpoint;
}

struct macho_endpoint *macho_sync_ipc_attach(u32 name, const void *note)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_endpoint *endpoint;
	struct macho_ipc_port *port;

	if (!ipc)
		return ERR_PTR(-ENOENT);
	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || !port->endpoint)
		return ERR_PTR(-ENOENT);
	endpoint = port->endpoint;
	if (endpoint->special_reply ? !port->send_once || !port->refs : !port->receive)
		return ERR_PTR(-ENOENT);
	guard(mutex)(&endpoint->lock);
	if (endpoint->dead || !endpoint->sync_linked)
		return ERR_PTR(-ENOENT);
	endpoint->sync_ipc_note = note;
	return macho_endpoint_get(endpoint);
}

void macho_sync_ipc_detach(struct macho_endpoint *endpoint, const void *note)
{
	scoped_guard(mutex, &endpoint->lock) {
		if (endpoint->sync_ipc_note == note) {
			endpoint->sync_ipc_note = NULL;
			if (!endpoint->special_reply)
				endpoint->sync_linked = false;
		}
	}
	macho_endpoint_put(endpoint);
}

/* Each slot is a stable binding cookie until its workloop watch is rearmed. */
struct macho_sync_ipc_chunk {
	struct macho_sync_ipc_chunk *next;
	u32 count;
	struct macho_endpoint *ports[] __counted_by(count);
};

void macho_sync_ipc_unstash(struct macho_sync_ipc_stash *stash)
{
	while (stash->chunks) {
		struct macho_sync_ipc_chunk *chunk = stash->chunks;

		stash->chunks = chunk->next;
		for (u32 i = 0; i < chunk->count; i++)
			if (chunk->ports[i])
				macho_sync_ipc_detach(chunk->ports[i], &chunk->ports[i]);
		kfree(chunk);
	}
}

void macho_kevent_detach(struct macho_endpoint *endpoint, wait_queue_entry_t *wait)
{
	remove_wait_queue(&endpoint->readable, wait);
	macho_endpoint_put(endpoint);
}

/* Validate the original endpoint under the name lock. A recycled name must
 * never retarget a live note. Set members are identified by their own names.
 */
int macho_kevent_ready(struct macho_endpoint *endpoint, u32 name, u64 *generation, u32 *member)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_ipc_port *port;

	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, name);
	if (!port || port->endpoint != endpoint)
		return -ENOENT;
	if (endpoint->port_set) {
		struct macho_port_membership *link;

		if (READ_ONCE(endpoint->dead))
			return -ENOENT;
		guard(spinlock)(&endpoint->set_ready_lock);
		link = list_first_entry_or_null(&endpoint->ready_members,
						struct macho_port_membership, ready_link);
		if (!link)
			return 0;
		if (generation)
			*generation = atomic64_read(&endpoint->set_generation);
		if (member)
			*member = link->name;
		return 1;
	}
	if (!port->receive)
		return -ENOENT;
	guard(mutex)(&endpoint->lock);
	if (endpoint->dead)
		return -ENOENT;
	if (generation)
		*generation = endpoint->generation;
	if (member)
		*member = name;
	return !!endpoint->queued;
}

/* Select and dequeue a message under the ready member's lock. */
static int macho_set_select(struct macho_endpoint *set, struct macho_msg **msg,
			    u32 options, u32 capacity, u32 *actual, u32 *name, u64 *context,
			    struct macho_endpoint **selected, struct macho_receive_aux *aux,
			    struct list_head *ready)
{
	for (;;) {
		struct macho_port_membership *link;
		struct macho_endpoint *member;
		int result;

		spin_lock(&set->set_ready_lock);
		link = list_first_entry_or_null(&set->ready_members,
						struct macho_port_membership, ready_link);
		spin_unlock(&set->set_ready_lock);
		if (!link)
			return MACH_RCV_TIMED_OUT;

		member = link->member;
		mutex_lock(&member->lock);
		result = macho_endpoint_take_locked(member, msg, options, capacity,
						    actual, aux, ready);
		if (result == KERN_SUCCESS || result == MACH_RCV_TOO_LARGE) {
			*name = link->name;
			if (result == KERN_SUCCESS) {
				*context = link->entry->context;
				*selected = macho_endpoint_get(member);
				member->receiving++;
				list_move_tail(&link->set_link, &set->members);
				if (member->queued && !member->dead) {
					spin_lock(&set->set_ready_lock);
					if (!list_empty(&link->ready_link))
						list_move_tail(&link->ready_link,
							       &set->ready_members);
					spin_unlock(&set->set_ready_lock);
				}
			}
			mutex_unlock(&member->lock);
			return result;
		}
		spin_lock(&set->set_ready_lock);
		if (!member->queued || member->dead)
			list_del_init(&link->ready_link);
		spin_unlock(&set->set_ready_lock);
		mutex_unlock(&member->lock);
	}
}

static int macho_set_take(struct macho_ipc *ipc, struct macho_endpoint *set,
			  struct macho_msg **msg, u32 options, u32 timeout_ms, u32 capacity,
			  u32 *actual, u32 *name, u64 *context, struct macho_endpoint **selected,
			  struct macho_receive_aux *aux)
{
	long remaining = macho_receive_timeout(options, timeout_ms);
	bool waited = false;

	for (;;) {
		u64 generation = atomic64_read(&set->set_generation);
		LIST_HEAD(ready);
		int result;

		mutex_lock(&ipc->lock);
		if (READ_ONCE(set->dead))
			result = waited ? MACH_RCV_PORT_CHANGED : MACH_RCV_PORT_DIED;
		else
			result = macho_set_select(set, msg, options, capacity, actual, name,
						  context, selected, aux, &ready);
		mutex_unlock(&ipc->lock);
		macho_notifications_deliver(&ready);
		if (result != MACH_RCV_TIMED_OUT || !remaining)
			return result;
		if (macho_wait_cancelled())
			return MACH_RCV_INTERRUPTED;
		waited = true;
		macho_set_cancel_waiting(true);
		remaining = wait_event_interruptible_timeout(set->readable,
				READ_ONCE(set->dead) ||
				atomic64_read(&set->set_generation) != generation ||
				macho_receive_cancel_pending(), remaining);
		macho_set_cancel_waiting(false);
		macho_touch_approx_time();
		if (macho_wait_cancelled() || remaining < 0)
			return MACH_RCV_INTERRUPTED;
	}
}

static struct macho_endpoint *macho_set_port_locked(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port = macho_port_find(ipc, name);

	if (!port || !port->endpoint || !port->endpoint->port_set)
		return NULL;

	return port->endpoint;
}

static struct macho_endpoint *macho_receive_begin(struct macho_ipc *ipc, u32 name,
						  struct macho_endpoint *expected, u64 *context,
						  u32 *receive_epoch, bool strict_reply,
						  u32 options, u32 timeout, u32 capacity,
						  u32 *actual, struct macho_receive_aux *aux,
						  bool *has_more, struct macho_msg **fast_msg,
						  int *fast_result, bool *fast_done)
{
	struct macho_endpoint *endpoint;
	struct macho_ipc_port *port;
	LIST_HEAD(ready);

	*fast_done = false;
	mutex_lock(&ipc->lock);
	port = strict_reply ? macho_port_find(ipc, name) : NULL;
	if (port && port->special_reply) {
		endpoint = NULL;
		if (macho_owns_special_reply(port)) {
			*context = port->context;
			endpoint = port->endpoint;
		}
	} else {
		endpoint = macho_receive_port_locked(ipc, name, context);
		if (!endpoint)
			endpoint = macho_set_port_locked(ipc, name);
	}
	if (expected && expected != endpoint)
		endpoint = NULL;
	if (endpoint) {
		mutex_lock(&endpoint->lock);
		/*
		 * Single-lock fast path for non-set endpoints that can complete
		 * immediately (message already queued, port dead, or zero-timeout
		 * non-blocking poll): avoids endpoint refcount + 2 extra lock trips.
		 */
		if (likely(!endpoint->port_set) &&
		    (!list_empty(&endpoint->messages) || endpoint->dead ||
		     !macho_receive_timeout(options, timeout))) {
			*fast_result = macho_endpoint_take_locked(endpoint, fast_msg, options,
								  capacity, actual, aux, &ready);
			if (endpoint->special_reply) {
				endpoint->sync_linked = false;
				endpoint->sync_ipc_note = NULL;
			}
			if (has_more)
				*has_more = endpoint->dead || endpoint->queued > 0;
			mutex_unlock(&endpoint->lock);
			mutex_unlock(&ipc->lock);
			if (unlikely(!list_empty(&ready)))
				macho_notifications_deliver(&ready);
			*fast_done = true;
			return NULL;
		}
		macho_endpoint_get(endpoint);
		*receive_epoch = endpoint->receive_epoch;
		endpoint->receiving++;
		mutex_unlock(&endpoint->lock);
	}
	mutex_unlock(&ipc->lock);
	return endpoint;
}

static void macho_receive_end(struct macho_endpoint *endpoint, bool *has_more)
{
	mutex_lock(&endpoint->lock);
	if (endpoint->special_reply) {
		endpoint->sync_linked = false;
		endpoint->sync_ipc_note = NULL;
	}
	endpoint->receiving--;
	if (has_more) {
		*has_more = endpoint->dead || endpoint->queued > 0;
		if (endpoint->port_set && !*has_more) {
			guard(spinlock)(&endpoint->set_ready_lock);
			*has_more = !list_empty(&endpoint->ready_members);
		}
	}
	mutex_unlock(&endpoint->lock);
	macho_endpoint_put(endpoint);
}

static int macho_copy_aux(struct macho_receive_aux *aux, void __user *buffer, u32 size,
			  const struct macho_msg_aux_header *header)
{
	const struct macho_msg_aux_header eof = {};
	void __user *dest = aux->buffer;

	if (aux->linear) {
		if (!header)
			return 0;
		dest = buffer + size;
	} else {
		if (!dest)
			return 0;
		if (!header)
			header = &eof;
	}
	aux->actual = header == &eof ? sizeof(eof) : header->size;
	return copy_to_user(dest, header, aux->actual) ? -EFAULT : 0;
}

/* A destructive short receive returns a kernel error header if it fits. */
static int macho_short_receive(void __user *buffer, u32 capacity, u32 name,
			       const struct macho_msg *msg, u32 options, u32 *actual,
			       struct macho_receive_aux *aux)
{
	const struct macho_msg_header *header = (const void *)msg->data;
	u32 trailer_size = macho_trailer_size(options);
	struct {
		struct macho_msg_header header;
		struct macho_av_trailer trailer;
	} error = {
		.header = { .bits = header->bits & 0xff00U, .size = sizeof(*header),
			    .local = name, .id = header->id },
		.trailer.audit = { .header.size = trailer_size, .sequence = msg->sequence,
				   .sender = { 0, 1 } },
	};
	u32 size = sizeof(error.header) + trailer_size;

	if (capacity < sizeof(error.header))
		return MACH_RCV_INVALID_DATA;
	if (aux) {
		const struct macho_msg_aux_header minimal = { .size = sizeof(minimal) };
		const struct macho_msg_aux_header *hdr = msg->aux ? &minimal : NULL;

		if (aux->linear && capacity < size + (hdr ? sizeof(*hdr) : 0))
			return MACH_RCV_INVALID_DATA;
		if (macho_copy_aux(aux, buffer, size, hdr))
			return MACH_RCV_INVALID_DATA;
	}
	size = min(size, capacity);
	if (copy_to_user(buffer, &error, size))
		return MACH_RCV_INVALID_DATA;
	if (actual)
		*actual = size;
	return MACH_RCV_TOO_LARGE;
}

static int macho_receive_ool_data(struct macho_msg *msg, void __user *buffer, u32 size)
{
	u8 *next = macho_descriptors(msg);
	unsigned long mapped[MACH_OOL_DATA_DESCRIPTOR_LIMIT] = {};
	int result = MACH_RCV_BODY_ERROR | MACH_MSG_VM_SPACE;
	size_t offset = 0;

	for (u32 i = 0; i < msg->ool_data_count; i++) {
		struct macho_ool_data_descriptor *d =
			macho_next_descriptor(&next, MACH_MSG_OOL_DESCRIPTOR);
		unsigned long address = 0;

		if (d->size) {
			address = vm_mmap(NULL, 0, d->size, PROT_READ | PROT_WRITE,
					  MAP_PRIVATE | MAP_ANONYMOUS, 0);
			if (IS_ERR_VALUE(address))
				goto rollback;
			mapped[i] = address;
			if (copy_to_user((void __user *)address, msg->ool_data + offset, d->size))
				goto rollback;
			offset += d->size;
		}
		d->address = address;
		d->deallocate = d->copy != MACH_MSG_PHYSICAL_COPY;
	}
	if (!copy_to_user(buffer, msg->data, size))
		return KERN_SUCCESS;
	result = MACH_RCV_INVALID_DATA;
rollback:
	next = macho_descriptors(msg);
	for (u32 i = 0; i < msg->ool_data_count; i++) {
		const struct macho_ool_data_descriptor *d =
			macho_next_descriptor(&next, MACH_MSG_OOL_DESCRIPTOR);

		if (mapped[i])
			vm_munmap(mapped[i], d->size);
	}
	return result;
}

static u32 macho_ool_right_copyout(struct macho_ipc *ipc, const struct macho_ool_right *right,
				   bool *added)
{
	u32 name;

	*added = false;
	if (right->thread.object)
		return macho_thread_right_copyout(ipc, &right->thread, added);
	if (right->audit_session) {
		name = macho_audit_port_copyout(ipc, right->audit_session);
		*added = !!name;
		return name;
	}
	if (right->singleton_kind > MACHO_PORT_LOCAL &&
	    right->singleton_kind < MACHO_PORT_CLOCK_END)
		return macho_transfer_port_get(ipc, right->singleton_kind,
					       0, NULL, NULL, added);
	if (right->service)
		return macho_transfer_port_get(ipc, MACHO_PORT_IO_SERVICE,
					       (unsigned long)right->service, NULL, NULL, added);
	if (!right->endpoint)
		return right->name;
	guard(mutex)(&ipc->lock);
	guard(mutex)(&right->endpoint->lock);
	return right->endpoint->dead ? U32_MAX :
		macho_endpoint_copyout_locked(ipc, right->endpoint, false, false, added);
}

struct macho_ool_port_output {
	u32 *names, *added;
	u32 count, added_count;
};

static int macho_receive_ool_ports(struct macho_ipc *ipc, struct macho_msg *msg,
				   struct macho_ool_port_output *output)
{
	u8 *next = macho_descriptors(msg);

	for (u32 i = 0; i < msg->ool_port_count; i++) {
		struct macho_ool_ports_descriptor *ports =
			macho_next_descriptor(&next, MACH_MSG_OOL_PORTS_DESCRIPTOR);
		u32 *names;
		unsigned long size = ports->count * sizeof(*names);
		unsigned long address;

		if (!size)
			continue;
		names = &output->names[output->count];
		address = vm_mmap(NULL, 0, size, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(address))
			return MACH_RCV_BODY_ERROR | MACH_MSG_VM_SPACE;
		ports->address = address;

		for (u32 j = 0; j < ports->count; j++) {
			const struct macho_ool_right *right = &msg->ool_ports[output->count];
			bool added;
			u32 name = macho_ool_right_copyout(ipc, right, &added);

			if ((right->endpoint || right->service || right->audit_session ||
			     right->thread.object || right->singleton_kind) && !name)
				return MACH_RCV_BODY_ERROR;
			if (added)
				output->added[output->added_count++] = name;
			output->names[output->count++] = name;
		}
		if (copy_to_user((void __user *)address, names, size))
			return MACH_RCV_BODY_ERROR | MACH_MSG_VM_SPACE;
	}
	return KERN_SUCCESS;
}

static void macho_receive_ool_ports_rollback(struct macho_ipc *ipc, struct macho_msg *msg,
					     const struct macho_ool_port_output *output)
{
	u8 *next = macho_descriptors(msg);

	for (u32 i = output->added_count; i > 0; i--)
		macho_transfer_port_put(ipc, output->added[i - 1]);
	for (u32 i = 0; i < msg->ool_port_count; i++) {
		const struct macho_ool_ports_descriptor *ports =
			macho_next_descriptor(&next, MACH_MSG_OOL_PORTS_DESCRIPTOR);

		if (ports->address)
			vm_munmap(ports->address, ports->count * sizeof(u32));
	}
}

static int macho_receive_registered_ports(struct macho_ipc *ipc, struct macho_msg *msg,
					   void __user *buffer, unsigned int size)
{
	struct macho_registered_ports_body *body = (void *)msg->data;
	bool added_names[MACH_REGISTERED_PORT_COUNT];
	unsigned int copied = 0;
	int result = MACH_RCV_BODY_ERROR;

	while (copied < MACH_REGISTERED_PORT_COUNT) {
		const struct macho_ool_right *right = &msg->registered_reply[copied];
		u32 name = macho_ool_right_copyout(ipc, right, &added_names[copied]);

		if ((right->endpoint || right->service || right->audit_session) && !name)
			break;
		body->ports[copied++].name = name;
	}

	if (copied == MACH_REGISTERED_PORT_COUNT) {
		if (!copy_to_user(buffer, msg->data, size))
			return KERN_SUCCESS;
		result = MACH_RCV_INVALID_DATA;
	}

	while (copied) {
		u32 name = body->ports[--copied].name;

		if (added_names[copied])
			macho_transfer_port_put(ipc, name);
	}
	return result;
}

static int macho_receive_inline_ports(struct macho_ipc *ipc, struct macho_msg *msg,
				      void __user *buffer, unsigned int size,
				      struct macho_sync_ipc_stash *stash)
{
	u8 *next = macho_descriptors(msg);
	struct macho_sync_ipc_chunk *chunk = NULL;
	DECLARE_BITMAP(added_names, MACH_INLINE_PORT_LIMIT);
	int result = MACH_RCV_BODY_ERROR;
	u32 copied = 0;

	if (stash && msg->move_receive) {
		/* inline_count is bounded by the ordinary message port budget. */
		chunk = kzalloc(struct_size(chunk, ports, msg->inline_count), GFP_KERNEL_ACCOUNT);
		if (!chunk)
			return result;
		chunk->count = msg->inline_count;
	}

	bitmap_zero(added_names, MACH_INLINE_PORT_LIMIT);
	while (copied < msg->inline_count) {
		struct macho_inline_right *right = &msg->inline_ports[copied];
		struct macho_port_descriptor *desc;
		bool added = false;
		u32 name;

		desc = macho_next_descriptor(&next, MACH_MSG_PORT_DESCRIPTOR);

		if (right->endpoint && right->disposition == MACH_MSG_TYPE_PORT_RECEIVE) {
			int reserved = macho_receive_move_reserve(ipc, right->endpoint,
								  msg->port_destroyed_notification,
								  &right->reserved);

			if (reserved < 0)
				break;
			name = reserved;
		} else if (right->endpoint) {
			name = macho_endpoint_send_name(ipc, right->endpoint,
						macho_inline_is_send_once(right), &added);
			if (!name)
				break;
		} else if (right->thread.object) {
			name = macho_thread_right_copyout(ipc, &right->thread, &added);
			if (!name)
				break;
		} else if (right->object_kind == MACHO_PORT_AUDIT_SESSION) {
			name = macho_audit_port_copyout(ipc, right->audit_session);
			added = !!name;
			if (!name)
				break;
		} else if (right->object_kind) {
			u64 value = right->object_kind == MACHO_PORT_IO_SERVICE ?
				(unsigned long)right->registry_service : right->registry_cookie;

			name = macho_transfer_port_get(ipc, right->object_kind,
						       value, NULL, NULL, &added);
			if (!name)
				break;
		} else if (right->task) {
			name = macho_transfer_port_get(ipc, right->task_kind ?: MACHO_PORT_TASK,
						       0, right, NULL, &added);
			if (!name)
				break;
		} else {
			name = right->source == U32_MAX ? U32_MAX : 0;
		}
		__assign_bit(copied, added_names, added);
		right->output = desc->name = name;
		copied++;
	}

	if (copied == msg->inline_count) {
		if (msg->ool_data_count)
			result = macho_receive_ool_data(msg, buffer, size);
		else if (copy_to_user(buffer, msg->data, size))
			result = MACH_RCV_INVALID_DATA;
		else
			result = KERN_SUCCESS;
		if (!result)
			msg->move_receive = false;
	}

	while (copied) {
		struct macho_inline_right *right = &msg->inline_ports[--copied];
		struct macho_endpoint **slot = chunk && !result ? &chunk->ports[copied] : NULL;

		if (right->reserved)
			macho_receive_move_complete(ipc, right->reserved, !result,
						    msg->port_destroyed_notification, slot);
		else if (result) {
			if (test_bit(copied, added_names))
				macho_transfer_port_put(ipc, right->output);
			right->output = 0;
		}
	}
	if (chunk) {
		if (!result) {
			chunk->next = stash->chunks;
			stash->chunks = chunk;
		} else {
			kfree(chunk);
		}
	}
	return result;
}

/* The receiver sees the message only after both classes of port copyout. */
static int macho_receive_descriptors(struct macho_ipc *ipc, struct macho_msg *msg,
				      void __user *buffer, unsigned int size,
				      struct macho_sync_ipc_stash *stash)
{
	struct macho_ool_port_output output = {};
	int result;

	if (!msg->ool_port_count)
		return macho_receive_inline_ports(ipc, msg, buffer, size, stash);

	if (msg->ool_count) {
		output.names = kvmalloc_array(msg->ool_count, 2 * sizeof(u32), GFP_KERNEL_ACCOUNT);
		if (!output.names)
			return MACH_RCV_BODY_ERROR;
		output.added = output.names + msg->ool_count;
	}
	result = macho_receive_ool_ports(ipc, msg, &output);
	if (!result)
		result = macho_receive_inline_ports(ipc, msg, buffer, size, stash);
	if (result)
		macho_receive_ool_ports_rollback(ipc, msg, &output);
	kvfree(output.names);
	return result;
}

static int macho_msg_receive_expected(struct macho_ipc *ipc, void __user *buffer,
				      u32 capacity, u32 name, u32 options, u32 timeout,
				      struct macho_endpoint *expected, u32 *actual, u64 *priority,
				      u16 *importance, struct macho_receive_aux *aux,
				      struct macho_sync_ipc_stash *stash, bool *has_more)
{
	struct macho_endpoint *endpoint, *selected = NULL;
	struct macho_msg_header *header;
	struct macho_msg *msg;
	unsigned int size;
	bool report_header = !actual && (options & MACHO_KEVENT_LARGE);
	bool fast_done = false;
	u32 required, receive_epoch;
	u32 transferred_name = 0, reply_name = 0, voucher_name = 0;
	bool reply_added = false, transferred_added = false, voucher_added = false;
	u64 context;
	int result = KERN_SUCCESS;

	if (has_more)
		*has_more = false;
	if (report_header)
		actual = &required;

	/*
	 * A direct strict receive on a special reply port requires its owner.
	 * An ordinary strict receive applies to the incoming request's reply
	 * context, which comes from its voucher. The BANK vouchers accepted
	 * by macho_bank_send_right carry no persona.
	 */
	endpoint = macho_receive_begin(ipc, name, expected, &context, &receive_epoch,
				       !expected && (options & MACH_MSG_STRICT_REPLY),
				       options, timeout, capacity, actual, aux,
				       has_more, &msg, &result, &fast_done);
	if (!fast_done) {
		if (!endpoint)
			return MACH_RCV_INVALID_NAME;

		if (endpoint->port_set)
			result = macho_set_take(ipc, endpoint, &msg, options, timeout, capacity,
						actual, &name, &context, &selected, aux);
		else
			result = macho_endpoint_take(endpoint, &msg, receive_epoch, options,
						     timeout, capacity, actual, aux);
	}
	if (result == MACH_RCV_TOO_LARGE && report_header) {
		struct macho_msg_header __user *out = buffer;

		if ((options & MACHO_KEVENT_LARGE_IDENTITY) &&
		    capacity >= offsetofend(struct macho_msg_header, local) &&
		    put_user(name, &out->local))
			result = MACH_RCV_INVALID_DATA;
		if (capacity >= offsetofend(struct macho_msg_header, size) &&
		    put_user(required, &out->size))
			result = MACH_RCV_INVALID_DATA;
		if (aux && aux->buffer &&
		    put_user(aux->actual, &((struct macho_msg_aux_header __user *)aux->buffer)->size))
			result = MACH_RCV_INVALID_DATA;
	}
	if (result)
		goto finish;

	/* Task-bound notifications also carry no transferred body descriptor. */
	if (msg->hid_owner && msg->hid_owner != current->mm) {
		result = MACH_RCV_BODY_ERROR;
		goto out;
	}
	size = msg->size + macho_message_trailer(msg, options, context);
	header = (struct macho_msg_header *)msg->data;
	if (macho_receive_too_large(msg, size, capacity, aux)) {
		result = macho_short_receive(buffer, capacity, name, msg, options, actual, aux);
		goto out;
	}
	/*
	 * Copy aux before publishing any receive-side rights. If the aux
	 * address faults, the message can be discarded without leaking names.
	 */
	if (aux && macho_copy_aux(aux, buffer, size, msg->aux)) {
		result = MACH_RCV_INVALID_DATA;
		goto out;
	}
	header->local = name;
	if (msg->reply_endpoint) {
		reply_name = macho_endpoint_send_name(ipc, msg->reply_endpoint,
						      !msg->reply_send, &reply_added);
		if (!reply_name) {
			result = MACH_RCV_BODY_ERROR;
			goto out;
		}
		header->bits = (header->bits & ~0xffU) |
			(msg->reply_send ? MACH_MSG_TYPE_PORT_SEND :
					   MACH_MSG_TYPE_PORT_SEND_ONCE);
		header->remote = reply_name;
	} else if (msg->notify_remote_name) {
		struct macho_ipc_port *port;

		mutex_lock(&ipc->lock);
		port = macho_port_find(ipc, msg->notify_remote_name);
		if (port && port->refs) {
			if (port->refs < U16_MAX) {
				port->refs++;
				reply_added = true;
			}
			reply_name = port->name;
		}
		mutex_unlock(&ipc->lock);
		if (reply_name) {
			header->bits |= MACH_MSG_TYPE_PORT_SEND;
			header->remote = reply_name;
		}
	}
	if (msg->bank_voucher && (options & MACHO_KEVENT_VOUCHER)) {
		voucher_name = macho_bank_receive(ipc, msg, &voucher_added);
		if (!voucher_name) {
			result = MACH_RCV_HEADER_ERROR | MACH_MSG_IPC_SPACE;
			goto rollback;
		}
		header->bits |= MACH_MSG_TYPE_PORT_SEND << MACH_MSG_VOUCHER_SHIFT;
		header->voucher = voucher_name;
	}
	if (msg->bank_reply_adopted) {
		struct macho_port_reply *reply = (void *)msg->data;

		voucher_name = macho_bank_reply_name(ipc, msg->bank_reply, &voucher_added);
		if (!voucher_name) {
			result = MACH_RCV_HEADER_ERROR | MACH_MSG_IPC_SPACE;
			goto rollback;
		}
		reply->descriptor.name = voucher_name;
	}
	if (msg->transfer_endpoint || msg->transferred_kind != MACHO_PORT_LOCAL) {
		struct macho_port_reply *reply = (void *)msg->data;

		if (msg->transfer_endpoint) {
			transferred_name = macho_endpoint_send_name(ipc, msg->transfer_endpoint,
								    !msg->transfer_send,
								    &transferred_added);
		} else {
			transferred_name = macho_transfer_port_get(ipc, msg->transferred_kind,
								   msg->transferred_value, NULL,
								   msg->registration_send,
								   &transferred_added);
		}
		if (!transferred_name) {
			result = MACH_RCV_BODY_ERROR;
			goto rollback;
		}
		msg->registration_send = NULL; /* Ownership moved into the name. */
		if (msg->transferred_kind == MACHO_PORT_IO_CONNECTION ||
		    msg->transferred_kind == MACHO_PORT_MEMORY_ENTRY || msg->hid_owner)
			msg->transferred_value = 0; /* Ownership moved into the name. */
		reply->descriptor.name = transferred_name;
	}
	if (msg->registered_reply)
		result = macho_receive_registered_ports(ipc, msg, buffer, size);
	else if (msg->inline_count || msg->ool_data_count || msg->ool_port_count)
		result = macho_receive_descriptors(ipc, msg, buffer, size, stash);
	else if (copy_to_user(buffer, msg->data, size))
		result = MACH_RCV_INVALID_DATA;
	if (result)
		goto rollback;
	if (actual)
		*actual = size;
	if (priority)
		*priority = (u64)msg->priority << 32 | msg->override_priority;
	if (importance)
		*importance = msg->importance;
	goto out;
rollback:
	if (transferred_added)
		macho_transfer_port_put(ipc, transferred_name);
	if (reply_added)
		macho_transfer_port_put(ipc, reply_name);
	if (voucher_added)
		macho_transfer_port_put(ipc, voucher_name);
out:
	if (result == MACH_RCV_INVALID_DATA && aux)
		aux->actual = 0;
	/* Failed copyout leaves the dequeued request's reply right unclaimed. */
	if (result)
		macho_msg_abandon(msg);
	else
		macho_msg_free(msg);
finish:
	/* Capture the actual selection. A subsequent set peek could see a
	 * different member after a concurrent receive or membership change.
	 */
	if (result == MACH_RCV_TOO_LARGE && aux && (options & MACHO_KEVENT_LARGE_IDENTITY))
		aux->receiver = name;
	if (selected)
		macho_receive_end(selected, NULL);
	if (endpoint)
		macho_receive_end(endpoint, has_more);
	if (has_more && result == MACH_RCV_PORT_CHANGED)
		*has_more = true;
	return result;
}

int macho_msg_receive(struct macho_ipc *ipc, void __user *buffer,
			     u32 capacity, u32 name, u32 options, u32 timeout)
{
	return macho_msg_receive_expected(ipc, buffer, capacity, name, options, timeout,
					  NULL, NULL, NULL, NULL, NULL, NULL, NULL);
}

int macho_kevent_receive(struct macho_endpoint *endpoint, struct macho_kevent *event,
			 void __user *buffer, u32 capacity, u16 *importance,
			 struct macho_sync_ipc_stash *stash, bool *has_more)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_receive_aux aux = { .linear = true };
	u32 actual = 0;
	int result;

	result = macho_msg_receive_expected(ipc, buffer, capacity, event->ident,
					    event->fflags | MACH_RCV_TIMEOUT, 0, endpoint,
					    &actual, &event->ext[2], importance, &aux,
					    stash, has_more);
	event->data = aux.receiver;
	event->ext[1] = actual;
	event->ext[3] = aux.actual;
	return result;
}

static bool macho_message_options_valid(u32 options)
{
	const u32 large = MACHO_KEVENT_LARGE | MACHO_KEVENT_LARGE_IDENTITY;
	/* MACH_RCV_GUARDED_DESC advertises a capability on both sends and receives.
	 * Ordinary port descriptors keep their wire format and copyout semantics.
	 */
	const u32 supported = large | MACH_SEND_MSG | MACH_RCV_MSG | MACH_SEND_TIMEOUT |
			      MACH_RCV_TIMEOUT | MACHO_KEVENT_VOUCHER | MACHO_KEVENT_TRAILER_MASK |
			      MACH_SEND_NOTIFY | MACH_SEND_NOIMPORTANCE | MACHO_KEVENT_GUARDED_DESC;

	if (options & ~supported || !(options & (MACH_SEND_MSG | MACH_RCV_MSG)))
		return false;
	/* Servers may retain their receive trailer selection when sending a reply. */
	if (!(options & MACH_RCV_MSG) &&
	    (options & (large | MACH_RCV_TIMEOUT | MACHO_KEVENT_VOUCHER)))
		return false;
	if (!(options & MACH_SEND_MSG) && (options & (MACH_SEND_TIMEOUT | MACH_SEND_NOTIFY |
						     MACH_SEND_NOIMPORTANCE)))
		return false;
	/* Trailer elements are a field, not independent option bits. */
	if ((options & MACHO_KEVENT_TRAILER_MASK) > MACH_RCV_TRAILER_CTX &&
	    (options & MACHO_KEVENT_TRAILER_MASK) != MACHO_KEVENT_TRAILER_AV)
		return false;
	return true;
}

struct macho_direct_reply {
	void __user *buffer;
	u64 context;
	u32 capacity, rcv_name, options, receive_epoch;
	int result;
	bool eligible, delivered;
};

static int macho_msg_send_dispatch(struct macho_ipc *ipc, void __user *buffer,
				   const struct macho_msg_header *header, u32 descriptors,
				   u64 send_mode, u32 options, u32 timeout,
				   struct macho_watch_wait *wait,
				   const struct macho_msg_vectors *vectors,
				   struct macho_direct_reply *direct,
				   const void *prefetched);

static int macho_msg_route(struct macho_ipc *ipc, void __user *buffer,
			   const struct macho_msg_header *packed,
			   u32 capacity, u32 name, u32 descriptors, u64 send_mode,
			   u32 options, u32 timeout, const struct macho_msg_vectors *vectors,
			   const void *prefetched)
{
	struct macho_watch_wait wait = {};
	struct macho_receive_aux aux = {};
	struct macho_direct_reply direct = {};
	struct macho_direct_reply *directp = NULL;
	int result;

	if (options & MACH_SEND_MSG) {
		void __user *send_buffer = vectors ? u64_to_user_ptr(vectors->msg.data) : buffer;

		if ((options & (MACH_SEND_MSG | MACH_RCV_MSG)) ==
		    (MACH_SEND_MSG | MACH_RCV_MSG) &&
		    !vectors && !(options & MACH_RCV_SYNC_WAIT) &&
		    packed->local && packed->local == name) {
			direct = (struct macho_direct_reply) {
				.buffer = buffer,
				.capacity = capacity,
				.rcv_name = name,
				.options = options,
			};
			directp = &direct;
		}

		result = macho_msg_send_dispatch(ipc, send_buffer, packed, descriptors,
						 send_mode, options, timeout,
						 options & MACH_RCV_SYNC_WAIT ? &wait : NULL,
						 vectors, directp, prefetched);
		if (result)
			goto finish;
		if (direct.delivered) {
			result = direct.result;
			goto finish;
		}
	}

	if (!(options & MACH_RCV_MSG)) {
		result = KERN_SUCCESS;
		goto finish;
	}

	/* Receive-side argument errors must not undo a successful send. */
	if (vectors) {
		result = MACH_RCV_INVALID_ARGUMENTS;
		if (!vectors->receive_count)
			goto finish;
		if (vectors->receive_count == 2) {
			aux.buffer = u64_to_user_ptr(vectors->aux.receive ?: vectors->aux.data);
			aux.capacity = vectors->aux.receive_size;
			if (!aux.buffer || aux.capacity < sizeof(struct macho_msg_aux_header))
				goto finish;
		}
		buffer = u64_to_user_ptr(vectors->msg.receive ?: vectors->msg.data);
		capacity = vectors->msg.receive_size;
	}
	if (options & MACH_RCV_SYNC_WAIT) {
		struct macho_ipc_port *reply, *notify;

		scoped_guard(mutex, &ipc->lock) {
			reply = macho_port_find(ipc, name);
			if (!reply || !reply->receive) {
				result = MACH_RCV_INVALID_NAME;
				goto finish;
			}
			if (!macho_owns_special_reply(reply) || packed->remote == U32_MAX) {
				result = MACH_RCV_INVALID_NOTIFY;
				goto finish;
			}
			/* The peer's send right may have vanished since the send. */
			notify = macho_port_find(ipc, packed->remote);
			if (notify && notify->refs && !notify->send_once &&
			    notify->endpoint && !READ_ONCE(notify->endpoint->dead)) {
				macho_special_reply_link(reply->endpoint);
				if (!wait.port)
					macho_watch_begin(notify->endpoint, &wait);
			}
		}
	}
	result = macho_msg_receive_expected(ipc, buffer, capacity, name, options, timeout,
					    NULL, NULL, NULL, NULL, vectors ? &aux : NULL,
					    NULL, NULL);
finish:
	macho_watch_end(&wait);
	return result;
}

static int macho_msg_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	u32 options = regs->si, timeout = regs->r9, descriptors = 0;
	u32 size = regs->dx;
	unsigned long slot;
	u64 priority;
	bool send = options & MACH_SEND_MSG;
	struct macho_msg_header header = {};
	u8 inline_buf[128] __aligned(8);
	const void *prefetched = NULL;
	void __user *buffer = (void __user *)regs->di;
	int result;

	/* The x86-64 Mach trap frame puts argument seven above the return slot. */
	if (check_add_overflow(regs->sp, 8UL, &slot) ||
	    get_user(priority, (u64 __user *)slot))
		return KERN_INVALID_ARGUMENT;

	options &= ~MACH_SEND_SYNC_BOOTSTRAP_CHECKIN;
	if (!macho_message_options_valid(options))
		return send ? MACH_SEND_INVALID_OPTIONS : MACH_RCV_INVALID_ARGUMENTS;
	if ((u32)priority)
		return send ? MACH_SEND_INVALID_NOTIFY : MACH_RCV_INVALID_NOTIFY;

	if (send) {
		result = macho_msg_send_size(size);
		if (result)
			return result;
		/*
		 * Copy small inline messages in one user access; fall back to
		 * header-only copy on fault so layout/kobject errors keep order.
		 */
		if (likely(size <= sizeof(inline_buf) &&
			   !copy_from_user(inline_buf, buffer, size))) {
			memcpy(&header, inline_buf, sizeof(header));
			if ((header.bits & MACH_MSGH_BITS_COMPLEX) &&
			    size >= sizeof(struct macho_inline_port_body))
				descriptors = ((const struct macho_inline_port_body *)
					       inline_buf)->count;
			prefetched = inline_buf;
		} else if (size >= sizeof(struct macho_inline_port_body)) {
			struct macho_inline_port_body base;

			if (copy_from_user(&base, buffer, sizeof(base)))
				return MACH_SEND_INVALID_DATA;
			header = base.header;
			if (header.bits & MACH_MSGH_BITS_COMPLEX)
				descriptors = base.count;
		} else if (copy_from_user(&header, buffer, sizeof(header))) {
			return MACH_SEND_INVALID_DATA;
		}

		/* Legacy MIG stubs can leave msgh_size unset on send. */
		header.size = size;
		result = macho_msg_send_layout(&header, descriptors);
		if (result)
			return result;

	}
	return macho_msg_route(ipc, buffer, &header, (u32)regs->r10, (u32)regs->r8,
			       descriptors, 0, options, timeout, NULL, prefetched);
}

static unsigned int macho_count_cores(const struct cpumask *cpus)
{
	unsigned int count = 0, cpu;

	for_each_cpu(cpu, cpus) {
		unsigned int first = cpumask_first_and(topology_sibling_cpumask(cpu), cpus);

		/* Offline CPUs without topology are counted conservatively. */
		if (first == cpu || first >= nr_cpu_ids)
			count++;
	}
	return count;
}

bool macho_cpu_has_avx_state(void)
{
	return boot_cpu_has(X86_FEATURE_AVX) &&
	       cpu_has_xfeatures(XFEATURE_MASK_YMM, NULL);
}

bool macho_cpu_has_avx512_state(void)
{
	return macho_cpu_has_avx_state() &&
	       boot_cpu_has(X86_FEATURE_AVX512F) &&
	       cpu_has_xfeatures(XFEATURE_MASK_AVX512, NULL);
}

static bool macho_cpu_has_x86_64h(void)
{
	/* Check Darwin's Haswell instruction subset and usable YMM state. */
	return boot_cpu_has(X86_FEATURE_FMA) &&
	       boot_cpu_has(X86_FEATURE_XMM4_2) &&
	       boot_cpu_has(X86_FEATURE_MOVBE) &&
	       boot_cpu_has(X86_FEATURE_POPCNT) &&
	       macho_cpu_has_avx_state() &&
	       boot_cpu_has(X86_FEATURE_ABM) &&
	       boot_cpu_has(X86_FEATURE_BMI1) &&
	       boot_cpu_has(X86_FEATURE_AVX2) &&
	       boot_cpu_has(X86_FEATURE_BMI2);
}

/* Darwin x86 grading with only the executable ABI implemented here. */
unsigned int macho_cpu_grade(u32 type, u32 subtype)
{
	if (type != MACH_CPU_TYPE_X86_64)
		return 0;

	switch (subtype & ~MACH_CPU_SUBTYPE_MASK) {
	case MACH_CPU_SUBTYPE_X86_64_ALL:
		return 2;
	case MACH_CPU_SUBTYPE_X86_64_H:
		return macho_cpu_has_x86_64h() ? 3 : 0;
	default:
		return 0;
	}
}

void macho_host_basic_info(struct macho_host_basic_info *info)
{
	cpus_read_lock();
	info->logical_cpu = num_online_cpus();
	info->logical_cpu_max = num_present_cpus();
	info->physical_cpu = macho_count_cores(cpu_online_mask);
	info->physical_cpu_max = macho_count_cores(cpu_present_mask);
	cpus_read_unlock();

	info->avail_cpus = info->logical_cpu;
	info->max_cpus = info->logical_cpu_max;
	info->cpu_type = MACH_CPU_TYPE_X86;
	info->cpu_subtype = macho_cpu_has_x86_64h() ? MACH_CPU_SUBTYPE_X86_64_H :
						    MACH_CPU_SUBTYPE_X86_ARCH1;
	if (info->physical_cpu < info->logical_cpu)
		info->cpu_threadtype = MACH_CPU_THREADTYPE_INTEL_HTT;
	info->max_mem = (u64)totalram_pages() << PAGE_SHIFT;
	info->memory_size = min_t(u64, info->max_mem, SZ_2G);
}

/*
 * Darwin priority-scale bounds reported by HOST_PRIORITY_INFO on the reference
 * guest. Linux scheduling policy remains independent of this Mach ABI.
 */
static const struct macho_host_priority_info macho_host_priorities = {
	.kernel = 80,
	.system = 80,
	.server = 64,
	.user = 31,
	.depress = 0,
	.idle = 0,
	.minimum = 0,
	.maximum = 79,
};

static int macho_host_info_payload(struct macho_host_info_reply *reply,
				   u32 flavor, u32 capacity, size_t *out_size)
{
	switch (flavor) {
	case HOST_BASIC_INFO:
		if (capacity < sizeof(reply->info.basic) / sizeof(u32))
			return KERN_FAILURE;
		macho_host_basic_info(&reply->info.basic);
		*out_size = sizeof(reply->info.basic);
		return KERN_SUCCESS;
	case 3: /* HOST_SCHED_INFO */
		if (capacity < sizeof(reply->info.sched) / sizeof(u32))
			return KERN_FAILURE;
		reply->info.sched.min_timeout = 1;
		reply->info.sched.min_quantum = 10;
		*out_size = sizeof(reply->info.sched);
		return KERN_SUCCESS;
	case HOST_PRIORITY_INFO:
		if (capacity < sizeof(reply->info.priority) / sizeof(u32))
			return KERN_FAILURE;
		reply->info.priority = macho_host_priorities;
		*out_size = sizeof(reply->info.priority);
		return KERN_SUCCESS;
	case 7: /* HOST_SEMAPHORE_TRAPS */
	case 8: /* HOST_MACH_MSG_TRAP */
		*out_size = 0;
		return KERN_SUCCESS;
	case 9: /* HOST_VM_PURGABLE */
		if (capacity < sizeof(reply->info.purgable) / sizeof(u32))
			return KERN_FAILURE;
		memset(reply->info.purgable, 0, sizeof(reply->info.purgable));
		*out_size = sizeof(reply->info.purgable);
		return KERN_SUCCESS;
	case 11: /* HOST_CAN_HAS_DEBUGGER */ {
		u32 dbg = 1;

		if (capacity < 1)
			return KERN_FAILURE;
		memcpy(reply->info.purgable, &dbg, sizeof(dbg));
		*out_size = sizeof(dbg);
		return KERN_SUCCESS;
	}
	case 12: /* HOST_PREFERRED_USER_ARCH */ {
		u32 arch[2] = { 0x01000007U /* CPU_TYPE_X86_64 */, 3U /* CPU_SUBTYPE_X86_64_ALL */ };

		if (capacity < 2)
			return KERN_FAILURE;
		memcpy(reply->info.purgable, arch, sizeof(arch));
		*out_size = sizeof(arch);
		return KERN_SUCCESS;
	}
	default:
		return KERN_INVALID_ARGUMENT;
	}
}

static void macho_format_direct_trailer(struct macho_av_trailer *av, u32 trailer_size,
					u64 context, u32 seq, u32 pidversion)
{
	struct macho_audit_trailer *trailer = &av->audit;
	struct user_namespace *ns;
	const struct cred *sender;

	trailer->header.type = 0;
	trailer->header.size = trailer_size;
	if (likely(trailer_size == sizeof(trailer->header)))
		return;
	if (trailer_size >= offsetofend(struct macho_av_trailer, context))
		memcpy(av->context, &context, sizeof(context));
	trailer->sequence = seq;
	if (trailer_size == offsetofend(struct macho_audit_trailer, sequence))
		return;

	ns = current_user_ns();
	sender = unlikely(darwin_task_ro(current)->cred_assumed) ?
		 macho_get_task_cred(current) : get_current_cred();
	trailer->sender[0] = from_kuid_munged(ns, sender->euid);
	trailer->sender[1] = from_kgid_munged(ns, sender->egid);
	if (trailer_size > offsetofend(struct macho_audit_trailer, sender)) {
		kuid_t login_uid;
		u32 session;

		macho_audit_token(&login_uid, &session);
		trailer->audit[0] = from_kuid(ns, login_uid);
		trailer->audit[1] = trailer->sender[0];
		trailer->audit[2] = trailer->sender[1];
		trailer->audit[3] = from_kuid_munged(ns, sender->uid);
		trailer->audit[4] = from_kgid_munged(ns, sender->gid);
		trailer->audit[5] = task_tgid_vnr(current);
		trailer->audit[6] = session;
		trailer->audit[7] = pidversion;
	}
	put_cred(sender);
}

static bool macho_rpc_direct_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   const void *data, unsigned int size)
{
	struct macho_direct_reply *direct = rpc->direct;
	struct macho_endpoint *reply_ep = *rpc->reply;
	const struct macho_msg_header *in_hdr = data;
	u32 trailer_size = macho_trailer_size(direct->options);
	struct macho_av_trailer trailer = {};
	u8 stack_buf[512 + sizeof(trailer)];
	u32 total_size, seq;
	bool failed;

	if (size < sizeof(*in_hdr) || (in_hdr->bits & MACH_MSGH_BITS_COMPLEX) ||
	    check_add_overflow(size, trailer_size, &total_size) ||
	    total_size > direct->capacity)
		return false;

	mutex_lock(&reply_ep->lock);
	if (unlikely(reply_ep->dead || reply_ep->receive_in_transit ||
		     reply_ep->receive_epoch != direct->receive_epoch ||
		     !list_empty(&reply_ep->messages))) {
		mutex_unlock(&reply_ep->lock);
		return false;
	}
	seq = reply_ep->sequence++;
	reply_ep->generation++;
	if (reply_ep->special_reply) {
		reply_ep->sync_linked = false;
		reply_ep->sync_ipc_note = NULL;
	}
	mutex_unlock(&reply_ep->lock);

	*rpc->reply = NULL;
	macho_send_once_release(reply_ep);
	macho_endpoint_put(reply_ep);

	macho_format_direct_trailer(&trailer, trailer_size, direct->context,
				    seq, ipc->pidversion);
	if (likely(size <= 512)) {
		struct macho_msg_header *out_hdr = (void *)stack_buf;

		memcpy(stack_buf, data, size);
		out_hdr->local = direct->rcv_name;
		memcpy(stack_buf + size, &trailer, trailer_size);
		failed = copy_to_user(direct->buffer, stack_buf, total_size) != 0;
	} else {
		struct macho_msg_header hdr = *in_hdr;

		hdr.local = direct->rcv_name;
		failed = copy_to_user(direct->buffer, &hdr, sizeof(hdr)) ||
			 copy_to_user(direct->buffer + sizeof(hdr),
				      (const u8 *)data + sizeof(hdr),
				      size - sizeof(hdr)) ||
			 copy_to_user(direct->buffer + size, &trailer, trailer_size);
	}
	direct->delivered = true;
	direct->result = failed ? MACH_RCV_INVALID_DATA : KERN_SUCCESS;
	return true;
}

int macho_rpc_reply_with_endpoint(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   const void *data, unsigned int size,
			   enum macho_port_kind transferred_kind, u64 value,
			   struct macho_endpoint *transfer,
			   struct macho_endpoint *registration_send)
{
	struct macho_msg *msg;

	if (likely(rpc->direct && rpc->direct->eligible && *rpc->reply &&
		   transferred_kind == MACHO_PORT_LOCAL &&
		   !transfer && !registration_send) &&
	    macho_rpc_direct_reply(ipc, rpc, data, size))
		return KERN_SUCCESS;

	if (transferred_kind != MACHO_PORT_IO_SERVICE && macho_io_registry_port(transferred_kind)) {
		struct macho_io_service *service = macho_io_service_lookup(transferred_kind, value);

		if (service) {
			/* Every provider route exports the same retained registry identity. */
			transferred_kind = MACHO_PORT_IO_SERVICE;
			value = (unsigned long)service;
		}
	}
	msg = macho_msg_alloc_user(size, false, 0, 0, NULL);
	if (!msg) {
		macho_send_drop(registration_send);
		macho_io_abort_transfer(transferred_kind, value);
		if (transferred_kind == MACHO_PORT_MEMORY_ENTRY)
			macho_memory_entry_put((void *)(unsigned long)value);
		return MACH_SEND_NO_BUFFER;
	}
	msg->registration_send = registration_send;
	msg->transferred_kind = transferred_kind;
	msg->transferred_value = value;
	if (transferred_kind == MACHO_PORT_IO_HID_CONNECTION ||
	    transferred_kind == MACHO_PORT_IO_ACCELERATION_CLIENT ||
	    transferred_kind == MACHO_PORT_IO_REIMS_CLIENT ||
	    transferred_kind == MACHO_PORT_IO_REIMS_PIPE ||
	    transferred_kind == MACHO_PORT_IO_POINTER_CONNECTION ||
	    transferred_kind == MACHO_PORT_IO_NOTIFICATION ||
	    transferred_kind == MACHO_PORT_IO_SERVICE_ITERATOR) {
		/* Task-bound replies also commit value ownership through hid_owner. */
		msg->hid_owner = current->mm;
		mmgrab(msg->hid_owner);
	}
	if (transfer) {
		const struct macho_port_reply *reply = data;

		/* Only kernel-built port replies can supply a transfer endpoint. */
		msg->transfer_send = reply->descriptor.disposition != MACH_MSG_TYPE_PORT_SEND_ONCE;
		if (msg->transfer_send) {
			msg->transfer_endpoint = macho_send_hold(transfer);
		} else {
			atomic_inc(&transfer->send_once_holders);
			msg->transfer_endpoint = macho_endpoint_get(transfer);
		}
	}
	memcpy(msg->data, data, size);
	return macho_rpc_publish(rpc, msg);
}

int macho_rpc_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   const void *data, unsigned int size,
			   enum macho_port_kind transferred_kind, u64 value)
{
	return macho_rpc_reply_with_endpoint(ipc, rpc, data, size, transferred_kind,
					     value, NULL, NULL);
}

int macho_rpc_error(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   s32 request_id, u32 error)
{
	struct macho_mig_result reply = {
		.header = macho_reply_header(rpc, request_id, sizeof(reply)),
		.result = error,
	};

	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_restartable_compare(const void *a, const void *b)
{
	const struct macho_restartable_range *left = a, *right = b;

	if (left->location != right->location)
		return left->location < right->location ? -1 : 1;
	return (int)left->length - (int)right->length;
}

static int macho_restartable_register(struct macho_ipc *ipc,
				      const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 count;
	} prefix;
	struct macho_restartable_ranges *ranges;
	int result = KERN_INVALID_ARGUMENT;

	if (size < sizeof(prefix) ||
	    macho_rpc_read(rpc, 0, &prefix, sizeof(prefix)) ||
	    memcmp(prefix.ndr, macho_ndr, sizeof(prefix.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (prefix.count > 64 ||
	    size != sizeof(prefix) + prefix.count * sizeof(ranges->entries[0]))
		return MACH_SEND_INVALID_HEADER;
	if (!prefix.count)
		goto reply;

	ranges = kmalloc(struct_size(ranges, entries, prefix.count), GFP_KERNEL_ACCOUNT);
	if (!ranges) {
		result = KERN_RESOURCE_SHORTAGE;
		goto reply;
	}
	if (macho_rpc_read(rpc, sizeof(prefix), ranges->entries,
			   prefix.count * sizeof(ranges->entries[0]))) {
		kfree(ranges);
		return MACH_SEND_INVALID_DATA;
	}
	ranges->count = prefix.count;
	mutex_init(&ranges->sync_lock);
	sort(ranges->entries, ranges->count, sizeof(ranges->entries[0]),
	     macho_restartable_compare, NULL);
	for (unsigned int i = 0; i < ranges->count; i++) {
		const struct macho_restartable_range *entry = &ranges->entries[i];

		if (entry->flags || entry->length > SZ_4K || entry->recovery > SZ_4K ||
		    !entry->location || entry->location >= TASK_SIZE ||
		    max(entry->length, entry->recovery) >= TASK_SIZE - entry->location ||
		    (i + 1 < ranges->count &&
		     entry->location + entry->length > ranges->entries[i + 1].location))
			goto free;
	}

	mutex_lock(&ipc->lock);
	if (ipc->restartable || !thread_group_empty(current)) {
		result = KERN_NOT_SUPPORTED;
	} else {
		const struct macho_restartable_range *last =
			&ranges->entries[ranges->count - 1];

		WRITE_ONCE(ipc->restartable_min, ranges->entries[0].location);
		WRITE_ONCE(ipc->restartable_max, last->location + last->length);
		smp_store_release(&ipc->restartable, ranges);
		ranges = NULL;
		result = KERN_SUCCESS;
	}
	mutex_unlock(&ipc->lock);
free:
	kfree(ranges);
reply:
	return macho_rpc_error(ipc, rpc, MIG_RESTARTABLE_REGISTER, result);
}

static struct macho_restartable_ranges *macho_restartable_ranges_get(const struct macho_ipc *ipc)
{
	/* Pair with registration's publication of the initialized range table. */
	return smp_load_acquire(&ipc->restartable);
}

static unsigned long macho_restartable_recovery(const struct macho_ipc *ipc, unsigned long ip)
{
	const struct macho_restartable_ranges *ranges;

	if (likely(!ipc || ip < READ_ONCE(ipc->restartable_min) ||
		   ip >= READ_ONCE(ipc->restartable_max)))
		return 0;
	ranges = macho_restartable_ranges_get(ipc);
	if (!ranges)
		return 0;

	for (unsigned int i = 0; i < ranges->count; i++) {
		const struct macho_restartable_range *entry = &ranges->entries[i];

		if (ip <= entry->location)
			break;
		if (ip >= entry->location + entry->length)
			continue;
		return entry->location + entry->recovery;
	}
	return 0;
}

void macho_restartable_fixup(struct pt_regs *regs)
{
	struct darwin_task *dt = darwin_task(current);
	unsigned long recovery;

	/* Signal return also consumes a pending restart when restoring the saved PC. */
	if (dt)
		WRITE_ONCE(dt->restartable_pending, false);
	recovery = macho_restartable_recovery(darwin_mm_ipc(current->mm), instruction_pointer(regs));
	if (recovery)
		instruction_pointer_set(regs, recovery);
}

bool macho_restartable_fault_begin(struct pt_regs *regs)
{
	struct darwin_task *dt = darwin_task(current);

	lockdep_assert_irqs_disabled();
	if (!dt || !macho_restartable_recovery(darwin_mm_ipc(current->mm),
					       instruction_pointer(regs)))
		return false;

	smp_store_mb(dt->restartable_fault, true);
	return true;
}

void macho_restartable_fault_end(void)
{
	struct darwin_task *dt = darwin_task(current);

	/* Publish completion after the handler's last access to the old mapping. */
	smp_store_release(&dt->restartable_fault, false);
	wake_up_var(&dt->restartable_fault);
}

#ifdef CONFIG_SMP
static int macho_thread_running_cpu(struct task_struct *task, void *unused)
{
	return task_curr(task) ? task_cpu(task) : -1;
}

static void macho_restartable_ipi(void *unused)
{
	/*
	 * Interrupting user execution forces irqentry_exit_to_user_mode() ->
	 * arch_exit_to_user_mode_prepare(), and orders after any in-progress
	 * macho_restartable_fault_begin() that entered #PF with IRQs disabled.
	 */
}
#endif

static int macho_restartable_synchronize_threads(struct macho_restartable_ranges *ranges)
{
	int err = 0;
#ifdef CONFIG_SMP
	cpumask_var_t cpus;
#endif

	if (!mutex_trylock(&ranges->sync_lock))
		return KERN_ALREADY_WAITING;
#ifdef CONFIG_SMP
	if (!zalloc_cpumask_var(&cpus, GFP_KERNEL)) {
		mutex_unlock(&ranges->sync_lock);
		return KERN_RESOURCE_SHORTAGE;
	}
#endif

	for (;;) {
		struct task_struct *thread, *faulting = NULL;
		bool *fault_pending;

		read_lock(&tasklist_lock);
#ifndef CONFIG_SMP
		/* On UP every peer is off CPU until preemption is enabled. */
		preempt_disable();
#endif
		for_each_thread(current, thread) {
			struct darwin_task *tdt = darwin_task(thread);

			if (thread == current || !tdt || !macho_thread_is_user(thread) ||
			    thread->mm != current->mm)
				continue;
			WRITE_ONCE(tdt->restartable_pending, true);
			set_notify_resume(thread);
#ifndef CONFIG_SMP
			if (!faulting && READ_ONCE(tdt->restartable_fault))
				faulting = thread;
		}
		if (faulting)
			get_task_struct(faulting);
		read_unlock(&tasklist_lock);
		preempt_enable();
#else
		}
		read_unlock(&tasklist_lock);

		smp_mb();
		cpumask_clear(cpus);
		rcu_read_lock();
		for_each_thread(current, thread) {
			int cpu;

			if (thread == current || !macho_thread_is_user(thread) ||
			    READ_ONCE(thread->mm) != current->mm)
				continue;
			cpu = task_call_func(thread, macho_thread_running_cpu, NULL);
			if (cpu >= 0 && cpu != raw_smp_processor_id())
				__cpumask_set_cpu(cpu, cpus);
		}
		rcu_read_unlock();
		if (!cpumask_empty(cpus))
			smp_call_function_many(cpus, macho_restartable_ipi, NULL, true);

		read_lock(&tasklist_lock);
		for_each_thread(current, thread) {
			struct darwin_task *tdt = darwin_task(thread);

			if (thread == current || !tdt || thread->mm != current->mm)
				continue;
			if (smp_load_acquire(&tdt->restartable_fault)) {
				faulting = get_task_struct(thread);
				break;
			}
		}
		read_unlock(&tasklist_lock);
#endif
		if (!faulting)
			break;

		fault_pending = &darwin_task(faulting)->restartable_fault;
		/* Pair with fault completion before allowing the caller to reclaim memory. */
		err = wait_var_event_killable(fault_pending, !smp_load_acquire(fault_pending));
		put_task_struct(faulting);
		if (err)
			break;
	}
#ifdef CONFIG_SMP
	free_cpumask_var(cpus);
#endif
	mutex_unlock(&ranges->sync_lock);
	return err ? KERN_ABORTED : KERN_SUCCESS;
}

static int macho_restartable_synchronize(struct macho_ipc *ipc,
					 const struct macho_rpc *rpc)
{
	struct macho_restartable_ranges *ranges = macho_restartable_ranges_get(ipc);
	int result = KERN_SUCCESS;

	if (ranges && !thread_group_empty(current))
		result = macho_restartable_synchronize_threads(ranges);
	return macho_rpc_error(ipc, rpc, MIG_RESTARTABLE_SYNCHRONIZE, result);
}

static int macho_host_info(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_host_info_request request;
	struct macho_host_info_reply reply = {};
	size_t payload_size = 0;
	int kr;

	/* Packed mach_msg2 registers carry the authoritative header. */
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	kr = macho_host_info_payload(&reply, request.flavor, request.count, &payload_size);
	if (kr != KERN_SUCCESS)
		return macho_rpc_error(ipc, rpc, MIG_HOST_INFO, kr);

	reply.header = macho_reply_header(rpc, MIG_HOST_INFO,
		offsetof(struct macho_host_info_reply, info) + payload_size);
	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	reply.count = payload_size / sizeof(u32);
	return macho_rpc_reply(ipc, rpc, &reply, reply.header.size, MACHO_PORT_LOCAL, 0);
}

static int macho_host_kernel_version(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct {
		struct macho_mig_result result;
		u32 offset;
		u32 count;
		char version[512];
	} *reply __free(kfree) = kzalloc(sizeof(*reply), GFP_KERNEL_ACCOUNT);
	size_t len, aligned, total;

	if (!reply)
		return MACH_SEND_NO_BUFFER;
	len = scnprintf(reply->version, sizeof(reply->version),
			"Darwin Kernel Version 24.0.0: Linux %s; root:xnu-darwin-on-linux/RELEASE_X86_64",
			init_utsname()->release) + 1;
	aligned = ALIGN(len, 4);
	total = offsetof(typeof(*reply), version) + aligned;
	reply->result.header = macho_reply_header(rpc, MIG_HOST_KERNEL_VERSION, total);
	memcpy(reply->result.ndr, macho_ndr, sizeof(macho_ndr));
	reply->count = len;
	return macho_rpc_reply(ipc, rpc, reply, total, MACHO_PORT_LOCAL, 0);
}

#define MIG_HOST_PROCESSOR_INFO_REAL	204
#define MIG_HOST_STATISTICS_REAL	216

struct macho_host_processor_info_request {
	struct macho_msg_header header;
	u8 ndr[8];
	s32 flavor;
};

struct macho_host_processor_info_reply {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_ool_data_descriptor info;
	u8 ndr[8];
	u32 processor_count;
	u32 info_count;
};

static_assert(sizeof(struct macho_host_processor_info_request) == 36);
static_assert(sizeof(struct macho_host_processor_info_reply) == 60);

static void macho_cpu_load_ticks(int cpu, u32 ticks[4])
{
	const struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);
	u64 user_ns = kcs->cpustat[CPUTIME_USER];
	u64 nice_ns = kcs->cpustat[CPUTIME_NICE];
	u64 sys_ns = kcs->cpustat[CPUTIME_SYSTEM] + kcs->cpustat[CPUTIME_IRQ] +
		     kcs->cpustat[CPUTIME_SOFTIRQ] + kcs->cpustat[CPUTIME_STEAL];
	u64 idle_us = get_cpu_idle_time_us(cpu, NULL);
	u64 iowait_us = get_cpu_iowait_time_us(cpu, NULL);
	u64 idle_ns;

	if (idle_us != -1ULL) {
		idle_ns = idle_us * NSEC_PER_USEC;
		if (iowait_us != -1ULL)
			idle_ns += iowait_us * NSEC_PER_USEC;
	} else {
		idle_ns = kcs->cpustat[CPUTIME_IDLE] + kcs->cpustat[CPUTIME_IOWAIT];
	}

	/* CPU_STATE_USER=0, CPU_STATE_SYSTEM=1, CPU_STATE_IDLE=2, CPU_STATE_NICE=3 */
	ticks[0] = (u32)nsec_to_clock_t(user_ns);
	ticks[1] = (u32)nsec_to_clock_t(sys_ns);
	ticks[2] = (u32)nsec_to_clock_t(idle_ns);
	ticks[3] = (u32)nsec_to_clock_t(nice_ns);
}

static int macho_host_page_size(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				u32 req_id)
{
	struct {
		struct macho_mig_result result;
		u64 page_size;
	} __packed reply = {
		.page_size = PAGE_SIZE,
	};

	static_assert(sizeof(reply) == 44);
	reply.result.header = macho_reply_header(rpc, req_id, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_host_processor_info(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				     u32 req_id)
{
	struct macho_host_processor_info_request request;
	struct macho_host_processor_info_reply reply = {
		.header = macho_reply_header(rpc, req_id, sizeof(reply)),
		.descriptors = 1,
		.info = {
			.copy = MACH_MSG_VIRTUAL_COPY,
			.type = MACH_MSG_OOL_DESCRIPTOR,
		},
	};
	u32 *words __free(kvfree) = NULL;
	struct macho_msg *msg;
	unsigned int words_per_cpu, ncpus = 0, slot = 0;
	size_t byte_len;
	int cpu;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	if (request.flavor == 1) /* PROCESSOR_BASIC_INFO */
		words_per_cpu = 5;
	else if (request.flavor == 2) /* PROCESSOR_CPU_LOAD_INFO */
		words_per_cpu = 4;
	else
		return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);

	ncpus = max_t(unsigned int, num_online_cpus(), 1);
	byte_len = (size_t)ncpus * words_per_cpu * sizeof(u32);
	words = kvzalloc(byte_len, GFP_KERNEL_ACCOUNT);
	if (!words)
		return MACH_SEND_NO_BUFFER;

	for_each_online_cpu(cpu) {
		u32 *dst;

		if (slot >= ncpus)
			break;
		dst = words + slot * words_per_cpu;
		if (request.flavor == 1) {
			dst[0] = 7; /* CPU_TYPE_X86 */
			dst[1] = 3; /* CPU_SUBTYPE_X86_64_ALL */
			dst[2] = 1; /* running */
			dst[3] = slot;
			dst[4] = slot == 0 ? 1 : 0; /* is_main */
		} else {
			macho_cpu_load_ticks(cpu, dst);
		}
		slot++;
	}
	if (!slot) {
		if (request.flavor == 1) {
			words[0] = 7;
			words[1] = 3;
			words[2] = 1;
			words[4] = 1;
		}
		slot = 1;
		byte_len = words_per_cpu * sizeof(u32);
	} else {
		byte_len = (size_t)slot * words_per_cpu * sizeof(u32);
	}

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	reply.processor_count = slot;
	reply.info_count = slot * words_per_cpu;
	reply.info.size = byte_len;
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	msg->ool_data = (u8 *)no_free_ptr(words);
	msg->ool_data_count = 1;
	return macho_rpc_publish(rpc, msg);
}

struct macho_vm_statistics {
	u32 free_count;
	u32 active_count;
	u32 inactive_count;
	u32 wire_count;
	u32 zero_fill_count;
	u32 reactivations;
	u32 pageins;
	u32 pageouts;
	u32 faults;
	u32 cow_faults;
	u32 lookups;
	u32 hits;
	u32 purgeable_count;
	u32 purges;
	u32 speculative_count;
};

static_assert(sizeof(struct macho_vm_statistics) == 60);

struct macho_vm_statistics64 {
	u32 free_count;
	u32 active_count;
	u32 inactive_count;
	u32 wire_count;
	u64 zero_fill_count;
	u64 reactivations;
	u64 pageins;
	u64 pageouts;
	u64 faults;
	u64 cow_faults;
	u64 lookups;
	u64 hits;
	u64 purges;
	u32 purgeable_count;
	u32 speculative_count;
	u64 decompressions;
	u64 compressions;
	u64 swapins;
	u64 swapouts;
	u32 compressor_page_count;
	u32 throttled_count;
	u32 external_page_count;
	u32 internal_page_count;
	u64 total_uncompressed_pages_in_compressor;
	u64 swapped_count;
	u64 total_tag_storage_pages;
	u64 nontag_pageable_tag_storage_pages;
	u64 nontag_wired_tag_storage_pages;
	u64 free_tag_storage_pages;
	u64 tag_storing_tag_storage_pages;
	u64 total_tagged_pages;
	u64 resident_tagged_pages;
	u64 compressed_tagged_pages;
	u64 tagged_compressions;
	u64 tagged_decompressions;
	u64 compressed_tag_storage_bytes;
} __aligned(8);

static_assert(offsetof(struct macho_vm_statistics64, decompressions) == 96);
static_assert(offsetof(struct macho_vm_statistics64, swapped_count) == 152);
static_assert(offsetof(struct macho_vm_statistics64, total_tag_storage_pages) == 160);
static_assert(sizeof(struct macho_vm_statistics64) == 248);

static void macho_fill_vm_statistics64(struct macho_vm_statistics64 *vm)
{
	struct sysinfo si;
	unsigned long active_anon, inactive_anon, active_file, inactive_file;
	unsigned long slab_unreclaim, pagetables, kstack, mlock, wired;

	si_meminfo(&si);
	active_anon = global_node_page_state(NR_ACTIVE_ANON);
	inactive_anon = global_node_page_state(NR_INACTIVE_ANON);
	active_file = global_node_page_state(NR_ACTIVE_FILE);
	inactive_file = global_node_page_state(NR_INACTIVE_FILE);
	slab_unreclaim = global_node_page_state_pages(NR_SLAB_UNRECLAIMABLE_B);
	pagetables = global_node_page_state(NR_PAGETABLE);
	kstack = (global_node_page_state(NR_KERNEL_STACK_KB) << 10) >> PAGE_SHIFT;
	mlock = global_zone_page_state(NR_MLOCK);
	wired = slab_unreclaim + pagetables + kstack + mlock;

	vm->free_count = min_t(u64, si.freeram, U32_MAX);
	vm->active_count = min_t(u64, active_anon + active_file, U32_MAX);
	vm->inactive_count = min_t(u64, inactive_anon + inactive_file, U32_MAX);
	vm->wire_count = min_t(u64, wired, U32_MAX);
	vm->internal_page_count = min_t(u64, active_anon + inactive_anon, U32_MAX);
	vm->external_page_count = min_t(u64, active_file + inactive_file + si.sharedram,
					U32_MAX);

#ifdef CONFIG_VM_EVENT_COUNTERS
	{
		unsigned long ev[NR_VM_EVENT_ITEMS];

		all_vm_events(ev);
		vm->faults = ev[PGFAULT];
		vm->cow_faults = ev[PGFAULT] / 4;
		vm->pageins = ev[PGMAJFAULT];
		vm->pageouts = ev[PGPGOUT] >> (PAGE_SHIFT - 10);
		vm->reactivations = ev[PGACTIVATE];
		vm->swapins = ev[PSWPIN];
		vm->swapouts = ev[PSWPOUT];
	}
#endif
}

static int macho_host_statistics(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 u32 req_id, bool allow_64)
{
	struct macho_host_info_request request;
	struct {
		struct macho_mig_result result;
		u32 count;
		union {
			struct {
				s32 avenrun[3];
				s32 mach_factor[3];
			} load;
			struct macho_vm_statistics vm;
			u32 cpu_ticks[4];
			struct macho_vm_statistics64 vm64;
			s64 extmod[6];
		} data;
	} reply = {};
	u32 out_words = 0;
	unsigned int size;

	static_assert(offsetof(typeof(reply), data) == 40);
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	switch (request.flavor) {
	case 1: /* HOST_LOAD_INFO */ {
		unsigned long loads[3];
		unsigned int ncpus = max_t(unsigned int, num_online_cpus(), 1);

		if (request.count < 6)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		get_avenrun(loads, 0, 0);
		for (int i = 0; i < 3; i++) {
			reply.data.load.avenrun[i] = (s32)((loads[i] * 1000) >> FSHIFT);
			reply.data.load.mach_factor[i] =
				(s32)((ncpus * 1000UL * FIXED_1) / (FIXED_1 + loads[i]));
		}
		out_words = 6;
		break;
	}
	case 2: /* HOST_VM_INFO */ {
		struct macho_vm_statistics64 vm64 = {};

		if (request.count < 12)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		macho_fill_vm_statistics64(&vm64);
		reply.data.vm.free_count = vm64.free_count;
		reply.data.vm.active_count = vm64.active_count;
		reply.data.vm.inactive_count = vm64.inactive_count;
		reply.data.vm.wire_count = vm64.wire_count;
		reply.data.vm.zero_fill_count = min_t(u64, vm64.zero_fill_count, U32_MAX);
		reply.data.vm.reactivations = min_t(u64, vm64.reactivations, U32_MAX);
		reply.data.vm.pageins = min_t(u64, vm64.pageins, U32_MAX);
		reply.data.vm.pageouts = min_t(u64, vm64.pageouts, U32_MAX);
		reply.data.vm.faults = min_t(u64, vm64.faults, U32_MAX);
		reply.data.vm.cow_faults = min_t(u64, vm64.cow_faults, U32_MAX);
		reply.data.vm.lookups = min_t(u64, vm64.lookups, U32_MAX);
		reply.data.vm.hits = min_t(u64, vm64.hits, U32_MAX);
		reply.data.vm.purgeable_count = vm64.purgeable_count;
		reply.data.vm.purges = min_t(u64, vm64.purges, U32_MAX);
		reply.data.vm.speculative_count = vm64.speculative_count;
		out_words = request.count >= 15 ? 15 : (request.count >= 14 ? 14 : 12);
		break;
	}
	case 3: /* HOST_CPU_LOAD_INFO */ {
		int cpu;

		if (request.count < 4)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		for_each_online_cpu(cpu) {
			u32 ticks[4];

			macho_cpu_load_ticks(cpu, ticks);
			for (int i = 0; i < 4; i++)
				reply.data.cpu_ticks[i] += ticks[i];
		}
		out_words = 4;
		break;
	}
	case 4: /* HOST_VM_INFO64 */
		if (!allow_64)
			return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);
		if (request.count < 24)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		macho_fill_vm_statistics64(&reply.data.vm64);
		if (request.count >= 62)
			out_words = 62;
		else if (request.count >= 40)
			out_words = 40;
		else if (request.count >= 38)
			out_words = 38;
		else
			out_words = 24;
		break;
	case 5: /* HOST_EXTMOD_INFO64 */
		if (!allow_64)
			return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);
		if (request.count < 12)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		out_words = 12;
		break;
	case 6: /* HOST_EXPIRED_TASK_INFO */
		if (!allow_64)
			return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);
		if (request.count < 16)
			return macho_rpc_error(ipc, rpc, req_id, KERN_FAILURE);
		out_words = min_t(u32, request.count, 24);
		break;
	default:
		return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);
	}

	reply.count = out_words;
	size = offsetof(typeof(reply), data) + out_words * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, req_id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

struct macho_task_time {
	s32 seconds, microseconds;
};

struct macho_task_basic_info64 {
	s32 suspend_count;
	u64 virtual_size, resident_size;
	struct macho_task_time user_time, system_time;
	s32 policy;
} __packed __aligned(4);

struct macho_task_basic_info {
	u64 virtual_size, resident_size, resident_size_max;
	struct macho_task_time user_time, system_time;
	s32 policy, suspend_count;
};

static_assert(sizeof(struct macho_task_basic_info64) == 40);
static_assert(offsetof(struct macho_task_basic_info64, virtual_size) == 4);
static_assert(sizeof(struct macho_task_basic_info) == 48);

static struct macho_task_time macho_task_time_from_ns(u64 ns)
{
	u32 remainder;
	s32 seconds = div_u64_rem(ns, NSEC_PER_SEC, &remainder);

	return (struct macho_task_time) {
		.seconds = seconds,
		.microseconds = remainder / NSEC_PER_USEC,
	};
}

/* xnu/osfmk/mach/task_info.h, through TASK_VM_INFO_REV7_COUNT (#pragma pack(4)). */
struct macho_task_vm_info {
	u64 virtual_size;
	s32 region_count, page_size;
	u64 resident_size, resident_size_peak;
	u64 device, device_peak;
	u64 internal, internal_peak;
	u64 external, external_peak;
	u64 reusable, reusable_peak;
	u64 purgeable_volatile_pmap, purgeable_volatile_resident, purgeable_volatile_virtual;
	u64 compressed, compressed_peak, compressed_lifetime;
	/* rev1 */
	u64 phys_footprint;
	/* rev2 */
	u64 min_address, max_address;
	/* rev3 */
	s64 ledger_phys_footprint_peak;
	s64 ledger_purgeable_nonvolatile;
	s64 ledger_purgeable_novolatile_compressed;
	s64 ledger_purgeable_volatile;
	s64 ledger_purgeable_volatile_compressed;
	s64 ledger_tag_network_nonvolatile;
	s64 ledger_tag_network_nonvolatile_compressed;
	s64 ledger_tag_network_volatile;
	s64 ledger_tag_network_volatile_compressed;
	s64 ledger_tag_media_footprint;
	s64 ledger_tag_media_footprint_compressed;
	s64 ledger_tag_media_nofootprint;
	s64 ledger_tag_media_nofootprint_compressed;
	s64 ledger_tag_graphics_footprint;
	s64 ledger_tag_graphics_footprint_compressed;
	s64 ledger_tag_graphics_nofootprint;
	s64 ledger_tag_graphics_nofootprint_compressed;
	s64 ledger_tag_neural_footprint;
	s64 ledger_tag_neural_footprint_compressed;
	s64 ledger_tag_neural_nofootprint;
	s64 ledger_tag_neural_nofootprint_compressed;
	/* rev4 */
	u64 limit_bytes_remaining;
	/* rev5 */
	s32 decompressions;
	/* rev6 */
	s64 ledger_swapins;
	/* rev7 */
	s64 ledger_tag_neural_nofootprint_total;
	s64 ledger_tag_neural_nofootprint_peak;
} __packed __aligned(4);

#define MACH_VM_INFO_REV0_WORDS (offsetof(struct macho_task_vm_info, phys_footprint) / sizeof(u32))
#define MACH_VM_INFO_REV1_WORDS (offsetof(struct macho_task_vm_info, min_address) / sizeof(u32))
#define MACH_VM_INFO_REV2_WORDS (offsetof(struct macho_task_vm_info, ledger_phys_footprint_peak) / sizeof(u32))
#define MACH_VM_INFO_REV3_WORDS (offsetof(struct macho_task_vm_info, limit_bytes_remaining) / sizeof(u32))
#define MACH_VM_INFO_REV4_WORDS (offsetof(struct macho_task_vm_info, decompressions) / sizeof(u32))
#define MACH_VM_INFO_REV5_WORDS (offsetof(struct macho_task_vm_info, ledger_swapins) / sizeof(u32))
#define MACH_VM_INFO_REV6_WORDS (offsetof(struct macho_task_vm_info, ledger_tag_neural_nofootprint_total) / sizeof(u32))
#define MACH_VM_INFO_REV7_WORDS (sizeof(struct macho_task_vm_info) / sizeof(u32))
static_assert(MACH_VM_INFO_REV0_WORDS == 36);
static_assert(MACH_VM_INFO_REV1_WORDS == 38);
static_assert(MACH_VM_INFO_REV2_WORDS == 42);
static_assert(MACH_VM_INFO_REV3_WORDS == 84);
static_assert(MACH_VM_INFO_REV4_WORDS == 86);
static_assert(MACH_VM_INFO_REV5_WORDS == 87);
static_assert(MACH_VM_INFO_REV6_WORDS == 89);
static_assert(MACH_VM_INFO_REV7_WORDS == 93);

static void macho_task_memory_snapshot(const struct macho_task_target *target,
				       struct macho_task_vm_info *info, bool footprint)
{
	struct macho_ipc *ipc = target->ipc;
	struct mm_struct *mm = target->mm;
	unsigned long anon, external, rss, peak, reusable;

	mmap_read_lock(mm);
	anon = get_mm_counter_sum(mm, MM_ANONPAGES);
	external = get_mm_counter_sum(mm, MM_FILEPAGES) + get_mm_counter_sum(mm, MM_SHMEMPAGES);
	rss = anon + external;
	peak = max(rss, READ_ONCE(mm->hiwater_rss));
	info->virtual_size = (u64)mm->total_vm << PAGE_SHIFT;
	info->region_count = mm->map_count;
	info->page_size = PAGE_SIZE;
	info->resident_size = (u64)rss << PAGE_SHIFT;
	info->min_address = PAGE_SIZE;
	info->max_address = mm->task_size;
	reusable = min(anon, macho_reusable_pages(mm));
	anon -= reusable;
	info->reusable = (u64)reusable << PAGE_SHIFT;
	if (footprint)
		info->phys_footprint = macho_footprint_from_internal(mm, anon);
	mmap_read_unlock(mm);

	/*
	 * Approximate internal/external with anonymous and file/shmem RSS.
	 * Reusable pages remain resident but carry no internal charge.
	 * Linux swap entries are not a compressor ledger.
	 */
	info->internal = (u64)anon << PAGE_SHIFT;
	info->external = (u64)external << PAGE_SHIFT;
	scoped_guard(mutex, &ipc->lock) {
		ipc->reported_rss_peak = max(peak, ipc->reported_rss_peak);
		ipc->reported_internal_peak = max(anon, ipc->reported_internal_peak);
		ipc->reported_reusable_peak = max(reusable, ipc->reported_reusable_peak);
		info->reusable_peak = (u64)ipc->reported_reusable_peak << PAGE_SHIFT;
		ipc->reported_external_peak = max(external, ipc->reported_external_peak);
		info->resident_size_peak = (u64)ipc->reported_rss_peak << PAGE_SHIFT;
		info->internal_peak = (u64)ipc->reported_internal_peak << PAGE_SHIFT;
		info->external_peak = (u64)ipc->reported_external_peak << PAGE_SHIFT;
	}
	if (footprint)
		info->ledger_phys_footprint_peak =
			max_t(u64, info->phys_footprint, info->internal_peak);
}

static u32 macho_snap_vm_info_words(u32 count)
{
	if (count >= MACH_VM_INFO_REV7_WORDS)
		return MACH_VM_INFO_REV7_WORDS;
	if (count >= MACH_VM_INFO_REV6_WORDS)
		return MACH_VM_INFO_REV6_WORDS;
	if (count >= MACH_VM_INFO_REV5_WORDS)
		return MACH_VM_INFO_REV5_WORDS;
	if (count >= MACH_VM_INFO_REV4_WORDS)
		return MACH_VM_INFO_REV4_WORDS;
	if (count >= MACH_VM_INFO_REV3_WORDS)
		return MACH_VM_INFO_REV3_WORDS;
	if (count >= MACH_VM_INFO_REV2_WORDS)
		return MACH_VM_INFO_REV2_WORDS;
	if (count >= MACH_VM_INFO_REV1_WORDS)
		return MACH_VM_INFO_REV1_WORDS;
	return MACH_VM_INFO_REV0_WORDS;
}

static int macho_vm_info(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 count)
{
	struct {
		struct macho_mig_result result;
		u32 count;
		struct macho_task_vm_info info;
	} reply = {};
	struct macho_task_target target;
	unsigned int size;
	u32 result;

	static_assert(offsetof(typeof(reply), info) == 40);
	if (count < MACH_VM_INFO_REV0_WORDS)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);
	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_NAME, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, result);
	reply.count = macho_snap_vm_info_words(count);
	macho_task_memory_snapshot(&target, &reply.info, reply.count >= MACH_VM_INFO_REV1_WORDS);
	macho_task_target_put(&target);
	size = offsetof(typeof(reply), info) + reply.count * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, MIG_TASK_INFO, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static struct macho_task_basic_info macho_task_basic_snapshot(const struct macho_task_target *target)
{
	struct macho_task_basic_info info = { .policy = MACH_POLICY_TIMESHARE };
	struct macho_ipc *ipc = target->ipc;
	struct macho_task_vm_info vm;
	u64 user, system;

	info.suspend_count = macho_task_stop_count(target->mm);
	macho_task_memory_snapshot(target, &vm, false);
	info.virtual_size = vm.virtual_size;
	info.resident_size = vm.resident_size;
	info.resident_size_max = vm.resident_size_peak;

	/* A Mach task basic reply counts retired threads in this image only. */
	macho_retired_thread_times(target->leader->signal, &user, &system);
	if (user > ipc->retired_utime_base)
		info.user_time = macho_task_time_from_ns(user - ipc->retired_utime_base);
	if (system > ipc->retired_stime_base)
		info.system_time = macho_task_time_from_ns(system - ipc->retired_stime_base);
	return info;
}

static int macho_basic_info(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			    const struct macho_host_info_request *request)
{
	struct {
		struct macho_mig_result result;
		u32 count;
		union {
			struct macho_task_basic_info basic;
			struct macho_task_basic_info64 basic64;
		};
	} reply = {};
	bool legacy = request->flavor == MACH_TASK_BASIC_INFO_64;
	size_t info_size = legacy ? sizeof(reply.basic64) : sizeof(reply.basic);
	unsigned int size = offsetof(typeof(reply), basic) + info_size;
	struct macho_task_basic_info info;
	struct macho_task_target target;
	u32 result;

	reply.count = info_size / sizeof(u32);
	if (request->count < reply.count)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);

	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_NAME, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, result);
	info = macho_task_basic_snapshot(&target);
	macho_task_target_put(&target);
	if (legacy) {
		reply.basic64 = (struct macho_task_basic_info64) {
			.suspend_count = info.suspend_count,
			.virtual_size = info.virtual_size,
			.resident_size = info.resident_size,
			.user_time = info.user_time,
			.system_time = info.system_time,
			.policy = info.policy,
		};
	} else {
		reply.basic = info;
	}
	reply.result.header = macho_reply_header(rpc, MIG_TASK_INFO, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static void macho_task_audit_words(u32 token[8], const struct cred *cred, pid_t pid,
				   u32 version, kuid_t auid, u32 asid)
{
	struct user_namespace *ns = current_user_ns();

	token[0] = from_kuid(ns, auid);
	token[1] = from_kuid_munged(ns, cred->euid);
	token[2] = from_kgid_munged(ns, cred->egid);
	token[3] = from_kuid_munged(ns, cred->uid);
	token[4] = from_kgid_munged(ns, cred->gid);
	token[5] = pid;
	token[6] = asid;
	token[7] = version;
}

/* Resolve an existing task right at name flavor. */
static pid_t macho_task_port_pid(struct macho_ipc *ipc, u32 name, const struct macho_rpc *rpc, u32 *token)
{
	struct macho_task_target target;
	const struct cred *cred;
	u32 version, asid;
	kuid_t auid;
	pid_t pid;

	if (macho_task_target_get(ipc, rpc, name, MACHO_PORT_TASK_NAME, &target))
		return -1;

	pid = task_tgid_vnr(target.leader);
	version = target.ipc->pidversion;
	/*
	 * The held task right authorizes NAME-flavor queries, including after
	 * transfer to a different UID.  PID-based acquisition checks belong in
	 * task_name_for_pid, not in conversion of an existing capability.
	 */
	if (pid && token) {
		cred = macho_get_task_cred(target.thread);
		if (macho_audit_task_token(target.thread, &auid, &asid) &&
		    macho_task_name_thread_matches(target.thread, cred, version))
			macho_task_audit_words(token, cred, pid, version, auid, asid);
		else
			pid = -1;
		put_cred(cred);
	}
	macho_task_target_put(&target);
	return pid ?: -1;
}

static int macho_pid_for_task(struct macho_ipc *ipc, u32 name, pid_t __user *out)
{
	pid_t pid;

	if (name == MACH_TASK_SELF_NAME) {
		guard(mutex)(&ipc->lock);
		pid = ipc->task_refs ? task_tgid_vnr(current) : -1;
	} else {
		pid = macho_task_port_pid(ipc, name, NULL, NULL);
	}
	/* XNU returns the conversion result even when the output cannot be written. */
	(void)put_user(pid, out);
	return pid > 0 ? KERN_SUCCESS : KERN_FAILURE;
}

static int macho_task_dyld_info(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 count)
{
	struct {
		struct macho_mig_result result;
		u32 count;
		u64 address, length;
		u32 format;
	} reply = {};
	struct macho_task_target target;
	unsigned int size;
	u32 result;

	if (count < 4)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);

	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, result);
	mmap_read_lock(target.mm);
	reply.address = darwin_mm_ro(target.mm)->dyld_info_address;
	reply.length = darwin_mm_ro(target.mm)->dyld_info_size;
	mmap_read_unlock(target.mm);
	macho_task_target_put(&target);
	reply.format = 1; /* TASK_DYLD_ALL_IMAGE_INFO_64 */
	reply.count = count >= 5 ? 5 : 4;
	size = offsetof(typeof(reply), address) + reply.count * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, MIG_TASK_INFO, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static void macho_task_collect_times(const struct macho_task_target *target,
				     u64 *total_user, u64 *total_sys,
				     u64 *live_user, u64 *live_sys)
{
	struct macho_ipc *ipc = target->ipc;
	struct task_struct *t;
	u64 ruser = 0, rsys = 0, luser = 0, lsys = 0;

	macho_retired_thread_times(target->leader->signal, &ruser, &rsys);
	ruser = ruser > ipc->retired_utime_base ? ruser - ipc->retired_utime_base : 0;
	rsys = rsys > ipc->retired_stime_base ? rsys - ipc->retired_stime_base : 0;

	rcu_read_lock();
	for_each_thread(target->leader, t) {
		u64 ut = 0, st = 0;

		if (!macho_thread_is_user(t) || READ_ONCE(t->exit_state) ||
		    (READ_ONCE(t->flags) & PF_EXITING))
			continue;
		task_cputime_adjusted(t, &ut, &st);
		luser += ut;
		lsys += st;
	}
	rcu_read_unlock();

	if (live_user)
		*live_user = luser;
	if (live_sys)
		*live_sys = lsys;
	if (total_user)
		*total_user = ruser + luser;
	if (total_sys)
		*total_sys = rsys + lsys;
}

static int macho_task_extra_info(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 u32 flavor, u32 count)
{
	struct {
		struct macho_mig_result result;
		u32 count;
		union {
			struct {
				u64 total_user;
				u64 total_system;
				u64 threads_user;
				u64 threads_system;
			} __packed __aligned(4) abstime;
			struct {
				s32 faults, pageins, cow_faults;
				s32 messages_sent, messages_received;
				s32 syscalls_mach, syscalls_unix, csw;
			} events;
			struct {
				struct macho_task_time user_time;
				struct macho_task_time system_time;
			} thread_times;
			struct {
				u8 task_uuid[16];
				s64 extmod_statistics[6];
			} __packed __aligned(4) extmod;
			struct {
				u64 total_user;
				u64 total_system;
				u64 task_interrupt_wakeups;
				u64 task_platform_idle_wakeups;
				u64 task_timer_wakeups_bin_1;
				u64 task_timer_wakeups_bin_2;
				u64 gpu_energy[4];
				u64 task_ptime;
				u64 task_pset_switches;
			} __packed __aligned(4) power_v2;
			u32 flags;
		} data;
	} reply = {};
	struct macho_task_target target;
	u32 min_words, out_words, res;
	unsigned int size;

	static_assert(offsetof(typeof(reply), data) == 40);
	static_assert(sizeof(reply.data.abstime) == 32);
	static_assert(sizeof(reply.data.events) == 32);
	static_assert(sizeof(reply.data.thread_times) == 16);
	static_assert(sizeof(reply.data.extmod) == 64);
	static_assert(sizeof(reply.data.power_v2) == 96);

	switch (flavor) {
	case 1: /* TASK_ABSOLUTETIME_INFO */
		min_words = out_words = 8;
		break;
	case 2: /* TASK_EVENTS_INFO */
		min_words = out_words = 8;
		break;
	case 3: /* TASK_THREAD_TIMES_INFO */
		min_words = out_words = 4;
		break;
	case 19: /* TASK_EXTMOD_INFO */
		min_words = out_words = 16;
		break;
	case 21: /* TASK_POWER_INFO */
		min_words = out_words = 12;
		break;
	case 26: /* TASK_POWER_INFO_V2 */
		min_words = 20;
		out_words = count >= 24 ? 24 : 20;
		break;
	case 28: /* TASK_FLAGS_INFO */
		min_words = out_words = 1;
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);
	}
	if (count < min_words)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);

	res = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_NAME, &target);
	if (res)
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, res);

	switch (flavor) {
	case 1:
		macho_task_collect_times(&target, &reply.data.abstime.total_user,
					 &reply.data.abstime.total_system,
					 &reply.data.abstime.threads_user,
					 &reply.data.abstime.threads_system);
		break;
	case 2: {
		struct rusage ru;

		getrusage(target.leader, RUSAGE_SELF, &ru);
		reply.data.events.faults = clamp_val(ru.ru_minflt + ru.ru_majflt, 0L, (long)S32_MAX);
		reply.data.events.pageins = clamp_val(ru.ru_majflt, 0L, (long)S32_MAX);
		reply.data.events.cow_faults = clamp_val(ru.ru_minflt / 4, 0L, (long)S32_MAX);
		reply.data.events.csw = clamp_val(ru.ru_nvcsw + ru.ru_nivcsw, 0L, (long)S32_MAX);
		break;
	}
	case 3: {
		u64 luser = 0, lsys = 0;

		macho_task_collect_times(&target, NULL, NULL, &luser, &lsys);
		reply.data.thread_times.user_time = macho_task_time_from_ns(luser);
		reply.data.thread_times.system_time = macho_task_time_from_ns(lsys);
		break;
	}
	case 19:
		macho_copy_executable_uuid(target.mm, reply.data.extmod.task_uuid);
		break;
	case 21:
	case 26:
		macho_task_collect_times(&target, &reply.data.power_v2.total_user,
					 &reply.data.power_v2.total_system, NULL, NULL);
		reply.data.power_v2.task_ptime =
			reply.data.power_v2.total_user + reply.data.power_v2.total_system;
		break;
	case 28:
		reply.data.flags = 0x1U | 0x2U; /* TF_LP64 | TF_64B_DATA */
		break;
	}
	macho_task_target_put(&target);

	reply.count = out_words;
	size = offsetof(typeof(reply), data) + out_words * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, MIG_TASK_INFO, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static int macho_task_info(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_host_info_request request;
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 result, count, token[8];
	} reply = {};
	kuid_t auid;
	u32 asid;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.flavor == MACH_TASK_BASIC_INFO_64 || request.flavor == MACH_TASK_BASIC_INFO)
		return macho_basic_info(ipc, rpc, &request);
	if (request.flavor == MACH_TASK_DYLD_INFO)
		return macho_task_dyld_info(ipc, rpc, request.count);
	if (request.flavor == MACH_TASK_VM_INFO || request.flavor == 23 /* TASK_VM_INFO_PURGEABLE */)
		return macho_vm_info(ipc, rpc, request.count);
	if (request.flavor == 1 || request.flavor == 2 || request.flavor == 3 ||
	    request.flavor == 19 || request.flavor == 21 ||
	    request.flavor == 26 || request.flavor == 28)
		return macho_task_extra_info(ipc, rpc, request.flavor, request.count);
	if (request.flavor != MACH_TASK_AUDIT_TOKEN ||
	    request.count < ARRAY_SIZE(reply.token))
		return macho_rpc_error(ipc, rpc, MIG_TASK_INFO, KERN_INVALID_ARGUMENT);

	if (rpc->source == MACH_TASK_SELF_NAME) {
		const struct cred *cred = macho_get_task_cred(current);

		macho_audit_token(&auid, &asid);
		macho_task_audit_words(reply.token, cred, task_tgid_vnr(current),
				       ipc->pidversion, auid, asid);
		put_cred(cred);
	} else if (macho_task_port_pid(ipc, rpc->source, rpc, reply.token) < 0) {
		return MACH_SEND_INVALID_DEST;
	}
	reply.header = macho_reply_header(rpc, MIG_TASK_INFO, sizeof(reply));
	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	reply.count = ARRAY_SIZE(reply.token);
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

/* The two fields are task hints. The fair scheduler's thread QoS stays independent. */
static bool macho_base_qos_valid(u32 value, u32 tag)
{
	return !value || (value > tag && value <= tag + 6);
}

struct macho_task_policy_state {
	u64 requested, effective, pending;
	u32 assertions, external_assertions;
	u64 flags, transitions, requested_policy, effective_policy;
};

static_assert(sizeof(struct macho_task_policy_state) == MACH_TASK_POLICY_MAX_WORDS * sizeof(u32));

/*
 * Express the supported task policy in the Intel trace-bitfield and private
 * struct layouts. External/voucher assertions and pending policy are absent.
 */
static int macho_task_policy_get_state(struct macho_ipc *ipc, bool get_default, u32 *out)
{
	struct macho_task_policy_state state = {};
	const struct darwin_mm *dmm = darwin_mm_ro(current->mm);
	u64 apptype = 0, role = READ_ONCE(dmm->task_role);
	u64 latency = READ_ONCE(ipc->base_latency) & 0xff;
	u64 throughput = READ_ONCE(ipc->base_throughput) & 0xff;
	u64 background_tier = 2, io_tier;
	bool background;

	/* The Darwin task policy diagnostic is restricted to root. */
	if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
		return KERN_PROTECTION_FAILURE;
	if (get_default)
		goto pack;

	switch (dmm->process_type) {
	case MACHO_SPAWN_DAEMON_INTERACTIVE:
		apptype = 1;
		state.flags = MACH_TASK_IMP_DONOR;
		break;
	case MACHO_SPAWN_DAEMON_STANDARD:
		apptype = 2;
		state.flags = MACH_TASK_IMP_DONOR;
		break;
	case MACHO_SPAWN_DAEMON_ADAPTIVE:
		apptype = 3;
		state.flags = MACH_TASK_IMP_RECEIVER;
		break;
	case MACHO_SPAWN_DAEMON_BACKGROUND:
		apptype = 4;
		break;
	case MACHO_SPAWN_APP_DEFAULT:
		apptype = 5;
		state.flags = MACH_TASK_IMP_DONOR | MACH_TASK_IMP_LIVE_DONOR |
			      MACH_TASK_DENAP_RECEIVER;
		break;
	}
	scoped_guard(mutex, &macho_watch_lock) {
		state.assertions = ipc->watch_assertions;
		state.transitions = ipc->watch_transitions + !!(state.flags & MACH_TASK_IMP_DONOR);
		background = macho_sched_task_background(current);
	}

	io_tier = background ? background_tier : 0;
	state.requested = background_tier << 8 | apptype << 16 | latency << 20 |
			  (role & 7) << 24 | throughput << 44;
	state.effective = io_tier | background_tier << 8 | latency << 16 |
			  (role & 7) << 20 | throughput << 24;
	state.requested_policy = background_tier << 8 | latency << 11 |
				 throughput << 14 | apptype << 17 | role << 21;
	state.effective_policy = io_tier << 2 | background_tier << 7 | latency << 11 |
				 throughput << 14 | role << 20;
	if (state.assertions) {
		state.requested |= BIT_ULL(13); /* boosted */
		state.requested_policy |= BIT_ULL(20);
	}
	if (background) {
		state.effective |= BIT_ULL(4) | BIT_ULL(5); /* Darwin background, low CPU priority */
		state.effective_policy |= BIT_ULL(0) | BIT_ULL(1);
	}
pack:
	memcpy(out, &state, sizeof(state));
	return KERN_SUCCESS;
}

static int macho_task_policy(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			     const struct macho_msg_header *header)
{
	struct {
		struct macho_host_info_request fields;
		u32 words[MACH_TASK_POLICY_MAX_WORDS];
	} request = {};
	struct {
		struct macho_mig_result result;
		u32 count, words[MACH_TASK_POLICY_MAX_WORDS + 1];
	} reply = {};
	bool setting = header->id == MIG_TASK_POLICY_SET;
	u32 count, size;

	if (header->size < sizeof(request.fields) || header->size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, header->size) ||
	    memcmp(request.fields.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	count = request.fields.count;
	if (setting && (count > MACH_TASK_POLICY_MAX_WORDS ||
	    header->size != sizeof(request.fields) + count * sizeof(u32)))
		return MACH_SEND_INVALID_HEADER;
	if (!setting && header->size != sizeof(request.fields) + sizeof(u32))
		return MACH_SEND_INVALID_HEADER;
	if (request.fields.flavor == MACH_TASK_POLICY_STATE && !setting) {
		int result;

		if (count < MACH_TASK_POLICY_MAX_WORDS)
			return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
		result = macho_task_policy_get_state(ipc, request.words[0], reply.words);
		if (result)
			return macho_rpc_error(ipc, rpc, header->id, result);
		goto get_reply;
	}
	if (request.fields.flavor == MACH_TASK_CATEGORY_POLICY && count) {
		if (setting) {
			struct darwin_mm *dmm;
			u32 role = request.words[0];

			switch (role) {
			case MACH_TASK_FOREGROUND_APPLICATION:
			case MACH_TASK_BACKGROUND_APPLICATION:
			case MACH_TASK_DEFAULT_APPLICATION:
				break;
			case MACH_TASK_CONTROL_APPLICATION:
			case MACH_TASK_GRAPHICS_SERVER:
				if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
					return macho_rpc_error(ipc, rpc, header->id,
							       KERN_INVALID_ARGUMENT);
				break;
			default:
				return macho_rpc_error(ipc, rpc, header->id,
						       KERN_INVALID_ARGUMENT);
			}
			dmm = darwin_mm_ensure(current->mm);
			if (!dmm)
				return macho_rpc_error(ipc, rpc, header->id, KERN_RESOURCE_SHORTAGE);
			WRITE_ONCE(dmm->task_role, role);
			return macho_rpc_error(ipc, rpc, header->id, KERN_SUCCESS);
		}
		if (!request.words[0])
			reply.words[0] = READ_ONCE(darwin_mm_ro(current->mm)->task_role);
		goto get_reply;
	}
	if (request.fields.flavor != MACH_TASK_BASE_QOS_POLICY || count < 2)
		return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
	if (setting) {
		if (!macho_base_qos_valid(request.words[0], MACH_LATENCY_TAG) ||
		    !macho_base_qos_valid(request.words[1], MACH_THROUGHPUT_TAG))
			return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
		scoped_guard(mutex, &ipc->lock) {
			WRITE_ONCE(ipc->base_latency, request.words[0]);
			ipc->base_throughput = request.words[1];
		}
		return macho_rpc_error(ipc, rpc, header->id, KERN_SUCCESS);
	}

	if (!request.words[0]) {
		guard(mutex)(&ipc->lock);
		reply.words[0] = ipc->base_latency;
		reply.words[1] = ipc->base_throughput;
	}
get_reply:
	reply.count = min_t(u32, count, MACH_TASK_POLICY_MAX_WORDS);
	/* MIG packs the in/out get_default boolean after the returned array. */
	reply.words[reply.count] = request.words[0];
	size = offsetof(typeof(reply), words) + (reply.count + 1) * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, header->id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

/* Nanoseconds Linux may shift a Darwin timer past its requested deadline. */
u64 macho_task_timer_slack(u64 interval)
{
	static const unsigned int limit_ms[] = { 1, 5, 20, 75, 10000, 10000 };
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	u32 tier = ipc ? READ_ONCE(ipc->base_latency) & 0xff : 0;
	u64 limit;

	if (!tier || rt_task(current) ||
	    READ_ONCE(darwin_task_ro(current)->sched_policy) == MACHO_SCHED_TIME_CONSTRAINT)
		return 0;
	limit = (u64)limit_ms[tier - 1] * NSEC_PER_MSEC;
	if (tier <= 3)
		return min(interval >> (4 - tier), limit);
	/* Clamp before multiplying, including very distant absolute deadlines. */
	return min(min(interval, limit) << (tier == 4 ? 2 : 15), limit);
}

struct macho_clock_service_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 clock_id;
};

struct macho_clock_time_reply {
	struct macho_mig_result result;
	u32 seconds;
	s32 nanoseconds;
};

static_assert(sizeof(struct macho_clock_service_request) == 36);
static_assert(sizeof(struct macho_clock_time_reply) == 44);

static int macho_host_clock_service(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_clock_service_request request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_HOST_GET_CLOCK_SERVICE, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	enum macho_port_kind kind;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	switch (request.clock_id) {
	case SYSTEM_CLOCK:
		kind = MACHO_PORT_SYSTEM_CLOCK;
		break;
	case CALENDAR_CLOCK:
		kind = MACHO_PORT_CALENDAR_CLOCK;
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_HOST_GET_CLOCK_SERVICE, KERN_INVALID_ARGUMENT);
	}
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), kind, 0);
}

static int macho_clock_get_time(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_clock_time_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_CLOCK_GET_TIME, sizeof(reply)),
	};
	enum macho_port_kind kind;
	struct timespec64 time;

	kind = rpc->destination ? READ_ONCE(rpc->destination->kind) : MACHO_PORT_LOCAL;

	switch (kind) {
	case MACHO_PORT_SYSTEM_CLOCK:
		ktime_get_raw_ts64(&time);
		break;
	case MACHO_PORT_CALENDAR_CLOCK:
		ktime_get_real_ts64(&time);
		break;
	default:
		return MACH_SEND_INVALID_DEST;
	}
	if (time.tv_sec < 0 || time.tv_sec > U32_MAX)
		return macho_rpc_error(ipc, rpc, MIG_CLOCK_GET_TIME, KERN_FAILURE);

	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.seconds = time.tv_sec;
	reply.nanoseconds = time.tv_nsec;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_clock_get_attributes(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_host_info_request request;
	struct {
		struct macho_mig_result result;
		u32 count;
		u32 attr[1];
	} reply = {};
	enum macho_port_kind kind;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	kind = rpc->destination ? READ_ONCE(rpc->destination->kind) : MACHO_PORT_LOCAL;
	if (kind != MACHO_PORT_SYSTEM_CLOCK && kind != MACHO_PORT_CALENDAR_CLOCK)
		return MACH_SEND_INVALID_DEST;

	if (request.flavor != 1 && request.flavor != 2 && request.flavor != 3 && request.flavor != 4)
		return macho_rpc_error(ipc, rpc, MIG_CLOCK_GET_ATTRIBUTES, KERN_INVALID_ARGUMENT);
	if (request.count < 1)
		return macho_rpc_error(ipc, rpc, MIG_CLOCK_GET_ATTRIBUTES, KERN_FAILURE);

	reply.result.header = macho_reply_header(rpc, MIG_CLOCK_GET_ATTRIBUTES, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.count = 1;
	reply.attr[0] = 1; /* 1 ns resolution */
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static bool macho_host_privileged(const struct macho_rpc *rpc);

static int macho_processor_set_default(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_PROCESSOR_SET_DEFAULT, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
			       MACHO_PORT_PROCESSOR_SET, 0);
}

static int macho_host_processor_sets(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct {
		struct macho_msg_header header;
		u32 descriptors;
		struct macho_ool_ports_descriptor psets;
		u8 ndr[8];
		u32 count;
	} reply = {
		.header = macho_reply_header(rpc, MIG_HOST_PROCESSOR_SETS, sizeof(reply)),
		.descriptors = 1,
		.psets = {
			.deallocate = 1,
			.copy = MACH_MSG_VIRTUAL_COPY,
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_OOL_PORTS_DESCRIPTOR,
			.count = 1,
		},
		.count = 1,
	};
	struct macho_msg *msg;

	if (!macho_host_privileged(rpc))
		return macho_rpc_error(ipc, rpc, MIG_HOST_PROCESSOR_SETS,
				       KERN_INVALID_ARGUMENT);

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	msg->ool_ports = kzalloc(sizeof(*msg->ool_ports), GFP_KERNEL_ACCOUNT);
	if (!msg->ool_ports) {
		macho_msg_free(msg);
		return MACH_SEND_NO_BUFFER;
	}
	msg->ool_ports[0].singleton_kind = MACHO_PORT_PROCESSOR_SET;
	msg->ool_count = 1;
	msg->ool_port_count = 1;
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

static int macho_host_processor_set_priv(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_port_reply request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_HOST_PROCESSOR_SET_PRIV, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	struct macho_ipc_port *pset;
	bool valid = false;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)))
		return MACH_SEND_INVALID_DATA;
	if (request.count != 1 ||
	    request.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND)
		return MACH_SEND_INVALID_HEADER;
	if (!macho_host_privileged(rpc) || !request.descriptor.name)
		return macho_rpc_error(ipc, rpc, MIG_HOST_PROCESSOR_SET_PRIV,
				       KERN_INVALID_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		pset = macho_port_find(ipc, request.descriptor.name);
		if (pset && pset->refs && !pset->send_once &&
		    pset->kind == MACHO_PORT_PROCESSOR_SET)
			valid = true;
	}
	if (!valid)
		return macho_rpc_error(ipc, rpc, MIG_HOST_PROCESSOR_SET_PRIV,
				       KERN_INVALID_ARGUMENT);

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
			       MACHO_PORT_PROCESSOR_SET, 0);
}

static int macho_processor_set_statistics(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_host_info_request request;
	struct {
		struct macho_mig_result result;
		u32 count;
		s32 task_count;
		s32 thread_count;
		s32 load_average;
		s32 mach_factor;
	} reply = {
		.result.header = macho_reply_header(rpc, MIG_PROCESSOR_SET_STATISTICS,
						    sizeof(reply)),
		.count = 4,
	};
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct task_struct *p;
	u32 tasks = 0, threads = 0;
	unsigned long loads[3];
	u32 load_scaled, ncpus_scaled;

	if (!rpc->destination ||
	    READ_ONCE(rpc->destination->kind) != MACHO_PORT_PROCESSOR_SET)
		return MACH_SEND_INVALID_DEST;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.flavor != MACH_PROCESSOR_SET_LOAD_INFO)
		return macho_rpc_error(ipc, rpc, MIG_PROCESSOR_SET_STATISTICS,
				       KERN_INVALID_ARGUMENT);
	if (request.count < 4)
		return macho_rpc_error(ipc, rpc, MIG_PROCESSOR_SET_STATISTICS,
				       KERN_FAILURE);

	rcu_read_lock();
	for_each_process(p) {
		if (!task_pid_nr_ns(p, ns))
			continue;
		tasks++;
		threads += max_t(int, data_race(get_nr_threads(p)), 1);
	}
	rcu_read_unlock();

	get_avenrun(loads, 0, 0);
	load_scaled = (u32)min_t(u64, ((u64)loads[0] * MACH_LOAD_SCALE) >> FSHIFT,
				 S32_MAX);
	ncpus_scaled = max(num_online_cpus(), 1U) * MACH_LOAD_SCALE;

	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.task_count = (s32)min_t(u32, tasks, S32_MAX);
	reply.thread_count = (s32)min_t(u32, threads, S32_MAX);
	reply.load_average = (s32)load_scaled;
	if (load_scaled > ncpus_scaled)
		reply.mach_factor = (s32)(((u64)ncpus_scaled * MACH_LOAD_SCALE) /
					  (load_scaled + MACH_LOAD_SCALE));
	else
		reply.mach_factor = (s32)(ncpus_scaled - load_scaled);

	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_semaphore_create_request {
	struct macho_msg_header header;
	u8 ndr[8];
	s32 policy, count;
};

static_assert(sizeof(struct macho_semaphore_create_request) == 40);

static int macho_semaphore_create(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_semaphore_create_request request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_SEMAPHORE_CREATE, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	struct macho_endpoint *endpoint;
	struct macho_semaphore *sem;
	int result;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if ((request.policy & ~(MACHO_SYNC_POLICY_LIFO | MACHO_SYNC_POLICY_PREPOST)) ||
	    request.count < 0)
		return macho_rpc_error(ipc, rpc, MIG_SEMAPHORE_CREATE, KERN_INVALID_ARGUMENT);

	sem = kzalloc_obj(*sem, GFP_KERNEL_ACCOUNT);
	if (!sem)
		return macho_rpc_error(ipc, rpc, MIG_SEMAPHORE_CREATE, KERN_RESOURCE_SHORTAGE);
	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		kfree(sem);
		return macho_rpc_error(ipc, rpc, MIG_SEMAPHORE_CREATE, KERN_RESOURCE_SHORTAGE);
	}
	refcount_set(&sem->refs, 2); /* One for endpoint->kobject, one for ipc->owned_semaphores. */
	spin_lock_init(&sem->lock);
	INIT_LIST_HEAD(&sem->waiters);
	INIT_LIST_HEAD(&sem->owner_node);
	sem->count = request.count;
	sem->lifo = !!(request.policy & MACHO_SYNC_POLICY_LIFO);
	endpoint->kobject_kind = MACHO_PORT_SEMAPHORE;
	endpoint->kobject = sem;
	endpoint->kobject_release = macho_semaphore_kobject_release;
	scoped_guard(mutex, &ipc->lock) {
		sem->owner = ipc;
		list_add_tail(&sem->owner_node, &ipc->owned_semaphores);
	}

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					       MACHO_PORT_LOCAL, 0, endpoint, NULL);
	macho_endpoint_put(endpoint);
	return result;
}

static int macho_semaphore_destroy(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_port_reply request;
	struct macho_semaphore *sem = NULL;
	struct macho_ipc_port *port;
	int result = KERN_INVALID_ARGUMENT;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)))
		return MACH_SEND_INVALID_DATA;
	/* The sender's descriptor has MOVE_SEND disposition (17). */
	if (request.count != 1 || request.descriptor.disposition != MACH_MSG_TYPE_PORT_SEND ||
	    request.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, request.descriptor.name);
	if (port && port->refs && port->endpoint &&
	    port->endpoint->kobject_kind == MACHO_PORT_SEMAPHORE &&
	    port->endpoint->kobject) {
		struct macho_semaphore *cand = port->endpoint->kobject;

		/* XNU always consumes the MOVE_SEND ref and returns KERN_SUCCESS for valid semaphores. */
		if (cand->owner == ipc && !cand->destroyed) {
			list_del_init(&cand->owner_node);
			cand->owner = NULL;
			sem = cand; /* Steals ipc->owned_semaphores reference. */
		}
		if (port->refs > 1)
			macho_entry_set_refs(port, port->refs - 1);
		else
			macho_port_remove(ipc, port, request.descriptor.name);
		result = KERN_SUCCESS;
	}
	mutex_unlock(&ipc->lock);
	if (sem) {
		macho_semaphore_terminate(sem);
		macho_semaphore_put(sem);
	}
	return macho_rpc_error(ipc, rpc, MIG_SEMAPHORE_DESTROY, result);
}

static int macho_task_ports_register(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_ool_right replacement[MACH_REGISTERED_PORT_COUNT] = {};
	struct macho_registered_ports_body request;
	int result = KERN_SUCCESS;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)))
		return MACH_SEND_INVALID_DATA;
	if (request.count != MACH_REGISTERED_PORT_COUNT)
		return MACH_SEND_INVALID_HEADER;
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++) {
		if (request.ports[i].type != MACH_MSG_PORT_DESCRIPTOR ||
		    request.ports[i].disposition != MACH_MSG_TYPE_COPY_SEND)
			return MACH_SEND_INVALID_HEADER;
	}

	mutex_lock(&ipc->lock);
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++) {
		struct macho_ipc_port *port;
		u32 name = request.ports[i].name;

		if (!name || name == U32_MAX) {
			replacement[i].name = name;
			continue;
		}
		port = macho_port_find(ipc, name);
		if (port && port->kind == MACHO_PORT_IO_SERVICE && port->io_service &&
		    port->refs && !port->send_once) {
			replacement[i].service = port->io_service;
			macho_io_service_get(replacement[i].service);
			continue;
		}
		if (!port || port->kind != MACHO_PORT_LOCAL || !port->endpoint ||
		    !port->refs || port->send_once || port->timer ||
		    port->endpoint->reply_port || port->endpoint->port_set ||
		    port->endpoint->immovable_send) {
			result = MACH_SEND_INVALID_RIGHT;
			goto unlock;
		}
		replacement[i].endpoint = macho_send_hold(port->endpoint);
	}
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
		swap(ipc->registered_ports[i], replacement[i]);

unlock:
	mutex_unlock(&ipc->lock);
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++)
		macho_ool_right_put(&replacement[i]);
	return result ?: macho_rpc_error(ipc, rpc, MIG_TASK_PORTS_REGISTER, KERN_SUCCESS);
}

static int macho_task_ports_lookup(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_registered_ports_body reply = {
		.header = macho_reply_header(rpc, MIG_TASK_PORTS_LOOKUP, sizeof(reply)),
		.count = MACH_REGISTERED_PORT_COUNT,
	};
	struct macho_msg *msg;

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	msg->registered_reply = kcalloc(MACH_REGISTERED_PORT_COUNT,
					sizeof(*msg->registered_reply), GFP_KERNEL_ACCOUNT);
	if (!msg->registered_reply) {
		macho_msg_free(msg);
		return MACH_SEND_NO_BUFFER;
	}

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	mutex_lock(&ipc->lock);
	for (unsigned int i = 0; i < MACH_REGISTERED_PORT_COUNT; i++) {
		reply.ports[i].disposition = MACH_MSG_TYPE_PORT_SEND;
		reply.ports[i].type = MACH_MSG_PORT_DESCRIPTOR;
		msg->registered_reply[i] = ipc->registered_ports[i];
		macho_ool_right_get(&msg->registered_reply[i]);
	}
	mutex_unlock(&ipc->lock);
	memcpy(msg->data, &reply, sizeof(reply));

	return macho_rpc_publish(rpc, msg);
}

struct macho_special_port_request {
	struct macho_msg_header header;
	u8 ndr[8];
	s32 selector;
};

static_assert(sizeof(struct macho_special_port_request) == 36);

struct macho_thread_target {
	struct macho_task_target task;
	struct macho_thread_object *object;
	struct task_struct *thread;
};

static bool macho_thread_target_live(const struct macho_thread_target *target)
{
	struct task_struct *thread = target->thread;

	lockdep_assert_held(&thread->alloc_lock);
	return thread->mm == target->task.mm && task_tgid(thread) == target->object->tgid &&
	       darwin_task_ro(thread)->thread_port == target->object->owner_name &&
	       macho_thread_has_live_mm(thread) && !READ_ONCE(target->object->lifetime->dead);
}

static void macho_thread_target_put(struct macho_thread_target *target)
{
	macho_task_target_put(&target->task);
	put_task_struct(target->thread);
	macho_thread_object_put(target->object);
}

static u32 macho_thread_target_get(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   u32 name, enum macho_port_kind required,
				   struct macho_thread_target *target)
{
	struct macho_ipc_port *port;
	struct macho_thread_object *object;
	struct task_struct *thread;
	u32 result;

	scoped_guard(mutex, &ipc->lock) {
		port = rpc ? rpc->destination : macho_port_find(ipc, name);
		if (!port || (!rpc && !port->refs) || !macho_thread_kind(port->kind) ||
		    (required == MACHO_PORT_THREAD && port->kind != MACHO_PORT_THREAD) ||
		    (required == MACHO_PORT_THREAD_READ && port->kind == MACHO_PORT_THREAD_INSPECT))
			return KERN_INVALID_ARGUMENT;
		object = macho_thread_object_get(port->thread_object);
	}
	result = macho_task_target_resolve(object->tgid, &object->generation, &target->task);
	if (result)
		goto put_object;
	thread = get_pid_task(object->pid, PIDTYPE_PID);
	if (!thread) {
		result = KERN_TERMINATED;
		goto put_task;
	}
	target->object = object;
	target->thread = thread;
	scoped_guard(task_lock, thread) {
		if (macho_thread_target_live(target))
			return KERN_SUCCESS;
	}
	put_task_struct(thread);
	result = KERN_TERMINATED;
put_task:
	macho_task_target_put(&target->task);
put_object:
	macho_thread_object_put(object);
	return result;
}

/*
 * XNU keeps the peak class of a resource until its last matching END.
 * Resources are opaque user_addr_t values, not addresses to dereference.
 * Serialize only this thread's list, including publication to its runqueue.
 */
static int macho_update_pthread_boost(struct macho_thread_target *target,
				      u64 resource, u8 tier)
{
	struct macho_thread_object *object = target->object;
	struct macho_pthread_boost *boost;
	struct hlist_node *tmp;
	u8 peak = 0;
	bool found = false;

	guard(mutex)(&object->boost_lock);
	scoped_guard(task_lock, target->thread) {
		if (target->task.mm != current->mm || object->tgid != task_tgid(current) ||
		    !macho_thread_target_live(target))
			return -ESRCH;
	}

	hlist_for_each_entry_safe(boost, tmp, &object->boosts, node) {
		if (boost->resource == resource || (!tier && resource == U64_MAX)) {
			found = true;
			if (tier) {
				if (boost->count == U32_MAX)
					return -EOVERFLOW;
				boost->count++;
				boost->tier = max(boost->tier, tier);
			} else if (!--boost->count) {
				hlist_del(&boost->node);
				kfree(boost);
				continue;
			}
		}
		peak = max(peak, boost->tier);
	}
	if (!found) {
		if (!tier)
			return 0;
		boost = kmalloc_obj(*boost, GFP_KERNEL_ACCOUNT);
		if (!boost)
			return -ENOMEM;
		boost->resource = resource;
		boost->count = 1;
		boost->tier = tier;
		hlist_add_head(&boost->node, &object->boosts);
		peak = max(peak, tier);
	}
	macho_sched_set_pthread_override(target->thread, target->task.mm, peak);
	return 0;
}

int macho_pthread_override(u32 port, u64 resource, u8 tier)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_thread_target target;
	int result;

	if (!ipc || macho_thread_target_get(ipc, NULL, port, MACHO_PORT_THREAD, &target))
		return -ESRCH;
	result = macho_update_pthread_boost(&target, resource, tier);
	macho_thread_target_put(&target);
	return result;
}

int macho_dispatch_override(u32 port, u8 tier, const u32 __user *owner)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_thread_target target;
	int result = -ESRCH;

	if (!ipc || macho_thread_target_get(ipc, NULL, port, MACHO_PORT_THREAD, &target))
		return result;
	scoped_guard(task_lock, target.thread) {
		if (target.task.mm != current->mm || target.object->tgid != task_tgid(current) ||
		    !macho_thread_target_live(&target))
			goto out;
	}
	result = macho_sched_dispatch_override(target.thread, port, tier, owner);
out:
	macho_thread_target_put(&target);
	return result;
}

int macho_pthread_markcancel(u32 port)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_thread_target target;
	bool wake = false;
	int result = -ESRCH;

	if (!ipc || macho_thread_target_get(ipc, NULL, port, MACHO_PORT_THREAD, &target))
		return result;
	scoped_guard(task_lock, target.thread) {
		struct darwin_task *tdt = darwin_task(target.thread);
		u8 flags;

		if (!tdt || target.task.mm != current->mm ||
		    target.object->tgid != task_tgid(current) ||
		    !macho_thread_target_live(&target))
			break;
		flags = tdt->cancel_flags;
		result = 0;
		if (flags & (MACHO_CANCEL_PENDING | MACHO_CANCEL_CONSUMED))
			break;

		flags |= MACHO_CANCEL_PENDING;
		if (!(flags & MACHO_CANCEL_DISABLED)) {
			flags |= MACHO_CANCEL_INTERRUPT;
			wake = flags & MACHO_CANCEL_WAITING;
		}
		WRITE_ONCE(tdt->cancel_flags, flags);
	}
	if (wake)
		wake_up_state(target.thread, TASK_INTERRUPTIBLE);
	macho_thread_target_put(&target);
	return result;
}

int macho_pthread_kill(u32 port, int darwin_sig)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_thread_target target;
	bool live = false;
	int sig = 0, result = -ESRCH;

	if (!ipc || macho_thread_target_get(ipc, NULL, port, MACHO_PORT_THREAD, &target))
		return result;
	if ((unsigned int)darwin_sig >= 32) {
		result = -EINVAL;
		goto out;
	}
	if (darwin_sig) {
		sig = macho_signal_to_linux((unsigned int)darwin_sig);
		if (sig < 0) {
			result = sig;
			goto out;
		}
	}
	scoped_guard(task_lock, target.thread) {
		if (target.task.mm == current->mm &&
		    target.object->tgid == task_tgid(current) &&
		    macho_thread_target_live(&target))
			live = true;
	}
	if (live)
		result = darwin_sig ?
			do_send_sig_info(sig, SEND_SIG_PRIV, target.thread, PIDTYPE_PID) : 0;
out:
	macho_thread_target_put(&target);
	return result;
}

int macho_pthread_canceled(int action)
{
	struct darwin_task *dt = darwin_task_ensure(current);
	u8 flags;

	if (!dt)
		return -ENOMEM;
	guard(task_lock)(current);
	flags = dt->cancel_flags;
	switch (action) {
	case 1:
		flags &= ~MACHO_CANCEL_DISABLED;
		break;
	case 2:
		flags |= MACHO_CANCEL_DISABLED;
		flags &= ~MACHO_CANCEL_INTERRUPT;
		break;
	default:
		if ((flags & (MACHO_CANCEL_PENDING | MACHO_CANCEL_DISABLED)) !=
		    MACHO_CANCEL_PENDING)
			return -EINVAL;
		flags = MACHO_CANCEL_CONSUMED;
		break;
	}
	WRITE_ONCE(dt->cancel_flags, flags);
	return 0;
}

static struct task_struct **macho_thread_snapshot(struct task_struct *leader, u32 *count)
{
	struct task_struct **threads, *thread;
	u32 capacity = get_nr_threads(leader);

	for (;;) {
		threads = kvmalloc_array(capacity, sizeof(*threads), GFP_KERNEL_ACCOUNT);
		if (!threads)
			return NULL;
		*count = 0;
		read_lock(&tasklist_lock);
		if (get_nr_threads(leader) <= capacity) {
			for_each_thread(leader, thread) {
				if (!macho_thread_is_user(thread))
					continue;
				get_task_struct(thread);
				threads[(*count)++] = thread;
			}
			read_unlock(&tasklist_lock);
			return threads;
		}
		capacity = get_nr_threads(leader);
		read_unlock(&tasklist_lock);
		kvfree(threads);
	}
}

static void macho_thread_snapshot_put(struct task_struct **threads, u32 count)
{
	while (count)
		put_task_struct(threads[--count]);
	kvfree(threads);
}

static int macho_task_threads(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct {
		struct macho_msg_header header;
		u32 descriptors;
		struct macho_ool_ports_descriptor threads;
		u8 ndr[8];
		u32 count;
	} reply = {
		.header = macho_reply_header(rpc, MIG_TASK_THREADS, sizeof(reply)),
		.descriptors = 1,
		.threads = {
			.deallocate = 1,
			.copy = MACH_MSG_VIRTUAL_COPY,
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_OOL_PORTS_DESCRIPTOR,
		},
	};
	struct task_struct **snapshot;
	struct macho_task_target target;
	struct macho_msg *msg;
	enum macho_port_kind kind;
	u32 result, count;

	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_INSPECT, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_TASK_THREADS, result);
	if (rpc->source == MACH_TASK_SELF_NAME || rpc->destination->kind == MACHO_PORT_TASK)
		kind = MACHO_PORT_THREAD;
	else if (rpc->destination->kind == MACHO_PORT_TASK_READ)
		kind = MACHO_PORT_THREAD_READ;
	else
		kind = MACHO_PORT_THREAD_INSPECT;

	/* Build local owner entries after dropping tasklist_lock. */
	snapshot = macho_thread_snapshot(target.leader, &count);
	if (!snapshot) {
		result = KERN_RESOURCE_SHORTAGE;
		goto put_target;
	}

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg) {
		result = KERN_RESOURCE_SHORTAGE;
		goto put_snapshot;
	}
	msg->ool_ports = kvcalloc(count, sizeof(*msg->ool_ports), GFP_KERNEL_ACCOUNT);
	if (!msg->ool_ports) {
		result = KERN_RESOURCE_SHORTAGE;
		goto free_msg;
	}
	for (u32 i = 0; i < count; i++) {
		struct macho_thread_right *right = &msg->ool_ports[msg->ool_count].thread;
		int err = macho_thread_owner(target.ipc, target.mm, snapshot[i], false, &right->object);

		if (err == -ESRCH)
			continue;
		if (err < 0) {
			result = KERN_RESOURCE_SHORTAGE;
			goto free_msg;
		}
		right->kind = kind;
		msg->ool_count++;
	}
	macho_thread_snapshot_put(snapshot, count);
	macho_task_target_put(&target);

	msg->ool_port_count = 1;
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	reply.threads.count = reply.count = msg->ool_count;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);

free_msg:
	macho_msg_free(msg);
put_snapshot:
	macho_thread_snapshot_put(snapshot, count);
put_target:
	macho_task_target_put(&target);
	return macho_rpc_error(ipc, rpc, MIG_TASK_THREADS, result);
}

#define MACHO_X86_THREAD_STATE64	4
#define MACHO_X86_FLOAT_STATE64		5
#define MACHO_X86_THREAD_STATE		7
#define MACHO_X86_FLOAT_STATE		8
#define MACHO_X86_EXCEPTION_STATE64	6
#define MACHO_X86_EXCEPTION_STATE	9
#define MACHO_X86_AVX_STATE64		17
#define MACHO_X86_AVX_STATE		18

enum macho_thread_state_phase {
	MACHO_THREAD_STATE_QUEUED,
	MACHO_THREAD_STATE_RUNNING,
	MACHO_THREAD_STATE_CANCELLED,
};

union macho_thread_state_data {
	struct macho_x86_thread_state64 general;
	struct macho_x86_avx_state64 avx;
	struct macho_x86_exception_state64 exception;
};

struct macho_thread_state_request {
	struct hlist_node link;
	struct completion done;
	enum macho_thread_state_phase phase;
	union macho_thread_state_data state;
	u32 result;
	u32 flavor;
	bool set;
};

static u32 macho_thread_state_execute(struct pt_regs *regs, struct macho_thread_state_request *req)
{
	if (req->flavor == MACHO_X86_EXCEPTION_STATE64) {
		req->state.exception = (struct macho_x86_exception_state64) {
			.trap = current->thread.trap_nr,
			.error = current->thread.error_code,
			.fault_address = current->thread.cr2,
		};
		return KERN_SUCCESS;
	}
	if (req->flavor == MACHO_X86_FLOAT_STATE64 || req->flavor == MACHO_X86_AVX_STATE64) {
		struct macho_x86_avx_state64 *avx = &req->state.avx;
		u8 *ymmh = req->flavor == MACHO_X86_AVX_STATE64 ? avx->ymm_high : NULL;
		int err = req->set ? macho_x86_float_state_set(&avx->floating, ymmh) :
				     macho_x86_float_state_get(&avx->floating, ymmh);

		return err ? KERN_NOT_SUPPORTED : KERN_SUCCESS;
	}
	if (req->set)
		return macho_x86_thread_state_set(regs, &req->state.general) ?
			KERN_INVALID_ARGUMENT : KERN_SUCCESS;
	macho_x86_thread_state_get(regs, &req->state.general);
	return KERN_SUCCESS;
}

void macho_thread_state_cancel_locked(struct task_struct *task)
{
	struct darwin_task *dt = darwin_task(task);
	struct macho_thread_state_request *req;
	struct hlist_node *next;

	lockdep_assert_held(&task->alloc_lock);
	if (!dt)
		return;
	hlist_for_each_entry_safe(req, next, &dt->thread_state_requests, link) {
		hlist_del_init(&req->link);
		req->phase = MACHO_THREAD_STATE_CANCELLED;
		req->result = KERN_TERMINATED;
		complete(&req->done);
	}
}

static struct macho_thread_state_request *macho_thread_state_take(void)
{
	struct darwin_task *dt = darwin_task(current);
	struct macho_thread_state_request *req;

	if (!dt || hlist_empty(&dt->thread_state_requests))
		return NULL;
	guard(task_lock)(current);
	req = hlist_entry_safe(dt->thread_state_requests.first,
			       struct macho_thread_state_request, link);
	if (req) {
		hlist_del_init(&req->link);
		req->phase = MACHO_THREAD_STATE_RUNNING;
	}
	return req;
}

bool macho_thread_state_pending(void)
{
	const struct darwin_task *dt = darwin_task(current);

	return dt && !hlist_empty(&dt->thread_state_requests);
}

void macho_thread_state_service(struct pt_regs *regs)
{
	struct macho_thread_state_request *req;

	/* Save and install FPU state without the target's task_lock held. */
	while ((req = macho_thread_state_take())) {
		req->result = macho_thread_state_execute(regs, req);
		complete(&req->done);
	}
}

void *macho_thread_stop_key(struct task_struct *task)
{
	struct darwin_task *dt = darwin_task(task);

	return dt ? (void *)&dt->thread_suspend_count : (void *)task;
}

void macho_thread_stop_wake(struct task_struct *task)
{
	set_notify_resume(task);
	wake_up_var(macho_thread_stop_key(task));
}

static bool macho_thread_stop_held(void)
{
	const struct darwin_task *dt = darwin_task(current);
	s32 count;

	/* Pair with publishing a new suspend count under task_lock. */
	count = dt ? smp_load_acquire(&dt->thread_suspend_count) : 0;
	/* Only threads included in task hold acquisition and wakeup may park
	 * on a task hold. Unixlib workers also share the address space.
	 */
	return count || (unlikely(macho_task_stop_count(current->mm)) &&
			 macho_thread_is_user(current));
}

static bool macho_thread_park_needed(void)
{
	return macho_thread_stop_held() || macho_thread_state_pending();
}

/* Run after signal, syscall restart and rseq processing with IRQs disabled. */
bool macho_thread_park(struct pt_regs *regs)
{
	struct darwin_task *dt;

	if (!macho_thread_park_needed())
		return false;

	local_irq_enable();
	dt = darwin_task(current);
	while (macho_thread_park_needed()) {
		if (unlikely(dt && READ_ONCE(dt->restartable_pending)))
			macho_restartable_fixup(regs);
		macho_thread_state_service(regs);
		if (dt)
			WRITE_ONCE(dt->thread_parked, true);
		if (wait_var_event_interruptible(macho_thread_stop_key(current),
						 !macho_thread_stop_held() ||
						 macho_thread_state_pending()))
			break;
	}
	if (dt)
		WRITE_ONCE(dt->thread_parked, false);
	local_irq_disable();
	return true;
}

struct macho_exception_wait {
	u64 epoch;
	int signal;
};

static bool macho_exception_cancelled(u64 epoch)
{
	return epoch && epoch != macho_ptrace_signal_epoch(current);
}

int macho_exception_update_signal(struct pid *tgid, u32 port, u64 epoch, int signal)
{
	struct macho_ipc *ipc = darwin_mm_ipc(current->mm);
	struct macho_thread_target target;
	struct macho_exception_wait *wait;
	int result = -ESRCH;

	if (!ipc || macho_thread_target_get(ipc, NULL, port, MACHO_PORT_THREAD, &target))
		return result;
	scoped_guard(task_lock, target.thread) {
		struct darwin_task *tdt = darwin_task(target.thread);

		wait = tdt ? tdt->exception_wait : NULL;
		if (target.object->tgid == tgid && wait && wait->epoch == epoch &&
		    macho_ptrace_signal_epoch(target.thread) == epoch) {
			wait->signal = signal;
			result = 0;
		}
	}
	macho_thread_target_put(&target);
	return result;
}

#define MACHO_EXCEPTION_RAISE		2401
#define MACHO_EXCEPTION_RAISE_STATE	2402
#define MACHO_MACH_EXCEPTION_RAISE	2405
#define MACHO_MACH_EXCEPTION_RAISE_STATE 2406

struct macho_x86_state_header {
	u32 flavor, count;
};

struct macho_exception_message {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_port_descriptor thread, task;
	u8 ndr[8];
	u32 type, count;
	union {
		s32 narrow[2];
		s64 wide[2];
	} codes;
} __packed;

static_assert(offsetof(struct macho_exception_message, codes) == 68);

static bool macho_current_exception_snapshot(struct macho_ipc *ipc, u32 code,
					     struct macho_exception_action *action)
{
	struct macho_thread_object *thread_obj = NULL;
	u32 port_name = darwin_task_ro(current)->thread_port;
	bool found = false;

	if (!code || code >= MACHO_EXCEPTION_TYPES)
		return false;
	if (port_name) {
		scoped_guard(mutex, &ipc->lock) {
			struct macho_ipc_port *port = macho_port_find(ipc, port_name);

			if (port && macho_thread_kind(port->kind) && port->thread_object)
				thread_obj = macho_thread_object_get(port->thread_object);
		}
	}
	scoped_guard(mutex, &ipc->control.exception_lock) {
		struct macho_exception_action *slot = NULL;

		if (thread_obj && thread_obj->actions[code].port &&
		    !READ_ONCE(thread_obj->actions[code].port->dead))
			slot = &thread_obj->actions[code];
		else if (ipc->control.actions[code].port &&
			 !READ_ONCE(ipc->control.actions[code].port->dead))
			slot = &ipc->control.actions[code];
		if (slot) {
			*action = *slot;
			action->port = macho_send_hold(slot->port);
			found = true;
		}
	}
	macho_thread_object_put(thread_obj);
	return found;
}

static struct macho_msg *macho_exception_state_message(struct pt_regs *regs, u32 type,
						       const u64 *codes, u32 count,
						       bool wide, u32 flavor,
						       struct macho_endpoint *reply)
{
	struct macho_x86_thread_state64 general;
	struct macho_x86_state_header inner = {
		.flavor = MACHO_X86_THREAD_STATE64,
		.count = sizeof(general) / sizeof(u32),
	};
	u32 header_size = flavor == MACHO_X86_THREAD_STATE ? sizeof(inner) : 0;
	u32 state_words = (header_size + sizeof(general)) / sizeof(u32);
	u32 code_bytes = count * (wide ? sizeof(s64) : sizeof(s32));
	u32 msg_size = sizeof(struct macho_msg_header) + sizeof(macho_ndr) +
		2 * sizeof(u32) + code_bytes + 2 * sizeof(u32) +
		header_size + sizeof(general);
	struct macho_msg_header hdr = {
		.bits = MACH_MSG_TYPE_PORT_SEND << 8,
		.size = msg_size,
		.id = wide ? MACHO_MACH_EXCEPTION_RAISE_STATE : MACHO_EXCEPTION_RAISE_STATE,
	};
	struct macho_msg *msg;
	u8 *p;

	if (flavor != MACHO_X86_THREAD_STATE64 && flavor != MACHO_X86_THREAD_STATE)
		return NULL;
	msg = macho_msg_alloc_kernel(msg_size);
	if (!msg)
		return NULL;

	macho_x86_thread_state_get(regs, &general);
	p = (u8 *)msg->data;
	memcpy(p, &hdr, sizeof(hdr));
	p += sizeof(hdr);
	memcpy(p, macho_ndr, sizeof(macho_ndr));
	p += sizeof(macho_ndr);
	memcpy(p, &type, sizeof(type));
	p += sizeof(type);
	memcpy(p, &count, sizeof(count));
	p += sizeof(count);
	for (u32 i = 0; i < count; i++) {
		if (wide) {
			s64 v = codes[i];

			memcpy(p, &v, sizeof(v));
			p += sizeof(v);
		} else {
			s32 v = codes[i];

			memcpy(p, &v, sizeof(v));
			p += sizeof(v);
		}
	}
	memcpy(p, &flavor, sizeof(flavor));
	p += sizeof(flavor);
	memcpy(p, &state_words, sizeof(state_words));
	p += sizeof(state_words);
	if (header_size) {
		memcpy(p, &inner, sizeof(inner));
		p += sizeof(inner);
	}
	memcpy(p, &general, sizeof(general));
	msg->reply_endpoint = macho_endpoint_get(reply);
	atomic_inc(&reply->send_once_holders);
	return msg;
}

static struct macho_msg *macho_exception_message(struct macho_ipc *ipc, u32 type,
						 const u64 *codes, u32 count, bool wide,
						 struct macho_endpoint *reply)
{
	struct macho_exception_message request = {
		.header = {
			.bits = MACH_MSGH_BITS_COMPLEX | (MACH_MSG_TYPE_PORT_SEND << 8),
			.id = wide ? MACHO_MACH_EXCEPTION_RAISE : MACHO_EXCEPTION_RAISE,
		},
		.descriptors = 2,
		.thread = {
			.type = MACH_MSG_PORT_DESCRIPTOR,
			.disposition = MACH_MSG_TYPE_PORT_SEND,
		},
		.task = {
			.type = MACH_MSG_PORT_DESCRIPTOR,
			.disposition = MACH_MSG_TYPE_PORT_SEND,
		},
		.type = type,
		.count = count,
	};
	struct macho_inline_right *thread, *task;
	struct macho_msg *msg;

	request.header.size = offsetof(struct macho_exception_message, codes) +
		count * (wide ? sizeof(s64) : sizeof(s32));
	if (wide) {
		for (u32 i = 0; i < count; i++)
			request.codes.wide[i] = codes[i];
	} else {
		for (u32 i = 0; i < count; i++)
			request.codes.narrow[i] = codes[i];
	}
	memcpy(request.ndr, macho_ndr, sizeof(request.ndr));

	msg = macho_msg_alloc_kernel(request.header.size);
	if (!msg)
		return NULL;
	/* The kernel posts this exception. The tracee is identified by its rights. */
	msg->inline_ports = kcalloc(request.descriptors, sizeof(*msg->inline_ports),
				    GFP_KERNEL_ACCOUNT);
	if (!msg->inline_ports)
		goto free;
	msg->inline_count = request.descriptors;
	thread = &msg->inline_ports[0];
	task = &msg->inline_ports[1];
	thread->disposition = MACH_MSG_TYPE_PORT_SEND;
	thread->thread.kind = MACHO_PORT_THREAD;
	if (macho_thread_owner(ipc, current->mm, current, false, &thread->thread.object) < 0)
		goto free;

	task->disposition = MACH_MSG_TYPE_PORT_SEND;
	task->task_kind = MACHO_PORT_TASK;
	task->task = get_task_pid(current, PIDTYPE_TGID);
	task->generation.pidversion = ipc->pidversion;
	task->generation.exec_id = READ_ONCE(current->group_leader->self_exec_id);
	task->task_lifetime = macho_task_lifetime_get(ipc);
	if (!task->task_lifetime || !task->task)
		goto free;

	msg->reply_endpoint = macho_endpoint_get(reply);
	atomic_inc(&reply->send_once_holders);
	memcpy(msg->data, &request, msg->size);
	return msg;
free:
	macho_msg_free(msg);
	return NULL;
}

static int macho_exception_endpoint_wake(struct wait_queue_entry *entry,
					  unsigned int mode, int flags, void *key)
{
	wake_up_var(macho_thread_stop_key(entry->private));
	return 0;
}

static int macho_exception_read_reply(struct pt_regs *regs, struct macho_endpoint *endpoint,
				      bool wide, bool state_mode, u32 expected_flavor,
				      bool *handled)
{
	struct macho_mig_result *reply;
	struct macho_msg *msg;
	LIST_HEAD(ready);
	s32 expected_id;
	int result;

	scoped_guard(mutex, &endpoint->lock)
		result = macho_endpoint_take_locked(endpoint, &msg, 0, 0, NULL, NULL, &ready);
	macho_notifications_deliver(&ready);
	if (result)
		return result;

	expected_id = (state_mode ?
		       (wide ? MACHO_MACH_EXCEPTION_RAISE_STATE : MACHO_EXCEPTION_RAISE_STATE) :
		       (wide ? MACHO_MACH_EXCEPTION_RAISE : MACHO_EXCEPTION_RAISE)) +
		      MIG_REPLY_ID_OFFSET;
	reply = (void *)msg->data;
	*handled = false;
	if (msg->size >= sizeof(*reply) &&
	    reply->header.id == expected_id &&
	    (reply->header.bits & ~0xffU) == (MACH_MSG_TYPE_PORT_SEND_ONCE << 8) &&
	    !reply->header.remote && !reply->header.voucher && !msg->reply_endpoint &&
	    !memcmp(reply->ndr, macho_ndr, sizeof(macho_ndr)) && !reply->result) {
		if (!state_mode) {
			*handled = msg->size == sizeof(*reply);
		} else {
			struct macho_x86_thread_state64 general;
			u32 header_size = expected_flavor == MACHO_X86_THREAD_STATE ?
					  sizeof(struct macho_x86_state_header) : 0;
			u32 state_words = (header_size + sizeof(general)) / sizeof(u32);
			u32 expected_size = sizeof(*reply) + 2 * sizeof(u32) +
					    header_size + sizeof(general);
			u32 out_flavor, out_words;
			const u8 *p = (const u8 *)msg->data + sizeof(*reply);

			if (msg->size == expected_size) {
				memcpy(&out_flavor, p, sizeof(out_flavor));
				memcpy(&out_words, p + sizeof(u32), sizeof(out_words));
				p += 2 * sizeof(u32);
				if (out_flavor == expected_flavor && out_words == state_words) {
					bool ok = true;

					if (header_size) {
						struct macho_x86_state_header inner;

						memcpy(&inner, p, sizeof(inner));
						p += sizeof(inner);
						ok = inner.flavor == MACHO_X86_THREAD_STATE64 &&
						     inner.count == sizeof(general) / sizeof(u32);
					}
					if (ok) {
						memcpy(&general, p, sizeof(general));
						*handled = !macho_x86_thread_state_set(regs, &general);
					}
				}
			}
		}
	}
	macho_msg_free(msg);
	return KERN_SUCCESS;
}

enum macho_exception_result macho_exception_raise(struct pt_regs *regs, u32 type,
						  const u64 *codes, u32 count,
						  u64 epoch, int *signal)
{
	struct macho_exception_wait wait = { .epoch = epoch, .signal = signal ? *signal : 0 };
	enum macho_exception_result result = MACHO_EXCEPTION_UNHANDLED;
	struct macho_exception_action action;
	struct macho_endpoint *reply;
	struct macho_ipc *ipc;
	struct macho_msg *msg;
	struct wait_queue_entry reply_wake, handler_wake;
	bool wide, state_mode, handled;
	u32 base_behavior;

	if (count > 2 || !current->mm)
		return result;
	if (macho_exception_cancelled(epoch))
		return MACHO_EXCEPTION_CANCELLED;
	ipc = darwin_mm_ipc(current->mm);
	if (!ipc || !macho_current_exception_snapshot(ipc, type, &action))
		return result;
	wide = !!(action.behavior & MACHO_EXCEPTION_CODES);
	base_behavior = action.behavior & ~MACHO_EXCEPTION_CODES;
	state_mode = base_behavior == MACHO_EXCEPTION_STATE;
	if (base_behavior != MACHO_EXCEPTION_DEFAULT && !state_mode)
		goto put_action;
	reply = macho_endpoint_alloc();
	if (!reply)
		goto put_action;
	/* This private receiver can observe send-once exhaustion directly. */
	reply->exception_reply = true;
	msg = state_mode ?
		macho_exception_state_message(regs, type, codes, count, wide,
					      action.flavor, reply) :
		macho_exception_message(ipc, type, codes, count, wide, reply);
	if (!msg)
		goto put_reply;
	if (!darwin_task_ensure(current)) {
		macho_msg_free(msg);
		goto put_reply;
	}

	init_waitqueue_func_entry(&reply_wake, macho_exception_endpoint_wake);
	init_waitqueue_func_entry(&handler_wake, macho_exception_endpoint_wake);
	reply_wake.private = handler_wake.private = current;
	add_wait_queue(&reply->readable, &reply_wake);
	add_wait_queue(&action.port->readable, &handler_wake);
	scoped_guard(task_lock, current) {
		struct darwin_task *dt = darwin_task(current);

		dt->exception_wait = &wait;
		WRITE_ONCE(dt->thread_parked, true);
	}

	if (macho_exception_cancelled(epoch) || fatal_signal_pending(current) ||
	    macho_endpoint_enqueue(action.port, msg, true, NULL)) {
		macho_msg_free(msg);
		goto finish;
	}

	for (;;) {
		if (macho_exception_cancelled(epoch) || fatal_signal_pending(current))
			break;
		macho_thread_state_service(regs);
		if (!macho_exception_read_reply(regs, reply, wide, state_mode,
						action.flavor, &handled)) {
			if (handled)
				result = MACHO_EXCEPTION_HANDLED;
			break;
		}
		if (READ_ONCE(action.port->dead) || !atomic_read(&reply->send_once_holders))
			break;
		if (wait_var_event_killable(macho_thread_stop_key(current),
					    macho_exception_cancelled(epoch) ||
					    READ_ONCE(action.port->dead) ||
					    READ_ONCE(reply->queued) ||
					    !atomic_read(&reply->send_once_holders) ||
					    macho_thread_state_pending()))
			break;
	}

finish:
	scoped_guard(task_lock, current) {
		struct darwin_task *dt = darwin_task(current);

		if (macho_exception_cancelled(epoch) || fatal_signal_pending(current))
			result = MACHO_EXCEPTION_CANCELLED;
		if (result == MACHO_EXCEPTION_HANDLED && signal)
			*signal = wait.signal;
		dt->exception_wait = NULL;
		WRITE_ONCE(dt->thread_parked, false);
	}
	remove_wait_queue(&action.port->readable, &handler_wake);
	remove_wait_queue(&reply->readable, &reply_wake);
put_reply:
	macho_endpoint_kill(reply);
	macho_endpoint_put(reply);
put_action:
	macho_send_drop(action.port);
	return result;
}

struct macho_thread_snapshot_request {
	struct macho_thread_state_request *state;
	const struct macho_task_target *target;
};

static int macho_thread_state_read_offcpu(struct task_struct *thread, void *arg)
{
	const struct macho_thread_snapshot_request *snapshot = arg;
	struct macho_thread_state_request *req = snapshot->state;
	const struct darwin_task *tdt = darwin_task_ro(thread);
	const struct pt_regs *regs;

	if (task_curr(thread))
		return -EBUSY;
#ifdef CONFIG_SMP
	if (smp_load_acquire(&thread->on_cpu))
		return -EBUSY;
#endif
	if (!macho_thread_has_live_mm(thread) || thread->mm != snapshot->target->mm || !tdt)
		return -EAGAIN;

	if (req->flavor == MACHO_X86_EXCEPTION_STATE64) {
		req->state.exception = (struct macho_x86_exception_state64) {
			.trap = thread->thread.trap_nr,
			.error = thread->thread.error_code,
			.fault_address = thread->thread.cr2,
		};
		return 0;
	}

	regs = task_pt_regs(thread);
	req->state.general = (struct macho_x86_thread_state64) {
		.rax = regs->ax, .rbx = regs->bx, .rcx = regs->cx, .rdx = regs->dx,
		.rdi = regs->di, .rsi = regs->si, .rbp = regs->bp, .rsp = regs->sp,
		.r8 = regs->r8, .r9 = regs->r9, .r10 = regs->r10, .r11 = regs->r11,
		.r12 = regs->r12, .r13 = regs->r13, .r14 = regs->r14, .r15 = regs->r15,
		.rip = regs->ip, .rflags = regs->flags, .cs = regs->cs,
		.fs = thread->thread.fsindex, .gs = thread->thread.gsindex,
	};
	if (test_ti_thread_flag(task_thread_info(thread), TIF_FORCED_TF))
		req->state.general.rflags &= ~X86_EFLAGS_TF;
	/*
	 * Synchronization marks every peer, including threads sleeping outside
	 * any registered range. Project the same PC as the return rendezvous,
	 * leaving the target's pending fixup and saved frame intact.
	 */
	if (unlikely(READ_ONCE(tdt->restartable_pending))) {
		unsigned long pc = macho_restartable_recovery(snapshot->target->ipc, regs->ip);

		if (pc)
			req->state.general.rip = pc;
	}
	return 0;
}

static bool macho_thread_state_try_offcpu(struct macho_thread_target *target,
					  struct macho_thread_state_request *req)
{
	struct macho_thread_snapshot_request snapshot = { req, &target->task };
	struct task_struct *thread = target->thread;

	if (req->set || thread == current ||
	    (req->flavor != MACHO_X86_THREAD_STATE64 &&
	     req->flavor != MACHO_X86_EXCEPTION_STATE64))
		return false;
	/*
	 * thread_get_state does not require a prior thread_suspend.  For a
	 * blocked thread, task_call_func pins it off CPU for the entire copy,
	 * including against a concurrent wakeup.  Its saved user registers
	 * are available even if the syscall has no reason to return.  Only
	 * wait for a running thread to park when a caller already holds it.
	 */
	if (READ_ONCE(darwin_task_ro(thread)->thread_suspend_count) <= 0 &&
	    !macho_task_stop_count(target->task.mm))
		return task_call_func(thread, macho_thread_state_read_offcpu, &snapshot) == 0;

	if (READ_ONCE(thread->__state) != TASK_RUNNING) {
		wait_task_inactive(thread, 0);
	} else if (task_curr(thread)) {
		macho_thread_stop_wake(thread);
		for (unsigned int spin = 0; spin < 64 && task_curr(thread); spin++)
			cpu_relax();
		if (READ_ONCE(thread->__state) != TASK_RUNNING)
			wait_task_inactive(thread, 0);
	}
	return task_call_func(thread, macho_thread_state_read_offcpu, &snapshot) == 0;
}

static u32 macho_thread_state_rendezvous(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 struct macho_thread_state_request *req)
{
	struct macho_thread_target target;
	struct task_struct *thread;
	bool cancelled = false;
	u32 result;

	result = macho_thread_target_get(ipc, rpc, 0,
			req->set ? MACHO_PORT_THREAD : MACHO_PORT_THREAD_READ, &target);
	if (result)
		return result;
	thread = target.thread;
	if (macho_thread_state_try_offcpu(&target, req)) {
		macho_thread_target_put(&target);
		return KERN_SUCCESS;
	}
	INIT_HLIST_NODE(&req->link);
	init_completion(&req->done);

	result = KERN_TERMINATED;
	scoped_guard(task_lock, thread) {
		struct darwin_task *tdt = darwin_task(thread);

		if (tdt && macho_thread_target_live(&target)) {
			if (thread != current) {
				get_task_struct(thread);
				req->phase = MACHO_THREAD_STATE_QUEUED;
				hlist_add_head(&req->link, &tdt->thread_state_requests);
			}
			result = KERN_SUCCESS;
		}
	}
	/* mm_release cancels the published request, without an exec-lock waiter. */
	macho_thread_target_put(&target);
	if (result)
		return result;
	if (thread == current)
		return macho_thread_state_execute(task_pt_regs(current), req);

	macho_thread_stop_wake(thread);
	/*
	 * Leave ordinary blocked syscalls alone. The user-return rendezvous may
	 * be unreachable until that syscall completes, so bound the wait.
	 */
	if (wait_for_completion_interruptible_timeout(&req->done, HZ) <= 0) {
		scoped_guard(task_lock, thread) {
			if (req->phase == MACHO_THREAD_STATE_QUEUED) {
				hlist_del_init(&req->link);
				cancelled = true;
			}
		}
		/* A dequeued request still owns this stack until it completes. */
		if (!cancelled)
			wait_for_completion(&req->done);
	}
	put_task_struct(thread);
	return cancelled ? KERN_ABORTED : req->result;
}


static int macho_thread_state_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  s32 id, u32 size)
{
	struct macho_host_info_request request;
	struct macho_x86_state_header inner;
	struct macho_thread_state_request state = { .set = id == MIG_THREAD_SET_STATE };
	struct {
		struct macho_mig_result result;
		u32 count;
		u8 info[sizeof(inner) + sizeof(state.state)];
	} reply = {};
	u32 payload_size, header_size, state_count, result;

	if (size < sizeof(request) || (!state.set && size != sizeof(request)))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	switch (request.flavor) {
	case MACHO_X86_THREAD_STATE64:
	case MACHO_X86_THREAD_STATE:
		payload_size = sizeof(state.state.general);
		inner.flavor = MACHO_X86_THREAD_STATE64;
		header_size = request.flavor == MACHO_X86_THREAD_STATE ? sizeof(inner) : 0;
		break;
	case MACHO_X86_FLOAT_STATE64:
	case MACHO_X86_FLOAT_STATE:
		payload_size = sizeof(state.state.avx.floating);
		inner.flavor = MACHO_X86_FLOAT_STATE64;
		header_size = request.flavor == MACHO_X86_FLOAT_STATE ? sizeof(inner) : 0;
		break;
	case MACHO_X86_AVX_STATE64:
	case MACHO_X86_AVX_STATE:
		payload_size = sizeof(state.state.avx);
		inner.flavor = MACHO_X86_AVX_STATE64;
		header_size = request.flavor == MACHO_X86_AVX_STATE ? sizeof(inner) : 0;
		break;
	case MACHO_X86_EXCEPTION_STATE64:
	case MACHO_X86_EXCEPTION_STATE:
		if (state.set)
			return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
		payload_size = sizeof(state.state.exception);
		inner.flavor = MACHO_X86_EXCEPTION_STATE64;
		header_size = request.flavor == MACHO_X86_EXCEPTION_STATE ? sizeof(inner) : 0;
		break;
	default:
		return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
	}

	state.flavor = inner.flavor;
	inner.count = payload_size / sizeof(u32);
	state_count = (header_size + payload_size) / sizeof(u32);
	if (state.set) {
		if (request.count != state_count ||
		    size != sizeof(request) + header_size + payload_size)
			return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
		if (header_size) {
			struct macho_x86_state_header input;

			if (macho_rpc_read(rpc, sizeof(request), &input, sizeof(input)))
				return MACH_SEND_INVALID_DATA;
			if (input.flavor != inner.flavor || input.count != inner.count)
				return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
		}
		if (macho_rpc_read(rpc, sizeof(request) + header_size, &state.state,
				   payload_size))
			return MACH_SEND_INVALID_DATA;
	} else if (request.count < state_count) {
		return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
	}

	result = macho_thread_state_rendezvous(ipc, rpc, &state);
	if (result || state.set)
		return macho_rpc_error(ipc, rpc, id, result);

	if (header_size)
		memcpy(reply.info, &inner, sizeof(inner));
	memcpy(reply.info + header_size, &state.state, payload_size);
	reply.count = state_count;
	size = offsetof(typeof(reply), info) + header_size + payload_size;
	reply.result.header = macho_reply_header(rpc, id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

#ifdef CONFIG_SMP
static void macho_thread_suspend_ipi(void *unused)
{
	/* The pending user-return work prevents further user execution. */
}

void macho_thread_stop_synchronize(struct task_struct *thread)
{
	int cpu;

	if (thread == current)
		return;
	/*
	 * The flag was published before sampling the scheduler. An off-CPU
	 * thread will see it on return to user mode. If a running thread
	 * migrates, it has already entered the kernel on the old CPU.
	 */
	cpu = task_call_func(thread, macho_thread_running_cpu, NULL);
	if (cpu >= 0)
		smp_call_function_single(cpu, macho_thread_suspend_ipi, NULL, true);
}
#else
void macho_thread_stop_synchronize(struct task_struct *thread) { }
#endif

static int macho_thread_suspend_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				    s32 id)
{
	struct macho_thread_target target;
	struct task_struct *thread;
	struct darwin_task *tdt;
	u32 result;
	bool suspend = id == MIG_THREAD_SUSPEND;
	s32 count = 0;

	result = macho_thread_target_get(ipc, rpc, 0, MACHO_PORT_THREAD, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, id, result);
	thread = target.thread;
	tdt = darwin_task(thread);
	result = KERN_TERMINATED;

	scoped_guard(task_lock, thread) {
		if (!tdt || !macho_thread_target_live(&target))
			break;
		count = READ_ONCE(tdt->thread_suspend_count);
		if (suspend && count == S32_MAX) {
			result = KERN_RESOURCE_SHORTAGE;
		} else if (!suspend && !count) {
			result = KERN_FAILURE;
		} else {
			smp_store_release(&tdt->thread_suspend_count,
				  count + (suspend ? 1 : -1));
			result = KERN_SUCCESS;
		}
	}
	if (!result) {
		if (suspend) {
			set_notify_resume(thread);
			macho_thread_stop_synchronize(thread);
		} else if (count == 1) {
			/* Order the zero count before wake_up_var's lockless queue test. */
			smp_mb();
			wake_up_var(&tdt->thread_suspend_count);
		}
	}
	macho_thread_target_put(&target);
	return macho_rpc_error(ipc, rpc, id, result);
}

struct macho_thread_basic_info {
	struct macho_task_time user_time, system_time;
	s32 cpu_usage, policy, run_state, flags, suspend_count, sleep_time;
};

static_assert(sizeof(struct macho_thread_basic_info) == 40);
static_assert(sizeof(struct macho_thread_extended_info) == 112);

static int macho_thread_extended_snapshot(struct task_struct *thread,
					   struct macho_thread_extended_info *info, s32 *count)
{
	enum {
		thread_running = 1,
		thread_stopped = 2,
		thread_waiting = 3,
		thread_uninterruptible = 4,
		thread_halted = 5,
		max_user_priority = 63,
	};
	const struct darwin_task *tdt = darwin_task_ro(thread);
	unsigned int state;
	int error;

	error = macho_sched_thread_info(thread, &info->cpu_usage, &info->priority,
					&info->current_priority, &info->policy);
	if (error)
		return error;
	task_cputime_adjusted(thread, &info->user_time, &info->system_time);
	*count = READ_ONCE(tdt->thread_suspend_count);
	state = READ_ONCE(thread->__state);
	if (READ_ONCE(thread->exit_state))
		info->run_state = thread_halted;
	else if (!state)
		info->run_state = thread_running;
	else if (READ_ONCE(tdt->thread_parked) || (state & (__TASK_STOPPED | __TASK_TRACED)))
		info->run_state = thread_stopped;
	else if (state & TASK_UNINTERRUPTIBLE)
		info->run_state = thread_uninterruptible;
	else if (*count)
		info->run_state = thread_stopped;
	else
		info->run_state = thread_waiting;
	info->max_priority = max_user_priority;
	get_task_comm(info->name, thread);
	return 0;
}

int macho_proc_thread_list(struct task_struct *leader, struct mm_struct *mm, bool unique,
			    u64 *out, u32 capacity)
{
	struct task_struct **threads;
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	u32 count, copied = 0;
	int result = 0;

	threads = macho_thread_snapshot(leader, &count);
	if (!threads)
		return -ENOMEM;
	for (u32 i = 0; i < count && copied < capacity; i++) {
		struct macho_thread_object *object;
		struct task_struct *thread = threads[i];

		result = macho_thread_owner(ipc, mm, thread, false, &object);
		if (result == -ESRCH)
			continue;
		if (result < 0)
			goto out;
		out[copied++] = unique ? object->id : x86_gsbase_read_task(thread);
		macho_thread_object_put(object);
	}
	result = copied;
out:
	macho_thread_snapshot_put(threads, count);
	return result;
}

int macho_proc_thread_snapshot(struct task_struct *leader, struct mm_struct *mm, bool unique,
				u64 id, struct macho_thread_extended_info *info)
{
	struct task_struct **threads;
	struct macho_ipc *ipc = darwin_mm_ipc(mm);
	u32 count;
	s32 suspend_count;
	int result;

	threads = macho_thread_snapshot(leader, &count);
	if (!threads)
		return -ENOMEM;
	for (u32 i = 0; i < count; i++) {
		struct macho_thread_object *object;
		struct task_struct *thread = threads[i];
		u64 identity;

		result = macho_thread_owner(ipc, mm, thread, false, &object);
		if (result == -ESRCH)
			continue;
		if (result < 0)
			goto out;
		identity = unique ? object->id : x86_gsbase_read_task(thread);
		macho_thread_object_put(object);
		if (id == identity) {
			result = macho_thread_extended_snapshot(thread, info, &suspend_count);
			goto out;
		}
	}
	result = -ESRCH;
out:
	macho_thread_snapshot_put(threads, count);
	return result;
}

static int macho_thread_info(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	enum {
		thread_basic_info = 3,
		thread_identifier_info = 4,
		thread_extended_info = 5,
		thread_sched_timeshare_info = 10,
		thread_sched_rr_info = 11,
		thread_sched_fifo_info = 12,
	};
	struct macho_host_info_request request;
	struct {
		struct macho_mig_result result;
		u32 count;
		union {
			struct macho_thread_basic_info basic;
			struct { u64 id, handle, dispatch; } identifier;
			struct macho_thread_extended_info extended;
			struct {
				s32 max_priority, base_priority, cur_priority;
				s32 depressed, depress_priority;
			} timeshare;
			struct {
				s32 max_priority, base_priority, quantum;
				s32 depressed, depress_priority;
			} rr;
			struct {
				s32 max_priority, base_priority;
				s32 depressed, depress_priority;
			} fifo;
		} info;
	} reply = {};
	struct macho_thread_extended_info info = {};
	struct macho_thread_target target;
	struct task_struct *thread;
	unsigned int size;
	s32 count;
	int err;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	switch (request.flavor) {
	case thread_basic_info:
		size = sizeof(reply.info.basic);
		break;
	case thread_identifier_info:
		size = sizeof(reply.info.identifier);
		break;
	case thread_extended_info:
		size = sizeof(reply.info.extended);
		break;
	case thread_sched_timeshare_info:
		size = sizeof(reply.info.timeshare);
		break;
	case thread_sched_rr_info:
		size = sizeof(reply.info.rr);
		break;
	case thread_sched_fifo_info:
		size = sizeof(reply.info.fifo);
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_INVALID_ARGUMENT);
	}
	reply.count = size / sizeof(u32);
	if (request.count < reply.count)
		return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_INVALID_ARGUMENT);

	err = macho_thread_target_get(ipc, rpc, 0, MACHO_PORT_THREAD_INSPECT, &target);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, err);
	if (request.flavor == thread_sched_fifo_info) {
		macho_thread_target_put(&target);
		return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_INVALID_POLICY);
	}
	thread = target.thread;
	if (request.flavor == thread_identifier_info) {
		struct macho_pthread *pthread = smp_load_acquire(&darwin_mm_ro(target.task.mm)->pthread);
		u64 handle = x86_gsbase_read_task(thread);

		reply.info.identifier.id = target.object->id;
		reply.info.identifier.handle = handle;
		if (handle && !IS_ERR_OR_NULL(pthread))
			reply.info.identifier.dispatch = handle + pthread->layout.dispatch_queue_offset;
		goto finish;
	}
	err = macho_thread_extended_snapshot(thread, &info, &count);
	if (err) {
		macho_thread_target_put(&target);
		return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_NOT_SUPPORTED);
	}

	if (request.flavor == thread_basic_info) {
		reply.info.basic = (struct macho_thread_basic_info) {
			.user_time = macho_task_time_from_ns(info.user_time),
			.system_time = macho_task_time_from_ns(info.system_time),
			.cpu_usage = info.cpu_usage,
			.policy = info.policy,
			.run_state = info.run_state,
			.suspend_count = count,
		};
	} else if (request.flavor == thread_sched_timeshare_info) {
		if (info.policy != MACHO_SCHED_TIMESHARE) {
			macho_thread_target_put(&target);
			return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_INVALID_POLICY);
		}
		reply.info.timeshare = (typeof(reply.info.timeshare)) {
			.max_priority = info.max_priority,
			.base_priority = info.priority,
			.cur_priority = info.current_priority,
			.depressed = 0,
			.depress_priority = -1,
		};
	} else if (request.flavor == thread_sched_rr_info) {
		if (info.policy == MACHO_SCHED_TIMESHARE) {
			macho_thread_target_put(&target);
			return macho_rpc_error(ipc, rpc, MIG_THREAD_INFO, KERN_INVALID_POLICY);
		}
		reply.info.rr = (typeof(reply.info.rr)) {
			.max_priority = info.max_priority,
			.base_priority = info.priority,
			.quantum = 10,
			.depressed = 0,
			.depress_priority = -1,
		};
	} else {
		reply.info.extended = info;
	}
finish:
	macho_thread_target_put(&target);

	size += offsetof(typeof(reply), info);
	reply.result.header = macho_reply_header(rpc, MIG_THREAD_INFO, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static int macho_thread_legacy_policy(struct macho_thread_target *target,
				      u32 policy, const u32 *base, u32 count)
{
	s32 priority = (s32)base[0], importance;
	struct macho_thread_object *object = target->object;
	int err;

	switch (policy) {
	case MACHO_SCHED_TIMESHARE:
	case MACHO_SCHED_FIFO:
		if (count != 1)
			return KERN_INVALID_ARGUMENT;
		break;
	case MACHO_SCHED_ROUND_ROBIN:
		/* XNU validates the quantum word's presence and uses fixed mode. */
		if (count != 2)
			return KERN_INVALID_ARGUMENT;
		break;
	default:
		return KERN_INVALID_POLICY;
	}
	/* set_limit follows the variable-length policy_base_t. */
	if (!base[count] && priority > 63)
		return KERN_POLICY_LIMIT;
	if (priority < 0 || priority > 127)
		return KERN_INVALID_ARGUMENT;
	if (READ_ONCE(darwin_task_ro(target->thread)->worker_kind) != MACHO_WORKER_NONE)
		return KERN_POLICY_STATIC;

	guard(mutex)(&target->task.ipc->lock);
	if (object->time_constraint_set)
		return KERN_FAILURE;
	err = macho_sched_set_explicit(target->thread, policy, priority, &importance);
	if (err)
		return err == -ESRCH ? KERN_TERMINATED : KERN_FAILURE;
	WRITE_ONCE(object->timeshare, policy == MACHO_SCHED_TIMESHARE);
	WRITE_ONCE(object->timeshare_set, true);
	WRITE_ONCE(object->precedence, importance);
	return KERN_SUCCESS;
}

static int macho_thread_policy_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   const struct macho_msg_header *header)
{
	struct {
		struct macho_host_info_request fields;
		u32 words[MACH_THREAD_POLICY_MAX_WORDS + 1];
	} request = {};
	struct {
		struct macho_mig_result result;
		u32 count, words[MACH_THREAD_POLICY_MAX_WORDS + 1];
	} reply = {};
	bool legacy = header->id == MIG_THREAD_POLICY;
	bool setting = legacy || header->id == MIG_THREAD_POLICY_SET;
	struct macho_thread_target target;
	u32 count, needed, size;
	bool get_default = false;
	int err;

	if (header->size < sizeof(request.fields) || header->size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, header->size) ||
	    memcmp(request.fields.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	count = request.fields.count;
	if (legacy) {
		if (count > MACH_THREAD_POLICY_MAX_WORDS ||
		    header->size != sizeof(request.fields) + (count + 1) * sizeof(u32))
			return MACH_SEND_INVALID_HEADER;
	} else if (setting) {
		if (count > MACH_THREAD_POLICY_MAX_WORDS ||
		    header->size != sizeof(request.fields) + count * sizeof(u32))
			return MACH_SEND_INVALID_HEADER;
	} else {
		if (header->size != sizeof(request.fields) + sizeof(u32))
			return MACH_SEND_INVALID_HEADER;
		get_default = request.words[0] != 0;
	}

	err = macho_thread_target_get(ipc, rpc, 0,
				      setting ? MACHO_PORT_THREAD : MACHO_PORT_THREAD_INSPECT,
				      &target);
	if (err)
		return macho_rpc_error(ipc, rpc, header->id, err);

	if (legacy) {
		err = macho_thread_legacy_policy(&target, request.fields.flavor,
						request.words, count);
		macho_thread_target_put(&target);
		return macho_rpc_error(ipc, rpc, header->id, err);
	}

	switch (request.fields.flavor) {
	case MACH_THREAD_EXTENDED_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting) {
			u32 timeshare = request.words[0] ? 1 : 0;
			bool was_rt = false;
			s32 precedence = 0;

			scoped_guard(mutex, &target.task.ipc->lock) {
				WRITE_ONCE(target.object->timeshare, timeshare);
				WRITE_ONCE(target.object->timeshare_set, true);
				if (timeshare && target.object->time_constraint_set) {
					target.object->time_constraint_set = false;
					was_rt = true;
					precedence = READ_ONCE(target.object->precedence);
				}
			}
			if (was_rt || (timeshare &&
				       (READ_ONCE(target.thread->policy) == SCHED_FIFO ||
					READ_ONCE(darwin_task_ro(target.thread)->sched_policy) ==
						MACHO_SCHED_TIME_CONSTRAINT)))
				macho_sched_set_timeshare(target.thread, precedence);
		} else {
			scoped_guard(mutex, &target.task.ipc->lock) {
				if (!get_default && target.object->time_constraint_set)
					get_default = true;
				reply.words[0] = (!get_default &&
						  READ_ONCE(target.object->timeshare_set)) ?
						 READ_ONCE(target.object->timeshare) : 1;
			}
		}
		break;
	case MACH_THREAD_TIME_CONSTRAINT_POLICY:
		needed = 4;
		if (count < needed)
			goto invalid;
		if (setting) {
			u32 comp = request.words[1], constraint = request.words[2];

			if (!comp || constraint < comp)
				goto invalid;
			scoped_guard(mutex, &target.task.ipc->lock) {
				memcpy(target.object->time_constraint, request.words, 4 * sizeof(u32));
				target.object->time_constraint_set = true;
			}
			/* macho_thread_target_get validated the MACHO_PORT_THREAD control right. */
			macho_sched_set_time_constraint(target.thread);
		} else {
			scoped_guard(mutex, &target.task.ipc->lock) {
				if (!get_default && target.object->time_constraint_set) {
					memcpy(reply.words, target.object->time_constraint,
					       4 * sizeof(u32));
				} else {
					reply.words[0] = 0;
					reply.words[1] = 500000;
					reply.words[2] = 1000000;
					reply.words[3] = 1;
					get_default = true;
				}
			}
		}
		break;
	case MACH_THREAD_PRECEDENCE_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting) {
			s32 importance = (s32)request.words[0];

			WRITE_ONCE(target.object->precedence, importance);
			macho_sched_set_precedence(target.thread, importance);
		} else {
			reply.words[0] = get_default ? 0 : (u32)READ_ONCE(target.object->precedence);
		}
		break;
	case MACH_THREAD_AFFINITY_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting)
			WRITE_ONCE(target.object->affinity_tag, request.words[0]);
		else
			reply.words[0] = get_default ? 0 : READ_ONCE(target.object->affinity_tag);
		break;
	case MACH_THREAD_BACKGROUND_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting)
			WRITE_ONCE(target.object->background_priority, request.words[0]);
		else
			reply.words[0] = get_default ? 0 :
					 READ_ONCE(target.object->background_priority);
		break;
	case MACH_THREAD_LATENCY_QOS_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting)
			WRITE_ONCE(target.object->latency_qos, request.words[0]);
		else
			reply.words[0] = get_default ? 0 : READ_ONCE(target.object->latency_qos);
		break;
	case MACH_THREAD_THROUGHPUT_QOS_POLICY:
		needed = 1;
		if (count < needed)
			goto invalid;
		if (setting)
			WRITE_ONCE(target.object->throughput_qos, request.words[0]);
		else
			reply.words[0] = get_default ? 0 : READ_ONCE(target.object->throughput_qos);
		break;
	default:
		goto invalid;
	}

	macho_thread_target_put(&target);
	if (setting)
		return macho_rpc_error(ipc, rpc, header->id, KERN_SUCCESS);

	reply.count = needed;
	reply.words[reply.count] = get_default ? 1 : 0;
	size = offsetof(typeof(reply), words) + (reply.count + 1) * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, header->id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);

invalid:
	macho_thread_target_put(&target);
	return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
}

static int macho_thread_get_voucher(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_THREAD_GET_MACH_VOUCHER, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	struct macho_special_port_request request;
	struct macho_ipc_port *port;
	struct task_struct *thread;
	struct macho_msg *msg;
	bool live;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	/* CURRENT and EFFECTIVE both refer to the adopted thread voucher. */

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	mutex_lock(&ipc->lock);
	port = rpc->destination;
	rcu_read_lock();
	thread = port && port->thread_owner && port->thread_object ?
		pid_task(port->thread_object->pid, PIDTYPE_PID) : NULL;
	live = thread && READ_ONCE(thread->mm) == current->mm &&
	       !(READ_ONCE(thread->flags) & PF_EXITING);
	rcu_read_unlock();
	if (live && port->voucher_adopted) {
		msg->bank_reply_adopted = true;
		msg->bank_reply = port->bank_account;
		if (msg->bank_reply)
			refcount_inc(&msg->bank_reply->refs);
	}
	mutex_unlock(&ipc->lock);
	if (!live) {
		macho_msg_free(msg);
		return macho_rpc_error(ipc, rpc, MIG_THREAD_GET_MACH_VOUCHER,
				       KERN_INVALID_ARGUMENT);
	}

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

static int macho_thread_set_voucher_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					u32 id, u32 size)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_port_descriptor desc[2];
	} req = {};
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_THREAD_SWAP_MACH_VOUCHER, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	bool swap = id == MIG_THREAD_SWAP_MACH_VOUCHER;
	size_t expected_size = swap ? sizeof(req) : sizeof(struct macho_port_reply);
	struct macho_bank_account *account = NULL, *previous = NULL;
	struct macho_msg *msg = NULL;
	struct macho_ipc_port *port, *vport;
	struct task_struct *thread;
	bool live, old_adopted = false;
	u32 new_name;

	if (size != expected_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &req, expected_size))
		return MACH_SEND_INVALID_DATA;
	if (req.count != (swap ? 2U : 1U) ||
	    req.desc[0].type != MACH_MSG_PORT_DESCRIPTOR ||
	    req.desc[0].disposition != MACH_MSG_TYPE_COPY_SEND)
		return MACH_SEND_INVALID_HEADER;
	if (swap && (req.desc[1].type != MACH_MSG_PORT_DESCRIPTOR ||
		     req.desc[1].disposition != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_HEADER;

	if (swap) {
		msg = macho_msg_alloc(sizeof(reply));
		if (!msg)
			return MACH_SEND_NO_BUFFER;
	}

	new_name = req.desc[0].name;
	mutex_lock(&ipc->lock);
	if (new_name) {
		vport = macho_bank_send_right(ipc, new_name);
		if (!vport) {
			mutex_unlock(&ipc->lock);
			if (msg)
				macho_msg_free(msg);
			return MACH_SEND_INVALID_RIGHT;
		}
		account = vport->bank_account;
		if (account)
			refcount_inc(&account->refs);
	}
	if (swap && req.desc[1].name && !macho_bank_send_right(ipc, req.desc[1].name)) {
		mutex_unlock(&ipc->lock);
		macho_bank_account_put(account);
		if (msg)
			macho_msg_free(msg);
		return MACH_SEND_INVALID_RIGHT;
	}

	port = rpc->destination;
	rcu_read_lock();
	thread = port && port->thread_owner && port->thread_object ?
		 pid_task(port->thread_object->pid, PIDTYPE_PID) : NULL;
	live = thread && READ_ONCE(thread->mm) == current->mm &&
	       !(READ_ONCE(thread->flags) & PF_EXITING);
	if (live) {
		struct darwin_task *dt = darwin_task(thread);

		if (dt) {
			if (new_name && account) {
				WRITE_ONCE(dt->adopted_persona_id, account->holder_persona_id);
				WRITE_ONCE(dt->has_adopted_persona, true);
			} else {
				WRITE_ONCE(dt->has_adopted_persona, false);
			}
		}
	}
	rcu_read_unlock();

	if (live) {
		old_adopted = port->voucher_adopted;
		previous = port->bank_account;
		port->bank_account = account;
		port->voucher_adopted = !!new_name;
		if (swap && old_adopted) {
			msg->bank_reply_adopted = true;
			msg->bank_reply = previous;
			if (msg->bank_reply)
				refcount_inc(&msg->bank_reply->refs);
		}
	}
	mutex_unlock(&ipc->lock);

	if (!live) {
		macho_bank_account_put(account);
		if (msg)
			macho_msg_free(msg);
		return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
	}

	macho_bank_account_put(previous);
	if (!swap)
		return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

static int macho_voucher_attr_command_rpc(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 key, command, in_count;
	} req;
	struct macho_proc_persona_info {
		u64 unique_pid;
		s32 pid;
		u32 flags, pidversion, persona_id, uid, gid;
		u8 macho_uuid[16];
	};
	struct {
		struct macho_mig_result result;
		u32 count;
		union {
			u32 word;
			s32 pid;
			struct {
				struct macho_proc_persona_info originator;
				struct macho_proc_persona_info proximate;
			} token;
			u8 bytes[96];
		};
	} reply = {};
	const struct macho_bank_account *account = NULL;
	struct macho_ipc_port *port;
	u32 aligned_in, out_max, out_len = 0;
	size_t reply_size;
	int code = KERN_SUCCESS;

	static_assert(sizeof(struct macho_proc_persona_info) == 48);

	if (size < sizeof(req) + sizeof(u32))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &req, sizeof(req)) ||
	    memcmp(req.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (req.in_count > 4096)
		return MACH_SEND_INVALID_DATA;
	aligned_in = ALIGN(req.in_count, 4);
	if (size != sizeof(req) + aligned_in + sizeof(u32))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(req) + aligned_in, &out_max, sizeof(out_max)) ||
	    out_max > 4096)
		return MACH_SEND_INVALID_DATA;

	mutex_lock(&ipc->lock);
	port = rpc->destination;
	if (!port || port->kind != MACHO_PORT_BANK_VOUCHER) {
		mutex_unlock(&ipc->lock);
		return MACH_SEND_INVALID_DEST;
	}
	account = port->bank_account;
	if (account)
		refcount_inc(&((struct macho_bank_account *)account)->refs);
	mutex_unlock(&ipc->lock);

	if (req.key != MACH_VOUCHER_KEY_BANK) {
		code = KERN_INVALID_ARGUMENT;
		goto out;
	}

	switch (req.command) {
	case 1: /* BANK_ORIGINATOR_PID */
	case 5: /* BANK_ORIGINATOR_PROXIMATE_PID */
		if (out_max < sizeof(s32)) {
			code = KERN_NO_SPACE;
			break;
		}
		reply.pid = pid_nr_ns(account ? account->holder : task_tgid(current),
				      task_active_pid_ns(current));
		out_len = sizeof(s32);
		break;
	case 2: /* BANK_PERSONA_TOKEN */
		if (out_max < sizeof(reply.token)) {
			code = KERN_NO_SPACE;
			break;
		}
		if (!account) {
			code = KERN_INVALID_OBJECT;
			break;
		}
		reply.token.originator.unique_pid = account->holder->ino;
		reply.token.originator.pid =
			pid_nr_ns(account->holder, task_active_pid_ns(current));
		reply.token.originator.pidversion = account->holder_version;
		reply.token.originator.persona_id = account->holder_persona_id;
		reply.token.originator.uid =
			from_kuid_munged(current_user_ns(), account->holder_cred->euid);
		reply.token.originator.gid =
			from_kgid_munged(current_user_ns(), account->holder_cred->egid);
		memcpy(reply.token.originator.macho_uuid, account->holder_uuid,
		       sizeof(account->holder_uuid));
		reply.token.proximate = reply.token.originator;
		out_len = sizeof(reply.token);
		break;
	case 3: /* BANK_PERSONA_ID */
		if (out_max < sizeof(u32)) {
			code = KERN_NO_SPACE;
			break;
		}
		reply.word = account ? account->holder_persona_id :
			     READ_ONCE(darwin_proc_ro(current->signal)->persona_id);
		out_len = sizeof(u32);
		break;
	case 4: { /* BANK_PERSONA_ADOPT_ANY */
		static const char adopt_ent[] = "com.apple.private.persona.adopt.any";

		if (out_max < sizeof(u32)) {
			code = KERN_NO_SPACE;
			break;
		}
		reply.word = (READ_ONCE(darwin_proc_ro(current->signal)->persona_id) ==
			      MACHO_PERSONA_ID_NONE ||
			      macho_sandbox_entitlement(current->mm, adopt_ent,
							sizeof(adopt_ent) - 1) == 1) ? 1 : 0;
		out_len = sizeof(u32);
		break;
	}
	default:
		code = KERN_INVALID_ARGUMENT;
		break;
	}

out:
	macho_bank_account_put((struct macho_bank_account *)account);
	if (code)
		return macho_rpc_error(ipc, rpc, MIG_MACH_VOUCHER_ATTR_COMMAND, code);

	reply.count = out_len;
	reply_size = offsetof(typeof(reply), bytes) + ALIGN(out_len, 4);
	reply.result.header = macho_reply_header(rpc, MIG_MACH_VOUCHER_ATTR_COMMAND,
						 reply_size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, reply_size, MACHO_PORT_LOCAL, 0);
}

static int macho_task_get_special_port(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_endpoint *endpoint;
	struct macho_special_port_request request;
	struct macho_task_target target;
	u32 err;
	int result;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_TASK_GET_SPECIAL_PORT, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	err = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_TASK_GET_SPECIAL_PORT, err);
	switch (request.selector) {
	case MACH_TASK_BOOTSTRAP_PORT:
		endpoint = macho_bootstrap_ref(target.ipc);
		break;
	case MACH_TASK_ACCESS_PORT:
	case MACH_TASK_DEBUG_CONTROL_PORT:
		mutex_lock(&target.ipc->lock);
		endpoint = request.selector == MACH_TASK_ACCESS_PORT ? target.ipc->task_access :
			target.ipc->debug_control;
		if (endpoint) {
			mutex_lock(&endpoint->lock);
			if (endpoint->dead)
				reply.descriptor.name = U32_MAX;
			else
				macho_endpoint_get(endpoint);
			mutex_unlock(&endpoint->lock);
			if (reply.descriptor.name == U32_MAX)
				endpoint = NULL;
		}
		mutex_unlock(&target.ipc->lock);
		break;
	default:
		macho_task_target_put(&target);
		return macho_rpc_error(ipc, rpc, MIG_TASK_GET_SPECIAL_PORT, KERN_INVALID_ARGUMENT);
	}
	macho_task_target_put(&target);

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					      MACHO_PORT_LOCAL, 0, endpoint, NULL);
	macho_endpoint_put(endpoint);
	return result;
}

enum macho_task_flavor {
	MACHO_TASK_CONTROL,
	MACHO_TASK_READ,
	MACHO_TASK_INSPECT,
	MACHO_TASK_NAME,
};

/*
 * Snapshot the identity under the caller's IPC lock. The token has its own
 * lifetime so an exited task makes resolution fail without killing the token.
 */
static struct pid *macho_task_identity_snapshot(struct macho_ipc *ipc,
					 const struct macho_rpc *rpc,
					      enum macho_port_kind kind,
					      struct macho_task_generation *generation)
{
	struct macho_ipc_port *port;

	guard(mutex)(&ipc->lock);
	if (rpc->source == MACH_TASK_SELF_NAME && kind == MACHO_PORT_TASK) {
		generation->pidversion = ipc->pidversion;
		generation->exec_id = READ_ONCE(current->group_leader->self_exec_id);
		return get_pid(task_tgid(current));
	}
	port = rpc->destination;
	if (!port || port->kind != kind)
		return NULL;
	*generation = port->task_name;
	return get_pid(port->target_task);
}

static int macho_task_identity_resolve(struct macho_inline_right *right,
				       enum macho_port_kind kind)
{
	struct macho_task_target target;
	u32 result;

	result = macho_task_target_resolve(right->task, &right->generation, &target);
	if (result)
		return result == KERN_ABORTED ? KERN_FAILURE : KERN_NOT_FOUND;
	if (kind == MACHO_PORT_TASK_IDENTITY_TOKEN) {
		right->task_lifetime = macho_endpoint_alloc();
	} else {
		if (right->task != task_tgid(current)) {
			/*
			 * A token carries identity. Its conversion acquires a new
			 * right, subject to the requested flavor's access policy.
			 */
			result = macho_task_acquisition_check(&target, kind);
			if (result) {
				if (result == KERN_INVALID_TASK)
					result = KERN_NOT_FOUND;
				goto put_target;
			}
		}
		right->task_lifetime = macho_task_lifetime_get(target.ipc);
	}
	result = right->task_lifetime ? KERN_SUCCESS : KERN_RESOURCE_SHORTAGE;
put_target:
	macho_task_target_put(&target);
	return result;
}

static int macho_task_identity_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   const struct macho_msg_header *header)
{
	static const enum macho_port_kind flavors[] = {
		[MACHO_TASK_CONTROL] = MACHO_PORT_TASK,
		[MACHO_TASK_READ] = MACHO_PORT_TASK_READ,
		[MACHO_TASK_INSPECT] = MACHO_PORT_TASK_INSPECT,
		[MACHO_TASK_NAME] = MACHO_PORT_TASK_NAME,
	};
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 flavor;
	} request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, header->id, sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	bool create = header->id == MIG_TASK_CREATE_IDENTITY_TOKEN;
	enum macho_port_kind source_kind, reply_kind;
	struct macho_inline_right *right;
	struct macho_msg *msg;
	u32 flavor = MACHO_TASK_CONTROL;
	int result;

	if (create) {
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		source_kind = MACHO_PORT_TASK;
		reply_kind = MACHO_PORT_TASK_IDENTITY_TOKEN;
	} else {
		if (header->size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		flavor = request.flavor;
		if (flavor >= ARRAY_SIZE(flavors))
			return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
		source_kind = MACHO_PORT_TASK_IDENTITY_TOKEN;
		reply_kind = flavors[flavor];
	}

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	right = kzalloc(sizeof(*right), GFP_KERNEL_ACCOUNT);
	if (!right) {
		macho_msg_free(msg);
		return MACH_SEND_NO_BUFFER;
	}
	msg->inline_ports = right;
	msg->inline_count = 1;
	right->disposition = MACH_MSG_TYPE_PORT_SEND;
	right->task_kind = reply_kind;
	right->task = macho_task_identity_snapshot(ipc, rpc, source_kind,
						  &right->generation);
	if (!right->task) {
		macho_msg_free(msg);
		return MACH_SEND_INVALID_DEST;
	}
	result = macho_task_identity_resolve(right, reply_kind);
	if (result) {
		macho_msg_free(msg);
		if (create && result == KERN_NOT_FOUND)
			result = KERN_INVALID_ARGUMENT;
		return macho_rpc_error(ipc, rpc, header->id, result);
	}

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

struct macho_set_special_port_request {
	struct macho_port_reply port;
	u8 ndr[8];
	s32 selector;
};

static_assert(sizeof(struct macho_set_special_port_request) == 52);

static int macho_task_set_special_port(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_set_special_port_request request;
	struct macho_endpoint *replacement = NULL, *old = NULL;
	struct macho_endpoint **slot;
	int result = KERN_SUCCESS, code = KERN_SUCCESS;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.port.count != 1 ||
	    request.port.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	switch (request.selector) {
	case MACH_TASK_BOOTSTRAP_PORT:
		slot = &ipc->bootstrap;
		break;
	case MACH_TASK_ACCESS_PORT:
		slot = &ipc->task_access;
		break;
	case MACH_TASK_DEBUG_CONTROL_PORT:
		slot = &ipc->debug_control;
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_TASK_SET_SPECIAL_PORT, KERN_INVALID_ARGUMENT);
	}

	mutex_lock(&ipc->lock);
	if (request.port.descriptor.name) {
		replacement = macho_special_port_send(ipc, request.port.descriptor.name);
		if (!replacement) {
			result = MACH_SEND_INVALID_RIGHT;
			goto unlock;
		}
	}
	/* XNU permits the task access broker to be installed only once. */
	if (request.selector == MACH_TASK_ACCESS_PORT && *slot) {
		code = KERN_NO_ACCESS;
		goto unlock;
	}
	old = *slot;
	*slot = replacement;
	replacement = NULL;

unlock:
	mutex_unlock(&ipc->lock);
	macho_send_drop(old);
	macho_send_drop(replacement);
	if (result)
		return result;
	return macho_rpc_error(ipc, rpc, MIG_TASK_SET_SPECIAL_PORT, code);
}

enum {
	MACH_HOST_PORT = 1,
	MACH_HOST_PRIV_PORT = 2,
	MACH_HOST_IO_MAIN_PORT = 3,
	MACH_HOST_MAX_KERNEL_PORT = 7,
	MACH_HOST_NODE_PORT = 26,
	MACH_HOST_MAX_SPECIAL_PORT = 35,
};

struct macho_host_special_port {
	struct list_head link;
	struct pid_namespace *ns;
	struct macho_endpoint *send;
	u32 selector;
};

static DEFINE_MUTEX(macho_host_special_lock);
static LIST_HEAD(macho_host_special_ports);

static struct macho_host_special_port *
macho_host_special_find(struct pid_namespace *ns, u32 selector)
{
	struct macho_host_special_port *slot;

	lockdep_assert_held(&macho_host_special_lock);
	list_for_each_entry(slot, &macho_host_special_ports, link)
		if (slot->ns == ns && slot->selector == selector)
			return slot;
	return NULL;
}

static void macho_host_special_free(struct macho_host_special_port *slot)
{
	if (!slot)
		return;
	macho_send_drop(slot->send);
	put_pid_ns(slot->ns);
	kfree(slot);
}

static void macho_host_special_dead(struct macho_endpoint *endpoint)
{
	struct macho_host_special_port *slot, *next;
	LIST_HEAD(dead);

	scoped_guard(mutex, &macho_host_special_lock)
		list_for_each_entry_safe(slot, next, &macho_host_special_ports, link)
			if (slot->send == endpoint)
				list_move_tail(&slot->link, &dead);
	list_for_each_entry_safe(slot, next, &dead, link) {
		list_del(&slot->link);
		macho_host_special_free(slot);
	}
}

/*
 * XNU grants a task its own host-priv name according to its security token.
 * This ABI represents both flavors through the per-task synthetic host name.
 * Select the privileged view using the guest's effective root identity.
 */
static bool macho_host_privileged(const struct macho_rpc *rpc)
{
	struct user_namespace *owner = task_active_pid_ns(current)->user_ns;

	return rpc->source == MACH_HOST_SELF_NAME &&
	       uid_eq(current_euid(), make_kuid(owner, 0)) &&
	       ns_capable(owner, CAP_SYS_ADMIN) &&
	       macho_sandbox_check_op(MACHO_SB_OP_MACH_PRIV_HOST_PORT) == 0;
}

static int macho_host_get_special_port(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		s32 node, selector;
	} request;
	struct macho_host_special_port *slot;
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct macho_endpoint *send = NULL;
	int result;
	enum macho_port_kind kind = MACHO_PORT_LOCAL;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_HOST_GET_SPECIAL_PORT, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	/* XNU's host_get_special_port ignores the node on Intel. */
	if (!macho_host_privileged(rpc) || request.selector <= 0 ||
	    request.selector > MACH_HOST_MAX_SPECIAL_PORT)
		return macho_rpc_error(ipc, rpc, MIG_HOST_GET_SPECIAL_PORT, KERN_INVALID_ARGUMENT);

	switch (request.selector) {
	case MACH_HOST_PORT:
	case MACH_HOST_PRIV_PORT:
		kind = MACHO_PORT_HOST_SELF;
		break;
	case MACH_HOST_IO_MAIN_PORT:
		kind = MACHO_PORT_IO_MAIN;
		break;
	default:
		scoped_guard(mutex, &macho_host_special_lock) {
			slot = macho_host_special_find(ns, request.selector);
			if (slot && !READ_ONCE(slot->send->dead))
				send = macho_send_hold(slot->send);
		}
	}
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					       kind, 0, send, NULL);
	macho_send_drop(send);
	return result;
}

static int macho_host_set_special_port(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       u32 size)
{
	struct macho_set_special_port_request request;
	struct macho_host_special_port *replacement = NULL, *old;
	struct pid_namespace *ns = task_active_pid_ns(current);
	u32 name;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.port.count != 1 ||
	    request.port.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;
	if (!macho_host_privileged(rpc) || request.selector <= MACH_HOST_MAX_KERNEL_PORT ||
	    request.selector > MACH_HOST_MAX_SPECIAL_PORT)
		return macho_rpc_error(ipc, rpc, MIG_HOST_SET_SPECIAL_PORT, KERN_INVALID_ARGUMENT);
	if ((!macho_launchd_owner() &&
	     !(request.selector == 20 && darwin_mm_ro(current->mm)->event_monitor_access)) ||
	    macho_sandbox_check_op(MACHO_SB_OP_MACH_HOST_SPECIAL_PORT_SET))
		return macho_rpc_error(ipc, rpc, MIG_HOST_SET_SPECIAL_PORT, KERN_NO_ACCESS);
	if (request.selector == MACH_HOST_NODE_PORT)
		return macho_rpc_error(ipc, rpc, MIG_HOST_SET_SPECIAL_PORT, KERN_NOT_SUPPORTED);

	name = request.port.descriptor.name;
	if (name) {
		replacement = kmalloc_obj(*replacement, GFP_KERNEL_ACCOUNT);
		if (!replacement)
			return MACH_SEND_NO_BUFFER;
		scoped_guard(mutex, &ipc->lock)
			replacement->send = macho_special_port_send(ipc, name);
		if (!replacement->send) {
			kfree(replacement);
			return MACH_SEND_INVALID_RIGHT;
		}
		replacement->ns = get_pid_ns(ns);
		replacement->selector = request.selector;
	}

	scoped_guard(mutex, &macho_host_special_lock) {
		old = macho_host_special_find(ns, request.selector);
		if (old)
			list_del(&old->link);
		/* Death either happened before publication or will remove the entry. */
		if (replacement && !READ_ONCE(replacement->send->dead)) {
			list_add_tail(&replacement->link, &macho_host_special_ports);
			replacement = NULL;
		}
	}
	macho_host_special_free(old);
	macho_host_special_free(replacement);
	return macho_rpc_error(ipc, rpc, MIG_HOST_SET_SPECIAL_PORT, KERN_SUCCESS);
}

struct macho_kext_request {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_ool_data_descriptor data;
	u8 ndr[8];
	u32 log_flags, count;
};

struct macho_kext_reply {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_ool_data_descriptor response, log;
	u8 ndr[8];
	u32 response_count, log_count, op_result;
};

static_assert(sizeof(struct macho_kext_request) == 60);
static_assert(sizeof(struct macho_kext_reply) == 80);

enum macho_kext_result {
	MACHO_KEXT_OS_ERROR = 0xdc000001,
	MACHO_KEXT_INTERNAL_ERROR = 0xdc008001,
	MACHO_KEXT_NOT_PRIVILEGED = 0xdc008004,
	MACHO_KEXT_INVALID_ARGUMENT = 0xdc008005,
	MACHO_KEXT_NOT_FOUND = 0xdc008006,
	MACHO_KEXT_BAD_DATA = 0xdc008007,
	MACHO_KEXT_SERIALIZATION = 0xdc008008,
};

static u32 macho_kext_operation(const struct macho_plist_xml_node *request,
			       bool host_priv, const char **literal,
			       char **response, size_t *response_size)
{
	static const struct {
		const char *predicate;
		const char *response;
		u32 result;
		bool privileged;
		u8 sb_kind; /* 0 = none, 1 = load (174), 2 = unload (175) */
	} operations[] = {
		{ "Get All Load Requests", "<set></set>", 0, false, 0 },
		{ "Get Kernel Requests", "<array></array>", 0, true, 0 },
		/* Temporary compatibility: acknowledge management operations.
		 * These stubs neither activate extensions nor update the catalog.
		 */
		{ "Load", NULL, 0, true, 1 },
		{ "LoadFromKC", NULL, 0, true, 1 },
		{ "LoadCodelessKext", NULL, 0, true, 1 },
		{ "Start", NULL, 0, true, 1 },
		{ "MissingAuxKCBundles", NULL, 0, true, 0 },
		{ "AuxKCBundleAvailable", NULL, 0, true, 0 },
		{ "Stop", NULL, MACHO_KEXT_NOT_FOUND, true, 0 },
		{ "Unload", NULL, MACHO_KEXT_NOT_FOUND, true, 2 },
		{ "Get Kext UUID by Address", NULL, MACHO_KEXT_INVALID_ARGUMENT, false, 0 },
	};
	struct pid_namespace *ns = task_active_pid_ns(current);
	const struct macho_plist_xml_node *predicate;
	bool collection, dexts;

	predicate = macho_plist_xml_dict_find(request, "Kext Request Predicate");
	collection = macho_plist_xml_string_is(predicate, "Get Kexts in Collection");
	dexts = macho_plist_xml_string_is(predicate, "Get Dexts");
	if (collection || dexts || macho_plist_xml_string_is(predicate, "Get Loaded Kext Info") ||
	    macho_plist_xml_string_is(predicate, "Get Loaded Kext Info By UUID")) {
		const struct macho_plist_xml_node *args =
			macho_plist_xml_dict_find(request, "Kext Request Arguments");
		unsigned long fields;

		if (macho_kext_info_projection(args, &fields))
			return MACHO_KEXT_INVALID_ARGUMENT;
		if (macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_KEXT_QUERY))
			return MACHO_KEXT_INTERNAL_ERROR;
		if (collection)
			return macho_kext_catalog_query(ns, args, fields, response, response_size) ?
				MACHO_KEXT_INTERNAL_ERROR : KERN_SUCCESS;
		if (macho_plist_xml_string_is(predicate, "Get Loaded Kext Info"))
			return macho_driver_bundle_query(args, fields, response, response_size) ?
				MACHO_KEXT_INTERNAL_ERROR : KERN_SUCCESS;
		/* The bound driver bundles have no kernel image UUID. */
		*literal = dexts ? "<array></array>" : "<dict></dict>";
		return KERN_SUCCESS;
	}
	if (macho_plist_xml_string_is(predicate, "loadfilesetkc")) {
		struct darwin_pid_ns *dpn;

		if (!host_priv)
			return MACHO_KEXT_NOT_PRIVILEGED;
		dpn = darwin_pid_ns_ensure(ns);
		if (!dpn)
			return MACHO_KEXT_INTERNAL_ERROR;
		/* Simulate the handshake. Runtime collection changes are deferred. */
		WRITE_ONCE(dpn->kext_daemon_active, true);
		return KERN_SUCCESS;
	}
	if (macho_plist_xml_string_is(predicate, "DaemonReady")) {
		if (!host_priv)
			return MACHO_KEXT_NOT_PRIVILEGED;
		return READ_ONCE(darwin_pid_ns_ro(ns)->kext_daemon_active) ?
			KERN_SUCCESS : 0xe00002d8;
	}
	for (size_t i = 0; i < ARRAY_SIZE(operations); i++) {
		if (!macho_plist_xml_string_is(predicate, operations[i].predicate))
			continue;
		if (operations[i].privileged && !host_priv)
			return MACHO_KEXT_NOT_PRIVILEGED;
		if (operations[i].sb_kind == 1 &&
		    macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_KEXT_LOAD))
			return MACHO_KEXT_OS_ERROR;
		if (operations[i].sb_kind == 2 &&
		    macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_KEXT_UNLOAD))
			return MACHO_KEXT_OS_ERROR;
		*literal = operations[i].response;
		return operations[i].result;
	}
	return MACHO_KEXT_INVALID_ARGUMENT;
}

static int macho_kext_request_rpc(const struct macho_rpc *rpc, u32 size)
{
	struct macho_kext_request request;
	struct macho_kext_reply reply = {
		.header = macho_reply_header(rpc, MIG_KEXT_REQUEST, sizeof(reply)),
		.descriptors = 2,
		.response = { .copy = MACH_MSG_VIRTUAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR },
		.log = { .copy = MACH_MSG_VIRTUAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR },
	};
	struct macho_plist_xml plist = {};
	char *snapshot __free(kvfree) = NULL;
	char *response __free(kvfree) = NULL;
	const char *literal = NULL;
	size_t response_size = 0;
	struct macho_msg *msg;
	u64 end;

	if (rpc->source != MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)) ||
	    request.descriptors != 1 || request.data.type != MACH_MSG_OOL_DESCRIPTOR ||
	    request.data.copy > MACH_MSG_VIRTUAL_COPY || request.data.deallocate > 1 ||
	    request.data.size != request.count)
		return MACH_SEND_INVALID_DATA;
	if (request.count > MACH_OOL_DATA_LIMIT)
		return MACH_SEND_TOO_LARGE;

	if (request.count) {
		if (check_add_overflow(request.data.address, (u64)request.count, &end) ||
		    end > TASK_SIZE)
			return MACH_SEND_INVALID_MEMORY;
		snapshot = kvmalloc(request.count, GFP_KERNEL_ACCOUNT);
		if (!snapshot)
			return MACH_SEND_NO_BUFFER;
		if (request.data.deallocate) {
			int result = macho_take_ool_bytes(snapshot, &request.data);

			if (result)
				return result;
		} else if (copy_from_user(snapshot, u64_to_user_ptr(request.data.address),
					  request.count)) {
			return MACH_SEND_INVALID_MEMORY;
		}
	}

	if (!snapshot)
		reply.op_result = KERN_INVALID_ARGUMENT;
	else if (snapshot[request.count - 1])
		reply.op_result = MACHO_KEXT_BAD_DATA;
	else if (macho_plist_xml_parse(&plist, snapshot, strlen(snapshot) + 1) ||
		 plist.root->type != MACHO_PLIST_XML_DICT)
		reply.op_result = MACHO_KEXT_SERIALIZATION;
	else
		reply.op_result = macho_kext_operation(plist.root, macho_host_privileged(rpc),
						      &literal, &response,
						      &response_size);
	macho_plist_xml_destroy(&plist);
	if (literal) {
		response = kstrdup(literal, GFP_KERNEL_ACCOUNT);
		if (!response)
			return MACH_SEND_NO_BUFFER;
		response_size = strlen(literal) + 1;
	}
	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	if (response) {
		reply.response_count = reply.response.size = response_size;
		msg->ool_data = no_free_ptr(response);
	}
	/* The transport succeeded; the operation result can still be an error. */
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	msg->ool_data_count = reply.descriptors;
	return macho_rpc_publish(rpc, msg);
}

struct macho_port_name_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 name;
};

static int macho_port_get_refs_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				   const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_port_name_request port;
		u32 right;
	} request;
	struct {
		struct macho_mig_result result;
		u32 refs;
	} reply = {
		.result.header = macho_reply_header(rpc, MIG_PORT_GET_REFS, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	u32 type, refs = 0;
	int result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.port.ndr, macho_ndr, sizeof(request.port.ndr)))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &target_ipc->lock) {
		if (request.right >= MACH_RIGHT_NUMBER) {
			result = KERN_INVALID_VALUE;
			break;
		}
		if (!request.port.name || request.port.name == U32_MAX) {
			if (request.right == MACH_RIGHT_SEND ||
			    request.right == MACH_RIGHT_SEND_ONCE)
				reply.refs = 1;
			else
				result = KERN_INVALID_NAME;
			break;
		}
		if (request.port.name == MACH_TASK_SELF_NAME) {
			refs = target_ipc->task_refs;
			type = refs ? MACH_PORT_TYPE_SEND : 0;
		} else if (request.port.name == MACH_HOST_SELF_NAME) {
			refs = target_ipc->host_refs;
			type = refs ? MACH_PORT_TYPE_SEND : 0;
		} else {
			port = macho_port_find(target_ipc, request.port.name);
			type = port ? macho_port_entry_type(port) : 0;
			if (port)
				refs = port->refs;
			if (type & MACH_PORT_TYPE_DEAD_NAME) {
				struct macho_endpoint *endpoint;

				endpoint = port->endpoint ?: port->task_lifetime;

				if (endpoint && refs < U16_MAX) {
					guard(mutex)(&endpoint->notify_lock);
					if (port->request && port->request->dead_uref)
						refs++;
				}
			}
		}
		if (!(type & GENMASK(20, 16))) {
			result = KERN_INVALID_NAME;
			break;
		}
		if (type & BIT(16 + request.right))
			reply.refs = request.right == MACH_RIGHT_SEND ||
				     request.right == MACH_RIGHT_DEAD_NAME ? refs : 1;
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_PORT_GET_REFS, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_port_notification_request {
	struct macho_port_reply notify;
	u8 ndr[8];
	u32 name;
	s32 msgid;
	u32 sync;
};

static_assert(sizeof(struct macho_port_notification_request) == 60);

static int macho_port_request_notification_rpc(struct macho_ipc *ipc,
					       const struct macho_rpc *rpc,
					       u32 size)
{
	struct macho_port_notification_request request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_PORT_REQUEST_NOTIFICATION,
					     sizeof(reply)),
		.count = 1,
		.descriptor = {
			.disposition = MACH_MSG_TYPE_PORT_SEND_ONCE,
			.type = MACH_MSG_PORT_DESCRIPTOR,
		},
	};
	struct macho_endpoint *notify_ep = NULL, *previous_ep = NULL;
	struct macho_task_target target;
	bool move_once, notify_cannot_receive = false, previous_dead = false;
	u32 notify_name, notify_pd_pidversion = 0, target_err;
	u8 disposition;
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.notify.count != 1 ||
	    request.notify.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	disposition = request.notify.descriptor.disposition;
	move_once = disposition == MACH_MSG_TYPE_PORT_SEND_ONCE;
	if (!move_once && disposition != MACH_MSG_TYPE_MAKE_SEND_ONCE)
		return MACH_SEND_INVALID_RIGHT;

	notify_name = request.notify.descriptor.name;
	if (notify_name && notify_name != U32_MAX) {
		struct macho_ipc_port *notify;

		scoped_guard(mutex, &ipc->lock) {
			notify = macho_port_find(ipc, notify_name);
			if (!notify || !notify->endpoint || notify->timer ||
			    notify->special_reply || notify->endpoint->port_set ||
			    notify->endpoint->reply_port ||
			    (move_once ? !notify->send_once || !notify->refs :
					 !notify->receive))
				return MACH_SEND_INVALID_RIGHT;
			if (READ_ONCE(notify->endpoint->dead)) {
				if (!move_once)
					return MACH_SEND_INVALID_RIGHT;
				notify_name = U32_MAX;
			} else if (notify->endpoint->forward_service &&
				   request.msgid != MACH_NOTIFY_PORT_DESTROYED) {
				notify_cannot_receive = true;
			} else {
				notify_pd_pidversion = macho_service_backup_owner(notify);
				notify_ep = macho_endpoint_get(notify->endpoint);
				atomic_inc(&notify_ep->send_once_holders);
			}
			if (move_once)
				macho_port_remove(ipc, notify,
						  request.notify.descriptor.name);
		}
	}

	target_err = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target);
	if (target_err) {
		if (notify_ep) {
			macho_send_once_release(notify_ep);
			macho_endpoint_put(notify_ep);
		}
		return macho_rpc_error(ipc, rpc, MIG_PORT_REQUEST_NOTIFICATION,
				       target_err);
	}

	if (notify_cannot_receive) {
		result = KERN_INVALID_CAPABILITY;
	} else {
		switch (request.msgid) {
		case MACH_NOTIFY_NO_SENDERS:
			result = macho_request_no_senders(target.ipc, true,
							  request.name,
							  request.sync,
							  notify_name,
							  &notify_ep, NULL,
							  &previous_ep,
							  &previous_dead);
			break;
		case MACH_NOTIFY_PORT_DESTROYED:
			result = macho_request_port_destroyed(target.ipc, true,
							      request.name,
							      request.sync,
							      notify_name,
							      &notify_ep,
							      notify_pd_pidversion,
							      NULL);
			break;
		case MACH_NOTIFY_DEAD_NAME:
		case MACH_NOTIFY_SEND_POSSIBLE:
			result = macho_request_name_notification(target.ipc, true,
								 request.name,
								 request.msgid,
								 request.sync,
								 notify_name,
								 move_once,
								 &notify_ep, NULL,
								 &previous_ep,
								 &previous_dead);
			break;
		default:
			result = KERN_INVALID_ARGUMENT;
			break;
		}
	}
	macho_task_target_put(&target);

	if (notify_ep) {
		macho_send_once_release(notify_ep);
		macho_endpoint_put(notify_ep);
	}
	if (result) {
		if (previous_ep) {
			macho_send_once_release(previous_ep);
			macho_endpoint_put(previous_ep);
		}
		return macho_rpc_error(ipc, rpc, MIG_PORT_REQUEST_NOTIFICATION,
				       result);
	}

	if (previous_dead)
		reply.descriptor.name = U32_MAX;
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					       MACHO_PORT_LOCAL, 0, previous_ep,
					       NULL);
	if (previous_ep) {
		macho_send_once_release(previous_ep);
		macho_endpoint_put(previous_ep);
	}
	return result;
}

static int macho_port_insert_right_cross(struct macho_ipc *caller_ipc,
					 struct macho_ipc *target_ipc,
					 u32 name, u32 source, u32 disposition)
{
	struct macho_endpoint *endpoint = NULL;
	bool once = disposition == MACH_MSG_TYPE_PORT_SEND_ONCE ||
		    disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE;
	int result;

	if (disposition < MACH_MSG_TYPE_PORT_RECEIVE ||
	    disposition > MACH_MSG_TYPE_MAKE_SEND_ONCE)
		return MACH_SEND_INVALID_RIGHT;
	if (!source || source == U32_MAX)
		return KERN_INVALID_CAPABILITY;
	if (disposition == MACH_MSG_TYPE_PORT_RECEIVE)
		return KERN_NOT_SUPPORTED;

	scoped_guard(mutex, &caller_ipc->lock) {
		struct macho_ipc_port *port;
		struct macho_endpoint *ep;
		u32 type;

		if (source == MACH_TASK_SELF_NAME || source == MACH_HOST_SELF_NAME)
			return KERN_NOT_SUPPORTED;
		port = macho_port_find(caller_ipc, source);
		if (!port || port->special_reply)
			return MACH_SEND_INVALID_RIGHT;
		type = macho_port_entry_type(port);
		if (type & MACH_PORT_TYPE_DEAD_NAME)
			return KERN_INVALID_CAPABILITY;
		if (port->kind != MACHO_PORT_LOCAL || !port->endpoint || port->timer ||
		    port->endpoint->port_set || port->endpoint->reply_port ||
		    port->receive_pending)
			return KERN_NOT_SUPPORTED;
		ep = port->endpoint;

		switch (disposition) {
		case MACH_MSG_TYPE_COPY_SEND:
		case MACH_MSG_TYPE_PORT_SEND:
			if (!(type & MACH_PORT_TYPE_SEND) ||
			    (disposition == MACH_MSG_TYPE_PORT_SEND && ep->immovable_send))
				return MACH_SEND_INVALID_RIGHT;
			endpoint = macho_endpoint_get(ep);
			macho_send_hold(endpoint);
			if (disposition == MACH_MSG_TYPE_PORT_SEND) {
				macho_send_ref_delta(port, -1);
				if (!port->refs && !port->receive)
					macho_port_remove(caller_ipc, port, source);
			}
			break;
		case MACH_MSG_TYPE_MAKE_SEND:
			if (!port->receive || ep->immovable_send || ep->enforce_reply)
				return MACH_SEND_INVALID_RIGHT;
			endpoint = macho_endpoint_get(ep);
			macho_make_send_hold(endpoint);
			break;
		case MACH_MSG_TYPE_MAKE_SEND_ONCE:
			if (!port->receive || ep->immovable_send || ep->enforce_reply ||
			    ep == caller_ipc->bootstrap || ep->service || ep->forward_service)
				return MACH_SEND_INVALID_RIGHT;
			endpoint = macho_endpoint_get(ep);
			atomic_inc(&endpoint->send_once_holders);
			break;
		case MACH_MSG_TYPE_PORT_SEND_ONCE:
			if (!port->send_once || !port->refs)
				return MACH_SEND_INVALID_RIGHT;
			endpoint = macho_endpoint_get(ep);
			atomic_inc(&endpoint->send_once_holders);
			macho_entry_set_refs(port, port->refs - 1);
			if (!port->refs && !port->receive)
				macho_port_remove(caller_ipc, port, source);
			break;
		default:
			return MACH_SEND_INVALID_RIGHT;
		}
	}

	scoped_guard(mutex, &target_ipc->lock) {
		struct macho_ipc_port *existing = NULL, *cur;
		u64 hash = macho_port_obj_hash(MACHO_PORT_LOCAL, (unsigned long)endpoint);

		if (!once) {
			hash_for_each_possible(target_ipc->port_by_obj, cur, obj_node, hash) {
				if (cur->kind == MACHO_PORT_LOCAL && cur->endpoint == endpoint &&
				    !cur->send_once && (cur->receive || cur->refs)) {
					existing = cur;
					break;
				}
			}
		}
		result = macho_port_insert_name_valid(target_ipc, name);
		if (!result) {
			if (READ_ONCE(endpoint->dead)) {
				result = KERN_INVALID_CAPABILITY;
			} else if (existing) {
				if (existing->name != name)
					result = KERN_RIGHT_EXISTS;
				else if (!existing->refs)
					macho_entry_set_refs(existing, 1);
				else
					result = macho_send_ref_delta(existing, 1);
			} else {
				result = macho_port_insert_endpoint(target_ipc, name,
								    endpoint, once);
			}
		}
	}

	if (once) {
		struct macho_inline_right right = {
			.endpoint = endpoint,
			.committed = true,
			.output = !result,
		};

		macho_inline_send_once_dispose(&right);
	} else {
		macho_send_drop(endpoint);
		macho_endpoint_put(endpoint);
	}
	return result;
}

static int macho_port_insert_right_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       u32 size)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 name;
	} request;
	struct macho_mig_result reply = {
		.header = macho_reply_header(rpc, MIG_PORT_INSERT_RIGHT, sizeof(reply)),
	};
	struct macho_task_target target;
	struct macho_msg *msg;
	u32 target_err;
	int result;

	BUILD_BUG_ON(sizeof(request) != 52);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.port.count != 1 || request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	target_err = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target);
	if (target_err)
		return macho_rpc_error(ipc, rpc, MIG_PORT_INSERT_RIGHT, target_err);

	/* Send-failure errors must precede any user-reference changes. */
	msg = macho_msg_alloc(sizeof(reply));
	if (!msg) {
		macho_task_target_put(&target);
		return MACH_SEND_NO_BUFFER;
	}
	if (target.ipc == ipc) {
		scoped_guard(mutex, &ipc->lock)
			result = macho_port_insert_right(ipc, request.name,
							 request.port.descriptor.name,
							 request.port.descriptor.disposition,
							 true);
	} else {
		result = macho_port_insert_right_cross(ipc, target.ipc, request.name,
						       request.port.descriptor.name,
						       request.port.descriptor.disposition);
	}
	macho_task_target_put(&target);
	if (result == MACH_SEND_INVALID_RIGHT) {
		macho_msg_free(msg);
		return result;
	}
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	reply.result = result;
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

static int macho_port_peek_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
			       const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_port_name_request port;
		u32 trailer_type;
		u32 seqno;
		u32 trailer_size;
	} request;
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 result;
		u32 seqno;
		u32 msg_size;
		s32 msg_id;
		u32 trailer_count;
		u8 trailer[68];
	} __packed reply = {};
	struct macho_audit_trailer tr = {};
	struct macho_endpoint *ep = NULL;
	u32 elements, req_trailer_size, out_seqno = 0, out_size = 0;
	s32 out_id = 0;
	bool found = false;
	unsigned int reply_bytes;
	int result = KERN_SUCCESS;

	BUILD_BUG_ON(sizeof(request) != 48);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.port.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!request.port.name || request.port.name == U32_MAX)
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, KERN_INVALID_RIGHT);

	if ((request.trailer_type >> 28) & 0xf)
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, KERN_INVALID_VALUE);
	elements = (request.trailer_type >> 24) & 0xf;
	switch (elements) {
	case 0:
		req_trailer_size = sizeof(tr.header);
		break;
	case 1:
		req_trailer_size = offsetofend(struct macho_audit_trailer, sequence);
		break;
	case 2:
		req_trailer_size = offsetofend(struct macho_audit_trailer, sender);
		break;
	case 3:
		req_trailer_size = sizeof(struct macho_audit_trailer);
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, KERN_INVALID_VALUE);
	}
	if (req_trailer_size > request.trailer_size)
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, KERN_INVALID_VALUE);

	scoped_guard(mutex, &target_ipc->lock) {
		struct macho_ipc_port *port = macho_port_find(target_ipc, request.port.name);

		if ((request.port.name == MACH_TASK_SELF_NAME && target_ipc->task_refs) ||
		    (request.port.name == MACH_HOST_SELF_NAME && target_ipc->host_refs))
			result = KERN_INVALID_RIGHT;
		else if (!port)
			result = KERN_INVALID_NAME;
		else if (!port->receive || !port->endpoint || port->endpoint->port_set ||
			 port->special_reply)
			result = KERN_INVALID_RIGHT;
		else
			ep = macho_endpoint_get(port->endpoint);
	}
	if (!ep)
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, result);

	scoped_guard(mutex, &ep->lock) {
		struct macho_msg *msg;
		u32 seqno = request.seqno;
		u32 msgoff, idx = 0;

		if (READ_ONCE(ep->dead) || !ep->queued)
			break;
		if (!seqno) {
			seqno = ep->sequence;
			msgoff = 0;
		} else if (seqno >= ep->sequence && seqno - ep->sequence < ep->queued) {
			msgoff = seqno - ep->sequence;
		} else {
			break;
		}
		list_for_each_entry(msg, &ep->messages, list) {
			const struct macho_msg_header *hdr;
			struct user_namespace *ns;
			const struct cred *sender;

			if (idx++ != msgoff)
				continue;
			hdr = (const void *)msg->data;
			out_seqno = seqno;
			out_size = msg->size;
			out_id = hdr->id;
			tr.header.type = 0;
			tr.header.size = req_trailer_size;
			tr.sequence = out_seqno;
			sender = msg->sender;
			ns = current_user_ns();
			if (req_trailer_size >= offsetofend(struct macho_audit_trailer, sender)) {
				if (!sender) {
					tr.sender[1] = 1;
				} else {
					tr.sender[0] = from_kuid_munged(ns, sender->euid);
					tr.sender[1] = from_kgid_munged(ns, sender->egid);
				}
			}
			if (req_trailer_size >= sizeof(struct macho_audit_trailer) && sender) {
				tr.audit[0] = from_kuid(ns, msg->login_uid);
				tr.audit[1] = tr.sender[0];
				tr.audit[2] = tr.sender[1];
				tr.audit[3] = from_kuid_munged(ns, sender->uid);
				tr.audit[4] = from_kgid_munged(ns, sender->gid);
				tr.audit[5] = pid_nr_ns(msg->sender_pid,
							task_active_pid_ns(current));
				tr.audit[6] = msg->session;
				tr.audit[7] = msg->sender_version;
			}
			found = true;
			break;
		}
	}
	macho_endpoint_put(ep);
	if (!found)
		return macho_rpc_error(ipc, rpc, MIG_PORT_PEEK, KERN_FAILURE);

	reply_bytes = offsetof(typeof(reply), trailer) + ALIGN(req_trailer_size, 4);
	reply.header = macho_reply_header(rpc, MIG_PORT_PEEK, reply_bytes);
	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	reply.seqno = out_seqno;
	reply.msg_size = out_size;
	reply.msg_id = out_id;
	reply.trailer_count = req_trailer_size;
	memcpy(reply.trailer, &tr, req_trailer_size);
	return macho_rpc_reply(ipc, rpc, &reply, reply_bytes, MACHO_PORT_LOCAL, 0);
}

static int macho_port_extract_right(struct macho_ipc *ipc,
				    const struct macho_task_target *target_task,
				    const struct macho_rpc *rpc, u32 size)
{
	struct macho_ipc *target_ipc = target_task->ipc;
	struct {
		struct macho_port_name_request port;
		u32 disposition;
	} request;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, MIG_PORT_EXTRACT_RIGHT, sizeof(reply)),
		.count = 1,
		.descriptor.type = MACH_MSG_PORT_DESCRIPTOR,
	};
	struct macho_msg *msg;
	struct macho_inline_right *right;
	bool host_self = false;
	int result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.port.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.disposition < MACH_MSG_TYPE_PORT_RECEIVE ||
	    request.disposition > MACH_MSG_TYPE_MAKE_SEND_ONCE)
		return macho_rpc_error(ipc, rpc, MIG_PORT_EXTRACT_RIGHT, KERN_INVALID_VALUE);
	if (!request.port.name || request.port.name == U32_MAX)
		return macho_rpc_error(ipc, rpc, MIG_PORT_EXTRACT_RIGHT, KERN_INVALID_RIGHT);

	msg = macho_msg_alloc_user(sizeof(reply), true, 0, 0, NULL);
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	msg->inline_ports = kzalloc_obj(*msg->inline_ports, GFP_KERNEL_ACCOUNT);
	if (!msg->inline_ports) {
		macho_msg_free(msg);
		return MACH_SEND_NO_BUFFER;
	}
	msg->inline_count = 1;
	right = &msg->inline_ports[0];
	right->disposition = request.disposition;
	right->source = request.port.name;
	reply.descriptor.disposition =
		request.disposition == MACH_MSG_TYPE_PORT_RECEIVE ?
			MACH_MSG_TYPE_PORT_RECEIVE :
		(request.disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE ||
		 request.disposition == MACH_MSG_TYPE_PORT_SEND_ONCE) ?
			MACH_MSG_TYPE_PORT_SEND_ONCE : MACH_MSG_TYPE_PORT_SEND;

	scoped_guard(mutex, &target_ipc->lock) {
		struct macho_ipc_port *port;
		u32 type;

		if (request.port.name == MACH_TASK_SELF_NAME) {
			if (!target_ipc->task_refs) {
				result = KERN_INVALID_NAME;
			} else if (request.disposition != MACH_MSG_TYPE_COPY_SEND &&
				   request.disposition != MACH_MSG_TYPE_PORT_SEND) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->task_lifetime = macho_task_lifetime_get(target_ipc);
				if (!right->task_lifetime) {
					result = KERN_RESOURCE_SHORTAGE;
				} else {
					right->task = get_task_pid(target_task->leader,
								   PIDTYPE_TGID);
					right->task_kind = MACHO_PORT_TASK;
					right->generation.pidversion = target_ipc->pidversion;
					right->generation.exec_id =
						READ_ONCE(target_task->leader->self_exec_id);
					if (request.disposition == MACH_MSG_TYPE_PORT_SEND &&
					    target_ipc->task_refs < U16_MAX)
						target_ipc->task_refs--;
				}
			}
			break;
		}
		if (request.port.name == MACH_HOST_SELF_NAME) {
			if (!target_ipc->host_refs) {
				result = KERN_INVALID_NAME;
			} else if (request.disposition != MACH_MSG_TYPE_COPY_SEND &&
				   request.disposition != MACH_MSG_TYPE_PORT_SEND) {
				result = KERN_INVALID_RIGHT;
			} else {
				if (request.disposition == MACH_MSG_TYPE_PORT_SEND &&
				    target_ipc->host_refs < U16_MAX)
					target_ipc->host_refs--;
				host_self = true;
			}
			break;
		}

		port = macho_port_find(target_ipc, request.port.name);
		if (!port) {
			result = KERN_INVALID_NAME;
			break;
		}
		if (port->special_reply) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		type = macho_port_entry_type(port);
		if (type & MACH_PORT_TYPE_DEAD_NAME) {
			/* XNU ipc_object_copyin extracts dead send/send-once names as DEAD. */
			bool move_dead = false;

			if (request.disposition == MACH_MSG_TYPE_COPY_SEND) {
				if (port->send_once || !port->refs)
					result = KERN_INVALID_RIGHT;
			} else if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
				if (port->send_once || !port->refs)
					result = KERN_INVALID_RIGHT;
				else
					move_dead = true;
			} else if (request.disposition == MACH_MSG_TYPE_PORT_SEND_ONCE) {
				if (!port->send_once || !port->refs)
					result = KERN_INVALID_RIGHT;
				else
					move_dead = true;
			} else {
				result = KERN_INVALID_RIGHT;
			}
			if (!result) {
				right->source = U32_MAX;
				if (move_dead) {
					if (port->task_lifetime)
						macho_task_name_fold_dead_ref(port);
					if (port->send_once && port->refs == 1)
						macho_entry_destroy_refs(port);
					else if (port->refs != U16_MAX)
						macho_entry_set_refs(port, port->refs - 1);
					if (!port->receive && !port->refs)
						macho_port_remove(target_ipc, port,
								  request.port.name);
				}
			}
			break;
		}

		if (macho_thread_kind(port->kind)) {
			if ((request.disposition != MACH_MSG_TYPE_COPY_SEND &&
			     request.disposition != MACH_MSG_TYPE_PORT_SEND) ||
			    !port->refs ||
			    !macho_thread_right_capture(port, &right->thread)) {
				result = KERN_INVALID_RIGHT;
			} else if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
				macho_commit_move_send(port);
				if (!port->refs && !port->receive)
					macho_port_remove(target_ipc, port, request.port.name);
			}
			break;
		}
		if (macho_port_kind_is_task(port->kind) ||
		    port->kind == MACHO_PORT_TASK_IDENTITY_TOKEN) {
			if ((request.disposition != MACH_MSG_TYPE_COPY_SEND &&
			     request.disposition != MACH_MSG_TYPE_PORT_SEND) ||
			    !port->refs || !port->target_task || !port->task_lifetime) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->task_lifetime = macho_endpoint_get(port->task_lifetime);
				right->task = get_pid(port->target_task);
				right->task_kind = port->kind;
				right->generation = port->task_name;
				if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
					macho_commit_move_send(port);
					if (!port->refs && !port->receive)
						macho_port_remove(target_ipc, port,
								  request.port.name);
				}
			}
			break;
		}
		if (port->kind == MACHO_PORT_AUDIT_SESSION) {
			if ((request.disposition != MACH_MSG_TYPE_COPY_SEND &&
			     request.disposition != MACH_MSG_TYPE_PORT_SEND) ||
			    !port->refs || !port->audit_session) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->object_kind = MACHO_PORT_AUDIT_SESSION;
				right->audit_session = macho_audit_session_get(port->audit_session);
				if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
					macho_commit_move_send(port);
					if (!port->refs && !port->receive)
						macho_port_remove(target_ipc, port,
								  request.port.name);
				}
			}
			break;
		}
		if (port->kind == MACHO_PORT_IO_SERVICE ||
		    macho_io_registry_port(port->kind)) {
			if ((request.disposition != MACH_MSG_TYPE_COPY_SEND &&
			     request.disposition != MACH_MSG_TYPE_PORT_SEND) ||
			    !port->refs || port->send_once ||
			    (port->kind == MACHO_PORT_IO_SERVICE && !port->io_service)) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->object_kind = port->kind;
				if (port->kind == MACHO_PORT_IO_SERVICE) {
					right->registry_service = port->io_service;
					macho_io_service_get(right->registry_service);
				} else {
					right->registry_cookie = port->fb_cookie;
				}
				if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
					macho_commit_move_send(port);
					if (!port->refs && !port->receive)
						macho_port_remove(target_ipc, port,
								  request.port.name);
				}
			}
			break;
		}

		if (port->kind != MACHO_PORT_LOCAL || !port->endpoint ||
		    port->endpoint->port_set || port->endpoint->special_reply ||
		    port->endpoint->reply_port) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		if (request.disposition == MACH_MSG_TYPE_PORT_RECEIVE) {
			struct macho_endpoint *ep = port->endpoint;

			if (!*rpc->reply || port->timer || !port->receive ||
			    ep->immovable_receive || ep->service || ep->forward_service ||
			    (port->guarded && port->strict_guard) || ep == *rpc->reply ||
			    !macho_receive_move_begin(ep)) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->endpoint = macho_endpoint_get(ep);
				msg->move_receive = true;
				scoped_guard(mutex, &ep->send_lock)
					atomic_set(&ep->make_send_count, 0);
				macho_clear_receiver(port);
				macho_endpoint_unlink(target_ipc, ep);
				wake_up_interruptible(&ep->readable);
				if (!port->refs)
					macho_port_remove(target_ipc, port, request.port.name);
			}
		} else if (request.disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE ||
			   request.disposition == MACH_MSG_TYPE_MAKE_SEND) {
			struct macho_endpoint *ep = port->endpoint;

			if (port->timer || !port->receive || ep->immovable_send ||
			    ep->enforce_reply ||
			    (request.disposition == MACH_MSG_TYPE_MAKE_SEND_ONCE &&
			     (ep == target_ipc->bootstrap || ep->service || ep->forward_service))) {
				result = KERN_INVALID_RIGHT;
			} else if (request.disposition == MACH_MSG_TYPE_MAKE_SEND) {
				right->endpoint = macho_make_send_hold(ep);
			} else {
				atomic_inc(&ep->send_once_holders);
				right->endpoint = macho_endpoint_get(ep);
				right->committed = true;
			}
		} else if (request.disposition == MACH_MSG_TYPE_COPY_SEND ||
			   request.disposition == MACH_MSG_TYPE_PORT_SEND) {
			struct macho_endpoint *ep = port->endpoint;

			if (!port->refs || port->send_once ||
			    ((request.disposition == MACH_MSG_TYPE_PORT_SEND ||
			      target_ipc != ipc) && ep->immovable_send)) {
				result = KERN_INVALID_RIGHT;
			} else {
				right->endpoint = macho_send_hold(ep);
				if (request.disposition == MACH_MSG_TYPE_PORT_SEND) {
					macho_commit_move_send(port);
					if (!port->refs && !port->receive)
						macho_port_remove(target_ipc, port,
								  request.port.name);
				}
			}
		} else if (request.disposition == MACH_MSG_TYPE_PORT_SEND_ONCE) {
			struct macho_endpoint *ep = port->endpoint;

			if (!port->refs || !port->send_once) {
				result = KERN_INVALID_RIGHT;
			} else {
				atomic_inc(&ep->send_once_holders);
				right->endpoint = macho_endpoint_get(ep);
				right->committed = true;
				macho_entry_set_refs(port, port->refs - 1);
				if (!port->refs && !port->receive)
					macho_port_remove(target_ipc, port, request.port.name);
			}
		} else {
			result = KERN_INVALID_VALUE;
		}
	}

	if (result) {
		macho_msg_release(msg);
		return macho_rpc_error(ipc, rpc, MIG_PORT_EXTRACT_RIGHT, result);
	}
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	if (host_self) {
		macho_msg_release(msg);
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
				       MACHO_PORT_HOST_SELF, 0);
	}
	memcpy(msg->data, &reply, sizeof(reply));
	return macho_rpc_publish(rpc, msg);
}

static int macho_port_destroy_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				  const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	mutex_lock(&target_ipc->lock);
	port = macho_port_find(target_ipc, request.name);
	if (!port)
		result = KERN_INVALID_NAME;
	else if ((port->kind != MACHO_PORT_LOCAL && port->kind != MACHO_PORT_IO_REIMS_CLIENT &&
		  port->kind != MACHO_PORT_IO_REIMS_PIPE &&
		  !port->task_lifetime) || port->guarded)
		result = KERN_INVALID_RIGHT;
	else {
		/* Destroying the name cancels its request before dropping receive. */
		macho_notify_remove_name(port, true);
		if (port->receive || (port->endpoint && port->endpoint->port_set)) {
			macho_endpoint_unlink(target_ipc, port->endpoint);
			macho_endpoint_kill(port->endpoint);
		}
		if (port->send_once)
			macho_entry_destroy_refs(port);
		macho_port_remove(target_ipc, port, request.name);
	}
	mutex_unlock(&target_ipc->lock);
	return macho_rpc_error(ipc, rpc, MIG_PORT_DESTROY, result);
}

struct macho_port_attributes_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 name, flavor, count;
	u32 info[MACH_PORT_INFO_MAX_WORDS];
};

static_assert(offsetof(struct macho_port_attributes_request, info) == 44);

struct macho_port_receive_status {
	u32 pset, seqno, mscount, qlimit, msgcount, sorights, srights;
	u32 pdrequest, nsrequest, flags;
};

struct macho_port_info_ext {
	struct macho_port_receive_status status;
	u32 boost_count, reserved[6];
};

union macho_port_info {
	u32 qlimit;
	struct macho_port_info_ext ext;
};

static_assert(sizeof(struct macho_port_receive_status) == MACH_PORT_RECEIVE_STATUS_WORDS * sizeof(u32));
static_assert(sizeof(struct macho_port_info_ext) == MACH_PORT_INFO_MAX_WORDS * sizeof(u32));

static void macho_port_get_receive_status(struct macho_ipc_port *port,
					  struct macho_port_receive_status *status,
					  u32 *boost_count)
{
	struct macho_endpoint *endpoint = port->endpoint;

	lockdep_assert_held(&endpoint->lock);
	status->pset = !list_empty(&endpoint->sets);
	status->seqno = endpoint->sequence;
	status->qlimit = endpoint->qlimit;
	status->msgcount = endpoint->queued;
	status->sorights = atomic_read(&endpoint->send_once_holders);
	status->pdrequest = !!endpoint->port_destroyed;
	scoped_guard(mutex, &endpoint->send_lock) {
		status->mscount = (u32)atomic_read(&endpoint->make_send_count);
		status->srights = atomic_read(&endpoint->send_holders) != 0;
		status->nsrequest = !!endpoint->no_senders;
	}
	if (endpoint->temporary_owner)
		status->flags |= MACH_PORT_STATUS_TEMPOWNER;
	if (port->guarded)
		status->flags |= MACH_PORT_STATUS_GUARDED;
	if (port->strict_guard)
		status->flags |= MACH_PORT_STATUS_STRICT_GUARD;
	if (endpoint->importance_receiver)
		status->flags |= MACH_PORT_STATUS_IMP_DONATION;
	if (port->guarded && endpoint->immovable_receive)
		status->flags |= MACH_PORT_STATUS_IMMOVABLE;

	guard(mutex)(&macho_watch_lock);
	if (endpoint->importance_watch)
		status->flags |= MACH_PORT_STATUS_TASKPTR;
	if (boost_count)
		*boost_count = endpoint->boost_count;
}

static int macho_port_attributes(struct macho_ipc *ipc, bool from_rpc, u32 name, u32 flavor,
				 union macho_port_info *info, u32 *count)
{
	struct macho_endpoint *endpoint;
	struct macho_ipc_port *port;
	u32 words;

	guard(mutex)(&ipc->lock);
	if (!from_rpc && !ipc->task_refs)
		return MACH_SEND_INVALID_DEST;

	switch (flavor) {
	case MACH_PORT_LIMITS_INFO:
	case MACH_PORT_DNREQUESTS_SIZE:
	case MACH_PORT_SERVICE_THROTTLED:
		words = sizeof(info->qlimit) / sizeof(u32);
		break;
	case MACH_PORT_RECEIVE_STATUS:
		words = MACH_PORT_RECEIVE_STATUS_WORDS;
		break;
	case MACH_PORT_INFO_EXT:
		words = MACH_PORT_INFO_MAX_WORDS;
		break;
	default:
		return KERN_INVALID_ARGUMENT;
	}
	if (*count < words)
		return KERN_FAILURE;
	if (!name || name == U32_MAX) {
		if (flavor != MACH_PORT_LIMITS_INFO)
			return KERN_INVALID_RIGHT;
		*count = 0;
		return KERN_SUCCESS;
	}
	if (flavor == MACH_PORT_LIMITS_INFO &&
	    (name == MACH_TASK_SELF_NAME || (name == MACH_HOST_SELF_NAME && ipc->host_refs)))
		return KERN_INVALID_RIGHT;
	port = macho_port_find(ipc, name);
	if (!port)
		return KERN_INVALID_NAME;
	if (!port->receive || !port->endpoint)
		return KERN_INVALID_RIGHT;
	if (port->special_reply && flavor != MACH_PORT_LIMITS_INFO)
		return KERN_NOT_SUPPORTED;

	endpoint = port->endpoint;
	guard(mutex)(&endpoint->lock);
	if (flavor == MACH_PORT_LIMITS_INFO) {
		info->qlimit = endpoint->qlimit;
	} else if (flavor == MACH_PORT_DNREQUESTS_SIZE) {
		struct macho_name_request *req;
		u32 dn_count = 0;

		list_for_each_entry(req, &endpoint->notifications, link)
			dn_count++;
		info->qlimit = dn_count;
	} else if (flavor == MACH_PORT_SERVICE_THROTTLED) {
		if (!endpoint->service)
			return KERN_INVALID_CAPABILITY;
		info->qlimit = endpoint->service_throttled ? 1 : 0;
	} else {
		macho_port_get_receive_status(port, &info->ext.status,
					      flavor == MACH_PORT_INFO_EXT ?
					      &info->ext.boost_count : NULL);
	}
	*count = words;
	return KERN_SUCCESS;
}

static int macho_port_get_attributes_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	union macho_port_info info = {};
	u32 __user *countp = (u32 __user *)regs->r8;
	u32 count;
	int result;

	if ((u32)regs->di != MACH_TASK_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (get_user(count, countp))
		return EFAULT;
	result = macho_port_attributes(ipc, false, regs->si, regs->dx, &info, &count);
	if (result)
		return result;
	if (put_user(count, countp) ||
	    copy_to_user((void __user *)regs->r10, &info, count * sizeof(u32)))
		return EFAULT;
	return KERN_SUCCESS;
}

static int macho_port_get_context_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				      const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct {
		struct macho_mig_result result;
		u32 context[2];
	} reply = {};
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	scoped_guard(mutex, &target_ipc->lock) {
		port = macho_port_find(target_ipc, request.name);
		if (!request.name || request.name == U32_MAX ||
		    (request.name == MACH_TASK_SELF_NAME && target_ipc->task_refs) ||
		    (request.name == MACH_HOST_SELF_NAME && target_ipc->host_refs))
			result = KERN_INVALID_RIGHT;
		else if (!port)
			result = KERN_INVALID_NAME;
		else if (!port->endpoint || !port->receive || port->endpoint->port_set)
			result = KERN_INVALID_RIGHT;
		else if (!port->strict_guard)
			memcpy(reply.context, &port->context, sizeof(reply.context));
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_PORT_GET_CONTEXT, result);
	reply.result.header = macho_reply_header(rpc, MIG_PORT_GET_CONTEXT, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_port_set_context_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 name;
	u64 context;
} __packed;

static_assert(sizeof(struct macho_port_set_context_request) == 44);

static int macho_port_set_context_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				      const struct macho_rpc *rpc, u32 size)
{
	struct macho_port_set_context_request request;
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	scoped_guard(mutex, &target_ipc->lock) {
		port = macho_port_find(target_ipc, request.name);
		if (!request.name || request.name == U32_MAX ||
		    (request.name == MACH_TASK_SELF_NAME && target_ipc->task_refs) ||
		    (request.name == MACH_HOST_SELF_NAME && target_ipc->host_refs))
			result = KERN_INVALID_RIGHT;
		else if (!port)
			result = KERN_INVALID_NAME;
		else if (!port->endpoint || !port->receive || port->endpoint->port_set)
			result = KERN_INVALID_RIGHT;
		else if (port->strict_guard)
			result = KERN_INVALID_ARGUMENT;
		else
			port->context = request.context;
	}
	return macho_rpc_error(ipc, rpc, MIG_PORT_SET_CONTEXT, result);
}

static int macho_connection_for_service(struct macho_ipc *ipc, u32 connection_name, u32 service_name)
{
	struct macho_ipc_port *service, *connection;

	guard(mutex)(&ipc->lock);
	if (!connection_name || connection_name == U32_MAX || !service_name || service_name == U32_MAX)
		return KERN_INVALID_NAME;
	service = macho_port_find(ipc, service_name);
	connection = macho_port_find(ipc, connection_name);
	if (!service || !connection)
		return KERN_INVALID_NAME;
	if (!service->receive || !connection->receive)
		return KERN_INVALID_RIGHT;
	if (!service->endpoint->service ||
	    connection->endpoint->forward_service != service->endpoint->service)
		return KERN_INVALID_CAPABILITY;
	return KERN_SUCCESS;
}

static int macho_connection_for_service_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
					    const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 connection, service;
	} request;
	struct {
		struct macho_mig_result result;
		u32 policy_id[2]; /* MIG packs this 64-bit field on a four-byte boundary. */
	} reply = {};
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_connection_for_service(target_ipc, request.connection, request.service);
	if (result == MACH_SEND_INVALID_DEST)
		return result;
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_PORT_IS_CONNECTION_FOR_SERVICE, result);
	/* The simulated registration has no Seatbelt label or associated filter ID. */
	reply.result.header = macho_reply_header(rpc, MIG_PORT_IS_CONNECTION_FOR_SERVICE, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_port_get_attributes(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				     const struct macho_rpc *rpc, u32 size)
{
	struct macho_port_attributes_request request;
	struct {
		struct macho_mig_result result;
		u32 count;
		union macho_port_info info;
	} reply = {};
	u32 reply_size;
	int result;

	if (size != offsetof(struct macho_port_attributes_request, info))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	reply.count = request.count;
	result = macho_port_attributes(target_ipc, true, request.name, request.flavor,
				       &reply.info, &reply.count);
	if (result == MACH_SEND_INVALID_DEST)
		return result;
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_PORT_GET_ATTRIBUTES, result);
	reply_size = offsetof(typeof(reply), info) + reply.count * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, MIG_PORT_GET_ATTRIBUTES, reply_size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, reply_size, MACHO_PORT_LOCAL, 0);
}

static int macho_port_update_or_assert(struct macho_ipc *ipc, struct task_struct *target_leader,
				       u32 id, const struct macho_port_attributes_request *request)
{
	struct macho_ipc_port *port;
	u64 context;

	if (id == MIG_PORT_ASSERT_ATTRIBUTES) {
		if (request->flavor != MACH_PORT_GUARD_INFO)
			return KERN_INVALID_ARGUMENT;
		if (request->count < sizeof(context) / sizeof(u32))
			return KERN_FAILURE;
	} else if (request->flavor == MACH_PORT_LIMITS_INFO) {
		if (!request->count)
			return KERN_FAILURE;
		if (request->info[0] > MACH_QUEUE_LIMIT_MAX)
			return KERN_INVALID_VALUE;
	} else if (request->flavor == MACH_PORT_DNREQUESTS_SIZE ||
		   request->flavor == MACH_PORT_SERVICE_THROTTLED) {
		if (!request->count)
			return KERN_FAILURE;
	} else if (request->flavor != MACH_PORT_TEMPOWNER_FLAVOR &&
		   request->flavor != MACH_PORT_IMPORTANCE_RECEIVER_FLAVOR &&
		   request->flavor != MACH_PORT_DENAP_RECEIVER_FLAVOR) {
		return KERN_INVALID_ARGUMENT;
	}

	guard(mutex)(&ipc->lock);
	if (!request->name || request->name == U32_MAX)
		return KERN_INVALID_RIGHT;
	port = macho_port_find(ipc, request->name);
	if (!port)
		return KERN_INVALID_NAME;
	if (!port->receive || !port->endpoint)
		return KERN_INVALID_RIGHT;

	if (id != MIG_PORT_ASSERT_ATTRIBUTES &&
	    request->flavor == MACH_PORT_DNREQUESTS_SIZE)
		return KERN_SUCCESS;
	if (id != MIG_PORT_ASSERT_ATTRIBUTES &&
	    request->flavor == MACH_PORT_SERVICE_THROTTLED) {
		guard(mutex)(&port->endpoint->lock);
		if (!port->endpoint->service)
			return KERN_INVALID_CAPABILITY;
		port->endpoint->service_throttled = !!request->info[0];
		return KERN_SUCCESS;
	}

	if (id == MIG_PORT_ASSERT_ATTRIBUTES) {
		memcpy(&context, request->info, sizeof(context));
		if (!port->strict_guard || context != port->context) {
			/* XNU treats an unguarded or mismatched assertion as fatal. */
			if (same_thread_group(current, target_leader))
				force_exit_sig(SIGKILL);
			else
				send_sig_info(SIGKILL, SEND_SIG_PRIV, target_leader);
			return KERN_INVALID_ARGUMENT;
		}
	} else if (request->flavor == MACH_PORT_IMPORTANCE_RECEIVER_FLAVOR ||
		   request->flavor == MACH_PORT_DENAP_RECEIVER_FLAVOR) {
		/* These flavors take no data; both enable message importance donation. */
		if (port->special_reply || port->timer)
			return KERN_INVALID_ARGUMENT;
		guard(mutex)(&port->endpoint->lock);
		WRITE_ONCE(port->endpoint->importance_receiver, true);
	} else if (request->flavor == MACH_PORT_TEMPOWNER_FLAVOR) {
		struct macho_endpoint *endpoint = port->endpoint;

		if (port->special_reply || port->timer)
			return KERN_INVALID_ARGUMENT;
		guard(mutex)(&endpoint->lock);
		guard(mutex)(&macho_watch_lock);
		macho_importance_unbind_locked(endpoint);
		WRITE_ONCE(endpoint->importance_receiver, true);
		endpoint->temporary_owner = true;
	} else {
		LIST_HEAD(ready);

		scoped_guard(mutex, &port->endpoint->lock) {
			WRITE_ONCE(port->endpoint->qlimit, request->info[0]);
			macho_send_possible_collect(port->endpoint, &ready);
		}
		wake_up_interruptible(&port->endpoint->writable);
		macho_notifications_deliver(&ready);
	}
	return KERN_SUCCESS;
}

static int macho_port_input_attributes(struct macho_ipc *ipc,
				       const struct macho_task_target *target,
				       const struct macho_rpc *rpc, u32 id, u32 size)
{
	struct macho_port_attributes_request request;
	int result;

	if (size < offsetof(struct macho_port_attributes_request, info) ||
	    size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.count > ARRAY_SIZE(request.info) ||
	    size != offsetof(struct macho_port_attributes_request, info) +
		    request.count * sizeof(request.info[0]))
		return MACH_SEND_INVALID_HEADER;

	result = macho_port_update_or_assert(target->ipc, target->leader, id, &request);
	if (result == MACH_SEND_INVALID_DEST)
		return result;
	return macho_rpc_error(ipc, rpc, id, result);
}

static int macho_port_type_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
			       const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct {
		struct macho_mig_result result;
		u32 ptype;
	} reply = {};
	struct macho_ipc_port *port;
	u32 type = 0;
	int result;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &target_ipc->lock) {
		if (request.name == U32_MAX)
			type = MACH_PORT_TYPE_DEAD_NAME;
		else if (request.name == MACH_TASK_SELF_NAME && target_ipc->task_refs)
			type = MACH_PORT_TYPE_SEND;
		else if (request.name == MACH_HOST_SELF_NAME && target_ipc->host_refs)
			type = MACH_PORT_TYPE_SEND;
		else if ((port = macho_port_find(target_ipc, request.name)) != NULL)
			type = macho_port_entry_type(port);
		result = type ? KERN_SUCCESS : KERN_INVALID_NAME;
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_PORT_TYPE, result);
	reply.result.header = macho_reply_header(rpc, MIG_PORT_TYPE, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.ptype = type;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_port_allocate_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				   const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct {
		struct macho_mig_result result;
		u32 name;
	} reply = {};
	enum macho_alloc_kind kind;
	int name;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	if (request.name == MACH_RIGHT_RECEIVE)
		kind = MACHO_ALLOC_RECEIVE;
	else if (request.name == MACH_RIGHT_PORT_SET)
		kind = MACHO_ALLOC_PORT_SET;
	else if (request.name == MACH_RIGHT_DEAD_NAME)
		kind = MACHO_ALLOC_DEAD_NAME;
	else
		return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE, KERN_INVALID_VALUE);

	name = macho_port_create(target_ipc, true, 0, NULL, NULL, 0, kind, NULL, NULL);
	if (name < 0)
		return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE, -name);

	reply.result.header = macho_reply_header(rpc, MIG_PORT_ALLOCATE, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.name = (u32)name;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_port_allocate_name_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
					const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 right;
		u32 name;
	} request;
	struct macho_ipc_port *port;
	u32 index;
	int ret, result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.right != MACH_RIGHT_RECEIVE &&
	    request.right != MACH_RIGHT_PORT_SET &&
	    request.right != MACH_RIGHT_DEAD_NAME)
		return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE_NAME, KERN_INVALID_VALUE);

	port = kzalloc_obj(*port, GFP_KERNEL_ACCOUNT);
	if (!port)
		return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE_NAME, KERN_RESOURCE_SHORTAGE);
	port->endpoint = macho_endpoint_alloc();
	if (!port->endpoint) {
		kfree(port);
		return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE_NAME, KERN_RESOURCE_SHORTAGE);
	}
	port->endpoint->port_set = request.right == MACH_RIGHT_PORT_SET;
	port->endpoint->dead = request.right == MACH_RIGHT_DEAD_NAME;
	port->receive = request.right == MACH_RIGHT_RECEIVE;
	port->refs = request.right == MACH_RIGHT_DEAD_NAME;
	WRITE_ONCE(port->name, request.name);

	scoped_guard(mutex, &target_ipc->lock) {
		result = macho_port_insert_name_valid(target_ipc, request.name);
		if (result)
			break;
		index = request.name >> MACH_PORT_INDEX_SHIFT;
		if (index < MACH_PORT_FIRST_INDEX || idr_find(&target_ipc->ports, index)) {
			result = KERN_NAME_EXISTS;
			break;
		}
		if (index >= target_ipc->port_table_end &&
		    macho_port_table_grow(target_ipc, index + 1)) {
			result = KERN_RESOURCE_SHORTAGE;
			break;
		}
		ret = idr_alloc(&target_ipc->ports, NULL, index, index + 1, GFP_KERNEL_ACCOUNT);
		if (ret < 0) {
			result = ret == -ENOSPC ? KERN_NAME_EXISTS : KERN_RESOURCE_SHORTAGE;
			break;
		}
		target_ipc->generations[index] = (request.name & 0xfc) + 4;
		macho_port_publish_slot(target_ipc, port, index);
		port = NULL;
	}
	if (port) {
		macho_endpoint_put(port->endpoint);
		kfree(port);
	}
	return macho_rpc_error(ipc, rpc, MIG_PORT_ALLOCATE_NAME, result);
}

static int macho_port_deallocate_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				     const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	int result;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_port_control_space(target_ipc, false, MACH_TRAP_PORT_DEALLOCATE,
					  0, request.name, 0, 0);
	return macho_rpc_error(ipc, rpc, MIG_PORT_DEALLOCATE, result);
}

static int macho_port_mod_refs_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				   const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 name;
		u32 right;
		s32 delta;
	} request;
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_port_control_space(target_ipc, false, MACH_TRAP_PORT_MOD_REFS,
					  0, request.name, request.right, (u32)request.delta);
	return macho_rpc_error(ipc, rpc, MIG_PORT_MOD_REFS, result);
}

static int macho_port_membership_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				     const struct macho_rpc *rpc, s32 id, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 name;
		u32 pset;
	} request;
	long nr = id == MIG_PORT_MOVE_MEMBER ? MACH_TRAP_PORT_MOVE_MEMBER :
		  id == MIG_PORT_INSERT_MEMBER ? MACH_TRAP_PORT_INSERT_MEMBER :
		  MACH_TRAP_PORT_EXTRACT_MEMBER;
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	scoped_guard(mutex, &target_ipc->lock)
		result = macho_port_membership_space(target_ipc, nr, request.name, request.pset);
	return macho_rpc_error(ipc, rpc, id, result);
}

static int macho_port_destruct_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				   const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 name;
		s32 srdelta;
		u64 guard;
	} __packed request;
	int result;

	BUILD_BUG_ON(sizeof(request) != 48);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_port_control_space(target_ipc, false, MACH_TRAP_PORT_DESTRUCT,
					  0, request.name, (u32)request.srdelta, request.guard);
	return macho_rpc_error(ipc, rpc, MIG_PORT_DESTRUCT, result);
}

static int macho_port_guard_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				const struct macho_rpc *rpc, s32 id, u32 size)
{
	if (id == MIG_PORT_UNGUARD) {
		struct macho_port_set_context_request request;
		int result;

		if (size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		result = macho_port_control_space(target_ipc, false, MACH_TRAP_PORT_UNGUARD,
						  0, request.name, 0, request.context);
		return macho_rpc_error(ipc, rpc, id, result);
	} else {
		struct {
			struct macho_msg_header header;
			u8 ndr[8];
			u32 name;
			u64 guard;
			u32 strict;
		} __packed request;
		int result;

		BUILD_BUG_ON(sizeof(request) != 48);
		if (size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		result = macho_port_control_space(target_ipc, false, MACH_TRAP_PORT_GUARD,
						  0, request.name, request.strict, request.guard);
		return macho_rpc_error(ipc, rpc, id, result);
	}
}

static int macho_port_names_rpc(struct macho_ipc *ipc, struct macho_ipc *target_ipc,
				const struct macho_rpc *rpc)
{
	struct {
		struct macho_msg_header header;
		u32 descriptors;
		struct macho_ool_data_descriptor names_ool;
		struct macho_ool_data_descriptor types_ool;
		u8 ndr[8];
		u32 names_count;
		u32 types_count;
	} reply = {
		.header = macho_reply_header(rpc, MIG_PORT_NAMES, sizeof(reply)),
		.descriptors = 2,
		.names_ool = {
			.copy = MACH_MSG_VIRTUAL_COPY,
			.type = MACH_MSG_OOL_DESCRIPTOR,
		},
		.types_ool = {
			.copy = MACH_MSG_VIRTUAL_COPY,
			.type = MACH_MSG_OOL_DESCRIPTOR,
		},
	};
	struct macho_ipc_port *port;
	struct macho_msg *msg;
	u32 *buf __free(kvfree) = NULL;
	unsigned int count = 0, idx = 0;
	int id;

	static_assert(sizeof(reply) == 76);
	scoped_guard(mutex, &target_ipc->lock) {
		if (target_ipc->task_refs)
			count++;
		if (target_ipc->host_refs)
			count++;
		idr_for_each_entry(&target_ipc->ports, port, id) {
			if (port && macho_port_entry_type(port))
				count++;
		}
		if (count) {
			buf = kvcalloc((size_t)count * 2, sizeof(u32), GFP_KERNEL_ACCOUNT);
			if (!buf)
				return MACH_SEND_NO_BUFFER;
			if (target_ipc->task_refs) {
				buf[idx] = MACH_TASK_SELF_NAME;
				buf[count + idx] = MACH_PORT_TYPE_SEND;
				idx++;
			}
			if (target_ipc->host_refs) {
				buf[idx] = MACH_HOST_SELF_NAME;
				buf[count + idx] = MACH_PORT_TYPE_SEND;
				idx++;
			}
			idr_for_each_entry(&target_ipc->ports, port, id) {
				u32 ptype;

				if (!port || idx >= count)
					continue;
				ptype = macho_port_entry_type(port);
				if (!ptype)
					continue;
				buf[idx] = READ_ONCE(port->name);
				buf[count + idx] = ptype;
				idx++;
			}
		}
	}

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	reply.names_count = idx;
	reply.types_count = idx;
	reply.names_ool.size = idx * sizeof(u32);
	reply.types_ool.size = idx * sizeof(u32);
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	if (idx) {
		if (idx < count)
			memmove(buf + idx, buf + count, idx * sizeof(u32));
		msg->ool_data = (u8 *)no_free_ptr(buf);
	}
	msg->ool_data_count = 2;
	return macho_rpc_publish(rpc, msg);
}

static int macho_port_set_mscount_or_seqno_rpc(struct macho_ipc *ipc,
					       struct macho_ipc *target_ipc,
					       const struct macho_rpc *rpc,
					       s32 id, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 name;
		u32 val;
	} request;
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &target_ipc->lock) {
		if (!request.name || request.name == U32_MAX) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		port = macho_port_find(target_ipc, request.name);
		if (!port) {
			result = KERN_INVALID_NAME;
			break;
		}
		if (!port->receive || !port->endpoint) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		guard(mutex)(&port->endpoint->lock);
		if (id == MIG_PORT_SET_MSCOUNT)
			atomic_set(&port->endpoint->make_send_count, request.val);
		else
			port->endpoint->sequence = request.val;
	}
	return macho_rpc_error(ipc, rpc, id, result);
}

static int macho_port_get_set_status_rpc(struct macho_ipc *ipc,
					 struct macho_ipc *target_ipc,
					 const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct {
		struct macho_msg_header header;
		u32 descriptors;
		struct macho_ool_data_descriptor members_ool;
		u8 ndr[8];
		u32 members_count;
	} reply = {
		.header = macho_reply_header(rpc, MIG_PORT_GET_SET_STATUS, sizeof(reply)),
		.descriptors = 1,
		.members_ool = {
			.copy = MACH_MSG_VIRTUAL_COPY,
			.type = MACH_MSG_OOL_DESCRIPTOR,
		},
	};
	struct macho_ipc_port *port;
	struct macho_port_membership *m;
	struct macho_msg *msg;
	u32 *members __free(kvfree) = NULL;
	unsigned int count = 0, idx = 0;
	int result = KERN_SUCCESS;

	static_assert(sizeof(reply) == 56);
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &target_ipc->lock) {
		if (!request.name || request.name == U32_MAX) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		port = macho_port_find(target_ipc, request.name);
		if (!port) {
			result = KERN_INVALID_NAME;
			break;
		}
		if (!port->endpoint || !port->endpoint->port_set) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		guard(mutex)(&port->endpoint->lock);
		list_for_each_entry(m, &port->endpoint->members, set_link)
			count++;
		if (count) {
			members = kvcalloc(count, sizeof(u32), GFP_KERNEL_ACCOUNT);
			if (!members) {
				result = KERN_RESOURCE_SHORTAGE;
				break;
			}
			list_for_each_entry(m, &port->endpoint->members, set_link) {
				if (idx < count)
					members[idx++] = m->name;
			}
		}
	}
	if (result != KERN_SUCCESS)
		return macho_rpc_error(ipc, rpc, MIG_PORT_GET_SET_STATUS, result);

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	reply.members_count = idx;
	reply.members_ool.size = idx * sizeof(u32);
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	if (idx)
		msg->ool_data = (u8 *)no_free_ptr(members);
	msg->ool_data_count = 1;
	return macho_rpc_publish(rpc, msg);
}

static int macho_port_get_srights_rpc(struct macho_ipc *ipc,
				      struct macho_ipc *target_ipc,
				      const struct macho_rpc *rpc)
{
	struct macho_port_name_request request;
	struct {
		struct macho_mig_result result;
		u32 srights;
	} reply = {};
	struct macho_ipc_port *port;
	int result = KERN_SUCCESS;

	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &target_ipc->lock) {
		if (!request.name || request.name == U32_MAX) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		port = macho_port_find(target_ipc, request.name);
		if (!port) {
			result = KERN_INVALID_NAME;
			break;
		}
		if (!port->receive || !port->endpoint) {
			result = KERN_INVALID_RIGHT;
			break;
		}
		reply.srights = atomic_read(&port->endpoint->send_holders);
	}
	if (result != KERN_SUCCESS)
		return macho_rpc_error(ipc, rpc, MIG_PORT_GET_SRIGHTS, result);

	reply.result.header = macho_reply_header(rpc, MIG_PORT_GET_SRIGHTS, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_port_construct_rpc(struct macho_ipc *ipc,
				    struct macho_ipc *target_ipc,
				    const struct macho_rpc *rpc, u32 size)
{
	const u32 ordinary = MACH_PORT_CONTEXT_AS_GUARD | MACH_PORT_QLIMIT |
		MACH_PORT_INSERT_SEND_RIGHT | MACH_PORT_STRICT_GUARD | MACH_PORT_REPLY |
		MACH_PORT_TEMPOWNER | MACH_PORT_IMMOVABLE_RECEIVE |
		MACH_PORT_IMPORTANCE_RECEIVER | MACH_PORT_DENAP_RECEIVER;
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		struct macho_port_options options;
		u64 context;
	} __packed request;
	struct {
		struct macho_mig_result result;
		u32 name;
	} reply = {};
	int name;

	static_assert(sizeof(request) == 64);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if ((request.options.flags & ~ordinary) ||
	    ((request.options.flags & MACH_PORT_REPLY) &&
	     (request.options.flags & MACH_PORT_TEMPOWNER)))
		return macho_rpc_error(ipc, rpc, MIG_PORT_CONSTRUCT, KERN_INVALID_ARGUMENT);
	if ((request.options.flags & MACH_PORT_QLIMIT) &&
	    request.options.qlimit > MACH_QUEUE_LIMIT_MAX)
		return macho_rpc_error(ipc, rpc, MIG_PORT_CONSTRUCT, KERN_INVALID_VALUE);

	name = macho_port_create(target_ipc, true, 0, NULL, &request.options,
				 request.context, MACHO_ALLOC_RECEIVE, NULL, NULL);
	if (name < 0)
		return macho_rpc_error(ipc, rpc, MIG_PORT_CONSTRUCT, -name);

	reply.result.header = macho_reply_header(rpc, MIG_PORT_CONSTRUCT, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	reply.name = (u32)name;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_task_voucher_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  s32 id, u32 size)
{
	struct macho_task_target target;
	u32 target_err;

	target_err = macho_task_target_get(ipc, rpc, 0,
					   id == MIG_TASK_GET_MACH_VOUCHER ?
					   MACHO_PORT_TASK_READ : MACHO_PORT_TASK,
					   &target);
	if (target_err)
		return macho_rpc_error(ipc, rpc, id, target_err);
	macho_task_target_put(&target);

	if (id == MIG_TASK_GET_MACH_VOUCHER) {
		struct macho_port_reply reply = {
			.header = macho_reply_header(rpc, id, sizeof(reply)),
			.count = 1,
			.descriptor = {
				.name = 0,
				.disposition = MACH_MSG_TYPE_PORT_SEND,
				.type = MACH_MSG_PORT_DESCRIPTOR,
			},
		};

		if (size != sizeof(struct macho_special_port_request))
			return MACH_SEND_INVALID_HEADER;
		reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	if (id == MIG_TASK_SET_MACH_VOUCHER)
		return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);
	return macho_rpc_error(ipc, rpc, id, KERN_NOT_SUPPORTED);
}

static int macho_task_is_self_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	struct macho_task_target target;
	struct {
		struct macho_mig_result result;
		u32 is_self;
	} reply = {};
	u32 target_err;

	target_err = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_NAME, &target);
	if (target_err)
		return macho_rpc_error(ipc, rpc, MIG_TASK_IS_SELF, target_err);
	reply.is_self = (target.ipc == ipc) ? 1 : 0;
	macho_task_target_put(&target);

	reply.result.header = macho_reply_header(rpc, MIG_TASK_IS_SELF, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_port_mig_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      const struct macho_msg_header *header)
{
	enum macho_port_kind required =
		(header->id == MIG_PORT_GET_ATTRIBUTES || header->id == MIG_PORT_GET_CONTEXT ||
		 header->id == MIG_PORT_NAMES || header->id == MIG_PORT_GET_SET_STATUS ||
		 header->id == MIG_PORT_GET_SRIGHTS) ?
		MACHO_PORT_TASK_READ : MACHO_PORT_TASK;
	struct macho_task_target target;
	u32 target_err;
	int err;

	if ((header->id == MIG_PORT_TYPE || header->id == MIG_PORT_ALLOCATE ||
	     header->id == MIG_PORT_DESTROY || header->id == MIG_PORT_DEALLOCATE ||
	     header->id == MIG_PORT_GET_CONTEXT || header->id == MIG_PORT_GET_SET_STATUS ||
	     header->id == MIG_PORT_GET_SRIGHTS) &&
	    header->size != sizeof(struct macho_port_name_request))
		return MACH_SEND_INVALID_HEADER;
	if (header->id == MIG_PORT_NAMES && header->size != sizeof(*header))
		return MACH_SEND_INVALID_HEADER;

	target_err = macho_task_target_get(ipc, rpc, 0, required, &target);
	if (target_err)
		return macho_rpc_error(ipc, rpc, header->id, target_err);

	switch (header->id) {
	case MIG_PORT_NAMES:
		err = macho_port_names_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_TYPE:
		err = macho_port_type_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_ALLOCATE_NAME:
		err = macho_port_allocate_name_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_ALLOCATE:
		err = macho_port_allocate_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_DESTROY:
		err = macho_port_destroy_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_DEALLOCATE:
		err = macho_port_deallocate_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_GET_REFS:
		err = macho_port_get_refs_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_MOD_REFS:
		err = macho_port_mod_refs_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_PEEK:
		err = macho_port_peek_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_SET_MSCOUNT:
	case MIG_PORT_SET_SEQNO:
		err = macho_port_set_mscount_or_seqno_rpc(ipc, target.ipc, rpc,
							  header->id, header->size);
		break;
	case MIG_PORT_GET_SET_STATUS:
		err = macho_port_get_set_status_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_GET_SRIGHTS:
		err = macho_port_get_srights_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_CONSTRUCT:
		err = macho_port_construct_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_MOVE_MEMBER:
	case MIG_PORT_INSERT_MEMBER:
	case MIG_PORT_EXTRACT_MEMBER:
		err = macho_port_membership_rpc(ipc, target.ipc, rpc, header->id, header->size);
		break;
	case MIG_PORT_EXTRACT_RIGHT:
		err = macho_port_extract_right(ipc, &target, rpc, header->size);
		break;
	case MIG_PORT_GET_CONTEXT:
		err = macho_port_get_context_rpc(ipc, target.ipc, rpc);
		break;
	case MIG_PORT_SET_CONTEXT:
		err = macho_port_set_context_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_GET_ATTRIBUTES:
		err = macho_port_get_attributes(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_IS_CONNECTION_FOR_SERVICE:
		err = macho_connection_for_service_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_DESTRUCT:
		err = macho_port_destruct_rpc(ipc, target.ipc, rpc, header->size);
		break;
	case MIG_PORT_GUARD:
	case MIG_PORT_UNGUARD:
		err = macho_port_guard_rpc(ipc, target.ipc, rpc, header->id, header->size);
		break;
	default:
		err = macho_port_input_attributes(ipc, &target, rpc, header->id, header->size);
		break;
	}
	macho_task_target_put(&target);
	return err;
}


static int macho_thread_exception_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				      s32 id, u32 size)
{
	struct macho_exception_action replacement;
	struct macho_thread_target target;
	struct macho_msg *msg;
	bool setting = id != MIG_THREAD_GET_EXCEPTION_PORTS;
	bool returning = id != MIG_THREAD_SET_EXCEPTION_PORTS;
	bool replied;
	u32 mask, result;
	int err;

	err = macho_exception_prepare(ipc, rpc, id, size, setting, returning,
				      &mask, &replacement, &msg, &replied);
	if (err || replied)
		return err;
	result = macho_thread_target_get(ipc, rpc, 0,
					 setting ? MACHO_PORT_THREAD : MACHO_PORT_THREAD_READ,
					 &target);
	if (result) {
		if (msg)
			macho_msg_free(msg);
		macho_send_drop(replacement.port);
		return macho_rpc_error(ipc, rpc, id, result);
	}
	err = macho_exception_commit(ipc, rpc, id, &target.task.ipc->control.exception_lock,
				     target.object->actions, mask, setting,
				     returning, &replacement, msg);
	macho_thread_target_put(&target);
	return err;
}

static int macho_msg_kernel_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  const struct macho_msg_header *header, u32 descriptors)
{
	u32 bits = MACH_MSG_TYPE_COPY_SEND;
	u32 expected_descriptors =
		(header->id == MIG_IO_OPEN_EXTENDED ||
		 header->id == MIG_IO_ADD_NOTIFICATION_OOL ||
		 header->id == MIG_IO_ADD_NOTIFICATION_OOL_64 ||
		 header->id == MIG_THREAD_SWAP_MACH_VOUCHER ||
		 header->id == MIG_TASK_SWAP_MACH_VOUCHER) ? 2 :
		(header->id == MIG_SEMAPHORE_DESTROY || header->id == MIG_TASK_SET_SPECIAL_PORT ||
		 header->id == MIG_HOST_SET_SPECIAL_PORT || header->id == MIG_KEXT_REQUEST ||
		 header->id == MIG_TASK_SET_EXCEPTION_PORTS ||
		 header->id == MIG_TASK_SWAP_EXCEPTION_PORTS ||
		 header->id == MIG_HOST_SET_EXCEPTION_PORTS ||
		 header->id == MIG_HOST_SWAP_EXCEPTION_PORTS ||
		 header->id == MIG_THREAD_SET_EXCEPTION_PORTS ||
		 header->id == MIG_THREAD_SWAP_EXCEPTION_PORTS ||
		 header->id == MIG_THREAD_SET_MACH_VOUCHER ||
		 header->id == MIG_TASK_SET_MACH_VOUCHER ||
		 header->id == MIG_IO_MAP_MEMORY || header->id == MIG_IO_UNMAP_MEMORY ||
		 header->id == MIG_PORT_REQUEST_NOTIFICATION ||
		 header->id == MIG_PORT_INSERT_RIGHT ||
		 header->id == MIG_IO_CONNECT_SET_PROPERTIES ||
		 header->id == MIG_IO_SET_PROPERTIES ||
		 header->id == MIG_IO_CATALOG_SEND_DATA ||
		 header->id == MIG_IO_CONNECT_ADD_CLIENT ||
		 header->id == MIG_IO_CONNECT_ASYNC_METHOD ||
		 header->id == MIG_IO_SET_NOTIFICATION_PORT ||
		 header->id == MIG_IO_ADD_INTEREST_NOTIFICATION ||
		 header->id == MIG_IO_SERVICE_ADD_NOTIFICATION_OLD ||
		 header->id == MIG_IO_SERVICE_ADD_NOTIFICATION_64_OLD ||
		 header->id == MIG_IO_MATCH_NOTIFICATION_BINARY ||
		 header->id == MIG_IO_MATCH_SERVICES_OOL ||
		 header->id == MIG_IO_MATCH_PROPERTY_TABLE_OOL ||
		 header->id == MIG_IO_MATCH_SERVICE_OOL ||
		 header->id == MIG_IO_FROM_PATH_OOL || header->id == MIG_VM_MAP ||
		 header->id == MIG_VM_REMAP || header->id == MIG_VM_REMAP_NEW ||
		 header->id == MIG_VM_WRITE ||
		 header->id == MIG_HOST_PROCESSOR_SET_PRIV ||
		 header->id == MIG_MAKE_MEMORY_ENTRY_64 ||
		 header->id == MIG_MEMORY_ENTRY_OWNERSHIP);

	if (*rpc->reply)
		bits |= MACH_MSG_TYPE_MAKE_SEND_ONCE << 8;
	if (header->id == MIG_TASK_PORTS_REGISTER)
		expected_descriptors = MACH_REGISTERED_PORT_COUNT;
	if (expected_descriptors)
		bits |= MACH_MSGH_BITS_COMPLEX;
	if (header->bits != bits || header->voucher || descriptors != expected_descriptors)
		return MACH_SEND_INVALID_HEADER;

	switch (header->id) {
	case MIG_VM_ALLOCATE:
		return macho_vm_allocate_rpc(ipc, rpc, header->size);
	case MIG_VM_DEALLOCATE:
		return macho_vm_deallocate_rpc(ipc, rpc, header->size);
	case MIG_VM_PROTECT:
		return macho_vm_protect_rpc(ipc, rpc, header->size);
	case MIG_VM_INHERIT:
		return macho_vm_inherit_rpc(ipc, rpc, header->size);
	case MIG_VM_READ:
		return macho_vm_read_rpc(ipc, rpc, header->size);
	case MIG_VM_READ_LIST:
		return macho_vm_read_list_rpc(ipc, rpc, header->size);
	case MIG_VM_WRITE:
		return macho_vm_write_rpc(ipc, rpc, header->size);
	case MIG_VM_REGION_RECURSE:
		return macho_vm_region_recurse_rpc(ipc, rpc, header->size);
	case MIG_VM_REGION:
		return macho_vm_region_rpc(ipc, rpc, header->size);
	case MIG_VM_COPY:
		return macho_vm_copy_rpc(ipc, rpc, header->size);
	case MIG_VM_READ_OVERWRITE:
		return macho_vm_read_overwrite_rpc(ipc, rpc, header->size);
	case MIG_VM_MSYNC:
		return macho_vm_msync_rpc(ipc, rpc, header->size);
	case MIG_VM_BEHAVIOR_SET:
	case MIG_VM32_BEHAVIOR_SET:
		return macho_vm_behavior_set_rpc(ipc, rpc, header->size);
	case MIG_VM_MAP:
		if (rpc->source != MACH_TASK_SELF_NAME &&
		    (!rpc->destination || READ_ONCE(rpc->destination->kind) != MACHO_PORT_TASK))
			return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_TASK);
		return macho_vm_map_rpc(ipc, rpc, header->size);
	case MIG_VM_MACHINE_ATTRIBUTE:
		return macho_vm_machine_attribute_rpc(ipc, rpc, header->size);
	case MIG_VM_REMAP:
		return macho_vm_remap_rpc(ipc, rpc, header->size);
	case MIG_VM_PAGE_QUERY:
		return macho_vm_page_query_rpc(ipc, rpc, header->size);
	case MIG_VM_PURGABLE_CONTROL:
		return macho_vm_purgable_control_rpc(ipc, rpc, header->size);
	case MIG_VM_PAGE_INFO:
		return macho_vm_page_info_rpc(ipc, rpc, header->size);
	case MIG_VM_PAGE_RANGE_QUERY:
		return macho_vm_page_range_query_rpc(ipc, rpc, header->size);
	case MIG_VM_REMAP_NEW:
		return macho_vm_remap_new_rpc(ipc, rpc, header->size);
	case MIG_MAKE_MEMORY_ENTRY_64:
		return macho_make_memory_entry_64(ipc, rpc, header->size);
	case MIG_MEMORY_ENTRY_PURGABLE_CONTROL:
		return macho_memory_entry_purgable_control_rpc(ipc, rpc, header->size);
	case MIG_MEMORY_ENTRY_OWNERSHIP:
		return macho_memory_entry_ownership_rpc(ipc, rpc, header->size);
	case MIG_MEMORY_ENTRY_GET_PAGE_COUNTS:
		return macho_memory_entry_get_page_counts_rpc(ipc, rpc, header->size);
	case MIG_THREAD_GET_STATE:
	case MIG_THREAD_SET_STATE:
		return macho_thread_state_rpc(ipc, rpc, header->id, header->size);
	case MIG_THREAD_SUSPEND:
	case MIG_THREAD_RESUME:
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_thread_suspend_rpc(ipc, rpc, header->id);
	case MIG_THREAD_INFO:
		if (header->size != sizeof(struct macho_host_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_thread_info(ipc, rpc);
	case MIG_THREAD_SET_EXCEPTION_PORTS:
	case MIG_THREAD_GET_EXCEPTION_PORTS:
	case MIG_THREAD_SWAP_EXCEPTION_PORTS:
		return macho_thread_exception_rpc(ipc, rpc, header->id, header->size);
	case MIG_THREAD_POLICY:
	case MIG_THREAD_POLICY_SET:
	case MIG_THREAD_POLICY_GET:
		return macho_thread_policy_rpc(ipc, rpc, header);
	case MIG_THREAD_GET_MACH_VOUCHER:
		if (header->size != sizeof(struct macho_special_port_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_thread_get_voucher(ipc, rpc);
	case MIG_THREAD_SET_MACH_VOUCHER:
	case MIG_THREAD_SWAP_MACH_VOUCHER:
		return macho_thread_set_voucher_rpc(ipc, rpc, header->id, header->size);
	case MIG_MACH_VOUCHER_ATTR_COMMAND:
		return macho_voucher_attr_command_rpc(ipc, rpc, header->size);
	case MIG_TASK_THREADS:
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_threads(ipc, rpc);
	case MIG_TASK_SUSPEND:
	case MIG_TASK_RESUME:
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_hold_rpc(ipc, rpc, header->id);
	case MIG_TASK_SET_EXCEPTION_PORTS:
	case MIG_TASK_GET_EXCEPTION_PORTS:
	case MIG_TASK_SWAP_EXCEPTION_PORTS:
		return macho_task_exception_rpc(ipc, rpc, header->id, header->size);
	case MIG_TASK_CREATE_IDENTITY_TOKEN:
	case MIG_TASK_IDENTITY_TOKEN_GET_PORT:
		return macho_task_identity_rpc(ipc, rpc, header);
	case MIG_TASK_PORTS_REGISTER:
	case MIG_TASK_PORTS_LOOKUP:
		if (rpc->source != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_TASK_PORTS_REGISTER) {
			if (header->size != sizeof(struct macho_registered_ports_body))
				return MACH_SEND_INVALID_HEADER;
			return macho_task_ports_register(ipc, rpc);
		}
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_ports_lookup(ipc, rpc);
	case MIG_TASK_POLICY_SET:
	case MIG_TASK_POLICY_GET:
		if (rpc->source != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		return macho_task_policy(ipc, rpc, header);
	case MIG_TASK_SET_INFO:
		return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_ARGUMENT);
	case MIG_TASK_GET_MACH_VOUCHER:
	case MIG_TASK_SET_MACH_VOUCHER:
	case MIG_TASK_SWAP_MACH_VOUCHER:
		return macho_task_voucher_rpc(ipc, rpc, header->id, header->size);
	case MIG_TASK_IS_SELF:
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_is_self_rpc(ipc, rpc);
	case MIG_TASK_INFO:
		if (rpc->source != MACH_TASK_SELF_NAME &&
		    (!rpc->destination || !macho_port_kind_is_task(READ_ONCE(rpc->destination->kind))))
			return macho_rpc_error(ipc, rpc, header->id, KERN_INVALID_TASK);
		if (header->size != sizeof(struct macho_host_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_info(ipc, rpc);
	case MIG_RESTARTABLE_REGISTER:
	case MIG_RESTARTABLE_SYNCHRONIZE:
		if (rpc->source != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_RESTARTABLE_REGISTER)
			return macho_restartable_register(ipc, rpc, header->size);
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_restartable_synchronize(ipc, rpc);
	case MIG_HOST_GET_IO_MAIN:
	case MIG_IO_CREATE_ITERATOR:
	case MIG_IO_FROM_PATH:
	case MIG_IO_SERVER_VERSION:
	case MIG_IO_MATCH_BINARY:
	case MIG_IO_MATCH_SERVICES_BINARY:
	case MIG_IO_MATCH_PROPERTY_TABLE_BIN:
	case MIG_IO_MATCH_NOTIFICATION_BINARY:
	case MIG_IO_ITERATOR_NEXT:
	case MIG_IO_ITERATOR_RESET:
	case MIG_IO_ITERATOR_ENTER:
	case MIG_IO_ITERATOR_EXIT:
	case MIG_IO_ITERATOR_VALID:
	case MIG_IO_GET_CHILD_ITERATOR:
	case MIG_IO_GET_PARENT_ITERATOR:
	case MIG_IO_CREATE_ENTRY_ITERATOR:
	case MIG_IO_GET_CLASS:
	case MIG_IO_GET_SUPERCLASS:
	case MIG_IO_CONFORMS_TO:
	case MIG_IO_GET_ROOT:
	case MIG_IO_GET_NAME:
	case MIG_IO_GET_RETAIN_COUNT:
	case MIG_IO_GET_BUSY_STATE:
	case MIG_IO_WAIT_QUIET:
	case MIG_IO_WAIT_QUIET_OPTIONS:
	case MIG_IO_GET_NAME_IN_PLANE:
	case MIG_IO_GET_LOCATION_IN_PLANE:
	case MIG_IO_GET_STATE:
	case MIG_IO_GET_ENTRY_ID:
	case MIG_IO_GET_PATH:
	case MIG_IO_GET_PATH_OOL:
	case MIG_IO_IN_PLANE:
	case MIG_IO_PROPERTY_BINARY:
	case MIG_IO_PROPERTIES_BINARY:
	case MIG_IO_CONNECT_SET_PROPERTIES:
	case MIG_IO_SET_PROPERTIES:
	case MIG_IO_CATALOG_SEND_DATA:
	case MIG_IO_CATALOG_TERMINATE:
	case MIG_IO_CATALOG_GET_DATA:
	case MIG_IO_CATALOG_GET_GEN_COUNT:
	case MIG_IO_CATALOG_MODULE_LOADED:
	case MIG_IO_CATALOG_RESET:
	case MIG_IO_OPEN_EXTENDED:
	case MIG_IO_CONNECT_GET_SERVICE:
	case MIG_IO_CONNECT_ADD_CLIENT:
	case MIG_IO_MAP_MEMORY:
	case MIG_IO_UNMAP_MEMORY:
	case MIG_IO_CONNECT_METHOD:
	case MIG_IO_CONNECT_METHOD_VAR_OUTPUT:
	case MIG_IO_CONNECT_ASYNC_METHOD:
	case MIG_IO_SET_NOTIFICATION_PORT:
	case MIG_IO_ADD_INTEREST_NOTIFICATION:
	case MIG_IO_MATCH_SERVICES_OOL:
	case MIG_IO_MATCH_PROPERTY_TABLE_OOL:
	case MIG_IO_ADD_NOTIFICATION_OOL:
	case MIG_IO_ADD_NOTIFICATION_OOL_64:
	case MIG_IO_MATCH_SERVICE_OOL:
	case MIG_IO_FROM_PATH_OOL:
	case MIG_IO_CLOSE:
		return macho_io_rpc(ipc, rpc, header);
	case MIG_IO_SERVICE_GET_MATCHING_SERVICES_OLD:
	case MIG_IO_SERVICE_MATCH_PROPERTY_TABLE_OLD:
	case MIG_IO_SERVICE_ADD_NOTIFICATION_OLD:
	case MIG_IO_SERVICE_ADD_NOTIFICATION_64_OLD:
	case MIG_IO_SERVICE_GET_MATCHING_SERVICE_OLD:
		return macho_rpc_error(ipc, rpc, header->id, 0xe00002c7 /* kIOReturnUnsupported */);
	case MIG_HOST_INFO:
	case MIG_HOST_KERNEL_VERSION:
	case MIG_HOST_PAGE_SIZE:
	case MIG_KMOD_GET_INFO:
	case MIG_HOST_GET_CLOCK_SERVICE:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_HOST_INFO) {
			if (header->size != sizeof(struct macho_host_info_request))
				return MACH_SEND_INVALID_HEADER;
			return macho_host_info(ipc, rpc);
		}
		if (header->id == MIG_HOST_KERNEL_VERSION) {
			if (header->size != sizeof(struct macho_msg_header))
				return MACH_SEND_INVALID_HEADER;
			return macho_host_kernel_version(ipc, rpc);
		}
		if (header->id == MIG_HOST_PAGE_SIZE) {
			if (header->size != sizeof(struct macho_msg_header))
				return MACH_SEND_INVALID_HEADER;
			return macho_host_page_size(ipc, rpc, header->id);
		}
		if (header->id == MIG_KMOD_GET_INFO)
			return macho_rpc_error(ipc, rpc, header->id, KERN_NOT_SUPPORTED);
		if (header->size != sizeof(struct macho_clock_service_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_host_clock_service(ipc, rpc);
	case MIG_HOST_PROCESSOR_INFO_REAL:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(struct macho_host_processor_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_host_processor_info(ipc, rpc, header->id);
	case MIG_HOST_STATISTICS_REAL:
	case MIG_HOST_STATISTICS64:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(struct macho_host_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_host_statistics(ipc, rpc, header->id,
					     header->id == MIG_HOST_STATISTICS64);
	case MIG_PROCESSOR_SET_DEFAULT:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(struct macho_msg_header))
			return MACH_SEND_INVALID_HEADER;
		return macho_processor_set_default(ipc, rpc);
	case MIG_HOST_PROCESSOR_SETS:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(struct macho_msg_header))
			return MACH_SEND_INVALID_HEADER;
		return macho_host_processor_sets(ipc, rpc);
	case MIG_HOST_PROCESSOR_SET_PRIV:
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(struct macho_port_reply))
			return MACH_SEND_INVALID_HEADER;
		return macho_host_processor_set_priv(ipc, rpc);
	case MIG_PROCESSOR_SET_STATISTICS:
		if (header->size != sizeof(struct macho_host_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_processor_set_statistics(ipc, rpc);
	case MIG_HOST_GET_SPECIAL_PORT:
		return macho_host_get_special_port(ipc, rpc, header->size);
	case MIG_HOST_SET_SPECIAL_PORT:
		return macho_host_set_special_port(ipc, rpc, header->size);
	case MIG_KEXT_REQUEST:
		return macho_kext_request_rpc(rpc, header->size);
	case MIG_HOST_SET_EXCEPTION_PORTS:
	case MIG_HOST_GET_EXCEPTION_PORTS:
	case MIG_HOST_SWAP_EXCEPTION_PORTS:
		return macho_host_exception_rpc(ipc, rpc, header->id, header->size,
						macho_host_privileged(rpc));
	case MIG_CLOCK_GET_TIME:
		if (header->size != sizeof(struct macho_msg_header))
			return MACH_SEND_INVALID_HEADER;
		return macho_clock_get_time(ipc, rpc);
	case MIG_CLOCK_GET_ATTRIBUTES:
		if (header->size != sizeof(struct macho_host_info_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_clock_get_attributes(ipc, rpc);
	case MIG_PORT_REQUEST_NOTIFICATION:
		return macho_port_request_notification_rpc(ipc, rpc, header->size);
	case MIG_PORT_INSERT_RIGHT:
		return macho_port_insert_right_rpc(ipc, rpc, header->size);
	case MIG_PORT_NAMES:
	case MIG_PORT_TYPE:
	case MIG_PORT_ALLOCATE_NAME:
	case MIG_PORT_ALLOCATE:
	case MIG_PORT_DESTROY:
	case MIG_PORT_DEALLOCATE:
	case MIG_PORT_GET_REFS:
	case MIG_PORT_MOD_REFS:
	case MIG_PORT_PEEK:
	case MIG_PORT_SET_MSCOUNT:
	case MIG_PORT_GET_SET_STATUS:
	case MIG_PORT_MOVE_MEMBER:
	case MIG_PORT_EXTRACT_RIGHT:
	case MIG_PORT_SET_SEQNO:
	case MIG_PORT_GET_ATTRIBUTES:
	case MIG_PORT_SET_ATTRIBUTES:
	case MIG_PORT_GET_SRIGHTS:
	case MIG_PORT_INSERT_MEMBER:
	case MIG_PORT_EXTRACT_MEMBER:
	case MIG_PORT_GET_CONTEXT:
	case MIG_PORT_SET_CONTEXT:
	case MIG_PORT_CONSTRUCT:
	case MIG_PORT_DESTRUCT:
	case MIG_PORT_GUARD:
	case MIG_PORT_UNGUARD:
	case MIG_PORT_IS_CONNECTION_FOR_SERVICE:
	case MIG_PORT_ASSERT_ATTRIBUTES:
		return macho_port_mig_rpc(ipc, rpc, header);
	case MIG_TASK_GET_SPECIAL_PORT:
		if (header->size != sizeof(struct macho_special_port_request))
			return MACH_SEND_INVALID_HEADER;
		return macho_task_get_special_port(ipc, rpc);
	case MIG_TASK_SET_SPECIAL_PORT:
	case MIG_SEMAPHORE_CREATE:
	case MIG_SEMAPHORE_DESTROY:
		if (rpc->source != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_TASK_SET_SPECIAL_PORT) {
			if (header->size != sizeof(struct macho_set_special_port_request))
				return MACH_SEND_INVALID_HEADER;
			return macho_task_set_special_port(ipc, rpc);
		}
		if (header->id == MIG_SEMAPHORE_CREATE) {
			if (header->size != sizeof(struct macho_semaphore_create_request))
				return MACH_SEND_INVALID_HEADER;
			return macho_semaphore_create(ipc, rpc);
		}
		if (header->size != sizeof(struct macho_port_reply))
			return MACH_SEND_INVALID_HEADER;
		return macho_semaphore_destroy(ipc, rpc);
	default:
		return macho_rpc_error(ipc, rpc, header->id, MIG_BAD_ID);
	}
}

/*
 * A send name may represent a receive queue or a kernel object. Resolve
 * rights before applying the message's call-mode policy.
 */
static int macho_rpc_capture(struct macho_ipc *ipc, struct macho_rpc *rpc,
			     const struct macho_msg_header *header, u64 send_mode,
			     u32 options, bool vector, bool *kernel)
{
	struct macho_ipc_port *port = NULL;
	struct macho_ipc_port *reply;
	u32 disposition = header->bits & 0xff;
	u32 local = (header->bits >> 8) & 0xff;

	/*
	 * Fast RCU exit for ordinary user-endpoint sends (mach_msg and
	 * mach_msg2 MQ/ANY): port->kind and endpoint kobject/work_interval/
	 * fileport pointers are immutable after publication, and both structs
	 * are RCU-freed, so avoiding ipc->lock here is race-free.
	 */
	if (send_mode != MACH64_SEND_KOBJECT_CALL &&
	    header->remote >= (MACH_PORT_FIRST_INDEX << MACH_PORT_INDEX_SHIFT) &&
	    header->remote != U32_MAX) {
		struct macho_ipc_port *rcu_port;
		bool is_user_port = false;

		rcu_read_lock();
		rcu_port = idr_find(&ipc->ports, header->remote >> MACH_PORT_INDEX_SHIFT);
		if (likely(rcu_port && READ_ONCE(rcu_port->name) == header->remote &&
			   READ_ONCE(rcu_port->kind) == MACHO_PORT_LOCAL)) {
			struct macho_endpoint *ep = READ_ONCE(rcu_port->endpoint);

			if (!ep || (!READ_ONCE(ep->work_interval) &&
				    !READ_ONCE(ep->fileport) &&
				    !READ_ONCE(ep->kobject)))
				is_user_port = true;
		}
		rcu_read_unlock();
		if (likely(is_user_port))
			return KERN_SUCCESS;
	}

	guard(mutex)(&ipc->lock);
	if (header->remote == MACH_HOST_SELF_NAME || header->remote == MACH_TASK_SELF_NAME) {
		if (!(header->remote == MACH_HOST_SELF_NAME ? ipc->host_refs : ipc->task_refs))
			return MACH_SEND_INVALID_DEST;
	} else {
		port = macho_port_find(ipc, header->remote);
		/*
		 * Intel timer ports use the queue policy. A transferable endpoint can
		 * dispatch to a kernel object instead of a receive queue.
		 */
		if (!port || (port->kind == MACHO_PORT_LOCAL &&
			      (!port->endpoint ||
				       (!port->endpoint->work_interval && !port->endpoint->fileport &&
					!port->endpoint->kobject)))) {
			if (send_mode != MACH64_SEND_KOBJECT_CALL)
				return KERN_SUCCESS;
			if (!macho_valid_destination(port, disposition) || READ_ONCE(port->endpoint->dead))
				return MACH_SEND_INVALID_DEST;
			return MACH_SEND_INVALID_OPTIONS;
		}
		if (!port->refs || port->send_once ||
		    (port->thread_object && READ_ONCE(port->task_lifetime->dead)) ||
		    (port->endpoint && READ_ONCE(port->endpoint->dead)) ||
		    (macho_port_kind_is_task(port->kind) && !macho_task_name_live(port)))
			return MACH_SEND_INVALID_DEST;
	}

	if (disposition != MACH_MSG_TYPE_COPY_SEND)
		return MACH_SEND_INVALID_HEADER;
	/*
	 * macOS SEND_ANY permits send-only kobject traffic. The SEND_KOBJECT_CALL
	 * send-only exception needs SDK and task policy that we do not track.
	 */
	if (send_mode == MACH64_SEND_MQ_CALL || vector ||
	    (!(options & MACH_RCV_MSG) && send_mode != MACH64_SEND_ANY))
		return MACH_SEND_INVALID_OPTIONS;
	if ((!local && header->local) || (local && local != MACH_MSG_TYPE_MAKE_SEND_ONCE))
		return MACH_SEND_INVALID_HEADER;
	if (local) {
		reply = macho_port_find(ipc, header->local);
		if (!reply || !reply->endpoint || !reply->receive || reply->endpoint->timer_port ||
		    READ_ONCE(reply->endpoint->dead))
			return MACH_SEND_INVALID_REPLY;
		*rpc->reply = macho_endpoint_get(reply->endpoint);
		atomic_inc(&reply->endpoint->send_once_holders);
		if (rpc->direct) {
			rpc->direct->context = reply->context;
			rpc->direct->receive_epoch = READ_ONCE(reply->endpoint->receive_epoch);
			rpc->direct->eligible = !reply->special_reply ||
				!(rpc->direct->options & MACH_MSG_STRICT_REPLY) ||
				macho_owns_special_reply(reply);
		}
	}
	if (port)
		port->rpc_users++;
	rpc->destination = port;
	*kernel = true;
	return KERN_SUCCESS;
}

static noinline int macho_msg_dispatch_kernel_rpc_body(struct macho_ipc *ipc,
						       struct macho_rpc *rpc,
						       void __user *buffer,
						       const struct macho_msg_header *header,
						       u32 descriptors,
						       const void *prefetched)
{
	u64 stack_request[40];
	void *request = NULL;
	void *buf = stack_request;
	int result;

	if (header->size > sizeof(stack_request)) {
		request = kvmalloc(header->size, GFP_KERNEL_ACCOUNT);
		if (!request)
			return MACH_SEND_NO_BUFFER;
		buf = request;
	}
	result = macho_msg_import(buf, buffer, header, descriptors, prefetched);
	if (!result) {
		rpc->request = buf;
		result = macho_msg_kernel_rpc(ipc, rpc, buf, descriptors);
	}
	if (request)
		kvfree(request);
	return result;
}

static int macho_msg_send_dispatch(struct macho_ipc *ipc, void __user *buffer,
				   const struct macho_msg_header *header, u32 descriptors,
				   u64 send_mode, u32 options, u32 timeout,
				   struct macho_watch_wait *wait,
				   const struct macho_msg_vectors *vectors,
				   struct macho_direct_reply *direct,
				   const void *prefetched)
{
	struct macho_endpoint *reply = NULL;
	struct macho_rpc rpc = {
		.request_size = header->size,
		.reply = &reply,
		.source = header->remote,
		.reply_name = header->local,
		.direct = direct,
	};
	bool kernel = false;
	int result;

	result = macho_rpc_capture(ipc, &rpc, header, send_mode, options, !!vectors, &kernel);
	if (result)
		return result;
	if (!kernel)
		return macho_msg_send(ipc, buffer, header->size, header, descriptors, options,
				      timeout, wait, vectors, prefetched);

	if (unlikely(macho_sandbox_op_restricted(MACHO_SB_OP_SYSCALL_MIG)) &&
	    macho_sandbox_check_mig_routine(header->id)) {
		result = macho_rpc_error(ipc, &rpc, header->id, KERN_NO_ACCESS);
		goto out_rpc;
	}

	/* The trap already captured the header. Only messages with a body need import. */
	if (header->size > sizeof(*header)) {
		result = macho_msg_dispatch_kernel_rpc_body(ipc, &rpc, buffer, header,
							    descriptors, prefetched);
	} else {
		rpc.request = (const u8 *)header;
		result = macho_msg_kernel_rpc(ipc, &rpc, header, descriptors);
	}
out_rpc:
	if (reply) {
		macho_send_once_release(reply);
		macho_endpoint_put(reply);
	}
	macho_rpc_destination_put(ipc, rpc.destination);
	return result;
}

static int macho_msg2_vector(struct macho_ipc *ipc, void __user *buffer,
			     struct macho_msg_header *header, u32 name, u32 descriptors,
			     u64 send_mode, u32 options, u64 receive, u32 timeout)
{
	struct macho_msg_vector input[2] = {};
	struct macho_msg_vectors vectors;
	bool sending = options & MACH_SEND_MSG;
	u32 send_count = header->size, receive_count = lower_32_bits(receive);
	u32 count = max(send_count, receive_count);
	int result;

	if (!count)
		return sending ? MACH_SEND_MSG_TOO_SMALL : MACH_RCV_INVALID_ARGUMENTS;
	if (count > ARRAY_SIZE(input) ||
	    copy_from_user(input, buffer, count * sizeof(*input)))
		return sending ? MACH_SEND_INVALID_DATA : MACH_RCV_INVALID_ARGUMENTS;
	vectors = (struct macho_msg_vectors) {
		.msg = input[0],
		.receive_count = receive_count,
	};
	if (count == 2)
		vectors.aux = input[1];
	if (send_count != 2)
		vectors.aux.send_size = 0;
	if (sending) {
		if (!send_count)
			return MACH_SEND_MSG_TOO_SMALL;
		if (!vectors.msg.data)
			return MACH_SEND_INVALID_DATA;
		header->size = vectors.msg.send_size;
		result = macho_msg_send_size(header->size);
		if (result)
			return result;
		if (vectors.aux.send_size && !vectors.aux.data)
			return MACH_SEND_INVALID_DATA;
		if (vectors.aux.send_size && vectors.aux.send_size < sizeof(struct macho_msg_aux_header))
			return MACH_SEND_AUX_TOO_SMALL;
		if (vectors.aux.send_size > MACHO_MSG_AUX_LIMIT)
			return MACH_SEND_AUX_TOO_LARGE;
		result = macho_msg_send_layout(header, descriptors);
		if (result)
			return result;

	}
	/* Without SEND_OVERRIDE, native ignores the explicit priority field. */
	if (sending && (options & MACH_SEND_OVERRIDE)) {
		u32 encoded = upper_32_bits(receive);
		unsigned int qos = (encoded >> 16) & 0xf;
		unsigned int override = (encoded >> 20) & 0xf;
		struct macho_qos decoded;

		if (encoded & 0xff0000ff || qos > 6 || override > 6)
			return MACH_SEND_INVALID_OPTIONS;
		if (qos) {
			vectors.priority = BIT(qos + 7) | ((encoded >> 8) & 0xff);
			if (macho_sched_decode_qos(vectors.priority, &decoded))
				return MACH_SEND_INVALID_OPTIONS;
		}
		override = max(override, qos);
		if (override)
			vectors.override_priority = BIT(override + 7) | 0xff;
	}
	return macho_msg_route(ipc, buffer, header, 0, name, descriptors, send_mode,
			       options, timeout, &vectors, NULL);
}

static int macho_msg2_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	const u64 send_modes = MACH64_SEND_KOBJECT_CALL | MACH64_SEND_MQ_CALL |
			       MACH64_SEND_ANY;
	const u64 send_mode = regs->si & send_modes;
	bool vector = regs->si & MACH64_MSG_VECTOR;
	struct {
		u64 receive;
		u64 timeout;
	} tail;
	unsigned long slot;
	const u32 synchronous = MACH_RCV_SYNC_WAIT | MACH_SEND_SYNC_OVERRIDE;
	u32 options = lower_32_bits(regs->si) & ~MACH_SEND_SYNC_BOOTSTRAP_CHECKIN;
	u32 sync;
	bool strict_receive = (options & (MACH_SEND_MSG | MACH_RCV_MSG | MACH_MSG_STRICT_REPLY)) ==
			      (MACH_RCV_MSG | MACH_MSG_STRICT_REPLY);
	bool strict_rpc = (options & (MACH_SEND_MSG | MACH_RCV_MSG | MACH_MSG_STRICT_REPLY)) ==
			  (MACH_SEND_MSG | MACH_RCV_MSG | MACH_MSG_STRICT_REPLY);
	bool strict_vector_send = vector && (options & MACH_MSG_STRICT_REPLY) &&
				  (options & MACH_SEND_SYNC_OVERRIDE);
	bool vector_send_only = vector && (options & (MACH_SEND_MSG | MACH_RCV_MSG)) == MACH_SEND_MSG;
	bool strict_sync_receive = strict_receive && send_mode == MACH64_SEND_MQ_CALL;
	u32 name = upper_32_bits(regs->r9), descriptors = lower_32_bits(regs->r9);
	struct macho_msg_header header = {
		.bits = lower_32_bits(regs->dx),
		.size = upper_32_bits(regs->dx),
		.remote = lower_32_bits(regs->r10),
		.local = upper_32_bits(regs->r10),
		.voucher = lower_32_bits(regs->r8),
		.id = upper_32_bits(regs->r8),
	};
	void __user *buffer = (void __user *)regs->di;
	int result;

	if (check_add_overflow(regs->sp, 8UL, &slot) ||
	    copy_from_user(&tail, (const void __user *)slot, sizeof(tail)))
		return KERN_INVALID_ARGUMENT;
	if (regs->si & ~(send_modes | MACH64_MSG_VECTOR | U32_MAX) ||
	    ((options & MACH_SEND_MSG) && !is_power_of_2(send_mode)) ||
	    (vector && (options & MACH_SEND_MSG) &&
	     send_mode != MACH64_SEND_MQ_CALL && send_mode != MACH64_SEND_ANY))
		return MACH_SEND_INVALID_OPTIONS;
	/* A receive-only retry may retain send-side flags from the original RPC. */
	if (!(options & MACH_SEND_MSG))
		options &= ~(MACH_SEND_SYNC_OVERRIDE | MACH_SEND_FILTER_NONFATAL |
			     MACH_SEND_PROPAGATE_QOS);
	sync = options & synchronous;
	if (sync && !((sync == synchronous && header.remote &&
		       (options & (MACH_SEND_MSG | MACH_RCV_MSG)) ==
		       (MACH_SEND_MSG | MACH_RCV_MSG)) ||
		      (sync == MACH_SEND_SYNC_OVERRIDE && strict_vector_send) ||
		      (sync == MACH_RCV_SYNC_WAIT && strict_sync_receive && header.remote)))
		return MACH_SEND_INVALID_OPTIONS;
	/*
	 * All strict requests require a supported BANK voucher. A send without
	 * a synchronous wait uses a typed reply port checked during copyin.
	 */
	if ((options & MACH_MSG_STRICT_REPLY) && !strict_receive &&
	    !(header.voucher && send_mode == MACH64_SEND_MQ_CALL &&
	      ((strict_rpc && sync == synchronous) || strict_vector_send ||
	       (vector_send_only && !sync))))
		return MACH_SEND_INVALID_OPTIONS;
	if ((!vector && upper_32_bits(tail.receive)) ||
	    !macho_message_options_valid(options & ~(synchronous | MACH_SEND_PROPAGATE_QOS |
						   MACH_MSG_STRICT_REPLY |
					   MACH_SEND_FILTER_NONFATAL |
					   (vector ? MACH_SEND_OVERRIDE : 0))))
		return MACH_SEND_INVALID_OPTIONS;
	if (vector)
		return macho_msg2_vector(ipc, buffer, &header, name, descriptors, send_mode, options,
					 tail.receive, tail.timeout);

	if (options & MACH_SEND_MSG) {
		result = macho_msg_send_size(header.size);
		if (result)
			return result;
		result = macho_msg_send_layout(&header, descriptors);
		if (result)
			return result;
	}
	return macho_msg_route(ipc, buffer, &header, lower_32_bits(tail.receive), name,
			       descriptors, send_mode, options, tail.timeout, NULL, NULL);
}


static u32 macho_port_entry_type(const struct macho_ipc_port *port)
{
	struct macho_endpoint *endpoint = port->endpoint ?: port->task_lifetime;
	u32 type = 0;

	if (endpoint) {
		mutex_lock(&endpoint->notify_lock);
		if (READ_ONCE(endpoint->dead))
			type = MACH_PORT_TYPE_DEAD_NAME;
		else if (port->request && port->request->notification) {
			type = MACH_PORT_TYPE_DNREQUEST;
			if (port->request->send_possible) {
				type |= MACH_PORT_TYPE_SPREQUEST;
				if (!port->request->armed)
					type |= MACH_PORT_TYPE_SPREQUEST_DELAYED;
			}
		}
		mutex_unlock(&endpoint->notify_lock);
		if (type == MACH_PORT_TYPE_DEAD_NAME)
			return type;
		if (endpoint->port_set)
			return MACH_PORT_TYPE_PORT_SET;
	} else if (macho_port_kind_is_task(port->kind)) {
		return macho_task_name_live(port) ? MACH_PORT_TYPE_SEND : MACH_PORT_TYPE_DEAD_NAME;
	} else if (port->target_task) {
		bool live;

		rcu_read_lock();
		live = pid_task(port->target_task, PIDTYPE_TGID) != NULL;
		rcu_read_unlock();
		if (!live)
			return MACH_PORT_TYPE_DEAD_NAME;
	}

	if (port->receive)
		type |= MACH_PORT_TYPE_RECEIVE;
	if (port->send_once)
		type |= MACH_PORT_TYPE_SEND_ONCE;
	else if (port->refs)
		type |= MACH_PORT_TYPE_SEND;
	return type;
}

static int macho_port_type(struct macho_ipc *ipc, u32 task, u32 name,
			   u32 __user *out)
{
	struct macho_ipc_port *port;
	u32 type = 0;
	int result = MACH_SEND_INVALID_DEST;

	mutex_lock(&ipc->lock);
	if (task != MACH_TASK_SELF_NAME || !ipc->task_refs)
		goto unlock;

	if (name == U32_MAX) {
		type = MACH_PORT_TYPE_DEAD_NAME;
	} else if (name == MACH_TASK_SELF_NAME) {
		type = MACH_PORT_TYPE_SEND;
	} else if (name == MACH_HOST_SELF_NAME) {
		if (ipc->host_refs)
			type = MACH_PORT_TYPE_SEND;
	} else {
		port = macho_port_find(ipc, name);
		if (port)
			type = macho_port_entry_type(port);
	}
	result = type ? KERN_SUCCESS : KERN_INVALID_NAME;
unlock:
	mutex_unlock(&ipc->lock);
	if (!result && put_user(type, out))
		return KERN_MEMORY_ERROR;
	return result;
}

#define MACH_ACTIVITY_ID_COUNT_MAX	16

static int macho_generate_activity_id(int count, u64 __user *out)
{
	static atomic64_t next_activity_id = ATOMIC64_INIT(1);
	u64 id;

	if (count <= 0 || count > MACH_ACTIVITY_ID_COUNT_MAX)
		return KERN_INVALID_ARGUMENT;

	/*
	 * XNU allocates system-wide ranges even if the subsequent copyout
	 * faults. Use the copyout errno, which this Mach trap returns directly.
	 */
	id = atomic64_fetch_add_relaxed(count, &next_activity_id);
	return copy_to_user(out, &id, sizeof(id)) ? EFAULT : KERN_SUCCESS;
}

#define DARWIN_SWAP_COMPACT_DISABLE	0x10U
#define DARWIN_SWAP_COMPACT_ENABLE	0x20U
#define DARWIN_EPERM			1
#define DARWIN_ENOTSUP			45

static int macho_macx_triggers(u32 flags)
{
	/* This Mach trap returns BSD errno values directly. */
	if (!(flags & (DARWIN_SWAP_COMPACT_DISABLE | DARWIN_SWAP_COMPACT_ENABLE)))
		return DARWIN_ENOTSUP;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN))
		return DARWIN_EPERM;
	if (flags & DARWIN_SWAP_COMPACT_DISABLE)
		return DARWIN_ENOTSUP;

	/* Linux permits swapping when configured and provisions backing independently. */
	return IS_ENABLED(CONFIG_SWAP) ? KERN_SUCCESS : DARWIN_ENOTSUP;
}

long macho_ipc_trap_no_resources(const struct pt_regs *regs, long nr)
{
	if (nr == MACH_TRAP_TASK_SELF || nr == MACH_TRAP_HOST_SELF ||
	    nr == MACH_TRAP_THREAD_SELF || nr == MACH_TRAP_REPLY_PORT ||
	    nr == MACH_TRAP_SPECIAL_REPLY_PORT || nr == MACH_TRAP_BOOTSTRAP_CLAIM ||
	    nr == MACH_TRAP_TIMER_CREATE)
		return 0; /* MACH_PORT_NULL */
	if (nr == MACH_TRAP_MSG || nr == MACH_TRAP_MSG2)
		return (regs->si & MACH_SEND_MSG) ? MACH_SEND_NO_BUFFER : MACH_RCV_INVALID_NAME;
	return KERN_RESOURCE_SHORTAGE;
}

long macho_ipc_trap(const struct pt_regs *regs, long nr)
{
	struct macho_ipc *ipc;
	int name;

	/*
	 * mach_msg dominates Mach trap traffic. Dispatch it before the chain of
	 * rarely used scheduler/clock/pager traps; the result is identical.
	 */
	if (likely(nr == MACH_TRAP_MSG2 || nr == MACH_TRAP_MSG)) {
		ipc = macho_ipc_get(current->mm);
		if (unlikely(!ipc))
			return macho_ipc_trap_no_resources(regs, nr);
		return nr == MACH_TRAP_MSG2 ? macho_msg2_trap(ipc, regs) :
					      macho_msg_trap(ipc, regs);
	}

	/* The x86 commpage clock is expressed in nanoseconds. */
	if (nr == MACH_TRAP_TIMEBASE_INFO) {
		const u32 ratio[2] = { 1, 1 };

		return copy_to_user((void __user *)regs->di, ratio, sizeof(ratio)) ?
			KERN_INVALID_ADDRESS : KERN_SUCCESS;
	}
	if (nr == MACH_TRAP_WAIT_UNTIL)
		return macho_wait_until_trap(regs->di);
	if (nr == MACH_TRAP_GENERATE_ACTIVITY_ID)
		return macho_generate_activity_id((s32)regs->si, (u64 __user *)regs->dx);
	if (nr == MACH_TRAP_EXCLAVES_CTL)
		return KERN_NOT_SUPPORTED;
	if (nr == MACH_TRAP_MACX_TRIGGERS)
		return macho_macx_triggers(regs->dx);
	if (nr == MACH_TRAP_MACX_SWAPON || nr == MACH_TRAP_MACX_SWAPOFF ||
	    nr == MACH_TRAP_MACX_BACKING_STORE_SUSPEND ||
	    nr == MACH_TRAP_MACX_BACKING_STORE_RECOVERY)
		return DARWIN_ENOTSUP;
	if (nr == MACH_TRAP_PFZ_EXIT)
		return KERN_SUCCESS;
	if (nr == MACH_TRAP_SWTCH_PRI || nr == MACH_TRAP_SWTCH) {
		bool yielded = need_resched();

		schedule();
		return yielded ? 1 : 0;
	}
	if (nr == MACH_TRAP_THREAD_SWITCH) {
		u32 option = (u32)regs->si;
		u32 option_time = (u32)regs->dx;

		if (option > 4)
			return KERN_INVALID_ARGUMENT;
		if (option == 2 && option_time) {
			ktime_t rem = ms_to_ktime(option_time);

			set_current_state(TASK_INTERRUPTIBLE);
			schedule_hrtimeout(&rem, HRTIMER_MODE_REL);
		} else {
			schedule();
		}
		return KERN_SUCCESS;
	}
	if (nr == MACH_TRAP_CLOCK_SLEEP) {
		u32 clock_name = (u32)regs->di;
		u32 sleep_type = (u32)regs->si;
		u32 sleep_sec = (u32)regs->dx;
		s32 sleep_nsec = (s32)regs->r10;
		u32 __user *wakeup_time = (u32 __user *)regs->r8;
		struct timespec64 now;
		ktime_t rem;
		int wret = 0;

		if (clock_name != 0)
			return KERN_INVALID_ARGUMENT;
		if (sleep_type > 1)
			return KERN_INVALID_ARGUMENT;
		if (sleep_nsec < 0 || sleep_nsec >= NSEC_PER_SEC)
			return KERN_INVALID_VALUE;
		if (sleep_type == 1) {
			rem = ktime_set(sleep_sec, sleep_nsec);
		} else {
			ktime_get_raw_ts64(&now);
			if (now.tv_sec > sleep_sec ||
			    (now.tv_sec == sleep_sec && now.tv_nsec >= sleep_nsec)) {
				rem = 0;
			} else {
				s64 dsec = (s64)sleep_sec - now.tv_sec;
				s64 dnsec = (s64)sleep_nsec - now.tv_nsec;

				if (dnsec < 0) {
					dnsec += NSEC_PER_SEC;
					dsec--;
				}
				rem = ktime_set(dsec, dnsec);
			}
		}
		if (rem > 0) {
			set_current_state(TASK_INTERRUPTIBLE);
			wret = schedule_hrtimeout(&rem, HRTIMER_MODE_REL);
		}
		if (wakeup_time) {
			u32 out[2];

			ktime_get_raw_ts64(&now);
			out[0] = (u32)now.tv_sec;
			out[1] = (u32)now.tv_nsec;
			if (copy_to_user(wakeup_time, out, sizeof(out)))
				return KERN_INVALID_ADDRESS;
		}
		return (wret && signal_pending(current)) ? KERN_ABORTED : KERN_SUCCESS;
	}

	switch (nr) {
	case MACH_TRAP_IO_USER_CLIENT:
	case MACH_TRAP_VM_ALLOCATE:
	case MACH_TRAP_VM_PURGABLE_CONTROL:
	case MACH_TRAP_VM_DEALLOCATE:
	case MACH_TRAP_VM_PROTECT:
	case MACH_TRAP_VM_MAP:
	case MACH_TRAP_PORT_ALLOCATE:
	case MACH_TRAP_PORT_DEALLOCATE:
	case MACH_TRAP_PORT_MOD_REFS:
	case MACH_TRAP_PORT_INSERT_RIGHT:
	case MACH_TRAP_PORT_TYPE:
	case MACH_TRAP_PORT_GET_ATTRIBUTES:
	case MACH_TRAP_PORT_NOTIFICATION:
	case MACH_TRAP_PORT_CONSTRUCT:
	case MACH_TRAP_PORT_GUARD:
	case MACH_TRAP_PORT_UNGUARD:
	case MACH_TRAP_PORT_MOVE_MEMBER:
	case MACH_TRAP_PORT_INSERT_MEMBER:
	case MACH_TRAP_PORT_EXTRACT_MEMBER:
	case MACH_TRAP_PORT_DESTRUCT:
	case MACH_TRAP_TASK_SELF:
	case MACH_TRAP_TASK_NAME_FOR_PID:
	case MACH_TRAP_TASK_FOR_PID:
	case MACH_TRAP_PID_FOR_TASK:
	case MACH_TRAP_THREAD_SELF:
	case MACH_TRAP_REPLY_PORT:
	case MACH_TRAP_SPECIAL_REPLY_PORT:
	case MACH_TRAP_HOST_SELF:
	case MACH_TRAP_HOST_VOUCHER_CREATE:
	case MACH_TRAP_MSG:
	case MACH_TRAP_MSG2:
	case MACH_TRAP_BOOTSTRAP_CLAIM:
	case MACH_TRAP_TIMER_CREATE:
	case MACH_TRAP_TIMER_DESTROY:
	case MACH_TRAP_TIMER_ARM:
	case MACH_TRAP_TIMER_CANCEL:
	case MACH_TRAP_TIMER_ARM_LEEWAY:
	case MACH_TRAP_SEMAPHORE_SIGNAL:
	case MACH_TRAP_SEMAPHORE_SIGNAL_ALL:
	case MACH_TRAP_SEMAPHORE_SIGNAL_THREAD:
	case MACH_TRAP_SEMAPHORE_WAIT:
	case MACH_TRAP_SEMAPHORE_WAIT_SIGNAL:
	case MACH_TRAP_SEMAPHORE_TIMEDWAIT:
	case MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL:
		break;
	default:
		return KERN_FAILURE;
	}

	ipc = macho_ipc_get(current->mm);
	if (!ipc)
		return macho_ipc_trap_no_resources(regs, nr);

	switch (nr) {
	case MACH_TRAP_IO_USER_CLIENT:
		return macho_io_user_client_trap(ipc, regs);
	case MACH_TRAP_VM_ALLOCATE:
		if ((u32)regs->di != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		return macho_vm_map_anon(ipc, regs->di, (unsigned long __user *)regs->si,
					 regs->dx, regs->r10, PROT_READ | PROT_WRITE, 0);
	case MACH_TRAP_VM_PURGABLE_CONTROL:
		return macho_vm_purgable_control_trap(ipc, regs);
	case MACH_TRAP_VM_PROTECT:
		return macho_vm_protect_trap(ipc, regs);
	case MACH_TRAP_VM_DEALLOCATE:
		if ((u32)regs->di != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		return macho_vm_deallocate(ipc, regs->di, regs->si, regs->dx);
	case MACH_TRAP_VM_MAP:
		if ((u32)regs->di != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		return macho_vm_map_trap(ipc, regs);
	case MACH_TRAP_PORT_ALLOCATE:
		if ((u32)regs->di != MACH_TASK_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if ((u32)regs->si != MACH_RIGHT_RECEIVE &&
		    (u32)regs->si != MACH_RIGHT_PORT_SET &&
		    (u32)regs->si != MACH_RIGHT_DEAD_NAME)
			return KERN_INVALID_VALUE;
		name = macho_port_create(ipc, false, regs->di, (u32 __user *)regs->dx,
					 NULL, 0,
					 (u32)regs->si == MACH_RIGHT_PORT_SET ?
					 MACHO_ALLOC_PORT_SET :
					 (u32)regs->si == MACH_RIGHT_DEAD_NAME ?
					 MACHO_ALLOC_DEAD_NAME : MACHO_ALLOC_RECEIVE,
					 NULL, NULL);
		return name < 0 ? -name : KERN_SUCCESS;
	case MACH_TRAP_PORT_CONSTRUCT:
		return macho_port_construct(ipc, regs);
	case MACH_TRAP_PORT_GUARD:
		return macho_port_control(ipc, nr, regs->di, regs->si, regs->r10, regs->dx);
	case MACH_TRAP_PORT_UNGUARD:
		return macho_port_control(ipc, nr, regs->di, regs->si, 0, regs->dx);
	case MACH_TRAP_PORT_GET_ATTRIBUTES:
		return macho_port_get_attributes_trap(ipc, regs);
	case MACH_TRAP_PORT_TYPE:
		return macho_port_type(ipc, regs->di, regs->si, (u32 __user *)regs->dx);
	case MACH_TRAP_TASK_NAME_FOR_PID:
		return macho_task_name_for_pid(ipc, regs->di, (pid_t)regs->si,
					      (u32 __user *)regs->dx);
	case MACH_TRAP_TASK_FOR_PID:
		return macho_task_for_pid(ipc, regs->di, (pid_t)regs->si,
					 (u32 __user *)regs->dx);
	case MACH_TRAP_PID_FOR_TASK:
		return macho_pid_for_task(ipc, regs->di, (pid_t __user *)regs->si);
	case MACH_TRAP_PORT_NOTIFICATION:
		return macho_request_notification(ipc, regs);
	case MACH_TRAP_PORT_MOVE_MEMBER:
	case MACH_TRAP_PORT_INSERT_MEMBER:
	case MACH_TRAP_PORT_EXTRACT_MEMBER:
		return macho_port_membership(ipc, nr, regs->di, regs->si, regs->dx);
	case MACH_TRAP_REPLY_PORT:
	case MACH_TRAP_SPECIAL_REPLY_PORT:
		name = macho_port_create(ipc, true, 0, NULL, NULL, 0,
					 nr == MACH_TRAP_SPECIAL_REPLY_PORT ?
					 MACHO_ALLOC_SPECIAL_REPLY : MACHO_ALLOC_RECEIVE,
					 NULL, NULL);
		return name < 0 ? 0 : name;
	case MACH_TRAP_THREAD_SELF:
		return macho_thread_self(ipc);
	case MACH_TRAP_TASK_SELF:
	case MACH_TRAP_HOST_SELF:
		return macho_self_port(ipc, nr == MACH_TRAP_HOST_SELF);
	case MACH_TRAP_HOST_VOUCHER_CREATE:
		return macho_host_voucher_create(ipc, regs);
	case MACH_TRAP_MSG:
		return macho_msg_trap(ipc, regs);
	case MACH_TRAP_MSG2:
		return macho_msg2_trap(ipc, regs);
	case MACH_TRAP_BOOTSTRAP_CLAIM:
		return macho_bootstrap_claim(ipc, regs->di);
	case MACH_TRAP_TIMER_CREATE:
		return macho_timer_create(ipc);
	case MACH_TRAP_TIMER_DESTROY:
	case MACH_TRAP_TIMER_ARM:
	case MACH_TRAP_TIMER_CANCEL:
		return macho_timer_control(ipc, regs->di, nr, regs->si);
	case MACH_TRAP_TIMER_ARM_LEEWAY:
		/*
		 * flags precede the deadline in this four-argument ABI. Deliver
		 * at the deadline without optional coalescing. The commpage has
		 * no continuous sleep offset, so both clock variants use raw ns.
		 */
		return macho_timer_control(ipc, regs->di, MACH_TRAP_TIMER_ARM, regs->dx);
	case MACH_TRAP_SEMAPHORE_SIGNAL:
		return macho_semaphore_signal_trap(ipc, regs->di, false, false, 0);
	case MACH_TRAP_SEMAPHORE_SIGNAL_ALL:
		return macho_semaphore_signal_trap(ipc, regs->di, true, false, 0);
	case MACH_TRAP_SEMAPHORE_SIGNAL_THREAD:
		return macho_semaphore_signal_trap(ipc, regs->di, false, true, regs->si);
	case MACH_TRAP_SEMAPHORE_WAIT:
		return macho_semaphore_wait_signal_op(ipc, regs->di, false, 0, KTIME_MAX);
	case MACH_TRAP_SEMAPHORE_WAIT_SIGNAL:
		return macho_semaphore_wait_signal_op(ipc, regs->di, true, regs->si, KTIME_MAX);
	case MACH_TRAP_SEMAPHORE_TIMEDWAIT:
		if ((u32)regs->dx >= NSEC_PER_SEC)
			return KERN_INVALID_VALUE;
		return macho_semaphore_wait_signal_op(ipc, regs->di, false, 0,
						      ktime_set((u32)regs->si, (u32)regs->dx));
	case MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL:
		if ((u32)regs->r10 >= NSEC_PER_SEC)
			return KERN_INVALID_VALUE;
		return macho_semaphore_wait_signal_op(ipc, regs->di, true, regs->si,
						      ktime_set((u32)regs->dx, (u32)regs->r10));
	default:
		return macho_port_control(ipc, nr, regs->di, regs->si,
					  regs->dx, regs->r10);
	}
}
