// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin 32/64-bit private and shared compare-and-wait and unfair-lock waits. */
#include <linux/darwin_state.h>
#include <linux/hash.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/jhash.h>
#include <linux/list.h>
#include <linux/macho_ipc.h>
#include <linux/macho_ulock.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/pid.h>
#include <linux/processor.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/stat.h>
#include <linux/sched/task.h>
#include <linux/sched/wake_q.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>

#include "proc_internal.h"

#define MACHO_ULOCK_OPCODE_MASK		0x000000ffU
#define MACHO_ULOCK_COMPARE		1U
#define MACHO_ULOCK_UNFAIR		2U
#define MACHO_ULOCK_COMPARE_SHARED	3U
#define MACHO_ULOCK_UNFAIR64_SHARED	4U
#define MACHO_ULOCK_COMPARE64		5U
#define MACHO_ULOCK_COMPARE64_SHARED	6U
#define MACHO_ULOCK_UNFAIR64_OWNER_MASK	(~0x3ULL)
#define MACHO_ULOCK_WAKE_ALL		0x00000100U
#define MACHO_ULOCK_WAKE_THREAD		0x00000200U
#define MACHO_ULOCK_ALLOW_NON_OWNER	0x00000400U
#define MACHO_ULOCK_WORKQ_CONTENTION	0x00010000U
#define MACHO_ULOCK_CANCEL_POINT	0x00020000U
#define MACHO_ULOCK_ADAPTIVE_SPIN	0x00040000U
#define MACHO_ULOCK_DEADLINE		0x02000000U
#define MACHO_ULOCK_HASH_BITS		10
#define MACHO_ULOCK_SPIN_NS		(12U * NSEC_PER_USEC)

enum macho_ulock_key_type {
	MACHO_ULK_PRIVATE = 1,
	MACHO_ULK_INODE,
	MACHO_ULK_PFN,
};

struct macho_ulock_key {
	u64 key1;
	u64 key2;
	u8 type;
};

struct macho_ulock {
	struct list_head node;
	struct list_head waiters;
	struct macho_ulock_key key;
	struct pid *owner;
	struct task_struct *boost_owner;
	u32 opcode, count;
	s8 boost_idx;
};

struct macho_ulock_waiter {
	struct list_head node;
	struct task_struct *task;
	int remaining;
	s8 boost_idx;
	bool woken;
};

struct macho_ulock_bucket {
	spinlock_t lock;
	struct list_head locks;
	struct macho_ulock *cached_lock;
} ____cacheline_aligned_in_smp;

static struct macho_ulock_bucket macho_ulocks[1 << MACHO_ULOCK_HASH_BITS];

static int __init macho_ulock_init(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(macho_ulocks); i++) {
		spin_lock_init(&macho_ulocks[i].lock);
		INIT_LIST_HEAD(&macho_ulocks[i].locks);
	}
	return 0;
}
core_initcall(macho_ulock_init);

static bool macho_ulock_opcode_decode(u32 opcode, size_t *lock_size,
				      bool *shared, bool *unfair)
{
	if (likely(opcode <= MACHO_ULOCK_UNFAIR)) {
		*lock_size = sizeof(u32);
		*shared = false;
		*unfair = opcode == MACHO_ULOCK_UNFAIR;
		return opcode != 0;
	}

	*lock_size = sizeof(u32);
	*shared = false;
	*unfair = false;

	switch (opcode) {
	case MACHO_ULOCK_COMPARE_SHARED:
		*shared = true;
		return true;
	case MACHO_ULOCK_UNFAIR64_SHARED:
		*lock_size = sizeof(u64);
		*shared = true;
		*unfair = true;
		return true;
	case MACHO_ULOCK_COMPARE64:
		*lock_size = sizeof(u64);
		return true;
	case MACHO_ULOCK_COMPARE64_SHARED:
		*lock_size = sizeof(u64);
		*shared = true;
		return true;
	default:
		return false;
	}
}

static int macho_ulock_get_shared_key(unsigned long address, size_t lock_size,
				      struct macho_ulock_key *key)
{
	struct folio *folio;
	struct address_space *mapping;
	struct page *page = NULL;
	unsigned long page_off;
	long pinned;

	if (!access_ok((const void __user *)address, lock_size))
		return -EFAULT;

	pinned = get_user_pages_fast(address & PAGE_MASK, 1, 0, &page);
	if (unlikely(pinned != 1)) {
		pinned = get_user_pages_unlocked(address & PAGE_MASK, 1, &page, 0);
		if (pinned != 1)
			return pinned < 0 ? (int)pinned : -EFAULT;
	}

	folio = page_folio(page);
	page_off = address & ~PAGE_MASK;
	mapping = READ_ONCE(folio->mapping);
	if (!folio_test_anon(folio) && mapping) {
		*key = (struct macho_ulock_key) {
			.key1 = (unsigned long)mapping,
			.key2 = (u64)folio_pos(folio) +
				(u64)folio_page_idx(folio, page) * PAGE_SIZE +
				page_off,
			.type = MACHO_ULK_INODE,
		};
	} else {
		*key = (struct macho_ulock_key) {
			.key1 = page_to_pfn(page),
			.key2 = page_off,
			.type = MACHO_ULK_PFN,
		};
	}
	put_page(page);
	return 0;
}

static int macho_ulock_get_key(struct mm_struct *mm,
			       unsigned long address,
			       size_t lock_size, bool shared,
			       struct macho_ulock_key *key)
{
	if (likely(!shared)) {
		key->key1 = (unsigned long)mm;
		key->key2 = address;
		key->type = MACHO_ULK_PRIVATE;
		return 0;
	}
	return macho_ulock_get_shared_key(address, lock_size, key);
}

static struct macho_ulock_bucket *
macho_ulock_bucket(const struct macho_ulock_key *key)
{
	u64 mix = likely(key->type == MACHO_ULK_PRIVATE) ?
		  (key->key1 + (key->key2 >> 2)) :
		  (key->key1 ^ (key->key2 >> 2) ^ ((u64)key->type << 56));

	return &macho_ulocks[hash_long(mix, MACHO_ULOCK_HASH_BITS)];
}

static bool macho_ulock_key_equal(const struct macho_ulock_key *a,
				  const struct macho_ulock_key *b)
{
	return a->key1 == b->key1 && a->key2 == b->key2 && a->type == b->type;
}

static struct macho_ulock *
macho_ulock_find(struct macho_ulock_bucket *bucket,
		 const struct macho_ulock_key *key)
{
	struct macho_ulock *lock;

	list_for_each_entry(lock, &bucket->locks, node) {
		if (macho_ulock_key_equal(&lock->key, key))
			return lock;
	}
	return NULL;
}

static int macho_ulock_read_nofault(const void __user *addr,
				    size_t lock_size, u64 *val)
{
	int ret;

	pagefault_disable();
	if (unlikely(lock_size == sizeof(u64))) {
		u64 v64 = 0;

		ret = __get_user(v64, (const u64 __user *)addr);
		*val = v64;
	} else {
		u32 v32 = 0;

		ret = __get_user(v32, (const u32 __user *)addr);
		*val = v32;
	}
	pagefault_enable();
	return ret;
}

static bool macho_ulock_value_matches(u32 opcode, u64 observed, u64 expected)
{
	if (opcode == MACHO_ULOCK_UNFAIR64_SHARED &&
	    (expected & MACHO_ULOCK_UNFAIR64_OWNER_MASK))
		return ((observed ^ expected) & MACHO_ULOCK_UNFAIR64_OWNER_MASK) == 0;
	return observed == expected;
}

static int macho_ulock_resolve_owner(struct mm_struct *mm, u32 value,
				     struct pid **owner_pid,
				     struct task_struct **owner_task)
{
	struct task_struct *task;
	struct pid *pid;
	u32 name = value | 3;

	*owner_pid = NULL;
	*owner_task = NULL;
	/* libpthread may encode an ownerless lock while TSD is unavailable. */
	if (name == U32_MAX)
		return 0;

	pid = macho_thread_find(mm, name);
	if (!pid)
		return -EOWNERDEAD;
	task = get_pid_task(pid, PIDTYPE_PID);
	if (!task || task == current) {
		if (task)
			put_task_struct(task);
		put_pid(pid);
		return -EOWNERDEAD;
	}
	*owner_pid = pid;
	*owner_task = task;
	return 0;
}

static bool macho_ulock_waiter_higher(const struct macho_ulock_waiter *a,
				      const struct macho_ulock_waiter *b)
{
	int pa = READ_ONCE(a->task->prio);
	int pb = READ_ONCE(b->task->prio);

	if (pa != pb)
		return pa < pb;
	return a->boost_idx > b->boost_idx;
}

static s8 macho_ulock_max_boost_idx(const struct macho_ulock *lock)
{
	const struct macho_ulock_waiter *w;
	s8 best = -1;

	list_for_each_entry(w, &lock->waiters, node) {
		if (w->boost_idx > best)
			best = w->boost_idx;
	}
	return best;
}

static void macho_ulock_update_owner_boost_locked(struct macho_ulock *lock,
						  struct task_struct *want_owner,
						  struct task_struct **sync_old,
						  struct task_struct **sync_new)
{
	struct darwin_task *dt;
	s8 want_idx = -1;

	if (lock->opcode == MACHO_ULOCK_UNFAIR && want_owner &&
	    !list_empty(&lock->waiters)) {
		dt = darwin_task(want_owner);
		if (dt)
			want_idx = macho_ulock_max_boost_idx(lock);
		if (want_idx < 0)
			want_owner = NULL;
	} else {
		want_owner = NULL;
	}

	if (lock->boost_owner == want_owner && lock->boost_idx == want_idx)
		return;

	if (lock->boost_owner) {
		dt = darwin_task(lock->boost_owner);
		if (dt && lock->boost_idx >= 0)
			atomic_dec(&dt->ulock_tier_counts[lock->boost_idx]);
		if (*sync_old)
			put_task_struct(lock->boost_owner);
		else
			*sync_old = lock->boost_owner;
		lock->boost_owner = NULL;
		lock->boost_idx = -1;
	}

	if (want_owner && want_idx >= 0) {
		dt = darwin_task(want_owner);
		if (dt) {
			atomic_inc(&dt->ulock_tier_counts[want_idx]);
			lock->boost_owner = get_task_struct(want_owner);
			lock->boost_idx = want_idx;
			if (!*sync_new)
				*sync_new = get_task_struct(want_owner);
		}
	}
}

static void macho_ulock_finish_owner_boost(struct task_struct *sync_old,
					   struct task_struct *sync_new)
{
	if (sync_old) {
		macho_sched_ulock_sync(sync_old);
		if (sync_new == sync_old) {
			put_task_struct(sync_new);
			sync_new = NULL;
		}
		put_task_struct(sync_old);
	}
	if (sync_new) {
		macho_sched_ulock_sync(sync_new);
		put_task_struct(sync_new);
	}
}

static void macho_ulock_enqueue(struct macho_ulock *lock,
				struct macho_ulock_waiter *waiter,
				bool unfair)
{
	struct macho_ulock_waiter *pos;

	if (unfair) {
		list_for_each_entry(pos, &lock->waiters, node) {
			if (macho_ulock_waiter_higher(waiter, pos)) {
				list_add_tail(&waiter->node, &pos->node);
				return;
			}
		}
	}
	list_add_tail(&waiter->node, &lock->waiters);
}

static void macho_ulock_release_lock(struct macho_ulock_bucket *bucket,
				     struct macho_ulock *lock,
				     struct pid **drop_owner,
				     struct task_struct **sync_old)
{
	struct task_struct *unused_new = NULL;

	macho_ulock_update_owner_boost_locked(lock, NULL, sync_old, &unused_new);
	list_del(&lock->node);
	*drop_owner = lock->owner;
	lock->owner = NULL;
	lock->key = (struct macho_ulock_key){};
	if (!bucket->cached_lock)
		bucket->cached_lock = lock;
	else
		kfree(lock);
}

static struct task_struct *
macho_ulock_detach_sync(struct macho_ulock_waiter *waiter, int remaining)
{
	struct task_struct *task = get_task_struct(waiter->task);

	list_del_init(&waiter->node);
	waiter->remaining = remaining;
	smp_store_release(&waiter->woken, true);
	return task;
}

static void macho_ulock_wake_one(struct macho_ulock_waiter *waiter,
				 int remaining, struct wake_q_head *wake_q)
{
	wake_q_add_safe(wake_q, macho_ulock_detach_sync(waiter, remaining));
}

static int macho_ulock_sleep(struct macho_ulock_waiter *waiter,
			     bool timed, ktime_t expires)
{
	struct hrtimer_sleeper timer;
	u64 slack;
	int ret = 0;

	if (smp_load_acquire(&waiter->woken))
		return 0;

	/*
	 * Spin briefly while TASK_RUNNING on an otherwise idle CPU so fast
	 * cross-core wakes complete without rq->lock, cpuidle entry, or
	 * per-wait hrtimer TSC-deadline MSR reprogramming.
	 */
	if (macho_sched_can_adaptive_spin() &&
	    (!timed || (expires && ktime_before(ktime_get(), expires)))) {
		unsigned int spins = MACHO_SYNC_SPIN_ITERS;

		do {
			cpu_relax();
			if (smp_load_acquire(&waiter->woken))
				return 0;
		} while (--spins && single_task_running() &&
			 !need_resched() && !signal_pending(current));
	}

	set_current_state(TASK_INTERRUPTIBLE);
	if (smp_load_acquire(&waiter->woken)) {
		__set_current_state(TASK_RUNNING);
		return 0;
	}
	if (!timed) {
		for (;;) {
			if (smp_load_acquire(&waiter->woken))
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
	if (!expires || expires <= ktime_get()) {
		__set_current_state(TASK_RUNNING);
		return -ETIME;
	}

	slack = macho_sched_task_is_interactive(current) ?
		0 : current->timer_slack_ns;
	hrtimer_setup_sleeper_on_stack(&timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
	hrtimer_set_expires_range_ns(&timer.timer, expires, slack);
	hrtimer_sleeper_start_expires(&timer, HRTIMER_MODE_ABS);
	for (;;) {
		if (smp_load_acquire(&waiter->woken)) {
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

long macho_ulock_wait(u32 operation, u32 __user *addr, u64 value, u64 timeout_ns)
{
	const u32 allowed = MACHO_ULOCK_OPCODE_MASK | MACHO_ULOCK_NO_ERRNO |
			    MACHO_ULOCK_CANCEL_POINT | MACHO_ULOCK_ADAPTIVE_SPIN |
			    MACHO_ULOCK_WORKQ_CONTENTION | MACHO_ULOCK_DEADLINE;
	u32 opcode = operation & MACHO_ULOCK_OPCODE_MASK;
	size_t lock_size;
	bool shared, unfair;
	bool private_unfair = opcode == MACHO_ULOCK_UNFAIR;
	bool timed = timeout_ns != 0;
	struct mm_struct *mm = current->mm;
	unsigned long address = (unsigned long)addr;
	struct macho_ulock_key key;
	struct macho_ulock_bucket *bucket;
	struct macho_ulock_waiter waiter = {
		.node = LIST_HEAD_INIT(waiter.node),
		.task = current,
		.boost_idx = -1,
	};
	struct macho_ulock *lock, *spare = NULL;
	struct pid *owner = NULL, *drop_owner = NULL;
	struct task_struct *owner_task = NULL;
	struct task_struct *sync_old = NULL, *sync_new = NULL;
	ktime_t expires = 0;
	u64 observed = 0;
	u32 resolved_word = 0;
	unsigned int fault_tries = 0;
	int result, owner_err = 0;
	bool owner_resolved = false;

	/*
	 * WORKQ_CONTENTION suppresses workqueue blocked-thread reporting. This
	 * wait path does not report blocked workers. Cancellation points are
	 * interruptible, without Darwin cancellation state.
	 */
	if (!macho_ulock_opcode_decode(opcode, &lock_size, &shared, &unfair) ||
	    (operation & ~allowed) || !address || !IS_ALIGNED(address, lock_size))
		return -EINVAL;
	if (!access_ok(addr, lock_size))
		return -EFAULT;
	if ((operation & MACHO_ULOCK_CANCEL_POINT) && macho_pthread_cancel_pending())
		return -EINTR;

	if (timed) {
		u64 duration_ns = timeout_ns;

		/* The Intel Mach timebase uses raw monotonic nanoseconds. */
		if (operation & MACHO_ULOCK_DEADLINE) {
			u64 now = ktime_get_raw_ns();

			duration_ns = duration_ns > now ? duration_ns - now : 0;
		}
		if (duration_ns)
			expires = ktime_add_safe(ktime_get(),
					ns_to_ktime(min_t(u64, duration_ns, KTIME_MAX - 1)));
	}

	result = macho_ulock_get_key(mm, address, lock_size, shared, &key);
	if (result)
		return result;
	if (unfair)
		waiter.boost_idx = macho_sched_ulock_waiter_idx(current);
	bucket = macho_ulock_bucket(&key);

	if (private_unfair && !upper_32_bits(value) &&
	    !macho_ulock_read_nofault(addr, sizeof(u32), &observed) &&
	    observed == value) {
		owner_err = macho_ulock_resolve_owner(mm, (u32)observed, &owner, &owner_task);
		resolved_word = (u32)observed;
		owner_resolved = true;

		if (!owner_err && (operation & MACHO_ULOCK_ADAPTIVE_SPIN) &&
		    owner_task && owner_task != current &&
		    task_curr(owner_task) && owner_on_cpu(owner_task)) {
			u64 spin_end = ktime_get_ns() + MACHO_ULOCK_SPIN_NS;
			unsigned int spin_iters = 0;
			u32 spin_obs;

			do {
				cpu_relax();
				if (signal_pending(current) || need_resched())
					break;
				if (get_user(spin_obs, addr))
					break;
				if (spin_obs != (u32)value) {
					if (list_empty_careful(&bucket->locks)) {
						put_task_struct(owner_task);
						put_pid(owner);
						return 0;
					}
					break;
				}
			} while (task_curr(owner_task) && owner_on_cpu(owner_task) &&
				 ((++spin_iters & 31U) || ktime_get_ns() < spin_end));
		}
	}

retry:
	spin_lock(&bucket->lock);
	lock = macho_ulock_find(bucket, &key);
	if (lock && lock->opcode != opcode) {
		result = -EDOM;
		goto out_unlock;
	}

	/*
	 * Compare and enqueue under the same lock used by wake. If the page
	 * was swapped out (e.g. to zram) or unpopulated, drop the bucket
	 * spinlock, fault the page in, refresh any shared key, and retry.
	 */
	result = macho_ulock_read_nofault(addr, lock_size, &observed);
	if (unlikely(result)) {
		spin_unlock(&bucket->lock);
		if (fault_tries++ < 4 &&
		    !fault_in_readable((const char __user *)addr, lock_size)) {
			if (shared) {
				result = macho_ulock_get_key(mm, address, lock_size,
							     true, &key);
				if (result)
					goto out_free;
				bucket = macho_ulock_bucket(&key);
			}
			goto retry;
		}
		result = -EFAULT;
		goto out_free;
	}
	if (!macho_ulock_value_matches(opcode, observed, value)) {
		result = lock ? lock->count : 0;
		goto out_unlock;
	}

	if (private_unfair) {
		if (!owner_resolved || resolved_word != (u32)observed) {
			spin_unlock(&bucket->lock);
			if (owner_task) {
				put_task_struct(owner_task);
				owner_task = NULL;
			}
			put_pid(owner);
			owner = NULL;
			owner_err = macho_ulock_resolve_owner(mm, (u32)observed, &owner,
							      &owner_task);
			resolved_word = (u32)observed;
			owner_resolved = true;
			goto retry;
		}
		if (owner_err) {
			result = owner_err;
			goto out_unlock;
		}
	}

	if (!lock) {
		if (bucket->cached_lock) {
			lock = bucket->cached_lock;
			bucket->cached_lock = NULL;
		} else if (spare) {
			lock = spare;
			spare = NULL;
		} else {
			spin_unlock(&bucket->lock);
			spare = kzalloc_obj(*spare, GFP_KERNEL_ACCOUNT);
			if (!spare) {
				result = -ENOMEM;
				goto out_free;
			}
			goto retry;
		}
		lock->key = key;
		lock->opcode = opcode;
		lock->owner = NULL;
		lock->boost_owner = NULL;
		lock->boost_idx = -1;
		lock->count = 0;
		INIT_LIST_HEAD(&lock->waiters);
		list_add(&lock->node, &bucket->locks);
	}

	drop_owner = lock->owner;
	lock->owner = owner;
	owner = NULL;
	macho_ulock_enqueue(lock, &waiter, unfair);
	lock->count++;
	if (private_unfair)
		macho_ulock_update_owner_boost_locked(lock, owner_task,
						      &sync_old, &sync_new);
	if (spare && !bucket->cached_lock) {
		bucket->cached_lock = spare;
		spare = NULL;
	}
	spin_unlock(&bucket->lock);
	macho_ulock_finish_owner_boost(sync_old, sync_new);
	sync_old = NULL;
	sync_new = NULL;
	if (owner_task) {
		put_task_struct(owner_task);
		owner_task = NULL;
	}
	put_pid(drop_owner);
	drop_owner = NULL;
	kfree(spare);

	result = macho_ulock_sleep(&waiter, timed, expires);
	if (smp_load_acquire(&waiter.woken))
		return waiter.remaining;

	spin_lock(&bucket->lock);
	/* A wake that obtained the lock first wins over timeout or interruption. */
	if (waiter.woken) {
		result = waiter.remaining;
	} else {
		list_del_init(&waiter.node);
		if (!--lock->count)
			macho_ulock_release_lock(bucket, lock, &drop_owner,
						 &sync_old);
		else if (private_unfair)
			macho_ulock_update_owner_boost_locked(lock,
				lock->boost_owner, &sync_old, &sync_new);
		result = result == -ETIME ? -ETIMEDOUT : -EINTR;
	}
	spin_unlock(&bucket->lock);
	macho_ulock_finish_owner_boost(sync_old, sync_new);
	put_pid(drop_owner);
	return result;

out_unlock:
	if (spare && !bucket->cached_lock) {
		bucket->cached_lock = spare;
		spare = NULL;
	}
	spin_unlock(&bucket->lock);
out_free:
	if (owner_task)
		put_task_struct(owner_task);
	put_pid(drop_owner);
	put_pid(owner);
	kfree(spare);
	return result;
}

long macho_ulock_wake(u32 operation, u32 __user *addr, u64 value)
{
	const u32 allowed = MACHO_ULOCK_OPCODE_MASK | MACHO_ULOCK_NO_ERRNO |
			    MACHO_ULOCK_WAKE_ALL | MACHO_ULOCK_WAKE_THREAD |
			    MACHO_ULOCK_ALLOW_NON_OWNER;
	u32 opcode = operation & MACHO_ULOCK_OPCODE_MASK;
	struct mm_struct *mm = current->mm;
	unsigned long address = (unsigned long)addr;
	size_t lock_size;
	bool shared, unfair;
	bool private_unfair = opcode == MACHO_ULOCK_UNFAIR;
	bool all = operation & MACHO_ULOCK_WAKE_ALL;
	struct macho_ulock_key key;
	struct macho_ulock_bucket *bucket;
	struct macho_ulock_waiter *waiter, *next, *best = NULL;
	struct macho_ulock *lock;
	struct pid *target = NULL, *new_owner = NULL;
	struct pid *drop_owner = NULL, *release_owner = NULL;
	struct task_struct *sync_task = NULL;
	struct task_struct *sync_old = NULL, *sync_new = NULL;
	DEFINE_WAKE_Q(wake_q);
	bool woke_all = false;
	int result;

	if (!address || !macho_ulock_opcode_decode(opcode, &lock_size, &shared, &unfair) ||
	    (lock_size == sizeof(u64) && !IS_ALIGNED(address, sizeof(u64))) ||
	    (operation & ~allowed) ||
	    (!unfair && (operation & MACHO_ULOCK_ALLOW_NON_OWNER)))
		return -EINVAL;
	if (operation & MACHO_ULOCK_WAKE_THREAD) {
		if (all || unfair)
			return -EINVAL;
		target = macho_thread_find(mm, (u32)value);
		if (!target || target == task_pid(current)) {
			put_pid(target);
			return -ESRCH;
		}
	}

	result = macho_ulock_get_key(mm, address, lock_size, shared, &key);
	if (result) {
		put_pid(target);
		return result == -EFAULT ? -EINVAL : result;
	}
	bucket = macho_ulock_bucket(&key);

	spin_lock(&bucket->lock);
	lock = macho_ulock_find(bucket, &key);
	if (!lock) {
		result = -ENOENT;
		goto unlock;
	}
	if (lock->opcode != opcode) {
		result = -EDOM;
		goto unlock;
	}
	result = 0;
	if (private_unfair && lock->owner != task_pid(current) &&
	    !(operation & MACHO_ULOCK_ALLOW_NON_OWNER))
		goto unlock;

	if (target) {
		result = -EALREADY;
		list_for_each_entry(waiter, &lock->waiters, node) {
			if (task_pid(waiter->task) == target) {
				best = waiter;
				result = 0;
				break;
			}
		}
		if (best) {
			lock->count--;
			sync_task = macho_ulock_detach_sync(best, lock->count);
		}
	} else if (all) {
		lock->count = 0;
		list_for_each_entry_safe(waiter, next, &lock->waiters, node) {
			macho_ulock_wake_one(waiter, 0, &wake_q);
			woke_all = true;
		}
	} else {
		list_for_each_entry(waiter, &lock->waiters, node) {
			if (!best) {
				best = waiter;
				if (!unfair)
					break;
			} else if (macho_ulock_waiter_higher(waiter, best)) {
				best = waiter;
			}
		}
		if (best) {
			lock->count--;
			if (private_unfair && lock->count)
				new_owner = get_task_pid(best->task, PIDTYPE_PID);
			sync_task = macho_ulock_detach_sync(best, lock->count);
		}
	}

	if (private_unfair) {
		drop_owner = lock->owner;
		lock->owner = new_owner;
		if (lock->count)
			macho_ulock_update_owner_boost_locked(lock, sync_task,
							      &sync_old,
							      &sync_new);
	}
	if (!lock->count)
		macho_ulock_release_lock(bucket, lock, &release_owner,
					 &sync_old);
unlock:
	spin_unlock(&bucket->lock);
	if (sync_new) {
		macho_sched_ulock_sync(sync_new);
		if (sync_old == sync_new) {
			put_task_struct(sync_old);
			sync_old = NULL;
		}
		put_task_struct(sync_new);
	}
	if (sync_task) {
		macho_sched_wake_task(sync_task, false);
		put_task_struct(sync_task);
	} else if (woke_all) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up_q(&wake_q);
	}
	if (sync_old) {
		macho_sched_ulock_sync(sync_old);
		put_task_struct(sync_old);
	}
	put_pid(drop_owner);
	put_pid(release_owner);
	put_pid(target);
	return result;
}
