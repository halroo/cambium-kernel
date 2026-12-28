// SPDX-License-Identifier: GPL-2.0-only OR MIT

#include <linux/darwin_state.h>
#include <linux/hash.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/macho_ipc.h>
#include <linux/macho_psynch.h>
#include <linux/processor.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/stat.h>
#include <linux/sched/task.h>
#include <linux/sched/wake_q.h>
#include <linux/spinlock.h>
#include <linux/syscalls.h>
#include <linux/time_namespace.h>

#include "futex.h"
#include "proc_internal.h"

#define DARWIN_PSYNCH_PROTOCOL_MASK	0x00000003U
#define DARWIN_PSYNCH_TYPE_MASK		0x0000000cU
#define DARWIN_PSYNCH_PSHARED		0x00000010U
#define DARWIN_PSYNCH_PRIVATE		0x00000020U
#define DARWIN_PSYNCH_POLICY_FAIRSHARE	0x00000040U
#define DARWIN_PSYNCH_POLICY_FIRSTFIT	0x00000080U
#define DARWIN_PSYNCH_POLICY_MASK	0x000001c0U
#define DARWIN_PSYNCH_FIRSTFIT_PRIVATE	0x000020a0U
#define DARWIN_PSYNCH_MISALIGNED	0x00000800U
#define DARWIN_PSYNCH_NOTIFY		0x00001000U
#define DARWIN_PSYNCH_RECURSION_MASK	0xffff0000U
#define DARWIN_PSYNCH_COUNT_MASK	0xffffff00U
#define DARWIN_PSYNCH_LOCK_MASK		0x00000003U
#define DARWIN_PSYNCH_EXCLUSIVE		0x02U
#define DARWIN_PSYNCH_KERNEL		0x01U
#define DARWIN_PSYNCH_SEQ_OFFSET	32
#define DARWIN_PSYNCH_MUTEX_SIZE	64
#define DARWIN_PSYNCH_MUTEX		0x00002000U
#define DARWIN_PSYNCH_CV_SEQ_OFFSET	24
#define DARWIN_PSYNCH_CV_SIZE		40
#define DARWIN_PSYNCH_CV_INC		0x100U
#define DARWIN_PSYNCH_CV_NSEC_MASK	0x3fffffffU

static bool macho_psynch_reached(u32 completed, u32 ticket)
{
	return (s32)((completed & DARWIN_PSYNCH_COUNT_MASK) - ticket) >= 0;
}

static u32 macho_psynch_bitset(u32 ticket)
{
	return BIT((ticket >> 8) & 31);
}

long macho_psynch_mutex(void __user *mutex, u32 mgen, u32 ugen, u64 owner,
		       u32 options, bool drop)
{
	const u32 allowed = DARWIN_PSYNCH_MUTEX | DARWIN_PSYNCH_PROTOCOL_MASK |
			    DARWIN_PSYNCH_TYPE_MASK | DARWIN_PSYNCH_PSHARED |
			    DARWIN_PSYNCH_PRIVATE | DARWIN_PSYNCH_POLICY_MASK |
			    DARWIN_PSYNCH_MISALIGNED | DARWIN_PSYNCH_RECURSION_MASK |
			    (drop ? DARWIN_PSYNCH_NOTIFY : 0);
	u32 pshared = options & (DARWIN_PSYNCH_PSHARED | DARWIN_PSYNCH_PRIVATE);
	u32 policy = options & DARWIN_PSYNCH_POLICY_MASK;
	bool fairshare = policy == DARWIN_PSYNCH_POLICY_FAIRSHARE;
	u32 futex_flags = FLAGS_SIZE_32 |
			  (pshared == DARWIN_PSYNCH_PSHARED ? FLAGS_SHARED : 0);
	u32 generation = mgen & DARWIN_PSYNCH_COUNT_MASK;
	u32 lock_bits = mgen & ~DARWIN_PSYNCH_COUNT_MASK;
	u32 target = fairshare ?
		     ((generation - 0x100U) & DARWIN_PSYNCH_COUNT_MASK) :
		     generation;
	u32 __user *unlock;
	u32 observed;
	int result;

	if (!(options & DARWIN_PSYNCH_MUTEX) ||
	    (pshared != DARWIN_PSYNCH_PRIVATE && pshared != DARWIN_PSYNCH_PSHARED) ||
	    (policy != DARWIN_PSYNCH_POLICY_FIRSTFIT && !fairshare) ||
	    (options & ~allowed))
		return -EOPNOTSUPP;
	if ((ugen & ~DARWIN_PSYNCH_COUNT_MASK) ||
	    (lock_bits & ~DARWIN_PSYNCH_LOCK_MASK))
		return -EINVAL;
	if (!drop && !(lock_bits & DARWIN_PSYNCH_EXCLUSIVE))
		return -EINVAL;
	if (drop && !fairshare && (lock_bits & DARWIN_PSYNCH_EXCLUSIVE))
		return -EINVAL;
	if (!access_ok(mutex, DARWIN_PSYNCH_MUTEX_SIZE))
		return -EFAULT;

	/* The user sequence pair remains naturally aligned in packed objects. */
	unlock = (u32 __user *)ALIGN((unsigned long)mutex + DARWIN_PSYNCH_SEQ_OFFSET, 8) + 1;
	if (drop) {
		if ((!fairshare && owner) || !(options & DARWIN_PSYNCH_NOTIFY) ||
		    !macho_psynch_reached(generation, ugen))
			return -EINVAL;
		if (get_user(observed, unlock))
			return -EFAULT;
		if (!macho_psynch_reached(observed, ugen))
			return -EINVAL;
		macho_sched_note_interactive_sync(current, NULL);
		result = futex_wake(unlock, futex_flags, NULL, INT_MAX,
				    macho_psynch_bitset(ugen));
		return min(result, 0);
	}
	if (macho_psynch_reached(ugen, generation))
		return -EINVAL;

	/*
	 * The unlocker's userspace CAS advances U before notifying the kernel.
	 * In FIRSTFIT, a waiter wakes once U reaches its own M ticket; in
	 * FAIRSHARE (FIFO), the holder consumed an M ticket on entry, so each
	 * waiter wakes once U reaches its predecessor ticket (M - 0x100).
	 */
	for (;;) {
		if (get_user(observed, unlock))
			return -EFAULT;
		if (macho_psynch_reached(observed, target))
			return mgen | DARWIN_PSYNCH_KERNEL;
		result = futex_wait(unlock, futex_flags, observed, NULL,
				    macho_psynch_bitset(target));
		if (result && result != -EAGAIN)
			return result;
	}
}

/* libpthread's aligned L/S pair occupies the other two sequence words. */
static u32 __user *macho_psynch_cv_unlock(void __user *cv)
{
	unsigned long seq = (unsigned long)cv + DARWIN_PSYNCH_CV_SEQ_OFFSET;

	return (u32 __user *)(IS_ALIGNED(seq, 8) ? seq + 8 : seq);
}

#define DARWIN_CV_CLEARED	1L
#define DARWIN_CV_PREPOST	2L
#define MACHO_CV_PREPOST_LIMIT	256
#define MACHO_CV_HASH_BITS	8
#define MACHO_CV_BUCKETS	(1U << MACHO_CV_HASH_BITS)

struct macho_cv_waiter {
	struct hlist_node node;
	struct mm_struct *mm;
	void __user *cv;
	struct task_struct *task;
	u32 ticket;
	bool woken;
};

enum macho_cv_grant_kind {
	MACHO_CV_SIGNAL,
	MACHO_CV_BROADCAST,
	MACHO_CV_TARGET_BROADCAST,
};

struct macho_cv_grant {
	struct hlist_node node;
	struct mm_struct *mm;
	void __user *cv;
	u32 limit, count;
	union {
		u32 published;	/* U required to claim a single signal */
		u32 completed;	/* lower bound on S for a broadcast */
	};
	enum macho_cv_grant_kind kind;
};

struct macho_cv_bucket {
	spinlock_t lock;
	struct hlist_head waiters;
	struct hlist_head grants;
} ____cacheline_aligned_in_smp;

static struct macho_cv_bucket macho_cv_buckets[MACHO_CV_BUCKETS];

static int __init macho_cv_init(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(macho_cv_buckets); i++) {
		spin_lock_init(&macho_cv_buckets[i].lock);
		INIT_HLIST_HEAD(&macho_cv_buckets[i].waiters);
		INIT_HLIST_HEAD(&macho_cv_buckets[i].grants);
	}
	return 0;
}
core_initcall(macho_cv_init);

static struct macho_cv_bucket *macho_cv_bucket(struct mm_struct *mm, void __user *cv)
{
	unsigned long key = (unsigned long)mm ^ ((unsigned long)cv >> 2);

	return &macho_cv_buckets[hash_long(key, MACHO_CV_HASH_BITS)];
}

static bool macho_cv_is_waiter(const struct macho_cv_waiter *waiter, void __user *cv, u32 limit)
{
	return waiter->mm == current->mm && waiter->cv == cv && !waiter->woken &&
	       macho_psynch_reached(limit, waiter->ticket);
}

static bool macho_cv_is_grant(const struct macho_cv_grant *grant, void __user *cv)
{
	return grant->mm == current->mm && grant->cv == cv;
}

static void macho_cv_drop_grant(struct macho_cv_grant *grant)
{
	struct darwin_mm *dmm = darwin_mm(grant->mm);

	hlist_del(&grant->node);
	if (dmm)
		atomic_dec(&dmm->cv_preposts);
	kfree(grant);
}

/* Caller holds a task reference before allowing the waiter to return. */
static void macho_cv_detach(struct macho_cv_waiter *waiter)
{
	hlist_del_init(&waiter->node);
	/* After observing this store the waiter may release its stack. */
	smp_store_release(&waiter->woken, true);
}

static struct task_struct *macho_cv_detach_sync(struct macho_cv_waiter *waiter)
{
	struct task_struct *task = get_task_struct(waiter->task);

	macho_cv_detach(waiter);
	return task;
}

static void macho_cv_wake(struct macho_cv_waiter *waiter, struct wake_q_head *wake_q)
{
	wake_q_add_safe(wake_q, macho_cv_detach_sync(waiter));
}

static long macho_cv_post(struct macho_cv_bucket *bucket, void __user *cv,
			  u32 limit, u32 sequence, unsigned int count,
			  enum macho_cv_grant_kind kind, struct macho_cv_grant **spare)
{
	struct mm_struct *mm = current->mm;
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_cv_grant *grant;

	hlist_for_each_entry(grant, &bucket->grants, node) {
		if (!macho_cv_is_grant(grant, cv))
			continue;
		if (grant->kind != MACHO_CV_SIGNAL && macho_psynch_reached(grant->limit, limit))
			return DARWIN_CV_PREPOST;
		if (kind == MACHO_CV_SIGNAL && grant->kind == MACHO_CV_SIGNAL &&
		    grant->published == sequence)
			return DARWIN_CV_PREPOST;
	}

	if (!*spare)
		return -EAGAIN;
	if (!dmm || !atomic_add_unless(&dmm->cv_preposts, 1, MACHO_CV_PREPOST_LIMIT))
		return -ENOSPC;

	grant = *spare;
	*spare = NULL;
	grant->mm = mm;
	grant->cv = cv;
	grant->limit = limit;
	if (kind == MACHO_CV_SIGNAL)
		grant->published = sequence;
	else
		grant->completed = sequence;
	grant->count = count;
	grant->kind = kind;
	hlist_add_head(&grant->node, &bucket->grants);
	return DARWIN_CV_PREPOST;
}

static struct macho_cv_grant *macho_cv_find_grant(struct macho_cv_bucket *bucket,
						  void __user *cv, u32 ticket,
						  u32 published)
{
	struct macho_cv_grant *grant, *selected = NULL;

	hlist_for_each_entry(grant, &bucket->grants, node) {
		if (!macho_cv_is_grant(grant, cv) || !macho_psynch_reached(grant->limit, ticket))
			continue;
		if (grant->kind == MACHO_CV_SIGNAL &&
		    !macho_psynch_reached(published, grant->published))
			continue;
		if (grant->kind == MACHO_CV_BROADCAST &&
		    !macho_psynch_reached(published, grant->limit))
			continue;
		if (!selected || macho_psynch_reached(selected->limit, grant->limit))
			selected = grant;
	}
	return selected;
}

void macho_psynch_exit(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_cv_grant *grant;
	struct hlist_node *tmp;
	unsigned int i;

	if (!dmm || !dmm->macho)
		return;
	if (atomic_read(&dmm->cv_preposts) > 0) {
		for (i = 0; i < ARRAY_SIZE(macho_cv_buckets) &&
			    atomic_read(&dmm->cv_preposts) > 0; i++) {
			if (hlist_empty(&macho_cv_buckets[i].grants))
				continue;
			spin_lock(&macho_cv_buckets[i].lock);
			hlist_for_each_entry_safe(grant, tmp,
						  &macho_cv_buckets[i].grants, node)
				if (grant->mm == mm)
					macho_cv_drop_grant(grant);
			spin_unlock(&macho_cv_buckets[i].lock);
		}
	}
	macho_psynch_rw_exit(mm);
}

static int macho_cv_sleep(struct macho_cv_waiter *waiter, ktime_t expires)
{
	struct hrtimer_sleeper timer;
	u64 slack;
	int ret = 0;

	if (smp_load_acquire(&waiter->woken))
		return 0;

	if (macho_sched_can_adaptive_spin() &&
	    (!expires || ktime_before(ktime_get(), expires))) {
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
	if (!expires) {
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
	if (expires <= ktime_get()) {
		__set_current_state(TASK_RUNNING);
		return -ETIME;
	}

	slack = macho_sched_task_is_interactive(current) ?
		0 : current->timer_slack_ns;
	/* Arm the original deadline even if timer setup was preempted. */
	futex_setup_timer(&expires, &timer, 0, slack);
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

long macho_psynch_cvwait(void __user *cv, u64 lsgen, void __user *mutex,
			u64 mugen, u32 flags, const void __user *timeout)
{
	const u32 allowed = DARWIN_PSYNCH_PROTOCOL_MASK | DARWIN_PSYNCH_TYPE_MASK |
			    DARWIN_PSYNCH_PRIVATE | DARWIN_PSYNCH_POLICY_MASK |
			    DARWIN_PSYNCH_MISALIGNED | DARWIN_PSYNCH_NOTIFY |
			    DARWIN_PSYNCH_RECURSION_MASK;
	u32 policy = flags & DARWIN_PSYNCH_POLICY_MASK;
	u32 ticket = lower_32_bits(lsgen) & DARWIN_PSYNCH_COUNT_MASK;
	struct {
		s64 sec;
		u32 nsec;
		u32 pad;
	} ts;
	struct macho_cv_waiter waiter = {
		.mm = current->mm,
		.cv = cv,
		.task = current,
		.ticket = ticket,
	};
	struct macho_cv_bucket *bucket;
	struct macho_cv_grant *grant;
	ktime_t expires = 0;
	u32 __user *unlock;
	u32 observed;
	int ret;

	if ((flags & ~allowed) || !(flags & DARWIN_PSYNCH_PRIVATE) ||
	    (policy != DARWIN_PSYNCH_POLICY_FIRSTFIT &&
	     policy != DARWIN_PSYNCH_POLICY_FAIRSHARE))
		return -EOPNOTSUPP;
	if (macho_psynch_reached(upper_32_bits(lsgen), ticket) ||
	    !IS_ALIGNED((unsigned long)cv, sizeof(u32)) ||
	    (!!mutex != !!(flags & DARWIN_PSYNCH_NOTIFY)) || (!mutex && mugen))
		return -EINVAL;
	if (!access_ok(cv, DARWIN_PSYNCH_CV_SIZE) ||
	    copy_from_user(&ts, timeout, offsetof(typeof(ts), pad)))
		return -EFAULT;

	ts.nsec &= DARWIN_PSYNCH_CV_NSEC_MASK;
	if (ts.sec < 0 || ts.nsec >= NSEC_PER_SEC)
		return -EINVAL;
	if (ts.sec || ts.nsec) {
		struct timespec64 interval = { .tv_sec = ts.sec, .tv_nsec = ts.nsec };

		expires = ktime_add_safe(ktime_get(), timespec64_to_ktime(interval));
	}

	if (mutex) {
		ret = macho_psynch_mutex(mutex, lower_32_bits(mugen), upper_32_bits(mugen),
					 0, flags | DARWIN_PSYNCH_MUTEX, true);
		if (ret)
			return ret;
	}

	bucket = macho_cv_bucket(waiter.mm, cv);
	unlock = macho_psynch_cv_unlock(cv);
retry:
	if (get_user(observed, unlock))
		return -EFAULT;
	spin_lock(&bucket->lock);
	pagefault_disable();
	ret = __get_user(observed, unlock);
	pagefault_enable();
	if (unlikely(ret)) {
		spin_unlock(&bucket->lock);
		goto retry;
	}
	grant = macho_cv_find_grant(bucket, cv, ticket, observed);
	if (grant) {
		ret = DARWIN_PSYNCH_CV_INC;
		if (!--grant->count) {
			macho_cv_drop_grant(grant);
			ret |= DARWIN_CV_CLEARED;
		} else if (grant->kind != MACHO_CV_SIGNAL) {
			grant->completed += DARWIN_PSYNCH_CV_INC;
		}
		spin_unlock(&bucket->lock);
		return ret;
	}
	hlist_add_head(&waiter.node, &bucket->waiters);
	spin_unlock(&bucket->lock);

	ret = macho_cv_sleep(&waiter, expires);
	if (smp_load_acquire(&waiter.woken))
		return DARWIN_PSYNCH_CV_INC;

	spin_lock(&bucket->lock);
	/* A notification holding the lock before timeout cleanup wins. */
	if (waiter.woken) {
		ret = DARWIN_PSYNCH_CV_INC;
	} else {
		hlist_del_init(&waiter.node);
		ret = ret == -ETIME ? -ETIMEDOUT : -EINTR;
	}
	spin_unlock(&bucket->lock);
	return ret;
}

static long macho_cv_broadcast(void __user *cv, u32 target, u32 completed, u32 delta,
			       enum macho_cv_grant_kind kind)
{
	struct macho_cv_bucket *bucket;
	struct macho_cv_waiter *waiter;
	struct macho_cv_grant *grant, *spare = NULL;
	struct hlist_node *tmp;
	DEFINE_WAKE_Q(wake_q);
	u32 pending, capacity, woke;
	long ret = 0;

	bucket = macho_cv_bucket(current->mm, cv);
retry:
	capacity = (target - completed) / DARWIN_PSYNCH_CV_INC;
	pending = min(delta / DARWIN_PSYNCH_CV_INC, capacity);
	woke = 0;
	spin_lock(&bucket->lock);
	/*
	 * A previous broadcast may already have woken or granted tickets
	 * whose waiters have not published S yet. Carry its completion floor
	 * through a covering broadcast so a stale snapshot cannot grant them
	 * twice. A single signal, in contrast, only reserves one U ticket.
	 */
	hlist_for_each_entry(grant, &bucket->grants, node) {
		if (!macho_cv_is_grant(grant, cv) || !macho_psynch_reached(target, grant->limit))
			continue;
		if (grant->kind != MACHO_CV_SIGNAL) {
			u32 remaining = (target - grant->completed) / DARWIN_PSYNCH_CV_INC;

			capacity = min(capacity, remaining);
			pending = min(pending, capacity);
		}
		pending += min(grant->count, capacity - pending);
	}
	if (!spare && pending) {
		u32 est_woke = 0;

		hlist_for_each_entry(waiter, &bucket->waiters, node)
			if (macho_cv_is_waiter(waiter, cv, target))
				est_woke++;
		if (est_woke < pending) {
			spin_unlock(&bucket->lock);
			spare = kmalloc_obj(*spare, GFP_KERNEL_ACCOUNT);
			if (!spare)
				return -ENOMEM;
			goto retry;
		}
	}

	hlist_for_each_entry_safe(grant, tmp, &bucket->grants, node) {
		if (macho_cv_is_grant(grant, cv) && macho_psynch_reached(target, grant->limit))
			macho_cv_drop_grant(grant);
	}

	hlist_for_each_entry_safe(waiter, tmp, &bucket->waiters, node) {
		if (macho_cv_is_waiter(waiter, cv, target)) {
			macho_cv_wake(waiter, &wake_q);
			woke++;
		}
	}
	if (woke < pending) {
		/* Include this wake batch even before userspace accounts for it. */
		u32 settled = target - (capacity - woke) * DARWIN_PSYNCH_CV_INC;

		ret = macho_cv_post(bucket, cv, target, settled, pending - woke, kind, &spare);
	}
	spin_unlock(&bucket->lock);
	if (woke) {
		macho_sched_note_interactive_sync(current, NULL);
		wake_up_q(&wake_q);
	}
	kfree(spare);
	return ret;
}

long macho_psynch_cvbroad(void __user *cv, u64 lsgen, u64 udgen, u32 flags)
{
	u32 target = lower_32_bits(lsgen) & DARWIN_PSYNCH_COUNT_MASK;
	u32 completed = upper_32_bits(lsgen) & DARWIN_PSYNCH_COUNT_MASK;
	u32 delta = lower_32_bits(udgen);
	u32 observed;

	if (flags)
		return -EOPNOTSUPP;
	if (!IS_ALIGNED((unsigned long)cv, sizeof(u32)) ||
	    (delta & ~DARWIN_PSYNCH_COUNT_MASK) || !macho_psynch_reached(target, completed))
		return -EINVAL;
	if (!access_ok(cv, DARWIN_PSYNCH_CV_SIZE) ||
	    get_user(observed, macho_psynch_cv_unlock(cv)))
		return -EFAULT;
	if (!macho_psynch_reached(observed, target))
		return -EINVAL;

	return macho_cv_broadcast(cv, target, completed, delta, MACHO_CV_BROADCAST);
}

static long macho_cv_signal_thread(void __user *cv, u32 issued, u32 completed,
				   u32 from, u32 thread)
{
	struct macho_cv_bucket *bucket = macho_cv_bucket(current->mm, cv);
	struct task_struct *task __free(put_task) = macho_thread_port_get(current->mm, thread);
	struct macho_cv_waiter *waiter;
	bool matched = false;

	if (!task)
		return -ESRCH;
	if (completed == issued)
		return 0;

	spin_lock(&bucket->lock);
	hlist_for_each_entry(waiter, &bucket->waiters, node) {
		if (waiter->task != task || !macho_cv_is_waiter(waiter, cv, issued))
			continue;
		if (macho_psynch_reached(waiter->ticket, from)) {
			macho_cv_detach(waiter);
			matched = true;
		}
		break;
	}
	spin_unlock(&bucket->lock);

	if (matched) {
		macho_sched_wake_task_sync(task);
		return 0;
	}

	/*
	 * As in libpthread's _ksyn_cvsignal_thread, a missing or out-of-range
	 * target converts the operation to a broadcast through L. A waiter
	 * may have issued its ticket but not entered cvwait yet. No U was
	 * published, so those tickets must be claimable independently of U.
	 */
	return macho_cv_broadcast(cv, issued, completed, issued - completed,
				  MACHO_CV_TARGET_BROADCAST);
}

long macho_psynch_cvsignal(void __user *cv, u64 lsgen, u32 ugen, u32 thread,
			  const u32 __user *user_flags)
{
	u32 completed = upper_32_bits(lsgen) & DARWIN_PSYNCH_COUNT_MASK;
	u32 issued = lower_32_bits(lsgen) & DARWIN_PSYNCH_COUNT_MASK;
	u32 target = (ugen & DARWIN_PSYNCH_COUNT_MASK) + DARWIN_PSYNCH_CV_INC;
	struct macho_cv_bucket *bucket;
	struct macho_cv_waiter *waiter, *best, *earlier;
	struct macho_cv_grant *spare = NULL;
	struct task_struct *sync_task = NULL;
	u32 flags, observed;
	long ret = 0;

	if (get_user(flags, user_flags))
		return -EFAULT;
	if (flags)
		return -EOPNOTSUPP;
	if (!IS_ALIGNED((unsigned long)cv, sizeof(u32)) ||
	    !macho_psynch_reached(issued, thread ? completed : target))
		return -EINVAL;
	if (!access_ok(cv, DARWIN_PSYNCH_CV_SIZE) ||
	    get_user(observed, macho_psynch_cv_unlock(cv)))
		return -EFAULT;
	if (thread)
		return macho_cv_signal_thread(cv, issued, completed, target, thread);
	if (!macho_psynch_reached(observed, target))
		return -EINVAL;

	/*
	 * S counts completions, including a younger waiter's timeout.
	 * Use the old U sequence to rank live waiters and skip departed
	 * tickets; success never follows from an advancing U alone.
	 */
	bucket = macho_cv_bucket(current->mm, cv);
retry:
	best = NULL;
	earlier = NULL;
	ret = 0;
	spin_lock(&bucket->lock);
	hlist_for_each_entry(waiter, &bucket->waiters, node) {
		if (!macho_cv_is_waiter(waiter, cv, issued))
			continue;
		if (macho_psynch_reached(waiter->ticket, target)) {
			if (!best || macho_psynch_reached(best->ticket, waiter->ticket))
				best = waiter;
		} else if (!earlier || macho_psynch_reached(earlier->ticket, waiter->ticket)) {
			earlier = waiter;
		}
	}
	if (best || earlier) {
		sync_task = macho_cv_detach_sync(best ?: earlier);
	} else if (completed != issued) {
		ret = macho_cv_post(bucket, cv, issued, target, 1, MACHO_CV_SIGNAL, &spare);
		if (ret == -EAGAIN) {
			spin_unlock(&bucket->lock);
			spare = kmalloc_obj(*spare, GFP_KERNEL_ACCOUNT);
			if (!spare)
				return -ENOMEM;
			goto retry;
		}
	}
	spin_unlock(&bucket->lock);
	if (sync_task) {
		macho_sched_wake_task_sync(sync_task);
		put_task_struct(sync_task);
	}
	kfree(spare);
	return ret;
}

long macho_psynch_cvclrprepost(void __user *cv, u32 limit, u32 flags)
{
	struct macho_cv_bucket *bucket = macho_cv_bucket(current->mm, cv);
	struct macho_cv_grant *grant;
	struct hlist_node *tmp;

	if (flags)
		return -EOPNOTSUPP;
	spin_lock(&bucket->lock);
	hlist_for_each_entry_safe(grant, tmp, &bucket->grants, node)
		if (macho_cv_is_grant(grant, cv) && macho_psynch_reached(limit, grant->limit))
			macho_cv_drop_grant(grant);
	spin_unlock(&bucket->lock);
	return 0;
}
