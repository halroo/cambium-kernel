// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/cpumask.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/init.h>
#include <linux/ioprio.h>
#include <linux/jiffies.h>
#include <linux/log2.h>
#include <linux/macho_cred.h>
#include <linux/macho_fs.h>
#include <linux/macho_sched.h>
#include <linux/macho_pthread.h>
#include <linux/uaccess.h>
#include <linux/minmax.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/sched/rt.h>
#include <linux/sched/signal.h>
#include <linux/sched/stat.h>
#include <linux/spinlock.h>
#include <uapi/linux/sched/types.h>

#include "proc_internal.h"
#include "sched.h"

#define MACHO_QOS_UTILITY_PRIORITY	0x04ff
#define MACHO_QOS_UTILITY_PENALTY	5

#define MACHO_UCLAMP_USER_INTERACTIVE	896U
#define MACHO_UCLAMP_USER_INITIATED	512U
#define MACHO_UCLAMP_FOREGROUND_DEFAULT	384U

static const u8 macho_qos_penalties[] = { 15, 10, MACHO_QOS_UTILITY_PENALTY, 0, 0, 0 };

/*
 * An explicit override suppresses relative priority, but cannot put an
 * unclassified thread into QoS or change its requested class.
 */
static u16 macho_promoted_priority(const struct darwin_task *dt)
{
	u16 priority = READ_ONCE(dt->qos_priority);
	u8 tier = READ_ONCE(dt->pthread_override);
	u8 dispatch = READ_ONCE(dt->dispatch_override);

	/* A dispatch override only drops relative priority when it raises class. */
	if (dispatch > (priority >> 8))
		tier = max(tier, dispatch);
	if (!tier || !priority || READ_ONCE(dt->sched_policy) ||
	    READ_ONCE(dt->task_bg) != MACHO_BG_NONE)
		return priority;
	return max_t(u16, priority >> 8, tier) << 8 | 0xff;
}

static inline unsigned int macho_base_fair_penalty(const struct darwin_task *dt)
{
	unsigned int penalty = dt->qos_penalty;

	if (dt->task_bg)
		return max(penalty, 10U);
	if ((dt->pthread_override || dt->dispatch_override > (dt->qos_priority >> 8)) &&
	    !dt->sched_policy) {
		u16 classes = macho_promoted_priority(dt) >> 8;

		if (classes)
			penalty = min_t(unsigned int, penalty, macho_qos_penalties[__ffs(classes)]);
	}
	return penalty;
}

static inline unsigned int macho_effective_fair_penalty(const struct darwin_task *dt)
{
	unsigned int penalty = macho_base_fair_penalty(dt);
	u8 ulock_pen = READ_ONCE(dt->ulock_penalty);

	if (dt->watch_penalty && dt->task_bg != MACHO_BG_FIXED)
		penalty = min(penalty, (unsigned int)dt->watch_penalty - 1);
	if (dt->utility_clamp)
		penalty = max(penalty, (unsigned int)MACHO_QOS_UTILITY_PENALTY);
	if (ulock_pen)
		penalty = min(penalty, (unsigned int)ulock_pen - 1);
	return penalty;
}

bool macho_sched_task_is_interactive(const struct task_struct *p)
{
	const struct darwin_task *dt = darwin_task(p);
	u16 qos;

	if (!dt || READ_ONCE(dt->internal_thread) || READ_ONCE(dt->unixlib_thread))
		return false;
	if (READ_ONCE(dt->sched_policy) == MACHO_SCHED_TIME_CONSTRAINT ||
	    READ_ONCE(dt->watch_penalty) == 1 ||
	    READ_ONCE(dt->ulock_override) >= 0x10)
		return true;
	if (unlikely(READ_ONCE(dt->task_bg) != MACHO_BG_NONE ||
		     READ_ONCE(dt->darwin_bg_thread) ||
		     READ_ONCE(dt->utility_clamp)))
		return false;
	qos = macho_promoted_priority(dt);
	if ((qos >> 8) >= 0x10)
		return true;
	if ((qos >> 8) == 0x08)
		return READ_ONCE(dt->pthread_override) ||
		       (READ_ONCE(dt->qos_priority) >> 8) < 0x08 ||
		       READ_ONCE(dt->qos_penalty) <= 2;
	return qos == 0 &&
	       (READ_ONCE(dt->spawn_clone) || darwin_mm_is_macho(READ_ONCE(p->mm))) &&
	       READ_ONCE(dt->qos_penalty) == 0 &&
	       READ_ONCE(p->static_prio) <= NICE_TO_PRIO(0);
}

bool macho_sched_can_adaptive_spin(void)
{
	return num_online_cpus() > 1 &&
	       single_task_running() &&
	       !need_resched() &&
	       !signal_pending(current) &&
	       macho_sched_task_is_interactive(current);
}

void macho_sched_note_interactive_sync(const struct task_struct *waker,
				       const struct task_struct *wakee)
{
}

void macho_sched_wake_task(struct task_struct *p, bool sync)
{
	try_to_wake_up(p, TASK_NORMAL, sync ? WF_SYNC : 0);
}

void macho_sched_wake_task_sync(struct task_struct *p)
{
	macho_sched_wake_task(p, true);
}

void macho_sched_wake_interruptible(struct task_struct *task, bool sync)
{
	try_to_wake_up(task, TASK_INTERRUPTIBLE, sync ? WF_SYNC : 0);
}

static int __init macho_sched_pm_init(void)
{
	sched_uclamp_enable();
	return 0;
}
late_initcall(macho_sched_pm_init);

static unsigned int macho_sched_compute_uclamp_min(const struct task_struct *p,
						   const struct darwin_task *dt)
{
	u8 tier, ulock_tier;

	if (!dt || dt->internal_thread || dt->unixlib_thread)
		return 0;
	if (dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT)
		return MACHO_UCLAMP_USER_INTERACTIVE;
	ulock_tier = READ_ONCE(dt->ulock_override);
	if (ulock_tier >= 0x20)
		return MACHO_UCLAMP_USER_INTERACTIVE;
	if (dt->task_bg != MACHO_BG_NONE || dt->darwin_bg_thread ||
	    dt->utility_clamp)
		return ulock_tier >= 0x10 ? MACHO_UCLAMP_USER_INITIATED : 0;
	if (dt->watch_penalty == 1)
		return MACHO_UCLAMP_USER_INTERACTIVE;
	tier = max_t(u8, macho_promoted_priority(dt) >> 8, ulock_tier);
	switch (tier) {
	case 0x20:
		return MACHO_UCLAMP_USER_INTERACTIVE;
	case 0x10:
		return MACHO_UCLAMP_USER_INITIATED;
	case 0x08:
		return macho_effective_fair_penalty(dt) <= 2 ?
		       MACHO_UCLAMP_FOREGROUND_DEFAULT : 0;
	case 0x00:
		if ((dt->spawn_clone || darwin_mm_is_macho(p->mm)) &&
		    macho_effective_fair_penalty(dt) == 0 &&
		    p->static_prio <= NICE_TO_PRIO(0))
			return MACHO_UCLAMP_FOREGROUND_DEFAULT;
		return 0;
	default:
		return 0;
	}
}

static void macho_sched_sync_timer_slack(struct task_struct *p,
					 const struct darwin_task *dt)
{
	bool zero_slack;

	if (!dt)
		return;
	zero_slack = dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT ||
		     READ_ONCE(dt->ulock_override) >= 0x10 ||
		     (dt->task_bg == MACHO_BG_NONE && !dt->darwin_bg_thread &&
		      !dt->utility_clamp &&
		      ((macho_promoted_priority(dt) >> 8) >= 0x10 || dt->watch_penalty == 1));
	if (zero_slack) {
		if (READ_ONCE(p->timer_slack_ns) != 0)
			WRITE_ONCE(p->timer_slack_ns, 0);
	} else if (READ_ONCE(p->timer_slack_ns) == 0 &&
		   (dt->spawn_clone || darwin_mm_is_macho(p->mm))) {
		WRITE_ONCE(p->timer_slack_ns, READ_ONCE(p->default_timer_slack_ns));
	}
}

#ifdef CONFIG_UCLAMP_TASK
static bool macho_sched_uclamp_needs_update(const struct task_struct *p,
					    unsigned int util_min)
{
	const struct uclamp_se *uc_se = &p->uclamp_req[UCLAMP_MIN];

	return !uc_se->user_defined && uc_se->value != util_min;
}

static void macho_sched_apply_uclamp_locked(struct task_struct *p,
					    unsigned int util_min)
{
	struct uclamp_se *uc_se = &p->uclamp_req[UCLAMP_MIN];

	if (!uc_se->user_defined && uc_se->value != util_min)
		uclamp_se_set(uc_se, util_min, false);
}
#else
static inline bool macho_sched_uclamp_needs_update(const struct task_struct *p,
						   unsigned int util_min)
{
	return false;
}

static inline void macho_sched_apply_uclamp_locked(struct task_struct *p,
						   unsigned int util_min)
{
}
#endif

unsigned int __darwin_sched_effective_fair_penalty(const struct task_struct *p)
{
	const struct darwin_task *dt = darwin_task(p);

	return dt ? macho_effective_fair_penalty(dt) : 0;
}

bool __darwin_sched_preempt_time_constraint(const struct task_struct *p,
					    const struct task_struct *donor)
{
	const struct darwin_task *p_dt = darwin_task(p);

	if (!p_dt || READ_ONCE(p_dt->sched_policy) != MACHO_SCHED_TIME_CONSTRAINT)
		return false;
	return READ_ONCE(darwin_task_ro(donor)->sched_policy) !=
	       MACHO_SCHED_TIME_CONSTRAINT;
}

void __darwin_sched_switching_to_fair(struct task_struct *p)
{
	const struct darwin_task *dt = darwin_task(p);

	/* A native scheduler may have changed policy or nice while running it. */
	if (dt && dt->qos_penalty)
		set_load_weight(p, false);
}

void __darwin_sched_fork(struct task_struct *p)
{
	struct darwin_task *dt = darwin_task(p);
	bool update_weight;

	if (!dt)
		return;
	update_weight = dt->qos_penalty || dt->sched_policy;
	/* Watchport donations and explicit scheduling are local to the thread. */
	dt->watch_penalty = 0;
	dt->task_bg = MACHO_BG_NONE;
	dt->cpu_generation = 0;
	if (dt->sched_policy) {
		if (dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT &&
		    p->policy == SCHED_NORMAL) {
			p->static_prio = NICE_TO_PRIO(0);
			p->prio = p->normal_prio = p->static_prio;
			p->timer_slack_ns = p->default_timer_slack_ns;
		}
		dt->sched_policy = 0;
		dt->sched_importance = 0;
		dt->qos_penalty = 0;
	}
	if (update_weight)
		set_load_weight(p, false);
	macho_sched_apply_uclamp_locked(p, macho_sched_compute_uclamp_min(p, dt));
	macho_sched_sync_timer_slack(p, dt);
}

#ifdef CONFIG_BLOCK
int __darwin_ioprio_limit(const struct task_struct *task, int prio)
{
	const struct darwin_task *dt = darwin_task(task);
	int class = IOPRIO_PRIO_CLASS(prio);
	int limit;

	if (!dt)
		return prio;
	/* Linux BFQ levels 5 and 6 represent Darwin daemon tiers 1 and 2. */
	if (READ_ONCE(dt->task_bg))
		limit = IOPRIO_NORM + 2;
	else if (READ_ONCE(dt->utility_clamp))
		limit = IOPRIO_NORM + 1;
	else
		return prio;

	if (class != IOPRIO_CLASS_IDLE &&
	    (class != IOPRIO_CLASS_BE || IOPRIO_PRIO_LEVEL(prio) < limit))
		return IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, limit);
	return prio;
}

bool __darwin_task_is_bg_io(const struct task_struct *task)
{
	const struct darwin_task *dt = darwin_task(task);

	return unlikely(dt && READ_ONCE(dt->task_bg));
}
#endif

static bool macho_has_normal_fair_policy(struct task_struct *p)
{
	return p->policy == SCHED_NORMAL && p->sched_class == &fair_sched_class;
}

/* The caller owns the task's runqueue lock. Leave native priorities intact. */
static void sched_set_macho_penalties(struct task_struct *p,
				      struct darwin_task *dt,
				      u16 priority, u8 penalty, u8 watch, u8 override, u8 dispatch)
{
	bool penalty_changed = dt->qos_penalty != penalty ||
			       dt->watch_penalty != watch ||
			       dt->pthread_override != override ||
			       dt->dispatch_override != dispatch ||
			       ((override || dispatch) && dt->qos_priority != priority);

	if (dt->qos_priority != priority)
		WRITE_ONCE(dt->qos_priority, priority);

	if (!penalty_changed) {
		unsigned int util_min = macho_sched_compute_uclamp_min(p, dt);

		macho_sched_sync_timer_slack(p, dt);
		if (!macho_sched_uclamp_needs_update(p, util_min))
			return;
	}
	if (!macho_has_normal_fair_policy(p)) {
		WRITE_ONCE(dt->qos_penalty, penalty);
		WRITE_ONCE(dt->watch_penalty, watch);
		WRITE_ONCE(dt->pthread_override, override);
		WRITE_ONCE(dt->dispatch_override, dispatch);
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		macho_sched_sync_timer_slack(p, dt);
		/* A PI boost can take a normal task temporarily out of fair. */
		if (penalty_changed && p->policy == SCHED_NORMAL)
			set_load_weight(p, false);
		return;
	}
	scoped_guard(sched_change, p, DEQUEUE_SAVE) {
		WRITE_ONCE(dt->qos_penalty, penalty);
		WRITE_ONCE(dt->watch_penalty, watch);
		WRITE_ONCE(dt->pthread_override, override);
		WRITE_ONCE(dt->dispatch_override, dispatch);
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		if (penalty_changed)
			set_load_weight(p, true);
	}
	macho_sched_sync_timer_slack(p, dt);
}

int macho_sched_decode_qos(unsigned long priority, struct macho_qos *qos)
{
	unsigned long tiers = priority >> 8;
	int relative = (s8)priority + 1;
	unsigned int tier;

	if (relative < -15 || relative > 0 || !is_power_of_2(tiers) || tiers > 0x20)
		return -EINVAL;
	tier = __ffs(tiers);
	qos->bucket = tier + 1;
	qos->priority = priority;
	qos->penalty = macho_qos_penalties[tier] - relative;
	return 0;
}

static bool macho_qos_exceeds_utility(u16 priority)
{
	return !priority || (priority >> 8) > (MACHO_QOS_UTILITY_PRIORITY >> 8);
}

static u8 macho_requested_penalty(const struct darwin_task *dt, u16 priority,
				  unsigned int penalty)
{
	if (dt->utility_clamp && macho_qos_exceeds_utility(priority))
		return MACHO_QOS_UTILITY_PENALTY;
	return min_t(unsigned int, penalty, NICE_WIDTH - 1);
}

int macho_sched_set_task_qos(struct task_struct *p, const struct macho_qos *qos,
			     enum macho_qos_update update)
{
	struct darwin_task *dt = darwin_task_ensure(p);
	u8 dispatch;

	if (!dt)
		return -ENOMEM;
	guard(task_rq_lock)(p);
	/* Publish a new request and retire its predecessor's boost atomically.
	 * An immediate same-bucket kqueue rebind continues the old assignment.
	 */
	dispatch = dt->dispatch_override;
	if (update == MACHO_QOS_ASSIGN ||
	    (update == MACHO_QOS_REBIND &&
	     max_t(u8, dt->qos_priority >> 8, dispatch) != (qos->priority >> 8)))
		dispatch = 0;
	if (task_has_rt_policy(p) ||
	    dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT) {
		WRITE_ONCE(dt->qos_priority, qos->priority);
		WRITE_ONCE(dt->dispatch_override, dispatch);
		return 0;
	}
	if (!macho_has_normal_fair_policy(p))
		return -EOPNOTSUPP;

	WRITE_ONCE(dt->sched_policy, 0);
	dt->sched_importance = 0;
	sched_set_macho_penalties(p, dt, qos->priority,
				  macho_requested_penalty(dt, qos->priority, qos->penalty),
				  dt->watch_penalty, dt->pthread_override, dispatch);
	return 0;
}

/* A zero tier is RESET on the current worker. The same runqueue lock
 * serializes RESET, the optional drainer check, and worker reassignment.
 */
int macho_sched_dispatch_override(struct task_struct *p, u32 port, u8 tier,
				  const u32 __user *owner)
{
	struct darwin_task *dt = darwin_task(p);

	if (!dt)
		return -EPERM;
	guard(task_rq_lock)(p);
	if (tier && (READ_ONCE(p->mm) != current->mm || !READ_ONCE(dt->thread_port)))
		return -ESRCH;
	if (dt->worker_kind == MACHO_WORKER_NONE)
		return -EPERM;
	if (tier && owner && IS_ALIGNED((unsigned long)owner, sizeof(*owner))) {
		u32 word;
		int err;

		/* XNU skips a stale owner only on a successful atomic copyin. */
		pagefault_disable();
		err = get_user(word, owner);
		pagefault_enable();
		if (!err && (word | 3U) != port)
			return 0;
	}
	if (tier ? dt->dispatch_override >= tier : !dt->dispatch_override)
		return 0;
	sched_set_macho_penalties(p, dt, dt->qos_priority, dt->qos_penalty,
				  dt->watch_penalty, dt->pthread_override, tier);
	return 0;
}

void macho_sched_set_pthread_override(struct task_struct *p, struct mm_struct *mm, u8 tier)
{
	struct darwin_task *dt = darwin_task(p);

	if (!dt)
		return;
	guard(task_rq_lock)(p);
	if (READ_ONCE(p->mm) != mm || dt->pthread_override == tier)
		return;
	sched_set_macho_penalties(p, dt, dt->qos_priority, dt->qos_penalty,
				  dt->watch_penalty, tier, dt->dispatch_override);
}

void macho_sched_set_watch_qos(struct task_struct *p, const struct mm_struct *mm,
			       unsigned int penalty)
{
	struct darwin_task *dt = darwin_task(p);
	u8 watch = penalty == UINT_MAX ? 0 :
		   min_t(unsigned int, penalty, NICE_WIDTH - 1) + 1;

	if (!dt)
		return;
	guard(task_rq_lock)(p);
	/* A stale donation either fails this check or precedes the exec reset. */
	if (!mm || READ_ONCE(p->mm) != mm)
		return;
	sched_set_macho_penalties(p, dt, dt->qos_priority, dt->qos_penalty,
				  watch, dt->pthread_override, dt->dispatch_override);
}

bool macho_sched_task_background(const struct task_struct *task)
{
	return READ_ONCE(darwin_proc_ro(task->signal)->task_bg) != MACHO_BG_NONE;
}

static void macho_sched_set_thread_background(struct task_struct *p, u8 background)
{
	struct darwin_task *dt = darwin_task(p);

	if (!dt)
		return;
	guard(task_rq_lock)(p);
	if (task_has_rt_policy(p) ||
	    dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT)
		background = MACHO_BG_NONE;
	if (dt->task_bg == background)
		return;

	if (macho_has_normal_fair_policy(p)) {
		scoped_guard(sched_change, p, DEQUEUE_SAVE) {
			WRITE_ONCE(dt->task_bg, background);
			macho_sched_apply_uclamp_locked(p,
				macho_sched_compute_uclamp_min(p, dt));
			set_load_weight(p, true);
		}
	} else {
		WRITE_ONCE(dt->task_bg, background);
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		if (p->policy == SCHED_NORMAL)
			set_load_weight(p, false);
	}
	macho_sched_sync_timer_slack(p, dt);
}

void macho_sched_set_watch_assertions(struct task_struct *task,
				      struct mm_struct *mm, u32 count)
{
	u8 background = count ? MACHO_BG_NONE : MACHO_BG_ADAPTIVE;
	struct darwin_proc *dp;
	struct task_struct *thread;
	unsigned long flags;

	guard(rcu)();
	if (!lock_task_sighand(task, &flags))
		return;
	dp = darwin_proc(task->signal);
	if (dp && READ_ONCE(task->mm) == mm &&
	    READ_ONCE(darwin_mm_ro(mm)->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE &&
	    READ_ONCE(dp->task_bg) != background) {
		WRITE_ONCE(dp->task_bg, background);
		for_each_thread(task, thread)
			macho_sched_set_thread_background(thread, background);
	}
	unlock_task_sighand(task, &flags);
}

void macho_sched_fork_policy(struct task_struct *p, bool macho_fork, bool same_group)
{
	struct darwin_task *dt = darwin_task(p);
	struct darwin_mm *p_dmm = darwin_mm(p->mm);
	u8 cur_bg = READ_ONCE(darwin_proc_ro(current->signal)->task_bg);
	u8 background = MACHO_BG_NONE;
	bool renice = false;

	lockdep_assert_held_write(&tasklist_lock);
	/* The earlier scheduler fork may have copied nice before a BSD process update. */
	if ((macho_fork || same_group) && darwin_mm_is_macho(current->mm) &&
	    !current->sched_reset_on_fork && p->policy == SCHED_NORMAL) {
		int nice = task_nice(current->group_leader);

		if (nice != task_nice(p)) {
			p->static_prio = NICE_TO_PRIO(nice);
			p->prio = p->normal_prio = p->static_prio;
			renice = true;
		}
	}
	if (same_group) {
		background = cur_bg;
	} else if (macho_fork && p->mm != current->mm && p_dmm &&
		   READ_ONCE(p_dmm->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE) {
		/* An actual fork snapshots Adaptive as Interactive or Background. */
		if (cur_bg == MACHO_BG_NONE)
			p_dmm->process_type = MACHO_SPAWN_DAEMON_INTERACTIVE;
		else
			p_dmm->process_type = MACHO_SPAWN_DAEMON_BACKGROUND;
	}
	if (!same_group && macho_fork && p->mm != current->mm && p_dmm &&
	    READ_ONCE(p_dmm->process_type) == MACHO_SPAWN_DAEMON_BACKGROUND)
		background = MACHO_BG_FIXED;
	if (!same_group) {
		struct darwin_proc *p_dp = darwin_proc(p->signal);

		if (p_dp)
			WRITE_ONCE(p_dp->task_bg, background);
	}
	if (background && dt)
		dt->task_bg = background;
	if ((background && dt) || renice) {
		set_load_weight(p, false);
		init_entity_runnable_average(&p->se);
	}
	if (dt) {
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		macho_sched_sync_timer_slack(p, dt);
	}
}

int macho_sched_check_daemon_background(void)
{
	guard(task_rq_lock)(current);
	return IS_ENABLED(CONFIG_BLOCK) && macho_has_normal_fair_policy(current) ?
	       0 : -EOPNOTSUPP;
}

int macho_sched_set_qos(const struct macho_qos *qos)
{
	return macho_sched_set_task_qos(current, qos, MACHO_QOS_UPDATE);
}

void macho_sched_set_time_constraint(struct task_struct *p)
{
	struct darwin_task *dt = darwin_task_ensure(p);

	if (!dt)
		return;
	/*
	 * Keep guest time-constraint threads in fair scheduling at maximum
	 * weight so unbound user loops cannot starve kernel workers, dm-verity,
	 * or the SCHED_FIFO audio pump thread, nor leak RT across clone/fork.
	 */
	if (task_has_rt_policy(p))
		sched_set_normal(p, MIN_NICE);
	else
		set_user_nice(p, MIN_NICE);
	WRITE_ONCE(p->timer_slack_ns, 0);
	guard(task_rq_lock)(p);
	if (macho_has_normal_fair_policy(p)) {
		scoped_guard(sched_change, p, DEQUEUE_SAVE) {
			WRITE_ONCE(dt->sched_policy, MACHO_SCHED_TIME_CONSTRAINT);
			dt->sched_importance = 0;
			WRITE_ONCE(dt->qos_penalty, 0);
			WRITE_ONCE(dt->task_bg, MACHO_BG_NONE);
			macho_sched_apply_uclamp_locked(p,
				MACHO_UCLAMP_USER_INTERACTIVE);
			set_load_weight(p, true);
		}
	} else {
		WRITE_ONCE(dt->sched_policy, MACHO_SCHED_TIME_CONSTRAINT);
		dt->sched_importance = 0;
		WRITE_ONCE(dt->qos_penalty, 0);
		WRITE_ONCE(dt->task_bg, MACHO_BG_NONE);
		macho_sched_apply_uclamp_locked(p,
			MACHO_UCLAMP_USER_INTERACTIVE);
		if (p->policy == SCHED_NORMAL)
			set_load_weight(p, false);
	}
}

void macho_sched_set_timeshare(struct task_struct *p, s32 importance)
{
	struct darwin_task *dt = darwin_task_ensure(p);
	int nice = clamp_t(s64, -(s64)importance, -10, 10);
	struct macho_qos qos = {};
	u16 priority;
	u8 bg;

	if (!dt)
		return;
	if (task_has_rt_policy(p))
		sched_set_normal(p, nice);
	else
		set_user_nice(p, nice);
	WRITE_ONCE(p->timer_slack_ns, READ_ONCE(p->default_timer_slack_ns));
	guard(task_rq_lock)(p);
	WRITE_ONCE(dt->sched_policy, 0);
	dt->sched_importance = 0;
	bg = READ_ONCE(darwin_proc_ro(p->signal)->task_bg);
	priority = READ_ONCE(dt->qos_priority);
	if (priority)
		macho_sched_decode_qos(priority, &qos);
	if (macho_has_normal_fair_policy(p)) {
		scoped_guard(sched_change, p, DEQUEUE_SAVE) {
			WRITE_ONCE(dt->task_bg, bg);
			WRITE_ONCE(dt->qos_penalty,
				   macho_requested_penalty(dt, priority, qos.penalty));
			macho_sched_apply_uclamp_locked(p,
				macho_sched_compute_uclamp_min(p, dt));
			set_load_weight(p, true);
		}
	} else {
		WRITE_ONCE(dt->task_bg, bg);
		WRITE_ONCE(dt->qos_penalty,
			   macho_requested_penalty(dt, priority, qos.penalty));
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		if (p->policy == SCHED_NORMAL)
			set_load_weight(p, false);
	}
	macho_sched_sync_timer_slack(p, dt);
}

void macho_sched_set_precedence(struct task_struct *p, s32 importance)
{
	const struct darwin_task *dt = darwin_task(p);

	if (READ_ONCE(p->policy) == SCHED_NORMAL &&
	    (!dt || READ_ONCE(dt->sched_policy) != MACHO_SCHED_TIME_CONSTRAINT)) {
		set_user_nice(p, clamp_t(s64, -(s64)importance, -10, 10));
		if (dt) {
			guard(task_rq_lock)(p);
			unsigned int util_min = macho_sched_compute_uclamp_min(p, dt);

			if (macho_sched_uclamp_needs_update(p, util_min)) {
				if (macho_has_normal_fair_policy(p)) {
					scoped_guard(sched_change, p, DEQUEUE_SAVE)
						macho_sched_apply_uclamp_locked(p, util_min);
				} else {
					macho_sched_apply_uclamp_locked(p, util_min);
				}
			}
		}
	}
}

int macho_sched_start_qos(struct task_struct *p, const struct macho_qos *qos)
{
	struct darwin_task *dt = darwin_task_ensure(p);

	if (!dt)
		return -ENOMEM;
	/* copy_process() owns this unpublished TASK_NEW and its load state. */
	if (task_has_rt_policy(p)) {
		p->policy = SCHED_NORMAL;
		p->static_prio = NICE_TO_PRIO(0);
		p->rt_priority = 0;
		p->prio = p->normal_prio = p->static_prio;
		p->sched_class = &fair_sched_class;
	}
	if (!macho_has_normal_fair_policy(p))
		return -EOPNOTSUPP;

	dt->qos_priority = qos->priority;
	dt->qos_penalty = macho_requested_penalty(dt, qos->priority, qos->penalty);
	macho_sched_apply_uclamp_locked(p, macho_sched_compute_uclamp_min(p, dt));
	macho_sched_sync_timer_slack(p, dt);
	set_load_weight(p, false);
	init_entity_runnable_average(&p->se);
	return 0;
}

#define MACHO_SCHED_DEFAULT_PRIORITY	31
#define MACHO_SCHED_MAX_USER_PRIORITY	63
#define MACHO_SCHED_MAX_IMPORTANCE	127

/* thread_policy changes a live thread, unlike the unpublished TASK_NEW
 * case below. Fixed priority here is the Darwin user band, never Linux RT.
 */
int macho_sched_set_explicit(struct task_struct *p, u8 policy, u8 priority,
			     s32 *importance)
{
	struct darwin_task *dt = darwin_task(p);
	int delta = min_t(int, priority, MACHO_SCHED_MAX_USER_PRIORITY) -
		    MACHO_SCHED_DEFAULT_PRIORITY;
	u8 penalty;

	if (!dt)
		return -ESRCH;
	guard(task_rq_lock)(p);
	if (dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT ||
	    !macho_has_normal_fair_policy(p))
		return -EBUSY;
	/* Setting a legacy policy drops the requested QoS. Retain independent
	 * task clamps and any live donations. Do not change the process nice.
	 */
	WRITE_ONCE(dt->sched_policy, policy);
	dt->sched_importance = delta;
	penalty = max_t(int, -delta, macho_requested_penalty(dt, 0, 0));
	sched_set_macho_penalties(p, dt, 0, penalty, dt->watch_penalty,
				  dt->pthread_override, dt->dispatch_override);
	*importance = delta;
	return 0;
}

int macho_sched_start_explicit(struct task_struct *p, u8 policy, u16 priority)
{
	int importance = min_t(int, (int)priority - MACHO_SCHED_DEFAULT_PRIORITY,
			       MACHO_SCHED_MAX_IMPORTANCE);
	/*
	 * Darwin fixed priority runs below its realtime band. Keep the host
	 * thread in its inherited fair policy and nice level. Lower guest
	 * priorities can reduce that share using the existing fair penalty.
	 */
	struct macho_qos qos = { .penalty = max(-importance, 0) };
	struct darwin_task *dt;
	int err = macho_sched_start_qos(p, &qos);

	if (err)
		return err;
	dt = darwin_task(p);
	dt->sched_policy = policy;
	dt->sched_importance = importance;
	return 0;
}

static u16 macho_clamp_qos_priority(const struct darwin_task *dt, u16 priority)
{
	if (READ_ONCE(dt->utility_clamp) && macho_qos_exceeds_utility(priority))
		return MACHO_QOS_UTILITY_PRIORITY;
	return priority;
}

u16 macho_sched_current_priority(void)
{
	const struct darwin_task *dt = darwin_task_ro(current);

	/* MACH_SEND_PROPAGATE_QOS carries the request, including its relative priority. */
	return macho_clamp_qos_priority(dt, READ_ONCE(dt->qos_priority)) ?: 0x08ff;
}

/*
 * Darwin QoS names a priority range. Linux takes its scheduling effect
 * from fair weights, with the watch boost stored as a separate penalty.
 */
int macho_sched_thread_info(struct task_struct *p, s32 *usage, s32 *base,
			    s32 *effective, s32 *policy)
{
	static const u8 qos_max[] = { 4, 4, 20, 31, 37, 46 };
	static const u8 qos_min[] = { 0, 0, 4, 20, 31, 37 };
	const struct darwin_task *dt = darwin_task_ro(p);
	int priority, promoted;
	u16 qos;

	guard(task_rq_lock)(p);
	if (task_has_rt_policy(p) ||
	    dt->sched_policy == MACHO_SCHED_TIME_CONSTRAINT) {
		*usage = min_t(unsigned long, p->se.avg.util_avg, SCHED_CAPACITY_SCALE) *
			 1000 / SCHED_CAPACITY_SCALE;
		*base = 96;
		*effective = 96;
		*policy = MACHO_SCHED_ROUND_ROBIN;
		return 0;
	}
	if (!macho_has_normal_fair_policy(p))
		return -EOPNOTSUPP;

	*policy = MACHO_SCHED_TIMESHARE;
	qos = macho_clamp_qos_priority(dt, macho_promoted_priority(dt));
	if (dt->sched_policy) {
		int limit = dt->utility_clamp ? 20 : MACHO_SCHED_MAX_USER_PRIORITY;

		if (dt->sched_policy != MACHO_SCHED_TIMESHARE)
			*policy = MACHO_SCHED_ROUND_ROBIN;
		priority = MACHO_SCHED_DEFAULT_PRIORITY - task_nice(p) +
			   dt->sched_importance;
		priority = clamp(priority, 0, limit);
	} else if (qos) {
		unsigned int tier = __ffs(qos >> 8);
		int relative = -(s8)qos - 1;

		priority = qos_max[tier] - (qos_max[tier] - qos_min[tier]) *
			   relative / 16;
	} else {
		priority = clamp(31 - task_nice(p), 0, 63);
	}
	if (dt->task_bg)
		priority = min(priority, 4);
	/* A pthread override changes QoS class, not the watchport priority delta. */
	promoted = (int)macho_base_fair_penalty(dt) - (int)macho_effective_fair_penalty(dt);

	*usage = min_t(unsigned long, p->se.avg.util_avg, SCHED_CAPACITY_SCALE) *
		 1000 / SCHED_CAPACITY_SCALE;
	*base = priority;
	*effective = min(priority + promoted, 63);
	return 0;
}

int macho_sched_check_fair(void)
{
	guard(task_rq_lock)(current);
	return macho_has_normal_fair_policy(current) ? 0 : -EOPNOTSUPP;
}

void macho_sched_exec_reset(void)
{
	struct task_struct *p = current;
	const struct darwin_mm *dmm = darwin_mm(p->mm);
	struct darwin_task *dt = dmm ? darwin_task_ensure(p) : darwin_task(p);
	struct darwin_proc *dp = dmm ? darwin_proc_ensure(p->signal) :
				       darwin_proc(p->signal);
	u16 type = dmm ? dmm->process_type : 0;
	u16 priority = 0;
	u8 background = MACHO_BG_NONE;

	if (!dt && !dp)
		return;
	if (type == MACHO_SPAWN_DAEMON_ADAPTIVE)
		background = MACHO_BG_ADAPTIVE;
	else if (type == MACHO_SPAWN_DAEMON_BACKGROUND ||
		 (dp && READ_ONCE(dp->darwin_bg_proc)))
		background = MACHO_BG_FIXED;

	if (dt) {
		WRITE_ONCE(dt->darwin_bg_thread, false);
		WRITE_ONCE(dt->thread_disk_iopol, 0);
		WRITE_ONCE(dt->thread_dataless_iopol, 0);
		WRITE_ONCE(dt->thread_vfs_iopol, 0);
	}

	if (task_has_rt_policy(p)) {
		sched_set_normal(p, 0);
	} else if (dt && READ_ONCE(dt->sched_policy) == MACHO_SCHED_TIME_CONSTRAINT) {
		set_user_nice(p, 0);
		WRITE_ONCE(p->timer_slack_ns, READ_ONCE(p->default_timer_slack_ns));
	}

	scoped_guard(spinlock_irq, &p->sighand->siglock) {
		if (dp)
			WRITE_ONCE(dp->task_bg, background);
		if (!dt)
			return;
		macho_sched_set_thread_background(p, background);
		scoped_guard(task_rq_lock, p) {
			struct macho_qos qos = {};

			WRITE_ONCE(dt->utility_clamp, dmm && dmm->utility_clamp);
			/* Compute main thread QoS from XNU task_compute_main_thread_qos(). */
			if (macho_has_normal_fair_policy(p)) {
				switch (type) {
				case MACHO_SPAWN_APP_DEFAULT:
					priority = 0x20ff;
					break;
				case MACHO_SPAWN_APP_NONUI:
				case MACHO_SPAWN_DAEMON_STANDARD:
				case MACHO_SPAWN_DAEMON_INTERACTIVE:
				case MACHO_SPAWN_DAEMON_ADAPTIVE:
					priority = 0x08ff;
					break;
				case MACHO_SPAWN_DAEMON_BACKGROUND:
					priority = 0x02ff;
					break;
				}
				if (is_global_init(p) && priority < 0x10ff)
					priority = 0x10ff;
				if (dt->utility_clamp &&
				    macho_qos_exceeds_utility(priority))
					priority = MACHO_QOS_UTILITY_PRIORITY;
				if (priority)
					macho_sched_decode_qos(priority, &qos);
			}
			WRITE_ONCE(dt->sched_policy, 0);
			dt->sched_importance = 0;
			sched_set_macho_penalties(p, dt, priority,
				macho_requested_penalty(dt, priority, qos.penalty), 0, 0, 0);
		}
	}
}

void macho_sched_set_darwin_bg_proc(struct task_struct *task, bool enable)
{
	struct darwin_proc *dp = darwin_proc_ensure(task->signal);
	const struct darwin_mm *dmm;
	struct task_struct *thread;
	unsigned long flags;
	u8 bg;

	if (!dp || !lock_task_sighand(task, &flags))
		return;
	WRITE_ONCE(dp->darwin_bg_proc, enable);
	dmm = darwin_mm(task->mm);
	if (enable) {
		bg = MACHO_BG_FIXED;
	} else if (dmm &&
		   READ_ONCE(dmm->process_type) == MACHO_SPAWN_DAEMON_BACKGROUND) {
		bg = MACHO_BG_FIXED;
	} else if (dmm &&
		   READ_ONCE(dmm->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE) {
		bg = READ_ONCE(dp->task_bg) == MACHO_BG_ADAPTIVE ?
		     MACHO_BG_ADAPTIVE : MACHO_BG_NONE;
	} else {
		bg = MACHO_BG_NONE;
	}
	WRITE_ONCE(dp->task_bg, bg);
	for_each_thread(task, thread)
		macho_sched_set_thread_background(thread,
			READ_ONCE(darwin_task_ro(thread)->darwin_bg_thread) ?
			MACHO_BG_FIXED : bg);
	unlock_task_sighand(task, &flags);
}

int macho_sched_strip_current_qos(void)
{
	struct task_struct *p = current;
	struct darwin_task *dt = darwin_task(p);
	int ret = 0;

	if (!dt)
		return 0;
	scoped_guard(task_rq_lock, p) {
		if (READ_ONCE(dt->qos_priority)) {
			sched_set_macho_penalties(p, dt, 0,
				macho_requested_penalty(dt, 0, 0),
				dt->watch_penalty, dt->pthread_override, dt->dispatch_override);
			ret = -EIDRM;
		}
	}
	return ret;
}

int macho_sched_set_darwin_bg_thread(bool enable)
{
	struct task_struct *p = current;
	struct darwin_task *dt = darwin_task_ensure(p);
	int ret = macho_sched_strip_current_qos();
	unsigned long flags;
	u8 bg;

	if (!dt)
		return -ENOMEM;
	if (!lock_task_sighand(p, &flags))
		return ret;
	WRITE_ONCE(dt->darwin_bg_thread, enable);
	bg = enable ? MACHO_BG_FIXED : READ_ONCE(darwin_proc_ro(p->signal)->task_bg);
	macho_sched_set_thread_background(p, bg);
	unlock_task_sighand(p, &flags);
	return ret;
}

s8 macho_sched_ulock_waiter_idx(const struct task_struct *p)
{
	const struct darwin_task *dt = darwin_task(p);
	u8 eff_tier;

	if (rt_policy(READ_ONCE(p->policy)))
		return 6;
	if (!dt)
		return READ_ONCE(p->static_prio) <= NICE_TO_PRIO(0) ? 3 : -1;
	if (READ_ONCE(dt->sched_policy) == MACHO_SCHED_TIME_CONSTRAINT ||
	    READ_ONCE(dt->watch_penalty) == 1 ||
	    READ_ONCE(dt->ulock_override) >= 0x40)
		return 6;

	eff_tier = READ_ONCE(dt->ulock_override);
	if (READ_ONCE(dt->task_bg) != MACHO_BG_NONE ||
	    READ_ONCE(dt->darwin_bg_thread)) {
		eff_tier = max_t(u8, eff_tier, 0x02);
	} else {
		u16 qos = macho_clamp_qos_priority(dt, macho_promoted_priority(dt));

		eff_tier = max_t(u8, eff_tier, qos >> 8);
		if (!eff_tier && !READ_ONCE(dt->utility_clamp) &&
		    READ_ONCE(p->static_prio) <= NICE_TO_PRIO(0))
			eff_tier = 0x08;
	}
	if (!eff_tier)
		return -1;
	return min_t(int, __fls(eff_tier), 6);
}

void macho_sched_ulock_sync(struct task_struct *p)
{
	static const u8 tier_penalties[7] = {
		15, 10, MACHO_QOS_UTILITY_PENALTY, 0, 0, 0, 0
	};
	struct darwin_task *dt = darwin_task(p);
	u8 prev_override, prev_penalty;
	u8 new_override = 0, new_penalty = 0;
	unsigned int old_pen, new_pen, util_min;
	int idx;

	if (!dt)
		return;
	guard(task_rq_lock)(p);
	if (unlikely(READ_ONCE(p->__state) == TASK_DEAD)) {
		WRITE_ONCE(dt->ulock_override, 0);
		WRITE_ONCE(dt->ulock_penalty, 0);
		return;
	}
	for (idx = 6; idx >= 0; idx--) {
		if (atomic_read(&dt->ulock_tier_counts[idx]) > 0) {
			new_override = BIT(idx);
			new_penalty = tier_penalties[idx] + 1;
			break;
		}
	}
	prev_override = dt->ulock_override;
	prev_penalty = dt->ulock_penalty;
	if (prev_override == new_override && prev_penalty == new_penalty)
		return;

	old_pen = macho_effective_fair_penalty(dt);
	if (!macho_has_normal_fair_policy(p)) {
		WRITE_ONCE(dt->ulock_override, new_override);
		WRITE_ONCE(dt->ulock_penalty, new_penalty);
		new_pen = macho_effective_fair_penalty(dt);
		macho_sched_apply_uclamp_locked(p,
			macho_sched_compute_uclamp_min(p, dt));
		macho_sched_sync_timer_slack(p, dt);
		if (new_pen != old_pen && p->policy == SCHED_NORMAL)
			set_load_weight(p, false);
		return;
	}

	WRITE_ONCE(dt->ulock_override, new_override);
	WRITE_ONCE(dt->ulock_penalty, new_penalty);
	new_pen = macho_effective_fair_penalty(dt);
	util_min = macho_sched_compute_uclamp_min(p, dt);
	if (new_pen != old_pen || macho_sched_uclamp_needs_update(p, util_min)) {
		WRITE_ONCE(dt->ulock_override, prev_override);
		WRITE_ONCE(dt->ulock_penalty, prev_penalty);
		scoped_guard(sched_change, p, DEQUEUE_SAVE) {
			WRITE_ONCE(dt->ulock_override, new_override);
			WRITE_ONCE(dt->ulock_penalty, new_penalty);
			macho_sched_apply_uclamp_locked(p, util_min);
			if (new_pen != old_pen)
				set_load_weight(p, true);
		}
	}
	macho_sched_sync_timer_slack(p, dt);
}
