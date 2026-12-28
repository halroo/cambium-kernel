// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin_state.h>
#include <linux/err.h>
#include <linux/irq_work.h>
#include <linux/macho_cpu_monitor.h>
#include <linux/math64.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched/cputime.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tick.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>

struct macho_cpu_monitor {
	refcount_t refs;
	u64 generation;
	bool suspended;
	struct irq_work handoff;
	struct work_struct delivery;
	struct macho_cpu_monitor_event event;
};

/*
 * A scheduler callback may hold an rq lock. Always take this lock inside
 * that lock, never the other way around. Unmonitored threads avoid it.
 */
static DEFINE_RAW_SPINLOCK(macho_cpu_monitor_lock);
static atomic64_t macho_cpu_monitor_generation = ATOMIC64_INIT(0);

void macho_cpu_monitor_put(struct macho_cpu_monitor *monitor)
{
	if (monitor && refcount_dec_and_test(&monitor->refs))
		kfree(monitor);
}

static void macho_cpu_monitor_deliver(struct work_struct *work)
{
	struct macho_cpu_monitor *monitor =
		container_of(work, struct macho_cpu_monitor, delivery);
	const struct macho_cpu_monitor_event *event = &monitor->event;

	/* The handoff may still be returning on a different CPU. */
	irq_work_sync(&monitor->handoff);
	pr_notice_ratelimited("Mach-O CPU limit exceeded: %s[%d] used %llu ns in %llu ns (limit %llu ns / %llu ns)\n",
			      event->comm, event->pid, event->used_ns,
			      event->elapsed_ns, event->allowed_ns, event->period_ns);
	macho_cpu_monitor_put(monitor);
}

static void macho_cpu_monitor_handoff(struct irq_work *work)
{
	struct macho_cpu_monitor *monitor =
		container_of(work, struct macho_cpu_monitor, handoff);

	schedule_work(&monitor->delivery);
}

struct macho_cpu_monitor *macho_cpu_monitor_prepare(void)
{
	struct macho_cpu_monitor *monitor;

	/* Continuous userspace execution needs periodic runtime accounting. */
	if (tick_nohz_full_enabled())
		return ERR_PTR(-EOPNOTSUPP);
	monitor = kzalloc_obj(*monitor, GFP_KERNEL_ACCOUNT);
	if (!monitor)
		return ERR_PTR(-ENOMEM);
	refcount_set(&monitor->refs, 1);
	monitor->generation = atomic64_inc_return(&macho_cpu_monitor_generation);
	init_irq_work(&monitor->handoff, macho_cpu_monitor_handoff);
	INIT_WORK(&monitor->delivery, macho_cpu_monitor_deliver);
	return monitor;
}

static void macho_cpu_monitor_start_thread(struct darwin_task *dt,
					   u64 generation, u64 now, u64 runtime)
{
	dt->cpu_generation = generation;
	dt->cpu_refill_ns = now;
	dt->cpu_runtime_ns = runtime;
	dt->cpu_balance_ns = 0;
}

void macho_cpu_monitor_commit(struct macho_cpu_monitor *monitor)
{
	struct signal_struct *signal = current->signal;
	struct darwin_proc *dp = monitor ? darwin_proc_ensure(signal) :
					   darwin_proc(signal);
	struct darwin_task *dt = monitor ? darwin_task_ensure(current) :
					   darwin_task(current);
	struct macho_cpu_monitor *old;
	unsigned long flags;
	/* Synchronize the accounting baseline before acquiring the policy lock. */
	u64 runtime = monitor ? task_sched_runtime(current) : 0;

	if (!dp) {
		macho_cpu_monitor_put(monitor);
		return;
	}
	raw_spin_lock_irqsave(&macho_cpu_monitor_lock, flags);
	old = dp->cpu_monitor;
	if (monitor && dt)
		macho_cpu_monitor_start_thread(dt, monitor->generation,
					       ktime_get_ns(), runtime);
	WRITE_ONCE(dp->cpu_monitor, monitor);
	raw_spin_unlock_irqrestore(&macho_cpu_monitor_lock, flags);
	macho_cpu_monitor_put(old);
}

bool macho_cpu_monitor_active(void)
{
	const struct darwin_proc *dp = darwin_proc(current->signal);
	struct macho_cpu_monitor *monitor;
	unsigned long flags;
	bool active;

	if (!dp)
		return false;
	raw_spin_lock_irqsave(&macho_cpu_monitor_lock, flags);
	monitor = dp->cpu_monitor;
	active = monitor && !monitor->suspended;
	raw_spin_unlock_irqrestore(&macho_cpu_monitor_lock, flags);
	return active;
}

void macho_cpu_monitor_release(struct signal_struct *signal)
{
	struct darwin_proc *dp = darwin_proc(signal);

	/* The last signal reference is gone, so no scheduler query can race. */
	if (dp)
		macho_cpu_monitor_put(dp->cpu_monitor);
}

void macho_cpu_monitor_dispatch(struct task_struct *task)
{
	struct darwin_proc *dp = darwin_proc(task->signal);
	struct darwin_task *dt;
	struct macho_cpu_monitor *monitor;
	unsigned long flags;
	u64 now;

	if (!dp || !READ_ONCE(dp->cpu_monitor))
		return;
	dt = darwin_task(task);
	if (!dt)
		return;
	raw_spin_lock_irqsave(&macho_cpu_monitor_lock, flags);
	monitor = dp->cpu_monitor;
	if (!monitor || monitor->suspended || (READ_ONCE(task->flags) & PF_EXITING))
		goto out;
	now = ktime_get_ns();
	if (dt->cpu_generation != monitor->generation ||
	    now - dt->cpu_refill_ns > MACHO_CPU_MONITOR_PERIOD_NS)
		macho_cpu_monitor_start_thread(dt, monitor->generation, now,
					       task->se.sum_exec_runtime);
out:
	raw_spin_unlock_irqrestore(&macho_cpu_monitor_lock, flags);
}

/* Charge after updating sum_exec_runtime; this runs for switches and ticks. */
void macho_cpu_monitor_account(struct task_struct *task)
{
	struct darwin_proc *dp = darwin_proc(task->signal);
	struct darwin_task *dt;
	const u64 runtime = task->se.sum_exec_runtime;
	struct macho_cpu_monitor *monitor;
	unsigned long flags;
	u64 balance, elapsed, now;

	if (!dp || !READ_ONCE(dp->cpu_monitor))
		return;
	dt = darwin_task(task);
	if (!dt)
		return;
	raw_spin_lock_irqsave(&macho_cpu_monitor_lock, flags);
	monitor = dp->cpu_monitor;
	if (!monitor || monitor->suspended || (READ_ONCE(task->flags) & PF_EXITING))
		goto out;
	now = ktime_get_ns();
	if (dt->cpu_generation != monitor->generation) {
		macho_cpu_monitor_start_thread(dt, monitor->generation, now, runtime);
		goto out;
	}
	balance = dt->cpu_balance_ns + runtime - dt->cpu_runtime_ns;
	dt->cpu_runtime_ns = runtime;
	elapsed = now - dt->cpu_refill_ns;
	if (elapsed >= MACHO_CPU_MONITOR_PERIOD_NS) {
		u64 periods = div64_u64(elapsed, MACHO_CPU_MONITOR_PERIOD_NS);
		u64 allowance = periods * MACHO_CPU_MONITOR_LIMIT_NS;

		if (balance <= allowance) {
			dt->cpu_refill_ns = now;
			balance = 0;
		} else {
			dt->cpu_refill_ns += periods * MACHO_CPU_MONITOR_PERIOD_NS;
			balance -= allowance;
		}
		elapsed = now - dt->cpu_refill_ns;
	}
	dt->cpu_balance_ns = balance;
	if (balance <= MACHO_CPU_MONITOR_LIMIT_NS)
		goto out;

	/* The first offending thread wins and disables the whole task monitor. */
	monitor->suspended = true;
	refcount_inc(&monitor->refs);
	monitor->event.timestamp_ns = ktime_get_real_ns();
	monitor->event.used_ns = balance;
	monitor->event.elapsed_ns = elapsed;
	monitor->event.allowed_ns = MACHO_CPU_MONITOR_LIMIT_NS;
	monitor->event.period_ns = MACHO_CPU_MONITOR_PERIOD_NS;
	scoped_guard(rcu) {
		struct task_struct *leader = READ_ONCE(task->group_leader);

		monitor->event.pid = task_tgid_nr_ns(task, task_active_pid_ns(task));
		/* Snapshot the process name; a concurrent rename may race the read. */
		data_race(strscpy(monitor->event.comm, leader->comm,
				 sizeof(monitor->event.comm)));
	}
	/* Do not wake a workqueue directly with the scheduler's rq lock held. */
	irq_work_queue(&monitor->handoff);
out:
	raw_spin_unlock_irqrestore(&macho_cpu_monitor_lock, flags);
}
