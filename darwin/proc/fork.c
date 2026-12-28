// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/atomic.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/macho_audit.h>
#include <linux/macho_coalition.h>
#include <linux/macho_cpu_monitor.h>
#include <linux/macho_cred.h>
#include <linux/macho_apfs.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_host.h>
#include <linux/macho_identity.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_pressure.h>
#include <linux/macho_proc.h>
#include <linux/macho_psynch.h>
#include <linux/macho_pthread.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sched.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <asm/processor-flags.h>

int macho_max_processes(void)
{
	/* Every process consumes both a thread slot and a namespace PID. */
	return min(fork_max_threads(),
		   READ_ONCE(task_active_pid_ns(current)->pid_max) - 1);
}

void __darwin_fork_free_signal(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);

	if (!dp)
		return;
	macho_audit_exit(sig);
	macho_cpu_monitor_release(sig);
	macho_coalition_leave(sig);
	macho_amfi_proc_free(sig);
	macho_quarantine_exit(sig);
	macho_responsibility_exit(sig);
	macho_sandbox_exit(sig);
	macho_cred_process_exit(sig);
	RCU_INIT_POINTER(sig->darwin, NULL);
	kfree_rcu(dp, rcu);
}

void __darwin_mm_put(struct mm_struct *mm)
{
	if (!darwin_mm(mm))
		return;
	macho_identity_exit(mm);
	macho_pressure_owner_exit(mm);
	macho_apfs_owner_exit(mm);
	macho_diskimage_owner_exit(mm);
	macho_ipc_exit(mm);
	macho_pthread_exit(mm);
	macho_psynch_exit(mm);
}

void __darwin_fork_mm_release(struct task_struct *tsk, struct mm_struct *mm)
{
	struct darwin_task *dt = darwin_task(tsk);
	u32 thread_port = 0;
	bool spawn_clone = false;

	if (!dt && !darwin_mm(mm))
		return;
	macho_work_interval_leave(tsk);
	/* Close the thread-control generation before releasing its port. */
	if (dt) {
		spawn_clone = dt->spawn_clone;
		task_lock(tsk);
		thread_port = dt->thread_port;
		WRITE_ONCE(dt->thread_port, 0);
		WRITE_ONCE(dt->thread_suspend_count, 0);
		WRITE_ONCE(dt->thread_parked, false);
		macho_thread_state_cancel_locked(tsk);
		task_unlock(tsk);
	}
	if (!spawn_clone && mm)
		macho_workq_task_release(mm, thread_port);
	if (thread_port && mm)
		macho_thread_port_release(mm, thread_port);
}

void __darwin_fork_mm_exit_exec_release(struct task_struct *tsk)
{
	const struct darwin_task *dt = darwin_task(tsk);

	/* A fatal fault can exit without returning to the x86 fault handler. */
	if (unlikely(dt && dt->restartable_fault))
		macho_restartable_fault_end();
}

int __darwin_fork_copy_mm(const struct kernel_clone_args *args,
			  struct mm_struct *oldmm, struct mm_struct *mm)
{
	int err;

	if (!args->darwin || !args->darwin->macho_fork)
		return 0;
	err = macho_ipc_inherit_bootstrap(oldmm, mm);
	if (!err)
		err = macho_pthread_fork(oldmm, mm);
	if (err)
		mmput(mm);
	return err;
}

int __darwin_fork_copy_signal(struct signal_struct *sig)
{
	const struct darwin_proc *src = darwin_proc(current->signal);
	struct darwin_proc *dst;
	int err;

	if (!src)
		return 0;
	dst = darwin_proc_ensure(sig);
	if (!dst)
		return -ENOMEM;
	dst->sugid = READ_ONCE(src->sugid);
	dst->persona_id = READ_ONCE(src->persona_id);
	dst->dataless_policy = READ_ONCE(src->dataless_policy);
	dst->darwin_bg_proc = READ_ONCE(src->darwin_bg_proc);
	dst->disk_iopol = READ_ONCE(src->disk_iopol);
	dst->disk_bg_iopol = READ_ONCE(src->disk_bg_iopol);
	dst->vfs_iopol = READ_ONCE(src->vfs_iopol);
	macho_audit_fork(sig);
	macho_coalition_fork(sig);
	err = macho_amfi_proc_fork(sig);
	if (err)
		return err;
	err = macho_quarantine_fork(sig);
	if (err)
		return err;
	err = macho_responsibility_fork(sig);
	if (err)
		return err;
	return macho_sandbox_fork(sig);
}

int darwin_fork_copy_process_init(u64 clone_flags, struct task_struct *p,
				  const struct kernel_clone_args *args)
{
	const struct darwin_clone_args *dargs = args->darwin;
	const struct darwin_task *cur_dt = darwin_task(current);
	struct darwin_task *dt;

	if (!cur_dt && !dargs && !darwin_mm(current->mm) &&
	    !darwin_proc(current->signal))
		return 0;

	dt = darwin_task_alloc(GFP_KERNEL);
	if (!dt)
		return -ENOMEM;
	if (cur_dt) {
		dt->qos_penalty = cur_dt->qos_penalty;
		dt->watch_penalty = cur_dt->watch_penalty;
		dt->task_bg = cur_dt->task_bg;
		dt->utility_clamp = cur_dt->utility_clamp;
		dt->qos_priority = cur_dt->qos_priority;
		dt->sched_policy = cur_dt->sched_policy;
		dt->sched_importance = cur_dt->sched_importance;
	}
	dt->internal_thread = dargs && dargs->internal_thread;
	dt->unixlib_thread = !dargs && (clone_flags & CLONE_THREAD) &&
			     cur_dt && (cur_dt->unixlib_thread ||
					READ_ONCE(cur_dt->unixlib_syscall));
	dt->spawn_clone = dargs && dargs->spawn_clone;
	dt->vm_shared_fork = (clone_flags & (CLONE_VM | CLONE_THREAD)) == CLONE_VM;
	smp_store_release(&p->darwin, dt);
	return 0;
}

int darwin_fork_copy_process_sched(struct task_struct *p,
				   const struct kernel_clone_args *args)
{
	const struct macho_user_thread *start = args->darwin ? args->darwin->start : NULL;
	struct darwin_task *dt;

	if (!start)
		return 0;
	dt = darwin_task_ensure(p);
	if (!dt)
		return -ENOMEM;
	dt->worker_kind = start->worker_kind;
	dt->workq_slot = start->worker_kind == MACHO_WORKER_ORDINARY ?
			 start->workq_slot : -1;
	if (start->sched_policy)
		return macho_sched_start_explicit(p, start->sched_policy,
						  start->sched_priority);
	if (start->set_qos)
		return macho_sched_start_qos(p, &start->qos);
	return 0;
}

void darwin_fork_copy_process_finish(u64 clone_flags, struct task_struct *p,
				     struct pid *pid,
				     const struct kernel_clone_args *args)
{
	const struct darwin_clone_args *dargs = args->darwin;
	bool macho_fork = dargs && dargs->macho_fork;
	bool spawn_clone = dargs && dargs->spawn_clone;
	struct darwin_task *dt = darwin_task(p);

	if (dt) {
		/* A child with copied user registers can inherit a pending restart. */
		dt->restartable_pending = (clone_flags & CLONE_THREAD) &&
			!(dargs && dargs->start) && !dt->internal_thread &&
			!dt->unixlib_thread &&
			READ_ONCE(darwin_task_ro(current)->restartable_pending);
		dt->restartable_fault = false;
	}
	if (dt || macho_fork)
		macho_sched_fork_policy(p, macho_fork, clone_flags & CLONE_THREAD);
	if ((macho_fork || spawn_clone) &&
	    task_tgid_nr_ns(p->real_parent, ns_of_pid(pid))) {
		struct darwin_proc *dp = darwin_proc_ensure(p->signal);

		if (dp)
			dp->original_parent_version = macho_ipc_task_version(p->real_parent);
		if (macho_fork)
			macho_ipc_record_fork(p->mm, task_tgid(p->real_parent)->ino);
	}
}

void darwin_fork_clone_before_trace(struct task_struct *p,
				    const struct kernel_clone_args *args)
{
	if (args->darwin && args->darwin->start)
		macho_thread_port_bind(p);
}

void darwin_fork_clone_notify_child(struct task_struct *p, pid_t nr,
				    const struct kernel_clone_args *args)
{
	const struct darwin_clone_args *dargs = args->darwin;

	if (!(args->flags & CLONE_THREAD) && !(dargs && dargs->spawn_clone))
		macho_proc_notify(current, MACHO_NOTE_FORK, 0);
	if (dargs && dargs->macho_fork) {
		struct pt_regs *regs = task_pt_regs(p);

		regs->ax = nr;
		regs->dx = 1;
		regs->flags &= ~X86_EFLAGS_CF;
	}
}

void darwin_fork_clone_before_wake(struct task_struct *p,
				   const struct kernel_clone_args *args)
{
	if (!(args->darwin && args->darwin->spawn_clone))
		macho_task_start_gate(p);
}
