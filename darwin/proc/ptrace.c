// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/macho_cred.h>
#include <linux/macho_ipc.h>
#include <linux/macho_proc.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_signal.h>
#include <linux/mm_types.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/signal.h>
#include <linux/spinlock.h>

static bool macho_ptrace_attach_denied(const struct task_struct *task)
{
	return darwin_proc_ro(task->signal)->deny_attach;
}

bool darwin_ptrace_attach_blocked(const struct task_struct *task)
{
	return macho_ptrace_group_traced(task) || macho_ptrace_attach_denied(task);
}

u64 macho_ptrace_signal_epoch(const struct task_struct *task)
{
	return READ_ONCE(darwin_proc_ro(task->signal)->trace_epoch);
}

bool macho_ptrace_group_traced(const struct task_struct *task)
{
	return READ_ONCE(task->group_leader->ptrace) & PT_MACHO;
}

static void macho_ptrace_cancel(struct task_struct *leader)
{
	struct darwin_proc *dp = darwin_proc(leader->signal);
	struct task_struct *thread;

	lockdep_assert_held_write(&tasklist_lock);
	if (dp)
		WRITE_ONCE(dp->trace_epoch, 0);
	for_each_thread(leader, thread)
		macho_thread_stop_wake(thread);
}

void macho_ptrace_exec_anchor(struct task_struct *leader, struct task_struct *thread)
{
	lockdep_assert_held_write(&tasklist_lock);
	if (!(leader->ptrace & PT_MACHO))
		return;
	if (WARN_ON_ONCE(thread->ptrace))
		return;

	thread->ptrace = leader->ptrace;
	leader->ptrace = 0;
	list_replace_init(&leader->ptrace_entry, &thread->ptrace_entry);
	thread->parent = leader->parent;
	leader->parent = leader->real_parent;
	thread->ptracer_cred = leader->ptracer_cred;
	leader->ptracer_cred = NULL;
}

bool darwin_ptrace_reanchor_tracer(struct task_struct *tracer, struct task_struct *tracee)
{
	struct task_struct *thread;

	if (!(tracee->ptrace & PT_MACHO))
		return false;
	for_each_thread(tracer, thread) {
		if (thread == tracer || (thread->flags & PF_EXITING) || thread->exit_state)
			continue;
		list_move_tail(&tracee->ptrace_entry, &thread->ptraced);
		tracee->parent = thread;
		return true;
	}
	return false;
}

void darwin_ptrace_unlink(struct task_struct *child)
{
	if (child->ptrace & PT_MACHO)
		macho_ptrace_cancel(child);
}

enum macho_ptrace_request {
	DARWIN_PT_TRACE_ME = 0,
	DARWIN_PT_CONTINUE = 7,
	DARWIN_PT_KILL = 8,
	DARWIN_PT_DETACH = 11,
	DARWIN_PT_SIGEXC = 12,
	DARWIN_PT_THUPDATE = 13,
	DARWIN_PT_ATTACHEXC = 14,
	DARWIN_PT_DENY_ATTACH = 31,
};

static bool macho_ptrace_group_busy(struct task_struct *leader)
{
	struct task_struct *thread;

	lockdep_assert_held_write(&tasklist_lock);
	if (leader->ptrace)
		return true;
	for_each_thread(leader, thread)
		if (thread->ptrace)
			return true;
	return false;
}

static u64 macho_ptrace_new_epoch(void)
{
	static atomic64_t next_epoch = ATOMIC64_INIT(0);

	return atomic64_inc_return_relaxed(&next_epoch);
}

static int macho_ptrace_for_self(unsigned int request)
{
	struct task_struct *leader = current->group_leader;
	struct darwin_proc *dp = darwin_proc_ensure(leader->signal);
	bool denied = false;
	int result = 0;

	if (!dp)
		return -ENOMEM;
	scoped_guard(write_lock_irq, &tasklist_lock) {
		switch (request) {
		case DARWIN_PT_DENY_ATTACH:
			denied = macho_ptrace_group_busy(leader);
			if (!denied)
				dp->deny_attach = true;
			break;
		case DARWIN_PT_SIGEXC:
			if (!(leader->ptrace & PT_MACHO))
				return -EINVAL;
			if (!macho_ptrace_signal_epoch(leader)) {
				WRITE_ONCE(leader->ptrace, leader->ptrace & ~PT_MACHO_BSD);
				WRITE_ONCE(dp->trace_epoch, macho_ptrace_new_epoch());
			}
			break;
		case DARWIN_PT_TRACE_ME:
			if (macho_ptrace_group_busy(leader) ||
			    dp->deny_attach ||
			    (leader->real_parent->flags & PF_EXITING))
				return -EPERM;
			result = security_ptrace_traceme(leader->real_parent);
			if (!result) {
				leader->ptrace = PT_PTRACED | PT_MACHO | PT_MACHO_BSD;
				__ptrace_link(leader, leader->real_parent, current_cred());
			}
			break;
		}
	}
	if (denied)
		do_group_exit(45 << 8); /* Darwin ENOTSUP */
	return result;
}

static int macho_ptrace_attach(struct task_struct *leader)
{
	struct task_struct *thread;
	bool denied = false;
	int result;

	if (same_thread_group(leader, current))
		return -EINVAL;
	scoped_cond_guard(mutex_intr, return -ERESTARTNOINTR,
			  &leader->signal->cred_guard_mutex) {
		thread = macho_get_live_thread(leader);
		if (!thread)
			return -ESRCH;
		scoped_guard(task_lock, thread) {
			/* Mach-O exec publishes a fully initialized address space. */
			if (darwin_mm_is_macho(thread->mm))
				result = __ptrace_may_access(thread, PTRACE_MODE_ATTACH_REALCREDS);
			else
				result = -ESRCH;
		}
		if (!result)
			result = macho_sandbox_check_target_task(MACHO_SB_OP_SIGNAL,
								 leader);
		if (!result && !darwin_proc_ensure(leader->signal))
			result = -ENOMEM;
		if (!result) {
			scoped_guard(write_lock_irq, &tasklist_lock) {
				if (!thread_group_leader(leader) || !pid_alive(leader) ||
				    !pid_alive(thread) || (thread->flags & PF_EXITING)) {
					result = -ESRCH;
					break;
				}
				denied = macho_ptrace_attach_denied(leader);
				if (denied || macho_ptrace_group_busy(leader)) {
					result = -EBUSY;
					break;
				}
				/* Even a zombie leader remains as the process wait anchor. */
				leader->ptrace = PT_PTRACED | PT_MACHO;
				__ptrace_link(leader, current, current_cred());
				macho_ptrace_initial_stop(leader, macho_ptrace_new_epoch());
			}
		}
		put_task_struct(thread);
	}
	if (denied)
		send_sig(SIGSEGV, current, 0);
	return result;
}

static int macho_ptrace_continue(struct task_struct *leader, int signal)
{
	struct sighand_struct *sighand;
	unsigned long flags;
	int result = -EBUSY;

	lockdep_assert_held_write(&tasklist_lock);
	sighand = lock_task_sighand(leader, &flags);
	if (!sighand)
		return -ESRCH;
	if (task_is_traced(leader)) {
		leader->exit_code = signal;
		leader->jobctl &= ~JOBCTL_TRACED;
		wake_up_state(leader, __TASK_TRACED);
		result = 0;
	}
	unlock_task_sighand(leader, &flags);
	return result;
}

long macho_ptrace(unsigned int request, pid_t pid, unsigned long addr, int data)
{
	struct task_struct *leader;
	struct pid *tgid;
	u64 epoch = 0;
	bool reap = false;
	int signal = 0, result;

	if (request == DARWIN_PT_TRACE_ME || request == DARWIN_PT_SIGEXC ||
	    request == DARWIN_PT_DENY_ATTACH)
		return macho_ptrace_for_self(request);
	if (request != DARWIN_PT_ATTACHEXC && request != DARWIN_PT_THUPDATE &&
	    request != DARWIN_PT_DETACH && request != DARWIN_PT_KILL &&
	    request != DARWIN_PT_CONTINUE)
		return -ENOSYS;
	if (pid < 2)
		return -EPERM;
	if (request == DARWIN_PT_THUPDATE || request == DARWIN_PT_DETACH ||
	    request == DARWIN_PT_CONTINUE) {
		signal = data ? macho_signal_to_linux(data) : 0;
		if (signal < 0 || (request == DARWIN_PT_THUPDATE && addr != (u32)addr))
			return -EINVAL;
	}
	if ((request == DARWIN_PT_DETACH || request == DARWIN_PT_CONTINUE) && addr != 1)
		return -ENOTSUPP;

	leader = find_get_task_by_vpid(pid);
	if (!leader)
		return -ESRCH;
	if (request == DARWIN_PT_ATTACHEXC) {
		result = thread_group_leader(leader) ? macho_ptrace_attach(leader) : -ESRCH;
		goto put_task;
	}

	if (request == DARWIN_PT_KILL || request == DARWIN_PT_CONTINUE ||
	    signal) {
		result = macho_sandbox_check_target_task(MACHO_SB_OP_SIGNAL,
							 leader);
		if (result)
			goto put_task;
	}

	result = -EPERM;
	scoped_guard(write_lock_irq, &tasklist_lock) {
		if (!(leader->ptrace & PT_MACHO) || !same_thread_group(leader->parent, current))
			break;
		epoch = macho_ptrace_signal_epoch(leader);
		result = 0;
		if (request == DARWIN_PT_DETACH)
			reap = __ptrace_detach(current, leader);
		else if (request == DARWIN_PT_CONTINUE)
			result = epoch ? -EBUSY : macho_ptrace_continue(leader, signal);
	}
	if (result)
		goto put_task;

	switch (request) {
	case DARWIN_PT_THUPDATE:
		tgid = get_task_pid(leader, PIDTYPE_TGID);
		if (!epoch || !tgid)
			result = -ESRCH;
		else
			result = macho_exception_update_signal(tgid, addr, epoch, signal);
		put_pid(tgid);
		break;
	case DARWIN_PT_DETACH:
		if (reap)
			release_task(leader);
		else if (signal)
			result = group_send_sig_info(signal, SEND_SIG_NOINFO, leader, PIDTYPE_TGID);
		break;
	case DARWIN_PT_KILL:
		result = group_send_sig_info(SIGKILL, SEND_SIG_NOINFO, leader, PIDTYPE_TGID);
		break;
	}
put_task:
	put_task_struct(leader);
	return result;
}
