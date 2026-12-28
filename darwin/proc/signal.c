// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/macho_cred.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_proc.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_signal.h>
#include <linux/macho_wait.h>
#include <linux/mm_types.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

bool __darwin_sig_default_ignore(const struct task_struct *t, int sig)
{
	return sig == SIGPWR && darwin_mm_is_macho(t->mm);
}

bool __darwin_recalc_sigpending_tsk(struct task_struct *t)
{
	const struct darwin_proc *dp = darwin_proc(t->signal);

	/* Mach trace stops are queued separately from BSD pending signals. */
	if (dp && macho_thread_is_user(t) && dp->initial_stop &&
	    dp->initial_stop == READ_ONCE(dp->trace_epoch)) {
		set_tsk_thread_flag(t, TIF_SIGPENDING);
		return true;
	}
	return false;
}

void darwin_notify_parent_exit(struct task_struct *tsk)
{
	if (thread_group_leader(tsk) && thread_group_empty(tsk)) {
		int status = (tsk->signal->flags & SIGNAL_GROUP_EXIT) ?
			     tsk->signal->group_exit_code : tsk->exit_code;

		macho_proc_notify(tsk, MACHO_NOTE_EXIT, macho_wait_status(status));
	}
}

static bool darwin_reaper_is_macho(struct task_struct *reaper)
{
	struct task_struct *t;
	bool is_macho;

	task_lock(reaper);
	if (likely(reaper->mm)) {
		is_macho = darwin_mm_is_macho(reaper->mm);
		task_unlock(reaper);
		return is_macho;
	}
	task_unlock(reaper);

	/*
	 * A thread acting as pid_ns->child_reaper can pass exit_mm() before
	 * acquiring tasklist_lock in find_child_reaper(). Check any sibling
	 * thread in the same thread group that still holds the mm.
	 */
	for_each_thread(reaper, t) {
		if (t == reaper)
			continue;
		task_lock(t);
		if (t->mm) {
			is_macho = darwin_mm_is_macho(t->mm);
			task_unlock(t);
			return is_macho;
		}
		task_unlock(t);
	}
	return false;
}

/*
 * XNU proc_exit() marks children reparented to initproc with P_LIST_DEADPARENT
 * and kernel-reaps them on exit (and reaps already-zombie children immediately)
 * because launchd only monitors and wait()s for its own direct children.
 * Mirror that when the new parent is the namespace's Darwin init. Linux
 * subreapers and non-Darwin init keep standard Linux semantics.
 * Called under write_lock_irq(&tasklist_lock) after real_parent switches.
 */
void darwin_orphan_reparented(struct task_struct *p)
{
	struct task_struct *reaper = rcu_dereference_protected(p->real_parent,
						lockdep_is_held(&tasklist_lock));

	if (!is_child_reaper(task_tgid(reaper)) ||
	    !darwin_reaper_is_macho(reaper))
		return;
	WRITE_ONCE(p->signal->autoreap, true);
}

/* Set the Mach stop before releasing the old BSD job-control gate. */
void __darwin_signal_clear_spawn_stop(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);

	if (dp)
		dp->spawn_stop = false;
}

void macho_ptrace_initial_stop(struct task_struct *leader, u64 epoch)
{
	struct signal_struct *signal = leader->signal;
	struct darwin_proc *dp = darwin_proc(signal);
	struct task_struct *thread;
	struct sighand_struct *sighand;
	unsigned long flags;

	if (!dp)
		return;
	sighand = lock_task_sighand(leader, &flags);
	if (!sighand)
		return;
	dp->initial_stop = epoch;
	dp->initial_signal = SIGSTOP;
	WRITE_ONCE(dp->trace_epoch, epoch);
	if (dp->spawn_stop || (signal->flags & SIGNAL_STOP_STOPPED) ||
	    signal->group_stop_count)
		prepare_signal(SIGCONT, leader, false);
	/* Woken threads check the pending event under the same siglock. */
	for_each_thread(leader, thread)
		if (macho_thread_is_user(thread))
			signal_wake_up(thread, false);
	unlock_task_sighand(leader, &flags);
}

void macho_signal_exec_stop(void)
{
	struct darwin_proc *dp;
	u64 epoch = macho_ptrace_signal_epoch(current);

	if (!epoch) {
		if (READ_ONCE(current->ptrace) & PT_MACHO_BSD)
			send_sig(SIGTRAP, current, 0);
		return;
	}
	dp = darwin_proc_ensure(current->signal);
	if (!dp)
		return;
	scoped_guard(spinlock_irq, &current->sighand->siglock) {
		dp->initial_stop = epoch;
		dp->initial_signal = SIGTRAP;
		signal_wake_up(current, false);
	}
}

void macho_signal_spawn_stop(void)
{
	struct darwin_proc *dp = darwin_proc_ensure(current->signal);

	if (!dp)
		return;
	guard(spinlock_irq)(&current->sighand->siglock);
	dp->spawn_stop = true;
	send_signal_locked(SIGSTOP, SEND_SIG_NOINFO, current, PIDTYPE_PID);
}

struct macho_signal_watch {
	struct hlist_node link;
	struct task_struct *task;
	struct wait_queue_entry *wait;
	atomic64_t pending;
	int sig;
};

struct macho_signal_watch *macho_signal_watch_attach(u64 ident, struct wait_queue_entry *wait)
{
	struct signal_struct *signal = current->signal;
	struct darwin_proc *dp;
	struct macho_signal_watch *watch;
	int sig;

	if (!ident || ident > UINT_MAX)
		return ERR_PTR(-EINVAL);
	sig = macho_signal_to_linux(ident);
	if (sig < 0)
		return ERR_PTR(sig);
	dp = darwin_proc_ensure(signal);
	if (!dp)
		return ERR_PTR(-ENOMEM);
	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch)
		return ERR_PTR(-ENOMEM);

	/* Keep signal_struct alive even if the registering thread exits. */
	watch->task = get_task_struct(current);
	watch->sig = sig;
	watch->wait = wait;
	guard(spinlock_irqsave)(&dp->signal_lock);
	hlist_add_head(&watch->link, &dp->signal_watches);
	return watch;
}

void macho_signal_watch_detach(struct macho_signal_watch *watch)
{
	struct darwin_proc *dp = darwin_proc(watch->task->signal);

	if (dp) {
		scoped_guard(spinlock_irqsave, &dp->signal_lock)
			hlist_del(&watch->link);
	}
	put_task_struct(watch->task);
	kfree(watch);
}

bool macho_signal_watch_ready(struct macho_signal_watch *watch)
{
	return atomic64_read(&watch->pending) != 0;
}

s64 macho_signal_watch_take(struct macho_signal_watch *watch)
{
	return atomic64_xchg(&watch->pending, 0);
}

void darwin_signal_watch_notify(struct task_struct *t, int sig,
				enum pid_type type, bool proc_notify)
{
	struct darwin_proc *dp = darwin_proc(t->signal);
	struct macho_signal_watch *watch;

	/* XNU posts process signals, including ignored and blocked signals. */
	if (type == PIDTYPE_PID)
		return;
	if (dp && !hlist_empty(&dp->signal_watches)) {
		scoped_guard(spinlock_irqsave, &dp->signal_lock) {
			hlist_for_each_entry(watch, &dp->signal_watches, link) {
				if (watch->sig == sig &&
				    atomic64_inc_return(&watch->pending) == 1)
					watch->wait->func(watch->wait, TASK_NORMAL, 0, NULL);
			}
		}
	}
	if (proc_notify)
		macho_proc_notify(t, MACHO_NOTE_SIGNAL, 0);
}

static int macho_ptrace_signal(int signr, kernel_siginfo_t *info, enum pid_type type,
			       u64 epoch, bool synthetic)
{
	struct sighand_struct *sighand = current->sighand;
	enum macho_exception_result result;
	u64 codes[] = { MACHO_EXC_SOFT_SIGNAL, macho_signal_from_linux(signr) };
	int original = signr;

	if (!codes[1])
		return signr;
	/* Keep the pending signal's target in Mach until the exception reply. */
	current->jobctl |= JOBCTL_STOP_DEQUEUED;
	spin_unlock_irq(&sighand->siglock);
	result = macho_exception_raise(task_pt_regs(current), MACHO_EXC_SOFTWARE,
				       codes, ARRAY_SIZE(codes), epoch, &signr);
	spin_lock_irq(&sighand->siglock);

	if (fatal_signal_pending(current) || (current->signal->flags & SIGNAL_GROUP_EXIT) ||
	    current->signal->group_exec_task)
		return 0;
	/* PT_DETACH clears the traced stop; an explicit replacement is queued separately. */
	if (epoch != macho_ptrace_signal_epoch(current))
		return 0;
	if (result == MACHO_EXCEPTION_CANCELLED)
		return synthetic ? 0 : original;
	if (synthetic && original == SIGTRAP && result == MACHO_EXCEPTION_UNHANDLED)
		return 0;
	if (!signr)
		return 0;
	/* Darwin does not turn an intercepted default stop into a job-control stop. */
	if (sig_kernel_stop(signr) &&
	    sighand->action[signr - 1].sa.sa_handler == SIG_DFL)
		return 0;

	if (signr != original) {
		clear_siginfo(info);
		info->si_signo = signr;
		info->si_code = SI_USER;
		guard(rcu)();
		info->si_pid = task_pid_vnr(current->group_leader->parent);
		info->si_uid = from_kuid_munged(current_user_ns(),
						task_uid(current->group_leader->parent));
	}
	if (sigismember(&current->blocked, signr)) {
		send_signal_locked(signr, info, current, type);
		return 0;
	}
	return signr;
}

bool __darwin_get_signal_synthetic(struct ksignal *ksig, int *signr, u64 *epoch_out)
{
	struct darwin_proc *dp = darwin_proc(current->signal);
	u64 epoch = 0;

	if (dp && !(current->flags & (PF_KTHREAD | PF_USER_WORKER)))
		epoch = READ_ONCE(dp->trace_epoch);
	*epoch_out = epoch;
	if (!*signr && epoch && dp && macho_thread_is_user(current) &&
	    dp->initial_stop == epoch) {
		dp->initial_stop = 0;
		*signr = dp->initial_signal;
		clear_siginfo(&ksig->info);
		ksig->info.si_signo = *signr;
		ksig->info.si_code = SI_KERNEL;
		return true;
	}
	return false;
}

bool darwin_get_signal_ptrace(struct ksignal *ksig, int *signr, enum pid_type type,
			      u64 epoch, bool synthetic)
{
	struct sighand_struct *sighand = current->sighand;

	/* Keep native trap signals on the BSD fallback path. */
	if (epoch && *signr != SIGKILL &&
	    (synthetic || *signr != SIGTRAP || ksig->info.si_code <= 0) &&
	    !(sighand->action[*signr - 1].sa.sa_flags & SA_IMMUTABLE)) {
		*signr = macho_ptrace_signal(*signr, &ksig->info, type, epoch, synthetic);
		return *signr == 0;
	}
	return false;
}

/* Darwin signal numbers index this table; EMT->SIGSTKFLT and INFO->SIGPWR. */
static const u8 darwin_signals[] = {
	[1] = SIGHUP,     [2] = SIGINT,    [3] = SIGQUIT,
	[4] = SIGILL,     [5] = SIGTRAP,   [6] = SIGABRT,
	[7] = SIGSTKFLT,  [8] = SIGFPE,    [9] = SIGKILL,
	[10] = SIGBUS,    [11] = SIGSEGV,  [12] = SIGSYS,
	[13] = SIGPIPE,   [14] = SIGALRM,  [15] = SIGTERM,
	[16] = SIGURG,    [17] = SIGSTOP,  [18] = SIGTSTP,
	[19] = SIGCONT,   [20] = SIGCHLD,  [21] = SIGTTIN,
	[22] = SIGTTOU,   [23] = SIGIO,    [24] = SIGXCPU,
	[25] = SIGXFSZ,   [26] = SIGVTALRM, [27] = SIGPROF,
	[28] = SIGWINCH,  [29] = SIGPWR,   [30] = SIGUSR1,
	[31] = SIGUSR2,
};

int macho_signal_to_linux(unsigned int signal)
{
	if (signal >= ARRAY_SIZE(darwin_signals))
		return -EINVAL;
	if (signal && !darwin_signals[signal])
		return -EOPNOTSUPP;
	return darwin_signals[signal];
}

/*
 * The Mach-O process credential is established on fork/exec and cleared on
 * native exec. Unlike leader->mm it survives a main thread calling pthread_exit.
 * Native helpers sharing the guest PID namespace are not Darwin recipients.
 */
static bool macho_group_recipient(struct task_struct *p)
{
	const struct darwin_proc *dp = darwin_proc(p->signal);

	return task_pid_vnr(p) > 1 && dp && rcu_access_pointer(dp->cred);
}

int macho_kill_group(pid_t pid, int sig, bool posix)
{
	struct task_struct *p;
	struct pid *group;
	int result = posix ? -EPERM : -ESRCH;

	if (pid == INT_MIN)
		return -ESRCH;
	read_lock(&tasklist_lock);
	if (pid == -1) {
		for_each_process(p) {
			if (!macho_group_recipient(p) ||
			    (!posix && same_thread_group(p, current)))
				continue;
			/* XNU counts permitted zombies for broadcasts only. */
			if (!group_send_sig_info(atomic_read(&p->signal->live) ? sig : 0,
						 SEND_SIG_NOINFO, p, PIDTYPE_MAX))
				result = 0;
		}
	} else {
		group = pid ? find_vpid(-pid) : task_pgrp(current);
		if (!group || !pid_has_task(group, PIDTYPE_PGID)) {
			result = -ESRCH;
			goto out;
		}
		do_each_pid_task(group, PIDTYPE_PGID, p) {
			if (!macho_group_recipient(p) || !atomic_read(&p->signal->live))
				continue;
			if (!group_send_sig_info(sig, SEND_SIG_NOINFO, p, PIDTYPE_PGID))
				result = 0;
		} while_each_pid_task(group, PIDTYPE_PGID, p);
	}
out:
	read_unlock(&tasklist_lock);
	return result;
}

/* proc_find_audit_token checks the PID and the image generation, not the
 * caller-supplied UID fields. Permission is checked against live credentials.
 */
struct macho_proc_token {
	u32 val[8];
};

struct macho_delegated_signal {
	struct macho_proc_token instigator, target;
};

static int macho_check_instigator(const struct macho_proc_token *token,
				 struct task_struct *target)
{
	pid_t pid = token->val[5];
	struct task_struct *leader, *thread;
	struct mm_struct *mm;
	int ret = -ESRCH;

	if (pid <= 0 || !token->val[7])
		return -ESRCH;
	leader = find_get_task_by_vpid(pid);
	if (!leader)
		return -ESRCH;
	thread = macho_get_live_thread(leader);
	put_task_struct(leader);
	if (!thread)
		return -ESRCH;

	/* Pin the subject image without nesting two processes' exec locks. */
	mm = get_task_mm(thread);
	if (mm) {
		if (task_tgid_vnr(thread) == pid && darwin_mm_is_macho(mm) &&
		    macho_mm_pidversion(mm) == token->val[7]) {
			ret = macho_sandbox_check_delegated_signal(thread, mm, target) ?
			      -EPERM : 0;
			if (READ_ONCE(thread->mm) != mm || task_tgid_vnr(thread) != pid)
				ret = -ESRCH;
		}
		mmput(mm);
	}
	put_task_struct(thread);
	return ret;
}

static int macho_termination_signal(struct mm_struct *mm)
{
	u8 state = READ_ONCE(darwin_mm_ro(mm)->dirty_state);

	/* XNU memorystatus_on_terminate: allow an untracked or dirty task
	 * to clean up unless the task is suspended.
	 */
	if (((state & MACHO_PROC_DIRTY_TRACKED) && !(state & MACHO_PROC_DIRTY_IS_DIRTY)) ||
	    macho_task_stop_count(mm))
		return SIGKILL;
	return SIGTERM;
}

long macho_proc_signal(int callnum, pid_t pid, u32 flavor, const void __user *buf, u32 size)
{
	static const char entitlement[] = "com.apple.private.delegate-signals";
	struct macho_delegated_signal info;
	bool by_pid = callnum == DARWIN_PROC_INFO_CALL_TERMINATE;
	bool delegate = callnum == DARWIN_PROC_INFO_CALL_DELEGATE_SIGNAL ||
			callnum == DARWIN_PROC_INFO_CALL_DELEGATE_TERMINATE;
	bool terminate = by_pid || callnum == DARWIN_PROC_INFO_CALL_TERMINATE_AUDITTOKEN ||
			 callnum == DARWIN_PROC_INFO_CALL_DELEGATE_TERMINATE;
	struct task_struct *leader, *thread;
	struct mm_struct *mm;
	int ret, sig = 0;

	if (delegate && macho_sandbox_entitlement(current->mm, entitlement,
						  sizeof(entitlement) - 1) != 1)
		return -EPERM;
	if (!by_pid) {
		size_t len = delegate ? sizeof(info) : sizeof(info.target);

		if (!buf || size != len)
			return -EINVAL;
		if (copy_from_user(delegate ? (void *)&info : (void *)&info.target, buf, len))
			return -EFAULT;
		pid = info.target.val[5];
	}
	if (!terminate) {
		if (!flavor)
			return -EINVAL;
		sig = macho_signal_to_linux(flavor);
		if (sig < 0)
			return sig;
	}
	if (pid <= 0)
		return by_pid ? -EINVAL : -ESRCH;

	/* Hold the same image from token validation through signal delivery.
	 * Signal permission, unlike proc_pidinfo access, does not require ptrace.
	 */
	leader = find_get_task_by_vpid(pid);
	if (!leader)
		return -ESRCH;
	ret = darwin_wait_exec_ready(leader);
	if (ret)
		goto put_leader;
	ret = down_read_killable(&leader->signal->exec_update_lock);
	if (ret)
		goto put_leader;
	ret = -ESRCH;
	if (!thread_group_leader(leader) || task_tgid_vnr(leader) != pid)
		goto unlock;
	thread = macho_get_live_thread(leader);
	if (!thread)
		goto unlock;
	mm = get_task_mm(thread);
	if (!mm)
		goto put_thread;
	if (!darwin_mm_is_macho(mm) || !macho_mm_pidversion(mm) ||
	    (!by_pid && macho_mm_pidversion(mm) != info.target.val[7]))
		goto put_mm;
	if (delegate) {
		ret = macho_check_instigator(&info.instigator, thread);
		if (ret)
			goto put_mm;
	}
	if (terminate) {
		ret = -EPERM;
		if (same_thread_group(leader, current))
			goto put_mm;
		sig = macho_termination_signal(mm);
	}
	ret = group_send_sig_info(sig, SEND_SIG_NOINFO, leader, PIDTYPE_TGID);
	if (!ret && terminate)
		ret = macho_signal_from_linux(sig);
put_mm:
	mmput(mm);
put_thread:
	put_task_struct(thread);
unlock:
	up_read(&leader->signal->exec_update_lock);
put_leader:
	put_task_struct(leader);
	return ret;
}

unsigned int macho_signal_from_linux(unsigned int signal)
{
	unsigned int i;

	if (!signal)
		return 0;
	for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
		if (darwin_signals[i] == signal)
			return i;
	return 0;
}

static void macho_decode_sigset(sigset_t *set, u32 mask)
{
	unsigned int i;

	sigemptyset(set);
	for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
		if (darwin_signals[i] && (mask & BIT(i - 1)))
			sigaddset(set, darwin_signals[i]);
}

int macho_sigprocmask(int how, const u32 __user *mask, u32 __user *previous,
		      bool pthread)
{
	sigset_t old = current->blocked;
	sigset_t set, mapped, preserved;
	int mode = 0;
	u32 bits = 0;
	unsigned int i;

	if (mask) {
		if (get_user(bits, mask))
			return -EFAULT;
		macho_decode_sigset(&set, bits);
		switch (how) {
		case 1:
			mode = SIG_BLOCK;
			break;
		case 2:
			mode = SIG_UNBLOCK;
			break;
		case 3:
			mode = SIG_SETMASK;
			macho_decode_sigset(&mapped, ~0U);
			sigandnsets(&preserved, &old, &mapped);
			sigorsets(&set, &set, &preserved);
			break;
		default:
			return -EINVAL;
		}
		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
	}
	if (previous) {
		bits = 0;
		for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
			if (darwin_signals[i] && sigismember(&old, darwin_signals[i]))
				bits |= BIT(i - 1);
		/* BSD48 sigprocmask ignores copyout faults; __pthread_sigmask reports EFAULT. */
		if (put_user(bits, previous) && pthread)
			return -EFAULT;
	}
	if (mask)
		sigprocmask(mode, &set, NULL);
	return 0;
}

static u32 macho_encode_sigset(sigset_t *set)
{
	u32 bits = 0;
	unsigned int i;

	for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
		if (darwin_signals[i] && sigismember(set, darwin_signals[i]))
			bits |= BIT(i - 1);
	return bits;
}

int macho_sigpending(u32 __user *osv)
{
	sigset_t pending;
	u32 bits;

	spin_lock_irq(&current->sighand->siglock);
	sigorsets(&pending, &current->pending.signal,
		  &current->signal->shared_pending.signal);
	spin_unlock_irq(&current->sighand->siglock);
	sigdelsetmask(&pending, sigmask(SIGKILL) | sigmask(SIGSTOP));
	bits = macho_encode_sigset(&pending);
	if (osv && put_user(bits, osv))
		return -EFAULT;
	return 0;
}

int macho_sigwait(const u32 __user *uset, int __user *usig, bool cancelable)
{
	struct task_struct *tsk = current;
	sigset_t these, not_these, saved_blocked;
	kernel_siginfo_t info;
	enum pid_type type;
	unsigned int darwin_sig;
	u32 mask_bits;
	int sig;

	if (cancelable && macho_pthread_cancel_pending())
		return -EINTR;
	if (!uset)
		return -EINVAL;
	if (get_user(mask_bits, uset))
		return -EFAULT;

	macho_decode_sigset(&these, mask_bits);
	sigdelsetmask(&these, sigmask(SIGKILL) | sigmask(SIGSTOP));
	if (sigisemptyset(&these))
		return -EINVAL;

	not_these = these;
	signotset(&not_these);

	spin_lock_irq(&tsk->sighand->siglock);
	sig = dequeue_signal(&not_these, &info, &type);
	if (!sig) {
		saved_blocked = tsk->blocked;
		tsk->real_blocked = saved_blocked;
		sigandsets(&tsk->blocked, &tsk->blocked, &not_these);
		recalc_sigpending();
		set_current_state(TASK_INTERRUPTIBLE);
		spin_unlock_irq(&tsk->sighand->siglock);

		if (cancelable)
			macho_set_cancel_waiting(true);
		if (!signal_pending(tsk) &&
		    !(cancelable && macho_pthread_cancel_pending()))
			schedule();
		__set_current_state(TASK_RUNNING);
		if (cancelable)
			macho_set_cancel_waiting(false);

		spin_lock_irq(&tsk->sighand->siglock);
		if (!(cancelable && macho_pthread_cancel_pending()))
			sig = dequeue_signal(&not_these, &info, &type);
		sigemptyset(&tsk->real_blocked);
		spin_unlock_irq(&tsk->sighand->siglock);

		__set_current_blocked(&saved_blocked);
	} else {
		spin_unlock_irq(&tsk->sighand->siglock);
	}

	if (!sig)
		return -EINTR;
	darwin_sig = macho_signal_from_linux((unsigned int)sig);
	if (!darwin_sig)
		return -EINTR;
	if (usig && put_user((int)darwin_sig, usig))
		return -EFAULT;
	return 0;
}

int macho_sigsuspend(u32 mask)
{
	sigset_t set;

	macho_decode_sigset(&set, mask);
	return sigsuspend(&set);
}

/* The Darwin syscall input includes a trampoline and the output omits it. */
struct macho_sigaction_in {
	u64 handler, trampoline;
	u32 mask, flags;
};

struct macho_sigaction_out {
	u64 handler;
	u32 mask, flags;
};

static_assert(sizeof(struct macho_sigaction_in) == 24);
static_assert(sizeof(struct macho_sigaction_out) == 16);

static const unsigned int macho_sigaction_flags[] = {
	SA_ONSTACK, SA_RESTART, SA_RESETHAND, SA_NOCLDSTOP,
	SA_NODEFER, SA_NOCLDWAIT, SA_SIGINFO,
};

int macho_sigaction(unsigned int signum, const void __user *new_action,
		    void __user *old_action)
{
	struct k_sigaction act = {}, old;
	unsigned int i, sig;
	int err;

	if (!signum || signum >= ARRAY_SIZE(darwin_signals))
		return -EINVAL;
	sig = darwin_signals[signum];
	if (!sig)
		return -EOPNOTSUPP;
	if (sig == SIGKILL || sig == SIGSTOP)
		return -EINVAL;

	if (new_action) {
		struct macho_sigaction_in user;

		if (copy_from_user(&user, new_action, sizeof(user)))
			return -EFAULT;
		if (user.handler != (unsigned long)SIG_DFL &&
		    user.handler != (unsigned long)SIG_IGN) {
			err = macho_classic_signal_action(user.handler, user.trampoline,
							  user.flags);
			if (err)
				return err;
			act.sa.sa_restorer = (void __user *)(unsigned long)user.trampoline;
		}
		act.sa.sa_handler = (__sighandler_t)(unsigned long)user.handler;
		for (i = 0; i < ARRAY_SIZE(macho_sigaction_flags); i++)
			if (user.flags & BIT(i))
				act.sa.sa_flags |= macho_sigaction_flags[i];
		sigemptyset(&act.sa.sa_mask);
		for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
			if (darwin_signals[i] && (user.mask & BIT(i - 1)))
				sigaddset(&act.sa.sa_mask, darwin_signals[i]);
	}

	if (old_action) {
		struct macho_sigaction_out user = {};

		err = do_sigaction(sig, NULL, &old);
		if (err)
			return err;
		user.handler = (unsigned long)old.sa.sa_handler;
		for (i = 1; i < ARRAY_SIZE(darwin_signals); i++)
			if (darwin_signals[i] && sigismember(&old.sa.sa_mask, darwin_signals[i]))
				user.mask |= BIT(i - 1);
		for (i = 0; i < ARRAY_SIZE(macho_sigaction_flags); i++)
			if (old.sa.sa_flags & macho_sigaction_flags[i])
				user.flags |= BIT(i);
		if (copy_to_user(old_action, &user, sizeof(user)))
			return -EFAULT;
	}

	return new_action ? do_sigaction(sig, &act, NULL) : 0;
}

