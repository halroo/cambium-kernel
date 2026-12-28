// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin x86-64 thread lifecycle, signal EINTR/frame hooks, and debug traps.
 */
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/irqflags.h>
#include <linux/macho_ipc.h>
#include <linux/macho_proc.h>
#include <linux/macho_pthread.h>
#include <linux/macho_sched.h>
#include <linux/macho_signal.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <asm/processor-flags.h>
#include <asm/segment.h>
#include <asm/traps.h>

void darwin_x86_ret_from_fork(struct pt_regs *regs)
{
	if (darwin_task_ro(current)->thread_port)
		macho_workloop_first_run(regs);
}

void darwin_x86_copy_thread_regs(struct task_struct *p, struct pt_regs *childregs,
				 const struct kernel_clone_args *args)
{
	const struct darwin_clone_args *dargs = args->darwin;
	struct darwin_task *dt = darwin_task(p);

	if (dargs && dargs->start) {
		const struct macho_user_thread *start = dargs->start;

		*childregs = (struct pt_regs) {
			.ip = start->ip, .sp = start->sp,
			.di = start->args[0], .si = start->args[1],
			.dx = start->args[2], .cx = start->args[3],
			.r8 = start->args[4], .r9 = start->args[5],
			.orig_ax = -1, .cs = __USER_CS, .ss = __USER_DS,
			.flags = X86_EFLAGS_FIXED | X86_EFLAGS_IF,
		};
		p->thread.fsindex = 0;
		p->thread.fsbase = 0;
		p->thread.gsindex = 0;
		p->thread.gsbase = start->gs;
		if (dt)
			dt->thread_port = start->port;
	} else if (dt) {
		dt->thread_port = 0;
		if (dt->unixlib_thread) {
			p->thread.gsindex = 0;
			p->thread.gsbase = 0;
		}
	}
}

int darwin_x86_copy_thread_fork(struct task_struct *p, u64 clone_flags,
				const struct kernel_clone_args *args)
{
	if (!(clone_flags & CLONE_VM) && !args->stack && !args->fn)
		return macho_signal_fork(p);
	return 0;
}

void darwin_x86_flush_thread(struct task_struct *tsk)
{
	macho_sched_exec_reset();
	macho_signal_release(tsk);
}

bool darwin_x86_signal_eintr(struct pt_regs *regs)
{
	if (darwin_mm_is_macho(current->mm) && ((u32)regs->orig_ax >> 24) == 2) {
		regs->ax = EINTR; /* Darwin EINTR is also 4. */
		regs->flags |= X86_EFLAGS_CF;
		return true;
	}
	return false;
}

bool darwin_x86_handle_signal_frame(struct ksignal *ksig, struct pt_regs *regs, bool *failed)
{
	if (!darwin_mm_is_macho(current->mm))
		return false;
	if (darwin_task_ro(current)->internal_thread ||
	    darwin_task_ro(current)->unixlib_thread || ksig->sig >= 32)
		return false;
	*failed = macho_setup_signal(ksig, regs) < 0;
	return true;
}

/* Match Darwin's machine exception codes for single-step and INT3. */
bool darwin_x86_debug_trap(struct pt_regs *regs, unsigned int trap)
{
	const u64 codes[] = { trap == X86_TRAP_DB ? 1 : 2, 0 };
	enum macho_exception_result result;

	/* Pair with the loader publishing the Mach address space. */
	if (irqs_disabled() || !darwin_mm_is_macho(current->mm))
		return false;

	current->thread.trap_nr = trap;
	current->thread.error_code = 0;
	result = macho_exception_raise(regs, MACHO_EXC_BREAKPOINT, codes,
				       ARRAY_SIZE(codes),
				       macho_ptrace_signal_epoch(current), NULL);
	return result == MACHO_EXCEPTION_HANDLED || fatal_signal_pending(current);
}
