// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/irqflags.h>
#include <linux/limits.h>
#include <linux/ptrace.h>
#include <asm/fsgsbase.h>
#include <asm/gsseg.h>
#include <asm/macho_thread_state.h>
#include <asm/processor.h>
#include <asm/processor-flags.h>
#include <asm/segment.h>

static_assert(sizeof(struct macho_x86_thread_state64) == 42 * sizeof(u32));

void macho_x86_thread_state_get(const struct pt_regs *regs,
				struct macho_x86_thread_state64 *state)
{
	u16 fs, gs;

	savesegment(fs, fs);
	savesegment(gs, gs);
	*state = (struct macho_x86_thread_state64) {
		.rax = regs->ax, .rbx = regs->bx, .rcx = regs->cx, .rdx = regs->dx,
		.rdi = regs->di, .rsi = regs->si, .rbp = regs->bp, .rsp = regs->sp,
		.r8 = regs->r8, .r9 = regs->r9, .r10 = regs->r10, .r11 = regs->r11,
		.r12 = regs->r12, .r13 = regs->r13, .r14 = regs->r14, .r15 = regs->r15,
		.rip = regs->ip, .rflags = regs->flags, .cs = regs->cs, .fs = fs, .gs = gs,
	};
	if (test_thread_flag(TIF_FORCED_TF))
		state->rflags &= ~X86_EFLAGS_TF;
}

static bool macho_user_selector(u64 selector)
{
	return selector <= U16_MAX && (!selector || (selector & SEGMENT_RPL_MASK) == USER_RPL);
}

static int macho_x86_set_segments(u16 fs, u16 gs)
{
	unsigned long flags, fsbase, gsbase;
	u16 old_fs, old_gs, loaded_fs, loaded_gs;
	int result = 0;

	savesegment(fs, old_fs);
	savesegment(gs, old_gs);
	if (fs == old_fs && gs == old_gs)
		return 0;

	local_irq_save(flags);
	fsbase = x86_fsbase_read_cpu();
	gsbase = x86_gsbase_read_cpu_inactive();
	if (fs != old_fs)
		loadsegment(fs, fs);
	if (gs != old_gs)
		load_gs_index(gs);
	savesegment(fs, loaded_fs);
	savesegment(gs, loaded_gs);

	/* The safe segment loaders clear selectors which cannot be installed. */
	if (loaded_fs != fs || loaded_gs != gs) {
		loadsegment(fs, old_fs);
		load_gs_index(old_gs);
		result = -EINVAL;
	}
	/* Selector writes must preserve the separately managed TLS bases. */
	x86_fsbase_write_cpu(fsbase);
	x86_gsbase_write_cpu_inactive(gsbase);
	local_irq_restore(flags);
	return result;
}

int macho_x86_thread_state_set(struct pt_regs *regs,
			       const struct macho_x86_thread_state64 *state)
{
	const unsigned long user_flags = X86_EFLAGS_CF | X86_EFLAGS_PF | X86_EFLAGS_AF |
		X86_EFLAGS_ZF | X86_EFLAGS_SF | X86_EFLAGS_TF | X86_EFLAGS_DF |
		X86_EFLAGS_OF | X86_EFLAGS_AC | X86_EFLAGS_ID;
	int error;

	if (state->rip >= TASK_SIZE || state->rsp >= TASK_SIZE ||
	    !macho_user_selector(state->fs) || !macho_user_selector(state->gs))
		return -EINVAL;
	error = macho_x86_set_segments(state->fs, state->gs);
	if (error)
		return error;

	/* Mach supplies the user TF directly; retire any previous Linux stepping. */
	user_disable_single_step(current);
	regs->flags = (state->rflags & user_flags) | X86_EFLAGS_IF | X86_EFLAGS_FIXED;
	regs->ax = state->rax;
	regs->bx = state->rbx;
	regs->cx = state->rcx;
	regs->dx = state->rdx;
	regs->di = state->rdi;
	regs->si = state->rsi;
	regs->bp = state->rbp;
	regs->sp = state->rsp;
	regs->r8 = state->r8;
	regs->r9 = state->r9;
	regs->r10 = state->r10;
	regs->r11 = state->r11;
	regs->r12 = state->r12;
	regs->r13 = state->r13;
	regs->r14 = state->r14;
	regs->r15 = state->r15;
	regs->ip = state->rip;
	/* Darwin ignores CS on writes of the ordinary 64-bit thread state. */
	regs->cs = __USER_CS;
	regs->orig_ax = -1;
	return 0;
}
