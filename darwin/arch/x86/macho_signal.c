// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Signal delivery and sigreturn (UC_TRAD, UC_FLAVOR / SA_SIGINFO, SA_ONSTACK) for x86-64 Darwin. */
#include <linux/darwin_state.h>
#include <linux/macho_errno.h>
#include <linux/macho_ipc.h>
#include <linux/macho_signal.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include <asm/fpu/macho_signal.h>
#include <asm/macho_thread_state.h>
#include <asm/shstk.h>
#include <asm/sighandling.h>
#include <asm/traps.h>

#define DARWIN_UC_TRAD			1
#define DARWIN_UC_FLAVOR		30
#define DARWIN_UC_SET_ALT_STACK		0x40000000U
#define DARWIN_UC_RESET_ALT_STACK	0x80000000U
#define DARWIN_SA_ONSTACK		0x01
#define DARWIN_SA_SIGINFO		0x40
#define DARWIN_SS_ONSTACK		0x0001
#define DARWIN_SI_USER			0x10001
#define DARWIN_SI_QUEUE			0x10002
#define DARWIN_REDZONE_LEN		128UL
#define MACHO_SIGNAL_MAX_DEPTH		32

struct macho_ucontext64 {
	s32 onstack;
	u32 mask;
	u64 stack_pointer, stack_size;
	s32 stack_flags;
	u32 padding;
	u64 link, machine_size, machine_context;
};
static_assert(sizeof(struct macho_ucontext64) == 56);

struct macho_classic_frame {
	u64 return_address;
	struct macho_ucontext64 context;
};

struct macho_siginfo64 {
	s32 signo;
	s32 err_no;
	s32 code;
	s32 pid;
	u32 uid;
	s32 status;
	u64 addr;
	u64 value;
	s64 band;
	u64 pad[7];
};
static_assert(sizeof(struct macho_siginfo64) == 104);

struct macho_mcontext64 {
	struct macho_x86_exception_state64 es;
	struct macho_x86_thread_state64 ss;
	struct macho_x86_float_state64 fs;
};
static_assert(sizeof(struct macho_mcontext64) == 712);

struct macho_mcontext_avx64 {
	struct macho_x86_exception_state64 es;
	struct macho_x86_thread_state64 ss;
	struct macho_x86_avx_state64 fs;
};
static_assert(sizeof(struct macho_mcontext_avx64) == 1032);

struct macho_siginfo_saved {
	bool avx;
	u32 mask_bits;
	size_t mcsize;
	struct macho_mcontext_avx64 mctx;
};

/*
 * Only the delivering thread can replace its stack head. An ordinary fork
 * inherits the interrupted user stack and a reference to its immutable
 * continuation. Threads starting with a new user stack inherit neither.
 */
struct macho_signal_delivery {
	refcount_t refs;
	unsigned int depth;
	struct macho_signal_delivery *previous;
	struct macho_signal_fpu *fpu;
	struct macho_siginfo_saved *siginfo;
	struct pt_regs interrupted;
	sigset_t mask;
	unsigned long context;
	u64 token;
};

static void macho_signal_put(struct macho_signal_delivery *delivery)
{
	while (delivery && refcount_dec_and_test(&delivery->refs)) {
		struct macho_signal_delivery *previous = delivery->previous;

		kfree_sensitive(delivery->siginfo);
		macho_signal_fpu_free(delivery->fpu);
		kfree_sensitive(delivery);
		delivery = previous;
	}
}

void macho_signal_release(struct task_struct *task)
{
	struct darwin_task *dt = darwin_task(task);
	struct macho_signal_delivery *delivery;

	if (!dt)
		return;
	delivery = dt->signal_delivery;
	dt->signal_delivery = NULL;
	macho_signal_put(delivery);
}

int macho_signal_fork(struct task_struct *child)
{
	struct macho_signal_delivery *delivery = darwin_task_ro(current)->signal_delivery;
	const struct macho_signal_delivery *entry;

	for (entry = delivery; entry; entry = entry->previous) {
		if (!macho_signal_fpu_fork_compatible(entry->fpu, child))
			return -EOPNOTSUPP;
	}
	if (delivery) {
		struct darwin_task *cdt = darwin_task_ensure(child);

		if (!cdt)
			return -ENOMEM;
		refcount_inc(&delivery->refs);
		cdt->signal_delivery = delivery;
	}
	return 0;
}

int macho_classic_signal_action(unsigned long handler, unsigned long trampoline, u32 flags)
{
	struct vm_area_struct *action, *entry;

	if (shstk_is_enabled())
		return -EOPNOTSUPP;

	guard(mmap_read_lock)(current->mm);
	action = vma_lookup(current->mm, handler);
	entry = vma_lookup(current->mm, trampoline);
	if (!action || !(action->vm_flags & VM_EXEC) || !entry || !(entry->vm_flags & VM_EXEC))
		return -EFAULT;
	return 0;
}

static void macho_fill_siginfo64(const struct ksignal *ksig,
				 const struct pt_regs *regs,
				 unsigned int signo,
				 struct macho_siginfo64 *out,
				 struct macho_x86_exception_state64 *es)
{
	const kernel_siginfo_t *info = &ksig->info;
	int code = info->si_code;

	*out = (struct macho_siginfo64){
		.signo = signo,
		.err_no = info->si_errno ?
			  macho_errno(-(long)abs(info->si_errno)) : 0,
		.addr = regs->ip,
	};
	out->pad[0] = regs->sp;

	if (code <= 0) {
		out->pid = info->si_pid;
		out->uid = info->si_uid;
		out->code = (code == SI_QUEUE) ? DARWIN_SI_QUEUE :
						 DARWIN_SI_USER;
		if (code == SI_QUEUE || code == SI_TIMER || code == SI_MESGQ)
			out->value = (unsigned long)info->si_ptr;
		return;
	}

	switch (ksig->sig) {
	case SIGCHLD:
		out->pid = info->si_pid;
		out->uid = info->si_uid;
		out->code = (code >= CLD_EXITED && code <= CLD_CONTINUED) ?
			    code : 0;
		if (code == CLD_EXITED)
			out->status = info->si_status;
		else
			out->status = macho_signal_from_linux(info->si_status) ?:
				      info->si_status;
		break;
	case SIGSEGV:
		out->addr = (unsigned long)info->si_addr;
		out->code = (code == SEGV_MAPERR) ? 1 :
			    (code == SEGV_ACCERR) ? 2 : 0;
		es->trap = X86_TRAP_PF;
		es->error = (u32)current->thread.error_code;
		es->fault_address = out->addr;
		break;
	case SIGBUS:
		out->addr = (unsigned long)info->si_addr;
		out->code = (code >= BUS_ADRALN && code <= BUS_OBJERR) ?
			    code : 2;
		es->trap = X86_TRAP_PF;
		es->error = (u32)current->thread.error_code;
		es->fault_address = out->addr;
		break;
	case SIGILL: {
		static const s32 ill_map[] = {
			[ILL_ILLOPC] = 1, [ILL_ILLOPN] = 4, [ILL_ILLADR] = 5,
			[ILL_ILLTRP] = 2, [ILL_PRVOPC] = 3, [ILL_PRVREG] = 6,
			[ILL_COPROC] = 7, [ILL_BADSTK] = 8,
		};

		out->code = (code > 0 && code < ARRAY_SIZE(ill_map)) ?
			    ill_map[code] : 0;
		es->trap = X86_TRAP_UD;
		break;
	}
	case SIGFPE: {
		static const s32 fpe_map[] = {
			[FPE_INTDIV] = 7, [FPE_INTOVF] = 8, [FPE_FLTDIV] = 1,
			[FPE_FLTOVF] = 2, [FPE_FLTUND] = 3, [FPE_FLTRES] = 4,
			[FPE_FLTINV] = 5, [FPE_FLTSUB] = 6,
		};

		out->code = (code > 0 && code < ARRAY_SIZE(fpe_map)) ?
			    fpe_map[code] : 0;
		es->trap = X86_TRAP_DE;
		break;
	}
	case SIGTRAP:
		out->code = ((code & 0xffff) == TRAP_TRACE) ? 2 : 1;
		es->trap = X86_TRAP_BP;
		break;
	default:
		break;
	}
}

int macho_setup_signal(struct ksignal *ksig, struct pt_regs *regs)
{
	struct darwin_task *dt = darwin_task_ensure(current);
	struct macho_signal_delivery *parent = dt ? dt->signal_delivery : NULL;
	unsigned int signo = macho_signal_from_linux(ksig->sig);
	bool want_siginfo = (ksig->ka.sa.sa_flags & SA_SIGINFO) != 0;
	bool oonstack = on_sig_stack(regs->sp);
	struct macho_signal_delivery *delivery;
	u32 mask_bits = 0;

	if (!signo || !ksig->ka.sa.sa_restorer || !user_64bit_mode(regs) ||
	    shstk_is_enabled() || (parent && parent->depth == MACHO_SIGNAL_MAX_DEPTH))
		return -EOPNOTSUPP;
	if (!dt)
		return -ENOMEM;

	delivery = kzalloc_obj(*delivery, GFP_KERNEL_ACCOUNT);
	if (!delivery)
		return -ENOMEM;
	delivery->fpu = macho_signal_fpu_save();
	if (IS_ERR(delivery->fpu)) {
		int err = PTR_ERR(delivery->fpu);

		kfree(delivery);
		return err;
	}
	delivery->interrupted = *regs;
	delivery->mask = *sigmask_to_save();
	for (unsigned int darwin = 1; darwin <= 31; darwin++) {
		int sig = macho_signal_to_linux(darwin);

		if (sig > 0 && sigismember(&delivery->mask, sig))
			mask_bits |= BIT(darwin - 1);
	}

	if (!want_siginfo) {
		struct macho_classic_frame __user *frame;
		struct macho_classic_frame view = {
			.return_address = U64_MAX,
			.context = {
				.onstack = oonstack ? 1 : 0,
				.mask = mask_bits,
				.stack_flags = oonstack ? DARWIN_SS_ONSTACK : 0,
			},
		};
		void __user *fp;

		if ((ksig->ka.sa.sa_flags & SA_ONSTACK) &&
		    sas_ss_flags(regs->sp) == 0)
			view.context.stack_size = current->sas_ss_size;

		frame = get_sigframe(ksig, regs, sizeof(*frame), &fp);
		view.context.stack_pointer = (unsigned long)frame;
		if (frame == (void __user *)-1L ||
		    copy_to_user(frame, &view, sizeof(view)))
			goto err_fault;

		refcount_set(&delivery->refs, 1);
		delivery->previous = parent;
		delivery->depth = parent ? parent->depth + 1 : 1;
		delivery->context = (unsigned long)&frame->context;
		delivery->token = get_random_u64();
		dt->signal_delivery = delivery;

		regs->ip = (unsigned long)ksig->ka.sa.sa_restorer;
		regs->sp = (unsigned long)frame;
		regs->di = (unsigned long)ksig->ka.sa.sa_handler;
		regs->si = DARWIN_UC_TRAD;
		regs->dx = signo;
		regs->cx = 0;
		regs->r8 = delivery->context;
		regs->r9 = delivery->token;
		return 0;
	}

	{
		struct macho_siginfo_saved *si_saved;
		struct macho_siginfo64 sinfo;
		struct macho_ucontext64 uctx;
		unsigned long sp, stack_size = 0;
		unsigned long ua_uctx, ua_sinfo, ua_mctx, ua_fp;
		u64 retaddr = U64_MAX;
		int err;

		si_saved = kzalloc_obj(*si_saved, GFP_KERNEL_ACCOUNT);
		if (!si_saved) {
			macho_signal_fpu_restore(delivery->fpu);
			macho_signal_fpu_free(delivery->fpu);
			kfree_sensitive(delivery);
			return -ENOMEM;
		}
		delivery->siginfo = si_saved;
		si_saved->mask_bits = mask_bits;

		macho_x86_thread_state_get(regs, &si_saved->mctx.ss);
		err = macho_x86_float_state_get(&si_saved->mctx.fs.floating,
						si_saved->mctx.fs.ymm_high);
		if (!err) {
			si_saved->avx = true;
			si_saved->mcsize = sizeof(struct macho_mcontext_avx64);
		} else {
			err = macho_x86_float_state_get(&si_saved->mctx.fs.floating,
							NULL);
			if (err) {
				macho_signal_fpu_restore(delivery->fpu);
				kfree_sensitive(si_saved);
				macho_signal_fpu_free(delivery->fpu);
				kfree_sensitive(delivery);
				return err;
			}
			si_saved->avx = false;
			si_saved->mcsize = sizeof(struct macho_mcontext64);
		}

		macho_fill_siginfo64(ksig, regs, signo, &sinfo,
				     &si_saved->mctx.es);

		if ((ksig->ka.sa.sa_flags & SA_ONSTACK) &&
		    sas_ss_flags(regs->sp) == 0) {
			sp = current->sas_ss_sp + current->sas_ss_size;
			stack_size = current->sas_ss_size;
		} else {
			sp = regs->sp;
		}

		if (sp < DARWIN_REDZONE_LEN + sizeof(uctx) + sizeof(sinfo) +
			 si_saved->mcsize + 32UL)
			goto err_fault;

		sp -= DARWIN_REDZONE_LEN;
		ua_uctx = sp - sizeof(uctx);
		ua_sinfo = ua_uctx - sizeof(sinfo);
		ua_mctx = ua_sinfo - si_saved->mcsize;
		ua_fp = round_down(ua_mctx, 16UL) - sizeof(u64);

		uctx = (struct macho_ucontext64){
			.onstack = oonstack ? 1 : 0,
			.mask = mask_bits,
			.stack_pointer = ua_fp,
			.stack_size = stack_size,
			.stack_flags = oonstack ? DARWIN_SS_ONSTACK : 0,
			.link = 0,
			.machine_size = si_saved->mcsize,
			.machine_context = ua_mctx,
		};

		if (copy_to_user((void __user *)ua_fp, &retaddr, sizeof(retaddr)) ||
		    copy_to_user((void __user *)ua_mctx, &si_saved->mctx,
				 si_saved->mcsize) ||
		    copy_to_user((void __user *)ua_sinfo, &sinfo, sizeof(sinfo)) ||
		    copy_to_user((void __user *)ua_uctx, &uctx, sizeof(uctx)))
			goto err_fault;

		refcount_set(&delivery->refs, 1);
		delivery->previous = parent;
		delivery->depth = parent ? parent->depth + 1 : 1;
		delivery->context = ua_uctx;
		delivery->token = get_random_u64();
		dt->signal_delivery = delivery;

		regs->ip = (unsigned long)ksig->ka.sa.sa_restorer;
		regs->sp = ua_fp;
		regs->di = (unsigned long)ksig->ka.sa.sa_handler;
		regs->si = DARWIN_UC_FLAVOR;
		regs->dx = signo;
		regs->cx = ua_sinfo;
		regs->r8 = ua_uctx;
		regs->r9 = delivery->token;
		return 0;
	}

err_fault:
	macho_signal_fpu_restore(delivery->fpu);
	kfree_sensitive(delivery->siginfo);
	macho_signal_fpu_free(delivery->fpu);
	kfree_sensitive(delivery);
	return -EFAULT;
}

int macho_return_from_signal(struct pt_regs *regs, bool *altstack_only)
{
	struct darwin_task *dt = darwin_task(current);
	struct macho_signal_delivery *delivery = dt ? dt->signal_delivery : NULL;
	const struct pt_regs *saved;
	sigset_t restored_mask;
	int err;

	*altstack_only = false;
	if ((u32)regs->si == DARWIN_UC_SET_ALT_STACK ||
	    (u32)regs->si == DARWIN_UC_RESET_ALT_STACK) {
		*altstack_only = true;
		return 0;
	}

	/* Apple's Intel sigtramp returns UC_FLAVOR even for UC_TRAD entry. */
	if (!delivery || (regs->si != DARWIN_UC_TRAD && regs->si != DARWIN_UC_FLAVOR) ||
	    regs->di != delivery->context || regs->dx != delivery->token ||
	    shstk_is_enabled() || !user_64bit_mode(regs))
		return -EINVAL;

	restored_mask = delivery->mask;
	if (delivery->siginfo) {
		const struct macho_siginfo_saved *si_saved = delivery->siginfo;
		struct macho_mcontext_avx64 *user_mctx;
		struct macho_ucontext64 uctx;
		bool use_avx, ss_changed, fs_changed;
		size_t mc_bytes, fs_bytes;

		if (copy_from_user(&uctx, (const void __user *)delivery->context,
				   sizeof(uctx)))
			return -EFAULT;
		if (uctx.machine_size < sizeof(struct macho_mcontext64))
			return -EINVAL;

		use_avx = si_saved->avx &&
			  uctx.machine_size >= sizeof(struct macho_mcontext_avx64);
		mc_bytes = use_avx ? sizeof(struct macho_mcontext_avx64) :
				     sizeof(struct macho_mcontext64);
		fs_bytes = use_avx ? sizeof(struct macho_x86_avx_state64) :
				     sizeof(struct macho_x86_float_state64);

		user_mctx = kzalloc_obj(*user_mctx, GFP_KERNEL_ACCOUNT);
		if (!user_mctx)
			return -ENOMEM;
		if (copy_from_user(user_mctx, u64_to_user_ptr(uctx.machine_context),
				   mc_bytes)) {
			kfree_sensitive(user_mctx);
			return -EFAULT;
		}

		ss_changed = memcmp(&user_mctx->ss, &si_saved->mctx.ss,
				    sizeof(user_mctx->ss)) != 0;
		fs_changed = memcmp(&user_mctx->fs, &si_saved->mctx.fs,
				    fs_bytes) != 0;

		err = macho_signal_fpu_restore(delivery->fpu);
		if (!err && fs_changed)
			err = macho_x86_float_state_set(
				&user_mctx->fs.floating,
				use_avx ? user_mctx->fs.ymm_high : NULL);
		if (err) {
			kfree_sensitive(user_mctx);
			return err;
		}

		if (uctx.mask != si_saved->mask_bits) {
			for (unsigned int darwin = 1; darwin <= 31; darwin++) {
				int sig = macho_signal_to_linux(darwin);

				if (sig <= 0 || sig == SIGKILL || sig == SIGSTOP)
					continue;
				if (uctx.mask & BIT(darwin - 1))
					sigaddset(&restored_mask, sig);
				else
					sigdelset(&restored_mask, sig);
			}
		}

		if (ss_changed) {
			err = macho_x86_thread_state_set(regs, &user_mctx->ss);
			kfree_sensitive(user_mctx);
			if (err)
				return err;
			current->restart_block.fn = do_no_restart_syscall;
			set_current_blocked(&restored_mask);
			prevent_single_step_upon_eretu(regs);
			macho_restartable_fixup(regs);
			goto pop_delivery;
		}
		kfree_sensitive(user_mctx);
	} else {
		err = macho_signal_fpu_restore(delivery->fpu);
		if (err)
			return err;
	}

	current->restart_block.fn = do_no_restart_syscall;
	set_current_blocked(&restored_mask);

	/*
	 * Only user general registers from the kernel's own interrupted state.
	 * Keep the current privilege flags, selectors and kernel entry metadata.
	 */
	saved = &delivery->interrupted;
	memcpy(regs, saved, offsetof(struct pt_regs, orig_ax));
	regs->orig_ax = -1;
	regs->ip = saved->ip;
	regs->sp = saved->sp;
	regs->flags = (regs->flags & ~FIX_EFLAGS) | (saved->flags & FIX_EFLAGS);
	prevent_single_step_upon_eretu(regs);
	macho_restartable_fixup(regs);

pop_delivery:
	dt->signal_delivery = delivery->previous;
	if (delivery->previous)
		refcount_inc(&delivery->previous->refs);
	macho_signal_put(delivery);
	return 0;
}
