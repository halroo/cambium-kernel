// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/err.h>
#include <linux/hardirq.h>
#include <linux/regset.h>
#include <linux/slab.h>

#include <asm/fpu/api.h>
#include <asm/fpu/macho_signal.h>
#include <asm/fpu/sched.h>
#include <asm/fpu/signal.h>
#include <asm/macho_thread_state.h>
#include <asm/pkru.h>

#include "context.h"
#include "internal.h"
#include "legacy.h"
#include "xstate.h"

struct macho_signal_fpu {
	u32 pkru;
	u8 data[] __aligned(16);
};

static u64 macho_signal_fpu_xfeatures(const struct macho_signal_fpu *state)
{
	u64 xfeatures;

	memcpy(&xfeatures, state->data +
	       offsetof(struct xregs_state, header.xfeatures), sizeof(xfeatures));
	return xfeatures;
}

bool macho_signal_fpu_fork_compatible(const struct macho_signal_fpu *saved,
				      struct task_struct *child)
{
	return !use_xsave() ||
	       !(macho_signal_fpu_xfeatures(saved) &
		 ~x86_task_fpu(child)->fpstate->user_xfeatures);
}

static bool macho_fpu_available(struct fpu *fpu)
{
	return in_task() && !(current->flags & (PF_KTHREAD | PF_USER_WORKER)) &&
	       cpu_feature_enabled(X86_FEATURE_FPU) && use_fxsr() &&
	       irq_fpu_usable() && !fpu->fpstate->is_guest;
}

static_assert(sizeof(struct macho_x86_float_state64) == 131 * sizeof(u32));
static_assert(offsetof(struct macho_x86_float_state64, xmm) == 168);

static_assert(sizeof(struct macho_x86_avx_state64) == 211 * sizeof(u32));
static_assert(offsetof(struct macho_x86_avx_state64, ymm_high) == 588);
static_assert(sizeof_field(struct macho_x86_avx_state64, ymm_high) == sizeof(struct ymmh_struct));

static bool macho_ymm_available(const struct fpu *fpu)
{
	return use_xsave() && (fpu->fpstate->user_xfeatures & XFEATURE_MASK_YMM);
}

int macho_x86_float_state_get(struct macho_x86_float_state64 *state, u8 *ymm_high)
{
	struct fpu *fpu = x86_task_fpu(current);
	struct fxregs_state fx;

	if (!macho_fpu_available(fpu) || (ymm_high && !macho_ymm_available(fpu)))
		return -EOPNOTSUPP;

	fpregs_lock();
	if (!test_thread_flag(TIF_NEED_FPU_LOAD))
		save_fpregs_to_fpstate(fpu);
	if (use_xsave()) {
		struct membuf buf = { .p = &fx, .left = sizeof(fx) };

		if (ymm_high) {
			const void *ymm = get_xsave_addr(&fpu->fpstate->regs.xsave, XFEATURE_YMM);

			if (ymm)
				memcpy(ymm_high, ymm, sizeof(struct ymmh_struct));
			else
				memset(ymm_high, 0, sizeof(struct ymmh_struct));
		}

		/* Read the initialized value when an XSAVE component is absent. */
		__copy_xstate_to_uabi_buf(buf, fpu->fpstate,
					 XFEATURE_MASK_FPSSE, 0, XSTATE_COPY_FX);
		/* MXCSR also belongs to the state used by the YMM component. */
		if (fpu->fpstate->regs.xsave.header.xfeatures & XFEATURE_MASK_YMM)
			fx.mxcsr = fpu->fpstate->regs.fxsave.mxcsr;
	} else {
		fx = fpu->fpstate->regs.fxsave;
	}
	fpregs_unlock();

	*state = (struct macho_x86_float_state64) {
		.control = fx.cwd,
		.status = fx.swd,
		.tag = fx.twd,
		.opcode = fx.fop,
		.instruction_low = lower_32_bits(fx.rip),
		.instruction_high = upper_32_bits(fx.rip),
		.operand_low = lower_32_bits(fx.rdp),
		.operand_high = upper_32_bits(fx.rdp),
		.mxcsr = fx.mxcsr,
		.mxcsr_mask = mxcsr_feature_mask,
	};
	/* The upper six bytes of each x87 register slot are reserved. */
	for (unsigned int i = 0; i < ARRAY_SIZE(state->stmm); i++)
		memcpy(state->stmm[i], &fx.st_space[i * 4], 10);
	memcpy(state->xmm, fx.xmm_space, sizeof(state->xmm));
	return 0;
}

int macho_x86_float_state_set(const struct macho_x86_float_state64 *state, const u8 *ymm_high)
{
	struct fpu *fpu = x86_task_fpu(current);
	struct fxregs_state *fx;
	struct xregs_state *xsave;
	const size_t ymm_size = sizeof(struct ymmh_struct);

	if (!macho_fpu_available(fpu) || (ymm_high && !macho_ymm_available(fpu)))
		return -EOPNOTSUPP;

	fpregs_lock();
	/* Preserve live state outside the components controlled by this flavor. */
	if (!test_thread_flag(TIF_NEED_FPU_LOAD))
		save_fpregs_to_fpstate(fpu);
	xsave = &fpu->fpstate->regs.xsave;
	if (ymm_high && memchr_inv(ymm_high, 0, ymm_size)) {
		u64 saved_features = xsave->header.xfeatures;
		void *ymm;

		/* Locate the component even if the previous state was initialized. */
		xsave->header.xfeatures |= XFEATURE_MASK_YMM;
		ymm = get_xsave_addr(xsave, XFEATURE_YMM);
		if (!ymm) {
			xsave->header.xfeatures = saved_features;
			fpregs_unlock();
			return -EOPNOTSUPP;
		}
		memcpy(ymm, ymm_high, ymm_size);
	} else if (use_xsave() &&
		   (ymm_high || !(xsave->header.xfeatures & XFEATURE_MASK_AVX512))) {
		/* Legacy FLOAT resets YMM on AVX state, but preserves AVX-512 state. */
		xsave->header.xfeatures &= ~XFEATURE_MASK_YMM;
	}
	fx = &fpu->fpstate->regs.fxsave;
	fx->cwd = state->control;
	fx->swd = state->status;
	fx->twd = state->tag;
	fx->fop = state->opcode;
	fx->rip = ((u64)state->instruction_high << 32) | state->instruction_low;
	fx->rdp = ((u64)state->operand_high << 32) | state->operand_low;
	/* Darwin masks reserved MXCSR bits and accepts the remaining value. */
	fx->mxcsr = state->mxcsr & mxcsr_feature_mask;
	fx->mxcsr_mask = mxcsr_feature_mask;
	memset(fx->st_space, 0, sizeof(fx->st_space));
	for (unsigned int i = 0; i < ARRAY_SIZE(state->stmm); i++)
		memcpy(&fx->st_space[i * 4], state->stmm[i], 10);
	memcpy(fx->xmm_space, state->xmm, sizeof(state->xmm));

	if (use_xsave())
		xsave->header.xfeatures |= XFEATURE_MASK_FPSSE;

	__fpu_invalidate_fpregs_state(fpu);
	set_thread_flag(TIF_NEED_FPU_LOAD);
	fpregs_unlock();
	return 0;
}

struct macho_signal_fpu *macho_signal_fpu_save(void)
{
	struct fpu *fpu = x86_task_fpu(current);
	struct macho_signal_fpu *state;
	unsigned int size;
	struct membuf buf;

	if (!macho_fpu_available(fpu))
		return ERR_PTR(-EOPNOTSUPP);

	size = use_xsave() ? fpu->fpstate->user_size :
			     sizeof(fpu->fpstate->regs.fxsave);
	state = kvzalloc(struct_size(state, data, size), GFP_KERNEL_ACCOUNT);
	if (!state)
		return ERR_PTR(-ENOMEM);

	fpregs_lock();
	if (!test_thread_flag(TIF_NEED_FPU_LOAD))
		save_fpregs_to_fpstate(fpu);

	/*
	 * PKRU is switched eagerly, so thread.pkru can be stale for
	 * current even if the XSAVE image is otherwise up to date.
	 */
	state->pkru = read_pkru();
	if (use_xsave()) {
		buf = (struct membuf){ .p = state->data, .left = size };
		__copy_xstate_to_uabi_buf(buf, fpu->fpstate,
					 fpu->fpstate->user_xfeatures, state->pkru,
					 XSTATE_COPY_XSAVE);
	} else {
		memcpy(state->data, &fpu->fpstate->regs.fxsave, size);
	}
	fpregs_unlock();

	return state;
}

int macho_signal_fpu_restore(const struct macho_signal_fpu *state)
{
	struct fpu *fpu = x86_task_fpu(current);
	const struct fxregs_state *fx = (const void *)state->data;
	u64 xfeatures = 0;
	u32 pkru = state->pkru;
	int ret = 0;

	if (!macho_fpu_available(fpu))
		return -EOPNOTSUPP;

	if (use_xsave()) {
		xfeatures = macho_signal_fpu_xfeatures(state);
		/* A fork child may lack a dynamically allocated component. */
		if (xfeatures & ~fpu->fpstate->user_xfeatures)
			return -EOPNOTSUPP;
	} else if (fx->mxcsr & ~mxcsr_feature_mask) {
		return -EINVAL;
	}

	fpregs_lock();
	/*
	 * Keep live supervisor state (including CET) before replacing the
	 * user components. The converter leaves the supervisor bits intact.
	 */
	if (!test_thread_flag(TIF_NEED_FPU_LOAD) && xfeatures_mask_supervisor())
		save_fpregs_to_fpstate(fpu);

	if (use_xsave())
		ret = copy_uabi_from_kernel_to_xstate(fpu->fpstate, state->data,
						     &pkru);
	else
		memcpy(&fpu->fpstate->regs.fxsave, fx, sizeof(*fx));

	if (!ret) {
		/*
		 * Use the normal return-to-user load path, which applies the
		 * task's XFD settings. PKRU is excluded from that load.
		 */
		__fpu_invalidate_fpregs_state(fpu);
		set_thread_flag(TIF_NEED_FPU_LOAD);
		if (!(xfeatures & XFEATURE_MASK_PKRU))
			pkru = state->pkru;
		current->thread.pkru = pkru;
		write_pkru(pkru);
	}
	fpregs_unlock();
	return ret;
}

void macho_signal_fpu_free(struct macho_signal_fpu *state)
{
	kvfree(state);
}
