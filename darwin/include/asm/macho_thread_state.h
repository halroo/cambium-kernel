/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _ASM_X86_MACHO_THREAD_STATE_H
#define _ASM_X86_MACHO_THREAD_STATE_H

#include <linux/types.h>

struct pt_regs;

/* Darwin x86_THREAD_STATE64, in MIG wire order. */
struct macho_x86_thread_state64 {
	u64 rax, rbx, rcx, rdx, rdi, rsi, rbp, rsp;
	u64 r8, r9, r10, r11, r12, r13, r14, r15;
	u64 rip, rflags, cs, fs, gs;
};

/* Darwin's 32-bit-aligned wrapper around the legacy FXSAVE64 image. */
struct macho_x86_float_state64 {
	u32 reserved[2];
	u16 control, status;
	u8 tag, reserved_tag;
	u16 opcode;
	u32 instruction_low, instruction_high;
	u32 operand_low, operand_high;
	u32 mxcsr, mxcsr_mask;
	u8 stmm[8][16];
	u8 xmm[16][16];
	u8 reserved_tail[96];
	u32 reserved_end;
};

/* Darwin x86_AVX_STATE64 extends the legacy image with the YMM upper halves. */
struct macho_x86_avx_state64 {
	struct macho_x86_float_state64 floating;
	u8 reserved[64];
	u8 ymm_high[16 * 16];
};

/* Darwin x86_EXCEPTION_STATE64. */
struct macho_x86_exception_state64 {
	u16 trap, cpu;
	u32 error;
	u64 fault_address;
};

void macho_x86_thread_state_get(const struct pt_regs *regs,
				struct macho_x86_thread_state64 *state);
int macho_x86_thread_state_set(struct pt_regs *regs,
			       const struct macho_x86_thread_state64 *state);
int macho_x86_float_state_get(struct macho_x86_float_state64 *state, u8 *ymm_high);
int macho_x86_float_state_set(const struct macho_x86_float_state64 *state, const u8 *ymm_high);

#endif
