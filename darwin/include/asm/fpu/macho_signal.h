/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _ASM_X86_FPU_MACHO_SIGNAL_H
#define _ASM_X86_FPU_MACHO_SIGNAL_H

#include <linux/types.h>

struct macho_signal_fpu;
struct task_struct;

/* Save and restore the calling thread's user FPU state. */
struct macho_signal_fpu *macho_signal_fpu_save(void);
int macho_signal_fpu_restore(const struct macho_signal_fpu *state);
void macho_signal_fpu_free(struct macho_signal_fpu *state);

/* Call after fpu_clone() and before making the child runnable. */
bool macho_signal_fpu_fork_compatible(const struct macho_signal_fpu *saved,
				      struct task_struct *child);

#endif /* _ASM_X86_FPU_MACHO_SIGNAL_H */
