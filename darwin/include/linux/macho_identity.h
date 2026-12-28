/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_IDENTITY_H
#define _LINUX_MACHO_IDENTITY_H

#include <linux/errno.h>
#include <linux/types.h>

struct mm_struct;

#ifdef CONFIG_BINFMT_MACHO
long macho_identitysvc(int opcode, unsigned long message);
void macho_identity_exit(struct mm_struct *mm);
#else
static inline long macho_identitysvc(int opcode, unsigned long message)
{
	return -ENOSYS;
}
static inline void macho_identity_exit(struct mm_struct *mm) { }
#endif

#endif
