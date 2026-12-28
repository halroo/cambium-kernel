/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_ULOCK_H
#define _LINUX_MACHO_ULOCK_H

#include <linux/errno.h>
#include <linux/types.h>

#define MACHO_ULOCK_NO_ERRNO	0x01000000U

#ifdef CONFIG_BINFMT_MACHO
long macho_ulock_wait(u32 operation, u32 __user *addr, u64 value, u64 timeout_ns);
long macho_ulock_wake(u32 operation, u32 __user *addr, u64 value);
#else
static inline long macho_ulock_wait(u32 operation, u32 __user *addr, u64 value, u64 timeout_ns)
{
	return -ENOSYS;
}

static inline long macho_ulock_wake(u32 operation, u32 __user *addr, u64 value)
{
	return -ENOSYS;
}
#endif

#endif
