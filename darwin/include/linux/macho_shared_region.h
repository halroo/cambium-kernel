/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SHARED_REGION_H
#define _LINUX_MACHO_SHARED_REGION_H

#include <linux/errno.h>
#include <linux/types.h>

#define DARWIN_SHARED_REGION_CHECK	0x02000126
#define DARWIN_SHARED_REGION_MAP	0x02000218

/* XNU x86_64 shared region, including all permitted cache slides. */
#define MACHO_SHARED_REGION_START	0x7ff800000000UL
#define MACHO_SHARED_REGION_END		0x7ffffe000000UL

#ifdef CONFIG_BINFMT_MACHO
long macho_shared_region_check(u64 __user *address);
long macho_shared_region_map(u32 nfiles, const void __user *files,
			    u32 nmaps, const void __user *maps);
#else
static inline long macho_shared_region_check(u64 __user *address)
{
	return -ENOSYS;
}

static inline long macho_shared_region_map(u32 nfiles, const void __user *files,
					   u32 nmaps, const void __user *maps)
{
	return -ENOSYS;
}
#endif

#endif
