/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_WAIT_H
#define _LINUX_MACHO_WAIT_H

#include <linux/types.h>

#define DARWIN_WAIT4		0x02000007
#define DARWIN_WAIT4_NOCANCEL	0x02000190
#define DARWIN_WAITID		0x020000ad
#define DARWIN_WAITID_NOCANCEL	0x020001a0

static inline bool macho_wait4_nr(int nr)
{
	return nr == DARWIN_WAIT4 || nr == DARWIN_WAIT4_NOCANCEL;
}

static inline bool macho_waitid_nr(int nr)
{
	return nr == DARWIN_WAITID || nr == DARWIN_WAITID_NOCANCEL;
}

long macho_waitid(int which, pid_t id, void __user *info, unsigned int options);
int macho_wait_status(int status);
long macho_getrusage(int who, void __user *usage);
long macho_wait4(pid_t pid, int __user *status, unsigned int options, void __user *rusage);

#endif
