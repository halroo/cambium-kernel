/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_RESOURCE_H
#define _LINUX_MACHO_RESOURCE_H

#include <linux/resource.h>

long macho_getrlimit(unsigned int resource, void __user *rlim);
long macho_setrlimit_nofile(const void __user *rlim);
long macho_proc_rlimit_control(pid_t pid, unsigned int flavor);
long macho_iopolicysys(int cmd, void __user *arg);
bool macho_dataless_policy_valid(u32 policy);
void macho_dataless_exec(bool spawned, u32 policy);
#ifdef CONFIG_BINFMT_MACHO
int macho_getpriority(int which, u32 who, int *value);
long macho_setpriority(int which, u32 who, int prio);
#else
static inline int macho_getpriority(int which, u32 who, int *value)
{
	return -ENOSYS;
}
static inline long macho_setpriority(int which, u32 who, int prio)
{
	return -ENOSYS;
}
#endif

#endif
