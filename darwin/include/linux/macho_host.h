/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_HOST_H
#define _LINUX_MACHO_HOST_H

#include <linux/errno.h>
#include <linux/types.h>

#define MACH_CPU_TYPE_X86		7
#define MACH_CPU_TYPE_X86_64		0x01000007
#define MACH_CPU_SUBTYPE_MASK		0xff000000
#define MACH_CPU_SUBTYPE_X86_64_ALL	3
#define MACH_CPU_SUBTYPE_X86_ARCH1	4
#define MACH_CPU_SUBTYPE_X86_64_H	8

struct macho_host_basic_info {
	u32 max_cpus, avail_cpus, memory_size;
	u32 cpu_type, cpu_subtype, cpu_threadtype;
	u32 physical_cpu, physical_cpu_max, logical_cpu, logical_cpu_max;
	u64 max_mem;
};

void macho_host_basic_info(struct macho_host_basic_info *info);
bool macho_cpu_has_avx_state(void);
bool macho_cpu_has_avx512_state(void);
unsigned int macho_cpu_grade(u32 type, u32 subtype);

#ifdef CONFIG_BINFMT_MACHO
u32 macho_cpu_family(void);
int macho_max_processes(void);
const char *macho_host_uuid_string(void);
long macho_gethostuuid(u8 __user *uuid_buf, const void __user *timeoutp);
long macho_sysctl(const int __user *name, unsigned int count,
		  void __user *old, size_t __user *oldlen,
		  const void __user *new, size_t newlen);
long macho_sysctlbyname(const char __user *name, size_t namelen,
		       void __user *old, size_t __user *oldlen,
		       const void __user *new, size_t newlen);
#else
static inline u32 macho_cpu_family(void)
{
	return 0;
}

static inline long macho_gethostuuid(u8 __user *uuid_buf, const void __user *timeoutp)
{
	return -ENOSYS;
}

static inline long macho_sysctl(const int __user *name, unsigned int count,
				 void __user *old, size_t __user *oldlen,
				 const void __user *new, size_t newlen)
{
	return -ENOSYS;
}

static inline long macho_sysctlbyname(const char __user *name, size_t namelen,
				     void __user *old, size_t __user *oldlen,
				     const void __user *new, size_t newlen)
{
	return -ENOSYS;
}
#endif

#endif
