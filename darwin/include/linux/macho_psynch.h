/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_PSYNCH_H
#define _LINUX_MACHO_PSYNCH_H

#include <linux/errno.h>
#include <linux/types.h>

#define DARWIN_PSYNCH_MUTEXWAIT	0x0200012d
#define DARWIN_PSYNCH_MUTEXDROP	0x0200012e
#define DARWIN_PSYNCH_CVBROAD	0x0200012f
#define DARWIN_PSYNCH_CVSIGNAL	0x02000130
#define DARWIN_PSYNCH_CVWAIT	0x02000131
#define DARWIN_PSYNCH_RW_RDLOCK	0x02000132
#define DARWIN_PSYNCH_RW_WRLOCK	0x02000133
#define DARWIN_PSYNCH_RW_UNLOCK	0x02000134
#define DARWIN_PSYNCH_CVCLRPOST	0x02000138

struct mm_struct;

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_FUTEX)
long macho_psynch_mutex(void __user *mutex, u32 mgen, u32 ugen, u64 owner,
		       u32 options, bool drop);
long macho_psynch_cvwait(void __user *cv, u64 lsgen, void __user *mutex,
			u64 mugen, u32 flags, const void __user *timeout);
long macho_psynch_cvbroad(void __user *cv, u64 lsgen, u64 udgen, u32 flags);
long macho_psynch_cvsignal(void __user *cv, u64 lsgen, u32 ugen, u32 thread,
			  const u32 __user *user_flags);
long macho_psynch_cvclrprepost(void __user *cv, u32 limit, u32 flags);
long macho_psynch_rw(void __user *lock, u32 lgen, u32 ugen, u32 sgen,
		     u32 flags, unsigned int operation);
void macho_psynch_rw_exit(struct mm_struct *mm);
void macho_psynch_exit(struct mm_struct *mm);
#else
static inline long macho_psynch_mutex(void __user *mutex, u32 mgen, u32 ugen, u64 owner,
				      u32 options, bool drop)
{
	return -EOPNOTSUPP;
}
static inline long macho_psynch_cvwait(void __user *cv, u64 lsgen, void __user *mutex,
				      u64 mugen, u32 flags, const void __user *timeout)
{
	return -EOPNOTSUPP;
}

static inline long macho_psynch_cvbroad(void __user *cv, u64 lsgen, u64 udgen, u32 flags)
{
	return -EOPNOTSUPP;
}

static inline long macho_psynch_cvsignal(void __user *cv, u64 lsgen, u32 ugen, u32 thread,
					 const u32 __user *user_flags)
{
	return -EOPNOTSUPP;
}
static inline long macho_psynch_cvclrprepost(void __user *cv, u32 limit, u32 flags)
{
	return -EOPNOTSUPP;
}

static inline long macho_psynch_rw(void __user *lock, u32 lgen, u32 ugen, u32 sgen,
				  u32 flags, unsigned int operation)
{
	return -EOPNOTSUPP;
}

static inline void macho_psynch_exit(struct mm_struct *mm) { }
#endif

#endif
