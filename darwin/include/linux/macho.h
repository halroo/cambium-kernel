/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_H
#define _LINUX_MACHO_H

#include <linux/compiler_types.h>
#include <linux/errno.h>
#include <linux/types.h>

struct inode;
struct macho_inode_cs;

#ifdef CONFIG_BINFMT_MACHO
void macho_inode_cs_free(struct inode *inode);
void macho_inode_cs_invalidate(struct inode *inode);
u32 macho_trustcache_generation(void);
u32 macho_recovery_categories(const u8 cdhash[20]);
long macho_fsgetpath_ext(char __user *dest, size_t size,
			 const u32 __user *volume, u64 object, u32 options);
int macho_getattrlistat(int dirfd, const char __user *filename,
			const void __user *attrs, void __user *dest,
			size_t size, unsigned long options);
#else
static inline void macho_inode_cs_free(struct inode *inode)
{
}
static inline void macho_inode_cs_invalidate(struct inode *inode)
{
}
static inline long macho_fsgetpath_ext(char __user *dest, size_t size,
				       const u32 __user *volume, u64 object,
				       u32 options)
{
	return -ENOSYS;
}
static inline int macho_getattrlistat(int dirfd, const char __user *filename,
				      const void __user *attrs,
				      void __user *dest, size_t size,
				      unsigned long options)
{
	return -ENOSYS;
}
#endif

#endif /* _LINUX_MACHO_H */
