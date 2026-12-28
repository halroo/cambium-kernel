/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * DSMOS protected Mach-O segment (SG_PROTECTED_VERSION_1) validation,
 * platform-binary admission, 512-bit Blowfish-CBC page transformation,
 * and decoupled private anonymous VMA population.
 */
#ifndef _LINUX_MACHO_PROTECTED_H
#define _LINUX_MACHO_PROTECTED_H

#include <linux/errno.h>
#include <linux/types.h>

struct file;
struct list_head;

#ifndef SG_PROTECTED_VERSION_1
#define SG_PROTECTED_VERSION_1		0x8U
#endif

#define DSMOS_PAGE_SIZE			4096UL
#define APPLE_UNPROTECTED_HEADER_SIZE	(3UL * DSMOS_PAGE_SIZE)
#define DSMOS_CRYPT_OPS_BLOWFISH	((void *)(uintptr_t)0x2e69cf40UL)
#define DSMOS_CRYPT_OPS_LEGACY_AES	((void *)(uintptr_t)0xc2286295UL)

#ifdef CONFIG_BINFMT_MACHO
int dsmos_page_transform(const void *from, void *to,
			 unsigned long long src_offset, void *ops);

bool macho_segment_is_protected_active(u64 fileoff, u64 filesize,
				       u64 vmsize, u32 flags);

int macho_protected_validate_segment(loff_t slice_start, loff_t slice_size,
				     u64 vmaddr, u64 vmsize,
				     u64 fileoff, u64 filesize,
				     u32 initprot, u32 maxprot, u32 flags);

int macho_validate_encryption_info(const void *cmd_buf, u64 slice_size);

int macho_protected_admit(bool has_active_protected, int platform_binary);

int macho_protected_mmap_check(struct file *file, loff_t slice_start,
			       u64 fileoff, u64 filesize, u32 initprot);

int macho_protected_mmap_locked(struct file *file, unsigned long target,
				loff_t slice_start, u64 fileoff,
				u64 filesize, u32 initprot, u32 maxprot,
				unsigned long *populate,
				struct list_head *uf);

int macho_protected_populate_segment(struct file *file, unsigned long target,
				     loff_t slice_start, u64 fileoff,
				     u64 filesize, u64 vmsize,
				     u32 initprot, u32 maxprot, u32 flags);
#else
static inline int dsmos_page_transform(const void *from, void *to,
				       unsigned long long src_offset,
				       void *ops)
{
	return -ENOSYS;
}

static inline bool macho_segment_is_protected_active(u64 fileoff, u64 filesize,
						     u64 vmsize, u32 flags)
{
	return false;
}

static inline int macho_protected_validate_segment(loff_t slice_start,
						   loff_t slice_size,
						   u64 vmaddr, u64 vmsize,
						   u64 fileoff, u64 filesize,
						   u32 initprot, u32 maxprot,
						   u32 flags)
{
	return (flags & SG_PROTECTED_VERSION_1) ? -ENOEXEC : 0;
}

static inline int macho_validate_encryption_info(const void *cmd_buf,
						 u64 slice_size)
{
	return -ENOEXEC;
}

static inline int macho_protected_admit(bool has_active_protected,
					int platform_binary)
{
	return has_active_protected ? -EACCES : 0;
}

static inline int macho_protected_mmap_check(struct file *file,
					     loff_t slice_start,
					     u64 fileoff, u64 filesize,
					     u32 initprot)
{
	return -ENOEXEC;
}

static inline int macho_protected_mmap_locked(struct file *file,
					      unsigned long target,
					      loff_t slice_start,
					      u64 fileoff, u64 filesize,
					      u32 initprot, u32 maxprot,
					      unsigned long *populate,
					      struct list_head *uf)
{
	return -ENOEXEC;
}

static inline int macho_protected_populate_segment(struct file *file,
						   unsigned long target,
						   loff_t slice_start,
						   u64 fileoff, u64 filesize,
						   u64 vmsize, u32 initprot,
						   u32 maxprot, u32 flags)
{
	return -ENOEXEC;
}
#endif /* CONFIG_BINFMT_MACHO */

#endif /* _LINUX_MACHO_PROTECTED_H */
