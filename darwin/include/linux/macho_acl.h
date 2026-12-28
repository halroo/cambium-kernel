/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_ACL_H
#define _LINUX_MACHO_ACL_H

#include <linux/types.h>

struct inode;
struct mnt_idmap;
struct path;

#define MACHO_ACL_READ_DATA	(1U << 1)
#define MACHO_ACL_WRITE_DATA	(1U << 2)
#define MACHO_ACL_APPEND_DATA	(1U << 5)
#define MACHO_ACL_SUPPORTED_RIGHTS (MACHO_ACL_READ_DATA | MACHO_ACL_WRITE_DATA | \
				    MACHO_ACL_APPEND_DATA)
#define MACHO_FILESEC_SIZE	68

size_t macho_acl_export(const struct inode *inode, void *dest);
int macho_acl_setattrlist(const struct path *path, const void *data, size_t size);
long macho_chmod_extended(unsigned long subject, u32 uid, u32 gid, int mode,
			  const void __user *security, bool fd);

#ifdef CONFIG_BINFMT_MACHO
int macho_acl_permission(struct mnt_idmap *idmap, struct inode *inode, int mask);
#else
static inline int macho_acl_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
{
	return 0;
}
#endif
#endif
