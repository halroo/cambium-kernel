// SPDX-License-Identifier: GPL-2.0
/*
 * linux/fs/ext4/xattr_trusted.c
 * Handler for trusted extended attributes.
 *
 * Copyright (C) 2003 by Andreas Gruenbacher, <a.gruenbacher@computer.org>
 */

#include <linux/string.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include "ext4_jbd2.h"
#include "ext4.h"
#include "xattr.h"

static bool
ext4_xattr_trusted_list(struct dentry *dentry)
{
	return capable(CAP_SYS_ADMIN);
}

static int
ext4_xattr_trusted_get(const struct xattr_handler *handler,
		       struct dentry *unused, struct inode *inode,
		       const char *name, void *buffer, size_t size)
{
	return ext4_xattr_get(inode, EXT4_XATTR_INDEX_TRUSTED,
			      name, buffer, size);
}

static int
ext4_xattr_trusted_set(const struct xattr_handler *handler,
		       struct mnt_idmap *idmap,
		       struct dentry *unused, struct inode *inode,
		       const char *name, const void *value,
		       size_t size, int flags)
{
	bool macho_flags = !strcmp(name, MACHO_BSD_FLAGS_XATTR_NAME);
	int error;

#ifdef CONFIG_BINFMT_MACHO
	if (!strcmp(name, EXT4_DARWIN_ACL_XATTR_NAME))
		return -EPERM;
#endif
	if ((inode->i_sb->s_iflags & SB_I_MACHO_BSD_FLAGS) && macho_flags)
		return -EPERM;

#ifdef CONFIG_BINFMT_MACHO
	if (macho_flags)
		ext4_macho_invalidate_bsd_flags(inode);
#endif
	error = ext4_xattr_set(inode, EXT4_XATTR_INDEX_TRUSTED,
			       name, value, size, flags);
#ifdef CONFIG_BINFMT_MACHO
	if (macho_flags)
		ext4_macho_invalidate_bsd_flags(inode);
#endif
	return error;
}

const struct xattr_handler ext4_xattr_trusted_handler = {
	.prefix	= XATTR_TRUSTED_PREFIX,
	.list	= ext4_xattr_trusted_list,
	.get	= ext4_xattr_trusted_get,
	.set	= ext4_xattr_trusted_set,
};
