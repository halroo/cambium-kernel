// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/audit.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/macho_apfs.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/xattr.h>

#include "hfs_finder.h"
#include "internal.h"
#if IS_BUILTIN(CONFIG_EXT4_FS)
#include "ext4/ext4.h"
#endif

#define MACHO_XATTR_PREFIX		"user.darwin."
#define MACHO_RESOURCE_FORK_XATTR	"user.darwin.com.apple.ResourceFork"
#define MACHO_HFSPLUS_FINDER_INFO_XATTR	(XATTR_MAC_OSX_PREFIX "com.apple.FinderInfo")
#define MACHO_XATTR_NAME_MAX		127
#define MACHO_XATTR_NOFOLLOW		0x01
#define MACHO_XATTR_CREATE		0x02
#define MACHO_XATTR_REPLACE		0x04
#define MACHO_XATTR_NOSECURITY		0x08
#define MACHO_XATTR_NODEFAULT		0x10
#define MACHO_XATTR_SHOWCOMPRESSION	0x20
#define MACHO_XATTR_NOFOLLOW_ANY	0x40
#define MACHO_XATTR_RESOLVE_BENEATH	0x80

static inline bool macho_is_hfsplus_dentry(const struct dentry *dentry)
{
	return dentry && dentry->d_sb &&
	       (dentry->d_sb->s_magic == 0x482bUL ||
		dentry->d_sb->s_magic == 0x4244UL);
}

static inline bool macho_is_apfs_dentry(const struct dentry *dentry)
{
	return dentry && dentry->d_sb &&
	       dentry->d_sb->s_magic == MACHO_APFS_SUPER_MAGIC;
}

static inline bool macho_is_osx_xattr_dentry(const struct dentry *dentry)
{
	return macho_is_apfs_dentry(dentry) || macho_is_hfsplus_dentry(dentry);
}

static inline bool macho_hfsplus_mode_has_xattr(umode_t mode)
{
	return S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode);
}

static const char *macho_xattr_fs_name(const struct dentry *dentry,
				       const struct xattr_name *user_kname,
				       struct xattr_name *osx_kname)
{
	const size_t user_prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	const char *suffix = user_kname->name + user_prefix;

	if (macho_is_apfs_dentry(dentry)) {
		memcpy(osx_kname->name, XATTR_MAC_OSX_PREFIX,
		       XATTR_MAC_OSX_PREFIX_LEN);
		strscpy(osx_kname->name + XATTR_MAC_OSX_PREFIX_LEN, suffix,
			sizeof(osx_kname->name) - XATTR_MAC_OSX_PREFIX_LEN);
		return osx_kname->name;
	}
	if (!macho_is_hfsplus_dentry(dentry))
		return user_kname->name;
	if (str_has_prefix(suffix, XATTR_USER_PREFIX))
		return suffix;
	memcpy(osx_kname->name, XATTR_MAC_OSX_PREFIX, XATTR_MAC_OSX_PREFIX_LEN);
	strscpy(osx_kname->name + XATTR_MAC_OSX_PREFIX_LEN, suffix,
		sizeof(osx_kname->name) - XATTR_MAC_OSX_PREFIX_LEN);
	return osx_kname->name;
}

static int macho_setxattr_copy_value(struct kernel_xattr_ctx *ctx)
{
	const size_t prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	bool is_rsrc = ctx->kname &&
		       !strcmp(ctx->kname->name + prefix,
			       "com.apple.ResourceFork");
	size_t max_sz = is_rsrc ? SZ_16M : XATTR_SIZE_MAX;

	if (!ctx->size)
		return 0;
	if (ctx->size > max_sz)
		return -E2BIG;

	ctx->kvalue = vmemdup_user(ctx->cvalue, ctx->size);
	if (IS_ERR(ctx->kvalue)) {
		int error = PTR_ERR(ctx->kvalue);

		ctx->kvalue = NULL;
		return error;
	}
	return 0;
}

static bool macho_xattr_valid_name(const char *name, size_t len)
{
	const u8 *s = (const u8 *)name;

	if (!len || len > MACHO_XATTR_NAME_MAX)
		return false;
	for (size_t i = 0; i < len;) {
		u8 lead = s[i++];
		unsigned int extra;

		if (lead < 0x80)
			continue;
		if (lead >= 0xc2 && lead <= 0xdf)
			extra = 1;
		else if (lead >= 0xe0 && lead <= 0xef)
			extra = 2;
		else if (lead >= 0xf0 && lead <= 0xf4)
			extra = 3;
		else
			return false;
		if (extra > len - i ||
		    (lead == 0xe0 && s[i] < 0xa0) ||
		    (lead == 0xed && s[i] >= 0xa0) ||
		    (lead == 0xf0 && s[i] < 0x90) ||
		    (lead == 0xf4 && s[i] >= 0x90))
			return false;
		while (extra--) {
			if ((s[i++] & 0xc0) != 0x80)
				return false;
		}
	}
	return true;
}

static bool macho_xattr_protected(const char *name)
{
	return str_has_prefix(name, "com.apple.system.");
}

static int macho_xattr_lookup_flags(u32 options, bool fd)
{
	const u32 path_options = MACHO_XATTR_NOFOLLOW | MACHO_XATTR_NOFOLLOW_ANY |
				 MACHO_XATTR_RESOLVE_BENEATH;
	int lookup;

	if ((options & (MACHO_XATTR_NOSECURITY | MACHO_XATTR_NODEFAULT)) ||
	    (fd && (options & path_options)))
		return -EINVAL;
	if (options & ~path_options)
		return -EOPNOTSUPP;
	if (options & MACHO_XATTR_NOFOLLOW_ANY)
		lookup = LOOKUP_FOLLOW | LOOKUP_NO_SYMLINKS;
	else
		lookup = options & MACHO_XATTR_NOFOLLOW ? 0 : LOOKUP_FOLLOW;
	if (options & MACHO_XATTR_RESOLVE_BENEATH)
		lookup |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;
	return lookup;
}

static int macho_xattr_import_name(struct xattr_name *kname, const char __user *name,
				   u32 position)
{
	const size_t prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	char *suffix = kname->name + prefix;
	long len;

	memcpy(kname->name, MACHO_XATTR_PREFIX, prefix);
	len = strncpy_from_user(suffix, name, MACHO_XATTR_NAME_MAX + 1);
	if (len < 0)
		return len;
	if (len > MACHO_XATTR_NAME_MAX)
		return -ENAMETOOLONG;
	if (!macho_xattr_valid_name(suffix, len))
		return -EINVAL;
	if (macho_xattr_protected(suffix))
		return -EPERM;
	if (position && strcmp(suffix, "com.apple.ResourceFork"))
		return -EINVAL;
	return 0;
}

static long macho_getxattr_apfs_path(const struct path *path,
				     const struct xattr_name *user_kname,
				     void __user *value, size_t size,
				     u32 position, bool size_only,
				     bool show_compression)
{
	const size_t user_prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	const char *suffix = user_kname->name + user_prefix;
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	void *kvalue = NULL;
	size_t ksize = 0;
	ssize_t ret;
	int err;

	err = security_path_getxattr(path, user_kname->name);
	if (err)
		return err;
	if (!inode)
		return -ENODATA;
	if (!S_ISLNK(inode->i_mode)) {
		err = inode_permission(idmap, inode, MAY_READ);
		if (err)
			return err;
	}
	err = security_inode_getxattr(dentry, user_kname->name);
	if (err)
		return err;

	if (!size_only && size) {
		ksize = min_t(size_t, size, SZ_16M);
		kvalue = kvmalloc(ksize, GFP_KERNEL_ACCOUNT);
		if (!kvalue)
			return -ENOMEM;
	}
	ret = apfs_darwin_getxattr(inode, suffix, kvalue, ksize, position,
				   size_only, show_compression);
	if (ret > 0 && ksize && copy_to_user(value, kvalue, (size_t)ret))
		ret = -EFAULT;
	kvfree(kvalue);
	return ret;
}

static long macho_getxattr_positioned_path(const struct path *path,
					   const struct xattr_name *user_kname,
					   void __user *value,
					   size_t size, u32 position,
					   bool size_only,
					   bool show_compression)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	bool is_hfsplus = macho_is_hfsplus_dentry(dentry);
	struct xattr_name osx_kname;
	const char *fs_name;
	void *kbuf = NULL;
	ssize_t total;
	size_t avail;
	int err;

	if (macho_is_apfs_dentry(dentry))
		return macho_getxattr_apfs_path(path, user_kname, value, size,
						position, size_only,
						show_compression);
	fs_name = macho_xattr_fs_name(dentry, user_kname, &osx_kname);

	err = security_path_getxattr(path, user_kname->name);
	if (err)
		return err;
	total = vfs_getxattr(idmap, dentry, fs_name, NULL, 0);
	if (total < 0) {
		if (is_hfsplus && total == -EOPNOTSUPP &&
		    inode && macho_hfsplus_mode_has_xattr(inode->i_mode))
			return -ENODATA;
		return total;
	}
	if (size_only)
		return total;
	if (!size || position >= (size_t)total)
		return 0;
	kbuf = kvmalloc(total, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	total = vfs_getxattr(idmap, dentry, fs_name, kbuf, total);
	if (total < 0) {
		kvfree(kbuf);
		if (is_hfsplus && total == -EOPNOTSUPP &&
		    inode && macho_hfsplus_mode_has_xattr(inode->i_mode))
			return -ENODATA;
		return total;
	}
	if (position >= (size_t)total) {
		kvfree(kbuf);
		return 0;
	}
	avail = min_t(size_t, size, (size_t)total - position);
	if (copy_to_user(value, (const u8 *)kbuf + position, avail)) {
		kvfree(kbuf);
		return -EFAULT;
	}
	kvfree(kbuf);
	return avail;
}

static long macho_getxattr_hfsplus_path(const struct path *path,
					const struct xattr_name *user_kname,
					void __user *value, size_t size,
					bool size_only)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	struct xattr_name osx_kname;
	const char *fs_name = macho_xattr_fs_name(dentry, user_kname, &osx_kname);
	void *kvalue = NULL;
	size_t ksize = 0;
	ssize_t error;

	error = security_path_getxattr(path, user_kname->name);
	if (error)
		return error;

	if (!strcmp(user_kname->name, MACHO_FINDER_INFO_XATTR)) {
		u8 fi[MACHO_FINDER_INFO_SIZE] = {};

		error = vfs_getxattr(idmap, dentry, fs_name, fi, sizeof(fi));
		if (error < 0) {
			if (error == -EOPNOTSUPP && inode &&
			    macho_hfsplus_mode_has_xattr(inode->i_mode))
				return -ENODATA;
			return error;
		}
		if (error == MACHO_FINDER_INFO_SIZE) {
			if (dentry->d_sb->s_magic == HFSPLUS_SUPER_MAGIC)
				macho_hfs_finder_export(inode->i_mode, fi);
			if (!memchr_inv(fi, 0, sizeof(fi)))
				return -ENODATA;
		}
		if (size_only)
			return error;
		if (size < (size_t)error)
			return -ERANGE;
		if (copy_to_user(value, fi, error))
			return -EFAULT;
		return error;
	}

	if (!size_only && size) {
		ksize = min_t(size_t, size, XATTR_SIZE_MAX);
		kvalue = kvzalloc(ksize, GFP_KERNEL);
		if (!kvalue)
			return -ENOMEM;
	}
	error = vfs_getxattr(idmap, dentry, fs_name, kvalue, ksize);
	if (error > 0) {
		if (ksize && copy_to_user(value, kvalue, error))
			error = -EFAULT;
	} else if (error == -ERANGE && ksize >= XATTR_SIZE_MAX) {
		error = -E2BIG;
	} else if (error == -EOPNOTSUPP && inode &&
		   macho_hfsplus_mode_has_xattr(inode->i_mode)) {
		error = -ENODATA;
	}
	kvfree(kvalue);
	return error;
}

static int macho_setxattr_apfs_path(const struct path *path,
				    struct file *opt_file,
				    const struct kernel_xattr_ctx *ctx,
				    u32 position)
{
	const size_t user_prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	const char *suffix = ctx->kname->name + user_prefix;
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	int err;

	if (position && ctx->flags == XATTR_CREATE)
		return -EINVAL;
	err = security_path_setxattr(path, ctx->kname->name, ctx->kvalue,
				     ctx->size, ctx->flags);
	if (err)
		return err;
	if (!inode)
		return -ENOENT;
	err = opt_file ? mnt_want_write_file(opt_file) :
			 mnt_want_write(path->mnt);
	if (err)
		return err;
	if (opt_file)
		audit_file(opt_file);

	inode_lock(inode);
	err = inode_permission(idmap, inode, MAY_WRITE);
	if (!err)
		err = security_inode_setxattr(idmap, dentry, ctx->kname->name,
					      ctx->kvalue, ctx->size,
					      ctx->flags);
	if (!err) {
		if (str_has_prefix(suffix, "com.apple.cs."))
			darwin_inode_cs_invalidate(inode);
		err = apfs_darwin_setxattr(inode, suffix, ctx->kvalue,
					   ctx->size, position, ctx->flags);
	}
	inode_unlock(inode);

	if (opt_file)
		mnt_drop_write_file(opt_file);
	else
		mnt_drop_write(path->mnt);
	return err;
}

static int macho_setxattr_positioned_path(const struct path *path,
					  struct file *opt_file,
					  const struct kernel_xattr_ctx *ctx,
					  u32 position)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	bool is_hfsplus = macho_is_hfsplus_dentry(dentry);
	struct xattr_name osx_kname;
	const char *fs_name;
	struct delegated_inode delegated = {};
	size_t end_pos, new_len;
	u8 *buf = NULL;
	ssize_t old_len;
	int err;

	if (macho_is_apfs_dentry(dentry))
		return macho_setxattr_apfs_path(path, opt_file, ctx, position);
	fs_name = macho_xattr_fs_name(dentry, ctx->kname, &osx_kname);

	if (ctx->flags == XATTR_CREATE)
		return -EINVAL;
	if (check_add_overflow((size_t)position, ctx->size, &end_pos) ||
	    end_pos > SZ_16M)
		return -E2BIG;
	if (end_pos > XATTR_SIZE_MAX)
		return -E2BIG;

	err = security_path_setxattr(path, ctx->kname->name, ctx->kvalue,
				     ctx->size, ctx->flags);
	if (err)
		return err;
	err = opt_file ? mnt_want_write_file(opt_file) :
			 mnt_want_write(path->mnt);
	if (err)
		return err;
retry:
	inode_lock(inode);
	old_len = __vfs_getxattr(dentry, inode, fs_name, NULL, 0);
	if (old_len < 0) {
		if (is_hfsplus && old_len == -EOPNOTSUPP &&
		    macho_hfsplus_mode_has_xattr(inode->i_mode))
			old_len = -ENODATA;
		if (old_len != -ENODATA || ctx->flags == XATTR_REPLACE) {
			err = old_len;
			goto out_unlock;
		}
		old_len = 0;
	}
	new_len = max_t(size_t, (size_t)old_len, end_pos);
	if (new_len > XATTR_SIZE_MAX) {
		err = -E2BIG;
		goto out_unlock;
	}
	if (new_len) {
		buf = kvzalloc(new_len, GFP_KERNEL);
		if (!buf) {
			err = -ENOMEM;
			goto out_unlock;
		}
		if (old_len > 0) {
			ssize_t got = __vfs_getxattr(dentry, inode, fs_name,
						     buf, old_len);
			if (got < 0) {
				err = got;
				goto out_unlock;
			}
		}
		if (ctx->size)
			memcpy(buf + position, ctx->kvalue, ctx->size);
	}
	err = __vfs_setxattr_locked(idmap, dentry, fs_name,
				    buf, new_len, ctx->flags, &delegated);
	if (is_hfsplus && err == -EOPNOTSUPP && ctx->flags == XATTR_REPLACE)
		err = -ENODATA;
out_unlock:
	inode_unlock(inode);
	kvfree(buf);
	buf = NULL;
	if (is_delegated(&delegated)) {
		err = break_deleg_wait(&delegated);
		if (!err)
			goto retry;
	}
	if (opt_file)
		mnt_drop_write_file(opt_file);
	else
		mnt_drop_write(path->mnt);
	return err;
}

long macho_getxattr(unsigned long subject, const char __user *name,
		    void __user *value, size_t size, u32 position, u32 options,
		    bool fd)
{
	struct xattr_name kname;
	struct kernel_xattr_ctx ctx = { .kname = &kname, .value = value };
	bool show_comp = !!(options & MACHO_XATTR_SHOWCOMPRESSION);
	int lookup = macho_xattr_lookup_flags(options & ~MACHO_XATTR_SHOWCOMPRESSION,
					      fd);
	bool size_only;
	int error;

	if (lookup < 0)
		return lookup;
	error = macho_xattr_import_name(&kname, name, position);
	if (error)
		return error;
	size_only = !value || (!fd && (size == U32_MAX || size == SIZE_MAX));
	if (!size_only)
		ctx.size = size;
	if (position) {
		if (fd) {
			CLASS(fd_raw, f)((int)subject);

			if (fd_empty(f))
				return -EBADF;
			audit_file(fd_file(f));
			return macho_getxattr_positioned_path(
				file_user_path(fd_file(f)), &kname,
				value, ctx.size, position, size_only,
				show_comp);
		} else {
			CLASS(filename, filename)((const char __user *)subject);
			struct path path;
			long ret;

			do {
				ret = filename_lookup(AT_FDCWD, filename, lookup,
						      &path, NULL);
				if (ret)
					return ret;
				ret = macho_getxattr_positioned_path(
					&path, &kname, value, ctx.size,
					position, size_only, show_comp);
				path_put(&path);
				if (!retry_estale(ret, lookup))
					return ret;
				lookup |= LOOKUP_REVAL;
			} while (1);
		}
	}
	if (fd) {
		CLASS(fd_raw, f)((int)subject);
		struct file *file;

		if (fd_empty(f))
			return -EBADF;
		file = fd_file(f);
		if (macho_is_apfs_dentry(file->f_path.dentry)) {
			audit_file(file);
			return macho_getxattr_apfs_path(
				file_user_path(file), &kname, value,
				ctx.size, 0, size_only, show_comp);
		}
		if (macho_is_hfsplus_dentry(file->f_path.dentry)) {
			audit_file(file);
			return macho_getxattr_hfsplus_path(
				file_user_path(file), &kname,
				value, ctx.size, size_only);
		}
		return file_getxattr(file, &ctx);
	} else {
		CLASS(filename, filename)((const char __user *)subject);
		struct path path;
		long ret;

		do {
			ret = filename_lookup(AT_FDCWD, filename, lookup,
					      &path, NULL);
			if (ret)
				return ret;
			if (macho_is_apfs_dentry(path.dentry)) {
				ret = macho_getxattr_apfs_path(
					&path, &kname, value, ctx.size, 0,
					size_only, show_comp);
			} else if (macho_is_hfsplus_dentry(path.dentry)) {
				ret = macho_getxattr_hfsplus_path(
					&path, &kname, value, ctx.size,
					size_only);
			} else {
				ret = path_getxattr(&path, &ctx);
			}
			path_put(&path);
			if (!retry_estale(ret, lookup))
				return ret;
			lookup |= LOOKUP_REVAL;
		} while (1);
	}
}

static int macho_xattr_write_lookup_flags(u32 options, bool fd)
{
	bool beneath = options & MACHO_XATTR_RESOLVE_BENEATH;
	int lookup;

	if (options & MACHO_XATTR_SHOWCOMPRESSION)
		return -EINVAL;
	if (fd && beneath)
		return -EINVAL;
	lookup = macho_xattr_lookup_flags(options & ~MACHO_XATTR_RESOLVE_BENEATH, fd);
	if (lookup < 0)
		return lookup;
	if (beneath)
		lookup |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;
	return lookup;
}

static int macho_store_hfs_finder_info(struct mnt_idmap *idmap, struct dentry *dentry,
				       const void *value, size_t size, int flags)
{
	const char *name = MACHO_HFSPLUS_FINDER_INFO_XATTR;
	struct inode *inode = d_inode(dentry);
	struct delegated_inode delegated = {};
	u8 raw[MACHO_FINDER_INFO_SIZE], updated[MACHO_FINDER_INFO_SIZE];
	int error;

	if (size != sizeof(raw))
		return -ERANGE;
retry:
	inode_lock(inode);
	error = __vfs_getxattr(dentry, inode, name, raw, sizeof(raw));
	if (error != sizeof(raw)) {
		if (error >= 0)
			error = -EIO;
		goto unlock;
	}
	memcpy(updated, value, sizeof(updated));
	macho_hfs_finder_private(inode->i_mode, updated, raw);
	if (flags & (XATTR_CREATE | XATTR_REPLACE)) {
		bool exists = macho_hfs_finder_export(inode->i_mode, raw);

		if ((flags & XATTR_CREATE) && exists) {
			error = -EEXIST;
			goto unlock;
		}
		if ((flags & XATTR_REPLACE) && !exists) {
			error = -ENODATA;
			goto unlock;
		}
	}
	/* The physical field always exists. Only the projected value decides
	 * create/replace semantics, checked above under the same inode lock. */
	error = __vfs_setxattr_locked(idmap, dentry, name, updated, sizeof(updated),
				      0, &delegated);
unlock:
	inode_unlock(inode);
	if (is_delegated(&delegated)) {
		error = break_deleg_wait(&delegated);
		if (!error)
			goto retry;
	}
	return error;
}

/* A 32-byte zero FinderInfo represents an absent attribute on Darwin. */
int macho_store_finder_info(struct mnt_idmap *idmap, struct dentry *dentry,
			    const void *value, size_t size, int flags)
{
	const char *name = MACHO_FINDER_INFO_XATTR;
	struct inode *inode = d_inode(dentry);
	struct delegated_inode delegated = {};
	int error;

	if (dentry->d_sb->s_magic == HFSPLUS_SUPER_MAGIC)
		return macho_store_hfs_finder_info(idmap, dentry, value, size, flags);

	if (macho_is_hfsplus_dentry(dentry)) {
		static const u8 zero_fi[MACHO_FINDER_INFO_SIZE] = {};
		u8 cur[MACHO_FINDER_INFO_SIZE] = {};
		bool clear = (size == MACHO_FINDER_INFO_SIZE &&
			      !memchr_inv(value, 0, size));

		name = MACHO_HFSPLUS_FINDER_INFO_XATTR;
		if (flags & (XATTR_CREATE | XATTR_REPLACE)) {
			ssize_t got = vfs_getxattr(idmap, dentry, name,
						   cur, sizeof(cur));
			bool exists = (got == MACHO_FINDER_INFO_SIZE &&
				       memchr_inv(cur, 0, sizeof(cur)) != NULL);

			if ((flags == XATTR_CREATE) && exists)
				return -EEXIST;
			if ((flags == XATTR_REPLACE) && !exists)
				return -ENODATA;
			if (clear && !exists)
				return 0;
		}
		if (clear)
			return vfs_setxattr(idmap, dentry, name,
					    zero_fi, sizeof(zero_fi), 0);
		return vfs_setxattr(idmap, dentry, name, value, size, 0);
	}

	if (macho_is_apfs_dentry(dentry))
		name = MACHO_HFSPLUS_FINDER_INFO_XATTR;

	if (size != MACHO_FINDER_INFO_SIZE || memchr_inv(value, 0, size))
		return vfs_setxattr(idmap, dentry, name, value, size, flags);

retry:
	inode_lock(inode);
	error = xattr_permission(idmap, inode, name, MAY_WRITE);
	if (!error)
		error = security_inode_setxattr(idmap, dentry, name, value, size, flags);
	if (!error) {
		if (flags == XATTR_CREATE) {
			ssize_t len = __vfs_getxattr(dentry, inode, name, NULL, 0);

			error = len >= 0 ? -EEXIST : len;
		} else {
			error = __vfs_removexattr_locked(idmap, dentry, name, &delegated);
		}
		if (error == -ENODATA && flags != XATTR_REPLACE)
			error = 0;
	}
	inode_unlock(inode);
	if (is_delegated(&delegated)) {
		error = break_deleg_wait(&delegated);
		if (!error)
			goto retry;
	}
	return error;
}

static int macho_setxattr_hfsplus_path(const struct path *path,
				       struct file *opt_file,
				       const struct kernel_xattr_ctx *ctx)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	struct xattr_name osx_kname;
	const char *fs_name;
	int error;

	if (macho_is_apfs_dentry(dentry))
		return macho_setxattr_apfs_path(path, opt_file, ctx, 0);
	if (ctx->size > XATTR_SIZE_MAX)
		return -E2BIG;
	fs_name = macho_xattr_fs_name(dentry, ctx->kname, &osx_kname);

	error = security_path_setxattr(path, ctx->kname->name, ctx->kvalue,
				       ctx->size, ctx->flags);
	if (error)
		return error;
	error = opt_file ? mnt_want_write_file(opt_file) :
			   mnt_want_write(path->mnt);
	if (error)
		return error;
	if (opt_file)
		audit_file(opt_file);
	if (str_has_prefix(fs_name, XATTR_MAC_OSX_PREFIX "com.apple.cs."))
		darwin_inode_cs_invalidate(inode);
	error = vfs_setxattr(idmap, dentry, fs_name, ctx->kvalue, ctx->size,
			     ctx->flags);
	if (error == -EOPNOTSUPP && ctx->flags) {
		ssize_t probe = vfs_getxattr(idmap, dentry, fs_name, NULL, 0);

		if (ctx->flags == XATTR_CREATE && probe >= 0)
			error = -EEXIST;
		else if (ctx->flags == XATTR_REPLACE && probe < 0)
			error = -ENODATA;
	}
	if (opt_file)
		mnt_drop_write_file(opt_file);
	else
		mnt_drop_write(path->mnt);
	return error;
}

static int macho_file_store_finder_info(struct file *f, const struct kernel_xattr_ctx *ctx)
{
	int error;

	error = security_path_setxattr(&f->f_path, ctx->kname->name, ctx->kvalue,
				       ctx->size, ctx->flags);
	if (error)
		return error;
	error = mnt_want_write_file(f);
	if (!error) {
		audit_file(f);
		error = macho_store_finder_info(file_mnt_idmap(f), f->f_path.dentry,
						ctx->kvalue, ctx->size, ctx->flags);
		mnt_drop_write_file(f);
	}
	return error;
}

static int macho_filename_store_finder_info(int dfd, struct filename *filename,
					    unsigned int lookup_flags,
					    const struct kernel_xattr_ctx *ctx)
{
	struct path path;
	int error;

retry:
	error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
	if (error)
		return error;
	error = security_path_setxattr(&path, ctx->kname->name, ctx->kvalue,
				       ctx->size, ctx->flags);
	if (error)
		goto out;
	error = mnt_want_write(path.mnt);
	if (!error) {
		error = macho_store_finder_info(mnt_idmap(path.mnt), path.dentry,
						ctx->kvalue, ctx->size, ctx->flags);
		mnt_drop_write(path.mnt);
	}
out:
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

long macho_setxattr(unsigned long subject, const char __user *name,
		    const void __user *value, size_t size, u32 position, u32 options,
		    bool fd)
{
	const u32 set_options = MACHO_XATTR_CREATE | MACHO_XATTR_REPLACE;
	struct xattr_name kname;
	struct kernel_xattr_ctx ctx = { .kname = &kname, .cvalue = value, .size = size };
	int lookup = macho_xattr_write_lookup_flags(options & ~set_options, fd);
	bool is_finder_info;
	int error;

	if (lookup < 0)
		return lookup;
	if ((options & set_options) == set_options || (size && !value))
		return -EINVAL;
	error = macho_xattr_import_name(&kname, name, position);
	if (error)
		return error;
	is_finder_info = !strcmp(kname.name, MACHO_FINDER_INFO_XATTR);
	if (options & MACHO_XATTR_CREATE)
		ctx.flags = XATTR_CREATE;
	else if (options & MACHO_XATTR_REPLACE)
		ctx.flags = XATTR_REPLACE;
	error = macho_setxattr_copy_value(&ctx);
	if (error)
		return error;
	if (fd) {
		CLASS(fd_raw, f)((int)subject);

		if (fd_empty(f)) {
			error = -EBADF;
		} else if (position) {
			audit_file(fd_file(f));
			error = macho_setxattr_positioned_path(
				file_user_path(fd_file(f)), fd_file(f),
				&ctx, position);
		} else if (is_finder_info) {
			error = macho_file_store_finder_info(fd_file(f), &ctx);
		} else {
			struct file *file = fd_file(f);

			if (!strcmp(kname.name, MACHO_QTN_XATTR_NAME))
				error = macho_quarantine_check_xattr_modify(
					file_user_path(file), ctx.kvalue,
					ctx.size, false);
			if (!error) {
				if (macho_is_osx_xattr_dentry(file->f_path.dentry))
					error = macho_setxattr_hfsplus_path(
						file_user_path(file), file, &ctx);
				else
					error = file_setxattr(file, &ctx);
			}
		}
		if (!error && !fd_empty(f))
			macho_fsevents_report_path(file_user_path(fd_file(f)),
						   is_finder_info ?
						   MACHO_FSE_FINDER_INFO_CHANGED :
						   MACHO_FSE_XATTR_MODIFIED);
	} else {
		CLASS(filename, filename)((const char __user *)subject);

		if (position) {
			struct path ppath;
			unsigned int lflags = lookup;

			do {
				error = filename_lookup(AT_FDCWD, filename, lflags,
							&ppath, NULL);
				if (error)
					break;
				error = macho_setxattr_positioned_path(
					&ppath, NULL, &ctx, position);
				if (!error)
					macho_fsevents_report_path(
						&ppath, MACHO_FSE_XATTR_MODIFIED);
				path_put(&ppath);
				if (!retry_estale(error, lflags))
					break;
				lflags |= LOOKUP_REVAL;
			} while (1);
		} else if (is_finder_info) {
			error = macho_filename_store_finder_info(AT_FDCWD, filename, lookup, &ctx);
		} else {
			struct path spath;
			unsigned int lflags = lookup;
			bool check_qtn = !strcmp(kname.name, MACHO_QTN_XATTR_NAME);

			do {
				error = filename_lookup(AT_FDCWD, filename,
							lflags, &spath, NULL);
				if (error)
					break;
				if (check_qtn)
					error = macho_quarantine_check_xattr_modify(
						&spath, ctx.kvalue, ctx.size,
						false);
				if (!error) {
					if (macho_is_osx_xattr_dentry(spath.dentry))
						error = macho_setxattr_hfsplus_path(
							&spath, NULL, &ctx);
					else
						error = path_setxattr(&spath, &ctx);
					if (!error)
						macho_fsevents_report_path(
							&spath,
							MACHO_FSE_XATTR_MODIFIED);
				}
				path_put(&spath);
				if (!retry_estale(error, lflags))
					break;
				lflags |= LOOKUP_REVAL;
			} while (1);
		}
		if (error == -EXDEV && (lookup & LOOKUP_BENEATH))
			error = -EMACHONOTCAPABLE;
	}
	kvfree(ctx.kvalue);
	return error;
}

bool macho_inode_no_xattr(struct inode *inode, bool user_only)
{
#if IS_BUILTIN(CONFIG_EXT4_FS)
	if (inode->i_sb->s_magic == EXT4_SUPER_MAGIC)
		return ext4_test_inode_state(inode, EXT4_STATE_MACHO_NO_ANY_XATTR) ||
		       (user_only &&
			ext4_test_inode_state(inode, EXT4_STATE_MACHO_NO_USER_XATTR));
#endif
	if (IS_ENABLED(CONFIG_SHMEM) && inode->i_sb->s_magic == TMPFS_MAGIC &&
	    (inode->i_opflags & IOP_XATTR))
		return READ_ONCE(SHMEM_I(inode)->xattrs.next) ==
		       &SHMEM_I(inode)->xattrs;
	return false;
}

static long macho_xattr_list(const struct path *path, char __user *value,
			     size_t size, bool show_compression)
{
	struct dentry *dentry = path->dentry;
	const size_t prefix = sizeof(MACHO_XATTR_PREFIX) - 1;
	struct inode *inode = d_inode(dentry);
	bool is_apfs = macho_is_apfs_dentry(dentry);
	bool is_hfsplus = !is_apfs && macho_is_hfsplus_dentry(dentry);
	char *names;
	long length, ret;
	size_t offset, used = 0;

	ret = security_path_listxattr(path);
	if (ret)
		return ret;

	if (is_apfs) {
		ret = security_inode_listxattr(dentry);
		if (ret)
			return ret;
		for (unsigned int attempt = 0;; attempt++) {
			length = apfs_darwin_listxattr(dentry, NULL, 0,
						       show_compression);
			if (length <= 0)
				return length;
			if (length > XATTR_LIST_MAX)
				return -E2BIG;
			names = kvmalloc(length, GFP_KERNEL_ACCOUNT);
			if (!names)
				return -ENOMEM;
			ret = apfs_darwin_listxattr(dentry, names, length,
						    show_compression);
			if (ret != -ERANGE || attempt == 2)
				break;
			kvfree(names);
		}
		if (ret < 0)
			goto out;
		if (ret > length) {
			ret = -EIO;
			goto out;
		}
		length = ret;
		for (offset = 0; offset < (size_t)length;) {
			char *name = names + offset;
			size_t left = (size_t)length - offset;
			size_t len = strnlen(name, left);

			if (len == left) {
				ret = -EIO;
				goto out;
			}
			offset += len + 1;
			if (!macho_xattr_valid_name(name, len) ||
			    macho_xattr_protected(name))
				continue;
			memmove(names + used, name, len + 1);
			used += len + 1;
		}
		goto copy_out;
	}

	if (macho_inode_no_xattr(inode, true))
		return security_inode_listxattr(dentry);
#if IS_BUILTIN(CONFIG_EXT4_FS)
	if (inode->i_sb->s_magic == EXT4_SUPER_MAGIC &&
	    !READ_ONCE(EXT4_I(inode)->i_file_acl)) {
		(void)__vfs_getxattr(dentry, inode, MACHO_XATTR_PREFIX, NULL, 0);
		if (macho_inode_no_xattr(inode, true))
			return security_inode_listxattr(dentry);
	}
#endif

	for (unsigned int attempt = 0;; attempt++) {
		length = vfs_listxattr(dentry, NULL, 0);
		if (length <= 0) {
			if (is_hfsplus && length == -EOPNOTSUPP && inode &&
			    macho_hfsplus_mode_has_xattr(inode->i_mode))
				return 0;
			return length;
		}
		if (length > XATTR_LIST_MAX)
			return -E2BIG;
		names = kvmalloc(length, GFP_KERNEL_ACCOUNT);
		if (!names)
			return -ENOMEM;
		ret = vfs_listxattr(dentry, names, length);
		if (ret != -ERANGE || attempt == 2)
			break;
		kvfree(names);
	}
	if (ret < 0)
		goto out;
	if (ret > length) {
		ret = -EIO;
		goto out;
	}
	length = ret;
	for (offset = 0; offset < length;) {
		char *name = names + offset;
		size_t left = length - offset;
		size_t len = strnlen(name, left);
		size_t pfx;

		if (len == left) {
			ret = -EIO;
			goto out;
		}
		offset += len + 1;
		if (len > prefix && !memcmp(name, MACHO_XATTR_PREFIX, prefix))
			pfx = prefix;
		else if (is_hfsplus && len > XATTR_MAC_OSX_PREFIX_LEN &&
			 !memcmp(name, XATTR_MAC_OSX_PREFIX,
				 XATTR_MAC_OSX_PREFIX_LEN))
			pfx = XATTR_MAC_OSX_PREFIX_LEN;
		else if (is_hfsplus && len > XATTR_USER_PREFIX_LEN &&
			 !memcmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN))
			pfx = 0;
		else
			continue;
		if (!macho_xattr_valid_name(name + pfx, len - pfx) ||
		    macho_xattr_protected(name + pfx))
			continue;
		if (dentry->d_sb->s_magic == HFSPLUS_SUPER_MAGIC &&
		    !strcmp(name, MACHO_HFSPLUS_FINDER_INFO_XATTR)) {
			u8 fi[MACHO_FINDER_INFO_SIZE];
			ssize_t got = __vfs_getxattr(dentry, inode, name, fi, sizeof(fi));

			if (got == -ENODATA || (got == sizeof(fi) &&
			    !macho_hfs_finder_export(inode->i_mode, fi)))
				continue;
			if (got != sizeof(fi)) {
				ret = got < 0 ? got : -EIO;
				goto out;
			}
		}
		memmove(names + used, name + pfx, len - pfx + 1);
		used += len - pfx + 1;
	}

copy_out:
	ret = used;
	if (value && size && used) {
		if (size < used)
			ret = -ERANGE;
		else if (copy_to_user(value, names, used))
			ret = -EFAULT;
	}
out:
	kvfree(names);
	return ret;
}

long macho_listxattr(unsigned long subject, char __user *value, size_t size,
		     u32 options, bool fd)
{
	bool show_comp = !!(options & MACHO_XATTR_SHOWCOMPRESSION);
	int lookup = macho_xattr_lookup_flags(options & ~MACHO_XATTR_SHOWCOMPRESSION,
					      fd);

	if (lookup < 0)
		return lookup;
	if (fd) {
		CLASS(fd_raw, f)((int)subject);
		struct file *file;

		if (fd_empty(f))
			return -EBADF;
		file = fd_file(f);
		audit_file(file);
		return macho_xattr_list(file_user_path(file), value, size,
					show_comp);
	} else {
		CLASS(filename, filename)((const char __user *)subject);
		struct path path;
		long ret;

		do {
			ret = filename_lookup(AT_FDCWD, filename, lookup, &path, NULL);
			if (ret)
				return ret;
			ret = macho_xattr_list(&path, value, size, show_comp);
			path_put(&path);
			if (!retry_estale(ret, lookup))
				return ret;
			lookup |= LOOKUP_REVAL;
		} while (1);
	}
}

static int macho_removexattr_hfsplus_path(const struct path *path,
					  struct file *opt_file,
					  const struct xattr_name *user_kname)
{
	static const u8 zero_fi[MACHO_FINDER_INFO_SIZE] = {};
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	struct xattr_name osx_kname;
	const char *fs_name = macho_xattr_fs_name(dentry, user_kname, &osx_kname);
	int error;

	error = security_path_removexattr(path, user_kname->name);
	if (error)
		return error;
	error = opt_file ? mnt_want_write_file(opt_file) :
			   mnt_want_write(path->mnt);
	if (error)
		return error;
	if (opt_file)
		audit_file(opt_file);
	if (!strcmp(user_kname->name, MACHO_FINDER_INFO_XATTR)) {
		error = macho_store_finder_info(idmap, dentry,
						zero_fi, sizeof(zero_fi),
						XATTR_REPLACE);
	} else {
		if (str_has_prefix(fs_name, XATTR_MAC_OSX_PREFIX "com.apple.cs."))
			darwin_inode_cs_invalidate(inode);
		error = vfs_removexattr(idmap, dentry, fs_name);
		if (error == -EOPNOTSUPP && inode &&
		    macho_hfsplus_mode_has_xattr(inode->i_mode))
			error = -ENODATA;
	}
	if (opt_file)
		mnt_drop_write_file(opt_file);
	else
		mnt_drop_write(path->mnt);
	return error;
}

long macho_removexattr(unsigned long subject, const char __user *name, u32 options, bool fd)
{
	struct xattr_name kname;
	int lookup = macho_xattr_write_lookup_flags(options, fd);
	int error;

	if (lookup < 0)
		return lookup;
	error = macho_xattr_import_name(&kname, name, 0);
	if (error)
		return error;
	if (fd) {
		CLASS(fd_raw, f)((int)subject);
		struct file *file;

		if (fd_empty(f))
			return -EBADF;
		file = fd_file(f);
		if (!strcmp(kname.name, MACHO_QTN_XATTR_NAME)) {
			error = macho_quarantine_check_xattr_modify(
				file_user_path(file), NULL, 0, true);
			if (error)
				return error;
		}
		if (macho_is_osx_xattr_dentry(file->f_path.dentry))
			return macho_removexattr_hfsplus_path(
				file_user_path(file), file, &kname);
		return file_removexattr(file, &kname);
	}
	CLASS(filename, filename)((const char __user *)subject);
	{
		struct path rpath;
		unsigned int lflags = lookup;
		bool check_qtn = !strcmp(kname.name, MACHO_QTN_XATTR_NAME);

		do {
			error = filename_lookup(AT_FDCWD, filename, lflags,
						&rpath, NULL);
			if (error)
				break;
			if (check_qtn)
				error = macho_quarantine_check_xattr_modify(
					&rpath, NULL, 0, true);
			if (!error) {
				if (macho_is_osx_xattr_dentry(rpath.dentry))
					error = macho_removexattr_hfsplus_path(
						&rpath, NULL, &kname);
				else
					error = path_removexattr(&rpath, &kname);
			}
			path_put(&rpath);
			if (!retry_estale(error, lflags))
				break;
			lflags |= LOOKUP_REVAL;
		} while (1);
	}
	return error == -EXDEV && (lookup & LOOKUP_BENEATH) ? -EMACHONOTCAPABLE : error;
}
