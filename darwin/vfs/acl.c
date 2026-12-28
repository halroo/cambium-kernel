// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/capability.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/macho_acl.h>
#include <linux/macho_fs.h>
#include <linux/macho_sandbox.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/posix_acl.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/xattr.h>
#include "internal.h"

#define KAUTH_FILESEC_MAGIC		0x012cc16dU
#define KAUTH_ACE_PERMIT		1U
#define KAUTH_ACE_DENY			2U
#define KAUTH_ACE_ALARM			4U
#define KAUTH_ACE_KINDMASK		0x0000000fU
#define KAUTH_ACE_ONLY_INHERIT		0x00000100U
#define KAUTH_ACL_MAX_ENTRIES		128U
#define KAUTH_ID_NONE			(U32_MAX - 100)
#define MACHO_TRUSTED_ACL_XATTR		XATTR_TRUSTED_PREFIX "darwin.acl"
#define MACHO_TRUSTED_FILESEC_XATTR	XATTR_TRUSTED_PREFIX "darwin.filesec"

struct macho_kauth_ace {
	u8 principal[16];
	u32 flags;
	u32 rights;
};

struct macho_filesec_hdr {
	u32 magic;
	u8 owner[16], group[16];
	u32 count, flags;
};

struct macho_filesec {
	u32 magic;
	u8 owner[16], group[16];
	u32 count, flags;
	u8 principal[16];
	u32 kind, rights;
};

static const u8 everyone[16] = {
	0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd,
	0xef, 0xab, 0xcd, 0xef, 0, 0, 0, 12,
};
#define FILESEC_HEADER_SIZE sizeof(struct macho_filesec_hdr)
static_assert(FILESEC_HEADER_SIZE == 44);
static_assert(sizeof(struct macho_kauth_ace) == 24);
static_assert(sizeof(struct macho_filesec) == MACHO_FILESEC_SIZE);

static bool macho_inode_supports_acl(const struct inode *inode)
{
	if (!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode))
		return false;
	if (inode->i_op->set_darwin_acl)
		return true;
	return S_ISDIR(inode->i_mode) &&
	       (inode->i_sb->s_magic == EXT4_SUPER_MAGIC ||
		inode->i_sb->s_magic == TMPFS_MAGIC);
}

size_t macho_acl_export(const struct inode *inode, void *dest)
{
	struct macho_filesec wire = { .magic = KAUTH_FILESEC_MAGIC, .count = U32_MAX };
	u32 rights = darwin_inode_acl_deny(inode);
	size_t size = FILESEC_HEADER_SIZE;

	if (!macho_inode_supports_acl(inode))
		return 0;
	if (rights) {
		wire.count = 1;
		memcpy(wire.principal, everyone, sizeof(everyone));
		wire.kind = KAUTH_ACE_DENY;
		wire.rights = rights;
		size = sizeof(wire);
	}
	if (dest)
		memcpy(dest, &wire, size);
	return size;
}

int macho_acl_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
{
	u32 denied = darwin_inode_acl_deny(inode);
	u32 requested = 0;

	if (likely(!denied))
		return 0;
	if (mask & MAY_READ)
		requested |= MACHO_ACL_READ_DATA;
	if (mask & MAY_WRITE)
		requested |= (mask & MAY_APPEND) ? MACHO_ACL_APPEND_DATA : MACHO_ACL_WRITE_DATA;
	if (!(requested & denied))
		return 0;
	if (uid_eq(current_fsuid(), GLOBAL_ROOT_UID) &&
	    capable_wrt_inode_uidgid(idmap, inode, CAP_DAC_OVERRIDE))
		return 0;
	if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), current_fsuid()) &&
	    darwin_vfs_ignore_node_permissions())
		return 0;
	return -EACCES;
}

static int macho_acl_decode_blob(const void *blob, size_t size, u32 *rights,
				 bool *store_raw)
{
	const struct macho_filesec_hdr *hdr = blob;
	const struct macho_kauth_ace *aces;
	u32 denied = 0, permitted = 0;
	bool exact_single = false;

	*rights = 0;
	*store_raw = false;
	if (size < FILESEC_HEADER_SIZE || hdr->magic != KAUTH_FILESEC_MAGIC)
		return -EINVAL;
	if (hdr->count == U32_MAX) {
		if (size != FILESEC_HEADER_SIZE)
			return -EINVAL;
		return 0;
	}
	if (hdr->count > KAUTH_ACL_MAX_ENTRIES ||
	    size != FILESEC_HEADER_SIZE + (size_t)hdr->count * sizeof(*aces))
		return -EINVAL;

	aces = (const struct macho_kauth_ace *)((const u8 *)blob + FILESEC_HEADER_SIZE);
	for (u32 i = 0; i < hdr->count; i++) {
		u32 kind = aces[i].flags & KAUTH_ACE_KINDMASK;

		if (kind < KAUTH_ACE_PERMIT || kind > KAUTH_ACE_ALARM)
			return -EINVAL;
		if ((aces[i].flags & KAUTH_ACE_ONLY_INHERIT) ||
		    memcmp(aces[i].principal, everyone, sizeof(everyone)))
			continue;
		if (kind == KAUTH_ACE_PERMIT)
			permitted |= (aces[i].rights & MACHO_ACL_SUPPORTED_RIGHTS) & ~denied;
		else if (kind == KAUTH_ACE_DENY)
			denied |= (aces[i].rights & MACHO_ACL_SUPPORTED_RIGHTS) & ~permitted;
	}

	if (hdr->count == 1 && !hdr->flags &&
	    !memchr_inv(hdr->owner, 0, sizeof(hdr->owner)) &&
	    !memchr_inv(hdr->group, 0, sizeof(hdr->group)) &&
	    aces[0].flags == KAUTH_ACE_DENY && aces[0].rights &&
	    !(aces[0].rights & ~MACHO_ACL_SUPPORTED_RIGHTS) &&
	    !memcmp(aces[0].principal, everyone, sizeof(everyone)))
		exact_single = true;

	*rights = denied;
	*store_raw = !exact_single && (hdr->count > 0 || hdr->flags ||
		     memchr_inv(hdr->owner, 0, sizeof(hdr->owner)) ||
		     memchr_inv(hdr->group, 0, sizeof(hdr->group)));
	return 0;
}

static int macho_acl_set_ext(const struct path *path, u32 rights,
			     const void *raw_blob, size_t raw_size)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct inode *inode = d_inode(path->dentry);
	struct posix_acl *acl;
	struct delegated_inode delegated = {};
	int error;

	if (!macho_inode_supports_acl(inode))
		return -EOPNOTSUPP;
	error = mnt_want_write(path->mnt);
	if (error)
		return error;
retry:
	inode_lock(inode);
	error = may_write_xattr(idmap, inode);
	if (error)
		goto out;
	if (!inode_owner_or_capable(idmap, inode)) {
		error = -EPERM;
		goto out;
	}
	if (rights || raw_blob)
		error = security_inode_set_acl(idmap, path->dentry,
					       XATTR_NAME_POSIX_ACL_ACCESS,
					       NULL);
	else
		error = security_inode_remove_acl(idmap, path->dentry,
						  XATTR_NAME_POSIX_ACL_ACCESS);
	if (error)
		goto out;
	/* Keep either representation intact when POSIX ACLs cannot be translated. */
	acl = vfs_get_acl(idmap, path->dentry, XATTR_NAME_POSIX_ACL_ACCESS);
	if (!IS_ERR_OR_NULL(acl)) {
		posix_acl_release(acl);
		error = -EOPNOTSUPP;
		goto out;
	}
	if (IS_ERR(acl) && PTR_ERR(acl) != -ENODATA) {
		error = PTR_ERR(acl);
		goto out;
	}
	error = try_break_deleg(inode, 0, &delegated);
	if (error)
		goto out;
	if (inode->i_op->set_darwin_acl) {
		error = inode->i_op->set_darwin_acl(inode, rights);
	} else {
		__le32 stored = cpu_to_le32(rights);

		error = darwin_inode_set_acl_deny(inode, rights);
		if (!error && inode->i_sb->s_magic == EXT4_SUPER_MAGIC) {
			if (rights)
				error = __vfs_setxattr(idmap, path->dentry, inode,
						       MACHO_TRUSTED_ACL_XATTR,
						       &stored, sizeof(stored), 0);
			else {
				error = __vfs_removexattr(idmap, path->dentry,
							  MACHO_TRUSTED_ACL_XATTR);
				if (error == -ENODATA)
					error = 0;
			}
		}
	}
	if (!error && inode->i_sb->s_magic == EXT4_SUPER_MAGIC) {
		if (raw_blob && raw_size) {
			int xerr = __vfs_setxattr(idmap, path->dentry, inode,
						  MACHO_TRUSTED_FILESEC_XATTR,
						  raw_blob, raw_size, 0);
			if (xerr && xerr != -ENOSPC && xerr != -E2BIG)
				error = xerr;
		} else {
			(void)__vfs_removexattr(idmap, path->dentry,
						MACHO_TRUSTED_FILESEC_XATTR);
		}
	}
	if (!error) {
		fsnotify_xattr(path->dentry);
		if (rights || raw_blob)
			security_inode_post_set_acl(path->dentry,
						    XATTR_NAME_POSIX_ACL_ACCESS,
						    NULL);
		else
			security_inode_post_remove_acl(idmap, path->dentry,
						       XATTR_NAME_POSIX_ACL_ACCESS);
	}
out:
	inode_unlock(inode);
	if (is_delegated(&delegated)) {
		error = break_deleg_wait(&delegated);
		if (!error)
			goto retry;
	}
	mnt_drop_write(path->mnt);
	return error;
}

int macho_acl_setattrlist(const struct path *path, const void *data, size_t size)
{
	struct { s32 offset; u32 length; } ref;
	const void *blob;
	bool store_raw = false;
	u32 rights;
	int error;

	if (size < sizeof(ref))
		return -EINVAL;
	memcpy(&ref, data, sizeof(ref));
	if (ref.offset < (s32)sizeof(ref) || (size_t)ref.offset > size ||
	    ref.length > size - (size_t)ref.offset)
		return -EINVAL;
	blob = (const u8 *)data + ref.offset;
	error = macho_acl_decode_blob(blob, ref.length, &rights, &store_raw);
	if (error)
		return error;
	return macho_acl_set_ext(path, rights, store_raw ? blob : NULL,
				 store_raw ? ref.length : 0);
}

static int macho_chmod_apply_attrs(const struct path *path, const struct iattr *requested)
{
	struct inode *inode = d_inode(path->dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct delegated_inode delegated_inode = {};
	struct iattr attrs;
	int error;

	if (!requested->ia_valid)
		return 0;
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_ALL, path);
	if (error)
		return error;
	error = mnt_want_write(path->mnt);
	if (error)
		return error;
retry_deleg:
	attrs = *requested;
	error = inode_lock_killable(inode);
	if (error)
		goto out_write;
	if (attrs.ia_valid & ATTR_MODE) {
		error = security_path_chmod(path, attrs.ia_mode);
		if (error)
			goto out_unlock;
		attrs.ia_mode = (attrs.ia_mode & S_IALLUGO) | (inode->i_mode & ~S_IALLUGO);
	}
	if (attrs.ia_valid & (ATTR_UID | ATTR_GID)) {
		error = security_path_chown(path,
			from_vfsuid(idmap, i_user_ns(inode), attrs.ia_vfsuid),
			from_vfsgid(idmap, i_user_ns(inode), attrs.ia_vfsgid));
		if (error)
			goto out_unlock;
		if (!S_ISDIR(inode->i_mode))
			attrs.ia_valid |= ATTR_KILL_PRIV;
		if (!(attrs.ia_valid & ATTR_MODE))
			attrs.ia_valid |= ATTR_KILL_SUID | ATTR_KILL_SGID;
	}
	attrs.ia_valid |= ATTR_CTIME;
	error = notify_change(idmap, path->dentry, &attrs, &delegated_inode);
out_unlock:
	inode_unlock(inode);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
out_write:
	mnt_drop_write(path->mnt);
	return error;
}

static int macho_chmod_acl(const struct path *path, u32 rights,
			   const void *raw_blob, size_t raw_size)
{
	int error = macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_ACL, path);

	return error ?: macho_acl_set_ext(path, rights, raw_blob, raw_size);
}

long macho_chmod_extended(unsigned long subject, u32 uid, u32 gid, int mode,
			  const void __user *security, bool fd)
{
	struct iattr requested = {
		.ia_vfsuid = INVALID_VFSUID,
		.ia_vfsgid = INVALID_VFSGID,
	};
	u8 *blob __free(kfree) = NULL;
	struct macho_filesec_hdr hdr = {};
	struct path path;
	bool has_acl = false, store_raw = false;
	u32 rights = 0;
	size_t size = 0;
	int error = 0;

	if (uid != KAUTH_ID_NONE) {
		kuid_t kuid = make_kuid(current_user_ns(), uid);

		if (!uid_valid(kuid))
			return -EINVAL;
		requested.ia_vfsuid = VFSUIDT_INIT(kuid);
		requested.ia_valid |= ATTR_UID;
	}
	if (gid != KAUTH_ID_NONE) {
		kgid_t kgid = make_kgid(current_user_ns(), gid);

		if (!gid_valid(kgid))
			return -EINVAL;
		requested.ia_vfsgid = VFSGIDT_INIT(kgid);
		requested.ia_valid |= ATTR_GID;
	}
	if (mode != -1) {
		requested.ia_mode = mode & S_IALLUGO;
		requested.ia_valid |= ATTR_MODE;
	}
	if (security) {
		has_acl = true;
		if ((unsigned long)security != 1) {
			if (copy_from_user(&hdr, security, sizeof(hdr)))
				return -EFAULT;
			if (hdr.magic != KAUTH_FILESEC_MAGIC)
				return -EINVAL;
			if (hdr.count == U32_MAX) {
				size = sizeof(hdr);
			} else if (hdr.count <= KAUTH_ACL_MAX_ENTRIES) {
				size = sizeof(hdr) +
				       (size_t)hdr.count * sizeof(struct macho_kauth_ace);
			} else {
				return -EINVAL;
			}
			blob = kmalloc(size, GFP_KERNEL);
			if (!blob)
				return -ENOMEM;
			memcpy(blob, &hdr, sizeof(hdr));
			if (size > sizeof(hdr) &&
			    copy_from_user(blob + sizeof(hdr),
					   (const u8 __user *)security + sizeof(hdr),
					   size - sizeof(hdr)))
				return -EFAULT;
			error = macho_acl_decode_blob(blob, size, &rights, &store_raw);
			if (error)
				return error;
		}
	}
	if (fd) {
		CLASS(fd_raw, f)(subject);

		if (fd_empty(f))
			return -EBADF;
		error = macho_chmod_apply_attrs(&fd_file(f)->f_path, &requested);
		if (!error && has_acl)
			error = macho_chmod_acl(&fd_file(f)->f_path, rights,
						store_raw ? blob : NULL,
						store_raw ? size : 0);
		if (!error)
			macho_fsevents_report_path(&fd_file(f)->f_path,
						   MACHO_FSE_STAT_CHANGED);
		return error;
	}
	error = user_path_at(AT_FDCWD, (const char __user *)subject, LOOKUP_FOLLOW, &path);
	if (!error) {
		error = macho_chmod_apply_attrs(&path, &requested);
		if (!error && has_acl)
			error = macho_chmod_acl(&path, rights,
						store_raw ? blob : NULL,
						store_raw ? size : 0);
		if (!error)
			macho_fsevents_report_path(&path, MACHO_FSE_STAT_CHANGED);
		path_put(&path);
	}
	return error;
}
