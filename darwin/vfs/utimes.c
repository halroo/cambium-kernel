// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/audit.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/macho_acl.h>
#include <linux/macho_fs.h>
#include <linux/macho_sandbox.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/time.h>
#include <linux/uaccess.h>
#include <linux/utime.h>

#include "internal.h"

#define DARWIN_ATTR_CRTIME		0x0200U
#define DARWIN_ATTR_MODTIME		0x0400U
#define DARWIN_ATTR_CHGTIME		0x0800U
#define DARWIN_ATTR_ACCTIME		0x1000U
#define DARWIN_ATTR_BKUPTIME		0x2000U
#define DARWIN_ATTR_OWNERID		0x8000U
#define DARWIN_ATTR_GRPID		0x10000U
#define DARWIN_ATTR_ACCESSMASK		0x20000U
#define DARWIN_ATTR_UTIMES_NULL		0x0400U
#define DARWIN_ATTR_NOFOLLOW_ANY	0x0800U
#define DARWIN_ATTR_RESOLVE_BENEATH	0x1000U
#define DARWIN_ATTR_UNIQUE		0x2000U

#define DARWIN_SETATTR_OPTIONS	(DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_UTIMES_NULL | \
				 DARWIN_ATTR_NOFOLLOW_ANY | DARWIN_ATTR_RESOLVE_BENEATH | \
				 DARWIN_ATTR_UNIQUE)
/* XNU ATTR_MAX_BUFFER for processes without long-path opt-in. */
#define DARWIN_ATTR_MAX_BUFFER	8192U

static int macho_utimes_vnode(const struct file *file)
{
	switch (file_inode(file)->i_sb->s_magic) {
	case SOCKFS_MAGIC:
	case PIPEFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
		return -EINVAL;
	default:
		return 0;
	}
}

static int macho_set_finder_info(const struct path *path, const u8 *finder_info)
{
	int error = mnt_want_write(path->mnt);

	if (error)
		return error;
	error = macho_store_finder_info(mnt_idmap(path->mnt), path->dentry,
				       finder_info, MACHO_FINDER_INFO_SIZE, 0);
	mnt_drop_write(path->mnt);
	return error;
}

static int macho_apply_setattrs(const struct path *path, const struct iattr *requested,
				bool nofollow)
{
	struct inode *inode = d_inode(path->dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct delegated_inode delegated_inode = {};
	struct iattr attrs;
	int error;

	if (!requested->ia_valid)
		return 0;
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
		if (nofollow && S_ISLNK(inode->i_mode))
			attrs.ia_valid |= ATTR_MACHO_SYMLINK_MODE;
	}
	if (attrs.ia_valid & (ATTR_UID | ATTR_GID)) {
		error = security_path_chown(path,
			from_vfsuid(idmap, i_user_ns(inode), attrs.ia_vfsuid),
			from_vfsgid(idmap, i_user_ns(inode), attrs.ia_vfsgid));
		if (error)
			goto out_unlock;
		if (!S_ISDIR(inode->i_mode))
			attrs.ia_valid |= ATTR_KILL_PRIV;
		/* Darwin permits establishing a new mode along with new ownership. */
		if (!(attrs.ia_valid & ATTR_MODE))
			attrs.ia_valid |= ATTR_KILL_SUID | ATTR_KILL_SGID;
	}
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

static int macho_set_volume_name(const struct path *path, u8 *input, size_t size)
{
	struct {
		s32 offset;
		u32 length;
	} ref;
	char *name;

	if (size < sizeof(ref))
		return -EINVAL;
	memcpy(&ref, input, sizeof(ref));
	if (ref.offset < 0 || !ref.length || ref.length >= size ||
	    (u32)ref.offset >= size - ref.length)
		return -EINVAL;
	name = (char *)input + ref.offset;
	/* Attribute reference lengths include the byte reserved for the NUL. */
	name[ref.length - 1] = '\0';
	return vfs_set_fslabel(path, name);
}

static int macho_setattrlist_path(const struct path *path, const void __user *attrs,
				  const void __user *data, size_t size, u64 options, bool nofollow)
{
	struct iattr requested = {
		.ia_vfsuid = INVALID_VFSUID,
		.ia_vfsgid = INVALID_VFSGID,
	};
	const u32 time_bits = DARWIN_ATTR_CRTIME | DARWIN_ATTR_MODTIME |
			      DARWIN_ATTR_CHGTIME | DARWIN_ATTR_ACCTIME |
			      DARWIN_ATTR_BKUPTIME;
	const u32 number_bits = DARWIN_ATTR_OWNERID | DARWIN_ATTR_GRPID |
				DARWIN_ATTR_ACCESSMASK;
	u8 *payload __free(kfree) = NULL;
	u8 *input;
	const u8 *finder_info = NULL;
	const u8 *security_ref = NULL;
	size_t security_rem = 0;
	struct timespec64 times[5] = {};
	struct __kernel_timespec packed;
	struct macho_attrlist attr;
	bool has_flags = false;
	u32 bsd_flags = 0;
	unsigned int i;
	int error;
	size_t needed;
	u32 value;

	if (options & ~DARWIN_SETATTR_OPTIONS)
		return -EOPNOTSUPP;
	if (copy_from_user(&attr, attrs, sizeof(attr)))
		return -EFAULT;
	if (attr.bitmap_count != DARWIN_ATTR_GROUPS)
		return -EINVAL;
	if (attr.directory || attr.file || attr.fork)
		return -EOPNOTSUPP;
	if (attr.volume) {
		if (attr.common || (attr.volume != DARWIN_VOL_INFO &&
				    attr.volume != (DARWIN_VOL_INFO | DARWIN_VOL_NAME)))
			return -EOPNOTSUPP;
	} else if (attr.common & ~(time_bits | number_bits | DARWIN_ATTR_FLAGS |
				   DARWIN_ATTR_FINDER_INFO | DARWIN_ATTR_EXTENDED_SECURITY)) {
		return -EOPNOTSUPP;
	}
	if (!attr.common && !(attr.volume & DARWIN_VOL_NAME))
		return 0;
	if (size > DARWIN_ATTR_MAX_BUFFER)
		return -ENOMEM;
	input = memdup_user(data, size);
	if (IS_ERR(input))
		return PTR_ERR(input);
	payload = input;
	if (attr.volume) {
		error = macho_sandbox_check_path(MACHO_SB_OP_FS_RENAME, path);
		if (error)
			return error;
		return macho_set_volume_name(path, input, size);
	}
	if (attr.common == DARWIN_ATTR_FINDER_INFO) {
		error = macho_sandbox_check_path(
			MACHO_SB_OP_FILE_WRITE_FINDERINFO, path);
		if (error)
			return error;
		if (size < MACHO_FINDER_INFO_SIZE)
			return -EINVAL;
		error = macho_set_finder_info(path, input);
		if (!error)
			macho_fsevents_report_path(path, MACHO_FSE_FINDER_INFO_CHANGED);
		return error;
	}
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_ALL, path);
	if (error)
		return error;

	if (attr.common == DARWIN_ATTR_EXTENDED_SECURITY) {
		error = macho_acl_setattrlist(path, input, size);
		if (!error)
			macho_fsevents_report_path(path, MACHO_FSE_STAT_CHANGED);
		return error;
	}
	if (attr.common == DARWIN_ATTR_FLAGS) {
		if (size < sizeof(value))
			return -EINVAL;
		memcpy(&value, input, sizeof(value));
		error = macho_chflags_path(path, value);
		if (!error)
			macho_fsevents_report_path(path, MACHO_FSE_STAT_CHANGED);
		return error;
	}

	needed = hweight32(attr.common & time_bits) * sizeof(packed) +
		 ((attr.common & DARWIN_ATTR_FINDER_INFO) ? MACHO_FINDER_INFO_SIZE : 0) +
		 hweight32(attr.common & number_bits) * sizeof(value) +
		 ((attr.common & DARWIN_ATTR_FLAGS) ? sizeof(value) : 0) +
		 ((attr.common & DARWIN_ATTR_EXTENDED_SECURITY) ? 8 : 0);
	if (size < needed)
		return -EINVAL;

	/*
	 * Darwin packs common setattrlist attributes in bit order:
	 * CRTIME, MODTIME, CHGTIME, ACCTIME, BKUPTIME, FNDRINFO,
	 * OWNERID, GRPID, ACCESSMASK, FLAGS, EXTENDED_SECURITY.
	 */
	for (i = 0; i < ARRAY_SIZE(times); i++) {
		if (!(attr.common & (DARWIN_ATTR_CRTIME << i)))
			continue;
		memcpy(&packed, input, sizeof(packed));
		input += sizeof(packed);
		/* Darwin accepts change/backup times as advisory when unbacked. */
		if (i == 2 || i == 4)
			continue;
		if (packed.tv_nsec < 0 || packed.tv_nsec >= NSEC_PER_SEC)
			return -EINVAL;
		times[i] = (struct timespec64){ packed.tv_sec, packed.tv_nsec };
	}
	if (attr.common & DARWIN_ATTR_CRTIME) {
		requested.ia_valid |= ATTR_BTIME;
		requested.ia_btime = times[0];
	}
	if (attr.common & DARWIN_ATTR_MODTIME) {
		requested.ia_valid |= ATTR_MTIME | ATTR_MTIME_SET | ATTR_TIMES_SET;
		requested.ia_mtime = times[1];
	}
	if (attr.common & DARWIN_ATTR_ACCTIME) {
		requested.ia_valid |= ATTR_ATIME | ATTR_ATIME_SET | ATTR_TIMES_SET;
		requested.ia_atime = times[3];
	}
	if (attr.common & DARWIN_ATTR_FINDER_INFO) {
		finder_info = input;
		input += MACHO_FINDER_INFO_SIZE;
	}
	if (attr.common & DARWIN_ATTR_OWNERID) {
		kuid_t uid;

		memcpy(&value, input, sizeof(value));
		input += sizeof(value);
		uid = make_kuid(current_user_ns(), value);
		if (!uid_valid(uid))
			return -EINVAL;
		requested.ia_vfsuid = VFSUIDT_INIT(uid);
		requested.ia_valid |= ATTR_UID;
	}
	if (attr.common & DARWIN_ATTR_GRPID) {
		kgid_t gid;

		memcpy(&value, input, sizeof(value));
		input += sizeof(value);
		gid = make_kgid(current_user_ns(), value);
		if (!gid_valid(gid))
			return -EINVAL;
		requested.ia_vfsgid = VFSGIDT_INIT(gid);
		requested.ia_valid |= ATTR_GID;
	}
	if (attr.common & DARWIN_ATTR_ACCESSMASK) {
		memcpy(&value, input, sizeof(value));
		input += sizeof(value);
		requested.ia_mode = value & S_IALLUGO;
		requested.ia_valid |= ATTR_MODE;
	}
	if (attr.common & DARWIN_ATTR_FLAGS) {
		memcpy(&bsd_flags, input, sizeof(bsd_flags));
		input += sizeof(bsd_flags);
		has_flags = true;
	}
	if (attr.common & DARWIN_ATTR_EXTENDED_SECURITY) {
		struct {
			s32 offset;
			u32 length;
		} ref;

		security_rem = (payload + size) - input;
		memcpy(&ref, input, sizeof(ref));
		if (ref.offset < (s32)sizeof(ref) || (size_t)ref.offset > security_rem ||
		    ref.length > security_rem - (size_t)ref.offset)
			return -EINVAL;
		security_ref = input;
	}
	if (requested.ia_valid & (ATTR_BTIME | ATTR_TIMES_SET)) {
		requested.ia_valid |= ATTR_MACHO_TIMES;
		if (options & DARWIN_ATTR_UTIMES_NULL)
			requested.ia_valid |= ATTR_TOUCH;
	}
	if (requested.ia_valid) {
		requested.ia_valid |= ATTR_CTIME;
		error = macho_apply_setattrs(path, &requested, nofollow);
		if (error)
			return error;
	}
	if (finder_info) {
		error = macho_set_finder_info(path, finder_info);
		if (error)
			return error;
	}
	if (has_flags) {
		error = macho_chflags_path(path, bsd_flags);
		if (error)
			return error;
	}
	if (security_ref) {
		error = macho_acl_setattrlist(path, security_ref, security_rem);
		if (error)
			return error;
	}
	macho_fsevents_report_path(path, MACHO_FSE_STAT_CHANGED);
	return 0;
}

long macho_setattrlistat(int dirfd, const char __user *path, const void __user *attrs,
			 const void __user *data, size_t size, u64 options)
{
	bool nofollow = options & (DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_NOFOLLOW_ANY);
	unsigned int lookup_flags = nofollow ? 0 : LOOKUP_FOLLOW;
	struct path target;
	int error;

	if (options & DARWIN_ATTR_NOFOLLOW_ANY)
		lookup_flags |= LOOKUP_NO_SYMLINKS;
	if (options & DARWIN_ATTR_RESOLVE_BENEATH)
		lookup_flags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;
	CLASS(filename, name)(path);
retry_lookup:
	error = filename_lookup(dirfd, name, lookup_flags, &target, NULL);
	if (error)
		return error;
	if (options & DARWIN_ATTR_UNIQUE)
		error = macho_check_path_unique(d_inode(target.dentry));
	if (!error)
		error = macho_setattrlist_path(&target, attrs, data, size, options, nofollow);
	path_put(&target);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry_lookup;
	}
	return error;
}

long macho_fsetattrlist(int fd, const void __user *attrs, const void __user *data,
			size_t size, u64 options)
{
	struct file *file;
	int error;

	CLASS(fd_raw, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	error = macho_utimes_vnode(file);
	if (error)
		return error;
	audit_file(file);
	return macho_setattrlist_path(&file->f_path, attrs, data, size, options, true);
}

static int macho_copy_timevals(const void __user *timevals, struct timespec64 times[2])
{
	struct {
		s64 seconds;
		s32 microseconds;
		u32 padding;
	} values[2];

	if (copy_from_user(values, timevals, sizeof(values)))
		return -EFAULT;
	for (unsigned int i = 0; i < ARRAY_SIZE(values); i++) {
		times[i].tv_sec = values[i].seconds;
		/* An invalid timeval must never become a valid timespec sentinel. */
		times[i].tv_nsec = (u32)values[i].microseconds < USEC_PER_SEC ?
				   values[i].microseconds * NSEC_PER_USEC : -1;
	}
	return 0;
}

long macho_utimes(const char __user *path, const void __user *timevals)
{
	struct timespec64 times[2];
	int error = timevals ? macho_copy_timevals(timevals, times) : 0;

	return error ?: do_utimes(AT_FDCWD, path, timevals ? times : NULL, 0);
}

long macho_futimes(int fd, const void __user *timevals)
{
	struct timespec64 times[2];
	struct file *file;
	int error = timevals ? macho_copy_timevals(timevals, times) : 0;

	if (error)
		return error;
	CLASS(fd_raw, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	error = macho_utimes_vnode(file);
	if (error)
		return error;
	return vfs_utimes(&file->f_path, timevals ? times : NULL);
}
