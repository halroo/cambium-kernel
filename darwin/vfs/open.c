// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/open.c. */
#include <linux/audit.h>
#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/macho_acl.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/magic.h>
#include <linux/mnt_idmapping.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "internal.h"

int macho_ftruncate(unsigned int fd, loff_t length)
{
	struct file *file;
	int err;

	if (length < 0)
		return -EINVAL;
	CLASS(fd_raw, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (file->f_mode & FMODE_PATH)
		return S_ISLNK(file_inode(file)->i_mode) ? -EINVAL : -EBADF;
	err = do_ftruncate(file, length, 0);
	if (!err) {
		if (!READ_ONCE(file->f_darwin_was_written))
			WRITE_ONCE(file->f_darwin_was_written, true);
		if (unlikely(macho_quarantine_current_active()))
			macho_quarantine_file_write(file);
		if (unlikely(macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED)))
			macho_fsevents_report_file_write(file);
	}
	return err;
}

long macho_truncate(const char __user *pathname, loff_t length)
{
	unsigned int lookup_flags = LOOKUP_FOLLOW;
	struct path path;
	int error;

	if (length < 0)
		return -EINVAL;

	CLASS(filename, name)(pathname);
retry:
	error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
	if (!error) {
		error = vfs_truncate(&path, length);
		if (!error) {
			macho_quarantine_path_truncate(&path);
			if (unlikely(macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED)))
				macho_fsevents_report_path(&path,
							   MACHO_FSE_CONTENT_MODIFIED);
		}
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

#define DARWIN_ACCESS_READ_OK		(1U << 9)
#define DARWIN_ACCESS_WRITE_OK		(1U << 10)
#define DARWIN_ACCESS_EXECUTE_OK	(1U << 11)
#define DARWIN_ACCESS_DELETE_OK		(1U << 12)
#define DARWIN_ACCESS_APPEND_OK		(1U << 13)
#define DARWIN_ACCESS_RMFILE_OK		(1U << 14)
#define DARWIN_ACCESS_RATTR_OK		(1U << 15)
#define DARWIN_ACCESS_WATTR_OK		(1U << 16)
#define DARWIN_ACCESS_REXT_OK		(1U << 17)
#define DARWIN_ACCESS_WEXT_OK		(1U << 18)
#define DARWIN_ACCESS_RPERM_OK		(1U << 19)
#define DARWIN_ACCESS_WPERM_OK		(1U << 20)
#define DARWIN_ACCESS_CHOWN_OK		(1U << 21)
#define DARWIN_ACCESS_EXTENDED_MASK	0x003ffe00U
#define DARWIN_ACCESS_WRITE_RIGHTS	(DARWIN_ACCESS_WRITE_OK | \
					 DARWIN_ACCESS_DELETE_OK | \
					 DARWIN_ACCESS_APPEND_OK | \
					 DARWIN_ACCESS_RMFILE_OK | \
					 DARWIN_ACCESS_WATTR_OK | \
					 DARWIN_ACCESS_WEXT_OK | \
					 DARWIN_ACCESS_WPERM_OK | \
					 DARWIN_ACCESS_CHOWN_OK)

static int macho_pthread_set_cwd(const struct path *path)
{
	struct path prev_pwd;
	struct darwin_fs *dfs;
	int err;

	get_fs_pwd(current->fs, &prev_pwd);
	err = unshare_fs_struct();
	if (err) {
		path_put(&prev_pwd);
		return err;
	}
	dfs = current->fs->darwin;
	if (!dfs) {
		dfs = kzalloc(sizeof(*dfs), GFP_KERNEL);
		if (!dfs) {
			path_put(&prev_pwd);
			return -ENOMEM;
		}
		write_seqlock(&current->fs->seq);
		current->fs->darwin = dfs;
		write_sequnlock(&current->fs->seq);
	}
	if (!dfs->pthread_cwd) {
		dfs->saved_proc_pwd = prev_pwd;
		dfs->pthread_cwd = true;
	} else {
		path_put(&prev_pwd);
	}
	set_fs_pwd(current->fs, path);
	return 0;
}

long macho_pthread_chdir(const char __user *filename)
{
	unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_DIRECTORY;
	struct path path;
	int error;

	CLASS(filename, name)(filename);
retry:
	error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
	if (!error) {
		error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
		if (!error)
			error = macho_pthread_set_cwd(&path);
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

long macho_pthread_fchdir(int fd)
{
	int error;

	if (fd == -1) {
		struct darwin_fs *dfs = current->fs->darwin;
		struct path proc_pwd = {};

		if (!dfs || !dfs->pthread_cwd)
			return -EBADF;
		if (current != current->group_leader) {
			struct task_struct *leader = current->group_leader;

			task_lock(leader);
			if (leader->fs &&
			    (!leader->fs->darwin || !leader->fs->darwin->pthread_cwd))
				get_fs_pwd(leader->fs, &proc_pwd);
			task_unlock(leader);
		}
		if (!proc_pwd.dentry) {
			proc_pwd = dfs->saved_proc_pwd;
			path_get(&proc_pwd);
		}
		set_fs_pwd(current->fs, &proc_pwd);
		path_put(&proc_pwd);
		if (dfs->saved_proc_pwd.dentry)
			path_put(&dfs->saved_proc_pwd);
		dfs->saved_proc_pwd = (struct path){};
		dfs->pthread_cwd = false;
		return 0;
	}
	if (fd < 0)
		return -EBADF;

	CLASS(fd_raw, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (!d_can_lookup(fd_file(f)->f_path.dentry))
		return -ENOTDIR;
	error = file_permission(fd_file(f), MAY_EXEC | MAY_CHDIR);
	if (!error)
		error = macho_pthread_set_cwd(&fd_file(f)->f_path);
	return error;
}

int macho_check_path_unique(const struct inode *inode)
{
	if (!S_ISDIR(inode->i_mode))
		return READ_ONCE(inode->i_nlink) > 1 ? -EXDEV : 0;

	/* These filesystems prohibit directory hard links. */
	if (inode->i_sb->s_magic != TMPFS_MAGIC &&
	    inode->i_sb->s_magic != EXT4_SUPER_MAGIC &&
	    inode->i_sb->s_magic != 0x42535041)
		return -EOPNOTSUPP;
	return 0;
}

static int macho_access_delete_permission(const struct path *path)
{
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_backing_inode(dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct path parent_path;
	struct inode *dir;
	int res;

	if (dentry == path->mnt->mnt_root || IS_ROOT(dentry))
		return -EACCES;
	if (__mnt_is_readonly(path->mnt))
		return -EROFS;

	parent_path.mnt = path->mnt;
	parent_path.dentry = dget_parent(dentry);
	dir = d_backing_inode(parent_path.dentry);
	res = inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC | MAY_ACCESS);
	if (!res && (dir->i_mode & S_ISVTX) &&
	    !inode_owner_or_capable(idmap, inode) &&
	    !inode_owner_or_capable(idmap, dir))
		res = -EACCES;
	dput(parent_path.dentry);
	return res;
}

static int macho_access_path_permission(const struct path *path, u32 uflags, bool unique)
{
	struct inode *inode = d_backing_inode(path->dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	int mode = 0;
	bool check_rofs = false;
	int res;

	if (unique) {
		res = macho_check_path_unique(inode);
		if (res)
			return res;
	}

	if (!(uflags & DARWIN_ACCESS_EXTENDED_MASK)) {
		mode = uflags & S_IRWXO;
		check_rofs = (mode & MAY_WRITE) && !special_file(inode->i_mode);
	} else {
		bool is_owner = inode_owner_or_capable(idmap, inode);

		if ((uflags & DARWIN_ACCESS_WRITE_RIGHTS) &&
		    (!special_file(inode->i_mode) ||
		     (uflags & (DARWIN_ACCESS_DELETE_OK | DARWIN_ACCESS_RMFILE_OK)))) {
			if (__mnt_is_readonly(path->mnt))
				return -EROFS;
		}
		if (uflags & DARWIN_ACCESS_DELETE_OK) {
			res = macho_access_delete_permission(path);
			if (res)
				return res;
		}
		if ((uflags & DARWIN_ACCESS_CHOWN_OK) &&
		    !capable_wrt_inode_uidgid(idmap, inode, CAP_CHOWN))
			return -EACCES;
		if ((uflags & DARWIN_ACCESS_WPERM_OK) && !is_owner)
			return -EACCES;

		if (uflags & (DARWIN_ACCESS_READ_OK | DARWIN_ACCESS_REXT_OK))
			mode |= MAY_READ;
		if (uflags & (DARWIN_ACCESS_WRITE_OK | DARWIN_ACCESS_APPEND_OK |
			      DARWIN_ACCESS_RMFILE_OK | DARWIN_ACCESS_WEXT_OK))
			mode |= MAY_WRITE;
		if ((uflags & DARWIN_ACCESS_WATTR_OK) && !is_owner)
			mode |= MAY_WRITE;
		if (uflags & DARWIN_ACCESS_EXECUTE_OK)
			mode |= MAY_EXEC;
		/* _RATTR_OK and _RPERM_OK have no POSIX denial mapping in XNU. */
	}

	res = security_path_access(path, mode);
	if (res)
		return res;

	if ((mode & MAY_EXEC) && S_ISREG(inode->i_mode)) {
		if (path_noexec(path))
			return -EACCES;
	}

	if (mode) {
		res = inode_permission(idmap, inode, mode | MAY_ACCESS);
		if (res)
			return res;
	}
	if (check_rofs && __mnt_is_readonly(path->mnt))
		return -EROFS;

	return 0;
}

static int macho_do_faccessat(int dfd, const char __user *filename, u32 uflags, int flags,
			      unsigned int lookup_flags, bool unique)
{
	struct path path;
	int res;
	const struct cred *old_cred = NULL;

	if (flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
		return -EINVAL;

	if (!(flags & AT_SYMLINK_NOFOLLOW))
		lookup_flags |= LOOKUP_FOLLOW;

	if (access_need_override_creds(flags)) {
		old_cred = access_override_creds();
		if (!old_cred)
			return -ENOMEM;
	}

	CLASS(filename_uflags, name)(filename, flags);
retry:
	res = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	if (res)
		goto out;

	res = macho_access_path_permission(&path, uflags, unique);

	path_put(&path);
	if (retry_estale(res, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
out:
	if (old_cred)
		put_cred(revert_creds(old_cred));

	return res;
}

static int macho_validate_access_mode(int mode)
{
	if ((u32)mode & ~(S_IRWXO | DARWIN_ACCESS_EXTENDED_MASK))
		return -EINVAL;
	return 0;
}

int macho_faccessat(int dirfd, const char __user *filename, int mode, u32 flags)
{
	const u32 eaccess = 0x0010, nofollow = 0x0020, nofollow_any = 0x0800;
	const u32 beneath = 0x2000, unique = 0x8000;
	unsigned int lookup_flags = 0;
	int access_flags = 0;
	int err;

	if (flags & ~(eaccess | nofollow | nofollow_any | beneath | unique))
		return -EINVAL;
	err = macho_validate_access_mode(mode);
	if (err)
		return err;

	if (flags & eaccess)
		access_flags |= AT_EACCESS;
	if (flags & (nofollow | nofollow_any))
		access_flags |= AT_SYMLINK_NOFOLLOW;
	if (flags & nofollow_any)
		lookup_flags |= LOOKUP_NO_SYMLINKS;
	if (flags & beneath)
		lookup_flags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	return macho_do_faccessat(dirfd, filename, (u32)mode, access_flags,
				  lookup_flags, flags & unique);
}

int macho_fchmodat_special(int dfd, const char __user *filename, umode_t mode,
			   u32 flags)
{
	const u32 nofollow = 0x0020, nofollow_any = 0x0800;
	const u32 beneath = 0x2000, unique = 0x8000;
	unsigned int lookup_flags = 0;
	struct path path;
	int error;

	if (flags & ~(nofollow | nofollow_any | beneath | unique))
		return -EINVAL;
	if (!(flags & (nofollow | nofollow_any)))
		lookup_flags |= LOOKUP_FOLLOW;
	if (flags & nofollow_any)
		lookup_flags |= LOOKUP_NO_SYMLINKS;
	if (flags & beneath)
		lookup_flags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	CLASS(filename, name)(filename);
retry:
	error = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	if (!error) {
		if (flags & unique)
			error = macho_path_check_unique(path.dentry);
		if (!error)
			error = chmod_common(&path, mode);
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

int macho_fchownat_special(int dfd, const char __user *filename, uid_t user,
			   gid_t group, u32 flags)
{
	const u32 nofollow = 0x0020, nofollow_any = 0x0800;
	const u32 beneath = 0x2000, unique = 0x8000;
	unsigned int lookup_flags = 0;
	struct path path;
	int error;

	if (flags & ~(nofollow | nofollow_any | beneath | unique))
		return -EINVAL;
	if (!(flags & (nofollow | nofollow_any)))
		lookup_flags |= LOOKUP_FOLLOW;
	if (flags & nofollow_any)
		lookup_flags |= LOOKUP_NO_SYMLINKS;
	if (flags & beneath)
		lookup_flags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	CLASS(filename, name)(filename);
retry:
	error = filename_lookup(dfd, name, lookup_flags, &path, NULL);
	if (!error) {
		if (flags & unique)
			error = macho_path_check_unique(path.dentry);
		if (!error) {
			error = mnt_want_write(path.mnt);
			if (!error) {
				error = chown_common(&path, user, group);
				mnt_drop_write(path.mnt);
			}
		}
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

/* Darwin's packed descriptor/string table, not an array of user pointers. */
struct macho_accessx_descriptor {
	u32 name_offset;
	s32 flags;
	s32 pad[2];
};

int macho_access_extended(const void __user *entries, size_t size,
			  s32 __user *results, u32 uid)
{
	struct macho_accessx_descriptor *input;
	struct path path = {};
	const struct cred *old_cred = NULL;
	s32 result[100];
	size_t maximum, count, i, j;
	int error, lookup_error = 0;
	bool have_path = false;

	/* Like XNU, the check-as uid and descriptor padding are unused. */
	if (size > 16 * 1024)
		return -ENOMEM;
	if (size < sizeof(*input) + 2)
		return -EINVAL;
	input = memdup_user(entries, size);
	if (IS_ERR(input))
		return PTR_ERR(input);
	((char *)input)[size - 1] = '\0';

	maximum = (size - 2) / sizeof(*input);
	count = maximum;
	for (i = 0; i < count; i++) {
		j = input[i].name_offset / sizeof(*input);
		if (j > maximum || (j && j <= i) ||
		    input[i].name_offset >= size || (!j && !i)) {
			error = -EINVAL;
			goto out;
		}
		if (j && j < count)
			count = j;
	}
	if (count > ARRAY_SIZE(result)) {
		error = -ENOMEM;
		goto out;
	}
	if (access_need_override_creds(0)) {
		old_cred = access_override_creds();
		if (!old_cred) {
			error = -ENOMEM;
			goto out;
		}
	}
	for (i = 0; i < count; i++) {
		if (input[i].name_offset) {
			CLASS(filename_kernel, name)((char *)input + input[i].name_offset);

			if (have_path) {
				path_put(&path);
				have_path = false;
			}
			lookup_error = filename_lookup(AT_FDCWD, name, LOOKUP_FOLLOW,
						       &path, NULL);
			have_path = !lookup_error;
		}
		/* Offset zero reuses the previous vnode or lookup failure. */
		switch (lookup_error) {
		case -ENOENT:
		case -EACCES:
		case -EPERM:
		case -ENOTDIR:
			error = lookup_error;
			break;
		case 0:
			error = macho_validate_access_mode(input[i].flags);
			if (!error)
				error = macho_access_path_permission(&path,
								     (u32)input[i].flags,
								     false);
			break;
		default:
			error = lookup_error;
			goto out;
		}
		/* Filesystem ENOTSUP is 45, distinct from socket EOPNOTSUPP. */
		result[i] = !error ? 0 : error == -EOPNOTSUPP ? 45 : macho_errno(error);
	}
	error = copy_to_user(results, result, count * sizeof(*result)) ? -EFAULT : 0;
out:
	if (have_path)
		path_put(&path);
	if (old_cred)
		put_cred(revert_creds(old_cred));
	kfree(input);
	return error;
}

static int macho_update_bsd_flags(const struct path *path, u32 flags,
				  u32 expected, u32 *actual)
{
	struct inode *inode = d_inode(path->dentry);
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	bool persistent_flags = inode->i_sb->s_iflags & SB_I_MACHO_BSD_FLAGS;
	bool tmpfs_flags = IS_ENABLED(CONFIG_SHMEM) && inode->i_sb->s_magic == TMPFS_MAGIC;
	bool flag_inode = S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode) ||
			  S_ISLNK(inode->i_mode);
	bool write = !actual || (persistent_flags && flag_inode);
	struct delegated_inode delegated_inode = {};
	struct iattr attr = {
		.ia_valid = ATTR_MACHO_FLAGS | ATTR_CTIME,
		.ia_macho_flags = flags,
	};
	int error;

	if (write) {
		error = mnt_want_write(path->mnt);
		if (error)
			return error;
	}
	if (!actual && ((!tmpfs_flags && !persistent_flags) || !flag_inode)) {
		error = -EOPNOTSUPP;
		goto out_mnt;
	}

retry:
	error = inode_lock_killable(inode);
	if (error)
		goto out_mnt;
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_FLAGS, path);
	if (error)
		goto out_unlock;
	if (actual) {
		/* Authorize the request even when the comparison fails. */
		error = may_setattr(idmap, inode, attr.ia_valid);
		if (!error && !inode_owner_or_capable(idmap, inode))
			error = -EACCES;
		/* tmpfs and other backends without Darwin CAS reject the ioctl. */
		if (!error && !write) {
			error = security_inode_setattr(idmap, path->dentry, &attr);
			if (!error)
				error = -ENOTTY;
		}
		if (!error)
			error = macho_read_bsd_flags_locked(path, actual);
		if (error)
			goto out_unlock;
		if (*actual != expected) {
			if (((flags ^ *actual) & DARWIN_SF_NOUNLINK) &&
			    !capable(CAP_LINUX_IMMUTABLE))
				error = -EPERM;
			else
				error = security_inode_setattr(idmap, path->dentry, &attr);
			goto out_unlock;
		}
	}
	error = notify_change(idmap, path->dentry, &attr, &delegated_inode);
out_unlock:
	inode_unlock(inode);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry;
	}
out_mnt:
	if (write)
		mnt_drop_write(path->mnt);
	return error;
}

int macho_chflags_path(const struct path *path, u32 flags)
{
	return macho_update_bsd_flags(path, flags, 0, NULL);
}

int macho_cas_bsd_flags(const struct path *path, u32 expected, u32 flags, u32 *actual)
{
	return macho_update_bsd_flags(path, flags, expected, actual);
}

int macho_chflagsat(int dirfd, const char __user *filename, u32 flags, bool nofollow)
{
	CLASS(filename, name)(filename);
	unsigned int lookup = nofollow ? 0 : LOOKUP_FOLLOW;
	struct path path;
	int error;

retry:
	error = filename_lookup(dirfd, name, lookup, &path, NULL);
	if (error)
		return error;
	error = macho_chflags_path(&path, flags);
	path_put(&path);
	if (retry_estale(error, lookup)) {
		lookup |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

int macho_fchflags(unsigned int fd, u32 flags)
{
	CLASS(fd_raw, f)(fd);

	if (fd_empty(f))
		return -EBADF;

	audit_file(fd_file(f));
	return macho_chflags_path(&fd_file(f)->f_path, flags);
}

struct file *macho_spawn_open(const char *path, int flags, umode_t mode,
			      struct files_struct *files)
{
	CLASS(filename_kernel, name)(path);
	struct open_flags op;
	struct open_how how = build_open_how(flags, mode);
	int err = build_open_flags(&how, &op);

	if (err)
		return ERR_PTR(err);
	return macho_file_open(AT_FDCWD, name, &op, files, NULL);
}

#define DARWIN_SHM_NAME_MAX	31
#define DARWIN_SHM_ENCODED_MAX	(3 * DARWIN_SHM_NAME_MAX + 1)

struct macho_shm_name {
	char raw[DARWIN_SHM_NAME_MAX + 1];
	char encoded[DARWIN_SHM_ENCODED_MAX];
};

/* XNU names are flat byte strings, even when they contain slashes. */
static int macho_copy_shm_name(const char __user *uname, struct macho_shm_name *name)
{
	char *encoded = name->encoded;
	long len = strncpy_from_user(name->raw, uname, sizeof(name->raw));
	bool dot_entry;

	if (len < 0)
		return len;
	if (len >= sizeof(name->raw))
		return -ENAMETOOLONG;
	if (!len)
		return -EINVAL;

	dot_entry = !strcmp(name->raw, ".") || !strcmp(name->raw, "..");
	for (long i = 0; i < len; i++) {
		unsigned char ch = name->raw[i];

		if (ch == '/' || ch == '%' || dot_entry) {
			*encoded++ = '%';
			*encoded++ = hex_asc_hi(ch);
			*encoded++ = hex_asc_lo(ch);
		} else {
			*encoded++ = ch;
		}
	}
	*encoded = '\0';
	return 0;
}

static int macho_shm_decode_name(const struct qstr *encoded, char *name)
{
	const char *cursor = encoded->name;
	const char *end = cursor + encoded->len;
	unsigned int length = 0;

	while (cursor < end) {
		if (length == DARWIN_SHM_NAME_MAX)
			return -EINVAL;
		if (*cursor == '%') {
			if (end - cursor < 3 || hex2bin((u8 *)name + length, cursor + 1, 1) ||
			    !name[length])
				return -EINVAL;
			cursor += 3;
		} else {
			name[length] = *cursor++;
		}
		length++;
	}
	name[length] = '\0';
	return length ? 0 : -EINVAL;
}

int darwin_shm_check_open(struct dentry *dentry, int open_flag)
{
	char raw_name[DARWIN_SHM_NAME_MAX + 1];
	int error;

	if ((open_flag & O_TRUNC) &&
	    shmem_darwin_state(d_inode(dentry)) != SHMEM_DARWIN_UNALLOCATED)
		return -EINVAL;
	error = macho_shm_decode_name(&dentry->d_name, raw_name);
	if (error)
		return error;
	error = macho_sandbox_check_posix_ipc(
		MACHO_SB_OP_IPC_POSIX_SHM_READ_DATA, raw_name);
	if (error)
		return error;
	if ((open_flag & O_ACCMODE) != O_RDONLY)
		error = macho_sandbox_check_posix_ipc(
			MACHO_SB_OP_IPC_POSIX_SHM_WRITE_DATA, raw_name);
	return error;
}

static struct file *macho_shm_file(const struct path *root, const char *name,
				   const struct open_flags *op)
{
	struct file *file = do_file_open_root(root, name, op);

	if (IS_ERR(file))
		return file;
	if (!S_ISREG(file_inode(file)->i_mode)) {
		fput(file);
		return ERR_PTR(-EINVAL);
	}
	/* Nonblocking open avoids waiting on a FIFO before rejecting it. */
	file->f_flags &= ~O_NONBLOCK;
	return file;
}

long macho_shm_open(const char __user *uname, int flags, umode_t mode)
{
	struct macho_shm_name name;
	struct open_how how = build_open_how(flags | O_LARGEFILE, mode);
	struct open_flags op;
	struct path root;
	long ret;

	ret = macho_copy_shm_name(uname, &name);
	if (ret)
		return ret;
	if (flags & O_CREAT) {
		ret = macho_sandbox_check_posix_ipc(
			MACHO_SB_OP_IPC_POSIX_SHM_WRITE_CREATE, name.raw);
		if (ret)
			return ret;
	}
	ret = macho_shm_root(&root);
	if (ret)
		return ret;

	how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV;
	ret = build_open_flags(&how, &op);
	if (!ret)
		ret = FD_ADD(flags, macho_shm_file(&root, name.encoded, &op));
	path_put(&root);
	return ret;
}

long macho_shm_unlink(const char __user *uname)
{
	struct macho_shm_name name;
	struct dentry *dentry;
	struct delegated_inode delegated = {};
	struct inode *inode;
	struct path root;
	struct mnt_idmap *idmap;
	struct qstr key;
	int error;

	error = macho_copy_shm_name(uname, &name);
	if (error)
		return -EINVAL;
	error = macho_shm_root(&root);
	if (error)
		return error;
	idmap = mnt_idmap(root.mnt);
	error = mnt_want_write(root.mnt);
	if (error)
		goto out_path;

	key = QSTR_LEN(name.encoded, strlen(name.encoded));
retry:
	inode = NULL;
	dentry = start_removing(idmap, root.dentry, &key);
	if (IS_ERR(dentry)) {
		error = PTR_ERR(dentry);
		goto out_write;
	}
	if (!d_is_reg(dentry)) {
		error = -EINVAL;
	} else {
		inode = d_inode(dentry);
		ihold(inode);
		error = macho_sandbox_check_posix_ipc(
			MACHO_SB_OP_IPC_POSIX_SHM_WRITE_UNLINK, name.raw);
		if (!error)
			error = security_path_unlink(&root, dentry);
		if (!error)
			error = vfs_unlink(idmap, d_inode(root.dentry), dentry, &delegated);
	}
	end_removing(dentry);
	iput(inode);
	if (is_delegated(&delegated)) {
		error = break_deleg_wait(&delegated);
		if (!error)
			goto retry;
	}
out_write:
	mnt_drop_write(root.mnt);
out_path:
	path_put(&root);
	return error;
}

long macho_guarded_open(const char __user *path, const u64 __user *guard,
			u32 guard_flags, int flags, umode_t mode,
			unsigned int cmd, bool symlink, bool no_symlinks,
			bool event_only, bool beneath, bool unique)
{
	struct open_how how;
	struct open_flags op;
	struct file *file __free(fput) = NULL;
	u64 token;
	struct macho_open_file_info info = {};
	bool disallow_rw = event_only && !(flags & O_PATH) &&
			   macho_vfs_disallow_rw_evtonly();
	bool caller_nonblock = (flags & O_NONBLOCK) != 0;
	int err;

	if (!(flags & O_CLOEXEC) || !(guard_flags & MACHO_GUARD_DUP) ||
	    (guard_flags & ~MACHO_GUARD_ALL))
		return -EINVAL;
	if (get_user(token, guard))
		return -EFAULT;
	if (!token)
		return -EINVAL;
	if (disallow_rw) {
		if (flags & O_TRUNC)
			return -EINVAL;
		flags = (flags & ~O_ACCMODE) | O_RDONLY;
	}
	if (force_o_largefile())
		flags |= O_LARGEFILE;
	/* Avoid blocking in an unsupported special file's open method. */
	how = build_open_how(flags | O_NONBLOCK, mode & 0777);
	if (no_symlinks)
		how.resolve |= RESOLVE_NO_SYMLINKS;
	if (beneath)
		how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
	err = build_open_flags(&how, &op);
	if (err)
		return err;
	if (disallow_rw)
		op.acc_mode = 0;
	op.macho_flock = cmd;
	op.macho_symlink = symlink;
	if (flags & O_PATH)
		op.open_flag |= __FMODE_EXEC;

	CLASS(filename_flags, name)(path, op.lookup_flags);
	CLASS(get_unused_fd, fd)(how.flags);
	if (fd < 0)
		return fd;
	file = macho_file_open(AT_FDCWD, name, &op, current->files, &info);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (!file)
		return -ENOMEM;
	if (unique) {
		err = macho_check_path_unique(file_inode(file));
		if (err)
			return err;
	}
	if (flags & O_PATH) {
		struct inode *inode = file_inode(file);

		if (!(flags & O_DIRECTORY)) {
			if (S_ISDIR(inode->i_mode))
				return -EISDIR;
			if (S_ISLNK(inode->i_mode))
				return -ELOOP;
			if (S_ISSOCK(inode->i_mode))
				return -EOPNOTSUPP;
			if (!S_ISREG(inode->i_mode) || path_noexec(&file->f_path))
				return -EACCES;
		}
		err = inode_permission(file_mnt_idmap(file), inode, MAY_EXEC);
		if (err)
			return err;
	} else if (!(S_ISREG(file_inode(file)->i_mode) ||
		     S_ISDIR(file_inode(file)->i_mode) ||
		     (symlink && S_ISLNK(file_inode(file)->i_mode)))) {
		return -EOPNOTSUPP;
	}
	if (!info.duplicated) {
		if (!caller_nonblock)
			file->f_flags &= ~O_NONBLOCK;
		if (event_only) {
			file->f_mode |= FMODE_MACHO_EVTONLY;
			if (disallow_rw)
				file->f_mode &= ~(FMODE_READ | FMODE_WRITE |
						  FMODE_PREAD | FMODE_PWRITE);
		}
	}
	err = fd_install_guarded(fd, file, token, guard_flags);
	if (err)
		return err;
	retain_and_null_ptr(file);
	return take_fd(fd);
}

int macho_open_special(int dfd, const char __user *filename, int flags,
		       umode_t mode, unsigned int cmd, bool symlink, bool no_symlinks,
		       bool event_only, bool beneath, bool unique, bool clofork)
{
	struct open_flags op;
	struct open_how how;
	struct file *file;
	struct macho_open_file_info info = {};
	bool disallow_rw = event_only && !(flags & O_PATH) &&
			   macho_vfs_disallow_rw_evtonly();
	int error;

	if (disallow_rw) {
		if (flags & O_TRUNC)
			return -EINVAL;
		flags = (flags & ~O_ACCMODE) | O_RDONLY;
	}
	if (force_o_largefile())
		flags |= O_LARGEFILE;
	how = build_open_how(flags, mode);
	if (no_symlinks)
		how.resolve |= RESOLVE_NO_SYMLINKS;
	if (beneath)
		how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
	error = build_open_flags(&how, &op);
	if (error)
		return error;
	if (disallow_rw)
		op.acc_mode = 0;
	op.macho_flock = cmd;
	op.macho_symlink = symlink;
	if (flags & O_PATH)
		op.open_flag |= __FMODE_EXEC;
	CLASS(filename_flags, name)(filename, op.lookup_flags);
	FD_PREPARE(fdf, how.flags,
		   macho_file_open(dfd, name, &op, current->files, &info));
	if (fdf.err)
		return fdf.err;
	file = fd_prepare_file(fdf);
	if (unique) {
		error = macho_check_path_unique(file_inode(file));
		if (error)
			return error;
	}
	if (flags & O_PATH) {
		struct inode *inode = file_inode(file);

		if (!(flags & O_DIRECTORY)) {
			if (S_ISDIR(inode->i_mode))
				return -EISDIR;
			if (S_ISLNK(inode->i_mode))
				return -ELOOP;
			if (S_ISSOCK(inode->i_mode))
				return -EOPNOTSUPP;
			if (!S_ISREG(inode->i_mode) || path_noexec(&file->f_path))
				return -EACCES;
		}
		error = inode_permission(file_mnt_idmap(file), inode, MAY_EXEC);
		if (error)
			return error;
	}
	/* Darwin retains the requested access mode under the default I/O policy. */
	if (event_only && !info.duplicated) {
		file->f_mode |= FMODE_MACHO_EVTONLY;
		if (disallow_rw)
			file->f_mode &= ~(FMODE_READ | FMODE_WRITE |
					  FMODE_PREAD | FMODE_PWRITE);
	}
	if (info.cloexec)
		macho_set_reserved_cloexec(fd_prepare_fd(fdf));
	if (clofork) {
		error = macho_set_reserved_clofork(fd_prepare_fd(fdf));
		if (error)
			return error;
	}
	return fd_publish(fdf);
}

long macho_guarded_close(unsigned int fd, const u64 __user *guard)
{
	u64 token;

	if (get_user(token, guard))
		return -EFAULT;
	return close_fd_user(fd, &token);
}
