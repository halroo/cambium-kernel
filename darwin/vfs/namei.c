// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/audit.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>

#include "internal.h"

static void macho_parse_volfs_path(struct filename *name)
{
	struct darwin_task *dt = darwin_task(current);
	const char *p = name->name + 6; /* past "/.vol/" */
	u64 volfs_id = 0, object = 0;
	char *resolved __free(kfree) = NULL;
	const char *rest;
	size_t rlen, rest_len, total;
	long ret;

	if (!dt || dt->volfs_resolving || !isdigit(*p))
		return;
	while (isdigit(*p)) {
		volfs_id = volfs_id * 10 + (*p++ - '0');
		if (volfs_id > U32_MAX)
			return;
	}
	if (!volfs_id || *p != '/')
		return;
	p++;
	if (!isdigit(*p))
		return;
	while (isdigit(*p)) {
		u64 digit = *p++ - '0';

		if (object > (U64_MAX - digit) / 10)
			return;
		object = object * 10 + digit;
	}
	if (!object || (*p && *p != '/'))
		return;
	rest = p;

	resolved = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!resolved)
		return;

	dt->volfs_resolving = true;
	ret = macho_fsgetpath_kernel((u32)volfs_id, object, resolved, PATH_MAX);
	dt->volfs_resolving = false;
	if (ret <= 1)
		return;

	rlen = (size_t)ret - 1;
	if (rlen == 1 && resolved[0] == '/' && rest[0] == '/')
		rlen = 0;
	rest_len = strlen(rest);
	total = rlen + rest_len + 1;
	if (total > PATH_MAX)
		return;

	if (total <= EMBEDDED_NAME_MAX && name->name == name->iname) {
		memmove((char *)name->iname + rlen, rest, rest_len + 1);
		memcpy((char *)name->iname, resolved, rlen);
	} else {
		char *buf = kmalloc(total, GFP_KERNEL);

		if (!buf)
			return;
		memcpy(buf, resolved, rlen);
		memcpy(buf + rlen, rest, rest_len + 1);
		if (name->name != name->iname)
			kfree(name->name);
		name->name = buf;
	}
}

void __macho_parse_path(struct filename *name)
{
	static const char nofollow_prefix[] = "/.nofollow/";
	static const char resolve_prefix[] = "/.resolve/";
	static const char volfs_prefix[] = "/.vol/";
	const char *path = name->name;
	const char *flags;
	unsigned int value = 0;

	if (unlikely(!darwin_task_ro(current)->bsd_dispatch ||
		     path[0] != '/' || path[1] != '.'))
		return;
	if (!strncmp(path, nofollow_prefix, sizeof(nofollow_prefix) - 1)) {
		name->macho_resolve = MACHO_RESOLVE_NOFOLLOW_ANY;
		name->macho_path_offset = sizeof(nofollow_prefix) - 2;
		return;
	}
	if (!strncmp(path, volfs_prefix, sizeof(volfs_prefix) - 1)) {
		macho_parse_volfs_path(name);
		return;
	}
	if (strncmp(path, resolve_prefix, sizeof(resolve_prefix) - 1))
		return;
	flags = path + sizeof(resolve_prefix) - 1;
	/* The XNU length includes the NUL: "/.resolve/1" is recognized. */
	if (!flags[0])
		return;
	name->macho_resolve = -EINVAL;
	if (!isdigit(*flags) || (*flags == '0' && flags[1] != '/'))
		return;
	do {
		value = value * 10 + (*flags++ - '0');
		if (value > MACHO_RESOLVE_VALID)
			return;
	} while (isdigit(*flags));
	if (*flags != '/')
		return;
	if (value & ~MACHO_RESOLVE_SUPPORTED) {
		name->macho_resolve = -EOPNOTSUPP;
		return;
	}
	name->macho_resolve = value;
	name->macho_path_offset = flags - path;
	if (value & MACHO_RESOLVE_NOQUARANTINE) {
		struct darwin_task *dt = darwin_task(current);

		if (dt)
			dt->resolve_noquarantine = true;
	}
}

int macho_path_check_unique(const struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);

	/*
	 * The Linux VFS cannot create directory hardlinks. i_nlink for an
	 * ordinary directory counts its children, not additional names.
	 */
	if (inode && !S_ISDIR(inode->i_mode) && READ_ONCE(inode->i_nlink) > 1)
		return -EMACHONOTCAPABLE;
	return 0;
}

/* Procfs descriptor links use the live or staged table for this Darwin open. */
struct files_struct *namei_macho_fd_files(struct task_struct *task)
{
	struct files_struct *files;

	if (!current->nameidata)
		return NULL;
	files = nd_macho_fd_files(current->nameidata);
	if (!files)
		return NULL;
	if (task == current ||
	    (task == current->group_leader &&
	     READ_ONCE(task->files) == current->files))
		return files;
	return NULL;
}

void namei_macho_fd_link(const struct macho_fd_link *link)
{
	/* Path components below a descriptor still use the normal path walk. */
	if (current->nameidata &&
	    nd_try_set_macho_fd_link(current->nameidata, link))
		get_file(link->file);
}

int macho_open_fd_link(struct filename *name, const struct path *nd_path,
		       unsigned int nd_flags, u32 guard_flags,
		       const struct open_flags *op, struct file *file)
{
	int error;

	if (macho_path_has_resolve(name, MACHO_RESOLVE_UNIQUE)) {
		error = macho_path_check_unique(file->f_path.dentry);
		if (error)
			return error;
	}
	if (macho_path_has_resolve(name, MACHO_RESOLVE_NOQUARANTINE)) {
		error = macho_quarantine_check_resolve(&file->f_path);
		if (error)
			return error;
	}
	if ((nd_flags & LOOKUP_DIRECTORY) && !d_can_lookup(nd_path->dentry))
		return -ENOTDIR;
	if (guard_flags & MACHO_GUARD_DUP)
		return -EPERM;
	if (d_is_symlink(file->f_path.dentry) && !op->macho_symlink)
		return -ELOOP;
	if ((op->acc_mode & MAY_READ && !(file->f_mode & FMODE_READ)) ||
	    (op->acc_mode & MAY_WRITE && !(file->f_mode & FMODE_WRITE)))
		return -EACCES;
	audit_inode(name, nd_path->dentry, 0);
	return security_file_receive(file);
}

struct file *macho_file_open(int dfd, struct filename *name, const struct open_flags *op,
			     struct files_struct *files, struct macho_open_file_info *info)
{
	struct file *file;

	if (IS_ERR(name))
		return ERR_CAST(name);

	if (macho_path_has_resolve(name, MACHO_RESOLVE_NOQUARANTINE) &&
	    (op->open_flag & O_TRUNC)) {
		struct path pre_path;
		unsigned int pre_flags = (op->lookup_flags & LOOKUP_NO_SYMLINKS) ?
			LOOKUP_NO_SYMLINKS :
			((op->open_flag & O_NOFOLLOW) ? 0 : LOOKUP_FOLLOW);

		if (!filename_lookup(dfd, name, pre_flags, &pre_path, NULL)) {
			int qerr = macho_quarantine_check_resolve(&pre_path);

			path_put(&pre_path);
			if (qerr)
				return ERR_PTR(qerr);
		}
	}

	file = do_file_open_with_files(dfd, name, op, files, info);
	if (!IS_ERR(file)) {
		if (macho_path_has_resolve(name, MACHO_RESOLVE_NOQUARANTINE)) {
			int qerr = macho_quarantine_check_resolve(&file->f_path);

			if (qerr) {
				fput(file);
				return ERR_PTR(qerr);
			}
		}
		macho_quarantine_file_open(file, op->open_flag);
		if (unlikely(macho_fsevents_active()) &&
		    (op->open_flag & (O_CREAT | O_TRUNC))) {
			if (file->f_mode & FMODE_CREATED) {
				if (macho_fsevents_want(MACHO_FSE_CREATE_FILE))
					macho_fsevents_report_path(&file->f_path,
								   MACHO_FSE_CREATE_FILE);
			} else if ((op->open_flag & O_TRUNC) &&
				   macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED)) {
				macho_fsevents_report_file_write(file);
			}
		}
	}
	return file;
}

int macho_mkdirat(int dfd, const char __user *pathname, umode_t mode)
{
	unsigned int lookup_flags = LOOKUP_DIRECTORY;
	struct delegated_inode delegated_inode = {};
	bool want_post = unlikely(macho_quarantine_current_active() ||
				  macho_fsevents_want(MACHO_FSE_CREATE_DIR));
	struct path created = {};
	struct dentry *dentry;
	struct path path;
	int err;

retry:
	dentry = start_creating_user_path(dfd, pathname, &path, lookup_flags);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	err = security_path_mkdir(&path, dentry,
				  mode_strip_umask(path.dentry->d_inode, mode));
	if (!err) {
		dentry = vfs_mkdir(mnt_idmap(path.mnt), path.dentry->d_inode,
				   dentry, mode, &delegated_inode);
		if (IS_ERR(dentry)) {
			err = PTR_ERR(dentry);
		} else if (want_post) {
			created.mnt = mntget(path.mnt);
			created.dentry = dget(dentry);
		}
	}
	end_creating_path(&path, dentry);
	if (is_delegated(&delegated_inode)) {
		err = break_deleg_wait(&delegated_inode);
		if (!err)
			goto retry;
	}
	if (retry_estale(err, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	if (created.dentry) {
		if (macho_quarantine_current_active())
			macho_quarantine_dentry_create(created.mnt, created.dentry);
		macho_fsevents_report_path(&created, MACHO_FSE_CREATE_DIR);
		path_put(&created);
	}
	return err;
}

int macho_mknodat(int dfd, const char __user *pathname, umode_t mode,
		  unsigned int dev)
{
	struct path created;
	int err;

	CLASS(filename, name)(pathname);
	err = filename_mknodat(dfd, name, mode, dev);
	if (!err &&
	    unlikely(macho_quarantine_current_active() ||
		     macho_fsevents_want(MACHO_FSE_CREATE_FILE)) &&
	    !filename_lookup(dfd, name, 0, &created, NULL)) {
		if (macho_quarantine_current_active())
			macho_quarantine_dentry_create(created.mnt, created.dentry);
		macho_fsevents_report_path(&created, MACHO_FSE_CREATE_FILE);
		path_put(&created);
	}
	return err;
}

int macho_symlinkat(const char __user *oldname, int newdfd,
		    const char __user *newname)
{
	struct darwin_task *dt = darwin_task(current);
	struct path created;
	int err;

	CLASS(filename, from)(oldname);
	if (dt)
		dt->resolve_noquarantine = false;
	CLASS(filename, to)(newname);
	err = filename_symlinkat(from, newdfd, to);
	if (!err &&
	    unlikely(macho_quarantine_current_active() ||
		     macho_fsevents_want(MACHO_FSE_CREATE_FILE)) &&
	    !filename_lookup(newdfd, to, 0, &created, NULL)) {
		if (macho_quarantine_current_active())
			macho_quarantine_dentry_create(created.mnt, created.dentry);
		macho_fsevents_report_path(&created, MACHO_FSE_CREATE_FILE);
		path_put(&created);
	}
	return err;
}

int macho_unlinkat(int dfd, const char __user *pathname, int flags,
		   bool nofollow_any)
{
	unsigned int lookup_flags = nofollow_any ? LOOKUP_NO_SYMLINKS : 0;
	struct path target = {};
	bool have_target = false;
	int err;

	if (flags & ~AT_REMOVEDIR)
		return -EINVAL;

	CLASS(filename, name)(pathname);
	if (unlikely(macho_fsevents_want(MACHO_FSE_DELETE)) && !IS_ERR(name) &&
	    !filename_lookup(dfd, name, lookup_flags, &target, NULL))
		have_target = true;

	if (flags & AT_REMOVEDIR)
		err = do_filename_rmdir(dfd, name, lookup_flags);
	else
		err = do_filename_unlinkat(dfd, name, lookup_flags);

	if (have_target) {
		if (!err)
			macho_fsevents_report_path(&target, MACHO_FSE_DELETE);
		path_put(&target);
	}
	return err;
}

int macho_unlinkat_nofollow(int dfd, const char __user *pathname, int flags)
{
	return macho_unlinkat(dfd, pathname, flags, true);
}

int macho_linkat_special(int olddfd, const char __user *oldpath, int newdfd,
			 const char __user *newpath, int flags, u32 darwin_flags)
{
	const u32 nofollow_any = 0x0800U;
	const u32 beneath = 0x2000U;
	const u32 unique = 0x8000U;
	struct darwin_task *dt = darwin_task(current);
	unsigned int lflags = 0;

	if (darwin_flags & nofollow_any)
		lflags |= LOOKUP_NO_SYMLINKS;
	if (darwin_flags & beneath)
		lflags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	CLASS(filename, old)(oldpath);
	CLASS(filename, new)(newpath);
	if (dt)
		dt->resolve_noquarantine = false;
	if ((darwin_flags & unique) ||
	    macho_path_has_resolve(old, MACHO_RESOLVE_NOQUARANTINE)) {
		struct path opath;
		unsigned int olflags = lflags |
			((flags & AT_SYMLINK_FOLLOW) ? LOOKUP_FOLLOW : 0);
		int err;

		err = filename_lookup(olddfd, old, olflags, &opath, NULL);
		if (err) {
			if (darwin_flags & unique)
				return err;
		} else {
			if (darwin_flags & unique)
				err = macho_check_path_unique(d_inode(opath.dentry));
			if (!err &&
			    macho_path_has_resolve(old, MACHO_RESOLVE_NOQUARANTINE))
				err = macho_quarantine_check_resolve(&opath);
			path_put(&opath);
			if (err)
				return err;
		}
	}
	return do_filename_linkat(olddfd, old, newdfd, new, flags, lflags);
}

int macho_linkat_nofollow(int olddfd, const char __user *oldpath, int newdfd,
			  const char __user *newpath, int flags)
{
	return macho_linkat_special(olddfd, oldpath, newdfd, newpath, flags, 0x0800U);
}

static bool macho_mnt_path_connected(struct vfsmount *mnt, struct dentry *dentry)
{
	if (mnt->mnt_root == mnt->mnt_sb->s_root)
		return true;
	return is_subdir(dentry, mnt->mnt_root);
}

bool macho_rename_same_volume(const struct path *old_path,
			      const struct path *new_path)
{
	const unsigned int policy = MNT_NOSUID | MNT_NODEV | MNT_NOEXEC |
				    MNT_NOSYMFOLLOW;
	struct vfsmount *old_mnt = old_path->mnt;
	struct vfsmount *new_mnt = new_path->mnt;

	return old_mnt->mnt_sb == new_mnt->mnt_sb &&
	       mnt_idmap(old_mnt) == mnt_idmap(new_mnt) &&
	       !((READ_ONCE(old_mnt->mnt_flags) ^ READ_ONCE(new_mnt->mnt_flags)) & policy) &&
	       our_mnt(old_mnt) && our_mnt(new_mnt) &&
	       macho_mnt_path_connected(old_mnt, old_path->dentry) &&
	       macho_mnt_path_connected(new_mnt, new_path->dentry);
}

int macho_renameatx(int olddfd, const char __user *oldpath, int newdfd,
		    const char __user *newpath, unsigned int flags)
{
	const unsigned int swap = 0x02, excl = 0x04, nofollow_any = 0x10;
	const unsigned int seclude = 0x01, beneath = 0x20;
	struct darwin_task *dt = darwin_task(current);
	unsigned int lflags;
	bool track_qtn, track_fse, was_noop = false;
	struct path old_parent = {};
	char old_leaf[NAME_MAX + 1];
	int err;

	old_leaf[0] = '\0';

	if (flags & ~(swap | excl | nofollow_any | seclude | beneath))
		return -EINVAL;

	CLASS(filename, old)(oldpath);
	CLASS(filename, new)(newpath);
	if (dt)
		dt->resolve_noquarantine = false;

	lflags = flags & nofollow_any ? LOOKUP_NO_SYMLINKS : 0;
	if (flags & beneath)
		lflags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;
	if (macho_path_has_resolve(old, MACHO_RESOLVE_NOQUARANTINE)) {
		struct path opath;

		if (!filename_lookup(olddfd, old, lflags, &opath, NULL)) {
			int qerr = macho_quarantine_check_resolve(&opath);

			path_put(&opath);
			if (qerr)
				return qerr;
		}
	}
	if (macho_path_has_resolve(new, MACHO_RESOLVE_NOQUARANTINE)) {
		struct path npath;

		if (!filename_lookup(newdfd, new, lflags, &npath, NULL)) {
			int qerr = macho_quarantine_check_resolve(&npath);

			path_put(&npath);
			if (qerr)
				return qerr;
		}
	}

	track_qtn = unlikely(macho_quarantine_current_active()) &&
		    !IS_ERR(old) && !IS_ERR(new);
	track_fse = unlikely(macho_fsevents_want(MACHO_FSE_RENAME) ||
			     ((flags & swap) &&
			      macho_fsevents_want(MACHO_FSE_STAT_CHANGED))) &&
		    !IS_ERR(old) && !IS_ERR(new);
	if (track_qtn || track_fse) {
		struct path pre_old = {}, pre_new = {};
		int err_old = filename_lookup(olddfd, old, lflags, &pre_old, NULL);
		int err_new = filename_lookup(newdfd, new, lflags, &pre_new, NULL);

		if (!err_old && !err_new &&
		    d_inode(pre_old.dentry) == d_inode(pre_new.dentry))
			was_noop = true;
		if (!err_old && track_fse) {
			struct name_snapshot snap;

			old_parent.mnt = mntget(pre_old.mnt);
			old_parent.dentry = dget_parent(pre_old.dentry);
			take_dentry_name_snapshot(&snap, pre_old.dentry);
			strscpy(old_leaf, snap.name.name, sizeof(old_leaf));
			release_dentry_name_snapshot(&snap);
		}
		if (!err_old)
			path_put(&pre_old);
		if (!err_new)
			path_put(&pre_new);
	}

	err = do_filename_renameat2(olddfd, old, newdfd, new,
				    (flags & swap ? RENAME_EXCHANGE : 0) |
				    (flags & excl ? RENAME_NOREPLACE : 0),
				    lflags, true);
	if (!err && !was_noop && unlikely(track_qtn || track_fse)) {
		struct path moved;

		if (!filename_lookup(newdfd, new, lflags, &moved, NULL)) {
			if (track_qtn)
				macho_quarantine_dentry_moved(moved.mnt, moved.dentry);
			if (track_fse)
				macho_fsevents_report_rename(&old_parent, old_leaf, &moved);
			path_put(&moved);
		}
		if ((flags & swap) &&
		    !filename_lookup(olddfd, old, lflags, &moved, NULL)) {
			if (track_qtn)
				macho_quarantine_dentry_moved(moved.mnt, moved.dentry);
			if (track_fse)
				macho_fsevents_report_path(&moved, MACHO_FSE_STAT_CHANGED);
			path_put(&moved);
		}
	}
	if (old_parent.mnt)
		path_put(&old_parent);
	return err;
}
