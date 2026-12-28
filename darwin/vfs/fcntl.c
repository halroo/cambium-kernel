// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fadvise.h>
#include <linux/falloc.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/ktime.h>
#include <linux/macho_fs.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_proc.h>
#include <linux/macho_quarantine.h>
#include <linux/mount.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "internal.h"

#define DARWIN_F_GETOWN			5
#define DARWIN_F_SETOWN			6
#define DARWIN_F_GETLK			7
#define DARWIN_F_SETLK			8
#define DARWIN_F_SETLKW			9
#define DARWIN_F_SETLKWTIMEOUT		10
#define DARWIN_F_FLUSH_DATA		40
#define DARWIN_F_CHKCLEAN		41
#define DARWIN_F_PREALLOCATE		42
#define DARWIN_F_SETSIZE		43
#define DARWIN_F_RDADVISE		44
#define DARWIN_F_RDAHEAD		45
#define DARWIN_F_NOCACHE		48
#define DARWIN_F_GETPATH		50
#define DARWIN_F_FULLFSYNC		51
#define DARWIN_F_PATHPKG_CHECK		52
#define DARWIN_F_GLOBAL_NOCACHE		55
#define DARWIN_F_ADDSIGS		59
#define DARWIN_F_ADDFILESIGS		61
#define DARWIN_F_NODIRECT		62
#define DARWIN_F_GETPROTECTIONCLASS	63
#define DARWIN_F_SETPROTECTIONCLASS	64
#define DARWIN_F_DUPFD_CLOEXEC		67
#define DARWIN_F_SETNOSIGPIPE		73
#define DARWIN_F_GETNOSIGPIPE		74
#define DARWIN_F_SINGLE_WRITER		76
#define DARWIN_F_BARRIERFSYNC		85
#define DARWIN_F_OFD_SETLK		90
#define DARWIN_F_OFD_SETLKW		91
#define DARWIN_F_OFD_GETLK		92
#define DARWIN_F_OFD_SETLKWTIMEOUT	93
#define DARWIN_F_SETCONFINED		95
#define DARWIN_F_GETCONFINED		96
#define DARWIN_F_ADDFILESIGS_RETURN	97
#define DARWIN_F_CHECK_LV		98
#define DARWIN_F_PUNCHHOLE		99
#define DARWIN_F_GETPATH_NOFIRMLINK	102
#define DARWIN_F_RDLCK			1
#define DARWIN_F_UNLCK			2
#define DARWIN_F_WRLCK			3
#define DARWIN_F_ALLOCATECONTIG		0x00000002U
#define DARWIN_F_ALLOCATEALL		0x00000004U
#define DARWIN_F_ALLOCATEPERSIST	0x00000008U
#define DARWIN_F_ALLOCATE_VALID		(DARWIN_F_ALLOCATECONTIG | \
					 DARWIN_F_ALLOCATEALL | \
					 DARWIN_F_ALLOCATEPERSIST)
#define DARWIN_F_PEOFPOSMODE		3
#define DARWIN_F_VOLPOSMODE		4
#define MACHO_SETFL_MASK		(O_APPEND | O_NONBLOCK | FASYNC | O_SYNC | O_DSYNC)

static unsigned int macho_lock_cmd(unsigned int cmd)
{
	switch (cmd) {
	case DARWIN_F_GETLK:
		return F_GETLK;
	case DARWIN_F_SETLK:
		return F_SETLK;
	case DARWIN_F_SETLKW:
	case DARWIN_F_SETLKWTIMEOUT:
		return F_SETLKW;
	case DARWIN_F_OFD_SETLK:
		return F_OFD_SETLK;
	case DARWIN_F_OFD_SETLKW:
	case DARWIN_F_OFD_SETLKWTIMEOUT:
		return F_OFD_SETLKW;
	case DARWIN_F_OFD_GETLK:
		return F_OFD_GETLK;
	default:
		return 0;
	}
}

static int macho_fcntl_lock(unsigned int fd, struct file *file,
			    unsigned int cmd, void __user *arg, bool timed)
{
	struct {
		s64 start;
		s64 len;
		s32 pid;
		s16 type;
		s16 whence;
		s64 timeout_sec;
		s64 timeout_nsec;
	} request;
	size_t size = timed ? sizeof(request) : offsetof(typeof(request), timeout_sec);
	struct flock lock = {};
	bool query = cmd == F_GETLK || cmd == F_OFD_GETLK;
	int err;

	/* Darwin record locks operate on vnode descriptors. */
	if ((file->f_mode & FMODE_PATH) || (file->f_path.mnt->mnt_flags & MNT_INTERNAL))
		return -EBADF;
	err = security_file_fcntl(file, cmd, (unsigned long)arg);
	if (err)
		return err;
	if (copy_from_user(&request, arg, size))
		return -EFAULT;

	switch (request.type) {
	case DARWIN_F_RDLCK:
		lock.l_type = F_RDLCK;
		break;
	case DARWIN_F_WRLCK:
		lock.l_type = F_WRLCK;
		break;
	case DARWIN_F_UNLCK:
		/* XNU permits this query and only reports conflicting writers. */
		lock.l_type = query ? F_RDLCK : F_UNLCK;
		break;
	default:
		return -EINVAL;
	}
	lock.l_whence = request.whence;
	if (request.whence == SEEK_CUR) {
		loff_t pos = READ_ONCE(file->f_pos);

		/* XNU copies out the adjusted start even on an unblocked query. */
		if (check_add_overflow(request.start, pos, &request.start))
			return pos < 0 ? -EINVAL : -EOVERFLOW;
		lock.l_whence = SEEK_SET;
	}
	lock.l_start = request.start;
	lock.l_len = request.len;
	/* Darwin ignores input l_pid even for the ordinary OFD commands. */
	if (!query) {
		if (timed && (request.timeout_sec || request.timeout_nsec)) {
			/*
			 * XNU msleep uses unsigned nanosecond arithmetic and
			 * saturates the deadline. Reserve KTIME_MAX for an
			 * unbounded wait and cap at Linux's representable range.
			 */
			u64 interval = (u64)request.timeout_sec * NSEC_PER_SEC +
				       request.timeout_nsec;

			return fcntl_setlk_timeout(fd, file, cmd, &lock,
						   min_t(u64, interval, KTIME_MAX - 1));
		}
		return fcntl_setlk(fd, file, cmd, &lock);
	}

	err = fcntl_getlk(file, cmd, &lock);
	if (err)
		return err;
	if (lock.l_type == F_UNLCK) {
		request.type = DARWIN_F_UNLCK;
	} else {
		request.type = lock.l_type == F_RDLCK ? DARWIN_F_RDLCK : DARWIN_F_WRLCK;
		request.whence = lock.l_whence;
		request.start = lock.l_start;
		request.len = lock.l_len;
		request.pid = lock.l_pid;
	}
	return copy_to_user(arg, &request, size) ? -EFAULT : 0;
}

char *macho_path_from_root(const struct path *path, const struct path *root,
			   char *buffer, size_t size)
{
	char *name;

	if (path->mnt->mnt_flags & MNT_INTERNAL)
		return ERR_PTR(-EBADF);
	if (d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	name = __d_path(path, root, buffer, size);
	return !name || d_unlinked(path->dentry) ? ERR_PTR(-ENOENT) : name;
}

char *macho_path_in_root(const struct path *path, char *buffer, size_t size)
{
	struct path root;
	char *name;

	get_fs_root(current->fs, &root);
	name = macho_path_from_root(path, &root, buffer, size);
	path_put(&root);
	return name;
}

static int macho_fgetpath(struct file *file, char __user *dest, bool nofirmlink)
{
	char *buffer __free(kfree) = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	char *name;

	if (!buffer)
		return -ENOMEM;
	name = nofirmlink ?
	       macho_path_in_root(&file->f_path, buffer, DARWIN_MAXPATHLEN) :
	       macho_logical_path(&file->f_path, buffer, DARWIN_MAXPATHLEN);
	if (IS_ERR(name))
		return PTR_ERR(name);
	return copy_to_user(dest, name, strlen(name) + 1) ? -EFAULT : 0;
}

static bool macho_is_vnode_file(const struct file *file)
{
	return !(file->f_mode & FMODE_PATH) &&
	       !(file->f_path.mnt->mnt_flags & MNT_INTERNAL);
}

static int macho_fchecklv(struct file *file, const void __user *arg)
{
	static const char denied[] = "library validation does not allow this image";
	struct {
		s64 file_start;
		u64 error_size;
		u64 error_address;
	} request;
	char __user *message;
	size_t count;
	int err;

	if (!macho_is_vnode_file(file))
		return -EBADF;
	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	message = u64_to_user_ptr(request.error_address);
	if (request.error_size && (!message || !access_ok(message, request.error_size)))
		return -EFAULT;

	err = macho_lv_check_file(file, request.file_start);
	if (!err && request.file_start >= 0)
		err = macho_amfi_verify_library_constraint(current->mm, file,
							   (u64)request.file_start);
	if ((err == -EACCES || err == -ENOEXEC || err == -EOPNOTSUPP ||
	     err == -EPERM || err == -ELIBBAD) &&
	    request.error_size) {
		count = min_t(u64, request.error_size - 1, sizeof(denied) - 1);
		if (copy_to_user(message, denied, count) || put_user(0, message + count))
			return -EFAULT;
	}
	return err;
}

static int macho_file_signature(struct file *file, unsigned int cmd, void __user *arg)
{
	struct {
		s64 file_start;
		u64 blob_offset;
		u64 blob_size;
	} request;
	u64 covered;
	int err;

	if (!macho_is_vnode_file(file))
		return -EBADF;
	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	if (request.file_start < 0 || !request.blob_offset || !request.blob_size)
		return -EINVAL;
	err = macho_file_signature_metadata(file, request.file_start, request.blob_offset,
					    request.blob_size, cmd == DARWIN_F_ADDSIGS,
					    &covered);
	if (err || cmd != DARWIN_F_ADDFILESIGS_RETURN)
		return err;
	return put_user(covered, (u64 __user *)arg);
}

int macho_fsync(unsigned int fd, bool datasync)
{
	CLASS(fd, f)(fd);

	if (fd_empty(f))
		return -EBADF;
	return vfs_fsync_darwin(fd_file(f), datasync ? 1 : 0, false);
}

static int macho_fcntl_chkclean(struct file *file)
{
	struct inode *inode = file_inode(file);
	struct address_space *mapping = file->f_mapping;

	if (!macho_is_vnode_file(file))
		return -EBADF;
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	if (mapping &&
	    (mapping_tagged(mapping, PAGECACHE_TAG_DIRTY) ||
	     mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK)))
		return -EBUSY;
	if (!ext4_macho_inode_clean(inode))
		return -EBUSY;
	return 0;
}

static int macho_fcntl_preallocate(struct file *file, void __user *arg)
{
	struct {
		u32 fst_flags;
		s32 fst_posmode;
		s64 fst_offset;
		s64 fst_length;
		s64 fst_bytesalloc;
	} fst;
	struct inode *inode = file_inode(file);
	blkcnt_t blocks_before, blocks_after;
	loff_t offset, end;
	int err, copy_err;

	static_assert(sizeof(fst) == 32);

	if (!macho_is_vnode_file(file) || !(file->f_mode & FMODE_WRITE))
		return -EBADF;
	if (copy_from_user(&fst, arg, sizeof(fst)))
		return -EFAULT;
	fst.fst_bytesalloc = 0;
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	if ((fst.fst_flags & ~DARWIN_F_ALLOCATE_VALID) || fst.fst_length < 0)
		return -EINVAL;

	switch (fst.fst_posmode) {
	case DARWIN_F_PEOFPOSMODE:
		if (check_add_overflow(i_size_read(inode), (loff_t)fst.fst_offset,
				       &offset) || offset < 0)
			return -EINVAL;
		break;
	case DARWIN_F_VOLPOSMODE:
		if (fst.fst_offset < 0)
			return -EINVAL;
		offset = fst.fst_offset;
		break;
	default:
		return -EINVAL;
	}

	if (fst.fst_length == 0)
		return copy_to_user(arg, &fst, sizeof(fst)) ? -EFAULT : 0;
	if (check_add_overflow(offset, (loff_t)fst.fst_length, &end) ||
	    end > inode->i_sb->s_maxbytes)
		return -EFBIG;

	blocks_before = READ_ONCE(inode->i_blocks);
	err = vfs_fallocate(file, FALLOC_FL_KEEP_SIZE, offset, fst.fst_length);
	if (err == -EOPNOTSUPP)
		err = -ENOTSUPP;
	if (!err) {
		blocks_after = READ_ONCE(inode->i_blocks);
		if (blocks_after > blocks_before) {
			u64 delta = (u64)(blocks_after - blocks_before) << 9;
			u64 limit = round_up((u64)fst.fst_length,
					     (u64)i_blocksize(inode));

			fst.fst_bytesalloc = (s64)min(delta, limit);
		}
	}
	copy_err = copy_to_user(arg, &fst, sizeof(fst)) ? -EFAULT : 0;
	return err ?: copy_err;
}

static int macho_fcntl_setsize(struct file *file, unsigned long arg)
{
	struct inode *inode = file_inode(file);
	loff_t length;
	int err;

	if (!macho_is_vnode_file(file) || !(file->f_mode & FMODE_WRITE))
		return -EBADF;
	if (get_user(length, (const loff_t __user *)arg))
		return -EFAULT;
	if (IS_APPEND(inode))
		return -EPERM;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EACCES;
	if (length < 0)
		return -EINVAL;
	err = do_ftruncate(file, length, 0);
	if (!err && unlikely(macho_quarantine_current_active()))
		macho_quarantine_file_write(file);
	return err;
}

static int macho_fcntl_rdadvise(struct file *file, const void __user *arg)
{
	struct {
		s64 ra_offset;
		s32 ra_count;
	} __packed ra;

	static_assert(sizeof(ra) == 12);

	if (!macho_is_vnode_file(file))
		return -EBADF;
	if (copy_from_user(&ra, arg, sizeof(ra)))
		return -EFAULT;
	if (ra.ra_offset < 0 || ra.ra_count < 0 ||
	    !S_ISREG(file_inode(file)->i_mode))
		return -EINVAL;
	if (ra.ra_count == 0)
		return 0;
	return vfs_fadvise(file, ra.ra_offset, ra.ra_count, POSIX_FADV_WILLNEED);
}

static int macho_fcntl_punchhole(struct file *file, const void __user *arg)
{
	struct {
		u32 fp_flags;
		u32 reserved;
		s64 fp_offset;
		s64 fp_length;
	} fp;
	struct inode *inode = file_inode(file);
	unsigned int bsize;
	loff_t end;
	int err;

	static_assert(sizeof(fp) == 24);

	if (!macho_is_vnode_file(file))
		return -EBADF;
	if (!(file->f_mode & FMODE_WRITE))
		return -EPERM;
	if (copy_from_user(&fp, arg, sizeof(fp)))
		return -EFAULT;
	if (!S_ISREG(inode->i_mode) || fp.fp_flags || fp.reserved ||
	    fp.fp_offset < 0 || fp.fp_length <= 0 ||
	    check_add_overflow((loff_t)fp.fp_offset, (loff_t)fp.fp_length, &end))
		return -EINVAL;
	bsize = i_blocksize(inode);
	if ((fp.fp_offset & (bsize - 1)) || (fp.fp_length & (bsize - 1)))
		return -EINVAL;

	err = vfs_fallocate(file, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
			    fp.fp_offset, fp.fp_length);
	if (err == -EOPNOTSUPP)
		return -ENOTSUPP;
	if (!err && unlikely(macho_quarantine_current_active()))
		macho_quarantine_file_write(file);
	return err;
}

long macho_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg, bool *signed_result)
{
	struct macho_fd_guard fd_guard = {};
	bool duplicate = cmd == F_DUPFD || cmd == DARWIN_F_DUPFD_CLOEXEC;
	CLASS(fd_raw_guard, f)(fd, duplicate ? &fd_guard : NULL);
	struct file *file = fd_file(f);
	unsigned int lock_cmd;
	int err;

	if (fd_empty(f))
		return -EBADF;

	lock_cmd = macho_lock_cmd(cmd);
	if (lock_cmd)
		return macho_fcntl_lock(fd, file, lock_cmd, (void __user *)arg,
					cmd == DARWIN_F_SETLKWTIMEOUT ||
					cmd == DARWIN_F_OFD_SETLKWTIMEOUT);

	if (cmd == DARWIN_F_SETNOSIGPIPE || cmd == DARWIN_F_GETNOSIGPIPE) {
		if (file->f_mode & FMODE_PATH)
			return -EBADF;
		err = security_file_fcntl(file, cmd, arg);
		if (err)
			return err;
		if (cmd == DARWIN_F_GETNOSIGPIPE)
			return !!(READ_ONCE(file->f_mode) & FMODE_MACHO_NOSIGPIPE);
		spin_lock(&file->f_lock);
		if ((int)arg)
			file->f_mode |= FMODE_MACHO_NOSIGPIPE;
		else
			file->f_mode &= ~FMODE_MACHO_NOSIGPIPE;
		spin_unlock(&file->f_lock);
		return 0;
	}

	/* Darwin's F_DUPFD_CLOEXEC, F_GETOWN and F_SETOWN use different command numbers. */
	if (cmd == DARWIN_F_DUPFD_CLOEXEC)
		cmd = F_DUPFD_CLOEXEC;
	else if (cmd == DARWIN_F_GETOWN)
		cmd = F_GETOWN;
	else if (cmd == DARWIN_F_SETOWN)
		cmd = F_SETOWN;
	/* The syscall entry path translates the file status flags. */
	switch (cmd) {
	case F_SETFL:
		if (unlikely(file->f_mode & FMODE_PATH))
			return -EBADF;
		if (arg & ~MACHO_SETFL_MASK)
			return -EINVAL;
		break;
	case F_DUPFD:
	case F_DUPFD_CLOEXEC:
	case F_GETFD:
	case F_SETFD:
	case F_GETFL:
	case F_GETOWN:
	case F_SETOWN:
	case DARWIN_F_FLUSH_DATA:
	case DARWIN_F_CHKCLEAN:
	case DARWIN_F_PREALLOCATE:
	case DARWIN_F_SETSIZE:
	case DARWIN_F_RDADVISE:
	case DARWIN_F_RDAHEAD:
	case DARWIN_F_NOCACHE:
	case DARWIN_F_GETPATH:
	case DARWIN_F_GETPATH_NOFIRMLINK:
	case DARWIN_F_PATHPKG_CHECK:
	case DARWIN_F_FULLFSYNC:
	case DARWIN_F_GLOBAL_NOCACHE:
	case DARWIN_F_NODIRECT:
	case DARWIN_F_SINGLE_WRITER:
	case DARWIN_F_BARRIERFSYNC:
	case DARWIN_F_ADDSIGS:
	case DARWIN_F_ADDFILESIGS:
	case DARWIN_F_ADDFILESIGS_RETURN:
	case DARWIN_F_CHECK_LV:
	case DARWIN_F_PUNCHHOLE:
	case DARWIN_F_GETPROTECTIONCLASS:
	case DARWIN_F_SETPROTECTIONCLASS:
	case DARWIN_F_SETCONFINED:
	case DARWIN_F_GETCONFINED:
		break;
	default:
		return -EOPNOTSUPP;
	}

	err = security_file_fcntl(file, cmd, arg);
	if (err)
		return err;
	if (cmd == DARWIN_F_SETCONFINED || cmd == DARWIN_F_GETCONFINED)
		return macho_fd_confined(fd, cmd == DARWIN_F_SETCONFINED,
					 (int)arg, !!(f.word & FDPUT_FPUT));
	if (cmd == F_GETOWN || cmd == F_SETOWN) {
		if (file->f_mode & FMODE_PATH)
			return -EBADF;
		if (cmd == F_GETOWN) {
			if (signed_result)
				*signed_result = true;
			return f_getown(file);
		}
		return f_setown(file, (int)arg, 1);
	}
	if (cmd == DARWIN_F_NOCACHE || cmd == DARWIN_F_RDAHEAD ||
	    cmd == DARWIN_F_GLOBAL_NOCACHE || cmd == DARWIN_F_NODIRECT ||
	    cmd == DARWIN_F_SINGLE_WRITER) {
		if (!macho_is_vnode_file(file) || S_ISSOCK(file_inode(file)->i_mode))
			return -EBADF;
		if (cmd == DARWIN_F_RDAHEAD && S_ISREG(file_inode(file)->i_mode))
			(void)vfs_fadvise(file, 0, 0,
					  (int)arg ? POSIX_FADV_NORMAL :
						     POSIX_FADV_RANDOM);
		return 0;
	}
	if (cmd == DARWIN_F_FLUSH_DATA) {
		if (!macho_is_vnode_file(file))
			return -EBADF;
		if (!file->f_op->fsync)
			return -EINVAL;
		return file->f_mapping ? filemap_fdatawrite(file->f_mapping) : 0;
	}
	if (cmd == DARWIN_F_CHKCLEAN)
		return macho_fcntl_chkclean(file);
	if (cmd == DARWIN_F_PREALLOCATE)
		return macho_fcntl_preallocate(file, (void __user *)arg);
	if (cmd == DARWIN_F_SETSIZE)
		return macho_fcntl_setsize(file, arg);
	if (cmd == DARWIN_F_RDADVISE)
		return macho_fcntl_rdadvise(file, (const void __user *)arg);
	if (cmd == DARWIN_F_PUNCHHOLE)
		return macho_fcntl_punchhole(file, (const void __user *)arg);
	if (cmd == DARWIN_F_FULLFSYNC || cmd == DARWIN_F_BARRIERFSYNC) {
		if (file->f_mode & FMODE_PATH)
			return -EBADF;
		return vfs_fsync_darwin(file, cmd == DARWIN_F_BARRIERFSYNC,
					cmd == DARWIN_F_FULLFSYNC);
	}
	if (cmd == DARWIN_F_GETPROTECTIONCLASS) {
		/* Sockets, anonymous pipes and anon inodes use internal mounts. */
		if (file->f_path.mnt->mnt_flags & MNT_INTERNAL)
			return -EBADF;
		/* Filesystems do not currently provide a data-protection class. */
		return -ENOTSUPP;
	}
	if (cmd == DARWIN_F_SETPROTECTIONCLASS) {
		if ((file->f_mode & FMODE_PATH) || S_ISSOCK(file_inode(file)->i_mode))
			return -EBADF;
		/* No filesystem data-protection backend; Darwin callers can fall back. */
		return -ENOTSUPP;
	}
	if (cmd == DARWIN_F_PATHPKG_CHECK)
		return macho_fcntl_package_check(file, (const char __user *)arg);
	if (cmd == DARWIN_F_GETPATH || cmd == DARWIN_F_GETPATH_NOFIRMLINK)
		return macho_fgetpath(file, (char __user *)arg,
				      cmd == DARWIN_F_GETPATH_NOFIRMLINK);
	if (cmd == DARWIN_F_ADDSIGS || cmd == DARWIN_F_ADDFILESIGS ||
	    cmd == DARWIN_F_ADDFILESIGS_RETURN)
		return macho_file_signature(file, cmd, (void __user *)arg);
	if (cmd == DARWIN_F_CHECK_LV)
		return macho_fchecklv(file, (const void __user *)arg);
	if (cmd == F_SETFD)
		return macho_set_close_on_exec(fd, !!(arg & FD_CLOEXEC));
	if (cmd == F_GETFL && (file->f_mode & FMODE_MACHO_EVTONLY))
		return (long)(file->f_flags | MACHO_FCNTL_EVENT_ONLY);
	if (cmd == F_SETFL) {
		int setfl_err = setfl(fd, file, arg & ~(O_SYNC | O_DSYNC),
				      MACHO_SETFL_MASK & ~(O_SYNC | O_DSYNC));

		/* O_SYNC and O_DSYNC rarely change: skip f_lock when they do not. */
		if (!setfl_err &&
		    ((READ_ONCE(file->f_flags) ^ arg) & (O_SYNC | O_DSYNC))) {
			spin_lock(&file->f_lock);
			file->f_flags = (file->f_flags & ~(O_SYNC | O_DSYNC)) |
					(arg & (O_SYNC | O_DSYNC));
			file->f_iocb_flags = iocb_flags(file);
			spin_unlock(&file->f_lock);
		}
		return setfl_err;
	}
	return do_fcntl(fd, cmd, arg, file, fd_guard.flags);
}
