// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/sched/xacct.h>
#include <linux/stat.h>
#include <linux/syscalls.h>
#include <linux/task_io_accounting_ops.h>
#include <linux/uaccess.h>
#include <linux/uio.h>

#include "internal.h"

static inline loff_t *macho_file_ppos(struct file *file)
{
	return file->f_mode & FMODE_STREAM ? NULL : &file->f_pos;
}

static ssize_t macho_sum_iov_bytes(const struct iovec __user *vec,
				   unsigned long vlen, size_t *out_bytes)
{
	size_t total = 0;

	if (vlen > UIO_MAXIOV)
		return -EINVAL;
	for (unsigned long i = 0; i < vlen; i++) {
		struct iovec iov;

		if (copy_from_user(&iov, &vec[i], sizeof(iov)))
			return -EFAULT;
		if (iov.iov_len > MAX_RW_COUNT - total) {
			total = MAX_RW_COUNT;
			break;
		}
		total += iov.iov_len;
	}
	*out_bytes = total;
	return 0;
}

ssize_t macho_read(unsigned int fd, char __user *buf, size_t count)
{
	CLASS(fd_pos, f)(fd);
	ssize_t ret = -EBADF;

	if (!fd_empty(f)) {
		struct file *file = fd_file(f);
		loff_t pos, *ppos;

		if (unlikely(macho_diskimage_has_devices() &&
			     S_ISBLK(file_inode(file)->i_mode))) {
			ret = macho_diskimage_check_raw_rw(
				file, READ_ONCE(file->f_pos), count, false);
			if (unlikely(ret < 0))
				return ret;
		}
		ppos = macho_file_ppos(file);
		if (ppos) {
			pos = *ppos;
			ppos = &pos;
		}
		ret = vfs_read(file, buf, count, ppos);
		if (ret >= 0 && ppos)
			file->f_pos = pos;
	}
	return ret;
}

static inline void macho_post_file_write(struct file *file, ssize_t ret)
{
	if (ret < 0)
		return;
	if (unlikely(macho_quarantine_current_active()))
		macho_quarantine_file_write(file);
	if (ret > 0 && unlikely(macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED)))
		macho_fsevents_report_file_write(file);
}

static void macho_post_file_write_fd(unsigned int fd, ssize_t ret)
{
	bool qtn = unlikely(macho_quarantine_current_active());
	bool fse = ret > 0 &&
		   unlikely(macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED));

	if (ret < 0 || (!qtn && !fse))
		return;
	if (!qtn) {
		struct file *rf;
		bool need_mark;

		rcu_read_lock();
		rf = files_lookup_fd_raw(current->files, fd);
		need_mark = rf && READ_ONCE(rf->f_darwin_fse_state) != 2 &&
			    rf->f_inode &&
			    S_ISREG(READ_ONCE(rf->f_inode->i_mode));
		rcu_read_unlock();
		if (likely(!need_mark))
			return;
	}
	{
		CLASS(fd, f)(fd);
		if (fd_empty(f))
			return;
		if (qtn)
			macho_quarantine_file_write(fd_file(f));
		if (fse)
			macho_fsevents_report_file_write(fd_file(f));
	}
}

static ssize_t macho_do_write(unsigned int fd, const char __user *buf,
			      size_t count, const u64 *guard)
{
	struct darwin_fd_guard fd_guard = {};
	CLASS(fd_pos_guard, f)(fd, &fd_guard);
	ssize_t ret = -EBADF;

	if (!fd_empty(f)) {
		struct file *file = fd_file(f);
		loff_t pos, *ppos;

		ret = darwin_write_guard(file, &fd_guard, guard);
		if (ret)
			return ret;
		if (unlikely(macho_diskimage_has_devices() &&
			     S_ISBLK(file_inode(file)->i_mode))) {
			ret = macho_diskimage_check_raw_rw(
				file, READ_ONCE(file->f_pos), count, true);
			if (unlikely(ret < 0))
				return ret;
		}
		ppos = macho_file_ppos(file);
		if (ppos) {
			pos = *ppos;
			ppos = &pos;
		}
		ret = vfs_write(file, buf, count, ppos);
		if (ret >= 0 && ppos)
			file->f_pos = pos;
		macho_post_file_write(file, ret);
	}
	return ret;
}

ssize_t macho_write(unsigned int fd, const char __user *buf, size_t count)
{
	return macho_do_write(fd, buf, count, NULL);
}

ssize_t macho_check_readv(unsigned int fd, const struct iovec __user *vec,
			  unsigned long vlen)
{
	size_t total = 0;
	ssize_t err;

	if (likely(!macho_diskimage_has_devices()))
		return 0;
	{
		CLASS(fd, f)(fd);
		if (fd_empty(f) || likely(!S_ISBLK(file_inode(fd_file(f))->i_mode)))
			return 0;
		err = macho_sum_iov_bytes(vec, vlen, &total);
		if (err)
			return err;
		return macho_diskimage_check_raw_rw(fd_file(f),
						    READ_ONCE(fd_file(f)->f_pos),
						    total, false);
	}
}

ssize_t macho_writev(unsigned long fd, const struct iovec __user *vec,
		     unsigned long vlen)
{
	ssize_t ret;

	if (unlikely(macho_diskimage_has_devices())) {
		CLASS(fd, f)(fd);
		if (!fd_empty(f) &&
		    unlikely(S_ISBLK(file_inode(fd_file(f))->i_mode))) {
			size_t total = 0;

			ret = macho_sum_iov_bytes(vec, vlen, &total);
			if (ret)
				return ret;
			ret = macho_diskimage_check_raw_rw(
				fd_file(f), READ_ONCE(fd_file(f)->f_pos),
				total, true);
			if (ret < 0)
				return ret;
		}
	}

	ret = do_writev_guarded(fd, vec, vlen, 0, NULL);
	macho_post_file_write_fd(fd, ret);
	return ret;
}

ssize_t macho_guarded_write(unsigned int fd, const u64 __user *guard,
			    const char __user *buf, size_t count)
{
	u64 token;

	if (get_user(token, guard))
		return -EFAULT;
	if (count > INT_MAX)
		return -EINVAL;
	return macho_do_write(fd, buf, count, &token);
}

static ssize_t macho_do_positioned_io(unsigned int fd, char __user *buf,
				      size_t count, loff_t pos, bool write,
				      const u64 *guard)
{
	struct iov_iter iter;
	struct file *file;
	ssize_t ret;

	if (count > INT_MAX || (write && pos == -1))
		return -EINVAL;

	struct macho_fd_guard fd_guard = {};
	CLASS(fd_guard, f)(fd, write ? &fd_guard : NULL);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (write) {
		ret = darwin_write_guard(file, &fd_guard, guard);
		if (ret)
			return ret;
	}
	/* A pipe end opened in the wrong direction reports EBADF first. */
	if (!(file->f_mode & (write ? FMODE_WRITE : FMODE_READ)))
		return -EBADF;
	if (!(file->f_mode & (write ? FMODE_PWRITE : FMODE_PREAD)))
		return -ESPIPE;
	if (pos < 0)
		return -EINVAL;
	if (unlikely(macho_diskimage_has_devices() &&
		     S_ISBLK(file_inode(file)->i_mode))) {
		ret = macho_diskimage_check_raw_rw(file, pos, count, write);
		if (unlikely(ret < 0))
			return ret;
	}
	if (!write)
		return vfs_read(file, buf, count, &pos);
	if (!S_ISREG(file_inode(file)->i_mode)) {
		ret = vfs_write(file, buf, count, &pos);
		macho_post_file_write(file, ret);
		return ret;
	}
	if (IS_APPEND(file_inode(file)))
		return -EPERM;

	/* The explicit Darwin offset wins over the shared O_APPEND flag. */
	if (!file->f_op->write_iter) {
		if (READ_ONCE(file->f_flags) & O_APPEND)
			return -EOPNOTSUPP;
		ret = vfs_write(file, buf, count, &pos);
		macho_post_file_write(file, ret);
		return ret;
	}
	ret = import_ubuf(ITER_SOURCE, buf, count, &iter);
	if (ret)
		return ret;
	ret = vfs_iter_write(file, &iter, &pos, RWF_NOAPPEND);
	if (ret > 0) {
		if (!READ_ONCE(file->f_darwin_was_written))
			WRITE_ONCE(file->f_darwin_was_written, true);
		add_wchar(current, ret);
	}
	inc_syscw(current);
	macho_post_file_write(file, ret);
	return ret;
}

ssize_t macho_positioned_io(unsigned int fd, char __user *buf, size_t count,
			    loff_t pos, bool write)
{
	return macho_do_positioned_io(fd, buf, count, pos, write, NULL);
}

ssize_t macho_guarded_pwrite(unsigned int fd, const u64 __user *guard,
			     char __user *buf, size_t count, loff_t pos)
{
	u64 token;

	if (get_user(token, guard))
		return -EFAULT;
	return macho_do_positioned_io(fd, buf, count, pos, true, &token);
}

ssize_t macho_guarded_writev(unsigned int fd, const u64 __user *guard,
			     const struct iovec __user *vec, int count)
{
	u64 token;
	ssize_t ret;

	if (get_user(token, guard))
		return -EFAULT;
	if (count <= 0 || count > UIO_MAXIOV)
		return -EINVAL;
	if (unlikely(macho_diskimage_has_devices())) {
		CLASS(fd, f)(fd);
		if (!fd_empty(f) &&
		    unlikely(S_ISBLK(file_inode(fd_file(f))->i_mode))) {
			size_t total = 0;

			ret = macho_sum_iov_bytes(vec, (unsigned long)count,
						  &total);
			if (ret)
				return ret;
			ret = macho_diskimage_check_raw_rw(
				fd_file(f), READ_ONCE(fd_file(f)->f_pos),
				total, true);
			if (ret < 0)
				return ret;
		}
	}
	ret = do_writev_guarded(fd, vec, count, 0, &token);
	macho_post_file_write_fd(fd, ret);
	return ret;
}
