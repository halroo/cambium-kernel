// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/locks.c. */
#include <linux/darwin.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/macho_disk.h>
#include <linux/macho_fs.h>
#include <linux/macho_kevent.h>
#include <linux/macho_net.h>
#include <linux/macho_tty.h>
#include <linux/security.h>
#include <linux/stat.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <asm/ioctls.h>
#include <asm/termbits.h>
#include <trace/events/filelock.h>

#include "internal.h"

#ifdef CONFIG_FILE_LOCKING
static int macho_flock_translate_cmd(int cmd)
{
	switch (cmd) {
	case LOCK_SH:
		return F_RDLCK;
	case LOCK_EX:
		return F_WRLCK;
	case LOCK_UN:
		return F_UNLCK;
	default:
		return -EINVAL;
	}
}

int macho_flock_file(struct file *file, unsigned int cmd)
{
	int type = macho_flock_translate_cmd(cmd & ~LOCK_NB);
	bool can_sleep = !(cmd & LOCK_NB);
	struct file_lock fl;
	int error;

	if (type < 0)
		return type;
	if (type != F_UNLCK && !(file->f_mode & (FMODE_READ | FMODE_WRITE)))
		return -EBADF;

	locks_init_lock(&fl);
	fl.c.flc_file = file;
	fl.c.flc_owner = file;
	fl.c.flc_pid = current->tgid;
	fl.c.flc_flags = FL_FLOCK;
	fl.c.flc_type = type;
	fl.fl_end = OFFSET_MAX;

	error = security_file_lock(file, fl.c.flc_type);
	if (error)
		return error;

	if (can_sleep)
		fl.c.flc_flags |= FL_SLEEP;

	if (file->f_op->flock)
		error = file->f_op->flock(file, can_sleep ? F_SETLKW : F_SETLK, &fl);
	else
		error = locks_lock_file_wait(file, &fl);

	locks_release_private(&fl);
	return error;
}

static int macho_lock_file_wait_timeout(struct file *filp, unsigned int cmd,
					struct file_lock *fl, ktime_t timeout)
{
	int error;

	error = security_file_lock(filp, fl->c.flc_type);
	if (error)
		return error;

	/* A filesystem callback can wait internally without a deadline. */
	if (timeout != KTIME_MAX && !lock_is_unlock(fl) && filp->f_op->lock)
		return -EOPNOTSUPP;

	for (;;) {
		error = vfs_lock_file(filp, cmd, fl, NULL);
		if (error != FILE_LOCK_DEFERRED)
			break;
		if (timeout == KTIME_MAX) {
			error = wait_event_interruptible(fl->c.flc_wait,
							 list_empty(&fl->c.flc_blocked_member));
		} else {
			error = wait_event_interruptible_hrtimeout(
				fl->c.flc_wait, list_empty(&fl->c.flc_blocked_member), timeout);
			if (error == -ETIME)
				error = -ETIMEDOUT;
		}
		if (error)
			break;
	}
	locks_delete_block(fl);

	return error;
}

int fcntl_setlk_timeout(unsigned int fd, struct file *filp, unsigned int cmd,
			struct flock *flock, ktime_t timeout)
{
	struct file_lock *file_lock = locks_alloc_lock();
	struct inode *inode = file_inode(filp);
	struct file *f;
	int error;

	if (!file_lock)
		return -ENOLCK;

	error = flock_to_posix_lock(filp, file_lock, flock);
	if (error)
		goto out;

	switch (file_lock->c.flc_type) {
	case F_RDLCK:
		if (!(file_lock->c.flc_file->f_mode & FMODE_READ)) {
			error = -EBADF;
			goto out;
		}
		break;
	case F_WRLCK:
		if (!(file_lock->c.flc_file->f_mode & FMODE_WRITE)) {
			error = -EBADF;
			goto out;
		}
		break;
	}

	switch (cmd) {
	case F_OFD_SETLK:
		error = -EINVAL;
		if (flock->l_pid != 0)
			goto out;
		cmd = F_SETLK;
		file_lock->c.flc_flags |= FL_OFDLCK;
		file_lock->c.flc_owner = filp;
		break;
	case F_OFD_SETLKW:
		error = -EINVAL;
		if (flock->l_pid != 0)
			goto out;
		cmd = F_SETLKW;
		file_lock->c.flc_flags |= FL_OFDLCK;
		file_lock->c.flc_owner = filp;
		fallthrough;
	case F_SETLKW:
		file_lock->c.flc_flags |= FL_SLEEP;
		break;
	}

	error = macho_lock_file_wait_timeout(filp, cmd, file_lock, timeout);

	if (!error && file_lock->c.flc_type != F_UNLCK &&
	    !(file_lock->c.flc_flags & FL_OFDLCK)) {
		struct files_struct *files = current->files;

		spin_lock(&files->file_lock);
		f = files_lookup_fd_locked(files, fd);
		spin_unlock(&files->file_lock);
		if (f != filp) {
			locks_remove_posix(filp, files);
			error = -EBADF;
		}
	}
out:
	trace_fcntl_setlk(inode, file_lock, error);
	locks_free_lock(file_lock);
	return error;
}
#endif

long macho_ioctl(unsigned int fd, long cmd, unsigned long arg, unsigned long request)
{
	CLASS(fd, f)(fd);
	struct file *filp;
	unsigned int sec_cmd;
	int error;

	if (fd_empty(f))
		return -EBADF;
	filp = fd_file(f);

	sec_cmd = (cmd == FIOCLEX || cmd == FIONCLEX || cmd == FIONBIO ||
		   cmd == FIOASYNC || cmd == FIONREAD || cmd == DARWIN_FIODTYPE ||
		   cmd == TIOCGWINSZ || cmd == TCGETS2) ?
		  (unsigned int)cmd : (unsigned int)request;
	error = security_file_ioctl(filp, sec_cmd, arg);
	if (error)
		return error;
	/* An untranslated request must never reach a Linux driver. */
	if (cmd < 0) {
		if (macho_is_fsevents_file(filp))
			return -EINVAL;
		return cmd;
	}

	if (cmd == FIOSETOWN) {
		int pgid;

		if (get_user(pgid, (int __user *)arg))
			return -EFAULT;
		return f_setown(filp, pgid, 1);
	}
	if (cmd == FIOGETOWN) {
		int pgid = f_getown(filp);

		return put_user(pgid, (int __user *)arg);
	}
	if (cmd == 0x80046418U /* DARWIN_DKIOCSETBLOCKSIZE */) {
		umode_t mode = file_inode(filp)->i_mode;

		if (S_ISCHR(mode) || S_ISBLK(mode) || S_ISFIFO(mode))
			return -EPERM;
		return -ENOTTY;
	}

	if (cmd == DARWIN_SIOCSKEVFILT || cmd == DARWIN_SIOCGKEVFILT ||
	    cmd == DARWIN_SIOCGKEVID || cmd == DARWIN_SIOCGKEVVENDOR)
		return macho_kevent_ioctl(filp, cmd, arg);
	if (cmd == TCGETS2 || cmd == TCSETS2 ||
	    cmd == TCSETSW2 || cmd == TCSETSF2 ||
	    cmd == TIOCGPGRP || cmd == TIOCSPGRP ||
	    cmd == TIOCGWINSZ || cmd == TIOCSWINSZ ||
	    cmd == DARWIN_TIOCFLUSH || cmd == DARWIN_TIOCGETD ||
	    cmd == DARWIN_TIOCSETD || cmd == DARWIN_TIOCDRAIN ||
	    cmd == DARWIN_TIOCSTART || cmd == DARWIN_TIOCSTOP ||
	    cmd == DARWIN_TIOCOUTQ ||
	    cmd == DARWIN_TIOCPTYUNLK || cmd == DARWIN_TIOCPTYGNAME ||
	    cmd == DARWIN_TIOCPTYGRANT)
		return tty_macho_ioctl(filp, cmd, (void __user *)arg);
	if (cmd == DARWIN_FIODTYPE) {
		struct inode *inode = file_inode(filp);
		unsigned int major = imajor(inode);
		int dtype;

		if (S_ISBLK(inode->i_mode))
			dtype = DARWIN_D_DISK;
		else if (S_ISCHR(inode->i_mode))
			dtype = (major == 4 || major == 5 ||
				 (major >= 128 && major <= 143)) ? DARWIN_D_TTY : 0;
		else
			return -ENOTTY;
		return put_user(dtype, (int __user *)arg);
	}
	if (macho_disk_ioctl_supported(cmd))
		return macho_disk_ioctl(filp, cmd, arg);
	if (macho_socket_ioctl_supported(cmd))
		return macho_socket_ioctl(filp, cmd, arg);

	error = do_vfs_ioctl(filp, fd, cmd, arg);
	if (error == -ENOIOCTLCMD) {
		error = filp->f_op->unlocked_ioctl ?
			filp->f_op->unlocked_ioctl(filp, cmd, arg) : -ENOTTY;
		if (error == -ENOIOCTLCMD)
			error = -ENOTTY;
	}
	return error;
}
