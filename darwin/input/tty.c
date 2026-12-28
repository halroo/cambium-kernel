// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: drivers/tty/tty_ioctl.c and drivers/tty/tty_jobctrl.c. */
/*
 * Darwin TTY, Unix98 PTY, termios, and job-control ioctl compatibility.
 */
#include <linux/bitops.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/darwin.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_tty.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/termios_internal.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/tty_ldisc.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/wait.h>

#include "tty.h"

#define DARWIN_TERMIOS_FLUSH	BIT(0)
#define DARWIN_TERMIOS_WAIT	BIT(1)

static inline struct tty_struct *darwin_file_tty(struct file *file)
{
	struct tty_file_private *priv = file->private_data;

	return priv ? priv->tty : NULL;
}

static inline struct tty_struct *darwin_tty_pair_get_tty(struct tty_struct *tty)
{
	if (tty->driver->type == TTY_DRIVER_TYPE_PTY &&
	    tty->driver->subtype == PTY_TYPE_MASTER)
		tty = tty->link;
	return tty;
}

unsigned int n_tty_read_count(struct tty_struct *tty)
{
	return tty_ldisc_input_count(tty);
}

static struct tty_struct *tty_macho_pty(struct file *file)
{
	const struct file_operations *ops = READ_ONCE(file->f_op);
	struct tty_struct *tty;

	if (ops->unlocked_ioctl != tty_ioctl && !tty_hung_up_p(file))
		return NULL;
	tty = darwin_file_tty(file);
	if (!tty || !tty->driver)
		return NULL;
	return tty;
}

struct wait_queue_head *tty_macho_pty_read_wait(struct file *file)
{
	struct tty_struct *tty = tty_macho_pty(file);

	return tty ? &tty->read_wait : NULL;
}

unsigned int tty_macho_pty_read_count(struct file *file)
{
	struct tty_struct *tty = tty_macho_pty(file);

	if (!tty || tty_hung_up_p(file))
		return 0;
	return tty_ldisc_input_count(tty);
}

struct wait_queue_head *tty_macho_pty_write_wait(struct file *file);
unsigned int tty_macho_pty_write_room(struct file *file, bool *hung_up);

struct wait_queue_head *tty_macho_pty_write_wait(struct file *file)
{
	struct tty_struct *tty = tty_macho_pty(file);

	return tty ? &tty->write_wait : NULL;
}

unsigned int tty_macho_pty_write_room(struct file *file, bool *hung_up)
{
	struct tty_struct *tty = tty_macho_pty(file);
	struct tty_ldisc *ld;
	unsigned int room = 0;
	bool hup;

	if (!tty) {
		if (hung_up)
			*hung_up = false;
		return 0;
	}
	hup = tty_hung_up_p(file) ||
	      test_bit(TTY_HUPPED, &tty->flags) ||
	      test_bit(TTY_OTHER_CLOSED, &tty->flags);
	if (hung_up)
		*hung_up = hup;
	if (hup)
		return 0;
	ld = tty_ldisc_ref_wait(tty);
	if (ld) {
		room = tty_write_room(tty);
		tty_ldisc_deref(ld);
	}
	return room;
}

#ifdef CONFIG_UNIX98_PTYS
long ptm_macho_ioctl(struct tty_struct *tty, unsigned int cmd, void __user *arg)
{
	char name[128] = {};
	struct path slave;
	struct dentry *peer;
	struct inode *inode;
	int error;

	if (!(tty->driver->flags & TTY_DRIVER_DEVPTS_MEM) ||
	    tty->driver->type != TTY_DRIVER_TYPE_PTY ||
	    tty->driver->subtype != PTY_TYPE_MASTER)
		return -ENOTTY;
	if (cmd == DARWIN_TIOCPTYUNLK) {
		clear_bit(TTY_PTY_LOCK, &tty->flags);
		return 0;
	}

	peer = tty->link->driver_data;
	if (cmd == DARWIN_TIOCPTYGRANT) {
		kuid_t euid = current_euid();

		/*
		 * XNU TIOCPTYGRANT sets the replica UID to kauth_getuid()
		 * (effective UID) and mode 0620. Preserve explicit devpts
		 * uid= mount overrides for unprivileged callers while allowing
		 * setuid/seteuid callers (such as sudo) to grant ownership.
		 */
		inode = d_inode(peer);
		if (!uid_eq(inode->i_uid, euid)) {
			if (!uid_eq(inode->i_uid, current_uid()) &&
			    !uid_eq(inode->i_uid, current_suid()) &&
			    !ns_capable(peer->d_sb->s_user_ns, CAP_CHOWN))
				return -EACCES;
			inode_lock(inode);
			inode->i_uid = euid;
			inode->i_mode = (inode->i_mode & ~0777) | 0620;
			inode_unlock(inode);
		} else if ((READ_ONCE(inode->i_mode) & 0600) != 0600) {
			return -EACCES;
		}
		macho_sandbox_pty_grant(tty, peer);
		return 0;
	}

	/* Return a pathname only for the same slave in the current root. */
	snprintf(name, sizeof(name), "/dev/pts/%d", tty->index);
	error = kern_path(name, LOOKUP_FOLLOW, &slave);
	if (error)
		return error;
	error = slave.dentry == peer ? 0 : -ENODEV;
	path_put(&slave);
	if (error)
		return error;

	return copy_to_user(arg, name, sizeof(name)) ? -EFAULT : 0;
}
#endif

static int darwin_tiocspgrp(struct tty_struct *real_tty, pid_t __user *p)
{
	struct task_struct *member;
	struct pid *pgrp;
	pid_t pgrp_nr;
	int retval = tty_check_change(real_tty);

	if (retval == -EIO)
		return -ENOTTY;
	if (retval)
		return retval;

	if (get_user(pgrp_nr, p))
		return -EFAULT;

	guard(spinlock_irq)(&real_tty->ctrl.lock);
	if (!current->signal->tty ||
	    (current->signal->tty != real_tty) ||
	    (real_tty->ctrl.session != task_session(current)))
		return -ENOTTY;

	guard(rcu)();
	pgrp = find_vpid(pgrp_nr);
	member = pid_task(pgrp, PIDTYPE_PGID);
	if (!member)
		return -EINVAL;
	if (task_session(member) != task_session(current))
		return -EPERM;

	put_pid(real_tty->ctrl.pgrp);
	real_tty->ctrl.pgrp = get_pid(pgrp);
	return 0;
}

int tty_macho_pgrp_ioctl(struct tty_struct *tty, unsigned int cmd, int __user *arg)
{
	struct pid *pgrp;
	pid_t nr;
	int err;

	if (cmd == TIOCSPGRP) {
		err = darwin_tiocspgrp(tty, arg);
		if (!err)
			wake_up_interruptible(&tty->read_wait);
		return err;
	}

	if (current->signal->tty != tty)
		return -ENOTTY;
	pgrp = tty_get_pgrp(tty);
	/* XNU's NO_PID sentinel for a controlling terminal with no group. */
	nr = pgrp ? pid_vnr(pgrp) : 100000;
	put_pid(pgrp);
	return put_user(nr, arg);
}

struct macho_termios {
	u64 iflag, oflag, cflag, lflag;
	u8 cc[20];
	u32 padding;
	u64 ispeed, ospeed;
};

static_assert(sizeof(struct macho_termios) == 72);

struct macho_termios_flag {
	u32 darwin;
	tcflag_t linux_flag;
};

static const struct macho_termios_flag macho_iflags[] = {
	{ 0x0001, IGNBRK }, { 0x0002, BRKINT }, { 0x0004, IGNPAR },
	{ 0x0008, PARMRK }, { 0x0010, INPCK }, { 0x0020, ISTRIP },
	{ 0x0040, INLCR }, { 0x0080, IGNCR }, { 0x0100, ICRNL },
	{ 0x0200, IXON }, { 0x0400, IXOFF }, { 0x0800, IXANY },
	{ 0x2000, IMAXBEL }, { 0x4000, IUTF8 },
};

static const struct macho_termios_flag macho_oflags[] = {
	{ 0x00001, OPOST }, { 0x00002, ONLCR }, { 0x00004, TAB3 },
	{ 0x00010, OCRNL }, { 0x00020, ONOCR }, { 0x00040, ONLRET },
	{ 0x00080, OFILL }, { 0x20000, OFDEL },
};

static const struct macho_termios_flag macho_cflags[] = {
	{ 0x00400, CSTOPB }, { 0x00800, CREAD }, { 0x01000, PARENB },
	{ 0x02000, PARODD }, { 0x04000, HUPCL }, { 0x08000, CLOCAL },
	{ 0x30000, CRTSCTS },
};

static const struct macho_termios_flag macho_lflags[] = {
	{ 0x00000001, ECHOKE }, { 0x00000002, ECHOE }, { 0x00000004, ECHOK },
	{ 0x00000008, ECHO }, { 0x00000010, ECHONL }, { 0x00000020, ECHOPRT },
	{ 0x00000040, ECHOCTL }, { 0x00000080, ISIG }, { 0x00000100, ICANON },
	{ 0x00000400, IEXTEN }, { 0x00000800, EXTPROC }, { 0x00400000, TOSTOP },
	{ 0x00800000, FLUSHO }, { 0x20000000, PENDIN }, { 0x80000000, NOFLSH },
};

static const struct {
	u8 darwin, linux_index;
} macho_cc[] = {
	{ 0, VEOF }, { 1, VEOL }, { 2, VEOL2 }, { 3, VERASE }, { 4, VWERASE },
	{ 5, VKILL }, { 6, VREPRINT }, { 8, VINTR }, { 9, VQUIT }, { 10, VSUSP },
	{ 12, VSTART }, { 13, VSTOP }, { 14, VLNEXT }, { 15, VDISCARD },
};

static u64 macho_termios_out(tcflag_t value, const struct macho_termios_flag *map, size_t count)
{
	u64 result = 0;

	for (size_t i = 0; i < count; i++)
		if ((value & map[i].linux_flag) == map[i].linux_flag)
			result |= map[i].darwin;
	return result;
}

static u64 macho_termios_in(u64 value, tcflag_t *out,
			  const struct macho_termios_flag *map, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		*out &= ~map[i].linux_flag;
		if ((value & map[i].darwin) == map[i].darwin) {
			*out |= map[i].linux_flag;
			value &= ~map[i].darwin;
		}
	}
	return value;
}

#define DARWIN_CSIZE 0x300U
#define DARWIN_CIGNORE 1U
#define DARWIN_VDISABLE 0xff
#define DARWIN_VMIN 16
#define DARWIN_VTIME 17

static int macho_termios_from_user(struct ktermios *tty, void __user *arg)
{
	struct macho_termios user;

	if (copy_from_user(&user, arg, sizeof(user)))
		return -EFAULT;
	if (macho_termios_in(user.iflag, &tty->c_iflag, macho_iflags, ARRAY_SIZE(macho_iflags)) ||
	    macho_termios_in(user.oflag, &tty->c_oflag, macho_oflags, ARRAY_SIZE(macho_oflags)) ||
	    macho_termios_in(user.lflag, &tty->c_lflag, macho_lflags, ARRAY_SIZE(macho_lflags)))
		return -EINVAL;
	if (!(user.cflag & DARWIN_CIGNORE)) {
		if (user.ispeed > UINT_MAX || user.ospeed > UINT_MAX ||
		    macho_termios_in(user.cflag & ~DARWIN_CSIZE, &tty->c_cflag,
				     macho_cflags, ARRAY_SIZE(macho_cflags)))
			return -EINVAL;
		tty->c_cflag &= ~(CSIZE | CBAUD | CIBAUD);
		tty->c_cflag |= ((user.cflag & DARWIN_CSIZE) >> 4) | BOTHER | (BOTHER << IBSHIFT);
		tty->c_ispeed = user.ispeed ?: user.ospeed;
		tty->c_ospeed = user.ospeed;
	}
	for (size_t i = 0; i < ARRAY_SIZE(macho_cc); i++) {
		u8 c = user.cc[macho_cc[i].darwin];

		tty->c_cc[macho_cc[i].linux_index] = c == DARWIN_VDISABLE ? 0 : c;
	}
	tty->c_cc[VMIN] = user.cc[DARWIN_VMIN];
	tty->c_cc[VTIME] = user.cc[DARWIN_VTIME];
	return 0;
}

static int macho_termios_to_user(struct ktermios *tty, void __user *arg)
{
	struct macho_termios user = {
		.iflag = macho_termios_out(tty->c_iflag, macho_iflags, ARRAY_SIZE(macho_iflags)),
		.oflag = macho_termios_out(tty->c_oflag, macho_oflags, ARRAY_SIZE(macho_oflags)),
		.cflag = macho_termios_out(tty->c_cflag, macho_cflags, ARRAY_SIZE(macho_cflags)) |
			 ((tty->c_cflag & CSIZE) << 4),
		.lflag = macho_termios_out(tty->c_lflag, macho_lflags, ARRAY_SIZE(macho_lflags)),
		.ispeed = tty_termios_input_baud_rate(tty),
		.ospeed = tty_termios_baud_rate(tty),
	};

	memset(user.cc, DARWIN_VDISABLE, sizeof(user.cc));
	for (size_t i = 0; i < ARRAY_SIZE(macho_cc); i++)
		user.cc[macho_cc[i].darwin] = tty->c_cc[macho_cc[i].linux_index] ?: DARWIN_VDISABLE;
	user.cc[DARWIN_VMIN] = tty->c_cc[VMIN];
	user.cc[DARWIN_VTIME] = tty->c_cc[VTIME];
	return copy_to_user(arg, &user, sizeof(user)) ? -EFAULT : 0;
}

static int darwin_set_termios(struct tty_struct *tty, void __user *arg, int opt)
{
	struct ktermios tmp_termios;
	struct tty_ldisc *ld;
	int retval = tty_check_change(tty);

	if (retval)
		return retval;

	down_read(&tty->termios_rwsem);
	tmp_termios = tty->termios;
	up_read(&tty->termios_rwsem);

	retval = macho_termios_from_user(&tmp_termios, arg);
	if (retval)
		return retval;

	tmp_termios.c_ispeed = tty_termios_input_baud_rate(&tmp_termios);
	tmp_termios.c_ospeed = tty_termios_baud_rate(&tmp_termios);

	if (opt & (DARWIN_TERMIOS_FLUSH | DARWIN_TERMIOS_WAIT)) {
retry_write_wait:
		retval = wait_event_interruptible(tty->write_wait, !tty_chars_in_buffer(tty));
		if (retval < 0)
			return retval;

		if (tty_write_lock(tty, false) < 0)
			goto retry_write_wait;

		if (tty_chars_in_buffer(tty)) {
			tty_write_unlock(tty);
			goto retry_write_wait;
		}

		ld = tty_ldisc_ref(tty);
		if (ld) {
			if ((opt & DARWIN_TERMIOS_FLUSH) && ld->ops->flush_buffer)
				ld->ops->flush_buffer(tty);
			tty_ldisc_deref(ld);
		}

		if ((opt & DARWIN_TERMIOS_WAIT) && tty->ops->wait_until_sent) {
			tty->ops->wait_until_sent(tty, 0);
			if (signal_pending(current)) {
				tty_write_unlock(tty);
				return -ERESTARTSYS;
			}
		}

		tty_set_termios_preserve(tty, &tmp_termios, EXTPROC);
		tty_write_unlock(tty);
	} else {
		tty_set_termios_preserve(tty, &tmp_termios, EXTPROC);
	}
	return 0;
}

int tty_macho_mode_ioctl(struct tty_struct *tty, unsigned int cmd, void __user *arg)
{
	struct ktermios kterm;

	switch (cmd) {
	case TCGETS2:
		down_read(&tty->termios_rwsem);
		kterm = tty->termios;
		up_read(&tty->termios_rwsem);
		return macho_termios_to_user(&kterm, arg);
	case TCSETS2:
		return darwin_set_termios(tty, arg, 0);
	case TCSETSW2:
		return darwin_set_termios(tty, arg, DARWIN_TERMIOS_WAIT);
	case TCSETSF2:
		return darwin_set_termios(tty, arg, DARWIN_TERMIOS_WAIT | DARWIN_TERMIOS_FLUSH);
	default:
		return -ENOTTY;
	}
}

static int darwin_tiocgetd(struct tty_struct *tty, int __user *p)
{
	struct tty_ldisc *ld = tty_ldisc_ref_wait(tty);
	int ret;

	if (!ld)
		return -EIO;
	ret = ld->ops->num == N_TTY ? put_user(0, p) : -EOPNOTSUPP;
	tty_ldisc_deref(ld);
	return ret;
}

static int darwin_tiocgwinsz(struct tty_struct *tty, struct winsize __user *arg)
{
	guard(mutex)(&tty->winsize_mutex);

	if (copy_to_user(arg, &tty->winsize, sizeof(*arg)))
		return -EFAULT;
	return 0;
}

static int darwin_tiocswinsz(struct tty_struct *tty, struct winsize __user *arg)
{
	struct winsize tmp_ws;

	if (copy_from_user(&tmp_ws, arg, sizeof(*arg)))
		return -EFAULT;
	return tty_do_resize(tty, &tmp_ws);
}

long tty_macho_ioctl(struct file *file, unsigned int cmd, void __user *arg)
{
	const struct file_operations *ops = READ_ONCE(file->f_op);
	struct tty_struct *tty, *real_tty;
	int value, flush, err;

	if (ops->unlocked_ioctl != tty_ioctl) {
		if (darwin_tty_file_revoked(file))
			return -ENOTTY;
		return tty_hung_up_p(file) ? -EIO : -ENOTTY;
	}
	tty = darwin_file_tty(file);
	if (!tty)
		return -EINVAL;
	real_tty = darwin_tty_pair_get_tty(tty);

	switch (cmd) {
	case DARWIN_TIOCPTYUNLK:
	case DARWIN_TIOCPTYGNAME:
	case DARWIN_TIOCPTYGRANT:
		return ptm_macho_ioctl(tty, cmd, arg);
	case TIOCGPGRP:
	case TIOCSPGRP:
		return tty_macho_pgrp_ioctl(real_tty, cmd, arg);
	case DARWIN_TIOCGETD:
		return darwin_tiocgetd(real_tty, arg);
	case DARWIN_TIOCOUTQ:
		return put_user(tty_chars_in_buffer(real_tty), (int __user *)arg);
	case TIOCGWINSZ:
		if (real_tty != tty &&
		    !test_bit(TTY_PTY_SLAVE_OPENED, &tty->flags))
			return -ENOTTY;
		return darwin_tiocgwinsz(real_tty, arg);
	case DARWIN_TIOCSETD:
	case DARWIN_TIOCFLUSH:
	case DARWIN_TIOCDRAIN:
	case DARWIN_TIOCSTART:
	case DARWIN_TIOCSTOP:
	case TIOCSWINSZ:
		err = tty_check_change(real_tty);
		if (err)
			return err;
		break;
	default:
		return tty_macho_mode_ioctl(real_tty, cmd, arg);
	}

	switch (cmd) {
	case DARWIN_TIOCSETD:
		if (get_user(value, (int __user *)arg))
			return -EFAULT;
		return value == 0 ? tty_set_ldisc(real_tty, N_TTY) : -ENXIO;
	case DARWIN_TIOCFLUSH:
		if (get_user(value, (int __user *)arg))
			return -EFAULT;
		/* Darwin zero means both queues. Other values use only FREAD/FWRITE. */
		if (!value)
			value = 3;
		value &= 3;
		if (!value)
			return 0;
		if (value & 1)
			tty_buffer_flush(real_tty, NULL);
		flush = value == 3 ? TCIOFLUSH : value == 1 ? TCIFLUSH : TCOFLUSH;
		err = tty_perform_flush(real_tty, flush);
		if (!err && (value & 2))
			start_tty(real_tty);
		return err;
	case DARWIN_TIOCDRAIN:
		tty_wait_until_sent(real_tty, 0);
		return signal_pending(current) ? -ERESTARTSYS : 0;
	case DARWIN_TIOCSTART:
		scoped_guard(rwsem_write, &real_tty->termios_rwsem)
			real_tty->termios.c_lflag &= ~FLUSHO;
		start_tty(real_tty);
		return 0;
	case DARWIN_TIOCSTOP:
		stop_tty(real_tty);
		return 0;
	case TIOCSWINSZ:
		return darwin_tiocswinsz(real_tty, arg);
	}
	return -ENOTTY;
}
