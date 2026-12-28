// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/select.c. */
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_signal.h>
#include <linux/mm.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <net/busy_poll.h>

#include "internal.h"

#define FDS_BITPERLONG	(8 * sizeof(long))
#define FDS_LONGS(nr)	(((nr) + FDS_BITPERLONG - 1) / FDS_BITPERLONG)
#define FDS_BYTES(nr)	(FDS_LONGS(nr) * sizeof(long))

static inline int macho_get_fd_set(size_t size, size_t user_size,
				   const void __user *ufdset,
				   unsigned long *fdset)
{
	if (!ufdset) {
		memset(fdset, 0, size);
		return 0;
	}
	/* Clear the high half of a partial kernel word before the copy. */
	if (user_size < size)
		fdset[size / sizeof(*fdset) - 1] = 0;
	return copy_from_user(fdset, ufdset, user_size) ? -EFAULT : 0;
}

static inline unsigned long __must_check
macho_set_fd_set(size_t user_size, void __user *ufdset, unsigned long *fdset)
{
	if (ufdset)
		return __copy_to_user(ufdset, fdset, user_size);
	return 0;
}

static int macho_core_select(int n, void __user *inp, void __user *outp,
			     void __user *exp, struct timespec64 *end_time)
{
	fd_set_bits fds;
	void *bits;
	int ret, max_fds;
	size_t size, user_size, alloc_size;
	struct fdtable *fdt;
	long stack_fds[SELECT_STACK_ALLOC / sizeof(long)];

	ret = -EINVAL;
	if (n < 0)
		goto out_nofds;

	rcu_read_lock();
	fdt = files_fdtable(current->files);
	max_fds = fdt->max_fds;
	rcu_read_unlock();
	if (n > max_fds)
		n = max_fds;

	size = FDS_BYTES(n);
	/* The Mach-O ABI uses 32-bit words in the same little-endian bit order. */
	user_size = DIV_ROUND_UP((unsigned int)n, 32) * sizeof(u32);
	bits = stack_fds;
	if (size > sizeof(stack_fds) / 6) {
		ret = -ENOMEM;
		if (size > (SIZE_MAX / 6))
			goto out_nofds;

		alloc_size = 6 * size;
		bits = kvmalloc(alloc_size, GFP_KERNEL);
		if (!bits)
			goto out_nofds;
	}
	fds.in      = bits;
	fds.out     = bits +     size;
	fds.ex      = bits + 2 * size;
	fds.res_in  = bits + 3 * size;
	fds.res_out = bits + 4 * size;
	fds.res_ex  = bits + 5 * size;

	if ((ret = macho_get_fd_set(size, user_size, inp, fds.in)) ||
	    (ret = macho_get_fd_set(size, user_size, outp, fds.out)) ||
	    (ret = macho_get_fd_set(size, user_size, exp, fds.ex)))
		goto out;
	memset(fds.res_in, 0, size);
	memset(fds.res_out, 0, size);
	memset(fds.res_ex, 0, size);

	ret = do_select(n, &fds, end_time);

	if (ret < 0)
		goto out;
	if (!ret) {
		ret = -ERESTARTNOHAND;
		if (signal_pending(current))
			goto out;
		ret = 0;
	}

	if (macho_set_fd_set(user_size, inp, fds.res_in) ||
	    macho_set_fd_set(user_size, outp, fds.res_out) ||
	    macho_set_fd_set(user_size, exp, fds.res_ex))
		ret = -EFAULT;

out:
	if (bits != stack_fds)
		kvfree(bits);
out_nofds:
	return ret;
}

long macho_select(int n, void __user *inp, void __user *outp,
		  void __user *exp, const void __user *timeout)
{
	struct timespec64 end_time, *to = NULL;
	struct {
		s64 sec;
		s32 usec;
		u32 padding;
	} tv;
	int ret;

	if (timeout) {
		if (copy_from_user(&tv, timeout, sizeof(tv)))
			return -EFAULT;
		if (tv.usec < 0 || tv.usec >= USEC_PER_SEC ||
		    poll_select_set_timeout(&end_time, tv.sec,
					    tv.usec * NSEC_PER_USEC))
			return -EINVAL;
		to = &end_time;
	}

	/* Darwin treats the timeout as input and exposes interrupted waits as EINTR. */
	ret = macho_core_select(n, inp, outp, exp, to);
	return ret == -ERESTARTNOHAND ? -EINTR : ret;
}

long macho_pselect(int n, void __user *inp, void __user *outp,
		   void __user *exp, const void __user *timeout,
		   const u32 __user *umask)
{
	struct timespec64 end_time, *to = NULL;
	struct {
		s64 sec;
		s64 nsec;
	} ts;
	int ret;

	if (timeout) {
		if (copy_from_user(&ts, timeout, sizeof(ts)))
			return -EFAULT;
		if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= NSEC_PER_SEC ||
		    poll_select_set_timeout(&end_time, ts.sec, ts.nsec))
			return -EINVAL;
		to = &end_time;
	}

	if (umask) {
		sigset_t kmask = current->blocked;
		u32 bits;

		if (get_user(bits, umask))
			return -EFAULT;
		for (unsigned int darwin = 1; darwin <= 31; darwin++) {
			int sig = macho_signal_to_linux(darwin);

			if (sig <= 0 || sig == SIGKILL || sig == SIGSTOP)
				continue;
			if (bits & BIT(darwin - 1))
				sigaddset(&kmask, sig);
			else
				sigdelset(&kmask, sig);
		}
		set_restore_sigmask();
		current->saved_sigmask = current->blocked;
		set_current_blocked(&kmask);
	}

	ret = macho_core_select(n, inp, outp, exp, to);
	restore_saved_sigmask_unless(ret == -ERESTARTNOHAND);
	return ret;
}

struct macho_poll_list {
	struct macho_poll_list *next;
	unsigned int len;
	struct pollfd entries[] __counted_by(len);
};

#define MACHO_POLLFD_PER_PAGE \
	((PAGE_SIZE - sizeof(struct macho_poll_list)) / sizeof(struct pollfd))

static inline __poll_t macho_do_pollfd(struct pollfd *pollfd, poll_table *pwait,
				       bool *can_busy_poll, __poll_t busy_flag)
{
	int fd = pollfd->fd;
	__poll_t mask, filter;

	if (unlikely(fd < 0))
		return 0;

	CLASS(fd, f)(fd);
	if (fd_empty(f) || S_ISDIR(file_inode(fd_file(f))->i_mode))
		return EPOLLNVAL;

	filter = demangle_poll(pollfd->events) | EPOLLERR | EPOLLHUP;
	pwait->_key = filter | busy_flag;
	mask = vfs_poll(fd_file(f), pwait);
	if (mask & busy_flag)
		*can_busy_poll = true;
	return mask & filter;
}

/*
 * As in poll_schedule_timeout(), publish TASK_INTERRUPTIBLE before testing
 * the wake conditions. A pthread cancellation can arrive between the fd scan
 * and the sleep, and unlike pollwake() it does not set wait->triggered.
 */
static int macho_poll_sleep(struct poll_wqueues *wait, ktime_t *to, u64 slack)
{
	int ret = -EINTR;

	macho_set_cancel_waiting(true);
	set_current_state(TASK_INTERRUPTIBLE);
	if (!READ_ONCE(wait->triggered) && !macho_pthread_cancel_pending())
		ret = schedule_hrtimeout_range(to, slack, HRTIMER_MODE_ABS);
	__set_current_state(TASK_RUNNING);
	macho_set_cancel_waiting(false);

	/* Pair with pollwake() and order clearing before the next fd scan. */
	smp_store_mb(wait->triggered, 0);
	return ret;
}

static int macho_do_poll(struct macho_poll_list *list, struct poll_wqueues *wait,
			 struct timespec64 *end_time, bool cancelable)
{
	poll_table *pt = &wait->pt;
	ktime_t expire, *to = NULL;
	int timed_out = 0, count = 0;
	u64 slack = 0;
	__poll_t busy_flag = net_busy_loop_on() ? POLL_BUSY_LOOP : 0;
	unsigned long busy_start = 0;

	if (end_time && !end_time->tv_sec && !end_time->tv_nsec) {
		pt->_qproc = NULL;
		timed_out = 1;
	}

	if (end_time && !timed_out)
		slack = select_estimate_accuracy(end_time);

	for (;;) {
		struct macho_poll_list *walk;
		bool can_busy_loop = false;

		for (walk = list; walk != NULL; walk = walk->next) {
			struct pollfd *pfd = walk->entries;
			struct pollfd *pfd_end = pfd + walk->len;

			for (; pfd != pfd_end; pfd++) {
				__poll_t mask = macho_do_pollfd(pfd, pt, &can_busy_loop,
								busy_flag);
				pfd->revents = mangle_poll(mask);
				if (mask) {
					count++;
					pt->_qproc = NULL;
					busy_flag = 0;
					can_busy_loop = false;
				}
			}
		}
		pt->_qproc = NULL;
		if (!count) {
			count = wait->error;
			if (signal_pending(current))
				count = -ERESTARTNOHAND;
		}
		if (count || timed_out)
			break;

		if (can_busy_loop && !need_resched()) {
			if (!busy_start) {
				busy_start = busy_loop_current_time();
				continue;
			}
			if (!busy_loop_timeout(busy_start))
				continue;
		}
		busy_flag = 0;

		if (end_time && !to) {
			expire = timespec64_to_ktime(*end_time);
			to = &expire;
		}

		if (cancelable) {
			timed_out = !macho_poll_sleep(wait, to, slack);
			if (macho_pthread_cancel_pending())
				return -EINTR;
		} else if (!poll_schedule_timeout(wait, TASK_INTERRUPTIBLE, to, slack)) {
			timed_out = 1;
		}
	}
	return count;
}

static long macho_poll_common(struct pollfd __user *ufds, unsigned int nfds,
			      int timeout_msecs, bool cancelable)
{
	struct timespec64 end_time, *to = NULL;
	struct poll_wqueues table;
	long stack_pps[POLL_STACK_ALLOC / sizeof(long)];
	struct macho_poll_list *const head = (struct macho_poll_list *)stack_pps;
	struct macho_poll_list *walk = head;
	unsigned int todo = nfds;
	unsigned int len;
	int err = -EFAULT, fdcount;

	/* XNU checks cancellation even for an immediately ready descriptor. */
	if (cancelable && macho_pthread_cancel_pending())
		return -EINTR;

	if (timeout_msecs >= 0) {
		to = &end_time;
		poll_select_set_timeout(to, timeout_msecs / MSEC_PER_SEC,
					NSEC_PER_MSEC * (timeout_msecs % MSEC_PER_SEC));
	}

	if (nfds > rlimit(RLIMIT_NOFILE))
		return -EINVAL;

	len = min_t(unsigned int, nfds,
		    (sizeof(stack_pps) - sizeof(struct macho_poll_list)) / sizeof(struct pollfd));
	for (;;) {
		walk->next = NULL;
		walk->len = len;
		if (!len)
			break;

		if (copy_from_user(walk->entries, ufds + nfds - todo,
				   sizeof(struct pollfd) * walk->len))
			goto out_fds;

		for (unsigned int j = 0; j < walk->len; j++) {
			struct pollfd *fd = &walk->entries[j];
			short events = fd->events;

			/*
			 * Darwin maps 0x0200..0x1000 (POLLEXTEND, POLLATTRIB,
			 * POLLNLINK, POLLWRITE) to EVFILT_VNODE. Accept them
			 * here so mixed interest sets and POLLNVAL checks work
			 * instead of failing the whole poll() with EOPNOTSUPP.
			 */
			fd->events = events & 0xff;
			if (events & POLLOUT)
				fd->events |= POLLWRNORM;
			if (events & 0x0100)
				fd->events |= POLLWRBAND;
			/* XNU registers no filter for an empty interest set. */
			if (!(fd->events & (POLLIN | POLLPRI | POLLRDNORM |
					    POLLRDBAND | POLLHUP | POLLOUT | POLLWRBAND)) &&
			    !(events & 0x1e00))
				fd->fd = -1;
		}

		if (walk->len >= todo)
			break;
		todo -= walk->len;

		len = min(todo, MACHO_POLLFD_PER_PAGE);
		walk = walk->next = kmalloc_flex(*walk, entries, len);
		if (!walk) {
			err = -ENOMEM;
			goto out_fds;
		}
	}

	poll_initwait(&table);
	fdcount = macho_do_poll(head, &table, to, cancelable);
	poll_freewait(&table);
	if (fdcount < 0) {
		err = fdcount;
		goto out_fds;
	}

	scoped_user_write_access_size(ufds, nfds * sizeof(*ufds), out_fds) {
		struct pollfd __user *_ufds = ufds;

		for (walk = head; walk; walk = walk->next) {
			struct pollfd *fds = walk->entries;
			unsigned int j;

			for (j = walk->len; j; fds++, _ufds++, j--) {
				short events = fds->revents & 0xff;

				if (fds->revents & POLLWRNORM)
					events |= POLLOUT;
				if (fds->revents & POLLWRBAND)
					events |= 0x0100;
				unsafe_put_user(events, &_ufds->revents, out_fds);
			}
		}
	}

	err = fdcount;
out_fds:
	walk = head->next;
	while (walk) {
		struct macho_poll_list *pos = walk;

		walk = walk->next;
		kfree(pos);
	}

	return err == -ERESTARTNOHAND ? -EINTR : err;
}

long macho_poll(struct pollfd __user *ufds, unsigned int nfds, int timeout_msecs)
{
	return macho_poll_common(ufds, nfds, timeout_msecs, true);
}

long macho_poll_nocancel(struct pollfd __user *ufds, unsigned int nfds, int timeout_msecs)
{
	return macho_poll_common(ufds, nfds, timeout_msecs, false);
}
