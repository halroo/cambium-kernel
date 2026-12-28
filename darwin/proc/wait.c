// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/macho_signal.h>
#include <linux/macho_wait.h>
#include <linux/pagemap.h>
#include <linux/resource.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <uapi/linux/wait.h>

#include "exit.h"
#include "proc_internal.h"

#define DARWIN_WEXITED		0x04U
#define DARWIN_WSTOPPED		0x08U
#define DARWIN_WCONTINUED	0x10U
#define DARWIN_WNOWAIT		0x20U
#define DARWIN_SIGCHLD		20
#define DARWIN_WAIT_STOPPED	0x7f
#define DARWIN_WAIT_COREDUMP	0x80

struct macho_rusage_time {
	s64 sec;
	s32 usec;
	u32 pad;
};

struct macho_rusage {
	struct macho_rusage_time utime, stime;
	s64 maxrss;
	s64 counters[13];
};

static_assert(sizeof(struct macho_rusage) == 144);

int macho_wait_status(int status)
{
	unsigned int sig;

	if (status == 0xffff)
		return (19 << 8) | DARWIN_WAIT_STOPPED; /* Darwin SIGCONT */
	if ((status & 0x7f) == 0)
		return status & 0xffff;
	if ((status & 0x7f) == 0x7f) {
		sig = macho_signal_from_linux((status >> 8) & 0xff);
		return sig ? (sig << 8) | DARWIN_WAIT_STOPPED : -EOPNOTSUPP;
	}

	sig = macho_signal_from_linux(status & 0x7f);
	return sig ? sig | (status & DARWIN_WAIT_COREDUMP) : -EOPNOTSUPP;
}

static int macho_copy_rusage(void __user *rusage, const struct rusage *r)
{
	struct macho_rusage usage = {
		.utime = { .sec = r->ru_utime.tv_sec, .usec = r->ru_utime.tv_usec },
		.stime = { .sec = r->ru_stime.tv_sec, .usec = r->ru_stime.tv_usec },
		.maxrss = min_t(s64, r->ru_maxrss, S64_MAX / 1024) * 1024, /* KiB to bytes. */
		.counters = {
			r->ru_ixrss, r->ru_idrss, r->ru_isrss, r->ru_minflt, r->ru_majflt,
			r->ru_nswap, r->ru_inblock, r->ru_oublock, r->ru_msgsnd, r->ru_msgrcv,
			r->ru_nsignals, r->ru_nvcsw, r->ru_nivcsw,
		},
	};

	return copy_to_user(rusage, &usage, sizeof(usage)) ? -EFAULT : 0;
}

long macho_getrusage(int who, void __user *usage)
{
	struct rusage native;

	if (who != RUSAGE_SELF && who != RUSAGE_CHILDREN)
		return -EINVAL;
	getrusage(current, who, &native);
	return macho_copy_rusage(usage, &native);
}

long macho_wait4(pid_t pid, int __user *status, unsigned int options, void __user *rusage)
{
	struct rusage r;
	int native_status, value;
	int native_options = options & (WNOHANG | WUNTRACED);
	long ret;

	if (pid == INT_MIN || options & ~(WNOHANG | WUNTRACED | DARWIN_WCONTINUED))
		return -EINVAL;
	if (options & DARWIN_WCONTINUED)
		native_options |= WCONTINUED;

	if (!(native_options & WNOHANG))
		macho_sched_note_interactive_sync(current, NULL);
	ret = do_wait4(pid, &native_status, native_options, rusage ? &r : NULL);
	if (ret <= 0)
		return ret;
	if (status) {
		value = macho_wait_status(native_status);
		if (value < 0)
			return value;
		if (put_user(value, status))
			return -EFAULT;
	}
	/* Darwin only writes resource usage for an exited child. */
	if (rusage && (native_status & 0x7f) != 0x7f) {
		value = macho_copy_rusage(rusage, &r);
		if (value)
			return value;
	}
	return ret;
}

/* Darwin's LP64 SIGCHLD result occupies 104 bytes, without Linux's union. */
struct macho_waitid_result {
	s32 signo, error, code, pid;
	u32 uid;
	s32 status;
	u64 reserved[10];
};

static_assert(sizeof(struct macho_waitid_result) == 104);

long macho_waitid(int which, pid_t id, void __user *info, unsigned int options)
{
	const unsigned int allowed = WNOHANG | DARWIN_WEXITED | DARWIN_WSTOPPED |
				     DARWIN_WCONTINUED | DARWIN_WNOWAIT;
	struct macho_waitid_result result = { .signo = DARWIN_SIGCHLD };
	struct waitid_info native;
	int flags = options & WNOHANG;
	long ret;

	if (!options || (options & ~allowed))
		return -EINVAL;
	switch (which) {
	case P_PID:
	case P_PGID:
		if (id < 0)
			return -EINVAL;
		/* Darwin's group 0 is literal, rather than the caller's group. */
		if (!id)
			return -ECHILD;
		break;
	case P_ALL:
		break;
	default:
		return -EINVAL;
	}

	if (!(options & (DARWIN_WEXITED | DARWIN_WSTOPPED | DARWIN_WCONTINUED))) {
		if (!(options & WNOHANG))
			return -EINVAL;
		/*
		 * With no event bits, XNU only checks that a matching child
		 * exists. Discard any exit observed without reaping it.
		 */
		ret = kernel_waitid(which, id, &native, WEXITED | WNOHANG | WNOWAIT, NULL);
		return min(ret, 0L);
	}
	if (options & DARWIN_WEXITED)
		flags |= WEXITED;
	if (options & DARWIN_WSTOPPED)
		flags |= WSTOPPED;
	if (options & DARWIN_WCONTINUED)
		flags |= WCONTINUED;

	/* Successful no-event polls leave siginfo untouched, even if unmapped. */
	ret = kernel_waitid(which, id, &native, flags | WNOWAIT, NULL);
	if (ret <= 0)
		return ret;
	if (!(options & DARWIN_WNOWAIT)) {
		if (!access_ok(info, sizeof(result)) || fault_in_safe_writeable(info, sizeof(result)))
			return -EFAULT;
		/*
		 * The observation was only a reason to validate the output.
		 * Another waiter may have changed what matches; only report
		 * the result obtained by this authoritative, consuming wait.
		 */
		ret = kernel_waitid(which, id, &native, flags, NULL);
		if (ret <= 0)
			return ret;
	}
	result.code = native.cause;
	result.pid = native.pid;
	if (native.cause == CLD_EXITED) {
		result.status = native.status;
	} else {
		result.status = macho_signal_from_linux(native.status);
		if (!result.status)
			return -EOPNOTSUPP;
	}
	return copy_to_user(info, &result, sizeof(result)) ? -EFAULT : 0;
}

