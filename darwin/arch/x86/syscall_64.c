// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* 64-bit system call dispatch */

#include <linux/linkage.h>
#include <linux/sys.h>
#include <linux/cache.h>
#include <linux/syscalls.h>
#include <linux/uio.h>
#include <linux/entry-common.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/hrtimer.h>
#include <linux/kdev_t.h>
#include <linux/mman.h>
#include <linux/msg.h>
#include <linux/nospec.h>
#include <linux/posix-timers.h>
#include <linux/resource.h>
#include <linux/sem.h>
#include <uapi/linux/shm.h>
#include <linux/macho.h>
#include <linux/macho_resource.h>
#include <linux/macho_cpu_monitor.h>
#include <linux/macho_cred.h>
#include <linux/macho_coalition.h>
#include <linux/macho_persona.h>
#include <linux/macho_errno.h>
#include <linux/tcp.h>
#include <linux/macho_net.h>
#include <linux/macho_kevent.h>
#include <linux/macho_sched.h>
#include <linux/macho_host.h>
#include <linux/macho_session.h>
#include <linux/macho_pthread.h>
#include <linux/macho_proc.h>
#include <linux/macho_psynch.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_signal.h>
#include <linux/macho_ulock.h>
#include <linux/macho_wait.h>
#include <linux/in6.h>
#include <linux/macho_fs.h>
#include <linux/macho_acl.h>
#include <linux/macho_memory.h>
#include <linux/macho_disk.h>
#include <linux/macho_fsevents.h>
#include <linux/macho_time.h>

#include "macho_unixlib.h"
#include <linux/macho_tty.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/threads.h>
#include <linux/macho_ipc.h>
#include <linux/macho_posix_sem.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_shared_region.h>
#include <linux/macho_audit.h>
#include <linux/macho_identity.h>
#include <linux/ptrace.h>
#include <asm/ioctls.h>
#include <asm/prctl.h>
#include <asm/termbits.h>
#include <asm/unistd.h>
#include <asm/syscall.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/macho_unixlib.h>
#include <linux/static_call.h>

#define DARWIN_MSG_OOB	0x01
#define DARWIN_MSG_PEEK	0x02
#define DARWIN_MSG_DONTROUTE	0x04
#define DARWIN_MSG_EOR		0x08
#define DARWIN_MSG_TRUNC	0x10
#define DARWIN_MSG_WAITALL	0x40
#define DARWIN_MSG_DONTWAIT	0x80
#define DARWIN_MSG_EOF		0x100
#define DARWIN_MSG_WAITSTREAM	0x200
#define DARWIN_MSG_NEEDSA	0x10000
#define DARWIN_MSG_NOSIGNAL	0x80000

static int macho_stream_flags(u32 bits, bool send)
{
	const u32 common = DARWIN_MSG_OOB | DARWIN_MSG_DONTWAIT | DARWIN_MSG_EOR;
	const u32 allowed = common | (send ? DARWIN_MSG_DONTROUTE | DARWIN_MSG_NOSIGNAL |
					     DARWIN_MSG_EOF :
					    DARWIN_MSG_PEEK | DARWIN_MSG_WAITALL |
					    DARWIN_MSG_WAITSTREAM | DARWIN_MSG_NEEDSA);
	int flags = 0;

	if (bits & ~allowed)
		return -EOPNOTSUPP;
	if (bits & DARWIN_MSG_OOB)
		flags |= MSG_OOB;
	if (bits & DARWIN_MSG_PEEK)
		flags |= MSG_PEEK;
	if (bits & DARWIN_MSG_DONTROUTE)
		flags |= MSG_DONTROUTE;
	if (bits & DARWIN_MSG_EOR)
		flags |= MSG_EOR;
	if (bits & (DARWIN_MSG_WAITALL | DARWIN_MSG_WAITSTREAM))
		flags |= MSG_WAITALL;
	if (bits & DARWIN_MSG_DONTWAIT)
		flags |= MSG_DONTWAIT;
	if (send && (bits & DARWIN_MSG_EOF))
		flags |= MSG_FIN;
	if (bits & DARWIN_MSG_NOSIGNAL)
		flags |= MSG_NOSIGNAL;
	return flags;
}

#define DARWIN_AT_REMOVEDIR		0x0080U
#define DARWIN_AT_SYMLINK_FOLLOW	0x0040U
#define DARWIN_AT_REALDEV		0x0200U
#define DARWIN_AT_FDONLY		0x0400U
#define DARWIN_AT_SYMLINK_NOFOLLOW_ANY	0x0800U
#define DARWIN_AT_RESOLVE_BENEATH	0x2000U
#define DARWIN_AT_UNIQUE		0x8000U

#define DARWIN_O_NOFOLLOW_ANY	0x20000000
#define DARWIN_O_EXEC		0x40000000
#define DARWIN_O_ACCMODE	0x00000003
#define DARWIN_O_NONBLOCK	0x00000004
#define DARWIN_LINKAT		0x020001d7
#define DARWIN_RENAMEAT		0x020001d1
#define DARWIN_FACCESSAT	0x020001d2
#define DARWIN_SHM_OPEN		0x0200010a
#define DARWIN_SHM_UNLINK	0x0200010b
#define DARWIN_MKNOD		0x0200000e
#define DARWIN_MKFIFO		0x02000084
#define DARWIN_MKFIFOAT		0x02000229
#define DARWIN_MKNODAT		0x0200022a
#define DARWIN_REVOKE		0x02000038
#define DARWIN_SEARCHFS		0x020000e1
#define DARWIN_TASK_INSPECT_FOR_PID	0x0200021a
#define DARWIN_TASK_READ_FOR_PID	0x0200021b
#define DARWIN_TERMINATE_WITH_PAYLOAD	0x02000208
#define DARWIN_ABORT_WITH_PAYLOAD	0x02000209
#define DARWIN_OS_FAULT_WITH_PAYLOAD	0x02000211
#define DARWIN_OPENBYID_NP		0x020001df
#define DARWIN_DKIOCSETBLOCKSIZE	0x80046418U

#define DARWIN_O_SHLOCK		0x00000010
#define DARWIN_O_EXLOCK		0x00000020
#define DARWIN_O_APPEND		0x00000008
#define DARWIN_O_ASYNC		0x00000040
#define DARWIN_O_SYNC		0x00000080
#define DARWIN_O_DSYNC		0x00400000
#define DARWIN_O_NOFOLLOW	0x00000100
#define DARWIN_O_CREAT		0x00000200
#define DARWIN_O_TRUNC		0x00000400
#define DARWIN_O_EXCL		0x00000800
#define DARWIN_O_RESOLVE_BENEATH	0x00001000
#define DARWIN_O_UNIQUE		0x00002000
#define DARWIN_ENOPOLICY	103
#define DARWIN_ENOTCAPABLE	107
#define DARWIN_O_NOCTTY		0x00020000
#define DARWIN_O_DIRECTORY	0x00100000
#define DARWIN_O_SYMLINK	0x00200000
#define DARWIN_O_CLOEXEC	0x01000000
#define DARWIN_O_CLOFORK	0x08000000
#define DARWIN_O_EVTONLY	0x00008000

static bool macho_shm_restrict_flags(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm_ro(mm);

	switch (dmm->platform) {
	case MACHO_PLATFORM_MACOS:
	case MACHO_PLATFORM_MACCATALYST:
	case MACHO_PLATFORM_IOS:
	case MACHO_PLATFORM_IOSSIMULATOR:
	case MACHO_PLATFORM_TVOS:
	case MACHO_PLATFORM_TVOSSIMULATOR:
	case MACHO_PLATFORM_WATCHOS:
	case MACHO_PLATFORM_WATCHOSSIMULATOR:
	case MACHO_PLATFORM_VISIONOS:
	case MACHO_PLATFORM_VISIONOSSIMULATOR:
		return dmm->sdk >= 0x001a0400; /* 26.4 */
	case MACHO_PLATFORM_BRIDGEOS:
		return dmm->sdk >= 0x000a0400;
	case MACHO_PLATFORM_DRIVERKIT:
		return dmm->sdk >= 0x00190400;
	default:
		return true;
	}
}

static int macho_shm_flags(u32 flags)
{
	const u32 allowed = O_RDWR | DARWIN_O_CREAT | DARWIN_O_EXCL | DARWIN_O_TRUNC;
	int result = O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;

	/* 25F71 clears unsupported bits for older SDKs, including O_WRONLY. */
	if ((flags & ~allowed) && macho_shm_restrict_flags(current->mm))
		return -EINVAL;
	if (flags & DARWIN_O_CREAT) {
		result |= O_CREAT;
		if (flags & DARWIN_O_EXCL)
			result |= O_EXCL;
	}
	if (flags & DARWIN_O_TRUNC)
		result |= O_TRUNC;
	return result | (flags & O_RDWR);
}

static __always_inline int macho_open_flags(unsigned int flags)
{
	const unsigned int supported = DARWIN_O_ACCMODE | DARWIN_O_NONBLOCK |
		DARWIN_O_APPEND | DARWIN_O_SHLOCK | DARWIN_O_EXLOCK |
		DARWIN_O_ASYNC | DARWIN_O_SYNC | DARWIN_O_DSYNC |
		DARWIN_O_NOFOLLOW | DARWIN_O_CREAT |
		DARWIN_O_TRUNC | DARWIN_O_EXCL | DARWIN_O_NOCTTY |
		DARWIN_O_DIRECTORY | DARWIN_O_SYMLINK | DARWIN_O_CLOEXEC |
		DARWIN_O_CLOFORK | DARWIN_O_NOFOLLOW_ANY | DARWIN_O_EVTONLY |
		DARWIN_O_RESOLVE_BENEATH | DARWIN_O_UNIQUE;
	int access = flags & DARWIN_O_ACCMODE;
	int linux_flags;

	if (unlikely((flags & DARWIN_O_NOFOLLOW_ANY) && (flags & DARWIN_O_NOFOLLOW)))
		return -EINVAL;
	if (unlikely((flags & DARWIN_O_UNIQUE) && !(flags & DARWIN_O_DIRECTORY)))
		return -EINVAL;
	if (unlikely(flags & DARWIN_O_EXEC)) {
		if (access || (flags & (DARWIN_O_CREAT | DARWIN_O_TRUNC)))
			return -EINVAL;
		if (flags & ~(DARWIN_O_EXEC | DARWIN_O_DIRECTORY | DARWIN_O_NOFOLLOW |
			      DARWIN_O_SYMLINK | DARWIN_O_NOFOLLOW_ANY |
			      DARWIN_O_CLOEXEC | DARWIN_O_CLOFORK | DARWIN_O_NONBLOCK |
			      DARWIN_O_NOCTTY | DARWIN_O_EVTONLY |
			      DARWIN_O_RESOLVE_BENEATH | DARWIN_O_UNIQUE))
			return -EOPNOTSUPP;
		linux_flags = O_PATH;
		if (flags & DARWIN_O_DIRECTORY)
			linux_flags |= O_DIRECTORY;
		if (flags & DARWIN_O_CLOEXEC)
			linux_flags |= O_CLOEXEC;
		if (flags & (DARWIN_O_NOFOLLOW | DARWIN_O_SYMLINK))
			linux_flags |= O_NOFOLLOW;
		return linux_flags;
	}

	/* O_RDONLY, O_WRONLY and O_RDWR have the same values on x86-64. */
	if (unlikely(flags & ~supported || access == DARWIN_O_ACCMODE))
		return -EINVAL;

	linux_flags = access;
	if (flags & DARWIN_O_NONBLOCK)
		linux_flags |= O_NONBLOCK;
	if (flags & DARWIN_O_APPEND)
		linux_flags |= O_APPEND;
	if (flags & DARWIN_O_ASYNC)
		linux_flags |= FASYNC;
	if (flags & DARWIN_O_SYNC)
		linux_flags |= O_SYNC;
	else if (flags & DARWIN_O_DSYNC)
		linux_flags |= O_DSYNC;
	if (flags & (DARWIN_O_NOFOLLOW | DARWIN_O_SYMLINK))
		linux_flags |= O_NOFOLLOW;
	if (flags & DARWIN_O_CREAT) {
		linux_flags |= O_CREAT;
		if (flags & DARWIN_O_EXCL)
			linux_flags |= O_EXCL;
	}
	if (flags & DARWIN_O_TRUNC)
		linux_flags |= O_TRUNC;
	if (flags & DARWIN_O_NOCTTY)
		linux_flags |= O_NOCTTY;
	if (flags & DARWIN_O_DIRECTORY)
		linux_flags |= O_DIRECTORY;
	if (flags & DARWIN_O_CLOEXEC)
		linux_flags |= O_CLOEXEC;

	return linux_flags;
}

static long macho_guarded_open_regs(const struct pt_regs *regs, bool dprotected)
{
	u32 open_flags = regs->r10;
	bool event_only = open_flags & DARWIN_O_EVTONLY;
	unsigned int original = open_flags & ~DARWIN_O_CLOFORK;
	unsigned int cmd = 0;
	u32 mode_arg = regs->r8;
	int flags;

	if (!(open_flags & DARWIN_O_CLOEXEC))
		return -EINVAL;
	if (dprotected) {
		unsigned long mode_slot;
		u32 dpflags = regs->r9;

		if ((dpflags & 4) || ((dpflags & 3) && (open_flags & DARWIN_O_ACCMODE)))
			return -EINVAL;
		if (dpflags & 3)
			return -ENOTSUPP;
		if (check_add_overflow(regs->sp, sizeof(u64), &mode_slot) ||
		    get_user(mode_arg, (const u32 __user *)mode_slot))
			return -EFAULT;
	}
	if (event_only && (open_flags & (DARWIN_O_ACCMODE | DARWIN_O_CREAT)))
		return -EINVAL;
	/* Guarded descriptors already close on fork. */
	flags = macho_open_flags(original);
	if (flags < 0)
		return flags;
	if (original & (DARWIN_O_EXLOCK | DARWIN_O_SHLOCK)) {
		cmd = original & DARWIN_O_EXLOCK ? LOCK_EX : LOCK_SH;
		if (flags & O_NONBLOCK)
			cmd |= LOCK_NB;
	}
	return macho_guarded_open((const char __user *)regs->di,
				  (const u64 __user *)regs->si,
				  regs->dx, flags, mode_arg, cmd,
				  (original & DARWIN_O_SYMLINK) &&
				  !(original & DARWIN_O_NOFOLLOW),
				  original & DARWIN_O_NOFOLLOW_ANY,
				  event_only,
				  original & DARWIN_O_RESOLVE_BENEATH,
				  original & DARWIN_O_UNIQUE);
}

#define DARWIN_VM_SHARED	0x00001
#define DARWIN_VM_PRIVATE	0x00002
#define DARWIN_VM_FIXED		0x00010
#define DARWIN_VM_NORESERVE	0x00040
#define DARWIN_VM_HASSEMAPHORE	0x00200
#define DARWIN_VM_NOCACHE	0x00400
#define DARWIN_VM_JIT		0x00800
#define DARWIN_VM_ANON		0x01000
#define DARWIN_VM_RESILIENT_CODESIGN 0x02000
#define DARWIN_VM_RESILIENT_MEDIA 0x04000
#define DARWIN_VM_32BIT		0x08000
#define DARWIN_VM_UNIX03	0x40000

#define MACH_VM_4GB_CHUNK	0x00000004U
#define MACH_VM_SUPERPAGE_MASK	0x00070000U

#define MACHO_MMAP_FLAGS		(MAP_SHARED | MAP_PRIVATE | MAP_FIXED | \
					 MAP_ANONYMOUS | MAP_NORESERVE | MAP_32BIT)

#define DARWIN_SOCKET			0x02000061
#define DARWIN_SHUTDOWN			0x02000086
#define DARWIN_PID_SHUTDOWN_SOCKETS	0x020001b4
#define DARWIN_CONNECTX			0x020001bf
#define DARWIN_DISCONNECTX		0x020001c0
#define DARWIN_SOCKET_DELEGATE		0x020001c2
#define DARWIN_NECP_MATCH_POLICY	0x020001cc
#define DARWIN_RECVMSG_X		0x020001e0
#define DARWIN_SENDMSG_X		0x020001e1
#define DARWIN_NETAGENT_TRIGGER		0x020001ea
#define DARWIN_NECP_OPEN		0x020001f5
#define DARWIN_NECP_CLIENT_ACTION	0x020001f6
#define DARWIN_NECP_SESSION_OPEN	0x0200020a
#define DARWIN_NECP_SESSION_ACTION	0x0200020b
#define DARWIN_NET_QOS_GUIDELINE	0x0200020d
#define DARWIN_POSIX_SPAWN		0x020000f4
#define DARWIN_GETDIRENTRIES64		0x02000158
#define DARWIN_GETLOGIN			0x02000031
#define DARWIN_SETLOGIN			0x02000032
#define DARWIN_MEMORYSTATUS		0x020001b8
#define DARWIN_SYSTEM_OVERRIDE		0x020001c6
#define DARWIN_RECORD_SYSTEM_EVENT	0x02000228
#define DARWIN_MAC_SYSCALL		0x0200017d
#define DARWIN_MAC_SET_FD		0x02000185
#define DARWIN_CSRCTL			0x020001e3
#define DARWIN_PROC_INFO		0x02000150
#define DARWIN_SETTIMEOFDAY		0x0200007a
#define DARWIN_ADJTIME			0x0200008c
#define DARWIN_NTP_ADJTIME		0x0200020f
#define DARWIN_PROC_INFO_EXTENDED_ID	0x02000221
#define DARWIN_PTRACE			0x0200001a
#define DARWIN_CHFLAGS			0x02000022
#define DARWIN_FCHFLAGS			0x02000023
#define DARWIN_IOPOLICYSYS		0x02000142
#define DARWIN_INDIRECT_SYSCALL		0x02000000
#define DARWIN_PROCESS_POLICY_NUMBER	323
#define DARWIN_PROCESS_POLICY		(DARWIN_INDIRECT_SYSCALL | DARWIN_PROCESS_POLICY_NUMBER)
#define DARWIN_PROC_POLICY_PROCESS	1
#define DARWIN_PROC_POLICY_THREAD	2
#define DARWIN_PROC_POLICY_GET		11
#define DARWIN_PROC_POLICY_RESOURCE	4
#define DARWIN_PROC_POLICY_CPU		3
#define DARWIN_PROC_POLICY_NOTIFY_EXC	5
#define DARWIN_CHMOD_EXTENDED		0x0200011a
#define DARWIN_FCHMOD_EXTENDED		0x0200011b
#define DARWIN_STAT64_EXTENDED		0x02000155
#define DARWIN_LSTAT64_EXTENDED		0x02000156
#define DARWIN_FSTAT64_EXTENDED		0x02000157
#define DARWIN_PROC_INFO_CALL_LISTPIDS	1
#define DARWIN_PROC_INFO_CALL_PIDINFO	2
#define DARWIN_PROC_INFO_CALL_PIDFDINFO	3
#define DARWIN_PROC_INFO_CALL_KERNMSGBUF 4
#define DARWIN_PROC_INFO_CALL_SETCONTROL 5
#define DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO 6
#define DARWIN_PROC_INFO_CALL_DIRTYCONTROL 8
#define DARWIN_PROC_INFO_CALL_PIDRUSAGE	9
#define DARWIN_PROC_INFO_CALL_PIDORIGINATORINFO 10
#define DARWIN_PROC_INFO_CALL_LISTCOALITIONS 11
#define DARWIN_PROC_INFO_CALL_CANUSEFGHW 12
#define DARWIN_GETFSSTAT		0x02000012
#define DARWIN_SIGALTSTACK		0x02000035
#define DARWIN_SETITIMER		0x02000053
#define DARWIN_GETITIMER		0x02000056
#define DARWIN_GETDTABLESIZE		0x02000059
#define DARWIN_STATFS			0x0200009d
#define DARWIN_FSTATFS			0x0200009e
#define DARWIN_FUNMOUNT			0x020000a4
#define DARWIN_STAT			0x020000bc
#define DARWIN_FSTAT			0x020000bd
#define DARWIN_LSTAT			0x020000be
#define DARWIN_PATHCONF			0x020000bf
#define DARWIN_FPATHCONF		0x020000c0
#define DARWIN_EXCHANGEDATA		0x020000df
#define DARWIN_COPYFILE			0x020000e3
#define DARWIN_KEVENT64			0x02000171
#define DARWIN_PSELECT			0x0200018a
#define DARWIN_PSELECT_NOCANCEL		0x0200018b
#define DARWIN_MAC_MOUNT		0x020001a8
#define DARWIN_CLONEFILEAT		0x020001ce
#define DARWIN_FSTATAT			0x020001d5
#define DARWIN_FCLONEFILEAT		0x02000205
#define DARWIN_FMOUNT			0x0200020e
#define DARWIN_PREADV			0x0200021c
#define DARWIN_PWRITEV			0x0200021d
#define DARWIN_PREADV_NOCANCEL		0x0200021e
#define DARWIN_PWRITEV_NOCANCEL		0x0200021f
#define DARWIN_FREADLINK		0x02000227
#define DARWIN_PROC_RLIMIT_CONTROL	0x020001be
#define DARWIN_COALITION		0x020001ca
#define DARWIN_COALITION_INFO		0x020001cb
#define DARWIN_COALITION_LEDGER		0x02000214
#define DARWIN_PERSONA			0x020001ee
#define DARWIN_LEDGER			0x02000175
#define DARWIN_CSOPS			0x020000a9
#define DARWIN_CSOPS_AUDITTOKEN		0x020000aa
#define DARWIN_GETHOSTUUID		0x0200008e
#define DARWIN_SETRLIMIT			0x020000c3
#define DARWIN_MADVISE			0x0200004b
#define DARWIN_MSYNC			0x02000041
#define DARWIN_MSYNC_NOCANCEL		0x02000195
#define DARWIN_MINHERIT			0x020000fa
#define DARWIN_FSYNC			0x0200005f
#define DARWIN_FDATASYNC		0x020000bb
#define DARWIN_FSYNC_NOCANCEL		0x02000198
#define DARWIN_SETTID			0x0200011d
#define DARWIN_GETTID			0x0200011e
#define DARWIN_SETTID_WITH_PID		0x02000137
#define DARWIN_ISSETUGID		0x02000147
#define DARWIN_SYSCTL			0x020000ca
#define DARWIN_SYSCTLBYNAME		0x02000112
#define DARWIN_SETATTRLIST		0x020000dd
#define DARWIN_FSETATTRLIST		0x020000e5
#define DARWIN_SETATTRLISTAT		0x0200020c
#define DARWIN_RENAMEATX_NP	0x020001e8
#define DARWIN_FSGETPATH_EXT		0x020000d9
#define DARWIN_FSGETPATH		0x020001ab
#define DARWIN_GETFSSTAT64		0x0200015b
#define DARWIN_IOCTL			0x02000036
#define DARWIN_FSCTL			0x020000f2
#define DARWIN_FFSCTL			0x020000f5
#define DARWIN_UNMOUNT			0x0200009f
#define DARWIN_MOUNT			0x020000a7
#define DARWIN_FILEPORT_MAKEPORT	0x020001ae
#define DARWIN_FILEPORT_MAKEFD		0x020001af
#define DARWIN_GUARDED_OPEN		0x020001b9
#define DARWIN_GUARDED_CLOSE		0x020001ba
#define DARWIN_GUARDED_KQUEUE		0x020001bb
#define DARWIN_CHANGE_FDGUARD_NP	0x020001bc
#define DARWIN_GUARDED_OPEN_DPROTECTED	0x020001e4
#define DARWIN_GUARDED_WRITE		0x020001e5
#define DARWIN_GUARDED_PWRITE		0x020001e6
#define DARWIN_GUARDED_WRITEV		0x020001e7
#define DARWIN_GETXATTR			0x020000ea
#define DARWIN_FGETXATTR			0x020000eb
#define DARWIN_SETXATTR			0x020000ec
#define DARWIN_FSETXATTR			0x020000ed
#define DARWIN_REMOVEXATTR		0x020000ee
#define DARWIN_FREMOVEXATTR		0x020000ef
#define DARWIN_LISTXATTR		0x020000f0
#define DARWIN_FLISTXATTR		0x020000f1
#define DARWIN_GETATTRLIST		0x020000dc
#define DARWIN_FGETATTRLIST		0x020000e4
#define DARWIN_GETATTRLISTBULK		0x020001cd
#define DARWIN_GETATTRLISTAT		0x020001dc
#define DARWIN_BSDTHREAD_CREATE		0x02000168
#define DARWIN_BSDTHREAD_TERMINATE	0x02000169
#define DARWIN_DISABLE_THREADSIGNAL	0x0200014b
#define DARWIN_KQUEUE			0x0200016a
#define DARWIN_AUDITON			0x0200015f
#define DARWIN_IDENTITYSVC		0x02000125
#define DARWIN_GETAUDIT_ADDR		0x02000165
#define DARWIN_SETAUDIT_ADDR		0x02000166
#define DARWIN_AUDIT_SESSION_SELF	0x020001ac
#define DARWIN_AUDIT_SESSION_JOIN	0x020001ad
#define DARWIN_AUDIT_SESSION_PORT	0x020001b0
#define DARWIN_KEVENT			0x0200016b
#define DARWIN_KEVENT_QOS		0x02000176
#define DARWIN_KEVENT_ID			0x02000177
#define DARWIN_KQUEUE_WORKLOOP_CTL	0x02000212
#define DARWIN_BSDTHREAD_REGISTER	0x0200016e
#define DARWIN_WORKQ_OPEN		0x0200016f
#define DARWIN_WORKQ_KERNRETURN		0x02000170
#define DARWIN_BSDTHREAD_CTL		0x020001de
#define DARWIN_PTHREAD_KILL		0x02000148
#define DARWIN_PTHREAD_MARKCANCEL	0x0200014c
#define DARWIN_PTHREAD_CANCELED		0x0200014d
#define DARWIN_SEMWAIT			0x0200014e
#define DARWIN_SENDFILE			0x02000151
#define DARWIN_PTHREAD_CHDIR		0x0200015c
#define DARWIN_PTHREAD_FCHDIR		0x0200015d
#define DARWIN_SEMWAIT_NOCANCEL		0x020001a7
#define DARWIN_KDEBUG_TRACE_STRING	0x020000b2
#define DARWIN_KDEBUG_TRACE64		0x020000b3
#define DARWIN_KDEBUG_TRACE		0x020000b4
#define DARWIN_WORK_INTERVAL_CTL	0x020001f3
#define DARWIN_ULOCK_WAIT		0x02000203
#define DARWIN_ULOCK_WAKE		0x02000204
#define DARWIN_ULOCK_WAIT2		0x02000220
#define DARWIN_THREAD_SELFID		0x02000174
#define DARWIN_SET_CTHREAD_SELF		0x03000003
#define DARWIN_KERN_INVALID_ARGUMENT	4
#define DARWIN_KERN_FAILURE		5

static __always_inline int macho_vm_prot(unsigned long prot)
{
	if (prot & ~MACH_VM_PROT_ALL)
		return -EINVAL;
	return 0;
}

static __always_inline int macho_resilient_mmap_flags(unsigned long darwin_flags,
						     bool anonymous, bool shared,
						     unsigned long prot)
{
	if (likely(!(darwin_flags & (DARWIN_VM_RESILIENT_CODESIGN |
				     DARWIN_VM_RESILIENT_MEDIA))))
		return 0;
	if (anonymous || (darwin_flags & DARWIN_VM_JIT))
		return -EINVAL;
	if ((darwin_flags & DARWIN_VM_RESILIENT_CODESIGN) &&
	    (prot & (shared ? (PROT_WRITE | PROT_EXEC) : PROT_EXEC)))
		return -EPERM;
	return 0;
}

static __always_inline long macho_prepare_mmap(struct pt_regs *regs)
{
	const unsigned int supported = DARWIN_VM_SHARED | DARWIN_VM_PRIVATE |
		DARWIN_VM_FIXED | DARWIN_VM_NORESERVE | DARWIN_VM_HASSEMAPHORE |
		DARWIN_VM_NOCACHE | DARWIN_VM_JIT | DARWIN_VM_ANON |
		DARWIN_VM_RESILIENT_CODESIGN | DARWIN_VM_RESILIENT_MEDIA |
		DARWIN_VM_32BIT | DARWIN_VM_UNIX03;
	const unsigned int anon_fd_flags = MACH_VM_TAG_MASK |
		MACH_VM_SUPERPAGE_MASK | MACH_VM_PURGABLE | MACH_VM_4GB_CHUNK;
	unsigned int darwin_flags = regs->r10;
	unsigned int share = darwin_flags & (DARWIN_VM_SHARED | DARWIN_VM_PRIVATE);
	unsigned int darwin_fd = regs->r8;
	unsigned int prot = regs->dx;
	int err = macho_vm_prot(prot);
	unsigned long flags;

	if (err)
		return err;
	if (darwin_flags & ~supported ||
	    (share != DARWIN_VM_SHARED && share != DARWIN_VM_PRIVATE) ||
	    (long)regs->r9 < 0)
		return -EINVAL;
	err = macho_resilient_mmap_flags(darwin_flags, darwin_flags & DARWIN_VM_ANON,
					share == DARWIN_VM_SHARED, prot);
	if (err)
		return err;
	if ((darwin_flags & DARWIN_VM_JIT) &&
	    (!(darwin_flags & DARWIN_VM_ANON) || share != DARWIN_VM_PRIVATE ||
	     (darwin_flags & DARWIN_VM_FIXED)))
		return -EINVAL;

	flags = share == DARWIN_VM_SHARED ? MAP_SHARED : MAP_PRIVATE;
	if (darwin_flags & DARWIN_VM_FIXED)
		flags |= MAP_FIXED;
	if (darwin_flags & DARWIN_VM_NORESERVE)
		flags |= MAP_NORESERVE;
	if (darwin_flags & DARWIN_VM_32BIT)
		flags |= MAP_32BIT;
	if (darwin_flags & DARWIN_VM_ANON) {
		/*
		 * Darwin passes the tag and VM allocation flags in the fd.
		 * As with Mach VM allocation, keep purgeable mappings in their
		 * initial nonvolatile state until purgeable control is supported.
		 */
		if (regs->r9 || (darwin_fd != (u32)-1 && (darwin_fd & ~anon_fd_flags)))
			return -EINVAL;
		flags |= MAP_ANONYMOUS | MAP_NORESERVE;
		regs->r8 = -1UL;
	} else {
		regs->r8 = darwin_fd;
	}
	/*
	 * MAP_UNIX03 selects strict argument behavior implemented above.
	 * Accept MAP_RESILIENT_MEDIA as a hint, retaining Linux backing-store
	 * I/O errors instead of substituting zero-filled pages.
	 */
	regs->dx = prot;
	regs->r10 = flags;
	if (!(flags & MAP_FIXED) && regs->di < current->mm->start_code)
		regs->di = 0;
	return __NR_mmap;
}

/*
 * Entry work may edit the translated arguments. Keep the native operation
 * within the same supported VM flags and protections.
 */
static __always_inline int macho_vm_entry_errno(struct pt_regs *regs, long nr,
						unsigned long darwin_flags)
{
	if (nr == __NR_mmap) {
		unsigned long type = regs->r10 & MAP_TYPE;
		int error;

		if ((regs->r10 & ~MACHO_MMAP_FLAGS) ||
		    (type != MAP_SHARED && type != MAP_PRIVATE) ||
		    (long)regs->r9 < 0 ||
		    ((regs->r10 & MAP_ANONYMOUS) && (regs->r8 != -1UL || regs->r9)))
			return -EINVAL;
		error = macho_resilient_mmap_flags(darwin_flags, regs->r10 & MAP_ANONYMOUS,
						   type == MAP_SHARED, regs->dx);
		if (error)
			return error;
		if (!(regs->r10 & MAP_ANONYMOUS) &&
		    (regs->dx & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
			return -EACCES;
	}
	if (nr == __NR_mmap || nr == __NR_mprotect)
		return macho_vm_prot(regs->dx);
	return 0;
}

static __always_inline bool macho_fcntl_status_cmd(unsigned int cmd)
{
	return cmd == F_GETFL || cmd == F_SETFL;
}

static __always_inline int macho_fcntl_setfl(unsigned int darwin)
{
	unsigned int flags = 0;

	/* Darwin ignores access mode, open-only flags and unused bits. */
	if (darwin & DARWIN_O_NONBLOCK)
		flags |= O_NONBLOCK;
	if (darwin & DARWIN_O_APPEND)
		flags |= O_APPEND;
	if (darwin & DARWIN_O_ASYNC)
		flags |= FASYNC;
	if (darwin & DARWIN_O_SYNC)
		flags |= O_SYNC;
	else if (darwin & DARWIN_O_DSYNC)
		flags |= O_DSYNC;
	return flags;
}

static __always_inline unsigned int macho_fcntl_getfl(unsigned int flags)
{
	/* The x86-64 access mode values match. */
	unsigned int darwin = flags & O_ACCMODE;

	if (flags & MACHO_FCNTL_EVENT_ONLY)
		darwin |= DARWIN_O_EVTONLY;
	if ((flags & (O_PATH | __FMODE_EXEC)) == (O_PATH | __FMODE_EXEC))
		darwin |= DARWIN_O_EXEC;
	if (flags & O_NONBLOCK)
		darwin |= DARWIN_O_NONBLOCK;
	if (flags & O_APPEND)
		darwin |= DARWIN_O_APPEND;
	if (flags & FASYNC)
		darwin |= DARWIN_O_ASYNC;
	if ((flags & O_SYNC) == O_SYNC)
		darwin |= DARWIN_O_SYNC;
	else if (flags & O_DSYNC)
		darwin |= DARWIN_O_DSYNC;
	return darwin;
}

/* Darwin accepts -2 for the working directory. A literal Linux AT_FDCWD
 * supplied by a Darwin caller is an invalid descriptor on relative paths. */
static __always_inline int macho_at_fd(int dirfd)
{
	if (dirfd == -2)
		return AT_FDCWD;
	return dirfd == AT_FDCWD ? -1 : dirfd;
}

static u32 macho_mknod_dev(umode_t mode, u32 dev)
{
	u32 minor = dev & 0xffffff;

	if (!S_ISCHR(mode) && !S_ISBLK(mode))
		return 0;
	/* A major outside Darwin's range marks a device Linux cannot encode. */
	if (minor > MINORMASK)
		return new_encode_dev(MKDEV(U8_MAX + 1, 0));
	return new_encode_dev(MKDEV(dev >> 24, minor));
}

static noinline int macho_rlimit_resource(unsigned int which)
{
	/* XNU ignores the libc POSIX variant flag on reads. */
	switch (which & ~0x1000U) {
	case 0: return RLIMIT_CPU;
	case 1: return RLIMIT_FSIZE;
	case 2: return RLIMIT_DATA;
	case 3: return RLIMIT_STACK;
	case 4: return RLIMIT_CORE;
	case 5: return RLIMIT_AS;
	case 6: return RLIMIT_MEMLOCK;
	case 7: return RLIMIT_NPROC;
	case 8: return RLIMIT_NOFILE;
	default: return -EINVAL;
	}
}

static long macho_ioctl_cmd(unsigned long request)
{
	switch (request) {
	case 0x2000740d: return TIOCEXCL;
	case 0x2000740e: return TIOCNXCL;
	case 0x40487413: return TCGETS2;   /* TIOCGETA */
	case 0x80487414: return TCSETS2;   /* TIOCSETA */
	case 0x80487415: return TCSETSW2;  /* TIOCSETAW */
	case 0x80487416: return TCSETSF2;  /* TIOCSETAF */
	case 0x20007461: return TIOCSCTTY;
	case 0x20007471: return TIOCNOTTY;
	case 0x40047477: return TIOCGPGRP;
	case 0x80047476: return TIOCSPGRP;
	case 0x40087468: return TIOCGWINSZ;
	case 0x80087467: return TIOCSWINSZ;
	case 0x20006601: return FIOCLEX;
	case 0x20006602: return FIONCLEX;
	case 0x4004667f: return FIONREAD;
	case 0x8004667e: return FIONBIO;
	case 0x8004667d: return FIOASYNC;
	case 0x8004667c: return FIOSETOWN;
	case 0x4004667b: return FIOGETOWN;
	case 0x40047307: return SIOCATMARK;
	case DARWIN_DKIOCSETBLOCKSIZE:
		return request;
	case DARWIN_TIOCFLUSH:
	case DARWIN_TIOCGETD:
	case DARWIN_TIOCSETD:
	case DARWIN_TIOCDRAIN:
	case DARWIN_TIOCSTART:
	case DARWIN_TIOCSTOP:
	case DARWIN_TIOCOUTQ:
	case DARWIN_TIOCPTYUNLK:
	case DARWIN_TIOCPTYGNAME:
	case DARWIN_TIOCPTYGRANT:
	case DARWIN_SIOCSKEVFILT:
	case DARWIN_SIOCGKEVFILT:
	case DARWIN_SIOCGKEVID:
	case DARWIN_SIOCGKEVVENDOR:
	case DARWIN_FSEVENTS_CLONE:
	case DARWIN_FIODTYPE:
		return request;
	default:
		if (macho_disk_ioctl_supported(request) ||
		    macho_socket_ioctl_supported(request) ||
		    macho_fsevents_ioctl_cmd(request) ||
		    macho_nsmb_ioctl_supported(request))
			return (u32)request;
		return -ENOTTY;
	}
}

#define DARWIN_SEMCTL		0x020000fe
#define DARWIN_SEMGET		0x020000ff
#define DARWIN_SEMOP		0x02000100
#define DARWIN_MSGCTL		0x02000102
#define DARWIN_MSGGET		0x02000103
#define DARWIN_MSGSND		0x02000104
#define DARWIN_MSGRCV		0x02000105
#define DARWIN_SHMAT		0x02000106
#define DARWIN_SHMCTL		0x02000107
#define DARWIN_SHMDT		0x02000108
#define DARWIN_SHMGET		0x02000109
#define DARWIN_MSGSND_NOCANCEL	0x020001a2
#define DARWIN_MSGRCV_NOCANCEL	0x020001a3

static int macho_semctl_cmd(u32 cmd)
{
	switch (cmd) {
	case IPC_RMID:
	case IPC_SET:
	case IPC_STAT: return cmd;
	case 3: return GETNCNT;
	case 4: return GETPID;
	case 5: return GETVAL;
	case 6: return GETALL;
	case 7: return GETZCNT;
	case 8: return SETVAL;
	case 9: return SETALL;
	default: return -EINVAL;
	}
}

/* The supported Darwin SysV flags have the same bit values on Linux. */
static noinline int macho_sysv_entry_errno(const struct pt_regs *regs, long nr, u32 darwin_cmd)
{
	const u32 get_flags = 0777 | IPC_CREAT | IPC_EXCL;

	switch (nr) {
	case __NR_semctl:
		return (int)regs->dx == macho_semctl_cmd(darwin_cmd) ? 0 : -EINVAL;
	case __NR_msgctl:
	case __NR_shmctl:
		switch ((u32)regs->si) {
		case IPC_RMID:
		case IPC_SET:
		case IPC_STAT: return 0;
		default: return -EINVAL;
		}
	case __NR_semget:
	case __NR_shmget:
		return (u32)regs->dx & ~get_flags ? -EINVAL : 0;
	case __NR_msgget:
		return (u32)regs->si & ~get_flags ? -EINVAL : 0;
	case __NR_msgsnd:
		return (u32)regs->r10 & ~IPC_NOWAIT ? -EINVAL : 0;
	case __NR_msgrcv:
		return (u32)regs->r8 & ~(IPC_NOWAIT | MSG_NOERROR) ? -EINVAL : 0;
	case __NR_shmat:
		return (u32)regs->dx & ~(SHM_RDONLY | SHM_RND) ? -EINVAL : 0;
	default:
		return 0;
	}
}

static __always_inline bool macho_is_sysv_entry_nr(long nr)
{
	static_assert(__NR_shmget < __NR_shmat && __NR_shmat < __NR_shmctl &&
		      __NR_shmctl < __NR_semget && __NR_semget < __NR_semctl &&
		      __NR_semctl < __NR_msgget && __NR_msgget < __NR_msgsnd &&
		      __NR_msgsnd < __NR_msgrcv && __NR_msgrcv < __NR_msgctl &&
		      (__NR_msgctl - __NR_shmget) < 64);
	if (unlikely((unsigned long)(nr - __NR_shmget) <=
		     (__NR_msgctl - __NR_shmget))) {
		const u64 mask = BIT_ULL(__NR_shmget - __NR_shmget) |
				 BIT_ULL(__NR_shmat - __NR_shmget) |
				 BIT_ULL(__NR_shmctl - __NR_shmget) |
				 BIT_ULL(__NR_semget - __NR_shmget) |
				 BIT_ULL(__NR_semctl - __NR_shmget) |
				 BIT_ULL(__NR_msgget - __NR_shmget) |
				 BIT_ULL(__NR_msgsnd - __NR_shmget) |
				 BIT_ULL(__NR_msgrcv - __NR_shmget) |
				 BIT_ULL(__NR_msgctl - __NR_shmget);

		return !!(mask & BIT_ULL(nr - __NR_shmget));
	}
	return false;
}

static noinline long macho_sysv_linux_nr(struct pt_regs *regs, long darwin_nr)
{
	u32 cmd = regs->dx;
	long nr;
	int error;

	if (!IS_ENABLED(CONFIG_SYSVIPC))
		return -ENOSYS;

	switch (darwin_nr) {
	case DARWIN_SEMCTL:
		error = macho_semctl_cmd(cmd);
		if (error < 0)
			return error;
		/* On x86-64 both ABIs pass the union by value in the fourth slot. */
		regs->dx = error;
		nr = __NR_semctl;
		break;
	case DARWIN_SEMGET:
		nr = __NR_semget;
		break;
	/* struct sembuf, IPC_NOWAIT and SEM_UNDO agree between the ABIs. */
	case DARWIN_SEMOP:
		nr = __NR_semop;
		break;
	case DARWIN_MSGCTL:
		nr = __NR_msgctl;
		break;
	case DARWIN_MSGGET:
		nr = __NR_msgget;
		break;
	/* Both LP64 ABIs store the message type as a long before the payload. */
	case DARWIN_MSGSND:
	case DARWIN_MSGSND_NOCANCEL:
		nr = __NR_msgsnd;
		break;
	case DARWIN_MSGRCV:
	case DARWIN_MSGRCV_NOCANCEL:
		nr = __NR_msgrcv;
		break;
	case DARWIN_SHMAT:
		nr = __NR_shmat;
		break;
	case DARWIN_SHMCTL:
		nr = __NR_shmctl;
		break;
	case DARWIN_SHMDT:
		nr = __NR_shmdt;
		break;
	case DARWIN_SHMGET:
		nr = __NR_shmget;
		break;
	default:
		return -ENOSYS;
	}

	error = macho_sysv_entry_errno(regs, nr, cmd);
	return error ? error : nr;
}

#define MACHO_NR_UNKNOWN	0
#define MACHO_NR_SELF		(-1)
#define MACHO_NR_SPECIAL	(-2)
#define MACHO_NR_ENOSYS		(-3)
#define MACHO_NR_EOPNOTSUPP	(-4)
#define MACHO_NR_LINUX(x)	((s16)((x) + 1))
#define DARWIN_BSD_IDX(x)	((x) - 0x02000000)

static const s16 macho_bsd_nr_table[DARWIN_BSD_IDX(DARWIN_MKNODAT) + 1] = {
	/* Legacy SysV / unsupported BSD numbers returning fixed errors. */
	[DARWIN_BSD_IDX(0x020000fb)] = MACHO_NR_ENOSYS, /* legacy semsys */
	[DARWIN_BSD_IDX(0x020000fc)] = MACHO_NR_ENOSYS, /* legacy msgsys */
	[DARWIN_BSD_IDX(0x020000fd)] = MACHO_NR_ENOSYS, /* legacy shmsys */
	[DARWIN_BSD_IDX(0x02000101)] = MACHO_NR_ENOSYS, /* old semconfig */
	[DARWIN_BSD_IDX(0x02000055)] = MACHO_NR_EOPNOTSUPP, /* swapon */
	[DARWIN_BSD_IDX(0x020000cd)] = MACHO_NR_EOPNOTSUPP, /* undelete */
	[DARWIN_BSD_IDX(0x0200011f)] = MACHO_NR_EOPNOTSUPP, /* setsgroups */
	[DARWIN_BSD_IDX(0x02000120)] = MACHO_NR_EOPNOTSUPP, /* getsgroups */
	[DARWIN_BSD_IDX(0x02000121)] = MACHO_NR_EOPNOTSUPP, /* setwgroups */
	[DARWIN_BSD_IDX(0x02000122)] = MACHO_NR_EOPNOTSUPP, /* getwgroups */

	/* Direct 1:1 Linux translations (zero argument mutation). */
	[DARWIN_BSD_IDX(0x02000001)] = MACHO_NR_LINUX(__NR_exit_group),
	[DARWIN_BSD_IDX(0x02000002)] = MACHO_NR_LINUX(__NR_fork),
	[DARWIN_BSD_IDX(0x02000003)] = MACHO_NR_LINUX(__NR_read),
	[DARWIN_BSD_IDX(0x0200018c)] = MACHO_NR_LINUX(__NR_read),
	[DARWIN_BSD_IDX(0x02000004)] = MACHO_NR_LINUX(__NR_write),
	[DARWIN_BSD_IDX(0x0200018d)] = MACHO_NR_LINUX(__NR_write),
	[DARWIN_BSD_IDX(0x02000006)] = MACHO_NR_LINUX(__NR_close),
	[DARWIN_BSD_IDX(0x0200018f)] = MACHO_NR_LINUX(__NR_close),
	[DARWIN_BSD_IDX(0x0200000a)] = MACHO_NR_LINUX(__NR_unlink),
	[DARWIN_BSD_IDX(0x02000039)] = MACHO_NR_LINUX(__NR_symlink),
	[DARWIN_BSD_IDX(0x02000080)] = MACHO_NR_LINUX(__NR_rename),
	[DARWIN_BSD_IDX(0x0200000c)] = MACHO_NR_LINUX(__NR_chdir),
	[DARWIN_BSD_IDX(0x0200000d)] = MACHO_NR_LINUX(__NR_fchdir),
	[DARWIN_BSD_IDX(0x0200000f)] = MACHO_NR_LINUX(__NR_chmod),
	[DARWIN_BSD_IDX(0x02000010)] = MACHO_NR_LINUX(__NR_chown),
	[DARWIN_BSD_IDX(0x0200007b)] = MACHO_NR_LINUX(__NR_fchown),
	[DARWIN_BSD_IDX(0x0200007c)] = MACHO_NR_LINUX(__NR_fchmod),
	[DARWIN_BSD_IDX(0x0200016c)] = MACHO_NR_LINUX(__NR_lchown),
	[DARWIN_BSD_IDX(0x02000021)] = MACHO_NR_LINUX(__NR_access),
	[DARWIN_BSD_IDX(0x02000088)] = MACHO_NR_LINUX(__NR_mkdir),
	[DARWIN_BSD_IDX(0x02000089)] = MACHO_NR_LINUX(__NR_rmdir),
	[DARWIN_BSD_IDX(0x0200003b)] = MACHO_NR_LINUX(__NR_execve),
	[DARWIN_BSD_IDX(0x0200003c)] = MACHO_NR_LINUX(__NR_umask),
	[DARWIN_BSD_IDX(0x0200004e)] = MACHO_NR_LINUX(__NR_mincore),
	[DARWIN_BSD_IDX(0x02000060)] = MACHO_NR_LINUX(__NR_setpriority),
	[DARWIN_BSD_IDX(0x02000064)] = MACHO_NR_LINUX(__NR_getpriority),
	[DARWIN_BSD_IDX(0x02000075)] = MACHO_NR_LINUX(__NR_getrusage),
	[DARWIN_BSD_IDX(0x020000c8)] = MACHO_NR_LINUX(__NR_truncate),
	[DARWIN_BSD_IDX(0x020000c9)] = MACHO_NR_LINUX(__NR_ftruncate),
	[DARWIN_BSD_IDX(0x0200008a)] = MACHO_NR_LINUX(__NR_utimes),
	[DARWIN_BSD_IDX(DARWIN_SHM_UNLINK)] = MACHO_NR_LINUX(__NR_unlink),
	[DARWIN_BSD_IDX(0x02000014)] = MACHO_NR_LINUX(__NR_getpid),
	[DARWIN_BSD_IDX(0x02000027)] = MACHO_NR_LINUX(__NR_getppid),
	[DARWIN_BSD_IDX(0x02000018)] = MACHO_NR_LINUX(__NR_getuid),
	[DARWIN_BSD_IDX(0x02000019)] = MACHO_NR_LINUX(__NR_geteuid),
	[DARWIN_BSD_IDX(0x02000024)] = MACHO_NR_LINUX(__NR_sync),
	[DARWIN_BSD_IDX(0x02000029)] = MACHO_NR_LINUX(__NR_dup),
	[DARWIN_BSD_IDX(0x0200002b)] = MACHO_NR_LINUX(__NR_getegid),
	[DARWIN_BSD_IDX(0x0200002f)] = MACHO_NR_LINUX(__NR_getgid),
	[DARWIN_BSD_IDX(0x0200003a)] = MACHO_NR_LINUX(__NR_readlink),
	[DARWIN_BSD_IDX(0x02000051)] = MACHO_NR_LINUX(__NR_getpgrp),
	[DARWIN_BSD_IDX(0x02000052)] = MACHO_NR_LINUX(__NR_setpgid),
	[DARWIN_BSD_IDX(0x0200005a)] = MACHO_NR_LINUX(__NR_dup2),
	[DARWIN_BSD_IDX(0x02000093)] = MACHO_NR_LINUX(__NR_setsid),
	[DARWIN_BSD_IDX(0x02000097)] = MACHO_NR_LINUX(__NR_getpgid),
	[DARWIN_BSD_IDX(0x02000136)] = MACHO_NR_LINUX(__NR_getsid),
	[DARWIN_BSD_IDX(DARWIN_SHUTDOWN)] = MACHO_NR_LINUX(__NR_shutdown),
	[DARWIN_BSD_IDX(0x02000194)] = MACHO_NR_LINUX(__NR_accept),
	[DARWIN_BSD_IDX(0x0200001e)] = MACHO_NR_LINUX(__NR_accept),
	[DARWIN_BSD_IDX(0x0200001f)] = MACHO_NR_LINUX(__NR_getpeername),
	[DARWIN_BSD_IDX(0x02000020)] = MACHO_NR_LINUX(__NR_getsockname),
	[DARWIN_BSD_IDX(0x02000199)] = MACHO_NR_LINUX(__NR_connect),
	[DARWIN_BSD_IDX(0x02000062)] = MACHO_NR_LINUX(__NR_connect),
	[DARWIN_BSD_IDX(0x02000068)] = MACHO_NR_LINUX(__NR_bind),
	[DARWIN_BSD_IDX(0x02000076)] = MACHO_NR_LINUX(__NR_getsockopt),
	[DARWIN_BSD_IDX(0x02000069)] = MACHO_NR_LINUX(__NR_setsockopt),
	[DARWIN_BSD_IDX(0x0200006a)] = MACHO_NR_LINUX(__NR_listen),
	[DARWIN_BSD_IDX(0x02000074)] = MACHO_NR_LINUX(__NR_gettimeofday),
	[DARWIN_BSD_IDX(0x020001a1)] = MACHO_NR_LINUX(__NR_poll),
	[DARWIN_BSD_IDX(0x020000e6)] = MACHO_NR_LINUX(__NR_poll),
	[DARWIN_BSD_IDX(0x02000197)] = MACHO_NR_LINUX(__NR_select),
	[DARWIN_BSD_IDX(0x0200005d)] = MACHO_NR_LINUX(__NR_select),
	[DARWIN_BSD_IDX(0x02000099)] = MACHO_NR_LINUX(__NR_pread64),
	[DARWIN_BSD_IDX(0x0200019e)] = MACHO_NR_LINUX(__NR_pread64),
	[DARWIN_BSD_IDX(0x0200009a)] = MACHO_NR_LINUX(__NR_pwrite64),
	[DARWIN_BSD_IDX(0x0200019f)] = MACHO_NR_LINUX(__NR_pwrite64),
	[DARWIN_BSD_IDX(0x02000152)] = MACHO_NR_LINUX(__NR_stat),
	[DARWIN_BSD_IDX(0x02000153)] = MACHO_NR_LINUX(__NR_fstat),
	[DARWIN_BSD_IDX(0x02000154)] = MACHO_NR_LINUX(__NR_lstat),
	[DARWIN_BSD_IDX(0x02000159)] = MACHO_NR_LINUX(__NR_statfs),
	[DARWIN_BSD_IDX(0x0200015a)] = MACHO_NR_LINUX(__NR_fstatfs),
	[DARWIN_BSD_IDX(0x02000049)] = MACHO_NR_LINUX(__NR_munmap),
	[DARWIN_BSD_IDX(0x020000cb)] = MACHO_NR_LINUX(__NR_mlock),
	[DARWIN_BSD_IDX(0x020000cc)] = MACHO_NR_LINUX(__NR_munlock),
	[DARWIN_BSD_IDX(0x02000017)] = MACHO_NR_LINUX(__NR_setuid),
	[DARWIN_BSD_IDX(0x0200007e)] = MACHO_NR_LINUX(__NR_setreuid),
	[DARWIN_BSD_IDX(0x0200007f)] = MACHO_NR_LINUX(__NR_setregid),
	[DARWIN_BSD_IDX(0x020000b5)] = MACHO_NR_LINUX(__NR_setgid),
	[DARWIN_BSD_IDX(0x0200004f)] = MACHO_NR_LINUX(__NR_getgroups),
	[DARWIN_BSD_IDX(0x020000f3)] = MACHO_NR_LINUX(__NR_setgroups),
	[DARWIN_BSD_IDX(0x02000050)] = MACHO_NR_LINUX(__NR_setgroups),
	[DARWIN_BSD_IDX(DARWIN_THREAD_SELFID)] = MACHO_NR_LINUX(__NR_gettid),

	/* Self-returning Darwin-native BSD syscalls. */
	[DARWIN_BSD_IDX(DARWIN_SETTIMEOFDAY)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ADJTIME)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NTP_ADJTIME)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MINHERIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_OPENBYID_NP)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_OPEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_CLOSE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_UNLINK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_WAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_TRYWAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_POST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSEM_WAIT_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WAIT4)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WAIT4_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WAITID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WAITID_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_MUTEXWAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_MUTEXDROP)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_CVBROAD)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_CVSIGNAL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_CVCLRPOST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_RW_RDLOCK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_RW_WRLOCK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_RW_UNLOCK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSYNCH_CVWAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGACTION)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGRETURN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGPROCMASK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGPENDING)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_SIGMASK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGWAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGWAIT_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGSUSPEND)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGSUSPEND_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_BSDTHREAD_CREATE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_BSDTHREAD_TERMINATE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WORKQ_OPEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WORKQ_KERNRETURN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_BSDTHREAD_REGISTER)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SHARED_REGION_CHECK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SHARED_REGION_MAP)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KQUEUE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_REVOKE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_AUDITON)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_IDENTITYSVC)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETAUDIT_ADDR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETAUDIT_ADDR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_AUDIT_SESSION_SELF)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_AUDIT_SESSION_JOIN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_AUDIT_SESSION_PORT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KEVENT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KEVENT_QOS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KEVENT_ID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KQUEUE_WORKLOOP_CTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_BSDTHREAD_CTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETDIRENTRIES64)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KDEBUG_TRACE_STRING)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KDEBUG_TRACE64)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KDEBUG_TRACE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_WORK_INTERVAL_CTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ULOCK_WAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ULOCK_WAIT2)] = MACHO_NR_SELF,
#ifdef CONFIG_BINFMT_MACHO
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_KILL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_MARKCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_CANCELED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_CHDIR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTHREAD_FCHDIR)] = MACHO_NR_SELF,
#endif
	[DARWIN_BSD_IDX(DARWIN_SENDFILE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SEMWAIT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SEMWAIT_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ULOCK_WAKE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MEMORYSTATUS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SYSTEM_OVERRIDE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_RECORD_SYSTEM_EVENT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MAC_SYSCALL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MAC_SET_FD)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CSRCTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PROC_INFO)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PROC_INFO_EXTENDED_ID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PTRACE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CHFLAGS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FCHFLAGS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_IOPOLICYSYS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PROCESS_POLICY)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CHMOD_EXTENDED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FCHMOD_EXTENDED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_STAT64_EXTENDED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_LSTAT64_EXTENDED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSTAT64_EXTENDED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PROC_RLIMIT_CONTROL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_COALITION)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_COALITION_INFO)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_COALITION_LEDGER)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PERSONA)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_LEDGER)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CSOPS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CSOPS_AUDITTOKEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETLOGIN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETLOGIN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETHOSTUUID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETTID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETTID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETTID_WITH_PID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ISSETUGID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SYSCTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MSYNC)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MSYNC_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSYNC)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FDATASYNC)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSYNC_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SYSCTLBYNAME)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_RENAMEAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_RENAMEATX_NP)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSGETPATH_EXT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSGETPATH)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SEARCHFS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETFSSTAT64)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSCTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FFSCTL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_UNMOUNT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MOUNT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FILEPORT_MAKEPORT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FILEPORT_MAKEFD)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_OPEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_OPEN_DPROTECTED)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_CLOSE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_KQUEUE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CHANGE_FDGUARD_NP)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_WRITE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_PWRITE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GUARDED_WRITEV)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETXATTR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FGETXATTR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_LISTXATTR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FLISTXATTR)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETATTRLIST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FGETATTRLIST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETATTRLISTAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETATTRLIST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FACCESSAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSETATTRLIST)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SETATTRLISTAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PID_SHUTDOWN_SOCKETS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CONNECTX)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_DISCONNECTX)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SOCKET_DELEGATE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NECP_MATCH_POLICY)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_RECVMSG_X)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SENDMSG_X)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NETAGENT_TRIGGER)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NECP_OPEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NECP_CLIENT_ACTION)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NECP_SESSION_OPEN)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NECP_SESSION_ACTION)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_NET_QOS_GUIDELINE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_TASK_INSPECT_FOR_PID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_TASK_READ_FOR_PID)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETFSSTAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_SIGALTSTACK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_GETDTABLESIZE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_STATFS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSTATFS)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FUNMOUNT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_STAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSTAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_LSTAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PATHCONF)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FPATHCONF)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_EXCHANGEDATA)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_COPYFILE)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_KEVENT64)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSELECT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PSELECT_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_MAC_MOUNT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_CLONEFILEAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FSTATAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FCLONEFILEAT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FMOUNT)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PREADV)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PWRITEV)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PREADV_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_PWRITEV_NOCANCEL)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_FREADLINK)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_TERMINATE_WITH_PAYLOAD)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_ABORT_WITH_PAYLOAD)] = MACHO_NR_SELF,
	[DARWIN_BSD_IDX(DARWIN_OS_FAULT_WITH_PAYLOAD)] = MACHO_NR_SELF,

	/* BSD syscalls requiring argument validation or register translation. */
	[DARWIN_BSD_IDX(DARWIN_INDIRECT_SYSCALL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x02000005)] = MACHO_NR_SPECIAL, /* open */
	[DARWIN_BSD_IDX(0x0200018e)] = MACHO_NR_SPECIAL, /* open_nocancel */
	[DARWIN_BSD_IDX(0x020000d8)] = MACHO_NR_SPECIAL, /* open_dprotected_np */
	[DARWIN_BSD_IDX(0x020001cf)] = MACHO_NR_SPECIAL, /* openat */
	[DARWIN_BSD_IDX(0x020001d0)] = MACHO_NR_SPECIAL, /* openat_nocancel */
	[DARWIN_BSD_IDX(0x02000009)] = MACHO_NR_SPECIAL, /* link */
	[DARWIN_BSD_IDX(DARWIN_LINKAT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MKNOD)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MKNODAT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MKFIFO)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MKFIFOAT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x0200001b)] = MACHO_NR_SPECIAL, /* recvmsg */
	[DARWIN_BSD_IDX(0x02000191)] = MACHO_NR_SPECIAL, /* recvmsg_nocancel */
	[DARWIN_BSD_IDX(0x0200001c)] = MACHO_NR_SPECIAL, /* sendmsg */
	[DARWIN_BSD_IDX(0x02000192)] = MACHO_NR_SPECIAL, /* sendmsg_nocancel */
	[DARWIN_BSD_IDX(0x0200001d)] = MACHO_NR_SPECIAL, /* recvfrom */
	[DARWIN_BSD_IDX(0x02000193)] = MACHO_NR_SPECIAL, /* recvfrom_nocancel */
	[DARWIN_BSD_IDX(0x02000085)] = MACHO_NR_SPECIAL, /* sendto */
	[DARWIN_BSD_IDX(0x0200019d)] = MACHO_NR_SPECIAL, /* sendto_nocancel */
	[DARWIN_BSD_IDX(0x02000025)] = MACHO_NR_SPECIAL, /* kill */
	[DARWIN_BSD_IDX(0x0200002a)] = MACHO_NR_SPECIAL, /* pipe */
	[DARWIN_BSD_IDX(DARWIN_IOCTL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x0200003d)] = MACHO_NR_SPECIAL, /* chroot */
	[DARWIN_BSD_IDX(0x0200004a)] = MACHO_NR_SPECIAL, /* mprotect */
	[DARWIN_BSD_IDX(DARWIN_MADVISE)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SETITIMER)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_GETITIMER)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x0200005c)] = MACHO_NR_SPECIAL, /* fcntl */
	[DARWIN_BSD_IDX(0x02000196)] = MACHO_NR_SPECIAL, /* fcntl_nocancel */
	[DARWIN_BSD_IDX(DARWIN_SOCKET)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x02000078)] = MACHO_NR_SPECIAL, /* readv */
	[DARWIN_BSD_IDX(0x02000079)] = MACHO_NR_SPECIAL, /* writev */
	[DARWIN_BSD_IDX(0x0200019b)] = MACHO_NR_SPECIAL, /* readv_nocancel */
	[DARWIN_BSD_IDX(0x0200019c)] = MACHO_NR_SPECIAL, /* writev_nocancel */
	[DARWIN_BSD_IDX(0x02000083)] = MACHO_NR_SPECIAL, /* flock */
	[DARWIN_BSD_IDX(0x02000087)] = MACHO_NR_SPECIAL, /* socketpair */
	[DARWIN_BSD_IDX(0x0200008b)] = MACHO_NR_SPECIAL, /* futimes */
	[DARWIN_BSD_IDX(0x020000b6)] = MACHO_NR_SPECIAL, /* setegid */
	[DARWIN_BSD_IDX(0x020000b7)] = MACHO_NR_SPECIAL, /* seteuid */
	[DARWIN_BSD_IDX(0x020000c2)] = MACHO_NR_SPECIAL, /* getrlimit */
	[DARWIN_BSD_IDX(DARWIN_SETRLIMIT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x020000c5)] = MACHO_NR_SPECIAL, /* mmap */
	[DARWIN_BSD_IDX(0x020000c7)] = MACHO_NR_SPECIAL, /* lseek */
	[DARWIN_BSD_IDX(DARWIN_POSIX_SPAWN)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SEMCTL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SEMGET)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SEMOP)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGCTL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGGET)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGSND)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGRCV)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SHMAT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SHMCTL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SHMDT)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SHMGET)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_SHM_OPEN)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGSND_NOCANCEL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(DARWIN_MSGRCV_NOCANCEL)] = MACHO_NR_SPECIAL,
	[DARWIN_BSD_IDX(0x020001d3)] = MACHO_NR_SPECIAL, /* fchmodat */
	[DARWIN_BSD_IDX(0x020001d4)] = MACHO_NR_SPECIAL, /* fchownat */
	[DARWIN_BSD_IDX(0x020001d6)] = MACHO_NR_SPECIAL, /* fstatat64 */
	[DARWIN_BSD_IDX(0x020001d8)] = MACHO_NR_SPECIAL, /* unlinkat */
	[DARWIN_BSD_IDX(0x020001d9)] = MACHO_NR_SPECIAL, /* readlinkat */
	[DARWIN_BSD_IDX(0x020001da)] = MACHO_NR_SPECIAL, /* symlinkat */
	[DARWIN_BSD_IDX(0x020001db)] = MACHO_NR_SPECIAL, /* mkdirat */
	[DARWIN_BSD_IDX(0x020001f4)] = MACHO_NR_SPECIAL, /* getentropy */
};

static noinline long macho_linux_nr_cold(struct pt_regs *regs, long nr, bool *unknown_bsd)
{
	int flags;

	switch (nr) {
	case DARWIN_SEMCTL ... DARWIN_SEMOP:
	case DARWIN_MSGCTL ... DARWIN_SHMGET:
	case DARWIN_MSGSND_NOCANCEL:
	case DARWIN_MSGRCV_NOCANCEL:
		return macho_sysv_linux_nr(regs, nr);
	case 0x020000d8: /* open_dprotected_np(path, flags, class, dpflags, mode) */
		/* XNU forbids authenticated opens here and raw writes everywhere. */
		if ((u32)regs->r10 & 4 ||
		    (((u32)regs->r10 & 3) && ((u32)regs->si & 3)))
			return -EINVAL;
		/* Raw encrypted/unencrypted I/O needs a content-protection backend. */
		if ((u32)regs->r10 & 3)
			return -EOPNOTSUPP;
		/*
		 * The current filesystems do not advertise per-file protection.
		 * As on an unprotected XNU filesystem, the creation class has no
		 * effect; -1 requests the ordinary open default. Unknown dpflags
		 * are ignored by XNU. Keep all ordinary open checks below.
		 */
		regs->dx = (u32)regs->r8 & 0777;
		flags = macho_open_flags(regs->si);
		if (flags < 0)
			return flags;
		regs->si = flags;
		return __NR_open;
	case 0x02000009: /* link follows a symbolic link at the source. */
		regs->r10 = regs->si;
		regs->si = regs->di;
		regs->di = AT_FDCWD;
		regs->dx = AT_FDCWD;
		regs->r8 = AT_SYMLINK_FOLLOW;
		return __NR_linkat;
	case DARWIN_LINKAT:
		if ((u32)regs->r8 & ~(DARWIN_AT_SYMLINK_FOLLOW | DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
				       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))
			return -EINVAL;
		regs->di = macho_at_fd(regs->di);
		regs->dx = macho_at_fd(regs->dx);
		regs->r8 = regs->r8 & DARWIN_AT_SYMLINK_FOLLOW ? AT_SYMLINK_FOLLOW : 0;
		return __NR_linkat;
	case 0x0200003d: /* chroot */
		if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
			return -EPERM;
		return __NR_chroot;
	case 0x02000025: /* kill */
		flags = macho_signal_to_linux(regs->si);
		if (flags < 0)
			return flags;
		regs->si = flags;
		return __NR_kill;
	case 0x02000083: /* flock */
		switch ((u32)regs->si & ~LOCK_NB) {
		case LOCK_SH:
		case LOCK_EX:
		case LOCK_UN:
			return __NR_flock;
		default:
			return -EINVAL;
		}
	case DARWIN_MKNOD:
		regs->dx = macho_mknod_dev(regs->si, regs->dx);
		return __NR_mknod;
	case DARWIN_MKNODAT:
		regs->di = macho_at_fd(regs->di);
		regs->r10 = macho_mknod_dev(regs->dx, regs->r10);
		return __NR_mknodat;
	case DARWIN_MKFIFO: /* mkfifo(path, mode) */
		regs->dx = regs->si;
		regs->si = regs->di;
		regs->di = -2; /* Darwin AT_FDCWD */
		fallthrough;
	case DARWIN_MKFIFOAT: /* mkfifoat(dirfd, path, mode) */
		regs->di = macho_at_fd(regs->di);
		regs->dx = S_IFIFO | (regs->dx & 07777);
		regs->r10 = 0;
		return __NR_mknodat;
	case 0x020001d8: /* unlinkat */
		if ((u32)regs->dx & ~(DARWIN_AT_REMOVEDIR | DARWIN_AT_SYMLINK_NOFOLLOW_ANY))
			return -EINVAL;
		regs->dx = (u32)regs->dx & DARWIN_AT_REMOVEDIR ? AT_REMOVEDIR : 0;
		regs->di = macho_at_fd(regs->di);
		return __NR_unlinkat;
	case 0x020001d9: /* readlinkat */
		regs->di = macho_at_fd(regs->di);
		return __NR_readlinkat;
	case 0x020001da: /* symlinkat */
		regs->si = macho_at_fd(regs->si);
		return __NR_symlinkat;
	case 0x020001d3: /* fchmodat */
		if ((u32)regs->r10 & ~(0x20U | DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
				       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))
			return -EINVAL;
		regs->r10 = ((u32)regs->r10 & 0x20U) ? AT_SYMLINK_NOFOLLOW : 0;
		regs->di = macho_at_fd(regs->di);
		return __NR_fchmodat2;
	case 0x020001d4: /* fchownat */
		if ((u32)regs->r8 & ~(0x20U | DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
				       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))
			return -EINVAL;
		regs->r8 = ((u32)regs->r8 & 0x20U) ? AT_SYMLINK_NOFOLLOW : 0;
		regs->di = macho_at_fd(regs->di);
		return __NR_fchownat;
	case 0x020001db: /* mkdirat */
		regs->di = macho_at_fd(regs->di);
		return __NR_mkdirat;
	case DARWIN_POSIX_SPAWN: /* Expose path, argv and envp to native exec mediation. */
		regs->di = regs->si;
		regs->si = regs->r10;
		regs->r10 = regs->dx;
		regs->dx = regs->r8;
		return __NR_execve;
	case 0x020000c2: /* getrlimit */
		flags = macho_rlimit_resource(regs->di);
		if (flags < 0)
			return flags;
		regs->di = flags;
		return __NR_getrlimit;
	case DARWIN_SETRLIMIT:
		return macho_rlimit_resource(regs->di) >= 0 ? nr : -EINVAL;
	case DARWIN_GETITIMER:
		return (u32)regs->di <= 2 ? __NR_getitimer : -EINVAL;
	case DARWIN_SETITIMER:
		return (u32)regs->di <= 2 ? nr : -EINVAL;
	case 0x0200008b: /* futimes */
		regs->dx = regs->si;
		regs->si = 0;
		regs->r10 = 0;
		return __NR_utimensat;
	case DARWIN_SHM_OPEN:
		flags = macho_shm_flags(regs->si);
		if (flags < 0)
			return flags;
		regs->r10 = regs->dx & 0777;
		regs->dx = flags;
		regs->si = regs->di;
		regs->di = AT_FDCWD;
		return __NR_openat;
	case 0x0200002a: /* pipe returns two descriptors in registers */
		regs->di = 0;
		return __NR_pipe;
	case DARWIN_SOCKET:
		/* Check policy even when the host has no translation for this family. */
		flags = macho_socket_family(regs->di);
		if (flags < 0)
			return DARWIN_SOCKET;
		regs->di = flags;
		return __NR_socket;
	case 0x02000087: /* socketpair */
		flags = macho_socket_family(regs->di);
		if (flags < 0)
			return flags;
		regs->di = flags;
		return __NR_socketpair;
	case DARWIN_IOCTL: {
		long ioctl = macho_ioctl_cmd(regs->si);

		if (ioctl < 0)
			/* Authorize the original request before reporting ENOTTY. */
			return DARWIN_IOCTL;
		regs->si = ioctl;
		if (ioctl == TIOCSCTTY || ioctl == TIOCNOTTY)
			regs->dx = 0;
		return __NR_ioctl;
	}
	case 0x020000b6: /* setegid */
	case 0x020000b7: /* seteuid */
		regs->si = (u32)regs->di;
		regs->di = (u32)-1;
		regs->dx = (u32)-1;
		return nr == 0x020000b6 ? __NR_setresgid : __NR_setresuid;
	case DARWIN_INDIRECT_SYSCALL:
		/* Preserve the original error for indirect calls under seccomp. */
		if (seccomp_mode(&current->seccomp))
			return -ENOSYS;
		switch ((u32)regs->di) {
		case DARWIN_PROCESS_POLICY_NUMBER:
			return nr;
		case 80: /* setgroups */
		case 243: /* initgroups */
		case 285: /* settid */
		case 286: /* gettid */
		case 311: /* settid_with_pid */
		case 348: /* __pthread_chdir */
		case 349: /* __pthread_fchdir */
			flags = DARWIN_INDIRECT_SYSCALL | (u32)regs->di;
			regs->di = regs->si;
			regs->si = regs->dx;
			regs->dx = regs->r10;
			regs->r10 = regs->r8;
			regs->r8 = regs->r9;
			regs->r9 = 0;
			return flags == 0x02000050 || flags == 0x020000f3 ?
				__NR_setgroups : flags;
		default:
			return -ENOSYS;
		}
	case 0x020001f4: /* getentropy */
		regs->dx = 0;
		return __NR_getrandom;
	case DARWIN_SET_CTHREAD_SELF:
		regs->si = regs->di;
		regs->di = ARCH_SET_GS;
		return __NR_arch_prctl;
	default:
		*unknown_bsd = (nr >> 24) == 2;
		return -ENOSYS;
	}
}

/*
 * Present Linux syscall numbers and arguments to entry work before invoking
 * a handler, so seccomp, syscall tracing and audit see the actual operation.
 */
static __always_inline long macho_linux_nr(struct pt_regs *regs, long nr, bool *unknown_bsd)
{
	unsigned long idx = (unsigned long)nr - 0x02000000UL;
	int entry;

	if (unlikely(idx >= ARRAY_SIZE(macho_bsd_nr_table)))
		return macho_linux_nr_cold(regs, nr, unknown_bsd);

	idx = array_index_nospec(idx, ARRAY_SIZE(macho_bsd_nr_table));
	entry = macho_bsd_nr_table[idx];
	if (likely(entry > 0))
		return entry - 1;
	if (entry == MACHO_NR_SELF)
		return nr;
	if (likely(entry == MACHO_NR_SPECIAL)) {
		int flags;

		switch (nr) {
		case 0x020000c5: /* mmap */
			return macho_prepare_mmap(regs);
		case 0x0200004a: /* mprotect */
			flags = macho_vm_prot((unsigned int)regs->dx);
			if (unlikely(flags))
				return flags;
			regs->dx = (unsigned int)regs->dx;
			return __NR_mprotect;
		case 0x020000c7: /* lseek */
			/* Darwin numbers SEEK_HOLE before SEEK_DATA. */
			if (unlikely((unsigned int)regs->dx == 3))
				regs->dx = SEEK_HOLE;
			else if (unlikely((unsigned int)regs->dx == 4))
				regs->dx = SEEK_DATA;
			return __NR_lseek;
		case 0x0200018e: /* open_nocancel */
		case 0x02000005: /* open */
		case 0x020001cf: /* openat */
		case 0x020001d0: { /* openat_nocancel */
			bool at = nr == 0x020001cf || nr == 0x020001d0;

			flags = macho_open_flags(at ? regs->dx : regs->si);
			if (unlikely(flags < 0))
				return flags;
			if (at) {
				regs->di = macho_at_fd(regs->di);
				regs->dx = flags;
				return __NR_openat;
			}
			regs->si = flags;
			return __NR_open;
		}
		case 0x02000196: /* fcntl_nocancel */
		case 0x0200005c: /* fcntl */
			if ((unsigned int)regs->si == F_SETFL) {
				flags = macho_fcntl_setfl(regs->dx);
				if (unlikely(flags < 0))
					return flags;
				regs->dx = flags;
			}
			return __NR_fcntl;
		case 0x020001d6: /* fstatat64 */
			if (unlikely((u32)regs->r10 & ~(0x20U | DARWIN_AT_REALDEV |
							DARWIN_AT_FDONLY |
							DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
							DARWIN_AT_RESOLVE_BENEATH |
							DARWIN_AT_UNIQUE)))
				return -EINVAL;
			regs->r10 = (u32)regs->r10 & 0x20U ? AT_SYMLINK_NOFOLLOW : 0;
			regs->di = macho_at_fd(regs->di);
			return __NR_newfstatat;
		case 0x02000078: /* readv */
		case 0x02000079: /* writev */
		case 0x0200019b: /* readv_nocancel */
		case 0x0200019c: { /* writev_nocancel */
			s32 count = regs->dx;

			/* Both 64-bit ABIs use base/length pairs; Darwin rejects no vectors. */
			if (unlikely(count <= 0 || count > UIO_MAXIOV))
				return -EINVAL;
			regs->dx = count;
			return nr == 0x02000078 || nr == 0x0200019b ?
				__NR_readv : __NR_writev;
		}
		case DARWIN_MADVISE:
			if (!IS_ENABLED(CONFIG_ADVISE_SYSCALLS))
				return -ENOSYS;
			return (u32)regs->dx <= DARWIN_MADV_MAX ? nr : -EINVAL;
		case 0x02000191: /* recvmsg_nocancel */
		case 0x0200001b: /* recvmsg */
		case 0x02000192: /* sendmsg_nocancel */
		case 0x0200001c: { /* sendmsg */
			bool send = nr == 0x02000192 || nr == 0x0200001c;
			bool trunc = !send && (regs->dx & DARWIN_MSG_TRUNC);

			flags = macho_stream_flags(trunc ? regs->dx & ~DARWIN_MSG_TRUNC :
						   regs->dx, send);
			if (unlikely(flags < 0))
				return flags;
			if (trunc)
				flags |= MSG_TRUNC;
			regs->dx = flags;
			return send ? __NR_sendmsg : __NR_recvmsg;
		}
		case 0x0200001d: /* recvfrom */
		case 0x02000193: /* recvfrom_nocancel */
		case 0x02000085: /* sendto */
		case 0x0200019d: { /* sendto_nocancel */
			bool send = nr == 0x02000085 || nr == 0x0200019d;

			flags = macho_stream_flags(regs->r10, send);
			if (unlikely(flags < 0))
				return flags;
			regs->r10 = flags;
			return send ? __NR_sendto : __NR_recvfrom;
		}
		default:
			return macho_linux_nr_cold(regs, nr, unknown_bsd);
		}
	}
	if (entry == MACHO_NR_UNKNOWN) {
		*unknown_bsd = true;
		return -ENOSYS;
	}
	return entry == MACHO_NR_EOPNOTSUPP ? -EOPNOTSUPP : -ENOSYS;
}

static noinline long macho_process_policy(const struct pt_regs *regs, bool indirect)
{
	struct {
		u32 action, percent;
		u64 interval_seconds, deadline_ns;
	} result = {};
	void __user *output = (void __user *)(indirect ? regs->r9 : regs->r8);
	int scope = indirect ? regs->si : regs->di;
	int action = indirect ? regs->dx : regs->si;
	int policy = indirect ? regs->r10 : regs->dx;
	int subtype = indirect ? regs->r8 : regs->r10;
	pid_t target = regs->r9;

	static_assert(sizeof(result) == 24);

	if (indirect && ((u32)regs->di != DARWIN_PROCESS_POLICY_NUMBER ||
			 seccomp_mode(&current->seccomp)))
		return -ENOSYS;
	if ((scope != DARWIN_PROC_POLICY_PROCESS && scope != DARWIN_PROC_POLICY_THREAD) ||
	    action != DARWIN_PROC_POLICY_GET || policy != DARWIN_PROC_POLICY_RESOURCE ||
	    subtype != DARWIN_PROC_POLICY_CPU)
		return -ENOSYS;
	if (indirect) {
		unsigned long slot;

		/* libc syscall() uses one argument register for the BSD number. */
		if (check_add_overflow(regs->sp, sizeof(u64), &slot) ||
		    get_user(target, (pid_t __user *)slot))
			return -EFAULT;
	}
	if (target < 0 || target >= PID_MAX_LIMIT)
		return -ESRCH;
	if (target && target != task_tgid_vnr(current))
		return -ENOSYS;

	/* Both scopes read the task ledger. XNU ignores the thread ID here. */
	if (macho_cpu_monitor_active()) {
		result.action = DARWIN_PROC_POLICY_NOTIFY_EXC;
		result.percent = MACHO_CPU_MONITOR_PERCENT;
		result.interval_seconds = MACHO_CPU_MONITOR_PERIOD_NS / NSEC_PER_SEC;
	}

	return copy_to_user(output, &result, sizeof(result)) ? -EFAULT : 0;
}

static void macho_set_cpu_itimer(struct task_struct *tsk, unsigned int clock_id,
				 const struct itimerspec64 *value)
{
	u64 oval, nval, ninterval;
	struct cpu_itimer *it = &tsk->signal->it[clock_id];

	nval = timespec64_to_ns(&value->it_value);
	ninterval = timespec64_to_ns(&value->it_interval);

	spin_lock_irq(&tsk->sighand->siglock);
	oval = it->expires;
	if (oval || nval) {
		if (nval > 0)
			nval += TICK_NSEC;
		set_process_cpu_timer(tsk, clock_id, &nval, &oval);
	}
	it->expires = nval;
	it->incr = ninterval;
	spin_unlock_irq(&tsk->sighand->siglock);
}

static noinline long macho_setitimer(struct pt_regs *regs)
{
	struct {
		s64 sec;
		s32 usec;
		u32 pad;
	} in[2];
	struct itimerspec64 value;
	u32 which = (u32)regs->di;
	struct pt_regs kregs;

	static_assert(sizeof(in) == 32);

	if (which > ITIMER_PROF)
		return -EINVAL;
	if (regs->si && copy_from_user(in, (const void __user *)regs->si, sizeof(in)))
		return -EFAULT;
	/* Query old value before mutating so an unwritable oitv faults cleanly. */
	if (regs->dx) {
		kregs = *regs;
		kregs.si = regs->dx;
		x86_do_native_syscall_64(&kregs, __NR_getitimer);
		if ((long)kregs.ax < 0)
			return kregs.ax;
	}
	if (!regs->si)
		return 0;
	if (in[0].sec < 0 || in[1].sec < 0 ||
	    in[0].sec > 100000000 || in[1].sec > 100000000 ||
	    (u32)in[0].usec >= USEC_PER_SEC || (u32)in[1].usec >= USEC_PER_SEC)
		return -EINVAL;

	value.it_interval.tv_sec = in[0].sec;
	value.it_interval.tv_nsec = (long)in[0].usec * NSEC_PER_USEC;
	value.it_value.tv_sec = in[1].sec;
	value.it_value.tv_nsec = (long)in[1].usec * NSEC_PER_USEC;

	switch (which) {
	case ITIMER_REAL: {
		struct task_struct *tsk = current;
		struct hrtimer *timer;
		ktime_t expires;

again:
		spin_lock_irq(&tsk->sighand->siglock);
		timer = &tsk->signal->real_timer;
		if (hrtimer_try_to_cancel(timer) < 0) {
			spin_unlock_irq(&tsk->sighand->siglock);
			hrtimer_cancel_wait_running(timer);
			goto again;
		}
		expires = timespec64_to_ktime(value.it_value);
		if (expires != 0) {
			tsk->signal->it_real_incr =
				timespec64_to_ktime(value.it_interval);
			hrtimer_start(timer, expires, HRTIMER_MODE_REL);
		} else {
			tsk->signal->it_real_incr = 0;
		}
		spin_unlock_irq(&tsk->sighand->siglock);
		return 0;
	}
	case ITIMER_VIRTUAL:
		macho_set_cpu_itimer(current, CPUCLOCK_VIRT, &value);
		return 0;
	case ITIMER_PROF:
		macho_set_cpu_itimer(current, CPUCLOCK_PROF, &value);
		return 0;
	default:
		return -EINVAL;
	}
}

static noinline long macho_terminate_with_payload(const struct pt_regs *regs)
{
	pid_t target_pid = regs->di;
	const void __user *payload = (const void __user *)regs->r10;
	u32 payload_size = regs->r8;
	const char __user *reason_str = (const char __user *)regs->r9;
	struct pid *pid;
	int ret;

	if (target_pid <= 0)
		return -EINVAL;
	if ((payload_size && (!payload || !access_ok(payload, payload_size))) ||
	    (reason_str && !access_ok(reason_str, 1)))
		return -EFAULT;
	rcu_read_lock();
	pid = find_vpid(target_pid);
	ret = kill_pid_info(SIGKILL, SEND_SIG_NOINFO, pid);
	rcu_read_unlock();
	return ret;
}

static noinline long macho_payload_reason_syscall(const struct pt_regs *regs, bool abort_self)
{
	const void __user *payload = (const void __user *)regs->dx;
	u32 payload_size = regs->r10;
	const char __user *reason_str = (const char __user *)regs->r8;

	if ((payload_size && (!payload || !access_ok(payload, payload_size))) ||
	    (reason_str && !access_ok(reason_str, 1)))
		return -EFAULT;
	if (abort_self)
		send_sig(SIGABRT, current, 0);
	return 0;
}

static __always_inline void macho_set_syscall_cf(struct pt_regs *regs, bool set)
{
	unsigned long orig_flags = regs->flags;

	if (set)
		regs->flags |= X86_EFLAGS_CF;
	else
		regs->flags &= ~X86_EFLAGS_CF;
	if (likely(regs->r11 == orig_flags))
		regs->r11 = regs->flags;
}

static __always_inline void macho_syscall_result(struct pt_regs *regs, bool no_errno,
						bool signed_result)
{
	if ((long)regs->ax < 0 && !signed_result) {
		int error = macho_errno(regs->ax);

		if (no_errno) {
			regs->ax = -error;
			macho_set_syscall_cf(regs, false);
		} else {
			regs->ax = error;
			macho_set_syscall_cf(regs, true);
		}
	} else {
		/* These BSD calls return one scalar and zero the secondary result. */
		regs->dx = 0;
		macho_set_syscall_cf(regs, false);
	}
}

static __always_inline bool macho_dt_cancel_pending(const struct darwin_task *dt)
{
	u8 flags = READ_ONCE(dt->cancel_flags);

	return unlikely((flags & (MACHO_CANCEL_PENDING | MACHO_CANCEL_DISABLED |
				  MACHO_CANCEL_CONSUMED)) == MACHO_CANCEL_PENDING);
}

/*
 * Enter with IRQs off inside the top-level instrumentation region. Keep the
 * entry ABI fixed across exec, and return with IRQs on after one-time exit work.
 * Only the top-level entry may perform the final user-mode transition.
 */
static noinline __maybe_unused void do_macho_mach_syscall(struct pt_regs *regs, long nr,
							  struct darwin_task *dt)
{
	long darwin_nr = nr;
	int cred_error;
	bool permit;

	/* Mach uses the original trap number for entry mediation. */
	regs->orig_ax = nr;
	local_irq_enable();
	cred_error = macho_cred_refresh();
	permit = syscall_enter_from_user_mode_work(regs, &nr);
	dt->bsd_dispatch = false;
	if (permit && cred_error)
		regs->ax = macho_ipc_trap_no_resources(regs, darwin_nr);
	else if (permit && darwin_nr < 0)
		/* FRED passes the full RAX; keep rejected numbers visible at exit. */
		regs->ax = darwin_nr;
	else if (permit && nr == darwin_nr &&
		 unlikely(macho_sandbox_op_restricted(MACHO_SB_OP_SYSCALL_MACH)) &&
		 macho_sandbox_check_mach_trap((unsigned int)darwin_nr & 0x00ffffffU))
		regs->ax = -EPERM;
	else if (permit)
		regs->ax = nr == darwin_nr ? macho_ipc_trap(regs, nr) : -ENOSYS;

	dt->bsd_dispatch = false;
	/* Tracing observes the native result before Mach's kern_return_t mapping. */
	syscall_exit_to_user_mode_work(regs);
	if ((long)regs->ax < 0)
		regs->ax = DARWIN_KERN_FAILURE;
}

#define DARWIN_OPEN_SPECIAL_MASK \
	(DARWIN_O_EXEC | DARWIN_O_EXLOCK | DARWIN_O_SHLOCK | \
	 DARWIN_O_SYMLINK | DARWIN_O_NOFOLLOW_ANY | \
	 DARWIN_O_EVTONLY | DARWIN_O_RESOLVE_BENEATH | \
	 DARWIN_O_UNIQUE | DARWIN_O_CLOFORK)

struct macho_bsd_ctx {
	long darwin_nr;
	long translated_nr;
	unsigned long di;
	unsigned long si;
	unsigned long dx;
	unsigned long r8;
	unsigned long r9;
	unsigned long r10;
	int pipe_fds[2];
	bool no_errno;
	bool user_upcall;
	bool signed_result;
};

static noinline int macho_linux_entry_errno_cold(const struct pt_regs *regs,
						 long nr,
						 unsigned long darwin_di,
						 unsigned long darwin_si,
						 unsigned long darwin_dx)
{
	if (nr == __NR_getrandom)
		return (regs->si > 256 || regs->dx) ? -EINVAL : 0;
	if (nr == __NR_socket) {
		int err = macho_sandbox_check_darwin_socket_create(
			darwin_di, darwin_si, darwin_dx);

		return err ? err : macho_socket_validate(regs->di, regs->si,
							 regs->dx);
	}
	if (nr == __NR_socketpair)
		return macho_socket_validate(regs->di, regs->si, regs->dx);
	return macho_sysv_entry_errno(regs, nr, darwin_dx);
}

#ifdef CONFIG_BINFMT_MACHO
static noinline long macho_mmap_special_cold(const struct pt_regs *regs,
					     unsigned long darwin_r10)
{
	if (darwin_r10 & DARWIN_VM_JIT) {
		if ((regs->r10 & ~(unsigned long)(MAP_NORESERVE | MAP_32BIT)) !=
		    (MAP_PRIVATE | MAP_ANONYMOUS))
			return -EINVAL;
		return macho_mmap_jit(regs->di, regs->si, regs->dx);
	}
	return macho_mmap_resilient(regs->di, regs->si, regs->dx,
				    regs->r10, regs->r8, regs->r9);
}
#endif

static noinline bool macho_bsd_dispatch_cold(struct pt_regs *regs, long nr,
					     struct macho_bsd_ctx *ctx)
{
	if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_truncate) {
		regs->ax = macho_truncate((const char __user *)regs->di,
					  regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_mkdir) {
		regs->ax = macho_mkdirat(AT_FDCWD,
					 (const char __user *)regs->di,
					 regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_mkdirat) {
		regs->ax = macho_mkdirat(regs->di,
					 (const char __user *)regs->si,
					 regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_rmdir &&
		   unlikely(macho_fsevents_want(MACHO_FSE_DELETE))) {
		regs->ax = macho_unlinkat(AT_FDCWD,
					  (const char __user *)regs->di,
					  AT_REMOVEDIR, false);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_symlink) {
		regs->ax = macho_symlinkat((const char __user *)regs->di,
					   AT_FDCWD,
					   (const char __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_symlinkat) {
		regs->ax = macho_symlinkat((const char __user *)regs->di,
					   regs->si,
					   (const char __user *)regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && macho_wait4_nr(nr)) {
		regs->ax = macho_wait4(regs->di, (int __user *)regs->si, regs->dx,
				       (void __user *)regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && macho_waitid_nr(nr)) {
		regs->ax = macho_waitid(regs->di, regs->si, (void __user *)regs->dx,
				       regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PSEM_OPEN) {
		regs->ax = macho_posix_sem_open((const char __user *)regs->di, regs->si,
						regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PSEM_UNLINK) {
		regs->ax = macho_posix_sem_unlink((const char __user *)regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PSEM_CLOSE) {
		regs->ax = macho_posix_sem_close(regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PSEM_POST) {
		regs->ax = macho_posix_sem_post(regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_PSEM_WAIT || nr == DARWIN_PSEM_TRYWAIT ||
		    nr == DARWIN_PSEM_WAIT_NOCANCEL)) {
		regs->ax = macho_posix_sem_wait(regs->di, nr == DARWIN_PSEM_TRYWAIT,
						nr == DARWIN_PSEM_WAIT);
	} else if (nr == __NR_setuid) {
		regs->ax = macho_setuid(regs->di);
	} else if (nr == __NR_setgid) {
		regs->ax = macho_setgid(regs->di);
	} else if (nr == __NR_setreuid) {
		regs->ax = macho_setreuid(regs->di, regs->si);
	} else if (nr == __NR_setregid) {
		regs->ax = macho_setregid(regs->di, regs->si);
	} else if (nr == __NR_setresuid || nr == __NR_setresgid) {
		/* Only the effective ID may change through these Darwin calls. */
		if ((u32)regs->di != (u32)-1 || (u32)regs->dx != (u32)-1 ||
		    (u32)regs->si != (u32)ctx->di)
			regs->ax = -EPERM;
		else
			regs->ax = macho_set_effective_id(regs->si, nr == __NR_setresgid);
	} else if (nr == __NR_setgroups) {
		regs->ax = macho_setgroups(regs->di,
					 (const gid_t __user *)regs->si);
	} else if (nr == __NR_getgroups) {
		regs->ax = macho_getgroups(regs->di, (gid_t __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SIGACTION) {
		regs->ax = macho_sigaction(regs->di, (const void __user *)regs->si,
					   (void __user *)regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SIGRETURN) {
		bool altstack_only = false;
		int err = macho_return_from_signal(regs, &altstack_only);

		if (err || altstack_only)
			regs->ax = err;
		else
			ctx->user_upcall = true;
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_SIGPROCMASK || nr == DARWIN_PTHREAD_SIGMASK)) {
		regs->ax = macho_sigprocmask(regs->di, (const u32 __user *)regs->si,
					     (u32 __user *)regs->dx,
					     nr == DARWIN_PTHREAD_SIGMASK);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SIGPENDING) {
		regs->ax = macho_sigpending((u32 __user *)regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_SIGWAIT || nr == DARWIN_SIGWAIT_NOCANCEL)) {
		regs->ax = macho_sigwait((const u32 __user *)regs->di,
					 (int __user *)regs->si,
					 nr == DARWIN_SIGWAIT);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && macho_sigsuspend_nr(nr)) {
		regs->ax = macho_sigsuspend(regs->di);
	} else if (nr == __NR_kill && (pid_t)regs->di <= 0) {
		regs->ax = macho_kill_group((pid_t)regs->di, regs->si, (int)regs->dx);
	} else if (nr == DARWIN_BSDTHREAD_CREATE) {
		regs->ax = macho_bsdthread_create(regs->di, regs->si, regs->dx,
					  regs->r10, regs->r8);
	} else if (nr == DARWIN_BSDTHREAD_TERMINATE) {
		regs->ax = macho_bsdthread_terminate(regs->di, regs->si,
					     regs->dx, regs->r10);
	} else if (nr == DARWIN_DISABLE_THREADSIGNAL) {
		sigset_t mask;

#ifdef CONFIG_BINFMT_MACHO
		(void)macho_pthread_canceled(2);
#endif
		sigfillset(&mask);
		sigdelsetmask(&mask, sigmask(SIGKILL) | sigmask(SIGSTOP));
		set_current_blocked(&mask);
		regs->ax = 0;
	} else if (nr == DARWIN_WORKQ_OPEN) {
		regs->ax = macho_workq_open();
	} else if (nr == DARWIN_SHARED_REGION_CHECK) {
		regs->ax = macho_shared_region_check((u64 __user *)regs->di);
	} else if (nr == DARWIN_SHARED_REGION_MAP) {
		regs->ax = macho_shared_region_map(regs->di, (const void __user *)regs->si,
						  regs->dx, (const void __user *)regs->r10);
	} else if (nr == DARWIN_KQUEUE) {
		regs->ax = macho_kqueue_create();
	} else if (nr == DARWIN_PTRACE) {
		regs->ax = macho_ptrace(regs->di, regs->si, regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_REVOKE) {
		regs->ax = macho_revoke((const char __user *)regs->di);
	} else if (nr == DARWIN_IDENTITYSVC) {
		regs->ax = macho_identitysvc(regs->di, regs->si);
	} else if (nr == DARWIN_AUDITON) {
		regs->ax = macho_auditon(regs->di, (void __user *)regs->si,
					 regs->dx);
	} else if (nr == DARWIN_GETAUDIT_ADDR) {
		regs->ax = macho_getaudit_addr((void __user *)regs->di, regs->si);
	} else if (nr == DARWIN_SETAUDIT_ADDR) {
		regs->ax = macho_setaudit_addr((void __user *)regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_AUDIT_SESSION_SELF) {
		regs->ax = macho_audit_session_self();
	} else if (nr == DARWIN_AUDIT_SESSION_JOIN) {
		regs->ax = macho_audit_session_join(regs->di);
	} else if (nr == DARWIN_AUDIT_SESSION_PORT) {
		regs->ax = macho_audit_session_port(regs->di, (u32 __user *)regs->si);
	} else if (nr == DARWIN_KQUEUE_WORKLOOP_CTL) {
		regs->ax = macho_kqueue_workloop_ctl(regs->di,
			(const void __user *)regs->dx, regs->r10);
	} else if (nr == DARWIN_BSDTHREAD_REGISTER) {
		regs->ax = macho_bsdthread_register(regs->di, regs->si, regs->dx,
					    (void __user *)regs->r10, regs->r8);
	} else if (nr == DARWIN_BSDTHREAD_CTL) {
		regs->ax = macho_bsdthread_ctl(regs->di, regs->si, regs->dx, regs->r10);
#ifdef CONFIG_BINFMT_MACHO
	} else if (nr == DARWIN_PTHREAD_KILL) {
		regs->ax = macho_pthread_kill(regs->di, (int)regs->si);
	} else if (nr == DARWIN_PTHREAD_MARKCANCEL) {
		regs->ax = macho_pthread_markcancel(regs->di);
	} else if (nr == DARWIN_PTHREAD_CANCELED) {
		regs->ax = macho_pthread_canceled(regs->di);
	} else if (nr == DARWIN_PTHREAD_CHDIR) {
		regs->ax = macho_pthread_chdir((const char __user *)regs->di);
	} else if (nr == DARWIN_PTHREAD_FCHDIR) {
		regs->ax = macho_pthread_fchdir((int)regs->di);
#endif
	} else if (nr == DARWIN_SENDFILE) {
		regs->ax = macho_sendfile((int)regs->di, (int)regs->si,
					  (loff_t)regs->dx,
					  (loff_t __user *)regs->r10,
					  (const void __user *)regs->r8,
					  (int)regs->r9);
	} else if (nr == DARWIN_SEMWAIT || nr == DARWIN_SEMWAIT_NOCANCEL) {
		regs->ax = macho_semwait_nocancel(regs->di, regs->si, regs->dx,
					  regs->r10, regs->r8, regs->r9);
	} else if (nr == DARWIN_KDEBUG_TRACE_STRING) {
		regs->ax = (!regs->dx && !regs->si) ? -EINVAL : 0;
	} else if (nr == DARWIN_WORK_INTERVAL_CTL) {
		regs->ax = macho_work_interval_ctl(regs->di, regs->si,
					     (void __user *)regs->dx, regs->r10);
	} else if (nr == DARWIN_MEMORYSTATUS) {
		regs->ax = macho_memorystatus(regs->di, regs->si,
					     (void __user *)regs->r10, regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SYSTEM_OVERRIDE) {
		regs->ax = macho_system_override(regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_RECORD_SYSTEM_EVENT) {
		regs->ax = macho_record_system_event(regs->di, regs->si,
						   (const char __user *)regs->dx,
						   (const char __user *)regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_MAC_SET_FD) {
		regs->ax = macho_mac_set_fd(regs->di, (const void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_MAC_SYSCALL) {
		regs->ax = macho_mac_syscall((const char __user *)regs->di, regs->si,
					     (const void __user *)regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_CSRCTL) {
		regs->ax = macho_csrctl(regs->di, (u32 __user *)regs->si, regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_IOPOLICYSYS) {
		regs->ax = macho_iopolicysys(regs->di, (void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_PROCESS_POLICY || nr == DARWIN_INDIRECT_SYSCALL)) {
		regs->ax = macho_process_policy(regs, nr == DARWIN_INDIRECT_SYSCALL);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PROC_INFO) {
		if ((int)regs->di == DARWIN_PROC_INFO_CALL_LISTPIDS) {
			regs->ax = macho_proc_listpids((u32)regs->si, (u32)regs->dx,
						      (void __user *)regs->r8, (u32)regs->r9);
		} else if (macho_proc_signal_call(regs->di)) {
			regs->ax = macho_proc_signal(regs->di, regs->si, regs->dx,
						     (void __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_KERNMSGBUF) {
			regs->ax = macho_proc_kernmsgbuf((char __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_SETCONTROL) {
			regs->ax = macho_proc_setcontrol(regs->si, regs->dx,
					(const char __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_PIDRUSAGE) {
			regs->ax = macho_proc_pidrusage(regs->si, regs->dx,
						(void __user *)regs->r8);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_DIRTYCONTROL) {
			regs->ax = macho_proc_dirtycontrol(regs->si, regs->dx,
							  regs->r10);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_PIDFDINFO) {
			void __user *buf = (void __user *)regs->r8;

			regs->ax = macho_proc_pidfdinfo(regs->si, regs->dx,
							regs->r10, buf, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO) {
			void __user *buf = (void __user *)regs->r8;
			u32 name = regs->r10;

			regs->ax = macho_proc_pidfileportinfo(regs->si, regs->dx,
							      name, buf, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_SET_DYLD_IMAGES) {
			regs->ax = macho_proc_set_dyld_images(regs->si, regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_PIDORIGINATORINFO) {
			regs->ax = macho_proc_pidoriginatorinfo(regs->si, regs->dx,
					(void __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_LISTCOALITIONS) {
			regs->ax = macho_proc_listcoalitions(regs->si, regs->dx,
					(void __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_CANUSEFGHW) {
			regs->ax = macho_proc_canusefghw(regs->si,
					(void __user *)regs->r8, regs->r9);
		} else if ((int)regs->di == DARWIN_PROC_INFO_CALL_PIDINFO) {
			void __user *buf = (void __user *)regs->r8;

			regs->ax = macho_proc_pidinfo(regs->si, regs->dx, regs->r10,
						      buf, regs->r9);
		} else {
			regs->ax = -EINVAL;
		}
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   nr == DARWIN_PROC_INFO_EXTENDED_ID) {
		int callnum = (int)regs->di;

		if (callnum == DARWIN_PROC_INFO_CALL_KERNMSGBUF ||
		    callnum == DARWIN_PROC_INFO_CALL_SETCONTROL ||
		    callnum == DARWIN_PROC_INFO_CALL_PIDFDINFO ||
		    callnum == DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO) {
			unsigned long buf_slot, size_slot;
			u64 buf_addr = 0, buf_size = 0;
			u32 pflags = (u32)regs->r10;

			if ((pflags & 0x3U) == 0x3U) {
				regs->ax = -EINVAL;
			} else if (check_add_overflow(regs->sp, sizeof(u64), &buf_slot) ||
				   check_add_overflow(regs->sp, 2 * sizeof(u64), &size_slot) ||
				   get_user(buf_addr, (const u64 __user *)buf_slot) ||
				   get_user(buf_size, (const u64 __user *)size_slot)) {
				regs->ax = -EFAULT;
			} else if (callnum == DARWIN_PROC_INFO_CALL_KERNMSGBUF) {
				regs->ax = macho_proc_kernmsgbuf(
					u64_to_user_ptr(buf_addr), (u32)buf_size);
			} else if (callnum == DARWIN_PROC_INFO_CALL_SETCONTROL) {
				regs->ax = macho_proc_setcontrol(
					regs->si, regs->dx,
					u64_to_user_ptr(buf_addr), (u32)buf_size);
			} else if (callnum == DARWIN_PROC_INFO_CALL_PIDFDINFO) {
				regs->ax = macho_proc_pidfdinfo(
					regs->si, regs->dx, regs->r9,
					u64_to_user_ptr(buf_addr), (u32)buf_size);
			} else {
				regs->ax = macho_proc_pidfileportinfo(
					regs->si, regs->dx, (u32)regs->r9,
					u64_to_user_ptr(buf_addr), (u32)buf_size);
			}
		} else {
			regs->ax = macho_proc_info_extended_id(regs->di, regs->si,
							       regs->dx, regs->r10,
							       regs->r8, regs->r9, regs);
		}
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PROC_RLIMIT_CONTROL) {
		regs->ax = macho_proc_rlimit_control(regs->di, regs->si);
	} else if (nr == DARWIN_COALITION) {
		regs->ax = macho_coalition_ctl(regs->di, (u64 __user *)regs->si,
					       regs->dx);
	} else if (nr == DARWIN_COALITION_INFO) {
		regs->ax = macho_coalition_info(regs->di,
			(const u64 __user *)regs->si, (const void __user *)regs->dx,
			(const u64 __user *)regs->r10);
	} else if (nr == DARWIN_COALITION_LEDGER) {
		regs->ax = macho_coalition_ledger(regs->di,
			(const u64 __user *)regs->si, (const void __user *)regs->dx,
			(const u64 __user *)regs->r10);
	} else if (nr == DARWIN_PERSONA) {
		regs->ax = macho_persona(regs->di, regs->si,
			(void __user *)regs->dx, (u32 __user *)regs->r10,
			(size_t __user *)regs->r8, (char __user *)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_LEDGER) {
		regs->ax = macho_ledger(regs->di, regs->si, regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_CSOPS || nr == DARWIN_CSOPS_AUDITTOKEN)) {
		if (nr == DARWIN_CSOPS_AUDITTOKEN && !regs->r8)
			regs->ax = -EINVAL;
		else
			regs->ax = macho_csops(regs->di, regs->si,
					(void __user *)regs->dx, regs->r10,
					nr == DARWIN_CSOPS_AUDITTOKEN ?
					(const u32 __user *)regs->r8 : NULL);
	} else if (nr == DARWIN_GETLOGIN) {
		regs->ax = macho_getlogin((void __user *)regs->di, regs->si);
	} else if (nr == DARWIN_SETLOGIN) {
		regs->ax = macho_setlogin((const char __user *)regs->di);
	} else if (nr == DARWIN_GETHOSTUUID) {
		regs->ax = macho_gethostuuid((u8 __user *)regs->di,
					(const void __user *)regs->si);
#ifdef CONFIG_BINFMT_MACHO
	} else if (nr == DARWIN_MSYNC || nr == DARWIN_MSYNC_NOCANCEL) {
		regs->ax = nr == DARWIN_MSYNC && macho_pthread_cancel_pending() ?
			-EINTR : macho_msync(regs->di, regs->si, (int)regs->dx);
#endif
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_MINHERIT) {
		regs->ax = macho_minherit(regs->di, regs->si, (int)regs->dx);
	} else if (nr == DARWIN_SETTID) {
		regs->ax = macho_settid(regs->di, regs->si);
	} else if (nr == DARWIN_GETTID) {
		regs->ax = macho_gettid((uid_t __user *)regs->di,
					(gid_t __user *)regs->si);
	} else if (nr == DARWIN_SETTID_WITH_PID) {
		regs->ax = macho_settid_with_pid(regs->di, regs->si);
	} else if (nr == DARWIN_ISSETUGID) {
		regs->ax = READ_ONCE(darwin_proc_ro(current->signal)->sugid);
	} else if (nr == DARWIN_SYSCTL) {
		regs->ax = macho_sysctl((const int __user *)regs->di,
				       regs->si, (void __user *)regs->dx,
				       (size_t __user *)regs->r10,
				       (const void __user *)regs->r8,
				       regs->r9);
	} else if (nr == DARWIN_SYSCTLBYNAME) {
		regs->ax = macho_sysctlbyname((const char __user *)regs->di,
					     regs->si, (void __user *)regs->dx,
					     (size_t __user *)regs->r10,
					     (const void __user *)regs->r8, regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_rename) {
		regs->ax = macho_renameatx(AT_FDCWD,
					   (const char __user *)regs->di,
					   AT_FDCWD,
					   (const char __user *)regs->si, 0);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_RENAMEAT || nr == DARWIN_RENAMEATX_NP)) {
		u32 flags = nr == DARWIN_RENAMEATX_NP ? regs->r8 : 0;

		regs->ax = macho_renameatx(macho_at_fd(regs->di),
					   (const char __user *)regs->si,
					   macho_at_fd(regs->dx),
					   (const char __user *)regs->r10, flags);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FSGETPATH) {
		regs->ax = macho_fsgetpath((char __user *)regs->di, regs->si,
					   (const u32 __user *)regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FSGETPATH_EXT) {
		regs->ax = macho_fsgetpath_ext((char __user *)regs->di, regs->si,
					       (const u32 __user *)regs->dx,
					       regs->r10, regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GETFSSTAT64) {
		regs->ax = macho_getfsstat64((void __user *)regs->di, regs->si, regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GETFSSTAT) {
		regs->ax = macho_getfsstat_legacy((void __user *)regs->di, regs->si, regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_STATFS || nr == DARWIN_FSTATFS)) {
		regs->ax = macho_statfs_legacy(regs->di, (void __user *)regs->si,
					       nr == DARWIN_FSTATFS);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_STAT || nr == DARWIN_FSTAT || nr == DARWIN_LSTAT)) {
		regs->ax = macho_stat_legacy(AT_FDCWD, regs->di, (void __user *)regs->si,
					     nr == DARWIN_FSTAT, nr == DARWIN_STAT, false,
					     false);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FSTATAT) {
		u32 fflags = (u32)regs->r10;

		if (fflags & ~(0x20U | DARWIN_AT_REALDEV | DARWIN_AT_FDONLY |
			       DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
			       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))
			regs->ax = -EINVAL;
		else if (fflags & DARWIN_AT_FDONLY)
			regs->ax = macho_stat_legacy(AT_FDCWD, ctx->di,
				(void __user *)regs->dx, true, false, false,
				fflags & DARWIN_AT_REALDEV);
		else
			regs->ax = macho_stat_legacy_at(macho_at_fd(regs->di), regs->si,
				(void __user *)regs->dx, false,
				!(fflags & 0x20U),
				fflags & DARWIN_AT_SYMLINK_NOFOLLOW_ANY,
				fflags & DARWIN_AT_REALDEV,
				fflags & DARWIN_AT_RESOLVE_BENEATH,
				fflags & DARWIN_AT_UNIQUE);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_PATHCONF) {
		regs->ax = macho_pathconf((const char __user *)regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FPATHCONF) {
		regs->ax = macho_fpathconf(regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FREADLINK) {
		regs->ax = macho_freadlink(regs->di, (char __user *)regs->si, regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_CLONEFILEAT) {
		regs->ax = macho_clonefileat(macho_at_fd(regs->di),
					     (const char __user *)regs->si,
					     macho_at_fd(regs->dx),
					     (const char __user *)regs->r10,
					     regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FCLONEFILEAT) {
		regs->ax = macho_fclonefileat(regs->di, macho_at_fd(regs->si),
					      (const char __user *)regs->dx,
					      regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_EXCHANGEDATA) {
		regs->ax = macho_exchangedata((const char __user *)regs->di,
					      (const char __user *)regs->si,
					      regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_COPYFILE) {
		regs->ax = macho_copyfile((const char __user *)regs->di,
					  (const char __user *)regs->si,
					  regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_OPENBYID_NP) {
		regs->ax = macho_openbyid_np((const u32 __user *)regs->di,
					     (const u64 __user *)regs->si,
					     (int)regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_PREADV || nr == DARWIN_PREADV_NOCANCEL)) {
		regs->ax = (nr == DARWIN_PREADV && macho_pthread_cancel_pending()) ?
			-EINTR : macho_preadv(regs->di,
					      (const struct iovec __user *)regs->si,
					      regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_PWRITEV || nr == DARWIN_PWRITEV_NOCANCEL)) {
		regs->ax = (nr == DARWIN_PWRITEV && macho_pthread_cancel_pending()) ?
			-EINTR : macho_pwritev(regs->di,
					       (const struct iovec __user *)regs->si,
					       regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GETDTABLESIZE) {
		regs->ax = macho_getdtablesize();
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SIGALTSTACK) {
		regs->ax = macho_sigaltstack((const void __user *)regs->di,
					     (void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SETITIMER) {
		regs->ax = macho_setitimer(regs);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SEARCHFS) {
		regs->ax = macho_searchfs((const char __user *)regs->di,
					  (const void __user *)regs->si,
					  (u64 __user *)regs->dx, regs->r8,
					  (void __user *)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FSCTL) {
		regs->ax = macho_fsctl((const char __user *)regs->di, regs->si,
				      (void __user *)regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FFSCTL) {
		regs->ax = macho_ffsctl(regs->di, regs->si,
				       (void __user *)regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_MOUNT) {
		regs->ax = macho_mount((const char __user *)regs->di,
				       (const char __user *)regs->si, regs->dx,
				       (const void __user *)regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_MAC_MOUNT) {
		regs->ax = macho_mac_mount((const char __user *)regs->di,
					   (const char __user *)regs->si, regs->dx,
					   (const void __user *)regs->r10,
					   (const void __user *)regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FMOUNT) {
		regs->ax = macho_fmount((const char __user *)regs->di,
					regs->si, regs->dx,
					(const void __user *)regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_UNMOUNT) {
		regs->ax = macho_unmount((const char __user *)regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FUNMOUNT) {
		regs->ax = macho_funmount(regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   nr == DARWIN_FILEPORT_MAKEPORT) {
		regs->ax = macho_fileport_makeport(regs->di,
						   (u32 __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   nr == DARWIN_FILEPORT_MAKEFD) {
		regs->ax = macho_fileport_makefd(regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_GUARDED_OPEN || nr == DARWIN_GUARDED_OPEN_DPROTECTED)) {
		regs->ax = macho_guarded_open_regs(regs, nr == DARWIN_GUARDED_OPEN_DPROTECTED);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GUARDED_CLOSE) {
		regs->ax = macho_guarded_close(regs->di, (const u64 __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GUARDED_KQUEUE) {
		regs->ax = macho_guarded_kqueue_create((const u64 __user *)regs->di,
						       regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_CHANGE_FDGUARD_NP) {
		regs->ax = macho_change_fdguard(regs->di,
						(const u64 __user *)regs->si,
						regs->dx,
						(const u64 __user *)regs->r10,
						regs->r8,
						(int __user *)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GUARDED_WRITE) {
		regs->ax = macho_guarded_write(regs->di,
				       (const u64 __user *)regs->si,
				       (const char __user *)regs->dx,
				       regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GUARDED_PWRITE) {
		regs->ax = macho_guarded_pwrite(regs->di,
					(const u64 __user *)regs->si,
					(char __user *)regs->dx,
					regs->r10, regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GUARDED_WRITEV) {
		regs->ax = macho_guarded_writev(regs->di,
					(const u64 __user *)regs->si,
					(const struct iovec __user *)regs->dx,
					regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_CHFLAGS) {
		regs->ax = macho_chflagsat(AT_FDCWD, (const char __user *)regs->di,
					 regs->si, false);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FCHFLAGS) {
		regs->ax = macho_fchflags(regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_GETATTRLISTAT) {
		regs->ax = macho_getattrlistat(macho_at_fd(regs->di),
					       (const char __user *)regs->si,
					       (const void __user *)regs->dx,
					       (void __user *)regs->r10,
					       regs->r8, (u32)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_GETXATTR || nr == DARWIN_FGETXATTR)) {
		regs->ax = macho_getxattr(regs->di, (const char __user *)regs->si,
					 (void __user *)regs->dx, regs->r10,
					 regs->r8, regs->r9, nr == DARWIN_FGETXATTR);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_LISTXATTR || nr == DARWIN_FLISTXATTR)) {
		regs->ax = macho_listxattr(regs->di, (char __user *)regs->si,
					  regs->dx, regs->r10, nr == DARWIN_FLISTXATTR);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SETATTRLIST) {
		regs->ax = macho_setattrlistat(AT_FDCWD, (const char __user *)regs->di,
			(const void __user *)regs->si, (const void __user *)regs->dx,
			regs->r10, regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SETATTRLISTAT) {
		regs->ax = macho_setattrlistat(macho_at_fd(regs->di),
			(const char __user *)regs->si, (const void __user *)regs->dx,
			(const void __user *)regs->r10, regs->r8, (u32)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FSETATTRLIST) {
		regs->ax = macho_fsetattrlist(regs->di, (const void __user *)regs->si,
					      (const void __user *)regs->dx,
					      regs->r10, regs->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_FACCESSAT) {
		regs->ax = macho_faccessat(macho_at_fd(regs->di),
			(const char __user *)regs->si, regs->dx, regs->r10);
	} else if (nr == DARWIN_IOCTL) {
		long cmd = macho_ioctl_cmd(ctx->si);
		unsigned long expected = cmd < 0 ? ctx->si : cmd;

		regs->ax = -EPERM;
		if (regs->si == expected)
			regs->ax = macho_ioctl(regs->di, cmd,
					       (cmd == TIOCSCTTY || cmd == TIOCNOTTY) ?
					       0 : regs->dx,
					       ctx->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_getrusage) {
		regs->ax = macho_getrusage(regs->di, (void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_getrlimit) {
		regs->ax = macho_getrlimit(regs->di, (void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SETRLIMIT) {
		int rlim_res = macho_rlimit_resource(regs->di);

		regs->ax = rlim_res >= 0 ?
			macho_setrlimit(regs->di, rlim_res,
					(const void __user *)regs->si) : -EINVAL;
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_SETTIMEOFDAY) {
		regs->ax = macho_settimeofday((const void __user *)regs->di,
					      (const struct timezone __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_ADJTIME) {
		regs->ax = macho_adjtime((const void __user *)regs->di,
					 (void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == DARWIN_NTP_ADJTIME) {
		regs->ax = macho_ntp_adjtime((void __user *)regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_mincore) {
		regs->ax = macho_mincore(regs->di, regs->si,
					 (unsigned char __user *)regs->dx);
	} else if (nr == __NR_setpriority) {
		regs->ax = macho_setpriority(regs->di, regs->si, regs->dx);
	} else if (nr == __NR_getpriority) {
		int value;

		regs->ax = macho_getpriority(regs->di, regs->si, &value);
		if (!regs->ax) {
			regs->ax = value;
			ctx->signed_result = true;
		}
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   nr == DARWIN_TERMINATE_WITH_PAYLOAD) {
		regs->ax = macho_terminate_with_payload(regs);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_ABORT_WITH_PAYLOAD ||
		    nr == DARWIN_OS_FAULT_WITH_PAYLOAD)) {
		regs->ax = macho_payload_reason_syscall(regs,
				nr == DARWIN_ABORT_WITH_PAYLOAD);
	} else if (nr == DARWIN_SOCKET) {
		regs->ax = macho_special_socket(regs->di, regs->si, regs->dx);
	} else if (nr == DARWIN_CONNECTX) {
		regs->ax = macho_connectx(regs);
	} else if (nr == DARWIN_DISCONNECTX) {
		regs->ax = macho_disconnectx(regs->di, regs->si, regs->dx);
	} else if (nr == DARWIN_SOCKET_DELEGATE) {
		regs->ax = macho_socket_delegate(regs->di, regs->si,
						 regs->dx, regs->r10);
	} else if (nr == DARWIN_PID_SHUTDOWN_SOCKETS) {
		regs->ax = macho_pid_shutdown_sockets(regs->di, regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_TASK_INSPECT_FOR_PID ||
		    nr == DARWIN_TASK_READ_FOR_PID)) {
		regs->ax = macho_task_right_for_pid(regs->di,
				(pid_t)regs->si,
				(u32 __user *)regs->dx,
				nr == DARWIN_TASK_READ_FOR_PID);
	} else if (nr == DARWIN_RECVMSG_X || nr == DARWIN_SENDMSG_X) {
		bool send_x = nr == DARWIN_SENDMSG_X;
		bool trunc_x = !send_x && (regs->r10 & DARWIN_MSG_TRUNC);
		int xflags = macho_stream_flags(trunc_x ?
				regs->r10 & ~DARWIN_MSG_TRUNC : regs->r10,
				send_x);

		if (xflags < 0)
			regs->ax = xflags;
		else
			regs->ax = macho_socket_msg_x(regs->di,
				(void __user *)regs->si, regs->dx,
				xflags | (trunc_x ? MSG_TRUNC : 0), send_x);
	} else if (nr == DARWIN_NECP_OPEN) {
		regs->ax = macho_necp_open(regs->di);
	} else if (nr == DARWIN_NECP_CLIENT_ACTION) {
		regs->ax = macho_necp_client_action(regs->di, regs->si,
				(u8 __user *)regs->dx, regs->r10,
				(u8 __user *)regs->r8, regs->r9);
	} else if (nr == DARWIN_NECP_MATCH_POLICY) {
		regs->ax = macho_necp_match_policy((const u8 __user *)regs->di,
				regs->si, (void __user *)regs->dx);
	} else if (nr == DARWIN_NECP_SESSION_OPEN) {
		regs->ax = macho_necp_session_open(regs->di);
	} else if (nr == DARWIN_NECP_SESSION_ACTION) {
		regs->ax = macho_necp_session_action(regs->di, regs->si,
				(const u8 __user *)regs->dx, regs->r10,
				(u8 __user *)regs->r8, regs->r9);
	} else if (nr == DARWIN_NETAGENT_TRIGGER) {
		regs->ax = macho_netagent_trigger((const u8 __user *)regs->di,
						  regs->si);
	} else if (nr == DARWIN_NET_QOS_GUIDELINE) {
		regs->ax = macho_net_qos_guideline((void __user *)regs->di,
						   regs->si);
	} else if (nr == __NR_execve && ctx->darwin_nr == DARWIN_POSIX_SPAWN) {
		if (!ctx->dx != !regs->r10)
			regs->ax = -EINVAL;
		else
			regs->ax = macho_spawn((pid_t __user *)ctx->di,
				(const char __user *)regs->di,
				(const void __user *)regs->r10,
				(const char __user *const __user *)regs->si,
				(const char __user *const __user *)regs->dx);
	} else if (nr == __NR_pipe) {
		/* Darwin has no userspace descriptor array at this entry. */
		regs->ax = regs->di ? -EINVAL : do_pipe_flags(ctx->pipe_fds, 0);
	} else if (nr == __NR_connect) {
		regs->ax = macho_connect(regs->di, (const void __user *)regs->si,
					 regs->dx);
	} else if (nr == __NR_accept) {
		regs->ax = macho_accept(regs->di, (void __user *)regs->si,
					(u32 __user *)regs->dx);
	} else if (nr == __NR_getsockopt || nr == __NR_setsockopt) {
		regs->ax = macho_custom_sockopt(regs->di, regs->si, regs->dx,
				(void __user *)regs->r10, regs->r8,
				nr == __NR_setsockopt);
	} else if (nr == __NR_getsockname || nr == __NR_getpeername) {
		regs->ax = macho_getname(regs->di, (void __user *)regs->si,
					 (u32 __user *)regs->dx, nr == __NR_getpeername);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_linkat &&
		   ctx->darwin_nr == DARWIN_LINKAT &&
		   (ctx->r8 & (DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
			       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))) {
		regs->ax = (regs->r8 & ~AT_SYMLINK_FOLLOW) ? -EINVAL :
			macho_linkat_special(regs->di, (const char __user *)regs->si,
					     regs->dx, (const char __user *)regs->r10,
					     regs->r8, (u32)ctx->r8);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_unlinkat &&
		   ((ctx->dx & DARWIN_AT_SYMLINK_NOFOLLOW_ANY) ||
		    unlikely(macho_fsevents_want(MACHO_FSE_DELETE)))) {
		regs->ax = macho_unlinkat(regs->di,
				(const char __user *)regs->si, regs->dx,
				(ctx->dx & DARWIN_AT_SYMLINK_NOFOLLOW_ANY) != 0);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_fchmodat2 &&
		   (ctx->r10 & (DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
				DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))) {
		regs->ax = macho_fchmodat_special(regs->di,
				(const char __user *)regs->si, regs->dx,
				(u32)ctx->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_fchownat &&
		   (ctx->r8 & (DARWIN_AT_SYMLINK_NOFOLLOW_ANY |
			       DARWIN_AT_RESOLVE_BENEATH | DARWIN_AT_UNIQUE))) {
		regs->ax = macho_fchownat_special(regs->di,
				(const char __user *)regs->si,
				(uid_t)regs->dx, (gid_t)regs->r10,
				(u32)ctx->r8);
	} else if (nr == __NR_flock) {
		switch ((u32)regs->si & ~LOCK_NB) {
		case LOCK_SH:
		case LOCK_EX:
		case LOCK_UN:
			x86_do_native_syscall_64(regs, nr);
			break;
		default:
			regs->ax = -EINVAL;
			break;
		}
	} else if (nr == __NR_unlink && ctx->darwin_nr == DARWIN_SHM_UNLINK) {
		regs->ax = macho_shm_unlink((const char __user *)regs->di);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_unlink &&
		   unlikely(macho_fsevents_want(MACHO_FSE_DELETE))) {
		regs->ax = macho_unlinkat(AT_FDCWD,
					  (const char __user *)regs->di,
					  0, false);
	} else if (nr == __NR_openat && ctx->darwin_nr == DARWIN_SHM_OPEN) {
		regs->ax = -EINVAL;
		if (regs->di == AT_FDCWD && regs->r10 <= 0777 &&
		    regs->dx == macho_shm_flags(ctx->si))
			regs->ax = macho_shm_open((const char __user *)regs->si,
						 regs->dx, regs->r10);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == __NR_open || nr == __NR_openat) &&
		   ((nr == __NR_open ? ctx->si : ctx->dx) &
		    DARWIN_OPEN_SPECIAL_MASK)) {
		bool at = nr == __NR_openat;
		u32 original = at ? ctx->dx : ctx->si;
		int flags = at ? regs->dx : regs->si;
		unsigned int cmd = 0;

		if (original & (DARWIN_O_EXLOCK | DARWIN_O_SHLOCK)) {
			cmd = original & DARWIN_O_EXLOCK ? LOCK_EX : LOCK_SH;
			if (flags & O_NONBLOCK)
				cmd |= LOCK_NB;
		}
		regs->ax = flags == macho_open_flags(original) ?
			macho_open_special(at ? (int)regs->di : AT_FDCWD,
				(const char __user *)(at ? regs->si : regs->di),
				flags, at ? regs->r10 : regs->dx, cmd,
				(original & DARWIN_O_SYMLINK) &&
				!(original & DARWIN_O_NOFOLLOW),
				original & DARWIN_O_NOFOLLOW_ANY,
				original & DARWIN_O_EVTONLY,
				original & DARWIN_O_RESOLVE_BENEATH,
				original & DARWIN_O_UNIQUE,
				original & DARWIN_O_CLOFORK) : -EINVAL;
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_utimes) {
		regs->ax = macho_utimes((const char __user *)regs->di,
				      (const void __user *)regs->si);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && nr == __NR_utimensat) {
		regs->ax = regs->si || regs->r10 ? -EINVAL :
			macho_futimes(regs->di, (const void __user *)regs->dx);
	} else if (nr == __NR_bind) {
		regs->ax = macho_bind(regs->di, (const void __user *)regs->si,
				      regs->dx);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_PSELECT || nr == DARWIN_PSELECT_NOCANCEL)) {
		regs->ax = (nr == DARWIN_PSELECT && macho_pthread_cancel_pending()) ?
			-EINTR :
			macho_pselect(regs->di, (void __user *)regs->si,
				      (void __user *)regs->dx,
				      (void __user *)regs->r10,
				      (const void __user *)regs->r8,
				      (const u32 __user *)regs->r9);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == __NR_statfs || nr == __NR_fstatfs)) {
		regs->ax = macho_statfs64(regs->di, (void __user *)regs->si,
					 nr == __NR_fstatfs);
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
		   (nr == DARWIN_CHMOD_EXTENDED || nr == DARWIN_FCHMOD_EXTENDED)) {
		regs->ax = macho_chmod_extended(regs->di, regs->si, regs->dx,
						regs->r10, (const void __user *)regs->r8,
						nr == DARWIN_FCHMOD_EXTENDED);
	} else if (nr == DARWIN_STAT64_EXTENDED ||
		   nr == DARWIN_LSTAT64_EXTENDED || nr == DARWIN_FSTAT64_EXTENDED) {
		regs->ax = macho_stat64_extended(regs->di, (void __user *)regs->si,
			(void __user *)regs->dx, (u64 __user *)regs->r10,
			nr == DARWIN_FSTAT64_EXTENDED, nr == DARWIN_STAT64_EXTENDED);
	} else if (nr == __NR_mknod || nr == __NR_mknodat) {
		umode_t mode = nr == __NR_mknod ? regs->si : regs->dx;
		umode_t original = nr == __NR_mknod ? ctx->si : ctx->dx;

		if (ctx->darwin_nr == DARWIN_MKFIFO || ctx->darwin_nr == DARWIN_MKFIFOAT)
			original = S_IFIFO;
		if ((mode ^ original) & S_IFMT)
			regs->ax = -EINVAL;
		else if (IS_ENABLED(CONFIG_BINFMT_MACHO))
			regs->ax = nr == __NR_mknod ?
				macho_mknodat(AT_FDCWD,
					      (const char __user *)regs->di,
					      regs->si, regs->dx) :
				macho_mknodat(regs->di,
					      (const char __user *)regs->si,
					      regs->dx, regs->r10);
		else
			x86_do_native_syscall_64(regs, nr);
	} else {
		return false;
	}
	return true;
}

static noinline bool macho_bsd_maybe_restart_cold(struct pt_regs *regs, long nr,
						  bool permit,
						  const struct macho_bsd_ctx *ctx)
{
	/*
	 * Leave the restart decision to signal exit after a signal or
	 * notify-signal callback wakes a blocked BSD syscall. Replay
	 * the Darwin arguments through the usual syscall entry checks.
	 * Wait and sigsuspend already preserve their restart state.
	 * Restart blocks have no Darwin entry and return EINTR below.
	 */
	if (((unsigned int)ctx->darwin_nr >> 24) == 2 &&
	    permit && nr == ctx->translated_nr && regs->orig_ax == ctx->translated_nr &&
	    !ctx->no_errno && !ctx->signed_result && !ctx->user_upcall &&
	    (read_thread_flags() & (_TIF_SIGPENDING | _TIF_NOTIFY_SIGNAL)) &&
	    !macho_sigsuspend_nr(ctx->translated_nr) &&
	    !macho_wait4_nr(ctx->translated_nr) &&
	    !macho_waitid_nr(ctx->translated_nr)) {
		regs->di = ctx->di;
		regs->si = ctx->si;
		regs->dx = ctx->dx;
		regs->r10 = ctx->r10;
		regs->r8 = ctx->r8;
		regs->r9 = ctx->r9;
		regs->orig_ax = ctx->darwin_nr;
		return true;
	}
	return false;
}

static noinline void macho_bsd_exit_restore_cold(struct pt_regs *regs,
						 const struct macho_bsd_ctx *ctx)
{
	switch (ctx->translated_nr) {
	case __NR_utimensat:
		regs->r10 = ctx->r10;
		regs->si = ctx->si;
		regs->dx = ctx->dx;
		break;
	case __NR_semctl:
	case __NR_mknod:
		regs->dx = ctx->dx;
		break;
	case __NR_getrandom:
		regs->dx = ctx->dx;
		/* Darwin returns zero after filling the entire buffer. */
		if ((long)regs->ax >= 0)
			regs->ax = regs->ax == regs->si ? 0 : -EIO;
		break;
	case __NR_linkat:
		regs->r8 = ctx->r8;
		fallthrough;
	case __NR_mknodat:
		regs->di = ctx->di;
		regs->si = ctx->si;
		regs->dx = ctx->dx;
		regs->r10 = ctx->r10;
		break;
	case __NR_setsockopt:
		regs->dx = ctx->dx;
		fallthrough;
	case __NR_getsockopt:
	case __NR_kill:
	case __NR_symlinkat:
		regs->si = ctx->si;
		break;
	case __NR_unlinkat:
		regs->di = ctx->di;
		regs->dx = ctx->dx;
		/* Darwin unlink reports EPERM when given a directory. */
		if (regs->ax == -EISDIR)
			regs->ax = -EPERM;
		break;
	case __NR_fchmodat2:
		regs->r10 = ctx->r10;
		regs->di = ctx->di;
		break;
	case __NR_fchownat:
		regs->r8 = ctx->r8;
		fallthrough;
	case __NR_getrlimit:
	case __NR_mkdirat:
	case __NR_readlinkat:
	case __NR_socketpair:
	case __NR_pipe:
		regs->di = ctx->di;
		break;
	case __NR_arch_prctl:
		/* Restore the original machdep argument registers. */
		regs->di = ctx->di;
		regs->si = ctx->si;
		break;
	}
}

static noinline void macho_bsd_exit_error_cold(struct pt_regs *regs,
					       const struct macho_bsd_ctx *ctx)
{
	long translated_nr = ctx->translated_nr;
	long darwin_nr = ctx->darwin_nr;

	if (unlikely(darwin_nr == DARWIN_POSIX_SPAWN)) {
		regs->di = ctx->di;
		regs->si = ctx->si;
		regs->dx = ctx->dx;
		regs->r10 = ctx->r10;
	}
	if (translated_nr == __NR_arch_prctl) {
		/* Machdep calls return kern_return_t directly. */
		regs->ax = ctx->di >= TASK_SIZE_MAX ?
			   DARWIN_KERN_INVALID_ARGUMENT : DARWIN_KERN_FAILURE;
	} else if ((translated_nr == DARWIN_MAC_SET_FD ||
		    translated_nr == DARWIN_MAC_SYSCALL) && regs->ax == -ENOPKG) {
		regs->ax = DARWIN_ENOPOLICY;
		macho_set_syscall_cf(regs, true);
	} else if (regs->ax == -EXDEV &&
		   (translated_nr == DARWIN_FACCESSAT ||
		    translated_nr == DARWIN_FSCTL ||
		    translated_nr == DARWIN_GETATTRLIST ||
		    translated_nr == DARWIN_GETATTRLISTAT ||
		    translated_nr == DARWIN_GETXATTR ||
		    translated_nr == DARWIN_LISTXATTR ||
		    ((translated_nr == __NR_newfstatat ||
		      translated_nr == DARWIN_FSTATAT) &&
		     (ctx->r10 & DARWIN_AT_RESOLVE_BENEATH)) ||
		    (translated_nr == __NR_fchmodat2 &&
		     (ctx->r10 & DARWIN_AT_RESOLVE_BENEATH)) ||
		    (translated_nr == __NR_fchownat &&
		     (ctx->r8 & DARWIN_AT_RESOLVE_BENEATH)) ||
		    ((translated_nr == __NR_open || translated_nr == __NR_openat) &&
		     ((translated_nr == __NR_open ? ctx->si : ctx->dx) &
		      DARWIN_O_RESOLVE_BENEATH)))) {
		regs->ax = DARWIN_ENOTCAPABLE;
		macho_set_syscall_cf(regs, true);
	} else if ((regs->ax == -EOPNOTSUPP &&
		    (translated_nr == DARWIN_GETATTRLIST ||
		     translated_nr == DARWIN_GETATTRLISTAT ||
		     translated_nr == DARWIN_FGETATTRLIST ||
		     translated_nr == DARWIN_SETATTRLIST ||
		     translated_nr == DARWIN_FSETATTRLIST ||
		     translated_nr == DARWIN_SETATTRLISTAT ||
		     translated_nr == DARWIN_FSCTL ||
		     translated_nr == DARWIN_FFSCTL ||
		     translated_nr == DARWIN_GETXATTR ||
		     translated_nr == DARWIN_FGETXATTR ||
		     translated_nr == DARWIN_LISTXATTR ||
		     translated_nr == DARWIN_FLISTXATTR ||
		     translated_nr == DARWIN_GUARDED_OPEN ||
		     translated_nr == DARWIN_GUARDED_OPEN_DPROTECTED ||
		     translated_nr == __NR_open ||
		     translated_nr == __NR_openat ||
		     translated_nr == __NR_newfstatat ||
		     translated_nr == __NR_chmod ||
		     translated_nr == __NR_fchmod ||
		     translated_nr == __NR_fchmodat2 ||
		     translated_nr == __NR_fchown ||
		     translated_nr == __NR_fchownat ||
		     translated_nr == DARWIN_FSTATAT ||
		     translated_nr == __NR_fcntl ||
		     darwin_nr == 0x02000055 ||
		     darwin_nr == 0x020000cd ||
		     darwin_nr == 0x0200011f ||
		     darwin_nr == 0x02000120 ||
		     darwin_nr == 0x02000121 ||
		     darwin_nr == 0x02000122 ||
		     darwin_nr == 0x020000d8 ||
		     darwin_nr == DARWIN_GETATTRLISTBULK ||
		     darwin_nr == DARWIN_SETXATTR ||
		     darwin_nr == DARWIN_FSETXATTR ||
		     darwin_nr == DARWIN_REMOVEXATTR ||
		     darwin_nr == DARWIN_FREMOVEXATTR ||
		     translated_nr == DARWIN_MADVISE ||
		     translated_nr == DARWIN_CHFLAGS ||
		     translated_nr == DARWIN_FCHFLAGS ||
		     translated_nr == DARWIN_FACCESSAT ||
		     translated_nr == DARWIN_REVOKE ||
		     translated_nr == DARWIN_CLONEFILEAT ||
		     translated_nr == DARWIN_FCLONEFILEAT ||
		     translated_nr == DARWIN_EXCHANGEDATA ||
		     translated_nr == DARWIN_COPYFILE ||
		     translated_nr == DARWIN_MOUNT ||
		     translated_nr == DARWIN_MAC_MOUNT ||
		     translated_nr == DARWIN_FMOUNT ||
		     translated_nr == DARWIN_UNMOUNT ||
		     translated_nr == DARWIN_FUNMOUNT ||
		     translated_nr == DARWIN_RENAMEAT ||
		     translated_nr == DARWIN_RENAMEATX_NP ||
		     translated_nr == DARWIN_FSGETPATH ||
		     translated_nr == DARWIN_FSGETPATH_EXT ||
		     (translated_nr == DARWIN_PROC_INFO &&
		      (int)regs->di != DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO) ||
		     translated_nr == DARWIN_PROC_INFO_EXTENDED_ID ||
		     translated_nr == DARWIN_MAC_SYSCALL ||
		     translated_nr == DARWIN_WORK_INTERVAL_CTL)) ||
		   (regs->ax == -ENOTSUPP &&
		    (translated_nr == __NR_fcntl || translated_nr == DARWIN_SYSCTL ||
		     translated_nr == DARWIN_COALITION_INFO ||
		     translated_nr == DARWIN_KQUEUE_WORKLOOP_CTL ||
		     translated_nr == DARWIN_CHANGE_FDGUARD_NP))) {
		/* Darwin ENOTSUP is distinct from BSD socket EOPNOTSUPP. */
		regs->ax = 45;
		macho_set_syscall_cf(regs, true);
	} else if ((regs->ax == -ERESTARTNOHAND && macho_sigsuspend_nr(translated_nr)) ||
		   (regs->ax == -ERESTARTSYS &&
		    (macho_wait4_nr(translated_nr) || macho_waitid_nr(translated_nr)))) {
		/* Signal exit must still be able to replay this call. */
	} else if (!ctx->user_upcall) {
		macho_syscall_result(regs, ctx->no_errno, ctx->signed_result);
	}
}

static noinline __maybe_unused void do_macho_bsd_syscall(struct pt_regs *regs, long nr,
							 struct darwin_task *dt)
{
	long darwin_nr = nr, translated_nr;
	unsigned long darwin_di = regs->di, darwin_si = regs->si;
	unsigned long darwin_dx = regs->dx, darwin_r8 = regs->r8;
	unsigned long darwin_r9 = regs->r9, darwin_r10 = regs->r10;
	bool unknown_bsd = false, no_errno = false, user_upcall = false, signed_result = false;
	int pipe_fds[2] = { -1, -1 };
	int cred_error;
	bool permit;

	translated_nr = macho_linux_nr(regs, nr, &unknown_bsd);
	/* Keep rejected Darwin operation numbers observable at entry. */
	if (likely(translated_nr >= 0))
		nr = translated_nr;
	regs->orig_ax = nr;
	local_irq_enable();
	cred_error = macho_cred_refresh();
	permit = syscall_enter_from_user_mode_work(regs, &nr);
	dt->bsd_dispatch = ((unsigned int)darwin_nr >> 24) == 2;
	dt->resolve_noquarantine = false;
	if (permit && !cred_error && dt->bsd_dispatch &&
	    unlikely(macho_sandbox_op_restricted(MACHO_SB_OP_SYSCALL_UNIX))) {
		unsigned int bsd_nr = (unsigned int)darwin_nr & 0x00ffffffU;

		if (bsd_nr == 0)
			bsd_nr = (unsigned int)darwin_di;
		if (bsd_nr != 1)
			cred_error = macho_sandbox_check_unix_syscall(bsd_nr);
	}
	/* A tracer may reject a call, but may not widen the ABI. */
	if (unlikely(permit && cred_error)) {
		regs->ax = cred_error;
	} else if (likely(permit && translated_nr >= 0 && nr == translated_nr &&
			  (translated_nr != __NR_arch_prctl || regs->di == ARCH_SET_GS))) {
		const u32 fast_linux_mask = BIT(__NR_close) | BIT(__NR_lseek) |
					    BIT(__NR_mmap) | BIT(__NR_mprotect) |
					    BIT(__NR_munmap);

		if ((unsigned long)nr <= __NR_munmap &&
		    (fast_linux_mask & BIT((u32)nr)))
			goto linux_syscall;

		if (likely((unsigned long)nr < 0x02000000UL)) {
			switch (nr) {
			case __NR_read:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = (darwin_nr == 0x02000003 &&
					    macho_dt_cancel_pending(dt)) ?
					-EINTR :
					macho_read(regs->di, (char __user *)regs->si,
						   regs->dx);
				break;
			case __NR_write:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = (darwin_nr == 0x02000004 &&
					    macho_dt_cancel_pending(dt)) ?
					-EINTR :
					macho_write(regs->di,
						    (const char __user *)regs->si,
						    regs->dx);
				break;
			case __NR_open:
				if (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
				    unlikely(darwin_si & DARWIN_OPEN_SPECIAL_MASK))
					goto dispatch_cold;
				goto linux_syscall;
			case __NR_openat:
				if (unlikely(darwin_nr == DARWIN_SHM_OPEN) ||
				    (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
				     unlikely(darwin_dx & DARWIN_OPEN_SPECIAL_MASK)))
					goto dispatch_cold;
				goto linux_syscall;
			case __NR_stat:
			case __NR_fstat:
			case __NR_lstat:
				regs->ax = macho_stat64(AT_FDCWD, regs->di,
							(void __user *)regs->si,
							nr == __NR_fstat,
							nr == __NR_stat,
							false, false);
				break;
			case __NR_newfstatat:
				if (unlikely(regs->r10 & ~AT_SYMLINK_NOFOLLOW))
					regs->ax = -EINVAL;
				else if (unlikely(darwin_r10 & DARWIN_AT_FDONLY))
					regs->ax = macho_stat64(AT_FDCWD, darwin_di,
						(void __user *)regs->dx, true, false, false,
						darwin_r10 & DARWIN_AT_REALDEV);
				else
					regs->ax = macho_stat64_at(regs->di, regs->si,
						(void __user *)regs->dx, false, !regs->r10,
						darwin_r10 & DARWIN_AT_SYMLINK_NOFOLLOW_ANY,
						darwin_r10 & DARWIN_AT_REALDEV,
						darwin_r10 & DARWIN_AT_RESOLVE_BENEATH,
						darwin_r10 & DARWIN_AT_UNIQUE);
				break;
			case __NR_pread64:
			case __NR_pwrite64:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = ((darwin_nr == 0x02000099 ||
					     darwin_nr == 0x0200009a) &&
					    macho_dt_cancel_pending(dt)) ?
					-EINTR :
					macho_positioned_io(regs->di, (void __user *)regs->si,
							    regs->dx, regs->r10,
							    nr == __NR_pwrite64);
				break;
			case __NR_readv:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				if (darwin_nr == 0x02000078 &&
				    macho_dt_cancel_pending(dt)) {
					regs->ax = -EINTR;
				} else {
					regs->ax = macho_check_readv(regs->di,
						(const struct iovec __user *)regs->si,
						regs->dx);
					if (!regs->ax)
						x86_do_native_syscall_64(regs, nr);
				}
				break;
			case __NR_writev:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = (darwin_nr == 0x02000079 &&
					    macho_dt_cancel_pending(dt)) ?
					-EINTR :
					macho_writev(regs->di,
						     (const struct iovec __user *)regs->si,
						     regs->dx);
				break;
			case __NR_fcntl: {
				unsigned int original_cmd = darwin_si;
				unsigned int cmd = regs->si;

				if (unlikely(cmd != original_cmd &&
					     (macho_fcntl_status_cmd(cmd) ||
					      macho_fcntl_status_cmd(original_cmd)))) {
					regs->ax = -EINVAL;
				} else if (unlikely(macho_sandbox_op_restricted(
							MACHO_SB_OP_SYSTEM_FCNTL)) &&
					   macho_sandbox_check_fcntl(original_cmd)) {
					regs->ax = -EPERM;
				} else {
					regs->ax = macho_fcntl(regs->di, cmd, regs->dx,
							       &signed_result);
				}
				break;
			}
			case __NR_ftruncate:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = macho_ftruncate(regs->di, regs->si);
				break;
			case __NR_unlink:
				if (unlikely(darwin_nr == DARWIN_SHM_UNLINK ||
					     (IS_ENABLED(CONFIG_BINFMT_MACHO) &&
					      macho_fsevents_want(MACHO_FSE_DELETE))))
					goto dispatch_cold;
				goto linux_syscall;
			case __NR_access:
			case __NR_getpid:
			case __NR_getuid:
			case __NR_geteuid:
			case __NR_getgid:
			case __NR_getegid:
			case __NR_socket:
				goto linux_syscall;
			case __NR_gettid:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO) ||
				    (unsigned int)darwin_nr != DARWIN_THREAD_SELFID)
					goto linux_syscall;
				regs->ax = macho_thread_selfid();
				break;
			case __NR_ioctl: {
				long cmd = macho_ioctl_cmd(darwin_si);
				unsigned long expected = cmd < 0 ? darwin_si : cmd;

				regs->ax = -EPERM;
				if (regs->si == expected)
					regs->ax = macho_ioctl(regs->di, cmd,
							       (cmd == TIOCSCTTY ||
								cmd == TIOCNOTTY) ?
							       0 : regs->dx,
							       darwin_si);
				break;
			}
			case __NR_gettimeofday:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = macho_gettimeofday((void __user *)regs->di,
							      (struct timezone __user *)regs->si,
							      (u64 __user *)regs->dx);
				break;
			case __NR_poll: {
				struct pollfd __user *fds = (struct pollfd __user *)regs->di;

				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = darwin_nr == 0x020000e6 ?
					macho_poll(fds, regs->si, regs->dx) :
					macho_poll_nocancel(fds, regs->si, regs->dx);
				break;
			}
			case __NR_select:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = (darwin_nr == 0x0200005d &&
					    macho_dt_cancel_pending(dt)) ?
					-EINTR :
					macho_select(regs->di, (void __user *)regs->si,
						     (void __user *)regs->dx,
						     (void __user *)regs->r10,
						     (const void __user *)regs->r8);
				break;
			case __NR_recvmsg:
			case __NR_sendmsg:
				regs->ax = macho_socket_msg(regs->di, (void __user *)regs->si,
							    regs->dx, nr == __NR_sendmsg);
				break;
			case __NR_sendto:
			case __NR_recvfrom: {
				bool send = nr == __NR_sendto;
				int flags = macho_stream_flags(darwin_r10, send);

				if (unlikely(regs->r10 != flags))
					regs->ax = -EOPNOTSUPP;
				else if (send)
					regs->ax = macho_sendto(regs->di, (void __user *)regs->si,
						regs->dx, flags, (void __user *)regs->r8, regs->r9);
				else if (!regs->r8)
					x86_do_native_syscall_64(regs, nr);
				else
					regs->ax = macho_recvfrom(regs->di, (void __user *)regs->si,
						regs->dx, flags, (void __user *)regs->r8,
						(u32 __user *)regs->r9);
				break;
			}
			default:
				goto dispatch_cold;
			}
		} else {
			switch (nr) {
			case DARWIN_KEVENT:
				regs->ax = macho_kevent_legacy(regs);
				break;
			case DARWIN_KEVENT64:
				regs->ax = macho_kevent64(regs);
				break;
			case DARWIN_KEVENT_QOS:
				regs->ax = macho_kevent_qos(regs);
				break;
			case DARWIN_KEVENT_ID:
				regs->ax = macho_kevent_id(regs);
				break;
			case DARWIN_ULOCK_WAIT:
			case DARWIN_ULOCK_WAIT2: {
				u64 timeout_ns = regs->r10;

				if (nr == DARWIN_ULOCK_WAIT)
					timeout_ns = (u64)(u32)regs->r10 * NSEC_PER_USEC;
				no_errno = regs->di & MACHO_ULOCK_NO_ERRNO;
				regs->ax = macho_ulock_wait(regs->di, (u32 __user *)regs->si,
							  regs->dx, timeout_ns);
				break;
			}
			case DARWIN_ULOCK_WAKE:
				no_errno = regs->di & MACHO_ULOCK_NO_ERRNO;
				regs->ax = macho_ulock_wake(regs->di, (u32 __user *)regs->si,
							  regs->dx);
				break;
			case DARWIN_PSYNCH_MUTEXWAIT:
			case DARWIN_PSYNCH_MUTEXDROP:
				regs->ax = macho_psynch_mutex((void __user *)regs->di, regs->si,
							      regs->dx, regs->r10, regs->r8,
							      nr == DARWIN_PSYNCH_MUTEXDROP);
				break;
			case DARWIN_PSYNCH_RW_RDLOCK:
			case DARWIN_PSYNCH_RW_WRLOCK:
			case DARWIN_PSYNCH_RW_UNLOCK:
				regs->ax = macho_psynch_rw((void __user *)regs->di, regs->si,
							   regs->dx, regs->r10, regs->r8, nr);
				break;
			case DARWIN_PSYNCH_CVWAIT:
				regs->ax = macho_psynch_cvwait((void __user *)regs->di, regs->si,
					(void __user *)regs->r10, regs->r8, regs->r9,
					(const void __user *)(regs->sp + sizeof(u64)));
				break;
			case DARWIN_PSYNCH_CVSIGNAL: {
				unsigned long flags_slot;

				regs->ax = -EFAULT;
				/* Argument eight follows the return PC and argument seven. */
				if (!check_add_overflow(regs->sp, 2 * sizeof(u64), &flags_slot))
					regs->ax = macho_psynch_cvsignal((void __user *)regs->di,
							regs->si, regs->dx, regs->r10,
							(const u32 __user *)flags_slot);
				break;
			}
			case DARWIN_PSYNCH_CVCLRPOST: {
				unsigned long flags_slot;
				u32 flags;

				regs->ax = -EFAULT;
				/* preposeq is argument six, flags follow the return PC. */
				if (!check_add_overflow(regs->sp, sizeof(u64), &flags_slot) &&
				    !get_user(flags, (const u32 __user *)flags_slot))
					regs->ax = macho_psynch_cvclrprepost(
							(void __user *)regs->di,
							regs->r9, flags);
				break;
			}
			case DARWIN_PSYNCH_CVBROAD:
				regs->ax = macho_psynch_cvbroad((void __user *)regs->di, regs->si,
							       regs->dx, regs->r10);
				break;
			case DARWIN_WORKQ_KERNRETURN:
				regs->ax = macho_workq_return(regs, &user_upcall);
				break;
			case DARWIN_KDEBUG_TRACE64:
			case DARWIN_KDEBUG_TRACE:
				/* kdebug_enable is 0 in commpage; XNU returns 0 immediately. */
				regs->ax = 0;
				break;
#ifdef CONFIG_BINFMT_MACHO
			case DARWIN_FSYNC:
			case DARWIN_FDATASYNC:
			case DARWIN_FSYNC_NOCANCEL:
				regs->ax = nr != DARWIN_FSYNC_NOCANCEL &&
					   macho_dt_cancel_pending(dt) ?
					-EINTR : macho_fsync(regs->di, nr == DARWIN_FDATASYNC);
				break;
#endif
			case DARWIN_MADVISE:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO) ||
				    !IS_ENABLED(CONFIG_ADVISE_SYSCALLS))
					goto linux_syscall;
				regs->ax = macho_madvise(regs->di, regs->si, regs->dx);
				break;
			case DARWIN_GETATTRLIST:
				regs->ax = macho_getattrlist((const char __user *)regs->di,
							   (const void __user *)regs->si,
							   (void __user *)regs->dx,
							   regs->r10, regs->r8);
				break;
			case DARWIN_FGETATTRLIST:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = macho_fgetattrlist(regs->di,
							    (const void __user *)regs->si,
							    (void __user *)regs->dx,
							    regs->r10, regs->r8);
				break;
			case DARWIN_GETDIRENTRIES64:
				if (!IS_ENABLED(CONFIG_BINFMT_MACHO))
					goto linux_syscall;
				regs->ax = macho_getdirentries64(regs->di,
					(char __user *)regs->si, regs->dx,
					(loff_t __user *)regs->r10);
				break;
			default:
				goto dispatch_cold;
			}
		}
		if (0) {
dispatch_cold: {
			struct macho_bsd_ctx cold_ctx = {
				.darwin_nr = darwin_nr,
				.translated_nr = translated_nr,
				.di = darwin_di,
				.si = darwin_si,
				.dx = darwin_dx,
				.r8 = darwin_r8,
				.r9 = darwin_r9,
				.r10 = darwin_r10,
				.pipe_fds = { pipe_fds[0], pipe_fds[1] },
				.no_errno = no_errno,
				.user_upcall = user_upcall,
				.signed_result = signed_result,
			};
			bool handled = macho_bsd_dispatch_cold(regs, nr, &cold_ctx);

			pipe_fds[0] = cold_ctx.pipe_fds[0];
			pipe_fds[1] = cold_ctx.pipe_fds[1];
			user_upcall = cold_ctx.user_upcall;
			signed_result = cold_ctx.signed_result;
			if (!handled)
				goto linux_syscall;
		}
		}
		if (0) {
linux_syscall:
			static_assert(__NR_mmap <= __NR_munmap &&
				      __NR_mprotect <= __NR_munmap &&
				      __NR_shmget > __NR_munmap &&
				      __NR_socket > __NR_munmap &&
				      __NR_socketpair > __NR_munmap &&
				      __NR_getrandom > __NR_munmap);
			if (likely((unsigned long)nr <= __NR_munmap)) {
				regs->ax = macho_vm_entry_errno(regs, nr, darwin_r10);
			} else if (unlikely(nr == __NR_socket ||
					    nr == __NR_socketpair ||
					    nr == __NR_getrandom ||
					    macho_is_sysv_entry_nr(nr))) {
				regs->ax = macho_linux_entry_errno_cold(regs, nr,
									darwin_di,
									darwin_si,
									darwin_dx);
			} else {
				regs->ax = 0;
			}
			if (likely(!regs->ax)) {
#ifdef CONFIG_BINFMT_MACHO
				if (unlikely(nr == __NR_mmap &&
					     (darwin_r10 & (DARWIN_VM_JIT |
							    DARWIN_VM_RESILIENT_CODESIGN))))
					regs->ax = macho_mmap_special_cold(regs,
									   darwin_r10);
				else
#endif
					x86_do_native_syscall_64(regs, nr);
			}
		}
	} else if (IS_ENABLED(CONFIG_BINFMT_MACHO) && permit && unknown_bsd && nr == darwin_nr) {
		regs->ax = macho_bsd_syscall_fallback(regs, darwin_nr);
	} else if (permit) {
		regs->ax = translated_nr < 0 ? translated_nr : -ENOSYS;
	}

	dt->bsd_dispatch = false;
	dt->resolve_noquarantine = false;
	/* Preserve native results for auditing and syscall tracing. */
	syscall_exit_to_user_mode_work(regs);
	if (unlikely(regs->ax == -ERESTARTSYS || regs->ax == -ERESTARTNOHAND ||
		     regs->ax == -ERESTARTNOINTR)) {
		struct macho_bsd_ctx restart_ctx = {
			.darwin_nr = darwin_nr,
			.translated_nr = translated_nr,
			.di = darwin_di,
			.si = darwin_si,
			.dx = darwin_dx,
			.r8 = darwin_r8,
			.r9 = darwin_r9,
			.r10 = darwin_r10,
			.no_errno = no_errno,
			.user_upcall = user_upcall,
			.signed_result = signed_result,
		};

		if (macho_bsd_maybe_restart_cold(regs, nr, permit, &restart_ctx))
			return;
	}
	/* Restore only the ABI-translated arguments; preserve other tracer edits. */
	if ((unsigned long)translated_nr <= __NR_fchmodat2) {
		switch (translated_nr) {
		case __NR_mmap:
			regs->di = darwin_di;
			regs->r8 = darwin_r8;
			regs->r10 = darwin_r10;
			fallthrough;
		case __NR_mprotect:
		case __NR_lseek:
			regs->dx = darwin_dx;
			break;
		case __NR_openat:
			regs->di = darwin_di;
			regs->si = darwin_si;
			regs->dx = darwin_dx;
			regs->r10 = darwin_r10;
			break;
		case __NR_open:
			regs->si = darwin_si;
			break;
		case __NR_fcntl:
			if ((unsigned int)darwin_si == F_SETFL)
				regs->dx = darwin_dx;
			else if ((unsigned int)darwin_si == F_GETFL && (long)regs->ax >= 0)
				regs->ax = macho_fcntl_getfl(regs->ax);
			break;
		case __NR_newfstatat:
			regs->r10 = darwin_r10;
			regs->di = darwin_di;
			break;
		case __NR_ioctl:
			regs->si = darwin_si;
			regs->dx = darwin_dx;
			break;
		case __NR_recvmsg:
		case __NR_sendmsg:
			regs->dx = darwin_dx;
			break;
		case __NR_recvfrom:
		case __NR_sendto:
			regs->r10 = darwin_r10;
			break;
		case __NR_unlink:
			/* Darwin unlink reports EPERM when given a directory. */
			if (unlikely(regs->ax == -EISDIR))
				regs->ax = -EPERM;
			break;
		case __NR_socket:
			regs->di = darwin_di;
			break;
		case __NR_utimensat:
		case __NR_semctl:
		case __NR_mknod:
		case __NR_getrandom:
		case __NR_linkat:
		case __NR_mknodat:
		case __NR_setsockopt:
		case __NR_getsockopt:
		case __NR_kill:
		case __NR_symlinkat:
		case __NR_unlinkat:
		case __NR_fchmodat2:
		case __NR_fchownat:
		case __NR_getrlimit:
		case __NR_mkdirat:
		case __NR_readlinkat:
		case __NR_socketpair:
		case __NR_pipe:
		case __NR_arch_prctl: {
			struct macho_bsd_ctx restore_ctx = {
				.translated_nr = translated_nr,
				.di = darwin_di,
				.si = darwin_si,
				.dx = darwin_dx,
				.r8 = darwin_r8,
				.r10 = darwin_r10,
			};

			macho_bsd_exit_restore_cold(regs, &restore_ctx);
			break;
		}
		}
	}
	if (unlikely(darwin_nr == 0x020000d8))
		regs->dx = darwin_dx;
	if (likely((long)regs->ax >= 0)) {
		if (likely(!user_upcall &&
			   translated_nr != __NR_pipe &&
			   translated_nr != __NR_execve &&
			   translated_nr != __NR_arch_prctl)) {
			regs->dx = 0;
			macho_set_syscall_cf(regs, false);
		} else if (translated_nr == __NR_pipe &&
			   pipe_fds[0] >= 0 && !regs->ax) {
			regs->ax = pipe_fds[0];
			regs->dx = pipe_fds[1];
			macho_set_syscall_cf(regs, false);
		} else if (!user_upcall &&
			   translated_nr != __NR_execve &&
			   translated_nr != __NR_arch_prctl) {
			regs->dx = 0;
			macho_set_syscall_cf(regs, false);
		}
	} else {
		struct macho_bsd_ctx err_ctx = {
			.darwin_nr = darwin_nr,
			.translated_nr = translated_nr,
			.di = darwin_di,
			.si = darwin_si,
			.dx = darwin_dx,
			.r8 = darwin_r8,
			.r10 = darwin_r10,
			.no_errno = no_errno,
			.user_upcall = user_upcall,
			.signed_result = signed_result,
		};

		macho_bsd_exit_error_cold(regs, &err_ctx);
	}
}

static bool __darwin_x86_handle_syscall_64(struct pt_regs *regs, long nr,
					   bool *unixlib)
{
	const struct darwin_mm *dmm;
	struct darwin_task *dt;

	if (likely(!darwin_mm_is_macho(current->mm)))
		return false;
	/* Guarantee current->darwin is non-NULL throughout Mach/BSD dispatch. */
	dt = darwin_task_ensure(current);
	if (unlikely(!dt))
		return false;
	dmm = darwin_mm(current->mm);
	if (unlikely(dmm && READ_ONCE(dmm->has_unixlib) &&
		     darwin_unixlib_enter_syscall(current->mm, dt, regs->ip))) {
		*unixlib = true;
		return false;
	}
	if (((unsigned int)nr >> 24) == 1)
		do_macho_mach_syscall(regs, nr, dt);
	else
		do_macho_bsd_syscall(regs, nr, dt);
	return true;
}

DEFINE_STATIC_CALL_RET0(darwin_x86_syscall_64, __darwin_x86_handle_syscall_64);

void darwin_enable_x86_syscalls(void)
{
	static_call_update(darwin_x86_syscall_64, __darwin_x86_handle_syscall_64);
}
