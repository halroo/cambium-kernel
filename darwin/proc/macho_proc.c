// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs_struct.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/kdev_t.h>
#include <linux/kernel_stat.h>
#include <linux/kmsg_dump.h>
#include <linux/limits.h>
#include <linux/macho_audit.h>
#include <linux/macho_coalition.h>
#include <linux/macho_cred.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_proc.h>
#include <linux/macho_memory.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sandbox_ticket.h>
#include <linux/macho_sched.h>
#include <linux/macho_tty.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/pagemap.h>
#include <linux/pid_namespace.h>
#include <linux/ptrace.h>
#include <linux/reboot.h>
#include <linux/resource.h>
#include <linux/sched/cputime.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/syslog.h>
#include <linux/task_io_accounting_ops.h>
#include <linux/timekeeping.h>
#include <linux/tty.h>
#include <linux/uaccess.h>
#include <linux/vmstat.h>
#include <linux/xattr.h>
#include <net/af_unix.h>
#include <net/inet_sock.h>
#include <net/sock.h>
#include <asm/fsgsbase.h>
#include <asm/ptrace.h>
#include "internal.h"
#include "macho_ledger_template.h"
#include "mount.h"

#define DARWIN_PROC_ALL_PIDS		1
#define DARWIN_PROC_PGRP_ONLY		2
#define DARWIN_PROC_TTY_ONLY		3
#define DARWIN_PROC_UID_ONLY		4
#define DARWIN_PROC_RUID_ONLY		5
#define DARWIN_PROC_PPID_ONLY		6
#define DARWIN_PROC_KDBG_ONLY		7

#define DARWIN_PROC_PIDLISTFDS		1
#define DARWIN_PROC_PIDTASKALLINFO	2
#define DARWIN_PROC_PIDTBSDINFO		3
#define DARWIN_PROC_PIDTASKINFO		4
#define DARWIN_PROC_PIDTHREADINFO	5
#define DARWIN_PROC_PIDLISTTHREADS	6
#define DARWIN_PROC_PIDREGIONINFO	7
#define DARWIN_PROC_PIDREGIONPATHINFO	8
#define DARWIN_PROC_PIDVNODEPATHINFO	9
#define DARWIN_PROC_PIDTHREADPATHINFO	10
#define DARWIN_PROC_PIDTHREADID64INFO	15
#define DARWIN_PROC_PIDLISTTHREADIDS	28
#define DARWIN_PROC_PIDPATHINFO		11
#define DARWIN_PROC_PIDPATHINFO_SIZE	1024
#define DARWIN_PROC_PIDPATHINFO_MAXSIZE	4096
#define DARWIN_PROC_PIDWORKQUEUEINFO	12
#define DARWIN_PROC_PIDT_SHORTBSDINFO	13
#define DARWIN_PROC_PIDLISTFILEPORTS	14
#define DARWIN_PROC_PIDUNIQIDENTIFIERINFO	17
#define DARWIN_PROC_PIDT_BSDINFOWITHUNIQID	18
#define DARWIN_PROC_PIDARCHINFO		19
#define DARWIN_PROC_PIDCOALITIONINFO	20
#define DARWIN_PROC_PIDNOTEEXIT		21
#define DARWIN_PROC_PIDREGIONPATHINFO2	22
#define DARWIN_PROC_PIDREGIONPATHINFO3	23
#define DARWIN_PROC_PIDEXITREASONINFO	24
#define DARWIN_PROC_PIDEXITREASONBASICINFO	25
#define DARWIN_PROC_PIDLISTUPTRS	26
#define DARWIN_PROC_PIDLISTDYNKQUEUES	27
#define DARWIN_PROC_PIDVMRTFAULTINFO	29
#define DARWIN_PROC_PIDPLATFORMINFO	30
#define DARWIN_PROC_PIDREGIONPATH	31
#define DARWIN_PROC_PIDIPCTABLEINFO	32
#define DARWIN_PROC_PIDTHREADSCHEDINFO	33
#define DARWIN_PROC_PIDTHREADCOUNTS	34
#define DARWIN_PROC_DIRTYCONTROL_TRACK	1
#define DARWIN_PROC_DIRTYCONTROL_SET	2
#define DARWIN_PROC_DIRTYCONTROL_GET	3
#define DARWIN_PROC_DIRTYCONTROL_CLEAR	4
#define DARWIN_PROC_DIRTY_TRACK		0x1
#define DARWIN_PROC_DIRTY_ALLOW_IDLE_EXIT	0x2
#define DARWIN_PROC_DIRTY_DEFER		0x4
#define DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS	0x8
#define DARWIN_PROC_DIRTY_DEFER_ALWAYS	0x10
#define DARWIN_PROC_DIRTY_SHUTDOWN_ON_CLEAN	0x20
#define DARWIN_ACCT			0x02000033
#define DARWIN_REBOOT			0x02000037
#define DARWIN_RB_NOSYNC		0x04
#define DARWIN_RB_HALT			0x08
#define DARWIN_PIF_COMPARE_IDVERSION	0x01U
#define DARWIN_PIF_COMPARE_UNIQUEID	0x02U
#define DARWIN_PROC_INFO_CALL_LISTPIDS	1
#define DARWIN_PROC_INFO_CALL_PIDINFO	2
#define DARWIN_PROC_INFO_CALL_PIDFDINFO	3
#define DARWIN_PROC_INFO_CALL_KERNMSGBUF	4
#define DARWIN_PROC_INFO_CALL_SETCONTROL 5
#define DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO	6
#define DARWIN_PROC_INFO_CALL_DIRTYCONTROL 8
#define DARWIN_PROC_INFO_CALL_PIDRUSAGE	9
#define DARWIN_PROC_INFO_CALL_PIDORIGINATORINFO	10
#define DARWIN_PROC_INFO_CALL_LISTCOALITIONS	11
#define DARWIN_PROC_INFO_CALL_CANUSEFGHW	12
#define DARWIN_PROC_INFO_CALL_PIDDYNKQUEUEINFO	13
#define DARWIN_PROC_SELFSET_THREADNAME	2
#define DARWIN_DISABLE_THREADSIGNAL	0x0200014b
#define DARWIN_DEBUG_SYSCALL_REJECT	0x02000223
#define DARWIN_DEBUG_SYSCALL_REJECT_CONFIG 0x02000224
#define DARWIN_SANDBOX_APPLY		0
#define DARWIN_SANDBOX_APPLY_NAMED	1
#define DARWIN_SANDBOX_CHECK		2
#define DARWIN_SANDBOX_CONTAINER_PATH	4
#define DARWIN_SANDBOX_EXTENSION_ISSUE	5
#define DARWIN_SANDBOX_EXTENSION_CONSUME	6
#define DARWIN_SANDBOX_EXTENSION_RELEASE	7
#define DARWIN_SANDBOX_PASSTHROUGH_ACCESS	12
#define DARWIN_SANDBOX_QUERY_NAMED	22
#define DARWIN_SANDBOX_PATTERN_SET	31
#define DARWIN_SANDBOX_CONTAINER_EXCEPTION	71
#define DARWIN_SANDBOX_REGISTER_CONTAINER	75
#define DARWIN_SANDBOX_UNREGISTER_CONTAINER	76
#define DARWIN_SANDBOX_CONTAINER_PROTECTION	77
#define DARWIN_SANDBOX_ENABLE_ROOT_TRANSLATION	82
#define DARWIN_SANDBOX_SET_ROOTLESS_LABEL	261
/* The rootless wrapper uses pid 1 to request a storage-class verdict. */
#define DARWIN_ROOTLESS_QUERY_FLAGS	0x20000005ULL
#define DARWIN_ROOTLESS_FILTER_PATH	1
#define DARWIN_ROOTLESS_FILTER_FD	0xf0
#define DARWIN_SF_RESTRICTED		0x00080000U
#define MACHO_ROOTLESS_XATTR		"trusted.darwin.com.apple.rootless"
#define MACHO_ROOTLESS_CLASS_MAX	256

#define DARWIN_PROC_SRUN			2
#define DARWIN_PROC_SSTOP			4
#define DARWIN_PROC_SZOMB			5
#define DARWIN_PROC_FLAG_SYSTEM		0x00000001
#define DARWIN_PROC_FLAG_TRACED		0x00000002
#define DARWIN_PROC_FLAG_INEXIT		0x00000004
#define DARWIN_PROC_FLAG_PPWAIT		0x00000008
#define DARWIN_PROC_FLAG_LP64		0x00000010
#define DARWIN_PROC_FLAG_SLEADER	0x00000020
#define DARWIN_PROC_FLAG_CTTY		0x00000040
#define DARWIN_PROC_FLAG_CONTROLT	0x00000080
#define DARWIN_PROC_FLAG_EXEC		0x00004000
#define DARWIN_PROC_FLAG_ADAPTIVE		0x00100000
#define DARWIN_PROC_FLAG_ADAPTIVE_IMPORTANT	0x00200000
#define DARWIN_PROC_FLAG_IMPORTANCE_DONOR	0x00400000
#define DARWIN_PROC_FLAG_APPLICATION		0x01000000

enum darwin_csr_operation {
	DARWIN_CSR_CHECK,
	DARWIN_CSR_GET_ACTIVE_CONFIG,
};

#define DARWIN_GETATTRLISTBULK		0x020001cd
#define DARWIN_ACCESS_EXTENDED		0x0200011c
#define DARWIN_SETXATTR			0x020000ec
#define DARWIN_FSETXATTR			0x020000ed
#define DARWIN_REMOVEXATTR		0x020000ee
#define DARWIN_FREMOVEXATTR		0x020000ef
#define DARWIN_SYS_OVERRIDE_DISABLE	BIT_ULL(63)
#define DARWIN_SYS_OVERRIDE_IO_THROTTLE	BIT_ULL(0)
#define DARWIN_SYS_OVERRIDE_CPU_THROTTLE	BIT_ULL(1)
#define DARWIN_SYS_OVERRIDE_FAST_JETSAM	BIT_ULL(2)
#define DARWIN_SYS_OVERRIDE_MASK	(DARWIN_SYS_OVERRIDE_DISABLE | \
					 DARWIN_SYS_OVERRIDE_IO_THROTTLE | \
					 DARWIN_SYS_OVERRIDE_CPU_THROTTLE | \
					 DARWIN_SYS_OVERRIDE_FAST_JETSAM)

long macho_proc_kernmsgbuf(char __user *buffer, u32 size)
{
	struct kmsg_dump_iter iter;
	char *snapshot;
	size_t capacity, length = 0, copied;
	long ret;

	/* The printk ring is global. Require root, initial-namespace syslog
	 * authority, and the native read-all LSM check before taking a snapshot.
	 */
	ret = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_INFO);
	if (ret)
		return ret;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYSLOG))
		return -EPERM;
	ret = security_syslog(SYSLOG_ACTION_READ_ALL);
	if (ret || !size)
		return ret;
	if (!IS_ENABLED(CONFIG_PRINTK))
		return -EOPNOTSUPP;

	capacity = log_buf_len_get();
	snapshot = kvmalloc(capacity + 2, GFP_KERNEL_ACCOUNT);
	if (!snapshot)
		return -ENOMEM;
	kmsg_dump_rewind(&iter);
	kmsg_dump_get_buffer(&iter, false, snapshot, capacity + 1, &length);
	if (!length || snapshot[length - 1] != '\n')
		snapshot[length++] = '\n';
	snapshot[length++] = '\0';
	/* XNU returns the trailing bytes including the terminating NUL. */
	copied = min_t(size_t, size, length);
	ret = copy_to_user(buffer, snapshot + length - copied, copied) ? -EFAULT : (long)copied;
	kvfree(snapshot);
	return ret;
}

static int macho_acct(const char __user *pathname)
{
	struct file *file __free(fput) = NULL;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	if (pathname) {
		CLASS(filename, name)(pathname);

		if (IS_ERR(name))
			return PTR_ERR(name);
		/* XNU opens the existing vnode for writing before checking system-acct. */
		file = file_open_name(name, O_WRONLY | O_NOFOLLOW | O_LARGEFILE, 0);
		if (IS_ERR(file))
			return PTR_ERR(file);
	}
	{
		int sb_err = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_ACCT);

		if (sb_err)
			return sb_err;
	}
	if (file && !S_ISREG(file_inode(file)->i_mode))
		return -EACCES;
	/* Darwin process-accounting records have no compatibility backend yet. */
	return -EOPNOTSUPP;
}

static long macho_sys_reboot(int howto)
{
	int err;

	if (current_user_ns() != &init_user_ns ||
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !capable(CAP_SYS_BOOT))
		return -EPERM;
	err = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_REBOOT);
	if (err)
		return err;
	if (!(howto & DARWIN_RB_NOSYNC))
		ksys_sync();
	if (!IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF) &&
	    (howto & DARWIN_RB_HALT))
		kernel_power_off();
	else
		kernel_restart("darwin-reboot");
	return 0;
}

/* Keep BSD calls outside the entry path patchable. */
noinline __noipa long macho_bsd_syscall_fallback(struct pt_regs *regs, long nr)
{
	if (nr == DARWIN_ACCT)
		return macho_acct((const char __user *)regs->di);
	if (nr == DARWIN_REBOOT)
		return macho_sys_reboot((int)regs->di);
	if (nr == DARWIN_GETATTRLISTBULK)
		return macho_getattrlistbulk(regs->di, (const void __user *)regs->si,
					    (char __user *)regs->dx, regs->r10, regs->r8);
	if (nr == DARWIN_ACCESS_EXTENDED)
		return macho_access_extended((const void __user *)regs->di, regs->si,
					     (s32 __user *)regs->dx, regs->r10);
	if (nr == DARWIN_SETXATTR || nr == DARWIN_FSETXATTR)
		return macho_setxattr(regs->di, (const char __user *)regs->si,
				      (const void __user *)regs->dx, regs->r10,
				      regs->r8, regs->r9, nr == DARWIN_FSETXATTR);
	if (nr == DARWIN_REMOVEXATTR || nr == DARWIN_FREMOVEXATTR)
		return macho_removexattr(regs->di, (const char __user *)regs->si,
					 regs->dx, nr == DARWIN_FREMOVEXATTR);
	if (nr == DARWIN_DISABLE_THREADSIGNAL) {
		/* Compat stub: per-thread signal masking is not modelled. */
		pr_info_once("disable-threadsignal: comm=%s value=%ld\n",
			     current->comm, (long)regs->di);
		return 0;
	}
	if (nr == DARWIN_DEBUG_SYSCALL_REJECT || nr == DARWIN_DEBUG_SYSCALL_REJECT_CONFIG) {
		/* Compat stub: XNU SYSCALL_REJECTION_MODE_IGNORE returns 0. */
		return 0;
	}
	return -ENOSYS;
}

int macho_revoke(const char __user *name)
{
	struct inode *inode;
	struct kstat stat;
	struct path path;
	int error;

	error = user_path_at(AT_FDCWD, name, LOOKUP_FOLLOW, &path);
	if (error)
		return error;

	inode = d_inode(path.dentry);
	error = -EOPNOTSUPP;
	if (!S_ISCHR(inode->i_mode) && !S_ISBLK(inode->i_mode))
		goto out;
	if (S_ISBLK(inode->i_mode)) {
		struct super_block *sb = user_get_super(inode->i_rdev, false);

		if (sb) {
			drop_super(sb);
			error = -EBUSY;
			goto out;
		}
	}

	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_REVOKE, &path);
	if (error)
		goto out;

	error = vfs_getattr(&path, &stat, STATX_UID, AT_STATX_SYNC_AS_STAT);
	if (error)
		goto out;
	if (!(stat.result_mask & STATX_UID)) {
		error = -EOPNOTSUPP;
		goto out;
	}
	if (!uid_eq(current_euid(), stat.uid) && !uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
		error = -EPERM;
		goto out;
	}

	error = tty_macho_revoke_pty(&path);
out:
	path_put(&path);
	return error;
}

long macho_system_override(u64 timeout_ns, u64 flags)
{
	ktime_t deadline = KTIME_MAX;

	if (current_user_ns() != &init_user_ns || !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	if (flags & ~DARWIN_SYS_OVERRIDE_MASK)
		return -EINVAL;
	/* There are no Linux equivalents for the global override switches. */
	if (flags & DARWIN_SYS_OVERRIDE_DISABLE)
		return 0;

	/* Zero and deadlines beyond the Linux clock range wait indefinitely. */
	if (timeout_ns && timeout_ns < KTIME_MAX)
		deadline = ktime_add_safe(ktime_get(), timeout_ns);

	do {
		set_current_state(TASK_INTERRUPTIBLE);
		if (!schedule_hrtimeout(deadline == KTIME_MAX ? NULL : &deadline,
					HRTIMER_MODE_ABS))
			return 0;
	} while (!signal_pending(current));

	return -ERESTARTSYS;
}

long macho_csrctl(u32 operation, u32 __user *mask, size_t size)
{
	u32 requested;

	if (operation != DARWIN_CSR_CHECK && operation != DARWIN_CSR_GET_ACTIVE_CONFIG)
		return -ENOSYS;
	if (!mask || size != sizeof(*mask))
		return -EINVAL;

	/* Direct Linux boot provides no Apple booter exemptions. */
	if (operation == DARWIN_CSR_GET_ACTIVE_CONFIG)
		return put_user(0U, mask);
	if (get_user(requested, mask))
		return -EFAULT;
	return requested ? -EPERM : 0;
}

static bool macho_sandbox_root_translation;

bool macho_sandbox_root_translation_enabled(void)
{
	return current->nsproxy->mnt_ns == &init_mnt_ns &&
	       READ_ONCE(macho_sandbox_root_translation);
}

long macho_sandbox_enable_root_translation(void)
{
	struct path root, data;
	struct file *exe;
	int ret;

	if (task_tgid_nr(current) != 1 || current_user_ns() != &init_user_ns ||
	    current->nsproxy->mnt_ns != &init_mnt_ns ||
	    !uid_eq(current_uid(), GLOBAL_ROOT_UID) ||
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !macho_ipc_has_system_mount_authority(current->mm))
		return -EPERM;

	exe = get_mm_exe_file(current->mm);
	if (!exe)
		return -EPERM;
	get_fs_root(current->fs, &root);
	if (root.mnt != exe->f_path.mnt || root.dentry != root.mnt->mnt_root ||
	    root.dentry != root.dentry->d_sb->s_root ||
	    !macho_recovery_verity_file(exe)) {
		ret = -EPERM;
		goto out;
	}
	ret = vfs_path_lookup(root.dentry, root.mnt, "System/Volumes/Data",
			      LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &data);
	if (ret)
		goto out;
	if (data.dentry != data.mnt->mnt_root || data.mnt == root.mnt) {
		ret = -EINVAL;
	} else if (data.dentry != data.dentry->d_sb->s_root ||
		   sb_rdonly(data.dentry->d_sb) || __mnt_is_readonly(data.mnt)) {
		ret = -EOPNOTSUPP;
	} else {
		/* Enable root translation when Data is a separate writable volume. */
		WRITE_ONCE(macho_sandbox_root_translation, true);
	}
	path_put(&data);
out:
	path_put(&root);
	fput(exe);
	return ret;
}

/* 25F71 sandbox_check(getpid(), "syscall-unix", NO_REPORT | SYSCALL_NUMBER, SYS_dup). */
static long macho_sandbox_dup_check(const void __user *argument)
{
	struct {
		u64 result, pid, operation, filter, number, flags;
		u64 reserved[14];
	} query;
	char operation[sizeof("syscall-unix")];
	struct task_struct *thread;
	bool filtered = false;

	if (copy_from_user(&query, argument, sizeof(query)))
		return -EFAULT;
	if (query.pid != task_tgid_vnr(current) || query.filter != 0x41 ||
	    query.number != 41 || query.flags != 1 ||
	    memchr_inv(query.reserved, 0, sizeof(query.reserved)) ||
	    !macho_mm_pidversion(current->mm))
		return -ENOSYS;
	if (strncpy_from_user(operation, u64_to_user_ptr(query.operation), sizeof(operation)) !=
	    sizeof(operation) - 1 || strcmp(operation, "syscall-unix"))
		return -ENOSYS;

	/*
	 * The compatibility layer supports ordinary dup and currently installs
	 * no Seatbelt profiles. Per-fd restrictions are checked by dup itself.
	 * A process subject to a Linux syscall filter needs a policy backend.
	 */
	rcu_read_lock();
	for_each_thread(current, thread) {
		if (seccomp_mode(&thread->seccomp) != SECCOMP_MODE_DISABLED ||
		    test_task_syscall_work(thread, SYSCALL_USER_DISPATCH)) {
			filtered = true;
			break;
		}
	}
	rcu_read_unlock();
	if (filtered)
		return -EOPNOTSUPP;
	return put_user(0ULL, (u64 __user *)u64_to_user_ptr(query.result));
}

static long macho_sandbox_parent_write(int descriptor)
{
	CLASS(fd_raw, file)(descriptor);
	const struct path *path;
	struct path parent;
	int ret;

	if (fd_empty(file))
		return -EBADF;
	path = &fd_file(file)->f_path;

	/* 25F71 0x102 requests W_OK on the vnode's parent. */
	if (!d_is_reg(path->dentry))
		return -EOPNOTSUPP;
	if (IS_ROOT(path->dentry) || d_unlinked(path->dentry))
		return -ENOENT;
	parent.mnt = path->mnt;
	parent.dentry = dget_parent(path->dentry);
	ret = path_permission(&parent, MAY_WRITE | MAY_ACCESS);
	if (!ret && __mnt_is_readonly(parent.mnt))
		ret = -EROFS;
	dput(parent.dentry);
	return ret;
}

static long macho_sandbox_check(const void __user *argument);

static long macho_sandbox_rootless_label(const void __user *argument)
{
	struct {
		s64 fd;
		u64 label;
	} request;
	char label[MACHO_ROOTLESS_CLASS_MAX];
	const struct path *path;
	struct mnt_idmap *idmap;
	struct inode *inode;
	__le32 flags = 0;
	ssize_t fsize;
	long len = 0;
	int err;

	if (copy_from_user(&request, argument, sizeof(request)))
		return -EFAULT;
	if (request.fd < 0 || request.fd > INT_MAX)
		return -EBADF;
	/* Accept an O_PATH descriptor as used for Darwin O_EXEC. */
	CLASS(fd_raw, f)(request.fd);
	if (fd_empty(f))
		return -EBADF;
	if (request.label) {
		len = strncpy_from_user(label, u64_to_user_ptr(request.label), sizeof(label));
		if (len < 0)
			return len;
		if (len == sizeof(label))
			return -ENAMETOOLONG;
	}
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) && !capable(CAP_SYS_ADMIN)) {
		pr_notice_ratelimited("macho-stub: Sandbox rootless label pid=%d comm=%s: simulated success, storage-class policy unenforced\n",
				      task_tgid_vnr(current), current->comm);
		return 0;
	}

	path = &fd_file(f)->f_path;
	inode = d_inode(path->dentry);
	err = mnt_want_write(path->mnt);
	if (err)
		return err;
	idmap = mnt_idmap(path->mnt);
	inode_lock(inode);
	err = __vfs_setxattr(idmap, path->dentry, inode, MACHO_ROOTLESS_XATTR,
			     label, len, 0);
	if (err == -EOPNOTSUPP)
		err = 0;
	if (!err && ((inode->i_sb->s_iflags & SB_I_MACHO_BSD_FLAGS) ||
		     macho_recovery_metadata_volume(inode->i_sb))) {
		fsize = __vfs_getxattr(path->dentry, inode,
				       XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
				       &flags, sizeof(flags));
		if (fsize != sizeof(flags))
			flags = 0;
		flags = cpu_to_le32(le32_to_cpu(flags) | DARWIN_SF_RESTRICTED);
		(void)__vfs_setxattr(idmap, path->dentry, inode,
				     XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
				     &flags, sizeof(flags), 0);
	}
	inode_unlock(inode);
	mnt_drop_write(path->mnt);
	return err;
}

static long macho_debug_sandbox_named(const void __user *argument, bool apply)
{
	struct {
		u64 name, container, path_length;
	} request;
	char name[256];
	long length;

	if (!macho_recovery_debug_sandbox_profiles())
		return -ENOSYS;
	/* The query takes only the first word, a pointer to the profile name. */
	if (copy_from_user(&request, argument,
			   apply ? sizeof(request) : sizeof(request.name)))
		return -EFAULT;
	length = strncpy_from_user(name, u64_to_user_ptr(request.name), sizeof(name));
	if (length < 0)
		return length;
	if (!length)
		return -EINVAL;
	if (length == sizeof(name))
		return -ENAMETOOLONG;
	if (!apply)
		return 0;

	if (request.path_length) {
		if (request.path_length > PATH_MAX)
			return -ENAMETOOLONG;
		length = strnlen_user(u64_to_user_ptr(request.container), request.path_length);
		if (!length)
			return -EFAULT;
		if (length <= 1 || length != request.path_length)
			return -EINVAL;
	} else if (request.container) {
		return -EINVAL;
	}
	pr_notice_ratelimited("macho-debug: Sandbox apply named profile %s pid=%d comm=%s: simulated success, profile unenforced\n",
			      name, task_tgid_vnr(current), current->comm);
	return 0;
}

/* Policy is deferred: these calls neither install labels nor grant exceptions. */
static long macho_sandbox_container_stub(int operation, const void __user *argument)
{
	u64 request[5] = {};
	size_t size = sizeof(request[0]);
	s64 descriptor;

	if (operation == DARWIN_SANDBOX_CONTAINER_EXCEPTION)
		size = sizeof(request);
	else if (operation == DARWIN_SANDBOX_CONTAINER_PROTECTION)
		size = 2 * sizeof(request[0]);
	if (copy_from_user(request, argument, size))
		return -EFAULT;
	descriptor = request[0];
	if (descriptor < 0 || descriptor > INT_MAX)
		return -EBADF;
	/* The original wrappers also accept O_EXEC directories (Linux O_PATH). */
	CLASS(fd_raw, f)(descriptor);
	if (fd_empty(f))
		return -EBADF;
	if (operation == DARWIN_SANDBOX_CONTAINER_EXCEPTION) {
		/* Signing identifier and team are optional NUL strings. */
		for (unsigned int i = 3; i < ARRAY_SIZE(request); i++)
			if (request[i] && !strnlen_user(u64_to_user_ptr(request[i]), LONG_MAX))
				return -EFAULT;
	}
	if (operation == DARWIN_SANDBOX_CONTAINER_PROTECTION) {
		if (!request[1])
			return -EINVAL;
		return put_user(0ULL, (u64 __user *)u64_to_user_ptr(request[1]));
	}
	return 0;
}

long macho_mac_syscall(const char __user *policy, int operation, const void __user *argument)
{
	/* Both 25F71 x86_64 libsystem_sandbox wrappers use these five words. */
	struct {
		s64 pid;
		u64 version, buffer, capacity, check_version;
	} query;
	bool extension = operation >= DARWIN_SANDBOX_EXTENSION_ISSUE &&
			 operation <= DARWIN_SANDBOX_EXTENSION_RELEASE;
	bool container = operation == DARWIN_SANDBOX_CONTAINER_EXCEPTION ||
			 (operation >= DARWIN_SANDBOX_REGISTER_CONTAINER &&
			  operation <= DARWIN_SANDBOX_CONTAINER_PROTECTION);
	char name[32];
	long length;
	int sb_err;

	length = strncpy_from_user(name, policy, sizeof(name));
	if (length < 0)
		return length;
	if (length == sizeof(name))
		return -ENAMETOOLONG;

	sb_err = macho_sandbox_check_mac_syscall(name, operation);
	if (sb_err)
		return sb_err;

	if (!strcmp(name, "AMFI"))
		return macho_amfi_mac_syscall(operation, argument);
	if (!strcmp(name, "Quarantine"))
		return macho_quarantine_mac_syscall(operation, argument);

	if (strcmp(name, "Sandbox")) {
		pr_debug_ratelimited("mac-syscall-unknown: pid=%d comm=%s policy=%s op=%d\n",
				     task_tgid_vnr(current), current->comm,
				     name, operation);
		return -ENOPKG;
	}

	{
		bool sb_handled = false;
		long sb_ret = macho_sandbox_mac_syscall(operation, argument,
							&sb_handled);

		if (sb_handled)
			return sb_ret;
	}
	if (operation != DARWIN_SANDBOX_APPLY &&
	    operation != DARWIN_SANDBOX_APPLY_NAMED &&
	    operation != DARWIN_SANDBOX_QUERY_NAMED &&
	    operation != DARWIN_SANDBOX_CHECK &&
	    operation != DARWIN_SANDBOX_CONTAINER_PATH &&
	    operation != DARWIN_SANDBOX_PATTERN_SET &&
	    operation != DARWIN_SANDBOX_ENABLE_ROOT_TRANSLATION &&
	    operation != DARWIN_SANDBOX_PASSTHROUGH_ACCESS &&
	    operation != DARWIN_SANDBOX_SET_ROOTLESS_LABEL &&
	    !extension && !container) {
		pr_debug_ratelimited("mac-sandbox-unknown: pid=%d comm=%s op=%d\n",
				     task_tgid_vnr(current), current->comm,
				     operation);
		return -ENOSYS;
	}
	if (extension)
		return -ENOSYS;
	if (container)
		return macho_sandbox_container_stub(operation, argument);
	if (operation == DARWIN_SANDBOX_SET_ROOTLESS_LABEL)
		return macho_sandbox_rootless_label(argument);
	if (operation == DARWIN_SANDBOX_APPLY_NAMED || operation == DARWIN_SANDBOX_QUERY_NAMED)
		return macho_debug_sandbox_named(argument, operation == DARWIN_SANDBOX_APPLY_NAMED);
	if (operation == DARWIN_SANDBOX_APPLY) {
		struct {
			u64 rules, length, container, path_length;
		} profile;

		if (copy_from_user(&profile, argument, sizeof(profile)))
			return -EFAULT;
		/* Temporary success for any readable blob and optional container. */
		if (fault_in_readable(u64_to_user_ptr(profile.rules), profile.length) ||
		    fault_in_readable(u64_to_user_ptr(profile.container), profile.path_length))
			return -EFAULT;
		pr_notice_ratelimited("macho-stub: Sandbox apply pid=%d comm=%s rules_size=%llu: simulated success, profile unenforced\n",
				      task_tgid_vnr(current), current->comm, profile.length);
		return 0;
	}
	if (operation == DARWIN_SANDBOX_PATTERN_SET) {
		/* sandboxd publishes each sandcastle path-pattern set as { set, data, length }. */
		struct {
			u64 set, data, length;
		} patterns;

		if (copy_from_user(&patterns, argument, sizeof(patterns)))
			return -EFAULT;
		if (patterns.data && fault_in_readable(u64_to_user_ptr(patterns.data),
						       patterns.length))
			return -EFAULT;
		/*
		 * Temporary stub: accept the replacement without storing it. Sandbox
		 * profiles are unenforced, so no path check consumes these patterns.
		 * TODO: keep per-set patterns once Sandbox path policy is implemented.
		 */
		pr_notice_once("macho-stub: Sandbox sandcastle pattern sets accepted, unenforced\n");
		return 0;
	}
	if (operation == DARWIN_SANDBOX_CHECK)
		return macho_sandbox_check(argument);
	if (operation == DARWIN_SANDBOX_ENABLE_ROOT_TRANSLATION)
		return macho_sandbox_enable_root_translation();
	if (operation == DARWIN_SANDBOX_PASSTHROUGH_ACCESS) {
		struct {
			s64 fd;
			u64 access;
		} request;

		if (copy_from_user(&request, argument, sizeof(request)))
			return -EFAULT;
		if (request.fd < 0 || request.fd > INT_MAX || (request.access & ~0x107ULL))
			return -EINVAL;
		if (request.access != 0x102)
			return -ENOSYS;
		return macho_sandbox_parent_write(request.fd);
	}
	if (copy_from_user(&query, argument, sizeof(query)))
		return -EFAULT;
	if (!query.buffer || !query.capacity || query.pid <= 0 || query.pid > INT_MAX ||
	    query.check_version > 1 || (!query.check_version && query.version))
		return -EINVAL;
	if (!access_ok(u64_to_user_ptr(query.buffer), query.capacity))
		return -EFAULT;

	if (query.pid == task_tgid_vnr(current)) {
		struct mm_struct *mm = current->mm;
		u32 version = darwin_mm_is_macho(mm) ?
			      macho_mm_pidversion(mm) : 0;

		if (!version || (query.check_version == 1 && query.version != version))
			return -ESRCH;
	} else {
		struct task_struct *leader, *thread;
		struct mm_struct *mm = NULL;
		const struct cred *cred;
		u32 version;
		long ret;

		rcu_read_lock();
		leader = find_task_by_vpid(query.pid);
		if (!leader || !thread_group_leader(leader) ||
		    task_active_pid_ns(leader) != task_active_pid_ns(current) ||
		    !atomic_read(&leader->signal->live)) {
			rcu_read_unlock();
			return -ESRCH;
		}
		for_each_thread(leader, thread) {
			if (!macho_thread_is_user(thread) || READ_ONCE(thread->exit_state) ||
			    (READ_ONCE(thread->flags) & PF_EXITING))
				continue;
			task_lock(thread);
			if (thread->mm && mmget_not_zero(thread->mm)) {
				mm = thread->mm;
				task_unlock(thread);
				break;
			}
			task_unlock(thread);
		}
		if (!mm) {
			rcu_read_unlock();
			return -ESRCH;
		}
		cred = get_cred(macho_task_cred_rcu(thread));
		rcu_read_unlock();

		version = darwin_mm_is_macho(mm) ? macho_mm_pidversion(mm) : 0;
		if (cred->user_ns != current_user_ns())
			ret = -EPERM;
		else if (!version || (query.check_version == 1 && query.version != version))
			ret = -ESRCH;
		else
			ret = -EOPNOTSUPP;
		put_cred(cred);
		mmput(mm);
		return ret;
	}

	/*
	 * Native 25F71 reports ENOTSUP without writing a path when a live
	 * process has no attached Darwin sandbox container.
	 */
	return -EOPNOTSUPP;
}

struct macho_proc_bsdinfo {
	u32 flags, status, xstatus, pid, ppid;
	u32 uid, gid, ruid, rgid, svuid, svgid, reserved;
	char comm[16], name[32];
	u32 nfiles, pgid, jobc, tty_dev, tty_pgid;
	s32 nice;
	u64 start_sec, start_usec;
};

static_assert(sizeof(struct macho_proc_bsdinfo) == 136);
static_assert(offsetof(struct macho_proc_bsdinfo, start_sec) == 120);

struct macho_proc_bsdshortinfo {
	u32 pid, ppid, pgid, status;
	char comm[16];
	u32 flags, uid, gid, ruid, rgid, svuid, svgid, reserved;
};

static_assert(sizeof(struct macho_proc_bsdshortinfo) == 64);
static_assert(offsetof(struct macho_proc_bsdshortinfo, flags) == 32);

static struct tty_struct *macho_proc_tty(struct task_struct *task)
{
	struct tty_struct *tty = NULL;
	unsigned long flags;

	if (same_thread_group(task, current))
		return get_current_tty();
	if (lock_task_sighand(task, &flags)) {
		tty = tty_kref_get(task->signal->tty);
		unlock_task_sighand(task, &flags);
	}
	return tty;
}

static bool macho_proc_listpid_matches(struct task_struct *task, struct pid_namespace *ns,
				      u32 type, u32 typeinfo)
{
	switch (type) {
	case DARWIN_PROC_ALL_PIDS:
		return true;
	case DARWIN_PROC_PGRP_ONLY:
		return task_pgrp_nr_ns(task, ns) == (pid_t)typeinfo;
	case DARWIN_PROC_TTY_ONLY: {
		struct tty_struct *tty = macho_proc_tty(task);
		dev_t dev;

		if (!tty)
			return false;
		dev = tty_devnum(tty);
		tty_kref_put(tty);
		return macho_dev_encodable(dev) && macho_device_number(dev) == typeinfo;
	}
	case DARWIN_PROC_UID_ONLY:
	case DARWIN_PROC_RUID_ONLY: {
		const struct cred *cred = macho_task_cred_rcu(task);
		kuid_t uid = type == DARWIN_PROC_UID_ONLY ? cred->euid : cred->uid;

		return from_kuid_munged(current_user_ns(), uid) == typeinfo;
	}
	case DARWIN_PROC_PPID_ONLY:
		if (task_ppid_nr_ns(task, ns) == (pid_t)typeinfo)
			return true;
		/* A traced process also matches its debugger's parent relationship. */
		return READ_ONCE(task->ptrace) &&
		       task_tgid_nr_ns(rcu_dereference(task->parent), ns) == (pid_t)typeinfo;
	case DARWIN_PROC_KDBG_ONLY:
		/* No Darwin per-process kdebug selection has been implemented. */
		return false;
	default:
		return false;
	}
}

static size_t macho_collect_proc_pids(struct pid_namespace *ns, u32 type, u32 typeinfo,
				      pid_t *pids, size_t capacity, bool zombies)
{
	size_t count = 0;
	int nr = 1;

	while (count < capacity) {
		struct task_struct *task;
		struct pid *pid;

		rcu_read_lock();
		pid = find_ge_pid(nr, ns);
		if (!pid) {
			rcu_read_unlock();
			break;
		}
		nr = pid_nr_ns(pid, ns);
		task = pid_task(pid, PIDTYPE_TGID);
		if (task && !(READ_ONCE(task->flags) & PF_KTHREAD)) {
			/* A dead leader with remaining threads still represents a live group. */
			bool zombie = pids && READ_ONCE(task->exit_state) && thread_group_empty(task);

			if (zombie == zombies &&
			    macho_proc_listpid_matches(task, ns, type, typeinfo)) {
				if (pids)
					pids[count] = nr;
				count++;
			}
		}
		rcu_read_unlock();
		nr++;
	}
	if (!zombies && count < capacity) {
		rcu_read_lock();
		/* Darwin also lists kernel_task (PID 0). */
		if (macho_proc_listpid_matches(&init_task, ns, type, typeinfo)) {
			if (pids)
				pids[count] = 0;
			count++;
		}
		rcu_read_unlock();
	}
	return count;
}

long macho_proc_listpids(u32 type, u32 typeinfo, void __user *buffer, u32 size)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	const size_t headroom = 20;
	size_t capacity = size / sizeof(pid_t), count;
	pid_t *pids;
	long bytes;

	bytes = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_LISTPIDS, false);
	if (bytes)
		return bytes;
	if (buffer && !capacity)
		return -ENOMEM;

	/* The size hint covers the process table regardless of the filter. */
	if (!buffer || capacity > headroom) {
		count = macho_collect_proc_pids(ns, DARWIN_PROC_ALL_PIDS, 0, NULL,
						INT_MAX / sizeof(*pids) - headroom, false);
		if (!buffer)
			return (count + headroom) * sizeof(*pids);
		capacity = min(capacity, count + headroom);
	}

	pids = kvmalloc_array(capacity, sizeof(*pids), GFP_KERNEL);
	if (!pids)
		return -ENOMEM;
	/* Keep group membership and exit state stable across both passes. */
	read_lock(&tasklist_lock);
	count = macho_collect_proc_pids(ns, type, typeinfo, pids, capacity, false);
	count += macho_collect_proc_pids(ns, type, typeinfo, pids + count,
					 capacity - count, true);
	read_unlock(&tasklist_lock);
	bytes = count * sizeof(*pids);
	if (copy_to_user(buffer, pids, bytes))
		bytes = -EFAULT;
	kvfree(pids);
	return bytes;
}

static int macho_proc_job_control(struct macho_proc_bsdinfo *info, struct task_struct *leader,
				  pid_t pid, bool short_form)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct tty_struct *tty = short_form ? NULL : macho_proc_tty(leader);
	struct task_struct *member;
	struct pid *group, *session;

	rcu_read_lock();
	if (!same_thread_group(leader, current) &&
	    (task_tgid_nr_ns(leader, ns) != pid || !atomic_read(&leader->signal->live))) {
		rcu_read_unlock();
		tty_kref_put(tty);
		return -ESRCH;
	}
	info->pid = pid;
	group = task_pgrp(leader);
	session = task_session(leader);
	info->ppid = task_tgid_nr_ns(rcu_dereference(leader->real_parent), ns);
	info->pgid = pid_nr_ns(group, ns);
	if (short_form) {
		if (READ_ONCE(leader->signal->tty))
			info->flags |= DARWIN_PROC_FLAG_CONTROLT;
		rcu_read_unlock();
		return 0;
	}
	if (task_tgid(leader) == session)
		info->flags |= DARWIN_PROC_FLAG_SLEADER;
	do_each_pid_task(group, PIDTYPE_PGID, member) {
		struct task_struct *parent = rcu_dereference(member->real_parent);
		bool member_zombie = READ_ONCE(member->exit_state) &&
				     thread_group_leader(member) &&
				     READ_ONCE(member->thread_node.next) ==
				     &member->signal->thread_head;

		if (!member_zombie && !is_global_init(parent) &&
		    task_session(parent) == session && task_pgrp(parent) != group)
			info->jobc++;
	} while_each_pid_task(group, PIDTYPE_PGID, member);
	rcu_read_unlock();

	if (tty)
		info->flags |= DARWIN_PROC_FLAG_CONTROLT;

	info->tty_dev = U32_MAX;
	if (tty) {
		struct pid *foreground = tty_get_pgrp(tty);
		dev_t dev = tty_devnum(tty);

		info->flags |= DARWIN_PROC_FLAG_CTTY;
		if (macho_dev_encodable(dev))
			info->tty_dev = macho_device_number(dev);
		info->tty_pgid = pid_nr_ns(foreground, ns);
		put_pid(foreground);
		tty_kref_put(tty);
	}
	return 0;
}

static int macho_fill_bsdinfo(struct macho_proc_bsdinfo *info, struct task_struct *leader,
			      struct mm_struct *mm, const struct cred *cred, pid_t pid, bool short_form)
{
	struct timespec64 start;
	bool self = same_thread_group(leader, current);
	struct task_struct *files_task;
	struct file *exe;
	unsigned int signal_flags = READ_ONCE(leader->signal->flags);
	int ret;

	/* Sleeping threads do not change XNU's process-wide p_stat. */
	if (!mm || READ_ONCE(leader->exit_state)) {
		info->status = DARWIN_PROC_SZOMB;
		info->xstatus = READ_ONCE(leader->exit_code);
	} else {
		info->status = (signal_flags & SIGNAL_STOP_STOPPED) ? DARWIN_PROC_SSTOP : DARWIN_PROC_SRUN;
	}
	info->flags = DARWIN_PROC_FLAG_LP64;
	if (READ_ONCE(leader->ptrace) ||
	    (same_thread_group(leader, current) && READ_ONCE(current->ptrace)))
		info->flags |= DARWIN_PROC_FLAG_TRACED;
	if (!mm || (signal_flags & SIGNAL_GROUP_EXIT) || READ_ONCE(leader->exit_state))
		info->flags |= DARWIN_PROC_FLAG_INEXIT;
	if (READ_ONCE(leader->vfork_done))
		info->flags |= DARWIN_PROC_FLAG_PPWAIT;
	if (!(READ_ONCE(leader->flags) & PF_FORKNOEXEC))
		info->flags |= DARWIN_PROC_FLAG_EXEC;
	if (mm) {
		if (READ_ONCE(darwin_mm_ro(mm)->process_type) == MACHO_SPAWN_APP_DEFAULT)
			info->flags |= DARWIN_PROC_FLAG_APPLICATION;
		if (macho_task_importance_donor(mm))
			info->flags |= DARWIN_PROC_FLAG_IMPORTANCE_DONOR;
		if (READ_ONCE(darwin_mm_ro(mm)->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE) {
			info->flags |= DARWIN_PROC_FLAG_ADAPTIVE;
			if (macho_ipc_watch_assertions(mm))
				info->flags |= DARWIN_PROC_FLAG_ADAPTIVE_IMPORTANT |
					       DARWIN_PROC_FLAG_IMPORTANCE_DONOR;
		}
	}

	info->uid = from_kuid_munged(current_user_ns(), cred->euid);
	info->gid = from_kgid_munged(current_user_ns(), cred->egid);
	info->ruid = from_kuid_munged(current_user_ns(), cred->uid);
	info->rgid = from_kgid_munged(current_user_ns(), cred->gid);
	info->svuid = from_kuid_munged(current_user_ns(), cred->suid);
	info->svgid = from_kgid_munged(current_user_ns(), cred->sgid);

	get_task_comm(info->comm, leader);
	ret = macho_proc_job_control(info, leader, pid, short_form);
	if (ret || short_form)
		return ret;

	exe = mm ? get_mm_exe_file(mm) : NULL;
	if (exe) {
		struct name_snapshot name;

		take_dentry_name_snapshot(&name, exe->f_path.dentry);
		strscpy(info->name, name.name.name, sizeof(info->name));
		release_dentry_name_snapshot(&name);
		fput(exe);
	}

	files_task = self ? current : macho_get_live_thread(leader);
	if (files_task) {
		task_lock(files_task);
		if (files_task->files) {
			rcu_read_lock();
			/* Darwin reports allocated slots, including currently unused slots. */
			info->nfiles = files_fdtable(files_task->files)->max_fds;
			rcu_read_unlock();
		}
		task_unlock(files_task);
		if (!self)
			put_task_struct(files_task);
	}
	info->nice = task_nice(leader);
	getboottime64(&start);
	timespec64_add_ns(&start, leader->start_boottime);
	info->start_sec = start.tv_sec;
	info->start_usec = start.tv_nsec / NSEC_PER_USEC;
	return 0;
}

struct macho_proc_target {
	struct task_struct *task, *thread;
	struct mm_struct *mm;
	const struct cred *cred;
};

static int macho_lock_proc_target_ext(pid_t pid, struct macho_proc_target *target, bool check_euid)
{
	struct task_struct *task, *thread;
	struct mm_struct *mm;
	const struct cred *cred;
	bool unchanged;
	int ret;

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task && thread_group_leader(task))
		get_task_struct(task);
	else
		task = NULL;
	rcu_read_unlock();
	if (!task)
		return -ESRCH;
	ret = darwin_wait_exec_ready(task);
	if (ret)
		goto put_task;
	ret = down_read_killable(&task->signal->exec_update_lock);
	if (ret)
		goto put_task;

	ret = -ESRCH;
	if (!thread_group_leader(task) || task_tgid_vnr(task) != pid)
		goto unlock;
	/* Exit can detach the target's PID independently of exec_update_lock. */
	rcu_read_lock();
	unchanged = task_active_pid_ns(task) == task_active_pid_ns(current);
	rcu_read_unlock();
	if (!unchanged)
		goto unlock;
	ret = -ESRCH;
	thread = macho_get_live_thread(task);
	if (!thread)
		goto unlock;
	cred = macho_get_task_cred(thread);
	ret = -EPERM;
	if (cred->user_ns != current_user_ns())
		goto put_cred;
	if (check_euid &&
	    ((!uid_eq(current_euid(), cred->euid) &&
	      !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) ||
	     !ptrace_may_access(thread, PTRACE_MODE_READ_REALCREDS)))
		goto put_cred;
	/* Report only the credentials covered by the access check. */
	rcu_read_lock();
	unchanged = macho_task_cred_rcu(thread) == cred;
	rcu_read_unlock();
	if (!unchanged)
		goto put_cred;

	ret = -ESRCH;
	mm = get_task_mm(thread);
	if (!mm)
		goto put_cred;
	ret = -EOPNOTSUPP;
	if (darwin_mm_is_macho(mm) && macho_mm_pidversion(mm)) {
		target->task = task;
		target->mm = mm;
		target->cred = cred;
		target->thread = thread;
		return 0;
	}
	mmput(mm);
put_cred:
	put_cred(cred);
	put_task_struct(thread);
unlock:
	up_read(&task->signal->exec_update_lock);
put_task:
	put_task_struct(task);
	return ret;
}

static int macho_lock_proc_target(pid_t pid, struct macho_proc_target *target)
{
	return macho_lock_proc_target_ext(pid, target, false);
}

static void macho_unlock_proc_target(struct macho_proc_target *target)
{
	up_read(&target->task->signal->exec_update_lock);
	mmput(target->mm);
	put_cred(target->cred);
	put_task_struct(target->thread);
	put_task_struct(target->task);
}

static int macho_verify_target_ext_id(struct task_struct *task, struct mm_struct *mm,
				      u32 ext_flags, u64 ext_id)
{
	struct macho_proc_identity identity = {};
	u32 cmp = ext_flags & (DARWIN_PIF_COMPARE_IDVERSION | DARWIN_PIF_COMPARE_UNIQUEID);
	int ret;

	if (!cmp)
		return 0;
	if (!mm)
		return -ESRCH;
	ret = macho_fill_proc_identity(task, mm, &identity);
	if (ret)
		return ret == -EOPNOTSUPP ? -ESRCH : ret;
	if ((cmp & DARWIN_PIF_COMPARE_IDVERSION) && identity.pidversion != ext_id)
		return -ESRCH;
	if ((cmp & DARWIN_PIF_COMPARE_UNIQUEID) && identity.uniqueid != ext_id)
		return -ESRCH;
	return 0;
}

static int macho_lock_proc_target_ext_id(pid_t pid, struct macho_proc_target *target,
					 bool check_euid, u32 ext_flags, u64 ext_id)
{
	int ret = macho_lock_proc_target_ext(pid, target, check_euid);

	if (ret)
		return ret;
	ret = macho_verify_target_ext_id(target->thread, target->mm, ext_flags, ext_id);
	if (ret) {
		macho_unlock_proc_target(target);
		return ret;
	}
	return 0;
}

enum {
	MACHO_LEDGER_INFO = 0,
	MACHO_LEDGER_ENTRY_INFO = 1,
	MACHO_LEDGER_TEMPLATE_INFO = 2,
	MACHO_LEDGER_ENTRY_INFO_V2 = 4,
};

struct macho_ledger_info {
	char name[32];
	s64 id, entries;
};

struct macho_ledger_entry {
	s64 balance, credit, debit;
	u64 limit, refill_period, last_refill;
};

struct macho_ledger_entry_v2 {
	struct macho_ledger_entry entry;
	s64 lifetime_max;
	u64 reserved[4];
};

static_assert(sizeof(struct macho_ledger_info) == 48);
static_assert(sizeof(struct macho_ledger_template_entry) == 96);
static_assert(sizeof(struct macho_ledger_entry) == 48);
static_assert(sizeof(struct macho_ledger_entry_v2) == 88);

static int macho_ledger_cpu_entry(struct task_struct *task, struct macho_ledger_entry_v2 *result)
{
	struct task_cputime times;

	/* XNU rolls the old task's CPU accounting into the new ledger on exec. */
	thread_group_cputime(task, &times);
	if (times.sum_exec_runtime > S64_MAX)
		return -EOVERFLOW;
	result->entry.credit = times.sum_exec_runtime;
	result->entry.balance = times.sum_exec_runtime;
	/* Guest process CPU accounting has no task-wide ledger refill limit. */
	result->entry.limit = S64_MAX;
	result->entry.last_refill = ktime_get_raw_ns();
	result->lifetime_max = -1;
	return 0;
}

int macho_ledger(int command, u64 arg1, u64 arg2, u64 arg3)
{
	struct macho_ledger_info info = {
		.name = "Per-task ledger",
		.entries = ARRAY_SIZE(macho_ledger_template),
	};
	struct macho_ledger_entry_v2 entry = {};
	struct macho_proc_target target;
	s32 __user *count_ptr;
	s32 count = 0;
	u64 id;
	size_t size;
	int error;

	switch (command) {
	case MACHO_LEDGER_INFO:
		count_ptr = NULL;
		break;
	case MACHO_LEDGER_ENTRY_INFO:
	case MACHO_LEDGER_ENTRY_INFO_V2:
		count_ptr = u64_to_user_ptr(arg3);
		break;
	case MACHO_LEDGER_TEMPLATE_INFO:
		count_ptr = u64_to_user_ptr(arg2);
		break;
	default:
		return -EINVAL;
	}
	if (command != MACHO_LEDGER_INFO && get_user(count, count_ptr))
		return -EFAULT;
	if (count < 0)
		return -EINVAL;
	if (command == MACHO_LEDGER_TEMPLATE_INFO) {
		count = min_t(s32, count, ARRAY_SIZE(macho_ledger_template));
		if (count && copy_to_user(u64_to_user_ptr(arg1), macho_ledger_template,
					 count * sizeof(macho_ledger_template[0])))
			return -EFAULT;
		return put_user(count, count_ptr);
	}

	error = macho_lock_proc_target((pid_t)arg1, &target);
	if (error)
		return error;
	error = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_LEDGER,
					   same_thread_group(target.task, current));
	if (error) {
		macho_unlock_proc_target(&target);
		return error;
	}
	if (command == MACHO_LEDGER_INFO) {
		id = macho_mm_ledger_id(target.mm);
		macho_unlock_proc_target(&target);
		if (!id)
			return -ENOENT;
		if (id > S64_MAX)
			return -EOVERFLOW;
		info.id = id;
		return copy_to_user(u64_to_user_ptr(arg2), &info, sizeof(info)) ? -EFAULT : 0;
	}
	if (count > 1)
		error = -ENOTSUPP;
	else if (count)
		error = macho_ledger_cpu_entry(target.task, &entry);
	macho_unlock_proc_target(&target);
	if (error)
		return error;
	size = command == MACHO_LEDGER_ENTRY_INFO_V2 ? sizeof(entry) : sizeof(entry.entry);
	if (count && copy_to_user(u64_to_user_ptr(arg2), &entry, size))
		return -EFAULT;
	return put_user(count, count_ptr);
}

struct macho_sandbox_query {
	u64 result, pid, operation, filter, value, flags;
};

static int macho_rootless_path_trusted(const struct path *path, const char *label, long length)
{
	struct super_block *sb = d_inode(path->dentry)->i_sb;
	bool has_bsd_flags = (sb->s_iflags & SB_I_MACHO_BSD_FLAGS) ||
			     macho_recovery_metadata_volume(sb);
	struct dentry *cur = dget(path->dentry);
	char stored[MACHO_ROOTLESS_CLASS_MAX];
	int verdict = -1;

	while (cur) {
		struct inode *inode = d_inode(cur);
		struct dentry *parent;
		__le32 flags;
		ssize_t size;

		if (inode) {
			size = __vfs_getxattr(cur, inode, MACHO_ROOTLESS_XATTR,
					      stored, sizeof(stored));
			if (size < 0 && size != -ENODATA && size != -EOPNOTSUPP) {
				dput(cur);
				return size;
			}
			if (size >= 0) {
				if (label)
					verdict = (size == length &&
						   (!length || !memcmp(stored, label, length)));
				else
					verdict = !memchr(stored, '\0', size);
				break;
			}
			if (!label && has_bsd_flags) {
				size = __vfs_getxattr(cur, inode,
						      XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
						      &flags, sizeof(flags));
				if (size < 0 && size != -ENODATA && size != -EOPNOTSUPP) {
					dput(cur);
					return size;
				}
				if (size == sizeof(flags) &&
				    (le32_to_cpu(flags) & DARWIN_SF_RESTRICTED)) {
					verdict = 1;
					break;
				}
			}
		}
		if (cur == path->mnt->mnt_root || IS_ROOT(cur))
			break;
		parent = dget_parent(cur);
		dput(cur);
		if (parent == cur) {
			dput(parent);
			cur = NULL;
			break;
		}
		cur = parent;
	}
	dput(cur);
	if (verdict >= 0)
		return verdict;
	if (!label && macho_recovery_verity_volume(sb))
		return 1;
	return 0;
}

static long macho_rootless_query(const struct macho_sandbox_query *query,
				const void __user *argument)
{
	struct {
		u64 reserved, label;
	} suffix;
	u64 __user *result = u64_to_user_ptr(query->result);
	char label[MACHO_ROOTLESS_CLASS_MAX];
	const char *requested = NULL;
	struct path path;
	long length = 0;
	int trusted;

	if (copy_from_user(&suffix, (const u8 __user *)argument + sizeof(*query),
			   sizeof(suffix)))
		return -EFAULT;
	if (suffix.reserved)
		return -EINVAL;
	if (suffix.label) {
		length = strncpy_from_user(label, u64_to_user_ptr(suffix.label), sizeof(label));
		if (length < 0)
			return length;
		if (length == sizeof(label))
			return -ENAMETOOLONG;
		requested = label;
	}
	if (query->filter == DARWIN_ROOTLESS_FILTER_FD) {
		if (query->value > INT_MAX)
			return -EBADF;
		CLASS(fd_raw, f)(query->value);
		if (fd_empty(f))
			return -EBADF;
		trusted = macho_rootless_path_trusted(&fd_file(f)->f_path, requested, length);
	} else {
		int error;

		if (!query->value)
			return -EINVAL;
		error = user_path_at(AT_FDCWD, u64_to_user_ptr(query->value),
				     LOOKUP_FOLLOW, &path);
		/*
		 * A failed pathname lookup is a Darwin errno in the result
		 * word. Keep faults copying the request as syscall errors.
		 */
		if (error == -EFAULT || error == -ENOMEM)
			return error;
		if (error)
			return put_user((u64)macho_errno(error), result);
		trusted = macho_rootless_path_trusted(&path, requested, length);
		path_put(&path);
	}
	if (trusted < 0)
		return trusted;
	return put_user((u64)trusted, result);
}

static long macho_sandbox_check(const void __user *argument)
{
	struct macho_sandbox_query query;
	long ret;

	if (copy_from_user(&query, argument, sizeof(query)))
		return -EFAULT;
	if (query.pid == 1 && query.flags == DARWIN_ROOTLESS_QUERY_FLAGS &&
	    (query.filter == DARWIN_ROOTLESS_FILTER_PATH || query.filter == DARWIN_ROOTLESS_FILTER_FD)) {
		char operation[sizeof("file-write-data")];
		long length;

		length = strncpy_from_user(operation, u64_to_user_ptr(query.operation),
					   sizeof(operation));
		if (length < 0)
			return length;
		if (length == sizeof(operation) - 1 && !strcmp(operation, "file-write-data"))
			return macho_rootless_query(&query, argument);
	}
	if (!macho_recovery_debug_sandbox_queries())
		return macho_sandbox_dup_check(argument);
	/*
	 * Zero allows named policy queries and reports no sandbox restrictions
	 * for a NULL-operation status query. Do not maintain an operation
	 * allowlist while profiles themselves are intentionally unenforced.
	 */
	ret = put_user(0ULL, (u64 __user *)u64_to_user_ptr(query.result));
	if (!ret)
		pr_notice_once("macho-debug: Sandbox policy queries simulated allow; profiles unenforced\n");
	return ret;
}

long macho_proc_dirtycontrol(pid_t pid, int flavor, u32 flags)
{
	struct macho_proc_target target;
	struct sighand_struct *sighand;
	unsigned long irqflags;
	bool self, child, can_signal;
	u8 initial_state, state, dirty;
	long result;

	/* XNU resolves the target and checks security policy before flavor dispatch. */
	result = macho_lock_proc_target(pid, &target);
	if (result)
		return result;
	self = same_thread_group(target.task, current);
	if (!self) {
		result = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_DIRTYCONTROL,
						    false);
		if (result)
			goto unlock;
	}

	switch (flavor) {
	case DARWIN_PROC_DIRTYCONTROL_GET:
		result = READ_ONCE(darwin_mm_ro(target.mm)->dirty_state);
		goto unlock;

	case DARWIN_PROC_DIRTYCONTROL_TRACK: {
		u32 defer = flags & (DARWIN_PROC_DIRTY_DEFER | DARWIN_PROC_DIRTY_DEFER_ALWAYS);

		if (!self) {
			rcu_read_lock();
			child = same_thread_group(rcu_dereference(target.task->real_parent), current);
			rcu_read_unlock();
			if (!child && !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) {
				result = -EPERM;
				goto unlock;
			}
		}
		if (flags & ~(DARWIN_PROC_DIRTY_TRACK | DARWIN_PROC_DIRTY_ALLOW_IDLE_EXIT |
			      DARWIN_PROC_DIRTY_DEFER | DARWIN_PROC_DIRTY_DEFER_ALWAYS |
			      DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS |
			      DARWIN_PROC_DIRTY_SHUTDOWN_ON_CLEAN)) {
			result = -EINVAL;
			goto unlock;
		}
		if ((flags & DARWIN_PROC_DIRTY_ALLOW_IDLE_EXIT) &&
		    !(flags & DARWIN_PROC_DIRTY_TRACK)) {
			result = -EINVAL;
			goto unlock;
		}
		if (defer && (!(flags & DARWIN_PROC_DIRTY_ALLOW_IDLE_EXIT) ||
			      defer == (DARWIN_PROC_DIRTY_DEFER | DARWIN_PROC_DIRTY_DEFER_ALWAYS))) {
			result = -EINVAL;
			goto unlock;
		}
		break;
	}

	case DARWIN_PROC_DIRTYCONTROL_SET:
	case DARWIN_PROC_DIRTYCONTROL_CLEAR:
		can_signal = self || uid_eq(current_euid(), target.cred->euid) ||
			     uid_eq(current_euid(), target.cred->uid) ||
			     uid_eq(current_euid(), make_kuid(current_user_ns(), 0));
		if (!can_signal) {
			result = -EPERM;
			goto unlock;
		}
		break;

	default:
		result = -EINVAL;
		goto unlock;
	}

	result = -EBUSY;
	sighand = lock_task_sighand(target.task, &irqflags);
	if (!sighand)
		goto unlock;
	if (!atomic_read(&target.task->signal->live) ||
	    (target.task->signal->flags & SIGNAL_GROUP_EXIT))
		goto unlock_signal;

	{
		struct darwin_mm *dmm = darwin_mm(target.mm);

		if (!dmm) {
			result = -EOPNOTSUPP;
			goto unlock_signal;
		}
		initial_state = READ_ONCE(dmm->dirty_state);
		state = initial_state;
		if (flavor == DARWIN_PROC_DIRTYCONTROL_TRACK) {
			/* Record enrollment for GET. Linux has no memorystatus idle aging. */
			if (flags & DARWIN_PROC_DIRTY_TRACK)
				state |= MACHO_PROC_DIRTY_TRACKED;
			if (flags & DARWIN_PROC_DIRTY_ALLOW_IDLE_EXIT)
				state |= MACHO_PROC_DIRTY_ALLOWS_IDLE_EXIT;
			if (flags & DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS)
				state |= DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS;
		} else if (flavor == DARWIN_PROC_DIRTYCONTROL_CLEAR) {
			result = -EINVAL;
			if (!(state & MACHO_PROC_DIRTY_TRACKED) ||
			    (flags & ~DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS))
				goto unlock_signal;
			state &= ~(u8)(flags & DARWIN_PROC_DIRTY_LAUNCH_IN_PROGRESS);
		} else {
			result = -EINVAL;
			if (!(state & MACHO_PROC_DIRTY_TRACKED))
				goto unlock_signal;
			dirty = flags ? MACHO_PROC_DIRTY_IS_DIRTY : 0;
			result = -EALREADY;
			if ((state & MACHO_PROC_DIRTY_IS_DIRTY) == dirty)
				goto unlock_signal;
			state = (state & ~MACHO_PROC_DIRTY_IS_DIRTY) | dirty;
		}
		WRITE_ONCE(dmm->dirty_state, state);
		if (dmm->memlimit_active_mb != dmm->memlimit_inactive_mb &&
		    macho_memlimit_uses_active(initial_state) != macho_memlimit_uses_active(state))
			macho_footprint_charge(target.mm);
	}
	result = 0;
unlock_signal:
	unlock_task_sighand(target.task, &irqflags);
unlock:
	macho_unlock_proc_target(&target);
	return result;
}

long macho_proc_setcontrol(pid_t pid, int flavor, const char __user *buffer, u32 size)
{
	char name[64] = {};

	if (pid != task_tgid_vnr(current))
		return -EINVAL;
	if (flavor != DARWIN_PROC_SELFSET_THREADNAME)
		return -ENOTSUPP;
	if (size >= sizeof(name))
		return -ENAMETOOLONG;
	if (size && copy_from_user(name, buffer, size))
		return -EFAULT;
	{
		int sb_err = macho_sandbox_check_target(
				MACHO_SB_OP_PROCESS_INFO_SETCONTROL, true);

		if (sb_err)
			return sb_err;
	}
	/* libpthread keeps the full Darwin name. Linux exposes a TASK_COMM_LEN prefix. */
	__set_task_comm(current, name, false);
	return 0;
}

struct macho_rusage_info_v6 {
	u8 ri_uuid[16];
	u64 ri_user_time;
	u64 ri_system_time;
	u64 ri_pkg_idle_wkups;
	u64 ri_interrupt_wkups;
	u64 ri_pageins;
	u64 ri_wired_size;
	u64 ri_resident_size;
	u64 ri_phys_footprint;
	u64 ri_proc_start_abstime;
	u64 ri_proc_exit_abstime;
	/* v1 (144 bytes) */
	u64 ri_child_user_time;
	u64 ri_child_system_time;
	u64 ri_child_pkg_idle_wkups;
	u64 ri_child_interrupt_wkups;
	u64 ri_child_pageins;
	u64 ri_child_elapsed_abstime;
	/* v2 (160 bytes) */
	u64 ri_diskio_bytesread;
	u64 ri_diskio_byteswritten;
	/* v3 (232 bytes) */
	u64 ri_cpu_time_qos_default;
	u64 ri_cpu_time_qos_maintenance;
	u64 ri_cpu_time_qos_background;
	u64 ri_cpu_time_qos_utility;
	u64 ri_cpu_time_qos_legacy;
	u64 ri_cpu_time_qos_user_initiated;
	u64 ri_cpu_time_qos_user_interactive;
	u64 ri_billed_system_time;
	u64 ri_serviced_system_time;
	/* v4 (296 bytes) */
	u64 ri_logical_writes;
	u64 ri_lifetime_max_phys_footprint;
	u64 ri_instructions;
	u64 ri_cycles;
	u64 ri_billed_energy;
	u64 ri_serviced_energy;
	u64 ri_interval_max_phys_footprint;
	u64 ri_runnable_time;
	/* v5 (304 bytes) */
	u64 ri_flags;
	/* v6 (464 bytes) */
	u64 ri_user_ptime;
	u64 ri_system_ptime;
	u64 ri_pinstructions;
	u64 ri_pcycles;
	u64 ri_energy_nj;
	u64 ri_penergy_nj;
	u64 ri_secure_time_in_system;
	u64 ri_secure_ptime_in_system;
	u64 ri_neural_footprint;
	u64 ri_lifetime_max_neural_footprint;
	u64 ri_interval_max_neural_footprint;
	u64 ri_reserved[9];
};

static_assert(offsetof(struct macho_rusage_info_v6, ri_child_user_time) == 96);
static_assert(offsetof(struct macho_rusage_info_v6, ri_diskio_bytesread) == 144);
static_assert(offsetof(struct macho_rusage_info_v6, ri_cpu_time_qos_default) == 160);
static_assert(offsetof(struct macho_rusage_info_v6, ri_logical_writes) == 232);
static_assert(offsetof(struct macho_rusage_info_v6, ri_flags) == 296);
static_assert(offsetof(struct macho_rusage_info_v6, ri_user_ptime) == 304);
static_assert(sizeof(struct macho_rusage_info_v6) == 464);

long macho_proc_pidrusage(pid_t pid, int flavor, void __user *buffer)
{
	static const u16 rusage_sizes[] = { 96, 144, 160, 232, 296, 304, 464 };
	struct macho_rusage_info_v6 *usage __free(kfree) = NULL;
	struct macho_proc_target target;
	struct rusage ru, cru;
	u64 total_cpu;
	int ret;

	if (pid == 0) {
		int cpu;

		if (flavor < 0 || flavor >= ARRAY_SIZE(rusage_sizes))
			return -EINVAL;
		if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_RUSAGE,
						 false);
		if (ret)
			return ret;
		usage = kzalloc(sizeof(*usage), GFP_KERNEL_ACCOUNT);
		if (!usage)
			return -ENOMEM;
		for_each_possible_cpu(cpu) {
			const struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);

			usage->ri_system_time += kcs->cpustat[CPUTIME_SYSTEM] +
						 kcs->cpustat[CPUTIME_IRQ] +
						 kcs->cpustat[CPUTIME_SOFTIRQ];
		}
		usage->ri_proc_start_abstime = init_task.start_time ?: 1;
		usage->ri_cpu_time_qos_default = usage->ri_system_time;
		usage->ri_runnable_time = usage->ri_system_time;
		usage->ri_cycles = (usage->ri_system_time * 5) / 2;
		usage->ri_instructions = usage->ri_system_time * 3;
		usage->ri_system_ptime = usage->ri_system_time;
		usage->ri_pcycles = usage->ri_cycles;
		usage->ri_pinstructions = usage->ri_instructions;
		usage->ri_energy_nj = usage->ri_system_time * 10;
		usage->ri_penergy_nj = usage->ri_energy_nj;
		return copy_to_user(buffer, usage, rusage_sizes[flavor]) ? -EFAULT : 0;
	}
	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	if (flavor < 0 || flavor >= ARRAY_SIZE(rusage_sizes)) {
		ret = -EINVAL;
		goto out;
	}
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_RUSAGE,
					 same_thread_group(target.task, current));
	if (ret)
		goto out;

	usage = kzalloc(sizeof(*usage), GFP_KERNEL_ACCOUNT);
	if (!usage) {
		ret = -ENOMEM;
		goto out;
	}

	macho_copy_executable_uuid(target.mm, usage->ri_uuid);
	getrusage(target.task, RUSAGE_SELF, &ru);
	usage->ri_user_time = (u64)ru.ru_utime.tv_sec * NSEC_PER_SEC +
			      ru.ru_utime.tv_usec * NSEC_PER_USEC;
	usage->ri_system_time = (u64)ru.ru_stime.tv_sec * NSEC_PER_SEC +
				ru.ru_stime.tv_usec * NSEC_PER_USEC;
	usage->ri_pageins = ru.ru_majflt;
	usage->ri_resident_size = (u64)get_mm_rss_sum(target.mm) << PAGE_SHIFT;
	usage->ri_phys_footprint = macho_footprint_bytes(target.mm);
	/* VmLck includes ranges locked with MLOCK_ONFAULT. */
	usage->ri_wired_size = (u64)READ_ONCE(target.mm->locked_vm) << PAGE_SHIFT;
	usage->ri_proc_start_abstime = target.task->start_time;

	if (flavor >= 1) {
		getrusage(target.task, RUSAGE_CHILDREN, &cru);
		usage->ri_child_user_time = (u64)cru.ru_utime.tv_sec * NSEC_PER_SEC +
					    cru.ru_utime.tv_usec * NSEC_PER_USEC;
		usage->ri_child_system_time = (u64)cru.ru_stime.tv_sec * NSEC_PER_SEC +
					      cru.ru_stime.tv_usec * NSEC_PER_USEC;
		usage->ri_child_pageins = cru.ru_majflt;
	}
#ifdef CONFIG_TASK_IO_ACCOUNTING
	if (flavor >= 2) {
		struct task_io_accounting ioac = target.task->signal->ioac;
		struct task_struct *t;

		rcu_read_lock();
		for_each_thread(target.task, t)
			task_io_accounting_add(&ioac, &t->ioac);
		rcu_read_unlock();
		usage->ri_diskio_bytesread = ioac.read_bytes;
		usage->ri_diskio_byteswritten = ioac.write_bytes;
		usage->ri_logical_writes = max(ioac.wchar, ioac.write_bytes);
	}
#endif
	total_cpu = usage->ri_user_time + usage->ri_system_time;
	usage->ri_cpu_time_qos_default = total_cpu;
	usage->ri_lifetime_max_phys_footprint =
		max_t(u64, usage->ri_phys_footprint,
		      (u64)READ_ONCE(target.mm->hiwater_rss) << PAGE_SHIFT);
	usage->ri_interval_max_phys_footprint = usage->ri_lifetime_max_phys_footprint;
	usage->ri_cycles = (total_cpu * 5) / 2;
	usage->ri_instructions = total_cpu * 3;
	usage->ri_runnable_time = total_cpu;
	usage->ri_user_ptime = usage->ri_user_time;
	usage->ri_system_ptime = usage->ri_system_time;
	usage->ri_pinstructions = usage->ri_instructions;
	usage->ri_pcycles = usage->ri_cycles;
	usage->ri_energy_nj = total_cpu * 10;
	usage->ri_penergy_nj = usage->ri_energy_nj;
out:
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return copy_to_user(buffer, usage, rusage_sizes[flavor]) ? -EFAULT : 0;
}

struct macho_proc_coalitions {
	u64 ids[2];
	u64 reserved[3];
};

static long macho_proc_coalitioninfo(pid_t pid, void __user *buffer)
{
	struct macho_proc_coalitions record = {};
	struct macho_proc_target target;
	int ret;

	static_assert(sizeof(record) == 40);
	if (pid == 0) {
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (ret)
			return ret;
		record.ids[0] = 1;
		record.ids[1] = 2;
	} else if (pid == task_tgid_vnr(current)) {
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 true);
		if (ret)
			return ret;
		macho_coalition_ids(current->signal, record.ids);
	} else {
		ret = macho_lock_proc_target(pid, &target);
		if (ret)
			return ret;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 same_thread_group(target.task, current));
		if (ret) {
			macho_unlock_proc_target(&target);
			return ret;
		}
		macho_coalition_ids(target.task->signal, record.ids);
		if (task_tgid_vnr(target.task) != pid || !atomic_read(&target.task->signal->live))
			ret = -ESRCH;
		macho_unlock_proc_target(&target);
		if (ret)
			return ret;
	}
	return copy_to_user(buffer, &record, sizeof(record)) ? -EFAULT : sizeof(record);
}

static int macho_lookup_zombie_leader(pid_t pid, bool check_euid,
				      struct task_struct **out_leader,
				      const struct cred **out_cred)
{
	struct task_struct *leader;
	const struct cred *cred;

	rcu_read_lock();
	leader = find_task_by_vpid(pid);
	if (!leader || !thread_group_leader(leader) ||
	    task_active_pid_ns(leader) != task_active_pid_ns(current) ||
	    (!READ_ONCE(leader->exit_state) && atomic_read(&leader->signal->live))) {
		rcu_read_unlock();
		return -ESRCH;
	}
	cred = get_cred(macho_task_cred_rcu(leader));
	get_task_struct(leader);
	rcu_read_unlock();

	if (cred->user_ns != current_user_ns() ||
	    (check_euid && !ptrace_may_access(leader, PTRACE_MODE_READ_REALCREDS))) {
		put_cred(cred);
		put_task_struct(leader);
		return -EPERM;
	}
	*out_leader = leader;
	*out_cred = cred;
	return 0;
}

static long macho_proc_identity(pid_t pid, bool allow_zombie, u32 ext_flags,
				u64 ext_id, void __user *buffer)
{
	struct macho_proc_identity identity = {};
	int ret;

	if (pid == 0) {
		if ((ext_flags & (DARWIN_PIF_COMPARE_IDVERSION |
				  DARWIN_PIF_COMPARE_UNIQUEID)) && ext_id != 0)
			return -ESRCH;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (ret)
			return ret;
		return copy_to_user(buffer, &identity, sizeof(identity)) ?
		       -EFAULT : sizeof(identity);
	}
	if (pid == task_tgid_vnr(current)) {
		ret = macho_fill_proc_identity(current->group_leader, current->mm, &identity);
		if (ret)
			return ret;
		if ((ext_flags & DARWIN_PIF_COMPARE_IDVERSION) && identity.pidversion != ext_id)
			return -ESRCH;
		if ((ext_flags & DARWIN_PIF_COMPARE_UNIQUEID) && identity.uniqueid != ext_id)
			return -ESRCH;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO, true);
		if (ret)
			return ret;
		return copy_to_user(buffer, &identity, sizeof(identity)) ? -EFAULT : sizeof(identity);
	}
	{
		struct macho_proc_target target;

		ret = macho_lock_proc_target_ext_id(pid, &target, false, ext_flags, ext_id);
		if (!ret) {
			ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
							 same_thread_group(target.task, current));
			if (!ret)
				ret = macho_fill_proc_identity(target.thread, target.mm, &identity);
			macho_unlock_proc_target(&target);
			if (ret)
				return ret;
			return copy_to_user(buffer, &identity, sizeof(identity)) ?
			       -EFAULT : sizeof(identity);
		}
		if (ret != -ESRCH || !allow_zombie)
			return ret;
	}
	{
		struct task_struct *leader;
		const struct cred *cred;

		ret = macho_lookup_zombie_leader(pid, false, &leader, &cred);
		if (ret)
			return ret;
		if ((ext_flags & (DARWIN_PIF_COMPARE_IDVERSION |
				  DARWIN_PIF_COMPARE_UNIQUEID)) && ext_id != 0) {
			ret = -ESRCH;
		} else {
			ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO, false);
		}
		put_cred(cred);
		put_task_struct(leader);
		if (ret)
			return ret;
	}
	return copy_to_user(buffer, &identity, sizeof(identity)) ? -EFAULT : sizeof(identity);
}

static int macho_lookup_bsdinfo_rcu(pid_t pid, struct macho_proc_bsdinfo *bsd,
				    bool short_form, bool allow_zombie,
				    u32 ext_flags, u64 ext_id)
{
	struct task_struct *leader, *thread = NULL;
	struct mm_struct *mm = NULL;
	const struct cred *cred;
	bool zombie = false;
	int ret;

	rcu_read_lock();
	leader = find_task_by_vpid(pid);
	if (!leader || !thread_group_leader(leader) ||
	    task_active_pid_ns(leader) != task_active_pid_ns(current)) {
		rcu_read_unlock();
		return -ESRCH;
	}
	if (!atomic_read(&leader->signal->live)) {
		if (!allow_zombie) {
			rcu_read_unlock();
			return -ESRCH;
		}
		zombie = true;
	} else {
		for_each_thread(leader, thread) {
			if (!macho_thread_is_user(thread) || READ_ONCE(thread->exit_state) ||
			    (READ_ONCE(thread->flags) & PF_EXITING))
				continue;
			task_lock(thread);
			if (thread->mm && mmget_not_zero(thread->mm)) {
				mm = thread->mm;
				task_unlock(thread);
				break;
			}
			task_unlock(thread);
		}
		if (!mm) {
			if (!allow_zombie) {
				rcu_read_unlock();
				return -ESRCH;
			}
			zombie = true;
		}
	}
	cred = get_cred(macho_task_cred_rcu(mm ? thread : leader));
	get_task_struct(leader);
	rcu_read_unlock();

	if (cred->user_ns != current_user_ns() ||
	    (!short_form && !ptrace_may_access(leader, PTRACE_MODE_READ_REALCREDS))) {
		ret = -EPERM;
		goto out;
	}
	if (mm && (!darwin_mm_is_macho(mm) || !macho_mm_pidversion(mm))) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	ret = macho_verify_target_ext_id(leader, mm, ext_flags, ext_id);
	if (ret)
		goto out;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(leader, current));
	if (ret)
		goto out;
	if (!short_form && !uid_eq(current_euid(), cred->euid) &&
	    !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) {
		ret = -EPERM;
		goto out;
	}
	ret = macho_fill_bsdinfo(bsd, leader, zombie ? NULL : mm, cred, pid, short_form);
out:
	put_cred(cred);
	if (mm)
		mmput(mm);
	put_task_struct(leader);
	return ret;
}

static long macho_proc_bsdinfo(pid_t pid, int flavor, bool allow_zombie,
			       u32 ext_flags, u64 ext_id, void __user *buffer)
{
	struct {
		struct macho_proc_bsdinfo bsd;
		struct macho_proc_identity identity;
	} record = {};
	bool short_form = flavor == DARWIN_PROC_PIDT_SHORTBSDINFO;
	bool with_identity = flavor == DARWIN_PROC_PIDT_BSDINFOWITHUNIQID;
	int length = short_form ? sizeof(struct macho_proc_bsdshortinfo) :
		     with_identity ? sizeof(record) : sizeof(record.bsd);
	int ret;

	static_assert(sizeof(record) == 192);
	static_assert(offsetof(typeof(record), identity) == 136);
	if (pid == 0) {
		struct timespec64 boot;

		if ((ext_flags & (DARWIN_PIF_COMPARE_IDVERSION |
				  DARWIN_PIF_COMPARE_UNIQUEID)) && ext_id != 0)
			return -ESRCH;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (!ret && !short_form &&
		    !uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			ret = -EPERM;
		if (!ret) {
			record.bsd.status = DARWIN_PROC_SRUN;
			record.bsd.flags = DARWIN_PROC_FLAG_SYSTEM |
					   DARWIN_PROC_FLAG_LP64;
			strscpy(record.bsd.comm, "kernel_task",
				sizeof(record.bsd.comm));
			if (!short_form) {
				record.bsd.flags |= DARWIN_PROC_FLAG_SLEADER;
				strscpy(record.bsd.name, "kernel_task",
					sizeof(record.bsd.name));
				record.bsd.tty_dev = U32_MAX;
				getboottime64(&boot);
				record.bsd.start_sec = boot.tv_sec;
				record.bsd.start_usec =
					boot.tv_nsec / NSEC_PER_USEC;
			}
		}
	} else if (pid == task_tgid_vnr(current)) {
		struct task_struct *leader = current->group_leader;

		ret = macho_verify_target_ext_id(leader, current->mm, ext_flags, ext_id);
		if (ret)
			return ret;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 true);
		if (ret)
			return ret;
		if (short_form) {
			rcu_read_lock();
			ret = macho_fill_bsdinfo(&record.bsd, leader, current->mm,
						 macho_task_cred_rcu(leader), pid, true);
			rcu_read_unlock();
		} else {
			const struct cred *cred = macho_get_task_cred(leader);

			ret = macho_fill_bsdinfo(&record.bsd, leader, current->mm, cred, pid,
						 false);
			put_cred(cred);
			if (!ret && with_identity)
				ret = macho_fill_proc_identity(leader, current->mm, &record.identity);
		}
	} else if (with_identity) {
		struct macho_proc_target target;

		ret = macho_lock_proc_target_ext_id(pid, &target, false, ext_flags, ext_id);
		if (!ret) {
			ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
							 same_thread_group(target.task, current));
			if (!ret &&
			    ((!uid_eq(current_euid(), target.cred->euid) &&
			      !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) ||
			     !ptrace_may_access(target.thread, PTRACE_MODE_READ_REALCREDS)))
				ret = -EPERM;
			if (!ret)
				ret = macho_fill_bsdinfo(&record.bsd, target.task, target.mm,
							 target.cred, pid, short_form);
			if (!ret)
				ret = macho_fill_proc_identity(target.task, target.mm,
							       &record.identity);
			macho_unlock_proc_target(&target);
		} else if (ret == -ESRCH && allow_zombie) {
			ret = macho_lookup_bsdinfo_rcu(pid, &record.bsd, false, true,
						       ext_flags, ext_id);
		} else {
			return ret;
		}
	} else {
		ret = macho_lookup_bsdinfo_rcu(pid, &record.bsd, short_form, allow_zombie,
					       ext_flags, ext_id);
	}
	if (ret)
		return ret;

	if (short_form) {
		const struct macho_proc_bsdinfo *bsd = &record.bsd;
		struct macho_proc_bsdshortinfo info = {
			.pid = bsd->pid,
			.ppid = bsd->ppid,
			.pgid = bsd->pgid,
			.status = bsd->status,
			.flags = bsd->flags,
			.uid = bsd->uid,
			.gid = bsd->gid,
			.ruid = bsd->ruid,
			.rgid = bsd->rgid,
			.svuid = bsd->svuid,
			.svgid = bsd->svgid,
		};

		memcpy(info.comm, bsd->comm, sizeof(info.comm));
		return copy_to_user(buffer, &info, sizeof(info)) ? -EFAULT : length;
	}
	return copy_to_user(buffer, &record, length) ? -EFAULT : length;
}

static bool macho_pidpath_visible(struct task_struct *task, const struct path *root)
{
	struct path child_root = {};
	bool child;

	rcu_read_lock();
	child = task_active_pid_ns(task) == task_active_pid_ns(current) &&
		__task_cred(task)->user_ns == current_user_ns();
	rcu_read_unlock();
	/* PROC_PIDPATHINFO exposes executable metadata across user IDs; XNU
	 * uses NO_CHECK_SAME_USER for this flavor. Address-space/ptrace access
	 * is a different policy. Keep namespace/root confinement here and
	 * authorize the resolved file below with the caller's credentials.
	 */
	if (!child)
		return false;

	task_lock(task);
	if (task->nsproxy && task->nsproxy->mnt_ns == current->nsproxy->mnt_ns &&
	    task->real_fs)
		get_fs_root(task->real_fs, &child_root);
	task_unlock(task);
	if (!child_root.dentry)
		return false;
	child = path_equal(root, &child_root);
	path_put(&child_root);
	return child;
}

static struct file *macho_pidpath_exe(pid_t pid, const struct path *root)
{
	struct task_struct *task, *thread;
	struct file *exe;
	int ret;

	if (pid <= 0)
		return ERR_PTR(-ESRCH);
	if (pid == task_tgid_vnr(current)) {
		/* The caller still has its image even after the leader exits. */
		exe = get_mm_exe_file(current->mm);
		return exe ?: ERR_PTR(-ESRCH);
	}

	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_TGID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return ERR_PTR(-ESRCH);

	ret = darwin_wait_exec_ready(task);
	if (ret) {
		exe = ERR_PTR(ret);
		goto put_task;
	}
	ret = down_read_killable(&task->signal->exec_update_lock);
	if (ret) {
		exe = ERR_PTR(ret);
		goto put_task;
	}
	exe = ERR_PTR(-ESRCH);
	if (!thread_group_leader(task) || task_tgid_vnr(task) != pid)
		goto unlock;
	thread = macho_get_live_thread(task);
	if (!thread)
		goto unlock;
	if (macho_pidpath_visible(thread, root))
		exe = get_task_exe_file(thread) ?: ERR_PTR(-ESRCH);
	else
		exe = ERR_PTR(-EPERM);
	put_task_struct(thread);
unlock:
	up_read(&task->signal->exec_update_lock);
put_task:
	put_task_struct(task);
	return exe;
}

/*
 * Fast RCU ancestor walk verifying that @target is not unlinked or shadowed by
 * an overmount and that every directory up to @root permits search (MAY_EXEC)
 * for the caller's credentials, falling back to vfs_path_lookup only if RCU
 * walk encounters a blocking permission check or complex mount topology.
 */
static int macho_verify_resolved_path(const struct path *target, const struct path *root,
				      const char *rel_path, int missing_err)
{
	struct vfsmount *mnt;
	struct dentry *dentry;
	struct path resolved;
	int ret;

	if (d_unlinked(target->dentry))
		return missing_err;

	rcu_read_lock();
	mnt = target->mnt;
	dentry = target->dentry;
	if (unlikely(d_mountpoint(dentry)))
		goto slow_lookup;

	while (!(mnt == root->mnt && dentry == root->dentry)) {
		struct inode *inode;

		if (dentry == mnt->mnt_root) {
			struct mount *m = real_mount(mnt);
			struct mount *parent = READ_ONCE(m->mnt_parent);
			struct dentry *mp = READ_ONCE(m->mnt_mountpoint);

			if (unlikely(m == parent || READ_ONCE(m->overmount) ||
				     __lookup_mnt(&parent->mnt, mp) != m))
				goto slow_lookup;
			mnt = &parent->mnt;
			dentry = mp;
		} else {
			struct dentry *parent = READ_ONCE(dentry->d_parent);

			if (unlikely(parent == dentry)) {
				rcu_read_unlock();
				return missing_err;
			}
			dentry = parent;
			if (unlikely(d_mountpoint(dentry) &&
				     !(mnt == root->mnt && dentry == root->dentry)))
				goto slow_lookup;
		}
		if (unlikely(d_unlinked(dentry)))
			goto slow_lookup;
		inode = d_inode_rcu(dentry);
		if (unlikely(!inode))
			goto slow_lookup;
		ret = inode_permission(mnt_idmap(mnt), inode, MAY_EXEC | MAY_NOT_BLOCK);
		if (ret == -ECHILD)
			goto slow_lookup;
		if (ret) {
			rcu_read_unlock();
			return ret;
		}
	}
	rcu_read_unlock();
	if (unlikely(d_unlinked(target->dentry)))
		return missing_err;
	return security_inode_getattr(target);

slow_lookup:
	rcu_read_unlock();
	ret = vfs_path_lookup(root->dentry, root->mnt, rel_path,
			      LOOKUP_FOLLOW | LOOKUP_NO_MAGICLINKS, &resolved);
	if (ret)
		return ret;
	if (!path_equal(&resolved, target) || d_unlinked(target->dentry))
		ret = missing_err;
	else
		ret = security_inode_getattr(&resolved);
	path_put(&resolved);
	return ret;
}

static long macho_proc_pidpath(pid_t pid, void __user *buffer, int size)
{
	char stack_buf[512];
	struct path root;
	struct file *exe;
	char *path, *storage = NULL;
	size_t length;
	int ret;

	if (!access_ok(buffer, size))
		return -EFAULT;
	get_fs_root(current->fs, &root);
	exe = macho_pidpath_exe(pid, &root);
	if (IS_ERR(exe)) {
		ret = PTR_ERR(exe);
		goto put_root;
	}
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 pid == task_tgid_vnr(current));
	if (ret)
		goto put_exe;

	ret = -ENOENT;
	if (d_unlinked(exe->f_path.dentry))
		goto put_exe;

	path = __d_path(&exe->f_path, &root, stack_buf, min_t(int, size, sizeof(stack_buf)));
	if (IS_ERR(path) && PTR_ERR(path) == -ENAMETOOLONG && size > (int)sizeof(stack_buf)) {
		storage = kmalloc(size, GFP_KERNEL_ACCOUNT);
		if (!storage) {
			ret = -ENOMEM;
			goto put_exe;
		}
		path = __d_path(&exe->f_path, &root, storage, size);
	}
	if (!path)
		goto free;
	if (IS_ERR(path)) {
		ret = PTR_ERR(path) == -ENAMETOOLONG ? -ENOSPC : PTR_ERR(path);
		goto free;
	}

	/* Keep only an addressable name for this exact executable. */
	ret = macho_verify_resolved_path(&exe->f_path, &root, path, -ENOENT);
	if (ret)
		goto free;

	length = strlen(path) + 1;
	ret = copy_to_user(buffer, path, length) ? -EFAULT : 0;
free:
	kfree(storage);
put_exe:
	fput(exe);
put_root:
	path_put(&root);
	return ret;
}

static int macho_proc_fill_thread_info(struct task_struct *thread,
				       struct macho_thread_extended_info *info)
{
	enum {
		thread_running = 1,
		thread_stopped = 2,
		thread_waiting = 3,
		thread_uninterruptible = 4,
		thread_halted = 5,
		max_user_priority = 63,
	};
	s32 suspend_count;
	unsigned int state;
	int error;

	error = macho_sched_thread_info(thread, &info->cpu_usage, &info->priority,
					&info->current_priority, &info->policy);
	if (error)
		return error;
	task_cputime_adjusted(thread, &info->user_time, &info->system_time);
	suspend_count = READ_ONCE(darwin_task_ro(thread)->thread_suspend_count);
	state = READ_ONCE(thread->__state);
	if (READ_ONCE(thread->exit_state))
		info->run_state = thread_halted;
	else if (!state)
		info->run_state = thread_running;
	else if (READ_ONCE(darwin_task_ro(thread)->thread_parked) ||
		 (state & (__TASK_STOPPED | __TASK_TRACED)))
		info->run_state = thread_stopped;
	else if (state & TASK_UNINTERRUPTIBLE)
		info->run_state = thread_uninterruptible;
	else if (suspend_count)
		info->run_state = thread_stopped;
	else
		info->run_state = thread_waiting;
	info->max_priority = max_user_priority;
	get_task_comm(info->name, thread);
	return 0;
}

static int macho_proc_thread_by_handle(struct task_struct *leader, struct mm_struct *mm,
				       u64 handle, struct macho_thread_extended_info *info)
{
	struct task_struct *iter, *found = NULL;
	int result;

	if (macho_thread_is_user(current) && same_thread_group(leader, current) &&
	    current->mm == mm && pid_alive(current) && !READ_ONCE(current->exit_state) &&
	    !(READ_ONCE(current->flags) & PF_EXITING) &&
	    x86_gsbase_read_task(current) == handle)
		return macho_proc_fill_thread_info(current, info);

	rcu_read_lock();
	for_each_thread(leader, iter) {
		if (!macho_thread_is_user(iter) || READ_ONCE(iter->mm) != mm ||
		    !pid_alive(iter) || READ_ONCE(iter->exit_state) ||
		    (READ_ONCE(iter->flags) & PF_EXITING))
			continue;
		if (x86_gsbase_read_task(iter) == handle) {
			found = get_task_struct(iter);
			break;
		}
	}
	rcu_read_unlock();
	if (!found)
		return -ESRCH;
	task_lock(found);
	if (!macho_thread_is_user(found) || found->mm != mm || !pid_alive(found) ||
	    READ_ONCE(found->exit_state) || (READ_ONCE(found->flags) & PF_EXITING)) {
		task_unlock(found);
		put_task_struct(found);
		return -ESRCH;
	}
	task_unlock(found);
	result = macho_proc_fill_thread_info(found, info);
	put_task_struct(found);
	return result;
}

static long macho_proc_pidthreads(pid_t pid, int flavor, u64 arg, void __user *buffer, u32 size)
{
	struct macho_thread_extended_info info = {};
	struct macho_proc_target target;
	bool list = flavor == DARWIN_PROC_PIDLISTTHREADS || flavor == DARWIN_PROC_PIDLISTTHREADIDS;
	bool unique = flavor == DARWIN_PROC_PIDTHREADID64INFO || flavor == DARWIN_PROC_PIDLISTTHREADIDS;
	u64 stack_ids[16];
	u64 *heap_ids __free(kvfree) = NULL;
	u64 *ids = stack_ids;
	int result;

	if (pid == 0) {
		if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		result = macho_sandbox_check_target(
			MACHO_SB_OP_PROCESS_INFO_PIDINFO, false);
		if (result)
			return result;
		return list ? 0 : -ESRCH;
	}
	result = macho_lock_proc_target_ext(pid, &target, true);
	if (result)
		return result;
	result = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					    same_thread_group(target.task, current));
	if (result) {
		macho_unlock_proc_target(&target);
		return result;
	}

	if (list) {
		u32 capacity = min_t(u32, size / sizeof(*ids), get_nr_threads(target.task) + 10);

		if (capacity > ARRAY_SIZE(stack_ids)) {
			heap_ids = kvmalloc_array(capacity, sizeof(*ids), GFP_KERNEL_ACCOUNT);
			ids = heap_ids;
		}
		if (ids)
			result = macho_proc_thread_list(target.task, target.mm, unique, ids, capacity);
		else
			result = -ENOMEM;
		if (result >= 0)
			result *= sizeof(*ids);
	} else if (!unique) {
		result = macho_proc_thread_by_handle(target.task, target.mm, arg, &info);
		if (!result)
			result = sizeof(info);
	} else {
		result = macho_proc_thread_snapshot(target.task, target.mm, true, arg, &info);
		if (!result)
			result = sizeof(info);
	}
	macho_unlock_proc_target(&target);
	if (result > 0 && copy_to_user(buffer, list ? (void *)ids : (void *)&info, result))
		return -EFAULT;
	return result;
}

struct macho_proc_regionpath {
	u64 address, length;
	char path[DARWIN_PROC_PIDPATHINFO_SIZE];
};

static_assert(sizeof(struct macho_proc_regionpath) == 1040);

static long macho_proc_regionpath(pid_t pid, u64 address, void __user *buffer)
{
	struct macho_proc_regionpath info = {};
	struct macho_proc_target target;
	struct path root;
	struct file *file = NULL;
	char *path;
	size_t length;
	int ret;

	if (!access_ok(buffer, sizeof(info)))
		return -EFAULT;
	if (pid == 0)
		return -EPERM;

	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (ret) {
		macho_unlock_proc_target(&target);
		return ret;
	}
	if (address >= target.mm->task_size) {
		macho_unlock_proc_target(&target);
		return -EINVAL;
	}
	ret = mmap_read_lock_killable(target.mm);
	if (!ret) {
		VMA_ITERATOR(vmi, target.mm, address);
		struct vm_area_struct *vma;

		/* Match the first vnode-backed region at or above the address. */
		for_each_vma(vmi, vma) {
			if (!vma->vm_file ||
			    !S_ISREG(file_inode(vma->vm_file)->i_mode) ||
			    vma->vm_file->f_path.mnt->mnt_flags & MNT_INTERNAL)
				continue;
			file = get_file(vma->vm_file);
			info.address = vma->vm_start;
			info.length = vma->vm_end - vma->vm_start;
			break;
		}
		mmap_read_unlock(target.mm);
	}
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	if (!file)
		return -EINVAL;

	ret = -EINVAL;
	if (d_unlinked(file->f_path.dentry))
		goto put_file;

	get_fs_root(current->fs, &root);
	path = __d_path(&file->f_path, &root, info.path, sizeof(info.path));
	if (IS_ERR_OR_NULL(path))
		goto put_root;

	ret = macho_verify_resolved_path(&file->f_path, &root, path, -EINVAL);
	if (ret) {
		if (ret == -ENOENT)
			ret = -EINVAL;
		goto put_root;
	}
	length = strlen(path) + 1;
	memmove(info.path, path, length);
	ret = copy_to_user(buffer, &info,
			   offsetof(struct macho_proc_regionpath, path) + length) ?
	      -EFAULT : (int)sizeof(info);
put_root:
	path_put(&root);
put_file:
	fput(file);
	return ret;
}

enum macho_proc_fd_type {
	MACHO_PROC_FD_VNODE = 1,
	MACHO_PROC_FD_SOCKET,
	MACHO_PROC_FD_PSHM,
	MACHO_PROC_FD_PSEM,
	MACHO_PROC_FD_KQUEUE,
	MACHO_PROC_FD_PIPE,
	MACHO_PROC_FD_FSEVENTS,
};

static int macho_proc_fd_type(struct file *file)
{
	if (file->f_op == &macho_kqueue_fops)
		return MACHO_PROC_FD_KQUEUE;
	if (file->f_op == &macho_psem_fops)
		return MACHO_PROC_FD_PSEM;
	if (file->f_op == &macho_fsevents_stream_fops)
		return MACHO_PROC_FD_FSEVENTS;
	if (darwin_shm_backing(&file->f_path))
		return MACHO_PROC_FD_PSHM;
	switch (file_inode(file)->i_sb->s_magic) {
	case PIPEFS_MAGIC:
		return MACHO_PROC_FD_PIPE;
	case SOCKFS_MAGIC:
		return MACHO_PROC_FD_SOCKET;
	case ANON_INODE_FS_MAGIC:
		return -EOPNOTSUPP;
	default:
		return file->f_path.mnt->mnt_flags & MNT_INTERNAL ?
			-EOPNOTSUPP : MACHO_PROC_FD_VNODE;
	}
}

long macho_fcntl_package_check(struct file *file, const char __user *path)
{
	char *name __free(kfree) = NULL;
	int sb_err = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_PACKAGE_CHECK);

	if (sb_err)
		return sb_err;
	if (macho_proc_fd_type(file) != MACHO_PROC_FD_VNODE)
		return -EBADF;
	name = strndup_user(path, 1024); /* Darwin MAXPATHLEN includes the terminator. */
	if (IS_ERR(name))
		return PTR_ERR(name) == -EINVAL ? -ENAMETOOLONG : PTR_ERR(name);
	return macho_package_component(name);
}

/* 25F71 __mac_set_fd copies the label before looking up the descriptor. */
long macho_mac_set_fd(int descriptor, const void __user *argument)
{
	struct {
		u64 length;
		u64 text;
	} label;
	char *input __free(kfree) = NULL;
	int error;

	if (copy_from_user(&label, argument, sizeof(label)))
		return -EFAULT;
	if (!label.length || label.length > 8192)
		return -EINVAL;
	input = strndup_user(u64_to_user_ptr(label.text), label.length);
	if (IS_ERR(input)) {
		error = PTR_ERR(input);
		return error == -EINVAL ? -ENAMETOOLONG : error;
	}

	CLASS(fd_raw, file)(descriptor);
	if (fd_empty(file))
		return -EBADF;
	error = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_MAC_LABEL);
	if (error)
		return error;
	if (macho_proc_fd_type(fd_file(file)) != MACHO_PROC_FD_VNODE)
		return -ENOSYS;

	/* No Darwin vnode label namespaces are registered. The first element
	 * must still have the native namespace/value syntax before dispatch.
	 */
	return strnchr(input, strcspn(input, ","), '/') ? -ENOPKG : -EINVAL;
}

static long macho_proc_pidlistfds(pid_t pid, void __user *buffer, u32 size)
{
	struct { s32 fd; u32 type; } *rows __free(kvfree) = NULL;
	struct macho_proc_target target;
	struct files_struct *files;
	unsigned int slots, capacity, fd, count = 0;
	struct fdtable *table;
	long ret;

	static_assert(sizeof(*rows) == 8);
	if (pid == 0) {
		if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (!ret)
			ret = macho_sandbox_check_target(
				MACHO_SB_OP_PROCESS_INFO_PIDFDINFO, false);
		if (ret)
			return ret;
		return !buffer ? (long)(20 * sizeof(*rows)) : 0;
	}
	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	{
		bool self = same_thread_group(target.task, current);

		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 self);
		if (!ret)
			ret = macho_sandbox_check_target(
				MACHO_SB_OP_PROCESS_INFO_PIDFDINFO, self);
		if (ret) {
			macho_unlock_proc_target(&target);
			return ret;
		}
	}
	task_lock(target.thread);
	files = target.thread->files;
	if (files)
		atomic_inc(&files->count);
	task_unlock(target.thread);
	macho_unlock_proc_target(&target);
	if (!files)
		return -ESRCH;
	rcu_read_lock();
	slots = files_fdtable(files)->max_fds;
	rcu_read_unlock();
	if (!buffer) {
		/* XNU adds room for descriptors opened between sizing and copying. */
		ret = slots > INT_MAX / sizeof(*rows) - 20 ?
			-EOVERFLOW : (long)(slots + 20) * sizeof(*rows);
		goto out;
	}
	capacity = min_t(u32, slots, size / sizeof(*rows));
	rows = kvmalloc_array(capacity, sizeof(*rows), GFP_KERNEL_ACCOUNT);
	if (!rows) {
		ret = -ENOMEM;
		goto out;
	}
	spin_lock(&files->file_lock);
	table = files_fdtable(files);
	for_each_set_bit(fd, table->open_fds, table->max_fds) {
		struct file *file = files_lookup_fd_locked(files, fd);
		int type;

		if (!file)
			continue;
		type = macho_proc_fd_type(file);
		if (type < 0)
			continue;
		rows[count].fd = fd;
		rows[count++].type = type;
		if (count == capacity)
			break;
	}
	spin_unlock(&files->file_lock);
	if (!ret) {
		ret = count * sizeof(*rows);
		if (copy_to_user(buffer, rows, ret))
			ret = -EFAULT;
	}
out:
	put_files_struct(files);
	return ret;
}

struct macho_proc_fileinfo {
	u32 fi_openflags;
	u32 fi_status;
	s64 fi_offset;
	s32 fi_type;
	u32 fi_guardflags;
};

static_assert(sizeof(struct macho_proc_fileinfo) == 24);

struct macho_vinfo_stat {
	u32 vst_dev;
	u16 vst_mode;
	u16 vst_nlink;
	u64 vst_ino;
	u32 vst_uid;
	u32 vst_gid;
	s64 vst_atime;
	s64 vst_atimensec;
	s64 vst_mtime;
	s64 vst_mtimensec;
	s64 vst_ctime;
	s64 vst_ctimensec;
	s64 vst_birthtime;
	s64 vst_birthtimensec;
	s64 vst_size;
	s64 vst_blocks;
	s32 vst_blksize;
	u32 vst_flags;
	u32 vst_gen;
	u32 vst_rdev;
	s64 vst_qspare[2];
};

static_assert(sizeof(struct macho_vinfo_stat) == 136);

struct macho_sockbuf_info {
	u32 sbi_cc;
	u32 sbi_hiwat;
	u32 sbi_mbcnt;
	u32 sbi_mbmax;
	u32 sbi_lowat;
	s16 sbi_flags;
	s16 sbi_timeo;
};

static_assert(sizeof(struct macho_sockbuf_info) == 24);

struct macho_in_sockinfo {
	s32 insi_fport;
	s32 insi_lport;
	u64 insi_gencnt;
	u32 insi_flags;
	u32 insi_flow;
	u8 insi_vflag;
	u8 insi_ip_ttl;
	u16 pad0;
	u32 rfu_1;
	union {
		struct {
			u32 pad32[3];
			__be32 addr4;
		} ina_46;
		struct in6_addr ina_6;
	} insi_faddr;
	union {
		struct {
			u32 pad32[3];
			__be32 addr4;
		} ina_46;
		struct in6_addr ina_6;
	} insi_laddr;
	struct {
		u8 in4_tos;
	} insi_v4;
	struct {
		u8 in6_hlim;
		s32 in6_cksum;
		u16 in6_ifindex;
		s16 in6_hops;
	} insi_v6;
};

static_assert(sizeof(struct macho_in_sockinfo) == 80);

struct macho_tcp_sockinfo {
	struct macho_in_sockinfo tcpsi_ini;
	s32 tcpsi_state;
	s32 tcpsi_timer[4];
	s32 tcpsi_mss;
	u32 tcpsi_flags;
	u32 rfu_1;
	u64 tcpsi_tp;
};

static_assert(sizeof(struct macho_tcp_sockinfo) == 120);

struct macho_un_sockinfo {
	u64 unsi_conn_so;
	u64 unsi_conn_pcb;
	union {
		struct {
			u8 sun_len;
			u8 sun_family;
			char sun_path[104];
		} ua_sun;
		char ua_dummy[255];
	} unsi_addr;
	union {
		struct {
			u8 sun_len;
			u8 sun_family;
			char sun_path[104];
		} ua_sun;
		char ua_dummy[255];
	} unsi_caddr;
};

static_assert(sizeof(struct macho_un_sockinfo) == 528);

struct macho_socket_info {
	struct macho_vinfo_stat soi_stat;
	u64 soi_so;
	u64 soi_pcb;
	s32 soi_type;
	s32 soi_protocol;
	s32 soi_family;
	s16 soi_options;
	s16 soi_linger;
	s16 soi_state;
	s16 soi_qlen;
	s16 soi_incqlen;
	s16 soi_qlimit;
	s16 soi_timeo;
	u16 soi_error;
	u32 soi_oobmark;
	struct macho_sockbuf_info soi_rcv;
	struct macho_sockbuf_info soi_snd;
	s32 soi_kind;
	u32 rfu_1;
	union {
		struct macho_in_sockinfo pri_in;
		struct macho_tcp_sockinfo pri_tcp;
		struct macho_un_sockinfo pri_un;
	} soi_proto;
};

static_assert(sizeof(struct macho_socket_info) == 768);

struct macho_socket_fdinfo {
	struct macho_proc_fileinfo pfi;
	struct macho_socket_info psi;
};

static_assert(sizeof(struct macho_socket_fdinfo) == 792);

struct macho_pshm_fdinfo {
	struct macho_proc_fileinfo pfi;
	struct macho_vinfo_stat pshm_stat;
	u64 pshm_mappaddr;
	char pshm_name[1024];
};

static_assert(sizeof(struct macho_pshm_fdinfo) == 1192);

struct macho_pipe_fdinfo {
	struct macho_proc_fileinfo pfi;
	struct macho_vinfo_stat pipe_stat;
	u64 pipe_handle;
	u64 pipe_peerhandle;
	s32 pipe_status;
	s32 rfu_1;
};

static_assert(sizeof(struct macho_pipe_fdinfo) == 184);

struct macho_kqueue_fdinfo {
	struct macho_proc_fileinfo pfi;
	struct macho_vinfo_stat kq_stat;
	u32 kq_state;
	u32 rfu_1;
};

static_assert(sizeof(struct macho_kqueue_fdinfo) == 168);

static void macho_fill_proc_fileinfo(struct file *file, s32 fd_type, bool cloexec,
				     u32 guards, bool fileport,
				     struct macho_proc_fileinfo *pfi)
{
	u32 openflags = 0, status = 0;

	if (file->f_mode & FMODE_READ)
		openflags |= 0x1;
	if (file->f_mode & FMODE_WRITE)
		openflags |= 0x2;
	if (file->f_flags & O_NONBLOCK)
		openflags |= 0x4;
	if (file->f_flags & O_APPEND)
		openflags |= 0x8;
	if (file_count(file) > 2)
		status |= 0x1;
	if (!fileport) {
		if (cloexec)
			status |= 0x2;
		if (guards) {
			status |= 0x4;
			pfi->fi_guardflags = guards & 0xf;
		}
	}
	pfi->fi_openflags = openflags;
	pfi->fi_status = status;
	pfi->fi_offset = (file->f_mode & FMODE_STREAM) ? 0 : READ_ONCE(file->f_pos);
	pfi->fi_type = fd_type;
}

static void macho_fill_inode_vstat(struct file *file, struct macho_vinfo_stat *vst)
{
	struct inode *inode = file_inode(file);
	struct timespec64 at = inode_get_atime(inode);
	struct timespec64 mt = inode_get_mtime(inode);
	struct timespec64 ct = inode_get_ctime(inode);

	vst->vst_mode = inode->i_mode;
	vst->vst_nlink = min_t(unsigned int, inode->i_nlink, U16_MAX);
	vst->vst_ino = inode->i_ino;
	vst->vst_uid = from_kuid_munged(current_user_ns(), inode->i_uid);
	vst->vst_gid = from_kgid_munged(current_user_ns(), inode->i_gid);
	vst->vst_atime = at.tv_sec;
	vst->vst_atimensec = at.tv_nsec;
	vst->vst_mtime = mt.tv_sec;
	vst->vst_mtimensec = mt.tv_nsec;
	vst->vst_ctime = ct.tv_sec;
	vst->vst_ctimensec = ct.tv_nsec;
	vst->vst_birthtime = ct.tv_sec;
	vst->vst_birthtimensec = ct.tv_nsec;
	vst->vst_size = i_size_read(inode);
	vst->vst_blksize = PAGE_SIZE;
}

static s32 macho_linux_to_darwin_tcp_state(unsigned char state)
{
	switch (state) {
	case TCP_ESTABLISHED: return 4;
	case TCP_SYN_SENT:    return 2;
	case TCP_SYN_RECV:    return 3;
	case TCP_FIN_WAIT1:   return 6;
	case TCP_FIN_WAIT2:   return 9;
	case TCP_TIME_WAIT:   return 10;
	case TCP_CLOSE:       return 0;
	case TCP_CLOSE_WAIT:  return 5;
	case TCP_LAST_ACK:    return 8;
	case TCP_LISTEN:      return 1;
	case TCP_CLOSING:     return 7;
	default:              return 0;
	}
}

static int macho_proc_socket_fdinfo(struct file *file, bool cloexec, u32 guards,
				    bool fileport, void __user *buffer)
{
	struct macho_socket_fdinfo *sfi __free(kfree) = NULL;
	struct socket *sock = sock_from_file(file);
	struct sock *sk;

	if (!sock)
		return -ENOTSOCK;
	sfi = kzalloc(sizeof(*sfi), GFP_KERNEL_ACCOUNT);
	if (!sfi)
		return -ENOMEM;

	macho_fill_proc_fileinfo(file, MACHO_PROC_FD_SOCKET, cloexec, guards,
				 fileport, &sfi->pfi);
	macho_fill_inode_vstat(file, &sfi->psi.soi_stat);

	sk = READ_ONCE(sock->sk);
	sfi->psi.soi_type = sock->type;
	if (file->f_flags & O_NONBLOCK)
		sfi->psi.soi_state |= 0x0100; /* SOI_S_NBIO */
	if (sock->state == SS_CONNECTED)
		sfi->psi.soi_state |= 0x0002; /* SOI_S_ISCONNECTED */
	else if (sock->state == SS_CONNECTING)
		sfi->psi.soi_state |= 0x0004; /* SOI_S_ISCONNECTING */
	else if (sock->state == SS_DISCONNECTING)
		sfi->psi.soi_state |= 0x0008; /* SOI_S_ISDISCONNECTING */

	if (sk) {
		u16 fam = READ_ONCE(sk->sk_family);

		sfi->psi.soi_so = sock_i_ino(sk);
		sfi->psi.soi_pcb = sfi->psi.soi_so;
		sfi->psi.soi_protocol = READ_ONCE(sk->sk_protocol);
		sfi->psi.soi_qlimit = clamp_val(READ_ONCE(sk->sk_max_ack_backlog), 0, S16_MAX);
		sfi->psi.soi_qlen = clamp_val(READ_ONCE(sk->sk_ack_backlog), 0, S16_MAX);
		sfi->psi.soi_rcv.sbi_hiwat = READ_ONCE(sk->sk_rcvbuf);
		sfi->psi.soi_rcv.sbi_cc = max(0, sk_rmem_alloc_get(sk));
		sfi->psi.soi_snd.sbi_hiwat = READ_ONCE(sk->sk_sndbuf);
		sfi->psi.soi_snd.sbi_cc = max(0, sk_wmem_alloc_get(sk));

		if (fam == AF_UNIX) {
			struct unix_sock *u = unix_sk(sk);
			struct unix_address *addr = smp_load_acquire(&u->addr);
			struct sock *peer;

			sfi->psi.soi_family = 1; /* Darwin AF_UNIX */
			sfi->psi.soi_kind = 3;   /* SOCKINFO_UN */
			if (addr && addr->len > sizeof(short)) {
				size_t plen = min_t(size_t, addr->len - sizeof(short),
						    sizeof(sfi->psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path));

				sfi->psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_family = 1;
				sfi->psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_len = 2 + plen;
				memcpy(sfi->psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path,
				       addr->name->sun_path, plen);
			}
			rcu_read_lock();
			peer = READ_ONCE(u->peer);
			if (peer) {
				struct unix_address *paddr =
					smp_load_acquire(&unix_sk(peer)->addr);

				sfi->psi.soi_proto.pri_un.unsi_conn_so = sock_i_ino(peer);
				sfi->psi.soi_proto.pri_un.unsi_conn_pcb =
					sfi->psi.soi_proto.pri_un.unsi_conn_so;
				if (paddr && paddr->len > sizeof(short)) {
					size_t plen = min_t(size_t, paddr->len - sizeof(short),
							    sizeof(sfi->psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_path));

					sfi->psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_family = 1;
					sfi->psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_len = 2 + plen;
					memcpy(sfi->psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_path,
					       paddr->name->sun_path, plen);
				}
			}
			rcu_read_unlock();
		} else if (fam == AF_INET || fam == AF_INET6) {
			struct inet_sock *inet = inet_sk(sk);
			struct macho_in_sockinfo *insi = &sfi->psi.soi_proto.pri_in;
			__be16 sport = READ_ONCE(inet->inet_sport) ?:
				       htons(READ_ONCE(inet->inet_num));

			sfi->psi.soi_family = fam == AF_INET6 ? 30 : 2;
			sfi->psi.soi_kind = 1; /* SOCKINFO_IN */
			insi->insi_fport = (__force u16)READ_ONCE(inet->inet_dport);
			insi->insi_lport = (__force u16)sport;
			insi->insi_ip_ttl = 64;
			if (fam == AF_INET6) {
				insi->insi_vflag = 2; /* INI_IPV6 */
#if IS_ENABLED(CONFIG_IPV6)
				insi->insi_faddr.ina_6 = sk->sk_v6_daddr;
				insi->insi_laddr.ina_6 = sk->sk_v6_rcv_saddr;
#endif
			} else {
				insi->insi_vflag = 1; /* INI_IPV4 */
				insi->insi_faddr.ina_46.addr4 = READ_ONCE(inet->inet_daddr);
				insi->insi_laddr.ina_46.addr4 = READ_ONCE(inet->inet_rcv_saddr);
			}
			if (sock->type == SOCK_STREAM) {
				sfi->psi.soi_kind = 2; /* SOCKINFO_TCP */
				sfi->psi.soi_proto.pri_tcp.tcpsi_state =
					macho_linux_to_darwin_tcp_state(READ_ONCE(sk->sk_state));
				sfi->psi.soi_proto.pri_tcp.tcpsi_tp = sfi->psi.soi_so;
			}
		}
	}

	return copy_to_user(buffer, sfi, sizeof(*sfi)) ? -EFAULT : (int)sizeof(*sfi);
}

static int macho_proc_pshm_fdinfo(struct file *file, bool cloexec, u32 guards,
				  bool fileport, void __user *buffer)
{
	struct macho_pshm_fdinfo *pfi __free(kfree) = kzalloc(sizeof(*pfi), GFP_KERNEL_ACCOUNT);
	struct name_snapshot name;

	if (!pfi)
		return -ENOMEM;
	macho_fill_proc_fileinfo(file, MACHO_PROC_FD_PSHM, cloexec, guards,
				 fileport, &pfi->pfi);
	macho_fill_inode_vstat(file, &pfi->pshm_stat);
	take_dentry_name_snapshot(&name, file->f_path.dentry);
	if (name.name.name[0] == '/')
		strscpy(pfi->pshm_name, name.name.name, sizeof(pfi->pshm_name));
	else
		snprintf(pfi->pshm_name, sizeof(pfi->pshm_name), "/%s", name.name.name);
	release_dentry_name_snapshot(&name);
	return copy_to_user(buffer, pfi, sizeof(*pfi)) ? -EFAULT : (int)sizeof(*pfi);
}

static int macho_proc_pipe_fdinfo(struct file *file, bool cloexec, u32 guards,
				  bool fileport, void __user *buffer)
{
	struct macho_pipe_fdinfo pfi = {};
	u64 ino = file_inode(file)->i_ino;
	bool is_write = !!(file->f_mode & FMODE_WRITE);

	macho_fill_proc_fileinfo(file, MACHO_PROC_FD_PIPE, cloexec, guards,
				 fileport, &pfi.pfi);
	macho_fill_inode_vstat(file, &pfi.pipe_stat);
	pfi.pipe_handle = ino ^ ((u64)is_write << 62);
	pfi.pipe_peerhandle = ino ^ ((u64)(!is_write) << 62);
	return copy_to_user(buffer, &pfi, sizeof(pfi)) ? -EFAULT : (int)sizeof(pfi);
}

struct macho_psem_fdinfo {
	struct macho_proc_fileinfo pfi;
	struct macho_vinfo_stat psem_stat;
	char psem_name[1024];
};

static_assert(sizeof(struct macho_psem_fdinfo) == 1184);

static int macho_proc_psem_fdinfo(struct file *file, bool cloexec, u32 guards,
				  void __user *buffer)
{
	struct macho_psem_fdinfo *pfi __free(kfree) = kzalloc(sizeof(*pfi), GFP_KERNEL_ACCOUNT);

	if (!pfi)
		return -ENOMEM;
	macho_fill_proc_fileinfo(file, MACHO_PROC_FD_PSEM, cloexec, guards,
				 false, &pfi->pfi);
	macho_fill_inode_vstat(file, &pfi->psem_stat);
	return copy_to_user(buffer, pfi, sizeof(*pfi)) ? -EFAULT : (int)sizeof(*pfi);
}

static int macho_proc_kqueue_fdinfo(struct file *file, bool cloexec, u32 guards,
				    void __user *buffer)
{
	struct macho_kqueue_fdinfo kfi = {};

	if (file) {
		macho_fill_proc_fileinfo(file, MACHO_PROC_FD_KQUEUE, cloexec, guards,
					 false, &kfi.pfi);
		macho_fill_inode_vstat(file, &kfi.kq_stat);
		kfi.kq_state = 0x10; /* PROC_KQUEUE_64 */
	} else {
		kfi.kq_stat.vst_mode = S_IFIFO;
		kfi.kq_state = 0x60; /* PROC_KQUEUE_WORKQ | PROC_KQUEUE_QOS */
	}
	return copy_to_user(buffer, &kfi, sizeof(kfi)) ? -EFAULT : (int)sizeof(kfi);
}

/* Darwin validates the record size before target, policy or descriptor lookup. */
static const u16 macho_pidfdinfo_sizes[] = {
	[1] = MACHO_PROC_VNODE_FDINFO_SIZE,
	[2] = 1200, /* vnode path */
	[3] = 792,  /* socket */
	[4] = 1184, /* POSIX semaphore */
	[5] = 1192, /* POSIX shared memory */
	[6] = 184,  /* pipe */
	[7] = 168,  /* kqueue */
	[8] = 160,  /* AppleTalk */
	[9] = 104,  /* kqueue extended */
	[10] = 56,  /* channel */
};

long macho_proc_pidfdinfo(pid_t pid, int flavor, int fd, void __user *buffer, u32 size)
{
	struct macho_proc_target target;
	struct file *file = NULL;
	struct files_struct *files;
	u32 guards = 0;
	bool cloexec = false;
	int ret, type;

	if (flavor <= 0 || flavor >= ARRAY_SIZE(macho_pidfdinfo_sizes))
		return -EINVAL;
	if ((buffer || flavor != 9) && size < macho_pidfdinfo_sizes[flavor])
		return -ENOMEM;
	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDFDINFO,
					 same_thread_group(target.task, current));
	if (ret) {
		macho_unlock_proc_target(&target);
		return ret;
	}
	if (flavor != 1 && flavor != 2 && flavor != 3 &&
	    flavor != 4 && flavor != 5 && flavor != 6 &&
	    flavor != 7 && flavor != 9) {
		macho_unlock_proc_target(&target);
		return -EOPNOTSUPP;
	}
	if (flavor == 7 && fd == -1) {
		macho_unlock_proc_target(&target);
		return macho_proc_kqueue_fdinfo(NULL, false, 0, buffer);
	}
	if (flavor == 9 && fd == -1) {
		macho_unlock_proc_target(&target);
		return 0;
	}
	if (fd < 0) {
		macho_unlock_proc_target(&target);
		return -EBADF;
	}

	/* Snapshot the open file and descriptor-local flags in the same fdtable. */
	task_lock(target.thread);
	files = target.thread->files;
	if (files) {
		spin_lock(&files->file_lock);
		file = files_lookup_fd_locked(files, fd);
		if (file) {
			get_file(file);
			cloexec = close_on_exec(fd, files);
			guards = darwin_fd_guard_flags(files_fdtable(files), fd);
		}
		spin_unlock(&files->file_lock);
	}
	task_unlock(target.thread);
	macho_unlock_proc_target(&target);
	if (!file)
		return -EBADF;

	type = macho_proc_fd_type(file);
	switch (flavor) {
	case 1:
		ret = type == MACHO_PROC_FD_VNODE ?
		      macho_proc_vnode_fdinfo(file, cloexec, guards, buffer) : -EBADF;
		break;
	case 2:
		ret = type == MACHO_PROC_FD_VNODE ?
		      macho_proc_vnode_fdpathinfo(file, cloexec, guards, buffer) : -EBADF;
		break;
	case 3:
		ret = type == MACHO_PROC_FD_SOCKET ?
		      macho_proc_socket_fdinfo(file, cloexec, guards, false, buffer) : -ENOTSOCK;
		break;
	case 4:
		ret = type == MACHO_PROC_FD_PSEM ?
		      macho_proc_psem_fdinfo(file, cloexec, guards, buffer) : -EBADF;
		break;
	case 5:
		ret = type == MACHO_PROC_FD_PSHM ?
		      macho_proc_pshm_fdinfo(file, cloexec, guards, false, buffer) : -EBADF;
		break;
	case 6:
		ret = type == MACHO_PROC_FD_PIPE ?
		      macho_proc_pipe_fdinfo(file, cloexec, guards, false, buffer) : -EBADF;
		break;
	case 7:
		ret = type == MACHO_PROC_FD_KQUEUE ?
		      macho_proc_kqueue_fdinfo(file, cloexec, guards, buffer) : -EBADF;
		break;
	case 9:
		ret = type == MACHO_PROC_FD_KQUEUE ? 0 : -EBADF;
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}
	fput(file);
	return ret;
}

enum macho_proc_fileport_flavor {
	MACHO_PROC_FILEPORT_VNODEPATH = 2,
	MACHO_PROC_FILEPORT_SOCKET = 3,
	MACHO_PROC_FILEPORT_PSHM = 5,
	MACHO_PROC_FILEPORT_PIPE = 6,
};

static bool macho_proc_fileport_same_user(const struct macho_proc_target *target)
{
	return (uid_eq(current_euid(), target->cred->euid) ||
		uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) &&
	       ptrace_may_access(target->thread, PTRACE_MODE_READ_REALCREDS);
}

long macho_proc_pidfileportinfo(pid_t pid, int flavor, u32 name, void __user *buffer, u32 size)
{
	struct macho_proc_target target;
	struct file *file;
	int ret, type;
	static const u16 sizes[] = {
		[MACHO_PROC_FILEPORT_VNODEPATH] = MACHO_PROC_VNODE_FILEPORTINFO_SIZE,
		[MACHO_PROC_FILEPORT_SOCKET] = 792,
		[MACHO_PROC_FILEPORT_PSHM] = 1192,
		[MACHO_PROC_FILEPORT_PIPE] = 184,
	};

	if (flavor <= 0 || flavor >= ARRAY_SIZE(sizes) || !sizes[flavor])
		return -EINVAL;
	if (size < sizes[flavor])
		return -ENOMEM;

	ret = macho_lock_proc_target(pid, &target);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDFILEPORTINFO,
					 same_thread_group(target.task, current));
	if (ret) {
		macho_unlock_proc_target(&target);
		return ret;
	}
	file = macho_proc_fileport_same_user(&target) ? macho_proc_fileport_get(target.mm, name) :
	       ERR_PTR(-EPERM);
	macho_unlock_proc_target(&target);
	if (IS_ERR(file))
		return PTR_ERR(file);

	type = macho_proc_fd_type(file);
	/* Darwin distinguishes ENOTSUP from EOPNOTSUPP for socket type mismatch. */
	ret = -ENOTSUPP;
	switch (flavor) {
	case MACHO_PROC_FILEPORT_VNODEPATH:
		if (type == MACHO_PROC_FD_VNODE)
			ret = macho_proc_vnode_fileportinfo(file, buffer);
		break;
	case MACHO_PROC_FILEPORT_SOCKET:
		ret = type == MACHO_PROC_FD_SOCKET ?
		      macho_proc_socket_fdinfo(file, false, 0, true, buffer) : -EOPNOTSUPP;
		break;
	case MACHO_PROC_FILEPORT_PSHM:
		ret = type == MACHO_PROC_FD_PSHM ?
		      macho_proc_pshm_fdinfo(file, false, 0, true, buffer) : -EBADF;
		break;
	case MACHO_PROC_FILEPORT_PIPE:
		ret = type == MACHO_PROC_FD_PIPE ?
		      macho_proc_pipe_fdinfo(file, false, 0, true, buffer) : -EBADF;
		break;
	default:
		ret = -EINVAL;
		break;
	}
	fput(file);
	return ret;
}

struct macho_proc_fileport_row {
	u32 name, type;
};

static_assert(sizeof(struct macho_proc_fileport_row) == 8);

static long macho_proc_pidlistfileports(pid_t pid, void __user *buffer, u32 size)
{
	struct macho_proc_fileport *entries __free(kvfree) = NULL;
	struct macho_proc_fileport_row *rows __free(kvfree) = NULL;
	struct macho_proc_target target;
	u32 count, capacity, i;
	long ret;

	ret = macho_lock_proc_target(pid, &target);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (ret)
		goto unlock;
	ret = -EPERM;
	if (!macho_proc_fileport_same_user(&target))
		goto unlock;
	ret = macho_proc_fileports_snapshot(target.mm, NULL, 0, &count);
	if (ret || !count)
		goto unlock;
	if (!buffer) {
		ret = min_t(u64, ((u64)count + 20) * sizeof(*rows), INT_MAX);
		goto unlock;
	}

	capacity = min3(count, size / (u32)sizeof(*rows), INT_MAX / (u32)sizeof(*rows));
	entries = kvmalloc_array(capacity, sizeof(*entries), GFP_KERNEL_ACCOUNT);
	rows = kvmalloc_array(capacity, sizeof(*rows), GFP_KERNEL_ACCOUNT);
	ret = -ENOMEM;
	if (!entries || !rows)
		goto unlock;
	ret = macho_proc_fileports_snapshot(target.mm, entries, capacity, &count);
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;

	for (i = 0; i < count; i++) {
		int type = macho_proc_fd_type(entries[i].file);

		fput(entries[i].file);
		if (type < 0)
			ret = type;
		rows[i].name = entries[i].name;
		rows[i].type = type;
	}
	if (ret)
		return ret;
	if (copy_to_user(buffer, rows, count * sizeof(*rows)))
		return -EFAULT;
	return count * sizeof(*rows);

unlock:
	macho_unlock_proc_target(&target);
	return ret;
}

struct macho_proc_taskinfo {
	u64 pti_virtual_size;
	u64 pti_resident_size;
	u64 pti_total_user;
	u64 pti_total_system;
	u64 pti_threads_user;
	u64 pti_threads_system;
	s32 pti_policy;
	s32 pti_faults;
	s32 pti_pageins;
	s32 pti_cow_faults;
	s32 pti_messages_sent;
	s32 pti_messages_received;
	s32 pti_syscalls_mach;
	s32 pti_syscalls_unix;
	s32 pti_csw;
	s32 pti_threadnum;
	s32 pti_numrunning;
	s32 pti_priority;
};

static_assert(sizeof(struct macho_proc_taskinfo) == 96);

struct macho_proc_taskallinfo {
	struct macho_proc_bsdinfo pbsd;
	struct macho_proc_taskinfo ptinfo;
};

static_assert(sizeof(struct macho_proc_taskallinfo) == 232);

struct macho_proc_regioninfo {
	u32 pri_protection;
	u32 pri_max_protection;
	u32 pri_inheritance;
	u32 pri_flags;
	u64 pri_offset;
	u32 pri_behavior;
	u32 pri_user_wired_count;
	u32 pri_user_tag;
	u32 pri_pages_resident;
	u32 pri_pages_shared_now_private;
	u32 pri_pages_swapped_out;
	u32 pri_pages_dirtied;
	u32 pri_ref_count;
	u32 pri_shadow_depth;
	u32 pri_share_mode;
	u32 pri_private_pages_resident;
	u32 pri_shared_pages_resident;
	u32 pri_obj_id;
	u32 pri_depth;
	u64 pri_address;
	u64 pri_size;
};

static_assert(sizeof(struct macho_proc_regioninfo) == 96);
static_assert(offsetof(struct macho_proc_regioninfo, pri_offset) == 16);
static_assert(offsetof(struct macho_proc_regioninfo, pri_address) == 80);

struct macho_proc_regionwithpathinfo {
	struct macho_proc_regioninfo prp_prinfo;
	u8 prp_vip[MACHO_PROC_VNODE_PATH_SIZE];
};

static_assert(sizeof(struct macho_proc_regionwithpathinfo) == 1272);

struct macho_proc_workqueueinfo {
	u32 pwq_nthreads;
	u32 pwq_runthreads;
	u32 pwq_blockedthreads;
	u32 pwq_state;
};

static_assert(sizeof(struct macho_proc_workqueueinfo) == 16);

struct macho_proc_archinfo {
	s32 p_cputype;
	s32 p_cpusubtype;
};

static_assert(sizeof(struct macho_proc_archinfo) == 8);

static void macho_fill_taskinfo(struct macho_proc_taskinfo *ptinfo,
				struct task_struct *leader,
				struct mm_struct *mm)
{
	struct rusage ru;
	struct task_struct *t;
	u64 threads_user = 0, threads_system = 0;
	s32 threadnum = 0, numrunning = 0;

	ptinfo->pti_virtual_size = (u64)READ_ONCE(mm->total_vm) << PAGE_SHIFT;
	ptinfo->pti_resident_size = (u64)get_mm_rss_sum(mm) << PAGE_SHIFT;
	getrusage(leader, RUSAGE_SELF, &ru);
	ptinfo->pti_total_user = (u64)ru.ru_utime.tv_sec * NSEC_PER_SEC +
				 ru.ru_utime.tv_usec * NSEC_PER_USEC;
	ptinfo->pti_total_system = (u64)ru.ru_stime.tv_sec * NSEC_PER_SEC +
				   ru.ru_stime.tv_usec * NSEC_PER_USEC;

	rcu_read_lock();
	for_each_thread(leader, t) {
		u64 ut = 0, st = 0;

		if (!macho_thread_is_user(t) || READ_ONCE(t->exit_state) ||
		    (READ_ONCE(t->flags) & PF_EXITING))
			continue;
		task_cputime_adjusted(t, &ut, &st);
		threads_user += ut;
		threads_system += st;
		threadnum++;
		if (!READ_ONCE(t->__state))
			numrunning++;
	}
	rcu_read_unlock();

	ptinfo->pti_threads_user = threads_user;
	ptinfo->pti_threads_system = threads_system;
	ptinfo->pti_policy = 1; /* POLICY_TIMESHARE */
	ptinfo->pti_faults = clamp_val(ru.ru_minflt + ru.ru_majflt, 0L, (long)S32_MAX);
	ptinfo->pti_pageins = clamp_val(ru.ru_majflt, 0L, (long)S32_MAX);
	ptinfo->pti_cow_faults = clamp_val(ru.ru_minflt / 4, 0L, (long)S32_MAX);
	ptinfo->pti_csw = clamp_val(ru.ru_nvcsw + ru.ru_nivcsw, 0L, (long)S32_MAX);
	ptinfo->pti_threadnum = max_t(s32, threadnum, 1);
	ptinfo->pti_numrunning = numrunning;
	ptinfo->pti_priority = clamp_val(31 - task_nice(leader), 0, 63);
}

static long macho_proc_taskinfo(pid_t pid, int flavor, void __user *buffer)
{
	struct macho_proc_taskallinfo all = {};
	bool with_bsd = flavor == DARWIN_PROC_PIDTASKALLINFO;
	size_t len = with_bsd ? sizeof(all) : sizeof(all.ptinfo);
	const void *src = with_bsd ? (const void *)&all : (const void *)&all.ptinfo;
	struct macho_proc_target target;
	int ret;

	if (pid == 0) {
		struct timespec64 boot;
		u64 kmem;
		int cpu;

		if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (ret)
			return ret;
		for_each_possible_cpu(cpu) {
			const struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);

			all.ptinfo.pti_total_system += kcs->cpustat[CPUTIME_SYSTEM] +
						       kcs->cpustat[CPUTIME_IRQ] +
						       kcs->cpustat[CPUTIME_SOFTIRQ];
		}
		all.ptinfo.pti_threads_system = all.ptinfo.pti_total_system;
		kmem = (u64)global_node_page_state_pages(NR_SLAB_RECLAIMABLE_B) * PAGE_SIZE +
		       (u64)global_node_page_state_pages(NR_SLAB_UNRECLAIMABLE_B) * PAGE_SIZE +
		       ((u64)global_node_page_state(NR_PAGETABLE) << PAGE_SHIFT) +
		       ((u64)global_node_page_state(NR_KERNEL_STACK_KB) << 10);
		all.ptinfo.pti_resident_size = max_t(u64, kmem, 64ULL << 20);
		all.ptinfo.pti_virtual_size = all.ptinfo.pti_resident_size;
		all.ptinfo.pti_policy = 1;
		all.ptinfo.pti_threadnum = num_online_cpus();
		all.ptinfo.pti_numrunning = 1;
		all.ptinfo.pti_priority = 95;
		if (with_bsd) {
			all.pbsd.status = DARWIN_PROC_SRUN;
			all.pbsd.flags = DARWIN_PROC_FLAG_SYSTEM |
					 DARWIN_PROC_FLAG_LP64 |
					 DARWIN_PROC_FLAG_SLEADER;
			strscpy(all.pbsd.comm, "kernel_task", sizeof(all.pbsd.comm));
			strscpy(all.pbsd.name, "kernel_task", sizeof(all.pbsd.name));
			all.pbsd.tty_dev = U32_MAX;
			getboottime64(&boot);
			all.pbsd.start_sec = boot.tv_sec;
			all.pbsd.start_usec = boot.tv_nsec / NSEC_PER_USEC;
		}
		return copy_to_user(buffer, src, len) ? -EFAULT : (long)len;
	}

	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (!ret && with_bsd)
		ret = macho_fill_bsdinfo(&all.pbsd, target.task, target.mm,
					 target.cred, pid, false);
	if (!ret)
		macho_fill_taskinfo(&all.ptinfo, target.task, target.mm);
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return copy_to_user(buffer, src, len) ? -EFAULT : (long)len;
}

static long macho_proc_regioninfo(pid_t pid, int flavor, u64 arg, void __user *buffer)
{
	struct macho_proc_regioninfo prinfo = {};
	struct macho_proc_target target;
	struct file *file = NULL;
	bool found = false;
	int ret;

	if (pid == 0)
		return -EPERM;
	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (ret) {
		macho_unlock_proc_target(&target);
		return ret;
	}
	if (flavor != DARWIN_PROC_PIDREGIONPATHINFO3 && arg >= target.mm->task_size) {
		macho_unlock_proc_target(&target);
		return -EINVAL;
	}

	ret = mmap_read_lock_killable(target.mm);
	if (!ret) {
		u64 start = flavor == DARWIN_PROC_PIDREGIONPATHINFO3 ? 0 : arg;
		VMA_ITERATOR(vmi, target.mm, start);
		struct vm_area_struct *vma;

		for_each_vma(vmi, vma) {
			struct file *f = vma->vm_file;
			bool has_vnode = f &&
					 !(f->f_path.mnt->mnt_flags & MNT_INTERNAL) &&
					 !d_unlinked(f->f_path.dentry);
			u64 npages;

			if (flavor == DARWIN_PROC_PIDREGIONPATHINFO2 && !has_vnode)
				continue;
			if (flavor == DARWIN_PROC_PIDREGIONPATHINFO3) {
				dev_t sdev;

				if (!has_vnode)
					continue;
				sdev = file_inode(f)->i_sb->s_dev;
				if (!macho_dev_encodable(sdev) ||
				    macho_device_number(sdev) != (u32)arg)
					continue;
			}

			prinfo.pri_protection =
				((vma->vm_flags & VM_READ) ? 1U : 0U) |
				((vma->vm_flags & VM_WRITE) ? 2U : 0U) |
				((vma->vm_flags & VM_EXEC) ? 4U : 0U);
			prinfo.pri_max_protection =
				((vma->vm_flags & VM_MAYREAD) ? 1U : 0U) |
				((vma->vm_flags & VM_MAYWRITE) ? 2U : 0U) |
				((vma->vm_flags & VM_MAYEXEC) ? 4U : 0U);
			prinfo.pri_inheritance = (vma->vm_flags & VM_DONTCOPY) ? 2U :
						 ((vma->vm_flags & VM_SHARED) ? 0U : 1U);
			prinfo.pri_flags = (vma->vm_flags & VM_SHARED) ? 2U : 0U;
			prinfo.pri_offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
			prinfo.pri_user_wired_count = (vma->vm_flags & VM_LOCKED) ? 1U : 0U;
			npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
			prinfo.pri_pages_resident = min_t(u64, npages, U32_MAX);
			prinfo.pri_ref_count = (vma->vm_flags & VM_SHARED) ? 2U : 1U;
			prinfo.pri_share_mode = (vma->vm_flags & VM_SHARED) ? 4U :
						(has_vnode ? 1U : 2U);
			if (vma->vm_flags & VM_SHARED)
				prinfo.pri_shared_pages_resident = prinfo.pri_pages_resident;
			else
				prinfo.pri_private_pages_resident = prinfo.pri_pages_resident;
			prinfo.pri_obj_id = has_vnode ? (u32)file_inode(f)->i_ino :
					    (u32)(vma->vm_start >> PAGE_SHIFT);
			prinfo.pri_address = vma->vm_start;
			prinfo.pri_size = vma->vm_end - vma->vm_start;
			if (flavor != DARWIN_PROC_PIDREGIONINFO && has_vnode)
				file = get_file(f);
			found = true;
			break;
		}
		mmap_read_unlock(target.mm);
	}
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	if (!found)
		return -EINVAL;

	if (flavor == DARWIN_PROC_PIDREGIONINFO)
		return copy_to_user(buffer, &prinfo, sizeof(prinfo)) ?
		       -EFAULT : (long)sizeof(prinfo);

	{
		struct macho_proc_regionwithpathinfo *rwpi __free(kfree) =
			kzalloc(sizeof(*rwpi), GFP_KERNEL_ACCOUNT);

		if (!rwpi) {
			if (file)
				fput(file);
			return -ENOMEM;
		}
		rwpi->prp_prinfo = prinfo;
		if (file) {
			int verr = macho_proc_fill_vnode_path(&file->f_path,
							      NULL,
							      rwpi->prp_vip);

			fput(file);
			if (verr && flavor != DARWIN_PROC_PIDREGIONPATHINFO)
				return -EINVAL;
		}
		return copy_to_user(buffer, rwpi, sizeof(*rwpi)) ?
		       -EFAULT : (long)sizeof(*rwpi);
	}
}

static long macho_proc_vnodepathinfo(pid_t pid, void __user *buffer)
{
	const size_t total_len = 2 * MACHO_PROC_VNODE_PATH_SIZE;
	u8 *vpi __free(kfree) = NULL;
	struct macho_proc_target target;
	struct path cdir = {}, rdir = {}, caller_root = {};
	bool has_cdir = false, has_rdir = false;
	int ret;

	static_assert(2 * MACHO_PROC_VNODE_PATH_SIZE == 2352);
	if (pid == 0) {
		if (!uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (ret)
			return ret;
		return clear_user(buffer, total_len) ? -EFAULT : (long)total_len;
	}

	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (!ret) {
		get_fs_root(current->fs, &caller_root);
		task_lock(target.thread);
		if (target.thread->fs) {
			get_fs_pwd(target.thread->fs, &cdir);
			has_cdir = true;
			get_fs_root(target.thread->fs, &rdir);
			has_rdir = !path_equal(&rdir, &caller_root);
		}
		task_unlock(target.thread);
	}
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;

	vpi = kzalloc(total_len, GFP_KERNEL_ACCOUNT);
	if (!vpi) {
		ret = -ENOMEM;
		goto out_paths;
	}
	if (has_cdir)
		ret = macho_proc_fill_vnode_path(&cdir, &caller_root, vpi);
	if (!ret && has_rdir)
		ret = macho_proc_fill_vnode_path(&rdir, &caller_root,
						 vpi + MACHO_PROC_VNODE_PATH_SIZE);
	if (!ret)
		ret = copy_to_user(buffer, vpi, total_len) ? -EFAULT : (int)total_len;

out_paths:
	if (has_cdir)
		path_put(&cdir);
	if (rdir.dentry)
		path_put(&rdir);
	if (caller_root.dentry)
		path_put(&caller_root);
	return ret;
}

static long macho_proc_workqueueinfo(pid_t pid, void __user *buffer)
{
	struct macho_proc_workqueueinfo pwq = { .pwq_state = 0x4 /* WQ_FLAGS_AVAILABLE */ };
	struct macho_proc_target target;
	struct task_struct *t;
	int ret;

	if (pid == 0)
		return -EINVAL;
	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (!ret) {
		rcu_read_lock();
		for_each_thread(target.task, t) {
			if (t == target.task || !macho_thread_is_user(t) ||
			    READ_ONCE(t->exit_state) || (READ_ONCE(t->flags) & PF_EXITING))
				continue;
			pwq.pwq_nthreads++;
			if (READ_ONCE(darwin_task_ro(t)->thread_parked))
				continue;
			if (!READ_ONCE(t->__state))
				pwq.pwq_runthreads++;
			else
				pwq.pwq_blockedthreads++;
		}
		rcu_read_unlock();
	}
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return copy_to_user(buffer, &pwq, sizeof(pwq)) ? -EFAULT : (long)sizeof(pwq);
}

static long macho_proc_arch_or_platform(pid_t pid, bool is_arch, void __user *buffer)
{
	struct macho_proc_archinfo arch = {
		.p_cputype = 0x01000007, /* CPU_TYPE_X86_64 */
		.p_cpusubtype = 3,       /* CPU_SUBTYPE_X86_64_ALL */
	};
	u32 platform = 1; /* PLATFORM_MACOS */
	int ret;

	if (pid == 0) {
		if (is_arch && !uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 false);
		if (ret)
			return ret;
	} else {
		struct task_struct *leader, *thread;
		struct mm_struct *mm = NULL;
		const struct cred *cred;
		bool self;

		rcu_read_lock();
		leader = find_task_by_vpid(pid);
		if (!leader || !thread_group_leader(leader) ||
		    task_active_pid_ns(leader) != task_active_pid_ns(current) ||
		    !atomic_read(&leader->signal->live)) {
			rcu_read_unlock();
			return -ESRCH;
		}
		for_each_thread(leader, thread) {
			if (!macho_thread_is_user(thread) || READ_ONCE(thread->exit_state) ||
			    (READ_ONCE(thread->flags) & PF_EXITING))
				continue;
			task_lock(thread);
			if (thread->mm && mmget_not_zero(thread->mm)) {
				mm = thread->mm;
				task_unlock(thread);
				break;
			}
			task_unlock(thread);
		}
		if (!mm) {
			rcu_read_unlock();
			return -ESRCH;
		}
		cred = get_cred(macho_task_cred_rcu(thread));
		self = same_thread_group(leader, current);
		rcu_read_unlock();

		if (cred->user_ns != current_user_ns() ||
		    (is_arch && !uid_eq(current_euid(), cred->euid) &&
		     !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))))
			ret = -EPERM;
		else if (!darwin_mm_is_macho(mm) || !macho_mm_pidversion(mm))
			ret = -EOPNOTSUPP;
		else
			ret = macho_sandbox_check_target(
				MACHO_SB_OP_PROCESS_INFO_PIDINFO, self);
		if (!ret)
			platform = READ_ONCE(darwin_mm_ro(mm)->platform) ?: 1;
		put_cred(cred);
		mmput(mm);
		if (ret)
			return ret;
	}

	if (is_arch)
		return copy_to_user(buffer, &arch, sizeof(arch)) ?
		       -EFAULT : (long)sizeof(arch);
	return copy_to_user(buffer, &platform, sizeof(platform)) ?
	       -EFAULT : (long)sizeof(platform);
}

struct macho_proc_exitreasonbasicinfo {
	u32 beri_namespace;
	u64 beri_code;
	u64 beri_flags;
	u32 beri_reason_buf_size;
} __packed;

struct macho_proc_exitreasoninfo {
	u32 eri_namespace;
	u64 eri_code;
	u64 eri_flags;
	u32 eri_reason_buf_size;
	u64 eri_kcd_buf;
} __packed;

struct macho_proc_ipctableinfo {
	u32 table_size;
	u32 table_free;
};

struct macho_proc_threadschedinfo {
	u64 int_time_ns;
};

struct macho_proc_threadcounts_data {
	u64 ptcd_instructions;
	u64 ptcd_cycles;
	u64 ptcd_user_time_mach;
	u64 ptcd_system_time_mach;
	u64 ptcd_energy_nj;
};

struct macho_proc_threadcounts {
	u16 ptc_len;
	u16 ptc_reserved0;
	u32 ptc_reserved1;
};

static_assert(sizeof(struct macho_proc_exitreasonbasicinfo) == 24);
static_assert(sizeof(struct macho_proc_exitreasoninfo) == 32);
static_assert(sizeof(struct macho_proc_ipctableinfo) == 8);
static_assert(sizeof(struct macho_proc_threadschedinfo) == 8);
static_assert(sizeof(struct macho_proc_threadcounts) == 8);
static_assert(sizeof(struct macho_proc_threadcounts_data) == 40);

static long macho_proc_noteexit_or_reason(pid_t pid, int flavor, u32 ext_flags,
					  u64 ext_id, void __user *buffer)
{
	struct macho_proc_target target;
	u32 exit_code = 0;
	int ret;

	ret = macho_lock_proc_target_ext_id(pid, &target, true, ext_flags, ext_id);
	if (!ret) {
		ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
						 same_thread_group(target.task, current));
		exit_code = READ_ONCE(target.task->exit_code);
		macho_unlock_proc_target(&target);
	} else if (ret == -ESRCH) {
		struct task_struct *leader;
		const struct cred *cred;

		ret = macho_lookup_zombie_leader(pid, true, &leader, &cred);
		if (ret)
			return ret;
		if ((ext_flags & (DARWIN_PIF_COMPARE_IDVERSION |
				  DARWIN_PIF_COMPARE_UNIQUEID)) && ext_id != 0)
			ret = -ESRCH;
		else if (!uid_eq(current_euid(), cred->euid) &&
			 !uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			ret = -EPERM;
		else
			ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO, false);
		exit_code = READ_ONCE(leader->exit_code);
		put_cred(cred);
		put_task_struct(leader);
	}
	if (ret)
		return ret;

	if (flavor == DARWIN_PROC_PIDNOTEEXIT)
		return copy_to_user(buffer, &exit_code, sizeof(exit_code)) ?
		       -EFAULT : (long)sizeof(exit_code);
	if (flavor == DARWIN_PROC_PIDEXITREASONBASICINFO) {
		struct macho_proc_exitreasonbasicinfo beri = {};

		return copy_to_user(buffer, &beri, sizeof(beri)) ?
		       -EFAULT : (long)sizeof(beri);
	}
	{
		struct macho_proc_exitreasoninfo eri = {};

		if (copy_from_user(&eri, buffer, sizeof(eri)))
			return -EFAULT;
		eri.eri_namespace = 0;
		eri.eri_code = 0;
		eri.eri_flags = 0;
		eri.eri_reason_buf_size = 0;
		return copy_to_user(buffer, &eri, sizeof(eri)) ?
		       -EFAULT : (long)sizeof(eri);
	}
}

static long macho_proc_empty_list(pid_t pid, u32 ext_flags, u64 ext_id)
{
	struct macho_proc_target target;
	int ret;

	ret = macho_lock_proc_target_ext_id(pid, &target, true, ext_flags, ext_id);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	macho_unlock_proc_target(&target);
	return ret;
}

static long macho_proc_vmrtfaultinfo(pid_t pid, u32 ext_flags, u64 ext_id)
{
	struct macho_proc_target target;
	bool self;
	int ret;

	ret = macho_lock_proc_target_ext_id(pid, &target, true, ext_flags, ext_id);
	if (ret)
		return ret;
	self = same_thread_group(target.task, current);
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO, self);
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return self ? 0 : -EINVAL;
}

static long macho_proc_ipctableinfo(pid_t pid, u32 ext_flags, u64 ext_id,
				    void __user *buffer)
{
	struct macho_proc_ipctableinfo info = {
		.table_size = 1024,
		.table_free = 512,
	};
	struct macho_proc_target target;
	int ret;

	ret = macho_lock_proc_target_ext_id(pid, &target, true, ext_flags, ext_id);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return copy_to_user(buffer, &info, sizeof(info)) ? -EFAULT : (long)sizeof(info);
}

static long macho_proc_thread_extra(pid_t pid, int flavor, u64 arg, u32 ext_flags,
				    u64 ext_id, void __user *buffer, u32 size)
{
	struct macho_thread_extended_info tinfo = {};
	struct macho_proc_target target;
	int ret;

	ret = macho_lock_proc_target_ext_id(pid, &target, true, ext_flags, ext_id);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	if (!ret)
		ret = macho_proc_thread_by_handle(target.task, target.mm, arg, &tinfo);
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;

	if (flavor == DARWIN_PROC_PIDTHREADSCHEDINFO) {
		struct macho_proc_threadschedinfo sinfo = {};

		return copy_to_user(buffer, &sinfo, sizeof(sinfo)) ?
		       -EFAULT : (long)sizeof(sinfo);
	}
	{
		struct {
			struct macho_proc_threadcounts hdr;
			struct macho_proc_threadcounts_data data;
		} out = {};
		u32 out_len = sizeof(out.hdr);

		if (size >= sizeof(out)) {
			out.hdr.ptc_len = 1;
			out.data.ptcd_user_time_mach = tinfo.user_time;
			out.data.ptcd_system_time_mach = tinfo.system_time;
			out_len = sizeof(out);
		}
		return copy_to_user(buffer, &out, out_len) ? -EFAULT : (long)out_len;
	}
}

static long macho_proc_piddynkqueueinfo(pid_t pid, int flavor, u64 kq_id,
				       void __user *buffer, u32 size)
{
	struct macho_proc_target target;
	u32 min_size;
	int ret;

	if (flavor == 0)
		min_size = 152; /* sizeof(struct kqueue_dyninfo) */
	else if (flavor == 1)
		min_size = buffer ? 104 : 0; /* sizeof(struct kevent_extinfo) */
	else
		return -EINVAL;
	if (size < min_size)
		return -ENOMEM;

	ret = macho_lock_proc_target_ext(pid, &target, true);
	if (ret)
		return ret;
	ret = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_INFO_PIDINFO,
					 same_thread_group(target.task, current));
	macho_unlock_proc_target(&target);
	if (ret)
		return ret;
	return -ENOENT;
}

static const u16 macho_pidinfo_sizes[] = {
	[DARWIN_PROC_PIDLISTFDS] = 8,
	[DARWIN_PROC_PIDTASKALLINFO] = sizeof(struct macho_proc_taskallinfo),
	[DARWIN_PROC_PIDTBSDINFO] = sizeof(struct macho_proc_bsdinfo),
	[DARWIN_PROC_PIDTASKINFO] = sizeof(struct macho_proc_taskinfo),
	[DARWIN_PROC_PIDTHREADINFO] = sizeof(struct macho_thread_extended_info),
	[DARWIN_PROC_PIDLISTTHREADS] = sizeof(u64),
	[DARWIN_PROC_PIDREGIONINFO] = sizeof(struct macho_proc_regioninfo),
	[DARWIN_PROC_PIDREGIONPATHINFO] = sizeof(struct macho_proc_regionwithpathinfo),
	[DARWIN_PROC_PIDVNODEPATHINFO] = 2 * MACHO_PROC_VNODE_PATH_SIZE,
	[DARWIN_PROC_PIDTHREADPATHINFO] = sizeof(struct macho_thread_extended_info) +
					  MACHO_PROC_VNODE_PATH_SIZE,
	[DARWIN_PROC_PIDPATHINFO] = DARWIN_PROC_PIDPATHINFO_SIZE,
	[DARWIN_PROC_PIDWORKQUEUEINFO] = sizeof(struct macho_proc_workqueueinfo),
	[DARWIN_PROC_PIDT_SHORTBSDINFO] = sizeof(struct macho_proc_bsdshortinfo),
	[DARWIN_PROC_PIDLISTFILEPORTS] = sizeof(struct macho_proc_fileport_row),
	[DARWIN_PROC_PIDTHREADID64INFO] = sizeof(struct macho_thread_extended_info),
	[DARWIN_PROC_PIDUNIQIDENTIFIERINFO] = sizeof(struct macho_proc_identity),
	[DARWIN_PROC_PIDT_BSDINFOWITHUNIQID] =
		sizeof(struct macho_proc_bsdinfo) + sizeof(struct macho_proc_identity),
	[DARWIN_PROC_PIDARCHINFO] = sizeof(struct macho_proc_archinfo),
	[DARWIN_PROC_PIDCOALITIONINFO] = sizeof(struct macho_proc_coalitions),
	[DARWIN_PROC_PIDNOTEEXIT] = sizeof(u32),
	[DARWIN_PROC_PIDREGIONPATHINFO2] = sizeof(struct macho_proc_regionwithpathinfo),
	[DARWIN_PROC_PIDREGIONPATHINFO3] = sizeof(struct macho_proc_regionwithpathinfo),
	[DARWIN_PROC_PIDEXITREASONINFO] = sizeof(struct macho_proc_exitreasoninfo),
	[DARWIN_PROC_PIDEXITREASONBASICINFO] = sizeof(struct macho_proc_exitreasonbasicinfo),
	[DARWIN_PROC_PIDLISTUPTRS] = sizeof(u64),
	[DARWIN_PROC_PIDLISTDYNKQUEUES] = sizeof(u64),
	[DARWIN_PROC_PIDLISTTHREADIDS] = sizeof(u64),
	[DARWIN_PROC_PIDVMRTFAULTINFO] = 56, /* sizeof(vm_rtfault_record_t) */
	[DARWIN_PROC_PIDPLATFORMINFO] = sizeof(u32),
	[DARWIN_PROC_PIDREGIONPATH] = sizeof(struct macho_proc_regionpath),
	[DARWIN_PROC_PIDIPCTABLEINFO] = sizeof(struct macho_proc_ipctableinfo),
	[DARWIN_PROC_PIDTHREADSCHEDINFO] = sizeof(struct macho_proc_threadschedinfo),
	[DARWIN_PROC_PIDTHREADCOUNTS] = sizeof(struct macho_proc_threadcounts),
};

static long macho_proc_pidinfo_internal(pid_t pid, u32 ext_flags, u64 ext_id,
					int flavor, u64 arg, void __user *buffer, u32 size)
{
	bool sizing = !buffer &&
		      (flavor == DARWIN_PROC_PIDLISTFDS ||
		       flavor == DARWIN_PROC_PIDLISTFILEPORTS ||
		       flavor == DARWIN_PROC_PIDLISTUPTRS ||
		       flavor == DARWIN_PROC_PIDLISTDYNKQUEUES ||
		       flavor == DARWIN_PROC_PIDVMRTFAULTINFO);

	if (flavor <= 0 || flavor >= ARRAY_SIZE(macho_pidinfo_sizes) ||
	    !macho_pidinfo_sizes[flavor])
		return -EINVAL;
	if (!sizing && size < macho_pidinfo_sizes[flavor])
		return -ENOMEM;
	if (flavor == DARWIN_PROC_PIDPATHINFO && size > DARWIN_PROC_PIDPATHINFO_MAXSIZE)
		return -EOVERFLOW;

	switch (flavor) {
	case DARWIN_PROC_PIDTBSDINFO:
	case DARWIN_PROC_PIDT_SHORTBSDINFO:
	case DARWIN_PROC_PIDT_BSDINFOWITHUNIQID:
		return macho_proc_bsdinfo(pid, flavor, arg != 0, ext_flags, ext_id, buffer);
	case DARWIN_PROC_PIDUNIQIDENTIFIERINFO:
		return macho_proc_identity(pid, arg != 0, ext_flags, ext_id, buffer);
	case DARWIN_PROC_PIDNOTEEXIT:
	case DARWIN_PROC_PIDEXITREASONINFO:
	case DARWIN_PROC_PIDEXITREASONBASICINFO:
		return macho_proc_noteexit_or_reason(pid, flavor, ext_flags, ext_id, buffer);
	case DARWIN_PROC_PIDLISTUPTRS:
	case DARWIN_PROC_PIDLISTDYNKQUEUES:
		return macho_proc_empty_list(pid, ext_flags, ext_id);
	case DARWIN_PROC_PIDVMRTFAULTINFO:
		return macho_proc_vmrtfaultinfo(pid, ext_flags, ext_id);
	case DARWIN_PROC_PIDIPCTABLEINFO:
		return macho_proc_ipctableinfo(pid, ext_flags, ext_id, buffer);
	case DARWIN_PROC_PIDTHREADSCHEDINFO:
	case DARWIN_PROC_PIDTHREADCOUNTS:
		return macho_proc_thread_extra(pid, flavor, arg, ext_flags, ext_id, buffer, size);
	default:
		break;
	}

	/* Verify extended_id for remaining flavors if requested. */
	if (ext_flags & (DARWIN_PIF_COMPARE_IDVERSION | DARWIN_PIF_COMPARE_UNIQUEID)) {
		if (pid < 0)
			return -ESRCH;
		if (pid == 0) {
			if (ext_id != 0)
				return -ESRCH;
		} else {
			struct macho_proc_target target;
			int ret = macho_lock_proc_target_ext_id(pid, &target, false,
								ext_flags, ext_id);

			if (ret)
				return ret;
			macho_unlock_proc_target(&target);
		}
	}

	if (flavor == DARWIN_PROC_PIDLISTFILEPORTS)
		return macho_proc_pidlistfileports(pid, buffer, size);

	switch (flavor) {
	case DARWIN_PROC_PIDLISTFDS:
		return macho_proc_pidlistfds(pid, buffer, size);
	case DARWIN_PROC_PIDTASKALLINFO:
	case DARWIN_PROC_PIDTASKINFO:
		return macho_proc_taskinfo(pid, flavor, buffer);
	case DARWIN_PROC_PIDTHREADINFO:
	case DARWIN_PROC_PIDTHREADID64INFO:
	case DARWIN_PROC_PIDLISTTHREADS:
	case DARWIN_PROC_PIDLISTTHREADIDS:
		return macho_proc_pidthreads(pid, flavor, arg, buffer, size);
	case DARWIN_PROC_PIDTHREADPATHINFO:
		return -ENOTSUPP;
	case DARWIN_PROC_PIDREGIONINFO:
	case DARWIN_PROC_PIDREGIONPATHINFO:
	case DARWIN_PROC_PIDREGIONPATHINFO2:
	case DARWIN_PROC_PIDREGIONPATHINFO3:
		return macho_proc_regioninfo(pid, flavor, arg, buffer);
	case DARWIN_PROC_PIDVNODEPATHINFO:
		return macho_proc_vnodepathinfo(pid, buffer);
	case DARWIN_PROC_PIDWORKQUEUEINFO:
		return macho_proc_workqueueinfo(pid, buffer);
	case DARWIN_PROC_PIDARCHINFO:
		return macho_proc_arch_or_platform(pid, true, buffer);
	case DARWIN_PROC_PIDCOALITIONINFO:
		return macho_proc_coalitioninfo(pid, buffer);
	case DARWIN_PROC_PIDPATHINFO:
		return macho_proc_pidpath(pid, buffer, size);
	case DARWIN_PROC_PIDPLATFORMINFO:
		return macho_proc_arch_or_platform(pid, false, buffer);
	case DARWIN_PROC_PIDREGIONPATH:
		return macho_proc_regionpath(pid, arg, buffer);
	default:
		return -EINVAL;
	}
}

long macho_proc_pidinfo(pid_t pid, int flavor, u64 arg, void __user *buffer, u32 size)
{
	return macho_proc_pidinfo_internal(pid, 0, 0, flavor, arg, buffer, size);
}

long macho_proc_set_dyld_images(pid_t pid, u64 address, u32 size)
{
	struct mm_struct *mm = current->mm;
	struct darwin_mm *dmm;
	u64 end;
	long ret = -EINVAL;

	if (pid != task_tgid_vnr(current) || !address ||
	    check_add_overflow(address, (u64)size, &end))
		return -EINVAL;
	dmm = darwin_mm_ensure(mm);
	if (!dmm)
		return -ENOMEM;

	/* The caller publishes an address, which may be read later by a debugger. */
	mmap_write_lock(mm);
	if (!dmm->dyld_info_final) {
		dmm->dyld_info_final = dmm->dyld_info_address ||
				       dmm->dyld_info_size;
		dmm->dyld_info_address = address;
		dmm->dyld_info_size = size;
		ret = 0;
	}
	mmap_write_unlock(mm);
	return ret;
}

long macho_proc_info_extended_id(int callnum, pid_t pid, u32 flavor, u32 flags,
				 u64 ext_id, u64 arg, const struct pt_regs *regs)
{
	unsigned long buf_slot, size_slot;
	u64 buf_addr = 0, buf_size = 0;

	/* XNU only rejects setting both identity compare flags simultaneously. */
	if ((flags & (DARWIN_PIF_COMPARE_IDVERSION | DARWIN_PIF_COMPARE_UNIQUEID)) ==
	    (DARWIN_PIF_COMPARE_IDVERSION | DARWIN_PIF_COMPARE_UNIQUEID))
		return -EINVAL;
	if (check_add_overflow(regs->sp, sizeof(u64), &buf_slot) ||
	    check_add_overflow(regs->sp, 2 * sizeof(u64), &size_slot) ||
	    get_user(buf_addr, (const u64 __user *)buf_slot) ||
	    get_user(buf_size, (const u64 __user *)size_slot))
		return -EFAULT;

	if (macho_proc_signal_call(callnum))
		return macho_proc_signal(callnum, pid, flavor, u64_to_user_ptr(buf_addr),
					 (u32)buf_size);
	switch (callnum) {
	case DARWIN_PROC_INFO_CALL_LISTPIDS:
		return macho_proc_listpids((u32)pid, flavor, u64_to_user_ptr(buf_addr),
					   (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_PIDINFO:
		return macho_proc_pidinfo_internal(pid, flags, ext_id, flavor, arg,
						   u64_to_user_ptr(buf_addr),
						   (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_PIDFDINFO:
		return macho_proc_pidfdinfo(pid, flavor, (int)arg,
					    u64_to_user_ptr(buf_addr), (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_KERNMSGBUF:
		return macho_proc_kernmsgbuf(u64_to_user_ptr(buf_addr), (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_SETCONTROL:
		return macho_proc_setcontrol(pid, flavor, u64_to_user_ptr(buf_addr),
					     (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_PIDFILEPORTINFO:
		return macho_proc_pidfileportinfo(pid, flavor, (u32)arg,
						  u64_to_user_ptr(buf_addr),
						  (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_DIRTYCONTROL:
		return macho_proc_dirtycontrol(pid, flavor, (u32)arg);
	case DARWIN_PROC_INFO_CALL_PIDRUSAGE:
		return macho_proc_pidrusage(pid, flavor, u64_to_user_ptr(buf_addr));
	case DARWIN_PROC_INFO_CALL_PIDORIGINATORINFO:
		return macho_proc_pidoriginatorinfo(pid, flavor,
						    u64_to_user_ptr(buf_addr),
						    (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_LISTCOALITIONS:
		return macho_proc_listcoalitions((u32)pid, flavor,
						 u64_to_user_ptr(buf_addr),
						 (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_CANUSEFGHW:
		return macho_proc_canusefghw(pid, u64_to_user_ptr(buf_addr),
					     (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_PIDDYNKQUEUEINFO:
		return macho_proc_piddynkqueueinfo(pid, flavor, arg,
						   u64_to_user_ptr(buf_addr),
						   (u32)buf_size);
	case DARWIN_PROC_INFO_CALL_SET_DYLD_IMAGES:
		return macho_proc_set_dyld_images(pid, buf_addr, (u32)buf_size);
	default:
		return -EINVAL;
	}
}
