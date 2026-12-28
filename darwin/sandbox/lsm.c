// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Linux Security Module (LSM) registration and hooks for the macOS 26.5
 * (25F71) Seatbelt Sandbox policy engine.
 */

#include <linux/binfmts.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/ipc.h>
#include <linux/lsm_hooks.h>
#include <linux/macho_disk.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_tty.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/socket.h>
#include <linux/stat.h>
#include <asm/ioctls.h>
#include <asm/termbits.h>
#if IS_ENABLED(CONFIG_NET)
#include <net/sock.h>
#include <net/tcp_states.h>
#endif
#include <uapi/linux/lsm.h>
#include <uapi/linux/mount.h>

/* --- Process, Exec, Time, Scheduling, and Signals --- */

static int darwin_sandbox_task_alloc(struct task_struct *task, u64 clone_flags)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (!(clone_flags & CLONE_THREAD))
		return macho_sandbox_check_op(MACHO_SB_OP_PROCESS_FORK);
	return 0;
}

static int darwin_lsm_check_noquarantine(const struct path *path)
{
	if (likely(!darwin_task_ro(current)->resolve_noquarantine))
		return 0;
	return macho_quarantine_check_resolve(path);
}

static int darwin_sandbox_bprm_creds_for_exec(struct linux_binprm *bprm)
{
	bool unsandbox = false;
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (bprm->is_check)
		return 0;
	err = darwin_lsm_check_noquarantine(&bprm->file->f_path);
	if (err)
		return err;
	err = macho_quarantine_bprm_check(bprm);
	if (err)
		return err;
	err = macho_sandbox_check_exec_path(MACHO_SB_OP_PROCESS_EXEC_ALL,
					    &bprm->file->f_path, &unsandbox);
	if (!err && unsandbox) {
		struct darwin_bprm *db = darwin_bprm_ensure(bprm);

		if (db)
			db->exec_unsandbox = true;
	}
	return err;
}

static int darwin_sandbox_bprm_check_security(struct linux_binprm *bprm)
{
	bool unsandbox = false;
	int err;

	/*
	 * bprm_creds_for_exec() already inspected the initial executable
	 * (bprm->interp == bprm->filename); only #! / interpreter hops replace
	 * bprm->file and set bprm->interp != bprm->filename.
	 */
	if (bprm->interp == bprm->filename)
		return 0;
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = macho_quarantine_bprm_check(bprm);
	if (err)
		return err;
	err = macho_sandbox_check_exec_path(MACHO_SB_OP_PROCESS_EXEC_INTERPRETER,
					    &bprm->file->f_path, &unsandbox);
	if (!err && !unsandbox) {
		struct darwin_bprm *db = darwin_bprm(bprm);

		if (db)
			db->exec_unsandbox = false;
	}
	return err;
}

static void darwin_sandbox_bprm_committing_creds(const struct linux_binprm *bprm)
{
	struct darwin_proc *dp = darwin_proc(current->signal);

	if (dp) {
		char *old;

		spin_lock(&dp->signal_lock);
		old = dp->pending_container_path;
		dp->pending_container_path = NULL;
		spin_unlock(&dp->signal_lock);
		kfree(old);
	}
	if (darwin_bprm_ro(bprm)->exec_unsandbox)
		macho_sandbox_unsandbox_current();
}

static int darwin_sandbox_settime(const struct timespec64 *ts,
				  const struct timezone *tz)
{
	static const char entitlement[] = "com.apple.private.settime";

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (macho_sandbox_entitlement(current->mm, entitlement,
				      sizeof(entitlement) - 1) == 1)
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_SET_TIME);
}

static int darwin_sandbox_task_setnice(struct task_struct *p, int nice)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_target_task(MACHO_SB_OP_SYSTEM_SCHED, p);
}

static int darwin_sandbox_task_kill(struct task_struct *p,
				    struct kernel_siginfo *info,
				    int sig, const struct cred *cred)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (!cred && darwin_bsd_dispatch())
		return macho_sandbox_check_target_task(MACHO_SB_OP_SIGNAL, p);
	return 0;
}

/* --- VFS Path, Mount, File, and Mmap Hooks --- */

#ifdef CONFIG_SECURITY_PATH
static int darwin_sandbox_path_open_perm(const struct path *path, int acc_mode,
					 int flag)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	if (!acc_mode || (flag & __FMODE_EXEC) || darwin_shm_backing(path))
		return 0;
	err = __macho_sandbox_check_path(MACHO_SB_OP_FILE_TEST_EXISTENCE, path);
	if (err)
		return err;
	if (acc_mode & MAY_READ) {
		err = __macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_DATA, path);
		if (err)
			return err;
	}
	if ((flag & O_ACCMODE) != O_RDONLY || (flag & O_TRUNC)) {
		err = __macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_DATA, path);
		if (err)
			return err;
	}
	return 0;
}

static int darwin_sandbox_path_mknod(const struct path *dir,
				     struct dentry *dentry,
				     umode_t mode, unsigned int dev)
{
	int err;

	if (likely(!darwin_current_is_sandboxed()) ||
	    unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (darwin_shm_backing(dir))
		return 0;
	if (S_ISSOCK(mode))
		return macho_sandbox_check_net_bind_unix(dir, &dentry->d_name);
	if (S_ISCHR(mode) || S_ISBLK(mode)) {
		err = macho_sandbox_check_entry(MACHO_SB_OP_FILE_MKNOD, dir,
						&dentry->d_name, mode);
		if (err)
			return err;
		return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
						 dir, &dentry->d_name, mode);
	}
	if (S_ISFIFO(mode))
		return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
						 dir, &dentry->d_name, mode);
	if ((mode & S_IFMT) == 0 || S_ISREG(mode))
		return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
						 dir, &dentry->d_name,
						 (mode & ~S_IFMT) | S_IFREG);
	return 0;
}

static int darwin_sandbox_path_mkdir(const struct path *dir,
				     struct dentry *dentry, umode_t mode)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
					 dir, &dentry->d_name,
					 S_IFDIR | (mode & S_IRWXUGO));
}

static int darwin_sandbox_path_rmdir(const struct path *dir,
				     struct dentry *dentry)
{
	struct path target = { .mnt = dir->mnt, .dentry = dentry };
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(&target);

	if (err)
		return err;
	return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_UNLINK,
					 dir, &dentry->d_name,
					 d_inode(dentry)->i_mode);
}

static int darwin_sandbox_path_unlink(const struct path *dir,
				      struct dentry *dentry)
{
	struct path target;
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (unlikely(darwin_task_ro(current)->resolve_noquarantine)) {
		if (darwin_shm_backing(dir))
			return 0;
		target = (struct path){ .mnt = dir->mnt, .dentry = dentry };
		err = macho_quarantine_check_resolve(&target);
		if (err)
			return err;
	}
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	if (darwin_shm_backing(dir))
		return 0;
	return __macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_UNLINK,
					   dir, &dentry->d_name,
					   d_inode(dentry)->i_mode);
}

static int darwin_sandbox_path_symlink(const struct path *dir,
				       struct dentry *dentry,
				       const char *old_name)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
					 dir, &dentry->d_name,
					 S_IFLNK | S_IRWXUGO);
}

static int darwin_sandbox_path_link(struct dentry *old_dentry,
				    const struct path *new_dir,
				    struct dentry *new_dentry)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
					 new_dir, &new_dentry->d_name,
					 d_inode(old_dentry)->i_mode);
}

static int darwin_sandbox_path_rename(const struct path *old_dir,
				      struct dentry *old_dentry,
				      const struct path *new_dir,
				      struct dentry *new_dentry,
				      unsigned int flags)
{
	struct inode *old_inode = d_inode(old_dentry);
	struct inode *new_inode = d_inode(new_dentry);
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if ((flags & (RENAME_EXCHANGE | RENAME_WHITEOUT)) &&
	    (macho_sandbox_op_restricted(MACHO_SB_OP_FILE_WRITE_CREATE) ||
	     macho_sandbox_op_restricted(MACHO_SB_OP_FILE_WRITE_UNLINK)))
		return -EOPNOTSUPP;

	if (old_inode == new_inode)
		return 0;

	err = macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_UNLINK,
					old_dir, &old_dentry->d_name,
					old_inode->i_mode);
	if (err)
		return err;
	if (new_inode) {
		err = macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_UNLINK,
						new_dir, &new_dentry->d_name,
						new_inode->i_mode);
		if (err)
			return err;
	}
	return macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
					 new_dir, &new_dentry->d_name,
					 old_inode->i_mode);
}

static int darwin_sandbox_path_truncate(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (darwin_shm_backing(path))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_DATA, path);
}

static int darwin_sandbox_path_chmod(const struct path *path, umode_t mode)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);

	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_MODE, path);
}

static int darwin_sandbox_path_chown(const struct path *path, kuid_t uid,
				     kgid_t gid)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_OWNER, path);
}

static int darwin_sandbox_path_chroot(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (!darwin_bsd_dispatch())
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_CHROOT, path);
}

static int darwin_sandbox_path_getattr(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);

	if (err)
		return err;
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_TEST_EXISTENCE, path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
}

static int darwin_sandbox_path_access(const struct path *path, int mode)
{
	struct inode *inode = d_backing_inode(path->dentry);
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	/* F_OK has no MAY_* bits. R_OK and W_OK also require existence. */
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_TEST_EXISTENCE, path);
	if (err)
		return err;
	if (mode & MAY_READ) {
		err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_DATA, path);
		if (err)
			return err;
	}
	if (mode & MAY_WRITE) {
		err = macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_DATA, path);
		if (err)
			return err;
	}
	if ((mode & MAY_EXEC) && inode && S_ISREG(inode->i_mode))
		return macho_sandbox_check_path(MACHO_SB_OP_PROCESS_EXEC_ALL,
						path);
	return 0;
}

static int darwin_sandbox_path_readlink(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);

	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
}

static int darwin_sandbox_path_follow_link(const struct path *link, bool rcu)
{
	bool noqtn;
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	noqtn = unlikely(darwin_task_ro(current)->resolve_noquarantine);

	if (!noqtn &&
	    !macho_sandbox_op_restricted(MACHO_SB_OP_FILE_READ_METADATA))
		return 0;
	if (rcu)
		return -ECHILD;
	if (noqtn) {
		err = macho_quarantine_check_resolve(link);
		if (err)
			return err;
	}
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, link);
}

static int darwin_sandbox_path_getxattr(const struct path *path,
					const char *name)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_xattr(MACHO_SB_OP_FILE_READ_XATTR, path,
					 name);
}

static int darwin_sandbox_path_listxattr(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
}

static int darwin_sandbox_path_setxattr(const struct path *path,
					const char *name, const void *value,
					size_t size, int flags)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	err = macho_sandbox_check_xattr(MACHO_SB_OP_FILE_WRITE_XATTR, path,
					name);
	if (err)
		return err;
	if (name && !strcmp(name, MACHO_QTN_XATTR_NAME))
		return macho_quarantine_check_xattr_modify(path, value, size,
							   false);
	return 0;
}

static int darwin_sandbox_path_removexattr(const struct path *path,
					   const char *name)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	err = macho_sandbox_check_xattr(MACHO_SB_OP_FILE_WRITE_XATTR, path,
					name);
	if (err)
		return err;
	if (name && !strcmp(name, MACHO_QTN_XATTR_NAME))
		return macho_quarantine_check_xattr_modify(path, NULL, 0, true);
	return 0;
}

static int darwin_sandbox_path_utimes(const struct path *path)
{
	int err;

	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_TIMES, path);
}

static int darwin_sandbox_path_automount(const struct path *path)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_AUTOMOUNT);
}

static int darwin_sandbox_path_umount(const struct path *covered, int flags)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (!macho_sandbox_op_restricted(MACHO_SB_OP_FILE_UNMOUNT))
		return 0;
	if (!covered)
		return -EINVAL;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_UNMOUNT, covered);
}
#endif /* CONFIG_SECURITY_PATH */

static int darwin_sandbox_sb_mount(const char *dev_name,
				   const struct path *path,
				   const char *type, unsigned long flags,
				   void *data)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	/* Darwin mount() already checks FILE_MOUNT / FILE_MOUNT_UPDATE. */
	if (darwin_bsd_dispatch())
		return 0;
	return macho_sandbox_check_path((flags & MS_REMOUNT) ?
					MACHO_SB_OP_FILE_MOUNT_UPDATE :
					MACHO_SB_OP_FILE_MOUNT, path);
}

static int darwin_sandbox_file_lock(struct file *file, unsigned int cmd)
{
	if (likely(!darwin_current_is_sandboxed()) ||
	    unlikely(darwin_unixlib_in_syscall()) || cmd == F_UNLCK)
		return 0;
	return __macho_sandbox_check_path(MACHO_SB_OP_FILE_LOCK, &file->f_path);
}

static int darwin_sandbox_file_fcntl(struct file *file, unsigned int cmd,
				     unsigned long arg)
{
	if (likely(!darwin_current_is_sandboxed()) ||
	    unlikely(darwin_unixlib_in_syscall()))
		return 0;
	switch (cmd) {
	case F_SETLK:
	case F_SETLKW:
	case F_OFD_SETLK:
	case F_OFD_SETLKW:
#if BITS_PER_LONG == 32
	case F_SETLK64:
	case F_SETLKW64:
#endif
		return __macho_sandbox_check_path(MACHO_SB_OP_FILE_LOCK,
						  &file->f_path);
	default:
		return 0;
	}
}

static int darwin_sandbox_file_ioctl(struct file *file, unsigned int cmd,
				     unsigned long arg)
{
	if (likely(!darwin_current_is_sandboxed()) ||
	    unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (file->f_path.mnt->mnt_flags & MNT_INTERNAL)
		return 0;
	switch (cmd) {
	case FIOCLEX:
	case FIONCLEX:
	case FIONBIO:
	case FIOASYNC:
	case FIONREAD:
	case DARWIN_FIODTYPE:
	case TIOCGWINSZ:
	case TCGETS2:
#ifdef TCGETS
	case TCGETS:
#endif
		return 0;
	default:
		return __macho_sandbox_check_ioctl(&file->f_path, cmd);
	}
}

static int darwin_sandbox_mmap_file(struct file *file, unsigned long reqprot,
				    unsigned long prot, unsigned long flags)
{
	struct inode *inode;

	if (likely(!darwin_current_is_sandboxed()) ||
	    unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (!file || !(prot & PROT_EXEC) || current->in_execve)
		return 0;
	inode = file_inode(file);
	if (!S_ISREG(inode->i_mode))
		return 0;
	/* Let do_mmap() report its standard -EACCES on incompatible fd modes. */
	if (!(file->f_mode & FMODE_READ))
		return 0;
	if ((flags & MAP_TYPE) == MAP_SHARED && (prot & PROT_WRITE) &&
	    !(file->f_mode & FMODE_WRITE))
		return 0;
	return macho_sandbox_check_path(MACHO_SB_OP_FILE_MAP_EXECUTABLE,
					&file->f_path);
}

/* --- SysV IPC Hooks --- */

static int darwin_sandbox_msg_queue_associate(struct kern_ipc_perm *perm,
					      int msqflg)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_MSG);
}

static int darwin_sandbox_msg_queue_msgctl(struct kern_ipc_perm *perm, int cmd)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_MSG);
}

static int darwin_sandbox_msg_queue_msgsnd(struct kern_ipc_perm *perm,
					   struct msg_msg *msg, int msqflg)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_MSG);
}

static int darwin_sandbox_msg_queue_msgrcv(struct kern_ipc_perm *perm,
					   struct msg_msg *msg,
					   struct task_struct *target,
					   long type, int mode)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_MSG);
}

static int darwin_sandbox_sem_associate(struct kern_ipc_perm *perm, int semflg)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SEM);
}

static int darwin_sandbox_sem_semctl(struct kern_ipc_perm *perm, int cmd)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SEM);
}

static int darwin_sandbox_sem_semop(struct kern_ipc_perm *perm,
				    struct sembuf *sops, unsigned int nsops,
				    int alter)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SEM);
}

static int darwin_sandbox_shm_associate(struct kern_ipc_perm *perm, int shmflg)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SHM);
}

static int darwin_sandbox_shm_shmctl(struct kern_ipc_perm *perm, int cmd)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SHM);
}

static int darwin_sandbox_shm_shmat(struct kern_ipc_perm *perm,
				    char __user *shmaddr, int shmflg)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SHM);
}

static int darwin_sandbox_shm_shmdt(struct kern_ipc_perm *perm)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_IPC_SYSV_SHM);
}

/* --- Network & Socket Hooks --- */

#ifdef CONFIG_SECURITY_NETWORK
static int darwin_sandbox_socket_pre_create(int family, int type, int protocol)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_socket_create(family, type);
}

static int darwin_sandbox_socket_bind(struct socket *sock,
				      struct sockaddr *address, int addrlen)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_net_bind_inet(sock, address, addrlen);
}

static int darwin_sandbox_socket_listen(struct socket *sock, int backlog)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_net_inbound(sock);
}

static int darwin_sandbox_socket_connect(struct socket *sock,
					 struct sockaddr *address, int addrlen)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (addrlen >= (int)sizeof(sa_family_t) &&
	    address->sa_family != AF_UNSPEC)
		return macho_sandbox_check_net_outbound_inet(sock, address,
							     addrlen);
	return 0;
}

#ifdef CONFIG_SECURITY_PATH
static int darwin_sandbox_unix_find(const struct path *path,
				    struct sock *other, int flags)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (flags & SOCK_COREDUMP)
		return 0;
	return macho_sandbox_check_net_outbound_unix(path);
}
#endif

static int darwin_sandbox_socket_sendmsg(struct socket *sock,
					 struct msghdr *msg, int size)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (msg->msg_name)
		return macho_sandbox_check_net_outbound_inet(sock,
							     msg->msg_name,
							     msg->msg_namelen);
	return 0;
}

static int darwin_sandbox_socket_recvmsg(struct socket *sock,
					 struct msghdr *msg, int size,
					 int flags)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	if (flags & MSG_DARWIN_SOCK_READ)
		return 0;
	if (sock->sk && sock->type != SOCK_STREAM &&
	    sock->type != SOCK_SEQPACKET &&
	    READ_ONCE(sock->sk->sk_state) != TCP_ESTABLISHED)
		return macho_sandbox_check_net_inbound(sock);
	return 0;
}

static int darwin_sandbox_socket_getsockopt(struct socket *sock, int level,
					    int optname)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_sockopt(sock, level, optname, false);
}

static int darwin_sandbox_socket_setsockopt(struct socket *sock, int level,
					    int optname)
{
	if (unlikely(darwin_unixlib_in_syscall()))
		return 0;
	return macho_sandbox_check_sockopt(sock, level, optname, true);
}
#endif /* CONFIG_SECURITY_NETWORK */

static const struct lsm_id darwin_sandbox_lsmid = {
	.name = "darwin_sandbox",
	.id = LSM_ID_DARWIN_SANDBOX,
};

static struct security_hook_list darwin_sandbox_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(task_alloc, darwin_sandbox_task_alloc),
	LSM_HOOK_INIT(bprm_creds_for_exec, darwin_sandbox_bprm_creds_for_exec),
	LSM_HOOK_INIT(bprm_check_security, darwin_sandbox_bprm_check_security),
	LSM_HOOK_INIT(bprm_committing_creds, darwin_sandbox_bprm_committing_creds),
	LSM_HOOK_INIT(settime, darwin_sandbox_settime),
	LSM_HOOK_INIT(task_setnice, darwin_sandbox_task_setnice),
	LSM_HOOK_INIT(task_kill, darwin_sandbox_task_kill),

#ifdef CONFIG_SECURITY_PATH
	LSM_HOOK_INIT(path_open_perm, darwin_sandbox_path_open_perm),
	LSM_HOOK_INIT(path_mknod, darwin_sandbox_path_mknod),
	LSM_HOOK_INIT(path_mkdir, darwin_sandbox_path_mkdir),
	LSM_HOOK_INIT(path_rmdir, darwin_sandbox_path_rmdir),
	LSM_HOOK_INIT(path_unlink, darwin_sandbox_path_unlink),
	LSM_HOOK_INIT(path_symlink, darwin_sandbox_path_symlink),
	LSM_HOOK_INIT(path_link, darwin_sandbox_path_link),
	LSM_HOOK_INIT(path_rename, darwin_sandbox_path_rename),
	LSM_HOOK_INIT(path_truncate, darwin_sandbox_path_truncate),
	LSM_HOOK_INIT(path_chmod, darwin_sandbox_path_chmod),
	LSM_HOOK_INIT(path_chown, darwin_sandbox_path_chown),
	LSM_HOOK_INIT(path_chroot, darwin_sandbox_path_chroot),
	LSM_HOOK_INIT(path_getattr, darwin_sandbox_path_getattr),
	LSM_HOOK_INIT(path_access, darwin_sandbox_path_access),
	LSM_HOOK_INIT(path_readlink, darwin_sandbox_path_readlink),
	LSM_HOOK_INIT(path_follow_link, darwin_sandbox_path_follow_link),
	LSM_HOOK_INIT(path_getxattr, darwin_sandbox_path_getxattr),
	LSM_HOOK_INIT(path_listxattr, darwin_sandbox_path_listxattr),
	LSM_HOOK_INIT(path_setxattr, darwin_sandbox_path_setxattr),
	LSM_HOOK_INIT(path_removexattr, darwin_sandbox_path_removexattr),
	LSM_HOOK_INIT(path_utimes, darwin_sandbox_path_utimes),
	LSM_HOOK_INIT(path_automount, darwin_sandbox_path_automount),
	LSM_HOOK_INIT(path_umount, darwin_sandbox_path_umount),
#endif

	LSM_HOOK_INIT(sb_mount, darwin_sandbox_sb_mount),
	LSM_HOOK_INIT(file_lock, darwin_sandbox_file_lock),
	LSM_HOOK_INIT(file_fcntl, darwin_sandbox_file_fcntl),
	LSM_HOOK_INIT(file_ioctl, darwin_sandbox_file_ioctl),
	LSM_HOOK_INIT(file_ioctl_compat, darwin_sandbox_file_ioctl),
	LSM_HOOK_INIT(mmap_file, darwin_sandbox_mmap_file),

	LSM_HOOK_INIT(msg_queue_associate, darwin_sandbox_msg_queue_associate),
	LSM_HOOK_INIT(msg_queue_msgctl, darwin_sandbox_msg_queue_msgctl),
	LSM_HOOK_INIT(msg_queue_msgsnd, darwin_sandbox_msg_queue_msgsnd),
	LSM_HOOK_INIT(msg_queue_msgrcv, darwin_sandbox_msg_queue_msgrcv),
	LSM_HOOK_INIT(sem_associate, darwin_sandbox_sem_associate),
	LSM_HOOK_INIT(sem_semctl, darwin_sandbox_sem_semctl),
	LSM_HOOK_INIT(sem_semop, darwin_sandbox_sem_semop),
	LSM_HOOK_INIT(shm_associate, darwin_sandbox_shm_associate),
	LSM_HOOK_INIT(shm_shmctl, darwin_sandbox_shm_shmctl),
	LSM_HOOK_INIT(shm_shmat, darwin_sandbox_shm_shmat),
	LSM_HOOK_INIT(shm_shmdt, darwin_sandbox_shm_shmdt),

#ifdef CONFIG_SECURITY_NETWORK
	LSM_HOOK_INIT(socket_pre_create, darwin_sandbox_socket_pre_create),
	LSM_HOOK_INIT(socket_bind, darwin_sandbox_socket_bind),
	LSM_HOOK_INIT(socket_listen, darwin_sandbox_socket_listen),
	LSM_HOOK_INIT(socket_connect, darwin_sandbox_socket_connect),
#ifdef CONFIG_SECURITY_PATH
	LSM_HOOK_INIT(unix_find, darwin_sandbox_unix_find),
#endif
	LSM_HOOK_INIT(socket_sendmsg, darwin_sandbox_socket_sendmsg),
	LSM_HOOK_INIT(socket_recvmsg, darwin_sandbox_socket_recvmsg),
	LSM_HOOK_INIT(socket_getsockopt, darwin_sandbox_socket_getsockopt),
	LSM_HOOK_INIT(socket_setsockopt, darwin_sandbox_socket_setsockopt),
#endif
};

static int __init darwin_sandbox_lsm_init(void)
{
	security_add_hooks(darwin_sandbox_hooks,
			   ARRAY_SIZE(darwin_sandbox_hooks),
			   &darwin_sandbox_lsmid);
	return 0;
}

DEFINE_LSM(darwin_sandbox) = {
	.id = &darwin_sandbox_lsmid,
	.order = LSM_ORDER_LAST,
	.init = darwin_sandbox_lsm_init,
};
