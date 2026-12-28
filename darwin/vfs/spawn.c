// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/cleanup.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/ioprio.h>
#include <linux/macho_audit.h>
#include <linux/macho_coalition.h>
#include <linux/macho_cpu_monitor.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_persona.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_sched.h>
#include <linux/macho_signal.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/oom.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seccomp.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>

#include "internal.h"
#include "macho_ipc_internal.h"

#define MACHO_SPAWN_OPEN		0
#define MACHO_SPAWN_CLOSE		1
#define MACHO_SPAWN_DUP2		2
#define MACHO_SPAWN_INHERIT		3
#define MACHO_SPAWN_FILEPORT_DUP2	4
#define MACHO_SPAWN_CHDIR		5
#define MACHO_SPAWN_FCHDIR		6
#define MACHO_SPAWN_OPEN_NONBLOCK	0x00000004U
#define MACHO_SPAWN_OPEN_APPEND		0x00000008U
#define MACHO_SPAWN_OPEN_SHLOCK		0x00000010U
#define MACHO_SPAWN_OPEN_EXLOCK		0x00000020U
#define MACHO_SPAWN_OPEN_ASYNC		0x00000040U
#define MACHO_SPAWN_OPEN_SYNC		0x00000080U
#define MACHO_SPAWN_OPEN_NOFOLLOW	0x00000100U
#define MACHO_SPAWN_OPEN_CREAT		0x00000200U
#define MACHO_SPAWN_OPEN_TRUNC		0x00000400U
#define MACHO_SPAWN_OPEN_EXCL		0x00000800U
#define MACHO_SPAWN_OPEN_EVTONLY	0x00008000U
#define MACHO_SPAWN_OPEN_NOCTTY		0x00020000U
#define MACHO_SPAWN_OPEN_DIRECTORY	0x00100000U
#define MACHO_SPAWN_OPEN_SYMLINK	0x00200000U
#define MACHO_SPAWN_OPEN_DSYNC		0x00400000U
#define MACHO_SPAWN_OPEN_CLOEXEC	0x01000000U
#define MACHO_SPAWN_OPEN_CLOFORK	0x08000000U
#define MACHO_SPAWN_OPEN_NOFOLLOW_ANY	0x20000000U
#define MACHO_SPAWN_OPEN_ALLOWED	(O_ACCMODE | \
					 MACHO_SPAWN_OPEN_NONBLOCK | \
					 MACHO_SPAWN_OPEN_APPEND | \
					 MACHO_SPAWN_OPEN_SHLOCK | \
					 MACHO_SPAWN_OPEN_EXLOCK | \
					 MACHO_SPAWN_OPEN_ASYNC | \
					 MACHO_SPAWN_OPEN_SYNC | \
					 MACHO_SPAWN_OPEN_NOFOLLOW | \
					 MACHO_SPAWN_OPEN_CREAT | \
					 MACHO_SPAWN_OPEN_TRUNC | \
					 MACHO_SPAWN_OPEN_EXCL | \
					 MACHO_SPAWN_OPEN_EVTONLY | \
					 MACHO_SPAWN_OPEN_NOCTTY | \
					 MACHO_SPAWN_OPEN_DIRECTORY | \
					 MACHO_SPAWN_OPEN_SYMLINK | \
					 MACHO_SPAWN_OPEN_DSYNC | \
					 MACHO_SPAWN_OPEN_CLOEXEC | \
					 MACHO_SPAWN_OPEN_CLOFORK | \
					 MACHO_SPAWN_OPEN_NOFOLLOW_ANY)
#define MACHO_SPAWN_WIRE_PATH_MAX	1024

int macho_bprm_admit_non_macho(const struct linux_binprm *bprm)
{
	const struct darwin_bprm *db = darwin_bprm(bprm);
	int qerr;

	qerr = macho_quarantine_bprm_check((struct linux_binprm *)bprm);
	if (qerr)
		return qerr;

	if (!db)
		return 0;
	if (db->recovery_spawn)
		return -EACCES;
	/* Only the Mach-O loader can consume the Darwin-specific actions. */
	if (db->spawn_bootstrap || db->spawn_audit ||
	    db->spawn_amfi ||
	    db->spawn_jetsam_setexec ||
	    db->spawn_task_role || db->spawn_cpu_monitor ||
	    db->spawn_utility_clamp ||
	    db->spawn_start_suspended || db->spawn_disable_aslr ||
	    db->spawn_platform ||
	    db->spawn_dataless_policy || db->spawn_launch_type ||
	    db->spawn_process_type == MACHO_SPAWN_APP_DEFAULT)
		return -EOPNOTSUPP;
	return 0;
}

bool macho_bprm_reject_seccomp(const struct linux_binprm *bprm)
{
	const struct darwin_bprm *db = darwin_bprm(bprm);

	if (!db)
		return false;
	/* TSYNC can attach a filter after SETEXEC stages its actions. */
	return (db->spawn_fds || db->spawn_bootstrap ||
		db->spawn_audit || db->spawn_amfi ||
		db->spawn_qtn_flags ||
		db->spawn_jetsam_setexec || db->spawn_task_role ||
		db->spawn_cpu_monitor || db->spawn_utility_clamp ||
		db->spawn_start_suspended || db->spawn_disable_aslr ||
		db->spawn_platform ||
		db->spawn_dataless_policy || db->spawn_launch_type ||
		db->spawn_setpgroup) &&
	       seccomp_mode(&current->seccomp);
}

int macho_bprm_init_spawn(struct linux_binprm *bprm, bool recovery_spawn,
			  const struct macho_spawn_exec *spawn)
{
	struct darwin_bprm *db;
	struct darwin_mm *dmm;

	if (!spawn)
		return 0;
	db = darwin_bprm_ensure(bprm);
	dmm = darwin_mm_ensure(bprm->mm);
	if (!db || !dmm)
		return -ENOMEM;
	db->spawn = true;
	db->spawn_start_suspended = spawn->start_suspended;
	db->spawn_disable_aslr = spawn->disable_aslr;
	db->spawn_launch_type = spawn->launch_type;
	db->spawn_platform = spawn->platform;
	db->spawn_dataless_policy = spawn->dataless_policy;
	if (spawn->stage && spawn->stage->files)
		db->spawn_fds = spawn->stage;
	db->spawn_bootstrap = spawn->bootstrap;
	db->spawn_audit = spawn->audit;
	db->spawn_qtn_flags = spawn->qtn_flags;
	db->spawn_amfi = macho_amfi_spawn_get(spawn->amfi_spawn);
	db->spawn_pgroup = spawn->pgroup;
	db->spawn_setpgroup = spawn->setpgroup;
	db->spawn_jetsam_setexec = spawn->jetsam_setexec;
	db->spawn_cpu_monitor = spawn->cpu_monitor;
	db->spawn_utility_clamp = spawn->utility_clamp;
	dmm->jetsam_band = spawn->jetsam_band;
	dmm->memlimit_active_mb = spawn->memlimit_active_mb;
	dmm->memlimit_inactive_mb = spawn->memlimit_inactive_mb;
	db->spawn_process_type = spawn->process_type;
	db->spawn_task_role = spawn->task_role;
	db->recovery_spawn = recovery_spawn;
	db->recovery_proxy_setexec = spawn->proxy_setexec;
	return 0;
}

bool __darwin_exec_keep_old_hiwater(void)
{
	return !darwin_task_ro(current)->spawn_clone;
}

void __darwin_exec_clear_shared_fork(void)
{
	struct darwin_task *dt = darwin_task(current);

	if (dt)
		dt->vm_shared_fork = false;
}

int __darwin_bprm_apply_pgroup(const struct linux_binprm *bprm)
{
	const struct darwin_bprm *db = darwin_bprm(bprm);

	if (!db || !db->spawn_setpgroup)
		return 0;
	return ksys_setpgid(0, db->spawn_pgroup);
}

void __darwin_bprm_before_exec_mmap(struct linux_binprm *bprm)
{
	const struct darwin_task *dt = darwin_task(current);
	struct darwin_mm *dmm;

	if (!dt || !dt->spawn_clone || !dt->spawn_exec)
		return;
	dmm = darwin_mm_ensure(bprm->mm);
	if (!dmm)
		return;
	dmm->task_role = dt->spawn_exec->task_role;
	dmm->jetsam_band = dt->spawn_exec->jetsam_band;
	dmm->memlimit_active_mb = dt->spawn_exec->memlimit_active_mb;
	dmm->memlimit_inactive_mb = dt->spawn_exec->memlimit_inactive_mb;
}

void __darwin_exec_after_mmap(struct task_struct *me)
{
	struct darwin_task *dt = darwin_task(me);
	const struct darwin_proc *dp = darwin_proc(me->signal);

	if (dt) {
		WRITE_ONCE(dt->internal_thread, false);
		WRITE_ONCE(dt->unixlib_thread, false);
		WRITE_ONCE(dt->unixlib_syscall, false);
		dt->unixlib_ip_gen = 0;
	}
	if (dp && READ_ONCE(dp->cpu_monitor))
		macho_cpu_monitor_commit(NULL);
}

bool __darwin_bprm_is_recovery_spawn(const struct linux_binprm *bprm)
{
	return darwin_bprm_ro(bprm)->recovery_spawn;
}

void __darwin_bprm_finish_exec(const struct linux_binprm *bprm)
{
	if (!darwin_mm_is_macho(current->mm)) {
		macho_quarantine_bprm_commit(bprm);
		macho_responsibility_bprm_commit(bprm);
	}
}

int __darwin_bprm_elf_check(struct linux_binprm *bprm, bool has_interpreter,
			    u16 *saved)
{
	struct darwin_bprm *db = darwin_bprm(bprm);

	if (!db || !db->recovery_spawn)
		return 0;
	if (db->spawn_launch_type != 1 || has_interpreter ||
	    db->recovery_proxy_setexec ||
	    !macho_platform_native_helper(bprm->file))
		return -EACCES;
	*saved = BIT(8) | db->spawn_launch_type;
	db->recovery_spawn = false;
	db->spawn_launch_type = 0;
	return 0;
}

void __darwin_bprm_elf_restore(struct linux_binprm *bprm, u16 saved)
{
	struct darwin_bprm *db = darwin_bprm(bprm);

	if (db && (saved & BIT(8))) {
		db->recovery_spawn = true;
		db->spawn_launch_type = saved & 0xff;
	}
}

void darwin_bprm_note_script(struct linux_binprm *bprm)
{
	(void)macho_quarantine_bprm_check(bprm);
}

struct macho_spawn_area {
	u64 size, address;
};

enum {
	MACHO_SPAWN_POSIX_CRED_INFO = 6,
	MACHO_SPAWN_SUBSYSTEM_ROOT_PATH = 7,
	/* XNU reads this area only when Exclaves are enabled and booted. */
	MACHO_SPAWN_CONCLAVE_ID = 8,
	MACHO_SPAWN_AREA_COUNT,
};

struct macho_spawn_action {
	s32 type;
	s32 fd;
	union {
		struct {
			s32 flags;
			u16 mode;
			char path[MACHO_SPAWN_WIRE_PATH_MAX];
		};
		s32 newfd;
		char chdir_path[MACHO_SPAWN_WIRE_PATH_MAX];
	};
};

struct macho_spawn_file_actions {
	s32 allocated;
	s32 count;
	struct macho_spawn_action entries[];
};

static_assert(sizeof(struct macho_spawn_action) == 1040);
static_assert(offsetof(struct macho_spawn_action, newfd) == 8);
static_assert(offsetof(struct macho_spawn_action, path) == 14);
static_assert(offsetof(struct macho_spawn_action, chdir_path) == 8);
static_assert(sizeof(struct macho_spawn_file_actions) == 8);

static struct macho_spawn_file_actions *
macho_spawn_read_actions(const struct macho_spawn_area *area)
{
	struct macho_spawn_file_actions *actions;
	size_t max_size = struct_size(actions, entries, MACHO_SPAWN_MAX_ACTIONS);
	u64 size = area->size;

	if (!size)
		return NULL;
	if (size < sizeof(*actions) + sizeof(actions->entries[0]))
		return ERR_PTR(-EINVAL);
	if (size > max_size)
		return ERR_PTR(-E2BIG);
	actions = memdup_user(u64_to_user_ptr(area->address), size);
	if (IS_ERR(actions))
		return actions;

	if (actions->count <= 0 || actions->count > MACHO_SPAWN_MAX_ACTIONS ||
	    actions->count > actions->allocated ||
	    struct_size(actions, entries, actions->count) != size) {
		kfree(actions);
		return ERR_PTR(-EINVAL);
	}
	for (int i = 0; i < actions->count; i++) {
		const struct macho_spawn_action *action = &actions->entries[i];
		int error = 0;

		if (action->type == MACHO_SPAWN_CHDIR) {
			if (!memchr(action->chdir_path, 0, sizeof(action->chdir_path)))
				error = -ENAMETOOLONG;
		} else if (action->type == MACHO_SPAWN_FILEPORT_DUP2) {
			u32 port = (u32)action->fd;

			if (!port || port == U32_MAX)
				error = -EINVAL;
			else if (action->newfd < 0)
				error = -EBADF;
		} else if (action->type != MACHO_SPAWN_OPEN &&
			   action->type != MACHO_SPAWN_CLOSE &&
			   action->type != MACHO_SPAWN_DUP2 &&
			   action->type != MACHO_SPAWN_INHERIT &&
			   action->type != MACHO_SPAWN_FCHDIR) {
			error = -EINVAL;
		} else if (action->fd < 0) {
			error = -EBADF;
		} else if (action->type == MACHO_SPAWN_OPEN) {
			u32 flags = action->flags;
			u32 access = flags & O_ACCMODE;

			if (access == O_ACCMODE ||
			    ((flags & MACHO_SPAWN_OPEN_NOFOLLOW_ANY) &&
			     (flags & MACHO_SPAWN_OPEN_NOFOLLOW)))
				error = -EINVAL;
			else if ((flags & ~MACHO_SPAWN_OPEN_ALLOWED) ||
				 ((flags & MACHO_SPAWN_OPEN_TRUNC) && access == O_RDONLY))
				error = -EOPNOTSUPP;
			else if (!memchr(action->path, 0, sizeof(action->path)))
				error = -ENAMETOOLONG;
		} else if (action->type == MACHO_SPAWN_DUP2) {
			if (action->newfd < 0)
				error = -EBADF;
		}
		if (error) {
			kfree(actions);
			return ERR_PTR(error);
		}
	}
	return actions;
}

static int macho_spawn_apply_attrs(const struct macho_spawn_child_attrs *attrs)
{
	struct k_sigaction action = { .sa.sa_handler = SIG_DFL };
	sigset_t blocked;
	int ret;

	if (attrs->jetsam_max_priority) {
		/*
		 * The highest killable band still participates in Linux OOM selection.
		 * Honor the same protection floor as /proc/PID/oom_score_adj.
		 * This fresh spawn child has its own signal_struct.
		 */
		const short score = OOM_SCORE_ADJ_MIN + 1;
		struct signal_struct *sig = current->signal;

		guard(mutex)(&oom_adj_mutex);
		if (sig->oom_score_adj > score) {
			if (score < sig->oom_score_adj_min && !capable(CAP_SYS_RESOURCE))
				return -EACCES;
			WRITE_ONCE(sig->oom_score_adj, score);
		}
	}

	if (attrs->flags & MACHO_SPAWN_SETPGROUP) {
		ret = ksys_setpgid(0, attrs->pgroup);
		if (ret)
			return ret;
	}
	if (attrs->flags & MACHO_SPAWN_SETSID) {
		ret = ksys_setsid();
		if (ret < 0)
			return ret;
	}

	if (!(attrs->flags & (MACHO_SPAWN_SETSIGDEF | MACHO_SPAWN_SETSIGMASK)))
		return 0;
	sigemptyset(&blocked);
	for (unsigned int i = 1; i < 32; i++) {
		int signal = macho_signal_to_linux(i);
		unsigned int mask = BIT(i - 1);

		if (signal <= 0) {
			if ((attrs->flags & MACHO_SPAWN_SETSIGMASK) && (attrs->sigmask & mask))
				return -EOPNOTSUPP;
			continue;
		}
		if (signal == SIGKILL || signal == SIGSTOP)
			continue;
		if (attrs->sigmask & mask)
			sigaddset(&blocked, signal);
		if ((attrs->flags & MACHO_SPAWN_SETSIGDEF) && (attrs->sigdefault & mask)) {
			ret = do_sigaction(signal, &action, NULL);
			if (ret)
				return ret;
		}
	}
	if (attrs->flags & MACHO_SPAWN_SETSIGMASK)
		set_current_blocked(&blocked);

	return 0;
}

static struct file *macho_spawn_open_action(const struct macho_spawn_action *action,
					    struct files_struct *files)
{
	u32 dflags = action->flags;
	bool event_only = (dflags & MACHO_SPAWN_OPEN_EVTONLY) != 0;
	bool disallow_rw = event_only && macho_vfs_disallow_rw_evtonly();
	int flags = (dflags & O_ACCMODE) | O_LARGEFILE;
	struct macho_open_file_info info = {};
	struct open_flags op;
	struct open_how how;
	struct file *file;
	int err;

	if (dflags & MACHO_SPAWN_OPEN_NONBLOCK)
		flags |= O_NONBLOCK;
	if (dflags & MACHO_SPAWN_OPEN_APPEND)
		flags |= O_APPEND;
	if (dflags & MACHO_SPAWN_OPEN_ASYNC)
		flags |= FASYNC;
	if (dflags & MACHO_SPAWN_OPEN_SYNC)
		flags |= O_SYNC;
	else if (dflags & MACHO_SPAWN_OPEN_DSYNC)
		flags |= O_DSYNC;
	if (dflags & (MACHO_SPAWN_OPEN_NOFOLLOW | MACHO_SPAWN_OPEN_SYMLINK))
		flags |= O_NOFOLLOW;
	if (dflags & MACHO_SPAWN_OPEN_CREAT) {
		flags |= O_CREAT;
		if (dflags & MACHO_SPAWN_OPEN_EXCL)
			flags |= O_EXCL;
	}
	if (dflags & MACHO_SPAWN_OPEN_TRUNC)
		flags |= O_TRUNC;
	if (dflags & MACHO_SPAWN_OPEN_NOCTTY)
		flags |= O_NOCTTY;
	if (dflags & MACHO_SPAWN_OPEN_DIRECTORY)
		flags |= O_DIRECTORY;

	if (disallow_rw) {
		if (flags & O_TRUNC)
			return ERR_PTR(-EINVAL);
		flags = (flags & ~O_ACCMODE) | O_RDONLY;
	}

	how = build_open_how(flags, action->mode & 0777);
	if (dflags & MACHO_SPAWN_OPEN_NOFOLLOW_ANY)
		how.resolve |= RESOLVE_NO_SYMLINKS;
	err = build_open_flags(&how, &op);
	if (err)
		return ERR_PTR(err);
	if (disallow_rw)
		op.acc_mode = 0;
	if (dflags & (MACHO_SPAWN_OPEN_EXLOCK | MACHO_SPAWN_OPEN_SHLOCK)) {
		op.macho_flock = (dflags & MACHO_SPAWN_OPEN_EXLOCK) ? LOCK_EX : LOCK_SH;
		if (flags & O_NONBLOCK)
			op.macho_flock |= LOCK_NB;
	}
	op.macho_symlink = (dflags & MACHO_SPAWN_OPEN_SYMLINK) &&
			   !(dflags & MACHO_SPAWN_OPEN_NOFOLLOW);

	{
		CLASS(filename_kernel, name)(action->path);

		file = macho_file_open(AT_FDCWD, name, &op, files, &info);
	}
	if (!IS_ERR(file) && event_only && !info.duplicated) {
		file->f_mode |= FMODE_MACHO_EVTONLY;
		if (disallow_rw)
			file->f_mode &= ~(FMODE_READ | FMODE_WRITE |
					  FMODE_PREAD | FMODE_PWRITE);
	}
	return file;
}

static int macho_spawn_chdir(const char *name)
{
	unsigned int lookup = LOOKUP_FOLLOW | LOOKUP_DIRECTORY;
	struct path path;
	int error;

retry:
	error = kern_path(name, lookup, &path);
	if (error)
		return error;
	error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
	if (!error)
		set_fs_pwd(current->fs, &path);
	path_put(&path);
	if (retry_estale(error, lookup)) {
		lookup |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

static int macho_spawn_fchdir_file(struct file *file)
{
	int error;

	if (!file || (file->f_mode & FMODE_PATH))
		return -EBADF;
	if (!S_ISDIR(file_inode(file)->i_mode))
		return -ENOTDIR;
	error = path_permission(&file->f_path, MAY_EXEC | MAY_CHDIR);
	if (!error)
		set_fs_pwd(current->fs, &file->f_path);
	return error;
}

static bool macho_fd_in_list(const int *list, int count, int fd)
{
	for (int i = 0; i < count; i++)
		if (list[i] == fd)
			return true;
	return false;
}

static void macho_fd_remove_from_list(int *list, int *count, int fd)
{
	for (int i = 0; i < *count; i++) {
		if (list[i] == fd) {
			list[i] = list[--(*count)];
			return;
		}
	}
}

static int macho_spawn_apply_actions_cloexec(struct files_struct *parent_files,
					     const struct macho_spawn_file_actions *actions)
{
	int closed[MACHO_SPAWN_MAX_ACTIONS];
	int closed_count = 0;
	int count = actions ? actions->count : 0;

	for (int i = 0; i < count; i++) {
		const struct macho_spawn_action *action = &actions->entries[i];
		bool duplicate = action->type == MACHO_SPAWN_DUP2;
		bool src_cloexec = false;
		bool from_child = false;
		struct file *file = NULL;
		int target, error;

		if (action->type == MACHO_SPAWN_CHDIR) {
			error = macho_spawn_chdir(action->chdir_path);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_FCHDIR) {
			file = fget_raw(action->fd);
			if (!file && !macho_fd_in_list(closed, closed_count, action->fd))
				file = macho_fget_fork_fd(parent_files, action->fd,
							  &src_cloexec);
			if (!file)
				return -EBADF;
			error = macho_spawn_fchdir_file(file);
			fput(file);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_CLOSE) {
			if (files_lookup_fd_raw(current->files, action->fd)) {
				error = close_fd(action->fd);
				if (error)
					return error;
			} else if (macho_fd_in_list(closed, closed_count, action->fd) ||
				   !macho_fork_fd_open(parent_files, action->fd)) {
				return -EBADF;
			}
			if (!macho_fd_in_list(closed, closed_count, action->fd))
				closed[closed_count++] = action->fd;
			continue;
		}
		if (action->type == MACHO_SPAWN_INHERIT) {
			if (files_lookup_fd_raw(current->files, action->fd)) {
				error = set_close_on_exec(action->fd, 0);
				if (error)
					return error;
			} else {
				if (macho_fd_in_list(closed, closed_count, action->fd))
					return -EBADF;
				file = macho_fget_fork_fd(parent_files, action->fd, NULL);
				if (!file)
					return -EBADF;
				error = replace_fd(action->fd, file, 0);
				fput(file);
				if (error)
					return error;
			}
			continue;
		}
		if (action->type == MACHO_SPAWN_FILEPORT_DUP2) {
			int target = action->newfd;

			if (target >= rlimit(RLIMIT_NOFILE))
				return -EBADF;
			file = macho_proc_fileport_get(current->mm, (u32)action->fd);
			if (IS_ERR(file))
				return -EINVAL;
			error = replace_fd(target, file, 0);
			fput(file);
			if (error)
				return error;
			macho_fd_remove_from_list(closed, &closed_count, target);
			continue;
		}
		target = duplicate ? action->newfd : action->fd;
		if (target >= rlimit(RLIMIT_NOFILE))
			return -EBADF;
		if (duplicate) {
			file = fget_macho_allowed(action->fd, MACHO_GUARD_DUP);
			if (IS_ERR(file))
				return PTR_ERR(file);
			if (file) {
				from_child = true;
				src_cloexec = get_close_on_exec(action->fd);
			} else if (!macho_fd_in_list(closed, closed_count, action->fd)) {
				file = macho_fget_fork_fd(parent_files, action->fd,
							  &src_cloexec);
			}
			if (!file)
				return -EBADF;
		} else {
			file = macho_spawn_open_action(action, current->files);
			if (IS_ERR(file))
				return PTR_ERR(file);
		}

		/* XNU's dup2(fd, fd) leaves the descriptor flags intact. */
		if (duplicate && target == action->fd)
			error = from_child ? 0 :
				replace_fd(target, file, src_cloexec ? O_CLOEXEC : 0);
		else
			error = replace_fd(target, file, 0);
		fput(file);
		if (error)
			return error;
		macho_fd_remove_from_list(closed, &closed_count, target);
	}
	return 0;
}

static int macho_spawn_apply_actions(const struct macho_spawn_file_actions *actions)
{
	int count = actions ? actions->count : 0;

	for (int i = 0; i < count; i++) {
		const struct macho_spawn_action *action = &actions->entries[i];
		bool duplicate = action->type == MACHO_SPAWN_DUP2;
		struct file *file;
		int target, error;

		if (action->type == MACHO_SPAWN_CHDIR) {
			error = macho_spawn_chdir(action->chdir_path);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_FCHDIR) {
			file = fget_raw(action->fd);
			if (!file)
				return -EBADF;
			error = macho_spawn_fchdir_file(file);
			fput(file);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_CLOSE) {
			error = close_fd(action->fd);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_INHERIT) {
			error = macho_set_close_on_exec(action->fd, false);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_FILEPORT_DUP2) {
			target = action->newfd;
			if (target >= rlimit(RLIMIT_NOFILE))
				return -EBADF;
			file = macho_proc_fileport_get(current->mm, (u32)action->fd);
			if (IS_ERR(file))
				return -EINVAL;
			error = replace_fd(target, file, 0);
			fput(file);
			if (error)
				return error;
			continue;
		}
		target = duplicate ? action->newfd : action->fd;
		if (target >= rlimit(RLIMIT_NOFILE))
			return -EBADF;
		if (duplicate) {
			file = fget_macho_allowed(action->fd, MACHO_GUARD_DUP);
			if (IS_ERR(file))
				return PTR_ERR(file);
			if (!file)
				return -EBADF;
		} else {
			bool direct = macho_fd_is_lowest_free(current->files, target);
			unsigned int rflags = (direct &&
					       (action->flags & MACHO_SPAWN_OPEN_CLOEXEC)) ?
					      O_CLOEXEC : 0;

			file = macho_spawn_open_action(action, current->files);
			if (IS_ERR(file))
				return PTR_ERR(file);
			error = replace_fd(target, file, rflags);
			fput(file);
			if (error)
				return error;
			if (direct && (action->flags & MACHO_SPAWN_OPEN_CLOFORK)) {
				error = macho_set_fd_clofork(target);
				if (error)
					return error;
			}
			continue;
		}

		/* XNU's dup2(fd, fd) leaves the descriptor flags intact. */
		if (duplicate && target == action->fd)
			error = 0;
		else
			error = replace_fd(target, file, 0);
		fput(file);
		if (error)
			return error;
	}
	return 0;
}

static int macho_spawn_stage_actions(struct macho_spawn_fd_stage *stage,
				     const struct macho_spawn_file_actions *actions,
				     bool cloexec_default)
{
	struct files_struct *files = stage->files;
	int keep[MACHO_SPAWN_MAX_ACTIONS];
	int kept = 0;
	int count = actions ? actions->count : 0;

	for (int i = 0; i < count; i++) {
		const struct macho_spawn_action *action = &actions->entries[i];
		struct file *file = NULL;
		int error;

		if (action->type == MACHO_SPAWN_CHDIR) {
			error = macho_spawn_chdir(action->chdir_path);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_FCHDIR) {
			spin_lock(&files->file_lock);
			file = files_lookup_fd_locked(files, action->fd);
			if (file)
				get_file(file);
			spin_unlock(&files->file_lock);
			if (!file)
				return -EBADF;
			error = macho_spawn_fchdir_file(file);
			fput(file);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_CLOSE) {
			error = macho_spawn_stage_close(files, action->fd);
			if (error)
				return error;
			continue;
		}
		if (action->type == MACHO_SPAWN_DUP2) {
			int target = action->newfd;

			if (target >= rlimit(RLIMIT_NOFILE))
				return -EBADF;
			if (!macho_fd_in_list(stage->replaced,
					      stage->replaced_count, action->fd)) {
				struct file *orig;

				spin_lock(&files->file_lock);
				orig = files_lookup_fd_locked(files, action->fd);
				spin_unlock(&files->file_lock);
				if (!orig)
					return -EBADF;
				file = fget_macho_allowed(action->fd, MACHO_GUARD_DUP);
				if (IS_ERR(file))
					return PTR_ERR(file);
				if (!file)
					return -EBADF;
			} else {
				spin_lock(&files->file_lock);
				file = files_lookup_fd_locked(files, action->fd);
				if (file)
					get_file(file);
				spin_unlock(&files->file_lock);
				if (!file)
					return -EBADF;
			}
			if (target == action->fd) {
				error = macho_spawn_stage_fd(files, target, NULL);
				fput(file);
			} else {
				error = macho_spawn_stage_fd(files, target, file);
				fput(file);
				if (!macho_fd_in_list(stage->replaced,
						      stage->replaced_count, target))
					stage->replaced[stage->replaced_count++] = target;
			}
			if (error)
				return error;
			keep[kept++] = target;
			continue;
		}
		if (action->type == MACHO_SPAWN_FILEPORT_DUP2) {
			int target = action->newfd;

			if (target >= rlimit(RLIMIT_NOFILE))
				return -EBADF;
			file = macho_proc_fileport_get(current->mm, (u32)action->fd);
			if (IS_ERR(file))
				return -EINVAL;
			error = macho_spawn_stage_fd_flags(files, target, file, false, false);
			fput(file);
			if (error)
				return error;
			if (!macho_fd_in_list(stage->replaced,
					      stage->replaced_count, target))
				stage->replaced[stage->replaced_count++] = target;
			keep[kept++] = target;
			continue;
		}
		if (action->type == MACHO_SPAWN_INHERIT) {
			error = macho_spawn_stage_inherit(files, action->fd);
			if (error)
				return error;
			keep[kept++] = action->fd;
			continue;
		}
		if (action->type == MACHO_SPAWN_OPEN) {
			bool direct;

			if (action->fd >= rlimit(RLIMIT_NOFILE))
				return -EBADF;
			direct = macho_fd_is_lowest_free(files, action->fd);

			/* Creation and truncation take effect before installing the fd. */
			file = macho_spawn_open_action(action, files);
			if (IS_ERR(file))
				return PTR_ERR(file);
			error = macho_spawn_stage_fd_flags(
				files, action->fd, file,
				direct && (action->flags & MACHO_SPAWN_OPEN_CLOEXEC),
				direct && (action->flags & MACHO_SPAWN_OPEN_CLOFORK));
			fput(file);
			if (!macho_fd_in_list(stage->replaced,
					      stage->replaced_count, action->fd))
				stage->replaced[stage->replaced_count++] = action->fd;
			if (error)
				return error;
			keep[kept++] = action->fd;
			continue;
		}
		error = macho_spawn_stage_fd(files, action->fd, file);
		if (file) {
			fput(file);
			if (!macho_fd_in_list(stage->replaced,
					      stage->replaced_count, action->fd))
				stage->replaced[stage->replaced_count++] = action->fd;
		}
		if (error)
			return error;
		keep[kept++] = action->fd;
	}
	if (cloexec_default)
		macho_spawn_stage_cloexec(files, keep, kept);
	return 0;
}

static int macho_spawn_validate_subsystem_root(const struct macho_spawn_area *area)
{
	if (!area || !area->size)
		return 0;
	/*
	 * Match XNU kern_exec.c: subsystem_root_path is copied in only when
	 * 0 < size <= MAXPATHLEN (oversized lengths are ignored).
	 */
	if (area->size <= DARWIN_MAXPATHLEN) {
		if (!area->address ||
		    fault_in_readable(u64_to_user_ptr(area->address),
				      (size_t)area->size))
			return -EFAULT;
	}
	return 0;
}

static int macho_spawn_parse_mac_extensions(const struct macho_spawn_area *area,
					    u32 *out_qtn_flags,
					    struct macho_amfi_spawn **out_amfi)
{
	struct {
		s32 psmx_alloc;
		s32 psmx_count;
	} hdr;
	struct {
		char policyname[128];
		u64 data;
		u64 datalen;
	} ext;
	const u8 __user *entries;
	bool seen_qtn = false, seen_amfi = false;
	struct macho_amfi_spawn *amfi = NULL;
	u64 total_datalen = 0;
	u32 qtn_flags = 0;
	int err;

	*out_qtn_flags = 0;
	*out_amfi = NULL;
	if (!area || !area->size)
		return 0;
	if (!area->address ||
	    area->size < sizeof(hdr) + sizeof(ext) ||
	    area->size > PAGE_SIZE)
		return -EINVAL;
	if (copy_from_user(&hdr, u64_to_user_ptr(area->address), sizeof(hdr)))
		return -EFAULT;
	if (hdr.psmx_count <= 0 || hdr.psmx_alloc < hdr.psmx_count ||
	    sizeof(hdr) + (u64)hdr.psmx_count * sizeof(ext) > area->size)
		return -EINVAL;

	entries = (const u8 __user *)u64_to_user_ptr(area->address) + sizeof(hdr);
	for (s32 i = 0; i < hdr.psmx_count; i++) {
		if (copy_from_user(&ext, entries + (size_t)i * sizeof(ext),
				   sizeof(ext))) {
			err = -EFAULT;
			goto fail;
		}
		if (!ext.policyname[0] ||
		    !memchr(ext.policyname, '\0', sizeof(ext.policyname))) {
			err = -EINVAL;
			goto fail;
		}
		if (!ext.datalen || ext.datalen > PAGE_SIZE ||
		    check_add_overflow(total_datalen, ext.datalen,
				       &total_datalen)) {
			err = -EINVAL;
			goto fail;
		}
		if (!ext.data ||
		    fault_in_readable(u64_to_user_ptr(ext.data),
				      (size_t)ext.datalen)) {
			err = -EFAULT;
			goto fail;
		}
		if (!strcmp(ext.policyname, "Quarantine")) {
			if (seen_qtn) {
				err = -EINVAL;
				goto fail;
			}
			seen_qtn = true;
			err = macho_quarantine_parse_spawn_payload(
				u64_to_user_ptr(ext.data), ext.datalen,
				&qtn_flags);
			if (err)
				goto fail;
		} else if (!strcmp(ext.policyname, "AMFI")) {
			if (seen_amfi) {
				err = -EINVAL;
				goto fail;
			}
			seen_amfi = true;
			if (ext.datalen > AMFI_LWCR_MAX_DER_SIZE) {
				err = -EINVAL;
				goto fail;
			}
			err = macho_amfi_spawn_prepare(
				u64_to_user_ptr(ext.data), (size_t)ext.datalen,
				&amfi);
			if (err)
				goto fail;
		}
	}

	*out_qtn_flags = qtn_flags;
	*out_amfi = amfi;
	return 0;

fail:
	macho_amfi_spawn_free(amfi);
	return err;
}

/* Standard daemons retain legacy CPU QoS and get a lower disk I/O tier. */
static int macho_spawn_standard_ioprio(void)
{
	int current_prio = get_current_ioprio();
	int class = IOPRIO_PRIO_CLASS(current_prio);
	const int level = IOPRIO_NORM + 1;

	if (!IS_ENABLED(CONFIG_BLOCK))
		return -EOPNOTSUPP;
	if (class == IOPRIO_CLASS_IDLE ||
	    (class == IOPRIO_CLASS_BE && IOPRIO_PRIO_LEVEL(current_prio) >= level))
		return 0;
	return set_task_ioprio(current, IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, level));
}

struct macho_spawn_wire_coalition {
	struct {
		u64 id;
		u32 role;
		u32 reserved;
		u64 reserved2;
	} slots[2];
};

static_assert(sizeof(struct macho_spawn_wire_coalition) == 48);

static int macho_spawn_setexec_coalition_prepare(const struct macho_spawn_area *area,
						 struct macho_coalition *coalitions[2],
						 u8 *coalition_role,
						 bool *join_coalitions,
						 bool *update_self_role)
{
	struct macho_spawn_wire_coalition wire;
	u64 cur_ids[2] = {};
	int err;

	*join_coalitions = false;
	*update_self_role = false;
	if (!area || !area->size)
		return 0;

	err = macho_coalition_prepare(u64_to_user_ptr(area->address), area->size,
				      coalitions, coalition_role);
	if (!err) {
		*join_coalitions = true;
		return 0;
	}
	if (err != -EPERM)
		return err;

	if (!area->address || area->size != sizeof(wire))
		return -EINVAL;
	if (copy_from_user(&wire, u64_to_user_ptr(area->address), sizeof(wire)))
		return -EFAULT;
	for (int i = 0; i < 2; i++) {
		if (wire.slots[i].reserved || wire.slots[i].reserved2)
			return -EINVAL;
	}
	if (!wire.slots[0].id && !wire.slots[1].id)
		return -EINVAL;
	if (wire.slots[1].id && wire.slots[1].role > 3 &&
	    wire.slots[1].role != U32_MAX)
		return -EINVAL;

	macho_coalition_ids(current->signal, cur_ids);
	if ((!wire.slots[0].id || wire.slots[0].id == cur_ids[0]) &&
	    (!wire.slots[1].id || wire.slots[1].id == cur_ids[1])) {
		if (wire.slots[1].id) {
			*update_self_role = true;
			*coalition_role = wire.slots[1].role == U32_MAX ?
					  0 : (u8)wire.slots[1].role;
		}
		return 0;
	}
	/*
	 * XNU kern_exec.c skips task coalition reassignment on
	 * POSIX_SPAWN_SETEXEC because the proxy task was already placed in its
	 * target coalitions at fork time. Preserve that for verified launchd
	 * proxy instances while rejecting unprivileged foreign coalition IDs.
	 */
	if (macho_ipc_is_recovery_proxy(current->mm))
		return 0;
	return -EPERM;
}

static int macho_spawn_setexec(const char __user *path, const struct macho_spawn_area *areas,
			       const struct macho_spawn_setexec_attrs *attrs,
			       const char __user *const __user *argv,
			       const char __user *const __user *envp)
{
	struct macho_spawn_file_actions *actions __free(kfree) = NULL;
	struct macho_coalition *coalitions[2] = {};
	struct macho_spawn_persona_info persona = {};
	struct macho_spawn_fd_stage stage = {};
	struct macho_spawn_exec spawn = {
		.stage = &stage,
		.cpu_monitor = attrs->cpu_monitor,
		.utility_clamp = attrs->utility_clamp,
		.process_type = attrs->process_type,
		.task_role = attrs->task_role,
		.jetsam_band = attrs->jetsam_band,
		.memlimit_active_mb = attrs->memlimit_active_mb,
		.memlimit_inactive_mb = attrs->memlimit_inactive_mb,
		.jetsam_setexec = attrs->jetsam_setexec,
		.proxy_setexec = attrs->launch_type != 0,
		.launch_type = attrs->launch_type,
		.start_suspended = attrs->flags & MACHO_SPAWN_START_SUSPENDED,
		.disable_aslr = attrs->flags & MACHO_SPAWN_DISABLE_ASLR,
		.platform = attrs->platform,
		.dataless_policy = attrs->dataless_policy,
		.setpgroup = attrs->flags & MACHO_SPAWN_SETPGROUP,
		.pgroup = attrs->pgroup,
	};
	bool cloexec_default = attrs->flags & MACHO_SPAWN_CLOEXEC_DEFAULT;
	bool has_persona = false, applied_persona = false;
	bool join_coalitions = false, update_self_role = false;
	bool saved_pwd = false;
	struct path old_pwd = {};
	const struct cred *old_cred = NULL;
	u32 old_persona_id = MACHO_PERSONA_ID_NONE;
	u8 coalition_role = 0;
	int error;

	if (attrs->launch_type) {
		error = macho_recovery_proxy_parent();
		if (error)
			return error;
	}
	if (areas[MACHO_SPAWN_POSIX_CRED_INFO].size)
		return -EOPNOTSUPP;
	error = macho_spawn_validate_subsystem_root(
		&areas[MACHO_SPAWN_SUBSYSTEM_ROOT_PATH]);
	if (error)
		return error;
	if ((areas[1].size || areas[2].size || areas[4].size ||
	     areas[5].size || cloexec_default) &&
	    seccomp_mode(&current->seccomp))
		return -EOPNOTSUPP;
	error = macho_spawn_parse_mac_extensions(&areas[3], &spawn.qtn_flags,
						 &spawn.amfi_spawn);
	if (error)
		return error;
	if (areas[5].size) {
		error = macho_spawn_validate_persona(
			u64_to_user_ptr(areas[5].address), areas[5].size,
			&persona, &has_persona);
		if (error)
			goto out;
	}
	if (areas[4].size) {
		error = macho_spawn_setexec_coalition_prepare(
			&areas[4], coalitions, &coalition_role,
			&join_coalitions, &update_self_role);
		if (error)
			goto out;
	}

	/* Linux entry mediation represents spawn as execve only. */
	if (areas[1].size || areas[2].size || cloexec_default) {
		error = mutex_lock_killable(&current->signal->cred_guard_mutex);
		if (error)
			goto out;
		if (seccomp_mode(&current->seccomp)) {
			error = -EOPNOTSUPP;
		} else {
			actions = macho_spawn_read_actions(&areas[1]);
			if (IS_ERR(actions))
				error = PTR_ERR(no_free_ptr(actions));
			else
				error = macho_spawn_setexec_ports_prepare(
					u64_to_user_ptr(areas[2].address), areas[2].size,
					&spawn.bootstrap, &spawn.audit);
			if (!error && (actions || cloexec_default)) {
				get_fs_pwd(current->fs, &old_pwd);
				saved_pwd = true;
				stage.files = dup_fd(current->files, NULL, false);
				if (IS_ERR(stage.files))
					error = PTR_ERR(no_free_ptr(stage.files));
				else
					error = macho_spawn_stage_actions(&stage, actions,
									  cloexec_default);
			}
		}
		mutex_unlock(&current->signal->cred_guard_mutex);
		if (error)
			goto out;
	}

	if (has_persona) {
		struct darwin_proc *dp = darwin_proc_ensure(current->signal);

		if (!dp) {
			error = -ENOMEM;
			goto out;
		}
		old_persona_id = READ_ONCE(dp->persona_id);
		old_cred = get_current_cred();
		error = macho_spawn_apply_persona(&persona);
		if (error)
			goto out;
		applied_persona = true;
	}

	{
		CLASS(filename, name)(path);

		if (IS_ERR(name))
			error = PTR_ERR(name);
		else
			error = do_execveat_darwin(AT_FDCWD, name, argv, envp,
						   attrs->launch_type != 0, &spawn);
	}
	if (!error) {
		if (join_coalitions) {
			macho_coalition_join(current->signal, coalitions,
					     coalition_role);
		} else if (update_self_role) {
			struct darwin_proc *dp = darwin_proc(current->signal);

			if (dp && READ_ONCE(dp->coalitions[1]))
				WRITE_ONCE(dp->coalition_role, coalition_role);
		}
		if (attrs->flags & MACHO_SPAWN_SETSID)
			(void)ksys_setsid();
		if (attrs->process_type == MACHO_SPAWN_DAEMON_STANDARD)
			(void)macho_spawn_standard_ioprio();
		if (attrs->conclave_limit)
			macho_spawn_conclave_limit(attrs->conclave_limit);
	} else if (applied_persona && !(current->flags & PF_EXITING)) {
		struct darwin_proc *dp = darwin_proc(current->signal);
		struct cred *restored = prepare_creds_from(old_cred);

		if (dp)
			WRITE_ONCE(dp->persona_id, old_persona_id);
		if (restored)
			commit_creds(restored);
	}

out:
	if (saved_pwd) {
		if (error && !(current->flags & PF_EXITING))
			set_fs_pwd(current->fs, &old_pwd);
		path_put(&old_pwd);
	}
	if (old_cred)
		put_cred(old_cred);
	for (unsigned int type = 0; type < ARRAY_SIZE(coalitions); type++)
		if (coalitions[type])
			macho_coalition_put(coalitions[type]);
	macho_spawn_discard_files(stage.files);
	macho_spawn_bootstrap_free(spawn.bootstrap);
	macho_audit_session_put(spawn.audit);
	macho_amfi_spawn_free(spawn.amfi_spawn);
	return error;
}

struct macho_spawn_request {
	const char __user *path;
	struct files_struct *parent_files;
	const struct macho_spawn_file_actions *actions;
	struct macho_spawn_child_attrs attrs;
	struct macho_spawn_ports *ports;
	struct macho_coalition *coalitions[2];
	struct macho_spawn_persona_info persona;
	struct macho_amfi_spawn *amfi_spawn;
	u32 qtn_flags;
	u8 coalition_role;
	bool has_persona;
	bool cloexec_default;
	const char __user *const __user *argv;
	const char __user *const __user *envp;
	struct completion done;
	int result;
};

static int macho_spawn_child(void *data)
{
	struct macho_spawn_request *request = data;
	struct macho_spawn_exec spawn = {
		.audit = macho_spawn_ports_audit(request->ports),
		.launch_type = request->attrs.launch_type,
		.start_suspended = request->attrs.flags & MACHO_SPAWN_START_SUSPENDED,
		.disable_aslr = request->attrs.flags & MACHO_SPAWN_DISABLE_ASLR,
		.platform = request->attrs.platform,
		.dataless_policy = request->attrs.dataless_policy,
		.cpu_monitor = request->attrs.cpu_monitor,
		.utility_clamp = request->attrs.utility_clamp,
		.process_type = request->attrs.process_type,
		.task_role = request->attrs.task_role,
		.jetsam_band = request->attrs.jetsam_max_priority ?
			       MACHO_JETSAM_PRIORITY_MAX : request->attrs.jetsam_band,
		.memlimit_active_mb = request->attrs.memlimit_active_mb,
		.memlimit_inactive_mb = request->attrs.memlimit_inactive_mb,
		.qtn_flags = request->qtn_flags,
		.amfi_spawn = request->amfi_spawn,
	};
	struct darwin_task *dt = darwin_task_ensure(current);
	int error;

	if (!dt) {
		request->result = -ENOMEM;
		complete(&request->done);
		do_exit(127 << 8);
	}
	macho_coalition_join(current->signal, request->coalitions, request->coalition_role);
	/* This worker executes the pathname operations of the Darwin spawn syscall. */
	dt->bsd_dispatch = true;
	{
		CLASS(filename, name)(request->path);

		/* Check the copied policy as well in case of concurrent TSYNC. */
		if (seccomp_mode(&current->seccomp)) {
			error = -EOPNOTSUPP;
		} else if (IS_ERR(name)) {
			error = PTR_ERR(name);
		} else {
			error = request->cloexec_default ?
				macho_spawn_apply_actions_cloexec(request->parent_files,
								  request->actions) :
				macho_spawn_apply_actions(request->actions);
			if (!error && request->has_persona)
				error = macho_spawn_apply_persona(&request->persona);
			if (!error)
				error = macho_spawn_apply_attrs(&request->attrs);
			if (!error && request->attrs.process_type == MACHO_SPAWN_DAEMON_STANDARD)
				error = macho_spawn_standard_ioprio();
			if (!error) {
				dt->spawn_ports = request->ports;
				dt->spawn_exec = &spawn;
				error = do_execveat_darwin(AT_FDCWD, name, request->argv,
							   request->envp,
							   request->attrs.launch_type != 0,
							   &spawn);
				dt->spawn_ports = NULL;
				dt->spawn_exec = NULL;
			}
		}
	}
	dt->bsd_dispatch = false;
	if (!error) {
		dt->spawn_clone = false;
		/* A successfully exec'd child uses ordinary wait and SIGCHLD. */
		write_lock_irq(&tasklist_lock);
		current->signal->autoreap = 0;
		current->exit_signal = SIGCHLD;
		write_unlock_irq(&tasklist_lock);
	} else {
		macho_coalition_leave(current->signal);
	}
	request->result = error;
	if (error) {
		complete_on_current_cpu(&request->done);
		do_exit(127 << 8);
	}
	complete(&request->done);
	return 0;
}

long macho_spawn(pid_t __user *pid, const char __user *path,
		 const void __user *descriptor, const char __user *const __user *argv,
		 const char __user *const __user *envp)
{
	struct macho_spawn_file_actions *actions __free(kfree) = NULL;
	struct macho_spawn_area areas[MACHO_SPAWN_AREA_COUNT];
	struct macho_spawn_request request = {
		.path = path,
		.argv = argv,
		.envp = envp,
	};
	const struct darwin_clone_args dargs = {
		.spawn_clone = true,
	};
	struct kernel_clone_args args = {
		.flags = CLONE_VM | CLONE_AUTOREAP,
		.fn = macho_spawn_child,
		.fn_arg = &request,
		.darwin = &dargs,
	};
	pid_t child;
	int error;

	if (descriptor) {
		if (copy_from_user(areas, descriptor, sizeof(areas)))
			return -EFAULT;
		if (areas[0].size) {
			struct macho_spawn_setexec_attrs setexec = {};

			error = macho_spawn_read_setexec_attrs(u64_to_user_ptr(areas[0].address),
							       areas[0].size, &setexec);
			if (error)
				return error;
			if (setexec.flags & MACHO_SPAWN_SETEXEC)
				return macho_spawn_setexec(path, areas, &setexec, argv, envp);
		}
	}

	/* Entry mediation represents this call as execve only. */
	if (seccomp_mode(&current->seccomp))
		return -EOPNOTSUPP;

	if (descriptor) {
		if (areas[MACHO_SPAWN_POSIX_CRED_INFO].size)
			return -EOPNOTSUPP;
		error = macho_spawn_validate_subsystem_root(
			&areas[MACHO_SPAWN_SUBSYSTEM_ROOT_PATH]);
		if (error)
			return error;
		if (areas[3].size) {
			error = macho_spawn_parse_mac_extensions(&areas[3],
								 &request.qtn_flags,
								 &request.amfi_spawn);
			if (error)
				return error;
		}
		if (areas[0].size) {
			error = macho_spawn_read_child_attrs(u64_to_user_ptr(areas[0].address),
							     areas[0].size, &request.attrs);
			if (error)
				goto err_cleanup;
		}
		if (request.attrs.launch_type) {
			error = macho_recovery_spawn_parent();
			if (error)
				goto err_cleanup;
		}
		if (areas[1].size) {
			actions = macho_spawn_read_actions(&areas[1]);
			if (IS_ERR(actions)) {
				error = PTR_ERR(no_free_ptr(actions));
				goto err_cleanup;
			}
			request.actions = actions;
		}
		if (areas[5].size) {
			error = macho_spawn_validate_persona(u64_to_user_ptr(areas[5].address),
							     areas[5].size, &request.persona,
							     &request.has_persona);
			if (error)
				goto err_cleanup;
		}
		if (areas[2].size) {
			error = macho_spawn_ports_prepare(u64_to_user_ptr(areas[2].address),
							  areas[2].size, &request.ports);
			if (error)
				goto err_cleanup;
		}
		if (areas[4].size) {
			error = macho_coalition_prepare(u64_to_user_ptr(areas[4].address),
							areas[4].size, request.coalitions,
							&request.coalition_role);
			if (error)
				goto err_cleanup;
		}
	}

	if (!request.attrs.process_type && darwin_mm_is_macho(current->mm) &&
	    READ_ONCE(darwin_mm_ro(current->mm)->process_type) == MACHO_SPAWN_DAEMON_ADAPTIVE) {
		request.attrs.process_type = macho_sched_task_background(current) ?
			MACHO_SPAWN_DAEMON_BACKGROUND : MACHO_SPAWN_DAEMON_INTERACTIVE;
	}
	request.parent_files = current->files;
	request.cloexec_default = request.attrs.flags & MACHO_SPAWN_CLOEXEC_DEFAULT;
	args.empty_files = request.cloexec_default;

	macho_sched_note_interactive_sync(current, NULL);
	init_completion(&request.done);
	child = kernel_clone(&args);
	if (child >= 0)
		wait_for_completion(&request.done);
	if (unlikely(request.amfi_spawn))
		macho_amfi_spawn_free(request.amfi_spawn);
	if (unlikely(request.ports))
		macho_spawn_ports_free(request.ports);
	for (unsigned int type = 0; type < ARRAY_SIZE(request.coalitions); type++)
		if (unlikely(request.coalitions[type]))
			macho_coalition_put(request.coalitions[type]);
	if (child < 0)
		return child;
	if (request.result)
		return request.result;
	macho_proc_notify(current, MACHO_NOTE_FORK, 0);
	/* Darwin leaves successful exec in place if optional PID copyout fails. */
	if (pid)
		put_user(child, pid);
	return 0;

err_cleanup:
	macho_amfi_spawn_free(request.amfi_spawn);
	macho_spawn_ports_free(request.ports);
	return error;
}
