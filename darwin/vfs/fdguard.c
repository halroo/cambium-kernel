// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/file.c. */
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/cleanup.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/macho_fs.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_net.h>
#include <linux/mm.h>
#include <linux/nospec.h>
#include <linux/overflow.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "internal.h"

static inline bool fd_is_open(unsigned int fd, const struct fdtable *fdt)
{
	return test_bit(fd, fdt->open_fds);
}

struct darwin_fdtable *darwin_fdtable_alloc(unsigned int max_fds)
{
	struct darwin_fdtable *dfdt;
	size_t guards_end, total;

	if (unlikely(max_fds > INT_MAX / sizeof(struct darwin_fd_guard)))
		return NULL;
	guards_end = ALIGN(struct_size(dfdt, guards, max_fds),
			   sizeof(unsigned long));
	if (check_add_overflow(guards_end,
			       BITS_TO_LONGS(max_fds) * sizeof(unsigned long),
			       &total))
		return NULL;
	if (unlikely(total > INT_MAX))
		return NULL;
	dfdt = kvzalloc(total, GFP_KERNEL_ACCOUNT);
	if (!dfdt)
		return NULL;
	dfdt->max_fds = max_fds;
	dfdt->watched_fds = (void *)((char *)dfdt + guards_end);
	return dfdt;
}

int darwin_fdtable_prepare(struct fdtable *fdt)
{
	struct darwin_fdtable *dfdt;

	if (READ_ONCE(fdt->darwin))
		return 0;
	dfdt = darwin_fdtable_alloc(fdt->max_fds);
	if (!dfdt)
		return -ENOMEM;
	WRITE_ONCE(fdt->darwin, dfdt);
	return 0;
}

void darwin_fdtable_free(struct fdtable *fdt)
{
	struct darwin_fdtable *dfdt = READ_ONCE(fdt->darwin);

	if (!dfdt)
		return;
	WRITE_ONCE(fdt->darwin, NULL);
	kvfree(dfdt);
}

void darwin_fdtable_retire_embedded(struct fdtable *fdt)
{
	struct darwin_fdtable *dfdt = READ_ONCE(fdt->darwin);

	if (!dfdt)
		return;
	WRITE_ONCE(fdt->darwin, NULL);
	kvfree_rcu(dfdt, rcu);
}

void darwin_fdtable_copy(struct fdtable *nfdt, const struct fdtable *ofdt)
{
	const struct darwin_fdtable *src = READ_ONCE(ofdt->darwin);
	struct darwin_fdtable *dst = READ_ONCE(nfdt->darwin);

	if (!src || !dst)
		return;
	dst->has_guards = READ_ONCE(src->has_guards);
	memcpy(dst->guards, src->guards,
	       ofdt->max_fds * sizeof(*src->guards));
	bitmap_copy_and_extend(dst->watched_fds, src->watched_fds,
			       ofdt->max_fds, nfdt->max_fds);
}

void darwin_fdtable_copy_guard(struct fdtable *nfdt, const struct fdtable *ofdt,
			       unsigned int fd)
{
	const struct darwin_fdtable *src = READ_ONCE(ofdt->darwin);
	struct darwin_fdtable *dst = READ_ONCE(nfdt->darwin);

	if (!src || !dst || fd >= src->max_fds || fd >= dst->max_fds)
		return;
	if (src->guards[fd].flags) {
		dst->guards[fd] = src->guards[fd];
		dst->has_guards = true;
	}
}

struct darwin_fdtable *darwin_files_ensure_fdtable(struct files_struct *files)
	__releases(files->file_lock)
	__acquires(files->file_lock)
{
	struct fdtable *fdt;
	struct darwin_fdtable *dfdt;
	unsigned int max_fds;

	lockdep_assert_held(&files->file_lock);
repeat:
	fdt = files_fdtable(files);
	dfdt = smp_load_acquire(&fdt->darwin);
	if (likely(dfdt))
		return dfdt;

	if (unlikely(files->resize_in_progress)) {
		spin_unlock(&files->file_lock);
		wait_event(files->resize_wait, !files->resize_in_progress);
		spin_lock(&files->file_lock);
		goto repeat;
	}

	max_fds = fdt->max_fds;
	files->resize_in_progress = true;
	spin_unlock(&files->file_lock);

	dfdt = darwin_fdtable_alloc(max_fds);

	spin_lock(&files->file_lock);
	files->resize_in_progress = false;
	wake_up_all(&files->resize_wait);
	if (!dfdt)
		return NULL;

	fdt = files_fdtable(files);
	if (unlikely(fdt->darwin || fdt->max_fds != max_fds)) {
		kvfree(dfdt);
		goto repeat;
	}
	smp_store_release(&fdt->darwin, dfdt);
	return dfdt;
}

bool __darwin_fdtable_has_guards(const struct fdtable *fdt)
{
	const struct darwin_fdtable *dfdt = smp_load_acquire(&fdt->darwin);

	return unlikely(dfdt && READ_ONCE(dfdt->has_guards));
}

u32 __darwin_fd_guard_flags(const struct fdtable *fdt, unsigned int fd)
{
	const struct darwin_fdtable *dfdt = smp_load_acquire(&fdt->darwin);

	if (dfdt && fd < dfdt->max_fds)
		return dfdt->guards[array_index_nospec(fd, dfdt->max_fds)].flags;
	return 0;
}

void __darwin_clear_fd_guard(struct fdtable *fdt, unsigned int fd)
{
	struct darwin_fdtable *dfdt = READ_ONCE(fdt->darwin);

	if (!dfdt || fd >= dfdt->max_fds)
		return;
	fd = array_index_nospec(fd, dfdt->max_fds);
	if (unlikely(dfdt->guards[fd].flags)) {
		WRITE_ONCE(dfdt->guards[fd].flags, 0);
		smp_wmb();
		WRITE_ONCE(dfdt->guards[fd].token, 0);
	}
}

void __darwin_close_watched_fd(struct files_struct *files, struct fdtable *fdt,
			       unsigned int fd, struct file *file)
{
	struct darwin_fdtable *dfdt = READ_ONCE(fdt->darwin);

	if (!dfdt || fd >= dfdt->max_fds)
		return;
	if (unlikely(test_bit(fd, dfdt->watched_fds))) {
		__clear_bit(fd, dfdt->watched_fds);
		macho_kqueue_close_fd(files, fd, file);
	}
}

int __darwin_take_fd_check(const struct fdtable *fdt, unsigned int fd,
			   const u64 *guard)
{
	const struct darwin_fdtable *dfdt = smp_load_acquire(&fdt->darwin);

	if (guard) {
		if (!dfdt || !READ_ONCE(dfdt->has_guards) ||
		    fd >= dfdt->max_fds)
			return -EINVAL;
		fd = array_index_nospec(fd, dfdt->max_fds);
		if (!(dfdt->guards[fd].flags & DARWIN_GUARD_ALL))
			return -EINVAL;
		if (dfdt->guards[fd].token != *guard)
			return -EPERM;
		return 0;
	}
	if (dfdt && READ_ONCE(dfdt->has_guards) && fd < dfdt->max_fds) {
		fd = array_index_nospec(fd, dfdt->max_fds);
		if (dfdt->guards[fd].flags & DARWIN_GUARD_CLOSE)
			return -EPERM;
	}
	return 0;
}

static struct darwin_fd_guard read_fd_guard(const struct fdtable *fdt,
					    unsigned int fd)
{
	const struct darwin_fdtable *dfdt = smp_load_acquire(&fdt->darwin);
	struct darwin_fd_guard g = {};

	if (!dfdt || !READ_ONCE(dfdt->has_guards) || fd >= dfdt->max_fds)
		return g;
	fd = array_index_nospec(fd, dfdt->max_fds);
	g.flags = READ_ONCE(dfdt->guards[fd].flags);
	g.token = READ_ONCE(dfdt->guards[fd].token);
	return g;
}

/* Publish the inherited descriptor flag before installing a reserved slot. */
void macho_set_reserved_cloexec(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	VFS_BUG_ON(!fd_is_open(fd, fdt) || rcu_access_pointer(fdt->fd[fd]));
	__set_close_on_exec(fd, fdt, true);
	spin_unlock(&files->file_lock);
}

int macho_set_reserved_clofork(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct darwin_fdtable *dfdt;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
	dfdt = darwin_files_ensure_fdtable(files);
	if (!dfdt) {
		spin_unlock(&files->file_lock);
		return -ENOMEM;
	}
	fdt = files_fdtable(files);
	VFS_BUG_ON(!fd_is_open(fd, fdt) || rcu_access_pointer(fdt->fd[fd]));
	fd = array_index_nospec(fd, dfdt->max_fds);
	WRITE_ONCE(dfdt->guards[fd].flags,
		   dfdt->guards[fd].flags | MACHO_FD_CLOFORK);
	WRITE_ONCE(dfdt->has_guards, true);
	smp_wmb();
	spin_unlock(&files->file_lock);
	return 0;
}

int macho_set_fd_clofork(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct darwin_fdtable *dfdt;
	struct fdtable *fdt;
	int err = 0;

	spin_lock(&files->file_lock);
	dfdt = darwin_files_ensure_fdtable(files);
	if (!dfdt) {
		spin_unlock(&files->file_lock);
		return -ENOMEM;
	}
	fdt = files_fdtable(files);
	if (!files_lookup_fd_locked(files, fd)) {
		err = -EBADF;
	} else {
		fd = array_index_nospec(fd, dfdt->max_fds);
		WRITE_ONCE(dfdt->guards[fd].flags,
			   dfdt->guards[fd].flags | MACHO_FD_CLOFORK);
		WRITE_ONCE(dfdt->has_guards, true);
		smp_wmb();
	}
	spin_unlock(&files->file_lock);
	return err;
}

int macho_set_close_on_exec(unsigned int fd, bool flag)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	int err = 0;

	/*
	 * A request that leaves an open descriptor's bit unchanged needs no
	 * file_lock. Clearing still checks the guard so a guarded descriptor
	 * reaches the locked EPERM path.
	 */
	rcu_read_lock();
	fdt = files_fdtable(files);
	if (fd < fdt->max_fds) {
		unsigned int idx = array_index_nospec(fd, fdt->max_fds);

		if (rcu_access_pointer(fdt->fd[idx]) &&
		    test_bit(idx, fdt->close_on_exec) == flag &&
		    (flag || !(darwin_fd_guard_flags(fdt, idx) & MACHO_GUARD_ALL))) {
			rcu_read_unlock();
			return 0;
		}
	}
	rcu_read_unlock();

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if (!files_lookup_fd_locked(files, fd))
		err = -EBADF;
	else if (!flag && (darwin_fd_guard_flags(fdt, fd) & MACHO_GUARD_ALL))
		err = -EPERM;
	else
		__set_close_on_exec(fd, fdt, flag);
	spin_unlock(&files->file_lock);
	return err;
}

bool macho_fd_is_lowest_free(struct files_struct *files, unsigned int target)
{
	struct fdtable *fdt;
	unsigned int first_free;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	first_free = find_first_zero_bit(fdt->open_fds, fdt->max_fds);
	spin_unlock(&files->file_lock);
	return first_free == target;
}

int fd_install_guarded(unsigned int fd, struct file *file, u64 token, u32 flags)
{
	struct files_struct *files = current->files;
	struct darwin_fdtable *dfdt = NULL;
	struct fdtable *fdt;

	spin_lock(&files->file_lock);
	if (flags || token) {
		dfdt = darwin_files_ensure_fdtable(files);
		if (!dfdt) {
			spin_unlock(&files->file_lock);
			return -ENOMEM;
		}
	}
	fdt = files_fdtable(files);
	VFS_BUG_ON(rcu_access_pointer(fdt->fd[fd]) != NULL);
	if (dfdt) {
		dfdt->guards[fd] = (struct darwin_fd_guard){
			.token = token,
			.flags = flags,
		};
		if (flags) {
			WRITE_ONCE(dfdt->has_guards, true);
			smp_wmb();
		}
	}
	rcu_assign_pointer(fdt->fd[fd], file);
	spin_unlock(&files->file_lock);
	return 0;
}

long macho_change_fdguard(int fd, const u64 __user *guard, u32 guard_flags,
			  const u64 __user *nguard, u32 nguard_flags,
			  int __user *fdflagsp)
{
	struct files_struct *files = current->files;
	struct darwin_fdtable *dfdt;
	struct fdtable *fdt;
	struct file *file;
	struct darwin_fd_guard cur;
	u64 oldg = 0, newg = 0;
	int nfdflags = 0;
	long err = 0;

	if (fd < 0)
		return -EBADF;
	if (guard && get_user(oldg, guard))
		return -EFAULT;
	if (nguard && get_user(newg, nguard))
		return -EFAULT;
	if (fdflagsp && get_user(nfdflags, fdflagsp))
		return -EFAULT;

	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (!file) {
		spin_unlock(&files->file_lock);
		return -EBADF;
	}

	if (fdflagsp) {
		int ofl = 0;

		fdt = files_fdtable(files);
		if (close_on_exec(fd, files))
			ofl |= FD_CLOEXEC;
		if (darwin_fd_guard_flags(fdt, fd) &
		    (MACHO_GUARD_CLOSE | MACHO_FD_CLOFORK))
			ofl |= 2; /* Darwin FD_CLOFORK */
		spin_unlock(&files->file_lock);
		if (put_user(ofl, fdflagsp))
			return -EFAULT;
		spin_lock(&files->file_lock);
		file = files_lookup_fd_locked(files, fd);
		if (!file) {
			spin_unlock(&files->file_lock);
			return -EBADF;
		}
	}

	if (nguard) {
		dfdt = darwin_files_ensure_fdtable(files);
		if (!dfdt) {
			spin_unlock(&files->file_lock);
			return -ENOMEM;
		}
		file = files_lookup_fd_locked(files, fd);
		if (!file) {
			spin_unlock(&files->file_lock);
			return -EBADF;
		}
	}

	fdt = files_fdtable(files);
	dfdt = READ_ONCE(fdt->darwin);
	fd = array_index_nospec(fd, fdt->max_fds);
	cur = dfdt ? dfdt->guards[fd] : (struct darwin_fd_guard){};
	if (cur.flags & MACHO_GUARD_ALL) {
		if (!guard || !guard_flags) {
			err = -EINVAL;
			goto out_unlock;
		}
		if (!oldg) {
			err = -EPERM;
			goto out_unlock;
		}
	} else if (guard || guard_flags) {
		err = -EINVAL;
		goto out_unlock;
	}

	if (nguard) {
		if (!newg || !(nguard_flags & MACHO_GUARD_DUP) ||
		    (nguard_flags & ~MACHO_GUARD_ALL)) {
			err = -EINVAL;
			goto out_unlock;
		}
		if (cur.flags & MACHO_GUARD_ALL) {
			u32 clofork = (cur.flags & MACHO_GUARD_CLOSE) ?
				      0 : (cur.flags & MACHO_FD_CLOFORK);
			u32 nflags = nguard_flags |
				     (cur.flags & MACHO_FD_CONFINED) | clofork;

			if ((nguard_flags & MACHO_GUARD_CLOSE) || (nfdflags & 2))
				nflags |= MACHO_FD_CLOFORK;

			if (oldg != cur.token ||
			    guard_flags != (cur.flags & MACHO_GUARD_ALL) ||
			    ((cur.flags & MACHO_FD_CONFINED) &&
			     !(nguard_flags & MACHO_GUARD_CLOSE))) {
				err = -EPERM;
				goto out_unlock;
			}
			WRITE_ONCE(dfdt->has_guards, true);
			if (nflags & ~cur.flags) {
				WRITE_ONCE(dfdt->guards[fd].token, newg);
				smp_wmb();
				WRITE_ONCE(dfdt->guards[fd].flags, nflags);
			} else {
				WRITE_ONCE(dfdt->guards[fd].flags, nflags);
				smp_wmb();
				WRITE_ONCE(dfdt->guards[fd].token, newg);
			}
		} else {
			umode_t mode = file_inode(file)->i_mode;
			u32 nflags = nguard_flags | (cur.flags & MACHO_FD_CLOFORK);

			if (!S_ISREG(mode) && !S_ISDIR(mode) && !S_ISCHR(mode) &&
			    !S_ISBLK(mode) && !S_ISLNK(mode) && !S_ISFIFO(mode) &&
			    !S_ISSOCK(mode) && !macho_is_kqueue_file(file) &&
			    !macho_is_necp_file(file)) {
				err = -ENOTSUPP;
				goto out_unlock;
			}
			if (nguard_flags & MACHO_GUARD_CLOSE)
				nflags |= MACHO_FD_CLOFORK;
			WRITE_ONCE(dfdt->guards[fd].token, newg);
			smp_wmb();
			WRITE_ONCE(dfdt->has_guards, true);
			WRITE_ONCE(dfdt->guards[fd].flags, nflags);
			__set_close_on_exec(fd, fdt, true);
		}
	} else {
		if (!(cur.flags & MACHO_GUARD_ALL) || nguard_flags) {
			err = -EINVAL;
			goto out_unlock;
		}
		if (oldg != cur.token || guard_flags != (cur.flags & MACHO_GUARD_ALL) ||
		    (cur.flags & MACHO_FD_CONFINED)) {
			err = -EPERM;
			goto out_unlock;
		}
		darwin_clear_fd_guard(fdt, fd);
		if (nfdflags & 2) {
			WRITE_ONCE(dfdt->guards[fd].flags, MACHO_FD_CLOFORK);
			WRITE_ONCE(dfdt->has_guards, true);
			smp_wmb();
		}
		__set_close_on_exec(fd, fdt, !!(nfdflags & FD_CLOEXEC));
	}

out_unlock:
	spin_unlock(&files->file_lock);
	return err;
}

int macho_fd_confined(unsigned int fd, bool set, int arg, bool borrowed_fput)
{
	struct files_struct *files = current->files;
	struct darwin_fdtable *dfdt;
	struct fdtable *fdt;
	struct file *file;
	u32 gflags;
	int err;

	if (set && !arg)
		return -EPERM;

	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (!file || (file->f_mode & FMODE_PATH)) {
		spin_unlock(&files->file_lock);
		return -EBADF;
	}
	fdt = files_fdtable(files);
	dfdt = READ_ONCE(fdt->darwin);
	fd = array_index_nospec(fd, fdt->max_fds);
	gflags = (dfdt && READ_ONCE(dfdt->has_guards)) ? dfdt->guards[fd].flags : 0;
	if (!set) {
		spin_unlock(&files->file_lock);
		return !!(gflags & MACHO_FD_CONFINED);
	}
	if (gflags & MACHO_FD_CONFINED) {
		err = 0;
	} else if (file_count(file) > (borrowed_fput ? 2L : 1L)) {
		err = -EAGAIN;
	} else if (!(gflags & MACHO_GUARD_CLOSE)) {
		err = -EBADF;
	} else {
		WRITE_ONCE(dfdt->guards[fd].flags, gflags | MACHO_FD_CONFINED);
		WRITE_ONCE(dfdt->has_guards, true);
		err = 0;
	}
	spin_unlock(&files->file_lock);
	return err;
}

static struct file *fget_files_darwin_allowed(struct files_struct *files,
					      unsigned int fd,
					      u32 deny, fmode_t mask)
{
	const struct darwin_fdtable *dfdt;
	const struct fdtable *fdt;
	unsigned int idx;
	struct file *file;
	u32 gflags;

	rcu_read_lock();
	fdt = rcu_dereference(files->fdt);
	if (unlikely(fd >= fdt->max_fds)) {
		rcu_read_unlock();
		return NULL;
	}
	idx = array_index_nospec(fd, fdt->max_fds);
	file = get_file_rcu(&fdt->fd[idx]);
	if (!file) {
		rcu_read_unlock();
		return NULL;
	}
	if (unlikely(file->f_mode & mask)) {
		rcu_read_unlock();
		fput(file);
		return NULL;
	}
	dfdt = smp_load_acquire(&fdt->darwin);
	if (!dfdt || !READ_ONCE(dfdt->has_guards)) {
		gflags = 0;
	} else if (unlikely(idx >= dfdt->max_fds)) {
		rcu_read_unlock();
		fput(file);
		goto slow_lock;
	} else {
		gflags = READ_ONCE(dfdt->guards[idx].flags);
	}
	smp_rmb();
	if (unlikely(rcu_access_pointer(files->fdt) != fdt ||
		     READ_ONCE(fdt->darwin) != dfdt ||
		     rcu_access_pointer(fdt->fd[idx]) != file ||
		     (dfdt && READ_ONCE(dfdt->has_guards) &&
		      READ_ONCE(dfdt->guards[idx].flags) != gflags))) {
		rcu_read_unlock();
		fput(file);
		goto slow_lock;
	}
	rcu_read_unlock();
	if ((gflags & deny) ||
	    ((gflags & MACHO_FD_CONFINED) &&
	     (deny & (MACHO_GUARD_SOCKET_IPC | MACHO_GUARD_FILEPORT)))) {
		fput(file);
		return ERR_PTR(-EPERM);
	}
	return file;

slow_lock:
	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (file && (file->f_mode & mask))
		file = NULL;
	if (file) {
		gflags = darwin_fd_guard_flags(files_fdtable(files), fd);

		if ((gflags & deny) ||
		    ((gflags & MACHO_FD_CONFINED) &&
		     (deny & (MACHO_GUARD_SOCKET_IPC | MACHO_GUARD_FILEPORT))))
			file = ERR_PTR(-EPERM);
		else
			get_file(file);
	}
	spin_unlock(&files->file_lock);
	return file;
}

struct file *fget_darwin_allowed(unsigned int fd, u32 deny)
{
	return fget_files_darwin_allowed(current->files, fd, deny, 0);
}

struct file *fget_darwin_dup(unsigned int fd)
{
	return fget_files_darwin_allowed(current->files, fd, DARWIN_GUARD_DUP,
					 FMODE_PATH);
}

struct file *fget_task_darwin_allowed(struct task_struct *task, unsigned int fd,
				      u32 deny)
{
	struct file *file = NULL;

	task_lock(task);
	if (task->files)
		file = fget_files_darwin_allowed(task->files, fd, deny, 0);
	task_unlock(task);

	return file;
}

struct file *macho_fget_fork_fd(struct files_struct *files, unsigned int fd,
				bool *cloexec)
{
	struct fdtable *fdt;
	struct file *file;

	if (!files)
		return NULL;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	file = files_lookup_fd_locked(files, fd);
	if (file && darwin_fdtable_has_guards(fdt) &&
	    darwin_fd_guard_flags(fdt, fd))
		file = NULL;
	if (file) {
		if (cloexec)
			*cloexec = close_on_exec(fd, files);
		get_file(file);
	}
	spin_unlock(&files->file_lock);
	return file;
}

bool macho_fork_fd_open(struct files_struct *files, unsigned int fd)
{
	struct fdtable *fdt;
	struct file *file;

	if (!files)
		return false;
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	file = files_lookup_fd_locked(files, fd);
	if (file && darwin_fdtable_has_guards(fdt) &&
	    darwin_fd_guard_flags(fdt, fd))
		file = NULL;
	spin_unlock(&files->file_lock);
	return file != NULL;
}

static struct fd __fdget_guard(unsigned int fd, struct darwin_fd_guard *guard,
			       fmode_t mask)
{
	struct files_struct *files = current->files;
	const struct darwin_fdtable *dfdt;
	const struct fdtable *fdt;
	struct darwin_fd_guard g;
	unsigned int idx;
	struct file *file;

	if (!guard)
		return __fget_light(fd, mask);

	/* Same exclusive-table fast path and ordering as __fget_light(). */
	if (likely(atomic_read_acquire(&files->count) == 1)) {
		file = files_lookup_fd_raw(files, fd);
		if (!file || unlikely(file->f_mode & mask))
			return EMPTY_FD;
		fdt = rcu_dereference_raw(files->fdt);
		*guard = read_fd_guard(fdt, fd);
		return BORROWED_FD(file);
	}

	rcu_read_lock();
	fdt = rcu_dereference(files->fdt);
	if (unlikely(fd >= fdt->max_fds)) {
		rcu_read_unlock();
		return EMPTY_FD;
	}
	idx = array_index_nospec(fd, fdt->max_fds);
	file = get_file_rcu(&fdt->fd[idx]);
	if (!file) {
		rcu_read_unlock();
		return EMPTY_FD;
	}
	if (unlikely(file->f_mode & mask)) {
		rcu_read_unlock();
		fput(file);
		return EMPTY_FD;
	}
	dfdt = smp_load_acquire(&fdt->darwin);
	if (!dfdt || !READ_ONCE(dfdt->has_guards)) {
		g = (struct darwin_fd_guard){};
	} else if (unlikely(idx >= dfdt->max_fds)) {
		rcu_read_unlock();
		fput(file);
		goto slow_lock;
	} else {
		g.flags = READ_ONCE(dfdt->guards[idx].flags);
		g.token = READ_ONCE(dfdt->guards[idx].token);
	}
	smp_rmb();
	if (unlikely(rcu_access_pointer(files->fdt) != fdt ||
		     READ_ONCE(fdt->darwin) != dfdt ||
		     rcu_access_pointer(fdt->fd[idx]) != file ||
		     (dfdt && READ_ONCE(dfdt->has_guards) &&
		      (READ_ONCE(dfdt->guards[idx].flags) != g.flags ||
		       READ_ONCE(dfdt->guards[idx].token) != g.token)))) {
		rcu_read_unlock();
		fput(file);
		goto slow_lock;
	}
	rcu_read_unlock();
	*guard = g;
	return CLONED_FD(file);

slow_lock:
	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (!file || (file->f_mode & mask)) {
		spin_unlock(&files->file_lock);
		return EMPTY_FD;
	}

	*guard = read_fd_guard(files_fdtable(files), fd);
	get_file(file);
	spin_unlock(&files->file_lock);
	return CLONED_FD(file);
}

struct fd fdget_guard(unsigned int fd, struct darwin_fd_guard *guard)
{
	return __fdget_guard(fd, guard, FMODE_PATH);
}

struct fd fdget_raw_guard(unsigned int fd, struct darwin_fd_guard *guard)
{
	return __fdget_guard(fd, guard, 0);
}

struct fd fdget_pos_guard(unsigned int fd, struct darwin_fd_guard *guard)
{
	return lock_fd_pos(fdget_guard(fd, guard));
}

int macho_spawn_stage_fd_flags(struct files_struct *files, unsigned int fd,
			       struct file *file, bool keep_cloexec,
			       bool keep_clofork)
{
	struct darwin_fdtable *dfdt = NULL;
	struct fdtable *fdt;
	struct file *old;
	int err = 0;

	spin_lock(&files->file_lock);
	if (file) {
		err = expand_files(files, fd);
		if (err < 0)
			goto out;
		err = 0;
		if (keep_clofork) {
			dfdt = darwin_files_ensure_fdtable(files);
			if (!dfdt) {
				err = -ENOMEM;
				goto out;
			}
		}
	}

	fdt = files_fdtable(files);
	old = files_lookup_fd_locked(files, fd);
	if (darwin_fd_guard_flags(fdt, fd) &
	    (file ? MACHO_GUARD_CLOSE : MACHO_GUARD_ALL)) {
		err = -EPERM;
	} else if (!file && !old) {
		err = -EBADF;
	} else if (file) {
		fd = array_index_nospec(fd, fdt->max_fds);
		darwin_clear_fd_guard(fdt, fd);
		if (keep_clofork && dfdt) {
			WRITE_ONCE(dfdt->guards[fd].flags, MACHO_FD_CLOFORK);
			WRITE_ONCE(dfdt->has_guards, true);
			smp_wmb();
		}
		get_file(file);
		rcu_assign_pointer(fdt->fd[fd], file);
		__set_open_fd(fd, fdt, keep_cloexec);
		/* The staged entry's reference has never belonged to this table. */
		if (old)
			fput(old);
	}
out:
	spin_unlock(&files->file_lock);
	return err;
}

int macho_spawn_stage_inherit(struct files_struct *files, unsigned int fd)
{
	struct fdtable *fdt;
	struct file *old;
	int err = 0;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	old = files_lookup_fd_locked(files, fd);
	if (!old)
		err = -EBADF;
	else if (darwin_fd_guard_flags(fdt, fd) & MACHO_GUARD_ALL)
		err = -EPERM;
	else
		__set_close_on_exec(fd, fdt, false);
	spin_unlock(&files->file_lock);
	return err;
}

/* A NULL file validates an INHERIT/self-DUP2 action against the staged table. */
int macho_spawn_stage_fd(struct files_struct *files, unsigned int fd,
			 struct file *file)
{
	return macho_spawn_stage_fd_flags(files, fd, file, false, false);
}

int macho_spawn_stage_close(struct files_struct *files, unsigned int fd)
{
	struct file *file;

	spin_lock(&files->file_lock);
	file = take_fd_locked(files, fd, NULL);
	spin_unlock(&files->file_lock);
	if (IS_ERR(file))
		return PTR_ERR(file);

	/* Drop only the staged reference. Commit closes the original descriptor. */
	fput(file);
	return 0;
}

void macho_spawn_stage_cloexec(struct files_struct *files, const int *keep,
			       int count)
{
	struct fdtable *fdt;
	unsigned long inheritable = 0;
	unsigned long i;

	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	for (i = 0; i < count; i++) {
		unsigned int fd = array_index_nospec(keep[i], fdt->max_fds);

		if (!close_on_exec(fd, files))
			inheritable |= BIT(i);
	}
	bitmap_copy(fdt->close_on_exec, fdt->open_fds, fdt->max_fds);
	for_each_set_bit(i, &inheritable, count)
		__set_close_on_exec(array_index_nospec(keep[i], fdt->max_fds),
				    fdt, false);
	spin_unlock(&files->file_lock);
}

/*
 * A discarded snapshot held references to files without acquiring any of
 * their descriptor-level ownership (flush, record locks, or kqueue watches).
 */
void macho_spawn_discard_files(struct files_struct *files)
{
	struct fdtable *fdt;
	unsigned int fd;

	if (!files)
		return;

	fdt = rcu_dereference_raw(files->fdt);
	for_each_set_bit(fd, fdt->open_fds, fdt->max_fds) {
		struct file *file = rcu_dereference_raw(fdt->fd[fd]);

		if (file)
			fput(file);
	}
	if (fdt != &files->fdtab)
		__free_fdtable(fdt);
	else
		darwin_fdtable_free(fdt);
	kmem_cache_free(files_cachep, files);
}

static bool macho_spawn_fd_replaced(const struct macho_spawn_fd_stage *stage,
				    unsigned int fd)
{
	for (int i = 0; i < stage->replaced_count; i++)
		if (stage->replaced[i] == fd)
			return true;
	return false;
}

/* Install an allocated staged table while retaining the original file owner. */
static void macho_spawn_commit_expanded(struct files_struct *files,
					struct files_struct *staged,
					struct fdtable *old, struct fdtable *new,
					const struct macho_spawn_fd_stage *stage)
	__releases(&files->file_lock)
{
	struct darwin_fdtable *old_dfdt = READ_ONCE(old->darwin);
	struct darwin_fdtable *new_dfdt = READ_ONCE(new->darwin);
	unsigned int fd;

	files->next_fd = 0;
	if (old_dfdt && new_dfdt) {
		for_each_set_bit(fd, old_dfdt->watched_fds, old->max_fds) {
			struct file *file = rcu_dereference_raw(old->fd[fd]);

			if (file && file == rcu_dereference_raw(new->fd[fd]) &&
			    !macho_spawn_fd_replaced(stage, fd))
				__set_bit(fd, new_dfdt->watched_fds);
		}
	}
	rcu_assign_pointer(files->fdt, new);
	spin_unlock(&files->file_lock);

	for_each_set_bit(fd, old->open_fds, old->max_fds) {
		struct file *file = rcu_dereference_raw(old->fd[fd]);

		if (!file)
			continue;
		if (file == rcu_dereference_raw(new->fd[fd]) &&
		    !macho_spawn_fd_replaced(stage, fd)) {
			fput(file);
		} else {
			darwin_close_watched_fd(files, old, fd, file);
			filp_close(file, files);
		}
	}
	if (old != &files->fdtab)
		call_rcu(&old->rcu, free_fdtable_rcu);
	else
		darwin_fdtable_retire_embedded(old);
	darwin_fdtable_free(&staged->fdtab);
	kmem_cache_free(files_cachep, staged);
}

void macho_spawn_commit_files(struct macho_spawn_fd_stage *stage)
{
	struct files_struct *staged = no_free_ptr(stage->files);
	struct files_struct *files = current->files;
	struct darwin_fdtable *from_dfdt, *to_dfdt;
	struct fdtable *from, *to;
	unsigned int fd;

	if (atomic_read(&files->count) > 1) {
		/* Another user still needs its original descriptors. */
		task_lock(current);
		current->files = staged;
		task_unlock(current);
		put_files_struct(files);
		return;
	}

	/*
	 * The execing process still owns this table's POSIX locks and watches.
	 * Keep the owner and close only descriptors actually being replaced.
	 * io_uring is canceled and de_thread() has removed peer threads
	 * sharing this table.
	 */
	from = rcu_dereference_raw(staged->fdt);
	if (READ_ONCE(rcu_dereference_raw(files->fdt)->darwin) &&
	    !READ_ONCE(from->darwin))
		(void)darwin_fdtable_prepare(from);

	spin_lock(&files->file_lock);
	to = files_fdtable(files);
	if (from->max_fds > to->max_fds) {
		macho_spawn_commit_expanded(files, staged, to, from, stage);
		return;
	}
	from_dfdt = READ_ONCE(from->darwin);
	to_dfdt = READ_ONCE(to->darwin);
	if (from_dfdt && !to_dfdt) {
		to_dfdt = darwin_files_ensure_fdtable(files);
		to = files_fdtable(files);
	}
	if (from_dfdt && from_dfdt->has_guards && to_dfdt)
		WRITE_ONCE(to_dfdt->has_guards, true);

	for_each_set_bit(fd, from->open_fds, from->max_fds) {
		struct file *new = rcu_dereference_raw(from->fd[fd]);
		struct file *old = rcu_dereference_raw(to->fd[fd]);
		bool cloexec = test_bit(fd, from->close_on_exec);

		__set_open_fd(fd, to, cloexec);
		if (to_dfdt)
			to_dfdt->guards[fd] = from_dfdt ?
				from_dfdt->guards[fd] :
				(struct darwin_fd_guard){};
		if (old == new && !macho_spawn_fd_replaced(stage, fd))
			continue;
		rcu_assign_pointer(to->fd[fd], new);
		RCU_INIT_POINTER(from->fd[fd], NULL);
		if (old) {
			darwin_close_watched_fd(files, to, fd, old);
			spin_unlock(&files->file_lock);
			filp_close(old, files);
			spin_lock(&files->file_lock);
		}
	}
	for_each_set_bit(fd, to->open_fds, to->max_fds) {
		struct file *old;

		if (fd < from->max_fds && fd_is_open(fd, from))
			continue;
		old = rcu_dereference_raw(to->fd[fd]);
		RCU_INIT_POINTER(to->fd[fd], NULL);
		__put_unused_fd(files, fd);
		if (old) {
			darwin_close_watched_fd(files, to, fd, old);
			spin_unlock(&files->file_lock);
			filp_close(old, files);
			spin_lock(&files->file_lock);
		}
	}
	spin_unlock(&files->file_lock);
	macho_spawn_discard_files(staged);
}
