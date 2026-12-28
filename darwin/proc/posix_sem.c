// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/anon_inodes.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/ipc_namespace.h>
#include <linux/macho_ipc.h>
#include <linux/macho_posix_sem.h>
#include <linux/macho_proc.h>
#include <linux/macho_sandbox.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/stringhash.h>
#include <linux/uaccess.h>
#include "../../fs/internal.h"

/* XNU counts the terminating NUL in PSEMNAMLEN. */
#define PSEM_NAME_SIZE	31
#define PSEM_MAX_NAMES	10000
#define DARWIN_O_CREAT	0x0200
#define DARWIN_O_EXCL	0x0800

struct macho_psem {
	struct hlist_node name_link;
	u64 mount_ns, ipc_ns;
	char name[PSEM_NAME_SIZE];
	kuid_t owner;
	kgid_t group;
	umode_t mode;
	refcount_t refs;
	spinlock_t lock;
	unsigned int count;
	struct list_head waiters;
};

struct psem_waiter {
	struct list_head link;
	struct task_struct *task;
	bool granted;
};

static DEFINE_MUTEX(psem_names_lock);
static DEFINE_HASHTABLE(psem_names, 8);
static unsigned int psem_name_count;

static int psem_copy_name(char *name, const char __user *user)
{
	long n = strncpy_from_user(name, user, PSEM_NAME_SIZE);

	if (n < 0)
		return n;
	return n == PSEM_NAME_SIZE ? -ENAMETOOLONG : 0;
}

static u64 psem_mount_ns(void)
{
	return from_mnt_ns(current->nsproxy->mnt_ns)->ns_id;
}

static u64 psem_ipc_ns(void)
{
#ifdef CONFIG_IPC_NS
	return current->nsproxy->ipc_ns->ns.ns_id;
#else
	return 0;
#endif
}

static u32 psem_hash(const char *name)
{
	return full_name_hash(current->nsproxy->mnt_ns, name, strlen(name));
}

static struct macho_psem *psem_lookup(const char *name, u32 hash)
{
	struct macho_psem *sem;

	hash_for_each_possible(psem_names, sem, name_link, hash)
		if (sem->mount_ns == psem_mount_ns() &&
		    sem->ipc_ns == psem_ipc_ns() &&
		    !strcmp(sem->name, name))
			return sem;
	return NULL;
}

static void psem_put(struct macho_psem *sem)
{
	if (refcount_dec_and_test(&sem->refs))
		kfree(sem);
}

static void psem_remove_name(struct macho_psem *sem)
{
	hash_del(&sem->name_link);
	psem_name_count--;
	psem_put(sem);
}

void darwin_sem_purge_namespace(u64 ns_id)
{
	struct macho_psem *sem;
	struct hlist_node *next;
	unsigned int bucket;

	guard(mutex)(&psem_names_lock);
	hash_for_each_safe(psem_names, bucket, next, sem, name_link) {
		if (sem->mount_ns == ns_id || sem->ipc_ns == ns_id)
			psem_remove_name(sem);
	}
}

static int psem_access(const struct macho_psem *sem, unsigned int access)
{
	umode_t mode = sem->mode;
	unsigned int need = (access & 1 ? 4 : 0) | (access & 2 ? 2 : 0);

	if (uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return 0;
	if (uid_eq(current_euid(), sem->owner))
		mode >>= 6;
	else if (in_egroup_p(sem->group))
		mode >>= 3;
	return (mode & need) == need ? 0 : -EACCES;
}

static int psem_release(struct inode *inode, struct file *file)
{
	psem_put(file->private_data);
	return 0;
}

const struct file_operations macho_psem_fops = {
	.release = psem_release,
};

static int psem_open_name(const char *name, int flags, umode_t mode, int value, int fd)
{
	u32 hash = psem_hash(name);
	struct macho_psem *sem;
	struct file *file;
	bool create;
	int ret;

	guard(mutex)(&psem_names_lock);
	sem = psem_lookup(name, hash);
	create = !sem;
	if (create) {
		if (!(flags & DARWIN_O_CREAT))
			return -ENOENT;
		ret = macho_sandbox_check_posix_ipc(
			MACHO_SB_OP_IPC_POSIX_SEM_CREATE, name);
		if (ret)
			return ret;
		if (psem_name_count >= PSEM_MAX_NAMES)
			return -ENOSPC;
		sem = kzalloc_obj(*sem, GFP_KERNEL_ACCOUNT);
		if (!sem)
			return -ENOMEM;
		strscpy(sem->name, name);
		sem->mount_ns = psem_mount_ns();
		sem->ipc_ns = psem_ipc_ns();
		sem->owner = current_euid();
		sem->group = current_egid();
		sem->mode = mode & 07777;
		refcount_set(&sem->refs, 1);
		spin_lock_init(&sem->lock);
		INIT_LIST_HEAD(&sem->waiters);
		sem->count = value;
	} else {
		if ((flags & (DARWIN_O_CREAT | DARWIN_O_EXCL)) == (DARWIN_O_CREAT | DARWIN_O_EXCL))
			return -EEXIST;
		ret = macho_sandbox_check_posix_ipc(
			MACHO_SB_OP_IPC_POSIX_SEM_OPEN, sem->name);
		if (ret)
			return ret;
		ret = psem_access(sem, (flags + 1U) & 3);
		if (ret)
			return ret;
	}
	file = anon_inode_create_getfile("[darwin-psem]", &macho_psem_fops, sem, O_RDWR, NULL);
	if (IS_ERR(file)) {
		if (create)
			psem_put(sem);
		return PTR_ERR(file);
	}
	refcount_inc(&sem->refs);
	if (create) {
		hash_add(psem_names, &sem->name_link, hash);
		psem_name_count++;
	}
	fd_install(fd, file);
	return fd;
}

long macho_posix_sem_open(const char __user *user, int flags, umode_t mode, int value)
{
	char name[PSEM_NAME_SIZE];
	int ret, fd;

	ret = psem_copy_name(name, user);
	if (ret)
		return ret;
	fd = get_unused_fd_flags(0);
	if (fd < 0)
		return fd;
	if ((flags & DARWIN_O_CREAT) && (value < 0 || value > 32767))
		ret = -EINVAL;
	else
		ret = psem_open_name(name, flags, mode, value, fd);
	if (ret < 0)
		put_unused_fd(fd);
	return ret;
}

long macho_posix_sem_unlink(const char __user *user)
{
	char name[PSEM_NAME_SIZE];
	struct macho_psem *sem;
	int ret;

	ret = psem_copy_name(name, user);
	if (ret)
		return ret;
	guard(mutex)(&psem_names_lock);
	sem = psem_lookup(name, psem_hash(name));
	if (!sem)
		return -ENOENT;
	ret = macho_sandbox_check_posix_ipc(MACHO_SB_OP_IPC_POSIX_SEM_UNLINK,
					    sem->name);
	if (ret)
		return ret;
	ret = psem_access(sem, sem->mode);
	if (!ret)
		psem_remove_name(sem);
	return ret;
}

int macho_posix_sem_close(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct file *file;

	scoped_guard(spinlock, &files->file_lock) {
		file = files_lookup_fd_locked(files, fd);
		if (!file || file->f_op != &macho_psem_fops)
			return -EBADF;
		file = take_fd_locked(files, fd, NULL);
	}
	return IS_ERR(file) ? PTR_ERR(file) : filp_close(file, files);
}

int macho_posix_sem_post(unsigned int fd)
{
	CLASS(fd, f)(fd);
	struct macho_psem *sem;
	int ret;

	if (fd_empty(f) || fd_file(f)->f_op != &macho_psem_fops)
		return -EBADF;
	sem = fd_file(f)->private_data;
	ret = macho_sandbox_check_posix_ipc(MACHO_SB_OP_IPC_POSIX_SEM_POST,
					    sem->name);
	if (ret)
		return ret;
	guard(spinlock)(&sem->lock);
	if (!list_empty(&sem->waiters)) {
		struct psem_waiter *first = list_first_entry(&sem->waiters, struct psem_waiter, link);

		list_del_init(&first->link);
		first->granted = true;
		wake_up_process(first->task);
	} else {
		if (sem->count == UINT_MAX)
			return -EOVERFLOW;
		sem->count++;
	}
	return 0;
}

int macho_posix_sem_wait(unsigned int fd, bool try_only, bool cancelable)
{
	CLASS(fd, f)(fd);
	struct psem_waiter waiter = { .task = current };
	struct macho_psem *sem;
	int ret;

	if (fd_empty(f) || fd_file(f)->f_op != &macho_psem_fops)
		return -EBADF;
	sem = fd_file(f)->private_data;
	ret = macho_sandbox_check_posix_ipc(MACHO_SB_OP_IPC_POSIX_SEM_WAIT,
					    sem->name);
	if (ret)
		return ret;
	if (cancelable && macho_wait_cancelled())
		return -EINTR;
	spin_lock(&sem->lock);
	if (sem->count) {
		sem->count--;
		goto unlock;
	}
	if (try_only) {
		ret = -EAGAIN;
		goto unlock;
	}
	list_add_tail(&waiter.link, &sem->waiters);
	if (cancelable)
		macho_set_cancel_waiting(true);
	while (!waiter.granted) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (signal_pending(current) || (cancelable && macho_wait_cancelled())) {
			list_del(&waiter.link);
			ret = -EINTR;
			break;
		}
		spin_unlock(&sem->lock);
		schedule();
		spin_lock(&sem->lock);
	}
	__set_current_state(TASK_RUNNING);
	if (cancelable)
		macho_set_cancel_waiting(false);
unlock:
	spin_unlock(&sem->lock);
	return ret;
}
