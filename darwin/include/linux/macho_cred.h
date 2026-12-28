/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_CRED_H
#define _LINUX_MACHO_CRED_H

#include <linux/errno.h>
#include <linux/types.h>

struct cred;
struct signal_struct;
struct task_struct;

#define DARWIN_KAUTH_UID_NONE	(~(uid_t)0 - 100U)
#define DARWIN_KAUTH_GID_NONE	(~(gid_t)0 - 100U)

#ifdef CONFIG_BINFMT_MACHO
#include <linux/darwin_state.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

const struct cred *__darwin_task_cred_rcu(const struct task_struct *task);
const struct cred *__darwin_get_task_cred(struct task_struct *task);
#define macho_task_cred_rcu	darwin_task_cred_rcu
#define macho_get_task_cred	darwin_get_task_cred
int __macho_cred_refresh_slow(void);
int macho_cred_install_assumed(struct cred *new);
int macho_cred_revert_assumed(const struct cred *proc);

static __always_inline int macho_cred_refresh(void)
{
	const struct darwin_proc *dp = darwin_proc(current->signal);
	const struct cred *published = dp ? rcu_access_pointer(dp->cred) : NULL;
	const struct darwin_task *dt;

	/* The cache holds a reference, so its address cannot be recycled. */
	if (likely(!published))
		return 0;
	dt = darwin_task_ro(current);
	if (likely(published == dt->cached_cred) || dt->cred_assumed)
		return 0;
	return __macho_cred_refresh_slow();
}

int macho_cred_begin(void);
int macho_cred_commit(struct cred *new);
void macho_cred_end(void);
void macho_cred_fork(struct task_struct *child, bool thread);
void macho_cred_exec(bool enabled);
void macho_cred_process_exit(struct signal_struct *signal);
#else
#include <linux/cred.h>

#define macho_task_cred_rcu(task) __task_cred(task)
#define macho_get_task_cred(task) get_task_cred(task)

static inline int macho_cred_refresh(void) { return 0; }
static inline void macho_cred_fork(struct task_struct *child, bool thread) { }
static inline void macho_cred_exec(bool enabled) { }
static inline void macho_cred_process_exit(struct signal_struct *signal) { }
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_MULTIUSER)
long macho_set_effective_id(u32 id, bool group);
long macho_setuid(uid_t uid);
long macho_setgid(gid_t gid);
long macho_setreuid(uid_t ruid, uid_t euid);
long macho_setregid(gid_t rgid, gid_t egid);
long macho_getgroups(int size, gid_t __user *grouplist);
long macho_setgroups(unsigned int size, const gid_t __user *grouplist);
long macho_settid(uid_t uid, gid_t gid);
long macho_gettid(uid_t __user *uidp, gid_t __user *gidp);
long macho_settid_with_pid(pid_t pid, int assume);
#else
static inline long macho_set_effective_id(u32 id, bool group)
{
	return -EOPNOTSUPP;
}

static inline long macho_setuid(uid_t uid) { return -EOPNOTSUPP; }
static inline long macho_setgid(gid_t gid) { return -EOPNOTSUPP; }
static inline long macho_setreuid(uid_t ruid, uid_t euid) { return -EOPNOTSUPP; }
static inline long macho_setregid(gid_t rgid, gid_t egid) { return -EOPNOTSUPP; }

static inline long macho_getgroups(int size, gid_t __user *grouplist)
{
	return -EOPNOTSUPP;
}

static inline long macho_setgroups(unsigned int size, const gid_t __user *grouplist)
{
	return -EOPNOTSUPP;
}

static inline long macho_settid(uid_t uid, gid_t gid) { return -EOPNOTSUPP; }
static inline long macho_gettid(uid_t __user *uidp, gid_t __user *gidp)
{
	return -EOPNOTSUPP;
}

static inline long macho_settid_with_pid(pid_t pid, int assume)
{
	return -EOPNOTSUPP;
}
#endif

#endif
