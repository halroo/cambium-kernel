// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/macho_cred.h>
#include <linux/mm_types.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/user.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

void __darwin_cred_exit(struct task_struct *tsk)
{
	struct darwin_task *dt = darwin_task(tsk);

	if (!dt)
		return;
	put_cred(dt->cached_cred);
	dt->cached_cred = NULL;
}

void __darwin_cred_copy(struct task_struct *p, u64 clone_flags)
{
	struct darwin_task *dt = darwin_task(p);

	if (!dt)
		return;
	dt->cached_cred = NULL;
	dt->cred_assumed = (clone_flags & CLONE_THREAD) ?
			   darwin_task_ro(current)->cred_assumed : false;
	dt->worker_kind = 0;
	dt->workq_slot = -1;
}

static bool macho_cred_changed(const struct cred *old, const struct cred *new)
{
	const struct group_info *old_groups = old->group_info;
	const struct group_info *new_groups = new->group_info;
	int i;

	if (!uid_eq(old->uid, new->uid) || !uid_eq(old->euid, new->euid) ||
	    !uid_eq(old->suid, new->suid) || !gid_eq(old->gid, new->gid) ||
	    !gid_eq(old->egid, new->egid) || !gid_eq(old->sgid, new->sgid))
		return true;
	if (old_groups == new_groups)
		return false;
	if (old_groups->ngroups != new_groups->ngroups)
		return true;
	for (i = 0; i < new_groups->ngroups; i++)
		if (!gid_eq(old_groups->gid[i], new_groups->gid[i]))
			return true;
	return false;
}

void __darwin_cred_note_commit(struct task_struct *task, const struct cred *old,
			       const struct cred *new, bool process_change)
{
	if (process_change && darwin_mm_is_macho(task->mm) &&
	    macho_cred_changed(old, new)) {
		struct darwin_proc *dp = darwin_proc_ensure_atomic(task->signal);

		if (dp)
			WRITE_ONCE(dp->sugid, true);
	}
}

/* The caller holds RCU and keeps the task alive. This is the process view. */
const struct cred *__darwin_task_cred_rcu(const struct task_struct *task)
{
	const struct darwin_proc *dp = darwin_proc_rcu(task->signal);
	const struct cred *cred = dp ? rcu_dereference(dp->cred) : NULL;

	return cred ?: __task_cred(task);
}

const struct cred *__darwin_get_task_cred(struct task_struct *task)
{
	const struct cred *cred;

	guard(rcu)();
	do {
		cred = __darwin_task_cred_rcu(task);
	} while (!get_cred_rcu(cred));
	return cred;
}

int __darwin_cred_refresh(void)
{
	return macho_cred_refresh();
}

static void macho_cred_cache(const struct cred *cred)
{
	struct darwin_task *dt = cred ? darwin_task_ensure(current) :
					darwin_task(current);

	if (!dt) {
		put_cred(cred);
		return;
	}
	put_cred(dt->cached_cred);
	dt->cached_cred = cred;
}

static struct cred *macho_cred_compose(const struct cred *old, const struct cred *process)
{
	struct cred *new;

	if (WARN_ON_ONCE(old->user_ns != process->user_ns))
		return ERR_PTR(-EPERM);
	new = prepare_creds_from(old);
	if (!new)
		return ERR_PTR(-ENOMEM);

	new->uid = process->uid;
	new->euid = process->euid;
	new->suid = process->suid;
	new->fsuid = process->fsuid;
	new->gid = process->gid;
	new->egid = process->egid;
	new->sgid = process->sgid;
	new->fsgid = process->fsgid;
	put_group_info(new->group_info);
	new->group_info = get_group_info(process->group_info);

	free_uid(new->user);
	new->user = get_uid(process->user);
	put_ucounts(new->ucounts);
	new->ucounts = get_ucounts(process->ucounts);
	if (!new->ucounts) {
		abort_creds(new);
		return ERR_PTR(-EAGAIN);
	}

	/* The process transition already passed the set-ID LSM hooks. Preserve
	 * this thread's LSM domain, keyrings and capability restrictions. Apply
	 * Linux's capability fixup to its cached credentials, then limit them
	 * to the process's published capability sets.
	 */
	cap_task_fix_setuid(new, old, LSM_SETID_RES);
	new->cap_effective = cap_intersect(new->cap_effective, process->cap_effective);
	new->cap_permitted = cap_intersect(new->cap_permitted, process->cap_permitted);
	new->cap_inheritable = cap_intersect(new->cap_inheritable, process->cap_inheritable);
	new->cap_bset = cap_intersect(new->cap_bset, process->cap_bset);
	new->cap_ambient = cap_intersect(new->cap_ambient, process->cap_ambient);
	return new;
}

noinline int __macho_cred_refresh_slow(void)
{
	const struct darwin_task *dt = darwin_task_ro(current);
	const struct cred *process, *old = current_real_cred();
	struct cred *new;

	if (dt->cred_assumed)
		return 0;

	/* Publication can race the fast check. Re-read under RCU to take a reference. */
	scoped_guard(rcu) {
		const struct darwin_proc *dp = darwin_proc_rcu(current->signal);

		if (!dp)
			return 0;
		do {
			process = rcu_dereference(dp->cred);
			if (!process || process == dt->cached_cred)
				return 0;
		} while (!get_cred_rcu(process));
	}
	if (WARN_ON_ONCE(current_cred() != old)) {
		put_cred(process);
		return -EBUSY;
	}
	if (old == process) {
		macho_cred_cache(process);
		return 0;
	}
	if (old == dt->cached_cred) {
		/* The thread has no private credential changes. */
		new = (struct cred *)get_cred(process);
	} else {
		new = macho_cred_compose(old, process);
		if (IS_ERR(new)) {
			put_cred(process);
			return PTR_ERR(new);
		}
	}
	commit_thread_creds(new);
	macho_cred_cache(process);
	return 0;
}

int macho_cred_install_assumed(struct cred *new)
{
	struct darwin_task *dt;

	if (current_cred() != current_real_cred()) {
		abort_creds(new);
		return -EBUSY;
	}
	dt = darwin_task_ensure(current);
	if (!dt) {
		abort_creds(new);
		return -ENOMEM;
	}
	commit_thread_creds(new);
	dt->cred_assumed = true;
	return 0;
}

int macho_cred_revert_assumed(const struct cred *proc)
{
	struct darwin_task *dt = darwin_task(current);
	struct cred *new;

	if (current_cred() != current_real_cred()) {
		put_cred(proc);
		return -EBUSY;
	}
	new = prepare_creds_from(proc);
	if (!new) {
		put_cred(proc);
		return -ENOMEM;
	}
	commit_thread_creds(new);
	macho_cred_cache(proc);
	if (dt)
		dt->cred_assumed = false;
	return 0;
}

int macho_cred_begin(void)
{
	struct signal_struct *sig = current->signal;
	int error;

	if (current_cred() != current_real_cred())
		return -EBUSY;
	if (darwin_task_ro(current)->cred_assumed)
		return -EPERM;
	/* Use the same lock order as exec and freeze the actor's process view. */
	if (mutex_lock_killable(&sig->cred_guard_mutex))
		return -EINTR;
	error = down_write_killable(&sig->exec_update_lock);
	if (!error) {
		error = macho_cred_refresh();
		if (!error)
			return 0;
		up_write(&sig->exec_update_lock);
	}
	mutex_unlock(&sig->cred_guard_mutex);
	return error;
}

int macho_cred_commit(struct cred *new)
{
	struct signal_struct *sig = current->signal;
	struct darwin_proc *dp = darwin_proc_ensure(sig);
	const struct cred *old, *process;

	lockdep_assert_held_write(&sig->exec_update_lock);
	if (!dp) {
		abort_creds(new);
		return -ENOMEM;
	}
	old = rcu_dereference_protected(dp->cred,
					lockdep_is_held(&sig->exec_update_lock));
	if (!old || old == current_real_cred()) {
		process = get_cred(new);
	} else {
		/* Keep the common base independent of the publishing thread's keyrings
		 * and other private state.
		 */
		process = macho_cred_compose(old, new);
		if (IS_ERR(process)) {
			abort_creds(new);
			return PTR_ERR(process);
		}
	}
	/* Install dumpability and setugid protection before publishing. */
	commit_creds(new);
	rcu_assign_pointer(dp->cred, process);
	put_cred(old);
	macho_cred_cache(get_cred(process));
	return 0;
}

void macho_cred_end(void)
{
	up_write(&current->signal->exec_update_lock);
	mutex_unlock(&current->signal->cred_guard_mutex);
}

void macho_cred_fork(struct task_struct *child, bool thread)
{
	if (!darwin_mm_is_macho(current->mm))
		return;
	if (thread) {
		struct darwin_task *dt = darwin_task_ensure(child);

		if (dt)
			dt->cached_cred = get_cred(darwin_task_ro(current)->cached_cred);
	} else {
		struct darwin_proc *dp = darwin_proc_ensure(child->signal);

		if (dp)
			RCU_INIT_POINTER(dp->cred, get_cred(child->real_cred));
	}
}

void macho_cred_exec(bool enabled)
{
	struct signal_struct *sig = current->signal;
	struct darwin_task *dt = enabled ? darwin_task_ensure(current) :
					   darwin_task(current);
	struct darwin_proc *dp = enabled ? darwin_proc_ensure(sig) :
					   darwin_proc(sig);
	const struct cred *old = NULL;

	lockdep_assert_held_write(&sig->exec_update_lock);
	if (dt) {
		dt->cred_assumed = false;
		dt->has_adopted_persona = false;
		dt->worker_kind = 0;
		dt->workq_slot = -1;
	}
	/* The new image starts with its sole thread's exec credentials. */
	if (dp) {
		old = rcu_replace_pointer(dp->cred,
					  enabled ? get_cred(current_real_cred()) : NULL,
					  lockdep_is_held(&sig->exec_update_lock));
		put_cred(old);
	}
	macho_cred_cache(enabled ? get_cred(current_real_cred()) : NULL);
}

void macho_cred_process_exit(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);

	if (dp)
		put_cred(rcu_access_pointer(dp->cred));
}

#define DARWIN_NGROUPS_MAX	16U

long macho_getgroups(int size, gid_t __user *grouplist)
{
	const struct cred *cred = current_cred();
	const struct group_info *groups = cred->group_info;
	int i, count = 1;

	for (i = 0; i < groups->ngroups; i++)
		if (!gid_eq(groups->gid[i], cred->egid))
			count++;
	if (!size)
		return count;
	if (size < count)
		return -EINVAL;

	if (put_user(from_kgid_munged(cred->user_ns, cred->egid), grouplist))
		return -EFAULT;
	grouplist++;
	for (i = 0; i < groups->ngroups; i++) {
		kgid_t gid = groups->gid[i];

		if (gid_eq(gid, cred->egid))
			continue;
		if (put_user(from_kgid_munged(cred->user_ns, gid), grouplist))
			return -EFAULT;
		grouplist++;
	}
	return count;
}

struct macho_group_request {
	struct group_info *groups;
	struct user_namespace *user_ns;
	kgid_t effective;
};

static bool macho_may_setgroups(const struct cred *cred)
{
	if (!uid_eq(cred->euid, make_kuid(cred->user_ns, 0)) ||
	    !userns_may_setgroups(cred->user_ns))
		return false;
	if (security_capable(cred, cred->user_ns, CAP_SETGID, CAP_OPT_INSETID) == 0) {
		current->flags |= PF_SUPERPRIV;
		return true;
	}
	return false;
}

static int macho_prepare_groups(const struct macho_group_request *request,
				const struct cred *auth, struct cred **result)
{
	const struct cred *old = current_cred();
	struct cred *new;
	int error;

	if (old != current_real_cred())
		return -EBUSY;
	if (auth->user_ns != request->user_ns || old->user_ns != request->user_ns ||
	    !macho_may_setgroups(auth))
		return -EPERM;
	if (gid_eq(old->egid, request->effective) && gid_eq(old->fsgid, request->effective) &&
	    old->group_info->ngroups == request->groups->ngroups &&
	    !memcmp(old->group_info->gid, request->groups->gid,
		    request->groups->ngroups * sizeof(kgid_t)))
		return 0;

	new = prepare_creds();
	if (!new)
		return -ENOMEM;
	new->egid = new->fsgid = request->effective;
	set_groups(new, request->groups);
	error = security_task_fix_setgid(new, old, LSM_SETID_RES);
	if (!error)
		error = security_task_fix_setgroups(new, old);
	if (error) {
		abort_creds(new);
		return error;
	}
	*result = new;
	return 0;
}

long macho_setgroups(unsigned int size, const gid_t __user *grouplist)
{
	gid_t ids[DARWIN_NGROUPS_MAX] = { 0 };
	const struct cred *old = current_cred();
	struct macho_group_request request = { .user_ns = old->user_ns };
	struct cred *new = NULL;
	unsigned int i;
	int error;

	if (size > DARWIN_NGROUPS_MAX)
		return -EINVAL;
	if (size && copy_from_user(ids, grouplist, sizeof(ids[0]) * size))
		return -EFAULT;

	/* In Darwin the first slot is the effective GID; an empty list uses 0. */
	request.effective = make_kgid(request.user_ns, ids[0]);
	if (!gid_valid(request.effective))
		return -EINVAL;
	request.groups = groups_alloc(size ? size - 1 : 0);
	if (!request.groups)
		return -ENOMEM;
	for (i = 1; i < size; i++) {
		request.groups->gid[i - 1] = make_kgid(request.user_ns, ids[i]);
		if (!gid_valid(request.groups->gid[i - 1])) {
			error = -EINVAL;
			goto out;
		}
	}
	groups_sort(request.groups);
	if (darwin_task_ro(current)->cred_assumed) {
		const struct cred *proc = darwin_get_task_cred(current);

		error = macho_prepare_groups(&request, proc, &new);
		put_cred(proc);
		if (!error && new)
			error = macho_cred_install_assumed(new);
		goto out;
	}
	error = macho_cred_begin();
	if (!error) {
		error = macho_prepare_groups(&request, current_cred(), &new);
		if (!error && new)
			error = macho_cred_commit(new);
		macho_cred_end();
	}

out:
	put_group_info(request.groups);
	return error;
}
