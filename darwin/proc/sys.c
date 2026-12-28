// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: kernel/sys.c. */
#include <linux/highuid.h>
#include <linux/fs.h>
#include <linux/kmod.h>
#include <linux/ksm.h>
#include <linux/perf_event.h>
#include <linux/macho_resource.h>
#include <linux/kernel.h>
#include <linux/workqueue.h>
#include <linux/capability.h>
#include <linux/macho_session.h>
#include <linux/device.h>
#include <linux/key.h>
#include <linux/times.h>
#include <linux/posix-timers.h>
#include <linux/security.h>
#include <linux/random.h>
#include <linux/suspend.h>
#include <linux/tty.h>
#include <linux/signal.h>
#include <linux/cn_proc.h>
#include <linux/task_io_accounting_ops.h>
#include <linux/seccomp.h>
#include <linux/cpu.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/fs_struct.h>
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/gfp.h>
#include <linux/syscore_ops.h>
#include <linux/version.h>
#include <linux/ctype.h>
#include <linux/syscall_user_dispatch.h>

#include <linux/compat.h>
#include <linux/syscalls.h>
#include <linux/kprobes.h>
#include <linux/user_namespace.h>
#include <linux/time_namespace.h>
#include <linux/binfmts.h>
#include <linux/futex.h>
#include <linux/rseq.h>

#include <linux/sched.h>
#include <linux/sched/autogroup.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/stat.h>
#include <linux/sched/mm.h>
#include <linux/sched/coredump.h>
#include <linux/sched/task.h>
#include <linux/sched/cputime.h>
#include <linux/rcupdate.h>
#include <linux/uidgid.h>
#include <linux/cred.h>
#include <linux/macho_cred.h>
#include <linux/macho_fs.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sched.h>

#include <linux/nospec.h>

#include <linux/kmsg_dump.h>
#include <linux/uio.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>

enum macho_id_change {
	MACHO_EFFECTIVE_ID,
	MACHO_SET_ID,
	MACHO_SET_REID,
};

struct macho_id_request {
	u32 real, effective;
	enum macho_id_change operation;
	bool group;
};

static bool macho_id_privileged(const struct cred *cred, int capability)
{
	if (!uid_eq(cred->euid, make_kuid(cred->user_ns, 0)))
		return false;
	if (security_capable(cred, cred->user_ns, capability, CAP_OPT_INSETID) == 0) {
		current->flags |= PF_SUPERPRIV;
		return true;
	}
	return false;
}

static bool macho_uid_allowed(const struct cred *old, uid_t uid, bool allow_effective)
{
	kuid_t id = make_kuid(old->user_ns, uid);

	return uid_eq(id, old->uid) || uid_eq(id, old->suid) ||
	       (allow_effective && uid_eq(id, old->euid));
}

static int macho_prepare_uid(const struct macho_id_request *request, struct cred **new)
{
	const struct cred *old = current_cred();
	uid_t real = (uid_t)-1, effective = request->effective, saved = (uid_t)-1;
	bool privileged = macho_id_privileged(old, CAP_SETUID);

	if (request->operation == MACHO_SET_REID) {
		uid_t old_saved = from_kuid(old->user_ns, old->suid);

		real = request->real;
		if (!privileged &&
		    ((real != (uid_t)-1 && !macho_uid_allowed(old, real, true)) ||
		     (effective != (uid_t)-1 && !macho_uid_allowed(old, effective, true))))
			return -EPERM;

		/* XNU retains the saved ID if either requested ID names it. */
		if (old_saved != real && old_saved != effective)
			saved = effective == (uid_t)-1 ?
				from_kuid(old->user_ns, old->euid) : effective;
	} else {
		if (request->operation == MACHO_SET_ID && effective == (uid_t)-1)
			return -EINVAL;
		if (!privileged && !macho_uid_allowed(old, effective, false))
			return -EPERM;
		if (privileged && request->operation == MACHO_SET_ID)
			real = saved = effective;
	}

	return prepare_setresuid(real, effective, saved, new);
}

/* Darwin's group vector includes egid at index zero. Swap an existing
 * supplementary occurrence into that slot and retain the old egid.
 */
static int macho_rotate_groups(struct cred *new, const struct cred *old)
{
	struct group_info *groups;
	int error;

	if (gid_eq(new->egid, old->egid))
		return 0;
	if (!groups_search(old->group_info, new->egid))
		return 0;
	groups = groups_alloc(old->group_info->ngroups);
	if (!groups)
		return -ENOMEM;
	memcpy(groups->gid, old->group_info->gid, groups->ngroups * sizeof(kgid_t));
	for (int i = 0; i < groups->ngroups; i++) {
		if (gid_eq(groups->gid[i], new->egid)) {
			groups->gid[i] = old->egid;
			break;
		}
	}
	groups_sort(groups);
	set_groups(new, groups);
	put_group_info(groups);
	error = security_task_fix_setgroups(new, old);
	return error;
}

static bool macho_gid_allowed(const struct cred *old, gid_t gid, bool allow_effective)
{
	kgid_t id = make_kgid(old->user_ns, gid);

	return gid_eq(id, old->gid) || gid_eq(id, old->sgid) ||
	       (allow_effective && gid_eq(id, old->egid));
}

static int macho_prepare_gid(const struct macho_id_request *request, struct cred **new)
{
	const struct cred *old = current_cred();
	gid_t real = (gid_t)-1, effective = request->effective, saved = (gid_t)-1;
	bool privileged = macho_id_privileged(old, CAP_SETGID);
	int error;

	if (request->operation == MACHO_SET_REID) {
		gid_t old_saved = from_kgid(old->user_ns, old->sgid);

		real = request->real;
		if (!privileged &&
		    ((real != (gid_t)-1 && !macho_gid_allowed(old, real, true)) ||
		     (effective != (gid_t)-1 && !macho_gid_allowed(old, effective, true))))
			return -EPERM;
		if (old_saved != real && old_saved != effective)
			saved = effective == (gid_t)-1 ?
				from_kgid(old->user_ns, old->egid) : effective;
	} else {
		if (request->operation == MACHO_SET_ID &&
		    !gid_valid(make_kgid(old->user_ns, effective)))
			return -EINVAL;
		if (!privileged && !macho_gid_allowed(old, effective, false))
			return -EPERM;
		if (privileged && request->operation == MACHO_SET_ID)
			real = saved = effective;
	}

	error = prepare_setresgid(real, effective, saved, new);
	if (error || !*new)
		return error;
	error = macho_rotate_groups(*new, old);
	if (error) {
		abort_creds(*new);
		*new = NULL;
	}
	return error;
}

static long macho_apply_id(const struct macho_id_request *request)
{
	struct cred *new = NULL;
	int error;

	error = macho_cred_begin();
	if (error)
		return error;
	if (request->group)
		error = macho_prepare_gid(request, &new);
	else
		error = macho_prepare_uid(request, &new);
	if (!error && new) {
		bool changed_user = new->ucounts != current_ucounts();

		error = macho_cred_commit(new);
		if (!error && changed_user)
			update_nproc_limit(current_cred());
	}
	macho_cred_end();
	return error;
}

long macho_set_effective_id(u32 id, bool group)
{
	struct macho_id_request request = { .effective = id, .group = group };

	return macho_apply_id(&request);
}

long macho_setuid(uid_t uid)
{
	struct macho_id_request request = { .effective = uid, .operation = MACHO_SET_ID };

	return macho_apply_id(&request);
}

long macho_setgid(gid_t gid)
{
	struct macho_id_request request = {
		.effective = gid,
		.operation = MACHO_SET_ID,
		.group = true,
	};

	return macho_apply_id(&request);
}

long macho_setreuid(uid_t ruid, uid_t euid)
{
	struct macho_id_request request = {
		.real = ruid,
		.effective = euid,
		.operation = MACHO_SET_REID,
	};

	return macho_apply_id(&request);
}

long macho_setregid(gid_t rgid, gid_t egid)
{
	struct macho_id_request request = {
		.real = rgid,
		.effective = egid,
		.operation = MACHO_SET_REID,
		.group = true,
	};

	return macho_apply_id(&request);
}

long macho_settid(uid_t uid, gid_t gid)
{
	const struct cred *proc, *old;
	struct group_info *empty = NULL;
	struct cred *new;
	kuid_t kuid;
	kgid_t kgid;
	int retval;

	if (current_cred() != current_real_cred())
		return -EBUSY;

	proc = macho_get_task_cred(current);
	if (!macho_id_privileged(proc, CAP_SETUID) ||
	    !macho_id_privileged(proc, CAP_SETGID)) {
		put_cred(proc);
		return -EPERM;
	}

	if (uid == DARWIN_KAUTH_UID_NONE) {
		if (!darwin_task_ro(current)->cred_assumed) {
			put_cred(proc);
			return -EPERM;
		}
		return macho_cred_revert_assumed(proc);
	}

	if (darwin_task_ro(current)->cred_assumed) {
		put_cred(proc);
		return -EPERM;
	}

	kuid = make_kuid(proc->user_ns, uid);
	kgid = make_kgid(proc->user_ns, gid);
	if (!uid_valid(kuid) || !gid_valid(kgid)) {
		put_cred(proc);
		return -EINVAL;
	}

	empty = groups_alloc(0);
	if (!empty) {
		put_cred(proc);
		return -ENOMEM;
	}

	new = prepare_creds();
	if (!new) {
		put_group_info(empty);
		put_cred(proc);
		return -ENOMEM;
	}
	old = current_cred();

	new->uid = new->euid = new->suid = new->fsuid = kuid;
	if (!uid_eq(kuid, old->uid)) {
		retval = set_user(new);
		if (retval < 0)
			goto error;
	}
	new->gid = new->egid = new->sgid = new->fsgid = kgid;
	set_groups(new, empty);
	put_group_info(empty);
	empty = NULL;

	retval = security_task_fix_setuid(new, old, LSM_SETID_RES);
	if (retval < 0)
		goto error;
	retval = security_task_fix_setgid(new, old, LSM_SETID_RES);
	if (retval < 0)
		goto error;
	retval = security_task_fix_setgroups(new, old);
	if (retval < 0)
		goto error;
	retval = set_cred_ucounts(new);
	if (retval < 0)
		goto error;

	put_cred(proc);
	return macho_cred_install_assumed(new);

error:
	if (empty)
		put_group_info(empty);
	abort_creds(new);
	put_cred(proc);
	return retval;
}

long macho_gettid(uid_t __user *uidp, gid_t __user *gidp)
{
	const struct cred *cred;

	if (!darwin_task_ro(current)->cred_assumed)
		return -ESRCH;
	cred = current_cred();
	if (put_user(from_kuid_munged(cred->user_ns, cred->uid), uidp) ||
	    put_user(from_kgid_munged(cred->user_ns, cred->gid), gidp))
		return -EFAULT;
	return 0;
}

long macho_settid_with_pid(pid_t pid, int assume)
{
	uid_t uid = DARWIN_KAUTH_UID_NONE;
	gid_t gid = DARWIN_KAUTH_GID_NONE;

	if (assume) {
		struct user_namespace *ns = current_user_ns();
		const struct cred *target_cred;
		struct task_struct *target;

		if (pid <= 0)
			return -ESRCH;
		scoped_guard(rcu) {
			target = find_task_by_vpid(pid);
			if (!target)
				return -ESRCH;
			target_cred = macho_task_cred_rcu(target);
			uid = from_kuid_munged(ns, target_cred->euid);
			gid = from_kgid_munged(ns, target_cred->egid);
		}
	}
	return macho_settid(uid, gid);
}

#define DARWIN_IOPOL_CMD_GET			1
#define DARWIN_IOPOL_CMD_SET			2
#define DARWIN_IOPOL_SCOPE_PROCESS		0
#define DARWIN_IOPOL_SCOPE_THREAD		1
#define DARWIN_IOPOL_SCOPE_DARWIN_BG		2
#define DARWIN_IOPOL_TYPE_DISK			0
#define DARWIN_IOPOL_VFS_HFS_CASE_SENSITIVITY	1
#define DARWIN_IOPOL_VFS_ATIME_UPDATES		2
#define DARWIN_IOPOL_VFS_MATERIALIZE_DATALESS	3
#define DARWIN_IOPOL_VFS_STATFS_NO_DATA_VOLUME	4
#define DARWIN_IOPOL_VFS_TRIGGER_RESOLVE	5
#define DARWIN_IOPOL_VFS_IGNORE_CONTENT_PROT	6
#define DARWIN_IOPOL_VFS_IGNORE_PERMISSIONS	7
#define DARWIN_IOPOL_VFS_SKIP_MTIME_UPDATE	8
#define DARWIN_IOPOL_VFS_ALLOW_LOW_SPACE_WRITES	9
#define DARWIN_IOPOL_VFS_DISALLOW_RW_EVTONLY	10
#define DARWIN_IOPOL_VFS_ALTLINK		11
#define DARWIN_IOPOL_VFS_NOCACHE_WRITE_BLKSIZE	12
#define DARWIN_IOPOL_VFS_SUPPORT_LONG_PATHS	13
#define DARWIN_IOPOL_VFS_ENTITLED_RESERVE	14

#define DARWIN_IOPOL_DEFAULT			0
#define DARWIN_IOPOL_IMPORTANT			1
#define DARWIN_IOPOL_PASSIVE			2
#define DARWIN_IOPOL_THROTTLE			3
#define DARWIN_IOPOL_UTILITY			4
#define DARWIN_IOPOL_STANDARD			5

#define DARWIN_DATALESS_CURRENT			BIT(0)
#define DARWIN_DATALESS_ORIGINAL		BIT(1)

#define DARWIN_PRIO_THREAD			3
#define DARWIN_PRIO_PROCESS			4
#define DARWIN_PRIO_GPU				5
#define DARWIN_PRIO_ROLE			6
#define DARWIN_PRIO_GAME_MODE			7
#define DARWIN_PRIO_CARPLAY_MODE		8
#define DARWIN_PRIO_RUNAWAY_MITIGATION		9
#define DARWIN_PRIO_BG				0x1000
#define DARWIN_PRIO_NONUI			0x1001

bool macho_dataless_policy_valid(u32 policy)
{
	return !(policy & ~7U) && (policy & 3U) != 3;
}

static void macho_dataless_set_locked(struct darwin_proc *dp, u32 policy,
				      bool original)
{
	u8 state = dp->dataless_policy;

	/* DEFAULT and OFF both disable process materialization. */
	state &= ~DARWIN_DATALESS_CURRENT;
	if ((policy & 3U) == 2)
		state |= DARWIN_DATALESS_CURRENT;
	if (original) {
		state &= ~DARWIN_DATALESS_ORIGINAL;
		if (state & DARWIN_DATALESS_CURRENT)
			state |= DARWIN_DATALESS_ORIGINAL;
	}
	WRITE_ONCE(dp->dataless_policy, state);
}

void macho_dataless_exec(bool spawned, u32 policy)
{
	struct darwin_proc *dp;

	/* Spawn without a nonzero override preserves both inherited policies. */
	if (spawned && !policy)
		return;
	dp = policy ? darwin_proc_ensure(current->signal) :
		      darwin_proc(current->signal);
	if (!dp)
		return;
	guard(spinlock_irq)(&current->sighand->siglock);
	if (!spawned)
		policy = dp->dataless_policy & DARWIN_DATALESS_CURRENT ? 2 : 1;
	macho_dataless_set_locked(dp, policy, true);
}

#define MACHO_THREAD_VFS_ATIME_UPDATES		BIT(0)
#define MACHO_THREAD_VFS_IGNORE_PERMISSIONS	BIT(1)
#define MACHO_THREAD_VFS_SKIP_MTIME_ON		BIT(2)
#define MACHO_THREAD_VFS_SKIP_MTIME_IGNORE	BIT(3)
#define MACHO_THREAD_VFS_SUPPORT_LONG_PATHS	BIT(4)
#define MACHO_THREAD_VFS_ENTITLED_RESERVE	BIT(5)

static int macho_vfs_iopol_set_bit(u16 bit, bool set)
{
	struct darwin_proc *dp = darwin_proc_ensure(current->signal);

	if (!dp)
		return -ENOMEM;
	guard(spinlock_irq)(&current->sighand->siglock);
	if (set)
		dp->vfs_iopol |= bit;
	else
		dp->vfs_iopol &= ~bit;
	return 0;
}

static int macho_thread_vfs_iopol_set_bit(u8 bit, bool set)
{
	struct darwin_task *dt = darwin_task_ensure(current);
	u8 cur;

	if (!dt)
		return -ENOMEM;
	cur = READ_ONCE(dt->thread_vfs_iopol);
	WRITE_ONCE(dt->thread_vfs_iopol, set ? (cur | bit) : (cur & ~bit));
	return 0;
}

bool macho_vfs_ignore_node_permissions(void)
{
	return (READ_ONCE(darwin_task_ro(current)->thread_vfs_iopol) &
		MACHO_THREAD_VFS_IGNORE_PERMISSIONS) ||
	       (READ_ONCE(darwin_proc_ro(current->signal)->vfs_iopol) &
		BIT(DARWIN_IOPOL_VFS_IGNORE_PERMISSIONS));
}

bool macho_vfs_skip_mtime_update(void)
{
	u8 thr = READ_ONCE(darwin_task_ro(current)->thread_vfs_iopol);

	if (thr & (MACHO_THREAD_VFS_SKIP_MTIME_ON |
		   MACHO_THREAD_VFS_SKIP_MTIME_IGNORE))
		return !!(thr & MACHO_THREAD_VFS_SKIP_MTIME_ON);
	return !!(READ_ONCE(darwin_proc_ro(current->signal)->vfs_iopol) &
		  BIT(DARWIN_IOPOL_VFS_SKIP_MTIME_UPDATE));
}

bool macho_vfs_disallow_rw_evtonly(void)
{
	return !!(READ_ONCE(darwin_proc_ro(current->signal)->vfs_iopol) &
		  BIT(DARWIN_IOPOL_VFS_DISALLOW_RW_EVTONLY));
}

long macho_iopolicysys(int cmd, void __user *arg)
{
	struct {
		s32 scope;
		s32 type;
		s32 policy;
	} param;
	struct darwin_proc *dp = NULL;
	struct darwin_task *dt = NULL;
	const struct darwin_proc *dp_ro = darwin_proc_ro(current->signal);
	const struct darwin_task *dt_ro = darwin_task_ro(current);
	const struct darwin_mm *dmm_ro = darwin_mm_ro(current->mm);
	long ret = 0;

	if (copy_from_user(&param, arg, sizeof(param)))
		return -EFAULT;
	if (cmd != DARWIN_IOPOL_CMD_GET && cmd != DARWIN_IOPOL_CMD_SET)
		return -EINVAL;
	if (cmd == DARWIN_IOPOL_CMD_SET) {
		if (param.scope == DARWIN_IOPOL_SCOPE_THREAD) {
			dt = darwin_task_ensure(current);
			if (!dt)
				return -ENOMEM;
			dt_ro = dt;
		} else {
			dp = darwin_proc_ensure(current->signal);
			if (!dp)
				return -ENOMEM;
			dp_ro = dp;
		}
	}

	switch (param.type) {
	case DARWIN_IOPOL_TYPE_DISK:
		switch (param.scope) {
		case DARWIN_IOPOL_SCOPE_PROCESS:
			if (cmd == DARWIN_IOPOL_CMD_GET) {
				param.policy = READ_ONCE(dp_ro->disk_iopol) ?:
					       DARWIN_IOPOL_IMPORTANT;
			} else if (param.policy < DARWIN_IOPOL_DEFAULT ||
				   param.policy > DARWIN_IOPOL_STANDARD) {
				return -EINVAL;
			} else {
				u8 pol = param.policy == DARWIN_IOPOL_DEFAULT ?
					 DARWIN_IOPOL_IMPORTANT : param.policy;

				WRITE_ONCE(dp->disk_iopol, pol);
			}
			break;
		case DARWIN_IOPOL_SCOPE_THREAD:
			if (cmd == DARWIN_IOPOL_CMD_GET) {
				param.policy = READ_ONCE(dt_ro->thread_disk_iopol);
			} else if (param.policy < DARWIN_IOPOL_DEFAULT ||
				   param.policy > DARWIN_IOPOL_STANDARD) {
				return -EINVAL;
			} else {
				if (param.policy != DARWIN_IOPOL_DEFAULT &&
				    param.policy != DARWIN_IOPOL_PASSIVE)
					ret = macho_sched_strip_current_qos();
				WRITE_ONCE(dt->thread_disk_iopol, param.policy);
			}
			break;
		case DARWIN_IOPOL_SCOPE_DARWIN_BG:
			if (cmd == DARWIN_IOPOL_CMD_GET) {
				param.policy = READ_ONCE(dp_ro->disk_bg_iopol) ?:
					       DARWIN_IOPOL_UTILITY;
			} else if (param.policy == DARWIN_IOPOL_DEFAULT ||
				   param.policy == DARWIN_IOPOL_UTILITY ||
				   param.policy == DARWIN_IOPOL_THROTTLE) {
				u8 pol = param.policy == DARWIN_IOPOL_DEFAULT ?
					 DARWIN_IOPOL_UTILITY : param.policy;

				WRITE_ONCE(dp->disk_bg_iopol, pol);
			} else {
				return -EINVAL;
			}
			break;
		default:
			return -EINVAL;
		}
		break;

	case DARWIN_IOPOL_VFS_MATERIALIZE_DATALESS:
		if (param.scope == DARWIN_IOPOL_SCOPE_PROCESS) {
			if (cmd == DARWIN_IOPOL_CMD_GET) {
				param.policy = READ_ONCE(dp_ro->dataless_policy) &
					       DARWIN_DATALESS_CURRENT ? 2 : 1;
			} else {
				if (!macho_dataless_policy_valid(param.policy))
					return -EINVAL;
				/* Release XNU reserves ORIG for the internal exec operation. */
				guard(spinlock_irq)(&current->sighand->siglock);
				macho_dataless_set_locked(dp, param.policy & ~4U, false);
			}
		} else if (param.scope == DARWIN_IOPOL_SCOPE_THREAD) {
			if (cmd == DARWIN_IOPOL_CMD_GET) {
				param.policy = READ_ONCE(dt_ro->thread_dataless_iopol);
			} else if ((param.policy & 3U) == 3 || (param.policy & ~7U)) {
				return -EINVAL;
			} else {
				WRITE_ONCE(dt->thread_dataless_iopol,
					   param.policy & 3U);
			}
		} else {
			return -EINVAL;
		}
		break;

	case DARWIN_IOPOL_VFS_ALLOW_LOW_SPACE_WRITES:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = READ_ONCE(dp_ro->allow_low_space_writes);
		} else {
			if (!dmm_ro->low_space_write_access)
				return -EPERM;
			if (param.policy == 0 || param.policy == 1)
				WRITE_ONCE(dp->allow_low_space_writes,
					   param.policy);
		}
		break;

	case DARWIN_IOPOL_VFS_ALTLINK:
	case DARWIN_IOPOL_VFS_NOCACHE_WRITE_BLKSIZE: {
		u16 bit = BIT(param.type);

		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = !!(READ_ONCE(dp_ro->vfs_iopol) & bit);
		} else if (param.policy == 1) {
			/* Sticky once enabled, matching XNU kern_resource.c. */
			ret = macho_vfs_iopol_set_bit(bit, true);
		} else {
			return -EINVAL;
		}
		break;
	}

	case DARWIN_IOPOL_VFS_ATIME_UPDATES:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS &&
		    param.scope != DARWIN_IOPOL_SCOPE_THREAD)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = param.scope == DARWIN_IOPOL_SCOPE_THREAD ?
				!!(READ_ONCE(dt_ro->thread_vfs_iopol) & BIT(0)) :
				!!(READ_ONCE(dp_ro->vfs_iopol) & BIT(2));
		} else if (param.policy == 0 || param.policy == 1) {
			if (param.scope == DARWIN_IOPOL_SCOPE_THREAD) {
				u8 cur = READ_ONCE(dt->thread_vfs_iopol);

				WRITE_ONCE(dt->thread_vfs_iopol,
					   param.policy ? (cur | BIT(0)) : (cur & ~BIT(0)));
			} else {
				ret = macho_vfs_iopol_set_bit(BIT(2), param.policy == 1);
			}
		} else {
			return -EINVAL;
		}
		break;

	case DARWIN_IOPOL_VFS_TRIGGER_RESOLVE:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET)
			param.policy = !!(READ_ONCE(dp_ro->vfs_iopol) & BIT(5));
		else if (param.policy == 0 || param.policy == 1)
			ret = macho_vfs_iopol_set_bit(BIT(5), param.policy == 1);
		else
			return -EINVAL;
		break;

	case DARWIN_IOPOL_VFS_HFS_CASE_SENSITIVITY:
	case DARWIN_IOPOL_VFS_STATFS_NO_DATA_VOLUME:
	case DARWIN_IOPOL_VFS_IGNORE_CONTENT_PROT:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = !!(READ_ONCE(dp_ro->vfs_iopol) &
					  BIT(param.type));
		} else if (param.policy != 0 && param.policy != 1) {
			return -EINVAL;
		} else if (!uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
			return -EPERM;
		} else {
			ret = macho_vfs_iopol_set_bit(BIT(param.type), param.policy == 1);
		}
		break;

	case DARWIN_IOPOL_VFS_IGNORE_PERMISSIONS:
	case DARWIN_IOPOL_VFS_SUPPORT_LONG_PATHS:
	case DARWIN_IOPOL_VFS_ENTITLED_RESERVE: {
		u8 ent, tbit;

		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS &&
		    param.scope != DARWIN_IOPOL_SCOPE_THREAD)
			return -EINVAL;
		if (param.type == DARWIN_IOPOL_VFS_IGNORE_PERMISSIONS) {
			ent = MACHO_VFS_ENT_IGNORE_PERMISSIONS;
			tbit = MACHO_THREAD_VFS_IGNORE_PERMISSIONS;
		} else if (param.type == DARWIN_IOPOL_VFS_SUPPORT_LONG_PATHS) {
			ent = MACHO_VFS_ENT_SUPPORT_LONG_PATHS;
			tbit = MACHO_THREAD_VFS_SUPPORT_LONG_PATHS;
		} else {
			ent = MACHO_VFS_ENT_ENTITLED_RESERVE;
			tbit = MACHO_THREAD_VFS_ENTITLED_RESERVE;
		}
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			if (param.scope == DARWIN_IOPOL_SCOPE_THREAD)
				param.policy = !!(READ_ONCE(dt_ro->thread_vfs_iopol) & tbit);
			else if (param.type == DARWIN_IOPOL_VFS_ENTITLED_RESERVE)
				param.policy = READ_ONCE(dp_ro->entitled_reserve_access);
			else
				param.policy = !!(READ_ONCE(dp_ro->vfs_iopol) &
						  BIT(param.type));
		} else if (param.policy != 0 && param.policy != 1) {
			return -EINVAL;
		} else if (!(dmm_ro->vfs_iopol_access & ent)) {
			return -EPERM;
		} else if (param.scope == DARWIN_IOPOL_SCOPE_THREAD) {
			ret = macho_thread_vfs_iopol_set_bit(tbit, param.policy == 1);
		} else if (param.type == DARWIN_IOPOL_VFS_ENTITLED_RESERVE) {
			WRITE_ONCE(dp->entitled_reserve_access, param.policy == 1);
		} else {
			ret = macho_vfs_iopol_set_bit(BIT(param.type), param.policy == 1);
		}
		break;
	}

	case DARWIN_IOPOL_VFS_SKIP_MTIME_UPDATE:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS &&
		    param.scope != DARWIN_IOPOL_SCOPE_THREAD)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = param.scope == DARWIN_IOPOL_SCOPE_THREAD ?
				!!(READ_ONCE(dt_ro->thread_vfs_iopol) &
				   MACHO_THREAD_VFS_SKIP_MTIME_ON) :
				!!(READ_ONCE(dp_ro->vfs_iopol) &
				   BIT(DARWIN_IOPOL_VFS_SKIP_MTIME_UPDATE));
		} else if (param.policy < 0 || param.policy > 2) {
			return -EINVAL;
		} else if (!(dmm_ro->vfs_iopol_access &
			     MACHO_VFS_ENT_SKIP_MTIME_UPDATE)) {
			return -EPERM;
		} else if (param.scope == DARWIN_IOPOL_SCOPE_PROCESS) {
			if (param.policy == 2)
				return -EINVAL;
			ret = macho_vfs_iopol_set_bit(BIT(DARWIN_IOPOL_VFS_SKIP_MTIME_UPDATE),
						      param.policy == 1);
		} else {
			u8 cur = READ_ONCE(dt->thread_vfs_iopol) &
				 ~(MACHO_THREAD_VFS_SKIP_MTIME_ON |
				   MACHO_THREAD_VFS_SKIP_MTIME_IGNORE);

			if (param.policy == 1)
				cur |= MACHO_THREAD_VFS_SKIP_MTIME_ON;
			else if (param.policy == 2)
				cur |= MACHO_THREAD_VFS_SKIP_MTIME_IGNORE;
			WRITE_ONCE(dt->thread_vfs_iopol, cur);
		}
		break;

	case DARWIN_IOPOL_VFS_DISALLOW_RW_EVTONLY:
		if (param.scope != DARWIN_IOPOL_SCOPE_PROCESS)
			return -EINVAL;
		if (cmd == DARWIN_IOPOL_CMD_GET) {
			param.policy = !!(READ_ONCE(dp_ro->vfs_iopol) &
					  BIT(DARWIN_IOPOL_VFS_DISALLOW_RW_EVTONLY));
		} else if (!(dmm_ro->vfs_iopol_access &
			     MACHO_VFS_ENT_DISALLOW_RW_EVTONLY)) {
			return -EPERM;
		} else if (param.policy != 1) {
			return -EINVAL;
		} else {
			/* Sticky once enabled, matching XNU kern_resource.c. */
			ret = macho_vfs_iopol_set_bit(BIT(DARWIN_IOPOL_VFS_DISALLOW_RW_EVTONLY),
						      true);
		}
		break;

	default:
		return -EINVAL;
	}

	if (cmd == DARWIN_IOPOL_CMD_GET && copy_to_user(arg, &param, sizeof(param)))
		return -EFAULT;
	return ret;
}

static bool macho_prio_same_or_root(const struct task_struct *target)
{
	const struct cred *caller = current_cred(), *tcred = macho_task_cred_rcu(target);
	kuid_t root = make_kuid(caller->user_ns, 0);

	if (caller->user_ns == tcred->user_ns &&
	    (uid_eq(caller->euid, root) || ns_capable(tcred->user_ns, CAP_SYS_NICE)))
		return true;
	return !uid_eq(caller->uid, root) &&
	       (uid_eq(caller->euid, tcred->euid) || uid_eq(caller->uid, tcred->euid));
}

static int macho_darwin_role_to_task_role(int darwin_role, u8 *task_role)
{
	static const u8 map[] = {
		[0] = 0, /* PRIO_DARWIN_ROLE_DEFAULT -> TASK_UNSPECIFIED */
		[1] = 1, /* PRIO_DARWIN_ROLE_UI_FOCAL -> TASK_FOREGROUND_APPLICATION */
		[2] = 7, /* PRIO_DARWIN_ROLE_UI -> TASK_DEFAULT_APPLICATION */
		[3] = 6, /* PRIO_DARWIN_ROLE_NON_UI -> TASK_NONUI_APPLICATION */
		[4] = 2, /* PRIO_DARWIN_ROLE_UI_NON_FOCAL -> TASK_BACKGROUND_APPLICATION */
		[5] = 5, /* PRIO_DARWIN_ROLE_TAL_LAUNCH -> TASK_THROTTLE_APPLICATION */
		[6] = 8, /* PRIO_DARWIN_ROLE_DARWIN_BG -> TASK_DARWINBG_APPLICATION */
		[7] = 9, /* PRIO_DARWIN_ROLE_USER_INIT -> TASK_USER_INIT_APPLICATION */
	};

	if ((unsigned int)darwin_role >= ARRAY_SIZE(map))
		return -EINVAL;
	*task_role = map[darwin_role];
	return 0;
}

static int macho_task_role_to_darwin_role(u8 task_role)
{
	switch (task_role) {
	case 1: return 1;
	case 2: return 4;
	case 5: return 5;
	case 6: return 3;
	case 7: return 2;
	case 8: return 6;
	case 9: return 7;
	default: return 0;
	}
}

int macho_getpriority(int which, u32 who, int *value)
{
	struct task_struct *g, *p;
	const struct cred *cred = current_cred();
	int low = MAX_NICE + 1;
	int err = 0;

	if (who > INT_MAX || which < PRIO_PROCESS ||
	    which > DARWIN_PRIO_RUNAWAY_MITIGATION)
		return -EINVAL;

	if (which == DARWIN_PRIO_THREAD) {
		if (who)
			return -EINVAL;
		*value = READ_ONCE(darwin_task_ro(current)->darwin_bg_thread) ? 1 : 0;
		return 0;
	}

	rcu_read_lock();
	switch (which) {
	case PRIO_PROCESS:
		p = who ? find_task_by_vpid(who) : current;
		if (p)
			low = task_nice(p->group_leader);
		break;
	case PRIO_PGRP: {
		struct pid *pgrp = who ? find_vpid(who) : task_pgrp(current);

		read_lock(&tasklist_lock);
		do_each_pid_thread(pgrp, PIDTYPE_PGID, p) {
			int nice = task_nice(p);

			if (nice < low)
				low = nice;
		} while_each_pid_thread(pgrp, PIDTYPE_PGID, p);
		read_unlock(&tasklist_lock);
		break;
	}
	case PRIO_USER: {
		kuid_t uid = who ? make_kuid(cred->user_ns, who) : cred->euid;

		for_each_process_thread(g, p) {
			if (uid_eq(macho_task_cred_rcu(p)->euid, uid) && task_pid_vnr(p)) {
				int nice = task_nice(p);

				if (nice < low)
					low = nice;
			}
		}
		break;
	}
	case DARWIN_PRIO_PROCESS:
		p = who ? find_task_by_vpid(who) : current;
		if (!p)
			break;
		if (!macho_prio_same_or_root(p)) {
			err = -EPERM;
			break;
		}
		low = READ_ONCE(darwin_proc_rcu_ro(p->signal)->task_bg) != MACHO_BG_NONE ? 1 : 0;
		break;
	case DARWIN_PRIO_ROLE:
		p = who ? find_task_by_vpid(who) : current;
		if (!p)
			break;
		if (!macho_prio_same_or_root(p)) {
			err = -EPERM;
			break;
		}
		task_lock(p->group_leader);
		low = macho_task_role_to_darwin_role(
			READ_ONCE(darwin_mm_ro(p->group_leader->mm)->task_role));
		task_unlock(p->group_leader);
		break;
	case DARWIN_PRIO_GPU:
	case DARWIN_PRIO_GAME_MODE:
	case DARWIN_PRIO_CARPLAY_MODE:
	case DARWIN_PRIO_RUNAWAY_MITIGATION:
		p = who ? find_task_by_vpid(who) : current;
		if (!p)
			break;
		if (!uid_eq(cred->euid, GLOBAL_ROOT_UID)) {
			err = -EPERM;
			break;
		}
		low = 0;
		break;
	default:
		err = -EINVAL;
		break;
	}
	rcu_read_unlock();

	if (err)
		return err;
	if (low == MAX_NICE + 1)
		return -ESRCH;
	*value = low;
	return 0;
}

static int macho_set_one_prio(struct task_struct *p, int niceval, int error)
{
	int sb = macho_sandbox_check_target(MACHO_SB_OP_SYSTEM_SCHED,
					    same_thread_group(p, current));

	if (sb)
		return sb;
	return set_one_prio(p, niceval, error);
}

long macho_setpriority(int which, u32 who, int prio)
{
	struct task_struct *g, *p, *target = NULL;
	const struct cred *cred = current_cred();
	int niceval, error = -ESRCH;

	if (who > INT_MAX || which < PRIO_PROCESS ||
	    which > DARWIN_PRIO_RUNAWAY_MITIGATION)
		return -EINVAL;

	if (which <= PRIO_USER) {
		niceval = clamp(prio, MIN_NICE, MAX_NICE);
		rcu_read_lock();
		switch (which) {
		case PRIO_PROCESS:
			p = who ? find_task_by_vpid(who) : current;
			if (p) {
				struct task_struct *t;

				for_each_thread(p->group_leader, t)
					error = macho_set_one_prio(t, niceval, error);
			}
			break;
		case PRIO_PGRP: {
			struct pid *pgrp = who ? find_vpid(who) : task_pgrp(current);

			read_lock(&tasklist_lock);
			do_each_pid_thread(pgrp, PIDTYPE_PGID, p) {
				error = macho_set_one_prio(p, niceval, error);
			} while_each_pid_thread(pgrp, PIDTYPE_PGID, p);
			read_unlock(&tasklist_lock);
			break;
		}
		case PRIO_USER: {
			kuid_t uid = who ? make_kuid(cred->user_ns, who) : cred->euid;

			for_each_process_thread(g, p) {
				if (uid_eq(macho_task_cred_rcu(p)->euid, uid) &&
				    task_pid_vnr(p))
					error = macho_set_one_prio(p, niceval, error);
			}
			break;
		}
		}
		rcu_read_unlock();
		return error;
	}

	if (which == DARWIN_PRIO_THREAD) {
		if (who)
			return -EINVAL;
		return macho_sched_set_darwin_bg_thread(prio == DARWIN_PRIO_BG);
	}

	if (which == DARWIN_PRIO_GPU && !who)
		return -EINVAL;

	rcu_read_lock();
	p = who ? find_task_by_vpid(who) : current;
	if (p) {
		target = p->group_leader;
		get_task_struct(target);
	}
	rcu_read_unlock();
	if (!target)
		return -ESRCH;

	switch (which) {
	case DARWIN_PRIO_PROCESS:
		rcu_read_lock();
		error = macho_prio_same_or_root(target) ? 0 : -EPERM;
		rcu_read_unlock();
		if (!error && prio != DARWIN_PRIO_NONUI)
			macho_sched_set_darwin_bg_proc(target, prio == DARWIN_PRIO_BG);
		break;
	case DARWIN_PRIO_ROLE: {
		u8 role = 0;

		rcu_read_lock();
		error = macho_prio_same_or_root(target) ? 0 : -EPERM;
		rcu_read_unlock();
		if (error)
			break;
		error = macho_darwin_role_to_task_role(prio, &role);
		if (error)
			break;
		task_lock(target);
		{
			struct darwin_mm *tdmm = darwin_mm(target->mm);

			if (!tdmm ||
			    (READ_ONCE(tdmm->process_type) != MACHO_SPAWN_APP_DEFAULT &&
			     READ_ONCE(tdmm->process_type) != MACHO_SPAWN_APP_NONUI))
				error = -ENOTSUPP;
			else
				WRITE_ONCE(tdmm->task_role, role);
		}
		task_unlock(target);
		break;
	}
	default:
		/* GPU, game, CarPlay and runaway mitigation require private entitlements. */
		error = -EPERM;
		break;
	}

	put_task_struct(target);
	return error;
}

long macho_proc_rlimit_control(pid_t nr, unsigned int flavor)
{
	const struct cred *caller = current_cred(), *target_cred;
	struct task_struct *target;
	struct pid *pid;
	kuid_t root = make_kuid(caller->user_ns, 0);
	long result = -EINVAL;

	if (nr == -1) {
		target = current;
		get_task_struct(target);
	} else {
		pid = find_get_pid(nr);
		target = get_pid_task(pid, PIDTYPE_TGID);
		put_pid(pid);
		if (!target)
			return -ESRCH;
	}
	target_cred = macho_get_task_cred(target);
	if (!uid_eq(caller->euid, target_cred->euid) &&
	    !uid_eq(caller->uid, target_cred->euid) &&
	    !(caller->user_ns == target_cred->user_ns &&
	      (uid_eq(caller->euid, root) || uid_eq(caller->uid, root))) &&
	    !ns_capable(target_cred->user_ns, CAP_SYS_RESOURCE)) {
		result = -EACCES;
	} else if (flavor == 1) {
		/* Current Darwin retires RLIMIT_WAKEUPS_MONITOR. Its argument
		 * is ignored, including for the old parameter-query operation.
		 */
		result = 0;
	}
	put_cred(target_cred);
	put_task_struct(target);
	return result;
}

long macho_getrlimit(unsigned int resource, void __user *rlim)
{
	struct rlimit value;
	u64 limits[2];
	int ret;

	ret = do_prlimit(current, resource, NULL, &value);
	if (ret)
		return ret;

	/* Darwin represents infinity as the largest signed 64-bit value. */
	limits[0] = min_t(u64, value.rlim_cur, S64_MAX);
	limits[1] = min_t(u64, value.rlim_max, S64_MAX);
	return copy_to_user(rlim, limits, sizeof(limits)) ? -EFAULT : 0;
}

#define DARWIN_RLIMIT_POSIX_FLAG	0x1000U
#define DARWIN_OPEN_MAX			10240ULL

long macho_setrlimit(unsigned int darwin_which, unsigned int resource,
		     const void __user *rlim)
{
	struct rlimit value, current_lim;
	u64 limits[2];
	int ret;

	if (copy_from_user(limits, rlim, sizeof(limits)))
		return -EFAULT;
	if (limits[0] > S64_MAX || limits[1] > S64_MAX || limits[0] > limits[1])
		return -EINVAL;

	if (resource == RLIMIT_NOFILE) {
		ret = do_prlimit(current, RLIMIT_NOFILE, NULL, &current_lim);
		if (ret)
			return ret;
		if (limits[1] == S64_MAX) {
			value.rlim_max = capable(CAP_SYS_RESOURCE) ?
					 READ_ONCE(sysctl_nr_open) :
					 current_lim.rlim_max;
		} else {
			value.rlim_max = limits[1];
		}
		if (limits[0] == S64_MAX) {
			value.rlim_cur = (darwin_which & DARWIN_RLIMIT_POSIX_FLAG) ?
					 value.rlim_max :
					 min_t(u64, DARWIN_OPEN_MAX, value.rlim_max);
		} else {
			value.rlim_cur = min_t(u64, limits[0], value.rlim_max);
		}
		return do_prlimit(current, RLIMIT_NOFILE, &value, NULL);
	}

	value.rlim_cur = limits[0] == S64_MAX ? RLIM64_INFINITY : limits[0];
	value.rlim_max = limits[1] == S64_MAX ? RLIM64_INFINITY : limits[1];
	return do_prlimit(current, resource, &value, NULL);
}

long macho_setrlimit_nofile(const void __user *rlim)
{
	return macho_setrlimit(8 | DARWIN_RLIMIT_POSIX_FLAG, RLIMIT_NOFILE, rlim);
}

long macho_getdtablesize(void)
{
	struct rlimit value;
	int ret = do_prlimit(current, RLIMIT_NOFILE, NULL, &value);

	if (ret)
		return ret;
	return (long)min_t(u64, value.rlim_cur, S32_MAX);
}

struct macho_sigaltstack_wire {
	u64 ss_sp;
	u64 ss_size;
	s32 ss_flags;
	u32 pad;
};

static_assert(sizeof(struct macho_sigaltstack_wire) == 24);

#define DARWIN_SS_ONSTACK	0x0001
#define DARWIN_SS_DISABLE	0x0004

long macho_sigaltstack(const void __user *uss, void __user *uoss)
{
	struct macho_sigaltstack_wire old_ss = {}, new_ss;
	unsigned long sp = KSTK_ESP(current);
	bool onstack = on_sig_stack(sp);

	old_ss.ss_sp = current->sas_ss_sp;
	old_ss.ss_size = current->sas_ss_size;
	if (onstack)
		old_ss.ss_flags |= DARWIN_SS_ONSTACK;
	if (!current->sas_ss_size || (current->sas_ss_flags & SS_DISABLE))
		old_ss.ss_flags |= DARWIN_SS_DISABLE;

	if (uss) {
		if (copy_from_user(&new_ss, uss, sizeof(new_ss)))
			return -EFAULT;
		if (new_ss.ss_flags & ~DARWIN_SS_DISABLE)
			return -EINVAL;
		if (onstack)
			return -EPERM;
		if (new_ss.ss_flags & DARWIN_SS_DISABLE) {
			current->sas_ss_sp = 0;
			current->sas_ss_size = 0;
			current->sas_ss_flags = SS_DISABLE;
		} else {
			if (new_ss.ss_size < MINSIGSTKSZ)
				return -ENOMEM;
			current->sas_ss_sp = new_ss.ss_sp;
			current->sas_ss_size = new_ss.ss_size;
			current->sas_ss_flags = 0;
		}
	}

	if (uoss && copy_to_user(uoss, &old_ss, sizeof(old_ss)))
		return -EFAULT;
	return 0;
}

ssize_t macho_preadv(unsigned long fd, const struct iovec __user *vec,
		     unsigned long vlen, loff_t pos)
{
	struct iovec iovstack[UIO_FASTIOV];
	struct iovec *iov = iovstack;
	struct iov_iter iter;
	ssize_t ret;

	if ((s32)vlen <= 0 || (s32)vlen > UIO_MAXIOV || pos < 0)
		return -EINVAL;
	ret = macho_check_readv((unsigned int)fd, vec, (s32)vlen);
	if (ret)
		return ret;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (!(fd_file(f)->f_mode & FMODE_READ) ||
	    (fd_file(f)->f_mode & FMODE_MACHO_EVTONLY))
		return -EBADF;
	if (!(fd_file(f)->f_mode & FMODE_PREAD))
		return -ESPIPE;

	ret = import_iovec(ITER_DEST, vec, (u32)vlen, ARRAY_SIZE(iovstack),
			   &iov, &iter);
	if (ret < 0)
		return ret;
	ret = rw_verify_area(READ, fd_file(f), &pos, iov_iter_count(&iter));
	if (!ret)
		ret = vfs_iter_read(fd_file(f), &iter, &pos, 0);
	kfree(iov);
	return ret;
}

ssize_t macho_pwritev(unsigned long fd, const struct iovec __user *vec,
		      unsigned long vlen, loff_t pos)
{
	struct iovec iovstack[UIO_FASTIOV];
	struct iovec *iov = iovstack;
	struct iov_iter iter;
	ssize_t ret;

	if ((s32)vlen <= 0 || (s32)vlen > UIO_MAXIOV || pos < 0)
		return -EINVAL;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	if (!(fd_file(f)->f_mode & FMODE_WRITE) ||
	    (fd_file(f)->f_mode & FMODE_MACHO_EVTONLY))
		return -EBADF;
	if (!(fd_file(f)->f_mode & FMODE_PWRITE))
		return -ESPIPE;

	ret = import_iovec(ITER_SOURCE, vec, (u32)vlen, ARRAY_SIZE(iovstack),
			   &iov, &iter);
	if (ret < 0)
		return ret;
	ret = rw_verify_area(WRITE, fd_file(f), &pos, iov_iter_count(&iter));
	if (!ret) {
		file_start_write(fd_file(f));
		ret = vfs_iter_write(fd_file(f), &iter, &pos, 0);
		file_end_write(fd_file(f));
		if (ret > 0) {
			WRITE_ONCE(fd_file(f)->f_darwin_was_written, true);
			macho_fsevents_report_path(&fd_file(f)->f_path,
						   MACHO_FSE_CONTENT_MODIFIED);
		}
	}
	kfree(iov);
	return ret;
}
