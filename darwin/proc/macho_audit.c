// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/darwin_state.h>
#include <linux/macho_audit.h>
#include <linux/macho_sandbox.h>
#include <linux/mutex.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/xarray.h>

#define DARWIN_AU_IP4 4
#define DARWIN_AU_IP6 16
#define DARWIN_AU_ASID_ASSIGN U32_MAX
#define DARWIN_AU_ASID_FIRST 100000
#define DARWIN_A_GETSINFO_ADDR 32
#define DARWIN_A_GETSFLAGS 39
#define DARWIN_A_SETSFLAGS 40
#define DARWIN_AU_AUTHENTICATED 0x4000ULL
#define DARWIN_AU_ROOT_MUTABLE (0x0010ULL | 0x2000ULL | DARWIN_AU_AUTHENTICATED)

static_assert(sizeof(struct macho_audit_info) == 48);

static atomic64_t audit_next_asid = ATOMIC64_INIT(DARWIN_AU_ASID_FIRST);
static DEFINE_XARRAY_FLAGS(audit_sessions, XA_FLAGS_LOCK_IRQ);
static DEFINE_MUTEX(audit_session_update);

struct macho_audit_session {
	refcount_t refs;
	bool indexed;
	bool port_mask_initialized;
	seqlock_t info_lock;
	struct macho_audit_info info;
	struct rcu_head rcu;
};

static void macho_audit_read_info(struct macho_audit_session *session,
				  struct macho_audit_info *info)
{
	unsigned int seq;

	do {
		seq = read_seqbegin(&session->info_lock);
		*info = session->info;
	} while (read_seqretry(&session->info_lock, seq));
}

static bool macho_initial_audit_namespace(void)
{
	return current_user_ns() == &init_user_ns && task_active_pid_ns(current) == &init_pid_ns;
}

struct macho_audit_session *macho_audit_session_get(struct macho_audit_session *session)
{
	if (session)
		refcount_inc(&session->refs);
	return session;
}

struct macho_audit_session *macho_audit_session_current(void)
{
	struct macho_audit_session *session;
	unsigned long flags;

	spin_lock_irqsave(&current->sighand->siglock, flags);
	session = macho_audit_session_get(rcu_dereference_protected(
		darwin_proc_ro(current->signal)->audit,
		lockdep_is_held(&current->sighand->siglock)));
	spin_unlock_irqrestore(&current->sighand->siglock, flags);
	return session;
}

static struct macho_audit_session *macho_audit_find(u32 asid)
{
	struct macho_audit_session *session;

	xa_lock_irq(&audit_sessions);
	session = xa_load(&audit_sessions, asid);
	if (session && !refcount_inc_not_zero(&session->refs))
		session = NULL;
	xa_unlock_irq(&audit_sessions);
	return session;
}

struct macho_audit_session *macho_audit_session_for_port(u32 asid)
{
	struct macho_audit_session *session = macho_audit_session_current();

	if (asid == U32_MAX || asid == (session ? session->info.asid : 0))
		return session ?: ERR_PTR(-EINVAL);
	macho_audit_session_put(session);

	/* A foreign session port conveys membership, beyond read-only audit access. */
	if (!macho_initial_audit_namespace() || !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !capable(CAP_AUDIT_CONTROL))
		return ERR_PTR(-EPERM);
	session = macho_audit_find(asid);
	return session ?: ERR_PTR(-EINVAL);
}

void macho_audit_session_put(struct macho_audit_session *session)
{
	unsigned long flags;
	bool last;

	if (!session)
		return;
	if (session->indexed) {
		xa_lock_irqsave(&audit_sessions, flags);
		last = refcount_dec_and_test(&session->refs);
		if (last)
			__xa_erase(&audit_sessions, session->info.asid);
		xa_unlock_irqrestore(&audit_sessions, flags);
	} else {
		last = refcount_dec_and_test(&session->refs);
	}
	if (last)
		kfree_rcu(session, rcu);
}

static int macho_audit_update_info(struct macho_audit_session *session,
				   const struct macho_audit_info *info);

/* Transfer an owned reference into the current process. */
static int macho_audit_session_replace(struct macho_audit_session *session,
					const struct macho_audit_info *info,
					bool join, bool update)
{
	struct darwin_proc *dp = darwin_proc_ensure(current->signal);
	struct macho_audit_session *old;
	unsigned long flags;
	int error = 0;

	if (!dp) {
		macho_audit_session_put(session);
		return -ENOMEM;
	}
	spin_lock_irqsave(&current->sighand->siglock, flags);
	old = rcu_dereference_protected(dp->audit,
					lockdep_is_held(&current->sighand->siglock));
	if (update)
		error = macho_audit_update_info(session, info);
	if (!error && (!join || old != session)) {
		rcu_assign_pointer(dp->audit, session);
		dp->audit_success = info->success;
		dp->audit_failure = info->failure;
	} else {
		old = session;
	}
	spin_unlock_irqrestore(&current->sighand->siglock, flags);
	macho_audit_session_put(old);
	return error;
}

void macho_audit_session_install(struct macho_audit_session *session)
{
	struct macho_audit_info mask = {};

	if (session)
		macho_audit_read_info(session, &mask);
	macho_audit_session_replace(macho_audit_session_get(session), &mask, true, false);
}

u32 macho_audit_session_id(const struct macho_audit_session *session)
{
	return session->info.asid;
}

/* Export the issuer's selection mask with the first session port. */
void macho_audit_session_init_port_mask(struct macho_audit_session *session)
{
	const struct darwin_proc *dp;

	guard(spinlock_irqsave)(&current->sighand->siglock);
	dp = darwin_proc_ro(current->signal);
	write_seqlock(&session->info_lock);
	if (!session->port_mask_initialized) {
		session->info.success = dp->audit_success;
		session->info.failure = dp->audit_failure;
		session->port_mask_initialized = true;
	}
	write_sequnlock(&session->info_lock);
}

static bool macho_audit_snapshot(struct task_struct *task, struct macho_audit_info *info)
{
	const struct darwin_proc *dp;
	struct sighand_struct *sighand;
	struct macho_audit_session *session;
	unsigned long flags;

	*info = (struct macho_audit_info){
		.auid = U32_MAX,
		.terminal_type = DARWIN_AU_IP4,
	};
	sighand = lock_task_sighand(task, &flags);
	if (!sighand)
		return false;
	dp = darwin_proc_ro(task->signal);
	session = rcu_dereference_protected(dp->audit,
					    lockdep_is_held(&sighand->siglock));
	if (session)
		macho_audit_read_info(session, info);
	info->success = dp->audit_success;
	info->failure = dp->audit_failure;
	unlock_task_sighand(task, &flags);
	return true;
}

void macho_audit_fork(struct signal_struct *child)
{
	const struct darwin_proc *src = darwin_proc(current->signal);
	struct darwin_proc *dst;

	if (!src)
		return;
	dst = darwin_proc_ensure(child);
	if (!dst)
		return;
	guard(spinlock_irqsave)(&current->sighand->siglock);
	RCU_INIT_POINTER(dst->audit, macho_audit_session_get(
		rcu_dereference_protected(src->audit,
					  lockdep_is_held(&current->sighand->siglock))));
	dst->audit_success = src->audit_success;
	dst->audit_failure = src->audit_failure;
}

void macho_audit_exit(struct signal_struct *signal)
{
	struct darwin_proc *dp = darwin_proc(signal);

	if (dp)
		macho_audit_session_put(rcu_dereference_raw(dp->audit));
}

bool macho_audit_task_token(struct task_struct *task, kuid_t *auid, u32 *asid)
{
	struct macho_audit_info info;

	if (!macho_audit_snapshot(task, &info))
		return false;
	if (info.asid) {
		*auid = make_kuid(&init_user_ns, info.auid);
		*asid = info.asid;
	} else {
		*auid = audit_get_loginuid(task);
		*asid = audit_get_sessionid(task);
	}
	return true;
}

/*
 * Lockless current-task audit token snapshot for Mach IPC send hot paths.
 * RCU keeps the session alive across concurrent macho_audit_session_replace(),
 * and info_lock's seqlock guarantees consistency across macho_audit_update_info().
 */
void macho_audit_token(kuid_t *auid, u32 *asid)
{
	const struct darwin_proc *dp;
	struct macho_audit_session *session;
	u32 raw_auid = U32_MAX, raw_asid = 0;

	rcu_read_lock();
	dp = darwin_proc_rcu_ro(current->signal);
	session = rcu_dereference(dp->audit);
	if (session) {
		unsigned int seq;

		do {
			seq = read_seqbegin(&session->info_lock);
			raw_auid = READ_ONCE(session->info.auid);
			raw_asid = READ_ONCE(session->info.asid);
		} while (read_seqretry(&session->info_lock, seq));
	}
	rcu_read_unlock();

	if (raw_asid) {
		*auid = make_kuid(&init_user_ns, raw_auid);
		*asid = raw_asid;
	} else {
		*auid = audit_get_loginuid(current);
		*asid = audit_get_sessionid(current);
	}
}

long macho_getaudit_addr(void __user *buffer, unsigned int length)
{
	struct macho_audit_info info;
	unsigned int size = min_t(unsigned int, length, sizeof(info));

	macho_audit_snapshot(current, &info);
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		info.success = info.failure = U32_MAX;
	return size && copy_to_user(buffer, &info, size) ? -EFAULT : 0;
}

static bool macho_audit_flags_allowed(u64 old, u64 flags, bool root)
{
	return !((old ^ flags) & ~(root ? DARWIN_AU_ROOT_MUTABLE :
				    (old & DARWIN_AU_AUTHENTICATED)));
}

static long macho_audit_sflags(int command, void __user *buffer, unsigned int length)
{
	struct macho_audit_session *session;
	u64 flags;
	long error = 0;

	if (length != sizeof(flags))
		return -EINVAL;
	if (get_user(flags, (u64 __user *)buffer))
		return -EFAULT;
	scoped_guard(spinlock_irqsave, &current->sighand->siglock) {
		const struct darwin_proc *dp = darwin_proc_ro(current->signal);

		session = rcu_dereference_protected(
			dp->audit, lockdep_is_held(&current->sighand->siglock));
		if (!session) {
			if (command == DARWIN_A_SETSFLAGS && flags)
				error = -EINVAL;
			flags = 0;
		} else {
			write_seqlock(&session->info_lock);
			if (command == DARWIN_A_GETSFLAGS) {
				flags = session->info.flags;
			} else if (macho_audit_flags_allowed(session->info.flags, flags,
							    uid_eq(current_euid(), GLOBAL_ROOT_UID))) {
				if (session->info.flags != flags) {
					session->info.flags = flags;
					session->info.success = dp->audit_success;
					session->info.failure = dp->audit_failure;
				}
			} else {
				error = -EINVAL;
			}
			write_sequnlock(&session->info_lock);
		}
	}
	if (command == DARWIN_A_GETSFLAGS)
		return put_user(flags, (u64 __user *)buffer);
	return error;
}

long macho_auditon(int command, void __user *buffer, unsigned int length)
{
	struct macho_audit_info __user *user_info = buffer;
	struct macho_audit_session *session;
	struct macho_audit_info info;
	u32 asid;
	int error;

	error = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_AUDIT);
	if (error)
		return error;
	if (command == DARWIN_A_GETSFLAGS || command == DARWIN_A_SETSFLAGS)
		return macho_audit_sflags(command, buffer, length);
	if (command != DARWIN_A_GETSINFO_ADDR)
		return -ENOSYS;
	if (length != sizeof(info))
		return -EINVAL;
	if (get_user(asid, &user_info->asid))
		return -EFAULT;

	session = macho_audit_session_current();
	if (!session || session->info.asid != asid) {
		macho_audit_session_put(session);
		/* Darwin permits known-session queries; only root can read the masks. */
		if (!macho_initial_audit_namespace())
			return -EPERM;
		session = macho_audit_find(asid);
		if (!session)
			return -EINVAL;
	}
	macho_audit_read_info(session, &info);
	macho_audit_session_put(session);
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		info.success = info.failure = U32_MAX;
	return copy_to_user(buffer, &info, sizeof(info)) ? -EFAULT : 0;
}

static int macho_audit_update_info(struct macho_audit_session *session,
				   const struct macho_audit_info *info)
{
	struct macho_audit_info *old = &session->info;
	bool terminal_default, terminal_changed;
	int error = -EINVAL;

	write_seqlock(&session->info_lock);
	terminal_default = old->terminal_type == DARWIN_AU_IP4 &&
			   !old->terminal_port && !old->terminal_addr[0];
	terminal_changed = old->terminal_type != info->terminal_type ||
			   old->terminal_port != info->terminal_port ||
			   memcmp(old->terminal_addr, info->terminal_addr,
				  sizeof(old->terminal_addr));
	if (old->auid != U32_MAX && old->auid != info->auid)
		goto out;
	if (terminal_changed && !terminal_default)
		goto out;
	if (!macho_audit_flags_allowed(old->flags, info->flags, true))
		goto out;
	/* XNU refreshes the shared join mask only with a session-info change. */
	if (old->auid != info->auid || terminal_changed || old->flags != info->flags) {
		old->success = info->success;
		old->failure = info->failure;
	}
	WRITE_ONCE(old->auid, info->auid);
	old->terminal_type = info->terminal_type;
	old->terminal_port = info->terminal_port;
	memcpy(old->terminal_addr, info->terminal_addr, sizeof(old->terminal_addr));
	old->flags = info->flags;
	error = 0;
out:
	write_sequnlock(&session->info_lock);
	return error;
}

static struct macho_audit_session *macho_audit_new(const struct macho_audit_info *info,
						   bool assign)
{
	struct macho_audit_session *session;
	u64 id;
	int error;

	lockdep_assert_held(&audit_session_update);
	session = kzalloc_obj(*session, GFP_KERNEL_ACCOUNT);
	if (!session)
		return ERR_PTR(-ENOMEM);
	seqlock_init(&session->info_lock);
	session->info = *info;
	/* The process mask lives in signal_struct until a session port is made. */
	session->info.success = session->info.failure = 0;
	refcount_set(&session->refs, 1);
	session->indexed = macho_initial_audit_namespace();
	do {
		id = assign ? atomic64_fetch_inc(&audit_next_asid) : info->asid;
		if (id >= DARWIN_AU_ASID_ASSIGN) {
			error = -ENOSPC;
			goto failed;
		}
		session->info.asid = id;
		if (!session->indexed)
			return session;
		error = xa_insert_irq(&audit_sessions, id, session, GFP_KERNEL_ACCOUNT);
	} while (assign && error == -EBUSY);
	if (!error)
		return session;
failed:
	kfree(session);
	return ERR_PTR(error);
}

long macho_setaudit_addr(void __user *buffer, unsigned int length)
{
	struct macho_audit_info info = {};
	struct macho_audit_session *session;
	unsigned int size = min_t(unsigned int, length, sizeof(info));
	bool assign;
	int error;

	if (size && copy_from_user(&info, buffer, size))
		return -EFAULT;
	if (info.terminal_type != DARWIN_AU_IP4 && info.terminal_type != DARWIN_AU_IP6)
		return -EINVAL;
	error = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_AUDIT);
	if (error)
		return error;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_AUDIT_CONTROL))
		return -EPERM;

	assign = !info.asid || info.asid == DARWIN_AU_ASID_ASSIGN;
	if (!assign && !macho_initial_audit_namespace())
		return -EPERM;

	scoped_guard(mutex, &audit_session_update) {
		session = assign ? NULL : macho_audit_find(info.asid);
		if (session) {
			error = macho_audit_session_replace(session, &info, false, true);
			if (error)
				return error;
		} else {
			session = macho_audit_new(&info, assign);
			if (IS_ERR(session))
				return PTR_ERR(session);
			info.asid = session->info.asid;
			macho_audit_session_replace(session, &info, false, false);
		}
	}

	/* XNU publishes the assigned ID after committing the credential. */
	return assign && copy_to_user(buffer, &info, size) ? -EFAULT : 0;
}
