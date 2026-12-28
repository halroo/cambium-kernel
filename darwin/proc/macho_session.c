// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/macho_session.h>
#include <linux/pid_namespace.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define DARWIN_LOGIN_SIZE 255

struct darwin_session {
	refcount_t refs;
	char bytes[DARWIN_LOGIN_SIZE];
};

static DEFINE_SPINLOCK(login_lock);

static void macho_session_name_put(struct darwin_session *name)
{
	if (name && refcount_dec_and_test(&name->refs))
		kfree(name);
}

void __darwin_session_release(struct pid *pid)
{
	macho_session_name_put(pid->darwin_session);
}

/* setsid holds tasklist_lock with IRQs disabled. A fresh SID has no name. */
void __darwin_session_inherit(struct pid *sid, struct pid *old)
{
	struct darwin_session *name;

	if (!READ_ONCE(old->darwin_session))
		return;
	spin_lock(&login_lock);
	name = old->darwin_session;
	if (name)
		refcount_inc(&name->refs);
	sid->darwin_session = name;
	spin_unlock(&login_lock);
}

long macho_getlogin(void __user *dst, unsigned int size)
{
	struct pid *sid = get_task_pid(current, PIDTYPE_SID);
	char buffer[DARWIN_LOGIN_SIZE] = {};
	unsigned long flags;

	size = min_t(unsigned int, size, sizeof(buffer));
	spin_lock_irqsave(&login_lock, flags);
	if (sid->darwin_session)
		memcpy(buffer, sid->darwin_session->bytes, size);
	spin_unlock_irqrestore(&login_lock, flags);
	put_pid(sid);
	return copy_to_user(dst, buffer, size) ? -EFAULT : 0;
}

long macho_setlogin(const char __user *src)
{
	struct pid *sid = get_task_pid(current, PIDTYPE_SID);
	struct user_namespace *owner = ns_of_pid(sid)->user_ns;
	struct darwin_session *old, *name;
	unsigned long flags;
	long result = -EPERM;

	/* A nested user namespace cannot rename a session owned by its parent. */
	if (!uid_eq(current_euid(), make_kuid(owner, 0)) || !ns_capable(owner, CAP_SYS_ADMIN))
		goto out;
	name = kzalloc_obj(*name, GFP_KERNEL_ACCOUNT);
	if (!name) {
		result = -ENOMEM;
		goto out;
	}
	refcount_set(&name->refs, 1);
	result = strncpy_from_user(name->bytes, src, DARWIN_LOGIN_SIZE - 1);
	if (result >= 0)
		result = result == DARWIN_LOGIN_SIZE - 1 ? -EINVAL : 0;
	/* The Darwin entry publishes the prefix copied even on an input error. */
	spin_lock_irqsave(&login_lock, flags);
	old = sid->darwin_session;
	sid->darwin_session = name;
	spin_unlock_irqrestore(&login_lock, flags);
	macho_session_name_put(old);
out:
	put_pid(sid);
	return result;
}
