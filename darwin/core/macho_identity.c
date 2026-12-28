// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin external identity resolver lifecycle; Linux DAC has no work producer. */
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/macho_identity.h>
#include <linux/mm_types.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/sched.h>
#include <linux/user_namespace.h>
#include <linux/wait.h>

#define IDENTITY_REGISTER	0
#define IDENTITY_WORKER		2
#define IDENTITY_DEREGISTER	4

static DEFINE_MUTEX(identity_lock);
static DECLARE_WAIT_QUEUE_HEAD(identity_wait);
static struct pid *identity_pid;
/* Non-owning pointer: mm teardown revokes registration before freeing it. */
static struct mm_struct *identity_mm;
static unsigned long identity_generation;

void macho_identity_exit(struct mm_struct *mm)
{
	mutex_lock(&identity_lock);
	if (identity_mm == mm) {
		identity_mm = NULL;
		put_pid(identity_pid);
		identity_pid = NULL;
		WRITE_ONCE(identity_generation, identity_generation + 1);
		wake_up_all(&identity_wait);
	}
	mutex_unlock(&identity_lock);
}

long macho_identitysvc(int opcode, unsigned long message)
{
	unsigned long generation;
	long ret = 0;

	if (!darwin_mm_ro(current->mm)->identitysvc_access ||
	    current_user_ns() != &init_user_ns ||
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	/* The current resolver belongs to the initial system, not a nested guest. */
	if (task_active_pid_ns(current) != &init_pid_ns)
		return -EOPNOTSUPP;

	mutex_lock(&identity_lock);
	if (opcode == IDENTITY_REGISTER) {
		if (identity_pid != task_tgid(current) || identity_mm != current->mm) {
			put_pid(identity_pid);
			identity_pid = get_pid(task_tgid(current));
			identity_mm = current->mm;
			WRITE_ONCE(identity_generation, identity_generation + 1);
			wake_up_all(&identity_wait);
		}
		/* message is a timeout in seconds, not a pointer. There are no
		 * external lookup requests to time out until a producer is added.
		 */
	} else if (identity_pid != task_tgid(current) || identity_mm != current->mm) {
		ret = -EPERM;
	} else if (opcode == IDENTITY_DEREGISTER) {
		identity_mm = NULL;
		put_pid(identity_pid);
		identity_pid = NULL;
		WRITE_ONCE(identity_generation, identity_generation + 1);
		wake_up_all(&identity_wait);
	} else if (opcode == IDENTITY_WORKER) {
		generation = identity_generation;
		mutex_unlock(&identity_lock);
		/* No request means no copyout and no successful worker return.
		 * Deregistration, replacement or exec revocation invalidates this
		 * generation; signals interrupt the wait without inventing work.
		 */
		ret = wait_event_interruptible(identity_wait,
			READ_ONCE(identity_generation) != generation);
		return ret ? -EINTR : -EIO;
	} else {
		/* Result delivery and cache controls need a kernel lookup producer. */
		ret = -EOPNOTSUPP;
	}
	mutex_unlock(&identity_lock);
	return ret;
}
