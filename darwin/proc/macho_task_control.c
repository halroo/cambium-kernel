// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin_state.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/macho_ipc.h>
#include <linux/macho_sandbox.h>

#include "macho_ipc_internal.h"

struct macho_host_exceptions {
	struct macho_task_control control;
};

static DEFINE_MUTEX(macho_host_exceptions_lock);

void macho_host_exceptions_free(struct macho_host_exceptions *exc)
{
	if (!exc)
		return;
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++)
		macho_send_drop(exc->control.actions[i].port);
	kfree(exc);
}

static struct macho_host_exceptions *macho_host_exceptions_get(struct pid_namespace *ns)
{
	const struct darwin_pid_ns *dpn_ro = darwin_pid_ns(ns);
	struct macho_host_exceptions *exc =
		dpn_ro ? smp_load_acquire(&dpn_ro->host_exceptions) : NULL;
	struct darwin_pid_ns *dpn;

	if (exc)
		return exc;
	guard(mutex)(&macho_host_exceptions_lock);
	dpn = darwin_pid_ns_ensure(ns);
	if (!dpn)
		return NULL;
	exc = dpn->host_exceptions;
	if (!exc) {
		exc = kzalloc_obj(*exc, GFP_KERNEL);
		if (!exc)
			return NULL;
		mutex_init(&exc->control.exception_lock);
		smp_store_release(&dpn->host_exceptions, exc);
	}
	return exc;
}

/*
 * Both IPC spaces unlink their edges before freeing. The graph lock protects
 * those pointers, while a target PID ref permits wakeup after unlocking.
 */
struct macho_task_hold {
	struct list_head owned, incoming;
	struct macho_ipc *target;
	struct pid *tgid;
	u16 urefs;
};

static DEFINE_MUTEX(macho_task_hold_lock);

void macho_task_control_init(struct macho_ipc *ipc)
{
	INIT_LIST_HEAD(&ipc->control.owned);
	INIT_LIST_HEAD(&ipc->control.incoming);
	mutex_init(&ipc->control.exception_lock);
}

static void macho_task_hold_wake(struct pid *pid)
{
	struct task_struct *leader, *thread;

	guard(rcu)();
	leader = pid_task(pid, PIDTYPE_TGID);
	if (!leader)
		return;
	for_each_thread(leader, thread)
		if (macho_thread_is_user(thread))
			macho_thread_stop_wake(thread);
}

static void macho_task_hold_free(struct macho_task_hold *hold)
{
	put_pid(hold->tgid);
	kfree(hold);
}

static void macho_task_hold_unlink(struct macho_task_hold *hold)
{
	lockdep_assert_held(&macho_task_hold_lock);
	list_del(&hold->owned);
	list_del(&hold->incoming);
}

static void macho_task_hold_publish(struct macho_task_control *control, u32 count)
{
	lockdep_assert_held(&macho_task_hold_lock);
	/* The return gate tests the count before waiting for a wakeup. */
	smp_store_release(&control->stop_count, count);
}

void macho_task_control_destroy(struct macho_ipc *ipc)
{
	struct macho_task_hold *hold, *next;
	LIST_HEAD(wake);
	LIST_HEAD(discard);

	scoped_guard(mutex, &macho_task_hold_lock) {
		list_for_each_entry_safe(hold, next, &ipc->control.incoming, incoming) {
			macho_task_hold_unlink(hold);
			list_add(&hold->owned, &discard);
		}
		list_for_each_entry_safe(hold, next, &ipc->control.owned, owned) {
			struct macho_task_control *target = &hold->target->control;

			macho_task_hold_unlink(hold);
			if (list_empty(&target->incoming) && target->stop_count) {
				/* The last legacy resume-port sender vanished. */
				macho_task_hold_publish(target, 0);
				list_add(&hold->owned, &wake);
			} else {
				list_add(&hold->owned, &discard);
			}
		}
	}
	list_for_each_entry_safe(hold, next, &wake, owned) {
		macho_task_hold_wake(hold->tgid);
		macho_task_hold_free(hold);
	}
	list_for_each_entry_safe(hold, next, &discard, owned)
		macho_task_hold_free(hold);

	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++)
		macho_send_drop(ipc->control.actions[i].port);
}

u32 macho_task_stop_count(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_ipc *ipc;

	if (!dmm)
		return 0;
	/* Pair with publication of the initialized IPC space. */
	ipc = smp_load_acquire(&dmm->ipc);
	/* Pair with gate publication before kicking or waking a thread. */
	return ipc ? smp_load_acquire(&ipc->control.stop_count) : 0;
}

void macho_task_start_gate(struct task_struct *thread)
{
	if (macho_thread_is_user(thread) && macho_task_stop_count(thread->mm))
		macho_thread_stop_wake(thread);
}

static struct macho_task_hold *macho_task_owned_hold(struct macho_ipc *owner,
						    struct macho_ipc *target)
{
	struct macho_task_hold *hold;

	lockdep_assert_held(&macho_task_hold_lock);
	list_for_each_entry(hold, &owner->control.owned, owned)
		if (hold->target == target)
			return hold;
	return NULL;
}

static u32 macho_task_hold_acquire(struct macho_ipc *owner, struct macho_task_target *target)
{
	struct macho_task_hold *new __free(kfree) = NULL, *hold;
	struct task_struct **threads = NULL, *thread;
	struct macho_task_control *control = &target->ipc->control;
	u32 capacity = 0, count = 0;
	u32 result;

	new = kzalloc_obj(*new, GFP_KERNEL_ACCOUNT);
	if (!new)
		return KERN_RESOURCE_SHORTAGE;

	for (;;) {
		scoped_guard(mutex, &macho_task_hold_lock) {
			if (control->stop_count == S32_MAX) {
				result = KERN_RESOURCE_SHORTAGE;
				goto synchronize;
			}
			scoped_guard(read_lock, &tasklist_lock) {
				u32 total = get_nr_threads(target->leader);

				if (!total) {
					result = KERN_TERMINATED;
					goto synchronize;
				}
				if (capacity < total) {
					capacity = total;
					break;
				}
				for_each_thread(target->leader, thread) {
					if (!macho_thread_is_user(thread))
						continue;
					get_task_struct(thread);
					threads[count++] = thread;
				}
				hold = macho_task_owned_hold(owner, target->ipc);
				if (!hold) {
					hold = no_free_ptr(new);
					hold->target = target->ipc;
					hold->tgid = get_task_pid(target->leader, PIDTYPE_TGID);
					list_add_tail(&hold->owned, &owner->control.owned);
					list_add_tail(&hold->incoming, &control->incoming);
				}
				if (hold->urefs < U16_MAX)
					hold->urefs++;
				macho_task_hold_publish(control, control->stop_count + 1);
				result = KERN_SUCCESS;
				goto synchronize;
			}
		}
		kvfree(threads);
		threads = kvmalloc_array(capacity, sizeof(*threads), GFP_KERNEL_ACCOUNT);
		if (!threads)
			return KERN_RESOURCE_SHORTAGE;
	}

synchronize:
	for (u32 i = 0; i < count; i++) {
		macho_thread_stop_wake(threads[i]);
		macho_thread_stop_synchronize(threads[i]);
		put_task_struct(threads[i]);
	}
	kvfree(threads);
	return result;
}

static u32 macho_task_hold_release(struct macho_ipc *owner, struct macho_task_target *target)
{
	struct macho_task_control *control = &target->ipc->control;
	struct macho_task_hold *hold;
	struct pid *wake = NULL;
	u32 result;

	scoped_guard(mutex, &macho_task_hold_lock) {
		u32 count = control->stop_count;

		result = count ? KERN_SUCCESS : KERN_FAILURE;
		/* Out-of-band resume releases a hold without consuming another space's right. */
		if (count)
			count--;
		hold = macho_task_owned_hold(owner, target->ipc);
		if (hold && (result != KERN_SUCCESS ||
			     (hold->urefs < U16_MAX && !--hold->urefs))) {
			macho_task_hold_unlink(hold);
			if (list_empty(&control->incoming))
				count = 0;
		} else {
			hold = NULL;
		}
		if (!count && control->stop_count)
			wake = get_task_pid(target->leader, PIDTYPE_TGID);
		macho_task_hold_publish(control, count);
	}
	if (wake) {
		macho_task_hold_wake(wake);
		put_pid(wake);
	}
	if (hold)
		macho_task_hold_free(hold);
	return result;
}

int macho_task_hold_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, s32 id)
{
	struct macho_task_target target;
	u32 result;

	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target);
	if (result)
		return macho_rpc_error(ipc, rpc, id, result);
	if (id == MIG_TASK_SUSPEND)
		result = macho_task_hold_acquire(ipc, &target);
	else
		result = macho_task_hold_release(ipc, &target);
	macho_task_target_put(&target);
	return macho_rpc_error(ipc, rpc, id, result);
}

void macho_task_exception_inherit(struct macho_ipc *ipc, struct macho_ipc *parent)
{
	guard(mutex)(&parent->control.exception_lock);
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++) {
		struct macho_exception_action *dst = &ipc->control.actions[i];
		struct macho_exception_action *src = &parent->control.actions[i];

		*dst = *src;
		dst->port = macho_send_hold(src->port);
	}
}

bool macho_task_exception_snapshot(struct mm_struct *mm, u32 code,
				    struct macho_exception_action *action)
{
	const struct darwin_mm *dmm = darwin_mm(mm);
	const struct darwin_pid_ns *dpn;
	struct macho_host_exceptions *host_exc;
	struct macho_exception_action *slot;
	struct pid_namespace *ns;
	struct macho_ipc *ipc;

	/* The caller holds the target mm while reading its published state. */
	ipc = dmm ? smp_load_acquire(&dmm->ipc) : NULL;
	if (!ipc || !code || code >= MACHO_EXCEPTION_TYPES)
		return false;

	scoped_guard(mutex, &ipc->control.exception_lock) {
		slot = &ipc->control.actions[code];
		if (slot->port && !READ_ONCE(slot->port->dead)) {
			*action = *slot;
			action->port = macho_send_hold(slot->port);
			return true;
		}
	}

	ns = task_active_pid_ns(current);
	dpn = ns ? darwin_pid_ns(ns) : NULL;
	host_exc = dpn ? smp_load_acquire(&dpn->host_exceptions) : NULL;
	if (!host_exc)
		return false;
	guard(mutex)(&host_exc->control.exception_lock);
	slot = &host_exc->control.actions[code];
	if (!slot->port || READ_ONCE(slot->port->dead))
		return false;
	*action = *slot;
	action->port = macho_send_hold(slot->port);
	return true;
}

struct macho_exception_get_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 mask;
};

struct macho_exception_set_request {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_port_descriptor port;
	u8 ndr[8];
	u32 mask, behavior, flavor;
};

static_assert(sizeof(struct macho_exception_get_request) == 36);
static_assert(sizeof(struct macho_exception_set_request) == 60);

struct macho_exception_bucket {
	struct macho_exception_action action;
	u32 mask;
};

static bool macho_exception_equal(const struct macho_exception_action *a,
				  const struct macho_exception_action *b)
{
	return a->port == b->port && a->dead == b->dead && a->behavior == b->behavior &&
	       a->flavor == b->flavor;
}

u32 macho_exception_action_validate(u32 mask, u32 port_name, u32 behavior_raw,
				    u32 flavor)
{
	const u32 valid_mask = GENMASK(MACHO_EXCEPTION_TYPES - 1, 1);
	u32 behavior = behavior_raw & ~MACHO_EXCEPTION_FLAGS;
	bool active = port_name && port_name != U32_MAX;

	if (mask & ~valid_mask)
		return KERN_INVALID_ARGUMENT;
	if (active && (behavior < MACHO_EXCEPTION_DEFAULT ||
		       behavior > MACHO_EXCEPTION_STATE_IDENTITY_PROTECTED))
		return KERN_INVALID_ARGUMENT;
	/* Public x86 flavors exclude the private saved-state formats 14 and 15. */
	if (flavor > 25 || flavor == 14 || flavor == 15)
		return KERN_INVALID_ARGUMENT;
	if ((behavior == MACHO_EXCEPTION_IDENTITY_PROTECTED ||
	     (behavior_raw & MACHO_EXCEPTION_BACKTRACE_PREFERRED)) &&
	    !(behavior_raw & MACHO_EXCEPTION_CODES))
		return KERN_INVALID_ARGUMENT;
	return KERN_SUCCESS;
}

static u32 macho_exception_validate(const struct macho_exception_set_request *req)
{
	return macho_exception_action_validate(0, req->port.name, req->behavior,
					       req->flavor);
}

static u32 macho_exception_collect(struct mutex *lock,
				   struct macho_exception_action *actions, u32 mask,
				   struct macho_exception_bucket *buckets)
{
	u32 count = 0;

	lockdep_assert_held(lock);
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++) {
		struct macho_exception_action *action = &actions[i];
		u32 slot;

		if (!(mask & BIT(i)))
			continue;
		for (slot = 0; slot < count; slot++)
			if (macho_exception_equal(action, &buckets[slot].action))
				break;
		if (slot == count) {
			buckets[count].action = *action;
			buckets[count].action.port = macho_send_hold(action->port);
			buckets[count].mask = 0;
			count++;
		}
		buckets[slot].mask |= BIT(i);
	}
	return count;
}

static void macho_exception_replace(struct mutex *lock,
				     struct macho_exception_action *actions, u32 mask,
				     const struct macho_exception_action *action,
				     struct macho_endpoint **old)
{
	lockdep_assert_held(lock);
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++) {
		if (!(mask & BIT(i)))
			continue;
		old[i] = actions[i].port;
		actions[i] = *action;
		actions[i].port = macho_send_hold(action->port);
	}
}

void macho_task_exception_install(struct macho_ipc *ipc, u32 mask,
				  const struct macho_exception_action *action)
{
	struct macho_endpoint *old[MACHO_EXCEPTION_TYPES] = {};

	scoped_guard(mutex, &ipc->control.exception_lock)
		macho_exception_replace(&ipc->control.exception_lock,
					ipc->control.actions, mask, action, old);
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++)
		macho_send_drop(old[i]);
}

/* MIG SameCount compacts the scalar arrays, not the port descriptors. */
#define MACHO_EXCEPTION_HANDLER_SLOTS	32

static int macho_exception_publish(const struct macho_rpc *rpc, s32 id, struct macho_msg *msg,
				    struct macho_exception_bucket *buckets, u32 count)
{
	struct macho_inline_port_body *body = (void *)msg->data;
	u8 *ndr = (u8 *)&body->descriptors[MACHO_EXCEPTION_HANDLER_SLOTS];
	u32 *countp = (u32 *)(ndr + sizeof(macho_ndr));
	u32 *masks = countp + 1;
	u32 *behaviors = masks + count;
	u32 *flavors = behaviors + count;

	msg->size = (u8 *)(flavors + count) - (u8 *)body;
	body->header = macho_reply_header(rpc, id, msg->size);
	body->header.bits |= MACH_MSGH_BITS_COMPLEX;
	body->count = MACHO_EXCEPTION_HANDLER_SLOTS;
	msg->inline_count = count;
	memcpy(ndr, macho_ndr, sizeof(macho_ndr));
	*countp = count;

	for (u32 i = 0; i < body->count; i++) {
		body->descriptors[i].disposition = MACH_MSG_TYPE_PORT_SEND;
		body->descriptors[i].type = MACH_MSG_PORT_DESCRIPTOR;
	}
	for (u32 i = 0; i < count; i++) {
		struct macho_inline_right *right = &msg->inline_ports[i];
		struct macho_exception_action *action = &buckets[i].action;

		right->disposition = MACH_MSG_TYPE_PORT_SEND;
		if (action->dead || (action->port && READ_ONCE(action->port->dead))) {
			right->source = U32_MAX;
			macho_send_drop(action->port);
		} else {
			right->endpoint = action->port;
		}
		masks[i] = buckets[i].mask;
		behaviors[i] = action->behavior;
		flavors[i] = action->flavor;
	}
	return macho_rpc_publish(rpc, msg);
}

int macho_exception_prepare(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			    s32 id, u32 size, bool setting, bool returning,
			    u32 *mask_out, struct macho_exception_action *replacement,
			    struct macho_msg **msg_out, bool *rpc_replied)
{
	const u32 valid_mask = GENMASK(MACHO_EXCEPTION_TYPES - 1, 1);
	struct macho_exception_set_request set;
	struct macho_msg *msg = NULL;
	u32 mask, result;
	int err;

	*rpc_replied = false;
	*msg_out = NULL;
	*replacement = (struct macho_exception_action){};
	if (setting) {
		if (size != sizeof(set))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &set, sizeof(set)) ||
		    memcmp(set.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		if (set.descriptors != 1 || set.port.type != MACH_MSG_PORT_DESCRIPTOR)
			return MACH_SEND_INVALID_HEADER;
		mask = set.mask;
		result = macho_exception_validate(&set);
		if (result) {
			*rpc_replied = true;
			return macho_rpc_error(ipc, rpc, id, result);
		}
		replacement->behavior = set.behavior;
		replacement->flavor = set.flavor;
	} else {
		struct macho_exception_get_request get;

		if (size != sizeof(get))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &get, sizeof(get)) ||
		    memcmp(get.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		mask = get.mask;
	}
	if (mask & ~valid_mask) {
		*rpc_replied = true;
		return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
	}

	if (returning) {
		u32 limit = hweight32(mask);
		u32 reply_size = sizeof(struct macho_inline_port_body) + sizeof(macho_ndr) +
			sizeof(u32) +
			MACHO_EXCEPTION_HANDLER_SLOTS * sizeof(struct macho_port_descriptor) +
			limit * 3 * sizeof(u32);

		msg = macho_msg_alloc(reply_size);
		if (!msg)
			return MACH_SEND_NO_BUFFER;
		msg->inline_ports = kcalloc(limit, sizeof(*msg->inline_ports), GFP_KERNEL_ACCOUNT);
		if (!msg->inline_ports) {
			macho_msg_free(msg);
			return MACH_SEND_NO_BUFFER;
		}
	}

	/* Snapshot a caller-space send right before taking the target's exec guard. */
	if (setting) {
		err = macho_exception_port_copyin(ipc, &set.port, replacement);
		if (err) {
			if (msg)
				macho_msg_free(msg);
			return err;
		}
	}
	*mask_out = mask;
	*msg_out = msg;
	return KERN_SUCCESS;
}

int macho_exception_commit(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   s32 id, struct mutex *lock,
			   struct macho_exception_action *actions,
			   u32 mask, bool setting, bool returning,
			   struct macho_exception_action *replacement,
			   struct macho_msg *msg)
{
	struct macho_exception_bucket buckets[MACHO_EXCEPTION_TYPES];
	struct macho_endpoint *old[MACHO_EXCEPTION_TYPES] = {};
	u32 count = 0;

	scoped_guard(mutex, lock) {
		if (returning)
			count = macho_exception_collect(lock, actions, mask, buckets);
		if (setting)
			macho_exception_replace(lock, actions, mask, replacement, old);
	}
	macho_send_drop(replacement->port);
	for (unsigned int i = 1; i < MACHO_EXCEPTION_TYPES; i++)
		macho_send_drop(old[i]);
	if (returning)
		return macho_exception_publish(rpc, id, msg, buckets, count);
	return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);
}

int macho_task_exception_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      s32 id, u32 size)
{
	struct macho_exception_action replacement;
	struct macho_task_target target;
	struct macho_msg *msg;
	bool setting = id != MIG_TASK_GET_EXCEPTION_PORTS;
	bool returning = id != MIG_TASK_SET_EXCEPTION_PORTS;
	bool replied;
	u32 mask, result;
	int err;

	err = macho_exception_prepare(ipc, rpc, id, size, setting, returning,
				      &mask, &replacement, &msg, &replied);
	if (err || replied)
		return err;
	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target);
	if (result) {
		if (msg)
			macho_msg_free(msg);
		macho_send_drop(replacement.port);
		return macho_rpc_error(ipc, rpc, id, result);
	}
	err = macho_exception_commit(ipc, rpc, id, &target.ipc->control.exception_lock,
				     target.ipc->control.actions, mask, setting,
				     returning, &replacement, msg);
	macho_task_target_put(&target);
	return err;
}

int macho_host_exception_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      s32 id, u32 size, bool host_priv)
{
	const u32 valid_mask = GENMASK(MACHO_EXCEPTION_TYPES - 1, 1);
	struct macho_exception_action replacement = {};
	struct macho_exception_set_request set;
	struct macho_host_exceptions *host_exc;
	struct macho_msg *msg = NULL;
	bool setting = id != MIG_HOST_GET_EXCEPTION_PORTS;
	bool returning = id != MIG_HOST_SET_EXCEPTION_PORTS;
	u32 mask, result;
	int err;

	if (setting) {
		if (size != sizeof(set))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &set, sizeof(set)) ||
		    memcmp(set.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		if (set.descriptors != 1 || set.port.type != MACH_MSG_PORT_DESCRIPTOR)
			return MACH_SEND_INVALID_HEADER;
		err = macho_exception_port_copyin(ipc, &set.port, &replacement);
		if (err)
			return err;
		mask = set.mask;
	} else {
		struct macho_exception_get_request get;

		if (size != sizeof(get))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &get, sizeof(get)) ||
		    memcmp(get.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		mask = get.mask;
	}

	if (!host_priv || (mask & ~valid_mask)) {
		macho_send_drop(replacement.port);
		return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
	}
	if (setting) {
		result = macho_exception_validate(&set);
		if (result) {
			macho_send_drop(replacement.port);
			return macho_rpc_error(ipc, rpc, id, result);
		}
		if (macho_sandbox_check_op(MACHO_SB_OP_MACH_HOST_EXCEPTION_PORT_SET)) {
			macho_send_drop(replacement.port);
			return macho_rpc_error(ipc, rpc, id, KERN_NO_ACCESS);
		}
		replacement.behavior = set.behavior;
		replacement.flavor = set.flavor;
	}

	host_exc = macho_host_exceptions_get(task_active_pid_ns(current));
	if (!host_exc) {
		macho_send_drop(replacement.port);
		return macho_rpc_error(ipc, rpc, id, KERN_RESOURCE_SHORTAGE);
	}

	if (returning) {
		u32 limit = hweight32(mask);
		u32 reply_size = sizeof(struct macho_inline_port_body) + sizeof(macho_ndr) +
			sizeof(u32) +
			MACHO_EXCEPTION_HANDLER_SLOTS * sizeof(struct macho_port_descriptor) +
			limit * 3 * sizeof(u32);

		msg = macho_msg_alloc(reply_size);
		if (!msg) {
			macho_send_drop(replacement.port);
			return MACH_SEND_NO_BUFFER;
		}
		msg->inline_ports = kcalloc(limit, sizeof(*msg->inline_ports), GFP_KERNEL_ACCOUNT);
		if (!msg->inline_ports) {
			macho_msg_free(msg);
			macho_send_drop(replacement.port);
			return MACH_SEND_NO_BUFFER;
		}
	}

	return macho_exception_commit(ipc, rpc, id,
				      &host_exc->control.exception_lock,
				      host_exc->control.actions, mask, setting,
				      returning, &replacement, msg);
}
