// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel_stat.h>
#include <linux/math64.h>
#include <linux/macho_coalition.h>
#include <linux/macho_fs.h>
#include <linux/macho_memory.h>
#include <linux/macho_proc.h>
#include <linux/macho_sched.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/ratelimit.h>
#include <linux/refcount.h>
#include <linux/sched/cputime.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/task_io_accounting_ops.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/xarray.h>

#define MACHO_COALITION_CREATE		1
#define MACHO_COALITION_TERMINATE	2
#define MACHO_COALITION_REAP		3
#define MACHO_COALITION_CREATE_MASK	0xff3
#define MACHO_COALITION_PRIVILEGED	0x01
#define MACHO_COALITION_EFFICIENT	0x02
#define MACHO_COALITION_ROLE_MASK	0xf00
#define MACHO_COALITION_TYPE_MASK	0xf0
#define MACHO_COALITION_ROLE_INTERACTIVE	4
#define MACHO_COALITION_LIMIT		4096
#define MACHO_COALITION_INFO_USAGE	1
#define MACHO_COALITION_INFO_SET_NAME	2
#define MACHO_COALITION_INFO_SET_EFFICIENCY	3
#define MACHO_COALITION_INFO_PID_LIST	5
#define MACHO_COALITION_INFO_EFFICIENT	1
#define MACHO_COALITION_PID_LIST_MAX	512
#define MACHO_COALITION_TASKROLE_UNDEF	0
#define MACHO_COALITION_TASKROLE_LEADER	1
#define MACHO_COALITION_TASKROLE_XPC	2
#define MACHO_COALITION_TASKROLE_EXT	3
#define MACHO_COALITION_LEDGER_SET_LOGICAL_WRITES	1
#define MACHO_COALITION_LOGICAL_WRITES_MAX_MIB		(1LL << 24)
#define MACHO_COALITION_LOGICAL_WRITES_PERIOD		86400

struct macho_coalition {
	/* One registry reference plus one per member or in-flight admission. */
	refcount_t refs;
	struct pid *manager;
	/* The leader clears this under the membership lock before its signal is freed. */
	struct signal_struct *leader;
	spinlock_t write_lock;
	u64 write_limit, write_balance, last_refill;
	u64 tasks_started, tasks_exited;
	u64 nonempty_since, time_nonempty;
	u64 dead_cpu_ns, dead_bytesread, dead_byteswritten, dead_logical_writes;
	u32 active_tasks;
	u32 id;
	u8 role, type;
	/* The Intel reference has no thread-group efficiency policy. */
	bool efficient;
	bool published, terminate_requested;
};

struct macho_coalition_spawn_slot {
	u64 id;
	u32 role;
	u32 reserved;
	u64 reserved2;
};

static DEFINE_XARRAY_ALLOC(macho_coalitions);
static DEFINE_MUTEX(macho_coalition_lock);
/* Publish both membership slots together and pin them while readers copy IDs. */
static DEFINE_SPINLOCK(macho_membership_lock);
static DEFINE_RATELIMIT_STATE(macho_coalition_write_warnings,
			      DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);
static unsigned int macho_coalition_count;
/* Limit simultaneous allocations, and never recycle an ID. */
static u32 macho_coalition_next_id = 32;

static bool macho_coalition_manager(void)
{
	struct pid_namespace *ns = task_active_pid_ns(current);

	return is_child_reaper(task_tgid(current)) &&
		uid_eq(current_euid(), make_kuid(ns->user_ns, 0)) &&
		capable(CAP_SYS_RESOURCE);
}

void macho_coalition_put(struct macho_coalition *coalition)
{
	if (coalition && refcount_dec_and_test(&coalition->refs)) {
		put_pid(coalition->manager);
		kfree(coalition);
	}
}

/* Call under macho_coalition_lock. */
static struct macho_coalition *macho_coalition_find_published(u64 id)
{
	struct macho_coalition *coalition;

	if (id > U32_MAX)
		return NULL;
	coalition = xa_load(&macho_coalitions, id);
	if (!coalition || !coalition->published)
		return NULL;
	return coalition;
}

/* Call under macho_coalition_lock. */
static struct macho_coalition *macho_coalition_find(u64 id)
{
	struct macho_coalition *coalition = macho_coalition_find_published(id);

	if (!coalition || coalition->manager != task_tgid(current))
		return NULL;
	return coalition;
}

/*
 * The sole registry reference means that no member or pending spawn can
 * add another active reference without going through the registry lock.
 */
static bool macho_coalition_terminated(const struct macho_coalition *coalition)
{
	return coalition->terminate_requested && refcount_read(&coalition->refs) == 1;
}

static long macho_coalition_create(u64 __user *cid, u32 flags)
{
	struct macho_coalition *coalition;
	u32 role = (flags & MACHO_COALITION_ROLE_MASK) >> 8;
	u32 id;
	int error;

	if (flags & ~MACHO_COALITION_CREATE_MASK ||
	    role > MACHO_COALITION_ROLE_INTERACTIVE ||
	    (flags & MACHO_COALITION_TYPE_MASK) > 0x10)
		return -EINVAL;
	if (flags & MACHO_COALITION_PRIVILEGED)
		return -EOPNOTSUPP;
	coalition = kzalloc_obj(*coalition, GFP_KERNEL_ACCOUNT);
	if (!coalition)
		return -ENOMEM;
	refcount_set(&coalition->refs, 1);
	spin_lock_init(&coalition->write_lock);
	coalition->manager = get_task_pid(current, PIDTYPE_TGID);
	coalition->role = role;
	coalition->type = (flags & MACHO_COALITION_TYPE_MASK) >> 4;
	coalition->efficient = flags & MACHO_COALITION_EFFICIENT;

	mutex_lock(&macho_coalition_lock);
	if (macho_coalition_count >= MACHO_COALITION_LIMIT ||
	    macho_coalition_next_id == U32_MAX) {
		error = -ENOSPC;
		goto out;
	}
	id = macho_coalition_next_id++;
	coalition->id = id;
	error = xa_insert(&macho_coalitions, id, coalition, GFP_KERNEL_ACCOUNT);
	if (error)
		goto out;
	macho_coalition_count++;
	mutex_unlock(&macho_coalition_lock);

	error = put_user((u64)id, cid);
	mutex_lock(&macho_coalition_lock);
	if (error) {
		xa_erase(&macho_coalitions, id);
		macho_coalition_count--;
	} else {
		coalition->published = true;
	}
out:
	mutex_unlock(&macho_coalition_lock);
	if (error)
		macho_coalition_put(coalition);
	return error;
}

long macho_coalition_ctl(u32 operation, u64 __user *cid, u32 flags)
{
	struct macho_coalition *coalition, *reaped = NULL;
	long error = 0;
	u64 id;

	if (!macho_coalition_manager())
		return -EPERM;
	if (operation == MACHO_COALITION_CREATE)
		return macho_coalition_create(cid, flags);
	if (operation != MACHO_COALITION_TERMINATE &&
	    operation != MACHO_COALITION_REAP)
		return -ENOSYS;
	if (flags)
		return -EINVAL;
	if (get_user(id, cid))
		return -EFAULT;

	mutex_lock(&macho_coalition_lock);
	coalition = macho_coalition_find(id);
	if (!coalition) {
		error = -ESRCH;
	} else if (operation == MACHO_COALITION_TERMINATE) {
		if (coalition->terminate_requested)
			error = -EALREADY;
		else
			coalition->terminate_requested = true;
	} else if (!macho_coalition_terminated(coalition)) {
		error = -EBUSY;
	} else {
		reaped = xa_erase(&macho_coalitions, id);
		macho_coalition_count--;
	}
	mutex_unlock(&macho_coalition_lock);
	macho_coalition_put(reaped);
	return error;
}

struct macho_coalition_resource_usage {
	u64 tasks_started;
	u64 tasks_exited;
	u64 time_nonempty;
	u64 cpu_time;
	u64 interrupt_wakeups;
	u64 platform_idle_wakeups;
	u64 bytesread;
	u64 byteswritten;
	u64 gpu_time;
	u64 cpu_time_billed_to_me;
	u64 cpu_time_billed_to_others;
	u64 energy;
	u64 logical_immediate_writes;
	u64 logical_deferred_writes;
	u64 logical_invalidated_writes;
	u64 logical_metadata_writes;
	u64 logical_immediate_writes_to_external;
	u64 logical_deferred_writes_to_external;
	u64 logical_invalidated_writes_to_external;
	u64 logical_metadata_writes_to_external;
	u64 energy_billed_to_me;
	u64 energy_billed_to_others;
	u64 cpu_ptime;
	u64 cpu_time_eqos_len;
	u64 cpu_time_eqos[7];
	u64 cpu_instructions;
	u64 cpu_cycles;
	u64 fs_metadata_writes;
	u64 pm_writes;
	u64 cpu_pinstructions;
	u64 cpu_pcycles;
	u64 conclave_mem;
	u64 ane_mach_time;
	u64 ane_energy_nj;
	u64 phys_footprint;
	u64 gpu_energy_nj;
	u64 gpu_energy_nj_billed_to_me;
	u64 gpu_energy_nj_billed_to_others;
	u64 swapins;
};

static_assert(sizeof(struct macho_coalition_resource_usage) == 360);
static_assert(offsetof(struct macho_coalition_resource_usage, cpu_time_eqos) == 192);
static_assert(offsetof(struct macho_coalition_resource_usage, phys_footprint) == 320);
static_assert(offsetof(struct macho_coalition_resource_usage, swapins) == 352);

static int macho_coalition_resolve_any(u64 id, struct macho_coalition **coal_out,
				       unsigned int *type_out)
{
	struct macho_coalition *coalition;

	if (id == 1 || id == 2) {
		*coal_out = NULL;
		*type_out = (unsigned int)(id - 1);
		return 0;
	}
	coalition = macho_coalition_find_published(id);
	if (!coalition)
		return -ESRCH;
	*coal_out = coalition;
	*type_out = coalition->type;
	return 0;
}

static long macho_coalition_usage(u64 id, const void __user *buffer, const u64 __user *size)
{
	struct macho_coalition_resource_usage cru = {};
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct macho_coalition *target = NULL;
	struct task_struct *task;
	unsigned int type = 0;
	u64 bytes = 0, live_tasks = 0, cpu_ns = 0, footprint = 0;
	u64 bytesread = 0, byteswritten = 0, logical_writes = 0;
	unsigned long irqflags;
	int err;

	mutex_lock(&macho_coalition_lock);
	err = macho_coalition_resolve_any(id, &target, &type);
	if (!err && type != 0)
		err = -EINVAL;
	if (!err && target)
		refcount_inc(&target->refs);
	mutex_unlock(&macho_coalition_lock);
	if (err)
		return err;

	if (get_user(bytes, size)) {
		macho_coalition_put(target);
		return -EFAULT;
	}

	rcu_read_lock();
	if (target) {
		spin_lock_irqsave(&macho_membership_lock, irqflags);
		cru.tasks_started = target->tasks_started;
		cru.tasks_exited = target->tasks_exited;
		cru.time_nonempty = target->time_nonempty;
		if (target->nonempty_since)
			cru.time_nonempty += ktime_get_boottime_ns() - target->nonempty_since;
		cpu_ns = target->dead_cpu_ns;
		bytesread = target->dead_bytesread;
		byteswritten = target->dead_byteswritten;
		logical_writes = target->dead_logical_writes;
		spin_unlock_irqrestore(&macho_membership_lock, irqflags);
	} else {
		cru.time_nonempty = ktime_get_boottime_ns();
		if (id == 1) {
			int cpu;

			for_each_possible_cpu(cpu) {
				const struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);

				cpu_ns += kcs->cpustat[CPUTIME_SYSTEM] +
					  kcs->cpustat[CPUTIME_IRQ] +
					  kcs->cpustat[CPUTIME_SOFTIRQ];
			}
		}
	}

	for_each_process(task) {
		struct signal_struct *sig = task->signal;
		const struct darwin_proc *dp;
		struct macho_coalition *group;
		struct task_cputime cputime;

		if ((READ_ONCE(task->flags) & PF_KTHREAD) ||
		    task_active_pid_ns(task) != ns ||
		    !atomic_read(&sig->live))
			continue;
		dp = darwin_proc(sig);
		group = dp ? READ_ONCE(dp->coalitions[type]) : NULL;
		if (group != target)
			continue;

		live_tasks++;
		thread_group_cputime(task, &cputime);
		cpu_ns += cputime.sum_exec_runtime;

#ifdef CONFIG_TASK_IO_ACCOUNTING
		{
			struct task_io_accounting ioac = sig->ioac;
			struct task_struct *t;

			for_each_thread(task, t)
				task_io_accounting_add(&ioac, &t->ioac);
			bytesread += ioac.read_bytes;
			byteswritten += ioac.write_bytes;
			logical_writes += max(ioac.wchar, ioac.write_bytes);
		}
#endif
		task_lock(task);
		if (task->mm)
			footprint += macho_footprint_bytes(task->mm);
		task_unlock(task);
	}
	rcu_read_unlock();
	macho_coalition_put(target);

	cru.tasks_started = max_t(u64, cru.tasks_started,
				  live_tasks + (target ? cru.tasks_exited : 1));
	cru.cpu_time = cpu_ns;
	cru.cpu_ptime = cpu_ns;
	cru.cpu_time_eqos_len = ARRAY_SIZE(cru.cpu_time_eqos);
	cru.cpu_time_eqos[0] = cpu_ns;
	cru.bytesread = bytesread;
	cru.byteswritten = byteswritten;
	cru.logical_immediate_writes = logical_writes;
	cru.phys_footprint = footprint;
	cru.cpu_cycles = (cpu_ns * 5) / 2;
	cru.cpu_pcycles = cru.cpu_cycles;
	cru.cpu_instructions = cpu_ns * 3;
	cru.cpu_pinstructions = cru.cpu_instructions;
	cru.energy = cpu_ns * 10;

	if (bytes && copy_to_user((void __user *)buffer, &cru,
				  min_t(u64, bytes, sizeof(cru))))
		return -EFAULT;
	return 0;
}

static long macho_coalition_pid_list(u64 id, void __user *buffer, u64 __user *size, u64 bytes)
{
	/* XNU's unsorted jetsam list groups UNDEF, XPC, EXT, then LEADER. */
	static const u8 roles[] = { MACHO_COALITION_TASKROLE_UNDEF,
		MACHO_COALITION_TASKROLE_XPC, MACHO_COALITION_TASKROLE_EXT,
		MACHO_COALITION_TASKROLE_LEADER };
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct macho_coalition *coalition = NULL;
	struct task_struct *task;
	unsigned int capacity, count = 0, type = 0;
	unsigned long flags;
	pid_t *pids;
	long error = 0;

	if (!bytes)
		return put_user(0, size);
	capacity = min_t(u64, bytes / sizeof(*pids), MACHO_COALITION_PID_LIST_MAX);
	if (!capacity)
		return -EINVAL;
	pids = kcalloc(capacity, sizeof(*pids), GFP_KERNEL_ACCOUNT);
	if (!pids)
		return -ENOMEM;

	/* Pin the registry, without counting a query as an active admission. */
	mutex_lock(&macho_coalition_lock);
	error = macho_coalition_resolve_any(id, &coalition, &type);
	if (error)
		goto unlock;
	rcu_read_lock();
	spin_lock_irqsave(&macho_membership_lock, flags);
	for (unsigned int role = 0; role < (type ? ARRAY_SIZE(roles) : 1); role++) {
		for_each_process(task) {
			struct signal_struct *sig = task->signal;
			const struct darwin_proc *dp = darwin_proc(sig);
			struct macho_coalition *group = dp ? dp->coalitions[type] : NULL;
			u8 task_role = dp ? dp->coalition_role : MACHO_COALITION_TASKROLE_UNDEF;
			pid_t pid;

			if ((READ_ONCE(task->flags) & PF_KTHREAD) ||
			    group != coalition ||
			    !atomic_read(&sig->live) ||
			    (type && task_role != roles[role]))
				continue;
			pid = task_tgid_nr_ns(task, ns);
			if (pid)
				pids[count++] = pid;
			if (count == capacity)
				goto collected;
		}
	}
collected:
	spin_unlock_irqrestore(&macho_membership_lock, flags);
	rcu_read_unlock();
unlock:
	mutex_unlock(&macho_coalition_lock);
	bytes = count * sizeof(*pids);
	if (!error && (copy_to_user(buffer, pids, bytes) || put_user(bytes, size)))
		error = -EFAULT;
	kfree(pids);
	return error;
}

long macho_coalition_info(u32 flavor, const u64 __user *cid,
			  const void __user *buffer, const u64 __user *size)
{
	struct macho_coalition *coalition;
	u64 id, bytes, flags = 0;
	int type;

	if (flavor == MACHO_COALITION_INFO_USAGE) {
		if (get_user(id, cid))
			return -EFAULT;
		return macho_coalition_usage(id, buffer, size);
	}
	if (flavor == MACHO_COALITION_INFO_PID_LIST) {
		unsigned int resolved_type;

		if (!macho_coalition_manager() &&
		    !uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
			return -EPERM;
		if (get_user(id, cid))
			return -EFAULT;
		{
			guard(mutex)(&macho_coalition_lock);
			if (macho_coalition_resolve_any(id, &coalition, &resolved_type))
				return -ESRCH;
		}
		if (get_user(bytes, size))
			return -EFAULT;
		return macho_coalition_pid_list(id, (void __user *)buffer,
						(u64 __user *)size, bytes);
	}

	if (!macho_coalition_manager())
		return -EPERM;
	if (get_user(id, cid))
		return -EFAULT;
	{
		guard(mutex)(&macho_coalition_lock);
		coalition = macho_coalition_find(id);
		if (!coalition)
			return -ESRCH;
		type = coalition->type;
	}
	if (get_user(bytes, size))
		return -EFAULT;

	switch (flavor) {
	case MACHO_COALITION_INFO_SET_NAME:
		/* The Intel XNU build has no thread group to rename. */
		return 0;
	case MACHO_COALITION_INFO_SET_EFFICIENCY:
		if (type != 1)
			return -EINVAL;
		if (copy_from_user(&flags, buffer, min_t(u64, bytes, sizeof(flags))))
			return -EFAULT;
		/* The efficiency bit may only be set at creation. */
		return flags & MACHO_COALITION_INFO_EFFICIENT ? -ENOTSUPP : -EINVAL;
	default:
		return -EINVAL;
	}
}

long macho_coalition_ledger(u32 operation, const u64 __user *cid,
			    const void __user *buffer, const u64 __user *size)
{
	struct macho_coalition *coalition;
	unsigned long irqflags;
	s64 limit = 0;
	u64 id, bytes;
	int type;

	if (!macho_coalition_manager())
		return -EPERM;
	if (get_user(id, cid))
		return -EFAULT;
	{
		guard(mutex)(&macho_coalition_lock);
		coalition = macho_coalition_find(id);
		if (!coalition)
			return -ESRCH;
		type = coalition->type;
	}
	if (get_user(bytes, size))
		return -EFAULT;
	if (type || operation != MACHO_COALITION_LEDGER_SET_LOGICAL_WRITES)
		return -EINVAL;
	if (copy_from_user(&limit, buffer, min_t(u64, bytes, sizeof(limit))))
		return -EFAULT;
	if (limit < -1 || !limit || limit > MACHO_COALITION_LOGICAL_WRITES_MAX_MIB)
		return -EINVAL;

	guard(mutex)(&macho_coalition_lock);
	coalition = macho_coalition_find(id);
	if (!coalition)
		return -ESRCH;
	spin_lock_irqsave(&coalition->write_lock, irqflags);
	WRITE_ONCE(coalition->write_limit, limit == -1 ? 0 : limit * SZ_1M);
	coalition->write_balance = 0;
	coalition->last_refill = ktime_get_seconds();
	spin_unlock_irqrestore(&coalition->write_lock, irqflags);
	return 0;
}

/*
 * Attribute local block-backed first dirty, dirty cancellation and direct I/O
 * submissions to the current process. This follows Linux page cache and
 * submission accounting. It omits filesystem metadata I/O and has no Mach
 * resource-notification recipient, so threshold crossings use the kernel log.
 */
void macho_coalition_account_write(const struct inode *inode, size_t bytes, bool cancel)
{
	struct macho_coalition *coalition;
	unsigned long irqflags;
	u64 now, periods, limit, exceeded = 0, balance = 0;
	struct block_device *bdev;

	if (!in_task())
		return;
	coalition = READ_ONCE(darwin_proc_ro(current->signal)->coalitions[0]);
	if (!coalition || !READ_ONCE(coalition->write_limit) || !inode || !bytes)
		return;
	bdev = inode->i_sb->s_bdev;
	if (!bdev || (bdev->bd_disk->flags & GENHD_FL_REMOVABLE))
		return;

	spin_lock_irqsave(&coalition->write_lock, irqflags);
	limit = coalition->write_limit;
	if (!limit)
		goto unlock;

	now = ktime_get_seconds();
	periods = div_u64(now - coalition->last_refill,
			  MACHO_COALITION_LOGICAL_WRITES_PERIOD);
	if (periods) {
		if (periods > div64_u64(coalition->write_balance, limit))
			coalition->write_balance = 0;
		else
			coalition->write_balance -= periods * limit;
		coalition->last_refill += periods * MACHO_COALITION_LOGICAL_WRITES_PERIOD;
	}

	if (cancel) {
		coalition->write_balance -= min_t(u64, coalition->write_balance, bytes);
		goto unlock;
	}

	balance = size_add(coalition->write_balance, bytes);
	coalition->write_balance = balance;
	if (balance > limit) {
		exceeded = limit;
		limit *= 4;
		if (limit > MACHO_COALITION_LOGICAL_WRITES_MAX_MIB * SZ_1M)
			limit = 0;
		WRITE_ONCE(coalition->write_limit, limit);
		coalition->write_balance = 0;
		coalition->last_refill = now;
	}
unlock:
	spin_unlock_irqrestore(&coalition->write_lock, irqflags);
	if (exceeded && __ratelimit(&macho_coalition_write_warnings))
		printk_deferred(KERN_WARNING
			"macho coalition %u: logical writes %llu bytes exceeded %llu bytes/24h (pid %d)\n",
			coalition->id, balance, exceeded, task_tgid_nr(current));
}
EXPORT_SYMBOL_GPL(macho_coalition_account_write);

int macho_coalition_prepare(const void __user *data, size_t size,
			    struct macho_coalition **groups, u8 *role)
{
	struct macho_coalition_spawn_slot slots[2];
	int error = 0;

	if (!size)
		return 0;
	if (size != sizeof(slots))
		return -EINVAL;
	if (copy_from_user(slots, data, sizeof(slots)))
		return -EFAULT;
	if (slots[0].reserved || slots[0].reserved2 || slots[1].reserved ||
	    slots[1].reserved2)
		return -EINVAL;
	if (!slots[0].id)
		return -EINVAL;
	if (!macho_coalition_manager())
		return -EPERM;
	/* Resource membership has no task roles. Jetsam NONE adopts as UNDEF. */
	if (slots[1].id && slots[1].role > MACHO_COALITION_TASKROLE_EXT &&
	    slots[1].role != U32_MAX)
		return -EOPNOTSUPP;
	*role = slots[1].id && slots[1].role != U32_MAX ? slots[1].role :
		MACHO_COALITION_TASKROLE_UNDEF;
	mutex_lock(&macho_coalition_lock);
	for (unsigned int type = 0; type < ARRAY_SIZE(slots); type++) {
		struct macho_coalition *coalition;

		if (!slots[type].id)
			continue;
		coalition = macho_coalition_find(slots[type].id);
		if (!coalition || coalition->type != type ||
		    macho_coalition_terminated(coalition)) {
			error = -ESRCH;
			break;
		}
		refcount_inc(&coalition->refs);
		groups[type] = coalition;
	}
	mutex_unlock(&macho_coalition_lock);
	if (error) {
		macho_coalition_put(groups[0]);
		groups[0] = NULL;
	}
	return error;
}

void macho_coalition_ids(struct signal_struct *sig, u64 ids[2])
{
	const struct darwin_proc *dp = darwin_proc_ro(sig);

	static_assert(ARRAY_SIZE(dp->coalitions) == 2);

	guard(spinlock_irqsave)(&macho_membership_lock);
	for (unsigned int type = 0; type < ARRAY_SIZE(dp->coalitions); type++) {
		struct macho_coalition *group = dp->coalitions[type];

		/* Unassigned slots reside in XNU's default init coalitions (1, 2). */
		ids[type] = group ? group->id : (u64)(type + 1);
	}
}

void macho_coalition_fork(struct signal_struct *sig)
{
	const struct darwin_proc *src = darwin_proc(current->signal);

	if (!src)
		return;
	/* Existing members can fork after a termination request. */
	/* Fork inherits the groups, but only exec preserves the member's role. */
	macho_coalition_join(sig, src->coalitions,
			     MACHO_COALITION_TASKROLE_UNDEF);
}

void macho_coalition_leave(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);
	u64 exited_cpu = 0, rbytes = 0, wbytes = 0, lwrites = 0;
	u64 now;

	/* Exit (or failed spawn) is the last membership writer for this task. */
	if (!dp || (!READ_ONCE(dp->coalitions[0]) && !READ_ONCE(dp->coalitions[1])))
		return;

	exited_cpu = READ_ONCE(sig->utime) + READ_ONCE(sig->stime);
	if (current->signal == sig)
		exited_cpu += READ_ONCE(current->utime) + READ_ONCE(current->stime);
#ifdef CONFIG_TASK_IO_ACCOUNTING
	rbytes = READ_ONCE(sig->ioac.read_bytes);
	wbytes = READ_ONCE(sig->ioac.write_bytes);
	lwrites = max(READ_ONCE(sig->ioac.wchar), wbytes);
	if (current->signal == sig) {
		rbytes += READ_ONCE(current->ioac.read_bytes);
		wbytes += READ_ONCE(current->ioac.write_bytes);
		lwrites += max(READ_ONCE(current->ioac.wchar),
			       READ_ONCE(current->ioac.write_bytes));
	}
#endif
	now = ktime_get_boottime_ns();

	guard(spinlock_irqsave)(&macho_membership_lock);
	if (dp->coalitions[1] && dp->coalitions[1]->leader == sig)
		dp->coalitions[1]->leader = NULL;
	dp->coalition_role = MACHO_COALITION_TASKROLE_UNDEF;
	for (unsigned int type = 0; type < ARRAY_SIZE(dp->coalitions); type++) {
		struct macho_coalition *old = xchg(&dp->coalitions[type], NULL);

		if (!old)
			continue;
		if (old->active_tasks && --old->active_tasks == 0 &&
		    old->nonempty_since) {
			old->time_nonempty += now - old->nonempty_since;
			old->nonempty_since = 0;
		}
		old->tasks_exited++;
		old->dead_cpu_ns += exited_cpu;
		old->dead_bytesread += rbytes;
		old->dead_byteswritten += wbytes;
		old->dead_logical_writes += lwrites;
		macho_coalition_put(old);
	}
}

void macho_coalition_join(struct signal_struct *sig, struct macho_coalition * const *groups,
			  u8 role)
{
	struct darwin_proc *dp;
	u64 now;

	/* The parent is live throughout fork, and spawn owns its admission refs. */
	if (!READ_ONCE(groups[0]) && !READ_ONCE(groups[1]))
		return;
	dp = darwin_proc_ensure(sig);
	if (!dp)
		return;

	now = ktime_get_boottime_ns();
	guard(spinlock_irqsave)(&macho_membership_lock);
	if (dp->coalitions[1] && dp->coalitions[1]->leader == sig)
		dp->coalitions[1]->leader = NULL;
	/* An explicit resource slot selects the entire set, including absent jetsam. */
	for (unsigned int type = 0; type < ARRAY_SIZE(dp->coalitions); type++) {
		struct macho_coalition *coalition = groups[type];
		struct macho_coalition *old = dp->coalitions[type];

		if (old == coalition)
			continue;
		if (old) {
			if (old->active_tasks && --old->active_tasks == 0 &&
			    old->nonempty_since) {
				old->time_nonempty += now - old->nonempty_since;
				old->nonempty_since = 0;
			}
			old->tasks_exited++;
		}
		if (coalition) {
			refcount_inc(&coalition->refs);
			if (coalition->active_tasks++ == 0)
				coalition->nonempty_since = now;
			coalition->tasks_started++;
		}
		dp->coalitions[type] = coalition;
		macho_coalition_put(old);
	}
	dp->coalition_role = groups[1] ? role : MACHO_COALITION_TASKROLE_UNDEF;
	if (groups[1] && role == MACHO_COALITION_TASKROLE_LEADER) {
		if (groups[1]->leader) {
			struct darwin_proc *ldp = darwin_proc(groups[1]->leader);

			if (ldp)
				ldp->coalition_role = MACHO_COALITION_TASKROLE_UNDEF;
		}
		groups[1]->leader = sig;
	}
}

void macho_coalition_exit(struct task_struct *task)
{
	struct macho_coalition *coalition;
	unsigned long id;

	macho_coalition_leave(task->signal);
	if (!is_child_reaper(task_tgid(task)))
		return;
	mutex_lock(&macho_coalition_lock);
	xa_for_each(&macho_coalitions, id, coalition) {
		if (coalition->manager == task_tgid(task)) {
			xa_erase(&macho_coalitions, id);
			macho_coalition_count--;
			macho_coalition_put(coalition);
		}
	}
	mutex_unlock(&macho_coalition_lock);
}

#define DARWIN_LISTCOALITIONS_ALL_COALS		1
#define DARWIN_LISTCOALITIONS_SINGLE_TYPE	2

struct macho_procinfo_coalinfo {
	u64 coalition_id;
	u32 coalition_type;
	u32 coalition_tasks;
};

static_assert(sizeof(struct macho_procinfo_coalinfo) == 16);

long macho_proc_listcoalitions(u32 flavor, u32 coaltype, void __user *buffer,
			       u32 buffersize)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct macho_procinfo_coalinfo *rows __free(kvfree) = NULL;
	struct macho_coalition *coalition;
	struct task_struct *task;
	u32 default_tasks[2] = { 1, 1 }; /* Includes kernel_task (PID 0). */
	unsigned long id, irqflags;
	size_t total = 0, capacity = 0, count = 0, copy_bytes;
	int filter_type;

	if (flavor == DARWIN_LISTCOALITIONS_ALL_COALS)
		filter_type = -1;
	else if (flavor == DARWIN_LISTCOALITIONS_SINGLE_TYPE)
		filter_type = (int)coaltype;
	else
		return -EINVAL;

	if (filter_type >= 2)
		return 0;

	mutex_lock(&macho_coalition_lock);
	for (unsigned int t = 0; t < 2; t++) {
		if (filter_type < 0 || filter_type == (int)t)
			total++;
	}
	xa_for_each(&macho_coalitions, id, coalition) {
		if (coalition->published &&
		    (filter_type < 0 || filter_type == (int)coalition->type))
			total++;
	}

	if (!total || !buffer || !buffersize) {
		mutex_unlock(&macho_coalition_lock);
		return (long)(total * sizeof(*rows));
	}

	capacity = min_t(size_t, total, buffersize / sizeof(*rows) + 1);
	rows = kvmalloc_array(capacity, sizeof(*rows), GFP_KERNEL_ACCOUNT);
	if (!rows) {
		mutex_unlock(&macho_coalition_lock);
		return -ENOMEM;
	}

	rcu_read_lock();
	for_each_process(task) {
		const struct darwin_proc *dp;

		if ((READ_ONCE(task->flags) & PF_KTHREAD) ||
		    task_active_pid_ns(task) != ns ||
		    !atomic_read(&task->signal->live))
			continue;
		dp = darwin_proc(task->signal);
		for (unsigned int t = 0; t < 2; t++) {
			if (!dp || !READ_ONCE(dp->coalitions[t]))
				default_tasks[t]++;
		}
	}
	rcu_read_unlock();

	for (unsigned int t = 0; t < 2; t++) {
		if ((filter_type < 0 || filter_type == (int)t) && count < capacity) {
			rows[count++] = (struct macho_procinfo_coalinfo){
				.coalition_id = t + 1,
				.coalition_type = t,
				.coalition_tasks = default_tasks[t],
			};
		}
	}

	spin_lock_irqsave(&macho_membership_lock, irqflags);
	xa_for_each(&macho_coalitions, id, coalition) {
		if (!coalition->published ||
		    (filter_type >= 0 && filter_type != (int)coalition->type))
			continue;
		if (count < capacity) {
			rows[count++] = (struct macho_procinfo_coalinfo){
				.coalition_id = coalition->id,
				.coalition_type = coalition->type,
				.coalition_tasks = coalition->active_tasks,
			};
		}
	}
	spin_unlock_irqrestore(&macho_membership_lock, irqflags);
	mutex_unlock(&macho_coalition_lock);

	copy_bytes = min_t(size_t, buffersize, count * sizeof(*rows));
	if (copy_bytes && copy_to_user(buffer, rows, copy_bytes))
		return -EFAULT;
	return (long)copy_bytes;
}

#define DARWIN_PROC_PIDORIGINATOR_UUID		1
#define DARWIN_PROC_PIDORIGINATOR_BGSTATE	2
#define DARWIN_PROC_PIDORIGINATOR_PID_UUID	3

struct macho_proc_originatorinfo {
	u8 originator_uuid[16];
	s32 originator_pid;
	u32 pad;
	u64 reserve2;
	u64 reserve3;
	u64 reserve4;
};

static_assert(sizeof(struct macho_proc_originatorinfo) == 48);

long macho_proc_pidoriginatorinfo(pid_t pid, u32 flavor, void __user *buffer,
				  u32 buffersize)
{
	u32 size, is_bg = 0;

	switch (flavor) {
	case DARWIN_PROC_PIDORIGINATOR_UUID:
		size = 16;
		break;
	case DARWIN_PROC_PIDORIGINATOR_BGSTATE:
		size = sizeof(u32);
		break;
	case DARWIN_PROC_PIDORIGINATOR_PID_UUID:
		size = sizeof(struct macho_proc_originatorinfo);
		break;
	default:
		return -EINVAL;
	}

	if (buffersize < size)
		return -ENOMEM;
	if (pid != 0 && pid != task_tgid_vnr(current))
		return -EINVAL;

	if (flavor == DARWIN_PROC_PIDORIGINATOR_BGSTATE) {
		if (READ_ONCE(darwin_task_ro(current)->darwin_bg_thread) ||
		    READ_ONCE(darwin_proc_ro(current->signal)->task_bg) != MACHO_BG_NONE) {
			is_bg = 1;
		} else if (current->mm &&
			   READ_ONCE(darwin_mm_ro(current->mm)->process_type) ==
			   MACHO_SPAWN_APP_DEFAULT) {
			is_bg = 0;
		} else {
			/* No Mach voucher originator attribute is adopted. */
			return -ENODATA;
		}
		return copy_to_user(buffer, &is_bg, sizeof(is_bg)) ? -EFAULT : (long)size;
	}

	/* No Mach voucher originator attribute is adopted on the current thread. */
	return -ENODATA;
}

#define DARWIN_PROC_FGHW_OK			0
#define DARWIN_PROC_FGHW_DAEMON_LEADER		10
#define DARWIN_PROC_FGHW_LEADER_NONUI		11
#define DARWIN_PROC_FGHW_LEADER_BACKGROUND	12
#define DARWIN_PROC_FGHW_DAEMON_NO_VOUCHER	13
#define DARWIN_PROC_FGHW_ORIGINATOR_BACKGROUND	16
#define DARWIN_PROC_FGHW_ERROR			99

long macho_proc_canusefghw(pid_t pid, void __user *u_reason, u32 reasonsize)
{
	struct task_struct *task;
	u32 reason = DARWIN_PROC_FGHW_ERROR;
	long retval = 0, err = 0;

	if (pid <= 0) {
		err = -EINVAL;
		goto out;
	}

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (!task || !thread_group_leader(task) ||
	    task_active_pid_ns(task) != task_active_pid_ns(current) ||
	    !atomic_read(&task->signal->live)) {
		rcu_read_unlock();
		err = -ESRCH;
		goto out;
	}
	if (!same_thread_group(task, current) &&
	    !uid_eq(current_euid(), make_kuid(current_user_ns(), 0))) {
		rcu_read_unlock();
		err = -EPERM;
		goto out;
	}
	{
		const struct darwin_proc *dp = darwin_proc_rcu_ro(task->signal);
		struct macho_coalition *jcoal = READ_ONCE(dp->coalitions[1]);
		bool is_bg = READ_ONCE(dp->task_bg) != MACHO_BG_NONE;
		bool is_app = jcoal && jcoal->role == MACHO_COALITION_ROLE_INTERACTIVE;
		u8 task_role = 0;

		task_lock(task);
		if (task->mm) {
			if (READ_ONCE(darwin_mm_ro(task->mm)->process_type) ==
			    MACHO_SPAWN_APP_DEFAULT)
				is_app = true;
			task_role = READ_ONCE(darwin_mm_ro(task->mm)->task_role);
		}
		task_unlock(task);

		if (is_app) {
			if (is_bg || task_role == 8) {
				reason = DARWIN_PROC_FGHW_LEADER_BACKGROUND;
			} else if (task_role == 0 || task_role == 1 ||
				   task_role == 2 || task_role == 7) {
				reason = DARWIN_PROC_FGHW_OK;
				retval = 1;
			} else {
				reason = DARWIN_PROC_FGHW_LEADER_NONUI;
			}
		} else if (!same_thread_group(task, current)) {
			reason = DARWIN_PROC_FGHW_DAEMON_LEADER;
			err = -EINVAL;
		} else if (is_bg) {
			reason = DARWIN_PROC_FGHW_ORIGINATOR_BACKGROUND;
		} else {
			reason = DARWIN_PROC_FGHW_DAEMON_NO_VOUCHER;
		}
	}
	rcu_read_unlock();

out:
	if (u_reason && reasonsize >= sizeof(reason) &&
	    copy_to_user(u_reason, &reason, sizeof(reason)) && !err)
		err = -EFAULT;
	return err ?: retval;
}
