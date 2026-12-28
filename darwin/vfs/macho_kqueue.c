// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/anon_inodes.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fsnotify_backend.h>
#include <linux/net.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/pipe_fs_i.h>
#include <linux/sched/task.h>
#include <linux/time.h>
#include <linux/macho_fs.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_pressure.h>
#include <linux/math64.h>
#include <linux/macho_ipc.h>
#include <linux/macho_proc.h>
#include <linux/macho_time.h>
#include <linux/macho_tty.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/ptrace.h>
#include <linux/sched/mm.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/uaccess.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <uapi/linux/magic.h>
#include <net/af_unix.h>
#include <net/sock.h>
#include <net/tcp.h>

#define KEVENT_IMMEDIATE		0x000001U
#define KEVENT_ERROR_EVENTS		0x000002U
#define KEVENT_STACK_DATA		0x000008U
#define KEVENT_WORKQ			0x000020U
#define KEVENT_WORKLOOP			0x000400U
#define KEVENT_MUST_EXIST		0x020000U
#define KEVENT_MUST_NOT_EXIST		0x040000U
#define KEVENT_ID_FLAG_USER		(KEVENT_WORKLOOP | KEVENT_MUST_EXIST | \
					 KEVENT_MUST_NOT_EXIST)
#define KEVENT_FLAG_USER		(KEVENT_IMMEDIATE | KEVENT_ERROR_EVENTS | \
					 KEVENT_STACK_DATA | KEVENT_WORKQ | \
					 KEVENT_ID_FLAG_USER)
#define EV_ADD 0x0001U
#define EV_DELETE 0x0002U
#define EV_ENABLE 0x0004U
#define EV_DISABLE 0x0008U
#define EV_ONESHOT 0x0010U
#define EV_CLEAR 0x0020U
#define EV_RECEIPT 0x0040U
#define EV_DISPATCH 0x0080U
#define EV_UDATA_SPECIFIC 0x0100U
#define EV_DISPATCH2 (EV_DISPATCH | EV_UDATA_SPECIFIC)
#define EV_VANISHED 0x0200U
#define EV_ERROR 0x4000U
#define EV_EOF 0x8000U
#define EV_SYSFLAGS 0xf000U
#define EVFILT_MACHPORT (-8)
#define EVFILT_PROC (-5)
#define MACHO_PROC_NOTES (MACHO_NOTE_EXIT | MACHO_NOTE_EXEC | MACHO_NOTE_FORK | \
			  MACHO_NOTE_REAP | MACHO_NOTE_SIGNAL | \
			  MACHO_NOTE_EXITSTATUS | MACHO_NOTE_EXIT_DETAIL)
#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_VNODE (-4)
#define EVFILT_TIMER (-7)
#define EVFILT_FS (-9)
#define EVFILT_USER (-10)
#define EVFILT_SOCK (-13)
#define NOTE_TRIGGER 0x01000000U
#define NOTE_FFAND 0x40000000U
#define NOTE_FFOR 0x80000000U
#define NOTE_FFCOPY 0xc0000000U
#define NOTE_FFCTRLMASK 0xc0000000U
#define NOTE_FFLAGSMASK 0x00ffffffU
#define NOTE_SECONDS 0x00000001U
#define NOTE_USECONDS 0x00000002U
#define NOTE_NSECONDS 0x00000004U
#define NOTE_ABSOLUTE 0x00000008U
#define NOTE_LEEWAY 0x00000010U
#define NOTE_CRITICAL 0x00000020U
#define NOTE_BACKGROUND 0x00000040U
#define NOTE_MACH_CONTINUOUS_TIME 0x00000080U
#define NOTE_MACHTIME 0x00000100U
#define NOTE_TIMER_UNITS (NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS | NOTE_MACHTIME)
#define NOTE_TIMER_ALL (NOTE_TIMER_UNITS | NOTE_ABSOLUTE | NOTE_LEEWAY | \
			NOTE_CRITICAL | NOTE_BACKGROUND | NOTE_MACH_CONTINUOUS_TIME)

#define MACHO_KEVENT_BATCH 8

/* The original x86_64 kevent ABI predates QoS and extended result words. */
struct macho_kevent_legacy {
	u64 ident;
	s16 filter;
	u16 flags;
	u32 fflags;
	s64 data;
	u64 udata;
};

struct macho_kevent64 {
	u64 ident;
	s16 filter;
	u16 flags;
	u32 fflags;
	s64 data;
	u64 udata;
	u64 ext[2];
};

static_assert(sizeof(struct macho_kevent_legacy) == 32);
static_assert(sizeof(struct macho_kevent64) == 48);

struct macho_machport_watch {
	struct list_head link;
	struct macho_kqueue *queue;
	wait_queue_entry_t watch;
	struct macho_endpoint *endpoint;
	struct macho_kevent event;
	u64 seen;
	u64 last_scan;
	bool enabled, defer_delete;
};

struct macho_kqueue {
	struct mm_struct *owner;
	struct mutex lock;
	wait_queue_head_t poll;
	wait_queue_head_t *manager_wait;
	struct list_head machports;
	struct list_head procs, reads, vnodes;
	DECLARE_HASHTABLE(read_hash, 8);
	spinlock_t ready_lock;
	struct list_head ready_reads, always_ready_reads;
	unsigned int proc_count, read_count;
	struct xarray users;
	struct list_head ready_users, memstatus, fs_watches;
	struct list_head timers;
	unsigned int timer_count;
	u64 legacy_scan;
	struct macho_kevent legacy_pending[MACHO_KEVENT_BATCH];
	u8 legacy_pending_head, legacy_pending_count;
	atomic64_t sequence;
};

struct macho_proc_watch {
	struct hlist_node hash;
	struct list_head link;
	struct macho_kqueue *queue;
	wait_queue_head_t wait;
	struct pid *pid;
	struct macho_kevent event;
	u64 legacy_seen;
	u32 fired;
	int status;
	bool enabled, exited;
};

/* The queue mutex serializes changes; proc_lock also covers exit/fork/exec. */
static DEFINE_HASHTABLE(proc_watches, 8);
static DEFINE_SPINLOCK(proc_lock);

static void macho_kqueue_notify(struct macho_kqueue *queue)
{
	atomic64_inc(&queue->sequence);
	smp_mb__after_atomic();
	if (waitqueue_active(&queue->poll))
		wake_up_interruptible_poll(&queue->poll, EPOLLIN | EPOLLRDNORM);
	if (queue->manager_wait && waitqueue_active(queue->manager_wait))
		wake_up(queue->manager_wait);
}

struct macho_memstatus_watch {
	struct list_head link;
	struct macho_pressure_note *note;
};

static void macho_memstatus_notify(void *context)
{
	macho_kqueue_notify(context);
}

static void macho_memstatus_drop(struct macho_memstatus_watch *watch)
{
	list_del(&watch->link);
	macho_pressure_note_detach(watch->note);
	kfree(watch);
}

static int macho_memstatus_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	struct macho_memstatus_watch *watch;
	int result;
	bool ready;

	list_for_each_entry(watch, &queue->memstatus, link) {
		if (!macho_pressure_note_matches(watch->note, change))
			continue;
		result = macho_pressure_note_change(watch->note, change, &ready);
		if (result == MACHO_PRESSURE_NOTE_DROP) {
			macho_memstatus_drop(watch);
			return 0;
		}
		if (ready)
			macho_kqueue_notify(queue);
		return result;
	}
	if (!(change->flags & EV_ADD) || (change->flags & EV_DELETE))
		return -ENOENT;
	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch)
		return -ENOMEM;
	watch->note = macho_pressure_note_attach(queue->owner, change,
						 macho_memstatus_notify, queue);
	if (IS_ERR(watch->note)) {
		result = PTR_ERR(watch->note);
		kfree(watch);
		return result;
	}
	list_add_tail(&watch->link, &queue->memstatus);
	return 0;
}

static int macho_memstatus_scan(struct macho_kqueue *queue, struct macho_kevent *out)
{
	struct macho_memstatus_watch *watch;

	list_for_each_entry(watch, &queue->memstatus, link) {
		enum macho_pressure_note_result result = macho_pressure_note_take(watch->note, out);

		if (result == MACHO_PRESSURE_NOTE_NONE)
			continue;
		if (result == MACHO_PRESSURE_NOTE_DROP)
			macho_memstatus_drop(watch);
		else if (out)
			list_move_tail(&watch->link, &queue->memstatus);
		return 1;
	}
	return 0;
}

struct macho_fs_watch {
	struct list_head qlink;
	struct list_head glink;
	struct macho_kqueue *queue;
	wait_queue_head_t wait;
	struct macho_kevent event;
	u32 fired;
	bool enabled;
};

static LIST_HEAD(fs_watches_global);
static DEFINE_SPINLOCK(fs_watches_lock);

void macho_fs_event_signal(u32 hint)
{
	struct macho_fs_watch *watch;
	unsigned long flags;

	if (!hint)
		return;
	spin_lock_irqsave(&fs_watches_lock, flags);
	if (!list_empty(&fs_watches_global)) {
		list_for_each_entry(watch, &fs_watches_global, glink) {
			if (!watch->event.fflags || (watch->event.fflags & hint)) {
				watch->fired |= hint;
				if (watch->queue) {
					if (watch->enabled)
						macho_kqueue_notify(watch->queue);
				} else {
					wake_up(&watch->wait);
				}
			}
		}
	}
	spin_unlock_irqrestore(&fs_watches_lock, flags);
}

struct macho_fs_watch *macho_fs_watch_attach(const struct macho_kevent *change,
					     wait_queue_entry_t *wait)
{
	struct macho_fs_watch *watch;
	unsigned long flags;

	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&watch->qlink);
	init_waitqueue_head(&watch->wait);
	watch->event = *change;
	watch->event.flags |= EV_CLEAR;
	watch->event.data = 0;
	watch->enabled = true;
	add_wait_queue(&watch->wait, wait);
	spin_lock_irqsave(&fs_watches_lock, flags);
	list_add_tail(&watch->glink, &fs_watches_global);
	spin_unlock_irqrestore(&fs_watches_lock, flags);
	return watch;
}

void macho_fs_watch_detach(struct macho_fs_watch *watch,
			   wait_queue_entry_t *wait)
{
	unsigned long flags;

	spin_lock_irqsave(&fs_watches_lock, flags);
	list_del(&watch->glink);
	spin_unlock_irqrestore(&fs_watches_lock, flags);
	if (wait)
		remove_wait_queue(&watch->wait, wait);
	kfree(watch);
}

bool macho_fs_watch_ready(struct macho_fs_watch *watch)
{
	return READ_ONCE(watch->fired) != 0;
}

bool macho_fs_watch_take(struct macho_fs_watch *watch, u32 *fflags)
{
	unsigned long flags;
	u32 fired;

	spin_lock_irqsave(&fs_watches_lock, flags);
	fired = watch->fired;
	watch->fired = 0;
	spin_unlock_irqrestore(&fs_watches_lock, flags);
	if (!fired)
		return false;
	*fflags = fired;
	return true;
}

void macho_fs_watch_set_notes(struct macho_fs_watch *watch, u32 fflags)
{
	unsigned long flags;

	spin_lock_irqsave(&fs_watches_lock, flags);
	watch->event.fflags = fflags;
	spin_unlock_irqrestore(&fs_watches_lock, flags);
}

static void macho_fs_drop(struct macho_fs_watch *watch)
{
	unsigned long flags;

	list_del(&watch->qlink);
	spin_lock_irqsave(&fs_watches_lock, flags);
	list_del(&watch->glink);
	spin_unlock_irqrestore(&fs_watches_lock, flags);
	kfree(watch);
}

static int macho_fs_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			    EV_ONESHOT | EV_CLEAR | EV_RECEIPT | EV_DISPATCH |
			    EV_UDATA_SPECIFIC;
	u16 flags = change->flags;
	struct macho_fs_watch *watch;
	unsigned long irqflags;
	bool ready = false;

	if ((flags & ~allowed) ||
	    ((flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE)))
		return -EINVAL;

	list_for_each_entry(watch, &queue->fs_watches, qlink) {
		if (watch->event.ident != change->ident ||
		    ((watch->event.flags ^ flags) & EV_UDATA_SPECIFIC) ||
		    ((flags & EV_UDATA_SPECIFIC) && watch->event.udata != change->udata))
			continue;
		if (flags & EV_DELETE) {
			macho_fs_drop(watch);
			return 0;
		}
		spin_lock_irqsave(&fs_watches_lock, irqflags);
		watch->event.fflags = change->fflags;
		watch->event.udata = change->udata;
		watch->event.qos = change->qos;
		if (flags & (EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC))
			watch->event.flags |= flags & (EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC);
		if (flags & EV_CLEAR)
			watch->fired = 0;
		if (flags & EV_DISABLE)
			watch->enabled = false;
		else if (flags & (EV_ENABLE | EV_ADD))
			watch->enabled = true;
		ready = watch->enabled && watch->fired;
		spin_unlock_irqrestore(&fs_watches_lock, irqflags);
		if (ready)
			macho_kqueue_notify(queue);
		return 0;
	}

	if (!(flags & EV_ADD) || (flags & EV_DELETE))
		return -ENOENT;
	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch)
		return -ENOMEM;
	watch->queue = queue;
	watch->event = *change;
	watch->event.flags = (flags & (EV_ADD | EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC)) |
			     EV_CLEAR;
	watch->event.data = 0;
	watch->enabled = !(flags & EV_DISABLE);
	list_add_tail(&watch->qlink, &queue->fs_watches);
	spin_lock_irqsave(&fs_watches_lock, irqflags);
	list_add_tail(&watch->glink, &fs_watches_global);
	spin_unlock_irqrestore(&fs_watches_lock, irqflags);
	return 0;
}

static int macho_fs_scan(struct macho_kqueue *queue, struct macho_kevent *out)
{
	struct macho_fs_watch *watch;
	unsigned long flags;

	list_for_each_entry(watch, &queue->fs_watches, qlink) {
		u32 fired;

		if (!watch->enabled)
			continue;
		spin_lock_irqsave(&fs_watches_lock, flags);
		fired = watch->fired;
		if (fired && out) {
			watch->fired = 0;
			if (watch->event.flags & EV_DISPATCH)
				watch->enabled = false;
		}
		spin_unlock_irqrestore(&fs_watches_lock, flags);
		if (!fired)
			continue;
		if (out) {
			*out = watch->event;
			out->flags &= EV_ONESHOT | EV_CLEAR | EV_DISPATCH | EV_UDATA_SPECIFIC;
			out->fflags = fired;
			out->data = 0;
			if (watch->event.flags & EV_ONESHOT)
				macho_fs_drop(watch);
			else
				list_move_tail(&watch->qlink, &queue->fs_watches);
		}
		return 1;
	}
	return 0;
}

void macho_proc_notify(struct task_struct *task, u32 note, int status)
{
	struct pid *pid = task_tgid(task);
	struct macho_proc_watch *watch;
	unsigned long flags;

	/*
	 * Exit uses tasklist_lock, which also orders it with registration.
	 * Fork and exec may precede a concurrently attaching watcher.
	 */
	if (hlist_empty(&proc_watches[hash_min((unsigned long)pid, HASH_BITS(proc_watches))]))
		return;
	spin_lock_irqsave(&proc_lock, flags);
	hash_for_each_possible(proc_watches, watch, hash, (unsigned long)pid) {
		u32 fired;

		if (watch->pid != pid || watch->exited)
			continue;
		fired = watch->event.fflags & note;
		if (note == MACHO_NOTE_EXIT) {
			watch->exited = true;
			fired |= watch->event.fflags & MACHO_NOTE_EXIT_DETAIL;
			if ((watch->event.fflags & MACHO_NOTE_EXITSTATUS) && status >= 0) {
				fired |= MACHO_NOTE_EXITSTATUS;
				watch->status = status;
			}
		}
		if (fired) {
			WRITE_ONCE(watch->fired, watch->fired | fired);
			if (watch->queue)
				macho_kqueue_notify(watch->queue);
			else
				wake_up(&watch->wait);
		}
	}
	spin_unlock_irqrestore(&proc_lock, flags);
}

static struct macho_proc_watch *macho_proc_find(struct macho_kqueue *queue,
					       const struct macho_kevent *change)
{
	struct macho_proc_watch *watch;

	list_for_each_entry(watch, &queue->procs, link)
		if (watch->event.ident == change->ident)
			return watch;
	return NULL;
}

void macho_proc_detach(struct macho_proc_watch *watch, wait_queue_entry_t *wait)
{
	spin_lock_irq(&proc_lock);
	hash_del(&watch->hash);
	spin_unlock_irq(&proc_lock);
	if (wait)
		remove_wait_queue(&watch->wait, wait);
	put_pid(watch->pid);
	kfree(watch);
}

static void macho_proc_drop(struct macho_kqueue *queue, struct macho_proc_watch *watch)
{
	list_del(&watch->link);
	queue->proc_count--;
	macho_proc_detach(watch, NULL);
}

static bool macho_proc_status_allowed(struct task_struct *task, u32 notes)
{
	bool child;

	if (!(notes & MACHO_NOTE_EXITSTATUS))
		return true;
	rcu_read_lock();
	child = same_thread_group(current, rcu_dereference(task->real_parent));
	rcu_read_unlock();
	return child || ptrace_may_access(task, PTRACE_MODE_READ_REALCREDS);
}

static struct macho_proc_watch *macho_proc_attach_watch(struct macho_kqueue *queue,
							const struct macho_kevent *change,
							wait_queue_entry_t *wait)
{
	struct macho_proc_watch *watch;
	struct task_struct *task;
	struct pid *pid;
	int error = -ESRCH;

	if (!change->ident || change->ident > INT_MAX)
		return ERR_PTR(-EINVAL);
	if (change->fflags & ~MACHO_PROC_NOTES)
		return ERR_PTR(-ENOTSUPP);
	pid = find_get_pid(change->ident);
	task = get_pid_task(pid, PIDTYPE_TGID);
	if (!task)
		goto put_pid;
	if (!macho_proc_status_allowed(task, change->fflags)) {
		error = -EACCES;
		goto put_task;
	}
	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch) {
		error = -ENOMEM;
		goto put_task;
	}
	watch->event = *change;
	watch->enabled = !(change->flags & EV_DISABLE);
	watch->pid = pid;
	watch->queue = queue;
	if (!queue) {
		init_waitqueue_head(&watch->wait);
		add_wait_queue(&watch->wait, wait);
	}
	read_lock(&tasklist_lock);
	if (pid_task(pid, PIDTYPE_TGID) == task &&
	    !(task->exit_state && thread_group_empty(task))) {
		spin_lock_irq(&proc_lock);
		hash_add(proc_watches, &watch->hash, (unsigned long)pid);
		spin_unlock_irq(&proc_lock);
		error = 0;
	}
	read_unlock(&tasklist_lock);
	put_task_struct(task);
	if (!error)
		return watch;
	if (!queue)
		remove_wait_queue(&watch->wait, wait);
	kfree(watch);
	goto put_pid;

put_task:
	put_task_struct(task);
put_pid:
	put_pid(pid);
	return ERR_PTR(error);
}

struct macho_proc_watch *macho_proc_attach(const struct macho_kevent *change,
					   wait_queue_entry_t *wait)
{
	return macho_proc_attach_watch(NULL, change, wait);
}

static int macho_proc_add(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	struct macho_proc_watch *watch;

	/* Guard the count representation without imposing a watch quota. */
	if (queue->proc_count == UINT_MAX)
		return -ENOMEM;
	watch = macho_proc_attach_watch(queue, change, NULL);
	if (IS_ERR(watch))
		return PTR_ERR(watch);
	list_add_tail(&watch->link, &queue->procs);
	queue->proc_count++;
	return 0;
}

static int macho_proc_check_notes(struct macho_proc_watch *watch, u32 notes)
{
	struct task_struct *task;
	bool allowed;

	if (notes & ~MACHO_PROC_NOTES)
		return -ENOTSUPP;
	if (!(notes & MACHO_NOTE_EXITSTATUS))
		return 0;
	task = get_pid_task(watch->pid, PIDTYPE_TGID);
	if (!task)
		return -ESRCH;
	allowed = macho_proc_status_allowed(task, notes);
	put_task_struct(task);
	return allowed ? 0 : -EACCES;
}

int macho_proc_set_notes(struct macho_proc_watch *watch, u32 notes)
{
	int error;

	if (notes == READ_ONCE(watch->event.fflags))
		return 0;
	error = macho_proc_check_notes(watch, notes);
	if (error)
		return error;
	spin_lock_irq(&proc_lock);
	WRITE_ONCE(watch->event.fflags, notes);
	spin_unlock_irq(&proc_lock);
	return 0;
}

static int macho_proc_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			    EV_ONESHOT | EV_CLEAR | EV_RECEIPT | EV_DISPATCH;
	struct macho_proc_watch *watch;
	u16 flags = change->flags;
	int error;

	if (!change->ident || change->ident > INT_MAX || (flags & ~allowed) ||
	    (flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE))
		return -EINVAL;
	if (change->fflags & ~MACHO_PROC_NOTES)
		return -ENOTSUPP;
	watch = macho_proc_find(queue, change);
	if (flags & EV_DELETE) {
		if (!watch)
			return -ENOENT;
		macho_proc_drop(queue, watch);
		return 0;
	}
	if (!watch)
		return flags & EV_ADD ? macho_proc_add(queue, change) : -ENOENT;

	if (flags & EV_ADD) {
		error = macho_proc_check_notes(watch, change->fflags);
		if (error)
			return error;
	}
	spin_lock_irq(&proc_lock);
	if (flags & EV_ADD)
		watch->event = *change;
	if (flags & (EV_ENABLE | EV_DISABLE))
		watch->enabled = flags & EV_ENABLE;
	if (watch->enabled && watch->fired)
		macho_kqueue_notify(queue);
	spin_unlock_irq(&proc_lock);
	return 0;
}

/* The caller holds proc_lock and has a pending notification. */
static void macho_proc_consume(struct macho_proc_watch *watch, struct macho_kevent *out)
{
	out->flags |= EV_CLEAR;
	out->fflags = watch->fired;
	out->data = watch->status;
	if (watch->exited)
		out->flags |= EV_EOF | EV_ONESHOT;
	WRITE_ONCE(watch->fired, 0);
	watch->status = 0;
}

bool macho_proc_ready(struct macho_proc_watch *watch)
{
	return READ_ONCE(watch->fired) != 0;
}

bool macho_proc_take(struct macho_proc_watch *watch, struct macho_kevent *out)
{
	bool ready;

	spin_lock_irq(&proc_lock);
	ready = watch->fired != 0;
	if (ready)
		macho_proc_consume(watch, out);
	spin_unlock_irq(&proc_lock);
	return ready;
}

static int macho_proc_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	struct macho_proc_watch *watch;
	bool drop = false;
	int ready = 0;

	if (likely(list_empty(&queue->procs)))
		return 0;
	spin_lock_irq(&proc_lock);
	list_for_each_entry(watch, &queue->procs, link) {
		if (!watch->enabled || !watch->fired || (scan && watch->legacy_seen == scan))
			continue;
		ready = 1;
		if (!out)
			break;
		watch->legacy_seen = scan;
		*out = watch->event;
		out->flags &= EV_ADD | EV_ONESHOT | EV_DISPATCH | EV_RECEIPT;
		macho_proc_consume(watch, out);
		if (out->flags & EV_DISPATCH)
			watch->enabled = false;
		drop = out->flags & EV_ONESHOT;
		break;
	}
	spin_unlock_irq(&proc_lock);
	if (drop)
		macho_proc_drop(queue, watch);
	return ready;
}

#define VNODE_NOTE_DELETE	0x01U
#define VNODE_NOTE_WRITE	0x02U
#define VNODE_NOTE_EXTEND	0x04U
#define VNODE_NOTE_ATTRIB	0x08U
#define VNODE_NOTE_LINK		0x10U
#define VNODE_NOTE_RENAME		0x0020U
#define VNODE_NOTE_REVOKE		0x0040U
#define VNODE_NOTE_NONE			0x0080U
#define VNODE_NOTE_FUNLOCK		0x0100U
#define VNODE_NOTE_LEASE_DOWNGRADE	0x0200U
#define VNODE_NOTE_LEASE_RELEASE	0x0400U
#define VNODE_NOTES			0x07ffU
#define VNODE_DIRENT_EVENTS	(FS_CREATE | FS_DELETE | FS_MOVED_FROM | FS_MOVED_TO)
#define VNODE_FS_EVENTS		(FS_MODIFY | FS_ATTRIB | FS_DELETE_SELF | FS_MOVE_SELF | FS_UNMOUNT)

struct macho_vnode_fsmark {
	struct fsnotify_mark mark;
	struct work_struct close_work;
	struct macho_vnode_watch *watch;
	struct macho_vnode_fsmark *revoke_next;
};

struct macho_vnode_watch {
	refcount_t refs;
	struct macho_vnode_fsmark *fsmark;
	struct hlist_node fd_link;
	struct hlist_node inode_link;
	wait_queue_head_t wait;
	struct files_struct *files;
	struct file *file;
	struct inode *inode;
	unsigned int fd, nlink;
	loff_t size;
	u32 notes, pending;
};

static void macho_vnode_watch_put(struct macho_vnode_watch *watch)
{
	if (refcount_dec_and_test(&watch->refs))
		kfree(watch);
}

/* file_lock precedes vnode_lock. Callbacks never take the workloop mutex. */
static DEFINE_SPINLOCK(vnode_lock);
static DEFINE_HASHTABLE(vnode_watches, 8);
static DEFINE_HASHTABLE(vnode_inode_watches, 8);
static DEFINE_MUTEX(vnode_group_lock);
static struct fsnotify_group *vnode_group;

static int macho_vnode_event(struct fsnotify_mark *mark, u32 mask,
			     struct inode *inode, struct inode *dir,
			     const struct qstr *name, u32 cookie)
{
	struct macho_vnode_fsmark *fm = container_of(mark, struct macho_vnode_fsmark, mark);
	struct macho_vnode_watch *watch = fm->watch;
	struct inode *watched;
	u32 notes = 0;

	spin_lock(&vnode_lock);
	if (!watch->file || !watch->inode)
		goto unlock;

	watched = watch->inode;
	if (mask & (FS_MODIFY | VNODE_DIRENT_EVENTS))
		notes |= VNODE_NOTE_WRITE;
	if ((mask & FS_MODIFY) && S_ISREG(watched->i_mode)) {
		loff_t size = i_size_read(watched);

		if (size > watch->size)
			notes |= VNODE_NOTE_EXTEND;
		watch->size = size;
	}
	if (mask & (FS_ATTRIB | VNODE_DIRENT_EVENTS)) {
		unsigned int nlink = READ_ONCE(watched->i_nlink);

		if (mask & FS_ATTRIB)
			notes |= VNODE_NOTE_ATTRIB;
		if (nlink != watch->nlink) {
			notes |= VNODE_NOTE_LINK;
			if (!nlink)
				notes |= VNODE_NOTE_DELETE;
			watch->nlink = nlink;
		}
	}
	if (mask & FS_DELETE_SELF)
		notes |= VNODE_NOTE_DELETE;
	if (mask & FS_MOVE_SELF)
		notes |= VNODE_NOTE_RENAME;
	if (mask & FS_UNMOUNT)
		notes |= VNODE_NOTE_REVOKE;
	notes &= watch->notes;
	if (notes & ~watch->pending) {
		WRITE_ONCE(watch->pending, watch->pending | notes);
		wake_up(&watch->wait);
	}
unlock:
	spin_unlock(&vnode_lock);
	return 0;
}

static void macho_vnode_free_mark(struct fsnotify_mark *mark)
{
	struct macho_vnode_fsmark *fm = container_of(mark, struct macho_vnode_fsmark, mark);

	macho_vnode_watch_put(fm->watch);
	kfree(fm);
}

static const struct fsnotify_ops macho_vnode_ops = {
	.handle_inode_event = macho_vnode_event,
	.free_mark = macho_vnode_free_mark,
};

static void macho_vnode_close_work(struct work_struct *work)
{
	struct macho_vnode_fsmark *fm =
		container_of(work, struct macho_vnode_fsmark, close_work);

	fsnotify_destroy_mark(&fm->mark, fm->mark.group);
	fsnotify_put_mark(&fm->mark);
}

static void macho_vnode_close_fd(struct files_struct *files, unsigned int fd,
				 struct file *file)
{
	struct macho_vnode_watch *watch;
	struct hlist_node *next;

	if (hlist_empty(&vnode_watches[hash_min((unsigned long)file, HASH_BITS(vnode_watches))]))
		return;
	spin_lock(&vnode_lock);
	hash_for_each_possible_safe(vnode_watches, watch, next, fd_link, (unsigned long)file) {
		struct macho_vnode_fsmark *fm;

		if (watch->files != files || watch->fd != fd || watch->file != file)
			continue;
		hash_del(&watch->fd_link);
		if (!hlist_unhashed(&watch->inode_link))
			hlist_del_init(&watch->inode_link);
		WRITE_ONCE(watch->file, NULL);
		WRITE_ONCE(watch->inode, NULL);
		WRITE_ONCE(watch->pending, 0);
		fm = watch->fsmark;
		watch->fsmark = NULL;
		/* The close hook can run with file_lock held. */
		if (fm)
			schedule_work(&fm->close_work);
		wake_up(&watch->wait);
	}
	spin_unlock(&vnode_lock);
}

void macho_vnode_revoke_fd(struct files_struct *files, unsigned int fd,
			   struct file *old_file, struct file *new_file,
			   struct macho_vnode_fsmark **detached_head)
{
	struct macho_vnode_watch *watch;
	struct hlist_node *next;

	if (hlist_empty(&vnode_watches[hash_min((unsigned long)old_file, HASH_BITS(vnode_watches))]))
		return;
	spin_lock(&vnode_lock);
	hash_for_each_possible_safe(vnode_watches, watch, next, fd_link, (unsigned long)old_file) {
		struct macho_vnode_fsmark *fm;
		u32 rev;

		if (watch->files != files || watch->fd != fd || watch->file != old_file)
			continue;
		hash_del(&watch->fd_link);
		if (!hlist_unhashed(&watch->inode_link))
			hlist_del_init(&watch->inode_link);
		WRITE_ONCE(watch->file, new_file);
		WRITE_ONCE(watch->inode, NULL);
		hash_add(vnode_watches, &watch->fd_link, (unsigned long)new_file);
		fm = watch->fsmark;
		watch->fsmark = NULL;
		if (fm) {
			fm->revoke_next = *detached_head;
			*detached_head = fm;
		}
		rev = VNODE_NOTE_REVOKE & watch->notes;
		if (rev & ~watch->pending)
			WRITE_ONCE(watch->pending, watch->pending | rev);
		wake_up(&watch->wait);
	}
	spin_unlock(&vnode_lock);
}

void macho_vnode_flush_revoked_marks(struct macho_vnode_fsmark *head)
{
	while (head) {
		struct macho_vnode_fsmark *fm = head;

		head = fm->revoke_next;
		fsnotify_destroy_mark(&fm->mark, fm->mark.group);
		fsnotify_put_mark(&fm->mark);
	}
}

void macho_vnode_notify_inode(struct inode *inode, u32 notes)
{
	struct macho_vnode_watch *watch;
	unsigned long flags;
	u32 masked;

	if (!inode || !notes ||
	    likely(!READ_ONCE(inode->i_fsnotify_marks) || !READ_ONCE(vnode_group)))
		return;
	spin_lock_irqsave(&vnode_lock, flags);
	hash_for_each_possible(vnode_inode_watches, watch, inode_link, (unsigned long)inode) {
		if (watch->inode != inode || !watch->file)
			continue;
		masked = notes & watch->notes;
		if (masked & ~watch->pending) {
			WRITE_ONCE(watch->pending, watch->pending | masked);
			wake_up(&watch->wait);
		}
	}
	spin_unlock_irqrestore(&vnode_lock, flags);
}

struct macho_vnode_watch *macho_vnode_attach(unsigned int fd, u32 notes,
					   wait_queue_entry_t *wait)
{
	struct files_struct *files = current->files;
	struct macho_vnode_watch *watch;
	struct fsnotify_group *group;
	u32 mask = VNODE_FS_EVENTS;
	unsigned long sb_magic;
	struct inode *inode;
	struct file *file;
	int err;

	if (notes & ~VNODE_NOTES)
		return ERR_PTR(-EOPNOTSUPP);
	/* Darwin O_SYMLINK may be represented by a Linux O_PATH symlink fd. */
	file = fget_raw(fd);
	if (!file)
		return ERR_PTR(-EBADF);
	inode = file_inode(file);
	sb_magic = file->f_path.mnt ? file->f_path.mnt->mnt_sb->s_magic : 0;
	if (sb_magic == PIPEFS_MAGIC || sb_magic == SOCKFS_MAGIC ||
	    sb_magic == ANON_INODE_FS_MAGIC) {
		err = -EINVAL;
		goto put_file;
	}
	if (S_ISDIR(inode->i_mode))
		mask |= VNODE_DIRENT_EVENTS;
	if ((file->f_mode & FMODE_PATH) && !S_ISLNK(inode->i_mode)) {
		err = -EBADF;
		goto put_file;
	}
	err = security_path_notify(&file->f_path, mask, FSNOTIFY_OBJ_TYPE_INODE);
	if (err)
		goto put_file;

	mutex_lock(&vnode_group_lock);
	group = vnode_group;
	if (!group) {
		group = fsnotify_alloc_group(&macho_vnode_ops, FSNOTIFY_GROUP_DUPS);
		if (!IS_ERR(group))
			WRITE_ONCE(vnode_group, group);
	}
	mutex_unlock(&vnode_group_lock);
	if (IS_ERR(group)) {
		err = PTR_ERR(group);
		goto put_file;
	}

	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch) {
		err = -ENOMEM;
		goto put_file;
	}
	{
		struct macho_vnode_fsmark *fm = kzalloc_obj(*fm, GFP_KERNEL_ACCOUNT);

		if (!fm) {
			kfree(watch);
			err = -ENOMEM;
			goto put_file;
		}
		refcount_set(&watch->refs, 2);
		watch->fsmark = fm;
		INIT_HLIST_NODE(&watch->fd_link);
		INIT_HLIST_NODE(&watch->inode_link);
		init_waitqueue_head(&watch->wait);
		watch->fd = fd;
		watch->files = files;
		watch->file = file;
		watch->inode = inode;
		watch->notes = notes;
		watch->size = i_size_read(inode);
		watch->nlink = READ_ONCE(inode->i_nlink);

		fm->watch = watch;
		INIT_WORK(&fm->close_work, macho_vnode_close_work);
		fsnotify_init_mark(&fm->mark, group);
		fm->mark.mask = mask;
		fm->mark.flags |= FSNOTIFY_MARK_FLAG_NO_IREF;
		err = fsnotify_add_inode_mark(&fm->mark, inode, 0);
		if (err) {
			watch->fsmark = NULL;
			fsnotify_put_mark(&fm->mark);
			macho_vnode_watch_put(watch);
			goto put_file;
		}
	}

	spin_lock(&files->file_lock);
	if (!darwin_files_ensure_fdtable(files)) {
		spin_unlock(&files->file_lock);
		err = -ENOMEM;
		macho_vnode_detach(watch, NULL);
		goto put_file;
	}
	if (files_lookup_fd_locked(files, fd) != file) {
		spin_unlock(&files->file_lock);
		err = -EBADF;
		macho_vnode_detach(watch, NULL);
		goto put_file;
	}
	darwin_set_fd_watched_locked(files, fd);
	spin_lock(&vnode_lock);
	add_wait_queue(&watch->wait, wait);
	hash_add(vnode_watches, &watch->fd_link, (unsigned long)file);
	hash_add(vnode_inode_watches, &watch->inode_link, (unsigned long)inode);
	spin_unlock(&vnode_lock);
	spin_unlock(&files->file_lock);
	fput(file);
	return watch;

put_file:
	fput(file);
	return ERR_PTR(err);
}

void macho_vnode_detach(struct macho_vnode_watch *watch, wait_queue_entry_t *wait)
{
	struct macho_vnode_fsmark *fm;

	spin_lock(&vnode_lock);
	if (!hlist_unhashed(&watch->fd_link))
		hash_del(&watch->fd_link);
	if (!hlist_unhashed(&watch->inode_link))
		hlist_del_init(&watch->inode_link);
	WRITE_ONCE(watch->file, NULL);
	WRITE_ONCE(watch->inode, NULL);
	fm = watch->fsmark;
	watch->fsmark = NULL;
	if (wait)
		remove_wait_queue(&watch->wait, wait);
	spin_unlock(&vnode_lock);
	if (fm) {
		fsnotify_destroy_mark(&fm->mark, fm->mark.group);
		fsnotify_put_mark(&fm->mark);
	}
	macho_vnode_watch_put(watch);
}

bool macho_vnode_ready(struct macho_vnode_watch *watch)
{
	return READ_ONCE(watch->pending) != 0;
}

bool macho_vnode_closed(struct macho_vnode_watch *watch)
{
	return !READ_ONCE(watch->file);
}

int macho_vnode_take(struct macho_vnode_watch *watch, u32 *notes, bool clear)
{
	int ready;

	spin_lock(&vnode_lock);
	if (watch->file) {
		*notes = watch->pending;
		if (clear)
			WRITE_ONCE(watch->pending, 0);
		ready = *notes != 0;
	} else {
		ready = -EBADF;
	}
	spin_unlock(&vnode_lock);
	return ready;
}

void macho_vnode_clear(struct macho_vnode_watch *watch)
{
	spin_lock(&vnode_lock);
	WRITE_ONCE(watch->pending, 0);
	spin_unlock(&vnode_lock);
}

int macho_vnode_set_notes(struct macho_vnode_watch *watch, u32 notes)
{
	if (notes & ~VNODE_NOTES)
		return -EOPNOTSUPP;
	spin_lock(&vnode_lock);
	watch->notes = notes;
	spin_unlock(&vnode_lock);
	return 0;
}

struct macho_kqueue_vnode {
	struct list_head link;
	struct macho_kqueue *queue;
	wait_queue_entry_t wait;
	struct macho_vnode_watch *vnode;
	struct macho_kevent event;
	u64 last_scan;
	bool enabled, defer_delete;
};

static int macho_kqueue_vnode_wake(wait_queue_entry_t *entry, unsigned int mode,
				   int sync, void *key)
{
	struct macho_kqueue_vnode *kv = container_of(entry, struct macho_kqueue_vnode, wait);

	macho_kqueue_notify(kv->queue);
	return 0;
}

static void macho_kqueue_vnode_drop(struct macho_kqueue_vnode *kv)
{
	list_del(&kv->link);
	if (kv->vnode)
		macho_vnode_detach(kv->vnode, &kv->wait);
	kfree(kv);
}

static int macho_kqueue_vnode_change(struct macho_kqueue *queue,
				     const struct macho_kevent *change)
{
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			    EV_ONESHOT | EV_CLEAR | EV_RECEIPT | EV_DISPATCH2 |
			    EV_VANISHED;
	u16 flags = change->flags;
	struct macho_kqueue_vnode *kv;
	int err;

	if (change->ident > INT_MAX)
		return -EBADF;
	if ((flags & ~allowed) ||
	    ((flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE)) ||
	    change->xflags || change->data ||
	    memchr_inv(change->ext, 0, sizeof(change->ext)) ||
	    ((flags & EV_VANISHED) &&
	     (flags & (EV_ADD | EV_DISPATCH2)) != (EV_ADD | EV_DISPATCH2)))
		return -EINVAL;

	list_for_each_entry(kv, &queue->vnodes, link) {
		if (kv->event.ident != change->ident ||
		    ((kv->event.flags ^ flags) & EV_UDATA_SPECIFIC) ||
		    ((flags & EV_UDATA_SPECIFIC) && kv->event.udata != change->udata))
			continue;
		if (flags & EV_DELETE) {
			if (!kv->enabled &&
			    (kv->event.flags & EV_DISPATCH2) == EV_DISPATCH2 &&
			    !(flags & EV_ENABLE)) {
				kv->defer_delete = true;
				return -EINPROGRESS;
			}
			macho_kqueue_vnode_drop(kv);
			return 0;
		}
		if (!kv->defer_delete) {
			if ((flags & EV_ADD) || change->fflags) {
				err = macho_vnode_set_notes(kv->vnode, change->fflags);
				if (err)
					return err;
				kv->event.fflags = change->fflags;
			}
			if (!(kv->event.flags & EV_UDATA_SPECIFIC))
				kv->event.udata = change->udata;
			kv->event.qos = change->qos;
			kv->event.flags |= flags & (EV_ONESHOT | EV_CLEAR |
						    EV_DISPATCH2 | EV_VANISHED);
			if (flags & EV_CLEAR)
				macho_vnode_clear(kv->vnode);
		}
		if (flags & EV_DISABLE)
			kv->enabled = false;
		else if (flags & EV_ENABLE)
			kv->enabled = true;
		if (kv->enabled &&
		    (kv->defer_delete || macho_vnode_ready(kv->vnode) ||
		     macho_vnode_closed(kv->vnode)))
			macho_kqueue_notify(queue);
		return 0;
	}

	if (!(flags & EV_ADD) || (flags & EV_DELETE))
		return -ENOENT;
	kv = kzalloc_obj(*kv, GFP_KERNEL_ACCOUNT);
	if (!kv)
		return -ENOMEM;
	kv->queue = queue;
	init_waitqueue_func_entry(&kv->wait, macho_kqueue_vnode_wake);
	kv->vnode = macho_vnode_attach((unsigned int)change->ident, change->fflags, &kv->wait);
	if (IS_ERR(kv->vnode)) {
		err = PTR_ERR(kv->vnode);
		kfree(kv);
		return err;
	}
	kv->event = *change;
	kv->event.flags = flags & (EV_ADD | EV_ONESHOT | EV_CLEAR | EV_DISPATCH2 | EV_VANISHED);
	kv->event.data = 0;
	kv->enabled = !(flags & EV_DISABLE);
	list_add_tail(&kv->link, &queue->vnodes);
	return 0;
}

static int macho_kqueue_vnode_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	struct macho_kqueue_vnode *kv, *next;

	list_for_each_entry_safe(kv, next, &queue->vnodes, link) {
		u32 notes = 0;
		int ready;

		if (macho_vnode_closed(kv->vnode) && !kv->defer_delete &&
		    (kv->event.flags & (EV_VANISHED | EV_DISPATCH2)) !=
		    (EV_VANISHED | EV_DISPATCH2)) {
			macho_kqueue_vnode_drop(kv);
			continue;
		}
		if (!kv->enabled || (scan && kv->last_scan == scan))
			continue;
		if (kv->defer_delete) {
			if (out) {
				*out = (struct macho_kevent){
					.ident = kv->event.ident,
					.filter = EVFILT_VNODE,
					.flags = EV_DISPATCH2 | EV_ONESHOT | EV_DELETE,
					.qos = kv->event.qos,
					.udata = kv->event.udata,
				};
				macho_kqueue_vnode_drop(kv);
			}
			return 1;
		}
		ready = macho_vnode_take(kv->vnode, &notes,
					 out && (kv->event.flags & EV_CLEAR));
		if (!ready)
			continue;
		if (ready < 0) {
			if (out) {
				*out = (struct macho_kevent){
					.ident = kv->event.ident,
					.filter = EVFILT_VNODE,
					.flags = EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED,
					.qos = kv->event.qos,
					.udata = kv->event.udata,
				};
				macho_kqueue_vnode_drop(kv);
			}
			return 1;
		}
		if (out) {
			*out = kv->event;
			out->flags &= EV_ADD | EV_ONESHOT | EV_CLEAR | EV_DISPATCH2;
			out->fflags = notes;
			out->data = 0;
			if (kv->event.flags & EV_ONESHOT) {
				macho_kqueue_vnode_drop(kv);
			} else {
				if (kv->event.flags & EV_DISPATCH)
					kv->enabled = false;
				kv->last_scan = scan;
				list_move_tail(&kv->link, &queue->vnodes);
			}
		}
		return 1;
	}
	return 0;
}

#define EV_POLL				0x1000U
#define EV_OOBAND			0x2000U

#define NOTE_CONNRESET			0x00000001U
#define NOTE_READCLOSED			0x00000002U
#define NOTE_WRITECLOSED		0x00000004U
#define NOTE_TIMEOUT			0x00000008U
#define NOTE_NOSRCADDR			0x00000010U
#define NOTE_IFDENIED			0x00000020U
#define NOTE_SUSPEND			0x00000040U
#define NOTE_RESUME			0x00000080U
#define NOTE_CONNECTED			0x00000800U
#define NOTE_DISCONNECTED		0x00001000U
#define EVFILT_SOCK_LEVEL_MASK		(NOTE_READCLOSED | NOTE_WRITECLOSED | \
					 NOTE_SUSPEND | NOTE_RESUME | \
					 NOTE_CONNECTED | NOTE_DISCONNECTED)

struct macho_read_watch {
	struct list_head link;
	struct hlist_node queue_hash;
	struct list_head ready_link;
	struct hlist_node hash;
	struct macho_kqueue *queue;
	struct wait_queue_entry *notify;
	struct files_struct *files;
	struct file *file;
	struct socket *sock;
	wait_queue_head_t *wait;
	wait_queue_entry_t wake;
	struct macho_kevent event;
	u64 legacy_seen, clear_seen;
	atomic64_t activations;
	unsigned int fd;
	u32 sock_delivered;
	bool enabled, ready_queued, regfile;
	bool udp, pty, tcp, unix_dgram, unix_stream, anon_poll, pipe_neutered;
};

/* file_lock precedes read_lock; every fd close detaches before dropping its file. */
static DEFINE_HASHTABLE(read_watches, 10);
static DEFINE_SPINLOCK(read_lock);

static u64 macho_read_watch_key(s16 filter, u64 ident)
{
	return ident ^ ((u64)(u16)filter << 32);
}

static void macho_read_enqueue_ready(struct macho_kqueue *queue,
				     struct macho_read_watch *watch, bool tail)
{
	unsigned long flags;

	if (watch->regfile)
		return;
	spin_lock_irqsave(&queue->ready_lock, flags);
	if (!watch->ready_queued && (watch->enabled || !READ_ONCE(watch->file))) {
		if (tail)
			list_add_tail(&watch->ready_link, &queue->ready_reads);
		else
			list_add(&watch->ready_link, &queue->ready_reads);
		watch->ready_queued = true;
	}
	spin_unlock_irqrestore(&queue->ready_lock, flags);
}

static void macho_read_unhook(struct macho_read_watch *watch)
{
	lockdep_assert_held(&read_lock);
	if (!watch->file)
		return;
	hash_del(&watch->hash);
	if (watch->wait)
		remove_wait_queue(watch->wait, &watch->wake);
	WRITE_ONCE(watch->file, NULL);
}

void macho_kqueue_close_fd(struct files_struct *files, unsigned int fd, struct file *file)
{
	struct macho_read_watch *watch;
	struct hlist_node *next;

	macho_vnode_close_fd(files, fd, file);
	if (hlist_empty(&read_watches[hash_min((unsigned long)file, HASH_BITS(read_watches))]))
		return;
	spin_lock(&read_lock);
	hash_for_each_possible_safe(read_watches, watch, next, hash, (unsigned long)file) {
		if (watch->files == files && watch->fd == fd && watch->file == file) {
			struct macho_kqueue *queue = watch->queue;

			macho_read_unhook(watch);
			if (queue) {
				unsigned long irqflags;
				bool notify;

				spin_lock_irqsave(&queue->ready_lock, irqflags);
				if (!watch->regfile && !watch->ready_queued) {
					list_add_tail(&watch->ready_link, &queue->ready_reads);
					watch->ready_queued = true;
				}
				notify = watch->enabled ||
					 (queue->manager_wait && (watch->event.flags & EV_VANISHED));
				spin_unlock_irqrestore(&queue->ready_lock, irqflags);
				if (notify)
					macho_kqueue_notify(queue);
			} else {
				watch->notify->func(watch->notify, TASK_NORMAL, 0, NULL);
			}
		}
	}
	spin_unlock(&read_lock);
}

void macho_read_detach(struct macho_read_watch *watch)
{
	spin_lock(&read_lock);
	macho_read_unhook(watch);
	spin_unlock(&read_lock);
	kfree(watch);
}

static void macho_read_drop(struct macho_kqueue *queue, struct macho_read_watch *watch)
{
	unsigned long flags;

	spin_lock(&read_lock);
	macho_read_unhook(watch);
	spin_unlock(&read_lock);
	if (watch->regfile) {
		list_del_init(&watch->ready_link);
	} else {
		spin_lock_irqsave(&queue->ready_lock, flags);
		watch->enabled = false;
		list_del_init(&watch->ready_link);
		watch->ready_queued = false;
		spin_unlock_irqrestore(&queue->ready_lock, flags);
	}
	hash_del(&watch->queue_hash);
	list_del(&watch->link);
	queue->read_count--;
	kfree(watch);
}

#define MACHO_READ_EVENTS  (EPOLLIN | EPOLLRDNORM | EPOLLPRI | EPOLLRDBAND | \
			    EPOLLERR | EPOLLHUP | EPOLLRDHUP)
#define MACHO_WRITE_EVENTS (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND | EPOLLERR | EPOLLHUP)
#define MACHO_SOCK_EVENTS  (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_TTY)
struct wait_queue_head *tty_macho_pty_write_wait(struct file *file);
unsigned int tty_macho_pty_write_room(struct file *file, bool *hung_up);
#else
static inline struct wait_queue_head *tty_macho_pty_write_wait(struct file *file)
{
	return NULL;
}
static inline unsigned int tty_macho_pty_write_room(struct file *file, bool *hung_up)
{
	if (hung_up)
		*hung_up = false;
	return 0;
}
#endif

struct macho_poll_capture {
	poll_table pt;
	wait_queue_head_t *wait;
};

static void macho_poll_capture_proc(struct file *file, wait_queue_head_t *whead,
				    poll_table *pt)
{
	struct macho_poll_capture *cap = container_of(pt, struct macho_poll_capture, pt);

	if (!cap->wait)
		cap->wait = whead;
}

static int macho_read_wake(wait_queue_entry_t *entry, unsigned int mode, int sync, void *key)
{
	struct macho_read_watch *watch = container_of(entry, struct macho_read_watch, wake);
	__poll_t wanted = watch->event.filter == EVFILT_WRITE ? MACHO_WRITE_EVENTS :
			  watch->event.filter == EVFILT_SOCK ? MACHO_SOCK_EVENTS :
			  MACHO_READ_EVENTS;

	if (!key || (key_to_poll(key) & wanted)) {
		struct macho_kqueue *queue = watch->queue;

		atomic64_inc(&watch->activations);
		if (queue) {
			unsigned long flags;
			bool notify = false;

			spin_lock_irqsave(&queue->ready_lock, flags);
			if (watch->enabled) {
				if (!watch->ready_queued) {
					list_add_tail(&watch->ready_link, &queue->ready_reads);
					watch->ready_queued = true;
				}
				notify = true;
			}
			spin_unlock_irqrestore(&queue->ready_lock, flags);
			if (notify)
				macho_kqueue_notify(queue);
		} else {
			watch->notify->func(watch->notify, TASK_NORMAL, 0, NULL);
		}
	}
	return 0;
}

void macho_read_touch(struct macho_read_watch *watch, const struct macho_kevent *change)
{
	if (!watch)
		return;
	if (change->filter == EVFILT_SOCK)
		watch->sock_delivered &= (change->fflags & EVFILT_SOCK_LEVEL_MASK);
	if (!(change->flags & EV_DISABLE))
		atomic64_inc(&watch->activations);
}

static bool macho_read_sample(struct macho_read_watch *watch, struct file *file,
			      const struct macho_kevent *config, struct macho_kevent *out);

static struct macho_read_watch *
macho_read_attach_watch(struct macho_kqueue *queue, const struct macho_kevent *change,
			wait_queue_entry_t *notify, bool *ready_out)
{
	unsigned int fd = change->ident;
	struct files_struct *files = current->files;
	struct macho_read_watch *watch;
	struct socket *sock;
	struct pipe_inode_info *pipe;
	wait_queue_head_t *wait = NULL;
	struct file *file;
	s16 filter = change->filter;
	bool tcp = false, udp = false, unix_dgram = false, unix_stream = false;
	bool pty = false, anon_poll = false, regfile = false, pipe_neutered = false;
	int ret;

	if (change->ident > INT_MAX)
		return ERR_PTR(-EBADF);
	if (!macho_is_io_filter(filter))
		return ERR_PTR(-EINVAL);
	file = fget(fd);
	if (!file)
		return ERR_PTR(-EBADF);
	sock = IS_ENABLED(CONFIG_NET) ? sock_from_file(file) : NULL;
	pipe = get_pipe_info(file, false);

	if (sock && sock->sk) {
		u16 family = READ_ONCE(sock->ops)->family;

		udp = IS_ENABLED(CONFIG_INET) && sk_is_udp(sock->sk);
		tcp = IS_ENABLED(CONFIG_INET) && sk_is_tcp(sock->sk);
		unix_dgram = IS_ENABLED(CONFIG_UNIX) && family == AF_UNIX &&
			     sock->type == SOCK_DGRAM;
		unix_stream = IS_ENABLED(CONFIG_UNIX) && family == AF_UNIX &&
			      sock->type == SOCK_STREAM;
		wait = &sock->wq.wait;
	} else if (filter == EVFILT_SOCK) {
		ret = -EINVAL;
		goto put;
	} else if (pipe) {
		if (filter == EVFILT_WRITE) {
			wait = &pipe->wr_wait;
			if (!(file->f_mode & FMODE_WRITE))
				pipe_neutered = true;
		} else {
			wait = &pipe->rd_wait;
			if (!(file->f_mode & FMODE_READ))
				pipe_neutered = true;
		}
	} else if (filter == EVFILT_READ) {
		wait = tty_macho_pty_read_wait(file);
		if (wait)
			pty = true;
	} else if (filter == EVFILT_WRITE) {
		wait = tty_macho_pty_write_wait(file);
		if (wait)
			pty = true;
	}
	if (!wait && filter != EVFILT_SOCK && file_can_poll(file) &&
	    file_inode(file)->i_sb->s_magic == 0x09041934 /* ANON_INODE_FS_MAGIC */) {
		struct macho_poll_capture cap = {};

		init_poll_funcptr(&cap.pt, macho_poll_capture_proc);
		vfs_poll(file, &cap.pt);
		if (cap.wait) {
			wait = cap.wait;
			anon_poll = true;
		}
	}
	if (!wait && filter != EVFILT_SOCK && !notify && (!queue || !queue->manager_wait) &&
	    S_ISREG(file_inode(file)->i_mode) && !(file->f_mode & FMODE_PATH))
		regfile = true;

	if ((!wait && !regfile) ||
	    (!pipe_neutered &&
	     ((filter == EVFILT_READ && !(file->f_mode & FMODE_READ)) ||
	      (filter == EVFILT_WRITE && !(file->f_mode & FMODE_WRITE))))) {
		ret = notify ? -EOPNOTSUPP : -EINVAL;
		goto put;
	}
	if (pipe && !pipe_neutered && filter == EVFILT_READ &&
	    unlikely(!READ_ONCE(pipe->pseudo_edgetrigger)))
		WRITE_ONCE(pipe->pseudo_edgetrigger, true);

	watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
	if (!watch) {
		ret = -ENOMEM;
		goto put;
	}
	INIT_LIST_HEAD(&watch->ready_link);
	INIT_HLIST_NODE(&watch->queue_hash);
	watch->queue = queue;
	watch->notify = notify;
	watch->files = files;
	watch->file = file;
	watch->sock = sock;
	watch->fd = fd;
	watch->wait = wait;
	watch->event = *change;
	watch->enabled = !(change->flags & EV_DISABLE);
	watch->regfile = regfile;
	watch->udp = udp;
	watch->pty = pty;
	watch->unix_dgram = unix_dgram;
	watch->unix_stream = unix_stream;
	watch->tcp = tcp;
	watch->anon_poll = anon_poll;
	watch->pipe_neutered = pipe_neutered;
	atomic64_set(&watch->activations, 1);
	init_waitqueue_func_entry(&watch->wake, macho_read_wake);

	spin_lock(&files->file_lock);
	if (!darwin_files_ensure_fdtable(files)) {
		spin_unlock(&files->file_lock);
		kfree(watch);
		ret = -ENOMEM;
		goto put;
	}
	if (files_lookup_fd_locked(files, fd) != file) {
		spin_unlock(&files->file_lock);
		kfree(watch);
		ret = -EBADF;
		goto put;
	}
	darwin_set_fd_watched_locked(files, fd);
	spin_lock(&read_lock);
	if (watch->wait)
		add_wait_queue(watch->wait, &watch->wake);
	hash_add(read_watches, &watch->hash, (unsigned long)file);
	spin_unlock(&read_lock);
	spin_unlock(&files->file_lock);
	if (ready_out && watch->enabled)
		*ready_out = macho_read_sample(watch, file,
					       queue && queue->manager_wait && !watch->pty ?
					       &watch->event : NULL, NULL);
	fput(file);
	return watch;
put:
	fput(file);
	return ERR_PTR(ret);
}

struct macho_read_watch *macho_read_attach(const struct macho_kevent *change,
					   wait_queue_entry_t *notify)
{
	return macho_read_attach_watch(NULL, change, notify, NULL);
}

static bool macho_read_watch_check_ready(struct macho_kqueue *queue,
					 struct macho_read_watch *watch)
{
	struct file *file;
	bool ready;

	spin_lock(&read_lock);
	file = watch->file;
	if (file)
		get_file(file);
	spin_unlock(&read_lock);
	if (!file)
		return false;
	ready = macho_read_sample(watch, file,
				  queue->manager_wait && !watch->pty ? &watch->event : NULL,
				  NULL);
	fput(file);
	return ready && READ_ONCE(watch->file);
}

static void macho_read_reap_closed(struct macho_kqueue *queue)
{
	struct macho_read_watch *watch, *next;

	list_for_each_entry_safe(watch, next, &queue->reads, link) {
		if (!READ_ONCE(watch->file) &&
		    !(queue->manager_wait && (watch->event.flags & EV_VANISHED)))
			macho_read_drop(queue, watch);
	}
}

static int macho_read_add(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	struct macho_read_watch *watch;
	bool ready = false;

	if (queue->read_count >= MACHO_READ_LIMIT) {
		macho_read_reap_closed(queue);
		if (queue->read_count >= MACHO_READ_LIMIT)
			return -ENOMEM;
	}
	watch = macho_read_attach_watch(queue, change, NULL, &ready);
	if (IS_ERR(watch))
		return PTR_ERR(watch);
	list_add_tail(&watch->link, &queue->reads);
	hash_add(queue->read_hash, &watch->queue_hash,
		 macho_read_watch_key(watch->event.filter, watch->fd));
	queue->read_count++;
	if (watch->regfile) {
		if (watch->enabled) {
			list_add_tail(&watch->ready_link, &queue->always_ready_reads);
			if (ready)
				macho_kqueue_notify(queue);
		}
	} else if (watch->enabled && ready) {
		macho_read_enqueue_ready(queue, watch, true);
		macho_kqueue_notify(queue);
	}
	return 0;
}

static int macho_read_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
		      EV_ONESHOT | EV_DISPATCH | EV_RECEIPT | EV_CLEAR |
		      EV_UDATA_SPECIFIC | EV_POLL | EV_OOBAND;
	u32 fflags_mask = change->filter == EVFILT_SOCK ?
			  MACHO_EVFILT_SOCK_ALL_MASK : MACHO_NOTE_LOWAT;
	struct macho_read_watch *watch;
	struct hlist_node *next;
	bool manager = queue->manager_wait;
	u16 flags = change->flags;
	u64 key;

	if (manager)
		allowed |= EV_VANISHED;
	if (change->ident > INT_MAX || (change->fflags & ~fflags_mask) ||
	    (flags & ~allowed) ||
	    ((flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE)))
		return -EINVAL;

	key = macho_read_watch_key(change->filter, change->ident);
	hash_for_each_possible_safe(queue->read_hash, watch, next, queue_hash, key) {
		unsigned long irqflags;

		if (!READ_ONCE(watch->file)) {
			if (manager && (watch->event.flags & EV_VANISHED))
				continue;
			macho_read_drop(queue, watch);
			continue;
		}
		if (watch->files != current->files || watch->fd != change->ident ||
		    watch->event.filter != change->filter ||
		    ((manager || (flags & EV_UDATA_SPECIFIC)) &&
		     watch->event.udata != change->udata))
			continue;
		if (flags & EV_DELETE) {
			macho_read_drop(queue, watch);
			return 0;
		}
		macho_read_touch(watch, change);
		if (flags & EV_ADD) {
			watch->event = *change;
		} else {
			watch->event.fflags = change->fflags;
			watch->event.data = change->data;
		}
		if (flags & EV_DISABLE) {
			if (watch->regfile) {
				watch->enabled = false;
				list_del_init(&watch->ready_link);
			} else {
				spin_lock_irqsave(&queue->ready_lock, irqflags);
				watch->enabled = false;
				list_del_init(&watch->ready_link);
				watch->ready_queued = false;
				spin_unlock_irqrestore(&queue->ready_lock, irqflags);
			}
			return 0;
		}
		if (flags & (EV_ADD | EV_ENABLE)) {
			if (watch->regfile) {
				watch->enabled = true;
				if (list_empty(&watch->ready_link))
					list_add_tail(&watch->ready_link, &queue->always_ready_reads);
			} else {
				spin_lock_irqsave(&queue->ready_lock, irqflags);
				watch->enabled = true;
				spin_unlock_irqrestore(&queue->ready_lock, irqflags);
				smp_mb();
			}
		}
		if (watch->enabled && macho_read_watch_check_ready(queue, watch)) {
			if (!watch->regfile)
				macho_read_enqueue_ready(queue, watch, true);
			macho_kqueue_notify(queue);
		}
		return 0;
	}
	if (!(flags & EV_ADD) || (flags & EV_DELETE))
		return -ENOENT;
	return macho_read_add(queue, change);
}

static int macho_kevent_error(int err);

static s64 macho_udp_readable_bytes(struct sock *sk)
{
	struct sk_buff_head *reader = &udp_sk(sk)->reader_queue;
	struct sk_buff_head *receive = &sk->sk_receive_queue;
	struct sk_buff *skb;
	s64 bytes = 0;

	if (skb_queue_empty_lockless(reader) && skb_queue_empty_lockless(receive))
		return 0;

	/* UDP moves packets from receive to reader under these locks. Include
	 * both queues without counting any packet twice during that splice.
	 */
	spin_lock_bh(&reader->lock);
	spin_lock(&receive->lock);
	skb_queue_walk(reader, skb)
		bytes += skb->len;
	skb_queue_walk(receive, skb)
		bytes += skb->len;
	spin_unlock(&receive->lock);
	spin_unlock_bh(&reader->lock);
	return bytes;
}

static s64 macho_receive_queue_bytes(struct sock *sk)
{
	struct sk_buff_head *receive = &sk->sk_receive_queue;
	struct sk_buff *skb;
	unsigned long flags;
	s64 bytes = 0;

	if (skb_queue_empty_lockless(receive))
		return 0;

	/* This queue can also be filled from interrupt/softirq context. */
	spin_lock_irqsave(&receive->lock, flags);
	skb_queue_walk(receive, skb)
		bytes += skb->len;
	spin_unlock_irqrestore(&receive->lock, flags);
	return bytes;
}

static bool macho_sock_sample(struct macho_read_watch *watch, struct socket *sock,
			      const struct macho_kevent *config, struct macho_kevent *out)
{
	struct sock *sk = sock ? sock->sk : NULL;
	u32 fflags = 0, level = 0, state_data = 0, req, report, already;
	bool stream, connected, disconnected;
	u8 state, shutdown;
	int error;

	if (!sk)
		return false;
	state = READ_ONCE(sk->sk_state);
	shutdown = READ_ONCE(sk->sk_shutdown);
	error = READ_ONCE(sk->sk_err);
	stream = sock->type == SOCK_STREAM || sock->type == SOCK_SEQPACKET;
	connected = stream ? (state == TCP_ESTABLISHED || state == TCP_CLOSE_WAIT) :
			     (state == TCP_ESTABLISHED);
	disconnected = sock_flag(sk, SOCK_DONE) || shutdown == SHUTDOWN_MASK ||
		       (stream && state == TCP_CLOSE && error);

	if (connected) {
		fflags |= NOTE_CONNECTED;
		level |= NOTE_CONNECTED;
		state_data |= 0x1; /* SOCKEV_CONNECTED */
	} else if (disconnected) {
		fflags |= NOTE_DISCONNECTED;
		level |= NOTE_DISCONNECTED;
		state_data |= 0x2; /* SOCKEV_DISCONNECTED */
	}
	if (shutdown & RCV_SHUTDOWN) {
		fflags |= NOTE_READCLOSED;
		level |= NOTE_READCLOSED;
	}
	if (shutdown & SEND_SHUTDOWN) {
		fflags |= NOTE_WRITECLOSED;
		level |= NOTE_WRITECLOSED;
	}
	fflags |= NOTE_RESUME;
	level |= NOTE_RESUME;
	if (error == ECONNRESET)
		fflags |= NOTE_CONNRESET;
	else if (error == ETIMEDOUT)
		fflags |= NOTE_TIMEOUT;
	else if (error == EADDRNOTAVAIL)
		fflags |= NOTE_NOSRCADDR;

	/* Re-arm any level-triggered flag whose underlying condition cleared. */
	watch->sock_delivered &= level;
	req = (config ? config->fflags : watch->event.fflags) & MACHO_EVFILT_SOCK_ALL_MASK;
	report = fflags & req;
	already = level & req & watch->sock_delivered;
	if (!error && !(report & ~already))
		return false;
	if (out) {
		watch->sock_delivered |= report & EVFILT_SOCK_LEVEL_MASK;
		if (error) {
			out->flags |= EV_EOF;
			out->data = macho_kevent_error(-error);
		} else {
			out->data = state_data;
		}
		out->fflags = report;
	}
	return true;
}

static bool macho_write_sample(struct macho_read_watch *watch, struct file *file,
			       const struct macho_kevent *config, struct macho_kevent *out)
{
	poll_table pt;
	__poll_t mask;
	struct socket *sock;
	s64 lowat = 1, data = 0;
	int error = 0;

	if (watch->pipe_neutered) {
		struct pipe_inode_info *pipe = get_pipe_info(file, false);

		if (!pipe ||
		    (READ_ONCE(pipe->writers) ||
		     file->f_pipe == READ_ONCE(pipe->w_counter)))
			return false;
		if (out) {
			out->flags |= EV_EOF;
			out->data = 0;
			out->fflags = 0;
		}
		return true;
	}

	if (watch->regfile) {
		if (out) {
			out->data = 1;
			out->fflags = 0;
		}
		return true;
	}

	init_poll_funcptr(&pt, NULL);
	pt._key = MACHO_WRITE_EVENTS;
	mask = vfs_poll(file, &pt) & MACHO_WRITE_EVENTS;
	if (!mask)
		return false;
	sock = watch->sock;
	if (!watch->pty && config && (config->fflags & MACHO_NOTE_LOWAT))
		lowat = max_t(s64, 1, config->data);

	if (watch->pty) {
		bool hung_up = false;
		unsigned int room = tty_macho_pty_write_room(file, &hung_up);

		if (hung_up || (mask & (EPOLLERR | EPOLLHUP))) {
			if (out) {
				out->flags |= EV_EOF;
				out->data = 0;
				out->fflags = 0;
			}
			return true;
		}
		data = room ?: ((mask & (EPOLLOUT | EPOLLWRNORM)) ? 1 : 0);
	} else if (sock && sock->sk) {
		struct sock *sk = sock->sk;
		u8 state = READ_ONCE(sk->sk_state);
		u8 shutdown = READ_ONCE(sk->sk_shutdown);
		bool stream = sock->type == SOCK_STREAM || sock->type == SOCK_SEQPACKET;

		error = READ_ONCE(sk->sk_err);
		/* XNU sowriteable keeps stream sockets unwritable until connected or failed. */
		if (stream && state != TCP_ESTABLISHED && state != TCP_CLOSE_WAIT &&
		    !error && !(shutdown & SEND_SHUTDOWN) && !sock_flag(sk, SOCK_DONE))
			return false;
		if (IS_ENABLED(CONFIG_INET) && watch->tcp)
			data = max_t(s64, 0, sk_stream_wspace(sk));
		else
			data = max_t(s64, 0, sock_wspace(sk));
		{
			s64 min_lowat = max_t(s64, 1, READ_ONCE(darwin_socket_ro(sock)->sndlowat));
			s64 max_lowat = max_t(s64, min_lowat, READ_ONCE(sk->sk_sndbuf) / 2);

			lowat = clamp_t(s64, lowat, min_lowat, max_lowat);
		}
		if ((shutdown & SEND_SHUTDOWN) || error || (mask & (EPOLLERR | EPOLLHUP))) {
			if (out) {
				out->flags |= EV_EOF;
				out->data = data;
				out->fflags = error ? macho_kevent_error(-error) : 0;
			}
			return true;
		}
		if (data < lowat) {
			sk_set_bit(SOCKWQ_ASYNC_NOSPACE, sk);
			set_bit(SOCK_NOSPACE, &sock->flags);
			return false;
		}
	} else if (watch->anon_poll) {
		data = PAGE_SIZE;
	} else {
		struct pipe_inode_info *pipe = get_pipe_info(file, false);
		unsigned int max_u, used;

		if (!pipe)
			return false;
		max_u = READ_ONCE(pipe->max_usage);
		used = pipe_occupancy(READ_ONCE(pipe->head), READ_ONCE(pipe->tail));
		data = (s64)(used < max_u ? max_u - used : 0) * PAGE_SIZE;
		lowat = min_t(s64, lowat, (s64)max_u * PAGE_SIZE);
		if (mask & (EPOLLERR | EPOLLHUP)) {
			if (out) {
				out->flags |= EV_EOF;
				out->data = data;
				out->fflags = 0;
			}
			return true;
		}
	}

	if (!(mask & (EPOLLOUT | EPOLLWRNORM)) || data < lowat)
		return false;
	if (out) {
		out->data = data;
		out->fflags = 0;
	}
	return true;
}

#if IS_ENABLED(CONFIG_UNIX)
static __poll_t macho_unix_stream_read_mask(struct sock *sk, u8 *state_out,
					    u8 *shutdown_out, int *err_out)
{
	u8 shutdown = READ_ONCE(sk->sk_shutdown);
	u8 state = READ_ONCE(sk->sk_state);
	int error = READ_ONCE(sk->sk_err);
	__poll_t mask = 0;

	if (error)
		mask |= EPOLLERR;
	if (shutdown == SHUTDOWN_MASK || state == TCP_CLOSE)
		mask |= EPOLLHUP;
	if (shutdown & RCV_SHUTDOWN)
		mask |= EPOLLRDHUP | EPOLLIN | EPOLLRDNORM;
	if (!skb_queue_empty_lockless(&sk->sk_receive_queue) ||
	    sk_is_readable(sk))
		mask |= EPOLLIN | EPOLLRDNORM;
#if IS_ENABLED(CONFIG_AF_UNIX_OOB)
	if (READ_ONCE(unix_sk(sk)->oob_skb))
		mask |= EPOLLPRI;
#endif
	*state_out = state;
	*shutdown_out = shutdown;
	*err_out = error;
	return mask;
}
#endif

/* Both callers serialize note changes and hold a reference to the file. */
static bool macho_read_sample(struct macho_read_watch *watch, struct file *file,
			      const struct macho_kevent *config, struct macho_kevent *out)
{
	poll_table pt;
	__poll_t mask;
	struct socket *sock = watch->sock;
	s64 lowat = 1, data;
	int error = 0;
	bool listen = false;

	if (watch->event.filter == EVFILT_SOCK)
		return macho_sock_sample(watch, sock, config, out);
	if (watch->event.filter == EVFILT_WRITE)
		return macho_write_sample(watch, file, config, out);

	if (watch->pipe_neutered) {
		struct pipe_inode_info *pipe = get_pipe_info(file, false);

		if (!pipe || READ_ONCE(pipe->readers))
			return false;
		if (out) {
			out->flags |= EV_EOF;
			out->data = 0;
			out->fflags = 0;
		}
		return true;
	}

	if (watch->regfile) {
		u16 eflags = config ? config->flags : watch->event.flags;

		if (eflags & EV_POLL) {
			data = 1;
		} else {
			loff_t size = i_size_read(file_inode(file));
			loff_t pos = READ_ONCE(file->f_pos);

			if (check_sub_overflow(size, pos, &data))
				data = size < pos ? S64_MIN : S64_MAX;
		}
		if (!data)
			return false;
		if (out) {
			out->data = data;
			out->fflags = 0;
		}
		return true;
	}

#if IS_ENABLED(CONFIG_UNIX)
	if (likely(watch->unix_stream && sock && sock->sk)) {
		struct sock *sk = sock->sk;
		u8 state, shutdown;

		mask = macho_unix_stream_read_mask(sk, &state, &shutdown, &error);
		if (!mask)
			return false;
		if (config && (config->fflags & MACHO_NOTE_LOWAT))
			lowat = max_t(s64, 1, config->data);
		if (!(shutdown & RCV_SHUTDOWN) && !sock_flag(sk, SOCK_DONE) && !error) {
			mask &= ~EPOLLHUP;
			if (!mask)
				return false;
		}
		listen = state == TCP_LISTEN;
		data = listen ? skb_queue_len_lockless(&sk->sk_receive_queue) :
				READ_ONCE(unix_sk(sk)->inq_len);
		lowat = clamp_t(s64, lowat, READ_ONCE(sk->sk_rcvlowat),
				max(1, READ_ONCE(sk->sk_rcvbuf)));
		goto check_ready;
	}
#endif

	init_poll_funcptr(&pt, NULL);
	pt._key = MACHO_READ_EVENTS;
	mask = vfs_poll(file, &pt) & MACHO_READ_EVENTS;
	if (!mask)
		return false;
	if (!watch->pty && config && (config->fflags & MACHO_NOTE_LOWAT))
		lowat = max_t(s64, 1, config->data);

	if (watch->pty) {
		data = tty_macho_pty_read_count(file);
	} else if (sock && sock->sk) {
		struct sock *sk = sock->sk;

		error = READ_ONCE(sk->sk_err);
		/* Linux poll also reports HUP on unconnected stream sockets. */
		if (!(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) &&
		    !sock_flag(sk, SOCK_DONE) && !error)
			mask &= ~EPOLLHUP;
		if (!mask)
			return false;
		listen = READ_ONCE(sk->sk_state) == TCP_LISTEN;
		if (listen) {
			data = watch->tcp ? READ_ONCE(sk->sk_ack_backlog) :
			       skb_queue_len_lockless(&sk->sk_receive_queue);
		} else if (!out && lowat == 1 && (watch->udp || watch->unix_dgram)) {
			data = (mask & (EPOLLIN | EPOLLRDNORM)) ? 1 : 0;
		} else if (watch->udp) {
			data = macho_udp_readable_bytes(sk);
		} else if (watch->unix_dgram) {
			data = macho_receive_queue_bytes(sk);
		} else if (IS_ENABLED(CONFIG_INET) && watch->tcp) {
			data = max(0, tcp_inq(sk));
		} else if (IS_ENABLED(CONFIG_UNIX) && sk_is_unix(sk)) {
			data = READ_ONCE(unix_sk(sk)->inq_len);
		} else {
			data = macho_receive_queue_bytes(sk);
			if (!data && (mask & (EPOLLIN | EPOLLRDNORM)))
				data = 1;
		}
		lowat = clamp_t(s64, lowat, READ_ONCE(sk->sk_rcvlowat),
				max(1, READ_ONCE(sk->sk_rcvbuf)));
	} else if (watch->anon_poll) {
		data = (mask & (EPOLLIN | EPOLLRDNORM)) ? 1 : 0;
	} else {
		struct pipe_inode_info *pipe = get_pipe_info(file, false);

		if (!pipe)
			return false;
		data = pipe_readable_bytes(pipe);
		lowat = min_t(s64, lowat, (s64)READ_ONCE(pipe->max_usage) * PAGE_SIZE);
	}

check_ready:
	if (listen && !data)
		return false;
	if (!listen && !(mask & (EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
		bool empty_packet = lowat == 1 && (watch->udp || watch->unix_dgram || watch->pty);

		if (!(mask & (EPOLLIN | EPOLLRDNORM | EPOLLPRI)) ||
		    (data < lowat && !empty_packet))
			return false;
	}
	if (config && !(mask & (EPOLLHUP | EPOLLRDHUP)))
		error = 0;
	if (out) {
		if (mask & (EPOLLHUP | EPOLLRDHUP))
			out->flags |= EV_EOF;
		out->data = data;
		out->fflags = error ? macho_kevent_error(-error) : 0;
	}
	return true;
}

int macho_read_poll(struct macho_read_watch *watch, const struct macho_kevent *config,
		    struct macho_kevent *out)
{
	bool clear = config && (config->flags & EV_CLEAR);
	u64 activation = clear ? atomic64_read(&watch->activations) : 0;
	struct file *file;
	bool ready;

	spin_lock(&read_lock);
	file = watch->file;
	if (file && clear && watch->clear_seen == activation) {
		spin_unlock(&read_lock);
		return 0;
	}
	if (file)
		get_file(file);
	spin_unlock(&read_lock);
	if (!file)
		return -EBADF;
	ready = macho_read_sample(watch, file, config, out);
	fput(file);
	if (!READ_ONCE(watch->file))
		return -EBADF;
	if (ready && clear && out)
		WRITE_ONCE(watch->clear_seen, activation);
	return ready;
}

static int macho_read_scan_always(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	struct macho_read_watch *watch, *next;

	list_for_each_entry_safe(watch, next, &queue->always_ready_reads, ready_link) {
		struct file *file;
		bool ready;
		bool clear = watch->event.flags & EV_CLEAR;
		u64 activation = clear ? atomic64_read(&watch->activations) : 0;

		if (scan && watch->legacy_seen == scan)
			continue;
		spin_lock(&read_lock);
		file = watch->file;
		if (!file) {
			spin_unlock(&read_lock);
			macho_read_drop(queue, watch);
			continue;
		}
		if (!watch->enabled || watch->files != current->files ||
		    (clear && watch->clear_seen == activation)) {
			spin_unlock(&read_lock);
			continue;
		}
		get_file(file);
		spin_unlock(&read_lock);

		if (out) {
			*out = watch->event;
			out->flags &= EV_ADD | EV_CLEAR | EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC;
		}
		ready = macho_read_sample(watch, file, NULL, out);
		fput(file);
		if (!ready || !READ_ONCE(watch->file))
			continue;
		if (out) {
			watch->legacy_seen = scan;
			if (clear)
				watch->clear_seen = activation;
			if (out->flags & EV_ONESHOT) {
				macho_read_drop(queue, watch);
			} else if (out->flags & EV_DISPATCH) {
				watch->enabled = false;
				list_del_init(&watch->ready_link);
			} else {
				list_move_tail(&watch->ready_link, &queue->always_ready_reads);
			}
		}
		return 1;
	}
	return 0;
}

static int macho_read_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	for (;;) {
		struct list_head *first = READ_ONCE(queue->ready_reads.next);
		struct macho_read_watch *watch;
		struct file *file;
		unsigned long irqflags;
		u64 activation;
		bool clear, ready;

		if (first == &queue->ready_reads)
			break;
		if (scan) {
			watch = list_entry(first, struct macho_read_watch, ready_link);
			if (watch->legacy_seen == scan && READ_ONCE(watch->file))
				break;
		}

		spin_lock_irqsave(&queue->ready_lock, irqflags);
		watch = list_first_entry_or_null(&queue->ready_reads,
						 struct macho_read_watch, ready_link);
		if (!watch || (scan && watch->legacy_seen == scan && READ_ONCE(watch->file))) {
			spin_unlock_irqrestore(&queue->ready_lock, irqflags);
			break;
		}
		list_del_init(&watch->ready_link);
		watch->ready_queued = false;
		spin_unlock_irqrestore(&queue->ready_lock, irqflags);

		clear = watch->event.flags & EV_CLEAR;
		activation = clear ? atomic64_read(&watch->activations) : 0;

		spin_lock(&read_lock);
		file = watch->file;
		if (!file) {
			spin_unlock(&read_lock);
			if (out && queue->manager_wait && watch->files == current->files &&
			    (watch->event.flags & EV_VANISHED)) {
				*out = watch->event;
				out->flags = EV_VANISHED | EV_EOF | EV_DISPATCH2;
				out->data = 0;
				out->fflags = 0;
				macho_read_drop(queue, watch);
				return 1;
			}
			macho_read_drop(queue, watch);
			continue;
		}
		if (!READ_ONCE(watch->enabled) || watch->files != current->files ||
		    (clear && watch->clear_seen == activation)) {
			spin_unlock(&read_lock);
			continue;
		}
		get_file(file);
		spin_unlock(&read_lock);

		if (out) {
			*out = watch->event;
			out->flags &= EV_ADD | EV_CLEAR | EV_ONESHOT | EV_DISPATCH | EV_UDATA_SPECIFIC;
		}
		ready = macho_read_sample(watch, file,
					  queue->manager_wait && !watch->pty ? &watch->event : NULL,
					  out);
		fput(file);
		if (!READ_ONCE(watch->file)) {
			macho_read_enqueue_ready(queue, watch, false);
			continue;
		}
		if (!ready)
			continue;
		if (!out) {
			macho_read_enqueue_ready(queue, watch, false);
			return 1;
		}
		watch->legacy_seen = scan;
		if (clear)
			watch->clear_seen = activation;
		if (out->flags & EV_ONESHOT) {
			macho_read_drop(queue, watch);
		} else if (out->flags & EV_DISPATCH) {
			spin_lock_irqsave(&queue->ready_lock, irqflags);
			watch->enabled = false;
			list_del_init(&watch->ready_link);
			watch->ready_queued = false;
			spin_unlock_irqrestore(&queue->ready_lock, irqflags);
		} else if (!clear) {
			macho_read_enqueue_ready(queue, watch, true);
		}
		return 1;
	}
	if (unlikely(!list_empty(&queue->always_ready_reads)))
		return macho_read_scan_always(queue, out, scan);
	return 0;
}

struct macho_kqueue *macho_workq_read_queue(struct wait_queue_head *wait)
{
	struct macho_kqueue *queue = kzalloc_obj(*queue, GFP_KERNEL_ACCOUNT);

	if (!queue)
		return NULL;
	mutex_init(&queue->lock);
	INIT_LIST_HEAD(&queue->reads);
	INIT_LIST_HEAD(&queue->vnodes);
	hash_init(queue->read_hash);
	spin_lock_init(&queue->ready_lock);
	INIT_LIST_HEAD(&queue->ready_reads);
	INIT_LIST_HEAD(&queue->always_ready_reads);
	INIT_LIST_HEAD(&queue->fs_watches);
	init_waitqueue_head(&queue->poll);
	queue->manager_wait = wait;
	return queue;
}

void macho_workq_read_free(struct macho_kqueue *queue)
{
	if (!queue)
		return;
	while (!list_empty(&queue->fs_watches))
		macho_fs_drop(list_first_entry(&queue->fs_watches, struct macho_fs_watch, qlink));
	while (!list_empty(&queue->vnodes))
		macho_kqueue_vnode_drop(list_first_entry(&queue->vnodes,
							 struct macho_kqueue_vnode, link));
	while (!list_empty(&queue->reads))
		macho_read_drop(queue, list_first_entry(&queue->reads, struct macho_read_watch, link));
	kfree(queue);
}

int macho_workq_read_update(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	guard(mutex)(&queue->lock);
	if (change->filter == EVFILT_FS)
		return macho_fs_change(queue, change);
	return macho_read_change(queue, change);
}

bool macho_workq_read_take(struct macho_kqueue *queue, struct macho_kevent *event)
{
	if (!queue)
		return false;
	guard(mutex)(&queue->lock);
	return macho_fs_scan(queue, event) > 0 || macho_read_scan(queue, event, 0) > 0;
}

u64 macho_workq_read_sequence(struct macho_kqueue *queue)
{
	return queue ? atomic64_read(&queue->sequence) : 0;
}

struct macho_timer_watch {
	struct list_head link;
	struct hrtimer timer;
	struct macho_kqueue *queue;
	struct macho_kevent event;
	ktime_t period;
	u64 mach_deadline;
	u64 last_scan;
	atomic64_t expirations;
	bool enabled, oneshot;
};

static u64 macho_timer_forward(struct hrtimer *timer, ktime_t period)
{
	ktime_t soft = hrtimer_get_softexpires(timer);
	ktime_t slack = ktime_sub(hrtimer_get_expires(timer), soft);
	u64 count;

	/*
	 * A timer may run anywhere in its leeway window. Forward from the
	 * scheduled deadline, otherwise an early coalesced callback can
	 * restart at the very same deadline and count the interval twice.
	 */
	if (!slack)
		return hrtimer_forward_now(timer, period);
	hrtimer_set_expires(timer, soft);
	count = hrtimer_forward_now(timer, period);
	hrtimer_set_expires_range(timer, hrtimer_get_expires(timer), slack);
	return count;
}

static enum hrtimer_restart macho_timer_expire(struct hrtimer *timer)
{
	struct macho_timer_watch *watch = container_of(timer, struct macho_timer_watch, timer);

	if (watch->mach_deadline) {
		u64 raw = ktime_get_raw_ns();
		u64 now = raw;

		if (watch->event.fflags & NOTE_MACH_CONTINUOUS_TIME)
			now += ktime_mono_to_any(0, TK_OFFS_BOOT);
		/* A frequency-adjusted hrtimer can run ahead of Mach raw time. */
		if (now < watch->mach_deadline) {
			hrtimer_set_expires(timer, ktime_add_safe(hrtimer_cb_get_time(timer),
							       watch->mach_deadline - now));
			return HRTIMER_RESTART;
		}
		macho_publish_raw_time(raw);
	}
	if (READ_ONCE(watch->oneshot) || ktime_to_ns(watch->period) <= 0) {
		atomic64_set(&watch->expirations, 1);
		if (READ_ONCE(watch->enabled))
			macho_kqueue_notify(watch->queue);
		return HRTIMER_NORESTART;
	}
	atomic64_add(macho_timer_forward(timer, watch->period), &watch->expirations);
	if (READ_ONCE(watch->enabled))
		macho_kqueue_notify(watch->queue);
	return HRTIMER_RESTART;
}

static void macho_timer_drop(struct macho_kqueue *queue, struct macho_timer_watch *watch)
{
	hrtimer_cancel(&watch->timer);
	list_del(&watch->link);
	queue->timer_count--;
	kfree(watch);
}

static struct macho_timer_watch *macho_timer_find(struct macho_kqueue *queue, u64 ident)
{
	struct macho_timer_watch *watch;

	list_for_each_entry(watch, &queue->timers, link)
		if (watch->event.ident == ident)
			return watch;
	return NULL;
}

static int macho_timer_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			    EV_ONESHOT | EV_CLEAR | EV_RECEIPT | EV_DISPATCH2;
	struct macho_timer_watch *watch = macho_timer_find(queue, change->ident);
	u16 flags = change->flags;
	s64 multiplier, delay;
	u64 slack = 0, mach_deadline = 0;
	bool absolute = change->fflags & NOTE_ABSOLUTE;
	bool continuous = change->fflags & NOTE_MACH_CONTINUOUS_TIME;
	bool reset_clock = !watch || ((watch->event.fflags ^ change->fflags) &
				      NOTE_MACH_CONTINUOUS_TIME);

	if ((flags & ~allowed) ||
	    (flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE))
		return -EINVAL;
	if (flags & EV_DELETE) {
		if (!watch)
			return -ENOENT;
		macho_timer_drop(queue, watch);
		return 0;
	}
	if (!(flags & EV_ADD)) {
		if (!watch)
			return -ENOENT;
		if (!(flags & (EV_ENABLE | EV_DISABLE)))
			return -EINVAL;
		WRITE_ONCE(watch->enabled, !!(flags & EV_ENABLE));
		if (watch->enabled && atomic64_read(&watch->expirations) > 0)
			macho_kqueue_notify(queue);
		return 0;
	}
	if (change->fflags & ~NOTE_TIMER_ALL)
		return -EINVAL;
	if (watch && ((watch->event.fflags ^ change->fflags) & NOTE_ABSOLUTE))
		return -EINVAL;
	switch (change->fflags & NOTE_TIMER_UNITS) {
	case 0:
		multiplier = NSEC_PER_MSEC;
		break;
	case NOTE_SECONDS:
		multiplier = NSEC_PER_SEC;
		break;
	case NOTE_USECONDS:
		multiplier = NSEC_PER_USEC;
		break;
	case NOTE_NSECONDS:
	case NOTE_MACHTIME:
		multiplier = 1;
		break;
	default:
		return -EINVAL;
	}
	if (change->fflags & NOTE_LEEWAY) {
		u64 leeway_ns;

		if (check_mul_overflow(change->ext[1], (u64)multiplier, &leeway_ns))
			return -ERANGE;
		slack = min_t(u64, leeway_ns, S64_MAX);
	}
	if (absolute) {
		u64 target_ns, now_ns;

		if (change->data <= 0) {
			delay = 0;
		} else {
			if (check_mul_overflow((u64)change->data, (u64)multiplier, &target_ns))
				return -ERANGE;
			if (change->fflags & NOTE_MACHTIME) {
				u64 raw = ktime_get_raw_ns();

				now_ns = raw;
				if (continuous)
					now_ns += ktime_mono_to_any(0, TK_OFFS_BOOT);
				if (target_ns <= now_ns)
					macho_publish_raw_time(raw);
				mach_deadline = target_ns;
			} else {
				now_ns = ktime_get_real_ns();
			}
			delay = target_ns > now_ns ?
				(s64)min_t(u64, target_ns - now_ns, S64_MAX) : 0;
		}
	} else {
		if (check_mul_overflow(max_t(s64, change->data, 0), multiplier, &delay))
			return -ERANGE;
	}
	/*
	 * As in XNU timer_call: a non-critical timer keeps the task's
	 * coalescing slop and NOTE_LEEWAY only widens it (max of the two).
	 */
	if (!(change->fflags & NOTE_CRITICAL))
		slack = max_t(u64, slack, macho_task_timer_slack(delay));

	if (!watch) {
		if (queue->timer_count == UINT_MAX)
			return -ENOMEM;
		watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
		if (!watch)
			return -ENOMEM;
		watch->queue = queue;
		watch->enabled = true;
		list_add_tail(&watch->link, &queue->timers);
		queue->timer_count++;
	} else {
		hrtimer_cancel(&watch->timer);
	}
	if (reset_clock)
		hrtimer_setup(&watch->timer, macho_timer_expire,
			      continuous ? CLOCK_BOOTTIME : CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	watch->event = *change;
	if (absolute)
		watch->event.flags |= EV_ONESHOT;
	watch->mach_deadline = mach_deadline;
	watch->period = ns_to_ktime(absolute ? 0 : delay);
	WRITE_ONCE(watch->oneshot, absolute || !!(flags & EV_ONESHOT) || change->data < 0);
	if (flags & (EV_ENABLE | EV_DISABLE))
		WRITE_ONCE(watch->enabled, !!(flags & EV_ENABLE));
	atomic64_set(&watch->expirations, delay ? 0 : 1);
	if (delay)
		hrtimer_start_range_ns(&watch->timer, ns_to_ktime(delay),
				       slack, HRTIMER_MODE_REL);
	else if (watch->enabled)
		macho_kqueue_notify(queue);
	return 0;
}

static int macho_timer_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	struct macho_timer_watch *watch;

	list_for_each_entry(watch, &queue->timers, link) {
		s64 count;

		if (!READ_ONCE(watch->enabled) || (scan && watch->last_scan == scan))
			continue;
		if (!out) {
			if (atomic64_read(&watch->expirations) > 0)
				return 1;
			continue;
		}
		count = atomic64_xchg(&watch->expirations, 0);
		if (count <= 0)
			continue;
		*out = watch->event;
		out->flags &= EV_ADD | EV_RECEIPT | EV_ONESHOT | EV_DISPATCH;
		out->flags |= EV_CLEAR;
		out->fflags = 0;
		out->data = count;
		if (out->flags & EV_ONESHOT) {
			macho_timer_drop(queue, watch);
		} else {
			watch->last_scan = scan;
			if (out->flags & EV_DISPATCH)
				WRITE_ONCE(watch->enabled, false);
			list_move_tail(&watch->link, &queue->timers);
		}
		return 1;
	}
	return 0;
}

struct macho_user_watch {
	struct list_head ready;
	struct macho_kevent event;
	u64 last_scan;
	bool triggered, enabled;
};

static void macho_user_drop(struct macho_kqueue *queue, struct macho_user_watch *watch)
{
	xa_erase(&queue->users, watch->event.ident);
	list_del(&watch->ready);
	kfree(watch);
}

static int macho_user_change(struct macho_kqueue *queue, const struct macho_kevent *change)
{
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			    EV_ONESHOT | EV_CLEAR | EV_DISPATCH | EV_RECEIPT;
	struct macho_user_watch *watch;
	u32 bits = change->fflags & NOTE_FFLAGSMASK;
	u16 flags = change->flags;
	int err;

	if (flags & ~allowed)
		return -EOPNOTSUPP;
	watch = xa_load(&queue->users, change->ident);
	if (flags & EV_DELETE) {
		if (!watch)
			return -ENOENT;
		macho_user_drop(queue, watch);
		return 0;
	}
	if (!watch) {
		if (!(flags & EV_ADD))
			return -ENOENT;
		watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
		if (!watch)
			return -ENOMEM;
		err = xa_insert(&queue->users, change->ident, watch, GFP_KERNEL_ACCOUNT);
		if (err) {
			kfree(watch);
			return err;
		}
		INIT_LIST_HEAD(&watch->ready);
		watch->event = *change;
		watch->event.flags &= EV_ADD | EV_ONESHOT | EV_CLEAR | EV_DISPATCH | EV_RECEIPT;
		watch->enabled = true;
	} else {
		switch (change->fflags & NOTE_FFCTRLMASK) {
		case NOTE_FFAND:
			watch->event.fflags &= bits;
			break;
		case NOTE_FFOR:
			watch->event.fflags |= bits;
			break;
		case NOTE_FFCOPY:
			watch->event.fflags = bits;
			break;
		}
		watch->event.udata = change->udata;
		watch->event.data = change->data;
	}
	if (flags & (EV_DISABLE | EV_ENABLE))
		watch->enabled = !(flags & EV_DISABLE);
	if (change->fflags & NOTE_TRIGGER)
		watch->triggered = true;
	if (watch->enabled && watch->triggered) {
		if (list_empty(&watch->ready)) {
			list_add_tail(&watch->ready, &queue->ready_users);
			macho_kqueue_notify(queue);
		}
	} else {
		list_del_init(&watch->ready);
	}
	return 0;
}

static int macho_user_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan)
{
	struct macho_user_watch *watch;

	watch = list_first_entry_or_null(&queue->ready_users, struct macho_user_watch, ready);
	if (!watch || (scan && scan == watch->last_scan))
		return 0;
	*out = watch->event;
	if (out->flags & EV_ONESHOT) {
		macho_user_drop(queue, watch);
	} else {
		if (out->flags & EV_CLEAR)
			watch->triggered = false;
		if (out->flags & EV_DISPATCH)
			watch->enabled = false;
		if (watch->enabled && watch->triggered) {
			/* Keep level events ready for the next syscall, once per batch. */
			watch->last_scan = scan;
			list_move_tail(&watch->ready, &queue->ready_users);
		} else {
			list_del_init(&watch->ready);
		}
	}
	return 1;
}

static void macho_machport_drop(struct macho_machport_watch *watch)
{
	list_del(&watch->link);
	if (watch->endpoint)
		macho_kevent_detach(watch->endpoint, &watch->watch);
	kfree(watch);
}

static int macho_kqueue_release(struct inode *inode, struct file *file)
{
	struct macho_kqueue *queue = file->private_data;
	struct macho_user_watch *user;
	unsigned long index;

	while (!list_empty(&queue->fs_watches))
		macho_fs_drop(list_first_entry(&queue->fs_watches,
					       struct macho_fs_watch, qlink));
	while (!list_empty(&queue->memstatus))
		macho_memstatus_drop(list_first_entry(&queue->memstatus,
						      struct macho_memstatus_watch, link));
	xa_for_each(&queue->users, index, user)
		kfree(user);
	xa_destroy(&queue->users);
	while (!list_empty(&queue->vnodes))
		macho_kqueue_vnode_drop(list_first_entry(&queue->vnodes,
							 struct macho_kqueue_vnode, link));
	while (!list_empty(&queue->reads))
		macho_read_drop(queue, list_first_entry(&queue->reads, struct macho_read_watch, link));
	while (!list_empty(&queue->procs))
		macho_proc_drop(queue, list_first_entry(&queue->procs, struct macho_proc_watch, link));
	while (!list_empty(&queue->timers))
		macho_timer_drop(queue, list_first_entry(&queue->timers, struct macho_timer_watch, link));
	while (!list_empty(&queue->machports))
		macho_machport_drop(list_first_entry(&queue->machports,
						     struct macho_machport_watch, link));
	mmdrop(queue->owner);
	kfree(queue);
	return 0;
}

/* Relay to a stable file waitqueue even when the port registration changes. */
static int macho_machport_wake(wait_queue_entry_t *wait, unsigned int mode, int sync, void *key)
{
	struct macho_machport_watch *watch =
		container_of(wait, struct macho_machport_watch, watch);

	macho_kqueue_notify(watch->queue);
	return 0;
}

static int macho_machport_ready(struct macho_machport_watch *watch, u64 *generation, u32 *member)
{
	int ready;

	if (!watch->enabled)
		return 0;
	if (watch->defer_delete)
		return -ENOENT;
	ready = macho_kevent_ready(watch->endpoint, watch->event.ident, generation, member);
	if (ready > 0 && (watch->event.flags & EV_CLEAR) &&
	    !(watch->event.fflags & MACHO_KEVENT_RECEIVE) && watch->seen == *generation)
		return 0;
	return ready;
}

struct macho_kevent_data_ctx {
	u64 out;
	u64 size;
	u64 resid;
	bool stack_data;
};

enum macho_kevent_format {
	MACHO_KEVENT_FMT_LEGACY,
	MACHO_KEVENT_FMT_64,
	MACHO_KEVENT_FMT_QOS,
};

static int macho_machport_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan,
			       struct macho_kevent_data_ctx *data_ctx);

static __poll_t macho_kqueue_poll(struct file *file, poll_table *wait)
{
	struct macho_kqueue *queue = file->private_data;
	bool ready;

	if (queue->owner != current->mm)
		return EPOLLERR;
	poll_wait(file, &queue->poll, wait);
	mutex_lock(&queue->lock);
	ready = queue->legacy_pending_count || !list_empty(&queue->ready_users) ||
		(!list_empty(&queue->procs) && macho_proc_scan(queue, NULL, 0)) ||
		(queue->timer_count && macho_timer_scan(queue, NULL, 0)) ||
		(queue->read_count && macho_read_scan(queue, NULL, 0)) ||
		(!list_empty(&queue->vnodes) && macho_kqueue_vnode_scan(queue, NULL, 0)) ||
		(!list_empty(&queue->memstatus) && macho_memstatus_scan(queue, NULL)) ||
		(!list_empty(&queue->fs_watches) && macho_fs_scan(queue, NULL)) ||
		(!list_empty(&queue->machports) && macho_machport_scan(queue, NULL, 0, NULL));
	mutex_unlock(&queue->lock);
	return ready ? EPOLLIN | EPOLLRDNORM : 0;
}

const struct file_operations macho_kqueue_fops = {
	.release = macho_kqueue_release,
	.poll = macho_kqueue_poll,
};

bool macho_is_kqueue_file(const struct file *file)
{
	return file && file->f_op == &macho_kqueue_fops;
}

static struct macho_kqueue *macho_kqueue_alloc(void)
{
	struct macho_kqueue *queue = kzalloc_obj(*queue, GFP_KERNEL_ACCOUNT);

	if (!queue)
		return NULL;
	queue->owner = current->mm;
	mmgrab(queue->owner);
	mutex_init(&queue->lock);
	INIT_LIST_HEAD(&queue->machports);
	INIT_LIST_HEAD(&queue->procs);
	INIT_LIST_HEAD(&queue->reads);
	INIT_LIST_HEAD(&queue->vnodes);
	hash_init(queue->read_hash);
	spin_lock_init(&queue->ready_lock);
	INIT_LIST_HEAD(&queue->ready_reads);
	INIT_LIST_HEAD(&queue->always_ready_reads);
	INIT_LIST_HEAD(&queue->timers);
	xa_init(&queue->users);
	INIT_LIST_HEAD(&queue->memstatus);
	INIT_LIST_HEAD(&queue->fs_watches);
	INIT_LIST_HEAD(&queue->ready_users);
	init_waitqueue_head(&queue->poll);
	return queue;
}

long macho_kqueue_create(void)
{
	struct macho_kqueue *queue = macho_kqueue_alloc();
	int fd;

	if (!queue)
		return -ENOMEM;
	fd = anon_inode_getfd("[macho-kqueue]", &macho_kqueue_fops, queue, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		mmdrop(queue->owner);
		kfree(queue);
	}
	return fd;
}

long macho_guarded_kqueue_create(const u64 __user *guard, u32 guard_flags)
{
	struct macho_kqueue *queue;
	struct file *file;
	u64 token;
	int fd;

	if (!(guard_flags & MACHO_GUARD_DUP) || (guard_flags & ~MACHO_GUARD_ALL))
		return -EINVAL;
	if (get_user(token, guard))
		return -EFAULT;
	if (!token)
		return -EINVAL;

	queue = macho_kqueue_alloc();
	if (!queue)
		return -ENOMEM;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		mmdrop(queue->owner);
		kfree(queue);
		return fd;
	}
	file = anon_inode_getfile("[macho-kqueue]", &macho_kqueue_fops, queue, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		mmdrop(queue->owner);
		kfree(queue);
		return PTR_ERR(file);
	}
	{
		int err = fd_install_guarded(fd, file, token, guard_flags);

		if (err) {
			fput(file);
			put_unused_fd(fd);
			return err;
		}
	}
	return fd;
}

static struct macho_machport_watch *macho_machport_find(struct macho_kqueue *queue,
							const struct macho_kevent *change)
{
	struct macho_machport_watch *watch;

	list_for_each_entry(watch, &queue->machports, link) {
		const struct macho_kevent *event = &watch->event;

		if (event->ident == change->ident &&
		    !((event->flags ^ change->flags) & EV_UDATA_SPECIFIC) &&
		    (!(event->flags & EV_UDATA_SPECIFIC) || event->udata == change->udata))
			return watch;
	}
	return NULL;
}

static int macho_kqueue_change(struct macho_kqueue *queue, const struct macho_kevent *change,
			       bool legacy_api)
{
	const u32 rcv_flags = MACHO_KEVENT_RECEIVE | MACHO_KEVENT_LARGE |
			      MACHO_KEVENT_LARGE_IDENTITY | MACHO_KEVENT_VOUCHER |
			      MACHO_KEVENT_TRAILER_MASK | MACHO_KEVENT_GUARDED_DESC;
	const u16 allowed = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE | EV_ONESHOT |
			    EV_CLEAR | EV_RECEIPT | EV_DISPATCH2 | EV_VANISHED;
	u16 flags = change->flags;
	struct macho_machport_watch *watch;

	if (change->filter == EVFILT_USER)
		return macho_user_change(queue, change);
	if (macho_is_io_filter(change->filter))
		return macho_read_change(queue, change);
	if (change->filter == EVFILT_VNODE)
		return macho_kqueue_vnode_change(queue, change);
	if (change->filter == EVFILT_TIMER)
		return macho_timer_change(queue, change);
	if (change->filter == EVFILT_PROC)
		return macho_proc_change(queue, change);
	if (change->filter == MACHO_EVFILT_MEMORYSTATUS)
		return macho_memstatus_change(queue, change);
	if (change->filter == EVFILT_FS)
		return macho_fs_change(queue, change);
	if (change->filter != EVFILT_MACHPORT || !change->ident || change->ident > U32_MAX ||
	    (flags & ~allowed) || ((flags & (EV_ENABLE | EV_DISABLE)) == (EV_ENABLE | EV_DISABLE)) ||
	    change->xflags || change->ext[2] || change->ext[3] ||
	    ((flags & EV_VANISHED) && (flags & (EV_ADD | EV_DISPATCH2)) != (EV_ADD | EV_DISPATCH2)))
		return -EINVAL;
	watch = macho_machport_find(queue, change);
	if (flags & EV_DELETE) {
		if (!watch)
			return -ENOENT;
		if (!watch->enabled && (watch->event.flags & EV_DISPATCH2) == EV_DISPATCH2 &&
		    !(flags & EV_ENABLE)) {
			watch->defer_delete = true;
			return -EINPROGRESS;
		}
		macho_machport_drop(watch);
		return 0;
	}
	if (flags & EV_ADD) {
		u32 trailer = change->fflags & MACHO_KEVENT_TRAILER_MASK;

		if ((change->fflags & ~rcv_flags) || (trailer && trailer != MACHO_KEVENT_TRAILER_AV))
			return -EOPNOTSUPP;
		if (change->fflags & MACHO_KEVENT_RECEIVE) {
			if ((change->ext[1] && !change->ext[0]) || change->ext[1] > U32_MAX ||
			    (legacy_api && (!change->ext[0] || !change->ext[1])))
				return -EINVAL;
		} else if (change->fflags || change->ext[0] || change->ext[1]) {
			return -EINVAL;
		}
		if (watch) {
			if ((watch->event.fflags ^ change->fflags) & MACHO_KEVENT_RECEIVE)
				return -EINVAL;
			if (!watch->defer_delete) {
				watch->event.fflags = change->fflags;
				watch->event.ext[0] = change->ext[0];
				watch->event.ext[1] = change->ext[1];
			}
			if (legacy_api) {
				watch->event.flags = flags;
				watch->event.udata = change->udata;
				watch->seen = 0;
			}
			if (flags & EV_ENABLE)
				watch->enabled = true;
			else if (flags & EV_DISABLE)
				watch->enabled = false;
		} else {
			struct macho_endpoint *endpoint;

			watch = kzalloc_obj(*watch, GFP_KERNEL_ACCOUNT);
			if (!watch)
				return -ENOMEM;
			watch->queue = queue;
			init_waitqueue_func_entry(&watch->watch, macho_machport_wake);
			endpoint = macho_kevent_attach(change->ident, &watch->watch);
			if (IS_ERR(endpoint)) {
				kfree(watch);
				return PTR_ERR(endpoint);
			}
			watch->endpoint = endpoint;
			watch->event = *change;
			watch->enabled = !(flags & EV_DISABLE);
			list_add_tail(&watch->link, &queue->machports);
		}
	} else {
		if (!watch)
			return -ENOENT;
		if (!(flags & (EV_ENABLE | EV_DISABLE)))
			return -EINVAL;
		watch->enabled = !!(flags & EV_ENABLE);
	}
	if (flags & EV_ENABLE)
		watch->seen = 0;
	if (watch->enabled) {
		u64 generation;
		u32 member;

		if (macho_machport_ready(watch, &generation, &member))
			macho_kqueue_notify(queue);
	}
	return 0;
}

static int macho_machport_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan,
			       struct macho_kevent_data_ctx *data_ctx)
{
	struct macho_machport_watch *watch, *tmp;

	list_for_each_entry_safe(watch, tmp, &queue->machports, link) {
		struct macho_kevent event;
		u64 generation;
		u32 member;
		int ready;

		if (scan && watch->last_scan == scan)
			continue;
		if (scan)
			watch->last_scan = scan;
		ready = macho_machport_ready(watch, &generation, &member);
		if (!ready)
			continue;
		if (!out)
			return 1;
		if (ready < 0)
			goto terminal;
		event = watch->event;
		event.flags &= EV_ADD | EV_ONESHOT | EV_CLEAR | EV_DISPATCH2 | EV_RECEIPT;
		event.qos = 0;
		event.data = 0;
		event.ext[3] = 0;
		if (!(event.fflags & MACHO_KEVENT_RECEIVE)) {
			event.data = member;
		} else {
			void __user *buf = u64_to_user_ptr(event.ext[0]);
			u32 cap = event.ext[1];
			bool use_ctx = !cap && data_ctx && data_ctx->out && data_ctx->resid;

			if (use_ctx) {
				cap = min_t(u64, data_ctx->resid, U32_MAX);
				buf = u64_to_user_ptr(data_ctx->out);
			}
			event.fflags = macho_kevent_receive(watch->endpoint, &event,
					buf, cap, NULL, NULL, NULL);
			if (event.fflags == MACHO_KEVENT_TIMED_OUT)
				continue;
			if (event.fflags == MACHO_KEVENT_INVALID_NAME ||
			    event.fflags == MACHO_KEVENT_PORT_DIED)
				goto terminal;
			if (use_ctx && event.fflags != MACHO_KEVENT_TOO_LARGE) {
				u64 used = event.ext[1] + event.ext[3];

				event.ext[0] = data_ctx->out;
				if (used <= data_ctx->resid) {
					data_ctx->out += used;
					data_ctx->resid -= used;
				} else {
					data_ctx->resid = 0;
				}
			}
		}
		watch->seen = generation;
		watch->last_scan = scan;
		if (event.flags & EV_ONESHOT) {
			macho_machport_drop(watch);
		} else {
			if (event.flags & EV_DISPATCH)
				watch->enabled = false;
			list_move_tail(&watch->link, &queue->machports);
		}
		*out = event;
		return 1;

terminal:
		event = (struct macho_kevent){
			.ident = watch->event.ident,
			.filter = EVFILT_MACHPORT,
			.udata = watch->event.udata,
		};
		if (watch->defer_delete)
			event.flags = EV_DISPATCH2 | EV_ONESHOT | EV_DELETE;
		else if (watch->event.flags & EV_VANISHED)
			event.flags = EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED;
		else
			event.flags = (watch->event.flags &
				       (EV_ADD | EV_ONESHOT | EV_CLEAR | EV_DISPATCH2)) | EV_EOF;
		macho_machport_drop(watch);
		*out = event;
		return 1;
	}
	return 0;
}

static int macho_kqueue_scan(struct macho_kqueue *queue, struct macho_kevent *out, u64 scan,
			     struct macho_kevent_data_ctx *data_ctx)
{
	if ((!list_empty(&queue->procs) && macho_proc_scan(queue, out, scan)) ||
	    (queue->timer_count && macho_timer_scan(queue, out, scan)) ||
	    (queue->read_count && macho_read_scan(queue, out, scan)) ||
	    (!list_empty(&queue->vnodes) && macho_kqueue_vnode_scan(queue, out, scan)) ||
	    (!list_empty(&queue->ready_users) && macho_user_scan(queue, out, scan)) ||
	    (!list_empty(&queue->memstatus) && macho_memstatus_scan(queue, out)) ||
	    (!list_empty(&queue->fs_watches) && macho_fs_scan(queue, out)) ||
	    (!list_empty(&queue->machports) && macho_machport_scan(queue, out, scan, data_ctx)))
		return 1;
	return 0;
}

static int macho_kevent_error(int err)
{
	switch (err) {
	case -EPERM: return 1;
	case -ENOENT: return 2;
	case -ESRCH: return 3;
	case -EINTR: return 4;
	case -EIO: return 5;
	case -EBADF: return 9;
	case -EDEADLK: return 11;
	case -ENOMEM: return 12;
	case -EACCES: return 13;
	case -EFAULT: return 14;
	case -EBUSY: return 16;
	case -EEXIST: return 17;
	case -EXDEV: return 18;
	case -ENOSPC: return 28;
	case -ERANGE: return 34;
	case -EAGAIN: return 35;
	case -EINPROGRESS: return 36;
	case -ENOTSUPP: return 45;
	case -ESTALE: return 70;
	case -EOPNOTSUPP: return 102;
	case -EOWNERDEAD: return 105;
	default: return 22;
	}
}

static int macho_kevent_receipt(struct macho_kevent *change, int error,
				struct macho_kevent __user *out)
{
	change->flags |= EV_ERROR;
	change->data = error ? macho_kevent_error(error) : 0;
	return copy_to_user(out, change, sizeof(*change)) ? -EFAULT : 1;
}

static int macho_workq_changes(const struct macho_kevent __user *changes, int nchanges,
			       struct macho_kevent __user *out, int nevents)
{
	int written = 0;

	/* Apply in order, including when the two user arrays overlap. A full
	 * receipt list suppresses successful receipts, not later changes.
	 */
	for (int i = 0; i < nchanges; i++) {
		struct macho_kevent change;
		int err;

		if (copy_from_user(&change, &changes[i], sizeof(change)))
			return -EFAULT;
		change.flags &= ~EV_SYSFLAGS;
		err = macho_workq_kevent_change(&change);
		if (written < nevents && (err || (change.flags & EV_RECEIPT))) {
			if (macho_kevent_receipt(&change, err, &out[written]) < 0)
				return -EFAULT;
			written++;
		} else if (err) {
			return err;
		}
	}
	return written;
}

static int macho_wait_scan(struct macho_kqueue *queue, void __user *out,
			   int capacity, ktime_t deadline, bool timed,
			   enum macho_kevent_format fmt,
			   struct macho_kevent_data_ctx *data_ctx);

long macho_kevent_qos(const struct pt_regs *regs)
{
	const struct macho_kevent __user *in = (const void __user *)regs->si;
	struct macho_kevent __user *out = (void __user *)regs->r10;
	struct macho_kqueue *queue;
	struct macho_kevent_data_ctx data_ctx = {};
	struct {
		u64 available;
		u64 flags;
	} args;
	s32 nchanges = (s32)regs->dx, nevents = (s32)regs->r8;
	u32 flags;
	struct fd fd;
	int written = 0, result = 0;

	/* On x86-64 arguments seven and eight follow the user return address. */
	if (regs->sp >= TASK_SIZE_MAX - sizeof(args) - sizeof(u64) ||
	    copy_from_user(&args, (void __user *)(regs->sp + sizeof(u64)), sizeof(args)))
		return -EFAULT;
	flags = (u32)args.flags & KEVENT_FLAG_USER;
	if (flags & KEVENT_ID_FLAG_USER)
		return -EINVAL;
	if (nchanges < 0 || nevents < 0)
		return -EINVAL;

	data_ctx.out = regs->r9;
	data_ctx.stack_data = !!(flags & KEVENT_STACK_DATA);
	if (data_ctx.out && args.available) {
		if (get_user(data_ctx.size,
			     (const u64 __user *)u64_to_user_ptr(args.available)))
			return -EFAULT;
		data_ctx.resid = data_ctx.size;
	}

	if (flags & KEVENT_WORKQ) {
		if (nevents > 0 && !(flags & KEVENT_ERROR_EVENTS))
			return -EINVAL;
		return macho_workq_changes(in, nchanges, out, nevents);
	}

	fd = fdget((u32)regs->di);
	if (fd_empty(fd))
		return -EBADF;
	if (fd_file(fd)->f_op != &macho_kqueue_fops) {
		result = -EBADF;
		goto put;
	}
	queue = fd_file(fd)->private_data;
	if (queue->owner != current->mm) {
		result = -EBADF;
		goto put;
	}

	for (int i = 0; i < nchanges; i++) {
		struct macho_kevent change;
		int err;

		if (copy_from_user(&change, &in[i], sizeof(change))) {
			result = -EFAULT;
			goto put;
		}
		change.flags &= ~EV_SYSFLAGS;
		mutex_lock(&queue->lock);
		err = macho_kqueue_change(queue, &change, false);
		mutex_unlock(&queue->lock);
		if (written < nevents && (err || (change.flags & EV_RECEIPT))) {
			if (macho_kevent_receipt(&change, err, &out[written]) < 0) {
				result = -EFAULT;
				goto put;
			}
			written++;
		} else if (err) {
			result = err;
			goto put;
		}
	}

	if ((flags & KEVENT_ERROR_EVENTS) || written || !nevents) {
		result = written;
		goto put;
	}

	result = macho_wait_scan(queue, out, nevents, 0, !!(flags & KEVENT_IMMEDIATE),
				 MACHO_KEVENT_FMT_QOS, &data_ctx);
	if (result >= 0 && data_ctx.resid != data_ctx.size &&
	    put_user(data_ctx.resid, (u64 __user *)u64_to_user_ptr(args.available)))
		result = -EFAULT;
put:
	fdput(fd);
	return result;
}

static void macho_save_pending(struct macho_kqueue *queue,
			       const struct macho_kevent *events, int count)
{
	mutex_lock(&queue->lock);
	queue->legacy_pending_head = 0;
	queue->legacy_pending_count = count;
	memcpy(queue->legacy_pending, events, count * sizeof(*events));
	macho_kqueue_notify(queue);
	mutex_unlock(&queue->lock);
}

static int macho_legacy_flush_chunk(struct macho_kqueue *queue,
				    struct macho_kevent_legacy __user *out,
				    const struct macho_kevent *batch_ev, int count)
{
	struct macho_kevent_legacy batch[MACHO_KEVENT_BATCH];
	int k;

	for (k = 0; k < count; k++) {
		batch[k] = (struct macho_kevent_legacy){
			.ident = batch_ev[k].ident,
			.filter = batch_ev[k].filter,
			.flags = batch_ev[k].flags,
			.fflags = batch_ev[k].fflags,
			.data = batch_ev[k].data,
			.udata = batch_ev[k].udata,
		};
	}
	if (!copy_to_user(out, batch, count * sizeof(*batch)))
		return count;
	for (k = 0; k < count; k++) {
		if (copy_to_user(out + k, &batch[k], sizeof(*batch))) {
			macho_save_pending(queue, &batch_ev[k], count - k);
			return k ?: -EFAULT;
		}
	}
	return count;
}

static int macho_kevent64_flush_chunk(struct macho_kqueue *queue,
				      struct macho_kevent64 __user *out,
				      const struct macho_kevent *batch_ev, int count)
{
	struct macho_kevent64 batch[MACHO_KEVENT_BATCH];
	int k;

	for (k = 0; k < count; k++) {
		batch[k] = (struct macho_kevent64){
			.ident = batch_ev[k].ident,
			.filter = batch_ev[k].filter,
			.flags = batch_ev[k].flags,
			.fflags = batch_ev[k].fflags,
			.data = batch_ev[k].data,
			.udata = batch_ev[k].udata,
			.ext = { batch_ev[k].ext[0], batch_ev[k].ext[1] },
		};
	}
	if (!copy_to_user(out, batch, count * sizeof(*batch)))
		return count;
	for (k = 0; k < count; k++) {
		if (copy_to_user(out + k, &batch[k], sizeof(*batch))) {
			macho_save_pending(queue, &batch_ev[k], count - k);
			return k ?: -EFAULT;
		}
	}
	return count;
}

static int macho_qos_flush_chunk(struct macho_kqueue *queue,
				 struct macho_kevent __user *out,
				 const struct macho_kevent *batch, int count)
{
	int k;

	if (!copy_to_user(out, batch, count * sizeof(*batch)))
		return count;
	for (k = 0; k < count; k++) {
		if (copy_to_user(out + k, &batch[k], sizeof(*batch))) {
			macho_save_pending(queue, &batch[k], count - k);
			return k ?: -EFAULT;
		}
	}
	return count;
}

static int macho_batch_common(struct macho_kqueue *queue, void __user *out,
			      int capacity, enum macho_kevent_format fmt,
			      struct macho_kevent_data_ctx *data_ctx)
{
	struct macho_kevent batch[MACHO_KEVENT_BATCH];
	u64 scan = 0;
	int written = 0;

	mutex_lock(&queue->lock);
	/* Retry consumed events whose previous copyout failed, without rescanning them. */
	if (queue->legacy_pending_count) {
		int take = min_t(int, capacity, queue->legacy_pending_count);
		u8 head = queue->legacy_pending_head;
		int copied;

		memcpy(batch, &queue->legacy_pending[head], take * sizeof(*batch));
		queue->legacy_pending_head += take;
		queue->legacy_pending_count -= take;
		if (!queue->legacy_pending_count)
			queue->legacy_pending_head = 0;
		mutex_unlock(&queue->lock);

		if (fmt == MACHO_KEVENT_FMT_QOS) {
			struct macho_kevent __user *outq = out;

			if (!copy_to_user(outq, batch, take * sizeof(*batch)))
				return take;
			for (copied = 0; copied < take; copied++) {
				if (copy_to_user(outq + copied, &batch[copied], sizeof(*batch)))
					break;
			}
		} else if (fmt == MACHO_KEVENT_FMT_64) {
			struct macho_kevent64 __user *out64 = out;

			for (copied = 0; copied < take; copied++) {
				struct macho_kevent64 ev64 = {
					.ident = batch[copied].ident,
					.filter = batch[copied].filter,
					.flags = batch[copied].flags,
					.fflags = batch[copied].fflags,
					.data = batch[copied].data,
					.udata = batch[copied].udata,
					.ext = { batch[copied].ext[0], batch[copied].ext[1] },
				};

				if (copy_to_user(out64 + copied, &ev64, sizeof(ev64)))
					break;
			}
			if (copied == take)
				return take;
		} else {
			struct macho_kevent_legacy __user *out32 = out;

			for (copied = 0; copied < take; copied++) {
				struct macho_kevent_legacy ev32 = {
					.ident = batch[copied].ident,
					.filter = batch[copied].filter,
					.flags = batch[copied].flags,
					.fflags = batch[copied].fflags,
					.data = batch[copied].data,
					.udata = batch[copied].udata,
				};

				if (copy_to_user(out32 + copied, &ev32, sizeof(ev32)))
					break;
			}
			if (copied == take)
				return take;
		}
		mutex_lock(&queue->lock);
		queue->legacy_pending_head -= (take - copied);
		queue->legacy_pending_count += (take - copied);
		macho_kqueue_notify(queue);
		mutex_unlock(&queue->lock);
		return copied ?: -EFAULT;
	}

	while (written < capacity) {
		int limit = min(capacity - written, MACHO_KEVENT_BATCH);
		int count = 0, result = 0, copied;

		if (!scan) {
			scan = ++queue->legacy_scan;
			if (!scan)
				scan = ++queue->legacy_scan;
		}
		while (count < limit) {
			struct macho_kevent event;

			result = macho_kqueue_scan(queue, &event, scan, data_ctx);
			if (result <= 0)
				break;
			batch[count++] = event;
		}
		mutex_unlock(&queue->lock);

		if (!count)
			return written ?: result;
		if (fmt == MACHO_KEVENT_FMT_QOS)
			copied = macho_qos_flush_chunk(
				queue, (struct macho_kevent __user *)out + written,
				batch, count);
		else if (fmt == MACHO_KEVENT_FMT_64)
			copied = macho_kevent64_flush_chunk(
				queue, (struct macho_kevent64 __user *)out + written,
				batch, count);
		else
			copied = macho_legacy_flush_chunk(
				queue, (struct macho_kevent_legacy __user *)out + written,
				batch, count);
		if (copied < 0)
			return written ?: copied;
		written += copied;
		if (copied < count || count < limit || written >= capacity)
			return written;
		mutex_lock(&queue->lock);
	}
	mutex_unlock(&queue->lock);
	return written;
}

static int macho_wait_scan(struct macho_kqueue *queue, void __user *out,
			   int capacity, ktime_t deadline, bool timed,
			   enum macho_kevent_format fmt,
			   struct macho_kevent_data_ctx *data_ctx)
{
	for (;;) {
		u64 sequence = atomic64_read(&queue->sequence);
		ktime_t remaining;
		int result;

		/* Pair with smp_mb__after_atomic() in macho_kqueue_notify(). */
		smp_rmb();
		result = macho_batch_common(queue, out, capacity, fmt, data_ctx);
		if (result)
			return result;
		if (timed) {
			remaining = ktime_sub(deadline, ktime_get());
			if (remaining <= 0)
				return 0;
			result = wait_event_interruptible_hrtimeout(queue->poll,
				atomic64_read(&queue->sequence) != sequence, remaining);
			macho_touch_approx_time();
			if (result == -ETIME)
				return 0;
		} else {
			result = wait_event_interruptible(queue->poll,
				atomic64_read(&queue->sequence) != sequence);
			macho_touch_approx_time();
		}
		if (result)
			return -EINTR;
	}
}

long macho_kevent_legacy(const struct pt_regs *regs)
{
	const struct macho_kevent_legacy __user *in = (void __user *)regs->si;
	struct macho_kevent_legacy __user *out = (void __user *)regs->r10;
	struct macho_kevent_legacy in_batch[MACHO_KEVENT_BATCH];
	struct macho_kevent_legacy out_batch[MACHO_KEVENT_BATCH];
	CLASS(fd, fd)(regs->di);
	struct macho_kqueue *queue;
	int nchanges = regs->dx, nevents = regs->r8, written = 0;
	ktime_t deadline = 0;

	if (fd_empty(fd) || fd_file(fd)->f_op != &macho_kqueue_fops)
		return -EBADF;
	queue = fd_file(fd)->private_data;
	if (queue->owner != current->mm)
		return -EBADF;
	if (nchanges < 0 || nevents < 0)
		return -EINVAL;
	if ((nchanges && !access_ok(in, (size_t)nchanges * sizeof(*in))) ||
	    (nevents && !access_ok(out, (size_t)nevents * sizeof(*out))))
		return -EFAULT;
	if (regs->r9) {
		struct timespec64 ts;

		if (get_timespec64(&ts, (void __user *)regs->r9))
			return -EFAULT;
		if (!timespec64_valid(&ts))
			return -EINVAL;
		deadline = ktime_add_safe(ktime_get(), timespec64_to_ktime(ts));
	}

	for (int base = 0; base < nchanges; ) {
		int chunk = min(nchanges - base, MACHO_KEVENT_BATCH);
		int valid = chunk, out_count = 0, err = 0;
		bool faulted = false;

		if (copy_from_user(in_batch, in + base, chunk * sizeof(*in_batch))) {
			faulted = true;
			for (valid = 0; valid < chunk; valid++) {
				if (copy_from_user(&in_batch[valid], in + base + valid,
						   sizeof(*in_batch)))
					break;
			}
			if (!valid)
				return -EFAULT;
		}

		mutex_lock(&queue->lock);
		for (int j = 0; j < valid; j++) {
			const struct macho_kevent_legacy *record = &in_batch[j];
			struct macho_kevent event = {
				.ident = record->ident, .filter = record->filter,
				.flags = record->flags, .fflags = record->fflags,
				.data = record->data, .udata = record->udata,
			};
			int result = macho_kqueue_change(queue, &event, true);

			if (result || (record->flags & EV_RECEIPT)) {
				if (written + out_count >= nevents) {
					if (result) {
						err = result;
						break;
					}
					continue;
				}
				out_batch[out_count++] = (struct macho_kevent_legacy){
					.ident = event.ident,
					.filter = event.filter,
					.flags = record->flags | EV_ERROR,
					.fflags = event.fflags,
					.data = result ? macho_kevent_error(result) : 0,
					.udata = event.udata,
				};
			}
		}
		mutex_unlock(&queue->lock);

		if (out_count) {
			if (copy_to_user(out + written, out_batch,
					 out_count * sizeof(*out_batch))) {
				for (int j = 0; j < out_count; j++) {
					if (copy_to_user(out + written + j, &out_batch[j],
							 sizeof(*out_batch)))
						return -EFAULT;
				}
			}
			written += out_count;
		}
		if (err)
			return err;
		if (faulted)
			return -EFAULT;
		base += valid;
	}
	if (written || !nevents)
		return written;
	return macho_wait_scan(queue, out, nevents, deadline, regs->r9,
			       MACHO_KEVENT_FMT_LEGACY, NULL);
}

long macho_kevent64(const struct pt_regs *regs)
{
	const struct macho_kevent64 __user *in = (const void __user *)regs->si;
	struct macho_kevent64 __user *out = (void __user *)regs->r10;
	struct macho_kevent64 in_batch[MACHO_KEVENT_BATCH];
	struct macho_kevent64 out_batch[MACHO_KEVENT_BATCH];
	CLASS(fd, fd)(regs->di);
	struct macho_kqueue *queue;
	int nchanges = (s32)regs->dx, nevents = (s32)regs->r8, written = 0;
	u32 kflags = (u32)regs->r9;
	bool immediate = kflags & KEVENT_IMMEDIATE;
	bool error_only = kflags & KEVENT_ERROR_EVENTS;
	bool timed = immediate;
	ktime_t deadline = 0;

	if (fd_empty(fd) || fd_file(fd)->f_op != &macho_kqueue_fops)
		return -EBADF;
	queue = fd_file(fd)->private_data;
	if (queue->owner != current->mm)
		return -EBADF;
	if (kflags & ~(KEVENT_IMMEDIATE | KEVENT_ERROR_EVENTS))
		return -EINVAL;
	if (nchanges < 0 || nevents < 0 || nchanges > 65536 || nevents > 65536)
		return -EINVAL;
	if ((nchanges && (!in || !access_ok(in, (size_t)nchanges * sizeof(*in)))) ||
	    (nevents && (!out || !access_ok(out, (size_t)nevents * sizeof(*out)))))
		return -EFAULT;

	if (!immediate && !error_only) {
		unsigned long timeout_slot;
		u64 timeout_ptr = 0;

		if (check_add_overflow(regs->sp, sizeof(u64), &timeout_slot) ||
		    get_user(timeout_ptr, (const u64 __user *)timeout_slot))
			return -EFAULT;
		if (timeout_ptr) {
			struct timespec64 ts;

			if (get_timespec64(&ts, u64_to_user_ptr(timeout_ptr)))
				return -EFAULT;
			if (!timespec64_valid(&ts))
				return -EINVAL;
			deadline = ktime_add_safe(ktime_get(), timespec64_to_ktime(ts));
			timed = true;
		}
	}

	for (int base = 0; base < nchanges; ) {
		int chunk = min(nchanges - base, MACHO_KEVENT_BATCH);
		int valid = chunk, out_count = 0, err = 0;
		bool faulted = false;

		if (copy_from_user(in_batch, in + base, chunk * sizeof(*in_batch))) {
			faulted = true;
			for (valid = 0; valid < chunk; valid++) {
				if (copy_from_user(&in_batch[valid], in + base + valid,
						   sizeof(*in_batch)))
					break;
			}
			if (!valid)
				return -EFAULT;
		}

		mutex_lock(&queue->lock);
		for (int j = 0; j < valid; j++) {
			const struct macho_kevent64 *record = &in_batch[j];
			struct macho_kevent event = {
				.ident = record->ident,
				.filter = record->filter,
				.flags = record->flags,
				.fflags = record->fflags,
				.data = record->data,
				.udata = record->udata,
				.ext = { record->ext[0], record->ext[1] },
			};
			int result = macho_kqueue_change(queue, &event, true);

			if (result || (record->flags & EV_RECEIPT)) {
				if (written + out_count >= nevents) {
					if (result) {
						err = result;
						break;
					}
					continue;
				}
				out_batch[out_count++] = (struct macho_kevent64){
					.ident = event.ident,
					.filter = event.filter,
					.flags = record->flags | EV_ERROR,
					.fflags = event.fflags,
					.data = result ? macho_kevent_error(result) : 0,
					.udata = event.udata,
					.ext = { event.ext[0], event.ext[1] },
				};
			}
		}
		mutex_unlock(&queue->lock);

		if (out_count) {
			if (copy_to_user(out + written, out_batch,
					 out_count * sizeof(*out_batch))) {
				for (int j = 0; j < out_count; j++) {
					if (copy_to_user(out + written + j, &out_batch[j],
							 sizeof(*out_batch)))
						return -EFAULT;
				}
			}
			written += out_count;
		}
		if (err)
			return err;
		if (faulted)
			return -EFAULT;
		base += valid;
	}
	if (error_only || written || !nevents)
		return written;
	return macho_wait_scan(queue, out, nevents, deadline, timed,
			       MACHO_KEVENT_FMT_64, NULL);
}
