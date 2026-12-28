// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin_state.h>
#include <linux/hash.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/macho_psynch.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/wake_q.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

/* Darwin libpthread's L (issued), U (released), and S (granted) words. */
#define RW_COUNT_MASK		0xffffff00U
#define RW_INCREMENT		0x00000100U
#define RW_L_KERNEL		0x01U
#define RW_L_EXCLUSIVE		0x02U
#define RW_L_WRITER		0x04U
#define RW_L_RESET		0x80U
#define RW_S_UPDATE		0x02U
#define RW_S_SAVE_WRITER	0x04U
#define RW_UPDATE_OVERLAP	0x40U
#define RW_PRIVATE		0x20U
#define RW_OBJECT_SIZE		200U
#define RW_SEQUENCE_OFFSET	32U
#define RW_REAP_BUDGET		4U
#define RW_REAP_THRESHOLD	32U
#define MACHO_RW_HASH_BITS	8
#define MACHO_RW_BUCKETS	(1U << MACHO_RW_HASH_BITS)

struct macho_rw_waiter {
	struct list_head node;
	struct task_struct *task;
	u32 ticket;
	u32 update;
	bool writer;
	bool granted;
};

struct macho_rw_queue {
	struct hlist_node node;
	struct list_head idle;
	struct mm_struct *mm;
	void __user *lock;
	struct list_head waiters;
	u32 drop_cutoff;
	u32 drop_released;
	u32 overlap_start;
	u32 overlap_end;
	bool dropping;
	bool handed_off;
	bool overlapping;
	bool reset_seen;
};

struct macho_rw_bucket {
	spinlock_t lock;
	struct hlist_head queues;
	struct list_head idle;
	unsigned int queue_count;
} ____cacheline_aligned_in_smp;

static struct macho_rw_bucket macho_rw_buckets[MACHO_RW_BUCKETS];

static int __init macho_rw_init(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(macho_rw_buckets); i++) {
		spin_lock_init(&macho_rw_buckets[i].lock);
		INIT_HLIST_HEAD(&macho_rw_buckets[i].queues);
		INIT_LIST_HEAD(&macho_rw_buckets[i].idle);
	}
	return 0;
}
core_initcall(macho_rw_init);

static struct macho_rw_bucket *macho_rw_bucket(struct mm_struct *mm, void __user *lock)
{
	unsigned long key = (unsigned long)mm ^ ((unsigned long)lock >> 2);

	return &macho_rw_buckets[hash_long(key, MACHO_RW_HASH_BITS)];
}

static bool macho_rw_before(u32 a, u32 b)
{
	return (s32)(a - b) < 0;
}

static void macho_rw_free_queue(struct macho_rw_bucket *bucket,
				struct macho_rw_queue *queue)
{
	struct darwin_mm *dmm = darwin_mm(queue->mm);

	list_del(&queue->idle);
	hlist_del(&queue->node);
	bucket->queue_count--;
	if (dmm)
		atomic_dec(&dmm->rw_queues);
	kfree(queue);
}

static void macho_rw_put_queue(struct macho_rw_bucket *bucket,
			       struct macho_rw_queue *queue)
{
	if (!list_empty(&queue->waiters))
		list_del_init(&queue->idle);
	else if (!queue->dropping && !queue->overlapping)
		macho_rw_free_queue(bucket, queue);
	else if (list_empty(&queue->idle))
		list_add_tail(&queue->idle, &bucket->idle);
}

static bool macho_rw_quiescent(const struct macho_rw_queue *queue)
{
	unsigned long address = (unsigned long)queue->lock;
	u32 __user *words = (u32 __user *)ALIGN(address + RW_SEQUENCE_OFFSET, 16);
	u32 released, issued;

	/* A reservation must increment L before its thread can enter the kernel. */
	if (!copy_from_user_nofault(&released, words + 2, sizeof(released)) &&
	    !copy_from_user_nofault(&issued, words, sizeof(issued)))
		return released == (issued & RW_COUNT_MASK);
	return false;
}

static void macho_rw_reap(struct macho_rw_bucket *bucket)
{
	struct macho_rw_queue *queue;
	unsigned int budget = RW_REAP_BUDGET;

	/*
	 * Keep late-arrival state even when no thread is in the kernel.
	 * Sample dormant entries only when the bucket exceeds the threshold.
	 */
	while (budget-- && !list_empty(&bucket->idle)) {
		queue = list_first_entry(&bucket->idle, struct macho_rw_queue, idle);
		if (queue->mm == current->mm && macho_rw_quiescent(queue))
			macho_rw_free_queue(bucket, queue);
		else
			list_move_tail(&queue->idle, &bucket->idle);
	}
}

static struct macho_rw_queue *macho_rw_find_queue(struct macho_rw_bucket *bucket,
						  void __user *lock,
						  struct macho_rw_queue **spare)
{
	struct mm_struct *mm = current->mm;
	struct macho_rw_queue *queue;

	hlist_for_each_entry(queue, &bucket->queues, node)
		if (queue->mm == mm && queue->lock == lock)
			return queue;

	if (!*spare)
		return NULL;
	queue = *spare;
	*spare = NULL;
	queue->mm = mm;
	queue->lock = lock;
	INIT_LIST_HEAD(&queue->waiters);
	INIT_LIST_HEAD(&queue->idle);
	hlist_add_head(&queue->node, &bucket->queues);
	bucket->queue_count++;
	if (darwin_mm(mm))
		atomic_inc(&darwin_mm(mm)->rw_queues);
	return queue;
}

static int macho_rw_enqueue(struct macho_rw_queue *queue, struct macho_rw_waiter *waiter)
{
	struct macho_rw_waiter *pos;

	list_for_each_entry_reverse(pos, &queue->waiters, node) {
		if (pos->ticket == waiter->ticket)
			return -EINVAL;
		if (macho_rw_before(pos->ticket, waiter->ticket)) {
			list_add(&waiter->node, &pos->node);
			return 0;
		}
	}
	list_add(&waiter->node, &queue->waiters);
	return 0;
}

static void macho_rw_grant(struct macho_rw_waiter *waiter, u32 update,
			   struct wake_q_head *wake_q)
{
	struct task_struct *task = waiter->task;

	if (task != current)
		get_task_struct(task);
	list_del_init(&waiter->node);
	waiter->update = update;
	smp_store_release(&waiter->granted, true);
	if (task != current)
		wake_q_add_safe(wake_q, task);
}

static void macho_rw_handoff(struct macho_rw_queue *queue, struct wake_q_head *wake_q)
{
	struct macho_rw_waiter *waiter, *next, *writer = NULL;
	u32 needed, arrived = 0, advance = 0, update;

	if (!queue->dropping)
		return;

	/*
	 * L includes requests which reserved a ticket before unlock but may
	 * arrive here afterwards. Keep the transition pending until their
	 * types are known, so a late older writer cannot lose its turn.
	 */
	needed = (queue->drop_cutoff - queue->drop_released) / RW_INCREMENT;
	list_for_each_entry(waiter, &queue->waiters, node) {
		if (!macho_rw_before(queue->drop_cutoff, waiter->ticket))
			arrived++;
		if (!writer && waiter->writer)
			writer = waiter;
	}
	if (arrived < needed)
		return;

	queue->dropping = false;
	queue->handed_off = true;
	queue->overlapping = false;
	queue->reset_seen = false;

	waiter = list_first_entry(&queue->waiters, struct macho_rw_waiter, node);
	if (waiter == writer) {
		update = RW_INCREMENT | RW_L_EXCLUSIVE | RW_L_KERNEL;
		list_for_each_entry_continue(waiter, &queue->waiters, node) {
			if (waiter->writer) {
				update |= RW_L_WRITER;
				break;
			}
		}
		macho_rw_grant(writer, update, wake_q);
		return;
	}

	list_for_each_entry(waiter, &queue->waiters, node) {
		if (waiter == writer)
			break;
		advance += RW_INCREMENT;
	}

	update = advance;
	if (writer) {
		update |= RW_L_WRITER | RW_L_KERNEL;
	} else {
		queue->overlapping = true;
		queue->overlap_start = queue->drop_released;
		queue->overlap_end = queue->drop_released + advance;
	}

	/*
	 * The first waiter to apply this result advances S for the whole
	 * group. The others see the transition bit cleared and leave it alone.
	 */
	list_for_each_entry_safe(waiter, next, &queue->waiters, node) {
		if (waiter == writer)
			break;
		macho_rw_grant(waiter, update, wake_q);
	}
}

long macho_psynch_rw(void __user *lock, u32 lgen, u32 ugen, u32 sgen,
		     u32 flags, unsigned int operation)
{
	bool drop = operation == DARWIN_PSYNCH_RW_UNLOCK;
	bool writer = operation == DARWIN_PSYNCH_RW_WRLOCK;
	u32 ticket = lgen & RW_COUNT_MASK;
	u32 sequence = sgen & RW_COUNT_MASK;
	struct macho_rw_waiter waiter = {
		.node = LIST_HEAD_INIT(waiter.node),
		.task = current,
		.ticket = ticket,
		.writer = writer,
	};
	struct macho_rw_bucket *bucket;
	struct macho_rw_queue *queue, *spare = NULL;
	DEFINE_WAKE_Q(wake_q);
	long ret = 0;

	if (flags != RW_PRIVATE)
		return -EOPNOTSUPP;
	if ((lgen & ~(RW_COUNT_MASK | RW_L_KERNEL | RW_L_EXCLUSIVE | RW_L_WRITER |
		      RW_L_RESET)) ||
	    !(lgen & RW_L_KERNEL) || (ugen & ~RW_COUNT_MASK) ||
	    (sgen & ~(RW_COUNT_MASK | RW_S_UPDATE | RW_S_SAVE_WRITER)) ||
	    !macho_rw_before(ugen, ticket) ||
	    (writer && !(lgen & RW_L_WRITER)) ||
	    (drop && (!(sgen & RW_S_UPDATE) || sequence != ugen)))
		return -EINVAL;

	/* Packed rwlocks are permitted. libpthread aligns its sequence words. */
	if (!lock || !access_ok(lock, RW_OBJECT_SIZE))
		return -EFAULT;

	bucket = macho_rw_bucket(current->mm, lock);
retry:
	spin_lock(&bucket->lock);
	if (unlikely(bucket->queue_count > RW_REAP_THRESHOLD))
		macho_rw_reap(bucket);
	queue = macho_rw_find_queue(bucket, lock, &spare);
	if (!queue) {
		spin_unlock(&bucket->lock);
		spare = kzalloc_obj(*spare, GFP_KERNEL_ACCOUNT);
		if (!spare)
			return -ENOMEM;
		goto retry;
	}

	/* A reset-tagged reservation may arrive after the same epoch posted. */
	if ((lgen & RW_L_RESET) && !queue->reset_seen) {
		queue->reset_seen = true;
		if (!queue->dropping) {
			queue->handed_off = false;
			queue->overlapping = false;
		}
	}

	if (drop) {
		if ((!queue->dropping && !queue->handed_off) ||
		    macho_rw_before(queue->drop_released, ugen)) {
			queue->dropping = true;
			queue->drop_cutoff = ticket;
			queue->drop_released = ugen;
			macho_rw_handoff(queue, &wake_q);
		}
		macho_rw_put_queue(bucket, queue);
		goto out;
	}

	/*
	 * A reader may have reserved its ticket while libpthread still
	 * displayed the kernel transition, after the reader group was chosen.
	 * Its separate advance must be applied even after S was initialized.
	 */
	if (!writer && queue->overlapping &&
	    !(lgen & (RW_L_WRITER | RW_L_EXCLUSIVE)) && !(sgen & RW_S_SAVE_WRITER) &&
	    !macho_rw_before(sequence, queue->overlap_start) &&
	    !macho_rw_before(queue->overlap_end, sequence)) {
		queue->overlap_end += RW_INCREMENT;
		ret = RW_INCREMENT | RW_UPDATE_OVERLAP;
		goto out;
	}

	ret = macho_rw_enqueue(queue, &waiter);
	if (ret) {
		macho_rw_put_queue(bucket, queue);
		goto out;
	}
	set_current_state(TASK_KILLABLE | TASK_FREEZABLE);
	macho_rw_handoff(queue, &wake_q);
	macho_rw_put_queue(bucket, queue);
	spin_unlock(&bucket->lock);
	wake_up_q(&wake_q);
	kfree(spare);

	for (;;) {
		if (smp_load_acquire(&waiter.granted))
			break;
		if (fatal_signal_pending(current)) {
			ret = -ERESTARTSYS;
			break;
		}
		schedule();
		set_current_state(TASK_KILLABLE | TASK_FREEZABLE);
	}
	__set_current_state(TASK_RUNNING);

	if (smp_load_acquire(&waiter.granted) && list_empty(&waiter.node))
		return waiter.update;

	spin_lock(&bucket->lock);
	if (waiter.granted) {
		ret = waiter.update;
	} else {
		list_del_init(&waiter.node);
		macho_rw_put_queue(bucket, queue);
	}
	spin_unlock(&bucket->lock);
	return ret;

out:
	spin_unlock(&bucket->lock);
	wake_up_q(&wake_q);
	kfree(spare);
	return ret;
}

void macho_psynch_rw_exit(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_rw_queue *queue;
	struct hlist_node *tmp;
	unsigned int i;

	if (!dmm || atomic_read(&dmm->rw_queues) <= 0)
		return;
	for (i = 0; i < ARRAY_SIZE(macho_rw_buckets) &&
		    atomic_read(&dmm->rw_queues) > 0; i++) {
		if (!READ_ONCE(macho_rw_buckets[i].queue_count))
			continue;
		spin_lock(&macho_rw_buckets[i].lock);
		hlist_for_each_entry_safe(queue, tmp, &macho_rw_buckets[i].queues, node)
			if (queue->mm == mm)
				macho_rw_free_queue(&macho_rw_buckets[i], queue);
		spin_unlock(&macho_rw_buckets[i].lock);
	}
}
