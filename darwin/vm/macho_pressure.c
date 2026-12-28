// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_memory.h>
#include <linux/macho_pressure.h>
#include <linux/macho_proc.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmstat.h>
#include <linux/workqueue.h>

#include "page_alloc.h"

#define EV_ADD			0x0001U
#define EV_DELETE		0x0002U
#define EV_ENABLE		0x0004U
#define EV_DISABLE		0x0008U
#define EV_ONESHOT		0x0010U
#define EV_CLEAR		0x0020U
#define EV_DISPATCH		0x0080U
#define EV_UDATA_SPECIFIC	0x0100U
#define EV_DISPATCH2		(EV_DISPATCH | EV_UDATA_SPECIFIC)

#define PRESSURE_NORMAL		0x01U
#define PRESSURE_WARN		0x02U
#define PRESSURE_CRITICAL	0x04U
#define PRESSURE_SYSTEM		(PRESSURE_NORMAL | PRESSURE_WARN | PRESSURE_CRITICAL)
#define PRESSURE_LOW_SWAP	0x08U
#define PRESSURE_LIMIT_WARN	0x10U
#define PRESSURE_LIMIT_CRITICAL	0x20U
#define PRESSURE_LIMIT		(PRESSURE_LIMIT_WARN | PRESSURE_LIMIT_CRITICAL)
#define PRESSURE_MSL		0xf0000000U
#define PRESSURE_PUBLIC		(PRESSURE_SYSTEM | PRESSURE_LIMIT | \
				 PRESSURE_LOW_SWAP | PRESSURE_MSL)

#define PRESSURE_TARGET_DELAY	msecs_to_jiffies(250)
#define PRESSURE_RELIEF_DELAY	(5 * HZ)
#define PRESSURE_REST_DELAY	(25 * HZ)

enum pressure_headroom {
	HEADROOM_BELOW_MIN,
	HEADROOM_AT_MIN,
	HEADROOM_AT_LOW,
	HEADROOM_AT_HIGH,
};

enum pressure_observation {
	RECLAIM_OBSERVED = BIT(0),
	RECLAIM_STALLED = BIT(1),
};

struct macho_pressure_owner {
	struct hlist_node hash;
	struct list_head notes;
	struct list_head system;
	struct mm_struct *mm;
	u64 episode, round;
	u32 interested;
	unsigned int limits;
};

struct macho_pressure_note {
	struct list_head link;
	struct macho_pressure_owner *owner;
	struct macho_kevent event;
	void (*notify)(void *context);
	void *context;
	u32 pending, issued[2];
	bool enabled, deleting, limit_pending;
};

/*
 * Serializes owner lifetime, interest, publication and all pending data.
 * The owner uses an mm_count reference. __mmput removes it before the
 * workqueue teardown. A note can remain in a file after its owner exits.
 */
static DEFINE_SPINLOCK(pressure_lock);
static DEFINE_HASHTABLE(pressure_owners, 8);
static LIST_HEAD(pressure_listeners);
static u32 pressure_level = PRESSURE_NORMAL;
static u64 pressure_episode, pressure_round;
static bool pressure_resting, pressure_sent;
static unsigned long pressure_next;
static atomic_t observations = ATOMIC_INIT(0);
static struct workqueue_struct *pressure_wq;

static void pressure_observe(struct work_struct *work);
static void pressure_dispatch(struct work_struct *work);
static DECLARE_DELAYED_WORK(pressure_observer, pressure_observe);
static DECLARE_DELAYED_WORK(pressure_delivery, pressure_dispatch);

static int __init macho_pressure_init(void)
{
	struct workqueue_struct *wq = alloc_ordered_workqueue("macho-pressure", WQ_MEM_RECLAIM);

	if (!wq)
		return -ENOMEM;
	/* Reclaim can already be running while the boot initcalls run. */
	smp_store_release(&pressure_wq, wq);
	return 0;
}
subsys_initcall(macho_pressure_init);

u32 macho_pressure_level(void)
{
	return READ_ONCE(pressure_level);
}

static struct macho_pressure_owner *pressure_owner_find(const struct mm_struct *mm)
{
	struct macho_pressure_owner *owner;

	hash_for_each_possible(pressure_owners, owner, hash, (unsigned long)mm)
		if (owner->mm == mm)
			return owner;
	return NULL;
}

static bool pressure_note_ready(const struct macho_pressure_note *note)
{
	return note->enabled && (note->deleting || note->pending);
}

static void pressure_owner_interest(struct macho_pressure_owner *owner)
{
	struct macho_pressure_note *note;

	owner->interested = 0;
	owner->limits = 0;
	list_for_each_entry(note, &owner->notes, link) {
		if (!note->deleting)
			owner->interested |= note->event.fflags & PRESSURE_SYSTEM;
		owner->limits += note->limit_pending;
	}
	if (darwin_mm(owner->mm)) {
		struct darwin_mm *dmm = darwin_mm(owner->mm);

		WRITE_ONCE(dmm->pressure_limit_armed,
			   owner->limits && (READ_ONCE(dmm->memlimit_active_mb) ||
					     READ_ONCE(dmm->memlimit_inactive_mb)));
	}
	if (owner->interested) {
		if (list_empty(&owner->system))
			list_add_tail(&owner->system, &pressure_listeners);
	} else {
		list_del_init(&owner->system);
	}
}

static void pressure_kick_locked(void)
{
	/* Pair with the initcall's publication of the rescuer queue. */
	struct workqueue_struct *wq = smp_load_acquire(&pressure_wq);
	unsigned long now = jiffies;
	unsigned long delay = 0;

	if (!wq || list_empty(&pressure_listeners))
		return;
	if ((pressure_sent || pressure_resting) && time_before(now, pressure_next))
		delay = pressure_next - now;
	mod_delayed_work(wq, &pressure_delivery, delay);
}

static void pressure_dispatch(struct work_struct *work)
{
	struct macho_pressure_owner *owner, *target = NULL;
	struct macho_pressure_note *note;
	u32 level;
	u64 footprint = 0;
	bool interested = false;

	guard(spinlock_irqsave)(&pressure_lock);
	if ((pressure_sent || pressure_resting) && time_before(jiffies, pressure_next)) {
		pressure_kick_locked();
		return;
	}
	if (pressure_resting) {
		pressure_round++;
		pressure_resting = false;
	}
	level = pressure_level;
	list_for_each_entry(owner, &pressure_listeners, system) {
		u64 size;

		if (!(owner->interested & level))
			continue;
		interested = true;
		if (level == PRESSURE_NORMAL ? owner->episode != pressure_episode :
		    owner->round == pressure_round)
			continue;
		size = macho_footprint_bytes(owner->mm);
		if (!target || size > footprint) {
			target = owner;
			footprint = size;
		}
	}
	if (!target) {
		pressure_sent = false;
		if (interested && level != PRESSURE_NORMAL) {
			pressure_resting = true;
			pressure_next = jiffies + PRESSURE_REST_DELAY;
			pressure_kick_locked();
		}
		return;
	}
	if (level == PRESSURE_NORMAL)
		target->episode = 0;
	else
		target->episode = pressure_episode;
	target->round = pressure_round;
	list_for_each_entry(note, &target->notes, link) {
		if (note->deleting || !(note->event.fflags & level))
			continue;
		note->pending = level;
		if (note->enabled)
			note->notify(note->context);
	}
	pressure_sent = true;
	pressure_next = jiffies + PRESSURE_TARGET_DELAY;
	pressure_kick_locked();
}

static void pressure_publish(u32 level)
{
	guard(spinlock_irqsave)(&pressure_lock);
	if (level == pressure_level)
		return;
	if (pressure_level == PRESSURE_NORMAL)
		pressure_episode++;
	WRITE_ONCE(pressure_level, level);
	pressure_round++;
	pressure_resting = false;
	pressure_kick_locked();
}

/*
 * Test order-0 watermarks and reserve rules for the unrestricted movable
 * user-page allocation class, including its eligible fallback zones.
 */
static enum pressure_headroom pressure_watermark(void)
{
	const int highest = gfp_zone(GFP_HIGHUSER_MOVABLE);
	enum pressure_headroom best = HEADROOM_BELOW_MIN;
	struct zone *zone;

	for_each_populated_zone(zone) {
		long free;

		if (!managed_zone(zone) || zone_idx(zone) > highest)
			continue;
		free = zone_page_state_snapshot(zone, NR_FREE_PAGES);
		/* Ignore temporary fragmentation boosts for this order-0 signal. */
		if (__zone_watermark_ok(zone, 0, READ_ONCE(zone->_watermark[WMARK_HIGH]), highest,
					ALLOC_CMA, free))
			return HEADROOM_AT_HIGH;
		if (__zone_watermark_ok(zone, 0, READ_ONCE(zone->_watermark[WMARK_LOW]), highest,
					ALLOC_CMA, free))
			best = HEADROOM_AT_LOW;
		else if (best < HEADROOM_AT_MIN &&
			 __zone_watermark_ok(zone, 0, READ_ONCE(zone->_watermark[WMARK_MIN]),
					     highest, ALLOC_CMA, free))
			best = HEADROOM_AT_MIN;
	}
	return best;
}

static void pressure_observe(struct work_struct *work)
{
	static unsigned long relief_at;
	static u32 relief_level;
	bool stalled = atomic_xchg(&observations, 0) & RECLAIM_STALLED;
	unsigned long now = jiffies;
	u32 level = macho_pressure_level(), next = level;
	enum pressure_headroom headroom = pressure_watermark();

	if (headroom == HEADROOM_AT_HIGH)
		next = PRESSURE_NORMAL;
	else if (headroom == HEADROOM_BELOW_MIN && stalled)
		next = PRESSURE_CRITICAL;
	else if (level == PRESSURE_NORMAL && headroom < HEADROOM_AT_LOW)
		next = PRESSURE_WARN;
	else if (level == PRESSURE_CRITICAL && headroom >= HEADROOM_AT_MIN)
		next = PRESSURE_WARN;

	if (next >= level) {
		relief_level = 0;
		pressure_publish(next);
	} else if (relief_level != next) {
		relief_level = next;
		relief_at = now + PRESSURE_RELIEF_DELAY;
	} else if (time_after_eq(now, relief_at)) {
		relief_level = 0;
		pressure_publish(next);
	}
	/* Freeing memory can restore watermarks after hopeless kswapd sleeps. */
	if (macho_pressure_level() != PRESSURE_NORMAL)
		queue_delayed_work(pressure_wq, &pressure_observer,
				   relief_level ? relief_at - now : PRESSURE_RELIEF_DELAY);
}

void macho_pressure_reclaim(bool stalled)
{
	/* Pair with the initcall's publication of the rescuer queue. */
	struct workqueue_struct *wq = smp_load_acquire(&pressure_wq);
	int observation = stalled ? RECLAIM_STALLED : RECLAIM_OBSERVED;

	if (wq && !atomic_fetch_or(observation, &observations))
		mod_delayed_work(wq, &pressure_observer, 0);
}

static bool pressure_limit_left(const struct macho_pressure_note *note, const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm_ro(mm);
	u32 active_limit = READ_ONCE(dmm->memlimit_active_mb);
	u32 inactive_limit = READ_ONCE(dmm->memlimit_inactive_mb);
	u32 interest = note->event.fflags & PRESSURE_LIMIT;
	u32 issued;

	if (active_limit == inactive_limit || !active_limit)
		issued = note->issued[0];
	else if (!inactive_limit)
		issued = note->issued[1];
	else
		issued = note->issued[0] & note->issued[1];
	return !note->deleting && (interest & ~issued);
}

static u64 pressure_footprint_upper_bound(struct mm_struct *mm)
{
	unsigned long pages = get_mm_counter(mm, MM_ANONPAGES) +
			      get_mm_counter(mm, MM_SWAPENTS);
#ifdef CONFIG_SMP
	pages += 2UL * READ_ONCE(percpu_counter_batch) * num_online_cpus();
#endif
	return (u64)pages << PAGE_SHIFT;
}

void macho_footprint_charge(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	u32 active_limit, inactive_limit;
	struct macho_pressure_owner *owner;
	struct macho_pressure_note *note;
	u64 min_limit, limit, footprint;
	bool active;
	u32 events;

	if (!dmm)
		return;
	active_limit = READ_ONCE(dmm->memlimit_active_mb);
	inactive_limit = READ_ONCE(dmm->memlimit_inactive_mb);

	if (!active_limit && !inactive_limit) {
		WRITE_ONCE(dmm->pressure_limit_armed, false);
		return;
	}
	min_limit = (u64)(active_limit && inactive_limit ?
			  min(active_limit, inactive_limit) :
			  (active_limit ?: inactive_limit)) * SZ_1M;
	if (pressure_footprint_upper_bound(mm) < div_u64(min_limit * 4, 5))
		return;
	guard(spinlock_irqsave)(&pressure_lock);
	owner = pressure_owner_find(mm);
	if (!owner || !owner->limits) {
		WRITE_ONCE(dmm->pressure_limit_armed, false);
		return;
	}
	active = active_limit != inactive_limit &&
		macho_memlimit_uses_active(READ_ONCE(dmm->dirty_state));
	limit = (u64)(active ? active_limit : inactive_limit) * SZ_1M;
	if (!limit)
		return;
	footprint = macho_footprint_bytes(mm);
	if (footprint < div_u64(limit * 4, 5))
		return;
	events = PRESSURE_LIMIT_WARN;
	if (footprint > limit)
		events |= PRESSURE_LIMIT_CRITICAL;
	list_for_each_entry(note, &owner->notes, link) {
		u32 fired;

		if (!note->limit_pending)
			continue;
		fired = events & note->event.fflags & ~note->issued[active];
		note->issued[active] |= fired;
		if (fired)
			note->pending = fired & PRESSURE_LIMIT_CRITICAL ?
					PRESSURE_LIMIT_CRITICAL : PRESSURE_LIMIT_WARN;
		if (!pressure_limit_left(note, mm)) {
			note->limit_pending = false;
			if (!--owner->limits)
				WRITE_ONCE(dmm->pressure_limit_armed, false);
		}
		if (fired && note->enabled)
			note->notify(note->context);
	}
}

static void pressure_note_unlink(struct macho_pressure_note *note)
{
	struct macho_pressure_owner *owner = note->owner;

	if (!owner)
		return;
	list_del_init(&note->link);
	note->owner = NULL;
	note->pending = 0;
	note->enabled = false;
	pressure_owner_interest(owner);
}

void macho_pressure_owner_exit(struct mm_struct *mm)
{
	struct macho_pressure_owner *owner;
	struct macho_pressure_note *note, *next;
	unsigned int bucket = hash_min((unsigned long)mm, HASH_BITS(pressure_owners));

	/* No attachment can create an owner once mm_users reaches zero. */
	if (hlist_empty(&pressure_owners[bucket]))
		return;
	scoped_guard(spinlock_irqsave, &pressure_lock) {
		owner = pressure_owner_find(mm);
		if (!owner)
			return;
		if (darwin_mm(mm))
			WRITE_ONCE(darwin_mm(mm)->pressure_limit_armed, false);
		hash_del(&owner->hash);
		list_del_init(&owner->system);
		list_for_each_entry_safe(note, next, &owner->notes, link) {
			list_del_init(&note->link);
			note->owner = NULL;
			note->pending = 0;
			note->enabled = false;
		}
	}
	mmdrop(mm);
	kfree(owner);
}

struct macho_pressure_note *macho_pressure_note_attach(struct mm_struct *mm,
					     const struct macho_kevent *event,
					     void (*notify)(void *context), void *context)
{
	struct macho_pressure_owner *owner, *new __free(kfree) = NULL;
	struct macho_pressure_note *note __free(kfree) = NULL;

	if (!(event->flags & EV_ADD) || (event->flags & EV_DELETE))
		return ERR_PTR(-ENOENT);
	/* Darwin ENOTSUP is distinct from EOPNOTSUPP. */
	if (event->fflags & ~PRESSURE_PUBLIC)
		return ERR_PTR(-ENOTSUPP);
	note = kzalloc_obj(*note, GFP_KERNEL_ACCOUNT);
	if (!note)
		return ERR_PTR(-ENOMEM);
	note->event = (struct macho_kevent) {
		.ident = event->ident,
		.filter = MACHO_EVFILT_MEMORYSTATUS,
		.flags = EV_CLEAR | (event->flags & (EV_DISPATCH2 | EV_ONESHOT)),
		.qos = event->qos,
		.udata = event->udata,
		.fflags = event->fflags,
	};
	note->notify = notify;
	note->context = context;
	note->enabled = !(event->flags & EV_DISABLE);
	note->limit_pending = event->fflags & PRESSURE_LIMIT;
	new = kzalloc_obj(*new, GFP_KERNEL_ACCOUNT);
	guard(spinlock_irqsave)(&pressure_lock);
	if (!atomic_read(&mm->mm_users))
		return ERR_PTR(-ENOENT);
	owner = pressure_owner_find(mm);
	if (!owner) {
		if (!new)
			return ERR_PTR(-ENOMEM);
		owner = no_free_ptr(new);
		owner->mm = mm;
		mmgrab(mm);
		INIT_LIST_HEAD(&owner->notes);
		INIT_LIST_HEAD(&owner->system);
		hash_add(pressure_owners, &owner->hash, (unsigned long)mm);
	}
	note->owner = owner;
	list_add_tail(&note->link, &owner->notes);
	pressure_owner_interest(owner);
	if (pressure_level != PRESSURE_NORMAL && (owner->interested & pressure_level))
		pressure_kick_locked();
	return no_free_ptr(note);
}

void macho_pressure_note_detach(struct macho_pressure_note *note)
{
	scoped_guard(spinlock_irqsave, &pressure_lock)
		pressure_note_unlink(note);
	kfree(note);
}

bool macho_pressure_note_matches(const struct macho_pressure_note *note,
				 const struct macho_kevent *event)
{
	const struct macho_kevent *saved = &note->event;

	return saved->ident == event->ident &&
		!((saved->flags ^ event->flags) & EV_UDATA_SPECIFIC) &&
		(!(saved->flags & EV_UDATA_SPECIFIC) || saved->udata == event->udata);
}

/* On success keep the note, or tell the queue to unlink it. */
int macho_pressure_note_change(struct macho_pressure_note *note, const struct macho_kevent *event,
			       bool *ready)
{
	u16 flags = event->flags;
	u32 interest = event->fflags & PRESSURE_PUBLIC;

	guard(spinlock_irqsave)(&pressure_lock);
	*ready = false;
	if (!note->owner)
		return -ENOENT;
	if (flags & EV_DISABLE)
		flags &= ~EV_ENABLE;
	if (flags & EV_DELETE) {
		if ((note->event.flags & EV_DISPATCH2) != EV_DISPATCH2 || note->enabled ||
		    (flags & EV_ENABLE)) {
			pressure_note_unlink(note);
			return MACHO_PRESSURE_NOTE_DROP;
		}
		note->deleting = true;
		note->limit_pending = false;
		note->pending = 0;
		pressure_owner_interest(note->owner);
		return -EINPROGRESS;
	}
	if (!note->deleting) {
		if (!(note->event.flags & EV_UDATA_SPECIFIC))
			note->event.udata = event->udata;
		note->issued[0] &= interest;
		note->issued[1] &= interest;
		note->event.fflags = interest;
		note->limit_pending = pressure_limit_left(note, note->owner->mm);
		pressure_owner_interest(note->owner);
		if (pressure_level != PRESSURE_NORMAL && (interest & pressure_level))
			pressure_kick_locked();
	}
	/* A touch with EV_ADD changes interest but does not rearm an existing note. */
	if (flags & EV_ENABLE)
		note->enabled = true;
	else if (flags & EV_DISABLE)
		note->enabled = false;
	*ready = pressure_note_ready(note);
	return MACHO_PRESSURE_NOTE_NONE;
}

enum macho_pressure_note_result macho_pressure_note_take(struct macho_pressure_note *note,
							 struct macho_kevent *out)
{
	guard(spinlock_irqsave)(&pressure_lock);
	if (!pressure_note_ready(note))
		return MACHO_PRESSURE_NOTE_NONE;
	if (!out)
		return MACHO_PRESSURE_NOTE_KEEP;
	*out = note->event;
	out->fflags = note->pending;
	note->pending = 0;
	if (note->deleting) {
		out->flags = EV_DISPATCH2 | EV_ONESHOT | EV_DELETE;
		pressure_note_unlink(note);
		return MACHO_PRESSURE_NOTE_DROP;
	}
	if ((out->flags & (EV_DISPATCH2 | EV_ONESHOT)) == (EV_DISPATCH2 | EV_ONESHOT)) {
		note->deleting = true;
		note->limit_pending = false;
		pressure_owner_interest(note->owner);
	} else if (out->flags & EV_ONESHOT) {
		pressure_note_unlink(note);
		return MACHO_PRESSURE_NOTE_DROP;
	}
	if (out->flags & EV_DISPATCH)
		note->enabled = false;
	return MACHO_PRESSURE_NOTE_KEEP;
}
