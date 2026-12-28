// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin /dev/fsevents bounded ring-queue stream and VFS mutation hooks.
 */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/jiffies.h>
#include <linux/jump_label.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/macho_fs.h>
#include <linux/macho_fsevents.h>
#include <linux/macho_proc.h>
#include <linux/magic.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/poll.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timer.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

#define DARWIN_FSEVENTS_MAX_FILTER_SIZE		4096
#define DARWIN_FSEVENTS_MAX_EVENTS		16
#define DARWIN_FSEVENTS_DEFAULT_DEPTH		4096
#define DARWIN_FSEVENTS_MIN_DEPTH		64
#define DARWIN_FSEVENTS_MAX_DEPTH		16384
#define MACHO_FSEVENTS_MAX_PENDING		2048U
#define MACHO_FSEVENTS_DELAY_MS			10U
#define MACHO_FSEVENTS_QUIET_MS			50U
#define MACHO_FSEVENTS_MAX_DELAY_MS		800U
#define MACHO_FSEVENTS_READ_BATCH		64U
#define MACHO_FSEVENTS_READ_BUF_SIZE		4096U
#define MACHO_FSEVENTS_FAST_PATH_LEN		256U
#define MACHO_FSEVENTS_SLAB_SIZE		320U

#define DARWIN_FSEVENTS_DEVICE_FILTER		0x800c7364U
#define DARWIN_FSEVENTS_WANT_COMPACT_EVENTS	0x20007365U
#define DARWIN_FSEVENTS_WANT_EXTENDED_INFO	0x20007366U
#define DARWIN_FSEVENTS_GET_CURRENT_ID		0x40087367U
#define DARWIN_FSEVENTS_UNMOUNT_PENDING_ACK	0x80047368U

#define DARWIN_FSE_EVENTS_DROPPED		999
#define DARWIN_FSE_IGNORE			0
#define DARWIN_FSE_REPORT			1

#define DARWIN_FSE_ARG_STRING			0x0002U
#define DARWIN_FSE_ARG_INT64			0x0005U
#define DARWIN_FSE_ARG_INO			0x0007U
#define DARWIN_FSE_ARG_UID			0x0008U
#define DARWIN_FSE_ARG_DEV			0x0009U
#define DARWIN_FSE_ARG_MODE			0x000aU
#define DARWIN_FSE_ARG_GID			0x000bU
#define DARWIN_FSE_ARG_FINFO			0x000cU
#define DARWIN_FSE_ARG_DONE			0xb33fU

struct darwin_fsevents_clone_args {
	u64 event_list;
	s32 num_events;
	s32 queue_depth;
	u64 fd_out;
};

static_assert(sizeof(struct darwin_fsevents_clone_args) == 24);

struct darwin_fsevents_dev_filter_args {
	u32 num_devices;
	u64 devices;
} __packed;

static_assert(sizeof(struct darwin_fsevents_dev_filter_args) == 12);

struct darwin_fse_finfo {
	u64 ino;
	u32 dev;
	s32 mode;
	u32 uid;
	u32 gid;
};

static_assert(sizeof(struct darwin_fse_finfo) == 24);

#define MACHO_FSEVENTS_MAX_RECORD_SIZE \
	(8U + 2U * (4U + DARWIN_MAXPATHLEN + 44U) + 12U + 2U)
static_assert(MACHO_FSEVENTS_MAX_RECORD_SIZE <= MACHO_FSEVENTS_READ_BUF_SIZE);

struct macho_fsevent_item {
	refcount_t refs;
	s32 type;
	u64 event_id;
	u64 abstime_ns;
	s32 pid;
	u16 src_len;
	u16 dst_len;
	struct darwin_fse_finfo src;
	struct darwin_fse_finfo dst;
	u8 slab_alloc;
	char paths[];
};

#define MACHO_FSEVENTS_SLAB_CAP \
	(MACHO_FSEVENTS_SLAB_SIZE - offsetof(struct macho_fsevent_item, paths))
static_assert(offsetof(struct macho_fsevent_item, paths) <
	      MACHO_FSEVENTS_SLAB_SIZE);

static struct kmem_cache *macho_fsevents_item_cache;

struct macho_fsevents_dev_filter {
	struct rcu_head rcu;
	u32 count;
	u32 devs[];
};

struct macho_fsevents_watcher {
	struct list_head node;
	spinlock_t lock;
	wait_queue_head_t wait;
	u8 actions[DARWIN_FSEVENTS_MAX_EVENTS];
	struct macho_fsevents_dev_filter __rcu *dev_filter;
	u8 *read_buf;
	bool compact_events;
	bool extended_info;
	bool dropped;
	bool reading;
	bool draining;
	bool wake_pending;
	u32 capacity;
	u32 head;
	u32 tail;
	u32 count;
	u64 max_event_id;
	struct macho_fsevent_item **ring;
};

struct macho_fsevents_last_ev {
	spinlock_t lock;
	u64 event_id;
	u64 abstime_ns;
	u64 ino;
	u32 dev;
	u32 gen;
	s32 type;
	s32 pid;
};

DEFINE_STATIC_KEY_FALSE(macho_fsevents_active_key);
u32 macho_fsevents_type_mask;
static u32 macho_fsevents_dev_filter_count;
static atomic64_t macho_fsevents_next_id = ATOMIC64_INIT(1);
static DEFINE_SPINLOCK(macho_fsevents_watchers_lock);
static LIST_HEAD(macho_fsevents_watchers);
static bool macho_fsevents_timer_armed;
static unsigned long macho_fsevents_timer_deadline;

static struct macho_fsevents_last_ev macho_fsevents_last = {
	.lock = __SPIN_LOCK_UNLOCKED(macho_fsevents_last.lock),
	.type = -1,
};

static void macho_fsevents_wakeup_timer_fn(struct timer_list *t)
{
	struct macho_fsevents_watcher *w;

	spin_lock(&macho_fsevents_watchers_lock);
	WRITE_ONCE(macho_fsevents_timer_armed, false);
	list_for_each_entry(w, &macho_fsevents_watchers, node) {
		bool do_wake = false;

		spin_lock(&w->lock);
		if ((w->count > 0 || w->dropped) &&
		    !w->draining && !w->wake_pending) {
			w->wake_pending = true;
			do_wake = true;
		}
		spin_unlock(&w->lock);
		if (do_wake)
			wake_up_interruptible(&w->wait);
	}
	spin_unlock(&macho_fsevents_watchers_lock);
}

static DEFINE_TIMER(macho_fsevents_wakeup_timer,
		    macho_fsevents_wakeup_timer_fn);

static void macho_fsevents_arm_timer_locked(unsigned int delay_ms, bool slide)
{
	unsigned long now = jiffies;
	unsigned long target = now + max_t(unsigned long,
					   msecs_to_jiffies(delay_ms), 1UL);

	lockdep_assert_held(&macho_fsevents_watchers_lock);
	if (!macho_fsevents_timer_armed) {
		WRITE_ONCE(macho_fsevents_timer_armed, true);
		macho_fsevents_timer_deadline =
			now + max_t(unsigned long,
				    msecs_to_jiffies(MACHO_FSEVENTS_MAX_DELAY_MS),
				    1UL);
		if (time_after(target, macho_fsevents_timer_deadline))
			target = macho_fsevents_timer_deadline;
		mod_timer(&macho_fsevents_wakeup_timer, target);
	} else if (slide) {
		if (time_after(target, macho_fsevents_timer_deadline))
			target = macho_fsevents_timer_deadline;
		if (time_after(target, macho_fsevents_wakeup_timer.expires))
			mod_timer(&macho_fsevents_wakeup_timer, target);
	} else if (time_before(target, macho_fsevents_wakeup_timer.expires)) {
		mod_timer(&macho_fsevents_wakeup_timer, target);
	}
}

static void macho_fsevents_arm_timer(void)
{
	spin_lock_bh(&macho_fsevents_watchers_lock);
	macho_fsevents_arm_timer_locked(MACHO_FSEVENTS_DELAY_MS, false);
	spin_unlock_bh(&macho_fsevents_watchers_lock);
}

static void macho_fsevents_last_reset(void)
{
	if (!READ_ONCE(macho_fsevents_last.event_id))
		return;
	spin_lock_bh(&macho_fsevents_last.lock);
	WRITE_ONCE(macho_fsevents_last.event_id, 0);
	macho_fsevents_last.type = -1;
	spin_unlock_bh(&macho_fsevents_last.lock);
}

static void macho_fsevents_recalc_mask_locked(void)
{
	struct macho_fsevents_watcher *w;
	u32 mask = 0;
	u32 filters = 0;

	lockdep_assert_held(&macho_fsevents_watchers_lock);
	list_for_each_entry(w, &macho_fsevents_watchers, node) {
		const struct macho_fsevents_dev_filter *filt;

		for (unsigned int i = 0; i < DARWIN_FSEVENTS_MAX_EVENTS; i++) {
			if (w->actions[i] == DARWIN_FSE_REPORT)
				mask |= BIT(i);
		}
		filt = rcu_dereference_protected(w->dev_filter,
				lockdep_is_held(&macho_fsevents_watchers_lock));
		if (filt && filt->count)
			filters++;
	}
	WRITE_ONCE(macho_fsevents_type_mask, mask);
	WRITE_ONCE(macho_fsevents_dev_filter_count, filters);
	/*
	 * Invalidate the unread-event coalesce cache on watcher attach, filter
	 * change, or release so a newly attached or widened watcher never has
	 * its first event coalesced into a pre-attach event held by an older
	 * watcher.
	 */
	macho_fsevents_last_reset();
}

bool macho_fsevents_ioctl_cmd(unsigned int cmd)
{
	switch (cmd) {
	case DARWIN_FSEVENTS_CLONE:
	case DARWIN_FSEVENTS_DEVICE_FILTER:
	case DARWIN_FSEVENTS_WANT_COMPACT_EVENTS:
	case DARWIN_FSEVENTS_WANT_EXTENDED_INFO:
	case DARWIN_FSEVENTS_GET_CURRENT_ID:
	case DARWIN_FSEVENTS_UNMOUNT_PENDING_ACK:
		return true;
	default:
		return false;
	}
}

static bool macho_fsevents_coalescible(int type)
{
	switch (type) {
	case MACHO_FSE_STAT_CHANGED:
	case MACHO_FSE_CONTENT_MODIFIED:
	case MACHO_FSE_FINDER_INFO_CHANGED:
	case MACHO_FSE_XATTR_MODIFIED:
	case MACHO_FSE_XATTR_REMOVED:
		return true;
	default:
		return false;
	}
}

static bool macho_fsevents_can_coalesce(int type, s32 pid,
					const struct darwin_fse_finfo *info,
					u32 gen, u64 now)
{
	bool match;

	if (!READ_ONCE(macho_fsevents_last.event_id))
		return false;

	spin_lock_bh(&macho_fsevents_last.lock);
	match = macho_fsevents_last.event_id != 0 &&
		macho_fsevents_last.type == type &&
		macho_fsevents_last.pid == pid &&
		macho_fsevents_last.dev == info->dev &&
		macho_fsevents_last.ino == info->ino &&
		macho_fsevents_last.gen == gen &&
		now >= macho_fsevents_last.abstime_ns &&
		(now - macho_fsevents_last.abstime_ns) < NSEC_PER_SEC;
	spin_unlock_bh(&macho_fsevents_last.lock);
	return match;
}

static void macho_fsevents_last_record(const struct macho_fsevent_item *item,
				       bool track_coalesce, u32 inode_gen)
{
	if (track_coalesce) {
		spin_lock_bh(&macho_fsevents_last.lock);
		WRITE_ONCE(macho_fsevents_last.event_id, item->event_id);
		macho_fsevents_last.abstime_ns = item->abstime_ns;
		macho_fsevents_last.ino = item->src.ino;
		macho_fsevents_last.dev = item->src.dev;
		macho_fsevents_last.gen = inode_gen;
		macho_fsevents_last.type = item->type;
		macho_fsevents_last.pid = item->pid;
		spin_unlock_bh(&macho_fsevents_last.lock);
	} else {
		macho_fsevents_last_reset();
	}
}

static void macho_fsevents_last_clear(u64 event_id)
{
	if (likely(READ_ONCE(macho_fsevents_last.event_id) != event_id))
		return;
	spin_lock_bh(&macho_fsevents_last.lock);
	if (macho_fsevents_last.event_id == event_id) {
		WRITE_ONCE(macho_fsevents_last.event_id, 0);
		macho_fsevents_last.type = -1;
	}
	spin_unlock_bh(&macho_fsevents_last.lock);
}

static void macho_fsevent_item_put(struct macho_fsevent_item *item)
{
	if (item && refcount_dec_and_test(&item->refs)) {
		macho_fsevents_last_clear(item->event_id);
		if (likely(item->slab_alloc))
			kmem_cache_free(macho_fsevents_item_cache, item);
		else
			kfree(item);
	}
}

static bool macho_fsevents_skip_sb(const struct super_block *sb,
				   const struct vfsmount *mnt)
{
	if (!sb || (mnt && (mnt->mnt_flags & MNT_INTERNAL)))
		return true;
	switch (sb->s_magic) {
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case DEVPTS_SUPER_MAGIC:
	case SOCKFS_MAGIC:
	case PIPEFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
		return true;
	case TMPFS_MAGIC:
		/* Match XNU need_fsevent(): skip /dev (VT_DEVFS). */
		return sb->s_type && sb->s_type->name &&
		       !strcmp(sb->s_type->name, "devtmpfs");
	default:
		return false;
	}
}

static void macho_fsevents_fill_finfo(const struct inode *inode,
				      struct darwin_fse_finfo *info)
{
	if (!inode) {
		memset(info, 0, sizeof(*info));
		return;
	}
	info->ino = inode->i_ino;
	info->dev = macho_dev_encodable(inode->i_sb->s_dev) ?
		    macho_device_number(inode->i_sb->s_dev) : 0;
	info->mode = (s32)inode->i_mode;
	info->uid = from_kuid_munged(&init_user_ns, inode->i_uid);
	info->gid = from_kgid_munged(&init_user_ns, inode->i_gid);
}

static bool macho_fsevents_dev_excluded(const struct macho_fsevents_dev_filter *filt,
					u32 dev)
{
	if (!filt)
		return false;
	for (u32 i = 0; i < filt->count; i++) {
		if (filt->devs[i] == dev)
			return true;
	}
	return false;
}

static bool macho_fsevents_any_watcher_wants(int type, u32 dev)
{
	struct macho_fsevents_watcher *w;
	bool wanted = false;

	if (type < 0 || type >= DARWIN_FSEVENTS_MAX_EVENTS)
		return false;
	if (likely(!READ_ONCE(macho_fsevents_dev_filter_count)))
		return true;

	rcu_read_lock();
	list_for_each_entry_rcu(w, &macho_fsevents_watchers, node) {
		const struct macho_fsevents_dev_filter *filt;

		if (w->actions[type] != DARWIN_FSE_REPORT)
			continue;
		filt = rcu_dereference(w->dev_filter);
		if (!macho_fsevents_dev_excluded(filt, dev)) {
			wanted = true;
			break;
		}
	}
	rcu_read_unlock();
	return wanted;
}

static char *macho_fsevents_resolve_path(const struct path *path,
					 char *buf, size_t size)
{
	if (!current->fs || !current->nsproxy || !current->nsproxy->mnt_ns ||
	    (current->flags & PF_KTHREAD))
		return NULL;
	return macho_fsevents_d_path(path, current->fs, buf, size);
}

static void macho_fsevents_enqueue(int type, const char *src_path,
				   const struct darwin_fse_finfo *src_info,
				   const char *dst_path,
				   const struct darwin_fse_finfo *dst_info,
				   bool track_coalesce, u32 inode_gen,
				   u64 abstime_ns)
{
	struct macho_fsevent_item *item;
	struct macho_fsevents_watcher *w;
	size_t src_len, dst_len = 0, path_bytes;
	bool need_timer = false, recorded = false, use_slab;

	if (type < 0 || type >= DARWIN_FSEVENTS_MAX_EVENTS || !src_path || !src_path[0])
		return;
	src_len = strlen(src_path) + 1;
	if (src_len > DARWIN_MAXPATHLEN)
		return;
	if (dst_path && dst_path[0]) {
		dst_len = strlen(dst_path) + 1;
		if (dst_len > DARWIN_MAXPATHLEN)
			return;
	}

	path_bytes = src_len + dst_len;
	use_slab = likely(macho_fsevents_item_cache &&
			  path_bytes <= MACHO_FSEVENTS_SLAB_CAP);
	item = use_slab ?
	       kmem_cache_zalloc(macho_fsevents_item_cache, GFP_KERNEL) :
	       kzalloc(struct_size(item, paths, path_bytes), GFP_KERNEL);
	if (!item)
		return;
	item->slab_alloc = use_slab;
	refcount_set(&item->refs, 1);
	item->event_id = (u64)atomic64_inc_return(&macho_fsevents_next_id);
	item->abstime_ns = abstime_ns ?: ktime_get_boottime_ns();
	item->type = type;
	item->pid = task_tgid_vnr(current);
	item->src = *src_info;
	if (dst_info)
		item->dst = *dst_info;
	item->src_len = (u16)src_len;
	item->dst_len = (u16)dst_len;
	memcpy(item->paths, src_path, src_len);
	if (dst_len)
		memcpy(item->paths + src_len, dst_path, dst_len);

	spin_lock_bh(&macho_fsevents_watchers_lock);
	list_for_each_entry(w, &macho_fsevents_watchers, node) {
		const struct macho_fsevents_dev_filter *filt;
		struct macho_fsevent_item *evicted = NULL;
		bool do_wake = false;
		u32 wake_thresh;

		if (w->actions[type] != DARWIN_FSE_REPORT)
			continue;
		filt = rcu_dereference_protected(w->dev_filter,
				lockdep_is_held(&macho_fsevents_watchers_lock));
		if (macho_fsevents_dev_excluded(filt, item->src.dev))
			continue;

		if (!recorded) {
			recorded = true;
			macho_fsevents_last_record(item, track_coalesce,
						   inode_gen);
		}

		wake_thresh = min_t(u32, MACHO_FSEVENTS_MAX_PENDING,
				    max_t(u32, 16U, w->capacity / 2U));

		spin_lock(&w->lock);
		if (w->count == w->capacity) {
			evicted = w->ring[w->head];
			w->ring[w->head] = NULL;
			w->head = (w->head + 1) % w->capacity;
			WRITE_ONCE(w->count, w->count - 1);
			WRITE_ONCE(w->dropped, true);
		}
		refcount_inc(&item->refs);
		w->ring[w->tail] = item;
		w->tail = (w->tail + 1) % w->capacity;
		WRITE_ONCE(w->count, w->count + 1);
		w->max_event_id = item->event_id;
		/*
		 * Edge-trigger watcher wakeup once per drain cycle when queued
		 * events pass the batch watermark or ring pressure builds;
		 * otherwise coalesce via the 10ms delivery timer.
		 */
		if (!w->draining && !w->wake_pending) {
			if (w->count > wake_thresh || w->dropped ||
			    w->count >= (w->capacity * 3U) / 4U) {
				w->wake_pending = true;
				do_wake = true;
			} else {
				need_timer = true;
			}
		}
		spin_unlock(&w->lock);

		if (do_wake)
			wake_up_interruptible(&w->wait);
		if (evicted) {
			macho_fsevents_last_clear(evicted->event_id);
			macho_fsevent_item_put(evicted);
		}
	}
	if (need_timer)
		macho_fsevents_arm_timer_locked(MACHO_FSEVENTS_QUIET_MS, true);
	spin_unlock_bh(&macho_fsevents_watchers_lock);

	macho_fsevent_item_put(item);
}

static char *macho_fsevents_resolve_fast(const struct path *path,
					 char *fast, size_t fast_size,
					 char **heap_out)
{
	char *resolved = macho_fsevents_resolve_path(path, fast, fast_size);

	if (unlikely(resolved == ERR_PTR(-ENAMETOOLONG))) {
		char *buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);

		if (!buf)
			return NULL;
		*heap_out = buf;
		resolved = macho_fsevents_resolve_path(path, buf,
						       DARWIN_MAXPATHLEN);
	}
	return IS_ERR_OR_NULL(resolved) ? NULL : resolved;
}

static void macho_fsevents_do_report_path(const struct path *path, int type)
{
	const struct inode *inode = d_inode(path->dentry);
	struct darwin_fse_finfo finfo;
	char fast[MACHO_FSEVENTS_FAST_PATH_LEN];
	char *resolved;
	char *heap_buf __free(kfree) = NULL;
	bool coalesce;
	u32 gen = inode ? READ_ONCE(inode->i_generation) : 0;
	u64 now = 0;

	macho_fsevents_fill_finfo(inode, &finfo);
	if (!macho_fsevents_any_watcher_wants(type, finfo.dev))
		return;
	coalesce = inode && finfo.ino && macho_fsevents_coalescible(type);
	if (coalesce) {
		now = ktime_get_boottime_ns();
		if (macho_fsevents_can_coalesce(type, task_tgid_vnr(current),
						&finfo, gen, now))
			return;
	}
	resolved = macho_fsevents_resolve_fast(path, fast, sizeof(fast),
					       &heap_buf);
	if (resolved)
		macho_fsevents_enqueue(type, resolved, &finfo, NULL, NULL,
				       coalesce, gen, now);
}

void macho_fsevents_report_path(const struct path *path, int type)
{
	if (likely(!macho_fsevents_want(type)) || !path || !path->mnt || !path->dentry)
		return;
	if (macho_fsevents_skip_sb(path->mnt->mnt_sb, path->mnt))
		return;
	macho_fsevents_do_report_path(path, type);
}

void darwin_fsevents_file_close(struct file *file)
{
	if (likely(READ_ONCE(file->f_darwin_fse_state) != 2))
		return;
	if (xchg(&file->f_darwin_fse_state, 0) != 2)
		return;
	if (likely(!macho_fsevents_want(MACHO_FSE_CONTENT_MODIFIED)))
		return;
	if (!file->f_inode || !S_ISREG(file->f_inode->i_mode))
		return;
	if (!current->fs || !current->nsproxy || !current->nsproxy->mnt_ns ||
	    (current->flags & PF_KTHREAD))
		return;
	if (!file->f_path.mnt || !file->f_path.dentry ||
	    macho_fsevents_skip_sb(file->f_inode->i_sb, file->f_path.mnt))
		return;
	macho_fsevents_do_report_path(&file->f_path, MACHO_FSE_CONTENT_MODIFIED);
}

void macho_fsevents_report_dentry(struct vfsmount *mnt, struct dentry *dentry,
				  int type)
{
	struct path p = { .mnt = mnt, .dentry = dentry };

	macho_fsevents_report_path(&p, type);
}

void macho_fsevents_report_rename(const struct path *old_dir, const char *old_name,
				  const struct path *new_path)
{
	struct darwin_fse_finfo src_info = {}, dst_info = {};
	char new_fast[MACHO_FSEVENTS_FAST_PATH_LEN];
	char old_dir_fast[MACHO_FSEVENTS_FAST_PATH_LEN];
	char old_full_fast[MACHO_FSEVENTS_FAST_PATH_LEN];
	char *old_dir_str, *new_str;
	char *buf1 __free(kfree) = NULL;
	char *buf2 __free(kfree) = NULL;
	char *old_full_heap __free(kfree) = NULL;

	if (likely(!macho_fsevents_want(MACHO_FSE_RENAME)) ||
	    !new_path || !new_path->mnt || !new_path->dentry)
		return;
	if (macho_fsevents_skip_sb(new_path->mnt->mnt_sb, new_path->mnt))
		return;
	macho_fsevents_fill_finfo(d_inode(new_path->dentry), &dst_info);
	if (!macho_fsevents_any_watcher_wants(MACHO_FSE_RENAME, dst_info.dev))
		return;
	src_info = dst_info;

	new_str = macho_fsevents_resolve_fast(new_path, new_fast,
					      sizeof(new_fast), &buf2);
	if (!new_str)
		return;

	if (old_dir && old_dir->mnt && old_dir->dentry && old_name && old_name[0]) {
		old_dir_str = macho_fsevents_resolve_fast(old_dir, old_dir_fast,
							  sizeof(old_dir_fast),
							  &buf1);
		if (old_dir_str) {
			const char *base = strcmp(old_dir_str, "/") ? old_dir_str : "";
			size_t blen = strlen(base);
			size_t nlen = strlen(old_name);
			size_t need = blen + 1 + nlen + 1;
			char *old_full = old_full_fast;

			if (unlikely(need > sizeof(old_full_fast))) {
				if (need > DARWIN_MAXPATHLEN)
					goto fallback;
				old_full_heap = kmalloc(need, GFP_KERNEL);
				if (!old_full_heap)
					return;
				old_full = old_full_heap;
			}
			memcpy(old_full, base, blen);
			old_full[blen] = '/';
			memcpy(old_full + blen + 1, old_name, nlen + 1);
			macho_fsevents_enqueue(MACHO_FSE_RENAME, old_full,
					       &src_info, new_str, &dst_info,
					       false, 0, 0);
			return;
		}
	}
fallback:
	macho_fsevents_enqueue(MACHO_FSE_RENAME, new_str, &src_info, new_str,
			       &dst_info, false, 0, 0);
}

static size_t fsevents_entry_wire_len(u16 path_len,
				      const struct darwin_fse_finfo *info,
				      bool compact)
{
	size_t len = 4 + (size_t)path_len;

	if (info->dev || info->ino)
		len += compact ? (4 + sizeof(*info)) : (5 * 4 + sizeof(*info));
	return len;
}

static size_t fsevents_item_wire_len(bool compact,
				     const struct macho_fsevent_item *item)
{
	size_t len = sizeof(s32) + sizeof(s32);

	len += fsevents_entry_wire_len(item->src_len, &item->src, compact);
	if (item->dst_len)
		len += fsevents_entry_wire_len(item->dst_len, &item->dst, compact);
	len += 4 + sizeof(item->abstime_ns) + sizeof(u16);
	return len;
}

static size_t fsevents_append_tlv(u8 *out, u16 tag, const void *data, u16 len)
{
	memcpy(out, &tag, sizeof(tag));
	memcpy(out + 2, &len, sizeof(len));
	memcpy(out + 4, data, len);
	return 4 + (size_t)len;
}

static size_t fsevents_append_entry(u8 *out, const char *path, u16 path_len,
				    const struct darwin_fse_finfo *info,
				    bool compact)
{
	size_t off = 0;

	off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_STRING, path, path_len);
	if (!info->dev && !info->ino)
		return off;
	if (compact) {
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_FINFO,
					   info, sizeof(*info));
	} else {
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_DEV,
					   &info->dev, sizeof(info->dev));
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_INO,
					   &info->ino, sizeof(info->ino));
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_MODE,
					   &info->mode, sizeof(info->mode));
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_UID,
					   &info->uid, sizeof(info->uid));
		off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_GID,
					   &info->gid, sizeof(info->gid));
	}
	return off;
}

static size_t fsevents_serialize_item(bool compact, bool extended_info,
				      const struct macho_fsevent_item *item,
				      u8 *out)
{
	size_t off = 0;
	s32 wire_type = extended_info ? (item->type & 0x0fff) : item->type;
	u16 done = DARWIN_FSE_ARG_DONE;

	memcpy(out + off, &wire_type, sizeof(wire_type));
	off += sizeof(wire_type);
	memcpy(out + off, &item->pid, sizeof(item->pid));
	off += sizeof(item->pid);

	off += fsevents_append_entry(out + off, item->paths, item->src_len,
				     &item->src, compact);
	if (item->dst_len)
		off += fsevents_append_entry(out + off,
					     item->paths + item->src_len,
					     item->dst_len, &item->dst,
					     compact);

	off += fsevents_append_tlv(out + off, DARWIN_FSE_ARG_INT64,
				   &item->abstime_ns, sizeof(item->abstime_ns));
	memcpy(out + off, &done, sizeof(done));
	off += sizeof(done);
	return off;
}

static ssize_t fsevents_read(struct file *file, char __user *buf,
			     size_t count, loff_t *pos)
{
	struct macho_fsevents_watcher *w = file->private_data;
	size_t copied = 0;
	ssize_t ret = 0;
	bool leftover = false;
	int err;

	if (!w)
		return -EINVAL;
	if (count < 2048)
		return -EINVAL;

	spin_lock_bh(&w->lock);
	if (w->reading) {
		spin_unlock_bh(&w->lock);
		return -EAGAIN;
	}
	w->reading = true;
	w->draining = true;
	w->wake_pending = false;
	spin_unlock_bh(&w->lock);

	for (;;) {
		bool emit_dropped = false;

		spin_lock_bh(&w->lock);
		w->draining = true;
		w->wake_pending = false;
		if (w->dropped) {
			emit_dropped = true;
			if (count - copied >= 10)
				WRITE_ONCE(w->dropped, false);
		}
		spin_unlock_bh(&w->lock);

		if (emit_dropped) {
			s32 ev = DARWIN_FSE_EVENTS_DROPPED, zero_pid = 0;
			u16 done = DARWIN_FSE_ARG_DONE;

			if (count - copied < 10) {
				ret = copied ?: -EINVAL;
				goto out;
			}
			memcpy(w->read_buf, &ev, 4);
			memcpy(w->read_buf + 4, &zero_pid, 4);
			memcpy(w->read_buf + 8, &done, 2);
			if (copy_to_user(buf + copied, w->read_buf, 10)) {
				ret = copied ?: -EFAULT;
				goto out;
			}
			copied += 10;
		}

		for (;;) {
			struct macho_fsevent_item *batch[MACHO_FSEVENTS_READ_BATCH];
			unsigned int n = 0;
			size_t rem = count - copied;
			size_t batch_bytes = 0, staged = 0;
			bool compact, ext, overflow = false, fault = false;

			spin_lock_bh(&w->lock);
			compact = w->compact_events;
			ext = w->extended_info;
			while (n < MACHO_FSEVENTS_READ_BATCH && w->count > 0) {
				struct macho_fsevent_item *item = w->ring[w->head];
				size_t item_len = fsevents_item_wire_len(compact, item);

				if (item_len > rem - batch_bytes) {
					overflow = true;
					break;
				}
				w->ring[w->head] = NULL;
				w->head = (w->head + 1) % w->capacity;
				WRITE_ONCE(w->count, w->count - 1);
				batch[n++] = item;
				batch_bytes += item_len;
			}
			spin_unlock_bh(&w->lock);

			if (!n) {
				if (overflow) {
					ret = copied ?: -EINVAL;
					goto out;
				}
				break;
			}

			for (unsigned int i = 0; i < n; i++) {
				size_t item_len = fsevents_item_wire_len(compact, batch[i]);

				macho_fsevents_last_clear(batch[i]->event_id);
				if (staged &&
				    staged + item_len > MACHO_FSEVENTS_READ_BUF_SIZE) {
					if (copy_to_user(buf + copied,
							 w->read_buf, staged)) {
						fault = true;
						break;
					}
					copied += staged;
					staged = 0;
				}
				staged += fsevents_serialize_item(compact, ext,
								  batch[i],
								  w->read_buf + staged);
			}
			if (!fault && staged) {
				if (copy_to_user(buf + copied,
						 w->read_buf, staged))
					fault = true;
				else
					copied += staged;
			}

			for (unsigned int i = 0; i < n; i++)
				macho_fsevent_item_put(batch[i]);

			if (fault) {
				ret = copied ?: -EFAULT;
				goto out;
			}
			if (overflow) {
				ret = copied ?: -EINVAL;
				goto out;
			}
		}

		if (copied > 0) {
			ret = copied;
			goto out;
		}
		if (READ_ONCE(file->f_flags) & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		}

		spin_lock_bh(&w->lock);
		if (w->count > 0 || w->dropped) {
			spin_unlock_bh(&w->lock);
			continue;
		}
		w->draining = false;
		w->wake_pending = false;
		spin_unlock_bh(&w->lock);

		err = wait_event_interruptible(w->wait,
					       READ_ONCE(w->count) > 0 ||
					       READ_ONCE(w->dropped));
		if (err) {
			ret = err;
			goto out;
		}
	}
out:
	spin_lock_bh(&w->lock);
	w->reading = false;
	w->draining = false;
	w->wake_pending = false;
	leftover = w->count > 0 || w->dropped;
	spin_unlock_bh(&w->lock);
	if (unlikely(leftover))
		macho_fsevents_arm_timer();
	return ret;
}

static __poll_t fsevents_poll(struct file *file, poll_table *wait)
{
	struct macho_fsevents_watcher *w = file->private_data;
	__poll_t mask = 0;

	if (!w)
		return EPOLLERR;
	poll_wait(file, &w->wait, wait);
	spin_lock_bh(&w->lock);
	if (w->count > 0 || w->dropped)
		mask |= EPOLLIN | EPOLLRDNORM;
	else
		w->wake_pending = false;
	spin_unlock_bh(&w->lock);
	return mask;
}

static long fsevents_stream_ioctl(struct file *file, unsigned int cmd,
				  unsigned long arg)
{
	struct macho_fsevents_watcher *w = file->private_data;
	void __user *argp = (void __user *)arg;

	if (!w)
		return -EINVAL;

	switch (cmd) {
	case DARWIN_FSEVENTS_WANT_COMPACT_EVENTS:
		spin_lock_bh(&w->lock);
		w->compact_events = true;
		spin_unlock_bh(&w->lock);
		return 0;
	case DARWIN_FSEVENTS_WANT_EXTENDED_INFO:
		spin_lock_bh(&w->lock);
		w->extended_info = true;
		spin_unlock_bh(&w->lock);
		return 0;
	case DARWIN_FSEVENTS_GET_CURRENT_ID: {
		u64 cur_id = (u64)atomic64_read(&macho_fsevents_next_id) - 1;

		return put_user(cur_id, (u64 __user *)argp);
	}
	case DARWIN_FSEVENTS_DEVICE_FILTER: {
		struct darwin_fsevents_dev_filter_args filt;
		struct macho_fsevents_dev_filter *new_filt = NULL, *old_filt;

		if (copy_from_user(&filt, argp, sizeof(filt)))
			return -EFAULT;
		if (filt.num_devices > 256)
			return -EINVAL;
		if (filt.num_devices) {
			new_filt = kmalloc(struct_size(new_filt, devs,
						       filt.num_devices),
					   GFP_KERNEL);
			if (!new_filt)
				return -ENOMEM;
			new_filt->count = filt.num_devices;
			if (copy_from_user(new_filt->devs,
					   u64_to_user_ptr(filt.devices),
					   filt.num_devices * sizeof(u32))) {
				kfree(new_filt);
				return -EFAULT;
			}
		}
		spin_lock_bh(&macho_fsevents_watchers_lock);
		old_filt = rcu_dereference_protected(w->dev_filter,
				lockdep_is_held(&macho_fsevents_watchers_lock));
		rcu_assign_pointer(w->dev_filter, new_filt);
		macho_fsevents_recalc_mask_locked();
		spin_unlock_bh(&macho_fsevents_watchers_lock);
		if (old_filt)
			kfree_rcu(old_filt, rcu);
		return 0;
	}
	case DARWIN_FSEVENTS_UNMOUNT_PENDING_ACK: {
		u32 dev;

		if (copy_from_user(&dev, argp, sizeof(dev)))
			return -EFAULT;
		return 0;
	}
	default:
		return -EINVAL;
	}
}

static int fsevents_release(struct inode *inode, struct file *file)
{
	struct macho_fsevents_watcher *w = file->private_data;
	struct macho_fsevents_dev_filter *filt;
	bool removed = false;

	if (!w)
		return 0;

	spin_lock_bh(&macho_fsevents_watchers_lock);
	if (!list_empty(&w->node)) {
		list_del_rcu(&w->node);
		macho_fsevents_recalc_mask_locked();
		removed = true;
	}
	spin_unlock_bh(&macho_fsevents_watchers_lock);
	if (removed) {
		static_branch_dec(&macho_fsevents_active_key);
		synchronize_rcu();
	}

	for (u32 i = 0; i < w->capacity; i++)
		macho_fsevent_item_put(w->ring[i]);
	filt = rcu_dereference_protected(w->dev_filter, true);
	kfree(filt);
	kfree(w->read_buf);
	kvfree(w->ring);
	kfree(w);
	return 0;
}

const struct file_operations macho_fsevents_stream_fops = {
	.owner = THIS_MODULE,
	.read = fsevents_read,
	.poll = fsevents_poll,
	.unlocked_ioctl = fsevents_stream_ioctl,
	.release = fsevents_release,
};

static long fsevents_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	struct darwin_fsevents_clone_args args;
	struct macho_fsevents_watcher *w;
	u8 *event_list;
	u32 depth;
	int fd;

	if (cmd != DARWIN_FSEVENTS_CLONE)
		return -EINVAL;
	if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
		return -EFAULT;
	if (args.num_events <= 0 ||
	    args.num_events > DARWIN_FSEVENTS_MAX_FILTER_SIZE)
		return -EINVAL;

	event_list = memdup_user(u64_to_user_ptr(args.event_list), args.num_events);
	if (IS_ERR(event_list))
		return PTR_ERR(event_list);

	depth = args.queue_depth > 0 ?
		clamp_t(u32, (u32)args.queue_depth,
			DARWIN_FSEVENTS_MIN_DEPTH, DARWIN_FSEVENTS_MAX_DEPTH) :
		DARWIN_FSEVENTS_DEFAULT_DEPTH;

	w = kzalloc_obj(*w);
	if (!w) {
		kfree(event_list);
		return -ENOMEM;
	}
	w->read_buf = kmalloc(MACHO_FSEVENTS_READ_BUF_SIZE, GFP_KERNEL);
	if (!w->read_buf) {
		kfree(w);
		kfree(event_list);
		return -ENOMEM;
	}
	w->ring = kvcalloc(depth, sizeof(*w->ring), GFP_KERNEL);
	if (!w->ring) {
		kfree(w->read_buf);
		kfree(w);
		kfree(event_list);
		return -ENOMEM;
	}
	INIT_LIST_HEAD(&w->node);
	spin_lock_init(&w->lock);
	init_waitqueue_head(&w->wait);
	w->capacity = depth;
	memcpy(w->actions, event_list,
	       min_t(size_t, args.num_events, DARWIN_FSEVENTS_MAX_EVENTS));
	kfree(event_list);

	spin_lock_bh(&macho_fsevents_watchers_lock);
	list_add_tail_rcu(&w->node, &macho_fsevents_watchers);
	macho_fsevents_recalc_mask_locked();
	spin_unlock_bh(&macho_fsevents_watchers_lock);
	static_branch_inc(&macho_fsevents_active_key);

	{
		FD_PREPARE(stream, 0,
			   anon_inode_getfile("[fsevents]",
					      &macho_fsevents_stream_fops,
					      w, O_RDONLY));
		if (stream.err) {
			bool rollback = false;

			/* If anon_inode_getfile failed, release() was not called. */
			spin_lock_bh(&macho_fsevents_watchers_lock);
			if (!list_empty(&w->node)) {
				list_del_rcu(&w->node);
				macho_fsevents_recalc_mask_locked();
				rollback = true;
			}
			spin_unlock_bh(&macho_fsevents_watchers_lock);
			if (rollback) {
				static_branch_dec(&macho_fsevents_active_key);
				synchronize_rcu();
				for (u32 i = 0; i < w->capacity; i++)
					macho_fsevent_item_put(w->ring[i]);
				kfree(w->read_buf);
				kvfree(w->ring);
				kfree(w);
			}
			return stream.err;
		}

		fd = fd_prepare_fd(stream);
		if (put_user(fd, (s32 __user *)u64_to_user_ptr(args.fd_out)))
			return -EFAULT;

		fd_publish(stream);
	}
	return 0;
}

static const struct file_operations fsevents_control_fops = {
	.owner = THIS_MODULE,
	.open = nonseekable_open,
	.unlocked_ioctl = fsevents_ioctl,
};

bool macho_is_fsevents_file(const struct file *file)
{
	return file && (file->f_op == &macho_fsevents_stream_fops ||
			file->f_op == &fsevents_control_fops);
}

static struct miscdevice fsevents_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "fsevents",
	.fops = &fsevents_control_fops,
	.mode = 0600,
};

static int __init macho_fsevents_init(void)
{
	int err;

	macho_fsevents_item_cache = kmem_cache_create(
		"macho_fsevent_item", MACHO_FSEVENTS_SLAB_SIZE, 0,
		SLAB_HWCACHE_ALIGN, NULL);
	if (!macho_fsevents_item_cache)
		return -ENOMEM;
	err = misc_register(&fsevents_device);
	if (err) {
		kmem_cache_destroy(macho_fsevents_item_cache);
		macho_fsevents_item_cache = NULL;
	}
	return err;
}

static void __exit macho_fsevents_exit(void)
{
	misc_deregister(&fsevents_device);
	timer_shutdown_sync(&macho_fsevents_wakeup_timer);
	kmem_cache_destroy(macho_fsevents_item_cache);
	macho_fsevents_item_cache = NULL;
}

module_init(macho_fsevents_init);
module_exit(macho_fsevents_exit);
MODULE_DESCRIPTION("Darwin FSEvents compatibility device");
MODULE_LICENSE("Dual MIT/GPL");
