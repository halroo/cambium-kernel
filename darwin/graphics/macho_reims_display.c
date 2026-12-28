// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin_state.h>
#include <linux/dma-buf.h>
#include <linux/dma-resv.h>
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/hrtimer.h>
#include <linux/macho_fb.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/refcount.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "macho_ipc_internal.h"
#include "macho_ioregistry.h"
#include "macho_reims_display.h"
#include "macho_surface_event.h"

MODULE_IMPORT_NS("DMA_BUF");

#define PIPE_IO_ERROR		0xe00002bcU
#define PIPE_IO_NO_MEMORY	0xe00002bdU
#define PIPE_IO_NO_RESOURCES	0xe00002beU
#define PIPE_IO_BAD_ARGUMENT	0xe00002c2U
#define PIPE_IO_EXCLUSIVE	0xe00002c5U
#define PIPE_IO_UNSUPPORTED	0xe00002c7U
#define PIPE_IO_BUSY		0xe00002d5U
#define PIPE_IO_TIMEOUT		0xe00002d6U
#define PIPE_IO_OFFLINE		0xe00002d7U
#define PIPE_IO_NOT_READY	0xe00002d8U
#define PIPE_IO_NOT_ATTACHED	0xe00002d9U
#define PIPE_IO_NO_SPACE	0xe00002dbU
#define PIPE_IO_ABORTED		0xe00002ebU
#define PIPE_IO_NOT_FOUND	0xe00002f0U

#define PIPE_MAX_PENDING	16
#define PIPE_MAX_NOTIFY		4
#define PIPE_ADMISSION_MS	5000
#define PIPE_TRANSACTION_PENDING xa_mk_value(1)
#define PIPE_OUTPUT_CAPS	(MACHO_REIMS_DISPLAY_COPY_COMPLETE | MACHO_REIMS_DISPLAY_VIRTUAL_REFRESH)

struct reims_display_notification {
	struct macho_io_async async;
	u64 callback, refcon;
};

struct reims_sink_handle {
	refcount_t refs;
	struct macho_fb_sink *sink;
};

struct reims_fb_cursor_header {
	s32 semaphore, frame;
	u8 show, obscured, shield_flag, shielded;
	s16 save_rect[4], shield_rect[4], location[2];
	s16 cursor_rect[4], old_cursor_rect[4], screen_bounds[4];
	s32 version, size;
	u64 vbl[6];
	u32 reserved[22];
	u8 hw[4];
	struct { s16 width, height; } cursor_size[4];
	s16 hot_spot[4][2];
};
static_assert(sizeof(struct reims_fb_cursor_header) == 240);

/* Lock ordering: head->present_lock nests outside display->lock and head->cursor_lock. */
struct reims_display_head {
	struct macho_reims_display *display;
	u32 index;
	struct mutex present_lock;
	struct mutex cursor_lock;
	struct list_head pending;
	struct hrtimer timer;
	struct work_struct tick;
	struct work_struct present_work;
	spinlock_t vbl_lock;
	wait_queue_head_t pace_wait;
	struct reims_sink_handle *sink;
	struct macho_fb_snapshot mode;
	/* The frame actually copied/flipped into the sink, including before its final ACK. */
	struct reims_display_present *current_frame;
	/* Borrowed from present_work while it reads the next frame outside display->lock. */
	struct reims_display_present *sampling;
	u32 sampling_dirty;
	void *spare_pixels;
	size_t spare_size;
	u64 spare_token;
	struct {
		const struct file *file_tag;
		u32 *ref_pixels;
		u32 *spare_pixels;
		size_t ref_cap, spare_cap;
		u64 synced_gen;
		s32 frame, last_x, last_y;
		u32 width, height;
		s16 hot_x, hot_y;
		bool visible, synced;
	} cursor_cache;
	u64 tick_sequence, next_raw, last_copy, latest_req, last_ack_vbl_raw;
	u64 hw_vbl_cookie, hw_vbl_gen, hw_vbl_seq, hw_vbl_raw, hw_vbl_next;
	u32 dirty_flags;
	bool online, clear_needed, hw_vbl_pending;
};

struct macho_reims_display {
	refcount_t refs;
	struct mutex lock;
	struct list_head pipes;
	struct delayed_work bind;
	wait_queue_head_t ready;
	struct macho_io_service *accelerator;
	struct reims_display_head heads[MACHO_REIMS_MAX_HEADS];
	u64 next_id, next_pipe;
	u32 online_count;
	u16 vendor, device;
	bool enabled, offline, bind_settled;
};

struct macho_reims_pipe {
	refcount_t refs;
	struct macho_reims_display *display;
	struct mutex submit_lock;
	struct work_struct release;
	struct list_head node;
	struct xarray transactions;
	wait_queue_head_t changes;
	struct mm_struct *owner;
	struct reims_display_notification refresh[PIPE_MAX_NOTIFY];
	struct macho_io_async completion;
	u64 serial;
	u32 head_index;
	u32 next, begun, completed, outstanding, refresh_count, change;
	bool closed, associated;
};

struct reims_display_present {
	refcount_t refs;
	struct list_head node;
	struct macho_reims_pipe *pipe;
	struct macho_surface_backing *backing;
	u64 request, cookie, copy_raw, ack_raw;
	u32 id, status, head_index, surface_id;
	u64 surface_generation;
	bool clear, admitted, acked, finished;
};

static DEFINE_MUTEX(reims_active_display_lock);
static struct macho_reims_display *reims_active_display;

static struct reims_sink_handle *reims_sink_get(struct reims_sink_handle *handle)
{
	if (handle)
		refcount_inc(&handle->refs);
	return handle;
}

static void reims_sink_put(struct reims_sink_handle *handle)
{
	if (handle && refcount_dec_and_test(&handle->refs)) {
		macho_fb_sink_release(handle->sink);
		kfree(handle);
	}
}

static void reims_head_recycle_cursor(struct reims_display_head *head,
				      struct macho_fb_cursor_image *cursor)
{
	size_t cap;

	lockdep_assert_held(&head->cursor_lock);
	if (!cursor->pixels) {
		*cursor = (struct macho_fb_cursor_image) {};
		return;
	}
	cap = (size_t)cursor->width * cursor->height * sizeof(u32);
	if (cap > head->cursor_cache.spare_cap) {
		kvfree(head->cursor_cache.spare_pixels);
		head->cursor_cache.spare_pixels = cursor->pixels;
		head->cursor_cache.spare_cap = cap;
	} else {
		kvfree(cursor->pixels);
	}
	*cursor = (struct macho_fb_cursor_image) {};
}

static bool reims_head_uses_sink_vblank(const struct macho_fb_snapshot *mode)
{
	return mode->hw_vblank;
}

static bool reims_head_snapshot_cursor(struct reims_display_head *head,
				       const struct macho_fb_snapshot *mode,
				       struct macho_fb_cursor_image *image,
				       bool skip_unchanged,
				       bool allow_position_only)
{
	struct macho_fb_cursor_layout layout;
	struct file *file __free(fput) = macho_fb_get_cursor(mode->cookie, &layout);
	struct reims_fb_cursor_header hdr;
	struct folio *folio0 = NULL;
	size_t offset = 0, bytes, pos;
	bool meta_same, pixels_changed = false;
	s32 cur_x, cur_y;
	u32 slot, limit;
	int width, height;
	u32 *out;

	lockdep_assert_held(&head->cursor_lock);
	*image = (struct macho_fb_cursor_image) {};
	if (!file) {
		if (skip_unchanged && head->cursor_cache.synced &&
		    head->cursor_cache.synced_gen == mode->mode_generation &&
		    !head->cursor_cache.file_tag && !head->cursor_cache.visible)
			return false;
		head->cursor_cache.file_tag = NULL;
		head->cursor_cache.visible = false;
		head->cursor_cache.synced = true;
		head->cursor_cache.synced_gen = mode->mode_generation;
		return true;
	}
	if (!shmem_file(file)) {
		head->cursor_cache.synced = false;
		return false;
	}
	if (shmem_get_folio(file_inode(file), 0, 0, &folio0, SGP_READ) || !folio0)
		return false;
	folio_unlock(folio0);
	{
		const void *kaddr = kmap_local_folio(folio0, 0);

		memcpy(&hdr, kaddr, sizeof(hdr));
		kunmap_local(kaddr);
	}
	folio_put(folio0);

	if (hdr.semaphore)
		return false;
	if (hdr.show || hdr.obscured || hdr.shielded) {
		if (skip_unchanged && head->cursor_cache.synced &&
		    head->cursor_cache.synced_gen == mode->mode_generation &&
		    head->cursor_cache.file_tag == file && !head->cursor_cache.visible)
			return false;
		head->cursor_cache.file_tag = file;
		head->cursor_cache.visible = false;
		head->cursor_cache.synced = true;
		head->cursor_cache.synced_gen = mode->mode_generation;
		return true;
	}
	if (hdr.version != layout.version || hdr.frame < 0 || hdr.frame >= layout.frames)
		return false;

	slot = layout.version == 3 ? !!hdr.frame : hdr.frame;
	limit = hdr.frame ? layout.wait_width : layout.first_width;
	width = hdr.cursor_size[slot].width;
	height = hdr.cursor_size[slot].height;
	if (width <= 0 || width > limit || height <= 0 || height > limit)
		return false;

	cur_x = hdr.location[0] - hdr.screen_bounds[0] - hdr.hot_spot[slot][0];
	cur_y = hdr.location[1] - hdr.screen_bounds[2] - hdr.hot_spot[slot][1];

	meta_same = head->cursor_cache.synced &&
		    head->cursor_cache.synced_gen == mode->mode_generation &&
		    head->cursor_cache.file_tag == file &&
		    head->cursor_cache.visible &&
		    head->cursor_cache.frame == hdr.frame &&
		    head->cursor_cache.width == (u32)width &&
		    head->cursor_cache.height == (u32)height &&
		    head->cursor_cache.hot_x == hdr.hot_spot[slot][0] &&
		    head->cursor_cache.hot_y == hdr.hot_spot[slot][1];

	/*
	 * On hardware-cursor heads, SetNewCursor updates the DRM cursor BO
	 * directly via macho_fb_sync_cursor(). Avoid re-reading and memcmp'ing
	 * all cursor pixel pages on every present/vblank tick when metadata is
	 * unchanged.
	 */
	if (allow_position_only && mode->hw_cursor && meta_same) {
		if (skip_unchanged &&
		    head->cursor_cache.last_x == cur_x &&
		    head->cursor_cache.last_y == cur_y)
			return false;
		head->cursor_cache.last_x = cur_x;
		head->cursor_cache.last_y = cur_y;
		*image = (struct macho_fb_cursor_image) {
			.x = cur_x,
			.y = cur_y,
			.hot_x = hdr.hot_spot[slot][0],
			.hot_y = hdr.hot_spot[slot][1],
			.width = width,
			.height = height,
			.position_only = true,
		};
		return true;
	}

	offset = sizeof(hdr);
	if (hdr.frame)
		offset += ((size_t)layout.first_width * layout.first_width +
			   (size_t)(hdr.frame - 1) * layout.wait_width * layout.wait_width) *
			  sizeof(u32);
	bytes = (size_t)width * height * sizeof(u32);
	if (offset + bytes > (size_t)i_size_read(file_inode(file)))
		return false;

	if (head->cursor_cache.ref_cap < bytes) {
		u32 *alloc = kvmalloc(bytes, GFP_KERNEL_ACCOUNT);

		if (!alloc)
			return false;
		kvfree(head->cursor_cache.ref_pixels);
		head->cursor_cache.ref_pixels = alloc;
		head->cursor_cache.ref_cap = bytes;
		head->cursor_cache.file_tag = NULL;
		meta_same = false;
	}

	for (pos = 0; pos < bytes;) {
		size_t file_off = offset + pos;
		size_t chunk = min(bytes - pos, PAGE_SIZE - offset_in_page(file_off));
		u8 *dst = (u8 *)head->cursor_cache.ref_pixels + pos;
		struct folio *folio = NULL;

		if (shmem_get_folio(file_inode(file), file_off >> PAGE_SHIFT, 0,
				    &folio, SGP_READ))
			return false;
		if (!folio) {
			if (!meta_same || memchr_inv(dst, 0, chunk)) {
				memset(dst, 0, chunk);
				pixels_changed = true;
			}
		} else {
			const void *src;

			folio_unlock(folio);
			src = kmap_local_folio(folio, offset_in_folio(folio, file_off));
			if (!meta_same || memcmp(dst, src, chunk)) {
				memcpy(dst, src, chunk);
				pixels_changed = true;
			}
			kunmap_local(src);
			folio_put(folio);
		}
		pos += chunk;
	}

	if (skip_unchanged && meta_same && !pixels_changed &&
	    head->cursor_cache.last_x == cur_x &&
	    head->cursor_cache.last_y == cur_y)
		return false;

	head->cursor_cache.file_tag = file;
	head->cursor_cache.visible = true;
	head->cursor_cache.frame = hdr.frame;
	head->cursor_cache.width = width;
	head->cursor_cache.height = height;
	head->cursor_cache.hot_x = hdr.hot_spot[slot][0];
	head->cursor_cache.hot_y = hdr.hot_spot[slot][1];
	head->cursor_cache.last_x = cur_x;
	head->cursor_cache.last_y = cur_y;
	head->cursor_cache.synced = true;
	head->cursor_cache.synced_gen = mode->mode_generation;

	if (head->cursor_cache.spare_pixels && head->cursor_cache.spare_cap >= bytes) {
		out = head->cursor_cache.spare_pixels;
		head->cursor_cache.spare_pixels = NULL;
		head->cursor_cache.spare_cap = 0;
	} else {
		kvfree(head->cursor_cache.spare_pixels);
		head->cursor_cache.spare_pixels = NULL;
		head->cursor_cache.spare_cap = 0;
		out = kvmalloc(bytes, GFP_KERNEL_ACCOUNT);
		if (!out)
			return false;
	}
	memcpy(out, head->cursor_cache.ref_pixels, bytes);

	*image = (struct macho_fb_cursor_image) {
		.x = cur_x,
		.y = cur_y,
		.hot_x = hdr.hot_spot[slot][0],
		.hot_y = hdr.hot_spot[slot][1],
		.width = width,
		.height = height,
		.pixels = out,
	};
	return true;
}

static void reims_present_put(struct reims_display_present *present)
{
	if (!refcount_dec_and_test(&present->refs))
		return;
	macho_surface_display_detach(present->backing);
	macho_surface_put(present->backing);
	macho_reims_pipe_put(present->pipe);
	kfree(present);
}

static void reims_pipe_wake(struct macho_reims_pipe *pipe)
{
	WRITE_ONCE(pipe->change, pipe->change + 1);
	wake_up_all(&pipe->changes);
}

static void reims_present_finish(struct reims_display_present *present, u32 status, u64 raw)
{
	struct macho_reims_pipe *pipe = present->pipe;

	list_del(&present->node);
	if (pipe) {
		u64 words[11] = {
			[0] = present->cookie,
			[1] = (u64)present->id << 32,
			[3] = raw,
			[8] = status ? 2 : 1,
		};

		WRITE_ONCE(pipe->outstanding, pipe->outstanding - 1);
		pipe->completed = max(pipe->completed, present->id);
		if (status)
			xa_store(&pipe->transactions, present->id, xa_mk_value(status), GFP_NOWAIT);
		else
			xa_erase(&pipe->transactions, present->id);
		if (!READ_ONCE(pipe->closed) && present->admitted && present->cookie && pipe->completion.wake)
			macho_io_async_send(&pipe->completion, pipe->owner, status, words,
					    ARRAY_SIZE(words));
		present->status = status;
		WRITE_ONCE(present->finished, true);
		reims_pipe_wake(pipe);
	}
	reims_present_put(present);
}

static void reims_head_replace_frame(struct reims_display_head *head,
				     struct reims_display_present *present)
{
	struct reims_display_present *frame = head->current_frame;

	lockdep_assert_held(&head->display->lock);
	if (!present || !frame || frame->backing != present->backing)
		head->dirty_flags = 0;
	if (present)
		refcount_inc(&present->refs);
	head->current_frame = present;
	if (frame)
		reims_present_put(frame);
}

static void reims_head_enqueue(struct macho_reims_display *display,
			       struct reims_display_head *head,
			       struct reims_display_present *present)
{
	present->request = ++display->next_id;
	if (present->request)
		WRITE_ONCE(head->latest_req, present->request);
	WRITE_ONCE(present->admitted, true);
	wake_up_all(&head->pace_wait);
	queue_work(system_highpri_wq, &head->present_work);
}

static void reims_display_schedule_bind(struct macho_reims_display *display, unsigned long delay)
{
	if (display->enabled && display->accelerator && !display->offline)
		mod_delayed_work(system_percpu_wq, &display->bind, delay);
}

static bool reims_head_vbl_reached(struct reims_display_head *head,
				   u64 cookie, u64 gen, u64 target_raw,
				   u64 *out_raw)
{
	unsigned long flags;
	bool ok = false;

	spin_lock_irqsave(&head->vbl_lock, flags);
	if (head->hw_vbl_cookie == cookie && head->hw_vbl_gen == gen &&
	    head->hw_vbl_raw >= target_raw) {
		*out_raw = head->hw_vbl_raw;
		ok = true;
	}
	spin_unlock_irqrestore(&head->vbl_lock, flags);
	return ok;
}

static void reims_head_hw_vblank_cb(void *ctx, u64 cookie, u64 generation,
				    u64 sequence, u64 raw_ns, u64 next_raw_ns)
{
	struct reims_display_head *head = ctx;
	unsigned long flags;

	spin_lock_irqsave(&head->vbl_lock, flags);
	head->hw_vbl_cookie = cookie;
	head->hw_vbl_gen = generation;
	head->hw_vbl_seq = sequence;
	head->hw_vbl_raw = raw_ns;
	head->hw_vbl_next = next_raw_ns;
	head->hw_vbl_pending = true;
	spin_unlock_irqrestore(&head->vbl_lock, flags);
	wake_up_all(&head->pace_wait);
	queue_work(system_highpri_wq, &head->tick);
}

static void reims_head_drop_mode(struct macho_reims_display *display,
				 struct reims_display_head *head)
{
	struct reims_display_present *present, *next;
	struct macho_fb_snapshot live;
	struct macho_reims_pipe *pipe;
	unsigned long flags;
	bool modeset;

	/* A pipe and its notification ports belong to the connector. Only
	 * the queued images and the sink belong to a particular mode. The
	 * vblank worker can notice a new generation before bind runs.
	 */
	modeset = head->mode.cookie && !display->offline &&
		  macho_fb_snapshot(head->mode.cookie, &live) &&
		  live.index == head->index &&
		  live.mode_generation != head->mode.mode_generation;

	hrtimer_cancel(&head->timer);
	spin_lock_irqsave(&head->vbl_lock, flags);
	head->hw_vbl_pending = false;
	spin_unlock_irqrestore(&head->vbl_lock, flags);

	if (head->online) {
		WRITE_ONCE(head->online, false);
		if (display->online_count)
			WRITE_ONCE(display->online_count, display->online_count - 1);
	}
	WRITE_ONCE(head->last_ack_vbl_raw, 0);
	wake_up_all(&head->pace_wait);
	if (!modeset && head->mode.cookie)
		macho_io_display_detach_head(display->accelerator, head->index);
	list_for_each_entry_safe(present, next, &head->pending, node)
		reims_present_finish(present, PIPE_IO_OFFLINE, 0);
	list_for_each_entry(pipe, &display->pipes, node) {
		if (modeset || !pipe->associated || pipe->head_index != head->index)
			continue;
		WRITE_ONCE(pipe->associated, false);
		for (u32 i = 0; i < pipe->refresh_count; i++)
			macho_send_drop(pipe->refresh[i].async.wake);
		pipe->refresh_count = 0;
		macho_send_drop(pipe->completion.wake);
		pipe->completion.wake = NULL;
		reims_pipe_wake(pipe);
	}
	reims_head_replace_frame(head, NULL);
	kvfree(head->spare_pixels);
	head->spare_pixels = NULL;
	head->spare_size = 0;
	head->clear_needed = false;
	if (head->sink) {
		struct reims_sink_handle *sink = head->sink;

		head->sink = NULL;
		macho_fb_sink_set_vblank_cb(sink->sink, NULL, NULL);
		reims_sink_put(sink);
	}
	if (!modeset)
		head->mode.cookie = 0;
}

static void reims_head_rebind(struct macho_reims_display *display,
			      struct reims_display_head *head, unsigned long delay)
{
	reims_head_drop_mode(display, head);
	reims_display_schedule_bind(display, delay);
}

static void reims_head_clear_closed(struct macho_reims_display *display,
				    struct reims_display_head *head)
{
	struct reims_display_present *clear;

	lockdep_assert_held(&display->lock);
	if (head->current_frame && READ_ONCE(head->current_frame->pipe->closed)) {
		reims_head_replace_frame(head, NULL);
		if (head->sink)
			macho_fb_sink_fallback(head->sink->sink, head->mode.mode_generation);
		head->clear_needed = true;
	}
	/* A queued image can replace the renderer's hold without a CLEAR. */
	if (!head->clear_needed || !list_empty(&head->pending))
		return;
	clear = kzalloc_obj(*clear, GFP_KERNEL_ACCOUNT);
	if (!clear) {
		reims_head_rebind(display, head, HZ / 10);
		return;
	}
	clear->clear = true;
	clear->head_index = head->index;
	refcount_set(&clear->refs, 1);
	reims_head_enqueue(display, head, clear);
	list_add_tail(&clear->node, &head->pending);
	head->clear_needed = false;
}

static void reims_display_bind_work(struct work_struct *work)
{
	struct macho_reims_display *display = container_of(to_delayed_work(work),
							   struct macho_reims_display, bind);
	struct macho_fb_snapshot live[MACHO_REIMS_MAX_HEADS] = {};
	bool live_valid[MACHO_REIMS_MAX_HEADS] = {};
	bool dropped_mask[MACHO_REIMS_MAX_HEADS] = {};
	bool any_dropped = false, any_missing = false;

	for (unsigned int first = 0;;) {
		struct macho_fb_snapshot snap;

		if (!macho_fb_next(first, &snap))
			break;
		if (snap.index < MACHO_REIMS_MAX_HEADS) {
			live[snap.index] = snap;
			live_valid[snap.index] = true;
		}
		first = snap.index + 1;
	}

	/* Drop any stale or unplugged head first. */
	scoped_guard(mutex, &display->lock) {
		if (!display->enabled || display->offline || !display->accelerator)
			return;
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct reims_display_head *head = &display->heads[i];

			/* A connector may disappear while a modeset is waiting for
			 * its replacement sink. Retire its pipes before reusing i.
			 */
			if (!head->mode.cookie)
				continue;
			if (!live_valid[i] || live[i].cookie != head->mode.cookie ||
			    (head->sink && (live[i].mode_generation != head->mode.mode_generation ||
			     !macho_fb_sink_valid(head->sink->sink, head->mode.mode_generation)))) {
				reims_head_drop_mode(display, head);
				dropped_mask[i] = true;
				any_dropped = true;
			}
		}
	}

	/* Ensure any in-flight unlocked KMS operation releases its old sink ref before rebind. */
	if (any_dropped) {
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			if (dropped_mask[i]) {
				mutex_lock(&display->heads[i].present_lock);
				mutex_unlock(&display->heads[i].present_lock);
				mutex_lock(&display->heads[i].cursor_lock);
				mutex_unlock(&display->heads[i].cursor_lock);
			}
		}
	}

	guard(mutex)(&display->lock);
	if (!display->enabled || display->offline || !display->accelerator)
		return;

	for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
		struct reims_display_head *head = &display->heads[i];
		struct reims_sink_handle *sink_handle;
		bool bound;

		if (!live_valid[i] || head->sink)
			continue;
		sink_handle = kzalloc_obj(*sink_handle, GFP_KERNEL_ACCOUNT);
		if (!sink_handle) {
			any_missing = true;
			continue;
		}
		bound = head->mode.cookie == live[i].cookie;
		sink_handle->sink = macho_fb_sink_acquire_for(live[i].cookie, &head->mode);
		if (!sink_handle->sink) {
			kfree(sink_handle);
			any_missing = true;
			continue;
		}
		refcount_set(&sink_handle->refs, 1);
		head->sink = sink_handle;
		if (reims_head_uses_sink_vblank(&head->mode))
			macho_fb_sink_set_vblank_cb(head->sink->sink, reims_head_hw_vblank_cb, head);

		if (!bound && macho_io_display_attach(display->accelerator, head->index,
						      &head->mode, PIPE_OUTPUT_CAPS,
						      display->vendor, display->device)) {
			head->mode.cookie = 0;
			reims_head_drop_mode(display, head);
			any_missing = true;
			continue;
		}
		WRITE_ONCE(head->online, true);
		WRITE_ONCE(display->online_count, display->online_count + 1);
		head->last_copy = 0;
		WRITE_ONCE(head->last_ack_vbl_raw, 0);
		if (!bound)
			head->tick_sequence = 0;
		head->next_raw = ktime_get_raw_ns() + head->mode.refresh_period_ns;
		if (reims_head_uses_sink_vblank(&head->mode))
			macho_fb_request_vblank(head->mode.cookie);
		else
			hrtimer_start(&head->timer, ns_to_ktime(head->mode.refresh_period_ns),
				      HRTIMER_MODE_REL);
	}

	if (!any_missing) {
		WRITE_ONCE(display->bind_settled, true);
		wake_up_all(&display->ready);
	}
	if (any_missing || !display->online_count)
		reims_display_schedule_bind(display, HZ);
}

static bool reims_head_needs_vblank_locked(struct macho_reims_display *display,
					   struct reims_display_head *head)
{
	struct macho_reims_pipe *pipe;

	if (!list_empty(&head->pending) || head->dirty_flags)
		return true;
	list_for_each_entry(pipe, &display->pipes, node) {
		if (pipe->associated && pipe->head_index == head->index &&
		    !READ_ONCE(pipe->closed) && pipe->refresh_count)
			return true;
	}
	return false;
}

static void reims_head_tick_work(struct work_struct *work)
{
	struct reims_display_head *head = container_of(work, struct reims_display_head, tick);
	struct macho_reims_display *display = head->display;
	struct reims_sink_handle *sink_handle = NULL;
	struct macho_fb_snapshot mode = {};
	struct macho_reims_pipe *pipe;
	struct macho_fb_cursor_image cursor = {};
	u64 raw = 0, next = 0, period;
	bool frame_live, from_hw = false;
	unsigned long irqflags;

	scoped_guard(mutex, &display->lock) {
		if (!head->online)
			return;
		if (!head->sink ||
		    !macho_fb_sink_valid(head->sink->sink, head->mode.mode_generation)) {
			reims_head_rebind(display, head, 0);
			return;
		}
		frame_live = head->current_frame && !READ_ONCE(head->current_frame->pipe->closed);
		if (!frame_live)
			head->dirty_flags = 0;

		period = head->mode.refresh_period_ns ?: 16666667ULL;
		spin_lock_irqsave(&head->vbl_lock, irqflags);
		if (head->hw_vbl_pending) {
			if (head->hw_vbl_cookie == head->mode.cookie &&
			    head->hw_vbl_gen == head->mode.mode_generation) {
				raw = head->hw_vbl_raw;
				next = head->hw_vbl_next > raw ? head->hw_vbl_next : raw + period;
				if (head->hw_vbl_seq > head->tick_sequence)
					head->tick_sequence = head->hw_vbl_seq;
				else
					head->tick_sequence++;
				from_hw = true;
			}
			head->hw_vbl_pending = false;
		}
		spin_unlock_irqrestore(&head->vbl_lock, irqflags);

		if (!from_hw) {
			u64 now = ktime_get_raw_ns();
			bool sink_vbl = reims_head_uses_sink_vblank(&head->mode);

			if (sink_vbl && !head->dirty_flags)
				return;
			if (!sink_vbl) {
				u64 elapsed;

				if (now < head->next_raw && !head->dirty_flags)
					return;
				if (now >= head->next_raw) {
					elapsed = div64_u64(now - head->next_raw, period);
					raw = head->next_raw + elapsed * period;
					next = raw + period;
					head->tick_sequence += elapsed + 1;
					head->next_raw = next;
				} else {
					raw = now;
					next = head->next_raw;
					head->tick_sequence++;
				}
			} else {
				raw = now;
				next = now + period;
				head->tick_sequence++;
			}
		} else {
			head->next_raw = next;
		}

		macho_io_display_vblank(&head->mode, head->tick_sequence, raw);
		if (frame_live) {
			sink_handle = reims_sink_get(head->sink);
			mode = head->mode;
		}

		if (head->dirty_flags)
			queue_work(system_highpri_wq, &head->present_work);

		list_for_each_entry(pipe, &display->pipes, node) {
			if (!pipe->associated || pipe->head_index != head->index ||
			    READ_ONCE(pipe->closed))
				continue;
			for (u32 i = 0; i < pipe->refresh_count; i++) {
				struct reims_display_notification *refresh = &pipe->refresh[i];
				u64 words[] = { refresh->callback, refresh->refcon,
						lower_32_bits(raw), upper_32_bits(raw),
						lower_32_bits(next), upper_32_bits(next) };

				macho_io_async_send(&refresh->async, pipe->owner, 0, words,
						    ARRAY_SIZE(words));
				macho_send_drop(refresh->async.wake);
			}
			pipe->refresh_count = 0;
		}

		if (reims_head_uses_sink_vblank(&head->mode) &&
		    reims_head_needs_vblank_locked(display, head))
			macho_fb_request_vblank(head->mode.cookie);
	}

	if (sink_handle) {
		scoped_guard(mutex, &head->cursor_lock) {
			if (reims_head_snapshot_cursor(head, &mode, &cursor, true, true)) {
				macho_fb_sink_cursor(sink_handle->sink, mode.mode_generation,
						     &cursor);
				reims_head_recycle_cursor(head, &cursor);
			}
		}
		reims_sink_put(sink_handle);
	}
}

static void reims_head_complete(struct macho_reims_display *display,
				struct reims_display_head *head)
{
	struct reims_display_present *present;

	lockdep_assert_held(&display->lock);
	while ((present = list_first_entry_or_null(&head->pending, struct reims_display_present,
						   node))) {
		bool failed_output;
		u32 status;
		u64 raw;

		if (present->request) {
			if (!present->acked)
				break;
			status = present->status;
			raw = present->ack_raw;
		} else {
			status = 0;
			raw = ktime_get_raw_ns();
		}
		/* Recover if no later copy superseded a failed scanout change. */
		failed_output = status &&
			((present->clear && present->request > head->last_copy) ||
			 (present->copy_raw && present->request == head->last_copy));
		reims_present_finish(present, status, status ? 0 : raw);
		if (failed_output) {
			reims_head_rebind(display, head, HZ / 10);
			return;
		}
	}
	reims_head_clear_closed(display, head);
}

static void reims_head_present_work(struct work_struct *work)
{
	struct reims_display_head *head = container_of(work, struct reims_display_head, present_work);
	struct macho_reims_display *display = head->display;

	for (;;) {
		struct reims_display_present *present = NULL;
		struct macho_surface_backing *backing = NULL;
		struct dma_buf *dmabuf = NULL;
		u64 cookie = 0, gen = 0, req_id = 0, surf_gen = 0, raw_ns = 0;
		u64 dmabuf_modifier = 0;
		u32 dmabuf_pitch = 0, fourcc = 0;
		bool is_clear = false;
		int err = 0;

		scoped_guard(mutex, &display->lock) {
			struct reims_display_present *iter;

			if (!head->online || !head->sink || display->offline)
				return;
			cookie = head->mode.cookie;
			gen = head->mode.mode_generation;

			list_for_each_entry(iter, &head->pending, node) {
				if (!iter->request || iter->acked)
					continue;
				if (iter->pipe && READ_ONCE(iter->pipe->closed)) {
					iter->status = PIPE_IO_OFFLINE;
					WRITE_ONCE(iter->acked, true);
					reims_pipe_wake(iter->pipe);
					continue;
				}
				present = iter;
				refcount_inc(&present->refs);
				break;
			}
			if (!present)
				reims_head_complete(display, head);

			if (present) {
				is_clear = present->clear || !present->backing;
				req_id = present->request;
				surf_gen = present->surface_generation;
				if (present->backing)
					backing = macho_surface_get(present->backing);
			} else if (head->dirty_flags && head->current_frame &&
				   head->current_frame->backing &&
				   !READ_ONCE(head->current_frame->pipe->closed)) {
				head->dirty_flags = 0;
				surf_gen = head->current_frame->surface_generation;
				backing = macho_surface_get(head->current_frame->backing);
			} else {
				return;
			}
		}

		if (backing)
			err = macho_surface_wait_write_transactions(backing, 1000);
		if (backing && !err) {
			/*
			 * Writes completed while waiting are already visible to this
			 * snapshot. Record only damage racing buffer selection or
			 * scanout. Preserve the old frame's damage on a failed switch.
			 */
			scoped_guard(mutex, &display->lock) {
				if (present) {
					head->sampling = present;
					head->sampling_dirty = 0;
				} else if (head->current_frame && head->current_frame->backing == backing) {
					head->dirty_flags = 0;
				}
			}
			dmabuf = macho_surface_get_active_dmabuf(backing, &dmabuf_pitch, &fourcc,
								 &dmabuf_modifier);
		}

		{
			struct macho_fb_snapshot mode = {};
			struct macho_fb_capture capture = {};
			void *pixels = NULL;
			size_t size = 0;
			bool stale = false, unchanged = false;

			scoped_guard(mutex, &head->present_lock) {
				struct reims_sink_handle *sink_handle = NULL;
				struct macho_fb_cursor_image cursor = {};
				bool cursor_ready = false;

				scoped_guard(mutex, &display->lock) {
					if (!head->online || !head->sink || display->offline ||
					    head->mode.cookie != cookie ||
					    head->mode.mode_generation != gen ||
					    (present && (present->acked ||
							 (present->pipe &&
							  READ_ONCE(present->pipe->closed))))) {
						stale = true;
					} else if (!err) {
						sink_handle = reims_sink_get(head->sink);
						mode = head->mode;
						size = (size_t)mode.width * mode.height *
						       sizeof(u32);
					}
				}

				if (!stale && !err) {
					if (is_clear) {
						macho_fb_sink_fallback(sink_handle->sink,
								       mode.mode_generation);
						raw_ns = ktime_get_raw_ns();
					} else {
						bool fast_dmabuf = dmabuf && mode.hw_cursor;

						scoped_guard(mutex, &head->cursor_lock)
							cursor_ready = reims_head_snapshot_cursor(
								head, &mode, &cursor, fast_dmabuf,
								mode.hw_cursor);

						err = -EOPNOTSUPP;
						if (dmabuf) {
							const struct macho_surface_layout *layout =
								macho_surface_info(backing, NULL,
										   NULL);

							err = macho_fb_sink_flip_dmabuf(
								sink_handle->sink,
								mode.mode_generation,
								dmabuf, surf_gen,
								(u32)layout->width,
								(u32)layout->height,
								dmabuf_pitch, fourcc,
								dmabuf_modifier,
								cursor_ready ? &cursor : NULL,
								present ? &raw_ns : NULL);
						}
						if (err) {
							long wait = dmabuf ?
								dma_resv_wait_timeout(
									dmabuf->resv,
									DMA_RESV_USAGE_WRITE,
									true,
									msecs_to_jiffies(1000)) : 1;

							if (fast_dmabuf || cursor.position_only) {
								scoped_guard(mutex,
									     &head->cursor_lock) {
									reims_head_recycle_cursor(
										head, &cursor);
									cursor_ready =
										reims_head_snapshot_cursor(
											head, &mode,
											&cursor,
											false,
											false);
								}
							}
							if (wait <= 0) {
								err = wait ? (int)wait : -ETIMEDOUT;
							} else {
								scoped_guard(mutex, &display->lock) {
									if (head->spare_size == size) {
										pixels = head->spare_pixels;
										capture.token = head->spare_token;
										head->spare_pixels = NULL;
										head->spare_size = 0;
									}
								}
								if (!pixels)
									pixels = kvmalloc(
										size,
										GFP_KERNEL_ACCOUNT);
								if (!pixels) {
									err = -ENOMEM;
								} else {
									err = macho_surface_read_bgra8_frame(
										backing, mode.width,
										mode.height, pixels,
										&capture.view);
									if (capture.view)
										capture.pitch =
											macho_surface_info(
												backing,
												NULL,
												NULL)->bytes_per_row;
									if (!err)
										err = macho_fb_sink_copy(
											sink_handle->sink,
											mode.mode_generation,
											&pixels,
											&capture,
											mode.width,
											mode.height,
											cursor_ready ?
												&cursor :
												NULL,
											present ?
												&raw_ns :
												NULL,
											present ?
												&unchanged :
												NULL);
								}
							}
						}
						if (cursor.pixels) {
							scoped_guard(mutex, &head->cursor_lock)
								reims_head_recycle_cursor(head,
											  &cursor);
						}
					}
					reims_sink_put(sink_handle);
				}
			}

			if (present && !stale && !err && !is_clear && unchanged) {
				if (mode.hw_vblank) {
					u64 period = mode.refresh_period_ns ?: 16666667ULL;
					u64 hw_last = 0, vbl_now = 0, base_vbl, target_vbl;
					unsigned long irqflags;

					spin_lock_irqsave(&head->vbl_lock, irqflags);
					if (head->hw_vbl_cookie == cookie &&
					    head->hw_vbl_gen == gen)
						hw_last = head->hw_vbl_raw;
					spin_unlock_irqrestore(&head->vbl_lock, irqflags);

					base_vbl = max3(raw_ns, hw_last,
							READ_ONCE(head->last_ack_vbl_raw));
					target_vbl = base_vbl ? base_vbl + (period >> 1) : 1ULL;
					wait_event_timeout(
						head->pace_wait,
						!READ_ONCE(head->online) ||
						READ_ONCE(display->offline) ||
						READ_ONCE(head->latest_req) != req_id ||
						reims_head_vbl_reached(head, cookie, gen,
								       target_vbl, &vbl_now),
						msecs_to_jiffies(25));
					if (vbl_now ||
					    reims_head_vbl_reached(head, cookie, gen,
								   target_vbl, &vbl_now))
						raw_ns = vbl_now;
					else if (base_vbl)
						raw_ns = base_vbl + period;
					else
						raw_ns = max(raw_ns, ktime_get_raw_ns());
				} else {
					raw_ns = max(ktime_get_raw_ns(), raw_ns);
				}
			}

			scoped_guard(mutex, &display->lock) {
				if (pixels && head->online && head->mode.cookie == cookie &&
				    head->mode.mode_generation == gen && !head->spare_pixels) {
					head->spare_pixels = pixels;
					head->spare_token = capture.view ? capture.token : 0;
					head->spare_size = size;
					pixels = NULL;
				}
				if (present)
					head->sampling = NULL;
				if (present && !present->acked) {
					if (!stale && !err && head->online &&
					    head->mode.cookie == cookie &&
					    head->mode.mode_generation == gen) {
						head->last_copy = req_id;
						WRITE_ONCE(head->last_ack_vbl_raw,
							   max(head->last_ack_vbl_raw, raw_ns));
						present->copy_raw = raw_ns;
						present->ack_raw = raw_ns;
						present->status = 0;
						if (!is_clear) {
							reims_head_replace_frame(head, present);
							/* Replay writes racing this snapshot. */
							head->dirty_flags = head->sampling_dirty;
							head->clear_needed = false;
						}
					} else {
						present->status = head->online ? PIPE_IO_ERROR :
										 PIPE_IO_OFFLINE;
						present->ack_raw = 0;
					}
					WRITE_ONCE(present->acked, true);
					if (present->pipe)
						reims_pipe_wake(present->pipe);
					reims_head_complete(display, head);
				}
				if (head->online && reims_head_uses_sink_vblank(&head->mode) &&
				    reims_head_needs_vblank_locked(display, head))
					macho_fb_request_vblank(head->mode.cookie);
			}
			kvfree(pixels);
		}

		if (dmabuf)
			dma_buf_put(dmabuf);
		macho_surface_put(backing);
		if (present)
			reims_present_put(present);
	}
}

static enum hrtimer_restart reims_head_timer(struct hrtimer *timer)
{
	struct reims_display_head *head = container_of(timer, struct reims_display_head, timer);

	queue_work(system_highpri_wq, &head->tick);
	hrtimer_forward_now(timer, ns_to_ktime(READ_ONCE(head->mode.refresh_period_ns) ?: 16666667ULL));
	return HRTIMER_RESTART;
}

struct macho_reims_display *macho_reims_display_create(void)
{
	struct macho_reims_display *display = kzalloc_obj(*display, GFP_KERNEL_ACCOUNT);

	if (!display)
		return NULL;
	refcount_set(&display->refs, 1);
	mutex_init(&display->lock);
	INIT_LIST_HEAD(&display->pipes);
	INIT_DELAYED_WORK(&display->bind, reims_display_bind_work);
	init_waitqueue_head(&display->ready);
	for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
		struct reims_display_head *head = &display->heads[i];

		head->display = display;
		head->index = i;
		mutex_init(&head->present_lock);
		mutex_init(&head->cursor_lock);
		INIT_LIST_HEAD(&head->pending);
		INIT_WORK(&head->tick, reims_head_tick_work);
		INIT_WORK(&head->present_work, reims_head_present_work);
		spin_lock_init(&head->vbl_lock);
		init_waitqueue_head(&head->pace_wait);
		hrtimer_setup(&head->timer, reims_head_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	}
	return display;
}

struct macho_reims_display *macho_reims_display_get(struct macho_reims_display *display)
{
	if (display)
		refcount_inc(&display->refs);
	return display;
}

void macho_reims_display_put(struct macho_reims_display *display)
{
	if (display && refcount_dec_and_test(&display->refs)) {
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct reims_display_head *head = &display->heads[i];

			kvfree(head->spare_pixels);
			kvfree(head->cursor_cache.ref_pixels);
			kvfree(head->cursor_cache.spare_pixels);
		}
		macho_io_service_put(display->accelerator);
		kfree(display);
	}
}

void macho_reims_display_publish(struct macho_reims_display *display,
				 struct macho_io_service *service, u16 vendor, u16 device)
{
	scoped_guard(mutex, &reims_active_display_lock)
		reims_active_display = display;
	guard(mutex)(&display->lock);
	display->accelerator = macho_io_service_get(service);
	display->vendor = vendor;
	display->device = device;
	WRITE_ONCE(display->bind_settled, false);
	reims_display_schedule_bind(display, 0);
}

void macho_reims_display_wait_ready(struct macho_reims_display *display)
{
	wait_event_interruptible_timeout(display->ready,
			!READ_ONCE(display->enabled) ||
			READ_ONCE(display->offline) || READ_ONCE(display->bind_settled),
			msecs_to_jiffies(PIPE_ADMISSION_MS));
}

int macho_reims_display_enable(struct macho_reims_display *display)
{
	guard(mutex)(&display->lock);
	if (display->offline)
		return -ENODEV;
	WRITE_ONCE(display->enabled, true);
	WRITE_ONCE(display->bind_settled, false);
	reims_display_schedule_bind(display, 0);
	return 0;
}

void macho_reims_display_disconnect(struct macho_reims_display *display)
{
	scoped_guard(mutex, &reims_active_display_lock) {
		if (reims_active_display == display)
			reims_active_display = NULL;
	}
	scoped_guard(mutex, &display->lock) {
		WRITE_ONCE(display->offline, true);
		WRITE_ONCE(display->bind_settled, true);
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++)
			reims_head_drop_mode(display, &display->heads[i]);
		macho_io_display_detach(display->accelerator);
		wake_up_all(&display->ready);
	}
	cancel_delayed_work_sync(&display->bind);
	for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
		cancel_work_sync(&display->heads[i].present_work);
		cancel_work_sync(&display->heads[i].tick);
	}
}

/* The head completes transactions in FIFO order. Wait for the last client
 * request already admitted, without waiting for subsequent frames or
 * holding any lock needed by the presenter. A queued clear has no client.
 */
int macho_reims_display_drain(u64 cookie)
{
	struct macho_reims_display *display = NULL;
	struct reims_display_present *tail = NULL;
	long left;

	scoped_guard(mutex, &reims_active_display_lock) {
		if (reims_active_display)
			display = macho_reims_display_get(reims_active_display);
	}
	if (!display)
		return 0;
	scoped_guard(mutex, &display->lock) {
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct reims_display_head *head = &display->heads[i];
			struct reims_display_present *present;

			if (!head->online || head->mode.cookie != cookie)
				continue;
			list_for_each_entry_reverse(present, &head->pending, node) {
				if (!present->pipe)
					continue;
				refcount_inc(&present->refs);
				tail = present;
				break;
			}
			break;
		}
	}
	macho_reims_display_put(display);
	if (!tail)
		return 0;
	left = wait_event_interruptible_timeout(tail->pipe->changes, READ_ONCE(tail->finished),
						msecs_to_jiffies(PIPE_ADMISSION_MS));
	reims_present_put(tail);
	if (left < 0)
		return left;
	return left ? 0 : -ETIMEDOUT;
}

void macho_reims_display_notify_topology(void)
{
	struct macho_reims_display *display = NULL;

	scoped_guard(mutex, &reims_active_display_lock) {
		if (reims_active_display)
			display = macho_reims_display_get(reims_active_display);
	}
	if (!display)
		return;
	scoped_guard(mutex, &display->lock) {
		if (display->enabled && display->accelerator && !display->offline) {
			WRITE_ONCE(display->bind_settled, false);
			reims_display_schedule_bind(display, 0);
		}
	}
	wait_event_interruptible_timeout(display->ready,
			!READ_ONCE(display->enabled) || READ_ONCE(display->offline) ||
			READ_ONCE(display->bind_settled),
			msecs_to_jiffies(500));
	macho_reims_display_put(display);
}

static void reims_display_surface_dirty(u32 surface_id, u64 generation, u32 flag)
{
	struct macho_reims_display *display = NULL;

	if (!surface_id || !generation)
		return;
	scoped_guard(mutex, &reims_active_display_lock) {
		if (reims_active_display)
			display = macho_reims_display_get(reims_active_display);
	}
	if (!display)
		return;
	scoped_guard(mutex, &display->lock) {
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct reims_display_head *head = &display->heads[i];
			struct reims_display_present *cur = head->current_frame;
			struct reims_display_present *next = head->sampling;

			if (!head->online)
				continue;
			/*
			 * The worker owns a reference and will loop after the flip.
			 * The same backing can be both current and in flight.
			 */
			if (next && next->surface_id == surface_id &&
			    next->surface_generation == generation)
				head->sampling_dirty |= flag;
			if (!cur || READ_ONCE(cur->pipe->closed))
				continue;
			if (cur->surface_id == surface_id &&
			    cur->surface_generation == generation) {
				head->dirty_flags |= flag;
				queue_work(system_highpri_wq, &head->present_work);
			}
		}
	}
	macho_reims_display_put(display);
}

void macho_reims_display_surface_cpu_write(u32 surface_id, u64 generation)
{
	reims_display_surface_dirty(surface_id, generation, MACHO_REIMS_DISPLAY_CPU_DIRTY);
}

void macho_reims_display_surface_gpu_write(u32 surface_id, u64 generation)
{
	reims_display_surface_dirty(surface_id, generation, MACHO_REIMS_DISPLAY_GPU_DIRTY);
}

static void reims_pipe_release_work(struct work_struct *work)
{
	struct macho_reims_pipe *pipe = container_of(work, struct macho_reims_pipe, release);
	struct macho_reims_display *display = pipe->display;

	scoped_guard(mutex, &display->lock) {
		list_del_init(&pipe->node);
		for (u32 i = 0; i < pipe->refresh_count; i++)
			macho_send_drop(pipe->refresh[i].async.wake);
		pipe->refresh_count = 0;
		macho_send_drop(pipe->completion.wake);
		pipe->completion.wake = NULL;
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct reims_display_head *head = &display->heads[i];

			if (!head->online)
				continue;
			if (!list_empty(&head->pending))
				queue_work(system_highpri_wq, &head->present_work);
			reims_head_complete(display, head);
		}
	}
	macho_reims_pipe_put(pipe);
}

struct macho_reims_pipe *macho_reims_pipe_open(u64 cookie)
{
	struct macho_reims_display *display = macho_reims_display_for_service(cookie);
	struct macho_reims_pipe *pipe;

	if (!display)
		return ERR_PTR(-ENODEV);
	pipe = kzalloc_obj(*pipe, GFP_KERNEL_ACCOUNT);
	if (!pipe) {
		macho_reims_display_put(display);
		return ERR_PTR(-ENOMEM);
	}
	refcount_set(&pipe->refs, 1);
	mutex_init(&pipe->submit_lock);
	INIT_WORK(&pipe->release, reims_pipe_release_work);
	init_waitqueue_head(&pipe->changes);
	xa_init(&pipe->transactions);
	pipe->owner = current->mm;
	pipe->display = display;
	mmgrab(pipe->owner);
	scoped_guard(mutex, &display->lock) {
		if (display->online_count) {
			pipe->serial = ++display->next_pipe;
			list_add_tail(&pipe->node, &display->pipes);
			return pipe;
		}
	}
	macho_reims_pipe_put(pipe);
	return ERR_PTR(-ENODEV);
}

struct macho_reims_pipe *macho_reims_pipe_get(struct macho_reims_pipe *pipe)
{
	if (pipe)
		refcount_inc(&pipe->refs);
	return pipe;
}

/* Can run during namespace teardown. The work owns an independent reference. */
void macho_reims_pipe_close(struct macho_reims_pipe *pipe)
{
	if (!pipe || xchg(&pipe->closed, true))
		return;
	wake_up_all(&pipe->changes);
	macho_reims_pipe_get(pipe);
	schedule_work(&pipe->release);
}

void macho_reims_pipe_put(struct macho_reims_pipe *pipe)
{
	if (!pipe || !refcount_dec_and_test(&pipe->refs))
		return;
	xa_destroy(&pipe->transactions);
	mmdrop(pipe->owner);
	macho_reims_display_put(pipe->display);
	kfree(pipe);
}

struct macho_io_service *macho_reims_pipe_service(struct macho_reims_pipe *pipe)
{
	return macho_io_service_get(pipe->display->accelerator);
}

static u32 reims_pipe_notify(struct macho_reims_pipe *pipe, const void *input,
			     const struct macho_io_async *async)
{
	struct reims_display_notification *refresh;
	struct reims_display_head *head = &pipe->display->heads[pipe->head_index];

	if (!async || !async->wake || async->reference_count < 3)
		return PIPE_IO_BAD_ARGUMENT;
	switch (get_unaligned_le32(input + 16)) {
	case 0:
		if (pipe->refresh_count == ARRAY_SIZE(pipe->refresh))
			return PIPE_IO_NO_RESOURCES;
		refresh = &pipe->refresh[pipe->refresh_count++];
		refresh->callback = get_unaligned_le64(input);
		refresh->refcon = get_unaligned_le64(input + 8);
		refresh->async = *async;
		refresh->async.wake = macho_send_hold(async->wake);
		if (head->online && reims_head_uses_sink_vblank(&head->mode))
			macho_fb_request_vblank(head->mode.cookie);
		return 0;
	case 1:
		if (pipe->completion.wake)
			return PIPE_IO_BUSY;
		pipe->completion = *async;
		pipe->completion.wake = macho_send_hold(async->wake);
		return 0;
	default:
		return PIPE_IO_BAD_ARGUMENT;
	}
}

static u32 reims_pipe_submit(struct macho_reims_pipe *pipe, const void *input)
{
	struct macho_reims_display *display = pipe->display;
	struct reims_display_head *head;
	struct reims_display_present *present;
	u32 id = get_unaligned_le32(input + 0x10);
	u32 type = get_unaligned_le32(input + 0x18);
	u32 surface = get_unaligned_le32(input + 0x20);
	u64 generation = 0;
	long ready;
	u32 status = 0;

	if (mutex_lock_interruptible(&pipe->submit_lock))
		return PIPE_IO_ABORTED;
	ready = wait_event_interruptible_timeout(pipe->changes,
			READ_ONCE(pipe->closed) || !READ_ONCE(pipe->associated) ||
			READ_ONCE(pipe->outstanding) < PIPE_MAX_PENDING,
			msecs_to_jiffies(PIPE_ADMISSION_MS));
	if (ready <= 0) {
		status = ready ? PIPE_IO_ABORTED : PIPE_IO_TIMEOUT;
		goto out;
	}
	present = kzalloc_obj(*present, GFP_KERNEL_ACCOUNT);
	if (!present) {
		status = PIPE_IO_NO_MEMORY;
		goto out;
	}
	refcount_set(&present->refs, 1);
	present->id = id;
	present->cookie = get_unaligned_le64(input + 0x100);
	present->pipe = macho_reims_pipe_get(pipe);
	if (type == 1 && surface) {
		present->backing = macho_surface_lookup_mm(pipe->owner, surface);
		if (!present->backing) {
			status = PIPE_IO_NOT_FOUND;
			goto release;
		}
		macho_surface_display_attach(present->backing);
		macho_surface_info(present->backing, &surface, &generation);
		present->surface_id = surface;
		present->surface_generation = generation;
	} else {
		surface = 0;
	}

	scoped_guard(mutex, &display->lock) {
		if (READ_ONCE(pipe->closed)) {
			status = PIPE_IO_OFFLINE;
			goto release;
		}
		if (!pipe->associated) {
			status = PIPE_IO_NOT_ATTACHED;
			goto release;
		}
		head = &display->heads[pipe->head_index];
		if (!head->online) {
			status = PIPE_IO_OFFLINE;
			goto release;
		}
		present->head_index = head->index;
		if (!id || id != pipe->begun) {
			status = PIPE_IO_BAD_ARGUMENT;
			goto release;
		}
		if (xa_err(xa_store(&pipe->transactions, id, PIPE_TRANSACTION_PENDING,
				    GFP_KERNEL_ACCOUNT))) {
			status = PIPE_IO_NO_MEMORY;
			goto release;
		}
		pipe->begun = 0;
		WRITE_ONCE(pipe->outstanding, pipe->outstanding + 1);
		refcount_inc(&present->refs); /* Display queue. */
		list_add_tail(&present->node, &head->pending);
		if (surface) {
			reims_head_enqueue(display, head, present);
			if (reims_head_uses_sink_vblank(&head->mode))
				macho_fb_request_vblank(head->mode.cookie);
		} else {
			WRITE_ONCE(present->admitted, true);
			reims_head_complete(display, head);
		}
	}
release:
	reims_present_put(present);
out:
	mutex_unlock(&pipe->submit_lock);
	return status;
}

static u32 reims_pipe_wait(struct macho_reims_pipe *pipe, const void *input)
{
	u32 id = get_unaligned_le32(input), change;
	u32 ms = get_unaligned_le32(input + 8);
	long time_left = msecs_to_jiffies(ms);

	for (;;) {
		scoped_guard(mutex, &pipe->display->lock) {
			void *failure = xa_load(&pipe->transactions, id);

			if (!id || id > pipe->next)
				return PIPE_IO_BAD_ARGUMENT;
			if (failure && failure != PIPE_TRANSACTION_PENDING)
				return xa_to_value(failure);
			if (!failure && id <= pipe->completed)
				return 0;
			if (READ_ONCE(pipe->closed) ||
			    (pipe->associated && !pipe->display->heads[pipe->head_index].online) ||
			    !pipe->display->online_count)
				return PIPE_IO_OFFLINE;
			if (!pipe->associated)
				return PIPE_IO_NOT_ATTACHED;
			if (id == pipe->begun)
				return PIPE_IO_NOT_READY;
			change = pipe->change;
		}
		if (!time_left)
			return PIPE_IO_TIMEOUT;
		time_left = wait_event_interruptible_timeout(pipe->changes,
				READ_ONCE(pipe->change) != change || READ_ONCE(pipe->closed), time_left);
		if (time_left < 0)
			return PIPE_IO_ABORTED;
	}
}

u32 macho_reims_pipe_method(struct macho_reims_pipe *pipe, struct macho_ipc *ipc,
			    const struct macho_reims_record *request, const void *input,
			    struct macho_reims_record *reply, void *output,
			    const struct macho_io_async *async)
{
	static const char capabilities[] = "<dict><key>DisplayPipeSupported</key><true/>"
					    "<key>TransactionsSupported</key><true/></dict>";
	struct macho_reims_display *display = pipe->display;

	if (pipe->owner != current->mm)
		return PIPE_IO_EXCLUSIVE;
	if (async && request->selector != 3)
		return PIPE_IO_UNSUPPORTED;
	if (request->selector == 8 || request->selector == 9) {
		if (request->scalar_count || request->scalar_capacity || request->struct_capacity ||
		    request->struct_size != (request->selector == 8 ? 0x118U : 0xcU))
			return PIPE_IO_BAD_ARGUMENT;
		return request->selector == 8 ? reims_pipe_submit(pipe, input) :
					       reims_pipe_wait(pipe, input);
	}

	guard(mutex)(&display->lock);
	if (!display->online_count || READ_ONCE(pipe->closed))
		return PIPE_IO_OFFLINE;
	switch (request->selector) {
	case 0: {
		u32 requested_idx;
		u32 head_idx;

		if (request->scalar_count != 1 || request->scalar_capacity != 1 ||
		    request->struct_size || request->struct_capacity)
			return PIPE_IO_BAD_ARGUMENT;
		requested_idx = (u32)request->scalars[0];
		head_idx = requested_idx == U32_MAX ? 0 : requested_idx;
		if (head_idx >= MACHO_REIMS_MAX_HEADS || !display->heads[head_idx].online)
			return PIPE_IO_BAD_ARGUMENT;
		if (!darwin_mm_ro(current->mm)->display_pipe_access)
			return PIPE_IO_EXCLUSIVE;
		pipe->head_index = head_idx;
		WRITE_ONCE(pipe->associated, true);
		reply->scalar_count = 1;
		reply->scalars[0] = 1;
		return 0;
	}
	case 2:
		if (request->scalar_count || request->scalar_capacity || request->struct_size)
			return PIPE_IO_BAD_ARGUMENT;
		if (request->struct_capacity < sizeof(capabilities))
			return PIPE_IO_NO_SPACE;
		memcpy(output, capabilities, sizeof(capabilities));
		reply->struct_size = sizeof(capabilities);
		return 0;
	case 3:
		if (!pipe->associated)
			return PIPE_IO_NOT_ATTACHED;
		if (!display->heads[pipe->head_index].online)
			return PIPE_IO_OFFLINE;
		if (request->scalar_count || request->scalar_capacity ||
		    request->struct_size != 0x18 || request->struct_capacity)
			return PIPE_IO_BAD_ARGUMENT;
		return reims_pipe_notify(pipe, input, async);
	case 4:
		if (!pipe->associated)
			return PIPE_IO_NOT_ATTACHED;
		if (!display->heads[pipe->head_index].online)
			return PIPE_IO_OFFLINE;
		if (request->scalar_count || request->scalar_capacity != 1 ||
		    request->struct_size || request->struct_capacity)
			return PIPE_IO_BAD_ARGUMENT;
		if (pipe->next == U32_MAX)
			return PIPE_IO_NO_RESOURCES;
		pipe->begun = ++pipe->next;
		reply->scalar_count = 1;
		reply->scalars[0] = pipe->begun;
		return 0;
	default:
		return PIPE_IO_UNSUPPORTED;
	}
}
