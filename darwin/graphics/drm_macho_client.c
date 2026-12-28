// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Native in-kernel DRM KMS client for Darwin ABI (IOFramebuffer, AGDC, and
 * Reims IOPresentment display pipes).
 *
 * Provides:
 * - Multi-device and multi-head (multi-CRTC/connector) enumeration and hotplug
 * - Dynamic mode table discovery (EDID + connector modes) and atomic mode-set
 * - Double-buffered tear-free atomic page-flipping with row-differential damage
 * - Direct zero-copy PRIME DMA-BUF scanout flip
 * - Hardware VBlank tracking and demand-driven drm_vblank_work notifications
 * - Hardware cursor plane (DRM_PLANE_TYPE_CURSOR) with automatic software
 *   alpha-blended fallback when cursor dimensions/capabilities exceed plane limits
 * - Hardware CRTC gamma LUT programming when supported by the KMS driver
 */

#include <linux/backlight.h>
#include <linux/dma-buf.h>
#include <linux/dma-fence.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/highmem.h>
#include <linux/hrtimer.h>
#include <linux/iosys-map.h>
#include <linux/kthread.h>
#include <linux/macho_fb.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pci.h>
#include <linux/pagemap.h>
#include <linux/refcount.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/unaligned.h>
#include <linux/unroll.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmalloc.h>
#include <linux/vga_switcheroo.h>
#include <linux/vgaarb.h>
#include <linux/workqueue.h>

#include <acpi/button.h>

#include <drm/drm_atomic.h>
#include <drm/drm_atomic_helper.h>
#include <drm/drm_atomic_uapi.h>
#include <drm/drm_client.h>
#include <drm/drm_color_mgmt.h>
#include <drm/drm_connector.h>
#include <drm/drm_debugfs.h>
#include <drm/drm_crtc.h>
#include <drm/drm_drv.h>
#include <drm/drm_edid.h>
#include <drm/drm_file.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_framebuffer.h>
#include <drm/drm_gem.h>
#include <drm/drm_ioctl.h>
#include <drm/drm_modes.h>
#include <drm/drm_plane.h>
#include <drm/drm_prime.h>
#include <drm/drm_print.h>
#include <drm/drm_property.h>
#include <drm/drm_vblank.h>
#include <drm/drm_vblank_work.h>

#include "drm_internal.h"
#include "drm_client_internal.h"
#include "drm_crtc_internal.h"

#define MACHO_DRM_SCANOUT_BUFS	2U
#define MACHO_DRM_DMABUF_CACHE_SLOTS 4U
#define MACHO_DRM_CURSOR_BUFS	2U
#define MACHO_DRM_MAX_CLIPS	16U
#define MACHO_DRM_VBLANK_CREDITS 8

static bool macho_drm_prefer_external;

struct macho_drm_flip_fence {
	struct dma_fence base;
	spinlock_t lock;
};

struct macho_drm_staging {
	refcount_t refs;
	struct file *file;
	size_t alloc_size;
	u8 *sample;
};

struct macho_drm_device {
	struct drm_client_dev client;
	struct list_head node;
	struct list_head heads;
	struct mutex probe_lock;
	struct work_struct reconcile_work;
	struct notifier_block panel_notifier;
	struct delayed_work lid_work;
	int last_lid_state;
	bool has_internal_panel;
	u64 gpu_cookie;
	u16 pci_vendor, pci_device;
	bool unregistered;
};

struct macho_drm_head {
	refcount_t refs;
	struct list_head global_node;
	struct list_head dev_node;
	struct macho_drm_device *mdev;
	struct drm_crtc *crtc;
	u32 connector_id;
	bool internal_panel;
	bool external_display;
	bool probed; /* protected by mdev->probe_lock */
	bool has_connector_edid;
	u64 cookie;
	u64 gpu_cookie;
	u64 mode_generation;
	u32 global_index;
	u16 pci_vendor, pci_device;

	struct mutex flip_lock;
	struct mutex commit_lock;
	struct drm_display_mode active_drm_mode;
	struct drm_display_mode drm_modes[MACHO_FB_MAX_MODES];
	struct macho_fb_mode_entry modes[MACHO_FB_MAX_MODES];
	u32 mode_count;
	u32 current_mode_id;
	u64 max_visible_bytes;

	u8 *edid;
	size_t edid_len;

	/* Double-buffered primary scanout buffers. */
	struct drm_client_buffer *scanout[MACHO_DRM_SCANOUT_BUFS];
	struct iosys_map scanout_map[MACHO_DRM_SCANOUT_BUFS];
	bool scanout_mapped[MACHO_DRM_SCANOUT_BUFS];
	u32 front_buf;
	u64 buf_epoch[MACHO_DRM_SCANOUT_BUFS];
	struct drm_rect buf_sw_cursor[MACHO_DRM_SCANOUT_BUFS];
	u64 frame_epoch;
	struct drm_rect prev_clips[MACHO_DRM_MAX_CLIPS];
	u32 prev_clip_count;

	/* Cached imported DMA-BUF framebuffers for direct zero-copy scanout. */
	struct {
		struct dma_buf *dmabuf;
		u64 surface_gen, modifier;
		u32 width, height, pitch, fourcc;
		struct drm_framebuffer *fb;
	} dmabuf_cache[MACHO_DRM_DMABUF_CACHE_SLOTS];
	u32 dmabuf_cache_next;

	/* Hardware cursor plane state + software fallback tracking. */
	bool hw_cursor_capable;
	bool hw_cursor_enabled;
	u32 cursor_plane_size;
	struct drm_client_buffer *cursor_buf[MACHO_DRM_CURSOR_BUFS];
	struct iosys_map cursor_map[MACHO_DRM_CURSOR_BUFS];
	bool cursor_mapped[MACHO_DRM_CURSOR_BUFS];
	u32 cursor_front;
	struct macho_fb_cursor_image cursor_last;
	u32 *cursor_scratch;
	size_t cursor_scratch_cap;

	/* Shared IOFramebuffer cursor shmem. */
	struct file *cursor_file;
	struct macho_fb_cursor_layout cursor_layout;
	struct work_struct cursor_work;

	/* VBlank scheduling (hardware drm_vblank_work or hrtimer fallback). */
	bool has_vblank;
	spinlock_t vblank_lock;
	bool vblank_quiesced;
	struct drm_vblank_work vblank_work;
	struct hrtimer fallback_timer;
	struct work_struct fallback_vblank_work;
	atomic_t vblank_credits;
	u64 vblank_seq;
	u64 last_vblank_raw;

	bool claimed;
	bool live;
	struct macho_fb_sink *sink;
};

struct macho_fb_sink {
	refcount_t refs;
	struct macho_drm_head *head;
	struct macho_fb_snapshot mode;
	struct delayed_work aperture_work;
	struct macho_drm_staging *staging;
	void *frame;
	size_t frame_size;
	/* Under commit_lock. A bit marks a span of the retired background
	 * that differs from the last successful capture. The token travels
	 * with that exact spare allocation, independently of scanout epochs.
	 */
	unsigned long *stale;
	size_t stale_words;
	u64 capture_token;
	bool scanout_active;
	bool present;
	macho_fb_vblank_fn vblank_cb;
	void *vblank_ctx;
};

static DEFINE_MUTEX(macho_drm_lock);
static LIST_HEAD(macho_drm_devices);
static LIST_HEAD(macho_drm_heads);
static u64 macho_drm_topology_gen;
static u64 macho_drm_next_cookie;
static u64 macho_drm_next_gpu;
static atomic64_t macho_drm_flip_context = ATOMIC64_INIT(1);

static void macho_drm_topology_work_fn(struct work_struct *work)
{
	macho_io_notify_display_topology();
}
static DECLARE_WORK(macho_drm_topology_work, macho_drm_topology_work_fn);

static const char *macho_drm_fence_driver_name(struct dma_fence *fence)
{
	return "macho-drm";
}

static const char *macho_drm_fence_timeline_name(struct dma_fence *fence)
{
	return "vblank-flip";
}

static const struct dma_fence_ops macho_drm_flip_fence_ops = {
	.get_driver_name = macho_drm_fence_driver_name,
	.get_timeline_name = macho_drm_fence_timeline_name,
};

static struct macho_drm_flip_fence *macho_drm_flip_fence_alloc(void)
{
	struct macho_drm_flip_fence *f = kzalloc_obj(*f, GFP_KERNEL);

	if (!f)
		return NULL;
	spin_lock_init(&f->lock);
	dma_fence_init(&f->base, &macho_drm_flip_fence_ops, &f->lock,
		       atomic64_inc_return(&macho_drm_flip_context), 1);
	return f;
}

static u64 macho_drm_mono_to_raw(ktime_t mono_kt, u64 floor_raw)
{
	u64 now_raw = ktime_get_raw_ns();
	u64 now_mono = ktime_get_ns();
	u64 mono = ktime_to_ns(mono_kt);
	s64 delta = (s64)(now_raw - now_mono);
	s64 raw = mono ? (s64)mono + delta : (s64)now_raw;

	if (raw < (s64)floor_raw)
		raw = floor_raw;
	return (u64)raw;
}

static u32 macho_drm_mode_refresh_mhz(const struct drm_display_mode *m)
{
	u64 total = (u64)m->htotal * m->vtotal;
	u32 mhz = 0;

	if (m->clock && total) {
		u64 num = (u64)m->clock * 1000000ULL;

		if (m->flags & DRM_MODE_FLAG_DBLSCAN)
			total *= 2;
		if (m->vscan > 1)
			total *= m->vscan;
		mhz = div64_u64(num + total / 2, total);
	}
	if (!mhz)
		mhz = (drm_mode_vrefresh(m) ?: 60) * 1000U;
	return clamp(mhz, 1000U, 1000000U);
}

static u64 macho_drm_period_from_mhz(u32 refresh_mhz)
{
	return div64_u64(1000000000000ULL + refresh_mhz / 2, refresh_mhz ?: 60000U);
}

static void macho_drm_staging_put(struct macho_drm_staging *staging)
{
	if (!staging || !refcount_dec_and_test(&staging->refs))
		return;
	if (staging->file)
		fput(staging->file);
	kvfree(staging->sample);
	kfree(staging);
}

static void macho_drm_cursor_image_clear(struct macho_fb_cursor_image *img)
{
	kvfree(img->pixels);
	*img = (struct macho_fb_cursor_image) {};
}

static bool macho_drm_cursor_matches(const struct macho_fb_cursor_image *a,
				     const struct macho_fb_cursor_image *b)
{
	if (!a->pixels || !b->pixels)
		return a->pixels == b->pixels;
	return a->x == b->x && a->y == b->y &&
	       a->hot_x == b->hot_x && a->hot_y == b->hot_y &&
	       a->width == b->width && a->height == b->height &&
	       !memcmp(a->pixels, b->pixels, (size_t)a->width * a->height * sizeof(u32));
}

static bool macho_drm_cursor_pixels_match(const struct macho_fb_cursor_image *a,
					  const struct macho_fb_cursor_image *b)
{
	if (!a->pixels || !b->pixels)
		return a->pixels == b->pixels;
	return a->width == b->width && a->height == b->height &&
	       !memcmp(a->pixels, b->pixels, (size_t)a->width * a->height * sizeof(u32));
}

static void macho_drm_free_scanout_buffers(struct macho_drm_head *head)
{
	for (u32 i = 0; i < MACHO_DRM_SCANOUT_BUFS; i++) {
		if (head->scanout_mapped[i] && head->scanout[i]) {
			drm_client_buffer_vunmap(head->scanout[i]);
			head->scanout_mapped[i] = false;
		}
		if (head->scanout[i]) {
			drm_client_buffer_delete(head->scanout[i]);
			head->scanout[i] = NULL;
		}
		head->buf_epoch[i] = 0;
		head->buf_sw_cursor[i] = (struct drm_rect) {};
	}
	for (u32 i = 0; i < MACHO_DRM_DMABUF_CACHE_SLOTS; i++) {
		if (head->dmabuf_cache[i].fb)
			drm_framebuffer_put(head->dmabuf_cache[i].fb);
		if (head->dmabuf_cache[i].dmabuf)
			dma_buf_put(head->dmabuf_cache[i].dmabuf);
		head->dmabuf_cache[i] = (typeof(head->dmabuf_cache[i])) {};
	}
	head->dmabuf_cache_next = 0;
}

static void macho_drm_free_cursor_buffers(struct macho_drm_head *head)
{
	for (u32 i = 0; i < MACHO_DRM_CURSOR_BUFS; i++) {
		if (head->cursor_mapped[i] && head->cursor_buf[i]) {
			drm_client_buffer_vunmap(head->cursor_buf[i]);
			head->cursor_mapped[i] = false;
		}
		if (head->cursor_buf[i]) {
			drm_client_buffer_delete(head->cursor_buf[i]);
			head->cursor_buf[i] = NULL;
		}
	}
	head->cursor_plane_size = 0;
}

static void macho_drm_head_put(struct macho_drm_head *head)
{
	if (!head || !refcount_dec_and_test(&head->refs))
		return;
	if (head->cursor_file)
		fput(head->cursor_file);
	macho_drm_cursor_image_clear(&head->cursor_last);
	kvfree(head->cursor_scratch);
	kfree(head->edid);
	kfree(head);
}

static void macho_drm_sink_put(struct macho_fb_sink *sink)
{
	if (!sink || !refcount_dec_and_test(&sink->refs))
		return;
	kvfree(sink->frame);
	kvfree(sink->stale);
	macho_drm_staging_put(sink->staging);
	macho_drm_head_put(sink->head);
	kfree(sink);
}

static struct macho_fb_snapshot macho_drm_head_snapshot(const struct macho_drm_head *head)
{
	const struct macho_fb_mode_entry *cur = &head->modes[head->current_mode_id - 1];
	return (struct macho_fb_snapshot) {
		.cookie = head->cookie,
		.mode_generation = head->mode_generation,
		.refresh_period_ns = cur->refresh_period_ns,
		.gpu_cookie = head->gpu_cookie,
		.index = head->global_index,
		.width = cur->width,
		.height = cur->height,
		.bits_per_pixel = 32,
		.row_bytes = cur->row_bytes,
		.current_mode_id = head->current_mode_id,
		.mode_count = head->mode_count,
		.refresh_mhz = cur->refresh_mhz,
		.pci_vendor = head->pci_vendor,
		.pci_device = head->pci_device,
		.bgrx8888 = true,
		.kms = true,
		.hw_vblank = head->has_vblank,
		.hw_cursor = head->hw_cursor_capable,
		.internal_panel = head->internal_panel,
	};
}

static void macho_drm_arm_vblank(struct macho_drm_head *head, int credits)
{
	struct drm_device *dev = head->mdev->client.dev;
	int cur;

	if (!READ_ONCE(head->live))
		return;
	cur = atomic_read(&head->vblank_credits);
	while (cur < credits && !atomic_try_cmpxchg(&head->vblank_credits, &cur, credits))
		;
	if (head->has_vblank) {
		int idx;

		if (drm_dev_enter(dev, &idx)) {
			scoped_guard(spinlock_irqsave, &head->vblank_lock) {
				if (!head->vblank_quiesced) {
					u64 target = drm_crtc_vblank_count(head->crtc) + 1;

					drm_vblank_work_schedule(&head->vblank_work, target, true);
				}
			}
			drm_dev_exit(idx);
		}
	} else {
		u64 period = head->modes[head->current_mode_id - 1].refresh_period_ns ?: 16666667ULL;

		if (!hrtimer_active(&head->fallback_timer)) {
			u64 last = READ_ONCE(head->last_vblank_raw);
			u64 now = ktime_get_raw_ns();

			if (last && now < last + period)
				hrtimer_start(&head->fallback_timer,
					      ns_to_ktime(last + period - now), HRTIMER_MODE_REL);
			else
				schedule_work(&head->fallback_vblank_work);
		}
	}
}

static void macho_drm_deliver_vblank(struct macho_drm_head *head, u64 seq, u64 raw_ns)
{
	struct macho_fb_snapshot snap = {};
	macho_fb_vblank_fn cb = NULL;
	void *ctx = NULL;
	u64 cookie = 0, gen = 0, period = 16666667ULL;
	struct macho_fb_sink *sink = NULL;
	bool external_sw_vblank = false;

	scoped_guard(mutex, &macho_drm_lock) {
		if (!head->live)
			return;
		cookie = head->cookie;
		gen = head->mode_generation;
		period = head->modes[head->current_mode_id - 1].refresh_period_ns;
		if (raw_ns < head->last_vblank_raw)
			raw_ns = head->last_vblank_raw;
		head->last_vblank_raw = raw_ns;
		if (seq <= head->vblank_seq)
			seq = head->vblank_seq + 1;
		head->vblank_seq = seq;
		snap = macho_drm_head_snapshot(head);
		sink = head->sink;
		if (sink && sink->present && sink->vblank_cb) {
			refcount_inc(&sink->refs);
			cb = sink->vblank_cb;
			ctx = sink->vblank_ctx;
		} else {
			if (sink && sink->present && !head->has_vblank)
				external_sw_vblank = true;
			sink = NULL;
		}
	}
	if (cb) {
		cb(ctx, cookie, gen, seq, raw_ns, raw_ns + period);
		macho_drm_sink_put(sink);
	} else if (!external_sw_vblank) {
		macho_io_display_vblank(&snap, seq, raw_ns);
	}
}

static void macho_drm_vblank_work_fn(struct kthread_work *work)
{
	struct drm_vblank_work *vwork = to_drm_vblank_work(work);
	struct macho_drm_head *head = container_of(vwork, struct macho_drm_head, vblank_work);
	struct drm_device *dev = head->mdev->client.dev;
	ktime_t vbl_kt = 0;
	u64 seq, raw_ns;
	int idx;

	if (!READ_ONCE(head->live) || !drm_dev_enter(dev, &idx))
		return;
	seq = drm_crtc_vblank_count_and_time(head->crtc, &vbl_kt);
	raw_ns = macho_drm_mono_to_raw(vbl_kt, READ_ONCE(head->last_vblank_raw));
	macho_drm_deliver_vblank(head, seq, raw_ns);

	if (READ_ONCE(head->live)) {
		scoped_guard(spinlock_irqsave, &head->vblank_lock) {
			if (!head->vblank_quiesced &&
			    atomic_dec_if_positive(&head->vblank_credits) > 0)
				drm_vblank_work_schedule(&head->vblank_work, seq + 1, true);
		}
	}
	drm_dev_exit(idx);
}

static void macho_drm_fallback_vblank_fn(struct work_struct *work)
{
	struct macho_drm_head *head = container_of(work, struct macho_drm_head, fallback_vblank_work);
	u64 raw_ns = ktime_get_raw_ns();
	u64 period, last, seq;

	if (!READ_ONCE(head->live))
		return;
	period = READ_ONCE(head->modes[head->current_mode_id - 1].refresh_period_ns) ?: 16666667ULL;
	last = READ_ONCE(head->last_vblank_raw);
	if (last && raw_ns < last + (period >> 1)) {
		if (atomic_read(&head->vblank_credits) > 0 && !hrtimer_active(&head->fallback_timer))
			hrtimer_start(&head->fallback_timer, ns_to_ktime(last + period - raw_ns),
				      HRTIMER_MODE_REL);
		return;
	}
	seq = READ_ONCE(head->vblank_seq) + 1;
	macho_drm_deliver_vblank(head, seq, raw_ns);
	if (READ_ONCE(head->live) && atomic_dec_if_positive(&head->vblank_credits) > 0 &&
	    !hrtimer_active(&head->fallback_timer))
		hrtimer_start(&head->fallback_timer, ns_to_ktime(period), HRTIMER_MODE_REL);
}

static enum hrtimer_restart macho_drm_fallback_timer_fn(struct hrtimer *timer)
{
	struct macho_drm_head *head = container_of(timer, struct macho_drm_head, fallback_timer);

	if (READ_ONCE(head->live))
		schedule_work(&head->fallback_vblank_work);
	return HRTIMER_NORESTART;
}

/*
 * The client keeps its GEM mappings across flips. A WB mapping can retain
 * dirty CPU lines invisible to the display engine until vunmap, even after
 * the GPU has finished. Stream normal RAM writes out of the cache and drain
 * them before handing the plane to KMS. Keep the I/O accessors for VRAM.
 */
static void macho_drm_store(struct iosys_map *map, size_t off, const void *src, size_t len)
{
	if (map->is_iomem)
		iosys_map_memcpy_to(map, off, src, len);
	else
		memcpy_flushcache(map->vaddr + off, src, len);
}

static void macho_drm_clear(struct iosys_map *map, size_t off, size_t len)
{
	if (map->is_iomem) {
		iosys_map_memset(map, off, 0, len);
		return;
	}
	while (len) {
		size_t chunk = min_t(size_t, len, PAGE_SIZE);

		memcpy_flushcache(map->vaddr + off, page_address(ZERO_PAGE(0)), chunk);
		off += chunk;
		len -= chunk;
	}
}

static int macho_drm_alloc_scanout_pair(struct macho_drm_device *mdev, u32 width, u32 height,
					struct drm_client_buffer *out_buf[MACHO_DRM_SCANOUT_BUFS],
					struct iosys_map out_map[MACHO_DRM_SCANOUT_BUFS])
{
	for (u32 i = 0; i < MACHO_DRM_SCANOUT_BUFS; i++) {
		struct drm_client_buffer *buf;
		int err;

		buf = drm_client_buffer_create_dumb(&mdev->client, width, height,
						    DRM_FORMAT_XRGB8888);
		if (IS_ERR(buf)) {
			err = PTR_ERR(buf);
			while (i--) {
				drm_client_buffer_vunmap(out_buf[i]);
				drm_client_buffer_delete(out_buf[i]);
				out_buf[i] = NULL;
			}
			return err;
		}
		err = drm_client_buffer_vmap(buf, &out_map[i]);
		if (err) {
			drm_client_buffer_delete(buf);
			while (i--) {
				drm_client_buffer_vunmap(out_buf[i]);
				drm_client_buffer_delete(out_buf[i]);
				out_buf[i] = NULL;
			}
			return err;
		}
		macho_drm_clear(&out_map[i], 0,
				(size_t)buf->fb->pitches[0] * height);
		out_buf[i] = buf;
	}
	wmb(); /* Publish the cleared buffers before the initial modeset. */
	return 0;
}

static u32 macho_drm_pick_cursor_plane_size(struct drm_device *dev, u32 req_w, u32 req_h)
{
	u32 max_w = dev->mode_config.cursor_width ?: 64;
	u32 max_h = dev->mode_config.cursor_height ?: 64;
	u32 limit = min(min(max_w, max_h), 256U);
	u32 needed = max(req_w, req_h);
	static const u32 sizes[] = { 64, 128, 256 };

	for (u32 i = 0; i < ARRAY_SIZE(sizes); i++)
		if (sizes[i] >= needed && sizes[i] <= limit)
			return sizes[i];
	return 0;
}

static int macho_drm_ensure_cursor_buffers(struct macho_drm_head *head, u32 plane_size)
{
	if (head->cursor_plane_size == plane_size &&
	    head->cursor_buf[0] && head->cursor_buf[1])
		return 0;

	macho_drm_free_cursor_buffers(head);
	for (u32 i = 0; i < MACHO_DRM_CURSOR_BUFS; i++) {
		struct drm_client_buffer *buf;
		int err;

		buf = drm_client_buffer_create_dumb(&head->mdev->client, plane_size, plane_size,
						    DRM_FORMAT_ARGB8888);
		if (IS_ERR(buf)) {
			err = PTR_ERR(buf);
			macho_drm_free_cursor_buffers(head);
			return err;
		}
		err = drm_client_buffer_vmap(buf, &head->cursor_map[i]);
		if (err) {
			drm_client_buffer_delete(buf);
			macho_drm_free_cursor_buffers(head);
			return err;
		}
		head->cursor_buf[i] = buf;
		head->cursor_mapped[i] = true;
		macho_drm_clear(&head->cursor_map[i], 0,
				(size_t)buf->fb->pitches[0] * plane_size);
	}
	head->cursor_plane_size = plane_size;
	head->cursor_front = 0;
	return 0;
}

static inline bool macho_drm_rect_empty(const struct drm_rect *r)
{
	return r->x2 <= r->x1 || r->y2 <= r->y1;
}

static inline u64 macho_drm_rect_area(const struct drm_rect *r)
{
	if (macho_drm_rect_empty(r))
		return 0;
	return (u64)(r->x2 - r->x1) * (u64)(r->y2 - r->y1);
}

static inline bool macho_drm_rects_overlap(const struct drm_rect *a,
					   const struct drm_rect *b)
{
	return a->x1 < b->x2 && a->x2 > b->x1 &&
	       a->y1 < b->y2 && a->y2 > b->y1;
}

static inline struct drm_rect macho_drm_rect_union(const struct drm_rect *a,
						   const struct drm_rect *b)
{
	return (struct drm_rect) {
		.x1 = min(a->x1, b->x1),
		.y1 = min(a->y1, b->y1),
		.x2 = max(a->x2, b->x2),
		.y2 = max(a->y2, b->y2),
	};
}

static void macho_drm_absorb_overlaps(struct drm_rect *clips, u32 *count, u32 idx)
{
	bool merged;

	do {
		merged = false;
		for (u32 i = 0; i < *count; i++) {
			if (i == idx)
				continue;
			if (macho_drm_rects_overlap(&clips[idx], &clips[i])) {
				clips[idx] = macho_drm_rect_union(&clips[idx], &clips[i]);
				clips[i] = clips[--(*count)];
				if (idx == *count)
					idx = i;
				merged = true;
				break;
			}
		}
	} while (merged);
}

static void macho_drm_add_clip(struct drm_rect *clips, u32 *count,
			       const struct drm_rect *raw, u32 max_w, u32 max_h)
{
	struct drm_rect r = {
		.x1 = max(0, raw->x1),
		.y1 = max(0, raw->y1),
		.x2 = min_t(int, max_w, raw->x2),
		.y2 = min_t(int, max_h, raw->y2),
	};
	u64 r_area, best_waste = U64_MAX;
	u32 best_idx = 0;

	if (macho_drm_rect_empty(&r))
		return;
	r_area = macho_drm_rect_area(&r);

	for (u32 i = 0; i < *count; i++) {
		struct drm_rect u = macho_drm_rect_union(&clips[i], &r);
		u64 c_area = macho_drm_rect_area(&clips[i]);
		u64 u_area = macho_drm_rect_area(&u);

		if (u_area == c_area)
			return;
		if (macho_drm_rects_overlap(&clips[i], &r) ||
		    u_area <= c_area + r_area + 2048) {
			clips[i] = u;
			macho_drm_absorb_overlaps(clips, count, i);
			return;
		}
	}

	if (*count < MACHO_DRM_MAX_CLIPS) {
		clips[(*count)++] = r;
		return;
	}

	for (u32 i = 0; i < *count; i++) {
		struct drm_rect u = macho_drm_rect_union(&clips[i], &r);
		u64 u_area = macho_drm_rect_area(&u);
		u64 sum = macho_drm_rect_area(&clips[i]) + r_area;
		u64 waste = u_area > sum ? u_area - sum : 0;

		if (waste < best_waste) {
			best_waste = waste;
			best_idx = i;
		}
	}
	clips[best_idx] = macho_drm_rect_union(&clips[best_idx], &r);
	macho_drm_absorb_overlaps(clips, count, best_idx);
}

/*
 * Compare one 64-byte span at a time. Damage may cover clean pixels in the
 * same span, but each changed pixel must be copied to the back buffer.
 */
static inline bool macho_drm_span_changed(const u32 *src, const u32 *prev)
{
	u64 diff = 0;

	unrolled_full
	for (u32 i = 0; i < 16; i += 2)
		diff |= get_unaligned((const u64 *)(src + i)) ^
			get_unaligned((const u64 *)(prev + i));
	return diff != 0;
}

static void macho_drm_diff_frame(u32 *pixels, const u32 *prev,
				 const struct macho_fb_capture *capture, unsigned long *stale,
				 u32 width, u32 height,
				 struct drm_rect *clips, u32 *clip_count)
{
	*clip_count = 0;
	if (capture && capture->view && (!prev || !stale)) {
		/* First image or no scratch bitmap. Keep the full-copy path. */
		for (u32 y = 0; y < height; y++)
			memcpy(pixels + (size_t)y * width,
			       capture->view + (size_t)y * capture->pitch, width * sizeof(u32));
		stale = NULL;
	}
	if (!prev) {
		struct drm_rect full = DRM_RECT_INIT(0, 0, width, height);

		macho_drm_add_clip(clips, clip_count, &full, width, height);
		return;
	}

	for (u32 y = 0; y < height; y++) {
		u32 *row = pixels + (size_t)y * width;
		const u32 *srow = stale ?
			(const u32 *)(capture->view + (size_t)y * capture->pitch) : row;
		const u32 *prow = prev + (size_t)y * width;
		u32 start = 0, end = 0;

		for (u32 x = 0; x < width; x += 16) {
			u32 n = min(16U, width - x);
			bool changed = n == 16 ? macho_drm_span_changed(srow + x, prow + x) :
						 memcmp(srow + x, prow + x, n * sizeof(u32));

			if (stale) {
				unsigned long bit = (size_t)y * DIV_ROUND_UP(width, 16) + x / 16;

				/*
				 * Repair stale but unchanged spans from the clean snapshot,
				 * never by sampling the live producer a second time. Changed
				 * spans are covered by damage even if a writer races capture.
				 */
				if (changed || test_bit(bit, stale)) {
					const u32 *from = changed ? srow : prow;

					if (likely(n == 16))
						memcpy(row + x, from + x, 64);
					else
						memcpy(row + x, from + x, n * sizeof(u32));
					__assign_bit(bit, stale, changed);
				}
			}
			if (!changed)
				continue;
			if (end && x - end >= 64) {
				struct drm_rect r = DRM_RECT_INIT(start, y, end - start, 1);

				macho_drm_add_clip(clips, clip_count, &r, width, height);
				end = 0;
			}
			if (!end)
				start = x;
			end = x + n;
		}
		if (end) {
			struct drm_rect r = DRM_RECT_INIT(start, y, end - start, 1);

			macho_drm_add_clip(clips, clip_count, &r, width, height);
		}
	}
}

static void macho_drm_copy_clips_to_map(struct iosys_map *dst_map, u32 dst_pitch,
					const u8 *src, u32 width,
					const struct drm_rect *clips, u32 clip_count)
{
	for (u32 i = 0; i < clip_count; i++) {
		const struct drm_rect *c = &clips[i];
		size_t span_bytes;

		if (macho_drm_rect_empty(c))
			continue;
		span_bytes = (size_t)(c->x2 - c->x1) * sizeof(u32);
		for (int y = c->y1; y < c->y2; y++) {
			size_t src_off = ((size_t)y * width + (size_t)c->x1) * sizeof(u32);
			size_t dst_off = (size_t)y * dst_pitch + (size_t)c->x1 * sizeof(u32);

			macho_drm_store(dst_map, dst_off, src + src_off, span_bytes);
		}
	}
}

static void macho_drm_write_cursor_buffer(struct macho_drm_head *head, u32 slot,
					  const struct macho_fb_cursor_image *cursor)
{
	struct drm_client_buffer *buf = head->cursor_buf[slot];
	struct iosys_map *map = &head->cursor_map[slot];
	u32 pitch = buf->fb->pitches[0];
	u32 size = head->cursor_plane_size;
	size_t row_bytes = (size_t)cursor->width * sizeof(u32);
	struct drm_rect rect = DRM_RECT_INIT(0, 0, size, size);

	for (u32 y = 0; y < cursor->height; y++) {
		macho_drm_store(map, (size_t)y * pitch,
				cursor->pixels + (size_t)y * cursor->width, row_bytes);
		if (pitch > row_bytes)
			macho_drm_clear(map, (size_t)y * pitch + row_bytes, pitch - row_bytes);
	}
	if (cursor->height < size)
		macho_drm_clear(map, (size_t)cursor->height * pitch,
				(size_t)(size - cursor->height) * pitch);
	wmb(); /* Cursor pixels must precede the dirty notification. */
	drm_client_buffer_flush(buf, &rect);
}

static struct drm_rect macho_drm_blend_sw_cursor(struct iosys_map *dst_map, u32 dst_pitch,
						 u32 mode_w, u32 mode_h, const u32 *bg_frame,
						 const struct macho_fb_cursor_image *cursor)
{
	u32 row_buf[64];
	int left, right, top, bottom;

	if (!cursor || !cursor->pixels)
		return (struct drm_rect) {};
	left = max(0, cursor->x);
	right = min_t(int, mode_w, cursor->x + (int)cursor->width);
	top = max(0, cursor->y);
	bottom = min_t(int, mode_h, cursor->y + (int)cursor->height);
	if (right <= left || bottom <= top)
		return (struct drm_rect) {};

	for (int y = top; y < bottom; y++) {
		for (int x0 = left; x0 < right; x0 += ARRAY_SIZE(row_buf)) {
			int span = min_t(int, right - x0, ARRAY_SIZE(row_buf));
			const u32 *bg = bg_frame + (size_t)y * mode_w + x0;
			const u32 *src = cursor->pixels +
					 (size_t)(y - cursor->y) * cursor->width +
					 (x0 - cursor->x);
			size_t dst_off = (size_t)y * dst_pitch + (size_t)x0 * sizeof(u32);

			for (int x = 0; x < span; x++) {
				u32 alpha = src[x] >> 24;
				u32 out = 0;

				for (u32 shift = 0; shift < 24; shift += 8) {
					u32 b = (bg[x] >> shift) & 0xff;
					u32 f = (src[x] >> shift) & 0xff;
					u32 v = min(255U, f + DIV_ROUND_CLOSEST(b * (255 - alpha), 255));

					out |= v << shift;
				}
				row_buf[x] = out | 0xff000000U;
			}
			macho_drm_store(dst_map, dst_off, row_buf,
					(size_t)span * sizeof(u32));
		}
	}
	return DRM_RECT_INIT(left, top, right - left, bottom - top);
}

static int macho_drm_stage_cursor_plane(struct macho_drm_head *head,
					struct drm_atomic_commit *state,
					struct drm_framebuffer *cursor_fb,
					const struct macho_fb_cursor_image *cursor)
{
	struct drm_plane *plane = head->crtc->cursor;
	struct drm_plane_state *pstate;
	int ret;

	if (!plane)
		return -ENODEV;
	pstate = drm_atomic_get_plane_state(state, plane);
	if (IS_ERR(pstate))
		return PTR_ERR(pstate);
	if (!cursor_fb || !cursor || (!cursor->pixels && !cursor->position_only)) {
		drm_atomic_set_fb_for_plane(pstate, NULL);
		return drm_atomic_set_crtc_for_plane(pstate, NULL);
	}

	ret = drm_atomic_set_crtc_for_plane(pstate, head->crtc);
	if (ret)
		return ret;
	drm_atomic_set_fb_for_plane(pstate, cursor_fb);
	pstate->crtc_x = cursor->x;
	pstate->crtc_y = cursor->y;
	pstate->crtc_w = cursor_fb->width;
	pstate->crtc_h = cursor_fb->height;
	pstate->src_x = 0;
	pstate->src_y = 0;
	pstate->src_w = (u32)cursor_fb->width << 16;
	pstate->src_h = (u32)cursor_fb->height << 16;
	pstate->hotspot_x = cursor->hot_x;
	pstate->hotspot_y = cursor->hot_y;
	pstate->rotation = DRM_MODE_ROTATE_0;
	return 0;
}

static int macho_drm_commit_modeset(struct macho_drm_head *head, struct drm_framebuffer *primary_fb)
{
	struct drm_device *dev = head->mdev->client.dev;
	struct drm_modeset_acquire_ctx ctx;
	struct drm_atomic_commit *state;
	struct drm_connector *conn;
	struct drm_connector_list_iter conn_iter;
	bool quiesced = head->has_vblank && READ_ONCE(head->live);
	int idx, ret;

	if (quiesced) {
		scoped_guard(spinlock_irqsave, &head->vblank_lock)
			head->vblank_quiesced = true;
		drm_vblank_work_cancel_sync(&head->vblank_work);
	}

	if (!drm_dev_enter(dev, &idx)) {
		ret = -ENODEV;
		goto out_resume;
	}
	if (!drm_master_internal_acquire(dev)) {
		drm_dev_exit(idx);
		ret = -EBUSY;
		goto out_resume;
	}

	drm_modeset_acquire_init(&ctx, 0);
	state = drm_atomic_commit_alloc(dev);
	if (!state) {
		ret = -ENOMEM;
		goto out_ctx;
	}
	state->acquire_ctx = &ctx;
	state->allow_modeset = true;

retry:
	{
		struct drm_crtc_state *cstate = drm_atomic_get_crtc_state(state, head->crtc);
		struct drm_plane *primary = head->crtc->primary;
		struct drm_plane_state *pstate;
		bool found_conn = false;

		if (IS_ERR(cstate)) {
			ret = PTR_ERR(cstate);
			goto out_state;
		}
		ret = drm_atomic_set_mode_for_crtc(cstate, &head->active_drm_mode);
		if (ret)
			goto out_state;
		cstate->active = true;
		cstate->connectors_changed = true;

		drm_connector_list_iter_begin(dev, &conn_iter);
		drm_for_each_connector_iter(conn, &conn_iter) {
			struct drm_connector_state *conn_state;

			if (conn->base.id == head->connector_id) {
				conn_state = drm_atomic_get_connector_state(state, conn);
				if (IS_ERR(conn_state)) {
					ret = PTR_ERR(conn_state);
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
				if (conn->max_bpc_property && conn_state->max_requested_bpc > 8) {
					conn_state->max_requested_bpc = 8;
					cstate->mode_changed = true;
				}
				conn_state->link_status = DRM_MODE_LINK_STATUS_GOOD;
				ret = drm_atomic_set_crtc_for_connector(conn_state, head->crtc);
				if (ret) {
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
				found_conn = true;
			} else if (conn->state && conn->state->crtc == head->crtc) {
				conn_state = drm_atomic_get_connector_state(state, conn);
				if (IS_ERR(conn_state)) {
					ret = PTR_ERR(conn_state);
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
				ret = drm_atomic_set_crtc_for_connector(conn_state, NULL);
				if (ret) {
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
			}
		}
		drm_connector_list_iter_end(&conn_iter);
		if (!found_conn) {
			ret = -ENODEV;
			goto out_state;
		}

		/*
		 * Disable any unclaimed CRTCs left enabled by firmware GOP or
		 * vacated when reassigning a connector to head->crtc; atomic
		 * check rejects a CRTC that stays enabled without connectors.
		 */
		{
			struct drm_crtc *other_crtc;

			drm_for_each_crtc(other_crtc, dev) {
				struct macho_drm_head *h;
				struct drm_crtc_state *ocstate;
				struct drm_plane *plane;
				bool claimed_crtc = false;

				if (other_crtc == head->crtc)
					continue;
				scoped_guard(mutex, &macho_drm_lock) {
					list_for_each_entry(h, &head->mdev->heads, dev_node) {
						if (h != head && READ_ONCE(h->live) &&
						    h->crtc == other_crtc) {
							claimed_crtc = true;
							break;
						}
					}
				}
				if (claimed_crtc)
					continue;

				ocstate = drm_atomic_get_new_crtc_state(state, other_crtc);
				if (!ocstate &&
				    (!other_crtc->state ||
				     (!other_crtc->state->enable && !other_crtc->state->active)))
					continue;

				ocstate = drm_atomic_get_crtc_state(state, other_crtc);
				if (IS_ERR(ocstate)) {
					ret = PTR_ERR(ocstate);
					goto out_state;
				}
				if (ocstate->connector_mask) {
					drm_connector_list_iter_begin(dev, &conn_iter);
					drm_for_each_connector_iter(conn, &conn_iter) {
						struct drm_connector_state *cs;

						if (!(ocstate->connector_mask &
						      drm_connector_mask(conn)))
							continue;
						cs = drm_atomic_get_connector_state(state, conn);
						if (IS_ERR(cs)) {
							ret = PTR_ERR(cs);
							drm_connector_list_iter_end(&conn_iter);
							goto out_state;
						}
						ret = drm_atomic_set_crtc_for_connector(cs, NULL);
						if (ret) {
							drm_connector_list_iter_end(&conn_iter);
							goto out_state;
						}
					}
					drm_connector_list_iter_end(&conn_iter);
				}
				ret = drm_atomic_set_mode_for_crtc(ocstate, NULL);
				if (ret)
					goto out_state;
				ocstate->active = false;

				drm_for_each_plane(plane, dev) {
					struct drm_plane_state *ps;

					if (!(ocstate->plane_mask & drm_plane_mask(plane)) &&
					    (!plane->state || plane->state->crtc != other_crtc))
						continue;
					ps = drm_atomic_get_plane_state(state, plane);
					if (IS_ERR(ps)) {
						ret = PTR_ERR(ps);
						goto out_state;
					}
					drm_atomic_set_fb_for_plane(ps, NULL);
					ret = drm_atomic_set_crtc_for_plane(ps, NULL);
					if (ret)
						goto out_state;
				}
			}
		}

		pstate = drm_atomic_get_plane_state(state, primary);
		if (IS_ERR(pstate)) {
			ret = PTR_ERR(pstate);
			goto out_state;
		}
		ret = drm_atomic_set_crtc_for_plane(pstate, head->crtc);
		if (ret)
			goto out_state;
		drm_atomic_set_fb_for_plane(pstate, primary_fb);
		pstate->crtc_x = 0;
		pstate->crtc_y = 0;
		pstate->crtc_w = primary_fb->width;
		pstate->crtc_h = primary_fb->height;
		pstate->src_x = 0;
		pstate->src_y = 0;
		pstate->src_w = (u32)primary_fb->width << 16;
		pstate->src_h = (u32)primary_fb->height << 16;
		pstate->rotation = DRM_MODE_ROTATE_0;

		if (head->crtc->cursor) {
			ret = macho_drm_stage_cursor_plane(head, state, NULL, NULL);
			if (ret)
				goto out_state;
		}
		ret = drm_atomic_commit(state);
	}

out_state:
	if (ret == -EDEADLK) {
		drm_atomic_commit_clear(state);
		drm_modeset_backoff(&ctx);
		goto retry;
	}
	drm_atomic_commit_put(state);
out_ctx:
	drm_modeset_drop_locks(&ctx);
	drm_modeset_acquire_fini(&ctx);
	drm_master_internal_release(dev);
	drm_dev_exit(idx);
	if (!ret)
		head->hw_cursor_enabled = false;
out_resume:
	if (quiesced) {
		int rem;

		scoped_guard(spinlock_irqsave, &head->vblank_lock)
			head->vblank_quiesced = false;
		rem = atomic_read(&head->vblank_credits);
		if (rem > 0 && READ_ONCE(head->live))
			macho_drm_arm_vblank(head, rem);
	}
	return ret;
}

static int macho_drm_commit_hw_cursor(struct macho_drm_head *head,
				      struct drm_framebuffer *cursor_fb,
				      const struct macho_fb_cursor_image *cursor)
{
	struct drm_device *dev = head->mdev->client.dev;
	struct drm_plane *plane = head->crtc->cursor;
	struct drm_modeset_acquire_ctx ctx;
	bool visible = cursor_fb && cursor && (cursor->pixels || cursor->position_only);
	int idx, ret;

	lockdep_assert_held(&head->commit_lock);
	if (!plane)
		return -ENODEV;

	/* Order cursor buffer stores before programming the cursor plane. */
	wmb();
	if (!drm_dev_enter(dev, &idx))
		return -ENODEV;
	if (!drm_master_internal_acquire(dev)) {
		drm_dev_exit(idx);
		return -EBUSY;
	}

	drm_modeset_acquire_init(&ctx, 0);
	if (visible && plane->funcs && plane->funcs->update_plane &&
	    plane->funcs->update_plane != drm_atomic_helper_update_plane) {
retry_fast:
		ret = drm_modeset_lock(&head->crtc->mutex, &ctx);
		if (!ret)
			ret = drm_modeset_lock(&plane->mutex, &ctx);
		if (!ret) {
			if (plane->state) {
				plane->state->hotspot_x = cursor->hot_x;
				plane->state->hotspot_y = cursor->hot_y;
			}
			ret = plane->funcs->update_plane(plane, head->crtc, cursor_fb,
							 cursor->x, cursor->y,
							 cursor_fb->width, cursor_fb->height,
							 0, 0,
							 (u32)cursor_fb->width << 16,
							 (u32)cursor_fb->height << 16,
							 &ctx);
		}
		if (ret == -EDEADLK) {
			drm_modeset_backoff(&ctx);
			goto retry_fast;
		}
	} else {
		struct drm_atomic_commit *state = drm_atomic_commit_alloc(dev);

		if (!state) {
			ret = -ENOMEM;
			goto out_ctx;
		}
		state->acquire_ctx = &ctx;
		state->legacy_cursor_update = true;
retry_atomic:
		ret = macho_drm_stage_cursor_plane(head, state,
						   visible ? cursor_fb : NULL, cursor);
		if (!ret)
			ret = drm_atomic_commit(state);
		if (ret == -EDEADLK) {
			drm_atomic_commit_clear(state);
			drm_modeset_backoff(&ctx);
			goto retry_atomic;
		}
		drm_atomic_commit_put(state);
	}

out_ctx:
	drm_modeset_drop_locks(&ctx);
	drm_modeset_acquire_fini(&ctx);
	drm_master_internal_release(dev);
	drm_dev_exit(idx);
	return ret;
}

static int macho_drm_submit_flip_locked(struct macho_drm_head *head,
					struct drm_framebuffer *primary_fb,
					const struct drm_rect *damage_clips,
					u32 num_damage_clips,
					struct macho_drm_flip_fence **out_fence)
{
	struct drm_device *dev = head->mdev->client.dev;
	struct drm_modeset_acquire_ctx ctx;
	struct drm_atomic_commit *state;
	struct drm_property_blob *damage_blob = NULL;
	struct macho_drm_flip_fence *flip_fence = NULL;
	struct drm_pending_vblank_event *vbl_ev = NULL;
	bool attached_event = false;
	bool nonblock;
	int idx, ret;

	lockdep_assert_held(&head->flip_lock);
	lockdep_assert_held(&head->commit_lock);
	*out_fence = NULL;
	if (!primary_fb)
		return -EINVAL;

	/* Order all damage and software cursor stores before the atomic flip. */
	wmb();
	if (!drm_dev_enter(dev, &idx))
		return -ENODEV;
	if (!drm_master_internal_acquire(dev)) {
		drm_dev_exit(idx);
		return -EBUSY;
	}

	if (damage_clips && num_damage_clips &&
	    dev->mode_config.prop_fb_damage_clips) {
		struct drm_mode_rect clips[MACHO_DRM_MAX_CLIPS];
		u32 valid = 0;

		for (u32 i = 0; i < min_t(u32, num_damage_clips, MACHO_DRM_MAX_CLIPS); i++) {
			struct drm_mode_rect clip = {
				.x1 = max(0, damage_clips[i].x1),
				.y1 = max(0, damage_clips[i].y1),
				.x2 = min_t(int, primary_fb->width, damage_clips[i].x2),
				.y2 = min_t(int, primary_fb->height, damage_clips[i].y2),
			};

			if (clip.x2 > clip.x1 && clip.y2 > clip.y1)
				clips[valid++] = clip;
		}
		if (valid) {
			damage_blob = drm_property_create_blob(dev,
							       valid * sizeof(clips[0]), clips);
			if (IS_ERR(damage_blob))
				damage_blob = NULL;
		}
	}

	if (head->has_vblank) {
		flip_fence = macho_drm_flip_fence_alloc();
		vbl_ev = kzalloc_obj(*vbl_ev, GFP_KERNEL);
		if (!flip_fence || !vbl_ev) {
			if (flip_fence)
				dma_fence_put(&flip_fence->base);
			kfree(vbl_ev);
			flip_fence = NULL;
			vbl_ev = NULL;
		} else {
			vbl_ev->event.base.type = DRM_EVENT_FLIP_COMPLETE;
			vbl_ev->event.base.length = sizeof(vbl_ev->event);
			dma_fence_get(&flip_fence->base);
			vbl_ev->base.fence = &flip_fence->base;
		}
	}
	nonblock = flip_fence != NULL;

	drm_modeset_acquire_init(&ctx, 0);
	state = drm_atomic_commit_alloc(dev);
	if (!state) {
		ret = -ENOMEM;
		goto out_ctx;
	}
	state->acquire_ctx = &ctx;

retry:
	attached_event = false;
	{
		struct drm_crtc_state *cstate = drm_atomic_get_crtc_state(state, head->crtc);
		struct drm_plane *primary = head->crtc->primary;
		struct drm_plane_state *pstate;

		if (IS_ERR(cstate)) {
			ret = PTR_ERR(cstate);
			goto out_state;
		}
		pstate = drm_atomic_get_plane_state(state, primary);
		if (IS_ERR(pstate)) {
			ret = PTR_ERR(pstate);
			goto out_state;
		}
		ret = drm_atomic_set_crtc_for_plane(pstate, head->crtc);
		if (ret)
			goto out_state;
		drm_atomic_set_fb_for_plane(pstate, primary_fb);
		pstate->crtc_x = 0;
		pstate->crtc_y = 0;
		pstate->crtc_w = primary_fb->width;
		pstate->crtc_h = primary_fb->height;
		pstate->src_x = 0;
		pstate->src_y = 0;
		pstate->src_w = (u32)primary_fb->width << 16;
		pstate->src_h = (u32)primary_fb->height << 16;
		pstate->rotation = DRM_MODE_ROTATE_0;
		if (damage_blob) {
			drm_property_replace_blob(&pstate->fb_damage_clips, damage_blob);
			pstate->ignore_damage_clips = false;
		}
		if (vbl_ev) {
			cstate->event = vbl_ev;
			attached_event = true;
		}
	}

	ret = nonblock ? drm_atomic_nonblocking_commit(state) : drm_atomic_commit(state);

out_state:
	if (ret == -EDEADLK || (ret == -EBUSY && nonblock)) {
		bool backoff = (ret == -EDEADLK);

		if (!backoff)
			nonblock = false;
		if (attached_event) {
			struct drm_crtc_state *cstate =
				drm_atomic_get_new_crtc_state(state, head->crtc);
			if (cstate && cstate->event == vbl_ev)
				cstate->event = NULL;
			else
				vbl_ev = NULL;
			attached_event = false;
		}
		drm_atomic_commit_clear(state);
		if (backoff)
			drm_modeset_backoff(&ctx);
		goto retry;
	}
	if (ret && attached_event) {
		struct drm_crtc_state *cstate =
			drm_atomic_get_new_crtc_state(state, head->crtc);
		if (cstate && cstate->event == vbl_ev)
			cstate->event = NULL;
		else
			vbl_ev = NULL;
	} else if (attached_event) {
		vbl_ev = NULL;
	}
	drm_atomic_commit_put(state);
out_ctx:
	drm_modeset_drop_locks(&ctx);
	drm_modeset_acquire_fini(&ctx);
	drm_master_internal_release(dev);
	drm_dev_exit(idx);

	if (vbl_ev) {
		if (vbl_ev->base.fence)
			dma_fence_put(vbl_ev->base.fence);
		kfree(vbl_ev);
	}
	if (damage_blob)
		drm_property_blob_put(damage_blob);
	if (ret) {
		if (flip_fence)
			dma_fence_put(&flip_fence->base);
	} else {
		*out_fence = flip_fence;
	}
	return ret;
}

static void macho_drm_wait_flip_vblank(struct macho_drm_head *head,
				       struct macho_drm_flip_fence *flip_fence,
				       u64 *out_raw_ns)
{
	struct drm_device *dev = head->mdev->client.dev;
	ktime_t vbl_kt = 0;
	u64 seq = 0, raw_ns;
	int idx;

	lockdep_assert_held(&head->flip_lock);
	if (flip_fence) {
		dma_fence_wait_timeout(&flip_fence->base, false, msecs_to_jiffies(50));
		if (test_bit(DMA_FENCE_FLAG_TIMESTAMP_BIT, &flip_fence->base.flags))
			vbl_kt = flip_fence->base.timestamp;
		dma_fence_put(&flip_fence->base);
	}
	if (!out_raw_ns)
		return;
	if (head->has_vblank && READ_ONCE(head->live) && drm_dev_enter(dev, &idx)) {
		ktime_t crtc_kt = 0;

		seq = drm_crtc_vblank_count_and_time(head->crtc, &crtc_kt);
		if (!vbl_kt)
			vbl_kt = crtc_kt;
		drm_dev_exit(idx);
	}
	raw_ns = macho_drm_mono_to_raw(vbl_kt, READ_ONCE(head->last_vblank_raw));
	*out_raw_ns = raw_ns;
	if (seq)
		macho_drm_deliver_vblank(head, seq, raw_ns);
}

/* Prepare hardware cursor state under head->commit_lock; returns true if hw cursor handles it. */
static bool macho_drm_prepare_hw_cursor(struct macho_drm_head *head,
					const struct macho_fb_cursor_image *cursor,
					bool *out_update,
					struct drm_framebuffer **out_fb)
{
	u32 plane_size, next_slot;

	*out_update = false;
	*out_fb = NULL;
	if (!head->hw_cursor_capable || !head->crtc->cursor)
		return false;
	if (!cursor)
		return true;

	if (!cursor->pixels && !cursor->position_only) {
		if (head->hw_cursor_enabled) {
			*out_update = true;
			*out_fb = NULL;
		}
		return true;
	}

	if (cursor->position_only) {
		if (head->cursor_last.pixels &&
		    head->cursor_last.width == cursor->width &&
		    head->cursor_last.height == cursor->height &&
		    head->cursor_last.hot_x == cursor->hot_x &&
		    head->cursor_last.hot_y == cursor->hot_y) {
			if (!head->hw_cursor_enabled || !head->cursor_buf[head->cursor_front]) {
				plane_size = macho_drm_pick_cursor_plane_size(
					head->mdev->client.dev, cursor->width, cursor->height);
				if (!plane_size || macho_drm_ensure_cursor_buffers(head, plane_size))
					return false;
				next_slot = 1 - head->cursor_front;
				macho_drm_write_cursor_buffer(head, next_slot, &head->cursor_last);
				head->cursor_front = next_slot;
				*out_update = true;
				*out_fb = head->cursor_buf[head->cursor_front]->fb;
			} else if (cursor->x != head->cursor_last.x ||
				   cursor->y != head->cursor_last.y) {
				*out_update = true;
				*out_fb = head->cursor_buf[head->cursor_front]->fb;
			}
			return true;
		}
		queue_work(system_freezable_wq, &head->cursor_work);
		return true;
	}

	plane_size = macho_drm_pick_cursor_plane_size(head->mdev->client.dev,
						      cursor->width, cursor->height);
	if (!plane_size || macho_drm_ensure_cursor_buffers(head, plane_size))
		return false;

	if (head->hw_cursor_enabled && macho_drm_cursor_matches(&head->cursor_last, cursor))
		return true;

	if (!head->hw_cursor_enabled ||
	    head->cursor_last.hot_x != cursor->hot_x ||
	    head->cursor_last.hot_y != cursor->hot_y ||
	    !macho_drm_cursor_pixels_match(&head->cursor_last, cursor)) {
		next_slot = 1 - head->cursor_front;
		macho_drm_write_cursor_buffer(head, next_slot, cursor);
		head->cursor_front = next_slot;
	}
	*out_update = true;
	*out_fb = head->cursor_buf[head->cursor_front]->fb;
	return true;
}

static void macho_drm_apply_cursor_last(struct macho_drm_head *head,
					struct macho_fb_cursor_image *cursor,
					struct drm_framebuffer *cur_fb)
{
	if (!cursor)
		return;
	if (cursor->position_only) {
		if (cur_fb) {
			head->hw_cursor_enabled = true;
			head->cursor_last.x = cursor->x;
			head->cursor_last.y = cursor->y;
		}
		return;
	}
	head->hw_cursor_enabled = cur_fb != NULL;
	if (cursor->pixels)
		swap(head->cursor_last, *cursor);
	else
		macho_drm_cursor_image_clear(&head->cursor_last);
}

static void macho_drm_recycle_cursor_scratch(struct macho_drm_head *head,
					     struct macho_fb_cursor_image *cursor)
{
	size_t cap;

	lockdep_assert_held(&head->commit_lock);
	if (!cursor->pixels)
		return;
	cap = (size_t)cursor->width * cursor->height * sizeof(u32);
	if (cap > head->cursor_scratch_cap) {
		kvfree(head->cursor_scratch);
		head->cursor_scratch = cursor->pixels;
		head->cursor_scratch_cap = cap;
	} else {
		kvfree(cursor->pixels);
	}
	*cursor = (struct macho_fb_cursor_image) {};
}

static void macho_drm_update_sw_cursor_locked(struct macho_drm_head *head,
					      struct macho_fb_sink *sink,
					      struct macho_fb_cursor_image *cursor,
					      bool reuse_last_pixels,
					      struct macho_drm_flip_fence **out_fence)
{
	struct drm_rect clips[MACHO_DRM_MAX_CLIPS];
	struct drm_rect new_cur_rect = {};
	struct drm_client_buffer *buf = NULL;
	u32 clip_count = 0, back = 0, front = 0, width = 0, height = 0;
	const struct macho_fb_cursor_image *draw_cur = cursor;

	lockdep_assert_held(&head->flip_lock);
	lockdep_assert_held(&head->commit_lock);
	*out_fence = NULL;
	if (!cursor)
		return;
	if (reuse_last_pixels && !head->cursor_last.pixels)
		return;
	if (!reuse_last_pixels && macho_drm_cursor_matches(&head->cursor_last, cursor))
		return;
	if (reuse_last_pixels &&
	    cursor->x == head->cursor_last.x && cursor->y == head->cursor_last.y &&
	    !macho_drm_rect_empty(&head->buf_sw_cursor[head->front_buf]))
		return;

	scoped_guard(mutex, &macho_drm_lock) {
		/* The old sink can retain its background until the asynchronous
		 * rebind. Never redraw it using the new mode's dimensions.
		 */
		if (!head->live || !sink || head->sink != sink || !sink->present ||
		    sink->mode.mode_generation != head->mode_generation || !sink->frame)
			return;
		width = head->modes[head->current_mode_id - 1].width;
		height = head->modes[head->current_mode_id - 1].height;
		front = head->front_buf;
		back = 1 - front;
		buf = head->scanout[back];
		if (!buf)
			return;

		if (head->buf_epoch[back] == head->frame_epoch && head->frame_epoch >= 1) {
			macho_drm_add_clip(clips, &clip_count, &head->buf_sw_cursor[back],
					   width, height);
		} else if (head->buf_epoch[back] == head->frame_epoch - 1 &&
			   head->frame_epoch >= 2) {
			for (u32 i = 0; i < head->prev_clip_count; i++)
				macho_drm_add_clip(clips, &clip_count, &head->prev_clips[i],
						   width, height);
			macho_drm_add_clip(clips, &clip_count, &head->buf_sw_cursor[back],
					   width, height);
		} else {
			struct drm_rect full = DRM_RECT_INIT(0, 0, width, height);

			macho_drm_add_clip(clips, &clip_count, &full, width, height);
		}

		macho_drm_copy_clips_to_map(&head->scanout_map[back], buf->fb->pitches[0],
					    sink->frame, width, clips, clip_count);

		if (reuse_last_pixels) {
			struct macho_fb_cursor_image moved = head->cursor_last;

			moved.x = cursor->x;
			moved.y = cursor->y;
			new_cur_rect = macho_drm_blend_sw_cursor(&head->scanout_map[back],
								 buf->fb->pitches[0],
								 width, height, sink->frame,
								 &moved);
		} else if (draw_cur && draw_cur->pixels) {
			new_cur_rect = macho_drm_blend_sw_cursor(&head->scanout_map[back],
								 buf->fb->pitches[0],
								 width, height, sink->frame,
								 draw_cur);
		}

		macho_drm_add_clip(clips, &clip_count, &head->buf_sw_cursor[front],
				   width, height);
		macho_drm_add_clip(clips, &clip_count, &new_cur_rect, width, height);
	}

	if (!macho_drm_submit_flip_locked(head, buf->fb, clips, clip_count, out_fence)) {
		head->front_buf = back;
		head->buf_epoch[back] = head->frame_epoch;
		head->buf_sw_cursor[back] = new_cur_rect;
		if (head->hw_cursor_enabled && !macho_drm_commit_hw_cursor(head, NULL, NULL))
			head->hw_cursor_enabled = false;
		if (reuse_last_pixels) {
			head->cursor_last.x = cursor->x;
			head->cursor_last.y = cursor->y;
		} else if (cursor->pixels) {
			swap(head->cursor_last, *cursor);
		} else {
			macho_drm_cursor_image_clear(&head->cursor_last);
		}
	} else {
		head->buf_epoch[back] = 0;
	}
}

/*
 * Snapshot IOFramebuffer cursor shmem under head->commit_lock. Sets *same_pixels
 * when (width, height, hot_x, hot_y, visible) and pixel contents match cursor_last,
 * avoiding allocation and pixel copies on pure cursor movement.
 */
static bool macho_drm_snapshot_cursor_shmem(struct macho_drm_head *head,
					    struct macho_fb_cursor_image *image,
					    bool *same_pixels)
{
	/* Matches struct macho_io_fb_cursor_header (240 bytes) in fs/macho_iokit.c. */
	struct {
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
	} hdr;
	struct macho_fb_cursor_layout layout;
	struct file *file __free(fput) = NULL;
	struct folio *folio0 = NULL;
	size_t offset = 0, size, pos;
	bool match_last = false;
	u32 slot, limit;
	u32 *out = NULL;
	int w, h;

	static_assert(sizeof(hdr) == 240);
	lockdep_assert_held(&head->commit_lock);
	*image = (struct macho_fb_cursor_image) {};
	*same_pixels = false;

	scoped_guard(mutex, &macho_drm_lock) {
		if (head->cursor_file) {
			file = get_file(head->cursor_file);
			layout = head->cursor_layout;
		}
	}
	if (!file)
		return true;
	if (!shmem_file(file)) {
		loff_t off = 0;

		if (kernel_read(file, &hdr, sizeof(hdr), &off) != sizeof(hdr) || hdr.semaphore)
			return false;
	} else {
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
	}
	if (hdr.show || hdr.obscured || hdr.shielded)
		return true;
	if (hdr.version != layout.version || hdr.frame < 0 || hdr.frame >= layout.frames)
		return false;

	slot = layout.version == 3 ? !!hdr.frame : hdr.frame;
	limit = hdr.frame ? layout.wait_width : layout.first_width;
	w = hdr.cursor_size[slot].width;
	h = hdr.cursor_size[slot].height;
	if (w <= 0 || w > limit || h <= 0 || h > limit)
		return false;

	offset = sizeof(hdr);
	if (hdr.frame)
		offset += ((size_t)layout.first_width * layout.first_width +
			   (size_t)(hdr.frame - 1) * layout.wait_width * layout.wait_width) *
			  sizeof(u32);
	size = (size_t)w * h * sizeof(u32);
	if (offset + size > (size_t)i_size_read(file_inode(file)))
		return false;

	*image = (struct macho_fb_cursor_image) {
		.x = hdr.location[0] - hdr.screen_bounds[0] - hdr.hot_spot[slot][0],
		.y = hdr.location[1] - hdr.screen_bounds[2] - hdr.hot_spot[slot][1],
		.hot_x = hdr.hot_spot[slot][0],
		.hot_y = hdr.hot_spot[slot][1],
		.width = w,
		.height = h,
	};

	if (shmem_file(file) && head->cursor_last.pixels &&
	    head->cursor_last.width == (u32)w && head->cursor_last.height == (u32)h &&
	    head->cursor_last.hot_x == image->hot_x && head->cursor_last.hot_y == image->hot_y) {
		match_last = true;
		for (pos = 0; pos < size && match_last;) {
			size_t file_off = offset + pos;
			size_t chunk = min(size - pos, PAGE_SIZE - offset_in_page(file_off));
			const u8 *last = (const u8 *)head->cursor_last.pixels + pos;
			struct folio *folio = NULL;

			if (shmem_get_folio(file_inode(file), file_off >> PAGE_SHIFT, 0,
					    &folio, SGP_READ))
				return false;
			if (!folio) {
				if (memchr_inv(last, 0, chunk))
					match_last = false;
			} else {
				const void *src;

				folio_unlock(folio);
				src = kmap_local_folio(folio, offset_in_folio(folio, file_off));
				if (memcmp(last, src, chunk))
					match_last = false;
				kunmap_local(src);
				folio_put(folio);
			}
			pos += chunk;
		}
		if (match_last) {
			*same_pixels = true;
			return true;
		}
	}

	if (head->cursor_scratch && head->cursor_scratch_cap >= size) {
		out = head->cursor_scratch;
		head->cursor_scratch = NULL;
		head->cursor_scratch_cap = 0;
	} else {
		kvfree(head->cursor_scratch);
		head->cursor_scratch = NULL;
		head->cursor_scratch_cap = 0;
		out = kvmalloc(size, GFP_KERNEL);
		if (!out)
			return false;
	}

	if (!shmem_file(file)) {
		loff_t off = offset;

		if (kernel_read(file, out, size, &off) != size) {
			kvfree(out);
			return false;
		}
	} else {
		for (pos = 0; pos < size;) {
			size_t file_off = offset + pos;
			size_t chunk = min(size - pos, PAGE_SIZE - offset_in_page(file_off));
			u8 *dst = (u8 *)out + pos;
			struct folio *folio = NULL;

			if (shmem_get_folio(file_inode(file), file_off >> PAGE_SHIFT, 0,
					    &folio, SGP_READ)) {
				kvfree(out);
				return false;
			}
			if (!folio) {
				memset(dst, 0, chunk);
			} else {
				const void *src;

				folio_unlock(folio);
				src = kmap_local_folio(folio, offset_in_folio(folio, file_off));
				memcpy(dst, src, chunk);
				kunmap_local(src);
				folio_put(folio);
			}
			pos += chunk;
		}
	}
	image->pixels = out;
	return true;
}

static void macho_drm_cursor_work_fn(struct work_struct *work)
{
	struct macho_drm_head *head = container_of(work, struct macho_drm_head, cursor_work);
	struct macho_fb_cursor_image cursor = {};
	struct macho_fb_sink *sink = NULL;
	bool same_pixels = false, need_sw = false;

	if (!READ_ONCE(head->live))
		return;

	scoped_guard(mutex, &head->commit_lock) {
		struct drm_framebuffer *cur_fb = NULL;
		bool cur_update = false;

		if (!READ_ONCE(head->live) ||
		    !macho_drm_snapshot_cursor_shmem(head, &cursor, &same_pixels))
			return;

		if (same_pixels) {
			if (head->hw_cursor_capable && head->crtc->cursor &&
			    head->hw_cursor_enabled && head->cursor_buf[head->cursor_front]) {
				if (cursor.x != head->cursor_last.x ||
				    cursor.y != head->cursor_last.y) {
					cursor.position_only = true;
					if (!macho_drm_commit_hw_cursor(
						    head, head->cursor_buf[head->cursor_front]->fb,
						    &cursor)) {
						head->cursor_last.x = cursor.x;
						head->cursor_last.y = cursor.y;
					}
				}
				return;
			}
			need_sw = true;
		} else if (macho_drm_prepare_hw_cursor(head, &cursor, &cur_update, &cur_fb)) {
			if (cur_update && !macho_drm_commit_hw_cursor(head, cur_fb, &cursor))
				macho_drm_apply_cursor_last(head, &cursor, cur_fb);
			macho_drm_recycle_cursor_scratch(head, &cursor);
			return;
		} else {
			need_sw = true;
		}
	}

	if (need_sw) {
		scoped_guard(mutex, &head->flip_lock) {
			struct macho_drm_flip_fence *flip_fence = NULL;

			scoped_guard(mutex, &head->commit_lock) {
				scoped_guard(mutex, &macho_drm_lock)
					sink = (head->sink && head->sink->present) ?
					       head->sink : NULL;
				if (sink)
					macho_drm_update_sw_cursor_locked(head, sink, &cursor,
									  same_pixels, &flip_fence);
				macho_drm_recycle_cursor_scratch(head, &cursor);
			}
			macho_drm_wait_flip_vblank(head, flip_fence, NULL);
		}
	}
	kvfree(cursor.pixels);
}

/* Framebuffer flips must quiesce before device PM can reset the GPU. */
static void macho_drm_aperture_work_fn(struct work_struct *work)
{
	struct macho_fb_sink *sink = container_of(to_delayed_work(work),
						   struct macho_fb_sink, aperture_work);
	struct macho_drm_head *head = sink->head;
	struct macho_drm_staging *staging = NULL;
	u32 width, height, row_bytes;
	size_t visible;
	loff_t offset = 0;

	scoped_guard(mutex, &head->flip_lock) {
		struct macho_drm_flip_fence *flip_fence = NULL;

		scoped_guard(mutex, &head->commit_lock) {
			/* A modeset replaces the scanout mappings under these locks.
			 * Sample its dimensions only after taking the same locks.
			 */
			scoped_guard(mutex, &macho_drm_lock) {
				if (!head->live || head->sink != sink ||
				    READ_ONCE(sink->scanout_active) || !sink->staging)
					return;
				staging = sink->staging;
				refcount_inc(&staging->refs);
				width = head->modes[head->current_mode_id - 1].width;
				height = head->modes[head->current_mode_id - 1].height;
				row_bytes = head->modes[head->current_mode_id - 1].row_bytes;
			}
			visible = (size_t)row_bytes * height;
			if (visible > staging->alloc_size)
				goto out_wait;
			if (!staging->sample)
				staging->sample = kvmalloc(staging->alloc_size, GFP_KERNEL);
			if (!staging->sample)
				goto out_wait;
			if (kernel_read(staging->file, staging->sample, visible, &offset) == visible) {
				u32 back = 1 - head->front_buf;
				struct drm_client_buffer *buf = head->scanout[back];
				struct drm_rect damage = DRM_RECT_INIT(0, 0, width, height);

				if (buf && !READ_ONCE(sink->scanout_active)) {
					for (u32 y = 0; y < height; y++) {
						macho_drm_store(&head->scanout_map[back],
								(size_t)y * buf->fb->pitches[0],
								staging->sample + (size_t)y * row_bytes,
								width * 4);
					}
					if (!macho_drm_submit_flip_locked(head, buf->fb, &damage, 1,
									  &flip_fence)) {
						head->front_buf = back;
						head->buf_epoch[back] = 0;
						head->buf_sw_cursor[back] = (struct drm_rect) {};
					}
				}
			}
out_wait:
			;
		}
		macho_drm_wait_flip_vblank(head, flip_fence, NULL);
	}

	macho_drm_staging_put(staging);
	scoped_guard(mutex, &macho_drm_lock) {
		if (head->live && head->sink == sink && !READ_ONCE(sink->scanout_active) &&
		    sink->staging) {
			u64 period = head->modes[head->current_mode_id - 1].refresh_period_ns;

			queue_delayed_work(system_freezable_wq, &sink->aperture_work,
					   nsecs_to_jiffies(period) ?: 1);
		}
	}
}

/* The client picks the first mode. Keep the published list stable when a
 * connector also advertises variants with the same size and rounded rate.
 * Called with mode_config.mutex held. No allocations on an unchanged probe.
 */
static u32 macho_drm_collect_modes(struct drm_connector *connector,
				   const struct drm_display_mode *initial,
				   const struct drm_display_mode **modes)
{
	struct drm_display_mode *m;
	u32 count = 1;

	modes[0] = initial;
	list_for_each_entry(m, &connector->modes, head) {
		u32 hz, i;

		if (count >= MACHO_FB_MAX_MODES)
			break;
		if (m->status != MODE_OK || m->hdisplay < 640 || m->vdisplay < 480 ||
		    (m->flags & DRM_MODE_FLAG_INTERLACE))
			continue;
		hz = DIV_ROUND_CLOSEST(macho_drm_mode_refresh_mhz(m), 1000);
		for (i = 0; i < count; i++) {
			if (modes[i]->hdisplay == m->hdisplay &&
			    modes[i]->vdisplay == m->vdisplay &&
			    DIV_ROUND_CLOSEST(macho_drm_mode_refresh_mhz(modes[i]), 1000) == hz)
				break;
		}
		if (i == count)
			modes[count++] = m;
	}
	return count;
}

static bool macho_drm_modes_match(const struct macho_drm_head *head,
				    struct drm_connector *connector,
				    const struct drm_display_mode *initial)
{
	const struct drm_display_mode *modes[MACHO_FB_MAX_MODES];
	const struct drm_property_blob *edid = connector->edid_blob_ptr;
	bool present = edid && edid->data && edid->length >= 128;
	u32 count;

	if (present != head->has_connector_edid ||
	    (present && (head->edid_len != edid->length ||
			 memcmp(head->edid, edid->data, head->edid_len))))
		return false;
	count = macho_drm_collect_modes(connector, initial, modes);
	if (count != head->mode_count)
		return false;
	for (u32 i = 0; i < count; i++)
		if (!drm_mode_equal(modes[i], &head->drm_modes[i]) ||
		    ((modes[i]->type ^ head->drm_modes[i].type) & DRM_MODE_TYPE_PREFERRED))
			return false;
	return true;
}

static void macho_drm_populate_modes(struct macho_drm_head *head,
				     struct drm_connector *connector,
				     const struct drm_display_mode *initial)
{
	const struct drm_display_mode *modes[MACHO_FB_MAX_MODES];
	u64 max_bytes = 0;

	drm_mode_copy(&head->active_drm_mode, initial);
	head->mode_count = macho_drm_collect_modes(connector, initial, modes);
	for (u32 i = 0; i < head->mode_count; i++) {
		const struct drm_display_mode *m = modes[i];
		u32 mhz = macho_drm_mode_refresh_mhz(m);

		drm_mode_copy(&head->drm_modes[i], m);
		head->modes[i] = (struct macho_fb_mode_entry) {
			.mode_id = i + 1,
			.width = m->hdisplay,
			.height = m->vdisplay,
			.row_bytes = ALIGN(m->hdisplay * 4U, 64U),
			.refresh_mhz = mhz,
			.refresh_period_ns = macho_drm_period_from_mhz(mhz),
			.flags = (!i || (m->type & DRM_MODE_TYPE_PREFERRED)) ? 0x7 : 0x3,
		};
		max_bytes = max(max_bytes, (u64)head->modes[i].row_bytes * m->vdisplay);
	}
	head->current_mode_id = 1;
	head->max_visible_bytes = max(max_bytes, (u64)4096 * 2160 * 4);

	kfree(head->edid);
	head->edid = NULL;
	head->edid_len = 0;
	if (connector->edid_blob_ptr && connector->edid_blob_ptr->data &&
	    connector->edid_blob_ptr->length >= 128) {
		head->edid = kmemdup(connector->edid_blob_ptr->data,
				     connector->edid_blob_ptr->length, GFP_KERNEL);
		if (head->edid) {
			head->has_connector_edid = true;
			head->edid_len = connector->edid_blob_ptr->length;
		}
	}
	if (!head->edid && head->mode_count) {
		u8 *edid = kzalloc(128, GFP_KERNEL);

		if (edid) {
			const struct drm_display_mode *dm = &head->drm_modes[0];
			u16 ha = dm->hdisplay, hb = max_t(int, dm->htotal - dm->hdisplay, 160);
			u16 va = dm->vdisplay, vb = max_t(int, dm->vtotal - dm->vdisplay, 24);
			u16 pclk = max_t(u32, (dm->clock ?: 65000) / 10, 1000);
			u16 prod = 0x4d00U + (connector->base.id & 0xffU);
			u32 serial = connector->base.id;
			u8 sum = 0;

			memset(edid + 1, 0xff, 6);
			edid[8] = 0x31; /* 'LNX' compressed PnP ID */
			edid[9] = 0xd8;
			edid[10] = prod & 0xff;
			edid[11] = prod >> 8;
			memcpy(edid + 12, &serial, sizeof(serial));
			edid[16] = 1;
			edid[17] = 36;
			edid[18] = 1;
			edid[19] = 3;
			edid[20] = 0x80;
			edid[21] = 34;
			edid[22] = 26;
			edid[23] = 120;
			edid[24] = 0x0a;
			edid[54] = pclk & 0xff;
			edid[55] = pclk >> 8;
			edid[56] = ha & 0xff;
			edid[57] = hb & 0xff;
			edid[58] = ((ha >> 8) << 4) | ((hb >> 8) & 0x0f);
			edid[59] = va & 0xff;
			edid[60] = vb & 0xff;
			edid[61] = ((va >> 8) << 4) | ((vb >> 8) & 0x0f);
			edid[62] = 24;
			edid[63] = 32;
			edid[64] = (3 << 4) | 6;
			edid[66] = 0x54;
			edid[67] = 0x02;
			edid[68] = 0x10;
			edid[71] = 0x1e;
			edid[75] = 0xfc;
			memcpy(edid + 77, "Linux KMS\n   ", 13);
			for (int i = 0; i < 127; i++)
				sum += edid[i];
			edid[127] = (u8)(256U - sum);
			head->edid = edid;
			head->edid_len = 128;
		}
	}
}

static void macho_drm_stop_head_workers(struct macho_drm_head *head)
{
	WRITE_ONCE(head->live, false);
	atomic_set(&head->vblank_credits, 0);
	if (head->has_vblank)
		drm_vblank_work_cancel_sync(&head->vblank_work);
	hrtimer_cancel(&head->fallback_timer);
	cancel_work_sync(&head->fallback_vblank_work);
	cancel_work_sync(&head->cursor_work);
}

static void macho_drm_disable_vacated_crtc(struct macho_drm_head *head)
{
	struct drm_device *dev = head->mdev->client.dev;
	struct drm_modeset_acquire_ctx ctx;
	struct drm_atomic_commit *state;
	struct drm_connector_list_iter conn_iter;
	struct drm_connector *conn;
	struct macho_drm_head *h;
	bool shared_crtc = false;
	int idx, ret;

	scoped_guard(mutex, &macho_drm_lock) {
		list_for_each_entry(h, &head->mdev->heads, dev_node) {
			if (h != head && READ_ONCE(h->live) && h->crtc == head->crtc) {
				shared_crtc = true;
				break;
			}
		}
	}
	/* The switcheroo driver already suspended the scanout engine. */
	if (shared_crtc || READ_ONCE(dev->switch_power_state) != DRM_SWITCH_POWER_ON)
		return;
	if (!drm_dev_enter(dev, &idx))
		return;
	if (!drm_master_internal_acquire(dev)) {
		drm_dev_exit(idx);
		return;
	}
	drm_modeset_acquire_init(&ctx, 0);
	state = drm_atomic_commit_alloc(dev);
	if (!state)
		goto out_ctx;
	state->acquire_ctx = &ctx;
	state->allow_modeset = true;

retry:
	{
		struct drm_crtc_state *cstate = drm_atomic_get_crtc_state(state, head->crtc);
		struct drm_plane *plane;

		if (IS_ERR(cstate)) {
			ret = PTR_ERR(cstate);
			goto out_state;
		}
		if (cstate->connector_mask) {
			drm_connector_list_iter_begin(dev, &conn_iter);
			drm_for_each_connector_iter(conn, &conn_iter) {
				struct drm_connector_state *cs;

				if (!(cstate->connector_mask & drm_connector_mask(conn)))
					continue;
				cs = drm_atomic_get_connector_state(state, conn);
				if (IS_ERR(cs)) {
					ret = PTR_ERR(cs);
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
				ret = drm_atomic_set_crtc_for_connector(cs, NULL);
				if (ret) {
					drm_connector_list_iter_end(&conn_iter);
					goto out_state;
				}
			}
			drm_connector_list_iter_end(&conn_iter);
		}
		ret = drm_atomic_set_mode_for_crtc(cstate, NULL);
		if (ret)
			goto out_state;
		cstate->active = false;
		drm_for_each_plane(plane, dev) {
			struct drm_plane_state *ps;

			if (!(cstate->plane_mask & drm_plane_mask(plane)) &&
			    (!plane->state || plane->state->crtc != head->crtc))
				continue;
			ps = drm_atomic_get_plane_state(state, plane);
			if (IS_ERR(ps)) {
				ret = PTR_ERR(ps);
				goto out_state;
			}
			drm_atomic_set_fb_for_plane(ps, NULL);
			ret = drm_atomic_set_crtc_for_plane(ps, NULL);
			if (ret)
				goto out_state;
		}
		ret = drm_atomic_commit(state);
	}
out_state:
	if (ret == -EDEADLK) {
		drm_atomic_commit_clear(state);
		drm_modeset_backoff(&ctx);
		goto retry;
	}
	drm_atomic_commit_put(state);
out_ctx:
	drm_modeset_drop_locks(&ctx);
	drm_modeset_acquire_fini(&ctx);
	drm_master_internal_release(dev);
	drm_dev_exit(idx);
}

static void macho_drm_detach_head(struct macho_drm_head *head)
{
	struct macho_fb_sink *detached_sink = NULL;

	macho_drm_stop_head_workers(head);
	scoped_guard(mutex, &macho_drm_lock) {
		if (!list_empty(&head->global_node))
			list_del_init(&head->global_node);
		list_del_init(&head->dev_node);
		head->claimed = false;
		if (head->sink && !head->sink->present) {
			detached_sink = head->sink;
			head->sink = NULL;
		}
		macho_drm_topology_gen++;
	}
	if (detached_sink) {
		cancel_delayed_work_sync(&detached_sink->aperture_work);
		macho_drm_sink_put(detached_sink);
	}
	scoped_guard(mutex, &head->flip_lock) {
		scoped_guard(mutex, &head->commit_lock) {
			macho_drm_disable_vacated_crtc(head);
			macho_drm_free_cursor_buffers(head);
			macho_drm_free_scanout_buffers(head);
		}
	}
	macho_drm_head_put(head);
}

static void macho_drm_reindex_locked(void)
{
	struct macho_drm_head *h, *primary = NULL;
	struct pci_dev *boot = vga_default_device();
	int rank = -1;
	u32 idx = 0;

	/* Async probes and hot removal must not make the first card that
	 * registered permanently primary. Break ties in current head order. */
	list_for_each_entry(h, &macho_drm_heads, global_node) {
		struct device *parent = h->mdev->client.dev->dev;
		int score = h->internal_panel ? 3 :
			    boot && parent == &boot->dev ? 2 : h->external_display ? 1 : 0;

		if (score > rank) {
			primary = h;
			rank = score;
		}
	}
	if (primary)
		list_move(&primary->global_node, &macho_drm_heads);
	list_for_each_entry(h, &macho_drm_heads, global_node)
		h->global_index = idx++;
}

static bool macho_drm_is_internal_panel(const struct drm_connector *conn)
{
	switch (conn->connector_type) {
	case DRM_MODE_CONNECTOR_eDP:
	case DRM_MODE_CONNECTOR_LVDS:
	case DRM_MODE_CONNECTOR_DSI:
		return true;
	default:
		return false;
	}
}

static bool macho_drm_external_locked(const struct macho_drm_device *exclude)
{
	struct macho_drm_head *head;

	lockdep_assert_held(&macho_drm_lock);
	list_for_each_entry(head, &macho_drm_heads, global_node)
		if (head->external_display && head->mdev != exclude)
			return true;
	return false;
}

bool macho_fb_external_display_active(void)
{
	guard(mutex)(&macho_drm_lock);
	return macho_drm_external_locked(NULL);
}

/* A panel and the external connectors may be driven by different GPUs. */
static void macho_drm_recheck_panels(struct macho_drm_device *changed)
{
	struct macho_drm_device *mdev;

	guard(mutex)(&macho_drm_lock);
	list_for_each_entry(mdev, &macho_drm_devices, node)
		if (mdev != changed && READ_ONCE(mdev->has_internal_panel) &&
		    !READ_ONCE(mdev->unregistered))
			queue_work(system_freezable_wq, &mdev->reconcile_work);
}

static int macho_drm_reconcile_device(struct macho_drm_device *mdev, bool force_modeset)
{
	struct drm_device *dev = mdev->client.dev;
	struct drm_mode_set *mode_set;
	struct macho_drm_head *head, *tmp;
	bool has_external = false;
	bool suppress_internal = false;
	bool changed = false;
	int lid_state, panel_route = -ENODEV;
	bool powered_off;
	int ret;

	guard(mutex)(&mdev->probe_lock);
	if (READ_ONCE(mdev->unregistered))
		return 0;

	if (dev_is_pci(dev->dev))
		panel_route = vga_switcheroo_panel_route(to_pci_dev(dev->dev));
	powered_off = READ_ONCE(dev->switch_power_state) == DRM_SWITCH_POWER_OFF ||
		      (panel_route == 0 &&
		       READ_ONCE(dev->switch_power_state) == DRM_SWITCH_POWER_DYNAMIC_OFF);
	if (READ_ONCE(dev->switch_power_state) == DRM_SWITCH_POWER_CHANGING)
		return 0;
	/* probe_lock also serializes head insertion and unregistration. */
	list_for_each_entry(head, &mdev->heads, dev_node)
		head->probed = false;
	if (powered_off)
		goto prune;

	ret = drm_client_modeset_probe(&mdev->client, 0, 0);
	if (ret) {
		drm_warn(dev, "macho-drm: modeset probe failed (%d)\n", ret);
		return 0;
	}

	lid_state = acpi_lid_open();
	mdev->last_lid_state = lid_state;

	mutex_lock(&mdev->client.modeset_mutex);
	drm_client_for_each_modeset(mode_set, &mdev->client) {
		if (!mode_set->mode || !mode_set->num_connectors || !mode_set->connectors[0] ||
		    !mode_set->crtc)
			continue;
		if (macho_drm_is_internal_panel(mode_set->connectors[0]))
			WRITE_ONCE(mdev->has_internal_panel, true);
		else
			has_external = true;
	}
	if (lid_state == 0 || READ_ONCE(macho_drm_prefer_external)) {
		guard(mutex)(&macho_drm_lock);
		suppress_internal = has_external || macho_drm_external_locked(mdev);
	}
	if (panel_route == 0 || panel_route == -ENODATA)
		suppress_internal = true;

	drm_client_for_each_modeset(mode_set, &mdev->client) {
		struct drm_connector *conn;

		if (!mode_set->mode || !mode_set->num_connectors || !mode_set->connectors[0] ||
		    !mode_set->crtc)
			continue;
		conn = mode_set->connectors[0];
		if (suppress_internal && macho_drm_is_internal_panel(conn))
			continue;
		/* Moving the connector to another CRTC invalidates the vblank
		 * work and scanout bindings even when its object ID is stable.
		 */
		list_for_each_entry(head, &mdev->heads, dev_node) {
			if (head->connector_id != conn->base.id || head->crtc != mode_set->crtc)
				continue;
			scoped_guard(mutex, &dev->mode_config.mutex)
				head->probed = macho_drm_modes_match(head, conn, mode_set->mode);
			break;
		}
	}
	mutex_unlock(&mdev->client.modeset_mutex);

prune:
	/*
	 * Prune disconnected or newly suppressed heads (e.g. eDP-1 when external
	 * HDMI hotplugs with lid open under prefer_external=1) BEFORE binding
	 * new heads so vacated CRTCs are freed cleanly without transient dual-head
	 * or pipe contention.
	 */
	for (;;) {
		struct macho_drm_head *victim = NULL;

		scoped_guard(mutex, &macho_drm_lock) {
			list_for_each_entry_safe(head, tmp, &mdev->heads, dev_node) {
				if (!head->probed) {
					victim = head;
					break;
				}
			}
		}
		if (!victim)
			break;
		macho_drm_detach_head(victim);
		scoped_guard(mutex, &macho_drm_lock)
			macho_drm_reindex_locked();
		changed = true;
	}

	if (powered_off)
		goto done;
	mutex_lock(&mdev->client.modeset_mutex);
	drm_client_for_each_modeset(mode_set, &mdev->client) {
		struct drm_connector *conn;
		struct macho_drm_head *existing = NULL;

		if (!mode_set->mode || !mode_set->num_connectors || !mode_set->connectors[0] ||
		    !mode_set->crtc)
			continue;
		conn = mode_set->connectors[0];
		if (suppress_internal && macho_drm_is_internal_panel(conn))
			continue;

		scoped_guard(mutex, &macho_drm_lock) {
			list_for_each_entry(head, &mdev->heads, dev_node) {
				if (head->connector_id == conn->base.id) {
					existing = head;
					break;
				}
			}
		}

		if (existing) {
			bool bad_link = conn->state &&
				conn->state->link_status == DRM_MODE_LINK_STATUS_BAD;

			if ((force_modeset || bad_link) &&
			    existing->scanout[existing->front_buf]) {
				scoped_guard(mutex, &existing->flip_lock) {
					scoped_guard(mutex, &existing->commit_lock) {
						struct drm_framebuffer *fb =
							(existing->crtc->primary &&
							 existing->crtc->primary->state &&
							 existing->crtc->primary->state->fb) ?
							existing->crtc->primary->state->fb :
							existing->scanout[existing->front_buf]->fb;

						if (bad_link) {
							struct drm_display_mode *m;
							u32 want_w = existing->modes[existing->current_mode_id - 1].width;
							u32 want_h = existing->modes[existing->current_mode_id - 1].height;

							mutex_lock(&dev->mode_config.mutex);
							list_for_each_entry(m, &conn->modes, head) {
								if (m->status == MODE_OK &&
								    m->hdisplay == want_w &&
								    m->vdisplay == want_h &&
								    !(m->flags & DRM_MODE_FLAG_INTERLACE)) {
									drm_mode_copy(&existing->active_drm_mode, m);
									break;
								}
							}
							mutex_unlock(&dev->mode_config.mutex);
						}
						if (macho_drm_commit_modeset(existing, fb) && mode_set->mode &&
						    mode_set->mode->hdisplay == existing->modes[existing->current_mode_id - 1].width &&
						    mode_set->mode->vdisplay == existing->modes[existing->current_mode_id - 1].height) {
							drm_mode_copy(&existing->active_drm_mode, mode_set->mode);
							macho_drm_commit_modeset(existing, fb);
						}
					}
				}
			}
			continue;
		}

		head = kzalloc_obj(*head, GFP_KERNEL);
		if (!head)
			continue;
		refcount_set(&head->refs, 1);
		INIT_LIST_HEAD(&head->global_node);
		INIT_LIST_HEAD(&head->dev_node);
		mutex_init(&head->flip_lock);
		mutex_init(&head->commit_lock);
		spin_lock_init(&head->vblank_lock);
		INIT_WORK(&head->cursor_work, macho_drm_cursor_work_fn);
		INIT_WORK(&head->fallback_vblank_work, macho_drm_fallback_vblank_fn);
		hrtimer_setup(&head->fallback_timer, macho_drm_fallback_timer_fn,
			      CLOCK_MONOTONIC, HRTIMER_MODE_REL);

		head->mdev = mdev;
		head->crtc = mode_set->crtc;
		head->connector_id = conn->base.id;
		head->internal_panel = macho_drm_is_internal_panel(conn);
		head->external_display = !head->internal_panel &&
					 conn->connector_type != DRM_MODE_CONNECTOR_Unknown;
		head->gpu_cookie = mdev->gpu_cookie;
		head->pci_vendor = mdev->pci_vendor;
		head->pci_device = mdev->pci_device;
		head->mode_generation = 1;
		head->has_vblank = drm_dev_has_vblank(dev);
		head->hw_cursor_capable = head->crtc->cursor != NULL;
		if (head->has_vblank)
			drm_vblank_work_init(&head->vblank_work, head->crtc,
					     macho_drm_vblank_work_fn);

		mutex_lock(&dev->mode_config.mutex);
		macho_drm_populate_modes(head, conn, mode_set->mode);
		mutex_unlock(&dev->mode_config.mutex);

		if (macho_drm_alloc_scanout_pair(mdev, head->modes[0].width,
						 head->modes[0].height,
						 head->scanout, head->scanout_map)) {
			macho_drm_head_put(head);
			continue;
		}
		head->scanout_mapped[0] = true;
		head->scanout_mapped[1] = true;
		head->modes[0].row_bytes = head->scanout[0]->fb->pitches[0];

		if (macho_drm_commit_modeset(head, head->scanout[0]->fb)) {
			macho_drm_free_scanout_buffers(head);
			macho_drm_head_put(head);
			continue;
		}

		WRITE_ONCE(head->live, true);
		scoped_guard(mutex, &macho_drm_lock) {
			head->cookie = MACHO_DRM_COOKIE_BASE + (++macho_drm_next_cookie);
			list_add_tail(&head->dev_node, &mdev->heads);
			list_add_tail(&head->global_node, &macho_drm_heads);
			macho_drm_reindex_locked();
			macho_drm_topology_gen++;
		}
		changed = true;
		drm_info(dev, "macho-drm: bound connector %s (%ux%u@%u.%03uHz, vblank=%s, cursor=%s)\n",
			 conn->name, head->modes[0].width, head->modes[0].height,
			 head->modes[0].refresh_mhz / 1000, head->modes[0].refresh_mhz % 1000,
			 head->has_vblank ? "hw" : "timer",
			 head->hw_cursor_capable ? "plane" : "sw");
	}
	mutex_unlock(&mdev->client.modeset_mutex);

done:
	if (changed) {
		macho_drm_recheck_panels(mdev);
		queue_work(system_freezable_wq, &macho_drm_topology_work);
	}
	/* Always return 0 so drm_client_hotplug never latches hotplug_failed. */
	return 0;
}

static void macho_drm_client_free(struct drm_client_dev *client)
{
	struct macho_drm_device *mdev = container_of(client, struct macho_drm_device, client);

	kfree(mdev);
}

static void macho_drm_reconcile_work_fn(struct work_struct *work)
{
	struct macho_drm_device *mdev = container_of(work, struct macho_drm_device,
						     reconcile_work);

	if (!READ_ONCE(mdev->unregistered))
		macho_drm_reconcile_device(mdev, false);
}

/* The switch may hold switcheroo or driver locks. Reconcile on a worker;
 * unregister synchronizes with this notifier before draining that worker.
 */
static int macho_drm_panel_route_changed(struct notifier_block *nb,
					 unsigned long event, void *unused)
{
	struct macho_drm_device *mdev = container_of(nb, struct macho_drm_device, panel_notifier);

	queue_work(system_freezable_wq, &mdev->reconcile_work);
	return NOTIFY_OK;
}

static int macho_drm_prefer_external_set(const char *val, const struct kernel_param *kp)
{
	struct macho_drm_device *mdev;
	int ret = param_set_bool(val, kp);

	if (ret)
		return ret;
	scoped_guard(mutex, &macho_drm_lock) {
		list_for_each_entry(mdev, &macho_drm_devices, node) {
			if (!READ_ONCE(mdev->unregistered))
				queue_work(system_freezable_wq, &mdev->reconcile_work);
		}
	}
	return 0;
}

static const struct kernel_param_ops macho_drm_prefer_external_ops = {
	.set = macho_drm_prefer_external_set,
	.get = param_get_bool,
};
module_param_cb(prefer_external, &macho_drm_prefer_external_ops, &macho_drm_prefer_external, 0644);
MODULE_PARM_DESC(prefer_external,
		 "Suppress internal eDP/LVDS/DSI panel whenever an external display is connected");

static void macho_drm_lid_work_fn(struct work_struct *work)
{
	struct macho_drm_device *mdev = container_of(work, struct macho_drm_device,
						     lid_work.work);
	int cur_lid;

	if (READ_ONCE(mdev->unregistered))
		return;
	cur_lid = acpi_lid_open();
	if (cur_lid >= 0 && cur_lid != mdev->last_lid_state)
		macho_drm_reconcile_device(mdev, false);
	if (!READ_ONCE(mdev->unregistered) && mdev->has_internal_panel && cur_lid >= 0)
		queue_delayed_work(system_freezable_wq, &mdev->lid_work,
				   msecs_to_jiffies(2000));
}

static void macho_drm_client_unregister(struct drm_client_dev *client)
{
	struct macho_drm_device *mdev = container_of(client, struct macho_drm_device, client);

	/* Serialize the last queue_work with cancellation. */
	scoped_guard(mutex, &macho_drm_lock)
		WRITE_ONCE(mdev->unregistered, true);
	vga_switcheroo_unregister_panel_notifier(&mdev->panel_notifier);
	cancel_work_sync(&mdev->reconcile_work);
	cancel_delayed_work_sync(&mdev->lid_work);
	scoped_guard(mutex, &mdev->probe_lock) {
		for (;;) {
			struct macho_drm_head *head = NULL;

			scoped_guard(mutex, &macho_drm_lock)
				head = list_first_entry_or_null(&mdev->heads,
								struct macho_drm_head, dev_node);
			if (!head)
				break;
			macho_drm_detach_head(head);
		}
		scoped_guard(mutex, &macho_drm_lock) {
			list_del_init(&mdev->node);
			macho_drm_reindex_locked();
			macho_drm_topology_gen++;
		}
	}
	macho_drm_recheck_panels(mdev);
	queue_work(system_freezable_wq, &macho_drm_topology_work);
	drm_client_release(client);
}

static int macho_drm_client_restore(struct drm_client_dev *client, bool force)
{
	struct macho_drm_device *mdev = container_of(client, struct macho_drm_device, client);

	return macho_drm_reconcile_device(mdev, true);
}

static int macho_drm_client_hotplug(struct drm_client_dev *client)
{
	struct macho_drm_device *mdev = container_of(client, struct macho_drm_device, client);

	return macho_drm_reconcile_device(mdev, false);
}

static const struct drm_client_funcs macho_drm_client_funcs = {
	.owner = THIS_MODULE,
	.free = macho_drm_client_free,
	.unregister = macho_drm_client_unregister,
	.restore = macho_drm_client_restore,
	.hotplug = macho_drm_client_hotplug,
};

/* Inspect the actual Darwin framebuffer registry on this DRM device. */
static int macho_drm_heads_show(struct seq_file *m, void *unused)
{
	struct drm_debugfs_entry *entry = m->private;
	struct macho_drm_head *head;

	guard(mutex)(&macho_drm_lock);
	list_for_each_entry(head, &macho_drm_heads, global_node) {
		if (head->mdev->client.dev == entry->dev && READ_ONCE(head->live))
			seq_printf(m, "%u %llu %u %s\n", head->connector_id, head->cookie,
				   head->global_index, head->internal_panel ? "panel" : "external");
	}
	return 0;
}

int drm_macho_client_setup(struct drm_device *dev, const struct drm_format_info *format)
{
	struct macho_drm_device *mdev;
	int ret;

	if (!drm_core_check_feature(dev, DRIVER_MODESET) ||
	    !drm_drv_uses_atomic_modeset(dev) || !dev->driver->dumb_create)
		return 0;

	mdev = kzalloc_obj(*mdev, GFP_KERNEL);
	if (!mdev)
		return -ENOMEM;
	INIT_LIST_HEAD(&mdev->node);
	INIT_LIST_HEAD(&mdev->heads);
	mutex_init(&mdev->probe_lock);
	INIT_WORK(&mdev->reconcile_work, macho_drm_reconcile_work_fn);
	INIT_DELAYED_WORK(&mdev->lid_work, macho_drm_lid_work_fn);
	mdev->last_lid_state = -ENODEV;
	if (dev->dev && dev_is_pci(dev->dev)) {
		struct pci_dev *pdev = to_pci_dev(dev->dev);

		mdev->pci_vendor = pdev->vendor;
		mdev->pci_device = pdev->device;
	}

	ret = drm_client_init(dev, &mdev->client, "macho-drm", &macho_drm_client_funcs);
	if (ret) {
		kfree(mdev);
		return ret;
	}
	scoped_guard(mutex, &macho_drm_lock) {
		mdev->gpu_cookie = ++macho_drm_next_gpu;
		list_add_tail(&mdev->node, &macho_drm_devices);
	}
	drm_debugfs_add_file(dev, "macho_heads", macho_drm_heads_show, NULL);
	mdev->panel_notifier.notifier_call = macho_drm_panel_route_changed;
	vga_switcheroo_register_panel_notifier(&mdev->panel_notifier);
	drm_client_register(&mdev->client);
	if (mdev->has_internal_panel && acpi_lid_open() >= 0)
		queue_delayed_work(system_freezable_wq, &mdev->lid_work,
				   msecs_to_jiffies(2000));
	return 0;
}

/* Public macho_fb_* display backend API. */

static struct macho_drm_head *macho_drm_find_head_locked(u64 cookie)
{
	struct macho_drm_head *head;

	list_for_each_entry(head, &macho_drm_heads, global_node) {
		if (!cookie || head->cookie == cookie)
			return head;
	}
	return NULL;
}

#if IS_REACHABLE(CONFIG_BACKLIGHT_CLASS_DEVICE)
static struct backlight_device *macho_fb_panel_backlight(u64 cookie)
{
	struct backlight_device *bd = NULL;
	struct drm_connector *connector;
	struct drm_device *dev;
	struct macho_drm_head *head;
	u32 connector_id;
	unsigned int panels = 0;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return NULL;
	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (!head || !head->live || !head->internal_panel)
			return NULL;
		dev = head->mdev->client.dev;
		drm_dev_get(dev);
		connector_id = head->connector_id;
		list_for_each_entry(head, &macho_drm_heads, global_node)
			if (head->live && head->internal_panel)
				panels++;
	}
	connector = drm_connector_lookup(dev, NULL, connector_id);
	if (!connector)
		goto out;
	scoped_guard(mutex, &connector->mutex) {
		if (connector->registration_state == DRM_CONNECTOR_REGISTERED &&
		    macho_drm_is_internal_panel(connector))
			bd = backlight_device_get_for_panel(connector->kdev, panels == 1);
	}
	drm_connector_put(connector);
out:
	drm_dev_put(dev);
	return bd;
}
#endif

int macho_fb_get_brightness(u64 cookie, u32 *value, u32 *maximum)
{
#if IS_REACHABLE(CONFIG_BACKLIGHT_CLASS_DEVICE)
	struct backlight_device *bd = macho_fb_panel_backlight(cookie);
	int level;

	if (!bd)
		return -ENODEV;
	level = backlight_device_get_actual_brightness(bd);
	if (level >= 0) {
		*maximum = bd->props.max_brightness;
		*value = min_t(u32, level, *maximum);
	}
	put_device(&bd->dev);
	return level < 0 ? level : 0;
#else
	return -ENODEV;
#endif
}

int macho_fb_set_brightness(u64 cookie, u32 value)
{
#if IS_REACHABLE(CONFIG_BACKLIGHT_CLASS_DEVICE)
	struct backlight_device *bd = macho_fb_panel_backlight(cookie);
	int ret;

	if (!bd)
		return -ENODEV;
	ret = backlight_device_set_brightness(bd, value);
	put_device(&bd->dev);
	return ret;
#else
	return -ENODEV;
#endif
}

bool macho_fb_snapshot(u64 cookie, struct macho_fb_snapshot *result)
{
	struct macho_drm_head *head;

	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->live)
		return false;
	*result = macho_drm_head_snapshot(head);
	return true;
}

bool macho_fb_next(unsigned int first, struct macho_fb_snapshot *result)
{
	struct macho_drm_head *head;

	guard(mutex)(&macho_drm_lock);
	list_for_each_entry(head, &macho_drm_heads, global_node) {
		if (head->live && head->global_index >= first) {
			*result = macho_drm_head_snapshot(head);
			return true;
		}
	}
	return false;
}

u64 macho_fb_topology_version(void)
{
	guard(mutex)(&macho_drm_lock);
	return macho_drm_topology_gen << 16;
}

int macho_fb_get_modes(u64 cookie, struct macho_fb_mode_entry *modes, u32 capacity)
{
	struct macho_drm_head *head;
	u32 copy;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return -ENODEV;
	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->live)
		return -ENODEV;
	if (modes && capacity) {
		copy = min(capacity, head->mode_count);
		memcpy(modes, head->modes, copy * sizeof(*modes));
	}
	return head->mode_count;
}

bool macho_fb_get_mode_info(u64 cookie, u32 mode_id, struct macho_fb_mode_entry *entry)
{
	struct macho_drm_head *head;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return false;
	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->live || !mode_id || mode_id > head->mode_count)
		return false;
	*entry = head->modes[mode_id - 1];
	return true;
}

size_t macho_fb_get_edid(u64 cookie, u8 *buf, size_t capacity)
{
	struct macho_drm_head *head;
	size_t len;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return 0;
	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->live || !head->edid || !head->edid_len)
		return 0;
	len = head->edid_len;
	if (buf && capacity)
		memcpy(buf, head->edid, min(capacity, len));
	return len;
}

int macho_fb_set_mode(u64 cookie, u32 mode_id)
{
	struct macho_drm_head *head = NULL;
	struct drm_client_buffer *new_buf[MACHO_DRM_SCANOUT_BUFS] = {};
	struct iosys_map new_map[MACHO_DRM_SCANOUT_BUFS] = {};
	u32 new_w, new_h;
	int err;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return -ENODEV;
	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (!head || !head->live)
			return -ENODEV;
		if (!mode_id)
			return 0;
		if (mode_id > head->mode_count)
			return -EINVAL;
		if (mode_id == head->current_mode_id)
			return 0;
		refcount_inc(&head->refs);
	}

	/* A queued present needs both locks below to finish its old-mode flip. */
	err = macho_reims_display_drain(cookie);
	if (err)
		goto out_put;

	scoped_guard(mutex, &head->flip_lock) {
		scoped_guard(mutex, &head->commit_lock) {
			if (!READ_ONCE(head->live)) {
				err = -ENODEV;
				goto out_put;
			}
			if (mode_id == head->current_mode_id) {
				err = 0;
				goto out_put;
			}
			new_w = head->modes[mode_id - 1].width;
			new_h = head->modes[mode_id - 1].height;
			err = macho_drm_alloc_scanout_pair(head->mdev, new_w, new_h, new_buf, new_map);
			if (err)
				goto out_put;

			drm_mode_copy(&head->active_drm_mode, &head->drm_modes[mode_id - 1]);
			err = macho_drm_commit_modeset(head, new_buf[0]->fb);
			if (err) {
				drm_mode_copy(&head->active_drm_mode,
					      &head->drm_modes[head->current_mode_id - 1]);
				for (u32 i = 0; i < MACHO_DRM_SCANOUT_BUFS; i++) {
					drm_client_buffer_vunmap(new_buf[i]);
					drm_client_buffer_delete(new_buf[i]);
				}
				goto out_put;
			}

			macho_drm_free_scanout_buffers(head);
			for (u32 i = 0; i < MACHO_DRM_SCANOUT_BUFS; i++) {
				head->scanout[i] = new_buf[i];
				head->scanout_map[i] = new_map[i];
				head->scanout_mapped[i] = true;
				head->buf_epoch[i] = 0;
				head->buf_sw_cursor[i] = (struct drm_rect) {};
			}
			head->front_buf = 0;
			head->frame_epoch = 0;
			head->prev_clip_count = 0;

			scoped_guard(mutex, &macho_drm_lock) {
				head->current_mode_id = mode_id;
				head->modes[mode_id - 1].row_bytes = new_buf[0]->fb->pitches[0];
				head->mode_generation++;
				macho_drm_topology_gen++;
			}
		}
	}
	queue_work(system_freezable_wq, &head->cursor_work);
	macho_io_notify_display_topology();
out_put:
	macho_drm_head_put(head);
	return err;
}

int macho_fb_set_gamma(u64 cookie, u32 channel_count, u32 entry_count,
		       u32 entry_bits, const void *data, size_t size)
{
	struct macho_drm_head *head = NULL;
	struct drm_device *dev;
	struct drm_color_lut *lut __free(kvfree) = NULL;
	struct drm_property_blob *blob = NULL;
	struct drm_modeset_acquire_ctx ctx;
	struct drm_atomic_commit *state;
	u32 gamma_size, bytes_per_entry;
	int idx, ret = 0;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return -EOPNOTSUPP;
	if ((channel_count != 1 && channel_count != 3) || !entry_count || entry_count > 4096 ||
	    (entry_bits != 8 && entry_bits != 16) || !data)
		return -EINVAL;
	bytes_per_entry = entry_bits / 8;
	if (size < (size_t)channel_count * entry_count * bytes_per_entry)
		return -EINVAL;

	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (!head || !head->live)
			return -ENODEV;
		refcount_inc(&head->refs);
	}

	dev = head->mdev->client.dev;
	gamma_size = head->crtc->gamma_size;
	if (!gamma_size || !dev->mode_config.gamma_lut_property) {
		macho_drm_head_put(head);
		return 0;
	}
	/*
	 * Hardware reporting >1024 entries (e.g. Intel Gen11+ 262145-entry
	 * multi-segmented superfine/logarithmic LUT) uses non-uniform spacing
	 * and accepts a standard 256-entry legacy uniform LUT cleanly.
	 */
	if (gamma_size > 1024)
		gamma_size = 256;

	lut = kvmalloc_array(gamma_size, sizeof(*lut), GFP_KERNEL);
	if (!lut) {
		macho_drm_head_put(head);
		return -ENOMEM;
	}
	for (u32 i = 0; i < gamma_size; i++) {
		u32 src_idx = gamma_size > 1 ?
			div_u64((u64)i * (entry_count - 1), gamma_size - 1) : 0;
		u16 rgb[3];

		for (u32 c = 0; c < 3; c++) {
			u32 ch = channel_count == 3 ? c : 0;
			size_t pos = ((size_t)ch * entry_count + src_idx) * bytes_per_entry;

			if (entry_bits == 8) {
				u8 v = ((const u8 *)data)[pos];

				rgb[c] = ((u16)v << 8) | v;
			} else {
				const u16 *p = (const u16 *)((const u8 *)data + pos);

				rgb[c] = *p;
			}
		}
		lut[i].red = rgb[0];
		lut[i].green = rgb[1];
		lut[i].blue = rgb[2];
		lut[i].reserved = 0;
	}

	scoped_guard(mutex, &head->flip_lock) {
		scoped_guard(mutex, &head->commit_lock) {
			if (!READ_ONCE(head->live) || !drm_dev_enter(dev, &idx)) {
				ret = -ENODEV;
				goto out_unlock;
			}
			if (!drm_master_internal_acquire(dev)) {
				drm_dev_exit(idx);
				ret = -EBUSY;
				goto out_unlock;
			}
			blob = drm_property_create_blob(dev, gamma_size * sizeof(*lut), lut);
			if (IS_ERR(blob)) {
				ret = PTR_ERR(blob);
				drm_master_internal_release(dev);
				drm_dev_exit(idx);
				goto out_unlock;
			}

			drm_modeset_acquire_init(&ctx, 0);
			state = drm_atomic_commit_alloc(dev);
			if (!state) {
				ret = -ENOMEM;
				goto out_ctx;
			}
			state->acquire_ctx = &ctx;
retry:
			{
				struct drm_crtc_state *cstate =
					drm_atomic_get_crtc_state(state, head->crtc);

				if (IS_ERR(cstate)) {
					ret = PTR_ERR(cstate);
					goto out_state;
				}
				drm_property_replace_blob(&cstate->gamma_lut, blob);
				cstate->color_mgmt_changed = true;
				ret = drm_atomic_commit(state);
			}
out_state:
			if (ret == -EDEADLK) {
				drm_atomic_commit_clear(state);
				drm_modeset_backoff(&ctx);
				goto retry;
			}
			drm_atomic_commit_put(state);
out_ctx:
			drm_modeset_drop_locks(&ctx);
			drm_modeset_acquire_fini(&ctx);
			drm_property_blob_put(blob);
			drm_master_internal_release(dev);
			drm_dev_exit(idx);
		}
	}
out_unlock:
	macho_drm_head_put(head);
	return ret;
}

bool macho_fb_claim(u64 cookie)
{
	struct macho_drm_head *head;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return false;
	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->live || head->claimed)
		return false;
	head->claimed = true;
	return true;
}

void macho_fb_release(u64 cookie)
{
	struct macho_fb_sink *detached = NULL;
	struct macho_drm_staging *staging = NULL;
	struct macho_drm_head *head;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return;
	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (!head)
			return;
		head->claimed = false;
		if (head->sink) {
			staging = head->sink->staging;
			head->sink->staging = NULL;
			if (!head->sink->present) {
				detached = head->sink;
				head->sink = NULL;
			}
		}
	}
	macho_drm_staging_put(staging);
	if (detached) {
		cancel_delayed_work_sync(&detached->aperture_work);
		macho_drm_sink_put(detached);
	}
}

static struct macho_fb_sink *macho_drm_ensure_sink_locked(struct macho_drm_head *head)
{
	struct macho_fb_sink *sink = head->sink;

	if (sink)
		return sink;
	sink = kzalloc_obj(*sink, GFP_KERNEL);
	if (!sink)
		return NULL;
	refcount_set(&sink->refs, 1);
	refcount_inc(&head->refs);
	sink->head = head;
	sink->mode = macho_drm_head_snapshot(head);
	INIT_DELAYED_WORK(&sink->aperture_work, macho_drm_aperture_work_fn);
	head->sink = sink;
	return sink;
}

int macho_fb_map_aperture(u64 cookie, struct file **mapping, u64 *address, u64 *size)
{
	const unsigned long prot = PROT_READ | PROT_WRITE, flags = MAP_SHARED;
	struct mm_struct *mm = current->mm;
	struct macho_drm_head *head = NULL;
	struct file *shmem = NULL;
	u64 visible, alloc_bytes;
	bool need_card_perm = false;
	int card_minor = -1;
	unsigned long addr, populate;
	LIST_HEAD(uf);
	int err;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return -ENODEV;
	if (current->personality & READ_IMPLIES_EXEC)
		return -EACCES;

	scoped_guard(mutex, &macho_drm_lock) {
		struct macho_fb_sink *sink;

		head = macho_drm_find_head_locked(cookie);
		if (!head || !head->live || !head->claimed)
			return -ENODEV;
		sink = macho_drm_ensure_sink_locked(head);
		if (!sink)
			return -ENOMEM;
		need_card_perm = !sink->present;
		if (head->mdev->client.dev->primary)
			card_minor = head->mdev->client.dev->primary->index;
		visible = (u64)head->modes[head->current_mode_id - 1].row_bytes *
			  head->modes[head->current_mode_id - 1].height;
		alloc_bytes = PAGE_ALIGN(max(visible, head->max_visible_bytes));

		if (!sink->staging) {
			struct macho_drm_staging *st = kzalloc_obj(*st, GFP_KERNEL);
			struct file *f;

			if (!st)
				return -ENOMEM;
			f = shmem_file_setup("darwin-framebuffer-aperture", alloc_bytes,
					     EMPTY_VMA_FLAGS);
			if (IS_ERR(f)) {
				kfree(st);
				return PTR_ERR(f);
			}
			refcount_set(&st->refs, 1);
			st->file = f;
			st->alloc_size = alloc_bytes;
			sink->staging = st;
			if (!READ_ONCE(sink->scanout_active))
				mod_delayed_work(system_freezable_wq, &sink->aperture_work, 0);
		}
		shmem = get_file(sink->staging->file);
	}

	if (need_card_perm && card_minor >= 0) {
		char path[32];
		struct file *card;

		snprintf(path, sizeof(path), "/dev/dri/card%d", card_minor);
		card = filp_open(path, O_RDWR | O_NOFOLLOW, 0);
		if (IS_ERR(card)) {
			err = PTR_ERR(card);
			if (err != -ENOENT) {
				fput(shmem);
				return err;
			}
		} else {
			struct inode *inode = file_inode(card);
			bool ok = S_ISCHR(inode->i_mode) && imajor(inode) == DRM_MAJOR &&
				  iminor(inode) == card_minor;
			fput(card);
			if (!ok) {
				fput(shmem);
				return -ENODEV;
			}
		}
	}

	err = security_mmap_file(shmem, prot, flags);
	if (!err)
		err = fsnotify_mmap_perm(shmem, prot, 0, PAGE_ALIGN(visible));
	if (err) {
		fput(shmem);
		return err;
	}
	if (mmap_write_lock_killable(mm)) {
		fput(shmem);
		return -EINTR;
	}
	addr = do_mmap(shmem, 0, PAGE_ALIGN(visible), prot, flags,
		       mk_vma_flags(VMA_DONTCOPY_BIT, VMA_DONTDUMP_BIT, VMA_DONTEXPAND_BIT),
		       0, &populate, &uf);
	if (!IS_ERR_VALUE(addr)) {
		struct vm_area_struct *vma = vma_lookup(mm, addr);

		vma_start_write(vma);
		vma_clear_flags(vma, VMA_MAYEXEC_BIT);
		*address = addr;
		*size = visible;
		*mapping = shmem;
		err = 0;
	} else {
		err = (int)addr;
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (err)
		fput(shmem);
	return err;
}

void macho_fb_unmap_aperture(struct mm_struct *mm, struct file *file)
{
	struct {
		unsigned long start;
		unsigned long length;
	} ranges[16];
	struct address_space *mapping;
	struct vm_area_struct *vma;
	unsigned int count = 0;
	bool overflow = false;
	LIST_HEAD(uf);

	if (!mm || !file)
		return;
	mapping = file->f_mapping;
	if (!mapping)
		return;

	mmap_write_lock(mm);
	if (mapping_mapped(mapping)) {
		i_mmap_lock_read(mapping);
		mapping_rmap_tree_foreach(vma, mapping, 0, ULONG_MAX) {
			if (vma->vm_mm != mm || vma->vm_file != file)
				continue;
			if (count < ARRAY_SIZE(ranges)) {
				ranges[count].start = vma->vm_start;
				ranges[count].length = vma->vm_end - vma->vm_start;
				count++;
			} else {
				overflow = true;
				break;
			}
		}
		i_mmap_unlock_read(mapping);

		if (unlikely(overflow)) {
			unsigned long from = 0;

			while ((vma = find_vma(mm, from))) {
				from = vma->vm_end;
				if (vma->vm_file == file)
					do_munmap(mm, vma->vm_start,
						  vma->vm_end - vma->vm_start, &uf);
			}
		} else {
			for (unsigned int i = 0; i < count; i++) {
				vma = vma_lookup(mm, ranges[i].start);
				if (vma && vma->vm_file == file &&
				    vma->vm_start == ranges[i].start)
					do_munmap(mm, ranges[i].start, ranges[i].length, &uf);
			}
		}
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
}

struct macho_fb_sink *macho_fb_sink_acquire_for(u64 cookie, struct macho_fb_snapshot *mode)
{
	struct macho_drm_head *head;

	guard(mutex)(&macho_drm_lock);
	list_for_each_entry(head, &macho_drm_heads, global_node) {
		struct macho_fb_sink *sink;

		if (!head->live || (cookie && head->cookie != cookie))
			continue;
		if (head->sink && head->sink->present)
			continue;
		sink = macho_drm_ensure_sink_locked(head);
		if (!sink)
			return NULL;
		head->mode_generation++;
		sink->mode = macho_drm_head_snapshot(head);
		WRITE_ONCE(sink->scanout_active, false);
		sink->present = true;
		refcount_inc(&sink->refs);
		*mode = sink->mode;
		return sink;
	}
	return NULL;
}

struct macho_fb_sink *macho_fb_sink_acquire(struct macho_fb_snapshot *mode)
{
	return macho_fb_sink_acquire_for(0, mode);
}

void macho_fb_sink_release(struct macho_fb_sink *sink)
{
	struct macho_drm_head *head;
	bool detach = false;

	if (!sink)
		return;
	head = sink->head;
	scoped_guard(mutex, &macho_drm_lock) {
		if (head->sink == sink) {
			sink->present = false;
			WRITE_ONCE(sink->scanout_active, false);
			sink->vblank_cb = NULL;
			sink->vblank_ctx = NULL;
			kvfree(sink->frame);
			sink->frame = NULL;
			sink->frame_size = 0;
			if (!head->claimed) {
				head->sink = NULL;
				detach = true;
			} else if (sink->staging) {
				mod_delayed_work(system_freezable_wq, &sink->aperture_work, 0);
			}
		}
	}
	if (detach) {
		cancel_delayed_work_sync(&sink->aperture_work);
		macho_drm_sink_put(sink);
	}
	macho_drm_sink_put(sink);
}

bool macho_fb_sink_valid(struct macho_fb_sink *sink, u64 generation)
{
	struct macho_drm_head *head;

	if (!sink)
		return false;
	head = sink->head;
	guard(mutex)(&macho_drm_lock);
	return head->live && head->sink == sink && sink->present &&
	       head->mode_generation == generation;
}

void macho_fb_sink_set_vblank_cb(struct macho_fb_sink *sink, macho_fb_vblank_fn cb, void *ctx)
{
	struct macho_drm_head *head;

	if (!sink)
		return;
	head = sink->head;
	scoped_guard(mutex, &macho_drm_lock) {
		if (head->sink == sink && sink->present) {
			sink->vblank_cb = cb;
			sink->vblank_ctx = ctx;
		}
	}
	if (cb)
		macho_drm_arm_vblank(head, MACHO_DRM_VBLANK_CREDITS);
}

int macho_fb_sink_copy(struct macho_fb_sink *sink, u64 generation, void **pixels,
		       struct macho_fb_capture *capture,
		       u32 width, u32 height, struct macho_fb_cursor_image *cursor,
		       u64 *raw_ns, bool *unchanged)
{
	struct macho_drm_head *head;
	size_t frame_bytes = (size_t)width * height * 4;
	u64 token = capture ? capture->token : 0;
	int err = 0;

	if (unchanged)
		*unchanged = false;
	if (capture)
		capture->token = 0;
	if (!sink)
		return -ENODEV;
	head = sink->head;

	scoped_guard(mutex, &macho_drm_lock) {
		if (!head->live || head->sink != sink || !sink->present ||
		    head->mode_generation != generation)
			return -ESTALE;
	}

	scoped_guard(mutex, &head->flip_lock) {
		struct macho_drm_flip_fence *flip_fence = NULL;
		bool did_primary_flip = false;

		scoped_guard(mutex, &head->commit_lock) {
			struct drm_rect curr_clips[MACHO_DRM_MAX_CLIPS];
			struct drm_rect copy_clips[MACHO_DRM_MAX_CLIPS];
			struct drm_rect new_cur_rect = {};
			u32 curr_clip_count = 0, copy_clip_count = 0;
			u32 front, back, dst_pitch;
			struct drm_client_buffer *buf;
			const u8 *src = *pixels;
			const u8 *prev = NULL;
			const struct macho_fb_cursor_image *sw_cur;
			struct drm_framebuffer *cur_fb = NULL;
			bool cur_update = false, use_hw_cursor;
			bool sw_cursor_changed = false;
			u64 next_epoch;
			unsigned long *stale = NULL;

			if (capture && capture->view) {
				size_t words = BITS_TO_LONGS((size_t)height * DIV_ROUND_UP(width, 16));

				if (sink->stale_words != words) {
					kvfree(sink->stale);
					sink->stale = kvmalloc_array(words, sizeof(*stale),
								     GFP_KERNEL_ACCOUNT);
					sink->stale_words = sink->stale ? words : 0;
					token = 0;
				}
				stale = sink->stale;
				if (stale && (!token || token != sink->capture_token))
					memset(stale, 0xff, words * sizeof(*stale));
				else if (stale)
					pr_info_once("macho-drm: incremental BGRA capture active (%ux%u)\n",
						     width, height);
			}
			/*
			 * A stale check, failed commit or mixed full-frame upload must not
			 * validate a partially captured background on the next attempt.
			 */
			sink->capture_token++;

			scoped_guard(mutex, &macho_drm_lock) {
				if (!head->live || head->sink != sink || !sink->present ||
				    head->mode_generation != generation)
					return -ESTALE;
				if (width != head->modes[head->current_mode_id - 1].width ||
				    height != head->modes[head->current_mode_id - 1].height)
					return -EINVAL;
				/* sink->frame always holds clean un-composited background pixels. */
				if (sink->frame && sink->frame_size == frame_bytes)
					prev = sink->frame;
				macho_drm_diff_frame(*pixels, (const u32 *)prev, capture, stale,
						     width, height, curr_clips, &curr_clip_count);
			}

			front = head->front_buf;
			back = 1 - front;
			buf = head->scanout[back];
			if (!buf)
				return -ENODEV;
			dst_pitch = buf->fb->pitches[0];
			next_epoch = head->frame_epoch + 1;

			use_hw_cursor = macho_drm_prepare_hw_cursor(head, cursor, &cur_update, &cur_fb);
			sw_cur = cursor ?: &head->cursor_last;
			if (!use_hw_cursor) {
				if (head->hw_cursor_enabled) {
					cur_update = true;
					cur_fb = NULL;
				}
				sw_cursor_changed = cursor ?
					!macho_drm_cursor_matches(&head->cursor_last, cursor) :
					false;
			}

			/*
			 * Completely unchanged frame + cursor: avoid redundant primary flip
			 * and release commit_lock + flip_lock immediately; caller paces any
			 * explicit VSync present outside KMS locks.
			 */
			if (!curr_clip_count && !sw_cursor_changed) {
				if (cur_update) {
					err = macho_drm_commit_hw_cursor(head, cur_fb, cursor);
					if (!err)
						macho_drm_apply_cursor_last(head, cursor, cur_fb);
				}
				if (err)
					return err;
				if (unchanged)
					*unchanged = true;
				if (raw_ns)
					*raw_ns = READ_ONCE(head->last_vblank_raw);
				if (head->has_vblank || READ_ONCE(sink->vblank_cb))
					macho_drm_arm_vblank(head, MACHO_DRM_VBLANK_CREDITS);
				if (stale)
					capture->token = sink->capture_token;
				return 0;
			}

			if (head->buf_epoch[back] == head->frame_epoch && head->frame_epoch >= 1) {
				for (u32 i = 0; i < curr_clip_count; i++)
					macho_drm_add_clip(copy_clips, &copy_clip_count,
							   &curr_clips[i], width, height);
				macho_drm_add_clip(copy_clips, &copy_clip_count,
						   &head->buf_sw_cursor[back], width, height);
			} else if (head->buf_epoch[back] == head->frame_epoch - 1 &&
				   head->frame_epoch >= 2) {
				for (u32 i = 0; i < head->prev_clip_count; i++)
					macho_drm_add_clip(copy_clips, &copy_clip_count,
							   &head->prev_clips[i], width, height);
				for (u32 i = 0; i < curr_clip_count; i++)
					macho_drm_add_clip(copy_clips, &copy_clip_count,
							   &curr_clips[i], width, height);
				macho_drm_add_clip(copy_clips, &copy_clip_count,
						   &head->buf_sw_cursor[back], width, height);
			} else {
				struct drm_rect full = DRM_RECT_INIT(0, 0, width, height);

				macho_drm_add_clip(copy_clips, &copy_clip_count, &full, width, height);
			}

			macho_drm_copy_clips_to_map(&head->scanout_map[back], dst_pitch,
						    src, width, copy_clips, copy_clip_count);

			if (!use_hw_cursor && sw_cur && sw_cur->pixels)
				new_cur_rect = macho_drm_blend_sw_cursor(&head->scanout_map[back],
									 dst_pitch, width, height,
									 (const u32 *)src, sw_cur);

			/* Include front SW cursor erase box + new SW cursor box in KMS damage. */
			macho_drm_add_clip(copy_clips, &copy_clip_count,
					   &head->buf_sw_cursor[front], width, height);
			macho_drm_add_clip(copy_clips, &copy_clip_count,
					   &new_cur_rect, width, height);

			err = macho_drm_submit_flip_locked(head, buf->fb, copy_clips,
							   copy_clip_count, &flip_fence);
			if (err) {
				head->buf_epoch[back] = 0;
				return err;
			}
			did_primary_flip = true;

			WRITE_ONCE(sink->scanout_active, true);
			head->front_buf = back;
			head->frame_epoch = next_epoch;
			head->buf_epoch[back] = next_epoch;
			head->buf_sw_cursor[back] = new_cur_rect;
			head->prev_clip_count = curr_clip_count;
			if (curr_clip_count)
				memcpy(head->prev_clips, curr_clips,
				       curr_clip_count * sizeof(curr_clips[0]));

			if (cur_update && !macho_drm_commit_hw_cursor(head, cur_fb, cursor)) {
				if (use_hw_cursor)
					macho_drm_apply_cursor_last(head, cursor, cur_fb);
				else
					head->hw_cursor_enabled = false;
			}
			if (!use_hw_cursor && cursor) {
				if (cursor->pixels)
					swap(head->cursor_last, *cursor);
				else
					macho_drm_cursor_image_clear(&head->cursor_last);
			}

			scoped_guard(mutex, &macho_drm_lock) {
				if (head->sink == sink && sink->present) {
					WRITE_ONCE(sink->scanout_active, true);
					if (sink->frame_size != frame_bytes) {
						kvfree(sink->frame);
						sink->frame = NULL;
					}
					swap(sink->frame, *pixels);
					sink->frame_size = frame_bytes;
					if (stale && *pixels && prev)
						capture->token = sink->capture_token;
				}
			}
			if (head->has_vblank || READ_ONCE(sink->vblank_cb))
				macho_drm_arm_vblank(head, MACHO_DRM_VBLANK_CREDITS);
		}

		if (did_primary_flip)
			macho_drm_wait_flip_vblank(head, flip_fence, raw_ns);
	}
	return 0;
}

void macho_fb_sink_cursor(struct macho_fb_sink *sink, u64 generation,
			  struct macho_fb_cursor_image *cursor)
{
	struct macho_drm_head *head;
	bool need_sw = false;

	if (!sink)
		return;
	head = sink->head;

	scoped_guard(mutex, &head->commit_lock) {
		struct drm_framebuffer *cur_fb = NULL;
		bool cur_update = false;

		if (!macho_fb_sink_valid(sink, generation))
			return;
		if (macho_drm_prepare_hw_cursor(head, cursor, &cur_update, &cur_fb)) {
			if (cur_update && !macho_drm_commit_hw_cursor(head, cur_fb, cursor))
				macho_drm_apply_cursor_last(head, cursor, cur_fb);
			return;
		}
		need_sw = true;
	}

	if (need_sw) {
		scoped_guard(mutex, &head->flip_lock) {
			struct macho_drm_flip_fence *flip_fence = NULL;

			scoped_guard(mutex, &head->commit_lock) {
				if (READ_ONCE(head->live))
					macho_drm_update_sw_cursor_locked(
						head, sink, cursor,
						cursor && cursor->position_only,
						&flip_fence);
			}
			macho_drm_wait_flip_vblank(head, flip_fence, NULL);
		}
	}
}

void macho_fb_sink_fallback(struct macho_fb_sink *sink, u64 generation)
{
	struct macho_drm_head *head;

	if (!sink)
		return;
	head = sink->head;
	scoped_guard(mutex, &macho_drm_lock) {
		if (!head->live || head->sink != sink || head->mode_generation != generation)
			return;
		WRITE_ONCE(sink->scanout_active, false);
		kvfree(sink->frame);
		sink->frame = NULL;
		sink->frame_size = 0;
		if (sink->staging)
			mod_delayed_work(system_freezable_wq, &sink->aperture_work, 0);
	}
}

static u32 macho_drm_fourcc_from_darwin(u32 fourcc)
{
	switch (fourcc) {
	case 0x42475241U: /* 'BGRA' */
		return DRM_FORMAT_XRGB8888;
	case 0x52474241U: /* 'RGBA' */
	case 0x41424752U:
		return DRM_FORMAT_XBGR8888;
	case 0x77333072U: /* 'w30r' BGR10A2Unorm */
	case 0x6c313072U: /* 'l10r' */
	case 0x42313041U: /* 'B10A' */
		return DRM_FORMAT_XRGB2101010;
	case 0x7231306bU: /* 'r10k' RGB10A2Unorm */
		return DRM_FORMAT_XBGR2101010;
	default:
		return 0;
	}
}

int macho_fb_sink_flip_dmabuf(struct macho_fb_sink *sink, u64 generation,
			      struct dma_buf *dmabuf, u64 surface_gen,
			      u32 width, u32 height, u32 pitch, u32 fourcc,
			      u64 modifier,
			      struct macho_fb_cursor_image *cursor, u64 *raw_ns)
{
	struct macho_drm_head *head;
	u32 drm_format;
	int err;

	if (!sink || !dmabuf)
		return -ENODEV;
	drm_format = macho_drm_fourcc_from_darwin(fourcc);
	if (!drm_format)
		return -EOPNOTSUPP;

	head = sink->head;

	scoped_guard(mutex, &head->flip_lock) {
		struct macho_drm_flip_fence *flip_fence = NULL;
		struct drm_framebuffer *evict_fb = NULL;
		struct dma_buf *evict_dmabuf = NULL;

		scoped_guard(mutex, &head->commit_lock) {
			struct drm_device *dev = head->mdev->client.dev;
			struct drm_file *file_priv = head->mdev->client.file;
			struct drm_framebuffer *fb = NULL, *cur_fb = NULL;
			bool cur_update = false, cached = false;
			u32 slot = 0;

			if (!macho_fb_sink_valid(sink, generation))
				return -ESTALE;
			if (width != head->modes[head->current_mode_id - 1].width ||
			    height != head->modes[head->current_mode_id - 1].height ||
			    pitch < width * 4U)
				return -EOPNOTSUPP;
			if (!head->hw_cursor_capable ||
			    !macho_drm_prepare_hw_cursor(head, cursor, &cur_update, &cur_fb))
				return -EOPNOTSUPP;

			for (u32 i = 0; i < MACHO_DRM_DMABUF_CACHE_SLOTS; i++) {
				if (head->dmabuf_cache[i].dmabuf == dmabuf &&
				    head->dmabuf_cache[i].surface_gen == surface_gen &&
				    head->dmabuf_cache[i].modifier == modifier &&
				    head->dmabuf_cache[i].width == width &&
				    head->dmabuf_cache[i].height == height &&
				    head->dmabuf_cache[i].pitch == pitch &&
				    head->dmabuf_cache[i].fourcc == fourcc &&
				    head->dmabuf_cache[i].fb) {
					fb = head->dmabuf_cache[i].fb;
					cached = true;
					break;
				}
			}

			if (!fb) {
				struct drm_mode_fb_cmd2 fb_cmd = {
					.width = width,
					.height = height,
					.pixel_format = drm_format,
					.flags = modifier ? DRM_MODE_FB_MODIFIERS : 0,
					.pitches = { pitch },
					.modifier = { modifier },
				};
				struct drm_gem_object *obj;
				u32 gem_handle = 0;

				obj = drm_gem_prime_import(dev, dmabuf);
				if (IS_ERR(obj))
					return PTR_ERR(obj);
				err = drm_gem_handle_create(file_priv, obj, &gem_handle);
				drm_gem_object_put(obj);
				if (err)
					return err;
				fb_cmd.handles[0] = gem_handle;
				fb = drm_internal_framebuffer_create(dev, &fb_cmd, file_priv);
				drm_gem_handle_delete(file_priv, gem_handle);
				if (IS_ERR(fb))
					return PTR_ERR(fb);
			}

			err = macho_drm_submit_flip_locked(head, fb, NULL, 0, &flip_fence);
			if (err) {
				if (!cached)
					drm_framebuffer_put(fb);
				return err;
			}

			if (!cached) {
				struct drm_framebuffer *active_fb =
					(head->crtc->primary && head->crtc->primary->state) ?
					head->crtc->primary->state->fb : fb;

				slot = head->dmabuf_cache_next % MACHO_DRM_DMABUF_CACHE_SLOTS;
				for (u32 n = 0; n < MACHO_DRM_DMABUF_CACHE_SLOTS; n++) {
					u32 cand = (slot + n) % MACHO_DRM_DMABUF_CACHE_SLOTS;

					if (!head->dmabuf_cache[cand].fb ||
					    head->dmabuf_cache[cand].fb != active_fb) {
						slot = cand;
						break;
					}
				}
				head->dmabuf_cache_next = (slot + 1) % MACHO_DRM_DMABUF_CACHE_SLOTS;
				evict_fb = head->dmabuf_cache[slot].fb;
				evict_dmabuf = head->dmabuf_cache[slot].dmabuf;
				get_dma_buf(dmabuf);
				head->dmabuf_cache[slot].dmabuf = dmabuf;
				head->dmabuf_cache[slot].surface_gen = surface_gen;
				head->dmabuf_cache[slot].modifier = modifier;
				head->dmabuf_cache[slot].width = width;
				head->dmabuf_cache[slot].height = height;
				head->dmabuf_cache[slot].pitch = pitch;
				head->dmabuf_cache[slot].fourcc = fourcc;
				head->dmabuf_cache[slot].fb = fb;
			}

			WRITE_ONCE(sink->scanout_active, true);
			for (u32 i = 0; i < MACHO_DRM_SCANOUT_BUFS; i++) {
				head->buf_epoch[i] = 0;
				head->buf_sw_cursor[i] = (struct drm_rect) {};
			}
			if (cur_update && !macho_drm_commit_hw_cursor(head, cur_fb, cursor))
				macho_drm_apply_cursor_last(head, cursor, cur_fb);
			if (head->has_vblank || READ_ONCE(sink->vblank_cb))
				macho_drm_arm_vblank(head, MACHO_DRM_VBLANK_CREDITS);
		}

		macho_drm_wait_flip_vblank(head, flip_fence, raw_ns);
		if (evict_fb)
			drm_framebuffer_put(evict_fb);
		if (evict_dmabuf)
			dma_buf_put(evict_dmabuf);
	}
	return 0;
}

void macho_fb_set_cursor(u64 cookie, struct file *file, const struct macho_fb_cursor_layout *layout)
{
	struct file *old __free(fput) = NULL;
	struct macho_drm_head *head = NULL;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return;
	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (head) {
			old = head->cursor_file;
			head->cursor_file = file ? get_file(file) : NULL;
			if (file && layout)
				head->cursor_layout = *layout;
			if (head->live)
				queue_work(system_freezable_wq, &head->cursor_work);
		}
	}
}

struct file *macho_fb_get_cursor(u64 cookie, struct macho_fb_cursor_layout *layout)
{
	struct macho_drm_head *head;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return NULL;
	guard(mutex)(&macho_drm_lock);
	head = macho_drm_find_head_locked(cookie);
	if (!head || !head->cursor_file)
		return NULL;
	if (layout)
		*layout = head->cursor_layout;
	return get_file(head->cursor_file);
}

void macho_fb_sync_cursor(u64 cookie)
{
	struct macho_drm_head *head;

	guard(mutex)(&macho_drm_lock);
	list_for_each_entry(head, &macho_drm_heads, global_node) {
		if ((!cookie || head->cookie == cookie) && head->live && head->cursor_file)
			queue_work(system_freezable_wq, &head->cursor_work);
	}
}

void macho_fb_request_vblank(u64 cookie)
{
	struct macho_drm_head *head = NULL;

	if (cookie < MACHO_DRM_COOKIE_BASE)
		return;
	scoped_guard(mutex, &macho_drm_lock) {
		head = macho_drm_find_head_locked(cookie);
		if (head && head->live)
			refcount_inc(&head->refs);
		else
			head = NULL;
	}
	if (head) {
		macho_drm_arm_vblank(head, MACHO_DRM_VBLANK_CREDITS);
		macho_drm_head_put(head);
	}
}
