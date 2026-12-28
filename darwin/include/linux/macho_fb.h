/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_FB_H
#define _LINUX_MACHO_FB_H

#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/types.h>

struct file;
struct mm_struct;
struct dma_buf;
struct macho_fb_sink;

#define MACHO_DRM_COOKIE_BASE	0x10000ULL
#define MACHO_FB_MAX_MODES	32U

struct macho_fb_mode_entry {
	u32 mode_id;
	u32 width, height;
	u32 row_bytes;
	u32 refresh_mhz;
	u64 refresh_period_ns;
	u32 flags;
};

struct macho_fb_snapshot {
	u64 cookie, mode_generation, refresh_period_ns;
	u64 gpu_cookie;
	u32 index, width, height, bits_per_pixel, row_bytes;
	u32 current_mode_id, mode_count, refresh_mhz;
	u16 pci_vendor, pci_device;
	bool bgrx8888, kms, hw_vblank, hw_cursor, internal_panel;
};

struct macho_fb_cursor_layout {
	u32 first_width, wait_width, frames, version;
};

/* The view is borrowed until the call returns. Keep the token with the
 * returned spare pixels only, and reset it whenever their contents change.
 */
struct macho_fb_capture {
	const u8 *view;
	size_t pitch;
	u64 token;
};

struct macho_fb_cursor_image {
	s32 x, y;
	s16 hot_x, hot_y;
	u32 width, height;
	u32 *pixels;
	bool position_only;
};

typedef void (*macho_fb_vblank_fn)(void *ctx, u64 cookie, u64 generation,
				   u64 sequence, u64 raw_ns, u64 next_raw_ns);

#if IS_ENABLED(CONFIG_BINFMT_MACHO)
void macho_io_display_vblank(const struct macho_fb_snapshot *mode, u64 sequence, u64 raw);
void macho_io_notify_display_topology(void);
int macho_reims_display_drain(u64 cookie);
#else
static inline void macho_io_display_vblank(const struct macho_fb_snapshot *mode, u64 sequence,
					   u64 raw)
{
}
static inline void macho_io_notify_display_topology(void)
{
}
static inline int macho_reims_display_drain(u64 cookie)
{
	return 0;
}
#endif

#if IS_ENABLED(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_DRM_CLIENT_MACHO)
bool macho_fb_snapshot(u64 cookie, struct macho_fb_snapshot *result);
bool macho_fb_next(unsigned int first, struct macho_fb_snapshot *result);
bool macho_fb_external_display_active(void);
int macho_fb_get_brightness(u64 cookie, u32 *value, u32 *maximum);
int macho_fb_set_brightness(u64 cookie, u32 value);
u64 macho_fb_topology_version(void);
int macho_fb_get_modes(u64 cookie, struct macho_fb_mode_entry *modes, u32 capacity);
bool macho_fb_get_mode_info(u64 cookie, u32 mode_id, struct macho_fb_mode_entry *entry);
int macho_fb_set_mode(u64 cookie, u32 mode_id);
size_t macho_fb_get_edid(u64 cookie, u8 *buf, size_t capacity);
int macho_fb_set_gamma(u64 cookie, u32 channel_count, u32 entry_count,
		       u32 entry_bits, const void *data, size_t size);

bool macho_fb_claim(u64 cookie);
void macho_fb_release(u64 cookie);
int macho_fb_map_aperture(u64 cookie, struct file **mapping, u64 *address, u64 *size);
void macho_fb_unmap_aperture(struct mm_struct *mm, struct file *file);

struct macho_fb_sink *macho_fb_sink_acquire(struct macho_fb_snapshot *mode);
struct macho_fb_sink *macho_fb_sink_acquire_for(u64 cookie, struct macho_fb_snapshot *mode);
void macho_fb_sink_release(struct macho_fb_sink *sink);
bool macho_fb_sink_valid(struct macho_fb_sink *sink, u64 generation);
/* A successful copy exchanges *pixels with the retired frame buffer. */
int macho_fb_sink_copy(struct macho_fb_sink *sink, u64 generation, void **pixels,
		       struct macho_fb_capture *capture,
		       u32 width, u32 height, struct macho_fb_cursor_image *cursor,
		       u64 *raw_ns, bool *unchanged);
void macho_fb_sink_cursor(struct macho_fb_sink *sink, u64 generation,
			  struct macho_fb_cursor_image *cursor);
void macho_fb_sink_fallback(struct macho_fb_sink *sink, u64 generation);
void macho_fb_sink_set_vblank_cb(struct macho_fb_sink *sink, macho_fb_vblank_fn cb, void *ctx);
int macho_fb_sink_flip_dmabuf(struct macho_fb_sink *sink, u64 generation,
			      struct dma_buf *dmabuf, u64 surface_gen,
			      u32 width, u32 height, u32 pitch, u32 fourcc,
			      u64 modifier,
			      struct macho_fb_cursor_image *cursor, u64 *raw_ns);

void macho_fb_set_cursor(u64 cookie, struct file *file, const struct macho_fb_cursor_layout *layout);
struct file *macho_fb_get_cursor(u64 cookie, struct macho_fb_cursor_layout *layout);
void macho_fb_sync_cursor(u64 cookie);
void macho_fb_request_vblank(u64 cookie);
#else
static inline bool macho_fb_snapshot(u64 cookie, struct macho_fb_snapshot *result)
{
	return false;
}
static inline bool macho_fb_next(unsigned int first, struct macho_fb_snapshot *result)
{
	return false;
}
static inline int macho_fb_get_brightness(u64 cookie, u32 *value, u32 *maximum)
{
	return -ENODEV;
}
static inline int macho_fb_set_brightness(u64 cookie, u32 value)
{
	return -ENODEV;
}
static inline bool macho_fb_external_display_active(void)
{
	return false;
}
static inline u64 macho_fb_topology_version(void)
{
	return 0;
}
static inline int macho_fb_get_modes(u64 cookie, struct macho_fb_mode_entry *modes, u32 capacity)
{
	return -ENODEV;
}
static inline bool macho_fb_get_mode_info(u64 cookie, u32 mode_id,
					  struct macho_fb_mode_entry *entry)
{
	return false;
}
static inline int macho_fb_set_mode(u64 cookie, u32 mode_id)
{
	return -ENODEV;
}
static inline size_t macho_fb_get_edid(u64 cookie, u8 *buf, size_t capacity)
{
	return 0;
}
static inline int macho_fb_set_gamma(u64 cookie, u32 channel_count, u32 entry_count,
				     u32 entry_bits, const void *data, size_t size)
{
	return -EOPNOTSUPP;
}
static inline bool macho_fb_claim(u64 cookie)
{
	return false;
}
static inline void macho_fb_release(u64 cookie)
{
}
static inline int macho_fb_map_aperture(u64 cookie, struct file **mapping, u64 *address, u64 *size)
{
	return -ENODEV;
}
static inline void macho_fb_unmap_aperture(struct mm_struct *mm, struct file *file)
{
}
static inline struct macho_fb_sink *macho_fb_sink_acquire(struct macho_fb_snapshot *mode)
{
	return NULL;
}
static inline struct macho_fb_sink *macho_fb_sink_acquire_for(u64 cookie,
							      struct macho_fb_snapshot *mode)
{
	return NULL;
}
static inline void macho_fb_sink_release(struct macho_fb_sink *sink)
{
}
static inline bool macho_fb_sink_valid(struct macho_fb_sink *sink, u64 generation)
{
	return false;
}
static inline int macho_fb_sink_copy(struct macho_fb_sink *sink, u64 generation,
				     void **pixels, struct macho_fb_capture *capture,
				     u32 width, u32 height,
				     struct macho_fb_cursor_image *cursor,
				     u64 *raw_ns, bool *unchanged)
{
	return -ENODEV;
}
static inline void macho_fb_sink_cursor(struct macho_fb_sink *sink, u64 generation,
					struct macho_fb_cursor_image *cursor)
{
}
static inline void macho_fb_sink_fallback(struct macho_fb_sink *sink, u64 generation)
{
}
static inline void macho_fb_sink_set_vblank_cb(struct macho_fb_sink *sink,
					       macho_fb_vblank_fn cb, void *ctx)
{
}
static inline int macho_fb_sink_flip_dmabuf(struct macho_fb_sink *sink, u64 generation,
					    struct dma_buf *dmabuf, u64 surface_gen,
					    u32 width, u32 height, u32 pitch, u32 fourcc,
					    u64 modifier,
					    struct macho_fb_cursor_image *cursor, u64 *raw_ns)
{
	return -EOPNOTSUPP;
}
static inline void macho_fb_set_cursor(u64 cookie, struct file *file,
				       const struct macho_fb_cursor_layout *layout)
{
}
static inline struct file *macho_fb_get_cursor(u64 cookie, struct macho_fb_cursor_layout *layout)
{
	return NULL;
}
static inline void macho_fb_sync_cursor(u64 cookie)
{
}
static inline void macho_fb_request_vblank(u64 cookie)
{
}
#endif

#endif /* _LINUX_MACHO_FB_H */
