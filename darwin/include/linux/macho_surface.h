/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SURFACE_H
#define _LINUX_MACHO_SURFACE_H

#include <linux/types.h>
#include <linux/wait.h>

struct macho_surface_backing;
struct macho_surface_client;
struct macho_surface_layout;
struct macho_surface_wait;
struct macho_surface_write;
struct reims_iogpu_sync;
struct dma_buf;
struct file;
struct mm_struct;

struct macho_surface_mapping {
	u32 id;
	u64 generation;
	u64 address;
	u64 metadata_address;
	u64 client_data_address;
};

/* The connection owner serializes operations. */
struct macho_surface_client *macho_surface_client_create(void);
void macho_surface_client_destroy(struct macho_surface_client *client);
int macho_surface_create(struct macho_surface_client *client,
			 const struct macho_surface_layout *layout,
			 struct macho_surface_mapping *mapping);
/* Export owns a backing reference. Import borrows it and maps locally. */
struct macho_surface_backing *macho_surface_export(struct macho_surface_client *client, u32 id);
struct macho_surface_backing *macho_surface_lookup_mm(struct mm_struct *mm, u32 id);
struct macho_surface_backing *macho_surface_get(struct macho_surface_backing *backing);
void macho_surface_put(struct macho_surface_backing *backing);
/* On success the port file takes ownership of the caller's backing reference. */
struct file *macho_surface_port_file(struct macho_surface_backing *backing);
void macho_surface_display_attach(struct macho_surface_backing *backing);
void macho_surface_display_detach(struct macho_surface_backing *backing);
int macho_surface_import(struct macho_surface_client *client,
			 struct macho_surface_backing *backing,
			 struct macho_surface_mapping *mapping,
			 struct macho_surface_layout *layout);
int macho_surface_prepare_remove(struct macho_surface_client *client, u32 id);
int macho_surface_remove(struct macho_surface_client *client, u32 id);
int macho_surface_use_count(struct macho_surface_client *client, u32 id,
			    u32 category, bool increment);
void macho_surface_rollback(struct macho_surface_client *client,
			    const struct macho_surface_mapping *mapping);

/* Fault in a non-NULL seed pointer before taking the connection lock. */
int macho_surface_lock(struct macho_surface_client *client, u32 id,
		       u32 options, u32 __user *seed, struct macho_surface_wait *wait);
int macho_surface_unlock(struct macho_surface_client *client, u32 id,
			 u32 options, u32 __user *seed);
int macho_surface_wait(struct macho_surface_wait *wait);
void macho_surface_wait_release(struct macho_surface_wait *wait);

const struct macho_surface_layout *macho_surface_info(struct macho_surface_backing *backing,
						      u32 *id, u64 *generation);

int macho_surface_get_dmabuf_fd(struct macho_surface_backing *backing,
				u32 *out_pitch, u64 *out_modifier, u32 *out_flags);
struct macho_surface_write *macho_surface_begin_write(struct macho_surface_backing *backing,
						    struct reims_iogpu_sync *sync, bool deferred);
int macho_surface_end_write(struct macho_surface_write *write, bool publish);
int macho_surface_iogpu_sync(struct macho_surface_backing *backing,
			     struct reims_iogpu_sync *sync, u32 mode);
struct dma_buf *macho_surface_get_active_dmabuf(struct macho_surface_backing *backing,
						u32 *out_pitch, u32 *out_fourcc,
						u64 *out_modifier);
int macho_surface_read_bgra8_frame(struct macho_surface_backing *backing,
				   u32 dst_w, u32 dst_h, u32 *dst_pixels,
				   const u8 **view);

#endif /* _LINUX_MACHO_SURFACE_H */
