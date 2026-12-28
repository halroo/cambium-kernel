/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_REIMS_DISPLAY_H
#define _FS_MACHO_REIMS_DISPLAY_H

#include <linux/types.h>

#include "macho_reims.h"

struct macho_fb_snapshot;
struct macho_io_service;
struct macho_ipc;
struct macho_reims_display;
struct macho_reims_pipe;
struct macho_io_async;

int macho_io_accelerator_set_properties(struct macho_io_service *accelerator,
					 const void *data, u32 size);

#define MACHO_REIMS_DISPLAY_PIPE_TYPE 4

struct macho_reims_display *macho_reims_display_create(void);
struct macho_reims_display *macho_reims_display_get(struct macho_reims_display *display);
void macho_reims_display_put(struct macho_reims_display *display);
struct macho_reims_display *macho_reims_display_for_service(u64 cookie);
void macho_reims_display_publish(struct macho_reims_display *display,
				 struct macho_io_service *service, u16 vendor, u16 device);
void macho_reims_display_wait_ready(struct macho_reims_display *display);
int macho_reims_display_enable(struct macho_reims_display *display);
void macho_reims_display_disconnect(struct macho_reims_display *display);
void macho_reims_display_notify_topology(void);
void macho_reims_display_surface_cpu_write(u32 surface_id, u64 generation);
void macho_reims_display_surface_gpu_write(u32 surface_id, u64 generation);

struct macho_reims_pipe *macho_reims_pipe_open(u64 cookie);
struct macho_reims_pipe *macho_reims_pipe_get(struct macho_reims_pipe *pipe);
void macho_reims_pipe_close(struct macho_reims_pipe *pipe);
void macho_reims_pipe_put(struct macho_reims_pipe *pipe);
struct macho_io_service *macho_reims_pipe_service(struct macho_reims_pipe *pipe);
u32 macho_reims_pipe_method(struct macho_reims_pipe *pipe, struct macho_ipc *ipc,
			    const struct macho_reims_record *request, const void *input,
			    struct macho_reims_record *reply, void *output,
			    const struct macho_io_async *async);

struct macho_io_display_binding {
	u64 cookie, generation, accelerator_id, framebuffer_id, primary_framebuffer_id, provider_id;
	u32 index, capabilities;
	u16 vendor, device;
	char accelerator_path[160];
};

int macho_io_display_attach(struct macho_io_service *accelerator, u32 pipe_index,
			    const struct macho_fb_snapshot *mode, u32 capabilities,
			    u16 vendor, u16 device);
void macho_io_display_detach_head(struct macho_io_service *accelerator, u32 pipe_index);
void macho_io_display_detach(struct macho_io_service *accelerator);
bool macho_io_display_binding(const struct macho_fb_snapshot *mode,
			      struct macho_io_display_binding *binding);

#endif /* _FS_MACHO_REIMS_DISPLAY_H */
