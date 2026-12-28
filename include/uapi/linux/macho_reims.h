/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_MACHO_REIMS_H
#define _UAPI_LINUX_MACHO_REIMS_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define MACHO_REIMS_ABI_VERSION 1
#define MACHO_REIMS_MAX_HEADS 4

#define MACHO_REIMS_DISPLAY_COPY_COMPLETE	(1U << 0)
#define MACHO_REIMS_DISPLAY_VIRTUAL_REFRESH	(1U << 1)
#define MACHO_REIMS_DISPLAY_CPU_DIRTY		(1U << 2)
#define MACHO_REIMS_DISPLAY_GPU_DIRTY		(1U << 4)

/* On the event FD. mmap offset zero maps its read-only canonical value page. */
#define MACHO_REIMS_EVENT_SIGNAL _IOW('R', 10, __u64)

/* Brokerless in-process dual-ABI GPU publication and direct IOSurface/event primitives. */
struct macho_reims_direct_publish {
	__u32 abi_version;
	__s32 render_fd;
	__u64 shared_memory;
	__u64 dedicated_memory;
	__u32 pci_vendor;
	__u32 pci_device;
	char name[128];
};

struct macho_reims_event_wait_req {
	__u64 target_value;
	__u64 timeout_ms;
};

struct macho_reims_iogpu_caps {
	__u32 abi_version;
	__u32 flags;
	__u64 registry_id;
	__u64 shared_memory;
	__u64 dedicated_memory;
	__u32 pci_vendor;
	__u32 pci_device;
	char name[128];
};

#define MACHO_REIMS_SURFACE_DMABUF_GPU		(1U << 0)
#define MACHO_REIMS_SURFACE_DMABUF_CPU_DIRTY	(1U << 1)

/* Wait for earlier non-deferred writes from other sync files to retire.
 * Queue ordering within the same runtime is the submitter's responsibility.
 */
#define MACHO_REIMS_SURFACE_SYNC_BEFORE_READ	0U
#define MACHO_REIMS_SURFACE_SYNC_AFTER_WRITE	1U
#define MACHO_REIMS_SURFACE_SYNC_FLUSH_SHMEM	2U
/* BEGIN returns a positive, sync-file-local token. FINISH and CANCEL
 * consume that token in surface_id, independent of later ID reuse.
 */
#define MACHO_REIMS_SURFACE_SYNC_BEGIN_WRITE	3U
#define MACHO_REIMS_SURFACE_SYNC_FINISH_WRITE	4U
#define MACHO_REIMS_SURFACE_SYNC_CANCEL_WRITE	5U
/* Same token contract, but the GPU writer depends on a future external
 * signal. CPU locks must wait for it. Current scanout must not.
 */
#define MACHO_REIMS_SURFACE_SYNC_BEGIN_DEFERRED_WRITE	6U

struct macho_reims_surface_dmabuf {
	__u32 surface_id;
	__s32 dmabuf_fd;
	__u64 generation;
	__u64 alloc_size;
	__u64 drm_modifier;
	__u32 width;
	__u32 height;
	__u32 bytes_per_row;
	__u32 gpu_pitch;
	__u32 pixel_format;
	__u32 bytes_per_element;
	__u32 element_width;
	__u32 element_height;
	__u32 flags;
	__u32 reserved;
};

struct macho_reims_surface_sync_req {
	__u32 surface_id;
	__u32 mode;
};

struct macho_reims_surface_sync_batch {
	__u64 entries_ptr;
	__u32 count;
	__u32 failed_index;
};

#define MACHO_REIMS_PUBLISH_DIRECT _IOW('R', 15, struct macho_reims_direct_publish)
#define MACHO_REIMS_EVENT_WAIT _IOW('R', 16, struct macho_reims_event_wait_req)
#define MACHO_REIMS_SURFACE_SYNC_IOCTL _IOW('R', 17, struct macho_reims_surface_sync_req)
#define MACHO_REIMS_SURFACE_SYNC_BATCH _IOWR('R', 18, struct macho_reims_surface_sync_batch)

#endif /* _UAPI_LINUX_MACHO_REIMS_H */
