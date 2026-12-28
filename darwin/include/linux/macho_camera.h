/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_CAMERA_H
#define _LINUX_MACHO_CAMERA_H

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/types.h>

struct file;
struct mm_struct;
struct macho_camera_client;

#define MACHO_CAMERA_MAX_DEVICES 16U

struct macho_camera_device_info {
	u32 unit;               /* /dev/video<unit> */
	char card[32];          /* e.g. "FaceTime HD Camera (Built-in)" */
	char driver[16];        /* e.g. "uvcvideo" */
	char bus_info[32];      /* e.g. "usb-bce-vhci-2" */
	u32 capabilities;       /* V4L2 device_caps */
	u32 default_width;
	u32 default_height;
	u32 default_pixfmt;     /* V4L2_PIX_FMT_* FourCC */
	u16 usb_vendor;         /* parsed from sysfs/usb_device if USB-backed, else 0 */
	u16 usb_product;
	bool built_in;
};

#define MACHO_CAMERA_SHM_MAGIC   0x4443414dU /* 'DCAM' */
#define MACHO_CAMERA_SHM_VERSION 1U

enum macho_camera_selector {
	MACHO_CAMERA_SEL_GET_INFO     = 0,
	MACHO_CAMERA_SEL_ENUM_FORMAT  = 1,
	MACHO_CAMERA_SEL_CONFIGURE    = 2,
	MACHO_CAMERA_SEL_START_STREAM = 3,
	MACHO_CAMERA_SEL_STOP_STREAM  = 4,
	MACHO_CAMERA_SEL_WAIT_FRAME   = 5,
};

struct macho_camera_shm_header {
	u32 magic;
	u32 version;
	u64 sequence;           /* incremented via smp_store_release after frame write */
	u64 timestamp_ns;       /* ktime_get_raw_ns() */
	u32 width;
	u32 height;
	u32 bytesperline;
	u32 sizeimage;
	u32 pixelformat;
	u32 active_slot;        /* 0 or 1 */
	u32 slot_offset[2];     /* page-aligned byte offsets in shmem */
	u32 slot_bytesused[2];
	u32 streaming;
	u32 last_error;
};

#if IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_VIDEO_DEV)

/* Enumerate active Linux V4L2 video capture devices (V4L2_CAP_VIDEO_CAPTURE, excluding meta/output nodes). */
unsigned int macho_camera_snapshot_devices(struct macho_camera_device_info *out,
					   unsigned int max_devices);
bool macho_camera_get_device(u32 unit, struct macho_camera_device_info *out);
u64 macho_camera_topology_fingerprint(void);

/* Returns valid pointer on success, or ERR_PTR(-errno) on failure (check with IS_ERR()). */
struct macho_camera_client *macho_camera_client_open(u32 unit, struct mm_struct *owner,
						     void (*notify_cb)(void *ctx, u64 seq, u64 ts_ns),
						     void *notify_ctx);
void macho_camera_client_close(struct macho_camera_client *client, struct mm_struct *mm);
int macho_camera_client_map_shmem(struct macho_camera_client *client, u32 memory_type,
				  unsigned long *addr_out, unsigned long *size_out);
int macho_camera_client_unmap_shmem(struct macho_camera_client *client, u32 memory_type,
				    unsigned long addr, struct mm_struct *mm);
u32 macho_camera_client_method(struct macho_camera_client *client, u32 selector,
			       const u64 *in_scalars, u32 in_scalar_cnt,
			       const void *in_struct, size_t in_struct_size,
			       u64 *out_scalars, u32 *io_out_scalar_cnt,
			       void *out_struct, size_t *io_out_struct_size);

#else

static inline unsigned int macho_camera_snapshot_devices(struct macho_camera_device_info *out,
							 unsigned int max_devices)
{
	return 0;
}

static inline bool macho_camera_get_device(u32 unit, struct macho_camera_device_info *out)
{
	return false;
}

static inline u64 macho_camera_topology_fingerprint(void)
{
	return 0;
}

static inline struct macho_camera_client *
macho_camera_client_open(u32 unit, struct mm_struct *owner,
			 void (*notify_cb)(void *ctx, u64 seq, u64 ts_ns),
			 void *notify_ctx)
{
	return ERR_PTR(-ENODEV);
}

static inline void macho_camera_client_close(struct macho_camera_client *client,
					     struct mm_struct *mm)
{
}

static inline int macho_camera_client_map_shmem(struct macho_camera_client *client,
						u32 memory_type,
						unsigned long *addr_out,
						unsigned long *size_out)
{
	return -ENODEV;
}

static inline int macho_camera_client_unmap_shmem(struct macho_camera_client *client,
						  u32 memory_type,
						  unsigned long addr,
						  struct mm_struct *mm)
{
	return -ENODEV;
}

static inline u32 macho_camera_client_method(struct macho_camera_client *client, u32 selector,
					     const u64 *in_scalars, u32 in_scalar_cnt,
					     const void *in_struct, size_t in_struct_size,
					     u64 *out_scalars, u32 *io_out_scalar_cnt,
					     void *out_struct, size_t *io_out_struct_size)
{
	return 0xe00002c0U; /* kIOReturnNoDevice */
}

#endif /* IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_VIDEO_DEV) */

#endif /* _LINUX_MACHO_CAMERA_H */
