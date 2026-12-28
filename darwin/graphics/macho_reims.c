// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Native same-kernel dual-ABI Reims IOAccelerator / IOGPU publication,
 * IOSurface DMA-BUF & write-barrier sync FDs, and shared-event FDs.
 */
#include <linux/anon_inodes.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include <linux/minmax.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#if IS_BUILTIN(CONFIG_DRM) && IS_ENABLED(CONFIG_PCI)
#include <drm/drm_drv.h>
#include <drm/drm_file.h>
#endif

#include "macho_ipc_internal.h"
#include "macho_ioregistry.h"
#include "macho_kext_catalog.h"
#include "macho_reims.h"
#include "macho_reims_display.h"
#include "macho_surface.h"
#include "macho_surface_event.h"
#include "macho_unixlib.h"

#define REIMS_SURFACE_SET_ID_MODE		7
#define REIMS_SURFACE_SET_SHAPE			9
#define REIMS_SURFACE_QUERY_LOCK		11
#define REIMS_SURFACE_MODE_WINDOWED		BIT(5)
#define REIMS_SURFACE_MODE_SURFACE2		BIT(14)

#define REIMS_DRAWABLE_SET_SURFACE		1
#define REIMS_DRAWABLE_SET_SWAP_RECT		2
#define REIMS_DRAWABLE_SET_SWAP_INTERVAL		3

#define REIMS_IOGPU_CONFIG			0
#define REIMS_IOGPU_DEVICE_INFO			2
#define REIMS_IOGPU_UNIXLIB_BOOTSTRAP		0x200
#define REIMS_IOGPU_DEVICE_CAPS			0x201
#define REIMS_IOGPU_SURFACE_GET_DMABUF		0x202
#define REIMS_IOGPU_SURFACE_SYNC		0x204
#define REIMS_IOGPU_EVENT_CREATE_FD		0x205
#define REIMS_IOGPU_EVENT_OPEN_FD		0x206
#define REIMS_IOGPU_OPEN_SYNC_FD		0x207
#define REIMS_IOGPU_CONFIG_SIZE			64
#define REIMS_IOGPU_DEVICE_INFO_SIZE		536
#define REIMS_IOGPU_DEDICATED_MEMORY		0x10
#define REIMS_IOGPU_SHARED_MEMORY		0x20

#define REIMS_REGION_MIN_SIZE			SZ_256M
#define REIMS_REGION_MAX_SIZE			SZ_8G
#define REIMS_ENTRY_ID_BASE			0x7400000000000000ULL
#define REIMS_PCI_ENTRY_ID_BASE			0x7600000000000000ULL
#define REIMS_SYNC_BATCH_STACK			16U
#define REIMS_SYNC_BATCH_MAX			512U

#define REIMS_IO_ERROR				0xe00002bcU
#define REIMS_IO_NO_MEMORY			0xe00002bdU
#define REIMS_IO_NO_RESOURCES			0xe00002beU
#define REIMS_IO_BAD_ARGUMENT			0xe00002c2U
#define REIMS_IO_UNSUPPORTED			0xe00002c7U
#define REIMS_IO_VM_ERROR			0xe00002c8U
#define REIMS_IO_NOT_OPEN			0xe00002cdU
#define REIMS_IO_OFFLINE			0xe00002d7U
#define REIMS_IO_NOT_READY			0xe00002d8U
#define REIMS_IO_NOT_FOUND			0xe00002f0U

static_assert(sizeof(struct macho_reims_record) == 96);
static_assert(sizeof(struct macho_reims_direct_publish) == 160);
static_assert(sizeof(struct macho_reims_event_wait_req) == 16);
static_assert(sizeof(struct macho_reims_iogpu_caps) == 168);
static_assert(sizeof(struct macho_reims_surface_dmabuf) == 72);
static_assert(sizeof(struct macho_reims_surface_sync_req) == 8);
static_assert(sizeof(struct macho_reims_surface_sync_batch) == 16);
static_assert(MACHO_REIMS_EVENT_SIGNAL == 0x4008520aU);
static_assert(MACHO_REIMS_PUBLISH_DIRECT == 0x40a0520fU);
static_assert(MACHO_REIMS_EVENT_WAIT == 0x40105210U);
static_assert(MACHO_REIMS_SURFACE_SYNC_IOCTL == 0x40085211U);
static_assert(MACHO_REIMS_SURFACE_SYNC_BATCH == 0xc0105212U);

struct reims_device_state {
	refcount_t refs;
	/* Nest inside the device/IPC locks. Never call out with this held. */
	struct mutex window_lock;
	struct xarray windows;
	struct macho_io_service *service;
	struct macho_io_service *render_provider;
	struct macho_reims_display *display;
	/* The DRM file pins the DRM device, its PCI parent and the driver. */
	struct file *render_file;
	struct drm_device *render_device;
	struct pci_dev *render_pci;
	u64 cookie;
	u64 shared_memory;
	u64 dedicated_memory;
	u64 last_gpu_ops;
	u32 pci_vendor;
	u32 pci_device;
	char name[128];
	bool offline;
};

/* IOAccelDeviceRegion uses signed 16-bit device coordinates. Bounds describe
 * the unclipped surface and are themselves visible when there are no rects.
 */
struct reims_surface_bounds {
	s16 x, y, w, h;
};

struct reims_surface_region {
	u32 count;
	struct reims_surface_bounds bounds;
	struct reims_surface_bounds rects[] __counted_by(count);
};

static_assert(sizeof(struct reims_surface_region) == 12);

/*
 * IOAccel window IDs are local to an accelerator, independent of IOSurface
 * IDs. Each bound client holds a reference. Only Surface2 clients publish
 * the ID, so a drawable cannot keep a closed window discoverable or alias
 * a later generation of the same ID.
 */
struct reims_window {
	struct list_head surfaces;
	refcount_t refs;
	u32 id;
};

struct reims_surface {
	struct list_head link;
	struct reims_surface_region *region;
	u32 mode;
	u32 options;
	u32 framebuffer;
};

struct reims_drawable_binding {
	u64 mode;
	u32 surface_id;
	u32 color_depth_mode;
	u32 face;
	u32 level;
	u32 is_volatile;
	u32 fixed_source;
	u32 scale_options;
	u32 scaled_width;
	u32 scaled_height;
	u32 reserved;
};

struct reims_drawable_config {
	u64 window_mode;
	s32 width, height;
	s32 surface_width, surface_height;
	u32 config_bits;
	u32 status_bits;
	u64 texture_ram;
};

static_assert(sizeof(struct reims_drawable_binding) == 48);
static_assert(sizeof(struct reims_drawable_config) == 40);

struct reims_drawable {
	struct reims_drawable_binding binding;
	u32 x, y, width, height;
	s32 interval, limit;
};

struct macho_reims_client {
	refcount_t refs;
	u32 type;
	struct mm_struct *owner;
	struct reims_device_state *dev;
	struct reims_window *window;
	union {
		struct reims_surface surface;
		struct reims_drawable drawable;
	};
	bool closed;
};

struct reims_iogpu_sync {
	struct xarray writes;
	u32 next_token;
};

struct reims_event_fd_ctx {
	struct macho_endpoint *reference;
	atomic64_t observed;
};

static DEFINE_MUTEX(reims_device_lock);
static struct reims_device_state *reims_active_device;

/* Mirror the Metal bundle installed in the read-only driver layer. */
#define REIMS_BUNDLE_PATH "/System/Library/Extensions/reims-graphics.bundle"
static struct macho_driver_bundle reims_bundle = {
	.value = {
		[MACHO_DRIVER_ID] = "ai.aneesiqbal.reims-graphics",
		[MACHO_DRIVER_NAME] = "reims-graphics",
		[MACHO_DRIVER_TYPE] = "BNDL",
		[MACHO_DRIVER_VERSION] = "1.0.0",
		[MACHO_DRIVER_PATH] = REIMS_BUNDLE_PATH,
		[MACHO_DRIVER_EXECUTABLE] = REIMS_BUNDLE_PATH "/Contents/MacOS/reims-graphics",
	},
};

static u64 reims_next_cookie;
static atomic64_t reims_gpu_ops;
static void reims_render_check_work(struct work_struct *work);
static DECLARE_DEFERRABLE_WORK(reims_render_check, reims_render_check_work);

static void reims_prop_emit_words(u32 *buf, u32 *pos, const void *bytes, size_t len)
{
	u32 nwords = DIV_ROUND_UP(len, sizeof(u32));

	if (!nwords)
		return;
	buf[*pos + nwords - 1] = 0;
	memcpy(&buf[*pos], bytes, len);
	*pos += nwords;
}

static void reims_prop_add_str(u32 *buf, u32 *pos, const char *key,
			       const char *val, bool is_last)
{
	size_t klen = strlen(key) + 1;
	size_t vlen = strlen(val);

	buf[(*pos)++] = MACHO_IO_SERIALIZE_SYMBOL | (u32)klen;
	reims_prop_emit_words(buf, pos, key, klen);
	buf[(*pos)++] = (is_last ? MACHO_IO_SERIALIZE_END : 0U) |
			MACHO_IO_SERIALIZE_STRING | (u32)vlen;
	reims_prop_emit_words(buf, pos, val, vlen);
}

static void reims_prop_add_u64(u32 *buf, u32 *pos, const char *key,
			       u64 val, bool is_last)
{
	size_t klen = strlen(key) + 1;

	buf[(*pos)++] = MACHO_IO_SERIALIZE_SYMBOL | (u32)klen;
	reims_prop_emit_words(buf, pos, key, klen);
	buf[(*pos)++] = (is_last ? MACHO_IO_SERIALIZE_END : 0U) |
			MACHO_IO_SERIALIZE_NUMBER | 64U;
	buf[(*pos)++] = lower_32_bits(val);
	buf[(*pos)++] = upper_32_bits(val);
}

static u64 reims_texture_ram(const struct reims_device_state *dev)
{
	return dev->dedicated_memory ?: dev->shared_memory;
}

static u32 *reims_build_accelerator_props(const struct reims_device_state *dev,
					  u64 util_pct, u64 in_use_bytes,
					  size_t *out_bytes)
{
	static const char perf_key[] = "PerformanceStatistics";
	u64 alloc_bytes = max(dev->shared_memory, in_use_bytes);
	u32 *buf, pos = 0;

	/* 256 words (1 KiB) holds seven strings, VRAM and three counters. */
	buf = kcalloc(256, sizeof(*buf), GFP_KERNEL);
	if (!buf)
		return NULL;

	buf[pos++] = MACHO_IO_SERIALIZE_MAGIC;
	buf[pos++] = MACHO_IO_SERIALIZE_END | MACHO_IO_SERIALIZE_DICTIONARY | 9U;
	reims_prop_add_str(buf, &pos, "IOClass", "RgfxAccelerator", false);
	reims_prop_add_str(buf, &pos, "IOMatchCategory", "IOAccelerator", false);
	/* The provider is backed by the installed graphics bundle. */
	reims_prop_add_str(buf, &pos, "CFBundleIdentifier",
			   reims_bundle.value[MACHO_DRIVER_ID], false);
	reims_prop_add_str(buf, &pos, "MetalPluginName",
			   reims_bundle.value[MACHO_DRIVER_NAME], false);
	reims_prop_add_str(buf, &pos, "MetalPluginClassName", "RgfxMetalDevice", false);
	/* The bundled device implements the GL IR entry points used by the
	 * system's Metal-backed OpenGL renderer. Publish it with the same
	 * lifetime as the accelerator, including statistics refreshes.
	 */
	reims_prop_add_str(buf, &pos, "IOGLBundleName", "AppleMetalOpenGLRenderer", false);
	reims_prop_add_str(buf, &pos, "model", dev->name, false);
	reims_prop_add_u64(buf, &pos, "VRAM,totalMB", reims_texture_ram(dev) / SZ_1M, false);

	buf[pos++] = MACHO_IO_SERIALIZE_SYMBOL | (u32)sizeof(perf_key);
	reims_prop_emit_words(buf, &pos, perf_key, sizeof(perf_key));
	buf[pos++] = MACHO_IO_SERIALIZE_END | MACHO_IO_SERIALIZE_DICTIONARY | 3U;
	reims_prop_add_u64(buf, &pos, "Device Utilization %", util_pct, false);
	reims_prop_add_u64(buf, &pos, "In use system memory", in_use_bytes, false);
	reims_prop_add_u64(buf, &pos, "Alloc system memory", alloc_bytes, true);

	*out_bytes = (size_t)pos * sizeof(*buf);
	return buf;
}

bool macho_reims_available(void)
{
	return READ_ONCE(reims_active_device) != NULL;
}

static void reims_device_put(struct reims_device_state *dev)
{
	if (!dev || !refcount_dec_and_test(&dev->refs))
		return;
	if (dev->display)
		macho_reims_display_put(dev->display);
	if (dev->render_file)
		fput(dev->render_file);
	macho_io_service_put(dev->service);
	macho_io_service_put(dev->render_provider);
	xa_destroy(&dev->windows);
	kfree(dev);
}

static bool reims_render_live(const struct reims_device_state *dev)
{
	lockdep_assert_held(&reims_device_lock);
#if IS_BUILTIN(CONFIG_DRM) && IS_ENABLED(CONFIG_PCI)
	return dev->render_file && READ_ONCE(dev->render_device->registered) &&
	       !drm_dev_is_unplugged(dev->render_device) &&
	       !pci_dev_is_disconnected(dev->render_pci);
#else
	return false;
#endif
}

static void reims_device_disconnect_locked(struct reims_device_state *dev)
{
	lockdep_assert_held(&reims_device_lock);
	if (dev->offline)
		return;
	scoped_guard(mutex, &dev->window_lock)
		WRITE_ONCE(dev->offline, true);
	if (dev == reims_active_device) {
		WRITE_ONCE(reims_active_device, NULL);
		macho_driver_bundle_put(&reims_bundle);
		cancel_delayed_work(&reims_render_check);
	}
	if (dev->service)
		macho_io_service_terminate(dev->service);
	if (dev->display)
		macho_reims_display_disconnect(dev->display);
	if (dev->render_file) {
		fput(dev->render_file);
		dev->render_file = NULL;
		dev->render_device = NULL;
		dev->render_pci = NULL;
	}
	if (dev->render_provider)
		macho_io_service_terminate(dev->render_provider);
}

static void reims_render_check_work(struct work_struct *work)
{
	struct reims_device_state *drop = NULL;
	u64 in_use = 0;

	macho_surface_memory_stats(&in_use, NULL);
	scoped_guard(mutex, &reims_device_lock) {
		struct reims_device_state *dev = reims_active_device;

		if (!dev)
			return;
		if (!dev->render_provider || reims_render_live(dev)) {
			u64 ops = (u64)atomic64_read(&reims_gpu_ops);
			u64 delta = ops >= dev->last_gpu_ops ?
				    ops - dev->last_gpu_ops : 0;
			u64 util = delta ?
				   clamp_t(u64, DIV_ROUND_UP_ULL(delta, 4), 1, 100) : 0;
			size_t prop_bytes = 0;
			u32 *props;

			dev->last_gpu_ops = ops;
			if (dev->service) {
				props = reims_build_accelerator_props(dev, util, in_use,
								      &prop_bytes);
				if (props) {
					(void)macho_io_accelerator_set_properties(dev->service,
										 props,
										 prop_bytes);
					kfree(props);
				}
			}
			schedule_delayed_work(&reims_render_check, HZ);
			return;
		}
		reims_device_disconnect_locked(dev);
		drop = dev;
	}
	reims_device_put(drop);
}

struct macho_reims_client *macho_reims_get(struct macho_reims_client *client)
{
	if (client)
		refcount_inc(&client->refs);
	return client;
}

static void reims_window_detach(struct macho_reims_client *client)
{
	struct reims_window *window = client->window;

	lockdep_assert_held(&client->dev->window_lock);
	if (!window)
		return;
	client->window = NULL;
	if (client->type == MACHO_REIMS_SURFACE2_TYPE) {
		list_del(&client->surface.link);
		if (list_empty(&window->surfaces))
			xa_erase(&client->dev->windows, window->id);
	}
	if (refcount_dec_and_test(&window->refs))
		kfree(window);
}

void macho_reims_close(struct macho_reims_client *client)
{
	if (!client)
		return;
	if (client->type == MACHO_REIMS_IOGPU_TYPE) {
		WRITE_ONCE(client->closed, true);
		return;
	}
	guard(mutex)(&client->dev->window_lock);
	WRITE_ONCE(client->closed, true);
	reims_window_detach(client);
}

void macho_reims_put(struct macho_reims_client *client)
{
	if (!client || !refcount_dec_and_test(&client->refs))
		return;
	if (!client->closed)
		macho_reims_close(client);
	if (client->type == MACHO_REIMS_SURFACE2_TYPE)
		kfree(client->surface.region);
	reims_device_put(client->dev);
	mmdrop(client->owner);
	kfree(client);
}

u32 macho_reims_client_type(const struct macho_reims_client *client)
{
	return client->type;
}

struct macho_io_service *macho_reims_service(struct macho_reims_client *client)
{
	if (!client || READ_ONCE(client->closed) || READ_ONCE(client->dev->offline))
		return NULL;
	return macho_io_service_get(client->dev->service);
}

struct macho_reims_client *macho_reims_open(u64 cookie, u32 type, struct mm_struct *owner)
{
	struct macho_reims_client *client;
	struct reims_device_state *dev;

	if (type != MACHO_REIMS_IOGPU_TYPE && type != MACHO_REIMS_GL_DRAWABLE_TYPE &&
	    type != MACHO_REIMS_SURFACE2_TYPE)
		return ERR_PTR(-EOPNOTSUPP);
	if (!owner)
		return ERR_PTR(-EINVAL);

	client = kzalloc_obj(*client, GFP_KERNEL_ACCOUNT);
	if (!client)
		return ERR_PTR(-ENOMEM);

	scoped_guard(mutex, &reims_device_lock) {
		dev = reims_active_device;
		if (!dev || dev->cookie != cookie || dev->offline) {
			kfree(client);
			return ERR_PTR(-ENODEV);
		}
		refcount_inc(&dev->refs);
	}

	refcount_set(&client->refs, 1);
	client->type = type;
	client->owner = owner;
	mmgrab(owner);
	client->dev = dev;
	return client;
}

static int reims_event_mmap_prepare(struct vm_area_desc *desc)
{
	struct reims_event_fd_ctx *ctx = desc->file->private_data;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(ctx->reference);
	struct file *backing = macho_surface_event_value_file(event);
	int error = -EINVAL;

	if (!desc->pgoff && desc->end - desc->start == PAGE_SIZE &&
	    vma_desc_test(desc, VMA_MAYSHARE_BIT) && !vma_desc_test(desc, VMA_WRITE_BIT) &&
	    !vma_desc_test(desc, VMA_EXEC_BIT)) {
		vma_desc_clear_flags(desc, VMA_MAYWRITE_BIT, VMA_MAYEXEC_BIT);
		vma_desc_set_flags(desc, VMA_DONTEXPAND_BIT, VMA_DONTDUMP_BIT);
		error = backing->f_op->mmap_prepare(desc);
	}
	fput(backing);
	return error;
}

static ssize_t reims_event_file_read(struct file *file, char __user *buf,
				     size_t count, loff_t *ppos)
{
	struct reims_event_fd_ctx *ctx = file->private_data;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(ctx->reference);
	u64 val;

	if (count < sizeof(val))
		return -EINVAL;
	val = macho_surface_event_read(event);
	atomic64_set(&ctx->observed, val);
	return copy_to_user(buf, &val, sizeof(val)) ? -EFAULT : sizeof(val);
}

static __poll_t reims_event_file_poll(struct file *file, poll_table *wait)
{
	struct reims_event_fd_ctx *ctx = file->private_data;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(ctx->reference);

	return macho_surface_event_poll(event, file, wait, atomic64_read(&ctx->observed));
}

static long reims_event_file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct reims_event_fd_ctx *ctx = file->private_data;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(ctx->reference);

	if (cmd == MACHO_REIMS_EVENT_SIGNAL) {
		u64 value;

		if (copy_from_user(&value, (void __user *)arg, sizeof(value)))
			return -EFAULT;
		atomic64_inc(&reims_gpu_ops);
		return macho_surface_event_publish(event, value);
	}
	if (cmd == MACHO_REIMS_EVENT_WAIT) {
		struct macho_reims_event_wait_req req;
		int err;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		err = macho_surface_event_wait_value(event, req.target_value, req.timeout_ms);
		if (!err)
			atomic64_set(&ctx->observed, macho_surface_event_read(event));
		return err;
	}
	return -ENOTTY;
}

static int reims_event_file_release(struct inode *inode, struct file *file)
{
	struct reims_event_fd_ctx *ctx = file->private_data;

	if (ctx) {
		macho_send_drop(ctx->reference);
		kfree(ctx);
	}
	return 0;
}

static const struct file_operations reims_event_file_ops = {
	.read = reims_event_file_read,
	.poll = reims_event_file_poll,
	.mmap_prepare = reims_event_mmap_prepare,
	.unlocked_ioctl = reims_event_file_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.release = reims_event_file_release,
};

static struct file *reims_event_file(struct macho_endpoint *reference)
{
	struct macho_surface_event *event = macho_surface_event_from_endpoint(reference);
	struct reims_event_fd_ctx *ctx;
	struct file *backing, *file;

	ctx = kzalloc_obj(*ctx, GFP_KERNEL_ACCOUNT);
	if (!ctx)
		return ERR_PTR(-ENOMEM);
	backing = macho_surface_event_value_file(event);
	file = alloc_file_clone(backing, O_RDONLY, &reims_event_file_ops);
	fput(backing);
	if (IS_ERR(file)) {
		kfree(ctx);
		return file;
	}
	ctx->reference = macho_send_hold(reference);
	atomic64_set(&ctx->observed, macho_surface_event_read(event));
	file->private_data = ctx;
	return file;
}

static int reims_iogpu_sync_release(struct inode *inode, struct file *file)
{
	struct reims_iogpu_sync *sync = file->private_data;
	struct macho_surface_write *write;
	unsigned long index;

	xa_for_each(&sync->writes, index, write)
		macho_surface_end_write(write, false);
	xa_destroy(&sync->writes);
	kfree(sync);
	return 0;
}

static long reims_iogpu_sync_one(struct reims_iogpu_sync *sync, struct mm_struct *mm,
				 u32 *surface_id, u32 mode,
				 struct macho_surface_write **out_reserved)
{
	struct macho_surface_backing *backing;
	struct macho_surface_write *write;
	u32 token;
	int err;

	*out_reserved = NULL;
	if (mode == MACHO_REIMS_SURFACE_SYNC_FINISH_WRITE ||
	    mode == MACHO_REIMS_SURFACE_SYNC_CANCEL_WRITE) {
		write = xa_erase(&sync->writes, *surface_id);
		if (!write)
			return -ENOENT;
		if (mode == MACHO_REIMS_SURFACE_SYNC_FINISH_WRITE)
			atomic64_inc(&reims_gpu_ops);
		return macho_surface_end_write(write,
					       mode == MACHO_REIMS_SURFACE_SYNC_FINISH_WRITE);
	}

	backing = macho_surface_lookup_mm(mm, *surface_id);
	if (!backing)
		return -ENOENT;

	if (mode == MACHO_REIMS_SURFACE_SYNC_BEGIN_WRITE ||
	    mode == MACHO_REIMS_SURFACE_SYNC_BEGIN_DEFERRED_WRITE) {
		bool deferred = mode == MACHO_REIMS_SURFACE_SYNC_BEGIN_DEFERRED_WRITE;

		write = macho_surface_begin_write(backing, sync, deferred);
		macho_surface_put(backing);
		if (IS_ERR(write))
			return PTR_ERR(write);
		err = xa_alloc_cyclic(&sync->writes, &token, write,
				      XA_LIMIT(1, INT_MAX), &sync->next_token,
				      GFP_KERNEL_ACCOUNT);
		if (err < 0) {
			macho_surface_end_write(write, false);
			return err;
		}
		*surface_id = token;
		*out_reserved = write;
		return token;
	}

	err = macho_surface_iogpu_sync(backing, sync, mode);
	macho_surface_put(backing);
	return err;
}

static void reims_iogpu_sync_rollback(struct reims_iogpu_sync *sync,
				      const struct macho_reims_surface_sync_req *entries,
				      struct macho_surface_write * const *reserved,
				      u32 count)
{
	for (u32 i = 0; i < count; i++) {
		struct macho_surface_write *write = reserved[i];

		if (!write)
			continue;
		if (xa_cmpxchg(&sync->writes, entries[i].surface_id,
			       write, NULL, GFP_KERNEL) == write)
			macho_surface_end_write(write, false);
	}
}

static long reims_iogpu_sync_batch(struct reims_iogpu_sync *sync, void __user *argp)
{
	struct macho_reims_surface_sync_batch __user *ubatch = argp;
	struct macho_reims_surface_sync_batch batch;
	struct macho_reims_surface_sync_req stack_entries[REIMS_SYNC_BATCH_STACK];
	struct macho_surface_write *stack_reserved[REIMS_SYNC_BATCH_STACK] = {};
	struct macho_reims_surface_sync_req *heap_entries __free(kvfree) = NULL;
	struct macho_surface_write **heap_reserved __free(kvfree) = NULL;
	struct macho_reims_surface_sync_req *entries = stack_entries;
	struct macho_surface_write **reserved = stack_reserved;
	struct mm_struct *mm = current->mm;
	void __user *uentries;
	size_t bytes;
	bool any_begin = false;

	if (!mm)
		return -EINVAL;
	if (copy_from_user(&batch, ubatch, sizeof(batch)))
		return -EFAULT;
	if (!batch.count)
		return 0;
	if (batch.count > REIMS_SYNC_BATCH_MAX)
		return -EINVAL;

	if (batch.count > REIMS_SYNC_BATCH_STACK) {
		heap_entries = kvmalloc_array(batch.count, sizeof(*entries),
					      GFP_KERNEL_ACCOUNT);
		heap_reserved = kvcalloc(batch.count, sizeof(*reserved),
					 GFP_KERNEL_ACCOUNT);
		if (!heap_entries || !heap_reserved)
			return -ENOMEM;
		entries = heap_entries;
		reserved = heap_reserved;
	}

	bytes = (size_t)batch.count * sizeof(*entries);
	uentries = u64_to_user_ptr(batch.entries_ptr);
	if (copy_from_user(entries, uentries, bytes))
		return -EFAULT;

	for (u32 i = 0; i < batch.count; i++) {
		u32 mode = entries[i].mode;
		long ret;

		if (mode == MACHO_REIMS_SURFACE_SYNC_FINISH_WRITE ||
		    mode == MACHO_REIMS_SURFACE_SYNC_CANCEL_WRITE) {
			u32 tok = entries[i].surface_id;

			for (u32 j = 0; j < i; j++) {
				if (reserved[j] && entries[j].surface_id == tok) {
					reserved[j] = NULL;
					break;
				}
			}
		}

		ret = reims_iogpu_sync_one(sync, mm, &entries[i].surface_id,
					   mode, &reserved[i]);
		if (ret < 0) {
			reims_iogpu_sync_rollback(sync, entries, reserved, i);
			(void)put_user(i, &ubatch->failed_index);
			return ret;
		}
		if (reserved[i])
			any_begin = true;
	}

	if (any_begin && copy_to_user(uentries, entries, bytes)) {
		reims_iogpu_sync_rollback(sync, entries, reserved, batch.count);
		return -EFAULT;
	}
	return 0;
}

static long reims_iogpu_sync_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct reims_iogpu_sync *sync = file->private_data;

	if (cmd == MACHO_REIMS_SURFACE_SYNC_BATCH)
		return reims_iogpu_sync_batch(sync, (void __user *)arg);
	if (cmd == MACHO_REIMS_SURFACE_SYNC_IOCTL) {
		struct macho_reims_surface_sync_req req;
		struct macho_surface_write *reserved;

		if (!current->mm)
			return -EINVAL;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return reims_iogpu_sync_one(sync, current->mm, &req.surface_id,
					    req.mode, &reserved);
	}
	return -ENOTTY;
}

static const struct file_operations reims_iogpu_sync_fops = {
	.owner = THIS_MODULE,
	.release = reims_iogpu_sync_release,
	.unlocked_ioctl = reims_iogpu_sync_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static u32 reims_window_bind(struct macho_reims_client *client, u32 id)
{
	struct reims_device_state *dev = client->dev;
	bool publish = client->type == MACHO_REIMS_SURFACE2_TYPE;
	struct reims_window *window;

	lockdep_assert_held(&dev->window_lock);
	window = xa_load(&dev->windows, id);
	if (window) {
		if (window == client->window)
			return 0;
		refcount_inc(&window->refs);
	} else {
		if (!publish)
			return REIMS_IO_BAD_ARGUMENT;
		window = kzalloc_obj(*window, GFP_KERNEL_ACCOUNT);
		if (!window)
			return REIMS_IO_NO_MEMORY;
		INIT_LIST_HEAD(&window->surfaces);
		refcount_set(&window->refs, 1);
		window->id = id;
		if (xa_insert(&dev->windows, id, window, GFP_KERNEL_ACCOUNT)) {
			kfree(window);
			return REIMS_IO_NO_MEMORY;
		}
	}

	/*
	 * Commit after lookup/allocation succeeds. The newest Surface2 peer
	 * takes precedence until it leaves. Repeating SetIDMode on the same
	 * ID or updating a peer's clip does not change that order.
	 */
	reims_window_detach(client);
	client->window = window;
	if (publish)
		list_add(&client->surface.link, &window->surfaces);
	return 0;
}

static u32 reims_surface2_method(struct macho_reims_client *client,
				 const struct macho_reims_record *request,
				 const void *input)
{
	struct reims_surface_region *region __free(kfree) = NULL;
	struct reims_surface *surface = &client->surface;
	u32 status;

	/* Copy the entire clip before taking the device's window lock. */
	if (request->selector == REIMS_SURFACE_SET_SHAPE) {
		u32 count;

		if (request->scalar_count != 2 || request->scalar_capacity ||
		    request->struct_capacity || request->struct_size < sizeof(*region))
			return REIMS_IO_BAD_ARGUMENT;
		count = get_unaligned((const u32 *)input);
		if (request->struct_size != struct_size(region, rects, count))
			return REIMS_IO_BAD_ARGUMENT;
		region = kmemdup(input, request->struct_size, GFP_KERNEL_ACCOUNT);
		if (!region)
			return REIMS_IO_NO_MEMORY;
	}

	guard(mutex)(&client->dev->window_lock);
	if (client->closed)
		return REIMS_IO_NOT_OPEN;
	if (client->dev->offline)
		return REIMS_IO_OFFLINE;
	switch (request->selector) {
	case REIMS_SURFACE_SET_ID_MODE:
		if (request->scalar_count != 2 || request->struct_size ||
		    request->scalar_capacity || request->struct_capacity)
			return REIMS_IO_BAD_ARGUMENT;
		if (!(request->scalars[1] & REIMS_SURFACE_MODE_WINDOWED))
			return REIMS_IO_ERROR;
		status = reims_window_bind(client, request->scalars[0]);
		if (!status)
			surface->mode = request->scalars[1];
		return status;
	case REIMS_SURFACE_SET_SHAPE:
		/* Shape can precede ID binding and belongs to this peer. */
		surface->options = request->scalars[0];
		surface->framebuffer = request->scalars[1];
		swap(surface->region, region);
		return 0;
	case REIMS_SURFACE_QUERY_LOCK:
		if (request->scalar_count || request->struct_size ||
		    request->scalar_capacity || request->struct_capacity)
			return REIMS_IO_BAD_ARGUMENT;
		/* No lock can be held until the backing and lock methods exist. */
		return 0;
	default:
		return REIMS_IO_UNSUPPORTED;
	}
}

static u32 reims_drawable_set_surface(struct macho_reims_client *client,
				      const struct reims_drawable_binding *binding,
				      struct macho_reims_record *reply, void *output)
{
	struct reims_device_state *dev = client->dev;
	struct reims_drawable_config config = {};
	const struct reims_surface *surface;
	u32 status;

	status = reims_window_bind(client, binding->surface_id);
	if (status)
		return status;

	client->drawable.binding = *binding;
	surface = list_first_entry(&client->window->surfaces, struct reims_surface, link);
	config.window_mode = surface->mode & ~REIMS_SURFACE_MODE_SURFACE2;
	/*
	 * Unscaled windows use the unclipped bounds for both extents. An
	 * explicit empty shape has a minimum extent of one, while a peer
	 * that has never set a shape reports zero. Preserve the requested
	 * scaling parameters for future backing/scale support. Leave unknown
	 * config and status bits clear until the driver can publish them.
	 */
	if (surface->region) {
		const struct reims_surface_bounds *bounds = &surface->region->bounds;

		config.width = max_t(s32, bounds->w, 1);
		config.height = max_t(s32, bounds->h, 1);
		config.surface_width = config.width;
		config.surface_height = config.height;
	}
	config.texture_ram = reims_texture_ram(dev);
	memcpy(output, &config, sizeof(config));
	reply->struct_size = sizeof(config);
	return 0;
}

static u32 reims_drawable_method(struct macho_reims_client *client,
				 const struct macho_reims_record *request, const void *input,
				 struct macho_reims_record *reply, void *output)
{
	struct reims_drawable *drawable = &client->drawable;

	guard(mutex)(&client->dev->window_lock);
	if (client->closed)
		return REIMS_IO_NOT_OPEN;
	if (client->dev->offline)
		return REIMS_IO_OFFLINE;
	switch (request->selector) {
	case REIMS_DRAWABLE_SET_SURFACE:
		if (request->scalar_count || request->scalar_capacity ||
		    request->struct_size != sizeof(drawable->binding) ||
		    request->struct_capacity != sizeof(struct reims_drawable_config))
			return REIMS_IO_BAD_ARGUMENT;
		return reims_drawable_set_surface(client, input, reply, output);
	/* Swap state belongs to the drawable, even before its first binding.
	 * Applying damage and pacing awaits presentation support.
	 */
	case REIMS_DRAWABLE_SET_SWAP_RECT:
		if (request->scalar_count != 4 || request->scalar_capacity ||
		    request->struct_size || request->struct_capacity)
			return REIMS_IO_BAD_ARGUMENT;
		drawable->x = request->scalars[0];
		drawable->y = request->scalars[1];
		drawable->width = request->scalars[2];
		drawable->height = request->scalars[3];
		return 0;
	case REIMS_DRAWABLE_SET_SWAP_INTERVAL:
		if (request->scalar_count != 2 || request->scalar_capacity ||
		    request->struct_size || request->struct_capacity)
			return REIMS_IO_BAD_ARGUMENT;
		drawable->interval = (s32)request->scalars[0];
		drawable->limit = (s32)request->scalars[1];
		return 0;
	default:
		return REIMS_IO_UNSUPPORTED;
	}
}

u32 macho_reims_method(struct macho_reims_client *client, struct macho_ipc *ipc,
		       const struct macho_reims_record *request, const void *input,
		       struct macho_reims_record *reply, void *output)
{
	const struct reims_device_state *dev;

	if (!client || client->owner != current->mm || READ_ONCE(client->closed))
		return REIMS_IO_NOT_OPEN;
	dev = client->dev;
	if (READ_ONCE(dev->offline))
		return REIMS_IO_OFFLINE;
	if (client->type == MACHO_REIMS_SURFACE2_TYPE)
		return reims_surface2_method(client, request, input);
	if (client->type == MACHO_REIMS_GL_DRAWABLE_TYPE)
		return reims_drawable_method(client, request, input, reply, output);

	switch (request->selector) {
	case REIMS_IOGPU_UNIXLIB_BOOTSTRAP: {
		char relpath[DARWIN_UNIXLIB_PATH_MAX] = {};
		struct darwin_unixlib_boot boot = {};
		int err;

		if (request->scalar_count || request->scalar_capacity ||
		    request->struct_size >= sizeof(relpath) ||
		    request->struct_capacity != sizeof(boot))
			return REIMS_IO_BAD_ARGUMENT;
		if (request->struct_size) {
			memcpy(relpath, input, request->struct_size);
			relpath[request->struct_size] = '\0';
			if (strstr(relpath, ".."))
				return REIMS_IO_BAD_ARGUMENT;
		}
		err = darwin_unixlib_bootstrap(relpath[0] ? relpath : NULL, &boot);
		if (err)
			return err == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_NOT_READY;
		memcpy(output, &boot, sizeof(boot));
		reply->struct_size = sizeof(boot);
		return 0;
	}
	case REIMS_IOGPU_DEVICE_CAPS: {
		struct macho_reims_iogpu_caps caps = {
			.abi_version = MACHO_REIMS_ABI_VERSION,
			.flags = 1U,
			.registry_id = dev->cookie,
			.shared_memory = dev->shared_memory,
			.dedicated_memory = dev->dedicated_memory,
			.pci_vendor = dev->pci_vendor,
			.pci_device = dev->pci_device,
		};

		if (request->scalar_count || request->scalar_capacity || request->struct_size ||
		    request->struct_capacity != sizeof(caps))
			return REIMS_IO_BAD_ARGUMENT;
		strscpy(caps.name, dev->name, sizeof(caps.name));
		memcpy(output, &caps, sizeof(caps));
		reply->struct_size = sizeof(caps);
		return 0;
	}
	case REIMS_IOGPU_SURFACE_GET_DMABUF: {
		struct macho_reims_surface_dmabuf info = {};
		const struct macho_surface_layout *layout;
		struct macho_surface_backing *backing;
		u64 modifier = 0;
		u32 gpu_pitch = 0, flags = 0;
		int fd;

		if (request->scalar_count != 1 || request->scalar_capacity ||
		    request->struct_size || request->struct_capacity != sizeof(info) ||
		    request->scalars[0] > U32_MAX)
			return REIMS_IO_BAD_ARGUMENT;
		backing = macho_surface_lookup_mm(current->mm, (u32)request->scalars[0]);
		if (!backing)
			return REIMS_IO_NOT_FOUND;
		fd = macho_surface_get_dmabuf_fd(backing, &gpu_pitch, &modifier, &flags);
		if (fd < 0) {
			macho_surface_put(backing);
			return fd == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_VM_ERROR;
		}
		layout = macho_surface_info(backing, &info.surface_id, &info.generation);
		info.dmabuf_fd = fd;
		info.alloc_size = layout->alloc_size;
		info.drm_modifier = modifier;
		info.width = (u32)layout->width;
		info.height = (u32)layout->height;
		info.bytes_per_row = (u32)layout->bytes_per_row;
		info.gpu_pitch = gpu_pitch;
		info.pixel_format = layout->pixel_format;
		info.bytes_per_element = layout->bytes_per_element;
		info.element_width = layout->element_width;
		info.element_height = layout->element_height;
		info.flags = flags;
		macho_surface_put(backing);
		memcpy(output, &info, sizeof(info));
		reply->struct_size = sizeof(info);
		return 0;
	}
	case REIMS_IOGPU_SURFACE_SYNC: {
		struct macho_surface_backing *backing;
		int err;

		if (request->scalar_count != 2 || request->scalar_capacity ||
		    request->struct_size || request->struct_capacity ||
		    request->scalars[0] > U32_MAX || request->scalars[1] > U32_MAX)
			return REIMS_IO_BAD_ARGUMENT;
		backing = macho_surface_lookup_mm(current->mm, (u32)request->scalars[0]);
		if (!backing)
			return REIMS_IO_NOT_FOUND;
		err = macho_surface_iogpu_sync(backing, NULL, (u32)request->scalars[1]);
		if (!err)
			atomic64_inc(&reims_gpu_ops);
		macho_surface_put(backing);
		return err ? REIMS_IO_BAD_ARGUMENT : 0;
	}
	case REIMS_IOGPU_EVENT_CREATE_FD: {
		struct macho_endpoint *reference = NULL;
		u64 created[2] = {};
		int err, fd;

		if (request->scalar_count != 1 || request->scalar_capacity != 3 ||
		    request->struct_size || request->struct_capacity ||
		    request->scalars[0] != 0)
			return REIMS_IO_BAD_ARGUMENT;
		scoped_guard(mutex, &ipc->lock) {
			err = macho_surface_event_create(ipc, 0, created);
			if (!err)
				reference = macho_surface_event_hold(ipc, (u32)created[0]);
		}
		if (err || !reference)
			return err == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_NO_RESOURCES;
		fd = FD_ADD(O_CLOEXEC, reims_event_file(reference));
		if (fd < 0) {
			scoped_guard(mutex, &ipc->lock) {
				struct macho_ipc_port *right = macho_port_find(ipc, (u32)created[0]);

				if (right && right->endpoint == reference)
					macho_port_remove(ipc, right, (u32)created[0]);
			}
			macho_send_drop(reference);
			return fd == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_NO_RESOURCES;
		}
		macho_send_drop(reference);
		reply->scalar_count = 3;
		reply->scalars[0] = created[0];
		reply->scalars[1] = (u64)fd;
		reply->scalars[2] = created[1];
		return 0;
	}
	case REIMS_IOGPU_EVENT_OPEN_FD: {
		struct macho_endpoint *reference;
		struct macho_surface_event *event;
		u64 current_val;
		int fd;

		if (request->scalar_count != 1 || request->scalar_capacity != 2 ||
		    request->struct_size || request->struct_capacity ||
		    request->scalars[0] > U32_MAX)
			return REIMS_IO_BAD_ARGUMENT;
		scoped_guard(mutex, &ipc->lock)
			reference = macho_surface_event_hold(ipc, (u32)request->scalars[0]);
		if (!reference)
			return REIMS_IO_BAD_ARGUMENT;
		event = macho_surface_event_from_endpoint(reference);
		if (macho_surface_event_options(event)) {
			macho_send_drop(reference);
			return REIMS_IO_UNSUPPORTED;
		}
		current_val = macho_surface_event_read(event);
		fd = FD_ADD(O_CLOEXEC, reims_event_file(reference));
		macho_send_drop(reference);
		if (fd < 0)
			return fd == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_NO_RESOURCES;
		reply->scalar_count = 2;
		reply->scalars[0] = (u64)fd;
		reply->scalars[1] = current_val;
		return 0;
	}
	case REIMS_IOGPU_OPEN_SYNC_FD: {
		struct reims_iogpu_sync *sync;
		int fd;

		if (request->scalar_count || request->scalar_capacity != 1 ||
		    request->struct_size || request->struct_capacity)
			return REIMS_IO_BAD_ARGUMENT;
		sync = kmalloc_obj(*sync, GFP_KERNEL_ACCOUNT);
		if (!sync)
			return REIMS_IO_NO_MEMORY;
		xa_init_flags(&sync->writes, XA_FLAGS_ALLOC1);
		sync->next_token = 1;
		fd = anon_inode_getfd("[reims-iogpu-sync]", &reims_iogpu_sync_fops,
				      sync, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			kfree(sync);
			return fd == -ENOMEM ? REIMS_IO_NO_MEMORY : REIMS_IO_NO_RESOURCES;
		}
		reply->scalar_count = 1;
		reply->scalars[0] = (u64)fd;
		return 0;
	}
	default:
		break;
	}

	if (request->scalar_count || request->scalar_capacity || request->struct_size)
		return REIMS_IO_UNSUPPORTED;
	if (request->selector == REIMS_IOGPU_CONFIG &&
	    request->struct_capacity == REIMS_IOGPU_CONFIG_SIZE) {
		memset(output, 0, REIMS_IOGPU_CONFIG_SIZE);
		put_unaligned_le64(dev->dedicated_memory, output + REIMS_IOGPU_DEDICATED_MEMORY);
		put_unaligned_le64(dev->shared_memory, output + REIMS_IOGPU_SHARED_MEMORY);
	} else if (request->selector == REIMS_IOGPU_DEVICE_INFO &&
		   request->struct_capacity == REIMS_IOGPU_DEVICE_INFO_SIZE) {
		memset(output, 0, REIMS_IOGPU_DEVICE_INFO_SIZE);
	} else {
		return REIMS_IO_UNSUPPORTED;
	}
	reply->struct_size = request->struct_capacity;
	return 0;
}

static long reims_publish_direct(unsigned long arg)
{
	static const char * const classes[] = {
		"RgfxAccelerator", "IOGPU", "IOAccelerator", "IOService", "IORegistryEntry", "OSObject",
	};
	struct macho_reims_direct_publish pub;
	struct macho_io_service_description description = {
		.name = classes[0],
		.classes = classes,
		.class_count = ARRAY_SIZE(classes),
		.backend_kind = MACHO_PORT_IO_REIMS_ACCELERATOR,
	};
	struct reims_device_state *dev;
	struct macho_io_service *service = NULL, *provider = NULL;
	struct macho_reims_display *display = NULL;
	struct file *render_file = NULL;
	struct drm_device *drm_dev = NULL;
	struct pci_dev *pci = NULL;
	u64 shared_memory, serial, in_use_bytes = 0;
	size_t props_bytes = 0;
	u32 *props_words = NULL;
	int err;

	if (copy_from_user(&pub, (void __user *)arg, sizeof(pub)))
		return -EFAULT;
	if (pub.abi_version != MACHO_REIMS_ABI_VERSION || !pub.name[0] ||
	    !memchr(pub.name, '\0', sizeof(pub.name)))
		return -EINVAL;

	if (pub.render_fd >= 0) {
#if IS_BUILTIN(CONFIG_DRM) && IS_ENABLED(CONFIG_PCI)
		CLASS(fd, node)(pub.render_fd);
		if (fd_empty(node))
			return -EBADF;
		drm_dev = drm_file_render_device(fd_file(node));
		if (IS_ERR(drm_dev))
			return PTR_ERR(drm_dev);
		if (!drm_dev->dev || !dev_is_pci(drm_dev->dev))
			return -EOPNOTSUPP;
		pci = to_pci_dev(drm_dev->dev);
		if (pci->class >> 16 != PCI_BASE_CLASS_DISPLAY &&
		    pci->class >> 8 != PCI_CLASS_NOT_DEFINED_VGA)
			return -EOPNOTSUPP;
		if (!READ_ONCE(drm_dev->registered) || drm_dev_is_unplugged(drm_dev) ||
		    pci_dev_is_disconnected(pci))
			return -ENODEV;
		render_file = get_file(fd_file(node));
#else
		return -EOPNOTSUPP;
#endif
	}

	shared_memory = clamp_t(u64, PAGE_ALIGN(pub.shared_memory ?: SZ_512M),
				REIMS_REGION_MIN_SIZE, REIMS_REGION_MAX_SIZE);

	dev = kzalloc_obj(*dev, GFP_KERNEL_ACCOUNT);
	if (!dev) {
		if (render_file)
			fput(render_file);
		return -ENOMEM;
	}

	refcount_set(&dev->refs, 1);
	mutex_init(&dev->window_lock);
	xa_init(&dev->windows);
	dev->render_file = render_file;
	dev->render_device = drm_dev;
	dev->render_pci = pci;
	dev->shared_memory = shared_memory;
	dev->dedicated_memory = pub.dedicated_memory;
	strscpy(dev->name, pub.name, sizeof(dev->name));
	dev->pci_vendor = pci ? pci->vendor : pub.pci_vendor;
	dev->pci_device = pci ? pci->device : pub.pci_device;

	dev->display = macho_reims_display_create();
	if (!dev->display) {
		err = -ENOMEM;
		goto err_dev;
	}
	err = macho_reims_display_enable(dev->display);
	if (err)
		goto err_display;

	macho_surface_memory_stats(&in_use_bytes, NULL);
	props_words = reims_build_accelerator_props(dev, 0, in_use_bytes, &props_bytes);
	if (!props_words) {
		err = -ENOMEM;
		goto err_display;
	}
	description.properties = props_words;
	description.properties_size = props_bytes;

	scoped_guard(mutex, &reims_device_lock) {
		if (reims_active_device) {
			err = -EBUSY;
			goto err_display;
		}
		if (dev->render_file && !reims_render_live(dev)) {
			err = -ENODEV;
			goto err_display;
		}
		serial = ++reims_next_cookie;
		dev->cookie = REIMS_ENTRY_ID_BASE + serial;
		dev->last_gpu_ops = (u64)atomic64_read(&reims_gpu_ops);
		description.entry_id = dev->cookie;
		description.backend_cookie = dev->cookie;
		if (pci) {
			description.parent_id = REIMS_PCI_ENTRY_ID_BASE + serial;
			provider = macho_io_pci_service_create(description.parent_id, pci,
							       dev->name);
			if (IS_ERR(provider)) {
				err = PTR_ERR(provider);
				provider = NULL;
				goto err_display;
			}
		}
		service = macho_io_service_create(&description);
		if (IS_ERR(service)) {
			err = PTR_ERR(service);
			service = NULL;
			goto err_provider;
		}
		if (provider) {
			err = macho_io_service_register(provider);
			if (err)
				goto err_service;
		}
		err = macho_io_service_register(service);
		if (err)
			goto err_service;

		dev->render_provider = provider;
		dev->service = service;
		macho_driver_bundle_get(&reims_bundle);
		WRITE_ONCE(reims_active_device, dev);
		display = macho_reims_display_get(dev->display);
		macho_reims_display_publish(display, service, (u16)dev->pci_vendor,
					    (u16)dev->pci_device);
		mod_delayed_work(system_percpu_wq, &reims_render_check, HZ);
	}
	kfree(props_words);

	if (display) {
		macho_reims_display_wait_ready(display);
		macho_reims_display_put(display);
	}
	return 0;

err_service:
	macho_io_service_put(service);
err_provider:
	if (provider) {
		macho_io_service_terminate(provider);
		macho_io_service_put(provider);
	}
err_display:
	kfree(props_words);
	macho_reims_display_disconnect(dev->display);
err_dev:
	reims_device_put(dev);
	return err;
}

struct macho_reims_display *macho_reims_display_for_service(u64 cookie)
{
	struct reims_device_state *dev;

	guard(mutex)(&reims_device_lock);
	dev = reims_active_device;
	if (!dev || dev->cookie != cookie || dev->offline)
		return NULL;
	return macho_reims_display_get(dev->display);
}

static long reims_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (cmd == MACHO_REIMS_PUBLISH_DIRECT)
		return reims_publish_direct(arg);
	return -ENOTTY;
}

static const struct file_operations reims_dev_ops = {
	.owner = THIS_MODULE,
	.open = nonseekable_open,
	.unlocked_ioctl = reims_dev_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice reims_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "macho-reims",
	.fops = &reims_dev_ops,
	.mode = 0600,
};

static int __init macho_reims_init(void)
{
	return misc_register(&reims_device);
}
device_initcall(macho_reims_init);
