// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin IOKit Camera <-> Linux V4L2 video capture bridge
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/device.h>
#include <linux/dma-buf.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/iosys-map.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/macho_camera.h>
#include <linux/macho_sandbox.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/moduleparam.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/pm_runtime.h>
#include <linux/poll.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/usb.h>
#include <linux/userfaultfd_k.h>
#include <linux/videodev2.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#if IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_VIDEO_DEV)

#include <media/v4l2-dev.h>
#include <media/v4l2-ioctl.h>
#include <media/videobuf2-core.h>
#include <media/videobuf2-v4l2.h>

/* Darwin IOKit IOReturn status codes */
#define MACHO_CAMERA_IO_SUCCESS		0x00000000U
#define MACHO_CAMERA_IO_ERROR		0xe00002bcU
#define MACHO_CAMERA_IO_NO_MEMORY	0xe00002bdU
#define MACHO_CAMERA_IO_NO_DEVICE	0xe00002c0U
#define MACHO_CAMERA_IO_BAD_ARGUMENT	0xe00002c2U
#define MACHO_CAMERA_IO_UNSUPPORTED	0xe00002c7U
#define MACHO_CAMERA_IO_NOT_READY	0xe00002cdU
#define MACHO_CAMERA_IO_BUSY		0xe00002d5U
#define MACHO_CAMERA_IO_TIMEOUT		0xe00002d6U

#define MACHO_CAMERA_RING_BUFFERS	4U
#define MACHO_CAMERA_MAX_RING_BUFFERS	8U
#define MACHO_CAMERA_MAX_FRAME_BYTES	SZ_64M

static_assert(sizeof(struct macho_camera_shm_header) <= PAGE_SIZE);

struct macho_camera_backing {
	struct file *file;
	void *kaddr;
	struct page **pages;
	unsigned int nr_pages;
	unsigned long size;
};

struct macho_camera_v4l2_buf {
	void *vaddr;
	u32 length;
	struct dma_buf *dmabuf;
	struct iosys_map dmabuf_map;
};

struct macho_camera_client {
	u32 unit;
	struct file *filp;
	struct video_device *vdev;
	struct device *pm_dev;
	struct mm_struct *owner;
	void (*notify_cb)(void *ctx, u64 seq, u64 ts_ns);
	void *notify_ctx;

	struct mutex op_lock;
	wait_queue_head_t frame_wq;
	atomic_t active_waiters;

	struct macho_camera_device_info info;
	u32 width;
	u32 height;
	u32 bytesperline;
	u32 sizeimage;
	u32 pixelformat;

	struct macho_camera_backing shm;

	struct macho_camera_v4l2_buf bufs[MACHO_CAMERA_MAX_RING_BUFFERS];
	unsigned int nbufs;
	bool streaming;
	bool v4l2_streaming;
	bool pm_active;
	struct task_struct *worker;
};

struct macho_camera_open_work {
	struct work_struct work;
	u32 unit;
	struct file *filp;
};

struct macho_camera_poll_wait {
	poll_table pt;
	struct task_struct *task;
	bool woken;
	unsigned int count;
	wait_queue_head_t *wqh[4];
	wait_queue_entry_t wait[4];
};

static int macho_camera_backing_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_camera_backing_ops = {
	.open = macho_camera_backing_open,
};

static DEFINE_MUTEX(macho_camera_devtmpfs_lock);
static struct vfsmount *macho_camera_devtmpfs_mnt;

static struct vfsmount *macho_camera_get_devtmpfs(void)
{
	struct file_system_type *fst;
	struct vfsmount *mnt;

	mnt = smp_load_acquire(&macho_camera_devtmpfs_mnt);
	if (likely(mnt))
		return mnt;

	guard(mutex)(&macho_camera_devtmpfs_lock);
	if (macho_camera_devtmpfs_mnt)
		return macho_camera_devtmpfs_mnt;

	fst = get_fs_type("devtmpfs");
	if (!fst)
		return ERR_PTR(-ENODEV);
	mnt = vfs_kern_mount(fst, 0, "devtmpfs", NULL);
	put_filesystem(fst);
	if (IS_ERR(mnt))
		return mnt;

	smp_store_release(&macho_camera_devtmpfs_mnt, mnt);
	return mnt;
}

static struct file *macho_camera_open_devtmpfs_video(u32 unit)
{
	struct vfsmount *mnt = macho_camera_get_devtmpfs();
	char name[24];

	if (IS_ERR(mnt))
		return ERR_CAST(mnt);
	snprintf(name, sizeof(name), "video%u", unit);
	return file_open_root_mnt(mnt, name,
				  O_RDWR | O_NONBLOCK | O_LARGEFILE, 0);
}

/*
 * Open video<unit> directly against an internal devtmpfs mount from a kernel
 * workqueue context so Linux 7.3 kthread nullfs isolation, chroot namespaces,
 * devtmpfs DAC mode (0600/0660), and Linux-path Seatbelt VFS hooks do not
 * interfere with IORegistry capability probing or authorized camera opens.
 * Seatbelt camera authorization (MACHO_SB_OP_DEVICE_CAMERA) is enforced
 * explicitly on current in macho_camera_client_open().
 */
static void macho_camera_open_work_fn(struct work_struct *work)
{
	struct macho_camera_open_work *ow =
		container_of(work, struct macho_camera_open_work, work);
	const struct cred *old_cred;

	old_cred = override_creds(kernel_cred());
	ow->filp = macho_camera_open_devtmpfs_video(ow->unit);
	revert_creds(old_cred);
}

static struct file *macho_camera_open_node(u32 unit)
{
	struct macho_camera_open_work ow = {
		.unit = unit,
		.filp = ERR_PTR(-ENODEV),
	};

	if (unit >= MACHO_CAMERA_MAX_DEVICES)
		return ERR_PTR(-ENODEV);

	INIT_WORK_ONSTACK(&ow.work, macho_camera_open_work_fn);
	schedule_work(&ow.work);
	flush_work(&ow.work);
	destroy_work_on_stack(&ow.work);
	return ow.filp;
}

static void macho_camera_vdev_lock(struct video_device *vdev)
{
	if (vdev && vdev->lock)
		mutex_lock(vdev->lock);
}

static void macho_camera_vdev_unlock(struct video_device *vdev)
{
	if (vdev && vdev->lock)
		mutex_unlock(vdev->lock);
}

static struct device *macho_camera_find_pm_dev(struct video_device *vdev)
{
	struct device *d;

	for (d = vdev->dev.parent; d; d = d->parent) {
		if (d->bus && d->type &&
		    !strcmp(d->bus->name, "usb") &&
		    !strcmp(d->type->name, "usb_interface"))
			return d;
	}
	return vdev->dev.parent;
}

static bool macho_camera_pm_get(struct device *pm_dev)
{
	if (!pm_dev || !pm_runtime_enabled(pm_dev))
		return false;
	return pm_runtime_resume_and_get(pm_dev) == 0;
}

static void macho_camera_pm_put(struct device *pm_dev, bool got)
{
	if (got && pm_dev)
		pm_runtime_put(pm_dev);
}

static void macho_camera_trim_card_suffix(char *card)
{
	size_t len = strlen(card);

	if (len >= 2 && card[len - 2] == ':' && card[len - 1] == ' ')
		card[len - 2] = '\0';
}

static bool macho_camera_inspect_filp(u32 unit, struct file *filp,
				      struct macho_camera_device_info *out,
				      struct video_device **vdev_out)
{
	const struct v4l2_ioctl_ops *ops;
	struct v4l2_capability cap = {};
	struct v4l2_format fmt = {};
	struct video_device *vdev;
	struct device *usb_dev = NULL;
	struct inode *inode = file_inode(filp);
	u32 dev_caps;
	int ret;

	if (!S_ISCHR(inode->i_mode) || imajor(inode) != VIDEO_MAJOR)
		return false;

	vdev = video_devdata(filp);
	if (!vdev || !video_is_registered(vdev))
		return false;
	if (vdev->vfl_type != VFL_TYPE_VIDEO || vdev->vfl_dir == VFL_DIR_TX)
		return false;

	ops = vdev->ioctl_ops;
	if (!ops || !ops->vidioc_querycap || !ops->vidioc_s_fmt_vid_cap ||
	    !ops->vidioc_reqbufs || !ops->vidioc_qbuf || !ops->vidioc_dqbuf ||
	    !ops->vidioc_streamon || !ops->vidioc_streamoff)
		return false;

	macho_camera_vdev_lock(vdev);
	ret = ops->vidioc_querycap(filp, filp->private_data, &cap);
	if (ret < 0) {
		macho_camera_vdev_unlock(vdev);
		return false;
	}

	dev_caps = vdev->device_caps;
	if (!dev_caps)
		dev_caps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ?
			   cap.device_caps : cap.capabilities;

	/* Only expose single-planar streaming video capture nodes. */
	if (!(dev_caps & V4L2_CAP_VIDEO_CAPTURE) ||
	    !(dev_caps & V4L2_CAP_STREAMING) ||
	    (dev_caps & (V4L2_CAP_VIDEO_OUTPUT | V4L2_CAP_VIDEO_OUTPUT_MPLANE |
			 V4L2_CAP_META_CAPTURE | V4L2_CAP_META_OUTPUT))) {
		macho_camera_vdev_unlock(vdev);
		return false;
	}

	fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
	if (!ops->vidioc_g_fmt_vid_cap ||
	    ops->vidioc_g_fmt_vid_cap(filp, filp->private_data, &fmt) < 0 ||
	    !fmt.fmt.pix.width || !fmt.fmt.pix.height) {
		struct v4l2_fmtdesc fdesc = {
			.index = 0,
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
		};

		fmt.fmt.pix.width = 640;
		fmt.fmt.pix.height = 480;
		fmt.fmt.pix.pixelformat = V4L2_PIX_FMT_YUYV;

		if (ops->vidioc_enum_fmt_vid_cap &&
		    ops->vidioc_enum_fmt_vid_cap(filp, filp->private_data, &fdesc) == 0) {
			struct v4l2_frmsizeenum fsize = {
				.index = 0,
				.pixel_format = fdesc.pixelformat,
			};

			fmt.fmt.pix.pixelformat = fdesc.pixelformat;
			if (ops->vidioc_enum_framesizes &&
			    ops->vidioc_enum_framesizes(filp, filp->private_data, &fsize) == 0) {
				if (fsize.type == V4L2_FRMSIZE_TYPE_DISCRETE) {
					fmt.fmt.pix.width = fsize.discrete.width;
					fmt.fmt.pix.height = fsize.discrete.height;
				} else if (fsize.stepwise.min_width &&
					   fsize.stepwise.min_height) {
					fmt.fmt.pix.width = fsize.stepwise.min_width;
					fmt.fmt.pix.height = fsize.stepwise.min_height;
				}
			}
		}
	}
	macho_camera_vdev_unlock(vdev);

	if (out) {
		struct device *d;

		memset(out, 0, sizeof(*out));
		out->unit = unit;
		strscpy(out->card, cap.card, sizeof(out->card));
		macho_camera_trim_card_suffix(out->card);
		strscpy(out->driver, cap.driver, sizeof(out->driver));
		strscpy(out->bus_info, cap.bus_info, sizeof(out->bus_info));
		out->capabilities = dev_caps;
		out->default_width = fmt.fmt.pix.width;
		out->default_height = fmt.fmt.pix.height;
		out->default_pixfmt = fmt.fmt.pix.pixelformat;

		for (d = vdev->dev.parent; d; d = d->parent) {
			if (d->bus && d->type &&
			    !strcmp(d->bus->name, "usb") &&
			    !strcmp(d->type->name, "usb_device")) {
				const struct usb_device *udev = to_usb_device(d);

				out->usb_vendor = le16_to_cpu(udev->descriptor.idVendor);
				out->usb_product = le16_to_cpu(udev->descriptor.idProduct);
				if (udev->product && udev->product[0])
					strscpy(out->card, udev->product, sizeof(out->card));
				usb_dev = d;
				break;
			}
		}
		out->built_in = usb_dev ? !dev_is_removable(usb_dev) : true;
	}

	if (vdev_out)
		*vdev_out = vdev;
	return true;
}

struct macho_camera_scan_work {
	struct work_struct work;
	struct macho_camera_device_info devs[MACHO_CAMERA_MAX_DEVICES];
	unsigned int count;
};

static DEFINE_MUTEX(macho_camera_cache_lock);
static DEFINE_SPINLOCK(macho_camera_cache_spin);
static struct macho_camera_device_info macho_camera_cached[MACHO_CAMERA_MAX_DEVICES];
static unsigned int macho_camera_cached_count;
static u64 macho_camera_cached_fp;
static unsigned long macho_camera_cached_jiffies;
static unsigned long macho_camera_hotplug_until;
static atomic64_t macho_camera_usb_epoch = ATOMIC64_INIT(1);
static u64 macho_camera_cached_epoch;
static bool macho_camera_cache_seeded;

static bool macho_camera_inspect_filp(u32 unit, struct file *filp,
				      struct macho_camera_device_info *out,
				      struct video_device **vdev_out);

static char macho_camera_last_scan[128];

static void macho_camera_scan_work_fn(struct work_struct *work)
{
	struct macho_camera_scan_work *sw =
		container_of(work, struct macho_camera_scan_work, work);
	const struct cred *old_cred;
	char diag[128] = "none";
	size_t doff = 0;
	u32 unit;

	sw->count = 0;
	old_cred = override_creds(kernel_cred());
	for (unit = 0; unit < MACHO_CAMERA_MAX_DEVICES; unit++) {
		struct file *filp;

		filp = macho_camera_open_devtmpfs_video(unit);
		if (IS_ERR(filp)) {
			if (PTR_ERR(filp) != -ENOENT && doff < sizeof(diag) - 16)
				doff += scnprintf(diag + doff, sizeof(diag) - doff,
						  "v%u:open=%ld ", unit, PTR_ERR(filp));
			continue;
		}
		if (macho_camera_inspect_filp(unit, filp,
					      &sw->devs[sw->count], NULL)) {
			if (doff < sizeof(diag) - 16)
				doff += scnprintf(diag + doff, sizeof(diag) - doff,
						  "v%u:OK ", unit);
			sw->count++;
		} else if (doff < sizeof(diag) - 16) {
			struct inode *ino = file_inode(filp);
			struct video_device *vd = video_devdata(filp);

			doff += scnprintf(diag + doff, sizeof(diag) - doff,
					  "v%u:rej(maj=%u,dir=%d,caps=0x%x) ",
					  unit, imajor(ino),
					  vd ? (int)vd->vfl_dir : -1,
					  vd ? vd->device_caps : 0);
		}
		fput(filp);
	}
	revert_creds(old_cred);
	scoped_guard(spinlock, &macho_camera_cache_spin)
		strscpy(macho_camera_last_scan, diag, sizeof(macho_camera_last_scan));
}

static u64 macho_camera_hash_devices(const struct macho_camera_device_info *devs,
				     unsigned int count)
{
	u64 fp = (u64)count * 0x9e3779b97f4a7c15ULL;
	unsigned int i;

	for (i = 0; i < count; i++) {
		u64 item = ((u64)devs[i].unit << 48) ^
			   ((u64)devs[i].usb_vendor << 32) ^
			   ((u64)devs[i].usb_product << 16) ^
			   ((u64)devs[i].default_width << 8) ^
			   devs[i].default_height ^
			   (u64)devs[i].default_pixfmt;

		fp = rol64(fp, 11) ^ item;
	}
	return fp;
}

static void macho_camera_refresh_cache(void)
{
	u64 epoch = (u64)atomic64_read(&macho_camera_usb_epoch);
	unsigned long now = jiffies;
	bool fresh = false;

	scoped_guard(spinlock, &macho_camera_cache_spin) {
		if (macho_camera_cache_seeded &&
		    macho_camera_cached_epoch == epoch &&
		    time_after(now, READ_ONCE(macho_camera_hotplug_until)) &&
		    time_before(now, macho_camera_cached_jiffies + 5 * HZ))
			fresh = true;
	}
	if (fresh)
		return;

	scoped_guard(mutex, &macho_camera_cache_lock) {
		struct macho_camera_scan_work *sw;
		u64 fp;

		epoch = (u64)atomic64_read(&macho_camera_usb_epoch);
		now = jiffies;
		scoped_guard(spinlock, &macho_camera_cache_spin) {
			if (macho_camera_cache_seeded &&
			    macho_camera_cached_epoch == epoch &&
			    time_after(now, READ_ONCE(macho_camera_hotplug_until)) &&
			    time_before(now, macho_camera_cached_jiffies + 5 * HZ))
				return;
		}

		sw = kzalloc(sizeof(*sw), GFP_KERNEL);
		if (!sw)
			return;
		INIT_WORK(&sw->work, macho_camera_scan_work_fn);
		schedule_work(&sw->work);
		flush_work(&sw->work);
		fp = macho_camera_hash_devices(sw->devs, sw->count);

		scoped_guard(spinlock, &macho_camera_cache_spin) {
			memcpy(macho_camera_cached, sw->devs,
			       sw->count * sizeof(sw->devs[0]));
			macho_camera_cached_count = sw->count;
			macho_camera_cached_fp = fp;
			macho_camera_cached_epoch = epoch;
			macho_camera_cached_jiffies = jiffies;
			macho_camera_cache_seeded = true;
		}
		kfree(sw);
	}
}

unsigned int macho_camera_snapshot_devices(struct macho_camera_device_info *out,
					   unsigned int max_devices)
{
	unsigned int n;

	if (!out || !max_devices)
		return 0;

	macho_camera_refresh_cache();
	scoped_guard(spinlock, &macho_camera_cache_spin) {
		n = min(macho_camera_cached_count, max_devices);
		if (n)
			memcpy(out, macho_camera_cached, n * sizeof(*out));
	}
	return n;
}

static int macho_camera_detected_get(char *buf, const struct kernel_param *kp)
{
	char detail[128];
	unsigned int cnt;

	(void)kp;
	atomic64_inc(&macho_camera_usb_epoch);
	macho_camera_refresh_cache();
	scoped_guard(spinlock, &macho_camera_cache_spin) {
		cnt = macho_camera_cached_count;
		strscpy(detail, macho_camera_last_scan, sizeof(detail));
	}
	return sysfs_emit(buf, "%u (%s)\n", cnt, detail);
}

static const struct kernel_param_ops macho_camera_detected_ops = {
	.get = macho_camera_detected_get,
};
module_param_cb(detected_count, &macho_camera_detected_ops, NULL, 0444);

u64 macho_camera_topology_fingerprint(void)
{
	u64 fp;

	macho_camera_refresh_cache();
	scoped_guard(spinlock, &macho_camera_cache_spin)
		fp = macho_camera_cached_fp;
	return fp;
}

#ifdef CONFIG_USB
static int macho_camera_usb_notify(struct notifier_block *nb,
				   unsigned long action, void *data)
{
	(void)nb;
	(void)data;
	if (action == USB_DEVICE_ADD || action == USB_DEVICE_REMOVE) {
		WRITE_ONCE(macho_camera_hotplug_until, jiffies + 3 * HZ);
		atomic64_inc(&macho_camera_usb_epoch);
	}
	return NOTIFY_OK;
}

static struct notifier_block macho_camera_usb_nb = {
	.notifier_call = macho_camera_usb_notify,
};

static int __init macho_camera_init(void)
{
	usb_register_notify(&macho_camera_usb_nb);
	return 0;
}
late_initcall(macho_camera_init);
#endif

bool macho_camera_get_device(u32 unit, struct macho_camera_device_info *out)
{
	struct file *filp;
	bool ok;

	if (unit >= MACHO_CAMERA_MAX_DEVICES)
		return false;

	filp = macho_camera_open_node(unit);
	if (IS_ERR(filp))
		return false;

	ok = macho_camera_inspect_filp(unit, filp, out, NULL);
	fput(filp);
	return ok;
}

static int macho_camera_backing_create(struct macho_camera_backing *backing,
				       unsigned long size)
{
	unsigned long aligned_size = PAGE_ALIGN(size);
	unsigned int nr_pages = aligned_size >> PAGE_SHIFT;
	unsigned int i = 0;
	struct inode *inode;
	int err = -ENOMEM;

	memset(backing, 0, sizeof(*backing));
	if (!nr_pages)
		return -EINVAL;

	backing->pages = kcalloc(nr_pages, sizeof(*backing->pages), GFP_KERNEL);
	if (!backing->pages)
		return -ENOMEM;

	backing->file = shmem_file_setup("darwin-camera-ring", aligned_size,
					 EMPTY_VMA_FLAGS);
	if (IS_ERR(backing->file)) {
		err = PTR_ERR(backing->file);
		backing->file = NULL;
		goto err_free_pages;
	}

	inode = file_inode(backing->file);
	inode->i_fop = &macho_camera_backing_ops;
	inode->i_flags |= S_IMMUTABLE;
	mapping_set_unevictable(backing->file->f_mapping);

	for (i = 0; i < nr_pages; i++) {
		struct page *page =
			shmem_read_mapping_page(backing->file->f_mapping, i);

		if (IS_ERR(page)) {
			err = PTR_ERR(page);
			goto err_put_pages;
		}
		backing->pages[i] = page;
		set_page_dirty(page);
	}

	backing->kaddr = vmap(backing->pages, nr_pages, VM_MAP, PAGE_KERNEL);
	if (!backing->kaddr) {
		err = -ENOMEM;
		goto err_put_pages;
	}

	memset(backing->kaddr, 0, aligned_size);
	backing->nr_pages = nr_pages;
	backing->size = aligned_size;
	return 0;

err_put_pages:
	while (i)
		put_page(backing->pages[--i]);
	fput(backing->file);
	backing->file = NULL;
err_free_pages:
	kfree(backing->pages);
	backing->pages = NULL;
	return err;
}

static void macho_camera_backing_destroy(struct macho_camera_backing *backing)
{
	struct inode *inode;
	unsigned int i;

	if (!backing->file)
		return;

	inode = file_inode(backing->file);
	if (backing->kaddr)
		vunmap(backing->kaddr);

	inode_lock(inode);
	truncate_setsize(inode, 0);
	inode_unlock(inode);

	for (i = 0; i < backing->nr_pages; i++)
		put_page(backing->pages[i]);

	kfree(backing->pages);
	fput(backing->file);
	memset(backing, 0, sizeof(*backing));
}

static u32 macho_camera_errno_to_ioreturn(int err)
{
	switch (err) {
	case 0:
		return MACHO_CAMERA_IO_SUCCESS;
	case -ENOMEM:
		return MACHO_CAMERA_IO_NO_MEMORY;
	case -ENODEV:
	case -ENOENT:
	case -ENXIO:
		return MACHO_CAMERA_IO_NO_DEVICE;
	case -EBUSY:
		return MACHO_CAMERA_IO_BUSY;
	case -ETIMEDOUT:
		return MACHO_CAMERA_IO_TIMEOUT;
	case -EOPNOTSUPP:
	case -ENOTTY:
		return MACHO_CAMERA_IO_UNSUPPORTED;
	case -EINVAL:
	case -ERANGE:
		return MACHO_CAMERA_IO_BAD_ARGUMENT;
	default:
		return MACHO_CAMERA_IO_ERROR;
	}
}

static int macho_camera_configure_locked(struct macho_camera_client *client,
					 u32 req_w, u32 req_h, u32 req_pixfmt,
					 u32 req_fps)
{
	const struct v4l2_ioctl_ops *ops = client->vdev->ioctl_ops;
	struct v4l2_format fmt = {
		.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
	};
	struct macho_camera_shm_header *hdr;
	unsigned long slot_stride, total_shm_bytes;
	bool got_pm;
	int ret;

	if (client->streaming || atomic_read(&client->active_waiters) > 0)
		return -EBUSY;
	if (!video_is_registered(client->vdev))
		return -ENODEV;

	fmt.fmt.pix.width = req_w ?: client->info.default_width;
	fmt.fmt.pix.height = req_h ?: client->info.default_height;
	fmt.fmt.pix.pixelformat = req_pixfmt ?: client->info.default_pixfmt;
	fmt.fmt.pix.field = V4L2_FIELD_ANY;

	got_pm = macho_camera_pm_get(client->pm_dev);
	macho_camera_vdev_lock(client->vdev);

	ret = ops->vidioc_s_fmt_vid_cap(client->filp, client->filp->private_data, &fmt);
	if (ret == 0 && req_fps > 0 && ops->vidioc_s_parm) {
		struct v4l2_streamparm parm = {
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
		};

		parm.parm.capture.timeperframe.numerator = 1;
		parm.parm.capture.timeperframe.denominator = req_fps;
		(void)ops->vidioc_s_parm(client->filp, client->filp->private_data, &parm);
		if (ops->vidioc_g_fmt_vid_cap)
			(void)ops->vidioc_g_fmt_vid_cap(client->filp,
							client->filp->private_data,
							&fmt);
	}

	macho_camera_vdev_unlock(client->vdev);
	macho_camera_pm_put(client->pm_dev, got_pm);

	if (ret < 0)
		return ret;

	if (!fmt.fmt.pix.width || !fmt.fmt.pix.height)
		return -EINVAL;
	if (!fmt.fmt.pix.bytesperline)
		fmt.fmt.pix.bytesperline = fmt.fmt.pix.width * 2;
	if (!fmt.fmt.pix.sizeimage)
		fmt.fmt.pix.sizeimage = fmt.fmt.pix.bytesperline * fmt.fmt.pix.height;
	if (fmt.fmt.pix.sizeimage > MACHO_CAMERA_MAX_FRAME_BYTES)
		return -ENOMEM;

	slot_stride = PAGE_ALIGN((unsigned long)fmt.fmt.pix.sizeimage);
	total_shm_bytes = PAGE_SIZE + 2UL * slot_stride;

	if (!client->shm.file || client->shm.size != total_shm_bytes) {
		struct macho_camera_backing new_shm;

		ret = macho_camera_backing_create(&new_shm, total_shm_bytes);
		if (ret)
			return ret;
		macho_camera_backing_destroy(&client->shm);
		client->shm = new_shm;
	} else {
		memset(client->shm.kaddr, 0, client->shm.size);
	}

	client->width = fmt.fmt.pix.width;
	client->height = fmt.fmt.pix.height;
	client->bytesperline = fmt.fmt.pix.bytesperline;
	client->sizeimage = fmt.fmt.pix.sizeimage;
	client->pixelformat = fmt.fmt.pix.pixelformat;

	hdr = client->shm.kaddr;
	hdr->magic = MACHO_CAMERA_SHM_MAGIC;
	hdr->version = MACHO_CAMERA_SHM_VERSION;
	hdr->sequence = 0;
	hdr->timestamp_ns = 0;
	hdr->width = client->width;
	hdr->height = client->height;
	hdr->bytesperline = client->bytesperline;
	hdr->sizeimage = client->sizeimage;
	hdr->pixelformat = client->pixelformat;
	hdr->active_slot = 0;
	hdr->slot_offset[0] = PAGE_SIZE;
	hdr->slot_offset[1] = PAGE_SIZE + (u32)slot_stride;
	hdr->slot_bytesused[0] = 0;
	hdr->slot_bytesused[1] = 0;
	hdr->streaming = 0;
	hdr->last_error = 0;

	return 0;
}

static void macho_camera_unmap_v4l2_bufs(struct macho_camera_client *client)
{
	unsigned int i;

	for (i = 0; i < client->nbufs; i++) {
		struct macho_camera_v4l2_buf *b = &client->bufs[i];

		if (b->dmabuf) {
			if (!iosys_map_is_null(&b->dmabuf_map))
				dma_buf_vunmap_unlocked(b->dmabuf, &b->dmabuf_map);
			dma_buf_put(b->dmabuf);
		}
		memset(b, 0, sizeof(*b));
	}
}

static int macho_camera_map_v4l2_buf(struct macho_camera_client *client,
				     unsigned int index, u32 length)
{
	struct macho_camera_v4l2_buf *b = &client->bufs[index];
	struct video_device *vdev = client->vdev;
	const struct v4l2_ioctl_ops *ops = vdev->ioctl_ops;
	struct dma_buf *dbuf = NULL;
	int ret;

	memset(b, 0, sizeof(*b));
	b->length = length;

	/* Fast path: direct kernel virtual mapping from videobuf2 plane */
	if (vdev->queue) {
		struct vb2_buffer *vb2 = vb2_get_buffer(vdev->queue, index);

		if (vb2) {
			b->vaddr = vb2_plane_vaddr(vb2, 0);
			if (b->vaddr)
				return 0;

			if (vdev->queue->mem_ops &&
			    vdev->queue->mem_ops->get_dmabuf &&
			    vb2->num_planes > 0 &&
			    vb2->planes[0].mem_priv) {
				dbuf = vdev->queue->mem_ops->get_dmabuf(
					vb2, vb2->planes[0].mem_priv, O_RDONLY);
				if (IS_ERR(dbuf))
					dbuf = NULL;
			}
		}
	}

	/* Fallback: export DMABUF via vidioc_expbuf */
	if (!dbuf && ops->vidioc_expbuf) {
		struct v4l2_exportbuffer eb = {
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
			.index = index,
			.plane = 0,
			.flags = O_RDONLY | O_CLOEXEC,
		};

		ret = ops->vidioc_expbuf(client->filp, client->filp->private_data, &eb);
		if (ret == 0 && eb.fd >= 0) {
			dbuf = dma_buf_get(eb.fd);
			close_fd(eb.fd);
			if (IS_ERR(dbuf))
				dbuf = NULL;
		}
	}

	if (!dbuf)
		return -EOPNOTSUPP;

	ret = dma_buf_vmap_unlocked(dbuf, &b->dmabuf_map);
	if (ret || iosys_map_is_null(&b->dmabuf_map) || b->dmabuf_map.is_iomem) {
		if (!ret && !iosys_map_is_null(&b->dmabuf_map))
			dma_buf_vunmap_unlocked(dbuf, &b->dmabuf_map);
		dma_buf_put(dbuf);
		return ret ?: -EOPNOTSUPP;
	}

	b->dmabuf = dbuf;
	b->vaddr = b->dmabuf_map.vaddr;
	return 0;
}

static int macho_camera_poll_wake(wait_queue_entry_t *wait, unsigned int mode,
				  int sync, void *key)
{
	struct macho_camera_poll_wait *pw = wait->private;

	(void)mode;
	(void)sync;
	(void)key;
	WRITE_ONCE(pw->woken, true);
	return wake_up_process(pw->task);
}

static void macho_camera_poll_qproc(struct file *filp, wait_queue_head_t *wqh,
				    poll_table *pt)
{
	struct macho_camera_poll_wait *pw =
		container_of(pt, struct macho_camera_poll_wait, pt);
	wait_queue_entry_t *wq_entry;

	(void)filp;
	if (!wqh || pw->count >= ARRAY_SIZE(pw->wqh))
		return;

	wq_entry = &pw->wait[pw->count];
	init_waitqueue_func_entry(wq_entry, macho_camera_poll_wake);
	wq_entry->private = pw;
	pw->wqh[pw->count] = wqh;
	add_wait_queue(wqh, wq_entry);
	pw->count++;
}

static void macho_camera_wait_readable(struct file *filp, unsigned int timeout_ms)
{
	struct macho_camera_poll_wait pw = {
		.task = current,
	};
	__poll_t mask;
	unsigned int i;

	init_poll_funcptr(&pw.pt, macho_camera_poll_qproc);
	pw.pt._key = EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLHUP;

	/* Run vfs_poll in TASK_RUNNING because vb2_fop_poll acquires vdev->lock. */
	mask = vfs_poll(filp, &pw.pt);
	if (!(mask & (EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLHUP))) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (!READ_ONCE(pw.woken) && !kthread_should_stop())
			schedule_timeout(msecs_to_jiffies(timeout_ms));
		__set_current_state(TASK_RUNNING);
	}

	for (i = 0; i < pw.count; i++)
		remove_wait_queue(pw.wqh[i], &pw.wait[i]);
}

static int macho_camera_worker_fn(void *data)
{
	struct macho_camera_client *client = data;
	struct video_device *vdev = client->vdev;
	const struct v4l2_ioctl_ops *ops = vdev->ioctl_ops;
	struct macho_camera_shm_header *hdr = client->shm.kaddr;

	while (!kthread_should_stop()) {
		macho_camera_wait_readable(client->filp, 50);
		if (kthread_should_stop())
			break;

		while (!kthread_should_stop()) {
			struct v4l2_buffer vb = {
				.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
				.memory = V4L2_MEMORY_MMAP,
			};
			struct v4l2_buffer qvb = {
				.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
				.memory = V4L2_MEMORY_MMAP,
			};
			int ret;

			if (!video_is_registered(vdev)) {
				WRITE_ONCE(hdr->last_error, ENODEV);
				goto wait_stop;
			}

			macho_camera_vdev_lock(vdev);
			ret = ops->vidioc_dqbuf(client->filp,
						client->filp->private_data,
						&vb);
			macho_camera_vdev_unlock(vdev);

			if (ret == -EAGAIN)
				break;
			if (ret < 0) {
				WRITE_ONCE(hdr->last_error, (u32)(-ret));
				if (ret == -ENODEV)
					goto wait_stop;
				break;
			}

			if (vb.index < client->nbufs &&
			    !(vb.flags & V4L2_BUF_FLAG_ERROR) &&
			    vb.bytesused > 0) {
				struct macho_camera_v4l2_buf *b = &client->bufs[vb.index];
				u32 copy_len = min_t(u32, vb.bytesused,
						     min_t(u32, b->length, hdr->sizeimage));
				u32 next_slot = (READ_ONCE(hdr->active_slot) ^ 1U) & 1U;
				u32 slot_off = hdr->slot_offset[next_slot];
				u64 ts_ns = ktime_get_raw_ns();
				u64 seq = READ_ONCE(hdr->sequence) + 1;
				int access_err = 0;

				if (b->dmabuf)
					access_err = dma_buf_begin_cpu_access(b->dmabuf,
									      DMA_FROM_DEVICE);
				if (!access_err) {
					memcpy((u8 *)client->shm.kaddr + slot_off,
					       b->vaddr, copy_len);
					if (b->dmabuf)
						dma_buf_end_cpu_access(b->dmabuf,
								       DMA_FROM_DEVICE);

					WRITE_ONCE(hdr->slot_bytesused[next_slot], copy_len);
					WRITE_ONCE(hdr->active_slot, next_slot);
					WRITE_ONCE(hdr->timestamp_ns, ts_ns);
					smp_store_release(&hdr->sequence, seq);

					wake_up_interruptible_all(&client->frame_wq);
					if (client->notify_cb)
						client->notify_cb(client->notify_ctx,
								  seq, ts_ns);
				} else {
					WRITE_ONCE(hdr->last_error, (u32)(-access_err));
				}
			}

			if (vb.index < client->nbufs && !kthread_should_stop()) {
				qvb.index = vb.index;
				macho_camera_vdev_lock(vdev);
				ret = ops->vidioc_qbuf(client->filp,
						       client->filp->private_data,
						       &qvb);
				macho_camera_vdev_unlock(vdev);
				if (ret < 0)
					WRITE_ONCE(hdr->last_error, (u32)(-ret));
			}
		}
	}
	return 0;

wait_stop:
	while (!kthread_should_stop()) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (!kthread_should_stop())
			schedule_timeout(msecs_to_jiffies(50));
		__set_current_state(TASK_RUNNING);
	}
	return 0;
}

static void macho_camera_stop_stream_locked(struct macho_camera_client *client)
{
	const struct v4l2_ioctl_ops *ops = client->vdev->ioctl_ops;
	struct macho_camera_shm_header *hdr = client->shm.kaddr;

	WRITE_ONCE(client->streaming, false);
	if (hdr)
		WRITE_ONCE(hdr->streaming, 0);
	wake_up_interruptible_all(&client->frame_wq);

	if (client->worker) {
		kthread_stop(client->worker);
		client->worker = NULL;
	}

	if (client->v4l2_streaming) {
		macho_camera_vdev_lock(client->vdev);
		(void)ops->vidioc_streamoff(client->filp,
					    client->filp->private_data,
					    V4L2_BUF_TYPE_VIDEO_CAPTURE);
		macho_camera_vdev_unlock(client->vdev);
		client->v4l2_streaming = false;
	}

	macho_camera_unmap_v4l2_bufs(client);

	if (client->nbufs > 0) {
		struct v4l2_requestbuffers rb = {
			.count = 0,
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
			.memory = V4L2_MEMORY_MMAP,
		};

		macho_camera_vdev_lock(client->vdev);
		(void)ops->vidioc_reqbufs(client->filp,
					  client->filp->private_data,
					  &rb);
		macho_camera_vdev_unlock(client->vdev);
		client->nbufs = 0;
	}

	if (client->pm_active) {
		macho_camera_pm_put(client->pm_dev, true);
		client->pm_active = false;
	}
}

static int macho_camera_start_stream_locked(struct macho_camera_client *client)
{
	const struct v4l2_ioctl_ops *ops = client->vdev->ioctl_ops;
	struct v4l2_requestbuffers rb = {
		.count = MACHO_CAMERA_RING_BUFFERS,
		.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
		.memory = V4L2_MEMORY_MMAP,
	};
	struct macho_camera_shm_header *hdr;
	struct task_struct *worker;
	unsigned int i;
	int ret;

	if (client->streaming)
		return 0;
	if (!video_is_registered(client->vdev))
		return -ENODEV;

	if (!client->shm.kaddr) {
		ret = macho_camera_configure_locked(client, client->width,
						    client->height,
						    client->pixelformat, 30);
		if (ret)
			return ret;
	}

	client->pm_active = macho_camera_pm_get(client->pm_dev);

	macho_camera_vdev_lock(client->vdev);
	ret = ops->vidioc_reqbufs(client->filp, client->filp->private_data, &rb);
	if (ret < 0) {
		macho_camera_vdev_unlock(client->vdev);
		goto err_stop;
	}
	if (rb.count < 2) {
		macho_camera_vdev_unlock(client->vdev);
		client->nbufs = rb.count;
		ret = -ENOMEM;
		goto err_stop;
	}
	client->nbufs = min_t(unsigned int, rb.count, MACHO_CAMERA_MAX_RING_BUFFERS);

	for (i = 0; i < client->nbufs; i++) {
		struct v4l2_buffer vb = {
			.index = i,
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
			.memory = V4L2_MEMORY_MMAP,
		};

		if (ops->vidioc_querybuf) {
			ret = ops->vidioc_querybuf(client->filp,
						   client->filp->private_data,
						   &vb);
			if (ret < 0) {
				macho_camera_vdev_unlock(client->vdev);
				goto err_stop;
			}
		} else {
			vb.length = client->sizeimage;
		}

		ret = macho_camera_map_v4l2_buf(client, i, vb.length ?: client->sizeimage);
		if (ret < 0) {
			macho_camera_vdev_unlock(client->vdev);
			goto err_stop;
		}

		memset(&vb, 0, sizeof(vb));
		vb.index = i;
		vb.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
		vb.memory = V4L2_MEMORY_MMAP;
		ret = ops->vidioc_qbuf(client->filp, client->filp->private_data, &vb);
		if (ret < 0) {
			macho_camera_vdev_unlock(client->vdev);
			goto err_stop;
		}
	}

	ret = ops->vidioc_streamon(client->filp, client->filp->private_data,
				   V4L2_BUF_TYPE_VIDEO_CAPTURE);
	macho_camera_vdev_unlock(client->vdev);
	if (ret < 0)
		goto err_stop;

	client->v4l2_streaming = true;
	hdr = client->shm.kaddr;
	WRITE_ONCE(hdr->last_error, 0);
	WRITE_ONCE(hdr->streaming, 1);
	WRITE_ONCE(client->streaming, true);

	worker = kthread_run(macho_camera_worker_fn, client,
			     "darwin-cam%u", client->unit);
	if (IS_ERR(worker)) {
		ret = PTR_ERR(worker);
		goto err_stop;
	}
	client->worker = worker;
	return 0;

err_stop:
	macho_camera_stop_stream_locked(client);
	return ret;
}

struct macho_camera_client *macho_camera_client_open(u32 unit, struct mm_struct *owner,
						     void (*notify_cb)(void *ctx, u64 seq, u64 ts_ns),
						     void *notify_ctx)
{
	struct macho_camera_client *client;
	struct video_device *vdev = NULL;
	struct file *filp;
	int err;

	if (unit >= MACHO_CAMERA_MAX_DEVICES)
		return ERR_PTR(-ENODEV);

	err = macho_sandbox_check_op(MACHO_SB_OP_DEVICE_CAMERA);
	if (err)
		return ERR_PTR(err);

	filp = macho_camera_open_node(unit);
	if (IS_ERR(filp))
		return ERR_CAST(filp);

	client = kzalloc(sizeof(*client), GFP_KERNEL);
	if (!client) {
		fput(filp);
		return ERR_PTR(-ENOMEM);
	}

	if (!macho_camera_inspect_filp(unit, filp, &client->info, &vdev)) {
		kfree(client);
		fput(filp);
		return ERR_PTR(-ENODEV);
	}

	client->unit = unit;
	client->filp = filp;
	client->vdev = vdev;
	client->pm_dev = macho_camera_find_pm_dev(vdev);
	client->owner = owner;
	if (owner)
		mmgrab(owner);
	client->notify_cb = notify_cb;
	client->notify_ctx = notify_ctx;

	mutex_init(&client->op_lock);
	init_waitqueue_head(&client->frame_wq);
	atomic_set(&client->active_waiters, 0);

	client->width = client->info.default_width;
	client->height = client->info.default_height;
	client->pixelformat = client->info.default_pixfmt;
	client->bytesperline = client->width * 2;
	client->sizeimage = client->bytesperline * client->height;

	return client;
}

void macho_camera_client_close(struct macho_camera_client *client, struct mm_struct *mm)
{
	if (IS_ERR_OR_NULL(client))
		return;

	mutex_lock(&client->op_lock);
	macho_camera_stop_stream_locked(client);
	macho_camera_backing_destroy(&client->shm);
	mutex_unlock(&client->op_lock);

	if (client->filp)
		fput(client->filp);
	if (client->owner)
		mmdrop(client->owner);
	mutex_destroy(&client->op_lock);
	kfree(client);
}

int macho_camera_client_map_shmem(struct macho_camera_client *client, u32 memory_type,
				  unsigned long *addr_out, unsigned long *size_out)
{
	const unsigned long prot = PROT_READ;
	const unsigned long flags = MAP_SHARED;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long addr, populate, mapped_size;
	struct file *file;
	LIST_HEAD(uf);
	int err;

	if (IS_ERR_OR_NULL(client) || !addr_out || !size_out || !mm || memory_type != 0)
		return -EINVAL;
	if (current->personality & READ_IMPLIES_EXEC)
		return -EACCES;

	mutex_lock(&client->op_lock);
	if (!client->shm.file) {
		err = macho_camera_configure_locked(client, client->width,
						    client->height,
						    client->pixelformat, 30);
		if (err) {
			mutex_unlock(&client->op_lock);
			return err;
		}
	}

	mapped_size = client->shm.size;
	file = alloc_file_clone(client->shm.file, O_RDONLY,
				client->shm.file->f_op);
	mutex_unlock(&client->op_lock);

	if (IS_ERR(file))
		return PTR_ERR(file);

	err = security_mmap_file(file, prot, flags);
	if (err)
		goto put_file;
	if (mmap_write_lock_killable(mm)) {
		err = -EINTR;
		goto put_file;
	}

	addr = do_mmap(file, 0, mapped_size, prot, flags,
		       mk_vma_flags(VMA_DONTCOPY_BIT, VMA_DONTDUMP_BIT,
				    VMA_DONTEXPAND_BIT),
		       0, &populate, &uf);
	if (!IS_ERR_VALUE(addr)) {
		vma = vma_lookup(mm, addr);
		if (vma) {
			vma_start_write(vma);
			vma_clear_flags(vma, VMA_MAYEXEC_BIT, VMA_MAYWRITE_BIT);
		}
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);

	if (IS_ERR_VALUE(addr)) {
		err = (int)addr;
		goto put_file;
	}

	*addr_out = addr;
	*size_out = mapped_size;
	err = 0;

put_file:
	fput(file);
	return err;
}

int macho_camera_client_unmap_shmem(struct macho_camera_client *client, u32 memory_type,
				    unsigned long addr, struct mm_struct *mm)
{
	struct inode *backing_inode;
	unsigned long mapped_size, end, cursor;
	LIST_HEAD(uf);
	int err = -EINVAL;

	if (IS_ERR_OR_NULL(client) || memory_type != 0 || !PAGE_ALIGNED(addr))
		return -EINVAL;

	mm = mm ?: current->mm;
	if (!mm)
		return -EINVAL;

	mutex_lock(&client->op_lock);
	if (!client->shm.file) {
		mutex_unlock(&client->op_lock);
		return -EINVAL;
	}
	backing_inode = file_inode(client->shm.file);
	mapped_size = client->shm.size;
	mutex_unlock(&client->op_lock);

	if (!mapped_size || addr > TASK_SIZE - mapped_size)
		return -EINVAL;

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	end = addr + mapped_size;
	cursor = addr;
	while (cursor < end) {
		struct vm_area_struct *vma = vma_lookup(mm, cursor);

		if (!vma || !vma->vm_file ||
		    file_inode(vma->vm_file) != backing_inode ||
		    vma->vm_pgoff + ((cursor - vma->vm_start) >> PAGE_SHIFT) !=
		    ((cursor - addr) >> PAGE_SHIFT))
			goto unlock;
		cursor = vma->vm_end;
	}
	err = do_munmap(mm, addr, mapped_size, &uf);

unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	return err;
}

u32 macho_camera_client_method(struct macho_camera_client *client, u32 selector,
			       const u64 *in_scalars, u32 in_scalar_cnt,
			       const void *in_struct, size_t in_struct_size,
			       u64 *out_scalars, u32 *io_out_scalar_cnt,
			       void *out_struct, size_t *io_out_struct_size)
{
	u32 sc_cap = io_out_scalar_cnt ? *io_out_scalar_cnt : 0;
	size_t st_cap = io_out_struct_size ? *io_out_struct_size : 0;

	if (io_out_scalar_cnt)
		*io_out_scalar_cnt = 0;
	if (io_out_struct_size)
		*io_out_struct_size = 0;

	if (IS_ERR_OR_NULL(client))
		return MACHO_CAMERA_IO_NO_DEVICE;
	if (in_struct_size > 0 && !in_struct)
		return MACHO_CAMERA_IO_BAD_ARGUMENT;

	switch (selector) {
	case MACHO_CAMERA_SEL_GET_INFO: {
		if (in_scalar_cnt != 0 || in_struct_size != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;
		if ((sc_cap > 0 && sc_cap < 4) ||
		    (st_cap > 0 && st_cap < sizeof(struct macho_camera_device_info)) ||
		    (sc_cap == 0 && st_cap == 0))
			return MACHO_CAMERA_IO_BAD_ARGUMENT;

		mutex_lock(&client->op_lock);
		if (sc_cap >= 4 && out_scalars) {
			out_scalars[0] = client->width;
			out_scalars[1] = client->height;
			out_scalars[2] = client->pixelformat;
			out_scalars[3] = client->info.capabilities;
			*io_out_scalar_cnt = 4;
		}
		if (st_cap >= sizeof(struct macho_camera_device_info) && out_struct) {
			memcpy(out_struct, &client->info, sizeof(client->info));
			*io_out_struct_size = sizeof(client->info);
		}
		mutex_unlock(&client->op_lock);
		return MACHO_CAMERA_IO_SUCCESS;
	}

	case MACHO_CAMERA_SEL_ENUM_FORMAT: {
		const struct v4l2_ioctl_ops *ops = client->vdev->ioctl_ops;
		struct v4l2_fmtdesc fdesc = {
			.type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
		};
		u32 def_w, def_h;
		int ret;

		if (!in_scalars || in_scalar_cnt < 1 || in_struct_size != 0 ||
		    !out_scalars || sc_cap < 3 || st_cap != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;
		if (!ops->vidioc_enum_fmt_vid_cap)
			return MACHO_CAMERA_IO_UNSUPPORTED;

		fdesc.index = (u32)in_scalars[0];
		macho_camera_vdev_lock(client->vdev);
		ret = ops->vidioc_enum_fmt_vid_cap(client->filp,
						   client->filp->private_data,
						   &fdesc);
		def_w = client->info.default_width;
		def_h = client->info.default_height;
		if (ret == 0 && ops->vidioc_enum_framesizes) {
			struct v4l2_frmsizeenum fsize = {
				.index = 0,
				.pixel_format = fdesc.pixelformat,
			};

			if (ops->vidioc_enum_framesizes(client->filp,
							client->filp->private_data,
							&fsize) == 0) {
				if (fsize.type == V4L2_FRMSIZE_TYPE_DISCRETE) {
					def_w = fsize.discrete.width;
					def_h = fsize.discrete.height;
				} else if (fsize.stepwise.min_width &&
					   fsize.stepwise.min_height) {
					def_w = fsize.stepwise.min_width;
					def_h = fsize.stepwise.min_height;
				}
			}
		}
		macho_camera_vdev_unlock(client->vdev);

		if (ret < 0)
			return macho_camera_errno_to_ioreturn(ret);

		out_scalars[0] = fdesc.pixelformat;
		out_scalars[1] = def_w;
		out_scalars[2] = def_h;
		*io_out_scalar_cnt = 3;
		return MACHO_CAMERA_IO_SUCCESS;
	}

	case MACHO_CAMERA_SEL_CONFIGURE: {
		u32 fps;
		int ret;

		if (!in_scalars || in_scalar_cnt < 3 || in_struct_size != 0 ||
		    !out_scalars || sc_cap < 5 || st_cap != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;

		fps = in_scalar_cnt >= 4 ? (u32)in_scalars[3] : 30U;

		mutex_lock(&client->op_lock);
		ret = macho_camera_configure_locked(client,
						    (u32)in_scalars[0],
						    (u32)in_scalars[1],
						    (u32)in_scalars[2],
						    fps);
		if (ret == 0) {
			out_scalars[0] = client->width;
			out_scalars[1] = client->height;
			out_scalars[2] = client->pixelformat;
			out_scalars[3] = client->bytesperline;
			out_scalars[4] = client->sizeimage;
			*io_out_scalar_cnt = 5;
		}
		mutex_unlock(&client->op_lock);

		return macho_camera_errno_to_ioreturn(ret);
	}

	case MACHO_CAMERA_SEL_START_STREAM: {
		int ret;

		if (in_scalar_cnt != 0 || in_struct_size != 0 ||
		    sc_cap != 0 || st_cap != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;

		mutex_lock(&client->op_lock);
		ret = macho_camera_start_stream_locked(client);
		mutex_unlock(&client->op_lock);

		return macho_camera_errno_to_ioreturn(ret);
	}

	case MACHO_CAMERA_SEL_STOP_STREAM: {
		if (in_scalar_cnt != 0 || in_struct_size != 0 ||
		    sc_cap != 0 || st_cap != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;

		mutex_lock(&client->op_lock);
		macho_camera_stop_stream_locked(client);
		mutex_unlock(&client->op_lock);

		return MACHO_CAMERA_IO_SUCCESS;
	}

	case MACHO_CAMERA_SEL_WAIT_FRAME: {
		struct macho_camera_shm_header *hdr;
		u64 last_seq, timeout_ms, seq;
		long wret = 0;
		u32 slot, status;

		if (!in_scalars || in_scalar_cnt < 2 || in_struct_size != 0 ||
		    !out_scalars || sc_cap < 6 || st_cap != 0)
			return MACHO_CAMERA_IO_BAD_ARGUMENT;

		last_seq = in_scalars[0];
		timeout_ms = min_t(u64, in_scalars[1], 60000ULL);

		mutex_lock(&client->op_lock);
		hdr = client->shm.kaddr;
		if (!hdr) {
			mutex_unlock(&client->op_lock);
			return MACHO_CAMERA_IO_NOT_READY;
		}
		atomic_inc(&client->active_waiters);
		mutex_unlock(&client->op_lock);

		seq = smp_load_acquire(&hdr->sequence);
		if (seq <= last_seq && timeout_ms > 0 && READ_ONCE(client->streaming)) {
			wret = wait_event_interruptible_timeout(
				client->frame_wq,
				smp_load_acquire(&hdr->sequence) > last_seq ||
				!READ_ONCE(client->streaming),
				msecs_to_jiffies((unsigned int)timeout_ms));
		}

		seq = smp_load_acquire(&hdr->sequence);
		if (seq > last_seq) {
			slot = READ_ONCE(hdr->active_slot) & 1U;
			out_scalars[0] = seq;
			out_scalars[1] = READ_ONCE(hdr->timestamp_ns);
			out_scalars[2] = slot;
			out_scalars[3] = READ_ONCE(hdr->slot_bytesused[slot]);
			out_scalars[4] = READ_ONCE(hdr->width);
			out_scalars[5] = READ_ONCE(hdr->height);
			*io_out_scalar_cnt = 6;
			status = MACHO_CAMERA_IO_SUCCESS;
		} else if (wret < 0) {
			status = MACHO_CAMERA_IO_TIMEOUT;
		} else if (!READ_ONCE(client->streaming)) {
			status = MACHO_CAMERA_IO_NOT_READY;
		} else {
			status = MACHO_CAMERA_IO_TIMEOUT;
		}

		atomic_dec(&client->active_waiters);
		return status;
	}

	default:
		return MACHO_CAMERA_IO_UNSUPPORTED;
	}
}

#endif /* IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_VIDEO_DEV) */
