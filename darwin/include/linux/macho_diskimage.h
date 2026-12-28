/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_DISKIMAGE_H
#define _LINUX_MACHO_DISKIMAGE_H

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/types.h>

struct block_device;
struct file;
struct gendisk;
struct macho_endpoint;
struct macho_io_service;
struct macho_ipc;
struct macho_msg_header;
struct macho_rpc;
struct mm_struct;
struct path;

/* IORegistry entry ID and backend routing tags for AppleDiskImages2 nodes. */
#define MACHO_DISKIMAGE_ID_BASE			0x7d00000000000000ULL
#define MACHO_DISKIMAGE_CONTROLLER_ENTRY_ID	0x7d00000000000001ULL

#define MACHO_DISKIMAGE_BACKEND_CONTROLLER	0x44493200U
#define MACHO_DISKIMAGE_BACKEND_DEVICE		0x44493201U
#define MACHO_DISKIMAGE_BACKEND_CREATOR_UC	0x44493202U
#define MACHO_DISKIMAGE_BACKEND_IO_UC		0x44493203U
#define MACHO_DISKIMAGE_BACKEND_DRIVER		0x44493204U
#define MACHO_DISKIMAGE_BACKEND_MEDIA		0x44493205U
#define MACHO_DISKIMAGE_BACKEND_SCHEME		0x44493206U

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_BLOCK)

/*
 * Idempotently creates and registers IOService:/IOResources/AppleDiskImagesController.
 * Safe to call during IORegistry refresh and before matching/open operations.
 */
int macho_diskimage_ensure_controller(void);

/*
 * Returns the direct IOKit superclass name for AppleDiskImages2 and storage
 * classes (AppleDiskImagesController, AppleDiskImageDevice,
 * DIDeviceCreatorUserClient, DIDeviceIOUserClient, IOBlockStorageDriver,
 * IOBlockStorageDevice, IOMedia, IOPartitionScheme, IOGUIDPartitionScheme,
 * IOFDiskPartitionScheme, IOStorage, IOUserClient), or NULL if unknown.
 */
const char *macho_diskimage_class_superclass(const char *class_name);

/* True when @service is AppleDiskImagesController or an AppleDiskImageDevice. */
bool macho_diskimage_is_service(const struct macho_io_service *service);

/*
 * IOServiceOpen / io_service_open_extended handler for AppleDiskImagesController
 * and AppleDiskImageDevice. Validates connect_type == 0, enforces mandatory
 * com.apple.diskimages.{creator-uc,io-uc} entitlements (even for UID 0),
 * enforces exclusive DIDeviceIOUserClient attachment, attaches the UserClient
 * child in the IOService plane with "IOUserClientCreator", and allocates an
 * endpoint whose kobject_kind is initialized to @kobject_kind.
 *
 * Returns KERN_SUCCESS (0) and sets *@out_endpoint on success, or an IOReturn
 * error code ( leaving *@out_endpoint = NULL ) on failure.
 */
u32 macho_diskimage_service_open(struct macho_io_service *service,
				 u32 connect_type, u8 kobject_kind,
				 struct macho_endpoint **out_endpoint);

/* True when @endpoint is a DIDeviceCreatorUserClient or DIDeviceIOUserClient. */
bool macho_diskimage_is_client(const struct macho_endpoint *endpoint);

/* True when @endpoint is an open AppleDiskImages2 UserClient connection. */
bool macho_diskimage_client_is_open(const struct macho_endpoint *endpoint);

/* Synchronous IOServiceClose (MIG_IO_CLOSE) handler; returns IOReturn. */
u32 macho_diskimage_client_close(struct macho_endpoint *endpoint);

/* Revokes and tears down any open AppleDiskImages2 UserClients owned by @mm. */
void macho_diskimage_owner_exit(struct mm_struct *mm);

/*
 * Returns a retained provider struct macho_io_service * for
 * MIG_IO_CONNECT_GET_SERVICE, or NULL if closed / not a diskimage client.
 */
struct macho_io_service *
macho_diskimage_client_get_service(struct macho_endpoint *endpoint);

struct macho_io_service *
macho_diskimage_client_uc_service(struct macho_endpoint *endpoint);

/*
 * Binds per-slot Mach notification send right @wake (or clears slot when
 * @wake == NULL) on DIDeviceIOUserClient for @notification_type.
 * Consumes/adopts the caller-held send reference @wake on KERN_SUCCESS, and
 * drops @wake via macho_send_drop() on error.
 */
u32 macho_diskimage_client_set_notification_port(struct macho_endpoint *endpoint,
						 u32 notification_type,
						 struct macho_endpoint *wake,
						 u64 reference);

/*
 * Dispatches externalMethod (MIG_IO_CONNECT_METHOD) for DIDeviceCreatorUserClient
 * (selectors 0..1) and DIDeviceIOUserClient (selectors 0..4).
 * On entry, *@scalar_out_count and *@struct_out_size hold caller capacities;
 * on KERN_SUCCESS they are updated to actual output counts/bytes written.
 */
u32 macho_diskimage_client_method(struct macho_endpoint *endpoint,
				  u32 selector,
				  const u64 *scalar_in, u32 scalar_in_count,
				  const void *struct_in, u32 struct_in_size,
				  u64 *scalar_out, u32 *scalar_out_count,
				  void *struct_out, u32 *struct_out_size);

/*
 * Full MIG RPC handler for an AppleDiskImages2 UserClient destination port
 * (handles MIG_IO_CONNECT_METHOD including inband and >4096-byte OOL struct
 * inputs, MIG_IO_SET_NOTIFICATION_PORT, MIG_IO_CLOSE, and
 * MIG_IO_CONNECT_GET_SERVICE).
 */
int macho_diskimage_client_rpc(struct macho_ipc *ipc,
			       const struct macho_rpc *rpc,
			       const struct macho_msg_header *header);

/* Predicates identifying gendisks / block_devices managed by AppleDiskImages2. */
bool macho_diskimage_is_gendisk(const struct gendisk *disk);
bool macho_diskimage_is_bdev(const struct block_device *bdev);

/*
 * Reconciles partition device nodes (/dev/diskNsM, /dev/rdiskNsM) and slice
 * IOMedia registry entries if @disk belongs to AppleDiskImages2. Returns true
 * if @disk is an AppleDiskImages2 gendisk.
 */
bool macho_diskimage_rescan_partitions(struct gendisk *disk);

/*
 * Virtual-disk <sys/disk.h> ioctl handler for /dev/diskN[sM] and /dev/rdiskN[sM].
 * If @file's block device belongs to AppleDiskImages2, sets *@handled = true
 * and returns 0 or a negative Linux errno; otherwise sets *@handled = false.
 */
long macho_diskimage_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg, bool *handled);

/*
 * Validates block-size alignment and writability/liveness for raw /dev/rdiskN*
 * read/write operations. Returns 0 if allowed (or if @file is not a raw
 * AppleDiskImages2 node), or negative Linux errno (-EINVAL, -EROFS, -ENXIO).
 */
extern atomic_t macho_diskimage_live_count;

static __always_inline bool macho_diskimage_has_devices(void)
{
	return unlikely(atomic_read(&macho_diskimage_live_count) > 0);
}

ssize_t macho_diskimage_check_raw_rw(struct file *file, loff_t pos,
				     size_t count, bool write);

/* Shared dynamic BSD disk unit, /dev node, and IORegistry ID helpers. */
u64 macho_diskimage_alloc_entry_id(void);
int macho_diskimage_alloc_bsd_unit(const struct path *dev_dir);
void macho_diskimage_free_bsd_unit(int unit);
int macho_diskimage_devdir_mknod(const struct path *dev_dir, const char *name,
				 dev_t devt, u32 bsd_uid, u32 bsd_gid,
				 u32 bsd_mode);
void macho_diskimage_devdir_unlink(const struct path *dev_dir, const char *name);

#else /* !CONFIG_BINFMT_MACHO || !CONFIG_BLOCK */

static inline int macho_diskimage_ensure_controller(void)
{
	return 0;
}

static inline const char *macho_diskimage_class_superclass(const char *class_name)
{
	return NULL;
}

static inline bool macho_diskimage_is_service(const struct macho_io_service *service)
{
	return false;
}

static inline u32 macho_diskimage_service_open(struct macho_io_service *service,
					       u32 connect_type, u8 kobject_kind,
					       struct macho_endpoint **out_endpoint)
{
	if (out_endpoint)
		*out_endpoint = NULL;
	return 0xe00002c7U;
}

static inline bool macho_diskimage_is_client(const struct macho_endpoint *endpoint)
{
	return false;
}

static inline bool macho_diskimage_client_is_open(const struct macho_endpoint *endpoint)
{
	return false;
}

static inline u32 macho_diskimage_client_close(struct macho_endpoint *endpoint)
{
	return 0xe00002cdU;
}

static inline void macho_diskimage_owner_exit(struct mm_struct *mm)
{
}

static inline struct macho_io_service *
macho_diskimage_client_get_service(struct macho_endpoint *endpoint)
{
	return NULL;
}

static inline struct macho_io_service *
macho_diskimage_client_uc_service(struct macho_endpoint *endpoint)
{
	return NULL;
}

static inline u32
macho_diskimage_client_set_notification_port(struct macho_endpoint *endpoint,
					     u32 notification_type,
					     struct macho_endpoint *wake,
					     u64 reference)
{
	return 0xe00002c7U;
}

static inline u32
macho_diskimage_client_method(struct macho_endpoint *endpoint, u32 selector,
			      const u64 *scalar_in, u32 scalar_in_count,
			      const void *struct_in, u32 struct_in_size,
			      u64 *scalar_out, u32 *scalar_out_count,
			      void *struct_out, u32 *struct_out_size)
{
	return 0xe00002c7U;
}

static inline int macho_diskimage_client_rpc(struct macho_ipc *ipc,
					     const struct macho_rpc *rpc,
					     const struct macho_msg_header *header)
{
	return -ENOTSUPP;
}

static inline bool macho_diskimage_is_gendisk(const struct gendisk *disk)
{
	return false;
}

static inline bool macho_diskimage_is_bdev(const struct block_device *bdev)
{
	return false;
}

static inline bool macho_diskimage_rescan_partitions(struct gendisk *disk)
{
	return false;
}

static inline long macho_diskimage_ioctl(struct file *file, unsigned int cmd,
					 unsigned long arg, bool *handled)
{
	if (handled)
		*handled = false;
	return -ENOTTY;
}

static inline bool macho_diskimage_has_devices(void)
{
	return false;
}

static inline ssize_t macho_diskimage_check_raw_rw(struct file *file, loff_t pos,
						   size_t count, bool write)
{
	return 0;
}

#endif /* CONFIG_BINFMT_MACHO && CONFIG_BLOCK */

#endif /* _LINUX_MACHO_DISKIMAGE_H */
