/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_APFS_H
#define _LINUX_MACHO_APFS_H

#include <linux/errno.h>
#include <linux/types.h>
#include <linux/stringify.h>

struct block_device;
struct dentry;
struct gendisk;
struct inode;
struct macho_endpoint;
struct macho_io_service;
struct macho_ipc;
struct macho_msg_header;
struct macho_rpc;
struct mm_struct;
struct path;
struct super_block;

#define MACHO_APFS_SUPER_MAGIC		0x4253584eUL

/* The desktop boot volume group is published as one logical APFS disk.
 * Disk Arbitration joins a mount to IOMedia by BSD name, not by dev_t.
 */
#define MACHO_BOOT_APFS_UNIT		63
#define MACHO_BOOT_APFS_DISK		"disk" __stringify(MACHO_BOOT_APFS_UNIT)
#define MACHO_BOOT_APFS_SYSTEM		1
#define MACHO_BOOT_APFS_DATA		2
#define MACHO_BOOT_APFS_PREBOOT		3
#define MACHO_BOOT_APFS_VOLUME(slice)	MACHO_BOOT_APFS_DISK "s" __stringify(slice)

/* IORegistry backend routing tags for dynamic AppleAPFS nodes. */
#define MACHO_APFS_BACKEND_SCHEME	0x41504630U
#define MACHO_APFS_BACKEND_MEDIA	0x41504631U
#define MACHO_APFS_BACKEND_CONTAINER	0x41504632U
#define MACHO_APFS_BACKEND_VOLUME	0x41504633U
#define MACHO_APFS_BACKEND_USERCLIENT	0x41504634U

/* Internal ioctl probing whether a block device is a virtual macho-apfs node. */
#define MACHO_APFS_IOCTL_MAGIC		0x41504653U

struct macho_apfs_store_desc {
	u64 store_key;
	u64 device_entry_id;
	struct macho_io_service *store_media_svc;
	struct block_device *store_bdev;
	dev_t store_devt;
	u64 store_base_bytes;
	u64 store_size_bytes;
	const struct path *dev_dir;
	u32 bsd_uid;
	u32 bsd_gid;
	u32 bsd_mode;
	bool writable;
	bool removable;
	bool is_ram_disk;
	bool is_external_bdev;
	bool (*read_store)(void *ctx, u64 offset, void *dst, size_t len);
	bool (*write_store)(void *ctx, u64 offset, const void *src, size_t len);
	void *io_ctx;
};

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_BLOCK) && defined(CONFIG_TMPFS)

const char *macho_apfs_class_superclass(const char *class_name);
bool macho_apfs_is_service(const struct macho_io_service *service);

u32 macho_apfs_service_open(struct macho_io_service *service,
			    u32 connect_type, u8 kobject_kind,
			    struct macho_endpoint **out_endpoint);

bool macho_apfs_is_client(const struct macho_endpoint *endpoint);
bool macho_apfs_client_is_open(const struct macho_endpoint *endpoint);
u32 macho_apfs_client_close(struct macho_endpoint *endpoint);
void macho_apfs_owner_exit(struct mm_struct *mm);

struct macho_io_service *
macho_apfs_client_get_service(struct macho_endpoint *endpoint);
struct macho_io_service *
macho_apfs_client_uc_service(struct macho_endpoint *endpoint);

int macho_apfs_client_rpc(struct macho_ipc *ipc,
			  const struct macho_rpc *rpc,
			  const struct macho_msg_header *header);

bool macho_apfs_is_gendisk(const struct gendisk *disk);
bool macho_apfs_is_bdev(const struct block_device *bdev);

bool macho_apfs_sync_store(const struct macho_apfs_store_desc *desc,
			   char out_phys_uuid[37]);
void macho_apfs_detach_store(u64 store_key);
void macho_apfs_detach_device_stores(u64 device_entry_id);
void macho_apfs_flush_device_stores(u64 device_entry_id);
void macho_apfs_sync_external_disks(void);

int macho_apfs_mount_volume(const char *dev_name, const struct path *target,
			    u32 darwin_flags);
void macho_apfs_notify_umount(struct super_block *sb);
bool macho_apfs_statfs_source(const struct super_block *sb, char *buf,
			      size_t size);
bool macho_apfs_volume_label(const struct super_block *sb, char *buf,
			     size_t size);

#else /* !CONFIG_BINFMT_MACHO || !CONFIG_BLOCK || !CONFIG_TMPFS */

static inline const char *macho_apfs_class_superclass(const char *class_name)
{
	return NULL;
}

static inline bool macho_apfs_is_service(const struct macho_io_service *service)
{
	return false;
}

static inline u32 macho_apfs_service_open(struct macho_io_service *service,
					  u32 connect_type, u8 kobject_kind,
					  struct macho_endpoint **out_endpoint)
{
	if (out_endpoint)
		*out_endpoint = NULL;
	return 0xe00002c7U;
}

static inline bool macho_apfs_is_client(const struct macho_endpoint *endpoint)
{
	return false;
}

static inline bool macho_apfs_client_is_open(const struct macho_endpoint *endpoint)
{
	return false;
}

static inline u32 macho_apfs_client_close(struct macho_endpoint *endpoint)
{
	return 0xe00002cdU;
}

static inline void macho_apfs_owner_exit(struct mm_struct *mm)
{
}

static inline struct macho_io_service *
macho_apfs_client_get_service(struct macho_endpoint *endpoint)
{
	return NULL;
}

static inline struct macho_io_service *
macho_apfs_client_uc_service(struct macho_endpoint *endpoint)
{
	return NULL;
}

static inline int macho_apfs_client_rpc(struct macho_ipc *ipc,
					const struct macho_rpc *rpc,
					const struct macho_msg_header *header)
{
	return -ENOTSUPP;
}

static inline bool macho_apfs_is_gendisk(const struct gendisk *disk)
{
	return false;
}

static inline bool macho_apfs_is_bdev(const struct block_device *bdev)
{
	return false;
}

static inline bool macho_apfs_sync_store(const struct macho_apfs_store_desc *desc,
					 char out_phys_uuid[37])
{
	if (out_phys_uuid)
		out_phys_uuid[0] = '\0';
	return false;
}

static inline void macho_apfs_detach_store(u64 store_key)
{
}

static inline void macho_apfs_detach_device_stores(u64 device_entry_id)
{
}

static inline void macho_apfs_flush_device_stores(u64 device_entry_id)
{
}

static inline void macho_apfs_sync_external_disks(void)
{
}

static inline int macho_apfs_mount_volume(const char *dev_name,
					  const struct path *target,
					  u32 darwin_flags)
{
	return -EOPNOTSUPP;
}

static inline void macho_apfs_notify_umount(struct super_block *sb)
{
}

static inline bool macho_apfs_statfs_source(const struct super_block *sb,
					    char *buf, size_t size)
{
	return false;
}

static inline bool macho_apfs_volume_label(const struct super_block *sb,
					   char *buf, size_t size)
{
	return false;
}

#endif /* CONFIG_BINFMT_MACHO && CONFIG_BLOCK && CONFIG_TMPFS */

struct macho_apfs_probed_vol {
	bool present;
	u32 on_disk_vol_nr;
	u32 fs_index;
	u16 role;
	bool case_sensitive;
	bool encrypted;
	bool sealed;
	bool rw_capable;
	u8 uuid[16];
	u8 vol_group_uuid[16];
	char name[256];
	u64 reserve_bytes;
	u64 quota_bytes;
	u64 used_bytes;
};

struct macho_apfs_probe_result {
	u32 block_size;
	u64 block_count;
	u64 xp_data_end_block;
	u8 nx_uuid[16];
	u8 nxsb_raw[4096];
	u32 volume_count;
	struct macho_apfs_probed_vol volumes[100];
};

#if IS_BUILTIN(CONFIG_APFS_FS)
bool apfs_inode_is_compressed(const struct inode *inode);
u32 apfs_inode_bsd_flags(const struct inode *inode);
u32 apfs_dir_nchildren(const struct inode *inode);
bool apfs_vol_is_case_sensitive(const struct super_block *sb);
bool apfs_vol_is_sealed(const struct super_block *sb);
bool apfs_vol_get_label(const struct super_block *sb, char *buf, size_t cap);
ssize_t apfs_darwin_getxattr(struct inode *inode, const char *name,
			     void *buffer, size_t size, u64 pos,
			     bool size_only, bool show_compression);
int apfs_darwin_setxattr(struct inode *inode, const char *name,
			 const void *value, size_t size, u64 pos, int flags);
ssize_t apfs_darwin_listxattr(struct dentry *dentry, char *buffer, size_t size,
			      bool show_compression);
bool apfs_probe_store_volumes(bool (*read_store)(void *ctx, u64 offset,
						 void *dst, size_t len),
			      void *io_ctx, u64 store_size_bytes,
			      struct macho_apfs_probe_result *out);
#else
static inline bool apfs_inode_is_compressed(const struct inode *inode)
{
	return false;
}
static inline u32 apfs_inode_bsd_flags(const struct inode *inode)
{
	return 0;
}
static inline u32 apfs_dir_nchildren(const struct inode *inode)
{
	return 0;
}
static inline bool apfs_vol_is_case_sensitive(const struct super_block *sb)
{
	return true;
}
static inline bool apfs_vol_is_sealed(const struct super_block *sb)
{
	return false;
}
static inline bool apfs_vol_get_label(const struct super_block *sb, char *buf,
				      size_t cap)
{
	return false;
}
static inline ssize_t apfs_darwin_getxattr(struct inode *inode,
					   const char *name, void *buffer,
					   size_t size, u64 pos,
					   bool size_only,
					   bool show_compression)
{
	return -EOPNOTSUPP;
}
static inline int apfs_darwin_setxattr(struct inode *inode, const char *name,
				       const void *value, size_t size, u64 pos,
				       int flags)
{
	return -EOPNOTSUPP;
}
static inline ssize_t apfs_darwin_listxattr(struct dentry *dentry, char *buffer,
					    size_t size, bool show_compression)
{
	return -EOPNOTSUPP;
}
static inline bool apfs_probe_store_volumes(
	bool (*read_store)(void *ctx, u64 offset, void *dst, size_t len),
	void *io_ctx, u64 store_size_bytes,
	struct macho_apfs_probe_result *out)
{
	return false;
}
#endif

#endif /* _LINUX_MACHO_APFS_H */
