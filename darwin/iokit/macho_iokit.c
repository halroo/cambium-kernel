// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin IOKit registry, matching notifications, and device UserClients. */
#include <acpi/button.h>
#include <crypto/sha2.h>
#include <linux/blkdev.h>
#ifdef CONFIG_BLOCK
#include <linux/part_stat.h>
#endif
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/device/class.h>
#include <linux/efi.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/highmem.h>
#include <linux/if_arp.h>
#include <linux/input.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kobject.h>
#include <linux/math64.h>
#include <linux/notifier.h>
#include <linux/macho_audio.h>
#include <linux/macho_apfs.h>
#include <linux/macho_camera.h>
#include <linux/macho_disk.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_fb.h>
#include <linux/macho_fs.h>
#include <linux/macho_hid.h>
#include <linux/macho_hid_shmem.h>
#include <linux/macho_host.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_memory.h>
#include <linux/macho_net.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sensors.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include "macho_surface.h"
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/netdevice.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pci.h>
#include <linux/power_supply.h>
#include <linux/sched/mm.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/stringhash.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/usb.h>
#include <linux/userfaultfd_k.h>
#include <linux/utsname.h>
#include <linux/virtio.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <net/net_namespace.h>

#include "macho_ipc_internal.h"
#include "macho_aks.h"
#include "macho_plist_xml.h"
#include "macho_bluetooth.h"
#include "macho_ioregistry.h"
#include "macho_ioregistry_rpc.h"
#include "macho_reims.h"
#include "macho_surface_event.h"
#include "macho_reims_display.h"

DEFINE_FREE(macho_io_service_put, struct macho_io_service *,
	    if (_T) macho_io_service_put(_T));
DEFINE_FREE(macho_surface_put, struct macho_surface_backing *, macho_surface_put(_T));
DEFINE_FREE(macho_send_drop, struct macho_endpoint *, macho_send_drop(_T));
DEFINE_FREE(macho_endpoint_put, struct macho_endpoint *,
	    if (_T) macho_endpoint_put(_T));

static inline struct macho_endpoint *macho_endpoint_get(struct macho_endpoint *ep)
{
	if (ep)
		refcount_inc(&ep->refs);
	return ep;
}

/* Firmware configuration supplied at boot; supports Apple UEFI NVRAM read and fallback. */
static char macho_nvram_prev_lang_kbd[64] __ro_after_init;
static bool macho_nvram_language_seen __initdata;
static bool macho_nvram_efi_requested __initdata;

static bool __init macho_nvram_valid_language_bytes(const char *buf, size_t length)
{
	if (!length || length >= sizeof(macho_nvram_prev_lang_kbd))
		return false;
	for (size_t i = 0; i < length; i++) {
		if (!isascii(buf[i]) || (!isalnum(buf[i]) && !strchr("-_.:", buf[i])))
			return false;
	}
	return true;
}

static int __init macho_nvram_set_language(char *value)
{
	size_t length;

	if (macho_nvram_language_seen)
		goto invalid;
	macho_nvram_language_seen = true;
	if (!strcmp(value, "efi")) {
		macho_nvram_efi_requested = true;
		return 1;
	}
	if (!strncmp(value, "efi:", 4)) {
		const char *fallback = value + 4;

		length = strnlen(fallback, sizeof(macho_nvram_prev_lang_kbd));
		if (!macho_nvram_valid_language_bytes(fallback, length))
			goto invalid;
		memcpy(macho_nvram_prev_lang_kbd, fallback, length + 1);
		macho_nvram_efi_requested = true;
		return 1;
	}
	length = strnlen(value, sizeof(macho_nvram_prev_lang_kbd));
	if (!macho_nvram_valid_language_bytes(value, length))
		goto invalid;
	memcpy(macho_nvram_prev_lang_kbd, value, length + 1);
	return 1;
invalid:
	macho_nvram_prev_lang_kbd[0] = '\0';
	macho_nvram_efi_requested = false;
	pr_err("macho: invalid or repeated nvram_prev_lang_kbd; firmware language absent\n");
	return 1;
}
__setup("macho.nvram_prev_lang_kbd=", macho_nvram_set_language);

static int __init macho_nvram_efi_init(void)
{
#ifdef CONFIG_EFI
	static efi_char16_t var_name[] = {
		'p', 'r', 'e', 'v', '-', 'l', 'a', 'n', 'g', ':', 'k', 'b', 'd', 0
	};
	efi_guid_t apple_nvram_guid =
		EFI_GUID(0x7c436110, 0xab2a, 0x4bbb, 0xa8, 0x80, 0xfe, 0x41, 0x99, 0x5c, 0x9f, 0x82);
	char buf[sizeof(macho_nvram_prev_lang_kbd)];
	unsigned long data_size = sizeof(buf) - 1;
	efi_status_t status;

	if (!macho_nvram_efi_requested ||
	    !efi_rt_services_supported(EFI_RT_SUPPORTED_GET_VARIABLE))
		return 0;
	status = efi.get_variable(var_name, &apple_nvram_guid, NULL, &data_size, buf);
	if (status != EFI_SUCCESS || !data_size || data_size >= sizeof(buf))
		return 0;
	if (buf[data_size - 1] == '\0')
		data_size--;
	if (!macho_nvram_valid_language_bytes(buf, data_size)) {
		pr_warn("macho: ignoring invalid EFI prev-lang:kbd variable\n");
		return 0;
	}
	memcpy(macho_nvram_prev_lang_kbd, buf, data_size);
	macho_nvram_prev_lang_kbd[data_size] = '\0';
	pr_info("macho: read prev-lang:kbd='%s' from Apple UEFI NVRAM\n",
		macho_nvram_prev_lang_kbd);
#endif
	return 0;
}
subsys_initcall(macho_nvram_efi_init);

static bool macho_io_dt_only(enum macho_port_kind kind)
{
	return kind == MACHO_PORT_IO_DT_EFI || kind == MACHO_PORT_IO_DT_EFI_PLATFORM;
}

bool macho_io_registry_port(enum macho_port_kind kind)
{
	return kind == MACHO_PORT_IO_SERVICE || macho_io_dt_only(kind) ||
		(kind >= MACHO_PORT_IO_ROOT && kind <= MACHO_PORT_IO_GPU_WRANGLER) ||
		kind == MACHO_PORT_IO_SURFACE_ROOT || kind == MACHO_PORT_IO_DISPLAY_WRANGLER ||
		kind == MACHO_PORT_IO_POINTER_SERVICE ||
		kind == MACHO_PORT_IO_MEDIA || kind == MACHO_PORT_IO_MEDIA_DEVICE ||
		kind == MACHO_PORT_IO_PARTITION_SCHEME ||
		kind == MACHO_PORT_IO_FB_DISPLAY || kind == MACHO_PORT_IO_BLUETOOTH_CONTROLLER ||
		kind == MACHO_PORT_IO_LIFS_SERVICE || kind == MACHO_PORT_IO_NVRAM ||
		kind == MACHO_PORT_IO_GRAPHICS_CONTROL ||
		kind == MACHO_PORT_IO_NETWORK_STACK ||
		(kind >= MACHO_PORT_IO_AUDIO_DEVICE && kind <= MACHO_PORT_IO_AUDIO_CONTROL);
}

enum macho_io_dt_index {
	MACHO_IO_DT_NONE,
	MACHO_IO_DT_GLOBAL,
	MACHO_IO_DT_ROOT,
	MACHO_IO_DT_OPTIONS,
	MACHO_IO_DT_EFI,
	MACHO_IO_DT_EFI_PLATFORM,
};

/* Boot-scoped virtual firmware topology. A NULL path is outside the plane. */
static const struct macho_io_dt_node {
	enum macho_port_kind kind;
	u8 parent;
	const char *name, *path;
} macho_io_dt_nodes[] = {
	[MACHO_IO_DT_GLOBAL] = { MACHO_PORT_IO_ROOT, MACHO_IO_DT_NONE, "Root", NULL },
	[MACHO_IO_DT_ROOT] = { MACHO_PORT_IO_PLATFORM, MACHO_IO_DT_GLOBAL, "Linux", "/" },
	[MACHO_IO_DT_OPTIONS] = { MACHO_PORT_IO_NVRAM, MACHO_IO_DT_ROOT, "options", "/options" },
	[MACHO_IO_DT_EFI] = { MACHO_PORT_IO_DT_EFI, MACHO_IO_DT_ROOT, "efi", "/efi" },
	[MACHO_IO_DT_EFI_PLATFORM] = {
		MACHO_PORT_IO_DT_EFI_PLATFORM, MACHO_IO_DT_EFI, "platform", "/efi/platform",
	},
};

static u8 macho_io_dt_index(enum macho_port_kind kind)
{
	for (u8 i = 1; i < ARRAY_SIZE(macho_io_dt_nodes); i++)
		if (macho_io_dt_nodes[i].kind == kind)
			return i;
	return MACHO_IO_DT_NONE;
}

static enum macho_port_kind macho_io_dt_from_path(const char *path)
{
	for (u8 i = 1; i < ARRAY_SIZE(macho_io_dt_nodes); i++)
		if (macho_io_dt_nodes[i].path && !strcmp(macho_io_dt_nodes[i].path, path))
			return macho_io_dt_nodes[i].kind;
	return MACHO_PORT_LOCAL;
}

#define MACHO_IO_ITER_RECURSIVE		BIT(0)
#define MACHO_IO_ITER_PARENTS		BIT(1)
#define MACHO_IO_ITER_POWER		BIT(2)
#define MACHO_IO_ITER_ORIGIN_SHIFT	3
/* Pointer service cookies occupy at most 60 bits. */
#define MACHO_IO_ITER_POINTER_ORIGIN	BIT_ULL(63)
#define MACHO_IO_ITER_MEDIA_ORIGIN	BIT_ULL(62)
#define MACHO_IO_ITER_MEDIA_DEVICE	BIT_ULL(61)
#define MACHO_IO_ITER_FB_DISPLAY_ORIGIN BIT_ULL(60)
#define MACHO_IO_ITER_PARTITION_SCHEME	BIT_ULL(59)
#define MACHO_IO_MEDIA_COOKIE_MAX	GENMASK_ULL(55, 0)
#define MACHO_IO_MEDIA_DISK_MASK	GENMASK_ULL(39, 0)
#define MACHO_IO_MEDIA_PART_SHIFT	40
#define MACHO_IO_MEDIA_GEN_SHIFT	48
#define MACHO_IO_MAX_MEDIA_DISKS	8
#define MACHO_IO_MAX_MEDIA_PARTS	15
#define MACHO_IO_MAX_MEDIA_ENTRIES	32

struct macho_io_media_stats {
	u64 bytes_read;
	u64 bytes_write;
	u64 ops_read;
	u64 ops_write;
	u64 time_read_ns;
	u64 time_write_ns;
};

struct macho_io_media {
	u64 cookie, disk_cookie, base, bytes, gpt_attrs;
	dev_t rdev;
	u32 major, minor, unit, bsd_unit, block_size, partno;
	u16 apfs_role;
	bool removable, writable, whole, leaf, has_gpt, open, is_apfs_volume,
	     disk_hosts_apfs;
	struct macho_io_media_stats stats;
	char disk_name[DISK_NAME_LEN];
	char name[48];
	char bsd_name[24];
	char content[40];
	char uuid[40];
	char vol_group_uuid[40];
};

struct macho_io_media_table {
	unsigned int count;
	struct macho_io_media entries[MACHO_IO_MAX_MEDIA_ENTRIES];
};

static DEFINE_MUTEX(macho_io_devnode_lock);
static DEFINE_SPINLOCK(macho_io_media_cache_lock);
static atomic64_t iokit_media_epoch = ATOMIC64_INIT(1);
static struct macho_io_media_table macho_io_last_table;
static bool macho_io_last_table_valid;
static bool macho_io_media_nodes_synced;
static u64 macho_io_media_snap_epoch, macho_io_media_snap_fp, macho_io_media_snap_topology;
static u64 macho_io_media_registry_epoch, macho_io_media_registry_fp;
static struct macho_io_service *macho_io_root_record;
static struct macho_io_provider *macho_io_platform_provider, *macho_io_media_provider,
				*macho_io_net_provider, *macho_io_audio_provider;
static int macho_io_media_registry_refresh(void);
static int macho_io_net_registry_refresh(void);
static int macho_io_audio_registry_refresh(bool force);

#ifdef CONFIG_BLOCK
static void macho_io_unlink_devnode(const char *node_path)
{
	struct path parent;
	struct dentry *dentry;

	dentry = start_removing_path(node_path, &parent);
	if (IS_ERR(dentry))
		return;
	if (d_inode(dentry) && S_ISBLK(d_inode(dentry)->i_mode))
		vfs_unlink(&nop_mnt_idmap, d_inode(parent.dentry), dentry, NULL);
	end_removing_path(&parent, dentry);
}

static void macho_io_ensure_devnode(const char *node_path, dev_t devt)
{
	struct path existing, parent;
	struct dentry *dentry;

	if (!kern_path(node_path, LOOKUP_NO_SYMLINKS, &existing)) {
		bool match = S_ISBLK(d_inode(existing.dentry)->i_mode) &&
			     d_inode(existing.dentry)->i_rdev == devt;
		path_put(&existing);
		if (match)
			return;
		if (devt)
			macho_io_unlink_devnode(node_path);
	} else if (!devt) {
		return;
	}
	if (!devt) {
		macho_io_unlink_devnode(node_path);
		return;
	}

	dentry = start_creating_path(AT_FDCWD, node_path, &parent, 0);
	if (IS_ERR(dentry))
		return;
	if (!vfs_mknod(&nop_mnt_idmap, d_inode(parent.dentry), dentry,
		       S_IFBLK | 0660, devt, NULL)) {
		struct iattr newattrs = {
			.ia_mode = S_IFBLK | 0660,
			.ia_uid = GLOBAL_ROOT_UID,
			.ia_gid = GLOBAL_ROOT_GID,
			.ia_valid = ATTR_MODE | ATTR_UID | ATTR_GID,
		};

		inode_lock(d_inode(dentry));
		notify_change(&nop_mnt_idmap, dentry, &newattrs, NULL);
		inode_unlock(d_inode(dentry));
	}
	end_creating_path(&parent, dentry);
}

static void macho_io_sync_disk_part_nodes(unsigned int unit, struct gendisk *disk)
{
	bool has_gpt = READ_ONCE(disk->macho_gpt);
	struct path whole_node;
	char whole_path[24];
	bool match;

	if (!current->fs || (current->flags & PF_EXITING))
		return;
	snprintf(whole_path, sizeof(whole_path), "/dev/disk%u", unit);
	if (kern_path(whole_path, LOOKUP_NO_SYMLINKS, &whole_node))
		return;
	match = S_ISBLK(d_inode(whole_node.dentry)->i_mode) &&
		d_inode(whole_node.dentry)->i_rdev == disk_devt(disk);
	path_put(&whole_node);
	if (!match)
		return;

	guard(mutex)(&macho_io_devnode_lock);
	scoped_with_kernel_creds() {
		for (unsigned int p = 1; p <= MACHO_IO_MAX_MEDIA_PARTS; p++) {
			struct block_device *part;
			char path_blk[28], path_raw[28];
			dev_t part_dev = 0;

			if (has_gpt) {
				rcu_read_lock();
				part = xa_load(&disk->part_tbl, p);
				if (part && bdev_nr_sectors(part))
					part_dev = part->bd_dev;
				rcu_read_unlock();
			}
			snprintf(path_blk, sizeof(path_blk), "/dev/disk%us%u", unit, p);
			snprintf(path_raw, sizeof(path_raw), "/dev/rdisk%us%u", unit, p);
			macho_io_ensure_devnode(path_blk, part_dev);
			macho_io_ensure_devnode(path_raw, part_dev);
		}
	}
}

static void macho_io_derive_apfs_uuid(const char *label, char out[40])
{
	u8 digest[SHA256_DIGEST_SIZE];
	uuid_t plat;

	macho_aks_get_platform_uuid(&plat);
	hmac_sha256_usingrawkey(plat.b, sizeof(plat.b),
				(const u8 *)label, strlen(label), digest);
	digest[6] = (digest[6] & 0x0fU) | 0x50U;
	digest[8] = (digest[8] & 0x3fU) | 0x80U;
	snprintf(out, 40, "%pUB", digest);
	memzero_explicit(digest, sizeof(digest));
}

void macho_io_get_boot_uuid(char out[40])
{
	macho_io_derive_apfs_uuid("AppleAPFSVolumeGroup:SystemData", out);
}

static const char *macho_io_apfs_role_name(u16 role)
{
	switch (role) {
	case 0x0001:
		return "System";
	case 0x0004:
		return "Recovery";
	case 0x0008:
		return "VM";
	case 0x0010:
		return "Preboot";
	case 0x0040:
		return "Data";
	default:
		return NULL;
	}
}

struct macho_io_boot_devs {
	dev_t sys_dev;
	dev_t data_dev;
	dev_t preboot_dev;
	uuid_t sys_uuid;
	uuid_t data_uuid;
	uuid_t preboot_uuid;
};

#ifdef CONFIG_BLOCK
static void macho_io_resolve_boot_devs(const struct path *root,
				       struct macho_io_boot_devs *devs)
{
	struct darwin_task *dt = current->mm ? darwin_task(current) : NULL;
	bool saved = false;

	*devs = (struct macho_io_boot_devs){};
	if (!root || !root->dentry)
		return;
	if (root->dentry->d_sb->s_bdev) {
		devs->sys_dev = root->dentry->d_sb->s_bdev->bd_dev;
		devs->sys_uuid = root->dentry->d_sb->s_uuid;
	}

	if (dt) {
		saved = READ_ONCE(dt->sandbox_internal_lookup);
		WRITE_ONCE(dt->sandbox_internal_lookup, true);
	}
	scoped_with_kernel_creds() {
		struct path sub = {};

		if (!vfs_path_lookup(root->dentry, root->mnt,
				     "System/Volumes/Data",
				     LOOKUP_DIRECTORY, &sub)) {
			if (sub.mnt != root->mnt &&
			    sub.mnt->mnt_sb->s_bdev) {
				devs->data_dev = sub.mnt->mnt_sb->s_bdev->bd_dev;
				devs->data_uuid = sub.mnt->mnt_sb->s_uuid;
			}
			path_put(&sub);
		}
		sub = (struct path){};
		if (!vfs_path_lookup(root->dentry, root->mnt,
				     "System/Volumes/Preboot",
				     LOOKUP_DIRECTORY, &sub)) {
			if (sub.mnt != root->mnt &&
			    sub.mnt->mnt_sb->s_bdev) {
				devs->preboot_dev = sub.mnt->mnt_sb->s_bdev->bd_dev;
				devs->preboot_uuid = sub.mnt->mnt_sb->s_uuid;
			}
			path_put(&sub);
		}
	}
	if (dt)
		WRITE_ONCE(dt->sandbox_internal_lookup, saved);
}
#endif

#ifdef CONFIG_BLOCK
static void macho_io_sample_bdev_stats(struct block_device *bdev,
				       struct macho_io_media_stats *stats)
{
	memset(stats, 0, sizeof(*stats));
	if (!bdev)
		return;
	stats->bytes_read = (u64)part_stat_read(bdev, sectors[STAT_READ]) << SECTOR_SHIFT;
	stats->bytes_write = (u64)part_stat_read(bdev, sectors[STAT_WRITE]) << SECTOR_SHIFT;
	stats->ops_read = (u64)part_stat_read(bdev, ios[STAT_READ]);
	stats->ops_write = (u64)part_stat_read(bdev, ios[STAT_WRITE]);
	stats->time_read_ns = (u64)part_stat_read(bdev, nsecs[STAT_READ]);
	stats->time_write_ns = (u64)part_stat_read(bdev, nsecs[STAT_WRITE]);
}
#endif

static bool macho_io_fill_media(struct block_device *bdev, unsigned int bsd_unit,
				struct macho_io_media *media)
{
	struct gendisk *disk;
	u64 cookie, bytes;
	bool has_gpt;

	if (!bdev || bdev_is_partition(bdev))
		return false;
	disk = bdev->bd_disk;
	cookie = READ_ONCE(disk->diskseq);
	bytes = bdev_nr_bytes(bdev);
	if (!cookie || cookie > MACHO_IO_MEDIA_DISK_MASK || !bytes)
		return false;
	has_gpt = READ_ONCE(disk->macho_gpt);
	*media = (struct macho_io_media) {
		.cookie = cookie,
		.disk_cookie = cookie,
		.bytes = bytes,
		.rdev = bdev->bd_dev,
		.major = macho_dev_major(bdev->bd_dev),
		.minor = macho_dev_minor(bdev->bd_dev),
		.unit = disk->first_minor,
		.bsd_unit = bsd_unit,
		.block_size = bdev_logical_block_size(bdev),
		.removable = !!(disk->flags & GENHD_FL_REMOVABLE),
		.writable = !bdev_read_only(bdev),
		.whole = true,
		.leaf = !has_gpt &&
			!(!(disk->flags & GENHD_FL_REMOVABLE) &&
			  READ_ONCE(bdev->bd_holder) != NULL),
		.has_gpt = has_gpt,
		.open = READ_ONCE(bdev->bd_holder) != NULL,
	};
	macho_io_sample_bdev_stats(bdev, &media->stats);
	strscpy(media->disk_name, disk->disk_name);
	strscpy(media->name, disk->disk_name);
	snprintf(media->bsd_name, sizeof(media->bsd_name), "disk%u", bsd_unit);
	if (has_gpt)
		strscpy(media->content, "GUID_partition_scheme");
	return true;
}

static void macho_io_append_gpt_partitions(struct block_device *whole_bdev,
					   unsigned int bsd_unit,
					   struct macho_io_media *whole,
					   struct macho_io_media_table *table)
{
	struct gendisk *disk = whole_bdev->bd_disk;
	u8 gen = READ_ONCE(disk->macho_part_gen) ?: 1;
	struct block_device *part;
	unsigned long idx;

	guard(rcu)();
	xa_for_each_start(&disk->part_tbl, idx, part, 1) {
		const struct partition_meta_info *info;
		struct macho_io_media *entry;
		bool part_open;
		u32 partno;
		u64 bytes;

		if (table->count >= MACHO_IO_MAX_MEDIA_ENTRIES)
			break;
		partno = bdev_partno(part);
		bytes = bdev_nr_bytes(part);
		if (!partno || partno > MACHO_IO_MAX_MEDIA_PARTS || !bytes)
			continue;
		info = READ_ONCE(part->bd_meta_info);
		part_open = READ_ONCE(part->bd_holder) != NULL;
		if (part_open)
			whole->open = true;
		entry = &table->entries[table->count++];
		*entry = (struct macho_io_media) {
			.cookie = whole->disk_cookie |
				  ((u64)partno << MACHO_IO_MEDIA_PART_SHIFT) |
				  ((u64)gen << MACHO_IO_MEDIA_GEN_SHIFT),
			.disk_cookie = whole->disk_cookie,
			.base = (u64)part->bd_start_sect << SECTOR_SHIFT,
			.bytes = bytes,
			.gpt_attrs = info ? info->gpt_attrs : 0,
			.rdev = part->bd_dev,
			.major = macho_dev_major(part->bd_dev),
			.minor = macho_dev_minor(part->bd_dev),
			.unit = whole->unit,
			.bsd_unit = bsd_unit,
			.block_size = whole->block_size,
			.partno = partno,
			.removable = whole->removable,
			.writable = !bdev_read_only(part),
			.whole = false,
			.leaf = true,
			.open = part_open,
		};
		strscpy(entry->disk_name, whole->disk_name);
		if (info && info->volname[0])
			strscpy(entry->name, info->volname);
		else
			snprintf(entry->name, sizeof(entry->name), "Untitled %u", partno);
		snprintf(entry->bsd_name, sizeof(entry->bsd_name), "disk%us%u", bsd_unit, partno);
		if (info && info->type_uuid[0])
			strscpy(entry->content, info->type_uuid);
		if (info && info->part_uuid[0])
			strscpy(entry->uuid, info->part_uuid);
		if (part_open ||
		    !strcasecmp(entry->content, "7C3457EF-0000-11AA-AA11-00306543ECAC") ||
		    (!whole->removable &&
		     (!strcasecmp(entry->content, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") ||
		      !strcasecmp(entry->content, "426F6F74-0000-11AA-AA11-00306543ECAC")))) {
			entry->leaf = false;
		}
	}
}
#endif

/* The volume provider owns its namespace; notification workers have no caller fs. */
static DEFINE_MUTEX(macho_io_media_root_lock);
static struct path macho_io_media_root;
static struct path macho_io_dev_dir;

#ifdef CONFIG_BLOCK
struct macho_io_tracked_disk {
	struct list_head node;
	struct gendisk *disk;
};

static DEFINE_SPINLOCK(macho_io_block_lock);
static LIST_HEAD(macho_io_tracked_disks);
static bool macho_io_block_iface_ready;
#endif

static bool macho_io_media_root_get(struct path *root)
{
#ifdef CONFIG_BLOCK
	struct super_block *sb;

	guard(mutex)(&macho_io_media_root_lock);
	if (!macho_io_media_root.dentry) {
		struct path candidate;

		if (!current->fs || (current->flags & PF_EXITING))
			return false;
		get_fs_root(current->fs, &candidate);
		sb = candidate.dentry->d_sb;
		if (candidate.dentry != sb->s_root || candidate.dentry != candidate.mnt->mnt_root ||
		    !macho_recovery_verity_volume(sb)) {
			path_put(&candidate);
			return false;
		}
		macho_io_media_root.mnt = candidate.mnt;
		smp_store_release(&macho_io_media_root.dentry, candidate.dentry);
	}
	*root = macho_io_media_root;
	path_get(root);
	return true;
#else
	return false;
#endif
}

#ifdef CONFIG_BLOCK
static struct dentry *macho_io_dev_dir_get_cached(void)
{
	guard(spinlock)(&macho_io_media_cache_lock);
	if (!macho_io_dev_dir.dentry || d_unlinked(macho_io_dev_dir.dentry) ||
	    d_mountpoint(macho_io_dev_dir.dentry))
		return NULL;
	return dget(macho_io_dev_dir.dentry);
}

static void macho_io_dev_dir_ensure(const struct path *root)
{
	struct dentry *cached = macho_io_dev_dir_get_cached();
	struct path dev_path = {}, old = {};

	if (cached) {
		dput(cached);
		return;
	}
	if (vfs_path_lookup(root->dentry, root->mnt, "dev", LOOKUP_DIRECTORY, &dev_path))
		return;
	scoped_guard(mutex, &macho_io_media_root_lock) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			old = macho_io_dev_dir;
			macho_io_dev_dir = dev_path;
		}
	}
	if (old.dentry)
		path_put(&old);
}

static bool macho_io_media_fingerprint(u64 *out_epoch, u64 *out_fp)
{
	static const char * const disk_names[MACHO_IO_MAX_MEDIA_DISKS] = {
		"disk0", "disk1", "disk2", "disk3", "disk4", "disk5", "disk6", "disk7",
	};
	struct dentry *root_dentry = smp_load_acquire(&macho_io_media_root.dentry);
	struct dentry *dev_dentry;
	struct block_device *root_bdev;
	bool is_mem_fs;
	u64 epoch, fp = 0x9e3779b97f4a7c15ULL;

	if (!READ_ONCE(macho_io_block_iface_ready) || !root_dentry)
		return false;
	root_bdev = root_dentry->d_sb->s_bdev;
	if (!root_bdev || bdev_is_partition(root_bdev))
		return false;
	dev_dentry = macho_io_dev_dir_get_cached();
	if (!dev_dentry)
		return false;

	epoch = atomic64_read(&iokit_media_epoch);
	fp ^= READ_ONCE(root_bdev->bd_disk->diskseq) ^
	      rol64((u64)bdev_nr_sectors(root_bdev), 19) ^
	      ((u64)READ_ONCE(root_bdev->bd_disk->macho_part_gen) << 8) ^
	      (READ_ONCE(root_bdev->bd_disk->macho_gpt) ? BIT_ULL(0) : 0) ^
	      (bdev_read_only(root_bdev) ? BIT_ULL(1) : 0);

	is_mem_fs = d_inode(dev_dentry)->i_op->lookup == simple_lookup;
	for (unsigned int unit = 1; unit < MACHO_IO_MAX_MEDIA_DISKS; unit++) {
		struct qstr q = QSTR_INIT(disk_names[unit], 5);
		struct dentry *d;
		dev_t rdev = 0;

		q.hash = full_name_hash(dev_dentry, q.name, q.len);
		d = d_lookup(dev_dentry, &q);
		if (!d) {
			if (!is_mem_fs) {
				dput(dev_dentry);
				return false;
			}
		} else {
			struct inode *ino = d_backing_inode(d);

			if (ino && S_ISBLK(ino->i_mode))
				rdev = ino->i_rdev;
			dput(d);
		}
		fp = rol64(fp, 11) ^ ((u64)unit << 32) ^ (u32)rdev;
	}
	dput(dev_dentry);

	scoped_guard(spinlock_irqsave, &macho_io_block_lock) {
		struct macho_io_tracked_disk *entry;

		list_for_each_entry(entry, &macho_io_tracked_disks, node) {
			struct gendisk *disk = entry->disk;
			struct block_device *bdev = disk->part0;
			bool has_gpt = READ_ONCE(disk->macho_gpt);
			u64 d_state;

			if (!bdev)
				continue;
			d_state = READ_ONCE(disk->diskseq) ^
				  rol64((u64)bdev_nr_sectors(bdev), 17) ^
				  ((u64)READ_ONCE(disk->macho_part_gen) << 8) ^
				  (has_gpt ? BIT_ULL(0) : 0) ^
				  (bdev_read_only(bdev) ? BIT_ULL(1) : 0) ^
				  (READ_ONCE(bdev->bd_holder) ? BIT_ULL(2) : 0) ^
				  ((disk->flags & GENHD_FL_REMOVABLE) ? BIT_ULL(3) : 0);
			fp = rol64(fp, 13) ^ d_state;
			if (has_gpt) {
				struct block_device *part;
				unsigned long idx;

				rcu_read_lock();
				xa_for_each_start(&disk->part_tbl, idx, part, 1) {
					u64 p_state = ((u64)idx << 48) ^
						      rol64((u64)bdev_nr_sectors(part), 9) ^
						      rol64((u64)part->bd_start_sect, 27) ^
						      (bdev_read_only(part) ? BIT_ULL(0) : 0) ^
						      (READ_ONCE(part->bd_holder) ? BIT_ULL(1) : 0);

					fp = rol64(fp, 7) ^ p_state;
				}
				rcu_read_unlock();
			}
		}
	}

	if (epoch != atomic64_read(&iokit_media_epoch))
		return false;
	*out_epoch = epoch;
	*out_fp = fp;
	return true;
}
#else
static bool macho_io_media_fingerprint(u64 *out_epoch, u64 *out_fp)
{
	return false;
}
#endif

/* Borrow the mounted block device for the duration of the root path reference. */
static bool macho_io_root_media(struct macho_io_media *media)
{
#ifdef CONFIG_BLOCK
	struct path root __free(path_put) = {};
	struct super_block *sb;

	if (!macho_io_media_root_get(&root))
		return false;
	sb = root.dentry->d_sb;
	if (!macho_io_fill_media(sb->s_bdev, 0, media))
		return false;
	media->open = true;
	return true;
#else
	return false;
#endif
}

static u64 macho_io_media_state(const struct macho_io_media *m)
{
	u64 h = m->cookie ^ rol64(m->bytes, 17) ^ rol64(m->base, 31) ^
		((u64)(m->bsd_unit + 1) << 8) ^ ((u64)m->partno << 16) ^
		((u64)m->apfs_role << 32) ^
		(m->whole ? BIT_ULL(0) : 0) ^ (m->leaf ? BIT_ULL(1) : 0) ^
		(m->has_gpt ? BIT_ULL(2) : 0) ^ (m->writable ? BIT_ULL(3) : 0) ^
		(m->is_apfs_volume ? BIT_ULL(4) : 0) ^
		(m->disk_hosts_apfs ? BIT_ULL(5) : 0);

	for (const char *p = m->content; *p; p++)
		h = rol64(h, 5) ^ (u8)*p;
	for (const char *p = m->uuid; *p; p++)
		h = rol64(h, 7) ^ (u8)*p;
	return h ?: 1;
}

static u64 macho_io_media_topology(const struct macho_io_media_table *table)
{
	u64 hash = 0;

	for (unsigned int i = 0; i < table->count; i++)
		hash = rol64(hash, 13) ^ macho_io_media_state(&table->entries[i]);
	return hash;
}

static u64 macho_io_snapshot_media_raw(struct macho_io_media_table *table, bool sync_nodes)
{
	*table = (struct macho_io_media_table){};
	if (!macho_io_root_media(&table->entries[0]))
		return 0;
	table->count = 1;
#ifdef CONFIG_BLOCK
	struct path root __free(path_put) = {};

	if (!macho_io_media_root_get(&root))
		return 0;
	macho_io_dev_dir_ensure(&root);
	for (unsigned int unit = 1; unit < MACHO_IO_MAX_MEDIA_DISKS; unit++) {
		struct macho_io_media candidate;
		struct file *bdev_file;
		struct file *node;
		char dev_path[20];
		bool is_blk, dup = false;
		dev_t rdev;

		if (table->count >= MACHO_IO_MAX_MEDIA_ENTRIES)
			break;
		snprintf(dev_path, sizeof(dev_path), "dev/disk%u", unit);
		node = file_open_root(&root, dev_path, O_PATH | O_NOFOLLOW, 0);
		if (IS_ERR(node))
			continue;
		is_blk = S_ISBLK(file_inode(node)->i_mode);
		rdev = file_inode(node)->i_rdev;
		fput(node);
		if (!is_blk)
			continue;
		bdev_file = bdev_file_open_by_dev(rdev, BLK_OPEN_READ, NULL, NULL);
		if (IS_ERR(bdev_file))
			continue;
		if (macho_diskimage_is_bdev(file_bdev(bdev_file)) ||
		    macho_apfs_is_bdev(file_bdev(bdev_file))) {
			fput(bdev_file);
			continue;
		}
		is_blk = macho_io_fill_media(file_bdev(bdev_file), unit,
					     &candidate);
		if (is_blk) {
			for (unsigned int i = 0; i < table->count; i++) {
				if (table->entries[i].whole &&
				    table->entries[i].disk_cookie == candidate.disk_cookie) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				unsigned int whole_idx = table->count++;

				table->entries[whole_idx] = candidate;
				if (sync_nodes)
					macho_io_sync_disk_part_nodes(unit,
								      file_bdev(bdev_file)->bd_disk);
				if (candidate.has_gpt)
					macho_io_append_gpt_partitions(file_bdev(bdev_file),
								       unit,
								       &table->entries[whole_idx],
								       table);
			}
		}
		fput(bdev_file);
	}
#endif
	return macho_io_media_topology(table);
}

static u64 macho_io_snapshot_media(struct macho_io_media_table *table, bool sync_nodes)
{
	u64 epoch = 0, fp = 0, post_epoch = 0, post_fp = 0, topology;
	bool fp_valid = macho_io_media_fingerprint(&epoch, &fp);

	if (fp_valid) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			if (macho_io_last_table_valid &&
			    macho_io_media_snap_epoch == epoch &&
			    macho_io_media_snap_fp == fp &&
			    (!sync_nodes || macho_io_media_nodes_synced)) {
				*table = macho_io_last_table;
				return macho_io_media_snap_topology;
			}
		}
	}
	topology = macho_io_snapshot_media_raw(table, sync_nodes);
	if (topology && table->count < MACHO_IO_MAX_MEDIA_ENTRIES &&
	    macho_io_media_fingerprint(&post_epoch, &post_fp) &&
	    (!fp_valid || (epoch == post_epoch && fp == post_fp))) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			macho_io_last_table = *table;
			macho_io_last_table_valid = true;
			macho_io_media_snap_epoch = post_epoch;
			macho_io_media_snap_fp = post_fp;
			macho_io_media_snap_topology = topology;
			if (sync_nodes)
				macho_io_media_nodes_synced = true;
		}
	}
	return topology;
}

static u64 macho_io_media_topology_version(void)
{
	struct macho_io_media_table *table __free(kfree) = NULL;
	u64 epoch, fp;

	if (macho_io_media_fingerprint(&epoch, &fp)) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			if (macho_io_last_table_valid &&
			    macho_io_media_snap_epoch == epoch &&
			    macho_io_media_snap_fp == fp)
				return macho_io_media_snap_topology;
		}
	}
	table = kzalloc_obj(*table, GFP_KERNEL_ACCOUNT);
	return table ? macho_io_snapshot_media(table, false) : 0;
}

static bool macho_io_media_by_cookie(const struct macho_io_media_table *table,
				     u64 cookie, struct macho_io_media *media)
{
	if (!cookie)
		return false;
	for (unsigned int i = 0; i < table->count; i++) {
		if (table->entries[i].cookie == cookie) {
			if (media)
				*media = table->entries[i];
			return true;
		}
	}
	return false;
}

static bool macho_io_find_media_cookie_ext(u64 cookie, struct macho_io_media *media,
					   bool allow_retired)
{
	struct macho_io_media_table *table __free(kfree) = NULL;
	u64 epoch, fp;

	if (!cookie)
		return false;
	if (macho_io_media_fingerprint(&epoch, &fp)) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			if (macho_io_last_table_valid &&
			    macho_io_media_nodes_synced &&
			    macho_io_media_snap_epoch == epoch &&
			    macho_io_media_snap_fp == fp)
				return macho_io_media_by_cookie(&macho_io_last_table,
								cookie, media);
		}
	}
	table = kzalloc_obj(*table, GFP_KERNEL_ACCOUNT);
	if (!table)
		return false;
	macho_io_snapshot_media(table, true);
	if (macho_io_media_by_cookie(table, cookie, media))
		return true;

	return false;
}

static bool macho_io_find_media_cookie(u64 cookie, struct macho_io_media *media)
{
	return macho_io_find_media_cookie_ext(cookie, media, false);
}

#ifdef CONFIG_BLOCK
static void macho_io_media_retry(struct work_struct *work);
static DECLARE_DELAYED_WORK(macho_io_media_retry_work, macho_io_media_retry);

static void macho_io_media_retry(struct work_struct *work)
{
	int error = macho_io_media_registry_refresh();

	if (error)
		mod_delayed_work(system_percpu_wq, &macho_io_media_retry_work,
				 msecs_to_jiffies(100));
}

void macho_io_media_rescan_notify(struct gendisk *disk)
{
	int error;

	if (macho_diskimage_rescan_partitions(disk))
		return;
	atomic64_inc(&iokit_media_epoch);
	error = macho_io_media_registry_refresh();
	if (error) {
		pr_warn_ratelimited("macho: registry media publication deferred: %d\n", error);
		mod_delayed_work(system_percpu_wq, &macho_io_media_retry_work,
				 msecs_to_jiffies(100));
	}
}

static int macho_io_block_add_dev(struct device *dev)
{
	if (dev->type == &disk_type &&
	    (macho_diskimage_is_gendisk(dev_to_disk(dev)) ||
	     macho_apfs_is_gendisk(dev_to_disk(dev))))
		return 0;
	atomic64_inc(&iokit_media_epoch);
	if (dev->type == &disk_type) {
		struct macho_io_tracked_disk *entry = kzalloc_obj(*entry, GFP_KERNEL);

		if (entry) {
			entry->disk = dev_to_disk(dev);
			scoped_guard(spinlock_irqsave, &macho_io_block_lock)
				list_add_tail(&entry->node, &macho_io_tracked_disks);
		} else {
			WRITE_ONCE(macho_io_block_iface_ready, false);
		}
	}
	if (smp_load_acquire(&macho_io_root_record))
		mod_delayed_work(system_percpu_wq, &macho_io_media_retry_work, 0);
	return 0;
}

static void macho_io_block_remove_dev(struct device *dev)
{
	if (dev->type == &disk_type &&
	    (macho_diskimage_is_gendisk(dev_to_disk(dev)) ||
	     macho_apfs_is_gendisk(dev_to_disk(dev))))
		return;
	atomic64_inc(&iokit_media_epoch);
	if (dev->type == &disk_type) {
		struct gendisk *disk = dev_to_disk(dev);
		struct macho_io_tracked_disk *entry, *tmp, *removed = NULL;

		scoped_guard(spinlock_irqsave, &macho_io_block_lock) {
			list_for_each_entry_safe(entry, tmp, &macho_io_tracked_disks, node) {
				if (entry->disk == disk) {
					list_del(&entry->node);
					removed = entry;
					break;
				}
			}
		}
		kfree(removed);
	}
	if (smp_load_acquire(&macho_io_root_record))
		mod_delayed_work(system_percpu_wq, &macho_io_media_retry_work, 0);
}

static struct class_interface macho_io_block_iface = {
	.class = &block_class,
	.add_dev = macho_io_block_add_dev,
	.remove_dev = macho_io_block_remove_dev,
};

static int __init macho_io_block_notifier_init(void)
{
	WRITE_ONCE(macho_io_block_iface_ready, true);
	if (class_interface_register(&macho_io_block_iface))
		WRITE_ONCE(macho_io_block_iface_ready, false);
	return 0;
}
late_initcall(macho_io_block_notifier_init);
#endif

struct macho_bluetooth_client {
	struct mm_struct *owner;
	struct macho_endpoint *wake;
	struct file *rings[2];
	unsigned long mappings[2];
	bool mapping_pending[2];
};

#define MACHO_BLUETOOTH_RING_SIZE 0x100d
#define MACHO_BLUETOOTH_NOTIFICATION 0x426c7554


struct macho_pointer_client {
	u64 cookie;
	struct macho_hid_event_queue *queue;
	struct macho_hid_pointer_subscription *subscription;
	struct mutex wake_lock;
	struct macho_endpoint *wake;
	struct work_struct delivery;
};

static void macho_pointer_deliver(struct work_struct *delivery)
{
	struct macho_pointer_client *client = container_of(delivery,
			struct macho_pointer_client, delivery);
	struct macho_msg_header *header;
	struct macho_msg *msg;

	guard(mutex)(&client->wake_lock);
	if (!client->wake)
		return;

	msg = macho_msg_alloc_kernel(sizeof(*header));
	if (!msg)
		return;
	header = (void *)msg->data;
	header->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	header->size = sizeof(*header);
	if (macho_endpoint_enqueue(client->wake, msg, false, NULL))
		macho_msg_free(msg);
	macho_fb_sync_cursor(0);
}

static void macho_pointer_report(void *context, const struct macho_hid_pointer_report *report)
{
	struct macho_pointer_client *client = context;

	if (macho_hid_event_queue_push(client->queue, report))
		schedule_work(&client->delivery);
}

static bool macho_pointer_present(u64 cookie)
{
	struct macho_hid_pointer_info info;

	return macho_hid_service_get(cookie, &info);
}

static struct macho_pointer_client *macho_pointer_client_create(u64 cookie, u64 sender_id)
{
	struct macho_pointer_client *client;

	if (!macho_pointer_present(cookie))
		return ERR_PTR(-ENODEV);
	client = kzalloc_obj(*client, GFP_KERNEL_ACCOUNT);
	if (!client)
		return ERR_PTR(-ENOMEM);

	client->queue = macho_hid_event_queue_create(sender_id);
	if (IS_ERR(client->queue)) {
		int err = PTR_ERR(client->queue);

		kfree(client);
		return ERR_PTR(err);
	}
	client->cookie = cookie;
	mutex_init(&client->wake_lock);
	INIT_WORK(&client->delivery, macho_pointer_deliver);
	return client;
}

static void macho_pointer_client_close(struct macho_pointer_client *client)
{
	if (client->subscription) {
		macho_hid_pointer_unsubscribe(client->subscription);
		client->subscription = NULL;
	}
}

static void macho_pointer_client_destroy(struct macho_pointer_client *client)
{
	if (!client)
		return;
	macho_pointer_client_close(client);
	/* Unsubscribe drains input callbacks. The worker never takes ipc->lock. */
	cancel_work_sync(&client->delivery);
	macho_send_drop(client->wake);
	macho_hid_event_queue_destroy(client->queue);
	kfree(client);
}


static void macho_io_fb_cursor_release(struct file *cursor)
{
	struct inode *inode = file_inode(cursor);

	inode_lock(inode);
	truncate_setsize(inode, 0);
	inode_unlock(inode);
	fput(cursor);
}

static u32 macho_io_fb_cursor_unmap(struct file *cursor, unsigned long addr);

static void macho_bluetooth_client_destroy(struct macho_bluetooth_client *client,
					   struct mm_struct *mm)
{
	if (!client)
		return;
	for (unsigned int i = 0; i < ARRAY_SIZE(client->rings); i++) {
		if (!client->rings[i])
			continue;
		if (mm == client->owner && client->mappings[i])
			macho_io_fb_cursor_unmap(client->rings[i], client->mappings[i]);
		macho_io_fb_cursor_release(client->rings[i]);
	}
	macho_send_drop(client->wake);
	mmdrop(client->owner);
	kfree(client);
}

/* The default LiveFS domain has one notification destination. */
static DEFINE_MUTEX(macho_lifs_lock);
static struct macho_ipc_port *macho_lifs_owner;
static struct macho_endpoint *macho_lifs_wake;

static void macho_lifs_close(struct macho_ipc_port *port)
{
	struct macho_endpoint *wake = NULL;

	port->user_client_open = false;
	scoped_guard(mutex, &macho_lifs_lock) {
		if (macho_lifs_owner == port) {
			macho_lifs_owner = NULL;
			swap(wake, macho_lifs_wake);
		}
	}
	macho_send_drop(wake);
}

struct macho_io_accel_id {
	struct list_head node;
	struct macho_ipc_port *owner;
	u32 index;
};

/*
 * All connections share an ID namespace. Only user-client references exist
 * until a kernel accelerator backend can retain these IDs.
 */
static DEFINE_XARRAY_ALLOC(macho_io_accel_ids);
static DEFINE_MUTEX(macho_io_accel_lock);

static void macho_io_accel_id_release(struct macho_io_accel_id *id)
{
	lockdep_assert_held(&macho_io_accel_lock);
	xa_erase(&macho_io_accel_ids, id->index);
	list_del(&id->node);
	kfree(id);
}

static void macho_io_accel_client_close(struct macho_ipc_port *port)
{
	struct macho_io_accel_id *id, *next;

	port->acceleration_client.open = false;
	guard(mutex)(&macho_io_accel_lock);
	list_for_each_entry_safe(id, next, &port->acceleration_client.ids, node)
		macho_io_accel_id_release(id);
}

#define MACHO_FB_SHARED_CONN_BIT BIT_ULL(63)

#define MACHO_IOFB_VBL_INTERRUPT	0x76626c20U /* 'vbl ' */
#define MACHO_IOFB_HBL_INTERRUPT	0x68626c20U /* 'hbl ' */
#define MACHO_IOFB_VSYNC_NOTIFY		0x76736e63U /* 'vsnc' */
#define MACHO_IOFB_CONNECT_INTERRUPT	0x64636920U /* 'dci ' */
#define MACHO_IOFB_CHANGED_INTERRUPT	0x63686e67U /* 'chng' */
#define MACHO_IOFB_ONLINE_INTERRUPT	0x61646420U /* 'add ' */
#define MACHO_IOFB_OFFLINE_INTERRUPT	0x72656d76U /* 'remv' */
#define MACHO_IOFB_WSWAIT_NOTIFY	0x77737276U /* 'wsrv' */

struct macho_io_fb_notify {
	struct list_head node;
	struct macho_ipc_port *owner;
	u64 cookie;
	u32 type;
	s32 refcon;
	struct macho_endpoint *wake;
	bool initialized, sleeping, pending;
};

static DEFINE_MUTEX(macho_io_fb_notify_lock);
static LIST_HEAD(macho_io_fb_notifications);

static bool macho_io_fb_is_vbl_type(u32 type)
{
	return type == MACHO_IOFB_VBL_INTERRUPT ||
	       type == MACHO_IOFB_HBL_INTERRUPT ||
	       type == MACHO_IOFB_VSYNC_NOTIFY;
}

static bool macho_io_fb_valid_notify_type(u32 type)
{
	return !type || macho_io_fb_is_vbl_type(type) ||
	       type == MACHO_IOFB_CONNECT_INTERRUPT ||
	       type == MACHO_IOFB_CHANGED_INTERRUPT ||
	       type == MACHO_IOFB_ONLINE_INTERRUPT ||
	       type == MACHO_IOFB_OFFLINE_INTERRUPT ||
	       type == MACHO_IOFB_WSWAIT_NOTIFY;
}

static DECLARE_WAIT_QUEUE_HEAD(macho_io_fb_wait);

/* With no closing owner, retire only servers whose head disappeared.
 * FourCC clients still need the topology notification on disconnect.
 * DRM calls us only after dropping its topology lock. */
static void macho_io_fb_notify_prune(struct macho_ipc_port *owner)
{
	struct macho_io_fb_notify *entry, *next;
	struct macho_fb_snapshot fb;
	LIST_HEAD(reap);

	scoped_guard(mutex, &macho_io_fb_notify_lock) {
		list_for_each_entry_safe(entry, next, &macho_io_fb_notifications, node) {
			if (owner ? entry->owner != owner :
			    entry->type || macho_fb_snapshot(entry->cookie, &fb))
				continue;
			list_move_tail(&entry->node, &reap);
			if (!entry->type)
				wake_up_all(&macho_io_fb_wait);
		}
	}
	list_for_each_entry_safe(entry, next, &reap, node) {
		list_del(&entry->node);
		macho_send_drop(entry->wake);
		kfree(entry);
	}
}

static bool macho_io_fb_send_ping(struct macho_endpoint *wake, s32 refcon, bool server)
{
	struct macho_msg_header *header;
	struct macho_msg *msg = macho_msg_alloc_kernel(sizeof(*header));

	if (!msg)
		return false;
	header = (void *)msg->data;
	header->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	header->size = sizeof(*header);
	header->id = refcon;
	/* IOFramebuffer sends server messages with MACH_SEND_KERNEL_DEFAULT.
	 * The two handshake headers must both fit even for a one-slot port. */
	if (macho_endpoint_enqueue(wake, msg, server, NULL)) {
		macho_msg_free(msg);
		return false;
	}
	return true;
}

/* The IOFramebuffer server registers type zero for the original power
 * protocol. Its header-only messages are independent of FourCC interrupts.
 * Serialize the initial handshake and power transitions without holding
 * ipc->lock or the list lock over an endpoint enqueue. */
static DEFINE_MUTEX(macho_io_fb_server_lock);
static bool macho_io_fb_asleep;

#ifdef CONFIG_PM_SLEEP
static bool macho_io_fb_sleep_pending(void)
{
	struct macho_io_fb_notify *entry;

	guard(mutex)(&macho_io_fb_notify_lock);
	list_for_each_entry(entry, &macho_io_fb_notifications, node)
		if (!entry->type && macho_io_fb_asleep &&
		    (!entry->initialized || !entry->sleeping || entry->pending))
			return true;
	return false;
}
#endif

/* Called after installing a server port or changing the global power target.
 * Never retain a client pointer across the unlock. A concurrent registration
 * resets initialized and will receive its own handshake before a state ID. */
static void macho_io_fb_sync_servers(void)
{
	guard(mutex)(&macho_io_fb_server_lock);
	for (;;) {
		struct macho_io_fb_notify *entry;
		struct macho_endpoint *wake = NULL;
		bool initial, sleeping;
		u64 cookie;

		scoped_guard(mutex, &macho_io_fb_notify_lock) {
			list_for_each_entry(entry, &macho_io_fb_notifications, node) {
				if (entry->type || (entry->initialized &&
						    entry->sleeping == macho_io_fb_asleep))
					continue;
				initial = !entry->initialized;
				sleeping = macho_io_fb_asleep;
				cookie = entry->cookie;
				wake = macho_send_hold(entry->wake);
				entry->initialized = true;
				/* Register awake. On a sleeping system the next pass
				 * arms the ACK only after both handshake messages. */
				entry->sleeping = !initial && sleeping;
				entry->pending = !initial;
				break;
			}
		}
		if (!wake)
			break;
		if (initial) {
			/* kIOFBNS_Rendezvous, followed by -IOGRAPHICSTYPES_REV.
			 * The server already assumes Wake on registration. */
			macho_io_fb_send_ping(wake, (s32)0x87654321U, true);
			macho_io_fb_send_ping(wake, -76, true);
		} else if (!macho_io_fb_send_ping(wake, sleeping ? 0 : 1, true)) {
			/* No acknowledgement is possible for an undelivered message. */
			guard(mutex)(&macho_io_fb_notify_lock);
			list_for_each_entry(entry, &macho_io_fb_notifications, node) {
				if (!entry->type && entry->cookie == cookie && entry->wake == wake)
					entry->pending = false;
			}
			wake_up_all(&macho_io_fb_wait);
		}
		macho_send_drop(wake);
	}
}

#ifdef CONFIG_PM_SLEEP
void macho_io_fb_power(bool awake)
{
	scoped_guard(mutex, &macho_io_fb_notify_lock)
		macho_io_fb_asleep = !awake;
	macho_io_fb_sync_servers();
}

void macho_io_fb_wait_for_sleep(unsigned long deadline)
{
	unsigned long now = jiffies;

	if (!wait_event_timeout(macho_io_fb_wait, !macho_io_fb_sleep_pending(),
				time_before(now, deadline) ? deadline - now : 0))
		pr_warn_ratelimited("IOKit: framebuffer sleep acknowledgement timed out\n");
}
#endif

static void macho_io_fb_acknowledge(struct macho_ipc_port *connection)
{
	struct macho_io_fb_notify *entry;

	guard(mutex)(&macho_io_fb_notify_lock);
	list_for_each_entry(entry, &macho_io_fb_notifications, node) {
		if (!entry->type && entry->owner == connection && entry->pending) {
			entry->pending = false;
			wake_up_all(&macho_io_fb_wait);
			break;
		}
	}
}

static bool macho_io_fb_deliver_notifications(u64 cookie, bool vbl_only)
{
	struct {
		struct macho_endpoint *wake;
		s32 refcon;
	} targets[16];
	struct macho_io_fb_notify *entry;
	u32 count = 0;
	bool any = false;

	scoped_guard(mutex, &macho_io_fb_notify_lock) {
		list_for_each_entry(entry, &macho_io_fb_notifications, node) {
			if (!entry->wake || !entry->type)
				continue;
			if (cookie && entry->cookie != cookie)
				continue;
			if (vbl_only != macho_io_fb_is_vbl_type(entry->type))
				continue;
			any = true;
			if (count < ARRAY_SIZE(targets)) {
				targets[count].wake = macho_send_hold(entry->wake);
				targets[count].refcon = entry->refcon;
				count++;
			}
		}
	}
	for (u32 i = 0; i < count; i++) {
		macho_io_fb_send_ping(targets[i].wake, targets[i].refcon, false);
		macho_send_drop(targets[i].wake);
	}
	return any;
}

static void macho_io_surface_meta_drop_client(struct macho_surface_client *client);

static void macho_io_end_connection(struct macho_ipc_port *port, struct mm_struct *mm)
{
	if (port->kind == MACHO_PORT_IO_REIMS_PIPE) {
		macho_reims_pipe_close(port->reims_pipe);
		macho_reims_pipe_put(port->reims_pipe);
		port->reims_pipe = NULL;
		return;
	}
	if (port->kind == MACHO_PORT_IO_REIMS_CLIENT) {
		struct macho_reims_client *client = port->reims_client;

		if (client) {
			port->reims_client = NULL;
			macho_reims_close(client);
			macho_reims_put(client);
		}
		return;
	}
	if (port->kind == MACHO_PORT_IO_LIFS_CLIENT) {
		macho_lifs_close(port);
		return;
	}
	if (port->kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
		macho_bluetooth_client_destroy(port->bluetooth_client, mm);
		port->bluetooth_client = NULL;
		return;
	}
	if (port->kind == MACHO_PORT_IO_POINTER_CONNECTION) {
		macho_pointer_client_destroy(port->pointer_client);
		port->pointer_client = NULL;
		return;
	}
	if (port->kind == MACHO_PORT_IO_SURFACE_USER_CLIENT) {
		struct macho_surface_client *client = port->surface_client;

		if (client) {
			WRITE_ONCE(port->surface_client, NULL);
			macho_io_surface_meta_drop_client(client);
			macho_surface_client_destroy(client);
		}
		return;
	}
	if (port->kind == MACHO_PORT_IO_ACCELERATION_CLIENT) {
		macho_io_accel_client_close(port);
		return;
	}
	if (port->kind == MACHO_PORT_IO_GPU_WRANGLER_CONNECTION) {
		port->gpu_wrangler_client.open = false;
		port->gpu_wrangler_client.version = 0;
		return;
	}
	if (port->kind == MACHO_PORT_IO_HID_CONNECTION) {
		if (port->hid_session) {
			macho_hid_session_destroy(port->hid_session);
			port->hid_session = NULL;
		}
		return;
	}
	macho_io_fb_notify_prune(port);
	if (!port->fb_shared) {
		if (port->fb_mapping) {
			if (mm)
				macho_fb_unmap_aperture(mm, port->fb_mapping);
			fput(port->fb_mapping);
			port->fb_mapping = NULL;
		}
		if (port->fb_cursor) {
			macho_fb_set_cursor(port->fb_cookie, NULL, NULL);
			macho_io_fb_cursor_release(port->fb_cursor);
			port->fb_cursor = NULL;
		}
		macho_fb_release(port->fb_cookie);
	}
	port->fb_shared = false;
	port->fb_cookie = 0;
}


void macho_io_port_destroy(struct macho_ipc_port *port, struct mm_struct *mm)
{
	macho_surface_event_unmap(port->surface_event_view);
	port->surface_event_view = NULL;
	if (port->kind == MACHO_PORT_IO_SERVICE) {
		macho_io_service_put(port->io_service);
		port->io_service = NULL;
		return;
	}
	if (port->kind == MACHO_PORT_IO_NOTIFICATION ||
	    port->kind == MACHO_PORT_IO_SERVICE_ITERATOR) {
		macho_io_iterator_put(port->io_iterator);
		port->io_iterator = NULL;
		return;
	}
	if (port->kind == MACHO_PORT_IO_CONNECTION ||
	    port->kind == MACHO_PORT_IO_REIMS_CLIENT ||
	    port->kind == MACHO_PORT_IO_REIMS_PIPE ||
	    port->kind == MACHO_PORT_IO_SURFACE_USER_CLIENT ||
	    port->kind == MACHO_PORT_IO_ACCELERATION_CLIENT ||
	    port->kind == MACHO_PORT_IO_POINTER_CONNECTION ||
	    port->kind == MACHO_PORT_IO_BLUETOOTH_CLIENT ||
	    port->kind == MACHO_PORT_IO_LIFS_CLIENT ||
	    port->kind == MACHO_PORT_IO_HID_CONNECTION)
		macho_io_end_connection(port, mm);
}

void macho_io_port_detach(struct macho_ipc_port *port)
{
	/* Active synchronous calls pin the object, potentially while waiting on it. */
	if (port->kind == MACHO_PORT_IO_REIMS_CLIENT || port->kind == MACHO_PORT_IO_REIMS_PIPE)
		macho_io_end_connection(port, NULL);
}

void macho_io_abort_transfer(enum macho_port_kind kind, u64 value)
{
	if (!value)
		return;
	if (kind == MACHO_PORT_IO_SERVICE)
		macho_io_service_put((void *)(unsigned long)value);
	else if (kind == MACHO_PORT_IO_NOTIFICATION || kind == MACHO_PORT_IO_SERVICE_ITERATOR)
		macho_io_iterator_put((void *)(unsigned long)value);
	else if (kind == MACHO_PORT_IO_REIMS_PIPE) {
		struct macho_reims_pipe *pipe = (void *)(unsigned long)value;

		macho_reims_pipe_close(pipe);
		macho_reims_pipe_put(pipe);
	} else if (kind == MACHO_PORT_IO_REIMS_CLIENT) {
		struct macho_reims_client *client = (void *)(unsigned long)value;

		macho_reims_close(client);
		macho_reims_put(client);
	}
	else if (kind == MACHO_PORT_IO_CONNECTION) {
		if (!(value & MACHO_FB_SHARED_CONN_BIT))
			macho_fb_release(value);
	}
	else if (kind == MACHO_PORT_IO_HID_CONNECTION)
		macho_hid_session_destroy((void *)(unsigned long)value);
	else if (kind == MACHO_PORT_IO_POINTER_CONNECTION)
		macho_pointer_client_destroy((void *)(unsigned long)value);
}

int macho_io_port_init(struct macho_ipc_port *port, enum macho_port_kind kind, u64 value)
{
	if (kind == MACHO_PORT_IO_SERVICE) {
		port->io_service = (void *)(unsigned long)value;
		macho_io_service_get(port->io_service);
	} else if (kind == MACHO_PORT_IO_NOTIFICATION || kind == MACHO_PORT_IO_SERVICE_ITERATOR) {
		port->io_iterator = (void *)(unsigned long)value;
	} else if (kind == MACHO_PORT_IO_DT_ITERATOR) {
		u8 origin = value >> MACHO_IO_ITER_ORIGIN_SHIFT;

		port->dt_iterator.stack[0].origin = origin;
		port->dt_iterator.stack[0].current_node = origin;
		port->dt_iterator.parents = value & MACHO_IO_ITER_PARENTS;
		port->dt_iterator.recursive = value & MACHO_IO_ITER_RECURSIVE;
	} else if (kind == MACHO_PORT_IO_REGISTRY_ITERATOR) {
		if (value & MACHO_IO_ITER_POINTER_ORIGIN) {
			port->registry_iterator.origin = MACHO_PORT_IO_POINTER_SERVICE;
			port->registry_iterator.pointer_origin =
				(value & ~MACHO_IO_ITER_POINTER_ORIGIN) >> MACHO_IO_ITER_ORIGIN_SHIFT;
		} else if (value & MACHO_IO_ITER_MEDIA_ORIGIN) {
			if (value & MACHO_IO_ITER_MEDIA_DEVICE)
				port->registry_iterator.origin = MACHO_PORT_IO_MEDIA_DEVICE;
			else if (value & MACHO_IO_ITER_PARTITION_SCHEME)
				port->registry_iterator.origin = MACHO_PORT_IO_PARTITION_SCHEME;
			else
				port->registry_iterator.origin = MACHO_PORT_IO_MEDIA;
			port->registry_iterator.media_origin =
				(value >> MACHO_IO_ITER_ORIGIN_SHIFT) & MACHO_IO_MEDIA_COOKIE_MAX;
		} else if (value & MACHO_IO_ITER_FB_DISPLAY_ORIGIN) {
			port->registry_iterator.origin = MACHO_PORT_IO_FB_DISPLAY;
			port->registry_iterator.fb_origin =
				(value & ~MACHO_IO_ITER_FB_DISPLAY_ORIGIN) >> MACHO_IO_ITER_ORIGIN_SHIFT;
		} else {
			port->registry_iterator.origin = value >> MACHO_IO_ITER_ORIGIN_SHIFT;
		}
		port->registry_iterator.parents = value & MACHO_IO_ITER_PARENTS;
		port->registry_iterator.recursive = value & MACHO_IO_ITER_RECURSIVE;
		port->registry_iterator.power = value & MACHO_IO_ITER_POWER;
		if (!port->registry_iterator.power) {
			port->registry_iterator.version = macho_fb_topology_version();
			port->registry_iterator.media_cookie = macho_io_media_topology_version();
			port->registry_iterator.pointer_version = macho_hid_pointer_topology_version();
			port->registry_iterator.hid_available = macho_hid_available();
		}
	} else if (kind == MACHO_PORT_IO_HID_CONNECTION) {
		port->hid_session = (void *)(unsigned long)value;
	} else if (kind == MACHO_PORT_IO_POINTER_CONNECTION) {
		port->pointer_client = (void *)(unsigned long)value;
	} else if (kind == MACHO_PORT_IO_REIMS_CLIENT) {
		port->reims_client = (void *)(unsigned long)value;
	} else if (kind == MACHO_PORT_IO_REIMS_PIPE) {
		port->reims_pipe = (void *)(unsigned long)value;
	} else if (kind == MACHO_PORT_IO_ACCELERATION_CLIENT) {
		INIT_LIST_HEAD(&port->acceleration_client.ids);
		port->acceleration_client.open = true;
	} else if (kind == MACHO_PORT_IO_GPU_WRANGLER_CONNECTION) {
		port->gpu_wrangler_client.type = value;
		port->gpu_wrangler_client.open = true;
	} else if (kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
		port->bluetooth_client = kzalloc_obj(*port->bluetooth_client, GFP_KERNEL_ACCOUNT);
		if (!port->bluetooth_client)
			return -ENOMEM;
		port->bluetooth_client->owner = current->mm;
		mmgrab(current->mm);
	} else if (kind == MACHO_PORT_IO_SURFACE_USER_CLIENT) {
		port->surface_client = macho_surface_client_create();
		if (IS_ERR(port->surface_client))
			return PTR_ERR(port->surface_client);
	} else if (kind == MACHO_PORT_IO_PM_USER_CLIENT ||
		   kind == MACHO_PORT_IO_HID_PARAM_CLIENT ||
		   kind == MACHO_PORT_IO_LIFS_CLIENT ||
		   kind == MACHO_PORT_IO_NETWORK_STACK_CLIENT) {
		port->user_client_open = true;
	} else if (kind == MACHO_PORT_IO_POINTER_ITERATOR ||
		   kind == MACHO_PORT_IO_HID_SERVICE_ITERATOR) {
		port->pointer_iterator.only_cookie = value;
		port->pointer_iterator.version = macho_hid_pointer_topology_version();
	} else if (kind == MACHO_PORT_IO_MEDIA_MATCH_ITERATOR ||
		   kind == MACHO_PORT_IO_MEDIA_DEVICE_MATCH_ITERATOR ||
		   kind == MACHO_PORT_IO_PARTITION_SCHEME_MATCH_ITERATOR) {
		port->media_iterator.only_cookie = value;
		port->media_iterator.topology = macho_io_media_topology_version();
	} else if (kind == MACHO_PORT_IO_CONNECTION) {
		port->fb_shared = !!(value & MACHO_FB_SHARED_CONN_BIT);
		port->fb_cookie = value & ~MACHO_FB_SHARED_CONN_BIT;
	} else if (kind == MACHO_PORT_IO_POINTER_SERVICE || kind == MACHO_PORT_IO_MEDIA ||
		   kind == MACHO_PORT_IO_MEDIA_DEVICE ||
		   kind == MACHO_PORT_IO_PARTITION_SCHEME ||
		   kind == MACHO_PORT_IO_FB || kind == MACHO_PORT_IO_FB_DISPLAY ||
		   kind == MACHO_PORT_IO_ITERATOR || kind == MACHO_PORT_IO_FB_CHILD_ITERATOR) {
		port->fb_cookie = value;
	}
	return 0;
}

void macho_io_port_publish(struct macho_ipc_port *port)
{
	if (port->kind == MACHO_PORT_IO_NOTIFICATION) {
		macho_io_notification_bind(port->io_iterator, port->registration_send, port->name);
		return;
	}
}

void macho_io_port_abort(struct macho_ipc_port *port)
{
	/* SERVICE init borrows the message reference and acquires its own. */
	if (port->kind == MACHO_PORT_IO_SERVICE) {
		macho_io_service_put(port->io_service);
		port->io_service = NULL;
	}
	/* Iterator init adopts only after successful name allocation. */
	if (port->kind == MACHO_PORT_IO_SURFACE_USER_CLIENT) {
		macho_io_surface_meta_drop_client(port->surface_client);
		macho_surface_client_destroy(port->surface_client);
	}
	if (port->kind == MACHO_PORT_IO_BLUETOOTH_CLIENT)
		macho_bluetooth_client_destroy(port->bluetooth_client, NULL);
}

#define MACHO_IO_NOT_PRIVILEGED		0xe00002c1U
#define MACHO_IO_NO_DEVICE		0xe00002c0U
#define MACHO_IO_NO_MEMORY		0xe00002bdU
#define MACHO_IO_NO_RESOURCES		0xe00002beU
#define MACHO_IO_BAD_MESSAGE_ID		0xe00002c6U
#define MACHO_IO_ERROR			0xe00002bcU
#define MACHO_IO_MESSAGE_TOO_LARGE	0xe00002e1U
#define MACHO_IO_NOT_PERMITTED		0xe00002e2U
#define MACHO_IO_BAD_ARGUMENT		0xe00002c2U
#define MACHO_IO_UNSUPPORTED		0xe00002c7U
#define MACHO_IO_NO_SPACE		0xe00002dbU
#define MACHO_IO_STRUCT_INBAND_MAX	4096U
#define IO_SERIALIZE_MAGIC		0xd3U
#define IO_SERIALIZE_DICTIONARY		0x01000000U
#define IO_SERIALIZE_ARRAY		0x02000000U
#define IO_SERIALIZE_SET		0x03000000U
#define IO_SERIALIZE_NUMBER		0x04000000U
#define IO_SERIALIZE_SYMBOL		0x08000000U
#define IO_SERIALIZE_STRING		0x09000000U
#define IO_SERIALIZE_DATA		0x0a000000U
#define IO_SERIALIZE_BOOLEAN		0x0b000000U
#define IO_SERIALIZE_OBJECT		0x0c000000U
#define IO_SERIALIZE_TYPE_MASK		0x7f000000U
#define IO_SERIALIZE_END		0x80000000U
#define IO_SERIALIZE_LENGTH_MASK	0x00ffffffU
#define MACHO_IO_ROOT_ENTRY_ID		0x100000100ULL
#define MACHO_IO_PM_ENTRY_ID_BASE	0x4000000000000000ULL
#define MACHO_IO_HID_ENTRY_ID		0x4000000000000100ULL
#define MACHO_IO_GPU_WRANGLER_ENTRY_ID	0x4000000000000101ULL
#define MACHO_IO_RESOURCES_ENTRY_ID	0x4000000000000102ULL
#define MACHO_IO_LIFS_ENTRY_ID		0x4000000000000105ULL
#define MACHO_IO_NVRAM_ENTRY_ID		0x4000000000000106ULL
#define MACHO_IO_DISPLAY_WRANGLER_ENTRY_ID 0x4000000000000107ULL
#define MACHO_IO_NETWORK_STACK_ENTRY_ID	0x4000000000000109ULL
#define MACHO_IO_DT_EFI_ENTRY_ID		0x400000000000010aULL
#define MACHO_IO_DT_EFI_PLATFORM_ENTRY_ID 0x400000000000010bULL
/* 0x400000000000010cULL is reserved for MACHO_IO_AMFI_ENTRY_ID in macho_lwcr.h */
#define MACHO_IO_WATCHDOG_ENTRY_ID	0x4000000000000120ULL
#define MACHO_IO_SMART_BATTERY_ENTRY_ID	0x4000000000000121ULL
#define MACHO_IO_SMC_ENTRY_ID		0x4000000000000122ULL
#define MACHO_IO_ALS_ENTRY_ID		0x4000000000000123ULL
#define MACHO_IO_KBD_BL_ENTRY_ID	0x4000000000000124ULL
#define MACHO_IO_SURFACE_ROOT_ENTRY_ID	0x4000000000000103ULL
#define MACHO_IO_POINTER_ID_BASE	0x5000000000000000ULL
#define MACHO_IO_MEDIA_ID_BASE		0x6000000000000000ULL
#define MACHO_IO_BOOT_APFS_STORE_ID	0x6100000000000001ULL
#define MACHO_IO_BOOT_APFS_SCHEME_ID	0x6100000000000002ULL
#define MACHO_IO_BOOT_APFS_MEDIA_ID	0x6100000000000003ULL
#define MACHO_IO_BOOT_APFS_CONTAINER_ID	0x6100000000000004ULL
#define MACHO_IO_BOOT_APFS_VOL_ID_BASE	0x6100000000000010ULL
#define MACHO_IO_PARTITION_SCHEME_ID_BASE 0x6400000000000000ULL
#define MACHO_IO_FB_DISPLAY_ID_BASE	0x7000000000000000ULL
#define MACHO_IO_MEDIA_DEVICE_ID_BASE	0x6800000000000000ULL
#define MACHO_IO_BLOCK_DRIVER_ID_BASE	0x6c00000000000000ULL
#define MACHO_IO_NET_BUS_ID_BASE	0x7800000000000000ULL
#define MACHO_IO_NET_CTRL_ID_BASE	0x7900000000000000ULL
#define MACHO_IO_NET_IF_ID_BASE		0x7a00000000000000ULL
#define MACHO_IO_AUDIO_ID_BASE		0x7c00000000000000ULL
#define MACHO_IO_CAMERA_ID_BASE		0x7b00000000000000ULL
#define MACHO_IO_BLUETOOTH_ID_BASE	0x7d00000000000000ULL
#define MACHO_IO_AUX_UC_ID_BASE		0x7e00000000000000ULL

#define MACHO_IO_BACKEND_WATCHDOG		0x10001U
#define MACHO_IO_BACKEND_SMART_BATTERY		0x10004U
#define MACHO_IO_BACKEND_SMC			0x10005U
#define MACHO_IO_BACKEND_ALS			0x10006U
#define MACHO_IO_BACKEND_KBD_BACKLIGHT		0x10007U
#define MACHO_IO_BACKEND_CAMERA			0x10008U
#define MACHO_IO_BACKEND_BLTH_UART		0x10009U
#define MACHO_IO_BACKEND_BLOCK_DRIVER		0x1000aU
#define MACHO_IO_BACKEND_BOOT_APFS_STORE	0x1000bU
#define MACHO_IO_BACKEND_BOOT_APFS_SCHEME	0x1000cU
#define MACHO_IO_BACKEND_BOOT_APFS_MEDIA	0x1000dU
#define MACHO_IO_BACKEND_BOOT_APFS_CONTAINER	0x1000eU
#define MACHO_IO_BACKEND_BOOT_APFS_VOLUME	0x1000fU

/* The compatibility class identifies a live Linux fbdev framebuffer. */
static int macho_io_registry_refresh(void);
static int macho_io_media_registry_refresh(void);

static const char macho_fb_class[] = "IOGOPFramebuffer";
static const char macho_reims_fb_class[] = "ReimsGraphicsAMD";
static const char macho_pm_class[] = "IOPMrootDomain";
static const char macho_hid_class[] = "IOHIDSystem";
static const char macho_pointer_class[] = "LinuxRelativePointer";
static const char macho_media_class[] = "IOMedia";
static const char macho_partition_scheme_class[] = "IOGUIDPartitionScheme";
static const char macho_lifs_class[] = "com_apple_filesystems_lifs";
static const char macho_lifs_path[] = "IOService:/IOResources/com_apple_filesystems_lifs";
static const char macho_lifs_bundle[] = "com.apple.filesystems.lifs";
static const char macho_media_device_class[] = "IOBlockStorageDevice";
static const char macho_media_device_name[] = "LinuxBlockStorage";
static const char macho_bluetooth_class[] = "IOBluetoothHCIController";
static const char macho_bluetooth_path[] = "IOService:/IOResources/IOBluetoothHCIController";
static const char macho_surface_class[] = "IOSurfaceRoot";
static const char macho_display_wrangler_class[] = "IODisplayWrangler";
static const char macho_acceleration_client_class[] = "IOAccelerationUserClient";
static const char macho_gpu_wrangler_class[] = "AppleGPUWrangler";
static const char macho_io_resources_class[] = "IOResources";
static const char macho_io_resources_path[] = "IOService:/IOResources";
static const char macho_io_surface_path[] = "IOService:/IOResources/IOSurfaceRoot";
static const char macho_io_gpu_wrangler_path[] = "IOService:/IOResources/AppleGPUWrangler";
static const char macho_io_display_wrangler_path[] = "IOService:/IOResources/IODisplayWrangler";

static bool macho_io_graphics_resource(enum macho_port_kind kind)
{
	return kind == MACHO_PORT_IO_GPU_WRANGLER || kind == MACHO_PORT_IO_SURFACE_ROOT;
}

static bool macho_io_graphics_available(void)
{
	struct macho_fb_snapshot fb;

	return macho_fb_snapshot(0, &fb) || macho_reims_available();
}

static u64 macho_io_fb_entry_id(u64 cookie)
{
	return MACHO_IO_ROOT_ENTRY_ID + 2 + cookie;
}

static bool macho_io_power_available(void)
{
#ifdef CONFIG_PM
	struct kobject *root = READ_ONCE(power_kobj);
	struct kernfs_node *state;

	if (!root)
		return false;
	if (!IS_ENABLED(CONFIG_SYSFS))
		return true;
	/* The kobject is allocated before the PM attribute group is installed. */
	state = sysfs_get_dirent(root->sd, "state");
	if (state) {
		kernfs_put(state);
		return true;
	}
#endif
	return false;
}

struct macho_io_battery_snap {
	bool has_battery;
	bool battery_installed;
	bool external_connected;
	bool has_explicit_ac;
	bool is_charging;
	bool fully_charged;
	bool at_warn_level;
	bool at_critical_level;
	u32 current_mah;
	u32 max_mah;
	u32 design_mah;
	u32 voltage_mv;
	s32 amperage_ma;
	s32 instant_amperage_ma;
	u32 time_remaining_min;
	u32 cycle_count;
	u32 temperature_dk;
	char model[64];
	char manufacturer[64];
	char serial[64];
};

static DEFINE_MUTEX(macho_io_lid_lock);
static unsigned long macho_io_lid_cached_jiffies;
static bool macho_io_lid_seeded;
static bool macho_io_lid_cached_closed;

static bool macho_io_lid_closed(void)
{
#if IS_REACHABLE(CONFIG_ACPI_BUTTON)
	unsigned long now = jiffies;

	if (READ_ONCE(macho_io_lid_seeded) &&
	    time_before(now, READ_ONCE(macho_io_lid_cached_jiffies) + HZ / 4))
		return READ_ONCE(macho_io_lid_cached_closed);
	scoped_guard(mutex, &macho_io_lid_lock) {
		now = jiffies;
		if (!macho_io_lid_seeded ||
		    time_after_eq(now, macho_io_lid_cached_jiffies + HZ / 4)) {
			WRITE_ONCE(macho_io_lid_cached_closed, acpi_lid_open() == 0);
			WRITE_ONCE(macho_io_lid_cached_jiffies, now);
			smp_store_release(&macho_io_lid_seeded, true);
		}
		return macho_io_lid_cached_closed;
	}
#else
	return false;
#endif
}

static DEFINE_MUTEX(macho_io_psy_poll_lock);
static DEFINE_SPINLOCK(macho_io_psy_cache_lock);
static atomic64_t macho_io_psy_epoch = ATOMIC64_INIT(1);
static struct macho_io_battery_snap macho_io_psy_cached;
static u64 macho_io_psy_cached_epoch;
static unsigned long macho_io_psy_cached_jiffies;
static bool macho_io_psy_seeded;

#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
struct macho_io_psy_collect_ctx {
	struct macho_io_battery_snap snap;
	bool found_battery;
};

static int macho_io_psy_collect_one(struct power_supply *psy, void *data)
{
	struct macho_io_psy_collect_ctx *ctx = data;
	const struct power_supply_desc *desc = psy ? psy->desc : NULL;
	union power_supply_propval val;

	if (!desc)
		return 0;
	if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_SCOPE, &val) &&
	    val.intval == POWER_SUPPLY_SCOPE_DEVICE)
		return 0;

	if (desc->type == POWER_SUPPLY_TYPE_MAINS ||
	    (desc->type >= POWER_SUPPLY_TYPE_USB &&
	     desc->type <= POWER_SUPPLY_TYPE_APPLE_BRICK_ID)) {
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_ONLINE, &val)) {
			ctx->snap.has_explicit_ac = true;
			if (val.intval > 0)
				ctx->snap.external_connected = true;
		}
		return 0;
	}

	if (desc->type != POWER_SUPPLY_TYPE_BATTERY)
		return 0;

	if (ctx->found_battery && ctx->snap.battery_installed)
		return 0;

	{
		bool installed = true;
		int status = POWER_SUPPLY_STATUS_UNKNOWN;
		u32 voltage_mv = 0, design_mv = 0;
		u32 cur_mah = 0, max_mah = 0, design_mah = 0;
		bool have_capacity_now = false;
		s32 abs_now_ma = 0, abs_avg_ma = 0;
		bool have_current = false, have_avg_current = false;
		s32 amp_ma = 0, inst_ma = 0;
		u32 time_min = 65535U, cycles = 0, temp_dk = 2981U;

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_PRESENT, &val))
			installed = val.intval != 0;
		if (ctx->found_battery && !installed)
			return 0;

		ctx->found_battery = true;
		ctx->snap.has_battery = true;
		ctx->snap.battery_installed = installed;

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_STATUS, &val))
			status = val.intval;
		ctx->snap.is_charging = status == POWER_SUPPLY_STATUS_CHARGING;
		ctx->snap.fully_charged = status == POWER_SUPPLY_STATUS_FULL;
		if (installed && status == POWER_SUPPLY_STATUS_DISCHARGING &&
		    !power_supply_get_property(psy, POWER_SUPPLY_PROP_CAPACITY_LEVEL, &val)) {
			ctx->snap.at_critical_level = val.intval == POWER_SUPPLY_CAPACITY_LEVEL_CRITICAL;
			ctx->snap.at_warn_level = ctx->snap.at_critical_level ||
						  val.intval == POWER_SUPPLY_CAPACITY_LEVEL_LOW;
		}

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_VOLTAGE_NOW, &val) &&
		    val.intval > 0)
			voltage_mv = (u32)(val.intval / 1000);
		else if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_VOLTAGE_AVG, &val) &&
			 val.intval > 0)
			voltage_mv = (u32)(val.intval / 1000);

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_VOLTAGE_MIN_DESIGN, &val) &&
		    val.intval >= 1000000)
			design_mv = (u32)(val.intval / 1000);
		else if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_VOLTAGE_MAX_DESIGN, &val) &&
			 val.intval >= 1000000)
			design_mv = (u32)(val.intval / 1000);

		if (!voltage_mv)
			voltage_mv = design_mv ?: 11400U;
		if (!design_mv)
			design_mv = voltage_mv ?: 11400U;

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CHARGE_FULL, &val) &&
		    val.intval > 0) {
			max_mah = (u32)(val.intval / 1000);
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CHARGE_NOW, &val) &&
			    val.intval >= 0) {
				cur_mah = (u32)(val.intval / 1000);
				have_capacity_now = true;
			}
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN, &val) &&
			    val.intval > 0)
				design_mah = (u32)(val.intval / 1000);
		} else if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_ENERGY_FULL, &val) &&
			   val.intval > 0) {
			max_mah = (u32)div_u64((u64)val.intval, design_mv);
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_ENERGY_NOW, &val) &&
			    val.intval >= 0) {
				cur_mah = (u32)div_u64((u64)val.intval, design_mv);
				have_capacity_now = true;
			}
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_ENERGY_FULL_DESIGN, &val) &&
			    val.intval > 0)
				design_mah = (u32)div_u64((u64)val.intval, design_mv);
		}

		if (!max_mah) {
			int pct = 100;

			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CAPACITY, &val))
				pct = clamp_t(int, val.intval, 0, 100);
			design_mah = design_mah ?: 5000U;
			max_mah = design_mah;
			cur_mah = (max_mah * (u32)pct) / 100U;
		} else if (!have_capacity_now &&
			   !power_supply_get_property(psy, POWER_SUPPLY_PROP_CAPACITY, &val) &&
			   val.intval > 0) {
			u32 pct = (u32)clamp_t(int, val.intval, 0, 100);

			cur_mah = (max_mah * pct) / 100U;
		}

		if (!design_mah)
			design_mah = max_mah;
		if (cur_mah > max_mah)
			cur_mah = max_mah;

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CURRENT_NOW, &val)) {
			abs_now_ma = (s32)(abs(val.intval) / 1000);
			have_current = true;
		}
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CURRENT_AVG, &val)) {
			abs_avg_ma = (s32)(abs(val.intval) / 1000);
			have_avg_current = true;
		}
		if (!have_current &&
		    !power_supply_get_property(psy, POWER_SUPPLY_PROP_POWER_NOW, &val)) {
			abs_now_ma = (s32)div_u64((u64)abs(val.intval), voltage_mv);
			have_current = true;
		}
		if (!have_avg_current)
			abs_avg_ma = abs_now_ma;

		if (status == POWER_SUPPLY_STATUS_DISCHARGING) {
			inst_ma = -abs_now_ma;
			amp_ma = -abs_avg_ma;
		} else if (status == POWER_SUPPLY_STATUS_CHARGING) {
			inst_ma = abs_now_ma;
			amp_ma = abs_avg_ma;
		}

		if (status == POWER_SUPPLY_STATUS_DISCHARGING) {
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_TIME_TO_EMPTY_AVG, &val) &&
			    val.intval > 0)
				time_min = min_t(u32, (u32)(val.intval / 60), 65534U);
			else if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_TIME_TO_EMPTY_NOW, &val) &&
				 val.intval > 0)
				time_min = min_t(u32, (u32)(val.intval / 60), 65534U);
			else if (amp_ma < 0)
				time_min = min_t(u32, cur_mah * 60U / (u32)(-amp_ma), 65534U);
		} else if (status == POWER_SUPPLY_STATUS_CHARGING) {
			if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_TIME_TO_FULL_AVG, &val) &&
			    val.intval > 0)
				time_min = min_t(u32, (u32)(val.intval / 60), 65534U);
			else if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_TIME_TO_FULL_NOW, &val) &&
				 val.intval > 0)
				time_min = min_t(u32, (u32)(val.intval / 60), 65534U);
			else if (amp_ma > 0)
				time_min = min_t(u32, (max_mah - cur_mah) * 60U / (u32)amp_ma,
						 65534U);
		} else if (ctx->snap.fully_charged) {
			time_min = 0U;
		}

		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_CYCLE_COUNT, &val) &&
		    val.intval >= 0)
			cycles = (u32)val.intval;
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_TEMP, &val))
			temp_dk = (u32)clamp_t(int, val.intval + 2731, 2000, 4000);

		ctx->snap.current_mah = cur_mah;
		ctx->snap.max_mah = max_mah;
		ctx->snap.design_mah = design_mah;
		ctx->snap.voltage_mv = voltage_mv;
		ctx->snap.amperage_ma = amp_ma;
		ctx->snap.instant_amperage_ma = inst_ma;
		ctx->snap.time_remaining_min = time_min;
		ctx->snap.cycle_count = cycles;
		ctx->snap.temperature_dk = temp_dk;

		ctx->snap.model[0] = '\0';
		ctx->snap.manufacturer[0] = '\0';
		ctx->snap.serial[0] = '\0';
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_MODEL_NAME, &val) &&
		    val.strval && val.strval[0])
			strscpy(ctx->snap.model, val.strval, sizeof(ctx->snap.model));
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_MANUFACTURER, &val) &&
		    val.strval && val.strval[0])
			strscpy(ctx->snap.manufacturer, val.strval,
				sizeof(ctx->snap.manufacturer));
		if (!power_supply_get_property(psy, POWER_SUPPLY_PROP_SERIAL_NUMBER, &val) &&
		    val.strval && val.strval[0])
			strscpy(ctx->snap.serial, val.strval, sizeof(ctx->snap.serial));
	}
	return 0;
}

static int macho_io_psy_notifier_call(struct notifier_block *nb,
				      unsigned long event, void *data)
{
	if (event == PSY_EVENT_PROP_CHANGED)
		atomic64_inc(&macho_io_psy_epoch);
	return NOTIFY_OK;
}

static struct notifier_block macho_io_psy_nb = {
	.notifier_call = macho_io_psy_notifier_call,
};

static int __init macho_io_psy_notifier_init(void)
{
	(void)power_supply_reg_notifier(&macho_io_psy_nb);
	return 0;
}
late_initcall(macho_io_psy_notifier_init);
#endif

static void macho_io_battery_snapshot(struct macho_io_battery_snap *out, bool force_timer)
{
	u64 epoch = atomic64_read(&macho_io_psy_epoch);
	unsigned long now = jiffies;

	scoped_guard(spinlock, &macho_io_psy_cache_lock) {
		if (macho_io_psy_seeded && macho_io_psy_cached_epoch == epoch &&
		    (!force_timer || !macho_io_psy_cached.has_battery ||
		     time_before(now, macho_io_psy_cached_jiffies + HZ))) {
			*out = macho_io_psy_cached;
			return;
		}
	}

	guard(mutex)(&macho_io_psy_poll_lock);
	epoch = atomic64_read(&macho_io_psy_epoch);
	now = jiffies;
	scoped_guard(spinlock, &macho_io_psy_cache_lock) {
		if (macho_io_psy_seeded && macho_io_psy_cached_epoch == epoch &&
		    (!force_timer || !macho_io_psy_cached.has_battery ||
		     time_before(now, macho_io_psy_cached_jiffies + HZ))) {
			*out = macho_io_psy_cached;
			return;
		}
	}

	{
		struct macho_io_battery_snap fresh = {};
#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
		struct macho_io_psy_collect_ctx ctx = {};

		(void)power_supply_for_each_psy(&ctx, macho_io_psy_collect_one);
		fresh = ctx.snap;
		if (fresh.has_battery) {
			if (!fresh.has_explicit_ac &&
			    (fresh.is_charging || fresh.fully_charged))
				fresh.external_connected = true;
			if (!fresh.fully_charged && !fresh.is_charging &&
			    fresh.external_connected &&
			    fresh.current_mah >= fresh.max_mah)
				fresh.fully_charged = true;
		}
#endif
		scoped_guard(spinlock, &macho_io_psy_cache_lock) {
			macho_io_psy_cached = fresh;
			macho_io_psy_cached_epoch = epoch;
			macho_io_psy_cached_jiffies = jiffies;
			macho_io_psy_seeded = true;
		}
		*out = fresh;
	}
}

static bool macho_io_battery_present(void)
{
	struct macho_io_battery_snap snap;

	macho_io_battery_snapshot(&snap, false);
	return snap.has_battery;
}

static bool macho_io_is_aux_uc_endpoint(const struct macho_endpoint *ep);
static struct macho_io_service *macho_io_aux_uc_entry(const void *object);
static u32 macho_io_aux_uc_connect_type(const void *object);
static bool macho_io_aux_uc_apply_properties(void *object, const void *data, u32 size);
static struct macho_ipc_port *macho_io_hid_connection(struct macho_ipc *ipc,
						      const struct macho_rpc *rpc,
						      enum macho_port_kind kind);

/* Resource writes and platform enumeration share the provider mutex. */
static struct macho_io_property_snapshot *macho_io_published_resources;

static const char *macho_io_power_path(enum macho_port_kind kind)
{
	switch (kind) {
	case MACHO_PORT_IO_PM_PARENT:
		return "IOPower:/";
	case MACHO_PORT_IO_PM_CONNECTION:
		return "IOPower:/IOPowerConnection";
	case MACHO_PORT_IO_PM_DOMAIN:
		return "IOPower:/IOPowerConnection/IOPMrootDomain";
	default:
		return NULL;
	}
}

static u64 macho_io_pm_entry_id(enum macho_port_kind kind)
{
	return MACHO_IO_PM_ENTRY_ID_BASE + kind - MACHO_PORT_IO_PM_PARENT;
}

struct macho_io_version_reply {
	struct macho_mig_result result;
	u32 version[2];
};

struct macho_io_string {
	struct macho_mig_result result;
	u32 offset, length;
	char string[256];
};

struct macho_io_path_ool_reply {
	struct macho_msg_header header;
	u32 count;
	struct macho_ool_data_descriptor descriptor;
	u8 ndr[8];
	u32 offset, length;
	/* A zero OOL byte count follows the padded in-band string. */
	char payload[sizeof_field(struct macho_io_string, string) + sizeof(u32)];
};

struct macho_io_property_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, capacity;
};

struct macho_io_property_reply {
	struct macho_msg_header header;
	u32 count;
	u32 ool_address[2], ool_flags, ool_size;
	u8 ndr[8];
	u32 length[2], ool_count;
};

static_assert(sizeof(struct macho_io_version_reply) == 44);
static_assert(offsetof(struct macho_io_string, string) == 44);
static_assert(offsetof(struct macho_io_path_ool_reply, payload) == 60);
static_assert(sizeof(struct macho_io_property_request) == 48);
static_assert(sizeof(struct macho_io_property_reply) == 64);

static int macho_io_port_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      s32 id, enum macho_port_kind kind, u64 value)
{
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};


	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), kind, value);
}

static int macho_io_match(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			  s32 id, u32 size)
{
	struct { struct macho_msg_header header; u8 ndr[8]; u32 length; } request;
	struct macho_io_predicate *predicate;
	struct macho_io_service *service;
	struct macho_io_iterator *iterator;
	int error;

	if (size < sizeof(request) || size > sizeof(request) + 4096)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.length != size - sizeof(request))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (sizeof(request) > rpc->request_size ||
	    request.length > rpc->request_size - sizeof(request))
		return MACH_SEND_INVALID_DATA;
	predicate = macho_io_predicate_compile(rpc->request + sizeof(request), request.length);
	if (IS_ERR(predicate))
		return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(PTR_ERR(predicate)));
	error = macho_io_registry_refresh();
	if (error) {
		macho_io_predicate_put(predicate);
		return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(error));
	}
	if (id == MIG_IO_MATCH_SERVICES_BINARY) {
		iterator = macho_io_service_matching(predicate);
		macho_io_predicate_put(predicate);
		if (IS_ERR(iterator))
			return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(PTR_ERR(iterator)));
		return macho_io_port_reply(ipc, rpc, id, iterator ? MACHO_PORT_IO_SERVICE_ITERATOR :
					   MACHO_PORT_LOCAL, (unsigned long)iterator);
	}
	service = macho_io_service_match_first(predicate);
	macho_io_predicate_put(predicate);
	if (!service)
		return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(-ENOENT));
	return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_SERVICE,
				   (unsigned long)service);
}

static int macho_io_match_notification(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       u32 size)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_port_descriptor wake;
		u8 ndr[8];
		u32 type_offset, type_count;
		u8 data[];
	} *request;
	const u32 id = MIG_IO_MATCH_NOTIFICATION_BINARY;
	struct macho_io_predicate *predicate;
	struct macho_io_iterator *iterator;
	enum macho_io_notification_type type;
	struct macho_ipc_port *port;
	struct macho_endpoint *wake = NULL;
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};
	u32 remaining, type_size, matching_count, matching_size, reference_count;
	const u8 *matching;
	const char *notification;
	int result;

	/* LP64 MIG inlines an io_name_t, up to 4096 matching bytes, and eight references. */
	if (size < sizeof(*request) + 2 * sizeof(u32) ||
	    size > sizeof(*request) + 128 + 4096 + 2 * sizeof(u32) + 8 * sizeof(u64))
		return MACH_SEND_INVALID_HEADER;
	request = macho_rpc_memdup(rpc, 0, size);
	if (IS_ERR(request))
		return PTR_ERR(request) == -ENOMEM ? MACH_SEND_NO_BUFFER : MACH_SEND_INVALID_DATA;
	result = MACH_SEND_INVALID_HEADER;
	if (request->count != 1 || request->wake.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request->wake.disposition != MACH_MSG_TYPE_MAKE_SEND)
		goto out;
	result = MACH_SEND_INVALID_DATA;
	if (memcmp(request->ndr, macho_ndr, sizeof(macho_ndr)))
		goto out;

	result = MACHO_IO_BAD_ARGUMENT;
	remaining = size - sizeof(*request);
	type_size = ALIGN(request->type_count, sizeof(u32));
	if (request->type_offset || !request->type_count || request->type_count > 128 ||
	    remaining < type_size + 2 * sizeof(u32) ||
	    strnlen(request->data, request->type_count) != request->type_count - 1)
		goto reply;
	memcpy(&matching_count, request->data + type_size, sizeof(matching_count));
	matching = request->data + type_size + sizeof(u32);
	remaining -= type_size + 2 * sizeof(u32);
	if (matching_count > 4096)
		goto reply;
	matching_size = ALIGN(matching_count, sizeof(u32));
	if (matching_size > remaining)
		goto reply;
	memcpy(&reference_count, matching + matching_size, sizeof(reference_count));
	if (reference_count > 8 || remaining - matching_size != reference_count * sizeof(u64))
		goto reply;

	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, request->wake.name);
	if (port && port->receive && port->endpoint && !port->special_reply && !port->timer)
		wake = macho_make_send_hold(port->endpoint);
	mutex_unlock(&ipc->lock);
	if (!wake) {
		result = MACH_SEND_INVALID_RIGHT;
		goto out;
	}

	notification = (const char *)request->data;
	if (!strcmp(notification, "IOServicePublish"))
		type = MACHO_IO_NOTIFY_PUBLISH;
	else if (!strcmp(notification, "IOServiceMatched"))
		type = MACHO_IO_NOTIFY_MATCHED;
	else if (!strcmp(notification, "IOServiceTerminate") ||
		 !strcmp(notification, "IOServiceWillTerminate"))
		type = MACHO_IO_NOTIFY_TERMINATED;
	else if (!strcmp(notification, "IOServiceFirstPublish"))
		type = MACHO_IO_NOTIFY_FIRST_PUBLISH;
	else if (!strcmp(notification, "IOServiceFirstMatch"))
		type = MACHO_IO_NOTIFY_FIRST_MATCH;
	else {
		result = MACHO_IO_UNSUPPORTED;
		goto reply;
	}
	predicate = macho_io_predicate_compile(matching, matching_count);
	if (IS_ERR(predicate)) {
		result = macho_io_registry_error(PTR_ERR(predicate));
		goto reply;
	}
	result = macho_io_registry_refresh();
	if (result) {
		macho_io_predicate_put(predicate);
		result = macho_io_registry_error(result);
		goto reply;
	}
	iterator = macho_io_notification_create(predicate, type,
			matching + matching_size + sizeof(reference_count), reference_count);
	macho_io_predicate_put(predicate);
	if (IS_ERR(iterator)) {
		result = macho_io_registry_error(PTR_ERR(iterator));
		goto reply;
	}
	kfree(request);
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
			MACHO_PORT_IO_NOTIFICATION, (unsigned long)iterator, NULL, wake);

reply:
	macho_send_drop(wake);
	result = macho_rpc_error(ipc, rpc, id, result);
out:
	kfree(request);
	return result;
}

static int macho_io_empty_service_notification(struct macho_ipc *ipc, const struct macho_rpc *rpc,
						s32 id, u32 size)
{
	struct {
		struct macho_mig_result result;
		u32 valid;
	} reply = { .valid = true };
	struct macho_ipc_port *port;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != MACHO_PORT_IO_EMPTY_SERVICE_NOTIFICATION)
			return MACH_SEND_INVALID_DEST;
	}

	switch (id) {
	case MIG_IO_ITERATOR_NEXT:
		/* The subscription is drained and no supported service can match it. */
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
	case MIG_IO_ITERATOR_RESET:
		return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);
	case MIG_IO_ITERATOR_VALID:
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	default:
		return MACH_SEND_INVALID_DEST;
	}
}

static int macho_io_add_interest(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 enum macho_port_kind service, u32 size,
				 struct macho_io_service *record)
{
	static const char general_interest[] = "IOGeneralInterest";
	static const char busy_interest[] = "IOBusyInterest";
	static const char power_interest[] = "IOAppPowerStateInterest";
	const bool busy_ok = service == MACHO_PORT_IO_MEDIA ||
			     service == MACHO_PORT_IO_MEDIA_DEVICE ||
			     service == MACHO_PORT_IO_PLATFORM ||
			     service == MACHO_PORT_IO_ROOT ||
			     service == MACHO_PORT_IO_NETWORK_STACK ||
			     record != NULL;
	const u32 id = MIG_IO_ADD_INTEREST_NOTIFICATION;
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_port_descriptor wake;
		u8 ndr[8];
		u32 type_offset, type_count;
		u8 data[128 + sizeof(u32) + 8 * sizeof(u64)];
	} request;
	const u32 prefix = offsetof(typeof(request), data);
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};
	struct macho_io_iterator *notification = NULL;
	struct macho_ipc_port *port;
	struct macho_endpoint *wake;
	u32 type_size, reference_count;
	enum macho_port_kind subscription;
	bool general, power;

	if (size < prefix + sizeof(u32) || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.count != 1 || request.wake.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.wake.disposition != MACH_MSG_TYPE_MAKE_SEND)
		return MACH_SEND_INVALID_HEADER;
	if (request.type_offset || !request.type_count || request.type_count > 128)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	type_size = ALIGN(request.type_count, sizeof(u32));
	if (size < prefix + type_size + sizeof(reference_count) ||
	    strnlen(request.data, request.type_count) != request.type_count - 1)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	memcpy(&reference_count, request.data + type_size, sizeof(reference_count));
	if (reference_count > 8 ||
	    size != prefix + type_size + sizeof(reference_count) + reference_count * sizeof(u64))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	general = request.type_count == sizeof(general_interest) &&
		  !memcmp(request.data, general_interest, sizeof(general_interest));
	power = service == MACHO_PORT_IO_PM_DOMAIN &&
		request.type_count == sizeof(power_interest) &&
		!memcmp(request.data, power_interest, sizeof(power_interest));
	if (!general && !power &&
	    (!busy_ok || request.type_count != sizeof(busy_interest) ||
	     memcmp(request.data, busy_interest, sizeof(busy_interest))))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
	if (power && !macho_io_power_available())
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);

	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port ||
		    (record ? port->kind != MACHO_PORT_IO_SERVICE || port->io_service != record :
			      port->kind != service))
			return MACH_SEND_INVALID_DEST;
		port = macho_port_find(ipc, request.wake.name);
		if (!port || !port->receive || !port->endpoint || port->special_reply || port->timer)
			return MACH_SEND_INVALID_RIGHT;
		wake = macho_make_send_hold(port->endpoint);
	}

	subscription = MACHO_PORT_IO_GENERAL_INTEREST;
	if ((general && (record || service == MACHO_PORT_IO_DISPLAY_WRANGLER)) || power) {
		struct macho_io_service *resolved __free(macho_io_service_put) = NULL;

		/* Resolve typed singleton ports to the same object as an IOService match. */
		if (!record) {
			int error = macho_io_registry_refresh();

			if (error) {
				macho_send_drop(wake);
				return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(error));
			}
			resolved = macho_io_service_lookup(service, 0);
			if (!resolved) {
				macho_send_drop(wake);
				return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
			}
		}
		notification = macho_io_interest_create(record ?: resolved,
						request.data + type_size + sizeof(u32),
						reference_count, power);
		if (IS_ERR(notification)) {
			macho_send_drop(wake);
			return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(PTR_ERR(notification)));
		}
		subscription = MACHO_PORT_IO_NOTIFICATION;
	}
	/* Registering interest does not deliver an initial service message. */
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	return macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					     subscription, (unsigned long)notification, NULL, wake);
}

static int macho_io_iterator_next(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_fb_snapshot fb;
	struct macho_ipc_port *port;
	enum macho_port_kind kind;
	u64 cookie;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	mutex_lock(&ipc->lock);
	port = rpc->destination;
	if (!port ||
	    (port->kind != MACHO_PORT_IO_ITERATOR && port->kind != MACHO_PORT_IO_PM_MATCH_ITERATOR)) {
		mutex_unlock(&ipc->lock);
		return MACH_SEND_INVALID_DEST;
	}
	kind = port->kind;
	cookie = port->fb_cookie;
	port->fb_cookie = kind == MACHO_PORT_IO_PM_MATCH_ITERATOR;
	mutex_unlock(&ipc->lock);

	if (kind == MACHO_PORT_IO_PM_MATCH_ITERATOR && !cookie)
		return macho_io_port_reply(ipc, rpc, MIG_IO_ITERATOR_NEXT, MACHO_PORT_IO_PM_DOMAIN, 0);
	if (!cookie || kind == MACHO_PORT_IO_PM_MATCH_ITERATOR || !macho_fb_snapshot(cookie, &fb))
		return macho_rpc_error(ipc, rpc, MIG_IO_ITERATOR_NEXT, MACHO_IO_NO_DEVICE);
	return macho_io_port_reply(ipc, rpc, MIG_IO_ITERATOR_NEXT, MACHO_PORT_IO_FB, cookie);
}

static int macho_io_pointer_iterator(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				     u32 id, u32 size)
{
	struct {
		struct macho_mig_result result;
		u32 value;
	} valid = {};
	struct macho_hid_pointer_info pointer;
	struct macho_ipc_port *port;
	u64 cookie = 0;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	scoped_guard(mutex, &ipc->lock) {
		u64 version = macho_hid_pointer_topology_version();
		u64 only;
		bool all;

		port = rpc->destination;
		if (!port || (port->kind != MACHO_PORT_IO_POINTER_ITERATOR &&
		    port->kind != MACHO_PORT_IO_HID_SERVICE_ITERATOR))
			return MACH_SEND_INVALID_DEST;
		all = port->kind == MACHO_PORT_IO_HID_SERVICE_ITERATOR;
		only = port->pointer_iterator.only_cookie;
		valid.value = port->pointer_iterator.version == version;
		switch (id) {
		case MIG_IO_ITERATOR_RESET:
			port->pointer_iterator.after = 0;
			port->pointer_iterator.version = version;
			break;
		case MIG_IO_ITERATOR_NEXT:
			if (!valid.value)
				break;
			if (only) {
				if (!port->pointer_iterator.after &&
				    (all ? macho_hid_service_get(only, &pointer) :
					   macho_hid_pointer_get(only, &pointer)))
					cookie = only;
			} else if ((all ? macho_hid_service_next(port->pointer_iterator.after, &pointer) :
				  macho_hid_pointer_next(port->pointer_iterator.after, &pointer))) {
				cookie = pointer.cookie;
			}
			if (cookie && version == macho_hid_pointer_topology_version())
				port->pointer_iterator.after = cookie;
			else
				cookie = 0;
			break;
		case MIG_IO_ITERATOR_VALID:
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (id == MIG_IO_ITERATOR_VALID) {
		valid.result.header = macho_reply_header(rpc, id, sizeof(valid));
		memcpy(valid.result.ndr, macho_ndr, sizeof(valid.result.ndr));
		return macho_rpc_reply(ipc, rpc, &valid, sizeof(valid), MACHO_PORT_LOCAL, 0);
	}
	if (id == MIG_IO_ITERATOR_RESET)
		return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);
	if (cookie)
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_POINTER_SERVICE, cookie);
	return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
}

static bool macho_io_media_matches_kind(const struct macho_io_media *entry,
					enum macho_port_kind service)
{
	if (service == MACHO_PORT_IO_MEDIA_DEVICE)
		return entry->whole;
	if (service == MACHO_PORT_IO_PARTITION_SCHEME)
		return entry->whole && entry->has_gpt;
	return true;
}

static int macho_io_media_iterator(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   u32 id, u32 size, enum macho_port_kind iterator_kind)
{
	struct {
		struct macho_mig_result result;
		u32 value;
	} valid = {};
	enum macho_port_kind service = iterator_kind == MACHO_PORT_IO_MEDIA_MATCH_ITERATOR ?
		MACHO_PORT_IO_MEDIA :
		(iterator_kind == MACHO_PORT_IO_PARTITION_SCHEME_MATCH_ITERATOR ?
		 MACHO_PORT_IO_PARTITION_SCHEME : MACHO_PORT_IO_MEDIA_DEVICE);
	struct macho_io_media_table *table __free(kfree) = NULL;
	struct macho_io_media matched;
	struct macho_ipc_port *port;
	u64 topology, cookie = 0;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	table = kzalloc_obj(*table, GFP_KERNEL_ACCOUNT);
	if (!table)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	topology = macho_io_snapshot_media(table, true);

	scoped_guard(mutex, &ipc->lock) {
		u64 only;

		port = rpc->destination;
		if (!port || port->kind != iterator_kind)
			return MACH_SEND_INVALID_DEST;
		only = port->media_iterator.only_cookie;
		valid.value = topology && port->media_iterator.topology == topology &&
			      (!only || (macho_io_media_by_cookie(table, only, &matched) &&
					 macho_io_media_matches_kind(&matched, service)));
		switch (id) {
		case MIG_IO_ITERATOR_RESET:
			port->media_iterator.index = 0;
			port->media_iterator.topology = topology;
			valid.value = topology &&
				      (!only || (macho_io_media_by_cookie(table, only, &matched) &&
						 macho_io_media_matches_kind(&matched, service)));
			break;
		case MIG_IO_ITERATOR_NEXT:
			if (!valid.value)
				break;
			if (only) {
				if (!port->media_iterator.index) {
					cookie = only;
					port->media_iterator.index = 1;
				}
			} else {
				while (port->media_iterator.index < table->count) {
					const struct macho_io_media *e =
						&table->entries[port->media_iterator.index++];

					if (macho_io_media_matches_kind(e, service)) {
						cookie = service == MACHO_PORT_IO_MEDIA ?
							e->cookie : e->disk_cookie;
						break;
					}
				}
			}
			break;
		case MIG_IO_ITERATOR_VALID:
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}

	if (id == MIG_IO_ITERATOR_VALID) {
		valid.result.header = macho_reply_header(rpc, id, sizeof(valid));
		memcpy(valid.result.ndr, macho_ndr, sizeof(valid.result.ndr));
		return macho_rpc_reply(ipc, rpc, &valid, sizeof(valid), MACHO_PORT_LOCAL, 0);
	}
	if (id == MIG_IO_ITERATOR_RESET)
		return macho_rpc_error(ipc, rpc, id, valid.value ? KERN_SUCCESS : MACHO_IO_NO_DEVICE);
	if (cookie)
		return macho_io_port_reply(ipc, rpc, id, service, cookie);
	return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
}

static int macho_io_singleton_match_iterator(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					     u32 id, u32 size, enum macho_port_kind iterator_kind)
{
	struct {
		struct macho_mig_result result;
		u32 value;
	} valid = {};
	struct macho_ipc_port *port;
	enum macho_port_kind service;
	bool available, next = false;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;

	switch (iterator_kind) {
	case MACHO_PORT_IO_BLUETOOTH_MATCH_ITERATOR:
		service = MACHO_PORT_IO_BLUETOOTH_CONTROLLER;
		break;
	case MACHO_PORT_IO_HID_MATCH_ITERATOR:
		service = MACHO_PORT_IO_HID_SYSTEM;
		break;
	case MACHO_PORT_IO_LIFS_MATCH_ITERATOR:
		service = MACHO_PORT_IO_LIFS_SERVICE;
		break;
	case MACHO_PORT_IO_NVRAM_MATCH_ITERATOR:
		service = MACHO_PORT_IO_NVRAM;
		break;
	case MACHO_PORT_IO_SURFACE_MATCH_ITERATOR:
		service = MACHO_PORT_IO_SURFACE_ROOT;
		break;
	case MACHO_PORT_IO_GPU_WRANGLER_MATCH_ITERATOR:
		service = MACHO_PORT_IO_GPU_WRANGLER;
		break;
	default:
		service = MACHO_PORT_IO_RESOURCES;
		break;
	}

	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != iterator_kind)
			return MACH_SEND_INVALID_DEST;
		if (service == MACHO_PORT_IO_BLUETOOTH_CONTROLLER) {
			available = macho_bluetooth_present();
		} else if ((service == MACHO_PORT_IO_RESOURCES && IS_ENABLED(CONFIG_BLOCK)) ||
		    service == MACHO_PORT_IO_LIFS_SERVICE || service == MACHO_PORT_IO_NVRAM) {
			available = true;
		} else {
			available = service == MACHO_PORT_IO_HID_SYSTEM ? macho_hid_available() :
				macho_io_graphics_available();
		}
		switch (id) {
		case MIG_IO_ITERATOR_NEXT:
			next = available && !port->singleton_match_consumed;
			port->singleton_match_consumed = true;
			break;
		case MIG_IO_ITERATOR_RESET:
			port->singleton_match_consumed = false;
			break;
		case MIG_IO_ITERATOR_VALID:
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}

	if (id == MIG_IO_ITERATOR_VALID) {
		valid.result.header = macho_reply_header(rpc, id, sizeof(valid));
		memcpy(valid.result.ndr, macho_ndr, sizeof(valid.result.ndr));
		valid.value = available;
		return macho_rpc_reply(ipc, rpc, &valid, sizeof(valid), MACHO_PORT_LOCAL, 0);
	}
	if (id == MIG_IO_ITERATOR_RESET)
		return macho_rpc_error(ipc, rpc, id, available ? KERN_SUCCESS : MACHO_IO_NO_DEVICE);
	if (next)
		return macho_io_port_reply(ipc, rpc, id, service, 0);
	return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
}

static void macho_io_pointer_path(char *path, size_t size, u64 cookie)
{
	snprintf(path, size, "IOService:/%s@%llx", macho_pointer_class, cookie);
}

static void macho_io_media_path(char *path, size_t size, const struct macho_io_media *media,
				enum macho_port_kind kind)
{
	char parent[128];

	snprintf(parent, sizeof(parent), "IOService:/%s@%llx",
		 macho_media_device_name, media->disk_cookie);
	if (kind == MACHO_PORT_IO_MEDIA_DEVICE)
		strscpy(path, parent, size);
	else if (kind == MACHO_PORT_IO_PARTITION_SCHEME)
		snprintf(path, size, "%s/%s@%llx/%s@0", parent,
			 media->disk_name, media->disk_cookie, macho_partition_scheme_class);
	else if (media->whole)
		snprintf(path, size, "%s/%s@%llx", parent, media->name, media->disk_cookie);
	else
		snprintf(path, size, "%s/%s@%llx/%s@0/%s@%u", parent,
			 media->disk_name, media->disk_cookie,
			 macho_partition_scheme_class, media->name, media->partno);
}

static void macho_io_fb_path(char *path, size_t size,
			     const struct macho_fb_snapshot *fb, enum macho_port_kind kind)
{
	snprintf(path, size, "IOService:/LinuxFramebuffer/fb%u%s", fb->index,
		 kind == MACHO_PORT_IO_FB_DISPLAY ? "/IODisplay" : "");
}

static int macho_io_from_path(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 offset, length;
		char path[512];
	} request;
	const u32 prefix = offsetof(typeof(request), path);
	struct macho_fb_snapshot fb;
	enum macho_port_kind kind = MACHO_PORT_LOCAL;
	u64 cookie = 0;

	if (size < prefix || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.offset || !request.length || request.length > sizeof(request.path) ||
	    size != prefix + ALIGN(request.length, 4) ||
	    strnlen(request.path, request.length) != request.length - 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_FROM_PATH, MACHO_IO_BAD_ARGUMENT);

	if (str_has_prefix(request.path, "IODeviceTree:")) {
		kind = macho_io_dt_from_path(request.path + sizeof("IODeviceTree:") - 1);
	} else if (!strcmp(request.path, "IOService:/")) {
		kind = MACHO_PORT_IO_PLATFORM;
	} else if (!strcmp(request.path, "IOService:/options")) {
		kind = MACHO_PORT_IO_NVRAM;
	} else if (!strcmp(request.path, "IOService:/IOPMrootDomain")) {
		if (macho_io_power_available())
			kind = MACHO_PORT_IO_PM_DOMAIN;
	} else if (!strcmp(request.path, "IOService:/IOHIDSystem") ||
		   !strcmp(request.path, "IOService:/IOResources/IOHIDSystem")) {
		if (macho_hid_available())
			kind = MACHO_PORT_IO_HID_SYSTEM;
	} else if (ipc->recovery_image && !strcmp(request.path, macho_lifs_path)) {
		kind = MACHO_PORT_IO_LIFS_SERVICE;
	} else if (!strcmp(request.path, macho_bluetooth_path)) {
		if (macho_bluetooth_present())
			kind = MACHO_PORT_IO_BLUETOOTH_CONTROLLER;
	} else if (!strcmp(request.path, macho_io_resources_path)) {
		kind = MACHO_PORT_IO_RESOURCES;
	} else if (!strcmp(request.path, macho_io_display_wrangler_path)) {
		kind = MACHO_PORT_IO_DISPLAY_WRANGLER;
	} else if (!strcmp(request.path, macho_io_gpu_wrangler_path)) {
		if (macho_io_graphics_available())
			kind = MACHO_PORT_IO_GPU_WRANGLER;
	} else if (!strcmp(request.path, macho_io_surface_path)) {
		if (macho_io_graphics_available())
			kind = MACHO_PORT_IO_SURFACE_ROOT;
	} else if (str_has_prefix(request.path, "IOPower:/")) {
		if (macho_io_power_available()) {
			for (enum macho_port_kind node = MACHO_PORT_IO_PM_PARENT;
			     node <= MACHO_PORT_IO_PM_DOMAIN; node++) {
				if (!strcmp(request.path, macho_io_power_path(node))) {
					kind = node;
					break;
				}
			}
		}
	} else if (!strcmp(request.path, "IOService:/LinuxFramebuffer")) {
		if (macho_fb_next(0, &fb))
			kind = MACHO_PORT_IO_FB_PROVIDER;
	} else if (str_has_prefix(request.path, "IOService:/LinuxBlockStorage@")) {
		struct macho_io_media_table *table __free(kfree) =
			kzalloc_obj(*table, GFP_KERNEL_ACCOUNT);
		char path[256];

		if (!table)
			return macho_rpc_error(ipc, rpc, MIG_IO_FROM_PATH, KERN_RESOURCE_SHORTAGE);
		macho_io_snapshot_media(table, true);
		for (unsigned int i = 0; i < table->count; i++) {
			const struct macho_io_media *entry = &table->entries[i];

			if (entry->whole) {
				macho_io_media_path(path, sizeof(path), entry,
						    MACHO_PORT_IO_MEDIA_DEVICE);
				if (!strcmp(path, request.path)) {
					kind = MACHO_PORT_IO_MEDIA_DEVICE;
					cookie = entry->disk_cookie;
					break;
				}
				if (entry->has_gpt) {
					macho_io_media_path(path, sizeof(path), entry,
							    MACHO_PORT_IO_PARTITION_SCHEME);
					if (!strcmp(path, request.path)) {
						kind = MACHO_PORT_IO_PARTITION_SCHEME;
						cookie = entry->disk_cookie;
						break;
					}
				}
			}
			macho_io_media_path(path, sizeof(path), entry, MACHO_PORT_IO_MEDIA);
			if (!strcmp(path, request.path)) {
				kind = MACHO_PORT_IO_MEDIA;
				cookie = entry->cookie;
				break;
			}
		}
	} else if (str_has_prefix(request.path, "IOService:/LinuxRelativePointer@")) {
		const char *suffix = request.path + sizeof("IOService:/LinuxRelativePointer@") - 1;
		struct macho_hid_pointer_info pointer;
		char path[64];
		u64 candidate;

		if (!kstrtou64(suffix, 16, &candidate) &&
		    macho_hid_service_get(candidate, &pointer)) {
			macho_io_pointer_path(path, sizeof(path), candidate);
			if (!strcmp(path, request.path)) {
				kind = MACHO_PORT_IO_POINTER_SERVICE;
				cookie = candidate;
			}
		}
	} else if (str_has_prefix(request.path, "IOService:/LinuxFramebuffer/fb")) {
		char path[64];
		unsigned int first = 0;

		while (macho_fb_next(first, &fb)) {
			macho_io_fb_path(path, sizeof(path), &fb, MACHO_PORT_IO_FB);
			if (!strcmp(path, request.path)) {
				kind = MACHO_PORT_IO_FB;
				cookie = fb.cookie;
				break;
			}
			macho_io_fb_path(path, sizeof(path), &fb, MACHO_PORT_IO_FB_DISPLAY);
			if (!strcmp(path, request.path)) {
				kind = MACHO_PORT_IO_FB_DISPLAY;
				cookie = fb.cookie;
				break;
			}
			first = fb.index + 1;
		}
	}
	if (kind == MACHO_PORT_LOCAL) {
		struct macho_io_service *service = macho_io_service_from_path(request.path);

		if (IS_ERR(service))
			return macho_rpc_error(ipc, rpc, MIG_IO_FROM_PATH, KERN_RESOURCE_SHORTAGE);
		if (service)
			return macho_io_port_reply(ipc, rpc, MIG_IO_FROM_PATH, MACHO_PORT_IO_SERVICE,
						   (unsigned long)service);
	}
	return macho_io_port_reply(ipc, rpc, MIG_IO_FROM_PATH, kind, cookie);
}

static bool macho_io_in_device_tree(enum macho_port_kind kind)
{
	return macho_io_dt_nodes[macho_io_dt_index(kind)].path != NULL;
}

static int macho_io_child_iterator(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				   s32 id, u32 size, enum macho_port_kind origin, u64 cookie)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 offset, length;
		char plane[128];
		u32 options;
	} request;
	bool has_options = id == MIG_IO_CREATE_ENTRY_ITERATOR || id == MIG_IO_CREATE_ITERATOR;
	const u32 prefix = offsetof(typeof(request), plane);
	bool power, device_tree;
	u32 padded;
	u32 options;

	if (size < prefix || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	padded = ALIGN(request.length, sizeof(u32));
	if (request.length > sizeof(request.plane) ||
	    size != prefix + padded + (has_options ? sizeof(options) : 0))
		return MACH_SEND_INVALID_HEADER;
	options = id == MIG_IO_GET_PARENT_ITERATOR ? MACHO_IO_ITER_PARENTS : 0;
	if (has_options)
		memcpy(&options, (const u8 *)&request + prefix + padded, sizeof(options));
	power = request.length == sizeof("IOPower") &&
		!memcmp(request.plane, "IOPower", sizeof("IOPower"));
	device_tree = request.length == sizeof("IODeviceTree") &&
		!memcmp(request.plane, "IODeviceTree", sizeof("IODeviceTree"));
	if (request.offset || (options & ~(MACHO_IO_ITER_RECURSIVE | MACHO_IO_ITER_PARENTS)) ||
	    (!power && !device_tree && (request.length != sizeof("IOService") ||
			memcmp(request.plane, "IOService", sizeof("IOService")))))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (device_tree) {
		u8 node = macho_io_dt_index(origin);

		if (!node)
			return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_LOCAL, 0);
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_DT_ITERATOR,
					   (node << MACHO_IO_ITER_ORIGIN_SHIFT) | options);
	}
	if (macho_io_dt_only(origin))
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_LOCAL, 0);
	if (power) {
		if (!macho_io_power_available())
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		options |= MACHO_IO_ITER_POWER;
	}
	if (origin == MACHO_PORT_IO_MEDIA || origin == MACHO_PORT_IO_MEDIA_DEVICE ||
	    origin == MACHO_PORT_IO_PARTITION_SCHEME)
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_REGISTRY_ITERATOR,
				MACHO_IO_ITER_MEDIA_ORIGIN |
				(origin == MACHO_PORT_IO_MEDIA_DEVICE ? MACHO_IO_ITER_MEDIA_DEVICE :
				 (origin == MACHO_PORT_IO_PARTITION_SCHEME ?
				  MACHO_IO_ITER_PARTITION_SCHEME : 0)) |
				(cookie << MACHO_IO_ITER_ORIGIN_SHIFT) | options);
	if (origin == MACHO_PORT_IO_POINTER_SERVICE)
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_REGISTRY_ITERATOR,
				MACHO_IO_ITER_POINTER_ORIGIN |
				(cookie << MACHO_IO_ITER_ORIGIN_SHIFT) | options);
	if (origin == MACHO_PORT_IO_FB_DISPLAY && !power)
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_REGISTRY_ITERATOR,
				MACHO_IO_ITER_FB_DISPLAY_ORIGIN |
				(cookie << MACHO_IO_ITER_ORIGIN_SHIFT) | options);
	if (power || origin != MACHO_PORT_IO_FB || (options & MACHO_IO_ITER_PARENTS))
		return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_REGISTRY_ITERATOR,
					   (origin << MACHO_IO_ITER_ORIGIN_SHIFT) | options);
	return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_FB_CHILD_ITERATOR, cookie);
}

static u8 macho_io_dt_next(struct macho_io_dt_iterator *iter)
{
	for (;;) {
		struct macho_io_dt_cursor *cursor = &iter->stack[iter->depth];
		u8 next = MACHO_IO_DT_NONE;

		if (cursor->origin && iter->parents) {
			if (!cursor->next) {
				cursor->next = 1;
				next = macho_io_dt_nodes[cursor->origin].parent;
			}
		} else if (cursor->origin) {
			while (cursor->next + 1 < ARRAY_SIZE(macho_io_dt_nodes)) {
				cursor->next++;
				if (macho_io_dt_nodes[cursor->next].parent == cursor->origin) {
					next = cursor->next;
					break;
				}
			}
		}
		cursor->current_node = next;
		if (next || !iter->recursive || !iter->depth)
			return next;
		iter->depth--;
	}
}

static int macho_io_dt_enter(struct macho_io_dt_iterator *iter, u8 node)
{
	if (iter->depth + 1 >= ARRAY_SIZE(iter->stack))
		return MACHO_IO_NO_MEMORY;
	iter->stack[++iter->depth] = (struct macho_io_dt_cursor) {
		.origin = node, .current_node = node,
	};
	return KERN_SUCCESS;
}

static int macho_io_dt_iterate(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       s32 id, u32 size)
{
	struct {
		struct macho_mig_result result;
		u32 valid;
	} reply = {};
	struct macho_io_dt_iterator *iter;
	struct macho_ipc_port *port;
	u32 result = KERN_SUCCESS;
	u8 next = MACHO_IO_DT_NONE;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != MACHO_PORT_IO_DT_ITERATOR)
			return MACH_SEND_INVALID_DEST;
		iter = &port->dt_iterator;
		switch (id) {
		case MIG_IO_ITERATOR_NEXT:
			next = macho_io_dt_next(iter);
			if (next && iter->recursive)
				result = macho_io_dt_enter(iter, next);
			break;
		case MIG_IO_ITERATOR_RESET:
			iter->depth = 0;
			iter->stack[0].next = 0;
			iter->stack[0].current_node = iter->stack[0].origin;
			break;
		case MIG_IO_ITERATOR_ENTER:
			result = macho_io_dt_enter(iter, iter->stack[iter->depth].current_node);
			break;
		case MIG_IO_ITERATOR_EXIT:
			if (!iter->depth)
				result = MACHO_IO_NO_DEVICE;
			else
				iter->depth--;
			break;
		case MIG_IO_ITERATOR_VALID:
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (id == MIG_IO_ITERATOR_VALID) {
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		reply.valid = 1;
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	if (id != MIG_IO_ITERATOR_NEXT || result)
		return macho_rpc_error(ipc, rpc, id, result);
	if (!next)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
	return macho_io_port_reply(ipc, rpc, id, macho_io_dt_nodes[next].kind, 0);
}

static enum macho_port_kind macho_io_power_next(enum macho_port_kind origin,
						unsigned int position, bool parents)
{
	switch (origin) {
	case MACHO_PORT_IO_ROOT:
		return !parents && position < 3 ? MACHO_PORT_IO_PM_PARENT + position :
			MACHO_PORT_LOCAL;
	case MACHO_PORT_IO_PM_PARENT:
	case MACHO_PORT_IO_PM_CONNECTION:
	case MACHO_PORT_IO_PM_DOMAIN:
		if (!parents)
			return position < MACHO_PORT_IO_PM_DOMAIN - origin ?
				origin + position + 1 : MACHO_PORT_LOCAL;
		if (position < origin - MACHO_PORT_IO_PM_PARENT)
			return origin - position - 1;
		if (position == origin - MACHO_PORT_IO_PM_PARENT)
			return MACHO_PORT_IO_ROOT;
		fallthrough;
	default:
		return MACHO_PORT_LOCAL;
	}
}

static const struct macho_io_media *
macho_io_nth_partition(const struct macho_io_media_table *table, u64 disk_cookie,
		       unsigned int nth)
{
	unsigned int seen = 0;

	for (unsigned int i = 0; i < table->count; i++) {
		const struct macho_io_media *entry = &table->entries[i];

		if (!entry->whole && entry->disk_cookie == disk_cookie) {
			if (seen++ == nth)
				return entry;
		}
	}
	return NULL;
}

static enum macho_port_kind
macho_io_platform_media_step(const struct macho_io_media_table *table,
			     bool descend, unsigned int target, u64 *cookie)
{
	unsigned int cursor = 0;

	for (unsigned int i = 0; i < table->count; i++) {
		const struct macho_io_media *w = &table->entries[i];

		if (!w->whole)
			continue;
		if (cursor++ == target) {
			*cookie = w->disk_cookie;
			return MACHO_PORT_IO_MEDIA_DEVICE;
		}
		if (!descend)
			continue;
		if (cursor++ == target) {
			*cookie = w->cookie;
			return MACHO_PORT_IO_MEDIA;
		}
		if (!w->has_gpt)
			continue;
		if (cursor++ == target) {
			*cookie = w->disk_cookie;
			return MACHO_PORT_IO_PARTITION_SCHEME;
		}
		for (unsigned int j = 0; j < table->count; j++) {
			const struct macho_io_media *p = &table->entries[j];

			if (!p->whole && p->disk_cookie == w->disk_cookie) {
				if (cursor++ == target) {
					*cookie = p->cookie;
					return MACHO_PORT_IO_MEDIA;
				}
			}
		}
	}
	return MACHO_PORT_LOCAL;
}

static bool macho_io_resource_present(enum macho_port_kind kind)
{
	if (kind == MACHO_PORT_IO_BLUETOOTH_CONTROLLER)
		return macho_bluetooth_present();
	return !macho_io_graphics_resource(kind) || macho_io_graphics_available();
}

/* Walk platform branches in depth-first IOService order. */
static enum macho_port_kind macho_io_registry_next(struct macho_ipc_port *port, u64 *cookie,
						   const struct macho_io_media_table *media_table)
{
	static const enum macho_port_kind resource_children[] = {
		MACHO_PORT_IO_GPU_WRANGLER, MACHO_PORT_IO_SURFACE_ROOT,
		MACHO_PORT_IO_BLUETOOTH_CONTROLLER, MACHO_PORT_IO_DISPLAY_WRANGLER,
		MACHO_PORT_IO_NETWORK_STACK,
	};
	enum macho_port_kind origin = port->registry_iterator.origin;
	unsigned int position = port->registry_iterator.position;
	bool descend = port->registry_iterator.recursive || port->registry_iterator.entered;
	struct macho_fb_snapshot fb;
	struct macho_hid_pointer_info pointer;

	if (port->registry_iterator.power) {
		enum macho_port_kind next;

		if (!descend && position)
			return MACHO_PORT_LOCAL;
		next = macho_io_power_next(origin, position, port->registry_iterator.parents);
		if (next != MACHO_PORT_LOCAL)
			port->registry_iterator.position++;
		return next;
	}
	if (origin == MACHO_PORT_IO_PM_PARENT || origin == MACHO_PORT_IO_PM_CONNECTION)
		return MACHO_PORT_LOCAL;
	if (origin == MACHO_PORT_IO_MEDIA || origin == MACHO_PORT_IO_MEDIA_DEVICE ||
	    origin == MACHO_PORT_IO_PARTITION_SCHEME) {
		static const enum macho_port_kind ancestors[] = {
			MACHO_PORT_IO_PARTITION_SCHEME, MACHO_PORT_IO_MEDIA,
			MACHO_PORT_IO_MEDIA_DEVICE, MACHO_PORT_IO_PLATFORM, MACHO_PORT_IO_ROOT,
		};
		struct macho_io_media origin_media;
		const struct macho_io_media *part;
		u64 disk_cookie;

		if (!macho_io_media_by_cookie(media_table, port->registry_iterator.media_origin,
					      &origin_media))
			return MACHO_PORT_LOCAL;
		disk_cookie = origin_media.disk_cookie;

		if (port->registry_iterator.parents) {
			unsigned int start;
			unsigned int index;

			if (origin == MACHO_PORT_IO_MEDIA_DEVICE)
				start = 3;
			else if (origin == MACHO_PORT_IO_PARTITION_SCHEME)
				start = 1;
			else if (origin_media.whole)
				start = 2;
			else
				start = 0;
			index = start + position;
			if (index >= ARRAY_SIZE(ancestors) || (!descend && position))
				return MACHO_PORT_LOCAL;
			port->registry_iterator.position++;
			if (index <= 2)
				*cookie = disk_cookie;
			return ancestors[index];
		}

		if (origin == MACHO_PORT_IO_MEDIA_DEVICE) {
			if (!position) {
				port->registry_iterator.position++;
				*cookie = disk_cookie;
				return MACHO_PORT_IO_MEDIA;
			}
			if (!descend || !origin_media.has_gpt)
				return MACHO_PORT_LOCAL;
			if (position == 1) {
				port->registry_iterator.position++;
				*cookie = disk_cookie;
				return MACHO_PORT_IO_PARTITION_SCHEME;
			}
			part = macho_io_nth_partition(media_table, disk_cookie, position - 2);
			if (!part)
				return MACHO_PORT_LOCAL;
			port->registry_iterator.position++;
			*cookie = part->cookie;
			return MACHO_PORT_IO_MEDIA;
		}
		if (origin == MACHO_PORT_IO_MEDIA) {
			if (!origin_media.whole || !origin_media.has_gpt)
				return MACHO_PORT_LOCAL;
			if (!position) {
				port->registry_iterator.position++;
				*cookie = disk_cookie;
				return MACHO_PORT_IO_PARTITION_SCHEME;
			}
			if (!descend)
				return MACHO_PORT_LOCAL;
			part = macho_io_nth_partition(media_table, disk_cookie, position - 1);
			if (!part)
				return MACHO_PORT_LOCAL;
			port->registry_iterator.position++;
			*cookie = part->cookie;
			return MACHO_PORT_IO_MEDIA;
		}
		/* MACHO_PORT_IO_PARTITION_SCHEME */
		if (!origin_media.whole || !origin_media.has_gpt)
			return MACHO_PORT_LOCAL;
		part = macho_io_nth_partition(media_table, disk_cookie, position);
		if (!part)
			return MACHO_PORT_LOCAL;
		port->registry_iterator.position++;
		*cookie = part->cookie;
		return MACHO_PORT_IO_MEDIA;
	}
	if (origin == MACHO_PORT_IO_PM_DOMAIN || origin == MACHO_PORT_IO_HID_SYSTEM ||
	    origin == MACHO_PORT_IO_POINTER_SERVICE || origin == MACHO_PORT_IO_NVRAM) {
		if (!port->registry_iterator.parents || position >= (descend ? 2 : 1))
			return MACHO_PORT_LOCAL;
		port->registry_iterator.position++;
		return position ? MACHO_PORT_IO_ROOT : MACHO_PORT_IO_PLATFORM;
	}
	if (macho_io_graphics_resource(origin) || origin == MACHO_PORT_IO_BLUETOOTH_CONTROLLER ||
	    origin == MACHO_PORT_IO_RESOURCES || origin == MACHO_PORT_IO_DISPLAY_WRANGLER ||
	    origin == MACHO_PORT_IO_LIFS_SERVICE || origin == MACHO_PORT_IO_NETWORK_STACK) {
		static const enum macho_port_kind ancestors[] = {
			MACHO_PORT_IO_RESOURCES, MACHO_PORT_IO_PLATFORM, MACHO_PORT_IO_ROOT,
		};

		if (port->registry_iterator.parents) {
			unsigned int index = position + (origin == MACHO_PORT_IO_RESOURCES);

			if (index >= ARRAY_SIZE(ancestors) || (!descend && position))
				return MACHO_PORT_LOCAL;
			port->registry_iterator.position++;
			return ancestors[index];
		}
		if (origin == MACHO_PORT_IO_RESOURCES) {
			while (position < ARRAY_SIZE(resource_children)) {
				port->registry_iterator.position = position + 1;
				if (macho_io_resource_present(resource_children[position]))
					return resource_children[position];
				position++;
			}
		}
		return MACHO_PORT_LOCAL;
	}
	if (origin == MACHO_PORT_IO_FB_DISPLAY) {
		if (!port->registry_iterator.parents ||
		    position > MACHO_PORT_IO_FB - MACHO_PORT_IO_ROOT ||
		    (!descend && position))
			return MACHO_PORT_LOCAL;
		port->registry_iterator.position++;
		if (!position)
			*cookie = port->registry_iterator.fb_origin;
		return MACHO_PORT_IO_FB - position;
	}
	if (port->registry_iterator.parents) {
		if (position >= origin - MACHO_PORT_IO_ROOT || (!descend && position))
			return MACHO_PORT_LOCAL;
		port->registry_iterator.position++;
		return origin - position - 1;
	}
	if (origin == MACHO_PORT_IO_ROOT && !position) {
		port->registry_iterator.position = 1;
		return MACHO_PORT_IO_PLATFORM;
	}
	if (origin == MACHO_PORT_IO_ROOT && !descend)
		return MACHO_PORT_LOCAL;
	if (origin <= MACHO_PORT_IO_PLATFORM && position < 2) {
		port->registry_iterator.position = 2;
		if (macho_fb_next(0, &fb))
			return MACHO_PORT_IO_FB_PROVIDER;
	}
	if (port->registry_iterator.fb_child_pending) {
		port->registry_iterator.fb_child_pending = false;
		if (macho_fb_next(position - 3, &fb) && fb.index == position - 3) {
			*cookie = fb.cookie;
			return MACHO_PORT_IO_FB_DISPLAY;
		}
	}
	if (position != UINT_MAX && (origin == MACHO_PORT_IO_FB_PROVIDER || descend) &&
	    macho_fb_next(position < 2 ? 0 : position - 2, &fb)) {
		port->registry_iterator.position = 3 + fb.index;
		port->registry_iterator.fb_child_pending = descend;
		*cookie = fb.cookie;
		return MACHO_PORT_IO_FB;
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM &&
	    port->registry_iterator.hid_available && !port->registry_iterator.hid_emitted) {
		port->registry_iterator.hid_emitted = true;
		return MACHO_PORT_IO_HID_SYSTEM;
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM &&
	    macho_hid_service_next(port->registry_iterator.pointer_cursor, &pointer)) {
		*cookie = pointer.cookie;
		port->registry_iterator.pointer_cursor = *cookie;
		return MACHO_PORT_IO_POINTER_SERVICE;
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM &&
	    port->registry_iterator.media_cookie) {
		enum macho_port_kind mkind =
			macho_io_platform_media_step(media_table, descend,
						     port->registry_iterator.media_position,
						     cookie);
		if (mkind != MACHO_PORT_LOCAL) {
			port->registry_iterator.media_position++;
			return mkind;
		}
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM) {
		unsigned int step = port->registry_iterator.graphics_position;

		if (!step) {
			port->registry_iterator.graphics_position++;
			return MACHO_PORT_IO_RESOURCES;
		}
		if (descend) {
			while (step <= ARRAY_SIZE(resource_children)) {
				port->registry_iterator.graphics_position = step + 1;
				if (macho_io_resource_present(resource_children[step - 1]))
					return resource_children[step - 1];
				step++;
			}
		}
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM &&
	    !port->registry_iterator.nvram_emitted) {
		port->registry_iterator.nvram_emitted = true;
		return MACHO_PORT_IO_NVRAM;
	}
	if (position != UINT_MAX && origin <= MACHO_PORT_IO_PLATFORM &&
	    macho_io_power_available()) {
		port->registry_iterator.position = UINT_MAX;
		return MACHO_PORT_IO_PM_DOMAIN;
	}
	return MACHO_PORT_LOCAL;
}

static int macho_io_registry_iterate(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				     s32 id, u32 size)
{
	struct {
		struct macho_mig_result result;
		u32 valid;
	} reply = {};
	enum macho_port_kind next = MACHO_PORT_LOCAL;
	struct macho_ipc_port *port;
	struct macho_hid_pointer_info pointer;
	struct macho_io_media_table *media_table __free(kfree) = NULL;
	struct macho_io_media origin_media;
	struct macho_fb_snapshot fb;
	u64 media_cookie, cookie = 0, version, pointer_version;
	u32 iter_status = KERN_SUCCESS;
	bool hid_available;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	media_table = kzalloc_obj(*media_table, GFP_KERNEL_ACCOUNT);
	if (!media_table)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	media_cookie = macho_io_snapshot_media(media_table, true);
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != MACHO_PORT_IO_REGISTRY_ITERATOR)
			return MACH_SEND_INVALID_DEST;
		version = port->registry_iterator.power ? 0 : macho_fb_topology_version();
		pointer_version = port->registry_iterator.power ?
			0 : macho_hid_pointer_topology_version();
		hid_available = !port->registry_iterator.power && macho_hid_available();
		reply.valid = port->registry_iterator.version == version &&
			      port->registry_iterator.pointer_version == pointer_version &&
			      port->registry_iterator.hid_available == hid_available &&
			      (port->registry_iterator.power ||
			       port->registry_iterator.media_cookie == media_cookie) &&
			      (port->registry_iterator.origin == MACHO_PORT_IO_FB_DISPLAY ?
			       macho_fb_snapshot(port->registry_iterator.fb_origin, &fb) :
			       !port->registry_iterator.media_origin ||
			       (macho_io_media_by_cookie(media_table,
							 port->registry_iterator.media_origin,
							 &origin_media) &&
				macho_io_media_matches_kind(&origin_media,
							    port->registry_iterator.origin))) &&
			      (!port->registry_iterator.pointer_origin ||
			       macho_hid_service_get(port->registry_iterator.pointer_origin,
						     &pointer));
		switch (id) {
		case MIG_IO_ITERATOR_RESET:
			port->registry_iterator.position = 0;
			port->registry_iterator.version = version;
			port->registry_iterator.pointer_version = pointer_version;
			port->registry_iterator.pointer_cursor = 0;
			port->registry_iterator.media_cookie = port->registry_iterator.power ? 0 :
				media_cookie;
			port->registry_iterator.media_position = 0;
			port->registry_iterator.hid_available = hid_available;
			port->registry_iterator.hid_emitted = false;
			port->registry_iterator.nvram_emitted = false;
			port->registry_iterator.graphics_position = 0;
			port->registry_iterator.depth = 0;
			port->registry_iterator.fb_child_pending = false;
			port->registry_iterator.entered = false;
			break;
		case MIG_IO_ITERATOR_ENTER:
			port->registry_iterator.entered = true;
			if (port->registry_iterator.depth < U8_MAX)
				port->registry_iterator.depth++;
			break;
		case MIG_IO_ITERATOR_EXIT:
			if (!port->registry_iterator.depth) {
				iter_status = MACHO_IO_NO_DEVICE;
			} else {
				port->registry_iterator.depth--;
				if (!port->registry_iterator.depth) {
					port->registry_iterator.entered = false;
					if (!port->registry_iterator.recursive)
						port->registry_iterator.position = UINT_MAX;
				}
			}
			break;
		case MIG_IO_ITERATOR_NEXT:
			if (reply.valid) {
				next = macho_io_registry_next(port, &cookie, media_table);
				if (!port->registry_iterator.power &&
				    (version != macho_fb_topology_version() ||
				     pointer_version != macho_hid_pointer_topology_version() ||
				     hid_available != macho_hid_available()))
					next = MACHO_PORT_LOCAL;
				if (next == MACHO_PORT_LOCAL) {
					port->registry_iterator.depth = 0;
					port->registry_iterator.entered = false;
				} else if (!port->registry_iterator.parents &&
					   port->registry_iterator.origin == MACHO_PORT_IO_MEDIA) {
					port->registry_iterator.depth =
						port->registry_iterator.position <= 1 ? 1 : 2;
				} else if (!port->registry_iterator.parents &&
					   port->registry_iterator.origin ==
					   MACHO_PORT_IO_MEDIA_DEVICE) {
					port->registry_iterator.depth =
						port->registry_iterator.position <= 2 ?
						port->registry_iterator.position : 3;
				} else if (!port->registry_iterator.depth) {
					port->registry_iterator.depth = 1;
				}
			}
			break;
		case MIG_IO_ITERATOR_VALID:
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (id == MIG_IO_ITERATOR_VALID) {
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	if (id == MIG_IO_ITERATOR_RESET || id == MIG_IO_ITERATOR_ENTER ||
	    id == MIG_IO_ITERATOR_EXIT)
		return macho_rpc_error(ipc, rpc, id, iter_status);
	if (next == MACHO_PORT_LOCAL)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
	return macho_io_port_reply(ipc, rpc, id, next, cookie);
}

static int macho_io_child_iterator_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 s32 id, u32 size, u64 cookie)
{
	struct macho_fb_snapshot fb;
	struct macho_ipc_port *port;
	bool next = false;
	struct {
		struct macho_mig_result result;
		u32 valid;
	} reply = {};

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != MACHO_PORT_IO_FB_CHILD_ITERATOR ||
		    port->fb_cookie != cookie)
			return MACH_SEND_INVALID_DEST;
		reply.valid = cookie && macho_fb_snapshot(cookie, &fb);
		if (id == MIG_IO_ITERATOR_NEXT && reply.valid && !port->fb_child_consumed) {
			port->fb_child_consumed = true;
			next = true;
		} else if (id == MIG_IO_ITERATOR_RESET) {
			port->fb_child_consumed = false;
		}
	}

	switch (id) {
	case MIG_IO_ITERATOR_NEXT:
		if (next)
			return macho_io_port_reply(ipc, rpc, id, MACHO_PORT_IO_FB_DISPLAY, cookie);
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
	case MIG_IO_ITERATOR_RESET:
		return macho_rpc_error(ipc, rpc, id, reply.valid ? KERN_SUCCESS : MACHO_IO_NO_DEVICE);
	case MIG_IO_ITERATOR_ENTER:
		return macho_rpc_error(ipc, rpc, id, KERN_SUCCESS);
	case MIG_IO_ITERATOR_EXIT:
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_DEVICE);
	case MIG_IO_ITERATOR_VALID:
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	default:
		return MACH_SEND_INVALID_DEST;
	}
}

/* These properties are bounded by the fixed set of keys and widths below. */
static u32 *macho_io_serialize_text(u32 *p, u32 tag, const char *text, size_t length)
{
	*p++ = tag | length;
	memcpy(p, text, length);
	return p + DIV_ROUND_UP(length, sizeof(*p));
}

#define MACHO_IO_NOT_FOUND		0xe00002f0U
#define MACHO_IO_VM_ERROR		0xe00002c8U

static const char *macho_io_registry_class(enum macho_port_kind kind);

struct macho_io_property {
	const char *key, *text;
	u64 number;
	u32 type, length;
};

#define MACHO_IO_PROPERTY_MEDIA_ICON	1
#define MACHO_IO_PROPERTY_HID_PARAMETERS	2
#define MACHO_IO_PROPERTY_DEVICE_CHARACTERISTICS	3
#define MACHO_IO_PROPERTY_PROTOCOL_CHARACTERISTICS	4
#define MACHO_IO_PROPERTY_ALS_USAGE_PAIRS	5
#define MACHO_IO_PROPERTY_ALS_PLUGIN_TYPES	6
#define MACHO_IO_PROPERTY_KBD_BL_USAGE_PAIRS	7
#define MACHO_IO_PROPERTY_APFS_ROLE		8
#define MACHO_IO_PROPERTY_BLOCK_STATISTICS	9
#define MACHO_IO_PROPERTY_DISPLAY_PARAMETERS	10
#define MACHO_IO_PROPERTY_WRANGLER_POWER	11

/* IODisplayWrangler::ourPowerStates and forceIdleImpl. These describe
 * wrangler policy, independently of each framebuffer's power handshake.
 */
#define IO_WRANGLER_IDLE	1U
#define IO_WRANGLER_AWAKE	4U
#define IO_PM_DEVICE_USABLE	0x8000U
#define IO_PM_PREVENT_IDLE_SLEEP	0x40U

static u32 macho_io_wrangler_state = IO_WRANGLER_AWAKE;

static u32 macho_io_wrangler_flags(u32 state)
{
	return state == IO_WRANGLER_AWAKE ? IO_PM_DEVICE_USABLE | IO_PM_PREVENT_IDLE_SLEEP : 0;
}

static const struct macho_io_property macho_io_wrangler_props[] = {
	{ .key = "IOClass", .text = macho_display_wrangler_class },
	{ .key = "IOProviderClass", .text = macho_io_resources_class },
	{ .key = "IOMatchCategory", .text = "IOGraphics" },
	{ .key = "IOUserClientClass", .text = macho_acceleration_client_class },
	{ .key = "IOPowerManagement", .type = MACHO_IO_PROPERTY_WRANGLER_POWER },
};

static u32 *macho_io_serialize_key(u32 *p, const char *key)
{
	return macho_io_serialize_text(p, IO_SERIALIZE_SYMBOL, key, strlen(key) + 1);
}

static u32 *macho_io_serialize_number(u32 *p, u32 number, u32 flags)
{
	*p++ = IO_SERIALIZE_NUMBER | 32 | flags;
	*p++ = number;
	*p++ = 0;
	return p;
}

static u32 *macho_io_serialize_number64(u32 *p, u64 number, u32 flags)
{
	*p++ = IO_SERIALIZE_NUMBER | 64 | flags;
	*p++ = lower_32_bits(number);
	*p++ = upper_32_bits(number);
	return p;
}

#define MACHO_IO_HID_USAGE_GENERIC_DESKTOP	1
#define MACHO_IO_HID_USAGE_POINTER		1
#define MACHO_IO_HID_USAGE_MOUSE		2
#define MACHO_IO_HID_USAGE_KEYBOARD		6

static u32 *macho_io_serialize_property(u32 *p, const struct macho_io_property *property, u32 flags)
{
	switch (property->type) {
	case IO_SERIALIZE_DATA:
		return macho_io_serialize_text(p, IO_SERIALIZE_DATA | flags,
					       property->text, property->length);
	case IO_SERIALIZE_NUMBER:
		return macho_io_serialize_number64(p, property->number, flags);
	case MACHO_IO_PROPERTY_WRANGLER_POWER: {
		u32 state = READ_ONCE(macho_io_wrangler_state);

		*p++ = IO_SERIALIZE_DICTIONARY | 3 | flags;
		p = macho_io_serialize_key(p, "CurrentPowerState");
		p = macho_io_serialize_number64(p, state, 0);
		p = macho_io_serialize_key(p, "CapabilityFlags");
		p = macho_io_serialize_number64(p, macho_io_wrangler_flags(state), 0);
		p = macho_io_serialize_key(p, "MaxPowerState");
		return macho_io_serialize_number64(p, IO_WRANGLER_AWAKE, IO_SERIALIZE_END);
	}
	case MACHO_IO_PROPERTY_DISPLAY_PARAMETERS:
		*p++ = IO_SERIALIZE_DICTIONARY | 1 | flags;
		p = macho_io_serialize_key(p, "brightness");
		*p++ = IO_SERIALIZE_DICTIONARY | 3 | IO_SERIALIZE_END;
		p = macho_io_serialize_key(p, "min");
		p = macho_io_serialize_number(p, 0, 0);
		p = macho_io_serialize_key(p, "max");
		p = macho_io_serialize_number(p, property->length, 0);
		p = macho_io_serialize_key(p, "value");
		return macho_io_serialize_number(p, property->number, IO_SERIALIZE_END);
	case MACHO_IO_PROPERTY_MEDIA_ICON: {
		static const char bundle[] = "com.apple.iokit.IOStorageFamily";
		static const char resource[] = "Internal.icns";

		*p++ = IO_SERIALIZE_DICTIONARY | 2 | flags;
		p = macho_io_serialize_key(p, "CFBundleIdentifier");
		p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, bundle, sizeof(bundle) - 1);
		p = macho_io_serialize_key(p, "IOBundleResourceFile");
		return macho_io_serialize_text(p, IO_SERIALIZE_STRING | IO_SERIALIZE_END,
					      resource, sizeof(resource) - 1);
	}
	case MACHO_IO_PROPERTY_DEVICE_CHARACTERISTICS: {
		static const char vendor[] = "Linux";
		static const char revision[] = "1.0";
		static const char medium[] = "Solid State";

		*p++ = IO_SERIALIZE_DICTIONARY | 4 | flags;
		p = macho_io_serialize_key(p, "Vendor Name");
		p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, vendor, sizeof(vendor) - 1);
		p = macho_io_serialize_key(p, "Product Name");
		p = macho_io_serialize_text(p, IO_SERIALIZE_STRING,
					    property->text, strlen(property->text));
		p = macho_io_serialize_key(p, "Product Revision Level");
		p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, revision, sizeof(revision) - 1);
		p = macho_io_serialize_key(p, "Medium Type");
		return macho_io_serialize_text(p, IO_SERIALIZE_STRING | IO_SERIALIZE_END,
					      medium, sizeof(medium) - 1);
	}
	case MACHO_IO_PROPERTY_PROTOCOL_CHARACTERISTICS: {
		const char *interconnect = "SATA";
		const char *location = property->number ? "External" : "Internal";

		if (property->text) {
			if (!strncmp(property->text, "nvme", 4))
				interconnect = "PCI-Express";
			else if (!strncmp(property->text, "dm-", 3))
				interconnect = "Virtual Interface";
			else if (property->number && !strncmp(property->text, "sd", 2))
				interconnect = "USB";
		}

		*p++ = IO_SERIALIZE_DICTIONARY | 2 | flags;
		p = macho_io_serialize_key(p, "Physical Interconnect");
		p = macho_io_serialize_text(p, IO_SERIALIZE_STRING,
					    interconnect, strlen(interconnect));
		p = macho_io_serialize_key(p, "Physical Interconnect Location");
		return macho_io_serialize_text(p, IO_SERIALIZE_STRING | IO_SERIALIZE_END,
					      location, strlen(location));
	}
	case MACHO_IO_PROPERTY_HID_PARAMETERS:
		*p++ = IO_SERIALIZE_DICTIONARY | 2 | flags;
		p = macho_io_serialize_key(p, "HIDClickTime");
		*p++ = IO_SERIALIZE_NUMBER | 64;
		*p++ = 500000000; /* Nanoseconds. */
		*p++ = 0;
		p = macho_io_serialize_key(p, "HIDClickSpace");
		*p++ = IO_SERIALIZE_ARRAY | 2 | IO_SERIALIZE_END;
		p = macho_io_serialize_number(p, 0, 0);
		return macho_io_serialize_number(p, 0, IO_SERIALIZE_END);
	case IO_SERIALIZE_BOOLEAN:
		*p++ = IO_SERIALIZE_BOOLEAN | (u32)property->number | flags;
		return p;
	case IO_SERIALIZE_ARRAY: {
		const u32 usages[] = {
			property->number ?: MACHO_IO_HID_USAGE_MOUSE, MACHO_IO_HID_USAGE_POINTER,
		};
		const unsigned int count = property->number == MACHO_IO_HID_USAGE_KEYBOARD ? 1 : 2;

		*p++ = IO_SERIALIZE_ARRAY | count | flags;
		for (unsigned int i = 0; i < count; i++) {
			*p++ = IO_SERIALIZE_DICTIONARY | 2 |
				(i + 1 == count ? IO_SERIALIZE_END : 0);
			p = macho_io_serialize_key(p, "DeviceUsagePage");
			p = macho_io_serialize_number(p, MACHO_IO_HID_USAGE_GENERIC_DESKTOP, 0);
			p = macho_io_serialize_key(p, "DeviceUsage");
			p = macho_io_serialize_number(p, usages[i], IO_SERIALIZE_END);
		}
		return p;
	}
	case IO_SERIALIZE_DICTIONARY: {
		static const char * const plugin_types[] = {
			"7DDEECA8-A7B4-11DA-8A0E-0014519758EF",
			"FA12FA38-6F1A-11D4-BA0C-0005028F18D5",
		};
		static const char plugin[] = "IOHIDFamily.kext/Contents/PlugIns/IOHIDLib.plugin";

		*p++ = IO_SERIALIZE_DICTIONARY | ARRAY_SIZE(plugin_types) | flags;
		for (unsigned int i = 0; i < ARRAY_SIZE(plugin_types); i++) {
			u32 end = i + 1 == ARRAY_SIZE(plugin_types) ? IO_SERIALIZE_END : 0;

			p = macho_io_serialize_key(p, plugin_types[i]);
			p = macho_io_serialize_text(p, IO_SERIALIZE_STRING | end,
						    plugin, sizeof(plugin) - 1);
		}
		return p;
	}
	case MACHO_IO_PROPERTY_ALS_USAGE_PAIRS: {
		static const struct { u32 page, usage; } pairs[] = {
			{ 0xff00U, 4U },
			{ 0x0020U, 0x0041U },
		};

		*p++ = IO_SERIALIZE_ARRAY | ARRAY_SIZE(pairs) | flags;
		for (unsigned int i = 0; i < ARRAY_SIZE(pairs); i++) {
			*p++ = IO_SERIALIZE_DICTIONARY | 2 |
				(i + 1 == ARRAY_SIZE(pairs) ? IO_SERIALIZE_END : 0);
			p = macho_io_serialize_key(p, "DeviceUsagePage");
			p = macho_io_serialize_number(p, pairs[i].page, 0);
			p = macho_io_serialize_key(p, "DeviceUsage");
			p = macho_io_serialize_number(p, pairs[i].usage, IO_SERIALIZE_END);
		}
		return p;
	}
	case MACHO_IO_PROPERTY_KBD_BL_USAGE_PAIRS:
		*p++ = IO_SERIALIZE_ARRAY | 1 | flags;
		*p++ = IO_SERIALIZE_DICTIONARY | 2 | IO_SERIALIZE_END;
		p = macho_io_serialize_key(p, "DeviceUsagePage");
		p = macho_io_serialize_number(p, MACHO_KBD_BL_USAGE_PAGE, 0);
		p = macho_io_serialize_key(p, "DeviceUsage");
		return macho_io_serialize_number(p, MACHO_KBD_BL_USAGE, IO_SERIALIZE_END);
	case MACHO_IO_PROPERTY_ALS_PLUGIN_TYPES: {
		static const char * const plugin_types[] = {
			"A5132B62-BD69-4F26-A2BE-CE26B78D7D44",
			"7DDEECA8-A7B4-11DA-8A0E-0014519758EF",
			"FA12FA38-6F1A-11D4-BA0C-0005028F18D5",
		};
		static const char plugin[] = "IOHIDFamily.kext/Contents/PlugIns/IOHIDLib.plugin";

		*p++ = IO_SERIALIZE_DICTIONARY | ARRAY_SIZE(plugin_types) | flags;
		for (unsigned int i = 0; i < ARRAY_SIZE(plugin_types); i++) {
			u32 end = i + 1 == ARRAY_SIZE(plugin_types) ? IO_SERIALIZE_END : 0;

			p = macho_io_serialize_key(p, plugin_types[i]);
			p = macho_io_serialize_text(p, IO_SERIALIZE_STRING | end,
						    plugin, sizeof(plugin) - 1);
		}
		return p;
	}
	case MACHO_IO_PROPERTY_APFS_ROLE: {
		const char *role = property->text;

		if (!role || !*role) {
			*p++ = IO_SERIALIZE_ARRAY | 0 | flags;
			return p;
		}
		*p++ = IO_SERIALIZE_ARRAY | 1 | flags;
		return macho_io_serialize_text(p, IO_SERIALIZE_STRING | IO_SERIALIZE_END,
					       role, strlen(role));
	}
	case MACHO_IO_PROPERTY_BLOCK_STATISTICS: {
		const struct macho_io_media_stats zero_stats = {};
		const struct macho_io_media_stats *st =
			property->text ? (const struct macho_io_media_stats *)property->text :
			&zero_stats;
		const struct {
			const char *key;
			u64 val;
		} entries[] = {
			{ "Bytes (Read)", st->bytes_read },
			{ "Bytes (Write)", st->bytes_write },
			{ "Operations (Read)", st->ops_read },
			{ "Operations (Write)", st->ops_write },
			{ "Total Time (Read)", st->time_read_ns },
			{ "Total Time (Write)", st->time_write_ns },
		};

		*p++ = IO_SERIALIZE_DICTIONARY | ARRAY_SIZE(entries) | flags;
		for (unsigned int i = 0; i < ARRAY_SIZE(entries); i++) {
			u32 end = i + 1 == ARRAY_SIZE(entries) ? IO_SERIALIZE_END : 0;

			p = macho_io_serialize_key(p, entries[i].key);
			p = macho_io_serialize_number64(p, entries[i].val, end);
		}
		return p;
	}
	}
	if (property->text)
		return macho_io_serialize_text(p, IO_SERIALIZE_STRING | flags,
					       property->text, strlen(property->text));

	return macho_io_serialize_number(p, property->number, flags);
}

static const char *macho_io_pointer_transport(u16 bustype)
{
	switch (bustype) {
	case BUS_USB:
		return "USB";
	case BUS_BLUETOOTH:
		return "Bluetooth";
	case BUS_I8042:
		return "PS/2";
	case BUS_ADB:
		return "ADB";
	case BUS_I2C:
		return "I2C";
	case BUS_SPI:
		return "SPI";
	case BUS_VIRTUAL:
		return "Virtual";
	default:
		return NULL;
	}
}

static const char *macho_io_property_name(const u32 **cursor, size_t *left)
{
	const u32 *field = *cursor;
	u32 count, padded;
	const char *name;

	if (*left < 2 * sizeof(u32))
		return NULL;
	count = field[1];
	if (field[0] || !count || count > 128)
		return NULL;
	padded = ALIGN(count, sizeof(u32));
	if (*left < 2 * sizeof(u32) + padded)
		return NULL;
	name = (const char *)(field + 2);
	if (strnlen(name, count) != count - 1)
		return NULL;

	*left -= 2 * sizeof(u32) + padded;
	*cursor = field + 2 + padded / sizeof(u32);
	return name;
}

#define MACHO_IO_MAX_CLASS_CHAIN	12U
#define MACHO_IO_MAX_CONN_CLASSES	32U
#define MACHO_IO_MAX_LINEAGE_REFS	8U

static const char *macho_io_registry_class(enum macho_port_kind kind);

static size_t macho_io_fill_service_classes(enum macho_port_kind kind,
					    const char *out[MACHO_IO_MAX_CLASS_CHAIN])
{
	size_t n = 0;

	switch (kind) {
	case MACHO_PORT_IO_REIMS_ACCELERATOR:
		out[n++] = "RgfxAccelerator";
		out[n++] = "IOGPU";
		out[n++] = "IOAccelerator";
		out[n++] = "IOService";
		break;
	case MACHO_PORT_IO_GPU_WRANGLER:
		out[n++] = macho_io_registry_class(kind);
		out[n++] = "AppleGraphicsDeviceControl";
		out[n++] = "IOService";
		break;
	case MACHO_PORT_IO_FB:
		out[n++] = macho_io_registry_class(kind);
		out[n++] = "IOFramebuffer";
		out[n++] = "IOGraphicsDevice";
		out[n++] = "IOService";
		break;
	case MACHO_PORT_IO_POINTER_SERVICE:
		out[n++] = macho_io_registry_class(kind);
		out[n++] = "IOHIDEventDriver";
		out[n++] = "IOHIDEventService";
		out[n++] = "IOService";
		break;
	case MACHO_PORT_IO_MEDIA:
		out[n++] = macho_io_registry_class(kind);
		out[n++] = "IOStorage";
		out[n++] = "IOService";
		break;
	case MACHO_PORT_IO_PARTITION_SCHEME:
		out[n++] = macho_io_registry_class(kind);
		out[n++] = "IOPartitionScheme";
		out[n++] = "IOStorage";
		out[n++] = "IOService";
		break;
	default: {
		const char *cls = macho_io_registry_class(kind);

		if (strcmp(cls, "IORegistryEntry") != 0 &&
		    strcmp(cls, "IOService") != 0)
			out[n++] = cls;
		if (kind != MACHO_PORT_IO_ROOT && !macho_io_dt_only(kind))
			out[n++] = "IOService";
		break;
	}
	}
	out[n++] = "IORegistryEntry";
	out[n++] = "OSObject";
	return n;
}

static size_t macho_io_fill_uc_classes(enum macho_port_kind uc_kind,
				       u32 uc_type,
				       const char *out[MACHO_IO_MAX_CLASS_CHAIN])
{
	size_t n = 0;

	switch (uc_kind) {
	case MACHO_PORT_IO_SURFACE_USER_CLIENT:
		out[n++] = "IOSurfaceRootUserClient";
		out[n++] = "IOUserClient2022";
		break;
	case MACHO_PORT_IO_ACCELERATION_CLIENT:
		out[n++] = "IOAccelerationUserClient";
		break;
	case MACHO_PORT_IO_GPU_WRANGLER_CONNECTION:
		out[n++] = "AppleGPUWranglerClient";
		out[n++] = "AppleGraphicsDeviceControlClient";
		break;
	case MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT:
		out[n++] = "AppleGraphicsControlClient";
		break;
	case MACHO_PORT_IO_CONNECTION:
		out[n++] = (uc_type == 1U) ?
			"IOFramebufferSharedUserClient" :
			"IOFramebufferUserClient";
		break;
	case MACHO_PORT_IO_HID_PARAM_CLIENT:
		out[n++] = "IOHIDParamUserClient";
		out[n++] = "IOUserClient2022";
		break;
	case MACHO_PORT_IO_HID_CONNECTION:
		out[n++] = "IOHIDUserClient";
		out[n++] = "IOUserClient2022";
		break;
	case MACHO_PORT_IO_POINTER_CONNECTION:
		out[n++] = "IOHIDEventServiceUserClient";
		out[n++] = "IOUserClient2022";
		break;
	case MACHO_PORT_IO_PM_USER_CLIENT:
		out[n++] = "RootDomainUserClient";
		out[n++] = "IOUserClient2022";
		break;
	case MACHO_PORT_IO_AUDIO_ENGINE_CLIENT:
		out[n++] = "IOAudioEngineUserClient";
		break;
	case MACHO_PORT_IO_AUDIO_CONTROL_CLIENT:
		out[n++] = "IOAudioControlUserClient";
		break;
	case MACHO_PORT_IO_BLUETOOTH_CLIENT:
		out[n++] = "IOBluetoothHCIUserClient";
		break;
	case MACHO_PORT_IO_NETWORK_STACK_CLIENT:
		out[n++] = "IONetworkStackUserClient";
		break;
	case MACHO_PORT_IO_LIFS_CLIENT:
		out[n++] = "AppleLIFSUserClient";
		break;
	case MACHO_PORT_IO_AMFI_CLIENT:
		out[n++] = "AppleMobileFileIntegrityUserClient";
		break;
	case MACHO_PORT_IO_AKS_CLIENT:
		out[n++] = "AppleKeyStoreUserClient";
		break;
	case MACHO_PORT_IO_ACM_CLIENT:
		out[n++] = "AppleCredentialManagerUserClient";
		break;
	case MACHO_PORT_IO_APFS_CLIENT:
		out[n++] = "AppleAPFSUserClient";
		break;
	case MACHO_PORT_IO_REIMS_PIPE:
		out[n++] = "IOAccelDisplayPipeUserClient2";
		break;
	case MACHO_PORT_IO_REIMS_CLIENT:
		if (uc_type == MACHO_REIMS_SURFACE2_TYPE) {
			out[n++] = "IOAccelSurfaceMTL";
			break;
		}
		if (uc_type == MACHO_REIMS_GL_DRAWABLE_TYPE) {
			out[n++] = "RgfxGLDrawable";
			break;
		}
		out[n++] = "RgfxUserClient";
		out[n++] = "IOGPUDeviceUserClient";
		out[n++] = "IOAccelDevice2";
		out[n++] = "IOAccelSharedUserClient2";
		out[n++] = "AGXDeviceUserClient";
		break;
	default:
		break;
	}
	out[n++] = "IOUserClient";
	out[n++] = "IOService";
	out[n++] = "IORegistryEntry";
	out[n++] = "OSObject";
	return n;
}

static void macho_io_append_unique_class(const char **out, size_t *count,
					 size_t cap, const char *cls)
{
	if (!cls || *count >= cap)
		return;
	for (size_t i = 0; i < *count; i++) {
		if (!strcmp(out[i], cls))
			return;
	}
	out[(*count)++] = cls;
}

static enum macho_port_kind macho_io_static_parent_kind(enum macho_port_kind kind)
{
	switch (kind) {
	case MACHO_PORT_IO_GPU_WRANGLER:
	case MACHO_PORT_IO_SURFACE_ROOT:
	case MACHO_PORT_IO_DISPLAY_WRANGLER:
	case MACHO_PORT_IO_NETWORK_STACK:
	case MACHO_PORT_IO_BLUETOOTH_CONTROLLER:
	case MACHO_PORT_IO_LIFS_SERVICE:
		return MACHO_PORT_IO_RESOURCES;
	case MACHO_PORT_IO_FB_DISPLAY:
		return MACHO_PORT_IO_FB;
	case MACHO_PORT_IO_FB:
		return MACHO_PORT_IO_FB_PROVIDER;
	case MACHO_PORT_IO_AUDIO_CONTROL:
	case MACHO_PORT_IO_AUDIO_STREAM:
		return MACHO_PORT_IO_AUDIO_ENGINE;
	case MACHO_PORT_IO_AUDIO_ENGINE:
		return MACHO_PORT_IO_AUDIO_DEVICE;
	case MACHO_PORT_IO_PARTITION_SCHEME:
		return MACHO_PORT_IO_MEDIA;
	case MACHO_PORT_IO_MEDIA:
		return MACHO_PORT_IO_MEDIA_DEVICE;
	case MACHO_PORT_IO_RESOURCES:
	case MACHO_PORT_IO_PM_DOMAIN:
	case MACHO_PORT_IO_HID_SYSTEM:
	case MACHO_PORT_IO_POINTER_SERVICE:
	case MACHO_PORT_IO_NVRAM:
	case MACHO_PORT_IO_FB_PROVIDER:
	case MACHO_PORT_IO_AUDIO_DEVICE:
	case MACHO_PORT_IO_MEDIA_DEVICE:
	case MACHO_PORT_IO_REIMS_ACCELERATOR:
	case MACHO_PORT_IO_GRAPHICS_CONTROL:
		return MACHO_PORT_IO_PLATFORM;
	case MACHO_PORT_IO_PLATFORM:
		return MACHO_PORT_IO_ROOT;
	default:
		return MACHO_PORT_LOCAL;
	}
}

static enum macho_port_kind macho_io_uc_provider_kind(enum macho_port_kind uc_kind)
{
	switch (uc_kind) {
	case MACHO_PORT_IO_SURFACE_USER_CLIENT:
		return MACHO_PORT_IO_SURFACE_ROOT;
	case MACHO_PORT_IO_ACCELERATION_CLIENT:
		return MACHO_PORT_IO_DISPLAY_WRANGLER;
	case MACHO_PORT_IO_GPU_WRANGLER_CONNECTION:
		return MACHO_PORT_IO_GPU_WRANGLER;
	case MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT:
		return MACHO_PORT_IO_GRAPHICS_CONTROL;
	case MACHO_PORT_IO_CONNECTION:
		return MACHO_PORT_IO_FB;
	case MACHO_PORT_IO_HID_PARAM_CLIENT:
	case MACHO_PORT_IO_HID_CONNECTION:
		return MACHO_PORT_IO_HID_SYSTEM;
	case MACHO_PORT_IO_POINTER_CONNECTION:
		return MACHO_PORT_IO_POINTER_SERVICE;
	case MACHO_PORT_IO_PM_USER_CLIENT:
		return MACHO_PORT_IO_PM_DOMAIN;
	case MACHO_PORT_IO_AUDIO_ENGINE_CLIENT:
		return MACHO_PORT_IO_AUDIO_ENGINE;
	case MACHO_PORT_IO_AUDIO_CONTROL_CLIENT:
		return MACHO_PORT_IO_AUDIO_CONTROL;
	case MACHO_PORT_IO_BLUETOOTH_CLIENT:
		return MACHO_PORT_IO_BLUETOOTH_CONTROLLER;
	case MACHO_PORT_IO_NETWORK_STACK_CLIENT:
		return MACHO_PORT_IO_NETWORK_STACK;
	case MACHO_PORT_IO_LIFS_CLIENT:
		return MACHO_PORT_IO_LIFS_SERVICE;
	case MACHO_PORT_IO_REIMS_PIPE:
	case MACHO_PORT_IO_REIMS_CLIENT:
		return MACHO_PORT_IO_REIMS_ACCELERATOR;
	default:
		return MACHO_PORT_LOCAL;
	}
}

/*
 * Fill the concrete superclass chain of a registry service entry. Caller must
 * keep @record alive while the returned array is in use.
 */
static size_t macho_io_fill_record_classes(enum macho_port_kind kind,
					   const struct macho_io_service *record,
					   const char *out[MACHO_IO_MAX_CLASS_CHAIN])
{
	const char *base[MACHO_IO_MAX_CLASS_CHAIN];
	size_t nbase, n = 0;

	if (record) {
		const struct macho_io_service_description *desc =
			macho_io_service_description(record);

		if (kind == MACHO_PORT_IO_NET_SERVICE ||
		    kind == MACHO_PORT_IO_SERVICE ||
		    kind == MACHO_PORT_IO_AUDIO_CONTROL) {
			for (u32 i = 0; i < desc->class_count; i++)
				macho_io_append_unique_class(out, &n,
						MACHO_IO_MAX_CLASS_CHAIN,
						desc->classes[i]);
		} else if (desc->class_count) {
			macho_io_append_unique_class(out, &n,
					MACHO_IO_MAX_CLASS_CHAIN,
					desc->classes[0]);
		}
	}
	nbase = macho_io_fill_service_classes(kind, base);
	for (size_t i = 0; i < nbase; i++)
		macho_io_append_unique_class(out, &n, MACHO_IO_MAX_CLASS_CHAIN,
					     base[i]);
	if (record) {
		const struct macho_io_service_description *desc =
			macho_io_service_description(record);

		for (u32 i = 0; i < desc->class_count; i++)
			macho_io_append_unique_class(out, &n,
					MACHO_IO_MAX_CLASS_CHAIN,
					desc->classes[i]);
	}
	return n;
}

struct macho_io_lineage {
	const char *classes[MACHO_IO_MAX_CONN_CLASSES];
	size_t count;
	struct macho_io_service *held[MACHO_IO_MAX_LINEAGE_REFS];
	size_t held_count;
};

static void macho_io_lineage_release(struct macho_io_lineage *lin)
{
	for (size_t i = 0; i < lin->held_count; i++)
		macho_io_service_put(lin->held[i]);
	lin->held_count = 0;
}

static void macho_io_append_service_lineage(struct macho_io_lineage *lin,
					    enum macho_port_kind kind,
					    struct macho_io_service *record)
{
	const char *svc[MACHO_IO_MAX_CLASS_CHAIN];
	size_t nsvc = macho_io_fill_record_classes(kind, record, svc);

	for (size_t i = 0; i < nsvc; i++)
		macho_io_append_unique_class(lin->classes, &lin->count,
					     ARRAY_SIZE(lin->classes), svc[i]);

	if (record) {
		u64 parent_id = macho_io_service_description(record)->parent_id;

		while (parent_id && lin->held_count < ARRAY_SIZE(lin->held)) {
			struct macho_io_service *parent =
				macho_io_service_find(parent_id, true);
			const struct macho_io_service_description *pdesc;

			if (!parent)
				break;
			lin->held[lin->held_count++] = parent;
			pdesc = macho_io_service_description(parent);
			for (u32 i = 0; i < pdesc->class_count; i++)
				macho_io_append_unique_class(lin->classes,
						&lin->count,
						ARRAY_SIZE(lin->classes),
						pdesc->classes[i]);
			parent_id = pdesc->parent_id;
		}
	}

	for (unsigned int hop = 0; hop < 8U; hop++) {
		enum macho_port_kind pkind = macho_io_static_parent_kind(kind);

		if (pkind == MACHO_PORT_LOCAL)
			break;
		nsvc = macho_io_fill_service_classes(pkind, svc);
		for (size_t i = 0; i < nsvc; i++)
			macho_io_append_unique_class(lin->classes, &lin->count,
						     ARRAY_SIZE(lin->classes),
						     svc[i]);
		kind = pkind;
	}
}

static size_t macho_io_fill_set_prop_classes(enum macho_port_kind kind,
					     u32 uc_type,
					     struct macho_io_service *record,
					     const char *classes[MACHO_IO_MAX_CLASS_CHAIN],
					     struct macho_io_lineage *lin)
{
	size_t nclasses;

	if (macho_io_registry_port(kind) || kind == MACHO_PORT_IO_NET_SERVICE ||
	    record) {
		nclasses = macho_io_fill_record_classes(kind, record, classes);
		macho_io_append_service_lineage(lin, kind, record);
		return nclasses;
	}

	nclasses = macho_io_fill_uc_classes(kind, uc_type, classes);
	for (size_t i = 0; i < nclasses; i++)
		macho_io_append_unique_class(lin->classes, &lin->count,
					     ARRAY_SIZE(lin->classes),
					     classes[i]);
	{
		enum macho_port_kind provider = macho_io_uc_provider_kind(kind);

		if (provider != MACHO_PORT_LOCAL)
			macho_io_append_service_lineage(lin, provider, NULL);
		if (kind == MACHO_PORT_IO_CONNECTION)
			macho_io_append_unique_class(lin->classes, &lin->count,
						     ARRAY_SIZE(lin->classes),
						     "IODisplay");
	}
	return nclasses;
}

static int macho_io_check_set_properties_sandbox(enum macho_port_kind kind,
						 u32 uc_type,
						 struct macho_io_service *record,
						 const void *data, u32 size);

static int macho_io_read_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				    s32 id, u32 size, enum macho_port_kind kind,
				    const struct macho_io_property *properties, unsigned int count,
				    const struct macho_io_property *parent_properties,
				    unsigned int parent_count)
{
	struct macho_io_property_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.ool_flags = 1U << 24, /* Null, zero-length OOL descriptor. */
	};
	u32 *blob __free(kfree) = kzalloc(512 * sizeof(u32), GFP_KERNEL_ACCOUNT);
	u32 *end;
	u64 address, capacity;
	size_t length;

	const char *svc_classes[MACHO_IO_MAX_CLASS_CHAIN];
	size_t svc_nclasses = macho_io_fill_service_classes(kind, svc_classes);

	if (!blob)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	blob[0] = IO_SERIALIZE_MAGIC;
	end = blob + 1;

	if (id == MIG_IO_PROPERTY_BINARY) {
		struct {
			u32 options;
			u64 address, capacity;
		} __packed buffer;
		struct {
			struct macho_msg_header header;
			u8 ndr[8];
			u32 body[2 * (2 + 128 / sizeof(u32)) +
				 sizeof(buffer) / sizeof(u32)];
		} request;
		const size_t prefix = offsetof(typeof(request), body);
		const u32 *cursor = request.body;
		const char *plane, *key;
		const struct macho_io_property *property = NULL;
		unsigned int i;
		size_t left = size >= prefix ? size - prefix : 0;

		if (size < prefix || size > sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, size) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		plane = macho_io_property_name(&cursor, &left);
		key = macho_io_property_name(&cursor, &left);
		if (!plane || !key || !*key || left != sizeof(buffer) ||
		    (*plane && strcmp(plane, "IOService") &&
		     (strcmp(plane, "IOPower") || !macho_io_power_available()) &&
		     (strcmp(plane, "IODeviceTree") || !macho_io_in_device_tree(kind))))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		if (macho_io_dt_only(kind) && *plane && strcmp(plane, "IODeviceTree"))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		memcpy(&buffer, cursor, sizeof(buffer));
		if (!macho_sandbox_iokit_class_prop_allowed(svc_classes, svc_nclasses,
							    key, kind == MACHO_PORT_IO_NVRAM))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_PERMITTED);
		if (buffer.options &&
		    ((strcmp(plane, "IOPower") &&
		      ((kind != MACHO_PORT_IO_MEDIA && kind != MACHO_PORT_IO_MEDIA_DEVICE &&
			kind != MACHO_PORT_IO_PARTITION_SCHEME &&
			kind != MACHO_PORT_IO_POINTER_SERVICE) ||
		       strcmp(plane, "IOService"))) ||
		     (buffer.options & ~(MACHO_IO_ITER_RECURSIVE | MACHO_IO_ITER_PARENTS))))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
		for (i = 0; i < count; i++) {
			if (!strcmp(properties[i].key, key)) {
				property = &properties[i];
				break;
			}
		}
		if (!property && parent_properties && (buffer.options & MACHO_IO_ITER_PARENTS)) {
			for (i = 0; i < parent_count; i++) {
				if (!strcmp(parent_properties[i].key, key)) {
					if (!macho_sandbox_iokit_class_prop_allowed(
							svc_classes, svc_nclasses, key, false))
						return macho_rpc_error(ipc, rpc, id,
								       MACHO_IO_NOT_PERMITTED);
					property = &parent_properties[i];
					break;
				}
			}
		}
		if (!property)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_FOUND);
		end = macho_io_serialize_property(end, property, IO_SERIALIZE_END);
		address = buffer.address;
		capacity = buffer.capacity;
	} else {
		struct macho_io_property_request request;
		u32 *header = end, *last = NULL;
		unsigned int visible = 0;

		if (size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		address = request.address;
		capacity = request.capacity;

		++end;
		for (unsigned int i = 0; i < count; i++) {
			const struct macho_io_property *property = &properties[i];

			if (!macho_sandbox_iokit_class_prop_allowed(
					svc_classes, svc_nclasses, property->key,
					kind == MACHO_PORT_IO_NVRAM))
				continue;
			end = macho_io_serialize_key(end, property->key);
			last = end;
			end = macho_io_serialize_property(end, property, 0);
			++visible;
		}
		*header = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | visible;
		if (last)
			*last |= IO_SERIALIZE_END;
	}

	length = (end - blob) * sizeof(*blob);
	if (capacity < length)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_SPACE);
	if (copy_to_user(u64_to_user_ptr(address), blob, length))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_VM_ERROR);

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	reply.length[0] = length;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_publish_resources(struct macho_io_service *service,
				      const void *data, u32 size)
{
	static const u32 empty[] = { IO_SERIALIZE_MAGIC, IO_SERIALIZE_DICTIONARY | IO_SERIALIZE_END };
	struct macho_io_property_snapshot *old, *published, *visible, *base;
	void *binary __free(kvfree) = NULL;
	int error;

	if (!service || macho_io_service_description(service)->backend_kind != MACHO_PORT_IO_RESOURCES)
		return -ENODEV;
	if (*(const u8 *)data != IO_SERIALIZE_MAGIC) {
		error = macho_io_xml_scalar_properties(data, size, &binary, &size);
		if (error)
			return error;
		data = binary;
	}

	/* Keep only published keys across rediscovery. Driver defaults can change. */
	macho_io_provider_lock(macho_io_platform_provider);
	old = macho_io_published_resources;
	published = macho_io_properties_merge(old ? old->data : empty,
					       old ? old->size : sizeof(empty), data, size);
	if (IS_ERR(published)) {
		error = PTR_ERR(published);
		goto unlock;
	}
	base = macho_io_service_properties(service);
	visible = macho_io_properties_merge(base->data, base->size, data, size);
	macho_io_properties_put(base);
	if (IS_ERR(visible)) {
		error = PTR_ERR(visible);
	} else {
		error = macho_io_service_register_properties(service, visible);
		macho_io_properties_put(visible);
	}
	if (!error)
		swap(macho_io_published_resources, published);
	macho_io_properties_put(published);
unlock:
	macho_io_provider_unlock(macho_io_platform_provider);
	return error;
}

static u32 macho_io_display_set_parameters(u64 cookie, const void *data, u32 size)
{
	u32 level, maximum;
	u64 value;
	bool is_bool;
	int ret;

	if (macho_io_property_object_get_u64(data, size, "brightness", &value, &is_bool)) {
		if (is_bool || value > INT_MAX)
			return MACHO_IO_BAD_ARGUMENT;
		ret = macho_fb_set_brightness(cookie, value);
	} else if (macho_io_property_object_get_u64(data, size, "commit", &value, &is_bool)) {
		/* Writes take effect synchronously. A commit still requires a live provider. */
		ret = macho_fb_get_brightness(cookie, &level, &maximum);
	} else {
		return MACHO_IO_UNSUPPORTED;
	}
	if (ret == -ENODEV || ret == -ENXIO)
		return MACHO_IO_UNSUPPORTED;
	if (ret == -EINVAL)
		return MACHO_IO_BAD_ARGUMENT;
	return ret ? MACHO_IO_ERROR : KERN_SUCCESS;
}

int macho_io_set_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			    const struct macho_msg_header *header, enum macho_port_kind kind)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor properties;
		u8 ndr[8];
		u32 properties_count;
	} request;
	struct {
		struct macho_mig_result result;
		u32 status;
	} reply = {
		.result.header = macho_reply_header(rpc, header->id, sizeof(reply)),
		.status = MACHO_IO_UNSUPPORTED,
	};
	void *snapshot = NULL;
	bool dict = false, empty_dict = false;
	bool aux_uc_handled = false;
	int error;

	static_assert(sizeof(request) == 56);
	static_assert(sizeof(reply) == 40);
	if (header->size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!(request.header.bits & MACH_MSGH_BITS_COMPLEX) || request.count != 1 ||
	    request.properties.type != MACH_MSG_OOL_DESCRIPTOR || request.properties.pad ||
	    request.properties.deallocate > 1 ||
	    request.properties.copy > MACH_MSG_VIRTUAL_COPY ||
	    request.properties.size != request.properties_count)
		return MACH_SEND_INVALID_DATA;
	if (request.properties_count > MACHO_IO_STRUCT_INBAND_MAX * 1024)
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_MESSAGE_TOO_LARGE);
	if (request.properties.deallocate && request.properties_count) {
		int result;

		snapshot = kvmalloc(request.properties_count, GFP_KERNEL_ACCOUNT);
		if (!snapshot)
			return MACH_SEND_NO_BUFFER;
		result = macho_take_ool_bytes(snapshot, &request.properties);
		if (result) {
			kvfree(snapshot);
			return result;
		}
	} else {
		snapshot = vmemdup_user(u64_to_user_ptr(request.properties.address),
					request.properties_count);
		if (IS_ERR(snapshot))
			return PTR_ERR(snapshot) == -ENOMEM ? MACH_SEND_NO_BUFFER :
							      MACH_SEND_INVALID_MEMORY;
	}
	error = macho_io_validate_property_object(snapshot, request.properties_count, &dict,
						  &empty_dict);
	if (error) {
		kvfree(snapshot);
		reply.status = error == -ENOMEM ? MACHO_IO_NO_MEMORY :
			       error == -EOPNOTSUPP ? MACHO_IO_UNSUPPORTED : MACHO_IO_BAD_ARGUMENT;
	} else if (dict && !empty_dict) {
		struct macho_io_service *record __free(macho_io_service_put) = NULL;
		struct macho_endpoint *ep __free(macho_endpoint_put) = NULL;
		u32 uc_type = 0;
		u64 display_cookie = 0;
		int sberr;

		scoped_guard(mutex, &ipc->lock) {
			struct macho_ipc_port *port = rpc->destination;

			if (port) {
				if (port->kind == MACHO_PORT_IO_SERVICE)
					record = macho_io_service_get(port->io_service);
				else if (port->kind == MACHO_PORT_IO_FB_DISPLAY)
					display_cookie = port->fb_cookie;
				else if ((kind == MACHO_PORT_IO_AMFI_CLIENT ||
					  kind == MACHO_PORT_IO_AKS_CLIENT ||
					  kind == MACHO_PORT_IO_ACM_CLIENT ||
					  kind == MACHO_PORT_IO_DISKIMAGE_CLIENT ||
					  kind == MACHO_PORT_IO_APFS_CLIENT ||
					  macho_io_is_aux_uc_endpoint(port->endpoint)) &&
					 port->endpoint)
					ep = macho_endpoint_get(port->endpoint);
				else if (kind == MACHO_PORT_IO_CONNECTION && port->fb_shared)
					uc_type = 1U;
				else if (kind == MACHO_PORT_IO_REIMS_CLIENT && port->reims_client)
					uc_type = macho_reims_client_type(port->reims_client);
			}
		}
		if (ep) {
			if (kind == MACHO_PORT_IO_AMFI_CLIENT) {
				record = macho_amfi_iokit_uc_entry(ep->kobject);
			} else if (kind == MACHO_PORT_IO_AKS_CLIENT) {
				record = macho_aks_iokit_uc_entry(ep->kobject);
			} else if (kind == MACHO_PORT_IO_ACM_CLIENT) {
				record = macho_acm_iokit_uc_entry(ep->kobject);
			} else if (macho_io_is_aux_uc_endpoint(ep)) {
				record = macho_io_aux_uc_entry(ep->kobject);
				uc_type = macho_io_aux_uc_connect_type(ep->kobject);
			} else if (kind == MACHO_PORT_IO_APFS_CLIENT) {
				record = macho_apfs_client_uc_service(ep);
			} else {
				record = macho_diskimage_client_uc_service(ep);
			}
		}
		sberr = macho_io_check_set_properties_sandbox(
			record && (kind == MACHO_PORT_IO_AMFI_CLIENT ||
				   kind == MACHO_PORT_IO_AKS_CLIENT ||
				   kind == MACHO_PORT_IO_ACM_CLIENT ||
				   kind == MACHO_PORT_IO_DISKIMAGE_CLIENT ||
				   kind == MACHO_PORT_IO_APFS_CLIENT ||
				   (ep && macho_io_is_aux_uc_endpoint(ep))) ?
			MACHO_PORT_IO_SERVICE : kind,
			uc_type, record, snapshot, request.properties_count);
		if (!sberr && kind == MACHO_PORT_IO_FB_DISPLAY) {
			if (record)
				display_cookie = macho_io_service_description(record)->backend_cookie;
			reply.status = macho_io_display_set_parameters(display_cookie, snapshot,
								      request.properties_count);
			kvfree(snapshot);
			goto send_set_reply;
		}
		if (!sberr && kind == MACHO_PORT_IO_RESOURCES) {
			if (!uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
				reply.status = MACHO_IO_NOT_PRIVILEGED;
			} else {
				error = macho_io_publish_resources(record, snapshot,
								   request.properties_count);
				reply.status = error == -E2BIG ? MACHO_IO_NO_SPACE :
					error ? macho_io_registry_error(error) : KERN_SUCCESS;
			}
			kvfree(snapshot);
			goto send_set_reply;
		}
		if (!sberr) {
			if (ep && macho_io_is_aux_uc_endpoint(ep)) {
				aux_uc_handled = macho_io_aux_uc_apply_properties(
					ep->kobject, snapshot, request.properties_count);
			} else if (record &&
				   macho_io_service_description(record)->backend_kind ==
				   MACHO_IO_BACKEND_ALS) {
				aux_uc_handled = true;
			}
		}
		kvfree(snapshot);
		if (sberr) {
			reply.status = sberr == -ENOMEM ? MACHO_IO_NO_MEMORY :
				       sberr == -EPERM ? MACHO_IO_NOT_PERMITTED :
				       MACHO_IO_BAD_ARGUMENT;
			goto send_set_reply;
		}
	} else {
		if (dict && empty_dict) {
			scoped_guard(mutex, &ipc->lock) {
				struct macho_ipc_port *port = rpc->destination;

				if (port && port->endpoint &&
				    macho_io_is_aux_uc_endpoint(port->endpoint))
					aux_uc_handled = true;
			}
		}
		kvfree(snapshot);
	}
	if (!error) {
		if (kind == MACHO_PORT_IO_RESOURCES) {
			if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
				reply.status = MACHO_IO_NOT_PRIVILEGED;
			else if (!dict)
				reply.status = MACHO_IO_BAD_ARGUMENT;
			else
				reply.status = KERN_SUCCESS; /* Empty dictionary. */
		} else if (aux_uc_handled) {
			reply.status = dict ? KERN_SUCCESS : MACHO_IO_BAD_ARGUMENT;
		} else if (kind == MACHO_PORT_IO_NETWORK_STACK ||
		   kind == MACHO_PORT_IO_NETWORK_STACK_CLIENT) {
		if (!dict) {
			reply.status = MACHO_IO_BAD_ARGUMENT;
		} else {
			(void)macho_io_net_registry_refresh();
			reply.status = KERN_SUCCESS;
		}
	}
	}
send_set_reply:
	/* MIG returns the provider or policy status in the separate out parameter. */
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static bool macho_io_hid_match_usage(struct macho_io_match_value query,
				     struct macho_io_match_value usages)
{
	struct macho_io_match_value candidate = {};
	u64 page, usage = 0, actual;
	bool check_usage;

	if (!macho_io_match_array(usages))
		return false;
	/* DeviceUsage without a numeric DeviceUsagePage is ignored. */
	if (!macho_io_match_number(macho_io_match_find(query, "DeviceUsagePage"), &page))
		return true;
	check_usage = macho_io_match_number(macho_io_match_find(query, "DeviceUsage"), &usage);
	while (macho_io_match_next(usages, &candidate)) {
		if (!macho_io_match_number(macho_io_match_find(candidate, "DeviceUsagePage"),
					   &actual) || actual != page)
			continue;
		if (!check_usage ||
		    (macho_io_match_number(macho_io_match_find(candidate, "DeviceUsage"), &actual) &&
		     actual == usage))
			return true;
	}
	return false;
}

static bool macho_io_hid_match_usage_pairs(struct macho_io_match_value predicate,
					   struct macho_io_match_value usages)
{
	struct macho_io_match_value pairs = macho_io_match_find(predicate, "DeviceUsagePairs");
	struct macho_io_match_value pair = {};
	bool found = false;

	while (macho_io_match_next(pairs, &pair)) {
		if (!macho_io_match_dict(pair))
			continue;
		if (macho_io_hid_match_usage(pair, usages))
			return true;
		found = true;
	}
	return !found;
}

static bool macho_io_hid_match_product(const struct macho_io_match_table *table)
{
	struct macho_io_match_value product = macho_io_match_find(table->properties, "ProductID");
	struct macho_io_match_value wanted = macho_io_match_find(table->predicate, "ProductID");
	struct macho_io_match_value array = macho_io_match_find(table->predicate, "ProductIDArray");
	struct macho_io_match_value item = {};
	u64 actual = 0, value, mask;
	bool has_product = macho_io_match_number(product, &actual);
	bool masked = macho_io_match_number(macho_io_match_find(table->predicate, "ProductIDMask"),
					    &mask);

	/* Exact, array, and masked ProductID alternatives contribute to one match. */
	if (macho_io_match_equal(wanted, product))
		return true;
	if (masked && has_product && macho_io_match_number(wanted, &value) &&
	    !((u32)(actual ^ value) & (u32)mask))
		return true;
	while (has_product && macho_io_match_next(array, &item)) {
		if (macho_io_match_number(item, &value) &&
		    (actual == value || (masked && !((u32)(actual ^ value) & (u32)mask))))
			return true;
	}
	return !wanted.offset && !macho_io_match_array(array);
}

static bool macho_io_hid_match_property_table(const struct macho_io_match_table *table)
{
	static const char * const exact_keys[] = {
		"PrimaryUsagePage", "PrimaryUsage", "Transport", "LocationID", "VendorID",
		"VersionNumber", "Manufacturer", "SerialNumber", "PhysicalDeviceUniqueID",
		"BootProtocol",
	};
	static const char * const presence_keys[] = {
		"HIDDefaultBehavior", "HIDCompatibilityInterface",
	};
	struct macho_io_match_value usages = macho_io_match_find(table->properties, "DeviceUsagePairs");

	for (u32 i = 0; i < ARRAY_SIZE(exact_keys); i++)
		if (!macho_io_match_property(table, exact_keys[i]))
			return false;
	for (u32 i = 0; i < ARRAY_SIZE(presence_keys); i++)
		if (macho_io_match_find(table->predicate, presence_keys[i]).offset &&
		    !macho_io_match_find(table->properties, presence_keys[i]).offset)
			return false;
	return macho_io_hid_match_product(table) &&
		macho_io_hid_match_usage(table->predicate, usages) &&
		macho_io_hid_match_usage_pairs(table->predicate, usages);
}

static const char *macho_io_hid_class(const struct macho_hid_pointer_info *info)
{
	return info->usage == MACHO_IO_HID_USAGE_KEYBOARD ? "LinuxKeyboard" : macho_pointer_class;
}

struct macho_io_property_set {
	struct macho_io_property items[36];
	struct macho_io_property parent_items[2];
	char accelerator_path[sizeof_field(struct macho_io_display_binding, accelerator_path)];
	u8 edid[256];
	unsigned int count, parent_count;
};

static void macho_io_fill_property_set(struct macho_io_property_set *set,
				       enum macho_port_kind kind,
				       const struct macho_fb_snapshot *fb,
				       const struct macho_hid_pointer_info *pointer,
				       const struct macho_io_media *media)
{
	memset(set, 0, sizeof(*set));

	/* The firmware topology carries no unverified platform claims. */
	if (macho_io_dt_only(kind))
		return;

	if (kind == MACHO_PORT_IO_ROOT) {
		const struct macho_io_property root_properties[] = {
			{ .key = "OSKernelCPUType", .number = MACH_CPU_TYPE_X86_64 },
			{ .key = "OSKernelCPUSubtype", .number = MACH_CPU_SUBTYPE_X86_64_ALL },
			{ .key = "IOKitBuildVersion", .text = init_uts_ns.name.version },
		};

		memcpy(set->items, root_properties, sizeof(root_properties));
		set->count = ARRAY_SIZE(root_properties);
		return;
	}

	if (kind == MACHO_PORT_IO_NVRAM) {
		/* Only variables, not IOClass metadata; at most 96 serialized bytes. */
		if (macho_nvram_prev_lang_kbd[0]) {
			set->items[0] = (struct macho_io_property) {
				.key = "prev-lang:kbd",
				.text = macho_nvram_prev_lang_kbd,
				.type = IO_SERIALIZE_DATA,
				.length = strlen(macho_nvram_prev_lang_kbd),
			};
			set->count = 1;
		}
		return;
	}

	if (media) {
		const struct macho_io_property device_properties[] = {
			{ .key = "IOClass", .text = macho_media_device_class },
			{ .key = "Device Characteristics", .text = media->disk_name,
			  .type = MACHO_IO_PROPERTY_DEVICE_CHARACTERISTICS },
			{ .key = "Protocol Characteristics",
			  .text = media->disk_name,
			  .number = media->removable,
			  .type = MACHO_IO_PROPERTY_PROTOCOL_CHARACTERISTICS },
		};
		const struct macho_io_property scheme_properties[] = {
			{ .key = "IOClass", .text = macho_partition_scheme_class },
			{ .key = "Content Mask", .text = "GUID_partition_scheme" },
			{ .key = "IOMatchCategory", .text = "IOStorage" },
		};
		const struct macho_io_property media_properties[] = {
			{ .key = "IOClass",
			  .text = media->is_apfs_volume ? "AppleAPFSVolume" : macho_media_class },
			{ .key = "BSD Name", .text = media->bsd_name },
			{ .key = "BSD Major", .number = media->major },
			{ .key = "BSD Minor", .number = media->minor },
			{ .key = "BSD Unit", .number = media->bsd_unit },
			{ .key = "Preferred Block Size", .number = media->block_size },
			{ .key = "Size", .number = media->bytes, .type = IO_SERIALIZE_NUMBER },
			{ .key = "Content", .text = media->content },
			{ .key = "Content Hint",
			  .text = (media->whole && !media->is_apfs_volume) ? "" : media->content },
			{ .key = "Ejectable", .type = IO_SERIALIZE_BOOLEAN },
			{ .key = "Removable", .type = IO_SERIALIZE_BOOLEAN, .number = media->removable },
			{ .key = "Leaf", .type = IO_SERIALIZE_BOOLEAN, .number = media->leaf },
			{ .key = "Whole", .type = IO_SERIALIZE_BOOLEAN,
			  .number = !media->is_apfs_volume && media->whole },
			{ .key = "Writable", .type = IO_SERIALIZE_BOOLEAN, .number = media->writable },
			{ .key = "Open", .type = IO_SERIALIZE_BOOLEAN, .number = media->open },
			{ .key = "IOMediaIcon", .type = MACHO_IO_PROPERTY_MEDIA_ICON },
			{ .key = "Base", .number = media->base, .type = IO_SERIALIZE_NUMBER },
			{ .key = "Partition ID", .number = media->partno },
			{ .key = "GPT Attributes", .number = media->gpt_attrs, .type = IO_SERIALIZE_NUMBER },
			{ .key = "UUID", .text = media->uuid },
		};

		if (kind == MACHO_PORT_IO_MEDIA_DEVICE) {
			memcpy(set->items, device_properties, sizeof(device_properties));
			set->count = ARRAY_SIZE(device_properties);
			return;
		}
		memcpy(set->parent_items, &device_properties[1], sizeof(set->parent_items));
		set->parent_count = ARRAY_SIZE(set->parent_items);
		if (kind == MACHO_PORT_IO_PARTITION_SCHEME) {
			memcpy(set->items, scheme_properties, sizeof(scheme_properties));
			set->count = ARRAY_SIZE(scheme_properties);
			return;
		}
		memcpy(set->items, media_properties, sizeof(media_properties));
		set->count = media->whole ? 16 : (media->uuid[0] ? 20 : 19);
		if (media->whole && media->uuid[0])
			set->items[set->count++] = (struct macho_io_property) {
				.key = "UUID", .text = media->uuid,
			};
		if (media->apfs_role) {
			const char *role_str = macho_io_apfs_role_name(media->apfs_role);

			if (media->vol_group_uuid[0])
				set->items[set->count++] = (struct macho_io_property) {
					.key = "VolGroupUUID", .text = media->vol_group_uuid,
				};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "Role", .text = role_str,
				.type = MACHO_IO_PROPERTY_APFS_ROLE,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "RoleValue", .number = media->apfs_role,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "Encrypted", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "FileVault", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "Locked", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "CaseSensitive", .type = IO_SERIALIZE_BOOLEAN, .number = 1,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "Status", .text = "Online",
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "FullName",
				.text = media->name[0] ? media->name :
					(role_str ?: media->bsd_name),
			};
		}
		return;
	}

	if (pointer) {
		const char *transport = macho_io_pointer_transport(pointer->bustype);
		const struct macho_io_property pointer_properties[] = {
			{ .key = "IOClass", .text = macho_io_hid_class(pointer) },
			{ .key = "IOUserClientClass", .text = "IOHIDEventServiceUserClient" },
			{ .key = "HIDServiceSupport", .number = 1, .type = IO_SERIALIZE_BOOLEAN },
			{ .key = "PrimaryUsagePage", .number = pointer->usage_page ?: MACHO_IO_HID_USAGE_GENERIC_DESKTOP },
			{ .key = "PrimaryUsage", .number = pointer->usage ?: MACHO_IO_HID_USAGE_MOUSE },
			{ .key = "DeviceUsagePairs", .type = IO_SERIALIZE_ARRAY,
			  .number = pointer->usage ?: MACHO_IO_HID_USAGE_MOUSE },
			{ .key = "IOCFPlugInTypes", .type = IO_SERIALIZE_DICTIONARY },
			{ .key = "Product", .text = pointer->name },
			{ .key = "VendorID", .number = pointer->vendor },
			{ .key = "ProductID", .number = pointer->product },
			{ .key = "VersionNumber", .number = pointer->version },
			{ .key = "LinuxBusType", .number = pointer->bustype },
			{ .key = "HIDPointerButtonCount", .number = pointer->buttons },
			{ .key = "Transport", .text = transport },
		};

		memcpy(set->items, pointer_properties, sizeof(pointer_properties));
		set->count = ARRAY_SIZE(pointer_properties) - !transport;
		if (pointer->built_in)
			set->items[set->count++] = (struct macho_io_property){
				.key = "Built-In",
				.number = 1,
				.type = IO_SERIALIZE_BOOLEAN,
			};
		return;
	}

	if (kind == MACHO_PORT_IO_LIFS_SERVICE) {
		const struct macho_io_property lifs_properties[] = {
			{ .key = "IOClass", .text = macho_lifs_class },
			{ .key = "IOMatchCategory", .text = macho_lifs_class },
			{ .key = "IOProviderClass", .text = macho_io_resources_class },
			{ .key = "IOResourceMatch", .text = "IOBSD" },
			{ .key = "IOUserClientClass", .text = "AppleLIFSUserClient" },
			{ .key = "CFBundleIdentifier", .text = macho_lifs_bundle },
			{ .key = "CFBundleIdentifierKernel", .text = macho_lifs_bundle },
			{ .key = "IOPersonalityPublisher", .text = macho_lifs_bundle },
			{ .key = "IOMatchedAtBoot", .number = 1, .type = IO_SERIALIZE_BOOLEAN },
			{ .key = "IOProbeScore" },
		};

		memcpy(set->items, lifs_properties, sizeof(lifs_properties));
		set->count = ARRAY_SIZE(lifs_properties);
		return;
	}

	if (kind == MACHO_PORT_IO_DISPLAY_WRANGLER) {
		memcpy(set->items, macho_io_wrangler_props, sizeof(macho_io_wrangler_props));
		set->count = ARRAY_SIZE(macho_io_wrangler_props);
		return;
	}

	set->items[0] = (struct macho_io_property) {
		.key = "IOClass",
		.text = macho_io_registry_class(kind),
	};
	set->count = 1;

	if (kind == MACHO_PORT_IO_PLATFORM) {
		const char *uuid = macho_host_uuid_string();

		if (uuid)
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOPlatformUUID", .text = uuid,
			};
	} else if (kind == MACHO_PORT_IO_FB && fb) {
		struct macho_io_display_binding binding;

		set->items[1] = (struct macho_io_property) { .key = "LinuxFBIndex", .number = fb->index };
		set->items[2] = (struct macho_io_property) { .key = "LinuxFBWidth", .number = fb->width };
		set->items[3] = (struct macho_io_property) { .key = "LinuxFBHeight", .number = fb->height };
		set->items[4] = (struct macho_io_property) { .key = "LinuxFBBitsPerPixel", .number = fb->bits_per_pixel };
		set->items[5] = (struct macho_io_property) { .key = "LinuxFBRowBytes", .number = fb->row_bytes };
		set->count = 6;
		if (macho_io_display_binding(fb, &binding)) {
			strscpy(set->accelerator_path, binding.accelerator_path,
				sizeof(set->accelerator_path));
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOAccelTypes", .text = set->accelerator_path,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOAccelIndex", .number = binding.index,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOFBDependentID",
				.number = binding.primary_framebuffer_id ?: binding.framebuffer_id,
				.type = IO_SERIALIZE_NUMBER,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOFBDependentIndex", .number = binding.index,
			};
			/*
			 * ReimsGraphics.cpp: CoreDisplay reads the display's GPU
			 * vendor from IOObjectCopyClass before enabling IOPresentment.
			 */
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IOClassNameOverride", .text = macho_reims_fb_class,
			};
		}
	} else if (kind == MACHO_PORT_IO_FB_DISPLAY && fb) {
		size_t edid_len = macho_fb_get_edid(fb->cookie, set->edid, sizeof(set->edid));
		u32 brightness, maximum;

		if (fb->internal_panel &&
		    !macho_fb_get_brightness(fb->cookie, &brightness, &maximum))
			set->items[set->count++] = (struct macho_io_property) {
				.key = "IODisplayParameters", .type = MACHO_IO_PROPERTY_DISPLAY_PARAMETERS,
				.number = brightness, .length = maximum,
			};
		if (edid_len >= 128) {
			u32 vendor_id = ((u32)set->edid[8] << 8) | set->edid[9];
			u32 product_id = ((u32)set->edid[11] << 8) | set->edid[10];

			set->items[set->count++] = (struct macho_io_property) {
				.key = "IODisplayEDID",
				.text = (const char *)set->edid,
				.type = IO_SERIALIZE_DATA,
				.length = edid_len,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "DisplayVendorID", .number = vendor_id,
			};
			set->items[set->count++] = (struct macho_io_property) {
				.key = "DisplayProductID", .number = product_id,
			};
		}
	} else if (kind == MACHO_PORT_IO_HID_SYSTEM) {
		set->items[1] = (struct macho_io_property) {
			.key = "HIDParameters",
			.type = MACHO_IO_PROPERTY_HID_PARAMETERS,
		};
		set->items[2] = (struct macho_io_property) {
			.key = "HIDIdleTime",
			.number = macho_hid_idle_ns(),
			.type = IO_SERIALIZE_NUMBER,
		};
		set->count = 3;
	} else if (kind == MACHO_PORT_IO_NETWORK_STACK) {
		set->items[1] = (struct macho_io_property) {
			.key = "IOProviderClass", .text = macho_io_resources_class,
		};
		set->items[2] = (struct macho_io_property) {
			.key = "IOMatchCategory", .text = "IONetworkStack",
		};
		set->items[3] = (struct macho_io_property) {
			.key = "IOUserClientClass", .text = "IONetworkStackUserClient",
		};
		set->count = 4;

	} else if (kind == MACHO_PORT_IO_RESOURCES) {
		bool have_kbd_bl = macho_kbd_backlight_available(NULL);

		if (have_kbd_bl || macho_als_available())
			set->items[set->count++] = (struct macho_io_property) {
				.key = "als-lgp-version",
				.number = 6,
			};
		if (have_kbd_bl)
			set->items[set->count++] = (struct macho_io_property) {
				.key = "KeyboardBacklight",
				.type = IO_SERIALIZE_BOOLEAN,
				.number = 1,
			};
	} else if (kind == MACHO_PORT_IO_PM_DOMAIN) {
		set->items[1] = (struct macho_io_property) {
			.key = "AppleClamshellState",
			.type = IO_SERIALIZE_BOOLEAN,
			.number = macho_io_lid_closed(),
		};
		set->items[2] = (struct macho_io_property) {
			.key = "AppleClamshellCausesSleep",
			.type = IO_SERIALIZE_BOOLEAN,
			.number = 0,
		};
		set->count = 3;
	} else if (macho_io_graphics_resource(kind)) {
		set->items[1] = (struct macho_io_property) {
			.key = "IOProviderClass",
			.text = macho_io_resources_class,
		};
		if (kind == MACHO_PORT_IO_SURFACE_ROOT)
			set->items[2] = (struct macho_io_property) {
				.key = "IOMatchCategory", .text = macho_surface_class,
			};
		else
			set->items[2] = (struct macho_io_property) {
				.key = "IOUserClientClass", .text = "AppleGPUWranglerClient",
			};
		set->count = 3;
	}
}

static int macho_io_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       s32 id, u32 size, enum macho_port_kind kind,
			       const struct macho_fb_snapshot *fb,
			       const struct macho_hid_pointer_info *pointer)
{
	struct macho_io_property_set *set __free(kfree) =
		kzalloc_obj(*set, GFP_KERNEL_ACCOUNT);

	if (!set)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	macho_io_fill_property_set(set, kind, fb, pointer, NULL);
	return macho_io_read_properties(ipc, rpc, id, size, kind,
					set->items, set->count, NULL, 0);
}

static int macho_io_media_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				     s32 id, u32 size, enum macho_port_kind kind,
				     const struct macho_io_media *media)
{
	struct macho_io_property_set *set __free(kfree) =
		kzalloc_obj(*set, GFP_KERNEL_ACCOUNT);

	if (!set)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	/* IOMedia parent searches can see its IOBlockStorageDevice characteristics. */
	macho_io_fill_property_set(set, kind, NULL, NULL, media);
	return macho_io_read_properties(ipc, rpc, id, size, kind,
					set->items, set->count,
					set->parent_count ? set->parent_items : NULL,
					set->parent_count);
}

#define MACHO_IO_STATE_REGISTERED	0x2
#define MACHO_IO_STATE_MATCHED		0x4

static const char *macho_io_registry_class(enum macho_port_kind kind)
{
	switch (kind) {
	case MACHO_PORT_IO_ROOT:
	case MACHO_PORT_IO_DT_EFI:
	case MACHO_PORT_IO_DT_EFI_PLATFORM:
		return "IORegistryEntry";
	case MACHO_PORT_IO_PLATFORM:
		return "IOPlatformExpertDevice";
	case MACHO_PORT_IO_FB:
		return macho_fb_class;
	case MACHO_PORT_IO_FB_DISPLAY:
		return "IODisplay";
	case MACHO_PORT_IO_PM_PARENT:
		return "IORootParent";
	case MACHO_PORT_IO_PM_CONNECTION:
		return "IOPowerConnection";
	case MACHO_PORT_IO_PM_DOMAIN:
		return macho_pm_class;
	case MACHO_PORT_IO_HID_SYSTEM:
		return macho_hid_class;
	case MACHO_PORT_IO_POINTER_SERVICE:
		return macho_pointer_class;
	case MACHO_PORT_IO_MEDIA:
		return macho_media_class;
	case MACHO_PORT_IO_PARTITION_SCHEME:
		return macho_partition_scheme_class;
	case MACHO_PORT_IO_LIFS_SERVICE:
		return macho_lifs_class;
	case MACHO_PORT_IO_NETWORK_STACK:
		return "IONetworkStack";
	case MACHO_PORT_IO_NVRAM:
		return "IODTNVRAM";
	case MACHO_PORT_IO_MEDIA_DEVICE:
		return macho_media_device_class;
	case MACHO_PORT_IO_RESOURCES:
		return macho_io_resources_class;
	case MACHO_PORT_IO_GRAPHICS_CONTROL:
		return "AppleGraphicsDeviceControl";
	case MACHO_PORT_IO_GPU_WRANGLER:
		return macho_gpu_wrangler_class;
	case MACHO_PORT_IO_DISPLAY_WRANGLER:
		return macho_display_wrangler_class;
	case MACHO_PORT_IO_SURFACE_ROOT:
		return macho_surface_class;
	case MACHO_PORT_IO_BLUETOOTH_CONTROLLER:
		return macho_bluetooth_class;
	case MACHO_PORT_IO_AUDIO_DEVICE:
		return "IOAudioDevice";
	case MACHO_PORT_IO_AUDIO_ENGINE:
		return "IOAudioEngine";
	case MACHO_PORT_IO_AUDIO_STREAM:
		return "IOAudioStream";
	case MACHO_PORT_IO_AUDIO_CONTROL:
		return "IOAudioControl";
	default:
		return "IOService";
	}
}

static bool macho_io_entry_conforms_to(enum macho_port_kind kind,
				       const struct macho_hid_pointer_info *pointer,
				       const char *name, size_t len)
{
	const char *cls = pointer ? macho_io_hid_class(pointer) : macho_io_registry_class(kind);

	if (strlen(cls) == len && !memcmp(name, cls, len))
		return true;
	if ((len == sizeof("OSObject") - 1 && !memcmp(name, "OSObject", len)) ||
	    (len == sizeof("IORegistryEntry") - 1 && !memcmp(name, "IORegistryEntry", len)))
		return true;
	if (kind != MACHO_PORT_IO_ROOT && !macho_io_dt_only(kind) &&
	    len == sizeof("IOService") - 1 && !memcmp(name, "IOService", len))
		return true;
	if ((kind == MACHO_PORT_IO_MEDIA || kind == MACHO_PORT_IO_PARTITION_SCHEME) &&
	    len == sizeof("IOStorage") - 1 && !memcmp(name, "IOStorage", len))
		return true;
	if (kind == MACHO_PORT_IO_PARTITION_SCHEME &&
	    len == sizeof("IOPartitionScheme") - 1 && !memcmp(name, "IOPartitionScheme", len))
		return true;
	if (kind == MACHO_PORT_IO_MEDIA &&
	    len == sizeof("AppleAPFSVolume") - 1 && !memcmp(name, "AppleAPFSVolume", len))
		return false;
	if (kind == MACHO_PORT_IO_POINTER_SERVICE &&
	    len == sizeof("IOHIDEventService") - 1 && !memcmp(name, "IOHIDEventService", len))
		return true;
	if (kind == MACHO_PORT_IO_FB &&
	    ((len == sizeof("IOFramebuffer") - 1 && !memcmp(name, "IOFramebuffer", len)) ||
	     (len == sizeof("IOGraphicsDevice") - 1 && !memcmp(name, "IOGraphicsDevice", len))))
		return true;
	return false;
}

/* Keep the ID assigned at provider attachment across scanout changes.
 * A real reattachment must still retire clients of the previous service.
 */
static u64 macho_io_graphics_control_id(const struct macho_io_display_binding *binding)
{
	if (binding->cookie > GENMASK_ULL(23, 0) || binding->generation > U32_MAX)
		return 0;
	return 0x7500000000000000ULL | (binding->cookie << 32) | binding->generation;
}

static u64 macho_io_entry_id_value(enum macho_port_kind kind, u64 cookie,
				   const struct macho_fb_snapshot *fb,
				   const struct macho_hid_pointer_info *pointer,
				   const struct macho_io_media *media)
{
	if (kind >= MACHO_PORT_IO_PM_PARENT && kind <= MACHO_PORT_IO_PM_DOMAIN)
		return macho_io_pm_entry_id(kind);
	if (kind == MACHO_PORT_IO_HID_SYSTEM)
		return MACHO_IO_HID_ENTRY_ID;
	if (media) {
		if (kind == MACHO_PORT_IO_MEDIA)
			return MACHO_IO_MEDIA_ID_BASE + media->cookie;
		if (kind == MACHO_PORT_IO_PARTITION_SCHEME)
			return MACHO_IO_PARTITION_SCHEME_ID_BASE + media->disk_cookie;
		return MACHO_IO_MEDIA_DEVICE_ID_BASE + media->disk_cookie;
	}
	if (pointer)
		return MACHO_IO_POINTER_ID_BASE + pointer->cookie;
	if (kind == MACHO_PORT_IO_RESOURCES)
		return MACHO_IO_RESOURCES_ENTRY_ID;
	if (kind == MACHO_PORT_IO_LIFS_SERVICE)
		return MACHO_IO_LIFS_ENTRY_ID;
	if (kind == MACHO_PORT_IO_NETWORK_STACK)
		return MACHO_IO_NETWORK_STACK_ENTRY_ID;
	if (kind == MACHO_PORT_IO_NVRAM)
		return MACHO_IO_NVRAM_ENTRY_ID;
	if (kind == MACHO_PORT_IO_DT_EFI)
		return MACHO_IO_DT_EFI_ENTRY_ID;
	if (kind == MACHO_PORT_IO_DT_EFI_PLATFORM)
		return MACHO_IO_DT_EFI_PLATFORM_ENTRY_ID;
	if (kind == MACHO_PORT_IO_GRAPHICS_CONTROL) {
		struct macho_io_display_binding binding;

		return macho_io_display_binding(fb, &binding) ?
			macho_io_graphics_control_id(&binding) : 0;
	}
	if (kind == MACHO_PORT_IO_GPU_WRANGLER)
		return MACHO_IO_GPU_WRANGLER_ENTRY_ID;
	if (kind == MACHO_PORT_IO_DISPLAY_WRANGLER)
		return MACHO_IO_DISPLAY_WRANGLER_ENTRY_ID;
	if (kind == MACHO_PORT_IO_BLUETOOTH_CONTROLLER)
		return MACHO_IO_BLUETOOTH_ID_BASE + 2 * (cookie ?: macho_bluetooth_cookie());
	if (kind == MACHO_PORT_IO_SURFACE_ROOT)
		return MACHO_IO_SURFACE_ROOT_ENTRY_ID;
	if (kind == MACHO_PORT_IO_PLATFORM)
		return MACHO_IO_ROOT_ENTRY_ID + 1;
	if (kind == MACHO_PORT_IO_FB_DISPLAY)
		return MACHO_IO_FB_DISPLAY_ID_BASE + fb->cookie;
	/* The fbdev registration cookie changes on unplug and re-register. */
	if (kind != MACHO_PORT_IO_ROOT)
		return macho_io_fb_entry_id(fb ? fb->cookie : 0);
	return MACHO_IO_ROOT_ENTRY_ID;
}

static void macho_io_entry_name(char *buf, size_t size, enum macho_port_kind kind,
				const struct macho_fb_snapshot *fb,
				const struct macho_hid_pointer_info *pointer,
				const struct macho_io_media *media)
{
	u8 node = macho_io_dt_index(kind);

	if (node)
		strscpy(buf, macho_io_dt_nodes[node].name, size);
	else if (kind == MACHO_PORT_IO_FB)
		snprintf(buf, size, "fb%u", fb->index);
	else if (media)
		strscpy(buf, kind == MACHO_PORT_IO_MEDIA ? media->name :
			(kind == MACHO_PORT_IO_PARTITION_SCHEME ?
			 macho_partition_scheme_class : macho_media_device_name),
			size);
	else if (kind != MACHO_PORT_IO_FB_PROVIDER)
		strscpy(buf, pointer ? macho_io_hid_class(pointer) :
			macho_io_registry_class(kind), size);
	else
		strscpy(buf, "LinuxFramebuffer", size);
}

/* Provider adapters publish facts; matching and notification policy live in ioregistry. */
struct macho_io_description_item {
	struct list_head node;
	struct macho_io_service_description description;
	struct macho_io_property_snapshot *merged;
	const char *classes[MACHO_IO_MAX_CLASS_CHAIN];
	char name[128], location[32];
	u32 properties[2048];
};

static DEFINE_MUTEX(macho_io_providers_lock);

static u32 macho_io_provider_properties(u32 *buffer, const struct macho_io_property *props,
					unsigned int count)
{
	u32 *end = buffer;

	*end++ = IO_SERIALIZE_MAGIC;
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | count;
	for (unsigned int i = 0; i < count; i++) {
		end = macho_io_serialize_key(end, props[i].key);
		end = macho_io_serialize_property(end, &props[i],
						 i + 1 == count ? IO_SERIALIZE_END : 0);
	}
	return (end - buffer) * sizeof(*buffer);
}

static int macho_io_providers_init(void)
{
	static const char * const classes[] = { "IORegistryEntry", "OSObject" };
	/*
	 * XNU publishes the kernel's Mach-O CPU tuple here. Haswell grading
	 * applies to userspace image selection and does not change this tuple.
	 */
	const struct macho_io_property root_properties[] = {
		{ .key = "OSKernelCPUType", .number = MACH_CPU_TYPE_X86_64 },
		{ .key = "OSKernelCPUSubtype", .number = MACH_CPU_SUBTYPE_X86_64_ALL },
		{ .key = "IOKitBuildVersion", .text = init_uts_ns.name.version },
	};
	u32 properties[64] = {};
	struct macho_io_service_description root = {
		.entry_id = MACHO_IO_ROOT_ENTRY_ID, .backend_kind = MACHO_PORT_IO_ROOT,
		.name = "Root", .classes = classes, .class_count = ARRAY_SIZE(classes),
		.properties = properties,
	};
	struct macho_io_service *created;
	int error;

	if (likely(smp_load_acquire(&macho_io_root_record)))
		return 0;
	guard(mutex)(&macho_io_providers_lock);
	if (macho_io_root_record)
		return 0;
	macho_io_platform_provider = macho_io_provider_create();
	if (IS_ERR(macho_io_platform_provider)) {
		error = PTR_ERR(macho_io_platform_provider);
		macho_io_platform_provider = NULL;
		return error;
	}
	macho_io_media_provider = macho_io_provider_create();
	if (IS_ERR(macho_io_media_provider)) {
		error = PTR_ERR(macho_io_media_provider);
		macho_io_media_provider = NULL;
		goto fail;
	}
	macho_io_net_provider = macho_io_provider_create();
	if (IS_ERR(macho_io_net_provider)) {
		error = PTR_ERR(macho_io_net_provider);
		macho_io_net_provider = NULL;
		goto fail_media;
	}
	macho_io_audio_provider = macho_io_provider_create();
	if (IS_ERR(macho_io_audio_provider)) {
		error = PTR_ERR(macho_io_audio_provider);
		macho_io_audio_provider = NULL;
		goto fail_net;
	}
	root.properties_size = macho_io_provider_properties(properties, root_properties,
							    ARRAY_SIZE(root_properties));
	created = macho_io_registry_insert(&root);
	if (!IS_ERR(created)) {
		smp_store_release(&macho_io_root_record, created);
		return 0;
	}
	error = PTR_ERR(created);
	macho_io_provider_destroy(macho_io_audio_provider);
	macho_io_audio_provider = NULL;
fail_net:
	macho_io_provider_destroy(macho_io_net_provider);
	macho_io_net_provider = NULL;
fail_media:
	macho_io_provider_destroy(macho_io_media_provider);
	macho_io_media_provider = NULL;
fail:
	macho_io_provider_destroy(macho_io_platform_provider);
	macho_io_platform_provider = NULL;
	return error;
}

struct macho_io_service *
macho_io_service_create(const struct macho_io_service_description *description)
{
	struct macho_io_service_description top;
	int error = macho_io_providers_init();

	if (error)
		return ERR_PTR(error);
	if (description->parent_id)
		return macho_io_registry_insert(description);

	/* An IOService without a bus parent still needs a path in the plane.
	 * Only the root itself is inserted without a parent.
	 */
	top = *description;
	top.parent_id = MACHO_IO_ROOT_ENTRY_ID;
	return macho_io_registry_insert(&top);
}

struct macho_io_service *
macho_io_service_create_with_strings(const struct macho_io_service_description *description,
				     const struct macho_io_string_property *props, u32 count)
{
	struct macho_io_service_description desc = *description;
	size_t size = 2 * sizeof(u32);
	u32 *data __free(kfree) = NULL;
	u32 *end;

	for (u32 i = 0; i < count; i++)
		size += 2 * sizeof(u32) + ALIGN(strlen(props[i].key) + 1, sizeof(u32)) +
			ALIGN(strlen(props[i].value), sizeof(u32));
	data = kzalloc(size, GFP_KERNEL);
	if (!data)
		return ERR_PTR(-ENOMEM);
	end = data;
	*end++ = IO_SERIALIZE_MAGIC;
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | count;
	for (u32 i = 0; i < count; i++) {
		u32 flags = i + 1 == count ? IO_SERIALIZE_END : 0;

		end = macho_io_serialize_key(end, props[i].key);
		end = macho_io_serialize_text(end, IO_SERIALIZE_STRING | flags, props[i].value,
					     strlen(props[i].value));
	}
	desc.properties = data;
	desc.properties_size = size;
	return macho_io_service_create(&desc);
}

static const char * const macho_io_pci_keys[] = {
	"class-code", "vendor-id", "device-id",
	"subsystem-vendor-id", "subsystem-id", "revision-id",
};

struct macho_io_pci_cells {
	__le32 values[ARRAY_SIZE(macho_io_pci_keys)];
};

static struct macho_io_pci_cells macho_io_pci_cells(const struct pci_dev *dev)
{
	return (struct macho_io_pci_cells) { .values = {
		cpu_to_le32(dev->class), cpu_to_le32(dev->vendor), cpu_to_le32(dev->device),
		cpu_to_le32(dev->subsystem_vendor), cpu_to_le32(dev->subsystem_device),
		cpu_to_le32(dev->revision),
	} };
}

static unsigned int macho_io_pci_properties(struct macho_io_property *props,
					    const struct macho_io_pci_cells *cells)
{
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_io_pci_keys); i++) {
		props[i] = (struct macho_io_property) {
			.key = macho_io_pci_keys[i], .type = IO_SERIALIZE_DATA,
			.text = (const char *)&cells->values[i], .length = sizeof(cells->values[i]),
		};
	}
	return ARRAY_SIZE(macho_io_pci_keys);
}

struct macho_io_service *macho_io_pci_service_create(u64 entry_id, const struct pci_dev *dev,
						     const char *model)
{
	static const char * const classes[] = {
		"IOPCIDevice", "IOService", "IORegistryEntry", "OSObject",
	};
	struct macho_io_pci_cells cells = macho_io_pci_cells(dev);
	struct macho_io_property props[ARRAY_SIZE(macho_io_pci_keys) + 1];
	unsigned int count;
	char name[32];
	/* Six PCI cells, plus the model key, data tag and NUL-terminated bytes. */
	u32 blob[48 + 4 + DIV_ROUND_UP(NAME_MAX + 1, sizeof(u32))] = {};
	struct macho_io_service_description desc = {
		.entry_id = entry_id,
		.parent_id = MACHO_IO_ROOT_ENTRY_ID,
		.backend_kind = MACHO_PORT_IO_SERVICE,
		.backend_cookie = entry_id,
		.name = name,
		.location = pci_name(dev),
		.classes = classes,
		.class_count = ARRAY_SIZE(classes),
		.properties = blob,
	};

	snprintf(name, sizeof(name), "pci%x,%x", dev->vendor, dev->device);
	count = macho_io_pci_properties(props, &cells);
	if (model && *model) {
		size_t len = strnlen(model, NAME_MAX + 1);

		if (len > NAME_MAX)
			return ERR_PTR(-ENAMETOOLONG);
		props[count++] = (struct macho_io_property) {
			.key = "model", .type = IO_SERIALIZE_DATA,
			.text = model, .length = len + 1,
		};
	}
	desc.properties_size = macho_io_provider_properties(blob, props, count);
	return macho_io_service_create(&desc);
}

static bool macho_io_resources_match_property_table(const struct macho_io_match_table *table)
{
	struct macho_io_match_value wanted, keys, item = {};

	wanted = macho_io_match_find(table->predicate, "IOResourceMatch");
	if (wanted.offset)
		return macho_io_match_has_keys(table->properties, wanted);
	wanted = macho_io_match_find(table->predicate, "IOResourceMatched");
	if (!wanted.offset)
		return true;
	keys = macho_io_match_find(table->properties, "IOResourceMatched");
	while (macho_io_match_next(keys, &item))
		if (macho_io_match_equal(item, wanted))
			return true;
	return false;
}

static int macho_io_description_add(struct list_head *items, enum macho_port_kind kind,
				    u64 cookie, u64 parent,
				    const struct macho_fb_snapshot *fb,
				    const struct macho_hid_pointer_info *pointer,
				    const struct macho_io_media *media)
{
	static const char * const ancestors[] = {
		"IOFramebuffer", "IOGraphicsDevice",
		"IOHIDEventService", "IOMedia", "IOPartitionScheme", "IOStorage",
		"IOService", "IORegistryEntry", "OSObject",
	};
	struct macho_io_property_set props;
	struct macho_io_description_item *item;
	struct macho_io_service_description *desc;

	item = kzalloc_obj(*item, GFP_KERNEL);
	if (!item)
		return -ENOMEM;
	desc = &item->description;
	desc->backend_kind = kind;
	desc->backend_cookie = cookie;
	desc->entry_id = macho_io_entry_id_value(kind, cookie, fb, pointer, media);
	desc->parent_id = parent;
	macho_io_entry_name(item->name, sizeof(item->name), kind, fb, pointer, media);
	desc->name = item->name;
	if (media && kind == MACHO_PORT_IO_MEDIA && media->is_apfs_volume)
		strscpy(item->location,
			media->apfs_role == 0x0001 ? "1" :
			(media->apfs_role == 0x0040 ? "2" : "3"),
			sizeof(item->location));
	else if (media && kind == MACHO_PORT_IO_MEDIA && !media->whole)
		snprintf(item->location, sizeof(item->location), "%u", media->partno);
	else if (kind == MACHO_PORT_IO_PARTITION_SCHEME)
		strscpy(item->location, "0");
	else if (media || pointer)
		snprintf(item->location, sizeof(item->location), "%llx", media ? media->disk_cookie : cookie);
	if (item->location[0])
		desc->location = item->location;
	item->classes[desc->class_count++] = pointer ? macho_io_hid_class(pointer) :
		(media && kind == MACHO_PORT_IO_MEDIA && media->is_apfs_volume ?
		 "AppleAPFSVolume" : macho_io_registry_class(kind));
	for (unsigned int i = 0; i < ARRAY_SIZE(ancestors); i++) {
		if (strcmp(item->classes[0], ancestors[i]) &&
		    macho_io_entry_conforms_to(kind, pointer, ancestors[i], strlen(ancestors[i])))
			item->classes[desc->class_count++] = ancestors[i];
	}
	desc->classes = item->classes;
	if (pointer)
		desc->match_property_table = macho_io_hid_match_property_table;
	macho_io_fill_property_set(&props, kind, fb, pointer, media);
	desc->properties = item->properties;
	desc->properties_size = macho_io_provider_properties(item->properties, props.items, props.count);
	if (kind == MACHO_PORT_IO_RESOURCES) {
		struct macho_io_property_snapshot *published = macho_io_published_resources;

		desc->match_property_table = macho_io_resources_match_property_table;
		if (published) {
			struct macho_io_property_snapshot *merged;

			merged = macho_io_properties_merge(desc->properties, desc->properties_size,
							   published->data, published->size);
			if (IS_ERR(merged)) {
				kfree(item);
				return PTR_ERR(merged);
			}
			item->merged = merged;
			desc->properties = merged->data;
			desc->properties_size = merged->size;
		}
	}
	list_add_tail(&item->node, items);
	return 0;
}

static void macho_io_descriptions_free(struct list_head *items)
{
	struct macho_io_description_item *item, *next;

	list_for_each_entry_safe(item, next, items, node) {
		list_del(&item->node);
		macho_io_properties_put(item->merged);
		kfree(item);
	}
}

static int macho_io_descriptions_commit(struct macho_io_provider *provider,
					struct list_head *items)
{
	struct macho_io_service_description *descs;
	struct macho_io_description_item *item;
	u32 count = 0, n = 0;
	int error;

	list_for_each_entry(item, items, node)
		count++;
	descs = kvmalloc_array(count ?: 1, sizeof(*descs), GFP_KERNEL);
	if (!descs)
		return -ENOMEM;
	list_for_each_entry(item, items, node)
		descs[n++] = item->description;
	error = macho_io_provider_reconcile(provider, descs, count, MACHO_IO_SERVICE_MATCHED);
	kvfree(descs);
	return error;
}

static DEFINE_MUTEX(macho_io_display_lock);
static struct macho_io_display_binding macho_io_outputs[MACHO_REIMS_MAX_HEADS];
static u64 macho_io_accelerator_id;
static struct macho_io_property_snapshot *macho_io_accelerator_base;

bool macho_io_display_binding(const struct macho_fb_snapshot *mode,
			      struct macho_io_display_binding *binding)
{
	/* The accelerator and control service belong to the connector.
	 * Only its scanout buffers expire on a change of mode.
	 */
	guard(mutex)(&macho_io_display_lock);
	if (mode->index >= MACHO_REIMS_MAX_HEADS ||
	    !macho_io_outputs[mode->index].accelerator_id ||
	    macho_io_outputs[mode->index].cookie != mode->cookie)
		return false;
	*binding = macho_io_outputs[mode->index];
	return true;
}

static bool macho_io_display_binding_for_index(u64 provider_id, u32 pipe_index,
					       struct macho_fb_snapshot *mode,
					       struct macho_io_display_binding *binding)
{
	struct macho_io_display_binding found = {};

	if (pipe_index >= MACHO_REIMS_MAX_HEADS)
		return false;
	scoped_guard(mutex, &macho_io_display_lock) {
		if (!macho_io_outputs[pipe_index].accelerator_id ||
		    macho_io_outputs[pipe_index].provider_id != provider_id)
			return false;
		found = macho_io_outputs[pipe_index];
	}
	if (!macho_fb_snapshot(found.cookie, mode) || mode->index != pipe_index)
		return false;
	if (binding)
		*binding = found;
	return true;
}

static int macho_io_update_accelerator_props_locked(struct macho_io_service *accelerator)
{
	u32 blob[96] = {}, *end = blob;
	const char category[] = "IOAccelerator";
	u32 bound_count = 0, first_idx = U32_MAX;
	u64 primary_fb = 0;

	for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
		if (!macho_io_outputs[i].accelerator_id)
			continue;
		if (first_idx == U32_MAX) {
			first_idx = i;
			primary_fb = macho_io_outputs[i].framebuffer_id;
		}
		bound_count++;
	}
	if (!bound_count) {
		if (macho_io_accelerator_base) {
			macho_io_service_restore_properties(accelerator, macho_io_accelerator_base);
			macho_io_properties_put(macho_io_accelerator_base);
			macho_io_accelerator_base = NULL;
		}
		macho_io_accelerator_id = 0;
		return 0;
	}
	for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
		if (macho_io_outputs[i].accelerator_id)
			macho_io_outputs[i].primary_framebuffer_id = primary_fb;
	}

	*end++ = IO_SERIALIZE_MAGIC;
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 3;
	end = macho_io_serialize_key(end, "DisplayPortCount");
	*end++ = IO_SERIALIZE_NUMBER | 64;
	*end++ = bound_count;
	*end++ = 0;
	end = macho_io_serialize_key(end, "IOAccelIndex");
	end = macho_io_serialize_number(end, first_idx, 0);
	end = macho_io_serialize_key(end, "AcceleratorProperties");
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 2;
	end = macho_io_serialize_key(end, "IOMatchCategory");
	end = macho_io_serialize_text(end, IO_SERIALIZE_STRING, category, sizeof(category) - 1);
	end = macho_io_serialize_key(end, "IOAccelDisplayPipeCapabilities");
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 2;
	end = macho_io_serialize_key(end, "DisplayPipeSupported");
	*end++ = IO_SERIALIZE_BOOLEAN | 1;
	end = macho_io_serialize_key(end, "TransactionsSupported");
	*end++ = IO_SERIALIZE_END | IO_SERIALIZE_BOOLEAN | 1;

	return macho_io_service_extend_properties(accelerator, macho_io_accelerator_base, blob,
						  (end - blob) * sizeof(*blob));
}

/* A driver refresh replaces the base, never the live display bindings.
 * Publish only the composed snapshot. On failure retain the previous base
 * so withdrawing the last output restores the last successful refresh.
 */
int macho_io_accelerator_set_properties(struct macho_io_service *accelerator,
					 const void *data, u32 size)
{
	struct macho_io_property_snapshot *next;
	int error;

	guard(mutex)(&macho_io_display_lock);
	if (!macho_io_accelerator_base ||
	    macho_io_accelerator_id != macho_io_service_description(accelerator)->entry_id)
		return macho_io_service_set_properties(accelerator, data, size);
	if (macho_io_accelerator_base->size == size &&
	    !memcmp(macho_io_accelerator_base->data, data, size))
		return 0;
	next = macho_io_properties_create(data, size);
	if (IS_ERR(next))
		return PTR_ERR(next);
	swap(next, macho_io_accelerator_base);
	error = macho_io_update_accelerator_props_locked(accelerator);
	if (error)
		swap(next, macho_io_accelerator_base);
	macho_io_properties_put(next);
	return error;
}

static DEFINE_SPINLOCK(macho_io_platform_cache_lock);
static atomic64_t iokit_platform_epoch = ATOMIC64_INIT(1);
static u64 macho_io_platform_synced_epoch, macho_io_platform_synced_fp;
static bool macho_io_platform_synced, macho_io_power_latched;

#ifdef CONFIG_PM_SLEEP
void macho_io_display_wrangler_power(bool on)
{
	struct macho_io_service *service __free(macho_io_service_put) = NULL;
	u32 state = on ? IO_WRANGLER_AWAKE : IO_WRANGLER_IDLE;
	u32 blob[128] = {};
	u32 bytes;

	if (READ_ONCE(macho_io_wrangler_state) == state)
		return;
	service = macho_io_service_find(MACHO_IO_DISPLAY_WRANGLER_ENTRY_ID, false);
	if (!service) {
		/* The first registry publication can race PM preparation.
		 * Invalidate any snapshot built with the previous target. */
		WRITE_ONCE(macho_io_wrangler_state, state);
		atomic64_inc(&iokit_platform_epoch);
		return;
	}

	/* WILL precedes the policy transition, HAS follows it. Serialize the
	 * snapshot update with platform reconciliation, never with delivery.
	 */
	if (!on)
		macho_io_service_power_notify(service, false, state, macho_io_wrangler_flags(state));
	macho_io_provider_lock(macho_io_platform_provider);
	WRITE_ONCE(macho_io_wrangler_state, state);
	bytes = macho_io_provider_properties(blob, macho_io_wrangler_props,
					      ARRAY_SIZE(macho_io_wrangler_props));
	if (macho_io_service_set_properties(service, blob, bytes))
		atomic64_inc(&iokit_platform_epoch); /* Retry on the next registry read. */
	macho_io_provider_unlock(macho_io_platform_provider);
	if (on)
		macho_io_service_power_notify(service, true, state, macho_io_wrangler_flags(state));
}
#endif

static bool macho_io_power_available_cached(void)
{
	if (likely(READ_ONCE(macho_io_power_latched)))
		return true;
	if (macho_io_power_available()) {
		WRITE_ONCE(macho_io_power_latched, true);
		return true;
	}
	return false;
}

static bool macho_io_has_root_media_fast(void)
{
	struct dentry *root_dentry = smp_load_acquire(&macho_io_media_root.dentry);
	struct macho_io_media root_media;

	if (likely(root_dentry)) {
		struct block_device *bdev = root_dentry->d_sb->s_bdev;

		return bdev && !bdev_is_partition(bdev) &&
		       READ_ONCE(bdev->bd_disk->diskseq) && bdev_nr_bytes(bdev);
	}
	return macho_io_root_media(&root_media);
}

static void macho_io_platform_fingerprint(u64 *out_epoch, u64 *out_fp)
{
	struct macho_fb_snapshot fb;
	u32 kbd_bl_max = 0;
	u64 epoch, fp;

	do {
		epoch = atomic64_read(&iokit_platform_epoch);
		fp = 0x517cc1b727220a95ULL ^
		     macho_fb_topology_version() ^
		     rol64(macho_hid_pointer_topology_version(), 21) ^
		     rol64(macho_camera_topology_fingerprint(), 37) ^
		     (macho_reims_available() ? BIT_ULL(0) : 0) ^
		     (macho_hid_available() ? BIT_ULL(1) : 0) ^
		     (macho_io_power_available_cached() ? BIT_ULL(2) : 0) ^
		     (macho_io_has_root_media_fast() ? BIT_ULL(3) : 0) ^
		     (macho_io_battery_present() ? BIT_ULL(4) : 0) ^
		     (macho_smc_available() ? BIT_ULL(5) : 0) ^
		     (macho_als_available() ? BIT_ULL(6) : 0) ^
		     (macho_kbd_backlight_available(&kbd_bl_max) ? BIT_ULL(7) : 0) ^
		     (macho_bluetooth_present() ? BIT_ULL(9) : 0) ^
		     ((u64)kbd_bl_max << 16);
		for (u32 first = 0; macho_fb_next(first, &fb); first = fb.index + 1) {
			u64 fb_state = fb.cookie ^
				       rol64(fb.mode_generation, 13) ^
				       ((u64)fb.index << 48) ^
				       ((u64)fb.width << 32) ^
				       ((u64)fb.height << 16) ^
				       ((u64)fb.row_bytes << 4) ^
				       fb.bits_per_pixel;

			fp = rol64(fp, 9) ^ fb_state;
		}
	} while (epoch != atomic64_read(&iokit_platform_epoch));

	*out_epoch = epoch;
	*out_fp = fp;
}

static int macho_io_platform_registry_refresh_locked(void);

int macho_io_display_attach(struct macho_io_service *accelerator, u32 pipe_index,
			    const struct macho_fb_snapshot *mode, u32 capabilities,
			    u16 vendor, u16 device)
{
	const struct macho_io_service_description *desc = macho_io_service_description(accelerator);
	struct macho_io_display_binding binding = {
		.cookie = mode->cookie,
		.generation = mode->mode_generation,
		.accelerator_id = desc->entry_id,
		.framebuffer_id = macho_io_fb_entry_id(mode->cookie),
		.provider_id = desc->parent_id,
		.index = pipe_index,
		.capabilities = capabilities,
		.vendor = vendor,
		.device = device,
	};
	int error;

	if (pipe_index >= MACHO_REIMS_MAX_HEADS)
		return -EINVAL;

	macho_io_provider_lock(macho_io_platform_provider);
	scoped_guard(mutex, &macho_io_display_lock) {
		bool acquired_base = false;

		if (macho_io_accelerator_id && macho_io_accelerator_id != desc->entry_id) {
			error = -EBUSY;
			goto unlock;
		}
		if (macho_io_outputs[pipe_index].accelerator_id) {
			error = -EBUSY;
			goto unlock;
		}
		error = macho_io_service_path(accelerator, binding.accelerator_path,
					      sizeof(binding.accelerator_path));
		if (error)
			goto unlock;
		if (!macho_io_accelerator_base) {
			macho_io_accelerator_base = macho_io_service_properties(accelerator);
			macho_io_accelerator_id = desc->entry_id;
			acquired_base = true;
		}
		macho_io_outputs[pipe_index] = binding;
		error = macho_io_update_accelerator_props_locked(accelerator);
		if (error) {
			memset(&macho_io_outputs[pipe_index], 0, sizeof(binding));
			if (acquired_base) {
				macho_io_properties_put(macho_io_accelerator_base);
				macho_io_accelerator_base = NULL;
				macho_io_accelerator_id = 0;
			}
			goto unlock;
		}
	}
	atomic64_inc(&iokit_platform_epoch);
	error = macho_io_platform_registry_refresh_locked();
	if (error) {
		scoped_guard(mutex, &macho_io_display_lock) {
			memset(&macho_io_outputs[pipe_index], 0, sizeof(binding));
			(void)macho_io_update_accelerator_props_locked(accelerator);
		}
		atomic64_inc(&iokit_platform_epoch);
	}
unlock:
	macho_io_provider_unlock(macho_io_platform_provider);
	if (!error)
		macho_io_fb_deliver_notifications(mode->cookie, false);
	return error;
}

void macho_io_display_detach_head(struct macho_io_service *accelerator, u32 pipe_index)
{
	struct macho_io_service *control __free(macho_io_service_put) = NULL;
	u64 old_cookie = 0;
	bool detached = false;

	if (!accelerator || pipe_index >= MACHO_REIMS_MAX_HEADS)
		return;
	macho_io_provider_lock(macho_io_platform_provider);
	scoped_guard(mutex, &macho_io_display_lock) {
		if (!macho_io_accelerator_base ||
		    macho_io_accelerator_id != macho_io_service_description(accelerator)->entry_id ||
		    !macho_io_outputs[pipe_index].accelerator_id)
			goto unlock;
		old_cookie = macho_io_outputs[pipe_index].cookie;
		control = macho_io_service_lookup(MACHO_PORT_IO_GRAPHICS_CONTROL, old_cookie);
		if (control)
			macho_io_service_terminate(control);
		memset(&macho_io_outputs[pipe_index], 0, sizeof(macho_io_outputs[pipe_index]));
		(void)macho_io_update_accelerator_props_locked(accelerator);
		detached = true;
	}
	if (detached) {
		atomic64_inc(&iokit_platform_epoch);
		(void)macho_io_platform_registry_refresh_locked();
	}
unlock:
	macho_io_provider_unlock(macho_io_platform_provider);
	if (detached && old_cookie)
		macho_io_fb_deliver_notifications(old_cookie, false);
}

void macho_io_display_detach(struct macho_io_service *accelerator)
{
	bool detached = false;

	if (!accelerator)
		return;
	/* Prevent a staged provider snapshot from republishing the withdrawn shape. */
	macho_io_provider_lock(macho_io_platform_provider);
	scoped_guard(mutex, &macho_io_display_lock) {
		if (!macho_io_accelerator_base ||
		    macho_io_accelerator_id != macho_io_service_description(accelerator)->entry_id)
			goto unlock;
		for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
			struct macho_io_service *control;

			if (!macho_io_outputs[i].accelerator_id)
				continue;
			control = macho_io_service_lookup(MACHO_PORT_IO_GRAPHICS_CONTROL,
							  macho_io_outputs[i].cookie);
			if (control) {
				macho_io_service_terminate(control);
				macho_io_service_put(control);
			}
			memset(&macho_io_outputs[i], 0, sizeof(macho_io_outputs[i]));
		}
		(void)macho_io_update_accelerator_props_locked(accelerator);
		detached = true;
	}
	if (detached) {
		atomic64_inc(&iokit_platform_epoch);
		(void)macho_io_platform_registry_refresh_locked();
	}
unlock:
	macho_io_provider_unlock(macho_io_platform_provider);
	if (detached)
		macho_io_fb_deliver_notifications(0, false);
}

static int macho_io_aux_service_add_ext(struct list_head *items, u64 entry_id, u64 parent_id,
					u32 backend_kind, u64 backend_cookie, const char *name,
					const char * const *classes, u32 class_count,
					const struct macho_io_property *props,
					unsigned int prop_count,
					bool (*match_fn)(const struct macho_io_match_table *))
{
	struct macho_io_description_item *item = kzalloc_obj(*item, GFP_KERNEL);
	struct macho_io_service_description *desc;

	if (!item)
		return -ENOMEM;
	desc = &item->description;
	desc->entry_id = entry_id;
	desc->parent_id = parent_id;
	desc->backend_kind = backend_kind;
	desc->backend_cookie = backend_cookie;
	desc->match_property_table = match_fn;
	strscpy(item->name, name, sizeof(item->name));
	desc->name = item->name;
	for (u32 i = 0; i < class_count; i++)
		item->classes[i] = classes[i];
	desc->classes = item->classes;
	desc->class_count = class_count;
	desc->properties = item->properties;
	desc->properties_size = macho_io_provider_properties(item->properties, props, prop_count);
	list_add_tail(&item->node, items);
	return 0;
}

static int macho_io_aux_service_add(struct list_head *items, u64 entry_id, u64 parent_id,
				    u32 backend_kind, const char *name,
				    const char * const *classes, u32 class_count,
				    const struct macho_io_property *props, unsigned int prop_count)
{
	return macho_io_aux_service_add_ext(items, entry_id, parent_id,
					    backend_kind, 0, name,
					    classes, class_count,
					    props, prop_count, NULL);
}

static int macho_io_platform_extra_devices_add(struct list_head *items, u64 parent_id, u64 bt_cookie)
{
	static const char * const smc_classes[] = {
		"AppleSMC", "IOService", "IORegistryEntry", "OSObject",
	};
	static const struct macho_io_property smc_props[] = {
		{ .key = "IOClass", .text = "AppleSMC" },
		{ .key = "IOProviderClass", .text = "IOPlatformExpertDevice" },
		{ .key = "IOMatchCategory", .text = "IODefaultMatchCategory" },
		{ .key = "IOUserClientClass", .text = "AppleSMCClient" },
	};
	static const char * const als_classes[] = {
		"AppleHIDALSService", "IOHIDEventDriver", "IOHIDEventService",
		"IOService", "IORegistryEntry", "OSObject",
	};
	static const struct macho_io_property als_props[] = {
		{ .key = "IOClass", .text = "AppleHIDALSService" },
		{ .key = "IOProviderClass", .text = "IOHIDInterface" },
		{ .key = "IOUserClientClass", .text = "IOHIDEventServiceUserClient" },
		{ .key = "HIDServiceSupport", .type = IO_SERIALIZE_BOOLEAN, .number = 1 },
		{ .key = "Built-In", .type = IO_SERIALIZE_BOOLEAN, .number = 1 },
		{ .key = "Transport", .text = "USB" },
		{ .key = "VendorID", .number = 0x05ac },
		{ .key = "ProductID", .number = 0x8262 },
		{ .key = "PrimaryUsagePage", .number = 0xff00 },
		{ .key = "PrimaryUsage", .number = 4 },
		{ .key = "ALSSensorType", .number = 8 },
		{ .key = "ReportInterval", .number = MACHO_ALS_REPORT_INTERVAL_DEFAULT_US },
		{ .key = "Product", .text = "Ambient Light Sensor" },
		{ .key = "DeviceUsagePairs", .type = MACHO_IO_PROPERTY_ALS_USAGE_PAIRS },
		{ .key = "IOCFPlugInTypes", .type = MACHO_IO_PROPERTY_ALS_PLUGIN_TYPES },
	};
	static const char * const kbd_bl_classes[] = {
		"IOHIDDevice", "IOService", "IORegistryEntry", "OSObject",
	};
	static const char * const blth_classes[] = {
		"IOService", "IORegistryEntry", "OSObject",
	};
	static const __le32 blth_transport_uart = cpu_to_le32(3);
	static const struct macho_io_property blth_props[] = {
		{ .key = "IOClass", .text = "IOService" },
		{ .key = "IOProviderClass", .text = "IOPlatformExpertDevice" },
		{ .key = "BSD Name", .text = "cu.BLTH" },
		{ .key = "IOTTYBaseName", .text = "BLTH" },
		{ .key = "IOTTYDevice", .text = "BLTH" },
		{ .key = "IOCalloutDevice", .text = "/dev/cu.BLTH" },
		{ .key = "IODialinDevice", .text = "/dev/tty.BLTH" },
		{ .key = "transport-encoding", .type = IO_SERIALIZE_DATA,
		  .text = (const char *)&blth_transport_uart,
		  .length = sizeof(blth_transport_uart) },
	};
	static const char * const cam_classes[] = {
		"AppleCameraInterface", "IOVideoDevice", "IOService",
		"IORegistryEntry", "OSObject",
	};
	struct macho_camera_device_info *cams __free(kfree) = NULL;
	unsigned int cam_count;
	int err;

	if (macho_smc_available()) {
		err = macho_io_aux_service_add(items, MACHO_IO_SMC_ENTRY_ID,
					       parent_id, MACHO_IO_BACKEND_SMC,
					       "AppleSMC",
					       smc_classes, ARRAY_SIZE(smc_classes),
					       smc_props, ARRAY_SIZE(smc_props));
		if (err)
			return err;
	}

	if (macho_als_available()) {
		err = macho_io_aux_service_add_ext(items, MACHO_IO_ALS_ENTRY_ID,
						   parent_id, MACHO_IO_BACKEND_ALS, 0,
						   "AppleHIDALSService",
						   als_classes, ARRAY_SIZE(als_classes),
						   als_props, ARRAY_SIZE(als_props),
						   macho_io_hid_match_property_table);
		if (err)
			return err;
	}

	if (macho_kbd_backlight_available(NULL)) {
		size_t rd_len = 0;
		const u8 *rd = macho_kbd_backlight_report_descriptor(&rd_len);
		const struct macho_io_property kbd_bl_props[] = {
			{ .key = "IOClass", .text = "IOHIDDevice" },
			{ .key = "IOProviderClass", .text = "IOPlatformExpertDevice" },
			{ .key = "IOUserClientClass", .text = "IOHIDLibUserClient" },
			{ .key = "Built-In", .type = IO_SERIALIZE_BOOLEAN, .number = 1 },
			{ .key = "Transport", .text = "USB" },
			{ .key = "VendorID", .number = 0x05ac },
			{ .key = "ProductID", .number = 0x8102 },
			{ .key = "VersionNumber", .number = 0x0100 },
			{ .key = "PrimaryUsagePage", .number = MACHO_KBD_BL_USAGE_PAGE },
			{ .key = "PrimaryUsage", .number = MACHO_KBD_BL_USAGE },
			{ .key = "Product", .text = "Apple Internal Keyboard Backlight" },
			{ .key = "Manufacturer", .text = "Apple Inc." },
			{ .key = "ReportDescriptor", .type = IO_SERIALIZE_DATA,
			  .text = (const char *)rd, .length = (u32)rd_len },
			{ .key = "DeviceUsagePairs", .type = MACHO_IO_PROPERTY_KBD_BL_USAGE_PAIRS },
			{ .key = "IOCFPlugInTypes", .type = IO_SERIALIZE_DICTIONARY },
		};

		err = macho_io_aux_service_add_ext(items, MACHO_IO_KBD_BL_ENTRY_ID,
						   parent_id, MACHO_IO_BACKEND_KBD_BACKLIGHT, 0,
						   "AppleHIDKeyboardBacklight",
						   kbd_bl_classes, ARRAY_SIZE(kbd_bl_classes),
						   kbd_bl_props, ARRAY_SIZE(kbd_bl_props),
						   macho_io_hid_match_property_table);
		if (err)
			return err;
	}

	if (bt_cookie) {
		err = macho_io_aux_service_add_ext(items, MACHO_IO_BLUETOOTH_ID_BASE + 2 * bt_cookie + 1,
						   parent_id, MACHO_IO_BACKEND_BLTH_UART, bt_cookie,
						   "BLTH", blth_classes, ARRAY_SIZE(blth_classes),
						   blth_props, ARRAY_SIZE(blth_props), NULL);
		if (err)
			return err;
	}

	cams = kcalloc(MACHO_CAMERA_MAX_DEVICES, sizeof(*cams), GFP_KERNEL);
	if (!cams)
		return -ENOMEM;
	cam_count = macho_camera_snapshot_devices(cams, MACHO_CAMERA_MAX_DEVICES);
	for (unsigned int i = 0; i < cam_count; i++) {
		const struct macho_camera_device_info *c = &cams[i];
		const struct macho_io_property cam_props[] = {
			{ .key = "IOClass", .text = "AppleCameraInterface" },
			{ .key = "IOProviderClass", .text = "IOUSBHostInterface" },
			{ .key = "IOUserClientClass", .text = "AppleCameraUserClient" },
			{ .key = "Driver", .text = c->driver },
			{ .key = "Product Name", .text = c->card },
			{ .key = "IOVideoDeviceUnit", .number = c->unit },
			{ .key = "Unit", .number = c->unit },
			{ .key = "BusInfo", .text = c->bus_info },
			{ .key = "idVendor", .number = c->usb_vendor },
			{ .key = "idProduct", .number = c->usb_product },
			{ .key = "VendorID", .number = c->usb_vendor },
			{ .key = "ProductID", .number = c->usb_product },
			{ .key = "Built-In", .type = IO_SERIALIZE_BOOLEAN,
			  .number = c->built_in ? 1 : 0 },
			{ .key = "Built-in", .type = IO_SERIALIZE_BOOLEAN,
			  .number = c->built_in ? 1 : 0 },
			{ .key = "DefaultWidth", .number = c->default_width },
			{ .key = "DefaultHeight", .number = c->default_height },
			{ .key = "DefaultPixelFormat", .number = c->default_pixfmt },
		};

		err = macho_io_aux_service_add_ext(items,
						   MACHO_IO_CAMERA_ID_BASE + c->unit,
						   parent_id,
						   MACHO_IO_BACKEND_CAMERA,
						   c->unit,
						   "AppleCameraInterface",
						   cam_classes, ARRAY_SIZE(cam_classes),
						   cam_props, ARRAY_SIZE(cam_props),
						   NULL);
		if (err)
			return err;
	}
	return 0;
}

static int macho_io_platform_aux_resources_add(struct list_head *items)
{
	static const char * const watchdog_classes[] = {
		"IOWatchdog", "IOService", "IORegistryEntry", "OSObject",
	};
	static const struct macho_io_property watchdog_props[] = {
		{ .key = "IOClass", .text = "IOWatchdog" },
		{ .key = "IOProviderClass", .text = "IOResources" },
		{ .key = "IOMatchCategory", .text = "IOWatchdog" },
		{ .key = "IOResourceMatch", .text = "IOKit" },
		{ .key = "IOUserClientClass", .text = "IOWatchdogUserClient" },
	};

	return macho_io_aux_service_add(items, MACHO_IO_WATCHDOG_ENTRY_ID,
					MACHO_IO_RESOURCES_ENTRY_ID,
					MACHO_IO_BACKEND_WATCHDOG, "IOWatchdog",
					watchdog_classes, ARRAY_SIZE(watchdog_classes),
					watchdog_props, ARRAY_SIZE(watchdog_props));
}

static unsigned int macho_io_fill_smart_battery_props(struct macho_io_property *props,
						      const struct macho_io_battery_snap *snap)
{
	unsigned int n = 0;

	props[n++] = (struct macho_io_property){
		.key = "IOClass", .text = "AppleSmartBattery",
	};
	props[n++] = (struct macho_io_property){
		.key = "IOProviderClass", .text = "IOPlatformExpertDevice",
	};
	props[n++] = (struct macho_io_property){
		.key = "IOPMPSManagementSupported",
		.type = IO_SERIALIZE_BOOLEAN, .number = 1,
	};
	props[n++] = (struct macho_io_property){
		.key = "BatteryInstalled",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->battery_installed,
	};
	props[n++] = (struct macho_io_property){
		.key = "ExternalConnected",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->external_connected,
	};
	props[n++] = (struct macho_io_property){
		.key = "AppleRawExternalConnected",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->external_connected,
	};
	props[n++] = (struct macho_io_property){
		.key = "ExternalChargeCapable",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->external_connected,
	};
	props[n++] = (struct macho_io_property){
		.key = "IsCharging",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->is_charging,
	};
	props[n++] = (struct macho_io_property){
		.key = "FullyCharged",
		.type = IO_SERIALIZE_BOOLEAN, .number = snap->fully_charged,
	};
	props[n++] = (struct macho_io_property){
		.key = "AtWarnLevel", .type = IO_SERIALIZE_BOOLEAN, .number = snap->at_warn_level,
	};
	props[n++] = (struct macho_io_property){
		.key = "AtCriticalLevel", .type = IO_SERIALIZE_BOOLEAN, .number = snap->at_critical_level,
	};
	props[n++] = (struct macho_io_property){
		.key = "CurrentCapacity", .number = snap->current_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "MaxCapacity", .number = snap->max_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "DesignCapacity", .number = snap->design_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "NominalChargeCapacity", .number = snap->max_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "AppleRawCurrentCapacity", .number = snap->current_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "AppleRawMaxCapacity", .number = snap->max_mah,
	};
	props[n++] = (struct macho_io_property){
		.key = "Voltage", .number = snap->voltage_mv,
	};
	props[n++] = (struct macho_io_property){
		.key = "Amperage", .type = IO_SERIALIZE_NUMBER,
		.number = (u64)(s64)snap->amperage_ma,
	};
	props[n++] = (struct macho_io_property){
		.key = "InstantAmperage", .type = IO_SERIALIZE_NUMBER,
		.number = (u64)(s64)snap->instant_amperage_ma,
	};
	props[n++] = (struct macho_io_property){
		.key = "TimeRemaining", .number = snap->time_remaining_min,
	};
	props[n++] = (struct macho_io_property){
		.key = "CycleCount", .number = snap->cycle_count,
	};
	props[n++] = (struct macho_io_property){
		.key = "Temperature", .number = snap->temperature_dk,
	};
	if (snap->model[0])
		props[n++] = (struct macho_io_property){
			.key = "DeviceName", .text = snap->model,
		};
	if (snap->manufacturer[0])
		props[n++] = (struct macho_io_property){
			.key = "Manufacturer", .text = snap->manufacturer,
		};
	if (snap->serial[0])
		props[n++] = (struct macho_io_property){
			.key = "BatterySerialNumber", .text = snap->serial,
		};
	return n;
}

static int macho_io_platform_smart_battery_add(struct list_head *items, u64 parent_id)
{
	static const char * const battery_classes[] = {
		"AppleSmartBattery", "IOPMPowerSource", "IOService",
		"IORegistryEntry", "OSObject",
	};
	struct {
		struct macho_io_battery_snap snap;
		struct macho_io_property props[28];
	} *tmp __free(kfree) = NULL;
	unsigned int n;

	if (!macho_io_battery_present())
		return 0;
	tmp = kzalloc_obj(*tmp, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;
	macho_io_battery_snapshot(&tmp->snap, false);
	if (!tmp->snap.has_battery)
		return 0;
	n = macho_io_fill_smart_battery_props(tmp->props, &tmp->snap);
	return macho_io_aux_service_add(items, MACHO_IO_SMART_BATTERY_ENTRY_ID,
					parent_id, MACHO_IO_BACKEND_SMART_BATTERY,
					"AppleSmartBattery",
					battery_classes, ARRAY_SIZE(battery_classes),
					tmp->props, n);
}

static int macho_io_platform_registry_refresh_locked(void)
{
	struct macho_fb_snapshot fb;
	struct macho_io_display_binding binding;
	struct macho_hid_pointer_info pointer;
	const u64 platform = MACHO_IO_ROOT_ENTRY_ID + 1;
	u64 pre_epoch, pre_fp, post_epoch, post_fp, bt_cookie;
	bool graphics;
	LIST_HEAD(items);
	int error;

	macho_io_platform_fingerprint(&pre_epoch, &pre_fp);
	graphics = macho_io_graphics_available();
	bt_cookie = macho_bluetooth_cookie();
#define ADD(kind, cookie, parent, fb, pointer) do { \
	error = macho_io_description_add(&items, kind, cookie, parent, fb, pointer, NULL); \
	if (error) goto out; \
} while (0)
	ADD(MACHO_PORT_IO_PLATFORM, 0, MACHO_IO_ROOT_ENTRY_ID, NULL, NULL);
	ADD(MACHO_PORT_IO_NVRAM, 0, platform, NULL, NULL);
	if (macho_io_power_available_cached())
		ADD(MACHO_PORT_IO_PM_DOMAIN, 0, platform, NULL, NULL);
	error = macho_io_platform_smart_battery_add(&items, platform);
	if (error)
		goto out;
	error = macho_io_platform_extra_devices_add(&items, platform, bt_cookie);
	if (error)
		goto out;
	if (macho_hid_available())
		ADD(MACHO_PORT_IO_HID_SYSTEM, 0, platform, NULL, NULL);
	ADD(MACHO_PORT_IO_RESOURCES, 0, platform, NULL, NULL);
	ADD(MACHO_PORT_IO_NETWORK_STACK, 0, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
	ADD(MACHO_PORT_IO_DISPLAY_WRANGLER, 0, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
	error = macho_io_platform_aux_resources_add(&items);
	if (error)
		goto out;
	if (graphics) {
		ADD(MACHO_PORT_IO_FB_PROVIDER, 0, platform, NULL, NULL);
		ADD(MACHO_PORT_IO_GPU_WRANGLER, 0, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
		ADD(MACHO_PORT_IO_SURFACE_ROOT, 0, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
	}
	if (bt_cookie)
		ADD(MACHO_PORT_IO_BLUETOOTH_CONTROLLER, bt_cookie, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
	if (macho_io_has_root_media_fast())
		ADD(MACHO_PORT_IO_LIFS_SERVICE, 0, MACHO_IO_RESOURCES_ENTRY_ID, NULL, NULL);
	for (u32 first = 0; macho_fb_next(first, &fb); first = fb.index + 1) {
		ADD(MACHO_PORT_IO_FB, fb.cookie, macho_io_fb_entry_id(0), &fb, NULL);
		ADD(MACHO_PORT_IO_FB_DISPLAY, fb.cookie, macho_io_fb_entry_id(fb.cookie), &fb, NULL);
		if (macho_io_display_binding(&fb, &binding) &&
		    macho_io_graphics_control_id(&binding))
			ADD(MACHO_PORT_IO_GRAPHICS_CONTROL, fb.cookie, binding.provider_id, &fb, NULL);
	}
	for (u64 cookie = 0; macho_hid_service_next(cookie, &pointer);) {
		cookie = pointer.cookie;
		ADD(MACHO_PORT_IO_POINTER_SERVICE, cookie, platform, NULL, &pointer);
	}
#undef ADD
	error = macho_io_descriptions_commit(macho_io_platform_provider, &items);
	if (!error) {
		macho_io_platform_fingerprint(&post_epoch, &post_fp);
		scoped_guard(spinlock, &macho_io_platform_cache_lock) {
			if (pre_epoch == post_epoch && pre_fp == post_fp) {
				macho_io_platform_synced = true;
				macho_io_platform_synced_epoch = post_epoch;
				macho_io_platform_synced_fp = post_fp;
			} else {
				macho_io_platform_synced = false;
			}
		}
	}
out:
	macho_io_descriptions_free(&items);
	return error;
}

static int macho_io_platform_registry_refresh(void)
{
	u64 epoch, fp;
	int error;

	macho_io_platform_fingerprint(&epoch, &fp);
	scoped_guard(spinlock, &macho_io_platform_cache_lock) {
		if (macho_io_platform_synced &&
		    macho_io_platform_synced_epoch == epoch &&
		    macho_io_platform_synced_fp == fp)
			return 0;
	}
	macho_io_provider_lock(macho_io_platform_provider);
	macho_io_platform_fingerprint(&epoch, &fp);
	scoped_guard(spinlock, &macho_io_platform_cache_lock) {
		if (macho_io_platform_synced &&
		    macho_io_platform_synced_epoch == epoch &&
		    macho_io_platform_synced_fp == fp) {
			macho_io_provider_unlock(macho_io_platform_provider);
			return 0;
		}
	}
	error = macho_io_platform_registry_refresh_locked();
	macho_io_provider_unlock(macho_io_platform_provider);
	return error;
}

#if IS_ENABLED(CONFIG_BT)
int macho_io_bluetooth_changed(void)
{
	atomic64_inc(&iokit_platform_epoch);
	if (smp_load_acquire(&macho_io_root_record))
		return macho_io_platform_registry_refresh();
	return 0;
}
#endif

void macho_io_notify_display_topology(void)
{
	macho_io_fb_notify_prune(NULL);
	atomic64_inc(&iokit_platform_epoch);
	if (smp_load_acquire(&macho_io_root_record))
		(void)macho_io_platform_registry_refresh();
	macho_io_fb_deliver_notifications(0, false);
	macho_reims_display_notify_topology();
}

static int macho_io_block_driver_description_add(struct list_head *items,
						 const struct macho_io_media *media)
{
	const struct macho_io_property props[] = {
		{ .key = "IOClass", .text = "IOBlockStorageDriver" },
		{ .key = "IOProviderClass", .text = macho_media_device_class },
		{ .key = "IOMatchCategory", .text = "IOStorage" },
		{ .key = "IOGeneralInterest", .text = "IOCommand is not serializable" },
		{ .key = "Statistics",
		  .text = (const char *)&media->stats,
		  .type = MACHO_IO_PROPERTY_BLOCK_STATISTICS },
	};
	struct macho_io_description_item *item;
	struct macho_io_service_description *desc;

	item = kzalloc_obj(*item, GFP_KERNEL);
	if (!item)
		return -ENOMEM;
	desc = &item->description;
	desc->backend_kind = MACHO_IO_BACKEND_BLOCK_DRIVER;
	desc->backend_cookie = media->disk_cookie;
	desc->entry_id = MACHO_IO_BLOCK_DRIVER_ID_BASE + media->disk_cookie;
	desc->parent_id = MACHO_IO_MEDIA_DEVICE_ID_BASE + media->disk_cookie;
	strscpy(item->name, "IOBlockStorageDriver", sizeof(item->name));
	desc->name = item->name;
	desc->class_count = 0;
	item->classes[desc->class_count++] = "IOBlockStorageDriver";
	item->classes[desc->class_count++] = "IOStorage";
	item->classes[desc->class_count++] = "IOService";
	item->classes[desc->class_count++] = "IORegistryEntry";
	item->classes[desc->class_count++] = "OSObject";
	desc->classes = item->classes;
	desc->properties = item->properties;
	desc->properties_size = macho_io_provider_properties(item->properties, props,
							     ARRAY_SIZE(props));
	list_add_tail(&item->node, items);
	return 0;
}

static void macho_io_block_driver_refresh_properties(struct macho_io_service *service,
						     u64 disk_cookie)
{
	struct macho_io_media_stats stats = {};
#ifdef CONFIG_BLOCK
	scoped_guard(spinlock_irqsave, &macho_io_block_lock) {
		struct macho_io_tracked_disk *entry;

		list_for_each_entry(entry, &macho_io_tracked_disks, node) {
			struct gendisk *disk = entry->disk;

			if (disk && READ_ONCE(disk->diskseq) == disk_cookie) {
				macho_io_sample_bdev_stats(disk->part0, &stats);
				break;
			}
		}
	}
#endif
	{
		const struct macho_io_property props[] = {
			{ .key = "IOClass", .text = "IOBlockStorageDriver" },
			{ .key = "IOProviderClass", .text = macho_media_device_class },
			{ .key = "IOMatchCategory", .text = "IOStorage" },
			{ .key = "IOGeneralInterest", .text = "IOCommand is not serializable" },
			{ .key = "Statistics",
			  .text = (const char *)&stats,
			  .type = MACHO_IO_PROPERTY_BLOCK_STATISTICS },
		};
		u32 blob[160] = {};
		u32 bytes = macho_io_provider_properties(blob, props, ARRAY_SIZE(props));

		(void)macho_io_service_set_properties(service, blob, bytes);
	}
}

static void macho_io_ensure_boot_apfs_devnode(const char *bsd_name, dev_t rdev)
{
#ifdef CONFIG_BLOCK
	struct path dev_path = {};
	char raw_name[32];

	if (!rdev)
		return;
	scoped_guard(spinlock, &macho_io_media_cache_lock) {
		if (!macho_io_dev_dir.dentry ||
		    d_unlinked(macho_io_dev_dir.dentry) ||
		    d_mountpoint(macho_io_dev_dir.dentry))
			return;
		dev_path = macho_io_dev_dir;
		path_get(&dev_path);
	}
	snprintf(raw_name, sizeof(raw_name), "r%s", bsd_name);
	(void)macho_diskimage_devdir_mknod(&dev_path, bsd_name, rdev, 0, 80, 0640);
	(void)macho_diskimage_devdir_mknod(&dev_path, raw_name, rdev, 0, 80, 0640);
	path_put(&dev_path);
#endif
}

static int macho_io_boot_apfs_hierarchy_add(struct list_head *items,
					    u64 store_parent_id,
					    bool need_synth_store,
					    const struct macho_io_media *store_ref,
					    u64 container_bytes,
					    u32 vol_count)
{
	static const char * const store_classes[] = {
		"IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject",
	};
	static const char * const scheme_classes[] = {
		"AppleAPFSContainerScheme", "IOPartitionScheme", "IOStorage",
		"IOService", "IORegistryEntry", "OSObject",
	};
	static const char * const media_classes[] = {
		"AppleAPFSMedia", "IOMedia", "IOStorage",
		"IOService", "IORegistryEntry", "OSObject",
	};
	static const char * const container_classes[] = {
		"AppleAPFSContainer", "IOStorage",
		"IOService", "IORegistryEntry", "OSObject",
	};
	u64 scheme_parent_id = store_parent_id;
	char container_uuid[40] = {};
	char store_uuid[40] = {};
	struct macho_io_description_item *mitem;
	int err;

	macho_io_derive_apfs_uuid("AppleAPFSContainer:Boot", container_uuid);
	for (char *c = container_uuid; *c; c++)
		*c = toupper((unsigned char)*c);

	if (need_synth_store) {
		macho_io_derive_apfs_uuid("AppleAPFSPhysicalStore:Boot", store_uuid);
		for (char *c = store_uuid; *c; c++)
			*c = toupper((unsigned char)*c);
		macho_io_ensure_boot_apfs_devnode("disk62", store_ref->rdev);
		{
			const struct macho_io_property store_props[] = {
				{ .key = "IOClass", .text = "IOMedia" },
				{ .key = "IOGeneralInterest",
				  .text = "IOCommand is not serializable" },
				{ .key = "BSD Name", .text = "disk62" },
				{ .key = "BSD Major", .number = store_ref->major },
				{ .key = "BSD Minor", .number = store_ref->minor },
				{ .key = "BSD Unit", .number = 62 },
				{ .key = "Preferred Block Size",
				  .number = store_ref->block_size ?: 4096 },
				{ .key = "Size", .number = container_bytes,
				  .type = IO_SERIALIZE_NUMBER },
				{ .key = "Base", .number = 0,
				  .type = IO_SERIALIZE_NUMBER },
				{ .key = "Content",
				  .text = "7C3457EF-0000-11AA-AA11-00306543ECAC" },
				{ .key = "Content Hint",
				  .text = "7C3457EF-0000-11AA-AA11-00306543ECAC" },
				{ .key = "Whole", .type = IO_SERIALIZE_BOOLEAN,
				  .number = store_ref->whole },
				{ .key = "Leaf", .type = IO_SERIALIZE_BOOLEAN,
				  .number = 0 },
				{ .key = "Open", .type = IO_SERIALIZE_BOOLEAN,
				  .number = 1 },
				{ .key = "Writable", .type = IO_SERIALIZE_BOOLEAN,
				  .number = store_ref->writable },
				{ .key = "Removable", .type = IO_SERIALIZE_BOOLEAN,
				  .number = 0 },
				{ .key = "Ejectable", .type = IO_SERIALIZE_BOOLEAN,
				  .number = 0 },
				{ .key = "UUID", .text = store_uuid },
			};

			err = macho_io_aux_service_add_ext(
				items, MACHO_IO_BOOT_APFS_STORE_ID,
				store_parent_id,
				MACHO_IO_BACKEND_BOOT_APFS_STORE, 0,
				"AppleAPFSPhysicalStore",
				store_classes, ARRAY_SIZE(store_classes),
				store_props, ARRAY_SIZE(store_props), NULL);
			if (err)
				return err;
		}
		scheme_parent_id = MACHO_IO_BOOT_APFS_STORE_ID;
	}

	{
		const struct macho_io_property scheme_props[] = {
			{ .key = "IOClass", .text = "AppleAPFSContainerScheme" },
			{ .key = "IOMatchCategory", .text = "IOStorage" },
			{ .key = "IOGeneralInterest",
			  .text = "IOCommand is not serializable" },
		};

		err = macho_io_aux_service_add_ext(
			items, MACHO_IO_BOOT_APFS_SCHEME_ID, scheme_parent_id,
			MACHO_IO_BACKEND_BOOT_APFS_SCHEME, 0,
			"AppleAPFSContainerScheme",
			scheme_classes, ARRAY_SIZE(scheme_classes),
			scheme_props, ARRAY_SIZE(scheme_props), NULL);
		if (err)
			return err;
	}

	macho_io_ensure_boot_apfs_devnode(MACHO_BOOT_APFS_DISK, store_ref->rdev);
	{
		const struct macho_io_property media_props[] = {
			{ .key = "IOClass", .text = "AppleAPFSMedia" },
			{ .key = "IOGeneralInterest",
			  .text = "IOCommand is not serializable" },
			{ .key = "BSD Name", .text = MACHO_BOOT_APFS_DISK },
			{ .key = "BSD Major", .number = store_ref->major },
			{ .key = "BSD Minor", .number = store_ref->minor },
			{ .key = "BSD Unit", .number = MACHO_BOOT_APFS_UNIT },
			{ .key = "Preferred Block Size",
			  .number = store_ref->block_size ?: 4096 },
			{ .key = "Size", .number = container_bytes,
			  .type = IO_SERIALIZE_NUMBER },
			{ .key = "Base", .number = 0,
			  .type = IO_SERIALIZE_NUMBER },
			{ .key = "Whole", .type = IO_SERIALIZE_BOOLEAN, .number = 1 },
			{ .key = "Leaf", .type = IO_SERIALIZE_BOOLEAN, .number = 0 },
			{ .key = "Open", .type = IO_SERIALIZE_BOOLEAN, .number = 1 },
			{ .key = "Writable", .type = IO_SERIALIZE_BOOLEAN,
			  .number = 1 },
			{ .key = "Removable", .type = IO_SERIALIZE_BOOLEAN,
			  .number = 0 },
			{ .key = "Ejectable", .type = IO_SERIALIZE_BOOLEAN,
			  .number = 0 },
			{ .key = "Content",
			  .text = "EF57347C-0000-11AA-AA11-00306543ECAC" },
			{ .key = "Content Hint",
			  .text = "EF57347C-0000-11AA-AA11-00306543ECAC" },
			{ .key = "UUID", .text = container_uuid },
		};

		err = macho_io_aux_service_add_ext(
			items, MACHO_IO_BOOT_APFS_MEDIA_ID,
			MACHO_IO_BOOT_APFS_SCHEME_ID,
			MACHO_IO_BACKEND_BOOT_APFS_MEDIA, 0,
			"AppleAPFSMedia",
			media_classes, ARRAY_SIZE(media_classes),
			media_props, ARRAY_SIZE(media_props), NULL);
		if (err)
			return err;
		mitem = list_last_entry(items, struct macho_io_description_item, node);
		strscpy(mitem->location, "1", sizeof(mitem->location));
		mitem->description.location = mitem->location;
	}

	{
		const struct macho_io_property container_props[] = {
			{ .key = "IOClass", .text = "AppleAPFSContainer" },
			{ .key = "IOMatchCategory", .text = "IOStorage" },
			{ .key = "IOUserClientClass", .text = "AppleAPFSUserClient" },
			{ .key = "IOGeneralInterest",
			  .text = "IOCommand is not serializable" },
			{ .key = "UUID", .text = container_uuid },
			{ .key = "Volumes", .number = vol_count },
		};

		err = macho_io_aux_service_add_ext(
			items, MACHO_IO_BOOT_APFS_CONTAINER_ID,
			MACHO_IO_BOOT_APFS_MEDIA_ID,
			MACHO_IO_BACKEND_BOOT_APFS_CONTAINER, 1,
			"AppleAPFSContainer",
			container_classes, ARRAY_SIZE(container_classes),
			container_props, ARRAY_SIZE(container_props), NULL);
		if (err)
			return err;
	}
	return 0;
}

static int macho_io_boot_apfs_volume_add(struct list_head *items, u32 slice,
					 const struct macho_io_media *ref,
					 const char *name, u16 role,
					 const char *fallback_label,
					 const uuid_t *sb_uuid,
					 bool in_vol_group, u64 container_bytes)
{
	static const char * const volume_classes[] = {
		"AppleAPFSVolume", "IOMedia", "IOStorage",
		"IOService", "IORegistryEntry", "OSObject",
	};
	const char *role_str = macho_io_apfs_role_name(role);
	struct macho_io_description_item *vitem;
	struct macho_io_property props[32];
	unsigned int n = 0;
	char bsd_name[24];
	char vol_uuid[40] = {};
	char grp_uuid[40] = {};
	int err;

	snprintf(bsd_name, sizeof(bsd_name), MACHO_BOOT_APFS_DISK "s%u", slice);
	if (sb_uuid && !uuid_is_null(sb_uuid))
		snprintf(vol_uuid, sizeof(vol_uuid), "%pUB", sb_uuid->b);
	else
		macho_io_derive_apfs_uuid(fallback_label, vol_uuid);
	for (char *c = vol_uuid; *c; c++)
		*c = toupper((unsigned char)*c);
	if (in_vol_group) {
		macho_io_derive_apfs_uuid("AppleAPFSVolumeGroup:SystemData",
					  grp_uuid);
		for (char *c = grp_uuid; *c; c++)
			*c = toupper((unsigned char)*c);
	}

	macho_io_ensure_boot_apfs_devnode(bsd_name, ref->rdev);

	props[n++] = (struct macho_io_property){
		.key = "IOClass", .text = "AppleAPFSVolume",
	};
	props[n++] = (struct macho_io_property){
		.key = "IOGeneralInterest",
		.text = "IOCommand is not serializable",
	};
	props[n++] = (struct macho_io_property){
		.key = "BSD Name", .text = bsd_name,
	};
	props[n++] = (struct macho_io_property){
		.key = "BSD Major", .number = ref->major,
	};
	props[n++] = (struct macho_io_property){
		.key = "BSD Minor", .number = ref->minor,
	};
	props[n++] = (struct macho_io_property){
		.key = "BSD Unit", .number = MACHO_BOOT_APFS_UNIT,
	};
	props[n++] = (struct macho_io_property){
		.key = "Partition ID", .number = slice,
	};
	props[n++] = (struct macho_io_property){
		.key = "Preferred Block Size",
		.number = ref->block_size ?: 4096,
	};
	props[n++] = (struct macho_io_property){
		.key = "Size", .number = container_bytes,
		.type = IO_SERIALIZE_NUMBER,
	};
	props[n++] = (struct macho_io_property){
		.key = "Base", .number = 0, .type = IO_SERIALIZE_NUMBER,
	};
	props[n++] = (struct macho_io_property){
		.key = "Content",
		.text = "41504653-0000-11AA-AA11-00306543ECAC",
	};
	props[n++] = (struct macho_io_property){
		.key = "Content Hint",
		.text = "41504653-0000-11AA-AA11-00306543ECAC",
	};
	props[n++] = (struct macho_io_property){
		.key = "Whole", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "Leaf", .type = IO_SERIALIZE_BOOLEAN, .number = 1,
	};
	props[n++] = (struct macho_io_property){
		.key = "Open", .type = IO_SERIALIZE_BOOLEAN, .number = 1,
	};
	props[n++] = (struct macho_io_property){
		.key = "Writable", .type = IO_SERIALIZE_BOOLEAN,
		.number = ref->writable,
	};
	props[n++] = (struct macho_io_property){
		.key = "Removable", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "Ejectable", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "UUID", .text = vol_uuid,
	};
	props[n++] = (struct macho_io_property){
		.key = "FullName", .text = name,
	};
	props[n++] = (struct macho_io_property){
		.key = "Status", .text = "Online",
	};
	props[n++] = (struct macho_io_property){
		.key = "Encrypted", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "FileVault", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "Locked", .type = IO_SERIALIZE_BOOLEAN, .number = 0,
	};
	props[n++] = (struct macho_io_property){
		.key = "CaseSensitive", .type = IO_SERIALIZE_BOOLEAN,
		.number = 1,
	};
	props[n++] = (struct macho_io_property){
		.key = "RoleValue", .number = role,
	};
	props[n++] = (struct macho_io_property){
		.key = "Role", .text = role_str,
		.type = MACHO_IO_PROPERTY_APFS_ROLE,
	};
	if (in_vol_group)
		props[n++] = (struct macho_io_property){
			.key = "VolGroupUUID", .text = grp_uuid,
		};

	err = macho_io_aux_service_add_ext(
		items, MACHO_IO_BOOT_APFS_VOL_ID_BASE + slice,
		MACHO_IO_BOOT_APFS_CONTAINER_ID,
		MACHO_IO_BACKEND_BOOT_APFS_VOLUME, slice,
		name, volume_classes, ARRAY_SIZE(volume_classes),
		props, n, NULL);
	if (err)
		return err;
	vitem = list_last_entry(items, struct macho_io_description_item, node);
	snprintf(vitem->location, sizeof(vitem->location), "%u", slice);
	vitem->description.location = vitem->location;
	return 0;
}

static int macho_io_media_registry_refresh(void)
{
	struct macho_io_media_table *table __free(kfree) = NULL;
	struct macho_io_boot_devs boot_devs = {};
	u64 epoch = 0, fp = 0, gpt_disk_cookie = 0, container_bytes = 0;
	int first_vol_idx = -1, store_idx = -1;
	int sys_idx = -1, data_idx = -1, preboot_idx = -1;
	u32 boot_vol_count = 0;
	LIST_HEAD(items);
	int error = macho_io_providers_init();

	if (error)
		return error;
	if (macho_io_media_fingerprint(&epoch, &fp)) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			if (macho_io_last_table_valid &&
			    macho_io_media_registry_epoch == epoch &&
			    macho_io_media_registry_fp == fp)
				return 0;
		}
	}
	table = kzalloc_obj(*table, GFP_KERNEL);
	if (!table)
		return -ENOMEM;
	macho_io_provider_lock(macho_io_media_provider);
	if (macho_io_media_fingerprint(&epoch, &fp)) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			if (macho_io_last_table_valid &&
			    macho_io_media_registry_epoch == epoch &&
			    macho_io_media_registry_fp == fp) {
				macho_io_provider_unlock(macho_io_media_provider);
				return 0;
			}
		}
	}
	if (!macho_io_snapshot_media(table, true)) {
		error = 0;
		goto out;
	}
	/* Do not commit a truncated provider snapshot and retire unseen services. */
	if (table->count == MACHO_IO_MAX_MEDIA_ENTRIES) {
		error = -ENOSPC;
		goto out;
	}

#ifdef CONFIG_BLOCK
	{
		struct path root __free(path_put) = {};

		if (macho_io_media_root_get(&root))
			macho_io_resolve_boot_devs(&root, &boot_devs);
	}
#endif

	if (boot_devs.sys_dev && boot_devs.data_dev) {
		for (u32 i = 0; i < table->count; i++) {
			const struct macho_io_media *m = &table->entries[i];

			if (m->removable || !m->rdev)
				continue;
			if (sys_idx < 0 && m->rdev == boot_devs.sys_dev)
				sys_idx = (int)i;
			if (data_idx < 0 && m->rdev == boot_devs.data_dev)
				data_idx = (int)i;
			if (preboot_idx < 0 && boot_devs.preboot_dev &&
			    m->rdev == boot_devs.preboot_dev &&
			    m->rdev != boot_devs.sys_dev &&
			    m->rdev != boot_devs.data_dev)
				preboot_idx = (int)i;
		}
	}

	if (sys_idx >= 0 && data_idx >= 0) {
		boot_vol_count = 2 + (preboot_idx >= 0 ? 1 : 0);
		first_vol_idx = !table->entries[data_idx].whole ?
				data_idx : sys_idx;
		container_bytes = max(table->entries[sys_idx].bytes,
				      table->entries[data_idx].bytes);
		if (preboot_idx >= 0)
			container_bytes = max(container_bytes,
					      table->entries[preboot_idx].bytes);
		if (!table->entries[data_idx].whole)
			gpt_disk_cookie = table->entries[data_idx].disk_cookie;
		else if (!table->entries[sys_idx].whole)
			gpt_disk_cookie = table->entries[sys_idx].disk_cookie;
	}

	if (boot_vol_count >= 2 && !gpt_disk_cookie) {
		for (u32 i = 0; i < table->count; i++) {
			const struct macho_io_media *m = &table->entries[i];

			if (m->whole && m->has_gpt && !m->removable) {
				gpt_disk_cookie = m->disk_cookie;
				break;
			}
		}
	}
	if (boot_vol_count >= 2 && gpt_disk_cookie) {
		for (u32 i = 0; i < table->count; i++) {
			const struct macho_io_media *m = &table->entries[i];

			if (!m->whole && m->disk_cookie == gpt_disk_cookie &&
			    (int)i != sys_idx && (int)i != data_idx &&
			    (int)i != preboot_idx &&
			    strcasecmp(m->content,
				       "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") != 0) {
				if (store_idx < 0 ||
				    !strcasecmp(m->content,
						"7C3457EF-0000-11AA-AA11-00306543ECAC"))
					store_idx = (int)i;
			}
		}
		if (store_idx >= 0) {
			table->entries[store_idx].leaf = false;
			strscpy(table->entries[store_idx].content,
				"7C3457EF-0000-11AA-AA11-00306543ECAC",
				sizeof(table->entries[store_idx].content));
			container_bytes = max(container_bytes,
					      table->entries[store_idx].bytes);
		}
	}

	for (u32 i = 0; i < table->count; i++) {
		struct macho_io_media *media = &table->entries[i];
		u64 parent;

		if (media->whole) {
			error = macho_io_description_add(&items, MACHO_PORT_IO_MEDIA_DEVICE,
				media->disk_cookie, MACHO_IO_ROOT_ENTRY_ID + 1, NULL, NULL, media);
			if (error)
				goto out;
			error = macho_io_block_driver_description_add(&items, media);
			if (error)
				goto out;
		}
		parent = media->whole ?
			MACHO_IO_BLOCK_DRIVER_ID_BASE + media->disk_cookie :
			MACHO_IO_PARTITION_SCHEME_ID_BASE + media->disk_cookie;
		error = macho_io_description_add(&items, MACHO_PORT_IO_MEDIA,
			media->cookie, parent, NULL, NULL, media);
		if (error)
			goto out;
		if (media->whole && media->has_gpt) {
			error = macho_io_description_add(&items, MACHO_PORT_IO_PARTITION_SCHEME,
				media->disk_cookie, MACHO_IO_MEDIA_ID_BASE + media->cookie,
				NULL, NULL, media);
			if (error)
				goto out;
		}
	}

	if (boot_vol_count >= 2) {
		const struct macho_io_media *store_ref;
		u64 store_parent_id;
		bool need_synth_store = false;

		if (store_idx >= 0) {
			store_ref = &table->entries[store_idx];
			store_parent_id = MACHO_IO_MEDIA_ID_BASE + store_ref->cookie;
		} else if (gpt_disk_cookie) {
			store_ref = &table->entries[first_vol_idx];
			store_parent_id = MACHO_IO_PARTITION_SCHEME_ID_BASE + gpt_disk_cookie;
			need_synth_store = true;
		} else {
			store_ref = &table->entries[first_vol_idx];
			store_parent_id = MACHO_IO_BLOCK_DRIVER_ID_BASE + store_ref->disk_cookie;
			need_synth_store = true;
		}

		error = macho_io_boot_apfs_hierarchy_add(&items, store_parent_id,
							 need_synth_store, store_ref,
							 container_bytes, boot_vol_count);
		if (error)
			goto out;

		error = macho_io_boot_apfs_volume_add(&items, MACHO_BOOT_APFS_SYSTEM,
						      &table->entries[sys_idx],
						      "Macintosh HD", 0x0001,
						      "AppleAPFSVolume:System",
						      &boot_devs.sys_uuid, true,
						      container_bytes);
		if (error)
			goto out;

		error = macho_io_boot_apfs_volume_add(&items, MACHO_BOOT_APFS_DATA,
						      &table->entries[data_idx],
						      "Data", 0x0040,
						      "AppleAPFSVolume:Data",
						      &boot_devs.data_uuid, true,
						      container_bytes);
		if (error)
			goto out;

		if (preboot_idx >= 0) {
			error = macho_io_boot_apfs_volume_add(
				&items, MACHO_BOOT_APFS_PREBOOT, &table->entries[preboot_idx],
				"Preboot", 0x0010,
				"AppleAPFSVolume:Preboot",
				&boot_devs.preboot_uuid, false,
				container_bytes);
			if (error)
				goto out;
		}
	}
	error = macho_io_descriptions_commit(macho_io_media_provider, &items);
	if (!error) {
		scoped_guard(spinlock, &macho_io_media_cache_lock) {
			macho_io_last_table = *table;
			macho_io_last_table_valid = true;
			if (macho_io_media_snap_epoch) {
				macho_io_media_registry_epoch = macho_io_media_snap_epoch;
				macho_io_media_registry_fp = macho_io_media_snap_fp;
			}
		}
	}
out:
	macho_io_descriptions_free(&items);
	macho_io_provider_unlock(macho_io_media_provider);
	return error;
}

#define MACHO_IO_MAX_NET_DEVS	32

#ifdef CONFIG_NET
/* A physical function can supply several netdevs. Preserve a single bus
 * service while any of them is present, even across BSD name changes.
 */
struct macho_io_net_link {
	const char *class;
	char location[32];
	unsigned long attached;
	u64 id;
};

struct macho_io_net_links {
	unsigned int count;
	struct macho_io_net_link items[2 * MACHO_IO_MAX_NET_DEVS];
};

static struct macho_io_net_links macho_io_net_links;
static u64 macho_io_net_bus_serial;

struct macho_io_net_snap {
	int ifindex;
	u32 mtu;
	u32 unit;
	u8 mac[ETH_ALEN];
	bool is_wifi, builtin, link_up;
	char name[IFNAMSIZ];
	char prefix[IFNAMSIZ];
	char driver[32];
	struct macho_io_net_link bus, function;
	struct macho_io_pci_cells pci;
	struct usb_device_descriptor usb;
	struct usb_interface_descriptor intf;
	u8 address;
};

static void macho_io_net_origin(struct macho_io_net_snap *snap, struct device *parent)
{
	struct macho_io_net_link *bus = &snap->bus;

	/* Stop at the NIC. A USB, SDIO or virtual function is not its
	 * upstream PCI host controller. Wireless netdevs may have a phy
	 * between them and the actual device.
	 */
	for (struct device *p = parent; p; p = p->parent) {
#ifdef CONFIG_USB
		if (is_usb_interface(p)) {
			struct usb_interface *intf = to_usb_interface(p);
			struct usb_host_interface *alt = READ_ONCE(intf->cur_altsetting);

			if (alt) {
				snap->function.class = "IOUSBHostInterface";
				strscpy(snap->function.location, dev_name(p));
				snap->intf = alt->desc;
			}
			continue;
		}
		if (is_usb_device(p)) {
			struct usb_device *usb = to_usb_device(p);

			bus->class = "IOUSBHostDevice";
			strscpy(bus->location, dev_name(p));
			bus->attached = usb->connect_time;
			snap->function.attached = bus->attached;
			snap->usb = usb->descriptor;
			snap->address = usb->devnum;
			/* A hub without port metadata reports UNKNOWN, not FIXED. */
			snap->builtin = p->removable == DEVICE_FIXED;
			return;
		}
#endif
#ifdef CONFIG_PCI
		if (dev_is_pci(p)) {
			struct pci_dev *pci = to_pci_dev(p);

			bus->class = "IOPCIDevice";
			strscpy(bus->location, pci_name(pci));
			snap->pci = macho_io_pci_cells(pci);
			snap->builtin = !dev_is_removable(p) && !pci->untrusted &&
					!pci_is_thunderbolt_attached(pci);
			return;
		}
#endif
		if (p->bus && !(IS_BUILTIN(CONFIG_VIRTIO) && is_virtio_device(p)))
			return;
	}
}

static u64 macho_io_net_find_link(const struct macho_io_net_links *links,
				  const struct macho_io_net_link *key)
{
	for (unsigned int i = 0; i < links->count; i++) {
		const struct macho_io_net_link *link = &links->items[i];

		if (link->attached == key->attached && !strcmp(link->class, key->class) &&
		    !strcmp(link->location, key->location))
			return link->id;
	}
	return 0;
}

static struct macho_io_property io_usb_number(const char *key, u32 value)
{
	return (struct macho_io_property) { .key = key, .number = value };
}

static int macho_io_net_add_link(struct list_head *items, struct macho_io_net_links *links,
				 struct macho_io_net_link *link,
				 const struct macho_io_net_snap *snap,
				 u64 parent_id, const char *parent_class)
{
	static const char builtin_zero[1];
	struct macho_io_description_item *item;
	struct macho_io_property props[12] = {
		{ .key = "IOClass", .text = link->class },
		{ .key = "IOProviderClass", .text = parent_class },
	};
	unsigned int n = 2;

	link->id = macho_io_net_find_link(links, link);
	if (link->id)
		return 0;
	item = kzalloc_obj(*item, GFP_KERNEL);
	if (!item)
		return -ENOMEM;

	link->id = macho_io_net_find_link(&macho_io_net_links, link);
	if (!link->id)
		link->id = MACHO_IO_NET_BUS_ID_BASE | ++macho_io_net_bus_serial;
	links->items[links->count++] = *link;

	item->description.entry_id = link->id;
	item->description.parent_id = parent_id;
	item->description.backend_kind = MACHO_PORT_IO_SERVICE;
	item->description.backend_cookie = link->id;
	item->description.name = link->class;
	strscpy(item->location, link->location);
	item->description.location = item->location;
	item->classes[0] = link->class;
	item->classes[1] = "IOService";
	item->classes[2] = "IORegistryEntry";
	item->classes[3] = "OSObject";
	item->description.classes = item->classes;
	item->description.class_count = 4;

	if (snap->builtin && link == &snap->bus)
		props[n++] = (struct macho_io_property) {
			.key = "built-in", .type = IO_SERIALIZE_DATA,
			.text = builtin_zero, .length = sizeof(builtin_zero),
		};
	if (snap->usb.bLength) {
		const struct usb_device_descriptor *usb = &snap->usb;
		const struct usb_interface_descriptor *intf = &snap->intf;

		props[n++] = io_usb_number("idVendor", le16_to_cpu(usb->idVendor));
		props[n++] = io_usb_number("idProduct", le16_to_cpu(usb->idProduct));
		props[n++] = io_usb_number("bcdDevice", le16_to_cpu(usb->bcdDevice));
		if (link == &snap->function) {
			props[n++] = io_usb_number("bInterfaceNumber", intf->bInterfaceNumber);
			props[n++] = io_usb_number("bInterfaceClass", intf->bInterfaceClass);
			props[n++] = io_usb_number("bInterfaceSubClass", intf->bInterfaceSubClass);
			props[n++] = io_usb_number("bInterfaceProtocol", intf->bInterfaceProtocol);
		} else {
			props[n++] = io_usb_number("USB Address", snap->address);
			props[n++] = io_usb_number("bDeviceClass", usb->bDeviceClass);
			props[n++] = io_usb_number("bDeviceSubClass", usb->bDeviceSubClass);
			props[n++] = io_usb_number("bDeviceProtocol", usb->bDeviceProtocol);
		}
	} else {
		n += macho_io_pci_properties(props + n, &snap->pci);
	}
	item->description.properties = item->properties;
	item->description.properties_size =
		macho_io_provider_properties(item->properties, props, n);
	list_add_tail(&item->node, items);
	return 0;
}

struct macho_io_net_gen {
	int ifindex;
	u32 gen;
	bool is_wifi;
	char name[IFNAMSIZ];
};

static struct macho_io_net_gen macho_io_net_gens[MACHO_IO_MAX_NET_DEVS];
static unsigned int macho_io_net_gen_count;
static u32 macho_io_net_next_gen = 1;

static u32 macho_io_net_lookup_gen(int ifindex, const char *name, bool is_wifi)
{
	u32 gen;

	for (unsigned int i = 0; i < macho_io_net_gen_count; i++) {
		if (macho_io_net_gens[i].ifindex == ifindex &&
		    macho_io_net_gens[i].is_wifi == is_wifi &&
		    !strcmp(macho_io_net_gens[i].name, name))
			return macho_io_net_gens[i].gen;
	}
	gen = macho_io_net_next_gen & 0xffffffU;
	if (!gen)
		gen = 1;
	macho_io_net_next_gen = (gen + 1) & 0xffffffU;
	if (!macho_io_net_next_gen)
		macho_io_net_next_gen = 1;
	return gen;
}

static int macho_io_net_add_one(struct list_head *items, struct macho_io_net_links *links,
				struct macho_io_net_snap *snap, u32 gen)
{
	const u64 id_suffix = ((u64)gen << 24) | ((u32)snap->ifindex & 0xffffffU);
	const u64 ctrl_id = MACHO_IO_NET_CTRL_ID_BASE | id_suffix;
	const u64 if_id = MACHO_IO_NET_IF_ID_BASE | id_suffix;
	struct macho_io_description_item *ctrl, *netif;
	struct macho_io_property ctrl_props[10] = {};
	struct macho_io_property if_props[16] = {};
	const char *provider = "IOPlatformExpertDevice";
	u64 parent = MACHO_IO_ROOT_ENTRY_ID + 1;
	unsigned int nc = 0, ni = 0;
	int error;

	if (snap->bus.class) {
		error = macho_io_net_add_link(items, links, &snap->bus, snap, parent, provider);
		if (error)
			return error;
		parent = snap->bus.id;
		provider = snap->bus.class;
		if (snap->function.class) {
			error = macho_io_net_add_link(items, links, &snap->function, snap,
						      parent, provider);
			if (error)
				return error;
			parent = snap->function.id;
			provider = snap->function.class;
		}
	}
	ctrl = kzalloc_obj(*ctrl, GFP_KERNEL);
	netif = kzalloc_obj(*netif, GFP_KERNEL);
	if (!ctrl || !netif) {
		kfree(ctrl);
		kfree(netif);
		return -ENOMEM;
	}

	/* IOEthernetController / IO80211Controller. */
	ctrl->description.entry_id = ctrl_id;
	ctrl->description.parent_id = parent;
	ctrl->description.backend_kind = MACHO_PORT_IO_NET_SERVICE;
	ctrl->description.backend_cookie = (u32)snap->ifindex;
	strscpy(ctrl->name, snap->is_wifi ? "IO80211Controller" : "IOEthernetController",
		sizeof(ctrl->name));
	ctrl->description.name = ctrl->name;
	if (snap->is_wifi) {
		ctrl->classes[0] = "IO80211Controller";
		ctrl->classes[1] = "IOEthernetController";
		ctrl->classes[2] = "IONetworkController";
		ctrl->classes[3] = "IOService";
		ctrl->classes[4] = "IORegistryEntry";
		ctrl->classes[5] = "OSObject";
		ctrl->description.class_count = 6;
	} else {
		ctrl->classes[0] = "IOEthernetController";
		ctrl->classes[1] = "IONetworkController";
		ctrl->classes[2] = "IOService";
		ctrl->classes[3] = "IORegistryEntry";
		ctrl->classes[4] = "OSObject";
		ctrl->description.class_count = 5;
	}
	ctrl->description.classes = ctrl->classes;

	ctrl_props[nc++] = (struct macho_io_property){ .key = "IOClass", .text = ctrl->classes[0] };
	ctrl_props[nc++] = (struct macho_io_property){ .key = "IOProviderClass", .text = provider };
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOMACAddress", .type = IO_SERIALIZE_DATA,
		.text = (const char *)snap->mac, .length = ETH_ALEN,
	};
	ctrl_props[nc++] = (struct macho_io_property){ .key = "IOVendor", .text = "Linux" };
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOModel",
		.text = snap->driver[0] ? snap->driver :
			(snap->is_wifi ? "Linux 802.11 Wireless" : "Linux Ethernet"),
	};
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOLinkStatus", .type = IO_SERIALIZE_NUMBER,
		.number = snap->link_up ? 3ULL : 1ULL,
	};
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOLinkSpeed", .type = IO_SERIALIZE_NUMBER,
		.number = snap->is_wifi ? 300000000ULL : 1000000000ULL,
	};
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOMaxPacketSize", .type = IO_SERIALIZE_NUMBER,
		.number = (u64)snap->mtu + 18ULL,
	};
	ctrl_props[nc++] = (struct macho_io_property){
		.key = "IOMinPacketSize", .type = IO_SERIALIZE_NUMBER, .number = 64ULL,
	};
	ctrl->description.properties = ctrl->properties;
	ctrl->description.properties_size = macho_io_provider_properties(ctrl->properties, ctrl_props, nc);

	/* IOEthernetInterface / IO80211Interface leaf with BSD Name. */
	netif->description.entry_id = if_id;
	netif->description.parent_id = ctrl_id;
	netif->description.backend_kind = MACHO_PORT_IO_NET_SERVICE;
	netif->description.backend_cookie = (u32)snap->ifindex;
	strscpy(netif->name, snap->name, sizeof(netif->name));
	snprintf(netif->location, sizeof(netif->location), "%u", snap->unit);
	netif->description.name = netif->name;
	netif->description.location = netif->location;
	if (snap->is_wifi) {
		netif->classes[0] = "IO80211Interface";
		netif->classes[1] = "IOEthernetInterface";
		netif->classes[2] = "IONetworkInterface";
		netif->classes[3] = "IOService";
		netif->classes[4] = "IORegistryEntry";
		netif->classes[5] = "OSObject";
		netif->description.class_count = 6;
	} else {
		netif->classes[0] = "IOEthernetInterface";
		netif->classes[1] = "IONetworkInterface";
		netif->classes[2] = "IOService";
		netif->classes[3] = "IORegistryEntry";
		netif->classes[4] = "OSObject";
		netif->description.class_count = 5;
	}
	netif->description.classes = netif->classes;

	if_props[ni++] = (struct macho_io_property){ .key = "IOClass", .text = netif->classes[0] };
	if_props[ni++] = (struct macho_io_property){ .key = "IOProviderClass", .text = ctrl->classes[0] };
	if_props[ni++] = (struct macho_io_property){ .key = "BSD Name", .text = snap->name };
	if_props[ni++] = (struct macho_io_property){ .key = "IOInterfaceNamePrefix", .text = snap->prefix };
	if_props[ni++] = (struct macho_io_property){ .key = "IOInterfaceUnit", .number = snap->unit };
	if_props[ni++] = (struct macho_io_property){ .key = "IOInterfaceType", .number = 6 };
	if_props[ni++] = (struct macho_io_property){ .key = "IOMaxTransferUnit", .number = snap->mtu };
	if_props[ni++] = (struct macho_io_property){ .key = "IOMediaAddressLength", .number = ETH_ALEN };
	if_props[ni++] = (struct macho_io_property){ .key = "IOMediaHeaderLength", .number = 14 };
	if_props[ni++] = (struct macho_io_property){ .key = "IOInterfaceState", .number = 3 };
	if_props[ni++] = (struct macho_io_property){
		.key = "IOBuiltin", .type = IO_SERIALIZE_BOOLEAN, .number = snap->builtin,
	};
	if_props[ni++] = (struct macho_io_property){
		.key = "IOPrimaryInterface", .type = IO_SERIALIZE_BOOLEAN,
		.number = !strcmp(snap->name, "en0"),
	};
	if_props[ni++] = (struct macho_io_property){
		.key = "IOActive", .type = IO_SERIALIZE_BOOLEAN, .number = 1,
	};
	if_props[ni++] = (struct macho_io_property){ .key = "IOLocation", .text = "" };
	if (snap->is_wifi) {
		if_props[ni++] = (struct macho_io_property){ .key = "IOInterfaceName", .text = snap->name };
		if_props[ni++] = (struct macho_io_property){
			.key = "IO80211InterfaceRole", .text = "Infrastructure",
		};
	}
	netif->description.properties = netif->properties;
	netif->description.properties_size = macho_io_provider_properties(netif->properties, if_props, ni);

	list_add_tail(&ctrl->node, items);
	list_add_tail(&netif->node, items);
	return 0;
}

static DEFINE_SPINLOCK(macho_io_net_cache_lock);
static atomic64_t iokit_net_epoch = ATOMIC64_INIT(1);
static u64 macho_io_net_synced_epoch, macho_io_net_synced_fp;
static bool macho_io_net_synced, macho_io_net_notifier_ready;

static u64 macho_io_net_fingerprint(void)
{
	struct net_device *dev;
	u64 fp = 0x243f6a8885a308d3ULL;

	guard(rcu)();
	for_each_netdev_rcu(&init_net, dev) {
		bool link_up;
		u64 state;

		if ((dev->flags & IFF_LOOPBACK) || dev->type != ARPHRD_ETHER)
			continue;
		if (str_has_prefix(dev->name, "p2p-"))
			continue;
		link_up = netif_running(dev) && netif_carrier_ok(dev);
		state = ((u64)(u32)dev->ifindex << 32) ^
			(u64)(READ_ONCE(dev->mtu) ?: 1500U) ^
			(link_up ? BIT_ULL(63) : 0) ^
			(macho_netdev_is_wifi(dev) ? BIT_ULL(62) : 0);
		if (dev->addr_len >= ETH_ALEN) {
			u32 mac_hi = get_unaligned_le32(dev->dev_addr);
			u16 mac_lo = get_unaligned_le16(dev->dev_addr + 4);

			state ^= rol64(((u64)mac_lo << 32) | mac_hi, 17);
		}
		for (const char *p = dev->name; *p; p++)
			state = rol64(state, 5) ^ (u8)*p;
		fp = rol64(fp, 13) ^ state;
	}
	return fp;
}

static int macho_io_net_registry_refresh(void)
{
	struct macho_io_net_snap *snaps __free(kfree) = NULL;
	struct macho_io_net_gen *next_gens __free(kfree) = NULL;
	struct macho_io_net_links *links __free(kfree) = NULL;
	struct net_device *dev;
	unsigned int count = 0;
	u64 pre_epoch, pre_fp, post_epoch, post_fp;
	LIST_HEAD(items);
	int error = macho_io_providers_init();

	if (error)
		return error;
	if (READ_ONCE(macho_io_net_notifier_ready)) {
		pre_epoch = atomic64_read(&iokit_net_epoch);
		pre_fp = macho_io_net_fingerprint();
		if (pre_epoch == atomic64_read(&iokit_net_epoch)) {
			scoped_guard(spinlock, &macho_io_net_cache_lock) {
				if (macho_io_net_synced &&
				    macho_io_net_synced_epoch == pre_epoch &&
				    macho_io_net_synced_fp == pre_fp)
					return 0;
			}
		}
	}

	snaps = kcalloc(MACHO_IO_MAX_NET_DEVS, sizeof(*snaps), GFP_KERNEL);
	next_gens = kcalloc(MACHO_IO_MAX_NET_DEVS, sizeof(*next_gens), GFP_KERNEL);
	links = kzalloc_obj(*links, GFP_KERNEL);
	if (!snaps || !next_gens || !links)
		return -ENOMEM;

	macho_io_provider_lock(macho_io_net_provider);
	pre_epoch = atomic64_read(&iokit_net_epoch);
	pre_fp = macho_io_net_fingerprint();
	if (READ_ONCE(macho_io_net_notifier_ready) &&
	    pre_epoch == atomic64_read(&iokit_net_epoch)) {
		scoped_guard(spinlock, &macho_io_net_cache_lock) {
			if (macho_io_net_synced &&
			    macho_io_net_synced_epoch == pre_epoch &&
			    macho_io_net_synced_fp == pre_fp) {
				macho_io_provider_unlock(macho_io_net_provider);
				return 0;
			}
		}
	}

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		struct macho_io_net_snap *snap;
		struct device *parent;
		size_t len, split;

		if ((dev->flags & IFF_LOOPBACK) || dev->type != ARPHRD_ETHER)
			continue;
		if (str_has_prefix(dev->name, "p2p-"))
			continue;
		if (count >= MACHO_IO_MAX_NET_DEVS)
			break;
		snap = &snaps[count++];
		snap->ifindex = dev->ifindex;
		snap->mtu = READ_ONCE(dev->mtu) ?: 1500U;
		snap->is_wifi = macho_netdev_is_wifi(dev);
		snap->link_up = netif_running(dev) && netif_carrier_ok(dev);
		strscpy(snap->name, dev->name, sizeof(snap->name));
		len = strlen(snap->name);
		split = len;
		while (split > 0 && isdigit(snap->name[split - 1]))
			split--;
		if (split > 0 && split < len &&
		    !kstrtou32(snap->name + split, 10, &snap->unit)) {
			memcpy(snap->prefix, snap->name, split);
			snap->prefix[split] = '\0';
		} else {
			strscpy(snap->prefix, "en", sizeof(snap->prefix));
			snap->unit = (u32)dev->ifindex;
		}
		if (dev->addr_len >= ETH_ALEN) {
			memcpy(snap->mac, dev->dev_addr, ETH_ALEN);
		} else {
			snap->mac[0] = 0x02;
			put_unaligned_be32((u32)dev->ifindex, &snap->mac[2]);
		}
		parent = dev->dev.parent;
		if (parent && parent->driver && parent->driver->name)
			strscpy(snap->driver, parent->driver->name, sizeof(snap->driver));
		macho_io_net_origin(snap, parent);
	}
	rcu_read_unlock();

	for (unsigned int i = 0; i < count; i++) {
		u32 gen = macho_io_net_lookup_gen(snaps[i].ifindex, snaps[i].name,
						  snaps[i].is_wifi);

		next_gens[i].ifindex = snaps[i].ifindex;
		next_gens[i].gen = gen;
		next_gens[i].is_wifi = snaps[i].is_wifi;
		strscpy(next_gens[i].name, snaps[i].name, sizeof(next_gens[i].name));
		error = macho_io_net_add_one(&items, links, &snaps[i], gen);
		if (error)
			goto out;
	}
	error = macho_io_descriptions_commit(macho_io_net_provider, &items);
	if (!error) {
		memcpy(macho_io_net_gens, next_gens, count * sizeof(*next_gens));
		macho_io_net_gen_count = count;
		macho_io_net_links = *links;
		post_epoch = atomic64_read(&iokit_net_epoch);
		post_fp = macho_io_net_fingerprint();
		scoped_guard(spinlock, &macho_io_net_cache_lock) {
			if (READ_ONCE(macho_io_net_notifier_ready) &&
			    pre_epoch == post_epoch && pre_fp == post_fp) {
				macho_io_net_synced = true;
				macho_io_net_synced_epoch = post_epoch;
				macho_io_net_synced_fp = post_fp;
			} else {
				macho_io_net_synced = false;
			}
		}
	}
out:
	macho_io_descriptions_free(&items);
	macho_io_provider_unlock(macho_io_net_provider);
	return error;
}

static void macho_io_net_refresh_work(struct work_struct *work)
{
	if (smp_load_acquire(&macho_io_root_record))
		(void)macho_io_net_registry_refresh();
}

static DECLARE_WORK(macho_io_net_work, macho_io_net_refresh_work);

static int macho_io_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (!dev || !net_eq(dev_net(dev), &init_net) || (dev->flags & IFF_LOOPBACK))
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_REGISTER:
	case NETDEV_UNREGISTER:
	case NETDEV_CHANGENAME:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEMTU:
	case NETDEV_FEAT_CHANGE:
	case NETDEV_UP:
	case NETDEV_DOWN:
	case NETDEV_CHANGE:
		atomic64_inc(&iokit_net_epoch);
		if (smp_load_acquire(&macho_io_root_record))
			schedule_work(&macho_io_net_work);
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block macho_io_netdev_nb = {
	.notifier_call = macho_io_netdev_event,
};

static int __init macho_io_net_notifier_init(void)
{
	int err = register_netdevice_notifier(&macho_io_netdev_nb);

	if (!err)
		WRITE_ONCE(macho_io_net_notifier_ready, true);
	return err;
}
late_initcall(macho_io_net_notifier_init);
#else
static int macho_io_net_registry_refresh(void)
{
	return 0;
}
#endif

static u32 macho_io_audio_device_blob(u32 *buf, const struct macho_audio_engine_snap *snap)
{
	struct macho_io_property props[] = {
		{ .key = "IOClass", .text = "IOAudioDevice" },
		{ .key = "IOProviderClass", .text = "IOPlatformExpertDevice" },
		{ .key = "IOAudioDeviceName", .text = snap->device_name },
		{ .key = "IOAudioDeviceShortName", .text = snap->short_name },
		{ .key = "IOAudioDeviceManufacturerName", .text = snap->manufacturer },
		{ .key = "IOAudioDeviceModelID", .text = snap->model_id },
		{ .key = "IOAudioDeviceTransportType", .number = snap->transport_type },
		{ .key = "IOAudioDeviceCanBeDefaults", .number = snap->can_be_defaults },
	};

	return macho_io_provider_properties(buf, props, ARRAY_SIZE(props));
}

static u32 *macho_io_serialize_audio_rate_dict(u32 *p, u32 whole, u32 dict_flags)
{
	*p++ = IO_SERIALIZE_DICTIONARY | 2 | dict_flags;
	p = macho_io_serialize_key(p, "IOAudioSampleRateWholeNumber");
	p = macho_io_serialize_number(p, whole, 0);
	p = macho_io_serialize_key(p, "IOAudioSampleRateFraction");
	return macho_io_serialize_number(p, 0, IO_SERIALIZE_END);
}

static u32 macho_io_audio_engine_blob(u32 *buf, const struct macho_audio_engine_snap *snap)
{
	u32 *p = buf;

	*p++ = IO_SERIALIZE_MAGIC;
	*p++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 12;
	p = macho_io_serialize_key(p, "IOClass");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, "IOAudioEngine",
				    sizeof("IOAudioEngine") - 1);
	p = macho_io_serialize_key(p, "IOProviderClass");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, "IOAudioDevice",
				    sizeof("IOAudioDevice") - 1);
	p = macho_io_serialize_key(p, "IOUserClientClass");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, "IOAudioEngineUserClient",
				    sizeof("IOAudioEngineUserClient") - 1);
	p = macho_io_serialize_key(p, "IOAudioEngineGlobalUniqueID");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, snap->engine_uid,
				    strlen(snap->engine_uid));
	p = macho_io_serialize_key(p, "IOAudioEngineDescription");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, snap->device_name,
				    strlen(snap->device_name));
	p = macho_io_serialize_key(p, "IOAudioEngineState");
	p = macho_io_serialize_number(p, snap->state, 0);
	p = macho_io_serialize_key(p, "IOAudioSampleRate");
	p = macho_io_serialize_audio_rate_dict(p, snap->sample_rate, 0);
	p = macho_io_serialize_key(p, "IOAudioEngineNumSampleFramesPerBuffer");
	p = macho_io_serialize_number(p, snap->num_sample_frames, 0);
	p = macho_io_serialize_key(p, "IOAudioEngineSampleOffset");
	p = macho_io_serialize_number(p, snap->sample_offset, 0);
	p = macho_io_serialize_key(p, "IOAudioEngineInputSampleOffset");
	p = macho_io_serialize_number(p, snap->input_sample_offset, 0);
	p = macho_io_serialize_key(p, "IOAudioEngineOutputSampleLatency");
	p = macho_io_serialize_number(p, snap->output_latency, 0);
	p = macho_io_serialize_key(p, "IOAudioEngineInputSampleLatency");
	p = macho_io_serialize_number(p, snap->input_latency, IO_SERIALIZE_END);
	return (p - buf) * sizeof(*buf);
}

static u32 *macho_io_serialize_audio_format(u32 *p, const struct macho_audio_stream_snap *st,
					    u32 min_rate, u32 max_rate,
					    bool with_rates, u32 dict_flags)
{
	u32 bytes_per_packet = (st->bit_width / 8U) * st->channels;

	*p++ = IO_SERIALIZE_DICTIONARY | (with_rates ? 14 : 12) | dict_flags;
	p = macho_io_serialize_key(p, "IOAudioStreamNumChannels");
	p = macho_io_serialize_number(p, st->channels, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamSampleFormat");
	p = macho_io_serialize_number(p, st->sample_format, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamNumericRepresentation");
	p = macho_io_serialize_number(p, st->numeric_rep, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamBitDepth");
	p = macho_io_serialize_number(p, st->bit_depth, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamBitWidth");
	p = macho_io_serialize_number(p, st->bit_width, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamAlignment");
	p = macho_io_serialize_number(p, 0, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamByteOrder");
	p = macho_io_serialize_number(p, 1, 0); /* kIOAudioStreamByteOrderLittleEndian */
	p = macho_io_serialize_key(p, "IOAudioStreamIsMixable");
	p = macho_io_serialize_number(p, 1, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamDriverTag");
	p = macho_io_serialize_number(p, 0, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamFormatFlags");
	p = macho_io_serialize_number(p, 0, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamFramesPerPacket");
	p = macho_io_serialize_number(p, 1, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamBytesPerPacket");
	p = macho_io_serialize_number(p, bytes_per_packet, with_rates ? 0 : IO_SERIALIZE_END);
	if (with_rates) {
		p = macho_io_serialize_key(p, "IOAudioStreamMinimumSampleRate");
		p = macho_io_serialize_audio_rate_dict(p, min_rate, 0);
		p = macho_io_serialize_key(p, "IOAudioStreamMaximumSampleRate");
		p = macho_io_serialize_audio_rate_dict(p, max_rate, IO_SERIALIZE_END);
	}
	return p;
}

static u32 macho_io_audio_stream_blob(u32 *buf, const struct macho_audio_stream_snap *st)
{
	u32 *p = buf;
	u32 rc = st->rate_count ?: 1U;

	*p++ = IO_SERIALIZE_MAGIC;
	*p++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 10;
	p = macho_io_serialize_key(p, "IOClass");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, "IOAudioStream",
				    sizeof("IOAudioStream") - 1);
	p = macho_io_serialize_key(p, "IOProviderClass");
	p = macho_io_serialize_text(p, IO_SERIALIZE_STRING, "IOAudioEngine",
				    sizeof("IOAudioEngine") - 1);
	p = macho_io_serialize_key(p, "IOAudioStreamID");
	p = macho_io_serialize_number(p, st->stream_id, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamDirection");
	p = macho_io_serialize_number(p, st->direction, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamStartingChannelID");
	p = macho_io_serialize_number(p, 1, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamStartingChannelNumber");
	p = macho_io_serialize_number(p, 1, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamAvailable");
	p = macho_io_serialize_number(p, 1, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamTerminalType");
	p = macho_io_serialize_number(p, st->terminal_type, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamFormat");
	p = macho_io_serialize_audio_format(p, st, 0, 0, false, 0);
	p = macho_io_serialize_key(p, "IOAudioStreamAvailableFormats");
	*p++ = IO_SERIALIZE_ARRAY | rc | IO_SERIALIZE_END;
	for (u32 r = 0; r < rc; r++) {
		u32 rate = r < st->rate_count ? st->rates[r] : 48000U;

		p = macho_io_serialize_audio_format(p, st, rate, rate, true,
						    r + 1 == rc ? IO_SERIALIZE_END : 0);
	}
	return (p - buf) * sizeof(*buf);
}

static u32 macho_io_audio_control_blob(u32 *buf, const struct macho_audio_control_snap *ctl)
{
	bool is_level = ctl->type == MACHO_AUDIO_CTL_TYPE_LEVEL;
	const char *cls = is_level ? "IOAudioLevelControl" : "IOAudioToggleControl";
	struct macho_io_property props[16] = {};
	unsigned int n = 0;

	props[n++] = (struct macho_io_property){ .key = "IOClass", .text = cls };
	props[n++] = (struct macho_io_property){ .key = "IOProviderClass", .text = "IOAudioEngine" };
	props[n++] = (struct macho_io_property){ .key = "IOUserClientClass", .text = "IOAudioControlUserClient" };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlType", .number = ctl->type };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlSubType", .number = ctl->subtype };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlUsage", .number = ctl->usage };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlID", .number = ctl->control_id };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlChannelID", .number = ctl->channel_id };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlChannelNumber", .number = ctl->channel_number };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlChannelName", .text = "All Channels" };
	props[n++] = (struct macho_io_property){ .key = "IOAudioControlValue", .number = (u32)ctl->value };
	if (is_level) {
		props[n++] = (struct macho_io_property){
			.key = "IOAudioLevelControlMinValue", .number = (u32)ctl->min_value,
		};
		props[n++] = (struct macho_io_property){
			.key = "IOAudioLevelControlMaxValue", .number = (u32)ctl->max_value,
		};
		props[n++] = (struct macho_io_property){
			.key = "IOAudioLevelControlMinDB", .number = (u32)ctl->min_db_fixed,
		};
		props[n++] = (struct macho_io_property){
			.key = "IOAudioLevelControlMaxDB", .number = (u32)ctl->max_db_fixed,
		};
	}
	return macho_io_provider_properties(buf, props, n);
}

static int macho_io_audio_add_one(struct list_head *items, const struct macho_audio_engine_snap *snap)
{
	const u64 dev_id = MACHO_IO_AUDIO_ID_BASE + snap->device_cookie;
	const u64 eng_id = MACHO_IO_AUDIO_ID_BASE + snap->engine_cookie;
	struct macho_io_description_item *dev, *eng;

	dev = kzalloc_obj(*dev, GFP_KERNEL);
	eng = kzalloc_obj(*eng, GFP_KERNEL);
	if (!dev || !eng) {
		kfree(dev);
		kfree(eng);
		return -ENOMEM;
	}

	dev->description.entry_id = dev_id;
	dev->description.parent_id = MACHO_IO_ROOT_ENTRY_ID + 1;
	dev->description.backend_kind = MACHO_PORT_IO_AUDIO_DEVICE;
	dev->description.backend_cookie = snap->device_cookie;
	strscpy(dev->name, snap->short_name[0] ? snap->short_name : "IOAudioDevice",
		sizeof(dev->name));
	snprintf(dev->location, sizeof(dev->location), "%llx", snap->device_cookie);
	dev->description.name = dev->name;
	dev->description.location = dev->location;
	dev->classes[0] = "IOAudioDevice";
	dev->classes[1] = "IOService";
	dev->classes[2] = "IORegistryEntry";
	dev->classes[3] = "OSObject";
	dev->description.classes = dev->classes;
	dev->description.class_count = 4;
	dev->description.properties = dev->properties;
	dev->description.properties_size = macho_io_audio_device_blob(dev->properties, snap);
	list_add_tail(&dev->node, items);

	eng->description.entry_id = eng_id;
	eng->description.parent_id = dev_id;
	eng->description.backend_kind = MACHO_PORT_IO_AUDIO_ENGINE;
	eng->description.backend_cookie = snap->engine_cookie;
	strscpy(eng->name, "IOAudioEngine", sizeof(eng->name));
	strscpy(eng->location, "0", sizeof(eng->location));
	eng->description.name = eng->name;
	eng->description.location = eng->location;
	eng->classes[0] = "IOAudioEngine";
	eng->classes[1] = "IOService";
	eng->classes[2] = "IORegistryEntry";
	eng->classes[3] = "OSObject";
	eng->description.classes = eng->classes;
	eng->description.class_count = 4;
	eng->description.properties = eng->properties;
	eng->description.properties_size = macho_io_audio_engine_blob(eng->properties, snap);
	list_add_tail(&eng->node, items);

	for (u32 i = 0; i < snap->stream_count; i++) {
		const struct macho_audio_stream_snap *st = &snap->streams[i];
		struct macho_io_description_item *item = kzalloc_obj(*item, GFP_KERNEL);

		if (!item)
			return -ENOMEM;
		item->description.entry_id = MACHO_IO_AUDIO_ID_BASE + st->cookie;
		item->description.parent_id = eng_id;
		item->description.backend_kind = MACHO_PORT_IO_AUDIO_STREAM;
		item->description.backend_cookie = st->cookie;
		strscpy(item->name, "IOAudioStream", sizeof(item->name));
		snprintf(item->location, sizeof(item->location), "%u", st->stream_id);
		item->description.name = item->name;
		item->description.location = item->location;
		item->classes[0] = "IOAudioStream";
		item->classes[1] = "IOService";
		item->classes[2] = "IORegistryEntry";
		item->classes[3] = "OSObject";
		item->description.classes = item->classes;
		item->description.class_count = 4;
		item->description.properties = item->properties;
		item->description.properties_size = macho_io_audio_stream_blob(item->properties, st);
		list_add_tail(&item->node, items);
	}

	for (u32 i = 0; i < snap->control_count; i++) {
		const struct macho_audio_control_snap *ctl = &snap->controls[i];
		bool is_level = ctl->type == MACHO_AUDIO_CTL_TYPE_LEVEL;
		const char *cls = is_level ? "IOAudioLevelControl" : "IOAudioToggleControl";
		struct macho_io_description_item *item = kzalloc_obj(*item, GFP_KERNEL);

		if (!item)
			return -ENOMEM;
		item->description.entry_id = MACHO_IO_AUDIO_ID_BASE + ctl->cookie;
		item->description.parent_id = eng_id;
		item->description.backend_kind = MACHO_PORT_IO_AUDIO_CONTROL;
		item->description.backend_cookie = ctl->cookie;
		strscpy(item->name, cls, sizeof(item->name));
		snprintf(item->location, sizeof(item->location), "%u", ctl->control_id);
		item->description.name = item->name;
		item->description.location = item->location;
		item->classes[0] = cls;
		item->classes[1] = "IOAudioControl";
		item->classes[2] = "IOService";
		item->classes[3] = "IORegistryEntry";
		item->classes[4] = "OSObject";
		item->description.classes = item->classes;
		item->description.class_count = 5;
		item->description.properties = item->properties;
		item->description.properties_size = macho_io_audio_control_blob(item->properties, ctl);
		list_add_tail(&item->node, items);
	}
	return 0;
}

static u64 macho_io_audio_last_gen;

static int macho_io_audio_registry_refresh(bool force)
{
	struct macho_audio_engine_snap *snaps __free(kfree) = NULL;
	LIST_HEAD(items);
	u64 gen;
	int count, error = macho_io_providers_init();

	if (error)
		return error;
	gen = macho_audio_topology_generation();
	if (!force && READ_ONCE(macho_io_audio_last_gen) == gen)
		return 0;

	snaps = kcalloc(MACHO_AUDIO_MAX_ENGINES, sizeof(*snaps), GFP_KERNEL);
	if (!snaps)
		return -ENOMEM;

	macho_io_provider_lock(macho_io_audio_provider);
	gen = macho_audio_topology_generation();
	if (!force && macho_io_audio_last_gen == gen) {
		macho_io_provider_unlock(macho_io_audio_provider);
		return 0;
	}
	count = macho_audio_snapshot(snaps, MACHO_AUDIO_MAX_ENGINES);
	if (count < 0) {
		error = count;
		goto out;
	}
	for (int i = 0; i < count; i++) {
		error = macho_io_audio_add_one(&items, &snaps[i]);
		if (error)
			goto out;
	}
	error = macho_io_descriptions_commit(macho_io_audio_provider, &items);
	if (!error)
		WRITE_ONCE(macho_io_audio_last_gen, gen);
out:
	macho_io_descriptions_free(&items);
	macho_io_provider_unlock(macho_io_audio_provider);
	return error;
}

void macho_io_notify_audio_topology(void)
{
	if (READ_ONCE(macho_io_root_record))
		(void)macho_io_audio_registry_refresh(true);
}

static int macho_io_registry_refresh(void)
{
	int error = macho_io_providers_init();

	if (!error)
		error = macho_io_platform_registry_refresh();
	if (!error)
		error = macho_amfi_iokit_register_service(MACHO_IO_RESOURCES_ENTRY_ID,
							  MACHO_PORT_IO_AMFI_SERVICE);
	if (!error)
		error = macho_aks_iokit_register_service(MACHO_IO_RESOURCES_ENTRY_ID,
							 MACHO_PORT_IO_AKS_SERVICE);
	if (!error)
		error = macho_acm_iokit_register_service(MACHO_IO_RESOURCES_ENTRY_ID,
							 MACHO_PORT_IO_ACM_SERVICE);
	if (!error)
		error = macho_diskimage_ensure_controller();
	if (!error)
		error = macho_io_media_registry_refresh();
	if (!error)
		error = macho_io_net_registry_refresh();
	if (!error)
		error = macho_io_audio_registry_refresh(false);
	return error;
}

struct macho_io_ser_index {
	const u32 *words;
	u32 total_words;
	u32 *tags;
	u32 *end_word;
	u32 tag_count;
};

static u32 macho_io_ser_resolve(const struct macho_io_ser_index *idx, u32 pos)
{
	u32 head = idx->words[pos];

	if ((head & IO_SERIALIZE_TYPE_MASK) == IO_SERIALIZE_OBJECT)
		return idx->tags[head & IO_SERIALIZE_LENGTH_MASK];
	return pos;
}

static bool macho_io_ser_extract_text(const struct macho_io_ser_index *idx, u32 pos,
				      const char **out_str, size_t *out_len)
{
	u32 head, type, len;
	const char *str;

	pos = macho_io_ser_resolve(idx, pos);
	head = idx->words[pos];
	type = head & IO_SERIALIZE_TYPE_MASK;
	len = head & IO_SERIALIZE_LENGTH_MASK;
	str = (const char *)&idx->words[pos + 1];
	if (type == IO_SERIALIZE_SYMBOL) {
		*out_str = str;
		*out_len = len - 1;
		return true;
	}
	if (type == IO_SERIALIZE_STRING) {
		if (len && !str[len - 1])
			len--;
		*out_str = str;
		*out_len = len;
		return true;
	}
	return false;
}

static u32 macho_io_index_node(struct macho_io_ser_index *idx, u32 *cursor,
			       bool expect_end, unsigned int depth)
{
	u32 pos = *cursor;
	u32 head, type, len, words;

	if (depth > 16 || pos >= idx->total_words)
		return MACHO_IO_BAD_ARGUMENT;
	head = idx->words[pos];
	if (!!(head & IO_SERIALIZE_END) != expect_end)
		return MACHO_IO_BAD_ARGUMENT;
	type = head & IO_SERIALIZE_TYPE_MASK;
	len = head & IO_SERIALIZE_LENGTH_MASK;
	*cursor = pos + 1;

	if (type == IO_SERIALIZE_OBJECT) {
		if (len >= idx->tag_count || !idx->end_word[idx->tags[len]])
			return MACHO_IO_BAD_ARGUMENT;
		idx->end_word[pos] = *cursor;
		return KERN_SUCCESS;
	}

	idx->tags[idx->tag_count++] = pos;
	if (type == IO_SERIALIZE_BOOLEAN) {
		if (len > 1)
			return MACHO_IO_BAD_ARGUMENT;
		idx->end_word[pos] = *cursor;
		return KERN_SUCCESS;
	}
	switch (type) {
	case IO_SERIALIZE_DICTIONARY:
		if (len > (idx->total_words - *cursor) / 2)
			return MACHO_IO_BAD_ARGUMENT;
		for (u32 i = 0; i < len; i++) {
			u32 key_pos = *cursor, key_target, key_type, ret;

			ret = macho_io_index_node(idx, cursor, false, depth + 1);
			if (ret)
				return ret;
			key_target = macho_io_ser_resolve(idx, key_pos);
			key_type = idx->words[key_target] & IO_SERIALIZE_TYPE_MASK;
			if (key_type != IO_SERIALIZE_SYMBOL && key_type != IO_SERIALIZE_STRING)
				return MACHO_IO_BAD_ARGUMENT;
			ret = macho_io_index_node(idx, cursor, i + 1 == len, depth + 1);
			if (ret)
				return ret;
		}
		break;
	case IO_SERIALIZE_ARRAY:
	case IO_SERIALIZE_SET:
		if (len > idx->total_words - *cursor)
			return MACHO_IO_BAD_ARGUMENT;
		for (u32 i = 0; i < len; i++) {
			u32 ret = macho_io_index_node(idx, cursor, i + 1 == len, depth + 1);

			if (ret)
				return ret;
		}
		break;
	case IO_SERIALIZE_NUMBER:
		if ((len != 8 && len != 16 && len != 31 && len != 32 &&
		     len != 63 && len != 64) ||
		    idx->total_words - *cursor < 2)
			return MACHO_IO_BAD_ARGUMENT;
		*cursor += 2;
		break;
	case IO_SERIALIZE_SYMBOL: {
		const char *str = (const char *)&idx->words[*cursor];

		words = DIV_ROUND_UP(len, sizeof(u32));
		if (!len || idx->total_words - *cursor < words ||
		    strnlen(str, len) != len - 1)
			return MACHO_IO_BAD_ARGUMENT;
		*cursor += words;
		break;
	}
	case IO_SERIALIZE_STRING: {
		const char *str = (const char *)&idx->words[*cursor];
		u32 text_len = len;

		words = DIV_ROUND_UP(len, sizeof(u32));
		if (idx->total_words - *cursor < words)
			return MACHO_IO_BAD_ARGUMENT;
		if (text_len && !str[text_len - 1])
			text_len--;
		if (memchr(str, 0, text_len))
			return MACHO_IO_BAD_ARGUMENT;
		*cursor += words;
		break;
	}
	case IO_SERIALIZE_DATA:
		words = DIV_ROUND_UP(len, sizeof(u32));
		if (idx->total_words - *cursor < words)
			return MACHO_IO_BAD_ARGUMENT;
		*cursor += words;
		break;
	default:
		return MACHO_IO_BAD_ARGUMENT;
	}
	idx->end_word[pos] = *cursor;
	return KERN_SUCCESS;
}

static int macho_io_check_set_properties_sandbox(enum macho_port_kind kind,
						 u32 uc_type,
						 struct macho_io_service *record,
						 const void *data, u32 size)
{
	const char *classes[MACHO_IO_MAX_CLASS_CHAIN];
	struct macho_io_lineage lin = {};
	size_t nclasses, checked = 0;
	bool is_nvram = (kind == MACHO_PORT_IO_NVRAM);
	int err = 0;

	nclasses = macho_io_fill_set_prop_classes(kind, uc_type, record,
						  classes, &lin);

	if (size >= 2 * sizeof(u32) && IS_ALIGNED(size, sizeof(u32)) &&
	    ((const u8 *)data)[0] == IO_SERIALIZE_MAGIC) {
		u32 total_words = size / sizeof(u32);
		u32 *tags __free(kvfree) = kvcalloc(total_words, sizeof(*tags),
						    GFP_KERNEL_ACCOUNT);
		u32 *end_word __free(kvfree) = kvcalloc(total_words,
							sizeof(*end_word),
							GFP_KERNEL_ACCOUNT);
		struct macho_io_ser_index idx = {};
		u32 cursor = 1, root_pos, head, dcount, cur;

		if (!tags || !end_word) {
			err = -ENOMEM;
			goto out;
		}
		idx.words = data;
		idx.total_words = total_words;
		idx.tags = tags;
		idx.end_word = end_word;
		if (macho_io_index_node(&idx, &cursor, true, 0) ||
		    cursor != total_words) {
			err = -EINVAL;
			goto out;
		}
		root_pos = macho_io_ser_resolve(&idx, 1);
		head = idx.words[root_pos];
		if ((head & IO_SERIALIZE_TYPE_MASK) == IO_SERIALIZE_DICTIONARY) {
			dcount = head & IO_SERIALIZE_LENGTH_MASK;
			cur = root_pos + 1;
			for (u32 i = 0; i < dcount; i++) {
				const char *k = NULL;
				size_t klen = 0;
				u32 key_raw = cur;
				u32 val_raw = idx.end_word[key_raw];
				char *kcopy;
				int sberr;

				cur = idx.end_word[val_raw];
				if (!macho_io_ser_extract_text(&idx, key_raw,
							       &k, &klen))
					continue;
				kcopy = kmemdup_nul(k, klen, GFP_KERNEL);
				if (!kcopy) {
					err = -ENOMEM;
					goto out;
				}
				checked++;
				sberr = macho_sandbox_check_iokit_set_prop(
					classes, nclasses,
					lin.classes, lin.count,
					kcopy, is_nvram);
				kfree(kcopy);
				if (sberr) {
					err = -EPERM;
					goto out;
				}
			}
		}
	} else {
		struct macho_plist_xml xml = {};
		const struct macho_plist_xml_node *root;
		int perr = macho_plist_xml_parse(&xml, data, size);

		if (perr) {
			macho_plist_xml_destroy(&xml);
			err = perr == -ENOMEM ? -ENOMEM : -EINVAL;
			goto out;
		}
		root = macho_plist_xml_resolve(xml.root);
		if (root && root->type == MACHO_PLIST_XML_DICT) {
			const struct macho_plist_xml_node *kn;

			for (kn = root->child; kn && kn->next;
			     kn = kn->next->next) {
				const struct macho_plist_xml_node *rk =
					macho_plist_xml_resolve(kn);
				char *kcopy;
				int sberr;

				if (!rk || !rk->text)
					continue;
				kcopy = kmemdup_nul(rk->text, rk->text_len,
						    GFP_KERNEL);
				if (!kcopy) {
					err = -ENOMEM;
					break;
				}
				checked++;
				sberr = macho_sandbox_check_iokit_set_prop(
					classes, nclasses,
					lin.classes, lin.count,
					kcopy, is_nvram);
				kfree(kcopy);
				if (sberr) {
					err = -EPERM;
					break;
				}
			}
		}
		macho_plist_xml_destroy(&xml);
		if (err)
			goto out;
	}

	if (!checked &&
	    macho_sandbox_check_iokit_set_prop(classes, nclasses,
					       lin.classes, lin.count,
					       NULL, is_nvram))
		err = -EPERM;
out:
	macho_io_lineage_release(&lin);
	return err;
}

struct macho_io_kv {
	const char *key, *val;
};

static bool macho_io_kv_dict_matches(const struct macho_io_ser_index *idx, u32 dict_pos,
				     const struct macho_io_kv *pairs, unsigned int pair_count)
{
	u32 head = idx->words[dict_pos];
	u32 count = head & IO_SERIALIZE_LENGTH_MASK;
	u32 cur = dict_pos + 1;

	if ((head & IO_SERIALIZE_TYPE_MASK) != IO_SERIALIZE_DICTIONARY)
		return false;
	for (u32 i = 0; i < count; i++) {
		const char *k, *v;
		size_t klen, vlen;
		bool found = false;
		u32 key_raw = cur;
		u32 val_raw = idx->end_word[key_raw];

		cur = idx->end_word[val_raw];
		if (!macho_io_ser_extract_text(idx, key_raw, &k, &klen) ||
		    !macho_io_ser_extract_text(idx, val_raw, &v, &vlen))
			return false;
		for (unsigned int j = 0; j < pair_count; j++) {
			if (strlen(pairs[j].key) == klen && !memcmp(pairs[j].key, k, klen)) {
				if (strlen(pairs[j].val) != vlen || memcmp(pairs[j].val, v, vlen))
					return false;
				found = true;
				break;
			}
		}
		if (!found)
			return false;
	}
	return true;
}

static bool macho_io_property_value_matches(const struct macho_io_ser_index *idx,
					    const struct macho_io_property *prop,
					    u32 val_pos)
{
	u32 head = idx->words[val_pos];
	u32 type = head & IO_SERIALIZE_TYPE_MASK;
	u32 len = head & IO_SERIALIZE_LENGTH_MASK;

	switch (prop->type) {
	case IO_SERIALIZE_DATA:
		return type == IO_SERIALIZE_DATA && len == prop->length &&
		       !memcmp(&idx->words[val_pos + 1], prop->text, len);
	case IO_SERIALIZE_BOOLEAN:
		return type == IO_SERIALIZE_BOOLEAN && len == !!prop->number;
	case IO_SERIALIZE_NUMBER:
		return type == IO_SERIALIZE_NUMBER &&
		       ((u64)idx->words[val_pos + 1] |
			((u64)idx->words[val_pos + 2] << 32)) == prop->number;
	case MACHO_IO_PROPERTY_MEDIA_ICON: {
		const struct macho_io_kv pairs[] = {
			{ "CFBundleIdentifier", "com.apple.iokit.IOStorageFamily" },
			{ "IOBundleResourceFile", "Internal.icns" },
		};
		return macho_io_kv_dict_matches(idx, val_pos, pairs, ARRAY_SIZE(pairs));
	}
	case MACHO_IO_PROPERTY_DEVICE_CHARACTERISTICS: {
		const struct macho_io_kv pairs[] = {
			{ "Vendor Name", "Linux" },
			{ "Product Name", prop->text ?: "" },
			{ "Product Revision Level", "1.0" },
			{ "Medium Type", "Solid State" },
		};
		return macho_io_kv_dict_matches(idx, val_pos, pairs, ARRAY_SIZE(pairs));
	}
	case MACHO_IO_PROPERTY_PROTOCOL_CHARACTERISTICS: {
		const char *interconnect = "SATA";

		if (prop->text) {
			if (!strncmp(prop->text, "nvme", 4))
				interconnect = "PCI-Express";
			else if (!strncmp(prop->text, "dm-", 3))
				interconnect = "Virtual Interface";
			else if (prop->number && !strncmp(prop->text, "sd", 2))
				interconnect = "USB";
		}
		const struct macho_io_kv pairs[] = {
			{ "Physical Interconnect", interconnect },
			{ "Physical Interconnect Location", prop->number ? "External" : "Internal" },
		};
		return macho_io_kv_dict_matches(idx, val_pos, pairs, ARRAY_SIZE(pairs));
	}
	case MACHO_IO_PROPERTY_APFS_ROLE: {
		const char *v;
		size_t vlen;

		if (!prop->text || !*prop->text)
			return type == IO_SERIALIZE_ARRAY && len == 0;
		return type == IO_SERIALIZE_ARRAY && len == 1 &&
		       macho_io_ser_extract_text(idx, val_pos + 1, &v, &vlen) &&
		       strlen(prop->text) == vlen && !memcmp(prop->text, v, vlen);
	}
	case 0:
		if (prop->text) {
			const char *v;
			size_t vlen;

			return macho_io_ser_extract_text(idx, val_pos, &v, &vlen) &&
			       strlen(prop->text) == vlen && !memcmp(prop->text, v, vlen);
		}
		return type == IO_SERIALIZE_NUMBER &&
		       ((u64)idx->words[val_pos + 1] |
			((u64)idx->words[val_pos + 2] << 32)) == prop->number;
	default:
		return false;
	}
}

struct macho_io_match_ctx {
	enum macho_port_kind kind;
	const struct macho_hid_pointer_info *pointer;
	struct macho_io_property_set props;
	char name[256];
	u64 entry_id;
};

static bool macho_io_name_matches_target(const struct macho_io_match_ctx *target,
					 const char *s, size_t slen)
{
	return (strlen(target->name) == slen && !memcmp(target->name, s, slen)) ||
	       macho_io_entry_conforms_to(target->kind, target->pointer, s, slen);
}

static bool macho_io_dict_matches(const struct macho_io_ser_index *idx,
				  const struct macho_io_match_ctx *target,
				  u32 dict_pos, bool passive, unsigned int depth)
{
	u32 head = idx->words[dict_pos];
	u32 count = head & IO_SERIALIZE_LENGTH_MASK;
	u32 cur = dict_pos + 1;

	if (depth > 16 || (head & IO_SERIALIZE_TYPE_MASK) != IO_SERIALIZE_DICTIONARY)
		return false;

	for (u32 i = 0; i < count; i++) {
		const char *key, *v;
		size_t key_len, vlen;
		u32 key_raw = cur;
		u32 val_raw = idx->end_word[key_raw];
		u32 val_pos = macho_io_ser_resolve(idx, val_raw);
		u32 val_type = idx->words[val_pos] & IO_SERIALIZE_TYPE_MASK;
		u32 val_len = idx->words[val_pos] & IO_SERIALIZE_LENGTH_MASK;
		const struct macho_io_property *prop = NULL;

		cur = idx->end_word[val_raw];
		if (!macho_io_ser_extract_text(idx, key_raw, &key, &key_len))
			return false;

		if (passive) {
			if (key_len == sizeof("IOProviderClass") - 1 &&
			    !memcmp(key, "IOProviderClass", key_len)) {
				if (!macho_io_ser_extract_text(idx, val_pos, &v, &vlen) ||
				    !macho_io_entry_conforms_to(target->kind, target->pointer,
								v, vlen))
					return false;
				continue;
			}
			if (key_len == sizeof("IONameMatch") - 1 &&
			    !memcmp(key, "IONameMatch", key_len)) {
				if (macho_io_ser_extract_text(idx, val_pos, &v, &vlen)) {
					if (!macho_io_name_matches_target(target, v, vlen))
						return false;
					continue;
				}
				if (val_type == IO_SERIALIZE_ARRAY || val_type == IO_SERIALIZE_SET) {
					u32 elem = val_pos + 1;
					bool any = false;

					for (u32 j = 0; j < val_len; j++) {
						if (macho_io_ser_extract_text(idx, elem, &v, &vlen) &&
						    macho_io_name_matches_target(target, v, vlen)) {
							any = true;
							break;
						}
						elem = idx->end_word[elem];
					}
					if (!any)
						return false;
					continue;
				}
				return false;
			}
			if (key_len == sizeof("IOPropertyMatch") - 1 &&
			    !memcmp(key, "IOPropertyMatch", key_len)) {
				if (val_type == IO_SERIALIZE_DICTIONARY) {
					if (!macho_io_dict_matches(idx, target, val_pos,
								   false, depth + 1))
						return false;
					continue;
				}
				if (val_type == IO_SERIALIZE_ARRAY || val_type == IO_SERIALIZE_SET) {
					u32 elem = val_pos + 1;
					bool any = false;

					for (u32 j = 0; j < val_len; j++) {
						u32 epos = macho_io_ser_resolve(idx, elem);

						if (macho_io_dict_matches(idx, target, epos,
									  false, depth + 1)) {
							any = true;
							break;
						}
						elem = idx->end_word[elem];
					}
					if (!any)
						return false;
					continue;
				}
				return false;
			}
			if (key_len == sizeof("IORegistryEntryID") - 1 &&
			    !memcmp(key, "IORegistryEntryID", key_len)) {
				if (val_type != IO_SERIALIZE_NUMBER ||
				    ((u64)idx->words[val_pos + 1] |
				     ((u64)idx->words[val_pos + 2] << 32)) != target->entry_id)
					return false;
				continue;
			}
		}

		for (unsigned int j = 0; j < target->props.count; j++) {
			if (strlen(target->props.items[j].key) == key_len &&
			    !memcmp(target->props.items[j].key, key, key_len)) {
				prop = &target->props.items[j];
				break;
			}
		}
		if (!prop || !macho_io_property_value_matches(idx, prop, val_pos))
			return false;
	}
	return true;
}

static int macho_io_match_property_table(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 u32 size, enum macho_port_kind kind, u64 cookie,
					 const struct macho_fb_snapshot *fb,
					 const struct macho_hid_pointer_info *pointer,
					 const struct macho_io_media *media)
{
	const s32 id = MIG_IO_MATCH_PROPERTY_TABLE_BIN;
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 length;
	} request;
	struct {
		struct macho_mig_result result;
		u32 matches;
	} reply = {};
	u32 *data __free(kfree) = NULL;
	u32 *tags __free(kfree) = NULL;
	u32 *end_word __free(kfree) = NULL;
	struct macho_io_match_ctx *target __free(kfree) = NULL;
	struct macho_io_ser_index idx = {};
	u32 total_words, cursor = 1, ret;

	static_assert(sizeof(request) == 36);
	static_assert(sizeof(reply) == 40);

	if (size < sizeof(request) || size > sizeof(request) + MACHO_IO_STRUCT_INBAND_MAX)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.length > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != sizeof(request) + ALIGN(request.length, sizeof(u32)))
		return MACH_SEND_INVALID_HEADER;
	if (request.length < 2 * sizeof(u32) || !IS_ALIGNED(request.length, sizeof(u32)))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);

	data = macho_rpc_memdup(rpc, sizeof(request), request.length);
	if (IS_ERR(data)) {
		long err = PTR_ERR(data);

		data = NULL;
		if (err == -EFAULT)
			return MACH_SEND_INVALID_DATA;
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);
	}
	total_words = request.length / sizeof(*data);
	tags = kcalloc(total_words, sizeof(*tags), GFP_KERNEL_ACCOUNT);
	end_word = kcalloc(total_words, sizeof(*end_word), GFP_KERNEL_ACCOUNT);
	target = kzalloc_obj(*target, GFP_KERNEL_ACCOUNT);
	if (!tags || !end_word || !target)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NO_MEMORY);

	if (data[0] != IO_SERIALIZE_MAGIC ||
	    (data[1] & IO_SERIALIZE_TYPE_MASK) != IO_SERIALIZE_DICTIONARY)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);

	idx.words = data;
	idx.total_words = total_words;
	idx.tags = tags;
	idx.end_word = end_word;
	ret = macho_io_index_node(&idx, &cursor, true, 0);
	if (ret || cursor != total_words)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);

	target->kind = kind;
	target->pointer = pointer;
	macho_io_fill_property_set(&target->props, kind, fb, pointer, media);
	macho_io_entry_name(target->name, sizeof(target->name), kind, fb, pointer, media);
	target->entry_id = macho_io_entry_id_value(kind, cookie, fb, pointer, media);
	reply.matches = macho_io_dict_matches(&idx, target, 1, true, 0);

	reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_conforms_to(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       u32 size, enum macho_port_kind kind,
			       const struct macho_hid_pointer_info *pointer,
			       const struct macho_io_media *media)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 offset, length;
		char name[128];
	} request;
	struct {
		struct macho_mig_result result;
		u32 conforms;
	} reply = {};
	const u32 prefix = offsetof(typeof(request), name);

	if (size < prefix || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.offset || !request.length || request.length > sizeof(request.name) ||
	    size != prefix + ALIGN(request.length, sizeof(u32)) ||
	    strnlen(request.name, request.length) != request.length - 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONFORMS_TO, KERN_INVALID_ARGUMENT);

	if (media && kind == MACHO_PORT_IO_MEDIA && media->is_apfs_volume &&
	    !strcmp(request.name, "AppleAPFSVolume"))
		reply.conforms = true;
	else
		reply.conforms = macho_io_entry_conforms_to(kind, pointer, request.name,
							    request.length - 1);
	reply.result.header = macho_reply_header(rpc, MIG_IO_CONFORMS_TO, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_get_superclass(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 offset, length;
		char name[128];
	} request;
	struct macho_io_string reply = {};
	const u32 prefix = offsetof(typeof(request), name);
	u32 result;
	int error;

	if (size < prefix || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.offset || !request.length || request.length > sizeof(request.name) ||
	    size != prefix + ALIGN(request.length, sizeof(u32)) ||
	    strnlen(request.name, request.length) != request.length - 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_GET_SUPERCLASS, MACHO_IO_BAD_ARGUMENT);

	error = macho_io_registry_refresh();
	if (error)
		return macho_rpc_error(ipc, rpc, MIG_IO_GET_SUPERCLASS, macho_io_registry_error(error));
	/* Classes absent from the registry and root classes have no reported superclass. */
	if (macho_io_class_superclass(request.name, reply.string, 128))
		return macho_rpc_error(ipc, rpc, MIG_IO_GET_SUPERCLASS, MACHO_IO_NOT_FOUND);
	reply.length = strlen(reply.string) + 1;
	result = offsetof(struct macho_io_string, string) + ALIGN(reply.length, 4);
	reply.result.header = macho_reply_header(rpc, MIG_IO_GET_SUPERCLASS, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, result, MACHO_PORT_LOCAL, 0);
}

static int macho_io_path_ool_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  const struct macho_io_string *path)
{
	u32 size = offsetof(struct macho_io_path_ool_reply, payload) +
		   ALIGN(path->length, sizeof(u32)) + sizeof(u32);
	struct macho_io_path_ool_reply reply = {
		.header = macho_reply_header(rpc, MIG_IO_GET_PATH_OOL, size),
		.count = 1,
		.descriptor.type = MACH_MSG_OOL_DESCRIPTOR,
		.length = path->length,
	};

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	memcpy(reply.payload, path->string, path->length);
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static int macho_io_wait_quiet(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       s32 id, u32 size, bool synchronous)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 seconds, nanoseconds, options;
	} request;
	u32 expected = id == MIG_IO_WAIT_QUIET ? offsetof(typeof(request), options) : sizeof(request);

	if (size != expected)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	/* Published Linux-backed services have no asynchronous IOKit matching. */
	return macho_rpc_error(ipc, rpc, id, synchronous ? KERN_SUCCESS : MACHO_IO_UNSUPPORTED);
}

static int macho_io_metadata(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			     s32 id, u32 size, enum macho_port_kind kind, u64 cookie,
			     const struct macho_fb_snapshot *fb,
			     const struct macho_hid_pointer_info *pointer,
			     const struct macho_io_media *media)
{
	struct macho_io_string reply = {};
	bool synchronous = fb || pointer || media || kind == MACHO_PORT_IO_ROOT ||
		kind == MACHO_PORT_IO_HID_SYSTEM ||
		kind == MACHO_PORT_IO_PM_DOMAIN || kind == MACHO_PORT_IO_PLATFORM ||
		kind == MACHO_PORT_IO_LIFS_SERVICE || kind == MACHO_PORT_IO_NVRAM ||
		kind == MACHO_PORT_IO_RESOURCES || kind == MACHO_PORT_IO_DISPLAY_WRANGLER ||
		kind == MACHO_PORT_IO_NETWORK_STACK || kind == MACHO_PORT_IO_NET_SERVICE ||
		(kind >= MACHO_PORT_IO_AUDIO_DEVICE && kind <= MACHO_PORT_IO_AUDIO_CONTROL) ||
		macho_io_graphics_resource(kind);
	bool power = false, device_tree = false;
	int result;

	if (id == MIG_IO_CONFORMS_TO)
		return macho_io_conforms_to(ipc, rpc, size, kind, pointer, media);

	switch (id) {
	case MIG_IO_WAIT_QUIET:
	case MIG_IO_WAIT_QUIET_OPTIONS:
		return macho_io_wait_quiet(ipc, rpc, id, size, synchronous);
	case MIG_IO_GET_PATH:
	case MIG_IO_GET_PATH_OOL:
	case MIG_IO_IN_PLANE:
	case MIG_IO_GET_NAME_IN_PLANE:
	case MIG_IO_GET_LOCATION_IN_PLANE: {
		struct {
			struct macho_msg_header header;
			u8 ndr[8];
			u32 offset, length;
			char plane[128];
		} request;
		const u32 prefix = offsetof(typeof(request), plane);
		bool default_plane;

		if (size < prefix || size > sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, size) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		if (request.offset || !request.length || request.length > sizeof(request.plane) ||
		    size != prefix + ALIGN(request.length, sizeof(u32)))
			return macho_rpc_error(ipc, rpc, id, KERN_INVALID_ARGUMENT);
		default_plane = id != MIG_IO_GET_PATH && id != MIG_IO_GET_PATH_OOL &&
				request.length == 1 && !request.plane[0];
		power = request.length == sizeof("IOPower") &&
			!memcmp(request.plane, "IOPower", sizeof("IOPower"));
		device_tree = request.length == sizeof("IODeviceTree") &&
			!memcmp(request.plane, "IODeviceTree", sizeof("IODeviceTree"));
		if (id == MIG_IO_IN_PLANE) {
			struct {
				struct macho_mig_result result;
				u32 present;
			} membership = {};

			if (power && macho_io_power_available())
				membership.present = !!macho_io_power_path(kind);
			else if (device_tree)
				membership.present = macho_io_in_device_tree(kind);
			else if (request.length == sizeof("IOService") &&
				 !memcmp(request.plane, "IOService", sizeof("IOService")))
				membership.present = (kind > MACHO_PORT_IO_ROOT &&
						      kind <= MACHO_PORT_IO_FB) ||
						     kind == MACHO_PORT_IO_FB_DISPLAY ||
						     kind == MACHO_PORT_IO_PM_DOMAIN ||
						     kind == MACHO_PORT_IO_HID_SYSTEM ||
						     kind == MACHO_PORT_IO_POINTER_SERVICE ||
						     kind == MACHO_PORT_IO_MEDIA ||
						     kind == MACHO_PORT_IO_MEDIA_DEVICE ||
						     kind == MACHO_PORT_IO_PARTITION_SCHEME ||
						     kind == MACHO_PORT_IO_LIFS_SERVICE ||
						     kind == MACHO_PORT_IO_NVRAM ||
						     kind == MACHO_PORT_IO_RESOURCES ||
						     kind == MACHO_PORT_IO_DISPLAY_WRANGLER ||
						     macho_io_graphics_resource(kind);
			membership.result.header = macho_reply_header(rpc, id, sizeof(membership));
			memcpy(membership.result.ndr, macho_ndr, sizeof(membership.result.ndr));
			return macho_rpc_reply(ipc, rpc, &membership, sizeof(membership),
					       MACHO_PORT_LOCAL, 0);
		}
		if ((power && !macho_io_power_available()) ||
		    (device_tree && !macho_io_in_device_tree(kind)) ||
		    (macho_io_dt_only(kind) && !device_tree && !default_plane) ||
		    (!power && !device_tree && !default_plane &&
		     (request.length != sizeof("IOService") ||
		     memcmp(request.plane, "IOService", sizeof("IOService"))))) {
			if (id == MIG_IO_GET_NAME_IN_PLANE)
				break; /* XNU falls back to the entry's default name. */
			return macho_rpc_error(ipc, rpc, id,
					       (id == MIG_IO_GET_PATH ||
						id == MIG_IO_GET_PATH_OOL) ?
					       MACHO_IO_BAD_ARGUMENT :
					       KERN_INVALID_ARGUMENT);
		}
		break;
	}
	default:
		if (size != sizeof(struct macho_msg_header))
			return MACH_SEND_INVALID_HEADER;
		break;
	}

	switch (id) {
	case MIG_IO_GET_ENTRY_ID: {
		struct {
			struct macho_mig_result result;
			u64 entry_id;
		} __packed identifier = {};
		static_assert(sizeof(identifier) == 44);

		identifier.entry_id = macho_io_entry_id_value(kind, cookie, fb, pointer, media);
		identifier.result.header = macho_reply_header(rpc, id, sizeof(identifier));
		memcpy(identifier.result.ndr, macho_ndr, sizeof(identifier.result.ndr));
		return macho_rpc_reply(ipc, rpc, &identifier, sizeof(identifier),
				       MACHO_PORT_LOCAL, 0);
	}
	case MIG_IO_GET_CLASS: {
		struct macho_io_display_binding binding;
		const char *class_name = pointer ? macho_io_hid_class(pointer) :
			(media && kind == MACHO_PORT_IO_MEDIA && media->is_apfs_volume ?
			 "AppleAPFSVolume" :
			 (kind == MACHO_PORT_IO_FB && fb && macho_io_display_binding(fb, &binding) ?
			  macho_reims_fb_class : macho_io_registry_class(kind)));

		strscpy(reply.string, class_name, sizeof(reply.string));
		break;
	}
	case MIG_IO_GET_NAME:
	case MIG_IO_GET_NAME_IN_PLANE:
		macho_io_entry_name(reply.string, sizeof(reply.string), kind, fb, pointer, media);
		break;
	case MIG_IO_GET_PATH:
	case MIG_IO_GET_PATH_OOL:
		/* The global registry root sits above the root of any plane. */
		if (device_tree) {
			snprintf(reply.string, sizeof(reply.string), "IODeviceTree:%s",
				 macho_io_dt_nodes[macho_io_dt_index(kind)].path);
		} else if (power) {
			const char *path = macho_io_power_path(kind);

			if (!path)
				return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
			strscpy(reply.string, path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_PM_DOMAIN) {
			strscpy(reply.string, "IOService:/IOPMrootDomain", sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_HID_SYSTEM) {
			strscpy(reply.string, "IOService:/IOHIDSystem", sizeof(reply.string));
		} else if (media) {
			macho_io_media_path(reply.string, sizeof(reply.string), media, kind);
		} else if (pointer) {
			macho_io_pointer_path(reply.string, sizeof(reply.string), pointer->cookie);
		} else if (kind == MACHO_PORT_IO_LIFS_SERVICE) {
			strscpy(reply.string, macho_lifs_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_NVRAM) {
			strscpy(reply.string, "IOService:/options", sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_RESOURCES) {
			strscpy(reply.string, macho_io_resources_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_GPU_WRANGLER) {
			strscpy(reply.string, macho_io_gpu_wrangler_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_DISPLAY_WRANGLER) {
			strscpy(reply.string, macho_io_display_wrangler_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_BLUETOOTH_CONTROLLER) {
			strscpy(reply.string, macho_bluetooth_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_SURFACE_ROOT) {
			strscpy(reply.string, macho_io_surface_path, sizeof(reply.string));
		} else if (kind == MACHO_PORT_IO_NETWORK_STACK) {
			snprintf(reply.string, sizeof(reply.string),
				 "IOService:/IOResources/%s",
				 macho_io_registry_class(kind));
		} else if (kind == MACHO_PORT_IO_ROOT || macho_io_power_path(kind)) {
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		} else if (fb) {
			macho_io_fb_path(reply.string, sizeof(reply.string), fb, kind);
		} else {
			strscpy(reply.string, kind == MACHO_PORT_IO_PLATFORM ? "IOService:/" :
				"IOService:/LinuxFramebuffer", sizeof(reply.string));
		}
		break;
	case MIG_IO_GET_LOCATION_IN_PLANE:
		if ((!pointer && !media) || power)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_FOUND);
		if (kind == MACHO_PORT_IO_PARTITION_SCHEME)
			strscpy(reply.string, "0", sizeof(reply.string));
		else if (media && kind == MACHO_PORT_IO_MEDIA && !media->whole)
			snprintf(reply.string, sizeof(reply.string), "%u", media->partno);
		else
			snprintf(reply.string, sizeof(reply.string), "%llx",
				 media ? media->disk_cookie : pointer->cookie);
		break;
	case MIG_IO_GET_BUSY_STATE: {
		struct {
			struct macho_mig_result result;
			u32 busy_count;
		} reply = {};

		if (!synchronous)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	case MIG_IO_GET_STATE: {
		struct {
			struct macho_mig_result result;
			u64 state;
			u32 busy_count;
			u64 accumulated_busy_ns;
		} __packed status = {};

		static_assert(sizeof(status) == 56);

		if (!synchronous || kind == MACHO_PORT_IO_PLATFORM || kind == MACHO_PORT_IO_ROOT)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);

		/* These backing services are registered synchronously without IOKit busy references. */
		status.state = MACHO_IO_STATE_REGISTERED | MACHO_IO_STATE_MATCHED;
		status.result.header = macho_reply_header(rpc, id, sizeof(status));
		memcpy(status.result.ndr, macho_ndr, sizeof(status.result.ndr));
		return macho_rpc_reply(ipc, rpc, &status, sizeof(status), MACHO_PORT_LOCAL, 0);
	}
	case MIG_IO_GET_RETAIN_COUNT:
		/* No independently retained OSObject. */
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
	default:
		return MACH_SEND_INVALID_DEST;
	}

	reply.length = strlen(reply.string) + 1;
	if (id == MIG_IO_GET_PATH_OOL)
		return macho_io_path_ool_reply(ipc, rpc, &reply);
	result = offsetof(struct macho_io_string, string) + ALIGN(reply.length, 4);
	reply.result.header = macho_reply_header(rpc, id, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, result, MACHO_PORT_LOCAL, 0);
}

#define MACHO_IO_EXCLUSIVE_ACCESS	0xe00002c5U
#define MACHO_IO_CANNOT_LOCK		0xe00002ccU
#define MACHO_IO_NOT_OPEN		0xe00002cdU
#define MACHO_IO_STILL_OPEN		0xe00002d2U
#define MACHO_IO_BUSY			0xe00002d5U
#define MACHO_IO_TIMEOUT		0xe00002d6U
#define MACHO_IO_ABORTED		0xe00002ebU
#define MACHO_IO_OFFLINE		0xe00002d7U
#define MACHO_IO_ISO_TOO_OLD		0xe00002eeU
#define MACHO_IO_UNSUPPORTED_MODE	0xe00002e6U
#define MACHO_IO_CURRENT_MODE		1U
#define MACHO_IO_GPU_WRANGLER_NEGOTIATE	0xa0000001U
#define MACHO_IO_GPU_WRANGLER_SNAPSHOT	0xa0000002U
#define MACHO_IO_GPU_WRANGLER_WAIT_PUBLISH	0xa0000004U
#define MACHO_IO_GPU_WRANGLER_MIN_VERSION	0x47570001U
#define MACHO_IO_GPU_WRANGLER_VERSION	0x47570002U
#define MACHO_IO_GPU_WRANGLER_SHORT_INPUT	0xe3ff8002U
#define MACHO_IO_GPU_WRANGLER_SHORT_OUTPUT	0xe3ff8003U
#define MACHO_IO_GPU_WRANGLER_NO_PCI_ID	0x8000U
#define MACHO_IO_GPU_WRANGLER_NO_GPU	BIT(6)
#define MACHO_IO_GPU_WRANGLER_PUBLISHED	BIT(31)
#define MACHO_IO_GPU_WRANGLER_FULL_STATE	0x10000000U
#define MACHO_IO_POINTER_USER_CLIENT	0x65737563U /* 'esuc' */
#define MACHO_IO_HID_PARAM_CONNECT_TYPE	1U

struct macho_io_open_request {
	struct macho_msg_header header;
	u32 count;
	struct macho_port_descriptor task;
	u32 properties_address[2], properties_flags, properties_size;
	u8 ndr[8];
	u32 type;
	u8 properties_ndr[8];
	u32 properties_count;
};

struct macho_io_open_reply {
	struct macho_port_reply port;
	u8 ndr[8];
	u32 result;
};

struct macho_io_method {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 selector, scalar_count;
};

struct macho_io_method_tail {
	u32 input_size;
	u64 ool_input, ool_input_size;
	u32 output_size, output_count;
	u64 ool_output, ool_output_size;
} __packed;

struct macho_io_gpu_wrangler_snapshot {
	u32 count;
	u32 reserved[14];
	struct {
		u16 id, reserved;
		u32 flags;
		u64 accelerator_id, pci_id, framebuffer_count;
		struct {
			u64 registry_id, dependent_index;
		} framebuffers[32];
		u64 controller_id, policy_id, reserved_tail;
	} entries[16];
} __packed;

static_assert(offsetof(struct macho_io_gpu_wrangler_snapshot, entries) == 0x3c);
static_assert(sizeof_field(struct macho_io_gpu_wrangler_snapshot, entries[0]) == 0x238);
static_assert(sizeof(struct macho_io_gpu_wrangler_snapshot) == 0x23bc);

struct macho_io_pixels {
	u32 row, plane, bits, type, components, component_bits, masks[16];
	char encoding[64];
	u32 flags, width, height, reserved[2];
};

struct macho_io_mode_info {
	u32 width, height, refresh_rate, max_depth_index, flags;
	u16 image_width, image_height;
	u32 reserved[3];
};

/* IOFBDisplayModeDescription, including unsupported detailed timing data. */
struct macho_io_mode_description {
	struct macho_io_mode_info info;
	u8 timing[168];
};

static_assert(sizeof(struct macho_io_mode_description) == 0xcc);
static_assert(sizeof(struct macho_io_mode_description) >= sizeof(struct macho_io_pixels));

/* IOGraphics IOFramebufferShared.h, arbitrary-size/frames x86-64 ABI. */
struct macho_io_fb_bounds {
	s16 minx, maxx, miny, maxy;
};

struct macho_io_fb_cursor_header {
	s32 semaphore, frame;
	u8 show, obscured, shield_flag, shielded;
	struct macho_io_fb_bounds save_rect, shield_rect;
	s16 location[2];
	struct macho_io_fb_bounds cursor_rect, old_cursor_rect, screen_bounds;
	s32 version, size;
	u64 vbl_time, vbl_delta, vbl_count, vbl_drift, vbl_delta_measured, vbl_delta_real;
	u32 reserved[22];
	u8 hardware_capable, hardware_active, hardware_shields, reserved_b;
	struct {
		s16 width, height;
	} cursor_size[4];
	s16 hot_spot[4][2];
};

static_assert(sizeof(struct macho_io_fb_bounds) == 8);
static_assert(offsetof(struct macho_io_fb_cursor_header, screen_bounds) == 48);
static_assert(offsetof(struct macho_io_fb_cursor_header, version) == 56);
static_assert(offsetof(struct macho_io_fb_cursor_header, hardware_capable) == 200);
static_assert(offsetofend(struct macho_io_fb_cursor_header, hot_spot) == 236);
static_assert(sizeof(struct macho_io_fb_cursor_header) == 240);

static_assert(sizeof(struct macho_io_open_request) == 80);
static_assert(sizeof(struct macho_io_open_reply) == 52);
static_assert(sizeof(struct macho_io_method) == 40);
static_assert(sizeof(struct macho_io_method_tail) == 44);
static_assert(sizeof(struct macho_io_pixels) == 172);
static_assert(sizeof(struct macho_io_mode_info) == 36);

void macho_io_display_vblank(const struct macho_fb_snapshot *mode, u64 sequence, u64 raw)
{
	struct macho_fb_cursor_layout layout;
	struct file *file __free(fput) = macho_fb_get_cursor(mode->cookie, &layout);
	struct macho_io_fb_cursor_header *header;
	struct page *page;

	if (file) {
		page = shmem_read_mapping_page(file->f_mapping, 0);
		if (!IS_ERR(page)) {
			folio_lock(page_folio(page));
			header = kmap_local_page(page);
			WRITE_ONCE(header->vbl_delta, mode->refresh_period_ns);
			WRITE_ONCE(header->vbl_delta_real, mode->refresh_period_ns);
			WRITE_ONCE(header->vbl_delta_measured, mode->refresh_period_ns);
			WRITE_ONCE(header->vbl_count, sequence);
			smp_store_release(&header->vbl_time, raw);
			kunmap_local(header);
			set_page_dirty(page);
			folio_unlock(page_folio(page));
			put_page(page);
		}
	}
	if (macho_io_fb_deliver_notifications(mode->cookie, true) && mode->hw_vblank)
		macho_fb_request_vblank(mode->cookie);
}

static int macho_io_fb_cursor_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_io_fb_cursor_backing_ops = {
	.open = macho_io_fb_cursor_open,
};

u32 macho_fb_cursor_memory_entry(struct macho_ipc *ipc, u64 start, u64 end,
				       struct macho_memory_entry *entry)
{
	struct mm_struct *mm = current->mm;
	unsigned long addr = start, pgoff, expected_pgoff;
	struct vm_area_struct *vma;
	struct file *backing;
	u64 backing_size;

	/* Serialize against cursor recreation and close, which revoke the backing. */
	guard(mutex)(&ipc->lock);
	if (!ipc->task_refs)
		return KERN_INVALID_ARGUMENT;

	guard(mmap_read_lock)(mm);
	vma = vma_lookup(mm, addr);
	if (!vma || !vma->vm_file ||
	    file_inode(vma->vm_file)->i_fop != &macho_io_fb_cursor_backing_ops)
		return KERN_INVALID_ADDRESS;
	backing = vma->vm_file;
	backing_size = PAGE_ALIGN(i_size_read(file_inode(backing)));
	pgoff = vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT);
	if (pgoff >= backing_size >> PAGE_SHIFT ||
	    end - start > backing_size - ((u64)pgoff << PAGE_SHIFT))
		return KERN_INVALID_ADDRESS;

	/* Protection changes can split the original mapping into several VMAs. */
	expected_pgoff = pgoff;
	for (;;) {
		if (!vma || vma->vm_file != backing ||
		    vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT) != expected_pgoff)
			return KERN_INVALID_ADDRESS;
		if ((vma->vm_flags & (VM_SHARED | VM_READ | VM_WRITE)) !=
		    (VM_SHARED | VM_READ | VM_WRITE))
			return KERN_PROTECTION_FAILURE;
		if (vma->vm_end >= end)
			break;
		addr = vma->vm_end;
		expected_pgoff = pgoff + ((addr - start) >> PAGE_SHIFT);
		vma = vma_lookup(mm, addr);
	}

	entry->backing = get_file(backing);
	entry->offset = (u64)pgoff << PAGE_SHIFT;
	entry->size = end - start;
	return KERN_SUCCESS;
}

static u32 macho_io_fb_create_cursor(struct macho_ipc *ipc, struct macho_ipc_port *port,
				    const struct macho_fb_snapshot *fb, const u64 *values)
{
	const u32 version = (u32)values[0] & 0xff;
	const u32 width = values[1], wait_width = values[2];
	struct macho_io_fb_cursor_header header = {
		.show = 1,
		.screen_bounds = { .maxx = fb->width, .maxy = fb->height },
		.version = version,
		.hardware_capable = fb->hw_cursor ? 1 : 0,
		.cursor_size = {
			{ width, width }, { wait_width, wait_width },
			{ wait_width, wait_width }, { wait_width, wait_width },
		},
	};
	struct macho_fb_cursor_layout layout;
	struct file *cursor;
	struct inode *inode;
	struct page *page;
	void *data;
	unsigned int image, wait_image, frames, size;
	bool reuse;

	if (width > 256 || wait_width > 256)
		return MACHO_IO_NO_MEMORY;
	if (!width || !wait_width)
		return MACHO_IO_BAD_ARGUMENT;
	switch (version) {
	case 2:
		frames = 4;
		break;
	case 3:
		frames = ((u32)values[0] >> 16) & 0xff;
		if (!frames)
			return MACHO_IO_BAD_ARGUMENT;
		if (frames > 32)
			return MACHO_IO_NO_MEMORY;
		break;
	default:
		return MACHO_IO_UNSUPPORTED;
	}

	image = width * width * sizeof(u32);
	wait_image = wait_width * wait_width * sizeof(u32);
	/* Primary image, wait frames, and a save area for the largest image. */
	size = sizeof(header) + image + (frames - 1) * wait_image + max(image, wait_image);
	header.size = size;

	guard(mutex)(&ipc->lock);
	if (!port || port->kind != MACHO_PORT_IO_CONNECTION ||
	    port->fb_cookie != fb->cookie)
		return MACHO_IO_NOT_OPEN;

	cursor = port->fb_cursor;
	reuse = cursor && i_size_read(file_inode(cursor)) == size;
	if (!reuse) {
		cursor = shmem_file_setup("darwin-iofb-cursor", size, EMPTY_VMA_FLAGS);
		if (IS_ERR(cursor))
			return MACHO_IO_NO_MEMORY;
		/* Prevent reopening cursor VMAs via procfs map_files. */
		inode = file_inode(cursor);
		inode->i_fop = &macho_io_fb_cursor_backing_ops;
		inode->i_flags |= S_IMMUTABLE;
	}
	page = shmem_read_mapping_page(cursor->f_mapping, 0);
	if (IS_ERR(page)) {
		if (!reuse)
			fput(cursor);
		return MACHO_IO_NO_MEMORY;
	}
	if (reuse && size > PAGE_SIZE)
		shmem_truncate_range(file_inode(cursor), PAGE_SIZE, -1);
	folio_lock(page_folio(page));
	data = kmap_local_page(page);
	memset(data, 0, PAGE_SIZE);
	memcpy(data, &header, offsetofend(struct macho_io_fb_cursor_header, hot_spot));
	kunmap_local(data);
	set_page_dirty(page);
	folio_unlock(page_folio(page));
	put_page(page);

	if (!reuse) {
		if (port->fb_cursor)
			macho_io_fb_cursor_release(port->fb_cursor);
		port->fb_cursor = cursor;
	}
	layout = (struct macho_fb_cursor_layout) {
		.first_width = width,
		.wait_width = wait_width,
		.frames = frames,
		.version = version,
	};
	macho_fb_set_cursor(fb->cookie, cursor, &layout);
	return KERN_SUCCESS;
}

static u32 macho_io_fb_set_bounds(struct macho_ipc *ipc, struct macho_ipc_port *port,
				  const struct macho_fb_snapshot *fb,
				  const struct macho_io_fb_bounds *bounds)
{
	struct macho_io_fb_cursor_header *header;
	struct page *page;
	int dx, dy;

	guard(mutex)(&ipc->lock);
	if (!port || port->kind != MACHO_PORT_IO_CONNECTION ||
	    port->fb_cookie != fb->cookie)
		return MACHO_IO_NOT_OPEN;
	if (!port->fb_cursor)
		return KERN_SUCCESS;

	page = shmem_read_mapping_page(port->fb_cursor->f_mapping, 0);
	if (IS_ERR(page))
		return MACHO_IO_NO_MEMORY;
	folio_lock(page_folio(page));
	header = kmap_local_page(page);
	dx = bounds->minx - header->screen_bounds.minx;
	dy = bounds->miny - header->screen_bounds.miny;
	header->screen_bounds = *bounds;
	header->save_rect.minx += dx;
	header->save_rect.maxx += dx;
	header->save_rect.miny += dy;
	header->save_rect.maxy += dy;
	kunmap_local(header);
	set_page_dirty(page);
	folio_unlock(page_folio(page));
	put_page(page);
	return KERN_SUCCESS;
}

struct macho_io_graphics_control_client {
	struct macho_io_service *service;
	bool closed;
};

#define MACHO_AGDC_CLIENT_TYPE		2U
#define MACHO_AGDC_DESCRIPTION		0x1U
#define MACHO_AGDC_INIT			0x3U
#define MACHO_AGDC_QUERY			0x711U
#define MACHO_AGDC_LOGICAL_CAPS		0x921U
#define MACHO_AGDC_CONNECTION		0x925U
#define MACHO_AGDC_DISPLAYS		0x980U

struct macho_agdc_description {
	u32 version;
	char name[32];
	u16 vendor_id, device_id;
	u32 kind;
};

struct macho_agdc_displays {
	u64 ports[4];
	u32 counts[5];
	u64 provider_id, framebuffer_ids[20];
} __packed;

struct macho_agdc_mode_size {
	u64 active;
	u32 height, width, image_height, image_width, flags;
	u8 reserved[0x16c];
} __packed;

static_assert(sizeof(struct macho_agdc_description) == 0x2c);
static_assert(sizeof(struct macho_agdc_displays) == 0xdc);
static_assert(offsetof(struct macho_agdc_displays, framebuffer_ids) == 0x3c);
static_assert(sizeof(struct macho_agdc_mode_size) == 0x188);

static bool macho_io_graphics_control_binding(struct macho_io_service *service,
					      struct macho_fb_snapshot *mode,
					      struct macho_io_display_binding *binding)
{
	const struct macho_io_service_description *desc = macho_io_service_description(service);

	return macho_io_service_state(service) != MACHO_IO_SERVICE_TERMINATED &&
	       macho_fb_snapshot(desc->backend_cookie, mode) &&
	       macho_io_display_binding(mode, binding) &&
	       macho_io_graphics_control_id(binding) == desc->entry_id;
}

static void macho_io_graphics_control_release(void *object)
{
	struct macho_io_graphics_control_client *client = object;

	macho_io_service_put(client->service);
	kfree(client);
}

static struct macho_endpoint *macho_io_graphics_control_open(u64 cookie)
{
	struct macho_io_service *service __free(macho_io_service_put) =
		macho_io_service_lookup(MACHO_PORT_IO_GRAPHICS_CONTROL, cookie);
	struct macho_io_graphics_control_client *client __free(kfree) = NULL;
	struct macho_io_display_binding binding;
	struct macho_fb_snapshot mode;
	struct macho_endpoint *endpoint;

	if (!service || !macho_io_graphics_control_binding(service, &mode, &binding))
		return ERR_PTR(-ENODEV);
	client = kzalloc_obj(*client, GFP_KERNEL_ACCOUNT);
	if (!client)
		return ERR_PTR(-ENOMEM);
	endpoint = macho_endpoint_alloc();
	if (!endpoint)
		return ERR_PTR(-ENOMEM);
	client->service = no_free_ptr(service);
	endpoint->kobject_kind = MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT;
	endpoint->kobject = no_free_ptr(client);
	endpoint->kobject_release = macho_io_graphics_control_release;
	return endpoint;
}

/*
 * 25F71 AGDC framebuffer map and read-only capabilities. The output's active
 * mode, live framebuffer and provider IDs come from the same registry binding.
 */
static u32 macho_io_graphics_control_method(struct macho_io_graphics_control_client *client,
					     const struct macho_reims_record *request,
					     const void *input, struct macho_reims_record *reply,
					     void *output)
{
	struct macho_io_display_binding binding;
	struct macho_fb_snapshot mode;
	u32 count = request->struct_size, capacity = request->struct_capacity;

	if (READ_ONCE(client->closed))
		return MACHO_IO_NOT_OPEN;
	if (!macho_io_graphics_control_binding(client->service, &mode, &binding))
		return MACHO_IO_OFFLINE;
	if (request->scalar_count || request->scalar_capacity)
		return MACHO_IO_BAD_ARGUMENT;

	switch (request->selector) {
	case MACHO_AGDC_DESCRIPTION: {
		const struct macho_agdc_description description = {
			.version = 0x10000,
			.name = "Linux display output",
			.vendor_id = binding.vendor,
			.device_id = binding.device,
			.kind = 2, /* Display and accelerator control. */
		};

		if (count || capacity < sizeof(description))
			return MACHO_IO_BAD_ARGUMENT;
		memcpy(output, &description, sizeof(description));
		reply->struct_size = sizeof(description);
		break;
	}
	case MACHO_AGDC_INIT:
		if (count == sizeof(u32) && !capacity)
			break;
		if (count || capacity < sizeof(u32))
			return MACHO_IO_BAD_ARGUMENT;
		put_unaligned_le32(BIT(0) | BIT(1), output);
		reply->struct_size = sizeof(u32);
		break;
	case MACHO_AGDC_DISPLAYS: {
		struct macho_agdc_displays displays = {
			.provider_id = binding.provider_id,
		};
		u64 port_mask = 0;
		u32 head_count = 0;

		if (count || capacity < sizeof(displays))
			return MACHO_IO_BAD_ARGUMENT;
		scoped_guard(mutex, &macho_io_display_lock) {
			for (u32 i = 0; i < MACHO_REIMS_MAX_HEADS; i++) {
				if (!macho_io_outputs[i].accelerator_id ||
				    macho_io_outputs[i].provider_id != binding.provider_id)
					continue;
				port_mask |= BIT_ULL(i + 1);
				displays.framebuffer_ids[i] = macho_io_outputs[i].framebuffer_id;
				head_count++;
			}
		}
		if (!head_count)
			return MACHO_IO_OFFLINE;
		for (u32 i = 0; i < ARRAY_SIZE(displays.ports); i++)
			displays.ports[i] = port_mask;
		for (u32 i = 0; i < ARRAY_SIZE(displays.counts); i++)
			displays.counts[i] = head_count;
		memcpy(output, &displays, sizeof(displays));
		reply->struct_size = sizeof(displays);
		break;
	}
	case MACHO_AGDC_LOGICAL_CAPS: {
		const u32 size = 0xb0;
		struct macho_fb_snapshot qmode = mode;
		u32 qidx = count ? get_unaligned_le32(input) : binding.index;
		u64 pixel_clock;

		if ((count && count != size) || capacity < size)
			return MACHO_IO_BAD_ARGUMENT;
		if (qidx != binding.index &&
		    !macho_io_display_binding_for_index(binding.provider_id, qidx, &qmode, NULL))
			return MACHO_IO_BAD_ARGUMENT;
		memset(output, 0, size);
		/* Virtual refresh has no blanking interval. */
		pixel_clock = mul_u64_u64_div_u64((u64)qmode.width * qmode.height, NSEC_PER_SEC,
						 qmode.refresh_period_ns);
		put_unaligned_le32(qidx, output);
		put_unaligned_le64(1, output + 0x08);
		put_unaligned_le32(qmode.width, output + 0x1c);
		put_unaligned_le32(qmode.height, output + 0x20);
		put_unaligned_le64(pixel_clock, output + 0x2c);
		put_unaligned_le32(qmode.width, output + 0x44);
		put_unaligned_le32(qmode.height, output + 0x54);
		put_unaligned_le32(1, output + 0x84);
		reply->struct_size = size;
		break;
	}
	case MACHO_AGDC_CONNECTION: {
		struct macho_fb_snapshot qmode;
		u32 port_num;

		if (count != 12 || capacity < 12)
			return MACHO_IO_BAD_ARGUMENT;
		port_num = get_unaligned_le32(input);
		if (!port_num ||
		    (port_num != binding.index + 1 &&
		     !macho_io_display_binding_for_index(binding.provider_id, port_num - 1,
							 &qmode, NULL)))
			return MACHO_IO_BAD_ARGUMENT;
		memcpy(output, input, 8);
		put_unaligned_le32(1, output + 8);
		reply->struct_size = 12;
		break;
	}
	case MACHO_AGDC_QUERY: {
		const u32 size = 0x196c, mode_query = BIT(4);
		struct macho_fb_snapshot qmode = mode;
		struct macho_agdc_mode_size geometry;
		u32 qidx, query;

		if (count != size || capacity < size)
			return MACHO_IO_BAD_ARGUMENT;
		qidx = get_unaligned_le32(input);
		if (qidx != binding.index &&
		    !macho_io_display_binding_for_index(binding.provider_id, qidx, &qmode, NULL))
			return MACHO_IO_BAD_ARGUMENT;
		query = get_unaligned_le32(input + 4);
		/* Optional scaler, gamma, rotation, and inline-buffer queries are unsupported. */
		if (query != mode_query)
			return MACHO_IO_UNSUPPORTED;
		geometry = (struct macho_agdc_mode_size) {
			.active = 1,
			.width = qmode.width,
			.height = qmode.height,
			.image_width = qmode.width,
			.image_height = qmode.height,
			.flags = 0x10000,
		};
		memset(output, 0, size);
		memcpy(output, input, 8);
		put_unaligned_le32(1, output + 8);
		memcpy(output + 0x28, &geometry, sizeof(geometry));
		memcpy(output + 0x28 + sizeof(geometry), &geometry, sizeof(geometry));
		reply->struct_size = size;
		break;
	}
	default:
		/* This provider has no DDC EDID or optional GPU display processors. */
		return MACHO_IO_UNSUPPORTED;
	}
	return KERN_SUCCESS;
}

struct macho_io_audio_engine_uc {
	refcount_t refs;
	struct rcu_head rcu;
	struct list_head node;
	struct work_struct release_work;
	struct macho_io_service *service;
	struct macho_audio_client *client;
	struct mm_struct *owner_mm;	/* borrowed from client while listed */
	u64 engine_cookie;
	struct macho_endpoint *wake;
	u32 notify_ref;
	atomic_t active_users;
	struct completion drained;
	bool closed;
};

struct macho_io_audio_control_uc {
	struct list_head node;
	struct work_struct release_work;
	struct macho_io_service *service;
	u64 control_cookie;
	struct macho_endpoint *wake;
	u32 notify_ref;
	bool closed;
};

static DEFINE_MUTEX(macho_io_audio_uc_lock);
static LIST_HEAD(macho_io_audio_engine_ucs);
static LIST_HEAD(macho_io_audio_ctl_ucs);
static u32 macho_io_surface_error(int err);

static u32 macho_io_audio_error(int err)
{
	if (err == -ETIME)
		return MACHO_IO_ISO_TOO_OLD;
	if (err == -ENODEV)
		return MACHO_IO_NO_DEVICE;
	return macho_io_surface_error(err);
}

static struct macho_audio_client *
macho_io_audio_uc_enter(struct macho_io_audio_engine_uc *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !atomic_inc_not_zero(&uc->active_users))
		return NULL;
	return uc->client;
}

static void macho_io_audio_uc_exit(struct macho_io_audio_engine_uc *uc)
{
	if (atomic_dec_and_test(&uc->active_users))
		complete(&uc->drained);
}

static void macho_io_audio_engine_uc_put(struct macho_io_audio_engine_uc *uc)
{
	if (!refcount_dec_and_test(&uc->refs))
		return;
	macho_io_service_put(uc->service);
	kfree_rcu(uc, rcu);
}

static bool macho_io_audio_engine_uc_shutdown(struct macho_io_audio_engine_uc *uc)
{
	struct macho_endpoint *old_wake = NULL;
	struct macho_audio_client *client;

	scoped_guard(mutex, &macho_io_audio_uc_lock) {
		if (uc->closed)
			return false;
		WRITE_ONCE(uc->closed, true);
		list_del_init(&uc->node);
		uc->owner_mm = NULL;
		swap(old_wake, uc->wake);
	}
	macho_send_drop(old_wake);
	if (!atomic_dec_and_test(&uc->active_users))
		wait_for_completion(&uc->drained);
	client = xchg(&uc->client, NULL);
	if (client)
		macho_audio_engine_close(client);
	return true;
}

void macho_io_audio_owner_exit(struct mm_struct *mm)
{
	for (;;) {
		struct macho_io_audio_engine_uc *uc = NULL, *entry;

		scoped_guard(mutex, &macho_io_audio_uc_lock) {
			list_for_each_entry(entry, &macho_io_audio_engine_ucs, node) {
				if (entry->owner_mm == mm) {
					/*
					 * The endpoint's reference becomes the release
					 * worker's reference until it unlinks this UC.
					 */
					refcount_inc(&entry->refs);
					uc = entry;
					break;
				}
			}
		}
		if (!uc)
			return;
		macho_io_audio_engine_uc_shutdown(uc);
		macho_io_audio_engine_uc_put(uc);
	}
}

static void macho_io_audio_engine_uc_release_work(struct work_struct *work)
{
	struct macho_io_audio_engine_uc *uc =
		container_of(work, struct macho_io_audio_engine_uc, release_work);

	(void)macho_io_audio_engine_uc_shutdown(uc);
	macho_io_audio_engine_uc_put(uc);
}

static void macho_io_audio_engine_uc_release(void *object)
{
	struct macho_io_audio_engine_uc *uc = object;

	schedule_work(&uc->release_work);
}

static struct macho_endpoint *macho_io_audio_engine_uc_open(u64 cookie, struct mm_struct *owner_mm)
{
	struct macho_io_service *service __free(macho_io_service_put) =
		macho_io_service_lookup(MACHO_PORT_IO_AUDIO_ENGINE, cookie);
	struct macho_io_audio_engine_uc *uc;
	struct macho_audio_client *client = NULL;
	struct macho_endpoint *endpoint;
	int err;

	if (!service || macho_io_service_state(service) == MACHO_IO_SERVICE_TERMINATED)
		return ERR_PTR(-ENODEV);
	err = macho_audio_engine_open(cookie, owner_mm, &client);
	if (err)
		return ERR_PTR(err);
	uc = kzalloc_obj(*uc, GFP_KERNEL_ACCOUNT);
	if (!uc) {
		macho_audio_engine_close(client);
		return ERR_PTR(-ENOMEM);
	}
	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		macho_audio_engine_close(client);
		kfree(uc);
		return ERR_PTR(-ENOMEM);
	}
	INIT_LIST_HEAD(&uc->node);
	INIT_WORK(&uc->release_work, macho_io_audio_engine_uc_release_work);
	refcount_set(&uc->refs, 1);
	atomic_set(&uc->active_users, 1);
	init_completion(&uc->drained);
	uc->service = no_free_ptr(service);
	uc->client = client;
	uc->owner_mm = owner_mm;
	uc->engine_cookie = cookie;
	scoped_guard(mutex, &macho_io_audio_uc_lock)
		list_add_tail(&uc->node, &macho_io_audio_engine_ucs);
	endpoint->kobject_kind = MACHO_PORT_IO_AUDIO_ENGINE_CLIENT;
	endpoint->kobject = uc;
	endpoint->kobject_release = macho_io_audio_engine_uc_release;
	return endpoint;
}

static bool macho_io_audio_control_uc_shutdown(struct macho_io_audio_control_uc *uc)
{
	struct macho_endpoint *old_wake = NULL;

	scoped_guard(mutex, &macho_io_audio_uc_lock) {
		if (uc->closed)
			return false;
		WRITE_ONCE(uc->closed, true);
		list_del_init(&uc->node);
		swap(old_wake, uc->wake);
	}
	macho_send_drop(old_wake);
	return true;
}

static void macho_io_audio_control_uc_release_work(struct work_struct *work)
{
	struct macho_io_audio_control_uc *uc =
		container_of(work, struct macho_io_audio_control_uc, release_work);

	(void)macho_io_audio_control_uc_shutdown(uc);
	macho_io_service_put(uc->service);
	kfree(uc);
}

static void macho_io_audio_control_uc_release(void *object)
{
	struct macho_io_audio_control_uc *uc = object;

	schedule_work(&uc->release_work);
}

static struct macho_endpoint *macho_io_audio_control_uc_open(u64 cookie)
{
	struct macho_io_service *service __free(macho_io_service_put) =
		macho_io_service_lookup(MACHO_PORT_IO_AUDIO_CONTROL, cookie);
	struct macho_audio_control_snap snap;
	struct macho_io_audio_control_uc *uc;
	struct macho_endpoint *endpoint;

	if (!service || macho_io_service_state(service) == MACHO_IO_SERVICE_TERMINATED ||
	    macho_audio_control_single_snapshot(cookie, &snap) < 0)
		return ERR_PTR(-ENODEV);
	uc = kzalloc_obj(*uc, GFP_KERNEL_ACCOUNT);
	if (!uc)
		return ERR_PTR(-ENOMEM);
	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		kfree(uc);
		return ERR_PTR(-ENOMEM);
	}
	INIT_LIST_HEAD(&uc->node);
	INIT_WORK(&uc->release_work, macho_io_audio_control_uc_release_work);
	uc->service = no_free_ptr(service);
	uc->control_cookie = cookie;
	scoped_guard(mutex, &macho_io_audio_uc_lock)
		list_add_tail(&uc->node, &macho_io_audio_ctl_ucs);
	endpoint->kobject_kind = MACHO_PORT_IO_AUDIO_CONTROL_CLIENT;
	endpoint->kobject = uc;
	endpoint->kobject_release = macho_io_audio_control_uc_release;
	return endpoint;
}

static u32 macho_io_audio_engine_method(struct macho_io_audio_engine_uc *uc,
					const struct macho_reims_record *request,
					struct macho_reims_record *reply)
{
	struct macho_audio_client *client = macho_io_audio_uc_enter(uc);
	int err = 0;

	if (!client)
		return MACHO_IO_NOT_OPEN;
	if (request->struct_size || request->struct_capacity) {
		macho_io_audio_uc_exit(uc);
		return MACHO_IO_BAD_ARGUMENT;
	}

	switch (request->selector) {
	case 0: /* kIOAudioEngineCallRegisterClientBuffer */
		if (request->scalar_count != 4 || request->scalar_capacity)
			err = -EINVAL;
		else
			err = macho_audio_client_register_buffer(client,
								 (u32)request->scalars[0],
								 request->scalars[1],
								 (u32)request->scalars[2],
								 (u32)request->scalars[3]);
		break;
	case 1: /* kIOAudioEngineCallUnregisterClientBuffer */
		if (request->scalar_count != 2 || request->scalar_capacity)
			err = -EINVAL;
		else
			err = macho_audio_client_unregister_buffer(client,
								   request->scalars[0],
								   (u32)request->scalars[1]);
		break;
	case 2: /* kIOAudioEngineCallGetConnectionID */
		if (request->scalar_count || request->scalar_capacity != 1) {
			err = -EINVAL;
		} else {
			reply->scalar_count = 1;
			reply->scalars[0] = macho_audio_client_connection_id(client);
		}
		break;
	case 3: /* kIOAudioEngineCallStart */
		if (request->scalar_count || request->scalar_capacity)
			err = -EINVAL;
		else
			err = macho_audio_client_start(client);
		break;
	case 4: /* kIOAudioEngineCallStop */
		if (request->scalar_count || request->scalar_capacity)
			err = -EINVAL;
		else
			err = macho_audio_client_stop(client);
		break;
	default:
		err = -EOPNOTSUPP;
		break;
	}

	macho_io_audio_uc_exit(uc);
	return macho_io_audio_error(err);
}

enum macho_io_aux_uc_kind {
	MACHO_IO_AUX_UC_WATCHDOG = 1,
	MACHO_IO_AUX_UC_SMC = 2,
	MACHO_IO_AUX_UC_ALS = 3,
	MACHO_IO_AUX_UC_KBD_BL = 4,
	MACHO_IO_AUX_UC_CAMERA = 5,
};

struct macho_io_aux_user_client {
	struct work_struct release_work;
	struct work_struct notify_work;
	enum macho_io_aux_uc_kind uc_kind;
	u32 connect_type;
	bool closed;
	bool backend_closed;
	bool monitoring_enabled;
	struct mutex wake_lock;
	struct macho_endpoint *wake;
	u64 wake_reference;
	struct macho_io_service *service;
	struct macho_io_service *uc_svc;
	struct macho_als_client *als_client;
	struct macho_kbd_bl_client *kbd_bl_client;
	struct macho_camera_client *camera_client;
};

static atomic64_t macho_io_aux_uc_seq;

static bool macho_io_is_aux_uc_service(const struct macho_io_service *record)
{
	u32 bk;

	if (!record)
		return false;
	bk = macho_io_service_description(record)->backend_kind;
	return bk == MACHO_IO_BACKEND_WATCHDOG ||
	       bk == MACHO_IO_BACKEND_SMC ||
	       bk == MACHO_IO_BACKEND_ALS ||
	       bk == MACHO_IO_BACKEND_KBD_BACKLIGHT ||
	       bk == MACHO_IO_BACKEND_CAMERA;
}

static void macho_io_aux_uc_deliver_work(struct work_struct *work)
{
	struct macho_io_aux_user_client *uc =
		container_of(work, struct macho_io_aux_user_client, notify_work);
	struct macho_msg_header *header;
	struct macho_msg *msg;

	guard(mutex)(&uc->wake_lock);
	if (!uc->wake || READ_ONCE(uc->closed))
		return;
	msg = macho_msg_alloc_kernel(sizeof(*header));
	if (!msg)
		return;
	header = (void *)msg->data;
	header->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	header->size = sizeof(*header);
	if (macho_endpoint_enqueue(uc->wake, msg, false, NULL))
		macho_msg_free(msg);
}

static void macho_io_aux_uc_als_wake(void *ctx)
{
	struct macho_io_aux_user_client *uc = ctx;

	if (uc && !READ_ONCE(uc->closed))
		schedule_work(&uc->notify_work);
}

static void macho_io_aux_uc_camera_notify(void *ctx, u64 seq, u64 ts_ns)
{
	struct macho_io_aux_user_client *uc = ctx;
	struct {
		struct macho_msg_header header;
		u64 seq;
		u64 ts_ns;
		u64 reference;
	} *payload;
	struct macho_msg *msg;

	if (!uc || READ_ONCE(uc->closed))
		return;
	guard(mutex)(&uc->wake_lock);
	if (!uc->wake || READ_ONCE(uc->closed))
		return;
	msg = macho_msg_alloc_kernel(sizeof(*payload));
	if (!msg)
		return;
	payload = (void *)msg->data;
	payload->header.bits = MACH_MSG_TYPE_PORT_SEND << 8;
	payload->header.size = sizeof(*payload);
	payload->seq = seq;
	payload->ts_ns = ts_ns;
	payload->reference = uc->wake_reference;
	if (macho_endpoint_enqueue(uc->wake, msg, false, NULL))
		macho_msg_free(msg);
}

static void macho_io_aux_uc_teardown_backend(struct macho_io_aux_user_client *uc,
					     struct mm_struct *mm)
{
	struct macho_endpoint *old_wake = NULL;

	if (!uc || xchg(&uc->backend_closed, true))
		return;
	if (uc->als_client) {
		macho_als_client_destroy(uc->als_client);
		uc->als_client = NULL;
	}
	if (uc->kbd_bl_client) {
		macho_kbd_bl_client_destroy(uc->kbd_bl_client);
		uc->kbd_bl_client = NULL;
	}
	if (uc->camera_client) {
		macho_camera_client_close(uc->camera_client, mm);
		uc->camera_client = NULL;
	}
	cancel_work_sync(&uc->notify_work);
	scoped_guard(mutex, &uc->wake_lock)
		swap(old_wake, uc->wake);
	macho_send_drop(old_wake);
}

static void macho_io_aux_uc_release_work(struct work_struct *work)
{
	struct macho_io_aux_user_client *uc =
		container_of(work, struct macho_io_aux_user_client, release_work);

	if (!xchg(&uc->closed, true) && uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	macho_io_aux_uc_teardown_backend(uc, NULL);
	macho_io_service_put(uc->uc_svc);
	macho_io_service_put(uc->service);
	mutex_destroy(&uc->wake_lock);
	kfree(uc);
}

static void macho_io_aux_uc_release(void *object)
{
	struct macho_io_aux_user_client *uc = object;

	schedule_work(&uc->release_work);
}

static bool macho_io_is_aux_uc_endpoint(const struct macho_endpoint *ep)
{
	return ep && ep->kobject_release == macho_io_aux_uc_release;
}

static struct macho_io_service *macho_io_aux_uc_entry(const void *object)
{
	const struct macho_io_aux_user_client *uc = object;

	if (!uc || READ_ONCE(uc->closed))
		return NULL;
	return macho_io_service_get(uc->uc_svc);
}

static struct macho_io_service *macho_io_aux_uc_service(const struct macho_io_aux_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed))
		return NULL;
	return macho_io_service_get(uc->service);
}

static u32 macho_io_aux_uc_connect_type(const void *object)
{
	const struct macho_io_aux_user_client *uc = object;

	return uc ? uc->connect_type : 0;
}

static bool macho_io_aux_uc_apply_properties(void *object, const void *data, u32 size)
{
	struct macho_io_aux_user_client *uc = object;
	u64 interval = 0;

	if (!uc || READ_ONCE(uc->closed))
		return false;
	if (uc->uc_kind == MACHO_IO_AUX_UC_ALS) {
		if (uc->als_client &&
		    macho_io_property_object_get_u64(data, size, "ReportInterval",
						     &interval, NULL))
			macho_als_client_set_report_interval(
				uc->als_client,
				(u32)min_t(u64, interval, U32_MAX));
		return true;
	}
	if (uc->uc_kind == MACHO_IO_AUX_UC_KBD_BL)
		return true;
	return false;
}

static u32 macho_io_aux_uc_close(struct macho_io_aux_user_client *uc)
{
	if (!uc || xchg(&uc->closed, true))
		return MACHO_IO_NOT_OPEN;
	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	macho_io_aux_uc_teardown_backend(uc, current->mm);
	return KERN_SUCCESS;
}

static u32 macho_io_aux_uc_open(struct macho_io_service *record, u32 connect_type,
				struct macho_endpoint **out_ep)
{
	const struct macho_io_service_description *desc;
	enum macho_io_aux_uc_kind uc_kind;
	const char *uc_cls;
	const char *classes[6];
	u32 class_count = 0;
	bool uc_2022 = false;
	char creator[TASK_COMM_LEN + 24];
	struct macho_io_string_property uc_props[2];
	struct macho_io_service_description uc_desc = {};
	struct macho_io_aux_user_client *uc;
	struct macho_io_service *uc_svc;
	struct macho_endpoint *ep;

	*out_ep = NULL;
	if (!record || macho_io_service_state(record) == MACHO_IO_SERVICE_TERMINATED)
		return MACHO_IO_NO_DEVICE;
	desc = macho_io_service_description(record);
	switch (desc->backend_kind) {
	case MACHO_IO_BACKEND_WATCHDOG:
		if (connect_type != 0 && connect_type != 1)
			return MACHO_IO_UNSUPPORTED;
		uc_kind = MACHO_IO_AUX_UC_WATCHDOG;
		uc_cls = "IOWatchdogUserClient";
		break;
	case MACHO_IO_BACKEND_SMC:
		if (connect_type != 0 && connect_type != 1)
			return MACHO_IO_UNSUPPORTED;
		uc_kind = MACHO_IO_AUX_UC_SMC;
		uc_cls = "AppleSMCClient";
		break;
	case MACHO_IO_BACKEND_ALS:
		if (connect_type != 0 && connect_type != 0x65737563U /* 'esuc' */)
			return MACHO_IO_UNSUPPORTED;
		uc_kind = MACHO_IO_AUX_UC_ALS;
		uc_cls = "IOHIDEventServiceUserClient";
		uc_2022 = true;
		break;
	case MACHO_IO_BACKEND_KBD_BACKLIGHT:
		if (connect_type != 0 && connect_type != 0x00484944U /* 'HID' */ &&
		    connect_type != 0x48494400U && connect_type != 0x48494420U)
			return MACHO_IO_UNSUPPORTED;
		uc_kind = MACHO_IO_AUX_UC_KBD_BL;
		uc_cls = "IOHIDLibUserClient";
		uc_2022 = true;
		break;
	case MACHO_IO_BACKEND_CAMERA:
		if (connect_type != 0)
			return MACHO_IO_UNSUPPORTED;
		uc_kind = MACHO_IO_AUX_UC_CAMERA;
		uc_cls = "AppleCameraUserClient";
		break;
	default:
		return MACHO_IO_UNSUPPORTED;
	}

	uc = kzalloc_obj(*uc, GFP_KERNEL_ACCOUNT);
	if (!uc)
		return MACHO_IO_NO_MEMORY;
	mutex_init(&uc->wake_lock);
	INIT_WORK(&uc->release_work, macho_io_aux_uc_release_work);
	INIT_WORK(&uc->notify_work, macho_io_aux_uc_deliver_work);

	if (uc_kind == MACHO_IO_AUX_UC_ALS) {
		uc->als_client = macho_als_client_create(desc->entry_id,
							 macho_io_aux_uc_als_wake, uc);
		if (IS_ERR_OR_NULL(uc->als_client)) {
			int err = uc->als_client ? PTR_ERR(uc->als_client) : -ENOMEM;

			mutex_destroy(&uc->wake_lock);
			kfree(uc);
			return err == -ENOMEM ? MACHO_IO_NO_MEMORY : MACHO_IO_NO_DEVICE;
		}
	} else if (uc_kind == MACHO_IO_AUX_UC_KBD_BL) {
		uc->kbd_bl_client = macho_kbd_bl_client_create();
		if (IS_ERR_OR_NULL(uc->kbd_bl_client)) {
			int err = uc->kbd_bl_client ? PTR_ERR(uc->kbd_bl_client) : -ENOMEM;

			mutex_destroy(&uc->wake_lock);
			kfree(uc);
			return err == -ENOMEM ? MACHO_IO_NO_MEMORY : MACHO_IO_NO_DEVICE;
		}
	} else if (uc_kind == MACHO_IO_AUX_UC_CAMERA) {
		uc->camera_client = macho_camera_client_open((u32)desc->backend_cookie,
							     current->mm,
							     macho_io_aux_uc_camera_notify,
							     uc);
		if (IS_ERR(uc->camera_client)) {
			int err = PTR_ERR(uc->camera_client);

			uc->camera_client = NULL;
			mutex_destroy(&uc->wake_lock);
			kfree(uc);
			if (err == -EPERM || err == -EACCES)
				return MACHO_IO_NOT_PERMITTED;
			if (err == -ENOMEM)
				return MACHO_IO_NO_MEMORY;
			return MACHO_IO_NO_DEVICE;
		}
	}

	ep = macho_endpoint_alloc();
	if (!ep) {
		macho_io_aux_uc_teardown_backend(uc, current->mm);
		mutex_destroy(&uc->wake_lock);
		kfree(uc);
		return MACHO_IO_NO_MEMORY;
	}

	classes[class_count++] = uc_cls;
	if (uc_2022)
		classes[class_count++] = "IOUserClient2022";
	classes[class_count++] = "IOUserClient";
	classes[class_count++] = "IOService";
	classes[class_count++] = "IORegistryEntry";
	classes[class_count++] = "OSObject";
	snprintf(creator, sizeof(creator), "pid %d, %s",
		 task_tgid_vnr(current), current->comm);
	uc_props[0] = (struct macho_io_string_property){
		.key = "IOUserClientCreator", .value = creator,
	};
	uc_props[1] = (struct macho_io_string_property){
		.key = "IOClass", .value = uc_cls,
	};
	uc_desc.entry_id = MACHO_IO_AUX_UC_ID_BASE +
			   (u64)atomic64_inc_return(&macho_io_aux_uc_seq);
	uc_desc.parent_id = desc->entry_id;
	uc_desc.backend_kind = MACHO_PORT_IO_SERVICE;
	uc_desc.name = uc_cls;
	uc_desc.classes = classes;
	uc_desc.class_count = class_count;
	uc_svc = macho_io_service_create_with_strings(&uc_desc, uc_props,
						      ARRAY_SIZE(uc_props));
	if (IS_ERR(uc_svc)) {
		macho_endpoint_put(ep);
		macho_io_aux_uc_teardown_backend(uc, current->mm);
		mutex_destroy(&uc->wake_lock);
		kfree(uc);
		return MACHO_IO_NO_MEMORY;
	}

	uc->uc_kind = uc_kind;
	uc->connect_type = connect_type;
	uc->monitoring_enabled = false;
	uc->service = macho_io_service_get(record);
	uc->uc_svc = uc_svc;

	ep->kobject_kind = MACHO_PORT_IO_SERVICE;
	ep->kobject = uc;
	ep->kobject_release = macho_io_aux_uc_release;
	*out_ep = ep;
	return KERN_SUCCESS;
}

static int macho_io_aks_set_notification_port(struct macho_ipc *ipc,
					      const struct macho_rpc *rpc,
					      u32 size,
					      enum macho_port_kind kind,
					      void *kobject)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed request;
	struct macho_endpoint *wake = NULL;
	struct macho_ipc_port *port;
	u8 disp;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	disp = request.port.descriptor.disposition;
	if (request.port.count != 1 ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    (disp != MACH_MSG_TYPE_MAKE_SEND && disp != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_HEADER;
	if (kind == MACHO_PORT_IO_AKS_CLIENT) {
		struct macho_io_service *svc __free(macho_io_service_put) =
			macho_aks_iokit_uc_service(kobject);

		if (!svc)
			return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT,
					       MACHO_IO_NOT_OPEN);
	} else {
		struct macho_io_service *svc __free(macho_io_service_put) =
			macho_acm_iokit_uc_service(kobject);

		if (!svc)
			return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT,
					       MACHO_IO_NOT_OPEN);
	}

	scoped_guard(mutex, &ipc->lock) {
		if (!rpc->destination)
			return MACH_SEND_INVALID_DEST;
		if (request.port.descriptor.name) {
			port = macho_port_find(ipc, request.port.descriptor.name);
			if (disp == MACH_MSG_TYPE_MAKE_SEND) {
				if (!port || !port->receive || !port->endpoint ||
				    port->special_reply || port->timer ||
				    port->endpoint->reply_port)
					return MACH_SEND_INVALID_RIGHT;
			} else if (!port || !port->refs || port->send_once ||
				   !port->endpoint) {
				return MACH_SEND_INVALID_RIGHT;
			}
			wake = macho_make_send_hold(port->endpoint);
		}
	}
	if (kind == MACHO_PORT_IO_AKS_CLIENT)
		macho_aks_iokit_set_notification_port(kobject, request.type,
						      wake, request.reference);
	else
		macho_send_drop(wake);
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, KERN_SUCCESS);
}

static int macho_io_aux_uc_set_notification_port(struct macho_ipc *ipc,
						 const struct macho_rpc *rpc,
						 u32 size,
						 struct macho_io_aux_user_client *uc)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed request;
	struct macho_endpoint *wake = NULL;
	struct macho_ipc_port *port;
	u8 disp;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	disp = request.port.descriptor.disposition;
	if (request.port.count != 1 ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    (disp != MACH_MSG_TYPE_MAKE_SEND && disp != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_HEADER;
	if (READ_ONCE(uc->closed))
		return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT,
				       MACHO_IO_NOT_OPEN);

	scoped_guard(mutex, &ipc->lock) {
		if (!rpc->destination)
			return MACH_SEND_INVALID_DEST;
		if (request.port.descriptor.name) {
			port = macho_port_find(ipc, request.port.descriptor.name);
			if (disp == MACH_MSG_TYPE_MAKE_SEND) {
				if (!port || !port->receive || !port->endpoint ||
				    port->special_reply || port->timer ||
				    port->endpoint->reply_port)
					return MACH_SEND_INVALID_RIGHT;
			} else if (!port || !port->refs || port->send_once ||
				   !port->endpoint) {
				return MACH_SEND_INVALID_RIGHT;
			}
			wake = macho_make_send_hold(port->endpoint);
		}
	}
	scoped_guard(mutex, &uc->wake_lock) {
		uc->wake_reference = request.reference;
		swap(uc->wake, wake);
		if (uc->wake && uc->uc_kind == MACHO_IO_AUX_UC_ALS &&
		    uc->als_client && macho_als_client_pending(uc->als_client))
			schedule_work(&uc->notify_work);
	}
	macho_send_drop(wake);
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, KERN_SUCCESS);
}

static u32 macho_io_aux_uc_method(struct macho_io_aux_user_client *uc,
				  const struct macho_reims_record *request,
				  const void *input,
				  struct macho_reims_record *answer,
				  void *output)
{
	u32 sc_out;
	size_t st_out;
	u32 status;

	if (!uc || READ_ONCE(uc->closed))
		return MACHO_IO_NOT_OPEN;

	if (uc->uc_kind == MACHO_IO_AUX_UC_SMC) {
		if (request->scalar_count || request->scalar_capacity)
			return MACHO_IO_BAD_ARGUMENT;
		st_out = request->struct_capacity;
		status = macho_smc_client_method(request->selector,
						 input, request->struct_size,
						 output, &st_out);
		if (!status)
			answer->struct_size = (u32)st_out;
		return status;
	}

	if (uc->uc_kind == MACHO_IO_AUX_UC_ALS) {
		if (!uc->als_client)
			return MACHO_IO_NOT_OPEN;
		sc_out = request->scalar_capacity;
		st_out = request->struct_capacity;
		status = macho_als_client_method(uc->als_client, request->selector,
						 request->scalars, request->scalar_count,
						 input, request->struct_size,
						 answer->scalars, &sc_out,
						 output, &st_out);
		if (!status) {
			answer->scalar_count = sc_out;
			answer->struct_size = (u32)st_out;
		}
		return status;
	}

	if (uc->uc_kind == MACHO_IO_AUX_UC_KBD_BL) {
		if (!uc->kbd_bl_client)
			return MACHO_IO_NOT_OPEN;
		sc_out = request->scalar_capacity;
		st_out = request->struct_capacity;
		status = macho_kbd_bl_client_method(uc->kbd_bl_client, request->selector,
						    request->scalars, request->scalar_count,
						    input, request->struct_size,
						    answer->scalars, &sc_out,
						    output, &st_out);
		if (!status) {
			answer->scalar_count = sc_out;
			answer->struct_size = (u32)st_out;
		}
		return status;
	}

	if (uc->uc_kind == MACHO_IO_AUX_UC_CAMERA) {
		if (!uc->camera_client)
			return MACHO_IO_NOT_OPEN;
		sc_out = request->scalar_capacity;
		st_out = request->struct_capacity;
		status = macho_camera_client_method(uc->camera_client, request->selector,
						    request->scalars, request->scalar_count,
						    input, request->struct_size,
						    answer->scalars, &sc_out,
						    output, &st_out);
		if (!status) {
			answer->scalar_count = sc_out;
			answer->struct_size = (u32)st_out;
		}
		return status;
	}

	if (uc->uc_kind == MACHO_IO_AUX_UC_WATCHDOG) {
		switch (request->selector) {
		case 0: /* CheckEnabled */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity != 1 || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			answer->scalars[0] = READ_ONCE(uc->monitoring_enabled) ? 1ULL : 0ULL;
			answer->scalar_count = 1;
			return KERN_SUCCESS;
		case 1: /* Checkin */
		case 6: /* TestCPUHang */
		case 8: /* TestIOKitBusy */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			return KERN_SUCCESS;
		case 2: /* PanicRequest */
			if (request->scalar_count || !request->struct_size ||
			    request->scalar_capacity || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			pr_warn_ratelimited("darwin: IOWatchdog userspace timeout report ignored (%u bytes)\n",
					    request->struct_size);
			return KERN_SUCCESS;
		case 3: /* DisableUserspaceMonitoring */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			WRITE_ONCE(uc->monitoring_enabled, false);
			return KERN_SUCCESS;
		case 4: /* ReenableUserspaceMonitoring */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			WRITE_ONCE(uc->monitoring_enabled, true);
			return KERN_SUCCESS;
		case 5: /* CheckUserspaceDefanged */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity != 1 || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			answer->scalars[0] = READ_ONCE(uc->monitoring_enabled) ? 0ULL : 1ULL;
			answer->scalar_count = 1;
			return KERN_SUCCESS;
		case 7: /* TestSocWatchdog */
			if (request->scalar_count != 1 || request->struct_size ||
			    request->scalar_capacity > 1 || request->struct_capacity)
				return MACHO_IO_BAD_ARGUMENT;
			if (request->scalar_capacity == 1) {
				answer->scalars[0] = 0;
				answer->scalar_count = 1;
			}
			return KERN_SUCCESS;
		case 9: /* CheckIOKitMonitoringEnabled */
			if (request->scalar_count || request->struct_size ||
			    request->scalar_capacity || request->struct_capacity < 2)
				return MACHO_IO_BAD_ARGUMENT;
			memset(output, 0, 2);
			answer->struct_size = 2;
			return KERN_SUCCESS;
		default:
			return MACHO_IO_UNSUPPORTED;
		}
	}

	return MACHO_IO_UNSUPPORTED;
}

static int macho_io_open(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			 enum macho_port_kind service, struct macho_io_service *record,
			 const struct macho_fb_snapshot *fb, u64 cookie, u32 size)
{
	struct macho_io_open_request request;
	struct macho_io_open_reply reply = {
		.port.header = macho_reply_header(rpc, MIG_IO_OPEN_EXTENDED, sizeof(reply)),
		.port.count = 1,
		.port.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};
	enum macho_port_kind kind = MACHO_PORT_LOCAL;
	struct macho_endpoint *endpoint = NULL;
	u64 value = 0;
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)) ||
	    memcmp(request.properties_ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.count != 2 || request.task.name != MACH_TASK_SELF_NAME ||
	    request.task.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.task.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.properties_address[0] || request.properties_address[1] ||
	    (request.properties_flags & 0xff00ffff) != (1U << 24) ||
	    request.properties_size || request.properties_count ||
	    !READ_ONCE(ipc->task_refs))
		return MACH_SEND_INVALID_HEADER;
	{
		const char *svc_classes[MACHO_IO_MAX_CLASS_CHAIN];
		struct macho_io_lineage svc_lin = {};
		size_t svc_nclasses = macho_io_fill_record_classes(service, record,
								   svc_classes);
		int sberr;

		macho_io_append_service_lineage(&svc_lin, service, record);
		sberr = macho_sandbox_check_iokit_open_service(svc_classes,
							       svc_nclasses,
							       svc_lin.classes,
							       svc_lin.count,
							       request.type);
		macho_io_lineage_release(&svc_lin);
		if (sberr)
			return macho_rpc_error(ipc, rpc, MIG_IO_OPEN_EXTENDED,
					       MACHO_IO_NOT_PERMITTED);
	}

	reply.port.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	switch (service) {
	case MACHO_PORT_IO_PM_DOMAIN:
	case MACHO_PORT_IO_FB:
	case MACHO_PORT_IO_HID_SYSTEM:
	case MACHO_PORT_IO_GPU_WRANGLER:
	case MACHO_PORT_IO_SURFACE_ROOT:
	case MACHO_PORT_IO_DISPLAY_WRANGLER:
	case MACHO_PORT_IO_POINTER_SERVICE:
	case MACHO_PORT_IO_BLUETOOTH_CONTROLLER:
	case MACHO_PORT_IO_LIFS_SERVICE:
	case MACHO_PORT_IO_NETWORK_STACK:
	case MACHO_PORT_IO_GRAPHICS_CONTROL:
	case MACHO_PORT_IO_AUDIO_ENGINE:
	case MACHO_PORT_IO_AUDIO_CONTROL:
	case MACHO_PORT_IO_REIMS_ACCELERATOR:
	case MACHO_PORT_IO_AMFI_SERVICE:
	case MACHO_PORT_IO_AKS_SERVICE:
	case MACHO_PORT_IO_ACM_SERVICE:
		break;
	default:
		if (record && (macho_diskimage_is_service(record) ||
			       macho_apfs_is_service(record) ||
			       macho_io_is_aux_uc_service(record)))
			break;
		reply.result = MACHO_IO_UNSUPPORTED;
		goto out;
	}

	if (service == MACHO_PORT_IO_AMFI_SERVICE) {
		struct macho_amfi_user_client *amfi_uc = NULL;

		reply.result = macho_amfi_iokit_open(request.type, &amfi_uc);
		if (!reply.result) {
			endpoint = macho_endpoint_alloc();
			if (!endpoint) {
				(void)macho_amfi_iokit_close(amfi_uc);
				macho_amfi_iokit_release(amfi_uc);
				return MACH_SEND_NO_BUFFER;
			}
			endpoint->kobject_kind = MACHO_PORT_IO_AMFI_CLIENT;
			endpoint->kobject = amfi_uc;
			endpoint->kobject_release = macho_amfi_iokit_release;
		}
	} else if (service == MACHO_PORT_IO_AKS_SERVICE) {
		struct macho_aks_user_client *aks_uc = NULL;

		reply.result = macho_aks_iokit_open(request.type, &aks_uc);
		if (!reply.result) {
			endpoint = macho_endpoint_alloc();
			if (!endpoint) {
				(void)macho_aks_iokit_close(aks_uc);
				macho_aks_iokit_release(aks_uc);
				return MACH_SEND_NO_BUFFER;
			}
			endpoint->kobject_kind = MACHO_PORT_IO_AKS_CLIENT;
			endpoint->kobject = aks_uc;
			endpoint->kobject_release = macho_aks_iokit_release;
		}
	} else if (service == MACHO_PORT_IO_ACM_SERVICE) {
		struct macho_acm_user_client *acm_uc = NULL;

		reply.result = macho_acm_iokit_open(request.type, &acm_uc);
		if (!reply.result) {
			endpoint = macho_endpoint_alloc();
			if (!endpoint) {
				(void)macho_acm_iokit_close(acm_uc);
				macho_acm_iokit_release(acm_uc);
				return MACH_SEND_NO_BUFFER;
			}
			endpoint->kobject_kind = MACHO_PORT_IO_ACM_CLIENT;
			endpoint->kobject = acm_uc;
			endpoint->kobject_release = macho_acm_iokit_release;
		}
	} else if (record && macho_diskimage_is_service(record)) {
		reply.result = macho_diskimage_service_open(record,
							    request.type,
							    MACHO_PORT_IO_DISKIMAGE_CLIENT,
							    &endpoint);
	} else if (record && macho_apfs_is_service(record)) {
		reply.result = macho_apfs_service_open(record,
						       request.type,
						       MACHO_PORT_IO_APFS_CLIENT,
						       &endpoint);
	} else if (record && macho_io_is_aux_uc_service(record)) {
		reply.result = macho_io_aux_uc_open(record, request.type, &endpoint);
	} else if (service == MACHO_PORT_IO_GRAPHICS_CONTROL) {
		if (request.type != MACHO_AGDC_CLIENT_TYPE) {
			reply.result = MACHO_IO_UNSUPPORTED;
			goto out;
		}
		endpoint = macho_io_graphics_control_open(cookie);
		if (IS_ERR(endpoint)) {
			reply.result = PTR_ERR(endpoint) == -ENOMEM ? MACHO_IO_NO_MEMORY :
				       MACHO_IO_NO_DEVICE;
			endpoint = NULL;
		}
	} else if (service == MACHO_PORT_IO_AUDIO_ENGINE ||
		   service == MACHO_PORT_IO_AUDIO_CONTROL) {
		endpoint = service == MACHO_PORT_IO_AUDIO_ENGINE ?
			macho_io_audio_engine_uc_open(cookie, current->mm) :
			macho_io_audio_control_uc_open(cookie);
		if (IS_ERR(endpoint)) {
			reply.result = PTR_ERR(endpoint) == -ENOMEM ? MACHO_IO_NO_MEMORY :
				       MACHO_IO_NO_DEVICE;
			endpoint = NULL;
		}
	} else if (service == MACHO_PORT_IO_REIMS_ACCELERATOR) {
		struct macho_reims_client *client = NULL;
		int error;

		if (request.type == MACHO_REIMS_DISPLAY_PIPE_TYPE) {
			struct macho_reims_pipe *pipe = macho_reims_pipe_open(cookie);

			if (!IS_ERR(pipe)) {
				kind = MACHO_PORT_IO_REIMS_PIPE;
				value = (unsigned long)pipe;
				goto out;
			}
			error = PTR_ERR(pipe);
		} else {
			client = macho_reims_open(cookie, request.type, current->mm);
			error = PTR_ERR_OR_ZERO(client);
		}

		if (!error) {
			kind = MACHO_PORT_IO_REIMS_CLIENT;
			value = (unsigned long)client;
		} else {
			switch (error) {
			case -ENOMEM:
				reply.result = MACHO_IO_NO_MEMORY;
				break;
			case -EINTR:
				reply.result = MACHO_IO_ABORTED;
				break;
			case -EOPNOTSUPP:
				reply.result = MACHO_IO_UNSUPPORTED;
				break;
			default:
				reply.result = MACHO_IO_NO_DEVICE;
				break;
			}
		}
	} else if (service == MACHO_PORT_IO_POINTER_SERVICE) {
		struct macho_pointer_client *client;

		if (request.type != MACHO_IO_POINTER_USER_CLIENT)
			reply.result = MACHO_IO_UNSUPPORTED;
		else if (!darwin_mm_ro(current->mm)->hid_event_service_access)
			reply.result = MACHO_IO_NOT_PERMITTED;
		else {
			client = macho_pointer_client_create(cookie, MACHO_IO_POINTER_ID_BASE + cookie);
			if (IS_ERR(client)) {
				reply.result = PTR_ERR(client) == -ENODEV ?
					MACHO_IO_NO_DEVICE : MACHO_IO_NO_MEMORY;
			} else {
				kind = MACHO_PORT_IO_POINTER_CONNECTION;
				value = (unsigned long)client;
			}
		}
	} else if (service == MACHO_PORT_IO_HID_SYSTEM &&
		   request.type == MACHO_IO_HID_PARAM_CONNECT_TYPE) {
		if (macho_hid_session_events_open())
			kind = MACHO_PORT_IO_HID_PARAM_CLIENT;
		else
			reply.result = MACHO_IO_NOT_OPEN;
	} else if (request.type &&
		   !(fb && request.type == 1) &&
		   (service != MACHO_PORT_IO_GPU_WRANGLER ||
		    request.type != MACHO_IO_GPU_WRANGLER_FULL_STATE)) {
		reply.result = MACHO_IO_UNSUPPORTED;
	} else if (service == MACHO_PORT_IO_GPU_WRANGLER) {
		if (!darwin_mm_ro(current->mm)->gpu_wrangler_access) {
			reply.result = MACHO_IO_NOT_PERMITTED;
		} else {
			kind = MACHO_PORT_IO_GPU_WRANGLER_CONNECTION;
			value = request.type;
		}
	} else if (service == MACHO_PORT_IO_BLUETOOTH_CONTROLLER) {
		if (uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
		    darwin_mm_ro(current->mm)->bluetooth_iokit_access)
			kind = MACHO_PORT_IO_BLUETOOTH_CLIENT;
		else
			reply.result = MACHO_IO_NOT_PERMITTED;
	} else if (service == MACHO_PORT_IO_NETWORK_STACK) {
		kind = MACHO_PORT_IO_NETWORK_STACK_CLIENT;
	} else if (service == MACHO_PORT_IO_LIFS_SERVICE) {
		struct file *file = get_mm_exe_file(current->mm);

		if (ipc->recovery_image && file && macho_recovery_livefs_registration(file))
			kind = MACHO_PORT_IO_LIFS_CLIENT;
		else
			reply.result = MACHO_IO_NOT_PERMITTED;
		if (file)
			fput(file);
	} else if (service == MACHO_PORT_IO_DISPLAY_WRANGLER) {
		kind = MACHO_PORT_IO_ACCELERATION_CLIENT;
	} else if (service == MACHO_PORT_IO_SURFACE_ROOT) {
		kind = MACHO_PORT_IO_SURFACE_USER_CLIENT;
	} else if (service == MACHO_PORT_IO_PM_DOMAIN) {
		if (macho_io_power_available())
			kind = MACHO_PORT_IO_PM_USER_CLIENT;
		else
			reply.result = MACHO_IO_NO_DEVICE;
	} else if (fb) {
		if (!fb->bgrx8888) {
			reply.result = MACHO_IO_UNSUPPORTED;
		} else if (request.type == 1) {
			/* kIOFBSharedConnectType requires an active shared cursor segment. */
			struct file *cur = macho_fb_get_cursor(fb->cookie, NULL);

			if (!cur) {
				reply.result = MACHO_IO_UNSUPPORTED;
			} else {
				fput(cur);
				kind = MACHO_PORT_IO_CONNECTION;
				value = fb->cookie | MACHO_FB_SHARED_CONN_BIT;
			}
		} else if (!macho_fb_claim(fb->cookie)) {
			reply.result = MACHO_IO_UNSUPPORTED;
		} else {
			kind = MACHO_PORT_IO_CONNECTION;
			value = fb->cookie;
		}
	} else if (!darwin_mm_ro(current->mm)->hid_server_access) {
		/* IOHIDSystem reports a failed user-client initialization this way. */
		reply.result = MACHO_IO_NO_MEMORY;
	} else {
		struct macho_hid_session *session = macho_hid_session_create();

		if (!IS_ERR(session)) {
			kind = MACHO_PORT_IO_HID_CONNECTION;
			value = (unsigned long)session;
		} else if (PTR_ERR(session) == -ENODEV) {
			reply.result = MACHO_IO_NO_DEVICE;
		} else {
			reply.result = MACHO_IO_NO_MEMORY;
		}
	}

out:
	if (!reply.result) {
		enum macho_port_kind uc_kind =
			(endpoint && endpoint->kobject_kind) ?
			endpoint->kobject_kind : kind;
		struct macho_io_service *uc_record __free(macho_io_service_put) = NULL;
		const char *uc_classes[MACHO_IO_MAX_CLASS_CHAIN];
		struct macho_io_lineage uc_lin = {};
		size_t uc_nclasses;
		int sberr;

		if (uc_kind == MACHO_PORT_IO_AMFI_CLIENT && endpoint)
			uc_record = macho_amfi_iokit_uc_entry(endpoint->kobject);
		else if (uc_kind == MACHO_PORT_IO_AKS_CLIENT && endpoint)
			uc_record = macho_aks_iokit_uc_entry(endpoint->kobject);
		else if (uc_kind == MACHO_PORT_IO_ACM_CLIENT && endpoint)
			uc_record = macho_acm_iokit_uc_entry(endpoint->kobject);
		else if (uc_kind == MACHO_PORT_IO_DISKIMAGE_CLIENT && endpoint)
			uc_record = macho_diskimage_client_uc_service(endpoint);
		else if (uc_kind == MACHO_PORT_IO_APFS_CLIENT && endpoint)
			uc_record = macho_apfs_client_uc_service(endpoint);
		else if (endpoint && macho_io_is_aux_uc_endpoint(endpoint))
			uc_record = macho_io_aux_uc_entry(endpoint->kobject);

		uc_nclasses = uc_record ?
			macho_io_fill_record_classes(MACHO_PORT_IO_SERVICE,
						     uc_record, uc_classes) :
			macho_io_fill_uc_classes(uc_kind, request.type,
						 uc_classes);
		for (size_t i = 0; i < uc_nclasses; i++)
			macho_io_append_unique_class(uc_lin.classes, &uc_lin.count,
						     ARRAY_SIZE(uc_lin.classes),
						     uc_classes[i]);
		macho_io_append_service_lineage(&uc_lin, service, record);
		sberr = macho_sandbox_check_iokit_open_uc(uc_classes, uc_nclasses,
							  uc_lin.classes,
							  uc_lin.count);
		macho_io_lineage_release(&uc_lin);
		if (sberr) {
			macho_io_abort_transfer(kind, value);
			if (endpoint) {
				if (uc_kind == MACHO_PORT_IO_AMFI_CLIENT)
					(void)macho_amfi_iokit_close(endpoint->kobject);
				else if (uc_kind == MACHO_PORT_IO_AKS_CLIENT)
					(void)macho_aks_iokit_close(endpoint->kobject);
				else if (uc_kind == MACHO_PORT_IO_ACM_CLIENT)
					(void)macho_acm_iokit_close(endpoint->kobject);
				else if (uc_kind == MACHO_PORT_IO_DISKIMAGE_CLIENT)
					(void)macho_diskimage_client_close(endpoint);
				else if (uc_kind == MACHO_PORT_IO_APFS_CLIENT)
					(void)macho_apfs_client_close(endpoint);
				else if (macho_io_is_aux_uc_endpoint(endpoint))
					(void)macho_io_aux_uc_close(endpoint->kobject);
				macho_endpoint_put(endpoint);
				endpoint = NULL;
			}
			kind = MACHO_PORT_LOCAL;
			value = 0;
			reply.result = MACHO_IO_NOT_PERMITTED;
		}
	}
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					      kind, value, endpoint, NULL);
	macho_endpoint_put(endpoint);
	return result;
}

/* Variable-array MIG routines share the same scalar/structure method tail. */
static int macho_io_async_method_prefix(const struct macho_rpc *rpc, u32 size,
					struct macho_io_async *async,
					struct macho_port_descriptor *wake,
					struct macho_io_method *method, u32 *prefix)
{
	struct {
		struct macho_msg_header header;
		u32 descriptors;
		struct macho_port_descriptor wake;
		u8 ndr[8];
		u32 reference_count;
	} base;
	u32 words;

	static_assert(sizeof(base) == 52);
	if (size < sizeof(base) + 2 * sizeof(u32) + sizeof(struct macho_io_method_tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &base, sizeof(base)) ||
	    memcmp(base.ndr, macho_ndr, sizeof(base.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (base.descriptors != 1 || base.wake.type != MACH_MSG_PORT_DESCRIPTOR ||
	    base.wake.disposition != MACH_MSG_TYPE_MAKE_SEND || !base.wake.name ||
	    base.reference_count > ARRAY_SIZE(async->references))
		return MACH_SEND_INVALID_HEADER;
	words = base.reference_count * sizeof(u64);
	*prefix = sizeof(base) + words + 2 * sizeof(u32);
	if (size < *prefix + sizeof(struct macho_io_method_tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(base), async->references, words) ||
	    macho_rpc_read(rpc, sizeof(base) + words, &method->selector, 2 * sizeof(u32)))
		return MACH_SEND_INVALID_DATA;
	async->reference_count = base.reference_count;
	*wake = base.wake;
	return 0;
}

int macho_io_async_send(const struct macho_io_async *async, struct mm_struct *owner,
			u32 result, const u64 *words, u32 count)
{
	struct {
		struct macho_msg_header header;
		u32 size, type;
		u64 references[8];
		u32 result;
		u64 arguments[];
	} __packed *message;
	struct macho_msg *msg;
	u32 size;
	int error;

	if (!async->wake || async->reference_count > ARRAY_SIZE(message->references) || count > 16)
		return -EINVAL;
	size = sizeof(*message) + count * sizeof(u64);
	msg = macho_msg_alloc_kernel(size);
	if (!msg)
		return -ENOMEM;
	msg->hid_owner = owner;
	mmgrab(owner);

	message = (void *)msg->data;
	message->header.bits = MACH_MSG_TYPE_PORT_SEND << 8;
	message->header.size = size;
	message->header.id = 53;
	message->size = sizeof(message->result) + count * sizeof(u64);
	message->type = 150; /* kIOAsyncCompletionNotificationType. */
	memcpy(message->references, async->references,
	       async->reference_count * sizeof(u64));
	message->references[0] = 0;
	message->result = result;
	memcpy(message->arguments, words, count * sizeof(u64));
	error = macho_endpoint_enqueue(async->wake, msg, true, NULL);
	if (error)
		macho_msg_free(msg);
	return error;
}

#define MACHO_IO_DRIVER_STACK_MAX	256U

struct macho_io_driver_reply {
	struct macho_mig_result result;
	u32 length;
	u8 payload[];
};

static int macho_io_driver_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  const struct macho_msg_header *header, enum macho_port_kind kind)
{
	struct macho_io_method method;
	struct macho_io_async async = {};
	struct macho_port_descriptor wake = {};
	const bool is_async = header->id != MIG_IO_CONNECT_METHOD;
	const u32 size = header->size;
	u32 prefix;
	struct macho_io_method_tail tail;
	struct macho_reims_record request = {}, answer = {};
	struct macho_reims_client *client;
	const u32 suffix_size = sizeof(tail) - sizeof(tail.input_size);
	union {
		u8 struct_in_stack[MACHO_IO_DRIVER_STACK_MAX];
		u8 reply_stack[sizeof(struct macho_io_driver_reply) + MACHO_IO_DRIVER_STACK_MAX +
			       sizeof(u32) + MACHO_REIMS_SCALARS * sizeof(u64) + sizeof(u64)];
	} __aligned(8) stack_buf;
	u8 struct_out_stack[MACHO_IO_DRIVER_STACK_MAX] __aligned(8);
	u8 *heap_in __free(kvfree) = NULL, *heap_out __free(kvfree) = NULL;
	const void *input = NULL;
	void *output = NULL;
	struct macho_io_driver_reply *heap_reply __free(kfree) = NULL, *reply;
	u32 scalar_size, inband_offset, inband_size, result, reply_size;
	u8 *end;

	if (is_async) {
		result = macho_io_async_method_prefix(rpc, size, &async, &wake, &method, &prefix);
		if (result)
			return result;
	} else {
		prefix = sizeof(method);
		if (size < prefix + sizeof(tail))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &method, sizeof(method)) ||
		    memcmp(method.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
	}
	if (method.scalar_count > MACHO_REIMS_SCALARS)
		return MACH_SEND_INVALID_HEADER;
	scalar_size = method.scalar_count * sizeof(u64);
	inband_offset = prefix + scalar_size + sizeof(tail.input_size);
	if (size < inband_offset + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, prefix, request.scalars, scalar_size) ||
	    macho_rpc_read(rpc, inband_offset - sizeof(tail.input_size),
			   &tail.input_size, sizeof(tail.input_size)) ||
	    macho_rpc_read(rpc, size - suffix_size, (u8 *)&tail + sizeof(tail.input_size),
			   suffix_size))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != inband_offset + ALIGN(tail.input_size, sizeof(u32)) + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (tail.output_count > MACHO_REIMS_SCALARS ||
	    tail.output_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    tail.ool_input_size > ((kind == MACHO_PORT_IO_AMFI_CLIENT ||
				    kind == MACHO_PORT_IO_AKS_CLIENT ||
				    kind == MACHO_PORT_IO_ACM_CLIENT) ? SZ_4M :
				   kind == MACHO_PORT_IO_SERVICE ? SZ_1M :
				   MACHO_REIMS_INPUT_MAX) ||
	    tail.ool_output_size > ((kind == MACHO_PORT_IO_AKS_CLIENT ||
				     kind == MACHO_PORT_IO_ACM_CLIENT) ?
				    MACHO_AKS_IO_MAX_STRUCT_OUT :
				    MACHO_REIMS_OUTPUT_MAX) ||
	    (!!tail.ool_input != !!tail.ool_input_size) ||
	    (!!tail.ool_output != !!tail.ool_output_size) ||
	    (tail.input_size && tail.ool_input) ||
	    (tail.output_size && tail.ool_output))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_BAD_ARGUMENT);

	request.selector = method.selector;
	request.scalar_count = method.scalar_count;
	request.scalar_capacity = tail.output_count;
	request.struct_size = tail.ool_input_size ?: tail.input_size;
	request.struct_capacity = tail.ool_output_size ?: tail.output_size;
	if (tail.ool_output && !access_ok(u64_to_user_ptr(tail.ool_output), tail.ool_output_size))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_VM_ERROR);
	if (request.struct_size) {
		if (request.struct_size <= sizeof(stack_buf.struct_in_stack)) {
			if (tail.ool_input) {
				if (copy_from_user(stack_buf.struct_in_stack,
						   u64_to_user_ptr(tail.ool_input),
						   request.struct_size))
					return macho_rpc_error(ipc, rpc, header->id,
							       MACHO_IO_VM_ERROR);
			} else if (macho_rpc_read(rpc, inband_offset, stack_buf.struct_in_stack,
						  tail.input_size)) {
				return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_VM_ERROR);
			}
			input = stack_buf.struct_in_stack;
		} else {
			if (tail.ool_input)
				heap_in = vmemdup_user(u64_to_user_ptr(tail.ool_input),
						       request.struct_size);
			else
				heap_in = macho_rpc_memdup(rpc, inband_offset, tail.input_size);
			if (IS_ERR(heap_in)) {
				result = PTR_ERR(no_free_ptr(heap_in)) == -EFAULT ?
					MACHO_IO_VM_ERROR : MACHO_IO_NO_MEMORY;
				return macho_rpc_error(ipc, rpc, header->id, result);
			}
			input = heap_in;
		}
	}
	if (request.struct_capacity) {
		if (request.struct_capacity <= sizeof(struct_out_stack)) {
			memset(struct_out_stack, 0, request.struct_capacity);
			output = struct_out_stack;
		} else {
			heap_out = kvzalloc(request.struct_capacity, GFP_KERNEL_ACCOUNT);
			if (!heap_out)
				return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_MEMORY);
			output = heap_out;
		}
	}
	if (kind == MACHO_PORT_IO_REIMS_PIPE) {
		struct macho_reims_pipe *pipe;

		scoped_guard(mutex, &ipc->lock) {
			if (is_async) {
				struct macho_ipc_port *port = macho_port_find(ipc, wake.name);

				if (!port || !port->receive || !port->endpoint)
					return MACH_SEND_INVALID_RIGHT;
				async.wake = macho_make_send_hold(port->endpoint);
			}
			pipe = macho_reims_pipe_get(rpc->destination->reims_pipe);
		}
		result = pipe ? macho_reims_pipe_method(pipe, ipc, &request, input, &answer, output,
						       is_async ? &async : NULL) : MACHO_IO_NOT_OPEN;
		macho_reims_pipe_put(pipe);
		macho_send_drop(async.wake);
	} else if (kind == MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT) {
		result = macho_io_graphics_control_method(rpc->destination->endpoint->kobject,
							   &request, input, &answer, output);
	} else if (kind == MACHO_PORT_IO_AUDIO_ENGINE_CLIENT) {
		result = macho_io_audio_engine_method(rpc->destination->endpoint->kobject,
						      &request, &answer);
	} else if (kind == MACHO_PORT_IO_AMFI_CLIENT) {
		struct macho_endpoint *ep __free(macho_endpoint_put) = NULL;
		u32 sc_out = request.scalar_capacity;
		size_t st_out = request.struct_capacity;

		scoped_guard(mutex, &ipc->lock) {
			if (rpc->destination && rpc->destination->endpoint &&
			    rpc->destination->endpoint->kobject_kind == MACHO_PORT_IO_AMFI_CLIENT)
				ep = macho_endpoint_get(rpc->destination->endpoint);
		}
		if (!ep)
			return MACH_SEND_INVALID_DEST;
		result = macho_amfi_iokit_external_method(
			ep->kobject, request.selector,
			request.scalars, request.scalar_count,
			input, request.struct_size,
			answer.scalars, &sc_out,
			output, &st_out);
		answer.scalar_count = sc_out;
		answer.struct_size = (u32)st_out;
	} else if (kind == MACHO_PORT_IO_AKS_CLIENT || kind == MACHO_PORT_IO_ACM_CLIENT) {
		struct macho_endpoint *ep __free(macho_endpoint_put) = NULL;
		u32 sc_out = request.scalar_capacity;
		size_t st_out = request.struct_capacity;

		scoped_guard(mutex, &ipc->lock) {
			if (rpc->destination && rpc->destination->endpoint &&
			    rpc->destination->endpoint->kobject_kind == kind)
				ep = macho_endpoint_get(rpc->destination->endpoint);
		}
		if (!ep)
			return MACH_SEND_INVALID_DEST;
		if (kind == MACHO_PORT_IO_AKS_CLIENT)
			result = macho_aks_iokit_call_method(
				ep->kobject, request.selector,
				request.scalars, request.scalar_count,
				input, request.struct_size,
				answer.scalars, &sc_out,
				output, &st_out);
		else
			result = macho_acm_iokit_call_method(
				ep->kobject, request.selector,
				request.scalars, request.scalar_count,
				input, request.struct_size,
				answer.scalars, &sc_out,
				output, &st_out);
		answer.scalar_count = sc_out;
		answer.struct_size = (u32)st_out;
	} else if (kind == MACHO_PORT_IO_SERVICE) {
		struct macho_endpoint *ep __free(macho_endpoint_put) = NULL;

		scoped_guard(mutex, &ipc->lock) {
			if (is_async) {
				struct macho_ipc_port *port = macho_port_find(ipc, wake.name);

				if (!port || !port->receive || !port->endpoint)
					return MACH_SEND_INVALID_RIGHT;
				async.wake = macho_make_send_hold(port->endpoint);
			}
			if (rpc->destination && rpc->destination->kind == MACHO_PORT_LOCAL &&
			    macho_io_is_aux_uc_endpoint(rpc->destination->endpoint))
				ep = macho_endpoint_get(rpc->destination->endpoint);
		}
		if (!ep) {
			macho_send_drop(async.wake);
			return MACH_SEND_INVALID_DEST;
		}
		result = macho_io_aux_uc_method(ep->kobject, &request, input, &answer, output);
		if (is_async && !result && request.selector != 8)
			(void)macho_io_async_send(&async, current->mm, result,
						  answer.scalars, answer.scalar_count);
		macho_send_drop(async.wake);
	} else if (kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
		bool open_ok = false;

		scoped_guard(mutex, &ipc->lock) {
			struct macho_ipc_port *port =
				macho_io_hid_connection(ipc, rpc,
							MACHO_PORT_IO_BLUETOOTH_CLIENT);

			if (!port)
				return MACH_SEND_INVALID_DEST;
			open_ok = port->bluetooth_client &&
				  port->bluetooth_client->owner == current->mm;
		}
		if (!open_ok)
			result = MACHO_IO_NOT_OPEN;
		else if (request.selector == 0)
			result = KERN_SUCCESS;
		else
			result = MACHO_IO_UNSUPPORTED;
	} else {
		scoped_guard(mutex, &ipc->lock)
			client = macho_reims_get(rpc->destination->reims_client);
		if (!client)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_OPEN);
		result = macho_reims_method(client, ipc, &request, input, &answer, output);
		macho_reims_put(client);
	}
	if (result)
		return macho_rpc_error(ipc, rpc, header->id, result);
	if (WARN_ON_ONCE(answer.struct_size > request.struct_capacity ||
			 answer.scalar_count > MACHO_REIMS_SCALARS))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_ERROR);
	if (tail.ool_output && answer.struct_size &&
	    copy_to_user(u64_to_user_ptr(tail.ool_output), output, answer.struct_size))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_VM_ERROR);

	inband_size = tail.ool_output ? 0 : answer.struct_size;
	reply_size = sizeof(*reply) + ALIGN(inband_size, sizeof(u32)) +
		     sizeof(u32) + answer.scalar_count * sizeof(u64) + sizeof(u64);
	if (reply_size <= sizeof(stack_buf.reply_stack)) {
		memset(stack_buf.reply_stack, 0, reply_size);
		reply = (void *)stack_buf.reply_stack;
	} else {
		heap_reply = kzalloc(reply_size, GFP_KERNEL_ACCOUNT);
		if (!heap_reply)
			return MACH_SEND_NO_BUFFER;
		reply = heap_reply;
	}
	reply->result.header = macho_reply_header(rpc, header->id, reply_size);
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->length = inband_size;
	if (inband_size)
		memcpy(reply->payload, output, inband_size);
	end = reply->payload + ALIGN(inband_size, sizeof(u32));
	memcpy(end, &answer.scalar_count, sizeof(u32));
	end += sizeof(u32);
	memcpy(end, answer.scalars, answer.scalar_count * sizeof(u64));
	end += answer.scalar_count * sizeof(u64);
	put_unaligned(tail.ool_output ? (u64)answer.struct_size : 0, (u64 *)end);
	return macho_rpc_reply(ipc, rpc, reply, reply_size, MACHO_PORT_LOCAL, 0);
}

static int macho_io_connect_add_client(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       enum macho_port_kind kind, u32 size)
{
	struct macho_port_reply request;
	struct macho_ipc_port *port;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)))
		return MACH_SEND_INVALID_DATA;
	if (request.count != 1 || request.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND)
		return MACH_SEND_INVALID_HEADER;

	scoped_guard(mutex, &ipc->lock) {
		port = macho_port_find(ipc, request.descriptor.name);
		if (!port || !port->refs || port->receive || port->send_once ||
		    (port->endpoint && READ_ONCE(port->endpoint->dead)))
			result = MACHO_IO_BAD_ARGUMENT;
		else
			result = MACHO_IO_UNSUPPORTED;
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_ADD_CLIENT, result);
}

static u32 macho_io_fb_mutate_cursor(struct macho_ipc *ipc, struct macho_ipc_port *port,
				     const struct macho_fb_snapshot *fb, u32 selector,
				     const u64 *values)
{
	struct macho_fb_cursor_layout layout;
	struct macho_io_fb_cursor_header *header;
	struct page *page;

	scoped_guard(mutex, &ipc->lock) {
		if (!port || port->kind != MACHO_PORT_IO_CONNECTION ||
		    port->fb_cookie != fb->cookie)
			return MACHO_IO_NOT_OPEN;
		if (port->fb_shared)
			return MACHO_IO_NOT_PRIVILEGED;
		if (!port->fb_cursor)
			return KERN_SUCCESS;
		{
			struct file *cur = macho_fb_get_cursor(fb->cookie, &layout);

			if (!cur)
				return KERN_SUCCESS;
			fput(cur);
		}
		page = shmem_read_mapping_page(port->fb_cursor->f_mapping, 0);
		if (IS_ERR(page))
			return MACHO_IO_NO_MEMORY;
		folio_lock(page_folio(page));
		header = kmap_local_page(page);
		switch (selector) {
		case 10: /* SetNewCursor(cursor, frame, options) */
			if ((u32)values[1] < layout.frames)
				header->frame = (s32)values[1];
			header->hardware_active = fb->hw_cursor ? 1 : 0;
			break;
		case 12: /* SetCursorVisible(forDisplay): cursorShow==0 means visible */
			header->show = values[0] ? 0 : 1;
			header->hardware_active = (!header->show && fb->hw_cursor) ? 1 : 0;
			break;
		case 13: /* SetCursorPosition(x, y) */
			header->location[0] = clamp_val((s32)values[0], S16_MIN, S16_MAX);
			header->location[1] = clamp_val((s32)values[1], S16_MIN, S16_MAX);
			header->obscured = 0;
			break;
		}
		kunmap_local(header);
		set_page_dirty(page);
		folio_unlock(page_folio(page));
		put_page(page);
	}
	macho_fb_sync_cursor(fb->cookie);
	return KERN_SUCCESS;
}

static int macho_io_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   const struct macho_fb_snapshot *fb, u32 size)
{
	struct macho_io_method request;
	struct macho_io_method_tail tail;
	struct {
		struct macho_mig_result result;
		u32 output_size;
		u32 payload[(sizeof(struct macho_io_mode_description) >
			     (size_t)MACHO_FB_MAX_MODES * sizeof(u32) ?
			     sizeof(struct macho_io_mode_description) :
			     (size_t)MACHO_FB_MAX_MODES * sizeof(u32)) / sizeof(u32) + 8];
	} reply = {};
	u64 values[6] = {};
	u32 *end = reply.payload;
	const u32 suffix_size = sizeof(tail) - sizeof(tail.input_size);
	u32 scalar_size, input_offset;
	bool fb_shared = false;
	u32 result;

	if (size < sizeof(request) + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.scalar_count > ARRAY_SIZE(values))
		return MACH_SEND_INVALID_HEADER;
	scalar_size = request.scalar_count * sizeof(u64);
	input_offset = sizeof(request) + scalar_size + sizeof(tail.input_size);
	if (size < input_offset + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(request) + scalar_size,
			   &tail.input_size, sizeof(tail.input_size)))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != input_offset + ALIGN(tail.input_size, sizeof(u32)) + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(request), values, scalar_size) ||
	    macho_rpc_read(rpc, size - suffix_size,
			   (u8 *)&tail + sizeof(tail.input_size), suffix_size))
		return MACH_SEND_INVALID_DATA;

	scoped_guard(mutex, &ipc->lock) {
		if (!rpc->destination || rpc->destination->kind != MACHO_PORT_IO_CONNECTION ||
		    rpc->destination->fb_cookie != fb->cookie)
			return MACH_SEND_INVALID_DEST;
		fb_shared = rpc->destination->fb_shared;
	}

	if (tail.ool_output || tail.ool_output_size ||
	    ((tail.ool_input || tail.ool_input_size) &&
	     request.selector != 11 && request.selector != 15) ||
	    (tail.input_size && request.selector != 9 &&
	     request.selector != 11 && request.selector != 15)) {
		result = request.selector && request.selector != 9 &&
			 request.selector != 11 && request.selector != 15 ?
			MACHO_IO_UNSUPPORTED : MACHO_IO_BAD_ARGUMENT;
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	}
	if (!fb->bgrx8888)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED_MODE);

	switch (request.selector) {
	case 0: /* CreateSharedCursor */
		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count != 3 || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_BAD_ARGUMENT);
		result = macho_io_fb_create_cursor(ipc, rpc->destination, fb, values);
		if (result)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
		*end++ = 0; /* No scalar outputs */
		break;
	case 2: { /* GetCurrentDisplayMode */
		u64 mode_depth[2] = { fb->current_mode_id ?: MACHO_IO_CURRENT_MODE, 0 };

		if (request.scalar_count || tail.output_size || tail.output_count != 2)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, KERN_INVALID_ARGUMENT);
		*end++ = ARRAY_SIZE(mode_depth);
		memcpy(end, mode_depth, sizeof(mode_depth));
		end += ARRAY_SIZE(mode_depth) * (sizeof(u64) / sizeof(*end));
		break;
	}
	case 1: { /* GetPixelInformation */
		struct macho_fb_mode_entry entry;
		struct macho_io_pixels pixels = {
			.bits = fb->bits_per_pixel,
			.type = 2, /* RGB direct */
			.components = 3,
			.component_bits = 8,
			.masks = { 0xff0000, 0xff00, 0xff },
			.encoding = "--------RRRRRRRRGGGGGGGGBBBBBBBB",
		};

		if (request.scalar_count != 3 || tail.output_count ||
		    tail.output_size != sizeof(pixels))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, KERN_INVALID_ARGUMENT);
		if (!values[0] || values[0] > U32_MAX || values[1] || values[2] ||
		    !macho_fb_get_mode_info(fb->cookie, (u32)values[0], &entry))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_UNSUPPORTED_MODE);
		pixels.row = entry.row_bytes;
		pixels.width = entry.width;
		pixels.height = entry.height;
		reply.output_size = sizeof(pixels);
		memcpy(end, &pixels, sizeof(pixels));
		end += sizeof(pixels) / sizeof(*end);
		*end++ = 0; /* No scalar outputs */
		break;
	}
	case 3: /* SetStartupDisplayMode */
	case 4: { /* SetDisplayMode */
		struct macho_fb_mode_entry entry;
		u32 mode_id = (u32)values[0];
		int err;

		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count != 2 || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if ((s32)values[1] != 0)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_ERROR);
		if (request.selector == 3) {
			if (!mode_id || !macho_fb_get_mode_info(fb->cookie, mode_id, &entry))
				return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
						       MACHO_IO_ERROR);
			*end++ = 0;
			break;
		}
		/* Mode 0 resolves both mode and depth from the current scanout. */
		if (mode_id) {
			if (!macho_fb_get_mode_info(fb->cookie, mode_id, &entry))
				return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
						       MACHO_IO_ERROR);
			err = macho_fb_set_mode(fb->cookie, mode_id);
			if (err)
				return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
						       MACHO_IO_ERROR);
			{
				struct macho_fb_snapshot updated;
				struct macho_io_fb_bounds bounds;

				if (macho_fb_snapshot(fb->cookie, &updated)) {
					bounds = (struct macho_io_fb_bounds) {
						.maxx = updated.width,
						.maxy = updated.height,
					};
					(void)macho_io_fb_set_bounds(ipc, rpc->destination,
								     &updated, &bounds);
				}
			}
		}
		*end++ = 0; /* No scalar outputs */
		break;
	}
	case 5: { /* GetInformationForDisplayMode */
		struct macho_fb_mode_entry entry;
		struct macho_io_mode_description mode = {};

		if (request.scalar_count != 1 || tail.output_count ||
		    tail.output_size < sizeof(mode.info))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (!values[0] || values[0] > U32_MAX ||
		    !macho_fb_get_mode_info(fb->cookie, (u32)values[0], &entry))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_UNSUPPORTED_MODE);
		mode.info.width = entry.width;
		mode.info.height = entry.height;
		mode.info.refresh_rate = div_u64((u64)(entry.refresh_mhz ?: 60000) << 16, 1000);
		mode.info.flags = entry.flags ?: 0x3;
		reply.output_size = tail.output_size >= sizeof(mode) ? sizeof(mode) : sizeof(mode.info);
		memcpy(end, &mode, reply.output_size);
		end += reply.output_size / sizeof(*end);
		*end++ = 0;
		break;
	}
	case 6: { /* GetDisplayModeCount */
		int count = macho_fb_get_modes(fb->cookie, NULL, 0);

		if (request.scalar_count || tail.output_size || tail.output_count != 1)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, KERN_INVALID_ARGUMENT);
		if (count <= 0)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_DEVICE);
		*end++ = 1; /* One scalar output */
		*end++ = (u32)count;
		*end++ = 0;
		break;
	}
	case 7: { /* GetDisplayModes */
		struct macho_fb_mode_entry entries[MACHO_FB_MAX_MODES];
		int count = macho_fb_get_modes(fb->cookie, entries, ARRAY_SIZE(entries));
		u32 bytes;

		if (request.scalar_count || tail.output_count)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (count <= 0)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_DEVICE);
		bytes = (u32)count * sizeof(u32);
		if (tail.output_size < bytes)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		reply.output_size = bytes;
		for (int i = 0; i < count; i++)
			*end++ = entries[i].mode_id;
		*end++ = 0; /* No scalar outputs */
		break;
	}
	case 8: /* GetVRAMMapOffset */
		if (request.scalar_count != 1 || values[0] ||
		    tail.output_count != 1 || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_BAD_ARGUMENT);
		*end++ = 1; /* One scalar output */
		/* The aperture starts at the scanout and panning is disabled. */
		*end++ = 0;
		*end++ = 0;
		break;
	case 9: { /* SetBounds */
		struct macho_io_fb_bounds bounds;

		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count || tail.output_size || tail.output_count ||
		    tail.input_size < sizeof(bounds))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		/* The shared cursor uses the first (physical) rectangle. */
		if (macho_rpc_read(rpc, input_offset, &bounds, sizeof(bounds)))
			return MACH_SEND_INVALID_DATA;
		result = macho_io_fb_set_bounds(ipc, rpc->destination, fb, &bounds);
		if (result)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
		*end++ = 0;
		break;
	}
	case 10: /* SetNewCursor(cursor, frame, options) */
	case 12: /* SetCursorVisible(forDisplay) */
	case 13: { /* SetCursorPosition(x, y) */
		u32 expected = request.selector == 10 ? 3 : (request.selector == 12 ? 1 : 2);

		if (request.scalar_count != expected || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		result = macho_io_fb_mutate_cursor(ipc, rpc->destination, fb,
						   request.selector, values);
		if (result)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
		*end++ = 0;
		break;
	}
	case 11: { /* SetGammaTable(channelCount, dataCount, dataWidth, data) */
		size_t lut_size = tail.ool_input ? tail.ool_input_size : tail.input_size;
		void *lut __free(kvfree) = NULL;
		int err;

		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count != 3 || tail.output_count || tail.output_size ||
		    (tail.input_size && tail.ool_input) || !lut_size || lut_size > SZ_64K)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (tail.ool_input)
			lut = vmemdup_user(u64_to_user_ptr(tail.ool_input), lut_size);
		else
			lut = macho_rpc_memdup(rpc, input_offset, lut_size);
		if (IS_ERR(lut)) {
			err = PTR_ERR(no_free_ptr(lut));
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       err == -EFAULT ? MACHO_IO_VM_ERROR : MACHO_IO_NO_MEMORY);
		}
		err = macho_fb_set_gamma(fb->cookie, (u32)values[0], (u32)values[1],
					 (u32)values[2], lut, lut_size);
		if (err)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       err == -EINVAL ? MACHO_IO_BAD_ARGUMENT : MACHO_IO_ERROR);
		*end++ = 0;
		break;
	}
	case 14: /* AcknowledgeNotification */
		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		/* Legacy servers can supply two preview address/length pairs
		 * (IOHibernatePrivate.h) and an ignored trailing scalar.
		 * Hibernation preview buffers are not retained yet. */
		if ((request.scalar_count & ~1U) > 4 || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		scoped_guard(mutex, &ipc->lock) {
			if (!rpc->destination || rpc->destination->kind != MACHO_PORT_IO_CONNECTION ||
			    rpc->destination->fb_cookie != fb->cookie)
				return MACH_SEND_INVALID_DEST;
			macho_io_fb_acknowledge(rpc->destination);
		}
		*end++ = 0;
		break;
	case 15: /* SetColorConvertTable */
		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count != 1 || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (tail.ool_input && !access_ok(u64_to_user_ptr(tail.ool_input), tail.ool_input_size))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_VM_ERROR);
		*end++ = 0;
		break;
	case 18: /* GetAttribute */
	case 21: { /* GetAttributeForConnection */
		u32 expected = request.selector == 18 ? 1 : 2;
		u32 attr = (u32)values[request.selector == 18 ? 0 : 1];
		u64 out_val = 0;

		if (request.scalar_count != expected || tail.output_size || tail.output_count != 1)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (request.selector == 21 && values[0] != 0)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		switch (attr) {
		case 0x63727372U: /* 'crsr' kIOHardwareCursorAttribute */
			out_val = fb->hw_cursor ? 1 : 0;
			break;
		case 0x70777273U: /* 'pwrs' kIOPowerAttribute */
		case 0x64737474U: /* 'dstt' kIODisplayStateAttribute */
		case 0x656e626cU: /* 'enbl' kIOConnectionEnable */
			out_val = 1;
			break;
		case 0x77737276U: /* 'wsrv' kIOWindowServerActiveAttribute */
		case 0x6d697272U: /* 'mirr' kIOMirrorAttribute */
		case 0x63617064U: /* 'capd' kIOCapturedAttribute */
			out_val = 0;
			break;
		default:
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
		}
		*end++ = 1;
		*end++ = lower_32_bits(out_val);
		*end++ = upper_32_bits(out_val);
		break;
	}
	case 19: /* SetAttribute */
	case 22: { /* SetAttributeForConnection */
		u32 expected = request.selector == 19 ? 2 : 3;
		u32 attr = (u32)values[request.selector == 19 ? 0 : 1];

		if (fb_shared)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
					       MACHO_IO_NOT_PRIVILEGED);
		if (request.scalar_count != expected || tail.output_count || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (request.selector == 22 && values[0] != 0)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		switch (attr) {
		case 0x70777273U: /* 'pwrs' */
		case 0x77737276U: /* 'wsrv' */
		case 0x64737474U: /* 'dstt' */
		case 0x6d697272U: /* 'mirr' */
		case 0x63617064U: /* 'capd' */
		case 0x656e626cU: /* 'enbl' */
		case 0x666c7573U: /* 'flus' */
			break;
		default:
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
		}
		*end++ = 0;
		break;
	}
	case 20: /* GetConnectionCount */
		if (request.scalar_count || tail.output_size || tail.output_count != 1)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		*end++ = 1;
		*end++ = 1;
		*end++ = 0;
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	}
	/* The only supported output is in-band. */
	*end++ = 0;
	*end++ = 0;
	size = (char *)end - (char *)&reply;
	reply.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

#define MACHO_IO_ACCEL_SPECIFIC_ID	0x2U
#define MACHO_IO_ACCEL_ID_BASE		4096U
#define MACHO_IO_ACCEL_ID_LIMIT		(MACHO_IO_ACCEL_ID_BASE + 65536U)

static u32 macho_io_accel_create(struct macho_ipc_port *port, u32 options, s32 requested,
				 u32 *allocated)
{
	bool specific = options & MACHO_IO_ACCEL_SPECIFIC_ID;
	struct macho_io_accel_id *id;
	int error;

	if (specific && (requested < -4095 || requested > 4095))
		return MACHO_IO_EXCLUSIVE_ACCESS;

	id = kmalloc_obj(*id, GFP_KERNEL_ACCOUNT);
	if (!id)
		return MACHO_IO_NO_MEMORY;

	guard(mutex)(&macho_io_accel_lock);
	id->owner = port;
	if (specific) {
		id->index = (u32)requested;
		error = xa_insert(&macho_io_accel_ids, id->index, id, GFP_KERNEL_ACCOUNT);
	} else {
		error = xa_alloc(&macho_io_accel_ids, &id->index, id,
				 XA_LIMIT(MACHO_IO_ACCEL_ID_BASE, MACHO_IO_ACCEL_ID_LIMIT - 1),
				 GFP_KERNEL_ACCOUNT);
	}
	if (error) {
		kfree(id);
		if (error == -EBUSY)
			return specific ? MACHO_IO_EXCLUSIVE_ACCESS : MACHO_IO_NO_RESOURCES;
		return MACHO_IO_NO_MEMORY;
	}

	list_add(&id->node, &port->acceleration_client.ids);
	*allocated = id->index;
	return KERN_SUCCESS;
}

static u32 macho_io_accel_destroy(struct macho_ipc_port *port, u32 index)
{
	struct macho_io_accel_id *id;

	guard(mutex)(&macho_io_accel_lock);
	id = xa_load(&macho_io_accel_ids, index);
	if (!id || id->owner != port)
		return MACHO_IO_BAD_MESSAGE_ID;
	macho_io_accel_id_release(id);
	return KERN_SUCCESS;
}

static int macho_io_accel_method(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_method method;
	struct {
		u64 values[2];
		struct macho_io_method_tail tail;
	} __packed args;
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 output[2]; /* Optional scalar followed by the OOL output size. */
	} __packed reply = {};
	struct macho_msg *msg;
	bool create;
	u32 result, id = 0;

	if (size < sizeof(method) + sizeof(args.tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &method, sizeof(method)) ||
	    memcmp(method.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (method.selector > 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	create = method.selector == 0;
	if (method.scalar_count != ARRAY_SIZE(args.values) ||
	    size != sizeof(method) + sizeof(args))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(method), &args, sizeof(args)))
		return MACH_SEND_INVALID_DATA;
	if (args.tail.input_size || args.tail.ool_input || args.tail.ool_input_size ||
	    args.tail.output_size || args.tail.ool_output || args.tail.ool_output_size ||
	    args.tail.output_count != create)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	/* Reserve the reply buffer before changing the connection's IDs. */
	size = sizeof(reply) - (create ? 0 : sizeof(u64));
	msg = macho_msg_alloc(size);
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *port = rpc->destination;

		if (!port || port->kind != MACHO_PORT_IO_ACCELERATION_CLIENT) {
			macho_msg_free(msg);
			return MACH_SEND_INVALID_DEST;
		}

		/* The legacy IOExternalMethod ABI takes the low 32 bits of each scalar. */
		if (!port->acceleration_client.open)
			result = MACHO_IO_NOT_OPEN;
		else if (create)
			result = macho_io_accel_create(port, args.values[0], args.values[1], &id);
		else
			result = macho_io_accel_destroy(port, args.values[1]);
	}
	if (result) {
		macho_msg_free(msg);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	}

	reply.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.output_count = create;
	reply.output[0] = id;
	memcpy(msg->data, &reply, size);
	return macho_rpc_publish(rpc, msg);
}

static int macho_io_gpu_wrangler_snapshot(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 const struct macho_io_method_tail *tail, u32 client_type)
{
	struct macho_io_gpu_wrangler_snapshot *snapshot;
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
		.ool_output_size = tail->ool_output_size,
	};
	struct macho_fb_snapshot fb;
	unsigned int first = 0;
	u64 topology;
	int error;
	u32 result = KERN_SUCCESS;
	u32 flags = MACHO_IO_GPU_WRANGLER_NO_GPU;

	static_assert(sizeof(reply) == 52);

	if (!access_ok(u64_to_user_ptr(tail->ool_output), sizeof(*snapshot)) ||
	    fault_in_readable(u64_to_user_ptr(tail->ool_input), sizeof(*snapshot)))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_VM_ERROR);
	error = macho_io_platform_registry_refresh();
	if (error)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, macho_io_registry_error(error));
	snapshot = kvzalloc(sizeof(*snapshot), GFP_KERNEL_ACCOUNT);
	if (!snapshot)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_MEMORY);

	topology = macho_fb_topology_version();
	/* The full-state client sees publication flags omitted by the legacy client. */
	if (client_type == MACHO_IO_GPU_WRANGLER_FULL_STATE)
		flags |= MACHO_IO_GPU_WRANGLER_PUBLISHED;
	/* Enumerate live framebuffers grouped by GPU provider / DRM device. */
	{
		u64 entry_gpu_keys[ARRAY_SIZE(snapshot->entries)] = {};

		while (snapshot->count < ARRAY_SIZE(snapshot->entries) && macho_fb_next(first, &fb)) {
			struct macho_io_display_binding binding;
			bool bound = macho_io_display_binding(&fb, &binding);
			u64 gpu_key = bound ? binding.provider_id :
				      (fb.gpu_cookie ? (BIT_ULL(62) | fb.gpu_cookie) : 0);
			unsigned int entry = snapshot->count;
			unsigned int fb_slot;

			for (unsigned int i = 0; gpu_key && i < snapshot->count; i++) {
				if (entry_gpu_keys[i] == gpu_key) {
					entry = i;
					break;
				}
			}
			if (entry == snapshot->count) {
				snapshot->count++;
				entry_gpu_keys[entry] = gpu_key;
				snapshot->entries[entry].id =
					MACHO_IO_GPU_WRANGLER_NO_PCI_ID + entry;
				snapshot->entries[entry].flags = flags;
			}
			fb_slot = snapshot->entries[entry].framebuffer_count;
			if (fb_slot < ARRAY_SIZE(snapshot->entries[entry].framebuffers)) {
				snapshot->entries[entry].framebuffers[fb_slot].registry_id =
					macho_io_fb_entry_id(fb.cookie);
				snapshot->entries[entry].framebuffers[fb_slot].dependent_index =
					bound ? binding.index : U64_MAX;
				snapshot->entries[entry].framebuffer_count++;
			}
			if (bound) {
				u64 control_id = macho_io_graphics_control_id(&binding);
				struct macho_io_service *control __free(macho_io_service_put) =
					macho_io_service_find(control_id, false);

				if (control && !snapshot->entries[entry].controller_id)
					snapshot->entries[entry].controller_id =
						macho_io_service_description(control)->entry_id;
				snapshot->entries[entry].flags &= ~MACHO_IO_GPU_WRANGLER_NO_GPU;
				snapshot->entries[entry].accelerator_id = binding.accelerator_id;
				snapshot->entries[entry].pci_id = binding.provider_id;
			}
			first = fb.index + 1;
		}
	}
	if (topology != macho_fb_topology_version() || !snapshot->count)
		result = MACHO_IO_NO_DEVICE;
	else if (copy_to_user(u64_to_user_ptr(tail->ool_output), snapshot, sizeof(*snapshot)))
		result = MACHO_IO_VM_ERROR;
	kvfree(snapshot);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_gpu_wrangler_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					u32 size)
{
	struct {
		struct macho_io_method method;
		u32 input_size;
	} request;
	struct {
		struct macho_mig_result result;
		u32 output_size;
		u8 data[];
	} *reply;
	struct macho_io_method_tail tail;
	const u32 suffix_size = sizeof(tail) - sizeof(tail.input_size);
	struct macho_ipc_port *port;
	u32 input_size, reply_size, version = 0, client_type = 0;
	u64 deadline;
	u32 result = KERN_SUCCESS;
	bool wait_for_publish, snapshot;

	if (size < sizeof(request) + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.method.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	wait_for_publish = request.method.selector == MACHO_IO_GPU_WRANGLER_WAIT_PUBLISH;
	snapshot = request.method.selector == MACHO_IO_GPU_WRANGLER_SNAPSHOT;
	if (!wait_for_publish && !snapshot &&
	    request.method.selector != MACHO_IO_GPU_WRANGLER_NEGOTIATE)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	if (request.method.scalar_count)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	input_size = request.input_size;
	if (input_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != sizeof(request) + ALIGN(input_size, sizeof(u32)) + suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, size - suffix_size,
			   (u8 *)&tail + sizeof(tail.input_size), suffix_size))
		return MACH_SEND_INVALID_DATA;
	if (tail.output_count || tail.output_size > MACHO_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (snapshot) {
		if (input_size || tail.output_size || !tail.ool_input || !tail.ool_output ||
		    tail.ool_input_size != sizeof(struct macho_io_gpu_wrangler_snapshot) ||
		    tail.ool_output_size != sizeof(struct macho_io_gpu_wrangler_snapshot))
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	} else if (tail.ool_input || tail.ool_input_size || tail.ool_output || tail.ool_output_size) {
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	} else if (wait_for_publish) {
		if (input_size != sizeof(deadline) || tail.output_size)
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
		if (macho_rpc_read(rpc, sizeof(request), &deadline, sizeof(deadline)))
			return MACH_SEND_INVALID_DATA;
	} else if (input_size >= sizeof(version) &&
		   macho_rpc_read(rpc, sizeof(request), &version, sizeof(version))) {
		return MACH_SEND_INVALID_DATA;
	}

	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port || port->kind != MACHO_PORT_IO_GPU_WRANGLER_CONNECTION)
			return MACH_SEND_INVALID_DEST;
		if (!port->gpu_wrangler_client.open || !macho_io_graphics_available()) {
			result = MACHO_IO_NO_DEVICE;
		} else if (wait_for_publish || snapshot) {
			client_type = port->gpu_wrangler_client.type;
			if (port->gpu_wrangler_client.version < MACHO_IO_GPU_WRANGLER_MIN_VERSION)
				result = MACHO_IO_UNSUPPORTED_MODE;
		} else if (input_size && input_size < sizeof(version)) {
			result = MACHO_IO_GPU_WRANGLER_SHORT_INPUT;
		} else {
			if (input_size)
				port->gpu_wrangler_client.version = version;
			if (tail.output_size && tail.output_size < sizeof(version))
				result = MACHO_IO_GPU_WRANGLER_SHORT_OUTPUT;
		}
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	if (snapshot)
		return macho_io_gpu_wrangler_snapshot(ipc, rpc, &tail, client_type);

	/* Already-published fbdev needs no wait. Negotiation preserves the output count. */
	reply_size = sizeof(*reply) + ALIGN(tail.output_size, sizeof(u32)) +
		sizeof(u32) + sizeof(u64);
	reply = kzalloc(reply_size, GFP_KERNEL_ACCOUNT);
	if (!reply)
		return MACH_SEND_NO_BUFFER;
	reply->result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, reply_size);
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->output_size = tail.output_size;
	if (tail.output_size) {
		version = MACHO_IO_GPU_WRANGLER_VERSION;
		memcpy(reply->data, &version, sizeof(version));
	}
	result = macho_rpc_reply(ipc, rpc, reply, reply_size, MACHO_PORT_LOCAL, 0);
	kfree(reply);
	return result;
}

/* Intel Recovery's type-0 client requests these limits with selector 13. */
struct macho_io_surface_limits {
	u32 alignment_masks[2];
	u64 maxima[3];
	u16 flags, version;
	u32 reserved;
};

static_assert(sizeof(struct macho_io_surface_limits) == 40);

/* The no-plane result still occupies the full Intel IOSurface lock-result ABI. */
struct macho_io_surface_result {
	u64 address, metadata_address, client_data_address;
	u32 id, pad;
	u64 alloc_size, width, height, bytes_per_row, offset;
	u32 pixel_format, reserved;
	u64 data_size;
	u32 plane_count, reserved_plane;
	u16 bytes_per_element;
	u8 element_width, element_height;
	u32 cache_mode;
	u64 reserved_layout[2], trace_id;
	u8 unused[0xc68 - 0x80];
};

static_assert(offsetof(struct macho_io_surface_result, bytes_per_element) == 0x60);
static_assert(offsetof(struct macho_io_surface_result, trace_id) == 0x78);
static_assert(sizeof(struct macho_io_surface_result) == 0xc68);

struct macho_io_surface_create_reply {
	struct macho_mig_result result;
	u32 output_size;
	struct macho_io_surface_result surface;
	u32 output_count;
	u64 ool_output_size;
} __packed;

static u32 macho_io_surface_error(int err)
{
	switch (err) {
	case 0:
		return KERN_SUCCESS;
	case -EOPNOTSUPP:
		return MACHO_IO_UNSUPPORTED;
	case -ENOMEM:
		return MACHO_IO_NO_MEMORY;
	case -ENOSPC:
		return MACHO_IO_NO_SPACE;
	case -EPERM:
	case -EACCES:
		return MACHO_IO_NOT_PERMITTED;
	case -EFAULT:
		return MACHO_IO_VM_ERROR;
	case -EIO:
		return MACHO_IO_OFFLINE;
	case -EBADF:
		return MACHO_IO_NOT_OPEN;
	case -ENOENT:
		return MACHO_IO_NOT_FOUND;
	case -EBUSY:
		return MACHO_IO_BUSY;
	case -ENOLCK:
		return MACHO_IO_CANNOT_LOCK;
	case -ETIMEDOUT:
		return MACHO_IO_TIMEOUT;
	case -EINTR:
		return MACHO_IO_ABORTED;
	default:
		return MACHO_IO_BAD_ARGUMENT;
	}
}

static struct macho_ipc_port *macho_io_surface_port(struct macho_ipc_port *port)
{
	return port && port->kind == MACHO_PORT_IO_SURFACE_USER_CLIENT ? port : NULL;
}

struct macho_surface_backing *macho_io_surface_lookup(struct macho_ipc *ipc, u32 id)
{
	struct macho_surface_backing *backing;
	struct macho_ipc_port *port;
	int name;

	guard(mutex)(&ipc->lock);
	idr_for_each_entry(&ipc->ports, port, name) {
		if (port->kind != MACHO_PORT_IO_SURFACE_USER_CLIENT || !port->refs ||
		    !port->surface_client)
			continue;
		backing = macho_surface_export(port->surface_client, id);
		if (!IS_ERR(backing))
			return backing;
	}
	return NULL;
}

static void macho_io_surface_result(struct macho_io_surface_result *result,
				    const struct macho_surface_mapping *mapping,
				    const struct macho_surface_layout *layout)
{
	result->address = mapping->address;
	result->metadata_address = mapping->metadata_address;
	result->client_data_address = mapping->client_data_address;
	result->id = mapping->id;
	result->trace_id = mapping->generation;
	result->alloc_size = layout->alloc_size;
	result->data_size = layout->alloc_size;
	result->width = layout->width;
	result->height = layout->height;
	result->bytes_per_row = layout->bytes_per_row;
	result->bytes_per_element = layout->bytes_per_element;
	result->element_width = layout->element_width;
	result->element_height = layout->element_height;
	result->pixel_format = layout->pixel_format;
}

/*
 * Global IOSurface lookup & metadata dictionary state (selectors 4, 9, 10, 11,
 * 17, 20, 27 and traps 8, 9), kept self-contained in macho_iokit.c and bound
 * to active client holders so entries clean up deterministically on release.
 */
#define MACHO_IO_SURFACE_MAX_KV_COUNT		256U
#define MACHO_IO_SURFACE_MAX_KV_WORDS		(SZ_1M / sizeof(u32))
#define MACHO_IO_SURFACE_SET_VALUE_MAX_IN	SZ_4M
#define MACHO_IO_SURFACE_COPY_VALUE_MAX_OUT	SZ_16M
#define MACHO_IO_SURFACE_META_SEED_OFF		0x20U
#define MACHO_IO_SURFACE_META_LEN_OFF		0x28U
#define MACHO_IO_SURFACE_META_BULK_OFF		0x34U
#define MACHO_IO_SURFACE_META_BULK_LEN		0x84U

struct macho_io_surface_kv {
	struct list_head	node;
	char			*key;
	u32			*words;
	u32			word_count;
};

struct macho_io_surface_holder {
	struct list_head		surface_node;
	struct macho_surface_client	*client;
};

struct macho_io_surface_meta {
	refcount_t			refs;
	struct list_head		dead_node;
	u32				id;
	u32				holder_count;
	u32				val_seed;
	u32				purgeable_state;
	u32				kv_count;
	u32				kv_total_words;
	u32				*dict_words;
	u32				dict_word_count;
	struct macho_surface_backing	*backing;
	struct inode			*meta_inode;
	struct list_head		holders;
	struct list_head		kvs;
};

static DEFINE_MUTEX(macho_io_surface_meta_lock);
static DEFINE_XARRAY(macho_io_surface_meta_xa);

static const struct {
	u8 off;
	u8 len;
} macho_io_surface_bulk_fields[22] = {
	{ 0x00, 32 }, { 0x20, 16 }, { 0x30,  8 }, { 0x38,  1 },
	{ 0x39,  1 }, { 0x3a,  1 }, { 0x3b,  1 }, { 0x3c,  1 },
	{ 0x3d,  1 }, { 0x3e,  1 }, { 0x3f,  1 }, { 0x40, 24 },
	{ 0x58,  4 }, { 0x5c,  8 }, { 0x64,  1 }, { 0x68,  8 },
	{ 0x70,  4 }, { 0x65,  1 }, { 0x66,  1 }, { 0x74, 12 },
	{ 0x80,  2 }, { 0x82,  2 },
};

static void macho_io_surface_meta_free(struct macho_io_surface_meta *entry)
{
	struct macho_io_surface_holder *h, *hn;
	struct macho_io_surface_kv *kv, *kn;

	if (!entry)
		return;
	list_for_each_entry_safe(h, hn, &entry->holders, surface_node) {
		list_del(&h->surface_node);
		kfree(h);
	}
	list_for_each_entry_safe(kv, kn, &entry->kvs, node) {
		list_del(&kv->node);
		kfree(kv->key);
		kvfree(kv->words);
		kfree(kv);
	}
	kvfree(entry->dict_words);
	if (entry->meta_inode)
		iput(entry->meta_inode);
	if (entry->backing)
		macho_surface_put(entry->backing);
	kfree(entry);
}

static void macho_io_surface_meta_put(struct macho_io_surface_meta *entry)
{
	if (entry && refcount_dec_and_test(&entry->refs))
		macho_io_surface_meta_free(entry);
}

static struct inode *macho_io_surface_resolve_meta_inode(u64 metadata_address)
{
	struct vm_area_struct *vma;
	struct inode *inode = NULL;

	if (!current->mm || !metadata_address || metadata_address == U64_MAX)
		return NULL;
	mmap_read_lock(current->mm);
	vma = vma_lookup(current->mm, (unsigned long)metadata_address);
	if (vma && vma->vm_file)
		inode = igrab(file_inode(vma->vm_file));
	mmap_read_unlock(current->mm);
	return inode;
}

static void macho_io_surface_sync_meta_header(struct inode *meta_inode,
					      u32 val_seed, u32 dict_bytes)
{
	struct page *page;
	u8 *kaddr;

	if (!meta_inode || !meta_inode->i_mapping)
		return;
	page = shmem_read_mapping_page(meta_inode->i_mapping, 0);
	if (IS_ERR(page))
		return;
	folio_lock(page_folio(page));
	kaddr = kmap_local_page(page);
	WRITE_ONCE(*(u32 *)(kaddr + MACHO_IO_SURFACE_META_SEED_OFF), val_seed);
	WRITE_ONCE(*(u32 *)(kaddr + MACHO_IO_SURFACE_META_LEN_OFF), dict_bytes);
	kunmap_local(kaddr);
	set_page_dirty(page);
	folio_unlock(page_folio(page));
	put_page(page);
}

static int macho_io_surface_apply_bulk_mask(struct inode *meta_inode,
					    const u8 *src, u64 mask)
{
	struct page *page;
	u8 *kaddr, *bulk;
	unsigned int bit;

	if (!meta_inode || !meta_inode->i_mapping)
		return -EINVAL;
	page = shmem_read_mapping_page(meta_inode->i_mapping, 0);
	if (IS_ERR(page))
		return PTR_ERR(page);
	folio_lock(page_folio(page));
	kaddr = kmap_local_page(page);
	bulk = kaddr + MACHO_IO_SURFACE_META_BULK_OFF;
	for (bit = 0; bit < ARRAY_SIZE(macho_io_surface_bulk_fields); bit++) {
		u8 off = macho_io_surface_bulk_fields[bit].off;
		u8 len = macho_io_surface_bulk_fields[bit].len;

		if (!(mask & BIT_ULL(bit)))
			continue;
		if (src)
			memcpy(bulk + off, src + off, len);
		else
			memset(bulk + off, 0, len);
	}
	kunmap_local(kaddr);
	set_page_dirty(page);
	folio_unlock(page_folio(page));
	put_page(page);
	return 0;
}

static void macho_io_surface_meta_register_holder(struct macho_surface_client *client,
						  struct macho_surface_backing *backing,
						  u32 id, struct inode *meta_inode)
{
	struct macho_io_surface_meta *entry;
	struct macho_io_surface_holder *h;
	bool adopted_backing = false;
	bool adopted_inode = false;

	if (!client || !id) {
		if (meta_inode)
			iput(meta_inode);
		if (backing)
			macho_surface_put(backing);
		return;
	}

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		entry = xa_load(&macho_io_surface_meta_xa, id);
		if (!entry) {
			if (!backing)
				break;
			entry = kzalloc_obj(*entry, GFP_KERNEL);
			if (!entry)
				break;
			refcount_set(&entry->refs, 1);
			INIT_LIST_HEAD(&entry->dead_node);
			INIT_LIST_HEAD(&entry->holders);
			INIT_LIST_HEAD(&entry->kvs);
			entry->id = id;
			entry->backing = backing;
			entry->meta_inode = meta_inode;
			if (xa_err(xa_store(&macho_io_surface_meta_xa, id, entry, GFP_KERNEL))) {
				kfree(entry);
				entry = NULL;
				break;
			}
			adopted_backing = true;
			adopted_inode = meta_inode != NULL;
		} else if (!entry->meta_inode && meta_inode) {
			entry->meta_inode = meta_inode;
			adopted_inode = true;
		}

		list_for_each_entry(h, &entry->holders, surface_node) {
			if (h->client == client)
				goto drop_extras;
		}
		h = kzalloc_obj(*h, GFP_KERNEL);
		if (h) {
			h->client = client;
			list_add_tail(&h->surface_node, &entry->holders);
			entry->holder_count++;
		}
	}

drop_extras:
	if (!adopted_inode && meta_inode)
		iput(meta_inode);
	if (!adopted_backing && backing)
		macho_surface_put(backing);
}

static void macho_io_surface_meta_remove_holder(struct macho_surface_client *client,
						u32 id)
{
	struct macho_io_surface_meta *dead = NULL;

	if (!client || !id)
		return;
	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, id);
		struct macho_io_surface_holder *h, *hn;

		if (!entry)
			return;
		list_for_each_entry_safe(h, hn, &entry->holders, surface_node) {
			if (h->client != client)
				continue;
			list_del(&h->surface_node);
			kfree(h);
			if (entry->holder_count > 0)
				entry->holder_count--;
			break;
		}
		if (entry->holder_count == 0) {
			xa_erase(&macho_io_surface_meta_xa, id);
			if (refcount_dec_and_test(&entry->refs))
				dead = entry;
		}
	}
	if (dead)
		macho_io_surface_meta_free(dead);
}

static void macho_io_surface_meta_drop_client(struct macho_surface_client *client)
{
	struct macho_io_surface_meta *entry, *en;
	unsigned long index;
	LIST_HEAD(dead_list);

	if (!client)
		return;
	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		xa_for_each(&macho_io_surface_meta_xa, index, entry) {
			struct macho_io_surface_holder *h, *hn;

			list_for_each_entry_safe(h, hn, &entry->holders, surface_node) {
				if (h->client != client)
					continue;
				list_del(&h->surface_node);
				kfree(h);
				if (entry->holder_count > 0)
					entry->holder_count--;
			}
			if (entry->holder_count == 0) {
				xa_erase(&macho_io_surface_meta_xa, index);
				if (refcount_dec_and_test(&entry->refs))
					list_add_tail(&entry->dead_node, &dead_list);
			}
		}
	}
	list_for_each_entry_safe(entry, en, &dead_list, dead_node) {
		list_del(&entry->dead_node);
		macho_io_surface_meta_free(entry);
	}
}

static int macho_io_ser_measure_clone(const struct macho_io_ser_index *idx,
				      u32 pos, unsigned int depth, u32 *words_out)
{
	u32 head, type, len, cur, sub;
	int err;

	if (depth > 16)
		return -EINVAL;
	pos = macho_io_ser_resolve(idx, pos);
	if (pos >= idx->total_words)
		return -EINVAL;
	head = idx->words[pos];
	type = head & IO_SERIALIZE_TYPE_MASK;
	len = head & IO_SERIALIZE_LENGTH_MASK;

	switch (type) {
	case IO_SERIALIZE_BOOLEAN:
		*words_out = 1;
		return 0;
	case IO_SERIALIZE_NUMBER:
		*words_out = 3;
		return 0;
	case IO_SERIALIZE_SYMBOL:
	case IO_SERIALIZE_STRING:
	case IO_SERIALIZE_DATA:
		*words_out = 1 + DIV_ROUND_UP(len, sizeof(u32));
		return 0;
	case IO_SERIALIZE_ARRAY:
	case IO_SERIALIZE_SET:
		*words_out = 1;
		cur = pos + 1;
		for (u32 i = 0; i < len; i++) {
			err = macho_io_ser_measure_clone(idx, cur, depth + 1, &sub);
			if (err)
				return err;
			if (check_add_overflow(*words_out, sub, words_out) ||
			    *words_out > MACHO_IO_SURFACE_MAX_KV_WORDS)
				return -E2BIG;
			cur = idx->end_word[cur];
		}
		return 0;
	case IO_SERIALIZE_DICTIONARY:
		*words_out = 1;
		cur = pos + 1;
		for (u32 i = 0; i < len; i++) {
			u32 val_raw = idx->end_word[cur];

			err = macho_io_ser_measure_clone(idx, cur, depth + 1, &sub);
			if (err)
				return err;
			if (check_add_overflow(*words_out, sub, words_out) ||
			    *words_out > MACHO_IO_SURFACE_MAX_KV_WORDS)
				return -E2BIG;
			err = macho_io_ser_measure_clone(idx, val_raw, depth + 1, &sub);
			if (err)
				return err;
			if (check_add_overflow(*words_out, sub, words_out) ||
			    *words_out > MACHO_IO_SURFACE_MAX_KV_WORDS)
				return -E2BIG;
			cur = idx->end_word[val_raw];
		}
		return 0;
	default:
		return -EINVAL;
	}
}

static void macho_io_ser_emit_clone(const struct macho_io_ser_index *idx,
				    u32 pos, bool mark_end, u32 **dst)
{
	u32 head, type, len, cur, payload_words;
	u32 *p = *dst;

	pos = macho_io_ser_resolve(idx, pos);
	head = idx->words[pos] & ~IO_SERIALIZE_END;
	if (mark_end)
		head |= IO_SERIALIZE_END;
	type = head & IO_SERIALIZE_TYPE_MASK;
	len = head & IO_SERIALIZE_LENGTH_MASK;

	*p++ = head;
	switch (type) {
	case IO_SERIALIZE_BOOLEAN:
		break;
	case IO_SERIALIZE_NUMBER:
		*p++ = idx->words[pos + 1];
		*p++ = idx->words[pos + 2];
		break;
	case IO_SERIALIZE_SYMBOL:
	case IO_SERIALIZE_STRING:
	case IO_SERIALIZE_DATA:
		payload_words = DIV_ROUND_UP(len, sizeof(u32));
		if (payload_words) {
			memcpy(p, &idx->words[pos + 1], payload_words * sizeof(u32));
			p += payload_words;
		}
		break;
	case IO_SERIALIZE_ARRAY:
	case IO_SERIALIZE_SET:
		cur = pos + 1;
		for (u32 i = 0; i < len; i++) {
			macho_io_ser_emit_clone(idx, cur, i + 1 == len, &p);
			cur = idx->end_word[cur];
		}
		break;
	case IO_SERIALIZE_DICTIONARY:
		cur = pos + 1;
		for (u32 i = 0; i < len; i++) {
			u32 val_raw = idx->end_word[cur];

			macho_io_ser_emit_clone(idx, cur, false, &p);
			macho_io_ser_emit_clone(idx, val_raw, i + 1 == len, &p);
			cur = idx->end_word[val_raw];
		}
		break;
	}
	*dst = p;
}

static int macho_io_surface_rebuild_dict_locked(struct macho_io_surface_meta *entry)
{
	struct macho_io_surface_kv *kv;
	u32 total_words = 2;
	u32 *buf, *p;
	u32 idx = 0;

	if (entry->kv_count == 0) {
		kvfree(entry->dict_words);
		entry->dict_words = NULL;
		entry->dict_word_count = 0;
		return 0;
	}

	list_for_each_entry(kv, &entry->kvs, node) {
		total_words += 1 + DIV_ROUND_UP((u32)strlen(kv->key) + 1, sizeof(u32)) +
			       kv->word_count;
	}
	buf = kvzalloc(total_words * sizeof(u32), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	p = buf;
	*p++ = IO_SERIALIZE_MAGIC;
	*p++ = IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | entry->kv_count;
	list_for_each_entry(kv, &entry->kvs, node) {
		p = macho_io_serialize_key(p, kv->key);
		memcpy(p, kv->words, kv->word_count * sizeof(u32));
		if (idx + 1 == entry->kv_count)
			p[0] |= IO_SERIALIZE_END;
		p += kv->word_count;
		idx++;
	}

	kvfree(entry->dict_words);
	entry->dict_words = buf;
	entry->dict_word_count = (u32)(p - buf);
	return 0;
}

static int macho_io_surface_upsert_kv_locked(struct macho_io_surface_meta *entry,
					     const char *key, size_t key_len,
					     const struct macho_io_ser_index *idx,
					     u32 val_pos)
{
	struct macho_io_surface_kv *existing = NULL, *kv;
	u32 val_words = 0;
	u32 *cloned, *p;
	char *key_dup;
	int err;

	if (!key || !key_len || key_len > 1024)
		return -EINVAL;
	err = macho_io_ser_measure_clone(idx, val_pos, 0, &val_words);
	if (err)
		return err;

	list_for_each_entry(kv, &entry->kvs, node) {
		if (strlen(kv->key) == key_len && !memcmp(kv->key, key, key_len)) {
			existing = kv;
			break;
		}
	}
	if (!existing && entry->kv_count >= MACHO_IO_SURFACE_MAX_KV_COUNT)
		return -ENOSPC;
	if (entry->kv_total_words - (existing ? existing->word_count : 0) + val_words >
	    MACHO_IO_SURFACE_MAX_KV_WORDS)
		return -ENOSPC;

	cloned = kvzalloc(val_words * sizeof(u32), GFP_KERNEL);
	if (!cloned)
		return -ENOMEM;
	p = cloned;
	macho_io_ser_emit_clone(idx, val_pos, false, &p);

	if (existing) {
		entry->kv_total_words -= existing->word_count;
		kvfree(existing->words);
		existing->words = cloned;
		existing->word_count = val_words;
		entry->kv_total_words += val_words;
		return 0;
	}

	key_dup = kmemdup_nul(key, key_len, GFP_KERNEL);
	kv = kzalloc_obj(*kv, GFP_KERNEL);
	if (!key_dup || !kv) {
		kfree(key_dup);
		kfree(kv);
		kvfree(cloned);
		return -ENOMEM;
	}
	kv->key = key_dup;
	kv->words = cloned;
	kv->word_count = val_words;
	list_add_tail(&kv->node, &entry->kvs);
	entry->kv_count++;
	entry->kv_total_words += val_words;
	return 0;
}

static u32 macho_io_surface_bump_seed_locked(struct macho_io_surface_meta *entry)
{
	entry->val_seed = (entry->val_seed | 1U) + 2U;
	macho_io_surface_sync_meta_header(entry->meta_inode,
					  entry->val_seed,
					  entry->dict_word_count * sizeof(u32));
	return entry->val_seed;
}

static int macho_io_surface_create_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					  const struct macho_io_method *request, u32 size)
{
	struct {
		u64 parent_id;
		u32 input_size;
	} __packed args;
	struct macho_io_surface_create_reply *reply;
	struct macho_io_method_tail tail;
	const u32 suffix = sizeof(tail) - sizeof(tail.input_size);
	const u32 prefix = sizeof(*request) + sizeof(args);
	struct macho_surface_mapping mapping;
	struct macho_surface_ext_layout ext = {};
	struct macho_ipc_port *port;
	void *input;
	int err, result;

	if (request->scalar_count != 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (size < prefix + suffix)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(*request), &args, sizeof(args)))
		return MACH_SEND_INVALID_DATA;
	if (args.input_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != prefix + ALIGN(args.input_size, sizeof(u32)) + suffix)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, size - suffix, (u8 *)&tail + sizeof(tail.input_size), suffix))
		return MACH_SEND_INVALID_DATA;
	if (args.parent_id)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	if (tail.ool_input || tail.ool_input_size || tail.ool_output || tail.ool_output_size ||
	    tail.output_count || tail.output_size < sizeof(reply->surface) ||
	    tail.output_size > MACHO_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (args.input_size <= MACHO_IO_DRIVER_STACK_MAX) {
		u8 stack_in[MACHO_IO_DRIVER_STACK_MAX] __aligned(8);

		if (macho_rpc_read(rpc, prefix, stack_in, args.input_size))
			return MACH_SEND_INVALID_DATA;
		err = macho_surface_parse_ext_layout(stack_in, args.input_size, &ext);
	} else {
		input = macho_rpc_memdup(rpc, prefix, args.input_size);
		if (IS_ERR(input))
			return PTR_ERR(input) == -ENOMEM ? MACH_SEND_NO_BUFFER :
				MACH_SEND_INVALID_DATA;
		err = macho_surface_parse_ext_layout(input, args.input_size, &ext);
		kfree(input);
	}
	if (err) {
		macho_surface_ext_layout_free(&ext);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
				       macho_io_surface_error(err));
	}

	reply = kzalloc_obj(*reply);
	if (!reply) {
		macho_surface_ext_layout_free(&ext);
		return MACH_SEND_NO_BUFFER;
	}
	{
		struct macho_surface_backing *created_backing = NULL;
		struct macho_surface_client *created_client = NULL;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(rpc->destination);
			if (!port) {
				kfree(reply);
				macho_surface_ext_layout_free(&ext);
				return MACH_SEND_INVALID_DEST;
			}
			if (!port->surface_client) {
				result = MACHO_IO_NOT_OPEN;
			} else if (!macho_io_graphics_available()) {
				result = MACHO_IO_NO_DEVICE;
			} else {
				err = macho_surface_create_ext(port->surface_client, &ext, &mapping);
				result = macho_io_surface_error(err);
				if (!result) {
					created_client = port->surface_client;
					created_backing = macho_surface_export(created_client,
									       mapping.id);
					if (IS_ERR(created_backing))
						created_backing = NULL;
				}
			}
		}
		if (result) {
			kfree(reply);
			macho_surface_ext_layout_free(&ext);
			return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
		}
		macho_io_surface_result(&reply->surface, &mapping, &ext.base);
		if (created_backing)
			macho_surface_fill_create_output(created_backing, &mapping,
							 &reply->surface, sizeof(reply->surface));
		macho_io_surface_meta_register_holder(
			created_client, created_backing, mapping.id,
			macho_io_surface_resolve_meta_inode(mapping.metadata_address));
	}
	macho_surface_ext_layout_free(&ext);
	reply->result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(*reply));
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->output_size = sizeof(reply->surface);
	result = macho_rpc_reply(ipc, rpc, reply, sizeof(*reply), MACHO_PORT_LOCAL, 0);
	kfree(reply);
	if (result) {
		struct macho_surface_client *rb_client = NULL;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(rpc->destination);
			if (port && port->surface_client) {
				rb_client = port->surface_client;
				macho_surface_rollback(port->surface_client, &mapping);
			}
		}
		if (rb_client)
			macho_io_surface_meta_remove_holder(rb_client, mapping.id);
	}
	return result;
}

static u32 macho_io_surface_event_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	struct macho_surface_event_wait wait = {};
	struct macho_surface_event *event;
	struct macho_endpoint *reference;
	struct macho_ipc_port *port;

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(macho_port_find(ipc, regs->di));
		if (!port || !port->refs)
			return MACHO_IO_BAD_ARGUMENT;
		if (!port->surface_client)
			return MACHO_IO_NOT_OPEN;
		reference = macho_surface_event_hold(ipc, regs->dx);
		if (!reference)
			return MACHO_IO_BAD_ARGUMENT;
		event = macho_surface_event_from_endpoint(reference);
		if (regs->si == 6)
			macho_surface_event_wait_begin(port->surface_client, reference, &wait);
	}
	if (regs->si == 7) {
		int error = macho_surface_event_signal(event, regs->r10);

		macho_send_drop(reference);
		return macho_io_surface_error(error);
	}
	return macho_io_surface_error(macho_surface_event_wait_finish(&wait, regs->r10, regs->r8));
}

enum macho_surface_timeline_op {
	SURFACE_OP_SIGNAL = 0xa,
	SURFACE_OP_APPEND,
	SURFACE_OP_PRUNE,
};

static int macho_io_surface_timeline_op(struct macho_ipc *ipc,
					struct macho_ipc_port *connection, u32 connection_name,
					enum macho_surface_timeline_op op, const u64 *args)
{
	struct macho_surface_backing *backing __free(macho_surface_put) = NULL;
	struct macho_endpoint *reference __free(macho_send_drop) = NULL;
	struct macho_surface_backing *surface;

	scoped_guard(mutex, &ipc->lock) {
		if (!connection)
			connection = macho_port_find(ipc, connection_name);
		connection = macho_io_surface_port(connection);
		if (!connection || !connection->refs)
			return -EINVAL;
		if (!connection->surface_client)
			return -EBADF;
		surface = macho_surface_export(connection->surface_client, args[0]);
		if (IS_ERR(surface))
			return PTR_ERR(surface) == -ENOENT ? -EINVAL : PTR_ERR(surface);
		backing = surface;
		if (op != SURFACE_OP_PRUNE) {
			u64 event_name = op == SURFACE_OP_SIGNAL ? args[2] : args[1];

			if (event_name > U32_MAX)
				return -EINVAL;
			reference = macho_surface_event_hold(ipc, event_name);
			if (!reference)
				return -EINVAL;
		}
	}
	switch (op) {
	case SURFACE_OP_SIGNAL:
		if (args[1] == 1)
			return -EOPNOTSUPP;
		/* COPY has no attached accelerator cache. Use the IOSurface CPU signal path. */
		return macho_surface_event_signal(macho_surface_event_from_endpoint(reference),
						  args[3]);
	case SURFACE_OP_APPEND:
		return macho_surface_append_transaction(backing, reference, args[2], args[3]);
	case SURFACE_OP_PRUNE:
		macho_surface_prune_transactions(backing);
		return 0;
	}
	return -EINVAL;
}

u32 macho_io_user_client_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	u32 __user *seed = (u32 __user *)regs->r8;
	struct macho_io_audio_engine_uc *audio_uc = NULL;
	struct macho_audio_client *audio_client = NULL;
	struct macho_endpoint *event_ep = NULL;
	struct macho_surface_wait wait = {};
	struct macho_ipc_port *port;
	u32 connect_name;
	bool not_audio = false;
	bool bt_trap_check = false;
	int err;

	if (regs->di > U32_MAX)
		return MACHO_IO_BAD_ARGUMENT;
	connect_name = (u32)regs->di;

	scoped_guard(rcu) {
		port = macho_port_find_send_rcu(ipc, connect_name);
		if (port) {
			enum macho_port_kind kind = READ_ONCE(port->kind);

			if (kind == MACHO_PORT_LOCAL) {
				struct macho_endpoint *ep = READ_ONCE(port->endpoint);

				if (ep && !READ_ONCE(ep->dead) && !ep->port_set &&
				    ep->kobject_kind == MACHO_PORT_IO_AUDIO_ENGINE_CLIENT) {
					struct macho_io_audio_engine_uc *uc = READ_ONCE(ep->kobject);

					if (uc && refcount_inc_not_zero(&uc->refs)) {
						audio_uc = uc;
						audio_client = macho_io_audio_uc_enter(uc);
					}
				} else if (ep) {
					not_audio = true;
				}
			} else {
				not_audio = true;
				if (kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
					bt_trap_check = true;
				} else if (kind == MACHO_PORT_IO_SURFACE_USER_CLIENT &&
				    regs->si == 7 && regs->dx <= U32_MAX &&
				    READ_ONCE(port->surface_client)) {
					struct macho_ipc_port *ev_port =
						macho_port_find_send_rcu(ipc, (u32)regs->dx);
					struct macho_endpoint *ep =
						ev_port && !READ_ONCE(ev_port->receive) &&
						READ_ONCE(ev_port->kind) == MACHO_PORT_LOCAL ?
						READ_ONCE(ev_port->endpoint) : NULL;

					if (ep && !READ_ONCE(ep->dead) && !ep->port_set &&
					    !READ_ONCE(ep->no_senders) &&
					    ep->kobject_kind == MACHO_PORT_IO_SURFACE_EVENT &&
					    READ_ONCE(ep->kobject) &&
					    refcount_inc_not_zero(&ep->refs))
						event_ep = ep;
				}
			}
		}
	}
	if (event_ep) {
		err = macho_surface_event_signal(macho_surface_event_from_endpoint(event_ep),
						 regs->r10);
		macho_endpoint_put(event_ep);
		return macho_io_surface_error(err);
	}
	if (bt_trap_check) {
		bool open_ok = false;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_port_find(ipc, connect_name);
			if (port && port->refs && !port->send_once &&
			    port->kind == MACHO_PORT_IO_BLUETOOTH_CLIENT &&
			    port->bluetooth_client &&
			    port->bluetooth_client->owner == current->mm)
				open_ok = true;
		}
		if (!open_ok)
			return MACHO_IO_NOT_OPEN;
		return regs->si <= 12 ? KERN_SUCCESS : MACHO_IO_UNSUPPORTED;
	}
	if (!audio_uc && !not_audio) {
		scoped_guard(mutex, &ipc->lock) {
			port = macho_port_find(ipc, connect_name);
			if (port && port->refs && port->endpoint &&
			    port->endpoint->kobject_kind == MACHO_PORT_IO_AUDIO_ENGINE_CLIENT) {
				audio_uc = port->endpoint->kobject;
				if (audio_uc) {
					refcount_inc(&audio_uc->refs);
					audio_client = macho_io_audio_uc_enter(audio_uc);
				}
			}
		}
	}
	if (audio_uc) {
		int audio_err;

		if (!audio_client) {
			macho_io_audio_engine_uc_put(audio_uc);
			return MACHO_IO_NOT_OPEN;
		}
		if ((regs->si & ~0x1000ULL) != 0) {
			macho_io_audio_uc_exit(audio_uc);
			macho_io_audio_engine_uc_put(audio_uc);
			return MACHO_IO_UNSUPPORTED;
		}
		audio_err = macho_audio_client_perform_io(audio_client,
							  (u32)regs->dx,
							  (u32)regs->r10,
							  (u32)regs->r8 != 0,
							  (u32)regs->r9);
		macho_io_audio_uc_exit(audio_uc);
		macho_io_audio_engine_uc_put(audio_uc);
		return macho_io_audio_error(audio_err);
	}
	if (regs->dx > U32_MAX)
		return MACHO_IO_BAD_ARGUMENT;
	if (regs->si == 6 || regs->si == 7)
		return macho_io_surface_event_trap(ipc, regs);
	if (regs->si == 8 || regs->si == 9) {
		u32 surface_id = (u32)regs->dx;
		u32 new_seed = 0;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(macho_port_find(ipc, regs->di));
			if (!port || !port->refs)
				return MACHO_IO_BAD_ARGUMENT;
			if (!port->surface_client)
				return MACHO_IO_NOT_OPEN;
		}
		if (regs->si == 8) {
			scoped_guard(mutex, &macho_io_surface_meta_lock) {
				struct macho_io_surface_meta *entry =
					xa_load(&macho_io_surface_meta_xa, surface_id);
				struct macho_io_surface_kv *kv, *kn;

				if (!entry)
					return MACHO_IO_NOT_FOUND;
				list_for_each_entry_safe(kv, kn, &entry->kvs, node) {
					list_del(&kv->node);
					kfree(kv->key);
					kvfree(kv->words);
					kfree(kv);
				}
				entry->kv_count = 0;
				entry->kv_total_words = 0;
				(void)macho_io_surface_rebuild_dict_locked(entry);
				new_seed = macho_io_surface_bump_seed_locked(entry);
			}
			if (regs->r10 && put_user(new_seed, (u32 __user *)regs->r10))
				return MACHO_IO_VM_ERROR;
			return KERN_SUCCESS;
		}
		{
			struct inode *meta_inode = NULL;

			scoped_guard(mutex, &macho_io_surface_meta_lock) {
				struct macho_io_surface_meta *entry =
					xa_load(&macho_io_surface_meta_xa, surface_id);

				if (entry && entry->meta_inode)
					meta_inode = igrab(entry->meta_inode);
			}
			if (!meta_inode)
				return MACHO_IO_NOT_FOUND;
			err = macho_io_surface_apply_bulk_mask(meta_inode, NULL, regs->r10);
			iput(meta_inode);
			return macho_io_surface_error(err);
		}
	}
	if (regs->si >= SURFACE_OP_SIGNAL && regs->si <= SURFACE_OP_PRUNE) {
		u64 args[] = { regs->dx, regs->r10, regs->r8, regs->r9 };

		return macho_io_surface_error(macho_io_surface_timeline_op(ipc, NULL,
									  regs->di, regs->si, args));
	}
	if (regs->si > 5)
		return MACHO_IO_UNSUPPORTED;
	if (regs->si <= 3) {
		if (regs->r10 > U32_MAX)
			return MACHO_IO_BAD_ARGUMENT;
	}
	if (regs->si != 2 && regs->si != 3)
		seed = NULL;
	for (;;) {
		struct macho_surface_client *removed_client = NULL;

		if (seed && fault_in_writeable((char __user *)seed, sizeof(*seed))) {
			err = -EFAULT;
			break;
		}
		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(macho_port_find(ipc, regs->di));
			if (!port || !port->refs) {
				err = -EINVAL;
				break;
			}
			if (!port->surface_client) {
				err = -EBADF;
				break;
			}
			switch (regs->si) {
			case 0:
			case 1:
				err = macho_surface_use_count(port->surface_client, regs->dx,
							      regs->r10, regs->si == 0);
				break;
			case 2:
				err = macho_surface_lock(port->surface_client, regs->dx, regs->r10,
							 seed, &wait);
				break;
			case 3:
				err = macho_surface_unlock(port->surface_client, regs->dx, regs->r10, seed);
				break;
			case 4:
				err = macho_surface_prepare_remove(port->surface_client, regs->dx);
				break;
			default:
				err = macho_surface_remove(port->surface_client, regs->dx);
				if (!err)
					removed_client = port->surface_client;
				break;
			}
		}
		if (removed_client)
			macho_io_surface_meta_remove_holder(removed_client, (u32)regs->dx);
		if (err != -EAGAIN || !wait.backing)
			break;
		/* GPU retire and connection teardown both need the IPC namespace lock. */
		err = macho_surface_wait(&wait);
		if (err) {
			if (err == -ERESTARTSYS)
				err = -EINTR;
			break;
		}
	}
	macho_surface_wait_release(&wait);
	return macho_io_surface_error(err);
}

/* 25F71 IOSurface exports a send-right name as an IOConnect scalar result. */
static int macho_io_surface_export_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					  u32 id)
{
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 name, ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
		.output_count = 1,
	};
	struct macho_surface_backing *backing;
	struct macho_endpoint *endpoint;
	struct macho_ipc_port *port;
	struct file *file;
	u32 name, result;

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(rpc->destination);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		backing = port->surface_client ? macho_surface_export(port->surface_client, id) :
			ERR_PTR(-EBADF);
	}
	if (IS_ERR(backing))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
				       macho_io_surface_error(PTR_ERR(backing)));
	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		macho_surface_put(backing);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_MEMORY);
	}
	file = macho_surface_port_file(backing);
	if (IS_ERR(file)) {
		macho_surface_put(backing);
		macho_endpoint_put(endpoint);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
				       macho_io_surface_error(PTR_ERR(file)));
	}
	endpoint->fileport = file;
	scoped_guard(mutex, &ipc->lock)
		name = macho_endpoint_name_locked(ipc, endpoint, false, false);
	if (!name) {
		macho_endpoint_put(endpoint);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_SPACE);
	}
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.name = name;
	result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (result) {
		guard(mutex)(&ipc->lock);
		port = macho_port_find(ipc, name);
		if (port && port->endpoint == endpoint)
			macho_port_remove(ipc, port, name);
	}
	macho_endpoint_put(endpoint);
	return result;
}

static int macho_io_surface_import_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					  u32 name)
{
	struct macho_io_surface_create_reply *reply;
	struct macho_surface_backing *imported_backing = NULL;
	struct macho_surface_client *imported_client = NULL;
	struct macho_surface_mapping mapping;
	struct macho_surface_layout layout;
	struct macho_ipc_port *port, *right;
	int error, result;

	reply = kzalloc_obj(*reply);
	if (!reply)
		return MACH_SEND_NO_BUFFER;
	mutex_lock(&ipc->lock);
	port = macho_io_surface_port(rpc->destination);
	if (!port) {
		mutex_unlock(&ipc->lock);
		kfree(reply);
		return MACH_SEND_INVALID_DEST;
	}
	right = macho_port_find(ipc, name);
	if (!port->surface_client) {
		result = MACHO_IO_NOT_OPEN;
	} else if (!right || !right->refs || right->send_once || !right->endpoint ||
		   READ_ONCE(right->endpoint->dead) ||
		   !macho_is_surface_port(right->endpoint->fileport)) {
		result = MACHO_IO_BAD_ARGUMENT;
	} else {
		error = macho_surface_import(port->surface_client,
					     right->endpoint->fileport->private_data,
					     &mapping, &layout);
		result = macho_io_surface_error(error);
		if (!result && mapping.address != U64_MAX) {
			imported_client = port->surface_client;
			imported_backing = macho_surface_export(imported_client,
								mapping.id);
			if (IS_ERR(imported_backing))
				imported_backing = NULL;
		}
	}
	mutex_unlock(&ipc->lock);
	if (result) {
		kfree(reply);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	}
	macho_io_surface_result(&reply->surface, &mapping, &layout);
	if (imported_backing)
		macho_surface_fill_create_output(imported_backing, &mapping,
						 &reply->surface, sizeof(reply->surface));
	if (imported_client && mapping.address != U64_MAX) {
		macho_io_surface_meta_register_holder(
			imported_client, imported_backing, mapping.id,
			macho_io_surface_resolve_meta_inode(mapping.metadata_address));
	}
	reply->result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(*reply));
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->output_size = sizeof(reply->surface);
	result = macho_rpc_reply(ipc, rpc, reply, sizeof(*reply), MACHO_PORT_LOCAL, 0);
	kfree(reply);
	if (result && mapping.address != U64_MAX) {
		struct macho_surface_client *rb_client = NULL;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(rpc->destination);
			if (port && port->surface_client) {
				rb_client = port->surface_client;
				macho_surface_rollback(port->surface_client, &mapping);
			}
		}
		if (rb_client)
			macho_io_surface_meta_remove_holder(rb_client, mapping.id);
	}
	return result;
}

static int macho_io_surface_share_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 const struct macho_io_method *request, u32 size)
{
	struct macho_io_method_tail tail;
	u64 values[2] = {};
	bool export = request->selector == 35;
	u32 count = export ? 2 : 1;

	if (request->scalar_count != count ||
	    size != sizeof(*request) + count * sizeof(u64) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(*request), values, count * sizeof(u64)) ||
	    macho_rpc_read(rpc, sizeof(*request) + count * sizeof(u64), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (values[0] > U32_MAX || values[1] || tail.input_size ||
	    tail.ool_input || tail.ool_input_size || tail.ool_output || tail.ool_output_size ||
	    (export ? tail.output_size || tail.output_count != 1 :
		      tail.output_count || tail.output_size < sizeof(struct macho_io_surface_result) ||
		      tail.output_size > MACHO_IO_STRUCT_INBAND_MAX))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (export)
		return macho_io_surface_export_method(ipc, rpc, values[0]);
	return macho_io_surface_import_method(ipc, rpc, values[0]);
}

enum {
	SURFACE_NOTIFIER_REGISTER = 17, /* Async, distinct from sync purgeability. */
	SURFACE_NOTIFIER_INVALIDATE = 18,
	SURFACE_GRAPHICS_COMM_PAGE = 32,
	SURFACE_SET_BRIDGED_KEYS = 57,
	SURFACE_EVENT_CREATE = 0x24,
	SURFACE_EVENT_SIGNAL,
	SURFACE_EVENT_QUERY,
	SURFACE_EVENT_NOTIFY,
	SURFACE_EVENT_ADD_LISTENER,
	SURFACE_EVENT_REMOVE_LISTENER,
	SURFACE_EVENT_WAIT = 0x30,
};

static int macho_io_scalar_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 s32 id, const u64 *scalars, u32 count)
{
	struct {
		struct macho_mig_result result;
		u32 struct_size, scalar_count;
		u64 scalars[5]; /* Up to four scalar results, followed by OOL output size. */
	} __packed reply = {
		.scalar_count = count,
	};
	u32 size = offsetof(typeof(reply), scalars) + (count + 1) * sizeof(u64);

	reply.result.header = macho_reply_header(rpc, id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	if (count)
		memcpy(reply.scalars, scalars, count * sizeof(*scalars));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

/* IOPMLibDefs.h and RootDomainUserClient::externalMethodDispatched. */
#define IO_PM_ALLOW_POWER_CHANGE 3
#define IO_PM_CANCEL_POWER_CHANGE 4

static int macho_io_pm_method(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	const u32 id = MIG_IO_CONNECT_METHOD;
	struct macho_io_method method;
	struct macho_io_method_tail tail;
	u64 token;

	if (size < sizeof(method) + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &method, sizeof(method)) ||
	    memcmp(method.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (method.selector != IO_PM_ALLOW_POWER_CHANGE &&
	    method.selector != IO_PM_CANCEL_POWER_CHANGE)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
	if (method.scalar_count != 1 || size != sizeof(method) + sizeof(token) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(method), &token, sizeof(token)) ||
	    macho_rpc_read(rpc, sizeof(method) + sizeof(token), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size || tail.output_size || tail.output_count || tail.ool_input ||
	    tail.ool_input_size || tail.ool_output || tail.ool_output_size)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	scoped_guard(mutex, &ipc->lock) {
		if (!rpc->destination || rpc->destination->kind != MACHO_PORT_IO_PM_USER_CLIENT)
			return MACH_SEND_INVALID_DEST;
		if (!rpc->destination->user_client_open)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
	}
	macho_io_power_acknowledge(token);
	return macho_io_scalar_reply(ipc, rpc, id, NULL, 0);
}

static int macho_io_surface_async_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 s32 id, u32 size)
{
	struct macho_io_async async = {};
	struct macho_port_descriptor wake;
	struct macho_io_method request;
	struct macho_io_method_tail tail;
	struct macho_ipc_port *connection, *port;
	const u32 suffix = sizeof(tail) - sizeof(tail.input_size);
	u64 input[3];
	u32 prefix, input_size;
	bool notifier;
	int result;

	result = macho_io_async_method_prefix(rpc, size, &async, &wake, &request, &prefix);
	if (result)
		return result;
	notifier = request.selector == SURFACE_NOTIFIER_REGISTER;
	if (!notifier && request.selector != SURFACE_EVENT_ADD_LISTENER)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
	input_size = notifier ? sizeof(input) : 0;
	if (request.scalar_count || async.reference_count != 3 ||
	    size != prefix + sizeof(tail) + input_size)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, prefix, &tail.input_size, sizeof(tail.input_size)) ||
	    macho_rpc_read(rpc, prefix + sizeof(tail.input_size), input, input_size) ||
	    macho_rpc_read(rpc, size - suffix, (u8 *)&tail + sizeof(tail.input_size), suffix))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size != input_size || tail.output_size || tail.output_count ||
	    tail.ool_input || tail.ool_input_size || tail.ool_output || tail.ool_output_size)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);

	guard(mutex)(&ipc->lock);
	connection = macho_io_surface_port(rpc->destination);
	if (!connection || !connection->surface_client)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
	port = macho_port_find(ipc, wake.name);
	if (!port || !port->receive || !port->endpoint)
		return MACH_SEND_INVALID_RIGHT;
	if (notifier) {
		async.wake = port->endpoint;
		result = macho_surface_notifier_register(connection->surface_client, &async, input);
	} else {
		async.wake = macho_make_send_hold(port->endpoint);
		result = macho_surface_event_add_listener(connection->surface_client, &async);
		macho_send_drop(async.wake);
	}
	if (result)
		return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result));
	result = macho_io_scalar_reply(ipc, rpc, id, NULL, 0);
	if (result) {
		if (notifier)
			macho_surface_notifier_invalidate(connection->surface_client, input[1]);
		else
			macho_surface_event_remove_listener(connection->surface_client,
							    async.references[2]);
	}
	return result;
}

static int macho_io_surface_event_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 const struct macho_io_method *request, u32 size)
{
	const s32 id = MIG_IO_CONNECT_METHOD;
	struct macho_surface_event_wait wait = {};
	struct macho_io_method_tail tail;
	struct macho_surface_event *event = NULL;
	struct macho_ipc_port *connection;
	u64 args[5], reply[4];
	u32 count, output = 0;
	int result;

	switch (request->selector) {
	case SURFACE_EVENT_CREATE:
		output = 2;
		count = 1;
		break;
	case SURFACE_EVENT_QUERY:
		output = 4;
		count = 1;
		break;
	case SURFACE_EVENT_REMOVE_LISTENER:
		count = 1;
		break;
	case SURFACE_EVENT_SIGNAL:
		count = 2;
		break;
	case SURFACE_EVENT_WAIT:
		count = 3;
		break;
	case SURFACE_EVENT_NOTIFY:
		count = 5;
		break;
	default:
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_UNSUPPORTED);
	}
	if (request->scalar_count != count ||
	    size != sizeof(*request) + count * sizeof(u64) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(*request), args, count * sizeof(u64)) ||
	    macho_rpc_read(rpc, size - sizeof(tail), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size || tail.output_size || tail.ool_input || tail.ool_input_size ||
	    tail.ool_output || tail.ool_output_size || tail.output_count != output)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		connection = macho_io_surface_port(rpc->destination);
		if (!connection || !connection->surface_client)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
		if (request->selector != SURFACE_EVENT_CREATE &&
		    request->selector != SURFACE_EVENT_REMOVE_LISTENER) {
			if (args[0] > U32_MAX)
				return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
			event = macho_surface_event_find(ipc, args[0]);
			if (!event)
				return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		}
		switch (request->selector) {
		case SURFACE_EVENT_CREATE:
			result = macho_surface_event_create(ipc, args[0], reply);
			if (result)
				return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result));
			result = macho_io_scalar_reply(ipc, rpc, id, reply, output);
			if (result)
				macho_port_remove(ipc, macho_port_find(ipc, reply[0]), reply[0]);
			return result;
		case SURFACE_EVENT_QUERY:
			result = macho_surface_event_query(macho_port_find(ipc, args[0]), event, reply);
			break;
		case SURFACE_EVENT_SIGNAL:
			result = macho_surface_event_signal(event, args[1]);
			break;
		case SURFACE_EVENT_NOTIFY:
			result = macho_surface_event_notify(connection->surface_client, event, args);
			break;
		case SURFACE_EVENT_REMOVE_LISTENER:
			result = macho_surface_event_remove_listener(connection->surface_client, args[0]);
			break;
		case SURFACE_EVENT_WAIT:
			macho_surface_event_wait_begin(connection->surface_client,
						       macho_surface_event_hold(ipc, args[0]), &wait);
			result = 0;
			break;
		default:
			unreachable();
		}
	}
	if (wait.reference)
		result = macho_surface_event_wait_finish(&wait, args[1], args[2]);
	if (result)
		return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result));
	return macho_io_scalar_reply(ipc, rpc, id, reply, output);
}

struct macho_io_surface_transaction {
	u64 event_name, threshold;
	u8 write;
	u8 reserved[7];
};
static_assert(sizeof(struct macho_io_surface_transaction) == 24);

static int macho_io_surface_transaction_query(struct macho_ipc *ipc,
					       const struct macho_rpc *rpc, const u64 *args)
{
	struct macho_surface_backing *backing __free(macho_surface_put) = NULL;
	struct macho_io_surface_transaction *records __free(kvfree) = NULL;
	bool *added __free(kfree) = NULL;
	struct macho_surface_transaction_query query = {};
	const s32 id = MIG_IO_CONNECT_METHOD;
	int result;
	u32 named = 0;
	u64 scalars[3];

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *connection = macho_io_surface_port(rpc->destination);
		struct macho_surface_backing *surface;

		if (!connection || !connection->surface_client)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
		surface = macho_surface_export(connection->surface_client, args[0]);
		if (IS_ERR(surface))
			return macho_rpc_error(ipc, rpc, id,
				PTR_ERR(surface) == -ENOENT ? MACHO_IO_BAD_ARGUMENT :
				macho_io_surface_error(PTR_ERR(surface)));
		backing = surface;
	}
	result = macho_surface_query_transactions(backing, args[2], args[3], args[4], &query);
	if (result)
		return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result));
	if (query.written) {
		size_t bytes = query.written * sizeof(*records);
		void __user *output = u64_to_user_ptr(args[1]);

		result = -EFAULT;
		if (!access_ok(output, bytes))
			goto release;
		records = kvzalloc(bytes, GFP_KERNEL_ACCOUNT);
		added = kcalloc(query.written, sizeof(*added), GFP_KERNEL_ACCOUNT);
		result = -ENOMEM;
		if (!records || !added)
			goto release;

		for (; named < query.written; named++) {
			const struct macho_surface_transaction_match *match = &query.matches[named];
			struct macho_io_surface_transaction *record = &records[named];

			record->event_name = macho_endpoint_send_name(ipc, match->reference, false,
								       &added[named]);
			if (!record->event_name) {
				result = -ENOSPC;
				goto release;
			}
			record->threshold = match->threshold;
			record->write = match->write;
		}
		if (copy_to_user(output, records, bytes)) {
			result = -EFAULT;
			goto release;
		}
	}
	scalars[0] = query.written;
	scalars[1] = query.total;
	scalars[2] = query.filtered;
	result = macho_io_scalar_reply(ipc, rpc, id, scalars, ARRAY_SIZE(scalars));
release:
	if (result)
		for (u32 i = 0; i < named; i++)
			if (added[i])
				macho_transfer_port_put(ipc, records[i].event_name);
	macho_surface_put_transaction_query(&query);
	return result < 0 ? macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result)) : result;
}

enum {
	SURFACE_TX_SIGNAL = 0x2a,
	SURFACE_TX_APPEND = 0x3c,
	SURFACE_TX_QUERY,
	SURFACE_TX_PRUNE,
};

static int macho_io_surface_transaction_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
						const struct macho_io_method *request, u32 size)
{
	const s32 id = MIG_IO_CONNECT_METHOD;
	const bool query = request->selector == SURFACE_TX_QUERY;
	enum macho_surface_timeline_op op;
	struct macho_io_method_tail tail;
	u64 args[5] = {};
	u32 count = 4;
	int result;

	if (query)
		count = 5;
	else if (request->selector == SURFACE_TX_PRUNE)
		count = 1;
	if (request->scalar_count != count ||
	    size != sizeof(*request) + count * sizeof(u64) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(*request), args, count * sizeof(u64)) ||
	    macho_rpc_read(rpc, size - sizeof(tail), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (args[0] > U32_MAX || tail.input_size || tail.output_size || tail.ool_input ||
	    tail.ool_input_size || tail.ool_output || tail.ool_output_size ||
	    tail.output_count != (query ? 3 : 0))
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (query)
		return macho_io_surface_transaction_query(ipc, rpc, args);
	if (request->selector == SURFACE_TX_SIGNAL)
		op = SURFACE_OP_SIGNAL;
	else if (request->selector == SURFACE_TX_APPEND)
		op = SURFACE_OP_APPEND;
	else
		op = SURFACE_OP_PRUNE;
	result = macho_io_surface_timeline_op(ipc, rpc->destination, 0, op, args);
	if (result)
		return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(result));
	return macho_io_scalar_reply(ipc, rpc, id, NULL, 0);
}

static int macho_io_surface_lookup_method(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc,
					  const struct macho_io_method *request,
					  u32 size)
{
	struct macho_io_surface_create_reply *reply;
	struct macho_surface_backing *imported_backing = NULL;
	struct macho_surface_client *imported_client = NULL;
	struct macho_io_surface_meta *entry = NULL;
	struct macho_io_method_tail tail;
	struct macho_surface_mapping mapping;
	struct macho_surface_layout layout;
	struct macho_ipc_port *port;
	u64 raw_id = 0;
	int err, result;

	if (request->scalar_count != 1 ||
	    size != sizeof(*request) + sizeof(u64) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(*request), &raw_id, sizeof(raw_id)) ||
	    macho_rpc_read(rpc, sizeof(*request) + sizeof(u64), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (!raw_id || raw_id > U32_MAX || tail.input_size || tail.ool_input ||
	    tail.ool_input_size || tail.ool_output || tail.ool_output_size ||
	    tail.output_count || tail.output_size < sizeof(struct macho_io_surface_result) ||
	    tail.output_size > MACHO_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *cand =
			xa_load(&macho_io_surface_meta_xa, (u32)raw_id);

		if (cand && cand->backing && cand->holder_count > 0) {
			refcount_inc(&cand->refs);
			entry = cand;
		}
	}
	if (!entry)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NOT_FOUND);

	reply = kzalloc_obj(*reply);
	if (!reply) {
		macho_io_surface_meta_put(entry);
		return MACH_SEND_NO_BUFFER;
	}

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(rpc->destination);
		if (!port) {
			kfree(reply);
			macho_io_surface_meta_put(entry);
			return MACH_SEND_INVALID_DEST;
		}
		if (!port->surface_client) {
			result = MACHO_IO_NOT_OPEN;
		} else {
			err = macho_surface_import(port->surface_client, entry->backing,
						   &mapping, &layout);
			result = macho_io_surface_error(err);
			if (!result && mapping.address != U64_MAX) {
				imported_client = port->surface_client;
				imported_backing = macho_surface_export(imported_client,
									mapping.id);
				if (IS_ERR(imported_backing))
					imported_backing = NULL;
			}
		}
	}
	macho_io_surface_meta_put(entry);

	if (result) {
		kfree(reply);
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	}
	macho_io_surface_result(&reply->surface, &mapping, &layout);
	if (imported_backing)
		macho_surface_fill_create_output(imported_backing, &mapping,
						 &reply->surface, sizeof(reply->surface));
	if (imported_client && mapping.address != U64_MAX) {
		macho_io_surface_meta_register_holder(
			imported_client, imported_backing, mapping.id,
			macho_io_surface_resolve_meta_inode(mapping.metadata_address));
	}

	reply->result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(*reply));
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->output_size = sizeof(reply->surface);
	result = macho_rpc_reply(ipc, rpc, reply, sizeof(*reply), MACHO_PORT_LOCAL, 0);
	kfree(reply);
	if (result && mapping.address != U64_MAX) {
		struct macho_surface_client *rb_client = NULL;

		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(rpc->destination);
			if (port && port->surface_client) {
				rb_client = port->surface_client;
				macho_surface_rollback(port->surface_client, &mapping);
			}
		}
		if (rb_client)
			macho_io_surface_meta_remove_holder(rb_client, mapping.id);
	}
	return result;
}

static int macho_io_surface_read_struct_method(struct macho_ipc *ipc,
					       const struct macho_rpc *rpc,
					       const struct macho_io_method *request,
					       u32 size, u32 max_in, u32 max_ool_out,
					       struct macho_io_method_tail *tail,
					       void **buf_out, size_t *len_out)
{
	const u32 suffix = sizeof(*tail) - sizeof(tail->input_size);
	const u32 inband_off = sizeof(*request) + sizeof(tail->input_size);
	struct macho_ipc_port *port;
	void *buf = NULL;
	size_t in_len;
	u32 open_err = 0;

	*buf_out = NULL;
	/* An error reply can itself return KERN_SUCCESS. Distinguish it from
	 * a successfully decoded request with an empty structure. */
	*len_out = SIZE_MAX;
	if (request->scalar_count != 0)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (size < inband_off + suffix)
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, sizeof(*request), &tail->input_size, sizeof(tail->input_size)) ||
	    macho_rpc_read(rpc, size - suffix, (u8 *)tail + sizeof(tail->input_size), suffix))
		return MACH_SEND_INVALID_DATA;
	if (tail->input_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    size != inband_off + ALIGN(tail->input_size, sizeof(u32)) + suffix)
		return MACH_SEND_INVALID_HEADER;
	if (tail->output_count != 0 ||
	    tail->output_size > MACHO_IO_STRUCT_INBAND_MAX ||
	    tail->ool_input_size > max_in ||
	    tail->ool_output_size > max_ool_out ||
	    (!!tail->ool_input != !!tail->ool_input_size) ||
	    (!!tail->ool_output != !!tail->ool_output_size) ||
	    (tail->input_size && tail->ool_input) ||
	    (tail->output_size && tail->ool_output))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (tail->ool_output &&
	    !access_ok(u64_to_user_ptr(tail->ool_output), tail->ool_output_size))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_VM_ERROR);

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(rpc->destination);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (!port->surface_client)
			open_err = MACHO_IO_NOT_OPEN;
	}
	if (open_err)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, open_err);

	in_len = tail->ool_input_size ?: tail->input_size;
	if (in_len) {
		if (tail->ool_input) {
			buf = vmemdup_user(u64_to_user_ptr(tail->ool_input), in_len);
			if (IS_ERR(buf))
				return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
						       PTR_ERR(buf) == -EFAULT ?
						       MACHO_IO_VM_ERROR : MACHO_IO_NO_MEMORY);
		} else {
			buf = macho_rpc_memdup(rpc, inband_off, tail->input_size);
			if (IS_ERR(buf))
				return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
						       PTR_ERR(buf) == -ENOMEM ?
						       MACHO_IO_NO_MEMORY : MACHO_IO_BAD_ARGUMENT);
		}
	}
	*buf_out = buf;
	*len_out = in_len;
	return 0;
}

static int macho_io_surface_struct_reply(struct macho_ipc *ipc,
					 const struct macho_rpc *rpc,
					 const struct macho_io_method_tail *tail,
					 const void *data, size_t len)
{
	struct macho_io_driver_reply *reply __free(kfree) = NULL;
	u8 stack_reply[128] __aligned(8);
	struct macho_io_driver_reply *out_msg;
	u32 inband_len = tail->ool_output ? 0 : (u32)len;
	u32 reply_size = sizeof(*out_msg) + ALIGN(inband_len, sizeof(u32)) +
			 sizeof(u32) + sizeof(u64);
	u8 *end;

	if (tail->ool_output && len &&
	    copy_to_user(u64_to_user_ptr(tail->ool_output), data, len))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_VM_ERROR);

	if (reply_size <= sizeof(stack_reply)) {
		memset(stack_reply, 0, reply_size);
		out_msg = (void *)stack_reply;
	} else {
		reply = kzalloc(reply_size, GFP_KERNEL_ACCOUNT);
		if (!reply)
			return MACH_SEND_NO_BUFFER;
		out_msg = reply;
	}
	out_msg->result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, reply_size);
	memcpy(out_msg->result.ndr, macho_ndr, sizeof(out_msg->result.ndr));
	out_msg->length = inband_len;
	if (inband_len && data)
		memcpy(out_msg->payload, data, inband_len);
	end = out_msg->payload + ALIGN(inband_len, sizeof(u32));
	put_unaligned(0U, (u32 *)end);
	end += sizeof(u32);
	put_unaligned(tail->ool_output ? (u64)len : 0ULL, (u64 *)end);
	return macho_rpc_reply(ipc, rpc, out_msg, reply_size, MACHO_PORT_LOCAL, 0);
}

static int macho_io_surface_set_value_method(struct macho_ipc *ipc,
					     const struct macho_rpc *rpc,
					     const struct macho_io_method *request,
					     u32 size)
{
	void *in_buf __free(kvfree) = NULL;
	u32 *idx_mem __free(kvfree) = NULL;
	struct macho_io_method_tail tail;
	struct macho_io_ser_index idx = {};
	size_t in_len = 0, ser_bytes;
	const u32 *ser_words;
	u32 surface_id, total_words, cursor = 1, root_head, root_type, root_len;
	u32 new_seed = 0, ioret = KERN_SUCCESS;
	int rpc_err;

	rpc_err = macho_io_surface_read_struct_method(
		ipc, rpc, request, size, MACHO_IO_SURFACE_SET_VALUE_MAX_IN, 0,
		&tail, &in_buf, &in_len);
	if (rpc_err || in_len == SIZE_MAX)
		return rpc_err;
	if (!in_buf || in_len < 12 + 2 * sizeof(u32) || tail.ool_output ||
	    (tail.output_size != 0 && tail.output_size < sizeof(u32)))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	surface_id = get_unaligned_le32(in_buf);
	ser_bytes = in_len - 12;
	if ((ser_bytes & 3U) != 0)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	ser_words = (const u32 *)((const u8 *)in_buf + 12);
	total_words = (u32)(ser_bytes / sizeof(u32));
	if (ser_words[0] != IO_SERIALIZE_MAGIC)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	idx_mem = kvcalloc(total_words, 2 * sizeof(u32), GFP_KERNEL);
	if (!idx_mem)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NO_MEMORY);
	idx.words = ser_words;
	idx.total_words = total_words;
	idx.tags = idx_mem;
	idx.end_word = idx_mem + total_words;
	if (macho_io_index_node(&idx, &cursor, true, 0) || cursor != total_words)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	root_head = idx.words[1];
	root_type = root_head & IO_SERIALIZE_TYPE_MASK;
	root_len = root_head & IO_SERIALIZE_LENGTH_MASK;

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, surface_id);
		int err = 0;

		if (!entry) {
			ioret = MACHO_IO_NOT_FOUND;
			break;
		}
		if (root_type == IO_SERIALIZE_ARRAY && root_len == 2) {
			u32 val_raw = 2;
			u32 key_raw = idx.end_word[val_raw];
			const char *kstr = NULL;
			size_t klen = 0;

			if (!macho_io_ser_extract_text(&idx, key_raw, &kstr, &klen))
				err = -EINVAL;
			else
				err = macho_io_surface_upsert_kv_locked(entry, kstr, klen,
									&idx, val_raw);
		} else if ((root_type == IO_SERIALIZE_ARRAY && root_len == 1) ||
			   root_type == IO_SERIALIZE_DICTIONARY) {
			u32 dict_pos = root_type == IO_SERIALIZE_DICTIONARY ? 1 :
				       macho_io_ser_resolve(&idx, 2);
			u32 dhead = idx.words[dict_pos];
			u32 dcount = dhead & IO_SERIALIZE_LENGTH_MASK;
			u32 cur = dict_pos + 1;

			if ((dhead & IO_SERIALIZE_TYPE_MASK) != IO_SERIALIZE_DICTIONARY) {
				err = -EINVAL;
			} else {
				for (u32 i = 0; i < dcount; i++) {
					u32 val_raw = idx.end_word[cur];
					const char *kstr = NULL;
					size_t klen = 0;

					if (!macho_io_ser_extract_text(&idx, cur, &kstr, &klen)) {
						err = -EINVAL;
						break;
					}
					err = macho_io_surface_upsert_kv_locked(
						entry, kstr, klen, &idx, val_raw);
					if (err)
						break;
					cur = idx.end_word[val_raw];
				}
			}
		} else {
			err = -EINVAL;
		}

		if (!err)
			err = macho_io_surface_rebuild_dict_locked(entry);
		if (err) {
			ioret = err == -ENOMEM ? MACHO_IO_NO_MEMORY :
				(err == -ENOSPC || err == -E2BIG) ? MACHO_IO_NO_SPACE :
				MACHO_IO_BAD_ARGUMENT;
		} else {
			new_seed = macho_io_surface_bump_seed_locked(entry);
		}
	}
	if (ioret)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, ioret);
	return macho_io_surface_struct_reply(ipc, rpc, &tail, &new_seed,
					     tail.output_size ? sizeof(new_seed) : 0);
}

static int macho_io_surface_copy_value_method(struct macho_ipc *ipc,
					      const struct macho_rpc *rpc,
					      const struct macho_io_method *request,
					      u32 size)
{
	static const u32 empty_dict[2] = {
		IO_SERIALIZE_MAGIC,
		IO_SERIALIZE_END | IO_SERIALIZE_DICTIONARY | 0,
	};
	void *in_buf __free(kvfree) = NULL;
	u8 *out_buf __free(kvfree) = NULL;
	struct macho_io_method_tail tail;
	size_t in_len = 0, out_cap, key_max, key_len, out_len = 0;
	const char *key;
	u32 surface_id, ioret = KERN_SUCCESS;
	int rpc_err;

	rpc_err = macho_io_surface_read_struct_method(
		ipc, rpc, request, size, MACHO_IO_STRUCT_INBAND_MAX,
		MACHO_IO_SURFACE_COPY_VALUE_MAX_OUT, &tail, &in_buf, &in_len);
	if (rpc_err || in_len == SIZE_MAX)
		return rpc_err;
	out_cap = tail.ool_output_size ?: tail.output_size;
	if (!in_buf || in_len < 13 || !out_cap)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	surface_id = get_unaligned_le32(in_buf);
	key = (const char *)in_buf + 12;
	key_max = in_len - 12;
	key_len = strnlen(key, key_max);
	if (key_len == key_max)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, surface_id);

		if (!entry) {
			ioret = MACHO_IO_NOT_FOUND;
			break;
		}
		if (key_len == 0) {
			const u32 *src = entry->dict_words ?: empty_dict;
			size_t ser_bytes = (entry->dict_words ? entry->dict_word_count :
					    ARRAY_SIZE(empty_dict)) * sizeof(u32);

			out_len = 12 + ser_bytes;
			if (out_cap < out_len) {
				ioret = MACHO_IO_NO_SPACE;
				break;
			}
			out_buf = kvzalloc(out_len, GFP_KERNEL);
			if (!out_buf) {
				ioret = MACHO_IO_NO_MEMORY;
				break;
			}
			put_unaligned_le32(0, out_buf);
			put_unaligned_le32(entry->val_seed, out_buf + 4);
			put_unaligned_le32(0, out_buf + 8);
			memcpy(out_buf + 12, src, ser_bytes);
		} else {
			struct macho_io_surface_kv *kv, *found = NULL;
			size_t val_bytes;
			u32 *dst_words;

			list_for_each_entry(kv, &entry->kvs, node) {
				if (strlen(kv->key) == key_len &&
				    !memcmp(kv->key, key, key_len)) {
					found = kv;
					break;
				}
			}
			if (!found) {
				ioret = MACHO_IO_NOT_FOUND;
				break;
			}
			val_bytes = (1 + found->word_count) * sizeof(u32);
			out_len = 12 + val_bytes;
			if (out_cap < out_len) {
				ioret = MACHO_IO_NO_SPACE;
				break;
			}
			out_buf = kvzalloc(out_len, GFP_KERNEL);
			if (!out_buf) {
				ioret = MACHO_IO_NO_MEMORY;
				break;
			}
			put_unaligned_le32(0, out_buf);
			put_unaligned_le32(entry->val_seed, out_buf + 4);
			put_unaligned_le32(0, out_buf + 8);
			dst_words = (u32 *)(out_buf + 12);
			dst_words[0] = IO_SERIALIZE_MAGIC;
			memcpy(&dst_words[1], found->words,
			       found->word_count * sizeof(u32));
			dst_words[1] |= IO_SERIALIZE_END;
		}
	}
	if (ioret)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, ioret);
	return macho_io_surface_struct_reply(ipc, rpc, &tail, out_buf, out_len);
}

static int macho_io_surface_remove_value_method(struct macho_ipc *ipc,
						const struct macho_rpc *rpc,
						const struct macho_io_method *request,
						u32 size)
{
	void *in_buf __free(kvfree) = NULL;
	struct macho_io_method_tail tail;
	size_t in_len = 0, key_max, key_len;
	const char *key;
	u32 surface_id, new_seed = 0, ioret = KERN_SUCCESS;
	int rpc_err;

	rpc_err = macho_io_surface_read_struct_method(
		ipc, rpc, request, size, MACHO_IO_STRUCT_INBAND_MAX, 0,
		&tail, &in_buf, &in_len);
	if (rpc_err || in_len == SIZE_MAX)
		return rpc_err;
	if (!in_buf || in_len < 13 || tail.ool_output ||
	    (tail.output_size != 0 && tail.output_size < sizeof(u32)))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	surface_id = get_unaligned_le32(in_buf);
	key = (const char *)in_buf + 12;
	key_max = in_len - 12;
	key_len = strnlen(key, key_max);
	if (key_len == key_max)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, surface_id);
		struct macho_io_surface_kv *kv, *kn;

		if (!entry) {
			ioret = MACHO_IO_NOT_FOUND;
			break;
		}
		list_for_each_entry_safe(kv, kn, &entry->kvs, node) {
			if (key_len != 0 &&
			    (strlen(kv->key) != key_len || memcmp(kv->key, key, key_len)))
				continue;
			list_del(&kv->node);
			if (entry->kv_count > 0)
				entry->kv_count--;
			entry->kv_total_words -= kv->word_count;
			kfree(kv->key);
			kvfree(kv->words);
			kfree(kv);
			if (key_len != 0)
				break;
		}
		if (macho_io_surface_rebuild_dict_locked(entry)) {
			ioret = MACHO_IO_NO_MEMORY;
			break;
		}
		new_seed = macho_io_surface_bump_seed_locked(entry);
	}
	if (ioret)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, ioret);
	return macho_io_surface_struct_reply(ipc, rpc, &tail, &new_seed,
					     tail.output_size ? sizeof(new_seed) : 0);
}

static int macho_io_surface_set_bulk_method(struct macho_ipc *ipc,
					    const struct macho_rpc *rpc,
					    const struct macho_io_method *request,
					    u32 size)
{
	void *in_buf __free(kvfree) = NULL;
	struct macho_io_method_tail tail;
	struct inode *meta_inode = NULL;
	size_t in_len = 0;
	u64 bulk_len, dirty_mask;
	u32 surface_id;
	int rpc_err, err;

	rpc_err = macho_io_surface_read_struct_method(
		ipc, rpc, request, size, MACHO_IO_STRUCT_INBAND_MAX, 0,
		&tail, &in_buf, &in_len);
	if (rpc_err || in_len == SIZE_MAX)
		return rpc_err;
	if (!in_buf || in_len != 0xa0 || tail.output_size || tail.ool_output)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	bulk_len = get_unaligned_le64((const u8 *)in_buf + 0x88);
	dirty_mask = get_unaligned_le64((const u8 *)in_buf + 0x90);
	surface_id = get_unaligned_le32((const u8 *)in_buf + 0x98);
	if (bulk_len > MACHO_IO_SURFACE_META_BULK_LEN)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, surface_id);

		if (entry && entry->meta_inode)
			meta_inode = igrab(entry->meta_inode);
	}
	if (!meta_inode)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NOT_FOUND);

	err = macho_io_surface_apply_bulk_mask(meta_inode, in_buf, dirty_mask);
	iput(meta_inode);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD,
				       macho_io_surface_error(err));
	return macho_io_scalar_reply(ipc, rpc, MIG_IO_CONNECT_METHOD, NULL, 0);
}

static int macho_io_surface_set_purgeable_method(struct macho_ipc *ipc,
						 const struct macho_rpc *rpc,
						 const struct macho_io_method *request,
						 u32 size)
{
	struct macho_io_method_tail tail;
	struct macho_ipc_port *port;
	u64 scalars[2] = {};
	u64 old_state = 0;
	u32 new_state, ioret = KERN_SUCCESS;

	if (request->scalar_count != 2 ||
	    size != sizeof(*request) + 2 * sizeof(u64) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(*request), scalars, sizeof(scalars)) ||
	    macho_rpc_read(rpc, sizeof(*request) + sizeof(scalars), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (!scalars[0] || scalars[0] > U32_MAX || scalars[1] > 3 ||
	    tail.input_size || tail.ool_input || tail.ool_input_size ||
	    tail.output_size || tail.ool_output || tail.ool_output_size ||
	    tail.output_count > 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(rpc->destination);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (!port->surface_client)
			ioret = MACHO_IO_NOT_OPEN;
	}
	if (ioret)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, ioret);

	new_state = (u32)scalars[1];
	scoped_guard(mutex, &macho_io_surface_meta_lock) {
		struct macho_io_surface_meta *entry =
			xa_load(&macho_io_surface_meta_xa, (u32)scalars[0]);

		if (!entry) {
			ioret = MACHO_IO_NOT_FOUND;
			break;
		}
		old_state = entry->purgeable_state;
		if (new_state != 3U) /* 3 == kIOSurfacePurgeableKeepCurrent */
			entry->purgeable_state = new_state;
	}
	if (ioret)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, ioret);
	return macho_io_scalar_reply(ipc, rpc, MIG_IO_CONNECT_METHOD,
					     &old_state, tail.output_count);
}

static int macho_io_surface_control_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					    const struct macho_io_method *request, u32 size)
{
	const u32 id = MIG_IO_CONNECT_METHOD;
	struct macho_io_method_tail tail;
	struct macho_ipc_port *port;
	void *input __free(kvfree) = NULL;
	size_t len;
	u64 address;
	int err;

	if (request->selector == SURFACE_GRAPHICS_COMM_PAGE) {
		if (request->scalar_count || size != sizeof(*request) + sizeof(tail))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		if (macho_rpc_read(rpc, sizeof(*request), &tail, sizeof(tail)))
			return MACH_SEND_INVALID_DATA;
		if (tail.input_size || tail.ool_input || tail.ool_input_size ||
		    tail.output_count != 1 || tail.output_size || tail.ool_output ||
		    tail.ool_output_size)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		scoped_guard(mutex, &ipc->lock) {
			port = macho_io_surface_port(rpc->destination);
			if (!port || !port->surface_client)
				return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
			err = macho_surface_comm_page(port->surface_client, &address);
		}
		if (err)
			return macho_rpc_error(ipc, rpc, id, macho_io_surface_error(err));
		return macho_io_scalar_reply(ipc, rpc, id, &address, 1);
	}

	err = macho_io_surface_read_struct_method(ipc, rpc, request, size,
						  MACHO_IO_SURFACE_SET_VALUE_MAX_IN, 0,
						  &tail, &input, &len);
	if (err || len == SIZE_MAX)
		return err;
	if (tail.output_size)
		return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
	if (request->selector == SURFACE_NOTIFIER_INVALIDATE) {
		if (len != 3 * sizeof(u64))
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_BAD_ARGUMENT);
		guard(mutex)(&ipc->lock);
		port = macho_io_surface_port(rpc->destination);
		if (!port || !port->surface_client)
			return macho_rpc_error(ipc, rpc, id, MACHO_IO_NOT_OPEN);
		macho_surface_notifier_invalidate(port->surface_client,
						  get_unaligned_le64(input + sizeof(u64)));
	} else {
		/*
		 * Temporary selector 57 stub: the 12-byte prefix before the
		 * serialized array has no known scope. Accept the copied input
		 * without inferring a surface ID or changing anyone's values.
		 * TODO: retain bridged keys and scope removal once verified.
		 */
	}
	return macho_io_scalar_reply(ipc, rpc, id, NULL, 0);
}

static int macho_io_surface_method(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_method request;
	struct macho_io_method_tail tail;
	struct {
		struct macho_mig_result result;
		u32 output_size;
		struct macho_io_surface_limits limits;
		u32 output_count;
		u64 ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
		.output_size = sizeof(reply.limits),
		.limits = {
			.alignment_masks = { 63, 63 },
			.maxima = { INT_MAX, INT_MAX, INT_MAX },
			.version = 1,
		},
	};
	struct macho_ipc_port *port;
	u32 result = KERN_SUCCESS;

	if (size < sizeof(request) + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.selector == 0)
		return macho_io_surface_create_method(ipc, rpc, &request, size);
	if (request.selector == 4)
		return macho_io_surface_lookup_method(ipc, rpc, &request, size);
	if (request.selector == 9)
		return macho_io_surface_set_value_method(ipc, rpc, &request, size);
	if (request.selector == 10)
		return macho_io_surface_copy_value_method(ipc, rpc, &request, size);
	if (request.selector == 11)
		return macho_io_surface_remove_value_method(ipc, rpc, &request, size);
	if (request.selector == SURFACE_NOTIFIER_INVALIDATE ||
	    request.selector == SURFACE_GRAPHICS_COMM_PAGE ||
	    request.selector == SURFACE_SET_BRIDGED_KEYS)
		return macho_io_surface_control_method(ipc, rpc, &request, size);
	if (request.selector == 17 || request.selector == 20)
		return macho_io_surface_set_purgeable_method(ipc, rpc, &request, size);
	if (request.selector == 27)
		return macho_io_surface_set_bulk_method(ipc, rpc, &request, size);
	if (request.selector == 34 || request.selector == 35)
		return macho_io_surface_share_method(ipc, rpc, &request, size);
	if ((request.selector >= SURFACE_EVENT_CREATE &&
	     request.selector <= SURFACE_EVENT_REMOVE_LISTENER) ||
	    request.selector == SURFACE_EVENT_WAIT)
		return macho_io_surface_event_method(ipc, rpc, &request, size);
	if (request.selector == SURFACE_TX_SIGNAL ||
	    (request.selector >= SURFACE_TX_APPEND && request.selector <= SURFACE_TX_PRUNE))
		return macho_io_surface_transaction_method(ipc, rpc, &request, size);
	if (request.selector != 13)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	if (request.scalar_count || size != sizeof(request) + sizeof(tail))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(request), &tail, sizeof(tail)))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size || tail.ool_input || tail.ool_input_size || tail.output_count ||
	    tail.ool_output || tail.ool_output_size || tail.output_size < sizeof(reply.limits) ||
	    tail.output_size > MACHO_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_surface_port(rpc->destination);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (!port->surface_client)
			result = MACHO_IO_NOT_OPEN;
		else if (!macho_io_graphics_available())
			result = MACHO_IO_NO_DEVICE;
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static struct macho_ipc_port *macho_io_hid_connection(struct macho_ipc *ipc, const struct macho_rpc *rpc,
						    enum macho_port_kind kind)
{
	struct macho_ipc_port *port = rpc->destination;

	lockdep_assert_held(&ipc->lock);
	if (!port || port->kind != kind)
		return NULL;
	return port;
}

static u32 macho_pointer_client_method(struct macho_pointer_client *client, u32 selector)
{
	struct macho_hid_pointer_subscription *sub;

	if (!client)
		return MACHO_IO_OFFLINE;
	if (selector == 1) {
		macho_pointer_client_close(client);
		return KERN_SUCCESS;
	}
	if (!macho_pointer_present(client->cookie))
		return MACHO_IO_OFFLINE;
	if (client->subscription)
		return MACHO_IO_STILL_OPEN;

	/* The ordinary relative-pointer provider has no open options. */
	sub = macho_hid_pointer_subscribe(client->cookie, macho_pointer_report, client);
	if (IS_ERR(sub))
		return PTR_ERR(sub) == -ENODEV ? MACHO_IO_OFFLINE : MACHO_IO_EXCLUSIVE_ACCESS;
	client->subscription = sub;
	return KERN_SUCCESS;
}

static int macho_io_hid_method(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size,
			       enum macho_port_kind kind)
{
	struct macho_io_method request;
	struct {
		u64 version;
		struct macho_io_method_tail tail;
	} __packed input;
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	u32 result = KERN_SUCCESS;

	if (size < sizeof(request) + sizeof(input.tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.selector > 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	if (request.scalar_count != 1 || size != sizeof(request) + sizeof(input))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(request), &input, sizeof(input)))
		return MACH_SEND_INVALID_DATA;
	if (input.tail.input_size || input.tail.ool_input || input.tail.ool_input_size ||
	    input.tail.output_size || input.tail.output_count ||
	    input.tail.ool_output || input.tail.ool_output_size)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_hid_connection(ipc, rpc, kind);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (kind == MACHO_PORT_IO_POINTER_CONNECTION)
			result = macho_pointer_client_method(port->pointer_client, request.selector);
		else if (!port->hid_session)
			result = MACHO_IO_NOT_OPEN;
		/* On an authorized live system connection, setEventsEnable is a no-op. */
		else if (!request.selector &&
			 macho_hid_session_initialize(port->hid_session, input.version))
			result = MACHO_IO_BAD_ARGUMENT;
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_network_stack_method(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 u32 size)
{
	struct macho_io_method request;
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	bool open;

	if (size < sizeof(request) + sizeof(struct macho_io_method_tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		open = port && port->user_client_open;
	}
	if (!open)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_NOT_OPEN);
	(void)macho_io_net_registry_refresh();
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_lifs_method(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_method request;
	struct {
		u32 input_size;
		char domain[40];
		u64 ool_input, ool_input_size;
		u32 output_size, output_count;
		u64 ool_output, ool_output_size;
	} __packed input;
	struct {
		struct macho_mig_result result;
		u32 output_size, output_count;
		u64 ool_output_size;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_CONNECT_METHOD, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	u32 result = KERN_SUCCESS;

	if (size < sizeof(request) + sizeof(struct macho_io_method_tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.selector != 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	if (request.scalar_count || size != sizeof(request) + sizeof(input))
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);
	if (macho_rpc_read(rpc, sizeof(request), &input, sizeof(input)))
		return MACH_SEND_INVALID_DATA;
	if (input.input_size != sizeof(input.domain) || input.ool_input ||
	    input.ool_input_size || input.output_size || input.output_count ||
	    input.ool_output || input.ool_output_size)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_BAD_ARGUMENT);

	/* Recovery registers the empty string for the default domain. */
	if (input.domain[0])
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, MACHO_IO_UNSUPPORTED);
	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_hid_connection(ipc, rpc, MACHO_PORT_IO_LIFS_CLIENT);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (!port->user_client_open)
			result = MACHO_IO_NOT_OPEN;
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_METHOD, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_hid_set_notification_port(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					       u32 size, enum macho_port_kind kind)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed request;
	struct macho_ipc_port *connection, *port;
	struct macho_endpoint *wake = NULL;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.port.count != 1 || request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.port.descriptor.disposition != MACH_MSG_TYPE_MAKE_SEND)
		return MACH_SEND_INVALID_HEADER;

	scoped_guard(mutex, &ipc->lock) {
		connection = macho_io_hid_connection(ipc, rpc, kind);
		if (!connection)
			return MACH_SEND_INVALID_DEST;
		if (request.port.descriptor.name) {
			port = macho_port_find(ipc, request.port.descriptor.name);
			if (!port || !port->receive || !port->endpoint || port->special_reply ||
			    port->timer || port->endpoint->reply_port)
				return MACH_SEND_INVALID_RIGHT;
			wake = macho_make_send_hold(port->endpoint);
		}
		if (kind == MACHO_PORT_IO_LIFS_CLIENT) {
			if (!connection->user_client_open)
				result = MACHO_IO_NOT_OPEN;
			else {
				guard(mutex)(&macho_lifs_lock);
				macho_lifs_owner = wake ? connection : NULL;
				swap(macho_lifs_wake, wake);
				result = KERN_SUCCESS;
			}
		} else if (kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
			struct macho_bluetooth_client *client = connection->bluetooth_client;

			if (!client || client->owner != current->mm)
				result = MACHO_IO_NOT_OPEN;
			else if (request.type != MACHO_BLUETOOTH_NOTIFICATION)
				result = MACHO_IO_UNSUPPORTED;
			else {
				swap(client->wake, wake);
				result = KERN_SUCCESS;
			}
		} else if (kind == MACHO_PORT_IO_POINTER_CONNECTION) {
			struct macho_pointer_client *client = connection->pointer_client;

			if (!client || !macho_pointer_present(client->cookie)) {
				result = MACHO_IO_OFFLINE;
			} else {
				guard(mutex)(&client->wake_lock);
				/* The event-service client accepts any notification type. */
				swap(client->wake, wake);
				if (client->wake && macho_hid_event_queue_pending(client->queue))
					schedule_work(&client->delivery);
				result = KERN_SUCCESS;
			}
		} else if (kind == MACHO_PORT_IO_CONNECTION) {
			struct macho_fb_snapshot fb_snap;

			if (!connection->fb_cookie) {
				result = MACHO_IO_NO_DEVICE;
			} else if ((!request.type && connection->fb_shared) ||
			   !macho_io_fb_valid_notify_type(request.type)) {
				result = MACHO_IO_UNSUPPORTED;
			} else {
				struct macho_io_fb_notify *entry = NULL, *iter;
				struct macho_io_fb_notify *alloc_entry = NULL;

				if (wake)
					alloc_entry = kzalloc_obj(*alloc_entry, GFP_KERNEL_ACCOUNT);
				scoped_guard(mutex, &macho_io_fb_notify_lock) {
					list_for_each_entry(iter, &macho_io_fb_notifications, node) {
						if (iter->owner == connection &&
						    iter->type == request.type) {
							entry = iter;
							break;
						}
					}
					/* Serialize the liveness check with topology pruning.
					 * Unregister must still work after disconnect. */
					if (wake && !macho_fb_snapshot(connection->fb_cookie, &fb_snap)) {
						result = MACHO_IO_NO_DEVICE;
					} else if (entry) {
						if (!entry->type) {
							entry->initialized = false;
							entry->pending = false;
							if (!wake)
								wake_up_all(&macho_io_fb_wait);
						}
						entry->refcon = (s32)request.reference;
						swap(entry->wake, wake);
						if (!entry->wake) {
							list_del(&entry->node);
							kfree(entry);
						}
						result = KERN_SUCCESS;
					} else if (!wake) {
						result = KERN_SUCCESS;
					} else if (!alloc_entry) {
						result = MACHO_IO_NO_MEMORY;
					} else {
						alloc_entry->owner = connection;
						alloc_entry->cookie = connection->fb_cookie;
						alloc_entry->type = request.type;
						alloc_entry->refcon = (s32)request.reference;
						swap(alloc_entry->wake, wake);
						list_add_tail(&alloc_entry->node,
							      &macho_io_fb_notifications);
						alloc_entry = NULL;
						result = KERN_SUCCESS;
					}
				}
				kfree(alloc_entry);
				if (result == KERN_SUCCESS &&
				    macho_io_fb_is_vbl_type(request.type) &&
				    request.port.descriptor.name)
					macho_fb_request_vblank(connection->fb_cookie);
			}
		} else if (request.type != 0) /* kIOHIDEventNotification */
			result = MACHO_IO_UNSUPPORTED;
		else if (!connection->hid_session)
			result = MACHO_IO_OFFLINE;
		else
			result = KERN_SUCCESS;
	}
	if (kind == MACHO_PORT_IO_CONNECTION && !request.type &&
	    result == KERN_SUCCESS && request.port.descriptor.name)
		macho_io_fb_sync_servers();
	/* Release the previous registration or an unused supplied send right. */
	macho_send_drop(wake);
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, result);
}

struct macho_io_map_request {
	struct macho_port_reply task;
	u8 ndr[8];
	u32 type;
	u64 address, length;
	u32 flags;
} __packed;

struct macho_io_unmap_request {
	struct macho_port_reply task;
	u8 ndr[8];
	u32 type;
	u64 address;
} __packed;

struct macho_io_map_reply {
	struct macho_mig_result result;
	u64 address, length;
} __packed;

static_assert(sizeof(struct macho_io_map_request) == 72);
static_assert(sizeof(struct macho_io_unmap_request) == 60);
static_assert(sizeof(struct macho_io_map_reply) == 52);

#define MACHO_IO_CURSOR_MEMORY 100
#define MACHO_IO_VRAM_MEMORY 110
#define MACHO_IO_MAP_ANYWHERE 1

static bool macho_io_owns_map_task(struct macho_ipc *ipc,
				  const struct macho_port_reply *task)
{
	return task->count == 1 && task->descriptor.name == MACH_TASK_SELF_NAME &&
	       task->descriptor.disposition == MACH_MSG_TYPE_COPY_SEND &&
	       task->descriptor.type == MACH_MSG_PORT_DESCRIPTOR &&
	       READ_ONCE(ipc->task_refs);
}

static int macho_io_aux_uc_map(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       u32 size, struct macho_io_aux_user_client *uc)
{
	struct macho_io_map_request request;
	struct macho_io_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_MAP_MEMORY, sizeof(reply)),
	};
	u64 address = 0, length = 0, map_id = 0;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task))
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	if (!uc || READ_ONCE(uc->closed))
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_NOT_OPEN);

	if (uc->uc_kind == MACHO_IO_AUX_UC_ALS && uc->als_client) {
		err = macho_als_client_map(uc->als_client, request.type, request.flags,
					   request.address, &address, &length, &map_id);
	} else if (uc->uc_kind == MACHO_IO_AUX_UC_KBD_BL && uc->kbd_bl_client) {
		err = macho_kbd_bl_client_map(uc->kbd_bl_client, request.type, request.flags,
					      request.address, &address, &length, &map_id);
	} else if (uc->uc_kind == MACHO_IO_AUX_UC_CAMERA && uc->camera_client) {
		unsigned long cam_addr = 0, cam_len = 0;

		err = macho_camera_client_map_shmem(uc->camera_client, request.type,
						    &cam_addr, &cam_len);
		address = cam_addr;
		length = cam_len;
	} else {
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_UNSUPPORTED);
	}

	if (err) {
		u32 result = err == -ENOMEM ? MACHO_IO_NO_MEMORY :
			     err == -ENODEV ? MACHO_IO_NO_DEVICE : MACHO_IO_BAD_ARGUMENT;
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, result);
	}

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.address = address;
	reply.length = length;
	err = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (err) {
		if (uc->uc_kind == MACHO_IO_AUX_UC_ALS && uc->als_client)
			(void)macho_als_client_unmap(uc->als_client, request.type,
						     address, map_id);
		else if (uc->uc_kind == MACHO_IO_AUX_UC_KBD_BL && uc->kbd_bl_client)
			(void)macho_kbd_bl_client_unmap(uc->kbd_bl_client, request.type,
							address, map_id);
		else if (uc->uc_kind == MACHO_IO_AUX_UC_CAMERA && uc->camera_client)
			(void)macho_camera_client_unmap_shmem(uc->camera_client,
							      request.type,
							      (unsigned long)address,
							      current->mm);
	}
	return err;
}

static int macho_io_aux_uc_unmap(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 u32 size, struct macho_io_aux_user_client *uc)
{
	struct macho_io_unmap_request request;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task))
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	if (!uc || READ_ONCE(uc->closed))
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, MACHO_IO_NOT_OPEN);

	if (uc->uc_kind == MACHO_IO_AUX_UC_ALS && uc->als_client)
		err = macho_als_client_unmap(uc->als_client, request.type, request.address, 0);
	else if (uc->uc_kind == MACHO_IO_AUX_UC_KBD_BL && uc->kbd_bl_client)
		err = macho_kbd_bl_client_unmap(uc->kbd_bl_client, request.type,
						request.address, 0);
	else if (uc->uc_kind == MACHO_IO_AUX_UC_CAMERA && uc->camera_client)
		err = macho_camera_client_unmap_shmem(uc->camera_client, request.type,
						      (unsigned long)request.address,
						      current->mm);
	else
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, MACHO_IO_UNSUPPORTED);

	return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY,
			       err ? MACHO_IO_BAD_ARGUMENT : KERN_SUCCESS);
}

static int macho_io_bluetooth_map(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_map_request request;
	struct macho_io_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_MAP_MEMORY, sizeof(reply)),
		.length = MACHO_BLUETOOTH_RING_SIZE,
	};
	struct file *ring = NULL;
	unsigned long address = 0;
	u32 result = MACHO_IO_NOT_OPEN;
	unsigned int index;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task) ||
	    request.type < 0xfe || request.type > 0xff || request.flags != MACHO_IO_MAP_ANYWHERE)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	index = request.type - 0xfe;

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *port = macho_io_hid_connection(ipc, rpc,
								    MACHO_PORT_IO_BLUETOOTH_CLIENT);
		struct macho_bluetooth_client *client;

		if (!port)
			return MACH_SEND_INVALID_DEST;
		client = port->bluetooth_client;
		if (client && client->owner == current->mm && !client->mapping_pending[index]) {
			if (!client->rings[index]) {
				struct file *file = shmem_file_setup("darwin-bluetooth-ring",
								    MACHO_BLUETOOTH_RING_SIZE,
								    EMPTY_VMA_FLAGS);

				if (!IS_ERR(file)) {
					file_inode(file)->i_fop = &macho_io_fb_cursor_backing_ops;
					file_inode(file)->i_flags |= S_IMMUTABLE;
					client->rings[index] = file;
				}
			}
			ring = client->rings[index];
			result = MACHO_IO_NO_MEMORY;
			if (ring && !client->mappings[index]) {
				address = vm_mmap(ring, 0, PAGE_ALIGN(MACHO_BLUETOOTH_RING_SIZE),
						  PROT_READ | PROT_WRITE, MAP_SHARED, 0);
				if (!IS_ERR_VALUE(address)) {
					client->mappings[index] = address;
					client->mapping_pending[index] = true;
				}
			}
			if (client->mappings[index]) {
				reply.address = client->mappings[index];
				get_file(ring);
				result = KERN_SUCCESS;
			}
		}
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	err = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (reply.address == address) {
		guard(mutex)(&ipc->lock);
		struct macho_ipc_port *port = macho_io_hid_connection(ipc, rpc,
								    MACHO_PORT_IO_BLUETOOTH_CLIENT);

		if (port && port->bluetooth_client && port->bluetooth_client->rings[index] == ring &&
		    port->bluetooth_client->mappings[index] == address) {
			port->bluetooth_client->mapping_pending[index] = false;
			if (err && !macho_io_fb_cursor_unmap(ring, address))
				port->bluetooth_client->mappings[index] = 0;
		}
	}
	fput(ring);
	return err;
}

static int macho_io_bluetooth_unmap(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_unmap_request request;
	u32 result = MACHO_IO_BAD_ARGUMENT;
	unsigned int index;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task) || request.type < 0xfe || request.type > 0xff)
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, result);
	index = request.type - 0xfe;

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *port = macho_io_hid_connection(ipc, rpc,
								    MACHO_PORT_IO_BLUETOOTH_CLIENT);
		struct macho_bluetooth_client *client;

		if (!port)
			return MACH_SEND_INVALID_DEST;
		client = port->bluetooth_client;
		if (!client || client->owner != current->mm) {
			result = MACHO_IO_NOT_OPEN;
		} else if (!client->mapping_pending[index] && client->mappings[index] &&
			   client->mappings[index] == request.address) {
			result = macho_io_fb_cursor_unmap(client->rings[index], request.address);
			if (!result)
				client->mappings[index] = 0;
		}
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, result);
}

static int macho_io_hid_map(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size,
			    enum macho_port_kind kind)
{
	struct macho_io_map_request request;
	struct macho_io_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_MAP_MEMORY, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	u64 address, length, map_id;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task))
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_hid_connection(ipc, rpc, kind);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (kind == MACHO_PORT_IO_POINTER_CONNECTION) {
			struct macho_pointer_client *client = port->pointer_client;

			if (!client || !macho_pointer_present(client->cookie))
				err = -ENODEV;
			else
				err = macho_hid_event_queue_map(client->queue, 0, request.flags,
							       request.address, &address, &length,
							       &map_id);
		} else if (!port->hid_session)
			err = -ENOTCONN;
		else
			err = macho_hid_session_map(port->hid_session, request.type, request.flags,
						   request.address, &address, &length, &map_id);
	}
	if (err) {
		u32 result = MACHO_IO_BAD_ARGUMENT;

		if (err == -ENOTCONN)
			result = MACHO_IO_NOT_OPEN;
		else if (kind == MACHO_PORT_IO_POINTER_CONNECTION && err == -ENODEV)
			result = MACHO_IO_OFFLINE;
		else if (kind == MACHO_PORT_IO_POINTER_CONNECTION && err == -ENOMEM)
			result = MACHO_IO_NO_MEMORY;
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, result);
	}

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.address = address;
	reply.length = length;
	err = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (err) {
		guard(mutex)(&ipc->lock);
		port = macho_io_hid_connection(ipc, rpc, kind);
		if (!port)
			return err;
		if (kind == MACHO_PORT_IO_POINTER_CONNECTION) {
			if (port->pointer_client)
				macho_hid_event_queue_unmap(port->pointer_client->queue, 0,
							   address, map_id);
		} else if (port->hid_session) {
			macho_hid_session_unmap(port->hid_session, request.type, address, map_id);
		}
	}
	return err;
}

static int macho_io_hid_unmap(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size,
			      enum macho_port_kind kind)
{
	struct macho_io_unmap_request request;
	struct macho_ipc_port *port;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task))
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		port = macho_io_hid_connection(ipc, rpc, kind);
		if (!port)
			return MACH_SEND_INVALID_DEST;
		if (kind == MACHO_PORT_IO_POINTER_CONNECTION) {
			if (!port->pointer_client)
				err = MACHO_IO_OFFLINE;
			else if (macho_hid_event_queue_unmap(port->pointer_client->queue, 0,
							    request.address, 0))
				err = MACHO_IO_BAD_ARGUMENT;
			else
				err = KERN_SUCCESS;
		} else if (!port->hid_session)
			err = MACHO_IO_NOT_OPEN;
		else if (macho_hid_session_unmap(port->hid_session, request.type, request.address, 0))
			err = MACHO_IO_BAD_ARGUMENT;
		else
			err = KERN_SUCCESS;
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, err);
}

static int macho_io_fb_cursor_map(struct file *cursor, bool read_only, struct file **mapping,
				 u64 *address, u64 *length)
{
	const unsigned long prot = PROT_READ | (read_only ? 0 : PROT_WRITE);
	const unsigned long flags = MAP_SHARED;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long addr, populate;
	struct file *file;
	LIST_HEAD(uf);
	int err;

	if (current->personality & READ_IMPLIES_EXEC)
		return -EACCES;

	/* A distinct file identifies this mapping if delivery of its reply fails. */
	file = alloc_file_clone(cursor, read_only ? O_RDONLY : O_RDWR, cursor->f_op);
	if (IS_ERR(file))
		return PTR_ERR(file);
	err = security_mmap_file(file, prot, flags);
	if (err)
		goto put_file;
	if (mmap_write_lock_killable(mm)) {
		err = -EINTR;
		goto put_file;
	}
	*length = i_size_read(file_inode(cursor));
	addr = do_mmap(file, 0, PAGE_ALIGN(*length), prot, flags,
		       mk_vma_flags(VMA_DONTCOPY_BIT, VMA_DONTDUMP_BIT,
				    VMA_DONTEXPAND_BIT), 0, &populate, &uf);
	if (!IS_ERR_VALUE(addr)) {
		vma = vma_lookup(mm, addr);
		vma_start_write(vma);
		if (read_only)
			vma_clear_flags(vma, VMA_MAYEXEC_BIT, VMA_MAYWRITE_BIT);
		else
			vma_clear_flags(vma, VMA_MAYEXEC_BIT);
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (IS_ERR_VALUE(addr)) {
		err = addr;
		goto put_file;
	}
	*address = addr;
	*mapping = file;
	return 0;

put_file:
	fput(file);
	return err;
}

static int macho_io_map(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_map_request request;
	struct macho_io_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_MAP_MEMORY, sizeof(reply)),
	};
	struct macho_ipc_port *port;
	u64 address, length;
	struct file *mapping;
	bool cursor, read_only;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	cursor = request.type == MACHO_IO_CURSOR_MEMORY;
	read_only = !!(request.flags & 0x1000U); /* kIOMapReadOnly */
	/* ANYWHERE ignores the input address hint; the mapping supplies the size. */
	if (!macho_io_owns_map_task(ipc, &request.task) ||
	    (!cursor && request.type != MACHO_IO_VRAM_MEMORY) ||
	    !(request.flags & MACHO_IO_MAP_ANYWHERE) ||
	    (request.flags & ~(MACHO_IO_MAP_ANYWHERE | (cursor ? 0x1000U : 0U))))
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);

	mutex_lock(&ipc->lock);
	port = rpc->destination;
	if (!port || port->kind != MACHO_PORT_IO_CONNECTION || !port->fb_cookie) {
		mutex_unlock(&ipc->lock);
		return MACH_SEND_INVALID_DEST;
	}
	if (cursor) {
		if (port->fb_shared) {
			struct file *shared = macho_fb_get_cursor(port->fb_cookie, NULL);

			err = shared ?
				macho_io_fb_cursor_map(shared, true, &mapping, &address, &length) :
				-EINVAL;
			if (shared)
				fput(shared);
		} else {
			err = port->fb_cursor ?
				macho_io_fb_cursor_map(port->fb_cursor, read_only, &mapping,
						       &address, &length) :
				-EINVAL;
		}
	} else if (port->fb_shared || port->fb_mapping) {
		mutex_unlock(&ipc->lock);
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	} else {
		err = macho_fb_map_aperture(port->fb_cookie, &mapping, &address, &length);
		if (!err)
			port->fb_mapping = mapping;
	}
	mutex_unlock(&ipc->lock);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY,
				       cursor && err == -ENOMEM ? MACHO_IO_NO_MEMORY :
				       err == -EACCES || err == -EPERM ?
				       MACHO_IO_NOT_PERMITTED : MACHO_IO_BAD_ARGUMENT);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.address = address;
	reply.length = length;
	err = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (cursor) {
		if (err)
			macho_fb_unmap_aperture(current->mm, mapping);
		fput(mapping);
		return err;
	}
	if (err) {
		mutex_lock(&ipc->lock);
		port = rpc->destination;
		if (port && port->kind == MACHO_PORT_IO_CONNECTION && port->fb_mapping == mapping) {
			macho_fb_unmap_aperture(current->mm, mapping);
			fput(mapping);
			port->fb_mapping = NULL;
		}
		mutex_unlock(&ipc->lock);
	}
	return err;
}

static u32 macho_io_fb_cursor_unmap(struct file *cursor, unsigned long addr)
{
	struct mm_struct *mm = current->mm;
	unsigned long length = PAGE_ALIGN(i_size_read(file_inode(cursor)));
	unsigned long next = addr;
	struct file *mapping;
	struct vm_area_struct *vma;
	LIST_HEAD(uf);
	u32 result = MACHO_IO_BAD_ARGUMENT;

	if (!PAGE_ALIGNED(addr) || addr > TASK_SIZE - length)
		return result;
	if (mmap_write_lock_killable(mm))
		return result;
	vma = vma_lookup(mm, addr);
	if (!vma || !vma->vm_file || file_inode(vma->vm_file) != file_inode(cursor))
		goto unlock;
	mapping = vma->vm_file;
	do {
		if (!vma || vma->vm_file != mapping ||
		    vma->vm_pgoff + ((next - vma->vm_start) >> PAGE_SHIFT) !=
		    ((next - addr) >> PAGE_SHIFT))
			goto unlock;
		next = vma->vm_end;
		vma = vma_lookup(mm, next);
	} while (next < addr + length);

	if (!do_munmap(mm, addr, length, &uf))
		result = KERN_SUCCESS;
unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	return result;
}

static int macho_io_unmap(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_unmap_request request;
	struct macho_ipc_port *port;
	u32 result = MACHO_IO_BAD_ARGUMENT;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.type == MACHO_IO_CURSOR_MEMORY && macho_io_owns_map_task(ipc, &request.task)) {
		guard(mutex)(&ipc->lock);
		port = rpc->destination;
		if (port && port->kind == MACHO_PORT_IO_CONNECTION && port->fb_cookie) {
			if (port->fb_shared) {
				struct file *shared = macho_fb_get_cursor(port->fb_cookie, NULL);

				if (shared) {
					result = macho_io_fb_cursor_unmap(shared, request.address);
					fput(shared);
				}
			} else if (port->fb_cursor) {
				result = macho_io_fb_cursor_unmap(port->fb_cursor, request.address);
			}
		}
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, result);
}

struct macho_io_audio_notification {
	struct macho_msg_header header;
	u32 type;
	u32 ref;
	u64 sender;
} __packed;

static_assert(sizeof(struct macho_io_audio_notification) == 40);

static void macho_io_audio_send_notification(struct macho_endpoint *wake,
					     u32 type, u32 ref)
{
	struct macho_io_audio_notification *notif;
	struct macho_msg *msg = macho_msg_alloc_kernel(sizeof(*notif));

	if (!msg)
		return;
	notif = (void *)msg->data;
	notif->header.bits = MACH_MSG_TYPE_PORT_SEND << 8;
	notif->header.size = sizeof(*notif);
	notif->header.id = 0;
	notif->type = type;
	notif->ref = ref;
	notif->sender = 0;
	if (macho_endpoint_enqueue(wake, msg, true, NULL))
		macho_msg_free(msg);
}

void macho_io_notify_audio_engine_event(u64 engine_cookie, u32 event_type, u64 stream_cookie)
{
	struct {
		struct macho_endpoint *wake;
		u32 ref;
	} targets[16];
	struct macho_io_audio_engine_uc *uc;
	u32 count = 0;

	(void)stream_cookie;
	if (READ_ONCE(macho_io_root_record)) {
		struct macho_audio_engine_snap *snap __free(kfree) =
			kzalloc_obj(*snap, GFP_KERNEL);
		u32 *blob __free(kfree) = kzalloc(2048 * sizeof(u32), GFP_KERNEL);

		if (snap && blob && !macho_audio_engine_single_snapshot(engine_cookie, snap)) {
			struct macho_io_service *eng_svc __free(macho_io_service_put) =
				macho_io_service_find(MACHO_IO_AUDIO_ID_BASE + engine_cookie, false);

			if (eng_svc) {
				u32 sz = macho_io_audio_engine_blob(blob, snap);

				(void)macho_io_service_set_properties(eng_svc, blob, sz);
			}
			if (event_type == MACHO_AUDIO_NOTIFY_RATE_CHANGE ||
			    event_type == MACHO_AUDIO_NOTIFY_FORMAT_CHANGE) {
				for (u32 i = 0; i < snap->stream_count; i++) {
					struct macho_io_service *st_svc __free(macho_io_service_put) =
						macho_io_service_find(MACHO_IO_AUDIO_ID_BASE +
								      snap->streams[i].cookie, false);

					if (st_svc) {
						u32 sz = macho_io_audio_stream_blob(blob,
										    &snap->streams[i]);

						(void)macho_io_service_set_properties(st_svc,
										      blob, sz);
					}
				}
			}
		}
	}

	scoped_guard(mutex, &macho_io_audio_uc_lock) {
		list_for_each_entry(uc, &macho_io_audio_engine_ucs, node) {
			if (uc->closed || uc->engine_cookie != engine_cookie || !uc->wake)
				continue;
			if (count < ARRAY_SIZE(targets)) {
				targets[count].wake = macho_send_hold(uc->wake);
				targets[count].ref = uc->notify_ref;
				count++;
			}
		}
	}
	for (u32 i = 0; i < count; i++) {
		macho_io_audio_send_notification(targets[i].wake, event_type, targets[i].ref);
		macho_send_drop(targets[i].wake);
	}
}

void macho_io_notify_audio_control_event(u64 control_cookie, u32 event_type)
{
	struct {
		struct macho_endpoint *wake;
		u32 ref;
	} targets[16];
	struct macho_io_audio_control_uc *uc;
	u32 count = 0;

	if (READ_ONCE(macho_io_root_record)) {
		struct macho_audio_control_snap ctl;
		u32 *blob __free(kfree) = kzalloc(512 * sizeof(u32), GFP_KERNEL);

		if (blob && !macho_audio_control_single_snapshot(control_cookie, &ctl)) {
			struct macho_io_service *ctl_svc __free(macho_io_service_put) =
				macho_io_service_find(MACHO_IO_AUDIO_ID_BASE + control_cookie, false);

			if (ctl_svc) {
				u32 sz = macho_io_audio_control_blob(blob, &ctl);

				(void)macho_io_service_set_properties(ctl_svc, blob, sz);
			}
		}
	}

	scoped_guard(mutex, &macho_io_audio_uc_lock) {
		list_for_each_entry(uc, &macho_io_audio_ctl_ucs, node) {
			if (uc->closed || uc->control_cookie != control_cookie || !uc->wake)
				continue;
			if (count < ARRAY_SIZE(targets)) {
				targets[count].wake = macho_send_hold(uc->wake);
				targets[count].ref = uc->notify_ref;
				count++;
			}
		}
	}
	for (u32 i = 0; i < count; i++) {
		macho_io_audio_send_notification(targets[i].wake, event_type, targets[i].ref);
		macho_send_drop(targets[i].wake);
	}
}

static int macho_io_audio_set_notification_port(struct macho_ipc *ipc,
						const struct macho_rpc *rpc,
						u32 size, enum macho_port_kind kind)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed request;
	struct macho_endpoint *wake = NULL;
	void *kobj = NULL;
	u32 result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.port.count != 1 ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    request.port.descriptor.disposition != MACH_MSG_TYPE_MAKE_SEND)
		return MACH_SEND_INVALID_HEADER;
	if (request.type != 0)
		return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT,
				       MACHO_IO_BAD_ARGUMENT);

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *dest = rpc->destination;

		if (!dest || !dest->endpoint || dest->endpoint->kobject_kind != kind)
			return MACH_SEND_INVALID_DEST;
		kobj = dest->endpoint->kobject;
		if (request.port.descriptor.name) {
			struct macho_ipc_port *port =
				macho_port_find(ipc, request.port.descriptor.name);

			if (!port || !port->receive || !port->endpoint ||
			    port->special_reply || port->timer || port->endpoint->reply_port)
				return MACH_SEND_INVALID_RIGHT;
			wake = macho_make_send_hold(port->endpoint);
		}
	}

	scoped_guard(mutex, &macho_io_audio_uc_lock) {
		if (kind == MACHO_PORT_IO_AUDIO_ENGINE_CLIENT) {
			struct macho_io_audio_engine_uc *uc = kobj;

			if (!uc || uc->closed) {
				result = MACHO_IO_NOT_OPEN;
			} else {
				uc->notify_ref = (u32)request.reference;
				swap(uc->wake, wake);
			}
		} else {
			struct macho_io_audio_control_uc *uc = kobj;

			if (!uc || uc->closed) {
				result = MACHO_IO_NOT_OPEN;
			} else {
				uc->notify_ref = (u32)request.reference;
				swap(uc->wake, wake);
			}
		}
	}
	macho_send_drop(wake);
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, result);
}

static int macho_io_audio_map(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_map_request request;
	struct macho_io_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_IO_MAP_MEMORY, sizeof(reply)),
	};
	struct macho_io_audio_engine_uc *uc = NULL;
	struct macho_audio_client *client = NULL;
	struct file *status_file = NULL, *mapping = NULL;
	u64 address = 0, length = 0;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!macho_io_owns_map_task(ipc, &request.task) ||
	    !(request.flags & MACHO_IO_MAP_ANYWHERE))
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_BAD_ARGUMENT);
	if (request.type != 0)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_ERROR);

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *dest = rpc->destination;

		if (!dest || !dest->endpoint ||
		    dest->endpoint->kobject_kind != MACHO_PORT_IO_AUDIO_ENGINE_CLIENT)
			return MACH_SEND_INVALID_DEST;
		uc = dest->endpoint->kobject;
		client = macho_io_audio_uc_enter(uc);
	}
	if (!client)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_NOT_OPEN);

	status_file = macho_audio_client_status_file(client, NULL);
	macho_io_audio_uc_exit(uc);
	if (!status_file)
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY, MACHO_IO_NO_DEVICE);

	err = macho_io_fb_cursor_map(status_file, true, &mapping, &address, &length);
	if (err) {
		fput(status_file);
		return macho_rpc_error(ipc, rpc, MIG_IO_MAP_MEMORY,
				       err == -ENOMEM ? MACHO_IO_NO_MEMORY :
				       err == -EACCES || err == -EPERM ?
				       MACHO_IO_NOT_PERMITTED : MACHO_IO_BAD_ARGUMENT);
	}

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.address = address;
	reply.length = length;
	err = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	if (err)
		(void)macho_io_fb_cursor_unmap(status_file, address);
	fput(mapping);
	fput(status_file);
	return err;
}

static int macho_io_audio_unmap(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_io_unmap_request request;
	struct macho_io_audio_engine_uc *uc = NULL;
	struct macho_audio_client *client = NULL;
	struct file *status_file = NULL;
	u32 result = MACHO_IO_BAD_ARGUMENT;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.type != 0 || !macho_io_owns_map_task(ipc, &request.task))
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, result);

	scoped_guard(mutex, &ipc->lock) {
		struct macho_ipc_port *dest = rpc->destination;

		if (!dest || !dest->endpoint ||
		    dest->endpoint->kobject_kind != MACHO_PORT_IO_AUDIO_ENGINE_CLIENT)
			return MACH_SEND_INVALID_DEST;
		uc = dest->endpoint->kobject;
		client = macho_io_audio_uc_enter(uc);
	}
	if (!client)
		return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, MACHO_IO_NOT_OPEN);

	status_file = macho_audio_client_status_file(client, NULL);
	macho_io_audio_uc_exit(uc);
	if (status_file) {
		result = macho_io_fb_cursor_unmap(status_file, request.address);
		fput(status_file);
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_UNMAP_MEMORY, result);
}

static u32 macho_io_ser_dict_find(const struct macho_io_ser_index *idx,
				  u32 dict_pos, const char *want)
{
	u32 head, count, cur;
	size_t want_len = strlen(want);

	if (!dict_pos)
		return 0;
	dict_pos = macho_io_ser_resolve(idx, dict_pos);
	head = idx->words[dict_pos];
	if ((head & IO_SERIALIZE_TYPE_MASK) != IO_SERIALIZE_DICTIONARY)
		return 0;
	count = head & IO_SERIALIZE_LENGTH_MASK;
	cur = dict_pos + 1;
	for (u32 i = 0; i < count; i++) {
		const char *k;
		size_t klen;
		u32 key_raw = cur;
		u32 val_raw = idx->end_word[key_raw];

		cur = idx->end_word[val_raw];
		if (macho_io_ser_extract_text(idx, key_raw, &k, &klen) &&
		    klen == want_len && !memcmp(k, want, want_len))
			return macho_io_ser_resolve(idx, val_raw);
	}
	return 0;
}

static bool macho_io_ser_extract_s32(const struct macho_io_ser_index *idx,
				     u32 pos, s32 *out)
{
	u32 head, type, len;

	if (!pos)
		return false;
	pos = macho_io_ser_resolve(idx, pos);
	head = idx->words[pos];
	type = head & IO_SERIALIZE_TYPE_MASK;
	len = head & IO_SERIALIZE_LENGTH_MASK;
	if (type == IO_SERIALIZE_BOOLEAN) {
		*out = len ? 1 : 0;
		return true;
	}
	if (type == IO_SERIALIZE_NUMBER) {
		if (len == 31 || len == 63) {
			/*
			 * OSSerializeBinary encodes float (len=31) and double (len=63)
			 * OSNumber payloads as a 64-bit IEEE-754 double in words[1..2].
			 */
			u64 raw = ((u64)idx->words[pos + 2] << 32) | idx->words[pos + 1];
			bool neg = (raw >> 63) != 0;
			u32 exp = (raw >> 52) & 0x7ffU;
			u64 mant = raw & ((1ULL << 52) - 1);
			u32 shift;
			u64 sig;
			s32 mag;

			if (!exp || exp < 1023U) {
				*out = 0;
				return true;
			}
			if (exp == 0x7ffU || exp - 1023U >= 31U)
				return false;
			shift = exp - 1023U;
			sig = (1ULL << 52) | mant;
			mag = shift >= 52U ? (s32)(sig << (shift - 52U)) :
					     (s32)(sig >> (52U - shift));
			*out = neg ? -mag : mag;
			return true;
		}
		*out = (s32)idx->words[pos + 1];
		return true;
	}
	return false;
}

static bool macho_plist_xml_extract_s32(const struct macho_plist_xml_node *node, s32 *out)
{
	node = macho_plist_xml_resolve(node);
	if (!node)
		return false;
	if (node->type == MACHO_PLIST_XML_BOOL) {
		*out = node->boolean ? 1 : 0;
		return true;
	}
	if (node->type == MACHO_PLIST_XML_INTEGER || node->type == MACHO_PLIST_XML_REAL) {
		*out = (s32)node->number;
		return true;
	}
	return false;
}

static u32 macho_io_audio_apply_control_val(u64 cookie, s32 new_val)
{
	u64 engine_cookie = 0;
	bool changed = false;
	int err = macho_audio_control_set_value(cookie, new_val, &engine_cookie, &changed);

	if (err)
		return err == -EINVAL ? MACHO_IO_BAD_ARGUMENT : MACHO_IO_NO_DEVICE;
	if (changed)
		macho_io_notify_audio_control_event(cookie, MACHO_AUDIO_NOTIFY_CTL_VALUE_CHANGE);
	return KERN_SUCCESS;
}

static u32 macho_io_audio_apply_rate(enum macho_port_kind kind, u64 cookie, s32 rate_s32)
{
	u64 stream_cookie = cookie;
	u64 engine_cookie = 0;
	bool changed = false;
	int err;

	if (rate_s32 <= 0)
		return MACHO_IO_BAD_ARGUMENT;
	if (kind == MACHO_PORT_IO_AUDIO_ENGINE) {
		struct macho_audio_engine_snap *snap __free(kfree) =
			kzalloc_obj(*snap, GFP_KERNEL_ACCOUNT);

		if (!snap)
			return MACHO_IO_NO_MEMORY;
		if (macho_audio_engine_single_snapshot(cookie, snap) < 0 || !snap->stream_count)
			return MACHO_IO_NO_DEVICE;
		stream_cookie = snap->streams[0].cookie;
	}
	err = macho_audio_stream_set_rate(stream_cookie, (u32)rate_s32, &engine_cookie, &changed);
	if (err)
		return err == -EINVAL ? MACHO_IO_BAD_ARGUMENT : MACHO_IO_NO_DEVICE;
	return KERN_SUCCESS;
}

static int macho_io_audio_set_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					 s32 req_id, u32 size, enum macho_port_kind kind,
					 enum macho_port_kind entry_kind,
					 u64 cookie, struct macho_io_audio_engine_uc *uc)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor properties;
		u8 ndr[8];
		u32 properties_count;
	} request;
	struct {
		struct macho_mig_result result;
		u32 status;
	} reply = {
		.result.header = macho_reply_header(rpc, req_id, sizeof(reply)),
		.status = KERN_SUCCESS,
	};
	struct macho_io_audio_engine_uc *borrowed = NULL;
	u32 *data __free(kvfree) = NULL;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!(request.header.bits & MACH_MSGH_BITS_COMPLEX) || request.count != 1 ||
	    request.properties.type != MACH_MSG_OOL_DESCRIPTOR || request.properties.pad ||
	    request.properties.deallocate > 1 ||
	    request.properties.copy > MACH_MSG_VIRTUAL_COPY ||
	    request.properties.size != request.properties_count ||
	    request.properties_count > SZ_64K ||
	    !access_ok(u64_to_user_ptr(request.properties.address), request.properties_count))
		return MACH_SEND_INVALID_DATA;

	if (request.properties_count) {
		data = kvzalloc(ALIGN(request.properties_count, sizeof(u32)), GFP_KERNEL_ACCOUNT);
		if (!data)
			return MACH_SEND_NO_BUFFER;
		if (request.properties.deallocate) {
			int r = macho_take_ool_bytes((u8 *)data, &request.properties);

			if (r)
				return r;
		} else if (copy_from_user(data, u64_to_user_ptr(request.properties.address),
					  request.properties_count)) {
			return MACH_SEND_INVALID_MEMORY;
		}
	}

	/* A fault while importing the OOL data must not hold up UC shutdown. */
	if (uc) {
		if (!macho_io_audio_uc_enter(uc)) {
			reply.status = MACHO_IO_NOT_OPEN;
			goto send_reply;
		}
		borrowed = uc;
		cookie = uc->engine_cookie;
	}
	if (!request.properties_count) {
		reply.status = MACHO_IO_BAD_ARGUMENT;
		goto send_reply;
	}

	if (request.properties_count >= 2 * sizeof(u32) &&
	    IS_ALIGNED(request.properties_count, sizeof(u32)) &&
	    data[0] == IO_SERIALIZE_MAGIC) {
		u32 total_words = request.properties_count / sizeof(*data);
		u32 *tags __free(kvfree) = kvcalloc(total_words, sizeof(*tags), GFP_KERNEL_ACCOUNT);
		u32 *end_word __free(kvfree) = kvcalloc(total_words, sizeof(*end_word),
							GFP_KERNEL_ACCOUNT);
		struct macho_io_ser_index idx = {};
		u32 cursor = 1, ret;

		if (!tags || !end_word) {
			reply.status = MACHO_IO_NO_MEMORY;
			goto send_reply;
		}
		idx.words = data;
		idx.total_words = total_words;
		idx.tags = tags;
		idx.end_word = end_word;
		ret = macho_io_index_node(&idx, &cursor, true, 0);
		if (ret || cursor != total_words) {
			reply.status = MACHO_IO_BAD_ARGUMENT;
			goto send_reply;
		}

		{
			u32 root_pos = macho_io_ser_resolve(&idx, 1);
			u32 head = idx.words[root_pos];
			bool non_empty_dict = (head & IO_SERIALIZE_TYPE_MASK) ==
					      IO_SERIALIZE_DICTIONARY &&
					      (head & 0x00ffffffU) != 0;

			if (non_empty_dict || kind == MACHO_PORT_IO_AUDIO_CONTROL) {
				const char *classes[MACHO_IO_MAX_CLASS_CHAIN];
				struct macho_io_lineage lin = {};
				size_t nclasses = macho_io_fill_set_prop_classes(
					entry_kind, 0, NULL, classes, &lin);

				if (non_empty_dict) {
					u32 dcount = head & IO_SERIALIZE_LENGTH_MASK;
					u32 cur = root_pos + 1;

					for (u32 i = 0; i < dcount; i++) {
						const char *k = NULL;
						size_t klen = 0;
						u32 key_raw = cur;
						u32 val_raw = idx.end_word[key_raw];
						char *kcopy;
						int sberr;

						cur = idx.end_word[val_raw];
						if (!macho_io_ser_extract_text(&idx, key_raw,
									       &k, &klen))
							continue;
						kcopy = kmemdup_nul(k, klen, GFP_KERNEL);
						if (!kcopy) {
							macho_io_lineage_release(&lin);
							reply.status = MACHO_IO_NO_MEMORY;
							goto send_reply;
						}
						sberr = macho_sandbox_check_iokit_set_prop(
							classes, nclasses,
							lin.classes, lin.count,
							kcopy, false);
						kfree(kcopy);
						if (sberr) {
							macho_io_lineage_release(&lin);
							reply.status = MACHO_IO_NOT_PERMITTED;
							goto send_reply;
						}
					}
				} else if (macho_sandbox_check_iokit_set_prop(
						classes, nclasses,
						lin.classes, lin.count,
						"IOAudioControlValue", false)) {
					macho_io_lineage_release(&lin);
					reply.status = MACHO_IO_NOT_PERMITTED;
					goto send_reply;
				}
				macho_io_lineage_release(&lin);
			}
		}

		if (kind == MACHO_PORT_IO_AUDIO_CONTROL) {
			u32 root_pos = macho_io_ser_resolve(&idx, 1);
			u32 val_pos = (idx.words[root_pos] & IO_SERIALIZE_TYPE_MASK) ==
				      IO_SERIALIZE_DICTIONARY ?
				      macho_io_ser_dict_find(&idx, root_pos, "IOAudioControlValue") :
				      root_pos;
			s32 new_val = 0;

			if (!macho_io_ser_extract_s32(&idx, val_pos, &new_val))
				reply.status = MACHO_IO_BAD_ARGUMENT;
			else
				reply.status = macho_io_audio_apply_control_val(cookie, new_val);
		} else if (kind == MACHO_PORT_IO_AUDIO_STREAM ||
			   kind == MACHO_PORT_IO_AUDIO_ENGINE) {
			u32 fmt_pos = macho_io_ser_dict_find(&idx, 1, "IOAudioStreamFormat");
			u32 rate_dict = fmt_pos ?
					macho_io_ser_dict_find(&idx, fmt_pos, "IOAudioSampleRate") : 0;

			if (!rate_dict)
				rate_dict = macho_io_ser_dict_find(&idx, 1, "IOAudioSampleRate");
			if (!rate_dict && fmt_pos)
				rate_dict = macho_io_ser_dict_find(&idx, fmt_pos,
								   "IOAudioStreamMinimumSampleRate");
			if (rate_dict) {
				u32 whole_pos = (idx.words[rate_dict] & IO_SERIALIZE_TYPE_MASK) ==
						IO_SERIALIZE_DICTIONARY ?
						macho_io_ser_dict_find(&idx, rate_dict,
								       "IOAudioSampleRateWholeNumber") :
						rate_dict;
				s32 rate_s32 = 0;

				if (!macho_io_ser_extract_s32(&idx, whole_pos, &rate_s32))
					reply.status = MACHO_IO_BAD_ARGUMENT;
				else
					reply.status = macho_io_audio_apply_rate(kind, cookie,
										 rate_s32);
			}
		}
	} else {
		struct macho_plist_xml plist = {};
		const struct macho_plist_xml_node *root;
		int err = macho_plist_xml_parse(&plist, data, request.properties_count);

		if (err) {
			macho_plist_xml_destroy(&plist);
			reply.status = err == -ENOMEM ? MACHO_IO_NO_MEMORY : MACHO_IO_BAD_ARGUMENT;
			goto send_reply;
		}
		root = macho_plist_xml_resolve(plist.root);
		if (!root) {
			reply.status = MACHO_IO_BAD_ARGUMENT;
		} else {
			bool denied = false, oom = false;

			if ((root->type == MACHO_PLIST_XML_DICT && root->child) ||
			    kind == MACHO_PORT_IO_AUDIO_CONTROL) {
				const char *classes[MACHO_IO_MAX_CLASS_CHAIN];
				struct macho_io_lineage lin = {};
				size_t nclasses = macho_io_fill_set_prop_classes(
					entry_kind, 0, NULL, classes, &lin);

				if (root->type == MACHO_PLIST_XML_DICT && root->child) {
					const struct macho_plist_xml_node *kn;

					for (kn = root->child; kn && kn->next;
					     kn = kn->next->next) {
						const struct macho_plist_xml_node *rk =
							macho_plist_xml_resolve(kn);
						char *kcopy;
						int sberr;

						if (!rk || !rk->text)
							continue;
						kcopy = kmemdup_nul(rk->text, rk->text_len,
								    GFP_KERNEL);
						if (!kcopy) {
							oom = true;
							break;
						}
						sberr = macho_sandbox_check_iokit_set_prop(
							classes, nclasses,
							lin.classes, lin.count,
							kcopy, false);
						kfree(kcopy);
						if (sberr) {
							denied = true;
							break;
						}
					}
				} else if (macho_sandbox_check_iokit_set_prop(
						classes, nclasses,
						lin.classes, lin.count,
						"IOAudioControlValue", false)) {
					denied = true;
				}
				macho_io_lineage_release(&lin);
			}
			if (oom) {
				reply.status = MACHO_IO_NO_MEMORY;
			} else if (denied) {
				reply.status = MACHO_IO_NOT_PERMITTED;
			} else if (kind == MACHO_PORT_IO_AUDIO_CONTROL) {
			const struct macho_plist_xml_node *val_node =
				root->type == MACHO_PLIST_XML_DICT ?
				macho_plist_xml_dict_find(root, "IOAudioControlValue") : root;
			s32 new_val = 0;

			if (!macho_plist_xml_extract_s32(val_node, &new_val))
				reply.status = MACHO_IO_BAD_ARGUMENT;
			else
				reply.status = macho_io_audio_apply_control_val(cookie, new_val);
		} else if (kind == MACHO_PORT_IO_AUDIO_STREAM ||
			   kind == MACHO_PORT_IO_AUDIO_ENGINE) {
			const struct macho_plist_xml_node *fmt_node =
				macho_plist_xml_dict_find(root, "IOAudioStreamFormat");
			const struct macho_plist_xml_node *rate_dict =
				fmt_node ? macho_plist_xml_dict_find(fmt_node, "IOAudioSampleRate") :
				NULL;

			if (!rate_dict)
				rate_dict = macho_plist_xml_dict_find(root, "IOAudioSampleRate");
			if (!rate_dict && fmt_node)
				rate_dict = macho_plist_xml_dict_find(fmt_node,
								      "IOAudioStreamMinimumSampleRate");
			if (rate_dict) {
				const struct macho_plist_xml_node *whole_node =
					rate_dict->type == MACHO_PLIST_XML_DICT ?
					macho_plist_xml_dict_find(rate_dict,
								  "IOAudioSampleRateWholeNumber") :
					rate_dict;
				s32 rate_s32 = 0;

				if (!macho_plist_xml_extract_s32(whole_node, &rate_s32))
					reply.status = MACHO_IO_BAD_ARGUMENT;
				else
					reply.status = macho_io_audio_apply_rate(kind, cookie,
										 rate_s32);
			}
		}
		}
		macho_plist_xml_destroy(&plist);
	}

send_reply:
	if (borrowed)
		macho_io_audio_uc_exit(borrowed);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int macho_io_close(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_ipc_port *port;
	bool closed = false;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	mutex_lock(&ipc->lock);
	port = rpc->destination;
	if (port &&
	    ((port->kind == MACHO_PORT_IO_CONNECTION && port->fb_cookie) ||
	     (port->kind == MACHO_PORT_IO_REIMS_CLIENT && port->reims_client) ||
	     (port->kind == MACHO_PORT_IO_REIMS_PIPE && port->reims_pipe) ||
	     (port->kind == MACHO_PORT_IO_SURFACE_USER_CLIENT && port->surface_client) ||
	     port->kind == MACHO_PORT_IO_HID_CONNECTION ||
	     (port->kind == MACHO_PORT_IO_BLUETOOTH_CLIENT && port->bluetooth_client &&
	      port->bluetooth_client->owner == current->mm) ||
	     port->kind == MACHO_PORT_IO_POINTER_CONNECTION ||
	     port->kind == MACHO_PORT_IO_GPU_WRANGLER_CONNECTION ||
	     (port->kind == MACHO_PORT_IO_ACCELERATION_CLIENT &&
	      port->acceleration_client.open))) {
		macho_io_end_connection(port, current->mm);
		closed = true;
	} else if (port && port->kind == MACHO_PORT_IO_LIFS_CLIENT &&
		   port->user_client_open) {
		macho_lifs_close(port);
		closed = true;
	} else if (port &&
		   (port->kind == MACHO_PORT_IO_PM_USER_CLIENT ||
		    port->kind == MACHO_PORT_IO_HID_PARAM_CLIENT ||
		    port->kind == MACHO_PORT_IO_NETWORK_STACK_CLIENT) && port->user_client_open) {
		port->user_client_open = false;
		closed = true;
	}
	mutex_unlock(&ipc->lock);
	if (!closed)
		return MACH_SEND_INVALID_DEST;
	return macho_rpc_error(ipc, rpc, MIG_IO_CLOSE, KERN_SUCCESS);
}

static int macho_io_uc_set_notification_port(struct macho_ipc *ipc,
					     const struct macho_rpc *rpc,
					     u32 size)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed request;
	struct macho_ipc_port *dest, *port;
	u8 disp;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	disp = request.port.descriptor.disposition;
	if (request.port.count != 1 ||
	    request.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    (disp != MACH_MSG_TYPE_MAKE_SEND && disp != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_HEADER;

	scoped_guard(mutex, &ipc->lock) {
		dest = rpc->destination;
		if (!dest)
			return MACH_SEND_INVALID_DEST;
		if (!dest->user_client_open)
			return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT,
					       MACHO_IO_NOT_OPEN);
		if (request.port.descriptor.name) {
			port = macho_port_find(ipc, request.port.descriptor.name);
			if (disp == MACH_MSG_TYPE_MAKE_SEND) {
				if (!port || !port->receive || !port->endpoint ||
				    port->special_reply || port->timer ||
				    port->endpoint->reply_port)
					return MACH_SEND_INVALID_RIGHT;
			} else if (!port || !port->refs || port->send_once) {
				return MACH_SEND_INVALID_RIGHT;
			}
		}
	}
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, KERN_SUCCESS);
}

static int macho_io_connect_get_service(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				       u32 size)
{
	struct macho_fb_snapshot fb;
	struct macho_ipc_port *port;
	struct macho_io_service *record = NULL;
	enum macho_port_kind service;
	u32 result = MACHO_IO_NOT_OPEN;
	u64 cookie = 0;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;

	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port)
			return MACH_SEND_INVALID_DEST;
		switch (port->kind) {
		case MACHO_PORT_IO_REIMS_CLIENT:
			if (port->reims_client) {
				if (macho_reims_client_type(port->reims_client) !=
				    MACHO_REIMS_IOGPU_TYPE) {
					result = MACHO_IO_UNSUPPORTED;
					break;
				}
				record = macho_reims_service(port->reims_client);
				result = record ? KERN_SUCCESS : MACHO_IO_NO_DEVICE;
			}
			break;
		case MACHO_PORT_IO_REIMS_PIPE:
			if (port->reims_pipe) {
				record = macho_reims_pipe_service(port->reims_pipe);
				result = record ? KERN_SUCCESS : MACHO_IO_NO_DEVICE;
			}
			break;
		case MACHO_PORT_IO_CONNECTION:
			service = MACHO_PORT_IO_FB;
			cookie = port->fb_cookie;
			if (cookie)
				result = macho_fb_snapshot(cookie, &fb) ? KERN_SUCCESS :
					 MACHO_IO_NO_DEVICE;
			break;
		case MACHO_PORT_IO_HID_CONNECTION:
			if (!darwin_mm_ro(current->mm)->hid_server_access)
				return MACH_SEND_INVALID_DEST;
			service = MACHO_PORT_IO_HID_SYSTEM;
			if (port->hid_session)
				result = macho_hid_available() ? KERN_SUCCESS : MACHO_IO_NO_DEVICE;
			break;
		case MACHO_PORT_IO_HID_PARAM_CLIENT:
			service = MACHO_PORT_IO_HID_SYSTEM;
			if (port->user_client_open)
				result = macho_hid_available() ? KERN_SUCCESS : MACHO_IO_NO_DEVICE;
			break;
		case MACHO_PORT_IO_POINTER_CONNECTION:
			if (!darwin_mm_ro(current->mm)->hid_event_service_access)
				return MACH_SEND_INVALID_DEST;
			service = MACHO_PORT_IO_POINTER_SERVICE;
			if (port->pointer_client) {
				cookie = port->pointer_client->cookie;
				result = macho_pointer_present(cookie) ? KERN_SUCCESS :
					 MACHO_IO_NO_DEVICE;
			}
			break;
		case MACHO_PORT_IO_ACCELERATION_CLIENT:
			service = MACHO_PORT_IO_DISPLAY_WRANGLER;
			if (port->acceleration_client.open)
				result = KERN_SUCCESS;
			break;
		case MACHO_PORT_IO_GPU_WRANGLER_CONNECTION:
			service = MACHO_PORT_IO_GPU_WRANGLER;
			if (port->gpu_wrangler_client.open)
				result = macho_io_graphics_available() ? KERN_SUCCESS :
					 MACHO_IO_NO_DEVICE;
			break;
		case MACHO_PORT_IO_BLUETOOTH_CLIENT:
			service = MACHO_PORT_IO_BLUETOOTH_CONTROLLER;
			if (port->bluetooth_client && port->bluetooth_client->owner == current->mm)
				result = KERN_SUCCESS;
			break;
		case MACHO_PORT_IO_NETWORK_STACK_CLIENT:
			service = MACHO_PORT_IO_NETWORK_STACK;
			if (port->user_client_open)
				result = KERN_SUCCESS;
			break;
		case MACHO_PORT_IO_LIFS_CLIENT:
			service = MACHO_PORT_IO_LIFS_SERVICE;
			if (port->user_client_open)
				result = KERN_SUCCESS;
			break;
		case MACHO_PORT_IO_PM_USER_CLIENT:
			service = MACHO_PORT_IO_PM_DOMAIN;
			if (port->user_client_open)
				result = KERN_SUCCESS;
			break;
		case MACHO_PORT_IO_SURFACE_USER_CLIENT:
			service = MACHO_PORT_IO_SURFACE_ROOT;
			if (port->surface_client)
				result = macho_io_graphics_available() ? KERN_SUCCESS : MACHO_IO_NO_DEVICE;
			break;
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONNECT_GET_SERVICE, result);
	if (record)
		return macho_io_port_reply(ipc, rpc, MIG_IO_CONNECT_GET_SERVICE,
					   MACHO_PORT_IO_SERVICE, (unsigned long)record);
	return macho_io_port_reply(ipc, rpc, MIG_IO_CONNECT_GET_SERVICE, service, cookie);
}

/* A connection setter requires a live user-client right. */
static bool macho_io_property_client(const struct macho_ipc_port *port, enum macho_port_kind kind)
{
	switch (kind) {
	case MACHO_PORT_IO_CONNECTION:
		return port->fb_cookie != 0;
	case MACHO_PORT_IO_HID_CONNECTION:
		return darwin_mm_ro(current->mm)->hid_server_access && port->hid_session;
	case MACHO_PORT_IO_POINTER_CONNECTION:
		return darwin_mm_ro(current->mm)->hid_event_service_access && port->pointer_client;
	case MACHO_PORT_IO_GPU_WRANGLER_CONNECTION:
		return port->gpu_wrangler_client.open;
	case MACHO_PORT_IO_ACCELERATION_CLIENT:
		return port->acceleration_client.open;
	case MACHO_PORT_IO_PM_USER_CLIENT:
	case MACHO_PORT_IO_HID_PARAM_CLIENT:
	case MACHO_PORT_IO_NETWORK_STACK_CLIENT:
	case MACHO_PORT_IO_LIFS_CLIENT:
		return port->user_client_open;
	case MACHO_PORT_IO_AUDIO_ENGINE_CLIENT: {
		struct macho_io_audio_engine_uc *uc = port->endpoint ?
			port->endpoint->kobject : NULL;

		return uc && !READ_ONCE(uc->closed);
	}
	case MACHO_PORT_IO_AUDIO_CONTROL_CLIENT: {
		struct macho_io_audio_control_uc *uc = port->endpoint ?
			port->endpoint->kobject : NULL;

		return uc && !READ_ONCE(uc->closed);
	}
	case MACHO_PORT_IO_SURFACE_USER_CLIENT:
		return port->surface_client != NULL;
	case MACHO_PORT_IO_BLUETOOTH_CLIENT:
		return port->bluetooth_client && port->bluetooth_client->owner == current->mm;
	case MACHO_PORT_IO_REIMS_CLIENT:
		return port->reims_client != NULL;
	case MACHO_PORT_IO_REIMS_PIPE:
		return port->reims_pipe != NULL;
	case MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT: {
		struct macho_io_graphics_control_client *client = port->endpoint ?
			port->endpoint->kobject : NULL;

		return client && !READ_ONCE(client->closed);
	}
	case MACHO_PORT_IO_AMFI_CLIENT: {
		struct macho_io_service *svc __free(macho_io_service_put) =
			port->endpoint ?
			macho_amfi_iokit_uc_service(port->endpoint->kobject) :
			NULL;

		return svc != NULL;
	}
	case MACHO_PORT_IO_AKS_CLIENT: {
		struct macho_io_service *svc __free(macho_io_service_put) =
			port->endpoint ?
			macho_aks_iokit_uc_service(port->endpoint->kobject) :
			NULL;

		return svc != NULL;
	}
	case MACHO_PORT_IO_ACM_CLIENT: {
		struct macho_io_service *svc __free(macho_io_service_put) =
			port->endpoint ?
			macho_acm_iokit_uc_service(port->endpoint->kobject) :
			NULL;

		return svc != NULL;
	}
	case MACHO_PORT_IO_DISKIMAGE_CLIENT:
		return port->endpoint &&
		       macho_diskimage_client_is_open(port->endpoint);
	case MACHO_PORT_IO_APFS_CLIENT:
		return port->endpoint &&
		       macho_apfs_client_is_open(port->endpoint);
	case MACHO_PORT_IO_SERVICE:
		if (port->kind == MACHO_PORT_LOCAL &&
		    macho_io_is_aux_uc_endpoint(port->endpoint)) {
			struct macho_io_aux_user_client *uc = port->endpoint->kobject;

			return uc && !READ_ONCE(uc->closed);
		}
		return false;
	default:
		return false;
	}
}

static bool macho_io_port_kind(enum macho_port_kind kind)
{
	/* Registry entries share the same classification at every RPC boundary. */
	if (macho_io_registry_port(kind))
		return true;

	switch (kind) {
	case MACHO_PORT_IO_MAIN ... MACHO_PORT_IO_GPU_WRANGLER_CONNECTION:
	case MACHO_PORT_IO_PM_USER_CLIENT ... MACHO_PORT_IO_PARTITION_SCHEME_MATCH_ITERATOR:
	case MACHO_PORT_IO_FB_DISPLAY ... MACHO_PORT_IO_ACCELERATION_CLIENT:
	case MACHO_PORT_IO_NETWORK_STACK:
	case MACHO_PORT_IO_NETWORK_STACK_CLIENT:
	case MACHO_PORT_IO_NET_SERVICE:
	case MACHO_PORT_IO_REIMS_CLIENT:
	case MACHO_PORT_IO_REIMS_PIPE:
	case MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT:
	case MACHO_PORT_IO_AUDIO_DEVICE ... MACHO_PORT_IO_AUDIO_CONTROL_CLIENT:
	case MACHO_PORT_IO_AMFI_SERVICE ... MACHO_PORT_IO_APFS_CLIENT:
		return true;
	default:
		return false;
	}
}

/*
 * Acknowledge catalogue mutations without a personality database, matching,
 * or driver loading/termination. Existing providers own their lifetimes.
 */
static int macho_io_catalog_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				const struct macho_msg_header *header)
{
	struct {
		struct macho_mig_result result;
		u32 value;
	} reply = {
		.result.header = macho_reply_header(rpc, header->id, sizeof(reply)),
	};

	static_assert(sizeof(reply) == 40);
	switch (header->id) {
	case MIG_IO_CATALOG_SEND_DATA: {
		struct {
			struct macho_msg_header header;
			u32 descriptor_count;
			struct macho_ool_data_descriptor data;
			u8 ndr[8];
			u32 flag, data_count;
		} request;
		u8 *snapshot __free(kvfree) = NULL;
		u64 end;

		static_assert(sizeof(request) == 60);
		if (header->size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)) ||
		    request.descriptor_count != 1 ||
		    request.data.type != MACH_MSG_OOL_DESCRIPTOR ||
		    request.data.deallocate > 1 ||
		    request.data.copy > MACH_MSG_VIRTUAL_COPY ||
		    request.data.size != request.data_count)
			return MACH_SEND_INVALID_DATA;
		if (request.data_count > MACH_OOL_DATA_LIMIT)
			return MACH_SEND_TOO_LARGE;
		if (!request.data_count)
			break;
		if (check_add_overflow(request.data.address, (u64)request.data_count, &end) ||
		    end > TASK_SIZE)
			return MACH_SEND_INVALID_MEMORY;
		snapshot = kvmalloc(request.data_count, GFP_KERNEL_ACCOUNT);
		if (!snapshot)
			return MACH_SEND_NO_BUFFER;
		if (request.data.deallocate) {
			int result = macho_take_ool_bytes(snapshot, &request.data);

			if (result)
				return result;
		} else if (copy_from_user(snapshot, u64_to_user_ptr(request.data.address),
					  request.data_count)) {
			return MACH_SEND_INVALID_MEMORY;
		}
		break;
	}
	case MIG_IO_CATALOG_GET_GEN_COUNT:
		/* No catalogue generations are maintained by this stub. */
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		break;
	case MIG_IO_CATALOG_TERMINATE:
	case MIG_IO_CATALOG_MODULE_LOADED: {
		struct {
			u32 offset, count;
			char name[128];
		} request;
		u8 ndr[8];
		size_t offset = sizeof(*header) + sizeof(ndr);
		size_t prefix = offsetof(typeof(request), name);

		if (header->id == MIG_IO_CATALOG_TERMINATE)
			offset += sizeof(u32); /* Flag precedes the variable string. */
		if (header->size < offset + prefix ||
		    header->size > offset + sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, sizeof(*header), ndr, sizeof(ndr)) ||
		    memcmp(ndr, macho_ndr, sizeof(ndr)) ||
		    macho_rpc_read(rpc, offset, &request, prefix) ||
		    request.offset || !request.count || request.count > sizeof(request.name) ||
		    header->size != offset + prefix + ALIGN(request.count, 4) ||
		    macho_rpc_read(rpc, offset + prefix, request.name, request.count) ||
		    request.name[request.count - 1])
			return MACH_SEND_INVALID_DATA;
		return macho_rpc_error(ipc, rpc, header->id, KERN_SUCCESS);
	}
	case MIG_IO_CATALOG_GET_DATA:
	case MIG_IO_CATALOG_RESET: {
		struct {
			u8 ndr[8];
			u32 flag;
		} request;
		u32 result = KERN_SUCCESS;

		if (header->size != sizeof(*header) + sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, sizeof(*header), &request, sizeof(request)) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		/* XNU returns an error for all four defined GET_DATA selectors. */
		if (header->id == MIG_IO_CATALOG_GET_DATA)
			result = request.flag >= 1 && request.flag <= 4 ?
				 KERN_NOT_SUPPORTED : MACHO_IO_BAD_ARGUMENT;
		return macho_rpc_error(ipc, rpc, header->id, result);
	}
	default:
		return MACH_SEND_INVALID_HEADER;
	}
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static void macho_io_hid_refresh_properties(struct macho_io_service *service)
{
	const struct macho_io_property props[] = {
		{ .key = "IOClass", .text = macho_hid_class },
		{ .key = "HIDParameters", .type = MACHO_IO_PROPERTY_HID_PARAMETERS },
		{ .key = "HIDIdleTime", .number = macho_hid_idle_ns(), .type = IO_SERIALIZE_NUMBER },
	};
	u32 blob[64] = {};
	u32 bytes = macho_io_provider_properties(blob, props, ARRAY_SIZE(props));

	(void)macho_io_service_set_properties(service, blob, bytes);
}

static void macho_io_pm_domain_refresh_properties(struct macho_io_service *service)
{
	const struct macho_io_property props[] = {
		{ .key = "IOClass", .text = macho_pm_class },
		{ .key = "AppleClamshellState", .type = IO_SERIALIZE_BOOLEAN,
		  .number = macho_io_lid_closed() },
		{ .key = "AppleClamshellCausesSleep", .type = IO_SERIALIZE_BOOLEAN,
		  .number = 0 },
	};
	u32 blob[64] = {};
	u32 bytes = macho_io_provider_properties(blob, props, ARRAY_SIZE(props));

	(void)macho_io_service_set_properties(service, blob, bytes);
}

static void macho_io_display_refresh_properties(struct macho_io_service *service, u64 cookie)
{
	struct macho_fb_snapshot fb;
	struct {
		struct macho_io_property_set props;
		u32 blob[256];
	} *tmp __free(kfree) = NULL;
	u32 bytes;

	if (!macho_fb_snapshot(cookie, &fb) || !fb.internal_panel)
		return;
	tmp = kzalloc_obj(*tmp);
	if (!tmp)
		return;
	macho_io_fill_property_set(&tmp->props, MACHO_PORT_IO_FB_DISPLAY, &fb, NULL, NULL);
	bytes = macho_io_provider_properties(tmp->blob, tmp->props.items, tmp->props.count);
	(void)macho_io_service_set_properties(service, tmp->blob, bytes);
}

static void macho_io_smart_battery_refresh_properties(struct macho_io_service *service)
{
	struct {
		struct macho_io_battery_snap snap;
		struct macho_io_property props[28];
		u32 blob[256];
	} *tmp __free(kfree) = kzalloc_obj(*tmp, GFP_KERNEL);
	unsigned int n;
	u32 bytes;

	if (!tmp)
		return;
	macho_io_battery_snapshot(&tmp->snap, true);
	if (!tmp->snap.has_battery)
		return;
	n = macho_io_fill_smart_battery_props(tmp->props, &tmp->snap);
	bytes = macho_io_provider_properties(tmp->blob, tmp->props, n);
	(void)macho_io_service_set_properties(service, tmp->blob, bytes);
}

int macho_io_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			const struct macho_msg_header *header)
{
	struct macho_hid_pointer_info pointer;
	struct macho_io_media media;
	struct macho_fb_snapshot fb;
	struct macho_ipc_port *port;
	struct macho_io_service *service __free(macho_io_service_put) = NULL;
	struct macho_endpoint *client_ep __free(macho_endpoint_put) = NULL;
	int record_result;
	enum macho_port_kind kind;
	u64 cookie = 0;

	if (header->id == MIG_HOST_GET_IO_MAIN) {
		if (rpc->source != MACH_HOST_SELF_NAME)
			return MACH_SEND_INVALID_DEST;
		if (header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		return macho_io_port_reply(ipc, rpc, header->id, MACHO_PORT_IO_MAIN, 0);
	}

	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port)
			return MACH_SEND_INVALID_DEST;
		kind = port->kind;
		if (kind == MACHO_PORT_LOCAL && port->endpoint && port->endpoint->kobject) {
			kind = port->endpoint->kobject_kind;
			if (kind == MACHO_PORT_IO_AMFI_CLIENT ||
			    kind == MACHO_PORT_IO_AKS_CLIENT ||
			    kind == MACHO_PORT_IO_ACM_CLIENT ||
			    kind == MACHO_PORT_IO_DISKIMAGE_CLIENT ||
			    kind == MACHO_PORT_IO_APFS_CLIENT ||
			    macho_io_is_aux_uc_endpoint(port->endpoint))
				client_ep = macho_endpoint_get(port->endpoint);
		}
		if (!macho_io_port_kind(kind))
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_SET_PROPERTIES &&
		    !macho_io_property_client(port, kind))
			return MACH_SEND_INVALID_DEST;
		if (port->kind == MACHO_PORT_IO_SERVICE)
			service = macho_io_service_get(port->io_service);
		if (kind == MACHO_PORT_IO_POINTER_SERVICE || kind == MACHO_PORT_IO_MEDIA ||
		    kind == MACHO_PORT_IO_MEDIA_DEVICE ||
		    kind == MACHO_PORT_IO_PARTITION_SCHEME ||
		    kind == MACHO_PORT_IO_FB || kind == MACHO_PORT_IO_FB_DISPLAY ||
		    kind == MACHO_PORT_IO_CONNECTION ||
		    kind == MACHO_PORT_IO_FB_CHILD_ITERATOR)
			cookie = port->fb_cookie;
	}

	if (header->id == MIG_IO_CONNECT_SET_PROPERTIES &&
	    kind != MACHO_PORT_IO_AUDIO_ENGINE_CLIENT &&
	    kind != MACHO_PORT_IO_AUDIO_CONTROL_CLIENT)
		return macho_io_set_properties(ipc, rpc, header, kind);

	if (header->id == MIG_IO_GET_SUPERCLASS) {
		if (kind != MACHO_PORT_IO_MAIN)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_PRIVILEGED);
		return macho_io_get_superclass(ipc, rpc, header->size);
	}

	if (header->id >= MIG_IO_CATALOG_SEND_DATA && header->id <= MIG_IO_CATALOG_RESET) {
		if (kind != MACHO_PORT_IO_MAIN)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_PRIVILEGED);
		return macho_io_catalog_rpc(ipc, rpc, header);
	}

	if (kind == MACHO_PORT_IO_ROOT && !service &&
	    (header->id == MIG_IO_PROPERTY_BINARY || header->id == MIG_IO_PROPERTIES_BINARY)) {
		struct macho_io_service *root_rec;
		u32 opts = 0;
		int error = macho_io_providers_init();

		if (error)
			return macho_rpc_error(ipc, rpc, header->id,
					       macho_io_registry_error(error));
		if (header->id == MIG_IO_PROPERTY_BINARY && header->size >= 40 &&
		    !macho_rpc_read(rpc, header->size - 20, &opts, sizeof(opts)) &&
		    (opts & 3U) == 1U) {
			struct macho_io_service *hid __free(macho_io_service_put) = NULL;

			error = macho_io_registry_refresh();
			if (error)
				return macho_rpc_error(ipc, rpc, header->id,
						       macho_io_registry_error(error));
			hid = macho_io_service_find(MACHO_IO_HID_ENTRY_ID, false);
			if (hid)
				macho_io_hid_refresh_properties(hid);
		}
		root_rec = smp_load_acquire(&macho_io_root_record);
		if (root_rec && macho_io_record_rpc(root_rec, ipc, rpc, header, &record_result))
			return record_result;
	}

	if (service) {
		const struct macho_io_service_description *description =
			macho_io_service_description(service);

		if (macho_io_service_state(service) != MACHO_IO_SERVICE_TERMINATED &&
		    (header->id == MIG_IO_PROPERTY_BINARY || header->id == MIG_IO_PROPERTIES_BINARY ||
		     header->id == MIG_IO_MATCH_PROPERTY_TABLE_BIN ||
		     header->id == MIG_IO_MATCH_PROPERTY_TABLE_OOL ||
		     header->id == MIG_IO_GET_CHILD_ITERATOR || header->id == MIG_IO_CREATE_ENTRY_ITERATOR)) {
			u32 opts = 0;
			bool has_opts = header->id == MIG_IO_PROPERTY_BINARY &&
					header->size >= 40 &&
					!macho_rpc_read(rpc, header->size - 20, &opts,
							sizeof(opts));
			bool recursive_lookup = has_opts && (opts & 3U) == 1U;
			bool iter_request = header->id == MIG_IO_GET_CHILD_ITERATOR ||
					    header->id == MIG_IO_CREATE_ENTRY_ITERATOR;
			bool skip_refresh = !iter_request && !recursive_lookup;

			if (!skip_refresh) {
				int error = macho_io_registry_refresh();

				if (error)
					return macho_rpc_error(ipc, rpc, header->id,
							       macho_io_registry_error(error));
			}
			if (header->id == MIG_IO_PROPERTY_BINARY ||
			    header->id == MIG_IO_PROPERTIES_BINARY ||
			    header->id == MIG_IO_MATCH_PROPERTY_TABLE_BIN ||
			    header->id == MIG_IO_MATCH_PROPERTY_TABLE_OOL) {
				if (description->backend_kind == MACHO_PORT_IO_HID_SYSTEM)
					macho_io_hid_refresh_properties(service);
				else if (description->backend_kind == MACHO_PORT_IO_PM_DOMAIN)
					macho_io_pm_domain_refresh_properties(service);
				else if (description->backend_kind == MACHO_PORT_IO_FB_DISPLAY)
					macho_io_display_refresh_properties(service, description->backend_cookie);
				else if (description->backend_kind == MACHO_IO_BACKEND_SMART_BATTERY)
					macho_io_smart_battery_refresh_properties(service);
				else if (description->backend_kind == MACHO_IO_BACKEND_BLOCK_DRIVER)
					macho_io_block_driver_refresh_properties(
						service, description->backend_cookie);
			}
			if (has_opts && (opts & 3U) == 1U &&
			    (description->backend_kind == MACHO_PORT_IO_ROOT ||
			     description->backend_kind == MACHO_PORT_IO_PLATFORM)) {
				struct macho_io_service *hid __free(macho_io_service_put) =
					macho_io_service_find(MACHO_IO_HID_ENTRY_ID, false);

				if (hid)
					macho_io_hid_refresh_properties(hid);
			}
		}
		if (macho_io_record_rpc(service, ipc, rpc, header, &record_result))
			return record_result;
		if (macho_io_service_state(service) == MACHO_IO_SERVICE_TERMINATED)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
		if (header->id == MIG_IO_OPEN_EXTENDED && !macho_io_service_is_service(service))
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		kind = description->backend_kind <= MACHO_PORT_IO_APFS_CLIENT ?
		       (enum macho_port_kind)description->backend_kind :
		       MACHO_PORT_IO_SERVICE;
		cookie = description->backend_cookie;
		if (header->id == MIG_IO_SET_PROPERTIES &&
		    kind >= MACHO_PORT_IO_AUDIO_DEVICE && kind <= MACHO_PORT_IO_AUDIO_CONTROL)
			return macho_io_audio_set_properties(ipc, rpc, header->id, header->size,
							     kind, kind, cookie, NULL);
		if (header->id == MIG_IO_SET_PROPERTIES && !macho_io_registry_port(kind))
			return macho_io_set_properties(ipc, rpc, header, kind);
		if (header->id == MIG_IO_WAIT_QUIET || header->id == MIG_IO_WAIT_QUIET_OPTIONS)
			return macho_io_wait_quiet(ipc, rpc, header->id, header->size, true);
		if (header->id == MIG_IO_ADD_INTEREST_NOTIFICATION)
			return macho_io_add_interest(ipc, rpc, kind, header->size, service);
		if (header->id == MIG_IO_SET_PROPERTIES && kind == MACHO_PORT_IO_NET_SERVICE)
			return macho_io_set_properties(ipc, rpc, header, kind);
	}
	if ((kind == MACHO_PORT_IO_REIMS_ACCELERATOR || kind == MACHO_PORT_IO_GRAPHICS_CONTROL ||
	     kind == MACHO_PORT_IO_AUDIO_ENGINE || kind == MACHO_PORT_IO_AUDIO_CONTROL ||
	     kind == MACHO_PORT_IO_AMFI_SERVICE || kind == MACHO_PORT_IO_AKS_SERVICE ||
	     kind == MACHO_PORT_IO_ACM_SERVICE ||
	     (service && (kind == MACHO_PORT_IO_NET_SERVICE ||
			  macho_diskimage_is_service(service) ||
			  macho_apfs_is_service(service) ||
			  macho_io_is_aux_uc_service(service)))) &&
	    header->id == MIG_IO_OPEN_EXTENDED)
		return macho_io_open(ipc, rpc, kind, service, NULL, cookie, header->size);
	if (header->id == MIG_IO_CONNECT_ADD_CLIENT)
		return macho_io_connect_add_client(ipc, rpc, kind, header->size);
	if (client_ep && macho_io_is_aux_uc_endpoint(client_ep)) {
		struct macho_io_aux_user_client *uc = client_ep->kobject;
		struct macho_io_service *uc_entry __free(macho_io_service_put) = NULL;
		struct macho_io_service *svc;

		if (!uc)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_METHOD ||
		    header->id == MIG_IO_CONNECT_ASYNC_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		if (header->id == MIG_IO_MAP_MEMORY)
			return macho_io_aux_uc_map(ipc, rpc, header->size, uc);
		if (header->id == MIG_IO_UNMAP_MEMORY)
			return macho_io_aux_uc_unmap(ipc, rpc, header->size, uc);
		if (header->id == MIG_IO_SET_NOTIFICATION_PORT)
			return macho_io_aux_uc_set_notification_port(ipc, rpc, header->size, uc);
		if (header->id == MIG_IO_CLOSE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			return macho_rpc_error(ipc, rpc, header->id,
					       macho_io_aux_uc_close(uc));
		}
		if (header->id == MIG_IO_CONNECT_GET_SERVICE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			svc = macho_io_aux_uc_service(uc);
			if (!svc)
				return macho_rpc_error(ipc, rpc, header->id,
						       MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id,
						   MACHO_PORT_IO_SERVICE,
						   (unsigned long)svc);
		}
		uc_entry = macho_io_aux_uc_entry(uc);
		if (uc_entry &&
		    macho_io_record_rpc(uc_entry, ipc, rpc, header, &record_result))
			return record_result;
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_AMFI_CLIENT) {
		struct macho_amfi_user_client *uc = client_ep ? client_ep->kobject : NULL;
		struct macho_io_service *uc_entry __free(macho_io_service_put) = NULL;
		struct macho_io_service *svc;

		if (!uc)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		if (header->id == MIG_IO_CLOSE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			return macho_rpc_error(ipc, rpc, header->id,
					       macho_amfi_iokit_close(uc));
		}
		if (header->id == MIG_IO_CONNECT_GET_SERVICE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			svc = macho_amfi_iokit_uc_service(uc);
			if (!svc)
				return macho_rpc_error(ipc, rpc, header->id,
						       MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id,
						   MACHO_PORT_IO_SERVICE,
						   (unsigned long)svc);
		}
		uc_entry = macho_amfi_iokit_uc_entry(uc);
		if (uc_entry &&
		    macho_io_record_rpc(uc_entry, ipc, rpc, header, &record_result))
			return record_result;
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_AKS_CLIENT || kind == MACHO_PORT_IO_ACM_CLIENT) {
		void *uc = client_ep ? client_ep->kobject : NULL;
		struct macho_io_service *uc_entry __free(macho_io_service_put) = NULL;
		struct macho_io_service *svc;

		if (!uc)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		if (header->id == MIG_IO_SET_NOTIFICATION_PORT)
			return macho_io_aks_set_notification_port(ipc, rpc, header->size,
								  kind, uc);
		if (header->id == MIG_IO_CLOSE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			return macho_rpc_error(ipc, rpc, header->id,
					       kind == MACHO_PORT_IO_AKS_CLIENT ?
					       macho_aks_iokit_close(uc) :
					       macho_acm_iokit_close(uc));
		}
		if (header->id == MIG_IO_CONNECT_GET_SERVICE) {
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			svc = kind == MACHO_PORT_IO_AKS_CLIENT ?
			      macho_aks_iokit_uc_service(uc) :
			      macho_acm_iokit_uc_service(uc);
			if (!svc)
				return macho_rpc_error(ipc, rpc, header->id,
						       MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id,
						   MACHO_PORT_IO_SERVICE,
						   (unsigned long)svc);
		}
		uc_entry = kind == MACHO_PORT_IO_AKS_CLIENT ?
			   macho_aks_iokit_uc_entry(uc) :
			   macho_acm_iokit_uc_entry(uc);
		if (uc_entry &&
		    macho_io_record_rpc(uc_entry, ipc, rpc, header, &record_result))
			return record_result;
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_DISKIMAGE_CLIENT) {
		struct macho_io_service *uc_entry __free(macho_io_service_put) = NULL;

		if (!client_ep)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_METHOD ||
		    header->id == MIG_IO_SET_NOTIFICATION_PORT ||
		    header->id == MIG_IO_CLOSE ||
		    header->id == MIG_IO_CONNECT_GET_SERVICE)
			return macho_diskimage_client_rpc(ipc, rpc, header);
		uc_entry = macho_diskimage_client_uc_service(client_ep);
		if (uc_entry &&
		    macho_io_record_rpc(uc_entry, ipc, rpc, header, &record_result))
			return record_result;
		return macho_diskimage_client_rpc(ipc, rpc, header);
	}
	if (kind == MACHO_PORT_IO_APFS_CLIENT) {
		struct macho_io_service *uc_entry __free(macho_io_service_put) = NULL;

		if (!client_ep)
			return MACH_SEND_INVALID_DEST;
		if (header->id == MIG_IO_CONNECT_METHOD ||
		    header->id == MIG_IO_CONNECT_METHOD_VAR_OUTPUT ||
		    header->id == MIG_IO_CLOSE ||
		    header->id == MIG_IO_CONNECT_GET_SERVICE)
			return macho_apfs_client_rpc(ipc, rpc, header);
		uc_entry = macho_apfs_client_uc_service(client_ep);
		if (uc_entry &&
		    macho_io_record_rpc(uc_entry, ipc, rpc, header, &record_result))
			return record_result;
		return macho_apfs_client_rpc(ipc, rpc, header);
	}
	if (kind == MACHO_PORT_IO_AUDIO_ENGINE_CLIENT) {
		struct macho_io_audio_engine_uc *uc = rpc->destination->endpoint->kobject;

		switch (header->id) {
		case MIG_IO_CONNECT_METHOD:
			return macho_io_driver_method(ipc, rpc, header, kind);
		case MIG_IO_MAP_MEMORY:
			return macho_io_audio_map(ipc, rpc, header->size);
		case MIG_IO_UNMAP_MEMORY:
			return macho_io_audio_unmap(ipc, rpc, header->size);
		case MIG_IO_SET_NOTIFICATION_PORT:
			return macho_io_audio_set_notification_port(ipc, rpc, header->size, kind);
		case MIG_IO_CONNECT_SET_PROPERTIES:
		case MIG_IO_SET_PROPERTIES:
			return macho_io_audio_set_properties(ipc, rpc, header->id, header->size,
							     MACHO_PORT_IO_AUDIO_ENGINE, kind,
							     0, uc);
		case MIG_IO_CLOSE:
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			return macho_rpc_error(ipc, rpc, header->id,
					       macho_io_audio_engine_uc_shutdown(uc) ?
					       KERN_SUCCESS : MACHO_IO_NOT_OPEN);
		case MIG_IO_CONNECT_GET_SERVICE:
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			if (READ_ONCE(uc->closed))
				return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id, MACHO_PORT_IO_SERVICE,
						   (unsigned long)macho_io_service_get(uc->service));
		default:
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		}
	}
	if (kind == MACHO_PORT_IO_AUDIO_CONTROL_CLIENT) {
		struct macho_io_audio_control_uc *uc = rpc->destination->endpoint->kobject;

		switch (header->id) {
		case MIG_IO_SET_NOTIFICATION_PORT:
			return macho_io_audio_set_notification_port(ipc, rpc, header->size, kind);
		case MIG_IO_CONNECT_SET_PROPERTIES:
		case MIG_IO_SET_PROPERTIES:
			return macho_io_audio_set_properties(ipc, rpc, header->id, header->size,
							     MACHO_PORT_IO_AUDIO_CONTROL, kind,
							     uc->control_cookie, NULL);
		case MIG_IO_CLOSE:
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			return macho_rpc_error(ipc, rpc, header->id,
					       macho_io_audio_control_uc_shutdown(uc) ?
					       KERN_SUCCESS : MACHO_IO_NOT_OPEN);
		case MIG_IO_CONNECT_GET_SERVICE:
			if (header->size != sizeof(*header))
				return MACH_SEND_INVALID_HEADER;
			if (READ_ONCE(uc->closed))
				return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id, MACHO_PORT_IO_SERVICE,
						   (unsigned long)macho_io_service_get(uc->service));
		default:
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		}
	}
	if (kind == MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT) {
		struct macho_io_graphics_control_client *client = rpc->destination->endpoint->kobject;

		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		if (header->id == MIG_IO_CLOSE && header->size == sizeof(*header)) {
			u32 result = xchg(&client->closed, true) ? MACHO_IO_NOT_OPEN : KERN_SUCCESS;

			return macho_rpc_error(ipc, rpc, header->id, result);
		}
		if (header->id == MIG_IO_CONNECT_GET_SERVICE && header->size == sizeof(*header)) {
			if (READ_ONCE(client->closed))
				return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NOT_OPEN);
			return macho_io_port_reply(ipc, rpc, header->id, MACHO_PORT_IO_SERVICE,
						   (unsigned long)macho_io_service_get(client->service));
		}
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_REIMS_PIPE) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_GET_SERVICE)
			return macho_io_connect_get_service(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD || header->id == MIG_IO_CONNECT_ASYNC_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_REIMS_CLIENT) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_GET_SERVICE)
			return macho_io_connect_get_service(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_driver_method(ipc, rpc, header, kind);
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_NOTIFICATION || kind == MACHO_PORT_IO_SERVICE_ITERATOR)
		return macho_io_record_iterator_rpc(ipc, rpc, header->id, header->size);

	if (header->id == MIG_IO_CONNECT_GET_SERVICE)
		return macho_io_connect_get_service(ipc, rpc, header->size);

	if (kind == MACHO_PORT_IO_MAIN) {
		struct macho_io_version_reply reply = {
			.result.header = macho_reply_header(rpc, header->id, sizeof(reply)),
			.version = { 20140421, 0 },
		};

		if (header->id == MIG_IO_CREATE_ITERATOR || header->id == MIG_IO_FROM_PATH ||
		    header->id == MIG_IO_FROM_PATH_OOL ||
		    header->id == MIG_IO_MATCH_SERVICES_OOL ||
		    header->id == MIG_IO_MATCH_SERVICE_OOL ||
		    header->id == MIG_IO_ADD_NOTIFICATION_OOL ||
		    header->id == MIG_IO_ADD_NOTIFICATION_OOL_64) {
			int error = macho_io_registry_refresh();

			if (error)
				return macho_rpc_error(ipc, rpc, header->id, macho_io_registry_error(error));
		}
		if (header->id == MIG_IO_CREATE_ITERATOR)
			return macho_io_child_iterator(ipc, rpc, header->id, header->size,
						       MACHO_PORT_IO_ROOT, 0);
		if (header->id == MIG_IO_FROM_PATH)
			return macho_io_from_path(ipc, rpc, header->size);
		if (header->id == MIG_IO_FROM_PATH_OOL)
			return macho_io_registry_entry_from_path_ool(ipc, rpc, header->size);
		if (header->id == MIG_IO_GET_ROOT && header->size == sizeof(*header)) {
			int error = macho_io_providers_init();

			if (error)
				return macho_rpc_error(ipc, rpc, header->id,
						       macho_io_registry_error(error));
			return macho_io_port_reply(ipc, rpc, header->id, MACHO_PORT_IO_ROOT, 0);
		}
		if (header->id == MIG_IO_MATCH_BINARY || header->id == MIG_IO_MATCH_SERVICES_BINARY)
			return macho_io_match(ipc, rpc, header->id, header->size);
		if (header->id == MIG_IO_MATCH_SERVICES_OOL)
			return macho_io_service_get_matching_services_ool(ipc, rpc, header->size);
		if (header->id == MIG_IO_MATCH_SERVICE_OOL)
			return macho_io_service_get_matching_service_ool(ipc, rpc, header->size);
		if (header->id == MIG_IO_MATCH_NOTIFICATION_BINARY)
			return macho_io_match_notification(ipc, rpc, header->size);
		if (header->id == MIG_IO_ADD_NOTIFICATION_OOL)
			return macho_io_service_add_notification_ool(ipc, rpc, header->size);
		if (header->id == MIG_IO_ADD_NOTIFICATION_OOL_64)
			return macho_io_service_add_notification_ool_64(ipc, rpc, header->size);
		if (header->id == MIG_IO_GET_SUPERCLASS)
			return macho_io_get_superclass(ipc, rpc, header->size);
		if (header->id != MIG_IO_SERVER_VERSION || header->size != sizeof(*header))
			return MACH_SEND_INVALID_HEADER;
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	if (kind == MACHO_PORT_IO_REGISTRY_ITERATOR)
		return macho_io_registry_iterate(ipc, rpc, header->id, header->size);
	if (kind == MACHO_PORT_IO_DT_ITERATOR)
		return macho_io_dt_iterate(ipc, rpc, header->id, header->size);
	if (kind == MACHO_PORT_IO_POINTER_ITERATOR || kind == MACHO_PORT_IO_HID_SERVICE_ITERATOR)
		return macho_io_pointer_iterator(ipc, rpc, header->id, header->size);
	if (kind == MACHO_PORT_IO_MEDIA_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_MEDIA_DEVICE_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_PARTITION_SCHEME_MATCH_ITERATOR)
		return macho_io_media_iterator(ipc, rpc, header->id, header->size, kind);
	if (kind == MACHO_PORT_IO_HID_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_BLUETOOTH_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_LIFS_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_NVRAM_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_GPU_WRANGLER_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_RESOURCES_MATCH_ITERATOR ||
	    kind == MACHO_PORT_IO_SURFACE_MATCH_ITERATOR)
		return macho_io_singleton_match_iterator(ipc, rpc, header->id, header->size, kind);
	if (kind == MACHO_PORT_IO_EMPTY_SERVICE_NOTIFICATION)
		return macho_io_empty_service_notification(ipc, rpc, header->id, header->size);
	if ((kind == MACHO_PORT_IO_ITERATOR || kind == MACHO_PORT_IO_PM_MATCH_ITERATOR) &&
	    header->id == MIG_IO_ITERATOR_NEXT)
		return macho_io_iterator_next(ipc, rpc, header->size);
	if (kind == MACHO_PORT_IO_FB_CHILD_ITERATOR)
		return macho_io_child_iterator_method(ipc, rpc, header->id, header->size, cookie);
	if (kind == MACHO_PORT_IO_NETWORK_STACK_CLIENT) {
		switch (header->id) {
		case MIG_IO_CLOSE:
			return macho_io_close(ipc, rpc, header->size);
		case MIG_IO_CONNECT_SET_PROPERTIES:
		case MIG_IO_SET_PROPERTIES:
			return macho_io_set_properties(ipc, rpc, header, kind);
		case MIG_IO_CONNECT_METHOD:
			return macho_io_network_stack_method(ipc, rpc, header->size);
		default:
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		}
	}
	if (kind == MACHO_PORT_IO_LIFS_CLIENT) {
		switch (header->id) {
		case MIG_IO_CLOSE:
			return macho_io_close(ipc, rpc, header->size);
		case MIG_IO_CONNECT_METHOD:
			return macho_io_lifs_method(ipc, rpc, header->size);
		case MIG_IO_SET_NOTIFICATION_PORT:
			return macho_io_hid_set_notification_port(ipc, rpc, header->size, kind);
		default:
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		}
	}
	if (kind == MACHO_PORT_IO_BLUETOOTH_CLIENT) {
		switch (header->id) {
		case MIG_IO_CLOSE:
			return macho_io_close(ipc, rpc, header->size);
		case MIG_IO_MAP_MEMORY:
			return macho_io_bluetooth_map(ipc, rpc, header->size);
		case MIG_IO_UNMAP_MEMORY:
			return macho_io_bluetooth_unmap(ipc, rpc, header->size);
		case MIG_IO_SET_NOTIFICATION_PORT:
			return macho_io_hid_set_notification_port(ipc, rpc, header->size, kind);
		case MIG_IO_CONNECT_METHOD:
			return macho_io_driver_method(ipc, rpc, header, kind);
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (kind == MACHO_PORT_IO_PM_USER_CLIENT || kind == MACHO_PORT_IO_SURFACE_USER_CLIENT ||
	    kind == MACHO_PORT_IO_HID_PARAM_CLIENT) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_SET_NOTIFICATION_PORT &&
		    kind == MACHO_PORT_IO_PM_USER_CLIENT)
			return macho_io_uc_set_notification_port(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD && kind == MACHO_PORT_IO_PM_USER_CLIENT)
			return macho_io_pm_method(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD && kind == MACHO_PORT_IO_SURFACE_USER_CLIENT)
			return macho_io_surface_method(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_ASYNC_METHOD && kind == MACHO_PORT_IO_SURFACE_USER_CLIENT)
			return macho_io_surface_async_method(ipc, rpc, header->id, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD ||
		    kind == MACHO_PORT_IO_PM_USER_CLIENT)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		return MACH_SEND_INVALID_DEST;
	}
	if (kind == MACHO_PORT_IO_ACCELERATION_CLIENT) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_accel_method(ipc, rpc, header->size);
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
	}
	if (kind == MACHO_PORT_IO_GPU_WRANGLER_CONNECTION) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_CONNECT_METHOD)
			return macho_io_gpu_wrangler_method(ipc, rpc, header->size);
		return MACH_SEND_INVALID_DEST;
	}
	if (kind == MACHO_PORT_IO_HID_CONNECTION || kind == MACHO_PORT_IO_POINTER_CONNECTION) {
		if (kind == MACHO_PORT_IO_POINTER_CONNECTION ?
		    !darwin_mm_ro(current->mm)->hid_event_service_access :
		    !darwin_mm_ro(current->mm)->hid_server_access)
			return MACH_SEND_INVALID_DEST;
		switch (header->id) {
		case MIG_IO_CLOSE:
			return macho_io_close(ipc, rpc, header->size);
		case MIG_IO_MAP_MEMORY:
			return macho_io_hid_map(ipc, rpc, header->size, kind);
		case MIG_IO_UNMAP_MEMORY:
			return macho_io_hid_unmap(ipc, rpc, header->size, kind);
		case MIG_IO_CONNECT_METHOD:
			return macho_io_hid_method(ipc, rpc, header->size, kind);
		case MIG_IO_SET_NOTIFICATION_PORT:
			return macho_io_hid_set_notification_port(ipc, rpc, header->size, kind);
		default:
			return MACH_SEND_INVALID_DEST;
		}
	}
	if (kind == MACHO_PORT_IO_CONNECTION && cookie) {
		if (header->id == MIG_IO_CLOSE)
			return macho_io_close(ipc, rpc, header->size);
		if (header->id == MIG_IO_MAP_MEMORY)
			return macho_io_map(ipc, rpc, header->size);
		if (header->id == MIG_IO_UNMAP_MEMORY)
			return macho_io_unmap(ipc, rpc, header->size);
		if (header->id == MIG_IO_SET_NOTIFICATION_PORT)
			return macho_io_hid_set_notification_port(ipc, rpc, header->size, kind);
		if (header->id != MIG_IO_CONNECT_METHOD)
			return MACH_SEND_INVALID_DEST;
		if (!macho_fb_snapshot(cookie, &fb))
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
		return macho_io_method(ipc, rpc, &fb, header->size);
	}
	if (!macho_io_registry_port(kind))
		return service ? macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED) :
			MACH_SEND_INVALID_DEST;
	if (kind == MACHO_PORT_IO_MEDIA &&
	    !macho_io_find_media_cookie_ext(cookie, &media, true))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if (kind == MACHO_PORT_IO_MEDIA_DEVICE &&
	    (!macho_io_find_media_cookie(cookie, &media) || !media.whole))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if (kind == MACHO_PORT_IO_PARTITION_SCHEME &&
	    (!macho_io_find_media_cookie(cookie, &media) || !media.whole || !media.has_gpt))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if ((kind == MACHO_PORT_IO_FB || kind == MACHO_PORT_IO_FB_DISPLAY) &&
	    (!cookie || !macho_fb_snapshot(cookie, &fb)))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if (kind == MACHO_PORT_IO_POINTER_SERVICE && !macho_hid_service_get(cookie, &pointer))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if (kind == MACHO_PORT_IO_HID_SYSTEM && !macho_hid_available())
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	if (!macho_io_resource_present(kind))
		return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_NO_DEVICE);
	switch (header->id) {
	case MIG_IO_SET_PROPERTIES:
		return macho_io_set_properties(ipc, rpc, header, kind);
	case MIG_IO_GET_CHILD_ITERATOR:
	case MIG_IO_GET_PARENT_ITERATOR:
	case MIG_IO_CREATE_ENTRY_ITERATOR:
		return macho_io_child_iterator(ipc, rpc, header->id, header->size, kind, cookie);
	case MIG_IO_OPEN_EXTENDED:
		if (!service && (kind == MACHO_PORT_IO_ROOT || kind == MACHO_PORT_IO_SERVICE))
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		return macho_io_open(ipc, rpc, kind, service,
				     kind == MACHO_PORT_IO_FB ? &fb : NULL,
				     cookie, header->size);
	case MIG_IO_PROPERTY_BINARY:
	case MIG_IO_PROPERTIES_BINARY:
		if (kind == MACHO_PORT_IO_MEDIA || kind == MACHO_PORT_IO_MEDIA_DEVICE ||
		    kind == MACHO_PORT_IO_PARTITION_SCHEME)
			return macho_io_media_properties(ipc, rpc, header->id, header->size, kind, &media);
		return macho_io_properties(ipc, rpc, header->id, header->size, kind,
					   (kind == MACHO_PORT_IO_FB ||
					    kind == MACHO_PORT_IO_FB_DISPLAY) ? &fb : NULL,
					   kind == MACHO_PORT_IO_POINTER_SERVICE ? &pointer : NULL);
	case MIG_IO_MATCH_PROPERTY_TABLE_BIN:
		if (kind == MACHO_PORT_IO_ROOT || macho_io_dt_only(kind))
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		return macho_io_match_property_table(ipc, rpc, header->size, kind, cookie,
						     (kind == MACHO_PORT_IO_FB ||
						      kind == MACHO_PORT_IO_FB_DISPLAY) ? &fb : NULL,
						     kind == MACHO_PORT_IO_POINTER_SERVICE ? &pointer : NULL,
						     (kind == MACHO_PORT_IO_MEDIA ||
						      kind == MACHO_PORT_IO_MEDIA_DEVICE ||
						      kind == MACHO_PORT_IO_PARTITION_SCHEME) ?
						     &media : NULL);
	case MIG_IO_ADD_INTEREST_NOTIFICATION:
		if (kind != MACHO_PORT_IO_DISPLAY_WRANGLER &&
		    kind != MACHO_PORT_IO_GPU_WRANGLER && kind != MACHO_PORT_IO_POINTER_SERVICE &&
		    kind != MACHO_PORT_IO_MEDIA && kind != MACHO_PORT_IO_MEDIA_DEVICE &&
		    kind != MACHO_PORT_IO_PLATFORM && kind != MACHO_PORT_IO_ROOT &&
		    kind != MACHO_PORT_IO_NETWORK_STACK &&
		    kind != MACHO_PORT_IO_PM_DOMAIN)
			return macho_rpc_error(ipc, rpc, header->id, MACHO_IO_UNSUPPORTED);
		return macho_io_add_interest(ipc, rpc, kind, header->size, service);
	default:
		return macho_io_metadata(ipc, rpc, header->id, header->size, kind, cookie,
					 (kind == MACHO_PORT_IO_FB || kind == MACHO_PORT_IO_FB_DISPLAY) ? &fb : NULL,
					 kind == MACHO_PORT_IO_POINTER_SERVICE ? &pointer : NULL,
					 (kind == MACHO_PORT_IO_MEDIA ||
					  kind == MACHO_PORT_IO_MEDIA_DEVICE ||
					  kind == MACHO_PORT_IO_PARTITION_SCHEME) ?
					 &media : NULL);
	}
}
