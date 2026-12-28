// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Dynamic AppleAPFS container and volume subsystem (AppleAPFSContainerScheme,
 * AppleAPFSMedia, AppleAPFSContainer, AppleAPFSVolume, AppleAPFSUserClient,
 * virtual /dev/diskCsV block nodes, tmpfs-backed Darwin "apfs" VFS mounts,
 * and physical-store persistence across disk-image detach/reattach).
 */

#include <crypto/sha2.h>
#include <linux/atomic.h>
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/crc32.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/gfp.h>
#include <linux/idr.h>
#include <linux/kdev_t.h>
#include <linux/list.h>
#include <linux/macho_apfs.h>
#include <linux/macho_disk.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_fs.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/unaligned.h>
#include <linux/user_namespace.h>
#include <linux/uuid.h>
#include <linux/vmalloc.h>
#include <linux/xattr.h>
#include <uapi/linux/mount.h>

#include "internal.h"
#include "macho_aks.h"
#include "macho_ioregistry.h"
#include "macho_ipc_internal.h"

/* IOKit IOReturn codes. */
#define APFS_IORETURN_SUCCESS		0x00000000U
#define APFS_IORETURN_ERROR		0xe00002bcU
#define APFS_IORETURN_NO_MEMORY		0xe00002bdU
#define APFS_IORETURN_NO_SPACE		0xe00002beU
#define APFS_IORETURN_NO_DEVICE		0xe00002c0U
#define APFS_IORETURN_NOT_PRIVILEGED	0xe00002c1U
#define APFS_IORETURN_BAD_ARGUMENT	0xe00002c2U
#define APFS_IORETURN_UNSUPPORTED	0xe00002c7U
#define APFS_IORETURN_VM_ERROR		0xe00002c8U
#define APFS_IORETURN_NOT_OPEN		0xe00002cdU
#define APFS_IORETURN_NOT_WRITABLE	0xe00002ceU
#define APFS_IORETURN_NOT_FOUND		0xe00002f0U

/* Public APFS on-disk constants. */
#define APFS_NX_MAGIC			0x4253584eU /* 'BSXN' */
#define APFS_VOL_MAGIC			0x42535041U /* 'BSPA' */
#define APFS_OBJ_TYPE_NX_SUPERBLOCK	0x0001U
#define APFS_OBJ_TYPE_FS		0x000dU
#define APFS_OBJ_TYPE_MASK		0xffffU
#define APFS_DEFAULT_BLOCK_SIZE		4096U
#define APFS_MAX_VOLUMES		100U
#define APFS_MINORS_PER_UNIT		128U

/* OSSerializeBinary tags matching macho_ioregistry.c. */
#define APFS_SER_MAGIC			0xd3U
#define APFS_SER_DICT			0x01000000U
#define APFS_SER_ARRAY			0x02000000U
#define APFS_SER_NUMBER			0x04000000U
#define APFS_SER_SYMBOL			0x08000000U
#define APFS_SER_STRING			0x09000000U
#define APFS_SER_BOOL			0x0b000000U
#define APFS_SER_END			0x80000000U
#define APFS_SER_LEN_MASK		0x00ffffffU

#define APFS_IO_STRUCT_INBAND_MAX	4096U
#define APFS_IO_OOL_INPUT_MAX		SZ_64K

/* Physical-store persistence format across disk-image detach/reattach. */
#define APFS_PERSIST_MAGIC		"DOLAPFSPERSIST1"
#define APFS_PERSIST_VERSION		1U
#define APFS_PERSIST_MAX_BYTES		SZ_128M

#define APFS_ENT_DIR			1U
#define APFS_ENT_REG			2U
#define APFS_ENT_LNK			3U

struct apfs_persist_hdr {
	char magic[16];
	u8 nx_uuid[16];
	__le32 version;
	__le32 vol_count;
	__le64 payload_bytes;
	__le32 payload_crc32;
	u8 reserved[12];
} __packed;

static_assert(sizeof(struct apfs_persist_hdr) == 64);

struct apfs_persist_vol_rec {
	__le32 fs_index;
	__le16 role;
	u8 case_sensitive;
	u8 has_vol_group;
	u8 uuid[16];
	u8 vol_group_uuid[16];
	char name[256];
	__le32 root_mode;
	__le32 root_uid;
	__le32 root_gid;
	__le32 root_bsd_flags;
	__le32 root_xattr_count;
	__le32 entry_count;
} __packed;

struct apfs_persist_ent_rec {
	u8 kind;
	u8 reserved[3];
	__le16 path_len;
	__le16 xattr_count;
	__le32 mode;
	__le32 uid;
	__le32 gid;
	__le32 bsd_flags;
	__le64 mtime_sec;
	__le32 mtime_nsec;
	__le32 pad;
	__le64 data_len;
} __packed;

struct apfs_persist_xattr_rec {
	__le16 name_len;
	__le16 reserved;
	__le32 val_len;
} __packed;

/*
 * Dynamic OSSerializeBinary builder.
 */
struct apfs_ser_frame {
	u32 hdr_word;
	u32 last_val_word;
	u32 count;
};

struct apfs_ser_buf {
	u32 *words;
	u32 len;
	u32 cap;
	bool oom;
	u32 depth;
	struct apfs_ser_frame stack[8];
};

static void apfs_ser_init(struct apfs_ser_buf *b)
{
	memset(b, 0, sizeof(*b));
	b->cap = 128;
	b->words = kmalloc_array(b->cap, sizeof(u32), GFP_KERNEL);
	if (!b->words) {
		b->cap = 0;
		b->oom = true;
		return;
	}
	b->words[b->len++] = APFS_SER_MAGIC;
}

static void apfs_ser_free(struct apfs_ser_buf *b)
{
	kfree(b->words);
	b->words = NULL;
	b->len = 0;
	b->cap = 0;
}

static inline size_t apfs_ser_bytes(const struct apfs_ser_buf *b)
{
	return (size_t)b->len * sizeof(u32);
}

static inline bool apfs_ser_ok(const struct apfs_ser_buf *b)
{
	return !b->oom && b->words && b->depth == 0 && b->len > 1;
}

static bool apfs_ser_reserve(struct apfs_ser_buf *b, u32 extra)
{
	u32 need, new_cap;
	u32 *nw;

	if (b->oom)
		return false;
	if (check_add_overflow(b->len, extra, &need)) {
		b->oom = true;
		return false;
	}
	if (need <= b->cap)
		return true;
	new_cap = max_t(u32, need, b->cap ? b->cap * 2 : 128);
	nw = krealloc_array(b->words, new_cap, sizeof(u32), GFP_KERNEL);
	if (!nw) {
		b->oom = true;
		return false;
	}
	b->words = nw;
	b->cap = new_cap;
	return true;
}

static u32 apfs_ser_emit_word(struct apfs_ser_buf *b, u32 w)
{
	u32 idx;

	if (!apfs_ser_reserve(b, 1))
		return 0;
	idx = b->len;
	b->words[b->len++] = w;
	return idx;
}

static u32 apfs_ser_emit_bytes(struct apfs_ser_buf *b, u32 tag_and_len,
			       const void *src, size_t byte_len,
			       bool nul_terminate)
{
	size_t total_bytes = byte_len + (nul_terminate ? 1 : 0);
	u32 data_words = (u32)DIV_ROUND_UP(total_bytes, sizeof(u32));
	u32 hdr_idx;
	u8 *dst;

	if (!apfs_ser_reserve(b, 1 + data_words))
		return 0;
	hdr_idx = b->len;
	b->words[b->len++] = tag_and_len;
	if (data_words) {
		b->words[b->len + data_words - 1] = 0;
		dst = (u8 *)&b->words[b->len];
		if (byte_len)
			memcpy(dst, src, byte_len);
		if (nul_terminate)
			dst[byte_len] = '\0';
		b->len += data_words;
	}
	return hdr_idx;
}

static void apfs_ser_note_value(struct apfs_ser_buf *b, u32 val_hdr_idx)
{
	if (!b->oom && b->depth > 0) {
		struct apfs_ser_frame *f = &b->stack[b->depth - 1];

		f->last_val_word = val_hdr_idx;
		f->count++;
	}
}

static void apfs_ser_emit_key(struct apfs_ser_buf *b, const char *key)
{
	size_t klen = strlen(key);

	if (klen + 1 > APFS_SER_LEN_MASK) {
		b->oom = true;
		return;
	}
	(void)apfs_ser_emit_bytes(b, APFS_SER_SYMBOL | (u32)(klen + 1),
				  key, klen, true);
}

static void apfs_ser_dict_begin(struct apfs_ser_buf *b, const char *key)
{
	u32 idx;

	if (b->oom || b->depth >= ARRAY_SIZE(b->stack)) {
		b->oom = true;
		return;
	}
	if (key)
		apfs_ser_emit_key(b, key);
	idx = apfs_ser_emit_word(b, APFS_SER_DICT);
	if (b->oom)
		return;
	b->stack[b->depth++] = (struct apfs_ser_frame) {
		.hdr_word = idx,
	};
}

static void apfs_ser_dict_end(struct apfs_ser_buf *b)
{
	struct apfs_ser_frame f;

	if (b->oom || b->depth == 0) {
		b->oom = true;
		return;
	}
	f = b->stack[--b->depth];
	b->words[f.hdr_word] = APFS_SER_DICT | (f.count & APFS_SER_LEN_MASK);
	if (f.count > 0)
		b->words[f.last_val_word] |= APFS_SER_END;
	if (b->depth == 0)
		b->words[f.hdr_word] |= APFS_SER_END;
	else
		apfs_ser_note_value(b, f.hdr_word);
}

static void apfs_ser_add_str(struct apfs_ser_buf *b, const char *key,
			     const char *val)
{
	size_t vlen = val ? strlen(val) : 0;
	u32 idx;

	if (vlen > APFS_SER_LEN_MASK) {
		b->oom = true;
		return;
	}
	apfs_ser_emit_key(b, key);
	idx = apfs_ser_emit_bytes(b, APFS_SER_STRING | (u32)vlen,
				  val ?: "", vlen, false);
	apfs_ser_note_value(b, idx);
}

static void apfs_ser_add_bool(struct apfs_ser_buf *b, const char *key, bool val)
{
	u32 idx;

	apfs_ser_emit_key(b, key);
	idx = apfs_ser_emit_word(b, APFS_SER_BOOL | (val ? 1U : 0U));
	apfs_ser_note_value(b, idx);
}

static void apfs_ser_add_num(struct apfs_ser_buf *b, const char *key, u64 val,
			     u32 bit_width)
{
	__le64 raw = cpu_to_le64(val);
	u32 idx;

	if (bit_width != 16 && bit_width != 32 && bit_width != 64) {
		b->oom = true;
		return;
	}
	apfs_ser_emit_key(b, key);
	idx = apfs_ser_emit_word(b, APFS_SER_NUMBER | bit_width);
	(void)apfs_ser_emit_word(b, lower_32_bits(le64_to_cpu(raw)));
	(void)apfs_ser_emit_word(b, upper_32_bits(le64_to_cpu(raw)));
	apfs_ser_note_value(b, idx);
}

static void apfs_ser_add_role_array(struct apfs_ser_buf *b, u16 role)
{
	static const struct {
		u16 bit;
		const char *name;
	} roles[] = {
		{ 0x0001, "System" },
		{ 0x0002, "User" },
		{ 0x0004, "Recovery" },
		{ 0x0008, "VM" },
		{ 0x0010, "Preboot" },
		{ 0x0020, "Installer" },
		{ 0x0040, "Data" },
		{ 0x0080, "Baseband" },
		{ 0x0100, "Update" },
		{ 0x0200, "XART" },
		{ 0x0240, "Hardware" },
		{ 0x0280, "Backup" },
		{ 0x0340, "Enterprise" },
	};
	const char *matched[16];
	u32 count = 0, arr_idx, last_idx = 0;

	for (size_t i = 0; i < ARRAY_SIZE(roles) && count < ARRAY_SIZE(matched); i++) {
		if (roles[i].bit < 0x0200) {
			if ((role & 0x01ffU) == roles[i].bit)
				matched[count++] = roles[i].name;
		} else if (role == roles[i].bit) {
			matched[count++] = roles[i].name;
		}
	}

	apfs_ser_emit_key(b, "Role");
	arr_idx = apfs_ser_emit_word(b, APFS_SER_ARRAY | count);
	for (u32 i = 0; i < count; i++) {
		size_t slen = strlen(matched[i]);

		last_idx = apfs_ser_emit_bytes(b, APFS_SER_STRING | (u32)slen,
					       matched[i], slen, false);
	}
	if (!b->oom && count > 0)
		b->words[last_idx] |= APFS_SER_END;
	apfs_ser_note_value(b, arr_idx);
}

/*
 * Class chains & superclass helper.
 */
static const char * const apfs_scheme_classes[] = {
	"AppleAPFSContainerScheme", "IOPartitionScheme", "IOStorage",
	"IOService", "IORegistryEntry", "OSObject",
};

static const char * const apfs_media_classes[] = {
	"AppleAPFSMedia", "IOMedia", "IOStorage", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const apfs_container_classes[] = {
	"AppleAPFSContainer", "IOStorage", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const apfs_volume_classes[] = {
	"AppleAPFSVolume", "IOMedia", "IOStorage", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const apfs_uc_classes[] = {
	"AppleAPFSUserClient", "IOUserClient", "IOService",
	"IORegistryEntry", "OSObject",
};

const char *macho_apfs_class_superclass(const char *class_name)
{
	static const struct {
		const char *name;
		const char *super;
	} table[] = {
		{ "AppleAPFSContainerScheme", "IOPartitionScheme" },
		{ "AppleAPFSMedia", "IOMedia" },
		{ "AppleAPFSContainer", "IOStorage" },
		{ "AppleAPFSVolume", "IOMedia" },
		{ "AppleAPFSUserClient", "IOUserClient" },
	};

	if (!class_name)
		return NULL;
	for (size_t i = 0; i < ARRAY_SIZE(table); i++)
		if (!strcmp(class_name, table[i].name))
			return table[i].super;
	return NULL;
}

/*
 * Core data structures.
 */
struct apfs_container;

struct apfs_disk_priv {
	struct apfs_container *container;
	bool is_container_media;
	u32 fs_index;
};

#define APFS_MAX_UNLOCK_RECORDS		32U
#define APFS_MAX_UNLOCK_BLOB_LEN	512U
#define APFS_UNLOCK_KIND_RECORD		3U
#define APFS_UNLOCK_KIND_HINT		4U
#define APFS_UNLOCK_PERSIST_MAGIC	"DOLAPFSUNLOCKV1"
#define APFS_UNLOCK_PERSIST_VERSION	1U

struct apfs_unlock_entry {
	bool in_use;
	u16 kind;
	u16 blob_len;
	u8 uuid[16];
	u8 blob[APFS_MAX_UNLOCK_BLOB_LEN];
};

struct apfs_unlock_store {
	bool user_protected;
	struct apfs_unlock_entry entries[APFS_MAX_UNLOCK_RECORDS];
};

struct apfs_volume {
	bool present;
	bool is_native;
	u32 on_disk_vol_nr;
	bool encrypted;
	bool sealed;
	bool rw_capable;
	u32 fs_index;
	u16 role;
	bool case_sensitive;
	u8 uuid_raw[16];
	char uuid_str[37];
	u8 vol_group_raw[16];
	char vol_group_str[37];
	char name[256];
	u64 reserve_bytes;
	u64 quota_bytes;
	u64 used_bytes_est;

	int minor_slot;
	struct gendisk *disk;
	struct apfs_disk_priv disk_priv;
	bool devnodes_created;
	char bsd_name[32];
	char dev_path[40];

	struct vfsmount *kern_mnt;
	dev_t mounted_s_dev;
	atomic_t mount_count;
	struct macho_io_service *vol_svc;
	struct apfs_unlock_store unlock;
};

struct apfs_container {
	refcount_t refs;
	struct list_head node;
	struct mutex lock;

	u64 store_key;
	u64 device_entry_id;
	u64 container_entry_id;
	int bsd_unit;
	int media_minor_slot;

	u32 block_size;
	u64 block_count;
	u64 size_bytes;
	u64 xp_data_end_block;
	u8 nx_uuid_raw[16];
	char nx_uuid_str[37];
	char phys_uuid_str[37];
	u8 nxsb_snapshot[APFS_DEFAULT_BLOCK_SIZE];

	struct path dev_dir;
	dev_t store_devt;
	dev_t ext_io_devt;
	u32 bsd_uid;
	u32 bsd_gid;
	u32 bsd_mode;
	bool writable;
	bool removable;
	bool is_ram_disk;
	bool is_native_container;
	bool is_external_bdev;
	bool terminated;

	bool (*read_store)(void *ctx, u64 offset, void *dst, size_t len);
	bool (*write_store)(void *ctx, u64 offset, const void *src, size_t len);
	void *io_ctx;

	struct gendisk *media_disk;
	struct apfs_disk_priv media_disk_priv;
	bool media_devnodes_created;

	struct macho_io_service *scheme_svc;
	struct macho_io_service *media_svc;
	struct macho_io_service *container_svc;

	u32 volume_count;
	struct apfs_volume *volumes[APFS_MAX_VOLUMES];
};

struct apfs_user_client {
	refcount_t refs;
	atomic_t closed;
	bool is_boot_container;
	struct list_head global_node;
	struct mm_struct *owner_mm;
	struct apfs_container *container;
	struct macho_io_service *provider_svc;
	struct macho_io_service *uc_svc;
};

static DEFINE_MUTEX(apfs_global_lock);
static LIST_HEAD(apfs_containers);
static LIST_HEAD(apfs_clients);
static DEFINE_IDA(apfs_minor_ida);
static int apfs_blk_major;

static const struct block_device_operations apfs_bdev_ops;
static void apfs_persist_flush_locked(struct apfs_container *c);
static bool apfs_persist_try_restore_locked(struct apfs_container *c);

static void apfs_format_uuid_upper(const u8 uuid[16], char out[37])
{
	snprintf(out, 37,
		 "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		 uuid[0], uuid[1], uuid[2], uuid[3],
		 uuid[4], uuid[5], uuid[6], uuid[7],
		 uuid[8], uuid[9], uuid[10], uuid[11],
		 uuid[12], uuid[13], uuid[14], uuid[15]);
}

static void apfs_derive_phys_uuid(const u8 nx_uuid[16], char out[37])
{
	static const char tag[] = "AppleAPFSPhysicalStore";
	u8 digest[SHA256_DIGEST_SIZE];

	hmac_sha256_usingrawkey(nx_uuid, 16, (const u8 *)tag, strlen(tag), digest);
	digest[6] = (digest[6] & 0x0fU) | 0x50U;
	digest[8] = (digest[8] & 0x3fU) | 0x80U;
	apfs_format_uuid_upper(digest, out);
	memzero_explicit(digest, sizeof(digest));
}

static inline bool apfs_enter_internal_vfs(struct darwin_task **out_dt)
{
	struct darwin_task *dt = current->mm ? darwin_task(current) : NULL;
	bool saved = false;

	*out_dt = dt;
	if (dt) {
		saved = READ_ONCE(dt->sandbox_internal_lookup);
		WRITE_ONCE(dt->sandbox_internal_lookup, true);
	}
	return saved;
}

static inline void apfs_exit_internal_vfs(struct darwin_task *dt, bool saved)
{
	if (dt)
		WRITE_ONCE(dt->sandbox_internal_lookup, saved);
}

static struct apfs_container *apfs_container_get(struct apfs_container *c)
{
	if (c)
		refcount_inc(&c->refs);
	return c;
}

static void apfs_container_put(struct apfs_container *c)
{
	if (!c || !refcount_dec_and_test(&c->refs))
		return;

	if (c->bsd_unit >= 1)
		macho_diskimage_free_bsd_unit(c->bsd_unit);
	if (c->media_minor_slot >= 0)
		ida_free(&apfs_minor_ida, c->media_minor_slot);
	if (c->dev_dir.dentry)
		path_put(&c->dev_dir);

	if (c->container_svc)
		macho_io_service_put(c->container_svc);
	if (c->media_svc)
		macho_io_service_put(c->media_svc);
	if (c->scheme_svc)
		macho_io_service_put(c->scheme_svc);

	kfree(c);
}

static struct apfs_user_client *apfs_uc_get(struct apfs_user_client *uc)
{
	if (uc)
		refcount_inc(&uc->refs);
	return uc;
}

static void apfs_uc_put(struct apfs_user_client *uc)
{
	if (!uc || !refcount_dec_and_test(&uc->refs))
		return;
	if (uc->uc_svc)
		macho_io_service_put(uc->uc_svc);
	if (uc->provider_svc)
		macho_io_service_put(uc->provider_svc);
	if (uc->container)
		apfs_container_put(uc->container);
	if (uc->owner_mm)
		mmdrop(uc->owner_mm);
	kfree(uc);
}

static void apfs_uc_kobject_release(void *object)
{
	struct apfs_user_client *uc = object;

	if (!uc)
		return;
	if (atomic_xchg(&uc->closed, 1) == 0) {
		scoped_guard(mutex, &apfs_global_lock) {
			if (!list_empty(&uc->global_node))
				list_del_init(&uc->global_node);
		}
		if (uc->uc_svc)
			macho_io_service_terminate(uc->uc_svc);
	}
	apfs_uc_put(uc);
}

/*
 * Virtual block-device operations for AppleAPFSMedia (diskC) and
 * AppleAPFSVolume (diskCsV).
 */
static int apfs_ensure_blk_major(void)
{
	int major;

	if (likely(READ_ONCE(apfs_blk_major) > 0))
		return READ_ONCE(apfs_blk_major);

	guard(mutex)(&apfs_global_lock);
	if (apfs_blk_major > 0)
		return apfs_blk_major;
	major = register_blkdev(0, "macho-apfs");
	if (major < 0)
		return major;
	WRITE_ONCE(apfs_blk_major, major);
	return major;
}

static void apfs_submit_bio(struct bio *bio)
{
	struct apfs_disk_priv *priv = bio->bi_bdev->bd_disk->private_data;
	struct apfs_container *c = priv ? priv->container : NULL;
	u64 pos = (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT;
	struct bio_vec bvec;
	struct bvec_iter iter;

	if (!c || READ_ONCE(c->terminated)) {
		bio_io_error(bio);
		return;
	}

	switch (bio_op(bio)) {
	case REQ_OP_READ:
		bio_for_each_segment(bvec, bio, iter) {
			u8 *dst = bvec_virt(&bvec);
			size_t len = bvec.bv_len;

			memset(dst, 0, len);
			if (priv->is_container_media &&
			    pos < sizeof(c->nxsb_snapshot)) {
				size_t avail = sizeof(c->nxsb_snapshot) - (size_t)pos;
				size_t copy = min(len, avail);

				memcpy(dst, c->nxsb_snapshot + pos, copy);
			}
			pos += len;
		}
		bio_endio(bio);
		return;
	case REQ_OP_WRITE:
	case REQ_OP_FLUSH:
	case REQ_OP_DISCARD:
	case REQ_OP_WRITE_ZEROES:
		if (!c->writable) {
			bio_io_error(bio);
			return;
		}
		bio_endio(bio);
		return;
	default:
		bio->bi_status = BLK_STS_NOTSUPP;
		bio_endio(bio);
		return;
	}
}

static int apfs_bdev_ioctl(struct block_device *bdev, blk_mode_t mode,
			   unsigned int cmd, unsigned long arg)
{
	if (cmd == MACHO_APFS_IOCTL_MAGIC)
		return put_user((u32)MACHO_APFS_IOCTL_MAGIC, (u32 __user *)arg);
	return -ENOTTY;
}

static const struct block_device_operations apfs_bdev_ops = {
	.owner = THIS_MODULE,
	.submit_bio = apfs_submit_bio,
	.ioctl = apfs_bdev_ioctl,
};

bool macho_apfs_is_gendisk(const struct gendisk *disk)
{
	return disk && disk->fops == &apfs_bdev_ops;
}

bool macho_apfs_is_bdev(const struct block_device *bdev)
{
	return bdev && macho_apfs_is_gendisk(bdev->bd_disk);
}

static struct gendisk *apfs_create_virtual_disk(struct apfs_container *c,
						struct apfs_disk_priv *priv,
						bool disk_writable,
						int *out_minor_slot)
{
	struct queue_limits lim = {
		.logical_block_size = c->block_size,
		.physical_block_size = c->block_size,
		.io_min = c->block_size,
		.max_hw_discard_sectors = UINT_MAX >> SECTOR_SHIFT,
		.max_discard_segments = 1,
		.discard_granularity = c->block_size,
		.features = BLK_FEAT_SYNCHRONOUS | BLK_FEAT_NOWAIT,
	};
	struct gendisk *disk;
	int major, slot, err;

	*out_minor_slot = -1;
	major = apfs_ensure_blk_major();
	if (major < 0)
		return ERR_PTR(major);

	slot = ida_alloc_range(&apfs_minor_ida, 0, (1 << MINORBITS) - 2,
			       GFP_KERNEL);
	if (slot < 0)
		return ERR_PTR(slot);

	disk = blk_alloc_disk(&lim, NUMA_NO_NODE);
	if (IS_ERR(disk)) {
		ida_free(&apfs_minor_ida, slot);
		return disk;
	}

	disk->major = major;
	disk->first_minor = slot;
	disk->minors = 1;
	disk->flags |= GENHD_FL_NO_PART;
	disk->fops = &apfs_bdev_ops;
	disk->private_data = priv;
	if (priv->is_container_media)
		snprintf(disk->disk_name, sizeof(disk->disk_name),
			 "apfsc%d", c->bsd_unit);
	else
		snprintf(disk->disk_name, sizeof(disk->disk_name),
			 "apfsv%ds%u", c->bsd_unit, priv->fs_index + 1);
	set_capacity(disk, c->size_bytes >> SECTOR_SHIFT);
	set_disk_ro(disk, !disk_writable);

	err = add_disk(disk);
	if (err) {
		put_disk(disk);
		ida_free(&apfs_minor_ida, slot);
		return ERR_PTR(err);
	}
	*out_minor_slot = slot;
	return disk;
}

/*
 * IORegistry property builders for AppleAPFSMedia, AppleAPFSContainer,
 * and AppleAPFSVolume.
 */
static int apfs_build_media_props(const struct apfs_container *c,
				  struct apfs_ser_buf *b)
{
	dev_t devt = disk_devt(c->media_disk);
	char bsd_name[24];

	snprintf(bsd_name, sizeof(bsd_name), "disk%d", c->bsd_unit);

	apfs_ser_init(b);
	apfs_ser_dict_begin(b, NULL);
	apfs_ser_add_str(b, "IOClass", "AppleAPFSMedia");
	apfs_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	apfs_ser_add_str(b, "BSD Name", bsd_name);
	apfs_ser_add_num(b, "BSD Unit", (u32)c->bsd_unit, 32);
	apfs_ser_add_num(b, "BSD Major", macho_dev_major(devt), 32);
	apfs_ser_add_num(b, "BSD Minor", macho_dev_minor(devt), 32);
	apfs_ser_add_num(b, "Base", 0, 64);
	apfs_ser_add_num(b, "Size", c->size_bytes, 64);
	apfs_ser_add_num(b, "Preferred Block Size", c->block_size, 64);
	apfs_ser_add_bool(b, "Whole", true);
	apfs_ser_add_bool(b, "Leaf", false);
	apfs_ser_add_bool(b, "Open", true);
	apfs_ser_add_bool(b, "Writable", c->writable);
	apfs_ser_add_bool(b, "Removable", c->removable);
	apfs_ser_add_bool(b, "Ejectable", false);
	apfs_ser_add_str(b, "Content", "EF57347C-0000-11AA-AA11-00306543ECAC");
	apfs_ser_add_str(b, "Content Hint", "EF57347C-0000-11AA-AA11-00306543ECAC");
	apfs_ser_add_str(b, "UUID", c->nx_uuid_str);
	apfs_ser_dict_end(b);
	return apfs_ser_ok(b) ? 0 : -ENOMEM;
}

static int apfs_build_container_props(const struct apfs_container *c,
				      struct apfs_ser_buf *b)
{
	apfs_ser_init(b);
	apfs_ser_dict_begin(b, NULL);
	apfs_ser_add_str(b, "IOClass", "AppleAPFSContainer");
	apfs_ser_add_str(b, "IOMatchCategory", "IOStorage");
	apfs_ser_add_str(b, "IOUserClientClass", "AppleAPFSUserClient");
	apfs_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	apfs_ser_add_str(b, "UUID", c->nx_uuid_str);
	apfs_ser_add_num(b, "Volumes", c->volume_count, 32);
	apfs_ser_dict_end(b);
	return apfs_ser_ok(b) ? 0 : -ENOMEM;
}

static void apfs_refresh_container_props_locked(struct apfs_container *c)
{
	struct apfs_ser_buf b;

	if (!c->container_svc || c->terminated)
		return;
	if (!apfs_build_container_props(c, &b))
		(void)macho_io_service_set_properties(c->container_svc,
						      b.words, apfs_ser_bytes(&b));
	apfs_ser_free(&b);
}

static int apfs_build_volume_props(const struct apfs_container *c,
				   const struct apfs_volume *v,
				   struct apfs_ser_buf *b)
{
	dev_t devt = disk_devt(v->disk);
	bool eff_writable = c->writable && (!v->is_native || v->rw_capable);

	apfs_ser_init(b);
	apfs_ser_dict_begin(b, NULL);
	apfs_ser_add_str(b, "IOClass", "AppleAPFSVolume");
	apfs_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	apfs_ser_add_str(b, "BSD Name", v->bsd_name);
	apfs_ser_add_num(b, "BSD Unit", (u32)c->bsd_unit, 32);
	apfs_ser_add_num(b, "BSD Major", macho_dev_major(devt), 32);
	apfs_ser_add_num(b, "BSD Minor", macho_dev_minor(devt), 32);
	apfs_ser_add_num(b, "Base", 0, 64);
	apfs_ser_add_num(b, "Size", c->size_bytes, 64);
	apfs_ser_add_num(b, "Preferred Block Size", c->block_size, 64);
	apfs_ser_add_bool(b, "Whole", false);
	apfs_ser_add_bool(b, "Leaf", true);
	apfs_ser_add_bool(b, "Open", atomic_read(&v->mount_count) > 0);
	apfs_ser_add_bool(b, "Writable", eff_writable);
	apfs_ser_add_bool(b, "Removable", c->removable);
	apfs_ser_add_bool(b, "Ejectable", false);
	apfs_ser_add_str(b, "Content", "41504653-0000-11AA-AA11-00306543ECAC");
	apfs_ser_add_str(b, "Content Hint", "41504653-0000-11AA-AA11-00306543ECAC");
	apfs_ser_add_str(b, "UUID", v->uuid_str);
	apfs_ser_add_str(b, "FullName", v->name);
	apfs_ser_add_str(b, "Status", "Online");
	apfs_ser_add_bool(b, "Encrypted", v->is_native ? v->encrypted : false);
	apfs_ser_add_bool(b, "Locked", v->is_native ? v->encrypted : false);
	apfs_ser_add_bool(b, "CaseSensitive", v->case_sensitive);
	apfs_ser_add_num(b, "RoleValue", v->role, 16);
	apfs_ser_add_role_array(b, v->role);
	if (v->vol_group_str[0])
		apfs_ser_add_str(b, "VolGroupUUID", v->vol_group_str);
	apfs_ser_dict_end(b);
	return apfs_ser_ok(b) ? 0 : -ENOMEM;
}

static void apfs_refresh_volume_props_locked(struct apfs_container *c,
					     struct apfs_volume *v)
{
	struct apfs_ser_buf b;

	if (!v || !v->vol_svc || c->terminated)
		return;
	if (!apfs_build_volume_props(c, v, &b))
		(void)macho_io_service_set_properties(v->vol_svc,
						      b.words, apfs_ser_bytes(&b));
	apfs_ser_free(&b);
}

/*
 * Backing tmpfs vfsmount lifecycle for each AppleAPFSVolume.
 */
static struct vfsmount *apfs_create_volume_kern_mnt(const struct apfs_container *c,
						    const struct apfs_volume *v)
{
	struct file_system_type *type;
	struct darwin_task *dt;
	struct vfsmount *mnt;
	u64 nr_blocks = max_t(u64, 1024ULL, c->size_bytes >> PAGE_SHIFT);
	u64 nr_inodes = max_t(u64, 16384ULL, min_t(u64, 262144ULL, nr_blocks * 2));
	const char *cf = "";
	char opts[160];
	bool saved;
	int err;

	if (!v->case_sensitive && IS_ENABLED(CONFIG_UNICODE) &&
	    IS_ENABLED(CONFIG_TMPFS_XATTR))
		cf = ",casefold,root_casefold";

	snprintf(opts, sizeof(opts),
		 "nr_blocks=%llu,nr_inodes=%llu,uid=%u,gid=%u,mode=0755%s",
		 nr_blocks, nr_inodes, c->bsd_uid, c->bsd_gid, cf);

	type = get_fs_type("tmpfs");
	if (!type)
		return ERR_PTR(-ENODEV);

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds()
		mnt = vfs_kern_mount(type, 0, v->dev_path, opts);
	apfs_exit_internal_vfs(dt, saved);
	put_filesystem(type);

	if (IS_ERR(mnt))
		return mnt;

	mnt->mnt_sb->s_iflags |= SB_I_MACHO_BSD_FLAGS;
	super_set_uuid(mnt->mnt_sb, v->uuid_raw, UUID_SIZE);
	err = darwin_sb_set_fs_type(mnt->mnt_sb, "apfs");
	if (err) {
		mntput(mnt);
		return ERR_PTR(err);
	}
	return mnt;
}

static void apfs_destroy_volume_locked(struct apfs_container *c, u32 fs_index)
{
	struct apfs_volume *v;
	char raw_name[36];

	if (fs_index >= APFS_MAX_VOLUMES)
		return;
	v = c->volumes[fs_index];
	if (!v)
		return;
	c->volumes[fs_index] = NULL;
	if (c->volume_count > 0)
		c->volume_count--;

	if (v->devnodes_created && c->dev_dir.dentry) {
		snprintf(raw_name, sizeof(raw_name), "r%s", v->bsd_name);
		macho_diskimage_devdir_unlink(&c->dev_dir, v->bsd_name);
		macho_diskimage_devdir_unlink(&c->dev_dir, raw_name);
		v->devnodes_created = false;
	}
	if (v->vol_svc) {
		macho_io_service_terminate(v->vol_svc);
		macho_io_service_put(v->vol_svc);
		v->vol_svc = NULL;
	}
	if (v->disk) {
		del_gendisk(v->disk);
		put_disk(v->disk);
		v->disk = NULL;
	}
	if (v->minor_slot >= 0) {
		ida_free(&apfs_minor_ida, v->minor_slot);
		v->minor_slot = -1;
	}
	if (v->kern_mnt) {
		mntput(v->kern_mnt);
		v->kern_mnt = NULL;
	}
	kfree(v);
}

static int apfs_add_volume_ext_locked(struct apfs_container *c,
				      s32 req_fs_index,
				      const char *vol_name,
				      const u8 req_uuid[16],
				      u16 role, bool case_sensitive,
				      const u8 req_vol_group[16],
				      u64 reserve_bytes, u64 quota_bytes,
				      const struct macho_apfs_probed_vol *native_pv,
				      struct apfs_volume **out_vol)
{
	struct macho_io_service_description desc;
	struct macho_io_service *svc;
	struct apfs_ser_buf b;
	struct apfs_volume *v;
	char raw_name[36], loc[16];
	bool vol_writable;
	s32 slot = -1;
	int err;

	if (!vol_name || !vol_name[0] || strlen(vol_name) >= 256)
		return -EINVAL;

	if (req_fs_index >= 0) {
		if (req_fs_index >= (s32)APFS_MAX_VOLUMES)
			return -EINVAL;
		if (c->volumes[req_fs_index])
			return -EEXIST;
		slot = req_fs_index;
	} else {
		for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
			if (!c->volumes[i]) {
				slot = (s32)i;
				break;
			}
		}
	}
	if (slot < 0)
		return -ENOSPC;

	v = kzalloc_obj(*v, GFP_KERNEL);
	if (!v)
		return -ENOMEM;

	v->present = true;
	v->fs_index = (u32)slot;
	v->role = role;
	v->case_sensitive = case_sensitive;
	v->reserve_bytes = reserve_bytes;
	v->quota_bytes = quota_bytes;
	v->minor_slot = -1;
	atomic_set(&v->mount_count, 0);
	strscpy(v->name, vol_name, sizeof(v->name));

	if (native_pv) {
		v->is_native = true;
		v->on_disk_vol_nr = native_pv->on_disk_vol_nr;
		v->encrypted = native_pv->encrypted;
		v->sealed = native_pv->sealed;
		v->rw_capable = native_pv->rw_capable &&
				IS_BUILTIN(CONFIG_APFS_FS);
		v->used_bytes_est = native_pv->used_bytes;
		vol_writable = c->writable && v->rw_capable;
	} else {
		vol_writable = c->writable;
	}

	if (req_uuid && memchr_inv(req_uuid, 0, 16)) {
		memcpy(v->uuid_raw, req_uuid, 16);
	} else {
		uuid_t gen;

		uuid_gen(&gen);
		memcpy(v->uuid_raw, gen.b, 16);
	}
	apfs_format_uuid_upper(v->uuid_raw, v->uuid_str);

	if (req_vol_group && memchr_inv(req_vol_group, 0, 16)) {
		memcpy(v->vol_group_raw, req_vol_group, 16);
		apfs_format_uuid_upper(v->vol_group_raw, v->vol_group_str);
	} else if (!v->is_native && (role == 0x0001 || role == 0x0040)) {
		memcpy(v->vol_group_raw, v->uuid_raw, 16);
		strscpy(v->vol_group_str, v->uuid_str, sizeof(v->vol_group_str));
	}

	snprintf(v->bsd_name, sizeof(v->bsd_name), "disk%ds%u",
		 c->bsd_unit, v->fs_index + 1);
	snprintf(v->dev_path, sizeof(v->dev_path), "/dev/%s", v->bsd_name);

	if (!v->is_native) {
		struct darwin_sb *dsb;

		v->kern_mnt = apfs_create_volume_kern_mnt(c, v);
		if (IS_ERR(v->kern_mnt)) {
			err = PTR_ERR(v->kern_mnt);
			v->kern_mnt = NULL;
			kfree(v);
			return err;
		}
		dsb = darwin_sb(v->kern_mnt->mnt_sb);
		if (dsb)
			WRITE_ONCE(dsb->is_apfs_tmpfs, true);
	}

	v->disk_priv = (struct apfs_disk_priv) {
		.container = c,
		.is_container_media = false,
		.fs_index = v->fs_index,
	};
	v->disk = apfs_create_virtual_disk(c, &v->disk_priv, vol_writable,
					   &v->minor_slot);
	if (IS_ERR(v->disk)) {
		err = PTR_ERR(v->disk);
		v->disk = NULL;
		if (v->kern_mnt)
			mntput(v->kern_mnt);
		kfree(v);
		return err;
	}

	if (c->dev_dir.dentry) {
		dev_t devt = disk_devt(v->disk);

		snprintf(raw_name, sizeof(raw_name), "r%s", v->bsd_name);
		(void)macho_diskimage_devdir_mknod(&c->dev_dir, v->bsd_name,
						   devt, c->bsd_uid,
						   c->bsd_gid, c->bsd_mode);
		(void)macho_diskimage_devdir_mknod(&c->dev_dir, raw_name,
						   devt, c->bsd_uid,
						   c->bsd_gid, c->bsd_mode);
		v->devnodes_created = true;
	}

	err = apfs_build_volume_props(c, v, &b);
	if (err) {
		apfs_ser_free(&b);
		c->volumes[slot] = v;
		c->volume_count++;
		apfs_destroy_volume_locked(c, (u32)slot);
		return err;
	}

	snprintf(loc, sizeof(loc), "%u", v->fs_index + 1);
	desc = (struct macho_io_service_description) {
		.entry_id = macho_diskimage_alloc_entry_id(),
		.parent_id = c->container_entry_id,
		.backend_kind = MACHO_APFS_BACKEND_VOLUME,
		.backend_cookie = c->container_entry_id,
		.name = v->name,
		.location = loc,
		.classes = apfs_volume_classes,
		.class_count = ARRAY_SIZE(apfs_volume_classes),
		.properties = b.words,
		.properties_size = apfs_ser_bytes(&b),
	};
	svc = macho_io_service_create(&desc);
	apfs_ser_free(&b);
	if (IS_ERR(svc)) {
		err = PTR_ERR(svc);
		c->volumes[slot] = v;
		c->volume_count++;
		apfs_destroy_volume_locked(c, (u32)slot);
		return err;
	}
	err = macho_io_service_register(svc);
	if (err) {
		macho_io_service_terminate(svc);
		macho_io_service_put(svc);
		c->volumes[slot] = v;
		c->volume_count++;
		apfs_destroy_volume_locked(c, (u32)slot);
		return err;
	}

	v->vol_svc = svc;
	c->volumes[slot] = v;
	c->volume_count++;
	apfs_refresh_container_props_locked(c);
	if (out_vol)
		*out_vol = v;
	return 0;
}

static int apfs_add_volume_locked(struct apfs_container *c, s32 req_fs_index,
				  const char *vol_name, const u8 req_uuid[16],
				  u16 role, bool case_sensitive,
				  const u8 req_vol_group[16],
				  u64 reserve_bytes, u64 quota_bytes,
				  struct apfs_volume **out_vol)
{
	return apfs_add_volume_ext_locked(c, req_fs_index, vol_name, req_uuid,
					  role, case_sensitive, req_vol_group,
					  reserve_bytes, quota_bytes, NULL,
					  out_vol);
}

/*
 * Physical-store persistence (DOLAPFSPERSIST1) so APFS disk images created via
 * hdiutil create -srcfolder preserve all volumes, files, symlinks, permissions,
 * BSD flags, and xattrs across detach, UDZO conversion, and reattach.
 */
struct apfs_byte_vec {
	u8 *buf;
	size_t len;
	size_t cap;
	bool oom;
};

static bool apfs_vec_append(struct apfs_byte_vec *v, const void *src, size_t n)
{
	size_t need, new_cap;
	u8 *nb;

	if (v->oom)
		return false;
	if (!n)
		return true;
	if (check_add_overflow(v->len, n, &need) || need > APFS_PERSIST_MAX_BYTES) {
		v->oom = true;
		return false;
	}
	if (need > v->cap) {
		new_cap = max_t(size_t, need, v->cap ? v->cap * 2 : SZ_64K);
		new_cap = min_t(size_t, new_cap, APFS_PERSIST_MAX_BYTES);
		nb = kvrealloc(v->buf, new_cap, GFP_KERNEL);
		if (!nb) {
			v->oom = true;
			return false;
		}
		v->buf = nb;
		v->cap = new_cap;
	}
	memcpy(v->buf + v->len, src, n);
	v->len += n;
	return true;
}

static u64 apfs_persist_offset(const struct apfs_container *c)
{
	u64 min_off = ALIGN((c->xp_data_end_block + 256ULL) * c->block_size,
			    APFS_DEFAULT_BLOCK_SIZE);
	u64 quarter_off = ALIGN(c->size_bytes / 4, APFS_DEFAULT_BLOCK_SIZE);
	u64 off = max(min_off, quarter_off);

	if (off + SZ_64K > c->size_bytes)
		return 0;
	return off;
}

static u32 apfs_read_inode_bsd_flags(struct dentry *dentry, struct inode *inode)
{
	__le32 stored = 0;
	ssize_t sz;
	u32 flags = 0;

	sz = __vfs_getxattr(dentry, inode,
			    XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
			    &stored, sizeof(stored));
	if (sz == sizeof(stored))
		flags = le32_to_cpu(stored);
	if (READ_ONCE(inode->i_flags) & S_MACHO_HIDDEN)
		flags |= DARWIN_UF_HIDDEN;
	if (READ_ONCE(inode->i_flags) & S_MACHO_DATAVAULT)
		flags |= DARWIN_UF_DATAVAULT;
	if (IS_MACHO_NOUNLINK(inode))
		flags |= DARWIN_SF_NOUNLINK;
	return flags;
}

static bool apfs_should_persist_xattr(const char *name)
{
	if (!strcmp(name, XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME))
		return false;
	return str_has_prefix(name, XATTR_USER_PREFIX) ||
	       str_has_prefix(name, XATTR_TRUSTED_PREFIX) ||
	       str_has_prefix(name, XATTR_SECURITY_PREFIX);
}

static u16 apfs_serialize_xattrs(struct dentry *dentry, struct apfs_byte_vec *vec)
{
	struct inode *inode = d_inode(dentry);
	char *names __free(kvfree) = NULL;
	ssize_t list_len;
	size_t pos = 0;
	u16 count = 0;

	list_len = vfs_listxattr(dentry, NULL, 0);
	if (list_len <= 0 || list_len > SZ_256K)
		return 0;
	names = kvmalloc(list_len, GFP_KERNEL);
	if (!names)
		return 0;
	list_len = vfs_listxattr(dentry, names, list_len);
	if (list_len <= 0)
		return 0;

	while (pos < (size_t)list_len) {
		const char *xname = names + pos;
		size_t nlen = strnlen(xname, (size_t)list_len - pos);
		u8 *val;
		ssize_t vlen;
		struct apfs_persist_xattr_rec xrec;

		if (pos + nlen >= (size_t)list_len)
			break;
		pos += nlen + 1;
		if (!nlen || nlen > U16_MAX || !apfs_should_persist_xattr(xname))
			continue;

		vlen = __vfs_getxattr(dentry, inode, xname, NULL, 0);
		if (vlen < 0 || vlen > SZ_4M)
			continue;
		val = vlen ? kvmalloc(vlen, GFP_KERNEL) : NULL;
		if (vlen && !val)
			continue;
		if (vlen) {
			vlen = __vfs_getxattr(dentry, inode, xname, val, vlen);
			if (vlen < 0) {
				kvfree(val);
				continue;
			}
		}

		xrec = (struct apfs_persist_xattr_rec) {
			.name_len = cpu_to_le16((u16)nlen),
			.val_len = cpu_to_le32((u32)vlen),
		};
		if (!apfs_vec_append(vec, &xrec, sizeof(xrec)) ||
		    !apfs_vec_append(vec, xname, nlen) ||
		    (vlen && !apfs_vec_append(vec, val, (size_t)vlen))) {
			kvfree(val);
			break;
		}
		kvfree(val);
		count++;
	}
	return count;
}

static void apfs_serialize_dir_recursive(struct vfsmount *mnt,
					 struct dentry *dir,
					 const char *prefix,
					 u32 depth,
					 struct apfs_byte_vec *vec,
					 u32 *entry_count)
{
	struct dentry **children = NULL;
	unsigned int nr = 0, cap = 0;
	struct dentry *child;

	if (vec->oom || depth > 48)
		return;

	spin_lock(&dir->d_lock);
	hlist_for_each_entry(child, &dir->d_children, d_sib) {
		if (d_is_negative(child) || !child->d_name.len)
			continue;
		nr++;
	}
	if (nr)
		children = kmalloc_array(nr, sizeof(*children), GFP_ATOMIC);
	if (children) {
		hlist_for_each_entry(child, &dir->d_children, d_sib) {
			if (d_is_negative(child) || !child->d_name.len)
				continue;
			if (cap < nr)
				children[cap++] = dget_dlock(child);
		}
	}
	spin_unlock(&dir->d_lock);

	for (unsigned int i = 0; i < cap; i++) {
		struct dentry *d = children[i];
		struct inode *ino = d_inode(d);
		struct timespec64 mtime;
		struct apfs_byte_vec xvec = {};
		struct apfs_persist_ent_rec erec;
		char *rel;
		size_t rel_len;
		u16 xcnt;
		u8 kind = 0;

		if (!ino || vec->oom) {
			dput(d);
			continue;
		}
		if (S_ISDIR(ino->i_mode))
			kind = APFS_ENT_DIR;
		else if (S_ISREG(ino->i_mode))
			kind = APFS_ENT_REG;
		else if (S_ISLNK(ino->i_mode))
			kind = APFS_ENT_LNK;
		if (!kind) {
			dput(d);
			continue;
		}

		if (prefix[0])
			rel = kasprintf(GFP_KERNEL, "%s/%.*s", prefix,
					d->d_name.len, d->d_name.name);
		else
			rel = kasprintf(GFP_KERNEL, "%.*s",
					d->d_name.len, d->d_name.name);
		if (!rel) {
			vec->oom = true;
			dput(d);
			continue;
		}
		rel_len = strlen(rel);
		if (rel_len > U16_MAX) {
			kfree(rel);
			dput(d);
			continue;
		}

		xcnt = apfs_serialize_xattrs(d, &xvec);
		mtime = inode_get_mtime(ino);
		erec = (struct apfs_persist_ent_rec) {
			.kind = kind,
			.path_len = cpu_to_le16((u16)rel_len),
			.xattr_count = cpu_to_le16(xcnt),
			.mode = cpu_to_le32(ino->i_mode & 07777U),
			.uid = cpu_to_le32(from_kuid(&init_user_ns, ino->i_uid)),
			.gid = cpu_to_le32(from_kgid(&init_user_ns, ino->i_gid)),
			.bsd_flags = cpu_to_le32(apfs_read_inode_bsd_flags(d, ino)),
			.mtime_sec = cpu_to_le64(mtime.tv_sec),
			.mtime_nsec = cpu_to_le32((u32)mtime.tv_nsec),
		};

		if (kind == APFS_ENT_LNK) {
			DEFINE_DELAYED_CALL(done);
			const char *target = vfs_get_link(d, &done);
			size_t tlen = IS_ERR_OR_NULL(target) ? 0 : strlen(target);

			erec.data_len = cpu_to_le64(tlen);
			if (apfs_vec_append(vec, &erec, sizeof(erec)) &&
			    apfs_vec_append(vec, rel, rel_len) &&
			    apfs_vec_append(vec, xvec.buf, xvec.len) &&
			    (!tlen || apfs_vec_append(vec, target, tlen)))
				(*entry_count)++;
			if (!IS_ERR_OR_NULL(target))
				do_delayed_call(&done);
		} else if (kind == APFS_ENT_REG) {
			struct path fpath = { .mnt = mnt, .dentry = d };
			struct file *f = dentry_open(&fpath, O_RDONLY | O_LARGEFILE,
						     current_cred());
			u64 fsz = max_t(loff_t, 0, i_size_read(ino));
			size_t hdr_off;

			if (!IS_ERR(f)) {
				erec.data_len = cpu_to_le64(fsz);
				hdr_off = vec->len;
				if (apfs_vec_append(vec, &erec, sizeof(erec)) &&
				    apfs_vec_append(vec, rel, rel_len) &&
				    apfs_vec_append(vec, xvec.buf, xvec.len)) {
					u8 *chunk = kmalloc(SZ_64K, GFP_KERNEL);
					loff_t pos = 0;
					u64 actual = 0;

					while (chunk && actual < fsz && !vec->oom) {
						size_t want = (size_t)min_t(u64, SZ_64K,
									    fsz - actual);
						ssize_t got = kernel_read(f, chunk, want, &pos);

						if (got <= 0)
							break;
						if (!apfs_vec_append(vec, chunk, (size_t)got))
							break;
						actual += (u64)got;
					}
					kfree(chunk);
					if (!vec->oom) {
						struct apfs_persist_ent_rec *patched =
							(void *)(vec->buf + hdr_off);

						patched->data_len = cpu_to_le64(actual);
						(*entry_count)++;
					}
				}
				fput(f);
			}
		} else {
			erec.data_len = 0;
			if (apfs_vec_append(vec, &erec, sizeof(erec)) &&
			    apfs_vec_append(vec, rel, rel_len) &&
			    apfs_vec_append(vec, xvec.buf, xvec.len)) {
				(*entry_count)++;
				apfs_serialize_dir_recursive(mnt, d, rel, depth + 1,
							     vec, entry_count);
			}
		}

		kvfree(xvec.buf);
		kfree(rel);
		dput(d);
	}
	kfree(children);
}

static void apfs_persist_flush_locked(struct apfs_container *c)
{
	struct apfs_byte_vec payload = {};
	struct apfs_persist_hdr hdr = {};
	struct darwin_task *dt;
	u64 off, max_avail;
	u32 vol_written = 0;
	bool saved;

	if (c->is_native_container || c->terminated || !c->writable ||
	    c->is_ram_disk || !c->write_store)
		return;
	off = apfs_persist_offset(c);
	if (!off)
		return;
	max_avail = c->size_bytes - off;
	if (max_avail <= sizeof(hdr))
		return;

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		for (u32 i = 0; i < APFS_MAX_VOLUMES && !payload.oom; i++) {
			struct apfs_volume *v = c->volumes[i];
			struct apfs_byte_vec rxvec = {};
			struct apfs_persist_vol_rec vrec = {};
			struct dentry *root_d;
			struct inode *root_i;
			size_t vrec_off;
			u32 ent_cnt = 0;
			u16 rxcnt;

			if (!v || !v->kern_mnt)
				continue;
			root_d = v->kern_mnt->mnt_root;
			root_i = d_inode(root_d);
			rxcnt = apfs_serialize_xattrs(root_d, &rxvec);

			vrec.fs_index = cpu_to_le32(v->fs_index);
			vrec.role = cpu_to_le16(v->role);
			vrec.case_sensitive = v->case_sensitive ? 1 : 0;
			vrec.has_vol_group = v->vol_group_str[0] ? 1 : 0;
			memcpy(vrec.uuid, v->uuid_raw, 16);
			memcpy(vrec.vol_group_uuid, v->vol_group_raw, 16);
			strscpy(vrec.name, v->name, sizeof(vrec.name));
			vrec.root_mode = cpu_to_le32(root_i->i_mode & 07777U);
			vrec.root_uid = cpu_to_le32(from_kuid(&init_user_ns, root_i->i_uid));
			vrec.root_gid = cpu_to_le32(from_kgid(&init_user_ns, root_i->i_gid));
			vrec.root_bsd_flags = cpu_to_le32(apfs_read_inode_bsd_flags(root_d, root_i));
			vrec.root_xattr_count = cpu_to_le32(rxcnt);

			vrec_off = payload.len;
			if (!apfs_vec_append(&payload, &vrec, sizeof(vrec)) ||
			    !apfs_vec_append(&payload, rxvec.buf, rxvec.len)) {
				kvfree(rxvec.buf);
				break;
			}
			kvfree(rxvec.buf);

			apfs_serialize_dir_recursive(v->kern_mnt, root_d, "", 0,
						     &payload, &ent_cnt);
			if (!payload.oom) {
				struct apfs_persist_vol_rec *pv =
					(void *)(payload.buf + vrec_off);

				pv->entry_count = cpu_to_le32(ent_cnt);
				vol_written++;
			}
		}
	}
	apfs_exit_internal_vfs(dt, saved);

	if (payload.oom || sizeof(hdr) + payload.len > max_avail) {
		kvfree(payload.buf);
		return;
	}

	memcpy(hdr.magic, APFS_PERSIST_MAGIC, sizeof(APFS_PERSIST_MAGIC));
	memcpy(hdr.nx_uuid, c->nx_uuid_raw, 16);
	hdr.version = cpu_to_le32(APFS_PERSIST_VERSION);
	hdr.vol_count = cpu_to_le32(vol_written);
	hdr.payload_bytes = cpu_to_le64(payload.len);
	hdr.payload_crc32 = cpu_to_le32(payload.len ?
		(crc32_le(~0U, payload.buf, payload.len) ^ ~0U) : 0U);

	if (c->write_store(c->io_ctx, off, &hdr, sizeof(hdr)) && payload.len)
		(void)c->write_store(c->io_ctx, off + sizeof(hdr),
				     payload.buf, payload.len);
	kvfree(payload.buf);
}

static void apfs_apply_restored_attrs(struct mnt_idmap *idmap,
				      struct dentry *dentry,
				      u32 mode, u32 uid, u32 gid,
				      u32 bsd_flags, s64 mtime_sec,
				      u32 mtime_nsec, bool has_mtime)
{
	struct inode *ino = d_inode(dentry);
	kuid_t kuid = make_kuid(&init_user_ns, uid);
	kgid_t kgid = make_kgid(&init_user_ns, gid);
	struct iattr attrs = {
		.ia_mode = (ino->i_mode & S_IFMT) | (mode & 07777U),
		.ia_uid = uid_valid(kuid) ? kuid : GLOBAL_ROOT_UID,
		.ia_gid = gid_valid(kgid) ? kgid : GLOBAL_ROOT_GID,
		.ia_valid = ATTR_MODE | ATTR_UID | ATTR_GID,
	};

	if (bsd_flags) {
		attrs.ia_valid |= ATTR_MACHO_FLAGS;
		attrs.ia_macho_flags = bsd_flags;
	}
	if (has_mtime) {
		attrs.ia_valid |= ATTR_MTIME | ATTR_MTIME_SET;
		attrs.ia_mtime = (struct timespec64) {
			.tv_sec = mtime_sec,
			.tv_nsec = min_t(u32, mtime_nsec, 999999999U),
		};
	}
	inode_lock(ino);
	(void)notify_change(idmap, dentry, &attrs, NULL);
	inode_unlock(ino);
}

static bool apfs_restore_xattrs(struct mnt_idmap *idmap, struct dentry *dentry,
				u32 count, const u8 *buf, size_t len,
				size_t *cursor)
{
	for (u32 i = 0; i < count; i++) {
		struct apfs_persist_xattr_rec xrec;
		char xname[260];
		u16 nlen;
		u32 vlen;

		if (*cursor + sizeof(xrec) > len)
			return false;
		memcpy(&xrec, buf + *cursor, sizeof(xrec));
		*cursor += sizeof(xrec);
		nlen = le16_to_cpu(xrec.name_len);
		vlen = le32_to_cpu(xrec.val_len);
		if (!nlen || nlen >= sizeof(xname) ||
		    *cursor + nlen + vlen > len)
			return false;
		memcpy(xname, buf + *cursor, nlen);
		xname[nlen] = '\0';
		*cursor += nlen;
		if (apfs_should_persist_xattr(xname))
			(void)__vfs_setxattr_noperm(idmap, dentry, xname,
						    buf + *cursor, vlen, 0);
		*cursor += vlen;
	}
	return true;
}

static bool apfs_restore_entry(struct vfsmount *mnt,
			       const struct apfs_persist_ent_rec *erec,
			       const char *rel_path,
			       const u8 *xbuf, size_t xbuf_len, u16 xcnt,
			       const u8 *data, size_t data_len)
{
	struct mnt_idmap *idmap = mnt_idmap(mnt);
	struct path parent_path = {};
	const char *slash = strrchr(rel_path, '/');
	const char *leaf = slash ? slash + 1 : rel_path;
	struct dentry *child;
	struct qstr qname;
	size_t xcur = 0;
	int err = 0;

	if (!leaf[0] || !strcmp(leaf, ".") || !strcmp(leaf, "..") ||
	    strstr(rel_path, ".."))
		return false;

	if (slash) {
		char *dir_str = kstrndup(rel_path, (size_t)(slash - rel_path),
					 GFP_KERNEL);

		if (!dir_str)
			return false;
		err = vfs_path_lookup(mnt->mnt_root, mnt, dir_str,
				      LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS,
				      &parent_path);
		kfree(dir_str);
		if (err)
			return false;
	} else {
		parent_path.mnt = mntget(mnt);
		parent_path.dentry = dget(mnt->mnt_root);
	}

	qname = QSTR(leaf);
	child = start_creating_noperm(parent_path.dentry, &qname);
	if (IS_ERR(child)) {
		path_put(&parent_path);
		return false;
	}

	if (erec->kind == APFS_ENT_DIR) {
		if (!d_inode(child)) {
			child = vfs_mkdir(idmap, d_inode(parent_path.dentry),
					  child, le32_to_cpu(erec->mode) & 07777U,
					  NULL);
			if (IS_ERR(child))
				err = PTR_ERR(child);
		}
		if (!err && d_inode(child)) {
			(void)apfs_restore_xattrs(idmap, child, xcnt, xbuf,
						  xbuf_len, &xcur);
			apfs_apply_restored_attrs(idmap, child,
						  le32_to_cpu(erec->mode),
						  le32_to_cpu(erec->uid),
						  le32_to_cpu(erec->gid),
						  le32_to_cpu(erec->bsd_flags),
						  (s64)le64_to_cpu(erec->mtime_sec),
						  le32_to_cpu(erec->mtime_nsec),
						  true);
		}
		end_creating(child);
	} else if (erec->kind == APFS_ENT_LNK) {
		char *sym = kstrndup((const char *)data, data_len, GFP_KERNEL);

		if (sym) {
			if (!d_inode(child))
				err = vfs_symlink(idmap,
						  d_inode(parent_path.dentry),
						  child, sym, NULL);
			kfree(sym);
			if (!err && d_inode(child)) {
				(void)apfs_restore_xattrs(idmap, child, xcnt,
							  xbuf, xbuf_len, &xcur);
				apfs_apply_restored_attrs(idmap, child,
							  le32_to_cpu(erec->mode),
							  le32_to_cpu(erec->uid),
							  le32_to_cpu(erec->gid),
							  le32_to_cpu(erec->bsd_flags),
							  (s64)le64_to_cpu(erec->mtime_sec),
							  le32_to_cpu(erec->mtime_nsec),
							  true);
			}
		}
		end_creating(child);
	} else if (erec->kind == APFS_ENT_REG) {
		struct dentry *held = NULL;

		if (!d_inode(child))
			err = vfs_create(idmap, child,
					 le32_to_cpu(erec->mode) & 07777U, NULL);
		if (!err && d_inode(child))
			held = dget(child);
		end_creating(child);

		if (held) {
			if (data_len > 0) {
				struct path fpath = { .mnt = mnt, .dentry = held };
				struct file *f = dentry_open(&fpath,
							     O_WRONLY | O_TRUNC | O_LARGEFILE,
							     current_cred());
				if (!IS_ERR(f)) {
					loff_t pos = 0;

					(void)kernel_write(f, data, data_len, &pos);
					fput(f);
				}
			}
			(void)apfs_restore_xattrs(idmap, held, xcnt, xbuf,
						  xbuf_len, &xcur);
			apfs_apply_restored_attrs(idmap, held,
						  le32_to_cpu(erec->mode),
						  le32_to_cpu(erec->uid),
						  le32_to_cpu(erec->gid),
						  le32_to_cpu(erec->bsd_flags),
						  (s64)le64_to_cpu(erec->mtime_sec),
						  le32_to_cpu(erec->mtime_nsec),
						  true);
			dput(held);
		}
	} else {
		end_creating(child);
	}

	path_put(&parent_path);
	return err == 0;
}

static bool apfs_persist_try_restore_locked(struct apfs_container *c)
{
	struct apfs_persist_hdr hdr;
	struct darwin_task *dt;
	u8 *payload = NULL;
	u64 off, plen;
	u32 vcnt, crc;
	size_t cur = 0;
	bool saved, ok = false;

	if (!c->read_store)
		return false;
	off = apfs_persist_offset(c);
	if (!off || !c->read_store(c->io_ctx, off, &hdr, sizeof(hdr)))
		return false;
	if (memcmp(hdr.magic, APFS_PERSIST_MAGIC, sizeof(APFS_PERSIST_MAGIC)) ||
	    memcmp(hdr.nx_uuid, c->nx_uuid_raw, 16) ||
	    le32_to_cpu(hdr.version) != APFS_PERSIST_VERSION)
		return false;

	vcnt = le32_to_cpu(hdr.vol_count);
	plen = le64_to_cpu(hdr.payload_bytes);
	if (vcnt > APFS_MAX_VOLUMES || plen > APFS_PERSIST_MAX_BYTES ||
	    off + sizeof(hdr) + plen > c->size_bytes)
		return false;

	if (plen > 0) {
		payload = kvmalloc((size_t)plen, GFP_KERNEL);
		if (!payload)
			return false;
		if (!c->read_store(c->io_ctx, off + sizeof(hdr), payload,
				   (size_t)plen)) {
			kvfree(payload);
			return false;
		}
		crc = crc32_le(~0U, payload, (size_t)plen) ^ ~0U;
		if (crc != le32_to_cpu(hdr.payload_crc32)) {
			kvfree(payload);
			return false;
		}
	}

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		ok = true;
		for (u32 vi = 0; vi < vcnt; vi++) {
			struct apfs_persist_vol_rec vrec;
			struct apfs_volume *v = NULL;
			u32 rxcnt, ecnt;

			if (cur + sizeof(vrec) > (size_t)plen) {
				ok = false;
				break;
			}
			memcpy(&vrec, payload + cur, sizeof(vrec));
			cur += sizeof(vrec);
			vrec.name[sizeof(vrec.name) - 1] = '\0';

			if (apfs_add_volume_locked(c,
						   (s32)le32_to_cpu(vrec.fs_index),
						   vrec.name, vrec.uuid,
						   le16_to_cpu(vrec.role),
						   vrec.case_sensitive != 0,
						   vrec.has_vol_group ?
						   vrec.vol_group_uuid : NULL,
						   0, 0, &v)) {
				ok = false;
				break;
			}

			rxcnt = le32_to_cpu(vrec.root_xattr_count);
			if (!apfs_restore_xattrs(mnt_idmap(v->kern_mnt),
						 v->kern_mnt->mnt_root, rxcnt,
						 payload, (size_t)plen, &cur)) {
				ok = false;
				break;
			}
			apfs_apply_restored_attrs(mnt_idmap(v->kern_mnt),
						  v->kern_mnt->mnt_root,
						  le32_to_cpu(vrec.root_mode),
						  le32_to_cpu(vrec.root_uid),
						  le32_to_cpu(vrec.root_gid),
						  le32_to_cpu(vrec.root_bsd_flags),
						  0, 0, false);

			ecnt = le32_to_cpu(vrec.entry_count);
			for (u32 ei = 0; ei < ecnt; ei++) {
				struct apfs_persist_ent_rec erec;
				char *rpath;
				u16 plen16, xcnt;
				u64 dlen;
				size_t xstart, xend;

				if (cur + sizeof(erec) > (size_t)plen) {
					ok = false;
					break;
				}
				memcpy(&erec, payload + cur, sizeof(erec));
				cur += sizeof(erec);
				plen16 = le16_to_cpu(erec.path_len);
				xcnt = le16_to_cpu(erec.xattr_count);
				dlen = le64_to_cpu(erec.data_len);
				if (!plen16 || cur + plen16 > (size_t)plen) {
					ok = false;
					break;
				}
				rpath = kstrndup((const char *)(payload + cur),
						 plen16, GFP_KERNEL);
				cur += plen16;
				if (!rpath) {
					ok = false;
					break;
				}

				/* Advance across xcnt xattr records to find data start. */
				xstart = cur;
				xend = cur;
				for (u16 xi = 0; xi < xcnt; xi++) {
					struct apfs_persist_xattr_rec xr;
					size_t step;

					if (xend + sizeof(xr) > (size_t)plen) {
						ok = false;
						break;
					}
					memcpy(&xr, payload + xend, sizeof(xr));
					step = sizeof(xr) +
					       le16_to_cpu(xr.name_len) +
					       le32_to_cpu(xr.val_len);
					if (xend + step > (size_t)plen) {
						ok = false;
						break;
					}
					xend += step;
				}
				if (!ok || dlen > (size_t)plen - xend) {
					kfree(rpath);
					ok = false;
					break;
				}

				(void)apfs_restore_entry(v->kern_mnt, &erec, rpath,
							 payload + xstart,
							 xend - xstart, xcnt,
							 payload + xend,
							 (size_t)dlen);
				kfree(rpath);
				cur = xend + (size_t)dlen;
			}
			if (!ok)
				break;
		}
	}
	apfs_exit_internal_vfs(dt, saved);
	kvfree(payload);
	return ok;
}

/*
 * Offline newfs_apfs -v <Name> APSB scanner for freshly formatted containers
 * that do not yet have a DOLAPFSPERSIST1 snapshot.
 */
struct apfs_offline_vol {
	bool found;
	u64 best_xid;
	u16 role;
	bool case_sensitive;
	u8 uuid[16];
	char name[256];
};

static void apfs_scan_initial_apsb_locked(struct apfs_container *c)
{
	struct apfs_offline_vol *found __free(kfree) = NULL;
	u8 *blk __free(kfree) = NULL;
	bool any_oid = false;
	u64 scan_blocks;

	for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
		if (get_unaligned_le64(c->nxsb_snapshot + 184 + (size_t)i * 8)) {
			any_oid = true;
			break;
		}
	}
	if (!any_oid || !c->read_store)
		return;

	found = kcalloc(APFS_MAX_VOLUMES, sizeof(*found), GFP_KERNEL);
	blk = kmalloc(APFS_DEFAULT_BLOCK_SIZE, GFP_KERNEL);
	if (!found || !blk)
		return;

	scan_blocks = min_t(u64, c->block_count,
			    max_t(u64, 1024ULL, c->xp_data_end_block + 512ULL));
	scan_blocks = min_t(u64, scan_blocks, 4096ULL);

	for (u64 bno = 1; bno < scan_blocks; bno++) {
		u32 magic, otype, fs_idx;
		u64 xid, incompat;

		if (!c->read_store(c->io_ctx, bno * c->block_size, blk,
				   APFS_DEFAULT_BLOCK_SIZE))
			break;
		magic = get_unaligned_le32(blk + 32);
		otype = get_unaligned_le32(blk + 24) & APFS_OBJ_TYPE_MASK;
		if (magic != APFS_VOL_MAGIC || otype != APFS_OBJ_TYPE_FS)
			continue;
		fs_idx = get_unaligned_le32(blk + 36);
		if (fs_idx >= APFS_MAX_VOLUMES || !blk[704])
			continue;
		xid = get_unaligned_le64(blk + 16);
		if (found[fs_idx].found && xid < found[fs_idx].best_xid)
			continue;

		incompat = get_unaligned_le64(blk + 56);
		found[fs_idx].found = true;
		found[fs_idx].best_xid = xid;
		found[fs_idx].case_sensitive = (incompat & 0x09ULL) == 0;
		found[fs_idx].role = get_unaligned_le16(blk + 964);
		memcpy(found[fs_idx].uuid, blk + 240, 16);
		memcpy(found[fs_idx].name, blk + 704, 255);
		found[fs_idx].name[255] = '\0';
	}

	for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
		if (!found[i].found)
			continue;
		(void)apfs_add_volume_locked(c, (s32)i, found[i].name,
					     found[i].uuid, found[i].role,
					     found[i].case_sensitive, NULL,
					     0, 0, NULL);
	}
}

/*
 * Container teardown & physical-store reconciliation.
 */
static void apfs_teardown_container(struct apfs_container *c)
{
	char blk_name[24], raw_name[24];

	WRITE_ONCE(c->terminated, true);

	mutex_lock(&c->lock);
	for (u32 i = 0; i < APFS_MAX_VOLUMES; i++)
		if (c->volumes[i])
			apfs_destroy_volume_locked(c, i);

	if (c->media_devnodes_created && c->dev_dir.dentry && c->bsd_unit >= 1) {
		snprintf(blk_name, sizeof(blk_name), "disk%d", c->bsd_unit);
		snprintf(raw_name, sizeof(raw_name), "rdisk%d", c->bsd_unit);
		macho_diskimage_devdir_unlink(&c->dev_dir, blk_name);
		macho_diskimage_devdir_unlink(&c->dev_dir, raw_name);
		c->media_devnodes_created = false;
	}

	if (c->container_svc)
		macho_io_service_terminate(c->container_svc);
	if (c->media_svc)
		macho_io_service_terminate(c->media_svc);
	if (c->scheme_svc)
		macho_io_service_terminate(c->scheme_svc);

	if (c->media_disk) {
		del_gendisk(c->media_disk);
		put_disk(c->media_disk);
		c->media_disk = NULL;
	}
	if (c->media_minor_slot >= 0) {
		ida_free(&apfs_minor_ida, c->media_minor_slot);
		c->media_minor_slot = -1;
	}
	if (c->bsd_unit >= 1) {
		macho_diskimage_free_bsd_unit(c->bsd_unit);
		c->bsd_unit = -1;
	}
	mutex_unlock(&c->lock);
}

static bool apfs_inspect_nxsb(const struct macho_apfs_store_desc *desc,
			      u8 nxsb[APFS_DEFAULT_BLOCK_SIZE],
			      u32 *out_bs, u64 *out_bcnt,
			      u64 *out_xp_end, u8 out_uuid[16])
{
	u32 magic, otype, bs, xp_data_blks;
	u64 bcnt, xp_data_base;

	if (!desc || !desc->read_store ||
	    desc->store_size_bytes < SZ_1M)
		return false;
	if (!desc->read_store(desc->io_ctx, 0, nxsb, APFS_DEFAULT_BLOCK_SIZE))
		return false;

	magic = get_unaligned_le32(nxsb + 32);
	otype = get_unaligned_le32(nxsb + 24) & APFS_OBJ_TYPE_MASK;
	bs = get_unaligned_le32(nxsb + 36);
	bcnt = get_unaligned_le64(nxsb + 40);
	if (magic != APFS_NX_MAGIC || otype != APFS_OBJ_TYPE_NX_SUPERBLOCK)
		return false;
	if (bs != APFS_DEFAULT_BLOCK_SIZE || !bcnt ||
	    bcnt > (U64_MAX / APFS_DEFAULT_BLOCK_SIZE))
		return false;

	memcpy(out_uuid, nxsb + 72, 16);
	if (!memchr_inv(out_uuid, 0, 16))
		return false;

	xp_data_blks = get_unaligned_le32(nxsb + 108);
	xp_data_base = get_unaligned_le64(nxsb + 120);
	*out_bs = bs;
	*out_bcnt = bcnt;
	*out_xp_end = (xp_data_base < bcnt && xp_data_blks < bcnt) ?
		      min(bcnt, xp_data_base + xp_data_blks) : 256ULL;
	return true;
}

bool macho_apfs_sync_store(const struct macho_apfs_store_desc *desc,
			   char out_phys_uuid[37])
{
	static const struct macho_io_string_property scheme_props[] = {
		{ "IOClass", "AppleAPFSContainerScheme" },
		{ "IOMatchCategory", "IOStorage" },
	};
	u8 *nxsb __free(kfree) = NULL;
	struct apfs_container *existing = NULL, *stale = NULL, *c = NULL;
	struct macho_io_service_description sdesc, mdesc, cdesc;
	struct macho_io_service *svc;
	struct apfs_ser_buf b;
	u8 nx_uuid[16];
	u32 bs = 0;
	u64 bcnt = 0, xp_end = 0, parent_id, scheme_id, media_id, cont_id;
	char blk_name[24], raw_name[24];
	bool has_nxsb;
	int unit, err;

	if (out_phys_uuid)
		out_phys_uuid[0] = '\0';
	if (!desc || !desc->store_media_svc)
		return false;

	nxsb = kmalloc(APFS_DEFAULT_BLOCK_SIZE, GFP_KERNEL);
	if (!nxsb)
		return false;

	has_nxsb = apfs_inspect_nxsb(desc, nxsb, &bs, &bcnt, &xp_end, nx_uuid);
	parent_id = macho_io_service_description(desc->store_media_svc)->entry_id;

	scoped_guard(mutex, &apfs_global_lock) {
		struct apfs_container *iter;

		list_for_each_entry(iter, &apfs_containers, node) {
			if (iter->store_key == desc->store_key) {
				if (has_nxsb &&
				    !memcmp(iter->nx_uuid_raw, nx_uuid, 16) &&
				    macho_io_service_description(iter->scheme_svc)->parent_id == parent_id) {
					existing = apfs_container_get(iter);
				} else {
					list_del_init(&iter->node);
					stale = iter;
				}
				break;
			}
		}
	}

	if (stale) {
		apfs_teardown_container(stale);
		apfs_container_put(stale);
	}

	if (!has_nxsb)
		return false;

	if (existing) {
		scoped_guard(mutex, &existing->lock)
			memcpy(existing->nxsb_snapshot, nxsb,
			       APFS_DEFAULT_BLOCK_SIZE);
		if (out_phys_uuid)
			strscpy(out_phys_uuid, existing->phys_uuid_str, 37);
		apfs_container_put(existing);
		return true;
	}

	unit = macho_diskimage_alloc_bsd_unit(desc->dev_dir);
	if (unit < 0)
		return false;

	c = kzalloc_obj(*c, GFP_KERNEL);
	if (!c) {
		macho_diskimage_free_bsd_unit(unit);
		return false;
	}

	refcount_set(&c->refs, 1);
	INIT_LIST_HEAD(&c->node);
	mutex_init(&c->lock);
	c->store_key = desc->store_key;
	c->device_entry_id = desc->device_entry_id;
	c->bsd_unit = unit;
	c->media_minor_slot = -1;
	c->block_size = bs;
	c->block_count = bcnt;
	c->size_bytes = min(desc->store_size_bytes, bcnt * (u64)bs);
	c->xp_data_end_block = xp_end;
	memcpy(c->nx_uuid_raw, nx_uuid, 16);
	apfs_format_uuid_upper(nx_uuid, c->nx_uuid_str);
	apfs_derive_phys_uuid(nx_uuid, c->phys_uuid_str);
	memcpy(c->nxsb_snapshot, nxsb, APFS_DEFAULT_BLOCK_SIZE);
	if (desc->dev_dir && desc->dev_dir->dentry) {
		c->dev_dir = *desc->dev_dir;
		path_get(&c->dev_dir);
	}
	c->store_devt = desc->store_devt ?:
			(desc->store_bdev ? desc->store_bdev->bd_dev : 0);
	c->is_external_bdev = desc->is_external_bdev;
	c->ext_io_devt = c->store_devt;
	c->bsd_uid = desc->bsd_uid;
	c->bsd_gid = desc->bsd_gid;
	c->bsd_mode = desc->bsd_mode ?: 0640U;
	c->writable = desc->writable;
	c->removable = desc->removable;
	c->is_ram_disk = desc->is_ram_disk;
	c->read_store = desc->read_store;
	c->write_store = desc->write_store;
	c->io_ctx = c->is_external_bdev ? &c->ext_io_devt : desc->io_ctx;

	c->media_disk_priv = (struct apfs_disk_priv) {
		.container = c,
		.is_container_media = true,
	};
	c->media_disk = apfs_create_virtual_disk(c, &c->media_disk_priv,
						 c->writable,
						 &c->media_minor_slot);
	if (IS_ERR(c->media_disk)) {
		c->media_disk = NULL;
		apfs_container_put(c);
		return false;
	}

	if (c->dev_dir.dentry) {
		dev_t devt = disk_devt(c->media_disk);

		snprintf(blk_name, sizeof(blk_name), "disk%d", c->bsd_unit);
		snprintf(raw_name, sizeof(raw_name), "rdisk%d", c->bsd_unit);
		(void)macho_diskimage_devdir_mknod(&c->dev_dir, blk_name,
						   devt, c->bsd_uid,
						   c->bsd_gid, c->bsd_mode);
		(void)macho_diskimage_devdir_mknod(&c->dev_dir, raw_name,
						   devt, c->bsd_uid,
						   c->bsd_gid, c->bsd_mode);
		c->media_devnodes_created = true;
	}

	scheme_id = macho_diskimage_alloc_entry_id();
	media_id = macho_diskimage_alloc_entry_id();
	cont_id = macho_diskimage_alloc_entry_id();
	c->container_entry_id = cont_id;

	sdesc = (struct macho_io_service_description) {
		.entry_id = scheme_id,
		.parent_id = parent_id,
		.backend_kind = MACHO_APFS_BACKEND_SCHEME,
		.backend_cookie = cont_id,
		.name = "AppleAPFSContainerScheme",
		.classes = apfs_scheme_classes,
		.class_count = ARRAY_SIZE(apfs_scheme_classes),
	};
	svc = macho_io_service_create_with_strings(&sdesc, scheme_props,
						   ARRAY_SIZE(scheme_props));
	if (IS_ERR(svc) || macho_io_service_register(svc)) {
		if (!IS_ERR(svc)) {
			macho_io_service_terminate(svc);
			macho_io_service_put(svc);
		}
		goto fail;
	}
	c->scheme_svc = svc;

	err = apfs_build_media_props(c, &b);
	if (err) {
		apfs_ser_free(&b);
		goto fail;
	}
	mdesc = (struct macho_io_service_description) {
		.entry_id = media_id,
		.parent_id = scheme_id,
		.backend_kind = MACHO_APFS_BACKEND_MEDIA,
		.backend_cookie = cont_id,
		.name = "AppleAPFSMedia",
		.location = "1",
		.classes = apfs_media_classes,
		.class_count = ARRAY_SIZE(apfs_media_classes),
		.properties = b.words,
		.properties_size = apfs_ser_bytes(&b),
	};
	svc = macho_io_service_create(&mdesc);
	apfs_ser_free(&b);
	if (IS_ERR(svc) || macho_io_service_register(svc)) {
		if (!IS_ERR(svc)) {
			macho_io_service_terminate(svc);
			macho_io_service_put(svc);
		}
		goto fail;
	}
	c->media_svc = svc;

	err = apfs_build_container_props(c, &b);
	if (err) {
		apfs_ser_free(&b);
		goto fail;
	}
	cdesc = (struct macho_io_service_description) {
		.entry_id = cont_id,
		.parent_id = media_id,
		.backend_kind = MACHO_APFS_BACKEND_CONTAINER,
		.backend_cookie = cont_id,
		.name = "AppleAPFSContainer",
		.classes = apfs_container_classes,
		.class_count = ARRAY_SIZE(apfs_container_classes),
		.properties = b.words,
		.properties_size = apfs_ser_bytes(&b),
	};
	svc = macho_io_service_create(&cdesc);
	apfs_ser_free(&b);
	if (IS_ERR(svc) || macho_io_service_register(svc)) {
		if (!IS_ERR(svc)) {
			macho_io_service_terminate(svc);
			macho_io_service_put(svc);
		}
		goto fail;
	}
	c->container_svc = svc;

	scoped_guard(mutex, &c->lock) {
		bool restored = !c->is_external_bdev &&
				apfs_persist_try_restore_locked(c);

		if (!restored && IS_BUILTIN(CONFIG_APFS_FS) &&
		    c->store_devt != 0 && c->read_store) {
			struct macho_apfs_probe_result *probe;

			probe = kvzalloc(sizeof(*probe), GFP_KERNEL);
			if (probe &&
			    apfs_probe_store_volumes(c->read_store, c->io_ctx,
						     desc->store_size_bytes,
						     probe)) {
				c->block_size = probe->block_size;
				c->block_count = probe->block_count;
				c->xp_data_end_block = probe->xp_data_end_block;
				memcpy(c->nxsb_snapshot, probe->nxsb_raw,
				       APFS_DEFAULT_BLOCK_SIZE);
				if (probe->volume_count > 0) {
					c->is_native_container = true;
					for (u32 i = 0;
					     i < ARRAY_SIZE(probe->volumes);
					     i++) {
						const struct macho_apfs_probed_vol *pv =
							&probe->volumes[i];
						s32 req_slot;

						if (!pv->present)
							continue;
						req_slot = (pv->fs_index < APFS_MAX_VOLUMES &&
							    !c->volumes[pv->fs_index]) ?
							   (s32)pv->fs_index : -1;
						(void)apfs_add_volume_ext_locked(
							c, req_slot, pv->name,
							pv->uuid, pv->role,
							pv->case_sensitive,
							pv->vol_group_uuid,
							pv->reserve_bytes,
							pv->quota_bytes,
							pv, NULL);
					}
				}
			}
			kvfree(probe);
		}
		if (!restored && !c->is_native_container &&
		    (!IS_BUILTIN(CONFIG_APFS_FS) || !c->store_devt))
			apfs_scan_initial_apsb_locked(c);
	}

	scoped_guard(mutex, &apfs_global_lock)
		list_add_tail(&c->node, &apfs_containers);

	if (out_phys_uuid)
		strscpy(out_phys_uuid, c->phys_uuid_str, 37);
	return true;

fail:
	apfs_teardown_container(c);
	apfs_container_put(c);
	return false;
}

void macho_apfs_detach_store(u64 store_key)
{
	struct apfs_container *victim = NULL, *iter;

	scoped_guard(mutex, &apfs_global_lock) {
		list_for_each_entry(iter, &apfs_containers, node) {
			if (iter->store_key == store_key) {
				list_del_init(&iter->node);
				victim = iter;
				break;
			}
		}
	}
	if (victim) {
		apfs_teardown_container(victim);
		apfs_container_put(victim);
	}
}

void macho_apfs_flush_device_stores(u64 device_entry_id)
{
	struct apfs_container *batch[16];
	unsigned int cnt = 0;
	struct apfs_container *iter;

	scoped_guard(mutex, &apfs_global_lock) {
		list_for_each_entry(iter, &apfs_containers, node) {
			if (iter->device_entry_id == device_entry_id &&
			    cnt < ARRAY_SIZE(batch))
				batch[cnt++] = apfs_container_get(iter);
		}
	}
	for (unsigned int i = 0; i < cnt; i++) {
		scoped_guard(mutex, &batch[i]->lock)
			apfs_persist_flush_locked(batch[i]);
		apfs_container_put(batch[i]);
	}
}

void macho_apfs_detach_device_stores(u64 device_entry_id)
{
	for (;;) {
		struct apfs_container *victim = NULL, *iter;

		scoped_guard(mutex, &apfs_global_lock) {
			list_for_each_entry(iter, &apfs_containers, node) {
				if (iter->device_entry_id == device_entry_id) {
					list_del_init(&iter->node);
					victim = iter;
					break;
				}
			}
		}
		if (!victim)
			break;
		apfs_teardown_container(victim);
		apfs_container_put(victim);
	}
}

/*
 * External physical disk (virtio / GPT / whole-disk) APFS container discovery.
 * Main system volumes (/, /System/Volumes/Data, /System/Volumes/Preboot) and
 * their host boot disk(s) are strictly excluded so ext4 + dm-verity boot
 * volumes remain untouched.
 */
#define APFS_EXT_STORE_KEY_TAG		BIT_ULL(62)
#define APFS_IO_MEDIA_DISK_MASK		GENMASK_ULL(39, 0)
#define APFS_IO_MEDIA_PART_SHIFT	40
#define APFS_IO_MEDIA_GEN_SHIFT		48
#define APFS_IO_MEDIA_ID_BASE		0x6000000000000000ULL
#define APFS_IO_MEDIA_DEVICE_ID_BASE	0x6800000000000000ULL
#define APFS_EXT_MAX_MEDIA_DISKS	8U
#define APFS_EXT_MAX_PARTS		32U

static DEFINE_MUTEX(apfs_ext_scan_lock);
static DEFINE_SPINLOCK(apfs_ext_fp_lock);
static struct path apfs_ext_root;
static struct path apfs_ext_dev_dir;
static u64 apfs_ext_last_fp;
static bool apfs_ext_all_svcs_ready;
static bool apfs_ext_scanning;

struct apfs_ext_boot_devs {
	dev_t sys_dev;
	dev_t data_dev;
	dev_t preboot_dev;
	dev_t sys_whole;
	dev_t data_whole;
	dev_t preboot_whole;
};

struct apfs_ext_part_snap {
	u32 partno;
	dev_t devt;
	u64 bytes;
	bool ro;
};

static bool apfs_ext_bdev_read_store(void *ctx, u64 offset, void *dst,
				     size_t len)
{
	dev_t devt = ctx ? *(const dev_t *)ctx : 0;
	struct file *bdev_file;
	loff_t pos = (loff_t)offset;
	ssize_t rd;

	if (!devt || !len)
		return len == 0;
	bdev_file = bdev_file_open_by_dev(devt, BLK_OPEN_READ, NULL, NULL);
	if (IS_ERR(bdev_file))
		return false;
	rd = kernel_read(bdev_file, dst, len, &pos);
	fput(bdev_file);
	return rd == (ssize_t)len;
}

static bool apfs_ext_bdev_write_store(void *ctx, u64 offset, const void *src,
				      size_t len)
{
	dev_t devt = ctx ? *(const dev_t *)ctx : 0;
	struct file *bdev_file;
	loff_t pos = (loff_t)offset;
	ssize_t wr;

	if (!devt || !len)
		return len == 0;
	bdev_file = bdev_file_open_by_dev(devt, BLK_OPEN_READ | BLK_OPEN_WRITE,
					  NULL, NULL);
	if (IS_ERR(bdev_file))
		return false;
	wr = kernel_write(bdev_file, src, len, &pos);
	(void)sync_blockdev(file_bdev(bdev_file));
	fput(bdev_file);
	return wr == (ssize_t)len;
}

static void apfs_ext_resolve_boot_devs(const struct path *root,
				       struct apfs_ext_boot_devs *devs)
{
	struct darwin_task *dt;
	struct block_device *bdev;
	bool saved;

	memset(devs, 0, sizeof(*devs));
	if (!root || !root->dentry)
		return;
	bdev = root->dentry->d_sb->s_bdev;
	if (bdev) {
		devs->sys_dev = bdev->bd_dev;
		if (bdev->bd_disk && bdev->bd_disk->part0)
			devs->sys_whole = bdev->bd_disk->part0->bd_dev;
	}

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		struct path sub = {};

		if (!vfs_path_lookup(root->dentry, root->mnt,
				     "System/Volumes/Data",
				     LOOKUP_DIRECTORY, &sub)) {
			if (sub.mnt != root->mnt && sub.mnt->mnt_sb->s_bdev) {
				struct block_device *db = sub.mnt->mnt_sb->s_bdev;

				devs->data_dev = db->bd_dev;
				if (db->bd_disk && db->bd_disk->part0)
					devs->data_whole =
						db->bd_disk->part0->bd_dev;
			}
			path_put(&sub);
		}
		sub = (struct path){};
		if (!vfs_path_lookup(root->dentry, root->mnt,
				     "System/Volumes/Preboot",
				     LOOKUP_DIRECTORY, &sub)) {
			if (sub.mnt != root->mnt && sub.mnt->mnt_sb->s_bdev) {
				struct block_device *pb = sub.mnt->mnt_sb->s_bdev;

				devs->preboot_dev = pb->bd_dev;
				if (pb->bd_disk && pb->bd_disk->part0)
					devs->preboot_whole =
						pb->bd_disk->part0->bd_dev;
			}
			path_put(&sub);
		}
	}
	apfs_exit_internal_vfs(dt, saved);
}

static bool apfs_ext_is_boot_bdev(const struct block_device *bdev,
				  const struct apfs_ext_boot_devs *devs)
{
	dev_t d, whole = 0;

	if (!bdev || !devs)
		return true;
	d = bdev->bd_dev;
	if (bdev->bd_disk && bdev->bd_disk->part0)
		whole = bdev->bd_disk->part0->bd_dev;
	if (d && (d == devs->sys_dev || d == devs->data_dev ||
		  d == devs->preboot_dev || d == devs->sys_whole ||
		  d == devs->data_whole || d == devs->preboot_whole))
		return true;
	if (whole && (whole == devs->sys_dev || whole == devs->data_dev ||
		      whole == devs->preboot_dev || whole == devs->sys_whole ||
		      whole == devs->data_whole || whole == devs->preboot_whole))
		return true;
	return false;
}

static void apfs_ext_mark_store_media(struct macho_io_service *media_svc,
				      bool set_content)
{
	struct macho_io_property_snapshot *base, *merged;
	struct apfs_ser_buf patch;

	if (!media_svc)
		return;
	base = macho_io_service_properties(media_svc);
	if (!base)
		return;

	apfs_ser_init(&patch);
	apfs_ser_dict_begin(&patch, NULL);
	apfs_ser_add_bool(&patch, "Leaf", false);
	if (set_content) {
		apfs_ser_add_str(&patch, "Content",
				 "EF57347C-0000-11AA-AA11-00306543ECAC");
		apfs_ser_add_str(&patch, "Content Hint",
				 "EF57347C-0000-11AA-AA11-00306543ECAC");
	}
	apfs_ser_dict_end(&patch);

	if (apfs_ser_ok(&patch)) {
		merged = macho_io_properties_merge(base->data, base->size,
						   patch.words,
						   (u32)apfs_ser_bytes(&patch));
		if (!IS_ERR_OR_NULL(merged)) {
			(void)macho_io_service_restore_properties(media_svc,
								  merged);
			macho_io_properties_put(merged);
		}
	}
	apfs_ser_free(&patch);
	macho_io_properties_put(base);
}

static bool apfs_ext_fast_fp(struct dentry *dev_dentry, u64 *out_fp)
{
	static const char * const names[APFS_EXT_MAX_MEDIA_DISKS] = {
		"disk0", "disk1", "disk2", "disk3",
		"disk4", "disk5", "disk6", "disk7",
	};
	bool is_mem_fs;
	u64 fp = 0x517cc1b727220a95ULL;

	if (!dev_dentry || d_unlinked(dev_dentry) || d_mountpoint(dev_dentry))
		return false;
	is_mem_fs = d_inode(dev_dentry)->i_op->lookup == simple_lookup;
	for (unsigned int u = 1; u < APFS_EXT_MAX_MEDIA_DISKS; u++) {
		struct qstr q = QSTR_INIT(names[u], 5);
		struct dentry *d;
		dev_t rdev = 0;

		q.hash = full_name_hash(dev_dentry, q.name, q.len);
		d = d_lookup(dev_dentry, &q);
		if (!d) {
			if (!is_mem_fs)
				return false;
		} else {
			struct inode *ino = d_backing_inode(d);

			if (ino && S_ISBLK(ino->i_mode))
				rdev = ino->i_rdev;
			dput(d);
		}
		fp = rol64(fp, 11) ^ ((u64)u << 32) ^ (u32)rdev;
	}
	*out_fp = fp;
	return true;
}

void macho_apfs_sync_external_disks(void)
{
	struct apfs_ext_part_snap *parts __free(kfree) = NULL;
	struct apfs_ext_boot_devs boot_devs;
	u64 seen_keys[32];
	unsigned int seen_cnt = 0;
	bool all_svcs_ready = true;
	struct dentry *cached_dev = NULL;
	u64 fp = 0;

	if (!IS_BUILTIN(CONFIG_APFS_FS))
		return;

	scoped_guard(spinlock, &apfs_ext_fp_lock) {
		if (apfs_ext_dev_dir.dentry &&
		    !d_unlinked(apfs_ext_dev_dir.dentry) &&
		    !d_mountpoint(apfs_ext_dev_dir.dentry))
			cached_dev = dget(apfs_ext_dev_dir.dentry);
	}
	if (cached_dev) {
		bool ok = apfs_ext_fast_fp(cached_dev, &fp);

		dput(cached_dev);
		if (ok) {
			scoped_guard(spinlock, &apfs_ext_fp_lock) {
				if (apfs_ext_all_svcs_ready &&
				    apfs_ext_last_fp == fp)
					return;
			}
		}
	}

	if (!mutex_trylock(&apfs_ext_scan_lock))
		return;
	if (apfs_ext_scanning) {
		mutex_unlock(&apfs_ext_scan_lock);
		return;
	}
	apfs_ext_scanning = true;

	if (!apfs_ext_root.dentry) {
		struct path cand;
		struct super_block *sb;

		if (!current->fs || (current->flags & PF_EXITING))
			goto out_unlock;
		get_fs_root(current->fs, &cand);
		sb = cand.dentry->d_sb;
		if (cand.dentry != sb->s_root ||
		    cand.dentry != cand.mnt->mnt_root ||
		    !macho_recovery_verity_volume(sb)) {
			path_put(&cand);
			goto out_unlock;
		}
		apfs_ext_root = cand;
	}
	if (!apfs_ext_dev_dir.dentry ||
	    d_unlinked(apfs_ext_dev_dir.dentry) ||
	    d_mountpoint(apfs_ext_dev_dir.dentry)) {
		struct darwin_task *dt;
		struct path dp = {}, old = {};
		bool saved;
		int err;

		saved = apfs_enter_internal_vfs(&dt);
		scoped_with_kernel_creds()
			err = vfs_path_lookup(apfs_ext_root.dentry,
					      apfs_ext_root.mnt, "dev",
					      LOOKUP_DIRECTORY, &dp);
		apfs_exit_internal_vfs(dt, saved);
		if (err)
			goto out_unlock;
		scoped_guard(spinlock, &apfs_ext_fp_lock) {
			old = apfs_ext_dev_dir;
			apfs_ext_dev_dir = dp;
		}
		if (old.dentry)
			path_put(&old);
	}

	parts = kcalloc(APFS_EXT_MAX_PARTS, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		goto out_unlock;

	apfs_ext_resolve_boot_devs(&apfs_ext_root, &boot_devs);

	for (unsigned int unit = 1; unit < APFS_EXT_MAX_MEDIA_DISKS; unit++) {
		struct darwin_task *dt;
		struct file *node, *bdev_file;
		struct block_device *whole_bdev;
		struct gendisk *disk;
		char dev_rel[20];
		bool saved, is_blk, has_gpt;
		dev_t rdev;
		u64 disk_cookie;

		snprintf(dev_rel, sizeof(dev_rel), "dev/disk%u", unit);
		saved = apfs_enter_internal_vfs(&dt);
		scoped_with_kernel_creds()
			node = file_open_root(&apfs_ext_root, dev_rel,
					      O_PATH | O_NOFOLLOW, 0);
		apfs_exit_internal_vfs(dt, saved);
		if (IS_ERR(node))
			continue;
		is_blk = S_ISBLK(file_inode(node)->i_mode);
		rdev = file_inode(node)->i_rdev;
		fput(node);
		if (!is_blk)
			continue;

		bdev_file = bdev_file_open_by_dev(rdev, BLK_OPEN_READ, NULL,
						  NULL);
		if (IS_ERR(bdev_file))
			continue;
		whole_bdev = file_bdev(bdev_file);
		if (bdev_is_partition(whole_bdev) ||
		    macho_diskimage_is_bdev(whole_bdev) ||
		    macho_apfs_is_bdev(whole_bdev) ||
		    apfs_ext_is_boot_bdev(whole_bdev, &boot_devs)) {
			fput(bdev_file);
			continue;
		}
		disk = whole_bdev->bd_disk;
		disk_cookie = READ_ONCE(disk->diskseq);
		if (!disk_cookie || disk_cookie > APFS_IO_MEDIA_DISK_MASK) {
			fput(bdev_file);
			continue;
		}
		has_gpt = READ_ONCE(disk->macho_gpt);

		if (!has_gpt) {
			u64 media_id = APFS_IO_MEDIA_ID_BASE + disk_cookie;
			struct macho_io_service *media_svc =
				macho_io_service_find(media_id, false);

			if (!media_svc) {
				all_svcs_ready = false;
			} else {
				dev_t local_devt = whole_bdev->bd_dev;
				u64 skey = APFS_EXT_STORE_KEY_TAG |
					   (disk_cookie << 8);
				struct macho_apfs_store_desc sdesc = {
					.store_key = skey,
					.device_entry_id =
						APFS_IO_MEDIA_DEVICE_ID_BASE +
						disk_cookie,
					.store_media_svc = media_svc,
					.store_bdev = whole_bdev,
					.store_devt = local_devt,
					.store_base_bytes = 0,
					.store_size_bytes =
						bdev_nr_bytes(whole_bdev),
					.dev_dir = &apfs_ext_dev_dir,
					.bsd_uid = 0,
					.bsd_gid = 80,
					.bsd_mode = 0640,
					.writable = !bdev_read_only(whole_bdev),
					.removable = !!(disk->flags &
							GENHD_FL_REMOVABLE),
					.is_external_bdev = true,
					.read_store = apfs_ext_bdev_read_store,
					.write_store = apfs_ext_bdev_write_store,
					.io_ctx = &local_devt,
				};
				char phys_uuid[37] = {};

				if (macho_apfs_sync_store(&sdesc, phys_uuid)) {
					apfs_ext_mark_store_media(media_svc,
								  true);
					if (seen_cnt < ARRAY_SIZE(seen_keys))
						seen_keys[seen_cnt++] = skey;
				}
				macho_io_service_put(media_svc);
			}
		} else {
			unsigned int pcnt = 0;
			u8 gen = READ_ONCE(disk->macho_part_gen) ?: 1;
			struct block_device *part;
			unsigned long idx;

			rcu_read_lock();
			xa_for_each_start(&disk->part_tbl, idx, part, 1) {
				u32 pno = bdev_partno(part);
				u64 pbytes = bdev_nr_bytes(part);

				if (!pno || pno > 255 || !pbytes ||
				    apfs_ext_is_boot_bdev(part, &boot_devs))
					continue;
				if (pcnt < APFS_EXT_MAX_PARTS) {
					parts[pcnt++] = (struct apfs_ext_part_snap) {
						.partno = pno,
						.devt = part->bd_dev,
						.bytes = pbytes,
						.ro = bdev_read_only(part),
					};
				}
			}
			rcu_read_unlock();

			for (unsigned int pi = 0; pi < pcnt; pi++) {
				u64 pcookie = disk_cookie |
					((u64)parts[pi].partno << APFS_IO_MEDIA_PART_SHIFT) |
					((u64)gen << APFS_IO_MEDIA_GEN_SHIFT);
				u64 media_id = APFS_IO_MEDIA_ID_BASE + pcookie;
				struct macho_io_service *media_svc =
					macho_io_service_find(media_id, false);

				if (!media_svc) {
					all_svcs_ready = false;
					continue;
				}
				{
					dev_t local_devt = parts[pi].devt;
					u64 skey = APFS_EXT_STORE_KEY_TAG |
						   (disk_cookie << 8) |
						   (u64)parts[pi].partno;
					struct macho_apfs_store_desc sdesc = {
						.store_key = skey,
						.device_entry_id =
							APFS_IO_MEDIA_DEVICE_ID_BASE +
							disk_cookie,
						.store_media_svc = media_svc,
						.store_devt = local_devt,
						.store_base_bytes = 0,
						.store_size_bytes =
							parts[pi].bytes,
						.dev_dir = &apfs_ext_dev_dir,
						.bsd_uid = 0,
						.bsd_gid = 80,
						.bsd_mode = 0640,
						.writable = !parts[pi].ro &&
							!bdev_read_only(whole_bdev),
						.removable = !!(disk->flags &
								GENHD_FL_REMOVABLE),
						.is_external_bdev = true,
						.read_store =
							apfs_ext_bdev_read_store,
						.write_store =
							apfs_ext_bdev_write_store,
						.io_ctx = &local_devt,
					};
					char phys_uuid[37] = {};

					if (macho_apfs_sync_store(&sdesc,
								  phys_uuid)) {
						apfs_ext_mark_store_media(
							media_svc, false);
						if (seen_cnt <
						    ARRAY_SIZE(seen_keys))
							seen_keys[seen_cnt++] =
								skey;
					}
				}
				macho_io_service_put(media_svc);
			}
		}
		fput(bdev_file);
	}

	if (all_svcs_ready) {
		for (;;) {
			u64 stale_key = 0;
			struct apfs_container *iter;

			scoped_guard(mutex, &apfs_global_lock) {
				list_for_each_entry(iter, &apfs_containers,
						    node) {
					bool keep = false;

					if (!iter->is_external_bdev)
						continue;
					for (unsigned int i = 0;
					     i < seen_cnt; i++) {
						if (seen_keys[i] ==
						    iter->store_key) {
							keep = true;
							break;
						}
					}
					if (!keep) {
						stale_key = iter->store_key;
						break;
					}
				}
			}
			if (!stale_key)
				break;
			macho_apfs_detach_store(stale_key);
		}
	}

	if (apfs_ext_dev_dir.dentry &&
	    apfs_ext_fast_fp(apfs_ext_dev_dir.dentry, &fp)) {
		scoped_guard(spinlock, &apfs_ext_fp_lock) {
			apfs_ext_last_fp = fp;
			apfs_ext_all_svcs_ready = all_svcs_ready;
		}
	}

out_unlock:
	apfs_ext_scanning = false;
	mutex_unlock(&apfs_ext_scan_lock);
}

/*
 * VFS mount("apfs", ...), unmount notification, and statfs hooks.
 */
static unsigned long apfs_darwin_to_ms_flags(u32 flags)
{
	unsigned long native = 0;

	if (flags & 0x00000001U)
		native |= MS_RDONLY;
	if (flags & 0x00000002U)
		native |= MS_SYNCHRONOUS;
	if (flags & 0x00000004U)
		native |= MS_NOEXEC;
	if (flags & 0x00000008U)
		native |= MS_NOSUID;
	if (flags & 0x00000010U)
		native |= MS_NODEV;
	if (flags & 0x10000000U)
		native |= MS_NOATIME;
	else
		native |= MS_STRICTATIME;
	return native;
}

static dev_t apfs_resolve_devnode_devt(const char *base_no_r, bool *out_ro,
				       bool *out_is_boot)
{
	struct apfs_ext_boot_devs boot_devs = {};
	struct darwin_task *dt;
	struct path root = {}, dpath = {};
	struct file *bdev_file;
	char blk_path[64];
	dev_t rdev = 0;
	bool saved;

	if (out_ro)
		*out_ro = true;
	if (out_is_boot)
		*out_is_boot = false;
	if (!current->fs || (current->flags & PF_EXITING))
		return 0;

	get_fs_root(current->fs, &root);
	apfs_ext_resolve_boot_devs(&root, &boot_devs);

	snprintf(blk_path, sizeof(blk_path), "/dev/%s", base_no_r);
	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		if (!kern_path(blk_path, LOOKUP_FOLLOW, &dpath)) {
			struct inode *ino = d_backing_inode(dpath.dentry);

			if (ino && S_ISBLK(ino->i_mode))
				rdev = ino->i_rdev;
			path_put(&dpath);
		}
	}
	apfs_exit_internal_vfs(dt, saved);
	path_put(&root);
	if (!rdev)
		return 0;

	bdev_file = bdev_file_open_by_dev(rdev, BLK_OPEN_READ, NULL, NULL);
	if (IS_ERR(bdev_file))
		return 0;
	if (out_ro)
		*out_ro = bdev_read_only(file_bdev(bdev_file));
	if (out_is_boot)
		*out_is_boot = apfs_ext_is_boot_bdev(file_bdev(bdev_file),
						     &boot_devs);
	fput(bdev_file);
	return rdev;
}

static struct apfs_container *apfs_find_container_by_unit(int unit)
{
	struct apfs_container *iter;

	guard(mutex)(&apfs_global_lock);
	list_for_each_entry(iter, &apfs_containers, node) {
		if (!iter->terminated && iter->bsd_unit == unit)
			return apfs_container_get(iter);
	}
	return NULL;
}

static struct apfs_container *
apfs_find_container_by_store_devt(dev_t store_devt, u32 *out_fs_idx)
{
	struct apfs_container *iter;

	if (!store_devt)
		return NULL;
	guard(mutex)(&apfs_global_lock);
	list_for_each_entry(iter, &apfs_containers, node) {
		if (iter->terminated || iter->store_devt != store_devt)
			continue;
		for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
			if (iter->volumes[i]) {
				*out_fs_idx = i;
				return apfs_container_get(iter);
			}
		}
	}
	return NULL;
}

int macho_apfs_mount_volume(const char *dev_name, const struct path *target,
			    u32 darwin_flags)
{
	const char *base;
	unsigned int unit = 0, slice = 0;
	char dummy;
	struct apfs_container *c = NULL;
	struct vfsmount *kern_mnt = NULL;
	unsigned long ms_flags;
	bool is_native = false;
	bool eff_writable = false, any_rw_in_container = false;
	u32 fs_idx = 0, native_vol_nr = 0;
	dev_t store_devt = 0, vdev = 0;
	char v_dev_path[40] = {};
	int err;

	if (!dev_name || strncmp(dev_name, "/dev/", 5))
		return -EINVAL;
	base = dev_name + 5;
	if (base[0] == 'r')
		base++;

	if (sscanf(base, "disk%us%u%c", &unit, &slice, &dummy) == 2) {
		if (unit < 1 || slice < 1 || slice > APFS_MAX_VOLUMES)
			return -ENXIO;
		fs_idx = slice - 1;
		c = apfs_find_container_by_unit((int)unit);
		if (!c) {
			macho_apfs_sync_external_disks();
			c = apfs_find_container_by_unit((int)unit);
		}
	} else if (sscanf(base, "disk%u%c", &unit, &dummy) != 1 || unit < 1) {
		return -ENXIO;
	}

	if (!c) {
		bool raw_ro = true, is_boot = false;
		dev_t phys_devt;

		macho_apfs_sync_external_disks();
		phys_devt = apfs_resolve_devnode_devt(base, &raw_ro, &is_boot);
		if (!phys_devt || is_boot)
			return -ENXIO;
		c = apfs_find_container_by_store_devt(phys_devt, &fs_idx);
		if (!c) {
			struct file_system_type *type;
			struct darwin_task *dt;
			char src[32], opts[64], norm_dev[40];
			bool saved;

			if (!IS_BUILTIN(CONFIG_APFS_FS))
				return -ENXIO;
			if (raw_ro && !(darwin_flags & 0x00000001U))
				return -EROFS;
			ms_flags = apfs_darwin_to_ms_flags(darwin_flags);
			if (raw_ro)
				ms_flags |= MS_RDONLY;
			snprintf(src, sizeof(src), "bdev:%u:%u",
				 MAJOR(phys_devt), MINOR(phys_devt));
			snprintf(opts, sizeof(opts), "vol=0,vdev=%u%s",
				 new_encode_dev(phys_devt),
				 (ms_flags & MS_RDONLY) ? "" : ",readwrite");
			snprintf(norm_dev, sizeof(norm_dev), "/dev/%s", base);
			type = get_fs_type("apfs");
			if (!type)
				return -ENODEV;
			saved = apfs_enter_internal_vfs(&dt);
			scoped_with_kernel_creds()
				kern_mnt = vfs_kern_mount(type,
							  ms_flags & MS_RDONLY,
							  src, opts);
			apfs_exit_internal_vfs(dt, saved);
			put_filesystem(type);
			if (IS_ERR(kern_mnt))
				return PTR_ERR(kern_mnt);
			err = path_mount_kern_clone(kern_mnt, norm_dev, target,
						    ms_flags);
			mntput(kern_mnt);
			return err;
		}
	}

	mutex_lock(&c->lock);
	if (!c->terminated && c->volumes[fs_idx]) {
		struct apfs_volume *v = c->volumes[fs_idx];

		strscpy(v_dev_path, v->dev_path, sizeof(v_dev_path));
		if (v->is_native) {
			is_native = true;
			eff_writable = c->writable && v->rw_capable;
			native_vol_nr = v->on_disk_vol_nr;
			vdev = v->disk ? disk_devt(v->disk) : 0;
			store_devt = c->store_devt;
			if (c->writable) {
				for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
					if (c->volumes[i] &&
					    c->volumes[i]->rw_capable) {
						any_rw_in_container = true;
						break;
					}
				}
			}
		} else if (v->kern_mnt) {
			eff_writable = c->writable;
			if (!eff_writable && !(darwin_flags & 0x00000001U)) {
				mutex_unlock(&c->lock);
				apfs_container_put(c);
				return -EROFS;
			}
			kern_mnt = mntget(v->kern_mnt);
		}
	}
	mutex_unlock(&c->lock);

	if (is_native) {
		struct file_system_type *type;
		struct darwin_task *dt;
		char src[32], opts[96];
		dev_t actual_s_dev;
		bool saved;

		if (!store_devt || !IS_BUILTIN(CONFIG_APFS_FS)) {
			apfs_container_put(c);
			return -ENXIO;
		}
		if (!eff_writable && !(darwin_flags & 0x00000001U)) {
			apfs_container_put(c);
			return -EROFS;
		}
		ms_flags = apfs_darwin_to_ms_flags(darwin_flags);
		if (!eff_writable)
			ms_flags |= MS_RDONLY;

		snprintf(src, sizeof(src), "bdev:%u:%u",
			 MAJOR(store_devt), MINOR(store_devt));
		snprintf(opts, sizeof(opts), "vol=%u,vdev=%u%s%s",
			 native_vol_nr, new_encode_dev(vdev),
			 (ms_flags & MS_RDONLY) ? "" : ",readwrite",
			 (any_rw_in_container && (ms_flags & MS_RDONLY)) ?
			 ",writable_nx" : "");

		type = get_fs_type("apfs");
		if (!type) {
			apfs_container_put(c);
			return -ENODEV;
		}
		saved = apfs_enter_internal_vfs(&dt);
		scoped_with_kernel_creds()
			kern_mnt = vfs_kern_mount(type, ms_flags & MS_RDONLY,
						  src, opts);
		apfs_exit_internal_vfs(dt, saved);
		put_filesystem(type);
		if (IS_ERR(kern_mnt)) {
			err = PTR_ERR(kern_mnt);
			apfs_container_put(c);
			return err;
		}
		actual_s_dev = kern_mnt->mnt_sb->s_dev;
		err = path_mount_kern_clone(kern_mnt,
					    v_dev_path[0] ? v_dev_path : dev_name,
					    target, ms_flags);
		mntput(kern_mnt);

		if (!err) {
			scoped_guard(mutex, &c->lock) {
				struct apfs_volume *v = c->volumes[fs_idx];

				if (v) {
					v->mounted_s_dev = actual_s_dev;
					atomic_inc(&v->mount_count);
					apfs_refresh_volume_props_locked(c, v);
				}
			}
		}
		apfs_container_put(c);
		return err;
	}

	if (!kern_mnt) {
		apfs_container_put(c);
		return -ENXIO;
	}

	ms_flags = apfs_darwin_to_ms_flags(darwin_flags);
	if (!eff_writable)
		ms_flags |= MS_RDONLY;
	err = path_mount_kern_clone(kern_mnt,
				    v_dev_path[0] ? v_dev_path : dev_name,
				    target, ms_flags);
	mntput(kern_mnt);

	if (!err) {
		scoped_guard(mutex, &c->lock) {
			struct apfs_volume *v = c->volumes[fs_idx];

			if (v) {
				atomic_inc(&v->mount_count);
				apfs_refresh_volume_props_locked(c, v);
			}
		}
	}
	apfs_container_put(c);
	return err;
}

static bool apfs_volume_matches_sb(const struct apfs_volume *v,
				   const struct super_block *sb)
{
	if (!v || !sb)
		return false;
	if (sb->s_magic == MACHO_APFS_SUPER_MAGIC) {
		if (!v->is_native)
			return false;
		if (v->mounted_s_dev && v->mounted_s_dev == sb->s_dev)
			return true;
		return v->disk && disk_devt(v->disk) == sb->s_dev;
	}
	return v->kern_mnt && v->kern_mnt->mnt_sb == sb;
}

static inline bool apfs_sb_maybe_managed(const struct super_block *sb)
{
	const struct darwin_sb *dsb;

	if (!sb)
		return false;
	if (sb->s_magic == MACHO_APFS_SUPER_MAGIC)
		return true;
	if (sb->s_magic != TMPFS_MAGIC)
		return false;
	dsb = darwin_sb(sb);
	return unlikely(dsb && READ_ONCE(dsb->is_apfs_tmpfs));
}

void macho_apfs_notify_umount(struct super_block *sb)
{
	struct apfs_container *c = NULL, *iter;
	u32 matched_idx = 0;

	if (!apfs_sb_maybe_managed(sb))
		return;

	scoped_guard(mutex, &apfs_global_lock) {
		list_for_each_entry(iter, &apfs_containers, node) {
			for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
				struct apfs_volume *v = iter->volumes[i];

				if (apfs_volume_matches_sb(v, sb)) {
					c = apfs_container_get(iter);
					matched_idx = i;
					break;
				}
			}
			if (c)
				break;
		}
	}
	if (!c)
		return;

	scoped_guard(mutex, &c->lock) {
		struct apfs_volume *v = c->volumes[matched_idx];

		if (apfs_volume_matches_sb(v, sb)) {
			if (atomic_dec_return(&v->mount_count) <= 0) {
				atomic_set(&v->mount_count, 0);
				if (v->is_native)
					v->mounted_s_dev = 0;
			}
			apfs_refresh_volume_props_locked(c, v);
			if (!c->is_native_container)
				apfs_persist_flush_locked(c);
		}
	}
	apfs_container_put(c);
}

bool macho_apfs_statfs_source(const struct super_block *sb, char *buf,
			      size_t size)
{
	struct apfs_container *iter;
	bool found = false;

	if (!buf || !size || !apfs_sb_maybe_managed(sb))
		return false;

	guard(mutex)(&apfs_global_lock);
	list_for_each_entry(iter, &apfs_containers, node) {
		for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
			struct apfs_volume *v = iter->volumes[i];

			if (apfs_volume_matches_sb(v, sb)) {
				strscpy(buf, v->dev_path, size);
				found = true;
				break;
			}
		}
		if (found)
			break;
	}
	return found;
}

bool macho_apfs_volume_label(const struct super_block *sb, char *buf,
			     size_t size)
{
	struct apfs_container *iter;
	const struct darwin_sb *dsb;
	bool found = false;

	if (!sb || !buf || !size)
		return false;
	if (sb->s_magic == MACHO_APFS_SUPER_MAGIC)
		return apfs_vol_get_label(sb, buf, size);
	if (sb->s_magic != TMPFS_MAGIC)
		return false;
	dsb = darwin_sb(sb);
	if (likely(!dsb || !READ_ONCE(dsb->is_apfs_tmpfs)))
		return false;

	guard(mutex)(&apfs_global_lock);
	list_for_each_entry(iter, &apfs_containers, node) {
		for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
			struct apfs_volume *v = iter->volumes[i];

			if (v && v->kern_mnt && v->kern_mnt->mnt_sb == sb) {
				strscpy(buf, v->name, size);
				found = true;
				break;
			}
		}
		if (found)
			break;
	}
	return found;
}

/*
 * AppleAPFSUserClient IOKit lifecycle & MIG method dispatch (both 2865
 * MIG_IO_CONNECT_METHOD and 2872 MIG_IO_CONNECT_METHOD_VAR_OUTPUT).
 */
bool macho_apfs_is_service(const struct macho_io_service *service)
{
	const struct macho_io_service_description *desc;

	if (!service)
		return false;
	desc = macho_io_service_description(service);
	if (desc->backend_kind == MACHO_APFS_BACKEND_CONTAINER)
		return true;
	for (u32 i = 0; i < desc->class_count; i++) {
		if (desc->classes[i] &&
		    !strcmp(desc->classes[i], "AppleAPFSContainer"))
			return true;
	}
	return false;
}

bool macho_apfs_is_client(const struct macho_endpoint *endpoint)
{
	return endpoint && endpoint->kobject &&
	       endpoint->kobject_release == apfs_uc_kobject_release;
}

bool macho_apfs_client_is_open(const struct macho_endpoint *endpoint)
{
	struct apfs_user_client *uc;

	if (!macho_apfs_is_client(endpoint))
		return false;
	uc = endpoint->kobject;
	return atomic_read(&uc->closed) == 0;
}

u32 macho_apfs_client_close(struct macho_endpoint *endpoint)
{
	struct apfs_user_client *uc;

	if (!macho_apfs_is_client(endpoint))
		return APFS_IORETURN_BAD_ARGUMENT;
	uc = endpoint->kobject;
	if (atomic_xchg(&uc->closed, 1) != 0)
		return APFS_IORETURN_NOT_OPEN;

	scoped_guard(mutex, &apfs_global_lock) {
		if (!list_empty(&uc->global_node))
			list_del_init(&uc->global_node);
	}
	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	return APFS_IORETURN_SUCCESS;
}

void macho_apfs_owner_exit(struct mm_struct *mm)
{
	if (!mm)
		return;
	for (;;) {
		struct apfs_user_client *victim = NULL, *iter;

		scoped_guard(mutex, &apfs_global_lock) {
			list_for_each_entry(iter, &apfs_clients, global_node) {
				if (iter->owner_mm == mm &&
				    atomic_read(&iter->closed) == 0) {
					list_del_init(&iter->global_node);
					victim = apfs_uc_get(iter);
					break;
				}
			}
		}
		if (!victim)
			break;
		if (atomic_xchg(&victim->closed, 1) == 0 && victim->uc_svc)
			macho_io_service_terminate(victim->uc_svc);
		apfs_uc_put(victim);
	}
}

struct macho_io_service *
macho_apfs_client_get_service(struct macho_endpoint *endpoint)
{
	struct apfs_user_client *uc;

	if (!macho_apfs_client_is_open(endpoint))
		return NULL;
	uc = endpoint->kobject;
	return uc->provider_svc ? macho_io_service_get(uc->provider_svc) : NULL;
}

struct macho_io_service *
macho_apfs_client_uc_service(struct macho_endpoint *endpoint)
{
	struct apfs_user_client *uc;

	if (!macho_apfs_client_is_open(endpoint))
		return NULL;
	uc = endpoint->kobject;
	return uc->uc_svc ? macho_io_service_get(uc->uc_svc) : NULL;
}

u32 macho_apfs_service_open(struct macho_io_service *service,
			    u32 connect_type, u8 kobject_kind,
			    struct macho_endpoint **out_endpoint)
{
	const struct macho_io_service_description *sdesc;
	struct apfs_container *c = NULL, *iter;
	struct apfs_user_client *uc;
	struct macho_endpoint *ep;
	struct macho_io_service *uc_svc;
	struct macho_io_service_description udesc;
	char creator[96], comm[TASK_COMM_LEN];

	if (!out_endpoint)
		return APFS_IORETURN_BAD_ARGUMENT;
	*out_endpoint = NULL;
	if (!macho_apfs_is_service(service) || !current->mm)
		return APFS_IORETURN_BAD_ARGUMENT;
	if (connect_type != 0)
		return APFS_IORETURN_UNSUPPORTED;

	sdesc = macho_io_service_description(service);
	if (sdesc->backend_kind == MACHO_APFS_BACKEND_CONTAINER) {
		scoped_guard(mutex, &apfs_global_lock) {
			list_for_each_entry(iter, &apfs_containers, node) {
				if (!iter->terminated &&
				    iter->container_entry_id == sdesc->entry_id) {
					c = apfs_container_get(iter);
					break;
				}
			}
		}
		if (!c)
			return APFS_IORETURN_NO_DEVICE;
	}

	uc = kzalloc_obj(*uc, GFP_KERNEL_ACCOUNT);
	if (!uc) {
		apfs_container_put(c);
		return APFS_IORETURN_NO_MEMORY;
	}
	refcount_set(&uc->refs, 1);
	atomic_set(&uc->closed, 0);
	uc->is_boot_container = (c == NULL);
	INIT_LIST_HEAD(&uc->global_node);
	uc->owner_mm = current->mm;
	mmgrab(uc->owner_mm);
	uc->container = c;
	uc->provider_svc = macho_io_service_get(service);

	get_task_comm(comm, current);
	snprintf(creator, sizeof(creator), "pid %d, %s",
		 task_tgid_vnr(current), comm);
	{
		const struct macho_io_string_property uc_props[] = {
			{ "IOClass", "AppleAPFSUserClient" },
			{ "IOUserClientCreator", creator },
		};

		udesc = (struct macho_io_service_description) {
			.entry_id = macho_diskimage_alloc_entry_id(),
			.parent_id = sdesc->entry_id,
			.backend_kind = MACHO_APFS_BACKEND_USERCLIENT,
			.backend_cookie = sdesc->entry_id,
			.name = "AppleAPFSUserClient",
			.classes = apfs_uc_classes,
			.class_count = ARRAY_SIZE(apfs_uc_classes),
		};
		uc_svc = macho_io_service_create_with_strings(&udesc, uc_props,
							      ARRAY_SIZE(uc_props));
	}
	if (IS_ERR(uc_svc)) {
		apfs_uc_put(uc);
		return APFS_IORETURN_NO_MEMORY;
	}
	if (macho_io_service_register(uc_svc)) {
		macho_io_service_terminate(uc_svc);
		macho_io_service_put(uc_svc);
		apfs_uc_put(uc);
		return APFS_IORETURN_NO_MEMORY;
	}
	uc->uc_svc = uc_svc;

	ep = macho_endpoint_alloc();
	if (!ep) {
		macho_io_service_terminate(uc_svc);
		apfs_uc_put(uc);
		return APFS_IORETURN_NO_MEMORY;
	}
	ep->kobject_kind = kobject_kind;
	ep->kobject = uc;
	ep->kobject_release = apfs_uc_kobject_release;

	scoped_guard(mutex, &apfs_global_lock)
		list_add_tail(&uc->global_node, &apfs_clients);

	*out_endpoint = ep;
	return APFS_IORETURN_SUCCESS;
}

static bool apfs_caller_may_mutate(const struct apfs_container *c)
{
	kuid_t euid = current_euid();

	if (uid_eq(euid, GLOBAL_ROOT_UID))
		return true;
	return uid_eq(euid, make_kuid(&init_user_ns, c->bsd_uid));
}

static u64 apfs_volume_used_bytes_locked(const struct apfs_volume *v)
{
	struct kstatfs st;

	if (!v)
		return 0;
	if (v->is_native)
		return v->used_bytes_est;
	if (!v->kern_mnt)
		return 0;
	if (!vfs_statfs(&(struct path){ .mnt = v->kern_mnt,
					.dentry = v->kern_mnt->mnt_root },
			&st) && st.f_blocks >= st.f_bfree)
		return (st.f_blocks - st.f_bfree) *
		       (u64)max_t(long, 1L, st.f_frsize);
	return 0;
}

static void apfs_compute_space_locked(struct apfs_container *c,
				      u64 *out_total_blocks,
				      u64 *out_used_blocks,
				      u64 *out_free_blocks)
{
	u64 total_blocks = max_t(u64, 1ULL, c->size_bytes / c->block_size);
	u64 used_bytes = 0, used_blocks;

	for (u32 i = 0; i < APFS_MAX_VOLUMES; i++)
		used_bytes += apfs_volume_used_bytes_locked(c->volumes[i]);

	used_blocks = min(total_blocks,
			  DIV_ROUND_UP(used_bytes, c->block_size) + 64ULL);
	if (out_total_blocks)
		*out_total_blocks = total_blocks;
	if (out_used_blocks)
		*out_used_blocks = used_blocks;
	if (out_free_blocks)
		*out_free_blocks = total_blocks - used_blocks;
}

/*
 * APFSExtendedSpaceInfo (selectors 0x08 and 0x41) passes the returned
 * variable-size output buffer to 4-argument IOCFUnserialize(), which parses a
 * NUL-terminated OSSerialize XML plist C-string (<dict>...</dict>\0).
 */
static u32 apfs_build_extended_space_plist(struct apfs_container *c,
					   const struct apfs_volume *only_vol,
					   void **out_var, u32 *out_var_len)
{
	u64 total_blks, used_blks, free_blks;
	u64 total_bytes, used_bytes, total_reserve = 0;
	size_t cap, pos = 0;
	char *xml;

	apfs_compute_space_locked(c, &total_blks, &used_blks, &free_blks);
	total_bytes = total_blks * c->block_size;
	used_bytes = used_blks * c->block_size;
	for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
		const struct apfs_volume *v = c->volumes[i];

		if (!v)
			continue;
		total_reserve = min(total_bytes,
				    total_reserve +
				    min(v->reserve_bytes, total_bytes));
	}
	if (total_reserve > total_bytes - used_bytes)
		total_reserve = total_bytes - used_bytes;

	cap = 768 + (size_t)(only_vol ? 1U : c->volume_count) * 320;
	xml = kvmalloc(cap, GFP_KERNEL_ACCOUNT);
	if (!xml)
		return APFS_IORETURN_NO_MEMORY;

	pos += scnprintf(xml + pos, cap - pos, "<dict>");
	if (!only_vol) {
		pos += scnprintf(xml + pos, cap - pos,
				 "<key>disk%d</key><dict>"
				 "<key>size</key><integer size=\"64\">0x%llx</integer>"
				 "<key>used</key><integer size=\"64\">0x%llx</integer>"
				 "<key>reserve</key><integer size=\"64\">0x%llx</integer>"
				 "<key>Max volume count</key><integer size=\"32\">0x%x</integer>"
				 "<key>Number of volumes</key><integer size=\"32\">0x%x</integer>"
				 "</dict>",
				 c->bsd_unit, total_bytes, used_bytes,
				 total_reserve, APFS_MAX_VOLUMES,
				 c->volume_count);
		for (u32 i = 0; i < APFS_MAX_VOLUMES; i++) {
			const struct apfs_volume *v = c->volumes[i];
			u64 vol_used;

			if (!v)
				continue;
			vol_used = apfs_volume_used_bytes_locked(v);
			pos += scnprintf(xml + pos, cap - pos,
					 "<key>%s</key><dict>"
					 "<key>fs_used</key><integer size=\"64\">0x%llx</integer>"
					 "<key>fs_reserve</key><integer size=\"64\">0x%llx</integer>"
					 "<key>fs_quota</key><integer size=\"64\">0x%llx</integer>"
					 "</dict>",
					 v->bsd_name, vol_used,
					 v->reserve_bytes, v->quota_bytes);
		}
	} else {
		u64 vol_used = apfs_volume_used_bytes_locked(only_vol);

		pos += scnprintf(xml + pos, cap - pos,
				 "<key>%s</key><dict>"
				 "<key>fs_used</key><integer size=\"64\">0x%llx</integer>"
				 "<key>fs_reserve</key><integer size=\"64\">0x%llx</integer>"
				 "<key>fs_quota</key><integer size=\"64\">0x%llx</integer>"
				 "</dict>",
				 only_vol->bsd_name, vol_used,
				 only_vol->reserve_bytes,
				 only_vol->quota_bytes);
	}
	pos += scnprintf(xml + pos, cap - pos, "</dict>");
	if (pos + 1 >= cap) {
		kvfree(xml);
		return APFS_IORETURN_NO_MEMORY;
	}

	*out_var = xml;
	*out_var_len = (u32)(pos + 1);
	return APFS_IORETURN_SUCCESS;
}

static void apfs_boot_space_stats(u64 *out_total_bytes, u64 *out_used_bytes,
				  u64 *out_free_bytes)
{
	u64 total_bytes = 64ULL * SZ_1G, free_bytes = 48ULL * SZ_1G;
	struct darwin_task *dt;
	struct path root = {}, sub = {};
	struct kstatfs st;
	bool saved;

	if (current->fs && !(current->flags & PF_EXITING)) {
		get_fs_root(current->fs, &root);
		saved = apfs_enter_internal_vfs(&dt);
		scoped_with_kernel_creds() {
			if (!vfs_path_lookup(root.dentry, root.mnt,
					     "System/Volumes/Data",
					     LOOKUP_DIRECTORY, &sub) &&
			    !vfs_statfs(&sub, &st) && st.f_blocks > 0) {
				u64 bsz = (u64)max_t(long, 1L, st.f_frsize);

				total_bytes = st.f_blocks * bsz;
				free_bytes = min(st.f_blocks, st.f_bavail) * bsz;
			} else if (!vfs_statfs(&root, &st) && st.f_blocks > 0) {
				u64 bsz = (u64)max_t(long, 1L, st.f_frsize);

				total_bytes = st.f_blocks * bsz;
				free_bytes = min(st.f_blocks, st.f_bavail) * bsz;
			}
		}
		apfs_exit_internal_vfs(dt, saved);
		if (sub.dentry)
			path_put(&sub);
		path_put(&root);
	}
	total_bytes = max_t(u64, APFS_DEFAULT_BLOCK_SIZE, total_bytes);
	free_bytes = min(total_bytes, free_bytes);
	if (out_total_bytes)
		*out_total_bytes = total_bytes;
	if (out_used_bytes)
		*out_used_bytes = total_bytes - free_bytes;
	if (out_free_bytes)
		*out_free_bytes = free_bytes;
}

static u32 apfs_build_boot_extended_space_plist(bool volume_only, u32 fs_idx,
						void **out_var, u32 *out_var_len)
{
	static const char * const boot_vols[] = {
		"disk0", "disk2",
		MACHO_BOOT_APFS_VOLUME(MACHO_BOOT_APFS_SYSTEM),
		MACHO_BOOT_APFS_VOLUME(MACHO_BOOT_APFS_DATA),
		MACHO_BOOT_APFS_VOLUME(MACHO_BOOT_APFS_PREBOOT),
	};
	u64 total_bytes, used_bytes, free_bytes;
	size_t cap = 4096, pos = 0;
	char *xml;

	apfs_boot_space_stats(&total_bytes, &used_bytes, &free_bytes);
	xml = kvmalloc(cap, GFP_KERNEL_ACCOUNT);
	if (!xml)
		return APFS_IORETURN_NO_MEMORY;

	pos += scnprintf(xml + pos, cap - pos, "<dict>");
	if (!volume_only) {
		static const char * const boot_conts[] = { MACHO_BOOT_APFS_DISK, "disk1" };

		for (u32 ci = 0; ci < ARRAY_SIZE(boot_conts); ci++) {
			pos += scnprintf(xml + pos, cap - pos,
					 "<key>%s</key><dict>"
					 "<key>size</key><integer size=\"64\">0x%llx</integer>"
					 "<key>used</key><integer size=\"64\">0x%llx</integer>"
					 "<key>reserve</key><integer size=\"64\">0x0</integer>"
					 "<key>Max volume count</key><integer size=\"32\">0x%x</integer>"
					 "<key>Number of volumes</key><integer size=\"32\">0x3</integer>"
					 "</dict>",
					 boot_conts[ci], total_bytes, used_bytes,
					 APFS_MAX_VOLUMES);
		}
	}
	for (u32 vi = 0; vi < ARRAY_SIZE(boot_vols); vi++) {
		pos += scnprintf(xml + pos, cap - pos,
				 "<key>%s</key><dict>"
				 "<key>fs_used</key><integer size=\"64\">0x%llx</integer>"
				 "<key>fs_reserve</key><integer size=\"64\">0x0</integer>"
				 "<key>fs_quota</key><integer size=\"64\">0x0</integer>"
				 "</dict>",
				 boot_vols[vi], used_bytes);
	}
	for (u32 s = 1; s <= 12; s++) {
		pos += scnprintf(xml + pos, cap - pos,
				 "<key>disk1s%u</key><dict>"
				 "<key>fs_used</key><integer size=\"64\">0x%llx</integer>"
				 "<key>fs_reserve</key><integer size=\"64\">0x0</integer>"
				 "<key>fs_quota</key><integer size=\"64\">0x0</integer>"
				 "</dict>",
				 s, used_bytes);
	}
	if (fs_idx >= 12) {
		pos += scnprintf(xml + pos, cap - pos,
				 "<key>disk1s%u</key><dict>"
				 "<key>fs_used</key><integer size=\"64\">0x%llx</integer>"
				 "<key>fs_reserve</key><integer size=\"64\">0x0</integer>"
				 "<key>fs_quota</key><integer size=\"64\">0x0</integer>"
				 "</dict>",
				 fs_idx + 1, used_bytes);
	}
	pos += scnprintf(xml + pos, cap - pos, "</dict>");
	if (pos + 1 >= cap) {
		kvfree(xml);
		return APFS_IORETURN_NO_MEMORY;
	}
	*out_var = xml;
	*out_var_len = (u32)(pos + 1);
	return APFS_IORETURN_SUCCESS;
}

/*
 * Per-volume APFS unlock-record & hint storage (SecureToken / FileVault ABI)
 * with cross-reboot persistence on /System/Volumes/Data for the boot container.
 */
struct apfs_unlock_disk_hdr {
	char magic[16];
	__le32 version;
	__le32 count;
	u8 user_protected;
	u8 reserved[7];
} __packed;

struct apfs_unlock_disk_rec {
	__le16 kind;
	__le16 blob_len;
	u8 uuid[16];
	u8 blob[APFS_MAX_UNLOCK_BLOB_LEN];
} __packed;

static DEFINE_MUTEX(apfs_boot_unlock_lock);
static struct apfs_unlock_store apfs_boot_unlock;
static bool apfs_boot_unlock_loaded;

static const char * const apfs_boot_unlock_paths[] = {
	"/System/Volumes/Data/private/var/db/.dol_apfs_unlock_records",
	"/macos/System/Volumes/Data/private/var/db/.dol_apfs_unlock_records",
};

static const char * const apfs_boot_unlock_dirs[] = {
	"/System/Volumes/Data/private/var/db",
	"/macos/System/Volumes/Data/private/var/db",
};

static void apfs_boot_unlock_ensure_loaded_locked(void)
{
	struct apfs_unlock_disk_hdr hdr;
	struct darwin_task *dt;
	struct file *f = ERR_PTR(-ENOENT);
	loff_t pos = 0;
	ssize_t n;
	u32 cnt, i, slot = 0;
	bool saved;

	if (apfs_boot_unlock_loaded || !current->fs ||
	    (current->flags & PF_EXITING))
		return;

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		for (i = 0; i < ARRAY_SIZE(apfs_boot_unlock_paths); i++) {
			f = filp_open(apfs_boot_unlock_paths[i],
				      O_RDONLY | O_LARGEFILE, 0);
			if (!IS_ERR(f))
				break;
		}
		if (IS_ERR(f)) {
			for (i = 0; i < ARRAY_SIZE(apfs_boot_unlock_dirs); i++) {
				struct path dp = {};

				if (!kern_path(apfs_boot_unlock_dirs[i],
					       LOOKUP_DIRECTORY, &dp)) {
					path_put(&dp);
					apfs_boot_unlock_loaded = true;
					break;
				}
			}
		} else {
			n = kernel_read(f, &hdr, sizeof(hdr), &pos);
			if (n == sizeof(hdr) &&
			    !memcmp(hdr.magic, APFS_UNLOCK_PERSIST_MAGIC,
				    strlen(APFS_UNLOCK_PERSIST_MAGIC)) &&
			    le32_to_cpu(hdr.version) ==
				    APFS_UNLOCK_PERSIST_VERSION) {
				struct apfs_unlock_disk_rec *rec;

				rec = kmalloc(sizeof(*rec), GFP_KERNEL);
				if (rec) {
					memset(&apfs_boot_unlock, 0,
					       sizeof(apfs_boot_unlock));
					apfs_boot_unlock.user_protected =
						hdr.user_protected != 0;
					cnt = min_t(u32, le32_to_cpu(hdr.count),
						    APFS_MAX_UNLOCK_RECORDS);
					for (i = 0; i < cnt; i++) {
						u16 kind, blen;

						if (kernel_read(f, rec,
								sizeof(*rec),
								&pos) !=
						    sizeof(*rec))
							break;
						kind = le16_to_cpu(rec->kind);
						blen = le16_to_cpu(rec->blob_len);
						if ((kind != APFS_UNLOCK_KIND_RECORD &&
						     kind != APFS_UNLOCK_KIND_HINT) ||
						    blen > APFS_MAX_UNLOCK_BLOB_LEN)
							continue;
						apfs_boot_unlock.entries[slot].in_use =
							true;
						apfs_boot_unlock.entries[slot].kind =
							kind;
						apfs_boot_unlock.entries[slot].blob_len =
							blen;
						memcpy(apfs_boot_unlock.entries[slot].uuid,
						       rec->uuid, 16);
						if (blen)
							memcpy(apfs_boot_unlock.entries[slot].blob,
							       rec->blob, blen);
						slot++;
					}
					kfree(rec);
					apfs_boot_unlock_loaded = true;
				}
			} else {
				apfs_boot_unlock_loaded = true;
			}
			fput(f);
		}
	}
	apfs_exit_internal_vfs(dt, saved);
}

static void apfs_boot_unlock_flush_locked(void)
{
	struct apfs_unlock_disk_hdr hdr = {};
	struct apfs_unlock_disk_rec *rec;
	struct darwin_task *dt;
	struct file *f = ERR_PTR(-ENOENT);
	loff_t pos = 0;
	u32 count = 0, i;
	bool saved;

	if (!current->fs || (current->flags & PF_EXITING))
		return;
	rec = kzalloc(sizeof(*rec), GFP_KERNEL);
	if (!rec)
		return;

	for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
		if (apfs_boot_unlock.entries[i].in_use)
			count++;
	}
	strscpy(hdr.magic, APFS_UNLOCK_PERSIST_MAGIC, sizeof(hdr.magic));
	hdr.version = cpu_to_le32(APFS_UNLOCK_PERSIST_VERSION);
	hdr.count = cpu_to_le32(count);
	hdr.user_protected = apfs_boot_unlock.user_protected ? 1 : 0;

	saved = apfs_enter_internal_vfs(&dt);
	scoped_with_kernel_creds() {
		for (i = 0; i < ARRAY_SIZE(apfs_boot_unlock_paths); i++) {
			f = filp_open(apfs_boot_unlock_paths[i],
				      O_WRONLY | O_CREAT | O_TRUNC | O_LARGEFILE,
				      0600);
			if (!IS_ERR(f))
				break;
		}
		if (!IS_ERR(f)) {
			if (kernel_write(f, &hdr, sizeof(hdr), &pos) ==
			    sizeof(hdr)) {
				for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
					const struct apfs_unlock_entry *e =
						&apfs_boot_unlock.entries[i];

					if (!e->in_use)
						continue;
					memset(rec, 0, sizeof(*rec));
					rec->kind = cpu_to_le16(e->kind);
					rec->blob_len = cpu_to_le16(e->blob_len);
					memcpy(rec->uuid, e->uuid, 16);
					if (e->blob_len)
						memcpy(rec->blob, e->blob,
						       e->blob_len);
					if (kernel_write(f, rec, sizeof(*rec),
							 &pos) != sizeof(*rec))
						break;
				}
				(void)vfs_fsync(f, 0);
			}
			fput(f);
			apfs_boot_unlock_loaded = true;
		}
	}
	apfs_exit_internal_vfs(dt, saved);
	kfree(rec);
}

static struct apfs_unlock_entry *
apfs_unlock_find_locked(struct apfs_unlock_store *s, const u8 uuid[16], u16 kind)
{
	u32 i;

	for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
		if (s->entries[i].in_use && s->entries[i].kind == kind &&
		    !memcmp(s->entries[i].uuid, uuid, 16))
			return &s->entries[i];
	}
	return NULL;
}

static u32 apfs_unlock_count_records_locked(const struct apfs_unlock_store *s)
{
	u32 cnt = 0, i;

	for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
		if (s->entries[i].in_use &&
		    s->entries[i].kind == APFS_UNLOCK_KIND_RECORD)
			cnt++;
	}
	return cnt;
}

static int apfs_unlock_upsert_locked(struct apfs_unlock_store *s,
				     const u8 uuid[16], u16 kind,
				     const void *blob, size_t blob_len)
{
	struct apfs_unlock_entry *e;
	u32 i;

	if (blob_len > APFS_MAX_UNLOCK_BLOB_LEN)
		return -EINVAL;
	e = apfs_unlock_find_locked(s, uuid, kind);
	if (!e) {
		for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
			if (!s->entries[i].in_use) {
				e = &s->entries[i];
				break;
			}
		}
		if (!e)
			return -ENOSPC;
	}
	memset(e, 0, sizeof(*e));
	e->in_use = true;
	e->kind = kind;
	e->blob_len = (u16)blob_len;
	memcpy(e->uuid, uuid, 16);
	if (blob_len && blob)
		memcpy(e->blob, blob, blob_len);
	return 0;
}

static u32 apfs_unlock_dispatch_locked(struct apfs_unlock_store *s,
				       bool may_mutate, bool *mutated_out,
				       u32 selector,
				       const u8 *in, u32 struct_in_sz,
				       u8 *out, u32 cap_out,
				       u32 *struct_out_sz)
{
	*mutated_out = false;

	switch (selector) {
	case 0x13: /* APFSVolumeGetVEKState */
		if (cap_out < 2 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		out[0] = s->user_protected ? 1 : 0; /* userProtected */
		out[1] = s->user_protected ? 0 : 1; /* systemProtected */
		*struct_out_sz = 2;
		return APFS_IORETURN_SUCCESS;

	case 0x37: /* APFSVolumeGetUnlockRecordsCount */
		if (cap_out < sizeof(u64) || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		put_unaligned_le64(apfs_unlock_count_records_locked(s), out);
		*struct_out_sz = sizeof(u64);
		return APFS_IORETURN_SUCCESS;

	case 0x0e: { /* APFSVolumeListUUIDsOfUnlockRecords */
		u32 max_cnt, written = 0, i;

		if (struct_in_sz < 8 || !in || cap_out < 8 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		max_cnt = get_unaligned_le32(in + 4);
		memset(out, 0, cap_out);
		for (i = 0; i < APFS_MAX_UNLOCK_RECORDS && written < max_cnt; i++) {
			if (!s->entries[i].in_use ||
			    s->entries[i].kind != APFS_UNLOCK_KIND_RECORD)
				continue;
			if (8 + (written + 1) * 16 > cap_out)
				break;
			memcpy(out + 8 + written * 16, s->entries[i].uuid, 16);
			written++;
		}
		put_unaligned_le64(written, out);
		*struct_out_sz = 8 + written * 16;
		return APFS_IORETURN_SUCCESS;
	}

	case 0x0d: { /* __APFSVolumeGetUnlockRecordOrHint */
		const struct apfs_unlock_entry *e;
		u16 kind;

		if (struct_in_sz < 0x16 || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		kind = get_unaligned_le16(in + 0x14);
		e = apfs_unlock_find_locked(s, in + 0x04, kind);
		if (!e)
			return 2; /* ENOENT */
		if (out && cap_out > 0) {
			if (cap_out < 8 + (u32)e->blob_len)
				return APFS_IORETURN_NO_SPACE;
			memset(out, 0, cap_out);
			put_unaligned_le64(e->blob_len, out);
			if (e->blob_len)
				memcpy(out + 8, e->blob, e->blob_len);
			*struct_out_sz = cap_out;
		} else if (struct_out_sz) {
			*struct_out_sz = 0;
		}
		return APFS_IORETURN_SUCCESS;
	}

	case 0x20: { /* _APFSVolumeUnlockGetUnlockRecordState */
		if (struct_in_sz < 0x14 || !in || cap_out < 8 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		if (!apfs_unlock_find_locked(s, in + 0x04,
					     APFS_UNLOCK_KIND_RECORD))
			return 2; /* ENOENT */
		memset(out, 0, 8);
		*struct_out_sz = 8;
		return APFS_IORETURN_SUCCESS;
	}

	case 0x10: { /* Add/Set/ResetUnlockRecordsOrHints */
		u8 blob[APFS_MAX_UNLOCK_BLOB_LEN];
		u64 uptr, ulen;
		u32 op_type;

		if (struct_in_sz < 0x28 || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		if (!may_mutate)
			return APFS_IORETURN_NOT_PRIVILEGED;

		op_type = get_unaligned_le32(in + 0x04);
		uptr = get_unaligned_le64(in + 0x18);
		ulen = get_unaligned_le64(in + 0x20);

		if (op_type == 3 && struct_in_sz >= 0x40) {
			u32 repl_cnt = get_unaligned_le32(in + 0x28);
			u64 uuids_ptr = get_unaligned_le64(in + 0x30);
			u64 iovs_ptr = get_unaligned_le64(in + 0x38);
			struct apfs_unlock_entry *old_e;
			u32 i;

			if (repl_cnt > 16)
				return APFS_IORETURN_BAD_ARGUMENT;
			old_e = apfs_unlock_find_locked(s, in + 0x08,
							APFS_UNLOCK_KIND_RECORD);
			if (old_e)
				memset(old_e, 0, sizeof(*old_e));
			for (i = 0; i < repl_cnt; i++) {
				u8 new_uuid[16], iov_raw[16];
				u64 iov_uptr, b_ptr, b_len;

				if (copy_from_user(new_uuid,
						   u64_to_user_ptr(uuids_ptr +
								   (u64)i * 16),
						   16) ||
				    copy_from_user(&iov_uptr,
						   u64_to_user_ptr(iovs_ptr +
								   (u64)i * 8),
						   8) ||
				    copy_from_user(iov_raw,
						   u64_to_user_ptr(iov_uptr),
						   16))
					return APFS_IORETURN_VM_ERROR;
				b_ptr = get_unaligned_le64(iov_raw + 0);
				b_len = get_unaligned_le64(iov_raw + 8);
				if (b_len > APFS_MAX_UNLOCK_BLOB_LEN)
					return APFS_IORETURN_BAD_ARGUMENT;
				if (b_len &&
				    copy_from_user(blob, u64_to_user_ptr(b_ptr),
						   (size_t)b_len))
					return APFS_IORETURN_VM_ERROR;
				if (apfs_unlock_upsert_locked(
					s, new_uuid, APFS_UNLOCK_KIND_RECORD,
					blob, (size_t)b_len))
					return APFS_IORETURN_NO_SPACE;
			}
			*mutated_out = true;
		} else {
			u16 kind = (op_type == 4 || op_type == 5) ?
				   APFS_UNLOCK_KIND_HINT :
				   APFS_UNLOCK_KIND_RECORD;

			if (ulen > APFS_MAX_UNLOCK_BLOB_LEN)
				return APFS_IORETURN_BAD_ARGUMENT;
			if (ulen &&
			    copy_from_user(blob, u64_to_user_ptr(uptr),
					   (size_t)ulen))
				return APFS_IORETURN_VM_ERROR;
			if (apfs_unlock_upsert_locked(s, in + 0x08, kind,
						      blob, (size_t)ulen))
				return APFS_IORETURN_NO_SPACE;
			*mutated_out = true;
		}
		if (struct_out_sz)
			*struct_out_sz = 0;
		return APFS_IORETURN_SUCCESS;
	}

	case 0x11: { /* __APFSVolumeRemoveUnlockRecordsOrHint */
		struct apfs_unlock_entry *e;
		u16 kind;
		u32 i;

		if (struct_in_sz < 0x16 || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		if (!may_mutate)
			return APFS_IORETURN_NOT_PRIVILEGED;

		kind = get_unaligned_le16(in + 0x14);
		if (!memchr_inv(in + 0x04, 0, 16)) {
			for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
				if (s->entries[i].in_use &&
				    s->entries[i].kind == kind) {
					memset(&s->entries[i], 0,
					       sizeof(s->entries[i]));
					*mutated_out = true;
				}
			}
		} else {
			e = apfs_unlock_find_locked(s, in + 0x04, kind);
			if (!e)
				return 2; /* ENOENT */
			memset(e, 0, sizeof(*e));
			*mutated_out = true;
		}
		if (kind == APFS_UNLOCK_KIND_RECORD &&
		    apfs_unlock_count_records_locked(s) == 0 &&
		    s->user_protected) {
			s->user_protected = false;
			*mutated_out = true;
		}
		if (struct_out_sz)
			*struct_out_sz = 0;
		return APFS_IORETURN_SUCCESS;
	}

	case 0x14: /* APFSVolumeEnableUserProtectionWithOptions */
	case 0x16: /* APFSVolumeBindNewKEKToVEKWithOptions */
		if (!may_mutate)
			return APFS_IORETURN_NOT_PRIVILEGED;
		if (!s->user_protected) {
			s->user_protected = true;
			*mutated_out = true;
		}
		if (struct_out_sz)
			*struct_out_sz = 0;
		return APFS_IORETURN_SUCCESS;

	case 0x0f: { /* __APFSVolumeUnlockVerifyUnlockRecord */
		u8 pass[APFS_MAX_UNLOCK_BLOB_LEN];
		const struct apfs_unlock_entry *matched = NULL;
		u64 pass_ptr, pass_len;
		u32 i;

		if (struct_in_sz < 0x28 || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		pass_ptr = get_unaligned_le64(in + 0x18);
		pass_len = get_unaligned_le64(in + 0x20);
		if (pass_len > sizeof(pass))
			return APFS_IORETURN_BAD_ARGUMENT;
		if (pass_len &&
		    copy_from_user(pass, u64_to_user_ptr(pass_ptr),
				   (size_t)pass_len))
			return APFS_IORETURN_VM_ERROR;

		if (memchr_inv(in + 0x05, 0, 16)) {
			const struct apfs_unlock_entry *e =
				apfs_unlock_find_locked(s, in + 0x05,
							APFS_UNLOCK_KIND_RECORD);

			if (!e) {
				memzero_explicit(pass, sizeof(pass));
				return 2; /* ENOENT */
			}
			if (!macho_aks_fv_verify_blob(e->blob, e->blob_len,
						      pass, (size_t)pass_len))
				matched = e;
		} else {
			for (i = 0; i < APFS_MAX_UNLOCK_RECORDS; i++) {
				const struct apfs_unlock_entry *e =
					&s->entries[i];

				if (!e->in_use ||
				    e->kind != APFS_UNLOCK_KIND_RECORD)
					continue;
				if (!macho_aks_fv_verify_blob(e->blob,
							      e->blob_len,
							      pass,
							      (size_t)pass_len)) {
					matched = e;
					break;
				}
			}
		}
		memzero_explicit(pass, sizeof(pass));
		if (!matched)
			return 80; /* Darwin EAUTH */
		if (out && cap_out >= 16) {
			memset(out, 0, cap_out);
			memcpy(out, matched->uuid, 16);
			*struct_out_sz = cap_out;
		} else if (struct_out_sz) {
			*struct_out_sz = 0;
		}
		return APFS_IORETURN_SUCCESS;
	}

	case 0x1c: /* APFSVolumeInfoForUnmountedDisk */
		if (cap_out < 0x18 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		memset(out, 0, 0x18);
		*struct_out_sz = 0x18;
		return APFS_IORETURN_SUCCESS;

	case 0x0c:
	case 0x1b: /* APFSVolumeEscrowVEK */
	case 0x2f: /* SyncUnlockRecords */
		if (out && cap_out)
			memset(out, 0, cap_out);
		return APFS_IORETURN_SUCCESS;

	default:
		return APFS_IORETURN_UNSUPPORTED;
	}
}

static u32 apfs_dispatch_method(struct apfs_user_client *uc, u32 selector,
				const u64 *scalar_in, u32 scalar_in_cnt,
				const void *struct_in, u32 struct_in_sz,
				u64 *scalar_out, u32 *scalar_out_cnt,
				void *struct_out, u32 *struct_out_sz,
				bool is_var_output,
				void **out_var, u32 *out_var_len)
{
	struct apfs_container *c = uc->container;
	const u8 *in = struct_in;
	u8 *out = struct_out;
	u32 cap_out = struct_out_sz ? *struct_out_sz : 0;

	if (atomic_read(&uc->closed) != 0 ||
	    (!uc->is_boot_container && (!c || READ_ONCE(c->terminated))))
		return APFS_IORETURN_NOT_OPEN;
	if (scalar_out_cnt)
		*scalar_out_cnt = 0;

	if (uc->is_boot_container) {
		switch (selector) {
		case 0x00:
		case 0x34:
		case 0x01:
		case 0x29:
		case 0x2a:
			return APFS_IORETURN_NOT_WRITABLE;
		case 0x06: {
			u64 total_bytes, used_bytes, free_bytes;

			if (cap_out < 0x30 || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			apfs_boot_space_stats(&total_bytes, &used_bytes,
					      &free_bytes);
			memset(out, 0, cap_out);
			put_unaligned_le64(APFS_DEFAULT_BLOCK_SIZE, out + 0x08);
			put_unaligned_le64(free_bytes / APFS_DEFAULT_BLOCK_SIZE,
					   out + 0x20);
			put_unaligned_le64(total_bytes / APFS_DEFAULT_BLOCK_SIZE,
					   out + 0x28);
			*struct_out_sz = cap_out;
			return APFS_IORETURN_SUCCESS;
		}
		case 0x07: {
			u64 total_bytes, used_bytes, free_bytes;
			u32 fs_idx;

			if (struct_in_sz < sizeof(u32) || !in ||
			    cap_out < 16 || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			fs_idx = get_unaligned_le32(in);
			if (fs_idx >= APFS_MAX_VOLUMES)
				return APFS_IORETURN_BAD_ARGUMENT;
			apfs_boot_space_stats(&total_bytes, &used_bytes,
					      &free_bytes);
			put_unaligned_le64(used_bytes, out + 0x00);
			put_unaligned_le64(free_bytes, out + 0x08);
			*struct_out_sz = 16;
			return APFS_IORETURN_SUCCESS;
		}
		case 0x08:
		case 0x41: {
			u32 fs_idx = 5;
			void *vbuf = NULL;
			u32 vlen = 0, kr;

			if (selector == 0x41) {
				if (struct_in_sz < sizeof(u32) || !in)
					return APFS_IORETURN_BAD_ARGUMENT;
				fs_idx = get_unaligned_le32(in);
				if (fs_idx >= APFS_MAX_VOLUMES)
					return APFS_IORETURN_BAD_ARGUMENT;
			}
			if (is_var_output) {
				if (struct_out_sz)
					*struct_out_sz = 0;
				return apfs_build_boot_extended_space_plist(
					selector == 0x41, fs_idx,
					out_var, out_var_len);
			}
			kr = apfs_build_boot_extended_space_plist(
				selector == 0x41, fs_idx, &vbuf, &vlen);
			if (kr != APFS_IORETURN_SUCCESS)
				return kr;
			if (cap_out < vlen || !out) {
				kvfree(vbuf);
				return APFS_IORETURN_NO_SPACE;
			}
			memcpy(out, vbuf, vlen);
			kvfree(vbuf);
			*struct_out_sz = vlen;
			return APFS_IORETURN_SUCCESS;
		}
		case 0x09: {
			u32 fs_idx;
			u16 mask, role = 0x0040;

			if (struct_in_sz < 8 || !in ||
			    cap_out < sizeof(u16) || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			fs_idx = get_unaligned_le32(in + 0);
			mask = get_unaligned_le16(in + 4);
			if (fs_idx >= APFS_MAX_VOLUMES)
				return APFS_IORETURN_BAD_ARGUMENT;
			if (mask != 0)
				return APFS_IORETURN_NOT_WRITABLE;
			if (uc->provider_svc) {
				const struct macho_io_service_description *pd =
					macho_io_service_description(uc->provider_svc);

				if (pd && pd->backend_cookie == 1) {
					if (fs_idx == 0)
						role = 0x0001;
					else if (fs_idx == 1)
						role = 0x0040;
					else if (fs_idx == 2)
						role = 0x0010;
					else
						return APFS_IORETURN_NOT_FOUND;
				}
			}
			put_unaligned_le16(role, out);
			*struct_out_sz = sizeof(u16);
			return APFS_IORETURN_SUCCESS;
		}
		case 0x22: {
			u64 total_bytes, used_bytes, free_bytes;

			if (cap_out < sizeof(u64) || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			apfs_boot_space_stats(&total_bytes, &used_bytes,
					      &free_bytes);
			put_unaligned_le64(max_t(u64, SZ_4M, used_bytes), out);
			*struct_out_sz = sizeof(u64);
			return APFS_IORETURN_SUCCESS;
		}
		case 0x2c: {
			char boot_grp_str[40] = {};
			uuid_t boot_grp = {};
			u8 max_vols;

			if (struct_in_sz < 0x11 || !in ||
			    cap_out < 10 || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			max_vols = in[16];
			macho_io_get_boot_uuid(boot_grp_str);
			memset(out, 0, cap_out);
			if (!uuid_parse(boot_grp_str, &boot_grp) &&
			    !memcmp(in, boot_grp.b, 16) &&
			    max_vols >= 2) {
				out[0] = 2;
				out[8] = 0;
				out[9] = 1;
			}
			*struct_out_sz = cap_out;
			return APFS_IORETURN_SUCCESS;
		}
		case 0x0c:
		case 0x0d:
		case 0x0e:
		case 0x0f:
		case 0x10:
		case 0x11:
		case 0x13:
		case 0x14:
		case 0x16:
		case 0x1b:
		case 0x1c:
		case 0x20:
		case 0x2f:
		case 0x37: {
			bool may_mutate = uid_eq(current_euid(), GLOBAL_ROOT_UID);
			bool mutated = false;
			u32 kr;

			guard(mutex)(&apfs_boot_unlock_lock);
			apfs_boot_unlock_ensure_loaded_locked();
			kr = apfs_unlock_dispatch_locked(&apfs_boot_unlock,
							 may_mutate, &mutated,
							 selector,
							 in, struct_in_sz,
							 out, cap_out,
							 struct_out_sz);
			if (mutated)
				apfs_boot_unlock_flush_locked();
			return kr;
		}
		case 0x17:
		case 0x19:
		case 0x38:
			if (cap_out < sizeof(u32) || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			put_unaligned_le32(0, out);
			*struct_out_sz = sizeof(u32);
			return APFS_IORETURN_SUCCESS;
		case 0x44:
			if (cap_out < sizeof(u64) || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			put_unaligned_le64(0, out);
			*struct_out_sz = sizeof(u64);
			return APFS_IORETURN_SUCCESS;
		case 0x47:
			if (cap_out < 16 || !out)
				return APFS_IORETURN_BAD_ARGUMENT;
			memset(out, 0, 16);
			*struct_out_sz = 16;
			return APFS_IORETURN_SUCCESS;
		case 0x18:
		case 0x1a:
		case 0x23:
		case 0x50:
			if (out && cap_out)
				memset(out, 0, cap_out);
			return APFS_IORETURN_SUCCESS;
		default:
			return APFS_IORETURN_UNSUPPORTED;
		}
	}

	switch (selector) {
	case 0x00: /* APFSVolumeCreate */
	case 0x34: /* APFSVolumeCreateForMSU */ {
		struct apfs_volume *v = NULL;
		const u8 *req_uuid, *group_uuid = NULL;
		u8 sib_group[16] = {};
		u64 reserve_sz, quota_sz;
		s32 req_idx, sib_slice;
		u16 flags, role;
		char name[256];
		bool case_sens;
		int err;

		if (struct_in_sz < 0x138 || !in || cap_out < sizeof(u32))
			return APFS_IORETURN_BAD_ARGUMENT;
		if (!apfs_caller_may_mutate(c))
			return APFS_IORETURN_NOT_PRIVILEGED;
		if (!c->writable || c->is_native_container)
			return APFS_IORETURN_NOT_WRITABLE;

		req_uuid = in + 0x00;
		reserve_sz = get_unaligned_le64(in + 0x10);
		quota_sz = get_unaligned_le64(in + 0x18);
		req_idx = (s32)get_unaligned_le32(in + 0x30);
		flags = get_unaligned_le16(in + 0x34);
		role = get_unaligned_le16(in + 0x36);
		memcpy(name, in + 0x38, 255);
		name[255] = '\0';
		case_sens = (flags & 0x0cU) == 0x08U;

		guard(mutex)(&c->lock);
		if (struct_in_sz >= 0x1c8) {
			sib_slice = (s32)get_unaligned_le32(in + 0x1c4);
			if (sib_slice > 0 &&
			    (u32)(sib_slice - 1) < APFS_MAX_VOLUMES &&
			    c->volumes[sib_slice - 1]) {
				struct apfs_volume *sib =
					c->volumes[sib_slice - 1];

				if (memchr_inv(sib->vol_group_raw, 0, 16)) {
					memcpy(sib_group, sib->vol_group_raw, 16);
				} else {
					memcpy(sib_group, sib->uuid_raw, 16);
					memcpy(sib->vol_group_raw, sib->uuid_raw, 16);
					strscpy(sib->vol_group_str, sib->uuid_str,
						sizeof(sib->vol_group_str));
					apfs_refresh_volume_props_locked(c, sib);
				}
				group_uuid = sib_group;
			}
		}

		err = apfs_add_volume_locked(c, req_idx, name, req_uuid, role,
					     case_sens, group_uuid, reserve_sz,
					     quota_sz, &v);
		if (err)
			return err == -ENOSPC ? APFS_IORETURN_NO_SPACE :
						APFS_IORETURN_BAD_ARGUMENT;
		apfs_persist_flush_locked(c);
		put_unaligned_le32(v->fs_index, out);
		*struct_out_sz = sizeof(u32);
		return APFS_IORETURN_SUCCESS;
	}
	case 0x01: /* APFSVolumeDelete */ {
		u32 fs_idx;

		if (struct_in_sz < sizeof(u32) || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		if (!apfs_caller_may_mutate(c))
			return APFS_IORETURN_NOT_PRIVILEGED;
		if (!c->writable || c->is_native_container)
			return APFS_IORETURN_NOT_WRITABLE;
		fs_idx = get_unaligned_le32(in);
		if (fs_idx >= APFS_MAX_VOLUMES)
			return APFS_IORETURN_BAD_ARGUMENT;

		guard(mutex)(&c->lock);
		if (!c->volumes[fs_idx])
			return APFS_IORETURN_NOT_FOUND;
		apfs_destroy_volume_locked(c, fs_idx);
		apfs_refresh_container_props_locked(c);
		apfs_persist_flush_locked(c);
		if (struct_out_sz)
			*struct_out_sz = 0;
		return APFS_IORETURN_SUCCESS;
	}
	case 0x06: /* APFSContainerGetSpaceInfo */ {
		u64 total_blks, used_blks, free_blks;

		if (cap_out < 0x30 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		guard(mutex)(&c->lock);
		apfs_compute_space_locked(c, &total_blks, &used_blks, &free_blks);
		memset(out, 0, cap_out);
		put_unaligned_le64(c->block_size, out + 0x08);
		put_unaligned_le64(free_blks, out + 0x20);
		put_unaligned_le64(total_blks, out + 0x28);
		*struct_out_sz = cap_out;
		return APFS_IORETURN_SUCCESS;
	}
	case 0x07: /* APFSVolumeGetSpaceInfo */ {
		u64 total_blks, used_blks, free_blks;
		u64 vol_used = 0, free_bytes;
		struct apfs_volume *v;
		u32 fs_idx;

		if (struct_in_sz < sizeof(u32) || !in || cap_out < 16 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		fs_idx = get_unaligned_le32(in);
		if (fs_idx >= APFS_MAX_VOLUMES)
			return APFS_IORETURN_BAD_ARGUMENT;

		guard(mutex)(&c->lock);
		v = c->volumes[fs_idx];
		if (!v)
			return APFS_IORETURN_NOT_FOUND;
		apfs_compute_space_locked(c, &total_blks, &used_blks, &free_blks);
		vol_used = apfs_volume_used_bytes_locked(v);
		free_bytes = free_blks * c->block_size;
		put_unaligned_le64(vol_used, out + 0x00);
		put_unaligned_le64(free_bytes, out + 0x08);
		*struct_out_sz = 16;
		return APFS_IORETURN_SUCCESS;
	}
	case 0x08: /* APFSExtendedSpaceInfo (container) */ {
		guard(mutex)(&c->lock);
		if (is_var_output) {
			if (struct_out_sz)
				*struct_out_sz = 0;
			return apfs_build_extended_space_plist(c, NULL,
							       out_var,
							       out_var_len);
		}
		{
			void *vbuf = NULL;
			u32 vlen = 0;
			u32 kr = apfs_build_extended_space_plist(c, NULL,
								 &vbuf, &vlen);

			if (kr != APFS_IORETURN_SUCCESS)
				return kr;
			if (cap_out < vlen || !out) {
				kvfree(vbuf);
				return APFS_IORETURN_NO_SPACE;
			}
			memcpy(out, vbuf, vlen);
			kvfree(vbuf);
			*struct_out_sz = vlen;
			return APFS_IORETURN_SUCCESS;
		}
	}
	case 0x41: /* APFSExtendedSpaceInfo (volume) */ {
		struct apfs_volume *v;
		u32 fs_idx;

		if (struct_in_sz < sizeof(u32) || !in)
			return APFS_IORETURN_BAD_ARGUMENT;
		fs_idx = get_unaligned_le32(in);
		if (fs_idx >= APFS_MAX_VOLUMES)
			return APFS_IORETURN_BAD_ARGUMENT;

		guard(mutex)(&c->lock);
		v = c->volumes[fs_idx];
		if (!v)
			return APFS_IORETURN_NOT_FOUND;
		if (is_var_output) {
			if (struct_out_sz)
				*struct_out_sz = 0;
			return apfs_build_extended_space_plist(c, v,
							       out_var,
							       out_var_len);
		}
		{
			void *vbuf = NULL;
			u32 vlen = 0;
			u32 kr = apfs_build_extended_space_plist(c, v,
								 &vbuf, &vlen);

			if (kr != APFS_IORETURN_SUCCESS)
				return kr;
			if (cap_out < vlen || !out) {
				kvfree(vbuf);
				return APFS_IORETURN_NO_SPACE;
			}
			memcpy(out, vbuf, vlen);
			kvfree(vbuf);
			*struct_out_sz = vlen;
			return APFS_IORETURN_SUCCESS;
		}
	}
	case 0x09: /* APFSVolumeRole / APFSVolumeRoleFind */ {
		struct apfs_volume *v;
		u32 fs_idx;
		u16 mask, new_role;

		if (struct_in_sz < 8 || !in || cap_out < sizeof(u16) || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		fs_idx = get_unaligned_le32(in + 0);
		mask = get_unaligned_le16(in + 4);
		new_role = get_unaligned_le16(in + 6);
		if (fs_idx >= APFS_MAX_VOLUMES)
			return APFS_IORETURN_BAD_ARGUMENT;

		guard(mutex)(&c->lock);
		v = c->volumes[fs_idx];
		if (!v)
			return APFS_IORETURN_NOT_FOUND;
		if (mask != 0) {
			if (!apfs_caller_may_mutate(c))
				return APFS_IORETURN_NOT_PRIVILEGED;
			if (!c->writable)
				return APFS_IORETURN_NOT_WRITABLE;
			v->role = (v->role & ~mask) | (new_role & mask);
			apfs_refresh_volume_props_locked(c, v);
			apfs_persist_flush_locked(c);
		}
		put_unaligned_le16(v->role, out);
		*struct_out_sz = sizeof(u16);
		return APFS_IORETURN_SUCCESS;
	}
	case 0x0c:
	case 0x0d:
	case 0x0e:
	case 0x0f:
	case 0x10:
	case 0x11:
	case 0x13:
	case 0x14:
	case 0x16:
	case 0x1b:
	case 0x1c:
	case 0x20:
	case 0x2f:
	case 0x37: {
		bool may_mutate = apfs_caller_may_mutate(c) && c->writable;
		bool mutated = false;
		struct apfs_volume *v;
		u32 fs_idx = 0;

		if (struct_in_sz >= sizeof(u32) && in)
			fs_idx = get_unaligned_le32(in);
		if (fs_idx >= APFS_MAX_VOLUMES)
			return APFS_IORETURN_BAD_ARGUMENT;

		guard(mutex)(&c->lock);
		v = c->volumes[fs_idx];
		if (!v)
			return APFS_IORETURN_NOT_FOUND;
		return apfs_unlock_dispatch_locked(&v->unlock, may_mutate,
						   &mutated, selector,
						   in, struct_in_sz,
						   out, cap_out, struct_out_sz);
	}
	case 0x17: /* APFSContainerGetDefrag */
	case 0x19: /* APFSVolumeGetDefrag */
	case 0x38: /* APFSVolumeGetSiDPState */
		if (cap_out < sizeof(u32) || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		put_unaligned_le32(0, out);
		*struct_out_sz = sizeof(u32);
		return APFS_IORETURN_SUCCESS;
	case 0x22: /* APFSContainerGetMinimalSize */ {
		u64 total_blks, used_blks, free_blks;

		if (cap_out < sizeof(u64) || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		guard(mutex)(&c->lock);
		apfs_compute_space_locked(c, &total_blks, &used_blks, &free_blks);
		put_unaligned_le64(max_t(u64, SZ_4M, used_blks * c->block_size),
				   out);
		*struct_out_sz = sizeof(u64);
		return APFS_IORETURN_SUCCESS;
	}
	case 0x29: /* VolumeGroupAdd */
	case 0x2a: /* VolumeGroupRemove */ {
		if (struct_in_sz >= 20 && in && apfs_caller_may_mutate(c) &&
		    c->writable) {
			u32 fs_idx = get_unaligned_le32(in);

			guard(mutex)(&c->lock);
			if (fs_idx < APFS_MAX_VOLUMES && c->volumes[fs_idx]) {
				struct apfs_volume *v = c->volumes[fs_idx];

				if (selector == 0x29) {
					memcpy(v->vol_group_raw, in + 4, 16);
					apfs_format_uuid_upper(v->vol_group_raw,
							       v->vol_group_str);
				} else {
					memset(v->vol_group_raw, 0, 16);
					v->vol_group_str[0] = '\0';
				}
				apfs_refresh_volume_props_locked(c, v);
				apfs_persist_flush_locked(c);
			}
		}
		if (struct_out_sz)
			*struct_out_sz = 0;
		return APFS_IORETURN_SUCCESS;
	}
	case 0x2c: /* APFSContainerVolumeGroupGetVolumes */ {
		u8 max_vols, limit, count = 0;
		u8 grp[16];

		if (struct_in_sz < 0x11 || !in || cap_out < 8 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		memcpy(grp, in, 16);
		max_vols = in[16];
		limit = (u8)min_t(u32, max_vols, cap_out - 8);
		memset(out, 0, cap_out);
		if (memchr_inv(grp, 0, 16)) {
			guard(mutex)(&c->lock);
			for (u32 i = 0; i < APFS_MAX_VOLUMES && count < limit; i++) {
				struct apfs_volume *v = c->volumes[i];

				if (v && !memcmp(v->vol_group_raw, grp, 16))
					out[8 + count++] = (u8)i;
			}
		}
		out[0] = count;
		*struct_out_sz = cap_out;
		return APFS_IORETURN_SUCCESS;
	}
	case 0x44: /* NeedsCryptoMigration */
		if (cap_out < sizeof(u64) || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		put_unaligned_le64(0, out);
		*struct_out_sz = sizeof(u64);
		return APFS_IORETURN_SUCCESS;
	case 0x47: /* GetPurgeableSpace */
		if (cap_out < 16 || !out)
			return APFS_IORETURN_BAD_ARGUMENT;
		memset(out, 0, 16);
		*struct_out_sz = 16;
		return APFS_IORETURN_SUCCESS;
	case 0x18: /* APFSContainerSetDefrag */
	case 0x1a: /* APFSVolumeSetDefrag */
	case 0x23: /* ContainerProbe / Unload */
	case 0x50: /* WaitForReaper */
		if (out && cap_out)
			memset(out, 0, cap_out);
		return APFS_IORETURN_SUCCESS;
	default:
		return APFS_IORETURN_UNSUPPORTED;
	}
}

struct apfs_mig_method_head {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 selector;
	u32 scalar_count;
} __packed;

struct apfs_mig_method_tail {
	u32 input_size;
	u64 ool_input;
	u64 ool_input_size;
	u32 output_size;
	u32 output_count;
	u64 ool_output;
	u64 ool_output_size;
} __packed;

struct apfs_mig_method_reply {
	struct macho_mig_result result;
	u32 length;
	u8 payload[];
} __packed;

static int apfs_rpc_connect_method(struct macho_ipc *ipc,
				   const struct macho_rpc *rpc,
				   const struct macho_msg_header *header,
				   struct apfs_user_client *uc)
{
	struct apfs_mig_method_head head;
	struct apfs_mig_method_tail tail;
	u64 scalars_in[16] = {};
	u64 scalars_out[16] = {};
	void *in_buf __free(kvfree) = NULL;
	void *out_buf __free(kvfree) = NULL;
	struct apfs_mig_method_reply *reply __free(kfree) = NULL;
	size_t scalar_bytes, tail_off, inband_off, inband_aligned, reply_size;
	u32 struct_in_size, struct_out_size, scalar_out_count, inband_out, kr;
	u8 *end;

	if (header->size < sizeof(head) + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &head, sizeof(head)) ||
	    memcmp(head.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (head.scalar_count > ARRAY_SIZE(scalars_in))
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	scalar_bytes = (size_t)head.scalar_count * sizeof(u64);
	if (header->size < sizeof(head) + scalar_bytes + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (scalar_bytes &&
	    macho_rpc_read(rpc, sizeof(head), scalars_in, scalar_bytes))
		return MACH_SEND_INVALID_DATA;

	inband_off = sizeof(head) + scalar_bytes + sizeof(u32);
	if (macho_rpc_read(rpc, sizeof(head) + scalar_bytes,
			   &tail.input_size, sizeof(u32)))
		return MACH_SEND_INVALID_DATA;
	if (tail.input_size > APFS_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	inband_aligned = ALIGN((size_t)tail.input_size, sizeof(u32));
	tail_off = inband_off + inband_aligned;
	if (header->size != tail_off + sizeof(tail) - sizeof(u32))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, tail_off, &tail.ool_input,
			   sizeof(tail) - sizeof(u32)))
		return MACH_SEND_INVALID_DATA;

	if ((tail.input_size && tail.ool_input_size) ||
	    (tail.ool_input_size && !tail.ool_input) ||
	    tail.ool_input_size > APFS_IO_OOL_INPUT_MAX ||
	    (tail.output_size && tail.ool_output_size) ||
	    (tail.ool_output_size && !tail.ool_output) ||
	    tail.ool_output_size > APFS_IO_OOL_INPUT_MAX ||
	    tail.output_size > APFS_IO_STRUCT_INBAND_MAX ||
	    tail.output_count > ARRAY_SIZE(scalars_out))
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	struct_in_size = tail.ool_input_size ? (u32)tail.ool_input_size :
					       tail.input_size;
	struct_out_size = tail.ool_output_size ? (u32)tail.ool_output_size :
						 tail.output_size;
	scalar_out_count = tail.output_count;

	if (struct_in_size) {
		in_buf = kvmalloc(struct_in_size, GFP_KERNEL_ACCOUNT);
		if (!in_buf)
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_NO_MEMORY);
		if (tail.ool_input_size) {
			if (copy_from_user(in_buf, u64_to_user_ptr(tail.ool_input),
					   struct_in_size))
				return macho_rpc_error(ipc, rpc, header->id,
						       APFS_IORETURN_VM_ERROR);
		} else if (macho_rpc_read(rpc, inband_off, in_buf,
					  struct_in_size)) {
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_VM_ERROR);
		}
	}

	if (struct_out_size) {
		out_buf = kvzalloc(struct_out_size, GFP_KERNEL_ACCOUNT);
		if (!out_buf)
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_NO_MEMORY);
	}

	kr = apfs_dispatch_method(uc, head.selector,
				  scalars_in, head.scalar_count,
				  in_buf, struct_in_size,
				  scalars_out, &scalar_out_count,
				  out_buf, &struct_out_size,
				  false, NULL, NULL);
	if (kr != APFS_IORETURN_SUCCESS)
		return macho_rpc_error(ipc, rpc, header->id, kr);

	if (tail.ool_output && struct_out_size &&
	    copy_to_user(u64_to_user_ptr(tail.ool_output), out_buf,
			 struct_out_size))
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_VM_ERROR);

	inband_out = tail.ool_output ? 0 : struct_out_size;
	reply_size = sizeof(*reply) + ALIGN(inband_out, sizeof(u32)) +
		     sizeof(u32) + (size_t)scalar_out_count * sizeof(u64) +
		     sizeof(u64);
	reply = kzalloc(reply_size, GFP_KERNEL_ACCOUNT);
	if (!reply)
		return MACH_SEND_NO_BUFFER;

	reply->result.header = macho_reply_header(rpc, header->id, reply_size);
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	reply->length = inband_out;
	if (inband_out)
		memcpy(reply->payload, out_buf, inband_out);
	end = reply->payload + ALIGN(inband_out, sizeof(u32));
	memcpy(end, &scalar_out_count, sizeof(u32));
	end += sizeof(u32);
	memcpy(end, scalars_out, (size_t)scalar_out_count * sizeof(u64));
	end += (size_t)scalar_out_count * sizeof(u64);
	put_unaligned(tail.ool_output ? (u64)struct_out_size : 0ULL, (u64 *)end);
	return macho_rpc_reply(ipc, rpc, reply, reply_size, MACHO_PORT_LOCAL, 0);
}

struct apfs_mig_var_tail {
	u64 ool_input;
	u64 ool_input_size;
	u32 inband_output_cnt;
	u32 scalar_output_cnt;
} __packed;

struct apfs_mig_var_reply_head {
	struct macho_msg_header header;
	u32 count;
	struct macho_ool_data_descriptor descriptor;
	u8 ndr[8];
	u32 inband_length;
	u8 payload[];
} __packed;

static_assert(offsetof(struct apfs_mig_var_reply_head, ndr) == 44);
static_assert(offsetof(struct apfs_mig_var_reply_head, inband_length) == 52);

static int apfs_rpc_connect_method_var_output(struct macho_ipc *ipc,
					      const struct macho_rpc *rpc,
					      const struct macho_msg_header *header,
					      struct apfs_user_client *uc)
{
	struct apfs_mig_method_head head;
	struct apfs_mig_var_tail vtail;
	u64 scalars_in[16] = {};
	u64 scalars_out[16] = {};
	void *in_buf __free(kvfree) = NULL;
	void *out_buf __free(kvfree) = NULL;
	void *var_buf = NULL;
	struct macho_msg *msg;
	struct apfs_mig_var_reply_head *rep;
	size_t scalar_bytes, inband_off, inband_aligned, tail_off, reply_size;
	u32 inband_in_cnt = 0, struct_in_size, struct_out_size;
	u32 scalar_out_count, var_len = 0, kr;
	u8 *end;

	if (header->size < sizeof(head) + sizeof(u32) + sizeof(vtail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &head, sizeof(head)) ||
	    memcmp(head.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (head.scalar_count > ARRAY_SIZE(scalars_in))
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	scalar_bytes = (size_t)head.scalar_count * sizeof(u64);
	if (header->size < sizeof(head) + scalar_bytes + sizeof(u32) + sizeof(vtail))
		return MACH_SEND_INVALID_HEADER;
	if (scalar_bytes &&
	    macho_rpc_read(rpc, sizeof(head), scalars_in, scalar_bytes))
		return MACH_SEND_INVALID_DATA;

	if (macho_rpc_read(rpc, sizeof(head) + scalar_bytes,
			   &inband_in_cnt, sizeof(u32)))
		return MACH_SEND_INVALID_DATA;
	if (inband_in_cnt > APFS_IO_STRUCT_INBAND_MAX)
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	inband_off = sizeof(head) + scalar_bytes + sizeof(u32);
	inband_aligned = ALIGN((size_t)inband_in_cnt, sizeof(u32));
	tail_off = inband_off + inband_aligned;
	if (header->size != tail_off + sizeof(vtail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, tail_off, &vtail, sizeof(vtail)))
		return MACH_SEND_INVALID_DATA;

	if ((inband_in_cnt && vtail.ool_input_size) ||
	    (vtail.ool_input_size && !vtail.ool_input) ||
	    vtail.ool_input_size > APFS_IO_OOL_INPUT_MAX ||
	    vtail.inband_output_cnt > APFS_IO_STRUCT_INBAND_MAX ||
	    vtail.scalar_output_cnt > ARRAY_SIZE(scalars_out))
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_BAD_ARGUMENT);

	struct_in_size = vtail.ool_input_size ? (u32)vtail.ool_input_size :
						inband_in_cnt;
	struct_out_size = vtail.inband_output_cnt;
	scalar_out_count = vtail.scalar_output_cnt;

	if (struct_in_size) {
		in_buf = kvmalloc(struct_in_size, GFP_KERNEL_ACCOUNT);
		if (!in_buf)
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_NO_MEMORY);
		if (vtail.ool_input_size) {
			if (copy_from_user(in_buf, u64_to_user_ptr(vtail.ool_input),
					   struct_in_size))
				return macho_rpc_error(ipc, rpc, header->id,
						       APFS_IORETURN_VM_ERROR);
		} else if (macho_rpc_read(rpc, inband_off, in_buf,
					  struct_in_size)) {
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_VM_ERROR);
		}
	}

	if (struct_out_size) {
		out_buf = kvzalloc(struct_out_size, GFP_KERNEL_ACCOUNT);
		if (!out_buf)
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_NO_MEMORY);
	}

	kr = apfs_dispatch_method(uc, head.selector,
				  scalars_in, head.scalar_count,
				  in_buf, struct_in_size,
				  scalars_out, &scalar_out_count,
				  out_buf, &struct_out_size,
				  true, &var_buf, &var_len);
	if (kr != APFS_IORETURN_SUCCESS) {
		kvfree(var_buf);
		return macho_rpc_error(ipc, rpc, header->id, kr);
	}

	reply_size = sizeof(*rep) + ALIGN(struct_out_size, sizeof(u32)) +
		     sizeof(u32) + (size_t)scalar_out_count * sizeof(u64) +
		     sizeof(u32);
	msg = macho_msg_alloc(reply_size);
	if (!msg) {
		kvfree(var_buf);
		return MACH_SEND_NO_BUFFER;
	}

	rep = (struct apfs_mig_var_reply_head *)msg->data;
	memset(rep, 0, reply_size);
	rep->header = macho_reply_header(rpc, header->id, reply_size);
	rep->header.bits |= MACH_MSGH_BITS_COMPLEX;
	rep->count = 1;
	rep->descriptor.copy = MACH_MSG_VIRTUAL_COPY;
	rep->descriptor.type = MACH_MSG_OOL_DESCRIPTOR;
	rep->descriptor.size = var_len;
	memcpy(rep->ndr, macho_ndr, sizeof(rep->ndr));
	rep->inband_length = struct_out_size;
	if (struct_out_size)
		memcpy(rep->payload, out_buf, struct_out_size);
	end = rep->payload + ALIGN(struct_out_size, sizeof(u32));
	memcpy(end, &scalar_out_count, sizeof(u32));
	end += sizeof(u32);
	if (scalar_out_count) {
		memcpy(end, scalars_out, (size_t)scalar_out_count * sizeof(u64));
		end += (size_t)scalar_out_count * sizeof(u64);
	}
	memcpy(end, &var_len, sizeof(u32));

	msg->ool_data = var_buf;
	msg->ool_data_count = 1;
	return macho_rpc_publish(rpc, msg);
}

int macho_apfs_client_rpc(struct macho_ipc *ipc,
			  const struct macho_rpc *rpc,
			  const struct macho_msg_header *header)
{
	struct macho_endpoint *client_ep = NULL;
	struct apfs_user_client *uc;
	int ret;

	scoped_guard(mutex, &ipc->lock) {
		if (rpc->destination && rpc->destination->endpoint &&
		    macho_apfs_is_client(rpc->destination->endpoint))
			client_ep = macho_send_hold(rpc->destination->endpoint);
	}
	if (!client_ep)
		return MACH_SEND_INVALID_DEST;
	uc = client_ep->kobject;

	switch (header->id) {
	case MIG_IO_CONNECT_METHOD:
		ret = apfs_rpc_connect_method(ipc, rpc, header, uc);
		macho_send_drop(client_ep);
		return ret;
	case MIG_IO_CONNECT_METHOD_VAR_OUTPUT:
		ret = apfs_rpc_connect_method_var_output(ipc, rpc, header, uc);
		macho_send_drop(client_ep);
		return ret;
	case MIG_IO_CLOSE: {
		u32 kr;

		if (header->size != sizeof(*header)) {
			macho_send_drop(client_ep);
			return MACH_SEND_INVALID_HEADER;
		}
		kr = macho_apfs_client_close(client_ep);
		macho_send_drop(client_ep);
		return macho_rpc_error(ipc, rpc, MIG_IO_CLOSE, kr);
	}
	case MIG_IO_CONNECT_GET_SERVICE: {
		struct macho_port_reply reply = {
			.header = macho_reply_header(rpc, header->id,
						     sizeof(reply)),
			.count = 1,
			.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
		};
		struct macho_io_service *svc;

		if (header->size != sizeof(*header)) {
			macho_send_drop(client_ep);
			return MACH_SEND_INVALID_HEADER;
		}
		svc = macho_apfs_client_get_service(client_ep);
		macho_send_drop(client_ep);
		if (!svc)
			return macho_rpc_error(ipc, rpc, header->id,
					       APFS_IORETURN_NOT_OPEN);
		reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
				       MACHO_PORT_IO_SERVICE,
				       (unsigned long)svc);
	}
	default:
		macho_send_drop(client_ep);
		return macho_rpc_error(ipc, rpc, header->id,
				       APFS_IORETURN_UNSUPPORTED);
	}
}
