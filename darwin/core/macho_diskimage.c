// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * AppleDiskImages2 virtual block-device subsystem (AppleDiskImagesController,
 * AppleDiskImageDevice, DIDeviceCreatorUserClient, DIDeviceIOUserClient,
 * shared-ring / RAM-disk backing, IORegistry storage hierarchy, and BSD
 * /dev/diskN + /dev/rdiskN lifecycle).
 */

#include <crypto/sha2.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/blk-mq.h>
#include <linux/blkdev.h>
#include <linux/bvec.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/idr.h>
#include <linux/kdev_t.h>
#include <linux/list.h>
#include <linux/macho_apfs.h>
#include <linux/macho_der.h>
#include <linux/macho_disk.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/unaligned.h>
#include <linux/user_namespace.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "blk.h"
#include "macho_ioregistry.h"
#include "macho_ipc_internal.h"
#include "macho_plist_xml.h"

/* IOResources entry ID in the IOService plane. */
#define DI_IO_RESOURCES_ENTRY_ID	((0x40ULL << 56) | 0x102ULL)
#define DI_DYNAMIC_ENTRY_ID_START	(MACHO_DISKIMAGE_ID_BASE | 0x100ULL)

/* IOKit IOReturn codes. */
#define DI_IORETURN_SUCCESS		0x00000000U
#define DI_IORETURN_INVALID		0xe0000001U
#define DI_IORETURN_ERROR		0xe00002bcU
#define DI_IORETURN_NO_MEMORY		0xe00002bdU
#define DI_IORETURN_NO_RESOURCES	0xe00002beU
#define DI_IORETURN_NO_DEVICE		0xe00002c0U
#define DI_IORETURN_BAD_ARGUMENT	0xe00002c2U
#define DI_IORETURN_EXCLUSIVE_ACCESS	0xe00002c5U
#define DI_IORETURN_UNSUPPORTED		0xe00002c7U
#define DI_IORETURN_VM_ERROR		0xe00002c8U
#define DI_IORETURN_NOT_OPEN		0xe00002cdU
#define DI_IORETURN_NOT_READY		0xe00002d8U

/* Darwin BSD/POSIX errno values returned by diskimagesiod via Selector 1. */
#define DI_DARWIN_EPERM			1
#define DI_DARWIN_EIO			5
#define DI_DARWIN_ENXIO			6
#define DI_DARWIN_EBADF			9
#define DI_DARWIN_ENOMEM		12
#define DI_DARWIN_EACCES		13
#define DI_DARWIN_EFAULT		14
#define DI_DARWIN_EBUSY			16
#define DI_DARWIN_ENODEV		19
#define DI_DARWIN_EINVAL		22
#define DI_DARWIN_EFBIG			27
#define DI_DARWIN_ENOSPC		28
#define DI_DARWIN_EROFS			30
#define DI_DARWIN_EAGAIN		35
#define DI_DARWIN_ENOTSUP		45
#define DI_DARWIN_ECANCELED		89

/* Protocol constants. */
#define DI_ABI_VERSION			9U
#define DI_MAX_QUEUE_DEPTH		48U
#define DI_MAX_QUARANTINE_LEN		4192U
#define DI_URL_BUF_SIZE			1024U
#define DI_MAX_PARTITIONS		15U
#define DI_MINORS_PER_DISK		16U
#define DI_OS_NOTIFICATION_MSG_ID	53
#define DI_IO_STRUCT_INBAND_MAX		4096U
#define DI_IO_OOL_INPUT_MAX		SZ_64K

/* Device characteristics & feature bitmasks. */
#define DI_DEV_CHAR_SOLID_STATE		BIT(0)
#define DI_DEV_CHAR_HIGH_THROUGHPUT	BIT(1)

#define DI_MOUNT_FLAG_AUTOMOUNT		BIT(0)
#define DI_MOUNT_FLAG_QUARANTINED	BIT(1)

#define DI_LOC_UNKNOWN			0U
#define DI_LOC_FILE			1U
#define DI_LOC_RAM			2U
#define DI_LOC_NETWORK			3U
#define DI_LOC_EXTERNAL			4U

#define DI_FEAT_BASE_RING		BIT(0)
#define DI_FEAT_UNMAP			BIT(1)
#define DI_FEAT_BARRIER			BIT(2)

/* Shared-ring command op_code values. */
#define DI_OP_READ			0U
#define DI_OP_WRITE			1U
#define DI_OP_BARRIER			3U
#define DI_OP_FLUSH			4U
#define DI_OP_EJECT			5U
#define DI_OP_UNMAP			6U

/* OSSerializeBinary tags matching macho_ioregistry.c. */
#define DI_SER_MAGIC			0xd3U
#define DI_SER_DICT			0x01000000U
#define DI_SER_NUMBER			0x04000000U
#define DI_SER_SYMBOL			0x08000000U
#define DI_SER_STRING			0x09000000U
#define DI_SER_DATA			0x0a000000U
#define DI_SER_BOOL			0x0b000000U
#define DI_SER_END			0x80000000U
#define DI_SER_LEN_MASK			0x00ffffffU

/* Mach-O code signature constants for fallback entitlement verification. */
#define DI_MH_MAGIC_64			0xfeedfacfU
#define DI_MH_EXECUTE			2U
#define DI_LC_CODE_SIGNATURE		0x1dU
#define DI_CS_SUPERBLOB_MAGIC		0xfade0cc0U
#define DI_CS_CODEDIRECTORY_MAGIC	0xfade0c02U
#define DI_CS_XML_ENTITLEMENTS_MAGIC	0xfade7171U
#define DI_CS_DER_ENTITLEMENTS_MAGIC	0xfade7172U
#define DI_CS_SLOT_XML_ENTITLEMENTS	5U
#define DI_CS_SLOT_DER_ENTITLEMENTS	7U
#define DI_CS_MAX_CMD_BYTES		SZ_256K
#define DI_CS_MAX_SIG_BYTES		SZ_16M

#define DI_ENTITLEMENT_CREATOR		"com.apple.diskimages.creator-uc"
#define DI_ENTITLEMENT_IO		"com.apple.diskimages.io-uc"

/*
 * Wire structures for DIDeviceCreatorUserClient and DIDeviceIOUserClient.
 */
struct di_create_device_in {
	u32 abi_version;
	u8 reserved0[3];
	u8 dev_char_flags;
	u64 num_blocks;
	u32 block_size;
	u8 read_only;
	u8 has_unlocked_backend;
	u8 mount_qtn_flags;
	u8 interconnect_location;
	u32 bsd_mode;
	u32 bsd_uid;
	u32 bsd_gid;
	u32 reserved1;
	u8 instance_id[16];
	u64 root_device_entry_id;
	char image_url[DI_URL_BUF_SIZE];
	char shadow_url[DI_URL_BUF_SIZE];
};

static_assert(sizeof(struct di_create_device_in) == 2112);
static_assert(offsetof(struct di_create_device_in, dev_char_flags) == 0x007);
static_assert(offsetof(struct di_create_device_in, num_blocks) == 0x008);
static_assert(offsetof(struct di_create_device_in, block_size) == 0x010);
static_assert(offsetof(struct di_create_device_in, read_only) == 0x014);
static_assert(offsetof(struct di_create_device_in, interconnect_location) == 0x017);
static_assert(offsetof(struct di_create_device_in, bsd_mode) == 0x018);
static_assert(offsetof(struct di_create_device_in, instance_id) == 0x028);
static_assert(offsetof(struct di_create_device_in, root_device_entry_id) == 0x038);
static_assert(offsetof(struct di_create_device_in, image_url) == 0x040);
static_assert(offsetof(struct di_create_device_in, shadow_url) == 0x440);

struct di_create_device_out {
	u64 reg_entry_id;
	u8 is_new_device;
	u8 padding[3];
} __packed __aligned(4);

static_assert(sizeof(struct di_create_device_out) == 12);
static_assert(offsetof(struct di_create_device_out, is_new_device) == 0x08);

struct di_set_quarantine_in {
	u8 quarantine_data[DI_MAX_QUARANTINE_LEN];
	u16 quarantine_length;
} __packed __aligned(2);

static_assert(sizeof(struct di_set_quarantine_in) == 4194);
static_assert(offsetof(struct di_set_quarantine_in, quarantine_length) == 0x1060);

struct di_driver_connect_in {
	u32 abi_version;
	u32 reserved0;
	u64 ram_disk_buffer_addr;
	u64 ram_disk_buffer_size;
	u8 reserved1[6];
	u8 is_ram_disk;
	u8 backing_mode;
	u64 command_buffer_addr;
	u64 shared_buffers_addr;
	u32 max_io_size;
	u32 shared_buffer_size;
	u16 num_extra_buffers;
	u16 ring_version;
	u16 num_shared_buffers;
	u8 read_only;
	u8 feature_flags;
	char cache_url[DI_URL_BUF_SIZE];
};

static_assert(sizeof(struct di_driver_connect_in) == 1088);
static_assert(offsetof(struct di_driver_connect_in, ram_disk_buffer_addr) == 0x008);
static_assert(offsetof(struct di_driver_connect_in, ram_disk_buffer_size) == 0x010);
static_assert(offsetof(struct di_driver_connect_in, is_ram_disk) == 0x01e);
static_assert(offsetof(struct di_driver_connect_in, backing_mode) == 0x01f);
static_assert(offsetof(struct di_driver_connect_in, command_buffer_addr) == 0x020);
static_assert(offsetof(struct di_driver_connect_in, shared_buffers_addr) == 0x028);
static_assert(offsetof(struct di_driver_connect_in, max_io_size) == 0x030);
static_assert(offsetof(struct di_driver_connect_in, shared_buffer_size) == 0x034);
static_assert(offsetof(struct di_driver_connect_in, num_extra_buffers) == 0x038);
static_assert(offsetof(struct di_driver_connect_in, ring_version) == 0x03a);
static_assert(offsetof(struct di_driver_connect_in, num_shared_buffers) == 0x03c);
static_assert(offsetof(struct di_driver_connect_in, read_only) == 0x03e);
static_assert(offsetof(struct di_driver_connect_in, feature_flags) == 0x03f);
static_assert(offsetof(struct di_driver_connect_in, cache_url) == 0x040);

struct di_device_buffer_desc {
	u64 ptr;
	u32 size;
	u32 reserved;
};

static_assert(sizeof(struct di_device_buffer_desc) == 16);

struct di_device_command_hdr {
	u64 start;
	u64 size;
	u16 op_code;
	u16 num_buffers;
	u32 buffer_size;
};

static_assert(sizeof(struct di_device_command_hdr) == 24);

struct di_request_stat {
	u32 index;
	u16 cmd;
	u16 padding;
	u64 offset;
	u64 absolute_offset;
	u64 size;
	u64 total_size;
} __packed __aligned(4);

static_assert(sizeof(struct di_request_stat) == 40);
static_assert(offsetof(struct di_request_stat, offset) == 0x08);
static_assert(offsetof(struct di_request_stat, total_size) == 0x20);

struct di_requests_stats_array {
	struct di_request_stat entries[DI_MAX_QUEUE_DEPTH];
	u32 count;
} __packed __aligned(4);

static_assert(sizeof(struct di_requests_stats_array) == 1924);
static_assert(offsetof(struct di_requests_stats_array, count) == 0x780);

struct di_dk_synchronize {
	u64 offset;
	u64 length;
	u32 options;
	u32 reserved;
};

static_assert(sizeof(struct di_dk_synchronize) == 24);

struct di_dk_extent {
	u64 offset;
	u64 length;
};

static_assert(sizeof(struct di_dk_extent) == 16);

struct di_dk_unmap {
	u64 extents;
	u32 extents_count;
	u32 options;
};

static_assert(sizeof(struct di_dk_unmap) == 16);

/*
 * MIG io_connect_method wire headers matching macho_iokit.c.
 */
struct di_mig_method_head {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 selector;
	u32 scalar_count;
} __packed;

struct di_mig_method_tail {
	u32 input_size;
	u64 ool_input;
	u64 ool_input_size;
	u32 output_size;
	u32 output_count;
	u64 ool_output;
	u64 ool_output_size;
} __packed;

struct di_mig_method_reply {
	struct macho_mig_result result;
	u32 length;
	u8 payload[];
} __packed;

/*
 * Dynamic OSSerializeBinary dictionary builder.
 */
struct di_ser_frame {
	u32 hdr_word;
	u32 last_val_word;
	u32 count;
};

struct di_ser_buf {
	u32 *words;
	u32 len;
	u32 cap;
	int depth;
	bool failed;
	struct di_ser_frame stack[4];
};

static bool di_ser_reserve(struct di_ser_buf *b, u32 extra_words)
{
	u32 needed, new_cap;
	u32 * grown;

	if (b->failed)
		return false;
	if (check_add_overflow(b->len, extra_words, &needed) ||
	    needed > (64U * 1024U) / sizeof(u32)) {
		b->failed = true;
		return false;
	}
	if (needed <= b->cap)
		return true;
	new_cap = max_t(u32, b->cap ? b->cap * 2U : 128U, needed);
	new_cap = min_t(u32, new_cap, (64U * 1024U) / sizeof(u32));
	grown = krealloc_array(b->words, new_cap, sizeof(u32), GFP_KERNEL);
	if (!grown) {
		b->failed = true;
		return false;
	}
	memset(grown + b->cap, 0, (new_cap - b->cap) * sizeof(u32));
	b->words = grown;
	b->cap = new_cap;
	return true;
}

static void di_ser_init(struct di_ser_buf *b)
{
	memset(b, 0, sizeof(*b));
	if (di_ser_reserve(b, 64))
		b->words[b->len++] = DI_SER_MAGIC;
}

static void di_ser_free(struct di_ser_buf *b)
{
	kfree(b->words);
	memset(b, 0, sizeof(*b));
}

static void di_ser_dict_begin(struct di_ser_buf *b, const char *opt_key)
{
	u32 hdr_pos;

	if (b->failed || b->depth >= (int)ARRAY_SIZE(b->stack)) {
		b->failed = true;
		return;
	}
	if (opt_key) {
		size_t klen = strlen(opt_key) + 1;
		u32 kwords = DIV_ROUND_UP(klen, sizeof(u32));

		if (b->depth <= 0 || !di_ser_reserve(b, 1 + kwords)) {
			b->failed = true;
			return;
		}
		b->words[b->len++] = DI_SER_SYMBOL | (u32)klen;
		b->words[b->len + kwords - 1] = 0;
		memcpy(&b->words[b->len], opt_key, klen);
		b->len += kwords;
	}
	if (!di_ser_reserve(b, 1))
		return;
	hdr_pos = b->len++;
	b->words[hdr_pos] = DI_SER_DICT;
	if (b->depth > 0) {
		b->stack[b->depth - 1].last_val_word = hdr_pos;
		b->stack[b->depth - 1].count++;
	}
	b->stack[b->depth] = (struct di_ser_frame) {
		.hdr_word = hdr_pos,
		.last_val_word = 0,
		.count = 0,
	};
	b->depth++;
}

static void di_ser_dict_end(struct di_ser_buf *b)
{
	struct di_ser_frame f;

	if (b->failed || b->depth <= 0) {
		b->failed = true;
		return;
	}
	f = b->stack[--b->depth];
	b->words[f.hdr_word] = DI_SER_DICT | (f.count & DI_SER_LEN_MASK);
	if (f.count > 0 && f.last_val_word)
		b->words[f.last_val_word] |= DI_SER_END;
	if (b->depth == 0)
		b->words[f.hdr_word] |= DI_SER_END;
}

static bool di_ser_emit_key(struct di_ser_buf *b, const char *key)
{
	size_t klen;
	u32 kwords;

	if (b->failed || b->depth <= 0 || !key) {
		b->failed = true;
		return false;
	}
	klen = strlen(key) + 1;
	kwords = DIV_ROUND_UP(klen, sizeof(u32));
	if (!di_ser_reserve(b, 1 + kwords))
		return false;
	b->words[b->len++] = DI_SER_SYMBOL | (u32)klen;
	b->words[b->len + kwords - 1] = 0;
	memcpy(&b->words[b->len], key, klen);
	b->len += kwords;
	return true;
}

static void di_ser_add_str(struct di_ser_buf *b, const char *key, const char *val)
{
	size_t vlen = val ? strlen(val) : 0;
	u32 vwords = DIV_ROUND_UP(vlen, sizeof(u32));
	u32 vpos;

	if (!di_ser_emit_key(b, key) || !di_ser_reserve(b, 1 + vwords))
		return;
	vpos = b->len++;
	b->words[vpos] = DI_SER_STRING | ((u32)vlen & DI_SER_LEN_MASK);
	if (vwords) {
		b->words[b->len + vwords - 1] = 0;
		memcpy(&b->words[b->len], val, vlen);
		b->len += vwords;
	}
	b->stack[b->depth - 1].last_val_word = vpos;
	b->stack[b->depth - 1].count++;
}

static void di_ser_add_data(struct di_ser_buf *b, const char *key,
			    const void *data, u32 byte_len)
{
	u32 dwords = DIV_ROUND_UP(byte_len, sizeof(u32));
	u32 vpos;

	if (!di_ser_emit_key(b, key) || !di_ser_reserve(b, 1 + dwords))
		return;
	vpos = b->len++;
	b->words[vpos] = DI_SER_DATA | (byte_len & DI_SER_LEN_MASK);
	if (dwords) {
		b->words[b->len + dwords - 1] = 0;
		memcpy(&b->words[b->len], data, byte_len);
		b->len += dwords;
	}
	b->stack[b->depth - 1].last_val_word = vpos;
	b->stack[b->depth - 1].count++;
}

static void di_ser_add_bool(struct di_ser_buf *b, const char *key, bool val)
{
	u32 vpos;

	if (!di_ser_emit_key(b, key) || !di_ser_reserve(b, 1))
		return;
	vpos = b->len++;
	b->words[vpos] = DI_SER_BOOL | (val ? 1U : 0U);
	b->stack[b->depth - 1].last_val_word = vpos;
	b->stack[b->depth - 1].count++;
}

static void di_ser_add_num(struct di_ser_buf *b, const char *key,
			   u64 val, u32 bit_width)
{
	u32 vpos;

	if (!di_ser_emit_key(b, key) || !di_ser_reserve(b, 3))
		return;
	vpos = b->len++;
	b->words[vpos] = DI_SER_NUMBER | (bit_width == 32 ? 32U : 64U);
	b->words[b->len++] = lower_32_bits(val);
	b->words[b->len++] = bit_width == 32 ? 0U : upper_32_bits(val);
	b->stack[b->depth - 1].last_val_word = vpos;
	b->stack[b->depth - 1].count++;
}

static bool di_ser_ok(const struct di_ser_buf *b)
{
	return !b->failed && b->depth == 0 && b->words && b->len >= 2;
}

static u32 di_ser_bytes(const struct di_ser_buf *b)
{
	return b->len * sizeof(u32);
}

/*
 * Mandatory code-signing entitlement verification (never bypassed for UID 0).
 */
struct di_macho_hdr64 {
	u32 magic;
	u32 cputype;
	u32 cpusubtype;
	u32 filetype;
	u32 ncmds;
	u32 sizeofcmds;
	u32 flags;
	u32 reserved;
};

struct di_macho_cmd {
	u32 cmd;
	u32 cmdsize;
};

static bool di_der_dict_has_bool_true(const u8 *der, size_t len,
				      const char *name, size_t name_len)
{
	struct macho_der top = { der, der + len };
	struct macho_der app, ver, dict, entry, key, val;
	bool found = false, res = false;
	u8 tag;

	if (!macho_der_take(&top, 0x70, &app) || top.cursor != top.end ||
	    !macho_der_take(&app, 0x02, &ver) || !macho_der_int_is(&ver, 1) ||
	    !macho_der_take(&app, 0xb0, &dict) || app.cursor != app.end)
		return false;

	while (dict.cursor != dict.end) {
		if (!macho_der_take(&dict, 0x30, &entry) ||
		    !macho_der_take(&entry, 0x0c, &key) ||
		    !macho_der_next(&entry, &tag, &val) ||
		    entry.cursor != entry.end)
			return false;
		if ((size_t)(key.end - key.cursor) != name_len ||
		    memcmp(key.cursor, name, name_len))
			continue;
		if (found)
			return false;
		found = true;
		res = (tag == 0x01 && val.end - val.cursor == 1 &&
		       *val.cursor == 0xff);
	}
	return res;
}

static bool di_xml_has_bool_true(const u8 *xml, size_t len, const char *name)
{
	struct macho_plist_xml doc = {};
	const struct macho_plist_xml_node *root, *val;
	bool ok = false;

	if (macho_plist_xml_parse(&doc, xml, len)) {
		macho_plist_xml_destroy(&doc);
		return false;
	}
	root = macho_plist_xml_resolve(doc.root);
	if (root && root->type == MACHO_PLIST_XML_DICT) {
		val = macho_plist_xml_resolve(macho_plist_xml_dict_find(root, name));
		if (val && val->type == MACHO_PLIST_XML_BOOL && val->boolean)
			ok = true;
	}
	macho_plist_xml_destroy(&doc);
	return ok;
}

static bool di_verify_file_entitlement(struct file *file, loff_t slice_start,
				       const char *name, size_t name_len)
{
	struct di_macho_hdr64 hdr;
	loff_t file_size = i_size_read(file_inode(file));
	loff_t pos = slice_start;
	u8 *cmds = NULL, *sig = NULL;
	u32 sig_off = 0, sig_len = 0;
	u32 sb_len, sb_count, hash_off, special_slots;
	const u8 *cd = NULL, *der_blob = NULL, *xml_blob = NULL;
	u32 cd_len = 0, der_len = 0, xml_len = 0;
	u8 digest[SHA256_DIGEST_SIZE];
	bool entitled = false;
	ssize_t n;

	if (slice_start < 0 || file_size <= slice_start ||
	    (u64)(file_size - slice_start) < sizeof(hdr))
		return false;
	n = kernel_read(file, &hdr, sizeof(hdr), &pos);
	if (n != sizeof(hdr) || hdr.magic != DI_MH_MAGIC_64 ||
	    hdr.filetype != DI_MH_EXECUTE || !hdr.ncmds || !hdr.sizeofcmds ||
	    hdr.sizeofcmds > DI_CS_MAX_CMD_BYTES ||
	    (u64)hdr.sizeofcmds > (u64)(file_size - slice_start) - sizeof(hdr))
		return false;

	cmds = kmalloc(hdr.sizeofcmds, GFP_KERNEL);
	if (!cmds)
		return false;
	pos = slice_start + sizeof(hdr);
	n = kernel_read(file, cmds, hdr.sizeofcmds, &pos);
	if (n != hdr.sizeofcmds)
		goto out;

	for (u32 i = 0, off = 0; i < hdr.ncmds; i++) {
		const struct di_macho_cmd *lc;

		if (off > hdr.sizeofcmds - sizeof(*lc))
			goto out;
		lc = (const void *)(cmds + off);
		if (lc->cmdsize < sizeof(*lc) ||
		    lc->cmdsize > hdr.sizeofcmds - off ||
		    !IS_ALIGNED(lc->cmdsize, 8))
			goto out;
		if (lc->cmd == DI_LC_CODE_SIGNATURE) {
			if (sig_len || lc->cmdsize != 16)
				goto out;
			sig_off = get_unaligned_le32(cmds + off + 8);
			sig_len = get_unaligned_le32(cmds + off + 12);
		}
		off += lc->cmdsize;
	}
	if (sig_len < 12 || sig_len > DI_CS_MAX_SIG_BYTES ||
	    sig_off < sizeof(hdr) + hdr.sizeofcmds ||
	    (u64)sig_off + sig_len > (u64)(file_size - slice_start))
		goto out;

	sig = kvmalloc(sig_len, GFP_KERNEL);
	if (!sig)
		goto out;
	pos = slice_start + sig_off;
	n = kernel_read(file, sig, sig_len, &pos);
	if (n != sig_len)
		goto out;

	sb_len = get_unaligned_be32(sig + 4);
	sb_count = get_unaligned_be32(sig + 8);
	if (get_unaligned_be32(sig) != DI_CS_SUPERBLOB_MAGIC ||
	    sb_len < 12 || sb_len > sig_len ||
	    sb_count > (sb_len - 12) / 8 || sb_count > 64)
		goto out;

	for (u32 i = 0; i < sb_count; i++) {
		const u8 *idx = sig + 12 + i * 8;
		u32 kind = get_unaligned_be32(idx);
		u32 boff = get_unaligned_be32(idx + 4);
		const u8 *blob;
		u32 blen, bmagic;

		if (boff < 12 + sb_count * 8 || boff > sb_len - 8)
			goto out;
		blob = sig + boff;
		bmagic = get_unaligned_be32(blob);
		blen = get_unaligned_be32(blob + 4);
		if (blen < 8 || blen > sb_len - boff)
			goto out;

		if (kind == 0 || (kind >= 0x1000U && kind < 0x1005U)) {
			if (blen < 44 || bmagic != DI_CS_CODEDIRECTORY_MAGIC)
				goto out;
			if (blob[36] == SHA256_DIGEST_SIZE && blob[37] == 2 && !cd) {
				cd = blob;
				cd_len = blen;
			}
		} else if (kind == DI_CS_SLOT_DER_ENTITLEMENTS) {
			if (der_blob || bmagic != DI_CS_DER_ENTITLEMENTS_MAGIC)
				goto out;
			der_blob = blob;
			der_len = blen;
		} else if (kind == DI_CS_SLOT_XML_ENTITLEMENTS) {
			if (xml_blob || bmagic != DI_CS_XML_ENTITLEMENTS_MAGIC)
				goto out;
			xml_blob = blob;
			xml_len = blen;
		}
	}
	if (!cd)
		goto out;
	hash_off = get_unaligned_be32(cd + 16);
	special_slots = get_unaligned_be32(cd + 24);
	if (hash_off > cd_len)
		goto out;

	if (der_blob && der_len > 8) {
		if (special_slots < DI_CS_SLOT_DER_ENTITLEMENTS ||
		    hash_off < 44 + DI_CS_SLOT_DER_ENTITLEMENTS * SHA256_DIGEST_SIZE)
			goto out;
		sha256(der_blob, der_len, digest);
		if (memcmp(digest,
			   cd + hash_off - DI_CS_SLOT_DER_ENTITLEMENTS * SHA256_DIGEST_SIZE,
			   SHA256_DIGEST_SIZE))
			goto out;
		entitled = di_der_dict_has_bool_true(der_blob + 8, der_len - 8,
						     name, name_len);
		goto out;
	}
	if (xml_blob && xml_len > 8) {
		if (special_slots < DI_CS_SLOT_XML_ENTITLEMENTS ||
		    hash_off < 44 + DI_CS_SLOT_XML_ENTITLEMENTS * SHA256_DIGEST_SIZE)
			goto out;
		sha256(xml_blob, xml_len, digest);
		if (memcmp(digest,
			   cd + hash_off - DI_CS_SLOT_XML_ENTITLEMENTS * SHA256_DIGEST_SIZE,
			   SHA256_DIGEST_SIZE))
			goto out;
		entitled = di_xml_has_bool_true(xml_blob + 8, xml_len - 8, name);
	}

out:
	kvfree(sig);
	kfree(cmds);
	return entitled;
}

static bool di_caller_has_entitlement(const char *name)
{
	struct mm_struct *mm = current->mm;
	const struct darwin_mm *dmm;
	struct file *exe;
	size_t name_len = strlen(name);
	bool ok;
	int ret;

	if (!mm || !darwin_mm_is_macho(mm))
		return false;

	ret = macho_sandbox_entitlement(mm, name, name_len);
	if (ret == 1)
		return true;
	if (ret == 0 || ret != -EOPNOTSUPP)
		return false;

	dmm = darwin_mm_ro(mm);
	if (!dmm->signing_metadata)
		return false;
	exe = get_mm_exe_file(mm);
	if (!exe)
		return false;
	ok = di_verify_file_entitlement(exe, dmm->file_start, name, name_len);
	fput(exe);
	return ok;
}

/*
 * Pinned user-space shared memory / RAM-disk buffer helpers.
 */
struct di_pinned_region {
	u64 user_addr;
	u64 byte_len;
	unsigned int page_offset;
	unsigned long nr_pages;
	struct page **pages;
	bool writable;
};

static u32 di_pin_region(struct di_pinned_region *reg, u64 addr, u64 len,
			 bool need_write)
{
	unsigned int gup_flags = need_write ? FOLL_WRITE : 0;
	unsigned long start_aligned, end_aligned, nr_pages, pinned = 0;
	struct page **pages;
	u64 end;

	memset(reg, 0, sizeof(*reg));
	if (!addr || !len || check_add_overflow(addr, len, &end) ||
	    end > TASK_SIZE)
		return DI_IORETURN_BAD_ARGUMENT;

	start_aligned = (unsigned long)(addr & PAGE_MASK);
	end_aligned = PAGE_ALIGN((unsigned long)end);
	if (end_aligned <= start_aligned)
		return DI_IORETURN_BAD_ARGUMENT;
	nr_pages = (end_aligned - start_aligned) >> PAGE_SHIFT;

	pages = kvmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL_ACCOUNT);
	if (!pages)
		return DI_IORETURN_NO_MEMORY;

	while (pinned < nr_pages) {
		unsigned long chunk = min_t(unsigned long, nr_pages - pinned, 512UL);
		int got = pin_user_pages_fast(start_aligned + (pinned << PAGE_SHIFT),
					      (int)chunk, gup_flags,
					      pages + pinned);

		if (got <= 0) {
			if (pinned)
				unpin_user_pages(pages, pinned);
			kvfree(pages);
			return DI_IORETURN_VM_ERROR;
		}
		pinned += (unsigned long)got;
	}

	reg->user_addr = addr;
	reg->byte_len = len;
	reg->page_offset = (unsigned int)(addr & ~PAGE_MASK);
	reg->nr_pages = nr_pages;
	reg->pages = pages;
	reg->writable = need_write;
	return DI_IORETURN_SUCCESS;
}

static void di_unpin_region(struct di_pinned_region *reg)
{
	if (!reg->pages)
		return;
	if (reg->writable)
		unpin_user_pages_dirty_lock(reg->pages, reg->nr_pages, true);
	else
		unpin_user_pages(reg->pages, reg->nr_pages);
	kvfree(reg->pages);
	memset(reg, 0, sizeof(*reg));
}

static bool di_region_read(const struct di_pinned_region *reg, u64 offset,
			   void *dst, size_t len)
{
	u8 *out = dst;
	u64 end, abs_off;

	if (!len)
		return true;
	if (!reg->pages || check_add_overflow(offset, (u64)len, &end) ||
	    end > reg->byte_len)
		return false;

	abs_off = (u64)reg->page_offset + offset;
	while (len > 0) {
		unsigned long pg = (unsigned long)(abs_off >> PAGE_SHIFT);
		unsigned int pg_off = (unsigned int)(abs_off & ~PAGE_MASK);
		size_t chunk = min_t(size_t, len, PAGE_SIZE - pg_off);
		const u8 *kaddr;

		if (WARN_ON_ONCE(pg >= reg->nr_pages))
			return false;
		kaddr = kmap_local_page(reg->pages[pg]);
		memcpy(out, kaddr + pg_off, chunk);
		kunmap_local(kaddr);
		out += chunk;
		abs_off += chunk;
		len -= chunk;
	}
	return true;
}

static bool di_region_write(const struct di_pinned_region *reg, u64 offset,
			    const void *src, size_t len)
{
	const u8 *in = src;
	u64 end, abs_off;

	if (!len)
		return true;
	if (!reg->pages || check_add_overflow(offset, (u64)len, &end) ||
	    end > reg->byte_len)
		return false;

	abs_off = (u64)reg->page_offset + offset;
	while (len > 0) {
		unsigned long pg = (unsigned long)(abs_off >> PAGE_SHIFT);
		unsigned int pg_off = (unsigned int)(abs_off & ~PAGE_MASK);
		size_t chunk = min_t(size_t, len, PAGE_SIZE - pg_off);
		u8 *kaddr;

		if (WARN_ON_ONCE(pg >= reg->nr_pages))
			return false;
		kaddr = kmap_local_page(reg->pages[pg]);
		memcpy(kaddr + pg_off, in, chunk);
		kunmap_local(kaddr);
		in += chunk;
		abs_off += chunk;
		len -= chunk;
	}
	return true;
}

static bool di_region_zero(const struct di_pinned_region *reg, u64 offset,
			   u64 len)
{
	u64 end, abs_off;

	if (!len)
		return true;
	if (!reg->pages || check_add_overflow(offset, len, &end) ||
	    end > reg->byte_len)
		return false;

	abs_off = (u64)reg->page_offset + offset;
	while (len > 0) {
		unsigned long pg = (unsigned long)(abs_off >> PAGE_SHIFT);
		unsigned int pg_off = (unsigned int)(abs_off & ~PAGE_MASK);
		size_t chunk = (size_t)min_t(u64, len, PAGE_SIZE - pg_off);
		u8 *kaddr;

		if (WARN_ON_ONCE(pg >= reg->nr_pages))
			return false;
		kaddr = kmap_local_page(reg->pages[pg]);
		memset(kaddr + pg_off, 0, chunk);
		kunmap_local(kaddr);
		abs_off += chunk;
		len -= chunk;
	}
	return true;
}

/*
 * Core AppleDiskImages2 device, command-slot, and UserClient structures.
 */
struct di_user_client;

struct di_device;

struct di_apfs_io_ctx {
	struct di_device *dev;
	u64 base;
	u64 size;
};

struct di_slice_node {
	u32 partno;
	dev_t devt;
	u64 base;
	u64 size;
	char content[40];
	char uuid[40];
	bool has_apfs;
	char apfs_phys_uuid[37];
	struct di_apfs_io_ctx apfs_ctx;
	struct macho_io_service *media_svc;
};

struct di_cmd_slot {
	bool in_flight;
	bool is_sync_ctrl;
	u16 op_code;
	u64 orig_start;
	u64 orig_size;
	u64 total_size;
	struct request *rq;
	struct completion *ctrl_done;
	int *ctrl_status;
	u16 alloc_buf_count;
	u16 *alloc_bufs;
};

struct di_device {
	refcount_t refs;
	struct list_head global_node;
	struct list_head creator_pending_node;

	struct mutex lifecycle_lock;

	/* Registry identity and metadata from DIDeviceCreatorUserClient. */
	u64 entry_id;
	u32 controller_index;
	u64 num_blocks;
	u32 block_size;
	u64 disk_bytes;
	u8 dev_char_flags;
	u8 creator_readonly;
	u8 has_unlocked_backend;
	u8 mount_qtn_flags;
	u8 interconnect_location;
	u32 bsd_mode;
	u32 bsd_uid;
	u32 bsd_gid;
	bool has_instance_id;
	u8 instance_id[16];
	u64 root_device_entry_id;
	char *image_url;
	char *shadow_url;
	char *cache_url;
	u8 *quarantine_data;
	u16 quarantine_len;

	/* Handoff & ownership state. */
	struct di_user_client *creator_owner;
	struct di_user_client *io_uc;
	struct pid *daemon_tgid;
	bool prepared;
	bool ejecting;
	bool terminated;

	/* Active media & I/O parameters from DIDeviceIOUserClient. */
	bool is_ram_disk;
	u8 backing_mode;
	bool connect_readonly;
	bool effective_writable;
	u8 feature_flags;
	u32 actual_queue_depth;
	u32 max_io_size;
	u32 shared_buffer_size;
	u16 num_extra_buffers;
	u16 ring_version;
	u16 num_shared_buffers;
	u32 max_buffers_per_cmd;
	size_t command_size;

	struct di_pinned_region cmd_region;
	struct di_pinned_region shared_region;
	struct di_pinned_region ram_region;

	/* Ring dispatch state (protected by ring_lock). */
	spinlock_t ring_lock;
	wait_queue_head_t ring_wq;
	bool io_closed;
	DECLARE_BITMAP(slot_busy, DI_MAX_QUEUE_DEPTH);
	unsigned long *buf_busy;
	struct macho_endpoint *ports[DI_MAX_QUEUE_DEPTH];
	struct di_cmd_slot slots[DI_MAX_QUEUE_DEPTH];
	u16 *slot_buf_storage;

	/* Linux block device, /dev nodes, and IORegistry subtree. */
	int minor_slot;
	int bsd_unit;
	bool unit_released;
	bool devnodes_created;
	bool gendisk_added;
	bool gendisk_deleted;
	bool header_dirty;
	struct work_struct activate_work;
	struct work_struct rescan_work;
	struct delayed_work stats_work;
	atomic64_t bytes_read;
	atomic64_t bytes_written;
	atomic64_t ops_read;
	atomic64_t ops_written;
	atomic_t open_count;
	atomic_t writable_open_count;
	struct path dev_dir;
	struct blk_mq_tag_set tag_set;
	bool tag_set_allocated;
	struct gendisk *disk;

	struct macho_io_service *device_svc;
	struct macho_io_service *driver_svc;
	struct macho_io_service *whole_media_svc;
	struct macho_io_service *scheme_svc;
	bool scheme_is_gpt;
	bool scheme_is_apm;
	bool scheme_is_mbr;
	bool whole_has_apfs;
	bool whole_has_hfs;
	char whole_apfs_phys_uuid[37];
	struct di_apfs_io_ctx whole_apfs_ctx;
	unsigned int slice_count;
	struct di_slice_node slices[DI_MAX_PARTITIONS];
	DECLARE_BITMAP(devnode_slices, DI_MAX_PARTITIONS + 1);
};

enum di_uc_kind {
	DI_UC_CREATOR = 1,
	DI_UC_IO = 2,
};

struct di_user_client {
	refcount_t refs;
	enum di_uc_kind kind;
	atomic_t closed;
	struct list_head global_node;
	struct work_struct close_work;
	struct mutex lock;
	struct mm_struct *owner_mm;
	struct macho_io_service *provider_svc;
	struct macho_io_service *uc_svc;

	/* DI_UC_CREATOR state: pending unprepared devices awaiting handoff. */
	struct list_head pending_devices;
	struct di_device *latest_created;

	/* DI_UC_IO state: target AppleDiskImageDevice. */
	struct di_device *device;
};

/*
 * Global state.
 */
static DEFINE_MUTEX(di_global_lock);
static DEFINE_MUTEX(di_devnode_lock);
static LIST_HEAD(di_devices);
static LIST_HEAD(di_clients);
static DEFINE_IDA(di_bsd_unit_ida);
static DEFINE_IDA(di_minor_ida);
static atomic64_t di_next_id = ATOMIC64_INIT(DI_DYNAMIC_ENTRY_ID_START);
static atomic_t di_controller_dev_seq = ATOMIC_INIT(0);
static struct macho_io_service *di_controller_svc;
static int di_blk_major;

static const struct block_device_operations di_bdev_ops;
static void di_uc_kobject_release(void *object);
static void di_activate_work_fn(struct work_struct *work);
static void di_rescan_work_fn(struct work_struct *work);
static void di_stats_work_fn(struct work_struct *work);
static void di_record_io_stats(struct di_device *dev, u64 bytes, bool write);

static u64 di_alloc_entry_id(void)
{
	return (u64)atomic64_fetch_add(1, &di_next_id);
}

u64 macho_diskimage_alloc_entry_id(void)
{
	return di_alloc_entry_id();
}

static bool di_uuid_is_nonzero(const u8 uuid[16])
{
	return memchr_inv(uuid, 0, 16) != NULL;
}

static void di_format_uuid_upper(const u8 uuid[16], char out[37])
{
	snprintf(out, 37,
		 "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		 uuid[0], uuid[1], uuid[2], uuid[3],
		 uuid[4], uuid[5], uuid[6], uuid[7],
		 uuid[8], uuid[9], uuid[10], uuid[11],
		 uuid[12], uuid[13], uuid[14], uuid[15]);
}

static void di_copy_upper_str(char *dst, size_t dst_size, const char *src)
{
	size_t i = 0;

	if (!dst_size)
		return;
	for (; i + 1 < dst_size && src && src[i]; i++)
		dst[i] = (char)toupper((unsigned char)src[i]);
	dst[i] = '\0';
}

static const char *di_interconnect_location_str(u8 loc)
{
	switch (loc) {
	case DI_LOC_FILE:
		return "File";
	case DI_LOC_RAM:
		return "Internal";
	case DI_LOC_NETWORK:
		return "Network";
	case DI_LOC_EXTERNAL:
		return "External";
	default:
		return "Unknown";
	}
}

static int di_darwin_errno_to_linux(u64 status)
{
	switch (status) {
	case 0:
		return 0;
	case DI_DARWIN_EPERM:
		return -EPERM;
	case DI_DARWIN_EIO:
		return -EIO;
	case DI_DARWIN_ENXIO:
		return -ENXIO;
	case DI_DARWIN_EBADF:
		return -EBADF;
	case DI_DARWIN_ENOMEM:
		return -ENOMEM;
	case DI_DARWIN_EACCES:
		return -EACCES;
	case DI_DARWIN_EFAULT:
		return -EFAULT;
	case DI_DARWIN_EBUSY:
		return -EBUSY;
	case DI_DARWIN_ENODEV:
		return -ENODEV;
	case DI_DARWIN_EINVAL:
		return -EINVAL;
	case DI_DARWIN_EFBIG:
		return -EFBIG;
	case DI_DARWIN_ENOSPC:
		return -ENOSPC;
	case DI_DARWIN_EROFS:
		return -EROFS;
	case DI_DARWIN_EAGAIN:
		return -EAGAIN;
	case DI_DARWIN_ENOTSUP:
		return -EOPNOTSUPP;
	case DI_DARWIN_ECANCELED:
		return -ECANCELED;
	default:
		return -EIO;
	}
}

static blk_status_t di_darwin_errno_to_blk_status(u64 status)
{
	switch (status) {
	case 0:
		return BLK_STS_OK;
	case DI_DARWIN_ENOSPC:
		return BLK_STS_NOSPC;
	case DI_DARWIN_EROFS:
	case DI_DARWIN_EACCES:
	case DI_DARWIN_EPERM:
		return BLK_STS_PROTECTION;
	case DI_DARWIN_ENOTSUP:
		return BLK_STS_NOTSUPP;
	case DI_DARWIN_ENOMEM:
		return BLK_STS_RESOURCE;
	default:
		return BLK_STS_IOERR;
	}
}

/*
 * Class chains & superclass helper.
 */
static const char * const di_controller_classes[] = {
	"AppleDiskImagesController", "IOService", "IORegistryEntry", "OSObject",
};

static const char * const di_device_classes[] = {
	"AppleDiskImageDevice", "IOBlockStorageDevice", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const di_creator_uc_classes[] = {
	"DIDeviceCreatorUserClient", "IOUserClient", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const di_io_uc_classes[] = {
	"DIDeviceIOUserClient", "IOUserClient", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const di_driver_classes[] = {
	"IOBlockStorageDriver", "IOStorage", "IOService",
	"IORegistryEntry", "OSObject",
};

static const char * const di_media_classes[] = {
	"IOMedia", "IOStorage", "IOService", "IORegistryEntry", "OSObject",
};

static const char * const di_gpt_scheme_classes[] = {
	"IOGUIDPartitionScheme", "IOPartitionScheme", "IOStorage",
	"IOService", "IORegistryEntry", "OSObject",
};

static const char * const di_apm_scheme_classes[] = {
	"IOApplePartitionScheme", "IOPartitionScheme", "IOStorage",
	"IOService", "IORegistryEntry", "OSObject",
};

static const char * const di_mbr_scheme_classes[] = {
	"IOFDiskPartitionScheme", "IOPartitionScheme", "IOStorage",
	"IOService", "IORegistryEntry", "OSObject",
};

const char *macho_diskimage_class_superclass(const char *class_name)
{
	static const struct {
		const char *name;
		const char *super;
	} table[] = {
		{ "AppleDiskImagesController", "IOService" },
		{ "AppleDiskImageDevice", "IOBlockStorageDevice" },
		{ "DIDeviceCreatorUserClient", "IOUserClient" },
		{ "DIDeviceIOUserClient", "IOUserClient" },
		{ "IOUserClient", "IOService" },
		{ "IOBlockStorageDevice", "IOService" },
		{ "IOBlockStorageDriver", "IOStorage" },
		{ "IOMedia", "IOStorage" },
		{ "IOGUIDPartitionScheme", "IOPartitionScheme" },
		{ "IOApplePartitionScheme", "IOPartitionScheme" },
		{ "IOFDiskPartitionScheme", "IOPartitionScheme" },
		{ "IOPartitionScheme", "IOStorage" },
		{ "IOStorage", "IOService" },
	};

	if (!class_name)
		return NULL;
	for (size_t i = 0; i < ARRAY_SIZE(table); i++)
		if (!strcmp(class_name, table[i].name))
			return table[i].super;
	return NULL;
}

/*
 * Device reference counting and release.
 */
static struct di_device *di_device_get(struct di_device *dev)
{
	if (dev)
		refcount_inc(&dev->refs);
	return dev;
}

static void di_maybe_free_bsd_unit_locked(struct di_device *dev)
{
	if (dev->bsd_unit >= 1 && !dev->unit_released &&
	    dev->gendisk_deleted && atomic_read(&dev->open_count) == 0) {
		ida_free(&di_bsd_unit_ida, dev->bsd_unit);
		dev->unit_released = true;
	}
}

static void di_device_put(struct di_device *dev)
{
	if (!dev || !refcount_dec_and_test(&dev->refs))
		return;

	for (u32 i = 0; i < DI_MAX_QUEUE_DEPTH; i++)
		if (dev->ports[i])
			macho_send_drop(dev->ports[i]);

	di_unpin_region(&dev->cmd_region);
	di_unpin_region(&dev->shared_region);
	di_unpin_region(&dev->ram_region);

	if (dev->bsd_unit >= 1 && !dev->unit_released)
		ida_free(&di_bsd_unit_ida, dev->bsd_unit);
	if (dev->minor_slot >= 0)
		ida_free(&di_minor_ida, dev->minor_slot);
	if (dev->dev_dir.dentry)
		path_put(&dev->dev_dir);

	if (dev->whole_media_svc)
		macho_io_service_put(dev->whole_media_svc);
	if (dev->scheme_svc)
		macho_io_service_put(dev->scheme_svc);
	for (unsigned int i = 0; i < dev->slice_count; i++)
		if (dev->slices[i].media_svc)
			macho_io_service_put(dev->slices[i].media_svc);
	if (dev->driver_svc)
		macho_io_service_put(dev->driver_svc);
	if (dev->device_svc)
		macho_io_service_put(dev->device_svc);
	if (dev->daemon_tgid)
		put_pid(dev->daemon_tgid);

	kfree(dev->buf_busy);
	kfree(dev->slot_buf_storage);
	kfree(dev->image_url);
	kfree(dev->shadow_url);
	kfree(dev->cache_url);
	kfree(dev->quarantine_data);
	kfree(dev);
}

static struct di_user_client *di_uc_get(struct di_user_client *uc)
{
	if (uc)
		refcount_inc(&uc->refs);
	return uc;
}

static void di_uc_put(struct di_user_client *uc)
{
	if (!uc || !refcount_dec_and_test(&uc->refs))
		return;
	if (uc->uc_svc)
		macho_io_service_put(uc->uc_svc);
	if (uc->provider_svc)
		macho_io_service_put(uc->provider_svc);
	if (uc->device)
		di_device_put(uc->device);
	if (uc->owner_mm)
		mmdrop(uc->owner_mm);
	kfree(uc);
}

/*
 * OSSerializeBinary property builders for AppleDiskImages2 IORegistry nodes.
 */
static void di_ser_add_media_icon(struct di_ser_buf *b)
{
	di_ser_dict_begin(b, "IOMediaIcon");
	di_ser_add_str(b, "CFBundleIdentifier", "com.apple.iokit.IOStorageFamily");
	di_ser_add_str(b, "IOBundleResourceFile", "Removable.icns");
	di_ser_dict_end(b);
}

static int di_build_device_props(const struct di_device *dev,
				 struct di_ser_buf *b)
{
	bool is_ssd = (dev->dev_char_flags & DI_DEV_CHAR_SOLID_STATE) ||
		      dev->is_ram_disk;
	char uuid_str[37];

	di_ser_init(b);
	di_ser_dict_begin(b, NULL);
	di_ser_add_str(b, "IOClass", "AppleDiskImageDevice");
	di_ser_add_str(b, "IOProviderClass", "AppleDiskImagesController");
	di_ser_add_str(b, "IOUserClientClass", "DIDeviceIOUserClient");
	di_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	di_ser_add_str(b, "DiskImageURL", dev->image_url ?: "");
	if (dev->shadow_url && dev->shadow_url[0])
		di_ser_add_str(b, "ShadowURL", dev->shadow_url);
	if (dev->cache_url && dev->cache_url[0])
		di_ser_add_str(b, "CacheURL", dev->cache_url);
	if (dev->has_instance_id) {
		di_format_uuid_upper(dev->instance_id, uuid_str);
		di_ser_add_str(b, "InstanceID", uuid_str);
	}
	if (dev->root_device_entry_id)
		di_ser_add_num(b, "RootDeviceEntryID", dev->root_device_entry_id, 64);
	if (!(dev->mount_qtn_flags & DI_MOUNT_FLAG_AUTOMOUNT))
		di_ser_add_bool(b, "autodiskmount", false);
	if (dev->bsd_uid)
		di_ser_add_num(b, "owner-uid", dev->bsd_uid, 32);
	if (dev->bsd_gid)
		di_ser_add_num(b, "owner-gid", dev->bsd_gid, 32);
	if (dev->bsd_mode)
		di_ser_add_num(b, "owner-mode", dev->bsd_mode, 32);
	if (dev->quarantine_data && dev->quarantine_len > 0)
		di_ser_add_data(b, "Quarantine Data", dev->quarantine_data,
				dev->quarantine_len);
	if (dev->dev_char_flags & DI_DEV_CHAR_HIGH_THROUGHPUT)
		di_ser_add_num(b, "High Throughput Options", 1, 32);

	di_ser_dict_begin(b, "Protocol Characteristics");
	di_ser_add_str(b, "Physical Interconnect", "Virtual Interface");
	di_ser_add_str(b, "Physical Interconnect Location",
		       di_interconnect_location_str(dev->interconnect_location));
	di_ser_dict_end(b);

	di_ser_dict_begin(b, "Device Characteristics");
	di_ser_add_str(b, "Vendor Name", "Apple");
	di_ser_add_str(b, "Product Name", "Disk Image");
	di_ser_add_bool(b, "Virtual Device", true);
	di_ser_add_num(b, "Physical Block Size", dev->block_size, 64);
	di_ser_add_num(b, "Logical Block Size", dev->block_size, 64);
	di_ser_add_str(b, "Medium Type", is_ssd ? "Solid State" : "Rotational");
	di_ser_dict_end(b);

	di_ser_add_media_icon(b);

	if (dev->prepared) {
		u64 eff_max_bytes = dev->max_io_size ?: dev->disk_bytes;
		u64 max_blocks = max_t(u64, 1ULL, eff_max_bytes / dev->block_size);
		bool unmap_ok = dev->effective_writable &&
				(dev->is_ram_disk ||
				 (dev->feature_flags & DI_FEAT_UNMAP));
		bool barrier_ok = (dev->feature_flags & DI_FEAT_BARRIER) != 0;

		di_ser_dict_begin(b, "IOStorageFeatures");
		di_ser_add_bool(b, "Unmap", unmap_ok);
		di_ser_add_bool(b, "Barrier", barrier_ok);
		di_ser_dict_end(b);

		di_ser_add_num(b, "Maximum Block Count Read", max_blocks, 64);
		di_ser_add_num(b, "Maximum Block Count Write", max_blocks, 64);
	}
	di_ser_dict_end(b);
	return di_ser_ok(b) ? 0 : -ENOMEM;
}

static int di_refresh_device_props_locked(struct di_device *dev)
{
	struct di_ser_buf b;
	int err;

	if (!dev->device_svc || dev->terminated)
		return 0;
	err = di_build_device_props(dev, &b);
	if (!err)
		err = macho_io_service_set_properties(dev->device_svc,
						      b.words, di_ser_bytes(&b));
	di_ser_free(&b);
	return err;
}

static int di_build_whole_media_props(const struct di_device *dev,
				      struct di_ser_buf *b)
{
	dev_t devt = disk_devt(dev->disk);
	bool has_parts = dev->slice_count > 0;
	const char *content = "";
	const char *content_hint = "";
	char bsd_name[24];

	if (dev->scheme_is_gpt) {
		content = "GUID_partition_scheme";
	} else if (dev->scheme_is_apm) {
		content = "Apple_partition_scheme";
	} else if (dev->scheme_is_mbr) {
		content = "FDisk_partition_scheme";
	} else if (!has_parts && dev->whole_has_apfs) {
		content = "Apple_APFS";
		content_hint = "Apple_APFS";
	} else if (!has_parts && dev->whole_has_hfs) {
		content = "Apple_HFS";
		content_hint = "Apple_HFS";
	}

	snprintf(bsd_name, sizeof(bsd_name), "disk%d", dev->bsd_unit);

	di_ser_init(b);
	di_ser_dict_begin(b, NULL);
	di_ser_add_str(b, "IOClass", "IOMedia");
	di_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	di_ser_add_str(b, "BSD Name", bsd_name);
	di_ser_add_num(b, "BSD Unit", (u32)dev->bsd_unit, 32);
	di_ser_add_num(b, "BSD Major", macho_dev_major(devt), 32);
	di_ser_add_num(b, "BSD Minor", macho_dev_minor(devt), 32);
	di_ser_add_num(b, "Base", 0, 64);
	di_ser_add_num(b, "Size", dev->disk_bytes, 64);
	di_ser_add_num(b, "Preferred Block Size", dev->block_size, 64);
	di_ser_add_bool(b, "Writable", dev->effective_writable);
	di_ser_add_bool(b, "Removable", true);
	di_ser_add_bool(b, "Ejectable", true);
	di_ser_add_bool(b, "Whole", true);
	di_ser_add_bool(b, "Leaf", !has_parts && !dev->whole_has_apfs);
	di_ser_add_bool(b, "Open", atomic_read(&dev->open_count) > 0);
	di_ser_add_str(b, "Content", content);
	di_ser_add_str(b, "Content Hint", content_hint);
	if (!has_parts && dev->whole_has_apfs && dev->whole_apfs_phys_uuid[0])
		di_ser_add_str(b, "UUID", dev->whole_apfs_phys_uuid);
	di_ser_add_media_icon(b);
	if (!(dev->mount_qtn_flags & DI_MOUNT_FLAG_AUTOMOUNT))
		di_ser_add_bool(b, "autodiskmount", false);
	di_ser_dict_end(b);
	return di_ser_ok(b) ? 0 : -ENOMEM;
}

static int di_build_slice_media_props(const struct di_device *dev,
				      const struct di_slice_node *slice,
				      u64 gpt_attrs, bool has_gpt_attrs,
				      struct di_ser_buf *b)
{
	char bsd_name[32];

	snprintf(bsd_name, sizeof(bsd_name), "disk%ds%u",
		 dev->bsd_unit, slice->partno);

	di_ser_init(b);
	di_ser_dict_begin(b, NULL);
	di_ser_add_str(b, "IOClass", "IOMedia");
	di_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	di_ser_add_str(b, "BSD Name", bsd_name);
	di_ser_add_num(b, "BSD Unit", (u32)dev->bsd_unit, 32);
	di_ser_add_num(b, "BSD Major", macho_dev_major(slice->devt), 32);
	di_ser_add_num(b, "BSD Minor", macho_dev_minor(slice->devt), 32);
	di_ser_add_num(b, "Partition ID", slice->partno, 32);
	di_ser_add_num(b, "Base", slice->base, 64);
	di_ser_add_num(b, "Size", slice->size, 64);
	di_ser_add_num(b, "Preferred Block Size", dev->block_size, 64);
	di_ser_add_bool(b, "Writable", dev->effective_writable);
	di_ser_add_bool(b, "Removable", true);
	di_ser_add_bool(b, "Ejectable", false);
	di_ser_add_bool(b, "Whole", false);
	di_ser_add_bool(b, "Leaf", !slice->has_apfs);
	di_ser_add_bool(b, "Open", atomic_read(&dev->open_count) > 0);
	di_ser_add_str(b, "Content", slice->content);
	di_ser_add_str(b, "Content Hint", slice->content);
	di_ser_add_media_icon(b);
	if (slice->uuid[0])
		di_ser_add_str(b, "UUID", slice->uuid);
	else if (slice->has_apfs && slice->apfs_phys_uuid[0])
		di_ser_add_str(b, "UUID", slice->apfs_phys_uuid);
	if (has_gpt_attrs)
		di_ser_add_num(b, "GPT Attributes", gpt_attrs, 64);
	di_ser_dict_end(b);
	return di_ser_ok(b) ? 0 : -ENOMEM;
}

static void di_refresh_whole_media_open_locked(struct di_device *dev)
{
	struct di_ser_buf b;

	if (!dev->whole_media_svc || !dev->disk || dev->terminated)
		return;
	if (!di_build_whole_media_props(dev, &b))
		(void)macho_io_service_set_properties(dev->whole_media_svc,
						      b.words, di_ser_bytes(&b));
	di_ser_free(&b);
}

static int di_build_driver_props(const struct di_device *dev,
				 struct di_ser_buf *b)
{
	di_ser_init(b);
	di_ser_dict_begin(b, NULL);
	di_ser_add_str(b, "IOClass", "IOBlockStorageDriver");
	di_ser_add_str(b, "IOProviderClass", "IOBlockStorageDevice");
	di_ser_add_str(b, "IOGeneralInterest", "IOCommand is not serializable");
	di_ser_dict_begin(b, "Statistics");
	di_ser_add_num(b, "Bytes (Read)",
		       (u64)atomic64_read(&dev->bytes_read), 64);
	di_ser_add_num(b, "Bytes (Write)",
		       (u64)atomic64_read(&dev->bytes_written), 64);
	di_ser_add_num(b, "Operations (Read)",
		       (u64)atomic64_read(&dev->ops_read), 64);
	di_ser_add_num(b, "Operations (Write)",
		       (u64)atomic64_read(&dev->ops_written), 64);
	di_ser_dict_end(b);
	di_ser_dict_end(b);
	return di_ser_ok(b) ? 0 : -ENOMEM;
}

static void di_refresh_driver_stats_locked(struct di_device *dev)
{
	struct di_ser_buf b;

	if (!dev->driver_svc || dev->terminated || dev->ejecting)
		return;
	if (!di_build_driver_props(dev, &b))
		(void)macho_io_service_set_properties(dev->driver_svc,
						      b.words, di_ser_bytes(&b));
	di_ser_free(&b);
}

/*
 * AppleDiskImagesController singleton initialization.
 */
int macho_diskimage_ensure_controller(void)
{
	static const struct macho_io_string_property props[] = {
		{ "IOClass", "AppleDiskImagesController" },
		{ "IOMatchCategory", "AppleDiskImagesController" },
		{ "IOProviderClass", "IOResources" },
		{ "IOUserClientClass", "DIDeviceCreatorUserClient" },
	};
	struct macho_io_service_description desc = {
		.entry_id = MACHO_DISKIMAGE_CONTROLLER_ENTRY_ID,
		.parent_id = DI_IO_RESOURCES_ENTRY_ID,
		.backend_kind = MACHO_DISKIMAGE_BACKEND_CONTROLLER,
		.name = "AppleDiskImagesController",
		.classes = di_controller_classes,
		.class_count = ARRAY_SIZE(di_controller_classes),
	};
	struct macho_io_service *svc;
	int err;

	if (likely(smp_load_acquire(&di_controller_svc))) {
		macho_apfs_sync_external_disks();
		return 0;
	}

	scoped_guard(mutex, &di_global_lock) {
		if (!di_controller_svc) {
			svc = macho_io_service_create_with_strings(&desc, props,
								   ARRAY_SIZE(props));
			if (IS_ERR(svc))
				return PTR_ERR(svc);
			err = macho_io_service_register(svc);
			if (err) {
				macho_io_service_terminate(svc);
				macho_io_service_put(svc);
				return err;
			}
			smp_store_release(&di_controller_svc, svc);
		}
	}
	macho_apfs_sync_external_disks();
	return 0;
}

bool macho_diskimage_is_service(const struct macho_io_service *service)
{
	const struct macho_io_service_description *desc;

	if (!service)
		return false;
	desc = macho_io_service_description(service);
	return desc->backend_kind == MACHO_DISKIMAGE_BACKEND_CONTROLLER ||
	       desc->backend_kind == MACHO_DISKIMAGE_BACKEND_DEVICE;
}

static struct di_device *di_find_device_by_entry_id_locked(u64 entry_id)
{
	struct di_device *dev;

	list_for_each_entry(dev, &di_devices, global_node)
		if (dev->entry_id == entry_id && !dev->terminated)
			return dev;
	return NULL;
}

/*
 * VFS /dev/diskN[sM] and /dev/rdiskN[sM] management relative to captured /dev.
 * Kernel-initiated devfs node publication/teardown must bypass the calling
 * daemon's user-space Seatbelt path_* sandbox rules.
 */
static inline bool di_enter_internal_devfs(struct darwin_task **out_dt)
{
	struct darwin_task *dt = darwin_mm_is_macho(current->mm) ?
		darwin_task_ensure(current) : darwin_task(current);
	bool saved = false;

	*out_dt = dt;
	if (dt) {
		saved = READ_ONCE(dt->sandbox_internal_lookup);
		WRITE_ONCE(dt->sandbox_internal_lookup, true);
	}
	return saved;
}

static inline void di_exit_internal_devfs(struct darwin_task *dt, bool saved)
{
	if (dt)
		WRITE_ONCE(dt->sandbox_internal_lookup, saved);
}

static int di_open_dev_dir(struct path *dev_dir)
{
	struct darwin_task *dt;
	bool saved;
	int err;

	if (!current->fs || (current->flags & PF_EXITING))
		return -ENOENT;

	saved = di_enter_internal_devfs(&dt);
	scoped_with_kernel_creds()
		err = kern_path("/dev", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, dev_dir);
	di_exit_internal_devfs(dt, saved);
	return err;
}

static bool di_devdir_name_exists(const struct path *dev_dir, const char *name)
{
	struct darwin_task *dt;
	struct path found;
	bool saved, exists = false;

	if (!dev_dir || !dev_dir->dentry)
		return false;

	saved = di_enter_internal_devfs(&dt);
	scoped_with_kernel_creds() {
		if (!vfs_path_lookup(dev_dir->dentry, dev_dir->mnt, name,
				     LOOKUP_NO_SYMLINKS, &found)) {
			path_put(&found);
			exists = true;
		}
	}
	di_exit_internal_devfs(dt, saved);
	return exists;
}

static void di_devdir_unlink_one(const struct path *dev_dir, const char *name)
{
	struct darwin_task *dt;
	struct mnt_idmap *idmap;
	struct dentry *child;
	struct qstr qname;
	bool saved;

	if (!dev_dir || !dev_dir->dentry || !name || !name[0])
		return;
	if (mnt_want_write(dev_dir->mnt))
		return;

	idmap = mnt_idmap(dev_dir->mnt);
	qname = QSTR(name);
	saved = di_enter_internal_devfs(&dt);
	scoped_with_kernel_creds() {
		child = start_removing_noperm(dev_dir->dentry, &qname);
		if (!IS_ERR(child)) {
			if (d_inode(child) && S_ISBLK(d_inode(child)->i_mode))
				(void)vfs_unlink(idmap, d_inode(dev_dir->dentry),
						 child, NULL);
			end_removing(child);
		}
	}
	di_exit_internal_devfs(dt, saved);
	mnt_drop_write(dev_dir->mnt);
}

static int di_devdir_mknod_one(const struct path *dev_dir, const char *name,
			       dev_t devt, u32 bsd_uid, u32 bsd_gid, u32 bsd_mode)
{
	umode_t perm = (umode_t)(bsd_mode & 0777U) ?: 0640;
	kuid_t uid = make_kuid(&init_user_ns, bsd_uid);
	kgid_t gid = make_kgid(&init_user_ns, bsd_gid);
	struct darwin_task *dt;
	struct mnt_idmap *idmap;
	struct path existing;
	struct dentry *child;
	struct qstr qname;
	bool saved;
	int err;

	if (!dev_dir || !dev_dir->dentry || !devt)
		return -EINVAL;
	if (!uid_valid(uid))
		uid = GLOBAL_ROOT_UID;
	if (!gid_valid(gid))
		gid = GLOBAL_ROOT_GID;

	saved = di_enter_internal_devfs(&dt);
	scoped_with_kernel_creds() {
		if (!vfs_path_lookup(dev_dir->dentry, dev_dir->mnt, name,
				     LOOKUP_NO_SYMLINKS, &existing)) {
			struct inode *ino = d_inode(existing.dentry);
			bool same = ino && S_ISBLK(ino->i_mode) && ino->i_rdev == devt;

			path_put(&existing);
			if (!same)
				di_devdir_unlink_one(dev_dir, name);
		}
	}

	err = mnt_want_write(dev_dir->mnt);
	if (err) {
		di_exit_internal_devfs(dt, saved);
		return err;
	}

	idmap = mnt_idmap(dev_dir->mnt);
	qname = QSTR(name);
	scoped_with_kernel_creds() {
		child = start_creating_noperm(dev_dir->dentry, &qname);
		if (IS_ERR(child)) {
			err = PTR_ERR(child);
		} else {
			err = 0;
			if (!d_inode(child))
				err = vfs_mknod(idmap, d_inode(dev_dir->dentry),
						child, S_IFBLK | perm, devt, NULL);
			if (!err && d_inode(child)) {
				struct iattr attrs = {
					.ia_mode = S_IFBLK | perm,
					.ia_uid = uid,
					.ia_gid = gid,
					.ia_valid = ATTR_MODE | ATTR_UID | ATTR_GID,
				};

				inode_lock(d_inode(child));
				(void)notify_change(idmap, child, &attrs, NULL);
				inode_unlock(d_inode(child));
			}
			end_creating(child);
		}
	}
	mnt_drop_write(dev_dir->mnt);
	di_exit_internal_devfs(dt, saved);
	return err;
}

static int di_alloc_bsd_unit(const struct path *dev_dir)
{
	int min_unit = 1;

	for (;;) {
		char blk_name[24], raw_name[24];
		int unit;

		guard(mutex)(&di_global_lock);
		unit = ida_alloc_range(&di_bsd_unit_ida, min_unit, 4095, GFP_KERNEL);
		if (unit < 0)
			return unit;

		snprintf(blk_name, sizeof(blk_name), "disk%d", unit);
		snprintf(raw_name, sizeof(raw_name), "rdisk%d", unit);
		if (!di_devdir_name_exists(dev_dir, blk_name) &&
		    !di_devdir_name_exists(dev_dir, raw_name))
			return unit;

		/*
		 * Never collide with an existing physical/boot disk node in /dev
		 * (such as /dev/disk1); release this IDA slot only after moving
		 * min_unit past it, so we probe the next unit cleanly.
		 */
		ida_free(&di_bsd_unit_ida, unit);
		min_unit = unit + 1;
	}
}

int macho_diskimage_alloc_bsd_unit(const struct path *dev_dir)
{
	return di_alloc_bsd_unit(dev_dir);
}

void macho_diskimage_free_bsd_unit(int unit)
{
	if (unit < 1)
		return;
	guard(mutex)(&di_global_lock);
	ida_free(&di_bsd_unit_ida, unit);
}

int macho_diskimage_devdir_mknod(const struct path *dev_dir, const char *name,
				 dev_t devt, u32 bsd_uid, u32 bsd_gid,
				 u32 bsd_mode)
{
	guard(mutex)(&di_devnode_lock);
	return di_devdir_mknod_one(dev_dir, name, devt, bsd_uid, bsd_gid,
				   bsd_mode);
}

void macho_diskimage_devdir_unlink(const struct path *dev_dir, const char *name)
{
	guard(mutex)(&di_devnode_lock);
	di_devdir_unlink_one(dev_dir, name);
}

static void di_unlink_all_devnodes_locked(struct di_device *dev)
{
	char name[32];

	if (!dev->devnodes_created || dev->bsd_unit < 1 || !dev->dev_dir.dentry)
		return;

	guard(mutex)(&di_devnode_lock);
	for (unsigned int p = 1; p <= DI_MAX_PARTITIONS; p++) {
		if (!test_and_clear_bit(p, dev->devnode_slices))
			continue;
		snprintf(name, sizeof(name), "disk%ds%u", dev->bsd_unit, p);
		di_devdir_unlink_one(&dev->dev_dir, name);
		snprintf(name, sizeof(name), "rdisk%ds%u", dev->bsd_unit, p);
		di_devdir_unlink_one(&dev->dev_dir, name);
	}
	snprintf(name, sizeof(name), "disk%d", dev->bsd_unit);
	di_devdir_unlink_one(&dev->dev_dir, name);
	snprintf(name, sizeof(name), "rdisk%d", dev->bsd_unit);
	di_devdir_unlink_one(&dev->dev_dir, name);
	dev->devnodes_created = false;
}

/*
 * MBR inspection & GPT/MBR partition-slice IORegistry + /dev reconciliation.
 */
static const char *di_mbr_type_content(u8 mbr_type, char buf[16])
{
	switch (mbr_type) {
	case 0x01:
		return "DOS_FAT_12";
	case 0x04:
	case 0x06:
	case 0x0e:
		return "DOS_FAT_16";
	case 0x07:
		return "Windows_NTFS";
	case 0x0b:
	case 0x0c:
		return "DOS_FAT_32";
	case 0x82:
		return "Linux_Swap";
	case 0x83:
		return "Linux";
	case 0xa8:
		return "Apple_UFS";
	case 0xab:
		return "Apple_Boot";
	case 0xaf:
		return "Apple_HFS";
	case 0xef:
		return "EFI";
	default:
		snprintf(buf, 16, "0x%02X", mbr_type);
		return buf;
	}
}

static bool di_read_lba0(struct di_device *dev, u8 buf[512])
{
	struct page *page;
	const void *kaddr;

	if (dev->disk_bytes < 512)
		return false;
	if (dev->is_ram_disk)
		return di_region_read(&dev->ram_region, 0, buf, 512);
	if (!dev->disk || !disk_live(dev->disk) || READ_ONCE(dev->io_closed))
		return false;

	page = read_mapping_page(dev->disk->part0->bd_mapping, 0, NULL);
	if (IS_ERR(page))
		return false;
	kaddr = kmap_local_page(page);
	memcpy(buf, kaddr, 512);
	kunmap_local(kaddr);
	put_page(page);
	return true;
}

static void di_inspect_mbr(struct di_device *dev, bool *valid_mbr,
			   u8 primary_types[4])
{
	u8 lba0[512];
	bool any_nonzero = false;

	*valid_mbr = false;
	memset(primary_types, 0, 4);
	if (!di_read_lba0(dev, lba0))
		return;
	if (lba0[510] != 0x55 || lba0[511] != 0xaa)
		return;

	for (int i = 0; i < 4; i++) {
		const u8 *ent = lba0 + 446 + i * 16;
		u8 ptype = ent[4];
		u32 start = get_unaligned_le32(ent + 8);
		u32 sects = get_unaligned_le32(ent + 12);

		if (ptype == 0xee)
			return; /* Protective GPT MBR, not FDisk_partition_scheme. */
		primary_types[i] = ptype;
		if (ptype && start && sects)
			any_nonzero = true;
	}
	*valid_mbr = any_nonzero;
}

struct di_part_snap {
	u32 partno;
	dev_t devt;
	u64 base;
	u64 size;
	u64 gpt_attrs;
	char name[48];
	char content[40];
	char uuid[40];
};

static bool di_apfs_read_store(void *opaque, u64 offset, void *dst, size_t len)
{
	struct di_apfs_io_ctx *ctx = opaque;
	struct di_device *dev = ctx ? ctx->dev : NULL;
	u8 *out = dst;
	u64 end, abs_off;

	if (!len)
		return true;
	if (!dev || check_add_overflow(offset, (u64)len, &end) || end > ctx->size)
		return false;
	if (check_add_overflow(ctx->base, offset, &abs_off) ||
	    abs_off + len > dev->disk_bytes)
		return false;
	if (dev->is_ram_disk)
		return di_region_read(&dev->ram_region, abs_off, dst, len);
	if (!dev->disk || !disk_live(dev->disk) || READ_ONCE(dev->io_closed))
		return false;

	while (len > 0) {
		pgoff_t pgoff = (pgoff_t)(abs_off >> PAGE_SHIFT);
		unsigned int pg_off = (unsigned int)(abs_off & ~PAGE_MASK);
		size_t chunk = min_t(size_t, len, PAGE_SIZE - pg_off);
		struct page *page;
		const u8 *kaddr;

		page = read_mapping_page(dev->disk->part0->bd_mapping, pgoff, NULL);
		if (IS_ERR(page))
			return false;
		kaddr = kmap_local_page(page);
		memcpy(out, kaddr + pg_off, chunk);
		kunmap_local(kaddr);
		put_page(page);
		out += chunk;
		abs_off += chunk;
		len -= chunk;
	}
	return true;
}

static bool di_apfs_write_store(void *opaque, u64 offset, const void *src,
				size_t len)
{
	struct di_apfs_io_ctx *ctx = opaque;
	struct di_device *dev = ctx ? ctx->dev : NULL;
	struct file *bdev_file;
	u64 end, abs_off;
	loff_t pos;
	ssize_t wr;

	if (!len)
		return true;
	if (!dev || !dev->effective_writable ||
	    check_add_overflow(offset, (u64)len, &end) || end > ctx->size)
		return false;
	if (check_add_overflow(ctx->base, offset, &abs_off) ||
	    abs_off + len > dev->disk_bytes)
		return false;
	if (dev->is_ram_disk)
		return di_region_write(&dev->ram_region, abs_off, src, len);
	if (!dev->disk || !disk_live(dev->disk) || READ_ONCE(dev->io_closed))
		return false;

	bdev_file = bdev_file_open_by_dev(disk_devt(dev->disk),
					  BLK_OPEN_READ | BLK_OPEN_WRITE,
					  NULL, NULL);
	if (IS_ERR(bdev_file))
		return false;
	pos = (loff_t)abs_off;
	wr = kernel_write(bdev_file, src, len, &pos);
	(void)sync_blockdev(file_bdev(bdev_file));
	fput(bdev_file);
	return wr == (ssize_t)len;
}

static void di_sync_whole_apfs_locked(struct di_device *dev)
{
	struct macho_apfs_store_desc sdesc;
	char phys_uuid[37] = {};

	dev->whole_apfs_ctx = (struct di_apfs_io_ctx) {
		.dev = dev,
		.base = 0,
		.size = dev->disk_bytes,
	};
	sdesc = (struct macho_apfs_store_desc) {
		.store_key = (dev->entry_id << 8) | 0ULL,
		.device_entry_id = dev->entry_id,
		.store_media_svc = dev->whole_media_svc,
		.store_bdev = dev->disk ? dev->disk->part0 : NULL,
		.store_devt = dev->disk ? disk_devt(dev->disk) : 0,
		.store_base_bytes = 0,
		.store_size_bytes = dev->disk_bytes,
		.dev_dir = &dev->dev_dir,
		.bsd_uid = dev->bsd_uid,
		.bsd_gid = dev->bsd_gid,
		.bsd_mode = dev->bsd_mode,
		.writable = dev->effective_writable,
		.removable = true,
		.is_ram_disk = dev->is_ram_disk,
		.read_store = di_apfs_read_store,
		.write_store = di_apfs_write_store,
		.io_ctx = &dev->whole_apfs_ctx,
	};
	dev->whole_has_apfs = macho_apfs_sync_store(&sdesc, phys_uuid);
	strscpy(dev->whole_apfs_phys_uuid, phys_uuid,
		sizeof(dev->whole_apfs_phys_uuid));
	dev->whole_has_hfs = false;
	if (!dev->whole_has_apfs && dev->disk_bytes >= 1026) {
		u8 sig[2];

		if (di_apfs_read_store(&dev->whole_apfs_ctx, 1024, sig,
				       sizeof(sig))) {
			u16 magic = get_unaligned_be16(sig);

			dev->whole_has_hfs = (magic == 0x482bU ||
					      magic == 0x4858U);
		}
	}
}

static void di_sync_slice_apfs_locked(struct di_device *dev,
				      struct di_slice_node *slice,
				      u64 gpt_attrs, bool is_gpt)
{
	struct macho_apfs_store_desc sdesc;
	char phys_uuid[37] = {};
	bool had_apfs = slice->has_apfs;

	if (!slice->media_svc)
		return;
	slice->apfs_ctx = (struct di_apfs_io_ctx) {
		.dev = dev,
		.base = slice->base,
		.size = slice->size,
	};
	sdesc = (struct macho_apfs_store_desc) {
		.store_key = (dev->entry_id << 8) | (u64)slice->partno,
		.device_entry_id = dev->entry_id,
		.store_media_svc = slice->media_svc,
		.store_bdev = dev->disk ? dev->disk->part0 : NULL,
		.store_devt = slice->devt,
		.store_base_bytes = 0,
		.store_size_bytes = slice->size,
		.dev_dir = &dev->dev_dir,
		.bsd_uid = dev->bsd_uid,
		.bsd_gid = dev->bsd_gid,
		.bsd_mode = dev->bsd_mode,
		.writable = dev->effective_writable,
		.removable = true,
		.is_ram_disk = dev->is_ram_disk,
		.read_store = di_apfs_read_store,
		.write_store = di_apfs_write_store,
		.io_ctx = &slice->apfs_ctx,
	};
	slice->has_apfs = macho_apfs_sync_store(&sdesc, phys_uuid);
	strscpy(slice->apfs_phys_uuid, phys_uuid, sizeof(slice->apfs_phys_uuid));
	if (slice->has_apfs != had_apfs) {
		struct di_ser_buf b;

		if (!di_build_slice_media_props(dev, slice, gpt_attrs, is_gpt, &b))
			(void)macho_io_service_set_properties(slice->media_svc,
							      b.words,
							      di_ser_bytes(&b));
		di_ser_free(&b);
	}
}

static void di_terminate_partition_tree_locked(struct di_device *dev)
{
	macho_apfs_detach_device_stores(dev->entry_id);
	dev->whole_has_apfs = false;
	dev->whole_has_hfs = false;
	dev->whole_apfs_phys_uuid[0] = '\0';
	for (unsigned int i = 0; i < dev->slice_count; i++) {
		dev->slices[i].has_apfs = false;
		dev->slices[i].apfs_phys_uuid[0] = '\0';
		if (dev->slices[i].media_svc) {
			macho_io_service_terminate(dev->slices[i].media_svc);
			macho_io_service_put(dev->slices[i].media_svc);
			dev->slices[i].media_svc = NULL;
		}
	}
	dev->slice_count = 0;
	if (dev->scheme_svc) {
		macho_io_service_terminate(dev->scheme_svc);
		macho_io_service_put(dev->scheme_svc);
		dev->scheme_svc = NULL;
	}
	dev->scheme_is_gpt = false;
	dev->scheme_is_apm = false;
	dev->scheme_is_mbr = false;
}

static void di_sync_partitions_locked(struct di_device *dev)
{
	struct di_part_snap *snaps __free(kfree) = NULL;
	DECLARE_BITMAP(want_slices, DI_MAX_PARTITIONS + 1);
	unsigned int snap_count = 0;
	bool has_gpt, has_apm, has_mbr = false;
	u8 mbr_types[4] = {};
	struct block_device *part;
	unsigned long idx;
	bool same_tree;

	if (!dev->disk || !dev->whole_media_svc || dev->terminated || dev->ejecting)
		return;

	snaps = kcalloc(DI_MAX_PARTITIONS, sizeof(*snaps), GFP_KERNEL);
	if (!snaps)
		return;

	bitmap_zero(want_slices, DI_MAX_PARTITIONS + 1);
	has_gpt = READ_ONCE(dev->disk->macho_gpt);
	has_apm = !has_gpt && READ_ONCE(dev->disk->macho_apm);
	if (!has_gpt && !has_apm)
		di_inspect_mbr(dev, &has_mbr, mbr_types);

	rcu_read_lock();
	xa_for_each_start(&dev->disk->part_tbl, idx, part, 1) {
		const struct partition_meta_info *info;
		struct di_part_snap *s;
		u32 partno;
		u64 bytes;

		if (snap_count >= DI_MAX_PARTITIONS)
			break;
		partno = bdev_partno(part);
		bytes = bdev_nr_bytes(part);
		if (!partno || partno > DI_MAX_PARTITIONS || !bytes)
			continue;

		s = &snaps[snap_count++];
		memset(s, 0, sizeof(*s));
		s->partno = partno;
		s->devt = part->bd_dev;
		s->base = (u64)part->bd_start_sect << SECTOR_SHIFT;
		s->size = bytes;
		info = READ_ONCE(part->bd_meta_info);
		if (has_gpt && info) {
			s->gpt_attrs = info->gpt_attrs;
			if (info->volname[0])
				strscpy(s->name, info->volname, sizeof(s->name));
			if (info->type_uuid[0])
				di_copy_upper_str(s->content, sizeof(s->content),
						  info->type_uuid);
			if (info->part_uuid[0])
				di_copy_upper_str(s->uuid, sizeof(s->uuid),
						  info->part_uuid);
		} else if (has_apm && info) {
			if (info->volname[0])
				strscpy(s->name, info->volname, sizeof(s->name));
			if (info->type_uuid[0])
				strscpy(s->content, info->type_uuid,
					sizeof(s->content));
		} else if (partno >= 1 && partno <= 4 && mbr_types[partno - 1]) {
			char hex_buf[16];

			strscpy(s->content,
				di_mbr_type_content(mbr_types[partno - 1], hex_buf),
				sizeof(s->content));
		}
		if (!s->name[0])
			snprintf(s->name, sizeof(s->name), "Untitled %u", partno);
		__set_bit(partno, want_slices);
	}
	rcu_read_unlock();

	if (!has_gpt && !has_apm && snap_count > 0)
		has_mbr = true;

	/* Reconcile /dev/diskNsM and /dev/rdiskNsM device nodes. */
	if (dev->dev_dir.dentry && dev->bsd_unit >= 1) {
		guard(mutex)(&di_devnode_lock);
		for (unsigned int p = 1; p <= DI_MAX_PARTITIONS; p++) {
			char blk_name[32], raw_name[32];

			snprintf(blk_name, sizeof(blk_name), "disk%ds%u",
				 dev->bsd_unit, p);
			snprintf(raw_name, sizeof(raw_name), "rdisk%ds%u",
				 dev->bsd_unit, p);
			if (test_bit(p, want_slices)) {
				dev_t pdevt = 0;

				for (unsigned int i = 0; i < snap_count; i++) {
					if (snaps[i].partno == p) {
						pdevt = snaps[i].devt;
						break;
					}
				}
				if (pdevt) {
					(void)di_devdir_mknod_one(&dev->dev_dir, blk_name,
								  pdevt, dev->bsd_uid,
								  dev->bsd_gid, dev->bsd_mode);
					(void)di_devdir_mknod_one(&dev->dev_dir, raw_name,
								  pdevt, dev->bsd_uid,
								  dev->bsd_gid, dev->bsd_mode);
					__set_bit(p, dev->devnode_slices);
				}
			} else if (test_and_clear_bit(p, dev->devnode_slices)) {
				di_devdir_unlink_one(&dev->dev_dir, blk_name);
				di_devdir_unlink_one(&dev->dev_dir, raw_name);
			}
		}
	}

	/* Check whether existing IORegistry partition subtree already matches. */
	same_tree = (dev->scheme_is_gpt == has_gpt &&
		     dev->scheme_is_apm == (!has_gpt && has_apm) &&
		     dev->scheme_is_mbr == (!has_gpt && !has_apm && has_mbr) &&
		     dev->slice_count == snap_count &&
		     ((snap_count == 0 && !dev->scheme_svc) ||
		      ((has_gpt || has_apm || has_mbr) && dev->scheme_svc)));
	if (same_tree) {
		for (unsigned int i = 0; i < snap_count; i++) {
			const struct di_slice_node *cur = &dev->slices[i];
			const struct di_part_snap *s = &snaps[i];

			if (cur->partno != s->partno || cur->devt != s->devt ||
			    cur->base != s->base || cur->size != s->size ||
			    strcmp(cur->content, s->content) ||
			    strcmp(cur->uuid, s->uuid)) {
				same_tree = false;
				break;
			}
		}
	}
	if (same_tree) {
		if (snap_count == 0) {
			if (!dev->is_ram_disk && dev->disk && disk_live(dev->disk))
				invalidate_bdev(dev->disk->part0);
			di_sync_whole_apfs_locked(dev);
		} else {
			if (!dev->is_ram_disk && dev->disk && disk_live(dev->disk))
				invalidate_bdev(dev->disk->part0);
			for (unsigned int i = 0; i < dev->slice_count; i++)
				di_sync_slice_apfs_locked(dev, &dev->slices[i],
							  snaps[i].gpt_attrs,
							  dev->scheme_is_gpt);
		}
		di_refresh_whole_media_open_locked(dev);
		return;
	}

	di_terminate_partition_tree_locked(dev);
	dev->scheme_is_gpt = has_gpt;
	dev->scheme_is_apm = !has_gpt && has_apm;
	dev->scheme_is_mbr = !has_gpt && !has_apm && has_mbr;

	if ((dev->scheme_is_gpt || dev->scheme_is_apm || dev->scheme_is_mbr) &&
	    snap_count > 0) {
		const bool gpt = dev->scheme_is_gpt;
		const bool apm = dev->scheme_is_apm;
		const char *scheme_cls = gpt ? "IOGUIDPartitionScheme" :
					 apm ? "IOApplePartitionScheme" :
					       "IOFDiskPartitionScheme";
		const char *scheme_mask = gpt ? "GUID_partition_scheme" :
					  apm ? "Apple_partition_scheme" :
						"FDisk_partition_scheme";
		const char * const *scheme_classes =
			gpt ? di_gpt_scheme_classes :
			apm ? di_apm_scheme_classes :
			      di_mbr_scheme_classes;
		size_t scheme_class_count =
			gpt ? ARRAY_SIZE(di_gpt_scheme_classes) :
			apm ? ARRAY_SIZE(di_apm_scheme_classes) :
			      ARRAY_SIZE(di_mbr_scheme_classes);
		const struct macho_io_string_property scheme_props[] = {
			{ "IOClass", scheme_cls },
			{ "IOMatchCategory", "IOStorage" },
			{ "Content Mask", scheme_mask },
		};
		u64 whole_id = macho_io_service_description(dev->whole_media_svc)->entry_id;
		u64 scheme_id = di_alloc_entry_id();
		struct macho_io_service_description sdesc = {
			.entry_id = scheme_id,
			.parent_id = whole_id,
			.backend_kind = MACHO_DISKIMAGE_BACKEND_SCHEME,
			.backend_cookie = dev->entry_id,
			.name = scheme_cls,
			.classes = scheme_classes,
			.class_count = scheme_class_count,
		};
		struct macho_io_service *scheme;

		scheme = macho_io_service_create_with_strings(&sdesc, scheme_props,
							      ARRAY_SIZE(scheme_props));
		if (!IS_ERR(scheme)) {
			if (!macho_io_service_register(scheme)) {
				dev->scheme_svc = scheme;
			} else {
				macho_io_service_terminate(scheme);
				macho_io_service_put(scheme);
			}
		}

		if (dev->scheme_svc) {
			for (unsigned int i = 0; i < snap_count; i++) {
				const struct di_part_snap *s = &snaps[i];
				struct di_slice_node *dst = &dev->slices[dev->slice_count];
				struct di_ser_buf b;
				char loc[16];
				struct macho_io_service_description mdesc;
				struct macho_io_service *msvc;

				*dst = (struct di_slice_node) {
					.partno = s->partno,
					.devt = s->devt,
					.base = s->base,
					.size = s->size,
				};
				strscpy(dst->content, s->content, sizeof(dst->content));
				strscpy(dst->uuid, s->uuid, sizeof(dst->uuid));

				if (di_build_slice_media_props(dev, dst, s->gpt_attrs,
							       gpt, &b)) {
					di_ser_free(&b);
					continue;
				}
				snprintf(loc, sizeof(loc), "%u", s->partno);
				mdesc = (struct macho_io_service_description) {
					.entry_id = di_alloc_entry_id(),
					.parent_id = scheme_id,
					.backend_kind = MACHO_DISKIMAGE_BACKEND_MEDIA,
					.backend_cookie = dev->entry_id,
					.name = s->name,
					.location = loc,
					.classes = di_media_classes,
					.class_count = ARRAY_SIZE(di_media_classes),
					.properties = b.words,
					.properties_size = di_ser_bytes(&b),
				};
				msvc = macho_io_service_create(&mdesc);
				di_ser_free(&b);
				if (IS_ERR(msvc))
					continue;
				if (macho_io_service_register(msvc)) {
					macho_io_service_terminate(msvc);
					macho_io_service_put(msvc);
					continue;
				}
				dst->media_svc = msvc;
				dev->slice_count++;
				di_sync_slice_apfs_locked(dev, dst, s->gpt_attrs, gpt);
			}
		}
	} else {
		di_sync_whole_apfs_locked(dev);
	}

	/* Refresh whole-disk IOMedia properties ("Leaf", "Content", "Open"). */
	di_refresh_whole_media_open_locked(dev);
}

/*
 * Shared-ring slot & buffer allocation, Mach notification delivery, and completion.
 */
static void di_notify_slot(struct macho_endpoint *wake)
{
	struct macho_msg_header *hdr;
	struct macho_msg *msg;

	if (!wake)
		return;
	msg = macho_msg_alloc_kernel(sizeof(*hdr));
	if (!msg)
		return;
	hdr = (struct macho_msg_header *)msg->data;
	hdr->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	hdr->size = sizeof(*hdr);
	hdr->remote = 0;
	hdr->local = 0;
	hdr->voucher = 0;
	hdr->id = DI_OS_NOTIFICATION_MSG_ID; /* 53 != 1 */
	if (macho_endpoint_enqueue(wake, msg, true, NULL))
		macho_msg_free(msg);
}

/*
 * Must be called with dev->ring_lock held. Attempts to allocate 1 command slot
 * and @req_bufs required shared buffers (plus up to @extra_bufs optional spare
 * buffers for READ cache expansion).
 */
static int di_try_alloc_slot_locked(struct di_device *dev, u16 req_bufs,
				    u16 extra_bufs, u16 *out_slot)
{
	struct di_cmd_slot *slot;
	unsigned int sidx, free_bufs = 0;
	u16 grabbed = 0;

	if (dev->io_closed || !dev->actual_queue_depth)
		return -EIO;

	sidx = find_first_zero_bit(dev->slot_busy, dev->actual_queue_depth);
	if (sidx >= dev->actual_queue_depth)
		return -EAGAIN;

	if (req_bufs > 0) {
		if (!dev->buf_busy || req_bufs > dev->num_shared_buffers)
			return -EINVAL;
		for (unsigned int b = 0; b < dev->num_shared_buffers; b++) {
			if (!test_bit(b, dev->buf_busy)) {
				free_bufs++;
				if (free_bufs >= req_bufs)
					break;
			}
		}
		if (free_bufs < req_bufs)
			return -EAGAIN;
	}

	__set_bit(sidx, dev->slot_busy);
	slot = &dev->slots[sidx];
	slot->in_flight = true;
	slot->alloc_buf_count = 0;

	if (req_bufs > 0 || extra_bufs > 0) {
		u16 target = min_t(u16, req_bufs + extra_bufs,
				   dev->max_buffers_per_cmd);
		unsigned int b = 0;

		while (grabbed < target && dev->buf_busy) {
			b = find_next_zero_bit(dev->buf_busy,
					       dev->num_shared_buffers, b);
			if (b >= dev->num_shared_buffers)
				break;
			__set_bit(b, dev->buf_busy);
			slot->alloc_bufs[grabbed++] = (u16)b;
			b++;
		}
		slot->alloc_buf_count = grabbed;
	}

	*out_slot = (u16)sidx;
	return 0;
}

static void di_free_slot_locked(struct di_device *dev, u16 sidx)
{
	struct di_cmd_slot *slot = &dev->slots[sidx];

	for (u16 i = 0; i < slot->alloc_buf_count; i++)
		if (dev->buf_busy && slot->alloc_bufs[i] < dev->num_shared_buffers)
			__clear_bit(slot->alloc_bufs[i], dev->buf_busy);

	slot->in_flight = false;
	slot->is_sync_ctrl = false;
	slot->op_code = 0;
	slot->orig_start = 0;
	slot->orig_size = 0;
	slot->total_size = 0;
	slot->rq = NULL;
	slot->ctrl_done = NULL;
	slot->ctrl_status = NULL;
	slot->alloc_buf_count = 0;
	__clear_bit(sidx, dev->slot_busy);
}

static void di_write_command_slot(struct di_device *dev, u16 sidx,
				  const struct di_device_command_hdr *hdr,
				  const struct di_device_buffer_desc *descs,
				  u16 desc_count)
{
	u64 slot_off = (u64)sidx * dev->command_size;

	(void)di_region_write(&dev->cmd_region, slot_off, hdr, sizeof(*hdr));
	if (desc_count > 0)
		(void)di_region_write(&dev->cmd_region, slot_off + sizeof(*hdr),
				      descs, (size_t)desc_count * sizeof(*descs));
	if (desc_count < dev->max_buffers_per_cmd)
		(void)di_region_zero(&dev->cmd_region,
				     slot_off + sizeof(*hdr) +
				     (u64)desc_count * sizeof(*descs),
				     (u64)(dev->max_buffers_per_cmd - desc_count) *
				     sizeof(*descs));
	/* Ensure command and shared-buffer writes are visible before Mach message. */
	smp_wmb();
}

static void di_io_uc_abort_inflight(struct di_device *dev)
{
	struct request *aborted_rqs[DI_MAX_QUEUE_DEPTH];
	struct completion *aborted_ctrls[DI_MAX_QUEUE_DEPTH];
	unsigned int rq_cnt = 0, ctrl_cnt = 0;
	unsigned long flags;

	spin_lock_irqsave(&dev->ring_lock, flags);
	dev->io_closed = true;
	for (u32 i = 0; i < dev->actual_queue_depth; i++) {
		struct di_cmd_slot *slot = &dev->slots[i];

		if (!slot->in_flight)
			continue;
		if (slot->is_sync_ctrl) {
			if (slot->ctrl_status)
				*slot->ctrl_status = -EIO;
			if (slot->ctrl_done)
				aborted_ctrls[ctrl_cnt++] = slot->ctrl_done;
		} else if (slot->rq) {
			aborted_rqs[rq_cnt++] = slot->rq;
		}
		di_free_slot_locked(dev, (u16)i);
	}
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	for (unsigned int i = 0; i < rq_cnt; i++)
		blk_mq_end_request(aborted_rqs[i], BLK_STS_IOERR);
	for (unsigned int i = 0; i < ctrl_cnt; i++)
		complete(aborted_ctrls[i]);
	wake_up_all(&dev->ring_wq);
	spin_lock_irqsave(&dev->ring_lock, flags);
	if (dev->disk && !dev->gendisk_deleted)
		blk_mq_start_stopped_hw_queues(dev->disk->queue, true);
	spin_unlock_irqrestore(&dev->ring_lock, flags);
}

/*
 * Synchronous control/unmap command submission (FLUSH, BARRIER, UNMAP, EJECT)
 * from ioctl task context.
 */
static int di_submit_sync_command(struct di_device *dev, u16 op_code,
				  const void *payload, size_t payload_bytes,
				  unsigned long timeout_jiffies)
{
	struct di_device_buffer_desc stack_descs[16];
	struct di_device_buffer_desc *descs = stack_descs;
	DECLARE_COMPLETION_ONSTACK(done);
	struct macho_endpoint *wake = NULL;
	struct di_device_command_hdr hdr;
	u16 req_bufs = 0, sidx = 0;
	int status = 0, rc;
	unsigned long flags;

	if (payload_bytes > 0) {
		if (!dev->shared_buffer_size)
			return -EIO;
		req_bufs = (u16)DIV_ROUND_UP(payload_bytes, dev->shared_buffer_size);
		if (req_bufs > dev->max_buffers_per_cmd ||
		    req_bufs > dev->num_shared_buffers)
			return -EINVAL;
		if (req_bufs > ARRAY_SIZE(stack_descs)) {
			descs = kcalloc(req_bufs, sizeof(*descs), GFP_KERNEL);
			if (!descs)
				return -ENOMEM;
		}
	}

	for (;;) {
		long wret;

		spin_lock_irqsave(&dev->ring_lock, flags);
		rc = di_try_alloc_slot_locked(dev, req_bufs, 0, &sidx);
		if (rc == 0) {
			struct di_cmd_slot *slot = &dev->slots[sidx];

			slot->is_sync_ctrl = true;
			slot->op_code = op_code;
			slot->orig_start = 0;
			slot->orig_size = payload_bytes;
			slot->total_size = payload_bytes;
			slot->rq = NULL;
			slot->ctrl_done = &done;
			slot->ctrl_status = &status;
			for (u16 k = 0; k < req_bufs; k++) {
				u16 bidx = slot->alloc_bufs[k];
				size_t rem = payload_bytes -
					     (size_t)k * dev->shared_buffer_size;
				u32 seg = (u32)min_t(size_t, rem,
						     dev->shared_buffer_size);

				descs[k] = (struct di_device_buffer_desc) {
					.ptr = dev->shared_region.user_addr +
					       (u64)bidx * dev->shared_buffer_size,
					.size = seg,
					.reserved = 0,
				};
			}
			wake = dev->ports[sidx] ?
			       macho_send_hold(dev->ports[sidx]) : NULL;
			spin_unlock_irqrestore(&dev->ring_lock, flags);
			break;
		}
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		if (rc != -EAGAIN) {
			if (descs != stack_descs)
				kfree(descs);
			return rc;
		}
		wret = wait_event_interruptible_timeout(dev->ring_wq,
			READ_ONCE(dev->io_closed) ||
			find_first_zero_bit(dev->slot_busy,
					    dev->actual_queue_depth) <
			dev->actual_queue_depth,
			timeout_jiffies ?: MAX_SCHEDULE_TIMEOUT);
		if (wret == 0) {
			if (descs != stack_descs)
				kfree(descs);
			return -ETIMEDOUT;
		}
		if (wret < 0) {
			if (descs != stack_descs)
				kfree(descs);
			return -EINTR;
		}
	}

	if (payload_bytes > 0) {
		size_t copied = 0;

		for (u16 k = 0; k < req_bufs; k++) {
			u64 boff = descs[k].ptr - dev->shared_region.user_addr;

			(void)di_region_write(&dev->shared_region, boff,
					      (const u8 *)payload + copied,
					      descs[k].size);
			copied += descs[k].size;
		}
	}

	hdr = (struct di_device_command_hdr) {
		.start = 0,
		.size = payload_bytes,
		.op_code = op_code,
		.num_buffers = req_bufs,
		.buffer_size = dev->shared_buffer_size,
	};
	di_write_command_slot(dev, sidx, &hdr, descs, req_bufs);
	if (descs != stack_descs)
		kfree(descs);

	if (!wake) {
		spin_lock_irqsave(&dev->ring_lock, flags);
		if (dev->slots[sidx].in_flight &&
		    dev->slots[sidx].ctrl_done == &done)
			di_free_slot_locked(dev, sidx);
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		wake_up(&dev->ring_wq);
		return -EIO;
	}

	di_notify_slot(wake);
	macho_send_drop(wake);

	if (timeout_jiffies) {
		unsigned long rem = wait_for_completion_timeout(&done,
								timeout_jiffies);
		if (!rem) {
			spin_lock_irqsave(&dev->ring_lock, flags);
			if (dev->slots[sidx].in_flight &&
			    dev->slots[sidx].ctrl_done == &done) {
				di_free_slot_locked(dev, sidx);
				status = -ETIMEDOUT;
			}
			if (dev->disk && !dev->gendisk_deleted)
				blk_mq_start_stopped_hw_queues(dev->disk->queue, true);
			spin_unlock_irqrestore(&dev->ring_lock, flags);
			wake_up(&dev->ring_wq);
		}
	} else {
		/*
		 * Wait killably; if killed while slot is still owned by user
		 * space, detach stack pointers so a late Selector 1 completion
		 * never touches dead stack memory.
		 */
		if (wait_for_completion_killable(&done)) {
			spin_lock_irqsave(&dev->ring_lock, flags);
			if (dev->slots[sidx].in_flight &&
			    dev->slots[sidx].ctrl_done == &done) {
				dev->slots[sidx].ctrl_done = NULL;
				dev->slots[sidx].ctrl_status = NULL;
				status = -EINTR;
			}
			spin_unlock_irqrestore(&dev->ring_lock, flags);
		}
	}
	return status;
}

/*
 * Scatter-gather copy helpers between struct request bios and pinned regions.
 */
static bool di_rq_copy_ram(struct di_device *dev, struct request *rq, bool write)
{
	u64 disk_off = (u64)blk_rq_pos(rq) << SECTOR_SHIFT;
	struct req_iterator iter;
	struct bio_vec bvec;

	rq_for_each_segment(bvec, rq, iter) {
		u8 *bptr = bvec_virt(&bvec);
		bool ok;

		if (write)
			ok = di_region_write(&dev->ram_region, disk_off,
					     bptr, bvec.bv_len);
		else
			ok = di_region_read(&dev->ram_region, disk_off,
					    bptr, bvec.bv_len);
		if (!ok)
			return false;
		disk_off += bvec.bv_len;
	}
	return true;
}

static bool di_rq_copy_to_shared(struct di_device *dev, struct request *rq,
				 const struct di_device_buffer_desc *descs,
				 u16 num_bufs)
{
	struct req_iterator iter;
	struct bio_vec bvec;
	u16 cur_buf = 0;
	u32 cur_off = 0;

	rq_for_each_segment(bvec, rq, iter) {
		const u8 *src = bvec_virt(&bvec);
		size_t rem = bvec.bv_len;

		while (rem > 0) {
			u64 reg_off;
			size_t avail, chunk;

			while (cur_buf < num_bufs &&
			       cur_off >= descs[cur_buf].size) {
				cur_buf++;
				cur_off = 0;
			}
			if (cur_buf >= num_bufs)
				return false;
			avail = descs[cur_buf].size - cur_off;
			chunk = min(rem, avail);
			reg_off = (descs[cur_buf].ptr -
				   dev->shared_region.user_addr) + cur_off;
			if (!di_region_write(&dev->shared_region, reg_off,
					     src, chunk))
				return false;
			src += chunk;
			rem -= chunk;
			cur_off += (u32)chunk;
		}
	}
	return true;
}

static bool di_complete_read_copyout(struct di_device *dev, u16 sidx,
				     struct request *rq, u64 orig_start,
				     u64 orig_size)
{
	struct di_device_buffer_desc stack_descs[32];
	struct di_device_buffer_desc *descs = stack_descs;
	u64 slot_off = (u64)sidx * dev->command_size;
	u64 pool_base = dev->shared_region.user_addr;
	u64 pool_bytes = dev->shared_region.byte_len;
	struct di_device_command_hdr cmd;
	u64 cmd_end, skip, total_desc_bytes = 0;
	struct req_iterator iter;
	struct bio_vec bvec;
	u16 cur_buf = 0;
	u32 cur_off = 0;
	bool ok = false;

	smp_rmb();
	if (!di_region_read(&dev->cmd_region, slot_off, &cmd, sizeof(cmd)))
		return false;
	if (!cmd.num_buffers || cmd.num_buffers > dev->max_buffers_per_cmd)
		return false;
	if (cmd.start > orig_start ||
	    check_add_overflow(cmd.start, cmd.size, &cmd_end) ||
	    cmd_end < orig_start + orig_size)
		return false;

	skip = orig_start - cmd.start;
	if (cmd.num_buffers > ARRAY_SIZE(stack_descs)) {
		descs = kmalloc_array(cmd.num_buffers, sizeof(*descs), GFP_KERNEL);
		if (!descs)
			return false;
	}
	if (!di_region_read(&dev->cmd_region, slot_off + sizeof(cmd),
			    descs, (size_t)cmd.num_buffers * sizeof(*descs)))
		goto out;

	for (u16 k = 0; k < cmd.num_buffers; k++) {
		u64 rel, end;

		if (descs[k].size > dev->shared_buffer_size ||
		    descs[k].ptr < pool_base)
			goto out;
		rel = descs[k].ptr - pool_base;
		if (check_add_overflow(rel, (u64)descs[k].size, &end) ||
		    end > pool_bytes ||
		    check_add_overflow(total_desc_bytes, (u64)descs[k].size,
				       &total_desc_bytes))
			goto out;
	}
	if (total_desc_bytes < skip + orig_size)
		goto out;

	/* Advance scatter-gather cursor past any cache-expansion prefix. */
	while (skip > 0) {
		if (cur_buf >= cmd.num_buffers)
			goto out;
		if (skip >= descs[cur_buf].size) {
			skip -= descs[cur_buf].size;
			cur_buf++;
		} else {
			cur_off = (u32)skip;
			skip = 0;
		}
	}

	rq_for_each_segment(bvec, rq, iter) {
		u8 *dst = bvec_virt(&bvec);
		size_t rem = bvec.bv_len;

		while (rem > 0) {
			u64 reg_off;
			size_t avail, chunk;

			while (cur_buf < cmd.num_buffers &&
			       cur_off >= descs[cur_buf].size) {
				cur_buf++;
				cur_off = 0;
			}
			if (cur_buf >= cmd.num_buffers)
				goto out;
			avail = descs[cur_buf].size - cur_off;
			chunk = min(rem, avail);
			reg_off = (descs[cur_buf].ptr - pool_base) + cur_off;
			if (!di_region_read(&dev->shared_region, reg_off,
					    dst, chunk))
				goto out;
			dst += chunk;
			rem -= chunk;
			cur_off += (u32)chunk;
		}
	}
	ok = true;

out:
	if (descs != stack_descs)
		kfree(descs);
	return ok;
}

/*
 * Linux blk-mq request queue & block_device_operations callbacks.
 */
static bool di_offset_touches_header(const struct di_device *dev, u64 byte_off)
{
	u64 win = 64ULL * max_t(u32, dev->block_size, 4096U);
	unsigned int cnt = READ_ONCE(dev->slice_count);

	if (byte_off < win)
		return true;
	for (unsigned int i = 0; i < min_t(unsigned int, cnt, DI_MAX_PARTITIONS); i++) {
		u64 sbase = READ_ONCE(dev->slices[i].base);

		if (sbase && byte_off >= sbase && byte_off - sbase < win)
			return true;
	}
	return false;
}

static blk_status_t di_queue_rq(struct blk_mq_hw_ctx *hctx,
				const struct blk_mq_queue_data *bd)
{
	struct request *rq = bd->rq;
	struct di_device *dev = rq->q->queuedata;
	enum req_op op = req_op(rq);
	u64 byte_off = (u64)blk_rq_pos(rq) << SECTOR_SHIFT;
	u64 byte_len = blk_rq_bytes(rq);
	struct di_device_buffer_desc stack_descs[32];
	struct di_device_buffer_desc *descs = stack_descs;
	struct di_device_command_hdr hdr = {};
	struct macho_endpoint *wake = NULL;
	u16 op_code, req_bufs = 0, extra_bufs = 0, total_descs = 0, sidx = 0;
	struct di_dk_extent unmap_ext;
	unsigned long flags;
	int rc;

	if (unlikely(!dev || READ_ONCE(dev->terminated))) {
		blk_mq_start_request(rq);
		return BLK_STS_IOERR;
	}

	if (op == REQ_OP_WRITE || op == REQ_OP_DISCARD || op == REQ_OP_WRITE_ZEROES) {
		if (!dev->effective_writable) {
			blk_mq_start_request(rq);
			return BLK_STS_PROTECTION;
		}
		if (di_offset_touches_header(dev, byte_off))
			WRITE_ONCE(dev->header_dirty, true);
	}

	/* Direct in-kernel RAM disk fast path. */
	if (dev->is_ram_disk) {
		blk_mq_start_request(rq);
		switch (op) {
		case REQ_OP_READ:
			if (!di_rq_copy_ram(dev, rq, false))
				return BLK_STS_IOERR;
			di_record_io_stats(dev, byte_len, false);
			blk_mq_end_request(rq, BLK_STS_OK);
			return BLK_STS_OK;
		case REQ_OP_WRITE:
			if (!di_rq_copy_ram(dev, rq, true))
				return BLK_STS_IOERR;
			di_record_io_stats(dev, byte_len, true);
			blk_mq_end_request(rq, BLK_STS_OK);
			return BLK_STS_OK;
		case REQ_OP_FLUSH:
			blk_mq_end_request(rq, BLK_STS_OK);
			return BLK_STS_OK;
		case REQ_OP_DISCARD:
		case REQ_OP_WRITE_ZEROES:
			if (!di_region_zero(&dev->ram_region, byte_off, byte_len))
				return BLK_STS_IOERR;
			blk_mq_end_request(rq, BLK_STS_OK);
			return BLK_STS_OK;
		default:
			return BLK_STS_NOTSUPP;
		}
	}

	/* Shared-ring user-space daemon mode. */
	switch (op) {
	case REQ_OP_READ: {
		u32 want_bufs;

		if (!byte_len || byte_len > dev->max_io_size) {
			blk_mq_start_request(rq);
			return BLK_STS_IOERR;
		}
		op_code = DI_OP_READ;
		want_bufs = DIV_ROUND_UP_ULL(byte_len, dev->shared_buffer_size) +
			    dev->num_extra_buffers;
		want_bufs = min_t(u32, want_bufs, dev->max_buffers_per_cmd);
		req_bufs = (u16)min_t(u32, want_bufs, dev->num_shared_buffers);
		extra_bufs = 0;
		break;
	}
	case REQ_OP_WRITE:
		if (!byte_len || byte_len > dev->max_io_size) {
			blk_mq_start_request(rq);
			return BLK_STS_IOERR;
		}
		op_code = DI_OP_WRITE;
		req_bufs = (u16)DIV_ROUND_UP(byte_len, dev->shared_buffer_size);
		break;
	case REQ_OP_FLUSH:
		if (!dev->effective_writable) {
			blk_mq_start_request(rq);
			blk_mq_end_request(rq, BLK_STS_OK);
			return BLK_STS_OK;
		}
		op_code = DI_OP_FLUSH;
		req_bufs = 0;
		byte_off = 0;
		byte_len = 0;
		break;
	case REQ_OP_DISCARD:
		if (!(dev->feature_flags & DI_FEAT_UNMAP)) {
			blk_mq_start_request(rq);
			return BLK_STS_NOTSUPP;
		}
		op_code = DI_OP_UNMAP;
		req_bufs = 1;
		unmap_ext = (struct di_dk_extent) {
			.offset = byte_off,
			.length = byte_len,
		};
		byte_off = 0;
		byte_len = sizeof(unmap_ext);
		break;
	default:
		blk_mq_start_request(rq);
		return BLK_STS_NOTSUPP;
	}

	if ((u32)req_bufs + extra_bufs > ARRAY_SIZE(stack_descs)) {
		descs = kmalloc_array((size_t)req_bufs + extra_bufs,
				      sizeof(*descs), GFP_KERNEL);
		if (!descs)
			return BLK_STS_RESOURCE;
	}

	spin_lock_irqsave(&dev->ring_lock, flags);
	rc = di_try_alloc_slot_locked(dev, req_bufs, extra_bufs, &sidx);
	if (rc == -EAGAIN) {
		blk_mq_stop_hw_queue(hctx);
		/* Recheck under lock after stopping queue to avoid missed wakeup. */
		rc = di_try_alloc_slot_locked(dev, req_bufs, extra_bufs, &sidx);
		if (rc == 0)
			blk_mq_start_stopped_hw_queue(hctx, true);
	}
	if (rc == 0) {
		struct di_cmd_slot *slot = &dev->slots[sidx];

		blk_mq_start_request(rq);
		slot->is_sync_ctrl = false;
		slot->op_code = op_code;
		slot->orig_start = byte_off;
		slot->orig_size = byte_len;
		slot->total_size = byte_len;
		slot->rq = rq;
		slot->ctrl_done = NULL;
		slot->ctrl_status = NULL;

		total_descs = slot->alloc_buf_count;
		slot->total_size = op_code == DI_OP_READ ?
			(u64)total_descs * dev->shared_buffer_size : byte_len;
		for (u16 k = 0; k < total_descs; k++) {
			u16 bidx = slot->alloc_bufs[k];
			u32 seg_sz = dev->shared_buffer_size;

			if (op_code != DI_OP_READ) {
				if (k < req_bufs) {
					u64 rem = byte_len -
						  (u64)k * dev->shared_buffer_size;
					seg_sz = (u32)min_t(u64, rem,
							    dev->shared_buffer_size);
				} else {
					seg_sz = 0;
				}
			}
			descs[k] = (struct di_device_buffer_desc) {
				.ptr = dev->shared_region.user_addr +
				       (u64)bidx * dev->shared_buffer_size,
				.size = seg_sz,
				.reserved = 0,
			};
		}
		wake = dev->ports[sidx] ? macho_send_hold(dev->ports[sidx]) : NULL;
	}
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	if (rc == -EAGAIN) {
		if (descs != stack_descs)
			kfree(descs);
		return BLK_STS_RESOURCE;
	}
	if (rc != 0) {
		if (descs != stack_descs)
			kfree(descs);
		blk_mq_start_request(rq);
		return BLK_STS_IOERR;
	}

	if (op_code == DI_OP_WRITE) {
		if (!di_rq_copy_to_shared(dev, rq, descs, req_bufs))
			goto fail_slot;
	} else if (op_code == DI_OP_UNMAP) {
		u64 boff = descs[0].ptr - dev->shared_region.user_addr;

		if (!di_region_write(&dev->shared_region, boff,
				     &unmap_ext, sizeof(unmap_ext)))
			goto fail_slot;
	}

	hdr = (struct di_device_command_hdr) {
		.start = byte_off,
		.size = byte_len,
		.op_code = op_code,
		.num_buffers = total_descs,
		.buffer_size = dev->shared_buffer_size,
	};
	di_write_command_slot(dev, sidx, &hdr, descs, total_descs);
	if (descs != stack_descs)
		kfree(descs);

	if (!wake)
		goto fail_slot_no_descs;

	di_notify_slot(wake);
	macho_send_drop(wake);
	return BLK_STS_OK;

fail_slot:
	if (descs != stack_descs)
		kfree(descs);
	if (wake)
		macho_send_drop(wake);
fail_slot_no_descs:
	{
		bool owned = false;

		spin_lock_irqsave(&dev->ring_lock, flags);
		if (dev->slots[sidx].in_flight && dev->slots[sidx].rq == rq) {
			di_free_slot_locked(dev, sidx);
			owned = true;
		}
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		if (owned) {
			wake_up(&dev->ring_wq);
			blk_mq_end_request(rq, BLK_STS_IOERR);
		}
	}
	return BLK_STS_OK;
}

static enum blk_eh_timer_return di_rq_timeout(struct request *rq)
{
	struct di_device *dev = rq->q->queuedata;
	struct task_struct *daemon = NULL;
	bool daemon_dead = true;
	unsigned long flags;
	bool aborted = false;

	if (!dev)
		return BLK_EH_RESET_TIMER;

	if (!READ_ONCE(dev->io_closed) && dev->daemon_tgid) {
		rcu_read_lock();
		daemon = pid_task(dev->daemon_tgid, PIDTYPE_TGID);
		if (daemon && !(daemon->flags & PF_EXITING) &&
		    !fatal_signal_pending(daemon))
			daemon_dead = false;
		rcu_read_unlock();
	}

	if (!daemon_dead)
		return BLK_EH_RESET_TIMER;

	spin_lock_irqsave(&dev->ring_lock, flags);
	for (u32 i = 0; i < dev->actual_queue_depth; i++) {
		if (dev->slots[i].in_flight && dev->slots[i].rq == rq) {
			di_free_slot_locked(dev, (u16)i);
			aborted = true;
			break;
		}
	}
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	if (aborted) {
		wake_up(&dev->ring_wq);
		blk_mq_end_request(rq, BLK_STS_IOERR);
		return BLK_EH_DONE;
	}
	return BLK_EH_RESET_TIMER;
}

static const struct blk_mq_ops di_mq_ops = {
	.queue_rq = di_queue_rq,
	.timeout = di_rq_timeout,
};

static void di_schedule_activate(struct di_device *dev)
{
	di_device_get(dev);
	if (!queue_work(system_dfl_wq, &dev->activate_work))
		di_device_put(dev);
}

static void di_cancel_activate(struct di_device *dev)
{
	if (cancel_work_sync(&dev->activate_work))
		di_device_put(dev);
}

static void di_schedule_rescan(struct di_device *dev)
{
	di_device_get(dev);
	if (!queue_work(system_dfl_wq, &dev->rescan_work))
		di_device_put(dev);
}

static void di_cancel_rescan(struct di_device *dev)
{
	if (cancel_work_sync(&dev->rescan_work))
		di_device_put(dev);
}

static void di_record_io_stats(struct di_device *dev, u64 bytes, bool write)
{
	if (write) {
		atomic64_add((s64)bytes, &dev->bytes_written);
		atomic64_inc(&dev->ops_written);
	} else {
		atomic64_add((s64)bytes, &dev->bytes_read);
		atomic64_inc(&dev->ops_read);
	}
	if (!READ_ONCE(dev->ejecting) && !READ_ONCE(dev->terminated) &&
	    READ_ONCE(dev->driver_svc)) {
		di_device_get(dev);
		if (!queue_delayed_work(system_dfl_wq, &dev->stats_work,
					HZ / 4))
			di_device_put(dev);
	}
}

static void di_cancel_stats(struct di_device *dev)
{
	if (cancel_delayed_work_sync(&dev->stats_work))
		di_device_put(dev);
}

static void di_stats_work_fn(struct work_struct *work)
{
	struct di_device *dev = container_of(to_delayed_work(work),
					     struct di_device, stats_work);

	if (!READ_ONCE(dev->ejecting) && !READ_ONCE(dev->terminated)) {
		scoped_guard(mutex, &dev->lifecycle_lock)
			di_refresh_driver_stats_locked(dev);
	}
	di_device_put(dev);
}

static void di_rescan_work_fn(struct work_struct *work)
{
	struct di_device *dev = container_of(work, struct di_device,
					     rescan_work);
	struct gendisk *disk = NULL;

	mutex_lock(&dev->lifecycle_lock);
	if (!dev->ejecting && !dev->terminated && !READ_ONCE(dev->io_closed) &&
	    dev->effective_writable && dev->disk && dev->gendisk_added &&
	    !dev->gendisk_deleted && disk_live(dev->disk) &&
	    xchg(&dev->header_dirty, false)) {
		disk = dev->disk;
		get_device(disk_to_dev(disk));
	}
	mutex_unlock(&dev->lifecycle_lock);

	if (!disk)
		goto out_put;

	if (!READ_ONCE(dev->ejecting) && !READ_ONCE(dev->terminated) &&
	    !READ_ONCE(dev->io_closed) && disk_live(disk)) {
		sync_blockdev(disk->part0);
		disk_scan_partitions(disk, BLK_OPEN_READ);
		scoped_guard(mutex, &dev->lifecycle_lock) {
			if (!dev->ejecting && !dev->terminated &&
			    !READ_ONCE(dev->io_closed) && dev->disk == disk)
				di_sync_partitions_locked(dev);
		}
	}

	put_disk(disk);
out_put:
	di_device_put(dev);
}

static int di_bdev_open(struct gendisk *disk, blk_mode_t mode)
{
	struct di_device *dev = disk->private_data;

	if (!dev || READ_ONCE(dev->ejecting) || READ_ONCE(dev->terminated) ||
	    READ_ONCE(dev->io_closed))
		return -ENXIO;
	if ((mode & BLK_OPEN_WRITE) && !dev->effective_writable)
		return -EROFS;

	if (mode & BLK_OPEN_WRITE)
		atomic_inc(&dev->writable_open_count);
	if (atomic_inc_return(&dev->open_count) == 1 &&
	    mutex_trylock(&dev->lifecycle_lock)) {
		di_refresh_whole_media_open_locked(dev);
		mutex_unlock(&dev->lifecycle_lock);
	}
	return 0;
}

static void di_bdev_release(struct gendisk *disk)
{
	struct di_device *dev = disk->private_data;
	int rem;

	if (!dev)
		return;
	rem = atomic_dec_return(&dev->open_count);
	if (rem < 0) {
		atomic_set(&dev->open_count, 0);
		rem = 0;
	}

	/*
	 * Never call sync_blockdev() or disk_scan_partitions() here: the block
	 * layer invokes ->release() while holding disk->open_mutex.
	 */
	if (!READ_ONCE(dev->ejecting) && !READ_ONCE(dev->terminated) &&
	    !READ_ONCE(dev->io_closed)) {
		if (READ_ONCE(dev->header_dirty) && dev->effective_writable) {
			di_schedule_rescan(dev);
		} else if (rem == 0 && mutex_trylock(&dev->lifecycle_lock)) {
			di_refresh_whole_media_open_locked(dev);
			mutex_unlock(&dev->lifecycle_lock);
		}
	}

	if (rem == 0 && READ_ONCE(dev->gendisk_deleted)) {
		guard(mutex)(&di_global_lock);
		di_maybe_free_bsd_unit_locked(dev);
	}
}

static void di_bdev_free_disk(struct gendisk *disk)
{
	struct di_device *dev = disk->private_data;

	disk->private_data = NULL;
	if (dev)
		di_device_put(dev);
}

static const struct block_device_operations di_bdev_ops = {
	.owner = THIS_MODULE,
	.open = di_bdev_open,
	.release = di_bdev_release,
	.free_disk = di_bdev_free_disk,
};

bool macho_diskimage_is_gendisk(const struct gendisk *disk)
{
	return disk && disk->fops == &di_bdev_ops;
}

bool macho_diskimage_is_bdev(const struct block_device *bdev)
{
	return bdev && macho_diskimage_is_gendisk(bdev->bd_disk);
}

bool macho_diskimage_rescan_partitions(struct gendisk *disk)
{
	struct di_device *dev;

	if (!macho_diskimage_is_gendisk(disk))
		return false;
	dev = disk->private_data;
	if (!dev || READ_ONCE(dev->ejecting) || READ_ONCE(dev->terminated))
		return true;

	WRITE_ONCE(dev->header_dirty, false);
	scoped_guard(mutex, &dev->lifecycle_lock)
		di_sync_partitions_locked(dev);
	return true;
}

/*
 * Device teardown (called under dev->lifecycle_lock from DKIOCEJECT or
 * DIDeviceIOUserClient close / daemon crash, or aborted creator handoff).
 */
static void di_teardown_device_locked(struct di_device *dev)
{
	struct gendisk *disk_to_del = NULL;
	bool free_tagset = false;

	WRITE_ONCE(dev->ejecting, true);
	di_io_uc_abort_inflight(dev);

	/* Unlink /dev/diskN[sM] and /dev/rdiskN[sM] first. */
	di_unlink_all_devnodes_locked(dev);

	/* Terminate IORegistry children bottom-up: slices -> scheme -> whole -> driver -> device. */
	di_terminate_partition_tree_locked(dev);
	if (dev->whole_media_svc) {
		macho_io_service_terminate(dev->whole_media_svc);
		macho_io_service_put(dev->whole_media_svc);
		dev->whole_media_svc = NULL;
	}
	if (dev->driver_svc) {
		macho_io_service_terminate(dev->driver_svc);
		macho_io_service_put(dev->driver_svc);
		dev->driver_svc = NULL;
	}
	if (!dev->terminated) {
		dev->terminated = true;
		if (dev->device_svc)
			macho_io_service_terminate(dev->device_svc);
	}

	scoped_guard(mutex, &di_global_lock) {
		if (!list_empty(&dev->global_node)) {
			list_del_init(&dev->global_node);
			atomic_dec(&macho_diskimage_live_count);
		}
	}

	if (dev->disk && !dev->gendisk_deleted) {
		unsigned long flags;

		spin_lock_irqsave(&dev->ring_lock, flags);
		dev->gendisk_deleted = true;
		disk_to_del = dev->disk;
		dev->disk = NULL;
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		free_tagset = dev->tag_set_allocated;
		dev->tag_set_allocated = false;
	}

	if (disk_to_del) {
		if (READ_ONCE(dev->gendisk_added))
			del_gendisk(disk_to_del);
		put_disk(disk_to_del);
		if (free_tagset)
			blk_mq_free_tag_set(&dev->tag_set);
	}

	/* Release pinned daemon memory mappings immediately upon teardown. */
	di_unpin_region(&dev->cmd_region);
	di_unpin_region(&dev->shared_region);
	di_unpin_region(&dev->ram_region);

	scoped_guard(mutex, &di_global_lock)
		di_maybe_free_bsd_unit_locked(dev);
}

/*
 * UserClient close & deferred release lifecycle.
 */
static void di_uc_perform_close(struct di_user_client *uc)
{
	scoped_guard(mutex, &di_global_lock) {
		if (!list_empty(&uc->global_node))
			list_del_init(&uc->global_node);
	}

	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);

	if (uc->kind == DI_UC_CREATOR) {
		for (;;) {
			struct di_device *pending = NULL;

			scoped_guard(mutex, &di_global_lock) {
				if (!list_empty(&uc->pending_devices)) {
					pending = list_first_entry(&uc->pending_devices,
								   struct di_device,
								   creator_pending_node);
					list_del_init(&pending->creator_pending_node);
					pending->creator_owner = NULL;
					di_device_get(pending);
				}
				uc->latest_created = NULL;
			}
			if (!pending)
				break;

			scoped_guard(mutex, &pending->lifecycle_lock) {
				if (!pending->prepared)
					di_teardown_device_locked(pending);
			}
			di_device_put(pending);
		}
	} else if (uc->kind == DI_UC_IO && uc->device) {
		struct di_device *dev = uc->device;

		WRITE_ONCE(dev->ejecting, true);
		di_io_uc_abort_inflight(dev);
		di_cancel_activate(dev);
		di_cancel_rescan(dev);
		di_cancel_stats(dev);
		scoped_guard(mutex, &dev->lifecycle_lock) {
			if (dev->io_uc == uc)
				dev->io_uc = NULL;
			di_teardown_device_locked(dev);
		}
	}
}

static void di_uc_close_work_fn(struct work_struct *work)
{
	struct di_user_client *uc = container_of(work, struct di_user_client,
						 close_work);

	di_uc_perform_close(uc);
	di_uc_put(uc);
}

static void di_uc_kobject_release(void *object)
{
	struct di_user_client *uc = object;

	if (!uc)
		return;
	if (atomic_cmpxchg(&uc->closed, 0, 1) == 0) {
		if (uc->kind == DI_UC_IO && uc->device)
			di_io_uc_abort_inflight(uc->device);
		queue_work(system_dfl_wq, &uc->close_work);
		return;
	}
	di_uc_put(uc);
}

bool macho_diskimage_is_client(const struct macho_endpoint *endpoint)
{
	return endpoint && endpoint->kobject_release == di_uc_kobject_release &&
	       endpoint->kobject != NULL;
}

bool macho_diskimage_client_is_open(const struct macho_endpoint *endpoint)
{
	const struct di_user_client *uc;

	if (!macho_diskimage_is_client(endpoint))
		return false;
	uc = endpoint->kobject;
	return !atomic_read(&uc->closed);
}

u32 macho_diskimage_client_close(struct macho_endpoint *endpoint)
{
	struct di_user_client *uc;

	if (!macho_diskimage_is_client(endpoint))
		return DI_IORETURN_BAD_ARGUMENT;
	uc = endpoint->kobject;
	if (atomic_cmpxchg(&uc->closed, 0, 1) != 0)
		return DI_IORETURN_NOT_OPEN;

	di_uc_perform_close(uc);
	return DI_IORETURN_SUCCESS;
}

void macho_diskimage_owner_exit(struct mm_struct *mm)
{
	if (!mm)
		return;

	for (;;) {
		struct di_user_client *target = NULL;
		struct di_user_client *iter;

		scoped_guard(mutex, &di_global_lock) {
			list_for_each_entry(iter, &di_clients, global_node) {
				if (iter->owner_mm == mm &&
				    atomic_cmpxchg(&iter->closed, 0, 1) == 0) {
					list_del_init(&iter->global_node);
					target = di_uc_get(iter);
					break;
				}
			}
		}
		if (!target)
			break;
		di_uc_perform_close(target);
		di_uc_put(target);
	}
}

struct macho_io_service *
macho_diskimage_client_get_service(struct macho_endpoint *endpoint)
{
	struct di_user_client *uc;

	if (!macho_diskimage_client_is_open(endpoint))
		return NULL;
	uc = endpoint->kobject;
	if (!uc->provider_svc ||
	    macho_io_service_state(uc->provider_svc) == MACHO_IO_SERVICE_TERMINATED)
		return NULL;
	return macho_io_service_get(uc->provider_svc);
}

struct macho_io_service *
macho_diskimage_client_uc_service(struct macho_endpoint *endpoint)
{
	struct di_user_client *uc;

	if (!macho_diskimage_client_is_open(endpoint))
		return NULL;
	uc = endpoint->kobject;
	if (!uc->uc_svc ||
	    macho_io_service_state(uc->uc_svc) == MACHO_IO_SERVICE_TERMINATED)
		return NULL;
	return macho_io_service_get(uc->uc_svc);
}

/*
 * IOServiceOpen / io_service_open_extended for AppleDiskImagesController and
 * AppleDiskImageDevice.
 */
u32 macho_diskimage_service_open(struct macho_io_service *service,
				 u32 connect_type, u8 kobject_kind,
				 struct macho_endpoint **out_endpoint)
{
	const struct macho_io_service_description *sdesc;
	struct macho_io_service *uc_svc = NULL;
	struct macho_endpoint *ep = NULL;
	struct di_user_client *uc = NULL;
	struct di_device *target_dev = NULL;
	enum di_uc_kind kind;
	char comm[TASK_COMM_LEN];
	char creator_prop[64];
	pid_t caller_pid;

	if (!out_endpoint)
		return DI_IORETURN_BAD_ARGUMENT;
	*out_endpoint = NULL;

	if (!service ||
	    macho_io_service_state(service) == MACHO_IO_SERVICE_TERMINATED)
		return DI_IORETURN_NO_DEVICE;
	if (connect_type != 0)
		return DI_IORETURN_BAD_ARGUMENT;

	sdesc = macho_io_service_description(service);
	if (sdesc->backend_kind == MACHO_DISKIMAGE_BACKEND_CONTROLLER) {
		if (!di_caller_has_entitlement(DI_ENTITLEMENT_CREATOR))
			return DI_IORETURN_BAD_ARGUMENT;
		kind = DI_UC_CREATOR;
	} else if (sdesc->backend_kind == MACHO_DISKIMAGE_BACKEND_DEVICE) {
		if (!di_caller_has_entitlement(DI_ENTITLEMENT_IO))
			return DI_IORETURN_BAD_ARGUMENT;
		kind = DI_UC_IO;
	} else {
		return DI_IORETURN_UNSUPPORTED;
	}

	uc = kzalloc(sizeof(*uc), GFP_KERNEL_ACCOUNT);
	if (!uc)
		return DI_IORETURN_NO_MEMORY;
	refcount_set(&uc->refs, 1);
	uc->kind = kind;
	atomic_set(&uc->closed, 0);
	INIT_LIST_HEAD(&uc->global_node);
	INIT_LIST_HEAD(&uc->pending_devices);
	INIT_WORK(&uc->close_work, di_uc_close_work_fn);
	mutex_init(&uc->lock);
	uc->provider_svc = macho_io_service_get(service);
	if (current->mm) {
		mmgrab(current->mm);
		uc->owner_mm = current->mm;
	}

	if (kind == DI_UC_IO) {
		scoped_guard(mutex, &di_global_lock) {
			target_dev = di_find_device_by_entry_id_locked(sdesc->entry_id);
			if (target_dev)
				di_device_get(target_dev);
		}
		if (!target_dev) {
			di_uc_put(uc);
			return DI_IORETURN_NO_DEVICE;
		}
		mutex_lock(&target_dev->lifecycle_lock);
		if (target_dev->terminated || target_dev->ejecting) {
			mutex_unlock(&target_dev->lifecycle_lock);
			di_device_put(target_dev);
			di_uc_put(uc);
			return DI_IORETURN_NO_DEVICE;
		}
		if (target_dev->io_uc || target_dev->prepared) {
			mutex_unlock(&target_dev->lifecycle_lock);
			di_device_put(target_dev);
			di_uc_put(uc);
			return DI_IORETURN_EXCLUSIVE_ACCESS;
		}
		target_dev->io_uc = uc;
		uc->device = target_dev;
		mutex_unlock(&target_dev->lifecycle_lock);
	}

	caller_pid = task_tgid_vnr(current);
	get_task_comm(comm, current->group_leader);
	snprintf(creator_prop, sizeof(creator_prop), "pid %d, %s",
		 caller_pid, comm);

	{
		const char *uc_cls = kind == DI_UC_CREATOR ?
			"DIDeviceCreatorUserClient" : "DIDeviceIOUserClient";
		const struct macho_io_string_property props[] = {
			{ "IOClass", uc_cls },
			{ "IOUserClientCreator", creator_prop },
		};
		struct macho_io_service_description udesc = {
			.entry_id = di_alloc_entry_id(),
			.parent_id = sdesc->entry_id,
			.backend_kind = kind == DI_UC_CREATOR ?
				MACHO_DISKIMAGE_BACKEND_CREATOR_UC :
				MACHO_DISKIMAGE_BACKEND_IO_UC,
			.name = uc_cls,
			.classes = kind == DI_UC_CREATOR ?
				di_creator_uc_classes : di_io_uc_classes,
			.class_count = kind == DI_UC_CREATOR ?
				ARRAY_SIZE(di_creator_uc_classes) :
				ARRAY_SIZE(di_io_uc_classes),
		};

		uc_svc = macho_io_service_create_with_strings(&udesc, props,
							      ARRAY_SIZE(props));
		if (IS_ERR(uc_svc)) {
			u32 err = PTR_ERR(uc_svc) == -ENOMEM ?
				DI_IORETURN_NO_MEMORY : DI_IORETURN_ERROR;

			if (target_dev) {
				scoped_guard(mutex, &target_dev->lifecycle_lock)
					if (target_dev->io_uc == uc)
						target_dev->io_uc = NULL;
			}
			di_uc_put(uc);
			return err;
		}
		uc->uc_svc = uc_svc;
	}

	ep = macho_endpoint_alloc();
	if (!ep) {
		macho_io_service_terminate(uc->uc_svc);
		if (target_dev) {
			scoped_guard(mutex, &target_dev->lifecycle_lock)
				if (target_dev->io_uc == uc)
					target_dev->io_uc = NULL;
		}
		di_uc_put(uc);
		return DI_IORETURN_NO_MEMORY;
	}

	ep->kobject_kind = kobject_kind;
	ep->kobject = uc;
	ep->kobject_release = di_uc_kobject_release;

	scoped_guard(mutex, &di_global_lock)
		list_add_tail(&uc->global_node, &di_clients);

	*out_endpoint = ep;
	return DI_IORETURN_SUCCESS;
}

/*
 * DIDeviceIOUserClient notification port binding.
 */
u32 macho_diskimage_client_set_notification_port(struct macho_endpoint *endpoint,
						 u32 notification_type,
						 struct macho_endpoint *wake,
						 u64 reference)
{
	struct macho_endpoint *old = NULL;
	struct di_user_client *uc;
	struct di_device *dev;
	unsigned long flags;
	u32 res = DI_IORETURN_SUCCESS;

	(void)reference;
	if (!macho_diskimage_is_client(endpoint)) {
		if (wake)
			macho_send_drop(wake);
		return DI_IORETURN_BAD_ARGUMENT;
	}
	uc = endpoint->kobject;
	if (atomic_read(&uc->closed)) {
		if (wake)
			macho_send_drop(wake);
		return DI_IORETURN_NOT_OPEN;
	}
	if (uc->kind != DI_UC_IO || !uc->device) {
		if (wake)
			macho_send_drop(wake);
		return DI_IORETURN_UNSUPPORTED;
	}

	dev = uc->device;
	mutex_lock(&dev->lifecycle_lock);
	if (dev->terminated || dev->ejecting || dev->io_uc != uc) {
		res = DI_IORETURN_NOT_OPEN;
	} else if (!dev->actual_queue_depth ||
		   notification_type >= dev->actual_queue_depth) {
		res = DI_IORETURN_BAD_ARGUMENT;
	} else {
		spin_lock_irqsave(&dev->ring_lock, flags);
		old = dev->ports[notification_type];
		dev->ports[notification_type] = wake;
		wake = NULL;
		spin_unlock_irqrestore(&dev->ring_lock, flags);
	}
	mutex_unlock(&dev->lifecycle_lock);

	if (old)
		macho_send_drop(old);
	if (wake)
		macho_send_drop(wake);
	return res;
}

/*
 * DIDeviceCreatorUserClient externalMethod implementations (Selectors 0 & 1).
 */
static u32 di_creator_create_device(struct di_user_client *uc,
				    const void *struct_in, u32 struct_in_size,
				    void *struct_out, u32 *struct_out_size)
{
	const struct di_create_device_in *req = struct_in;
	struct di_create_device_out out = {};
	struct di_device *dev = NULL, *iter;
	size_t img_len, shd_len;
	struct di_ser_buf prop_buf;
	char loc_buf[16];
	u64 disk_bytes;
	bool has_uuid;
	int err;

	if (!req || struct_in_size != sizeof(*req) ||
	    !struct_out || !struct_out_size || *struct_out_size != sizeof(out))
		return DI_IORETURN_BAD_ARGUMENT;
	if (req->abi_version != DI_ABI_VERSION)
		return DI_IORETURN_BAD_ARGUMENT;
	if (!req->num_blocks || !is_power_of_2(req->block_size) ||
	    req->block_size < SECTOR_SIZE || req->block_size > PAGE_SIZE ||
	    check_mul_overflow(req->num_blocks, (u64)req->block_size, &disk_bytes) ||
	    (disk_bytes >> SECTOR_SHIFT) == 0)
		return DI_IORETURN_BAD_ARGUMENT;
	if (req->interconnect_location > DI_LOC_EXTERNAL)
		return DI_IORETURN_BAD_ARGUMENT;

	img_len = strnlen(req->image_url, sizeof(req->image_url));
	shd_len = strnlen(req->shadow_url, sizeof(req->shadow_url));
	if (!img_len || img_len >= sizeof(req->image_url) ||
	    shd_len >= sizeof(req->shadow_url))
		return DI_IORETURN_BAD_ARGUMENT;

	err = macho_diskimage_ensure_controller();
	if (err)
		return err == -ENOMEM ? DI_IORETURN_NO_MEMORY : DI_IORETURN_ERROR;

	has_uuid = di_uuid_is_nonzero(req->instance_id);
	if (has_uuid) {
		scoped_guard(mutex, &di_global_lock) {
			list_for_each_entry(iter, &di_devices, global_node) {
				if (!iter->prepared || iter->ejecting ||
				    iter->terminated || !iter->has_instance_id)
					continue;
				if (memcmp(iter->instance_id, req->instance_id, 16))
					continue;
				if (req->read_only || iter->effective_writable) {
					out.reg_entry_id = iter->entry_id;
					out.is_new_device = 0;
					memcpy(struct_out, &out, sizeof(out));
					*struct_out_size = sizeof(out);
					return DI_IORETURN_SUCCESS;
				}
			}
		}
	}

	dev = kzalloc(sizeof(*dev), GFP_KERNEL_ACCOUNT);
	if (!dev)
		return DI_IORETURN_NO_MEMORY;
	refcount_set(&dev->refs, 1);
	INIT_LIST_HEAD(&dev->global_node);
	INIT_LIST_HEAD(&dev->creator_pending_node);
	INIT_WORK(&dev->activate_work, di_activate_work_fn);
	INIT_WORK(&dev->rescan_work, di_rescan_work_fn);
	INIT_DELAYED_WORK(&dev->stats_work, di_stats_work_fn);
	mutex_init(&dev->lifecycle_lock);
	spin_lock_init(&dev->ring_lock);
	init_waitqueue_head(&dev->ring_wq);
	dev->minor_slot = -1;
	dev->bsd_unit = -1;
	dev->entry_id = di_alloc_entry_id();
	dev->controller_index = (u32)atomic_fetch_add(1, &di_controller_dev_seq);
	dev->num_blocks = req->num_blocks;
	dev->block_size = req->block_size;
	dev->disk_bytes = disk_bytes;
	dev->dev_char_flags = req->dev_char_flags;
	dev->creator_readonly = req->read_only ? 1 : 0;
	dev->has_unlocked_backend = req->has_unlocked_backend ? 1 : 0;
	dev->mount_qtn_flags = req->mount_qtn_flags;
	dev->interconnect_location = req->interconnect_location;
	dev->bsd_mode = (req->bsd_mode & 0777U) ?: 0640U;
	dev->bsd_uid = req->bsd_uid;
	dev->bsd_gid = req->bsd_gid;
	dev->has_instance_id = has_uuid;
	if (has_uuid)
		memcpy(dev->instance_id, req->instance_id, 16);
	dev->root_device_entry_id = req->root_device_entry_id;

	dev->image_url = kmemdup_nul(req->image_url, img_len, GFP_KERNEL_ACCOUNT);
	if (!dev->image_url) {
		di_device_put(dev);
		return DI_IORETURN_NO_MEMORY;
	}
	if (shd_len > 0) {
		dev->shadow_url = kmemdup_nul(req->shadow_url, shd_len,
					      GFP_KERNEL_ACCOUNT);
		if (!dev->shadow_url) {
			di_device_put(dev);
			return DI_IORETURN_NO_MEMORY;
		}
	}

	if (di_build_device_props(dev, &prop_buf)) {
		di_ser_free(&prop_buf);
		di_device_put(dev);
		return DI_IORETURN_NO_MEMORY;
	}
	snprintf(loc_buf, sizeof(loc_buf), "%u", dev->controller_index);
	{
		struct macho_io_service_description ddesc = {
			.entry_id = dev->entry_id,
			.parent_id = MACHO_DISKIMAGE_CONTROLLER_ENTRY_ID,
			.backend_kind = MACHO_DISKIMAGE_BACKEND_DEVICE,
			.backend_cookie = dev->entry_id,
			.name = "AppleDiskImageDevice",
			.location = loc_buf,
			.classes = di_device_classes,
			.class_count = ARRAY_SIZE(di_device_classes),
			.properties = prop_buf.words,
			.properties_size = di_ser_bytes(&prop_buf),
		};
		struct macho_io_service *dsvc = macho_io_service_create(&ddesc);

		di_ser_free(&prop_buf);
		if (IS_ERR(dsvc)) {
			u32 kr = PTR_ERR(dsvc) == -ENOMEM ?
				DI_IORETURN_NO_MEMORY : DI_IORETURN_ERROR;
			di_device_put(dev);
			return kr;
		}
		dev->device_svc = dsvc;
		if (macho_io_service_register(dsvc)) {
			macho_io_service_terminate(dsvc);
			di_device_put(dev);
			return DI_IORETURN_ERROR;
		}
	}

	scoped_guard(mutex, &di_global_lock) {
		if (atomic_read(&uc->closed)) {
			macho_io_service_terminate(dev->device_svc);
			di_device_put(dev);
			return DI_IORETURN_NOT_OPEN;
		}
		dev->creator_owner = uc;
		list_add_tail(&dev->global_node, &di_devices);
		atomic_inc(&macho_diskimage_live_count);
		list_add_tail(&dev->creator_pending_node, &uc->pending_devices);
		uc->latest_created = dev;
	}

	out.reg_entry_id = dev->entry_id;
	out.is_new_device = 1;
	memcpy(struct_out, &out, sizeof(out));
	*struct_out_size = sizeof(out);
	return DI_IORETURN_SUCCESS;
}

static u32 di_creator_set_quarantine(struct di_user_client *uc,
				     const void *struct_in, u32 struct_in_size)
{
	const struct di_set_quarantine_in *req = struct_in;
	struct di_device *dev = NULL;
	u8 *qcopy = NULL;
	u16 qlen;
	int err = 0;

	if (!req || struct_in_size != sizeof(*req))
		return DI_IORETURN_BAD_ARGUMENT;
	qlen = req->quarantine_length;
	if (qlen > DI_MAX_QUARANTINE_LEN)
		return DI_IORETURN_BAD_ARGUMENT;

	if (qlen > 0) {
		qcopy = kmemdup(req->quarantine_data, qlen, GFP_KERNEL_ACCOUNT);
		if (!qcopy)
			return DI_IORETURN_NO_MEMORY;
	}

	scoped_guard(mutex, &di_global_lock) {
		if (uc->latest_created &&
		    uc->latest_created->creator_owner == uc &&
		    !uc->latest_created->terminated)
			dev = di_device_get(uc->latest_created);
	}
	if (!dev) {
		kfree(qcopy);
		return DI_IORETURN_BAD_ARGUMENT;
	}

	scoped_guard(mutex, &dev->lifecycle_lock) {
		if (dev->terminated || dev->ejecting) {
			kfree(qcopy);
			err = -ENODEV;
		} else {
			kfree(dev->quarantine_data);
			dev->quarantine_data = qcopy;
			dev->quarantine_len = qlen;
			err = di_refresh_device_props_locked(dev);
		}
	}
	di_device_put(dev);
	if (err == -ENODEV)
		return DI_IORETURN_BAD_ARGUMENT;
	return err ? DI_IORETURN_NO_MEMORY : DI_IORETURN_SUCCESS;
}

/*
 * DIDeviceIOUserClient externalMethod implementations (Selectors 0..4).
 */
static int di_ensure_blk_major(void)
{
	int maj;

	if (likely(READ_ONCE(di_blk_major) > 0))
		return 0;
	guard(mutex)(&di_global_lock);
	if (di_blk_major > 0)
		return 0;
	maj = register_blkdev(0, "apple-diskimage");
	if (maj < 0)
		return maj;
	WRITE_ONCE(di_blk_major, maj);
	return 0;
}

static u32 di_io_allocate_ports(struct di_user_client *uc,
				u64 desired_depth, u64 *out_actual_depth)
{
	struct di_device *dev = uc->device;
	u32 actual;

	if (!desired_depth)
		return DI_IORETURN_BAD_ARGUMENT;
	actual = (u32)min_t(u64, desired_depth, DI_MAX_QUEUE_DEPTH);

	guard(mutex)(&dev->lifecycle_lock);
	if (dev->terminated || dev->ejecting || dev->io_uc != uc)
		return DI_IORETURN_NOT_OPEN;
	if (dev->prepared)
		return DI_IORETURN_EXCLUSIVE_ACCESS;

	if (actual < dev->actual_queue_depth) {
		for (u32 i = actual; i < dev->actual_queue_depth; i++) {
			struct macho_endpoint *old = NULL;
			unsigned long flags;

			spin_lock_irqsave(&dev->ring_lock, flags);
			old = dev->ports[i];
			dev->ports[i] = NULL;
			spin_unlock_irqrestore(&dev->ring_lock, flags);
			if (old)
				macho_send_drop(old);
		}
	}
	dev->actual_queue_depth = actual;
	*out_actual_depth = actual;
	return DI_IORETURN_SUCCESS;
}

/*
 * Publishes /dev/diskN, /dev/rdiskN, IOBlockStorageDriver, whole-disk IOMedia,
 * and any GPT/MBR partition slices once add_disk(dev->disk) has completed.
 * Must be called with dev->lifecycle_lock held.
 */
static int di_publish_media_locked(struct di_device *dev)
{
	struct macho_io_service *drv_svc, *media_svc;
	struct di_ser_buf drv_props, media_props;
	char blk_name[24], raw_name[24];
	dev_t whole_devt;
	u64 drv_id;
	int err;

	if (!dev->disk || dev->terminated || dev->ejecting ||
	    READ_ONCE(dev->io_closed))
		return -ENODEV;

	whole_devt = disk_devt(dev->disk);
	snprintf(blk_name, sizeof(blk_name), "disk%d", dev->bsd_unit);
	snprintf(raw_name, sizeof(raw_name), "rdisk%d", dev->bsd_unit);
	scoped_guard(mutex, &di_devnode_lock) {
		err = di_devdir_mknod_one(&dev->dev_dir, blk_name,
					  whole_devt, dev->bsd_uid,
					  dev->bsd_gid, dev->bsd_mode);
		if (!err)
			err = di_devdir_mknod_one(&dev->dev_dir, raw_name,
						  whole_devt, dev->bsd_uid,
						  dev->bsd_gid, dev->bsd_mode);
		if (!err)
			dev->devnodes_created = true;
	}
	if (err)
		return err;

	drv_id = di_alloc_entry_id();
	if (di_build_driver_props(dev, &drv_props)) {
		di_ser_free(&drv_props);
		err = -ENOMEM;
		goto fail_devnodes;
	}
	{
		struct macho_io_service_description drv_desc = {
			.entry_id = drv_id,
			.parent_id = dev->entry_id,
			.backend_kind = MACHO_DISKIMAGE_BACKEND_DRIVER,
			.backend_cookie = dev->entry_id,
			.name = "IOBlockStorageDriver",
			.classes = di_driver_classes,
			.class_count = ARRAY_SIZE(di_driver_classes),
			.properties = drv_props.words,
			.properties_size = di_ser_bytes(&drv_props),
		};

		drv_svc = macho_io_service_create(&drv_desc);
		di_ser_free(&drv_props);
		if (IS_ERR(drv_svc)) {
			err = PTR_ERR(drv_svc);
			goto fail_devnodes;
		}
		err = macho_io_service_register(drv_svc);
		if (err) {
			macho_io_service_terminate(drv_svc);
			macho_io_service_put(drv_svc);
			goto fail_devnodes;
		}
		WRITE_ONCE(dev->driver_svc, drv_svc);
	}

	if (di_build_whole_media_props(dev, &media_props)) {
		di_ser_free(&media_props);
		err = -ENOMEM;
		goto fail_driver;
	}
	{
		struct macho_io_service_description mdesc = {
			.entry_id = di_alloc_entry_id(),
			.parent_id = drv_id,
			.backend_kind = MACHO_DISKIMAGE_BACKEND_MEDIA,
			.backend_cookie = dev->entry_id,
			.name = "AppleDiskImage Media",
			.classes = di_media_classes,
			.class_count = ARRAY_SIZE(di_media_classes),
			.properties = media_props.words,
			.properties_size = di_ser_bytes(&media_props),
		};

		media_svc = macho_io_service_create(&mdesc);
		di_ser_free(&media_props);
		if (IS_ERR(media_svc)) {
			err = PTR_ERR(media_svc);
			goto fail_driver;
		}
		err = macho_io_service_register(media_svc);
		if (err) {
			macho_io_service_terminate(media_svc);
			macho_io_service_put(media_svc);
			goto fail_driver;
		}
		dev->whole_media_svc = media_svc;
	}

	di_sync_partitions_locked(dev);
	return 0;

fail_driver:
	if (dev->driver_svc) {
		macho_io_service_terminate(dev->driver_svc);
		macho_io_service_put(dev->driver_svc);
		dev->driver_svc = NULL;
	}
fail_devnodes:
	di_unlink_all_devnodes_locked(dev);
	return err;
}

/*
 * Asynchronous media activation for shared-ring daemon mode (isRAMDisk == 0).
 * Runs add_disk() outside Selector 0 and outside dev->lifecycle_lock so
 * diskimagesiod can return from Selector 0, connect its dispatch_mach channels,
 * and service LBA 0 partition-table reads without deadlocking.
 */
static void di_activate_work_fn(struct work_struct *work)
{
	struct di_device *dev = container_of(work, struct di_device,
					     activate_work);
	struct gendisk *disk = NULL;
	int err;

	mutex_lock(&dev->lifecycle_lock);
	if (!dev->ejecting && !dev->terminated && !READ_ONCE(dev->io_closed) &&
	    dev->disk && !dev->gendisk_added && !dev->gendisk_deleted)
		disk = dev->disk;
	mutex_unlock(&dev->lifecycle_lock);

	if (!disk)
		goto out_put;

	di_device_get(dev); /* Released by di_bdev_free_disk() in disk_release(). */
	err = add_disk(disk);
	if (err) {
		di_device_put(dev);
		goto out_put;
	}
	WRITE_ONCE(dev->gendisk_added, true);

	scoped_guard(mutex, &dev->lifecycle_lock) {
		if (!dev->ejecting && !dev->terminated &&
		    !READ_ONCE(dev->io_closed) && dev->disk == disk &&
		    !dev->gendisk_deleted)
			(void)di_publish_media_locked(dev);
	}

out_put:
	di_device_put(dev);
}

static u32 di_io_driver_connect(struct di_user_client *uc,
				const void *struct_in, u32 struct_in_size)
{
	const struct di_driver_connect_in *req = struct_in;
	struct di_device *dev = uc->device;
	bool is_ram, eff_writable, is_ssd;
	u32 max_bufs_per_cmd, eff_max_io;
	size_t cmd_size, cmd_pool_bytes, cache_len;
	unsigned long *buf_bitmap = NULL;
	u16 *slot_bufs = NULL;
	char *cache_copy = NULL;
	struct path dev_dir = {};
	struct queue_limits lim = {};
	struct gendisk *disk = NULL;
	int bsd_unit = -1, minor_slot = -1, err;
	u32 kr;

	if (!req || struct_in_size != sizeof(*req))
		return DI_IORETURN_BAD_ARGUMENT;
	if (req->abi_version != DI_ABI_VERSION)
		return DI_IORETURN_BAD_ARGUMENT;
	cache_len = strnlen(req->cache_url, sizeof(req->cache_url));
	if (cache_len >= sizeof(req->cache_url))
		return DI_IORETURN_BAD_ARGUMENT;

	is_ram = req->is_ram_disk != 0;
	eff_writable = !dev->creator_readonly && !req->read_only;

	if (!req->command_buffer_addr)
		return DI_IORETURN_BAD_ARGUMENT;

	if (!is_ram) {
		if (!req->shared_buffers_addr || !req->num_shared_buffers ||
		    req->shared_buffer_size < dev->block_size ||
		    (req->shared_buffer_size % dev->block_size) != 0 ||
		    !is_power_of_2(req->shared_buffer_size) ||
		    req->max_io_size < dev->block_size ||
		    (req->max_io_size % dev->block_size) != 0)
			return DI_IORETURN_BAD_ARGUMENT;
		max_bufs_per_cmd =
			((req->max_io_size + req->shared_buffer_size - 1U) /
			 req->shared_buffer_size) + req->num_extra_buffers;
		eff_max_io = req->max_io_size;
	} else {
		if (!req->ram_disk_buffer_addr ||
		    req->ram_disk_buffer_size != dev->disk_bytes)
			return DI_IORETURN_BAD_ARGUMENT;
		if (req->shared_buffer_size > 0)
			max_bufs_per_cmd =
				((req->max_io_size + req->shared_buffer_size - 1U) /
				 req->shared_buffer_size) + req->num_extra_buffers;
		else
			max_bufs_per_cmd = req->num_extra_buffers;
		eff_max_io = req->max_io_size >= dev->block_size ?
			req->max_io_size :
			(u32)min_t(u64, dev->disk_bytes, (u64)SZ_4M);
	}

	if (max_bufs_per_cmd > 4096U)
		return DI_IORETURN_BAD_ARGUMENT;
	cmd_size = sizeof(struct di_device_command_hdr) +
		   (size_t)max_bufs_per_cmd * sizeof(struct di_device_buffer_desc);

	err = di_ensure_blk_major();
	if (err)
		return DI_IORETURN_ERROR;

	if (di_open_dev_dir(&dev_dir))
		return DI_IORETURN_ERROR;

	mutex_lock(&dev->lifecycle_lock);
	if (dev->terminated || dev->ejecting || dev->io_uc != uc) {
		kr = DI_IORETURN_NOT_OPEN;
		goto fail_unlock;
	}
	if (dev->prepared) {
		kr = DI_IORETURN_EXCLUSIVE_ACCESS;
		goto fail_unlock;
	}
	if (!dev->actual_queue_depth) {
		kr = DI_IORETURN_NOT_READY;
		goto fail_unlock;
	}
	for (u32 i = 0; i < dev->actual_queue_depth; i++) {
		if (!READ_ONCE(dev->ports[i])) {
			kr = DI_IORETURN_NOT_READY;
			goto fail_unlock;
		}
	}

	cmd_pool_bytes = (size_t)dev->actual_queue_depth * cmd_size;
	kr = di_pin_region(&dev->cmd_region, req->command_buffer_addr,
			   cmd_pool_bytes, true);
	if (kr != DI_IORETURN_SUCCESS)
		goto fail_unlock;

	if (!is_ram || (req->shared_buffers_addr && req->num_shared_buffers &&
			req->shared_buffer_size)) {
		u64 shared_bytes;

		if (check_mul_overflow((u64)req->num_shared_buffers,
				       (u64)req->shared_buffer_size, &shared_bytes)) {
			kr = DI_IORETURN_BAD_ARGUMENT;
			goto fail_unpin;
		}
		kr = di_pin_region(&dev->shared_region, req->shared_buffers_addr,
				   shared_bytes, true);
		if (kr != DI_IORETURN_SUCCESS)
			goto fail_unpin;
	}

	if (is_ram) {
		kr = di_pin_region(&dev->ram_region, req->ram_disk_buffer_addr,
				   req->ram_disk_buffer_size, true);
		if (kr != DI_IORETURN_SUCCESS && !eff_writable)
			kr = di_pin_region(&dev->ram_region,
					   req->ram_disk_buffer_addr,
					   req->ram_disk_buffer_size, false);
		if (kr != DI_IORETURN_SUCCESS)
			goto fail_unpin;
	}

	if (req->num_shared_buffers > 0) {
		buf_bitmap = bitmap_zalloc(req->num_shared_buffers,
					   GFP_KERNEL_ACCOUNT);
		if (!buf_bitmap) {
			kr = DI_IORETURN_NO_MEMORY;
			goto fail_unpin;
		}
	}
	if (max_bufs_per_cmd > 0) {
		slot_bufs = kcalloc((size_t)dev->actual_queue_depth *
				    max_bufs_per_cmd,
				    sizeof(*slot_bufs), GFP_KERNEL_ACCOUNT);
		if (!slot_bufs) {
			kr = DI_IORETURN_NO_MEMORY;
			goto fail_unpin;
		}
	}
	if (cache_len > 0) {
		cache_copy = kmemdup_nul(req->cache_url, cache_len,
					 GFP_KERNEL_ACCOUNT);
		if (!cache_copy) {
			kr = DI_IORETURN_NO_MEMORY;
			goto fail_unpin;
		}
	}

	scoped_guard(mutex, &di_global_lock)
		minor_slot = ida_alloc_max(&di_minor_ida,
					   (MINORMASK / DI_MINORS_PER_DISK),
					   GFP_KERNEL);
	if (minor_slot < 0) {
		kr = DI_IORETURN_NO_RESOURCES;
		goto fail_unpin;
	}
	bsd_unit = di_alloc_bsd_unit(&dev_dir);
	if (bsd_unit < 0) {
		kr = DI_IORETURN_NO_RESOURCES;
		goto fail_unpin;
	}

	dev->is_ram_disk = is_ram;
	dev->backing_mode = req->backing_mode;
	dev->connect_readonly = req->read_only != 0;
	dev->effective_writable = eff_writable;
	dev->feature_flags = req->feature_flags;
	dev->max_io_size = req->max_io_size;
	dev->shared_buffer_size = req->shared_buffer_size;
	dev->num_extra_buffers = req->num_extra_buffers;
	dev->ring_version = req->ring_version;
	dev->num_shared_buffers = req->num_shared_buffers;
	dev->max_buffers_per_cmd = max_bufs_per_cmd;
	dev->command_size = cmd_size;
	dev->buf_busy = buf_bitmap;
	buf_bitmap = NULL;
	dev->slot_buf_storage = slot_bufs;
	slot_bufs = NULL;
	for (u32 i = 0; i < dev->actual_queue_depth; i++)
		dev->slots[i].alloc_bufs = dev->slot_buf_storage ?
			&dev->slot_buf_storage[(size_t)i * max_bufs_per_cmd] : NULL;
	kfree(dev->cache_url);
	dev->cache_url = cache_copy;
	cache_copy = NULL;
	dev->minor_slot = minor_slot;
	minor_slot = -1;
	dev->bsd_unit = bsd_unit;
	bsd_unit = -1;
	dev->dev_dir = dev_dir;
	memset(&dev_dir, 0, sizeof(dev_dir));
	if (dev->daemon_tgid)
		put_pid(dev->daemon_tgid);
	dev->daemon_tgid = get_pid(task_tgid(current));

	/* Configure Linux blk-mq queue limits and allocate gendisk. */
	is_ssd = (dev->dev_char_flags & DI_DEV_CHAR_SOLID_STATE) || is_ram;
	lim.logical_block_size = dev->block_size;
	lim.physical_block_size = dev->block_size;
	lim.io_min = dev->block_size;
	lim.io_opt = eff_max_io;
	lim.max_hw_sectors = max_t(unsigned int, dev->block_size >> SECTOR_SHIFT,
				   eff_max_io >> SECTOR_SHIFT);
	lim.max_segment_size = req->shared_buffer_size ?: eff_max_io;
	lim.max_segments = max_t(unsigned short, 16,
				 (unsigned short)min_t(u32, max_bufs_per_cmd ?: 64U, 256U));
	lim.features = (is_ssd ? 0 : BLK_FEAT_ROTATIONAL) |
		       ((eff_writable && !is_ram) ? BLK_FEAT_WRITE_CACHE : 0);
	if (eff_writable && (is_ram || (req->feature_flags & DI_FEAT_UNMAP))) {
		lim.max_hw_discard_sectors = lim.max_hw_sectors;
		lim.discard_granularity = dev->block_size;
		if (is_ram)
			lim.max_write_zeroes_sectors = lim.max_hw_sectors;
	}

	memset(&dev->tag_set, 0, sizeof(dev->tag_set));
	err = blk_mq_alloc_sq_tag_set(&dev->tag_set, &di_mq_ops,
				      dev->actual_queue_depth,
				      BLK_MQ_F_BLOCKING |
				      BLK_MQ_F_NO_SCHED_BY_DEFAULT);
	if (err) {
		kr = err == -ENOMEM ? DI_IORETURN_NO_MEMORY : DI_IORETURN_ERROR;
		goto fail_dev_state;
	}
	dev->tag_set_allocated = true;
	dev->tag_set.timeout = 5 * HZ;

	disk = blk_mq_alloc_disk(&dev->tag_set, &lim, dev);
	if (IS_ERR(disk)) {
		kr = PTR_ERR(disk) == -ENOMEM ?
			DI_IORETURN_NO_MEMORY : DI_IORETURN_ERROR;
		disk = NULL;
		goto fail_tagset;
	}
	disk->major = READ_ONCE(di_blk_major);
	disk->first_minor = dev->minor_slot * DI_MINORS_PER_DISK;
	disk->minors = DI_MINORS_PER_DISK;
	disk->fops = &di_bdev_ops;
	disk->private_data = dev;
	disk->flags |= GENHD_FL_REMOVABLE | GENHD_FL_NO_PART;
	/* Clear NO_PART so GPT/MBR partition scanning is enabled on this disk. */
	disk->flags &= ~GENHD_FL_NO_PART;
	snprintf(disk->disk_name, sizeof(disk->disk_name), "didisk%d",
		 dev->minor_slot);
	set_capacity(disk, (sector_t)(dev->disk_bytes >> SECTOR_SHIFT));
	set_disk_ro(disk, !eff_writable);
	dev->disk = disk;

	if (is_ram) {
		err = add_disk(disk);
		if (err) {
			kr = DI_IORETURN_ERROR;
			goto fail_put_disk;
		}
		WRITE_ONCE(dev->gendisk_added, true);
		di_device_get(dev); /* Released by di_bdev_free_disk(). */

		err = di_publish_media_locked(dev);
		if (err) {
			kr = err == -ENOMEM ? DI_IORETURN_NO_MEMORY :
					      DI_IORETURN_ERROR;
			goto fail_del_disk;
		}
	}

	/* Mark device prepared, refresh properties, and complete creator handoff. */
	dev->prepared = true;
	(void)di_refresh_device_props_locked(dev);

	scoped_guard(mutex, &di_global_lock) {
		if (dev->creator_owner) {
			if (dev->creator_owner->latest_created == dev)
				dev->creator_owner->latest_created = NULL;
			list_del_init(&dev->creator_pending_node);
			dev->creator_owner = NULL;
		}
	}

	mutex_unlock(&dev->lifecycle_lock);
	if (!is_ram)
		di_schedule_activate(dev);
	return DI_IORETURN_SUCCESS;

fail_del_disk:
	dev->gendisk_deleted = true;
	del_gendisk(disk);
fail_put_disk:
	dev->disk = NULL;
	put_disk(disk);
fail_tagset:
	if (dev->tag_set_allocated) {
		blk_mq_free_tag_set(&dev->tag_set);
		dev->tag_set_allocated = false;
	}
fail_dev_state:
	kfree(dev->buf_busy);
	dev->buf_busy = NULL;
	kfree(dev->slot_buf_storage);
	dev->slot_buf_storage = NULL;
	for (u32 i = 0; i < DI_MAX_QUEUE_DEPTH; i++)
		dev->slots[i].alloc_bufs = NULL;
	if (dev->bsd_unit >= 1 && !dev->unit_released) {
		scoped_guard(mutex, &di_global_lock)
			ida_free(&di_bsd_unit_ida, dev->bsd_unit);
		dev->bsd_unit = -1;
	}
	if (dev->minor_slot >= 0) {
		scoped_guard(mutex, &di_global_lock)
			ida_free(&di_minor_ida, dev->minor_slot);
		dev->minor_slot = -1;
	}
	if (dev->dev_dir.dentry)
		path_put(&dev->dev_dir);
	memset(&dev->dev_dir, 0, sizeof(dev->dev_dir));
fail_unpin:
	if (bsd_unit >= 1) {
		scoped_guard(mutex, &di_global_lock)
			ida_free(&di_bsd_unit_ida, bsd_unit);
	}
	if (minor_slot >= 0) {
		scoped_guard(mutex, &di_global_lock)
			ida_free(&di_minor_ida, minor_slot);
	}
	kfree(cache_copy);
	kfree(slot_bufs);
	kfree(buf_bitmap);
	di_unpin_region(&dev->ram_region);
	di_unpin_region(&dev->shared_region);
	di_unpin_region(&dev->cmd_region);
fail_unlock:
	mutex_unlock(&dev->lifecycle_lock);
	if (dev_dir.dentry)
		path_put(&dev_dir);
	return kr;
}

static u32 di_io_complete_command(struct di_user_client *uc,
				  u64 slot_index, u64 status)
{
	struct di_device *dev = uc->device;
	struct request *rq = NULL;
	struct completion *ctrl_done = NULL;
	int *ctrl_status = NULL;
	bool is_sync = false, copy_ok = true;
	u16 op_code = 0, sidx;
	u64 orig_start = 0, orig_size = 0;
	unsigned long flags;

	if (!dev || READ_ONCE(dev->io_closed))
		return DI_IORETURN_NOT_OPEN;
	if (slot_index >= READ_ONCE(dev->actual_queue_depth))
		return DI_IORETURN_BAD_ARGUMENT;
	sidx = (u16)slot_index;

	spin_lock_irqsave(&dev->ring_lock, flags);
	if (!dev->slots[sidx].in_flight) {
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		return DI_IORETURN_BAD_ARGUMENT;
	}
	is_sync = dev->slots[sidx].is_sync_ctrl;
	op_code = dev->slots[sidx].op_code;
	orig_start = dev->slots[sidx].orig_start;
	orig_size = dev->slots[sidx].orig_size;
	rq = dev->slots[sidx].rq;
	ctrl_done = dev->slots[sidx].ctrl_done;
	ctrl_status = dev->slots[sidx].ctrl_status;
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	/*
	 * Copy READ data out of shared buffers BEFORE releasing slot sidx and
	 * its shared buffer indices back to the free pool.
	 */
	if (!is_sync && rq && status == 0 && op_code == DI_OP_READ)
		copy_ok = di_complete_read_copyout(dev, sidx, rq,
						   orig_start, orig_size);

	spin_lock_irqsave(&dev->ring_lock, flags);
	if (!dev->slots[sidx].in_flight) {
		/* Concurrently aborted during daemon teardown. */
		spin_unlock_irqrestore(&dev->ring_lock, flags);
		return DI_IORETURN_SUCCESS;
	}
	/* Re-read ctrl pointers under lock in case waiter was interrupted. */
	ctrl_done = dev->slots[sidx].ctrl_done;
	ctrl_status = dev->slots[sidx].ctrl_status;
	if (is_sync && ctrl_status)
		*ctrl_status = di_darwin_errno_to_linux(status);
	di_free_slot_locked(dev, sidx);
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	if (is_sync) {
		if (ctrl_done)
			complete(ctrl_done);
	} else if (rq) {
		blk_status_t bsts = !copy_ok ? BLK_STS_IOERR :
				    di_darwin_errno_to_blk_status(status);
		if (bsts == BLK_STS_OK &&
		    (op_code == DI_OP_READ || op_code == DI_OP_WRITE))
			di_record_io_stats(dev, orig_size,
					   op_code == DI_OP_WRITE);
		blk_mq_end_request(rq, bsts);
	}

	wake_up(&dev->ring_wq);
	spin_lock_irqsave(&dev->ring_lock, flags);
	if (dev->disk && !dev->gendisk_deleted)
		blk_mq_start_stopped_hw_queues(dev->disk->queue, true);
	spin_unlock_irqrestore(&dev->ring_lock, flags);
	return DI_IORETURN_SUCCESS;
}

static u32 di_io_fetch_requests_stat(struct di_user_client *uc,
				     void *struct_out, u32 *struct_out_size)
{
	struct di_device *dev = uc->device;
	struct di_requests_stats_array *stats;
	unsigned long flags;
	u32 cnt = 0;

	if (!struct_out || !struct_out_size ||
	    *struct_out_size < sizeof(*stats))
		return DI_IORETURN_BAD_ARGUMENT;

	stats = kzalloc(sizeof(*stats), GFP_KERNEL_ACCOUNT);
	if (!stats)
		return DI_IORETURN_NO_MEMORY;

	spin_lock_irqsave(&dev->ring_lock, flags);
	for (u32 i = 0; i < dev->actual_queue_depth && cnt < DI_MAX_QUEUE_DEPTH; i++) {
		const struct di_cmd_slot *slot = &dev->slots[i];

		if (!slot->in_flight)
			continue;
		stats->entries[cnt++] = (struct di_request_stat) {
			.index = i,
			.cmd = slot->op_code,
			.padding = 0,
			.offset = 0,
			.absolute_offset = slot->orig_start,
			.size = slot->orig_size,
			.total_size = slot->total_size,
		};
	}
	spin_unlock_irqrestore(&dev->ring_lock, flags);

	stats->count = cnt;
	memcpy(struct_out, stats, sizeof(*stats));
	*struct_out_size = sizeof(*stats);
	kfree(stats);
	return DI_IORETURN_SUCCESS;
}

/*
 * Unified externalMethod dispatcher for both UserClients.
 */
u32 macho_diskimage_client_method(struct macho_endpoint *endpoint,
				  u32 selector,
				  const u64 *scalar_in, u32 scalar_in_count,
				  const void *struct_in, u32 struct_in_size,
				  u64 *scalar_out, u32 *scalar_out_count,
				  void *struct_out, u32 *struct_out_size)
{
	struct di_user_client *uc;
	u32 sc_out_cap = scalar_out_count ? *scalar_out_count : 0;
	u32 st_out_cap = struct_out_size ? *struct_out_size : 0;

	if (!macho_diskimage_is_client(endpoint))
		return DI_IORETURN_BAD_ARGUMENT;
	uc = endpoint->kobject;
	if (atomic_read(&uc->closed))
		return DI_IORETURN_NOT_OPEN;

	if (uc->kind == DI_UC_CREATOR) {
		switch (selector) {
		case 0:
			if (scalar_in_count != 0 ||
			    struct_in_size != sizeof(struct di_create_device_in) ||
			    sc_out_cap != 0 ||
			    st_out_cap != sizeof(struct di_create_device_out))
				return DI_IORETURN_BAD_ARGUMENT;
			return di_creator_create_device(uc, struct_in,
							struct_in_size,
							struct_out,
							struct_out_size);
		case 1:
			if (scalar_in_count != 0 ||
			    struct_in_size != sizeof(struct di_set_quarantine_in) ||
			    sc_out_cap != 0 || st_out_cap != 0)
				return DI_IORETURN_BAD_ARGUMENT;
			return di_creator_set_quarantine(uc, struct_in,
							 struct_in_size);
		default:
			return DI_IORETURN_UNSUPPORTED;
		}
	}

	if (uc->kind == DI_UC_IO) {
		switch (selector) {
		case 0:
			if (scalar_in_count != 0 ||
			    struct_in_size != sizeof(struct di_driver_connect_in) ||
			    sc_out_cap != 0 || st_out_cap != 0)
				return DI_IORETURN_BAD_ARGUMENT;
			return di_io_driver_connect(uc, struct_in, struct_in_size);
		case 1:
			if (scalar_in_count != 2 || !scalar_in ||
			    struct_in_size != 0 ||
			    sc_out_cap != 0 || st_out_cap != 0)
				return DI_IORETURN_BAD_ARGUMENT;
			return di_io_complete_command(uc, scalar_in[0],
						      scalar_in[1]);
		case 2:
			if (scalar_in_count != 1 || !scalar_in ||
			    struct_in_size != 0 ||
			    sc_out_cap != 1 || !scalar_out || st_out_cap != 0)
				return DI_IORETURN_BAD_ARGUMENT;
			*scalar_out_count = 1;
			return di_io_allocate_ports(uc, scalar_in[0],
						    &scalar_out[0]);
		case 3:
			if (scalar_in_count != 0 || struct_in_size != 0 ||
			    sc_out_cap != 2 || !scalar_out || st_out_cap != 0)
				return DI_IORETURN_BAD_ARGUMENT;
			scalar_out[0] = 0;
			scalar_out[1] = 0;
			*scalar_out_count = 2;
			return DI_IORETURN_SUCCESS;
		case 4:
			if (scalar_in_count != 0 || struct_in_size != 0 ||
			    sc_out_cap != 0 ||
			    st_out_cap != sizeof(struct di_requests_stats_array))
				return DI_IORETURN_BAD_ARGUMENT;
			return di_io_fetch_requests_stat(uc, struct_out,
							 struct_out_size);
		default:
			return DI_IORETURN_UNSUPPORTED;
		}
	}

	return DI_IORETURN_UNSUPPORTED;
}

/*
 * Complete MIG RPC handler for DIDeviceCreatorUserClient & DIDeviceIOUserClient
 * endpoints (MIG_IO_CONNECT_METHOD, MIG_IO_SET_NOTIFICATION_PORT,
 * MIG_IO_CLOSE, MIG_IO_CONNECT_GET_SERVICE).
 */
static int di_rpc_connect_method(struct macho_ipc *ipc,
				 const struct macho_rpc *rpc,
				 const struct macho_msg_header *header,
				 struct macho_endpoint *client_ep)
{
	const size_t suffix_size = sizeof(struct di_mig_method_tail) - sizeof(u32);
	struct di_mig_method_head head;
	struct di_mig_method_tail tail;
	u64 scalars_in[16] = {}, scalars_out[16] = {};
	void *in_buf __free(kvfree) = NULL;
	void *out_buf __free(kvfree) = NULL;
	struct di_mig_method_reply *reply __free(kfree) = NULL;
	size_t prefix_size, scalar_bytes, inband_off, reply_size;
	u32 struct_in_size, struct_out_size, scalar_out_count, inband_out;
	u32 kr;
	u8 *end;

	if (header->size < sizeof(head) + sizeof(tail))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &head, sizeof(head)) ||
	    memcmp(head.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (head.scalar_count > ARRAY_SIZE(scalars_in))
		return macho_rpc_error(ipc, rpc, header->id,
				       DI_IORETURN_BAD_ARGUMENT);

	prefix_size = sizeof(head);
	scalar_bytes = (size_t)head.scalar_count * sizeof(u64);
	inband_off = prefix_size + scalar_bytes + sizeof(u32);
	if (header->size < inband_off + suffix_size)
		return MACH_SEND_INVALID_HEADER;

	if (macho_rpc_read(rpc, prefix_size, scalars_in, scalar_bytes) ||
	    macho_rpc_read(rpc, inband_off - sizeof(u32), &tail.input_size,
			   sizeof(u32)) ||
	    macho_rpc_read(rpc, header->size - suffix_size,
			   (u8 *)&tail + sizeof(u32), suffix_size))
		return MACH_SEND_INVALID_DATA;

	if (tail.input_size > DI_IO_STRUCT_INBAND_MAX ||
	    header->size != inband_off + ALIGN(tail.input_size, sizeof(u32)) +
			    suffix_size)
		return MACH_SEND_INVALID_HEADER;
	if (tail.output_count > ARRAY_SIZE(scalars_out) ||
	    tail.output_size > DI_IO_STRUCT_INBAND_MAX ||
	    tail.ool_input_size > DI_IO_OOL_INPUT_MAX ||
	    tail.ool_output_size > DI_IO_OOL_INPUT_MAX ||
	    (!!tail.ool_input != !!tail.ool_input_size) ||
	    (!!tail.ool_output != !!tail.ool_output_size) ||
	    (tail.input_size && tail.ool_input) ||
	    (tail.output_size && tail.ool_output))
		return macho_rpc_error(ipc, rpc, header->id,
				       DI_IORETURN_BAD_ARGUMENT);

	struct_in_size = (u32)(tail.ool_input_size ?: tail.input_size);
	struct_out_size = (u32)(tail.ool_output_size ?: tail.output_size);
	scalar_out_count = tail.output_count;

	if (tail.ool_output &&
	    !access_ok(u64_to_user_ptr(tail.ool_output), struct_out_size))
		return macho_rpc_error(ipc, rpc, header->id,
				       DI_IORETURN_VM_ERROR);

	if (struct_in_size) {
		if (tail.ool_input) {
			in_buf = vmemdup_user(u64_to_user_ptr(tail.ool_input),
					      struct_in_size);
			if (IS_ERR(in_buf)) {
				long perr = PTR_ERR(in_buf);

				in_buf = NULL;
				return macho_rpc_error(ipc, rpc, header->id,
					perr == -EFAULT ? DI_IORETURN_VM_ERROR :
							  DI_IORETURN_NO_MEMORY);
			}
		} else {
			in_buf = kvmalloc(struct_in_size, GFP_KERNEL_ACCOUNT);
			if (!in_buf)
				return macho_rpc_error(ipc, rpc, header->id,
						       DI_IORETURN_NO_MEMORY);
			if (macho_rpc_read(rpc, inband_off, in_buf,
					   struct_in_size))
				return macho_rpc_error(ipc, rpc, header->id,
						       DI_IORETURN_VM_ERROR);
		}
	}

	if (struct_out_size) {
		out_buf = kvzalloc(struct_out_size, GFP_KERNEL_ACCOUNT);
		if (!out_buf)
			return macho_rpc_error(ipc, rpc, header->id,
					       DI_IORETURN_NO_MEMORY);
	}

	kr = macho_diskimage_client_method(client_ep, head.selector,
					   scalars_in, head.scalar_count,
					   in_buf, struct_in_size,
					   scalars_out, &scalar_out_count,
					   out_buf, &struct_out_size);
	if (kr != DI_IORETURN_SUCCESS)
		return macho_rpc_error(ipc, rpc, header->id, kr);

	if (tail.ool_output && struct_out_size &&
	    copy_to_user(u64_to_user_ptr(tail.ool_output), out_buf,
			 struct_out_size))
		return macho_rpc_error(ipc, rpc, header->id,
				       DI_IORETURN_VM_ERROR);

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

static int di_rpc_set_notification_port(struct macho_ipc *ipc,
					const struct macho_rpc *rpc,
					u32 size,
					struct macho_endpoint *client_ep)
{
	struct {
		struct macho_port_reply port;
		u8 ndr[8];
		u32 type;
		u64 reference;
	} __packed req;
	struct macho_endpoint *wake = NULL;
	struct macho_ipc_port *port;
	u8 disp;
	u32 kr;

	if (size != sizeof(req))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &req, sizeof(req)) ||
	    memcmp(req.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	disp = req.port.descriptor.disposition;
	if (req.port.count != 1 ||
	    req.port.descriptor.type != MACH_MSG_PORT_DESCRIPTOR ||
	    (disp != MACH_MSG_TYPE_MAKE_SEND && disp != MACH_MSG_TYPE_COPY_SEND))
		return MACH_SEND_INVALID_HEADER;

	if (req.port.descriptor.name) {
		scoped_guard(mutex, &ipc->lock) {
			port = macho_port_find(ipc, req.port.descriptor.name);
			if (disp == MACH_MSG_TYPE_MAKE_SEND) {
				if (!port || !port->receive || !port->endpoint ||
				    port->special_reply || port->timer ||
				    port->endpoint->reply_port)
					return MACH_SEND_INVALID_RIGHT;
				wake = macho_make_send_hold(port->endpoint);
			} else {
				if (!port || !port->refs || port->send_once ||
				    !port->endpoint)
					return MACH_SEND_INVALID_RIGHT;
				wake = macho_send_hold(port->endpoint);
			}
		}
		if (!wake)
			return MACH_SEND_INVALID_RIGHT;
	}

	kr = macho_diskimage_client_set_notification_port(client_ep, req.type,
							  wake, req.reference);
	return macho_rpc_error(ipc, rpc, MIG_IO_SET_NOTIFICATION_PORT, kr);
}

int macho_diskimage_client_rpc(struct macho_ipc *ipc,
			       const struct macho_rpc *rpc,
			       const struct macho_msg_header *header)
{
	struct macho_endpoint *client_ep = NULL;

	scoped_guard(mutex, &ipc->lock) {
		if (rpc->destination && rpc->destination->endpoint &&
		    macho_diskimage_is_client(rpc->destination->endpoint))
			client_ep = macho_send_hold(rpc->destination->endpoint);
	}
	if (!client_ep)
		return MACH_SEND_INVALID_DEST;

	switch (header->id) {
	case MIG_IO_CONNECT_METHOD: {
		int ret = di_rpc_connect_method(ipc, rpc, header, client_ep);

		macho_send_drop(client_ep);
		return ret;
	}
	case MIG_IO_SET_NOTIFICATION_PORT: {
		int ret = di_rpc_set_notification_port(ipc, rpc, header->size,
						       client_ep);

		macho_send_drop(client_ep);
		return ret;
	}
	case MIG_IO_CLOSE: {
		u32 kr;

		if (header->size != sizeof(*header)) {
			macho_send_drop(client_ep);
			return MACH_SEND_INVALID_HEADER;
		}
		kr = macho_diskimage_client_close(client_ep);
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
		svc = macho_diskimage_client_get_service(client_ep);
		macho_send_drop(client_ep);
		if (!svc)
			return macho_rpc_error(ipc, rpc, header->id,
					       DI_IORETURN_NOT_OPEN);
		reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
				       MACHO_PORT_IO_SERVICE,
				       (unsigned long)svc);
	}
	default:
		macho_send_drop(client_ep);
		return macho_rpc_error(ipc, rpc, header->id,
				       DI_IORETURN_UNSUPPORTED);
	}
}

/*
 * Block Device <sys/disk.h> Ioctl & Raw /dev/rdiskN* Alignment Enforcement.
 */
static bool di_disk_has_mounted_holder(struct gendisk *disk)
{
	struct block_device *part;
	unsigned long idx;
	bool mounted = false;

	if (!disk)
		return false;
	if (READ_ONCE(disk->part0->bd_holder))
		return true;
	rcu_read_lock();
	xa_for_each_start(&disk->part_tbl, idx, part, 1) {
		if (READ_ONCE(part->bd_holder)) {
			mounted = true;
			break;
		}
	}
	rcu_read_unlock();
	return mounted;
}

static long di_ioctl_unmap(struct file *file, struct block_device *bdev,
			   struct di_device *dev, void __user *argp)
{
	struct di_dk_unmap req;
	struct di_dk_extent *exts = NULL;
	u64 slice_base = (u64)bdev->bd_start_sect << SECTOR_SHIFT;
	u64 media_bytes = bdev_nr_bytes(bdev);
	u32 max_per_cmd;
	long ret = 0;

	if (!(file->f_mode & FMODE_WRITE))
		return -EBADF;
	if (!dev->effective_writable)
		return -EROFS;
	if (!dev->is_ram_disk && !(dev->feature_flags & DI_FEAT_UNMAP))
		return -ENOTSUPP; /* Translates to Darwin ENOTSUP (45). */

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.extents_count == 0)
		return 0;
	if (!req.extents || req.extents_count > (1U << 18))
		return -EINVAL;

	exts = kvmalloc_array(req.extents_count, sizeof(*exts),
			      GFP_KERNEL_ACCOUNT);
	if (!exts)
		return -ENOMEM;
	if (copy_from_user(exts, u64_to_user_ptr(req.extents),
			   (size_t)req.extents_count * sizeof(*exts))) {
		kvfree(exts);
		return -EFAULT;
	}

	for (u32 i = 0; i < req.extents_count; i++) {
		u64 end;

		if ((exts[i].offset & (dev->block_size - 1U)) ||
		    (exts[i].length & (dev->block_size - 1U)) ||
		    check_add_overflow(exts[i].offset, exts[i].length, &end) ||
		    end > media_bytes) {
			kvfree(exts);
			return -EINVAL;
		}
		exts[i].offset += slice_base;
		if (di_offset_touches_header(dev, exts[i].offset) && exts[i].length)
			WRITE_ONCE(dev->header_dirty, true);
	}

	/* Invalidate cached pages over the unmapped range. */
	sync_blockdev(bdev);
	invalidate_bdev(bdev);

	if (dev->is_ram_disk) {
		for (u32 i = 0; i < req.extents_count; i++) {
			if (exts[i].length &&
			    !di_region_zero(&dev->ram_region, exts[i].offset,
					    exts[i].length)) {
				ret = -EIO;
				break;
			}
		}
		kvfree(exts);
		return ret;
	}

	max_per_cmd = max_t(u32, 1U,
		((u32)min_t(u32, dev->max_buffers_per_cmd,
			    dev->num_shared_buffers) *
		 dev->shared_buffer_size) / (u32)sizeof(struct di_dk_extent));

	for (u32 pos = 0; pos < req.extents_count; ) {
		u32 batch = min_t(u32, req.extents_count - pos, max_per_cmd);

		ret = di_submit_sync_command(dev, DI_OP_UNMAP, &exts[pos],
					     (size_t)batch * sizeof(*exts), 0);
		if (ret)
			break;
		pos += batch;
	}
	kvfree(exts);
	return ret;
}

static long di_ioctl_eject(struct block_device *bdev, struct di_device *dev)
{
	if (!READ_ONCE(dev->terminated) && dev->effective_writable)
		macho_apfs_flush_device_stores(dev->entry_id);

	scoped_guard(mutex, &dev->lifecycle_lock) {
		if (dev->terminated)
			return 0;
		if (di_disk_has_mounted_holder(bdev->bd_disk))
			return -EBUSY;
		WRITE_ONCE(dev->ejecting, true);
	}

	di_cancel_activate(dev);
	di_cancel_rescan(dev);
	di_cancel_stats(dev);

	guard(mutex)(&dev->lifecycle_lock);
	if (dev->terminated)
		return 0;
	if (dev->disk && disk_live(dev->disk) && dev->effective_writable &&
	    !READ_ONCE(dev->io_closed))
		sync_blockdev(dev->disk->part0);

	/*
	 * Notify diskimagesiod with op_code = 5 (EJECT) so it flushes its
	 * backing store cleanly before we tear down the device stack.
	 */
	if (!READ_ONCE(dev->io_closed))
		(void)di_submit_sync_command(dev, DI_OP_EJECT, NULL, 0, 5 * HZ);

	di_teardown_device_locked(dev);
	return 0;
}

long macho_diskimage_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg, bool *handled)
{
	void __user *argp = (void __user *)arg;
	struct block_device *bdev;
	struct di_device *dev;
	u64 eff_max_io, eff_seg_sz, max_segs, total_bytes, slice_base;
	u32 block_size, features;
	bool is_ssd;

	if (handled)
		*handled = false;
	if (!file || !S_ISBLK(file_inode(file)->i_mode))
		return -ENOTTY;

	bdev = I_BDEV(file->f_mapping->host);
	if (!macho_diskimage_is_bdev(bdev))
		return -ENOTTY;

	if (handled)
		*handled = true;

	dev = bdev->bd_disk->private_data;
	if (!dev || READ_ONCE(dev->terminated))
		return -ENXIO;
	if (READ_ONCE(dev->ejecting) && cmd != DARWIN_DKIOCEJECT)
		return -ENXIO;

	block_size = dev->block_size;
	total_bytes = bdev_nr_bytes(bdev);
	slice_base = (u64)bdev->bd_start_sect << SECTOR_SHIFT;
	eff_max_io = dev->max_io_size ?: dev->disk_bytes;
	eff_seg_sz = dev->shared_buffer_size ?: eff_max_io;
	max_segs = eff_seg_sz ? DIV_ROUND_UP_ULL(eff_max_io, eff_seg_sz) : 1ULL;
	is_ssd = (dev->dev_char_flags & DI_DEV_CHAR_SOLID_STATE) ||
		 dev->is_ram_disk;
	features = ((dev->feature_flags & DI_FEAT_BARRIER) ?
		    DARWIN_DK_FEATURE_BARRIER : 0U) |
		   ((dev->effective_writable &&
		     (dev->is_ram_disk ||
		      (dev->feature_flags & DI_FEAT_UNMAP))) ?
		    DARWIN_DK_FEATURE_UNMAP : 0U);

	switch (cmd) {
	case DARWIN_DKIOCGETBLOCKSIZE:
	case DARWIN_DKIOCGETPHYSICALBLOCKSIZE:
		return put_user(block_size, (u32 __user *)argp);
	case DARWIN_DKIOCGETBLOCKCOUNT:
		return put_user(total_bytes / block_size, (u64 __user *)argp);
	case DARWIN_DKIOCGETBASE:
		return put_user(slice_base, (u64 __user *)argp);
	case DARWIN_DKIOCISWRITABLE:
		return put_user((u32)dev->effective_writable, (u32 __user *)argp);
	case DARWIN_DKIOCISFORMATTED:
		return put_user(1U, (u32 __user *)argp);
	case DARWIN_DKIOCISVIRTUAL:
		return put_user(1U, (u32 __user *)argp);
	case DARWIN_DKIOCGETBSDUNIT:
		return put_user((u32)max(0, dev->bsd_unit), (u32 __user *)argp);
	case DARWIN_DKIOCGETLOCATION:
		return put_user(dev->interconnect_location == DI_LOC_EXTERNAL ?
				DARWIN_DK_LOCATION_EXTERNAL : 0ULL,
				(u64 __user *)argp);
	case DARWIN_DKIOCGETFEATURES:
		return put_user(features, (u32 __user *)argp);
	case DARWIN_DKIOCGETCOMMANDPOOLSIZE:
		return put_user(max_t(u32, 1U, dev->actual_queue_depth),
				(u32 __user *)argp);
	case DARWIN_DKIOCGETMAXBYTECOUNTREAD:
	case DARWIN_DKIOCGETMAXBYTECOUNTWRITE:
		return put_user(eff_max_io, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXBLOCKCOUNTREAD:
	case DARWIN_DKIOCGETMAXBLOCKCOUNTWRITE:
		return put_user(eff_max_io / block_size, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTCOUNTREAD:
	case DARWIN_DKIOCGETMAXSEGMENTCOUNTWRITE:
		return put_user(max_segs, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTBYTECOUNTREAD:
	case DARWIN_DKIOCGETMAXSEGMENTBYTECOUNTWRITE:
		return put_user(eff_seg_sz, (u64 __user *)argp);
	case DARWIN_DKIOCGETMINSEGMENTALIGNMENT:
		return put_user(1ULL, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTBITS:
		return put_user(64ULL, (u64 __user *)argp);
	case DARWIN_DKIOCISSOLIDSTATE:
		return put_user((u32)is_ssd, (u32 __user *)argp);
	case DARWIN_DKIOCREQUESTIDLE:
		return 0;
	case DARWIN_DKIOCGETFORMATCAPACITIES: {
		struct {
			u64 capacities;
			u32 count, reserved;
		} req;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.reserved)
			return -EINVAL;
		if (req.count) {
			struct {
				u64 block_count;
				u32 block_size, reserved;
			} cap = {
				.block_count = total_bytes / block_size,
				.block_size = block_size,
			};

			if (!req.capacities)
				return -EINVAL;
			if (copy_to_user(u64_to_user_ptr(req.capacities),
					 &cap, sizeof(cap)))
				return -EFAULT;
		}
		req.count = 1;
		return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
	}
	case DARWIN_DKIOCGETPROVISIONSTATUS: {
		struct {
			u64 offset, length, options;
			u32 reserved, count;
			u64 extents;
		} req;
		u64 len, end;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.options || req.offset > total_bytes)
			return -EINVAL;
		len = req.length ?: (total_bytes - req.offset);
		if (check_add_overflow(req.offset, len, &end) ||
		    end > total_bytes)
			return -EINVAL;
		if (req.count) {
			struct {
				u64 offset, length;
				u8 type, reserved[7];
			} ext = {
				.offset = req.offset,
				.length = len,
			};

			if (!req.extents)
				return -EINVAL;
			if (copy_to_user(u64_to_user_ptr(req.extents),
					 &ext, sizeof(ext)))
				return -EFAULT;
			req.count = 1;
		}
		return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
	}
	case DARWIN_DKIOCSYNCHRONIZECACHE: {
		int err = sync_blockdev(bdev);

		if (err)
			return err;
		if (!dev->is_ram_disk && dev->effective_writable)
			err = di_submit_sync_command(dev, DI_OP_FLUSH,
						     NULL, 0, 0);
		if (!err && xchg(&dev->header_dirty, false) &&
		    disk_live(bdev->bd_disk)) {
			disk_scan_partitions(bdev->bd_disk, BLK_OPEN_READ);
			scoped_guard(mutex, &dev->lifecycle_lock)
				di_sync_partitions_locked(dev);
		}
		return err;
	}
	case DARWIN_DKIOCSYNCHRONIZE: {
		struct di_dk_synchronize req;
		u16 op_code;
		int err;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.reserved)
			return -EINVAL;
		err = sync_blockdev(bdev);
		if (err)
			return err;
		if (!dev->is_ram_disk && dev->effective_writable) {
			if ((req.options & DARWIN_DK_SYNCHRONIZE_OPTION_BARRIER) &&
			    (dev->feature_flags & DI_FEAT_BARRIER))
				op_code = DI_OP_BARRIER;
			else
				op_code = DI_OP_FLUSH;
			err = di_submit_sync_command(dev, op_code, NULL, 0, 0);
		}
		if (!err && xchg(&dev->header_dirty, false) &&
		    disk_live(bdev->bd_disk)) {
			disk_scan_partitions(bdev->bd_disk, BLK_OPEN_READ);
			scoped_guard(mutex, &dev->lifecycle_lock)
				di_sync_partitions_locked(dev);
		}
		return err;
	}
	case DARWIN_DKIOCUNMAP:
		return di_ioctl_unmap(file, bdev, dev, argp);
	case DARWIN_DKIOCEJECT: {
		struct di_device *held = di_device_get(dev);
		long ret = di_ioctl_eject(bdev, held);

		di_device_put(held);
		return ret;
	}
	default:
		return -ENOTTY;
	}
}

atomic_t macho_diskimage_live_count = ATOMIC_INIT(0);

ssize_t macho_diskimage_check_raw_rw(struct file *file, loff_t pos,
				     size_t count, bool write)
{
	struct block_device *bdev;
	struct di_device *dev;
	struct dentry *dentry;
	u32 mask;

	if (likely(!macho_diskimage_has_devices()))
		return 0;
	if (!file || !S_ISBLK(file_inode(file)->i_mode))
		return 0;
	bdev = I_BDEV(file->f_mapping->host);
	if (!macho_diskimage_is_bdev(bdev))
		return 0;

	dev = bdev->bd_disk->private_data;
	if (!dev || READ_ONCE(dev->ejecting) || READ_ONCE(dev->terminated) ||
	    READ_ONCE(dev->io_closed))
		return -ENXIO;
	if (write && !dev->effective_writable)
		return -EROFS;

	dentry = file->f_path.dentry;
	if (!dentry || !macho_is_raw_disk_name(dentry->d_name.name,
					       dentry->d_name.len))
		return 0;

	mask = dev->block_size - 1U;
	if (pos < 0 || ((u64)pos & mask) || (count & mask))
		return -EINVAL;
	return 0;
}
