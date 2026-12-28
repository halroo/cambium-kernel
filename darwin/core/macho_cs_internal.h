/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Internal unified per-inode Mach-O code-signature slice cache and fast
 * zero-copy folio SHA-256 page verification shared by binfmt_macho.c and
 * macho_lwcr.c.
 *
 * Cached slice records store ONLY immutable file-content & cryptographic
 * verification facts. Dynamic mount/path/chroot/xattr provenance, live trust
 * cache membership, spawn launch_type, and LWCR constraints are evaluated
 * per-call in O(1).
 */
#ifndef _DARWIN_CORE_MACHO_CS_INTERNAL_H
#define _DARWIN_CORE_MACHO_CS_INTERNAL_H

#include <linux/fs.h>
#include <linux/macho_fs.h>
#include <linux/macho_lwcr.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/time64.h>
#include <linux/types.h>

#define MACHO_CS_HASH_SHA1		1U
#define MACHO_CS_HASH_SHA256		2U
#define MACHO_CS_HASH_SHA256_TRUNC	3U
#define MACHO_CS_HASH_SHA384		4U

/* XNU csops() operation numbers (bsd/sys/codesign.h) */
#define MACHO_CS_OP_STATUS		0U
#define MACHO_CS_OP_MARKINVALID		1U
#define MACHO_CS_OP_MARKHARD		2U
#define MACHO_CS_OP_MARKKILL		3U
#define MACHO_CS_OP_CDHASH		5U
#define MACHO_CS_OP_PIDOFFSET		6U
#define MACHO_CS_OP_XML			7U
#define MACHO_CS_OP_MARKRESTRICT	8U
#define MACHO_CS_OP_SET_STATUS		9U
#define MACHO_CS_OP_BLOB		10U
#define MACHO_CS_OP_IDENTITY		11U
#define MACHO_CS_OP_CLEARINSTALLER	12U
#define MACHO_CS_OP_TEAMID		14U
#define MACHO_CS_OP_CLEAR_LV		15U
#define MACHO_CS_OP_DER			16U
#define MACHO_CS_OP_VALIDATION_CATEGORY	17U

/* Additional XNU CS_* exec-inheritance & status bits (osfmk/kern/cs_blobs.h) */
#define MACHO_AMFI_CS_EXEC_SET_HARD		0x00100000U
#define MACHO_AMFI_CS_EXEC_SET_KILL		0x00200000U
#define MACHO_AMFI_CS_EXEC_SET_ENFORCEMENT	0x00400000U
#define MACHO_AMFI_CS_EXEC_INHERIT_SIP		0x00800000U
#define MACHO_AMFI_CS_KILLED			0x01000000U

#define MACHO_AMFI_CS_SET_STATUS_MASK \
	(MACHO_AMFI_CS_HARD | MACHO_AMFI_CS_EXEC_SET_HARD | \
	 MACHO_AMFI_CS_KILL | MACHO_AMFI_CS_EXEC_SET_KILL | \
	 MACHO_AMFI_CS_RESTRICT | MACHO_AMFI_CS_CHECK_EXPIRATION | \
	 MACHO_AMFI_CS_REQUIRE_LV | \
	 MACHO_AMFI_CS_ENFORCEMENT | MACHO_AMFI_CS_EXEC_SET_ENFORCEMENT)

/* Indices into macho_inode_cs_slice::amfi_constraints[] (slots 8..11) */
enum macho_amfi_constraint_idx {
	MACHO_AMFI_CONSTR_SELF		= 0, /* CSSLOT 8 */
	MACHO_AMFI_CONSTR_PARENT	= 1, /* CSSLOT 9 */
	MACHO_AMFI_CONSTR_RESPONSIBLE	= 2, /* CSSLOT 10 */
	MACHO_AMFI_CONSTR_LIBRARY	= 3, /* CSSLOT 11 */
	MACHO_AMFI_CONSTR_COUNT		= 4,
};

struct macho_slice {
	loff_t start, size;
};

struct macho_parsed_slice_hint {
	struct macho_slice slice;
	u32 filetype;
	u32 macho_platform;
	u32 macho_sdk;
	u32 sig_offset;
	u32 sig_size;
	bool header_reserved;
	bool header_cmds_bounds_ok;
	bool lc_walk_ok;
	bool has_signing_metadata;
	bool saw_lc_code_sig;
};

enum macho_cs_plat_state {
	MACHO_CS_PLAT_ENOEXEC = 0,
	MACHO_CS_PLAT_UNTRUSTED,
	MACHO_CS_PLAT_BAD_PAGES,
	MACHO_CS_PLAT_VERIFIED,
};

struct macho_inode_cs_slice {
	struct macho_inode_cs_slice __rcu *next;
	struct macho_slice slice;
	u32 filetype;
	u32 macho_platform;
	u32 macho_sdk;
	u32 sig_offset;
	u32 sig_size;

	/* Load-command structural facts */
	bool header_reserved;
	bool header_cmds_bounds_ok;
	bool lc_walk_ok;
	bool has_signing_metadata;
	bool saw_lc_code_sig;
	bool has_code_sig;

	/* Platform / Recovery / csops facts */
	u32 trustcache_gen;
	u32 categories_mask;
	u32 verified_entitlements;
	enum macho_recovery_service_role service_receiver;
	enum macho_cs_plat_state platform_state;
	bool bad_der_slot7;
	bool verified_der_slot7;
	bool empty_entitlements_slots;
	bool cd_restricted;
	bool has_launch_constraint_any;
	bool constraint_hash_ok;
	bool has_meta_cdhash;
	u8 valid_constraint_slot;
	u8 cdhash[20];
	u8 meta_cdhash[20];
	int meta_cdhash_err;
	int der_err;
	int xml_err;
	u32 der_len;
	u32 xml_len;
	u8 *der_blob;
	u8 *xml_blob;
	char *signing_id;
	char *team_id;

	/* Non-verity module (F_ADDFILESIGS / F_ADDFILESIGS_RETURN) facts */
	bool module_inspected;
	int module_err;
	u64 module_covered;

	/* Detached signature (F_ADDSIGS) cached on inode until write/mtime change */
	bool has_detached_sig;
	u32 detached_sig_size;
	u8 *detached_sig;

	/* AMFI / LWCR verified immutable signature facts */
	bool amfi_inspected;
	bool amfi_is_signed;
	bool amfi_has_cms;
	bool amfi_cms_apple_platform;
	bool amfi_has_cdhash;
	bool amfi_has_info_plist_hash;
	bool amfi_disable_lv;
	u8 amfi_info_plist_hash_len;
	int amfi_err;
	u32 amfi_cd_flags;
	u32 amfi_entitlement_csflags;
	u8 amfi_cdhash[AMFI_CDHASH_LEN];
	u8 amfi_info_plist_hash[48];
	char *amfi_signing_id;
	char *amfi_team_id;
	u8 *amfi_xml_blob;
	u32 amfi_xml_len;
	u8 *amfi_der_blob;
	u32 amfi_der_len;
	u8 *amfi_transmuted_der;
	u32 amfi_transmuted_der_len;
	u8 *amfi_constraints[MACHO_AMFI_CONSTR_COUNT];
	u32 amfi_constraint_lens[MACHO_AMFI_CONSTR_COUNT];
};

struct macho_inode_cs {
	spinlock_t lock;
	refcount_t refs;
	struct rcu_head rcu;
	u64 iversion;
	struct timespec64 mtime;
	struct timespec64 ctime;
	loff_t size;
	bool verity;
	struct macho_inode_cs_slice __rcu *slices;
};

struct darwin_amfi_cs_view {
	bool is_signed;
	bool is_platform_binary;
	bool disable_lv;
	bool has_cdhash;
	bool has_signing_id;
	bool has_team_id;
	u32 csflags;
	u32 dyn_set;
	u32 dyn_clear;
	u32 validation_category;
	u8 cdhash[AMFI_CDHASH_LEN];
	const char *signing_id;
	const char *team_id;
};

int macho_cs_verify_code_pages(struct file *file, loff_t slice_start,
			       u32 code_limit, u8 hash_type, u32 page_size,
			       const u8 *expected_hashes, u32 digest_size,
			       int mismatch_err);

int macho_cs_acquire_slice_hint(struct file *file,
				const struct macho_parsed_slice_hint *hint,
				bool caller_holds_write_deny,
				struct macho_inode_cs **out_cs,
				struct macho_inode_cs_slice **out_slice,
				bool *owned);

void macho_cs_release_slice(struct macho_inode_cs *cs,
			    struct macho_inode_cs_slice *entry,
			    bool owned);

int macho_amfi_inspect_superblob(struct file *file,
				 struct macho_inode_cs_slice *entry,
				 const u8 *sig, u32 sig_len,
				 const u8 *verified_cd,
				 const u8 *failed_cd);

int macho_amfi_bprm_check_and_setup_hint(struct linux_binprm *bprm,
					 const struct macho_parsed_slice_hint *hint);

int macho_verify_platform_constraint_launch(struct file *file, u8 launch_type,
					    const char *parent_signing_id);

void macho_amfi_local_signing_register(const u8 cdhash[AMFI_CDHASH_LEN]);
bool macho_amfi_local_signing_authorized(const u8 cdhash[AMFI_CDHASH_LEN]);

struct macho_amfi_cs *macho_amfi_mm_cs_get(struct mm_struct *mm);
void macho_amfi_cs_read_view(struct macho_amfi_cs *cs,
			     struct darwin_amfi_cs_view *out);
void macho_amfi_mm_sync_exec_policy(struct mm_struct *mm,
				    int platform_binary, int restricted);
void macho_amfi_mm_raw_dyn_flags(struct mm_struct *mm,
				 u32 *dyn_set_out, u32 *dyn_clear_out);
int macho_amfi_mm_mutate_csflags(struct mm_struct *mm, u32 op, u32 set_mask,
				 bool *kill_target_out);
int macho_amfi_cs_copy_entitlements_blob(struct macho_amfi_cs *cs,
					 bool want_der,
					 u8 **blob_out, u32 *len_out);
int macho_amfi_cs_copy_sandbox_der(struct macho_amfi_cs *cs,
				   bool filter_private,
				   u8 **der_out, u32 *len_out);

#endif /* _DARWIN_CORE_MACHO_CS_INTERNAL_H */
