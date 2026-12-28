// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * AppleMobileFileIntegrity (AMFI) & Lightweight Code Requirements
 * (LWCR) implementation for Darwin compatibility on Linux (x86_64 LP64).
 */
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <linux/binfmts.h>
#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/limits.h>
#include <linux/macho.h>
#include <linux/macho_cred.h>
#include <linux/macho_fs.h>
#include <linux/macho_host.h>
#include <linux/macho_ipc.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_proc.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_security_bridge.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/oom.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/xattr.h>

#include "macho_cs_internal.h"
#include "macho_ioregistry.h"
#include "macho_plist_xml.h"

/* Wire layout static assertions */
static_assert(sizeof(struct amfi_dyld_policy_args) == 16);
static_assert(sizeof(struct amfi_cdhash_tc_args) == 32);
static_assert(offsetof(struct amfi_cdhash_tc_args, reserved) == 20);
static_assert(offsetof(struct amfi_cdhash_tc_args, in_trustcache_out) == 24);
static_assert(sizeof(struct amfi_key_buf_args) == 16);
static_assert(sizeof(struct amfi_lwcr_match_result) == 1028);
static_assert(offsetof(struct amfi_lwcr_match_result, message) == 4);
static_assert(sizeof(struct amfi_lwcr_match_request) == 64);
static_assert(offsetof(struct amfi_lwcr_match_request, constraint) == 32);
static_assert(offsetof(struct amfi_lwcr_match_request, length) == 40);
static_assert(offsetof(struct amfi_lwcr_match_request, reserved1) == 44);
static_assert(offsetof(struct amfi_lwcr_match_request, result) == 48);
static_assert(offsetof(struct amfi_lwcr_match_request, capacity) == 56);
static_assert(offsetof(struct amfi_lwcr_match_request, reserved2) == 60);

/* Global AMFI policy state */
static DEFINE_MUTEX(amfi_state_lock);
static s32 amfi_allow_only_platform_code;
static u64 amfi_developer_mode_status;
static u64 amfi_developer_mode_resolved = 1;
static bool amfi_rem_active;
static s32 amfi_qa_root_certs_allowed;
static s32 amfi_unsigned_code_policy;
static bool amfi_has_local_signing_pubkey;
static u8 amfi_local_signing_pubkey[AMFI_LOCAL_SIGNING_PUBKEY_LEN];

/*
 * Bounded O(1) hash + LRU table of dynamically authorized local-signing /
 * JIT / compiler CDHashes (__mac_syscall("AMFI", 100) and UserClient 3 / 5).
 * Uses 1-based entry indices (1..AMFI_LOCAL_SIGNING_CAP) so zeroed BSS starts
 * empty without requiring an initcall.
 */
#define AMFI_LOCAL_SIGNING_CAP		1024U
#define AMFI_LOCAL_SIGNING_BUCKETS	512U

struct amfi_local_signing_node {
	u8	cdhash[AMFI_CDHASH_LEN];
	u16	lru_prev;
	u16	lru_next;
	u16	hnext;
};

static DEFINE_SPINLOCK(amfi_local_signing_lock);
static struct amfi_local_signing_node amfi_local_signing_nodes[AMFI_LOCAL_SIGNING_CAP];
static u16 amfi_local_signing_buckets[AMFI_LOCAL_SIGNING_BUCKETS];
static u16 amfi_local_signing_head;
static u16 amfi_local_signing_tail;
static u16 amfi_local_signing_used;

static inline u32 amfi_local_signing_bucket(const u8 cdhash[AMFI_CDHASH_LEN])
{
	return get_unaligned_le32(cdhash) & (AMFI_LOCAL_SIGNING_BUCKETS - 1U);
}

static void amfi_local_signing_lru_detach(u16 id)
{
	struct amfi_local_signing_node *n = &amfi_local_signing_nodes[id - 1U];

	if (n->lru_prev)
		amfi_local_signing_nodes[n->lru_prev - 1U].lru_next = n->lru_next;
	else
		amfi_local_signing_head = n->lru_next;

	if (n->lru_next)
		amfi_local_signing_nodes[n->lru_next - 1U].lru_prev = n->lru_prev;
	else
		amfi_local_signing_tail = n->lru_prev;

	n->lru_prev = 0;
	n->lru_next = 0;
}

static void amfi_local_signing_lru_push_head(u16 id)
{
	struct amfi_local_signing_node *n = &amfi_local_signing_nodes[id - 1U];

	n->lru_prev = 0;
	n->lru_next = amfi_local_signing_head;
	if (amfi_local_signing_head)
		amfi_local_signing_nodes[amfi_local_signing_head - 1U].lru_prev = id;
	else
		amfi_local_signing_tail = id;
	amfi_local_signing_head = id;
}

void macho_amfi_local_signing_register(const u8 cdhash[AMFI_CDHASH_LEN])
{
	u32 b = amfi_local_signing_bucket(cdhash);
	struct amfi_local_signing_node *n;
	u16 id;

	guard(spinlock)(&amfi_local_signing_lock);
	for (id = amfi_local_signing_buckets[b]; id;
	     id = amfi_local_signing_nodes[id - 1U].hnext) {
		if (!memcmp(amfi_local_signing_nodes[id - 1U].cdhash, cdhash,
			    AMFI_CDHASH_LEN)) {
			if (amfi_local_signing_head != id) {
				amfi_local_signing_lru_detach(id);
				amfi_local_signing_lru_push_head(id);
			}
			return;
		}
	}

	if (amfi_local_signing_used < AMFI_LOCAL_SIGNING_CAP) {
		id = ++amfi_local_signing_used;
		WRITE_ONCE(amfi_local_signing_used, id);
	} else {
		u32 old_b;
		u16 *pp;

		id = amfi_local_signing_tail;
		n = &amfi_local_signing_nodes[id - 1U];
		old_b = amfi_local_signing_bucket(n->cdhash);
		for (pp = &amfi_local_signing_buckets[old_b]; *pp;
		     pp = &amfi_local_signing_nodes[*pp - 1U].hnext) {
			if (*pp == id) {
				*pp = n->hnext;
				break;
			}
		}
		amfi_local_signing_lru_detach(id);
	}

	n = &amfi_local_signing_nodes[id - 1U];
	memcpy(n->cdhash, cdhash, AMFI_CDHASH_LEN);
	n->hnext = amfi_local_signing_buckets[b];
	amfi_local_signing_buckets[b] = id;
	amfi_local_signing_lru_push_head(id);
}

bool macho_amfi_local_signing_authorized(const u8 cdhash[AMFI_CDHASH_LEN])
{
	u32 b;
	u16 id;

	if (!READ_ONCE(amfi_local_signing_used))
		return false;

	b = amfi_local_signing_bucket(cdhash);
	guard(spinlock)(&amfi_local_signing_lock);
	for (id = amfi_local_signing_buckets[b]; id;
	     id = amfi_local_signing_nodes[id - 1U].hnext) {
		if (!memcmp(amfi_local_signing_nodes[id - 1U].cdhash, cdhash,
			    AMFI_CDHASH_LEN)) {
			if (amfi_local_signing_head != id) {
				amfi_local_signing_lru_detach(id);
				amfi_local_signing_lru_push_head(id);
			}
			return true;
		}
	}
	return false;
}

/* ==========================================================================
 * Section 1: Strict ASN.1 DER, UTF-8, CoreEntitlements DER VM & LWCR Engine
 * ========================================================================== */

/* BEGIN_PURE_LWCR_ENGINE */

#define AMFI_DER_BOOLEAN	0x01U
#define AMFI_DER_INTEGER	0x02U
#define AMFI_DER_OCTET_STRING	0x04U
#define AMFI_DER_UTF8STRING	0x0cU
#define AMFI_DER_SEQUENCE	0x30U
#define AMFI_DER_SET		0x31U
#define AMFI_DER_APPLICATION	0x70U
#define AMFI_DER_DICTIONARY	0xb0U

#define AMFI_LWCR_MAX_DICT_DEPTH	5U
#define AMFI_DER_MAX_TLV_DEPTH		32U

enum amfi_ce_type {
	AMFI_CE_TYPE_NONE	= 0,
	AMFI_CE_TYPE_DICT	= 1,
	AMFI_CE_TYPE_SEQ	= 2,
	AMFI_CE_TYPE_INT	= 3,
	AMFI_CE_TYPE_STRING	= 4,
	AMFI_CE_TYPE_BOOL	= 5,
	AMFI_CE_TYPE_DATA	= 6,
};

enum amfi_ce_opcode {
	AMFI_CE_OP_NOOP				= 0,
	AMFI_CE_OP_SELECT_KEY			= 1,
	AMFI_CE_OP_SELECT_INDEX			= 2,
	AMFI_CE_OP_MATCH_STRING			= 3,
	AMFI_CE_OP_MATCH_STRING_PREFIX		= 4,
	AMFI_CE_OP_MATCH_BOOL			= 5,
	AMFI_CE_OP_STRING_VALUE_ALLOWED		= 6,
	AMFI_CE_OP_MATCH_INTEGER		= 7,
	AMFI_CE_OP_STRING_PREFIX_VALUE_ALLOWED	= 8,
	AMFI_CE_OP_SELECT_KEY_WITH_PREFIX	= 9,
	AMFI_CE_OP_INTEGER_VALUE_ALLOWED	= 10,
	AMFI_CE_OP_MATCH_TYPE			= 11,
	AMFI_CE_OP_MATCH_DATA			= 12,
	AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED	= 13,
	AMFI_CE_OP_COUNT			= 14,
};

struct amfi_der {
	const u8 *p;
	const u8 *end;
};

struct amfi_subject_facts {
	bool		apple_internal;
	bool		developer_mode;
	bool		sip_enabled;
	bool		is_init_proc;
	bool		is_kernel_proc;
	bool		is_main_binary;
	bool		is_sip_protected;
	bool		on_system_volume;
	bool		on_authapfs_volume;
	bool		in_tc_with_ccat;
	bool		is_platform_binary;

	bool		has_validation_category;
	s64		validation_category;

	bool		has_platform_identifier;
	s64		platform_identifier;

	bool		has_platform;
	s64		platform;

	bool		has_launch_type;
	s64		launch_type;

	bool		has_signing_id;
	const char	*signing_id;
	size_t		signing_id_len;

	bool		has_team_id;
	const char	*team_id;
	size_t		team_id_len;

	bool		has_os_environment;
	const char	*os_environment;
	size_t		os_environment_len;

	bool		has_cdhash;
	u8		cdhash[20];

	bool		has_info_plist_hash;
	u8		info_plist_hash[48];
	size_t		info_plist_hash_len;

	bool		has_csflags;
	u32		csflags;

	/* Calling process facts for *-for-current-process predicates */
	bool		caller_has_team_id;
	const char	*caller_team_id;
	size_t		caller_team_id_len;
	u32		caller_platform_identifier;

	/* Target process verified entitlements (DER and/or parsed XML) */
	bool		has_der_entitlements;
	struct amfi_der	der_entitlements_dict;
	bool		has_xml_entitlements;
	const struct macho_plist_xml_node *xml_entitlements_root;
};

struct amfi_lwcr_options {
	bool	allow_nonzero_ccat;
	bool	allow_compat_facts;
};

struct amfi_lwcr_outcome {
	bool		invalid;
	bool		unsupported;
	bool		matched;
	s64		ccat;
	bool		saw_validation_category;
	bool		saw_is_init_proc;
	bool		saw_is_kernel_proc;
	const char	*message;
};

static bool amfi_utf8_valid_no_nul(const u8 *s, size_t len)
{
	size_t i = 0;

	while (i < len) {
		u8 b0 = s[i];

		if (b0 == 0x00)
			return false;
		if (b0 <= 0x7f) {
			i += 1;
		} else if (b0 >= 0xc2 && b0 <= 0xdf) {
			if (i + 1 >= len)
				return false;
			if ((s[i + 1] & 0xc0) != 0x80)
				return false;
			i += 2;
		} else if (b0 == 0xe0) {
			if (i + 2 >= len)
				return false;
			if (s[i + 1] < 0xa0 || s[i + 1] > 0xbf ||
			    (s[i + 2] & 0xc0) != 0x80)
				return false;
			i += 3;
		} else if ((b0 >= 0xe1 && b0 <= 0xec) ||
			   (b0 >= 0xee && b0 <= 0xef)) {
			if (i + 2 >= len)
				return false;
			if ((s[i + 1] & 0xc0) != 0x80 ||
			    (s[i + 2] & 0xc0) != 0x80)
				return false;
			i += 3;
		} else if (b0 == 0xed) {
			if (i + 2 >= len)
				return false;
			/* Reject UTF-16 surrogates U+D800..U+DFFF */
			if (s[i + 1] < 0x80 || s[i + 1] > 0x9f ||
			    (s[i + 2] & 0xc0) != 0x80)
				return false;
			i += 3;
		} else if (b0 == 0xf0) {
			if (i + 3 >= len)
				return false;
			if (s[i + 1] < 0x90 || s[i + 1] > 0xbf ||
			    (s[i + 2] & 0xc0) != 0x80 ||
			    (s[i + 3] & 0xc0) != 0x80)
				return false;
			i += 4;
		} else if (b0 >= 0xf1 && b0 <= 0xf3) {
			if (i + 3 >= len)
				return false;
			if ((s[i + 1] & 0xc0) != 0x80 ||
			    (s[i + 2] & 0xc0) != 0x80 ||
			    (s[i + 3] & 0xc0) != 0x80)
				return false;
			i += 4;
		} else if (b0 == 0xf4) {
			if (i + 3 >= len)
				return false;
			if (s[i + 1] < 0x80 || s[i + 1] > 0x8f ||
			    (s[i + 2] & 0xc0) != 0x80 ||
			    (s[i + 3] & 0xc0) != 0x80)
				return false;
			i += 4;
		} else {
			return false;
		}
	}
	return true;
}

static bool amfi_der_next(struct amfi_der *cur, u8 *tag_out,
			  struct amfi_der *val_out)
{
	const u8 *p = cur->p;
	size_t len;

	if ((size_t)(cur->end - p) < 2)
		return false;
	*tag_out = *p++;
	if ((*tag_out & 0x1fU) == 0x1fU)
		return false;

	len = *p++;
	if (len & 0x80U) {
		unsigned int n = (unsigned int)(len & 0x7fU);

		if (n == 0 || n > 4 || (size_t)(cur->end - p) < n || *p == 0)
			return false;
		len = 0;
		while (n--)
			len = (len << 8) | *p++;
		if (len < 128)
			return false;
	}
	if (len > (size_t)(cur->end - p))
		return false;

	val_out->p = p;
	val_out->end = p + len;
	cur->p = p + len;
	return true;
}

static bool amfi_der_take(struct amfi_der *cur, u8 expected_tag,
			  struct amfi_der *val_out)
{
	u8 tag = 0;

	return amfi_der_next(cur, &tag, val_out) && tag == expected_tag;
}

static bool amfi_der_parse_bool(const struct amfi_der *val, bool *out)
{
	if (val->end - val->p != 1)
		return false;
	if (*val->p == 0x00) {
		*out = false;
		return true;
	}
	if (*val->p == 0xff) {
		*out = true;
		return true;
	}
	return false;
}

static bool amfi_der_parse_int(const struct amfi_der *val, s64 *out)
{
	size_t len = (size_t)(val->end - val->p);
	const u8 *p = val->p;
	u64 acc;

	if (len == 0 || len > 8)
		return false;
	if (len > 1) {
		if (p[0] == 0x00 && (p[1] & 0x80U) == 0)
			return false;
		if (p[0] == 0xff && (p[1] & 0x80U) != 0)
			return false;
	}
	acc = (p[0] & 0x80U) ? ~0ULL : 0ULL;
	for (size_t i = 0; i < len; i++)
		acc = (acc << 8) | p[i];
	*out = (s64)acc;
	return true;
}

static bool amfi_der_parse_utf8(const struct amfi_der *val,
				const u8 **str_out, size_t *len_out)
{
	size_t len = (size_t)(val->end - val->p);

	if (!amfi_utf8_valid_no_nul(val->p, len))
		return false;
	if (str_out)
		*str_out = val->p;
	if (len_out)
		*len_out = len;
	return true;
}

static bool amfi_der_str_eq(const struct amfi_der *val, const char *lit)
{
	size_t len = strlen(lit);

	return (size_t)(val->end - val->p) == len &&
	       !memcmp(val->p, lit, len);
}

/*
 * Check that a 0xb0 dictionary contains only valid 2-element [UTF8String, TLV]
 * sequences with unique keys (no duplicate keys anywhere in the dictionary).
 */
static bool amfi_der_dict_check_entries(struct amfi_der dict, size_t *count_out)
{
	const u8 *dict_start = dict.p;
	size_t count = 0;

	while (dict.p != dict.end) {
		const u8 *entry_pos = dict.p;
		struct amfi_der entry, key, val;
		struct amfi_der prev_scan;
		u8 val_tag;

		if (!amfi_der_take(&dict, AMFI_DER_SEQUENCE, &entry) ||
		    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &key) ||
		    !amfi_der_parse_utf8(&key, NULL, NULL) ||
		    !amfi_der_next(&entry, &val_tag, &val) ||
		    entry.p != entry.end)
			return false;

		prev_scan.p = dict_start;
		prev_scan.end = entry_pos;
		while (prev_scan.p != prev_scan.end) {
			struct amfi_der pe, pk;

			if (!amfi_der_take(&prev_scan, AMFI_DER_SEQUENCE, &pe) ||
			    !amfi_der_take(&pe, AMFI_DER_UTF8STRING, &pk))
				return false;
			if ((pk.end - pk.p) == (key.end - key.p) &&
			    !memcmp(pk.p, key.p, (size_t)(key.end - key.p)))
				return false;
		}
		count++;
	}
	if (count_out)
		*count_out = count;
	return true;
}

static bool amfi_der_validate_any(u8 tag, struct amfi_der val,
				  unsigned int depth)
{
	bool b;
	s64 n;

	if (depth > AMFI_DER_MAX_TLV_DEPTH)
		return false;

	switch (tag) {
	case AMFI_DER_BOOLEAN:
		return amfi_der_parse_bool(&val, &b);
	case AMFI_DER_INTEGER:
		return amfi_der_parse_int(&val, &n);
	case AMFI_DER_OCTET_STRING:
		return true;
	case AMFI_DER_UTF8STRING:
		return amfi_der_parse_utf8(&val, NULL, NULL);
	case AMFI_DER_SEQUENCE:
	case AMFI_DER_APPLICATION:
		while (val.p != val.end) {
			struct amfi_der child;
			u8 ctag;

			if (!amfi_der_next(&val, &ctag, &child) ||
			    !amfi_der_validate_any(ctag, child, depth + 1))
				return false;
		}
		return true;
	case AMFI_DER_DICTIONARY:
		if (!amfi_der_dict_check_entries(val, NULL))
			return false;
		while (val.p != val.end) {
			struct amfi_der entry, key, cval;
			u8 ctag;

			if (!amfi_der_take(&val, AMFI_DER_SEQUENCE, &entry) ||
			    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &key) ||
			    !amfi_der_next(&entry, &ctag, &cval) ||
			    !amfi_der_validate_any(ctag, cval, depth + 1))
				return false;
		}
		return true;
	default:
		return false;
	}
}

/* Extract DER entitlements root dictionary from v1 (0x70) or v0 (0x31) */
static bool amfi_der_open_entitlements(const u8 *der, size_t len,
				       struct amfi_der *dict_out)
{
	struct amfi_der top = { .p = der, .end = der + len };
	struct amfi_der inner, ver;
	u8 tag;

	if (!der || !len || !amfi_der_next(&top, &tag, &inner) ||
	    top.p != top.end)
		return false;

	if (tag == AMFI_DER_APPLICATION) {
		s64 v = 0;

		if (!amfi_der_take(&inner, AMFI_DER_INTEGER, &ver) ||
		    !amfi_der_parse_int(&ver, &v) || v != 1 ||
		    !amfi_der_take(&inner, AMFI_DER_DICTIONARY, dict_out) ||
		    inner.p != inner.end)
			return false;
		return amfi_der_dict_check_entries(*dict_out, NULL);
	}
	if (tag == AMFI_DER_SET || tag == AMFI_DER_DICTIONARY) {
		*dict_out = inner;
		return amfi_der_dict_check_entries(*dict_out, NULL);
	}
	return false;
}

/* Unified CoreEntitlements query item (backed by DER or parsed XML plist) */
struct amfi_ce_item {
	enum amfi_ce_type			type;
	bool					is_xml;
	bool					bool_val;
	s64					int_val;
	const u8				*bytes;
	size_t					len;
	struct amfi_der				der_container;
	const struct macho_plist_xml_node	*xml_node;
};

static int amfi_b64_val(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

static bool amfi_xml_data_equals(const struct macho_plist_xml_node *node,
				 const u8 *expected, size_t expected_len)
{
	size_t out_idx = 0;

	if (!node || node->type != MACHO_PLIST_XML_DATA)
		return false;

	if (node->data_hex) {
		int hi = -1;

		for (size_t i = 0; i < node->text_len; i++) {
			char c = node->text[i];
			int v;

			if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
				continue;
			v = hex_to_bin(c);
			if (v < 0)
				return false;
			if (hi < 0) {
				hi = v;
			} else {
				if (out_idx >= expected_len ||
				    expected[out_idx] != (u8)((hi << 4) | v))
					return false;
				out_idx++;
				hi = -1;
			}
		}
		return hi < 0 && out_idx == expected_len;
	}

	{
		u32 quartet[4];
		int qcount = 0, pad = 0;

		for (size_t i = 0; i < node->text_len; i++) {
			char c = node->text[i];

			if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
				continue;
			if (c == '=') {
				quartet[qcount++] = 0;
				pad++;
			} else {
				int v = amfi_b64_val(c);

				if (v < 0 || pad)
					return false;
				quartet[qcount++] = (u32)v;
			}
			if (qcount == 4) {
				u32 triple = (quartet[0] << 18) |
					     (quartet[1] << 12) |
					     (quartet[2] << 6) | quartet[3];
				int nbytes = 3 - pad;

				for (int b = 0; b < nbytes; b++) {
					u8 byte = (triple >> (16 - 8 * b)) & 0xffU;

					if (out_idx >= expected_len ||
					    expected[out_idx] != byte)
						return false;
					out_idx++;
				}
				qcount = 0;
				pad = 0;
			}
		}
		return qcount == 0 && out_idx == expected_len;
	}
}

static bool amfi_ce_item_from_der(u8 tag, struct amfi_der val,
				  struct amfi_ce_item *out)
{
	memset(out, 0, sizeof(*out));
	switch (tag) {
	case AMFI_DER_DICTIONARY:
	case AMFI_DER_SET:
		out->type = AMFI_CE_TYPE_DICT;
		out->der_container = val;
		return true;
	case AMFI_DER_SEQUENCE:
		out->type = AMFI_CE_TYPE_SEQ;
		out->der_container = val;
		return true;
	case AMFI_DER_INTEGER:
		out->type = AMFI_CE_TYPE_INT;
		return amfi_der_parse_int(&val, &out->int_val);
	case AMFI_DER_UTF8STRING:
		out->type = AMFI_CE_TYPE_STRING;
		return amfi_der_parse_utf8(&val, &out->bytes, &out->len);
	case AMFI_DER_BOOLEAN:
		out->type = AMFI_CE_TYPE_BOOL;
		return amfi_der_parse_bool(&val, &out->bool_val);
	case AMFI_DER_OCTET_STRING:
		out->type = AMFI_CE_TYPE_DATA;
		out->bytes = val.p;
		out->len = (size_t)(val.end - val.p);
		return true;
	default:
		return false;
	}
}

static bool amfi_ce_item_from_xml(const struct macho_plist_xml_node *node,
				  struct amfi_ce_item *out)
{
	memset(out, 0, sizeof(*out));
	node = macho_plist_xml_resolve(node);
	if (!node)
		return false;
	out->is_xml = true;
	out->xml_node = node;

	switch (node->type) {
	case MACHO_PLIST_XML_DICT:
		out->type = AMFI_CE_TYPE_DICT;
		return true;
	case MACHO_PLIST_XML_ARRAY:
		out->type = AMFI_CE_TYPE_SEQ;
		return true;
	case MACHO_PLIST_XML_INTEGER:
		out->type = AMFI_CE_TYPE_INT;
		out->int_val = (s64)node->number;
		return true;
	case MACHO_PLIST_XML_STRING:
		out->type = AMFI_CE_TYPE_STRING;
		out->bytes = (const u8 *)node->text;
		out->len = node->text_len;
		return true;
	case MACHO_PLIST_XML_BOOL:
		out->type = AMFI_CE_TYPE_BOOL;
		out->bool_val = node->boolean;
		return true;
	case MACHO_PLIST_XML_DATA:
		out->type = AMFI_CE_TYPE_DATA;
		return true;
	default:
		return false;
	}
}

static bool amfi_ce_select_key(const struct amfi_ce_item *cur,
			       const u8 *key, size_t key_len,
			       bool prefix_longest,
			       struct amfi_ce_item *next_out)
{
	if (cur->type != AMFI_CE_TYPE_DICT)
		return false;

	if (!cur->is_xml) {
		struct amfi_der d = cur->der_container;
		bool found = false;
		size_t best_len = 0;

		while (d.p != d.end) {
			struct amfi_der entry, k, v;
			u8 vtag;
			size_t klen;

			if (!amfi_der_take(&d, AMFI_DER_SEQUENCE, &entry) ||
			    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &k) ||
			    !amfi_der_next(&entry, &vtag, &v) ||
			    entry.p != entry.end)
				return false;
			klen = (size_t)(k.end - k.p);
			if (!prefix_longest) {
				if (klen == key_len && !memcmp(k.p, key, key_len))
					return amfi_ce_item_from_der(vtag, v, next_out);
			} else if (klen >= key_len && !memcmp(k.p, key, key_len)) {
				if (!found || klen > best_len) {
					if (!amfi_ce_item_from_der(vtag, v, next_out))
						return false;
					best_len = klen;
					found = true;
				}
			}
		}
		return found;
	} else {
		const struct macho_plist_xml_node *kn;
		bool found = false;
		size_t best_len = 0;

		for (kn = cur->xml_node->child; kn && kn->next; kn = kn->next->next) {
			const struct macho_plist_xml_node *rk =
				macho_plist_xml_resolve(kn);
			const struct macho_plist_xml_node *rv =
				macho_plist_xml_resolve(kn->next);

			if (!rk || !rv)
				continue;
			if (!prefix_longest) {
				if (rk->text_len == key_len &&
				    !memcmp(rk->text, key, key_len))
					return amfi_ce_item_from_xml(rv, next_out);
			} else if (rk->text_len >= key_len &&
				   !memcmp(rk->text, key, key_len)) {
				if (!found || rk->text_len > best_len) {
					if (!amfi_ce_item_from_xml(rv, next_out))
						return false;
					best_len = rk->text_len;
					found = true;
				}
			}
		}
		return found;
	}
}

static bool amfi_ce_select_index(const struct amfi_ce_item *cur, u64 target_idx,
				 struct amfi_ce_item *next_out)
{
	u64 idx = 0;

	if (cur->type != AMFI_CE_TYPE_SEQ)
		return false;

	if (!cur->is_xml) {
		struct amfi_der s = cur->der_container;

		while (s.p != s.end) {
			struct amfi_der elem;
			u8 etag;

			if (!amfi_der_next(&s, &etag, &elem))
				return false;
			if (idx == target_idx)
				return amfi_ce_item_from_der(etag, elem, next_out);
			idx++;
		}
		return false;
	} else {
		const struct macho_plist_xml_node *en;

		for (en = cur->xml_node->child; en; en = en->next) {
			if (idx == target_idx)
				return amfi_ce_item_from_xml(en, next_out);
			idx++;
		}
		return false;
	}
}

static bool amfi_ce_string_wildcard_match(const u8 *item_s, size_t item_len,
					  const u8 *op_s, size_t op_len)
{
	if (item_len == op_len && !memcmp(item_s, op_s, op_len))
		return true;
	if (item_len > 0 && item_s[item_len - 1] == '*') {
		size_t plen = item_len - 1;

		if (op_len >= plen && !memcmp(item_s, op_s, plen))
			return true;
	}
	if (op_len > 0 && op_s[op_len - 1] == '*') {
		size_t plen = op_len - 1;

		if (item_len >= plen && !memcmp(item_s, op_s, plen))
			return true;
	}
	return false;
}

static bool amfi_ce_item_data_eq(const struct amfi_ce_item *item,
				 const u8 *op_bytes, size_t op_len)
{
	if (item->type != AMFI_CE_TYPE_DATA)
		return false;
	if (!item->is_xml)
		return item->len == op_len && !memcmp(item->bytes, op_bytes, op_len);
	return amfi_xml_data_equals(item->xml_node, op_bytes, op_len);
}

static bool amfi_ce_seq_any_match(const struct amfi_ce_item *seq,
				  enum amfi_ce_opcode op,
				  const u8 *op_bytes, size_t op_len,
				  s64 op_int)
{
	if (seq->type != AMFI_CE_TYPE_SEQ)
		return false;

	if (!seq->is_xml) {
		struct amfi_der s = seq->der_container;

		while (s.p != s.end) {
			struct amfi_der elem;
			struct amfi_ce_item item;
			u8 etag;

			if (!amfi_der_next(&s, &etag, &elem))
				return false;
			if (!amfi_ce_item_from_der(etag, elem, &item))
				continue;
			if (op == AMFI_CE_OP_STRING_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_STRING &&
			    amfi_ce_string_wildcard_match(item.bytes, item.len,
							  op_bytes, op_len))
				return true;
			if (op == AMFI_CE_OP_STRING_PREFIX_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_STRING &&
			    item.len >= op_len &&
			    !memcmp(item.bytes, op_bytes, op_len))
				return true;
			if (op == AMFI_CE_OP_INTEGER_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_INT &&
			    item.int_val == op_int)
				return true;
			if (op == AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED &&
			    amfi_ce_item_data_eq(&item, op_bytes, op_len))
				return true;
		}
		return false;
	} else {
		const struct macho_plist_xml_node *en;

		for (en = seq->xml_node->child; en; en = en->next) {
			struct amfi_ce_item item;

			if (!amfi_ce_item_from_xml(en, &item))
				continue;
			if (op == AMFI_CE_OP_STRING_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_STRING &&
			    amfi_ce_string_wildcard_match(item.bytes, item.len,
							  op_bytes, op_len))
				return true;
			if (op == AMFI_CE_OP_STRING_PREFIX_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_STRING &&
			    item.len >= op_len &&
			    !memcmp(item.bytes, op_bytes, op_len))
				return true;
			if (op == AMFI_CE_OP_INTEGER_VALUE_ALLOWED &&
			    item.type == AMFI_CE_TYPE_INT &&
			    item.int_val == op_int)
				return true;
			if (op == AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED &&
			    amfi_ce_item_data_eq(&item, op_bytes, op_len))
				return true;
		}
		return false;
	}
}

static void amfi_eval_ce_query(struct amfi_der query_seq,
			       const struct amfi_subject_facts *subject,
			       struct amfi_lwcr_outcome *out)
{
	struct amfi_ce_item active = {};
	bool vm_valid = false;
	bool has_unsupported = false;

	if (query_seq.p == query_seq.end) {
		out->invalid = true;
		out->message = "Empty $query instruction sequence";
		return;
	}

	if (subject->has_der_entitlements) {
		active.type = AMFI_CE_TYPE_DICT;
		active.der_container = subject->der_entitlements_dict;
		vm_valid = true;
	} else if (subject->has_xml_entitlements &&
		   subject->xml_entitlements_root) {
		vm_valid = amfi_ce_item_from_xml(subject->xml_entitlements_root,
						 &active) &&
			   active.type == AMFI_CE_TYPE_DICT;
	}

	while (query_seq.p != query_seq.end) {
		struct amfi_der insn, op_der, arg_der;
		u8 arg_tag = 0;
		s64 opcode = -1;

		if (!amfi_der_take(&query_seq, AMFI_DER_SEQUENCE, &insn) ||
		    !amfi_der_take(&insn, AMFI_DER_INTEGER, &op_der) ||
		    !amfi_der_parse_int(&op_der, &opcode) ||
		    !amfi_der_next(&insn, &arg_tag, &arg_der) ||
		    insn.p != insn.end) {
			out->invalid = true;
			out->message = "Malformed $query instruction tuple";
			return;
		}

		if (opcode < 0 || opcode >= AMFI_CE_OP_COUNT) {
			if (!amfi_der_validate_any(arg_tag, arg_der, 1)) {
				out->invalid = true;
				out->message = "Malformed operand in $query instruction";
				return;
			}
			has_unsupported = true;
			continue;
		}

		switch ((enum amfi_ce_opcode)opcode) {
		case AMFI_CE_OP_NOOP:
			if (!amfi_der_validate_any(arg_tag, arg_der, 1)) {
				out->invalid = true;
				out->message = "Malformed kCEOpNoop operand";
				return;
			}
			break;

		case AMFI_CE_OP_SELECT_KEY:
		case AMFI_CE_OP_SELECT_KEY_WITH_PREFIX: {
			const u8 *s = NULL;
			size_t slen = 0;

			if (arg_tag != AMFI_DER_UTF8STRING ||
			    !amfi_der_parse_utf8(&arg_der, &s, &slen)) {
				out->invalid = true;
				out->message = "Expected UTF-8 string operand for SelectKey";
				return;
			}
			if (vm_valid) {
				struct amfi_ce_item next_item;

				if (amfi_ce_select_key(&active, s, slen,
						       opcode == AMFI_CE_OP_SELECT_KEY_WITH_PREFIX,
						       &next_item))
					active = next_item;
				else
					vm_valid = false;
			}
			break;
		}

		case AMFI_CE_OP_SELECT_INDEX: {
			s64 idx = -1;

			if (arg_tag != AMFI_DER_INTEGER ||
			    !amfi_der_parse_int(&arg_der, &idx) || idx < 0) {
				out->invalid = true;
				out->message = "Expected non-negative integer operand for SelectIndex";
				return;
			}
			if (vm_valid) {
				struct amfi_ce_item next_item;

				if (amfi_ce_select_index(&active, (u64)idx, &next_item))
					active = next_item;
				else
					vm_valid = false;
			}
			break;
		}

		case AMFI_CE_OP_MATCH_STRING:
		case AMFI_CE_OP_MATCH_STRING_PREFIX: {
			const u8 *s = NULL;
			size_t slen = 0;

			if (arg_tag != AMFI_DER_UTF8STRING ||
			    !amfi_der_parse_utf8(&arg_der, &s, &slen)) {
				out->invalid = true;
				out->message = "Expected UTF-8 string operand for MatchString";
				return;
			}
			if (vm_valid) {
				if (active.type != AMFI_CE_TYPE_STRING)
					vm_valid = false;
				else if (opcode == AMFI_CE_OP_MATCH_STRING)
					vm_valid = active.len == slen &&
						   !memcmp(active.bytes, s, slen);
				else
					vm_valid = active.len >= slen &&
						   !memcmp(active.bytes, s, slen);
			}
			break;
		}

		case AMFI_CE_OP_MATCH_BOOL: {
			bool b = false;

			if (arg_tag != AMFI_DER_BOOLEAN ||
			    !amfi_der_parse_bool(&arg_der, &b)) {
				out->invalid = true;
				out->message = "Expected boolean operand for MatchBool";
				return;
			}
			if (vm_valid)
				vm_valid = active.type == AMFI_CE_TYPE_BOOL &&
					   active.bool_val == b;
			break;
		}

		case AMFI_CE_OP_STRING_VALUE_ALLOWED:
		case AMFI_CE_OP_STRING_PREFIX_VALUE_ALLOWED: {
			const u8 *s = NULL;
			size_t slen = 0;

			if (arg_tag != AMFI_DER_UTF8STRING ||
			    !amfi_der_parse_utf8(&arg_der, &s, &slen)) {
				out->invalid = true;
				out->message = "Expected UTF-8 string operand for StringValueAllowed";
				return;
			}
			if (vm_valid) {
				if (active.type == AMFI_CE_TYPE_STRING) {
					if (opcode == AMFI_CE_OP_STRING_VALUE_ALLOWED)
						vm_valid = amfi_ce_string_wildcard_match(
							active.bytes, active.len, s, slen);
					else
						vm_valid = active.len >= slen &&
							   !memcmp(active.bytes, s, slen);
				} else if (active.type == AMFI_CE_TYPE_SEQ) {
					vm_valid = amfi_ce_seq_any_match(
						&active, (enum amfi_ce_opcode)opcode,
						s, slen, 0);
				} else {
					vm_valid = false;
				}
			}
			break;
		}

		case AMFI_CE_OP_MATCH_INTEGER:
		case AMFI_CE_OP_INTEGER_VALUE_ALLOWED:
		case AMFI_CE_OP_MATCH_TYPE: {
			s64 v = 0;

			if (arg_tag != AMFI_DER_INTEGER ||
			    !amfi_der_parse_int(&arg_der, &v)) {
				out->invalid = true;
				out->message = "Expected integer operand in $query";
				return;
			}
			if (vm_valid) {
				if (opcode == AMFI_CE_OP_MATCH_TYPE) {
					vm_valid = active.type != AMFI_CE_TYPE_NONE &&
						   (s64)active.type == v;
				} else if (active.type == AMFI_CE_TYPE_INT) {
					vm_valid = active.int_val == v;
				} else if (opcode == AMFI_CE_OP_INTEGER_VALUE_ALLOWED &&
					   active.type == AMFI_CE_TYPE_SEQ) {
					vm_valid = amfi_ce_seq_any_match(
						&active, AMFI_CE_OP_INTEGER_VALUE_ALLOWED,
						NULL, 0, v);
				} else {
					vm_valid = false;
				}
			}
			break;
		}

		case AMFI_CE_OP_MATCH_DATA:
		case AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED: {
			const u8 *d = arg_der.p;
			size_t dlen = (size_t)(arg_der.end - arg_der.p);

			if (arg_tag != AMFI_DER_OCTET_STRING) {
				out->invalid = true;
				out->message = "Expected octet-string operand for MatchData";
				return;
			}
			if (vm_valid) {
				if (active.type == AMFI_CE_TYPE_DATA)
					vm_valid = amfi_ce_item_data_eq(&active, d, dlen);
				else if (opcode == AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED &&
					 active.type == AMFI_CE_TYPE_SEQ)
					vm_valid = amfi_ce_seq_any_match(
						&active, AMFI_CE_OP_MATCH_DATA_VALUE_ALLOWED,
						d, dlen, 0);
				else
					vm_valid = false;
			}
			break;
		}

		default:
			has_unsupported = true;
			break;
		}
	}

	if (has_unsupported)
		out->unsupported = true;
	out->matched = !has_unsupported && vm_valid;
}

/* LWCR Known Facts Table */
enum amfi_fact_kind {
	AMFI_FACT_BOOL,
	AMFI_FACT_INT,
	AMFI_FACT_STRING,
	AMFI_FACT_DATA,
	AMFI_FACT_FLAGSET,
	AMFI_FACT_QUERY,
};

enum amfi_fact_id {
	AMFI_FID_APPLE_INTERNAL,
	AMFI_FID_DEVELOPER_MODE,
	AMFI_FID_SIP_ENABLED,
	AMFI_FID_IS_INIT_PROC,
	AMFI_FID_IS_KERNEL_PROC,
	AMFI_FID_IS_MAIN_BINARY,
	AMFI_FID_IS_SIP_PROTECTED,
	AMFI_FID_ON_SYSTEM_VOLUME,
	AMFI_FID_ON_AUTHAPFS_VOLUME,
	AMFI_FID_IN_TC_WITH_CCAT,
	AMFI_FID_TEAM_ID_CURRENT_PROC,
	AMFI_FID_PLATFORM_ID_CURRENT_PROC,
	AMFI_FID_PLATFORM_BINARY_COMPAT,
	AMFI_FID_VALIDATION_CATEGORY,
	AMFI_FID_PLATFORM_IDENTIFIER,
	AMFI_FID_PLATFORM,
	AMFI_FID_LAUNCH_TYPE,
	AMFI_FID_SIGNING_IDENTIFIER,
	AMFI_FID_TEAM_IDENTIFIER,
	AMFI_FID_OS_ENVIRONMENT,
	AMFI_FID_CDHASH,
	AMFI_FID_INFO_PLIST_HASH,
	AMFI_FID_CODE_SIGNING_FLAGS,
	AMFI_FID_ENTITLEMENTS,
};

struct amfi_fact_def {
	const char		*name;
	enum amfi_fact_id	id;
	enum amfi_fact_kind	kind;
	bool			compat_only;
};

static const struct amfi_fact_def amfi_known_facts[] = {
	{ "apple-internal", AMFI_FID_APPLE_INTERNAL, AMFI_FACT_BOOL, false },
	{ "developer-mode", AMFI_FID_DEVELOPER_MODE, AMFI_FACT_BOOL, false },
	{ "sip-enabled", AMFI_FID_SIP_ENABLED, AMFI_FACT_BOOL, false },
	{ "is-init-proc", AMFI_FID_IS_INIT_PROC, AMFI_FACT_BOOL, false },
	{ "is-kernel-proc", AMFI_FID_IS_KERNEL_PROC, AMFI_FACT_BOOL, false },
	{ "is-main-binary", AMFI_FID_IS_MAIN_BINARY, AMFI_FACT_BOOL, false },
	{ "is-sip-protected", AMFI_FID_IS_SIP_PROTECTED, AMFI_FACT_BOOL, false },
	{ "on-system-volume", AMFI_FID_ON_SYSTEM_VOLUME, AMFI_FACT_BOOL, false },
	{ "on-authorized-authapfs-volume", AMFI_FID_ON_AUTHAPFS_VOLUME, AMFI_FACT_BOOL, false },
	{ "in-tc-with-constraint-category", AMFI_FID_IN_TC_WITH_CCAT, AMFI_FACT_BOOL, false },
	{ "team-identifier-for-current-process", AMFI_FID_TEAM_ID_CURRENT_PROC, AMFI_FACT_BOOL, false },
	{ "platform-identifier-for-current-process", AMFI_FID_PLATFORM_ID_CURRENT_PROC, AMFI_FACT_BOOL, false },
	{ "platform-binary", AMFI_FID_PLATFORM_BINARY_COMPAT, AMFI_FACT_BOOL, true },
	{ "validation-category", AMFI_FID_VALIDATION_CATEGORY, AMFI_FACT_INT, false },
	{ "platform-identifier", AMFI_FID_PLATFORM_IDENTIFIER, AMFI_FACT_INT, false },
	{ "platform", AMFI_FID_PLATFORM, AMFI_FACT_INT, false },
	{ "launch-type", AMFI_FID_LAUNCH_TYPE, AMFI_FACT_INT, false },
	{ "signing-identifier", AMFI_FID_SIGNING_IDENTIFIER, AMFI_FACT_STRING, false },
	{ "team-identifier", AMFI_FID_TEAM_IDENTIFIER, AMFI_FACT_STRING, false },
	{ "os-environment", AMFI_FID_OS_ENVIRONMENT, AMFI_FACT_STRING, false },
	{ "cdhash", AMFI_FID_CDHASH, AMFI_FACT_DATA, false },
	{ "info-plist-hash", AMFI_FID_INFO_PLIST_HASH, AMFI_FACT_DATA, false },
	{ "code-signing-flags", AMFI_FID_CODE_SIGNING_FLAGS, AMFI_FACT_FLAGSET, false },
	{ "entitlements", AMFI_FID_ENTITLEMENTS, AMFI_FACT_QUERY, false },
};

static const struct amfi_fact_def *
amfi_lookup_fact(const struct amfi_der *key, bool allow_compat)
{
	size_t klen = (size_t)(key->end - key->p);

	for (size_t i = 0; i < ARRAY_SIZE(amfi_known_facts); i++) {
		const struct amfi_fact_def *f = &amfi_known_facts[i];

		if (f->compat_only && !allow_compat)
			continue;
		if (strlen(f->name) == klen && !memcmp(key->p, f->name, klen))
			return f;
	}
	return NULL;
}

struct amfi_fact_val {
	bool		present;
	bool		bool_val;
	s64		int_val;
	const u8	*bytes;
	size_t		len;
	u32		flags_val;
};

static void amfi_extract_subject_fact(const struct amfi_subject_facts *s,
				      enum amfi_fact_id id,
				      struct amfi_fact_val *fv)
{
	memset(fv, 0, sizeof(*fv));
	switch (id) {
	case AMFI_FID_APPLE_INTERNAL:
		fv->present = true;
		fv->bool_val = s->apple_internal;
		break;
	case AMFI_FID_DEVELOPER_MODE:
		fv->present = true;
		fv->bool_val = s->developer_mode;
		break;
	case AMFI_FID_SIP_ENABLED:
		fv->present = true;
		fv->bool_val = s->sip_enabled;
		break;
	case AMFI_FID_IS_INIT_PROC:
		fv->present = true;
		fv->bool_val = s->is_init_proc;
		break;
	case AMFI_FID_IS_KERNEL_PROC:
		fv->present = true;
		fv->bool_val = s->is_kernel_proc;
		break;
	case AMFI_FID_IS_MAIN_BINARY:
		fv->present = true;
		fv->bool_val = s->is_main_binary;
		break;
	case AMFI_FID_IS_SIP_PROTECTED:
		fv->present = true;
		fv->bool_val = s->is_sip_protected;
		break;
	case AMFI_FID_ON_SYSTEM_VOLUME:
		fv->present = true;
		fv->bool_val = s->on_system_volume;
		break;
	case AMFI_FID_ON_AUTHAPFS_VOLUME:
		fv->present = true;
		fv->bool_val = s->on_authapfs_volume;
		break;
	case AMFI_FID_IN_TC_WITH_CCAT:
		fv->present = true;
		fv->bool_val = s->in_tc_with_ccat;
		break;
	case AMFI_FID_TEAM_ID_CURRENT_PROC:
		fv->present = true;
		fv->bool_val = s->has_team_id && s->caller_has_team_id &&
			       s->team_id_len > 0 &&
			       s->team_id_len == s->caller_team_id_len &&
			       !memcmp(s->team_id, s->caller_team_id,
				       s->team_id_len);
		break;
	case AMFI_FID_PLATFORM_ID_CURRENT_PROC:
		fv->present = true;
		fv->bool_val = s->has_platform_identifier &&
			       s->platform_identifier > 0 &&
			       s->caller_platform_identifier > 0 &&
			       (u32)s->platform_identifier ==
			       s->caller_platform_identifier;
		break;
	case AMFI_FID_PLATFORM_BINARY_COMPAT:
		fv->present = true;
		fv->bool_val = s->is_platform_binary;
		break;
	case AMFI_FID_VALIDATION_CATEGORY:
		fv->present = s->has_validation_category;
		fv->int_val = s->validation_category;
		break;
	case AMFI_FID_PLATFORM_IDENTIFIER:
		fv->present = s->has_platform_identifier;
		fv->int_val = s->platform_identifier;
		break;
	case AMFI_FID_PLATFORM:
		fv->present = s->has_platform;
		fv->int_val = s->platform;
		break;
	case AMFI_FID_LAUNCH_TYPE:
		fv->present = s->has_launch_type;
		fv->int_val = s->launch_type;
		break;
	case AMFI_FID_SIGNING_IDENTIFIER:
		fv->present = s->has_signing_id && s->signing_id != NULL;
		fv->bytes = (const u8 *)s->signing_id;
		fv->len = s->signing_id_len;
		break;
	case AMFI_FID_TEAM_IDENTIFIER:
		fv->present = s->has_team_id && s->team_id != NULL;
		fv->bytes = (const u8 *)s->team_id;
		fv->len = s->team_id_len;
		break;
	case AMFI_FID_OS_ENVIRONMENT:
		fv->present = s->has_os_environment && s->os_environment != NULL;
		fv->bytes = (const u8 *)s->os_environment;
		fv->len = s->os_environment_len;
		break;
	case AMFI_FID_CDHASH:
		fv->present = s->has_cdhash;
		fv->bytes = s->cdhash;
		fv->len = sizeof(s->cdhash);
		break;
	case AMFI_FID_INFO_PLIST_HASH:
		fv->present = s->has_info_plist_hash;
		fv->bytes = s->info_plist_hash;
		fv->len = s->info_plist_hash_len;
		break;
	case AMFI_FID_CODE_SIGNING_FLAGS:
		fv->present = s->has_csflags;
		fv->flags_val = s->csflags;
		break;
	case AMFI_FID_ENTITLEMENTS:
		fv->present = s->has_der_entitlements || s->has_xml_entitlements;
		break;
	}
}

static void amfi_eval_fact_op_dict(const struct amfi_fact_def *fact,
				   const struct amfi_fact_val *fv,
				   const struct amfi_subject_facts *subject,
				   struct amfi_der op_dict,
				   unsigned int depth,
				   bool in_optional,
				   struct amfi_lwcr_outcome *out)
{
	struct amfi_der entry, op_key, op_val;
	size_t nentries = 0;
	u8 op_tag = 0;

	if (depth > AMFI_LWCR_MAX_DICT_DEPTH) {
		out->invalid = true;
		out->message = "LWCR dictionary nesting depth exceeds 5";
		return;
	}
	if (!amfi_der_dict_check_entries(op_dict, &nentries) || nentries != 1 ||
	    !amfi_der_take(&op_dict, AMFI_DER_SEQUENCE, &entry) ||
	    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &op_key) ||
	    !amfi_der_next(&entry, &op_tag, &op_val)) {
		out->invalid = true;
		out->message = "Fact operator dictionary must contain exactly 1 valid entry";
		return;
	}

	if (amfi_der_str_eq(&op_key, "$optional")) {
		struct amfi_lwcr_outcome inner = {};

		if (in_optional ||
		    (fact->kind != AMFI_FACT_INT &&
		     fact->kind != AMFI_FACT_STRING &&
		     fact->kind != AMFI_FACT_DATA &&
		     fact->kind != AMFI_FACT_FLAGSET) ||
		    op_tag != AMFI_DER_DICTIONARY) {
			out->invalid = true;
			out->message = "Invalid nested or mistyped $optional operator";
			return;
		}
		amfi_eval_fact_op_dict(fact, fv, subject, op_val,
				       depth + 1, true, &inner);
		if (inner.invalid) {
			out->invalid = true;
			out->message = inner.message;
			return;
		}
		out->unsupported |= inner.unsupported;
		out->matched = !fv->present ? true : inner.matched;
		return;
	}

	if (amfi_der_str_eq(&op_key, "$in")) {
		bool any_match = false;

		if ((fact->kind != AMFI_FACT_INT &&
		     fact->kind != AMFI_FACT_STRING &&
		     fact->kind != AMFI_FACT_DATA) ||
		    op_tag != AMFI_DER_SEQUENCE ||
		    op_val.p == op_val.end) {
			out->invalid = true;
			out->message = "Invalid $in operator or empty choice sequence";
			return;
		}
		/* Validate every element in $in even after an earlier match! */
		while (op_val.p != op_val.end) {
			struct amfi_der elem;
			u8 etag = 0;

			if (!amfi_der_next(&op_val, &etag, &elem)) {
				out->invalid = true;
				out->message = "Truncated $in sequence";
				return;
			}
			if (fact->kind == AMFI_FACT_INT) {
				s64 v = 0;

				if (etag != AMFI_DER_INTEGER ||
				    !amfi_der_parse_int(&elem, &v)) {
					out->invalid = true;
					out->message = "Non-integer element in integer $in";
					return;
				}
				if (fv->present && fv->int_val == v)
					any_match = true;
			} else if (fact->kind == AMFI_FACT_STRING) {
				const u8 *s = NULL;
				size_t slen = 0;

				if (etag != AMFI_DER_UTF8STRING ||
				    !amfi_der_parse_utf8(&elem, &s, &slen)) {
					out->invalid = true;
					out->message = "Invalid UTF-8 string element in $in";
					return;
				}
				if (fv->present && fv->len == slen &&
				    !memcmp(fv->bytes, s, slen))
					any_match = true;
			} else {
				size_t dlen = (size_t)(elem.end - elem.p);

				if (etag != AMFI_DER_OCTET_STRING) {
					out->invalid = true;
					out->message = "Non-data element in data $in";
					return;
				}
				if (fv->present && fv->len == dlen &&
				    !memcmp(fv->bytes, elem.p, dlen))
					any_match = true;
			}
		}
		out->matched = fv->present && any_match;
		return;
	}

	if (amfi_der_str_eq(&op_key, "$lt") ||
	    amfi_der_str_eq(&op_key, "$lte") ||
	    amfi_der_str_eq(&op_key, "$gt") ||
	    amfi_der_str_eq(&op_key, "$gte")) {
		s64 bound = 0;

		if (fact->kind != AMFI_FACT_INT ||
		    op_tag != AMFI_DER_INTEGER ||
		    !amfi_der_parse_int(&op_val, &bound)) {
			out->invalid = true;
			out->message = "Relational operator requires integer fact and integer operand";
			return;
		}
		if (!fv->present) {
			out->matched = false;
		} else if (amfi_der_str_eq(&op_key, "$lt")) {
			out->matched = fv->int_val < bound;
		} else if (amfi_der_str_eq(&op_key, "$lte")) {
			out->matched = fv->int_val <= bound;
		} else if (amfi_der_str_eq(&op_key, "$gt")) {
			out->matched = fv->int_val > bound;
		} else {
			out->matched = fv->int_val >= bound;
		}
		return;
	}

	if (amfi_der_str_eq(&op_key, "$flag-check")) {
		s64 mask = 0;
		u64 umask;
		u32 must_set, must_clear;

		if (fact->kind != AMFI_FACT_FLAGSET ||
		    op_tag != AMFI_DER_INTEGER ||
		    !amfi_der_parse_int(&op_val, &mask)) {
			out->invalid = true;
			out->message = "$flag-check requires code-signing-flags and integer mask";
			return;
		}
		umask = (u64)mask;
		must_set = (u32)(umask & 0xffffffffULL);
		must_clear = (u32)(umask >> 32);
		out->matched = fv->present &&
			       ((fv->flags_val & must_set) == must_set) &&
			       ((fv->flags_val & must_clear) == 0);
		return;
	}

	if (amfi_der_str_eq(&op_key, "$query")) {
		if (fact->kind != AMFI_FACT_QUERY || in_optional ||
		    op_tag != AMFI_DER_SEQUENCE) {
			out->invalid = true;
			out->message = "$query requires entitlements fact and instruction sequence";
			return;
		}
		amfi_eval_ce_query(op_val, subject, out);
		return;
	}

	out->invalid = true;
	out->message = "Unknown fact-level operator";
}

static void amfi_eval_fact_entry(const struct amfi_fact_def *fact,
				 u8 val_tag, struct amfi_der val_der,
				 const struct amfi_subject_facts *subject,
				 unsigned int depth,
				 bool dict_optional,
				 struct amfi_lwcr_outcome *out)
{
	struct amfi_fact_val fv;

	if (fact->id == AMFI_FID_VALIDATION_CATEGORY)
		out->saw_validation_category = true;
	else if (fact->id == AMFI_FID_IS_INIT_PROC)
		out->saw_is_init_proc = true;
	else if (fact->id == AMFI_FID_IS_KERNEL_PROC)
		out->saw_is_kernel_proc = true;

	if (dict_optional && fact->kind == AMFI_FACT_QUERY) {
		out->invalid = true;
		out->message = "entitlements query cannot be wrapped in $optional";
		return;
	}

	amfi_extract_subject_fact(subject, fact->id, &fv);

	if (val_tag == AMFI_DER_DICTIONARY) {
		struct amfi_lwcr_outcome sub = {};

		if (fact->kind == AMFI_FACT_BOOL) {
			out->invalid = true;
			out->message = "Boolean fact does not accept operator dictionary";
			return;
		}
		amfi_eval_fact_op_dict(fact, &fv, subject, val_der,
				       depth + 1, dict_optional, &sub);
		if (sub.invalid) {
			out->invalid = true;
			out->message = sub.message;
			return;
		}
		out->unsupported |= sub.unsupported;
		out->matched = (dict_optional && !fv.present) ? true : sub.matched;
		return;
	}

	/* Direct literal value */
	switch (fact->kind) {
	case AMFI_FACT_BOOL: {
		bool expected = false;

		if (val_tag != AMFI_DER_BOOLEAN ||
		    !amfi_der_parse_bool(&val_der, &expected)) {
			out->invalid = true;
			out->message = "Boolean fact requires DER_BOOLEAN value";
			return;
		}
		out->matched = (dict_optional && !fv.present) ? true :
			       (fv.present && fv.bool_val == expected);
		return;
	}
	case AMFI_FACT_INT: {
		s64 expected = 0;

		if (val_tag != AMFI_DER_INTEGER ||
		    !amfi_der_parse_int(&val_der, &expected)) {
			out->invalid = true;
			out->message = "Integer fact requires DER_INTEGER value";
			return;
		}
		out->matched = (dict_optional && !fv.present) ? true :
			       (fv.present && fv.int_val == expected);
		return;
	}
	case AMFI_FACT_STRING: {
		const u8 *s = NULL;
		size_t slen = 0;

		if (val_tag != AMFI_DER_UTF8STRING ||
		    !amfi_der_parse_utf8(&val_der, &s, &slen)) {
			out->invalid = true;
			out->message = "String fact requires valid DER_UTF8STRING";
			return;
		}
		out->matched = (dict_optional && !fv.present) ? true :
			       (fv.present && fv.len == slen &&
				!memcmp(fv.bytes, s, slen));
		return;
	}
	case AMFI_FACT_DATA: {
		size_t dlen = (size_t)(val_der.end - val_der.p);

		if (val_tag != AMFI_DER_OCTET_STRING) {
			out->invalid = true;
			out->message = "Data fact requires DER_OCTET_STRING";
			return;
		}
		out->matched = (dict_optional && !fv.present) ? true :
			       (fv.present && fv.len == dlen &&
				!memcmp(fv.bytes, val_der.p, dlen));
		return;
	}
	case AMFI_FACT_FLAGSET:
	case AMFI_FACT_QUERY:
	default:
		out->invalid = true;
		out->message = "Fact requires an operator dictionary";
		return;
	}
}

static void amfi_eval_req_dict(struct amfi_der dict,
			       bool is_or,
			       unsigned int depth,
			       const struct amfi_subject_facts *subject,
			       const struct amfi_lwcr_options *opts,
			       struct amfi_lwcr_outcome *out);

static void amfi_eval_dict_optional(struct amfi_der opt_dict,
				    unsigned int depth,
				    const struct amfi_subject_facts *subject,
				    const struct amfi_lwcr_options *opts,
				    struct amfi_lwcr_outcome *out)
{
	struct amfi_der entry, key, val;
	const struct amfi_fact_def *fact;
	size_t nentries = 0;
	u8 val_tag = 0;

	if (depth > AMFI_LWCR_MAX_DICT_DEPTH) {
		out->invalid = true;
		out->message = "LWCR dictionary nesting depth exceeds 5";
		return;
	}
	if (!amfi_der_dict_check_entries(opt_dict, &nentries) || nentries != 1 ||
	    !amfi_der_take(&opt_dict, AMFI_DER_SEQUENCE, &entry) ||
	    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &key) ||
	    !amfi_der_next(&entry, &val_tag, &val)) {
		out->invalid = true;
		out->message = "$optional dictionary must contain exactly 1 valid fact entry";
		return;
	}
	if (key.end > key.p && key.p[0] == '$') {
		out->invalid = true;
		out->message = "$optional cannot wrap a logical operator";
		return;
	}
	fact = amfi_lookup_fact(&key, opts->allow_compat_facts);
	if (!fact) {
		out->invalid = true;
		out->message = "Unknown fact in $optional";
		return;
	}
	amfi_eval_fact_entry(fact, val_tag, val, subject, depth, true, out);
}

static void amfi_eval_req_dict(struct amfi_der dict,
			       bool is_or,
			       unsigned int depth,
			       const struct amfi_subject_facts *subject,
			       const struct amfi_lwcr_options *opts,
			       struct amfi_lwcr_outcome *out)
{
	size_t nentries = 0;
	bool agg_match = !is_or;

	if (depth > AMFI_LWCR_MAX_DICT_DEPTH) {
		out->invalid = true;
		out->message = "LWCR dictionary nesting depth exceeds 5";
		return;
	}
	if (!amfi_der_dict_check_entries(dict, &nentries) || nentries == 0) {
		out->invalid = true;
		out->message = "Empty or malformed LWCR requirement dictionary";
		return;
	}

	/* Walk every entry without short-circuiting so full tree is validated */
	while (dict.p != dict.end) {
		struct amfi_der entry, key, val;
		struct amfi_lwcr_outcome sub = {};
		u8 val_tag = 0;

		if (!amfi_der_take(&dict, AMFI_DER_SEQUENCE, &entry) ||
		    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &key) ||
		    !amfi_der_next(&entry, &val_tag, &val)) {
			out->invalid = true;
			out->message = "Malformed requirement dictionary entry";
			return;
		}

		if (key.end > key.p && key.p[0] == '$') {
			if (amfi_der_str_eq(&key, "$and") ||
			    amfi_der_str_eq(&key, "$or")) {
				if (val_tag != AMFI_DER_DICTIONARY) {
					out->invalid = true;
					out->message = "$and/$or requires a dictionary operand";
					return;
				}
				amfi_eval_req_dict(val,
						   amfi_der_str_eq(&key, "$or"),
						   depth + 1, subject, opts, &sub);
			} else if (amfi_der_str_eq(&key, "$optional")) {
				if (val_tag != AMFI_DER_DICTIONARY) {
					out->invalid = true;
					out->message = "$optional requires a dictionary operand";
					return;
				}
				amfi_eval_dict_optional(val, depth + 1, subject,
							opts, &sub);
			} else if (amfi_der_str_eq(&key, "$and-array") ||
				   amfi_der_str_eq(&key, "$or-array")) {
				bool arr_or = amfi_der_str_eq(&key, "$or-array");
				bool arr_match = !arr_or;

				if (val_tag != AMFI_DER_SEQUENCE ||
				    val.p == val.end) {
					out->invalid = true;
					out->message = "$and-array/$or-array requires non-empty sequence";
					return;
				}
				while (val.p != val.end) {
					struct amfi_der tuple, t_op, t_dict;
					struct amfi_lwcr_outcome t_out = {};

					if (!amfi_der_take(&val, AMFI_DER_SEQUENCE, &tuple) ||
					    !amfi_der_take(&tuple, AMFI_DER_UTF8STRING, &t_op) ||
					    !amfi_der_parse_utf8(&t_op, NULL, NULL) ||
					    !amfi_der_take(&tuple, AMFI_DER_DICTIONARY, &t_dict) ||
					    tuple.p != tuple.end) {
						out->invalid = true;
						out->message = "Malformed tuple in $and-array/$or-array";
						return;
					}
					if (amfi_der_str_eq(&t_op, "$and") ||
					    amfi_der_str_eq(&t_op, "$or")) {
						amfi_eval_req_dict(
							t_dict,
							amfi_der_str_eq(&t_op, "$or"),
							depth + 1, subject, opts, &t_out);
					} else if (amfi_der_str_eq(&t_op, "$optional")) {
						amfi_eval_dict_optional(
							t_dict, depth + 1, subject,
							opts, &t_out);
					} else {
						out->invalid = true;
						out->message = "Unknown operator in $and-array/$or-array tuple";
						return;
					}
					if (t_out.invalid) {
						out->invalid = true;
						out->message = t_out.message;
						return;
					}
					sub.unsupported |= t_out.unsupported;
					sub.saw_validation_category |= t_out.saw_validation_category;
					sub.saw_is_init_proc |= t_out.saw_is_init_proc;
					sub.saw_is_kernel_proc |= t_out.saw_is_kernel_proc;
					if (arr_or)
						arr_match = arr_match || t_out.matched;
					else
						arr_match = arr_match && t_out.matched;
				}
				sub.matched = arr_match;
			} else {
				out->invalid = true;
				out->message = "Unknown logical operator";
				return;
			}
		} else {
			const struct amfi_fact_def *fact =
				amfi_lookup_fact(&key, opts->allow_compat_facts);

			if (!fact) {
				out->invalid = true;
				out->message = "Unknown LWCR fact";
				return;
			}
			amfi_eval_fact_entry(fact, val_tag, val, subject,
					     depth, false, &sub);
		}

		if (sub.invalid) {
			out->invalid = true;
			out->message = sub.message;
			return;
		}
		out->unsupported |= sub.unsupported;
		out->saw_validation_category |= sub.saw_validation_category;
		out->saw_is_init_proc |= sub.saw_is_init_proc;
		out->saw_is_kernel_proc |= sub.saw_is_kernel_proc;
		if (is_or)
			agg_match = agg_match || sub.matched;
		else
			agg_match = agg_match && sub.matched;
	}

	out->matched = !out->unsupported && agg_match;
}

static void amfi_lwcr_evaluate(const u8 *der, size_t length,
			       const struct amfi_subject_facts *subject,
			       const struct amfi_lwcr_options *opts,
			       struct amfi_lwcr_outcome *out)
{
	struct amfi_der top = { .p = der, .end = der + length };
	struct amfi_der app, ver_der, root_dict, reqs_dict = {};
	bool has_ccat = false, has_comp = false, has_vers = false, has_reqs = false;
	s64 container_ver = 0, ccat = -1, comp = 0, vers = 0;

	memset(out, 0, sizeof(*out));
	if (!der || length == 0 || length > AMFI_LWCR_MAX_DER_SIZE) {
		out->invalid = true;
		out->message = "Invalid constraint buffer";
		return;
	}

	if (!amfi_der_take(&top, AMFI_DER_APPLICATION, &app) ||
	    top.p != top.end ||
	    !amfi_der_take(&app, AMFI_DER_INTEGER, &ver_der) ||
	    !amfi_der_parse_int(&ver_der, &container_ver) ||
	    container_ver != 1 ||
	    !amfi_der_take(&app, AMFI_DER_DICTIONARY, &root_dict) ||
	    app.p != app.end ||
	    !amfi_der_dict_check_entries(root_dict, NULL)) {
		out->invalid = true;
		out->message = "Malformed LWCR outer DER envelope";
		return;
	}

	while (root_dict.p != root_dict.end) {
		struct amfi_der entry, key, val;
		u8 vtag = 0;

		if (!amfi_der_take(&root_dict, AMFI_DER_SEQUENCE, &entry) ||
		    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &key) ||
		    !amfi_der_next(&entry, &vtag, &val)) {
			out->invalid = true;
			out->message = "Malformed LWCR envelope entry";
			return;
		}
		if (amfi_der_str_eq(&key, "ccat")) {
			if (vtag != AMFI_DER_INTEGER ||
			    !amfi_der_parse_int(&val, &ccat)) {
				out->invalid = true;
				out->message = "Invalid LWCR ccat field";
				return;
			}
			has_ccat = true;
		} else if (amfi_der_str_eq(&key, "comp")) {
			if (vtag != AMFI_DER_INTEGER ||
			    !amfi_der_parse_int(&val, &comp) || comp < 1) {
				out->invalid = true;
				out->message = "Invalid LWCR comp field";
				return;
			}
			has_comp = true;
		} else if (amfi_der_str_eq(&key, "vers")) {
			if (vtag != AMFI_DER_INTEGER ||
			    !amfi_der_parse_int(&val, &vers)) {
				out->invalid = true;
				out->message = "Invalid LWCR vers field";
				return;
			}
			has_vers = true;
		} else if (amfi_der_str_eq(&key, "reqs")) {
			if (vtag != AMFI_DER_DICTIONARY) {
				out->invalid = true;
				out->message = "LWCR reqs must be a DER dictionary";
				return;
			}
			reqs_dict = val;
			has_reqs = true;
		} else {
			out->invalid = true;
			out->message = "Unknown key in LWCR root dictionary";
			return;
		}
	}

	if (!has_ccat || !has_comp || !has_vers) {
		out->invalid = true;
		out->message = "Missing mandatory key in LWCR root dictionary";
		return;
	}

	if (!opts->allow_nonzero_ccat) {
		if (ccat != 0) {
			out->invalid = true;
			out->message = "Non-zero LWCR constraint category not permitted";
			return;
		}
	} else {
		if (!(ccat == 0 || (ccat >= 1 && ccat <= 17) || ccat == 127)) {
			out->invalid = true;
			out->message = "Invalid self launch constraint category";
			return;
		}
	}
	out->ccat = ccat;

	if (ccat == 0 && !has_reqs) {
		out->invalid = true;
		out->message = "Missing reqs dictionary for ccat == 0";
		return;
	}

	if (comp > 1)
		out->unsupported = true;
	else if (vers != 1) {
		out->invalid = true;
		out->message = "Invalid LWCR version";
		return;
	}

	if (has_reqs) {
		amfi_eval_req_dict(reqs_dict, false, 1, subject, opts, out);
		if (out->invalid)
			return;
	} else {
		out->matched = !out->unsupported;
	}

	if (out->unsupported) {
		out->matched = false;
		if (!out->message)
			out->message = "Unsupported LWCR compatibility version or query opcode";
	} else if (out->matched) {
		out->message = "Success";
	} else if (!out->message) {
		out->message = "Constraint did not match target process";
	}
}

bool macho_parent_constraint_matches(const u8 *der, size_t length,
				     const char *parent_identifier)
{
	struct amfi_subject_facts parent = {
		.sip_enabled = true,
		.is_main_binary = true,
		.is_sip_protected = true,
		.on_system_volume = true,
		.on_authapfs_volume = true,
		.is_platform_binary = true,
		.has_validation_category = true,
		.validation_category = MACHO_CS_VAL_CAT_PLATFORM,
		.has_platform_identifier = true,
		.platform_identifier = MACHO_PLATFORM_MACOS,
		.has_platform = true,
		.platform = MACHO_PLATFORM_MACOS,
		.has_csflags = true,
		.csflags = MACHO_AMFI_CS_VALID | MACHO_AMFI_CS_SIGNED |
			   MACHO_AMFI_CS_PLATFORM_BINARY,
	};
	const struct amfi_lwcr_options opts = {
		.allow_nonzero_ccat = false,
		.allow_compat_facts = false,
	};
	struct amfi_lwcr_outcome out;

	if (!parent_identifier || !parent_identifier[0])
		return false;
	parent.has_signing_id = true;
	parent.signing_id = parent_identifier;
	parent.signing_id_len = strlen(parent_identifier);
	parent.is_init_proc = !strcmp(parent_identifier, "com.apple.xpc.launchd");

	amfi_lwcr_evaluate(der, length, &parent, &opts, &out);
	if (out.invalid || out.unsupported || !out.matched)
		return false;
	return out.saw_validation_category || out.saw_is_init_proc ||
	       out.saw_is_kernel_proc;
}

/* END_PURE_LWCR_ENGINE */

/* ==========================================================================
 * Section 2: DER Entitlements to Apple XML Plist Serializer
 * ========================================================================== */

struct amfi_xml_buf {
	char	*data;
	size_t	len;
	size_t	cap;
};

static int amfi_xml_append_raw(struct amfi_xml_buf *b, const char *s, size_t n)
{
	if (!n)
		return 0;
	if (b->len + n + 1 > b->cap) {
		size_t new_cap = max_t(size_t, b->cap ? b->cap * 2 : 512,
				       b->len + n + 128);
		char *nb;

		if (new_cap > SZ_2M)
			return -E2BIG;
		nb = krealloc(b->data, new_cap, GFP_KERNEL);
		if (!nb)
			return -ENOMEM;
		b->data = nb;
		b->cap = new_cap;
	}
	memcpy(b->data + b->len, s, n);
	b->len += n;
	b->data[b->len] = '\0';
	return 0;
}

static int amfi_xml_append_str(struct amfi_xml_buf *b, const char *s)
{
	return amfi_xml_append_raw(b, s, strlen(s));
}

static int amfi_xml_append_escaped(struct amfi_xml_buf *b,
				   const u8 *s, size_t len)
{
	size_t start = 0;
	int err;

	for (size_t i = 0; i < len; i++) {
		const char *rep = NULL;

		switch (s[i]) {
		case '&': rep = "&amp;"; break;
		case '<': rep = "&lt;"; break;
		case '>': rep = "&gt;"; break;
		case '"': rep = "&quot;"; break;
		case '\'': rep = "&apos;"; break;
		default: break;
		}
		if (!rep)
			continue;
		if (i > start) {
			err = amfi_xml_append_raw(b, (const char *)s + start,
						  i - start);
			if (err)
				return err;
		}
		err = amfi_xml_append_str(b, rep);
		if (err)
			return err;
		start = i + 1;
	}
	if (len > start)
		return amfi_xml_append_raw(b, (const char *)s + start,
					   len - start);
	return 0;
}

static int amfi_xml_append_b64(struct amfi_xml_buf *b, const u8 *d, size_t len)
{
	static const char tbl[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	char out[4];
	size_t i = 0;
	int err;

	while (i + 3 <= len) {
		u32 v = ((u32)d[i] << 16) | ((u32)d[i + 1] << 8) | d[i + 2];

		out[0] = tbl[(v >> 18) & 0x3f];
		out[1] = tbl[(v >> 12) & 0x3f];
		out[2] = tbl[(v >> 6) & 0x3f];
		out[3] = tbl[v & 0x3f];
		err = amfi_xml_append_raw(b, out, 4);
		if (err)
			return err;
		i += 3;
	}
	if (i < len) {
		u32 v = (u32)d[i] << 16;
		bool two = (i + 1 < len);

		if (two)
			v |= (u32)d[i + 1] << 8;
		out[0] = tbl[(v >> 18) & 0x3f];
		out[1] = tbl[(v >> 12) & 0x3f];
		out[2] = two ? tbl[(v >> 6) & 0x3f] : '=';
		out[3] = '=';
		err = amfi_xml_append_raw(b, out, 4);
		if (err)
			return err;
	}
	return 0;
}

static int amfi_der_node_to_xml(struct amfi_xml_buf *b, u8 tag,
				struct amfi_der val, unsigned int depth)
{
	int err;

	if (depth > 16)
		return -EINVAL;

	switch (tag) {
	case AMFI_DER_BOOLEAN: {
		bool v = false;

		if (!amfi_der_parse_bool(&val, &v))
			return -EINVAL;
		return amfi_xml_append_str(b, v ? "<true/>\n" : "<false/>\n");
	}
	case AMFI_DER_INTEGER: {
		char num[32];
		s64 v = 0;

		if (!amfi_der_parse_int(&val, &v))
			return -EINVAL;
		snprintf(num, sizeof(num), "<integer>%lld</integer>\n",
			 (long long)v);
		return amfi_xml_append_str(b, num);
	}
	case AMFI_DER_UTF8STRING: {
		const u8 *s = NULL;
		size_t slen = 0;

		if (!amfi_der_parse_utf8(&val, &s, &slen))
			return -EINVAL;
		err = amfi_xml_append_str(b, "<string>");
		if (!err)
			err = amfi_xml_append_escaped(b, s, slen);
		if (!err)
			err = amfi_xml_append_str(b, "</string>\n");
		return err;
	}
	case AMFI_DER_OCTET_STRING:
		err = amfi_xml_append_str(b, "<data>");
		if (!err)
			err = amfi_xml_append_b64(b, val.p,
						  (size_t)(val.end - val.p));
		if (!err)
			err = amfi_xml_append_str(b, "</data>\n");
		return err;
	case AMFI_DER_SEQUENCE:
		if (val.p == val.end)
			return amfi_xml_append_str(b, "<array/>\n");
		err = amfi_xml_append_str(b, "<array>\n");
		if (err)
			return err;
		while (val.p != val.end) {
			struct amfi_der elem;
			u8 etag = 0;

			if (!amfi_der_next(&val, &etag, &elem))
				return -EINVAL;
			err = amfi_der_node_to_xml(b, etag, elem, depth + 1);
			if (err)
				return err;
		}
		return amfi_xml_append_str(b, "</array>\n");
	case AMFI_DER_DICTIONARY:
	case AMFI_DER_SET:
		if (val.p == val.end)
			return amfi_xml_append_str(b, "<dict/>\n");
		err = amfi_xml_append_str(b, "<dict>\n");
		if (err)
			return err;
		while (val.p != val.end) {
			struct amfi_der entry, k, v;
			const u8 *ks = NULL;
			size_t klen = 0;
			u8 vtag = 0;

			if (!amfi_der_take(&val, AMFI_DER_SEQUENCE, &entry) ||
			    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &k) ||
			    !amfi_der_parse_utf8(&k, &ks, &klen) ||
			    !amfi_der_next(&entry, &vtag, &v) ||
			    entry.p != entry.end)
				return -EINVAL;
			err = amfi_xml_append_str(b, "<key>");
			if (!err)
				err = amfi_xml_append_escaped(b, ks, klen);
			if (!err)
				err = amfi_xml_append_str(b, "</key>\n");
			if (!err)
				err = amfi_der_node_to_xml(b, vtag, v, depth + 1);
			if (err)
				return err;
		}
		return amfi_xml_append_str(b, "</dict>\n");
	default:
		return -EINVAL;
	}
}

static int amfi_der_entitlements_to_xml(const u8 *der, size_t der_len,
					char **xml_out, size_t *xml_len_out)
{
	static const char header[] =
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
		"\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		"<plist version=\"1.0\">\n";
	struct amfi_der dict;
	struct amfi_xml_buf buf = {};
	int err;

	*xml_out = NULL;
	*xml_len_out = 0;
	if (!amfi_der_open_entitlements(der, der_len, &dict))
		return -EINVAL;

	err = amfi_xml_append_raw(&buf, header, sizeof(header) - 1);
	if (!err)
		err = amfi_der_node_to_xml(&buf, AMFI_DER_DICTIONARY, dict, 0);
	if (!err)
		err = amfi_xml_append_str(&buf, "</plist>\n");
	if (err) {
		kfree(buf.data);
		return err;
	}
	*xml_out = buf.data;
	*xml_len_out = buf.len;
	return 0;
}

/*
 * Apple XML Plist -> Canonical CoreEntitlements v1 DER Serializer &
 * Non-Platform Private Entitlement Filter.
 */
struct amfi_der_buf {
	u8	*data;
	size_t	len;
	size_t	cap;
};

static bool amfi_is_restricted_private_entitlement(const char *k, size_t klen)
{
	return (klen >= 18 && !memcmp(k, "com.apple.private.", 18)) ||
	       (klen >= 19 && !memcmp(k, "com.apple.rootless.", 19));
}

static int amfi_der_buf_append(struct amfi_der_buf *b, const void *src, size_t n)
{
	if (!n)
		return 0;
	if (b->len + n > b->cap) {
		size_t new_cap = max_t(size_t, b->cap ? b->cap * 2 : 256,
				       b->len + n + 64);
		u8 *nb;

		if (new_cap > SZ_2M)
			return -E2BIG;
		nb = kvrealloc(b->data, new_cap, GFP_KERNEL);
		if (!nb)
			return -ENOMEM;
		b->data = nb;
		b->cap = new_cap;
	}
	memcpy(b->data + b->len, src, n);
	b->len += n;
	return 0;
}

static int amfi_der_buf_append_tlv(struct amfi_der_buf *b, u8 tag,
				   const u8 *payload, size_t plen)
{
	u8 hdr[6];
	size_t hlen = 0;
	int err;

	hdr[hlen++] = tag;
	if (plen < 0x80) {
		hdr[hlen++] = (u8)plen;
	} else if (plen <= 0xff) {
		hdr[hlen++] = 0x81;
		hdr[hlen++] = (u8)plen;
	} else if (plen <= 0xffff) {
		hdr[hlen++] = 0x82;
		hdr[hlen++] = (u8)(plen >> 8);
		hdr[hlen++] = (u8)plen;
	} else if (plen <= 0xffffff) {
		hdr[hlen++] = 0x83;
		hdr[hlen++] = (u8)(plen >> 16);
		hdr[hlen++] = (u8)(plen >> 8);
		hdr[hlen++] = (u8)plen;
	} else if (plen <= (size_t)U32_MAX) {
		hdr[hlen++] = 0x84;
		hdr[hlen++] = (u8)(plen >> 24);
		hdr[hlen++] = (u8)(plen >> 16);
		hdr[hlen++] = (u8)(plen >> 8);
		hdr[hlen++] = (u8)plen;
	} else {
		return -E2BIG;
	}

	err = amfi_der_buf_append(b, hdr, hlen);
	if (!err && plen)
		err = amfi_der_buf_append(b, payload, plen);
	return err;
}

static int amfi_b64_char_val(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

static int amfi_xml_data_to_der(struct amfi_der_buf *b,
				const struct macho_plist_xml_node *n)
{
	struct amfi_der_buf raw = {};
	int err = 0;

	if (n->data_hex) {
		int hi = -1;

		for (size_t i = 0; i < n->text_len; i++) {
			char c = n->text[i];
			int v;

			if (isspace((unsigned char)c))
				continue;
			v = hex_to_bin(c);
			if (v < 0) {
				err = -EINVAL;
				goto out;
			}
			if (hi < 0) {
				hi = v;
			} else {
				u8 byte = (u8)((hi << 4) | v);

				err = amfi_der_buf_append(&raw, &byte, 1);
				if (err)
					goto out;
				hi = -1;
			}
		}
		if (hi >= 0) {
			err = -EINVAL;
			goto out;
		}
	} else {
		u32 acc = 0;
		unsigned int grp = 0, pad = 0;

		for (size_t i = 0; i < n->text_len; i++) {
			char c = n->text[i];
			int v;

			if (isspace((unsigned char)c))
				continue;
			if (c == '=') {
				pad++;
				acc <<= 6;
				grp++;
			} else {
				if (pad) {
					err = -EINVAL;
					goto out;
				}
				v = amfi_b64_char_val(c);
				if (v < 0) {
					err = -EINVAL;
					goto out;
				}
				acc = (acc << 6) | (u32)v;
				grp++;
			}
			if (grp == 4) {
				u8 out_b[3] = {
					(u8)(acc >> 16),
					(u8)(acc >> 8),
					(u8)acc,
				};

				if (pad > 2) {
					err = -EINVAL;
					goto out;
				}
				err = amfi_der_buf_append(&raw, out_b, 3 - pad);
				if (err)
					goto out;
				acc = 0;
				grp = 0;
				if (pad)
					pad = 3;
			}
		}
		if (grp != 0) {
			err = -EINVAL;
			goto out;
		}
	}

	err = amfi_der_buf_append_tlv(b, AMFI_DER_OCTET_STRING,
				      raw.data, raw.len);
out:
	kvfree(raw.data);
	return err;
}

static int amfi_xml_node_to_der(struct amfi_der_buf *b,
				const struct macho_plist_xml_node *node,
				bool filter_private, unsigned int depth)
{
	int err = 0;

	if (depth > 16)
		return -EINVAL;
	node = macho_plist_xml_resolve(node);
	if (!node)
		return -EINVAL;

	switch (node->type) {
	case MACHO_PLIST_XML_BOOL: {
		u8 bv = node->boolean ? 0xff : 0x00;

		return amfi_der_buf_append_tlv(b, AMFI_DER_BOOLEAN, &bv, 1);
	}
	case MACHO_PLIST_XML_INTEGER: {
		u8 ibuf[8];
		size_t start = 0;

		put_unaligned_be64(node->number, ibuf);
		while (start < 7) {
			if (ibuf[start] == 0x00 && !(ibuf[start + 1] & 0x80))
				start++;
			else if (ibuf[start] == 0xff && (ibuf[start + 1] & 0x80))
				start++;
			else
				break;
		}
		return amfi_der_buf_append_tlv(b, AMFI_DER_INTEGER,
					       ibuf + start, 8 - start);
	}
	case MACHO_PLIST_XML_STRING:
		return amfi_der_buf_append_tlv(b, AMFI_DER_UTF8STRING,
					       (const u8 *)node->text,
					       node->text_len);
	case MACHO_PLIST_XML_DATA:
		return amfi_xml_data_to_der(b, node);
	case MACHO_PLIST_XML_ARRAY:
	case MACHO_PLIST_XML_SET: {
		struct amfi_der_buf seq = {};

		for (const struct macho_plist_xml_node *c = node->child;
		     c; c = c->next) {
			err = amfi_xml_node_to_der(&seq, c, false, depth + 1);
			if (err) {
				kvfree(seq.data);
				return err;
			}
		}
		err = amfi_der_buf_append_tlv(b, AMFI_DER_SEQUENCE,
					      seq.data, seq.len);
		kvfree(seq.data);
		return err;
	}
	case MACHO_PLIST_XML_DICT: {
		struct amfi_xml_kv {
			const struct macho_plist_xml_node *k;
			const struct macho_plist_xml_node *v;
		} *entries = NULL;
		struct amfi_der_buf dict = {};
		const struct macho_plist_xml_node *k, *v;
		size_t cap = 0, cnt = 0, i;

		for (k = node->child; k; k = v->next) {
			v = k->next;
			if (k->type != MACHO_PLIST_XML_KEY || !v)
				return -EINVAL;
			cap++;
		}
		if (cap) {
			entries = kvcalloc(cap, sizeof(*entries), GFP_KERNEL);
			if (!entries)
				return -ENOMEM;
		}

		for (k = node->child; k; k = v->next) {
			bool shadowed = false;

			v = k->next;
			for (const struct macho_plist_xml_node *nk = v->next;
			     nk && nk->next; nk = nk->next->next) {
				if (nk->type == MACHO_PLIST_XML_KEY &&
				    nk->text_len == k->text_len &&
				    !memcmp(nk->text, k->text, k->text_len)) {
					shadowed = true;
					break;
				}
			}
			if (shadowed)
				continue;
			if (depth == 0 && filter_private &&
			    amfi_is_restricted_private_entitlement(k->text,
								   k->text_len))
				continue;
			entries[cnt].k = k;
			entries[cnt].v = v;
			cnt++;
		}

		/*
		 * CoreEntitlements der_validate_dictionary requires 0xb0
		 * dictionary entries to be strictly sorted by UTF-8 key bytes.
		 */
		for (i = 1; i < cnt; i++) {
			struct amfi_xml_kv cur = entries[i];
			size_t j = i;

			while (j > 0) {
				const struct macho_plist_xml_node *ak =
					entries[j - 1].k;
				const struct macho_plist_xml_node *bk = cur.k;
				size_t mlen = min(ak->text_len, bk->text_len);
				int cmp = mlen ?
					  memcmp(ak->text, bk->text, mlen) : 0;

				if (!cmp)
					cmp = (ak->text_len > bk->text_len) -
					      (ak->text_len < bk->text_len);
				if (cmp <= 0)
					break;
				entries[j] = entries[j - 1];
				j--;
			}
			entries[j] = cur;
		}

		for (i = 0; i < cnt; i++) {
			struct amfi_der_buf pair = {};

			k = entries[i].k;
			v = entries[i].v;
			err = amfi_der_buf_append_tlv(&pair, AMFI_DER_UTF8STRING,
						      (const u8 *)k->text,
						      k->text_len);
			if (!err)
				err = amfi_xml_node_to_der(&pair, v, false,
							   depth + 1);
			if (!err)
				err = amfi_der_buf_append_tlv(&dict,
							      AMFI_DER_SEQUENCE,
							      pair.data,
							      pair.len);
			kvfree(pair.data);
			if (err) {
				kvfree(entries);
				kvfree(dict.data);
				return err;
			}
		}
		kvfree(entries);
		err = amfi_der_buf_append_tlv(b, AMFI_DER_DICTIONARY,
					      dict.data, dict.len);
		kvfree(dict.data);
		return err;
	}
	default:
		return -EINVAL;
	}
}

static int amfi_wrap_v1_entitlement_der(const u8 *dict_tlv, size_t dict_tlv_len,
					u8 **der_out, size_t *der_len_out)
{
	static const u8 ver1[] = { AMFI_DER_INTEGER, 0x01, 0x01 };
	struct amfi_der_buf app = {}, top = {};
	int err;

	*der_out = NULL;
	*der_len_out = 0;
	err = amfi_der_buf_append(&app, ver1, sizeof(ver1));
	if (!err)
		err = amfi_der_buf_append(&app, dict_tlv, dict_tlv_len);
	if (!err)
		err = amfi_der_buf_append_tlv(&top, AMFI_DER_APPLICATION,
					      app.data, app.len);
	kvfree(app.data);
	if (err) {
		kvfree(top.data);
		return err;
	}
	*der_out = top.data;
	*der_len_out = top.len;
	return 0;
}

static int amfi_xml_entitlements_to_der(const u8 *xml, size_t xml_len,
					bool filter_private,
					u8 **der_out, size_t *der_len_out)
{
	struct macho_plist_xml doc = {};
	struct amfi_der_buf dict_tlv = {};
	const struct macho_plist_xml_node *root;
	int err;

	*der_out = NULL;
	*der_len_out = 0;
	if (!xml || !xml_len)
		return -EINVAL;
	err = macho_plist_xml_parse(&doc, xml, xml_len);
	if (err)
		return err;
	root = macho_plist_xml_resolve(doc.root);
	if (!root || root->type != MACHO_PLIST_XML_DICT) {
		macho_plist_xml_destroy(&doc);
		return -EINVAL;
	}
	err = amfi_xml_node_to_der(&dict_tlv, root, filter_private, 0);
	macho_plist_xml_destroy(&doc);
	if (err) {
		kvfree(dict_tlv.data);
		return err;
	}
	err = amfi_wrap_v1_entitlement_der(dict_tlv.data, dict_tlv.len,
					   der_out, der_len_out);
	kvfree(dict_tlv.data);
	return err;
}

static int amfi_filter_private_der_entitlements(const u8 *der, size_t der_len,
						u8 **der_out,
						size_t *der_len_out)
{
	struct amfi_der dict;
	struct amfi_der_buf body = {}, dict_tlv = {};
	int err = 0;

	*der_out = NULL;
	*der_len_out = 0;
	if (!amfi_der_open_entitlements(der, der_len, &dict))
		return -EINVAL;

	while (dict.p != dict.end) {
		const u8 *entry_start = dict.p;
		struct amfi_der entry, k, v;
		const u8 *ks = NULL;
		size_t klen = 0, raw_entry_len;
		u8 vtag = 0;

		if (!amfi_der_take(&dict, AMFI_DER_SEQUENCE, &entry) ||
		    !amfi_der_take(&entry, AMFI_DER_UTF8STRING, &k) ||
		    !amfi_der_parse_utf8(&k, &ks, &klen) ||
		    !amfi_der_next(&entry, &vtag, &v) ||
		    entry.p != entry.end) {
			kvfree(body.data);
			return -EINVAL;
		}
		raw_entry_len = (size_t)(dict.p - entry_start);
		if (amfi_is_restricted_private_entitlement((const char *)ks,
							   klen))
			continue;
		err = amfi_der_buf_append(&body, entry_start, raw_entry_len);
		if (err) {
			kvfree(body.data);
			return err;
		}
	}

	err = amfi_der_buf_append_tlv(&dict_tlv, AMFI_DER_DICTIONARY,
				      body.data, body.len);
	kvfree(body.data);
	if (err) {
		kvfree(dict_tlv.data);
		return err;
	}
	err = amfi_wrap_v1_entitlement_der(dict_tlv.data, dict_tlv.len,
					   der_out, der_len_out);
	kvfree(dict_tlv.data);
	return err;
}

/* ==========================================================================
 * Section 3: Mach-O Code Signature Extraction & Lifecycle State
 * ========================================================================== */

struct macho_amfi_cs_payload {
	refcount_t	refs;
	u8		*xml_entitlements;
	u8		*der_entitlements;
	u8		*transmuted_der;
	u8		*library_constraint;
};

struct macho_amfi_cs {
	refcount_t			refs;
	spinlock_t			lock;
	bool				is_signed;
	bool				is_platform_binary;
	bool				is_sip_protected;
	bool				on_system_volume;
	bool				on_authapfs_volume;
	bool				in_tc_with_ccat;
	bool				disable_lv;
	bool				lv_cleared;
	bool				has_cdhash;
	bool				has_signing_id;
	bool				has_team_id;
	bool				has_info_plist_hash;
	u8				launch_type;
	u8				self_ccat;
	u8				info_plist_hash_len;
	u32				csflags;
	u32				dyn_set;
	u32				dyn_clear;
	u32				validation_category;
	u32				macho_platform;
	u32				macho_sdk;
	u64				slice_offset;
	u8				cdhash[AMFI_CDHASH_LEN];
	u8				info_plist_hash[48];
	char				signing_id[256];
	char				team_id[64];
	u8				*xml_entitlements;
	size_t				xml_entitlements_len;
	u8				*der_entitlements;
	size_t				der_entitlements_len;
	u8				*transmuted_der;
	size_t				transmuted_der_len;
	u8				*library_constraint;
	size_t				library_constraint_len;
	struct macho_amfi_cs_payload	*payload;
};

struct macho_amfi_proc {
	u8	launch_type;
	bool	rem_enabled;
};

struct macho_amfi_spawn {
	refcount_t	refs;
	u32		der_len;
	u8		der[];
};

struct amfi_embedded_constraints {
	u8	*self_der;
	size_t	self_len;
	u8	*parent_der;
	size_t	parent_len;
	u8	*resp_der;
	size_t	resp_len;
};

static void amfi_free_embedded_constraints(struct amfi_embedded_constraints *ec)
{
	if (!ec)
		return;
	kvfree(ec->self_der);
	kvfree(ec->parent_der);
	kvfree(ec->resp_der);
	memset(ec, 0, sizeof(*ec));
}

static int amfi_finalize_cs_payload(struct macho_amfi_cs *cs)
{
	struct macho_amfi_cs_payload *p;

	if (!cs->xml_entitlements && !cs->der_entitlements &&
	    !cs->transmuted_der && !cs->library_constraint)
		return 0;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	refcount_set(&p->refs, 1);
	p->xml_entitlements = cs->xml_entitlements;
	p->der_entitlements = cs->der_entitlements;
	p->transmuted_der = cs->transmuted_der;
	p->library_constraint = cs->library_constraint;
	cs->payload = p;
	return 0;
}

static u32 amfi_cs_effective_flags_locked(const struct macho_amfi_cs *cs)
{
	u32 flags = (cs->csflags | cs->dyn_set) & ~cs->dyn_clear;

	if (!cs->is_platform_binary)
		flags &= ~(MACHO_AMFI_CS_PLATFORM_BINARY |
			   MACHO_AMFI_CS_INSTALLER |
			   MACHO_AMFI_CS_EXEC_INHERIT_SIP |
			   MACHO_AMFI_CS_DATAVAULT_CONTROLLER |
			   MACHO_AMFI_CS_NVRAM_UNRESTRICTED);
	return flags;
}

static u32 amfi_cs_effective_flags(struct macho_amfi_cs *cs)
{
	guard(spinlock)(&cs->lock);
	return amfi_cs_effective_flags_locked(cs);
}

bool darwin_sip_installer_exempt(void)
{
	struct macho_amfi_cs *cs;
	bool ok = false;

	if (!current->mm || !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !darwin_mm_is_macho(current->mm))
		return false;
	cs = READ_ONCE(darwin_mm_ro(current->mm)->amfi_cs);
	if (cs && refcount_inc_not_zero(&cs->refs)) {
		ok = (amfi_cs_effective_flags(cs) & MACHO_AMFI_CS_INSTALLER) != 0;
		macho_amfi_cs_free(cs);
	}
	return ok;
}

static u32 amfi_cs_effective_val_cat(const struct macho_amfi_cs *cs)
{
	if (!cs)
		return MACHO_CS_VAL_CAT_NONE;
	if (cs->is_platform_binary &&
	    cs->validation_category == MACHO_CS_VAL_CAT_PLATFORM)
		return MACHO_CS_VAL_CAT_PLATFORM;
	if (cs->is_signed && cs->has_cdhash &&
	    macho_amfi_local_signing_authorized(cs->cdhash))
		return MACHO_CS_VAL_CAT_LOCAL_SIGNING;
	if (!cs->is_platform_binary &&
	    cs->validation_category == MACHO_CS_VAL_CAT_PLATFORM)
		return MACHO_CS_VAL_CAT_NONE;
	return cs->validation_category;
}

struct macho_amfi_cs *macho_amfi_cs_dup(struct macho_amfi_cs *cs)
{
	struct macho_amfi_cs *dst;

	if (!cs)
		return NULL;
	dst = kmemdup(cs, sizeof(*cs), GFP_KERNEL);
	if (unlikely(!dst)) {
		refcount_inc(&cs->refs);
		return cs;
	}
	refcount_set(&dst->refs, 1);
	spin_lock_init(&dst->lock);
	scoped_guard(spinlock, &cs->lock) {
		dst->csflags = cs->csflags;
		dst->dyn_set = cs->dyn_set;
		dst->dyn_clear = cs->dyn_clear;
		dst->is_platform_binary = cs->is_platform_binary;
		dst->lv_cleared = cs->lv_cleared;
	}
	if (dst->payload) {
		refcount_inc(&dst->payload->refs);
	} else {
		/* Defensive clear in case dup raced an unfinalized struct */
		dst->xml_entitlements = NULL;
		dst->xml_entitlements_len = 0;
		dst->der_entitlements = NULL;
		dst->der_entitlements_len = 0;
		dst->transmuted_der = NULL;
		dst->transmuted_der_len = 0;
		dst->library_constraint = NULL;
		dst->library_constraint_len = 0;
	}
	return dst;
}

void macho_amfi_cs_free(struct macho_amfi_cs *cs)
{
	if (!cs || !refcount_dec_and_test(&cs->refs))
		return;
	if (cs->payload) {
		if (refcount_dec_and_test(&cs->payload->refs)) {
			kvfree(cs->payload->xml_entitlements);
			kvfree(cs->payload->der_entitlements);
			kvfree(cs->payload->transmuted_der);
			kvfree(cs->payload->library_constraint);
			kfree(cs->payload);
		}
	} else {
		kvfree(cs->xml_entitlements);
		kvfree(cs->der_entitlements);
		kvfree(cs->transmuted_der);
		kvfree(cs->library_constraint);
	}
	kfree(cs);
}

int macho_amfi_proc_fork(struct signal_struct *child_sig)
{
	const struct darwin_proc *src_dp = darwin_proc(current->signal);
	const struct macho_amfi_proc *src = src_dp ? READ_ONCE(src_dp->amfi_proc) : NULL;
	struct darwin_proc *dst_dp;
	struct macho_amfi_proc *dst;

	if (!src)
		return 0;
	dst_dp = darwin_proc_ensure(child_sig);
	if (!dst_dp)
		return -ENOMEM;
	dst = kmemdup(src, sizeof(*src), GFP_KERNEL);
	if (!dst)
		return -ENOMEM;
	dst_dp->amfi_proc = dst;
	return 0;
}

void macho_amfi_proc_free(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);
	struct macho_amfi_proc *ap;

	if (!dp)
		return;
	ap = xchg(&dp->amfi_proc, NULL);
	kfree(ap);
}

/* Mach-O format constants for slice & load-command inspection */
#define AMFI_MH_MAGIC_64		0xfeedfacfU
#define AMFI_FAT_MAGIC			0xcafebabeU
#define AMFI_CPU_TYPE_X86_64		0x01000007U
#define AMFI_LC_CODE_SIGNATURE		0x1dU
#define AMFI_LC_VERSION_MIN_MACOSX	0x24U
#define AMFI_LC_VERSION_MIN_IPHONEOS	0x25U
#define AMFI_LC_VERSION_MIN_TVOS	0x2fU
#define AMFI_LC_VERSION_MIN_WATCHOS	0x30U
#define AMFI_LC_BUILD_VERSION		0x32U
#define AMFI_MAX_FAT_ARCHES		32U
#define AMFI_MAX_CMD_BYTES		(64UL << 10)

#define AMFI_CS_HASHTYPE_SHA1		1U
#define AMFI_CS_HASHTYPE_SHA256		2U
#define AMFI_CS_HASHTYPE_SHA256_TRUNC	3U
#define AMFI_CS_HASHTYPE_SHA384		4U

#define AMFI_SF_RESTRICTED		0x00080000U
#define AMFI_BSD_FLAGS_XATTR		"trusted.darwin.bsd_flags"

struct amfi_macho_hdr {
	u32 magic, cputype, subtype, filetype;
	u32 ncmds, sizeofcmds, flags, reserved;
};

struct amfi_fat_arch {
	__be32 cputype, subtype, offset, size, align;
};

static int amfi_read_exact(struct file *file, void *buf, size_t len, loff_t pos)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = kernel_read(file, (u8 *)buf + done, len - done, &pos);

		if (n <= 0)
			return n < 0 ? (int)n : -ENOEXEC;
		done += (size_t)n;
	}
	return 0;
}

static bool amfi_compute_cd_digest(u8 hash_type, const u8 *data, size_t len,
				   u8 out_digest[48], size_t *digest_size_out)
{
	u8 full[SHA384_DIGEST_SIZE];

	switch (hash_type) {
	case AMFI_CS_HASHTYPE_SHA1:
		sha1(data, len, out_digest);
		*digest_size_out = SHA1_DIGEST_SIZE;
		return true;
	case AMFI_CS_HASHTYPE_SHA256:
		sha256(data, len, out_digest);
		*digest_size_out = SHA256_DIGEST_SIZE;
		return true;
	case AMFI_CS_HASHTYPE_SHA256_TRUNC:
		sha256(data, len, full);
		memcpy(out_digest, full, SHA1_DIGEST_SIZE);
		*digest_size_out = SHA1_DIGEST_SIZE;
		return true;
	case AMFI_CS_HASHTYPE_SHA384:
		sha384(data, len, out_digest);
		*digest_size_out = SHA384_DIGEST_SIZE;
		return true;
	default:
		return false;
	}
}

/* A CodeDirectory with pageSize == 0 covers the entire code range with
 * one digest. Keep the temporary buffer bounded even for large binaries.
 * The caller has already checked the hash type and digest width.
 */
static int amfi_hash_unpaged_code(struct file *file, loff_t pos, u32 bytes,
				  u8 hash_type, u8 *buf, u8 digest[SHA384_DIGEST_SIZE])
{
	union {
		struct sha1_ctx sha1;
		struct sha256_ctx sha256;
		struct sha384_ctx sha384;
	} ctx;

	switch (hash_type) {
	case AMFI_CS_HASHTYPE_SHA1:
		sha1_init(&ctx.sha1);
		break;
	case AMFI_CS_HASHTYPE_SHA256:
	case AMFI_CS_HASHTYPE_SHA256_TRUNC:
		sha256_init(&ctx.sha256);
		break;
	case AMFI_CS_HASHTYPE_SHA384:
		sha384_init(&ctx.sha384);
		break;
	default:
		return -ELIBBAD;
	}
	while (bytes) {
		u32 chunk = min_t(u32, bytes, SZ_64K);
		int err = amfi_read_exact(file, buf, chunk, pos);

		if (err)
			return err;
		if (hash_type == AMFI_CS_HASHTYPE_SHA1)
			sha1_update(&ctx.sha1, buf, chunk);
		else if (hash_type == AMFI_CS_HASHTYPE_SHA384)
			sha384_update(&ctx.sha384, buf, chunk);
		else
			sha256_update(&ctx.sha256, buf, chunk);
		pos += chunk;
		bytes -= chunk;
		cond_resched();
	}
	if (hash_type == AMFI_CS_HASHTYPE_SHA1)
		sha1_final(&ctx.sha1, digest);
	else if (hash_type == AMFI_CS_HASHTYPE_SHA384)
		sha384_final(&ctx.sha384, digest);
	else
		sha256_final(&ctx.sha256, digest);
	return 0;
}

static u32 amfi_legacy_platform(u32 cmd)
{
	switch (cmd) {
	case AMFI_LC_VERSION_MIN_MACOSX: return MACHO_PLATFORM_MACOS;
	case AMFI_LC_VERSION_MIN_IPHONEOS: return MACHO_PLATFORM_IOSSIMULATOR;
	case AMFI_LC_VERSION_MIN_TVOS: return MACHO_PLATFORM_TVOSSIMULATOR;
	case AMFI_LC_VERSION_MIN_WATCHOS: return MACHO_PLATFORM_WATCHOSSIMULATOR;
	default: return 0;
	}
}

static int amfi_locate_x86_64_slice(struct file *file,
				    bool has_explicit_slice,
				    u64 explicit_start, u64 explicit_size,
				    u64 *slice_start_out, u64 *slice_size_out,
				    struct amfi_macho_hdr *hdr_out)
{
	loff_t file_size = i_size_read(file_inode(file));
	int ret;

	if (file_size < (loff_t)sizeof(*hdr_out))
		return -ENOEXEC;

	if (has_explicit_slice && explicit_size >= sizeof(*hdr_out)) {
		if (explicit_start > (u64)file_size ||
		    explicit_size > (u64)file_size - explicit_start)
			return -ENOEXEC;
		ret = amfi_read_exact(file, hdr_out, sizeof(*hdr_out),
				      (loff_t)explicit_start);
		if (ret)
			return ret;
		if (hdr_out->magic != AMFI_MH_MAGIC_64)
			return -ENOEXEC;
		*slice_start_out = explicit_start;
		*slice_size_out = explicit_size;
		return 0;
	}

	ret = amfi_read_exact(file, hdr_out, sizeof(*hdr_out), 0);
	if (ret)
		return ret;

	if (hdr_out->magic == AMFI_MH_MAGIC_64) {
		if (!macho_cpu_grade(hdr_out->cputype, hdr_out->subtype))
			return -ENOEXEC;
		if (has_explicit_slice && explicit_start != 0)
			return -ENOEXEC;
		*slice_start_out = 0;
		*slice_size_out = (u64)file_size;
		return 0;
	}

	if (get_unaligned_be32(hdr_out) != AMFI_FAT_MAGIC)
		return -ENOEXEC;

	{
		struct amfi_fat_arch *arches __free(kfree) = NULL;
		u32 count = get_unaligned_be32((const u8 *)hdr_out + 4);
		u64 arches_end;
		u64 best_start = 0, best_size = 0;
		u32 best_grade = 0, best_subtype = 0;
		bool found = false;

		if (!count || count > AMFI_MAX_FAT_ARCHES ||
		    (u64)count * sizeof(*arches) > (u64)file_size - 8)
			return -ENOEXEC;
		arches_end = 8 + (u64)count * sizeof(*arches);
		arches = kmalloc_array(count, sizeof(*arches), GFP_KERNEL);
		if (!arches)
			return -ENOMEM;
		ret = amfi_read_exact(file, arches, count * sizeof(*arches), 8);
		if (ret)
			return ret;

		for (u32 i = 0; i < count; i++) {
			u32 cputype = be32_to_cpu(arches[i].cputype);
			u32 subtype = be32_to_cpu(arches[i].subtype);
			u64 off = be32_to_cpu(arches[i].offset);
			u64 sz = be32_to_cpu(arches[i].size);
			u32 align = be32_to_cpu(arches[i].align);
			u32 grade;

			if (!sz || off < arches_end || off > (u64)file_size ||
			    sz > (u64)file_size - off || align >= 32 ||
			    !IS_ALIGNED(off, 1ULL << align))
				return -ENOEXEC;
			for (u32 j = 0; j < i; j++) {
				u64 prev = be32_to_cpu(arches[j].offset);
				u64 prev_sz = be32_to_cpu(arches[j].size);

				if (prev < off + sz && off < prev + prev_sz)
					return -ENOEXEC;
			}
			if (has_explicit_slice) {
				if (off == explicit_start && sz >= sizeof(*hdr_out)) {
					best_start = off;
					best_size = sz;
					best_subtype = subtype;
					found = true;
					break;
				}
				continue;
			}
			if (cputype != AMFI_CPU_TYPE_X86_64)
				continue;
			if (!PAGE_ALIGNED(off) || sz < sizeof(*hdr_out))
				return -ENOEXEC;
			for (u32 j = 0; j < i; j++) {
				if (arches[j].cputype == arches[i].cputype &&
				    arches[j].subtype == arches[i].subtype)
					return -ENOEXEC;
			}
			grade = macho_cpu_grade(cputype, subtype);
			if (grade > best_grade) {
				best_grade = grade;
				best_start = off;
				best_size = sz;
				best_subtype = subtype;
				found = true;
			}
		}
		if (!found)
			return -ENOEXEC;

		ret = amfi_read_exact(file, hdr_out, sizeof(*hdr_out),
				      (loff_t)best_start);
		if (ret)
			return ret;
		if (hdr_out->magic != AMFI_MH_MAGIC_64)
			return -ENOEXEC;
		if (!has_explicit_slice &&
		    (hdr_out->cputype != AMFI_CPU_TYPE_X86_64 ||
		     hdr_out->subtype != best_subtype))
			return -ENOEXEC;
		*slice_start_out = best_start;
		*slice_size_out = best_size;
		return 0;
	}
}

static void amfi_classify_file_provenance(struct file *file,
					  struct macho_amfi_cs *cs)
{
	struct path root = {};
	char *path_buf __free(kfree) = NULL;
	bool verity = macho_recovery_verity_file(file);

	cs->on_authapfs_volume = verity;
	cs->on_system_volume = verity;

	if (current->fs) {
		bool nested_chroot;

		get_fs_root(current->fs, &root);
		nested_chroot = !root.mnt ||
				root.dentry != root.mnt->mnt_root ||
				root.dentry != root.mnt->mnt_sb->s_root ||
				(verity &&
				 !macho_recovery_verity_volume(root.mnt->mnt_sb));

		if (!cs->on_system_volume && root.mnt &&
		    file->f_path.mnt == root.mnt &&
		    !macho_platform_writable_data_file(file))
			cs->on_system_volume = true;

		path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (path_buf && root.mnt) {
			char *rel = macho_path_from_root(&file->f_path, &root,
							 path_buf, PATH_MAX);
			if (!IS_ERR_OR_NULL(rel) && cs->on_system_volume) {
				if (str_has_prefix(rel, "/System/") ||
				    str_has_prefix(rel, "/bin/") ||
				    str_has_prefix(rel, "/sbin/") ||
				    (str_has_prefix(rel, "/usr/") &&
				     !str_has_prefix(rel, "/usr/local/") &&
				     strcmp(rel, "/usr/local") != 0))
					cs->is_sip_protected = true;
				else if (verity && nested_chroot)
					cs->is_sip_protected = true;
			} else if (verity) {
				cs->is_sip_protected = true;
			}
		} else if (verity) {
			cs->is_sip_protected = true;
		}
		if (root.dentry)
			path_put(&root);
	} else if (verity) {
		cs->is_sip_protected = true;
	}

	/* Check Darwin SF_RESTRICTED vnode flag if metadata volume */
	if (macho_recovery_metadata_volume(file_inode(file)->i_sb)) {
		__le32 bsd_flags = 0;
		ssize_t sz = __vfs_getxattr(file->f_path.dentry,
					    file_inode(file),
					    AMFI_BSD_FLAGS_XATTR,
					    &bsd_flags, sizeof(bsd_flags));

		if (sz == sizeof(bsd_flags) &&
		    (le32_to_cpu(bsd_flags) & AMFI_SF_RESTRICTED))
			cs->csflags |= MACHO_AMFI_CS_RESTRICT;
	}
}

static bool amfi_blobs_has_bool_entitlement(const u8 *der_ent, size_t der_len,
					    const u8 *xml_ent, size_t xml_len,
					    const char *key)
{
	size_t klen = strlen(key);

	if (der_ent && der_len) {
		struct amfi_der dict;

		if (amfi_der_open_entitlements(der_ent, der_len, &dict)) {
			struct amfi_ce_item root = {
				.type = AMFI_CE_TYPE_DICT,
				.der_container = dict,
			};
			struct amfi_ce_item val;

			if (amfi_ce_select_key(&root, (const u8 *)key, klen,
					       false, &val))
				return val.type == AMFI_CE_TYPE_BOOL &&
				       val.bool_val;
		}
	}
	if (xml_ent && xml_len) {
		struct macho_plist_xml doc = {};
		bool ok = false;

		if (!macho_plist_xml_parse(&doc, xml_ent, xml_len)) {
			const struct macho_plist_xml_node *n =
				macho_plist_xml_dict_find(doc.root, key);

			if (n && n->type == MACHO_PLIST_XML_BOOL && n->boolean)
				ok = true;
			macho_plist_xml_destroy(&doc);
		}
		return ok;
	}
	return false;
}

static bool amfi_cs_has_bool_entitlement(const struct macho_amfi_cs *cs,
					 const char *key)
{
	return amfi_blobs_has_bool_entitlement(
		cs->der_entitlements, cs->der_entitlements_len,
		cs->xml_entitlements, cs->xml_entitlements_len, key);
}

static u32 amfi_precompute_entitlement_csflags(const u8 *der_ent, size_t der_len,
					       const u8 *xml_ent, size_t xml_len)
{
	u32 flags = 0;

	if (!der_len && !xml_len)
		return 0;
	if (amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "com.apple.security.get-task-allow") ||
	    amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "get-task-allow"))
		flags |= MACHO_AMFI_CS_GET_TASK_ALLOW;
	if (amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "com.apple.rootless.install"))
		flags |= MACHO_AMFI_CS_INSTALLER;
	if (amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "com.apple.rootless.install.heritable"))
		flags |= MACHO_AMFI_CS_INSTALLER | MACHO_AMFI_CS_EXEC_INHERIT_SIP;
	if (amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "com.apple.rootless.datavault.controller"))
		flags |= MACHO_AMFI_CS_DATAVAULT_CONTROLLER;
	if (amfi_blobs_has_bool_entitlement(der_ent, der_len, xml_ent, xml_len,
					    "com.apple.rootless.restricted-nvram-variables.heritable"))
		flags |= MACHO_AMFI_CS_NVRAM_UNRESTRICTED;
	return flags;
}

#define AMFI_RSA_MAX_BYTES	512U
#define AMFI_RSA_MAX_LIMBS	(AMFI_RSA_MAX_BYTES / sizeof(u32))
#define AMFI_CMS_MAX_CERTS	8U
#define AMFI_BER_MAX_DEPTH	16U

enum amfi_cms_hash_alg {
	AMFI_CMS_HASH_NONE = 0,
	AMFI_CMS_HASH_SHA1,
	AMFI_CMS_HASH_SHA256,
	AMFI_CMS_HASH_SHA384,
};

struct amfi_ber_cursor {
	const u8 *p;
	const u8 *end;
};

struct amfi_ber_elem {
	u8 tag;
	const u8 *raw;
	size_t raw_len;
	const u8 *val;
	size_t val_len;
};

/*
 * Apple Root CA (SHA-256: b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024)
 * RSA-2048 modulus (256 bytes, public exponent e = 65537).
 */
static const u8 amfi_apple_root_ca_mod[] = {
	0xe4, 0x91, 0xa9, 0x09, 0x1f, 0x91, 0xdb, 0x1e, 0x47, 0x50, 0xeb, 0x05,
	0xed, 0x5e, 0x79, 0x84, 0x2d, 0xeb, 0x36, 0xa2, 0x57, 0x4c, 0x55, 0xec,
	0x8b, 0x19, 0x89, 0xde, 0xf9, 0x4b, 0x6c, 0xf5, 0x07, 0xab, 0x22, 0x30,
	0x02, 0xe8, 0x18, 0x3e, 0xf8, 0x50, 0x09, 0xd3, 0x7f, 0x41, 0xa8, 0x98,
	0xf9, 0xd1, 0xca, 0x66, 0x9c, 0x24, 0x6b, 0x11, 0xd0, 0xa3, 0xbb, 0xe4,
	0x1b, 0x2a, 0xc3, 0x1f, 0x95, 0x9e, 0x7a, 0x0c, 0xa4, 0x47, 0x8b, 0x5b,
	0xd4, 0x16, 0x37, 0x33, 0xcb, 0xc4, 0x0f, 0x4d, 0xce, 0x14, 0x69, 0xd1,
	0xc9, 0x19, 0x72, 0xf5, 0x5d, 0x0e, 0xd5, 0x7f, 0x5f, 0x9b, 0xf2, 0x25,
	0x03, 0xba, 0x55, 0x8f, 0x4d, 0x5d, 0x0d, 0xf1, 0x64, 0x35, 0x23, 0x15,
	0x4b, 0x15, 0x59, 0x1d, 0xb3, 0x94, 0xf7, 0xf6, 0x9c, 0x9e, 0xcf, 0x50,
	0xba, 0xc1, 0x58, 0x50, 0x67, 0x8f, 0x08, 0xb4, 0x20, 0xf7, 0xcb, 0xac,
	0x2c, 0x20, 0x6f, 0x70, 0xb6, 0x3f, 0x01, 0x30, 0x8c, 0xb7, 0x43, 0xcf,
	0x0f, 0x9d, 0x3d, 0xf3, 0x2b, 0x49, 0x28, 0x1a, 0xc8, 0xfe, 0xce, 0xb5,
	0xb9, 0x0e, 0xd9, 0x5e, 0x1c, 0xd6, 0xcb, 0x3d, 0xb5, 0x3a, 0xad, 0xf4,
	0x0f, 0x0e, 0x00, 0x92, 0x0b, 0xb1, 0x21, 0x16, 0x2e, 0x74, 0xd5, 0x3c,
	0x0d, 0xdb, 0x62, 0x16, 0xab, 0xa3, 0x71, 0x92, 0x47, 0x53, 0x55, 0xc1,
	0xaf, 0x2f, 0x41, 0xb3, 0xf8, 0xfb, 0xe3, 0x70, 0xcd, 0xe6, 0xa3, 0x4c,
	0x45, 0x7e, 0x1f, 0x4c, 0x6b, 0x50, 0x96, 0x41, 0x89, 0xc4, 0x74, 0x62,
	0x0b, 0x10, 0x83, 0x41, 0x87, 0x33, 0x8a, 0x81, 0xb1, 0x30, 0x58, 0xec,
	0x5a, 0x04, 0x32, 0x8c, 0x68, 0xb3, 0x8f, 0x1d, 0xde, 0x65, 0x73, 0xff,
	0x67, 0x5e, 0x65, 0xbc, 0x49, 0xd8, 0x76, 0x9f, 0x33, 0x14, 0x65, 0xa1,
	0x77, 0x94, 0xc9, 0x2d,
};
static_assert(sizeof(amfi_apple_root_ca_mod) == 256);

static const u8 amfi_apple_root_ca_exp[3] = { 0x01, 0x00, 0x01 };

static bool amfi_ber_skip_indef(struct amfi_ber_cursor *c, unsigned int depth);

static noinline bool amfi_ber_next_depth(struct amfi_ber_cursor *c,
					 struct amfi_ber_elem *out,
					 bool allow_eoc,
					 unsigned int depth)
{
	const u8 *start = c->p;
	const u8 *p = start;
	u8 tag, lb;
	size_t len = 0;

	if (depth > AMFI_BER_MAX_DEPTH || (size_t)(c->end - p) < 2)
		return false;
	tag = *p++;
	lb = *p++;

	if (tag == 0x00 && lb == 0x00) {
		if (!allow_eoc)
			return false;
		c->p = p;
		memset(out, 0, sizeof(*out));
		return true;
	}
	if ((tag & 0x1fU) == 0x1fU)
		return false;

	if (lb == 0x80U) {
		struct amfi_ber_cursor sub;
		const u8 *body_start;

		if (!(tag & 0x20U))
			return false;
		body_start = p;
		sub.p = body_start;
		sub.end = c->end;
		if (!amfi_ber_skip_indef(&sub, depth + 1))
			return false;
		out->tag = tag;
		out->raw = start;
		out->raw_len = (size_t)(sub.p - start);
		out->val = body_start;
		out->val_len = (size_t)((sub.p - 2) - body_start);
		c->p = sub.p;
		return true;
	}

	if (lb & 0x80U) {
		unsigned int n = lb & 0x7fU;

		if (n == 0 || n > 4 || (size_t)(c->end - p) < n)
			return false;
		while (n--)
			len = (len << 8) | *p++;
	} else {
		len = lb;
	}
	if (len > (size_t)(c->end - p))
		return false;

	out->tag = tag;
	out->raw = start;
	out->raw_len = (size_t)(p + len - start);
	out->val = p;
	out->val_len = len;
	c->p = p + len;
	return true;
}

static bool amfi_ber_skip_indef(struct amfi_ber_cursor *c, unsigned int depth)
{
	while (c->p < c->end) {
		struct amfi_ber_elem e;

		if (!amfi_ber_next_depth(c, &e, true, depth))
			return false;
		if (e.tag == 0x00 && !e.raw)
			return true;
	}
	return false;
}

static bool amfi_ber_next(struct amfi_ber_cursor *c, struct amfi_ber_elem *out)
{
	return amfi_ber_next_depth(c, out, false, 0);
}

static bool amfi_ber_take(struct amfi_ber_cursor *c, u8 expected_tag,
			  struct amfi_ber_elem *out)
{
	return amfi_ber_next(c, out) && out->tag == expected_tag;
}

static bool amfi_oid_eq(const struct amfi_ber_elem *e,
			const u8 *oid, size_t oid_len)
{
	return e->tag == 0x06U && e->val_len == oid_len &&
	       !memcmp(e->val, oid, oid_len);
}

static enum amfi_cms_hash_alg amfi_parse_hash_oid(const struct amfi_ber_elem *oid)
{
	static const u8 oid_sha1[] = { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
	static const u8 oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
	static const u8 oid_sha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };

	if (amfi_oid_eq(oid, oid_sha256, sizeof(oid_sha256)))
		return AMFI_CMS_HASH_SHA256;
	if (amfi_oid_eq(oid, oid_sha384, sizeof(oid_sha384)))
		return AMFI_CMS_HASH_SHA384;
	if (amfi_oid_eq(oid, oid_sha1, sizeof(oid_sha1)))
		return AMFI_CMS_HASH_SHA1;
	return AMFI_CMS_HASH_NONE;
}

static enum amfi_cms_hash_alg amfi_parse_alg_id(const struct amfi_ber_elem *seq,
						bool want_rsa_sig,
						bool *is_plain_rsa_out)
{
	static const u8 oid_rsa_sha1[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 };
	static const u8 oid_rsa_sha256[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b };
	static const u8 oid_rsa_sha384[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c };
	static const u8 oid_rsa_enc[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
	struct amfi_ber_cursor c = { .p = seq->val, .end = seq->val + seq->val_len };
	struct amfi_ber_elem oid;

	if (is_plain_rsa_out)
		*is_plain_rsa_out = false;
	if (seq->tag != 0x30U || !amfi_ber_take(&c, 0x06U, &oid))
		return AMFI_CMS_HASH_NONE;
	if (!want_rsa_sig)
		return amfi_parse_hash_oid(&oid);
	if (amfi_oid_eq(&oid, oid_rsa_sha256, sizeof(oid_rsa_sha256)))
		return AMFI_CMS_HASH_SHA256;
	if (amfi_oid_eq(&oid, oid_rsa_sha384, sizeof(oid_rsa_sha384)))
		return AMFI_CMS_HASH_SHA384;
	if (amfi_oid_eq(&oid, oid_rsa_sha1, sizeof(oid_rsa_sha1)))
		return AMFI_CMS_HASH_SHA1;
	if (amfi_oid_eq(&oid, oid_rsa_enc, sizeof(oid_rsa_enc))) {
		if (is_plain_rsa_out)
			*is_plain_rsa_out = true;
		return AMFI_CMS_HASH_SHA256;
	}
	return AMFI_CMS_HASH_NONE;
}

static size_t amfi_cms_hash_compute(enum amfi_cms_hash_alg alg,
				    const u8 *data, size_t len, u8 out[48])
{
	switch (alg) {
	case AMFI_CMS_HASH_SHA1:
		sha1(data, len, out);
		return SHA1_DIGEST_SIZE;
	case AMFI_CMS_HASH_SHA256:
		sha256(data, len, out);
		return SHA256_DIGEST_SIZE;
	case AMFI_CMS_HASH_SHA384:
		sha384(data, len, out);
		return SHA384_DIGEST_SIZE;
	default:
		return 0;
	}
}

struct amfi_rsa_ws {
	u32 n[AMFI_RSA_MAX_LIMBS];
	u32 r2[AMFI_RSA_MAX_LIMBS];
	u32 sig_m[AMFI_RSA_MAX_LIMBS];
	u32 acc_m[AMFI_RSA_MAX_LIMBS];
	u32 one[AMFI_RSA_MAX_LIMBS];
	u32 tmp[AMFI_RSA_MAX_LIMBS + 2];
	u8 em[AMFI_RSA_MAX_BYTES];
};

static int amfi_limbs_cmp(const u32 *a, const u32 *b, u32 k)
{
	for (u32 i = k; i > 0; i--) {
		if (a[i - 1] != b[i - 1])
			return a[i - 1] > b[i - 1] ? 1 : -1;
	}
	return 0;
}

static void amfi_limbs_sub(u32 *a, const u32 *b, u32 k)
{
	u64 borrow = 0;

	for (u32 i = 0; i < k; i++) {
		u64 ai = a[i];
		u64 bi = (u64)b[i] + borrow;

		a[i] = (u32)(ai - bi);
		borrow = ai < bi ? 1 : 0;
	}
}

static void amfi_mont_mul(u32 *out, const u32 *a, const u32 *b,
			  const u32 *n, u32 n0_inv, u32 k, u32 *t)
{
	memset(t, 0, (k + 2) * sizeof(u32));
	for (u32 i = 0; i < k; i++) {
		u64 carry = 0;
		u32 m;

		for (u32 j = 0; j < k; j++) {
			u64 prod = (u64)a[j] * b[i] + t[j] + carry;

			t[j] = (u32)prod;
			carry = prod >> 32;
		}
		carry += t[k];
		t[k] = (u32)carry;
		t[k + 1] = (u32)(carry >> 32);

		m = t[0] * n0_inv;
		carry = ((u64)t[0] + (u64)m * n[0]) >> 32;
		for (u32 j = 1; j < k; j++) {
			u64 prod = (u64)m * n[j] + t[j] + carry;

			t[j - 1] = (u32)prod;
			carry = prod >> 32;
		}
		carry += t[k];
		t[k - 1] = (u32)carry;
		t[k] = t[k + 1] + (u32)(carry >> 32);
		t[k + 1] = 0;
	}
	if (t[k] || amfi_limbs_cmp(t, n, k) >= 0)
		amfi_limbs_sub(t, n, k);
	memcpy(out, t, k * sizeof(u32));
}

static void amfi_bytes_to_limbs(const u8 *be, size_t len, u32 *limbs, u32 k)
{
	memset(limbs, 0, k * sizeof(u32));
	for (size_t i = 0; i < len; i++) {
		size_t byte_pos = len - 1 - i;

		limbs[i / 4] |= (u32)be[byte_pos] << ((i % 4) * 8);
	}
}

static void amfi_limbs_to_bytes(const u32 *limbs, size_t len, u8 *be)
{
	for (size_t i = 0; i < len; i++) {
		size_t byte_pos = len - 1 - i;

		be[byte_pos] = (u8)(limbs[i / 4] >> ((i % 4) * 8));
	}
}

static noinline bool amfi_rsa_verify_pkcs1(struct amfi_rsa_ws *ws,
					   const u8 *mod, size_t mod_len,
					   const u8 *exp, size_t exp_len,
					   const u8 *sig, size_t sig_len,
					   enum amfi_cms_hash_alg alg,
					   const u8 *digest, size_t digest_len)
{
	static const u8 di_sha1[] = {
		0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
		0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
	};
	static const u8 di_sha256[] = {
		0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
		0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
		0x00, 0x04, 0x20,
	};
	static const u8 di_sha384[] = {
		0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
		0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
		0x00, 0x04, 0x30,
	};
	const u8 *di = NULL;
	size_t di_len = 0, ps_end;
	u32 k, inv, n0_inv;
	bool started = false;

	while (mod_len > 0 && mod[0] == 0x00) {
		mod++;
		mod_len--;
	}
	while (exp_len > 0 && exp[0] == 0x00) {
		exp++;
		exp_len--;
	}
	if (sig_len == mod_len + 1 && sig[0] == 0x00) {
		sig++;
		sig_len--;
	}
	if (mod_len < 128 || mod_len > AMFI_RSA_MAX_BYTES ||
	    (mod_len % 4) != 0 || !(mod[0] & 0x80U) || !(mod[mod_len - 1] & 1U) ||
	    exp_len == 0 || exp_len > 8 || !(exp[exp_len - 1] & 1U) ||
	    sig_len != mod_len)
		return false;

	switch (alg) {
	case AMFI_CMS_HASH_SHA1:
		di = di_sha1;
		di_len = sizeof(di_sha1);
		break;
	case AMFI_CMS_HASH_SHA256:
		di = di_sha256;
		di_len = sizeof(di_sha256);
		break;
	case AMFI_CMS_HASH_SHA384:
		di = di_sha384;
		di_len = sizeof(di_sha384);
		break;
	default:
		return false;
	}
	if (3 + 8 + di_len + digest_len > mod_len)
		return false;

	k = (u32)(mod_len / 4);
	amfi_bytes_to_limbs(mod, mod_len, ws->n, k);
	amfi_bytes_to_limbs(sig, sig_len, ws->sig_m, k);
	if (amfi_limbs_cmp(ws->sig_m, ws->n, k) >= 0)
		return false;

	inv = 1;
	for (int i = 0; i < 5; i++)
		inv *= 2U - ws->n[0] * inv;
	n0_inv = -inv;

	memset(ws->r2, 0, k * sizeof(u32));
	ws->r2[0] = 1;
	for (u32 bit = 0; bit < 2U * k * 32U; bit++) {
		u32 carry = 0;

		for (u32 i = 0; i < k; i++) {
			u32 next_carry = ws->r2[i] >> 31;

			ws->r2[i] = (ws->r2[i] << 1) | carry;
			carry = next_carry;
		}
		if (carry || amfi_limbs_cmp(ws->r2, ws->n, k) >= 0)
			amfi_limbs_sub(ws->r2, ws->n, k);
	}

	memset(ws->one, 0, k * sizeof(u32));
	ws->one[0] = 1;
	amfi_mont_mul(ws->acc_m, ws->one, ws->r2, ws->n, n0_inv, k, ws->tmp);
	amfi_mont_mul(ws->sig_m, ws->sig_m, ws->r2, ws->n, n0_inv, k, ws->tmp);

	for (size_t bi = 0; bi < exp_len; bi++) {
		for (int b = 7; b >= 0; b--) {
			bool bit = (exp[bi] >> b) & 1U;

			if (!started) {
				if (!bit)
					continue;
				memcpy(ws->acc_m, ws->sig_m, k * sizeof(u32));
				started = true;
				continue;
			}
			amfi_mont_mul(ws->acc_m, ws->acc_m, ws->acc_m,
				      ws->n, n0_inv, k, ws->tmp);
			if (bit)
				amfi_mont_mul(ws->acc_m, ws->acc_m, ws->sig_m,
					      ws->n, n0_inv, k, ws->tmp);
		}
	}
	amfi_mont_mul(ws->acc_m, ws->acc_m, ws->one, ws->n, n0_inv, k, ws->tmp);
	amfi_limbs_to_bytes(ws->acc_m, mod_len, ws->em);

	ps_end = mod_len - di_len - digest_len - 1;
	if (ws->em[0] != 0x00 || ws->em[1] != 0x01 || ws->em[ps_end] != 0x00)
		return false;
	for (size_t i = 2; i < ps_end; i++) {
		if (ws->em[i] != 0xffU)
			return false;
	}
	return !memcmp(ws->em + ps_end + 1, di, di_len) &&
	       !memcmp(ws->em + ps_end + 1 + di_len, digest, digest_len);
}

struct amfi_x509_cert {
	const u8 *tbs;
	size_t tbs_len;
	const u8 *serial;
	size_t serial_len;
	const u8 *issuer;
	size_t issuer_len;
	const u8 *subject;
	size_t subject_len;
	const u8 *mod;
	size_t mod_len;
	const u8 *exp;
	size_t exp_len;
	const u8 *sig;
	size_t sig_len;
	enum amfi_cms_hash_alg sig_alg;
	bool is_ca;
	bool has_apple_mac_platform_oid;
	bool is_apple_cs_ca_subject;
	bool is_apple_root_issuer;
};

struct amfi_cms_ws {
	struct amfi_rsa_ws rsa;
	struct amfi_x509_cert certs[AMFI_CMS_MAX_CERTS];
	u8 hash_a[48];
	u8 hash_b[48];
};

static noinline bool amfi_name_has_cn(const u8 *name_val, size_t name_len,
				      const char *expected_cn)
{
	static const u8 oid_cn[] = { 0x55, 0x04, 0x03 };
	struct amfi_ber_cursor c = { .p = name_val, .end = name_val + name_len };
	struct amfi_ber_elem el, oid, val;
	size_t cn_len = strlen(expected_cn);

	while (c.p < c.end) {
		struct amfi_ber_cursor sc;

		if (!amfi_ber_take(&c, 0x31U, &el))
			return false;
		sc.p = el.val;
		sc.end = el.val + el.val_len;
		while (sc.p < sc.end) {
			struct amfi_ber_cursor ac;

			if (!amfi_ber_take(&sc, 0x30U, &el))
				return false;
			ac.p = el.val;
			ac.end = el.val + el.val_len;
			if (!amfi_ber_take(&ac, 0x06U, &oid) ||
			    !amfi_ber_next(&ac, &val))
				return false;
			if (amfi_oid_eq(&oid, oid_cn, sizeof(oid_cn)) &&
			    val.val_len == cn_len &&
			    !memcmp(val.val, expected_cn, cn_len))
				return true;
		}
	}
	return false;
}

static noinline bool amfi_parse_x509_spki(const u8 *spki_val, size_t spki_len,
					  struct amfi_x509_cert *out)
{
	static const u8 oid_rsa_enc[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
	struct amfi_ber_cursor sc = { .p = spki_val, .end = spki_val + spki_len };
	struct amfi_ber_cursor sub;
	struct amfi_ber_elem a, b;

	if (!amfi_ber_take(&sc, 0x30U, &a) ||
	    !amfi_ber_take(&sc, 0x03U, &b) ||
	    b.val_len < 2 || b.val[0] != 0x00)
		return false;

	sub.p = a.val;
	sub.end = a.val + a.val_len;
	if (!amfi_ber_take(&sub, 0x06U, &a) ||
	    !amfi_oid_eq(&a, oid_rsa_enc, sizeof(oid_rsa_enc)))
		return false;

	sub.p = b.val + 1;
	sub.end = b.val + b.val_len;
	if (!amfi_ber_take(&sub, 0x30U, &a))
		return false;

	sub.p = a.val;
	sub.end = a.val + a.val_len;
	if (!amfi_ber_take(&sub, 0x02U, &a) ||
	    !amfi_ber_take(&sub, 0x02U, &b) ||
	    sub.p != sub.end)
		return false;
	out->mod = a.val;
	out->mod_len = a.val_len;
	out->exp = b.val;
	out->exp_len = b.val_len;
	return true;
}

static noinline bool amfi_parse_x509_exts(const u8 *opt_val, size_t opt_len,
					  struct amfi_x509_cert *out)
{
	static const u8 oid_basic_constraints[] = { 0x55, 0x1d, 0x13 };
	/* 1.2.840.113635.100.6.22: CORETRUST_POLICY_MAC_PLATFORM */
	static const u8 oid_apple_mac_platform[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x16,
	};
	struct amfi_ber_cursor ec = { .p = opt_val, .end = opt_val + opt_len };
	struct amfi_ber_cursor xc;
	struct amfi_ber_elem el, eoid, eval;

	if (!amfi_ber_take(&ec, 0x30U, &el))
		return false;
	xc.p = el.val;
	xc.end = el.val + el.val_len;
	while (xc.p < xc.end) {
		struct amfi_ber_cursor ic;

		if (!amfi_ber_take(&xc, 0x30U, &el))
			return false;
		ic.p = el.val;
		ic.end = el.val + el.val_len;
		if (!amfi_ber_take(&ic, 0x06U, &eoid) ||
		    !amfi_ber_next(&ic, &eval))
			return false;
		if (eval.tag == 0x01U) {
			if (!amfi_ber_take(&ic, 0x04U, &eval))
				return false;
		} else if (eval.tag != 0x04U) {
			return false;
		}

		if (amfi_oid_eq(&eoid, oid_apple_mac_platform,
				sizeof(oid_apple_mac_platform))) {
			out->has_apple_mac_platform_oid = true;
		} else if (amfi_oid_eq(&eoid, oid_basic_constraints,
				       sizeof(oid_basic_constraints))) {
			struct amfi_ber_cursor bc = {
				.p = eval.val,
				.end = eval.val + eval.val_len,
			};

			if (!amfi_ber_take(&bc, 0x30U, &el))
				return false;
			bc.p = el.val;
			bc.end = el.val + el.val_len;
			if (bc.p < bc.end && amfi_ber_next(&bc, &el) &&
			    el.tag == 0x01U && el.val_len == 1 &&
			    el.val[0] != 0)
				out->is_ca = true;
		}
	}
	return true;
}

static noinline bool amfi_parse_x509_cert(const struct amfi_ber_elem *cert_elem,
					  struct amfi_x509_cert *out)
{
	struct amfi_ber_cursor top = {
		.p = cert_elem->val,
		.end = cert_elem->val + cert_elem->val_len,
	};
	struct amfi_ber_cursor tc;
	struct amfi_ber_elem tbs, el;

	memset(out, 0, sizeof(*out));
	if (cert_elem->tag != 0x30U || !amfi_ber_take(&top, 0x30U, &tbs))
		return false;
	out->tbs = tbs.raw;
	out->tbs_len = tbs.raw_len;

	if (!amfi_ber_take(&top, 0x30U, &el))
		return false;
	out->sig_alg = amfi_parse_alg_id(&el, true, NULL);
	if (out->sig_alg == AMFI_CMS_HASH_NONE)
		return false;

	if (!amfi_ber_take(&top, 0x03U, &el) || top.p != top.end ||
	    el.val_len < 2 || el.val[0] != 0x00)
		return false;
	out->sig = el.val + 1;
	out->sig_len = el.val_len - 1;

	tc.p = tbs.val;
	tc.end = tbs.val + tbs.val_len;
	if (!amfi_ber_next(&tc, &el))
		return false;
	if (el.tag == 0xa0U && !amfi_ber_next(&tc, &el))
		return false;
	if (el.tag != 0x02U)
		return false;
	out->serial = el.val;
	out->serial_len = el.val_len;

	if (!amfi_ber_take(&tc, 0x30U, &el)) /* signature AlgorithmIdentifier */
		return false;
	if (!amfi_ber_take(&tc, 0x30U, &el)) /* issuer */
		return false;
	out->issuer = el.raw;
	out->issuer_len = el.raw_len;
	out->is_apple_root_issuer =
		amfi_name_has_cn(el.val, el.val_len, "Apple Root CA");

	if (!amfi_ber_take(&tc, 0x30U, &el)) /* validity */
		return false;
	if (!amfi_ber_take(&tc, 0x30U, &el)) /* subject */
		return false;
	out->subject = el.raw;
	out->subject_len = el.raw_len;
	out->is_apple_cs_ca_subject =
		amfi_name_has_cn(el.val, el.val_len,
				 "Apple Code Signing Certification Authority");

	if (!amfi_ber_take(&tc, 0x30U, &el) ||
	    !amfi_parse_x509_spki(el.val, el.val_len, out))
		return false;

	while (tc.p < tc.end) {
		if (!amfi_ber_next(&tc, &el))
			return false;
		if (el.tag == 0xa3U &&
		    !amfi_parse_x509_exts(el.val, el.val_len, out))
			return false;
	}
	return true;
}

static noinline bool amfi_verify_cms_signer_info(
	struct amfi_cms_ws *ws, const struct amfi_x509_cert *leaf,
	const u8 *sinfos_val, size_t sinfos_len,
	const u8 *primary_cd, u32 primary_cd_len,
	bool need_agility, enum amfi_cms_hash_alg want_best_alg,
	const u8 *best_digest, size_t best_digest_len)
{
	static const u8 oid_data[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
	};
	static const u8 oid_content_type[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
	};
	static const u8 oid_msg_digest[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
	};
	static const u8 oid_hash_agility_v2[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x09, 0x02,
	};
	struct amfi_ber_cursor sic = { .p = sinfos_val, .end = sinfos_val + sinfos_len };
	struct amfi_ber_cursor sc, sub;
	struct amfi_ber_elem el, sattrs, sig_oct;
	u8 *sattrs_buf __free(kvfree) = NULL;
	enum amfi_cms_hash_alg dalg, salg;
	bool plain_rsa = false, saw_ct = false, saw_md = false, saw_agility = false;
	size_t cd_hlen, sattrs_hlen;

	if (!amfi_ber_take(&sic, 0x30U, &el))
		return false;
	sc.p = el.val;
	sc.end = el.val + el.val_len;

	if (!amfi_ber_take(&sc, 0x02U, &el) || /* version */
	    !amfi_ber_take(&sc, 0x30U, &el))   /* issuerAndSerialNumber */
		return false;

	sub.p = el.val;
	sub.end = el.val + el.val_len;
	if (!amfi_ber_take(&sub, 0x30U, &el) ||
	    el.raw_len != leaf->issuer_len ||
	    memcmp(el.raw, leaf->issuer, leaf->issuer_len) != 0)
		return false;
	if (!amfi_ber_take(&sub, 0x02U, &el) || sub.p != sub.end ||
	    el.val_len != leaf->serial_len ||
	    memcmp(el.val, leaf->serial, leaf->serial_len) != 0)
		return false;

	if (!amfi_ber_take(&sc, 0x30U, &el))
		return false;
	dalg = amfi_parse_alg_id(&el, false, NULL);
	if (dalg == AMFI_CMS_HASH_NONE)
		return false;

	if (!amfi_ber_take(&sc, 0xa0U, &sattrs) ||
	    !amfi_ber_take(&sc, 0x30U, &el) ||
	    !amfi_ber_take(&sc, 0x04U, &sig_oct))
		return false;
	salg = amfi_parse_alg_id(&el, true, &plain_rsa);
	if (salg == AMFI_CMS_HASH_NONE)
		return false;
	if (plain_rsa)
		salg = dalg;

	cd_hlen = amfi_cms_hash_compute(dalg, primary_cd, primary_cd_len,
					ws->hash_a);
	if (!cd_hlen)
		return false;

	sub.p = sattrs.val;
	sub.end = sattrs.val + sattrs.val_len;
	while (sub.p < sub.end) {
		struct amfi_ber_cursor atc, asc;
		struct amfi_ber_elem aoid, aset;

		if (!amfi_ber_take(&sub, 0x30U, &el))
			return false;
		atc.p = el.val;
		atc.end = el.val + el.val_len;
		if (!amfi_ber_take(&atc, 0x06U, &aoid) ||
		    !amfi_ber_take(&atc, 0x31U, &aset) ||
		    atc.p != atc.end)
			return false;
		asc.p = aset.val;
		asc.end = aset.val + aset.val_len;

		if (amfi_oid_eq(&aoid, oid_content_type,
				sizeof(oid_content_type))) {
			if (saw_ct || !amfi_ber_take(&asc, 0x06U, &el) ||
			    asc.p != asc.end ||
			    !amfi_oid_eq(&el, oid_data, sizeof(oid_data)))
				return false;
			saw_ct = true;
		} else if (amfi_oid_eq(&aoid, oid_msg_digest,
				       sizeof(oid_msg_digest))) {
			if (saw_md || !amfi_ber_take(&asc, 0x04U, &el) ||
			    asc.p != asc.end || el.val_len != cd_hlen ||
			    memcmp(el.val, ws->hash_a, cd_hlen) != 0)
				return false;
			saw_md = true;
		} else if (amfi_oid_eq(&aoid, oid_hash_agility_v2,
				       sizeof(oid_hash_agility_v2))) {
			while (asc.p < asc.end) {
				struct amfi_ber_cursor hc;
				struct amfi_ber_elem hoid;

				if (!amfi_ber_take(&asc, 0x30U, &el))
					return false;
				hc.p = el.val;
				hc.end = el.val + el.val_len;
				if (!amfi_ber_take(&hc, 0x06U, &hoid) ||
				    !amfi_ber_take(&hc, 0x04U, &el) ||
				    hc.p != hc.end)
					return false;
				if (amfi_parse_hash_oid(&hoid) == want_best_alg) {
					if (el.val_len < best_digest_len ||
					    memcmp(el.val, best_digest,
						   best_digest_len) != 0)
						return false;
					saw_agility = true;
				}
			}
		}
	}

	if (!saw_ct || !saw_md || (need_agility && !saw_agility) ||
	    sattrs.raw_len < 2 || sattrs.raw_len > SZ_64K)
		return false;

	sattrs_buf = kvmalloc(sattrs.raw_len, GFP_KERNEL);
	if (!sattrs_buf)
		return false;
	memcpy(sattrs_buf, sattrs.raw, sattrs.raw_len);
	sattrs_buf[0] = 0x31U; /* RFC 5652 §5.4: IMPLICIT [0] -> SET */

	sattrs_hlen = amfi_cms_hash_compute(salg, sattrs_buf, sattrs.raw_len,
					    ws->hash_b);
	if (!sattrs_hlen)
		return false;
	return amfi_rsa_verify_pkcs1(&ws->rsa, leaf->mod, leaf->mod_len,
				     leaf->exp, leaf->exp_len,
				     sig_oct.val, sig_oct.val_len,
				     salg, ws->hash_b, sattrs_hlen);
}

static noinline bool amfi_verify_cms_apple_platform(
	const u8 *cms, u32 cms_len,
	const u8 *primary_cd, u32 primary_cd_len,
	const u8 *best_cd, u8 best_hash_type,
	const u8 *best_digest, size_t best_digest_len)
{
	static const u8 oid_signed_data[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
	};
	struct amfi_cms_ws *ws __free(kfree) = NULL;
	struct amfi_ber_cursor cur;
	struct amfi_ber_elem el;
	const u8 *certs_val = NULL, *sinfos_val = NULL;
	size_t certs_len = 0, sinfos_len = 0;
	u32 n_certs = 0;
	const struct amfi_x509_cert *interm = NULL, *leaf = NULL;
	enum amfi_cms_hash_alg want_best_alg;

	if (!cms || cms_len < 64 || !primary_cd || !primary_cd_len ||
	    !best_cd || !best_digest || !best_digest_len)
		return false;

	switch (best_hash_type) {
	case AMFI_CS_HASHTYPE_SHA1:
		want_best_alg = AMFI_CMS_HASH_SHA1;
		break;
	case AMFI_CS_HASHTYPE_SHA256:
	case AMFI_CS_HASHTYPE_SHA256_TRUNC:
		want_best_alg = AMFI_CMS_HASH_SHA256;
		break;
	case AMFI_CS_HASHTYPE_SHA384:
		want_best_alg = AMFI_CMS_HASH_SHA384;
		break;
	default:
		return false;
	}

	ws = kzalloc(sizeof(*ws), GFP_KERNEL);
	if (!ws)
		return false;

	cur.p = cms;
	cur.end = cms + cms_len;
	if (!amfi_ber_take(&cur, 0x30U, &el))
		return false;
	cur.p = el.val;
	cur.end = el.val + el.val_len;
	if (!amfi_ber_take(&cur, 0x06U, &el) ||
	    !amfi_oid_eq(&el, oid_signed_data, sizeof(oid_signed_data)) ||
	    !amfi_ber_take(&cur, 0xa0U, &el))
		return false;

	cur.p = el.val;
	cur.end = el.val + el.val_len;
	if (!amfi_ber_take(&cur, 0x30U, &el))
		return false;

	cur.p = el.val;
	cur.end = el.val + el.val_len;
	if (!amfi_ber_take(&cur, 0x02U, &el) || /* version */
	    !amfi_ber_take(&cur, 0x31U, &el) || /* digestAlgorithms */
	    !amfi_ber_take(&cur, 0x30U, &el))   /* encapContentInfo */
		return false;

	while (cur.p < cur.end) {
		if (!amfi_ber_next(&cur, &el))
			return false;
		if (el.tag == 0xa0U && !certs_val) {
			certs_val = el.val;
			certs_len = el.val_len;
		} else if (el.tag == 0x31U && !sinfos_val) {
			sinfos_val = el.val;
			sinfos_len = el.val_len;
		}
	}
	if (!certs_val || !sinfos_val)
		return false;

	cur.p = certs_val;
	cur.end = certs_val + certs_len;
	while (cur.p < cur.end) {
		if (!amfi_ber_next(&cur, &el))
			return false;
		if (el.tag != 0x30U)
			continue;
		if (n_certs >= AMFI_CMS_MAX_CERTS)
			return false;
		if (amfi_parse_x509_cert(&el, &ws->certs[n_certs]))
			n_certs++;
	}

	for (u32 i = 0; i < n_certs; i++) {
		const struct amfi_x509_cert *c = &ws->certs[i];
		size_t hlen;

		if (!c->is_ca || !c->is_apple_cs_ca_subject ||
		    !c->is_apple_root_issuer)
			continue;
		hlen = amfi_cms_hash_compute(c->sig_alg, c->tbs, c->tbs_len,
					     ws->hash_a);
		if (hlen &&
		    amfi_rsa_verify_pkcs1(&ws->rsa,
					  amfi_apple_root_ca_mod,
					  sizeof(amfi_apple_root_ca_mod),
					  amfi_apple_root_ca_exp,
					  sizeof(amfi_apple_root_ca_exp),
					  c->sig, c->sig_len,
					  c->sig_alg, ws->hash_a, hlen)) {
			interm = c;
			break;
		}
	}
	if (!interm)
		return false;

	for (u32 i = 0; i < n_certs; i++) {
		const struct amfi_x509_cert *c = &ws->certs[i];
		size_t hlen;

		if (c->is_ca || !c->has_apple_mac_platform_oid ||
		    c->issuer_len != interm->subject_len ||
		    memcmp(c->issuer, interm->subject, c->issuer_len) != 0)
			continue;
		hlen = amfi_cms_hash_compute(c->sig_alg, c->tbs, c->tbs_len,
					     ws->hash_a);
		if (hlen &&
		    amfi_rsa_verify_pkcs1(&ws->rsa,
					  interm->mod, interm->mod_len,
					  interm->exp, interm->exp_len,
					  c->sig, c->sig_len,
					  c->sig_alg, ws->hash_a, hlen)) {
			leaf = c;
			break;
		}
	}
	if (!leaf)
		return false;

	return amfi_verify_cms_signer_info(ws, leaf, sinfos_val, sinfos_len,
					   primary_cd, primary_cd_len,
					   best_cd != primary_cd, want_best_alg,
					   best_digest, best_digest_len);
}

static void amfi_classify_validation_category(struct macho_amfi_cs *cs,
					      u32 tc_cats, u32 cd_flags,
					      bool has_cms,
					      bool cms_apple_platform)
{
	if ((tc_cats || cms_apple_platform) &&
	    !(cd_flags & MACHO_AMFI_CS_ADHOC) && has_cms) {
		cs->is_platform_binary = true;
		cs->on_authapfs_volume = cs->on_authapfs_volume ||
					 cs->on_system_volume;
		cs->validation_category = MACHO_CS_VAL_CAT_PLATFORM;
		cs->in_tc_with_ccat = (tc_cats & ~BIT(0)) != 0;
		cs->csflags |= MACHO_AMFI_CS_SIGNED |
			       MACHO_AMFI_CS_PLATFORM_BINARY;
	} else if ((cd_flags & MACHO_AMFI_CS_ADHOC) || !has_cms) {
		cs->is_platform_binary = false;
		cs->validation_category =
			(cs->has_cdhash &&
			 macho_amfi_local_signing_authorized(cs->cdhash)) ?
			MACHO_CS_VAL_CAT_LOCAL_SIGNING :
			MACHO_CS_VAL_CAT_NONE;
		cs->csflags |= MACHO_AMFI_CS_ADHOC;
	} else {
		cs->is_platform_binary = false;
		if (cs->has_cdhash &&
		    macho_amfi_local_signing_authorized(cs->cdhash))
			cs->validation_category = MACHO_CS_VAL_CAT_LOCAL_SIGNING;
		else if (cs->has_team_id)
			cs->validation_category = MACHO_CS_VAL_CAT_DEVELOPER_ID;
		else
			cs->validation_category = MACHO_CS_VAL_CAT_NONE;
		cs->csflags |= MACHO_AMFI_CS_SIGNED;
	}

	if (!cs->is_platform_binary)
		cs->csflags &= ~(MACHO_AMFI_CS_PLATFORM_BINARY |
				 MACHO_AMFI_CS_INSTALLER |
				 MACHO_AMFI_CS_EXEC_INHERIT_SIP |
				 MACHO_AMFI_CS_DATAVAULT_CONTROLLER |
				 MACHO_AMFI_CS_NVRAM_UNRESTRICTED);

	if (cs->disable_lv)
		cs->csflags &= ~(MACHO_AMFI_CS_REQUIRE_LV |
				 MACHO_AMFI_CS_FORCED_LV);
	else if (cs->csflags & MACHO_AMFI_CS_RUNTIME)
		cs->csflags |= MACHO_AMFI_CS_FORCED_LV;
}

static int amfi_verify_aux_slot(const u8 *cd, u32 hash_off, u32 n_special,
				u8 hash_type, u8 hash_size,
				unsigned int slot, u32 expected_magic,
				const u8 *blob, u32 blob_len)
{
	const u8 *slot_hash = (n_special >= slot) ?
			      (cd + hash_off - (size_t)slot * hash_size) : NULL;
	bool hash_nonzero = slot_hash &&
			    memchr_inv(slot_hash, 0, hash_size) != NULL;
	u8 digest[48];
	size_t digest_len = 0;

	if (!blob) {
		/* Anti-stripping check: non-zero special slot without sub-blob */
		return hash_nonzero ? -ELIBBAD : 0;
	}
	if (!slot_hash || blob_len < 8 ||
	    get_unaligned_be32(blob) != expected_magic)
		return -ELIBBAD;
	if (!amfi_compute_cd_digest(hash_type, blob, blob_len,
				    digest, &digest_len) ||
	    digest_len != hash_size ||
	    memcmp(digest, slot_hash, hash_size) != 0)
		return -ELIBBAD;
	return 0;
}

static int amfi_parse_superblob(struct file *file, u64 slice_start,
				const u8 *sig, u32 sig_len, u32 sig_file_off,
				bool strict_verify,
				struct macho_amfi_cs *cs,
				struct amfi_embedded_constraints *ec_out)
{
	static const u8 hash_ranks[] = {
		[AMFI_CS_HASHTYPE_SHA1] = 1,
		[AMFI_CS_HASHTYPE_SHA256_TRUNC] = 2,
		[AMFI_CS_HASHTYPE_SHA256] = 3,
		[AMFI_CS_HASHTYPE_SHA384] = 4,
	};
	const u8 *best_cd = NULL, *sha256_cd = NULL, *primary_cd = NULL;
	const u8 *cms_blob = NULL;
	u32 best_cd_len = 0, sha256_cd_len = 0, primary_cd_len = 0, cms_len = 0;
	unsigned int best_rank = 0;
	const u8 *slot_blobs[12] = {};
	u32 slot_lens[12] = {};
	bool slot_seen[12] = {};
	bool has_cms = false, has_primary_cd = false;
	u32 seen_cd_mask = 0;
	u32 cd_ver, cd_flags, hash_off, ident_off, n_special, n_code, code_limit;
	u32 cd_hdr_min = 44, team_off = 0;
	u8 hash_size, hash_type, page_shift;
	u8 full_digest[48];
	size_t digest_sz = 0;
	u32 tc_cats = 0;
	int err;

	if (sig_len < 8)
		return -ELIBBAD;

	if (get_unaligned_be32(sig) == MACHO_CSMAGIC_CODEDIRECTORY) {
		u32 len = get_unaligned_be32(sig + 4);

		if (len < 44 || len > sig_len)
			return -ELIBBAD;
		best_cd = sig;
		best_cd_len = len;
		has_primary_cd = true;
	} else {
		u32 total, count;

		if (sig_len < 12 ||
		    get_unaligned_be32(sig) != MACHO_CSMAGIC_EMBEDDED_SIGNATURE)
			return -ELIBBAD;
		total = get_unaligned_be32(sig + 4);
		count = get_unaligned_be32(sig + 8);
		if (total < 12 || total > sig_len || count > (total - 12) / 8 ||
		    count > 64)
			return -ELIBBAD;

		for (u32 i = 0; i < count; i++) {
			const u8 *idx = sig + 12 + i * 8;
			u32 type = get_unaligned_be32(idx);
			u32 off = get_unaligned_be32(idx + 4);
			const u8 *blob;
			u32 blen;

			if (off < 12 + count * 8 || off > total - 8)
				return -ELIBBAD;
			blob = sig + off;
			blen = get_unaligned_be32(blob + 4);
			if (blen < 8 || blen > total - off)
				return -ELIBBAD;

			if (type == MACHO_CSSLOT_CODEDIRECTORY ||
			    (type >= MACHO_CSSLOT_ALTERNATE_CODEDIRECTORIES &&
			     type < MACHO_CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT)) {
				u32 bit = type ?
					  BIT(type - MACHO_CSSLOT_ALTERNATE_CODEDIRECTORIES + 1) :
					  BIT(0);
				u8 htype;
				unsigned int rank;

				if ((seen_cd_mask & bit) || blen < 44 ||
				    get_unaligned_be32(blob) != MACHO_CSMAGIC_CODEDIRECTORY)
					return -ELIBBAD;
				seen_cd_mask |= bit;
				if (type == 0) {
					has_primary_cd = true;
					primary_cd = blob;
					primary_cd_len = blen;
				}
				htype = blob[37];
				rank = htype < ARRAY_SIZE(hash_ranks) ?
				       hash_ranks[htype] : 0;
				if (htype == AMFI_CS_HASHTYPE_SHA256 && !sha256_cd) {
					sha256_cd = blob;
					sha256_cd_len = blen;
				}
				if (rank > best_rank) {
					best_rank = rank;
					best_cd = blob;
					best_cd_len = blen;
				}
			} else if (type < ARRAY_SIZE(slot_blobs)) {
				if (slot_seen[type])
					return -ELIBBAD;
				slot_seen[type] = true;
				slot_blobs[type] = blob;
				slot_lens[type] = blen;
			} else if (type == MACHO_CSSLOT_SIGNATURESLOT) {
				if (has_cms ||
				    get_unaligned_be32(blob) != MACHO_CSMAGIC_BLOBWRAPPER)
					return -ELIBBAD;
				if (blen > 8) {
					has_cms = true;
					cms_blob = blob + 8;
					cms_len = blen - 8;
				}
			}
		}
	}

	if (!has_primary_cd || !best_cd)
		return -ELIBBAD;

	/* Prefer SHA-256 CodeDirectory when present in the 25F71 trust cache */
	if (sha256_cd && sha256_cd != best_cd) {
		u8 sha256_hash[SHA256_DIGEST_SIZE];

		sha256(sha256_cd, sha256_cd_len, sha256_hash);
		if (macho_recovery_categories(sha256_hash)) {
			best_cd = sha256_cd;
			best_cd_len = sha256_cd_len;
		}
	}

	cd_ver = get_unaligned_be32(best_cd + 8);
	if (cd_ver >= 0x20100)
		cd_hdr_min = 48;
	if (cd_ver >= 0x20200)
		cd_hdr_min = 52;
	if (cd_ver >= 0x20300)
		cd_hdr_min = 64;
	if (cd_ver >= 0x20400)
		cd_hdr_min = 88;
	if (cd_ver < 0x20001 || best_cd_len < cd_hdr_min)
		return -ELIBBAD;

	cd_flags = get_unaligned_be32(best_cd + 12);
	hash_off = get_unaligned_be32(best_cd + 16);
	ident_off = get_unaligned_be32(best_cd + 20);
	n_special = get_unaligned_be32(best_cd + 24);
	n_code = get_unaligned_be32(best_cd + 28);
	code_limit = get_unaligned_be32(best_cd + 32);
	hash_size = best_cd[36];
	hash_type = best_cd[37];
	page_shift = best_cd[39];

	if (!amfi_compute_cd_digest(hash_type, best_cd, best_cd_len,
				    full_digest, &digest_sz) ||
	    hash_size != digest_sz ||
	    hash_off < cd_hdr_min || hash_off > best_cd_len ||
	    n_special > (hash_off - cd_hdr_min) / hash_size ||
	    n_code > (best_cd_len - hash_off) / hash_size ||
	    (sig_file_off && code_limit > sig_file_off))
		return -ELIBBAD;

	memcpy(cs->cdhash, full_digest, AMFI_CDHASH_LEN);
	cs->has_cdhash = true;

	/* Extract signing-identifier */
	{
		u32 strings_end = hash_off - n_special * hash_size;

		if (ident_off >= cd_hdr_min && ident_off < strings_end) {
			const u8 *nul = memchr(best_cd + ident_off, 0,
					       strings_end - ident_off);

			if (!nul)
				return -ELIBBAD;
			if (nul > best_cd + ident_off) {
				strscpy(cs->signing_id,
					(const char *)(best_cd + ident_off),
					sizeof(cs->signing_id));
				cs->has_signing_id = true;
			}
		}
		if (cd_ver >= 0x20200) {
			team_off = get_unaligned_be32(best_cd + 48);
			if (team_off) {
				const u8 *nul;

				if (team_off < cd_hdr_min || team_off >= strings_end)
					return -ELIBBAD;
				nul = memchr(best_cd + team_off, 0,
					     strings_end - team_off);
				if (!nul)
					return -ELIBBAD;
				if (nul > best_cd + team_off) {
					strscpy(cs->team_id,
						(const char *)(best_cd + team_off),
						sizeof(cs->team_id));
					cs->has_team_id = true;
				}
			}
		}
	}

	/* Extract Info.plist digest from special slot -1 (CSSLOT_INFOSLOT = 1) */
	if (n_special >= MACHO_CSSLOT_INFOSLOT) {
		const u8 *info_slot = best_cd + hash_off - hash_size;

		if (memchr_inv(info_slot, 0, hash_size)) {
			memcpy(cs->info_plist_hash, info_slot, hash_size);
			cs->info_plist_hash_len = hash_size;
			cs->has_info_plist_hash = true;
		}
	}

	/* Cryptographically verify entitlements & launch-constraint special slots */
	err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
				   hash_type, hash_size,
				   MACHO_CSSLOT_ENTITLEMENTS,
				   MACHO_CSMAGIC_EMBEDDED_ENTITLEMENTS,
				   slot_blobs[MACHO_CSSLOT_ENTITLEMENTS],
				   slot_lens[MACHO_CSSLOT_ENTITLEMENTS]);
	if (err)
		return err;

	err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
				   hash_type, hash_size,
				   MACHO_CSSLOT_DER_ENTITLEMENTS,
				   MACHO_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
				   slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS],
				   slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS]);
	if (err)
		return err;

	for (unsigned int s = MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF;
	     s <= MACHO_CSSLOT_LIBRARY_CONSTRAINT; s++) {
		err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
					   hash_type, hash_size, s,
					   MACHO_CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
					   slot_blobs[s], slot_lens[s]);
		if (err)
			return err;
	}

	/* Eagerly verify code page hashes when strict_verify && non-verity file */
	if (strict_verify && file && !macho_recovery_verity_file(file) &&
	    code_limit > 0) {
		if (page_shift) {
			if (page_shift < 12 || page_shift > 16)
				return -ELIBBAD;
			if (n_code != DIV_ROUND_UP_ULL(code_limit, 1U << page_shift))
				return -ELIBBAD;
			err = macho_cs_verify_code_pages(
				file, (loff_t)slice_start, code_limit,
				hash_type, 1U << page_shift,
				best_cd + hash_off, hash_size, -ELIBBAD);
			if (err)
				return err;
		} else {
			u8 *page_buf __free(kvfree) = NULL;
			u8 pdigest[SHA384_DIGEST_SIZE];
			size_t psz;

			if (n_code != 1)
				return -ELIBBAD;
			page_buf = kvmalloc(min_t(u32, code_limit, SZ_64K),
					    GFP_KERNEL_ACCOUNT);
			if (!page_buf)
				return -ENOMEM;
			if (code_limit > SZ_64K) {
				err = amfi_hash_unpaged_code(file, slice_start,
							     code_limit,
							     hash_type,
							     page_buf, pdigest);
			} else {
				err = amfi_read_exact(file, page_buf,
						      code_limit, slice_start);
				if (!err && !amfi_compute_cd_digest(
						    hash_type, page_buf,
						    code_limit, pdigest, &psz))
					return -ELIBBAD;
			}
			if (err)
				return err;
			if (memcmp(pdigest, best_cd + hash_off, hash_size))
				return -ELIBBAD;
		}
	}

	/* Copy verified XML & DER entitlements (without 8-byte GenericBlob header) */
	if (slot_blobs[MACHO_CSSLOT_ENTITLEMENTS] &&
	    slot_lens[MACHO_CSSLOT_ENTITLEMENTS] > 8) {
		const u8 *xp = slot_blobs[MACHO_CSSLOT_ENTITLEMENTS] + 8;
		size_t xlen = slot_lens[MACHO_CSSLOT_ENTITLEMENTS] - 8;

		while (xlen > 0 && xp[xlen - 1] == '\0')
			xlen--;
		if (xlen > 0) {
			cs->xml_entitlements = kvmalloc(xlen + 1, GFP_KERNEL);
			if (!cs->xml_entitlements)
				return -ENOMEM;
			memcpy(cs->xml_entitlements, xp, xlen);
			cs->xml_entitlements[xlen] = '\0';
			cs->xml_entitlements_len = xlen;
		}
	}

	if (slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS] &&
	    slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS] > 8) {
		const u8 *dp = slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS] + 8;
		size_t dlen = slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS] - 8;
		struct amfi_der test_dict;

		if (!amfi_der_open_entitlements(dp, dlen, &test_dict))
			return -ELIBBAD;
		cs->der_entitlements = kvmalloc(dlen, GFP_KERNEL);
		if (!cs->der_entitlements)
			return -ENOMEM;
		memcpy(cs->der_entitlements, dp, dlen);
		cs->der_entitlements_len = dlen;
	}

	if (slot_blobs[MACHO_CSSLOT_LIBRARY_CONSTRAINT] &&
	    slot_lens[MACHO_CSSLOT_LIBRARY_CONSTRAINT] > 8) {
		const u8 *lp = slot_blobs[MACHO_CSSLOT_LIBRARY_CONSTRAINT] + 8;
		size_t llen = slot_lens[MACHO_CSSLOT_LIBRARY_CONSTRAINT] - 8;

		cs->library_constraint = kvmalloc(llen, GFP_KERNEL);
		if (!cs->library_constraint)
			return -ENOMEM;
		memcpy(cs->library_constraint, lp, llen);
		cs->library_constraint_len = llen;
	}

	if (ec_out) {
		if (slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF] &&
		    slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF] > 8) {
			size_t clen = slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF] - 8;

			ec_out->self_der = kvmalloc(clen, GFP_KERNEL);
			if (!ec_out->self_der)
				return -ENOMEM;
			memcpy(ec_out->self_der,
			       slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF] + 8,
			       clen);
			ec_out->self_len = clen;
		}
		if (slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_PARENT] &&
		    slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_PARENT] > 8) {
			size_t clen = slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_PARENT] - 8;

			ec_out->parent_der = kvmalloc(clen, GFP_KERNEL);
			if (!ec_out->parent_der)
				return -ENOMEM;
			memcpy(ec_out->parent_der,
			       slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_PARENT] + 8,
			       clen);
			ec_out->parent_len = clen;
		}
		if (slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE] &&
		    slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE] > 8) {
			size_t clen = slot_lens[MACHO_CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE] - 8;

			ec_out->resp_der = kvmalloc(clen, GFP_KERNEL);
			if (!ec_out->resp_der)
				return -ENOMEM;
			memcpy(ec_out->resp_der,
			       slot_blobs[MACHO_CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE] + 8,
			       clen);
			ec_out->resp_len = clen;
		}
	}

	/* Classify trust-cache & validation category */
	if (cs->xml_entitlements && !cs->der_entitlements) {
		size_t tlen = 0;
		u8 *tder = NULL;
		int terr = amfi_xml_entitlements_to_der(cs->xml_entitlements,
							cs->xml_entitlements_len,
							false, &tder, &tlen);
		if (terr == -ENOMEM)
			return -ENOMEM;
		if (!terr && tder && tlen) {
			cs->transmuted_der = tder;
			cs->transmuted_der_len = tlen;
		}
	}

	tc_cats = macho_recovery_categories(cs->cdhash);
	cs->is_signed = true;
	cs->disable_lv = amfi_cs_has_bool_entitlement(
		cs, "com.apple.security.cs.disable-library-validation");
	cs->csflags |= MACHO_AMFI_CS_VALID | (cd_flags & MACHO_AMFI_CS_ALLOWED_MACHO);
	if (cs->xml_entitlements || cs->der_entitlements)
		cs->csflags |= MACHO_AMFI_CS_ENTITLEMENTS_VALIDATED;

	cs->csflags |= amfi_precompute_entitlement_csflags(
		cs->der_entitlements ?: cs->transmuted_der,
		cs->der_entitlements ? cs->der_entitlements_len :
				       cs->transmuted_der_len,
		cs->xml_entitlements, cs->xml_entitlements_len);
	{
		bool cms_plat = !tc_cats && has_cms &&
				!(cd_flags & MACHO_AMFI_CS_ADHOC) &&
				(!file || !macho_recovery_verity_file(file)) &&
				primary_cd &&
				amfi_verify_cms_apple_platform(
					cms_blob, cms_len,
					primary_cd, primary_cd_len,
					best_cd, hash_type,
					full_digest, digest_sz);

		amfi_classify_validation_category(cs, tc_cats, cd_flags,
						  has_cms, cms_plat);
	}

	return 0;
}

static int amfi_extract_file_cs(struct file *file,
				bool has_explicit_slice,
				u64 explicit_start, u64 explicit_size,
				u32 platform_hint, u32 sdk_hint,
				u8 launch_type, bool strict_verify,
				struct macho_amfi_cs **cs_out,
				struct amfi_embedded_constraints *ec_out)
{
	struct macho_amfi_cs *cs;
	struct amfi_macho_hdr hdr;
	u8 *cmds __free(kfree) = NULL;
	u8 *sig __free(kvfree) = NULL;
	u64 slice_start = 0, slice_size = 0;
	u32 sig_off = 0, sig_bytes = 0;
	u32 platform = platform_hint, sdk = sdk_hint;
	int ret;

	*cs_out = NULL;
	if (ec_out)
		memset(ec_out, 0, sizeof(*ec_out));

	ret = amfi_locate_x86_64_slice(file, has_explicit_slice,
				       explicit_start, explicit_size,
				       &slice_start, &slice_size, &hdr);
	if (ret)
		return ret;

	if (!hdr.sizeofcmds || hdr.sizeofcmds > AMFI_MAX_CMD_BYTES ||
	    hdr.ncmds > hdr.sizeofcmds / 8 ||
	    hdr.sizeofcmds > slice_size - sizeof(hdr))
		return -ENOEXEC;

	cmds = kmalloc(hdr.sizeofcmds, GFP_KERNEL);
	if (!cmds)
		return -ENOMEM;
	ret = amfi_read_exact(file, cmds, hdr.sizeofcmds,
			      (loff_t)(slice_start + sizeof(hdr)));
	if (ret)
		return ret;

	{
		const u8 *cur = cmds, *end = cmds + hdr.sizeofcmds;

		for (u32 i = 0; i < hdr.ncmds; i++) {
			u32 cmd, cmdsize;

			if ((size_t)(end - cur) < 8)
				return -ENOEXEC;
			cmd = get_unaligned_le32(cur);
			cmdsize = get_unaligned_le32(cur + 4);
			if (cmdsize < 8 || cmdsize > (size_t)(end - cur) ||
			    !IS_ALIGNED(cmdsize, 8))
				return -ENOEXEC;

			if (cmd == AMFI_LC_CODE_SIGNATURE) {
				if (sig_bytes || cmdsize != 16)
					return -ENOEXEC;
				sig_off = get_unaligned_le32(cur + 8);
				sig_bytes = get_unaligned_le32(cur + 12);
				if (sig_bytes < 8 || sig_bytes > MACHO_CS_MAX_FILE_SIGNATURE ||
				    sig_off < sizeof(hdr) + hdr.sizeofcmds ||
				    sig_off > slice_size ||
				    sig_bytes > slice_size - sig_off)
					return -ENOEXEC;
			} else if (!platform && cmd == AMFI_LC_BUILD_VERSION &&
				   cmdsize >= 24) {
				platform = get_unaligned_le32(cur + 8);
				sdk = get_unaligned_le32(cur + 16);
			} else if (!platform && amfi_legacy_platform(cmd) &&
				   cmdsize >= 16) {
				platform = amfi_legacy_platform(cmd);
				sdk = get_unaligned_le32(cur + 12);
			}
			cur += cmdsize;
		}
		if (cur != end)
			return -ENOEXEC;
	}

	cs = kzalloc(sizeof(*cs), GFP_KERNEL);
	if (!cs)
		return -ENOMEM;
	refcount_set(&cs->refs, 1);
	spin_lock_init(&cs->lock);
	cs->slice_offset = slice_start;
	cs->macho_platform = platform ?: MACHO_PLATFORM_MACOS;
	cs->macho_sdk = sdk;
	cs->launch_type = launch_type;
	cs->validation_category = MACHO_CS_VAL_CAT_NONE;
	amfi_classify_file_provenance(file, cs);

	if (sig_bytes) {
		sig = kvmalloc(sig_bytes, GFP_KERNEL_ACCOUNT);
		if (!sig) {
			macho_amfi_cs_free(cs);
			return -ENOMEM;
		}
		ret = amfi_read_exact(file, sig, sig_bytes,
				      (loff_t)(slice_start + sig_off));
		if (ret) {
			macho_amfi_cs_free(cs);
			return ret;
		}
		ret = amfi_parse_superblob(file, slice_start, sig, sig_bytes,
					   sig_off, strict_verify, cs, ec_out);
		if (ret) {
			if (ec_out)
				amfi_free_embedded_constraints(ec_out);
			macho_amfi_cs_free(cs);
			return ret;
		}
	}

	ret = amfi_finalize_cs_payload(cs);
	if (ret) {
		if (ec_out)
			amfi_free_embedded_constraints(ec_out);
		macho_amfi_cs_free(cs);
		return ret;
	}

	*cs_out = cs;
	return 0;
}

int macho_amfi_inspect_superblob(struct file *file,
				 struct macho_inode_cs_slice *entry,
				 const u8 *sig, u32 sig_len,
				 const u8 *verified_cd,
				 const u8 *failed_cd)
{
	static const u8 hash_ranks[] = {
		[AMFI_CS_HASHTYPE_SHA1] = 1,
		[AMFI_CS_HASHTYPE_SHA256_TRUNC] = 2,
		[AMFI_CS_HASHTYPE_SHA256] = 3,
		[AMFI_CS_HASHTYPE_SHA384] = 4,
	};
	const u8 *best_cd = NULL, *sha256_cd = NULL, *primary_cd = NULL;
	const u8 *cms_blob = NULL;
	u32 best_cd_len = 0, sha256_cd_len = 0, primary_cd_len = 0, cms_len = 0;
	unsigned int best_rank = 0;
	const u8 *slot_blobs[12] = {};
	u32 slot_lens[12] = {};
	bool slot_seen[12] = {};
	bool has_cms = false, has_primary_cd = false;
	u32 seen_cd_mask = 0;
	u32 cd_ver, cd_flags, hash_off, ident_off, n_special, n_code, code_limit;
	u32 cd_hdr_min = 44, team_off = 0, strings_end;
	u8 hash_size, hash_type, page_shift;
	u8 full_digest[48];
	size_t digest_sz = 0;
	int err;

	entry->amfi_inspected = true;
	entry->amfi_err = -ELIBBAD;

	if (sig_len < 8)
		return 0;

	if (get_unaligned_be32(sig) == MACHO_CSMAGIC_CODEDIRECTORY) {
		u32 len = get_unaligned_be32(sig + 4);

		if (len < 44 || len > sig_len)
			return 0;
		best_cd = sig;
		best_cd_len = len;
		has_primary_cd = true;
	} else {
		u32 total, count;

		if (sig_len < 12 ||
		    get_unaligned_be32(sig) != MACHO_CSMAGIC_EMBEDDED_SIGNATURE)
			return 0;
		total = get_unaligned_be32(sig + 4);
		count = get_unaligned_be32(sig + 8);
		if (total < 12 || total > sig_len || count > (total - 12) / 8 ||
		    count > 64)
			return 0;

		for (u32 i = 0; i < count; i++) {
			const u8 *idx = sig + 12 + i * 8;
			u32 type = get_unaligned_be32(idx);
			u32 off = get_unaligned_be32(idx + 4);
			const u8 *blob;
			u32 blen;

			if (off < 12 + count * 8 || off > total - 8)
				return 0;
			blob = sig + off;
			blen = get_unaligned_be32(blob + 4);
			if (blen < 8 || blen > total - off)
				return 0;

			if (type == MACHO_CSSLOT_CODEDIRECTORY ||
			    (type >= MACHO_CSSLOT_ALTERNATE_CODEDIRECTORIES &&
			     type < MACHO_CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT)) {
				u32 bit = type ?
					  BIT(type - MACHO_CSSLOT_ALTERNATE_CODEDIRECTORIES + 1) :
					  BIT(0);
				u8 htype;
				unsigned int rank;

				if ((seen_cd_mask & bit) || blen < 44 ||
				    get_unaligned_be32(blob) != MACHO_CSMAGIC_CODEDIRECTORY)
					return 0;
				seen_cd_mask |= bit;
				if (type == 0) {
					has_primary_cd = true;
					primary_cd = blob;
					primary_cd_len = blen;
				}
				htype = blob[37];
				rank = htype < ARRAY_SIZE(hash_ranks) ?
				       hash_ranks[htype] : 0;
				if (htype == AMFI_CS_HASHTYPE_SHA256 && !sha256_cd) {
					sha256_cd = blob;
					sha256_cd_len = blen;
				}
				if (rank > best_rank) {
					best_rank = rank;
					best_cd = blob;
					best_cd_len = blen;
				}
			} else if (type < ARRAY_SIZE(slot_blobs)) {
				if (slot_seen[type])
					return 0;
				slot_seen[type] = true;
				slot_blobs[type] = blob;
				slot_lens[type] = blen;
			} else if (type == MACHO_CSSLOT_SIGNATURESLOT) {
				if (has_cms ||
				    get_unaligned_be32(blob) != MACHO_CSMAGIC_BLOBWRAPPER)
					return 0;
				if (blen > 8) {
					has_cms = true;
					cms_blob = blob + 8;
					cms_len = blen - 8;
				}
			}
		}
	}

	if (!has_primary_cd || !best_cd)
		return 0;

	if (sha256_cd && sha256_cd != best_cd) {
		u8 sha256_hash[SHA256_DIGEST_SIZE];

		sha256(sha256_cd, sha256_cd_len, sha256_hash);
		if (macho_recovery_categories(sha256_hash)) {
			best_cd = sha256_cd;
			best_cd_len = sha256_cd_len;
		}
	}

	cd_ver = get_unaligned_be32(best_cd + 8);
	if (cd_ver >= 0x20100)
		cd_hdr_min = 48;
	if (cd_ver >= 0x20200)
		cd_hdr_min = 52;
	if (cd_ver >= 0x20300)
		cd_hdr_min = 64;
	if (cd_ver >= 0x20400)
		cd_hdr_min = 88;
	if (cd_ver < 0x20001 || best_cd_len < cd_hdr_min)
		return 0;

	cd_flags = get_unaligned_be32(best_cd + 12);
	hash_off = get_unaligned_be32(best_cd + 16);
	ident_off = get_unaligned_be32(best_cd + 20);
	n_special = get_unaligned_be32(best_cd + 24);
	n_code = get_unaligned_be32(best_cd + 28);
	code_limit = get_unaligned_be32(best_cd + 32);
	hash_size = best_cd[36];
	hash_type = best_cd[37];
	page_shift = best_cd[39];

	if (!amfi_compute_cd_digest(hash_type, best_cd, best_cd_len,
				    full_digest, &digest_sz) ||
	    hash_size != digest_sz ||
	    hash_off < cd_hdr_min || hash_off > best_cd_len ||
	    n_special > (hash_off - cd_hdr_min) / hash_size ||
	    n_code > (best_cd_len - hash_off) / hash_size ||
	    code_limit > (u64)entry->slice.size ||
	    (!entry->has_detached_sig && entry->sig_offset &&
	     code_limit > entry->sig_offset))
		return 0;

	strings_end = hash_off - n_special * hash_size;
	if (ident_off >= cd_hdr_min && ident_off < strings_end) {
		const u8 *nul = memchr(best_cd + ident_off, 0,
				       strings_end - ident_off);

		if (!nul)
			return 0;
		if (nul > best_cd + ident_off) {
			entry->amfi_signing_id = kmemdup_nul(
				(const char *)(best_cd + ident_off),
				min_t(size_t, nul - (best_cd + ident_off), 255),
				GFP_KERNEL_ACCOUNT);
			if (!entry->amfi_signing_id)
				return -ENOMEM;
		}
	}
	if (cd_ver >= 0x20200) {
		team_off = get_unaligned_be32(best_cd + 48);
		if (team_off) {
			const u8 *nul;

			if (team_off < cd_hdr_min || team_off >= strings_end)
				return 0;
			nul = memchr(best_cd + team_off, 0,
				     strings_end - team_off);
			if (!nul)
				return 0;
			if (nul > best_cd + team_off) {
				entry->amfi_team_id = kmemdup_nul(
					(const char *)(best_cd + team_off),
					min_t(size_t, nul - (best_cd + team_off), 63),
					GFP_KERNEL_ACCOUNT);
				if (!entry->amfi_team_id)
					return -ENOMEM;
			}
		}
	}

	err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
				   hash_type, hash_size,
				   MACHO_CSSLOT_ENTITLEMENTS,
				   MACHO_CSMAGIC_EMBEDDED_ENTITLEMENTS,
				   slot_blobs[MACHO_CSSLOT_ENTITLEMENTS],
				   slot_lens[MACHO_CSSLOT_ENTITLEMENTS]);
	if (err)
		return 0;

	err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
				   hash_type, hash_size,
				   MACHO_CSSLOT_DER_ENTITLEMENTS,
				   MACHO_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
				   slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS],
				   slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS]);
	if (err)
		return 0;

	for (unsigned int s = MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF;
	     s <= MACHO_CSSLOT_LIBRARY_CONSTRAINT; s++) {
		err = amfi_verify_aux_slot(best_cd, hash_off, n_special,
					   hash_type, hash_size, s,
					   MACHO_CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT,
					   slot_blobs[s], slot_lens[s]);
		if (err)
			return 0;
	}

	if (file && !macho_recovery_verity_file(file) && code_limit > 0) {
		if (page_shift) {
			u32 page_sz;

			if (page_shift < 12 || page_shift > 16)
				return 0;
			page_sz = 1U << page_shift;
			if (n_code != DIV_ROUND_UP_ULL(code_limit, page_sz))
				return 0;
			if (best_cd == failed_cd)
				return 0;
			if (best_cd != verified_cd) {
				err = macho_cs_verify_code_pages(
					file, entry->slice.start, code_limit,
					hash_type, page_sz, best_cd + hash_off,
					hash_size, -ELIBBAD);
				if (err == -ENOMEM || err == -EINTR)
					return err;
				if (err) {
					entry->amfi_err = err;
					return 0;
				}
			}
		} else {
			u8 *page_buf __free(kvfree) = NULL;
			u8 pdigest[SHA384_DIGEST_SIZE];
			size_t psz;

			if (n_code != 1)
				return 0;
			page_buf = kvmalloc(min_t(u32, code_limit, SZ_64K),
					    GFP_KERNEL_ACCOUNT);
			if (!page_buf)
				return -ENOMEM;
			if (code_limit > SZ_64K) {
				err = amfi_hash_unpaged_code(
					file, entry->slice.start, code_limit,
					hash_type, page_buf, pdigest);
			} else {
				err = amfi_read_exact(file, page_buf,
						      code_limit,
						      entry->slice.start);
				if (!err && !amfi_compute_cd_digest(
						    hash_type, page_buf,
						    code_limit, pdigest, &psz))
					return 0;
			}
			if (err == -ENOMEM || err == -EINTR)
				return err;
			if (err) {
				entry->amfi_err = err;
				return 0;
			}
			if (memcmp(pdigest, best_cd + hash_off, hash_size))
				return 0;
		}
	}

	if (slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS] &&
	    slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS] > 8) {
		const u8 *dp = slot_blobs[MACHO_CSSLOT_DER_ENTITLEMENTS] + 8;
		size_t dlen = slot_lens[MACHO_CSSLOT_DER_ENTITLEMENTS] - 8;
		struct amfi_der test_dict;

		if (!amfi_der_open_entitlements(dp, dlen, &test_dict))
			return 0;
		entry->amfi_der_blob = kvmalloc(dlen, GFP_KERNEL_ACCOUNT);
		if (!entry->amfi_der_blob)
			return -ENOMEM;
		memcpy(entry->amfi_der_blob, dp, dlen);
		entry->amfi_der_len = (u32)dlen;
	}

	if (slot_blobs[MACHO_CSSLOT_ENTITLEMENTS] &&
	    slot_lens[MACHO_CSSLOT_ENTITLEMENTS] > 8) {
		const u8 *xp = slot_blobs[MACHO_CSSLOT_ENTITLEMENTS] + 8;
		size_t xlen = slot_lens[MACHO_CSSLOT_ENTITLEMENTS] - 8;

		while (xlen > 0 && xp[xlen - 1] == '\0')
			xlen--;
		if (xlen > 0) {
			entry->amfi_xml_blob = kvmalloc(xlen + 1, GFP_KERNEL_ACCOUNT);
			if (!entry->amfi_xml_blob)
				return -ENOMEM;
			memcpy(entry->amfi_xml_blob, xp, xlen);
			entry->amfi_xml_blob[xlen] = '\0';
			entry->amfi_xml_len = (u32)xlen;
		}
	}

	for (unsigned int i = 0; i < MACHO_AMFI_CONSTR_COUNT; i++) {
		unsigned int slot = MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF + i;

		if (slot_blobs[slot] && slot_lens[slot] > 8) {
			size_t clen = slot_lens[slot] - 8;

			entry->amfi_constraints[i] = kvmalloc(clen, GFP_KERNEL_ACCOUNT);
			if (!entry->amfi_constraints[i])
				return -ENOMEM;
			memcpy(entry->amfi_constraints[i],
			       slot_blobs[slot] + 8, clen);
			entry->amfi_constraint_lens[i] = (u32)clen;
		}
	}

	if (n_special >= MACHO_CSSLOT_INFOSLOT) {
		const u8 *info_slot = best_cd + hash_off - hash_size;

		if (memchr_inv(info_slot, 0, hash_size)) {
			memcpy(entry->amfi_info_plist_hash, info_slot, hash_size);
			entry->amfi_info_plist_hash_len = hash_size;
			entry->amfi_has_info_plist_hash = true;
		}
	}

	if (entry->amfi_xml_blob && !entry->amfi_der_blob) {
		size_t tlen = 0;
		u8 *tder = NULL;
		int terr = amfi_xml_entitlements_to_der(entry->amfi_xml_blob,
							entry->amfi_xml_len,
							false, &tder, &tlen);
		if (terr == -ENOMEM)
			return -ENOMEM;
		if (!terr && tder && tlen) {
			entry->amfi_transmuted_der = tder;
			entry->amfi_transmuted_der_len = (u32)tlen;
		}
	}

	memcpy(entry->amfi_cdhash, full_digest, AMFI_CDHASH_LEN);
	entry->amfi_has_cdhash = true;
	entry->amfi_has_cms = has_cms;
	entry->amfi_cms_apple_platform =
		has_cms && !(cd_flags & MACHO_AMFI_CS_ADHOC) &&
		(!file || !macho_recovery_verity_file(file)) &&
		primary_cd &&
		amfi_verify_cms_apple_platform(cms_blob, cms_len,
					       primary_cd, primary_cd_len,
					       best_cd, hash_type,
					       full_digest, digest_sz);
	entry->amfi_cd_flags = cd_flags;
	entry->amfi_disable_lv = amfi_blobs_has_bool_entitlement(
		entry->amfi_der_blob ?: entry->amfi_transmuted_der,
		entry->amfi_der_blob ? entry->amfi_der_len :
				       entry->amfi_transmuted_der_len,
		entry->amfi_xml_blob, entry->amfi_xml_len,
		"com.apple.security.cs.disable-library-validation");
	entry->amfi_entitlement_csflags = amfi_precompute_entitlement_csflags(
		entry->amfi_der_blob ?: entry->amfi_transmuted_der,
		entry->amfi_der_blob ? entry->amfi_der_len :
				       entry->amfi_transmuted_der_len,
		entry->amfi_xml_blob, entry->amfi_xml_len);
	entry->amfi_is_signed = true;
	entry->amfi_err = 0;
	return 0;
}

static int amfi_materialize_cs_from_slice(
	struct file *file, const struct macho_inode_cs_slice *s,
	u32 platform_hint, u32 sdk_hint, u8 launch_type,
	struct macho_amfi_cs **cs_out,
	struct amfi_embedded_constraints *ec_out)
{
	struct macho_amfi_cs *cs;
	u32 plat, sdk, tc_cats, cd_flags;

	*cs_out = NULL;
	if (ec_out)
		memset(ec_out, 0, sizeof(*ec_out));

	if (!s->header_cmds_bounds_ok || !s->lc_walk_ok)
		return -ENOEXEC;
	if (s->saw_lc_code_sig && !s->has_code_sig && !s->has_detached_sig)
		return -ENOEXEC;
	if (!s->amfi_inspected)
		return -ENOEXEC;
	if (s->amfi_err)
		return s->amfi_err;

	plat = platform_hint ?: s->macho_platform;
	sdk = platform_hint ? sdk_hint : s->macho_sdk;

	cs = kzalloc(sizeof(*cs), GFP_KERNEL);
	if (!cs)
		return -ENOMEM;
	refcount_set(&cs->refs, 1);
	spin_lock_init(&cs->lock);
	cs->slice_offset = (u64)s->slice.start;
	cs->macho_platform = plat ?: MACHO_PLATFORM_MACOS;
	cs->macho_sdk = sdk;
	cs->launch_type = launch_type;
	cs->validation_category = MACHO_CS_VAL_CAT_NONE;
	amfi_classify_file_provenance(file, cs);

	if (!s->amfi_is_signed) {
		*cs_out = cs;
		return 0;
	}

	cs->is_signed = true;
	cs->disable_lv = s->amfi_disable_lv;
	cs->has_cdhash = s->amfi_has_cdhash;
	if (s->amfi_has_cdhash)
		memcpy(cs->cdhash, s->amfi_cdhash, AMFI_CDHASH_LEN);
	if (s->amfi_signing_id) {
		strscpy(cs->signing_id, s->amfi_signing_id,
			sizeof(cs->signing_id));
		cs->has_signing_id = true;
	}
	if (s->amfi_team_id) {
		strscpy(cs->team_id, s->amfi_team_id, sizeof(cs->team_id));
		cs->has_team_id = true;
	}
	if (s->amfi_has_info_plist_hash) {
		memcpy(cs->info_plist_hash, s->amfi_info_plist_hash,
		       s->amfi_info_plist_hash_len);
		cs->info_plist_hash_len = s->amfi_info_plist_hash_len;
		cs->has_info_plist_hash = true;
	}

	if (s->amfi_xml_blob && s->amfi_xml_len) {
		cs->xml_entitlements = kvmalloc(s->amfi_xml_len + 1, GFP_KERNEL);
		if (!cs->xml_entitlements)
			goto err_oom;
		memcpy(cs->xml_entitlements, s->amfi_xml_blob, s->amfi_xml_len);
		cs->xml_entitlements[s->amfi_xml_len] = '\0';
		cs->xml_entitlements_len = s->amfi_xml_len;
	}
	if (s->amfi_der_blob && s->amfi_der_len) {
		cs->der_entitlements = kvmalloc(s->amfi_der_len, GFP_KERNEL);
		if (!cs->der_entitlements)
			goto err_oom;
		memcpy(cs->der_entitlements, s->amfi_der_blob, s->amfi_der_len);
		cs->der_entitlements_len = s->amfi_der_len;
	} else if (s->amfi_transmuted_der && s->amfi_transmuted_der_len) {
		cs->transmuted_der = kvmalloc(s->amfi_transmuted_der_len,
					      GFP_KERNEL);
		if (!cs->transmuted_der)
			goto err_oom;
		memcpy(cs->transmuted_der, s->amfi_transmuted_der,
		       s->amfi_transmuted_der_len);
		cs->transmuted_der_len = s->amfi_transmuted_der_len;
	}
	if (s->amfi_constraints[MACHO_AMFI_CONSTR_LIBRARY] &&
	    s->amfi_constraint_lens[MACHO_AMFI_CONSTR_LIBRARY]) {
		u32 llen = s->amfi_constraint_lens[MACHO_AMFI_CONSTR_LIBRARY];

		cs->library_constraint = kvmalloc(llen, GFP_KERNEL);
		if (!cs->library_constraint)
			goto err_oom;
		memcpy(cs->library_constraint,
		       s->amfi_constraints[MACHO_AMFI_CONSTR_LIBRARY], llen);
		cs->library_constraint_len = llen;
	}

	if (ec_out) {
		struct {
			u8 **dst;
			size_t *dst_len;
			unsigned int idx;
		} map[3] = {
			{ &ec_out->self_der, &ec_out->self_len, MACHO_AMFI_CONSTR_SELF },
			{ &ec_out->parent_der, &ec_out->parent_len, MACHO_AMFI_CONSTR_PARENT },
			{ &ec_out->resp_der, &ec_out->resp_len, MACHO_AMFI_CONSTR_RESPONSIBLE },
		};

		for (unsigned int i = 0; i < ARRAY_SIZE(map); i++) {
			const u8 *src = s->amfi_constraints[map[i].idx];
			u32 clen = s->amfi_constraint_lens[map[i].idx];

			if (!src || !clen)
				continue;
			*map[i].dst = kvmalloc(clen, GFP_KERNEL);
			if (!*map[i].dst)
				goto err_oom;
			memcpy(*map[i].dst, src, clen);
			*map[i].dst_len = clen;
		}
	}

	tc_cats = cs->has_cdhash ? macho_recovery_categories(cs->cdhash) : 0;
	cd_flags = s->amfi_cd_flags;
	cs->csflags |= MACHO_AMFI_CS_VALID |
		       (cd_flags & MACHO_AMFI_CS_ALLOWED_MACHO) |
		       s->amfi_entitlement_csflags;
	if (cs->xml_entitlements || cs->der_entitlements)
		cs->csflags |= MACHO_AMFI_CS_ENTITLEMENTS_VALIDATED;

	amfi_classify_validation_category(cs, tc_cats, cd_flags,
					  s->amfi_has_cms,
					  s->amfi_cms_apple_platform);

	if (amfi_finalize_cs_payload(cs))
		goto err_oom;

	*cs_out = cs;
	return 0;

err_oom:
	if (ec_out)
		amfi_free_embedded_constraints(ec_out);
	macho_amfi_cs_free(cs);
	return -ENOMEM;
}

static int amfi_extract_file_cs_cached(
	struct file *file, const struct macho_parsed_slice_hint *hint,
	bool caller_holds_write_deny, bool has_explicit_slice,
	u64 explicit_start, u64 explicit_size,
	u32 platform_hint, u32 sdk_hint,
	u8 launch_type, bool strict_verify,
	struct macho_amfi_cs **cs_out,
	struct amfi_embedded_constraints *ec_out)
{
	struct macho_inode_cs_slice *s = NULL;
	struct macho_inode_cs *ics = NULL;
	bool owned = false;
	int ret;

	ret = macho_cs_acquire_slice_hint(file, hint, caller_holds_write_deny,
					  &ics, &s, &owned);
	if (ret)
		return ret;

	if ((has_explicit_slice &&
	     ((u64)s->slice.start != explicit_start ||
	      (explicit_size && (u64)s->slice.size != explicit_size))) ||
	    (s->amfi_is_signed && s->has_meta_cdhash &&
	     memcmp(s->amfi_cdhash, s->meta_cdhash, AMFI_CDHASH_LEN) != 0 &&
	     macho_recovery_categories(s->meta_cdhash) != 0)) {
		macho_cs_release_slice(ics, s, owned);
		return amfi_extract_file_cs(file, has_explicit_slice,
					    explicit_start, explicit_size,
					    platform_hint, sdk_hint,
					    launch_type, strict_verify,
					    cs_out, ec_out);
	}

	ret = amfi_materialize_cs_from_slice(file, s, platform_hint, sdk_hint,
					     launch_type, cs_out, ec_out);
	macho_cs_release_slice(ics, s, owned);
	return ret;
}

/* ==========================================================================
 * Section 4: Subject Fact Construction, Exec Constraints & posix_spawn AMFI
 * ========================================================================== */

static struct mm_struct *amfi_pin_task_mm(struct task_struct *target)
{
	struct task_struct *thread;
	struct mm_struct *mm = NULL;

	if (!target || (READ_ONCE(target->flags) & PF_KTHREAD))
		return NULL;
	if (darwin_wait_exec_ready(target))
		return NULL;
	if (down_read_killable(&target->signal->exec_update_lock))
		return NULL;
	thread = find_lock_task_mm(target);
	if (thread && !(READ_ONCE(thread->flags) & PF_KTHREAD)) {
		mm = thread->mm;
		if (mm)
			mmget(mm);
	}
	if (thread)
		task_unlock(thread);
	up_read(&target->signal->exec_update_lock);
	return mm;
}

static struct macho_amfi_cs *amfi_acquire_mm_cs(struct mm_struct *mm)
{
	const struct darwin_mm *dmm;
	struct macho_amfi_cs *cs = NULL;
	struct file *exe;

	if (!mm || !darwin_mm_is_macho(mm))
		return NULL;
	dmm = darwin_mm_ro(mm);
	cs = READ_ONCE(dmm->amfi_cs);
	if (cs && refcount_inc_not_zero(&cs->refs))
		return cs;

	/* Fallback for processes executed before amfi_cs was attached */
	exe = get_mm_exe_file(mm);
	if (!exe)
		return NULL;
	if (amfi_extract_file_cs_cached(exe, NULL, false, true,
					dmm->file_start, 0,
					dmm->platform, dmm->sdk, 0, false,
					&cs, NULL))
		cs = NULL;
	if (cs) {
		if (dmm->platform_binary == 1) {
			cs->is_platform_binary = true;
			cs->csflags |= MACHO_AMFI_CS_VALID |
				       MACHO_AMFI_CS_PLATFORM_BINARY |
				       MACHO_AMFI_CS_SIGNED;
		} else {
			cs->is_platform_binary = false;
			cs->csflags &= ~(MACHO_AMFI_CS_PLATFORM_BINARY |
					 MACHO_AMFI_CS_INSTALLER |
					 MACHO_AMFI_CS_EXEC_INHERIT_SIP |
					 MACHO_AMFI_CS_DATAVAULT_CONTROLLER |
					 MACHO_AMFI_CS_NVRAM_UNRESTRICTED);
			if (dmm->platform_binary < 0)
				cs->csflags &= ~(MACHO_AMFI_CS_VALID |
						 MACHO_AMFI_CS_SIGNED |
						 MACHO_AMFI_CS_ADHOC);
		}
		if (dmm->cs_restricted > 0)
			cs->csflags |= MACHO_AMFI_CS_RESTRICT;
	}
	fput(exe);
	return cs;
}

static void amfi_populate_facts_from_cs(struct macho_amfi_cs *cs,
					pid_t pid, bool is_kernel,
					bool is_main_binary,
					struct macho_plist_xml *xml_doc_cache,
					struct amfi_subject_facts *facts)
{
	u32 eff_flags;
	bool plat_bin;

	memset(facts, 0, sizeof(*facts));
	facts->developer_mode = macho_amfi_developer_mode_enabled();
	facts->sip_enabled = true;
	facts->is_init_proc = (pid == 1);
	facts->is_kernel_proc = is_kernel;
	facts->is_main_binary = is_main_binary;
	facts->has_platform = true;
	facts->platform = MACHO_PLATFORM_MACOS;

	if (is_kernel || !cs) {
		facts->has_validation_category = !is_kernel;
		facts->validation_category = is_kernel ?
					     MACHO_CS_VAL_CAT_PLATFORM :
					     MACHO_CS_VAL_CAT_NONE;
		facts->has_platform_identifier = true;
		facts->platform_identifier = MACHO_PLATFORM_MACOS;
		facts->has_launch_type = true;
		facts->launch_type = 0;
		facts->has_csflags = true;
		facts->csflags = 0;
		return;
	}

	scoped_guard(spinlock, &cs->lock) {
		eff_flags = amfi_cs_effective_flags_locked(cs);
		plat_bin = cs->is_platform_binary;
	}

	facts->is_sip_protected = cs->is_sip_protected;
	facts->on_system_volume = cs->on_system_volume;
	facts->on_authapfs_volume = cs->on_authapfs_volume;
	facts->in_tc_with_ccat = cs->in_tc_with_ccat;
	facts->is_platform_binary = plat_bin;

	facts->has_validation_category = true;
	facts->validation_category = amfi_cs_effective_val_cat(cs);
	facts->has_platform_identifier = cs->macho_platform != 0;
	facts->platform_identifier = cs->macho_platform;
	facts->has_launch_type = true;
	facts->launch_type = cs->launch_type;

	if (cs->has_signing_id) {
		facts->has_signing_id = true;
		facts->signing_id = cs->signing_id;
		facts->signing_id_len = strlen(cs->signing_id);
	}
	if (cs->has_team_id) {
		facts->has_team_id = true;
		facts->team_id = cs->team_id;
		facts->team_id_len = strlen(cs->team_id);
	}
	if (cs->has_cdhash) {
		facts->has_cdhash = true;
		memcpy(facts->cdhash, cs->cdhash, sizeof(facts->cdhash));
	}
	if (cs->has_info_plist_hash) {
		facts->has_info_plist_hash = true;
		memcpy(facts->info_plist_hash, cs->info_plist_hash,
		       cs->info_plist_hash_len);
		facts->info_plist_hash_len = cs->info_plist_hash_len;
	}
	facts->has_csflags = true;
	facts->csflags = eff_flags;

	if (cs->der_entitlements && cs->der_entitlements_len &&
	    amfi_der_open_entitlements(cs->der_entitlements,
				       cs->der_entitlements_len,
				       &facts->der_entitlements_dict)) {
		facts->has_der_entitlements = true;
	} else if (cs->transmuted_der && cs->transmuted_der_len &&
		   amfi_der_open_entitlements(cs->transmuted_der,
					      cs->transmuted_der_len,
					      &facts->der_entitlements_dict)) {
		facts->has_der_entitlements = true;
	} else if (xml_doc_cache && cs->xml_entitlements &&
		   cs->xml_entitlements_len &&
		   !macho_plist_xml_parse(xml_doc_cache, cs->xml_entitlements,
					  cs->xml_entitlements_len) &&
		   xml_doc_cache->root) {
		facts->has_xml_entitlements = true;
		facts->xml_entitlements_root = xml_doc_cache->root;
	}
}

static struct macho_amfi_cs *
amfi_collect_task_facts(struct task_struct *task,
			struct macho_plist_xml *xml_doc,
			struct amfi_subject_facts *facts)
{
	struct mm_struct *mm;
	struct macho_amfi_cs *cs;
	pid_t pid;

	if (!task || (READ_ONCE(task->flags) & PF_KTHREAD) ||
	    task_tgid_nr(task) == 0) {
		amfi_populate_facts_from_cs(NULL, 0, true, true, xml_doc, facts);
		return NULL;
	}

	pid = task_tgid_vnr(task);
	mm = amfi_pin_task_mm(task);
	cs = mm ? amfi_acquire_mm_cs(mm) : NULL;
	if (mm)
		mmput(mm);
	amfi_populate_facts_from_cs(cs, pid, false, true, xml_doc, facts);
	return cs;
}

static int amfi_eval_exec_constraints(struct macho_amfi_cs *self_cs,
				      const struct amfi_embedded_constraints *ec,
				      const struct macho_amfi_spawn *spawn_amfi,
				      const char *override_parent_signing_id,
				      bool self_responsible)
{
	struct amfi_subject_facts *facts __free(kfree) = NULL;
	const struct amfi_lwcr_options strict_opts = {
		.allow_nonzero_ccat = false,
		.allow_compat_facts = false,
	};
	const struct amfi_lwcr_options self_opts = {
		.allow_nonzero_ccat = true,
		.allow_compat_facts = false,
	};
	struct amfi_lwcr_outcome out;

	if ((!ec || (!ec->self_der && !ec->parent_der && !ec->resp_der)) &&
	    !spawn_amfi)
		return 0;

	facts = kzalloc(sizeof(*facts), GFP_KERNEL);
	if (!facts)
		return -ENOMEM;

	/* 1. Embedded SELF launch constraint (CSSLOT_LAUNCH_CONSTRAINT_SELF = 8) */
	if (ec && ec->self_der) {
		struct macho_plist_xml xml_doc = {};

		amfi_populate_facts_from_cs(self_cs, task_tgid_vnr(current),
					    false, true, &xml_doc, facts);
		amfi_lwcr_evaluate(ec->self_der, ec->self_len, facts,
				   &self_opts, &out);
		macho_plist_xml_destroy(&xml_doc);
		if (out.invalid)
			return -ELIBBAD;
		if (out.unsupported || !out.matched)
			return -EPERM;
		self_cs->self_ccat = (u8)out.ccat;
	}

	/* 2. posix_spawn "AMFI" launch constraint (evaluated against target/self) */
	if (spawn_amfi && spawn_amfi->der_len) {
		struct macho_plist_xml xml_doc = {};

		amfi_populate_facts_from_cs(self_cs, task_tgid_vnr(current),
					    false, true, &xml_doc, facts);
		amfi_lwcr_evaluate(spawn_amfi->der, spawn_amfi->der_len, facts,
				   &strict_opts, &out);
		macho_plist_xml_destroy(&xml_doc);
		if (out.invalid)
			return -EINVAL;
		if (out.unsupported || !out.matched)
			return -EPERM;
	}

	/* 3. Embedded PARENT launch constraint (CSSLOT_LAUNCH_CONSTRAINT_PARENT = 9) */
	if (ec && ec->parent_der) {
		struct macho_plist_xml xml_doc = {};
		struct macho_amfi_cs *parent_cs = NULL;

		if (override_parent_signing_id) {
			memset(facts, 0, sizeof(*facts));
			facts->developer_mode = macho_amfi_developer_mode_enabled();
			facts->sip_enabled = true;
			facts->is_init_proc = !strcmp(override_parent_signing_id,
						      "com.apple.xpc.launchd");
			facts->is_main_binary = true;
			facts->is_sip_protected = true;
			facts->on_system_volume = true;
			facts->on_authapfs_volume = true;
			facts->is_platform_binary = true;
			facts->has_validation_category = true;
			facts->validation_category = MACHO_CS_VAL_CAT_PLATFORM;
			facts->has_platform_identifier = true;
			facts->platform_identifier = MACHO_PLATFORM_MACOS;
			facts->has_platform = true;
			facts->platform = MACHO_PLATFORM_MACOS;
			facts->has_signing_id = override_parent_signing_id[0] != '\0';
			facts->signing_id = override_parent_signing_id;
			facts->signing_id_len = strlen(override_parent_signing_id);
			facts->has_csflags = true;
			facts->csflags = MACHO_AMFI_CS_VALID |
					 MACHO_AMFI_CS_SIGNED |
					 MACHO_AMFI_CS_PLATFORM_BINARY;
		} else if (task_tgid_nr(current) == 1) {
			/* PID 1 launchd is spawned directly by the kernel */
			amfi_populate_facts_from_cs(NULL, 0, true, true,
						    &xml_doc, facts);
		} else {
			struct task_struct *parent;

			rcu_read_lock();
			parent = get_task_struct(rcu_dereference(current->real_parent));
			rcu_read_unlock();
			parent_cs = amfi_collect_task_facts(parent, &xml_doc, facts);
			put_task_struct(parent);
		}

		amfi_lwcr_evaluate(ec->parent_der, ec->parent_len, facts,
				   &strict_opts, &out);
		macho_plist_xml_destroy(&xml_doc);
		macho_amfi_cs_free(parent_cs);
		if (out.invalid)
			return -ELIBBAD;
		if (out.unsupported || !out.matched)
			return -EPERM;
	}

	/* 4. Embedded RESPONSIBLE constraint (CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE = 10) */
	if (ec && ec->resp_der) {
		struct macho_plist_xml xml_doc = {};
		struct task_struct *resp = self_responsible ?
			NULL : macho_responsibility_resolve_leader(current);
		struct macho_amfi_cs *resp_cs = NULL;

		if (resp) {
			resp_cs = amfi_collect_task_facts(resp, &xml_doc, facts);
			put_task_struct(resp);
		} else {
			amfi_populate_facts_from_cs(self_cs, task_tgid_vnr(current),
						    false, true, &xml_doc, facts);
		}
		amfi_lwcr_evaluate(ec->resp_der, ec->resp_len, facts,
				   &strict_opts, &out);
		macho_plist_xml_destroy(&xml_doc);
		macho_amfi_cs_free(resp_cs);
		if (out.invalid)
			return -ELIBBAD;
		if (out.unsupported || !out.matched)
			return -EPERM;
	}

	return 0;
}

int macho_verify_platform_constraint_launch(struct file *file, u8 launch_type,
					    const char *parent_signing_id)
{
	struct macho_amfi_cs *cs = NULL;
	struct amfi_embedded_constraints ec = {};
	u32 tc_cats;
	int ret;

	if (!file)
		return -EINVAL;
	if (parent_signing_id && !parent_signing_id[0])
		return -EPERM;

	ret = amfi_extract_file_cs_cached(file, NULL, false, false, 0, 0,
					  0, 0, launch_type, true, &cs, &ec);
	if (ret)
		return ret;

	/*
	 * Trust-cache category 20 platform binaries on the verified desktop
	 * system volume with an authenticated launchd parent may carry no
	 * embedded slots 8..10 (relying on category 20's default platform
	 * launch constraint) or may narrow launch further via embedded LWCR
	 * blobs.  CodeDirectory special-slot hashes 8..11 were already
	 * cryptographically verified by amfi_extract_file_cs_cached().
	 */
	tc_cats = cs->has_cdhash ? macho_recovery_categories(cs->cdhash) : 0;
	if (!cs->is_platform_binary || !(tc_cats & BIT(20))) {
		ret = -EACCES;
		goto out;
	}

	if (parent_signing_id && ec.parent_der &&
	    !macho_parent_constraint_matches(ec.parent_der, ec.parent_len,
					     parent_signing_id)) {
		ret = -EPERM;
		goto out;
	}

	ret = amfi_eval_exec_constraints(cs, &ec, NULL, parent_signing_id, false);
out:
	amfi_free_embedded_constraints(&ec);
	macho_amfi_cs_free(cs);
	return ret;
}

int macho_verify_platform_parent_constraint(struct file *file,
					    const char *parent_signing_id)
{
	return macho_verify_platform_constraint_launch(file, 1,
						       parent_signing_id);
}

static int macho_amfi_bprm_check_common(
	struct linux_binprm *bprm, const struct macho_parsed_slice_hint *hint,
	u64 slice_start, u64 slice_size, u32 macho_platform, u32 macho_sdk)
{
	const struct darwin_bprm *db = darwin_bprm_ro(bprm);
	struct darwin_mm *dmm;
	struct macho_amfi_cs *cs = NULL, *old_cs;
	struct amfi_embedded_constraints ec = {};
	int ret;

	if (!bprm || !bprm->file || !bprm->mm)
		return -EINVAL;

	dmm = darwin_mm_ensure(bprm->mm);
	if (!dmm)
		return -ENOMEM;

	ret = amfi_extract_file_cs_cached(bprm->file, hint, true,
					  slice_size != 0,
					  slice_start, slice_size,
					  macho_platform, macho_sdk,
					  db->spawn_launch_type, true,
					  &cs, &ec);
	if (ret)
		return ret;

	/* Propagate XNU CS_EXEC_SET_* & CS_EXEC_INHERIT_SIP across exec */
	if (darwin_mm_is_macho(current->mm)) {
		struct macho_amfi_cs *prev_cs =
			READ_ONCE(darwin_mm_ro(current->mm)->amfi_cs);

		if (prev_cs && refcount_inc_not_zero(&prev_cs->refs)) {
			u32 pflags = amfi_cs_effective_flags(prev_cs);

			if (pflags & MACHO_AMFI_CS_EXEC_SET_HARD)
				cs->dyn_set |= MACHO_AMFI_CS_HARD;
			if (pflags & MACHO_AMFI_CS_EXEC_SET_KILL)
				cs->dyn_set |= MACHO_AMFI_CS_KILL;
			if (pflags & MACHO_AMFI_CS_EXEC_SET_ENFORCEMENT)
				cs->dyn_set |= MACHO_AMFI_CS_ENFORCEMENT;
			if ((pflags & MACHO_AMFI_CS_EXEC_INHERIT_SIP) &&
			    cs->is_platform_binary)
				cs->dyn_set |= MACHO_AMFI_CS_INSTALLER |
					       MACHO_AMFI_CS_EXEC_INHERIT_SIP;
			macho_amfi_cs_free(prev_cs);
		}
	}

	if (READ_ONCE(amfi_allow_only_platform_code) && !cs->is_platform_binary) {
		ret = -EPERM;
		goto err;
	}

	ret = amfi_eval_exec_constraints(cs, &ec, db->spawn_amfi, NULL,
					 (db->spawn_qtn_flags & 1U) != 0);
	if (ret)
		goto err;

	old_cs = xchg(&dmm->amfi_cs, cs);
	macho_amfi_cs_free(old_cs);
	amfi_free_embedded_constraints(&ec);
	return 0;

err:
	amfi_free_embedded_constraints(&ec);
	macho_amfi_cs_free(cs);
	return ret;
}

int macho_amfi_bprm_check_and_setup_hint(struct linux_binprm *bprm,
					 const struct macho_parsed_slice_hint *hint)
{
	if (!hint)
		return -EINVAL;
	return macho_amfi_bprm_check_common(bprm, hint, hint->slice.start,
					    hint->slice.size,
					    hint->macho_platform,
					    hint->macho_sdk);
}

int macho_amfi_bprm_check_and_setup(struct linux_binprm *bprm,
				    u64 slice_start, u64 slice_size,
				    u32 macho_platform, u32 macho_sdk)
{
	return macho_amfi_bprm_check_common(bprm, NULL, slice_start, slice_size,
					    macho_platform, macho_sdk);
}

int macho_amfi_verify_library_constraint(struct mm_struct *mm,
					 struct file *library_file,
					 u64 slice_start)
{
	struct macho_amfi_cs *proc_cs, *lib_cs = NULL;
	struct amfi_subject_facts *facts __free(kfree) = NULL;
	struct macho_plist_xml xml_doc = {};
	const struct amfi_lwcr_options opts = {
		.allow_nonzero_ccat = false,
		.allow_compat_facts = false,
	};
	struct amfi_lwcr_outcome out;
	int ret = 0;

	if (!mm || !library_file)
		return -EINVAL;

	proc_cs = amfi_acquire_mm_cs(mm);
	if (!proc_cs || !proc_cs->library_constraint ||
	    !proc_cs->library_constraint_len) {
		macho_amfi_cs_free(proc_cs);
		return 0;
	}

	facts = kzalloc(sizeof(*facts), GFP_KERNEL);
	if (!facts) {
		macho_amfi_cs_free(proc_cs);
		return -ENOMEM;
	}

	ret = amfi_extract_file_cs_cached(library_file, NULL, false,
					  true, slice_start, 0,
					  0, 0, 0, true, &lib_cs, NULL);
	if (ret) {
		macho_amfi_cs_free(proc_cs);
		return ret;
	}

	amfi_populate_facts_from_cs(lib_cs, task_tgid_vnr(current),
				    false, false, &xml_doc, facts);
	if (proc_cs->has_team_id) {
		facts->caller_has_team_id = true;
		facts->caller_team_id = proc_cs->team_id;
		facts->caller_team_id_len = strlen(proc_cs->team_id);
	}
	facts->caller_platform_identifier = proc_cs->macho_platform;

	amfi_lwcr_evaluate(proc_cs->library_constraint,
			   proc_cs->library_constraint_len,
			   facts, &opts, &out);
	macho_plist_xml_destroy(&xml_doc);
	macho_amfi_cs_free(lib_cs);
	macho_amfi_cs_free(proc_cs);

	if (out.invalid)
		return -ELIBBAD;
	return (!out.unsupported && out.matched) ? 0 : -EPERM;
}

/* posix_spawn "AMFI" MAC policy extension helpers */
int macho_amfi_spawn_prepare_kernel(const u8 *der, size_t der_len,
				    struct macho_amfi_spawn **out)
{
	struct amfi_subject_facts *dummy __free(kfree) = NULL;
	const struct amfi_lwcr_options opts = {
		.allow_nonzero_ccat = false,
		.allow_compat_facts = false,
	};
	struct amfi_lwcr_outcome eval_out;
	struct macho_amfi_spawn *sp;

	*out = NULL;
	if (!der || der_len == 0 || der_len > AMFI_LWCR_MAX_DER_SIZE)
		return -EINVAL;

	dummy = kzalloc(sizeof(*dummy), GFP_KERNEL);
	if (!dummy)
		return -ENOMEM;

	/* Validate DER LWCR syntax and ccat == 0 upfront before cloning */
	amfi_lwcr_evaluate(der, der_len, dummy, &opts, &eval_out);
	if (eval_out.invalid)
		return -EINVAL;

	sp = kvmalloc(struct_size(sp, der, der_len), GFP_KERNEL);
	if (!sp)
		return -ENOMEM;
	refcount_set(&sp->refs, 1);
	sp->der_len = (u32)der_len;
	memcpy(sp->der, der, der_len);
	*out = sp;
	return 0;
}

int macho_amfi_spawn_prepare(const void __user *der_uptr, size_t der_len,
			     struct macho_amfi_spawn **out)
{
	u8 *kbuf __free(kvfree) = NULL;

	*out = NULL;
	if (!der_uptr || der_len == 0 || der_len > AMFI_LWCR_MAX_DER_SIZE)
		return -EINVAL;
	kbuf = kvmalloc(der_len, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	if (copy_from_user(kbuf, der_uptr, der_len))
		return -EFAULT;
	return macho_amfi_spawn_prepare_kernel(kbuf, der_len, out);
}

struct amfi_spawn_mac_ext_entry {
	char	policyname[128];
	u64	datap;
	u64	datalen;
};

struct amfi_spawn_mac_ext_hdr {
	s32				alloc;
	s32				count;
	struct amfi_spawn_mac_ext_entry	entries[];
};

static_assert(sizeof(struct amfi_spawn_mac_ext_entry) == 144);
static_assert(sizeof(struct amfi_spawn_mac_ext_hdr) == 8);

int macho_amfi_spawn_parse_mac_area(const void __user *area_addr, u64 area_size,
				    struct macho_amfi_spawn **out)
{
	struct amfi_spawn_mac_ext_hdr *hdr __free(kfree) = NULL;
	size_t max_bytes = struct_size(hdr, entries, 16);

	*out = NULL;
	if (!area_size)
		return 0;
	if (!area_addr || area_size < sizeof(*hdr) + sizeof(hdr->entries[0]))
		return -EINVAL;
	if (area_size > max_bytes)
		return -E2BIG;

	hdr = memdup_user(area_addr, (size_t)area_size);
	if (IS_ERR(hdr))
		return PTR_ERR(no_free_ptr(hdr));

	if (hdr->count <= 0 || hdr->count > 16 || hdr->count > hdr->alloc ||
	    struct_size(hdr, entries, hdr->count) != area_size)
		return -EINVAL;

	for (int i = 0; i < hdr->count; i++) {
		const struct amfi_spawn_mac_ext_entry *e = &hdr->entries[i];

		if (!memchr(e->policyname, '\0', sizeof(e->policyname)))
			return -EINVAL;
		if (!strcmp(e->policyname, "AMFI")) {
			if (*out) {
				macho_amfi_spawn_free(*out);
				*out = NULL;
				return -EINVAL;
			}
			{
				int err = macho_amfi_spawn_prepare(
					u64_to_user_ptr(e->datap),
					(size_t)e->datalen, out);
				if (err)
					return err;
			}
		}
	}
	return 0;
}

struct macho_amfi_spawn *macho_amfi_spawn_get(struct macho_amfi_spawn *sp)
{
	if (sp)
		refcount_inc(&sp->refs);
	return sp;
}

void macho_amfi_spawn_free(struct macho_amfi_spawn *sp)
{
	if (sp && refcount_dec_and_test(&sp->refs))
		kvfree(sp);
}

/* ==========================================================================
 * Section 5: Cross-Module Fact Helpers & __mac_syscall("AMFI", op, arg)
 * ========================================================================== */

struct macho_amfi_cs *macho_amfi_mm_cs_get(struct mm_struct *mm)
{
	return amfi_acquire_mm_cs(mm);
}

void macho_amfi_cs_read_view(struct macho_amfi_cs *cs,
			     struct darwin_amfi_cs_view *out)
{
	memset(out, 0, sizeof(*out));
	out->validation_category = MACHO_CS_VAL_CAT_NONE;
	if (!cs)
		return;

	scoped_guard(spinlock, &cs->lock) {
		out->is_platform_binary = cs->is_platform_binary;
		out->disable_lv = cs->disable_lv || cs->lv_cleared;
		out->csflags = amfi_cs_effective_flags_locked(cs);
		out->dyn_set = cs->dyn_set;
		out->dyn_clear = cs->dyn_clear;
	}
	out->is_signed = cs->is_signed;
	out->validation_category = amfi_cs_effective_val_cat(cs);
	out->has_cdhash = cs->has_cdhash;
	if (cs->has_cdhash)
		memcpy(out->cdhash, cs->cdhash, AMFI_CDHASH_LEN);
	if (cs->has_signing_id) {
		out->has_signing_id = true;
		out->signing_id = cs->signing_id;
	}
	if (cs->has_team_id) {
		out->has_team_id = true;
		out->team_id = cs->team_id;
	}
}

void macho_amfi_mm_sync_exec_policy(struct mm_struct *mm,
				    int platform_binary, int restricted)
{
	struct macho_amfi_cs *cs;

	if (!mm)
		return;
	cs = READ_ONCE(darwin_mm_ro(mm)->amfi_cs);
	if (!cs)
		return;

	guard(spinlock)(&cs->lock);
	if (platform_binary == 1) {
		cs->is_platform_binary = true;
		cs->validation_category = MACHO_CS_VAL_CAT_PLATFORM;
		cs->csflags |= MACHO_AMFI_CS_VALID |
			       MACHO_AMFI_CS_PLATFORM_BINARY |
			       MACHO_AMFI_CS_SIGNED;
	} else {
		cs->is_platform_binary = false;
		cs->csflags &= ~(MACHO_AMFI_CS_PLATFORM_BINARY |
				 MACHO_AMFI_CS_INSTALLER |
				 MACHO_AMFI_CS_EXEC_INHERIT_SIP |
				 MACHO_AMFI_CS_DATAVAULT_CONTROLLER |
				 MACHO_AMFI_CS_NVRAM_UNRESTRICTED);
		if (platform_binary < 0)
			cs->csflags &= ~(MACHO_AMFI_CS_VALID |
					 MACHO_AMFI_CS_SIGNED |
					 MACHO_AMFI_CS_ADHOC);
	}
	if (restricted > 0)
		cs->csflags |= MACHO_AMFI_CS_RESTRICT;
}

void macho_amfi_mm_raw_dyn_flags(struct mm_struct *mm,
				 u32 *dyn_set_out, u32 *dyn_clear_out)
{
	struct macho_amfi_cs *cs;

	*dyn_set_out = 0;
	*dyn_clear_out = 0;
	if (!mm || !darwin_mm_is_macho(mm))
		return;
	cs = READ_ONCE(darwin_mm_ro(mm)->amfi_cs);
	if (!cs || !refcount_inc_not_zero(&cs->refs))
		return;
	scoped_guard(spinlock, &cs->lock) {
		*dyn_set_out = cs->dyn_set;
		*dyn_clear_out = cs->dyn_clear;
	}
	macho_amfi_cs_free(cs);
}

int macho_amfi_mm_mutate_csflags(struct mm_struct *mm, u32 op, u32 set_mask,
				 bool *kill_target_out)
{
	struct macho_amfi_cs *cs;
	bool entitled_clear_lv = false;
	int ret = 0;

	if (kill_target_out)
		*kill_target_out = false;
	if (!mm || !darwin_mm_is_macho(mm))
		return -EACCES;

	cs = READ_ONCE(darwin_mm_ro(mm)->amfi_cs);
	if (!cs || !refcount_inc_not_zero(&cs->refs))
		return op == MACHO_CS_OP_CLEARINSTALLER ? 0 : -EINVAL;

	if (op == MACHO_CS_OP_CLEAR_LV)
		entitled_clear_lv = amfi_cs_has_bool_entitlement(
			cs, "com.apple.private.security.clear-library-validation");

	scoped_guard(spinlock, &cs->lock) {
		u32 cur = amfi_cs_effective_flags_locked(cs);

		switch (op) {
		case MACHO_CS_OP_MARKINVALID:
			if (cur & MACHO_AMFI_CS_VALID) {
				cs->dyn_clear |= MACHO_AMFI_CS_VALID;
				cs->dyn_set &= ~MACHO_AMFI_CS_VALID;
				if ((cur & MACHO_AMFI_CS_KILL) &&
				    !(cur & MACHO_AMFI_CS_DEBUGGED)) {
					cs->dyn_set |= MACHO_AMFI_CS_KILLED;
					if (kill_target_out)
						*kill_target_out = true;
				}
			}
			break;
		case MACHO_CS_OP_MARKHARD:
			cs->dyn_set |= MACHO_AMFI_CS_HARD;
			cs->dyn_clear &= ~MACHO_AMFI_CS_HARD;
			break;
		case MACHO_CS_OP_MARKKILL:
			cs->dyn_set |= MACHO_AMFI_CS_KILL;
			cs->dyn_clear &= ~MACHO_AMFI_CS_KILL;
			if (!(cur & (MACHO_AMFI_CS_VALID |
				     MACHO_AMFI_CS_DEBUGGED))) {
				cs->dyn_set |= MACHO_AMFI_CS_KILLED;
				if (kill_target_out)
					*kill_target_out = true;
			}
			break;
		case MACHO_CS_OP_MARKRESTRICT:
			cs->dyn_set |= MACHO_AMFI_CS_RESTRICT;
			cs->dyn_clear &= ~MACHO_AMFI_CS_RESTRICT;
			break;
		case MACHO_CS_OP_SET_STATUS:
			if (!(cur & MACHO_AMFI_CS_VALID)) {
				ret = -EINVAL;
				break;
			}
			set_mask &= MACHO_AMFI_CS_SET_STATUS_MASK;
			cs->dyn_set |= set_mask;
			cs->dyn_clear &= ~set_mask;
			break;
		case MACHO_CS_OP_CLEARINSTALLER:
			cs->dyn_clear |= MACHO_AMFI_CS_INSTALLER |
					 MACHO_AMFI_CS_EXEC_INHERIT_SIP |
					 MACHO_AMFI_CS_DATAVAULT_CONTROLLER;
			cs->dyn_set &= ~(MACHO_AMFI_CS_INSTALLER |
					 MACHO_AMFI_CS_EXEC_INHERIT_SIP |
					 MACHO_AMFI_CS_DATAVAULT_CONTROLLER);
			break;
		case MACHO_CS_OP_CLEAR_LV:
			if (!cs->is_platform_binary || !entitled_clear_lv) {
				ret = -EPERM;
				break;
			}
			cs->lv_cleared = true;
			cs->dyn_clear |= MACHO_AMFI_CS_REQUIRE_LV |
					 MACHO_AMFI_CS_FORCED_LV;
			cs->dyn_set &= ~(MACHO_AMFI_CS_REQUIRE_LV |
					 MACHO_AMFI_CS_FORCED_LV);
			break;
		default:
			ret = -EOPNOTSUPP;
			break;
		}
	}

	macho_amfi_cs_free(cs);
	return ret;
}

int macho_amfi_cs_copy_entitlements_blob(struct macho_amfi_cs *cs,
					 bool want_der,
					 u8 **blob_out, u32 *len_out)
{
	const u8 *payload = NULL;
	char *synth_xml = NULL;
	size_t payload_len = 0;
	u32 magic, total;
	u8 *buf;
	int err;

	*blob_out = NULL;
	*len_out = 0;
	if (!cs || !cs->is_signed)
		return -EINVAL;

	if (want_der) {
		magic = MACHO_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS;
		if (cs->der_entitlements && cs->der_entitlements_len) {
			payload = cs->der_entitlements;
			payload_len = cs->der_entitlements_len;
		} else if (cs->transmuted_der && cs->transmuted_der_len) {
			payload = cs->transmuted_der;
			payload_len = cs->transmuted_der_len;
		}
	} else {
		magic = MACHO_CSMAGIC_EMBEDDED_ENTITLEMENTS;
		if (cs->xml_entitlements && cs->xml_entitlements_len) {
			payload = cs->xml_entitlements;
			payload_len = cs->xml_entitlements_len;
		} else if (cs->der_entitlements && cs->der_entitlements_len) {
			err = amfi_der_entitlements_to_xml(
				cs->der_entitlements, cs->der_entitlements_len,
				&synth_xml, &payload_len);
			if (err == -ENOMEM)
				return -ENOMEM;
			if (!err && synth_xml && payload_len)
				payload = (const u8 *)synth_xml;
		}
	}

	if (!payload || !payload_len) {
		kfree(synth_xml);
		return 0;
	}
	if (payload_len > (size_t)MACHO_CS_MAX_FILE_SIGNATURE - 8) {
		kfree(synth_xml);
		return -E2BIG;
	}

	total = 8U + (u32)payload_len;
	buf = kvmalloc(total, GFP_KERNEL_ACCOUNT);
	if (!buf) {
		kfree(synth_xml);
		return -ENOMEM;
	}
	put_unaligned_be32(magic, buf);
	put_unaligned_be32(total, buf + 4);
	memcpy(buf + 8, payload, payload_len);
	kfree(synth_xml);

	*blob_out = buf;
	*len_out = total;
	return 0;
}

int macho_amfi_cs_copy_sandbox_der(struct macho_amfi_cs *cs,
				   bool filter_private,
				   u8 **der_out, u32 *len_out)
{
	const u8 *src = NULL;
	size_t slen = 0;

	*der_out = NULL;
	*len_out = 0;
	if (!cs || !cs->is_signed)
		return 0;

	if (cs->der_entitlements && cs->der_entitlements_len) {
		src = cs->der_entitlements;
		slen = cs->der_entitlements_len;
	} else if (cs->transmuted_der && cs->transmuted_der_len) {
		src = cs->transmuted_der;
		slen = cs->transmuted_der_len;
	}
	if (!src || !slen)
		return 0;

	if (filter_private) {
		size_t flen = 0;
		u8 *fder = NULL;
		int err = amfi_filter_private_der_entitlements(src, slen,
							       &fder, &flen);
		if (err)
			return err == -ENOMEM ? -ENOMEM : 0;
		*der_out = fder;
		*len_out = (u32)flen;
		return 0;
	}

	*der_out = kvmalloc(slen, GFP_KERNEL_ACCOUNT);
	if (!*der_out)
		return -ENOMEM;
	memcpy(*der_out, src, slen);
	*len_out = (u32)slen;
	return 0;
}

int macho_amfi_get_task_attribution_facts(struct task_struct *task,
					  bool want_entitlements_xml,
					  struct macho_cs_attribution_facts *out)
{
	struct mm_struct *mm;
	const struct darwin_mm *dmm;
	struct macho_amfi_cs *cs;
	int ret = 0;

	if (!task || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->validation_category = MACHO_CS_VAL_CAT_NONE;

	mm = amfi_pin_task_mm(task);
	if (!mm)
		return -ESRCH;

	dmm = darwin_mm_ro(mm);
	out->macho_platform = dmm->platform ?: MACHO_PLATFORM_MACOS;
	out->macho_sdk = dmm->sdk;
	out->slice_offset = dmm->file_start;

	cs = amfi_acquire_mm_cs(mm);
	mmput(mm);

	if (!cs)
		return 0;

	scoped_guard(spinlock, &cs->lock) {
		out->csflags = amfi_cs_effective_flags_locked(cs);
		out->is_platform_binary = cs->is_platform_binary;
	}
	out->validation_category = amfi_cs_effective_val_cat(cs);
	out->macho_platform = cs->macho_platform;
	out->macho_sdk = cs->macho_sdk;
	out->slice_offset = cs->slice_offset;
	out->has_cdhash = cs->has_cdhash;
	if (cs->has_cdhash)
		memcpy(out->cdhash, cs->cdhash, sizeof(out->cdhash));
	if (cs->has_signing_id)
		strscpy(out->signing_id, cs->signing_id, sizeof(out->signing_id));
	if (cs->has_team_id)
		strscpy(out->team_id, cs->team_id, sizeof(out->team_id));

	if (want_entitlements_xml) {
		if (cs->xml_entitlements && cs->xml_entitlements_len) {
			out->entitlements_xml = kmemdup_nul(
				(const char *)cs->xml_entitlements,
				cs->xml_entitlements_len, GFP_KERNEL);
			if (!out->entitlements_xml)
				ret = -ENOMEM;
			else
				out->entitlements_xml_len = cs->xml_entitlements_len;
		} else if (cs->der_entitlements && cs->der_entitlements_len) {
			ret = amfi_der_entitlements_to_xml(
				cs->der_entitlements, cs->der_entitlements_len,
				&out->entitlements_xml,
				&out->entitlements_xml_len);
		}
	}

	macho_amfi_cs_free(cs);
	return ret;
}

int macho_amfi_query_process_facts(pid_t pid, u32 expected_pidversion,
				   struct darwin_cs_process_facts *out,
				   struct macho_amfi_cs **cs_hold_out)
{
	struct pid *tgid;
	struct task_struct *target;
	struct mm_struct *mm;
	struct macho_amfi_cs *cs;
	u32 actual_ver;

	if (cs_hold_out)
		*cs_hold_out = NULL;
	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (pid <= 0 || expected_pidversion == 0)
		return -ESRCH;

	tgid = find_get_pid(pid);
	target = get_pid_task(tgid, PIDTYPE_TGID);
	put_pid(tgid);
	if (!target)
		return -ESRCH;

	mm = amfi_pin_task_mm(target);
	put_task_struct(target);
	if (!mm)
		return -ESRCH;

	actual_ver = macho_mm_pidversion(mm);
	if (!actual_ver || actual_ver != expected_pidversion) {
		mmput(mm);
		return -ESRCH;
	}

	cs = amfi_acquire_mm_cs(mm);
	out->pid = pid;
	out->pidversion = actual_ver;
	out->audit_token[5] = (u32)pid;
	out->audit_token[7] = actual_ver;
	out->is_init_proc = (pid == 1);
	out->validation_category = MACHO_CS_VAL_CAT_NONE;
	out->macho_platform = darwin_mm_ro(mm)->platform ?: MACHO_PLATFORM_MACOS;
	out->macho_sdk = darwin_mm_ro(mm)->sdk;
	out->slice_offset = darwin_mm_ro(mm)->file_start;
	mmput(mm);

	if (cs) {
		out->is_signed = cs->is_signed;
		scoped_guard(spinlock, &cs->lock) {
			out->is_platform_binary = cs->is_platform_binary;
			out->csflags = amfi_cs_effective_flags_locked(cs);
		}
		out->is_sip_protected = cs->is_sip_protected;
		out->on_system_volume = cs->on_system_volume;
		out->in_tc_with_ccat = cs->in_tc_with_ccat;
		out->validation_category = amfi_cs_effective_val_cat(cs);
		out->macho_platform = cs->macho_platform;
		out->macho_sdk = cs->macho_sdk;
		out->slice_offset = cs->slice_offset;
		out->has_cdhash = cs->has_cdhash;
		if (cs->has_cdhash)
			memcpy(out->cdhash, cs->cdhash, sizeof(out->cdhash));
		if (cs->has_signing_id) {
			strscpy(out->signing_id, cs->signing_id,
				sizeof(out->signing_id));
			out->signing_id_len = strlen(out->signing_id);
			out->has_signing_id = true;
		}
		if (cs->has_team_id) {
			strscpy(out->team_id, cs->team_id, sizeof(out->team_id));
			out->team_id_len = strlen(out->team_id);
			out->has_team_id = true;
		}
		if (cs_hold_out) {
			out->xml_entitlements = cs->xml_entitlements;
			out->xml_entitlements_len = cs->xml_entitlements_len;
			out->der_entitlements = cs->der_entitlements ?:
						cs->transmuted_der;
			out->der_entitlements_len = cs->der_entitlements ?
						    cs->der_entitlements_len :
						    cs->transmuted_der_len;
			*cs_hold_out = cs;
		} else {
			macho_amfi_cs_free(cs);
		}
	}
	return 0;
}

static bool amfi_current_issetugid(void)
{
	const struct cred *cred = current_cred();

	if (READ_ONCE(darwin_proc_ro(current->signal)->sugid))
		return true;
	return !uid_eq(cred->uid, cred->euid) ||
	       !uid_eq(cred->uid, cred->suid) ||
	       !gid_eq(cred->gid, cred->egid) ||
	       !gid_eq(cred->gid, cred->sgid);
}

static long amfi_op_dyld_policy_self(const void __user *argument)
{
	struct amfi_dyld_policy_args req;
	const struct darwin_mm *dmm = darwin_mm_ro(current->mm);
	struct macho_amfi_cs *cs;
	bool setugid, restricted, platform_bin, hardened, allow_env = false;
	u64 out_mask;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.flags_out_ptr)
		return -EFAULT;

	cs = amfi_acquire_mm_cs(current->mm);
	{
		u32 eff_flags = cs ? amfi_cs_effective_flags(cs) : 0;

		setugid = amfi_current_issetugid();
		restricted = setugid ||
			     ((req.flags_in & (AMFI_DYLD_IN_HAS_RESTRICT_SECTION |
					       AMFI_DYLD_IN_IS_ENCRYPTED)) != 0) ||
			     dmm->cs_restricted > 0 || dmm->secure_exec ||
			     (eff_flags & MACHO_AMFI_CS_RESTRICT);
		platform_bin = (dmm->platform_binary == 1) ||
			       (cs && READ_ONCE(cs->is_platform_binary));
		hardened = (eff_flags & MACHO_AMFI_CS_RUNTIME) != 0;
	}
	if (cs)
		allow_env = amfi_cs_has_bool_entitlement(
			cs, "com.apple.security.cs.allow-dyld-environment-variables");
	macho_amfi_cs_free(cs);

	if (restricted) {
		out_mask = AMFI_DYLD_OUT_ALLOW_AT_PATH |
			   AMFI_DYLD_OUT_ALLOW_FALLBACK_PATHS;
	} else if ((platform_bin || hardened) && !allow_env) {
		out_mask = AMFI_DYLD_OUT_ALLOW_AT_PATH |
			   AMFI_DYLD_OUT_ALLOW_FALLBACK_PATHS |
			   AMFI_DYLD_OUT_ALLOW_LIBRARY_INTERPOSING;
	} else {
		out_mask = AMFI_DYLD_OUT_ALLOW_AT_PATH |
			   AMFI_DYLD_OUT_ALLOW_PATH_VARS |
			   AMFI_DYLD_OUT_ALLOW_CUSTOM_SHARED_CACHE |
			   AMFI_DYLD_OUT_ALLOW_FALLBACK_PATHS |
			   AMFI_DYLD_OUT_ALLOW_PRINT_VARS |
			   AMFI_DYLD_OUT_ALLOW_LIBRARY_INTERPOSING;
		if (allow_env)
			out_mask |= AMFI_DYLD_OUT_ALLOW_EMBEDDED_VARS;
	}

	if (copy_to_user(u64_to_user_ptr(req.flags_out_ptr),
			 &out_mask, sizeof(out_mask)))
		return -EFAULT;
	return 0;
}

static long amfi_op_cdhash_in_trustcache(const void __user *argument)
{
	struct amfi_cdhash_tc_args req;
	u64 found;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	/* req.reserved at offset 0x14 (0xaaaaaaaa in libamfi) MUST be ignored */
	found = macho_recovery_categories(req.cdhash) ? 1ULL : 0ULL;
	if (copy_to_user((u8 __user *)argument +
			 offsetof(struct amfi_cdhash_tc_args, in_trustcache_out),
			 &found, sizeof(found)))
		return -EFAULT;
	return 0;
}

static long amfi_op_get_bootarg_state(const void __user *argument)
{
	u64 state = 0;

	if (!argument)
		return -EFAULT;
	if (copy_to_user((void __user *)argument, &state, sizeof(state)))
		return -EFAULT;
	return 0;
}

static long amfi_op_get_local_signing_key(const void __user *argument,
					  bool is_private)
{
	struct amfi_key_buf_args req;
	size_t expected = is_private ? AMFI_LOCAL_SIGNING_PRIVKEY_LEN :
				       AMFI_LOCAL_SIGNING_PUBKEY_LEN;
	u8 buf[AMFI_LOCAL_SIGNING_PRIVKEY_LEN] = {};

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.buf)
		return -EFAULT;
	if (req.len != expected)
		return -EINVAL;

	if (!is_private) {
		scoped_guard(mutex, &amfi_state_lock) {
			if (amfi_has_local_signing_pubkey)
				memcpy(buf, amfi_local_signing_pubkey,
				       AMFI_LOCAL_SIGNING_PUBKEY_LEN);
		}
	}
	/* All-zero buffer is mapped by libamfi to ENOENT when unprovisioned */
	if (copy_to_user(u64_to_user_ptr(req.buf), buf, expected))
		return -EFAULT;
	return 0;
}

static long amfi_op_set_local_signing_pubkey(const void __user *argument)
{
	struct amfi_key_buf_args req;
	u8 key[AMFI_LOCAL_SIGNING_PUBKEY_LEN];
	struct macho_amfi_cs *cs;
	bool entitled;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.buf)
		return -EFAULT;
	if (req.len != sizeof(key))
		return -EINVAL;
	if (copy_from_user(key, u64_to_user_ptr(req.buf), sizeof(key)))
		return -EFAULT;

	cs = amfi_acquire_mm_cs(current->mm);
	entitled = uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
		   (cs && READ_ONCE(cs->is_platform_binary) &&
		    amfi_cs_has_bool_entitlement(
			   cs, "com.apple.private.amfi.local-signing"));
	macho_amfi_cs_free(cs);
	if (!entitled)
		return -EPERM;

	scoped_guard(mutex, &amfi_state_lock) {
		memcpy(amfi_local_signing_pubkey, key, sizeof(key));
		amfi_has_local_signing_pubkey = true;
	}
	return 0;
}

static long amfi_op_authorize_local_signing(const void __user *argument)
{
	u8 cdhash[AMFI_CDHASH_LEN];

	if (!argument || copy_from_user(cdhash, argument, sizeof(cdhash)))
		return -EFAULT;

	macho_amfi_local_signing_register(cdhash);
	return 0;
}

static int amfi_write_match_result(u64 user_result_ptr,
				   enum amfi_lwcr_result_code code,
				   const char *msg)
{
	struct amfi_lwcr_match_result *res __free(kfree) = NULL;

	if (!user_result_ptr)
		return 0;
	res = kzalloc(sizeof(*res), GFP_KERNEL);
	if (!res)
		return -ENOMEM;
	res->code = (u32)code;
	strscpy(res->message, msg ?: "", sizeof(res->message));
	if (copy_to_user(u64_to_user_ptr(user_result_ptr), res, sizeof(*res)))
		return -EFAULT;
	return 0;
}

static long amfi_op_match_process(const void __user *argument)
{
	struct amfi_lwcr_match_request req;
	u8 *der_buf __free(kvfree) = NULL;
	struct amfi_subject_facts *subject __free(kfree) = NULL;
	struct macho_amfi_cs *target_cs = NULL, *caller_cs = NULL;
	struct macho_plist_xml xml_doc = {};
	struct pid *tgid;
	struct task_struct *target;
	struct mm_struct *target_mm;
	pid_t target_pid;
	u32 expected_ver, actual_ver;
	const struct amfi_lwcr_options opts = {
		.allow_nonzero_ccat = false,
		.allow_compat_facts = true,
	};
	struct amfi_lwcr_outcome out;
	int werr;

	/* Step 1: copyin 64-byte request struct (ignoring reserved1/reserved2) */
	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	/* Step 2: validate result pointer vs capacity (leave *result untouched!) */
	if ((req.result != 0 && req.capacity != AMFI_LWCR_RESULT_SIZE) ||
	    (req.result == 0 && req.capacity != 0))
		return -EINVAL;

	/* Step 3: validate constraint pointer & length BEFORE reading memory */
	if (!req.constraint || req.length == 0 ||
	    req.length > AMFI_LWCR_MAX_DER_SIZE) {
		werr = amfi_write_match_result(req.result,
					       AMFI_LWCR_INVALID_BUFFER,
					       "Invalid constraint buffer");
		return werr ?: -EINVAL;
	}

	/* Step 4: copyin DER constraint bytes */
	der_buf = kvmalloc(req.length, GFP_KERNEL);
	if (!der_buf)
		return -ENOMEM;
	if (copy_from_user(der_buf, u64_to_user_ptr(req.constraint), req.length))
		return -EFAULT;

	/* Step 5: resolve target process by token[5] (pid) and token[7] (pidversion) */
	target_pid = (s32)req.token[5];
	expected_ver = req.token[7];
	if (target_pid <= 0 || expected_ver == 0)
		goto stale_token;

	tgid = find_get_pid(target_pid);
	target = get_pid_task(tgid, PIDTYPE_TGID);
	put_pid(tgid);
	if (!target)
		goto stale_token;

	target_mm = amfi_pin_task_mm(target);
	put_task_struct(target);
	if (!target_mm)
		goto stale_token;

	actual_ver = macho_mm_pidversion(target_mm);
	if (!actual_ver || actual_ver != expected_ver) {
		mmput(target_mm);
		goto stale_token;
	}

	target_cs = amfi_acquire_mm_cs(target_mm);
	mmput(target_mm);

	subject = kzalloc(sizeof(*subject), GFP_KERNEL);
	if (!subject) {
		macho_amfi_cs_free(target_cs);
		return -ENOMEM;
	}

	amfi_populate_facts_from_cs(target_cs, target_pid, false, true,
				    &xml_doc, subject);

	caller_cs = amfi_acquire_mm_cs(current->mm);
	if (caller_cs) {
		if (caller_cs->has_team_id) {
			subject->caller_has_team_id = true;
			subject->caller_team_id = caller_cs->team_id;
			subject->caller_team_id_len = strlen(caller_cs->team_id);
		}
		subject->caller_platform_identifier = caller_cs->macho_platform;
	} else if (darwin_mm_is_macho(current->mm)) {
		subject->caller_platform_identifier =
			darwin_mm_ro(current->mm)->platform ?: MACHO_PLATFORM_MACOS;
	}

	/* Steps 6a, 6b, 7a, 7b: evaluate full LWCR tree */
	amfi_lwcr_evaluate(der_buf, req.length, subject, &opts, &out);

	macho_plist_xml_destroy(&xml_doc);
	macho_amfi_cs_free(caller_cs);
	macho_amfi_cs_free(target_cs);

	if (out.invalid) {
		werr = amfi_write_match_result(req.result,
					       AMFI_LWCR_INVALID_LWCR,
					       out.message);
		return werr ?: -EINVAL;
	}
	if (out.unsupported)
		return amfi_write_match_result(req.result,
					       AMFI_LWCR_UNSUPPORTED,
					       out.message);
	if (!out.matched)
		return amfi_write_match_result(req.result,
					       AMFI_LWCR_NO_MATCH,
					       out.message);
	return amfi_write_match_result(req.result, AMFI_LWCR_MATCH, "Success");

stale_token:
	werr = amfi_write_match_result(req.result, AMFI_LWCR_STALE_TOKEN,
				       "Process not found or stale audit token");
	return werr ?: -ESRCH;
}

static long amfi_op_rem_enable(void)
{
	struct macho_amfi_cs *cs = amfi_acquire_mm_cs(current->mm);
	bool entitled = cs && READ_ONCE(cs->is_platform_binary) &&
			amfi_cs_has_bool_entitlement(
				cs, "com.apple.private.amfi.restricted-execution-mode");

	macho_amfi_cs_free(cs);
	if (!entitled || !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	WRITE_ONCE(amfi_rem_active, true);
	return 0;
}

static long amfi_op_rem_status(void)
{
	/*
	 * User-space amfi_restricted_execution_mode_status() checks
	 * (__mac_syscall("AMFI", 104, NULL) == 0). Return -ENOENT when REM is
	 * disabled so the boolean wrapper evaluates to false.
	 */
	return READ_ONCE(amfi_rem_active) ? 0 : -ENOENT;
}

long macho_amfi_mac_syscall(int operation, const void __user *argument)
{
	switch (operation) {
	case AMFI_OP_CHECK_DYLD_POLICY_SELF:
		return amfi_op_dyld_policy_self(argument);
	case AMFI_OP_CDHASH_IN_TRUSTCACHE:
		return amfi_op_cdhash_in_trustcache(argument);
	case AMFI_OP_GET_BOOTARG_STATE:
		return amfi_op_get_bootarg_state(argument);
	case AMFI_OP_GET_LOCAL_SIGNING_PRIVATE_KEY:
		return amfi_op_get_local_signing_key(argument, true);
	case AMFI_OP_GET_LOCAL_SIGNING_PUBLIC_KEY:
		return amfi_op_get_local_signing_key(argument, false);
	case AMFI_OP_SET_LOCAL_SIGNING_PUBLIC_KEY:
		return amfi_op_set_local_signing_pubkey(argument);
	case AMFI_OP_AUTHORIZE_LOCAL_SIGNING:
		return amfi_op_authorize_local_signing(argument);
	case AMFI_OP_MATCH_PROCESS:
		return amfi_op_match_process(argument);
	case AMFI_OP_REM_ENABLE:
		return amfi_op_rem_enable();
	case AMFI_OP_REM_STATUS:
		return amfi_op_rem_status();
	default:
		/* -EOPNOTSUPP translates to Darwin ENOTSUP (45) on __mac_syscall */
		return -EOPNOTSUPP;
	}
}

/* ==========================================================================
 * Section 6: AppleMobileFileIntegrity IORegistry Service & UserClient
 * ========================================================================== */

static const char * const amfi_io_service_class_chain[] = {
	"AppleMobileFileIntegrity",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const amfi_io_uc_class_chain[] = {
	"AppleMobileFileIntegrityUserClient",
	"IOUserClient",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const amfi_io_conn_lineage[] = {
	"AppleMobileFileIntegrity",
	"IOResources",
	"IOPlatformExpertDevice",
};

struct macho_amfi_user_client {
	struct macho_io_service	*service;
	struct macho_io_service	*uc_svc;
	bool			closed;
};

static DEFINE_MUTEX(amfi_iokit_lock);
static struct macho_io_service *amfi_iokit_service;
static atomic64_t amfi_next_uc_id = ATOMIC64_INIT(0x7e00000000000100ULL);

int macho_amfi_iokit_register_service(u64 parent_entry_id, u32 backend_kind)
{
	static const struct macho_io_string_property props[] = {
		{ "IOClass", "AppleMobileFileIntegrity" },
		{ "IOProviderClass", "IOResources" },
		{ "IOMatchCategory", "AppleMobileFileIntegrity" },
		{ "IOUserClientClass", "AppleMobileFileIntegrityUserClient" },
	};
	struct macho_io_service_description desc = {
		.entry_id = MACHO_IO_AMFI_ENTRY_ID,
		.parent_id = parent_entry_id ?: MACHO_IO_AMFI_DEFAULT_PARENT_ID,
		.backend_kind = backend_kind,
		.name = "AppleMobileFileIntegrity",
		.classes = amfi_io_service_class_chain,
		.class_count = ARRAY_SIZE(amfi_io_service_class_chain),
	};
	struct macho_io_service *svc;
	int err;

	guard(mutex)(&amfi_iokit_lock);
	if (amfi_iokit_service)
		return 0;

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
	WRITE_ONCE(amfi_iokit_service, svc);
	return 0;
}

struct macho_io_service *macho_amfi_iokit_get_service(void)
{
	struct macho_io_service *svc;

	guard(mutex)(&amfi_iokit_lock);
	svc = amfi_iokit_service;
	return svc ? macho_io_service_get(svc) : NULL;
}

int macho_amfi_iokit_superclass(const char *class_name, char *buffer,
				size_t size)
{
	const char *super = NULL;

	if (!class_name)
		return -EINVAL;
	if (!strcmp(class_name, "AppleMobileFileIntegrity"))
		super = "IOService";
	else if (!strcmp(class_name, "AppleMobileFileIntegrityUserClient"))
		super = "IOUserClient";
	else
		return -ENOENT;

	if (!buffer || !size)
		return -ENOSPC;
	return strscpy(buffer, super, size) < 0 ? -ENOSPC : 0;
}

const char * const *macho_amfi_iokit_service_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(amfi_io_service_class_chain);
	return amfi_io_service_class_chain;
}

const char * const *macho_amfi_iokit_uc_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(amfi_io_uc_class_chain);
	return amfi_io_uc_class_chain;
}

u32 macho_amfi_iokit_open(u32 connect_type,
			  struct macho_amfi_user_client **uc_out)
{
	struct macho_amfi_user_client *uc;

	if (!uc_out)
		return MACHO_AMFI_IO_BAD_ARGUMENT;
	*uc_out = NULL;

	if (connect_type != 0)
		return MACHO_AMFI_IO_UNSUPPORTED;

	if (macho_sandbox_check_iokit_open_service(
		    amfi_io_service_class_chain,
		    ARRAY_SIZE(amfi_io_service_class_chain),
		    amfi_io_conn_lineage,
		    ARRAY_SIZE(amfi_io_conn_lineage),
		    connect_type) ||
	    macho_sandbox_check_iokit_open_uc(
		    amfi_io_uc_class_chain,
		    ARRAY_SIZE(amfi_io_uc_class_chain),
		    amfi_io_conn_lineage,
		    ARRAY_SIZE(amfi_io_conn_lineage)))
		return MACHO_AMFI_IO_NOT_PERMITTED;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL_ACCOUNT);
	if (!uc)
		return MACHO_AMFI_IO_NO_MEMORY;
	uc->service = macho_amfi_iokit_get_service();
	if (uc->service) {
		char comm[TASK_COMM_LEN];
		char creator_prop[64];

		get_task_comm(comm, current->group_leader);
		snprintf(creator_prop, sizeof(creator_prop), "pid %d, %s",
			 task_tgid_vnr(current), comm);
		{
			const struct macho_io_string_property props[] = {
				{ "IOClass", "AppleMobileFileIntegrityUserClient" },
				{ "IOUserClientCreator", creator_prop },
			};
			struct macho_io_service_description udesc = {
				.entry_id = (u64)atomic64_inc_return(&amfi_next_uc_id),
				.parent_id = MACHO_IO_AMFI_ENTRY_ID,
				.name = "AppleMobileFileIntegrityUserClient",
				.classes = amfi_io_uc_class_chain,
				.class_count = ARRAY_SIZE(amfi_io_uc_class_chain),
			};
			struct macho_io_service *uc_svc =
				macho_io_service_create_with_strings(&udesc, props,
								     ARRAY_SIZE(props));

			if (!IS_ERR(uc_svc))
				uc->uc_svc = uc_svc;
		}
	}
	*uc_out = uc;
	return MACHO_AMFI_IO_SUCCESS;
}

u32 macho_amfi_iokit_close(struct macho_amfi_user_client *uc)
{
	if (!uc)
		return MACHO_AMFI_IO_BAD_ARGUMENT;
	if (xchg(&uc->closed, true))
		return MACHO_AMFI_IO_NOT_OPEN;
	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	return MACHO_AMFI_IO_SUCCESS;
}

void macho_amfi_iokit_release(void *kobject)
{
	struct macho_amfi_user_client *uc = kobject;

	if (!uc)
		return;
	if (!READ_ONCE(uc->closed) && uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	if (uc->uc_svc)
		macho_io_service_put(uc->uc_svc);
	if (uc->service)
		macho_io_service_put(uc->service);
	kfree(uc);
}

struct macho_io_service *
macho_amfi_iokit_uc_service(struct macho_amfi_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->service)
		return NULL;
	return macho_io_service_get(uc->service);
}

struct macho_io_service *
macho_amfi_iokit_uc_entry(struct macho_amfi_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->uc_svc)
		return NULL;
	return macho_io_service_get(uc->uc_svc);
}

u32 macho_amfi_iokit_external_method(struct macho_amfi_user_client *uc,
				     u32 selector,
				     const u64 *scalar_in, u32 scalar_in_count,
				     const void *struct_in, size_t struct_in_size,
				     u64 *scalar_out, u32 *scalar_out_count,
				     void *struct_out, size_t *struct_out_size)
{
	u8 cdhash[AMFI_CDHASH_LEN];

	(void)scalar_out;
	(void)struct_out;
	if (!uc || READ_ONCE(uc->closed))
		return MACHO_AMFI_IO_NOT_OPEN;

	if (scalar_out_count)
		*scalar_out_count = 0;
	if (struct_out_size)
		*struct_out_size = 0;

	switch (selector) {
	case 3: /* Compilation CDHash registration */
	case 5: /* JIT CDHash registration */
		if (scalar_in_count != 0 || !struct_in ||
		    struct_in_size != AMFI_CDHASH_LEN)
			return MACHO_AMFI_IO_BAD_ARGUMENT;
		memcpy(cdhash, struct_in, sizeof(cdhash));
		macho_amfi_local_signing_register(cdhash);
		return MACHO_AMFI_IO_SUCCESS;

	/* Selectors 6, 11 and 16 acknowledge requests without enforcing trust state. */
	case 6: /* Provisioning profile / signature registration (libmis) */
		if (scalar_in_count != 1 || !scalar_in ||
		    !struct_in || struct_in_size == 0)
			return MACHO_AMFI_IO_BAD_ARGUMENT;
		/*
		 * TODO: compatibility stub — parse and store provisioning
		 * profile once AMFI profile validation is enforced.
		 */
		return MACHO_AMFI_IO_SUCCESS;

	case 11: /* AMFIArmSecurityBootMode(uint32_t mode) */
	case 16: /* AMFICompleteSecurityBootMode(uint32_t mode) */
		if (scalar_in_count != 1 || !scalar_in || struct_in_size != 0)
			return MACHO_AMFI_IO_BAD_ARGUMENT;
		/*
		 * TODO: compatibility stub — persist security boot mode
		 * transition once NVRAM boot-mode state is modelled.
		 */
		return MACHO_AMFI_IO_SUCCESS;

	default:
		return MACHO_AMFI_IO_UNSUPPORTED;
	}
}

/* ==========================================================================
 * Section 7: sysctl security.mac.amfi.*
 * ========================================================================== */

bool macho_amfi_developer_mode_enabled(void)
{
	return READ_ONCE(amfi_developer_mode_status) != 0;
}

bool macho_amfi_rem_enabled(void)
{
	return READ_ONCE(amfi_rem_active);
}

bool macho_amfi_only_platform_code_allowed(void)
{
	return READ_ONCE(amfi_allow_only_platform_code) != 0;
}

static long amfi_sysctl_read_out(const void *val, size_t size,
				 void __user *oldp, size_t __user *oldlenp)
{
	size_t cap = 0;

	if (oldp) {
		if (oldlenp && get_user(cap, oldlenp))
			return -EFAULT;
		if (cap < size) {
			if (oldlenp && put_user(0, oldlenp))
				return -EFAULT;
			return -ENOMEM;
		}
		if (copy_to_user(oldp, val, size))
			return -EFAULT;
	}
	if (oldlenp && put_user(size, oldlenp))
		return -EFAULT;
	return 0;
}

long macho_amfi_sysctl(int leaf, void __user *oldp, size_t __user *oldlenp,
		       const void __user *newp, size_t newlen)
{
	if (!newlen)
		newp = NULL;

	switch (leaf) {
	case DARWIN_AMFI_ALLOW_ONLY_PLATFORM_CODE: {
		s32 cur_val, new_val = 0;
		long ret;

		if (newp) {
			if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
				return -EPERM;
			if (newlen != sizeof(new_val))
				return -EINVAL;
			if (copy_from_user(&new_val, newp, sizeof(new_val)))
				return -EFAULT;
		}
		scoped_guard(mutex, &amfi_state_lock) {
			cur_val = READ_ONCE(amfi_allow_only_platform_code);
			ret = amfi_sysctl_read_out(&cur_val, sizeof(cur_val),
						   oldp, oldlenp);
			if (!ret && newp)
				WRITE_ONCE(amfi_allow_only_platform_code,
					   new_val ? 1 : 0);
		}
		return ret;
	}

	case DARWIN_AMFI_DEVELOPER_MODE_STATUS: {
		u64 val = READ_ONCE(amfi_developer_mode_status);

		if (newp)
			return -EPERM;
		return amfi_sysctl_read_out(&val, sizeof(val), oldp, oldlenp);
	}

	case DARWIN_AMFI_DEVELOPER_MODE_RESOLVED: {
		u64 val = READ_ONCE(amfi_developer_mode_resolved);

		if (newp)
			return -EPERM;
		return amfi_sysctl_read_out(&val, sizeof(val), oldp, oldlenp);
	}

	case DARWIN_AMFI_RESTRICTED_EXECUTION_MODE_STATUS: {
		u64 val = READ_ONCE(amfi_rem_active) ? 1ULL : 0ULL;

		if (newp)
			return -EPERM;
		return amfi_sysctl_read_out(&val, sizeof(val), oldp, oldlenp);
	}

	case DARWIN_AMFI_QA_ROOT_CERTS_ALLOWED: {
		s32 val = READ_ONCE(amfi_qa_root_certs_allowed);

		if (newp)
			return -EPERM;
		return amfi_sysctl_read_out(&val, sizeof(val), oldp, oldlenp);
	}

	case DARWIN_AMFI_UNSIGNED_CODE_POLICY: {
		s32 val = READ_ONCE(amfi_unsigned_code_policy);

		if (newp)
			return -EPERM;
		return amfi_sysctl_read_out(&val, sizeof(val), oldp, oldlenp);
	}

	default:
		return -ENOENT;
	}
}

long macho_amfi_sysctl_byname(const char *name, void __user *oldp,
			      size_t __user *oldlenp,
			      const void __user *newp, size_t newlen)
{
	static const char prefix[] = "security.mac.amfi.";
	const char *leaf_name;

	if (!name)
		return -EINVAL;
	leaf_name = str_has_prefix(name, prefix) ?
		    name + sizeof(prefix) - 1 : name;

	if (!strcmp(leaf_name, "allow_only_platform_code"))
		return macho_amfi_sysctl(DARWIN_AMFI_ALLOW_ONLY_PLATFORM_CODE,
					 oldp, oldlenp, newp, newlen);
	if (!strcmp(leaf_name, "developer_mode_status"))
		return macho_amfi_sysctl(DARWIN_AMFI_DEVELOPER_MODE_STATUS,
					 oldp, oldlenp, newp, newlen);
	if (!strcmp(leaf_name, "developer_mode_resolved"))
		return macho_amfi_sysctl(DARWIN_AMFI_DEVELOPER_MODE_RESOLVED,
					 oldp, oldlenp, newp, newlen);
	if (!strcmp(leaf_name, "restricted_execution_mode_status"))
		return macho_amfi_sysctl(
			DARWIN_AMFI_RESTRICTED_EXECUTION_MODE_STATUS,
			oldp, oldlenp, newp, newlen);
	if (!strcmp(leaf_name, "qa_root_certs_allowed"))
		return macho_amfi_sysctl(DARWIN_AMFI_QA_ROOT_CERTS_ALLOWED,
					 oldp, oldlenp, newp, newlen);
	if (!strcmp(leaf_name, "unsigned_code_policy"))
		return macho_amfi_sysctl(DARWIN_AMFI_UNSIGNED_CODE_POLICY,
					 oldp, oldlenp, newp, newlen);
	return -ENOENT;
}
