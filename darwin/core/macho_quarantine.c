// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin Quarantine MAC policy module:
 * - __mac_syscall("Quarantine", 80..89, ...) and routing 180..187 to
 *   Process Responsibility
 * - posix_spawn "Quarantine" MAC policy extension (DISCLAIM)
 * - VFS com.apple.quarantine xattr propagation and monotonicity enforcement
 * - execve / #! script QTN_FLAG_HARD denial and quarantine adoption
 */

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/hex.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/macho_cred.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_security_bridge.h>
#include <linux/mm.h>
#include <linux/mnt_idmapping.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/xattr.h>

#include "internal.h"
#include "macho_plist_xml.h"

#define ENT_UNQUARANTINE "com.apple.private.app-sandbox.unquarantine"

/*
 * Immutable refcounted process quarantine snapshot attached via
 * darwin_proc::quarantine (RCU).
 */
struct macho_qtn_state {
	refcount_t	refs;
	struct rcu_head	rcu;
	u32		flags;
	u16		identifier_len;
	u16		metadata_len;
	u16		tracking_len;
	u16		exclusion_len;
	u16		enc_id_len;
	u16		enc_meta_len;
	char		identifier[MACHO_QTN_MAX_IDENTIFIER_SIZE];
	u8		metadata[MACHO_QTN_MAX_METADATA_SIZE];
	u8		tracking[MACHO_QTN_MAX_TRACKING_SIZE];
	u8		*exclusion_dfa;
	char		*enc_id;
	char		*enc_meta;
};

/*
 * Mount-level quarantine label attached via darwin_sb::qtn_mount (RCU),
 * serialized for updates by darwin_sb::nounlink_lock.
 */
struct macho_qtn_mount {
	struct rcu_head	rcu;
	u16		flags;
	u16		label_len;
	char		label[];
};

/*
 * Per-bprm staging node tracking scriptvp / vp / mount non-hard quarantine
 * candidates across #! interpreter hops during an active execve.
 */
struct qtn_bprm_stage {
	struct list_head	link;
	const struct linux_binprm *bprm;
	const struct file	*last_file;
	struct macho_qtn_state	*vp_qtn;
	int			denied_err;
	struct macho_qtn_state	*script_qtn;
	struct macho_qtn_state	*mount_qtn;
};

static DEFINE_SPINLOCK(qtn_bprm_stage_lock);
static LIST_HEAD(qtn_bprm_stages);

struct qtn_getinfo_path_args {
	u64	path;
	u64	inout_size;
	u64	out_buf;
};
static_assert(sizeof(struct qtn_getinfo_path_args) == 24);

struct qtn_getinfo_fd_args {
	s64	fd;
	u64	inout_size;
	u64	out_buf;
};
static_assert(sizeof(struct qtn_getinfo_fd_args) == 24);

struct qtn_setinfo_path_args {
	u64	path;
	u64	size;
	u64	label_buf;
};
static_assert(sizeof(struct qtn_setinfo_path_args) == 24);

struct qtn_setinfo_fd_args {
	s64	fd;
	u64	size;
	u64	label_buf;
};
static_assert(sizeof(struct qtn_setinfo_fd_args) == 24);

struct qtn_proc_getinfo_args {
	u64	out_identifier_len;
	u64	identifier_buf;
	u64	out_metadata_len;
	u64	metadata_buf;
	u64	out_tracking_len;
	u64	tracking_buf;
	u32	out_flags;
	u32	reserved_pad0;
	s32	pid;
	u32	reserved_pad1;
};
static_assert(sizeof(struct qtn_proc_getinfo_args) == 64);
static_assert(offsetof(struct qtn_proc_getinfo_args, out_flags) == 0x30);
static_assert(offsetof(struct qtn_proc_getinfo_args, pid) == 0x38);

struct qtn_proc_setinfo_args {
	s64	pid;
	u64	identifier;
	u64	metadata_size;
	u64	metadata;
	u64	tracking_data;
	u64	tracking_size;
	u64	exclusion_dfa;
	u64	exclusion_size;
	u64	flags;
};
static_assert(sizeof(struct qtn_proc_setinfo_args) == 72);
static_assert(offsetof(struct qtn_proc_setinfo_args, metadata_size) == 0x10);
static_assert(offsetof(struct qtn_proc_setinfo_args, metadata) == 0x18);
static_assert(offsetof(struct qtn_proc_setinfo_args, tracking_data) == 0x20);
static_assert(offsetof(struct qtn_proc_setinfo_args, tracking_size) == 0x28);
static_assert(offsetof(struct qtn_proc_setinfo_args, exclusion_dfa) == 0x30);
static_assert(offsetof(struct qtn_proc_setinfo_args, exclusion_size) == 0x38);
static_assert(offsetof(struct qtn_proc_setinfo_args, flags) == 0x40);

struct qtn_ps_mac_ext_hdr {
	s32	psmx_alloc;
	s32	psmx_count;
};
static_assert(sizeof(struct qtn_ps_mac_ext_hdr) == 8);

struct qtn_ps_mac_ext_entry {
	char	policyname[128];
	u64	data;
	u64	datalen;
};
static_assert(sizeof(struct qtn_ps_mac_ext_entry) == 144);

struct qtn_spawn_payload {
	u32	version;
	u32	size;
	u32	flags;
	u32	tracking_size;
	u64	tracking_data;
};
static_assert(sizeof(struct qtn_spawn_payload) == 24);

struct qtn_parsed_label {
	u16	flags;
	u32	timestamp;
	size_t	id_len;
	size_t	meta_len;
	char	id[MACHO_QTN_MAX_IDENTIFIER_SIZE];
	u8	meta[MACHO_QTN_MAX_METADATA_SIZE];
};

static bool qtn_is_safe_char(u8 b)
{
	if (b < 0x21 || b > 0x7e)
		return false;
	switch (b) {
	case '/':
	case ',':
	case ':':
	case ';':
	case '{':
	case '}':
	case '[':
	case ']':
	case '$':
	case '"':
	case '\\':
		return false;
	default:
		return true;
	}
}

static size_t qtn_macsafestring_encoded_len(const u8 *src, size_t src_len)
{
	size_t out = 0;

	for (size_t i = 0; i < src_len; i++)
		out += qtn_is_safe_char(src[i]) ? 1U : 4U;
	return out;
}

static void qtn_macsafestring_encode_into(const u8 *src, size_t src_len,
					  char *dst)
{
	size_t pos = 0;

	for (size_t i = 0; i < src_len; i++) {
		u8 b = src[i];

		if (qtn_is_safe_char(b)) {
			dst[pos++] = (char)b;
		} else {
			dst[pos++] = '\\';
			dst[pos++] = 'x';
			dst[pos++] = hex_asc_hi(b);
			dst[pos++] = hex_asc_lo(b);
		}
	}
	dst[pos] = '\0';
}

static int qtn_macsafestring_decode(const char *src, size_t src_len,
				    u8 *dst, size_t dst_cap, size_t *out_len)
{
	size_t pos = 0;

	for (size_t i = 0; i < src_len; ) {
		u8 c = (u8)src[i];
		u8 decoded;

		if (c == '\0')
			return -EINVAL;
		if (c != '\\') {
			decoded = c;
			i += 1;
		} else if (i + 4 <= src_len && src[i + 1] == 'x') {
			int hi = hex_to_bin(src[i + 2]);
			int lo = hex_to_bin(src[i + 3]);

			if (hi >= 0 && lo >= 0) {
				decoded = (u8)((hi << 4) | lo);
				i += 4;
			} else {
				decoded = '?';
				i += 1;
			}
		} else {
			decoded = '?';
			i += 1;
		}

		if (pos >= dst_cap)
			return -ERANGE;
		dst[pos++] = decoded;
	}
	*out_len = pos;
	return 0;
}

static int qtn_parse_hex_u16(const char *p, u16 *out)
{
	u16 val = 0;

	for (int i = 0; i < 4; i++) {
		int nib = hex_to_bin(p[i]);

		if (nib < 0)
			return -EINVAL;
		val = (u16)((val << 4) | nib);
	}
	*out = val;
	return 0;
}

static int qtn_parse_hex_u32(const char *p, u32 *out)
{
	u32 val = 0;

	for (int i = 0; i < 8; i++) {
		int nib = hex_to_bin(p[i]);

		if (nib < 0)
			return -EINVAL;
		val = (val << 4) | (u32)nib;
	}
	*out = val;
	return 0;
}

/*
 * Parse and validate VFS-format quarantine label (without "q/" prefix and
 * without trailing NUL):
 *   <flags_hex4>;<timestamp_hex8>;<encoded_identifier>;<encoded_metadata>
 */
static int qtn_parse_vfs_label(const char *buf, size_t len,
			       struct qtn_parsed_label *parsed)
{
	const char *semi3, *enc_meta;
	size_t enc_id_len, enc_meta_len;
	u16 raw_flags;
	u32 ts;
	int err;

	if (len > MACHO_QTN_XATTR_MAX)
		return -ERANGE;
	if (len < 15 || memchr(buf, '\0', len))
		return -EINVAL;
	if (buf[4] != ';' || buf[13] != ';')
		return -EINVAL;

	err = qtn_parse_hex_u16(buf, &raw_flags);
	if (err)
		return err;
	if (raw_flags > MACHO_QTN_FLAG_VALID_MASK)
		return -EINVAL;
	if (raw_flags == 0)
		raw_flags = MACHO_QTN_FLAG_DOWNLOAD;

	err = qtn_parse_hex_u32(buf + 5, &ts);
	if (err)
		return err;

	semi3 = memchr(buf + 14, ';', len - 14);
	if (!semi3)
		return -EINVAL;

	enc_id_len = (size_t)(semi3 - (buf + 14));
	enc_meta = semi3 + 1;
	enc_meta_len = (size_t)((buf + len) - enc_meta);
	if (memchr(enc_meta, ';', enc_meta_len))
		return -EINVAL;

	if (parsed) {
		memset(parsed, 0, sizeof(*parsed));
		parsed->flags = raw_flags;
		parsed->timestamp = ts;
		err = qtn_macsafestring_decode(buf + 14, enc_id_len,
					       (u8 *)parsed->id,
					       MACHO_QTN_MAX_IDENTIFIER_SIZE - 1,
					       &parsed->id_len);
		if (err)
			return err;
		if (memchr(parsed->id, '\0', parsed->id_len))
			return -EINVAL;
		parsed->id[parsed->id_len] = '\0';

		err = qtn_macsafestring_decode(enc_meta, enc_meta_len,
					       parsed->meta,
					       MACHO_QTN_MAX_METADATA_SIZE,
					       &parsed->meta_len);
		if (err)
			return err;
	} else {
		u8 *tmp_id __free(kfree) = kmalloc(MACHO_QTN_MAX_IDENTIFIER_SIZE,
						   GFP_KERNEL_ACCOUNT);
		u8 tmp_meta[MACHO_QTN_MAX_METADATA_SIZE];
		size_t id_len = 0, meta_len = 0;

		if (!tmp_id)
			return -ENOMEM;
		err = qtn_macsafestring_decode(buf + 14, enc_id_len, tmp_id,
					       MACHO_QTN_MAX_IDENTIFIER_SIZE - 1,
					       &id_len);
		if (err)
			return err;
		if (memchr(tmp_id, '\0', id_len))
			return -EINVAL;
		err = qtn_macsafestring_decode(enc_meta, enc_meta_len, tmp_meta,
					       MACHO_QTN_MAX_METADATA_SIZE,
					       &meta_len);
		if (err)
			return err;
	}
	return 0;
}

static bool qtn_raw_label_has_hard(const char *buf, size_t len)
{
	u16 flags = 0;

	if (len >= 4 && !qtn_parse_hex_u16(buf, &flags))
		return (flags & MACHO_QTN_FLAG_HARD) != 0;
	return false;
}

static void qtn_state_free_rcu(struct rcu_head *rcu)
{
	struct macho_qtn_state *qs =
		container_of(rcu, struct macho_qtn_state, rcu);

	kfree(qs->exclusion_dfa);
	kfree(qs->enc_id);
	kfree(qs->enc_meta);
	kfree(qs);
}

static struct macho_qtn_state *qtn_state_get(struct macho_qtn_state *qs)
{
	if (qs)
		refcount_inc(&qs->refs);
	return qs;
}

static void qtn_state_put_rcu(struct macho_qtn_state *qs)
{
	if (qs && refcount_dec_and_test(&qs->refs))
		call_rcu(&qs->rcu, qtn_state_free_rcu);
}

static struct macho_qtn_state *qtn_state_alloc(const char *id, size_t id_len,
					       const u8 *meta, size_t meta_len,
					       const u8 *track, size_t track_len,
					       u8 *excl_owned, size_t excl_len,
					       u32 flags)
{
	struct macho_qtn_state *qs;
	size_t enc_id_len, enc_meta_len;

	if (id_len >= MACHO_QTN_MAX_IDENTIFIER_SIZE ||
	    meta_len > MACHO_QTN_MAX_METADATA_SIZE ||
	    track_len > MACHO_QTN_MAX_TRACKING_SIZE ||
	    excl_len > MACHO_QTN_MAX_EXCLUSION_SIZE) {
		kfree(excl_owned);
		return ERR_PTR(-ERANGE);
	}

	enc_id_len = id_len ?
		     qtn_macsafestring_encoded_len((const u8 *)id, id_len) : 0;
	enc_meta_len = qtn_macsafestring_encoded_len(meta, meta_len);
	if (enc_id_len > U16_MAX || enc_meta_len > U16_MAX) {
		kfree(excl_owned);
		return ERR_PTR(-ERANGE);
	}

	qs = kzalloc(sizeof(*qs), GFP_KERNEL_ACCOUNT);
	if (!qs) {
		kfree(excl_owned);
		return ERR_PTR(-ENOMEM);
	}
	refcount_set(&qs->refs, 1);
	qs->flags = flags;
	qs->identifier_len = (u16)id_len;
	if (id_len)
		memcpy(qs->identifier, id, id_len);
	qs->identifier[id_len] = '\0';

	if (meta_len) {
		qs->metadata_len = (u16)meta_len;
		memcpy(qs->metadata, meta, meta_len);
	}
	if (track_len) {
		qs->tracking_len = (u16)track_len;
		memcpy(qs->tracking, track, track_len);
	}
	qs->exclusion_dfa = excl_owned;
	qs->exclusion_len = (u16)excl_len;

	qs->enc_id = kmalloc(enc_id_len + 1, GFP_KERNEL_ACCOUNT);
	if (!qs->enc_id) {
		kfree(qs->exclusion_dfa);
		kfree(qs);
		return ERR_PTR(-ENOMEM);
	}
	qtn_macsafestring_encode_into((const u8 *)id, id_len, qs->enc_id);
	qs->enc_id_len = (u16)enc_id_len;

	if (enc_meta_len) {
		qs->enc_meta = kmalloc(enc_meta_len + 1, GFP_KERNEL_ACCOUNT);
		if (!qs->enc_meta) {
			kfree(qs->enc_id);
			kfree(qs->exclusion_dfa);
			kfree(qs);
			return ERR_PTR(-ENOMEM);
		}
		qtn_macsafestring_encode_into(meta, meta_len, qs->enc_meta);
		qs->enc_meta_len = (u16)enc_meta_len;
	}
	return qs;
}

static struct macho_qtn_state *qtn_get_task_state(const struct task_struct *task)
{
	struct macho_qtn_state *qs = NULL;

	if (!task || !task->signal)
		return NULL;

	rcu_read_lock();
	{
		const struct darwin_proc *dp = darwin_proc_rcu(task->signal);

		if (dp) {
			qs = rcu_dereference(dp->quarantine);
			if (qs && !refcount_inc_not_zero(&qs->refs))
				qs = NULL;
		}
	}
	rcu_read_unlock();
	return qs;
}

static bool qtn_caller_has_unquarantine_entitlement(void)
{
	struct macho_cs_attribution_facts facts = {};
	struct macho_plist_xml doc = {};
	bool matched = false;
	int der_res = -EOPNOTSUPP;

	if (current->mm) {
		der_res = macho_sandbox_entitlement(current->mm,
						    ENT_UNQUARANTINE,
						    sizeof(ENT_UNQUARANTINE) - 1);
		if (der_res == 1)
			return true;
		if (der_res == 0)
			return false;
	}

	if (macho_amfi_get_task_attribution_facts(current->group_leader, true,
						  &facts) == 0 &&
	    facts.entitlements_xml && facts.entitlements_xml_len) {
		if (macho_plist_xml_parse(&doc, facts.entitlements_xml,
					  facts.entitlements_xml_len) == 0) {
			const struct macho_plist_xml_node *root =
				macho_plist_xml_resolve(doc.root);

			if (root && root->type == MACHO_PLIST_XML_DICT) {
				const struct macho_plist_xml_node *val =
					macho_plist_xml_resolve(
						macho_plist_xml_dict_find(
							root, ENT_UNQUARANTINE));

				if (val && val->type == MACHO_PLIST_XML_BOOL &&
				    val->boolean)
					matched = true;
			}
			macho_plist_xml_destroy(&doc);
		}
	}
	kfree(facts.entitlements_xml);
	return matched;
}

static bool qtn_caller_is_quarantined(void)
{
	bool active = false;

	rcu_read_lock();
	{
		const struct darwin_proc *dp = darwin_proc_rcu(current->signal);
		const struct macho_qtn_state *qs =
			dp ? rcu_dereference(dp->quarantine) : NULL;

		if (qs &&
		    (qs->flags & (MACHO_QTN_FLAG_SANDBOX | MACHO_QTN_FLAG_HARD)))
			active = true;
	}
	rcu_read_unlock();
	return active;
}

/*
 * Enforce monotonicity and privilege rules when removing or modifying an
 * existing com.apple.quarantine xattr on @path.
 */
int macho_quarantine_check_xattr_modify(const struct path *path,
					const void *new_val,
					size_t new_len,
					bool remove)
{
	char old_hdr[8];
	ssize_t old_len;
	bool old_exists, old_hard, new_hard = false;
	bool has_ent;

	if (!path || !path->dentry || !d_inode(path->dentry))
		return 0;

	old_len = __vfs_getxattr(path->dentry, d_inode(path->dentry),
				 MACHO_QTN_XATTR_NAME, old_hdr, sizeof(old_hdr));
	old_exists = (old_len >= 0 || old_len == -ERANGE);
	if (!old_exists)
		return 0;

	if (old_len == -ERANGE) {
		char *full __free(kfree) = kmalloc(MACHO_QTN_XATTR_MAX,
						   GFP_KERNEL_ACCOUNT);

		old_hard = true;
		if (full) {
			ssize_t n = __vfs_getxattr(path->dentry,
						   d_inode(path->dentry),
						   MACHO_QTN_XATTR_NAME,
						   full, MACHO_QTN_XATTR_MAX);

			if (n >= 0)
				old_hard = qtn_raw_label_has_hard(full,
								  (size_t)n);
		}
	} else {
		old_hard = qtn_raw_label_has_hard(old_hdr, (size_t)old_len);
	}

	if (!remove && new_val)
		new_hard = qtn_raw_label_has_hard(new_val, new_len);

	has_ent = qtn_caller_has_unquarantine_entitlement();
	if (has_ent)
		return 0;

	/*
	 * Under App Sandbox / Seatbelt, removing or modifying com.apple.quarantine
	 * requires file-write-xattr on com.apple.quarantine and qtn-user.
	 */
	if (macho_sandbox_check_xattr(MACHO_SB_OP_FILE_WRITE_XATTR, path,
				      MACHO_QTN_XATTR_NAME) ||
	    (remove && macho_sandbox_check_op(MACHO_SB_OP_QTN_USER)))
		return -EPERM;

	/*
	 * A quarantined caller MUST NOT remove quarantine or clear
	 * QTN_FLAG_HARD from an already-hard-quarantined target.
	 */
	if (qtn_caller_is_quarantined()) {
		if (remove || (old_hard && !new_hard))
			return -EPERM;
	}
	return 0;
}

static int qtn_lookup_user_path(u64 path_uptr, unsigned int lookup_flags,
				struct path *out_path)
{
	char *kpath __free(kfree) = NULL;

	if (!path_uptr)
		return -EFAULT;
	kpath = strndup_user(u64_to_user_ptr(path_uptr), DARWIN_MAXPATHLEN);
	if (IS_ERR(kpath))
		return PTR_ERR(kpath) == -EINVAL ? -ENAMETOOLONG :
						   (int)PTR_ERR(kpath);
	return kern_path(kpath, lookup_flags, out_path);
}

static int darwin_lsm_check_noquarantine(const struct path *path)
{
	if (likely(!darwin_task_ro(current)->resolve_noquarantine))
		return 0;
	return macho_quarantine_check_resolve(path);
}

static long qtn_getinfo_from_path_obj(const struct path *path,
				      u64 inout_size_uptr, u64 out_buf_uptr,
				      bool from_fd)
{
	struct dentry *dentry = path->dentry;
	struct inode *inode = dentry ? d_inode(dentry) : NULL;
	char *wire_buf __free(kvfree) = NULL;
	ssize_t xattr_len, got;
	u64 user_cap, wire_len;
	int err;

	if (!inout_size_uptr ||
	    copy_from_user(&user_cap, u64_to_user_ptr(inout_size_uptr),
			   sizeof(user_cap)))
		return -EFAULT;

	if (!inode)
		return -ENOENT;
	if (!path->mnt || (path->mnt->mnt_flags & MNT_INTERNAL))
		return -ENODATA;

	err = darwin_lsm_check_noquarantine(path);
	if (err)
		return err;

	/*
	 * Match XNU mac_file_getxattr / mac_vnop_getxattr (XATTR_NOSECURITY):
	 * reading the Quarantine MAC policy's own label does not require
	 * file-read-xattr or DAC xattr read permission. Path-based op 80
	 * still checks file-read-metadata on the resolved vnode, whereas
	 * fd-based op 82 operates on an already-opened descriptor.
	 */
	if (!from_fd) {
		err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA,
					       path);
		if (err)
			return err;
	}

	xattr_len = __vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME,
				   NULL, 0);
	if (xattr_len < 0)
		return xattr_len;

	wire_len = 2ULL + (u64)xattr_len;
	/* Non-destructive ERANGE: leave *inout_size and out_buf untouched. */
	if (user_cap < wire_len)
		return -ERANGE;
	if (!out_buf_uptr)
		return -EFAULT;

	wire_buf = kvmalloc(wire_len, GFP_KERNEL_ACCOUNT);
	if (!wire_buf)
		return -ENOMEM;
	wire_buf[0] = 'q';
	wire_buf[1] = '/';

	if (xattr_len > 0) {
		got = __vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME,
				     wire_buf + 2, (size_t)xattr_len);
		if (got < 0)
			return got;
		wire_len = 2ULL + (u64)got;
		if (user_cap < wire_len)
			return -ERANGE;
	}

	if (copy_to_user(u64_to_user_ptr(out_buf_uptr), wire_buf, wire_len) ||
	    copy_to_user(u64_to_user_ptr(inout_size_uptr),
			 &wire_len, sizeof(wire_len)))
		return -EFAULT;
	return 0;
}

static int qtn_copyin_wire_label(u64 label_uptr, u64 size,
				 char *payload_out, size_t *payload_len_out,
				 bool *remove_out)
{
	char wire[MACHO_QTN_WIRE_MAX];
	size_t payload_len;
	int err;

	if (size < 2)
		return -EINVAL;
	if (size > MACHO_QTN_WIRE_MAX)
		return -ERANGE;
	if (!label_uptr ||
	    copy_from_user(wire, u64_to_user_ptr(label_uptr), (size_t)size))
		return -EFAULT;
	if (wire[0] != 'q' || wire[1] != '/')
		return -EINVAL;

	payload_len = (size_t)size - 2U;
	if (payload_len > 0 && wire[size - 1] == '\0')
		payload_len--;

	if (payload_len == 0) {
		*payload_len_out = 0;
		*remove_out = true;
		return 0;
	}

	err = qtn_parse_vfs_label(wire + 2, payload_len, NULL);
	if (err)
		return err;

	memcpy(payload_out, wire + 2, payload_len);
	*payload_len_out = payload_len;
	*remove_out = false;
	return 0;
}

static long qtn_setinfo_on_path_obj(const struct path *path,
				    const char *payload, size_t payload_len,
				    bool remove)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct dentry *dentry = path->dentry;
	struct inode *inode = d_inode(dentry);
	bool has_unqtn_ent;
	int err;

	if (!inode)
		return -ENOENT;
	if (path->mnt->mnt_flags & MNT_INTERNAL)
		return -EINVAL;

	err = macho_quarantine_check_xattr_modify(path, payload, payload_len,
						  remove);
	if (err)
		return err;

	has_unqtn_ent = qtn_caller_has_unquarantine_entitlement();
	if (!has_unqtn_ent) {
		if (remove)
			err = security_path_removexattr(path,
							MACHO_QTN_XATTR_NAME);
		else
			err = security_path_setxattr(path, MACHO_QTN_XATTR_NAME,
						     payload, payload_len, 0);
		if (err)
			return err;
	}

	err = mnt_want_write(path->mnt);
	if (err)
		return err;

	if (remove) {
		if (has_unqtn_ent) {
			struct delegated_inode delegated = {};

retry_rm:
			inode_lock(inode);
			err = xattr_permission(idmap, inode,
					       MACHO_QTN_XATTR_NAME, MAY_WRITE);
			if (!err)
				err = __vfs_removexattr_locked(
					idmap, dentry, MACHO_QTN_XATTR_NAME,
					&delegated);
			inode_unlock(inode);
			if (is_delegated(&delegated)) {
				err = break_deleg_wait(&delegated);
				if (!err)
					goto retry_rm;
			}
		} else {
			err = vfs_removexattr(idmap, dentry,
					      MACHO_QTN_XATTR_NAME);
		}
		if (err == -ENODATA)
			err = 0;
	} else {
		if (has_unqtn_ent) {
			inode_lock(inode);
			err = xattr_permission(idmap, inode,
					       MACHO_QTN_XATTR_NAME, MAY_WRITE);
			if (!err)
				err = __vfs_setxattr_noperm(
					idmap, dentry, MACHO_QTN_XATTR_NAME,
					payload, payload_len, 0);
			inode_unlock(inode);
		} else {
			err = vfs_setxattr(idmap, dentry, MACHO_QTN_XATTR_NAME,
					   payload, payload_len, 0);
		}
	}

	mnt_drop_write(path->mnt);
	return err;
}

/* op = 80: QTN_SYSCALL_QUARANTINE_GETINFO_PATH */
static long qtn_op_getinfo_path(const void __user *argument)
{
	struct qtn_getinfo_path_args req;
	struct path path;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	/* Omit LOOKUP_FOLLOW so terminal symlinks are NOT followed. */
	ret = qtn_lookup_user_path(req.path, 0, &path);
	if (ret)
		return ret;
	ret = qtn_getinfo_from_path_obj(&path, req.inout_size, req.out_buf,
					false);
	path_put(&path);
	return ret;
}

/* op = 81: QTN_SYSCALL_QUARANTINE_SETINFO_PATH */
static long qtn_op_setinfo_path(const void __user *argument)
{
	char *payload __free(kfree) = NULL;
	struct qtn_setinfo_path_args req;
	size_t payload_len = 0;
	bool remove = false;
	struct path path;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	payload = kmalloc(MACHO_QTN_XATTR_MAX, GFP_KERNEL_ACCOUNT);
	if (!payload)
		return -ENOMEM;
	ret = qtn_copyin_wire_label(req.label_buf, req.size,
				    payload, &payload_len, &remove);
	if (ret)
		return ret;
	ret = qtn_lookup_user_path(req.path, 0, &path);
	if (ret)
		return ret;
	ret = qtn_setinfo_on_path_obj(&path, payload, payload_len, remove);
	path_put(&path);
	return ret;
}

/* op = 82: QTN_SYSCALL_QUARANTINE_GETINFO_FD */
static long qtn_op_getinfo_fd(const void __user *argument)
{
	struct qtn_getinfo_fd_args req;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (req.fd < 0 || req.fd > INT_MAX)
		return -EBADF;
	CLASS(fd_raw, f)((unsigned int)req.fd);
	if (fd_empty(f))
		return -EBADF;
	return qtn_getinfo_from_path_obj(&fd_file(f)->f_path,
					 req.inout_size, req.out_buf, true);
}

/* op = 83: QTN_SYSCALL_QUARANTINE_SETINFO_FD */
static long qtn_op_setinfo_fd(const void __user *argument)
{
	char *payload __free(kfree) = NULL;
	struct qtn_setinfo_fd_args req;
	size_t payload_len = 0;
	bool remove = false;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (req.fd < 0 || req.fd > INT_MAX)
		return -EBADF;
	payload = kmalloc(MACHO_QTN_XATTR_MAX, GFP_KERNEL_ACCOUNT);
	if (!payload)
		return -ENOMEM;
	ret = qtn_copyin_wire_label(req.label_buf, req.size,
				    payload, &payload_len, &remove);
	if (ret)
		return ret;
	CLASS(fd_raw, f)((unsigned int)req.fd);
	if (fd_empty(f))
		return -EBADF;
	return qtn_setinfo_on_path_obj(&fd_file(f)->f_path,
				       payload, payload_len, remove);
}

/* op = 88: QTN_SYSCALL_QUARANTINE_GETINFO_MOUNT_POINT */
static long qtn_op_getinfo_mount(const void __user *argument)
{
	struct qtn_getinfo_path_args req;
	char *wire_buf __free(kfree) = NULL;
	struct darwin_sb *dsb;
	struct path path;
	u64 user_cap, wire_len = 0;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.inout_size ||
	    copy_from_user(&user_cap, u64_to_user_ptr(req.inout_size),
			   sizeof(user_cap)))
		return -EFAULT;

	ret = qtn_lookup_user_path(req.path, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;

	ret = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, &path);
	if (ret) {
		path_put(&path);
		return ret;
	}

	dsb = darwin_sb(path.mnt->mnt_sb);
	if (!dsb) {
		path_put(&path);
		return -ENODATA;
	}

	wire_buf = kmalloc(MACHO_QTN_WIRE_MAX, GFP_KERNEL_ACCOUNT);
	if (!wire_buf) {
		path_put(&path);
		return -ENOMEM;
	}

	rcu_read_lock();
	{
		const struct macho_qtn_mount *qm =
			rcu_dereference(dsb->qtn_mount);

		if (qm) {
			wire_len = 2ULL + (u64)qm->label_len;
			if (wire_len <= MACHO_QTN_WIRE_MAX) {
				wire_buf[0] = 'q';
				wire_buf[1] = '/';
				memcpy(wire_buf + 2, qm->label, qm->label_len);
			}
		}
	}
	rcu_read_unlock();
	path_put(&path);

	if (!wire_len)
		return -ENODATA;
	if (user_cap < wire_len)
		return -ERANGE;
	if (!req.out_buf)
		return -EFAULT;

	if (copy_to_user(u64_to_user_ptr(req.out_buf), wire_buf, wire_len) ||
	    copy_to_user(u64_to_user_ptr(req.inout_size),
			 &wire_len, sizeof(wire_len)))
		return -EFAULT;
	return 0;
}

/* op = 89: QTN_SYSCALL_QUARANTINE_SETINFO_MOUNT_POINT */
static long qtn_op_setinfo_mount(const void __user *argument)
{
	char *payload __free(kfree) = NULL;
	struct qtn_setinfo_path_args req;
	struct macho_qtn_mount *new_qm = NULL, *old_qm;
	struct qtn_parsed_label *parsed __free(kfree) = NULL;
	struct super_block *sb;
	struct darwin_sb *dsb;
	struct inode *root_inode;
	size_t payload_len = 0;
	bool remove = false, is_owner, has_ent;
	struct path path;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	payload = kmalloc(MACHO_QTN_XATTR_MAX, GFP_KERNEL_ACCOUNT);
	parsed = kmalloc(sizeof(*parsed), GFP_KERNEL_ACCOUNT);
	if (!payload || !parsed)
		return -ENOMEM;

	ret = qtn_copyin_wire_label(req.label_buf, req.size,
				    payload, &payload_len, &remove);
	if (ret)
		return ret;
	if (!remove) {
		ret = qtn_parse_vfs_label(payload, payload_len, parsed);
		if (ret)
			return ret;
		new_qm = kmalloc(struct_size(new_qm, label, payload_len),
				 GFP_KERNEL_ACCOUNT);
		if (!new_qm)
			return -ENOMEM;
		new_qm->flags = parsed->flags;
		new_qm->label_len = (u16)payload_len;
		memcpy(new_qm->label, payload, payload_len);
	}

	ret = qtn_lookup_user_path(req.path, LOOKUP_FOLLOW, &path);
	if (ret) {
		kfree(new_qm);
		return ret;
	}

	ret = macho_sandbox_check_path(MACHO_SB_OP_FILE_MOUNT_UPDATE, &path);
	if (ret) {
		kfree(new_qm);
		path_put(&path);
		return ret;
	}

	sb = path.mnt->mnt_sb;
	dsb = darwin_sb(sb);
	root_inode = sb->s_root ? d_inode(sb->s_root) : NULL;
	is_owner = uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
		   uid_eq(current_euid(), make_kuid(current_user_ns(), 0)) ||
		   (root_inode && uid_eq(current_euid(), root_inode->i_uid));
	if (!dsb || !is_owner) {
		kfree(new_qm);
		path_put(&path);
		return -EPERM;
	}

	has_ent = qtn_caller_has_unquarantine_entitlement();
	if (!has_ent && remove &&
	    macho_sandbox_check_op(MACHO_SB_OP_QTN_USER)) {
		kfree(new_qm);
		path_put(&path);
		return -EPERM;
	}

	mutex_lock(&dsb->nounlink_lock);
	old_qm = rcu_dereference_protected(dsb->qtn_mount,
					   lockdep_is_held(&dsb->nounlink_lock));
	if (old_qm && !has_ent && qtn_caller_is_quarantined()) {
		bool old_hard = (old_qm->flags & MACHO_QTN_FLAG_HARD) != 0;
		bool new_hard = new_qm &&
				(new_qm->flags & MACHO_QTN_FLAG_HARD) != 0;

		if (remove || (old_hard && !new_hard)) {
			mutex_unlock(&dsb->nounlink_lock);
			kfree(new_qm);
			path_put(&path);
			return -EPERM;
		}
	}
	rcu_assign_pointer(dsb->qtn_mount, new_qm);
	mutex_unlock(&dsb->nounlink_lock);

	if (old_qm)
		kfree_rcu(old_qm, rcu);
	path_put(&path);
	return 0;
}

static struct task_struct *qtn_find_get_live_leader(pid_t pid)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct task_struct *leader;

	if (pid <= 0 || !ns)
		return NULL;

	rcu_read_lock();
	leader = pid_task(find_pid_ns(pid, ns), PIDTYPE_TGID);
	if (leader && !(READ_ONCE(leader->flags) & PF_KTHREAD) &&
	    thread_group_leader(leader) && leader->signal &&
	    task_active_pid_ns(leader) == ns &&
	    atomic_read(&leader->signal->live) > 0)
		get_task_struct(leader);
	else
		leader = NULL;
	rcu_read_unlock();
	return leader;
}

/* op = 84 (GETSELFINFO) & op = 85 (GETPROCINFO) */
static long qtn_op_getprocinfo(const void __user *argument, bool self_op)
{
	struct qtn_proc_getinfo_args req;
	struct task_struct *target;
	struct macho_qtn_state *qs;
	long ret = 0;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	if (self_op) {
		target = get_task_struct(current->group_leader);
	} else {
		if (req.pid <= 0)
			return -ESRCH;
		target = qtn_find_get_live_leader(req.pid);
		if (!target)
			return -ESRCH;
		ret = macho_sandbox_check_target_task(
			MACHO_SB_OP_PROCESS_INFO_PIDINFO, target);
		if (ret) {
			put_task_struct(target);
			return ret;
		}
	}

	qs = qtn_get_task_state(target);
	put_task_struct(target);
	if (!qs)
		return -ENODATA;

	if (qs->enc_id_len > 256U || qs->enc_meta_len > 64U ||
	    qs->tracking_len > 64U) {
		qtn_state_put_rcu(qs);
		return -ERANGE;
	}

	if (req.identifier_buf && qs->enc_id_len > 0) {
		size_t copy_len = min_t(size_t, (size_t)qs->enc_id_len + 1U,
					256U);

		if (copy_to_user(u64_to_user_ptr(req.identifier_buf),
				 qs->enc_id, copy_len)) {
			qtn_state_put_rcu(qs);
			return -EFAULT;
		}
	}
	if (req.metadata_buf && qs->enc_meta_len > 0) {
		size_t copy_len = min_t(size_t, (size_t)qs->enc_meta_len + 1U,
					64U);

		if (copy_to_user(u64_to_user_ptr(req.metadata_buf),
				 qs->enc_meta, copy_len)) {
			qtn_state_put_rcu(qs);
			return -EFAULT;
		}
	}
	if (req.tracking_buf && qs->tracking_len > 0) {
		if (copy_to_user(u64_to_user_ptr(req.tracking_buf),
				 qs->tracking, qs->tracking_len)) {
			qtn_state_put_rcu(qs);
			return -EFAULT;
		}
	}

	req.out_identifier_len = qs->enc_id_len;
	req.out_metadata_len = qs->enc_meta_len;
	req.out_tracking_len = qs->tracking_len;
	req.out_flags = qs->flags;
	qtn_state_put_rcu(qs);

	if (copy_to_user((void __user *)argument, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

/* op = 87: QTN_SYSCALL_QUARANTINE_SETPROCINFO */
static long qtn_op_setprocinfo(const void __user *argument)
{
	struct qtn_proc_setinfo_args req;
	char *id_buf __free(kfree) = NULL;
	u8 meta_buf[MACHO_QTN_MAX_METADATA_SIZE] = {};
	u8 track_buf[MACHO_QTN_MAX_TRACKING_SIZE] = {};
	u8 *excl_buf = NULL;
	struct task_struct *target = NULL;
	struct macho_qtn_state *new_qs, *old_qs;
	struct darwin_proc *dp;
	long id_len;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	if (req.flags > MACHO_QTN_FLAG_VALID_MASK)
		return -EINVAL;
	if (req.flags == 0 || (req.flags & ~((u64)MACHO_QTN_PROC_REG_MASK)))
		return -ENOTSUPP;

	id_buf = kzalloc(MACHO_QTN_MAX_IDENTIFIER_SIZE, GFP_KERNEL_ACCOUNT);
	if (!id_buf)
		return -ENOMEM;

	if (req.identifier) {
		id_len = strncpy_from_user(id_buf,
					   u64_to_user_ptr(req.identifier),
					   MACHO_QTN_MAX_IDENTIFIER_SIZE);
		if (id_len < 0)
			return id_len;
		if (id_len >= MACHO_QTN_MAX_IDENTIFIER_SIZE)
			return -ERANGE;
	} else {
		id_len = 0;
	}

	if (req.metadata_size > MACHO_QTN_MAX_METADATA_SIZE ||
	    req.tracking_size > MACHO_QTN_MAX_TRACKING_SIZE ||
	    req.exclusion_size > MACHO_QTN_MAX_EXCLUSION_SIZE)
		return -ERANGE;

	/*
	 * When *_size == 0, NULL pointers MUST be accepted without dereferencing
	 * (as passed by libsystem_secinit.dylib).
	 */
	if (req.metadata_size > 0) {
		if (!req.metadata ||
		    copy_from_user(meta_buf, u64_to_user_ptr(req.metadata),
				   (size_t)req.metadata_size))
			return -EFAULT;
	}
	if (req.tracking_size > 0) {
		if (!req.tracking_data ||
		    copy_from_user(track_buf, u64_to_user_ptr(req.tracking_data),
				   (size_t)req.tracking_size))
			return -EFAULT;
	}
	if (req.exclusion_size > 0) {
		if (!req.exclusion_dfa)
			return -EFAULT;
		excl_buf = memdup_user(u64_to_user_ptr(req.exclusion_dfa),
				       (size_t)req.exclusion_size);
		if (IS_ERR(excl_buf))
			return PTR_ERR(excl_buf);
	}

	if (req.pid == 0) {
		target = get_task_struct(current->group_leader);
	} else {
		if (req.pid < 0 || req.pid > S32_MAX) {
			kfree(excl_buf);
			return -ESRCH;
		}
		target = qtn_find_get_live_leader((pid_t)req.pid);
		if (!target) {
			kfree(excl_buf);
			return -ESRCH;
		}
		if (!same_thread_group(target, current)) {
			const struct cred *tcred = macho_get_task_cred(target);
			struct user_namespace *uns = current_user_ns();
			bool allowed;

			allowed = (tcred->user_ns == uns) &&
				  (uid_eq(current_euid(), make_kuid(uns, 0)) ||
				   (uid_eq(current_euid(), tcred->euid) &&
				    uid_eq(current_euid(), tcred->uid)));
			put_cred(tcred);
			if (!allowed ||
			    macho_sandbox_check_target_task(
				    MACHO_SB_OP_PROCESS_INFO_SETCONTROL,
				    target)) {
				put_task_struct(target);
				kfree(excl_buf);
				return -EPERM;
			}
		}
	}

	dp = darwin_proc_ensure(target->signal);
	if (!dp) {
		put_task_struct(target);
		kfree(excl_buf);
		return -ENOMEM;
	}

	/* Takes ownership of excl_buf on both success and failure. */
	new_qs = qtn_state_alloc(id_buf, (size_t)id_len,
				 meta_buf, (size_t)req.metadata_size,
				 track_buf, (size_t)req.tracking_size,
				 excl_buf, (size_t)req.exclusion_size,
				 (u32)req.flags);
	if (IS_ERR(new_qs)) {
		put_task_struct(target);
		return PTR_ERR(new_qs);
	}

	spin_lock(&dp->signal_lock);
	old_qs = rcu_dereference_protected(dp->quarantine,
					   lockdep_is_held(&dp->signal_lock));
	if (old_qs) {
		u32 mono = old_qs->flags &
			   (MACHO_QTN_FLAG_SANDBOX | MACHO_QTN_FLAG_HARD);
		bool id_mismatch = old_qs->identifier_len > 0 &&
				   (old_qs->identifier_len !=
				    new_qs->identifier_len ||
				    memcmp(old_qs->identifier,
					   new_qs->identifier,
					   new_qs->identifier_len) != 0);

		/*
		 * Established non-empty identifiers are immutable (unnamed ""
		 * may stay "" or bind once to a non-empty identifier), and
		 * SANDBOX/HARD bits are monotonic.
		 */
		if (id_mismatch || (mono & ~new_qs->flags) != 0) {
			spin_unlock(&dp->signal_lock);
			qtn_state_put_rcu(new_qs);
			put_task_struct(target);
			return -EPERM;
		}
		new_qs->flags |= mono;
	}
	rcu_assign_pointer(dp->quarantine, new_qs);
	spin_unlock(&dp->signal_lock);

	qtn_state_put_rcu(old_qs);
	put_task_struct(target);
	return 0;
}

long macho_quarantine_mac_syscall(int operation, const void __user *argument)
{
	if (operation >= MACHO_QTN_SYSCALL_RESPONSIBILITY_GET &&
	    operation <= MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_HOSTED_TEAM_ID)
		return macho_responsibility_mac_syscall(operation, argument);

	switch (operation) {
	case MACHO_QTN_SYSCALL_GETINFO_PATH:
		return qtn_op_getinfo_path(argument);
	case MACHO_QTN_SYSCALL_SETINFO_PATH:
		return qtn_op_setinfo_path(argument);
	case MACHO_QTN_SYSCALL_GETINFO_FD:
		return qtn_op_getinfo_fd(argument);
	case MACHO_QTN_SYSCALL_SETINFO_FD:
		return qtn_op_setinfo_fd(argument);
	case MACHO_QTN_SYSCALL_GETSELFINFO:
		return qtn_op_getprocinfo(argument, true);
	case MACHO_QTN_SYSCALL_GETPROCINFO:
		return qtn_op_getprocinfo(argument, false);
	case MACHO_QTN_SYSCALL_SETPROCINFO:
		return qtn_op_setprocinfo(argument);
	case MACHO_QTN_SYSCALL_GETINFO_MOUNT_POINT:
		return qtn_op_getinfo_mount(argument);
	case MACHO_QTN_SYSCALL_SETINFO_MOUNT_POINT:
		return qtn_op_setinfo_mount(argument);
	default:
		return -ENOTSUPP;
	}
}

/* --- posix_spawn "Quarantine" MAC Policy Extension --- */

int macho_quarantine_parse_spawn_payload(const void __user *data,
					 size_t datalen,
					 u32 *out_qtn_flags)
{
	struct qtn_spawn_payload payload;

	*out_qtn_flags = 0;
	if (datalen != sizeof(payload))
		return -EINVAL;
	if (!data || copy_from_user(&payload, data, sizeof(payload)))
		return -EFAULT;
	if (payload.version != 1 || payload.size != sizeof(payload))
		return -EINVAL;
	if ((payload.flags & ~MACHO_QTN_SPAWN_DISCLAIM) != 0 ||
	    payload.tracking_size != 0 || payload.tracking_data != 0)
		return -EOPNOTSUPP;

	*out_qtn_flags = payload.flags;
	return 0;
}

int macho_quarantine_parse_spawn_mac_extensions(const void __user *ext_uptr,
						size_t ext_size,
						u32 *out_qtn_flags)
{
	const struct qtn_ps_mac_ext_entry *entries;
	struct qtn_ps_mac_ext_hdr *hdr;
	u8 *kbuf __free(kfree) = NULL;
	bool saw_quarantine = false;
	u32 count;

	*out_qtn_flags = 0;
	if (!ext_size)
		return 0;
	if (ext_size < sizeof(*hdr) + sizeof(*entries) || ext_size > PAGE_SIZE)
		return -EINVAL;
	if (!ext_uptr)
		return -EFAULT;

	kbuf = memdup_user(ext_uptr, ext_size);
	if (IS_ERR(kbuf))
		return PTR_ERR(no_free_ptr(kbuf));

	hdr = (struct qtn_ps_mac_ext_hdr *)kbuf;
	if (hdr->psmx_count <= 0)
		return -EINVAL;
	count = (u32)hdr->psmx_count;
	if ((u64)count > (ext_size - sizeof(*hdr)) / sizeof(*entries))
		return -EINVAL;

	entries = (const struct qtn_ps_mac_ext_entry *)(kbuf + sizeof(*hdr));
	for (u32 i = 0; i < count; i++) {
		const struct qtn_ps_mac_ext_entry *e = &entries[i];

		if (e->datalen == 0 || e->datalen > PAGE_SIZE)
			return -EINVAL;
		if (!memchr(e->policyname, '\0', sizeof(e->policyname)))
			return -EINVAL;
		if (!strcmp(e->policyname, "Quarantine")) {
			int err;

			if (saw_quarantine)
				return -EINVAL;
			saw_quarantine = true;
			err = macho_quarantine_parse_spawn_payload(
				u64_to_user_ptr(e->data),
				(size_t)e->datalen,
				out_qtn_flags);
			if (err)
				return err;
		} else {
			return -EOPNOTSUPP;
		}
	}
	return 0;
}

/* --- Process, Execve/Script, and Superblock Lifecycle --- */

int __macho_quarantine_fork(struct signal_struct *child_sig)
{
	struct macho_qtn_state *qs = qtn_get_task_state(current);
	struct darwin_proc *dst;

	if (!qs)
		return 0;

	dst = darwin_proc_ensure(child_sig);
	if (!dst) {
		qtn_state_put_rcu(qs);
		return -ENOMEM;
	}
	RCU_INIT_POINTER(dst->quarantine, qs);
	return 0;
}

void macho_quarantine_exit(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);
	struct macho_qtn_state *qs;

	if (!dp)
		return;
	qs = rcu_dereference_protected(dp->quarantine, 1);
	RCU_INIT_POINTER(dp->quarantine, NULL);
	qtn_state_put_rcu(qs);
}

static void qtn_bprm_stage_destroy(struct qtn_bprm_stage *st)
{
	if (!st)
		return;
	qtn_state_put_rcu(st->vp_qtn);
	qtn_state_put_rcu(st->script_qtn);
	qtn_state_put_rcu(st->mount_qtn);
	kfree(st);
}

static struct qtn_bprm_stage *qtn_bprm_stage_take(const struct linux_binprm *bprm)
{
	struct qtn_bprm_stage *iter;

	if (!bprm || likely(list_empty_careful(&qtn_bprm_stages)))
		return NULL;
	spin_lock(&qtn_bprm_stage_lock);
	list_for_each_entry(iter, &qtn_bprm_stages, link) {
		if (iter->bprm == bprm) {
			list_del(&iter->link);
			spin_unlock(&qtn_bprm_stage_lock);
			return iter;
		}
	}
	spin_unlock(&qtn_bprm_stage_lock);
	return NULL;
}

static struct macho_qtn_state *
qtn_state_from_parsed(const struct qtn_parsed_label *parsed)
{
	struct macho_qtn_state *qs;

	if (!parsed)
		return NULL;
	qs = qtn_state_alloc(parsed->id, parsed->id_len,
			     parsed->meta, parsed->meta_len,
			     NULL, 0, NULL, 0, parsed->flags);
	return IS_ERR(qs) ? NULL : qs;
}

static int qtn_inspect_exec_file(struct file *file,
				 struct macho_qtn_state **out_file_qtn,
				 struct macho_qtn_state **out_mnt_qtn)
{
	char buf[MACHO_QTN_XATTR_MAX];
	struct qtn_parsed_label *parsed __free(kfree) = NULL;
	struct dentry *dentry;
	struct inode *inode;
	struct darwin_sb *dsb;
	ssize_t xlen;

	*out_file_qtn = NULL;
	*out_mnt_qtn = NULL;
	if (!file)
		return 0;

	dentry = file->f_path.dentry;
	inode = file_inode(file);
	dsb = darwin_sb(file->f_path.mnt->mnt_sb);

	/* 1. Backing mount quarantine check */
	if (dsb && unlikely(rcu_access_pointer(dsb->qtn_mount))) {
		u16 mnt_len = 0;
		bool mnt_hard = false;

		rcu_read_lock();
		{
			const struct macho_qtn_mount *qm =
				rcu_dereference(dsb->qtn_mount);

			if (qm) {
				mnt_hard = (qm->flags & MACHO_QTN_FLAG_HARD) != 0 ||
					   qtn_raw_label_has_hard(qm->label,
								  qm->label_len);
				if (!mnt_hard &&
				    qm->label_len <= MACHO_QTN_XATTR_MAX) {
					memcpy(buf, qm->label, qm->label_len);
					mnt_len = qm->label_len;
				}
			}
		}
		rcu_read_unlock();
		if (mnt_hard)
			return -EPERM;
		if (mnt_len) {
			parsed = kmalloc_obj(*parsed, GFP_KERNEL_ACCOUNT);
			if (!parsed)
				return -ENOMEM;
			if (!qtn_parse_vfs_label(buf, mnt_len, parsed))
				*out_mnt_qtn = qtn_state_from_parsed(parsed);
		}
	}

	/* 2. Executable / #! script vnode xattr check */
	if (dentry && inode) {
		xlen = __vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME,
				      buf, sizeof(buf));
		if (unlikely(xlen == -ERANGE)) {
			/* Oversized xattr: check leading 4-hex flag word. */
			char hdr[4];

			if (__vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME,
					   hdr, sizeof(hdr)) == sizeof(hdr) &&
			    qtn_raw_label_has_hard(hdr, sizeof(hdr))) {
				qtn_state_put_rcu(*out_mnt_qtn);
				*out_mnt_qtn = NULL;
				return -EPERM;
			}
		} else if (unlikely(xlen > 0)) {
			if (qtn_raw_label_has_hard(buf, (size_t)xlen)) {
				qtn_state_put_rcu(*out_mnt_qtn);
				*out_mnt_qtn = NULL;
				return -EPERM;
			}
			if (!parsed) {
				parsed = kmalloc_obj(*parsed,
						     GFP_KERNEL_ACCOUNT);
				if (!parsed) {
					qtn_state_put_rcu(*out_mnt_qtn);
					*out_mnt_qtn = NULL;
					return -ENOMEM;
				}
			}
			if (!qtn_parse_vfs_label(buf, (size_t)xlen, parsed)) {
				if (parsed->flags & MACHO_QTN_FLAG_HARD) {
					qtn_state_put_rcu(*out_mnt_qtn);
					*out_mnt_qtn = NULL;
					return -EPERM;
				}
				*out_file_qtn = qtn_state_from_parsed(parsed);
			}
		}
	}

	return 0;
}

int macho_quarantine_bprm_check(struct linux_binprm *bprm)
{
	struct macho_qtn_state *file_qtn = NULL, *mnt_qtn = NULL;
	struct qtn_bprm_stage *st, *alloc_st;
	bool already_checked = false;
	int prior_err = 0;
	int err;

	if (!bprm || !bprm->file)
		return 0;

	if (unlikely(!list_empty_careful(&qtn_bprm_stages))) {
		spin_lock(&qtn_bprm_stage_lock);
		list_for_each_entry(st, &qtn_bprm_stages, link) {
			if (st->bprm == bprm) {
				if (st->denied_err) {
					prior_err = st->denied_err;
					break;
				}
				if (st->last_file == bprm->file) {
					already_checked = true;
					break;
				}
			}
		}
		spin_unlock(&qtn_bprm_stage_lock);
		if (prior_err)
			return prior_err;
		if (already_checked)
			return 0;
	}

	err = qtn_inspect_exec_file(bprm->file, &file_qtn, &mnt_qtn);
	if (!err && !file_qtn && !mnt_qtn)
		return 0;

	/* Ensure __darwin_bprm_free() runs to reclaim any staged node. */
	if (!darwin_bprm_ensure(bprm)) {
		qtn_state_put_rcu(file_qtn);
		qtn_state_put_rcu(mnt_qtn);
		return err ?: -ENOMEM;
	}

	alloc_st = kzalloc(sizeof(*alloc_st), GFP_KERNEL_ACCOUNT);
	spin_lock(&qtn_bprm_stage_lock);
	list_for_each_entry(st, &qtn_bprm_stages, link) {
		if (st->bprm == bprm) {
			if (err) {
				st->denied_err = err;
			} else if (st->last_file != bprm->file) {
				if (!st->script_qtn && st->vp_qtn) {
					st->script_qtn = st->vp_qtn;
					st->vp_qtn = NULL;
				}
				qtn_state_put_rcu(st->vp_qtn);
				st->vp_qtn = file_qtn;
				file_qtn = NULL;
				if (!st->mount_qtn && mnt_qtn) {
					st->mount_qtn = mnt_qtn;
					mnt_qtn = NULL;
				}
				st->last_file = bprm->file;
			}
			spin_unlock(&qtn_bprm_stage_lock);
			kfree(alloc_st);
			qtn_state_put_rcu(file_qtn);
			qtn_state_put_rcu(mnt_qtn);
			return err;
		}
	}
	if (alloc_st) {
		alloc_st->bprm = bprm;
		alloc_st->last_file = bprm->file;
		if (err) {
			alloc_st->denied_err = err;
		} else {
			alloc_st->vp_qtn = file_qtn;
			alloc_st->mount_qtn = mnt_qtn;
			file_qtn = NULL;
			mnt_qtn = NULL;
		}
		list_add(&alloc_st->link, &qtn_bprm_stages);
	}
	spin_unlock(&qtn_bprm_stage_lock);

	qtn_state_put_rcu(file_qtn);
	qtn_state_put_rcu(mnt_qtn);
	return err;
}

void macho_quarantine_bprm_commit(const struct linux_binprm *bprm)
{
	struct qtn_bprm_stage *st = qtn_bprm_stage_take(bprm);
	struct macho_qtn_state *adopt = NULL;
	struct darwin_proc *dp;

	if (!st)
		return;

	/* Priority: vp label -> scriptvp label -> mount label */
	if (st->vp_qtn)
		adopt = qtn_state_get(st->vp_qtn);
	else if (st->script_qtn)
		adopt = qtn_state_get(st->script_qtn);
	else if (st->mount_qtn)
		adopt = qtn_state_get(st->mount_qtn);

	qtn_bprm_stage_destroy(st);
	if (!adopt)
		return;

	dp = darwin_proc_ensure(current->signal);
	if (!dp) {
		qtn_state_put_rcu(adopt);
		return;
	}

	spin_lock(&dp->signal_lock);
	if (!rcu_access_pointer(dp->quarantine)) {
		rcu_assign_pointer(dp->quarantine, adopt);
		adopt = NULL;
	}
	spin_unlock(&dp->signal_lock);

	qtn_state_put_rcu(adopt);
}

void macho_quarantine_bprm_free(const struct linux_binprm *bprm)
{
	qtn_bprm_stage_destroy(qtn_bprm_stage_take(bprm));
}

void macho_quarantine_sb_free(struct darwin_sb *dsb)
{
	struct macho_qtn_mount *qm;

	if (!dsb)
		return;
	qm = rcu_dereference_protected(dsb->qtn_mount, 1);
	RCU_INIT_POINTER(dsb->qtn_mount, NULL);
	if (qm)
		kfree_rcu(qm, rcu);
}

u32 macho_quarantine_sb_mnt_flags(const struct super_block *sb)
{
	const struct darwin_sb *dsb = darwin_sb(sb);

	if (dsb && rcu_access_pointer(dsb->qtn_mount))
		return DARWIN_MNT_QUARANTINE;
	return 0;
}

/* --- VFS com.apple.quarantine Propagation & RESOLVE_NOQUARANTINE --- */

bool __macho_quarantine_current_active(void)
{
	bool active = false;

	if (likely(!current->signal ||
		   !rcu_access_pointer(current->signal->darwin)))
		return false;

	rcu_read_lock();
	{
		const struct darwin_proc *dp = darwin_proc_rcu(current->signal);
		const struct macho_qtn_state *qs =
			dp ? rcu_dereference(dp->quarantine) : NULL;

		if (qs && (qs->flags & MACHO_QTN_FLAG_SANDBOX))
			active = true;
	}
	rcu_read_unlock();
	return active;
}

static u32 qtn_now_epoch(void)
{
	time64_t sec = ktime_get_real_seconds();

	if (sec <= 0)
		return 1U;
	if (sec > (time64_t)U32_MAX)
		return U32_MAX;
	return (u32)sec;
}

static void qtn_stamp_dentry(struct vfsmount *mnt, struct dentry *dentry,
			     bool is_create)
{
	struct macho_qtn_state *qs;
	struct inode *inode;
	struct mnt_idmap *idmap;
	char *label __free(kfree) = NULL;
	size_t label_len;
	u16 stamp_flags;
	u32 ts;
	struct path target_path;

	if (likely(!macho_quarantine_current_active()))
		return;
	if (!mnt || !dentry)
		return;
	inode = d_inode(dentry);
	if (!inode)
		return;
	if ((mnt->mnt_flags & MNT_INTERNAL) ||
	    sb_rdonly(inode->i_sb) || __mnt_is_readonly(mnt))
		return;
	if (!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode) &&
	    !S_ISLNK(inode->i_mode))
		return;

	target_path = (struct path){ .mnt = mnt, .dentry = dentry };
	if (darwin_shm_backing(&target_path))
		return;

	/* Fast check: preserve any existing quarantine label byte-for-byte. */
	if (!is_create) {
		ssize_t existing = __vfs_getxattr(dentry, inode,
						  MACHO_QTN_XATTR_NAME,
						  NULL, 0);

		if (existing >= 0 || existing != -ENODATA)
			return;
	}

	qs = qtn_get_task_state(current);
	if (!qs)
		return;
	if (!(qs->flags & MACHO_QTN_FLAG_SANDBOX) || !qs->enc_id) {
		qtn_state_put_rcu(qs);
		return;
	}

	/*
	 * TODO: evaluate packed libMatch exclusion_dfa bytecode against
	 * target_path when qs->exclusion_len > 0.
	 */

	stamp_flags = (u16)(qs->flags & MACHO_QTN_FLAG_SANDBOX) |
		      (((qs->flags & (MACHO_QTN_FLAG_DOWNLOADS_READ_WRITE |
				      MACHO_QTN_FLAG_HARD)) ==
			(MACHO_QTN_FLAG_DOWNLOADS_READ_WRITE |
			 MACHO_QTN_FLAG_HARD)) ?
		       MACHO_QTN_FLAG_DOWNLOAD : MACHO_QTN_FLAG_ASSESSMENT_OK);
	if (is_create)
		stamp_flags |= (u16)(qs->flags & MACHO_QTN_FLAG_HARD);

	ts = S_ISDIR(inode->i_mode) ? 0U : qtn_now_epoch();
	label_len = 15U + (size_t)qs->enc_id_len + (size_t)qs->enc_meta_len;
	if (label_len <= MACHO_QTN_XATTR_MAX)
		label = kmalloc(label_len + 1U, GFP_KERNEL_ACCOUNT);
	if (!label) {
		qtn_state_put_rcu(qs);
		return;
	}

	snprintf(label, 15U, "%04x;%08x;", stamp_flags, ts);
	if (qs->enc_id_len)
		memcpy(label + 14U, qs->enc_id, qs->enc_id_len);
	label[14U + qs->enc_id_len] = ';';
	if (qs->enc_meta_len)
		memcpy(label + 15U + qs->enc_id_len,
		       qs->enc_meta, qs->enc_meta_len);
	qtn_state_put_rcu(qs);

	if (mnt_want_write(mnt))
		return;

	idmap = mnt_idmap(mnt);
	inode_lock(inode);
	if (__vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME,
			   NULL, 0) == -ENODATA) {
		(void)__vfs_setxattr_noperm(idmap, dentry,
					    MACHO_QTN_XATTR_NAME,
					    label, label_len, XATTR_CREATE);
	}
	inode_unlock(inode);
	mnt_drop_write(mnt);
}

void __macho_quarantine_file_open(struct file *file, int open_flags)
{
	bool created, writable;

	if (likely(!__macho_quarantine_current_active()))
		return;
	if (!file || IS_ERR(file) || (file->f_mode & FMODE_PATH))
		return;

	created = (file->f_mode & FMODE_CREATED) != 0;
	writable = (file->f_mode & FMODE_WRITE) != 0 ||
		   (open_flags & O_ACCMODE) != O_RDONLY ||
		   (open_flags & O_TRUNC) != 0;
	if (!created && !writable)
		return;

	qtn_stamp_dentry(file->f_path.mnt, file->f_path.dentry, created);
}

void __macho_quarantine_dentry_create(struct vfsmount *mnt,
				      struct dentry *dentry)
{
	if (likely(!__macho_quarantine_current_active()))
		return;
	qtn_stamp_dentry(mnt, dentry, true);
}

void __macho_quarantine_file_write(struct file *file)
{
	if (likely(!__macho_quarantine_current_active()))
		return;
	if (!file || (file->f_mode & FMODE_PATH))
		return;
	qtn_stamp_dentry(file->f_path.mnt, file->f_path.dentry, false);
}

void __macho_quarantine_path_truncate(const struct path *path)
{
	if (likely(!__macho_quarantine_current_active()) || !path)
		return;
	qtn_stamp_dentry(path->mnt, path->dentry, false);
}

void __macho_quarantine_dentry_moved(struct vfsmount *mnt,
				     struct dentry *moved_dentry)
{
	if (likely(!__macho_quarantine_current_active()))
		return;
	if (!mnt || !moved_dentry || d_unlinked(moved_dentry))
		return;
	qtn_stamp_dentry(mnt, moved_dentry, false);
}

void __macho_quarantine_after_rename(struct vfsmount *mnt,
				     struct dentry *old_dentry,
				     struct dentry *new_dentry,
				     bool was_noop,
				     unsigned int flags)
{
	if (likely(!__macho_quarantine_current_active()) || was_noop)
		return;
	__macho_quarantine_dentry_moved(mnt, old_dentry);
	if (flags & RENAME_EXCHANGE)
		__macho_quarantine_dentry_moved(mnt, new_dentry);
}

bool macho_quarantine_dentry_is_quarantined(struct dentry *dentry,
					    struct super_block *sb)
{
	struct inode *inode;
	ssize_t len;

	if (sb && macho_quarantine_sb_mnt_flags(sb))
		return true;
	if (!dentry)
		return false;
	inode = d_inode(dentry);
	if (!inode)
		return false;
	len = __vfs_getxattr(dentry, inode, MACHO_QTN_XATTR_NAME, NULL, 0);
	return len >= 0 || len == -ERANGE;
}

int macho_quarantine_check_resolve(const struct path *path)
{
	if (!path || !path->dentry)
		return 0;
	if (macho_quarantine_dentry_is_quarantined(
		    path->dentry,
		    path->mnt ? path->mnt->mnt_sb : d_inode(path->dentry)->i_sb))
		return -EPERM;
	return 0;
}
