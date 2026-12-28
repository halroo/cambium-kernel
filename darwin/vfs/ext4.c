// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/capability.h>
#include <linux/cleanup.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/iversion.h>
#include <linux/macho_acl.h>
#include <linux/macho_fs.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/slab.h>

#include "ext4.h"
#include "xattr.h"

static int ext4_darwin_acl_get(struct inode *inode, u32 *rights)
{
	__le32 stored;
	u32 value;
	int size;

	size = ext4_xattr_get(inode, EXT4_XATTR_INDEX_TRUSTED,
			      EXT4_DARWIN_ACL_XATTR_NAME, &stored, sizeof(stored));
	if (size == -ENODATA) {
		*rights = 0;
		return 0;
	}
	if (size != sizeof(stored))
		return size >= 0 || size == -ERANGE ? -EFSCORRUPTED : size;

	value = le32_to_cpu(stored);
	if (!value || (value & ~MACHO_ACL_SUPPORTED_RIGHTS))
		return -EFSCORRUPTED;
	*rights = value;
	return 0;
}

int ext4_darwin_acl_load(struct inode *inode)
{
	u32 rights;
	int ret = ext4_darwin_acl_get(inode, &rights);

	if (ret || !rights)
		return ret;
	return darwin_inode_set_acl_deny(inode, rights);
}

int ext4_darwin_acl_set(struct inode *inode, u32 rights)
{
	__le32 stored = cpu_to_le32(rights);
	u32 actual = rights;
	u32 old;
	int error;

	lockdep_assert_held_write(&inode->i_rwsem);
	if (!(S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode)) ||
	    is_special_ino(inode->i_sb, inode->i_ino) ||
	    ext4_test_inode_flag(inode, EXT4_INODE_EA_INODE))
		return -EOPNOTSUPP;
	if (rights & ~MACHO_ACL_SUPPORTED_RIGHTS)
		return -EINVAL;

	/* Keep both denial masks active until the xattr update completes. */
	old = darwin_inode_get_acl_deny(inode);
	if (old | rights) {
		error = darwin_inode_set_acl_deny(inode, old | rights);
		if (error)
			return error;
	}
	error = ext4_xattr_set(inode, EXT4_XATTR_INDEX_TRUSTED,
			       EXT4_DARWIN_ACL_XATTR_NAME,
			       rights ? &stored : NULL, rights ? sizeof(stored) : 0, 0);
	/* A late journal error can follow an xattr change. */
	if (error && ext4_darwin_acl_get(inode, &actual))
		actual = MACHO_ACL_SUPPORTED_RIGHTS;
	if (old || actual)
		(void)darwin_inode_set_acl_deny(inode, actual);
	return error;
}

static bool ext4_macho_cached_bsd_flags_internal(struct inode *inode, u32 *flags,
						 bool *present)
{
	struct ext4_inode_info *ei = EXT4_I(inode);
	u32 seq;

	if (!ext4_test_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID))
		return false;
	seq = READ_ONCE(ei->i_macho_bsd_flags_seq);
	smp_rmb();
	if (!ext4_test_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID))
		return false;
	*present = ext4_test_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
	*flags = *present ? READ_ONCE(ei->i_macho_bsd_flags) : 0;
	smp_rmb();
	return READ_ONCE(ei->i_macho_bsd_flags_seq) == seq;
}

static void ext4_macho_store_bsd_flags(struct inode *inode, u32 flags, bool present)
{
	struct ext4_inode_info *ei = EXT4_I(inode);

	spin_lock(&ei->i_raw_lock);
	ext4_clear_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID);
	smp_mb__after_atomic();
	WRITE_ONCE(ei->i_macho_bsd_flags_seq, ei->i_macho_bsd_flags_seq + 1);
	smp_wmb();
	WRITE_ONCE(ei->i_macho_bsd_flags, present ? flags : 0);
	if (present)
		ext4_set_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
	else
		ext4_clear_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
	smp_mb__before_atomic();
	ext4_set_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID);
	spin_unlock(&ei->i_raw_lock);
}

static void ext4_macho_cache_bsd_flags_internal(struct inode *inode, u32 seq,
						u32 flags, bool present)
{
	struct ext4_inode_info *ei = EXT4_I(inode);

	spin_lock(&ei->i_raw_lock);
	if (!ext4_test_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID) &&
	    ei->i_macho_bsd_flags_seq == seq) {
		WRITE_ONCE(ei->i_macho_bsd_flags, present ? flags : 0);
		if (present)
			ext4_set_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
		else
			ext4_clear_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
		smp_mb__before_atomic();
		ext4_set_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID);
	}
	spin_unlock(&ei->i_raw_lock);
}

void ext4_macho_invalidate_bsd_flags(struct inode *inode)
{
	struct ext4_inode_info *ei = EXT4_I(inode);

	spin_lock(&ei->i_raw_lock);
	ext4_clear_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_VALID);
	smp_mb__after_atomic();
	WRITE_ONCE(ei->i_macho_bsd_flags_seq, ei->i_macho_bsd_flags_seq + 1);
	smp_wmb();
	WRITE_ONCE(ei->i_macho_bsd_flags, 0);
	ext4_clear_inode_state(inode, EXT4_STATE_MACHO_BSD_FLAGS_PRESENT);
	spin_unlock(&ei->i_raw_lock);
}

bool ext4_macho_cached_bsd_flags(struct inode *inode, u32 *flags, bool *present)
{
	return ext4_macho_cached_bsd_flags_internal(inode, flags, present);
}

u32 ext4_macho_bsd_flags_seq(struct inode *inode)
{
	u32 seq = READ_ONCE(EXT4_I(inode)->i_macho_bsd_flags_seq);

	smp_rmb();
	return seq;
}

void ext4_macho_cache_bsd_flags(struct inode *inode, u32 seq, u32 flags, bool present)
{
	ext4_macho_cache_bsd_flags_internal(inode, seq, flags, present);
}

int ext4_macho_get_bsd_flags(struct inode *inode, u32 *flags)
{
	bool present;
	__le32 stored;
	u32 seq;
	int size;

	if (ext4_macho_cached_bsd_flags_internal(inode, flags, &present))
		return 0;

	seq = READ_ONCE(EXT4_I(inode)->i_macho_bsd_flags_seq);
	smp_rmb();
	size = ext4_xattr_get(inode, EXT4_XATTR_INDEX_TRUSTED,
			      MACHO_BSD_FLAGS_XATTR_NAME, &stored, sizeof(stored));
	if (size == -ENODATA) {
		*flags = 0;
		ext4_macho_cache_bsd_flags_internal(inode, seq, 0, false);
		return 0;
	}
	if (size != sizeof(stored))
		return size >= 0 || size == -ERANGE ? -EIO : size;
	*flags = le32_to_cpu(stored);
	ext4_macho_cache_bsd_flags_internal(inode, seq, *flags, true);
	return 0;
}

void ext4_macho_set_nounlink(struct inode *inode, u32 flags)
{
	inode_set_flags(inode, flags & DARWIN_SF_NOUNLINK ? S_MACHO_NOUNLINK : 0,
			S_MACHO_NOUNLINK);
}

int ext4_macho_set_bsd_flags(struct inode *inode, u32 flags)
{
	/* Persist standard Darwin user and superuser BSD flags as metadata. */
	const u32 supported = DARWIN_UF_NODUMP | DARWIN_UF_IMMUTABLE |
			      DARWIN_UF_APPEND | DARWIN_UF_OPAQUE |
			      DARWIN_UF_COMPRESSED | DARWIN_UF_TRACKED |
			      DARWIN_UF_DATAVAULT | DARWIN_UF_HIDDEN |
			      DARWIN_SF_ARCHIVED | DARWIN_SF_IMMUTABLE |
			      DARWIN_SF_APPEND | DARWIN_SF_RESTRICTED |
			      DARWIN_SF_NOUNLINK;
	__le32 stored = cpu_to_le32(flags);
	bool nounlink = flags & DARWIN_SF_NOUNLINK;
	u32 old;
	int error;

	if (!(inode->i_sb->s_iflags & SB_I_MACHO_BSD_FLAGS) ||
	    !(S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode) || S_ISLNK(inode->i_mode)) ||
	    (EXT4_I(inode)->i_flags & (EXT4_NODUMP_FL | EXT4_COMPR_FL | EXT4_APPEND_FL)))
		return -EOPNOTSUPP;

	/* Same-parent directory renames may not hold the directory's i_rwsem. */
	guard(mutex)(&darwin_sb(inode->i_sb)->nounlink_lock);
	error = ext4_macho_get_bsd_flags(inode, &old);
	if (error)
		return error;
	/* Preserve existing flags whose semantics this setter cannot change. */
	if ((old ^ flags) & ~supported)
		return -EOPNOTSUPP;
	if (((((old ^ flags) & DARWIN_SF_SETTABLE_MASK) ||
	      nounlink != IS_MACHO_NOUNLINK(inode)) ||
	     ((old & (DARWIN_SF_IMMUTABLE | DARWIN_SF_APPEND)) && old != flags)) &&
	    !capable(CAP_LINUX_IMMUTABLE))
		return -EPERM;
	if (old == flags) {
		/* A successful reread can resolve a conservative error-path cache. */
		ext4_macho_set_nounlink(inode, old);
		return 0;
	}

	ext4_macho_invalidate_bsd_flags(inode);
	error = ext4_xattr_set(inode, EXT4_XATTR_INDEX_TRUSTED,
			       MACHO_BSD_FLAGS_XATTR_NAME, &stored, sizeof(stored), 0);
	if (error) {
		u32 actual;

		/* The xattr may have changed before a late journal error. */
		if (ext4_macho_get_bsd_flags(inode, &actual))
			actual = old | flags;
		ext4_macho_set_nounlink(inode, actual);
		return error;
	}
	ext4_macho_store_bsd_flags(inode, flags, true);
	ext4_macho_set_nounlink(inode, flags);
	return 0;
}

bool ext4_macho_has_journal(struct super_block *sb)
{
	return sb->s_magic == EXT4_SUPER_MAGIC && EXT4_SB(sb)->s_journal != NULL;
}

bool ext4_macho_inode_clean(struct inode *inode)
{
	journal_t *journal;
	struct mapping_metadata_bhs *mmb;

	if (inode->i_sb->s_magic != EXT4_SUPER_MAGIC)
		return !(inode_state_read_once(inode) & I_DIRTY_INODE);
	journal = EXT4_SB(inode->i_sb)->s_journal;
	if (journal) {
		if (jbd2_transaction_committed(journal,
					       READ_ONCE(EXT4_I(inode)->i_sync_tid)))
			return true;
		if (test_opt2(inode->i_sb, JOURNAL_FAST_COMMIT) &&
		    !ext4_test_mount_flag(inode->i_sb, EXT4_MF_FC_INELIGIBLE))
			return list_empty(&EXT4_I(inode)->i_fc_list);
		return false;
	}
	mmb = ext4_i_metadata_bhs(inode);
	if (mmb && mmb_has_buffers(mmb))
		return false;
	return !(inode_state_read_once(inode) & I_DIRTY_INODE);
}

int ext4_macho_create_synth_symlink(struct super_block *sb, const char *name,
				    size_t name_len, const char *target,
				    bool hidden)
{
	struct darwin_sb *dsb = darwin_sb(sb);
	struct dentry *root_dentry = sb->s_root;
	struct inode *root_inode;
	struct macho_synth_symlink *entry;
	struct dentry *existing;
	struct qstr q;
	int ret = 0;

	if (!dsb || !root_dentry || name_len > EXT4_NAME_LEN)
		return name_len > EXT4_NAME_LEN ? -ENAMETOOLONG : -EINVAL;

	root_inode = d_inode(root_dentry);
	inode_lock(root_inode);

	list_for_each_entry(entry, &dsb->synth_symlinks, list) {
		if (entry->name_len == name_len &&
		    !memcmp(entry->name, name, name_len)) {
			if (entry->hidden != hidden ||
			    strcmp(entry->target, target))
				ret = -EEXIST;
			goto out_unlock;
		}
	}

	q = (struct qstr)QSTR_LEN(name, name_len);
	existing = lookup_noperm(&q, root_dentry);
	if (IS_ERR(existing)) {
		ret = PTR_ERR(existing);
		goto out_unlock;
	}
	if (d_really_is_positive(existing)) {
		dput(existing);
		ret = -EEXIST;
		goto out_unlock;
	}
	d_drop(existing);
	dput(existing);

	if (dsb->synth_count >= MACHO_SYNTH_SYMLINK_MAX) {
		ret = -ENOSPC;
		goto out_unlock;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		ret = -ENOMEM;
		goto out_unlock;
	}
	entry->name = kmemdup_nul(name, name_len, GFP_KERNEL);
	entry->target = kstrdup(target, GFP_KERNEL);
	if (!entry->name || !entry->target) {
		kfree(entry->name);
		kfree(entry->target);
		kfree(entry);
		ret = -ENOMEM;
		goto out_unlock;
	}
	entry->ino = MACHO_SYNTH_SYMLINK_INO_BASE + dsb->synth_count;
	entry->name_len = (u16)name_len;
	entry->hidden = hidden;
	list_add_tail(&entry->list, &dsb->synth_symlinks);
	WRITE_ONCE(dsb->synth_count, dsb->synth_count + 1);
	inode_inc_iversion(root_inode);
out_unlock:
	inode_unlock(root_inode);
	return ret;
}

bool ext4_macho_has_synth_symlinks(struct inode *dir)
{
	struct super_block *sb = dir->i_sb;
	const struct darwin_sb *dsb;

	if (likely(!sb_rdonly(sb) || !sb->s_root || dir != d_inode(sb->s_root)))
		return false;
	dsb = darwin_sb(sb);
	return dsb && READ_ONCE(dsb->synth_count) != 0;
}

struct inode *ext4_macho_lookup_synth_symlink(struct inode *dir,
					      struct dentry *dentry)
{
	struct super_block *sb = dir->i_sb;
	struct darwin_sb *dsb = darwin_sb(sb);
	struct macho_synth_symlink *entry;

	if (!dsb || !READ_ONCE(dsb->synth_count))
		return NULL;
	list_for_each_entry(entry, &dsb->synth_symlinks, list) {
		struct inode *inode;
		struct timespec64 ts;

		if (entry->name_len != dentry->d_name.len ||
		    memcmp(entry->name, dentry->d_name.name, entry->name_len))
			continue;
		inode = new_inode(sb);
		if (!inode)
			return ERR_PTR(-ENOMEM);
		inode->i_ino = entry->ino;
		inode->i_mode = S_IFLNK | 0755;
		inode->i_uid = GLOBAL_ROOT_UID;
		inode->i_gid = GLOBAL_ROOT_GID;
		set_nlink(inode, 1);
		inode->i_size = strlen(entry->target);
		inode->i_blocks = 0;
		ts = inode_get_mtime(dir);
		inode_set_atime_to_ts(inode, ts);
		inode_set_mtime_to_ts(inode, ts);
		inode_set_ctime_to_ts(inode, ts);
		inode->i_op = &simple_symlink_inode_operations;
		inode->i_opflags &= ~IOP_XATTR;
		inode->i_link = entry->target;
		ext4_macho_store_bsd_flags(inode,
					   entry->hidden ? DARWIN_UF_HIDDEN : 0,
					   entry->hidden);
		return inode;
	}
	return NULL;
}

int ext4_macho_emit_synth_symlinks(struct inode *dir, struct dir_context *ctx,
				   loff_t synth_base, loff_t eof)
{
	struct darwin_sb *dsb = darwin_sb(dir->i_sb);
	struct macho_synth_symlink *entry;
	unsigned int idx = 0, start;

	if (!dsb || ctx->pos >= eof)
		return 0;
	if (ctx->pos < synth_base)
		ctx->pos = synth_base;
	start = (unsigned int)min_t(u64, (u64)(ctx->pos - synth_base),
				    MACHO_SYNTH_SYMLINK_MAX);

	list_for_each_entry(entry, &dsb->synth_symlinks, list) {
		if (idx < start) {
			idx++;
			continue;
		}
		ctx->pos = synth_base + idx;
		if (!dir_emit(ctx, entry->name, entry->name_len,
			      entry->ino, DT_LNK))
			return 0;
		idx++;
	}
	ctx->pos = eof;
	return 0;
}
