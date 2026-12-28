/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Darwin Quarantine MAC policy module: __mac_syscall("Quarantine", ...),
 * posix_spawn Quarantine disclaim extension, VFS com.apple.quarantine
 * propagation, and QTN_FLAG_HARD execution enforcement.
 */
#ifndef _LINUX_MACHO_QUARANTINE_H
#define _LINUX_MACHO_QUARANTINE_H

#include <linux/errno.h>
#include <linux/types.h>

struct darwin_sb;
struct dentry;
struct file;
struct linux_binprm;
struct path;
struct signal_struct;
struct super_block;
struct vfsmount;

#define MACHO_QTN_DARWIN_XATTR_NAME	"com.apple.quarantine"
#define MACHO_QTN_XATTR_NAME		"user.darwin.com.apple.quarantine"

#define DARWIN_MNT_QUARANTINE		0x00000400U
#define MACHO_QTN_SPAWN_DISCLAIM	0x00000001U

#define MACHO_QTN_FLAG_DOWNLOAD			0x0001U
#define MACHO_QTN_FLAG_SANDBOX			0x0002U
#define MACHO_QTN_FLAG_HARD			0x0004U
#define MACHO_QTN_FLAG_USER_SELECTED_EXECUTABLE	0x0008U
#define MACHO_QTN_FLAG_DOWNLOADS_READ_WRITE	0x0010U
#define MACHO_QTN_FLAG_USER_APPROVED		0x0040U
#define MACHO_QTN_FLAG_ASSESSMENT_OK		0x0080U
#define MACHO_QTN_FLAG_PROC_SYSPOLICY_TRACKED	0x0200U
#define MACHO_QTN_FLAG_VALID_MASK		0x1fffU
#define MACHO_QTN_PROC_REG_MASK \
	(MACHO_QTN_FLAG_SANDBOX | \
	 MACHO_QTN_FLAG_HARD | \
	 MACHO_QTN_FLAG_USER_SELECTED_EXECUTABLE | \
	 MACHO_QTN_FLAG_DOWNLOADS_READ_WRITE | \
	 MACHO_QTN_FLAG_PROC_SYSPOLICY_TRACKED)

#define MACHO_QTN_WIRE_MAX		384U
#define MACHO_QTN_XATTR_MAX		(MACHO_QTN_WIRE_MAX - 2U)
#define MACHO_QTN_MAX_IDENTIFIER_SIZE	256U
#define MACHO_QTN_MAX_METADATA_SIZE	64U
#define MACHO_QTN_MAX_TRACKING_SIZE	64U
#define MACHO_QTN_MAX_EXCLUSION_SIZE	4096U

#define MACHO_QTN_SYSCALL_GETINFO_PATH		80
#define MACHO_QTN_SYSCALL_SETINFO_PATH		81
#define MACHO_QTN_SYSCALL_GETINFO_FD		82
#define MACHO_QTN_SYSCALL_SETINFO_FD		83
#define MACHO_QTN_SYSCALL_GETSELFINFO		84
#define MACHO_QTN_SYSCALL_GETPROCINFO		85
#define MACHO_QTN_SYSCALL_SETPROCINFO		87
#define MACHO_QTN_SYSCALL_GETINFO_MOUNT_POINT	88
#define MACHO_QTN_SYSCALL_SETINFO_MOUNT_POINT	89

#ifdef CONFIG_BINFMT_MACHO
#include <linux/darwin_state.h>

static __always_inline bool darwin_current_is_quarantined(void)
{
	const struct darwin_proc *dp = darwin_proc(current->signal);

	return unlikely(dp && rcu_access_pointer(dp->quarantine));
}

long macho_quarantine_mac_syscall(int operation, const void __user *argument);

/* posix_spawn "Quarantine" MAC policy extension parsing and staging */
int macho_quarantine_parse_spawn_payload(const void __user *data,
					 size_t datalen,
					 u32 *out_qtn_flags);
int macho_quarantine_parse_spawn_mac_extensions(const void __user *ext_uptr,
						size_t ext_size,
						u32 *out_qtn_flags);

/* Process, execve/script, and superblock lifecycle hooks */
int __macho_quarantine_fork(struct signal_struct *child_sig);
static __always_inline int macho_quarantine_fork(struct signal_struct *child_sig)
{
	if (likely(!darwin_current_is_quarantined()))
		return 0;
	return __macho_quarantine_fork(child_sig);
}
void macho_quarantine_exit(struct signal_struct *sig);
int macho_quarantine_bprm_check(struct linux_binprm *bprm);
void macho_quarantine_bprm_commit(const struct linux_binprm *bprm);
void macho_quarantine_bprm_free(const struct linux_binprm *bprm);
void macho_quarantine_sb_free(struct darwin_sb *dsb);
u32 macho_quarantine_sb_mnt_flags(const struct super_block *sb);

/* VFS com.apple.quarantine propagation, monotonicity, and RESOLVE_NOQUARANTINE */
bool __macho_quarantine_current_active(void);
static __always_inline bool macho_quarantine_current_active(void)
{
	if (likely(!darwin_current_is_quarantined()))
		return false;
	return __macho_quarantine_current_active();
}

void __macho_quarantine_file_open(struct file *file, int open_flags);
static __always_inline void macho_quarantine_file_open(struct file *file,
						       int open_flags)
{
	if (likely(!darwin_current_is_quarantined()))
		return;
	__macho_quarantine_file_open(file, open_flags);
}

void __macho_quarantine_dentry_create(struct vfsmount *mnt,
				      struct dentry *dentry);
static __always_inline void
macho_quarantine_dentry_create(struct vfsmount *mnt, struct dentry *dentry)
{
	if (likely(!darwin_current_is_quarantined()))
		return;
	__macho_quarantine_dentry_create(mnt, dentry);
}

void __macho_quarantine_file_write(struct file *file);
static __always_inline void macho_quarantine_file_write(struct file *file)
{
	if (likely(!darwin_current_is_quarantined()))
		return;
	__macho_quarantine_file_write(file);
}

void __macho_quarantine_path_truncate(const struct path *path);
static __always_inline void
macho_quarantine_path_truncate(const struct path *path)
{
	if (likely(!darwin_current_is_quarantined()))
		return;
	__macho_quarantine_path_truncate(path);
}

void __macho_quarantine_dentry_moved(struct vfsmount *mnt,
				     struct dentry *moved_dentry);
static __always_inline void
macho_quarantine_dentry_moved(struct vfsmount *mnt, struct dentry *moved_dentry)
{
	if (likely(!darwin_current_is_quarantined()))
		return;
	__macho_quarantine_dentry_moved(mnt, moved_dentry);
}

/*
 * Call after vfs_rename() succeeds and directory locks are released. Note that
 * Linux d_move(old_dentry, new_dentry) moves @old_dentry in place to the new
 * name (and d_exchange swaps both on RENAME_EXCHANGE). Pass @was_noop = true
 * when old_dentry == new_dentry or d_inode(old_dentry) == d_inode(new_dentry)
 * prior to vfs_rename().
 */
void __macho_quarantine_after_rename(struct vfsmount *mnt,
				     struct dentry *old_dentry,
				     struct dentry *new_dentry,
				     bool was_noop,
				     unsigned int flags);
static __always_inline void
macho_quarantine_after_rename(struct vfsmount *mnt,
			      struct dentry *old_dentry,
			      struct dentry *new_dentry,
			      bool was_noop,
			      unsigned int flags)
{
	if (likely(!darwin_current_is_quarantined()) || was_noop)
		return;
	__macho_quarantine_after_rename(mnt, old_dentry, new_dentry, was_noop,
					flags);
}

int macho_quarantine_check_xattr_modify(const struct path *path,
					const void *new_val,
					size_t new_len,
					bool remove);
bool macho_quarantine_dentry_is_quarantined(struct dentry *dentry,
					    struct super_block *sb);
int macho_quarantine_check_resolve(const struct path *path);
#else
static inline bool darwin_current_is_quarantined(void) { return false; }
static inline long macho_quarantine_mac_syscall(int operation,
						const void __user *argument)
{
	return -ENOTSUPP;
}
static inline int macho_quarantine_parse_spawn_payload(const void __user *data,
						       size_t datalen,
						       u32 *out_qtn_flags)
{
	*out_qtn_flags = 0;
	return -EOPNOTSUPP;
}
static inline int
macho_quarantine_parse_spawn_mac_extensions(const void __user *ext_uptr,
					    size_t ext_size,
					    u32 *out_qtn_flags)
{
	*out_qtn_flags = 0;
	return ext_size ? -EOPNOTSUPP : 0;
}
static inline int macho_quarantine_fork(struct signal_struct *child_sig)
{
	return 0;
}
static inline void macho_quarantine_exit(struct signal_struct *sig) {}
static inline int macho_quarantine_bprm_check(struct linux_binprm *bprm)
{
	return 0;
}
static inline void macho_quarantine_bprm_commit(const struct linux_binprm *bprm)
{
}
static inline void macho_quarantine_bprm_free(const struct linux_binprm *bprm)
{
}
static inline void macho_quarantine_sb_free(struct darwin_sb *dsb) {}
static inline u32 macho_quarantine_sb_mnt_flags(const struct super_block *sb)
{
	return 0;
}
static inline bool macho_quarantine_current_active(void)
{
	return false;
}
static inline void macho_quarantine_file_open(struct file *file, int open_flags)
{
}
static inline void macho_quarantine_dentry_create(struct vfsmount *mnt,
						  struct dentry *dentry)
{
}
static inline void macho_quarantine_file_write(struct file *file) {}
static inline void macho_quarantine_path_truncate(const struct path *path) {}
static inline void macho_quarantine_dentry_moved(struct vfsmount *mnt,
						 struct dentry *moved_dentry)
{
}
static inline void macho_quarantine_after_rename(struct vfsmount *mnt,
						 struct dentry *old_dentry,
						 struct dentry *new_dentry,
						 bool was_noop,
						 unsigned int flags)
{
}
static inline int macho_quarantine_check_xattr_modify(const struct path *path,
						      const void *new_val,
						      size_t new_len,
						      bool remove)
{
	return 0;
}
static inline bool
macho_quarantine_dentry_is_quarantined(struct dentry *dentry,
				       struct super_block *sb)
{
	return false;
}
static inline int macho_quarantine_check_resolve(const struct path *path)
{
	return 0;
}
#endif /* CONFIG_BINFMT_MACHO */

#endif /* _LINUX_MACHO_QUARANTINE_H */
