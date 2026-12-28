/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_FS_H
#define _LINUX_MACHO_FS_H

#include <linux/compiler_types.h>
#ifdef CONFIG_BINFMT_MACHO
#include <linux/darwin_state.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#endif
#include <linux/kdev_t.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/errno.h>

struct file;
struct fs_struct;
struct inode;
struct iovec;
struct macho_fs_type;
struct path;
struct pollfd;
struct super_block;

static inline bool macho_dev_encodable(dev_t dev)
{
	unsigned int maj = MAJOR(dev), min = MINOR(dev);

	if (maj < 127)
		return min <= MINORMASK;
	return maj < 512 && min < (1U << 15);
}

static inline u8 macho_dev_major(dev_t dev)
{
	unsigned int maj = MAJOR(dev);

	/* Keep Darwin dev_t strictly non-negative (int32_t): maj in 0..127. */
	return maj < 127 ? (u8)maj : 127U;
}

static inline u32 macho_dev_minor(dev_t dev)
{
	unsigned int maj = MAJOR(dev), min = MINOR(dev);

	if (maj < 127)
		return min;
	/* maj in 127..511 (9 bits: 0..384) | min in 0..32767 (15 bits). */
	return ((maj - 127U) << 15) | min;
}

static inline u32 macho_device_number(dev_t dev)
{
	return ((u32)macho_dev_major(dev) << 24) | macho_dev_minor(dev);
}

static inline __kernel_fsid_t macho_filesystem_id(dev_t dev, u32 type)
{
	return (__kernel_fsid_t) { .val = { macho_device_number(dev), type } };
}

static inline bool macho_is_raw_disk_name(const char *name, size_t len)
{
	size_t i = 5;

	if (len < 6 || memcmp(name, "rdisk", 5) || name[i] < '0' || name[i] > '9')
		return false;
	while (i < len && name[i] >= '0' && name[i] <= '9')
		i++;
	if (i == len)
		return true;
	if (name[i] != 's' || ++i == len || name[i] < '0' || name[i] > '9')
		return false;
	while (i < len && name[i] >= '0' && name[i] <= '9')
		i++;
	return i == len;
}

#define DARWIN_MAXPATHLEN 1024
/* The current Recovery publisher exposes only its verified root whole disk. */
#define MACHO_RECOVERY_BSD_DISK_NAME "disk0"
char *macho_path_from_root(const struct path *path, const struct path *root,
			   char *buffer, size_t size);
char *macho_path_in_root(const struct path *path, char *buffer, size_t size);
char *macho_logical_path(const struct path *path, char *buffer, size_t size);
static inline int macho_cached_parent_path(const struct path *root,
					   const char *name, struct path *path)
{
	return darwin_cached_parent_path(root, name, path);
}

#define DARWIN_UF_NODUMP	0x00000001U
#define DARWIN_UF_IMMUTABLE	0x00000002U
#define DARWIN_UF_APPEND	0x00000004U
#define DARWIN_UF_OPAQUE	0x00000008U
#define DARWIN_UF_COMPRESSED	0x00000020U
#define DARWIN_UF_TRACKED	0x00000040U
#define DARWIN_UF_DATAVAULT	0x00000080U
#define DARWIN_UF_HIDDEN	0x00008000U
#define DARWIN_SF_ARCHIVED	0x00010000U
#define DARWIN_SF_IMMUTABLE	0x00020000U
#define DARWIN_SF_APPEND	0x00040000U
#define DARWIN_SF_RESTRICTED	0x00080000U
#define DARWIN_SF_NOUNLINK	0x00100000U
#define DARWIN_SF_SETTABLE_MASK	0xffff0000U
#define DARWIN_ATTR_FINDER_INFO	0x00004000U
#define DARWIN_ATTR_EXTENDED_SECURITY	0x00400000U
#define MACHO_FINDER_INFO_SIZE	32
#define MACHO_FINDER_INFO_XATTR	"user.darwin.com.apple.FinderInfo"
#define DARWIN_ATTR_FLAGS	0x00040000U
#define DARWIN_ATTR_RETURNED	0x80000000U
#define DARWIN_ATTR_GROUPS	5
#define DARWIN_ATTR_NOFOLLOW	1UL
#define DARWIN_VOL_NAME		0x00002000U
#define DARWIN_VOL_INFO		0x80000000U

struct macho_attrlist {
	u16 bitmap_count, reserved;
	u32 common, volume, directory, file, fork;
};

long macho_setattrlistat(int dirfd, const char __user *path, const void __user *attrs,
			 const void __user *data, size_t size, u64 options);
long macho_fsetattrlist(int fd, const void __user *attrs, const void __user *data,
			size_t size, u64 options);

int macho_renameatx(int olddfd, const char __user *oldpath, int newdfd,
		    const char __user *newpath, unsigned int flags);

int macho_unlinkat(int dfd, const char __user *pathname, int flags,
		   bool nofollow_any);
int macho_unlinkat_nofollow(int dfd, const char __user *pathname, int flags);

int macho_linkat_nofollow(int olddfd, const char __user *oldpath, int newdfd,
			  const char __user *newpath, int flags);
int macho_linkat_special(int olddfd, const char __user *oldpath, int newdfd,
			 const char __user *newpath, int flags, u32 darwin_flags);
int macho_mkdirat(int dfd, const char __user *pathname, umode_t mode);
int macho_mknodat(int dfd, const char __user *pathname, umode_t mode,
		  unsigned int dev);
int macho_symlinkat(const char __user *oldname, int newdfd,
		    const char __user *newname);

int macho_open_special(int dfd, const char __user *filename, int flags,
		      umode_t mode, unsigned int cmd, bool symlink, bool no_symlinks,
		      bool event_only, bool beneath, bool unique, bool clofork);
long macho_openbyid_np(const u32 __user *fsid_p, const u64 __user *objid_p,
		       int flags);
bool macho_is_fsevents_file(const struct file *file);

int macho_ftruncate(unsigned int fd, loff_t length);
long macho_truncate(const char __user *pathname, loff_t length);
int macho_fsync(unsigned int fd, bool datasync);
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_EXT4_FS)
bool ext4_macho_has_journal(struct super_block *sb);
bool ext4_macho_inode_clean(struct inode *inode);
#else
static inline bool ext4_macho_has_journal(struct super_block *sb)
{
	return false;
}
static inline bool ext4_macho_inode_clean(struct inode *inode)
{
	return true;
}
#endif
int macho_faccessat(int dirfd, const char __user *filename, int mode, u32 flags);
int macho_fchmodat_special(int dfd, const char __user *filename, umode_t mode,
			   u32 flags);
int macho_fchownat_special(int dfd, const char __user *filename, uid_t user,
			   gid_t group, u32 flags);
int macho_access_extended(const void __user *entries, size_t size,
			  s32 __user *results, u32 uid);
int macho_chflagsat(int dirfd, const char __user *filename, u32 flags, bool nofollow);
int macho_fchflags(unsigned int fd, u32 flags);
long macho_utimes(const char __user *path, const void __user *timevals);
long macho_futimes(int fd, const void __user *timevals);

long macho_fsgetpath(char __user *dest, size_t size, const u32 __user *volume,
		     u64 object);
int macho_fsctl(const char __user *filename, u64 command,
		void __user *data, unsigned int options);
int macho_ffsctl(unsigned int fd, u64 command, void __user *data);
/* U32_MAX is a successful Darwin int result of -1; negative longs are errors. */
long macho_package_component(const char *path);
int macho_visible_mounts(struct path **paths, unsigned int capacity,
			 const struct macho_fs_type *type);
bool macho_volume_root(const struct path *path, const struct path *root, struct path *volume);
char *macho_fsevents_d_path(const struct path *path, struct fs_struct *fs,
			    char *buf, size_t size);
bool macho_fs_type_registered(const char *name);
struct macho_fs_type *macho_get_fs_type(const char *name);
void macho_put_fs_type(struct macho_fs_type *type);
const char *macho_fs_type_name(const struct super_block *sb);
int macho_fs_type_number(const struct super_block *sb);
int macho_fs_type_max(void);
int macho_fs_type_conf(int number, char *name, size_t size);
long macho_getfsstat64(void __user *dest, int size, unsigned int flags);
long macho_getfsstat_legacy(void __user *dest, int size, unsigned int flags);
int macho_searchfs(const char __user *name, const void __user *request,
		   u64 __user *matches, u32 options, void __user *user_state);
long macho_vfsidlist(void __user *old, size_t __user *oldlen);
bool macho_boot_rosp_active(void);
long macho_vfs_ctlbyfsid(int cmd, void __user *old, size_t __user *oldlen,
			 const void __user *new, size_t newlen);
int macho_statfs64(unsigned long subject, void __user *dest, bool fd);
int macho_statfs_legacy(unsigned long subject, void __user *dest, bool fd);
bool macho_dev_node_matches(const char *name, dev_t dev);

ssize_t macho_read(unsigned int fd, char __user *buf, size_t count);
ssize_t macho_write(unsigned int fd, const char __user *buf, size_t count);
ssize_t macho_check_readv(unsigned int fd, const struct iovec __user *vec,
			  unsigned long vlen);
ssize_t macho_writev(unsigned long fd, const struct iovec __user *vec,
		     unsigned long vlen);
ssize_t macho_preadv(unsigned long fd, const struct iovec __user *vec,
		     unsigned long vlen, loff_t pos);
ssize_t macho_pwritev(unsigned long fd, const struct iovec __user *vec,
		      unsigned long vlen, loff_t pos);
ssize_t macho_positioned_io(unsigned int fd, char __user *buf, size_t count,
			   loff_t pos, bool write);
long macho_setrlimit(unsigned int darwin_which, unsigned int resource,
		     const void __user *rlim);
long macho_getdtablesize(void);
long macho_sigaltstack(const void __user *uss, void __user *uoss);
long macho_proc_pidoriginatorinfo(pid_t pid, u32 flavor, void __user *buffer,
				  u32 buffersize);
long macho_proc_listcoalitions(u32 flavor, u32 coaltype, void __user *buffer,
			       u32 buffersize);
long macho_proc_canusefghw(pid_t pid, void __user *reason, u32 reasonsize);

long macho_poll_nocancel(struct pollfd __user *ufds, unsigned int nfds, int timeout_msecs);
long macho_select(int n, void __user *inp, void __user *outp,
		  void __user *exp, const void __user *timeout);
long macho_pselect(int n, void __user *inp, void __user *outp,
		   void __user *exp, const void __user *timeout,
		   const u32 __user *umask);

long macho_getdirentries64(unsigned int fd, char __user *dest, size_t size,
			   loff_t __user *base);
long macho_getattrlistbulk(unsigned int fd, const void __user *attrs, char __user *dest,
			  size_t size, unsigned long options);

long macho_csops(pid_t pid, u32 op, void __user *out, size_t out_size,
		 const u32 __user *audit_token);
/* Returns an owned DER blob including its header, or NULL and zero if absent. */
int macho_cs_entitlements(const u32 audit_token[8], u8 **data, u32 *length);

#define MACHO_FCNTL_EVENT_ONLY	(1U << 31)
#define MACHO_FD_CONFINED	(1U << 31)
#define MACHO_FD_CLOFORK	(1U << 30)
struct files_struct;
int macho_set_reserved_clofork(unsigned int fd);
int macho_set_fd_clofork(unsigned int fd);
int macho_set_close_on_exec(unsigned int fd, bool flag);
bool macho_fd_is_lowest_free(struct files_struct *files, unsigned int target);
int macho_spawn_stage_fd_flags(struct files_struct *files, unsigned int fd,
			       struct file *file, bool keep_cloexec,
			       bool keep_clofork);
int macho_spawn_stage_inherit(struct files_struct *files, unsigned int fd);
int fd_install_guarded(unsigned int fd, struct file *file, u64 token, u32 flags);
struct file *macho_fget_fork_fd(struct files_struct *files, unsigned int fd,
				bool *cloexec);
bool macho_fork_fd_open(struct files_struct *files, unsigned int fd);
long macho_guarded_open(const char __user *path, const u64 __user *guard,
			u32 guard_flags, int flags, umode_t mode,
			unsigned int cmd, bool symlink, bool no_symlinks,
			bool event_only, bool beneath, bool unique);
long macho_guarded_close(unsigned int fd, const u64 __user *guard);
long macho_change_fdguard(int fd, const u64 __user *guard, u32 guard_flags,
			  const u64 __user *nguard, u32 nguard_flags,
			  int __user *fdflagsp);
int macho_fd_confined(unsigned int fd, bool set, int arg, bool borrowed_fput);
ssize_t macho_guarded_write(unsigned int fd, const u64 __user *guard,
			    const char __user *buf, size_t count);
ssize_t macho_guarded_pwrite(unsigned int fd, const u64 __user *guard,
			     char __user *buf, size_t count, loff_t pos);
ssize_t macho_guarded_writev(unsigned int fd, const u64 __user *guard,
			     const struct iovec __user *vec, int count);
#ifdef CONFIG_BINFMT_MACHO
#define MACHO_VFS_ENT_IGNORE_PERMISSIONS	BIT(0)
#define MACHO_VFS_ENT_SKIP_MTIME_UPDATE		BIT(1)
#define MACHO_VFS_ENT_DISALLOW_RW_EVTONLY	BIT(2)
#define MACHO_VFS_ENT_SUPPORT_LONG_PATHS	BIT(3)
#define MACHO_VFS_ENT_ENTITLED_RESERVE		BIT(4)

bool macho_vfs_ignore_node_permissions(void);
bool macho_vfs_skip_mtime_update(void);
bool macho_vfs_disallow_rw_evtonly(void);
#else
static inline bool macho_vfs_ignore_node_permissions(void)
{
	return false;
}

static inline bool macho_vfs_skip_mtime_update(void)
{
	return false;
}

static inline bool macho_vfs_disallow_rw_evtonly(void)
{
	return false;
}
#endif
long macho_getxattr(unsigned long subject, const char __user *name,
		    void __user *value, size_t size, u32 position, u32 options,
		    bool fd);
long macho_setxattr(unsigned long subject, const char __user *name,
		    const void __user *value, size_t size, u32 position, u32 options,
		    bool fd);
long macho_removexattr(unsigned long subject, const char __user *name, u32 options, bool fd);
long macho_listxattr(unsigned long subject, char __user *value, size_t size,
		     u32 options, bool fd);
long macho_mount(const char __user *type, const char __user *directory,
		 u32 flags, const void __user *data);
long macho_mac_mount(const char __user *type, const char __user *directory,
		     u32 flags, const void __user *data,
		     const void __user *mac_p);
long macho_fmount(const char __user *type, int fd, u32 flags,
		  const void __user *data);
long macho_unmount(const char __user *name, u32 flags);
long macho_funmount(int fd, u32 flags);
int macho_volume_attrs_path(const struct path *path, const struct macho_attrlist *attr,
			    void __user *dest, size_t size, unsigned long options);
int macho_get_volume_attrs(const char __user *filename, const struct macho_attrlist *attr,
			   void __user *dest, size_t size, unsigned long options);
int macho_fgetattrlist(unsigned int fd, const void __user *attrs, void __user *dest,
		       size_t size, unsigned long options);
#ifdef CONFIG_BINFMT_MACHO
#define MACHO_SPAWN_SETPGROUP		0x0002
#define MACHO_SPAWN_SETSIGDEF		0x0004
#define MACHO_SPAWN_SETSIGMASK		0x0008
#define MACHO_SPAWN_SETEXEC		0x0040
#define MACHO_SPAWN_START_SUSPENDED	0x0080
#define MACHO_SPAWN_DISABLE_ASLR		0x0100
#define MACHO_SPAWN_NANO_ALLOCATOR	0x0200
#define MACHO_SPAWN_SETSID		0x0400
#define MACHO_SPAWN_RESLIDE		0x0800
#define MACHO_SPAWN_CLOEXEC_DEFAULT	0x4000
#define MACHO_SPAWN_HIGH_BITS_ASLR	0x8000
#define MACHO_SPAWN_APP_DEFAULT		0x0100
#define MACHO_SPAWN_APP_NONUI		0x0200
#define MACHO_DARWIN_ROLE_UI		2
#define MACHO_TASK_DEFAULT_APPLICATION	7
#define MACHO_SPAWN_DAEMON_STANDARD	0x0300
#define MACHO_SPAWN_DAEMON_INTERACTIVE	0x0400
#define MACHO_SPAWN_DAEMON_BACKGROUND	0x0500
#define MACHO_SPAWN_DAEMON_ADAPTIVE	0x0600

#define MACHO_SPAWN_JETSAM_SET		0x8000
#define MACHO_SPAWN_JETSAM_EFFECTIVE	0x8001
#define MACHO_JETSAM_PRIORITY_DEFAULT	180
#define MACHO_JETSAM_PRIORITY_MAX	210

struct macho_spawn_child_attrs {
	u16 flags;
	u16 process_type;
	u8 launch_type, task_role;
	bool jetsam_max_priority, cpu_monitor, utility_clamp;
	u32 sigdefault, sigmask;
	u32 memlimit_active_mb, memlimit_inactive_mb;
	u16 jetsam_band;
	pid_t pgroup;
	u32 platform, dataless_policy;
};

int macho_spawn_read_child_attrs(const void __user *address, u64 length,
				 struct macho_spawn_child_attrs *child);
struct macho_spawn_setexec_attrs {
	u8 launch_type;
	u32 conclave_limit, memlimit_active_mb, memlimit_inactive_mb;
	pid_t pgroup;
	bool cpu_monitor, utility_clamp, jetsam_setexec;
	u8 task_role;
	u16 flags;
	u16 process_type;
	u16 jetsam_band;
	u32 platform, dataless_policy;
};

int macho_spawn_read_setexec_attrs(const void __user *address, u64 length,
				   struct macho_spawn_setexec_attrs *setexec);
long macho_spawn(pid_t __user *pid, const char __user *path,
		 const void __user *descriptor, const char __user *const __user *argv,
		 const char __user *const __user *envp);
int macho_lv_check_file(struct file *file, loff_t offset);
bool macho_lv_verity_file(struct file *file);
void macho_io_get_boot_uuid(char out[40]);
const char *macho_platform_abi_release(void);
bool macho_platform_compat_boot(bool recovery_boot);
bool macho_platform_cache_file(struct file *file);
bool macho_platform_native_helper(struct file *file);
bool macho_desktop_system_volume(struct super_block *sb);
bool macho_platform_writable_data_path(const struct path *path);
bool macho_platform_writable_data_file(struct file *file);
int macho_recovery_spawn_parent(void);
int macho_recovery_spawn_target(struct file *file, u8 launch_type, bool *proxy, bool proxy_setexec);
int macho_recovery_proxy_parent(void);
bool macho_recovery_member(const u8 cdhash[20], u32 categories);
bool macho_recovery_verity_volume(struct super_block *sb);
bool macho_recovery_metadata_volume(struct super_block *sb);
bool macho_recovery_verity_file(struct file *file);
int macho_recovery_verify_code(struct file *file, const u8 expected[20], u32 categories,
			       unsigned int constraint_slot);
bool macho_recovery_livefs_registration(struct file *file);
bool macho_cache_magic_valid(const void *magic);
int macho_verify_cache_signature(struct file *file, u64 offset, u64 size, u64 *covered);
int macho_file_signature_metadata(struct file *file, loff_t file_start, u64 blob_offset,
				   u64 size, bool detached, u64 *covered);
int macho_verify_recovery_library_signature(struct file *file, loff_t file_start,
					    u64 offset, u64 size, u64 *covered);
static inline bool macho_shm_backing(const struct path *path)
{
	return darwin_shm_backing(path);
}
long macho_shm_open(const char __user *name, int flags, umode_t mode);
long macho_shm_unlink(const char __user *name);
long macho_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg, bool *signed_result);
int macho_stat64(int dirfd, unsigned long subject, void __user *dest,
		 bool fd, bool follow, bool no_symlinks, bool real_dev);
int macho_stat64_at(int dirfd, unsigned long subject, void __user *dest,
		    bool fd, bool follow, bool no_symlinks, bool real_dev,
		    bool beneath, bool unique);
int macho_stat_legacy(int dirfd, unsigned long subject, void __user *dest,
		      bool fd, bool follow, bool no_symlinks, bool real_dev);
int macho_stat_legacy_at(int dirfd, unsigned long subject, void __user *dest,
			 bool fd, bool follow, bool no_symlinks, bool real_dev,
			 bool beneath, bool unique);
int macho_stat64_extended(unsigned long subject, void __user *dest,
			  void __user *security, u64 __user *security_size,
			  bool fd, bool follow);
long macho_pathconf(const char __user *pathname, int name);
long macho_fpathconf(unsigned int fd, int name);
long macho_pthread_chdir(const char __user *filename);
long macho_pthread_fchdir(int fd);
long macho_freadlink(unsigned int fd, char __user *buf, size_t bufsiz);
long macho_clonefileat(int src_dfd, const char __user *src,
		       int dst_dfd, const char __user *dst, u32 flags);
long macho_fclonefileat(unsigned int src_fd, int dst_dfd,
			const char __user *dst, u32 flags);
long macho_exchangedata(const char __user *path1, const char __user *path2,
			unsigned long options);
long macho_copyfile(const char __user *from, const char __user *to,
		    int mode, int flags);
#define MACHO_PROC_VNODE_FDINFO_SIZE 176
#define MACHO_PROC_VNODE_FILEPORTINFO_SIZE 1200
#define MACHO_PROC_VNODE_PATH_SIZE 1176
int macho_proc_vnode_fdinfo(struct file *file, bool cloexec, u32 guards, void __user *buffer);
int macho_proc_vnode_fdpathinfo(struct file *file, bool cloexec, u32 guards, void __user *buffer);
int macho_proc_vnode_fileportinfo(struct file *file, void __user *buffer);
int macho_proc_fill_vnode_path(const struct path *path, const struct path *root, void *vip_out);

enum {
	MACHO_FSE_CREATE_FILE = 0,
	MACHO_FSE_DELETE = 1,
	MACHO_FSE_STAT_CHANGED = 2,
	MACHO_FSE_RENAME = 3,
	MACHO_FSE_CONTENT_MODIFIED = 4,
	MACHO_FSE_FINDER_INFO_CHANGED = 6,
	MACHO_FSE_CREATE_DIR = 7,
	MACHO_FSE_CHOWN = 8,
	MACHO_FSE_XATTR_MODIFIED = 9,
	MACHO_FSE_XATTR_REMOVED = 10,
	MACHO_FSE_CLONE = 14,
};

extern struct static_key_false macho_fsevents_active_key;
extern u32 macho_fsevents_type_mask;

static __always_inline bool macho_fsevents_active(void)
{
	return static_branch_unlikely(&macho_fsevents_active_key);
}

static __always_inline bool macho_fsevents_want(int type)
{
	return static_branch_unlikely(&macho_fsevents_active_key) &&
	       (unsigned int)type < 32U &&
	       (READ_ONCE(macho_fsevents_type_mask) & BIT((unsigned int)type));
}

bool macho_fsevents_ioctl_cmd(unsigned int cmd);
void macho_fsevents_report_path(const struct path *path, int type);
static __always_inline void macho_fsevents_report_file_write(struct file *file)
{
	/*
	 * Match XNU FWASWRITTEN (sys_generic.c / vfs_vnops.c): mark the open
	 * file dirty inline and emit FSE_CONTENT_MODIFIED once at close/flush.
	 */
	if (unlikely(file && READ_ONCE(file->f_darwin_fse_state) != 2))
		WRITE_ONCE(file->f_darwin_fse_state, 2);
}
void macho_fsevents_report_dentry(struct vfsmount *mnt, struct dentry *dentry, int type);
void macho_fsevents_report_rename(const struct path *old_dir, const char *old_name,
				  const struct path *new_path);
u32 macho_read_devnode_gen(void);
bool macho_inode_no_xattr(struct inode *inode, bool user_only);
int macho_getattrlist(const char __user *filename, const void __user *attrs,
		      void __user *dest, size_t size, unsigned long options);
int macho_get_attr_flags(const struct path *path, const struct macho_attrlist *attr,
			 void __user *dest, size_t size, unsigned long options);
int macho_getattr_packed_path(const struct path *path, const struct macho_attrlist *attr,
			      void __user *dest, size_t size, unsigned long options);
long macho_fsgetpath_kernel(u32 volfs_id, u64 object, char *out, size_t size);
#if IS_BUILTIN(CONFIG_EXT4_FS)
bool ext4_macho_cached_bsd_flags(struct inode *inode, u32 *flags, bool *present);
u32 ext4_macho_bsd_flags_seq(struct inode *inode);
void ext4_macho_cache_bsd_flags(struct inode *inode, u32 seq, u32 flags, bool present);
#else
static inline bool ext4_macho_cached_bsd_flags(struct inode *inode, u32 *flags,
					       bool *present)
{
	return false;
}

static inline u32 ext4_macho_bsd_flags_seq(struct inode *inode)
{
	return 0;
}

static inline void ext4_macho_cache_bsd_flags(struct inode *inode, u32 seq,
					      u32 flags, bool present)
{
}
#endif
#else
static inline long macho_spawn(pid_t __user *pid, const char __user *path,
		 const void __user *descriptor, const char __user *const __user *argv,
		 const char __user *const __user *envp)
{
	return -ENOSYS;
}

static inline bool macho_shm_backing(const struct path *path)
{
	return false;
}

static inline long macho_shm_open(const char __user *name, int flags, umode_t mode)
{
	return -ENOSYS;
}

static inline long macho_shm_unlink(const char __user *name)
{
	return -ENOSYS;
}

static inline long macho_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg,
			       bool *signed_result)
{
	return -ENOSYS;
}

static inline int macho_stat64(int dirfd, unsigned long subject, void __user *dest,
		 bool fd, bool follow, bool no_symlinks, bool real_dev)
{
	return -ENOSYS;
}

static inline int macho_stat64_extended(unsigned long subject, void __user *dest,
					void __user *security, u64 __user *security_size,
					bool fd, bool follow)
{
	return -ENOSYS;
}

static inline int macho_getattrlist(const char __user *filename, const void __user *attrs,
				   void __user *dest, size_t size, unsigned long options)
{
	return -ENOSYS;
}

static inline long macho_pthread_chdir(const char __user *filename)
{
	return -ENOSYS;
}

static inline long macho_pthread_fchdir(int fd)
{
	return -ENOSYS;
}

static inline bool macho_fsevents_active(void)
{
	return false;
}

static inline bool macho_fsevents_want(int type)
{
	return false;
}

static inline bool macho_fsevents_ioctl_cmd(unsigned int cmd)
{
	return false;
}

static inline void macho_fsevents_report_path(const struct path *path, int type)
{
}

static inline void macho_fsevents_report_file_write(struct file *file)
{
}

static inline void macho_fsevents_report_dentry(struct vfsmount *mnt, struct dentry *dentry,
						int type)
{
}

static inline void macho_fsevents_report_rename(const struct path *old_dir,
						const char *old_name,
						const struct path *new_path)
{
}
#endif

#endif
