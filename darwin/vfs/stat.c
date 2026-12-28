// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/bitops.h>
#include <linux/blkdev.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/exportfs.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/highuid.h>
#include <linux/iversion.h>
#include <linux/macho.h>
#include <linux/macho_acl.h>
#include <linux/macho_apfs.h>
#include <linux/macho_errno.h>
#include <linux/macho_fs.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_tty.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/posix_acl.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/uaccess.h>
#include <linux/xattr.h>

#include "hfs_finder.h"
#include "internal.h"
#include "mount.h"
#include "volume_group.h"

/* Wire format for Darwin's x86-64 calls with 64-bit inode numbers. */
struct macho_stat_result {
	u32 device;
	u16 mode, links;
	u64 inode;
	u32 owner, group, special_device, padding;
	struct timespec64 access, modify, change, birth;
	s64 size, blocks;
	s32 block_size;
	u32 flags, generation, reserved;
	u64 spare[2];
};

static_assert(sizeof(struct macho_stat_result) == 144);
static_assert(offsetof(struct macho_stat_result, size) == 96);

static int macho_check_posix_acl(const struct path *path, const char *name)
{
	struct posix_acl *acl = vfs_get_acl(mnt_idmap(path->mnt), path->dentry, name);

	if (IS_ERR(acl))
		return PTR_ERR(acl) == -ENODATA ? 0 : PTR_ERR(acl);
	posix_acl_release(acl);
	/* POSIX uid/gid entries do not have Darwin kauth UUID identities. */
	return -EOPNOTSUPP;
}

static int macho_check_stat_security(const struct path *path)
{
	struct inode *inode = d_inode(path->dentry);
	struct super_block *sb = inode->i_sb;
	int error;

	/*
	 * These backends implement POSIX access/default ACLs only. ext4 can
	 * store ACLs even when the mount or kernel does not expose them.
	 * Non-ACL volumes (hfsplus, vfat, exfat, iso9660, udf) report no ACL.
	 */
	if (strcmp(sb->s_type->name, "ext4") && sb->s_magic != TMPFS_MAGIC)
		return 0;
	if (S_ISLNK(inode->i_mode) || (!IS_POSIXACL(inode) && sb->s_magic == TMPFS_MAGIC))
		return security_inode_get_acl(mnt_idmap(path->mnt), path->dentry,
					      XATTR_NAME_POSIX_ACL_ACCESS);

	error = macho_check_posix_acl(path, XATTR_NAME_POSIX_ACL_ACCESS);
	if (!error && S_ISDIR(inode->i_mode))
		error = macho_check_posix_acl(path, XATTR_NAME_POSIX_ACL_DEFAULT);
	return error;
}

static int macho_stat_flags(const struct path *path, const struct kstat *stat, u32 *flags)
{
	struct inode *inode = d_inode(path->dentry);
	bool is_ext4 = inode->i_sb->s_magic == EXT4_SUPER_MAGIC;
	bool persistent_flags = inode->i_sb->s_iflags & SB_I_MACHO_BSD_FLAGS;
	u32 cached_flags;
	bool present;
	__le32 stored;
	ssize_t size;

	if (inode->i_sb->s_magic == MACHO_APFS_SUPER_MAGIC) {
		*flags = apfs_inode_bsd_flags(inode);
		return 0;
	}

	/*
	 * Read preserved Darwin metadata from verified images and from
	 * filesystems that opted into persistent BSD flags.
	 */
	*flags = 0;
	if (is_ext4 && ext4_macho_cached_bsd_flags(inode, &cached_flags, &present)) {
		if (present && (persistent_flags || macho_recovery_metadata_volume(inode->i_sb))) {
			*flags = cached_flags;
			if (!persistent_flags)
				return 0;
			goto native_flags;
		}
	} else if (persistent_flags || macho_recovery_metadata_volume(inode->i_sb)) {
		u32 seq = is_ext4 ? ext4_macho_bsd_flags_seq(inode) : 0;

		size = __vfs_getxattr(path->dentry, inode,
				      XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
				      &stored, sizeof(stored));
		if (size == sizeof(stored)) {
			*flags = le32_to_cpu(stored);
			if (is_ext4)
				ext4_macho_cache_bsd_flags(inode, seq, *flags, true);
			if (!persistent_flags)
				return 0;
			goto native_flags;
		} else if (size == -ENODATA) {
			if (is_ext4)
				ext4_macho_cache_bsd_flags(inode, seq, 0, false);
		} else {
			return size >= 0 || size == -ERANGE ? -EIO : size;
		}
	}

	if (READ_ONCE(inode->i_flags) & S_MACHO_HIDDEN)
		*flags |= DARWIN_UF_HIDDEN;
	if (IS_MACHO_NOUNLINK(inode))
		*flags |= DARWIN_SF_NOUNLINK;
	if (IS_ENABLED(CONFIG_SHMEM) && inode->i_sb->s_magic == TMPFS_MAGIC &&
	    (READ_ONCE(inode->i_flags) & S_MACHO_DATAVAULT))
		*flags |= DARWIN_UF_DATAVAULT;
native_flags:
	if (stat->attributes & STATX_ATTR_NODUMP)
		*flags |= 1;
	if (stat->attributes & STATX_ATTR_IMMUTABLE)
		*flags |= 2;
	if (stat->attributes & STATX_ATTR_APPEND)
		*flags |= 4;
	*flags &= ~DARWIN_UF_COMPRESSED;
	return 0;
}

/* The CAS caller restricts this to Darwin-enabled ext4.
 * Its getattr and trusted xattr reads never acquire i_rwsem.
 */
int macho_read_bsd_flags_locked(const struct path *path, u32 *flags)
{
	struct kstat stat;
	int error;

	lockdep_assert_held(&d_inode(path->dentry)->i_rwsem);
	error = vfs_getattr_nosec(path, &stat, 0, AT_STATX_DONT_SYNC);
	return error ?: macho_stat_flags(path, &stat, flags);
}

struct macho_stat_security {
	size_t size;
	u8 filesec[MACHO_FILESEC_SIZE];
};

static int macho_stat_path_mask(const struct path *path, struct kstat *stat,
				u32 mask, struct macho_stat_security *security, u32 *flags)
{
	int error = vfs_statx_path(path, 0, stat, mask);

	if (!error &&
	    unlikely(path->mnt->mnt_sb->s_iflags & SB_I_MACHO_IGNORE_OWNERSHIP) &&
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
		stat->uid = current_euid();
		stat->gid = current_egid();
	}
	if (!error && S_ISDIR(stat->mode) &&
	    path->mnt->mnt_sb->s_magic == MACHO_APFS_SUPER_MAGIC)
		stat->nlink = min_t(unsigned int, U16_MAX,
				    2U + apfs_dir_nchildren(d_inode(path->dentry)));
	if (!error && S_ISBLK(stat->mode)) {
		struct dentry *dentry = path->dentry;
		bool raw;

		spin_lock(&dentry->d_lock);
		raw = macho_is_raw_disk_name(dentry->d_name.name, dentry->d_name.len);
		spin_unlock(&dentry->d_lock);
		if (raw)
			stat->mode = (stat->mode & ~S_IFMT) | S_IFCHR;
	}
	if (!error && security) {
		error = macho_check_stat_security(path);
		if (!error)
			security->size = macho_acl_export(d_inode(path->dentry), security->filesec);
	}
	if (!error && flags)
		error = macho_stat_flags(path, stat, flags);
	return error;
}

/* Keep volume attributes and explicit real-device requests physical. */
static void macho_group_stat(const struct path *path, struct kstat *stat, bool real)
{
	struct super_block *sb = path->mnt->mnt_sb;
	bool preboot;
	dev_t group;

	if (sb->s_magic != EXT4_SUPER_MAGIC ||
	    (!sb_rdonly(sb) && path->dentry != sb->s_root))
		return;
	macho_boot_volume_of(path, &group, &preboot);
	if (preboot) {
		stat->ino = macho_preboot_file_id(stat->ino);
		return;
	}
	if (!group)
		return;
	if (sb->s_dev != group) {
		stat->ino = macho_system_file_id(stat->ino);
		if (!real)
			stat->dev = group;
	} else if (!real && path->dentry == sb->s_root) {
		stat->ino |= MACHO_GROUP_TAG;
	}
}

static int macho_stat_path(const struct path *path, struct kstat *stat,
			   struct macho_stat_security *security, u32 *flags,
			   bool real_dev)
{
	int error = macho_stat_path_mask(path, stat, STATX_BASIC_STATS | STATX_BTIME,
					 security, flags);

	if (!error)
		macho_group_stat(path, stat, real_dev);
	return error;
}

static int macho_stat_lookup(int dirfd, unsigned long subject, struct kstat *stat,
			    bool fd, bool follow, bool no_symlinks, bool real_dev,
			    bool beneath, bool unique,
			    struct macho_stat_security *security, u32 *flags)
{
	struct path path;
	unsigned int lookup = (follow && !no_symlinks ? LOOKUP_FOLLOW : 0) |
			      (no_symlinks ? LOOKUP_NO_SYMLINKS : 0) |
			      (beneath ? LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS : 0);
	int error;

	if (fd) {
		CLASS(fd_raw, f)((int)subject);

		if (fd_empty(f) || darwin_tty_file_revoked(fd_file(f)))
			return -EBADF;
		return macho_stat_path(&fd_file(f)->f_path, stat, security, flags,
				       real_dev);
	}

	CLASS(filename, name)((const char __user *)subject);
retry:
	error = filename_lookup(dirfd, name, lookup, &path, NULL);
	if (error)
		return error;
	if (unique)
		error = macho_check_path_unique(d_inode(path.dentry));
	if (!error)
		error = security_path_getattr(&path);
	if (!error)
		error = macho_stat_path(&path, stat, security, flags, real_dev);
	path_put(&path);
	if (retry_estale(error, lookup)) {
		lookup |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

#define DARWIN_FSOPT_NOFIRMLINKPATH	0x00000080U
#define DARWIN_FSOPT_RETURN_REALDEV	0x00000200U
#define DARWIN_FSOPT_NOFOLLOW_ANY	0x00000800U
#define DARWIN_FSOPT_RESOLVE_BENEATH	0x00001000U
#define DARWIN_FSOPT_UNIQUE		0x00002000U
#define DARWIN_FSOPT_AUTOFIRMLINKPATH	0x00004000U

#if IS_ENABLED(CONFIG_EXPORTFS)
static int macho_export_connected(void *context, struct dentry *dentry)
{
	return !(dentry->d_flags & DCACHE_DISCONNECTED) && !d_unlinked(dentry);
}
#endif

static char *macho_firmlink_alias(const struct path *path, const struct path *root,
				  char *visible);

static long macho_fsgetpath_verify_and_copy(const struct path *target,
					    const struct path *root,
					    struct inode *expected,
					    char *buffer, size_t size,
					    char __user *dest, char *kdest,
					    u32 options)
{
	struct path resolved __free(path_put) = {};
	char *name;
	size_t length;
	int err;

	if ((target->mnt->mnt_flags & MNT_INTERNAL) || d_unlinked(target->dentry))
		return -ENOENT;
	if (!is_subdir(target->dentry, target->mnt->mnt_root))
		return -ENOENT;
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, target);
	if (err)
		return err;
	err = security_inode_getattr(target);
	if (err)
		return err;

	/* The physical spelling may be longer than the caller's logical result. */
	name = __d_path(target, root, buffer, max_t(size_t, size, DARWIN_MAXPATHLEN));
	if (!name || d_unlinked(target->dentry))
		return -ENOENT;
	if (IS_ERR(name))
		return PTR_ERR(name) == -ENAMETOOLONG ? -ENOSPC : PTR_ERR(name);

	/* Rewalk under current credentials without following a trailing symlink. */
	CLASS(filename_kernel, filename)(name);
	err = filename_lookup(AT_FDCWD, filename, 0, &resolved, root);
	if (err)
		return err;
	if (d_inode(resolved.dentry) != expected ||
	    resolved.mnt->mnt_sb != expected->i_sb)
		return -ENOENT;

	if (!(options & DARWIN_FSOPT_NOFIRMLINKPATH)) {
		name = macho_firmlink_alias(target, root, name);
		if (IS_ERR(name))
			return PTR_ERR(name);
	}
	length = strlen(name) + 1;
	if (length > size)
		return -ENOSPC;
	if (kdest)
		memcpy(kdest, name, length);
	else if (copy_to_user(dest, name, length))
		return -EFAULT;
	return length;
}

static bool macho_mount_matches_fsid(const struct path *mnt_path, const u32 fsid[2])
{
	struct super_block *sb = mnt_path->mnt->mnt_sb;
	struct kstatfs st;

	if (!macho_dev_encodable(sb->s_dev) ||
	    macho_device_number(sb->s_dev) != fsid[0])
		return false;
	if (!fsid[1])
		return true;
	if ((sb->s_magic == EXT4_SUPER_MAGIC || sb->s_magic == TMPFS_MAGIC) &&
	    !security_sb_statfs(mnt_path->dentry))
		return sb->s_magic == fsid[1];
	if (vfs_statfs(mnt_path, &st))
		return false;
	return (u32)st.f_type == fsid[1];
}

static long macho_fsgetpath_mount(const struct path *mnt_path,
				  const struct path *root, u64 object,
				  char *buffer, size_t size,
				  char __user *dest, char *kdest, u32 options)
{
	struct super_block *sb = mnt_path->mnt->mnt_sb;
	struct dentry *dentry = NULL;
	struct inode *inode;
	long ret = -ENOENT;

	inode = ilookup(sb, object);
	if (inode) {
		if (inode->i_ino == object && inode->i_nlink > 0) {
			struct dentry *alias;

			/* Try every connected alias so hard links with mixed permissions work. */
			dentry = d_find_alias(inode);
			if (dentry && !(dentry->d_flags & DCACHE_DISCONNECTED) &&
			    !d_unlinked(dentry)) {
				struct path target = {
					.mnt = mnt_path->mnt,
					.dentry = dentry,
				};

				ret = macho_fsgetpath_verify_and_copy(&target, root,
								      inode, buffer,
								      size, dest, kdest,
								      options);
				dput(dentry);
				if (ret >= 0 || ret == -EFAULT || ret == -ENOSPC) {
					iput(inode);
					return ret;
				}
			} else {
				dput(dentry);
			}
			dentry = NULL;

			if (!S_ISDIR(inode->i_mode) && inode->i_nlink > 1) {
				unsigned int tried = 0;

				for (;;) {
					unsigned int idx = 0;

					alias = NULL;
					spin_lock(&inode->i_lock);
					hlist_for_each_entry(dentry, &inode->i_dentry,
							     d_alias) {
						if (idx++ < tried)
							continue;
						spin_lock(&dentry->d_lock);
						if (!d_unlinked(dentry) &&
						    !(dentry->d_flags & DCACHE_DISCONNECTED)) {
							alias = dget_dlock(dentry);
							spin_unlock(&dentry->d_lock);
							break;
						}
						spin_unlock(&dentry->d_lock);
					}
					spin_unlock(&inode->i_lock);
					tried = idx;
					if (!alias)
						break;
					{
						struct path target = {
							.mnt = mnt_path->mnt,
							.dentry = alias,
						};
						long alt = macho_fsgetpath_verify_and_copy(
							&target, root, inode, buffer,
							size, dest, kdest, options);

						dput(alias);
						if (alt >= 0 || alt == -EFAULT ||
						    alt == -ENOSPC) {
							iput(inode);
							return alt;
						}
						if (ret == -ENOENT)
							ret = alt;
					}
				}
				dentry = NULL;
			}
		}
		iput(inode);
	}

#if IS_ENABLED(CONFIG_EXPORTFS)
	if (sb->s_export_op && object <= U32_MAX) {
		struct fid fid = { .i32 = { .ino = (u32)object, .gen = 0 } };
		struct dentry *decoded;

		decoded = exportfs_decode_fh_raw(mnt_path->mnt, &fid, 2,
						 FILEID_INO32_GEN, 0,
						 macho_export_connected, NULL);
		if (!IS_ERR_OR_NULL(decoded)) {
			struct inode *dinode = d_inode(decoded);

			if (dinode && dinode->i_ino == object && dinode->i_nlink > 0) {
				struct path target = {
					.mnt = mnt_path->mnt,
					.dentry = decoded,
				};

				ret = macho_fsgetpath_verify_and_copy(&target, root,
								      dinode, buffer,
								      size, dest, kdest,
								      options);
			}
			dput(decoded);
		}
	}
#endif
	return ret;
}

static long macho_fsgetpath_file(struct file *file, const struct path *root,
				 const u32 fsid[2], u64 object,
				 char *buffer, size_t size,
				 char __user *dest, char *kdest, u32 options)
{
	struct inode *inode = file_inode(file);
	struct kstat stat;
	int err;

	/* Skip unrelated or internal files before running filesystem operations. */
	if ((file->f_path.mnt->mnt_flags & MNT_INTERNAL) ||
	    inode->i_ino != object ||
	    !macho_mount_matches_fsid(&file->f_path, fsid))
		return -EOPNOTSUPP;
	err = vfs_getattr(&file->f_path, &stat, STATX_INO | STATX_TYPE, 0);
	if (err)
		return err;
	if (stat.ino != object || stat.dev != inode->i_sb->s_dev)
		return -EOPNOTSUPP;

	return macho_fsgetpath_verify_and_copy(&file->f_path, root, inode,
					       buffer, size, dest, kdest, options);
}

static long macho_fsgetpath_common(const u32 fsid_in[2], u64 object, u32 options,
				   char __user *dest, char *kdest, size_t size)
{
	struct path root __free(path_put) = {};
	char *buffer __free(kfree) = NULL;
	struct file *cache __free(fput) = NULL;
	struct mm_struct *mm = current->mm;
	struct path *paths = NULL;
	bool matched_fsid = false;
	long last_err = -ENOENT;
	u32 fsid[2] = { fsid_in[0], fsid_in[1] };
	int count;

	if (!size || size > 8192) /* Darwin MAXLONGPATHLEN */
		return -EINVAL;
	if (!kdest && !dest)
		return -ENOMEM;
	if (!object)
		return -ENOENT;

	buffer = kmalloc(max_t(size_t, size, DARWIN_MAXPATHLEN), GFP_KERNEL);
	if (!buffer)
		return -ENOMEM;

	get_fs_root(current->fs, &root);
	if (!fsid[1] || fsid[1] == EXT4_SUPER_MAGIC) {
		dev_t data = macho_boot_data_device(&root);
		dev_t preboot = macho_boot_preboot_device(&root);
		dev_t system = root.mnt->mnt_sb->s_dev;

		if (data && macho_dev_encodable(data) && macho_dev_encodable(system)) {
			u32 data_id = macho_device_number(data);
			u32 system_id = macho_device_number(system);
			bool has_preboot = preboot && macho_dev_encodable(preboot);
			u32 preboot_id = has_preboot ? macho_device_number(preboot) : 0;
			bool physical = options & DARWIN_FSOPT_RETURN_REALDEV;

			if (!physical &&
			    (fsid[0] == data_id || fsid[0] == system_id ||
			     (has_preboot && fsid[0] == preboot_id))) {
				if (has_preboot &&
				    (object & ~(u64)U32_MAX) == MACHO_PREBOOT_TAG) {
					fsid[0] = preboot_id;
					object &= U32_MAX;
					if (!object)
						return -ENOENT;
				} else if (has_preboot && fsid[0] == preboot_id) {
					if (object > U32_MAX)
						return -ENOENT;
				} else if (object == MACHO_GROUP_ROOT) {
					fsid[0] = system_id;
				} else if (object == (MACHO_GROUP_TAG | MACHO_GROUP_ROOT)) {
					fsid[0] = data_id;
					object = MACHO_GROUP_ROOT;
				} else if ((object & ~(u64)U32_MAX) == MACHO_GROUP_TAG) {
					fsid[0] = system_id;
					object &= U32_MAX;
					if (!object)
						return -ENOENT;
				} else if (object <= U32_MAX) {
					fsid[0] = data_id;
				} else {
					return -ENOENT;
				}
			} else if (physical && fsid[0] == system_id &&
				   (object & ~(u64)U32_MAX) == MACHO_GROUP_TAG) {
				object &= U32_MAX;
				if (!object)
					return -ENOENT;
			} else if (physical && has_preboot && fsid[0] == preboot_id &&
				   (object & ~(u64)U32_MAX) == MACHO_PREBOOT_TAG) {
				object &= U32_MAX;
				if (!object)
					return -ENOENT;
			}
		}
	}
	if (macho_mount_matches_fsid(&root, fsid)) {
		long ret;

		matched_fsid = true;
		ret = macho_fsgetpath_mount(&root, &root, object,
					    buffer, size, dest, kdest, options);
		if (ret >= 0 || ret == -EFAULT || ret == -ENOSPC)
			return ret;
		last_err = ret;
	} else {
		count = macho_visible_mounts(&paths, 256, NULL);
		if (count < 0)
			return count;
		for (int i = 0; i < count; i++) {
			long ret;

			if (paths[i].mnt == root.mnt ||
			    !macho_mount_matches_fsid(&paths[i], fsid))
				continue;
			matched_fsid = true;
			ret = macho_fsgetpath_mount(&paths[i], &root, object,
						    buffer, size, dest, kdest, options);
			if (ret >= 0 || ret == -EFAULT || ret == -ENOSPC) {
				for (int j = 0; j < count; j++)
					path_put(&paths[j]);
				kvfree(paths);
				return ret;
			}
			if (last_err == -ENOENT && ret != -ENOENT)
				last_err = ret;
		}
		for (int i = 0; i < count; i++)
			path_put(&paths[i]);
		kvfree(paths);
	}

	/* Fallback to open descriptors and dyld shared cache when dcache evicted a non-dir. */
	for (unsigned int fd = 0; ; fd++) {
		struct file *file __free(fput) = fget_task_next(current, &fd);
		long result;

		if (!file)
			break;
		result = macho_fsgetpath_file(file, &root, fsid, object,
					      buffer, size, dest, kdest, options);
		if (result != -EOPNOTSUPP)
			return result;
	}

	if (mm) {
		struct vm_area_struct *vma;
		unsigned long base = READ_ONCE(darwin_mm_ro(mm)->shared_cache);

		if (base) {
			if (mmap_read_lock_killable(mm))
				return -EINTR;
			vma = vma_lookup(mm, base);
			if (vma && vma->vm_start == base && !vma->vm_pgoff && vma->vm_file)
				cache = get_file(vma->vm_file);
			mmap_read_unlock(mm);
			if (cache) {
				long result = macho_fsgetpath_file(cache, &root, fsid,
								   object, buffer,
								   size, dest, kdest,
								   options);
				if (result != -EOPNOTSUPP)
					return result;
			}
		}
	}

	return matched_fsid ? last_err : -EOPNOTSUPP;
}

long macho_fsgetpath_kernel(u32 volfs_id, u64 object, char *out, size_t size)
{
	const u32 fsid[2] = { volfs_id, 0 };

	return macho_fsgetpath_common(fsid, object, 0, NULL, out, size);
}

long macho_fsgetpath_ext(char __user *dest, size_t size,
			 const u32 __user *volume, u64 object, u32 options)
{
	u32 fsid[2];

	if (options & ~(DARWIN_FSOPT_NOFIRMLINKPATH | DARWIN_FSOPT_RETURN_REALDEV))
		return -EINVAL;
	if (copy_from_user(fsid, volume, sizeof(fsid)))
		return -EFAULT;
	return macho_fsgetpath_common(fsid, object, options, dest, NULL, size);
}

long macho_fsgetpath(char __user *dest, size_t size, const u32 __user *volume,
		     u64 object)
{
	return macho_fsgetpath_ext(dest, size, volume, object, 0);
}

static int macho_stat_copy(const struct kstat *s, u32 flags, void __user *dest)
{
	struct macho_stat_result result = {};
	if (!macho_dev_encodable(s->dev) || !macho_dev_encodable(s->rdev) ||
	    s->nlink > U16_MAX || s->blksize > S32_MAX || s->blocks > S64_MAX)
		return -EOVERFLOW;

	result.device = macho_device_number(s->dev);
	result.special_device = macho_device_number(s->rdev);
	result.mode = s->mode;
	result.links = s->nlink;
	result.inode = s->ino;
	result.owner = from_kuid_munged(current_user_ns(), s->uid);
	result.group = from_kgid_munged(current_user_ns(), s->gid);
	result.access = s->atime;
	result.modify = s->mtime;
	result.change = s->ctime;
	if (s->result_mask & STATX_BTIME)
		result.birth = s->btime;
	result.size = s->size;
	result.blocks = s->blocks;
	result.block_size = s->blksize;
	result.flags = flags;

	return copy_to_user(dest, &result, sizeof(result)) ? -EFAULT : 0;
}

struct macho_legacy_stat_result {
	u32 device;
	u32 inode;
	u16 mode, links;
	u32 owner, group, special_device;
	struct timespec64 access, modify, change;
	s64 size, blocks;
	s32 block_size;
	u32 flags, generation;
	s32 reserved;
	u64 spare[2];
};

static_assert(sizeof(struct macho_legacy_stat_result) == 120);
static_assert(offsetof(struct macho_legacy_stat_result, access) == 24);
static_assert(offsetof(struct macho_legacy_stat_result, size) == 72);

static int macho_stat_legacy_copy(const struct kstat *s, u32 flags, void __user *dest)
{
	struct macho_legacy_stat_result result = {};

	if (!macho_dev_encodable(s->dev) || !macho_dev_encodable(s->rdev) ||
	    s->nlink > U16_MAX || s->blksize > S32_MAX || s->blocks > S64_MAX)
		return -EOVERFLOW;

	result.device = macho_device_number(s->dev);
	result.inode = (u32)s->ino;
	result.mode = s->mode;
	result.links = s->nlink;
	result.owner = from_kuid_munged(current_user_ns(), s->uid);
	result.group = from_kgid_munged(current_user_ns(), s->gid);
	result.special_device = macho_device_number(s->rdev);
	result.access = s->atime;
	result.modify = s->mtime;
	result.change = s->ctime;
	result.size = s->size;
	result.blocks = s->blocks;
	result.block_size = s->blksize;
	result.flags = flags;

	return copy_to_user(dest, &result, sizeof(result)) ? -EFAULT : 0;
}

int macho_stat_legacy_at(int dirfd, unsigned long subject, void __user *dest,
			 bool fd, bool follow, bool no_symlinks, bool real_dev,
			 bool beneath, bool unique)
{
	struct kstat stat;
	u32 flags;
	int error = macho_stat_lookup(dirfd, subject, &stat, fd, follow,
				      no_symlinks, real_dev, beneath, unique,
				      NULL, &flags);

	return error ?: macho_stat_legacy_copy(&stat, flags, dest);
}

int macho_stat_legacy(int dirfd, unsigned long subject, void __user *dest,
		      bool fd, bool follow, bool no_symlinks, bool real_dev)
{
	return macho_stat_legacy_at(dirfd, subject, dest, fd, follow,
				    no_symlinks, real_dev, false, false);
}

int macho_stat64_at(int dirfd, unsigned long subject, void __user *dest,
		    bool fd, bool follow, bool no_symlinks, bool real_dev,
		    bool beneath, bool unique)
{
	struct kstat stat;
	u32 flags;
	int error = macho_stat_lookup(dirfd, subject, &stat, fd, follow,
				      no_symlinks, real_dev, beneath, unique,
				      NULL, &flags);

	return error ?: macho_stat_copy(&stat, flags, dest);
}

int macho_stat64(int dirfd, unsigned long subject, void __user *dest,
		 bool fd, bool follow, bool no_symlinks, bool real_dev)
{
	return macho_stat64_at(dirfd, subject, dest, fd, follow,
			       no_symlinks, real_dev, false, false);
}

int macho_stat64_extended(unsigned long subject, void __user *dest,
			  void __user *security, u64 __user *security_size,
			  bool fd, bool follow)
{
	struct macho_stat_security acl;
	struct kstat stat;
	u64 size = 0;
	u32 flags;
	int error = macho_stat_lookup(AT_FDCWD, subject, &stat, fd, follow, false,
				      false, false, false,
				      security ? &acl : NULL, &flags);

	if (!error)
		error = macho_stat_copy(&stat, flags, dest);
	if (error || !security)
		return error;
	if ((acl.size && get_user(size, security_size)) || put_user(acl.size, security_size))
		return -EFAULT;
	if (acl.size && size >= acl.size && copy_to_user(security, acl.filesec, acl.size))
		return -EFAULT;
	return 0;
}

#define DARWIN_ATTR_FULLPATH		0x08000000U
#define DARWIN_ATTR_CMN_EXTENDED	0x20U
#define DARWIN_FSOPT_LIST_SNAPSHOT	0x40U
#define DARWIN_ATTR_RELPATH		0x04U
#define DARWIN_ATTR_PRIVATE_SIZE	0x08U
#define DARWIN_ATTR_LINK_ID		0x10U
#define DARWIN_ATTR_NOFIRMLINK_PATH	0x20U
#define DARWIN_ATTR_REAL_DEVICE		0x40U
#define DARWIN_ATTR_REAL_FSID		0x80U
#define DARWIN_ATTR_CLONE_ID		0x100U
#define DARWIN_ATTR_EXT_FLAGS		0x200U
#define DARWIN_ATTR_RECURSIVE_GENCOUNT	0x400U
#define DARWIN_ATTR_ATTRIBUTION_TAG	0x800U
#define DARWIN_ATTR_CLONE_REFCNT	0x1000U
#define DARWIN_ATTR_REPORT_FULLSIZE	0x4U
#define DARWIN_ATTR_PACK_INVALID	0x8U
#define DARWIN_ATTR_NAME			0x00000001U
#define DARWIN_ATTR_DEVICE		0x00000002U
#define DARWIN_ATTR_FSID		0x00000004U
#define DARWIN_ATTR_OBJECT_TYPE		0x00000008U
#define DARWIN_ATTR_OBJECT_TAG		0x00000010U
#define DARWIN_ATTR_OBJECT_ID		0x00000020U
#define DARWIN_ATTR_OBJPERMANENTID	0x00000040U
#define DARWIN_ATTR_PAROBJID		0x00000080U
#define DARWIN_ATTR_CREATE_TIME		0x00000200U
#define DARWIN_ATTR_MODIFY_TIME		0x00000400U
#define DARWIN_ATTR_CHANGE_TIME		0x00000800U
#define DARWIN_ATTR_ACCESS_TIME		0x00001000U
#define DARWIN_ATTR_BKUPTIME		0x00002000U
#define DARWIN_ATTR_OWNER_ID		0x00008000U
#define DARWIN_ATTR_GROUP_ID		0x00010000U
#define DARWIN_ATTR_ACCESS_MASK		0x00020000U
#define DARWIN_ATTR_GEN_COUNT		0x00080000U
#define DARWIN_ATTR_DOCUMENT_ID		0x00100000U
#define DARWIN_ATTR_USER_ACCESS		0x00200000U
#define DARWIN_ATTR_UUID			0x00800000U
#define DARWIN_ATTR_GROUP_UUID		0x01000000U
#define DARWIN_ATTR_FILE_ID		0x02000000U
#define DARWIN_ATTR_PARENT_ID		0x04000000U
#define DARWIN_ATTR_ADDED_TIME		0x10000000U
#define DARWIN_ATTR_ERROR		0x20000000U
#define DARWIN_ATTR_DATA_PROTECT_FLAGS	0x40000000U
#define DARWIN_ATTR_DIR_LINK_COUNT	0x00000001U
#define DARWIN_ATTR_DIR_ENTRY_COUNT	0x00000002U
#define DARWIN_ATTR_DIR_MOUNT_STATUS	0x00000004U
#define DARWIN_ATTR_DIR_ALLOC_SIZE	0x00000008U
#define DARWIN_ATTR_DIR_IO_BLOCK_SIZE	0x00000010U
#define DARWIN_ATTR_DIR_DATA_LENGTH	0x00000020U
#define DARWIN_ATTR_FILE_LINK_COUNT	0x00000001U
#define DARWIN_ATTR_FILE_TOTAL_SIZE	0x00000002U
#define DARWIN_ATTR_FILE_ALLOC_SIZE	0x00000004U
#define DARWIN_ATTR_FILE_IO_BLOCK_SIZE	0x00000008U
#define DARWIN_ATTR_FILE_CLUMPSIZE	0x00000010U
#define DARWIN_ATTR_FILE_DEV_TYPE	0x00000020U
#define DARWIN_ATTR_DATA_LENGTH		0x00000200U
#define DARWIN_ATTR_DATA_ALLOC_SIZE	0x00000400U
#define DARWIN_ATTR_RSRC_LENGTH		0x00001000U
#define DARWIN_ATTR_RSRC_ALLOC_SIZE	0x00002000U

static int macho_vnode_type(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:	return 1;
	case S_IFDIR:	return 2;
	case S_IFBLK:	return 3;
	case S_IFCHR:	return 4;
	case S_IFLNK:	return 5;
	case S_IFSOCK:	return 6;
	case S_IFIFO:	return 7;
	default:	return -EOPNOTSUPP;
	}
}

struct macho_vinfo_stat {
	u32 device;
	u16 mode, links;
	u64 inode;
	u32 owner, group;
	struct timespec64 access, modify, change, birth;
	s64 size, blocks;
	s32 block_size;
	u32 flags, generation, special_device;
	u64 spare[2];
};

struct macho_vnode_fdinfo {
	u32 open_flags, status;
	s64 offset;
	s32 fd_type;
	u32 guard_flags;
	struct macho_vinfo_stat stat;
	s32 vnode_type, pad;
	__kernel_fsid_t fsid;
};

static_assert(sizeof(struct macho_vinfo_stat) == 136);
static_assert(sizeof(struct macho_vnode_fdinfo) == MACHO_PROC_VNODE_FDINFO_SIZE);
static_assert(offsetof(struct macho_vnode_fdinfo, stat) == 24);
static_assert(offsetof(struct macho_vnode_fdinfo, fsid) == 168);

static u32 macho_proc_vnode_open_flags(const struct file *file)
{
	const unsigned int flags = READ_ONCE(file->f_flags);
	u32 result = 0;

	/* Darwin reports fileglob flags, with FREAD/FWRITE as independent bits. */
	if (file->f_mode & FMODE_READ)
		result |= 0x00000001;
	if (file->f_mode & FMODE_WRITE)
		result |= 0x00000002;
	if (flags & O_NONBLOCK)
		result |= 0x00000004;
	if (flags & O_APPEND)
		result |= 0x00000008;
	if (flags & FASYNC)
		result |= 0x00000040;
	if ((flags & O_SYNC) == O_SYNC)
		result |= 0x00000080;
	else if (flags & O_DSYNC)
		result |= 0x00400000;
	if (file->f_mode & FMODE_MACHO_EVTONLY)
		result |= 0x00008000;
	if (READ_ONCE(file->f_darwin_was_written))
		result |= 0x00010000; /* FWASWRITTEN */
	return result;
}

enum {
	MACHO_PROC_FP_SHARED = 1,
	MACHO_PROC_FP_CLEXEC = 2,
	MACHO_PROC_FP_GUARDED = 4,
	MACHO_PROC_FP_CLFORK = 8,
};

static int macho_proc_fill_vnode_fdinfo(struct file *file, bool cloexec, u32 guards,
					struct macho_vnode_fdinfo *result)
{
	const struct path *path = &file->f_path;
	struct kstatfs statfs;
	struct kstat stat;
	u32 flags;
	int type, error;

	error = macho_stat_path(path, &stat, NULL, &flags, false);
	if (error)
		return error;
	type = macho_vnode_type(stat.mode);
	if (type < 0)
		return type;
	error = vfs_statfs(path, &statfs);
	if (error)
		return error;
	if (!macho_dev_encodable(stat.dev) || !macho_dev_encodable(stat.rdev) ||
	    !macho_dev_encodable(path->mnt->mnt_sb->s_dev) ||
	    stat.nlink > U16_MAX || stat.blksize > S32_MAX || stat.blocks > S64_MAX)
		return -EOVERFLOW;

	result->open_flags = macho_proc_vnode_open_flags(file);
	/* Exclude the caller's reference. Other kernel file users are counted. */
	if (file_count(file) > 2)
		result->status |= MACHO_PROC_FP_SHARED;
	if (cloexec)
		result->status |= MACHO_PROC_FP_CLEXEC;
	if (guards) {
		/* dup_fd() drops guarded descriptors on fork. */
		result->status |= MACHO_PROC_FP_GUARDED | MACHO_PROC_FP_CLFORK;
		result->guard_flags = guards & (MACHO_GUARD_CLOSE | MACHO_GUARD_DUP |
					       MACHO_GUARD_SOCKET_IPC | MACHO_GUARD_FILEPORT);
	}
	result->offset = READ_ONCE(file->f_pos);
	result->fd_type = 1; /* PROX_FDTYPE_VNODE */
	result->stat.device = macho_device_number(stat.dev);
	result->stat.mode = stat.mode;
	result->stat.links = stat.nlink;
	result->stat.inode = stat.ino;
	result->stat.owner = from_kuid_munged(current_user_ns(), stat.uid);
	result->stat.group = from_kgid_munged(current_user_ns(), stat.gid);
	result->stat.access = stat.atime;
	result->stat.modify = stat.mtime;
	result->stat.change = stat.ctime;
	if (stat.result_mask & STATX_BTIME)
		result->stat.birth = stat.btime;
	result->stat.size = stat.size;
	result->stat.blocks = stat.blocks;
	result->stat.block_size = stat.blksize;
	result->stat.flags = flags;
	if (uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
		result->stat.generation = READ_ONCE(file_inode(file)->i_generation);
	result->stat.special_device = macho_device_number(stat.rdev);
	result->vnode_type = type;
	result->fsid = macho_filesystem_id(stat.dev, statfs.f_type);

	return 0;
}

int macho_proc_vnode_fdinfo(struct file *file, bool cloexec, u32 guards, void __user *buffer)
{
	struct macho_vnode_fdinfo result = {};
	int error = macho_proc_fill_vnode_fdinfo(file, cloexec, guards, &result);

	if (error)
		return error;
	if (copy_to_user(buffer, &result, sizeof(result)))
		return -EFAULT;
	return sizeof(result);
}

struct macho_vnode_info_path {
	struct macho_vinfo_stat stat;
	s32 vnode_type, pad;
	__kernel_fsid_t fsid;
	char path[1024];
};

static_assert(sizeof(struct macho_vnode_info_path) == MACHO_PROC_VNODE_PATH_SIZE);

int macho_proc_fill_vnode_path(const struct path *path, const struct path *root,
			       void *vip_out)
{
	struct macho_vnode_info_path *vip = vip_out;
	struct kstatfs statfs;
	struct kstat stat;
	char *name;
	size_t len;
	u32 flags = 0;
	int type, error;

	memset(vip, 0, sizeof(*vip));
	error = macho_stat_path(path, &stat, NULL, &flags, false);
	if (error)
		return error;
	type = macho_vnode_type(stat.mode);
	if (type < 0)
		return type;
	error = vfs_statfs(path, &statfs);
	if (error)
		return error;
	if (!macho_dev_encodable(stat.dev) || !macho_dev_encodable(stat.rdev) ||
	    !macho_dev_encodable(path->mnt->mnt_sb->s_dev) ||
	    stat.nlink > U16_MAX || stat.blksize > S32_MAX || stat.blocks > S64_MAX)
		return -EOVERFLOW;

	vip->stat.device = macho_device_number(stat.dev);
	vip->stat.mode = stat.mode;
	vip->stat.links = stat.nlink;
	vip->stat.inode = stat.ino;
	vip->stat.owner = from_kuid_munged(current_user_ns(), stat.uid);
	vip->stat.group = from_kgid_munged(current_user_ns(), stat.gid);
	vip->stat.access = stat.atime;
	vip->stat.modify = stat.mtime;
	vip->stat.change = stat.ctime;
	if (stat.result_mask & STATX_BTIME)
		vip->stat.birth = stat.btime;
	vip->stat.size = stat.size;
	vip->stat.blocks = stat.blocks;
	vip->stat.block_size = stat.blksize;
	vip->stat.flags = flags;
	if (uid_eq(current_euid(), make_kuid(current_user_ns(), 0)))
		vip->stat.generation = READ_ONCE(d_inode(path->dentry)->i_generation);
	vip->stat.special_device = macho_device_number(stat.rdev);
	vip->vnode_type = type;
	vip->fsid = macho_filesystem_id(stat.dev, statfs.f_type);

	name = root ? macho_path_from_root(path, root, vip->path, sizeof(vip->path)) :
		      macho_path_in_root(path, vip->path, sizeof(vip->path));
	if (!IS_ERR_OR_NULL(name)) {
		len = strlen(name) + 1;
		memmove(vip->path, name, len);
		memset(vip->path + len, 0, sizeof(vip->path) - len);
	} else {
		vip->path[0] = '\0';
	}
	return 0;
}

int macho_proc_vnode_fdpathinfo(struct file *file, bool cloexec, u32 guards,
				void __user *buffer)
{
	struct {
		struct macho_vnode_fdinfo info;
		char path[1024];
	} *result __free(kfree) = NULL;
	const struct path *path = &file->f_path;
	char *name;
	size_t len;
	int error;

	static_assert(sizeof(*result) == MACHO_PROC_VNODE_FILEPORTINFO_SIZE);
	result = kzalloc_obj(*result);
	if (!result)
		return -ENOMEM;
	error = macho_proc_fill_vnode_fdinfo(file, cloexec, guards, &result->info);
	if (error)
		return error;

	name = macho_path_in_root(path, result->path, sizeof(result->path));
	if (!IS_ERR_OR_NULL(name)) {
		len = strlen(name) + 1;
		memmove(result->path, name, len);
		memset(result->path + len, 0, sizeof(result->path) - len);
	}
	if (copy_to_user(buffer, result, sizeof(*result)))
		return -EFAULT;
	return sizeof(*result);
}

int macho_proc_vnode_fileportinfo(struct file *file, void __user *buffer)
{
	struct {
		struct macho_vnode_fdinfo info;
		char path[1024];
	} *result __free(kfree) = NULL;
	const struct path *path = &file->f_path;
	char *name;
	size_t len;
	int error;

	static_assert(sizeof(*result) == MACHO_PROC_VNODE_FILEPORTINFO_SIZE);
	result = kzalloc_obj(*result);
	if (!result)
		return -ENOMEM;
	error = macho_proc_fill_vnode_fdinfo(file, false, 0, &result->info);
	if (error)
		return error;

	name = macho_path_in_root(path, result->path, sizeof(result->path));
	if (IS_ERR(name))
		return PTR_ERR(name);
	len = strlen(name) + 1;
	memmove(result->path, name, len);
	memset(result->path + len, 0, sizeof(result->path) - len);

	if (copy_to_user(buffer, result, sizeof(*result)))
		return -EFAULT;
	return sizeof(*result);
}

/*
 * A Data mount lookup and a firmlink lookup can reach the same vnode.
 * Never strip a prefix alone. Resolve the candidate in the caller's root,
 * preserving the final symlink, and require the very same directory entry.
 */
static char *macho_firmlink_alias(const struct path *path, const struct path *root,
				  char *visible)
{
	struct path alias __free(path_put) = {};
	char *logical;
	size_t prefix_len;
	int error;

	if (IS_ERR(visible) || path->mnt == root->mnt)
		return visible;
	prefix_len = str_has_prefix(visible, "/System/Volumes/Data/");
	if (!prefix_len)
		return visible;

	logical = visible + prefix_len - 1;
	CLASS(filename_kernel, name)(logical);
	error = filename_lookup(AT_FDCWD, name, 0, &alias, root);
	if (d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	if (error || alias.mnt == root->mnt || alias.mnt == path->mnt ||
	    alias.dentry != path->dentry)
		return visible;
	return logical;
}

char *macho_logical_path(const struct path *path, char *buffer, size_t size)
{
	struct path root __free(path_put) = {};

	get_fs_root(current->fs, &root);
	return macho_firmlink_alias(path, &root, macho_path_from_root(path, &root, buffer, size));
}

/*
 * AUTO keeps the lookup spelling. Otherwise select the same volume as
 * statfs first. Only a verified firmlink may shorten its physical path.
 */
static char *macho_attr_fullpath(const struct path *path, char *buffer, size_t size,
				 unsigned long options)
{
	struct path root __free(path_put) = {};
	struct path volume __free(path_put) = {};
	struct path resolved __free(path_put) = {};
	struct path projected;
	char *scratch __free(kfree) = NULL;
	char *visible, *candidate;
	size_t length;
	int error;

	if (options & DARWIN_FSOPT_AUTOFIRMLINKPATH)
		return macho_path_in_root(path, buffer, size);

	get_fs_root(current->fs, &root);
	visible = macho_path_from_root(path, &root, buffer, size);
	if (IS_ERR(visible))
		return visible;
	if (path->mnt == root.mnt || !macho_volume_root(path, &root, &volume))
		return visible;
	if (volume.mnt == path->mnt)
		return options & DARWIN_FSOPT_NOFIRMLINKPATH ? visible :
			macho_firmlink_alias(path, &root, visible);
	if (!is_subdir(path->dentry, volume.dentry))
		return visible;
	scratch = kmalloc(size, GFP_KERNEL);
	if (!scratch)
		return ERR_PTR(-ENOMEM);
	projected.mnt = volume.mnt;
	projected.dentry = path->dentry;
	candidate = __d_path(&projected, &root, scratch, size);
	if (d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	if (IS_ERR_OR_NULL(candidate))
		return visible;

	/* Follow intermediate components, but preserve a final symlink's vnode. */
	CLASS(filename_kernel, name)(candidate);
	error = filename_lookup(AT_FDCWD, name, 0, &resolved, &root);
	if (d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	if (error || !path_equal(&resolved, &projected))
		return visible;
	if (!(options & DARWIN_FSOPT_NOFIRMLINKPATH)) {
		candidate = macho_firmlink_alias(&projected, &root, candidate);
		if (IS_ERR(candidate))
			return candidate;
	}
	length = strlen(candidate) + 1;
	memcpy(buffer + size - length, candidate, length);
	return buffer + size - length;
}

static char *macho_attr_relpath(const struct path *path, char *buffer, size_t size)
{
	struct path root __free(path_put) = {};
	struct path volume __free(path_put) = {};
	struct path projected, mnt_root;
	char *rel;

	if (path->mnt->mnt_flags & MNT_INTERNAL)
		return ERR_PTR(-EBADF);
	if (d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	get_fs_root(current->fs, &root);
	if (macho_volume_root(path, &root, &volume) &&
	    is_subdir(path->dentry, volume.dentry)) {
		projected.mnt = volume.mnt;
		projected.dentry = path->dentry;
		rel = __d_path(&projected, &volume, buffer, size);
		if (d_unlinked(path->dentry))
			return ERR_PTR(-ENOENT);
		if (!IS_ERR_OR_NULL(rel))
			return rel;
	}
	mnt_root.mnt = path->mnt;
	mnt_root.dentry = path->mnt->mnt_root;
	rel = __d_path(path, &mnt_root, buffer, size);
	if (!rel || d_unlinked(path->dentry))
		return ERR_PTR(-ENOENT);
	return rel;
}

#define DARWIN_FSOPT_PATH_OPTIONS \
	(DARWIN_FSOPT_NOFIRMLINKPATH | DARWIN_FSOPT_RETURN_REALDEV | \
	 DARWIN_FSOPT_NOFOLLOW_ANY | DARWIN_FSOPT_RESOLVE_BENEATH | \
	 DARWIN_FSOPT_UNIQUE | DARWIN_FSOPT_AUTOFIRMLINKPATH)

static int macho_getattrlist_lookup(int dirfd, const char __user *filename,
				    unsigned long options, struct path *path)
{
	unsigned int lookup = 0;
	int error;

	if (!(options & (DARWIN_ATTR_NOFOLLOW | DARWIN_FSOPT_NOFOLLOW_ANY)))
		lookup |= LOOKUP_FOLLOW;
	if (options & DARWIN_FSOPT_NOFOLLOW_ANY)
		lookup |= LOOKUP_NO_SYMLINKS;
	if (options & DARWIN_FSOPT_RESOLVE_BENEATH)
		lookup |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	CLASS(filename, name)(filename);
retry:
	error = filename_lookup(dirfd, name, lookup, path, NULL);
	if (error) {
		if (retry_estale(error, lookup)) {
			lookup |= LOOKUP_REVAL;
			goto retry;
		}
		return error;
	}
	/* Check only the resolved leaf. An existing fd does not resolve a name. */
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_TEST_EXISTENCE, path);
	if (!error && (options & DARWIN_FSOPT_UNIQUE))
		error = macho_check_path_unique(d_inode(path->dentry));
	if (error) {
		path_put(path);
		*path = (struct path){};
	}
	return error;
}

static int macho_getattr_fullpath(int dirfd, const char __user *filename,
				  void __user *dest, size_t size,
				  unsigned long options)
{
	struct {
		u32 length;
		s32 offset;
		u32 path_length;
		char path[DARWIN_MAXPATHLEN];
	} *result __free(kfree) = NULL;
	struct path path;
	char *name;
	size_t used;
	int err;

	/* No fork attributes are requested on this FULLPATH-only path. */
	if (options & ~(DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_REPORT_FULLSIZE |
			DARWIN_ATTR_CMN_EXTENDED | DARWIN_FSOPT_PATH_OPTIONS))
		return -EOPNOTSUPP;
	if (size < sizeof(result->length))
		return -ERANGE;
	err = macho_getattrlist_lookup(dirfd, filename, options, &path);
	if (err)
		return err;
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, &path);
	if (err)
		goto out;
	err = security_inode_getattr(&path);
	if (err)
		goto out;
	result = kmalloc_obj(*result, GFP_KERNEL);
	if (!result) {
		err = -ENOMEM;
		goto out;
	}
	name = macho_attr_fullpath(&path, result->path, sizeof(result->path), options);
	if (IS_ERR(name)) {
		err = PTR_ERR(name);
		goto out;
	}

	result->path_length = strlen(name) + 1;
	result->offset = offsetof(typeof(*result), path) - offsetof(typeof(*result), offset);
	memmove(result->path, name, result->path_length);
	used = ALIGN(result->path_length, sizeof(u32));
	memset(result->path + result->path_length, 0, used - result->path_length);
	used += offsetof(typeof(*result), path);
	result->length = options & DARWIN_ATTR_REPORT_FULLSIZE ? used : min(size, used);
	err = copy_to_user(dest, result, min(size, used)) ? -EFAULT : 0;
out:
	path_put(&path);
	return err;
}

static int macho_getattr_path_info(int dirfd, const char __user *filename,
				   void __user *dest, size_t size,
				   unsigned long options)
{
	struct {
		u32 length, object_type, access_mask;
		s32 offset;
		u32 path_length, link_count;
		char path[DARWIN_MAXPATHLEN];
	} *result __free(kfree) = NULL;
	const u32 stat_mask = STATX_TYPE | STATX_MODE | STATX_NLINK;
	struct path path __free(path_put) = {};
	char *name, *packed_path;
	struct kstat stat;
	size_t path_size, used;
	int err;

	if (options & ~(DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_REPORT_FULLSIZE |
			DARWIN_FSOPT_PATH_OPTIONS))
		return -EOPNOTSUPP;
	if (size < sizeof(result->length))
		return -ERANGE;
	err = macho_getattrlist_lookup(dirfd, filename, options, &path);
	if (err)
		return err;
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, &path);
	if (err)
		return err;
	err = vfs_getattr(&path, &stat, stat_mask, AT_STATX_SYNC_AS_STAT);
	if (err)
		return err;
	if ((stat.result_mask & (STATX_TYPE | STATX_MODE)) != (STATX_TYPE | STATX_MODE) ||
	    (!S_ISDIR(stat.mode) && !(stat.result_mask & STATX_NLINK)))
		return -EOPNOTSUPP;
	err = macho_vnode_type(stat.mode);
	if (err < 0)
		return err;
	result = kmalloc_obj(*result, GFP_KERNEL);
	if (!result)
		return -ENOMEM;
	result->object_type = err;
	/* XNU packs va_mode with the file type restored for ACCESSMASK. */
	result->access_mask = stat.mode;
	name = macho_attr_fullpath(&path, result->path, sizeof(result->path), options);
	if (IS_ERR(name))
		return PTR_ERR(name);

	/* XNU omits file attributes for directory vnodes. */
	if (S_ISDIR(stat.mode)) {
		packed_path = (char *)result + offsetof(typeof(*result), link_count);
	} else {
		result->link_count = stat.nlink;
		packed_path = result->path;
	}
	result->path_length = strlen(name) + 1;
	result->offset = packed_path - (char *)&result->offset;
	path_size = ALIGN(result->path_length, sizeof(u32));
	memmove(packed_path, name, result->path_length);
	memset(packed_path + result->path_length, 0, path_size - result->path_length);
	used = packed_path - (char *)result + path_size;
	result->length = options & DARWIN_ATTR_REPORT_FULLSIZE ? used : min(size, used);
	return copy_to_user(dest, result, min(size, used)) ? -EFAULT : 0;
}

int macho_get_attr_flags(const struct path *path, const struct macho_attrlist *attr,
			 void __user *dest, size_t size, unsigned long options)
{
	const unsigned long allowed = DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_REPORT_FULLSIZE |
				      DARWIN_ATTR_CMN_EXTENDED;
	u32 result[1 + DARWIN_ATTR_GROUPS + 1 + 2] = {};
	bool extended = options & DARWIN_ATTR_CMN_EXTENDED;
	bool returned = attr->common & DARWIN_ATTR_RETURNED;
	unsigned int next = 1;
	struct kstat stat;
	int error;

	if (options & ~allowed || attr->directory || attr->file ||
	    attr->common & ~(DARWIN_ATTR_RETURNED | DARWIN_ATTR_FLAGS) ||
	    (attr->fork && (!extended || attr->fork != DARWIN_ATTR_EXT_FLAGS)) ||
	    (!(attr->common & DARWIN_ATTR_FLAGS) && !attr->fork))
		return -EOPNOTSUPP;
	if (size < sizeof(result[0]))
		return -ERANGE;
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
	if (error)
		return error;
	if (returned) {
		result[next] = attr->common;
		next += DARWIN_ATTR_GROUPS;
	}
	if (attr->common & DARWIN_ATTR_FLAGS)
		error = macho_stat_path(path, &stat, NULL, &result[next++], false);
	else
		error = vfs_getattr(path, &stat, STATX_TYPE, AT_STATX_SYNC_AS_STAT);
	if (error)
		return error;
	/*
	 * Linux has no Darwin va_extflags provider. XNU packs a zero u64
	 * for this attribute when the caller did not request returned bits.
	 * A returned-attributes request omits the unavailable field.
	 */
	if (attr->fork && !returned)
		next += 2;
	result[0] = next * sizeof(u32);
	size = min_t(size_t, result[0], size);
	if (!(options & DARWIN_ATTR_REPORT_FULLSIZE))
		result[0] = size;
	return copy_to_user(dest, result, size) ? -EFAULT : 0;
}

struct macho_attr_reference {
	s32 offset;
	u32 length;
};

enum macho_attr_string {
	MACHO_ATTR_SCALAR,
	MACHO_ATTR_STRING_NAME,
	MACHO_ATTR_STRING_FULLPATH,
	MACHO_ATTR_STRING_RELPATH,
	MACHO_ATTR_STRING_NOFIRMLINK,
	MACHO_ATTR_SECURITY,
	MACHO_ATTR_STRING_COUNT,
};

struct macho_attr_values {
	u32 error;
	struct macho_attr_reference name;
	u32 device;
	__kernel_fsid_t fsid, real_fsid;
	u32 object_type, object_tag, object_id[2], par_object_id[2];
	struct timespec64 birth, modify, change, access, backup;
	u8 finder_info[32];
	u32 owner, group, mode, flags, generation, document_id, user_access;
	u64 file_id, parent_id;
	struct macho_attr_reference fullpath, relpath, nofirmlink_path;
	struct timespec64 added;
	u32 data_protection, directory_links, directory_entries, mount_status;
	u32 file_links, real_device;
	u32 io_block_size, clump_size, dev_type, clone_refcnt;
	s64 total_size, total_alloc_size, dir_alloc_size, dir_data_length, private_size;
	u64 data_length, data_alloc_size, rsrc_length, rsrc_alloc_size;
	u64 clone_id, ext_flags, recursive_gencount, attribution_tag;
	struct macho_attr_reference security;
	u8 owner_uuid[16], group_uuid[16];
};

struct macho_attr_result {
	u32 length, common, volume, directory, file, fork;
	u8 data[];
};

struct macho_attr_field {
	u32 bit, stat_mask;
	size_t offset, size;
	enum macho_attr_string string;
};

struct macho_attr_packer {
	struct macho_attr_values values;
	struct macho_stat_security security;
	u8 *next;
	u8 *references[MACHO_ATTR_STRING_COUNT];
	u32 stat_mask;
	bool pack_invalid;
	bool real_device;
};

static_assert(sizeof(struct timespec64) == 16);
static_assert(offsetof(struct macho_attr_result, data) == (1 + DARWIN_ATTR_GROUPS) * sizeof(u32));

#define DARWIN_ATTR_FIELD(bit, member, stat_mask) { \
	bit, stat_mask, offsetof(struct macho_attr_values, member), \
	sizeof_field(struct macho_attr_values, member) \
}
#define DARWIN_ATTR_STRING(attr, slot) { \
	.bit = attr, .size = sizeof(struct macho_attr_reference), .string = slot \
}

/* ERROR leads the common fields, independently of its bitmap position. */
static const struct macho_attr_field macho_attr_common_fields[] = {
	DARWIN_ATTR_FIELD(DARWIN_ATTR_ERROR, error, 0),
	DARWIN_ATTR_STRING(DARWIN_ATTR_NAME, MACHO_ATTR_STRING_NAME),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DEVICE, device, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FSID, fsid, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_OBJECT_TYPE, object_type, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_OBJECT_TAG, object_tag, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_OBJECT_ID, object_id, STATX_INO),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_OBJPERMANENTID, object_id, STATX_INO),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_PAROBJID, par_object_id, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_CREATE_TIME, birth, STATX_BTIME),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_MODIFY_TIME, modify, STATX_MTIME),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_CHANGE_TIME, change, STATX_CTIME),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_ACCESS_TIME, access, STATX_ATIME),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_BKUPTIME, backup, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FINDER_INFO, finder_info, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_OWNER_ID, owner, STATX_UID),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_GROUP_ID, group, STATX_GID),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_ACCESS_MASK, mode, STATX_TYPE | STATX_MODE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FLAGS, flags, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_GEN_COUNT, generation, STATX_CHANGE_COOKIE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DOCUMENT_ID, document_id, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_USER_ACCESS, user_access, 0),
	DARWIN_ATTR_STRING(DARWIN_ATTR_EXTENDED_SECURITY, MACHO_ATTR_SECURITY),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_UUID, owner_uuid, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_GROUP_UUID, group_uuid, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_ID, file_id, STATX_INO),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_PARENT_ID, parent_id, 0),
	DARWIN_ATTR_STRING(DARWIN_ATTR_FULLPATH, MACHO_ATTR_STRING_FULLPATH),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_ADDED_TIME, added, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DATA_PROTECT_FLAGS, data_protection, 0),
};

static const struct macho_attr_field macho_attr_directory_fields[] = {
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_LINK_COUNT, directory_links, STATX_TYPE | STATX_NLINK),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_ENTRY_COUNT, directory_entries, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_MOUNT_STATUS, mount_status, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_ALLOC_SIZE, dir_alloc_size, STATX_TYPE | STATX_BLOCKS),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_IO_BLOCK_SIZE, io_block_size, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DIR_DATA_LENGTH, dir_data_length, STATX_TYPE | STATX_SIZE),
};

static const struct macho_attr_field macho_attr_file_fields[] = {
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_LINK_COUNT, file_links, STATX_TYPE | STATX_NLINK),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_TOTAL_SIZE, total_size, STATX_TYPE | STATX_SIZE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_ALLOC_SIZE, total_alloc_size, STATX_TYPE | STATX_BLOCKS),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_IO_BLOCK_SIZE, io_block_size, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_CLUMPSIZE, clump_size, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_FILE_DEV_TYPE, dev_type, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DATA_LENGTH, data_length, STATX_TYPE | STATX_SIZE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_DATA_ALLOC_SIZE, data_alloc_size, STATX_TYPE | STATX_BLOCKS),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_RSRC_LENGTH, rsrc_length, STATX_TYPE),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_RSRC_ALLOC_SIZE, rsrc_alloc_size, STATX_TYPE),
};

static const struct macho_attr_field macho_attr_extended_fields[] = {
	DARWIN_ATTR_STRING(DARWIN_ATTR_RELPATH, MACHO_ATTR_STRING_RELPATH),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_PRIVATE_SIZE, private_size, 0),
	/* XNU falls back to the file ID when no separate link ID is available. */
	DARWIN_ATTR_FIELD(DARWIN_ATTR_LINK_ID, file_id, STATX_INO),
	DARWIN_ATTR_STRING(DARWIN_ATTR_NOFIRMLINK_PATH, MACHO_ATTR_STRING_NOFIRMLINK),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_REAL_DEVICE, real_device, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_REAL_FSID, real_fsid, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_CLONE_ID, clone_id, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_EXT_FLAGS, ext_flags, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_RECURSIVE_GENCOUNT, recursive_gencount, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_ATTRIBUTION_TAG, attribution_tag, 0),
	DARWIN_ATTR_FIELD(DARWIN_ATTR_CLONE_REFCNT, clone_refcnt, 0),
};

static bool macho_attr_group_supported(const struct macho_attr_field *fields, size_t count,
				       u32 requested)
{
	while (count-- && requested)
		requested &= ~fields++->bit;
	return !requested;
}

static void macho_attr_select_type(struct macho_attrlist *attr, const struct path *path)
{
	/* The other vnode-type group has no fields, even with PACK_INVALID. */
	if (d_is_dir(path->dentry))
		attr->file = 0;
	else
		attr->directory = 0;
}

static int macho_check_packed_attrs(const struct macho_attrlist *attr, unsigned long options)
{
	const unsigned long allowed = DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_REPORT_FULLSIZE |
				      DARWIN_ATTR_PACK_INVALID | DARWIN_ATTR_CMN_EXTENDED |
				      DARWIN_FSOPT_NOFIRMLINKPATH | DARWIN_FSOPT_RETURN_REALDEV |
				      DARWIN_FSOPT_AUTOFIRMLINKPATH;

	if ((options & DARWIN_FSOPT_AUTOFIRMLINKPATH) &&
	    (options & DARWIN_FSOPT_NOFIRMLINKPATH))
		return -EINVAL;
	if (!(options & DARWIN_ATTR_CMN_EXTENDED) &&
	    (attr->common & (DARWIN_ATTR_GEN_COUNT | DARWIN_ATTR_DOCUMENT_ID)))
		return -EINVAL;
	if (options & ~allowed ||
	    (!(options & DARWIN_ATTR_CMN_EXTENDED) && attr->fork) ||
	    !macho_attr_group_supported(macho_attr_common_fields, ARRAY_SIZE(macho_attr_common_fields),
					attr->common & ~DARWIN_ATTR_RETURNED) ||
	    !macho_attr_group_supported(macho_attr_directory_fields,
					ARRAY_SIZE(macho_attr_directory_fields), attr->directory) ||
	    !macho_attr_group_supported(macho_attr_file_fields, ARRAY_SIZE(macho_attr_file_fields),
					attr->file) ||
	    !macho_attr_group_supported(macho_attr_extended_fields,
					ARRAY_SIZE(macho_attr_extended_fields), attr->fork))
		return -EOPNOTSUPP;
	return 0;
}

static void macho_pack_attr_group(struct macho_attr_packer *pack,
				  const struct macho_attr_field *fields, size_t count,
				  u32 requested, u32 unavailable, u32 *returned)
{
	const u8 *values = (const u8 *)&pack->values;
	const struct macho_attr_field *field;

	for (field = fields; requested && field < fields + count; field++) {
		if (!(requested & field->bit))
			continue;
		requested &= ~field->bit;
		if (!(unavailable & field->bit) &&
		    (pack->stat_mask & field->stat_mask) == field->stat_mask) {
			if (field->string)
				pack->references[field->string] = pack->next;
			else
				memcpy(pack->next, values + field->offset, field->size);
			*returned |= field->bit;
		} else if (!pack->pack_invalid) {
			continue;
		} else {
			memset(pack->next, 0, field->size);
			if (field->string == MACHO_ATTR_SECURITY) {
				/* Reserve the native zero-length reference without returning the bit. */
				pack->references[field->string] = pack->next;
			}
		}
		pack->next += field->size;
	}
}

static size_t macho_pack_attr_string(u8 *fixed, u8 *tail, const char *value, size_t length)
{
	struct macho_attr_reference ref = { .offset = tail - fixed, .length = length + 1 };
	size_t aligned = ALIGN(ref.length, sizeof(u32));

	memmove(tail, value, length);
	memset(tail + length, 0, aligned - length);
	memcpy(fixed, &ref, sizeof(ref));
	return aligned;
}

/* A mounted filesystem's root dentry is named "/". Darwin reports the
 * component at which it is visible, including through stacked mounts.
 * Resolve against the caller's root so a passed fd cannot expose an
 * enclosing mountpoint above it.
 */
static int macho_pack_mount_name(const struct path *path, u8 *fixed, u8 *tail)
{
	struct path root __free(path_put) = {};
	const char *name;
	char *buffer;
	int length;

	get_fs_root(current->fs, &root);
	if (path_equal(path, &root))
		return macho_pack_attr_string(fixed, tail, "/", 1);
	buffer = __getname();
	if (!buffer)
		return -ENOMEM;
	name = macho_path_from_root(path, &root, buffer, PATH_MAX);
	if (IS_ERR(name)) {
		length = PTR_ERR(name);
	} else {
		if (name[1])
			name = kbasename(name);
		length = strlen(name);
		if (length > NAME_MAX)
			length = -EOPNOTSUPP;
		else
			length = macho_pack_attr_string(fixed, tail, name, length);
	}
	__putname(buffer);
	return length;
}

static int macho_pack_attr_name(const struct path *path, u8 *fixed, u8 *tail)
{
	struct name_snapshot name;
	int length = -EOPNOTSUPP;

	if (unlikely(path_mounted(path) || path->dentry == READ_ONCE(current->fs->root.dentry)))
		return macho_pack_mount_name(path, fixed, tail);
	take_dentry_name_snapshot(&name, path->dentry);
	if (name.name.len <= NAME_MAX)
		length = macho_pack_attr_string(fixed, tail, name.name.name, name.name.len);
	release_dentry_name_snapshot(&name);
	return length;
}

static u32 macho_attr_user_access(const struct path *path)
{
	struct mnt_idmap *idmap = mnt_idmap(path->mnt);
	struct inode *inode = d_inode(path->dentry);
	u32 access = 0;

	if (!inode_permission(idmap, inode, MAY_READ | MAY_ACCESS) &&
	    !macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_DATA, path))
		access |= MAY_READ;
	if ((!__mnt_is_readonly(path->mnt) || special_file(inode->i_mode)) &&
	    !inode_permission(idmap, inode, MAY_WRITE | MAY_ACCESS) &&
	    !macho_sandbox_check_path(MACHO_SB_OP_FILE_WRITE_DATA, path))
		access |= MAY_WRITE;
	if ((!S_ISREG(inode->i_mode) || !path_noexec(path)) &&
	    !inode_permission(idmap, inode, MAY_EXEC | MAY_ACCESS) &&
	    (!S_ISREG(inode->i_mode) ||
	     !macho_sandbox_check_path(MACHO_SB_OP_PROCESS_EXEC_ALL, path)))
		access |= MAY_EXEC;
	return access;
}

static bool macho_fast_statfs_type_frsize(const struct path *path, u32 *type, u64 *frsize)
{
	struct super_block *sb = path->mnt->mnt_sb;

	if (sb->s_magic != EXT4_SUPER_MAGIC && sb->s_magic != TMPFS_MAGIC)
		return false;
	if (security_sb_statfs(path->dentry))
		return false;
	*type = sb->s_magic;
	*frsize = sb->s_blocksize ?: PAGE_SIZE;
	return true;
}

struct macho_parent_cache {
	struct dentry *dir_dentry;
	u64 ino;
	bool valid;
};

static u64 macho_dir_entry_cookie(const struct inode *inode)
{
	u64 h;

	if (macho_recovery_verity_volume(inode->i_sb))
		return 1ULL;
	h = inode_peek_iversion_raw(inode);
	h ^= (u64)inode_get_mtime_sec(inode) * NSEC_PER_SEC +
	     inode_get_mtime_nsec(inode);
	h = rol64(h, 23) ^
	    ((u64)inode_get_ctime_sec(inode) * NSEC_PER_SEC +
	     inode_get_ctime_nsec(inode));
	return h ?: 1ULL;
}

static int macho_attr_rsrc(const struct path *path, u32 requested, struct macho_attr_values *values)
{
	struct inode *inode = d_inode(path->dentry);
	unsigned long magic = path->mnt->mnt_sb->s_magic;
	struct kstatfs statfs;
	ssize_t size;
	u64 block_size = 0;
	u32 fs_type;
	int error;

	if (!(requested & (DARWIN_ATTR_FILE_TOTAL_SIZE | DARWIN_ATTR_FILE_ALLOC_SIZE |
			   DARWIN_ATTR_RSRC_LENGTH | DARWIN_ATTR_RSRC_ALLOC_SIZE)))
		return 0;
	if (magic == MACHO_APFS_SUPER_MAGIC) {
		size = apfs_darwin_getxattr(inode,
					    "com.apple.ResourceFork",
					    NULL, 0, 0, true, false);
	} else if (magic == 0x482bUL || magic == 0x4244UL) {
		size = vfs_getxattr(mnt_idmap(path->mnt), path->dentry,
				    XATTR_MAC_OSX_PREFIX "com.apple.ResourceFork",
				    NULL, 0);
	} else {
		struct darwin_inode *di;
		u64 cookie;

		if (macho_inode_no_xattr(inode, true))
			return 0;
		cookie = macho_dir_entry_cookie(inode);
		di = darwin_inode(inode);
		if (di && READ_ONCE(di->rsrc_neg_cookie) == cookie)
			return 0;
		size = __vfs_getxattr(path->dentry, inode,
				      "user.darwin.com.apple.ResourceFork",
				      NULL, 0);
		if (size == -ENODATA) {
			di = darwin_inode_ensure(inode);
			if (di && macho_dir_entry_cookie(inode) == cookie)
				WRITE_ONCE(di->rsrc_neg_cookie, cookie);
			return 0;
		}
	}
	if (size == -ENODATA || size == -EOPNOTSUPP || size == -EACCES || size == -EPERM)
		return 0;
	if (size < 0)
		return size;
	values->rsrc_length = size;
	if (!size || !(requested & (DARWIN_ATTR_FILE_ALLOC_SIZE | DARWIN_ATTR_RSRC_ALLOC_SIZE)))
		return 0;
	if (!macho_fast_statfs_type_frsize(path, &fs_type, &block_size)) {
		error = vfs_statfs(path, &statfs);
		if (error)
			return error;
		block_size = statfs.f_frsize ?: 512;
	}
	values->rsrc_alloc_size = roundup((u64)size, block_size);
	return 0;
}

struct macho_dir_entry_counter {
	struct dir_context ctx;
	u32 count;
};

static bool macho_count_dir_actor(struct dir_context *ctx, const char *name,
				  int len, loff_t offset, u64 ino,
				  unsigned int type)
{
	struct macho_dir_entry_counter *c =
		container_of(ctx, struct macho_dir_entry_counter, ctx);

	if (!ino || (len == 1 && name[0] == '.') ||
	    (len == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (c->count < U32_MAX)
		c->count++;
	return true;
}

u32 macho_vnode_tag(const struct super_block *sb);
u32 macho_vnode_tag(const struct super_block *sb)
{
	switch (sb->s_magic) {
	case MSDOS_SUPER_MAGIC:
		return 4;  /* VT_MSDOSFS */
	case 0x66646573UL: /* FDESC_SUPER_MAGIC */
		return 7;  /* VT_FDESC */
	case ISOFS_SUPER_MAGIC:
		return 14; /* VT_ISOFS */
	case 0x482b:       /* HFSPLUS_SUPER_MAGIC */
	case 0x4244:       /* HFS_SUPER_MAGIC */
		return 16; /* VT_HFS */
	case DEVPTS_SUPER_MAGIC:
		return 18; /* VT_DEVFS */
	case UDF_SUPER_MAGIC:
		return 20; /* VT_UDF */
	case 0xff534d42UL: /* CIFS_SUPER_MAGIC */
	case 0xfe534d42UL: /* SMB2_SUPER_MAGIC */
		return 23; /* VT_CIFS */
	case 0x4253584eUL: /* APFS_NX_MAGIC */
		return 25; /* VT_APFS */
	default:
		if (!strcmp(sb->s_type->name, "devtmpfs"))
			return 18; /* VT_DEVFS */
		if (!strcmp(sb->s_type->name, "apfs"))
			return 25; /* VT_APFS */
		return 24; /* VT_OTHER */
	}
}

static int macho_count_dir_entries(const struct path *path, u32 *out)
{
	struct inode *inode = d_inode(path->dentry);
	u64 cookie;
	struct darwin_inode *di;
	struct macho_dir_entry_counter counter = {
		.ctx = { .actor = macho_count_dir_actor },
	};
	int open_flags = O_RDONLY | O_DIRECTORY;
	struct file *dir;
	int err;

	if (inode->i_sb->s_magic == MACHO_APFS_SUPER_MAGIC) {
		*out = apfs_dir_nchildren(inode);
		return 0;
	}
	cookie = macho_dir_entry_cookie(inode);
	di = darwin_inode(inode);

	if (di && READ_ONCE(di->dir_entry_cookie) == cookie) {
		*out = READ_ONCE(di->dir_entry_count);
		return 0;
	}
	if (inode_owner_or_capable(mnt_idmap(path->mnt), inode))
		open_flags |= O_NOATIME;
	dir = dentry_open(path, open_flags, current_cred());
	if (IS_ERR(dir) && (open_flags & O_NOATIME))
		dir = dentry_open(path, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	file_set_fsnotify_mode(dir, FMODE_NONOTIFY);
	err = iterate_dir(dir, &counter.ctx);
	fput(dir);
	if (err)
		return err;
	*out = counter.count;
	di = darwin_inode_ensure(inode);
	if (di && macho_dir_entry_cookie(inode) == cookie) {
		WRITE_ONCE(di->dir_entry_count, counter.count);
		smp_store_release(&di->dir_entry_cookie, cookie);
	}
	return 0;
}

static bool macho_attr_parent_id(const struct path *path, u64 *id)
{
	struct path root __free(path_put) = {};
	struct path parent __free(path_put) = {};
	struct kstat stat;

	get_fs_root(current->fs, &root);
	parent.mnt = mntget(path->mnt);
	/* A firmlink root's parent is above the bind, inside the caller's root. */
	if (path->dentry == path->mnt->mnt_root && path->dentry != path->mnt->mnt_sb->s_root &&
	    macho_platform_writable_data_path(path)) {
		struct dentry *mountpoint;

		parent.dentry = dget(path->dentry);
		if (!follow_up(&parent))
			return false;
		mountpoint = parent.dentry;
		parent.dentry = dget_parent(mountpoint);
		dput(mountpoint);
	} else {
		parent.dentry = dget_parent(path->dentry);
	}
	/* Check the parent against its own mount after crossing a firmlink. */
	if (!is_subdir(parent.dentry, parent.mnt->mnt_root) ||
	    !path_is_under(&parent, &root))
		return false;
	if (vfs_getattr(&parent, &stat, STATX_INO, AT_STATX_SYNC_AS_STAT) ||
	    !(stat.result_mask & STATX_INO))
		return false;
	if (sb_rdonly(parent.mnt->mnt_sb)) {
		bool preboot;
		dev_t group;

		macho_boot_volume_of(&parent, &group, &preboot);
		if (group)
			stat.ino = macho_system_file_id(stat.ino);
		else if (preboot)
			stat.ino = macho_preboot_file_id(stat.ino);
	}
	*id = stat.ino;
	return true;
}

static u32 macho_attr_stat_mask(const struct macho_attrlist *attr)
{
	u32 mask = STATX_TYPE | STATX_MODE | STATX_INO;

	if (attr->common & DARWIN_ATTR_CREATE_TIME)
		mask |= STATX_BTIME;
	if (attr->common & DARWIN_ATTR_MODIFY_TIME)
		mask |= STATX_MTIME;
	if (attr->common & DARWIN_ATTR_CHANGE_TIME)
		mask |= STATX_CTIME;
	if (attr->common & DARWIN_ATTR_ACCESS_TIME)
		mask |= STATX_ATIME;
	if (attr->common & DARWIN_ATTR_OWNER_ID)
		mask |= STATX_UID;
	if (attr->common & DARWIN_ATTR_GROUP_ID)
		mask |= STATX_GID;
	if (attr->common & DARWIN_ATTR_GEN_COUNT)
		mask |= STATX_CHANGE_COOKIE;
	if ((attr->directory & DARWIN_ATTR_DIR_LINK_COUNT) ||
	    (attr->file & DARWIN_ATTR_FILE_LINK_COUNT))
		mask |= STATX_NLINK;
	if ((attr->directory & DARWIN_ATTR_DIR_DATA_LENGTH) ||
	    (attr->file & (DARWIN_ATTR_FILE_TOTAL_SIZE | DARWIN_ATTR_DATA_LENGTH)))
		mask |= STATX_SIZE;
	if ((attr->directory & DARWIN_ATTR_DIR_ALLOC_SIZE) ||
	    (attr->file & (DARWIN_ATTR_FILE_ALLOC_SIZE | DARWIN_ATTR_DATA_ALLOC_SIZE)))
		mask |= STATX_BLOCKS;
	return mask;
}

static int macho_collect_attr_path(const struct path *path, const struct macho_attrlist *attr,
				   struct macho_attr_packer *pack, struct macho_attrlist *unavailable,
				   const struct macho_parent_cache *parent_cache)
{
	u32 stat_mask = macho_attr_stat_mask(attr);
	struct kstatfs statfs;
	struct kstat stat;
	bool is_dir;
	ssize_t length;
	int error;

	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
	if (error)
		return error;
	error = macho_stat_path_mask(path, &stat, stat_mask, NULL,
				     attr->common & DARWIN_ATTR_FLAGS ? &pack->values.flags : NULL);
	if (error)
		return error;
	if (attr->common & DARWIN_ATTR_EXTENDED_SECURITY) {
		error = macho_check_stat_security(path);
		if (error)
			return error;
		pack->security.size = macho_acl_export(d_inode(path->dentry),
						      pack->security.filesec);
		/* stat can synthesize a NOACL header; there is no ACL attribute to pack. */
		if (pack->security.size == MACHO_FILESEC_SIZE)
			unavailable->common &= ~DARWIN_ATTR_EXTENDED_SECURITY;
	}
	/* The legacy OBJID uses the backing inode even on a 64-bit volume. */
	if (stat.ino <= U32_MAX) {
		pack->values.object_id[0] = stat.ino;
		pack->values.object_id[1] = READ_ONCE(d_inode(path->dentry)->i_generation);
	} else {
		unavailable->common |= DARWIN_ATTR_OBJECT_ID | DARWIN_ATTR_OBJPERMANENTID;
	}
	macho_group_stat(path, &stat, pack->real_device);
	if (!macho_dev_encodable(stat.dev))
		unavailable->common |= DARWIN_ATTR_FSID;
	if ((attr->common & DARWIN_ATTR_FSID) && !(unavailable->common & DARWIN_ATTR_FSID)) {
		u32 fs_type;
		u64 frsize;

		if (macho_fast_statfs_type_frsize(path, &fs_type, &frsize)) {
			pack->values.fsid = macho_filesystem_id(stat.dev, fs_type);
		} else {
			error = vfs_statfs(path, &statfs);
			if (error)
				return error;
			pack->values.fsid = macho_filesystem_id(stat.dev, statfs.f_type);
		}
	}
	if (attr->common & DARWIN_ATTR_FINDER_INFO) {
		unsigned long magic = path->mnt->mnt_sb->s_magic;
		bool is_osx_fs = (magic == MACHO_APFS_SUPER_MAGIC ||
				  magic == 0x482bUL || magic == 0x4244UL);
		const char *fi_name = is_osx_fs ?
				      (XATTR_MAC_OSX_PREFIX "com.apple.FinderInfo") :
				      MACHO_FINDER_INFO_XATTR;

		if (!is_osx_fs &&
		    macho_inode_no_xattr(d_inode(path->dentry), true)) {
			length = -ENODATA;
		} else {
			length = vfs_getxattr(mnt_idmap(path->mnt), path->dentry,
					      fi_name, pack->values.finder_info,
					      sizeof(pack->values.finder_info));
		}
		if (length < 0 && length != -ENODATA && length != -EOPNOTSUPP &&
		    length != -ERANGE && length != -EACCES && length != -EPERM)
			return length;
		if (length != sizeof(pack->values.finder_info))
			unavailable->common |= DARWIN_ATTR_FINDER_INFO;
		else if (magic == HFSPLUS_SUPER_MAGIC)
			macho_hfs_finder_export(stat.mode, pack->values.finder_info);
		else if (magic == 0x4244UL && !memchr_inv(pack->values.finder_info, 0,
							 sizeof(pack->values.finder_info)))
			unavailable->common |= DARWIN_ATTR_FINDER_INFO;
	}
	if (attr->common & DARWIN_ATTR_USER_ACCESS)
		pack->values.user_access = macho_attr_user_access(path);
	is_dir = S_ISDIR(stat.mode);
	/* DIR_NONE is the actual policy of an unencrypted ext4/tmpfs directory.
	 * This does not advertise content-protection support or a file class.
	 */
	if (is_dir && !IS_ENCRYPTED(d_inode(path->dentry)) &&
	    (path->mnt->mnt_sb->s_magic == EXT4_SUPER_MAGIC ||
	     path->mnt->mnt_sb->s_magic == TMPFS_MAGIC))
		unavailable->common &= ~DARWIN_ATTR_DATA_PROTECT_FLAGS;
	if ((stat.result_mask & STATX_TYPE) && !is_dir) {
		error = macho_attr_rsrc(path, attr->file, &pack->values);
		if (error)
			return error;
	}

	pack->stat_mask = stat.result_mask;
	if (macho_dev_encodable(stat.dev))
		pack->values.device = macho_device_number(stat.dev);
	else
		unavailable->common |= DARWIN_ATTR_DEVICE;
	error = macho_vnode_type(stat.mode);
	if (error >= 0)
		pack->values.object_type = error;
	else
		unavailable->common |= DARWIN_ATTR_OBJECT_TYPE;
	if (attr->common & DARWIN_ATTR_OBJECT_TAG)
		pack->values.object_tag = macho_vnode_tag(path->mnt->mnt_sb);
	pack->values.file_id = stat.ino;
	if (attr->common & (DARWIN_ATTR_PARENT_ID | DARWIN_ATTR_PAROBJID)) {
		if (parent_cache &&
		    READ_ONCE(path->dentry->d_parent) == parent_cache->dir_dentry) {
			if (parent_cache->valid)
				pack->values.parent_id = parent_cache->ino;
			else
				unavailable->common |= DARWIN_ATTR_PARENT_ID |
						       DARWIN_ATTR_PAROBJID;
		} else if (!macho_attr_parent_id(path, &pack->values.parent_id)) {
			unavailable->common |= DARWIN_ATTR_PARENT_ID |
					       DARWIN_ATTR_PAROBJID;
		} else if (path->dentry == path->mnt->mnt_sb->s_root) {
			pack->values.parent_id = stat.ino;
		}
		if (!(unavailable->common & DARWIN_ATTR_PAROBJID)) {
			if (pack->values.parent_id <= U32_MAX) {
				pack->values.par_object_id[0] = (u32)pack->values.parent_id;
				pack->values.par_object_id[1] = 0;
			} else {
				unavailable->common |= DARWIN_ATTR_PAROBJID;
			}
		}
	}
	pack->values.birth = stat.btime;
	pack->values.modify = stat.mtime;
	pack->values.change = stat.ctime;
	pack->values.access = stat.atime;
	if (attr->common & DARWIN_ATTR_OWNER_ID)
		pack->values.owner = from_kuid_munged(current_user_ns(), stat.uid);
	if (attr->common & DARWIN_ATTR_GROUP_ID)
		pack->values.group = from_kgid_munged(current_user_ns(), stat.gid);
	pack->values.mode = stat.mode;
	/* The write counter is distinct from the inode generation in OBJID. */
	pack->values.generation = stat.change_cookie;
	pack->values.directory_links = stat.nlink;
	if (is_dir && (attr->directory & DARWIN_ATTR_DIR_ENTRY_COUNT)) {
		error = macho_count_dir_entries(path, &pack->values.directory_entries);
		if (error)
			unavailable->directory |= DARWIN_ATTR_DIR_ENTRY_COUNT;
	}
	if (attr->directory & DARWIN_ATTR_DIR_MOUNT_STATUS) {
		bool mounted = path->dentry == path->mnt->mnt_root;

		/* Bind-mounted Data subtrees are directories in the logical tree. */
		if (mounted && path->dentry != path->mnt->mnt_sb->s_root &&
		    macho_platform_writable_data_path(path))
			mounted = false;
		pack->values.mount_status = mounted || path_is_mountpoint(path);
	}
	if ((attr->directory & DARWIN_ATTR_DIR_ALLOC_SIZE) &&
	    check_shl_overflow((s64)stat.blocks, 9, &pack->values.dir_alloc_size))
		return -EOVERFLOW;
	pack->values.io_block_size = stat.blksize ?: PAGE_SIZE;
	pack->values.clump_size = pack->values.io_block_size;
	pack->values.dir_data_length = stat.size;
	pack->values.file_links = stat.nlink;
	if ((attr->file & DARWIN_ATTR_FILE_TOTAL_SIZE) && (stat.result_mask & STATX_SIZE) &&
	    check_add_overflow(stat.size, (s64)pack->values.rsrc_length, &pack->values.total_size))
		return -EOVERFLOW;
	pack->values.data_length = stat.size;
	pack->values.data_alloc_size = stat.blocks << 9;
	if ((attr->file & DARWIN_ATTR_FILE_ALLOC_SIZE) && (stat.result_mask & STATX_BLOCKS) &&
	    (pack->values.data_alloc_size > S64_MAX ||
	     pack->values.rsrc_alloc_size > S64_MAX ||
	     check_add_overflow((s64)pack->values.data_alloc_size,
				(s64)pack->values.rsrc_alloc_size,
				&pack->values.total_alloc_size)))
		return -EOVERFLOW;
	if (S_ISCHR(stat.mode) || S_ISBLK(stat.mode)) {
		if (macho_dev_encodable(stat.rdev))
			pack->values.dev_type = macho_device_number(stat.rdev);
		else
			unavailable->file |= DARWIN_ATTR_FILE_DEV_TYPE;
	}
	if (macho_dev_encodable(path->mnt->mnt_sb->s_dev)) {
		pack->values.real_device = macho_device_number(path->mnt->mnt_sb->s_dev);
		if (attr->fork & DARWIN_ATTR_REAL_FSID) {
			u32 fs_type;
			u64 frsize;

			if (macho_fast_statfs_type_frsize(path, &fs_type, &frsize)) {
				pack->values.real_fsid =
					macho_filesystem_id(path->mnt->mnt_sb->s_dev, fs_type);
			} else {
				error = vfs_statfs(path, &statfs);
				if (error)
					return error;
				pack->values.real_fsid =
					macho_filesystem_id(path->mnt->mnt_sb->s_dev,
							    statfs.f_type);
			}
		}
	} else {
		unavailable->fork |= DARWIN_ATTR_REAL_DEVICE | DARWIN_ATTR_REAL_FSID;
	}
	return 0;
}

static noinline struct macho_attr_result *
macho_pack_attr_path(const struct path *path, const struct qstr *name,
		     const struct macho_attrlist *attr, unsigned long options,
		     void *scratch, size_t scratch_len,
		     const struct macho_parent_cache *parent_cache)
{
	struct macho_attrlist selected = *attr;
	struct macho_attrlist unavailable = {
		/* Advertise extended security only when the inode has a Darwin ACL. */
		.common = DARWIN_ATTR_DOCUMENT_ID | DARWIN_ATTR_ADDED_TIME |
			  DARWIN_ATTR_DATA_PROTECT_FLAGS | DARWIN_ATTR_EXTENDED_SECURITY |
			  DARWIN_ATTR_UUID | DARWIN_ATTR_GROUP_UUID,
		.fork = DARWIN_ATTR_PRIVATE_SIZE | DARWIN_ATTR_CLONE_ID |
			DARWIN_ATTR_EXT_FLAGS | DARWIN_ATTR_RECURSIVE_GENCOUNT |
			DARWIN_ATTR_ATTRIBUTION_TAG | DARWIN_ATTR_CLONE_REFCNT,
	};
	struct macho_attr_result *allocated __free(kfree) = NULL;
	struct macho_attr_result *result;
	struct macho_attr_packer pack = {
		.pack_invalid = options & DARWIN_ATTR_PACK_INVALID,
		.real_device = options & DARWIN_FSOPT_RETURN_REALDEV,
	};
	size_t capacity = sizeof(pack.values), packed_size;
	char *fullpath;
	u8 *reference;
	int error;

	macho_attr_select_type(&selected, path);
	attr = &selected;
	/* Success with returned bits omits ERROR in the compact layout. */
	if (!pack.pack_invalid)
		unavailable.common |= DARWIN_ATTR_ERROR;
	error = macho_collect_attr_path(path, attr, &pack, &unavailable, parent_cache);
	if (error) {
		if (!name)
			return ERR_PTR(error);
		/* Like XNU bulk records, preserve NAME and the entry's error. */
		unavailable.common = ~(DARWIN_ATTR_NAME | DARWIN_ATTR_ERROR);
		unavailable.directory = U32_MAX;
		unavailable.file = U32_MAX;
		unavailable.fork = U32_MAX;
		pack.values.error = error == -EOPNOTSUPP ? 45 : macho_errno(error);
	}
	if (attr->common & DARWIN_ATTR_NAME)
		capacity += ALIGN(NAME_MAX + 1, sizeof(u32));
	if (attr->common & DARWIN_ATTR_FULLPATH)
		capacity += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (attr->fork & DARWIN_ATTR_RELPATH)
		capacity += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (attr->fork & DARWIN_ATTR_NOFIRMLINK_PATH)
		capacity += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (!(unavailable.common & DARWIN_ATTR_EXTENDED_SECURITY))
		capacity += pack.security.size;
	packed_size = ALIGN(struct_size(result, data, capacity), sizeof(u64));
	if (scratch && packed_size <= scratch_len) {
		result = scratch;
	} else {
		allocated = kzalloc(packed_size, GFP_KERNEL);
		if (!allocated)
			return ERR_PTR(-ENOMEM);
		result = allocated;
	}
	*result = (struct macho_attr_result){ .common = DARWIN_ATTR_RETURNED };
	pack.next = result->data;

	macho_pack_attr_group(&pack, macho_attr_common_fields, ARRAY_SIZE(macho_attr_common_fields),
			      attr->common & ~DARWIN_ATTR_RETURNED, unavailable.common, &result->common);
	macho_pack_attr_group(&pack, macho_attr_directory_fields, ARRAY_SIZE(macho_attr_directory_fields),
			      attr->directory, unavailable.directory, &result->directory);
	macho_pack_attr_group(&pack, macho_attr_file_fields, ARRAY_SIZE(macho_attr_file_fields),
			      attr->file, unavailable.file, &result->file);
	macho_pack_attr_group(&pack, macho_attr_extended_fields, ARRAY_SIZE(macho_attr_extended_fields),
			      attr->fork, unavailable.fork, &result->fork);

	/* XNU sizes the fixed area for the requested ACL even when its bit
	 * is omitted from the compact returned bitmap.
	 */
	if (!pack.pack_invalid && (attr->common & unavailable.common & DARWIN_ATTR_EXTENDED_SECURITY))
		pack.next += sizeof(struct macho_attr_reference);

	reference = pack.references[MACHO_ATTR_STRING_NAME];
	if (reference) {
		if (name) {
			pack.next += macho_pack_attr_string(reference, pack.next, name->name, name->len);
		} else {
			error = macho_pack_attr_name(path, reference, pack.next);
			if (error < 0)
				return ERR_PTR(error);
			pack.next += error;
		}
	}
	reference = pack.references[MACHO_ATTR_SECURITY];
	if (reference) {
		struct macho_attr_reference acl = { .offset = pack.next - reference };

		if (result->common & DARWIN_ATTR_EXTENDED_SECURITY)
			acl.length = pack.security.size;
		memcpy(reference, &acl, sizeof(acl));
		memcpy(pack.next, pack.security.filesec, acl.length);
		pack.next += acl.length;
	}
	reference = pack.references[MACHO_ATTR_STRING_FULLPATH];
	if (reference) {
		fullpath = macho_attr_fullpath(path, (char *)pack.next, DARWIN_MAXPATHLEN,
					       options);
		if (IS_ERR(fullpath))
			return ERR_CAST(fullpath);
		pack.next += macho_pack_attr_string(reference, pack.next, fullpath, strlen(fullpath));
	}
	reference = pack.references[MACHO_ATTR_STRING_RELPATH];
	if (reference) {
		char *relpath = macho_attr_relpath(path, (char *)pack.next, DARWIN_MAXPATHLEN);

		if (IS_ERR(relpath))
			return ERR_CAST(relpath);
		pack.next += macho_pack_attr_string(reference, pack.next, relpath, strlen(relpath));
	}
	reference = pack.references[MACHO_ATTR_STRING_NOFIRMLINK];
	if (reference) {
		fullpath = macho_attr_fullpath(path, (char *)pack.next, DARWIN_MAXPATHLEN,
					       DARWIN_FSOPT_NOFIRMLINKPATH);
		if (IS_ERR(fullpath))
			return ERR_CAST(fullpath);
		pack.next += macho_pack_attr_string(reference, pack.next, fullpath, strlen(fullpath));
	}
	result->length = pack.next - (u8 *)result;
	memset(pack.next, 0, ALIGN(result->length, sizeof(u64)) - result->length);
	allocated = NULL;
	return result;
}

int macho_getattr_packed_path(const struct path *path, const struct macho_attrlist *attr,
			      void __user *dest, size_t size, unsigned long options)
{
	bool returned = attr->common & DARWIN_ATTR_RETURNED;
	u64 scratch[640 / sizeof(u64)];
	struct macho_attrlist selected = *attr;
	struct macho_attr_result *result;
	int error;

	/* Preserve the fixed layout for standalone BSD and extended flags. */
	if (!attr->directory && !attr->file &&
	    !(attr->common & ~(DARWIN_ATTR_RETURNED | DARWIN_ATTR_FLAGS)) &&
	    ((attr->common & DARWIN_ATTR_FLAGS) || attr->fork == DARWIN_ATTR_EXT_FLAGS) &&
	    (!attr->fork || attr->fork == DARWIN_ATTR_EXT_FLAGS) &&
	    !(options & DARWIN_ATTR_PACK_INVALID))
		return macho_get_attr_flags(path, attr, dest, size, options);

	if (!returned && (options & DARWIN_ATTR_PACK_INVALID))
		return -EINVAL;
	if (size < sizeof(result->length))
		return -ERANGE;
	macho_attr_select_type(&selected, path);
	attr = &selected;
	error = macho_check_packed_attrs(attr, options);
	if (error)
		return error;
	/* Ordinary records have fixed requested fields, without a returned bitmap. */
	result = macho_pack_attr_path(path, NULL, attr,
				      returned ? options : options | DARWIN_ATTR_PACK_INVALID,
				      scratch, sizeof(scratch), NULL);
	if (IS_ERR(result))
		return PTR_ERR(result);
	if (!returned) {
		/* Unsupported values must not become zero-valued metadata. */
		if ((attr->common & ~result->common & ~DARWIN_ATTR_EXTENDED_SECURITY) ||
		    (attr->directory & ~result->directory) ||
		    (attr->file & ~result->file) || (attr->fork & ~result->fork)) {
			if ((void *)result != scratch)
				kfree(result);
			return -EOPNOTSUPP;
		}
		memmove((u8 *)result + sizeof(result->length), result->data,
			result->length - sizeof(*result));
		result->length -= sizeof(*result) - sizeof(result->length);
		/* Attribute references stay relative to their own relocated fields. */
	}
	size = min_t(size_t, size, result->length);
	if (!(options & DARWIN_ATTR_REPORT_FULLSIZE))
		result->length = size;
	error = copy_to_user(dest, result, size) ? -EFAULT : 0;
	if ((void *)result != scratch)
		kfree(result);
	return error;
}

static int macho_getattr_packed(int dirfd, const char __user *filename,
				const struct macho_attrlist *attr,
				void __user *dest, size_t size,
				unsigned long options)
{
	unsigned long pack_options = options & ~DARWIN_FSOPT_PATH_OPTIONS;
	struct path path __free(path_put) = {};
	int error;

	/* Lookup consumes traversal flags. Identity and path modes affect packing. */
	pack_options |= options & DARWIN_FSOPT_RETURN_REALDEV;
	if (attr->common & DARWIN_ATTR_FULLPATH)
		pack_options |= options & (DARWIN_FSOPT_NOFIRMLINKPATH |
					   DARWIN_FSOPT_AUTOFIRMLINKPATH);
	if (!(attr->common & DARWIN_ATTR_RETURNED) &&
	    (pack_options & DARWIN_ATTR_PACK_INVALID))
		return -EINVAL;
	if (size < sizeof(u32))
		return -ERANGE;
	error = macho_getattrlist_lookup(dirfd, filename, options, &path);
	return error ?: macho_getattr_packed_path(&path, attr, dest, size, pack_options);
}

struct macho_bulk_entry {
	loff_t offset;
	u16 name_off;
	u16 length;
};

#define MACHO_BULK_SCRATCH_SIZE \
	ALIGN(offsetof(struct macho_attr_result, data) + \
	      sizeof(struct macho_attr_values) + \
	      ALIGN(NAME_MAX + 1, sizeof(u32)) + \
	      MACHO_FILESEC_SIZE, sizeof(u64))

#define MACHO_BULK_BATCH_SIZE SZ_4K
#define MACHO_BULK_NAMES_SIZE 2048

struct macho_bulk_reader {
	struct dir_context ctx;
	unsigned int count;
	unsigned int names_used;
	int error;
	u64 scratch[MACHO_BULK_SCRATCH_SIZE / sizeof(u64)];
	u64 batch[MACHO_BULK_BATCH_SIZE / sizeof(u64)];
	struct macho_bulk_entry entries[32];
	char names[MACHO_BULK_NAMES_SIZE];
};
static_assert(sizeof(struct macho_bulk_reader) <= SZ_8K);

static size_t macho_bulk_entry_max_size(const struct macho_attrlist *attr)
{
	size_t cap = sizeof(struct macho_attr_values);

	if (attr->common & DARWIN_ATTR_NAME)
		cap += ALIGN(NAME_MAX + 1, sizeof(u32));
	if (attr->common & DARWIN_ATTR_FULLPATH)
		cap += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (attr->fork & DARWIN_ATTR_RELPATH)
		cap += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (attr->fork & DARWIN_ATTR_NOFIRMLINK_PATH)
		cap += ALIGN(DARWIN_MAXPATHLEN, sizeof(u32));
	if (attr->common & DARWIN_ATTR_EXTENDED_SECURITY)
		cap += MACHO_FILESEC_SIZE;
	return ALIGN(offsetof(struct macho_attr_result, data) + cap, sizeof(u64));
}

static bool macho_bulk_collect(struct dir_context *ctx, const char *name, int len,
			       loff_t offset, u64 ino, unsigned int type)
{
	struct macho_bulk_reader *reader = container_of(ctx, struct macho_bulk_reader, ctx);
	struct macho_bulk_entry *entry;

	if (!ino || (len == 1 && name[0] == '.') ||
	    (len == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (reader->count == ARRAY_SIZE(reader->entries))
		return false;
	if (len <= 0 || len > NAME_MAX || memchr(name, '/', len) || memchr(name, '\0', len)) {
		reader->error = -EIO;
		return false;
	}
	if (reader->names_used + len + 1 > sizeof(reader->names))
		return false;
	entry = &reader->entries[reader->count++];
	entry->offset = offset;
	entry->name_off = reader->names_used;
	entry->length = len;
	memcpy(&reader->names[reader->names_used], name, len);
	reader->names[reader->names_used + len] = '\0';
	reader->names_used += len + 1;
	return true;
}

static struct dentry *macho_bulk_lookup_child(struct file *dir, struct qstr *name)
{
	struct dentry *parent = dir->f_path.dentry;

	if (likely(!(parent->d_flags & (DCACHE_OP_HASH | DCACHE_OP_COMPARE)))) {
		struct dentry *dentry;

		name->hash = full_name_hash(parent, name->name, name->len);
		dentry = d_lookup(parent, name);
		if (dentry) {
			/* Pair with smp_store_release() in __d_set_inode_and_type(). */
			if (likely(!d_flags_negative(smp_load_acquire(&dentry->d_flags)) &&
				   !(dentry->d_flags & DCACHE_OP_REVALIDATE)))
				return dentry;
			dput(dentry);
		}
	}
	return lookup_noperm_positive_unlocked(name, parent);
}

static int macho_bulk_pack_entry(struct file *dir, const char *entry_name,
				 unsigned int entry_len,
				 const struct macho_attrlist *attr, size_t remaining,
				 unsigned long options, void *scratch, size_t scratch_len,
				 const struct macho_parent_cache *parent_cache,
				 struct macho_attr_result **out)
{
	struct qstr name = QSTR_INIT(entry_name, entry_len);
	struct path path = { .mnt = dir->f_path.mnt };
	struct macho_attr_result *result;
	int length;

	/* Avoid crossing a mount or following a symlink at the child's name. */
	path.dentry = macho_bulk_lookup_child(dir, &name);
	if (IS_ERR(path.dentry)) {
		int error = PTR_ERR(path.dentry);
		*out = NULL;
		return error == -ENOENT || error == -ESTALE ? 0 : error;
	}
	result = macho_pack_attr_path(&path, &name, attr, options, scratch, scratch_len,
				      parent_cache);
	dput(path.dentry);
	if (IS_ERR(result)) {
		*out = NULL;
		return PTR_ERR(result);
	}
	length = -ERANGE;
	if (result->length <= remaining) {
		size_t aligned = ALIGN(result->length, sizeof(u64));

		/* XNU allows an unaligned final record when only its data fits. */
		if (aligned <= remaining)
			result->length = aligned;
		length = result->length;
		*out = result;
		return length;
	}
	if ((void *)result != scratch)
		kfree(result);
	*out = NULL;
	return length;
}

long macho_getattrlistbulk(unsigned int fd, const void __user *attrs, char __user *dest,
			  size_t size, unsigned long options)
{
	const u32 required = DARWIN_ATTR_RETURNED | DARWIN_ATTR_NAME;
	struct macho_bulk_reader *reader __free(kfree) = NULL;
	struct macho_attrlist attr;
	CLASS(fd_pos, f)(fd);
	struct file *dir = fd_file(f);
	int error, count = 0;

	if (!dir || !(dir->f_mode & FMODE_READ))
		return -EBADF;
	if (options & DARWIN_FSOPT_LIST_SNAPSHOT) {
		/* A snapshot directory belongs to the filesystem root, including
		 * when its descriptor was opened through a bind mount.
		 */
		if (dir->f_path.dentry != file_inode(dir)->i_sb->s_root)
			return -EINVAL;
		/* None of the Darwin volume providers exposes a snapshot directory. */
		return -ENOTSUPP;
	}
	if (!S_ISDIR(file_inode(dir)->i_mode))
		return -ENOTDIR;
	if (copy_from_user(&attr, attrs, sizeof(attr)))
		return -EFAULT;
	options |= DARWIN_ATTR_CMN_EXTENDED;
	if (attr.bitmap_count != DARWIN_ATTR_GROUPS || attr.reserved || attr.volume ||
	    (attr.common & required) != required || macho_check_packed_attrs(&attr, options))
		return -EINVAL;
	if (!access_ok(dest, size))
		return -EFAULT;
	error = inode_permission(file_mnt_idmap(dir), file_inode(dir), MAY_READ | MAY_EXEC);
	if (error)
		return error;
	reader = kmalloc_obj(*reader, GFP_KERNEL);
	if (!reader)
		return -ENOMEM;
	reader->ctx = (struct dir_context){
		.actor = macho_bulk_collect,
		.count = INT_MAX,
	};
	reader->count = 0;
	reader->names_used = 0;
	reader->error = 0;
	{
		size_t entry_max_size = macho_bulk_entry_max_size(&attr);
		struct macho_parent_cache parent_cache = {};
		const struct macho_parent_cache *parent_ptr = NULL;

		if (attr.common & DARWIN_ATTR_PARENT_ID) {
			struct path root __free(path_put) = {};
			struct kstat pstat;

			get_fs_root(current->fs, &root);
			parent_cache.dir_dentry = dir->f_path.dentry;
			if (is_subdir(dir->f_path.dentry, dir->f_path.mnt->mnt_root) &&
			    path_is_under(&dir->f_path, &root) &&
			    !vfs_getattr(&dir->f_path, &pstat, STATX_INO, AT_STATX_SYNC_AS_STAT) &&
			    (pstat.result_mask & STATX_INO)) {
				if (sb_rdonly(file_inode(dir)->i_sb)) {
					bool preboot;
					dev_t group;

					macho_boot_volume_of(&dir->f_path, &group,
							     &preboot);
					if (group)
						pstat.ino = macho_system_file_id(pstat.ino);
					else if (preboot)
						pstat.ino = macho_preboot_file_id(pstat.ino);
				}
				parent_cache.ino = pstat.ino;
				parent_cache.valid = true;
			}
			parent_ptr = &parent_cache;
		}
		for (;;) {
			loff_t start = dir->f_pos;
			size_t batch_used = 0;
			unsigned int i, batch_count = 0, batch_first = 0;

			reader->count = 0;
			reader->names_used = 0;
			error = iterate_dir(dir, &reader->ctx);
			if (error || reader->error) {
				dir->f_pos = start;
				return count ?: error ?: reader->error;
			}
			if (!reader->count && dir->f_pos == start)
				return count;

			/* Directory iteration holds the inode lock. Look up children after it returns. */
			for (i = 0; i < reader->count; i++) {
				const struct macho_bulk_entry *entry = &reader->entries[i];
				u8 *batch_buf = (u8 *)reader->batch;
				void *slot = reader->scratch;
				size_t slot_len = sizeof(reader->scratch);
				struct macho_attr_result *packed = NULL;
				int length;

				if (MACHO_BULK_BATCH_SIZE - batch_used >= entry_max_size) {
					slot = batch_buf + batch_used;
					slot_len = MACHO_BULK_BATCH_SIZE - batch_used;
				}
				length = macho_bulk_pack_entry(dir,
							       &reader->names[entry->name_off],
							       entry->length, &attr,
							       size - batch_used, options,
							       slot, slot_len, parent_ptr,
							       &packed);
				if (length < 0) {
					if (batch_used) {
						if (copy_to_user(dest, batch_buf, batch_used)) {
							dir->f_pos = reader->entries[batch_first].offset;
							return count ?: -EFAULT;
						}
						dest += batch_used;
						size -= batch_used;
						count += batch_count;
					}
					/* Resume at the first entry we could not return. */
					dir->f_pos = reader->entries[i].offset;
					return count ?: length;
				}
				if (!length)
					continue;
				if ((void *)packed == slot && slot != reader->scratch) {
					if (!batch_count)
						batch_first = i;
					batch_used += length;
					batch_count++;
					continue;
				}
				if (batch_used + length <= MACHO_BULK_BATCH_SIZE) {
					if (!batch_count)
						batch_first = i;
					memcpy(batch_buf + batch_used, packed, length);
					batch_used += length;
					batch_count++;
					if ((void *)packed != reader->scratch)
						kfree(packed);
					continue;
				}
				if (batch_used) {
					if (copy_to_user(dest, batch_buf, batch_used)) {
						if ((void *)packed != reader->scratch)
							kfree(packed);
						dir->f_pos = reader->entries[batch_first].offset;
						return count ?: -EFAULT;
					}
					dest += batch_used;
					size -= batch_used;
					count += batch_count;
					batch_used = 0;
					batch_count = 0;
				}
				if (copy_to_user(dest, packed, length)) {
					if ((void *)packed != reader->scratch)
						kfree(packed);
					dir->f_pos = reader->entries[i].offset;
					return count ?: -EFAULT;
				}
				if ((void *)packed != reader->scratch)
					kfree(packed);
				dest += length;
				size -= length;
				count++;
			}
			if (batch_used) {
				if (copy_to_user(dest, reader->batch, batch_used)) {
					dir->f_pos = reader->entries[batch_first].offset;
					return count ?: -EFAULT;
				}
				dest += batch_used;
				size -= batch_used;
				count += batch_count;
			}
			if (signal_pending(current))
				return count ?: -EINTR;
		}
	}
}

int macho_getattrlistat(int dirfd, const char __user *filename,
			const void __user *attrs, void __user *dest,
			size_t size, unsigned long options)
{
	struct macho_attrlist attr;
	int err;

	if ((options & DARWIN_FSOPT_AUTOFIRMLINKPATH) &&
	    (options & DARWIN_FSOPT_NOFIRMLINKPATH))
		return -EINVAL;
	if (copy_from_user(&attr, attrs, sizeof(attr)))
		return -EFAULT;
	if (attr.bitmap_count != DARWIN_ATTR_GROUPS || attr.reserved)
		return -EINVAL;
	if ((options & DARWIN_ATTR_PACK_INVALID) && !(attr.common & DARWIN_ATTR_RETURNED))
		return -EINVAL;
	if (attr.volume) {
		if (dirfd != AT_FDCWD ||
		    (options & (DARWIN_FSOPT_NOFOLLOW_ANY |
				DARWIN_FSOPT_RESOLVE_BENEATH |
				DARWIN_FSOPT_UNIQUE))) {
			struct path vol_path __free(path_put) = {};

			err = macho_getattrlist_lookup(dirfd, filename, options, &vol_path);
			if (err)
				return err;
			return macho_volume_attrs_path(&vol_path, &attr, dest, size,
						       options & ~DARWIN_FSOPT_PATH_OPTIONS);
		}
		return macho_get_volume_attrs(filename, &attr, dest, size,
					      options & ~DARWIN_FSOPT_PATH_OPTIONS);
	}
	if (attr.common & DARWIN_ATTR_RETURNED)
		return macho_getattr_packed(dirfd, filename, &attr, dest, size, options);
	if (attr.common == DARWIN_ATTR_FULLPATH && !attr.directory && !attr.file && !attr.fork)
		return macho_getattr_fullpath(dirfd, filename, dest, size, options);
	if (attr.common == (DARWIN_ATTR_OBJECT_TYPE | DARWIN_ATTR_ACCESS_MASK |
			    DARWIN_ATTR_FULLPATH) && attr.file == DARWIN_ATTR_FILE_LINK_COUNT &&
	    !attr.directory && !attr.fork)
		return macho_getattr_path_info(dirfd, filename, dest, size, options);
	if (!attr.directory && !attr.file &&
	    (attr.common == DARWIN_ATTR_FLAGS ||
	     (attr.fork == DARWIN_ATTR_EXT_FLAGS && (options & DARWIN_ATTR_CMN_EXTENDED)))) {
		struct path flags_path __free(path_put) = {};

		if (options & ~(DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_REPORT_FULLSIZE |
				DARWIN_ATTR_CMN_EXTENDED | DARWIN_FSOPT_PATH_OPTIONS))
			return -EOPNOTSUPP;
		err = macho_getattrlist_lookup(dirfd, filename, options, &flags_path);
		return err ?: macho_get_attr_flags(&flags_path, &attr, dest, size,
						   options & ~DARWIN_FSOPT_PATH_OPTIONS);
	}
	return macho_getattr_packed(dirfd, filename, &attr, dest, size, options);
}

int macho_getattrlist(const char __user *filename, const void __user *attrs,
		      void __user *dest, size_t size, unsigned long options)
{
	return macho_getattrlistat(AT_FDCWD, filename, attrs, dest, size, options);
}

static long macho_pathconf_path(const struct path *path, int name)
{
	struct inode *inode = d_inode(path->dentry);
	struct super_block *sb = inode->i_sb;
	umode_t mode = inode->i_mode;
	int err;

	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
	if (err)
		return err;

	switch (name) {
	case 1: /* _PC_LINK_MAX */
		return min_t(unsigned long, sb->s_max_links ?: 32767, 32767);
	case 2: /* _PC_MAX_CANON */
		return 255;
	case 3: /* _PC_MAX_INPUT */
		return 1024;
	case 4: /* _PC_NAME_MAX */
		return NAME_MAX;
	case 5: /* _PC_PATH_MAX */
		return DARWIN_MAXPATHLEN;
	case 6: /* _PC_PIPE_BUF */
		if (S_ISFIFO(mode) || S_ISDIR(mode) || S_ISSOCK(mode))
			return 512;
		return -EINVAL;
	case 7: /* _PC_CHOWN_RESTRICTED */
		return 200112;
	case 8: /* _PC_NO_TRUNC */
		return 200112;
	case 9: /* _PC_VDISABLE */
		return 0xff;
	case 10: /* _PC_NAME_CHARS_MAX */
		return NAME_MAX;
	case 11: /* _PC_CASE_SENSITIVE */
		if (sb->s_magic == MACHO_APFS_SUPER_MAGIC)
			return apfs_vol_is_case_sensitive(sb);
		if (sb->s_magic == EXT4_SUPER_MAGIC || sb->s_magic == TMPFS_MAGIC) {
			struct dentry *parent;
			bool sensitive;

			/* Directory policy controls lookup of its children's names. */
			if (S_ISDIR(mode))
				return !IS_CASEFOLDED(inode);
			parent = dget_parent(path->dentry);
			sensitive = !IS_CASEFOLDED(d_inode(parent));
			dput(parent);
			return sensitive;
		}
		if (sb->s_magic == MSDOS_SUPER_MAGIC ||
		    sb->s_magic == EXFAT_SUPER_MAGIC ||
		    sb->s_magic == 0x482b /* HFSPLUS_SUPER_MAGIC */ ||
		    sb->s_encoding)
			return 0;
		return 1;
	case 12: /* _PC_CASE_PRESERVING */
		return 1;
	case 13: /* _PC_EXTENDED_SECURITY_NP */
		return (sb->s_magic == EXT4_SUPER_MAGIC ||
			sb->s_magic == TMPFS_MAGIC) ? 1 : 0;
	case 14: /* _PC_AUTH_OPAQUE_NP */
		return 0;
	case 15: /* _PC_2_SYMLINKS */
		return 1;
	case 16: /* _PC_ALLOC_SIZE_MIN */
		return sb->s_blocksize ?: PAGE_SIZE;
	case 17: /* _PC_ASYNC_IO */
		return 1;
	case 18: /* _PC_FILESIZEBITS */
		return sb->s_magic == MSDOS_SUPER_MAGIC ? 33 : 64;
	case 19: /* _PC_PRIO_IO */
		return 0;
	case 20: /* _PC_REC_INCR_XFER_SIZE */
		return sb->s_blocksize ?: PAGE_SIZE;
	case 21: /* _PC_REC_MAX_XFER_SIZE */
		return SZ_1M;
	case 22: /* _PC_REC_MIN_XFER_SIZE */
		return sb->s_blocksize ?: PAGE_SIZE;
	case 23: /* _PC_REC_XFER_ALIGN */
		return PAGE_SIZE;
	case 24: /* _PC_SYMLINK_MAX */
		return DARWIN_MAXPATHLEN - 1;
	case 25: /* _PC_SYNC_IO */
		return 0;
	case 26: /* _PC_XATTR_SIZE_BITS */
		return 24;
	case 27: /* _PC_MIN_HOLE_SIZE */
		return sb->s_blocksize ?: PAGE_SIZE;
	default:
		return -EINVAL;
	}
}

long macho_pathconf(const char __user *pathname, int name)
{
	struct path path __free(path_put) = {};
	int err = user_path_at(AT_FDCWD, pathname, LOOKUP_FOLLOW, &path);

	if (err)
		return err;
	return macho_pathconf_path(&path, name);
}

long macho_fpathconf(unsigned int fd, int name)
{
	CLASS(fd_raw, f)(fd);
	struct file *file;

	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (S_ISSOCK(file_inode(file)->i_mode) || S_ISFIFO(file_inode(file)->i_mode)) {
		if (name == 6 /* _PC_PIPE_BUF */)
			return 512;
	}
	return macho_pathconf_path(&file->f_path, name);
}

long macho_freadlink(unsigned int fd, char __user *buf, size_t bufsiz)
{
	CLASS(fd_raw, f)(fd);
	struct file *file;
	struct dentry *dentry;
	int err;

	if (bufsiz > S32_MAX)
		return -EINVAL;
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	dentry = file->f_path.dentry;
	if (!d_is_symlink(dentry))
		return -EINVAL;
	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_DATA, &file->f_path);
	if (err)
		return err;
	err = security_inode_readlink(dentry);
	if (err)
		return err;
	return vfs_readlink(dentry, buf, (int)bufsiz);
}

#define DARWIN_CLONE_NOFOLLOW		0x0001U
#define DARWIN_CLONE_NOOWNERCOPY	0x0002U
#define DARWIN_CLONE_ACL		0x0004U
#define DARWIN_CLONE_NOFOLLOW_ANY	0x0008U
#define DARWIN_CLONE_RESOLVE_BENEATH	0x0010U
#define DARWIN_CLONE_VALID_FLAGS	0x001fU

static long macho_clonefile_paths(const struct path *src_path,
				  struct file *src_open,
				  int dst_dfd, const char __user *dst,
				  u32 flags)
{
	struct inode *src_inode = d_inode(src_path->dentry);
	struct file *src_file = NULL, *dst_file = NULL;
	struct path existing;
	unsigned int lookup_flags = 0;
	loff_t src_size;
	int err;

	if (flags & DARWIN_CLONE_NOFOLLOW_ANY)
		lookup_flags |= LOOKUP_NO_SYMLINKS;
	if (flags & DARWIN_CLONE_RESOLVE_BENEATH)
		lookup_flags |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	err = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_DATA, src_path);
	if (err)
		return err;

	CLASS(filename, dst_name)(dst);
	if (IS_ERR(dst_name))
		return PTR_ERR(dst_name);

	err = filename_lookup(dst_dfd, dst_name, lookup_flags, &existing, NULL);
	if (!err) {
		path_put(&existing);
		return -EEXIST;
	}
	if (err != -ENOENT)
		return err;

	if (src_path->dentry == src_path->mnt->mnt_root ||
	    (!S_ISREG(src_inode->i_mode) && !S_ISDIR(src_inode->i_mode) &&
	     !S_ISLNK(src_inode->i_mode)))
		return -EINVAL;
	if (!S_ISREG(src_inode->i_mode))
		return -EOPNOTSUPP;

	if (src_open) {
		src_file = get_file(src_open);
	} else {
		src_file = dentry_open(src_path, O_RDONLY | O_LARGEFILE,
				       current_cred());
		if (IS_ERR(src_file))
			return PTR_ERR(src_file);
	}
	if (!src_file->f_op || !src_file->f_op->remap_file_range) {
		fput(src_file);
		return -EOPNOTSUPP;
	}

	{
		struct open_flags op = {
			.open_flag = O_CREAT | O_EXCL | O_WRONLY |
				     O_LARGEFILE | O_NOFOLLOW,
			.mode = S_IFREG | (src_inode->i_mode & 07777),
			.acc_mode = MAY_WRITE,
			.intent = LOOKUP_OPEN | LOOKUP_CREATE | LOOKUP_EXCL,
			.lookup_flags = lookup_flags,
		};

		dst_file = do_file_open_with_files(dst_dfd, dst_name, &op,
						   current->files, NULL);
		if (IS_ERR(dst_file)) {
			err = PTR_ERR(dst_file);
			fput(src_file);
			return err;
		}
	}

	err = 0;
	if (dst_file->f_path.mnt->mnt_sb != src_path->mnt->mnt_sb) {
		err = -EXDEV;
	} else {
		src_size = i_size_read(src_inode);
		if (src_size > 0)
			err = vfs_clone_file_range(src_file, 0, dst_file, 0,
						   src_size, 0);
	}

	if (!err) {
		struct dentry *dst_dentry = dst_file->f_path.dentry;
		struct inode *dst_inode = d_inode(dst_dentry);
		struct mnt_idmap *idmap = mnt_idmap(dst_file->f_path.mnt);
		struct iattr attrs = {
			.ia_valid = ATTR_MODE | ATTR_CTIME,
			.ia_mode = (dst_inode->i_mode & ~S_IALLUGO) |
				   (src_inode->i_mode & S_IALLUGO),
		};

		inode_lock(dst_inode);
		(void)notify_change(idmap, dst_dentry, &attrs, NULL);
		inode_unlock(dst_inode);
		macho_fsevents_report_path(&dst_file->f_path,
					   MACHO_FSE_CREATE_FILE);
	}

	fput(dst_file);
	fput(src_file);
	if (err)
		(void)do_filename_unlinkat(dst_dfd, dst_name, lookup_flags);
	return err;
}

long macho_clonefileat(int src_dfd, const char __user *src,
		       int dst_dfd, const char __user *dst, u32 flags)
{
	struct path src_path __free(path_put) = {};
	unsigned int lookup = (flags & (DARWIN_CLONE_NOFOLLOW | DARWIN_CLONE_NOFOLLOW_ANY)) ?
			      0 : LOOKUP_FOLLOW;
	int err;

	if (flags & ~DARWIN_CLONE_VALID_FLAGS)
		return -EINVAL;
	if (flags & DARWIN_CLONE_NOFOLLOW_ANY)
		lookup |= LOOKUP_NO_SYMLINKS;
	if (flags & DARWIN_CLONE_RESOLVE_BENEATH)
		lookup |= LOOKUP_BENEATH | LOOKUP_NO_MAGICLINKS;

	CLASS(filename, src_name)(src);
	err = filename_lookup(src_dfd, src_name, lookup, &src_path, NULL);
	if (err)
		return err;
	return macho_clonefile_paths(&src_path, NULL, dst_dfd, dst, flags);
}

long macho_fclonefileat(unsigned int src_fd, int dst_dfd,
			const char __user *dst, u32 flags)
{
	CLASS(fd, f)(src_fd);
	struct file *file;

	if (flags & ~DARWIN_CLONE_VALID_FLAGS)
		return -EINVAL;
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (!(file->f_mode & FMODE_READ))
		return -EBADF;
	return macho_clonefile_paths(&file->f_path, file, dst_dfd, dst, flags);
}

long macho_exchangedata(const char __user *path1, const char __user *path2,
			unsigned long options)
{
	struct path p1 __free(path_put) = {}, p2 __free(path_put) = {};
	unsigned int lookup = (options & DARWIN_ATTR_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
	int err;

	if (options & ~(DARWIN_ATTR_NOFOLLOW | DARWIN_FSOPT_NOFOLLOW_ANY |
			DARWIN_FSOPT_UNIQUE))
		return -EINVAL;
	if (options & DARWIN_FSOPT_NOFOLLOW_ANY)
		lookup = LOOKUP_NO_SYMLINKS;
	err = user_path_at(AT_FDCWD, path1, lookup, &p1);
	if (err)
		return err;
	if (options & DARWIN_FSOPT_UNIQUE) {
		err = macho_check_path_unique(d_inode(p1.dentry));
		if (err)
			return err;
	}
	err = user_path_at(AT_FDCWD, path2, lookup, &p2);
	if (err)
		return err;
	if (options & DARWIN_FSOPT_UNIQUE) {
		err = macho_check_path_unique(d_inode(p2.dentry));
		if (err)
			return err;
	}
	if (p1.mnt->mnt_sb != p2.mnt->mnt_sb)
		return -EXDEV;
	if (d_inode(p1.dentry) == d_inode(p2.dentry) ||
	    !S_ISREG(d_inode(p1.dentry)->i_mode) ||
	    !S_ISREG(d_inode(p2.dentry)->i_mode))
		return -EINVAL;
	/* APFS does not support exchangedata(2) and returns ENOTSUP. */
	return -EOPNOTSUPP;
}

long macho_copyfile(const char __user *from, const char __user *to,
		    int mode, int flags)
{
	const int cpf_overwrite = 0x0001;
	const int cpf_ignore_mode = 0x0002;
	struct path src __free(path_put) = {}, dst __free(path_put) = {};
	int err;

	if (flags & ~(cpf_overwrite | cpf_ignore_mode))
		return -EINVAL;
	err = user_path_at(AT_FDCWD, from, LOOKUP_FOLLOW, &src);
	if (err)
		return err;
	err = user_path_at(AT_FDCWD, to, 0, &dst);
	if (!err) {
		if (!(flags & cpf_overwrite))
			return -EEXIST;
		if (d_is_dir(src.dentry) || d_is_dir(dst.dentry))
			return -EISDIR;
		if (d_inode(src.dentry) == d_inode(dst.dentry))
			return 0;
	} else if (err != -ENOENT) {
		return err;
	} else if (d_is_dir(src.dentry)) {
		return -EISDIR;
	}
	return -EOPNOTSUPP;
}

long macho_openbyid_np(const u32 __user *fsid_p, const u64 __user *objid_p,
		       int flags)
{
	const u32 allowed = O_ACCMODE | 0x00000004U | 0x00000008U | 0x00000040U |
			    0x00000080U | 0x00000100U | 0x00008000U | 0x00020000U |
			    0x00100000U | 0x00200000U | 0x00400000U | 0x01000000U |
			    0x08000000U;
	u32 fsid[2];
	u64 objid;
	u32 dflags = (u32)flags;
	int lflags = dflags & O_ACCMODE;
	char *path_buf __free(kfree) = NULL;
	struct file *file;
	struct open_how how;
	struct open_flags op;
	long ret;

	if ((dflags & ~allowed) || lflags == O_ACCMODE)
		return -EINVAL;
	if (copy_from_user(fsid, fsid_p, sizeof(fsid)) ||
	    copy_from_user(&objid, objid_p, sizeof(objid)))
		return -EFAULT;

	path_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	if (!path_buf)
		return -ENOMEM;
	ret = macho_fsgetpath_common(fsid, objid, DARWIN_FSOPT_NOFIRMLINKPATH,
				     NULL, path_buf, DARWIN_MAXPATHLEN);
	if (ret < 0)
		return ret;

	if (dflags & 0x00000004U)
		lflags |= O_NONBLOCK;
	if (dflags & 0x00000008U)
		lflags |= O_APPEND;
	if (dflags & 0x00000040U)
		lflags |= FASYNC;
	if (dflags & 0x00000080U)
		lflags |= O_SYNC;
	else if (dflags & 0x00400000U)
		lflags |= O_DSYNC;
	if (dflags & (0x00000100U | 0x00200000U))
		lflags |= O_NOFOLLOW;
	if (dflags & 0x00020000U)
		lflags |= O_NOCTTY;
	if (dflags & 0x00100000U)
		lflags |= O_DIRECTORY;
	if (dflags & 0x01000000U)
		lflags |= O_CLOEXEC;
	if (force_o_largefile())
		lflags |= O_LARGEFILE;

	how = build_open_how(lflags, 0);
	ret = build_open_flags(&how, &op);
	if (ret)
		return ret;

	{
		CLASS(filename_kernel, name)(path_buf);
		FD_PREPARE(fdf, how.flags,
			   do_file_open_with_files(AT_FDCWD, name, &op,
						   current->files, NULL));
		if (fdf.err)
			return fdf.err;
		file = fd_prepare_file(fdf);
		if (dflags & 0x00008000U)
			file->f_mode |= FMODE_MACHO_EVTONLY;
		if (dflags & 0x08000000U) {
			ret = macho_set_reserved_clofork(fd_prepare_fd(fdf));
			if (ret)
				return ret;
		}
		return fd_publish(fdf);
	}
}
