// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/blkdev.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/exportfs.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/macho_apfs.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/nsproxy.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/uuid.h>

#include "internal.h"
#include "mount.h"
#include "volume_group.h"

u32 macho_mount_owner_uid(const struct super_block *sb);
u32 macho_vnode_tag(const struct super_block *sb);

#define DARWIN_MNT_RDONLY	0x00000001U
#define DARWIN_MNT_SYNCHRONOUS	0x00000002U
#define DARWIN_MNT_NOEXEC	0x00000004U
#define DARWIN_MNT_NOSUID	0x00000008U
#define DARWIN_MNT_NODEV	0x00000010U
#define DARWIN_MNT_LOCAL	0x00001000U
#define DARWIN_MNT_ROOTFS	0x00004000U
#define DARWIN_MNT_DONTBROWSE		0x00100000U
#define DARWIN_MNT_IGNORE_OWNERSHIP	0x00200000U
#define DARWIN_MNT_NOATIME		0x10000000U
#define DARWIN_MNT_EXT_ROOT_DATA_VOL	0x00000001U

struct macho_statfs {
	u32 bsize;
	s32 iosize;
	u64 blocks, bfree, bavail, files, ffree;
	__kernel_fsid_t fsid;
	u32 owner, type, flags, subtype;
	char type_name[16], mountpoint[1024], source[1024];
	u32 extended_flags, reserved[7];
};

static_assert(sizeof(struct macho_statfs) == 2168);
static_assert(offsetof(struct macho_statfs, mountpoint) == 88);

static u32 macho_statfs_flags(const struct kstatfs *st, const struct super_block *sb)
{
	u32 flags = 0;

	if (st->f_flags & ST_RDONLY)
		flags |= DARWIN_MNT_RDONLY;
	if (st->f_flags & ST_SYNCHRONOUS)
		flags |= DARWIN_MNT_SYNCHRONOUS;
	if (st->f_flags & ST_NOEXEC)
		flags |= DARWIN_MNT_NOEXEC;
	if (st->f_flags & ST_NOSUID)
		flags |= DARWIN_MNT_NOSUID;
	if (st->f_flags & ST_NODEV)
		flags |= DARWIN_MNT_NODEV;
	if (st->f_flags & ST_NOATIME)
		flags |= DARWIN_MNT_NOATIME;
	if (sb->s_bdev || st->f_type == TMPFS_MAGIC || st->f_type == RAMFS_MAGIC ||
	    st->f_type == MACHO_APFS_SUPER_MAGIC ||
	    st->f_type == OVERLAYFS_SUPER_MAGIC || st->f_type == PROC_SUPER_MAGIC ||
	    st->f_type == SYSFS_MAGIC || st->f_type == DEVPTS_SUPER_MAGIC ||
	    st->f_type == 0x66646573UL /* FDESC_SUPER_MAGIC */)
		flags |= DARWIN_MNT_LOCAL;
	if (st->f_type == OVERLAYFS_SUPER_MAGIC || st->f_type == PROC_SUPER_MAGIC ||
	    st->f_type == SYSFS_MAGIC || st->f_type == DEVPTS_SUPER_MAGIC ||
	    st->f_type == 0x66646573UL /* FDESC_SUPER_MAGIC */ ||
	    macho_mount_is_dontbrowse(sb))
		flags |= DARWIN_MNT_DONTBROWSE;
	if (sb->s_iflags & SB_I_MACHO_IGNORE_OWNERSHIP)
		flags |= DARWIN_MNT_IGNORE_OWNERSHIP;
	flags |= macho_quarantine_sb_mnt_flags(sb);
	return flags;
}

#define DARWIN_VOL_FSTYPE		0x00000001U
#define DARWIN_VOL_SIZE			0x00000004U
#define DARWIN_VOL_SPACEFREE		0x00000008U
#define DARWIN_VOL_SPACEAVAIL		0x00000010U
#define DARWIN_VOL_IOBLOCKSIZE		0x00000080U
#define DARWIN_VOL_MOUNTPOINT		0x00001000U
#define DARWIN_VOL_MOUNTEDDEVICE	0x00008000U
#define DARWIN_VOL_MOUNTEXTFLAGS	0x00080000U
#define DARWIN_VOL_OWNER		0x00400000U
#define DARWIN_VOL_TYPE_NAME		0x00100000U
#define DARWIN_VOL_MOUNTFLAGS		0x00004000U
#define DARWIN_VOL_CAPABILITIES		0x00020000U
#define DARWIN_VOL_UUID			0x00040000U
#define DARWIN_VOL_SUBTYPE		0x00200000U
#define DARWIN_VOL_SPACEUSED		0x00800000U
#define DARWIN_VOL_ATTRIBUTES		0x40000000U
#define DARWIN_ATTR_RETURN_REALDEV	0x0200U
#define DARWIN_ATTR_FULLSIZE		0x04U
#define DARWIN_ATTR_PACK_INVALID	0x08U
#define DARWIN_ATTR_CMN_EXTENDED	0x20U
#define DARWIN_ATTR_NAME		0x00000001U
#define DARWIN_ATTR_DEVICE		0x00000002U
#define DARWIN_ATTR_FSID		0x00000004U
#define DARWIN_ATTR_OBJECT_TYPE		0x00000008U
#define DARWIN_ATTR_OBJECT_TAG		0x00000010U
#define DARWIN_VOL_FMT_PERSISTENTOBJECTIDS 0x00000001U
#define DARWIN_VOL_FMT_SYMLINKS		0x00000002U
#define DARWIN_VOL_FMT_HARDLINKS	0x00000004U
#define DARWIN_VOL_FMT_JOURNAL		0x00000008U
#define DARWIN_VOL_FMT_JOURNAL_ACTIVE	0x00000010U
#define DARWIN_VOL_FMT_SPARSE		0x00000040U
#define DARWIN_VOL_FMT_CASE_SENSITIVE	0x00000100U
#define DARWIN_VOL_FMT_CASE_PRESERVING	0x00000200U
#define DARWIN_VOL_FMT_PATH_FROM_ID	0x00004000U
#define DARWIN_VOL_FMT_64BIT_IDS	0x00020000U
#define DARWIN_VOL_FMT_VOL_GROUPS	0x01000000U
#define DARWIN_VOL_FMT_SEALED		0x02000000U
#define DARWIN_VOL_INT_ALLOCATE		0x00000040U
#define DARWIN_VOL_INT_ADVLOCK		0x00000100U
#define DARWIN_VOL_INT_FLOCK		0x00000200U
#define DARWIN_VOL_INT_PUNCHHOLE	0x00800000U
#define DARWIN_VOL_INT_BARRIERFSYNC	0x01000000U

#define DARWIN_FSIOC_SYNC_VOLUME	0x80044101U
#define DARWIN_FSCTL_SYNC_VOLUME	0x80004101U
#define DARWIN_FSIOC_CAS_BSDFLAGS	0xc00c4114U
#define DARWIN_FSIOC_FD_ONLY_OPEN_ONCE	0xc0044115U
#define DARWIN_FSIOC_SET_PACKAGE_EXTS	0x80104102U
#define DARWIN_FSCTL_SET_PACKAGE_EXTS	0x80004102U
#define DARWIN_HFSIOC_TRANSFER_DOC_ID	0x80046820U
#define DARWIN_FSCTL_MAINTAIN_DIR_STATS_BASE 0x80004a3aU
#define DARWIN_FSCTL_MAINTAIN_DIR_STATS_EXT_BASE 0xc0004a71U
#define DARWIN_APFSIOC_BULK_ACCESS_CHECK 0x80284a0dU
#define DARWIN_APFSIOC_CREATE_SYNTHETIC_SYMLINK		0x86fd4a4bU
#define DARWIN_APFSIOC_CREATE_HIDDEN_SYNTHETIC_SYMLINK	0x86fd4a4eU

struct darwin_apfs_create_synth_symlink {
	char synth_link_name[765];
	char synth_target_path[1024];
};
static_assert(sizeof(struct darwin_apfs_create_synth_symlink) == 1789);
#define DARWIN_FSIOC_FIRMLINK_CTL	0xc4084a3cU
#define DARWIN_FSCTL_NOFOLLOW_ANY	0x0800U
#define DARWIN_FSCTL_UNIQUE		0x2000U

bool macho_smbfs_statfs_source(const struct super_block *sb, char *out,
			       size_t cap);
__weak bool macho_smbfs_statfs_source(const struct super_block *sb, char *out,
				      size_t cap)
{
	return false;
}

bool macho_smbfs_volume_label(const struct super_block *sb, char *out,
			      size_t cap);
__weak bool macho_smbfs_volume_label(const struct super_block *sb, char *out,
				     size_t cap)
{
	return false;
}

int macho_smbfs_fsctl(const struct path *path, u32 cmd, void __user *data);
__weak int macho_smbfs_fsctl(const struct path *path, u32 cmd,
			     void __user *data)
{
	return -ENOTTY;
}

struct darwin_firmlink_ctl {
	char target[1024];
	u32 op;
	u32 is_firmlink;
};

static_assert(sizeof(struct darwin_firmlink_ctl) == 1032);

struct macho_package_ext_info {
	u64 strings;
	u32 count, width;
};

struct macho_package_extensions {
	u32 count, width;
	char strings[];
};

static DEFINE_MUTEX(macho_package_lock);
static struct macho_package_extensions *macho_package_table;

/*
 * Darwin has one table per system. Only the initial mount and user
 * namespaces share it. Other namespaces see an empty table.
 */
static bool macho_package_initial_namespace(void)
{
	return current_user_ns() == &init_user_ns &&
	       current->nsproxy->mnt_ns == &init_mnt_ns;
}

static int macho_set_package_extensions(void __user *data)
{
	static const char entitlement[] = "com.apple.private.kernel.set-package-extensions";
	struct macho_package_extensions *table;
	struct macho_package_ext_info info;
	size_t size;

	static_assert(sizeof(info) == 16);
	if (copy_from_user(&info, data, sizeof(info)))
		return -EFAULT;
	/* The entitlement snapshot is bound to verified Mach-O exec metadata. */
	if (!macho_package_initial_namespace() || !current->mm ||
	    darwin_mm_ro(current->mm)->platform_binary != 1 ||
	    macho_sandbox_entitlement(current->mm, entitlement, sizeof(entitlement) - 1) != 1)
		return -EPERM;
	if (!info.count || info.count > 1024 || !info.width || info.width > 255)
		return -EINVAL;

	size = (size_t)info.count * info.width;
	table = kvmalloc(struct_size(table, strings, size), GFP_KERNEL);
	if (!table)
		return -ENOMEM;
	if (copy_from_user(table->strings, u64_to_user_ptr(info.strings), size)) {
		kvfree(table);
		return -EFAULT;
	}
	for (unsigned int i = 0; i < info.count; i++) {
		if (!memchr(table->strings + i * info.width, '\0', info.width)) {
			kvfree(table);
			return -EINVAL;
		}
	}
	table->count = info.count;
	table->width = info.width;
	scoped_guard(mutex, &macho_package_lock)
		swap(macho_package_table, table);
	kvfree(table);
	return 0;
}

static bool macho_package_name(const struct macho_package_extensions *table,
			       const char *name, const char *end)
{
	const char *extension = end;
	size_t length;

	if (end - name <= 3 || *name == '.')
		return false;
	while (extension != name && extension[-1] != '.')
		extension--;
	length = end - extension;
	if (extension == name || length >= table->width)
		return false;
	for (unsigned int i = 0; i < table->count; i++) {
		const char *entry = table->strings + i * table->width;

		if (!entry[length] && !strncasecmp(extension, entry, length))
			return true;
	}
	return false;
}

/* The caller supplies a NUL-terminated pathname copied into kernel memory. */
long macho_package_component(const char *path)
{
	const struct macho_package_extensions *table;
	long index = 0;

	if (*path != '/')
		return -EINVAL;
	if (!macho_package_initial_namespace())
		return (long)U32_MAX;

	guard(mutex)(&macho_package_lock);
	table = macho_package_table;
	if (!table)
		return (long)U32_MAX;
	while (*path) {
		const char *end;

		while (*path == '/')
			path++;
		if (!*path)
			break;
		end = strchrnul(path, '/');
		if (macho_package_name(table, path, end))
			return index;
		index++;
		path = end;
	}
	return (long)U32_MAX;
}

struct macho_fsctl_cas_flags {
	u32 expected, replacement, actual;
};

static int macho_sync_path_sb(const struct path *path)
{
	struct super_block *sb = path->mnt->mnt_sb;
	int err;

	down_read(&sb->s_umount);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	return err;
}

static int macho_fsctl_firmlink_ctl(const struct path *path, void __user *data)
{
	struct darwin_firmlink_ctl *ctl __free(kfree) = NULL;
	bool is_firmlink;

	if (!data)
		return -EFAULT;
	ctl = kzalloc(sizeof(*ctl), GFP_KERNEL);
	if (!ctl)
		return -ENOMEM;
	if (copy_from_user(ctl, data, sizeof(*ctl)))
		return -EFAULT;
	if (ctl->op != 1)
		return -EOPNOTSUPP;

	memset(ctl->target, 0, sizeof(ctl->target));
	is_firmlink = d_is_dir(path->dentry) &&
		      path->dentry == path->mnt->mnt_root &&
		      path->dentry != path->mnt->mnt_sb->s_root &&
		      path->mnt->mnt_sb->s_magic == EXT4_SUPER_MAGIC;
	if (is_firmlink) {
		char *buf __free(kfree) = kmalloc(PAGE_SIZE, GFP_KERNEL);
		char *rel;

		if (!buf)
			return -ENOMEM;
		rel = dentry_path_raw(path->dentry, buf, PAGE_SIZE);
		if (IS_ERR(rel))
			return PTR_ERR(rel);
		while (*rel == '/')
			rel++;
		strscpy(ctl->target, rel, sizeof(ctl->target));
		ctl->is_firmlink = 1;
	} else {
		ctl->is_firmlink = 0;
	}
	return copy_to_user(data, ctl, sizeof(*ctl)) ? -EFAULT : 0;
}

static int macho_fsctl_path(const struct path *path, u64 command, void __user *data)
{
	struct macho_fsctl_cas_flags cas;
	umode_t mode = d_inode(path->dentry)->i_mode;
	u32 cmd32 = (u32)command;
	int err;

	static_assert(sizeof(cas) == 12);
	if (S_ISCHR(mode) || S_ISBLK(mode))
		return -ENOTTY;
	if (command != cmd32)
		return -ENOTTY;
	if (cmd32 == DARWIN_FSIOC_SET_PACKAGE_EXTS || cmd32 == DARWIN_FSCTL_SET_PACKAGE_EXTS)
		return macho_set_package_extensions(data);
	err = macho_sandbox_check_fsctl(path, cmd32);
	if (err)
		return err;
	if (cmd32 == DARWIN_FSIOC_FIRMLINK_CTL)
		return macho_fsctl_firmlink_ctl(path, data);
	if (cmd32 == DARWIN_FSIOC_SYNC_VOLUME || cmd32 == DARWIN_FSCTL_SYNC_VOLUME) {
		u32 sync_flags = 0;

		if (cmd32 == DARWIN_FSIOC_SYNC_VOLUME && data &&
		    copy_from_user(&sync_flags, data, sizeof(sync_flags)))
			return -EFAULT;
		return macho_sync_path_sb(path);
	}
	if (cmd32 == DARWIN_HFSIOC_TRANSFER_DOC_ID) {
		u32 target_fd = 0;

		if (copy_from_user(&target_fd, data, sizeof(target_fd)))
			return -EFAULT;
		{
			CLASS(fd_raw, tf)(target_fd);

			if (fd_empty(tf))
				return -EBADF;
			if (fd_file(tf)->f_path.mnt->mnt_sb != path->mnt->mnt_sb)
				return -EXDEV;
		}
		return 0;
	}
	if (cmd32 == DARWIN_APFSIOC_BULK_ACCESS_CHECK) {
		struct {
			u32 count;
			u32 bitmap_size;
			u64 oids_ptr;
			u64 results_ptr;
			u64 bitmap_ptr;
			u64 flags;
		} req;
		struct path root __free(path_put) = {};
		struct path data_path __free(path_put) = {};
		struct path preboot_path __free(path_put) = {};
		u64 *oids __free(kfree) = NULL;
		u8 *results __free(kfree) = NULL;
		bool boot_group = false;
		bool has_preboot = false;

		if (copy_from_user(&req, data, sizeof(req)))
			return -EFAULT;
		if (req.count > 4096U ||
		    (req.count && (!req.oids_ptr || !req.results_ptr)))
			return -EINVAL;
		if (!req.count)
			return 0;
		oids = kmalloc_array(req.count, sizeof(*oids), GFP_KERNEL);
		results = kmalloc(req.count, GFP_KERNEL);
		if (!oids || !results)
			return -ENOMEM;
		if (copy_from_user(oids, u64_to_user_ptr(req.oids_ptr),
				   req.count * sizeof(*oids)))
			return -EFAULT;

		get_fs_root(current->fs, &root);
		if (macho_group_device(path)) {
			dev_t data_dev = macho_boot_data_device(&root);
			dev_t preboot_dev = macho_boot_preboot_device(&root);

			if (data_dev &&
			    !vfs_path_lookup(root.dentry, root.mnt,
					     "System/Volumes/Data",
					     LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS,
					     &data_path) &&
			    data_path.mnt != root.mnt &&
			    data_path.mnt->mnt_sb->s_dev == data_dev)
				boot_group = true;
			if (boot_group && preboot_dev &&
			    !vfs_path_lookup(root.dentry, root.mnt,
					     "System/Volumes/Preboot",
					     LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS,
					     &preboot_path) &&
			    preboot_path.mnt != root.mnt &&
			    preboot_path.mnt->mnt_sb->s_dev == preboot_dev)
				has_preboot = true;
		}

		for (u32 i = 0; i < req.count; i++) {
			u64 oid = oids[i];
			struct vfsmount *target_mnt = path->mnt;
			struct super_block *target_sb;
			struct inode *inode = NULL;

			if (boot_group) {
				if (oid == MACHO_GROUP_ROOT) {
					target_mnt = root.mnt;
				} else if (oid == (MACHO_GROUP_TAG | MACHO_GROUP_ROOT)) {
					target_mnt = data_path.mnt;
					oid = MACHO_GROUP_ROOT;
				} else if ((oid & ~(u64)U32_MAX) == MACHO_GROUP_TAG) {
					target_mnt = root.mnt;
					oid &= U32_MAX;
				} else if (has_preboot &&
					   (oid & ~(u64)U32_MAX) == MACHO_PREBOOT_TAG) {
					target_mnt = preboot_path.mnt;
					oid &= U32_MAX;
				} else if (oid <= U32_MAX) {
					target_mnt = data_path.mnt;
				} else {
					results[i] = ENOENT;
					continue;
				}
			}
			if (!oid) {
				results[i] = ENOENT;
				continue;
			}
			target_sb = target_mnt->mnt_sb;
			inode = ilookup(target_sb, oid);
#if IS_ENABLED(CONFIG_EXPORTFS)
			if (!inode && target_sb->s_export_op && oid <= U32_MAX) {
				struct fid fid = {
					.i32 = { .ino = (u32)oid, .gen = 0 },
				};
				struct dentry *decoded;

				decoded = exportfs_decode_fh_raw(target_mnt, &fid, 2,
								 FILEID_INO32_GEN, 0,
								 NULL, NULL);
				if (!IS_ERR_OR_NULL(decoded)) {
					struct inode *dinode = d_inode(decoded);

					if (dinode && dinode->i_ino == oid)
						inode = igrab(dinode);
					dput(decoded);
				}
			}
#endif
			if (!inode || inode->i_nlink == 0) {
				if (inode)
					iput(inode);
				results[i] = ENOENT;
				continue;
			}
			results[i] = inode_permission(mnt_idmap(target_mnt),
						      inode, MAY_READ) ?
				     EACCES : 0;
			iput(inode);
		}
		return copy_to_user(u64_to_user_ptr(req.results_ptr),
				    results, req.count) ? -EFAULT : 0;
	}
	/*
	 * APFSIOC_MAINTAIN_DIR_STATS ('J', 58) and extended dir-stats ('J', 113):
	 * advisory directory-stats opt-in no-ops on non-APFS backing stores
	 * with full user-memory and directory validation.
	 */
	if ((cmd32 & 0xe000ffffU) == DARWIN_FSCTL_MAINTAIN_DIR_STATS_BASE ||
	    (cmd32 & 0xe000ffffU) == DARWIN_FSCTL_MAINTAIN_DIR_STATS_EXT_BASE) {
		u32 len = (cmd32 >> 16) & 0x1fffU;
		void *buf = NULL;
		int ret = 0;

		if (len > 512)
			return -ENOTTY;
		if (len) {
			buf = memdup_user(data, len);
			if (IS_ERR(buf))
				return PTR_ERR(buf);
		}
		if (!d_is_dir(path->dentry))
			ret = -ENOTDIR;
		else if (len && (cmd32 & 0x40000000U) &&
			 copy_to_user(data, buf, len))
			ret = -EFAULT;
		kfree(buf);
		return ret;
	}
	if (cmd32 == DARWIN_APFSIOC_CREATE_SYNTHETIC_SYMLINK ||
	    cmd32 == DARWIN_APFSIOC_CREATE_HIDDEN_SYNTHETIC_SYMLINK) {
		struct darwin_apfs_create_synth_symlink *req __free(kfree) = NULL;
		struct super_block *sb = path->mnt->mnt_sb;
		size_t name_len, target_len;

		if (!data)
			return -EFAULT;
		req = memdup_user(data, sizeof(*req));
		if (IS_ERR(req)) {
			int copy_err = PTR_ERR(req);

			req = NULL;
			return copy_err;
		}
		if (!capable(CAP_SYS_ADMIN) &&
		    !uid_eq(current_euid(), GLOBAL_ROOT_UID))
			return -EPERM;
		if (!d_is_dir(path->dentry))
			return -ENOTDIR;
		if (sb->s_magic != EXT4_SUPER_MAGIC || !sb_rdonly(sb))
			return -ENOTTY;
		if (path->dentry != sb->s_root)
			return -EINVAL;
		name_len = strnlen(req->synth_link_name,
				   sizeof(req->synth_link_name));
		target_len = strnlen(req->synth_target_path,
				     sizeof(req->synth_target_path));
		if (!name_len || name_len == sizeof(req->synth_link_name) ||
		    !target_len || target_len == sizeof(req->synth_target_path))
			return -EINVAL;
		if (name_len > 255)
			return -ENAMETOOLONG;
		if (memchr(req->synth_link_name, '/', name_len) ||
		    (name_len == 1 && req->synth_link_name[0] == '.') ||
		    (name_len == 2 && req->synth_link_name[0] == '.' &&
		     req->synth_link_name[1] == '.'))
			return -EINVAL;
		return ext4_macho_create_synth_symlink(
			sb, req->synth_link_name, name_len,
			req->synth_target_path,
			cmd32 == DARWIN_APFSIOC_CREATE_HIDDEN_SYNTHETIC_SYMLINK);
	}
	if (((cmd32 >> 8) & 0xffU) == 'z')
		return macho_smbfs_fsctl(path, cmd32, data);
	if (cmd32 != DARWIN_FSIOC_CAS_BSDFLAGS)
		return -ENOTTY;
	if (copy_from_user(&cas, data, sizeof(cas)))
		return -EFAULT;
	err = macho_cas_bsd_flags(path, cas.expected, cas.replacement, &cas.actual);
	if (err)
		return err;
	return copy_to_user(data, &cas, sizeof(cas)) ? -EFAULT : 0;
}

int macho_fsctl(const char __user *filename, u64 command,
		void __user *data, unsigned int options)
{
	unsigned int lookup = options & DARWIN_ATTR_NOFOLLOW ? 0 : LOOKUP_FOLLOW;
	struct path path;
	int error;

	if (command == DARWIN_FSIOC_FD_ONLY_OPEN_ONCE)
		return -EINVAL;
	if (options & DARWIN_FSCTL_NOFOLLOW_ANY)
		lookup = LOOKUP_NO_SYMLINKS;
	error = user_path_at(AT_FDCWD, filename, lookup, &path);
	if (error)
		return error;
	if (options & DARWIN_FSCTL_UNIQUE)
		error = macho_check_path_unique(d_inode(path.dentry));
	if (!error)
		error = macho_fsctl_path(&path, command, data);
	path_put(&path);
	return error;
}

int macho_ffsctl(unsigned int fd, u64 command, void __user *data)
{
	CLASS(fd_raw, f)(fd);
	struct file *file;

	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	switch (file_inode(file)->i_sb->s_magic) {
	case SOCKFS_MAGIC:
	case PIPEFS_MAGIC:
	case ANON_INODE_FS_MAGIC:
		return -EINVAL;
	default:
		if (command == DARWIN_FSIOC_FD_ONLY_OPEN_ONCE) {
			long max_refs = (f.word & FDPUT_FPUT) ? 2 : 1;
			u32 extra = 0;
			int err;

			if (data && copy_from_user(&extra, data, sizeof(extra)))
				return -EFAULT;
			err = macho_sandbox_check_fsctl(&file->f_path,
							DARWIN_FSIOC_FD_ONLY_OPEN_ONCE);
			if (err)
				return err;
			if (file_count(file) > max_refs)
				return -EBUSY;
			if (data && copy_to_user(data, &extra, sizeof(extra)))
				return -EFAULT;
			return 0;
		}
		return macho_fsctl_path(&file->f_path, command, data);
	}
}

static int macho_statfs_mount(struct macho_statfs *out, const struct path *path);

static void macho_volume_pack_string(u32 *data, u32 ref, u32 *next, const char *value,
				     size_t capacity)
{
	size_t length = strnlen(value, capacity - 1);

	data[ref] = (*next - ref) * sizeof(*data);
	data[ref + 1] = length + 1;
	memcpy(&data[*next], value, length);
	*next += DIV_ROUND_UP(length + 1, sizeof(*data));
}

int macho_volume_attrs_path(const struct path *path, const struct macho_attrlist *attr,
			    void __user *dest, size_t size, unsigned long options)
{
	u32 supported = DARWIN_VOL_SIZE | DARWIN_VOL_SPACEFREE | DARWIN_VOL_SPACEAVAIL |
			DARWIN_VOL_IOBLOCKSIZE | DARWIN_VOL_TYPE_NAME | DARWIN_VOL_SUBTYPE |
			DARWIN_VOL_SPACEUSED | DARWIN_VOL_ATTRIBUTES | DARWIN_VOL_CAPABILITIES |
			DARWIN_VOL_MOUNTFLAGS | DARWIN_VOL_FSTYPE | DARWIN_VOL_MOUNTPOINT |
			DARWIN_VOL_MOUNTEDDEVICE | DARWIN_VOL_MOUNTEXTFLAGS | DARWIN_VOL_OWNER;
	const u32 common = DARWIN_ATTR_NAME | DARWIN_ATTR_DEVICE | DARWIN_ATTR_FSID |
			   DARWIN_ATTR_OBJECT_TYPE | DARWIN_ATTR_OBJECT_TAG |
			   DARWIN_ATTR_RETURNED;
	const size_t name_max = sizeof_field(struct macho_statfs, type_name);
	const bool wants_volume_name = attr->volume & DARWIN_VOL_NAME;
	struct super_block *sb = path->mnt->mnt_sb;
	struct path root = { .mnt = path->mnt, .dentry = path->mnt->mnt_root };
	/* Maximum fixed fields, including five attrreference pairs. */
	const size_t fixed_words = 1 + 3 * DARWIN_ATTR_GROUPS + 2 + 3 + 2 + 1 + 2 + 2 + 2 + 1 +
				   2 + 1 + 2 + 8 + 4 + 1 + 2 + 1 + 1 + 2 + 2;
	struct macho_statfs *mount __free(kfree) = NULL;
	u32 *data __free(kfree) = NULL;
	size_t bytes = fixed_words * sizeof(*data);
	struct kstatfs st = {};
	__kernel_fsid_t fsid;
	char volume_name[FSLABEL_MAX] = {};
	const char *component = NULL;
	size_t component_size = 0;
	u32 component_ref = 0;
	u32 next = 1, name_ref, mount_ref = 0, device_ref = 0, volname_ref = 0, volume;
	bool pack_volume_name;
	int error;

	if ((options & DARWIN_ATTR_PACK_INVALID) && !(attr->common & DARWIN_ATTR_RETURNED))
		return -EINVAL;
	if (sb->s_uuid_len == UUID_SIZE && !uuid_is_null(&sb->s_uuid))
		supported |= DARWIN_VOL_UUID;
	/* CMN_EXTENDED changes fifth-group interpretation; an empty group is valid. */
	if (options & ~(DARWIN_ATTR_NOFOLLOW | DARWIN_ATTR_FULLSIZE |
			DARWIN_ATTR_PACK_INVALID | DARWIN_ATTR_CMN_EXTENDED |
			DARWIN_ATTR_RETURN_REALDEV) ||
	    attr->common & ~common || attr->directory || attr->file || attr->fork ||
	    attr->volume & ~(supported | DARWIN_VOL_INFO | DARWIN_VOL_UUID | DARWIN_VOL_NAME))
		return -EOPNOTSUPP;
	volume = attr->volume & supported;
	if ((attr->volume & DARWIN_VOL_UUID) && !(volume & DARWIN_VOL_UUID) &&
	    !(attr->common & DARWIN_ATTR_RETURNED))
		return -EOPNOTSUPP;
	if (size < sizeof(*data))
		return -ERANGE;

	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_READ_METADATA, path);
	if (error)
		return error;
	error = security_inode_getattr(path);
	if (!error && root.dentry != path->dentry)
		error = security_inode_getattr(&root);
	if (error)
		return error;
	if ((attr->common & (DARWIN_ATTR_DEVICE | DARWIN_ATTR_FSID)) ||
	    (volume & (DARWIN_VOL_SIZE | DARWIN_VOL_SPACEFREE | DARWIN_VOL_SPACEAVAIL |
		       DARWIN_VOL_IOBLOCKSIZE | DARWIN_VOL_MOUNTFLAGS |
		       DARWIN_VOL_SPACEUSED | DARWIN_VOL_FSTYPE)))
		error = vfs_statfs(&root, &st);
	else
		error = security_sb_statfs(root.dentry);
	if (error)
		return error;
	if (wants_volume_name || (attr->volume & DARWIN_VOL_ATTRIBUTES)) {
		error = vfs_get_fslabel(&root, volume_name);
		if (error == -EOPNOTSUPP &&
		    (macho_apfs_volume_label(sb, volume_name, sizeof(volume_name)) ||
		     macho_smbfs_volume_label(sb, volume_name, sizeof(volume_name))))
			error = 0;
		if (!error) {
			supported |= DARWIN_VOL_NAME;
			volume |= attr->volume & DARWIN_VOL_NAME;
		} else if (error != -EOPNOTSUPP ||
			   (wants_volume_name && !(attr->common & DARWIN_ATTR_RETURNED))) {
			return error;
		}
	}
	pack_volume_name = wants_volume_name &&
		((volume & DARWIN_VOL_NAME) || (options & DARWIN_ATTR_PACK_INVALID));
	if (attr->common & (DARWIN_ATTR_DEVICE | DARWIN_ATTR_FSID) && !macho_dev_encodable(sb->s_dev))
		return -EOVERFLOW;
	fsid = macho_filesystem_id(sb->s_dev, st.f_type);

	if ((attr->common & DARWIN_ATTR_NAME) ||
	    (volume & (DARWIN_VOL_MOUNTPOINT | DARWIN_VOL_MOUNTEDDEVICE |
		       DARWIN_VOL_MOUNTFLAGS | DARWIN_VOL_MOUNTEXTFLAGS))) {
		mount = kzalloc_obj(*mount);
		if (!mount)
			return -ENOMEM;
		error = macho_statfs_mount(mount, path);
		if (error)
			return error;
		/* ATTR_CMN_NAME names the mountpoint, ATTR_VOL_NAME its label. */
		if (attr->common & DARWIN_ATTR_NAME) {
			if (!mount->mountpoint[0])
				return -ENOENT;
			component = mount->mountpoint[1] ? kbasename(mount->mountpoint) : "/";
			component_size = strlen(component) + 1;
			bytes += ALIGN(component_size, sizeof(*data));
		}
		if (volume & DARWIN_VOL_MOUNTPOINT)
			bytes += sizeof(mount->mountpoint);
		if (volume & DARWIN_VOL_MOUNTEDDEVICE)
			bytes += sizeof(mount->source);
	}
	if (volume & DARWIN_VOL_TYPE_NAME)
		bytes += name_max;
	if (pack_volume_name)
		bytes += sizeof(volume_name);
	data = kzalloc(bytes, GFP_KERNEL);
	if (!data)
		return -ENOMEM;

	if (attr->common & DARWIN_ATTR_RETURNED) {
		data[next] = attr->common;
		data[next + 1] = volume;
		next += DARWIN_ATTR_GROUPS;
	}
	if (component) {
		component_ref = next;
		next += 2;
	}
	if (attr->common & DARWIN_ATTR_DEVICE)
		data[next++] = fsid.val[0];
	if (attr->common & DARWIN_ATTR_FSID) {
		data[next++] = fsid.val[0];
		data[next++] = fsid.val[1];
	}
	if (attr->common & DARWIN_ATTR_OBJECT_TYPE)
		data[next++] = 2; /* VDIR */
	if (attr->common & DARWIN_ATTR_OBJECT_TAG)
		data[next++] = macho_vnode_tag(sb);
	if (volume & DARWIN_VOL_FSTYPE)
		data[next++] = st.f_type;
	if (volume & DARWIN_VOL_SIZE) {
		u64 vol_bytes;

		if (st.f_frsize <= 0 ||
		    check_mul_overflow(st.f_blocks, (u64)st.f_frsize, &vol_bytes) ||
		    vol_bytes > S64_MAX)
			return -EOVERFLOW;
		memcpy(&data[next], &vol_bytes, sizeof(vol_bytes));
		next += sizeof(vol_bytes) / sizeof(u32);
	}
	if (volume & DARWIN_VOL_SPACEFREE) {
		u64 free_bytes;

		if (st.f_frsize <= 0 ||
		    check_mul_overflow(st.f_bfree, (u64)st.f_frsize, &free_bytes) ||
		    free_bytes > S64_MAX)
			return -EOVERFLOW;
		memcpy(&data[next], &free_bytes, sizeof(free_bytes));
		next += sizeof(free_bytes) / sizeof(u32);
	}
	if (volume & DARWIN_VOL_SPACEAVAIL) {
		u64 avail_bytes;

		if (st.f_frsize <= 0 ||
		    check_mul_overflow(st.f_bavail, (u64)st.f_frsize, &avail_bytes) ||
		    avail_bytes > S64_MAX)
			return -EOVERFLOW;
		memcpy(&data[next], &avail_bytes, sizeof(avail_bytes));
		next += sizeof(avail_bytes) / sizeof(u32);
	}
	if (volume & DARWIN_VOL_SPACEUSED) {
		u64 blocks = st.f_blocks - min(st.f_blocks, st.f_bfree);
		u64 used;

		if (st.f_frsize <= 0 ||
		    check_mul_overflow(blocks, (u64)st.f_frsize, &used) || used > S64_MAX)
			return -EOVERFLOW;
		memcpy(&data[next], &used, sizeof(used));
		next += sizeof(used) / sizeof(u32);
	}
	if (volume & DARWIN_VOL_IOBLOCKSIZE)
		data[next++] = (u32)(st.f_bsize > 0 ? st.f_bsize : PAGE_SIZE);
	if (volume & DARWIN_VOL_MOUNTPOINT) {
		mount_ref = next;
		next += 2;
	}
	if (pack_volume_name) {
		volname_ref = next;
		next += 2;
	}
	if (volume & DARWIN_VOL_MOUNTFLAGS)
		data[next++] = macho_statfs_flags(&st, sb) | mount->flags;
	if (volume & DARWIN_VOL_MOUNTEDDEVICE) {
		device_ref = next;
		next += 2;
	}
	if (volume & DARWIN_VOL_CAPABILITIES) {
		if (sb->s_magic == EXT4_SUPER_MAGIC || sb->s_magic == TMPFS_MAGIC) {
			data[next] = DARWIN_VOL_FMT_SYMLINKS | DARWIN_VOL_FMT_HARDLINKS |
				     DARWIN_VOL_FMT_SPARSE | DARWIN_VOL_FMT_CASE_PRESERVING;
			/* Encoding support alone does not enable folded lookup.
			 * Report the volume root's policy across all its bind aliases. */
			if (!IS_CASEFOLDED(d_inode(sb->s_root)))
				data[next] |= DARWIN_VOL_FMT_CASE_SENSITIVE;
			if (sb->s_magic == EXT4_SUPER_MAGIC)
				data[next] |= DARWIN_VOL_FMT_PERSISTENTOBJECTIDS |
					      DARWIN_VOL_FMT_PATH_FROM_ID;
			if (sb->s_magic == EXT4_SUPER_MAGIC &&
			    ext4_macho_has_journal(sb))
				data[next] |= DARWIN_VOL_FMT_JOURNAL |
					      DARWIN_VOL_FMT_JOURNAL_ACTIVE;
			if (macho_group_device(path))
				data[next] |= DARWIN_VOL_FMT_VOL_GROUPS | DARWIN_VOL_FMT_64BIT_IDS;
			if (macho_recovery_verity_volume(sb))
				data[next] |= DARWIN_VOL_FMT_SEALED;
			if (IS_ENABLED(CONFIG_FILE_LOCKING))
				data[next + 1] = DARWIN_VOL_INT_ADVLOCK | DARWIN_VOL_INT_FLOCK;
			if (sb->s_magic == EXT4_SUPER_MAGIC)
				data[next + 1] |= DARWIN_VOL_INT_ALLOCATE |
						  DARWIN_VOL_INT_PUNCHHOLE |
						  DARWIN_VOL_INT_BARRIERFSYNC;
		} else if (sb->s_magic == MSDOS_SUPER_MAGIC ||
			   sb->s_magic == EXFAT_SUPER_MAGIC) {
			data[next] = DARWIN_VOL_FMT_CASE_PRESERVING;
			if (IS_ENABLED(CONFIG_FILE_LOCKING))
				data[next + 1] = DARWIN_VOL_INT_ADVLOCK | DARWIN_VOL_INT_FLOCK;
		} else if (sb->s_magic == MACHO_APFS_SUPER_MAGIC) {
			data[next] = DARWIN_VOL_FMT_SYMLINKS | DARWIN_VOL_FMT_HARDLINKS |
				     DARWIN_VOL_FMT_SPARSE | DARWIN_VOL_FMT_CASE_PRESERVING;
			if (apfs_vol_is_case_sensitive(sb))
				data[next] |= DARWIN_VOL_FMT_CASE_SENSITIVE;
			if (apfs_vol_is_sealed(sb))
				data[next] |= DARWIN_VOL_FMT_SEALED;
			if (IS_ENABLED(CONFIG_FILE_LOCKING))
				data[next + 1] = DARWIN_VOL_INT_ADVLOCK | DARWIN_VOL_INT_FLOCK;
		} else if (sb->s_magic == 0x482b /* HFSPLUS_SUPER_MAGIC */ ||
			   sb->s_magic == 0x4244 /* HFS_SUPER_MAGIC */ ||
			   sb->s_magic == ISOFS_SUPER_MAGIC ||
			   sb->s_magic == UDF_SUPER_MAGIC ||
			   sb->s_magic == 0xff534d42UL /* CIFS_SUPER_MAGIC */ ||
			   sb->s_magic == 0xfe534d42UL /* SMB2_SUPER_MAGIC */) {
			data[next] = DARWIN_VOL_FMT_SYMLINKS | DARWIN_VOL_FMT_HARDLINKS |
				     DARWIN_VOL_FMT_CASE_PRESERVING;
			if (IS_ENABLED(CONFIG_FILE_LOCKING))
				data[next + 1] = DARWIN_VOL_INT_ADVLOCK | DARWIN_VOL_INT_FLOCK;
		}
		/* Unknown capabilities are left invalid, including cloning and streams. */
		data[next + 4] = data[next];
		/* A known false capability must also be marked valid. */
		if (sb->s_magic == EXT4_SUPER_MAGIC || sb->s_magic == TMPFS_MAGIC ||
		    sb->s_magic == MSDOS_SUPER_MAGIC || sb->s_magic == EXFAT_SUPER_MAGIC)
			data[next + 4] |= DARWIN_VOL_FMT_CASE_SENSITIVE;
		if (sb->s_magic == EXT4_SUPER_MAGIC)
			data[next + 4] |= DARWIN_VOL_FMT_JOURNAL |
					  DARWIN_VOL_FMT_JOURNAL_ACTIVE;
		if (sb->s_magic == TMPFS_MAGIC)
			data[next + 4] |= DARWIN_VOL_FMT_SEALED;
		if (sb->s_magic == MACHO_APFS_SUPER_MAGIC)
			data[next + 4] |= DARWIN_VOL_FMT_CASE_SENSITIVE |
					  DARWIN_VOL_FMT_SEALED;
		data[next + 5] = data[next + 1];
		next += 8;
	}
	if ((volume & DARWIN_VOL_UUID) ||
	    ((options & DARWIN_ATTR_PACK_INVALID) && (attr->volume & DARWIN_VOL_UUID))) {
		if (volume & DARWIN_VOL_UUID)
			memcpy(&data[next], sb->s_uuid.b, UUID_SIZE);
		next += UUID_SIZE / sizeof(u32);
	}
	if (volume & DARWIN_VOL_MOUNTEXTFLAGS)
		data[next++] = mount->extended_flags;
	if (volume & DARWIN_VOL_ATTRIBUTES) {
		/* The compatibility layer synthesizes these volume attributes. */
		data[next] = common;
		data[next + 1] = supported;
		next += 2 * DARWIN_ATTR_GROUPS;
	}
	name_ref = next;
	if (volume & DARWIN_VOL_TYPE_NAME)
		next += 2;
	if (volume & DARWIN_VOL_SUBTYPE)
		next++; /* No Darwin filesystem subtype. */
	if (volume & DARWIN_VOL_OWNER)
		data[next++] = macho_mount_owner_uid(sb);
	if (component_ref)
		macho_volume_pack_string(data, component_ref, &next, component, component_size);
	if (mount_ref)
		macho_volume_pack_string(data, mount_ref, &next, mount->mountpoint,
					 sizeof(mount->mountpoint));
	if (volname_ref)
		macho_volume_pack_string(data, volname_ref, &next, volume_name,
					 sizeof(volume_name));
	if (device_ref)
		macho_volume_pack_string(data, device_ref, &next, mount->source,
					 sizeof(mount->source));
	if (volume & DARWIN_VOL_TYPE_NAME)
		macho_volume_pack_string(data, name_ref, &next, macho_fs_type_name(sb), name_max);
	data[0] = next * sizeof(u32);
	size = min_t(size_t, data[0], size);
	if (!(options & DARWIN_ATTR_FULLSIZE))
		data[0] = size;
	return copy_to_user(dest, data, size) ? -EFAULT : 0;
}

int macho_get_volume_attrs(const char __user *filename, const struct macho_attrlist *attr,
			   void __user *dest, size_t size, unsigned long options)
{
	struct path path __free(path_put) = {};
	unsigned int lookup = options & DARWIN_ATTR_NOFOLLOW ? 0 : LOOKUP_FOLLOW;
	int error = user_path_at(AT_FDCWD, filename, lookup, &path);

	if (error)
		return error;
	return macho_volume_attrs_path(&path, attr, dest, size, options);
}

int macho_fgetattrlist(unsigned int fd, const void __user *attrs, void __user *dest,
		       size_t size, unsigned long options)
{
	CLASS(fd_raw, f)(fd);
	struct macho_attrlist attr;
	const struct path *path;

	if (fd_empty(f))
		return -EBADF;
	if (copy_from_user(&attr, attrs, sizeof(attr)))
		return -EFAULT;
	if (attr.bitmap_count != DARWIN_ATTR_GROUPS || attr.reserved)
		return -EINVAL;
	if ((options & DARWIN_ATTR_PACK_INVALID) && !(attr.common & DARWIN_ATTR_RETURNED))
		return -EINVAL;
	path = file_user_path(fd_file(f));
	if (!attr.volume)
		return macho_getattr_packed_path(path, &attr, dest, size, options);
	return macho_volume_attrs_path(path, &attr, dest, size, options);
}

#define DARWIN_SEARCHFS_START		0x00000001U
#define DARWIN_SEARCHFS_NOFOLLOW	0x00000100U
#define DARWIN_SEARCHFS_NOFOLLOW_ANY	0x00000200U
#define DARWIN_SEARCHFS_MAX_CRITERIA	4096U

struct macho_searchfs_block {
	u64 return_attrs, return_buffer, return_buffer_size, max_matches;
	s64 seconds;
	s32 microseconds;
	u32 pad;
	u64 first, first_size, second, second_size;
	struct macho_attrlist criteria_attrs;
};

struct macho_searchfs_state {
	u32 union_flags, union_layer;
	u8 fs_state[548];
};

static_assert(sizeof(struct macho_searchfs_block) == 104);
static_assert(offsetof(struct macho_searchfs_block, criteria_attrs) == 80);
static_assert(sizeof(struct macho_searchfs_state) == 556);

static bool macho_searchfs_name_valid(const u8 *criteria, size_t size)
{
	struct {
		s32 offset;
		u32 length;
	} ref;

	/* The first name reference follows the record's length word. */
	if (size < sizeof(u32) + sizeof(ref))
		return false;
	size -= sizeof(u32);
	memcpy(&ref, criteria + sizeof(u32), sizeof(ref));
	return ref.offset >= 0 && ref.length <= DARWIN_MAXPATHLEN &&
	       (u32)ref.offset <= size && ref.length <= size - (u32)ref.offset;
}

int macho_searchfs(const char __user *name, const void __user *request,
		   u64 __user *matches, u32 options, void __user *user_state)
{
	struct path path __free(path_put) = {}, root __free(path_put) = {};
	struct path volume __free(path_put) = {};
	u8 *criteria __free(kfree) = NULL;
	struct macho_searchfs_block block;
	struct macho_searchfs_state state;
	struct macho_attrlist return_attrs;
	unsigned int lookup = 0;
	int error;

	if (copy_from_user(&block, request, sizeof(block)))
		return -EFAULT;
	if (block.first_size > DARWIN_SEARCHFS_MAX_CRITERIA ||
	    block.second_size > DARWIN_SEARCHFS_MAX_CRITERIA)
		return -EINVAL;
	criteria = kmalloc(block.first_size + block.second_size, GFP_KERNEL);
	if (!criteria)
		return -ENOMEM;
	if (block.first_size &&
	    copy_from_user(criteria, u64_to_user_ptr(block.first), block.first_size))
		return -EFAULT;
	if (block.second_size &&
	    copy_from_user(criteria + block.first_size, u64_to_user_ptr(block.second),
			   block.second_size))
		return -EFAULT;
	if (copy_from_user(&return_attrs, u64_to_user_ptr(block.return_attrs),
			   sizeof(return_attrs)) ||
	    copy_from_user(&state, user_state, sizeof(state)))
		return -EFAULT;

	if (options & DARWIN_SEARCHFS_START)
		state.union_layer = 0;
	else
		options |= state.union_flags;
	state.union_flags = 0;
	if ((block.criteria_attrs.common & DARWIN_ATTR_NAME) &&
	    !macho_searchfs_name_valid(criteria, block.first_size))
		return -EINVAL;
	if (options & DARWIN_SEARCHFS_NOFOLLOW_ANY)
		lookup = LOOKUP_NO_SYMLINKS;
	else if (!(options & DARWIN_SEARCHFS_NOFOLLOW))
		lookup = LOOKUP_FOLLOW;

	error = user_path_at(AT_FDCWD, name, lookup, &path);
	if (error)
		return error;
	get_fs_root(current->fs, &root);
	if (!macho_volume_root(&path, &root, &volume) ||
	    volume.dentry != path.mnt->mnt_sb->s_root)
		return -ENOENT;
	error = macho_sandbox_check_path(MACHO_SB_OP_FILE_SEARCH, &volume);
	if (error)
		return error;

	/* A filesystem without catalog search returns no entries even on error. */
	if (copy_to_user(user_state, &state, sizeof(state)) || put_user(0, matches))
		return -EFAULT;
	return block.max_matches ? -ENOTSUPP : 0;
}

bool macho_dev_node_matches(const char *name, dev_t dev)
{
#ifdef CONFIG_BLOCK
	struct path node;
	struct inode *inode;
	bool matches;

	if (!kern_path(name, LOOKUP_NO_SYMLINKS, &node)) {
		inode = d_inode(node.dentry);
		matches = S_ISBLK(inode->i_mode) && inode->i_rdev == dev;
		path_put(&node);
		return matches;
	}
	if (current->fs && !(current->flags & PF_EXITING)) {
		struct path policy_root __free(path_put) = {};

		darwin_get_policy_root(current->fs, &policy_root);
		if (policy_root.mnt && policy_root.dentry &&
		    !vfs_path_lookup(policy_root.dentry, policy_root.mnt,
				     name, LOOKUP_NO_SYMLINKS, &node)) {
			inode = d_inode(node.dentry);
			matches = S_ISBLK(inode->i_mode) && inode->i_rdev == dev;
			path_put(&node);
			return matches;
		}
	}
	if (!strncmp(name, "/dev/", 5) && name[5] &&
	    current->nsproxy && current->nsproxy->mnt_ns) {
		struct mnt_namespace *ns = current->nsproxy->mnt_ns;
		struct vfsmount *dev_mnt = NULL;
		struct rb_node *rb;

		scoped_guard(namespace_shared) {
			for (rb = ns->mnt_first_node; rb; rb = rb_next(rb)) {
				struct mount *m = rb_entry(rb, struct mount, mnt_node);

				if (!strcmp(m->mnt.mnt_sb->s_type->name, "devtmpfs")) {
					dev_mnt = mntget(&m->mnt);
					break;
				}
			}
		}
		if (dev_mnt) {
			int err = vfs_path_lookup(dev_mnt->mnt_root, dev_mnt,
						  name + 5, LOOKUP_NO_SYMLINKS, &node);

			mntput(dev_mnt);
			if (!err) {
				inode = d_inode(node.dentry);
				matches = S_ISBLK(inode->i_mode) && inode->i_rdev == dev;
				path_put(&node);
				return matches;
			}
		}
	}
#endif
	return false;
}

static atomic_t macho_devnode_gen = ATOMIC_INIT(1);

void darwin_bump_devnode_gen(void)
{
	if ((u32)atomic_inc_return(&macho_devnode_gen) == 0 ||
	    (u32)atomic_read(&macho_devnode_gen) >= (1U << 30))
		atomic_set(&macho_devnode_gen, 1);
}

u32 macho_read_devnode_gen(void)
{
	return (u32)atomic_read(&macho_devnode_gen);
}

static void macho_statfs_cache_store(struct darwin_sb *dsb, unsigned int slot,
				     u32 tag, const char *src)
{
	if (!dsb || !tag || !src || !src[0])
		return;
	spin_lock(&dsb->statfs_src_lock);
	strscpy(dsb->statfs_src[slot], src, sizeof(dsb->statfs_src[slot]));
	dsb->statfs_src_gen[slot] = tag;
	spin_unlock(&dsb->statfs_src_lock);
}

static bool macho_statfs_cache_load(struct darwin_sb *dsb, unsigned int slot,
				    u32 tag, char *dst, size_t dst_size)
{
	bool hit = false;

	if (!dsb || !tag)
		return false;
	if (READ_ONCE(dsb->statfs_src_gen[slot]) != tag)
		return false;
	spin_lock(&dsb->statfs_src_lock);
	if (dsb->statfs_src_gen[slot] == tag && dsb->statfs_src[slot][0]) {
		strscpy(dst, dsb->statfs_src[slot], dst_size);
		hit = true;
	}
	spin_unlock(&dsb->statfs_src_lock);
	return hit;
}

static void macho_statfs_block_source(struct macho_statfs *out, const struct super_block *sb)
{
	snprintf(out->source, sizeof(out->source), "/dev/block/%u:%u",
		 MAJOR(sb->s_dev), MINOR(sb->s_dev));
}

#ifdef CONFIG_BLOCK
static bool macho_statfs_want_bsd_disk(void)
{
	struct path root __free(path_put) = {};
	struct path policy_root __free(path_put) = {};

	get_fs_root(current->fs, &root);
	darwin_get_policy_root(current->fs, &policy_root);
	return macho_recovery_verity_volume(root.dentry->d_sb) ||
	       (policy_root.dentry &&
		(macho_recovery_verity_volume(policy_root.dentry->d_sb) ||
		 macho_desktop_system_volume(policy_root.dentry->d_sb)));
}

/* Leave the BSD node that names sb in out->source and return true, if any. */
static bool macho_statfs_bsd_alias(struct macho_statfs *out, struct super_block *sb,
				   bool whole_root, unsigned int boot_slice, bool recovery_root)
{
	unsigned int partno;

	/* The underlying block device can have a physical IOMedia too.
	 * Prefer the published volume, but only once its alias actually
	 * names this superblock.
	 */
	if (boot_slice) {
		snprintf(out->source, sizeof(out->source), "/dev/" MACHO_BOOT_APFS_DISK "s%u",
			 boot_slice);
		if (macho_dev_node_matches(out->source, sb->s_dev))
			return true;
	}
	if (recovery_root) {
		strscpy(out->source, "/dev/" MACHO_RECOVERY_BSD_DISK_NAME);
		if (macho_dev_node_matches(out->source, sb->s_dev))
			return true;
		snprintf(out->source, sizeof(out->source), "/dev/%pg", sb->s_bdev);
		return macho_dev_node_matches(out->source, sb->s_dev);
	}
	if (whole_root || !macho_statfs_want_bsd_disk())
		return false;
	partno = bdev_is_partition(sb->s_bdev) ? bdev_partno(sb->s_bdev) : 0;
	for (unsigned int unit = 1; unit < 64; unit++) {
		char whole_node[24];

		if (partno)
			snprintf(out->source, sizeof(out->source), "/dev/disk%us%u", unit, partno);
		else
			snprintf(out->source, sizeof(out->source), "/dev/disk%u", unit);
		if (macho_dev_node_matches(out->source, sb->s_dev))
			return true;
		if (!partno)
			continue;
		snprintf(whole_node, sizeof(whole_node), "/dev/disk%u", unit);
		if (macho_dev_node_matches(whole_node, bdev_whole(sb->s_bdev)->bd_dev))
			return true;
	}
	return false;
}
#endif

static void macho_statfs_source(struct macho_statfs *out, struct super_block *sb,
				bool whole_root, unsigned int boot_slice)
{
	if (macho_apfs_statfs_source(sb, out->source, sizeof(out->source)) ||
	    macho_smbfs_statfs_source(sb, out->source, sizeof(out->source)))
		return;
	if (!sb->s_bdev)
		return;
#ifdef CONFIG_BLOCK
	{
		struct darwin_sb *dsb = darwin_sb(sb);
		bool recovery_root = whole_root && macho_recovery_verity_volume(sb) &&
				     !bdev_is_partition(sb->s_bdev);
		/* A volume keeps its boot slice, which qualifies its slot. */
		u32 tag = (macho_read_devnode_gen() << 2) | boot_slice;

		/*
		 * Cache the outcome even when no node names this superblock.
		 * Otherwise each getfsstat repeats every failed unit lookup for
		 * a mount without a BSD alias. Block node changes bump the tag.
		 */
		if (boot_slice || recovery_root || (!whole_root && macho_statfs_want_bsd_disk())) {
			if (macho_statfs_cache_load(dsb, whole_root, tag, out->source,
						    sizeof(out->source)))
				return;
			if (!macho_statfs_bsd_alias(out, sb, whole_root, boot_slice, recovery_root))
				macho_statfs_block_source(out, sb);
			macho_statfs_cache_store(dsb, whole_root, tag, out->source);
			return;
		}
	}
#endif
	macho_statfs_block_source(out, sb);
}

/* The desktop mount phase installs whole volumes below the verified System
 * root. Resolve the role on the volume representative so firmlink aliases
 * report the same flags without mistaking an arbitrary chroot for System.
 */
static unsigned int macho_statfs_boot_volume(struct macho_statfs *out,
					      const struct path *root,
					      const struct path *volume,
					      const char *name)
{
	struct super_block *sb = volume->mnt->mnt_sb;
	bool data = !strcmp(name, "/System/Volumes/Data");
	bool system = path_equal(root, volume);

	if (!system && !data && strcmp(name, "/System/Volumes/Preboot"))
		return 0;
	if (root->dentry != root->mnt->mnt_sb->s_root || volume->dentry != sb->s_root ||
	    !sb->s_bdev || !macho_desktop_system_volume(root->mnt->mnt_sb))
		return 0;
	if (system)
		return MACHO_BOOT_APFS_SYSTEM;
	if (data)
		out->extended_flags |= DARWIN_MNT_EXT_ROOT_DATA_VOL;
	else if (!macho_recovery_verity_volume(sb))
		return 0;
	out->flags |= DARWIN_MNT_DONTBROWSE;
	return data ? MACHO_BOOT_APFS_DATA : MACHO_BOOT_APFS_PREBOOT;
}

static int macho_statfs_mount(struct macho_statfs *out, const struct path *path)
{
	struct path mountpoint __free(path_put) = {};
	struct super_block *sb = path->mnt->mnt_sb;
	struct path root __free(path_put) = {};
	char *buffer = NULL, *name;
	bool whole_root;

	get_fs_root(current->fs, &root);
	/* Report the same volume representative as getfsstat, even through a bind. */
	if (!macho_volume_root(path, &root, &mountpoint))
		return 0;
	whole_root = path_equal(&mountpoint, &root) && root.dentry == sb->s_root;
	if (root.mnt == mountpoint.mnt) {
		name = "/";
	} else {
		buffer = __getname();
		if (!buffer)
			return -ENOMEM;
		name = __d_path(&mountpoint, &root, buffer, PATH_MAX);
	}

	/* A passed or detached fd can refer to a mount outside the caller's root. */
	if (!IS_ERR_OR_NULL(name)) {
		unsigned int boot_slice;

		strscpy(out->mountpoint, name);
		if (!strcmp(name, "/"))
			out->flags |= DARWIN_MNT_ROOTFS;
		else if (!strcmp(name, "/dev") || !strncmp(name, "/dev/", 5))
			out->flags |= DARWIN_MNT_DONTBROWSE;
		boot_slice = macho_statfs_boot_volume(out, &root, &mountpoint, name);
		/* Do not expose mount-source strings potentially naming a host path. */
		macho_statfs_source(out, sb, whole_root, boot_slice);
	}
	if (buffer)
		__putname(buffer);
	return 0;
}

static int macho_statfs_path(const struct path *path, void __user *dest)
{
	struct macho_statfs *out;
	struct super_block *sb = path->mnt->mnt_sb;
	struct kstatfs st;
	int error;

	error = vfs_statfs(path, &st);
	if (error)
		return error;
	if (!macho_dev_encodable(sb->s_dev) ||
	    st.f_frsize <= 0 || st.f_frsize > U32_MAX || st.f_bsize <= 0 || st.f_bsize > S32_MAX)
		return -EOVERFLOW;

	out = kzalloc_obj(*out);
	if (!out)
		return -ENOMEM;
	out->bsize = st.f_frsize;
	out->iosize = st.f_bsize;
	out->blocks = st.f_blocks;
	out->bfree = st.f_bfree;
	out->bavail = st.f_bavail;
	out->files = st.f_files;
	out->ffree = st.f_ffree;
	out->fsid = macho_filesystem_id(sb->s_dev, st.f_type);
	out->owner = macho_mount_owner_uid(sb);
	out->type = macho_fs_type_number(sb);
	out->flags = macho_statfs_flags(&st, sb);
	strscpy(out->type_name, macho_fs_type_name(sb));

	error = macho_statfs_mount(out, path);
	if (!error && copy_to_user(dest, out, sizeof(*out)))
		error = -EFAULT;
	kfree(out);
	return error;
}

long macho_getfsstat64(void __user *dest, int size, unsigned int flags)
{
	struct path *paths = NULL;
	int count, ret = 0;

	if (size < 0 || flags & ~7U)
		return -EINVAL;
	if (!dest)
		return macho_visible_mounts(NULL, 0, NULL);
	count = macho_visible_mounts(&paths, size / sizeof(struct macho_statfs), NULL);
	if (count < 0)
		return count;
	for (int i = 0; i < count; i++) {
		if (!ret)
			ret = macho_statfs_path(&paths[i], (struct macho_statfs __user *)dest + i);
		path_put(&paths[i]);
	}
	kvfree(paths);
	return ret ?: count;
}

long macho_vfsidlist(void __user *old, size_t __user *oldlen)
{
	struct path *paths = NULL;
	__kernel_fsid_t *ids;
	size_t bytes = 0, capacity = 0;
	int count, ret = 0;

	if (!old) {
		count = macho_visible_mounts(NULL, 0, NULL);
		if (count < 0)
			return count;
		bytes = count * sizeof(*ids);
		goto report;
	}

	if (oldlen && get_user(capacity, oldlen))
		return -EFAULT;

	/* Capture one extra path to detect a short buffer in the same snapshot. */
	count = macho_visible_mounts(&paths,
			min_t(size_t, capacity / sizeof(*ids) + 1, UINT_MAX), NULL);
	if (count < 0) {
		ret = count;
		goto report;
	}
	if (count > capacity / sizeof(*ids)) {
		ret = -ENOMEM;
		goto put_paths;
	}
	ids = kvmalloc_array(count, sizeof(*ids), GFP_KERNEL_ACCOUNT);
	if (!ids) {
		ret = -ENOMEM;
		goto put_paths;
	}
	for (int i = 0; i < count; i++) {
		dev_t dev = paths[i].mnt->mnt_sb->s_dev;
		struct kstatfs st;

		if (!macho_dev_encodable(dev)) {
			ret = -EOVERFLOW;
			break;
		}
		ret = vfs_statfs(&paths[i], &st);
		if (ret)
			break;
		ids[i] = macho_filesystem_id(dev, st.f_type);
	}
	if (!ret) {
		bytes = count * sizeof(*ids);
		if (copy_to_user(old, ids, bytes))
			ret = -EFAULT;
	}
	kvfree(ids);
put_paths:
	for (int i = 0; i < count; i++)
		path_put(&paths[i]);
	kvfree(paths);
report:
	if ((!ret || ret == -ENOMEM) && oldlen && put_user(bytes, oldlen))
		return -EFAULT;
	return ret;
}

#define DARWIN_VFS_CTL_VERS1	1
#define DARWIN_VFS_CTL_QUERY	0x00010003
#define DARWIN_VFS_CTL_STATFS64	0x0001000B

struct macho_vfsidctl {
	s32 vc_vers;
	__kernel_fsid_t vc_fsid;
	u32 vc_pad;
	u64 vc_ptr;
	u64 vc_len;
	u32 vc_spare[12];
};

struct macho_vfsquery {
	u32 vq_flags;
	u32 vq_spare[31];
};

static_assert(sizeof(struct macho_vfsidctl) == 80);
static_assert(offsetof(struct macho_vfsidctl, vc_ptr) == 16);
static_assert(sizeof(struct macho_vfsquery) == 128);

long macho_vfs_ctlbyfsid(int cmd, void __user *old, size_t __user *oldlen,
			 const void __user *new, size_t newlen)
{
	struct macho_vfsidctl vc;
	struct path *paths = NULL;
	struct path matched = {};
	int count, ret = 0;
	bool found = false;
	size_t avail = 0;

	if (!new || newlen != sizeof(vc))
		return -EINVAL;
	if (copy_from_user(&vc, new, sizeof(vc)))
		return -EFAULT;
	if (vc.vc_vers != DARWIN_VFS_CTL_VERS1)
		return -EINVAL;
	if (cmd != DARWIN_VFS_CTL_QUERY && cmd != DARWIN_VFS_CTL_STATFS64)
		return -EOPNOTSUPP;

	count = macho_visible_mounts(&paths, 256, NULL);
	if (count < 0)
		return count;
	for (int i = 0; i < count; i++) {
		struct super_block *sb = paths[i].mnt->mnt_sb;
		struct kstatfs st;

		if (found || !macho_dev_encodable(sb->s_dev) ||
		    macho_device_number(sb->s_dev) != (u32)vc.vc_fsid.val[0])
			continue;
		if (vc.vc_fsid.val[1]) {
			if (vfs_statfs(&paths[i], &st))
				continue;
			if ((u32)st.f_type != (u32)vc.vc_fsid.val[1])
				continue;
		}
		matched = paths[i];
		path_get(&matched);
		found = true;
	}
	for (int i = 0; i < count; i++)
		path_put(&paths[i]);
	kvfree(paths);

	if (!found)
		return -ENOENT;

	if (oldlen && get_user(avail, oldlen)) {
		path_put(&matched);
		return -EFAULT;
	}

	if (cmd == DARWIN_VFS_CTL_QUERY) {
		struct macho_vfsquery vq = {};
		size_t need = sizeof(vq);

		if (oldlen && put_user(need, oldlen))
			ret = -EFAULT;
		else if (old) {
			if (avail < need)
				ret = -ENOMEM;
			else if (copy_to_user(old, &vq, need))
				ret = -EFAULT;
		}
	} else {
		size_t need = sizeof(struct macho_statfs);

		if (oldlen && put_user(need, oldlen))
			ret = -EFAULT;
		else if (old) {
			if (avail < need)
				ret = -ENOMEM;
			else
				ret = macho_statfs_path(&matched, old);
		}
	}
	path_put(&matched);
	return ret;
}

struct macho_legacy_statfs {
	s16 otype;
	s16 oflags;
	s64 bsize, iosize, blocks, bfree, bavail, files, ffree;
	__kernel_fsid_t fsid;
	u32 owner;
	s16 reserved1, type;
	s64 flags;
	s64 reserved2[2];
	char fstypename[15];
	char mntonname[90];
	char mntfromname[90];
	char reserved3;
	s64 reserved4[4];
};

static_assert(sizeof(struct macho_legacy_statfs) == 336);
static_assert(offsetof(struct macho_legacy_statfs, fstypename) == 104);

static int macho_statfs_legacy_path(const struct path *path, void __user *dest)
{
	struct macho_statfs *full __free(kfree) = NULL;
	struct macho_legacy_statfs *out __free(kfree) = NULL;
	struct super_block *sb = path->mnt->mnt_sb;
	struct kstatfs st;
	int error;

	error = vfs_statfs(path, &st);
	if (error)
		return error;
	if (!macho_dev_encodable(sb->s_dev) || st.f_frsize <= 0 || st.f_bsize <= 0)
		return -EOVERFLOW;

	full = kzalloc_obj(*full);
	out = kzalloc_obj(*out);
	if (!full || !out)
		return -ENOMEM;
	full->flags = macho_statfs_flags(&st, sb);
	error = macho_statfs_mount(full, path);
	if (error)
		return error;

	out->bsize = st.f_frsize;
	out->iosize = st.f_bsize;
	out->blocks = min_t(u64, st.f_blocks, S64_MAX);
	out->bfree = min_t(u64, st.f_bfree, S64_MAX);
	out->bavail = min_t(u64, st.f_bavail, S64_MAX);
	out->files = min_t(u64, st.f_files, S64_MAX);
	out->ffree = min_t(u64, st.f_ffree, S64_MAX);
	out->fsid = macho_filesystem_id(sb->s_dev, st.f_type);
	out->type = (s16)macho_fs_type_number(sb);
	out->otype = out->type;
	out->flags = full->flags;
	out->oflags = (s16)(full->flags & 0xffff);
	strscpy(out->fstypename, macho_fs_type_name(sb), sizeof(out->fstypename));
	strscpy(out->mntonname, full->mountpoint, sizeof(out->mntonname));
	strscpy(out->mntfromname, full->source, sizeof(out->mntfromname));

	return copy_to_user(dest, out, sizeof(*out)) ? -EFAULT : 0;
}

long macho_getfsstat_legacy(void __user *dest, int size, unsigned int flags)
{
	struct path *paths = NULL;
	int count, ret = 0;

	if (size < 0 || flags & ~7U)
		return -EINVAL;
	if (!dest)
		return macho_visible_mounts(NULL, 0, NULL);
	count = macho_visible_mounts(&paths, size / sizeof(struct macho_legacy_statfs), NULL);
	if (count < 0)
		return count;
	for (int i = 0; i < count; i++) {
		if (!ret)
			ret = macho_statfs_legacy_path(&paths[i],
				(struct macho_legacy_statfs __user *)dest + i);
		path_put(&paths[i]);
	}
	kvfree(paths);
	return ret ?: count;
}

int macho_statfs_legacy(unsigned long subject, void __user *dest, bool fd)
{
	unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;
	struct path path;
	int error;

	if (fd) {
		CLASS(fd_raw, f)((unsigned int)subject);

		if (fd_empty(f))
			return -EBADF;
		return macho_statfs_legacy_path(&fd_file(f)->f_path, dest);
	}

	CLASS(filename, name)((const char __user *)subject);
retry:
	error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
	if (!error) {
		error = macho_statfs_legacy_path(&path, dest);
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}

int macho_statfs64(unsigned long subject, void __user *dest, bool fd)
{
	unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;
	struct path path;
	int error;

	if (fd) {
		CLASS(fd_raw, f)((unsigned int)subject);

		if (fd_empty(f))
			return -EBADF;
		return macho_statfs_path(&fd_file(f)->f_path, dest);
	}

	CLASS(filename, name)((const char __user *)subject);
retry:
	error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
	if (!error) {
		error = macho_statfs_path(&path, dest);
		path_put(&path);
		if (retry_estale(error, lookup_flags)) {
			lookup_flags |= LOOKUP_REVAL;
			goto retry;
		}
	}
	return error;
}
