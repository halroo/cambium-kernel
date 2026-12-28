// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/namespace.c. */
#include <linux/anon_inodes.h>
#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/gfp.h>
#include <linux/magic.h>
#include <linux/macho_apfs.h>
#include <linux/macho_fs.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_sandbox.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/nsproxy.h>
#include <linux/rbtree.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <uapi/linux/mount.h>

#include "internal.h"
#include "mount.h"
#include "volume_group.h"

static inline struct mount *node_to_mount(struct rb_node *node)
{
	return node ? rb_entry(node, struct mount, mnt_node) : NULL;
}

#define MACHO_MNT_UPDATE		0x00010000U
#define MACHO_MNT_DONTBROWSE		0x00100000U
#define MACHO_MNT_IGNORE_OWNERSHIP	0x00200000U
#define MACHO_MNT_NOEXEC		0x00000004U
#define MACHO_MNT_NOSUID		0x00000008U
#define MACHO_MNT_NODEV			0x00000010U

struct macho_mnt_owner_rec {
	const struct super_block *sb;
	dev_t s_dev;
	kuid_t owner;
	bool dontbrowse;
};

static DEFINE_SPINLOCK(macho_mnt_owner_lock);
static struct macho_mnt_owner_rec macho_mnt_owners[64];
static unsigned int macho_mnt_owner_rotor;

u32 macho_mount_owner_uid(const struct super_block *sb);

static void macho_record_mount_owner_sb(const struct super_block *sb,
					kuid_t owner, bool dontbrowse)
{
	int free_slot = -1;

	if (!sb)
		return;
	guard(spinlock)(&macho_mnt_owner_lock);
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
		if (macho_mnt_owners[i].sb == sb &&
		    macho_mnt_owners[i].s_dev == sb->s_dev) {
			macho_mnt_owners[i].owner = owner;
			macho_mnt_owners[i].dontbrowse = dontbrowse;
			return;
		}
		if (!macho_mnt_owners[i].sb && free_slot < 0)
			free_slot = (int)i;
	}
	if (free_slot < 0)
		free_slot = (int)(macho_mnt_owner_rotor++ %
				  ARRAY_SIZE(macho_mnt_owners));
	macho_mnt_owners[free_slot] = (struct macho_mnt_owner_rec) {
		.sb = sb,
		.s_dev = sb->s_dev,
		.owner = owner,
		.dontbrowse = dontbrowse,
	};
}

static void macho_set_mount_dontbrowse_sb(const struct super_block *sb,
					  bool dontbrowse)
{
	int free_slot = -1;

	if (!sb)
		return;
	guard(spinlock)(&macho_mnt_owner_lock);
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
		if (macho_mnt_owners[i].sb == sb &&
		    macho_mnt_owners[i].s_dev == sb->s_dev) {
			macho_mnt_owners[i].dontbrowse = dontbrowse;
			return;
		}
		if (!macho_mnt_owners[i].sb && free_slot < 0)
			free_slot = (int)i;
	}
	if (!dontbrowse)
		return;
	if (free_slot < 0)
		free_slot = (int)(macho_mnt_owner_rotor++ %
				  ARRAY_SIZE(macho_mnt_owners));
	macho_mnt_owners[free_slot] = (struct macho_mnt_owner_rec) {
		.sb = sb,
		.s_dev = sb->s_dev,
		.owner = GLOBAL_ROOT_UID,
		.dontbrowse = true,
	};
}

bool macho_mount_is_dontbrowse(const struct super_block *sb)
{
	if (!sb)
		return false;
	guard(spinlock)(&macho_mnt_owner_lock);
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
		if (macho_mnt_owners[i].sb == sb &&
		    macho_mnt_owners[i].s_dev == sb->s_dev)
			return macho_mnt_owners[i].dontbrowse;
	}
	return false;
}

static void macho_clear_mount_owner_sb(const struct super_block *sb)
{
	if (!sb)
		return;
	guard(spinlock)(&macho_mnt_owner_lock);
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
		if (macho_mnt_owners[i].sb == sb &&
		    macho_mnt_owners[i].s_dev == sb->s_dev)
			macho_mnt_owners[i] = (struct macho_mnt_owner_rec){};
	}
}

static bool macho_mount_owned_by_caller(const struct super_block *sb)
{
	kuid_t caller = current_fsuid();

	if (!sb || !uid_valid(caller))
		return false;
	guard(spinlock)(&macho_mnt_owner_lock);
	for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
		if (macho_mnt_owners[i].sb == sb &&
		    macho_mnt_owners[i].s_dev == sb->s_dev)
			return uid_eq(macho_mnt_owners[i].owner, caller);
	}
	return false;
}

u32 macho_mount_owner_uid(const struct super_block *sb)
{
	kuid_t owner = GLOBAL_ROOT_UID;
	bool found = false;

	if (!sb)
		return 0;
	scoped_guard(spinlock, &macho_mnt_owner_lock) {
		for (unsigned int i = 0; i < ARRAY_SIZE(macho_mnt_owners); i++) {
			if (macho_mnt_owners[i].sb == sb &&
			    macho_mnt_owners[i].s_dev == sb->s_dev) {
				owner = macho_mnt_owners[i].owner;
				found = true;
				break;
			}
		}
	}
	if (!found)
		return 0;
	return from_kuid_munged(current_user_ns(), owner);
}

static bool macho_target_dir_owned_by_caller(const struct path *target)
{
	struct inode *ino = target && target->dentry ?
			    d_backing_inode(target->dentry) : NULL;

	return ino && uid_valid(current_fsuid()) &&
	       uid_eq(ino->i_uid, current_fsuid());
}

static bool macho_covered_dir_owned_by_caller(struct vfsmount *mnt)
{
	struct dentry *mp_dentry = NULL;
	bool owned = false;

	if (!mnt)
		return false;
	scoped_guard(namespace_shared) {
		struct mount *m = real_mount(mnt);

		if (mnt_has_parent(m) && m->mnt_mountpoint)
			mp_dentry = dget(m->mnt_mountpoint);
	}
	if (mp_dentry) {
		struct inode *ino = d_backing_inode(mp_dentry);

		owned = ino && uid_valid(current_fsuid()) &&
			uid_eq(ino->i_uid, current_fsuid());
		dput(mp_dentry);
	}
	return owned;
}

static bool macho_can_user_unmount(const struct path *target)
{
	struct path root __free(path_put) = {};

	if (!target || !target->mnt || !target->dentry)
		return false;
	if (target->dentry != target->mnt->mnt_sb->s_root)
		return false;
	if (current->fs) {
		get_fs_root(current->fs, &root);
		if (target->mnt == root.mnt)
			return false;
	}
	return macho_mount_owned_by_caller(target->mnt->mnt_sb) ||
	       macho_covered_dir_owned_by_caller(target->mnt);
}

static int macho_elevate_mount_cap(bool elevate, const struct cred **out_old,
				   struct cred **out_new)
{
	struct cred *nc;

	*out_old = NULL;
	*out_new = NULL;
	if (!elevate)
		return 0;
	nc = prepare_creds();
	if (!nc)
		return -ENOMEM;
	cap_raise(nc->cap_effective, CAP_SYS_ADMIN);
	*out_old = override_creds(nc);
	*out_new = nc;
	return 0;
}

static void macho_restore_mount_cap(const struct cred *old_cred,
				    struct cred *new_cred)
{
	if (new_cred) {
		revert_creds(old_cred);
		put_cred(new_cred);
	}
}

int macho_smbfs_mount_volume(struct path *target, u32 flags,
			     const void __user *data);
__weak int macho_smbfs_mount_volume(struct path *target, u32 flags,
				    const void __user *data)
{
	return -EOPNOTSUPP;
}

static void macho_apply_mount_sb_flags(const struct path *target, u32 flags,
				       kuid_t owner_uid)
{
	struct path mounted __free(path_put) = *target;

	path_get(&mounted);
	while (follow_down_one(&mounted))
		;
	if (flags & MACHO_MNT_IGNORE_OWNERSHIP)
		mounted.mnt->mnt_sb->s_iflags |= SB_I_MACHO_IGNORE_OWNERSHIP;
	macho_record_mount_owner_sb(mounted.mnt->mnt_sb, owner_uid,
				    (flags & MACHO_MNT_DONTBROWSE) != 0);
}

static unsigned long macho_mount_flags(u32 flags)
{
	unsigned long native = 0;

	if (flags & 0x00000001)
		native |= MS_RDONLY;
	if (flags & 0x00000002)
		native |= MS_SYNCHRONOUS;
	if (flags & 0x00000004)
		native |= MS_NOEXEC;
	if (flags & 0x00000008)
		native |= MS_NOSUID;
	if (flags & 0x00000010)
		native |= MS_NODEV;
	if (flags & 0x10000000)
		native |= MS_NOATIME;
	else
		native |= MS_STRICTATIME;
	return native;
}

struct macho_hfs_mount_args {
	const char __user *fspec;
	u32 hfs_uid;
	u32 hfs_gid;
	u16 hfs_mask;
	u16 pad;
	u32 hfs_encoding;
	struct {
		s32 tz_minuteswest;
		s32 tz_dsttime;
	} hfs_timezone;
	s32 flags;
};

static_assert(offsetof(struct macho_hfs_mount_args, hfs_encoding) == 20);
static_assert(offsetof(struct macho_hfs_mount_args, flags) == 32);

static long macho_mount_target(const char __user *type, struct path *target,
			       u32 flags, const void __user *data)
{
	const u32 tmpfs_supported = 0x0000001f | 0x08000000 | 0x10000000 | 0x80000000;
	const u32 disk_supported = tmpfs_supported | 0x00000020 | 0x00000040 |
				   0x00000080 | 0x00000200 | 0x00000400 |
				   0x00001000 | 0x00002000 | 0x00008000 |
				   0x00100000 | 0x00200000 | 0x00400000 |
				   0x00800000 | 0x01000000 | 0x02000000 |
				   0x04000000;
	struct {
		u64 pages;
		u64 nodes;
		u64 flags;
	} tmpfs;
	struct {
		const char __user *fspec;
		u32 uid, gid;
		u16 mask, pad;
		u32 flags, magic;
		s32 gmtoff;
		char label[64];
	} msdos;
	struct {
		const char __user *fspec;
		u32 magic, uid, gid;
		u16 mask, pad;
		s32 gmtoff;
		u32 flags;
	} exfat;
	struct macho_hfs_mount_args hfs;
	struct kstat stat;
	char fs_name[16];
	char dev_name[64];
	const char *linux_fs = "tmpfs";
	const char *source = "tmpfs";
	char *options;
	bool is_msdos = false, is_exfat = false, is_hfs = false;
	bool is_cd9660 = false, is_udf = false, is_disk = false;
	bool has_uid_gid = false;
	bool privileged;
	kuid_t caller_fsuid = current_fsuid();
	const struct cred *old_cred = NULL;
	struct cred *elev_cred = NULL;
	u16 mask = 0755;
	uid_t uid = 0;
	gid_t gid = 0;
	int ret;

	/* The Darwin entry takes binary filesystem options, unlike Linux mount. */
	if (seccomp_mode(&current->seccomp))
		return -EOPNOTSUPP;
	ret = strncpy_from_user(fs_name, type, sizeof(fs_name));
	if (ret < 0)
		return ret;
	if (ret == sizeof(fs_name))
		return -EOPNOTSUPP;
	if (!d_is_dir(target->dentry))
		return -ENOTDIR;
	privileged = may_mount();

	/* XNU treats a mount on the boot volume root as an update. */
	if (!(flags & MACHO_MNT_UPDATE) && target->dentry == target->mnt->mnt_sb->s_root) {
		struct path root __free(path_put) = {};

		darwin_get_policy_root(current->fs, &root);
		if (path_equal(target, &root))
			flags |= MACHO_MNT_UPDATE;
	}
	if (flags & MACHO_MNT_UPDATE) {
		struct super_block *sb = target->mnt->mnt_sb;
		unsigned long native;

		if (!path_mounted(target) || target->dentry != sb->s_root)
			return -EINVAL;
		if (!privileged && !macho_mount_owned_by_caller(sb))
			return -EPERM;
		ret = macho_sandbox_check_path(MACHO_SB_OP_FILE_MOUNT_UPDATE,
					       target);
		if (ret)
			return ret;
		if (!privileged) {
			flags |= MACHO_MNT_NOSUID | MACHO_MNT_NODEV;
			if (target->mnt->mnt_flags & MNT_NOEXEC)
				flags |= MACHO_MNT_NOEXEC;
		}
		/* Dispatch to the mounted filesystem. Darwin tmpfs ignores the
		 * new type and data and retains the original block/inode limits.
		 */
		if (sb->s_magic == MACHO_APFS_SUPER_MAGIC) {
			if (flags & ~(MACHO_MNT_UPDATE | disk_supported))
				return -EOPNOTSUPP;
			native = macho_mount_flags(flags) | MS_REMOUNT;
			if (target->mnt->mnt_flags & MNT_NOSYMFOLLOW)
				native |= MS_NOSYMFOLLOW;
			ret = macho_elevate_mount_cap(!privileged, &old_cred,
						      &elev_cred);
			if (ret)
				return ret;
			ret = path_mount(NULL, target, "apfs", native, NULL);
			macho_restore_mount_cap(old_cred, elev_cred);
			if (!ret) {
				if (flags & MACHO_MNT_IGNORE_OWNERSHIP)
					sb->s_iflags |= SB_I_MACHO_IGNORE_OWNERSHIP;
				else
					sb->s_iflags &= ~SB_I_MACHO_IGNORE_OWNERSHIP;
				macho_set_mount_dontbrowse_sb(
					sb, (flags & MACHO_MNT_DONTBROWSE) != 0);
				macho_fs_event_signal(MACHO_VQ_UPDATE);
			}
			return ret;
		}
		if (strcmp(sb->s_type->name, "tmpfs") || darwin_shm_backing(target) ||
		    (flags & ~(MACHO_MNT_UPDATE |
			       ((sb->s_iflags & SB_I_MACHO_BSD_FLAGS) ?
				disk_supported : tmpfs_supported))))
			return -EOPNOTSUPP;
		native = macho_mount_flags(flags) | MS_REMOUNT;
		native |= sb->s_flags & (SB_LAZYTIME | SB_I_VERSION | SB_DIRSYNC | SB_MANDLOCK);
		if (target->mnt->mnt_flags & MNT_NOSYMFOLLOW)
			native |= MS_NOSYMFOLLOW;
		ret = macho_elevate_mount_cap(!privileged, &old_cred, &elev_cred);
		if (ret)
			return ret;
		ret = path_mount(NULL, target, "tmpfs", native, NULL);
		macho_restore_mount_cap(old_cred, elev_cred);
		if (!ret) {
			macho_set_mount_dontbrowse_sb(
				sb, (flags & MACHO_MNT_DONTBROWSE) != 0);
			macho_fs_event_signal(MACHO_VQ_UPDATE);
		}
		return ret;
	}

	if (!privileged) {
		if (!macho_target_dir_owned_by_caller(target))
			return -EPERM;
		flags |= MACHO_MNT_NOSUID | MACHO_MNT_NODEV;
		if (target->mnt->mnt_flags & MNT_NOEXEC)
			flags |= MACHO_MNT_NOEXEC;
	}

	ret = macho_sandbox_check_path(MACHO_SB_OP_FILE_MOUNT, target);
	if (ret)
		return ret;

	if (!strcmp(fs_name, "apfs")) {
		const char __user *fspec = NULL;

		if (flags & ~disk_supported)
			return -EOPNOTSUPP;
		if (!data)
			return -EINVAL;
		if (copy_from_user(&fspec, data, sizeof(fspec)))
			return -EFAULT;
		if (!fspec)
			return (path_mounted(target) &&
				target->dentry == target->mnt->mnt_sb->s_root) ?
			       -EBUSY : -EINVAL;
		ret = strncpy_from_user(dev_name, fspec, sizeof(dev_name));
		if (ret < 0)
			return ret;
		if (ret < 6 || ret == sizeof(dev_name) ||
		    strncmp(dev_name, "/dev/", 5) || strstr(dev_name, ".."))
			return -EINVAL;
		ret = macho_elevate_mount_cap(!privileged, &old_cred, &elev_cred);
		if (ret)
			return ret;
		ret = macho_apfs_mount_volume(dev_name, target, flags);
		macho_restore_mount_cap(old_cred, elev_cred);
		if (!ret) {
			macho_apply_mount_sb_flags(target, flags, caller_fsuid);
			macho_fs_event_signal(MACHO_VQ_MOUNT);
		}
		return ret;
	}

	if (!strcmp(fs_name, "smbfs")) {
		if (flags & ~disk_supported)
			return -EOPNOTSUPP;
		ret = macho_elevate_mount_cap(!privileged, &old_cred, &elev_cred);
		if (ret)
			return ret;
		ret = macho_smbfs_mount_volume(target, flags, data);
		macho_restore_mount_cap(old_cred, elev_cred);
		if (!ret) {
			macho_apply_mount_sb_flags(target, flags, caller_fsuid);
			macho_fs_event_signal(MACHO_VQ_MOUNT);
		}
		return ret;
	}

	is_msdos = !strcmp(fs_name, "msdos");
	is_exfat = !strcmp(fs_name, "exfat");
	is_hfs = !strcmp(fs_name, "hfs");
	is_cd9660 = !strcmp(fs_name, "cd9660");
	is_udf = !strcmp(fs_name, "udf");
	is_disk = is_msdos || is_exfat || is_hfs || is_cd9660 || is_udf;
	if (!is_disk && strcmp(fs_name, "tmpfs"))
		return -EOPNOTSUPP;
	if (is_disk) {
		if (is_msdos)
			linux_fs = "vfat";
		else if (is_exfat)
			linux_fs = "exfat";
		else if (is_hfs)
			linux_fs = "hfsplus";
		else if (is_cd9660)
			linux_fs = "iso9660";
		else
			linux_fs = "udf";
		if ((flags & ~disk_supported) || !macho_fs_type_registered(linux_fs))
			return -EOPNOTSUPP;
	} else if ((flags & ~tmpfs_supported) || !IS_ENABLED(CONFIG_TMPFS)) {
		return -EOPNOTSUPP;
	}
	if (is_disk) {
		const char __user *fspec = NULL;
		u32 arg_uid = 0, arg_gid = 0;

		if (!data)
			return -EINVAL;
		if (is_msdos) {
			if (copy_from_user(&msdos, data, sizeof(msdos)))
				return -EFAULT;
			if (msdos.magic != 0xe4eff301U)
				return -EINVAL;
			fspec = msdos.fspec;
			arg_uid = msdos.uid;
			arg_gid = msdos.gid;
			mask = msdos.mask & 0777;
			has_uid_gid = true;
		} else if (is_exfat) {
			if (copy_from_user(&exfat, data, sizeof(exfat)))
				return -EFAULT;
			if (exfat.magic != 0xd4c1c6f8U)
				return -EINVAL;
			fspec = exfat.fspec;
			arg_uid = exfat.uid;
			arg_gid = exfat.gid;
			mask = exfat.mask & 0777;
			has_uid_gid = true;
		} else if (is_hfs) {
			if (copy_from_user(&hfs, data,
					   offsetof(struct macho_hfs_mount_args, flags) +
					   sizeof(hfs.flags)))
				return -EFAULT;
			fspec = hfs.fspec;
			arg_uid = hfs.hfs_uid;
			arg_gid = hfs.hfs_gid;
			mask = hfs.hfs_mask & 0777;
			if ((flags & 0x00200000U) ||
			    (arg_uid != 0 && arg_uid != U32_MAX && arg_uid != 99))
				has_uid_gid = true;
		} else {
			if (copy_from_user(&fspec, data, sizeof(fspec)))
				return -EFAULT;
		}
		if (!fspec)
			return (path_mounted(target) &&
				target->dentry == target->mnt->mnt_sb->s_root) ?
			       -EBUSY : -EINVAL;
		ret = strncpy_from_user(dev_name, fspec, sizeof(dev_name));
		if (ret < 0)
			return ret;
		if (ret < 6 || ret == sizeof(dev_name) || strncmp(dev_name, "/dev/", 5) ||
		    strstr(dev_name, ".."))
			return -EINVAL;
		if (has_uid_gid) {
			kuid_t kuid = make_kuid(current_user_ns(), arg_uid);
			kgid_t kgid = make_kgid(current_user_ns(), arg_gid);

			if (!uid_valid(kuid) || !gid_valid(kgid)) {
				if (is_hfs) {
					has_uid_gid = false;
				} else {
					return -EINVAL;
				}
			} else {
				uid = from_kuid(&init_user_ns, kuid);
				gid = from_kgid(&init_user_ns, kgid);
			}
		}
		source = dev_name;
	} else {
		if (copy_from_user(&tmpfs, data, sizeof(tmpfs)))
			return -EFAULT;
		/* Bit zero selects case-insensitive lookup on the entire volume. */
		if (tmpfs.flags & ~1ULL ||
		    (tmpfs.flags && !(IS_ENABLED(CONFIG_UNICODE) && IS_ENABLED(CONFIG_TMPFS_XATTR))))
			return -EOPNOTSUPP;
		if (!tmpfs.pages || tmpfs.pages > LONG_MAX || !tmpfs.nodes)
			return -EINVAL;
	}

	if (!is_disk) {
		/* The Darwin tmpfs root starts with the covered directory's attributes. */
		ret = vfs_getattr(target, &stat, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
		if (ret)
			return ret;
		uid = from_kuid(current_user_ns(), stat.uid);
		gid = from_kgid(current_user_ns(), stat.gid);
		if (uid == (uid_t)-1 || gid == (gid_t)-1)
			return -EINVAL;
	}

	options = (char *)get_zeroed_page(GFP_KERNEL);
	if (!options)
		return -ENOMEM;
	if (is_msdos) {
		snprintf(options, PAGE_SIZE,
			 "uid=%u,gid=%u,fmask=%04o,dmask=%04o,shortname=mixed,utf8=1",
			 uid, gid, (~mask) & 0777, (~mask) & 0777);
	} else if (is_exfat) {
		snprintf(options, PAGE_SIZE, "uid=%u,gid=%u,fmask=%04o,dmask=%04o",
			 uid, gid, (~mask) & 0777, (~mask) & 0777);
	} else if (is_hfs) {
		size_t off = 0;

		if (has_uid_gid)
			off += scnprintf(options + off, PAGE_SIZE - off,
					 "uid=%u,gid=%u", uid, gid);
		if (mask)
			off += scnprintf(options + off, PAGE_SIZE - off,
					 "%sumask=%04o", off ? "," : "",
					 (~mask) & 0777);
		if (!(flags & 0x00000001U))
			off += scnprintf(options + off, PAGE_SIZE - off,
					 "%sforce", off ? "," : "");
	} else if (is_cd9660 || is_udf) {
		strscpy(options, "utf8", PAGE_SIZE);
	} else {
		snprintf(options, PAGE_SIZE,
			 "nr_blocks=%llu,nr_inodes=%llu,uid=%u,gid=%u,mode=%o%s",
			 tmpfs.pages, tmpfs.nodes, uid, gid, stat.mode & 07777,
			 tmpfs.flags ? ",casefold,root_casefold" : "");
	}
	ret = macho_elevate_mount_cap(!privileged, &old_cred, &elev_cred);
	if (ret) {
		free_page((unsigned long)options);
		return ret;
	}
	ret = path_mount(source, target, linux_fs, macho_mount_flags(flags),
			 options[0] ? options : NULL);
	macho_restore_mount_cap(old_cred, elev_cred);
	free_page((unsigned long)options);
	if (!ret) {
		macho_apply_mount_sb_flags(target, flags, caller_fsuid);
		macho_fs_event_signal(MACHO_VQ_MOUNT);
	}
	return ret;
}

long macho_mount(const char __user *type, const char __user *directory,
		 u32 flags, const void __user *data)
{
	struct path path __free(path_put) = {};
	unsigned int lookup = LOOKUP_DIRECTORY | LOOKUP_FOLLOW;
	int ret;

	if (flags & 0x08000000) /* Darwin MNT_NOFOLLOW applies to the whole path. */
		lookup |= LOOKUP_NO_SYMLINKS;
	ret = user_path_at(AT_FDCWD, directory, lookup, &path);
	if (ret)
		return ret;
	return macho_mount_target(type, &path, flags, data);
}

long macho_mac_mount(const char __user *type, const char __user *directory,
		     u32 flags, const void __user *data,
		     const void __user *mac_p)
{
	if (mac_p) {
		struct {
			u64 buflen;
			u64 string;
		} mac64;
		char label[128];
		long len;

		if (copy_from_user(&mac64, mac_p, sizeof(mac64)))
			return -EFAULT;
		if (mac64.buflen < 2 || mac64.buflen > 4096)
			return -EINVAL;
		len = strncpy_from_user(label, u64_to_user_ptr(mac64.string),
					min_t(u64, mac64.buflen, sizeof(label)));
		if (len < 0)
			return len;
	}
	return macho_mount(type, directory, flags, data);
}

long macho_fmount(const char __user *type, int fd, u32 flags,
		  const void __user *data)
{
	CLASS(fd, f)(fd);
	struct path target;

	if (fd_empty(f))
		return -EBADF;
	target = fd_file(f)->f_path;
	return macho_mount_target(type, &target, flags, data);
}

static const struct file_operations macho_revoked_fops = {};

static bool macho_mount_has_non_evtonly_users(struct vfsmount *mnt)
{
	struct task_struct *g, *p;
	bool busy = false;

	rcu_read_lock();
	for_each_process_thread(g, p) {
		struct fs_struct *fs;
		struct files_struct *files;

		task_lock(p);
		fs = p->fs;
		if (fs) {
			read_seqlock_excl(&fs->seq);
			if (fs->pwd.mnt == mnt || fs->root.mnt == mnt)
				busy = true;
			read_sequnlock_excl(&fs->seq);
		}
		files = p->files;
		if (!busy && files) {
			struct fdtable *fdt;
			unsigned int i;

			spin_lock(&files->file_lock);
			fdt = files_fdtable(files);
			for (i = 0; i < fdt->max_fds; i++) {
				struct file *f = files_lookup_fd_locked(files, i);

				if (f && f->f_path.mnt == mnt &&
				    !(f->f_mode & FMODE_MACHO_EVTONLY)) {
					busy = true;
					break;
				}
			}
			spin_unlock(&files->file_lock);
		}
		task_unlock(p);
		if (busy)
			break;
	}
	rcu_read_unlock();
	return busy;
}

/*
 * XNU O_EVTONLY descriptors increment v_kusecount so (v_usecount - v_kusecount) == 0
 * and never block unforced unmount(); vflush() reclaims their vnodes and delivers
 * VNODE_NOTE_REVOKE. MNT_FORCE (FORCECLOSE) revokes remaining descriptors as well.
 */
static void macho_revoke_mount_fds(struct vfsmount *mnt, bool force)
{
	struct macho_vnode_fsmark *detached_marks = NULL;
	unsigned int pass;

	for (pass = 0; pass < 8; pass++) {
		struct task_struct *target_task = NULL;
		unsigned int target_fd = 0;
		struct task_struct *g, *p;

		rcu_read_lock();
		for_each_process_thread(g, p) {
			struct files_struct *files;
			struct fdtable *fdt;
			unsigned int i;

			task_lock(p);
			files = p->files;
			if (files) {
				spin_lock(&files->file_lock);
				fdt = files_fdtable(files);
				for (i = 0; i < fdt->max_fds; i++) {
					struct file *f = files_lookup_fd_locked(files, i);

					if (f && f->f_path.mnt == mnt &&
					    (force || (f->f_mode & FMODE_MACHO_EVTONLY))) {
						target_task = get_task_struct(p);
						target_fd = i;
						break;
					}
				}
				spin_unlock(&files->file_lock);
			}
			task_unlock(p);
			if (target_task)
				break;
		}
		rcu_read_unlock();

		if (!target_task)
			break;

		while (target_task) {
			struct file *revoked;
			struct file *old_file = NULL;
			struct files_struct *files_ref = NULL;
			bool more = false;

			revoked = anon_inode_getfile("[darwin-revoked]",
						     &macho_revoked_fops, NULL, O_RDONLY);
			if (IS_ERR(revoked)) {
				put_task_struct(target_task);
				goto out_flush;
			}

			task_lock(target_task);
			if (target_task->files) {
				struct files_struct *files = target_task->files;
				struct fdtable *fdt;
				struct file *f;
				unsigned int i;

				spin_lock(&files->file_lock);
				fdt = files_fdtable(files);
				f = files_lookup_fd_locked(files, target_fd);
				if (f && f->f_path.mnt == mnt &&
				    (force || (f->f_mode & FMODE_MACHO_EVTONLY))) {
					revoked->f_mode |= (f->f_mode & FMODE_MACHO_EVTONLY);
					rcu_assign_pointer(fdt->fd[target_fd], revoked);
					macho_vnode_revoke_fd(files, target_fd, f, revoked,
							      &detached_marks);
					old_file = f;
					files_ref = files;
					revoked = NULL;
				}
				for (i = 0; i < fdt->max_fds; i++) {
					struct file *nf = files_lookup_fd_locked(files, i);

					if (nf && nf->f_path.mnt == mnt &&
					    (force || (nf->f_mode & FMODE_MACHO_EVTONLY))) {
						target_fd = i;
						more = true;
						break;
					}
				}
				spin_unlock(&files->file_lock);
			}
			task_unlock(target_task);

			if (revoked)
				__fput_sync(revoked);
			if (old_file) {
				locks_remove_posix(old_file, files_ref);
				/* Drop old_file->f_path.mnt synchronously before retrying umount. */
				__fput_sync(old_file);
			}
			if (!more) {
				put_task_struct(target_task);
				target_task = NULL;
			}
		}
	}

out_flush:
	macho_vnode_flush_revoked_marks(detached_marks);
}

static int macho_path_umount_authorized(struct path *target, int umount_flags,
					bool privileged)
{
	const struct cred *old_cred = NULL;
	struct cred *elev_cred = NULL;
	const struct super_block *sb = target->mnt->mnt_sb;
	int ret;

	ret = macho_elevate_mount_cap(!privileged, &old_cred, &elev_cred);
	if (ret) {
		path_put(target);
		return ret;
	}
	ret = path_umount(target, umount_flags);
	macho_restore_mount_cap(old_cred, elev_cred);
	if (!ret)
		macho_clear_mount_owner_sb(sb);
	return ret;
}

long macho_unmount(const char __user *name, u32 flags)
{
	int lookup_flags = LOOKUP_MOUNTPOINT;
	int umount_flags = 0;
	bool force = (flags & 0x00080000U) != 0;
	bool privileged = may_mount();
	struct path target;
	unsigned int attempt;
	int ret;

	/* Darwin MNT_FORCE (0x80000), MNT_NOBLOCK (0x20000), MNT_NOFOLLOW (0x8000000). */
	if (flags & ~(0x00020000U | 0x00080000U | 0x08000000U))
		return -EOPNOTSUPP;
	if (force)
		umount_flags |= MNT_FORCE;
	if (flags & 0x08000000U)
		umount_flags |= UMOUNT_NOFOLLOW;
	else
		lookup_flags |= LOOKUP_FOLLOW;

	ret = user_path_at(AT_FDCWD, name, lookup_flags, &target);
	if (ret)
		return ret;
	if (!privileged && !macho_can_user_unmount(&target)) {
		path_put(&target);
		return -EPERM;
	}
	/* path_umount consumes target; holding an extra mnt ref would trip propagate_mount_busy. */
	ret = macho_path_umount_authorized(&target, umount_flags, privileged);
	for (attempt = 0; attempt < 2 && ret == -EBUSY; attempt++) {
		ret = user_path_at(AT_FDCWD, name, lookup_flags, &target);
		if (ret)
			return ret;
		if (!privileged && !macho_can_user_unmount(&target)) {
			path_put(&target);
			return -EPERM;
		}
		if (!force && macho_mount_has_non_evtonly_users(target.mnt)) {
			path_put(&target);
			return -EBUSY;
		}
		macho_revoke_mount_fds(target.mnt, force);
		ret = macho_path_umount_authorized(&target, umount_flags,
						   privileged);
	}
	if (ret == -EBUSY && force) {
		ret = user_path_at(AT_FDCWD, name, lookup_flags, &target);
		if (!ret) {
			if (!privileged && !macho_can_user_unmount(&target)) {
				path_put(&target);
				return -EPERM;
			}
			ret = macho_path_umount_authorized(
				&target, umount_flags | MNT_DETACH, privileged);
		}
	}
	return ret;
}

long macho_funmount(int fd, u32 flags)
{
	bool force = (flags & 0x00080000U) != 0;
	bool privileged = may_mount();
	int umount_flags = force ? MNT_FORCE : 0;
	struct path target;
	int ret;

	if (flags & ~(0x00080000U | 0x00020000U))
		return -EINVAL;
	{
		CLASS(fd_raw, f)(fd);

		if (fd_empty(f))
			return -EBADF;
		target = fd_file(f)->f_path;
		path_get(&target);
	}
	if (!privileged && !macho_can_user_unmount(&target)) {
		path_put(&target);
		return -EPERM;
	}
	ret = macho_sandbox_check_path(MACHO_SB_OP_FILE_UNMOUNT, &target);
	if (ret) {
		path_put(&target);
		return ret;
	}
	ret = macho_path_umount_authorized(&target, umount_flags, privileged);
	if (ret != -EBUSY)
		return ret;

	{
		CLASS(fd_raw, f)(fd);

		if (fd_empty(f))
			return -EBADF;
		target = fd_file(f)->f_path;
		path_get(&target);
	}
	if (!privileged && !macho_can_user_unmount(&target)) {
		path_put(&target);
		return -EPERM;
	}
	if (!force && macho_mount_has_non_evtonly_users(target.mnt)) {
		path_put(&target);
		return -EBUSY;
	}
	macho_revoke_mount_fds(target.mnt, force);
	return macho_path_umount_authorized(
		&target, force ? (umount_flags | MNT_DETACH) : umount_flags,
		privileged);
}

#ifdef CONFIG_TMPFS
static DEFINE_MUTEX(macho_shm_mount_lock);
#endif

int macho_shm_root(struct path *root)
{
#ifdef CONFIG_TMPFS
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct vfsmount *mnt;

	/* Pairs with publication after all backing mount initialization. */
	mnt = smp_load_acquire(&ns->darwin_shm_mnt);
	if (!mnt) {
		guard(mutex)(&macho_shm_mount_lock);
		mnt = ns->darwin_shm_mnt;
		if (!mnt) {
			mnt = shmem_darwin_mount(ns->user_ns);
			if (IS_ERR(mnt))
				return PTR_ERR(mnt);
			/* Publish the fully initialized mount to the acquire fast path. */
			smp_store_release(&ns->darwin_shm_mnt, mnt);
		}
	}
	root->mnt = mntget(mnt);
	root->dentry = dget(mnt->mnt_root);
	return 0;
#else
	return -ENOSYS;
#endif
}

/*
 * Only cache the public identity, never an authorization decision or a path
 * reference. A new mount namespace has different mount IDs. The namespace
 * event invalidates the pair when mounts are added, removed or moved. On
 * verified System the path to the Data mount cannot be renamed.
 */
static DEFINE_SEQLOCK(macho_group_lock);
static struct {
	u64 root_id, event;
	dev_t device;
	dev_t preboot;
} macho_group_cache;

/*
 * Eligibility check and cache probe for the boot volume group rooted at root.
 * Never sleeps and takes no references, so the caller may pass an RCU root
 * snapshot. Returns true when the outputs are final: either root is not a
 * verified System root (both zero) or the cache holds the current identity.
 */
static bool macho_boot_group_cached(const struct path *root, dev_t *data_out,
				    dev_t *preboot_out)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct mount *mount = real_mount(root->mnt);
	struct super_block *system = root->mnt->mnt_sb;
	unsigned int seq, topology;
	u64 event;
	dev_t dev, pdev;

	*data_out = 0;
	*preboot_out = 0;
	if (system->s_magic != EXT4_SUPER_MAGIC || !sb_rdonly(system) ||
	    root->dentry != system->s_root || root->dentry != root->mnt->mnt_root ||
	    READ_ONCE(mount->mnt_ns) != ns)
		return true;
	topology = read_seqbegin(&mount_lock);
	event = READ_ONCE(ns->event);
	do {
		seq = read_seqbegin(&macho_group_lock);
		if (macho_group_cache.root_id == mount->mnt_id_unique &&
		    macho_group_cache.event == event) {
			dev = macho_group_cache.device;
			pdev = macho_group_cache.preboot;
		} else {
			dev = 0;
			pdev = 0;
		}
	} while (read_seqretry(&macho_group_lock, seq));
	if (!dev || read_seqretry(&mount_lock, topology))
		return false;
	*data_out = dev;
	*preboot_out = pdev;
	return true;
}

/* The caller holds a reference on root: the miss path walks and may sleep. */
static void macho_boot_group_devices(const struct path *root,
				     dev_t *data_out, dev_t *preboot_out)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct mount *mount = real_mount(root->mnt);
	struct super_block *system = root->mnt->mnt_sb;
	struct path data __free(path_put) = {};
	struct path preboot __free(path_put) = {};
	unsigned int topology;
	u64 event;
	dev_t dev, pdev = 0;

	if (macho_boot_group_cached(root, data_out, preboot_out))
		return;
	topology = read_seqbegin(&mount_lock);
	event = READ_ONCE(ns->event);
	if (!macho_desktop_system_volume(system) ||
	    vfs_path_lookup(root->dentry, root->mnt, "System/Volumes/Data",
			    LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &data) ||
	    data.mnt == root->mnt || data.dentry != data.mnt->mnt_root ||
	    data.dentry != data.mnt->mnt_sb->s_root ||
	    data.mnt->mnt_sb->s_magic != EXT4_SUPER_MAGIC || __mnt_is_readonly(data.mnt))
		return;

	dev = data.mnt->mnt_sb->s_dev;
	if (!vfs_path_lookup(root->dentry, root->mnt, "System/Volumes/Preboot",
			     LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &preboot) &&
	    preboot.mnt != root->mnt && preboot.mnt != data.mnt &&
	    preboot.dentry == preboot.mnt->mnt_root &&
	    preboot.dentry == preboot.mnt->mnt_sb->s_root &&
	    preboot.mnt->mnt_sb->s_magic == EXT4_SUPER_MAGIC &&
	    __mnt_is_readonly(preboot.mnt))
		pdev = preboot.mnt->mnt_sb->s_dev;

	if (!read_seqretry(&mount_lock, topology)) {
		write_seqlock(&macho_group_lock);
		macho_group_cache.root_id = mount->mnt_id_unique;
		macho_group_cache.event = event;
		macho_group_cache.device = dev;
		macho_group_cache.preboot = pdev;
		write_sequnlock(&macho_group_lock);
	}
	*data_out = dev;
	*preboot_out = pdev;
}

dev_t macho_boot_data_device(const struct path *root)
{
	dev_t data, preboot;

	macho_boot_group_devices(root, &data, &preboot);
	return data;
}

dev_t macho_boot_preboot_device(const struct path *root)
{
	dev_t data, preboot;

	macho_boot_group_devices(root, &data, &preboot);
	return data ? preboot : 0;
}

#define MACHO_BOOT_WANT_GROUP	1U
#define MACHO_BOOT_WANT_PREBOOT	2U

/* root stays valid for the call: a reference or an RCU read section. */
static void macho_boot_volume_classify(const struct path *path,
				       const struct path *root, dev_t data,
				       dev_t pdev, unsigned int want,
				       dev_t *group, bool *preboot)
{
	struct super_block *sb = path->mnt->mnt_sb;

	if (!data)
		return;
	if ((want & MACHO_BOOT_WANT_GROUP) &&
	    (path->mnt == root->mnt ||
	     (sb->s_dev == data && path_is_under(path, root))))
		*group = data;
	if ((want & MACHO_BOOT_WANT_PREBOOT) && pdev && sb_rdonly(sb) &&
	    sb->s_dev == pdev && path_is_under(path, root))
		*preboot = true;
}

/*
 * Stat, readdir and getattrlist classify every read-only ext4 object, so
 * the cached case must not touch the shared root dentry and mount counts:
 * snapshot the root under RCU like d_path() and probe the identity cache.
 * Only a cache miss takes references for the sleeping lookup.
 */
static void macho_boot_volume_lookup(const struct path *path, unsigned int want,
				     dev_t *group, bool *preboot)
{
	struct fs_struct *fs = current->fs;
	struct path root;
	dev_t data, pdev;
	unsigned int seq;

	*group = 0;
	*preboot = false;
	if (path->mnt->mnt_sb->s_magic != EXT4_SUPER_MAGIC)
		return;
	rcu_read_lock();
	do {
		seq = read_seqbegin(&fs->seq);
		root = fs->root;
	} while (read_seqretry(&fs->seq, seq));
	if (macho_boot_group_cached(&root, &data, &pdev)) {
		macho_boot_volume_classify(path, &root, data, pdev, want, group,
					   preboot);
		rcu_read_unlock();
		return;
	}
	rcu_read_unlock();

	get_fs_root(fs, &root);
	macho_boot_group_devices(&root, &data, &pdev);
	macho_boot_volume_classify(path, &root, data, pdev, want, group, preboot);
	path_put(&root);
}

void macho_boot_volume_of(const struct path *path, dev_t *group, bool *preboot)
{
	macho_boot_volume_lookup(path, MACHO_BOOT_WANT_GROUP |
				 MACHO_BOOT_WANT_PREBOOT, group, preboot);
}

dev_t macho_group_device(const struct path *path)
{
	dev_t group;
	bool preboot;

	macho_boot_volume_lookup(path, MACHO_BOOT_WANT_GROUP, &group, &preboot);
	return group;
}

bool macho_is_preboot_path(const struct path *path)
{
	dev_t group;
	bool preboot;

	if (!sb_rdonly(path->mnt->mnt_sb))
		return false;
	macho_boot_volume_lookup(path, MACHO_BOOT_WANT_PREBOOT, &group, &preboot);
	return preboot;
}

bool macho_boot_rosp_active(void)
{
	struct path root __free(path_put) = {};

	get_fs_root(current->fs, &root);
	return macho_boot_data_device(&root) != 0;
}

/*
 * Darwin volumes have one filesystem ID. Linux bind mounts only add aliases.
 * Prefer the caller's root, then a visible full-filesystem mount. A namespace
 * exposing only a subtree still needs one representative for that filesystem.
 * The caller holds namespace_shared; returned paths are not yet referenced.
 */
static bool macho_find_volume(struct mnt_namespace *ns, const struct path *root,
			      struct super_block *sb, struct path *volume)
{
	struct rb_node *node;
	bool found = false;

	if (root->mnt->mnt_sb == sb) {
		*volume = *root;
		return true;
	}
	for (node = ns->mnt_first_node; node; node = rb_next(node)) {
		struct mount *mount = node_to_mount(node);
		struct path child = { .mnt = &mount->mnt, .dentry = mount->mnt.mnt_root };

		if (child.mnt->mnt_sb != sb || !d_is_dir(child.dentry) ||
		    !is_path_reachable(mount, child.dentry, root))
			continue;
		if (!found || child.dentry == sb->s_root)
			*volume = child;
		found = true;
		if (child.dentry == sb->s_root)
			break;
	}
	return found;
}

bool macho_volume_root(const struct path *path, const struct path *root, struct path *volume)
{
	if (root->mnt->mnt_sb == path->mnt->mnt_sb) {
		*volume = *root;
		path_get(volume);
		return true;
	}
	guard(namespace_shared)();
	if (!macho_find_volume(current->nsproxy->mnt_ns, root, path->mnt->mnt_sb, volume))
		return false;
	path_get(volume);
	return true;
}

#define MACHO_VOLROOT_SLOTS	4

static DEFINE_SEQLOCK(macho_volroot_lock);
static struct {
	u64 root_id;
	u64 event;
	struct super_block *sb;
	struct vfsmount *mnt;
	struct dentry *dentry;
	bool valid;
} macho_volroot_cache[MACHO_VOLROOT_SLOTS];
static unsigned int macho_volroot_next;

static bool macho_volroot_lookup_cached(u64 root_id, u64 event,
					const struct super_block *sb,
					struct vfsmount **mnt_out,
					struct dentry **dentry_out)
{
	unsigned int seq;
	bool hit;

	do {
		hit = false;
		*mnt_out = NULL;
		*dentry_out = NULL;
		seq = read_seqbegin(&macho_volroot_lock);
		for (unsigned int i = 0; i < MACHO_VOLROOT_SLOTS; i++) {
			if (macho_volroot_cache[i].valid &&
			    macho_volroot_cache[i].root_id == root_id &&
			    macho_volroot_cache[i].event == event &&
			    macho_volroot_cache[i].sb == sb) {
				*mnt_out = macho_volroot_cache[i].mnt;
				*dentry_out = macho_volroot_cache[i].dentry;
				hit = true;
				break;
			}
		}
	} while (read_seqretry(&macho_volroot_lock, seq));
	return hit;
}

static void macho_volroot_store_cached(u64 root_id, u64 event,
				       struct super_block *sb,
				       struct vfsmount *mnt,
				       struct dentry *dentry)
{
	unsigned int slot;

	write_seqlock(&macho_volroot_lock);
	for (slot = 0; slot < MACHO_VOLROOT_SLOTS; slot++) {
		if (macho_volroot_cache[slot].valid &&
		    macho_volroot_cache[slot].root_id == root_id &&
		    macho_volroot_cache[slot].sb == sb)
			break;
	}
	if (slot == MACHO_VOLROOT_SLOTS) {
		slot = macho_volroot_next % MACHO_VOLROOT_SLOTS;
		macho_volroot_next++;
	}
	macho_volroot_cache[slot].root_id = root_id;
	macho_volroot_cache[slot].event = event;
	macho_volroot_cache[slot].sb = sb;
	macho_volroot_cache[slot].mnt = mnt;
	macho_volroot_cache[slot].dentry = dentry;
	macho_volroot_cache[slot].valid = true;
	write_sequnlock(&macho_volroot_lock);
}

/*
 * Fast RCU path projection under root matching macho_volume_root() semantics.
 * Returns true if handled completely under RCU (setting *resolved_out to the
 * resolved path, ERR_PTR(-ENAMETOOLONG), or NULL); returns false on cache
 * miss or concurrent mount change.
 */
static bool macho_fsevents_d_path_root_rcu(const struct path *path,
					   const struct path *root,
					   char *buf, size_t size,
					   char **resolved_out)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct mount *rmnt = real_mount(root->mnt);
	struct super_block *sb = path->mnt->mnt_sb;
	struct vfsmount *vol_mnt = NULL;
	struct dentry *vol_dentry = NULL;
	unsigned int topology;
	char *resolved;
	u64 event;

	if (path->mnt == root->mnt) {
		*resolved_out = __d_path(path, root, buf, size);
		return true;
	}
	if (root->mnt->mnt_sb == sb) {
		if (is_subdir(path->dentry, root->dentry)) {
			struct path projected = {
				.mnt = root->mnt,
				.dentry = path->dentry,
			};

			resolved = __d_path(&projected, root, buf, size);
			if (resolved) {
				*resolved_out = resolved;
				return true;
			}
		}
		*resolved_out = __d_path(path, root, buf, size);
		return true;
	}
	if (root->dentry != root->mnt->mnt_root ||
	    READ_ONCE(rmnt->mnt_ns) != ns)
		return false;

	topology = read_seqbegin(&mount_lock);
	event = READ_ONCE(ns->event);
	if (!macho_volroot_lookup_cached(rmnt->mnt_id_unique, event, sb,
					 &vol_mnt, &vol_dentry))
		return false;
	/*
	 * Validate mount_lock BEFORE dereferencing vol_mnt/vol_dentry:
	 * because rcu_read_lock() was entered prior to reading topology and
	 * umount_tree() bumps ns->event under write_seqlock(&mount_lock)
	 * before scheduling RCU-delayed cleanup_mnt()/free_vfsmnt(), a clean
	 * check guarantees vol_mnt and vol_dentry (vol_mnt->mnt_root) stay
	 * alive until rcu_read_unlock().
	 */
	if (read_seqretry(&mount_lock, topology))
		return false;

	if (vol_mnt && vol_mnt != path->mnt &&
	    is_subdir(path->dentry, vol_dentry)) {
		struct path projected = {
			.mnt = vol_mnt,
			.dentry = path->dentry,
		};

		resolved = __d_path(&projected, root, buf, size);
		if (read_seqretry(&mount_lock, topology))
			return false;
		if (resolved) {
			*resolved_out = resolved;
			return true;
		}
	}
	resolved = __d_path(path, root, buf, size);
	if (read_seqretry(&mount_lock, topology))
		return false;
	*resolved_out = resolved;
	return true;
}

static char *macho_fsevents_d_path_root_slow(const struct path *path,
					     const struct path *root,
					     char *buf, size_t size)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct mount *rmnt = real_mount(root->mnt);
	struct path volume __free(path_put) = {};
	unsigned int topology;
	char *resolved;
	bool found;
	u64 event;

	if (path->mnt != root->mnt) {
		topology = read_seqbegin(&mount_lock);
		event = READ_ONCE(ns->event);
		found = macho_volume_root(path, root, &volume);
		if (root->mnt->mnt_sb != path->mnt->mnt_sb &&
		    root->dentry == root->mnt->mnt_root &&
		    READ_ONCE(rmnt->mnt_ns) == ns &&
		    (!found || volume.dentry == volume.mnt->mnt_root) &&
		    !read_seqretry(&mount_lock, topology)) {
			macho_volroot_store_cached(rmnt->mnt_id_unique, event,
						   path->mnt->mnt_sb,
						   found ? volume.mnt : NULL,
						   found ? volume.dentry : NULL);
		}
		if (found && volume.mnt != path->mnt &&
		    is_subdir(path->dentry, volume.dentry)) {
			struct path projected = {
				.mnt = volume.mnt,
				.dentry = path->dentry,
			};

			resolved = __d_path(&projected, root, buf, size);
			if (resolved)
				return resolved;
		}
	}
	return __d_path(path, root, buf, size);
}

/*
 * Emit paths under the representative volume mount (e.g. /System/Volumes/Data)
 * matching XNU vn_getpath_no_firmlink() without per-event namespace_shared or
 * root refcount traffic on cache hits.
 */
char *macho_fsevents_d_path(const struct path *path, struct fs_struct *fs,
			    char *buf, size_t size)
{
	struct path policy, fs_root;
	char *resolved = NULL;
	unsigned int seq;
	bool has_policy, done;

	rcu_read_lock();
	do {
		struct darwin_fs *dfs;

		seq = read_seqbegin(&fs->seq);
		fs_root = fs->root;
		dfs = READ_ONCE(fs->darwin);
		if (dfs && dfs->policy_root.mnt && dfs->policy_root.dentry) {
			policy = dfs->policy_root;
			has_policy = true;
		} else {
			policy = fs_root;
			has_policy = false;
		}
	} while (read_seqretry(&fs->seq, seq));

	done = macho_fsevents_d_path_root_rcu(path, &policy, buf, size,
					      &resolved);
	if (done && resolved) {
		rcu_read_unlock();
		return resolved;
	}
	if (done && (!has_policy || (policy.mnt == fs_root.mnt &&
				     policy.dentry == fs_root.dentry))) {
		rcu_read_unlock();
		return NULL;
	}
	if (done && macho_fsevents_d_path_root_rcu(path, &fs_root, buf, size,
						   &resolved)) {
		rcu_read_unlock();
		return resolved;
	}
	rcu_read_unlock();

	{
		struct path root __free(path_put) = {};

		darwin_get_policy_root(fs, &root);
		if (root.mnt && root.dentry) {
			resolved = macho_fsevents_d_path_root_slow(path, &root,
								   buf, size);
			if (resolved)
				return resolved;
		}
	}
	{
		struct path root __free(path_put) = {};

		get_fs_root(fs, &root);
		return macho_fsevents_d_path_root_slow(path, &root, buf, size);
	}
}

/* Take path references before querying filesystems or copying to userspace. */
int macho_visible_mounts(struct path **paths, unsigned int capacity,
			 const struct macho_fs_type *type)
{
	struct mnt_namespace *ns = current->nsproxy->mnt_ns;
	struct path root __free(path_put) = {};
	struct rb_node *node;
	unsigned int count = 0;

	get_fs_root(current->fs, &root);
	guard(namespace_shared)();
	if (paths) {
		capacity = min_t(size_t, capacity, (size_t)ns->nr_mounts + 1);
		if (!capacity)
			return 0;
		*paths = kvmalloc_array(capacity, sizeof(**paths), GFP_KERNEL_ACCOUNT);
		if (!*paths)
			return -ENOMEM;
	}
	if (!type || darwin_sb(root.mnt->mnt_sb)->fs_type == type) {
		if (paths) {
			(*paths)[0] = root;
			path_get(&root);
		}
		count++;
	}
	for (node = ns->mnt_first_node; node; node = rb_next(node)) {
		struct mount *mount = node_to_mount(node);
		struct path child = { .mnt = &mount->mnt, .dentry = mount->mnt.mnt_root };
		struct path volume;

		if (paths && count == capacity)
			break;
		/* File bind mounts are aliases, not Darwin volumes. */
		if (!d_is_dir(child.dentry))
			continue;
		if (child.mnt == root.mnt || !is_path_reachable(mount, child.dentry, &root))
			continue;
		if (type && darwin_sb(child.mnt->mnt_sb)->fs_type != type)
			continue;
		if (!macho_find_volume(ns, &root, child.mnt->mnt_sb, &volume) ||
		    volume.mnt != child.mnt)
			continue;
		if (paths) {
			path_get(&child);
			(*paths)[count] = child;
		}
		count++;
	}
	return count;
}
