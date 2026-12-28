// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/proc/base.c and fs/proc/fd.c. */
/*
 * Darwin fdesc (/dev/fd) pseudo-filesystem exposing the calling process's open
 * file descriptors via Darwin dup-on-open descriptor links.
 */

#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/init.h>
#include <linux/namei.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "internal.h"

#define FDESC_SUPER_MAGIC	0x66646573UL

static bool fdesc_parse_fd(const struct qstr *name, unsigned int *fd_out)
{
	unsigned long long val = 0;

	if (!name->len || name->len > 10)
		return false;
	if (name->name[0] == '0' && name->len > 1)
		return false;
	for (unsigned int i = 0; i < name->len; i++) {
		unsigned char c = name->name[i];

		if (!isdigit(c))
			return false;
		val = val * 10 + (c - '0');
		if (val >= ~0U)
			return false;
	}
	*fd_out = (unsigned int)val;
	return true;
}

static struct file *fdesc_fget(unsigned int fd, bool link,
			       struct darwin_fd_link *fd_link)
{
	struct files_struct *staged = link ? namei_macho_fd_files(current) : NULL;
	struct files_struct *files = staged ?: current->files;
	struct file *file;

	if (!files)
		return NULL;
	spin_lock(&files->file_lock);
	file = files_lookup_fd_locked(files, fd);
	if (file) {
		get_file(file);
		if (staged && fd_link) {
			fd_link->file = file;
			fd_link->guard_flags =
				darwin_fd_guard_flags(files_fdtable(files), fd);
			fd_link->cloexec = close_on_exec(fd, files);
		}
	}
	spin_unlock(&files->file_lock);
	return file;
}

static bool fdesc_fd_open(unsigned int fd)
{
	struct file *file = fdesc_fget(fd, true, NULL);

	if (!file)
		return false;
	fput(file);
	return true;
}

static int fdesc_d_revalidate(struct inode *dir, const struct qstr *name,
			      struct dentry *dentry, unsigned int flags)
{
	struct inode *inode;
	unsigned int fd;

	if (flags & LOOKUP_RCU)
		return -ECHILD;
	inode = d_inode(dentry);
	if (!inode)
		return 0;
	fd = (unsigned int)(uintptr_t)inode->i_private;
	return fdesc_fd_open(fd) ? 1 : 0;
}

static const struct dentry_operations fdesc_dentry_operations = {
	.d_revalidate	= fdesc_d_revalidate,
	.d_delete	= always_delete_dentry,
};

static const char *fdesc_get_link(struct dentry *dentry, struct inode *inode,
				  struct delayed_call *done)
{
	unsigned int fd = (unsigned int)(uintptr_t)inode->i_private;
	struct darwin_fd_link fd_link = {};
	struct path target;
	struct file *file;

	if (!dentry)
		return ERR_PTR(-ECHILD);
	file = fdesc_fget(fd, true, &fd_link);
	if (!file)
		return ERR_PTR(-ENOENT);
	target = file->f_path;
	path_get(&target);
	if (fd_link.file)
		namei_macho_fd_link(&fd_link);
	fput(file);
	return ERR_PTR(nd_jump_link(&target));
}

static int fdesc_readlink(struct dentry *dentry, char __user *buffer, int buflen)
{
	struct inode *inode = d_inode(dentry);
	unsigned int fd = (unsigned int)(uintptr_t)inode->i_private;
	struct file *file;
	char *tmp, *pathname;
	int len;

	if (buflen <= 0)
		return -EINVAL;
	file = fdesc_fget(fd, false, NULL);
	if (!file)
		return -ENOENT;
	tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!tmp) {
		fput(file);
		return -ENOMEM;
	}
	pathname = d_path(&file->f_path, tmp, PATH_MAX);
	fput(file);
	if (IS_ERR(pathname)) {
		len = PTR_ERR(pathname);
		goto out;
	}
	len = tmp + PATH_MAX - 1 - pathname;
	if (len > buflen)
		len = buflen;
	if (copy_to_user(buffer, pathname, len))
		len = -EFAULT;
out:
	kfree(tmp);
	return len;
}

static const struct inode_operations fdesc_link_inode_operations = {
	.readlink	= fdesc_readlink,
	.get_link	= fdesc_get_link,
};

static struct dentry *fdesc_lookup(struct inode *dir, struct dentry *dentry,
				   unsigned int flags)
{
	struct inode *inode;
	unsigned int fd;

	if (!fdesc_parse_fd(&dentry->d_name, &fd) || !fdesc_fd_open(fd))
		return ERR_PTR(-ENOENT);

	inode = new_inode(dir->i_sb);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	inode->i_ino = (unsigned long)fd + 2UL;
	inode->i_mode = S_IFLNK | 0777;
	inode->i_uid = current_fsuid();
	inode->i_gid = current_fsgid();
	inode->i_size = 64;
	simple_inode_init_ts(inode);
	inode->i_private = (void *)(uintptr_t)fd;
	inode->i_op = &fdesc_link_inode_operations;

	d_add(dentry, inode);
	return NULL;
}

static int fdesc_readdir(struct file *file, struct dir_context *ctx)
{
	struct files_struct *files = current->files;
	unsigned int fd;

	if (!dir_emit_dots(file, ctx))
		return 0;
	if (!files)
		return 0;

	for (fd = (unsigned int)(ctx->pos - 2); ; fd++) {
		const struct fdtable *fdt;
		char name[12];
		int len;

		rcu_read_lock();
		fdt = files_fdtable(files);
		if (fd >= fdt->max_fds) {
			rcu_read_unlock();
			break;
		}
		fd = find_next_bit(fdt->open_fds, fdt->max_fds, fd);
		if (fd >= fdt->max_fds) {
			rcu_read_unlock();
			break;
		}
		rcu_read_unlock();

		ctx->pos = (loff_t)fd + 2;
		len = scnprintf(name, sizeof(name), "%u", fd);
		if (!dir_emit(ctx, name, len, (u64)fd + 2, DT_LNK))
			return 0;
		ctx->pos = (loff_t)fd + 3;
		cond_resched();
	}
	return 0;
}

static const struct inode_operations fdesc_dir_inode_operations = {
	.lookup		= fdesc_lookup,
	.getattr	= simple_getattr,
};

static const struct file_operations fdesc_dir_operations = {
	.llseek		= generic_file_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= fdesc_readdir,
};

static const struct super_operations fdesc_super_operations = {
	.statfs		= simple_statfs,
	.drop_inode	= inode_just_drop,
};

static int fdesc_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = FDESC_SUPER_MAGIC;
	sb->s_op = &fdesc_super_operations;
	sb->s_time_gran = 1;

	root = new_inode(sb);
	if (!root)
		return -ENOMEM;
	root->i_ino = 1;
	root->i_mode = S_IFDIR | 0555;
	simple_inode_init_ts(root);
	root->i_op = &fdesc_dir_inode_operations;
	root->i_fop = &fdesc_dir_operations;
	set_nlink(root, 2);

	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;
	set_default_d_op(sb, &fdesc_dentry_operations);
	return 0;
}

static int fdesc_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, fdesc_fill_super);
}

static const struct fs_context_operations fdesc_context_ops = {
	.get_tree	= fdesc_get_tree,
};

static int fdesc_init_fs_context(struct fs_context *fc)
{
	fc->ops = &fdesc_context_ops;
	return 0;
}

static struct file_system_type fdesc_fs_type = {
	.name			= "fdesc",
	.init_fs_context	= fdesc_init_fs_context,
	.kill_sb		= kill_anon_super,
	.fs_flags		= FS_USERNS_MOUNT,
};

static int __init init_darwin_fdesc(void)
{
	return register_filesystem(&fdesc_fs_type);
}
core_initcall(init_darwin_fdesc);
