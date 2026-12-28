// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: fs/readdir.c. */
#include <linux/types.h>
#include <linux/dirent.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/macho_fs.h>
#include <linux/sched/signal.h>
#include <linux/sizes.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "volume_group.h"

static int verify_dirent_name(const char *name, int len)
{
	if (len <= 0 || len >= PATH_MAX)
		return -EIO;
	if (memchr(name, '/', len))
		return -EIO;
	return 0;
}

struct macho_directory_reader {
	struct dir_context ctx;
	char __user *next;
	u64 ino_tag;
	int error;
	bool stopped;
};

/* x86_64 Darwin's extended entry starts its name at byte 21. */
struct macho_directory_entry {
	u64 ino;
	u64 seekoff;
	u16 reclen;
	u16 namelen;
	u8 type;
} __packed;

static_assert(sizeof(struct macho_directory_entry) == 21);

static bool macho_emit_dirent(struct dir_context *ctx, const char *name, int namelen,
			      loff_t offset, u64 ino, unsigned int type)
{
	struct macho_directory_reader *reader =
		container_of(ctx, struct macho_directory_reader, ctx);
	struct macho_directory_entry entry;
	char __user *dest = reader->next;
	/* Four terminator/padding bytes, then up to seven for alignment. */
	static const char padding[4 + 7];
	int reclen, used;

	reader->error = verify_dirent_name(name, namelen);
	if (reader->error)
		goto stop;
	if (namelen > 1023) {
		reader->error = -EOVERFLOW;
		goto stop;
	}
	/* The converted record reserves four bytes after the counted name. */
	reclen = ALIGN(sizeof(entry) + namelen + 4, 8);
	if (reclen > ctx->count)
		goto stop;
	if ((type & S_DT_MASK) == DT_BLK && macho_is_raw_disk_name(name, namelen))
		type = DT_CHR;
	entry = (struct macho_directory_entry) {
		.ino = reader->ino_tag && ino && ino != MACHO_GROUP_ROOT ?
		       (reader->ino_tag | ino) : ino,
		.reclen = reclen, .namelen = namelen, .type = type & S_DT_MASK,
	};
	used = sizeof(entry) + namelen;
	scoped_user_write_access_size(dest, reclen, fault) {
		unsafe_copy_to_user(dest, (const char *)&entry, sizeof(entry), fault);
		unsafe_copy_to_user(dest + sizeof(entry), name, namelen, fault);
		unsafe_copy_to_user(dest + used, padding, reclen - used, fault);
	}
	reader->next += reclen;
	ctx->count -= reclen;
	return true;
fault:
	reader->error = -EFAULT;
stop:
	reader->stopped = true;
	return false;
}

long macho_getdirentries64(unsigned int fd, char __user *dest, size_t size,
			   loff_t __user *base)
{
	bool extended = size >= 1024;
	size_t payload = extended ? size - sizeof(u32) : size;
	int budget = min_t(size_t, payload, SZ_128M);
	struct macho_directory_reader reader = {
		.ctx = { .actor = macho_emit_dirent, .count = budget }, .next = dest,
	};
	CLASS(fd_pos, f)(fd);
	loff_t start;
	bool eof = false;

	if (fd_empty(f) || !(fd_file(f)->f_mode & FMODE_READ))
		return -EBADF;
	if (!S_ISDIR(file_inode(fd_file(f))->i_mode))
		return -EINVAL;
	if (!access_ok(dest, size))
		return -EFAULT;

	if (sb_rdonly(file_inode(fd_file(f))->i_sb)) {
		bool preboot;
		dev_t group;

		macho_boot_volume_of(&fd_file(f)->f_path, &group, &preboot);
		if (group)
			reader.ino_tag = MACHO_GROUP_TAG;
		else if (preboot)
			reader.ino_tag = MACHO_PREBOOT_TAG;
	}
	start = fd_file(f)->f_pos;
	do {
		int previous = reader.ctx.count;
		int err = iterate_dir(fd_file(f), &reader.ctx);

		if (err || reader.error)
			return err ? err : reader.error;
		if (reader.stopped)
			break;
		if (reader.ctx.count == previous) {
			eof = true;
			break;
		}
		/* An iterator may return a batch before exhausting the directory. */
	} while (extended && !signal_pending(current));
	if (put_user(start, base))
		return -EFAULT;
	if (extended && put_user((u32)eof, (u32 __user *)(dest + payload)))
		return -EFAULT;
	return budget - reader.ctx.count;
}
