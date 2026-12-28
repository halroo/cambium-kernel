// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/gfp.h>
#include <linux/macho_disk.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/sched.h>
#include <linux/uaccess.h>

#include "blk.h"

static u32 macho_disk_bsd_unit(struct block_device *bdev)
{
	struct path root __free(path_put) = {};
	dev_t whole_dev = bdev_whole(bdev)->bd_dev;

	if (!current->fs || (current->flags & PF_EXITING))
		return 0;

	get_fs_root(current->fs, &root);
	if (root.dentry->d_sb->s_dev == whole_dev &&
	    macho_recovery_verity_volume(root.dentry->d_sb))
		return 0;

	for (unsigned int unit = 1; unit < 64; unit++) {
		char dev_path[24];

		snprintf(dev_path, sizeof(dev_path), "/dev/disk%u", unit);
		if (macho_dev_node_matches(dev_path, whole_dev))
			return unit;
	}
	return 0;
}

long macho_disk_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	struct block_device *bdev;
	struct request_queue *q;
	u32 block_size;
	u64 total_bytes, max_bytes;
	bool handled = false;
	long di_ret;

	di_ret = macho_diskimage_ioctl(file, cmd, arg, &handled);
	if (handled)
		return di_ret;

	if (!S_ISBLK(file_inode(file)->i_mode))
		return -ENOTTY;

	bdev = I_BDEV(file->f_mapping->host);
	q = bdev_get_queue(bdev);
	block_size = bdev_logical_block_size(bdev) ?: SECTOR_SIZE;
	total_bytes = bdev_nr_bytes(bdev);
	max_bytes = (u64)queue_max_sectors(q) << SECTOR_SHIFT;

	switch (cmd) {
	case DARWIN_DKIOCEJECT:
		return -EOPNOTSUPP;
	case DARWIN_DKIOCREQUESTIDLE:
		return 0;
	case DARWIN_DKIOCSYNCHRONIZECACHE:
		return sync_blockdev(bdev);
	case DARWIN_DKIOCSYNCHRONIZE: {
		struct {
			u64 offset, length;
			u32 options, reserved;
		} req;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.reserved || (req.options & ~DARWIN_DK_SYNCHRONIZE_OPTION_BARRIER))
			return -EINVAL;
		return sync_blockdev(bdev);
	}
	case DARWIN_DKIOCISFORMATTED:
		return put_user(1U, (u32 __user *)argp);
	case DARWIN_DKIOCGETBLOCKSIZE:
		return put_user(block_size, (u32 __user *)argp);
	case DARWIN_DKIOCGETBLOCKCOUNT:
		return put_user(total_bytes / block_size, (u64 __user *)argp);
	case DARWIN_DKIOCGETFORMATCAPACITIES: {
		struct {
			u64 capacities;
			u32 count, reserved;
		} req;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.reserved)
			return -EINVAL;
		if (req.count) {
			struct {
				u64 block_count;
				u32 block_size, reserved;
			} cap = {
				.block_count = total_bytes / block_size,
				.block_size = block_size,
			};

			if (!req.capacities)
				return -EINVAL;
			if (copy_to_user(u64_to_user_ptr(req.capacities), &cap, sizeof(cap)))
				return -EFAULT;
		}
		req.count = 1;
		return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
	}
	case DARWIN_DKIOCGETBSDUNIT:
		return put_user(macho_disk_bsd_unit(bdev), (u32 __user *)argp);
	case DARWIN_DKIOCISWRITABLE:
		return put_user((u32)!bdev_read_only(bdev), (u32 __user *)argp);
	case DARWIN_DKIOCUNMAP: {
		struct {
			u64 extents;
			u32 count, options;
		} req;

		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		if (bdev_read_only(bdev))
			return -EROFS;
		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.options || (req.count && !req.extents))
			return -EINVAL;
		if (req.count > (1U << 20))
			return -EOVERFLOW;
		for (u32 i = 0; i < req.count; i++) {
			struct {
				u64 offset, length;
			} ext;
			u64 end;

			if (copy_from_user(&ext,
					   u64_to_user_ptr(req.extents + i * sizeof(ext)),
					   sizeof(ext)))
				return -EFAULT;
			if ((ext.offset & (SECTOR_SIZE - 1)) ||
			    (ext.length & (SECTOR_SIZE - 1)) ||
			    check_add_overflow(ext.offset, ext.length, &end) ||
			    end > total_bytes)
				return -EINVAL;
			if (ext.length && bdev_max_discard_sectors(bdev)) {
				int err = blkdev_issue_discard(bdev,
							       ext.offset >> SECTOR_SHIFT,
							       ext.length >> SECTOR_SHIFT,
							       GFP_KERNEL);
				if (err && err != -EOPNOTSUPP)
					return err;
			}
		}
		return 0;
	}
	case DARWIN_DKIOCGETLOCATION:
		return put_user(DARWIN_DK_LOCATION_EXTERNAL, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXBLOCKCOUNTREAD:
	case DARWIN_DKIOCGETMAXBLOCKCOUNTWRITE:
		return put_user(max_bytes / block_size, (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTCOUNTREAD:
	case DARWIN_DKIOCGETMAXSEGMENTCOUNTWRITE:
		return put_user((u64)queue_max_segments(q), (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTBYTECOUNTREAD:
	case DARWIN_DKIOCGETMAXSEGMENTBYTECOUNTWRITE:
		return put_user((u64)queue_max_segment_size(q), (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXBYTECOUNTREAD:
	case DARWIN_DKIOCGETMAXBYTECOUNTWRITE:
		return put_user(max_bytes, (u64 __user *)argp);
	case DARWIN_DKIOCISVIRTUAL:
		return put_user(0U, (u32 __user *)argp);
	case DARWIN_DKIOCGETBASE:
		return put_user((u64)bdev->bd_start_sect << SECTOR_SHIFT, (u64 __user *)argp);
	case DARWIN_DKIOCGETMINSEGMENTALIGNMENT:
		return put_user(max_t(u64, 1, bdev_dma_alignment(bdev) + 1), (u64 __user *)argp);
	case DARWIN_DKIOCGETMAXSEGMENTBITS:
		return put_user(64ULL, (u64 __user *)argp);
	case DARWIN_DKIOCGETFEATURES:
		return put_user(DARWIN_DK_FEATURE_BARRIER |
				(bdev_max_discard_sectors(bdev) ? DARWIN_DK_FEATURE_UNMAP : 0U),
				(u32 __user *)argp);
	case DARWIN_DKIOCGETPHYSICALBLOCKSIZE:
		return put_user(bdev_physical_block_size(bdev) ?: block_size, (u32 __user *)argp);
	case DARWIN_DKIOCGETCOMMANDPOOLSIZE:
		return put_user(max_t(u32, 1U, READ_ONCE(q->nr_requests)), (u32 __user *)argp);
	case DARWIN_DKIOCISSOLIDSTATE:
		return put_user((u32)!bdev_rot(bdev), (u32 __user *)argp);
	case DARWIN_DKIOCGETPROVISIONSTATUS: {
		struct {
			u64 offset, length, options;
			u32 reserved, count;
			u64 extents;
		} req;
		u64 len, end;

		if (copy_from_user(&req, argp, sizeof(req)))
			return -EFAULT;
		if (req.options || req.offset > total_bytes)
			return -EINVAL;
		len = req.length ?: (total_bytes - req.offset);
		if (check_add_overflow(req.offset, len, &end) || end > total_bytes)
			return -EINVAL;
		if (req.count) {
			struct {
				u64 offset, length;
				u8 type, reserved[7];
			} ext = {
				.offset = req.offset,
				.length = len,
			};

			if (!req.extents)
				return -EINVAL;
			if (copy_to_user(u64_to_user_ptr(req.extents), &ext, sizeof(ext)))
				return -EFAULT;
			req.count = 1;
		}
		return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
	}
	default:
		return -ENOTTY;
	}
}

void macho_disk_write_closed(struct gendisk *disk)
{
	if (!disk_live(disk) || bdev_read_only(disk->part0))
		return;
	sync_blockdev(disk->part0);
	disk_scan_partitions(disk, BLK_OPEN_READ);
	macho_io_media_rescan_notify(disk);
}
