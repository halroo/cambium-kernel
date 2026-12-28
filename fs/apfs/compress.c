// SPDX-License-Identifier: GPL-2.0-only
/* Modified by Cambium on 2026-12-21 for the Linux 7.3.5 APFS port. */
/*
 * Copyright (C) 2020 Corellium LLC
 */

#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/zlib.h>

#include "apfs.h"
#include "libzbitmap.h"
#include "lzfse/lzfse.h"
#include "lzfse/lzvn_decode_base.h"

#define APFS_COMPRESS_MAX_INLINE_UNCOMP	SZ_16M

struct apfs_compress_file_data {
	struct apfs_compress_hdr hdr;
	u8 *buf;
	size_t buf_cap;
	ssize_t bufblk;
	size_t bufsize;
	void *zlib_ws;
	void *lzfse_ws;
	struct mutex mtx;
	struct super_block *sb;
	struct apfs_compressed_data cdata;
	bool preread_done;
};

static inline bool apfs_compress_is_rsrc(u32 algo)
{
	return (algo & 1U) == 0;
}

static inline bool apfs_compress_is_supported(u32 algo)
{
	switch (algo) {
	case APFS_COMPRESS_UNCOMPRESSED_ATTR:
	case APFS_COMPRESS_ZLIB_RSRC:
	case APFS_COMPRESS_ZLIB_ATTR:
	case APFS_COMPRESS_LZVN_RSRC:
	case APFS_COMPRESS_LZVN_ATTR:
	case APFS_COMPRESS_PLAIN_RSRC:
	case APFS_COMPRESS_PLAIN_ATTR:
	case APFS_COMPRESS_LZFSE_RSRC:
	case APFS_COMPRESS_LZFSE_ATTR:
	case APFS_COMPRESS_LZBITMAP_RSRC:
	case APFS_COMPRESS_LZBITMAP_ATTR:
		return true;
	default:
		pr_err_once("APFS: unsupported compression algorithm (%u)\n", algo);
		return false;
	}
}

static void apfs_compress_data_destroy(struct apfs_compress_file_data *fd)
{
	if (!fd)
		return;
	apfs_release_compressed_data(&fd->cdata);
	kvfree(fd->zlib_ws);
	kvfree(fd->lzfse_ws);
	kvfree(fd->buf);
	kfree(fd);
}

void apfs_compress_free_inode(struct inode *inode)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	struct apfs_compress_file_data *fd;

	mutex_lock(&ai->i_compress_lock);
	fd = ai->i_compress_data;
	ai->i_compress_data = NULL;
	mutex_unlock(&ai->i_compress_lock);

	apfs_compress_data_destroy(fd);
}

static struct apfs_compress_file_data *
apfs_compress_ensure_data(struct inode *inode, gfp_t gfp)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	struct super_block *sb = inode->i_sb;
	struct apfs_nxsb_info *nxi = APFS_NXI(sb);
	struct apfs_compress_file_data *fd;
	u64 uncomp_size;
	u32 algo;
	size_t buf_cap;
	ssize_t res;
	bool is_rsrc;

	fd = smp_load_acquire(&ai->i_compress_data);
	if (likely(fd))
		return fd;

	mutex_lock(&ai->i_compress_lock);
	if (ai->i_compress_data) {
		fd = ai->i_compress_data;
		mutex_unlock(&ai->i_compress_lock);
		return fd;
	}

	fd = kzalloc(sizeof(*fd), gfp);
	if (!fd) {
		mutex_unlock(&ai->i_compress_lock);
		return ERR_PTR(-ENOMEM);
	}
	mutex_init(&fd->mtx);
	fd->sb = sb;
	fd->bufblk = -1;

	down_read(&nxi->nx_big_sem);

	res = ____apfs_xattr_get(inode, APFS_XATTR_NAME_COMPRESSED,
				 &fd->hdr, sizeof(fd->hdr), 0);
	if (res != sizeof(fd->hdr)) {
		apfs_err(sb, "decmpfs header read failed");
		if (res >= 0)
			res = -EFSCORRUPTED;
		goto fail;
	}
	if (le32_to_cpu(fd->hdr.signature) != APFS_COMPRESS_SIGNATURE) {
		apfs_err(sb, "invalid decmpfs magic 0x%x",
			 le32_to_cpu(fd->hdr.signature));
		res = -EFSCORRUPTED;
		goto fail;
	}

	algo = le32_to_cpu(fd->hdr.algo);
	if (!apfs_compress_is_supported(algo)) {
		res = -EOPNOTSUPP;
		goto fail;
	}

	uncomp_size = le64_to_cpu(fd->hdr.size);
	is_rsrc = apfs_compress_is_rsrc(algo);
	if (!is_rsrc && uncomp_size > APFS_COMPRESS_MAX_INLINE_UNCOMP) {
		apfs_err(sb, "inline compressed file too large (%llu)",
			 uncomp_size);
		res = -EFSCORRUPTED;
		goto fail;
	}

	buf_cap = APFS_COMPRESS_BLOCK;
	if (!is_rsrc && (size_t)uncomp_size > buf_cap)
		buf_cap = (size_t)uncomp_size;
	fd->buf = kvmalloc(buf_cap, gfp);
	if (!fd->buf) {
		res = -ENOMEM;
		goto fail;
	}
	fd->buf_cap = buf_cap;

	res = apfs_xattr_get_compressed_data(inode,
					     is_rsrc ? APFS_XATTR_NAME_RSRC_FORK :
						       APFS_XATTR_NAME_COMPRESSED,
					     &fd->cdata);
	if (res) {
		apfs_err(sb, "failed to get compressed data");
		goto fail;
	}

	up_read(&nxi->nx_big_sem);

	smp_store_release(&ai->i_compress_data, fd);
	mutex_unlock(&ai->i_compress_lock);
	return fd;

fail:
	up_read(&nxi->nx_big_sem);
	apfs_compress_data_destroy(fd);
	mutex_unlock(&ai->i_compress_lock);
	return ERR_PTR(res);
}

static int apfs_compress_inflate_zlib(struct apfs_compress_file_data *fd,
				      u8 *dst, size_t dst_cap,
				      const u8 *src, size_t src_len,
				      size_t *out_len)
{
	struct z_stream_s strm = {};
	int rc;

	if (!fd->zlib_ws) {
		fd->zlib_ws = kvmalloc(zlib_inflate_workspacesize(), GFP_NOFS);
		if (!fd->zlib_ws)
			return -ENOMEM;
	}

	strm.workspace = fd->zlib_ws;
	strm.next_in = src;
	strm.avail_in = (unsigned int)src_len;
	strm.next_out = dst;
	strm.avail_out = (unsigned int)dst_cap;

	rc = zlib_inflateInit2(&strm, -MAX_WBITS);
	if (rc != Z_OK)
		return -EINVAL;

	rc = zlib_inflate(&strm, Z_FINISH);
	zlib_inflateEnd(&strm);
	if (rc != Z_STREAM_END)
		return -EINVAL;

	*out_len = dst_cap - strm.avail_out;
	return 0;
}

static int apfs_compress_file_open(struct inode *inode, struct file *filp)
{
	struct super_block *sb = inode->i_sb;
	struct apfs_compress_file_data *fd;

	if (filp->f_mode & FMODE_WRITE) {
		apfs_warn(sb, "writes to compressed files are not supported");
		return -EOPNOTSUPP;
	}

	if (!(filp->f_flags & O_LARGEFILE) && i_size_read(inode) > MAX_NON_LFS)
		return -EOVERFLOW;

	fd = apfs_compress_ensure_data(inode, GFP_KERNEL);
	if (IS_ERR(fd))
		return PTR_ERR(fd);

	filp->private_data = fd;
	return 0;
}

static int apfs_compress_file_read_block(struct apfs_compress_file_data *fd,
					 loff_t block)
{
	struct super_block *sb = fd->sb;
	struct apfs_compressed_data *comp_data = &fd->cdata;
	u32 algo = le32_to_cpu(fd->hdr.algo);
	u64 uncomp_total = le64_to_cpu(fd->hdr.size);
	u8 *cdata = NULL;
	u8 *tmp = fd->buf;
	u32 doffs = 0, coffs;
	size_t csize, bsize, max_csize;
	int res = 0;

	if (uncomp_total == 0) {
		fd->bufblk = block;
		fd->bufsize = 0;
		return 0;
	}

	if (apfs_compress_is_rsrc(algo) &&
	    algo != APFS_COMPRESS_LZBITMAP_RSRC &&
	    algo != APFS_COMPRESS_LZVN_RSRC &&
	    algo != APFS_COMPRESS_LZFSE_RSRC) {
		struct apfs_compress_rsrc_hdr hdr = {0};
		struct apfs_compress_rsrc_data cd = {0};
		struct apfs_compress_rsrc_block blk = {0};
		u32 blk_off;

		res = apfs_compressed_data_read(comp_data, &hdr, sizeof(hdr), 0);
		if (res) {
			apfs_err(sb, "failed to read resource header");
			return res;
		}

		doffs = be32_to_cpu(hdr.data_offs);
		res = apfs_compressed_data_read(comp_data, &cd, sizeof(cd), doffs);
		if (res) {
			apfs_err(sb, "failed to read resource data header");
			return res;
		}
		if (block >= le32_to_cpu(cd.num))
			return 0;

		blk_off = doffs + sizeof(cd) + sizeof(blk) * block;
		res = apfs_compressed_data_read(comp_data, &blk, sizeof(blk), blk_off);
		if (res) {
			apfs_err(sb, "failed to read resource block metadata");
			return res;
		}

		bsize = uncomp_total - block * APFS_COMPRESS_BLOCK;
		if (bsize > APFS_COMPRESS_BLOCK)
			bsize = APFS_COMPRESS_BLOCK;

		csize = le32_to_cpu(blk.size);
		coffs = le32_to_cpu(blk.offs) + 4;
		max_csize = APFS_COMPRESS_BLOCK << 3;
	} else if (apfs_compress_is_rsrc(algo)) {
		__le32 blks[2];
		u32 blk_off;

		blk_off = doffs + sizeof(__le32) * block;
		res = apfs_compressed_data_read(comp_data, blks, sizeof(blks), blk_off);
		if (res) {
			apfs_err(sb, "failed to read resource block metadata");
			return res;
		}

		bsize = uncomp_total - block * APFS_COMPRESS_BLOCK;
		if (bsize > APFS_COMPRESS_BLOCK)
			bsize = APFS_COMPRESS_BLOCK;

		coffs = le32_to_cpu(blks[0]);
		if (le32_to_cpu(blks[1]) < coffs) {
			apfs_err(sb, "invalid compressed block offset table");
			return -EFSCORRUPTED;
		}
		csize = le32_to_cpu(blks[1]) - coffs;
		max_csize = APFS_COMPRESS_BLOCK << 3;
	} else {
		bsize = (size_t)uncomp_total;
		if (block != 0 || bsize > fd->buf_cap) {
			apfs_err(sb, "file too big for inline compression");
			return -EFSCORRUPTED;
		}
		if (comp_data->size < sizeof(struct apfs_compress_hdr)) {
			apfs_err(sb, "truncated inline decmpfs attribute");
			return -EFSCORRUPTED;
		}
		coffs = sizeof(struct apfs_compress_hdr);
		csize = comp_data->size - sizeof(struct apfs_compress_hdr);
		max_csize = max_t(size_t, APFS_COMPRESS_BLOCK << 3, bsize + 64);
	}

	if (csize == 0 || csize >= max_csize) {
		apfs_err(sb, "invalid compressed block size (%zu)", csize);
		return -EFSCORRUPTED;
	}

	cdata = kvmalloc(csize, GFP_NOFS);
	if (!cdata)
		return -ENOMEM;
	res = apfs_compressed_data_read(comp_data, cdata, csize, doffs + coffs);
	if (res) {
		apfs_err(sb, "failed to read compressed block");
		goto fail;
	}

	switch (algo) {
	case APFS_COMPRESS_UNCOMPRESSED_ATTR:
		if (csize < bsize) {
			apfs_err(sb, "short type-1 inline data (%zu < %zu)",
				 csize, bsize);
			res = -EFSCORRUPTED;
			goto fail;
		}
		memcpy(tmp, cdata, bsize);
		break;
	case APFS_COMPRESS_ZLIB_RSRC:
	case APFS_COMPRESS_ZLIB_ATTR:
		if ((cdata[0] & 0x0fU) == 0x08U && (cdata[0] >> 4) <= 7U &&
		    csize >= 2 && !(cdata[1] & 0x20U)) {
			size_t out_sz = 0;

			res = apfs_compress_inflate_zlib(fd, tmp, bsize,
							 cdata + 2, csize - 2,
							 &out_sz);
			if (res) {
				apfs_err(sb, "zlib decompression failed");
				goto fail;
			}
			bsize = out_sz;
		} else if ((cdata[0] & 0x0F) == 0x0F) {
			if (bsize < csize - 1) {
				apfs_err(sb, "uncompressed zlib block is too long");
				res = -EFSCORRUPTED;
				goto fail;
			}
			memcpy(tmp, &cdata[1], csize - 1);
			bsize = csize - 1;
		} else {
			apfs_err(sb, "zlib decompression failed (hdr=0x%02x)",
				 cdata[0]);
			res = -EINVAL;
			goto fail;
		}
		break;
	case APFS_COMPRESS_LZVN_RSRC:
	case APFS_COMPRESS_LZVN_ATTR:
		if (cdata[0] == 0x06) {
			if (bsize < csize - 1) {
				apfs_err(sb, "uncompressed lzvn block is too long");
				res = -EFSCORRUPTED;
				goto fail;
			}
			memcpy(tmp, &cdata[1], csize - 1);
			bsize = csize - 1;
		} else {
			lzvn_decoder_state dstate = {0};

			dstate.src = cdata;
			dstate.src_end = dstate.src + csize;
			dstate.dst = dstate.dst_begin = tmp;
			dstate.dst_end = dstate.dst + bsize;
			lzvn_decode(&dstate);
			bsize = dstate.dst - tmp;
		}
		break;
	case APFS_COMPRESS_LZBITMAP_RSRC:
	case APFS_COMPRESS_LZBITMAP_ATTR:
		if (cdata[0] == 0x5a) {
			res = zbm_decompress(tmp, bsize, cdata, csize, &bsize);
			if (res < 0) {
				apfs_err(sb, "lzbitmap decompression failed");
				goto fail;
			}
			res = 0;
		} else if ((cdata[0] & 0x0F) == 0x0F) {
			if (bsize < csize - 1) {
				apfs_err(sb, "uncompressed lzbitmap block is too long");
				res = -EFSCORRUPTED;
				goto fail;
			}
			memcpy(tmp, &cdata[1], csize - 1);
			bsize = csize - 1;
		} else {
			apfs_err(sb, "lzbitmap decompression failed");
			res = -EINVAL;
			goto fail;
		}
		break;
	case APFS_COMPRESS_LZFSE_RSRC:
	case APFS_COMPRESS_LZFSE_ATTR:
		if (cdata[0] == 0x62 && csize >= 4) {
			size_t decoded;

			if (!fd->lzfse_ws) {
				fd->lzfse_ws = kvmalloc(lzfse_decode_scratch_size() + 1,
							GFP_NOFS);
				if (!fd->lzfse_ws) {
					res = -ENOMEM;
					goto fail;
				}
			}
			decoded = lzfse_decode_buffer(tmp, bsize, cdata, csize,
						      fd->lzfse_ws);
			if (decoded == 0) {
				apfs_err(sb, "lzfse decompression failed");
				res = -EINVAL;
				goto fail;
			}
			bsize = decoded;
			res = 0;
		} else {
			if (bsize < csize - 1) {
				apfs_err(sb, "uncompressed lzfse block is too long");
				res = -EFSCORRUPTED;
				goto fail;
			}
			memcpy(tmp, &cdata[1], csize - 1);
			bsize = csize - 1;
		}
		break;
	case APFS_COMPRESS_PLAIN_RSRC:
	case APFS_COMPRESS_PLAIN_ATTR:
		if (bsize < csize - 1) {
			apfs_err(sb, "uncompressed block is too long");
			res = -EFSCORRUPTED;
			goto fail;
		}
		memcpy(tmp, &cdata[1], csize - 1);
		bsize = csize - 1;
		break;
	default:
		res = -EINVAL;
		goto fail;
	}
	fd->bufblk = block;
	fd->bufsize = bsize;
fail:
	kvfree(cdata);
	return res;
}

static int apfs_compress_file_release(struct inode *inode, struct file *filp)
{
	filp->private_data = NULL;
	return 0;
}

static ssize_t apfs_compress_file_read_from_block(struct apfs_compress_file_data *fd,
						  char *buf, size_t size,
						  loff_t off)
{
	struct super_block *sb = fd->sb;
	struct apfs_nxsb_info *nxi = APFS_NXI(sb);
	u64 uncomp_total = le64_to_cpu(fd->hdr.size);
	bool is_rsrc = apfs_compress_is_rsrc(le32_to_cpu(fd->hdr.algo));
	loff_t block, in_blk_off;
	size_t bsize;
	int res;

	if (fd->cdata.has_dstream && !fd->preread_done && off == 0) {
		fd->preread_done = true;
		down_read(&nxi->nx_big_sem);
		apfs_nonsparse_dstream_preread(fd->cdata.dstream);
		up_read(&nxi->nx_big_sem);
	}

	if (off >= uncomp_total)
		return 0;
	if (size > uncomp_total - off)
		size = uncomp_total - off;

	if (is_rsrc) {
		block = off / APFS_COMPRESS_BLOCK;
		in_blk_off = off - block * APFS_COMPRESS_BLOCK;
	} else {
		block = 0;
		in_blk_off = off;
	}

	if (block != fd->bufblk) {
		down_read(&nxi->nx_big_sem);
		res = apfs_compress_file_read_block(fd, block);
		up_read(&nxi->nx_big_sem);
		if (res) {
			apfs_err(sb, "failed to read block into buffer");
			return res;
		}
	}
	bsize = fd->bufsize;

	if (bsize <= in_blk_off)
		return 0;
	bsize -= in_blk_off;
	if (size > bsize)
		size = bsize;
	memcpy(buf, fd->buf + in_blk_off, size);
	return size;
}

static ssize_t apfs_compress_read_range(struct inode *inode, char *buf,
					size_t size, loff_t off)
{
	struct apfs_compress_file_data *fd;
	bool is_rsrc;
	size_t step = 0;

	fd = apfs_compress_ensure_data(inode, GFP_NOFS);
	if (IS_ERR(fd))
		return PTR_ERR(fd);

	is_rsrc = apfs_compress_is_rsrc(le32_to_cpu(fd->hdr.algo));
	while (step < size) {
		size_t chunk = size - step;
		ssize_t res;

		if (is_rsrc) {
			size_t rem = APFS_COMPRESS_BLOCK -
				     ((off + step) & (APFS_COMPRESS_BLOCK - 1));
			if (chunk > rem)
				chunk = rem;
		}

		mutex_lock(&fd->mtx);
		res = apfs_compress_file_read_from_block(fd, buf + step, chunk,
							 off + step);
		mutex_unlock(&fd->mtx);
		if (res < (ssize_t)chunk) {
			if (res < 0 && !step)
				return res;
			if (res > 0)
				step += (size_t)res;
			break;
		}
		step += chunk;
	}
	return (ssize_t)step;
}

static int apfs_compress_read_folio(struct file *filp, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	loff_t off = folio_pos(folio);
	size_t total = folio_size(folio), done = 0;

	while (done < total) {
		char *addr = kmap_local_folio(folio, done);
		ssize_t got = apfs_compress_read_range(inode, addr, PAGE_SIZE,
						       off + done);

		if (got < 0) {
			kunmap_local(addr);
			folio_end_read(folio, false);
			return (int)got;
		}
		if ((size_t)got < PAGE_SIZE)
			memset(addr + got, 0, PAGE_SIZE - (size_t)got);
		kunmap_local(addr);
		done += PAGE_SIZE;
	}

	flush_dcache_folio(folio);
	folio_end_read(folio, true);
	return 0;
}

const struct address_space_operations apfs_compress_aops = {
	.read_folio	= apfs_compress_read_folio,
};

static const struct vm_operations_struct apfs_compress_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
};

static int apfs_compress_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	if (!file->f_mapping->a_ops->read_folio)
		return -ENOEXEC;
	file_accessed(file);
	vma->vm_ops = &apfs_compress_vm_ops;
	return 0;
}

const struct file_operations apfs_compress_file_operations = {
	.open		= apfs_compress_file_open,
	.llseek		= generic_file_llseek,
	.read_iter	= generic_file_read_iter,
	.splice_read	= filemap_splice_read,
	.release	= apfs_compress_file_release,
	.mmap		= apfs_compress_file_mmap,
};

int apfs_compress_get_size(struct inode *inode, loff_t *size)
{
	struct apfs_compress_hdr hdr;
	int res = ____apfs_xattr_get(inode, APFS_XATTR_NAME_COMPRESSED, &hdr,
				     sizeof(hdr), 0);

	if (res < 0)
		return res;
	if (res != sizeof(hdr)) {
		apfs_err(inode->i_sb, "decmpfs header read failed");
		return 1;
	}
	if (le32_to_cpu(hdr.signature) != APFS_COMPRESS_SIGNATURE)
		return 1;
	if (!apfs_compress_is_supported(le32_to_cpu(hdr.algo)))
		return 1;

	*size = le64_to_cpu(hdr.size);
	return 0;
}
