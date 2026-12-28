// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <crypto/sha2.h>
#include <linux/fs.h>
#include <linux/macho_fs.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>

#define CS_EMBEDDED_SIGNATURE	0xfade0cc0
#define CS_CODE_DIRECTORY	0xfade0c02
#define CS_REQUIREMENTS		0xfade0c01
#define CS_BLOB_WRAPPER		0xfade0b01
#define CS_ADHOC		0x2
#define CS_SHA256		2
#define CS_EXEC_SEG_VERSION	0x20400
#define CS_DIRECTORY_HEADER	88
#define CS_SUPERBLOB_HEADER	36
#define CS_CODE_PAGE_SHIFT	12
#define CS_CODE_PAGE_SIZE	(1U << CS_CODE_PAGE_SHIFT)
#define CS_READ_SIZE		SZ_64K
#define CS_MAX_SIZE		SZ_16M

struct macho_cache_header {
	char magic[16];
	u8 unused[24];
	__le64 signature_offset;
	__le64 signature_size;
};

bool macho_cache_magic_valid(const void *magic)
{
	return !memcmp(magic, "dyld_v1  x86_64", 16) ||
	       !memcmp(magic, "dyld_v1 x86_64h", 16);
}

static int macho_read_exact(struct file *file, void *data, size_t bytes, loff_t pos)
{
	ssize_t n = kernel_read(file, data, bytes, &pos);

	if (n < 0)
		return n;
	return n == bytes ? 0 : -EIO;
}

/* Accept the single-directory ad-hoc cache layout, with no CMS payload. */
static const u8 *macho_cache_code_hashes(const u8 *sig, u64 size, u64 cover)
{
	const u8 *cd, *requirements, *wrapper;
	u32 length, end, reqoff, wrapoff, hash, ident, slots;
	u8 requirements_hash[SHA256_DIGEST_SIZE];

	if (size < CS_SUPERBLOB_HEADER || get_unaligned_be32(sig) != CS_EMBEDDED_SIGNATURE ||
	    get_unaligned_be32(sig + 8) != 3 ||
	    get_unaligned_be32(sig + 12) != 0 ||
	    get_unaligned_be32(sig + 16) != CS_SUPERBLOB_HEADER ||
	    get_unaligned_be32(sig + 20) != 2 ||
	    get_unaligned_be32(sig + 28) != 0x10000)
		return NULL;
	end = get_unaligned_be32(sig + 4);
	reqoff = get_unaligned_be32(sig + 24);
	wrapoff = get_unaligned_be32(sig + 32);
	if (end > size || end < CS_SUPERBLOB_HEADER + CS_DIRECTORY_HEADER + 20 ||
	    wrapoff != end - 8 || reqoff != wrapoff - 12)
		return NULL;

	cd = sig + CS_SUPERBLOB_HEADER;
	requirements = sig + reqoff;
	wrapper = sig + wrapoff;
	length = get_unaligned_be32(cd + 4);
	if (length != reqoff - CS_SUPERBLOB_HEADER ||
	    get_unaligned_be32(cd) != CS_CODE_DIRECTORY ||
	    get_unaligned_be32(cd + 8) != CS_EXEC_SEG_VERSION ||
	    get_unaligned_be32(cd + 12) != CS_ADHOC ||
	    get_unaligned_be32(requirements) != CS_REQUIREMENTS ||
	    get_unaligned_be32(requirements + 4) != 12 ||
	    get_unaligned_be32(requirements + 8) ||
	    get_unaligned_be32(wrapper) != CS_BLOB_WRAPPER ||
	    get_unaligned_be32(wrapper + 4) != 8)
		return NULL;

	hash = get_unaligned_be32(cd + 16);
	ident = get_unaligned_be32(cd + 20);
	slots = get_unaligned_be32(cd + 28);
	if (get_unaligned_be32(cd + 24) != 2 ||
	    get_unaligned_be32(cd + 32) != cover ||
	    cd[36] != SHA256_DIGEST_SIZE || cd[37] != CS_SHA256 ||
	    cd[38] || cd[39] != CS_CODE_PAGE_SHIFT ||
	    get_unaligned_be64(cd + 40) || get_unaligned_be64(cd + 48) ||
	    get_unaligned_be64(cd + 56) || get_unaligned_be64(cd + 64) ||
	    get_unaligned_be64(cd + 72) > cover || get_unaligned_be64(cd + 80) ||
	    slots != cover >> CS_CODE_PAGE_SHIFT ||
	    hash > length || length - hash != (u64)slots * SHA256_DIGEST_SIZE ||
	    hash <= CS_DIRECTORY_HEADER + 2 * SHA256_DIGEST_SIZE ||
	    ident < CS_DIRECTORY_HEADER || ident >= hash - 2 * SHA256_DIGEST_SIZE ||
	    !memchr(cd + ident, 0, hash - 2 * SHA256_DIGEST_SIZE - ident))
		return NULL;

	sha256(requirements, 12, requirements_hash);
	if (memcmp(cd + hash - 2 * SHA256_DIGEST_SIZE, requirements_hash,
		   SHA256_DIGEST_SIZE) ||
	    memchr_inv(cd + hash - SHA256_DIGEST_SIZE, 0, SHA256_DIGEST_SIZE))
		return NULL;
	return cd + hash;
}

int macho_verify_cache_signature(struct file *file, u64 offset, u64 size, u64 *covered)
{
	struct inode *inode = file_inode(file);
	struct macho_cache_header header;
	u64 file_size, sig_offset, sig_size, pos;
	const u8 *hash;
	u8 *sig, *data;
	int err;

	if (!(file->f_mode & FMODE_READ))
		return -EBADF;
	if (!macho_platform_cache_file(file))
		return -EACCES;
	err = security_file_permission(file, MAY_READ);
	if (err)
		return err;
	err = macho_read_exact(file, &header, sizeof(header), 0);
	if (err)
		return err;
	if (!macho_cache_magic_valid(header.magic))
		return -ENOEXEC;

	file_size = i_size_read(inode);
	sig_offset = le64_to_cpu(header.signature_offset);
	sig_size = le64_to_cpu(header.signature_size);
	if ((offset || size) && (sig_offset != offset || sig_size != size))
		return -EINVAL;
	if (!sig_offset || sig_offset > U32_MAX || sig_offset > file_size ||
	    !IS_ALIGNED(sig_offset, CS_CODE_PAGE_SIZE) ||
	    !sig_size || sig_size > CS_MAX_SIZE || sig_size != file_size - sig_offset)
		return -ENOEXEC;

	/* Trust was checked above on this immutable inode, including cache hits. */
	if (darwin_inode_verified_cache_size(inode) == sig_offset) {
		*covered = sig_offset;
		return 0;
	}

	sig = kvmalloc(sig_size, GFP_KERNEL_ACCOUNT);
	if (!sig)
		return -ENOMEM;
	err = macho_read_exact(file, sig, sig_size, sig_offset);
	if (err)
		goto out_sig;
	hash = macho_cache_code_hashes(sig, sig_size, sig_offset);
	if (!hash) {
		err = -ENOEXEC;
		goto out_sig;
	}
	if (macho_recovery_verity_file(file)) {
		/*
		 * Pinned platform dm-verity volumes already authenticate every
		 * 4 KiB block against the measured Merkle root on page fault;
		 * once the header and CodeDirectory envelope validate, avoid
		 * reading all multi-GiB subcache pages upfront at boot.
		 */
		(void)darwin_inode_set_verified_cache_size(inode, sig_offset);
		*covered = sig_offset;
		goto out_sig;
	}

	data = kvmalloc(CS_READ_SIZE, GFP_KERNEL_ACCOUNT);
	if (!data) {
		err = -ENOMEM;
		goto out_sig;
	}
	for (pos = 0; pos < sig_offset;) {
		size_t i, bytes = min_t(u64, CS_READ_SIZE, sig_offset - pos);

		if (signal_pending(current)) {
			err = -EINTR;
			break;
		}
		err = macho_read_exact(file, data, bytes, pos);
		if (err)
			break;
		for (i = 0; i < bytes; i += CS_CODE_PAGE_SIZE) {
			u8 digest[SHA256_DIGEST_SIZE];

			sha256(data + i, CS_CODE_PAGE_SIZE, digest);
			if (memcmp(digest, hash, sizeof(digest))) {
				err = -EACCES;
				goto out_data;
			}
			hash += sizeof(digest);
		}
		pos += bytes;
		cond_resched();
	}
	if (!err) {
		(void)darwin_inode_set_verified_cache_size(inode, sig_offset);
		*covered = sig_offset;
	}

out_data:
	kvfree(data);
out_sig:
	kvfree(sig);
	return err;
}
