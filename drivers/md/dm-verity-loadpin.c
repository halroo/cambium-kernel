// SPDX-License-Identifier: GPL-2.0-only

#include <linux/list.h>
#include <linux/kernel.h>
#include <linux/dm-verity-loadpin.h>

#include "dm.h"
#include "dm-core.h"
#include "dm-verity.h"

#define DM_MSG_PREFIX	"verity-loadpin"

LIST_HEAD(dm_verity_loadpin_trusted_root_digests);

static bool is_trusted_verity_target(struct dm_target *ti, const u8 *digest,
				    unsigned int len)
{
	int verity_mode;
	const u8 *root_digest;
	unsigned int digest_size;
	struct dm_verity_loadpin_trusted_root_digest *trd;

	if (!dm_is_verity_target(ti))
		return false;

	verity_mode = dm_verity_get_mode(ti);

	if ((verity_mode != DM_VERITY_MODE_EIO) &&
	    (verity_mode != DM_VERITY_MODE_RESTART) &&
	    (verity_mode != DM_VERITY_MODE_PANIC))
		return false;

	if (dm_verity_peek_root_digest(ti, &root_digest, &digest_size))
		return false;

	if (digest) {
		struct dm_verity *v = ti->private;

		if (len != digest_size || memcmp(digest, root_digest, len) ||
		    v->validated_blocks || !bdev_read_only(v->data_dev->bdev) ||
		    !bdev_read_only(v->hash_dev->bdev))
			return false;
	}

	list_for_each_entry(trd, &dm_verity_loadpin_trusted_root_digests, node) {
		if ((trd->len == digest_size) &&
		    !memcmp(trd->data, root_digest, digest_size))
			return true;
	}

	return false;
}

/*
 * Determines whether the file system of a superblock is located on
 * a verity device that is trusted by LoadPin.
 */
static bool loadpin_check_bdev(struct block_device *bdev, const u8 *digest,
			      unsigned int len)
{
	struct mapped_device *md;
	struct dm_table *table;
	struct dm_target *ti;
	int srcu_idx;
	bool trusted = false;

	if (bdev == NULL)
		return false;

	if (list_empty(&dm_verity_loadpin_trusted_root_digests))
		return false;

	md = dm_get_md(bdev->bd_dev);
	if (!md)
		return false;

	table = dm_get_live_table(md, &srcu_idx);

	if (!table || table->num_targets != 1)
		goto out;

	ti = dm_table_get_target(table, 0);

	if (is_trusted_verity_target(ti, digest, len))
		trusted = true;

out:
	dm_put_live_table(md, srcu_idx);
	dm_put(md);

	return trusted;
}

bool dm_verity_loadpin_is_bdev_trusted(struct block_device *bdev)
{
	return loadpin_check_bdev(bdev, NULL, 0);
}

bool dm_verity_loadpin_matches_root(struct block_device *bdev, const u8 *digest,
				  unsigned int len)
{
	return loadpin_check_bdev(bdev, digest, len);
}
