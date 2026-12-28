/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef DARWIN_HFS_FINDER_H
#define DARWIN_HFS_FINDER_H

#include <linux/hfs_common.h>
#include <linux/macho_fs.h>
#include <linux/string.h>

/*
 * Apple HFS FndrExtended{Dir,File}Info stores the document ID, date added
 * and write generation in the catalog. These bytes do not belong to the
 * public FinderInfo attribute. A symlink also owns its type and creator.
 * Use the same projection in both directions so updating Finder flags
 * cannot erase the metadata that was hidden on read.
 */
static inline void macho_hfs_finder_private(umode_t mode, u8 *dst, const u8 *src)
{
	if (S_ISLNK(mode))
		memcpy(dst, src, 8);
	if (S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode)) {
		memcpy(dst + 16, src + 16, 8);
		memcpy(dst + 28, src + 28, 4);
	}
}

static inline bool macho_hfs_finder_export(umode_t mode, u8 *value)
{
	static const u8 empty[MACHO_FINDER_INFO_SIZE];

	macho_hfs_finder_private(mode, value, empty);
	return memchr_inv(value, 0, MACHO_FINDER_INFO_SIZE) != NULL;
}

#endif
