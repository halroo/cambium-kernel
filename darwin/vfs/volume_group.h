/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _MACHO_VOLUME_GROUP_H
#define _MACHO_VOLUME_GROUP_H

#include <linux/types.h>

struct path;
struct super_block;

/*
 * The ext4 boot volumes have 32-bit inode numbers. In the boot group's
 * file-ID space the untagged root is System, the tagged root is Data,
 * all other MACHO_GROUP_TAG IDs belong to System, and MACHO_PREBOOT_TAG
 * IDs belong to Preboot (e.g. Cryptexes/App) so cross-volume Spotlight
 * queries never collide with Data or System file IDs. The Data device
 * names the System+Data volume group.
 */
#define MACHO_GROUP_TAG		0x0fffffff00000000ULL
#define MACHO_PREBOOT_TAG	0x0ffffffe00000000ULL
#define MACHO_GROUP_ROOT	2U

dev_t macho_boot_data_device(const struct path *root);
dev_t macho_boot_preboot_device(const struct path *root);
dev_t macho_group_device(const struct path *path);
bool macho_is_preboot_path(const struct path *path);
/* One root snapshot for both answers; preboot only for read-only ext4. */
void macho_boot_volume_of(const struct path *path, dev_t *group, bool *preboot);
bool macho_mount_is_dontbrowse(const struct super_block *sb);

static inline u64 macho_system_file_id(u64 ino)
{
	return ino == MACHO_GROUP_ROOT ? ino : MACHO_GROUP_TAG | ino;
}

static inline u64 macho_preboot_file_id(u64 ino)
{
	return ino == MACHO_GROUP_ROOT ? ino : MACHO_PREBOOT_TAG | ino;
}

#endif
