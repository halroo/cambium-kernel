// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/cleanup.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/macho_fs.h>
#include <linux/overflow.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

/* Each filesystem registration and live superblock holds a reference. */
struct macho_fs_type {
	struct list_head list;
	refcount_t refs;
	int number;
	char name[];
};

static LIST_HEAD(macho_fs_types);
static DEFINE_SPINLOCK(macho_fs_types_lock);
static int macho_next_fs_type = 25;

static const char *macho_fs_display_name(const char *name)
{
	if (!strcmp(name, "vfat"))
		return "msdos";
	if (!strcmp(name, "hfsplus"))
		return "hfs";
	if (!strcmp(name, "iso9660") || !strcmp(name, "isofs"))
		return "cd9660";
	if (!strcmp(name, "cifs") || !strcmp(name, "smb3"))
		return "smbfs";
	return name;
}

static struct macho_fs_type *macho_alloc_fs_type(const char *name)
{
	static const struct {
		const char *name;
		int number;
	} published_types[] = {
		{ "cd9660", 14 },
		{ "hfs", 17 },
		{ "msdos", 18 },
		{ "exfat", 19 },
		{ "tmpfs", 20 },
		{ "apfs", 22 },
		{ "udf", 23 },
		{ "smbfs", 24 },
	};
	size_t len = strlen(name) + 1;
	struct macho_fs_type *type;

	type = kzalloc(struct_size(type, name, len), GFP_KERNEL);
	if (!type)
		return NULL;
	memcpy(type->name, name, len);
	for (size_t i = 0; i < ARRAY_SIZE(published_types); i++) {
		if (strcmp(name, published_types[i].name))
			continue;
		type->number = published_types[i].number;
		break;
	}
	return type;
}

static struct macho_fs_type *macho_find_fs_type(const char *name)
{
	struct macho_fs_type *type;

	lockdep_assert_held(&macho_fs_types_lock);
	list_for_each_entry(type, &macho_fs_types, list)
		if (!strcmp(type->name, name))
			return type;
	return NULL;
}

static struct macho_fs_type *macho_publish_fs_type(struct macho_fs_type **candidate)
{
	struct macho_fs_type *type = macho_find_fs_type((*candidate)->name);

	if (type) {
		refcount_inc(&type->refs);
		return type;
	}
	if (!(*candidate)->number && macho_next_fs_type == INT_MAX)
		return NULL;
	type = no_free_ptr(*candidate);
	if (!type->number)
		type->number = macho_next_fs_type++;
	refcount_set(&type->refs, 1);
	list_add_tail(&type->list, &macho_fs_types);
	return type;
}

static void macho_put_fs_type_locked(struct macho_fs_type *type)
{
	lockdep_assert_held(&macho_fs_types_lock);
	if (refcount_dec_and_test(&type->refs)) {
		list_del(&type->list);
		kfree(type);
	}
}

int macho_register_fs_type(const char *name)
{
	struct macho_fs_type *candidate __free(kfree) = NULL;
	struct macho_fs_type *type;

	name = macho_fs_display_name(name);
	scoped_guard(spinlock, &macho_fs_types_lock) {
		type = macho_find_fs_type(name);
		if (type) {
			refcount_inc(&type->refs);
			return 0;
		}
	}
	candidate = macho_alloc_fs_type(name);
	if (!candidate)
		return -ENOMEM;
	guard(spinlock)(&macho_fs_types_lock);
	return macho_publish_fs_type(&candidate) ? 0 : -ENOSPC;
}

void macho_unregister_fs_type(const char *name)
{
	struct macho_fs_type *type;

	name = macho_fs_display_name(name);
	guard(spinlock)(&macho_fs_types_lock);
	type = macho_find_fs_type(name);
	if (type)
		macho_put_fs_type_locked(type);
}

struct macho_fs_type *macho_get_fs_type(const char *name)
{
	struct macho_fs_type *candidate __free(kfree) = NULL;
	struct macho_fs_type *type;

	name = macho_fs_display_name(name);
	scoped_guard(spinlock, &macho_fs_types_lock) {
		type = macho_find_fs_type(name);
		if (type) {
			refcount_inc(&type->refs);
			return type;
		}
	}
	candidate = macho_alloc_fs_type(name);
	if (!candidate)
		return NULL;
	guard(spinlock)(&macho_fs_types_lock);
	return macho_publish_fs_type(&candidate);
}

void macho_put_fs_type(struct macho_fs_type *type)
{
	if (type) {
		guard(spinlock)(&macho_fs_types_lock);
		macho_put_fs_type_locked(type);
	}
}

const char *macho_fs_type_name(const struct super_block *sb)
{
	return darwin_sb(sb)->fs_type->name;
}

int macho_fs_type_number(const struct super_block *sb)
{
	return darwin_sb(sb)->fs_type->number;
}

int macho_fs_type_max(void)
{
	struct macho_fs_type *type;
	int max_type = 0;

	guard(spinlock)(&macho_fs_types_lock);
	list_for_each_entry(type, &macho_fs_types, list)
		max_type = max(max_type, type->number + 1);
	return max_type;
}

int macho_fs_type_conf(int number, char *name, size_t size)
{
	struct macho_fs_type *type, *match = NULL;
	int count;

	scoped_guard(spinlock, &macho_fs_types_lock) {
		list_for_each_entry(type, &macho_fs_types, list) {
			if (type->number != number)
				continue;
			refcount_inc(&type->refs);
			match = type;
			break;
		}
	}
	if (!match)
		return -ENOTSUPP;
	strscpy(name, match->name, size);
	count = macho_visible_mounts(NULL, 0, match);
	macho_put_fs_type(match);
	return count;
}
