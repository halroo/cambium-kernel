// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Typed IOService registry and class-independent lifecycle subscriptions. */
#include <linux/err.h>
#include <linux/jiffies.h>
#include <linux/macho_apfs.h>
#include <linux/macho_diskimage.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_sandbox.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/suspend.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include "macho_ipc_internal.h"
#include "macho_ioregistry.h"
#include "macho_plist_xml.h"

#define SER_MAGIC 0xd3U
#define SER_INDEXED_MAGIC 0xd4U
#define SER_DICT 0x01000000U
#define SER_ARRAY 0x02000000U
#define SER_SET 0x03000000U
#define SER_NUMBER 0x04000000U
#define SER_SYMBOL 0x08000000U
#define SER_STRING 0x09000000U
#define SER_DATA 0x0a000000U
#define SER_BOOL 0x0b000000U
#define SER_OBJECT 0x0c000000U
#define SER_TYPE 0x7f000000U
#define SER_END 0x80000000U
#define SER_LEN 0x00ffffffU
#define SER_MAX_BYTES (64 * 1024)

static_assert(SER_MAX_BYTES / sizeof(u32) <= U16_MAX);
static_assert(sizeof(unsigned long) == sizeof(u64));

struct io_tree {
	u32 *words;
	u16 *tags, *end;
	u32 count, tag_count;
	bool has_object_refs;
	bool indexed;
};

struct io_properties {
	struct macho_io_property_snapshot public;
	refcount_t refs;
	struct io_tree tree;
};

struct macho_io_predicate {
	refcount_t refs;
	u64 entry_id;
	bool has_entry_id;
	struct io_tree tree;
};

struct macho_io_service {
	struct list_head node;
	struct list_head children;
	struct list_head child_node;
	refcount_t refs;
	struct work_struct release;
	struct macho_io_service_description description;
	spinlock_t prop_lock;
	struct io_properties *properties;
	struct macho_io_provider *provider;
	u64 children_generation;
	u64 property_generation;
	enum macho_io_service_state state;
	bool first_publish, first_match;
};

struct io_watch {
	struct list_head node, pending;
	struct macho_io_service *service;
	struct macho_io_iterator *iterator;
	bool ready;
};

struct io_registry_cursor {
	struct io_registry_cursor *previous;
	struct macho_io_service *origin;
	struct list_head links;
	struct list_head *position;
	u64 children_generation;
	bool initialized;
};

/* Valid only while power_token is nonzero, under io_registry_lock. */
enum io_power_response_state {
	IO_POWER_SENDING,
	IO_POWER_EARLY_ACK,
	IO_POWER_WAITING,
	IO_POWER_OPTIONAL,
};

struct macho_io_iterator {
	struct list_head node, watches, pending;
	refcount_t refs;
	struct work_struct release;
	struct delayed_work delivery;
	struct mutex lock;
	struct mm_struct *owner;
	struct macho_endpoint *wake;
	struct macho_io_predicate *predicate;
	struct io_watch *selected;
	struct io_registry_cursor *cursor, *reply_cursor, *reply_branch;
	u64 references[8];
#define IO_MAX_OUTSTANDING_WATCHES 1024U

	u32 reference_count, remote_name, pending_count;
	enum macho_io_notification_type type;
	bool notification, armed, closing, power;
	u32 power_token;
	enum io_power_response_state power_state;
	u8 power_timeouts;
	bool parents, recursive, invalid;
	pid_t power_pid;
};

struct macho_io_provider {
	struct mutex lock;
};

static DEFINE_MUTEX(io_registry_lock);
static LIST_HEAD(io_services);
static LIST_HEAD(io_orphan_children);
static DEFINE_XARRAY(io_services_by_id);
static LIST_HEAD(io_notifications);
static DECLARE_WAIT_QUEUE_HEAD(io_power_wait);
static atomic_t io_power_pending = ATOMIC_INIT(0);
/* Optional replies can survive the barrier, but never the wake notification. */
static DEFINE_XARRAY(io_power_responses);
static unsigned long io_power_deadline;

/* IOKitLib's service-message notification, carried by a notification token. */
#define IO_NOTIFY_GENERAL_INTEREST 160
#define IO_MESSAGE_SERVICE_TERMINATED 0xe0000010U

static inline u32 io_coll_first(const struct io_tree *tree, u32 pos)
{
	return pos + 1 + tree->indexed;
}

static u32 io_resolve(const struct io_tree *tree, u32 pos)
{
	u32 head = tree->words[pos];

	return (head & SER_TYPE) == SER_OBJECT ? tree->tags[head & SER_LEN] : pos;
}

static bool io_text(const struct io_tree *tree, u32 pos, const char **text, u32 *length)
{
	u32 head, type, len;
	const char *value;

	pos = io_resolve(tree, pos);
	head = tree->words[pos];
	type = head & SER_TYPE;
	len = head & SER_LEN;
	if (type != SER_SYMBOL && type != SER_STRING)
		return false;
	value = (const void *)&tree->words[pos + 1];
	if (len && !value[len - 1])
		len--;
	*text = value;
	*length = len;
	return true;
}

static bool io_text_is(const struct io_tree *tree, u32 pos, const char *value)
{
	const char *text;
	u32 length;

	return io_text(tree, pos, &text, &length) && strlen(value) == length &&
		!memcmp(text, value, length);
}

static int io_index_node(struct io_tree *tree, u32 *cursor, bool last, u32 depth)
{
	u32 pos = *cursor, head, type, len, words;

	if (depth > 16 || pos >= tree->count)
		return -EINVAL;
	head = tree->words[pos];
	if (!!(head & SER_END) != last)
		return -EINVAL;
	type = head & SER_TYPE;
	len = head & SER_LEN;
	*cursor = pos + 1;
	if (type == SER_OBJECT) {
		if (len >= tree->tag_count || !tree->end[tree->tags[len]])
			return -EINVAL;
		tree->has_object_refs = true;
		goto done;
	}
	tree->tags[tree->tag_count++] = pos;
	if (type == SER_BOOL) {
		if (len > 1)
			return -EINVAL;
		goto done;
	}
	switch (type) {
	case SER_DICT:
		if (tree->indexed) {
			if (*cursor >= tree->count)
				return -EINVAL;
			(*cursor)++;
		}
		if (len > (tree->count - *cursor) / 2)
			return -EINVAL;
		for (u32 i = 0; i < len; i++) {
			u32 key = *cursor;
			const char *text;
			u32 text_len;

			if (io_index_node(tree, cursor, false, depth + 1) ||
			    !io_text(tree, key, &text, &text_len) ||
			    io_index_node(tree, cursor, i + 1 == len, depth + 1))
				return -EINVAL;
		}
		break;
	case SER_ARRAY:
	case SER_SET:
		if (tree->indexed) {
			if (*cursor >= tree->count)
				return -EINVAL;
			(*cursor)++;
		}
		if (len > tree->count - *cursor)
			return -EINVAL;
		for (u32 i = 0; i < len; i++)
			if (io_index_node(tree, cursor, i + 1 == len, depth + 1))
				return -EINVAL;
		break;
	case SER_NUMBER:
		if ((len != 8 && len != 16 && len != 31 && len != 32 &&
		     len != 63 && len != 64) ||
		    tree->count - *cursor < 2)
			return -EINVAL;
		if (len < 64 && len != 31 && len != 63) {
			u64 value = get_unaligned_le64(tree->words + *cursor);

			put_unaligned_le64(value & GENMASK_ULL(len - 1, 0), tree->words + *cursor);
		}
		*cursor += 2;
		break;
	case SER_SYMBOL:
	case SER_STRING:
	case SER_DATA: {
		const char *text = (const void *)&tree->words[*cursor];
		u32 text_len = len;

		words = DIV_ROUND_UP(len, sizeof(u32));
		if (words > tree->count - *cursor)
			return -EINVAL;
		if (type == SER_SYMBOL && (!len || strnlen(text, len) != len - 1))
			return -EINVAL;
		if (type == SER_STRING) {
			if (text_len && !text[text_len - 1])
				text_len--;
			if (memchr(text, 0, text_len))
				return -EINVAL;
		}
		*cursor += words;
		break;
	}
	default:
		return -EINVAL;
	}
done:
	tree->end[pos] = *cursor;
	return 0;
}

static void io_tree_destroy(struct io_tree *tree)
{
	kvfree(tree->words);
}

static int io_tree_init(struct io_tree *tree, const void *data, u32 size)
{
	u32 count, cursor = 1;
	u8 *buf;

	if (!data || size < 8 || size > SER_MAX_BYTES || size % sizeof(u32))
		return -EINVAL;
	count = size / sizeof(u32);
	buf = kvzalloc((size_t)size + 2 * (size_t)count * sizeof(u16), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	memcpy(buf, data, size);
	tree->count = count;
	tree->tag_count = 0;
	tree->has_object_refs = false;
	tree->words = (u32 *)buf;
	tree->tags = (u16 *)(buf + size);
	tree->end = tree->tags + count;
	tree->indexed = tree->words[0] == SER_INDEXED_MAGIC;
	if ((tree->words[0] != SER_MAGIC && !tree->indexed) ||
	    (tree->words[1] & SER_TYPE) != SER_DICT ||
	    io_index_node(tree, &cursor, true, 0) || cursor != tree->count) {
		io_tree_destroy(tree);
		memset(tree, 0, sizeof(*tree));
		return -EINVAL;
	}
	return 0;
}

static int io_validate_binary_property_object(void *data, u32 size, bool *dict, bool *empty_dict)
{
	struct io_tree tree = { .words = data, .count = size / sizeof(u32) };
	u32 cursor = 1;
	int error = -ENOMEM;

	if (size < 2 * sizeof(u32) || size % sizeof(u32) ||
	    (tree.words[0] != SER_MAGIC && tree.words[0] != SER_INDEXED_MAGIC))
		return -EINVAL;
	tree.indexed = tree.words[0] == SER_INDEXED_MAGIC;
	tree.tags = kvcalloc(tree.count, sizeof(*tree.tags), GFP_KERNEL_ACCOUNT);
	tree.end = kvcalloc(tree.count, sizeof(*tree.end), GFP_KERNEL_ACCOUNT);
	if (!tree.tags || !tree.end)
		goto out;
	error = -EINVAL;
	if (io_index_node(&tree, &cursor, true, 0) || cursor != tree.count)
		goto out;
	*dict = (tree.words[1] & SER_TYPE) == SER_DICT;
	*empty_dict = *dict && !(tree.words[1] & SER_LEN);
	error = 0;
out:
	kvfree(tree.end);
	kvfree(tree.tags);
	return error;
}

int macho_io_validate_property_object(void *data, u32 size, bool *dict, bool *empty_dict)
{
	const u8 *bytes = data;
	struct macho_plist_xml xml;
	const struct macho_plist_xml_node *root;
	int error;

	*dict = false;
	*empty_dict = false;
	if (!bytes || !size || size > SZ_4M)
		return -EINVAL;
	if (bytes[0] == SER_MAGIC || bytes[0] == SER_INDEXED_MAGIC)
		return io_validate_binary_property_object(data, size, dict, empty_dict);

	if (bytes[size - 1])
		return -EINVAL;
	error = macho_plist_xml_parse(&xml, data, size);
	if (error)
		return error == -ENOMEM ? error : -EINVAL;
	root = macho_plist_xml_resolve(xml.root);
	*dict = root && root->type == MACHO_PLIST_XML_DICT;
	*empty_dict = *dict && !root->child;
	macho_plist_xml_destroy(&xml);
	return 0;
}

static u32 io_dict_find(const struct io_tree *tree, u32 dict, const char *key, u32 length)
{
	u32 cursor, count;

	dict = io_resolve(tree, dict);
	if ((tree->words[dict] & SER_TYPE) != SER_DICT)
		return 0;
	count = tree->words[dict] & SER_LEN;
	cursor = io_coll_first(tree, dict);
	for (u32 i = 0; i < count; i++) {
		const char *text;
		u32 len, value = tree->end[cursor];

		if (io_text(tree, cursor, &text, &len) && len == length &&
		    !memcmp(text, key, len))
			return io_resolve(tree, value);
		cursor = tree->end[value];
	}
	return 0;
}

bool macho_io_property_object_get_u64(const void *data, u32 size,
				      const char *key, u64 *out, bool *is_bool)
{
	const u8 *bytes = data;

	if (!bytes || !size || size > SZ_4M || !key || !out)
		return false;
	if (bytes[0] == SER_MAGIC) {
		struct io_tree tree = {};
		u32 pos, head;
		bool ok = false;

		if (io_tree_init(&tree, data, size))
			return false;
		pos = io_dict_find(&tree, 1, key, strlen(key));
		if (pos) {
			head = tree.words[pos];
			if ((head & SER_TYPE) == SER_NUMBER && pos + 2 < tree.count) {
				*out = get_unaligned_le64(tree.words + pos + 1);
				if (is_bool)
					*is_bool = false;
				ok = true;
			} else if ((head & SER_TYPE) == SER_BOOL) {
				*out = (head & SER_LEN) ? 1 : 0;
				if (is_bool)
					*is_bool = true;
				ok = true;
			}
		}
		io_tree_destroy(&tree);
		return ok;
	}
	if (!bytes[size - 1]) {
		struct macho_plist_xml xml;
		const struct macho_plist_xml_node *root, *val;
		bool ok = false;

		if (macho_plist_xml_parse(&xml, data, size))
			return false;
		root = macho_plist_xml_resolve(xml.root);
		val = macho_plist_xml_dict_find(root, key);
		if (val && val->type == MACHO_PLIST_XML_INTEGER) {
			*out = val->number;
			if (is_bool)
				*is_bool = false;
			ok = true;
		} else if (val && val->type == MACHO_PLIST_XML_BOOL) {
			*out = val->boolean ? 1 : 0;
			if (is_bool)
				*is_bool = true;
			ok = true;
		}
		macho_plist_xml_destroy(&xml);
		return ok;
	}
	return false;
}

static bool io_equal(const struct io_tree *a, u32 ap, const struct io_tree *b, u32 bp,
		     u32 depth);

static bool io_dict_subset(const struct io_tree *wanted, u32 wp,
			   const struct io_tree *actual, u32 ap, u32 depth)
{
	u32 count = wanted->words[wp] & SER_LEN, cursor = io_coll_first(wanted, wp);

	if (depth > 16 || (actual->words[ap] & SER_TYPE) != SER_DICT)
		return false;
	for (u32 i = 0; i < count; i++) {
		const char *key;
		u32 length, value = wanted->end[cursor], found;

		if (!io_text(wanted, cursor, &key, &length))
			return false;
		found = io_dict_find(actual, ap, key, length);
		if (!found || !io_equal(wanted, value, actual, found, depth + 1))
			return false;
		cursor = wanted->end[value];
	}
	return true;
}

static bool io_equal(const struct io_tree *a, u32 ap, const struct io_tree *b, u32 bp,
		     u32 depth)
{
	u32 at, bt, al, bl, ac, bc;
	const char *as, *bs;

	if (depth > 16)
		return false;
	ap = io_resolve(a, ap);
	bp = io_resolve(b, bp);
	at = a->words[ap] & SER_TYPE;
	bt = b->words[bp] & SER_TYPE;
	al = a->words[ap] & SER_LEN;
	bl = b->words[bp] & SER_LEN;
	if (io_text(a, ap, &as, &ac) && io_text(b, bp, &bs, &bc))
		return ac == bc && !memcmp(as, bs, ac);
	if (at != bt)
		return false;
	if (at == SER_NUMBER)
		return get_unaligned_le64(a->words + ap + 1) ==
			get_unaligned_le64(b->words + bp + 1);
	if (al != bl)
		return false;
	switch (at) {
	case SER_BOOL:
		return true;
	case SER_DATA:
		return !memcmp(a->words + ap + 1, b->words + bp + 1, al);
	case SER_DICT:
		return io_dict_subset(a, ap, b, bp, depth + 1);
	case SER_ARRAY:
	case SER_SET:
		ac = io_coll_first(a, ap);
		bc = io_coll_first(b, bp);
		for (u32 i = 0; i < al; i++) {
			if (at == SER_SET) {
				u32 candidate = io_coll_first(b, bp);
				bool found = false;

				for (u32 j = 0; j < bl; j++) {
					if (io_equal(a, ac, b, candidate, depth + 1)) {
						found = true;
						break;
					}
					candidate = b->end[candidate];
				}
				if (!found)
					return false;
			} else if (!io_equal(a, ac, b, bc, depth + 1)) {
				return false;
			}
			ac = a->end[ac];
			bc = b->end[bc];
		}
		return true;
	default:
		return false;
	}
}

struct macho_io_match_value macho_io_match_find(struct macho_io_match_value dict,
						const char *key)
{
	if (!dict.offset)
		return dict;
	dict.offset = io_dict_find(dict.tree, dict.offset, key, strlen(key));
	return dict;
}

bool macho_io_match_equal(struct macho_io_match_value a, struct macho_io_match_value b)
{
	return a.offset && b.offset && io_equal(a.tree, a.offset, b.tree, b.offset, 0);
}

static u32 io_match_type(struct macho_io_match_value value)
{
	return value.offset ? value.tree->words[io_resolve(value.tree, value.offset)] & SER_TYPE : 0;
}

bool macho_io_match_number(struct macho_io_match_value value, u64 *number)
{
	if (io_match_type(value) != SER_NUMBER)
		return false;
	*number = get_unaligned_le64(value.tree->words + io_resolve(value.tree, value.offset) + 1);
	return true;
}

bool macho_io_match_dict(struct macho_io_match_value value)
{
	return io_match_type(value) == SER_DICT;
}

bool macho_io_match_array(struct macho_io_match_value value)
{
	return io_match_type(value) == SER_ARRAY;
}

/* A zero-initialized item starts iteration. Keep the raw offset across references. */
bool macho_io_match_next(struct macho_io_match_value array, struct macho_io_match_value *item)
{
	u32 start, next;

	if (!macho_io_match_array(array))
		return false;
	start = io_resolve(array.tree, array.offset);
	next = item->offset ? array.tree->end[item->offset] : io_coll_first(array.tree, start);
	if (next >= array.tree->end[start])
		return false;
	*item = (struct macho_io_match_value){ array.tree, next };
	return true;
}

/* IOPropertyExistsMatch takes any key. IOResourceMatch requires every key.
 * A dictionary iterates over its keys, just like OSCollectionIterator.
 */
static bool io_match_keys(struct macho_io_match_value dict, struct macho_io_match_value keys,
			  bool any)
{
	const struct io_tree *tree = keys.tree;
	u32 type = io_match_type(keys);
	u32 count = 1, pos;

	if (!keys.offset || !dict.offset)
		return false;
	pos = io_resolve(tree, keys.offset);
	if (type == SER_ARRAY || type == SER_SET || type == SER_DICT) {
		count = tree->words[pos] & SER_LEN;
		pos = io_coll_first(tree, pos);
	}
	for (u32 i = 0; i < count; i++) {
		const char *key;
		u32 len;
		bool found;

		if (!io_text(tree, pos, &key, &len))
			return false;
		found = io_dict_find(dict.tree, dict.offset, key, len) != 0;
		if (any && found)
			return true;
		if (!any && !found)
			return false;
		pos = tree->end[pos];
		if (type == SER_DICT)
			pos = tree->end[pos];
	}
	return !any;
}

bool macho_io_match_has_keys(struct macho_io_match_value dict, struct macho_io_match_value keys)
{
	return io_match_keys(dict, keys, false);
}

bool macho_io_match_property(const struct macho_io_match_table *table, const char *key)
{
	struct macho_io_match_value wanted = macho_io_match_find(table->predicate, key);
	struct macho_io_match_value actual = macho_io_match_find(table->properties, key);

	return !wanted.offset || macho_io_match_equal(wanted, actual);
}

static int io_validate_predicate(struct macho_io_predicate *predicate)
{
	const struct io_tree *tree = &predicate->tree;
	u32 cursor = io_coll_first(tree, 1), count = tree->words[1] & SER_LEN;

	for (u32 i = 0; i < count; i++) {
		u32 raw = tree->end[cursor], value = io_resolve(tree, raw);
		u32 type = tree->words[value] & SER_TYPE;
		bool name = io_text_is(tree, cursor, "IONameMatch");
		bool property = io_text_is(tree, cursor, "IOPropertyMatch");
		const char *text;
		u32 length;

		if (io_text_is(tree, cursor, "IOProviderClass") ||
		    io_text_is(tree, cursor, "IOLocationMatch") ||
		    io_text_is(tree, cursor, "IOPathMatch")) {
			if (!io_text(tree, value, &text, &length))
				return -EINVAL;
		} else if (io_text_is(tree, cursor, "IOParentMatch")) {
			if (type != SER_DICT)
				return -EINVAL;
		} else if (io_text_is(tree, cursor, "IOCompatibilityMatch")) {
			/* Any value enables lookup against IOCompatibilityProperties. */
		} else if (io_text_is(tree, cursor, "IORegistryEntryID")) {
			if (type != SER_NUMBER)
				return -EINVAL;
			if (!predicate->has_entry_id) {
				predicate->entry_id = get_unaligned_le64(tree->words + value + 1);
				predicate->has_entry_id = true;
			}
		} else if (name || property) {
			if (type == SER_ARRAY || type == SER_SET) {
				u32 element = io_coll_first(tree, value);

				for (u32 j = 0; j < (tree->words[value] & SER_LEN); j++) {
					u32 resolved = io_resolve(tree, element);

					if (name ? !io_text(tree, element, &text, &length) :
					    (tree->words[resolved] & SER_TYPE) != SER_DICT)
						return -EINVAL;
					element = tree->end[element];
				}
			} else if (name ? !io_text(tree, value, &text, &length) : type != SER_DICT) {
				return -EINVAL;
			}
		} else if (io_text_is(tree, cursor, "IOMatchedServiceCountMatch")) {
			return -EOPNOTSUPP;
		}
		cursor = tree->end[raw];
	}
	return 0;
}

struct macho_io_predicate *macho_io_predicate_compile(const void *data, u32 size)
{
	struct macho_io_predicate *predicate = kzalloc_obj(*predicate);
	int error;

	if (!predicate)
		return ERR_PTR(-ENOMEM);
	error = io_tree_init(&predicate->tree, data, size);
	if (error)
		goto fail;
	error = io_validate_predicate(predicate);
	if (error) {
		io_tree_destroy(&predicate->tree);
		goto fail;
	}
	refcount_set(&predicate->refs, 1);
	return predicate;
fail:
	kfree(predicate);
	return ERR_PTR(error);
}

void macho_io_predicate_put(struct macho_io_predicate *predicate)
{
	if (predicate && refcount_dec_and_test(&predicate->refs)) {
		io_tree_destroy(&predicate->tree);
		kfree(predicate);
	}
}

static int io_service_path(struct macho_io_service *service, char *buffer, u32 size);
static struct macho_io_service *io_find(u64 entry_id);

static bool io_matches_dict(const struct macho_io_service *service,
			    const struct io_properties *properties,
			    const struct io_tree *tree, u32 dict_pos, u32 depth)
{
	const struct io_tree *props = &properties->tree;
	u32 cursor, count, compat_dict = 0;
	bool family_keys = false;

	if (depth > 8)
		return false;
	dict_pos = io_resolve(tree, dict_pos);
	if ((tree->words[dict_pos] & SER_TYPE) != SER_DICT)
		return false;
	count = tree->words[dict_pos] & SER_LEN;
	cursor = io_coll_first(tree, dict_pos);

	if (io_dict_find(tree, dict_pos, "IOCompatibilityMatch",
			 sizeof("IOCompatibilityMatch") - 1)) {
		u32 cp = io_dict_find(props, 1, "IOCompatibilityProperties",
				      sizeof("IOCompatibilityProperties") - 1);

		if (cp && (props->words[cp] & SER_TYPE) == SER_DICT)
			compat_dict = cp;
	}

	for (u32 i = 0; i < count; i++) {
		u32 raw = tree->end[cursor], value = io_resolve(tree, raw);
		u32 type = tree->words[value] & SER_TYPE;
		bool matched = false;

		if (io_text_is(tree, cursor, "IOCompatibilityMatch")) {
			matched = true;
		} else if (io_text_is(tree, cursor, "IOProviderClass")) {
			if (compat_dict) {
				u32 cls = io_dict_find(props, compat_dict, "IOClass",
						       sizeof("IOClass") - 1);
				if (cls)
					matched = io_equal(tree, value, props, cls, 0);
			}
			if (!matched) {
				for (u32 j = 0; j < service->description.class_count; j++)
					if (io_text_is(tree, value, service->description.classes[j])) {
						matched = true;
						break;
					}
			}
		} else if (io_text_is(tree, cursor, "IOLocationMatch")) {
			matched = service->description.location &&
				  io_text_is(tree, value, service->description.location);
		} else if (io_text_is(tree, cursor, "IOPathMatch")) {
			char *path __free(kfree) = kmalloc(512, GFP_KERNEL);

			if (path && !io_service_path((struct macho_io_service *)service, path, 512))
				matched = io_text_is(tree, value, path);
			if (!matched && compat_dict) {
				u32 p = io_dict_find(props, compat_dict, "IOPath",
						     sizeof("IOPath") - 1);
				if (p)
					matched = io_equal(tree, value, props, p, 0);
			}
		} else if (io_text_is(tree, cursor, "IOParentMatch")) {
			u64 pid = service->description.parent_id;
			u32 hops = 0;

			while (pid && hops++ < 64) {
				struct macho_io_service *parent = io_find(pid);

				if (!parent)
					break;
				if (parent->state != MACHO_IO_SERVICE_TERMINATED &&
				    io_matches_dict(parent, parent->properties, tree,
						    value, depth + 1)) {
					matched = true;
					break;
				}
				pid = parent->description.parent_id;
			}
		} else if (io_text_is(tree, cursor, "IORegistryEntryID")) {
			matched = get_unaligned_le64(tree->words + value + 1) ==
				service->description.entry_id;
		} else if (io_text_is(tree, cursor, "IOPropertyExistsMatch")) {
			matched = io_match_keys((struct macho_io_match_value){ props, compat_dict ?: 1 },
						(struct macho_io_match_value){ tree, value }, true);
		} else if (io_text_is(tree, cursor, "IONameMatch") ||
			   io_text_is(tree, cursor, "IOPropertyMatch")) {
			bool name = io_text_is(tree, cursor, "IONameMatch");
			u32 elements = 1, element = value;

			if (type == SER_ARRAY || type == SER_SET) {
				elements = tree->words[value] & SER_LEN;
				element = io_coll_first(tree, value);
			}
			for (u32 j = 0; j < elements; j++) {
				u32 resolved = io_resolve(tree, element);

				matched = name ? io_text_is(tree, resolved, service->description.name) :
					io_dict_subset(tree, resolved, props, compat_dict ?: 1, 0);
				if (matched)
					break;
				element = tree->end[element];
			}
		} else if (io_text_is(tree, cursor, "BSD Name") ||
			   io_text_is(tree, cursor, "BSD Major") ||
			   io_text_is(tree, cursor, "BSD Minor") ||
			   io_text_is(tree, cursor, "BSD Unit")) {
			const char *key;
			u32 length, found;

			io_text(tree, cursor, &key, &length);
			found = io_dict_find(props, compat_dict ?: 1, key, length);
			matched = found && io_equal(tree, value, props, found, 0);
		} else {
			family_keys = true;
			matched = true;
		}
		if (!matched)
			return false;
		cursor = tree->end[raw];
	}
	if (family_keys && !depth && service->description.match_property_table) {
		const struct macho_io_match_table table = {
			.predicate = { tree, dict_pos },
			.properties = { props, 1 },
		};

		return service->description.match_property_table(&table);
	}
	return true;
}

static bool io_matches_props(const struct macho_io_service *service,
			     const struct io_properties *properties,
			     const struct macho_io_predicate *predicate)
{
	return io_matches_dict(service, properties, &predicate->tree, 1, 0);
}

static bool io_matches(struct macho_io_service *service, const struct macho_io_predicate *predicate)
{
	return io_matches_props(service, service->properties, predicate);
}

bool macho_io_service_is_service(const struct macho_io_service *service)
{
	/* Registry entries need not implement the IOService lifecycle interface. */
	for (u32 i = 0; i < service->description.class_count; i++)
		if (!strcmp(service->description.classes[i], "IOService"))
			return true;
	return false;
}

bool macho_io_service_matches(struct macho_io_service *service,
			      const struct macho_io_predicate *predicate)
{
	guard(mutex)(&io_registry_lock);
	return io_matches(service, predicate);
}

static struct io_properties *io_properties_create(const void *data, u32 size)
{
	struct io_properties *properties = kzalloc_obj(*properties);
	int error;

	if (!properties)
		return ERR_PTR(-ENOMEM);
	error = io_tree_init(&properties->tree, data, size);
	if (error) {
		kfree(properties);
		return ERR_PTR(error);
	}
	refcount_set(&properties->refs, 1);
	properties->public.data = properties->tree.words;
	properties->public.size = size;
	return properties;
}

struct macho_io_property_snapshot *macho_io_properties_create(const void *data, u32 size)
{
	struct io_properties *properties = io_properties_create(data, size);

	return IS_ERR(properties) ? ERR_CAST(properties) : &properties->public;
}

void macho_io_properties_put(struct macho_io_property_snapshot *snapshot)
{
	struct io_properties *properties;

	if (!snapshot)
		return;
	properties = container_of(snapshot, struct io_properties, public);
	if (refcount_dec_and_test(&properties->refs)) {
		io_tree_destroy(&properties->tree);
		kfree(properties);
	}
}

u64 macho_io_service_property_generation(struct macho_io_service *service)
{
	guard(spinlock)(&service->prop_lock);
	return service->property_generation;
}

struct macho_io_property_snapshot *macho_io_service_properties(struct macho_io_service *service)
{
	struct io_properties *properties;

	scoped_guard(spinlock, &service->prop_lock) {
		properties = service->properties;
		refcount_inc(&properties->refs);
	}
	return &properties->public;
}

int macho_io_service_set_properties(struct macho_io_service *service, const void *data, u32 size)
{
	struct io_properties *properties;
	int error = 0;

	if (data && size >= 8 && size <= SER_MAX_BYTES && !(size % sizeof(u32))) {
		scoped_guard(mutex, &io_registry_lock) {
			if (service->state == MACHO_IO_SERVICE_TERMINATED)
				return -ENODEV;
			if (service->properties->public.size == size &&
			    !memcmp(service->properties->public.data, data, size))
				return 0;
		}
	}
	properties = io_properties_create(data, size);
	if (IS_ERR(properties))
		return PTR_ERR(properties);
	scoped_guard(mutex, &io_registry_lock) {
		if (service->state == MACHO_IO_SERVICE_TERMINATED) {
			error = -ENODEV;
		} else if (service->properties->public.size != size ||
			   memcmp(service->properties->public.data, properties->public.data, size)) {
			scoped_guard(spinlock, &service->prop_lock) {
				swap(properties, service->properties);
				service->property_generation++;
			}
		}
	}
	macho_io_properties_put(&properties->public);
	return error;
}

/* Install a complete immutable snapshot without allocation at withdrawal. */
int macho_io_service_restore_properties(struct macho_io_service *service,
					struct macho_io_property_snapshot *snapshot)
{
	struct io_properties *next = container_of(snapshot, struct io_properties, public);

	scoped_guard(mutex, &io_registry_lock) {
		if (service->state == MACHO_IO_SERVICE_TERMINATED)
			return -ENODEV;
		refcount_inc(&next->refs);
		scoped_guard(spinlock, &service->prop_lock) {
			swap(next, service->properties);
			service->property_generation++;
		}
	}
	macho_io_properties_put(&next->public);
	return 0;
}

static struct macho_io_service *io_find(u64 entry_id)
{
	struct macho_io_service *service;

	lockdep_assert_held(&io_registry_lock);
	service = xa_load(&io_services_by_id, entry_id);
	return service && refcount_read(&service->refs) ? service : NULL;
}

static void io_child_link_changed(const struct macho_io_service *child)
{
	struct macho_io_service *parent = io_find(child->description.parent_id);

	if (parent)
		parent->children_generation++;
}

static void io_service_destroy(struct macho_io_service *service)
{
	for (u32 i = 0; i < service->description.class_count; i++)
		kfree(service->description.classes[i]);
	kfree(service->description.classes);
	kfree(service->description.name);
	kfree(service->description.location);
	macho_io_properties_put(&service->properties->public);
	kfree(service);
}

static void io_link_child(struct macho_io_service *service)
{
	struct macho_io_service *parent, *orphan, *next;

	lockdep_assert_held(&io_registry_lock);
	if (service->description.parent_id) {
		parent = io_find(service->description.parent_id);
		if (parent)
			list_move_tail(&service->child_node, &parent->children);
		else
			list_move_tail(&service->child_node, &io_orphan_children);
	}
	list_for_each_entry_safe(orphan, next, &io_orphan_children, child_node) {
		if (orphan->description.parent_id == service->description.entry_id)
			list_move_tail(&orphan->child_node, &service->children);
	}
}

static void io_service_release(struct work_struct *work)
{
	struct macho_io_service *service = container_of(work, struct macho_io_service, release);

	scoped_guard(mutex, &io_registry_lock) {
		if (!list_empty(&service->node) && service->state != MACHO_IO_SERVICE_TERMINATED)
			io_child_link_changed(service);
		list_del_init(&service->child_node);
		list_splice_tail_init(&service->children, &io_orphan_children);
		list_del_init(&service->node);
		xa_cmpxchg(&io_services_by_id, service->description.entry_id,
			   service, NULL, GFP_NOWAIT);
	}
	io_service_destroy(service);
}

struct macho_io_service *macho_io_service_get(struct macho_io_service *service)
{
	if (service)
		refcount_inc(&service->refs);
	return service;
}

void macho_io_service_put(struct macho_io_service *service)
{
	if (service && refcount_dec_and_test(&service->refs))
		schedule_work(&service->release);
}

static struct macho_io_service *io_service_alloc(const struct macho_io_service_description *desc)
{
	struct macho_io_service *service;
	const char **classes;
	struct io_properties *properties;

	if (!desc->entry_id || !desc->name || desc->class_count > 32 ||
	    (desc->class_count && !desc->classes) || desc->parent_id == desc->entry_id)
		return ERR_PTR(-EINVAL);
	properties = io_properties_create(desc->properties, desc->properties_size);
	if (IS_ERR(properties))
		return ERR_CAST(properties);
	service = kzalloc_obj(*service);
	if (!service) {
		macho_io_properties_put(&properties->public);
		return ERR_PTR(-ENOMEM);
	}
	service->description = *desc;
	service->description.properties = NULL;
	service->description.properties_size = 0;
	service->description.class_count = 0;
	service->description.classes = NULL;
	service->properties = properties;
	service->description.name = kstrdup(desc->name, GFP_KERNEL);
	service->description.location = desc->location ? kstrdup(desc->location, GFP_KERNEL) : NULL;
	classes = kcalloc(desc->class_count, sizeof(*classes), GFP_KERNEL);
	service->description.classes = classes;
	if (!service->description.name || (desc->location && !service->description.location) ||
	    (desc->class_count && !classes))
		goto nomem;
	for (u32 i = 0; i < desc->class_count; i++) {
		if (!desc->classes[i]) {
			io_service_destroy(service);
			return ERR_PTR(-EINVAL);
		}
		classes[i] = kstrdup(desc->classes[i], GFP_KERNEL);
		if (!classes[i])
			goto nomem;
		service->description.class_count++;
	}
	INIT_LIST_HEAD(&service->node);
	INIT_LIST_HEAD(&service->children);
	INIT_LIST_HEAD(&service->child_node);
	INIT_WORK(&service->release, io_service_release);
	spin_lock_init(&service->prop_lock);
	service->property_generation = 1;
	refcount_set(&service->refs, 1);
	return service;
nomem:
	io_service_destroy(service);
	return ERR_PTR(-ENOMEM);
}

static struct io_watch *io_watch_alloc(struct macho_io_iterator *iterator,
				      struct macho_io_service *service)
{
	struct io_watch *watch = kzalloc_obj(*watch);

	if (!watch)
		return ERR_PTR(-ENOMEM);
	if (!refcount_inc_not_zero(&service->refs)) {
		kfree(watch);
		return ERR_PTR(-ENOENT);
	}
	INIT_LIST_HEAD(&watch->node);
	INIT_LIST_HEAD(&watch->pending);
	watch->service = service;
	watch->iterator = iterator;
	return watch;
}

static bool io_pending_add(struct macho_io_iterator *iterator, struct io_watch *watch)
{
	if (!list_empty(&watch->pending))
		return true;
	if (iterator->notification && iterator->pending_count >= IO_MAX_OUTSTANDING_WATCHES)
		return false;
	list_add_tail(&watch->pending, &iterator->pending);
	iterator->pending_count++;
	return true;
}

static void io_pending_del(struct macho_io_iterator *iterator, struct io_watch *watch)
{
	if (!list_empty(&watch->pending)) {
		list_del_init(&watch->pending);
		if (iterator->pending_count)
			iterator->pending_count--;
	}
}

static void io_watch_free(struct io_watch *watch)
{
	list_del(&watch->node);
	io_pending_del(watch->iterator, watch);
	macho_io_service_put(watch->service);
	kfree(watch);
}

static void io_watches_free(struct list_head *list)
{
	struct io_watch *watch, *next;

	list_for_each_entry_safe(watch, next, list, node)
		io_watch_free(watch);
}

/* Preparing every pair makes termination allocation-free, even after property changes. */
static int io_prepare_watches(struct macho_io_service *service, struct list_head *prepared)
{
	struct macho_io_iterator *iterator;

	if (!macho_io_service_is_service(service))
		return 0;
	list_for_each_entry(iterator, &io_notifications, node) {
		struct io_watch *watch;

		if (iterator->type != MACHO_IO_NOTIFY_TERMINATED)
			continue;
		watch = io_watch_alloc(iterator, service);
		if (IS_ERR(watch))
			return PTR_ERR(watch);
		list_add_tail(&watch->node, prepared);
	}
	return 0;
}

static void io_kick(struct macho_io_iterator *iterator);

static void io_commit_watches(struct list_head *prepared)
{
	struct io_watch *watch, *next;

	list_for_each_entry_safe(watch, next, prepared, node) {
		list_move_tail(&watch->node, &watch->iterator->watches);
		if (watch->ready && io_pending_add(watch->iterator, watch))
			io_kick(watch->iterator);
	}
}

struct macho_io_service *macho_io_registry_insert(const struct macho_io_service_description *desc)
{
	struct macho_io_service *service = io_service_alloc(desc);
	LIST_HEAD(prepared);
	int error;

	if (IS_ERR(service))
		return service;
	scoped_guard(mutex, &io_registry_lock) {
		error = io_find(desc->entry_id) ? -EEXIST : io_prepare_watches(service, &prepared);
		if (!error)
			error = xa_err(xa_store(&io_services_by_id, desc->entry_id,
						service, GFP_KERNEL));
		if (!error) {
			list_add_tail(&service->node, &io_services);
			io_link_child(service);
			io_child_link_changed(service);
			io_commit_watches(&prepared);
		}
	}
	if (error) {
		io_watches_free(&prepared);
		io_service_destroy(service);
		return ERR_PTR(error);
	}
	return service;
}

const struct macho_io_service_description *
macho_io_service_description(const struct macho_io_service *service)
{
	return &service->description;
}

enum macho_io_service_state macho_io_service_state(struct macho_io_service *service)
{
	return READ_ONCE(service->state);
}

u64 macho_io_service_state_bits(struct macho_io_service *service)
{
	u64 bits = 0;

	guard(mutex)(&io_registry_lock);
	if (service->state == MACHO_IO_SERVICE_TERMINATED)
		return 1;
	if (service->state >= MACHO_IO_SERVICE_PUBLISHED)
		bits |= 2;
	if (service->state == MACHO_IO_SERVICE_MATCHED)
		bits |= 4;
	if (service->first_publish)
		bits |= 8;
	if (service->first_match)
		bits |= 16;
	return bits;
}

struct macho_io_service *macho_io_service_find(u64 entry_id, bool allow_terminated)
{
	struct macho_io_service *service;

	guard(mutex)(&io_registry_lock);
	service = io_find(entry_id);
	if (service && (allow_terminated || service->state != MACHO_IO_SERVICE_TERMINATED) &&
	    refcount_inc_not_zero(&service->refs))
		return service;
	return NULL;
}

struct macho_io_service *macho_io_service_lookup(u32 kind, u64 cookie)
{
	struct macho_io_service *service;

	guard(mutex)(&io_registry_lock);
	list_for_each_entry(service, &io_services, node)
		if (service->description.backend_kind == kind &&
		    service->description.backend_cookie == cookie &&
		    service->state != MACHO_IO_SERVICE_TERMINATED &&
		    refcount_inc_not_zero(&service->refs))
			return service;
	return NULL;
}

static void io_kick(struct macho_io_iterator *iterator)
{
	if (iterator->armed && !iterator->closing && !list_empty(&iterator->pending))
		mod_delayed_work(system_percpu_wq, &iterator->delivery, 0);
}

static void io_queue(struct io_watch *watch)
{
	if (io_pending_add(watch->iterator, watch))
		io_kick(watch->iterator);
}

/* Native IOUserNotification uses an OSArray: repeated events are not deduplicated. */
static int io_prepare_event_props(struct macho_io_service *service,
				  const struct io_properties *properties,
				  enum macho_io_notification_type type, bool first,
				  struct list_head *prepared)
{
	struct macho_io_iterator *iterator;

	list_for_each_entry(iterator, &io_notifications, node) {
		struct io_watch *watch;
		bool notify = iterator->type == type ||
			(first && ((type == MACHO_IO_NOTIFY_PUBLISH &&
				    iterator->type == MACHO_IO_NOTIFY_FIRST_PUBLISH) ||
				   (type == MACHO_IO_NOTIFY_MATCHED &&
				    iterator->type == MACHO_IO_NOTIFY_FIRST_MATCH)));

		if (!notify || !macho_io_service_is_service(service) ||
		    (iterator->notification &&
		     iterator->pending_count >= IO_MAX_OUTSTANDING_WATCHES) ||
		    !io_matches_props(service, properties, iterator->predicate))
			continue;
		watch = io_watch_alloc(iterator, service);
		if (IS_ERR(watch))
			return PTR_ERR(watch);
		watch->ready = true;
		list_add_tail(&watch->node, prepared);
	}
	return 0;
}

static int io_prepare_event(struct macho_io_service *service, struct macho_io_service *matching,
			    enum macho_io_notification_type type, bool first,
			    struct list_head *prepared)
{
	return io_prepare_event_props(service, matching->properties, type, first, prepared);
}

static int io_publish(struct macho_io_service *service, bool matched)
{
	LIST_HEAD(prepared);
	int error;

	if (service->state == MACHO_IO_SERVICE_TERMINATED)
		return -ENODEV;
	if (matched && service->state == MACHO_IO_SERVICE_ATTACHED)
		return -EINVAL;
	error = io_prepare_event(service, service,
			matched ? MACHO_IO_NOTIFY_MATCHED : MACHO_IO_NOTIFY_PUBLISH,
			matched ? !service->first_match : !service->first_publish, &prepared);
	if (error) {
		io_watches_free(&prepared);
		return error;
	}
	if (matched) {
		service->state = MACHO_IO_SERVICE_MATCHED;
		service->first_match = true;
	} else {
		if (service->state == MACHO_IO_SERVICE_ATTACHED)
			service->state = MACHO_IO_SERVICE_PUBLISHED;
		service->first_publish = true;
	}
	io_commit_watches(&prepared);
	return 0;
}

int macho_io_service_publish(struct macho_io_service *service)
{
	guard(mutex)(&io_registry_lock);
	return io_publish(service, false);
}

int macho_io_service_matched(struct macho_io_service *service)
{
	guard(mutex)(&io_registry_lock);
	return io_publish(service, true);
}

/* Match both event sets against exactly the snapshot that will become visible. */
int macho_io_service_register_properties(struct macho_io_service *service,
					 struct macho_io_property_snapshot *snapshot)
{
	struct io_properties *next = snapshot ?
		container_of(snapshot, struct io_properties, public) : NULL;
	const struct io_properties *props;
	LIST_HEAD(prepared);
	int error;

	guard(mutex)(&io_registry_lock);
	if (service->state == MACHO_IO_SERVICE_TERMINATED)
		return -ENODEV;
	props = next ?: service->properties;
	error = io_prepare_event_props(service, props, MACHO_IO_NOTIFY_PUBLISH,
				       !service->first_publish, &prepared);
	if (!error)
		error = io_prepare_event_props(service, props, MACHO_IO_NOTIFY_MATCHED,
					       !service->first_match, &prepared);
	if (error) {
		io_watches_free(&prepared);
		return error;
	}
	if (next) {
		refcount_inc(&next->refs);
		scoped_guard(spinlock, &service->prop_lock) {
			swap(next, service->properties);
			service->property_generation++;
		}
		macho_io_properties_put(&next->public);
	}
	service->state = MACHO_IO_SERVICE_MATCHED;
	service->first_publish = true;
	service->first_match = true;
	io_commit_watches(&prepared);
	return 0;
}

int macho_io_service_register(struct macho_io_service *service)
{
	return macho_io_service_register_properties(service, NULL);
}

static void io_power_complete(struct macho_io_iterator *iterator)
{
	lockdep_assert_held(&io_registry_lock);
	if (!iterator->power_token)
		return;
	xa_erase(&io_power_responses, (u16)iterator->power_token);
	iterator->power_token = 0;
	if (iterator->power_state == IO_POWER_WAITING && atomic_dec_and_test(&io_power_pending))
		wake_up_all(&io_power_wait);
}

static void io_terminate(struct macho_io_service *service)
{
	bool published = service->state >= MACHO_IO_SERVICE_PUBLISHED;
	struct macho_io_iterator *iterator;

	if (service->state == MACHO_IO_SERVICE_TERMINATED)
		return;
	service->state = MACHO_IO_SERVICE_TERMINATED;
	io_child_link_changed(service);
	list_for_each_entry(iterator, &io_notifications, node) {
		struct io_watch *watch, *next;

		if (iterator->type != MACHO_IO_NOTIFY_TERMINATED &&
		    iterator->type != IO_NOTIFY_GENERAL_INTEREST)
			continue;
		list_for_each_entry_safe(watch, next, &iterator->watches, node) {
			if (watch->service != service)
				continue;
			if (iterator->power)
				io_power_complete(iterator);
			if (iterator->type == IO_NOTIFY_GENERAL_INTEREST ||
			    (published && io_matches(service, iterator->predicate)))
				io_queue(watch);
			else
				io_watch_free(watch);
		}
	}
}

void macho_io_service_terminate(struct macho_io_service *service)
{
	guard(mutex)(&io_registry_lock);
	io_terminate(service);
}

/* Caller holds io_registry_lock. A message retains both the owner and the
 * service independently of the lifetime of the subscription. */
static struct macho_msg *io_notification_message(struct macho_io_iterator *iterator,
						 struct io_watch *watch, u32 message_type,
						 const void *argument, u32 argument_size)
{
	struct macho_msg_header *header;
	struct macho_msg *msg;
	u32 size, type;
	bool interest = watch != NULL;
	u8 *body;

	/* Both scalar and IOPowerStateChangeNotification arguments are
	 * multiples of four, so the notification type needs no size adjustment.
	 */
	size = interest ? sizeof(struct macho_port_reply) + 8 + sizeof(iterator->references) +
			  sizeof(message_type) + argument_size :
			  sizeof(*header) + 8 + iterator->reference_count * sizeof(u64);
	msg = macho_msg_alloc_kernel(size);
	if (!msg)
		return NULL;
	if (interest) {
		msg->inline_ports = kzalloc_obj(*msg->inline_ports, GFP_KERNEL_ACCOUNT);
		if (!msg->inline_ports) {
			macho_msg_free(msg);
			return NULL;
		}
		msg->inline_count = 1;
		msg->inline_ports->disposition = MACH_MSG_TYPE_PORT_SEND;
		msg->inline_ports->object_kind = MACHO_PORT_IO_SERVICE;
		msg->inline_ports->registry_service = macho_io_service_get(watch->service);
	}
	msg->hid_owner = iterator->owner;
	mmgrab(msg->hid_owner);
	msg->notify_remote_name = iterator->remote_name;
	header = (void *)msg->data;
	header->bits = MACH_MSG_TYPE_PORT_SEND << 8;
	header->size = size;
	header->id = 53;
	body = (void *)(header + 1);
	if (interest) {
		struct macho_port_reply *reply = (void *)header;
		u8 *message;

		header->bits |= MACH_MSGH_BITS_COMPLEX;
		reply->count = 1;
		reply->descriptor.disposition = MACH_MSG_TYPE_PORT_SEND;
		body = (void *)(reply + 1);
		message = body + 8 + sizeof(iterator->references);
		put_unaligned_le32(message_type, message);
		memcpy(message + sizeof(message_type), argument, argument_size);
	}
	type = iterator->type;
	if (type == MACHO_IO_NOTIFY_FIRST_PUBLISH)
		type = MACHO_IO_NOTIFY_PUBLISH;
	else if (type == MACHO_IO_NOTIFY_FIRST_MATCH)
		type = MACHO_IO_NOTIFY_MATCHED;
	/* IOUserClient advertises the maximum content size, even for a
	 * shorter payload: kIOUserNotifyMaxMessageSize (64) + packed header (12).
	 */
	put_unaligned_le32(interest ? 76 : 0, body);
	put_unaligned_le32(type, body + 4);
	memcpy(body + 8, iterator->references, iterator->reference_count * sizeof(u64));
	return msg;
}

static void io_deliver(struct work_struct *work)
{
	struct macho_io_iterator *iterator = container_of(to_delayed_work(work),
			struct macho_io_iterator, delivery);
	struct macho_endpoint *wake;
	struct macho_msg *msg;
	struct io_watch *watch = NULL;
	u32 result;
	bool interest = iterator->type == IO_NOTIFY_GENERAL_INTEREST;

	/* Build under the registry lock, but never enter endpoint/IPC locks beneath it. */
	mutex_lock(&io_registry_lock);
	if (iterator->closing || !iterator->armed || !iterator->wake ||
	    !iterator->remote_name || list_empty(&iterator->pending))
		goto unlock;
	if (interest)
		watch = list_first_entry(&iterator->pending, struct io_watch, pending);
	msg = io_notification_message(iterator, watch, IO_MESSAGE_SERVICE_TERMINATED,
				      &(u64){ 0 }, sizeof(u64));
	if (!msg)
		goto retry;
	/* release cannot drop this right until cancel_delayed_work_sync completes. */
	wake = iterator->wake;
	iterator->armed = false;
	mutex_unlock(&io_registry_lock);
	result = macho_endpoint_enqueue(wake, msg, true, NULL);
	if (!result) {
		if (watch) {
			scoped_guard(mutex, &io_registry_lock)
				io_watch_free(watch);
		}
		return;
	}
	macho_msg_free(msg);
	mutex_lock(&io_registry_lock);
	/* Compatibility delivery policy: native XNU only logs a failed ping.
	 * Retain pending events and retry transient transport failures here.
	 */
	iterator->armed = true;
	if (!iterator->closing && (result == MACH_SEND_NO_BUFFER ||
	    result == MACH_SEND_TIMED_OUT || result == MACH_SEND_INVALID_REPLY))
		goto retry;
	if (watch)
		io_watch_free(watch);
	goto unlock;
retry:
	mod_delayed_work(system_percpu_wq, &iterator->delivery, msecs_to_jiffies(100));
unlock:
	mutex_unlock(&io_registry_lock);
}

static struct io_registry_cursor *io_cursor_alloc(struct macho_io_service *origin)
{
	struct io_registry_cursor *cursor = kzalloc_obj(*cursor, GFP_KERNEL_ACCOUNT);

	if (cursor) {
		INIT_LIST_HEAD(&cursor->links);
		cursor->origin = macho_io_service_get(origin);
	}
	return cursor;
}

static void io_cursor_reset(struct io_registry_cursor *cursor)
{
	io_watches_free(&cursor->links);
	cursor->initialized = false;
	cursor->position = NULL;
}

static struct io_registry_cursor *io_cursor_pop(struct io_registry_cursor *cursor)
{
	struct io_registry_cursor *previous = cursor->previous;

	io_cursor_reset(cursor);
	macho_io_service_put(cursor->origin);
	kfree(cursor);
	return previous;
}

/* XNU queues allow/cancel requests before checking the serial number. A
 * stale, duplicate or foreign response must not discharge another request.
 * Demand sleep (including lid close) is non-vetoable. Both replies finish
 * the client's work, unlike a vetoable idle-sleep query. */
void macho_io_power_acknowledge(u64 token)
{
	struct macho_io_iterator *iterator;

	if (!token || token > U32_MAX)
		return;
	guard(mutex)(&io_registry_lock);
	iterator = xa_load(&io_power_responses, (u16)token);
	if (!iterator || iterator->power_token != token || iterator->owner != current->mm ||
	    !refcount_read(&iterator->refs))
		return;
	/* A fast receiver can answer before enqueue returns. Commit the ACK
	 * only after failed sends have been removed from this batch. */
	if (iterator->power_state == IO_POWER_SENDING) {
		iterator->power_state = IO_POWER_EARLY_ACK;
		return;
	}
	if (iterator->power_state == IO_POWER_EARLY_ACK ||
	    time_after_eq(jiffies, io_power_deadline))
		return;
	iterator->power_timeouts = 0;
	io_power_complete(iterator);
}

#ifdef CONFIG_PM_SLEEP
/* IOMessage.h, for general-interest device and application system clients. */
#define IO_DEVICE_WILL_POWER_OFF	0xe0000210U
#define IO_DEVICE_HAS_POWERED_ON	0xe0000230U
#define IO_SYSTEM_WILL_SLEEP	0xe0000280U
#define IO_SYSTEM_WILL_POWER_ON	0xe0000320U
#define IO_SYSTEM_HAS_POWERED_ON 0xe0000300U
#define IO_POWER_TIMEOUT_LIMIT	3

struct io_power_delivery {
	struct list_head node;
	struct macho_io_iterator *iterator;
	struct macho_msg *msg;
};

/* IOPM.h IOPowerStateChangeNotification (LP64). Application power
 * notifications carry only the scalar power_ref, including zero on wake.
 */
struct io_power_note {
	u64 power_ref, return_value, state_number, state_flags;
};
static_assert(sizeof(struct io_power_note) == 32);

static void io_power_broadcast(u32 type, struct macho_io_service *device,
			       struct io_power_note note)
{
	static u16 serial;
	bool app_power = !device;
	bool down = type == IO_SYSTEM_WILL_SLEEP || type == IO_DEVICE_WILL_POWER_OFF;
	u32 argument_size = app_power ? sizeof(note.power_ref) : sizeof(note);
	struct macho_io_iterator *iterator;
	struct io_power_delivery *delivery, *next;
	u32 index = 0;
	LIST_HEAD(batch);

	/* PM notifiers run serially with userspace still runnable. Drop the
	 * registry lock before taking any endpoint lock or waiting for ACKs. */
	mutex_lock(&io_registry_lock);
	/* IOServicePM assigns one nonzero serial to a round and a distinct
	 * low 16-bit response index to each participating notification. */
	if (down && !++serial)
		++serial;
	list_for_each_entry(iterator, &io_notifications, node) {
		struct io_watch *watch;

		if (iterator->type != IO_NOTIFY_GENERAL_INTEREST || iterator->power != app_power ||
		    !iterator->wake || !iterator->remote_name || iterator->closing ||
		    list_empty(&iterator->watches))
			continue;
		watch = list_first_entry(&iterator->watches, struct io_watch, node);
		if ((device && watch->service != device) ||
		    watch->service->state == MACHO_IO_SERVICE_TERMINATED)
			continue;
		delivery = kmalloc_obj(*delivery);
		if (!delivery)
			continue;
		if (down) {
			if (index > U16_MAX) {
				kfree(delivery);
				pr_warn_ratelimited("IOKit: power response index exhausted\n");
				break;
			}
			note.power_ref = ((u32)serial << 16) | index++;
		}
		delivery->msg = io_notification_message(iterator, watch, type, &note, argument_size);
		if (!delivery->msg || !refcount_inc_not_zero(&iterator->refs)) {
			if (delivery->msg)
				macho_msg_free(delivery->msg);
			kfree(delivery);
			continue;
		}
		/* General-interest delivery returns immediately (returnValue == 0).
		 * Only application sleep requests join the root-domain barrier.
		 */
		if (type == IO_SYSTEM_WILL_SLEEP) {
			if (xa_insert(&io_power_responses, (u16)note.power_ref, iterator, GFP_KERNEL)) {
				macho_io_iterator_put(iterator);
				macho_msg_free(delivery->msg);
				kfree(delivery);
				continue;
			}
			iterator->power_token = note.power_ref;
			iterator->power_state = IO_POWER_SENDING;
		}
		delivery->iterator = iterator;
		list_add_tail(&delivery->node, &batch);
	}
	mutex_unlock(&io_registry_lock);
	list_for_each_entry_safe(delivery, next, &batch, node) {
		iterator = delivery->iterator;
		if (macho_endpoint_enqueue(iterator->wake, delivery->msg, true, NULL)) {
			macho_msg_free(delivery->msg);
			if (type == IO_SYSTEM_WILL_SLEEP) {
				guard(mutex)(&io_registry_lock);
				io_power_complete(iterator);
			}
		}
		macho_io_iterator_put(iterator);
		list_del(&delivery->node);
		kfree(delivery);
	}
}

void macho_io_service_power_notify(struct macho_io_service *service, bool on, u32 state, u32 flags)
{
	struct io_power_note note = { .state_number = state, .state_flags = flags };

	if (!service)
		return;
	io_power_broadcast(on ? IO_DEVICE_HAS_POWERED_ON : IO_DEVICE_WILL_POWER_OFF,
			   service, note);
}

static void io_system_power_notify(u32 type)
{
	io_power_broadcast(type, NULL, (struct io_power_note){});
}

static unsigned long io_power_begin_wait(void)
{
	struct macho_io_iterator *iterator;
	unsigned long index;

	guard(mutex)(&io_registry_lock);
	io_power_deadline = jiffies + 30 * HZ;
	xa_for_each(&io_power_responses, index, iterator) {
		if (!refcount_read(&iterator->refs)) {
			io_power_complete(iterator);
		} else if (iterator->power_state == IO_POWER_EARLY_ACK) {
			iterator->power_timeouts = 0;
			io_power_complete(iterator);
		} else if (iterator->power_timeouts >= IO_POWER_TIMEOUT_LIMIT) {
			/* IOPMrootDomain still sends a real msgRef after three
			 * consecutive timeouts, but no longer waits for it. */
			iterator->power_state = IO_POWER_OPTIONAL;
		} else {
			iterator->power_state = IO_POWER_WAITING;
			atomic_inc(&io_power_pending);
		}
	}
	return io_power_deadline;
}

static void io_power_end_round(bool expired)
{
	struct macho_io_iterator *iterator;
	unsigned long index;
	unsigned int missed = 0, optional = 0;

	guard(mutex)(&io_registry_lock);
	xa_for_each(&io_power_responses, index, iterator) {
		bool skipped = iterator->power_state == IO_POWER_OPTIONAL;
		bool timeout = expired && iterator->power_state == IO_POWER_WAITING;

		if ((timeout || skipped) && refcount_read(&iterator->refs)) {
			if (timeout) {
				iterator->power_timeouts++;
				missed++;
			} else {
				optional++;
			}
			/*
			 * As in IOServicePM logAppTimeouts, identify the registering
			 * process. The iterator pins the endpoint. Queue counters are
			 * diagnostic snapshots, never a reason to skip a response.
			 */
			pr_warn_ratelimited("IOKit: sleep reply %s pid=%d consecutive=%u queued=%u sequence=%u\n",
					    skipped ? "optional" : "timeout", iterator->power_pid,
					    iterator->power_timeouts,
					    READ_ONCE(iterator->wake->queued),
					    READ_ONCE(iterator->wake->sequence));
		}
		io_power_complete(iterator);
	}
	if (missed)
		pr_warn_ratelimited("IOKit: %u outstanding sleep acknowledgements timed out\n",
				    missed);
	if (optional)
		pr_info("IOKit: %u optional sleep acknowledgements outstanding\n", optional);
}

static int io_power_event(struct notifier_block *nb, unsigned long event, void *unused)
{
	unsigned long deadline, fb_deadline, now;

	switch (event) {
	case PM_SUSPEND_PREPARE:
		macho_io_display_wrangler_power(false);
		/* IOFramebuffer's kServerAckTimeout runs concurrently with
		 * application notifications. Do not add two serial timeouts. */
		fb_deadline = jiffies + 25 * HZ;
		macho_io_fb_power(false);
		io_system_power_notify(IO_SYSTEM_WILL_SLEEP);
		/* One shared deadline, independent of the number of clients. */
		deadline = io_power_begin_wait();
		macho_io_fb_wait_for_sleep(fb_deadline);
		now = jiffies;
		if (!wait_event_timeout(io_power_wait, !atomic_read(&io_power_pending),
					time_before(now, deadline) ? deadline - now : 0))
			io_power_end_round(true);
		break;
	case PM_POST_SUSPEND:
		io_power_end_round(false);
		/* Linux also calls POST on rollback, including freezer failures. */
		io_system_power_notify(IO_SYSTEM_WILL_POWER_ON);
		macho_io_fb_power(true);
		macho_io_display_wrangler_power(true);
		io_system_power_notify(IO_SYSTEM_HAS_POWERED_ON);
		break;
	default:
		return NOTIFY_DONE;
	}
	return NOTIFY_OK;
}

static struct notifier_block io_power_notifier = { .notifier_call = io_power_event };

static int __init io_power_init(void)
{
	return register_pm_notifier(&io_power_notifier);
}
device_initcall(io_power_init);
#endif

static void io_iterator_release(struct work_struct *work)
{
	struct macho_io_iterator *iterator = container_of(work, struct macho_io_iterator, release);

	scoped_guard(mutex, &io_registry_lock) {
		iterator->closing = true;
		io_power_complete(iterator);
		list_del_init(&iterator->node);
	}
	cancel_delayed_work_sync(&iterator->delivery);
	io_watches_free(&iterator->watches);
	while (iterator->cursor)
		iterator->cursor = io_cursor_pop(iterator->cursor);
	macho_send_drop(iterator->wake);
	macho_io_predicate_put(iterator->predicate);
	mmdrop(iterator->owner);
	kfree(iterator);
}

static struct macho_io_iterator *io_iterator_alloc(void)
{
	struct macho_io_iterator *iterator = kzalloc_obj(*iterator);

	if (!iterator)
		return NULL;
	INIT_LIST_HEAD(&iterator->node);
	INIT_LIST_HEAD(&iterator->watches);
	INIT_LIST_HEAD(&iterator->pending);
	INIT_WORK(&iterator->release, io_iterator_release);
	INIT_DELAYED_WORK(&iterator->delivery, io_deliver);
	mutex_init(&iterator->lock);
	refcount_set(&iterator->refs, 1);
	iterator->owner = current->mm;
	mmgrab(iterator->owner);
	return iterator;
}

void macho_io_iterator_get(struct macho_io_iterator *iterator)
{
	if (iterator)
		refcount_inc(&iterator->refs);
}

void macho_io_iterator_put(struct macho_io_iterator *iterator)
{
	if (iterator && refcount_dec_and_test(&iterator->refs))
		schedule_work(&iterator->release);
}

bool macho_io_iterator_owned(struct macho_io_iterator *iterator, struct mm_struct *owner)
{
	return iterator && iterator->owner == owner && iterator->type != IO_NOTIFY_GENERAL_INTEREST;
}

struct macho_io_iterator *macho_io_interest_create(struct macho_io_service *service,
						  const void *references, u32 reference_count,
						  bool power)
{
	struct macho_io_iterator *iterator;
	struct io_watch *watch;
	int error = 0;

	if (!current->mm || reference_count > 8 || (reference_count && !references) ||
	    !macho_io_service_is_service(service))
		return ERR_PTR(-EINVAL);
	iterator = io_iterator_alloc();
	if (!iterator)
		return ERR_PTR(-ENOMEM);
	iterator->notification = true;
	iterator->armed = true;
	iterator->power = power;
	if (power)
		iterator->power_pid = task_tgid_nr(current);
	iterator->type = IO_NOTIFY_GENERAL_INTEREST;
	iterator->reference_count = reference_count;
	if (reference_count)
		memcpy(iterator->references, references, reference_count * sizeof(u64));
	scoped_guard(mutex, &io_registry_lock) {
		if (service->state == MACHO_IO_SERVICE_TERMINATED) {
			error = -ENODEV;
		} else {
			watch = io_watch_alloc(iterator, service);
			if (IS_ERR(watch)) {
				error = PTR_ERR(watch);
			} else {
				list_add_tail(&watch->node, &iterator->watches);
				list_add_tail(&iterator->node, &io_notifications);
			}
		}
	}
	if (error) {
		macho_io_iterator_put(iterator);
		return ERR_PTR(error);
	}
	return iterator;
}

struct macho_io_iterator *macho_io_notification_create(
		const struct macho_io_predicate *predicate, enum macho_io_notification_type type,
		const void *references, u32 reference_count)
{
	struct macho_io_iterator *iterator;
	struct macho_io_service *service;
	bool failed = false;

	if (!current->mm || reference_count > 8 || (reference_count && !references) ||
	    type < MACHO_IO_NOTIFY_PUBLISH || type > MACHO_IO_NOTIFY_FIRST_MATCH)
		return ERR_PTR(-EINVAL);
	iterator = io_iterator_alloc();
	if (!iterator)
		return ERR_PTR(-ENOMEM);
	iterator->notification = true;
	iterator->type = type;
	iterator->predicate = (struct macho_io_predicate *)predicate;
	refcount_inc(&iterator->predicate->refs);
	iterator->reference_count = reference_count;
	if (reference_count)
		memcpy(iterator->references, references, reference_count * sizeof(u64));
	scoped_guard(mutex, &io_registry_lock) {
		list_for_each_entry(service, &io_services, node) {
			struct io_watch *watch;
			bool initial;

			if (!macho_io_service_is_service(service) ||
			    service->state == MACHO_IO_SERVICE_TERMINATED ||
			    !refcount_read(&service->refs))
				continue;
			initial = type == MACHO_IO_NOTIFY_FIRST_PUBLISH ? service->first_publish :
				type == MACHO_IO_NOTIFY_FIRST_MATCH ? service->first_match :
				type == MACHO_IO_NOTIFY_PUBLISH ?
					service->state >= MACHO_IO_SERVICE_PUBLISHED :
				type == MACHO_IO_NOTIFY_MATCHED ?
					service->state == MACHO_IO_SERVICE_MATCHED : false;
			initial = initial && io_matches(service, predicate);
			if (type != MACHO_IO_NOTIFY_TERMINATED && !initial)
				continue;
			watch = io_watch_alloc(iterator, service);
			if (IS_ERR(watch)) {
				if (PTR_ERR(watch) == -ENOENT)
					continue;
				failed = true;
				break;
			}
			list_add_tail(&watch->node, &iterator->watches);
			if (initial)
				(void)io_pending_add(iterator, watch);
		}
		if (!failed)
			list_add_tail(&iterator->node, &io_notifications);
	}
	if (failed) {
		macho_io_iterator_put(iterator);
		return ERR_PTR(-ENOMEM);
	}
	return iterator;
}

int macho_io_notification_bind(struct macho_io_iterator *iterator,
			       struct macho_endpoint *wake, u32 remote_name)
{
	struct macho_endpoint *held;
	int error = 0;

	if (!wake || !remote_name)
		return -EINVAL;
	held = macho_make_send_hold(wake);
	scoped_guard(mutex, &io_registry_lock) {
		if (!iterator->notification || iterator->wake || iterator->closing) {
			error = -EINVAL;
		} else {
			iterator->wake = held;
			held = NULL;
			iterator->remote_name = remote_name;
			io_kick(iterator);
		}
	}
	macho_send_drop(held);
	return error;
}

static int io_cursor_add_link(struct macho_io_iterator *iterator,
			      struct io_registry_cursor *cursor,
			      struct macho_io_service *service)
{
	struct io_watch *watch;

	if (!service || service->state == MACHO_IO_SERVICE_TERMINATED)
		return 0;
	watch = io_watch_alloc(iterator, service);
	if (IS_ERR(watch))
		return PTR_ERR(watch) == -ENOENT ? 0 : PTR_ERR(watch);
	list_add_tail(&watch->node, &cursor->links);
	return 0;
}

/* Each entered entry snapshots its links when NEXT first reaches that level. */
static int io_cursor_snapshot(struct macho_io_iterator *iterator,
			      struct io_registry_cursor *cursor)
{
	struct macho_io_service *origin = cursor->origin, *service;
	int error = 0;

	if (cursor->initialized)
		return 0;
	if (origin && origin->state != MACHO_IO_SERVICE_TERMINATED) {
		if (iterator->parents) {
			service = io_find(origin->description.parent_id);
			error = io_cursor_add_link(iterator, cursor, service);
		} else {
			cursor->children_generation = origin->children_generation;
			list_for_each_entry(service, &origin->children, child_node) {
				if (service->state == MACHO_IO_SERVICE_TERMINATED)
					continue;
				error = io_cursor_add_link(iterator, cursor, service);
				if (error)
					break;
			}
		}
	}
	if (error)
		io_cursor_reset(cursor);
	else
		cursor->initialized = true;
	return error;
}

static bool io_registry_iterator_valid(struct macho_io_iterator *iterator)
{
	struct io_registry_cursor *cursor;

	if (iterator->invalid)
		return false;
	for (cursor = iterator->cursor; cursor; cursor = cursor->previous) {
		if (list_empty(&cursor->links))
			continue;
		if (cursor->origin->state == MACHO_IO_SERVICE_TERMINATED)
			return false;
		if (iterator->parents) {
			struct io_watch *parent;

			parent = list_first_entry(&cursor->links, struct io_watch, node);
			if (parent->service->state == MACHO_IO_SERVICE_TERMINATED)
				return false;
		} else if (cursor->children_generation != cursor->origin->children_generation) {
			return false;
		}
	}
	return true;
}

static bool io_cursor_contains(struct io_registry_cursor *cursor,
			       struct macho_io_service *service)
{
	for (; cursor; cursor = cursor->previous)
		if (cursor->origin == service)
			return true;
	return false;
}

static struct macho_io_service *io_registry_iterator_begin(struct macho_io_iterator *iterator)
{
	struct io_registry_cursor *cursor;
	int error;

	if (!io_registry_iterator_valid(iterator)) {
		iterator->invalid = true;
		return NULL;
	}
	for (cursor = iterator->cursor; ; cursor = cursor->previous) {
		struct list_head *next;

		error = io_cursor_snapshot(iterator, cursor);
		if (error)
			return ERR_PTR(error);
		if (cursor->position != &cursor->links) {
			next = cursor->position ? cursor->position->next : cursor->links.next;
			for (; next != &cursor->links; next = next->next) {
				struct io_watch *watch = list_entry(next, struct io_watch, node);

				if (iterator->recursive) {
					/* Malformed provider links can form a cycle. */
					if (io_cursor_contains(cursor, watch->service))
						continue;
					iterator->reply_branch = io_cursor_alloc(watch->service);
					if (!iterator->reply_branch)
						return ERR_PTR(-ENOMEM);
				}
				iterator->reply_cursor = cursor;
				iterator->selected = watch;
				return macho_io_service_get(watch->service);
			}
		}

		if (!iterator->recursive || !cursor->previous) {
			iterator->reply_cursor = cursor;
			return NULL;
		}
	}
}

static void io_registry_iterator_end(struct macho_io_iterator *iterator, bool success)
{
	struct io_registry_cursor *cursor = iterator->reply_cursor;

	if (success && cursor) {
		while (iterator->cursor != cursor)
			iterator->cursor = io_cursor_pop(iterator->cursor);
		cursor->position = iterator->selected ? &iterator->selected->node : &cursor->links;
		if (iterator->reply_branch) {
			iterator->reply_branch->previous = cursor;
			iterator->cursor = iterator->reply_branch;
			iterator->reply_branch = NULL;
		}
	}
	if (iterator->reply_branch)
		io_cursor_pop(iterator->reply_branch);
	iterator->reply_branch = NULL;
	iterator->reply_cursor = NULL;
	iterator->selected = NULL;
}

struct macho_io_iterator *macho_io_registry_iterator_create(struct macho_io_service *origin,
							    u32 options)
{
	struct macho_io_iterator *iterator;

	if (!current->mm)
		return ERR_PTR(-EINVAL);
	iterator = io_iterator_alloc();
	if (!iterator)
		return ERR_PTR(-ENOMEM);
	iterator->cursor = io_cursor_alloc(origin);
	if (!iterator->cursor) {
		macho_io_iterator_put(iterator);
		return ERR_PTR(-ENOMEM);
	}
	iterator->parents = options & MACHO_IO_REGISTRY_PARENTS;
	iterator->recursive = options & MACHO_IO_REGISTRY_RECURSIVE;
	return iterator;
}

struct macho_io_service *macho_io_iterator_begin(struct macho_io_iterator *iterator)
{
	struct io_watch *watch;

	mutex_lock(&iterator->lock);
	guard(mutex)(&io_registry_lock);
	if (iterator->cursor)
		return io_registry_iterator_begin(iterator);
	if (list_empty(&iterator->pending)) {
		if (iterator->notification)
			iterator->armed = true;
		return NULL;
	}
	watch = list_last_entry(&iterator->pending, struct io_watch, pending);
	/* Leave the item in the set until reply enqueue commits successfully. */
	iterator->selected = watch;
	return macho_io_service_get(watch->service);
}

void macho_io_iterator_end(struct macho_io_iterator *iterator, bool success)
{
	scoped_guard(mutex, &io_registry_lock) {
		struct io_watch *watch = iterator->selected;

		if (iterator->cursor) {
			io_registry_iterator_end(iterator, success);
		} else if (watch) {
			iterator->selected = NULL;
			if (success) {
				io_pending_del(iterator, watch);
				if (iterator->notification)
					io_watch_free(watch);
			} else if (iterator->notification) {
				iterator->armed = true;
				io_kick(iterator);
			}
		}
	}
	mutex_unlock(&iterator->lock);
}

void macho_io_iterator_reset(struct macho_io_iterator *iterator)
{
	struct io_watch *watch;

	guard(mutex)(&iterator->lock);
	guard(mutex)(&io_registry_lock);
	if (iterator->cursor) {
		while (iterator->cursor->previous)
			iterator->cursor = io_cursor_pop(iterator->cursor);
		io_cursor_reset(iterator->cursor);
		iterator->invalid = false;
		return;
	}
	if (iterator->notification)
		return; /* IOUserNotification::reset is deliberately a no-op. */
	list_for_each_entry(watch, &iterator->watches, node) {
		list_del_init(&watch->pending);
		list_add_tail(&watch->pending, &iterator->pending);
	}
}

bool macho_io_iterator_valid(struct macho_io_iterator *iterator)
{
	guard(mutex)(&iterator->lock);
	guard(mutex)(&io_registry_lock);
	return io_registry_iterator_valid(iterator);
}

int macho_io_iterator_enter(struct macho_io_iterator *iterator)
{
	struct io_registry_cursor *cursor, *prev;
	struct macho_io_service *entry = NULL;

	guard(mutex)(&iterator->lock);
	guard(mutex)(&io_registry_lock);
	prev = iterator->cursor;
	if (!prev)
		return -EINVAL;
	if (!prev->position)
		entry = prev->origin;
	else if (prev->position != &prev->links)
		entry = list_entry(prev->position, struct io_watch, node)->service;
	cursor = io_cursor_alloc(entry);
	if (!cursor)
		return -ENOMEM;
	cursor->previous = prev;
	iterator->cursor = cursor;
	return 0;
}

int macho_io_iterator_exit(struct macho_io_iterator *iterator)
{
	guard(mutex)(&iterator->lock);
	guard(mutex)(&io_registry_lock);
	if (!iterator->cursor)
		return -EINVAL;
	if (!iterator->cursor->previous)
		return -ENODEV;
	iterator->cursor = io_cursor_pop(iterator->cursor);
	return 0;
}

struct macho_io_service *macho_io_service_match_first(const struct macho_io_predicate *predicate)
{
	struct macho_io_service *service;

	guard(mutex)(&io_registry_lock);
	if (predicate->has_entry_id) {
		service = io_find(predicate->entry_id);
		if (service && macho_io_service_is_service(service) &&
		    service->state == MACHO_IO_SERVICE_MATCHED &&
		    io_matches(service, predicate) && refcount_inc_not_zero(&service->refs))
			return service;
		return NULL;
	}
	list_for_each_entry(service, &io_services, node)
		if (macho_io_service_is_service(service) && service->state == MACHO_IO_SERVICE_MATCHED &&
		    io_matches(service, predicate) && refcount_inc_not_zero(&service->refs))
			return service;
	return NULL;
}

static bool io_snapshot_append(struct macho_io_iterator *iterator,
			       struct macho_io_service *service)
{
	struct io_watch *watch = io_watch_alloc(iterator, service);

	if (IS_ERR(watch))
		return PTR_ERR(watch) == -ENOENT;
	list_add_tail(&watch->node, &iterator->watches);
	list_add_tail(&watch->pending, &iterator->pending);
	return true;
}

static struct macho_io_iterator *io_snapshot(const struct macho_io_predicate *predicate,
					    u64 relation, bool parents)
{
	struct macho_io_iterator *iterator;
	struct macho_io_service *service;
	bool failed = false;

	if (!current->mm)
		return ERR_PTR(-EINVAL);
	iterator = io_iterator_alloc();
	if (!iterator)
		return ERR_PTR(-ENOMEM);
	scoped_guard(mutex, &io_registry_lock) {
		if (predicate && predicate->has_entry_id) {
			service = io_find(predicate->entry_id);
			if (service && service->state == MACHO_IO_SERVICE_MATCHED &&
			    macho_io_service_is_service(service) && io_matches(service, predicate) &&
			    !io_snapshot_append(iterator, service))
				failed = true;
			break;
		}
		if (!predicate) {
			service = io_find(relation);
			if (!service || service->state == MACHO_IO_SERVICE_TERMINATED) {
				relation = 0;
			} else if (parents) {
				service = io_find(service->description.parent_id);
				if (service && service->state != MACHO_IO_SERVICE_TERMINATED &&
				    !io_snapshot_append(iterator, service))
					failed = true;
				break;
			}
		}
		list_for_each_entry(service, &io_services, node) {
			bool selected;

			if (service->state == MACHO_IO_SERVICE_TERMINATED ||
			    !refcount_read(&service->refs))
				continue;
			selected = predicate ? macho_io_service_is_service(service) &&
				service->state == MACHO_IO_SERVICE_MATCHED && io_matches(service, predicate) :
				relation && service->description.parent_id == relation;
			if (!selected)
				continue;
			if (!io_snapshot_append(iterator, service)) {
				failed = true;
				break;
			}
		}
	}
	if (failed) {
		macho_io_iterator_put(iterator);
		return ERR_PTR(-ENOMEM);
	}
	return iterator;
}

struct macho_io_iterator *macho_io_service_matching(const struct macho_io_predicate *predicate)
{
	struct macho_io_iterator *iterator = io_snapshot(predicate, 0, false);

	/* Synchronous matching returns a null iterator for an empty result set. */
	if (!IS_ERR(iterator) && list_empty(&iterator->pending)) {
		macho_io_iterator_put(iterator);
		return NULL;
	}
	return iterator;
}

struct macho_io_iterator *macho_io_service_children(u64 parent_id)
{
	return io_snapshot(NULL, parent_id, false);
}

struct macho_io_iterator *macho_io_service_parents(u64 entry_id)
{
	return io_snapshot(NULL, entry_id, true);
}

struct macho_io_provider *macho_io_provider_create(void)
{
	struct macho_io_provider *provider = kzalloc_obj(*provider);

	if (!provider)
		return ERR_PTR(-ENOMEM);
	mutex_init(&provider->lock);
	return provider;
}

void macho_io_provider_lock(struct macho_io_provider *provider)
{
	mutex_lock(&provider->lock);
}

void macho_io_provider_unlock(struct macho_io_provider *provider)
{
	mutex_unlock(&provider->lock);
}

static bool io_same_description(const struct macho_io_service_description *a,
				const struct macho_io_service_description *b)
{
	if (a->entry_id != b->entry_id || a->parent_id != b->parent_id ||
	    a->backend_kind != b->backend_kind || a->backend_cookie != b->backend_cookie ||
	    strcmp(a->name, b->name) || !!a->location != !!b->location ||
	    (a->location && strcmp(a->location, b->location)) ||
	    a->class_count != b->class_count ||
	    a->match_property_table != b->match_property_table)
		return false;
	for (u32 i = 0; i < a->class_count; i++)
		if (strcmp(a->classes[i], b->classes[i]))
			return false;
	return true;
}

struct io_reconcile_entry {
	struct macho_io_service *prepared, *actual;
	struct io_properties *next_props;
	bool reserved_id;
};

static int io_validate_description(const struct macho_io_service_description *desc)
{
	if (!desc->entry_id || !desc->name || desc->class_count > 32 ||
	    (desc->class_count && !desc->classes) || desc->parent_id == desc->entry_id ||
	    !desc->properties || desc->properties_size < 8 ||
	    desc->properties_size > SER_MAX_BYTES || desc->properties_size % sizeof(u32))
		return -EINVAL;
	for (u32 i = 0; i < desc->class_count; i++)
		if (!desc->classes[i])
			return -EINVAL;
	return 0;
}

int macho_io_provider_reconcile(struct macho_io_provider *provider,
		const struct macho_io_service_description *descriptions, u32 count,
		enum macho_io_service_state state)
{
	struct io_reconcile_entry *entries;
	struct macho_io_service *service;
	LIST_HEAD(prepared);
	int error = 0;

	lockdep_assert_held(&provider->lock);
	if ((count && !descriptions) || state > MACHO_IO_SERVICE_MATCHED)
		return -EINVAL;
	for (u32 i = 0; i < count; i++) {
		error = io_validate_description(&descriptions[i]);
		if (error)
			return error;
		for (u32 j = 0; j < i; j++)
			if (descriptions[j].entry_id == descriptions[i].entry_id)
				return -EINVAL;
	}
	entries = kcalloc(count, sizeof(*entries), GFP_KERNEL);
	if (count && !entries)
		return -ENOMEM;
	mutex_lock(&io_registry_lock);
	for (u32 i = 0; i < count; i++) {
		const struct io_properties *match_props;

		service = io_find(descriptions[i].entry_id);
		if (service) {
			bool same_blob = service->properties->public.size ==
					 descriptions[i].properties_size &&
					 !memcmp(service->properties->public.data,
						 descriptions[i].properties,
						 descriptions[i].properties_size);

			if (!same_blob) {
				struct io_properties *props =
					io_properties_create(descriptions[i].properties,
							     descriptions[i].properties_size);

				if (IS_ERR(props)) {
					error = PTR_ERR(props);
					goto unlock;
				}
				if (service->properties->public.size == props->public.size &&
				    !memcmp(service->properties->public.data,
					    props->public.data, props->public.size))
					macho_io_properties_put(&props->public);
				else
					entries[i].next_props = props;
			}
			if (service->provider != provider ||
			    service->state == MACHO_IO_SERVICE_TERMINATED ||
			    !io_same_description(&service->description, &descriptions[i])) {
				error = -EEXIST;
				goto unlock;
			}
			match_props = entries[i].next_props ?: service->properties;
		} else {
			entries[i].prepared = io_service_alloc(&descriptions[i]);
			if (IS_ERR(entries[i].prepared)) {
				error = PTR_ERR(entries[i].prepared);
				entries[i].prepared = NULL;
				goto unlock;
			}
			error = xa_err(xa_store(&io_services_by_id, descriptions[i].entry_id,
						XA_ZERO_ENTRY, GFP_KERNEL));
			if (error)
				goto unlock;
			entries[i].reserved_id = true;
			service = entries[i].prepared;
			error = io_prepare_watches(service, &prepared);
			if (error)
				goto unlock;
			match_props = service->properties;
		}
		entries[i].actual = service;
		if (state >= MACHO_IO_SERVICE_PUBLISHED && service->state == MACHO_IO_SERVICE_ATTACHED) {
			error = io_prepare_event_props(service, match_props,
						       MACHO_IO_NOTIFY_PUBLISH,
						       !service->first_publish, &prepared);
			if (error)
				goto unlock;
		}
		if (state == MACHO_IO_SERVICE_MATCHED && service->state != MACHO_IO_SERVICE_MATCHED) {
			error = io_prepare_event_props(service, match_props,
						       MACHO_IO_NOTIFY_MATCHED,
						       !service->first_match, &prepared);
			if (error)
				goto unlock;
		}
	}
	/* All potentially failing work is complete before the first state change. */
	for (u32 i = 0; i < count; i++) {
		service = entries[i].actual;
		if (service == entries[i].prepared) {
			service->provider = provider;
			xa_store(&io_services_by_id, service->description.entry_id,
				 service, GFP_NOWAIT);
			entries[i].reserved_id = false;
			list_add_tail(&service->node, &io_services);
			io_link_child(service);
			io_child_link_changed(service);
			entries[i].prepared = NULL; /* Provider owns this initial reference. */
		} else if (entries[i].next_props) {
			scoped_guard(spinlock, &service->prop_lock) {
				swap(service->properties, entries[i].next_props);
				service->property_generation++;
			}
		}
	}
	list_for_each_entry(service, &io_services, node) {
		bool keep = false;

		if (service->provider != provider)
			continue;
		for (u32 i = 0; i < count; i++)
			if (entries[i].actual == service) {
				keep = true;
				break;
			}
		if (!keep) {
			io_terminate(service);
			service->provider = NULL;
			macho_io_service_put(service);
		}
	}
	for (u32 i = 0; i < count; i++) {
		service = entries[i].actual;
		if (state >= MACHO_IO_SERVICE_PUBLISHED && service->state == MACHO_IO_SERVICE_ATTACHED) {
			service->state = MACHO_IO_SERVICE_PUBLISHED;
			service->first_publish = true;
		}
		if (state == MACHO_IO_SERVICE_MATCHED && service->state == MACHO_IO_SERVICE_PUBLISHED) {
			service->state = MACHO_IO_SERVICE_MATCHED;
			service->first_match = true;
		}
	}
	io_commit_watches(&prepared);
unlock:
	for (u32 i = 0; i < count; i++)
		if (entries[i].reserved_id)
			xa_release(&io_services_by_id, descriptions[i].entry_id);
	mutex_unlock(&io_registry_lock);
	io_watches_free(&prepared);
	for (u32 i = 0; i < count; i++) {
		if (entries[i].next_props)
			macho_io_properties_put(&entries[i].next_props->public);
		if (entries[i].prepared)
			io_service_destroy(entries[i].prepared);
	}
	kfree(entries);
	return error;
}

void macho_io_provider_destroy(struct macho_io_provider *provider)
{
	struct macho_io_service *service;

	if (!provider)
		return;
	mutex_lock(&provider->lock);
	scoped_guard(mutex, &io_registry_lock) {
		list_for_each_entry(service, &io_services, node) {
			if (service->provider != provider)
				continue;
			io_terminate(service);
			service->provider = NULL;
			macho_io_service_put(service);
		}
	}
	mutex_unlock(&provider->lock);
	kfree(provider);
}

bool macho_io_service_in_plane(struct macho_io_service *service)
{
	struct macho_io_service *parent;

	guard(mutex)(&io_registry_lock);
	if (service->state == MACHO_IO_SERVICE_TERMINATED)
		return false;
	parent = io_find(service->description.parent_id);
	return parent && parent->state != MACHO_IO_SERVICE_TERMINATED;
}

static int io_service_path(struct macho_io_service *service, char *buffer, u32 size)
{
	struct macho_io_service *chain[64], *parent;
	u32 count = 0, used = sizeof("IOService:") - 1;
	int length;

	lockdep_assert_held(&io_registry_lock);
	if (!size || service->state == MACHO_IO_SERVICE_TERMINATED)
		return -EINVAL;
	for (;;) {
		parent = io_find(service->description.parent_id);
		if (!parent || parent->state == MACHO_IO_SERVICE_TERMINATED)
			return -EINVAL;
		/* The platform represents the service plane root. */
		if (!parent->description.parent_id &&
		    service->description.backend_kind == MACHO_PORT_IO_PLATFORM)
			break;
		if (count == ARRAY_SIZE(chain))
			return -ELOOP;
		chain[count++] = service;
		if (!parent->description.parent_id)
			break;
		service = parent;
	}
	if (size <= used)
		return -ENOSPC;
	memcpy(buffer, "IOService:", used);
	buffer[used] = 0;
	if (!count) {
		if (size <= used + 1)
			return -ENOSPC;
		buffer[used++] = '/';
		buffer[used] = 0;
	}
	while (count) {
		const struct macho_io_service_description *desc = &chain[--count]->description;

		length = snprintf(buffer + used, size - used, "/%s%s%s", desc->name,
				  desc->location ? "@" : "", desc->location ?: "");
		if (length >= size - used)
			return -ENOSPC;
		used += length;
	}
	return 0;
}

int macho_io_service_path(struct macho_io_service *service, char *buffer, u32 size)
{
	guard(mutex)(&io_registry_lock);
	return io_service_path(service, buffer, size);
}

/*
 * XNU's is_io_object_get_class answers kIOClassNameOverrideKey when an entry
 * carries a string override, while OSMetaClass conformance and superclass
 * walks keep the concrete class chain.
 */
int macho_io_service_class_name(struct macho_io_service *service, char *buffer, size_t size)
{
	const struct macho_io_service_description *desc = &service->description;
	const char *text;
	u32 pos, length;

	if (!desc->class_count)
		return -EINVAL;
	scoped_guard(spinlock, &service->prop_lock) {
		pos = io_dict_find(&service->properties->tree, 1, "IOClassNameOverride",
				   strlen("IOClassNameOverride"));
		if (pos && io_text(&service->properties->tree, pos, &text, &length) && length) {
			if (length >= size)
				return -ENOSPC;
			memcpy(buffer, text, length);
			buffer[length] = '\0';
			return 0;
		}
	}
	return strscpy(buffer, desc->classes[0], size) < 0 ? -ENOSPC : 0;
}

/*
 * Each registered service lists its class followed by its ancestors, as
 * OSMetaClass reports them. Answer a superclass query from any service that
 * publishes the class, falling back to the static 25F71 IOKit class catalog
 * for uninstantiated intermediate base classes and IOUserClient subclasses.
 * Root classes ("OSObject", "OSMetaClass") and unregistered names have no
 * superclass.
 */
int macho_io_class_superclass(const char *name, char *buffer, size_t size)
{
	static const struct {
		const char *cls;
		const char *super;
	} static_catalog[] = {
		{ "IORegistryEntry", "OSObject" },
		{ "IOService", "IORegistryEntry" },
		{ "IOUserClient", "IOService" },
		{ "IOUserClient2022", "IOUserClient" },
		/* GPU Wrangler & Graphics Control */
		{ "AppleGPUWrangler", "AppleGraphicsDeviceControl" },
		{ "AppleGraphicsDeviceControl", "IOService" },
		{ "AppleGraphicsControl", "IOService" },
		{ "AppleGPUWranglerClient", "AppleGraphicsDeviceControlClient" },
		{ "AppleGraphicsDeviceControlClient", "IOUserClient" },
		{ "AppleGraphicsControlClient", "IOUserClient" },
		/* IOSurface & Display / Framebuffer */
		{ "IOSurfaceRoot", "IOService" },
		{ "IODisplayWrangler", "IOService" },
		{ "IOFramebuffer", "IOGraphicsDevice" },
		{ "IOGraphicsDevice", "IOService" },
		{ "IODisplay", "IOService" },
		{ "IOSurfaceRootUserClient", "IOUserClient2022" },
		{ "IOAccelerationUserClient", "IOUserClient" },
		{ "IOFramebufferUserClient", "IOUserClient" },
		{ "IOFramebufferSharedUserClient", "IOUserClient" },
		/* HID */
		{ "IOHIDSystem", "IOService" },
		{ "IOHIDDevice", "IOService" },
		{ "IOHIDEventDriver", "IOHIDEventService" },
		{ "IOHIDEventService", "IOService" },
		{ "IOHIDParamUserClient", "IOUserClient2022" },
		{ "IOHIDLibUserClient", "IOUserClient2022" },
		{ "IOHIDUserClient", "IOUserClient2022" },
		{ "IOHIDEventServiceUserClient", "IOUserClient2022" },
		{ "AppleHIDALSService", "IOHIDEventDriver" },
		/* SMC & Video Camera */
		{ "AppleSMC", "IOService" },
		{ "AppleSMCClient", "IOUserClient" },
		{ "IOVideoDevice", "IOService" },
		{ "AppleCameraInterface", "IOVideoDevice" },
		{ "AppleCameraUserClient", "IOUserClient" },
		/* Power Management, Audio & Bluetooth */
		{ "IOPMrootDomain", "IOService" },
		{ "RootDomainUserClient", "IOUserClient2022" },
		{ "IOPMPowerSource", "IOService" },
		{ "AppleSmartBattery", "IOPMPowerSource" },
		{ "AppleSmartBatteryManager", "IOService" },
		{ "AppleSmartBatteryManagerUserClient", "IOUserClient" },
		/* Watchdog, KeyStore & Credential Manager */
		{ "IOWatchdog", "IOService" },
		{ "IOWatchdogUserClient", "IOUserClient" },
		{ "AppleKeyStore", "IOService" },
		{ "AppleKeyStoreUserClient", "IOUserClient" },
		{ "AppleCredentialManager", "IOService" },
		{ "AppleCredentialManagerUserClient", "IOUserClient" },
		{ "IOAudioDevice", "IOService" },
		{ "IOAudioEngine", "IOService" },
		{ "IOAudioStream", "IOService" },
		{ "IOAudioControl", "IOService" },
		{ "IOAudioEngineUserClient", "IOUserClient" },
		{ "IOAudioControlUserClient", "IOUserClient" },
		{ "IOBluetoothHCIController", "IOService" },
		{ "IOBluetoothHCIUserClient", "IOUserClient" },
		/* Networking & Filesystems */
		{ "AppleAPFSSnapshot", "AppleAPFSVolume" },
		{ "AppleAPFSVolume", "IOMedia" },
		{ "AppleAPFSMedia", "IOMedia" },
		{ "AppleAPFSContainer", "IOStorage" },
		{ "AppleAPFSContainerScheme", "IOPartitionScheme" },
		{ "AppleAPFSUserClient", "IOUserClient" },
		{ "IONetworkStack", "IOService" },
		{ "IONetworkStackUserClient", "IOUserClient" },
		{ "com_apple_filesystems_lifs", "IOService" },
		{ "AppleLIFSUserClient", "IOUserClient" },
		/* GPU / Accelerator Family */
		{ "IOGPU", "IOAccelerator" },
		{ "IOAccelerator", "IOService" },
		{ "IOAccelDisplayPipeUserClient2", "IOUserClient" },
		{ "IOGPUDeviceUserClient", "IOUserClient" },
		{ "IOAccelSharedUserClient2", "IOUserClient" },
		/* Storage & Platform */
		{ "IOStorage", "IOService" },
		{ "IOBlockStorageDriver", "IOStorage" },
		{ "IOPartitionScheme", "IOStorage" },
		{ "IOGUIDPartitionScheme", "IOPartitionScheme" },
		{ "IOMedia", "IOStorage" },
		{ "IOBlockStorageDevice", "IOService" },
		{ "IOResources", "IOService" },
		{ "IOPlatformExpertDevice", "IOService" },
		{ "IODTNVRAM", "IOService" },
		{ "IOPCIDevice", "IOService" },
	};
	struct macho_io_service *service;

	if (!strcmp(name, "OSObject") || !strcmp(name, "OSMetaClass") ||
	    !strcmp(name, "AGDCUserClient"))
		return -ENOENT;

	scoped_guard(mutex, &io_registry_lock) {
		list_for_each_entry(service, &io_services, node) {
			const struct macho_io_service_description *desc = &service->description;

			for (u32 i = 0; i < desc->class_count; i++) {
				if (strcmp(desc->classes[i], name))
					continue;
				if (i + 1 == desc->class_count)
					return -ENOENT;
				return strscpy(buffer, desc->classes[i + 1], size) < 0 ? -E2BIG : 0;
			}
		}
	}

	for (size_t i = 0; i < ARRAY_SIZE(static_catalog); i++) {
		if (!strcmp(static_catalog[i].cls, name))
			return strscpy(buffer, static_catalog[i].super, size) < 0 ? -E2BIG : 0;
	}
	{
		int ret = macho_amfi_iokit_superclass(name, buffer, size);
		const char *di_super;

		if (ret != -ENOENT)
			return ret == -ENOSPC ? -E2BIG : ret;
		di_super = macho_diskimage_class_superclass(name);
		if (di_super)
			return strscpy(buffer, di_super, size) < 0 ? -E2BIG : 0;
		di_super = macho_apfs_class_superclass(name);
		if (di_super)
			return strscpy(buffer, di_super, size) < 0 ? -E2BIG : 0;
	}
	return -ENOENT;
}

struct macho_io_service *macho_io_service_from_path(const char *path)
{
	struct macho_io_service *service;
	char *candidate __free(kfree) = NULL;
	size_t size = strlen(path) + 1;

	if (!str_has_prefix(path, "IOService:/"))
		return NULL;
	candidate = kmalloc(size, GFP_KERNEL_ACCOUNT);
	if (!candidate)
		return ERR_PTR(-ENOMEM);
	guard(mutex)(&io_registry_lock);
	list_for_each_entry(service, &io_services, node)
		if (service->state >= MACHO_IO_SERVICE_PUBLISHED &&
		    !io_service_path(service, candidate, size) && !strcmp(path, candidate) &&
		    refcount_inc_not_zero(&service->refs))
			return service;
	return NULL;
}

bool macho_io_service_property_allowed(const struct macho_io_service *service, const char *key)
{
	const struct macho_io_service_description *desc = NULL;
	bool is_nvram = false;

	if (service) {
		desc = &service->description;
		for (u32 i = 0; i < desc->class_count; i++) {
			if (!strcmp(desc->classes[i], "IODTNVRAM")) {
				is_nvram = true;
				break;
			}
		}
	}
	return macho_sandbox_iokit_class_prop_allowed(desc ? desc->classes : NULL,
						      desc ? desc->class_count : 0,
						      key, is_nvram);
}

static u32 io_find_property(struct macho_io_service *service, const char *key, u32 options,
			   struct io_properties **properties, u32 depth, bool *denied)
{
	struct macho_io_service *relative;
	u32 value;

	if (depth > 64)
		return 0;
	value = io_dict_find(&service->properties->tree, 1, key, strlen(key));
	if (value) {
		if (!depth || macho_io_service_property_allowed(service, key)) {
			*properties = service->properties;
			return value;
		}
		*denied = true;
	}
	if (!(options & 1) || service->state == MACHO_IO_SERVICE_TERMINATED)
		return 0;
	if (options & 2) {
		relative = io_find(service->description.parent_id);
		if (relative && relative->state != MACHO_IO_SERVICE_TERMINATED)
			return io_find_property(relative, key, options, properties, depth + 1, denied);
	} else {
		list_for_each_entry(relative, &io_services, node)
			if (relative->description.parent_id == service->description.entry_id &&
			    relative->state != MACHO_IO_SERVICE_TERMINATED) {
				value = io_find_property(relative, key, options, properties, depth + 1, denied);
				if (value)
					return value;
			}
	}
	return 0;
}

/* Expand references so every returned property is a standalone serialized object. */
static int io_serialize_node(const struct io_tree *tree, u32 pos, bool last,
			     u32 *output, u32 *used, u32 depth)
{
	u32 head, type, count, cursor, words;

	if (depth > 32 || *used >= SER_MAX_BYTES / sizeof(u32))
		return -E2BIG;
	pos = io_resolve(tree, pos);
	head = tree->words[pos] & ~SER_END;
	type = head & SER_TYPE;
	count = head & SER_LEN;
	if (output)
		output[*used] = head | (last ? SER_END : 0);
	(*used)++;
	if (type == SER_DICT || type == SER_ARRAY || type == SER_SET) {
		cursor = io_coll_first(tree, pos);
		if (type == SER_DICT)
			count *= 2;
		for (u32 i = 0; i < count; i++) {
			int error = io_serialize_node(tree, cursor, i + 1 == count,
						      output, used, depth + 1);

			if (error)
				return error;
			cursor = tree->end[cursor];
		}
		return 0;
	}
	words = tree->end[pos] - pos - 1;
	if (words > SER_MAX_BYTES / sizeof(u32) - *used)
		return -E2BIG;
	if (output)
		memcpy(output + *used, tree->words + pos + 1, words * sizeof(u32));
	*used += words;
	return 0;
}

int macho_io_properties_copy_filtered(struct macho_io_service *service,
				      struct macho_io_property_snapshot *snapshot,
				      void **data, u32 *size)
{
	const struct io_properties *properties =
		container_of(snapshot, struct io_properties, public);
	const struct io_tree *tree = &properties->tree;
	u32 count = tree->words[1] & SER_LEN, cursor = io_coll_first(tree, 1), allowed = 0, used = 2;
	u32 inline_positions[64];
	u32 *heap_positions __free(kfree) = NULL;
	u32 *positions = inline_positions;
	u32 *output __free(kfree) = NULL;

	*data = NULL;
	if (!count)
		return 0;
	if (count > ARRAY_SIZE(inline_positions)) {
		heap_positions = kmalloc_array(count, sizeof(*heap_positions), GFP_KERNEL);
		if (!heap_positions)
			return -ENOMEM;
		positions = heap_positions;
	}

	/* Match the native serialization editor: check keys of the root only. */
	for (u32 i = 0; i < count; i++) {
		char inline_key[128];
		char *terminated __free(kfree) = NULL;
		u32 length, value = tree->end[cursor];
		const char *key;

		/* The tree validator already verified the key's type and contents. */
		if (!io_text(tree, cursor, &key, &length))
			return -EINVAL;
		if ((tree->words[io_resolve(tree, cursor)] & SER_TYPE) == SER_STRING) {
			if (length < sizeof(inline_key)) {
				memcpy(inline_key, key, length);
				inline_key[length] = '\0';
				key = inline_key;
			} else {
				terminated = kmemdup_nul(key, length, GFP_KERNEL);
				if (!terminated)
					return -ENOMEM;
				key = terminated;
			}
		}
		if (macho_io_service_property_allowed(service, key))
			positions[allowed++] = cursor;
		cursor = tree->end[value];
	}
	if (allowed == count)
		return 0;

	output = kmalloc(SER_MAX_BYTES, GFP_KERNEL);
	if (!output)
		return -ENOMEM;
	output[0] = SER_MAGIC;
	output[1] = SER_DICT | SER_END | allowed;
	for (u32 i = 0; i < allowed; i++) {
		u32 key = positions[i], value = tree->end[key];
		int error;

		error = io_serialize_node(tree, key, false, output, &used, 0) ?:
			io_serialize_node(tree, value, i + 1 == allowed, output, &used, 0);
		if (error)
			return error == -E2BIG ? -EOPNOTSUPP : error;
	}
	*size = used * sizeof(*output);
	*data = no_free_ptr(output);
	return 0;
}

/*
 * Legacy callers may submit XML. Convert the complete scalar dictionary
 * before publication, leaving the old snapshot intact on unsupported types.
 */
int macho_io_xml_scalar_properties(const void *data, u32 size, void **result, u32 *bytes)
{
	const struct macho_plist_xml_node *root, *item;
	struct macho_plist_xml xml;
	u32 *blob __free(kvfree) = NULL;
	u32 used = 2, count = 0;
	int error = macho_plist_xml_parse(&xml, data, size);

	if (error)
		return error;
	root = macho_plist_xml_resolve(xml.root);
	if (!root || root->type != MACHO_PLIST_XML_DICT) {
		error = -EINVAL;
		goto out;
	}
	blob = kvzalloc(SER_MAX_BYTES, GFP_KERNEL_ACCOUNT);
	if (!blob) {
		error = -ENOMEM;
		goto out;
	}
	for (item = root->child; item; item = item->next) {
		const struct macho_plist_xml_node *node = macho_plist_xml_resolve(item);
		u32 flags = item->next ? 0 : SER_END;
		u32 len, words, type;

		if (used >= SER_MAX_BYTES / sizeof(u32))
			goto too_large;
		switch (node->type) {
		case MACHO_PLIST_XML_KEY:
		case MACHO_PLIST_XML_STRING:
			type = node->type == MACHO_PLIST_XML_KEY ? SER_SYMBOL : SER_STRING;
			len = node->text_len + (type == SER_SYMBOL);
			words = DIV_ROUND_UP(len, sizeof(u32));
			if (used + 1 + words > SER_MAX_BYTES / sizeof(u32))
				goto too_large;
			blob[used++] = type | flags | len;
			memcpy(blob + used, node->text, node->text_len);
			used += words;
			break;
		case MACHO_PLIST_XML_BOOL:
			blob[used++] = SER_BOOL | flags | node->boolean;
			break;
		case MACHO_PLIST_XML_INTEGER:
			if (used + 3 > SER_MAX_BYTES / sizeof(u32))
				goto too_large;
			blob[used++] = SER_NUMBER | flags | node->number_bits;
			put_unaligned_le64(node->number, blob + used);
			used += 2;
			break;
		default:
			error = -EOPNOTSUPP;
			goto out;
		}
		count++;
	}
	blob[0] = SER_MAGIC;
	blob[1] = SER_DICT | SER_END | (count / 2);
	*result = no_free_ptr(blob);
	*bytes = used * sizeof(u32);
	goto out;
too_large:
	error = -E2BIG;
out:
	macho_plist_xml_destroy(&xml);
	return error;
}

/* Drop superseded base pairs before expanding references in each source tree. */
static int io_merge_pass(const struct io_tree *base, const struct io_tree *patch,
			 bool replace, u32 *output, u32 *used)
{
	u32 count = 0;

	for (u32 pass = 0; pass < 2; pass++) {
		const struct io_tree *tree = pass ? patch : base;
		u32 pairs = tree->words[1] & SER_LEN, pos = io_coll_first(tree, 1);

		for (u32 i = 0; i < pairs; i++) {
			u32 value = tree->end[pos], key = pos;
			const char *name;
			u32 length;
			int error;

			pos = tree->end[value];
			if (!pass && io_text(tree, key, &name, &length) &&
			    io_dict_find(patch, 1, name, length)) {
				if (!replace)
					return -EEXIST;
				continue;
			}
			error = io_serialize_node(tree, key, false, output, used, 0) ?:
				io_serialize_node(tree, value, pass && i + 1 == pairs,
						  output, used, 0);
			if (error)
				return error;
			count++;
		}
	}
	if (output) {
		output[0] = SER_MAGIC;
		output[1] = SER_DICT | SER_END | count;
	}
	return 0;
}

static struct io_properties *io_merge_trees(const struct io_tree *base,
					    const struct io_tree *patch, bool replace)
{
	u32 *blob __free(kvfree) = NULL;
	u32 total = 2, used = 2;
	int error;

	if (!(patch->words[1] & SER_LEN))
		return io_properties_create(base->words, base->count * sizeof(u32));
	error = io_merge_pass(base, patch, replace, NULL, &total);
	if (error)
		return ERR_PTR(error);
	blob = kvmalloc_array(total, sizeof(*blob), GFP_KERNEL);
	if (!blob)
		return ERR_PTR(-ENOMEM);
	error = io_merge_pass(base, patch, replace, blob, &used);
	if (error)
		return ERR_PTR(error);
	return io_properties_create(blob, used * sizeof(*blob));
}

struct macho_io_property_snapshot *
macho_io_properties_merge(const void *base, u32 base_size, const void *patch, u32 patch_size)
{
	struct io_tree left = {}, right = {};
	struct io_properties *merged;
	int error;

	error = io_tree_init(&left, base, base_size);
	if (error)
		return ERR_PTR(error);
	error = io_tree_init(&right, patch, patch_size);
	if (error) {
		io_tree_destroy(&left);
		return ERR_PTR(error);
	}
	merged = io_merge_trees(&left, &right, true);
	io_tree_destroy(&right);
	io_tree_destroy(&left);
	return IS_ERR(merged) ? ERR_CAST(merged) : &merged->public;
}

/* Append distinct keys from a second complete dictionary. */
int macho_io_service_extend_properties(struct macho_io_service *service,
				       struct macho_io_property_snapshot *base,
				       const void *data, u32 size)
{
	struct io_properties *original = container_of(base, struct io_properties, public);
	struct io_properties *merged;
	struct io_tree extra = {};
	int error = io_tree_init(&extra, data, size);

	if (error)
		return error;
	if (!(extra.words[1] & SER_LEN)) {
		io_tree_destroy(&extra);
		return 0;
	}
	merged = io_merge_trees(&original->tree, &extra, false);
	io_tree_destroy(&extra);
	if (IS_ERR(merged))
		return PTR_ERR(merged);
	error = macho_io_service_restore_properties(service, &merged->public);
	macho_io_properties_put(&merged->public);
	return error;
}

int macho_io_service_copy_property_buf(struct macho_io_service *service, const char *key,
				       u32 options, u32 *inline_buf, u32 inline_words,
				       const void **data, void **heap_data, u32 *size)
{
	struct io_properties *properties = NULL;
	u32 *output, total = 1, used = 1, value = 0;
	bool denied = false;
	size_t key_len;
	int error = 0;

	if (!key || (options & ~3U))
		return -EINVAL;
	*data = NULL;
	*heap_data = NULL;
	key_len = strlen(key);
	if (!(options & 1U)) {
		scoped_guard(spinlock, &service->prop_lock) {
			properties = service->properties;
			value = io_dict_find(&properties->tree, 1, key, key_len);
			if (!value)
				return -ENOENT;
			if (!properties->tree.has_object_refs) {
				u32 node_words = properties->tree.end[value] - value;

				if (inline_buf && 1 + node_words <= inline_words) {
					inline_buf[0] = SER_MAGIC;
					inline_buf[1] = properties->tree.words[value] | SER_END;
					if (node_words > 1)
						memcpy(&inline_buf[2],
						       &properties->tree.words[value + 1],
						       (node_words - 1) * sizeof(u32));
					*data = inline_buf;
					*size = (1 + node_words) * sizeof(u32);
					return 0;
				}
			}
			refcount_inc(&properties->refs);
		}
	} else {
		scoped_guard(mutex, &io_registry_lock) {
			value = io_find_property(service, key, options, &properties, 0, &denied);
			if (properties)
				refcount_inc(&properties->refs);
		}
		if (!value)
			return denied ? -EPERM : -ENOENT;
	}
	if (!properties->tree.has_object_refs) {
		u32 node_words = properties->tree.end[value] - value;

		total = 1 + node_words;
		if (inline_buf && total <= inline_words) {
			output = inline_buf;
		} else {
			output = kvmalloc_array(total, sizeof(u32), GFP_KERNEL);
			if (!output) {
				error = -ENOMEM;
				goto put;
			}
			*heap_data = output;
		}
		output[0] = SER_MAGIC;
		output[1] = properties->tree.words[value] | SER_END;
		if (node_words > 1)
			memcpy(&output[2], &properties->tree.words[value + 1],
			       (node_words - 1) * sizeof(u32));
		*data = output;
		*size = total * sizeof(u32);
		goto put;
	}
	error = io_serialize_node(&properties->tree, value, true, NULL, &total, 0);
	if (error)
		goto put;
	if (inline_buf && total <= inline_words) {
		output = inline_buf;
	} else {
		output = kvmalloc_array(total, sizeof(u32), GFP_KERNEL);
		if (!output) {
			error = -ENOMEM;
			goto put;
		}
	}
	output[0] = SER_MAGIC;
	error = io_serialize_node(&properties->tree, value, true, output, &used, 0);
	if (error) {
		if (output != inline_buf)
			kvfree(output);
		goto put;
	}
	*data = output;
	if (output != inline_buf)
		*heap_data = output;
	*size = used * sizeof(u32);
put:
	macho_io_properties_put(&properties->public);
	return error;
}

int macho_io_service_copy_property(struct macho_io_service *service, const char *key,
				   u32 options, void **data, u32 *size)
{
	const void *view = NULL;

	return macho_io_service_copy_property_buf(service, key, options, NULL, 0,
						  &view, data, size);
}
