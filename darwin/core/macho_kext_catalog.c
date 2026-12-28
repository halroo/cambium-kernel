// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Metadata for collections selected by the boot configuration. */
#include <crypto/sha2.h>
#include <linux/base64.h>
#include <linux/bits.h>
#include <linux/ctype.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hex.h>
#include <linux/init.h>
#include <linux/initrd.h>
#include <linux/mutex.h>
#include <linux/pid_namespace.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/uuid.h>

#include "macho_ipc_internal.h"
#include "macho_kext_catalog.h"
#include "macho_plist_xml.h"

enum macho_kc_kind {
	MACHO_KC_PRIMARY,
	MACHO_KC_SYSTEM,
	MACHO_KC_AUXILIARY,
	MACHO_KC_COUNT,
	MACHO_KC_ANY = MACHO_KC_COUNT,
	MACHO_KC_CODELESS,
	MACHO_KC_INVALID,
};

static const char * const macho_kc_names[] = {
	[MACHO_KC_PRIMARY] = "Primary",
	[MACHO_KC_SYSTEM] = "System",
	[MACHO_KC_AUXILIARY] = "Auxiliary",
	[MACHO_KC_ANY] = "Any",
	[MACHO_KC_CODELESS] = "Codeless",
};

struct macho_kc_member {
	const struct macho_plist_xml_node *key;
	enum macho_kc_kind kind;
};

struct macho_kc_collection {
	const struct macho_plist_xml_node *members;
	u8 uuid[UUID_SIZE], boot_uuid[UUID_SIZE], system_uuid[UUID_SIZE];
};

struct macho_kext_catalog {
	struct macho_plist_xml plist;
	char *data;
	struct macho_kc_member *members;
	size_t member_count;
};

static bool macho_kc_requested __initdata;
static u8 macho_kc_sha256[SHA256_DIGEST_SIZE] __initdata;

static int __init macho_kc_setup(char *value)
{
	macho_kc_requested = value && strlen(value) == sizeof(macho_kc_sha256) * 2 &&
			     !hex2bin(macho_kc_sha256, value, sizeof(macho_kc_sha256));
	return macho_kc_requested ? 0 : -EINVAL;
}
early_param("macho.kc_catalog_sha256", macho_kc_setup);

static enum macho_kc_kind macho_kc_kind(const struct macho_plist_xml_node *node)
{
	for (enum macho_kc_kind kind = 0; kind < MACHO_KC_INVALID; kind++)
		if (macho_plist_xml_string_is(node, macho_kc_names[kind]))
			return kind;
	return MACHO_KC_INVALID;
}

static int macho_kc_text_cmp(const struct macho_plist_xml_node *a,
			     const struct macho_plist_xml_node *b)
{
	int cmp = memcmp(a->text, b->text, min(a->text_len, b->text_len));

	if (cmp)
		return cmp;
	return (a->text_len > b->text_len) - (a->text_len < b->text_len);
}

static int macho_kc_member_cmp(const void *a, const void *b)
{
	const struct macho_kc_member *left = a, *right = b;

	return macho_kc_text_cmp(left->key, right->key);
}

static bool macho_kc_key_is(const struct macho_plist_xml_node *key, const char *name)
{
	return key->text_len == strlen(name) && !memcmp(key->text, name, key->text_len);
}

/* The imported values can be copied into an independent reply dictionary. */
static bool macho_kc_no_references(const struct macho_plist_xml_node *node)
{
	for (; node; node = node->next)
		if (node->type == MACHO_PLIST_XML_REF || node->has_id ||
		    !macho_kc_no_references(node->child))
			return false;
	return true;
}

static bool macho_kc_uuid(const struct macho_plist_xml_node *node, u8 *uuid)
{
	char encoded[24];
	u8 decoded[18];
	size_t count = 0;

	if (!node || node->type != MACHO_PLIST_XML_DATA || node->data_hex)
		return false;
	for (size_t i = 0; i < node->text_len; i++) {
		if (isspace(node->text[i]))
			continue;
		if (count == sizeof(encoded))
			return false;
		encoded[count++] = node->text[i];
	}
	if (count != sizeof(encoded) ||
	    base64_decode(encoded, count, decoded, true, BASE64_STD) != UUID_SIZE ||
	    !memchr_inv(decoded, 0, UUID_SIZE))
		return false;
	memcpy(uuid, decoded, UUID_SIZE);
	return true;
}

/* Only static metadata belongs here. Execution state is queried separately. */
static const struct {
	const char *name;
	enum macho_plist_xml_type type;
} macho_kc_fields[] = {
	[MACHO_DRIVER_ID] = { "CFBundleIdentifier", MACHO_PLIST_XML_STRING },
	[MACHO_DRIVER_NAME] = { "CFBundleName", MACHO_PLIST_XML_STRING },
	[MACHO_DRIVER_TYPE] = { "CFBundlePackageType", MACHO_PLIST_XML_STRING },
	[MACHO_DRIVER_VERSION] = { "CFBundleVersion", MACHO_PLIST_XML_STRING },
	[MACHO_DRIVER_PATH] = { "OSBundlePath", MACHO_PLIST_XML_STRING },
	[MACHO_DRIVER_EXECUTABLE] = { "OSBundleExecutablePath", MACHO_PLIST_XML_STRING },
	{ "OSBundleCompatibleVersion", MACHO_PLIST_XML_STRING },
	{ "OSBundleRequired", MACHO_PLIST_XML_STRING },
	{ "OSBundleAllowUserLoad", MACHO_PLIST_XML_BOOL },
	{ "OSBundleRequireExplicitLoad", MACHO_PLIST_XML_BOOL },
	{ "OSBundleLibraries", MACHO_PLIST_XML_DICT },
	{ "OSBundleUUID", MACHO_PLIST_XML_DATA },
	{ "OSBundleTextUUID", MACHO_PLIST_XML_DATA },
	{ "_BundleCollectionType", MACHO_PLIST_XML_STRING },
	{ "_InfoPlistDigest", MACHO_PLIST_XML_DATA },
};

static size_t macho_kc_field(const struct macho_plist_xml_node *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(macho_kc_fields); i++)
		if (macho_kc_key_is(name, macho_kc_fields[i].name))
			return i;
	return ARRAY_SIZE(macho_kc_fields);
}

static bool macho_kc_member_valid(const struct macho_plist_xml_node *key,
				  enum macho_kc_kind kind)
{
	const struct macho_plist_xml_node *fields = key->next, *node;
	u8 uuid[UUID_SIZE];

	if (!key->text_len || fields->type != MACHO_PLIST_XML_DICT)
		return false;
	for (node = fields->child; node; node = node->next->next) {
		size_t field = macho_kc_field(node);

		if (field == ARRAY_SIZE(macho_kc_fields) ||
		    node->next->type != macho_kc_fields[field].type)
			return false;
	}
	node = macho_plist_xml_dict_find(fields, "CFBundleIdentifier");
	if (!node || macho_kc_text_cmp(key, node))
		return false;
	node = macho_plist_xml_dict_find(fields, "CFBundleVersion");
	if (!node || !node->text_len)
		return false;
	node = macho_plist_xml_dict_find(fields, "OSBundlePath");
	if (!node || !node->text_len || node->text[0] != '/')
		return false;
	node = macho_plist_xml_dict_find(fields, "OSBundleExecutablePath");
	if (node && (!node->text_len || node->text[0] != '/'))
		return false;
	node = macho_plist_xml_dict_find(fields, "_BundleCollectionType");
	if (!macho_plist_xml_string_is(node, macho_kc_names[kind]))
		return false;
	node = macho_plist_xml_dict_find(fields, "OSBundleUUID");
	if (node && !macho_kc_uuid(node, uuid))
		return false;
	node = macho_plist_xml_dict_find(fields, "OSBundleTextUUID");
	if (node && !macho_kc_uuid(node, uuid))
		return false;
	node = macho_plist_xml_dict_find(fields, "OSBundleLibraries");
	if (node)
		for (node = node->child; node; node = node->next->next)
			if (node->next->type != MACHO_PLIST_XML_STRING)
				return false;
	return true;
}

static int __init macho_kc_validate(struct macho_kext_catalog *catalog)
{
	struct macho_kc_collection collections[MACHO_KC_COUNT] = {};
	const struct macho_plist_xml_node *root = catalog->plist.root, *node, *array;
	size_t count = 0, member = 0;

	if (!root || root->type != MACHO_PLIST_XML_DICT || !macho_kc_no_references(root))
		return -EINVAL;
	node = macho_plist_xml_dict_find(root, "FormatVersion");
	if (!node || node->type != MACHO_PLIST_XML_INTEGER || node->number != 1)
		return -EINVAL;
	array = macho_plist_xml_dict_find(root, "Collections");
	if (!array || array->type != MACHO_PLIST_XML_ARRAY)
		return -EINVAL;

	for (node = array->child; node; node = node->next) {
		struct macho_kc_collection *collection;
		enum macho_kc_kind kind;

		if (node->type != MACHO_PLIST_XML_DICT)
			return -EINVAL;
		kind = macho_kc_kind(macho_plist_xml_dict_find(node, "Type"));
		if (kind >= MACHO_KC_COUNT)
			return -EINVAL;
		collection = &collections[kind];
		if (collection->members ||
		    !macho_kc_uuid(macho_plist_xml_dict_find(node, "UUID"), collection->uuid))
			return -EINVAL;
		if (kind != MACHO_KC_PRIMARY &&
		    !macho_kc_uuid(macho_plist_xml_dict_find(node, "BootUUID"),
				   collection->boot_uuid))
			return -EINVAL;
		if (kind == MACHO_KC_AUXILIARY &&
		    !macho_kc_uuid(macho_plist_xml_dict_find(node, "SystemUUID"),
				   collection->system_uuid))
			return -EINVAL;
		collection->members = macho_plist_xml_dict_find(node, "Members");
		if (!collection->members || collection->members->type != MACHO_PLIST_XML_DICT)
			return -EINVAL;
	}
	if (!collections[MACHO_KC_PRIMARY].members)
		return -EINVAL;
	for (enum macho_kc_kind kind = MACHO_KC_SYSTEM; kind < MACHO_KC_COUNT; kind++) {
		if (!collections[kind].members)
			continue;
		if (memcmp(collections[kind].boot_uuid, collections[MACHO_KC_PRIMARY].uuid,
			   UUID_SIZE))
			return -EINVAL;
		for (enum macho_kc_kind other = 0; other < kind; other++)
			if (collections[other].members &&
			    !memcmp(collections[kind].uuid, collections[other].uuid, UUID_SIZE))
				return -EINVAL;
	}
	if (collections[MACHO_KC_AUXILIARY].members &&
	    (!collections[MACHO_KC_SYSTEM].members ||
	     memcmp(collections[MACHO_KC_AUXILIARY].system_uuid,
		    collections[MACHO_KC_SYSTEM].uuid, UUID_SIZE)))
		return -EINVAL;

	for (enum macho_kc_kind kind = 0; kind < MACHO_KC_COUNT; kind++)
		if (collections[kind].members)
			for (node = collections[kind].members->child; node; node = node->next->next)
				count++;
	if (!count)
		return 0;
	catalog->members = kvmalloc_array(count, sizeof(*catalog->members), GFP_KERNEL);
	if (!catalog->members)
		return -ENOMEM;
	for (enum macho_kc_kind kind = 0; kind < MACHO_KC_COUNT; kind++) {
		if (!collections[kind].members)
			continue;
		for (node = collections[kind].members->child; node; node = node->next->next) {
			if (!macho_kc_member_valid(node, kind))
				return -EINVAL;
			catalog->members[member++] = (struct macho_kc_member) { node, kind };
		}
	}
	sort(catalog->members, count, sizeof(*catalog->members), macho_kc_member_cmp, NULL);
	for (size_t i = 1; i < count; i++)
		if (!macho_kc_member_cmp(&catalog->members[i - 1], &catalog->members[i]))
			return -EINVAL;
	catalog->member_count = count;
	return 0;
}

void macho_kext_catalog_free(struct macho_kext_catalog *catalog)
{
	if (!catalog)
		return;
	macho_plist_xml_destroy(&catalog->plist);
	kvfree(catalog->members);
	kvfree(catalog->data);
	kfree(catalog);
}

static int __init macho_kc_read(struct macho_kext_catalog *catalog)
{
	struct file *file __free(fput) = NULL;
	u8 digest[SHA256_DIGEST_SIZE];
	loff_t pos = 0, len;

	wait_for_initramfs();
	file = filp_open("/macho-kext-catalog.plist", O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	len = i_size_read(file_inode(file));
	if (!S_ISREG(file_inode(file)->i_mode) || len <= 0 || len > SZ_8M)
		return -EINVAL;
	catalog->data = kvmalloc(len, GFP_KERNEL);
	if (!catalog->data)
		return -ENOMEM;
	while (pos < len) {
		ssize_t n = kernel_read(file, catalog->data + pos, len - pos, &pos);

		if (n <= 0)
			return n ?: -EIO;
	}
	sha256(catalog->data, len, digest);
	if (memcmp(digest, macho_kc_sha256, sizeof(digest)))
		return -EKEYREJECTED;
	return macho_plist_xml_parse(&catalog->plist, catalog->data, len);
}

static int __init macho_kc_init(void)
{
	struct macho_kext_catalog *catalog;
	int error;

	if (!macho_kc_requested)
		return 0;
	catalog = kzalloc_obj(*catalog);
	if (!catalog)
		return -ENOMEM;
	error = macho_kc_read(catalog);
	if (!error)
		error = macho_kc_validate(catalog);
	if (error) {
		pr_warn("Mach-O: KC metadata catalog rejected (%d)\n", error);
		macho_kext_catalog_free(catalog);
		return 0;
	}
	/* No task can replace this snapshot after boot, and it grants no code trust. */
	{
		struct darwin_pid_ns *dpn = darwin_pid_ns_ensure(&init_pid_ns);

		if (!dpn) {
			macho_kext_catalog_free(catalog);
			return -ENOMEM;
		}
		dpn->kext_catalog = catalog;
	}
	pr_info("Mach-O: published metadata for %zu KC members\n", catalog->member_count);
	return 0;
}
late_initcall(macho_kc_init);

struct macho_kc_reply {
	char *data;
	size_t size;
};

static bool macho_kc_append(struct macho_kc_reply *reply, const char *data, size_t size)
{
	if (size > MACH_OOL_DATA_LIMIT - reply->size)
		return false;
	if (reply->data)
		memcpy(reply->data + reply->size, data, size);
	reply->size += size;
	return true;
}

/*
 * Kernel-backed services can bind a user-space driver bundle. Its identity
 * is visible while in use, independently of boot collection membership.
 * No kernel image, Mach-O UUID or load address is implied by this record.
 */
static DEFINE_MUTEX(driver_bundle_lock);
static LIST_HEAD(driver_bundles);

void macho_driver_bundle_get(struct macho_driver_bundle *bundle)
{
	guard(mutex)(&driver_bundle_lock);
	if (!bundle->users++)
		list_add_tail(&bundle->node, &driver_bundles);
}

void macho_driver_bundle_put(struct macho_driver_bundle *bundle)
{
	guard(mutex)(&driver_bundle_lock);
	if (WARN_ON_ONCE(!bundle->users))
		return;
	if (!--bundle->users)
		list_del_init(&bundle->node);
}

static bool driver_bundle_selected(const struct macho_plist_xml_node *ids, const char *name)
{
	const struct macho_plist_xml_node *node;

	if (!ids || !ids->child)
		return true;
	for (node = ids->child; node; node = node->next)
		if (macho_plist_xml_string_is(node, name))
			return true;
	return false;
}

static bool macho_kc_text(struct macho_kc_reply *reply, const char *text)
{
	return macho_kc_append(reply, text, strlen(text));
}

static bool driver_bundle_render(struct macho_kc_reply *reply,
				 const struct macho_plist_xml_node *ids, unsigned long fields)
{
	const struct macho_driver_bundle *bundle;

	lockdep_assert_held(&driver_bundle_lock);
	if (!macho_kc_text(reply, "<dict>"))
		return false;
	list_for_each_entry(bundle, &driver_bundles, node) {
		const char *id = bundle->value[MACHO_DRIVER_ID];

		if (!driver_bundle_selected(ids, id))
			continue;
		if (!macho_kc_text(reply, "<key>") || !macho_kc_text(reply, id) ||
		    !macho_kc_text(reply, "</key><dict>"))
			return false;
		for (size_t i = 0; i < MACHO_DRIVER_FIELD_COUNT; i++) {
			if (!(fields & BIT(i)) || !bundle->value[i])
				continue;
			if (!macho_kc_text(reply, "<key>") ||
			    !macho_kc_text(reply, macho_kc_fields[i].name) ||
			    !macho_kc_text(reply, "</key><string>") ||
			    !macho_kc_text(reply, bundle->value[i]) ||
			    !macho_kc_text(reply, "</string>"))
				return false;
		}
		if (!macho_kc_text(reply, "</dict>"))
			return false;
	}
	return macho_kc_text(reply, "</dict>");
}

int macho_driver_bundle_query(const struct macho_plist_xml_node *args,
			      unsigned long fields, char **data, size_t *size)
{
	const struct macho_plist_xml_node *ids;
	struct macho_kc_reply reply = {};

	ids = macho_plist_xml_dict_find(args, "CFBundleIdentifier");
	if (ids && ids->type != MACHO_PLIST_XML_ARRAY)
		ids = NULL;
	fields |= BIT(MACHO_DRIVER_ID) | BIT(MACHO_DRIVER_TYPE);

	/* Keep the binding list stable across sizing and serialization. */
	guard(mutex)(&driver_bundle_lock);
	if (!driver_bundle_render(&reply, ids, fields))
		return -E2BIG;
	reply.data = kvmalloc(reply.size, GFP_KERNEL_ACCOUNT);
	if (!reply.data)
		return -ENOMEM;
	reply.size = 0;
	if (!driver_bundle_render(&reply, ids, fields)) {
		kvfree(reply.data);
		return -E2BIG;
	}
	*data = reply.data;
	*size = reply.size;
	return 0;
}

static bool macho_kc_render(struct macho_kc_reply *reply, const struct macho_kext_catalog *catalog,
			    enum macho_kc_kind kind, unsigned long field_mask)
{
	if (!macho_kc_append(reply, "<dict>", sizeof("<dict>") - 1))
		return false;
	for (size_t i = 0; catalog && i < catalog->member_count; i++) {
		const struct macho_kc_member *member = &catalog->members[i];
		const struct macho_plist_xml_node *key = member->key;

		if (kind != MACHO_KC_ANY && member->kind != kind)
			continue;
		if (!macho_kc_append(reply, key->raw, key->raw_len) ||
		    !macho_kc_append(reply, "<dict>", sizeof("<dict>") - 1))
			return false;
		for (key = key->next->child; key; key = key->next->next) {
			const struct macho_plist_xml_node *value = key->next;

			if (!(field_mask & BIT(macho_kc_field(key))) &&
			    !macho_kc_key_is(key, "CFBundleIdentifier") &&
			    !macho_kc_key_is(key, "CFBundlePackageType"))
				continue;
			if (!macho_kc_append(reply, key->raw, key->raw_len) ||
			    !macho_kc_append(reply, value->raw, value->raw_len))
				return false;
		}
		if (!macho_kc_append(reply, "</dict>", sizeof("</dict>") - 1))
			return false;
	}
	return macho_kc_append(reply, "</dict>", sizeof("</dict>"));
}

/* XNU checks the projection before invoking the kext query MAC hook. */
int macho_kext_info_projection(const struct macho_plist_xml_node *args,
			       unsigned long *field_mask)
{
	const struct macho_plist_xml_node *node, *array;

	*field_mask = ~0UL;
	static_assert(ARRAY_SIZE(macho_kc_fields) < BITS_PER_LONG);
	array = macho_plist_xml_dict_find(args, "Kext Request Info Keys");
	if (array) {
		if (array->type != MACHO_PLIST_XML_ARRAY)
			return -EINVAL;
		if (array->child)
			*field_mask = 0;
		for (node = array->child; node; node = node->next) {
			const struct macho_plist_xml_node *key = macho_plist_xml_resolve(node);
			size_t field;

			if (!key || (key->type != MACHO_PLIST_XML_STRING &&
				     key->type != MACHO_PLIST_XML_KEY))
				return -EINVAL;
			field = macho_kc_field(key);
			if (field < ARRAY_SIZE(macho_kc_fields))
				*field_mask |= BIT(field);
		}
	}

	return 0;
}

int macho_kext_catalog_query(const struct pid_namespace *ns,
			     const struct macho_plist_xml_node *args,
			     unsigned long field_mask,
			     char **data, size_t *size)
{
	const struct macho_kext_catalog *catalog = darwin_pid_ns_ro(ns)->kext_catalog;
	const struct macho_plist_xml_node *node;
	struct macho_kc_reply reply = {};
	enum macho_kc_kind kind;

	kind = macho_kc_kind(macho_plist_xml_dict_find(args, "Collection Type"));
	if (kind == MACHO_KC_INVALID)
		return -ENODATA;
	node = macho_plist_xml_dict_find(args, "Loaded State");
	if (macho_plist_xml_string_is(node, "Loaded"))
		catalog = NULL;
	else if (node && !macho_plist_xml_string_is(node, "Any") &&
		 !macho_plist_xml_string_is(node, "Unloaded"))
		return -ENODATA;

	if (!macho_kc_render(&reply, catalog, kind, field_mask))
		return -E2BIG;
	reply.data = kvmalloc(reply.size, GFP_KERNEL_ACCOUNT);
	if (!reply.data)
		return -ENOMEM;
	reply.size = 0;
	if (!macho_kc_render(&reply, catalog, kind, field_mask)) {
		kvfree(reply.data);
		return -E2BIG;
	}
	*data = reply.data;
	*size = reply.size;
	return 0;
}
