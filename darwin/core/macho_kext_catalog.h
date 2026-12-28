/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_KEXT_CATALOG_H
#define _FS_MACHO_KEXT_CATALOG_H

#include <linux/list.h>
#include <linux/types.h>

struct macho_kext_catalog;
struct macho_plist_xml_node;
struct pid_namespace;

enum macho_driver_field {
	MACHO_DRIVER_ID,
	MACHO_DRIVER_NAME,
	MACHO_DRIVER_TYPE,
	MACHO_DRIVER_VERSION,
	MACHO_DRIVER_PATH,
	MACHO_DRIVER_EXECUTABLE,
	MACHO_DRIVER_FIELD_COUNT,
};

/*
 * A built-in provider shares one permanent descriptor across its bindings.
 * Values are immutable, XML-safe strings supplied by the driver itself.
 */
struct macho_driver_bundle {
	struct list_head node;
	unsigned int users;
	const char *value[MACHO_DRIVER_FIELD_COUNT];
};

void macho_driver_bundle_get(struct macho_driver_bundle *bundle);
void macho_driver_bundle_put(struct macho_driver_bundle *bundle);
int macho_driver_bundle_query(const struct macho_plist_xml_node *args,
			      unsigned long fields, char **reply, size_t *reply_size);
int macho_kext_info_projection(const struct macho_plist_xml_node *args,
			       unsigned long *field_mask);
int macho_kext_catalog_query(const struct pid_namespace *ns,
			     const struct macho_plist_xml_node *args,
			     unsigned long field_mask,
			     char **reply, size_t *reply_size);
void macho_kext_catalog_free(struct macho_kext_catalog *catalog);

#endif /* _FS_MACHO_KEXT_CATALOG_H */
