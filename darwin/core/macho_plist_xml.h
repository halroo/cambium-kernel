/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_PLIST_XML_H
#define _FS_MACHO_PLIST_XML_H

#include <linux/types.h>

enum macho_plist_xml_type {
	MACHO_PLIST_XML_DICT,
	MACHO_PLIST_XML_ARRAY,
	MACHO_PLIST_XML_SET,
	MACHO_PLIST_XML_STRING,
	MACHO_PLIST_XML_KEY,
	MACHO_PLIST_XML_INTEGER,
	MACHO_PLIST_XML_REAL,
	MACHO_PLIST_XML_DATA,
	MACHO_PLIST_XML_BOOL,
	MACHO_PLIST_XML_REF,
};

struct macho_plist_xml_node {
	enum macho_plist_xml_type type;
	const char *raw, *text;
	size_t raw_len, text_len;
	/* A dictionary's child list alternates key and value nodes. */
	const struct macho_plist_xml_node *child, *next, *reference;
	u64 number;
	u8 number_bits;
	bool boolean, data_hex, has_id;
};

/*
 * Spans borrow input storage or decoded document storage and are not C strings.
 * DATA text retains its validated base64 or hex wire encoding.
 */
struct macho_plist_xml {
	const struct macho_plist_xml_node *root;
	struct macho_plist_xml_node *nodes;
	char *decoded;
};

/* Parse a fresh document. Keep data alive until the document is destroyed. */
int macho_plist_xml_parse(struct macho_plist_xml *doc, const void *data, size_t len);
void macho_plist_xml_destroy(struct macho_plist_xml *doc);

const struct macho_plist_xml_node *
macho_plist_xml_resolve(const struct macho_plist_xml_node *node);
const struct macho_plist_xml_node *
macho_plist_xml_dict_find(const struct macho_plist_xml_node *dict, const char *key);
bool macho_plist_xml_string_is(const struct macho_plist_xml_node *node, const char *value);

#endif
