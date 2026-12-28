// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Bounded typed views of Darwin OSSerialize XML and plist XML. */
#include <linux/array_size.h>
#include <linux/ctype.h>
#include <linux/errno.h>
#include <linux/hex.h>
#include <linux/overflow.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/xarray.h>

#include "macho_plist_xml.h"

#define XML_MAX_BYTES SZ_8M
#define XML_MAX_NODES 65536U
#define XML_MAX_DEPTH 16U

struct xml_span {
	const char *text;
	size_t len;
};

struct xml_tag {
	struct xml_span name;
	u32 id, ref;
	u8 bits;
	bool has_id, has_ref, has_format, has_version, closes, empty;
};

struct xml_parser {
	struct macho_plist_xml *doc;
	const char *cursor, *end;
	struct xarray ids;
	size_t capacity, used, decoded_used, input_len;
};

static bool xml_space(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void xml_skip_spaces(struct xml_parser *p)
{
	while (p->cursor < p->end && xml_space(*p->cursor))
		p->cursor++;
}

static bool xml_prefix(const struct xml_parser *p, const char *text)
{
	size_t len = strlen(text);

	return (size_t)(p->end - p->cursor) >= len && !memcmp(p->cursor, text, len);
}

static bool xml_span_is(struct xml_span span, const char *text)
{
	return span.len == strlen(text) && !memcmp(span.text, text, span.len);
}

static int xml_skip_comments(struct xml_parser *p)
{
	for (;;) {
		const char *comment_end;

		xml_skip_spaces(p);
		if (!xml_prefix(p, "<!--"))
			return 0;
		p->cursor += 4;
		comment_end = strnstr(p->cursor, "--", p->end - p->cursor);
		if (!comment_end || p->end - comment_end < 3 || comment_end[2] != '>')
			return -EINVAL;
		p->cursor = comment_end + 3;
	}
}

static int xml_prologue(struct xml_parser *p)
{
	bool doctype = false;
	int error;

	if (xml_prefix(p, "\xef\xbb\xbf"))
		p->cursor += 3;
	for (;;) {
		error = xml_skip_comments(p);
		if (error)
			return error;
		if (xml_prefix(p, "<?")) {
			const char *end = strnstr(p->cursor + 2, "?>", p->end - p->cursor - 2);

			if (!end)
				return -EINVAL;
			p->cursor = end + 2;
		} else if (xml_prefix(p, "<!DOCTYPE")) {
			char quote = 0;

			if (doctype || p->end - p->cursor < 10 || !xml_space(p->cursor[9]))
				return -EINVAL;
			p->cursor += 10;
			doctype = true;
			for (; p->cursor < p->end; p->cursor++) {
				char c = *p->cursor;

				if (quote) {
					if (c == quote)
						quote = 0;
				} else if (c == '\'' || c == '"') {
					quote = c;
				} else if (c == '[' || c == '<') {
					/* Do not process internal declarations or DTD entities. */
					return -EINVAL;
				} else if (c == '>') {
					break;
				}
			}
			if (p->cursor == p->end)
				return -EINVAL;
			p->cursor++;
		} else {
			return 0;
		}
	}
}

static struct xml_span xml_name(struct xml_parser *p)
{
	const char *start = p->cursor;

	while (p->cursor < p->end &&
	       (isalnum(*p->cursor) || *p->cursor == '_' || *p->cursor == '-'))
		p->cursor++;
	return (struct xml_span) { start, p->cursor - start };
}

static int xml_u64(struct xml_span span, bool signed_decimal, u64 *result)
{
	const char *cur = span.text, *end = cur + span.len;
	u64 value = 0, base = 10;
	bool negative = false;

	if (signed_decimal && cur < end && *cur == '-') {
		negative = true;
		cur++;
	} else if (end - cur >= 2 && cur[0] == '0' && (cur[1] == 'x' || cur[1] == 'X')) {
		cur += 2;
		base = 16;
	}
	if (cur == end)
		return -EINVAL;
	for (; cur < end; cur++) {
		int digit = hex_to_bin(*cur);

		if (digit < 0 || (u64)digit >= base ||
		    check_mul_overflow(value, base, &value) ||
		    check_add_overflow(value, (u64)digit, &value))
			return -EINVAL;
	}
	if (negative && value > (1ULL << 63))
		return -EINVAL;
	*result = negative ? -value : value;
	return 0;
}

static int xml_attribute(struct xml_tag *tag, struct xml_span name, struct xml_span value)
{
	u64 number;

	if (xml_span_is(name, "ID")) {
		if (tag->has_id || xml_u64(value, false, &number) || number > U32_MAX)
			return -EINVAL;
		tag->has_id = true;
		tag->id = number;
	} else if (xml_span_is(name, "IDREF")) {
		if (tag->has_ref || xml_u64(value, false, &number) || number > U32_MAX)
			return -EINVAL;
		tag->has_ref = true;
		tag->ref = number;
	} else if (xml_span_is(name, "size")) {
		if (tag->bits || xml_u64(value, false, &number) ||
		    (number != 8 && number != 16 && number != 32 && number != 64))
			return -EINVAL;
		tag->bits = number;
	} else if (xml_span_is(name, "format")) {
		if (tag->has_format || !xml_span_is(value, "hex"))
			return -EINVAL;
		tag->has_format = true;
	} else if (xml_span_is(name, "version")) {
		if (tag->has_version || !xml_span_is(value, "1.0"))
			return -EINVAL;
		tag->has_version = true;
	} else {
		return -EINVAL;
	}
	return 0;
}

static int xml_read_tag(struct xml_parser *p, struct xml_tag *tag)
{
	if (p->cursor == p->end || *p->cursor++ != '<')
		return -EINVAL;
	if (p->cursor < p->end && *p->cursor == '/') {
		tag->closes = true;
		p->cursor++;
	}
	tag->name = xml_name(p);
	if (!tag->name.len)
		return -EINVAL;

	while (p->cursor < p->end) {
		bool spaced = xml_space(*p->cursor);
		struct xml_span name, value;
		const char *end;
		char quote;

		xml_skip_spaces(p);
		if (xml_prefix(p, ">")) {
			p->cursor++;
			return 0;
		}
		if (!tag->closes && xml_prefix(p, "/>")) {
			p->cursor += 2;
			tag->empty = true;
			return 0;
		}
		if (tag->closes || !spaced)
			return -EINVAL;
		name = xml_name(p);
		xml_skip_spaces(p);
		if (!name.len || p->cursor == p->end || *p->cursor++ != '=')
			return -EINVAL;
		xml_skip_spaces(p);
		if (p->cursor == p->end)
			return -EINVAL;
		quote = *p->cursor++;
		if (quote != '\'' && quote != '"')
			return -EINVAL;
		end = memchr(p->cursor, quote, p->end - p->cursor);
		if (!end)
			return -EINVAL;
		value = (struct xml_span) { p->cursor, end - p->cursor };
		if (xml_attribute(tag, name, value))
			return -EINVAL;
		p->cursor = end + 1;
	}
	return -EINVAL;
}

static int xml_close(struct xml_parser *p, struct xml_span name)
{
	struct xml_tag tag = {};

	if (xml_read_tag(p, &tag) || !tag.closes || tag.name.len != name.len ||
	    memcmp(tag.name.text, name.text, name.len))
		return -EINVAL;
	return 0;
}

static int xml_entity(struct xml_span span, u32 *value)
{
	static const struct {
		const char *name;
		char value;
	} entities[] = {
		{ "amp", '&' }, { "lt", '<' }, { "gt", '>' },
		{ "apos", '\'' }, { "quot", '"' },
	};
	u64 code;

	for (size_t i = 0; i < ARRAY_SIZE(entities); i++) {
		if (xml_span_is(span, entities[i].name)) {
			*value = entities[i].value;
			return 0;
		}
	}
	if (!span.len || span.text[0] != '#')
		return -EINVAL;
	span.text++;
	span.len--;
	if (span.len && span.text[0] == 'x') {
		/* The integer helper accepts 0x; XML references use just x. */
		code = 0;
		if (span.len == 1)
			return -EINVAL;
		for (size_t i = 1; i < span.len; i++) {
			int digit = hex_to_bin(span.text[i]);

			if (digit < 0 || code > 0x10ffff / 16)
				return -EINVAL;
			code = code * 16 + digit;
		}
	} else if (!span.len || !isdigit(span.text[0]) ||
		   (span.len > 1 && span.text[0] == '0' &&
		    (span.text[1] == 'x' || span.text[1] == 'X')) || xml_u64(span, false, &code)) {
		return -EINVAL;
	}
	if ((code < 0x20 && code != '\t' && code != '\r' && code != '\n') ||
	    (code >= 0xd800 && code <= 0xdfff) || code == 0xfffe ||
	    code == 0xffff || code > 0x10ffff)
		return -EINVAL;
	*value = code;
	return 0;
}

static unsigned int xml_utf8(char *out, u32 value)
{
	if (value < 0x80) {
		out[0] = value;
		return 1;
	}
	if (value < 0x800) {
		out[0] = 0xc0 | (value >> 6);
		out[1] = 0x80 | (value & 0x3f);
		return 2;
	}
	if (value < 0x10000) {
		out[0] = 0xe0 | (value >> 12);
		out[1] = 0x80 | ((value >> 6) & 0x3f);
		out[2] = 0x80 | (value & 0x3f);
		return 3;
	}
	out[0] = 0xf0 | (value >> 18);
	out[1] = 0x80 | ((value >> 12) & 0x3f);
	out[2] = 0x80 | ((value >> 6) & 0x3f);
	out[3] = 0x80 | (value & 0x3f);
	return 4;
}

static int xml_decode_text(struct xml_parser *p, struct macho_plist_xml_node *node,
			   struct xml_span span)
{
	const char *cur = span.text, *end = cur + span.len;
	char *start, *out;

	if (strnstr(cur, "]]>", span.len))
		return -EINVAL;
	if (!memchr(cur, '&', span.len)) {
		node->text = cur;
		node->text_len = span.len;
		return 0;
	}
	if (!p->doc->decoded) {
		p->doc->decoded = kvmalloc(p->input_len, GFP_KERNEL_ACCOUNT);
		if (!p->doc->decoded)
			return -ENOMEM;
	}
	/* Disjoint input text spans only shrink when their entities are decoded. */
	start = out = p->doc->decoded + p->decoded_used;
	while (cur < end) {
		const char *semi;
		u32 code;

		if (*cur != '&') {
			*out++ = *cur++;
			continue;
		}
		cur++;
		semi = memchr(cur, ';', end - cur);
		if (!semi || xml_entity((struct xml_span) { cur, semi - cur }, &code))
			return -EINVAL;
		out += xml_utf8(out, code);
		cur = semi + 1;
	}
	node->text = start;
	node->text_len = out - start;
	p->decoded_used += node->text_len;
	return 0;
}

static int xml_data(struct xml_span span, bool hex)
{
	size_t count = 0, padding = 0;

	for (size_t i = 0; i < span.len; i++) {
		char c = span.text[i];

		if (xml_space(c))
			continue;
		count++;
		if (hex) {
			if (!isxdigit(c))
				return -EINVAL;
		} else if (c == '=') {
			if (++padding > 2)
				return -EINVAL;
		} else if (padding || (!(isascii(c) && isalnum(c)) && c != '+' && c != '/')) {
			return -EINVAL;
		}
	}
	return count % (hex ? 2 : 4) ? -EINVAL : 0;
}

const struct macho_plist_xml_node *
macho_plist_xml_resolve(const struct macho_plist_xml_node *node)
{
	return node && node->type == MACHO_PLIST_XML_REF ? node->reference : node;
}

static int xml_key_compare(const void *a, const void *b)
{
	const struct macho_plist_xml_node *left = *(const struct macho_plist_xml_node * const *)a;
	const struct macho_plist_xml_node *right = *(const struct macho_plist_xml_node * const *)b;

	if (left->text_len != right->text_len)
		return left->text_len < right->text_len ? -1 : 1;
	return memcmp(left->text, right->text, left->text_len);
}

static int xml_check_keys(const struct macho_plist_xml_node *dict, size_t count)
{
	const struct macho_plist_xml_node **keys, *key = dict->child;
	int error = 0;

	if (count < 2)
		return 0;
	keys = kvmalloc_array(count, sizeof(*keys), GFP_KERNEL_ACCOUNT);
	if (!keys)
		return -ENOMEM;
	for (size_t i = 0; i < count; i++, key = key->next->next)
		keys[i] = macho_plist_xml_resolve(key);
	sort(keys, count, sizeof(*keys), xml_key_compare, NULL);
	for (size_t i = 1; i < count; i++) {
		if (!xml_key_compare(&keys[i - 1], &keys[i])) {
			error = -EINVAL;
			break;
		}
	}
	kvfree(keys);
	return error;
}

static int xml_parse_node(struct xml_parser *p, unsigned int depth, bool key,
			  struct macho_plist_xml_node **result);

static int xml_container(struct xml_parser *p, struct macho_plist_xml_node *node,
			 unsigned int depth)
{
	const struct macho_plist_xml_node **next = &node->child;
	bool dict = node->type == MACHO_PLIST_XML_DICT;
	bool key = dict;
	size_t pairs = 0;
	int error;

	for (;;) {
		struct macho_plist_xml_node *child;

		error = xml_skip_comments(p);
		if (error)
			return error;
		if (xml_prefix(p, "</"))
			break;
		error = xml_parse_node(p, depth + 1, key, &child);
		if (error)
			return error;
		*next = child;
		next = &child->next;
		if (dict) {
			key = !key;
			pairs += key;
		}
	}
	if (dict && !key)
		return -EINVAL;
	return xml_check_keys(node, pairs);
}

static int xml_parse_node(struct xml_parser *p, unsigned int depth, bool key,
			  struct macho_plist_xml_node **result)
{
	static const struct {
		const char *name;
		enum macho_plist_xml_type type;
	} types[] = {
		{ "dict", MACHO_PLIST_XML_DICT }, { "array", MACHO_PLIST_XML_ARRAY },
		{ "set", MACHO_PLIST_XML_SET }, { "string", MACHO_PLIST_XML_STRING },
		{ "key", MACHO_PLIST_XML_KEY }, { "integer", MACHO_PLIST_XML_INTEGER },
		{ "real", MACHO_PLIST_XML_REAL },
		{ "data", MACHO_PLIST_XML_DATA }, { "true", MACHO_PLIST_XML_BOOL },
		{ "false", MACHO_PLIST_XML_BOOL },
	};
	struct xml_tag tag = {};
	struct macho_plist_xml_node *node;
	size_t index;
	int error;

	if (depth > XML_MAX_DEPTH || p->used == p->capacity)
		return -E2BIG;
	node = &p->doc->nodes[p->used++];
	node->raw = p->cursor;
	if (xml_read_tag(p, &tag) || tag.closes || tag.has_version)
		return -EINVAL;
	if (tag.has_ref) {
		/*
		 * Dictionary key syntax requires a KEY token. In a value position
		 * a reference to a completed KEY denotes its OSSymbol/OSString.
		 */
		if (key || !tag.empty || tag.has_id || tag.bits || tag.has_format)
			return -EINVAL;
		node->reference = xa_load(&p->ids, tag.ref);
		if (!node->reference)
			return -EINVAL;
		node->type = MACHO_PLIST_XML_REF;
		goto complete;
	}
	for (index = 0; index < ARRAY_SIZE(types); index++) {
		if (xml_span_is(tag.name, types[index].name))
			break;
	}
	if (index == ARRAY_SIZE(types))
		return -EINVAL;
	node->type = types[index].type;
	if ((node->type == MACHO_PLIST_XML_KEY) != key ||
	    (tag.bits && node->type != MACHO_PLIST_XML_INTEGER) ||
	    (tag.has_format && node->type != MACHO_PLIST_XML_DATA))
		return -EINVAL;
	node->has_id = tag.has_id;

	if (node->type == MACHO_PLIST_XML_DICT || node->type == MACHO_PLIST_XML_ARRAY ||
	    node->type == MACHO_PLIST_XML_SET) {
		if (!tag.empty) {
			error = xml_container(p, node, depth);
			if (error)
				return error;
		}
	} else {
		const char *end = tag.empty ? p->cursor :
			memchr(p->cursor, '<', p->end - p->cursor);
		struct xml_span body = { .text = p->cursor };

		if (!end)
			return -EINVAL;
		body.len = end - p->cursor;
		p->cursor = end;
		switch (node->type) {
		case MACHO_PLIST_XML_STRING:
		case MACHO_PLIST_XML_KEY:
			error = xml_decode_text(p, node, body);
			if (error)
				return error;
			break;
		case MACHO_PLIST_XML_INTEGER:
			node->number_bits = tag.bits ?: 64;
			if (!tag.empty && xml_u64(body, true, &node->number))
				return -EINVAL;
			if (node->number_bits < 64)
				node->number &= (1ULL << node->number_bits) - 1;
			break;
		case MACHO_PLIST_XML_REAL: {
			struct xml_span int_part = body;
			const char *cur, *dot;

			if (tag.empty || !body.len)
				return -EINVAL;
			while (int_part.len && xml_space(int_part.text[0])) {
				int_part.text++;
				int_part.len--;
			}
			while (int_part.len && xml_space(int_part.text[int_part.len - 1]))
				int_part.len--;
			if (!int_part.len)
				return -EINVAL;
			for (size_t i = 0; i < int_part.len; i++) {
				char c = int_part.text[i];

				if (!isdigit(c) && c != '.' && c != '-' && c != '+' &&
				    c != 'e' && c != 'E')
					return -EINVAL;
			}
			cur = int_part.text;
			dot = memchr(cur, '.', int_part.len);
			if (!dot)
				dot = memchr(cur, 'e', int_part.len);
			if (!dot)
				dot = memchr(cur, 'E', int_part.len);
			if (dot)
				int_part.len = dot - cur;
			if (int_part.len && int_part.text[0] == '+') {
				int_part.text++;
				int_part.len--;
			}
			if (int_part.len && !(int_part.len == 1 && int_part.text[0] == '-'))
				(void)xml_u64(int_part, true, &node->number);
			node->text = body.text;
			node->text_len = body.len;
			break;
		}
		case MACHO_PLIST_XML_DATA:
			if (xml_data(body, tag.has_format))
				return -EINVAL;
			node->text = body.text;
			node->text_len = body.len;
			node->data_hex = tag.has_format;
			break;
		case MACHO_PLIST_XML_BOOL:
			if (!tag.empty)
				return -EINVAL;
			node->boolean = xml_span_is(tag.name, "true");
			break;
		default:
			return -EINVAL;
		}
	}
	if (!tag.empty && xml_close(p, tag.name))
		return -EINVAL;
	if (node->has_id) {
		/* IDs become visible only on close, excluding forward and cyclic references. */
		error = xa_insert(&p->ids, tag.id, node, GFP_KERNEL_ACCOUNT);
		if (error)
			return error == -EBUSY ? -EINVAL : error;
	}

complete:
	node->raw_len = p->cursor - node->raw;
	*result = node;
	return 0;
}

int macho_plist_xml_parse(struct macho_plist_xml *doc, const void *data, size_t len)
{
	struct xml_parser p = { .doc = doc, .cursor = data };
	struct xml_tag wrapper = {};
	struct macho_plist_xml_node *root;
	const unsigned char *bytes = data;
	int error;

	memset(doc, 0, sizeof(*doc));
	if (!len || !data)
		return -EINVAL;
	if (len > XML_MAX_BYTES)
		return -E2BIG;
	if (!bytes[len - 1])
		len--;
	for (size_t i = 0; i < len; i++) {
		if (bytes[i] < 0x20 && !xml_space(bytes[i]))
			return -EINVAL;
		if (bytes[i] == '<' && p.capacity < XML_MAX_NODES)
			p.capacity++;
	}
	if (!p.capacity)
		return -EINVAL;
	p.input_len = len;
	p.end = p.cursor + len;
	doc->nodes = kvcalloc(p.capacity, sizeof(*doc->nodes), GFP_KERNEL_ACCOUNT);
	if (!doc->nodes)
		return -ENOMEM;
	xa_init(&p.ids);
	error = xml_prologue(&p);
	if (error)
		goto out;
	if (xml_prefix(&p, "<plist")) {
		error = xml_read_tag(&p, &wrapper);
		if (error || !xml_span_is(wrapper.name, "plist") || wrapper.closes ||
		    wrapper.empty || wrapper.has_id || wrapper.has_ref || wrapper.bits ||
		    wrapper.has_format) {
			error = -EINVAL;
			goto out;
		}
		error = xml_skip_comments(&p);
		if (error)
			goto out;
	}
	error = xml_parse_node(&p, 0, false, &root);
	if (error)
		goto out;
	error = xml_skip_comments(&p);
	if (error)
		goto out;
	if (wrapper.name.len) {
		error = xml_close(&p, wrapper.name);
		if (error)
			goto out;
		error = xml_skip_comments(&p);
		if (error)
			goto out;
	}
	if (p.cursor != p.end) {
		error = -EINVAL;
		goto out;
	}
	doc->root = root;
out:
	xa_destroy(&p.ids);
	if (error)
		macho_plist_xml_destroy(doc);
	return error;
}

void macho_plist_xml_destroy(struct macho_plist_xml *doc)
{
	kvfree(doc->decoded);
	kvfree(doc->nodes);
	memset(doc, 0, sizeof(*doc));
}

const struct macho_plist_xml_node *
macho_plist_xml_dict_find(const struct macho_plist_xml_node *dict, const char *key)
{
	const struct macho_plist_xml_node *node;
	size_t len = strlen(key);

	dict = macho_plist_xml_resolve(dict);
	if (!dict || dict->type != MACHO_PLIST_XML_DICT)
		return NULL;
	for (node = dict->child; node; node = node->next->next) {
		const struct macho_plist_xml_node *name = macho_plist_xml_resolve(node);

		if (name->text_len == len && !memcmp(name->text, key, len))
			return macho_plist_xml_resolve(node->next);
	}
	return NULL;
}

bool macho_plist_xml_string_is(const struct macho_plist_xml_node *node, const char *value)
{
	node = macho_plist_xml_resolve(node);
	return node && (node->type == MACHO_PLIST_XML_STRING || node->type == MACHO_PLIST_XML_KEY) &&
	       xml_span_is((struct xml_span) { node->text, node->text_len }, value);
}
