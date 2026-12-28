/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_DER_H
#define _LINUX_MACHO_DER_H

#include <linux/types.h>
#include <linux/string.h>

struct macho_der {
	const u8 *cursor, *end;
};

static inline bool macho_der_next(struct macho_der *data, u8 *tag, struct macho_der *value)
{
	const u8 *p = data->cursor;
	size_t length;
	unsigned int bytes;

	if (data->end - p < 2)
		return false;
	*tag = *p++;
	if ((*tag & 0x1f) == 0x1f)
		return false;
	length = *p++;
	if (length & 0x80) {
		bytes = length & 0x7f;
		if (!bytes || bytes > sizeof(length) || data->end - p < bytes || !*p)
			return false;
		length = 0;
		while (bytes--)
			length = (length << 8) | *p++;
		if (length < 128)
			return false;
	}
	if (length > data->end - p)
		return false;
	value->cursor = p;
	value->end = p + length;
	data->cursor = value->end;
	return true;
}

static inline bool macho_der_take(struct macho_der *data, u8 expected, struct macho_der *value)
{
	u8 tag;

	return macho_der_next(data, &tag, value) && tag == expected;
}

static inline bool macho_der_text_is(const struct macho_der *value, const char *text)
{
	size_t length = strlen(text);

	return value->end - value->cursor == length && !memcmp(value->cursor, text, length);
}

static inline bool macho_der_int_is(const struct macho_der *value, u8 expected)
{
	return value->end - value->cursor == 1 && *value->cursor == expected;
}

#endif
