// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/string.h>

#include "macho_sandbox_unicode.h"
#include "macho_sandbox_unicode_data.h"

#define SCALAR_BITS	21
#define SCALAR_MASK	((1U << SCALAR_BITS) - 1)
#define EXPANSION_SHIFT	29
#define MARK_LIMIT	32

static const u32 *find_predecessor(const u32 table[][2], unsigned int count, u32 key)
{
	unsigned int low = 0, high = count;

	while (low < high) {
		unsigned int mid = low + (high - low) / 2;

		if (table[mid][0] <= key)
			low = mid + 1;
		else
			high = mid;
	}
	return low ? table[low - 1] : NULL;
}

static int read_scalar(const unsigned char **input, size_t *remaining, u32 *value)
{
	const unsigned char *p = *input;
	u32 v = *p;
	unsigned int n, min;
	unsigned int i;

	if (!v)
		return -EILSEQ;
	if (v < 0x80) {
		n = 1;
		min = 1;
	} else if (v >= 0xc2 && v < 0xe0) {
		n = 2;
		min = 0x80;
		v &= 0x1f;
	} else if (v >= 0xe0 && v < 0xf0) {
		n = 3;
		min = 0x800;
		v &= 0xf;
	} else if (v >= 0xf0 && v < 0xf5) {
		n = 4;
		min = 0x10000;
		v &= 7;
	} else {
		return -EILSEQ;
	}

	if (*remaining < n)
		return -EILSEQ;
	for (i = 1; i < n; i++) {
		if ((p[i] & 0xc0) != 0x80)
			return -EILSEQ;
		v = (v << 6) | (p[i] & 0x3f);
	}
	if (v < min)
		return -EILSEQ;
	*value = v;
	*input += n;
	*remaining -= n;
	return 0;
}

static int expand(u32 cp, u32 output[4])
{
	const u32 *entry;
	u32 folded, hangul;
	unsigned int n, i;

	if (cp < 0x80) {
		output[0] = cp >= 'A' && cp <= 'Z' ? cp + ('a' - 'A') : cp;
		return 1;
	}
	entry = find_predecessor(assigned_scalar, ARRAY_SIZE(assigned_scalar), cp);
	if (!entry || cp > entry[1])
		return -EILSEQ;
	if (cp >= 0xac00 && cp <= 0xd7a3) {
		hangul = cp - 0xac00;
		output[0] = 0x1100 + hangul / 588;
		output[1] = 0x1161 + (hangul % 588) / 28;
		output[2] = 0x11a7 + hangul % 28;
		return hangul % 28 ? 3 : 2;
	}

	/* An expansion stores one folded scalar or a range in expansion_data. */
	entry = find_predecessor(expansions, ARRAY_SIZE(expansions), cp);
	if (entry && entry[0] == cp) {
		folded = entry[1];
		n = folded >> EXPANSION_SHIFT;
		if (!n) {
			output[0] = folded;
			return 1;
		}
		folded &= (1U << EXPANSION_SHIFT) - 1;
		for (i = 0; i < n; i++)
			output[i] = expansion_data[folded + i];
		return n;
	}
	entry = find_predecessor(combining_class, ARRAY_SIZE(combining_class), cp);
	output[0] = cp;
	if (entry && cp <= (entry[1] & SCALAR_MASK))
		output[0] |= entry[1] & ~SCALAR_MASK;
	return 1;
}

static unsigned int encode_scalar(u32 value, unsigned char output[4])
{
	unsigned int n, i;
	u32 prefix;

	if (value < 0x80) {
		output[0] = value;
		return 1;
	}
	if (value < 0x800) {
		n = 2;
		prefix = 0xc0;
	} else if (value < 0x10000) {
		n = 3;
		prefix = 0xe0;
	} else {
		n = 4;
		prefix = 0xf0;
	}
	for (i = n - 1; i; i--) {
		output[i] = 0x80 | (value & 0x3f);
		value >>= 6;
	}
	output[0] = prefix | value;
	return n;
}

static int write_marks(const u32 *marks, unsigned int count,
		       unsigned char **output, size_t *capacity)
{
	unsigned int i, n;

	for (i = 0; i < count; i++) {
		unsigned char bytes[4];

		n = encode_scalar(marks[i] & SCALAR_MASK, bytes);
		if (*capacity < n)
			return -ENOSPC;
		memcpy(*output, bytes, n);
		*output += n;
		*capacity -= n;
	}
	return 0;
}

static bool is_pure_ascii_nonnull(const unsigned char *s, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = s[i];

		if (unlikely(c == 0 || c >= 0x80))
			return false;
	}
	return true;
}

/* Canonical caseless output. Neither buffer includes a trailing NUL. */
int macho_sandbox_normalize_path(const char *input, size_t length, char *out,
				size_t capacity, size_t *written)
{
	const unsigned char *source = (const unsigned char *)input;
	unsigned char *output = (unsigned char *)out;
	u32 marks[MARK_LIMIT];
	unsigned int count = 0;
	int error;

	*written = 0;
	if (likely(is_pure_ascii_nonnull(source, length))) {
		if (unlikely(capacity < length))
			return -ENOSPC;
		for (size_t i = 0; i < length; i++) {
			unsigned char c = source[i];

			output[i] = (c >= 'A' && c <= 'Z') ?
				    (unsigned char)(c + ('a' - 'A')) : c;
		}
		*written = length;
		return 0;
	}
	while (length) {
		u32 value, parts[4];
		int n, i;

		error = read_scalar(&source, &length, &value);
		if (error)
			return error;
		n = expand(value, parts);
		if (n < 0)
			return n;
		for (i = 0; i < n; i++) {
			u32 ccc = parts[i] >> SCALAR_BITS;
			unsigned int j;

			if (!ccc && count) {
				error = write_marks(marks, count, &output, &capacity);
				if (error)
					return error;
				count = 0;
			}
			if (count == MARK_LIMIT)
				return -EILSEQ;
			/* Stable order for marks of equal combining class. */
			j = count++;
			while (j && (marks[j - 1] >> SCALAR_BITS) > ccc) {
				marks[j] = marks[j - 1];
				j--;
			}
			marks[j] = parts[i];
		}
	}
	error = write_marks(marks, count, &output, &capacity);
	if (error)
		return error;
	*written = (char *)output - out;
	return 0;
}
