// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/align.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/macho_surface_layout.h>
#include <linux/minmax.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "macho_surface.h"

#define SURFACE_ROW_ALIGNMENT		64U
#define SURFACE_SER_MAX_NODES		1024U
#define SURFACE_SER_MAX_CHILDREN	2048U
#define SURFACE_SER_MAX_DEPTH		16U
#define SURFACE_SER_MAX_EMIT_BYTES	(256U * 1024U)

enum surface_property {
	SURFACE_WIDTH,
	SURFACE_HEIGHT,
	SURFACE_BYTES_PER_ELEMENT,
	SURFACE_BYTES_PER_ROW,
	SURFACE_ALLOC_SIZE,
	SURFACE_PIXEL_FORMAT,
	SURFACE_ELEMENT_WIDTH,
	SURFACE_ELEMENT_HEIGHT,
	SURFACE_NAME,
	SURFACE_CACHE_MODE,
	SURFACE_PROTECTION_OPTIONS,
	SURFACE_ALLOCATE_FROM_SUPERBUFFER,
	SURFACE_PIXEL_SIZE_CASTING_ALLOWED,
	SURFACE_IS_DISPLAYABLE,
	SURFACE_MAP_CACHE_ATTRIBUTE,
	SURFACE_OFFSET,
	SURFACE_ROW_ALIGNMENT_PROP,
	SURFACE_PLANE_INFO,
	SURFACE_COLOR_SPACE,
	SURFACE_SUBSAMPLING,
	SURFACE_PURGEABILITY,
	SURFACE_MEMORY_REGION,
	SURFACE_IS_GLOBAL,
	SURFACE_PROPERTY_COUNT,
};

#define SURFACE_BASE_REQUIRED_PROPERTIES \
	(BIT_ULL(SURFACE_WIDTH) | BIT_ULL(SURFACE_HEIGHT))
#define SURFACE_NONPLANAR_REQUIRED_PROPERTIES \
	(SURFACE_BASE_REQUIRED_PROPERTIES | BIT_ULL(SURFACE_BYTES_PER_ELEMENT))

static const char * const surface_property_names[SURFACE_PROPERTY_COUNT] = {
	[SURFACE_WIDTH] = "IOSurfaceWidth",
	[SURFACE_HEIGHT] = "IOSurfaceHeight",
	[SURFACE_BYTES_PER_ELEMENT] = "IOSurfaceBytesPerElement",
	[SURFACE_BYTES_PER_ROW] = "IOSurfaceBytesPerRow",
	[SURFACE_ALLOC_SIZE] = "IOSurfaceAllocSize",
	[SURFACE_PIXEL_FORMAT] = "IOSurfacePixelFormat",
	[SURFACE_ELEMENT_WIDTH] = "IOSurfaceElementWidth",
	[SURFACE_ELEMENT_HEIGHT] = "IOSurfaceElementHeight",
	[SURFACE_NAME] = "IOSurfaceName",
	[SURFACE_CACHE_MODE] = "IOSurfaceCacheMode",
	[SURFACE_PROTECTION_OPTIONS] = "IOSurfaceProtectionOptions",
	[SURFACE_ALLOCATE_FROM_SUPERBUFFER] = "IOSurfaceAllocateFromSuperbuffer",
	[SURFACE_PIXEL_SIZE_CASTING_ALLOWED] = "IOSurfacePixelSizeCastingAllowed",
	[SURFACE_IS_DISPLAYABLE] = "IsDisplayable",
	[SURFACE_MAP_CACHE_ATTRIBUTE] = "IOSurfaceMapCacheAttribute",
	[SURFACE_OFFSET] = "IOSurfaceOffset",
	[SURFACE_ROW_ALIGNMENT_PROP] = "IOSurfaceBytesPerRowAlignment",
	[SURFACE_PLANE_INFO] = "IOSurfacePlaneInfo",
	[SURFACE_COLOR_SPACE] = "IOSurfaceColorSpace",
	[SURFACE_SUBSAMPLING] = "IOSurfaceSubsampling",
	[SURFACE_PURGEABILITY] = "IOSurfacePurgeability",
	[SURFACE_MEMORY_REGION] = "IOSurfaceMemoryRegion",
	[SURFACE_IS_GLOBAL] = "IOSurfaceIsGlobal",
};

enum surface_plane_property {
	PLANE_WIDTH,
	PLANE_HEIGHT,
	PLANE_BYTES_PER_ELEMENT,
	PLANE_BYTES_PER_ROW,
	PLANE_OFFSET,
	PLANE_SIZE,
	PLANE_BASE,
	PLANE_ELEMENT_WIDTH,
	PLANE_ELEMENT_HEIGHT,
	PLANE_EXT_LEFT,
	PLANE_EXT_RIGHT,
	PLANE_EXT_TOP,
	PLANE_EXT_BOTTOM,
	PLANE_PROPERTY_COUNT,
};

static const char * const surface_plane_property_names[PLANE_PROPERTY_COUNT] = {
	[PLANE_WIDTH] = "IOSurfacePlaneWidth",
	[PLANE_HEIGHT] = "IOSurfacePlaneHeight",
	[PLANE_BYTES_PER_ELEMENT] = "IOSurfacePlaneBytesPerElement",
	[PLANE_BYTES_PER_ROW] = "IOSurfacePlaneBytesPerRow",
	[PLANE_OFFSET] = "IOSurfacePlaneOffset",
	[PLANE_SIZE] = "IOSurfacePlaneSize",
	[PLANE_BASE] = "IOSurfacePlaneBase",
	[PLANE_ELEMENT_WIDTH] = "IOSurfacePlaneElementWidth",
	[PLANE_ELEMENT_HEIGHT] = "IOSurfacePlaneElementHeight",
	[PLANE_EXT_LEFT] = "IOSurfacePlaneExtendedPixelsOnLeft",
	[PLANE_EXT_RIGHT] = "IOSurfacePlaneExtendedPixelsOnRight",
	[PLANE_EXT_TOP] = "IOSurfacePlaneExtendedPixelsOnTop",
	[PLANE_EXT_BOTTOM] = "IOSurfacePlaneExtendedPixelsOnBottom",
};

struct surface_serialized_input {
	const u8 *next;
	size_t remaining;
};

struct surface_ser_parse_ctx {
	struct surface_serialized_input input;
	struct macho_surface_ser_tree *tree;
	u32 *obj_tags;
	unsigned long *in_progress;
	u32 obj_tag_count;
};

static const u8 *surface_read_bytes(struct surface_serialized_input *input, size_t size)
{
	const u8 *bytes = input->next;

	if (size > input->remaining)
		return NULL;
	input->next += size;
	input->remaining -= size;
	return bytes;
}

static int surface_read_word(struct surface_serialized_input *input, u32 *word)
{
	const u8 *bytes = surface_read_bytes(input, sizeof(*word));

	if (!bytes)
		return -EINVAL;
	*word = get_unaligned_le32(bytes);
	return 0;
}

void macho_surface_ser_free(struct macho_surface_ser_tree *tree)
{
	if (!tree)
		return;
	kfree(tree->nodes);
	kfree(tree->children);
	memset(tree, 0, sizeof(*tree));
}

static int surface_ser_alloc_node(struct macho_surface_ser_tree *tree, u32 *out_idx)
{
	if (tree->node_count >= SURFACE_SER_MAX_NODES)
		return -EOPNOTSUPP;
	if (tree->node_count == tree->node_cap) {
		u32 new_cap = min_t(u32, max(32U, tree->node_cap * 2U),
				    SURFACE_SER_MAX_NODES);
		struct macho_surface_ser_node *n;

		n = krealloc_array(tree->nodes, new_cap, sizeof(*n), GFP_KERNEL);
		if (!n)
			return -ENOMEM;
		memset(n + tree->node_cap, 0,
		       (new_cap - tree->node_cap) * sizeof(*n));
		tree->nodes = n;
		tree->node_cap = new_cap;
	}
	*out_idx = tree->node_count++;
	return 0;
}

static int surface_ser_append_children(struct macho_surface_ser_tree *tree,
				       const u32 *items, u32 count,
				       u32 *out_first)
{
	if (!count) {
		*out_first = 0;
		return 0;
	}
	if (count > SURFACE_SER_MAX_CHILDREN ||
	    tree->child_count > SURFACE_SER_MAX_CHILDREN - count)
		return -EOPNOTSUPP;
	if (tree->child_count + count > tree->child_cap) {
		u32 new_cap = max(32U, tree->child_cap);

		while (new_cap < tree->child_count + count)
			new_cap = min_t(u32, new_cap * 2U, SURFACE_SER_MAX_CHILDREN);
		u32 *c = krealloc_array(tree->children, new_cap, sizeof(*c),
					GFP_KERNEL);
		if (!c)
			return -ENOMEM;
		tree->children = c;
		tree->child_cap = new_cap;
	}
	*out_first = tree->child_count;
	memcpy(tree->children + tree->child_count, items, count * sizeof(*items));
	tree->child_count += count;
	return 0;
}

static int surface_ser_parse_node(struct surface_ser_parse_ctx *ctx,
				  bool expect_end, unsigned int depth,
				  u32 *out_idx)
{
	struct macho_surface_ser_tree *tree = ctx->tree;
	u32 word, type, len, idx;
	bool has_end;
	int ret;

	if (depth > SURFACE_SER_MAX_DEPTH)
		return -EOPNOTSUPP;
	if (surface_read_word(&ctx->input, &word))
		return -EINVAL;

	has_end = (word & MACHO_IO_SERIALIZE_END) != 0;
	if (has_end != expect_end)
		return -EINVAL;

	type = word & MACHO_IO_SERIALIZE_TYPE_MASK;
	len = word & MACHO_IO_SERIALIZE_LENGTH_MASK;

	if (type == MACHO_IO_SERIALIZE_OBJECT) {
		if (len >= ctx->obj_tag_count ||
		    test_bit(ctx->obj_tags[len], ctx->in_progress))
			return -EINVAL;
		*out_idx = ctx->obj_tags[len];
		return 0;
	}

	ret = surface_ser_alloc_node(tree, &idx);
	if (ret)
		return ret;
	ctx->obj_tags[ctx->obj_tag_count++] = idx;

	switch (type) {
	case MACHO_IO_SERIALIZE_SYMBOL: {
		const u8 *bytes = surface_read_bytes(&ctx->input,
						     ALIGN(len, sizeof(u32)));

		if (!bytes || !len || bytes[len - 1] ||
		    memchr(bytes, 0, len - 1))
			return -EINVAL;
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_SYMBOL,
			.count = len - 1,
			.bytes = bytes,
		};
		break;
	}
	case MACHO_IO_SERIALIZE_STRING: {
		const u8 *bytes = surface_read_bytes(&ctx->input,
						     ALIGN(len, sizeof(u32)));

		if (!bytes)
			return -EINVAL;
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_STRING,
			.count = len,
			.bytes = bytes,
		};
		break;
	}
	case MACHO_IO_SERIALIZE_DATA: {
		const u8 *bytes = surface_read_bytes(&ctx->input,
						     ALIGN(len, sizeof(u32)));

		if (!bytes)
			return -EINVAL;
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_DATA,
			.count = len,
			.bytes = bytes,
		};
		break;
	}
	case MACHO_IO_SERIALIZE_NUMBER: {
		const u8 *bytes;

		if (len != 8 && len != 16 && len != 31 &&
		    len != 32 && len != 63 && len != 64)
			return -EINVAL;
		bytes = surface_read_bytes(&ctx->input, sizeof(u64));
		if (!bytes)
			return -EINVAL;
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_NUMBER,
			.num_bits = (u8)len,
			.num_raw = get_unaligned_le64(bytes),
		};
		break;
	}
	case MACHO_IO_SERIALIZE_BOOLEAN:
		if (len > 1)
			return -EINVAL;
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_BOOL,
			.num_raw = len,
		};
		break;
	case MACHO_IO_SERIALIZE_DICTIONARY: {
		u32 *pairs __free(kfree) = NULL;
		u32 first = 0;

		if (len > SURFACE_SER_MAX_CHILDREN / 2)
			return -EOPNOTSUPP;
		if (len) {
			pairs = kmalloc_array(len * 2U, sizeof(*pairs), GFP_KERNEL);
			if (!pairs)
				return -ENOMEM;
			__set_bit(idx, ctx->in_progress);
			for (u32 i = 0; i < len; i++) {
				u32 k_idx, v_idx;
				u8 k_kind;

				ret = surface_ser_parse_node(ctx, false,
							     depth + 1, &k_idx);
				if (ret)
					return ret;
				k_kind = tree->nodes[k_idx].kind;
				if (k_kind != MACHO_SER_SYMBOL &&
				    k_kind != MACHO_SER_STRING)
					return -EINVAL;
				ret = surface_ser_parse_node(ctx, i + 1 == len,
							     depth + 1, &v_idx);
				if (ret)
					return ret;
				pairs[2 * i] = k_idx;
				pairs[2 * i + 1] = v_idx;
			}
			__clear_bit(idx, ctx->in_progress);
			ret = surface_ser_append_children(tree, pairs, len * 2U,
							  &first);
			if (ret)
				return ret;
		}
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = MACHO_SER_DICT,
			.count = len,
			.first_child = first,
		};
		break;
	}
	case MACHO_IO_SERIALIZE_ARRAY:
	case MACHO_IO_SERIALIZE_SET: {
		u32 *items __free(kfree) = NULL;
		u32 first = 0;

		if (len > SURFACE_SER_MAX_CHILDREN)
			return -EOPNOTSUPP;
		if (len) {
			items = kmalloc_array(len, sizeof(*items), GFP_KERNEL);
			if (!items)
				return -ENOMEM;
			__set_bit(idx, ctx->in_progress);
			for (u32 i = 0; i < len; i++) {
				ret = surface_ser_parse_node(ctx, i + 1 == len,
							     depth + 1,
							     &items[i]);
				if (ret)
					return ret;
			}
			__clear_bit(idx, ctx->in_progress);
			ret = surface_ser_append_children(tree, items, len,
							  &first);
			if (ret)
				return ret;
		}
		tree->nodes[idx] = (struct macho_surface_ser_node) {
			.kind = type == MACHO_IO_SERIALIZE_ARRAY ?
				MACHO_SER_ARRAY : MACHO_SER_SET,
			.count = len,
			.first_child = first,
		};
		break;
	}
	default:
		return -EINVAL;
	}

	*out_idx = idx;
	return 0;
}

int macho_surface_ser_parse(const void *data, size_t len,
			    struct macho_surface_ser_tree *tree)
{
	u32 *obj_tags __free(kfree) = NULL;
	unsigned long *in_progress __free(kfree) = NULL;
	struct surface_ser_parse_ctx ctx;
	u32 magic;
	int ret;

	if (!tree)
		return -EINVAL;
	memset(tree, 0, sizeof(*tree));
	if (!data || len < 2 * sizeof(u32) || len % sizeof(u32))
		return -EINVAL;

	obj_tags = kmalloc_array(SURFACE_SER_MAX_NODES, sizeof(*obj_tags),
				 GFP_KERNEL);
	in_progress = bitmap_zalloc(SURFACE_SER_MAX_NODES, GFP_KERNEL);
	if (!obj_tags || !in_progress)
		return -ENOMEM;

	ctx = (struct surface_ser_parse_ctx) {
		.input = { .next = data, .remaining = len },
		.tree = tree,
		.obj_tags = obj_tags,
		.in_progress = in_progress,
	};

	if (surface_read_word(&ctx.input, &magic) ||
	    magic != MACHO_IO_SERIALIZE_MAGIC)
		return -EINVAL;

	ret = surface_ser_parse_node(&ctx, true, 0, &tree->root);
	if (!ret && ctx.input.remaining)
		ret = -EINVAL;
	if (ret)
		macho_surface_ser_free(tree);
	return ret;
}

struct surface_emit_buf {
	u8 *data;
	size_t len;
	size_t cap;
};

static int surface_emit_bytes(struct surface_emit_buf *b, const void *src,
			      size_t len)
{
	size_t aligned = ALIGN(len, sizeof(u32));

	if (aligned > SURFACE_SER_MAX_EMIT_BYTES ||
	    b->len > SURFACE_SER_MAX_EMIT_BYTES - aligned)
		return -ENOSPC;
	if (b->len + aligned > b->cap) {
		size_t new_cap = max_t(size_t, 64, b->cap);
		u8 *n;

		while (new_cap < b->len + aligned)
			new_cap = min_t(size_t, new_cap * 2,
					SURFACE_SER_MAX_EMIT_BYTES);
		n = krealloc(b->data, new_cap, GFP_KERNEL);
		if (!n)
			return -ENOMEM;
		b->data = n;
		b->cap = new_cap;
	}
	memset(b->data + b->len, 0, aligned);
	if (len && src)
		memcpy(b->data + b->len, src, len);
	b->len += aligned;
	return 0;
}

static int surface_emit_word(struct surface_emit_buf *b, u32 word)
{
	__le32 le = cpu_to_le32(word);

	return surface_emit_bytes(b, &le, sizeof(le));
}

static int surface_emit_node(const struct macho_surface_ser_tree *tree,
			     u32 idx, bool is_last, unsigned int depth,
			     struct surface_emit_buf *b)
{
	const struct macho_surface_ser_node *n;
	u32 end = is_last ? MACHO_IO_SERIALIZE_END : 0;
	int ret;

	if (idx >= tree->node_count || depth > SURFACE_SER_MAX_DEPTH)
		return -EINVAL;
	n = &tree->nodes[idx];

	switch (n->kind) {
	case MACHO_SER_SYMBOL: {
		size_t slen = n->count;
		size_t aligned = ALIGN(slen + 1, sizeof(u32));
		u32 hdr = end | MACHO_IO_SERIALIZE_SYMBOL | (u32)(slen + 1);

		ret = surface_emit_word(b, hdr);
		if (ret)
			return ret;
		ret = surface_emit_bytes(b, NULL, aligned);
		if (ret)
			return ret;
		if (slen)
			memcpy(b->data + b->len - aligned, n->bytes, slen);
		return 0;
	}
	case MACHO_SER_STRING:
		ret = surface_emit_word(b, end | MACHO_IO_SERIALIZE_STRING | n->count);
		if (ret)
			return ret;
		return n->count ? surface_emit_bytes(b, n->bytes, n->count) : 0;
	case MACHO_SER_DATA:
		ret = surface_emit_word(b, end | MACHO_IO_SERIALIZE_DATA | n->count);
		if (ret)
			return ret;
		return n->count ? surface_emit_bytes(b, n->bytes, n->count) : 0;
	case MACHO_SER_NUMBER: {
		__le64 raw = cpu_to_le64(n->num_raw);

		ret = surface_emit_word(b, end | MACHO_IO_SERIALIZE_NUMBER | n->num_bits);
		if (ret)
			return ret;
		return surface_emit_bytes(b, &raw, sizeof(raw));
	}
	case MACHO_SER_BOOL:
		return surface_emit_word(b, end | MACHO_IO_SERIALIZE_BOOLEAN |
					    (n->num_raw ? 1U : 0U));
	case MACHO_SER_DICT:
		ret = surface_emit_word(b, end | MACHO_IO_SERIALIZE_DICTIONARY | n->count);
		if (ret)
			return ret;
		for (u32 i = 0; i < n->count; i++) {
			u32 k_idx = tree->children[n->first_child + 2 * i];
			u32 v_idx = tree->children[n->first_child + 2 * i + 1];
			const struct macho_surface_ser_node *kn = &tree->nodes[k_idx];
			size_t klen = kn->kind == MACHO_SER_STRING ?
				      strnlen((const char *)kn->bytes, kn->count) :
				      kn->count;
			size_t aligned = ALIGN(klen + 1, sizeof(u32));

			ret = surface_emit_word(b, MACHO_IO_SERIALIZE_SYMBOL |
						   (u32)(klen + 1));
			if (ret)
				return ret;
			ret = surface_emit_bytes(b, NULL, aligned);
			if (ret)
				return ret;
			if (klen)
				memcpy(b->data + b->len - aligned, kn->bytes, klen);

			ret = surface_emit_node(tree, v_idx, i + 1 == n->count,
						depth + 1, b);
			if (ret)
				return ret;
		}
		return 0;
	case MACHO_SER_ARRAY:
	case MACHO_SER_SET: {
		u32 tag = n->kind == MACHO_SER_ARRAY ?
			  MACHO_IO_SERIALIZE_ARRAY : MACHO_IO_SERIALIZE_SET;

		ret = surface_emit_word(b, end | tag | n->count);
		if (ret)
			return ret;
		for (u32 i = 0; i < n->count; i++) {
			u32 c_idx = tree->children[n->first_child + i];

			ret = surface_emit_node(tree, c_idx, i + 1 == n->count,
						depth + 1, b);
			if (ret)
				return ret;
		}
		return 0;
	}
	default:
		return -EINVAL;
	}
}

int macho_surface_ser_emit_fragment(const struct macho_surface_ser_tree *tree,
				    u32 node_idx, u8 **out_bytes,
				    size_t *out_len)
{
	struct surface_emit_buf b = {};
	int ret;

	ret = surface_emit_node(tree, node_idx, false, 0, &b);
	if (ret) {
		kfree(b.data);
		return ret;
	}
	*out_bytes = b.data;
	*out_len = b.len;
	return 0;
}

static int surface_node_to_int(const struct macho_surface_ser_node *n, s64 *out)
{
	s64 val;

	if (n->kind != MACHO_SER_NUMBER)
		return -EINVAL;
	if (n->num_bits != 8 && n->num_bits != 16 &&
	    n->num_bits != 32 && n->num_bits != 64)
		return -EINVAL;
	val = (s64)n->num_raw;
	if (sign_extend64(val, n->num_bits - 1) != val)
		return -EINVAL;
	*out = val;
	return 0;
}

static int surface_match_key(const struct macho_surface_ser_node *kn,
			     const char * const *table, unsigned int table_len)
{
	size_t klen;

	if (kn->kind == MACHO_SER_SYMBOL) {
		klen = kn->count;
	} else if (kn->kind == MACHO_SER_STRING) {
		klen = strnlen((const char *)kn->bytes, kn->count);
		if (klen != kn->count && klen + 1 != kn->count)
			return -EINVAL;
	} else {
		return -EINVAL;
	}

	for (unsigned int i = 0; i < table_len; i++) {
		const char *name = table[i];

		if (klen == strlen(name) && !memcmp(kn->bytes, name, klen))
			return (int)i;
	}
	return -EOPNOTSUPP;
}

static const char * const surface_plane_component_names[] = {
	"IOSurfacePlaneComponentBitDepths",
	"IOSurfacePlaneComponentBitOffsets",
	"IOSurfacePlaneComponentNames",
	"IOSurfacePlaneComponentTypes",
	"IOSurfacePlaneComponentRanges",
};

static int surface_extract_key(const struct macho_surface_ser_node *kn,
			       const char **out_key, size_t *out_len)
{
	size_t klen;

	if (kn->kind == MACHO_SER_SYMBOL) {
		klen = kn->count;
	} else if (kn->kind == MACHO_SER_STRING) {
		klen = strnlen((const char *)kn->bytes, kn->count);
		if (klen != kn->count && klen + 1 != kn->count)
			return -EINVAL;
	} else {
		return -EINVAL;
	}
	if (!klen || klen > MACHO_SURFACE_MAX_VALUE_KEY_LEN ||
	    memchr(kn->bytes, '\0', klen))
		return -EINVAL;
	*out_key = (const char *)kn->bytes;
	*out_len = klen;
	return 0;
}

static int surface_ext_store_prop(struct macho_surface_ext_layout *ext,
				  const struct macho_surface_ser_tree *tree,
				  u32 k_idx, u32 v_idx)
{
	const char *key;
	size_t key_len, frag_len = 0;
	u8 *frag = NULL;
	char *key_dup;
	int ret;

	ret = surface_extract_key(&tree->nodes[k_idx], &key, &key_len);
	if (ret)
		return ret;
	ret = macho_surface_ser_emit_fragment(tree, v_idx, &frag, &frag_len);
	if (ret)
		return ret;

	for (u32 i = 0; i < ext->init_prop_count; i++) {
		struct macho_surface_init_prop *p = &ext->init_props[i];

		if (p->key_len == key_len && !memcmp(p->key, key, key_len)) {
			kfree(p->obj_bytes);
			p->obj_bytes = frag;
			p->obj_len = frag_len;
			return 0;
		}
	}

	if (ext->init_prop_count >= MACHO_SURFACE_MAX_VALUES) {
		kfree(frag);
		return -ENOSPC;
	}
	if (ext->init_prop_count == ext->init_prop_cap) {
		u32 new_cap = min_t(u32, max(8U, ext->init_prop_cap * 2U),
				    MACHO_SURFACE_MAX_VALUES);
		struct macho_surface_init_prop *arr;

		arr = krealloc_array(ext->init_props, new_cap, sizeof(*arr),
				     GFP_KERNEL);
		if (!arr) {
			kfree(frag);
			return -ENOMEM;
		}
		ext->init_props = arr;
		ext->init_prop_cap = new_cap;
	}
	key_dup = kmemdup_nul(key, key_len, GFP_KERNEL);
	if (!key_dup) {
		kfree(frag);
		return -ENOMEM;
	}
	ext->init_props[ext->init_prop_count++] = (struct macho_surface_init_prop) {
		.key = key_dup,
		.key_len = key_len,
		.obj_bytes = frag,
		.obj_len = frag_len,
	};
	return 0;
}

static int surface_parse_planes(const struct macho_surface_ser_tree *tree,
				const struct macho_surface_ser_node *arr,
				s64 top_width, s64 top_height,
				s64 top_bpe, bool has_top_bpe,
				u32 row_align,
				struct macho_surface_ext_layout *ext,
				u64 *out_min_alloc)
{
	u64 running_end = 0;

	if (arr->kind != MACHO_SER_ARRAY)
		return -EINVAL;
	if (!arr->count)
		return -EINVAL;
	if (arr->count > MACHO_SURFACE_MAX_PLANES)
		return -EOPNOTSUPP;

	for (u32 p = 0; p < arr->count; p++) {
		u32 dict_idx = tree->children[arr->first_child + p];
		const struct macho_surface_ser_node *dn = &tree->nodes[dict_idx];
		s64 pvals[PLANE_PROPERTY_COUNT] = {
			[PLANE_WIDTH] = top_width,
			[PLANE_HEIGHT] = top_height,
			[PLANE_BYTES_PER_ELEMENT] = has_top_bpe ? top_bpe : 0,
			[PLANE_ELEMENT_WIDTH] = 1,
			[PLANE_ELEMENT_HEIGHT] = 1,
		};
		unsigned long pseen = 0, cseen = 0;
		u64 elem_cols, elem_rows, min_row, bpr, min_sz, psz, poff, pbase;
		u64 vis_end, pend;

		if (dn->kind != MACHO_SER_DICT)
			return -EINVAL;

		for (u32 j = 0; j < dn->count; j++) {
			u32 k_idx = tree->children[dn->first_child + 2 * j];
			u32 v_idx = tree->children[dn->first_child + 2 * j + 1];
			int prop = surface_match_key(&tree->nodes[k_idx],
						     surface_plane_property_names,
						     PLANE_PROPERTY_COUNT);
			int ret;

			if (prop == -EOPNOTSUPP) {
				int cprop = surface_match_key(
					&tree->nodes[k_idx],
					surface_plane_component_names,
					ARRAY_SIZE(surface_plane_component_names));

				if (cprop < 0)
					return cprop;
				if (cseen & BIT(cprop))
					return -EINVAL;
				if (tree->nodes[v_idx].kind != MACHO_SER_ARRAY)
					return -EINVAL;
				cseen |= BIT(cprop);
				continue;
			}
			if (prop < 0)
				return prop;
			if (pseen & BIT(prop))
				return -EINVAL;
			pseen |= BIT(prop);

			ret = surface_node_to_int(&tree->nodes[v_idx],
						  &pvals[prop]);
			if (ret)
				return ret;
		}

		if (pvals[PLANE_WIDTH] <= 0 || pvals[PLANE_HEIGHT] <= 0 ||
		    pvals[PLANE_BYTES_PER_ELEMENT] <= 0 ||
		    pvals[PLANE_ELEMENT_WIDTH] <= 0 ||
		    pvals[PLANE_ELEMENT_HEIGHT] <= 0 ||
		    pvals[PLANE_BASE] < 0 ||
		    pvals[PLANE_EXT_LEFT] < 0 || pvals[PLANE_EXT_RIGHT] < 0 ||
		    pvals[PLANE_EXT_TOP] < 0 || pvals[PLANE_EXT_BOTTOM] < 0)
			return -EINVAL;
		if (pvals[PLANE_WIDTH] > S32_MAX ||
		    pvals[PLANE_HEIGHT] > S32_MAX ||
		    pvals[PLANE_BYTES_PER_ELEMENT] > U16_MAX ||
		    pvals[PLANE_ELEMENT_WIDTH] > U8_MAX ||
		    pvals[PLANE_ELEMENT_HEIGHT] > U8_MAX)
			return -EOVERFLOW;

		elem_cols = DIV_ROUND_UP_ULL((u64)pvals[PLANE_WIDTH],
					     (u64)pvals[PLANE_ELEMENT_WIDTH]);
		elem_rows = DIV_ROUND_UP_ULL((u64)pvals[PLANE_HEIGHT],
					     (u64)pvals[PLANE_ELEMENT_HEIGHT]);

		if (check_mul_overflow(elem_cols,
				       (u64)pvals[PLANE_BYTES_PER_ELEMENT],
				       &min_row) || min_row > S32_MAX)
			return -EOVERFLOW;

		if (pseen & BIT(PLANE_BYTES_PER_ROW)) {
			if (pvals[PLANE_BYTES_PER_ROW] < (s64)min_row)
				return -EINVAL;
			bpr = (u64)pvals[PLANE_BYTES_PER_ROW];
		} else {
			bpr = ALIGN(min_row, row_align);
		}
		if (bpr > S32_MAX ||
		    check_mul_overflow(bpr, elem_rows, &min_sz) ||
		    min_sz > S32_MAX)
			return -EOVERFLOW;

		if (pseen & BIT(PLANE_SIZE)) {
			if (pvals[PLANE_SIZE] < (s64)min_sz)
				return -EINVAL;
			psz = (u64)pvals[PLANE_SIZE];
		} else {
			psz = min_sz;
		}
		if (psz > S32_MAX)
			return -EOVERFLOW;

		if (pseen & BIT(PLANE_OFFSET)) {
			if (pvals[PLANE_OFFSET] < 0)
				return -EINVAL;
			poff = (u64)pvals[PLANE_OFFSET];
		} else if (pseen & BIT(PLANE_BASE)) {
			poff = (u64)pvals[PLANE_BASE];
		} else {
			poff = ALIGN(running_end, SURFACE_ROW_ALIGNMENT);
		}
		pbase = (pseen & BIT(PLANE_BASE)) ? (u64)pvals[PLANE_BASE] : poff;
		if (pbase > poff)
			return -EINVAL;
		if (poff > S32_MAX ||
		    check_add_overflow(poff, min_sz, &vis_end) ||
		    vis_end > S32_MAX ||
		    check_add_overflow(pbase, psz, &pend) ||
		    pend > S32_MAX)
			return -EOVERFLOW;
		if (vis_end > pend)
			return -EINVAL;

		running_end = max(running_end, pend);
		ext->planes[p] = (struct macho_surface_plane) {
			.width = (u32)pvals[PLANE_WIDTH],
			.height = (u32)pvals[PLANE_HEIGHT],
			.bytes_per_element = (u32)pvals[PLANE_BYTES_PER_ELEMENT],
			.bytes_per_row = (u32)bpr,
			.offset = (u32)poff,
			.size = (u32)psz,
			.element_width = (u8)pvals[PLANE_ELEMENT_WIDTH],
			.element_height = (u8)pvals[PLANE_ELEMENT_HEIGHT],
		};
	}

	ext->plane_count = arr->count;
	*out_min_alloc = running_end;
	return 0;
}

void macho_surface_ext_layout_free(struct macho_surface_ext_layout *ext)
{
	if (!ext)
		return;
	for (u32 i = 0; i < ext->init_prop_count; i++) {
		kfree(ext->init_props[i].key);
		kfree(ext->init_props[i].obj_bytes);
	}
	kfree(ext->init_props);
	ext->init_props = NULL;
	ext->init_prop_count = 0;
	ext->init_prop_cap = 0;
}

int macho_surface_parse_ext_layout(const void *data, size_t len,
				   struct macho_surface_ext_layout *ext)
{
	struct macho_surface_ser_tree tree = {};
	const struct macho_surface_ser_node *root;
	s64 values[SURFACE_PROPERTY_COUNT] = {
		[SURFACE_ELEMENT_WIDTH] = 1,
		[SURFACE_ELEMENT_HEIGHT] = 1,
		[SURFACE_PIXEL_SIZE_CASTING_ALLOWED] = 1,
		[SURFACE_ROW_ALIGNMENT_PROP] = SURFACE_ROW_ALIGNMENT,
	};
	u64 seen = 0;
	u32 planes_node_idx = 0;
	u32 row_align = SURFACE_ROW_ALIGNMENT;
	s64 width, height, bpe, elem_w, elem_h, pixel_format, cache_mode;
	u64 bytes_per_row, alloc_size, min_row, min_size;
	int ret;

	if (!data || !ext)
		return -EINVAL;
	memset(ext, 0, sizeof(*ext));

	ret = macho_surface_ser_parse(data, len, &tree);
	if (ret)
		return ret;

	root = &tree.nodes[tree.root];
	if (root->kind != MACHO_SER_DICT) {
		ret = -EINVAL;
		goto out_free;
	}

	for (u32 i = 0; i < root->count; i++) {
		u32 k_idx = tree.children[root->first_child + 2 * i];
		u32 v_idx = tree.children[root->first_child + 2 * i + 1];
		const struct macho_surface_ser_node *vn = &tree.nodes[v_idx];
		int prop;

		if (tree.nodes[k_idx].kind != MACHO_SER_SYMBOL &&
		    tree.nodes[k_idx].kind != MACHO_SER_STRING) {
			ret = -EINVAL;
			goto out_free;
		}
		prop = surface_match_key(&tree.nodes[k_idx],
					 surface_property_names,
					 SURFACE_PROPERTY_COUNT);
		if (prop == -EOPNOTSUPP) {
			ret = surface_ext_store_prop(ext, &tree, k_idx, v_idx);
			if (ret)
				goto out_free;
			continue;
		}
		if (prop < 0) {
			ret = prop;
			goto out_free;
		}
		if (seen & BIT_ULL(prop)) {
			ret = -EINVAL;
			goto out_free;
		}
		seen |= BIT_ULL(prop);

		switch (prop) {
		case SURFACE_NAME: {
			size_t raw_len, nlen;

			if (vn->kind == MACHO_SER_STRING) {
				raw_len = strnlen((const char *)vn->bytes,
						  vn->count);
			} else if (vn->kind == MACHO_SER_SYMBOL) {
				raw_len = vn->count;
			} else {
				ret = -EINVAL;
				goto out_free;
			}
			nlen = min_t(size_t, raw_len,
				     sizeof(ext->base.name) - 1);
			if (nlen)
				memcpy(ext->base.name, vn->bytes, nlen);
			ext->base.name[nlen] = '\0';
			ret = surface_ext_store_prop(ext, &tree, k_idx, v_idx);
			if (ret)
				goto out_free;
			break;
		}
		case SURFACE_PIXEL_SIZE_CASTING_ALLOWED:
		case SURFACE_IS_DISPLAYABLE:
			if (vn->kind != MACHO_SER_BOOL) {
				ret = -EINVAL;
				goto out_free;
			}
			values[prop] = (s64)vn->num_raw;
			break;
		case SURFACE_IS_GLOBAL:
			if (vn->kind == MACHO_SER_BOOL) {
				values[prop] = (s64)vn->num_raw;
			} else {
				ret = surface_node_to_int(vn, &values[prop]);
				if (ret)
					goto out_free;
			}
			break;
		case SURFACE_PLANE_INFO:
			if (vn->kind != MACHO_SER_ARRAY) {
				ret = -EINVAL;
				goto out_free;
			}
			planes_node_idx = v_idx;
			break;
		case SURFACE_COLOR_SPACE:
			ret = surface_ext_store_prop(ext, &tree, k_idx, v_idx);
			if (ret)
				goto out_free;
			break;
		case SURFACE_SUBSAMPLING:
			if (vn->kind == MACHO_SER_STRING ||
			    vn->kind == MACHO_SER_SYMBOL) {
				values[prop] = 0;
			} else {
				ret = surface_node_to_int(vn, &values[prop]);
				if (ret)
					goto out_free;
			}
			ret = surface_ext_store_prop(ext, &tree, k_idx, v_idx);
			if (ret)
				goto out_free;
			break;
		case SURFACE_MEMORY_REGION:
			if (vn->kind == MACHO_SER_STRING ||
			    vn->kind == MACHO_SER_SYMBOL) {
				values[prop] = 0;
			} else {
				ret = surface_node_to_int(vn, &values[prop]);
				if (ret)
					goto out_free;
			}
			break;
		default:
			ret = surface_node_to_int(vn, &values[prop]);
			if (ret)
				goto out_free;
			break;
		}
	}

	if ((seen & SURFACE_BASE_REQUIRED_PROPERTIES) !=
	    SURFACE_BASE_REQUIRED_PROPERTIES) {
		ret = -EINVAL;
		goto out_free;
	}
	if (!(seen & BIT_ULL(SURFACE_PLANE_INFO)) &&
	    (seen & SURFACE_NONPLANAR_REQUIRED_PROPERTIES) !=
	    SURFACE_NONPLANAR_REQUIRED_PROPERTIES) {
		ret = -EINVAL;
		goto out_free;
	}

	width = values[SURFACE_WIDTH];
	height = values[SURFACE_HEIGHT];
	pixel_format = values[SURFACE_PIXEL_FORMAT];
	cache_mode = values[SURFACE_CACHE_MODE];
	elem_w = values[SURFACE_ELEMENT_WIDTH];
	elem_h = values[SURFACE_ELEMENT_HEIGHT];

	if (width <= 0 || height <= 0 || elem_w <= 0 || elem_h <= 0 ||
	    pixel_format < S32_MIN || pixel_format > U32_MAX ||
	    values[SURFACE_OFFSET] < 0 ||
	    values[SURFACE_PURGEABILITY] < 0 ||
	    values[SURFACE_PURGEABILITY] > MACHO_SURFACE_PURGEABLE_KEEP_CURRENT ||
	    values[SURFACE_ROW_ALIGNMENT_PROP] <= 0) {
		ret = -EINVAL;
		goto out_free;
	}
	if (width > S32_MAX || height > S32_MAX ||
	    elem_w > U8_MAX || elem_h > U8_MAX ||
	    values[SURFACE_OFFSET] > S32_MAX ||
	    values[SURFACE_ROW_ALIGNMENT_PROP] > SZ_1M) {
		ret = -EOVERFLOW;
		goto out_free;
	}
	if (cache_mode < 0) {
		ret = -EINVAL;
		goto out_free;
	}
	if (cache_mode > MACHO_SURFACE_CACHE_MODE_MAX) {
		ret = -EOPNOTSUPP;
		goto out_free;
	}
	row_align = max_t(u32, 1U, (u32)values[SURFACE_ROW_ALIGNMENT_PROP]);

	if (seen & BIT_ULL(SURFACE_PLANE_INFO)) {
		bool has_top_bpe = (seen & BIT_ULL(SURFACE_BYTES_PER_ELEMENT)) != 0;

		if (has_top_bpe &&
		    (values[SURFACE_BYTES_PER_ELEMENT] <= 0 ||
		     values[SURFACE_BYTES_PER_ELEMENT] > U16_MAX)) {
			ret = values[SURFACE_BYTES_PER_ELEMENT] <= 0 ?
			      -EINVAL : -EOVERFLOW;
			goto out_free;
		}
		ret = surface_parse_planes(&tree, &tree.nodes[planes_node_idx],
					   width, height,
					   values[SURFACE_BYTES_PER_ELEMENT],
					   has_top_bpe, row_align, ext,
					   &min_size);
		if (ret)
			goto out_free;

		bpe = has_top_bpe ? values[SURFACE_BYTES_PER_ELEMENT] :
				    ext->planes[0].bytes_per_element;
		bytes_per_row = (seen & BIT_ULL(SURFACE_BYTES_PER_ROW)) ?
				(u64)values[SURFACE_BYTES_PER_ROW] :
				ext->planes[0].bytes_per_row;
		if ((seen & BIT_ULL(SURFACE_BYTES_PER_ROW)) &&
		    (values[SURFACE_BYTES_PER_ROW] <= 0 ||
		     values[SURFACE_BYTES_PER_ROW] > S32_MAX)) {
			ret = values[SURFACE_BYTES_PER_ROW] <= 0 ?
			      -EINVAL : -EOVERFLOW;
			goto out_free;
		}
		if (!(seen & BIT_ULL(SURFACE_ELEMENT_WIDTH)))
			elem_w = ext->planes[0].element_width;
		if (!(seen & BIT_ULL(SURFACE_ELEMENT_HEIGHT)))
			elem_h = ext->planes[0].element_height;
	} else {
		u64 elem_cols = DIV_ROUND_UP_ULL((u64)width, (u64)elem_w);
		u64 elem_rows = DIV_ROUND_UP_ULL((u64)height, (u64)elem_h);

		bpe = values[SURFACE_BYTES_PER_ELEMENT];
		if (bpe <= 0) {
			ret = -EINVAL;
			goto out_free;
		}
		if (bpe > U16_MAX) {
			ret = -EOVERFLOW;
			goto out_free;
		}
		if (check_mul_overflow(elem_cols, (u64)bpe, &min_row) ||
		    min_row > S32_MAX) {
			ret = -EOVERFLOW;
			goto out_free;
		}
		if (seen & BIT_ULL(SURFACE_BYTES_PER_ROW)) {
			if (values[SURFACE_BYTES_PER_ROW] < (s64)min_row) {
				ret = -EINVAL;
				goto out_free;
			}
			bytes_per_row = (u64)values[SURFACE_BYTES_PER_ROW];
		} else {
			bytes_per_row = ALIGN(min_row, row_align);
		}
		if (bytes_per_row > S32_MAX ||
		    check_mul_overflow(bytes_per_row, elem_rows, &min_size) ||
		    min_size > S32_MAX) {
			ret = -EOVERFLOW;
			goto out_free;
		}
	}

	if (values[SURFACE_OFFSET]) {
		if (check_add_overflow(min_size, (u64)values[SURFACE_OFFSET],
				       &min_size) || min_size > S32_MAX) {
			ret = -EOVERFLOW;
			goto out_free;
		}
	}
	if (seen & BIT_ULL(SURFACE_ALLOC_SIZE)) {
		if (values[SURFACE_ALLOC_SIZE] < (s64)min_size) {
			ret = -EINVAL;
			goto out_free;
		}
		alloc_size = (u64)values[SURFACE_ALLOC_SIZE];
	} else {
		alloc_size = min_size;
	}
	if (alloc_size > S32_MAX) {
		ret = -EOVERFLOW;
		goto out_free;
	}

	ext->base.width = width;
	ext->base.height = height;
	ext->base.bytes_per_row = bytes_per_row;
	ext->base.alloc_size = alloc_size;
	ext->base.bytes_per_element = (u16)bpe;
	ext->base.pixel_format = (u32)pixel_format;
	ext->base.element_width = (u8)elem_w;
	ext->base.element_height = (u8)elem_h;
	ext->base.pixel_casting_allowed = values[SURFACE_PIXEL_SIZE_CASTING_ALLOWED];
	ext->base.displayable = values[SURFACE_IS_DISPLAYABLE];
	ext->cache_mode = (u32)cache_mode;
	ext->subsampling = (u32)max_t(s64, 0, values[SURFACE_SUBSAMPLING]);
	ext->purgeability = values[SURFACE_PURGEABILITY] ==
			    MACHO_SURFACE_PURGEABLE_KEEP_CURRENT ?
			    MACHO_SURFACE_PURGEABLE_NONVOLATILE :
			    (u32)values[SURFACE_PURGEABILITY];
	ext->base_offset = (u32)values[SURFACE_OFFSET];

out_free:
	if (ret)
		macho_surface_ext_layout_free(ext);
	macho_surface_ser_free(&tree);
	return ret;
}

int macho_surface_parse_layout(const void *data, size_t len,
			       struct macho_surface_layout *layout)
{
	struct macho_surface_ext_layout ext;
	int ret;

	if (!layout)
		return -EINVAL;
	ret = macho_surface_parse_ext_layout(data, len, &ext);
	if (ret)
		return ret;
	*layout = ext.base;
	macho_surface_ext_layout_free(&ext);
	return 0;
}
