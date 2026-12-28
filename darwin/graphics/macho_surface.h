/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_GRAPHICS_MACHO_SURFACE_H
#define _DARWIN_GRAPHICS_MACHO_SURFACE_H

#include <linux/build_bug.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include <linux/types.h>

struct macho_io_async;

/* Serialized by the connection's IPC namespace lock. */
int macho_surface_comm_page(struct macho_surface_client *client, u64 *address);
int macho_surface_notifier_register(struct macho_surface_client *client,
				    const struct macho_io_async *async, const u64 *input);
void macho_surface_notifier_invalidate(struct macho_surface_client *client, u64 context);

/*
 * Nonindexed IOCFSerialize / OSSerializeBinary tokens.
 */
#define MACHO_IO_SERIALIZE_MAGIC	0x000000d3U
#define MACHO_IO_SERIALIZE_DICTIONARY	0x01000000U
#define MACHO_IO_SERIALIZE_ARRAY	0x02000000U
#define MACHO_IO_SERIALIZE_SET		0x03000000U
#define MACHO_IO_SERIALIZE_NUMBER	0x04000000U
#define MACHO_IO_SERIALIZE_SYMBOL	0x08000000U
#define MACHO_IO_SERIALIZE_STRING	0x09000000U
#define MACHO_IO_SERIALIZE_DATA		0x0a000000U
#define MACHO_IO_SERIALIZE_BOOLEAN	0x0b000000U
#define MACHO_IO_SERIALIZE_OBJECT	0x0c000000U
#define MACHO_IO_SERIALIZE_TYPE_MASK	0x7f000000U
#define MACHO_IO_SERIALIZE_LENGTH_MASK	0x00ffffffU
#define MACHO_IO_SERIALIZE_END		0x80000000U

#define MACHO_SURFACE_MAX_PLANES	20U
#define MACHO_SURFACE_CACHE_MODE_MAX	0x700U
#define MACHO_SURFACE_MAX_VALUES	128U
#define MACHO_SURFACE_MAX_VALUE_KEY_LEN	256U

/*
 * Shared read-only metadata page offsets observed by IOSurface.framework.
 */
#define MACHO_SURFACE_META_SEED_OFFSET		0x0cU
#define MACHO_SURFACE_META_USE_COUNT_OFFSET	0x18U
#define MACHO_SURFACE_META_VALUES_GEN_OFFSET	0x20U
#define MACHO_SURFACE_META_VALUES_SIZE_OFFSET	0x28U
#define MACHO_SURFACE_META_PIXEL_CAST_OFFSET	0x2cU

/*
 * IOSurface purgeability states (<IOSurface/IOSurfaceTypes.h>).
 */
enum macho_surface_purgeable_state {
	MACHO_SURFACE_PURGEABLE_NONVOLATILE	= 0,
	MACHO_SURFACE_PURGEABLE_VOLATILE	= 1,
	MACHO_SURFACE_PURGEABLE_EMPTY		= 2,
	MACHO_SURFACE_PURGEABLE_KEEP_CURRENT	= 3,
};

struct macho_surface_plane {
	u32 width;
	u32 height;
	u32 bytes_per_element;
	u32 bytes_per_row;
	u32 offset;
	u32 size;
	u8 element_width;
	u8 element_height;
};

struct macho_surface_init_prop {
	char *key;
	size_t key_len;
	u8 *obj_bytes;
	size_t obj_len;
};

struct macho_surface_ext_layout {
	struct macho_surface_layout base;
	u32 plane_count;
	u32 cache_mode;
	u32 subsampling;
	u32 purgeability;
	u32 base_offset;
	struct macho_surface_plane planes[MACHO_SURFACE_MAX_PLANES];
	struct macho_surface_init_prop *init_props;
	u32 init_prop_count;
	u32 init_prop_cap;
};

/*
 * Per-plane descriptor inside the 0xc68-byte x86_64 IOSurfaceCreate /
 * IOSurfaceLookup output record (starting at offset 0x88, 20 entries).
 */
struct macho_io_surface_plane_wire {
	u64 width;
	u64 height;
	u64 plane_base;
	u64 offset;
	u64 bytes_per_row;
	u64 size;
	u16 bytes_per_element;
	u8 element_width;
	u8 element_height;
	u8 reserved[0x64];
} __packed;

static_assert(sizeof(struct macho_io_surface_plane_wire) == 0x98);

#define MACHO_IO_SURFACE_RESULT_SIZE			0xc68U
#define MACHO_IO_SURFACE_RESULT_OFFSET_FIELD		0x40U
#define MACHO_IO_SURFACE_RESULT_PLANE_COUNT_OFFSET	0x58U
#define MACHO_IO_SURFACE_RESULT_BPE_OFFSET		0x60U
#define MACHO_IO_SURFACE_RESULT_ELEM_W_OFFSET		0x62U
#define MACHO_IO_SURFACE_RESULT_ELEM_H_OFFSET		0x63U
#define MACHO_IO_SURFACE_RESULT_CACHE_MODE_OFFSET	0x64U
#define MACHO_IO_SURFACE_RESULT_SUBSAMPLING_OFFSET	0x6cU
#define MACHO_IO_SURFACE_RESULT_PROHIBIT_USE_COUNT_OFF	0x6dU
#define MACHO_IO_SURFACE_RESULT_PLANES_OFFSET		0x88U

static_assert(MACHO_IO_SURFACE_RESULT_PLANES_OFFSET +
	      MACHO_SURFACE_MAX_PLANES * sizeof(struct macho_io_surface_plane_wire) ==
	      MACHO_IO_SURFACE_RESULT_SIZE);

/*
 * Bounded OSSerializeBinary AST shared between layout parsing and dynamic
 * per-surface property storage (resolving kOSSerializeObject references).
 */
enum macho_surface_ser_kind {
	MACHO_SER_DICT = 1,
	MACHO_SER_ARRAY,
	MACHO_SER_SET,
	MACHO_SER_NUMBER,
	MACHO_SER_SYMBOL,
	MACHO_SER_STRING,
	MACHO_SER_DATA,
	MACHO_SER_BOOL,
};

struct macho_surface_ser_node {
	u8 kind;
	u8 num_bits;
	u32 count;		/* entry count (dict pairs or array/set items) or byte len */
	u32 first_child;	/* index into tree->children[] (2*count for dict) */
	u64 num_raw;
	const u8 *bytes;	/* points into input buffer */
};

struct macho_surface_ser_tree {
	struct macho_surface_ser_node *nodes;
	u32 *children;
	u32 node_count;
	u32 node_cap;
	u32 child_count;
	u32 child_cap;
	u32 root;
};

int macho_surface_ser_parse(const void *data, size_t len,
			    struct macho_surface_ser_tree *tree);
void macho_surface_ser_free(struct macho_surface_ser_tree *tree);
int macho_surface_ser_emit_fragment(const struct macho_surface_ser_tree *tree,
				    u32 node_idx, u8 **out_bytes,
				    size_t *out_len);

/*
 * Multi-plane layout parsing, creation, and 0xc68 output population.
 */
int macho_surface_parse_ext_layout(const void *data, size_t len,
				   struct macho_surface_ext_layout *ext);
void macho_surface_ext_layout_free(struct macho_surface_ext_layout *ext);
int macho_surface_create_ext(struct macho_surface_client *client,
			     const struct macho_surface_ext_layout *ext,
			     struct macho_surface_mapping *mapping);
void macho_surface_fill_create_output(const struct macho_surface_backing *backing,
				      const struct macho_surface_mapping *mapping,
				      void *result_buf, size_t result_len);

/*
 * Global lookup & per-surface dynamic property / purgeability helpers for
 * IOSurfaceRootUserClient selectors:
 *   - Selector 4  (s_lookup_surface):  macho_surface_lookup_by_id + macho_surface_import
 *   - Selector 9  (s_set_value):       macho_surface_set_value (payload = in + 12, len - 12; 4B gen out)
 *   - Selector 10 (s_copy_value):      macho_surface_copy_value / macho_surface_copy_value_wire
 *   - Selector 11 (s_remove_value):    macho_surface_remove_value (key = in + 12; 4B gen out)
 *   - Selector 17 / 20 (s_set_purgeable): macho_surface_set_purgeable
 */
struct macho_surface_backing *macho_surface_lookup_by_id(u32 id);
int macho_surface_set_value(struct macho_surface_backing *backing,
			    const void *payload, size_t payload_len,
			    u32 *out_generation);
int macho_surface_copy_value(struct macho_surface_backing *backing,
			     const char *key, void *out_buf,
			     size_t *inout_len, u32 *out_generation);
int macho_surface_copy_value_wire(struct macho_surface_backing *backing,
				  const void *in_buf, size_t in_len,
				  void *out_buf, size_t *inout_len);
int macho_surface_remove_value(struct macho_surface_backing *backing,
			       const char *key, u32 *out_generation);
int macho_surface_set_purgeable(struct macho_surface_backing *backing,
				u32 new_state, u32 *old_state);

void macho_surface_memory_stats(u64 *in_use_bytes, u64 *limit_bytes);

#endif /* _DARWIN_GRAPHICS_MACHO_SURFACE_H */
