/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SURFACE_LAYOUT_H
#define _LINUX_MACHO_SURFACE_LAYOUT_H

#include <linux/limits.h>
#include <linux/types.h>

struct macho_surface_layout {
	u64 width;
	u64 height;
	u64 bytes_per_row;
	u64 alloc_size;
	u32 bytes_per_element;
	u32 pixel_format;
	u32 element_width;
	u32 element_height;
	bool pixel_casting_allowed;
	bool displayable;
	char name[NAME_MAX + 1];
};

/* Parse a private, nonplanar IOSurface creation dictionary. */
int macho_surface_parse_layout(const void *data, size_t len,
			       struct macho_surface_layout *layout);

#endif /* _LINUX_MACHO_SURFACE_LAYOUT_H */
