/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_DARWIN_PROC_H
#define _LINUX_DARWIN_PROC_H

#include <linux/types.h>

struct mm_struct;

struct darwin_surface_rights {
	u32 names;
	u64 urefs;
};

struct darwin_surface_rights darwin_surface_rights_snapshot(struct mm_struct *mm);

#endif
