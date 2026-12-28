/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_ENTITLEMENT_H
#define _LINUX_MACHO_ENTITLEMENT_H

#include <linux/types.h>

struct macho_sandbox_entitlements;
struct mm_struct;

/* The caller must hold a live reference to the subject mm. */
int macho_sandbox_entitlement(const struct mm_struct *mm, const char *name,
			      size_t length);
struct macho_sandbox_entitlements *
macho_sandbox_entitlements_dup(struct macho_sandbox_entitlements *snapshot);
void macho_sandbox_entitlements_free(struct macho_sandbox_entitlements *snapshot);

#endif
