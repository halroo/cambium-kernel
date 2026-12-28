/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Cross-module interface between Darwin AMFI/LWCR, Process
 * Responsibility, and Seatbelt Sandbox.
 */
#ifndef _LINUX_MACHO_SECURITY_BRIDGE_H
#define _LINUX_MACHO_SECURITY_BRIDGE_H

#include <linux/sched.h>
#include <linux/types.h>

/*
 * Snapshot of verified Mach-O code-signing facts for a live process,
 * queried by Responsibility attribution (Quarantine op = 182) and LWCR.
 * If want_entitlements_xml is true and the process carries embedded XML
 * entitlements, entitlements_xml is kmalloc-allocated raw XML (without the
 * 8-byte CSMAGIC_EMBEDDED_ENTITLEMENTS header) and must be kfree()'d by the
 * caller.
 */
struct macho_cs_attribution_facts {
	u32	csflags;
	u32	validation_category;
	u32	macho_platform;
	u32	macho_sdk;
	u64	slice_offset;
	bool	is_platform_binary;
	bool	has_cdhash;
	u8	cdhash[20];
	char	signing_id[256];
	char	team_id[64];
	char	*entitlements_xml;
	size_t	entitlements_xml_len;
};

int macho_amfi_get_task_attribution_facts(struct task_struct *task,
					  bool want_entitlements_xml,
					  struct macho_cs_attribution_facts *out);

/*
 * Resolve the effective responsible thread-group leader for @target (walking
 * up to 5 responsibility hops with unique_id/pidversion validation, cycle
 * detection, and dead-leader fallback). Returns a get_task_struct()-referenced
 * task_struct pointer (caller must put_task_struct()), or NULL if @target is
 * invalid/exiting.
 */
struct task_struct *macho_responsibility_resolve_leader(struct task_struct *target);

/*
 * Evaluate whether @subject's effective responsible binary holds boolean
 * entitlement @key (length @key_len) == true.
 */
bool macho_responsibility_has_entitlement(struct task_struct *subject,
					  const char *key, size_t key_len);

#endif /* _LINUX_MACHO_SECURITY_BRIDGE_H */
