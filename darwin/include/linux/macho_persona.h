/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_PERSONA_H
#define _LINUX_MACHO_PERSONA_H

#include <linux/errno.h>
#include <linux/types.h>

struct macho_persona_table;

#define MACHO_PERSONA_ID_NONE		((u32)-1)
#define MACHO_KAUTH_UID_NONE		(~(u32)0 - 100U)

#define MACHO_PERSONA_INFO_V1		1U
#define MACHO_PERSONA_INFO_V2		2U

#define MACHO_PERSONA_TYPE_MIN		1
#define MACHO_PERSONA_TYPE_MAX		8

#define MACHO_PERSONA_OP_ALLOC		1U
#define MACHO_PERSONA_OP_PALLOC		2U
#define MACHO_PERSONA_OP_DEALLOC	3U
#define MACHO_PERSONA_OP_GET		4U
#define MACHO_PERSONA_OP_INFO		5U
#define MACHO_PERSONA_OP_PIDINFO	6U
#define MACHO_PERSONA_OP_FIND		7U
#define MACHO_PERSONA_OP_GETPATH	8U
#define MACHO_PERSONA_OP_FIND_BY_TYPE	9U

#define MACHO_SPAWN_PERSONA_FLAGS_OVERRIDE	0x00000001U
#define MACHO_SPAWN_PERSONA_FLAGS_VERIFY	0x00000002U
#define MACHO_SPAWN_PERSONA_UID			0x00010000U
#define MACHO_SPAWN_PERSONA_GID			0x00020000U
#define MACHO_SPAWN_PERSONA_GROUPS		0x00040000U
#define MACHO_SPAWN_PERSONA_ALL_FLAGS \
	(MACHO_SPAWN_PERSONA_FLAGS_OVERRIDE | \
	 MACHO_SPAWN_PERSONA_FLAGS_VERIFY | \
	 MACHO_SPAWN_PERSONA_UID | \
	 MACHO_SPAWN_PERSONA_GID | \
	 MACHO_SPAWN_PERSONA_GROUPS)

struct macho_spawn_persona_info {
	u32 id;
	u32 flags;
	u32 uid;
	u32 gid;
	u32 ngroups;
	u32 groups[16];
	u32 gmuid;
};

static_assert(sizeof(struct macho_spawn_persona_info) == 88);

#ifdef CONFIG_BINFMT_MACHO
long macho_persona(u32 operation, u32 flags, void __user *infop,
		   u32 __user *idp, size_t __user *idlenp, char __user *pathp);
void macho_persona_table_free(struct macho_persona_table *table);
bool macho_persona_privileged(void);
bool macho_persona_exists(u32 id);
u32 macho_current_persona_id(void);
int macho_spawn_validate_persona(const void __user *addr, u64 size,
				 struct macho_spawn_persona_info *out,
				 bool *has_out);
int macho_spawn_apply_persona(const struct macho_spawn_persona_info *pinfo);
#else
static inline long macho_persona(u32 operation, u32 flags, void __user *infop,
				 u32 __user *idp, size_t __user *idlenp,
				 char __user *pathp)
{
	return -ENOSYS;
}
static inline void macho_persona_table_free(struct macho_persona_table *table) {}
static inline bool macho_persona_privileged(void) { return false; }
static inline bool macho_persona_exists(u32 id) { return false; }
static inline u32 macho_current_persona_id(void) { return MACHO_PERSONA_ID_NONE; }
static inline int macho_spawn_validate_persona(const void __user *addr, u64 size,
					       struct macho_spawn_persona_info *out,
					       bool *has_out)
{
	*has_out = false;
	return size ? -EOPNOTSUPP : 0;
}
static inline int macho_spawn_apply_persona(const struct macho_spawn_persona_info *pinfo)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_MACHO_PERSONA_H */
