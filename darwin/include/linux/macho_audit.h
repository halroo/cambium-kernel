/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_AUDIT_H
#define _LINUX_MACHO_AUDIT_H

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/uidgid_types.h>

struct macho_audit_info {
	u32 auid;
	u32 success, failure;
	u32 terminal_port, terminal_type, terminal_addr[4];
	u32 asid;
	u64 flags;
};

struct signal_struct;
struct task_struct;
struct macho_audit_session;

#ifdef CONFIG_BINFMT_MACHO
long macho_auditon(int command, void __user *buffer, unsigned int length);
long macho_getaudit_addr(void __user *buffer, unsigned int length);
long macho_setaudit_addr(void __user *buffer, unsigned int length);
long macho_audit_session_self(void);
long macho_audit_session_join(u32 name);
long macho_audit_session_port(u32 asid, u32 __user *out);
struct macho_audit_session *macho_audit_session_current(void);
struct macho_audit_session *macho_audit_session_for_port(u32 asid);
struct macho_audit_session *macho_audit_session_get(struct macho_audit_session *session);
void macho_audit_session_put(struct macho_audit_session *session);
void macho_audit_session_install(struct macho_audit_session *session);
void macho_audit_session_init_port_mask(struct macho_audit_session *session);
u32 macho_audit_session_id(const struct macho_audit_session *session);
void macho_audit_fork(struct signal_struct *child);
void macho_audit_exit(struct signal_struct *signal);
void macho_audit_token(kuid_t *auid, u32 *asid);
bool macho_audit_task_token(struct task_struct *task, kuid_t *auid, u32 *asid);
#else
static inline long macho_auditon(int command, void __user *buffer, unsigned int length)
{
	return -ENOSYS;
}
static inline long macho_getaudit_addr(void __user *buffer, unsigned int length) { return -ENOSYS; }
static inline long macho_setaudit_addr(void __user *buffer, unsigned int length) { return -ENOSYS; }
static inline long macho_audit_session_self(void) { return -ENOSYS; }
static inline long macho_audit_session_join(u32 name) { return -ENOSYS; }
static inline long macho_audit_session_port(u32 asid, u32 __user *out) { return -ENOSYS; }
static inline void macho_audit_fork(struct signal_struct *child) { }
static inline void macho_audit_exit(struct signal_struct *signal) { }
#endif

#endif
