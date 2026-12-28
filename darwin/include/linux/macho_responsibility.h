/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Darwin Process Responsibility tracking, chain resolution, attribution, and
 * __mac_syscall("Quarantine", 180..187, ...) interface.
 */
#ifndef _LINUX_MACHO_RESPONSIBILITY_H
#define _LINUX_MACHO_RESPONSIBILITY_H

#include <linux/errno.h>
#include <linux/macho_security_bridge.h>
#include <linux/types.h>

struct linux_binprm;
struct signal_struct;

#define MACHO_QTN_SYSCALL_RESPONSIBILITY_GET			180
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET			181
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_GET_ATTRIBUTION	182
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_AUDITTOKEN_SELF	183
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_AUDITTOKEN_CALLER	184
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_CALLER_FOR_CALLER	185
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_HOSTED_PATH	186
#define MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_HOSTED_TEAM_ID	187

#define MACHO_RESP_MAX_HOPS		5U
#define MACHO_RESP_HOSTED_PATH_MAX	1024U
#define MACHO_RESP_HOSTED_TEAM_ID_MAX	64U

#ifdef CONFIG_BINFMT_MACHO
long macho_responsibility_mac_syscall(int operation,
				      const void __user *argument);
int macho_responsibility_fork(struct signal_struct *child_sig);
/*
 * Commit execve / posix_spawn responsibility state (POSIX_SPAWN_MAC_POLICY
 * QUARANTINE_DISCLAIM, set-to-self.at-launch entitlement, and one-time
 * initialization latch reset). Call after current->mm has its Mach-O
 * entitlement snapshot and dmm->macho published.
 */
void macho_responsibility_bprm_commit(const struct linux_binprm *bprm);
void macho_responsibility_exit(struct signal_struct *sig);
#else
static inline long macho_responsibility_mac_syscall(int operation,
						    const void __user *argument)
{
	return -ENOTSUPP;
}
static inline int macho_responsibility_fork(struct signal_struct *child_sig)
{
	return 0;
}
static inline void macho_responsibility_bprm_commit(const struct linux_binprm *bprm)
{
}
static inline void macho_responsibility_exit(struct signal_struct *sig)
{
}
#endif /* CONFIG_BINFMT_MACHO */

#endif /* _LINUX_MACHO_RESPONSIBILITY_H */
