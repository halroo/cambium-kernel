/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_COALITION_H
#define _LINUX_MACHO_COALITION_H

#include <linux/errno.h>
#include <linux/types.h>

struct macho_coalition;
struct inode;
struct signal_struct;
struct task_struct;

#ifdef CONFIG_BINFMT_MACHO
long macho_coalition_ctl(u32 operation, u64 __user *cid, u32 flags);
long macho_coalition_info(u32 flavor, const u64 __user *cid,
			  const void __user *buffer, const u64 __user *size);
long macho_coalition_ledger(u32 operation, const u64 __user *cid,
			    const void __user *buffer, const u64 __user *size);
void macho_coalition_account_write(const struct inode *inode, size_t bytes, bool cancel);
int macho_coalition_prepare(const void __user *data, size_t size,
			    struct macho_coalition **groups, u8 *role);
void macho_coalition_ids(struct signal_struct *sig, u64 ids[2]);
void macho_coalition_join(struct signal_struct *sig, struct macho_coalition * const *groups,
			  u8 role);
void macho_coalition_put(struct macho_coalition *coalition);

void macho_coalition_fork(struct signal_struct *sig);
void macho_coalition_leave(struct signal_struct *sig);
void macho_coalition_exit(struct task_struct *task);
#else
static inline long macho_coalition_ctl(u32 operation, u64 __user *cid, u32 flags)
{
	return -EOPNOTSUPP;
}
static inline long macho_coalition_info(u32 flavor, const u64 __user *cid,
					const void __user *buffer,
					const u64 __user *size)
{
	return -EOPNOTSUPP;
}
static inline long macho_coalition_ledger(u32 operation, const u64 __user *cid,
					 const void __user *buffer,
					 const u64 __user *size)
{
	return -EOPNOTSUPP;
}
static inline void macho_coalition_account_write(const struct inode *inode,
						 size_t bytes, bool cancel) {}
static inline void macho_coalition_fork(struct signal_struct *sig) {}
static inline void macho_coalition_leave(struct signal_struct *sig) {}
static inline void macho_coalition_exit(struct task_struct *task) {}
#endif
#endif
