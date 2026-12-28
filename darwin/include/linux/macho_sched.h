/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SCHED_H
#define _LINUX_MACHO_SCHED_H

#include <linux/errno.h>
#include <linux/types.h>

struct task_struct;
struct mm_struct;

int macho_get_process_nice(u32 who, int *nice);
int macho_set_process_nice(u32 who, int nice);

struct macho_qos {
	unsigned int bucket, penalty;
	u16 priority;
};

enum macho_sched_policy {
	MACHO_SCHED_TIMESHARE = 1,
	MACHO_SCHED_ROUND_ROBIN = 2,
	MACHO_SCHED_FIFO = 4,
	MACHO_SCHED_TIME_CONSTRAINT = 8,
};

enum macho_background_policy {
	MACHO_BG_NONE,
	MACHO_BG_ADAPTIVE,
	MACHO_BG_FIXED,
};

#ifdef CONFIG_BINFMT_MACHO
void macho_sched_wake_interruptible(struct task_struct *task, bool sync);
bool macho_sched_task_background(const struct task_struct *task);
void macho_sched_set_watch_assertions(struct task_struct *task, struct mm_struct *mm, u32 count);
void macho_sched_fork_policy(struct task_struct *task, bool macho_fork, bool same_group);
int macho_sched_check_daemon_background(void);
int macho_sched_decode_qos(unsigned long priority, struct macho_qos *qos);
enum macho_qos_update {
	MACHO_QOS_UPDATE,
	MACHO_QOS_ASSIGN,
	MACHO_QOS_REBIND,
};
int macho_sched_set_task_qos(struct task_struct *task, const struct macho_qos *qos,
			     enum macho_qos_update update);
int macho_sched_dispatch_override(struct task_struct *task, u32 port, u8 tier,
				  const u32 __user *owner);
int macho_sched_start_qos(struct task_struct *task, const struct macho_qos *qos);
int macho_sched_start_explicit(struct task_struct *task, u8 policy, u16 priority);
int macho_sched_set_explicit(struct task_struct *task, u8 policy, u8 priority,
			     s32 *importance);
void macho_sched_set_pthread_override(struct task_struct *task, struct mm_struct *mm, u8 tier);
void macho_sched_set_watch_qos(struct task_struct *task, const struct mm_struct *mm,
			       unsigned int penalty);
int macho_sched_set_qos(const struct macho_qos *qos);
void macho_sched_set_time_constraint(struct task_struct *task);
void macho_sched_set_timeshare(struct task_struct *task, s32 importance);
void macho_sched_set_precedence(struct task_struct *task, s32 importance);
u16 macho_sched_current_priority(void);
int macho_sched_thread_info(struct task_struct *task, s32 *usage, s32 *base,
			   s32 *effective, s32 *policy);
int macho_sched_check_fair(void);
void macho_sched_exec_reset(void);
void macho_sched_set_darwin_bg_proc(struct task_struct *task, bool enable);
int macho_sched_set_darwin_bg_thread(bool enable);
int macho_sched_strip_current_qos(void);
#else
static inline int macho_sched_decode_qos(unsigned long priority, struct macho_qos *qos)
{
	return -EOPNOTSUPP;
}

static inline int macho_sched_set_qos(const struct macho_qos *qos)
{
	return -EOPNOTSUPP;
}

static inline void macho_sched_exec_reset(void) {}
#endif

#endif
