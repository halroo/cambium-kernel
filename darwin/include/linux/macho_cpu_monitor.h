/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_CPU_MONITOR_H
#define _LINUX_MACHO_CPU_MONITOR_H

#include <linux/sched.h>
#include <linux/time64.h>
#include <linux/types.h>

#define MACHO_CPU_MONITOR_PERCENT	50
#define MACHO_CPU_MONITOR_PERIOD_NS	(180ULL * NSEC_PER_SEC)
#define MACHO_CPU_MONITOR_LIMIT_NS	(MACHO_CPU_MONITOR_PERIOD_NS / 2)

struct macho_cpu_monitor;
struct signal_struct;
struct task_struct;

struct macho_cpu_monitor_event {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	u64 timestamp_ns;
	u64 used_ns;
	u64 elapsed_ns;
	u64 allowed_ns;
	u64 period_ns;
};

#ifdef CONFIG_BINFMT_MACHO
/* Stage a policy without touching the current process. */
struct macho_cpu_monitor *macho_cpu_monitor_prepare(void);
void macho_cpu_monitor_put(struct macho_cpu_monitor *monitor);
/* Infallible successful exec commit. Consumes the staged reference, NULL clears. */
void macho_cpu_monitor_commit(struct macho_cpu_monitor *monitor);
bool macho_cpu_monitor_active(void);
void macho_cpu_monitor_release(struct signal_struct *signal);
void macho_cpu_monitor_account(struct task_struct *task);
void macho_cpu_monitor_dispatch(struct task_struct *task);
#else
static inline bool macho_cpu_monitor_active(void) { return false; }
static inline void macho_cpu_monitor_release(struct signal_struct *signal) {}
#endif
#endif
