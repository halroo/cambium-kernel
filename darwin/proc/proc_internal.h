/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_PROC_INTERNAL_H
#define _DARWIN_PROC_INTERNAL_H

#include <linux/types.h>

struct task_struct;

/*
 * Bounded SMP pause iterations (~1.8 us on Ice Lake 140-cycle PAUSE) before
 * sleeping on 1-to-1 interactive Darwin synchronization primitives when no
 * other runnable task shares this CPU.
 */
#define MACHO_SYNC_SPIN_ITERS	48U

bool macho_sched_task_is_interactive(const struct task_struct *p);
bool macho_sched_can_adaptive_spin(void);
void macho_sched_note_interactive_sync(const struct task_struct *waker,
				       const struct task_struct *wakee);
void macho_sched_wake_task(struct task_struct *p, bool sync);
void macho_sched_wake_task_sync(struct task_struct *p);
s8 macho_sched_ulock_waiter_idx(const struct task_struct *p);
void macho_sched_ulock_sync(struct task_struct *p);

#endif /* _DARWIN_PROC_INTERNAL_H */
