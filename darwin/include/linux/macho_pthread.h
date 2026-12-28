/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_PTHREAD_H
#define _LINUX_MACHO_PTHREAD_H

#include <linux/macho_sched.h>

#include <linux/errno.h>
#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/signal_types.h>
#include <linux/spinlock_types.h>
#include <linux/wait.h>
#include <linux/xarray.h>

struct mm_struct;
struct macho_workloop;
struct macho_workloop_worker;
struct pt_regs;
struct task_struct;

#ifdef CONFIG_BINFMT_MACHO
enum macho_worker_kind {
	MACHO_WORKER_NONE = 0,
	MACHO_WORKER_ORDINARY = 1,
	MACHO_WORKER_NAMED_WORKLOOP = 2,
	MACHO_WORKER_MANAGER = 3,
	MACHO_WORKER_MACH_EVENTS = 4,
};

struct macho_user_thread {
	unsigned long ip, sp, gs, args[6];
	unsigned long stack_low;
	u32 port;
	u16 sched_priority;
	s16 workq_slot;
	u8 sched_policy;
	u8 worker_kind;
	bool set_qos;
	struct macho_qos qos;
};

struct macho_pthread_init {
	u64 version, dispatch_queue_offset, main_qos;
	u32 tsd_offset, return_to_kernel_offset, mach_thread_self_offset;
	u64 stack_addr_hint;
	u32 mutex_default_policy, joinable_offset_bits, wq_quantum_expiry_offset;
} __packed;

enum macho_workq_state {
	MACHO_WQ_IDLE,
	MACHO_WQ_RUNNING,
	MACHO_WQ_PARKED,
	MACHO_WQ_REQUESTED,
	MACHO_WQ_RETIRING,
};

struct macho_kqueue;
struct macho_workq_users;

struct macho_workq {
	struct macho_workq_pool *pool;
	struct macho_pthread *bound_owner;
	refcount_t bound_refs;
	u64 bound_id;
	struct list_head dispatch_link;
	struct macho_workloop_worker *servicer;
	struct macho_qos callback_qos;
	sigset_t worker_sigmask;
	struct macho_workloop *loop;
	struct macho_workq_users *user_events;
	struct macho_workq_timers *user_timers;
	struct macho_kqueue *read_queue;
	struct mutex lock;
	unsigned long stack, size;
	u32 port;
	s16 pool_slot;
	u32 request_upcall;
	u32 event_manager_priority;
	enum macho_workq_state state;
	bool loop_registered;
	bool kevent_bound;
	wait_queue_head_t requests;
	atomic_t mach_generation;
	bool open, loop_starting;
	bool teardown_failed;
	bool user_starting;
	bool bound_closed;
};

/* XNU's default WORKQUEUE_MAXTHREADS, rather than an early bring-up limit. */
#define MACHO_WORKQ_WORKER_LIMIT	512U

struct macho_workq_pool {
	struct mutex lock;
	struct list_head pending;
	struct list_head creates;
	wait_queue_head_t available;
	atomic_t generation;
	struct task_struct *creator;
	sigset_t worker_sigmask;
	u64 serialno_offset, label_offset;
	struct macho_workq *workers[MACHO_WORKQ_WORKER_LIMIT];
	unsigned int count;
	bool open, creator_started;
};

struct macho_pthread {
	unsigned long thread, workq;
	u32 size;
	struct macho_pthread_init layout;
	struct macho_workq_pool ordinary;
	struct macho_workq manager, mach_events;
	struct mutex mach_route_lock;
	struct xarray bound_queues;
	struct mutex bound_lock;
	/* Serializes pending links, creator references and closure. */
	raw_spinlock_t bound_pending_lock;
	struct list_head bound_pending, bound_retry;
	unsigned int bound_count;
	struct xarray named_workers;
	struct mutex named_idle_lock;
	struct list_head named_idle;
	unsigned int named_idle_count;
	bool bound_closed;
};

long macho_bsdthread_register(unsigned long thread, unsigned long workq, u32 size,
			     void __user *data, size_t data_size);
int macho_pthread_fork(struct mm_struct *parent, struct mm_struct *child);
void macho_pthread_exit(struct mm_struct *mm);
void macho_workloop_first_run(struct pt_regs *regs);
long macho_workq_open(void);
long macho_workq_return(struct pt_regs *regs, bool *upcall);
long macho_kqueue_workloop_ctl(unsigned long command, const void __user *arg, size_t size);
void macho_workq_task_release(struct mm_struct *mm, u32 port);
long macho_user_thread_spawn(struct macho_user_thread *start, u64 __user *port_slot);
long macho_bsdthread_create(unsigned long func, unsigned long arg, unsigned long sp,
			    unsigned long pthread, u32 flags);
int macho_bsdthread_ctl(unsigned long command, unsigned long arg1,
			unsigned long arg2, unsigned long arg3);
long macho_bsdthread_terminate(unsigned long addr, unsigned long size, u32 port, u32 sem);
#else
static inline long macho_bsdthread_register(unsigned long thread, unsigned long workq,
					   u32 size, void __user *data, size_t data_size)
{
	return -ENOSYS;
}

static inline void macho_pthread_exit(struct mm_struct *mm) {}

static inline long macho_workq_open(void)
{
	return -ENOSYS;
}

static inline long macho_workq_return(struct pt_regs *regs, bool *upcall)
{
	return -ENOSYS;
}

static inline long macho_kqueue_workloop_ctl(unsigned long command,
					     const void __user *arg, size_t size)
{
	return -ENOSYS;
}

static inline long macho_bsdthread_create(unsigned long func, unsigned long arg,
					  unsigned long sp, unsigned long pthread, u32 flags)
{
	return -ENOSYS;
}

static inline int macho_bsdthread_ctl(unsigned long command, unsigned long arg1,
				      unsigned long arg2, unsigned long arg3)
{
	return -ENOSYS;
}

static inline long macho_bsdthread_terminate(unsigned long addr, unsigned long size,
					     u32 port, u32 sem)
{
	return -ENOSYS;
}
#endif

#endif
