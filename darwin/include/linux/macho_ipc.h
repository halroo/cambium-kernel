/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_IPC_H
#define _LINUX_MACHO_IPC_H

#include <linux/errno.h>
#include <linux/types.h>

struct file;
struct pid;
struct macho_audit_session;
struct macho_bank_account;
struct macho_host_exceptions;
struct mm_struct;
struct macho_spawn_bootstrap;
struct macho_spawn_ports;
struct macho_endpoint;
struct macho_exception_wait;
struct pt_regs;
struct task_struct;

enum macho_exception_result {
	MACHO_EXCEPTION_UNHANDLED,
	MACHO_EXCEPTION_HANDLED,
	MACHO_EXCEPTION_CANCELLED,
};

#define MACHO_EXC_SOFTWARE 5
#define MACHO_EXC_BREAKPOINT 6
#define MACHO_EXC_SOFT_SIGNAL 0x10003

struct macho_sync_ipc_stash {
	struct macho_sync_ipc_chunk *chunks;
};

enum macho_recovery_service_role {
	MACHO_RECOVERY_SERVICE_NONE,
	MACHO_RECOVERY_SERVICE_CF,
	MACHO_RECOVERY_SERVICE_HID,
	MACHO_RECOVERY_SERVICE_RUNNINGBOARD,
	MACHO_RECOVERY_SERVICE_TCC,
	MACHO_RECOVERY_SERVICE_DISTNOTED,
	MACHO_RECOVERY_SERVICE_LAUNCHSERVICES,
	MACHO_RECOVERY_SERVICE_POWERD,
	MACHO_RECOVERY_SERVICE_COUNT,
};

long macho_fileport_makeport(unsigned int fd, u32 __user *out);
long macho_fileport_makefd(u32 name);

#ifdef CONFIG_BINFMT_MACHO
bool macho_thread_park(struct pt_regs *regs);
void macho_thread_state_cancel_locked(struct task_struct *task);
bool macho_thread_state_pending(void);
void macho_thread_state_service(struct pt_regs *regs);
void *macho_thread_stop_key(struct task_struct *task);
void macho_thread_stop_wake(struct task_struct *task);
void macho_task_start_gate(struct task_struct *task);
enum macho_exception_result macho_exception_raise(struct pt_regs *regs, u32 type,
						  const u64 *codes, u32 count,
						  u64 epoch, int *signal);
void macho_host_exceptions_free(struct macho_host_exceptions *exc);
bool macho_wait_cancelled(void);
void macho_set_cancel_waiting(bool waiting);
int macho_pthread_markcancel(u32 port);
int macho_pthread_kill(u32 port, int darwin_sig);
int macho_pthread_override(u32 port, u64 resource, u8 tier);
int macho_dispatch_override(u32 port, u8 tier, const u32 __user *owner);
int macho_pthread_canceled(int action);
int macho_exception_update_signal(struct pid *tgid, u32 port, u64 epoch, int signal);
struct macho_endpoint *macho_sync_ipc_attach(u32 name, const void *note);
void macho_sync_ipc_detach(struct macho_endpoint *endpoint, const void *note);
void macho_sync_ipc_unstash(struct macho_sync_ipc_stash *stash);
u64 macho_task_timer_slack(u64 interval);
int macho_mprotect(unsigned long start, size_t len, unsigned long prot, bool copy);
int macho_mprotect_max(unsigned long start, size_t len, unsigned long prot);
void macho_spawn_conclave_limit(u32 megabytes);
int macho_spawn_setexec_ports_prepare(const void __user *data, size_t size,
				      struct macho_spawn_bootstrap **out,
				      struct macho_audit_session **audit);
void macho_spawn_bootstrap_free(struct macho_spawn_bootstrap *bootstrap);
int macho_spawn_ports_prepare(const void __user *data, size_t size,
			      struct macho_spawn_ports **plan);
struct macho_audit_session *macho_spawn_ports_audit(const struct macho_spawn_ports *plan);
void macho_spawn_ports_free(struct macho_spawn_ports *plan);
long macho_memorystatus(u32 command, pid_t pid, void __user *buffer, size_t buffer_size);
void macho_ipc_exit(struct mm_struct *mm);
void macho_work_interval_leave(struct task_struct *task);
long macho_work_interval_ctl(u32 operation, u64 id, void __user *arg, size_t len);
bool macho_work_interval_port_valid(u32 name);
int macho_bank_voucher_hold(u32 name, struct macho_bank_account **account);
void macho_bank_account_put(struct macho_bank_account *account);
void macho_restartable_fixup(struct pt_regs *regs);
bool macho_restartable_fault_begin(struct pt_regs *regs);
void macho_restartable_fault_end(void);
int macho_ipc_inherit_bootstrap(struct mm_struct *old, struct mm_struct *new);
int macho_ipc_exec(struct mm_struct *old, struct mm_struct *new,
		   const struct macho_spawn_bootstrap *bootstrap, bool secure);
void macho_ipc_restore_watch_qos(struct mm_struct *mm);
u32 macho_ipc_watch_assertions(struct mm_struct *mm);
void macho_ipc_record_fork(struct mm_struct *mm, u64 parent_uniqueid);
void macho_copy_executable_uuid(struct mm_struct *mm, u8 uuid[16]);
void macho_ipc_record_exec(struct mm_struct *mm, const u8 uuid[16], bool record_event,
			   bool system_mount_authority, bool recovery_image, bool recovery_proxy,
			   enum macho_recovery_service_role service_receiver);
bool macho_recovery_service_compat_enabled(void);
enum macho_recovery_service_role macho_recovery_service_receiver(const u8 cdhash[20]);
bool macho_ipc_is_recovery_image(struct mm_struct *mm);
bool macho_ipc_is_recovery_proxy(struct mm_struct *mm);
bool macho_ipc_has_system_mount_authority(struct mm_struct *mm);
long macho_record_system_event(u8 type, u8 subsystem, const char __user *user_event,
			       const char __user *user_payload);
bool macho_task_importance_donor(struct mm_struct *mm);
u32 macho_ipc_task_version(struct task_struct *task);
u32 macho_task_stop_count(const struct mm_struct *mm);
u32 macho_mm_pidversion(struct mm_struct *mm);
u64 macho_mm_ledger_id(struct mm_struct *mm);
int macho_thread_set_voucher(u32 name);
long macho_thread_selfid(void);
struct macho_thread_extended_info {
	u64 user_time, system_time;
	s32 cpu_usage, policy, run_state, flags, sleep_time;
	s32 current_priority, priority, max_priority;
	char name[64];
};
struct macho_proc_fileport {
	u32 name;
	struct file *file;
};
/* Use a pinned, authorized image. The caller releases all returned files. */
struct file *macho_proc_fileport_get(struct mm_struct *mm, u32 name);
/* Zero capacity queries the total; otherwise count is the number captured. */
int macho_proc_fileports_snapshot(struct mm_struct *mm, struct macho_proc_fileport *entries,
				  u32 capacity, u32 *count);
int macho_proc_thread_list(struct task_struct *leader, struct mm_struct *mm, bool unique,
			    u64 *out, u32 capacity);
int macho_proc_thread_snapshot(struct task_struct *leader, struct mm_struct *mm, bool unique,
				u64 id, struct macho_thread_extended_info *info);

int macho_thread_port_reserve(struct mm_struct *mm);
void macho_thread_port_bind(struct task_struct *task);
void macho_thread_port_release(struct mm_struct *mm, u32 name);
void macho_thread_port_deallocate(struct mm_struct *mm, u32 name);
void macho_ipc_semaphore_signal(struct mm_struct *mm, u32 name);
struct pid *macho_thread_find(struct mm_struct *mm, u32 name);
struct task_struct *macho_thread_port_get(struct mm_struct *mm, u32 name);
long macho_semwait_nocancel(u32 name, u32 mutex_name, int timed, int relative,
			   s64 seconds, s32 nanoseconds);
long macho_ipc_trap(const struct pt_regs *regs, long nr);
long macho_ipc_trap_no_resources(const struct pt_regs *regs, long nr);
long macho_task_right_for_pid(u32 control, pid_t pid, u32 __user *out,
			      bool read_right);
#else
static inline bool macho_thread_park(struct pt_regs *regs) { return false; }
static inline long macho_thread_selfid(void) { return -ENOSYS; }
static inline long macho_work_interval_ctl(u32 operation, u64 id, void __user *arg,
					   size_t len)
{
	return -ENOSYS;
}
static inline bool macho_work_interval_port_valid(u32 name) { return false; }
static inline void macho_spawn_conclave_limit(u32 megabytes) {}
static inline long macho_memorystatus(u32 command, pid_t pid, void __user *buffer,
				      size_t buffer_size)
{
	return -ENOSYS;
}
static inline long macho_semwait_nocancel(u32 name, u32 mutex_name, int timed,
					 int relative, s64 seconds, s32 nanoseconds)
{
	return -ENOSYS;
}
static inline void macho_ipc_exit(struct mm_struct *mm) {}
static inline int macho_thread_set_voucher(u32 name) { return -ENOSYS; }
static inline void macho_bank_account_put(struct macho_bank_account *account) {}
static inline void macho_restartable_fixup(struct pt_regs *regs) {}
static inline long macho_ipc_trap(const struct pt_regs *regs, long nr)
{
	return -1;
}
static inline long macho_ipc_trap_no_resources(const struct pt_regs *regs, long nr)
{
	return -1;
}
static inline long macho_task_right_for_pid(u32 control, pid_t pid,
					    u32 __user *out, bool read_right)
{
	return -ENOSYS;
}
#endif

#endif
