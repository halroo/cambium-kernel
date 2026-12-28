/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_PROC_H
#define _LINUX_MACHO_PROC_H

#include <linux/types.h>

/* platform field of LC_BUILD_VERSION. */
enum macho_platform {
	MACHO_PLATFORM_MACOS = 1,
	MACHO_PLATFORM_IOS = 2,
	MACHO_PLATFORM_TVOS = 3,
	MACHO_PLATFORM_WATCHOS = 4,
	MACHO_PLATFORM_BRIDGEOS = 5,
	MACHO_PLATFORM_MACCATALYST = 6,
	MACHO_PLATFORM_IOSSIMULATOR = 7,
	MACHO_PLATFORM_TVOSSIMULATOR = 8,
	MACHO_PLATFORM_WATCHOSSIMULATOR = 9,
	MACHO_PLATFORM_DRIVERKIT = 10,
	MACHO_PLATFORM_VISIONOS = 11,
	MACHO_PLATFORM_VISIONOSSIMULATOR = 12,
};

struct file;
struct file_operations;
extern const struct file_operations macho_kqueue_fops;
extern const struct file_operations macho_psem_fops;
extern const struct file_operations macho_fsevents_stream_fops;

struct mm_struct;
struct pt_regs;
struct task_struct;

#define MACHO_PROC_DIRTY_TRACKED		0x1
#define MACHO_PROC_DIRTY_ALLOWS_IDLE_EXIT	0x2
#define MACHO_PROC_DIRTY_IS_DIRTY	0x4

#define DARWIN_PROC_INFO_CALL_TERMINATE		7
#define DARWIN_PROC_INFO_CALL_SET_DYLD_IMAGES	15
#define DARWIN_PROC_INFO_CALL_SIGNAL_AUDITTOKEN	17
#define DARWIN_PROC_INFO_CALL_TERMINATE_AUDITTOKEN	18
#define DARWIN_PROC_INFO_CALL_DELEGATE_SIGNAL	19
#define DARWIN_PROC_INFO_CALL_DELEGATE_TERMINATE	20

static inline bool macho_proc_signal_call(int callnum)
{
	return callnum == DARWIN_PROC_INFO_CALL_TERMINATE ||
	       (callnum >= DARWIN_PROC_INFO_CALL_SIGNAL_AUDITTOKEN &&
		callnum <= DARWIN_PROC_INFO_CALL_DELEGATE_TERMINATE);
}

long macho_proc_signal(int callnum, pid_t pid, u32 flavor, const void __user *buf, u32 size);

static inline bool macho_memlimit_uses_active(u8 dirty_state)
{
	/* Supported bands are above idle. Without idle aging or priority
	 * assertions, an enrolled clean process is active only if it allows
	 * idle exit and is therefore still in a non-idle band.
	 */
	return !(dirty_state & MACHO_PROC_DIRTY_TRACKED) ||
	       (dirty_state & (MACHO_PROC_DIRTY_IS_DIRTY | MACHO_PROC_DIRTY_ALLOWS_IDLE_EXIT));
}

struct macho_proc_identity {
	u8 uuid[16];
	u64 uniqueid;
	u64 parent_uniqueid;
	u32 pidversion;
	u32 original_parent_version;
	u64 reserved[2];
};

int macho_read_proc_identity(pid_t pid, struct macho_proc_identity *identity);
int macho_fill_proc_identity(struct task_struct *task, struct mm_struct *mm,
			     struct macho_proc_identity *identity);
struct task_struct *macho_get_live_thread(struct task_struct *task);
int macho_close_typed_fd(unsigned int fd, const struct file_operations *fops);
long macho_proc_setcontrol(pid_t pid, int flavor, const char __user *buffer, u32 size);
long macho_proc_listpids(u32 type, u32 typeinfo, void __user *buffer, u32 size);
long macho_proc_kernmsgbuf(char __user *buffer, u32 size);
long macho_proc_pidfdinfo(pid_t pid, int flavor, int fd, void __user *buffer, u32 size);
long macho_proc_pidfileportinfo(pid_t pid, int flavor, u32 name, void __user *buffer, u32 size);
long macho_proc_pidrusage(pid_t pid, int flavor, void __user *buffer);
long macho_proc_pidinfo(pid_t pid, int flavor, u64 arg, void __user *buffer, u32 size);
long macho_proc_set_dyld_images(pid_t pid, u64 address, u32 size);
long macho_proc_info_extended_id(int callnum, pid_t pid, u32 flavor, u32 flags,
				 u64 ext_id, u64 arg, const struct pt_regs *regs);
long macho_proc_dirtycontrol(pid_t pid, int flavor, u32 flags);
long macho_bsd_syscall_fallback(struct pt_regs *regs, long nr);
int macho_revoke(const char __user *name);
int macho_ledger(int command, u64 arg1, u64 arg2, u64 arg3);
long macho_system_override(u64 timeout_ns, u64 flags);
long macho_fcntl_package_check(struct file *file, const char __user *path);
long macho_mac_set_fd(int descriptor, const void __user *argument);
long macho_mac_syscall(const char __user *policy, int operation, const void __user *argument);
long macho_csrctl(u32 operation, u32 __user *mask, size_t size);
bool macho_sandbox_root_translation_enabled(void);
long macho_sandbox_enable_root_translation(void);
bool macho_recovery_debug_sandbox_queries(void);
bool macho_recovery_debug_sandbox_profiles(void);
long macho_ptrace(unsigned int request, pid_t pid, unsigned long addr, int data);
u64 macho_ptrace_signal_epoch(const struct task_struct *task);
void macho_ptrace_initial_stop(struct task_struct *leader, u64 epoch);

#endif
