/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Public Darwin compatibility subsystem hooks for upstream Linux kernel code.
 *
 * This is the ONLY Darwin header included by upstream kernel files outside
 * linux/darwin/. All per-object Darwin state structures remain opaque here and
 * are defined privately in darwin/include/linux/darwin_state.h.
 */
#ifndef _LINUX_DARWIN_H
#define _LINUX_DARWIN_H

#include <linux/binfmts.h>
#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/cleanup.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kconfig.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/static_call_types.h>
#include <linux/string.h>
#include <linux/types.h>

/* Opaque per-object Darwin state attached via single-pointer upstream slots */
struct darwin_bprm;
struct darwin_clone_args;
struct darwin_evdev_client;
struct darwin_fdtable;
struct darwin_fs;
struct darwin_inode;
struct darwin_mm;
struct darwin_pid_ns;
struct darwin_proc;
struct darwin_sb;
struct darwin_session;
struct darwin_socket;
struct darwin_task;

/* Forward declarations for hook parameter types */
struct evdev_client;
struct filename;
struct fs_struct;
struct gendisk;
struct iphdr;
struct kernel_clone_args;
struct ksignal;
struct macho_amfi_spawn;
struct macho_audit_session;
struct macho_spawn_bootstrap;
struct macho_spawn_fd_stage;
struct mnt_idmap;
struct mmu_gather;
struct msghdr;
struct msqid64_ds;
struct nameidata;
struct open_flags;
struct path;
struct pid_namespace;
struct pollfd;
struct pt_regs;
struct rlimit;
struct rusage;
struct semid64_ds;
struct shmid64_ds;
struct sk_buff;
struct snd_pcm_substream;
struct sock;
struct socket;
struct timekeeper;
struct tty_struct;
struct user_namespace;
struct waitid_info;

/* Darwin BSD file flag bits shared with tmpfs/ext4 setattr */
#define DARWIN_UF_NODUMP		0x00000001U
#define DARWIN_UF_IMMUTABLE		0x00000002U
#define DARWIN_UF_APPEND		0x00000004U
#define DARWIN_UF_OPAQUE		0x00000008U
#define DARWIN_UF_COMPRESSED		0x00000020U
#define DARWIN_UF_TRACKED		0x00000040U
#define DARWIN_UF_DATAVAULT		0x00000080U
#define DARWIN_UF_HIDDEN		0x00008000U
#define DARWIN_SF_ARCHIVED		0x00010000U
#define DARWIN_SF_IMMUTABLE		0x00020000U
#define DARWIN_SF_APPEND		0x00040000U
#define DARWIN_SF_RESTRICTED		0x00080000U
#define DARWIN_SF_NOUNLINK		0x00100000U
#define DARWIN_SF_SETTABLE_MASK		0xffff0000U

/* Darwin kqueue/fsnotify constants used by VFS hooks */
#define MACHO_NOTE_EXEC			0x20000000U
#define MACHO_VNODE_NOTE_FUNLOCK	0x0100U
#define MACHO_VQ_UNMOUNT		0x0010U

/* Darwin FD guard flags and descriptor guard metadata */
enum darwin_guard_flags {
	DARWIN_GUARD_CLOSE	= 1U << 0,
	DARWIN_GUARD_DUP	= 1U << 1,
	DARWIN_GUARD_SOCKET_IPC	= 1U << 2,
	DARWIN_GUARD_FILEPORT	= 1U << 3,
	DARWIN_GUARD_WRITE	= 1U << 4,
};
#define DARWIN_GUARD_ALL (DARWIN_GUARD_CLOSE | DARWIN_GUARD_DUP | \
			  DARWIN_GUARD_SOCKET_IPC | DARWIN_GUARD_FILEPORT | \
			  DARWIN_GUARD_WRITE)

struct darwin_fd_guard {
	u64 token;
	u32 flags;
};

struct darwin_open_file_info {
	bool duplicated;
	bool cloexec;
};

struct darwin_fd_link {
	struct file *file;
	u32 guard_flags;
	bool cloexec;
};

struct darwin_spawn_exec {
	struct macho_spawn_fd_stage *stage;
	struct macho_spawn_bootstrap *bootstrap;
	struct macho_audit_session *audit;
	pid_t pgroup;
	u32 memlimit_active_mb, memlimit_inactive_mb;
	u16 jetsam_band, process_type;
	u8 task_role;
	bool jetsam_setexec, cpu_monitor, utility_clamp;
	bool proxy_setexec, setpgroup;
	bool start_suspended, disable_aslr;
	u8 launch_type;
	u32 platform, dataless_policy;
	u32 qtn_flags;
	struct macho_amfi_spawn *amfi_spawn;
};

/*
 * Core Linux internal helpers exposed to linux/darwin/.
 */
#ifdef CONFIG_X86_64
bool x86_do_native_syscall_64(struct pt_regs *regs, unsigned long nr);
void x86_tlb_clear_dyn_asids(bool keep_loaded);
#endif

struct cred *prepare_creds_from(const struct cred *old);
int commit_thread_creds(struct cred *new);
int set_one_prio(struct task_struct *p, int niceval, int error);
int set_user(struct cred *new);
void update_nproc_limit(const struct cred *new);
int prepare_setresuid(uid_t ruid, uid_t euid, uid_t suid, struct cred **result);
int prepare_setresgid(gid_t rgid, gid_t egid, gid_t sgid, struct cred **result);
int do_prlimit(struct task_struct *tsk, unsigned int resource,
	       struct rlimit *new_rlim, struct rlimit *old_rlim);
bool prepare_signal(int sig, struct task_struct *p, bool force);
int sigsuspend(sigset_t *set);
int __ptrace_may_access(struct task_struct *task, unsigned int mode);
bool __ptrace_detach(struct task_struct *tracer, struct task_struct *p);
long kernel_waitid(int which, pid_t upid, struct waitid_info *infop,
		   int options, struct rusage *ru);
long do_wait4(pid_t upid, int *status, int options, struct rusage *ru);
int fork_max_threads(void);

#ifdef CONFIG_TMPFS_XATTR
int shmem_setxattr(struct inode *inode, const char *name,
		   const void *value, size_t size, int flags);
#endif

/*
 * Hot top-level STATIC_CALL dispatch hooks.
 */
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_X86_64)
DECLARE_STATIC_CALL(darwin_x86_syscall_64,
		    bool(struct pt_regs *regs, long nr, bool *unixlib));

static __always_inline bool darwin_x86_handle_syscall_64(struct pt_regs *regs,
							 long nr, bool *unixlib)
{
	return static_call(darwin_x86_syscall_64)(regs, nr, unixlib);
}
#else
static inline bool darwin_x86_handle_syscall_64(struct pt_regs *regs, long nr,
						bool *unixlib)
{
	return false;
}
#endif

#ifdef CONFIG_BINFMT_MACHO
DECLARE_STATIC_CALL(darwin_commpage_time, void(const struct timekeeper *tk));

static __always_inline void darwin_update_commpage_time(const struct timekeeper *tk)
{
#ifdef CONFIG_HAVE_STATIC_CALL
	static_call(darwin_commpage_time)(tk);
#else
	if (READ_ONCE(STATIC_CALL_KEY(darwin_commpage_time).func))
		static_call(darwin_commpage_time)(tk);
#endif
}
#else
static inline void darwin_update_commpage_time(const struct timekeeper *tk) {}
#endif

/*
 * Per-object lifecycle & state fast-path hooks.
 */
#ifdef CONFIG_BINFMT_MACHO
extern const struct darwin_clone_args darwin_fork_args;

void darwin_task_free(struct task_struct *t);
int darwin_mm_dup(struct mm_struct *mm, const struct mm_struct *oldmm);
void darwin_mm_free(struct mm_struct *mm);
bool __darwin_mm_active(const struct mm_struct *mm);
void __darwin_mm_charge_anon(struct mm_struct *mm);
bool __darwin_mm_is_shared_submap(const struct mm_struct *mm);
bool __darwin_mm_borrows_shared_pmd(const struct mm_struct *mm);
bool __darwin_mm_has_shared_snapshot(const struct mm_struct *mm);
struct mm_struct *__darwin_mm_shared_submap_mm(const struct mm_struct *mm);
void __darwin_mm_exit_mmap(struct mm_struct *mm);
void __darwin_exit_to_user_mode_prepare(struct pt_regs *regs);
bool macho_thread_park(struct pt_regs *regs);
void macho_restartable_fixup(struct pt_regs *regs);
bool macho_restartable_fault_begin(struct pt_regs *regs);
void macho_restartable_fault_end(void);
bool __darwin_bprm_try_commit_files(struct linux_binprm *bprm);
void __darwin_bprm_free(struct linux_binprm *bprm);
void __darwin_inode_free(struct inode *inode);
int darwin_sb_init(struct super_block *s, const char *fs_name);
int darwin_sb_set_fs_type(struct super_block *s, const char *fs_name);
void darwin_sb_free(struct super_block *s);
void darwin_sb_nounlink_lock(struct super_block *s);
void darwin_sb_nounlink_unlock(struct super_block *s);
void darwin_socket_free(struct socket *sock);
void darwin_pid_ns_free(struct pid_namespace *ns);
void __darwin_session_release(struct pid *pid);
void __darwin_session_inherit(struct pid *sid, struct pid *old);
bool __darwin_bsd_dispatch(void);
int __darwin_fs_copy(struct fs_struct *dst, struct fs_struct *src);
void __darwin_fs_free(struct fs_struct *fs);
int __darwin_fs_replace_root(struct darwin_fs *dfs, const struct path *old,
			     const struct path *new);
void __darwin_fs_replace_mnt(struct darwin_fs *dfs, struct vfsmount *old_mnt,
			     struct vfsmount *new_mnt, struct vfsmount **out_old);
int darwin_set_fs_root(struct fs_struct *fs, const struct path *path);
void darwin_get_policy_root(struct fs_struct *fs, struct path *root);
int darwin_cached_parent_path(const struct path *root, const char *name,
			      struct path *path);
int darwin_tty_revoke_pty(const struct path *path);
int darwin_tty_revoke_slave(struct tty_struct *tty);
bool __darwin_unixlib_in_syscall(void);
void darwin_unixlib_syscall_exit(void);
bool __darwin_unixlib_get_root(struct path *out, bool rcu, unsigned int *seq);
bool darwin_unixlib_path_allowed(const struct path *path);
void darwin_unixlib_tag_mmap(struct file *file, unsigned long prot,
			     u32 *max_prot, vma_flags_t *vma_flags);
void darwin_unixlib_vma_closed(struct mm_struct *mm);
void darwin_fsevents_file_close(struct file *file);
void darwin_bump_devnode_gen(void);

static __always_inline bool darwin_unixlib_in_syscall(void)
{
	if (likely(!READ_ONCE(current->darwin)))
		return false;
	return __darwin_unixlib_in_syscall();
}

static __always_inline bool darwin_unixlib_get_root(struct path *out, bool rcu,
						    unsigned int *seq)
{
	if (likely(!READ_ONCE(current->darwin)))
		return false;
	return __darwin_unixlib_get_root(out, rcu, seq);
}

static __always_inline bool darwin_bsd_dispatch(void)
{
	if (likely(!READ_ONCE(current->darwin)))
		return false;
	return __darwin_bsd_dispatch();
}

static inline void darwin_task_init(struct task_struct *tsk)
{
	tsk->darwin = NULL;
}

static inline void darwin_mm_init(struct mm_struct *mm)
{
	mm->darwin = NULL;
}

static __always_inline bool darwin_mm_active(const struct mm_struct *mm)
{
	if (likely(!mm || !READ_ONCE(mm->darwin)))
		return false;
	return __darwin_mm_active(mm);
}

static inline const struct darwin_clone_args *darwin_sys_fork_args(void)
{
	return unlikely(darwin_mm_active(current->mm)) ? &darwin_fork_args : NULL;
}

static inline bool darwin_mm_is_shared_submap(const struct mm_struct *mm)
{
	if (likely(!mm || !READ_ONCE(mm->darwin)))
		return false;
	return __darwin_mm_is_shared_submap(mm);
}

static inline bool darwin_mm_has_shared_snapshot(const struct mm_struct *mm)
{
	if (likely(!mm || !READ_ONCE(mm->darwin)))
		return false;
	return __darwin_mm_has_shared_snapshot(mm);
}

static inline struct mm_struct *darwin_mm_shared_submap_mm(const struct mm_struct *mm)
{
	if (likely(!mm || !READ_ONCE(mm->darwin)))
		return NULL;
	return __darwin_mm_shared_submap_mm(mm);
}

static inline void darwin_mm_exit_mmap(struct mm_struct *mm)
{
	if (unlikely(mm && READ_ONCE(mm->darwin)))
		__darwin_mm_exit_mmap(mm);
}

static __always_inline void darwin_exit_to_user_mode_prepare(struct pt_regs *regs)
{
	if (unlikely(READ_ONCE(current->darwin)))
		__darwin_exit_to_user_mode_prepare(regs);
}

static __always_inline bool darwin_thread_park(struct pt_regs *regs)
{
	if (likely(!READ_ONCE(current->darwin)))
		return false;
	return macho_thread_park(regs);
}

static inline void darwin_restartable_fixup(struct pt_regs *regs)
{
	if (unlikely(READ_ONCE(current->darwin)))
		macho_restartable_fixup(regs);
}

static inline bool darwin_restartable_fault_begin(struct pt_regs *regs)
{
	if (likely(!READ_ONCE(current->darwin)))
		return false;
	return macho_restartable_fault_begin(regs);
}

static inline void darwin_restartable_fault_end(void)
{
	macho_restartable_fault_end();
}

static inline bool darwin_bprm_try_commit_files(struct linux_binprm *bprm)
{
	if (likely(!bprm || !bprm->darwin))
		return false;
	return __darwin_bprm_try_commit_files(bprm);
}

static inline void darwin_bprm_free(struct linux_binprm *bprm)
{
	if (unlikely(bprm && bprm->darwin))
		__darwin_bprm_free(bprm);
}

static inline void darwin_inode_init(struct inode *inode)
{
	RCU_INIT_POINTER(inode->i_darwin, NULL);
}

static inline void darwin_inode_free(struct inode *inode)
{
	if (unlikely(inode && rcu_access_pointer(inode->i_darwin)))
		__darwin_inode_free(inode);
}

static inline void darwin_pid_init(struct pid *pid)
{
	pid->darwin_session = NULL;
}

static inline void darwin_fdtable_init(struct fdtable *fdt)
{
	fdt->darwin = NULL;
}

static inline void darwin_fs_init(struct fs_struct *fs)
{
	fs->darwin = NULL;
}

static inline int darwin_fs_copy(struct fs_struct *dst, struct fs_struct *src)
{
	if (likely(!READ_ONCE(src->darwin)))
		return 0;
	return __darwin_fs_copy(dst, src);
}

static inline void darwin_fs_free(struct fs_struct *fs)
{
	if (unlikely(fs->darwin))
		__darwin_fs_free(fs);
}

static inline int darwin_fs_replace_root(struct fs_struct *fs,
					 const struct path *old,
					 const struct path *new)
{
	if (likely(!fs->darwin))
		return 0;
	return __darwin_fs_replace_root(fs->darwin, old, new);
}

static inline void darwin_fs_replace_mnt(struct fs_struct *fs,
					 struct vfsmount *old_mnt,
					 struct vfsmount *new_mnt,
					 struct vfsmount **out_old)
{
	if (unlikely(fs->darwin))
		__darwin_fs_replace_mnt(fs->darwin, old_mnt, new_mnt, out_old);
}

static inline void darwin_session_release(struct pid *pid)
{
	if (unlikely(pid && READ_ONCE(pid->darwin_session)))
		__darwin_session_release(pid);
}

static inline void darwin_session_inherit(struct pid *sid, struct pid *old)
{
	if (unlikely(old && READ_ONCE(old->darwin_session)))
		__darwin_session_inherit(sid, old);
}
#else /* !CONFIG_BINFMT_MACHO */
static inline void darwin_task_init(struct task_struct *tsk) {}
static inline void darwin_task_free(struct task_struct *t) {}
static inline void darwin_mm_init(struct mm_struct *mm) {}
static inline int darwin_mm_dup(struct mm_struct *mm,
				const struct mm_struct *oldmm)
{
	return 0;
}
static inline void darwin_mm_free(struct mm_struct *mm) {}
static inline bool darwin_mm_active(const struct mm_struct *mm)
{
	return false;
}
static inline const struct darwin_clone_args *darwin_sys_fork_args(void)
{
	return NULL;
}
static inline void darwin_fdtable_init(struct fdtable *fdt) {}
static inline bool darwin_unixlib_in_syscall(void) { return false; }
static inline void darwin_unixlib_syscall_exit(void) {}
static inline bool darwin_unixlib_get_root(struct path *out, bool rcu,
					   unsigned int *seq)
{
	return false;
}
static inline bool darwin_unixlib_path_allowed(const struct path *path)
{
	return true;
}
static inline void darwin_unixlib_tag_mmap(struct file *file, unsigned long prot,
					   u32 *max_prot,
					   vma_flags_t *vma_flags) {}
static inline void darwin_unixlib_vma_closed(struct mm_struct *mm) {}
static inline void darwin_fsevents_file_close(struct file *file) {}
static inline void darwin_bump_devnode_gen(void) {}
static inline bool darwin_mm_is_shared_submap(const struct mm_struct *mm)
{
	return false;
}
static inline bool darwin_mm_has_shared_snapshot(const struct mm_struct *mm)
{
	return false;
}
static inline struct mm_struct *darwin_mm_shared_submap_mm(const struct mm_struct *mm)
{
	return NULL;
}
static inline void darwin_mm_exit_mmap(struct mm_struct *mm) {}
static inline void darwin_exit_to_user_mode_prepare(struct pt_regs *regs) {}
static inline bool darwin_thread_park(struct pt_regs *regs)
{
	return false;
}
static inline void darwin_restartable_fixup(struct pt_regs *regs) {}
static inline bool darwin_restartable_fault_begin(struct pt_regs *regs)
{
	return false;
}
static inline void darwin_restartable_fault_end(void) {}
static inline bool darwin_bprm_try_commit_files(struct linux_binprm *bprm)
{
	return false;
}
static inline void darwin_bprm_free(struct linux_binprm *bprm) {}
static inline void darwin_inode_init(struct inode *inode) {}
static inline void darwin_inode_free(struct inode *inode) {}
static inline int darwin_sb_init(struct super_block *s, const char *fs_name)
{
	return 0;
}
static inline int darwin_sb_set_fs_type(struct super_block *s, const char *fs_name)
{
	return 0;
}
static inline void darwin_sb_free(struct super_block *s) {}
static inline void darwin_sb_nounlink_lock(struct super_block *s) {}
static inline void darwin_sb_nounlink_unlock(struct super_block *s) {}
static inline void darwin_socket_free(struct socket *sock) {}
static inline void darwin_pid_ns_free(struct pid_namespace *ns) {}
static inline void darwin_pid_init(struct pid *pid) {}
static inline void darwin_session_release(struct pid *pid) {}
static inline void darwin_session_inherit(struct pid *sid, struct pid *old) {}
static inline bool darwin_bsd_dispatch(void)
{
	return false;
}
static inline int __darwin_fs_copy(struct fs_struct *dst, struct fs_struct *src)
{
	return 0;
}
static inline void __darwin_fs_free(struct fs_struct *fs) {}
static inline int __darwin_fs_replace_root(struct darwin_fs *dfs,
					   const struct path *old,
					   const struct path *new)
{
	return 0;
}
static inline void __darwin_fs_replace_mnt(struct darwin_fs *dfs,
					   struct vfsmount *old_mnt,
					   struct vfsmount *new_mnt,
					   struct vfsmount **out_old) {}
static inline void darwin_fs_init(struct fs_struct *fs) {}
static inline int darwin_fs_copy(struct fs_struct *dst, struct fs_struct *src)
{
	return 0;
}
static inline void darwin_fs_free(struct fs_struct *fs) {}
static inline int darwin_fs_replace_root(struct fs_struct *fs,
					 const struct path *old,
					 const struct path *new)
{
	return 0;
}
static inline void darwin_fs_replace_mnt(struct fs_struct *fs,
					 struct vfsmount *old_mnt,
					 struct vfsmount *new_mnt,
					 struct vfsmount **out_old) {}
static inline int darwin_set_fs_root(struct fs_struct *fs,
				     const struct path *path)
{
	return 0;
}
static inline int darwin_cached_parent_path(const struct path *root,
					    const char *name,
					    struct path *path)
{
	return -EOPNOTSUPP;
}
static inline int darwin_tty_revoke_pty(const struct path *path)
{
	return -EOPNOTSUPP;
}
static inline int darwin_tty_revoke_slave(struct tty_struct *tty)
{
	return -EOPNOTSUPP;
}
#endif /* CONFIG_BINFMT_MACHO */

DEFINE_LOCK_GUARD_1(darwin_sb_nounlink, struct super_block,
		    darwin_sb_nounlink_lock(_T->lock),
		    darwin_sb_nounlink_unlock(_T->lock))

/*
 * arch/x86 hooks -> darwin/arch/x86/
 */
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_X86_64)
void darwin_x86_sync_submap_asids(bool keep_loaded);
void darwin_x86_activate_submap(struct mm_struct *next);
int darwin_x86_submap_same_mm(struct mm_struct *next, u16 prev_asid,
			      u64 next_tlb_gen);
void darwin_x86_finish_submap_switch(struct mm_struct *next);
void darwin_x86_cr4_update_umip_mm(struct mm_struct *mm);
bool darwin_x86_flush_submap_mm(struct mm_struct *mm);
void darwin_x86_ret_from_fork(struct pt_regs *regs);
void darwin_x86_copy_thread_regs(struct task_struct *p,
				 struct pt_regs *childregs,
				 const struct kernel_clone_args *args);
int darwin_x86_copy_thread_fork(struct task_struct *p, u64 clone_flags,
				const struct kernel_clone_args *args);
void darwin_x86_flush_thread(struct task_struct *tsk);
bool darwin_x86_signal_eintr(struct pt_regs *regs);
bool darwin_x86_handle_signal_frame(struct ksignal *ksig, struct pt_regs *regs,
				    bool *failed);
bool darwin_x86_debug_trap(struct pt_regs *regs, unsigned int trap);
unsigned long macho_shared_region_unmapped_area(struct file *filp,
						unsigned long addr,
						unsigned long len,
						unsigned long pgoff,
						unsigned long flags);
#else
static inline void darwin_x86_sync_submap_asids(bool keep_loaded) {}
static inline void darwin_x86_activate_submap(struct mm_struct *next) {}
static inline int darwin_x86_submap_same_mm(struct mm_struct *next,
					    u16 prev_asid, u64 next_tlb_gen)
{
	return 0;
}
static inline void darwin_x86_finish_submap_switch(struct mm_struct *next) {}
static inline void darwin_x86_cr4_update_umip_mm(struct mm_struct *mm) {}
static inline bool darwin_x86_flush_submap_mm(struct mm_struct *mm)
{
	return false;
}
static inline void darwin_x86_ret_from_fork(struct pt_regs *regs) {}
static inline void darwin_x86_copy_thread_regs(struct task_struct *p,
					       struct pt_regs *childregs,
					       const struct kernel_clone_args *args) {}
static inline int darwin_x86_copy_thread_fork(struct task_struct *p,
					      u64 clone_flags,
					      const struct kernel_clone_args *args)
{
	return 0;
}
static inline void darwin_x86_flush_thread(struct task_struct *tsk) {}
static inline bool darwin_x86_signal_eintr(struct pt_regs *regs)
{
	return false;
}
static inline bool darwin_x86_handle_signal_frame(struct ksignal *ksig,
						  struct pt_regs *regs,
						  bool *failed)
{
	return false;
}
static inline bool darwin_x86_debug_trap(struct pt_regs *regs, unsigned int trap)
{
	return false;
}
static inline unsigned long macho_shared_region_unmapped_area(struct file *filp,
							      unsigned long addr,
							      unsigned long len,
							      unsigned long pgoff,
							      unsigned long flags)
{
	return -ENOMEM;
}
#endif

/*
 * Process, credentials, scheduler, signals, ptrace, and fork hooks -> darwin/proc/
 */
#ifdef CONFIG_BINFMT_MACHO
void __darwin_cred_exit(struct task_struct *tsk);
void __darwin_cred_copy(struct task_struct *p, u64 clone_flags);
void __darwin_cred_note_commit(struct task_struct *task, const struct cred *old,
			       const struct cred *new, bool process_change);
const struct cred *__darwin_task_cred_rcu(const struct task_struct *task);
const struct cred *__darwin_get_task_cred(struct task_struct *task);
int __darwin_cred_refresh(void);
void macho_cred_fork(struct task_struct *child, bool thread);
void macho_cred_exec(bool enabled);

unsigned int __darwin_sched_effective_fair_penalty(const struct task_struct *p);
bool __darwin_sched_preempt_time_constraint(const struct task_struct *p,
					    const struct task_struct *donor);
void __darwin_sched_switching_to_fair(struct task_struct *p);
void __darwin_sched_fork(struct task_struct *p);
void macho_cpu_monitor_dispatch(struct task_struct *task);
void macho_cpu_monitor_account(struct task_struct *task);
#ifdef CONFIG_BLOCK
int __darwin_ioprio_limit(const struct task_struct *task, int prio);
bool __darwin_task_is_bg_io(const struct task_struct *task);
#endif

bool __darwin_sig_default_ignore(const struct task_struct *t, int sig);
bool __darwin_recalc_sigpending_tsk(struct task_struct *t);
void __darwin_signal_clear_spawn_stop(struct signal_struct *sig);
void darwin_notify_parent_exit(struct task_struct *tsk);
void darwin_orphan_reparented(struct task_struct *p);
void darwin_signal_watch_notify(struct task_struct *t, int sig,
				enum pid_type type, bool proc_notify);
bool __darwin_get_signal_synthetic(struct ksignal *ksig, int *signr,
				   u64 *epoch_out);
bool darwin_get_signal_ptrace(struct ksignal *ksig, int *signr,
			      enum pid_type type, u64 epoch, bool synthetic);

bool darwin_ptrace_attach_blocked(const struct task_struct *task);
bool darwin_ptrace_reanchor_tracer(struct task_struct *tracer,
				   struct task_struct *tracee);
void darwin_ptrace_unlink(struct task_struct *child);
bool macho_ptrace_group_traced(const struct task_struct *task);
void macho_ptrace_exec_anchor(struct task_struct *leader,
			      struct task_struct *thread);

void __darwin_fork_free_signal(struct signal_struct *sig);
void __darwin_mm_put(struct mm_struct *mm);
void __darwin_fork_mm_release(struct task_struct *tsk, struct mm_struct *mm);
void __darwin_fork_mm_exit_exec_release(struct task_struct *tsk);
int __darwin_fork_copy_mm(const struct kernel_clone_args *args,
			  struct mm_struct *oldmm, struct mm_struct *mm);
int __darwin_fork_copy_signal(struct signal_struct *sig);
int darwin_fork_copy_process_init(u64 clone_flags, struct task_struct *p,
				  const struct kernel_clone_args *args);
int darwin_fork_copy_process_sched(struct task_struct *p,
				   const struct kernel_clone_args *args);
void darwin_fork_copy_process_finish(u64 clone_flags, struct task_struct *p,
				     struct pid *pid,
				     const struct kernel_clone_args *args);
void darwin_fork_clone_before_trace(struct task_struct *p,
				    const struct kernel_clone_args *args);
void darwin_fork_clone_notify_child(struct task_struct *p, pid_t nr,
				    const struct kernel_clone_args *args);
void darwin_fork_clone_before_wake(struct task_struct *p,
				   const struct kernel_clone_args *args);

void macho_coalition_exit(struct task_struct *task);
void macho_coalition_account_write(const struct inode *inode, size_t bytes,
				   bool cancel);

static inline void darwin_cred_exit(struct task_struct *tsk)
{
	if (unlikely(READ_ONCE(tsk->darwin)))
		__darwin_cred_exit(tsk);
}

static inline void darwin_cred_copy(struct task_struct *p, u64 clone_flags)
{
	if (unlikely(READ_ONCE(p->darwin)))
		__darwin_cred_copy(p, clone_flags);
}

static inline void darwin_cred_note_commit(struct task_struct *task,
					   const struct cred *old,
					   const struct cred *new,
					   bool process_change)
{
	if (unlikely(process_change && task->mm && READ_ONCE(task->mm->darwin)))
		__darwin_cred_note_commit(task, old, new, process_change);
}

static __always_inline const struct cred *darwin_task_cred_rcu(const struct task_struct *task)
{
	if (likely(!task->signal || !rcu_access_pointer(task->signal->darwin)))
		return __task_cred(task);
	return __darwin_task_cred_rcu(task);
}

static inline const struct cred *darwin_get_task_cred(struct task_struct *task)
{
	if (likely(!task->signal || !rcu_access_pointer(task->signal->darwin)))
		return get_task_cred(task);
	return __darwin_get_task_cred(task);
}

static inline int darwin_cred_refresh(void)
{
	if (likely(!rcu_access_pointer(current->signal->darwin)))
		return 0;
	return __darwin_cred_refresh();
}

static inline void darwin_cred_fork(struct task_struct *child, bool thread)
{
	if (unlikely(rcu_access_pointer(current->signal->darwin)))
		macho_cred_fork(child, thread);
}

static inline void darwin_cred_exec_reset(void)
{
	if (unlikely(READ_ONCE(current->darwin) ||
		     rcu_access_pointer(current->signal->darwin)))
		macho_cred_exec(false);
}

static __always_inline unsigned int darwin_sched_effective_fair_penalty(const struct task_struct *p)
{
	if (likely(!READ_ONCE(p->darwin)))
		return 0;
	return __darwin_sched_effective_fair_penalty(p);
}

static __always_inline bool darwin_sched_preempt_time_constraint(const struct task_struct *p,
								 const struct task_struct *donor)
{
	if (likely(!READ_ONCE(p->darwin)))
		return false;
	return __darwin_sched_preempt_time_constraint(p, donor);
}

static inline void darwin_sched_switching_to_fair(struct task_struct *p)
{
	if (unlikely(READ_ONCE(p->darwin)))
		__darwin_sched_switching_to_fair(p);
}

static inline void darwin_sched_fork(struct task_struct *p)
{
	if (unlikely(READ_ONCE(p->darwin)))
		__darwin_sched_fork(p);
}

static __always_inline void darwin_cpu_monitor_dispatch(struct task_struct *next)
{
	if (unlikely(next->signal && rcu_access_pointer(next->signal->darwin)))
		macho_cpu_monitor_dispatch(next);
}

static __always_inline void darwin_cpu_monitor_account(struct task_struct *running)
{
	if (unlikely(running->signal && rcu_access_pointer(running->signal->darwin)))
		macho_cpu_monitor_account(running);
}

#ifdef CONFIG_BLOCK
static inline int darwin_ioprio_limit(const struct task_struct *task, int prio)
{
	if (likely(!READ_ONCE(task->darwin)))
		return prio;
	return __darwin_ioprio_limit(task, prio);
}

static inline bool darwin_task_is_bg_io(const struct task_struct *task)
{
	if (likely(!READ_ONCE(task->darwin)))
		return false;
	return __darwin_task_is_bg_io(task);
}
#endif

static inline bool darwin_sig_default_ignore(const struct task_struct *t, int sig)
{
	if (likely(!t->mm || !READ_ONCE(t->mm->darwin)))
		return false;
	return __darwin_sig_default_ignore(t, sig);
}

static inline bool darwin_recalc_sigpending_tsk(struct task_struct *t)
{
	if (likely((!t->signal || !rcu_access_pointer(t->signal->darwin)) &&
		   (!t->group_leader ||
		    !(READ_ONCE(t->group_leader->ptrace) & PT_MACHO))))
		return false;
	return __darwin_recalc_sigpending_tsk(t);
}

static inline void darwin_signal_clear_spawn_stop(struct signal_struct *sig)
{
	if (unlikely(sig && rcu_access_pointer(sig->darwin)))
		__darwin_signal_clear_spawn_stop(sig);
}

static inline bool darwin_get_signal_synthetic(struct ksignal *ksig, int *signr,
					       u64 *epoch_out)
{
	if (likely(!current->signal ||
		   !rcu_access_pointer(current->signal->darwin)))
		return false;
	return __darwin_get_signal_synthetic(ksig, signr, epoch_out);
}

static inline void darwin_fork_free_signal(struct signal_struct *sig)
{
	if (unlikely(sig && rcu_access_pointer(sig->darwin)))
		__darwin_fork_free_signal(sig);
}

static inline void darwin_mm_put(struct mm_struct *mm)
{
	if (unlikely(mm && READ_ONCE(mm->darwin)))
		__darwin_mm_put(mm);
}

static inline void darwin_fork_mm_release(struct task_struct *tsk,
					  struct mm_struct *mm)
{
	if (unlikely(READ_ONCE(tsk->darwin) || (mm && READ_ONCE(mm->darwin))))
		__darwin_fork_mm_release(tsk, mm);
}

static inline void darwin_fork_mm_exit_exec_release(struct task_struct *tsk)
{
	if (unlikely(READ_ONCE(tsk->darwin)))
		__darwin_fork_mm_exit_exec_release(tsk);
}

static inline int darwin_fork_copy_mm(const struct kernel_clone_args *args,
				      struct mm_struct *oldmm,
				      struct mm_struct *mm)
{
	if (likely(!oldmm || !READ_ONCE(oldmm->darwin)))
		return 0;
	return __darwin_fork_copy_mm(args, oldmm, mm);
}

static inline int darwin_fork_copy_signal(struct signal_struct *sig)
{
	if (likely(!rcu_access_pointer(current->signal->darwin)))
		return 0;
	return __darwin_fork_copy_signal(sig);
}

static inline void darwin_coalition_account_write(const struct inode *inode,
						  size_t bytes, bool cancel)
{
	if (unlikely(rcu_access_pointer(current->signal->darwin)))
		macho_coalition_account_write(inode, bytes, cancel);
}
#else /* !CONFIG_BINFMT_MACHO */
static inline void darwin_cred_exit(struct task_struct *tsk) {}
static inline void darwin_cred_copy(struct task_struct *p, u64 clone_flags) {}
static inline void darwin_cred_note_commit(struct task_struct *task,
					   const struct cred *old,
					   const struct cred *new,
					   bool process_change) {}
static __always_inline const struct cred *darwin_task_cred_rcu(const struct task_struct *task)
{
	return __task_cred(task);
}
static inline const struct cred *darwin_get_task_cred(struct task_struct *task)
{
	return get_task_cred(task);
}
static inline int darwin_cred_refresh(void)
{
	return 0;
}
static inline void darwin_cred_fork(struct task_struct *child, bool thread) {}
static inline void darwin_cred_exec_reset(void) {}
static inline unsigned int darwin_sched_effective_fair_penalty(const struct task_struct *p)
{
	return 0;
}
static inline bool darwin_sched_preempt_time_constraint(const struct task_struct *p,
							const struct task_struct *donor)
{
	return false;
}
static inline void darwin_sched_switching_to_fair(struct task_struct *p) {}
static inline void darwin_sched_fork(struct task_struct *p) {}
static inline void darwin_cpu_monitor_dispatch(struct task_struct *next) {}
static inline void darwin_cpu_monitor_account(struct task_struct *running) {}
#ifdef CONFIG_BLOCK
static inline int darwin_ioprio_limit(const struct task_struct *task, int prio)
{
	return prio;
}
static inline bool darwin_task_is_bg_io(const struct task_struct *task)
{
	return false;
}
#endif
static inline bool darwin_sig_default_ignore(const struct task_struct *t, int sig)
{
	return false;
}
static inline bool darwin_recalc_sigpending_tsk(struct task_struct *t)
{
	return false;
}
static inline void darwin_signal_clear_spawn_stop(struct signal_struct *sig) {}
static inline void darwin_notify_parent_exit(struct task_struct *tsk) {}
static inline void darwin_orphan_reparented(struct task_struct *p) {}
static inline void darwin_signal_watch_notify(struct task_struct *t,
					      int sig, enum pid_type type,
					      bool proc_notify) {}
static inline bool darwin_get_signal_synthetic(struct ksignal *ksig, int *signr,
					       u64 *epoch_out)
{
	return false;
}
static inline bool darwin_get_signal_ptrace(struct ksignal *ksig, int *signr,
					    enum pid_type type, u64 epoch,
					    bool synthetic)
{
	return false;
}
static inline bool darwin_ptrace_attach_blocked(const struct task_struct *task)
{
	return false;
}
static inline bool darwin_ptrace_reanchor_tracer(struct task_struct *tracer,
						 struct task_struct *tracee)
{
	return false;
}
static inline void darwin_ptrace_unlink(struct task_struct *child) {}
static inline bool macho_ptrace_group_traced(const struct task_struct *task)
{
	return false;
}
static inline void macho_ptrace_exec_anchor(struct task_struct *leader,
					    struct task_struct *thread) {}
static inline void darwin_fork_free_signal(struct signal_struct *sig) {}
static inline void darwin_mm_put(struct mm_struct *mm) {}
static inline void darwin_fork_mm_release(struct task_struct *tsk,
					  struct mm_struct *mm) {}
static inline void darwin_fork_mm_exit_exec_release(struct task_struct *tsk) {}
static inline int darwin_fork_copy_mm(const struct kernel_clone_args *args,
				      struct mm_struct *oldmm,
				      struct mm_struct *mm)
{
	return 0;
}
static inline int darwin_fork_copy_signal(struct signal_struct *sig)
{
	return 0;
}
static inline int darwin_fork_copy_process_init(u64 clone_flags,
						struct task_struct *p,
						const struct kernel_clone_args *args)
{
	return 0;
}
static inline int darwin_fork_copy_process_sched(struct task_struct *p,
						 const struct kernel_clone_args *args)
{
	return 0;
}
static inline void darwin_fork_copy_process_finish(u64 clone_flags,
						   struct task_struct *p,
						   struct pid *pid,
						   const struct kernel_clone_args *args) {}
static inline void darwin_fork_clone_before_trace(struct task_struct *p,
						  const struct kernel_clone_args *args) {}
static inline void darwin_fork_clone_notify_child(struct task_struct *p, pid_t nr,
						  const struct kernel_clone_args *args) {}
static inline void darwin_fork_clone_before_wake(struct task_struct *p,
						 const struct kernel_clone_args *args) {}
static inline void macho_coalition_exit(struct task_struct *task) {}
static inline void darwin_coalition_account_write(const struct inode *inode,
						  size_t bytes, bool cancel) {}
#endif /* CONFIG_BINFMT_MACHO */

/*
 * FD guards, watched FDs, VFS, execve, and kqueue hooks -> darwin/vfs/
 */
#ifdef CONFIG_BINFMT_MACHO
int darwin_fdtable_prepare(struct fdtable *fdt);
void darwin_fdtable_free(struct fdtable *fdt);
void darwin_fdtable_retire_embedded(struct fdtable *fdt);
void darwin_fdtable_copy(struct fdtable *nfdt, const struct fdtable *ofdt);
void darwin_fdtable_copy_guard(struct fdtable *nfdt, const struct fdtable *ofdt,
			       unsigned int fd);
bool __darwin_fdtable_has_guards(const struct fdtable *fdt);
u32 __darwin_fd_guard_flags(const struct fdtable *fdt, unsigned int fd);
void __darwin_clear_fd_guard(struct fdtable *fdt, unsigned int fd);
void __darwin_close_watched_fd(struct files_struct *files, struct fdtable *fdt,
			       unsigned int fd, struct file *file);
int __darwin_take_fd_check(const struct fdtable *fdt, unsigned int fd,
			   const u64 *guard);

struct file *fget_darwin_dup(unsigned int fd);
struct file *fget_darwin_allowed(unsigned int fd, u32 deny);
struct file *fget_task_darwin_allowed(struct task_struct *task, unsigned int fd,
				      u32 deny);
struct fd fdget_guard(unsigned int fd, struct darwin_fd_guard *guard);
struct fd fdget_raw_guard(unsigned int fd, struct darwin_fd_guard *guard);
struct fd fdget_pos_guard(unsigned int fd, struct darwin_fd_guard *guard);

void macho_inode_cs_invalidate(struct inode *inode);
void macho_inode_cs_free(struct inode *inode);
int macho_acl_permission(struct mnt_idmap *idmap, struct inode *inode, int mask);
int darwin_inode_set_acl_deny(struct inode *inode, u32 rights);
u32 darwin_inode_get_acl_deny(const struct inode *inode);
int darwin_shm_check_open(struct dentry *dentry, int open_flag);
void darwin_sem_purge_namespace(u64 ns_id);
bool macho_inode_no_xattr(struct inode *inode, bool user_only);
int macho_register_fs_type(const char *name);
void macho_unregister_fs_type(const char *name);
bool macho_fs_type_registered(const char *name);
long macho_poll(struct pollfd __user *ufds, unsigned int nfds,
		int timeout_msecs);
void macho_vnode_notify_inode(struct inode *inode, u32 notes);
void macho_proc_notify(struct task_struct *task, u32 note, int status);
void macho_fs_event_signal(u32 hint);
#if defined(CONFIG_BLOCK) && defined(CONFIG_TMPFS)
void macho_apfs_notify_umount(struct super_block *sb);
#else
static inline void macho_apfs_notify_umount(struct super_block *sb) {}
#endif
bool macho_vfs_ignore_node_permissions(void);
bool macho_vfs_skip_mtime_update(void);
#ifdef CONFIG_BLOCK
bool macho_diskimage_is_gendisk(const struct gendisk *disk);
#endif
struct file *macho_file_open(int dfd, struct filename *name,
			     const struct open_flags *op,
			     struct files_struct *files,
			     struct darwin_open_file_info *info);
void macho_set_reserved_cloexec(unsigned int fd);
#ifdef CONFIG_FILE_LOCKING
int macho_flock_file(struct file *file, unsigned int cmd);
int fcntl_setlk_timeout(unsigned int fd, struct file *filp, unsigned int cmd,
			struct flock *flock, ktime_t timeout);
#else
static inline int macho_flock_file(struct file *file, unsigned int cmd)
{
	return -EOPNOTSUPP;
}
static inline int fcntl_setlk_timeout(unsigned int fd, struct file *filp,
				      unsigned int cmd, struct flock *flock,
				      ktime_t timeout)
{
	return -EACCES;
}
#endif

struct files_struct *namei_macho_fd_files(struct task_struct *task);
void namei_macho_fd_link(const struct darwin_fd_link *link);
void __macho_parse_path(struct filename *name);
static __always_inline void macho_parse_path(struct filename *name)
{
	const char *path = name->name;

	if (likely(path[0] != '/' || path[1] != '.'))
		return;
	__macho_parse_path(name);
}
int macho_path_check_unique(const struct dentry *dentry);
struct files_struct *nd_macho_fd_files(const struct nameidata *nd);
bool nd_try_set_macho_fd_link(struct nameidata *nd,
			      const struct darwin_fd_link *link);
int macho_open_fd_link(struct filename *name, const struct path *nd_path,
		       unsigned int nd_flags, u32 guard_flags,
		       const struct open_flags *op, struct file *file);
bool macho_rename_same_volume(const struct path *old_path,
			      const struct path *new_path);

int macho_bprm_admit_non_macho(const struct linux_binprm *bprm);
bool macho_bprm_reject_seccomp(const struct linux_binprm *bprm);
int macho_bprm_init_spawn(struct linux_binprm *bprm, bool recovery_spawn,
			  const struct darwin_spawn_exec *spawn);
bool __darwin_exec_keep_old_hiwater(void);
void __darwin_exec_clear_shared_fork(void);
int __darwin_bprm_apply_pgroup(const struct linux_binprm *bprm);
void __darwin_bprm_before_exec_mmap(struct linux_binprm *bprm);
void __darwin_exec_after_mmap(struct task_struct *me);
bool __darwin_bprm_is_recovery_spawn(const struct linux_binprm *bprm);
void __darwin_bprm_finish_exec(const struct linux_binprm *bprm);
int __darwin_bprm_elf_check(struct linux_binprm *bprm, bool has_interpreter,
			    u16 *saved);
void __darwin_bprm_elf_restore(struct linux_binprm *bprm, u16 saved);
void darwin_bprm_note_script(struct linux_binprm *bprm);

static inline bool darwin_fdtable_has_guards(const struct fdtable *fdt)
{
	if (likely(!READ_ONCE(fdt->darwin)))
		return false;
	return __darwin_fdtable_has_guards(fdt);
}

static inline u32 darwin_fd_guard_flags(const struct fdtable *fdt,
					unsigned int fd)
{
	if (likely(!READ_ONCE(fdt->darwin)))
		return 0;
	return __darwin_fd_guard_flags(fdt, fd);
}

static inline void darwin_clear_fd_guard(struct fdtable *fdt, unsigned int fd)
{
	if (unlikely(READ_ONCE(fdt->darwin)))
		__darwin_clear_fd_guard(fdt, fd);
}

static inline void darwin_close_watched_fd(struct files_struct *files,
					   struct fdtable *fdt,
					   unsigned int fd, struct file *file)
{
	if (unlikely(READ_ONCE(fdt->darwin)))
		__darwin_close_watched_fd(files, fdt, fd, file);
}

static inline int darwin_take_fd_check(const struct fdtable *fdt,
				       unsigned int fd, const u64 *guard)
{
	if (likely(!guard && !READ_ONCE(fdt->darwin)))
		return 0;
	return __darwin_take_fd_check(fdt, fd, guard);
}

static inline void darwin_inode_cs_invalidate(struct inode *inode)
{
	if (unlikely(inode && rcu_access_pointer(inode->i_darwin)))
		macho_inode_cs_invalidate(inode);
}

static inline int darwin_acl_permission(struct mnt_idmap *idmap,
					struct inode *inode, int mask)
{
	if (likely(!rcu_access_pointer(inode->i_darwin)))
		return 0;
	return macho_acl_permission(idmap, inode, mask);
}

static inline void darwin_xattr_cs_invalidate(struct inode *inode,
					      const char *name)
{
	if (unlikely(inode && rcu_access_pointer(inode->i_darwin)) &&
	    (str_has_prefix(name, "user.darwin.com.apple.cs.") ||
	     !strcmp(name, "trusted.darwin.bsd_flags")))
		macho_inode_cs_invalidate(inode);
}

static inline bool darwin_vfs_ignore_node_permissions(void)
{
	if (likely(!READ_ONCE(current->darwin) &&
		   !rcu_access_pointer(current->signal->darwin)))
		return false;
	return macho_vfs_ignore_node_permissions();
}

static inline bool darwin_vfs_ignore_ownership(const struct inode *inode)
{
	return unlikely(inode->i_sb->s_iflags & SB_I_MACHO_IGNORE_OWNERSHIP) &&
	       current->mm && READ_ONCE(current->mm->darwin) &&
	       !uid_eq(current_fsuid(), GLOBAL_ROOT_UID);
}

static inline bool darwin_vfs_skip_mtime_update(void)
{
	if (likely(!READ_ONCE(current->darwin) &&
		   !rcu_access_pointer(current->signal->darwin)))
		return false;
	return macho_vfs_skip_mtime_update();
}

static inline bool darwin_exec_keep_old_hiwater(void)
{
	if (likely(!READ_ONCE(current->darwin)))
		return true;
	return __darwin_exec_keep_old_hiwater();
}

static inline void darwin_exec_clear_shared_fork(void)
{
	if (unlikely(READ_ONCE(current->darwin)))
		__darwin_exec_clear_shared_fork();
}

static inline int darwin_bprm_admit_non_macho(const struct linux_binprm *bprm)
{
	if (likely(!bprm->darwin))
		return 0;
	return macho_bprm_admit_non_macho(bprm);
}

static inline int darwin_bprm_apply_pgroup(const struct linux_binprm *bprm)
{
	if (likely(!bprm->darwin))
		return 0;
	return __darwin_bprm_apply_pgroup(bprm);
}

static inline void darwin_bprm_before_exec_mmap(struct linux_binprm *bprm)
{
	if (unlikely(READ_ONCE(current->darwin)))
		__darwin_bprm_before_exec_mmap(bprm);
}

static inline void darwin_exec_after_mmap(struct task_struct *me)
{
	if (unlikely(READ_ONCE(me->darwin) ||
		     rcu_access_pointer(me->signal->darwin)))
		__darwin_exec_after_mmap(me);
}

static inline bool darwin_bprm_reject_seccomp(const struct linux_binprm *bprm)
{
	if (likely(!bprm->darwin))
		return false;
	return macho_bprm_reject_seccomp(bprm);
}

static inline bool darwin_bprm_is_recovery_spawn(const struct linux_binprm *bprm)
{
	if (likely(!bprm->darwin))
		return false;
	return __darwin_bprm_is_recovery_spawn(bprm);
}

static inline void darwin_bprm_finish_exec(const struct linux_binprm *bprm)
{
	if (unlikely(bprm->darwin))
		__darwin_bprm_finish_exec(bprm);
}

static inline int darwin_bprm_elf_check(struct linux_binprm *bprm,
					bool has_interpreter, u16 *saved)
{
	if (likely(!bprm->darwin))
		return 0;
	return __darwin_bprm_elf_check(bprm, has_interpreter, saved);
}

static inline void darwin_bprm_elf_restore(struct linux_binprm *bprm, u16 saved)
{
	if (unlikely(saved))
		__darwin_bprm_elf_restore(bprm, saved);
}
#else /* !CONFIG_BINFMT_MACHO */
static inline int darwin_fdtable_prepare(struct fdtable *fdt)
{
	return 0;
}
static inline void darwin_fdtable_free(struct fdtable *fdt) {}
static inline void darwin_fdtable_retire_embedded(struct fdtable *fdt) {}
static inline void darwin_fdtable_copy(struct fdtable *nfdt,
				       const struct fdtable *ofdt) {}
static inline void darwin_fdtable_copy_guard(struct fdtable *nfdt,
					     const struct fdtable *ofdt,
					     unsigned int fd) {}
static inline bool darwin_fdtable_has_guards(const struct fdtable *fdt)
{
	return false;
}
static inline u32 darwin_fd_guard_flags(const struct fdtable *fdt,
					unsigned int fd)
{
	return 0;
}
static inline void darwin_clear_fd_guard(struct fdtable *fdt, unsigned int fd) {}
static inline void darwin_close_watched_fd(struct files_struct *files,
					   struct fdtable *fdt,
					   unsigned int fd, struct file *file) {}
static inline int darwin_take_fd_check(const struct fdtable *fdt,
				       unsigned int fd, const u64 *guard)
{
	return guard ? -EINVAL : 0;
}

static inline struct file *fget_darwin_dup(unsigned int fd)
{
	return fget(fd);
}
static inline struct file *fget_darwin_allowed(unsigned int fd, u32 deny)
{
	return fget_raw(fd);
}
static inline struct file *fget_task_darwin_allowed(struct task_struct *task,
						    unsigned int fd, u32 deny)
{
	return fget_task(task, fd);
}
static inline struct fd fdget_guard(unsigned int fd,
				    struct darwin_fd_guard *guard)
{
	return fdget(fd);
}
static inline struct fd fdget_raw_guard(unsigned int fd,
					struct darwin_fd_guard *guard)
{
	return fdget_raw(fd);
}
static inline struct fd fdget_pos_guard(unsigned int fd,
					struct darwin_fd_guard *guard)
{
	return fdget_pos(fd);
}

static inline void darwin_inode_cs_invalidate(struct inode *inode) {}
static inline int darwin_acl_permission(struct mnt_idmap *idmap,
					struct inode *inode, int mask)
{
	return 0;
}
static inline int darwin_inode_set_acl_deny(struct inode *inode, u32 rights)
{
	return 0;
}
static inline u32 darwin_inode_get_acl_deny(const struct inode *inode)
{
	return 0;
}
static inline int darwin_shm_check_open(struct dentry *dentry, int open_flag)
{
	return 0;
}
static inline void darwin_sem_purge_namespace(u64 ns_id) {}
static inline void darwin_xattr_cs_invalidate(struct inode *inode,
					      const char *name) {}
static inline int macho_register_fs_type(const char *name)
{
	return 0;
}
static inline void macho_unregister_fs_type(const char *name) {}
static inline void macho_vnode_notify_inode(struct inode *inode, u32 notes) {}
static inline void macho_proc_notify(struct task_struct *task, u32 note,
				     int status) {}
static inline void macho_fs_event_signal(u32 hint) {}
static inline void macho_apfs_notify_umount(struct super_block *sb) {}
static inline bool darwin_vfs_ignore_node_permissions(void)
{
	return false;
}
static inline bool darwin_vfs_ignore_ownership(const struct inode *inode)
{
	return false;
}
static inline bool darwin_vfs_skip_mtime_update(void)
{
	return false;
}
static inline int macho_flock_file(struct file *file, unsigned int cmd)
{
	return -EOPNOTSUPP;
}
static inline struct files_struct *namei_macho_fd_files(struct task_struct *task)
{
	return NULL;
}
static inline void namei_macho_fd_link(const struct darwin_fd_link *link) {}
static inline void macho_parse_path(struct filename *name) {}
static inline int macho_path_check_unique(const struct dentry *dentry)
{
	return 0;
}
static inline bool macho_rename_same_volume(const struct path *old_path,
					    const struct path *new_path)
{
	return false;
}
static inline bool darwin_exec_keep_old_hiwater(void)
{
	return true;
}
static inline void darwin_exec_clear_shared_fork(void) {}
static inline int darwin_bprm_admit_non_macho(const struct linux_binprm *bprm)
{
	return 0;
}
static inline int darwin_bprm_apply_pgroup(const struct linux_binprm *bprm)
{
	return 0;
}
static inline void darwin_bprm_before_exec_mmap(struct linux_binprm *bprm) {}
static inline void darwin_exec_after_mmap(struct task_struct *me) {}
static inline bool darwin_bprm_reject_seccomp(const struct linux_binprm *bprm)
{
	return false;
}
static inline bool darwin_bprm_is_recovery_spawn(const struct linux_binprm *bprm)
{
	return false;
}
static inline void darwin_bprm_finish_exec(const struct linux_binprm *bprm) {}
static inline int darwin_bprm_elf_check(struct linux_binprm *bprm,
					bool has_interpreter, u16 *saved)
{
	return 0;
}
static inline void darwin_bprm_elf_restore(struct linux_binprm *bprm,
					   u16 saved) {}
static inline void darwin_bprm_note_script(struct linux_binprm *bprm) {}
#endif /* CONFIG_BINFMT_MACHO */

DEFINE_CLASS(fd_guard, struct fd, fdput(_T), fdget_guard(fd, guard),
	     int fd, struct darwin_fd_guard *guard)
DEFINE_CLASS(fd_raw_guard, struct fd, fdput(_T), fdget_raw_guard(fd, guard),
	     int fd, struct darwin_fd_guard *guard)
DEFINE_CLASS(fd_pos_guard, struct fd, fdput_pos(_T), fdget_pos_guard(fd, guard),
	     int fd, struct darwin_fd_guard *guard)

static inline int darwin_write_guard(const struct file *file,
				     const struct darwin_fd_guard *fd_guard,
				     const u64 *guard)
{
#ifdef CONFIG_BINFMT_MACHO
	if (guard) {
		if (!fd_guard->flags)
			return -EINVAL;
		if (fd_guard->token != *guard)
			return -EPERM;
	} else if ((file->f_mode & FMODE_WRITE) &&
		   (fd_guard->flags & DARWIN_GUARD_WRITE)) {
		return -EPERM;
	}
#endif
	return 0;
}

/*
 * Namei path resolution flags & inline policy helpers
 */
enum {
	MACHO_RESOLVE_NOFOLLOW_ANY = BIT(0),
	MACHO_RESOLVE_NODOTDOT = BIT(1),
	MACHO_RESOLVE_UNIQUE = BIT(5),
	MACHO_RESOLVE_NOQUARANTINE = BIT(7),
	MACHO_RESOLVE_VALID = GENMASK(8, 0),
	MACHO_RESOLVE_SUPPORTED = MACHO_RESOLVE_NOFOLLOW_ANY |
				  MACHO_RESOLVE_NODOTDOT |
				  MACHO_RESOLVE_UNIQUE |
				  MACHO_RESOLVE_NOQUARANTINE,
};

#define LOOKUP_MACHO_UNIQUE		BIT(29)
#define LOOKUP_MACHO_TRAILING_NOFOLLOW	BIT(30)

static inline int macho_path_policy(const struct filename *name)
{
#ifdef CONFIG_BINFMT_MACHO
	if (!IS_ERR_OR_NULL(name))
		return name->macho_resolve;
#endif
	return 0;
}

static inline bool macho_path_has_resolve(const struct filename *name,
					  unsigned int flag)
{
	int policy = macho_path_policy(name);

	return policy > 0 && ((unsigned int)policy & flag) != 0;
}

static inline unsigned int macho_path_last_flags(const struct filename *name,
						 const struct qstr *last)
{
	int policy = macho_path_policy(name);
	unsigned int flags = 0;

	if (policy <= 0)
		return 0;
	if (policy & MACHO_RESOLVE_UNIQUE)
		flags |= LOOKUP_MACHO_UNIQUE;
	if ((policy & MACHO_RESOLVE_NOFOLLOW_ANY) &&
	    last->name[last->len] == '/')
		flags |= LOOKUP_MACHO_TRAILING_NOFOLLOW;
	return flags;
}

/*
 * VM, memory pressure, and shared-region PMD borrowing hooks -> darwin/vm/
 */
#ifdef CONFIG_BINFMT_MACHO
int macho_munmap_permanent(unsigned long start, size_t len);
int macho_check_private_copy_range(struct mm_struct *mm, unsigned long start,
				   unsigned long end, unsigned long prot);
int macho_check_mprotect_max_range(struct mm_struct *mm, unsigned long start,
				   unsigned long end, vm_flags_t maximum);
bool macho_mprotect_deny_wx(struct vm_area_struct *vma, vm_flags_t newflags);
void macho_pressure_reclaim(bool stalled);
void macho_submap_note_tlb_unmap(void);
void macho_submap_flush_tlb_pending(void);
#else
static inline int macho_munmap_permanent(unsigned long start, size_t len)
{
	return -EACCES;
}
static inline int macho_check_private_copy_range(struct mm_struct *mm,
						 unsigned long start,
						 unsigned long end,
						 unsigned long prot)
{
	return -EOPNOTSUPP;
}
static inline int macho_check_mprotect_max_range(struct mm_struct *mm,
						 unsigned long start,
						 unsigned long end,
						 vm_flags_t maximum)
{
	return -EOPNOTSUPP;
}
static inline bool macho_mprotect_deny_wx(struct vm_area_struct *vma,
					  vm_flags_t newflags)
{
	return false;
}
static inline void macho_pressure_reclaim(bool stalled) {}
static inline void macho_submap_note_tlb_unmap(void) {}
static inline void macho_submap_flush_tlb_pending(void) {}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
void __macho_copy_borrowed_pmd(struct vm_area_struct *dst_vma,
			       struct mm_struct *src_mm, pmd_t *dst_pmd,
			       pmd_t *src_pmd, unsigned long addr,
			       unsigned long next);
void __macho_unshare_pmd_tlb(struct mmu_gather *tlb, pmd_t *pmd,
			     unsigned long addr);
bool __macho_handle_shared_pmd_fault(struct vm_fault *vmf, vm_fault_t *ret);

static inline bool macho_copy_borrowed_pmd(struct vm_area_struct *dst_vma,
					   struct mm_struct *src_mm,
					   pmd_t *dst_pmd, pmd_t *src_pmd,
					   unsigned long addr,
					   unsigned long next)
{
	if (!pmd_is_macho_shared_borrow_addr(src_mm, addr, *src_pmd))
		return false;
	__macho_copy_borrowed_pmd(dst_vma, src_mm, dst_pmd, src_pmd,
				  addr, next);
	return true;
}

static inline bool macho_unshare_pmd_tlb(struct mm_struct *mm,
					 struct mmu_gather *tlb, pmd_t *pmd,
					 unsigned long addr)
{
	if (!pmd_is_macho_shared_borrow_addr(mm, addr, *pmd))
		return false;
	__macho_unshare_pmd_tlb(tlb, pmd, addr);
	return true;
}

static inline bool macho_handle_shared_pmd_fault(struct vm_fault *vmf,
						 vm_fault_t *ret)
{
	if (likely(vmf->address < MACHO_SHARED_REGION_START_ADDR ||
		   vmf->address >= MACHO_SHARED_REGION_END_ADDR))
		return false;
	return __macho_handle_shared_pmd_fault(vmf, ret);
}
#else
static inline bool macho_copy_borrowed_pmd(struct vm_area_struct *dst_vma,
					   struct mm_struct *src_mm,
					   pmd_t *dst_pmd, pmd_t *src_pmd,
					   unsigned long addr,
					   unsigned long next)
{
	return false;
}

static inline bool macho_unshare_pmd_tlb(struct mm_struct *mm,
					 struct mmu_gather *tlb, pmd_t *pmd,
					 unsigned long addr)
{
	return false;
}

static inline bool macho_handle_shared_pmd_fault(struct vm_fault *vmf,
						 vm_fault_t *ret)
{
	return false;
}
#endif

/*
 * Block, networking, evdev, and OSS hooks -> darwin/{block,net,input,audio}/
 */
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_BLOCK)
void macho_disk_write_closed(struct gendisk *disk);
#else
static inline void macho_disk_write_closed(struct gendisk *disk) {}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_INET)
bool darwin_ping_allow_unpriv(void);
void darwin_ping_v4_save_id(struct sock *sk, __be16 id);
bool darwin_ping_v4_recvmsg(struct sock *sk, struct sk_buff *skb, int family,
			    struct msghdr *msg, size_t len,
			    int *copied_out, int *err_out);
void darwin_raw_send_hdrinc(struct iphdr *iph);
bool darwin_raw_recvmsg(struct sock *sk, struct sk_buff *skb,
			struct msghdr *msg, size_t len,
			size_t *copied_out, int *err_out);
#else
static inline bool darwin_ping_allow_unpriv(void)
{
	return false;
}
static inline void darwin_ping_v4_save_id(struct sock *sk, __be16 id) {}
static inline bool darwin_ping_v4_recvmsg(struct sock *sk, struct sk_buff *skb,
					  int family, struct msghdr *msg,
					  size_t len, int *copied_out,
					  int *err_out)
{
	return false;
}
static inline void darwin_raw_send_hdrinc(struct iphdr *iph) {}
static inline bool darwin_raw_recvmsg(struct sock *sk, struct sk_buff *skb,
				      struct msghdr *msg, size_t len,
				      size_t *copied_out, int *err_out)
{
	return false;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && IS_ENABLED(CONFIG_INPUT_EVDEV)
int darwin_evdev_open(struct evdev_client *client, struct file *file);
void darwin_evdev_sync(struct evdev_client *client);
void darwin_evdev_release(struct evdev_client *client);
ssize_t darwin_evdev_read(struct evdev_client *client, char __user *buffer,
			  size_t count);
#else
static inline int darwin_evdev_open(struct evdev_client *client,
				    struct file *file)
{
	return 0;
}
static inline void darwin_evdev_sync(struct evdev_client *client) {}
static inline void darwin_evdev_release(struct evdev_client *client) {}
static inline ssize_t darwin_evdev_read(struct evdev_client *client,
					char __user *buffer, size_t count)
{
	return -EINVAL;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_TMPFS)
struct vfsmount *shmem_darwin_mount(struct user_namespace *user_ns);
#endif

static inline bool darwin_shm_backing(const struct path *path)
{
#ifdef CONFIG_BINFMT_MACHO
	return unlikely(path && path->mnt &&
			(path->mnt->mnt_sb->s_iflags & SB_I_DARWIN_SHM));
#else
	return false;
#endif
}

#if defined(CONFIG_SECURITY_DARWIN_SANDBOX) && defined(CONFIG_TTY)
void darwin_sandbox_pty_grant(struct tty_struct *master_tty,
			      struct dentry *slave_dentry);
void darwin_sandbox_pty_revoke(struct tty_struct *master_tty);
#else
static inline void darwin_sandbox_pty_grant(struct tty_struct *master_tty,
					    struct dentry *slave_dentry) {}
static inline void darwin_sandbox_pty_revoke(struct tty_struct *master_tty) {}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_TTY)
bool darwin_tty_file_revoked(const struct file *file);
#else
static inline bool darwin_tty_file_revoked(const struct file *file)
{
	return false;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SYSVIPC)
static inline bool darwin_sysv_ipc(void)
{
	return darwin_bsd_dispatch();
}
unsigned long darwin_sysv_copy_msqid_to_user(void __user *buf,
					     const struct msqid64_ds *in);
int darwin_sysv_copy_msqid_from_user(struct msqid64_ds *out,
				     const void __user *buf);
unsigned long darwin_sysv_copy_semid_to_user(void __user *buf,
					     const struct semid64_ds *in);
int darwin_sysv_copy_semid_from_user(struct semid64_ds *out,
				     const void __user *buf);
unsigned long darwin_sysv_copy_shmid_to_user(void __user *buf,
					     const struct shmid64_ds *in);
int darwin_sysv_copy_shmid_from_user(struct shmid64_ds *out,
				     const void __user *buf);
#else
static inline bool darwin_sysv_ipc(void)
{
	return false;
}
static inline unsigned long darwin_sysv_copy_msqid_to_user(void __user *buf,
							   const struct msqid64_ds *in)
{
	return -EINVAL;
}
static inline int darwin_sysv_copy_msqid_from_user(struct msqid64_ds *out,
						   const void __user *buf)
{
	return -EINVAL;
}
static inline unsigned long darwin_sysv_copy_semid_to_user(void __user *buf,
							   const struct semid64_ds *in)
{
	return -EINVAL;
}
static inline int darwin_sysv_copy_semid_from_user(struct semid64_ds *out,
						   const void __user *buf)
{
	return -EINVAL;
}
static inline unsigned long darwin_sysv_copy_shmid_to_user(void __user *buf,
							   const struct shmid64_ds *in)
{
	return -EINVAL;
}
static inline int darwin_sysv_copy_shmid_from_user(struct shmid64_ds *out,
						   const void __user *buf)
{
	return -EINVAL;
}
#endif

#ifdef CONFIG_BINFMT_MACHO
bool darwin_sip_installer_exempt(void);
#else
static inline bool darwin_sip_installer_exempt(void)
{
	return false;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && IS_ENABLED(CONFIG_SND_PCM_OSS)
void darwin_snd_pcm_oss_init_substream(struct file *file,
				       struct snd_pcm_substream *substream,
				       int stream);
#else
static inline void darwin_snd_pcm_oss_init_substream(struct file *file,
						     struct snd_pcm_substream *substream,
						     int stream) {}
#endif

#endif /* _LINUX_DARWIN_H */
