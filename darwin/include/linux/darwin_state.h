/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * Private Darwin subsystem per-object state structures (single-pointer slots on
 * upstream kernel objects). Only included inside linux/darwin/.
 */
#ifndef _DARWIN_STATE_H
#define _DARWIN_STATE_H

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/compiler.h>
#include <linux/darwin.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/list.h>
#include <linux/mm_types.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/types.h>

struct cache_snapshot;
struct cred;
struct macho_amfi_cs;
struct macho_amfi_proc;
struct macho_amfi_spawn;
struct macho_audit_session;
struct macho_coalition;
struct macho_cpu_monitor;
struct macho_exception_wait;
struct macho_fd_guard;
struct macho_fs_type;
struct macho_host_exceptions;
struct macho_inode_cs;
struct macho_ipc;
struct macho_kext_catalog;
struct macho_persona_table;
struct macho_pthread;
struct macho_qtn_mount;
struct macho_qtn_state;
struct macho_resp_state;
struct macho_sandbox_entitlements;
struct macho_sandbox_mm_cache;
struct macho_sandbox_state;
struct macho_sb_ref_table;
struct macho_signal_delivery;
struct macho_spawn_bootstrap;
struct macho_spawn_fd_stage;
struct macho_spawn_ports;
struct macho_surface_client;
struct macho_user_thread;
struct macho_work_interval;

#define UNIXLIB_IP_CACHE_SLOTS		8
#define UNIXLIB_NEG_IP_CACHE_SLOTS	4

/*
 * Per-thread state attached via task_struct::darwin (collapses all former
 * task_struct::macho_* and sched_entity::macho_* fields).
 */
struct darwin_task {
	/* Scheduler & QoS state (formerly on struct sched_entity) */
	u8				qos_penalty;
	u8				pthread_override; /* one-hot QoS class, zero if absent */
	u8				dispatch_override; /* scoped to a workqueue assignment */
	u8				watch_penalty; /* encoded as penalty + 1 */
	u8				ulock_override; /* active os_unfair_lock owner QoS boost */
	u8				ulock_penalty; /* encoded as penalty + 1 */
	u8				task_bg;
	bool				utility_clamp;
	u16				qos_priority;
	u8				sched_policy;
	s8				sched_importance;
	atomic_t			ulock_tier_counts[7];

	/* Thread Mach/BSD runtime state */
	struct macho_signal_delivery	*signal_delivery;
	u32				thread_port;
	s32				thread_suspend_count;
	struct hlist_head		thread_state_requests;
	struct macho_exception_wait	*exception_wait;
	bool				thread_parked;
	bool				internal_thread;
	bool				unixlib_thread;
	bool				bsd_dispatch;
	bool				unixlib_syscall;
	u8				unixlib_ip_slot;
	u8				non_unixlib_ip_slot;
	u32				unixlib_ip_gen;
	unsigned long			unixlib_ip_lo[UNIXLIB_IP_CACHE_SLOTS];
	unsigned long			unixlib_ip_hi[UNIXLIB_IP_CACHE_SLOTS];
	unsigned long			non_unixlib_ip_lo[UNIXLIB_NEG_IP_CACHE_SLOTS];
	unsigned long			non_unixlib_ip_hi[UNIXLIB_NEG_IP_CACHE_SLOTS];
	bool				resolve_noquarantine;
	bool				volfs_resolving;
	bool				sandbox_internal_lookup;
	bool				cred_assumed;
	bool				has_adopted_persona;
	u8				worker_kind;
	s16				workq_slot;
	u32				adopted_persona_id;
	const struct cred		*cached_cred;
	bool				restartable_pending;
	bool				restartable_fault;
	bool				spawn_clone;
	bool				vm_shared_fork;
	u8				cancel_flags;
	bool				darwin_bg_thread;
	u8				thread_disk_iopol;
	u8				thread_dataless_iopol;
	u8				thread_vfs_iopol;
	const struct macho_spawn_ports	*spawn_ports;
	const struct darwin_spawn_exec	*spawn_exec;
	struct macho_work_interval	*work_interval;
	u64				cpu_generation;
	u64				cpu_refill_ns;
	u64				cpu_runtime_ns;
	u64				cpu_balance_ns;
};

/*
 * Per-process (thread-group) state attached via signal_struct::darwin (RCU).
 * Once published on signal_struct, never replaced; freed via kfree_rcu() after
 * free_signal_struct().
 */
struct darwin_proc {
	bool				deny_attach;	/* Protected by tasklist_lock. */
	bool				spawn_stop;	/* Protected by sighand->siglock. */
	bool				exec_loading;	/* Mach-O exec image transition. */
	u64				trace_epoch;	/* Published under tasklist_lock. */
	u64				initial_stop;	/* Protected by sighand->siglock. */
	int				initial_signal;	/* Protected by sighand->siglock. */
	struct macho_audit_session __rcu *audit;
	u32				audit_success, audit_failure;
	struct macho_cpu_monitor	*cpu_monitor;
	struct macho_coalition		*coalitions[2];
	struct macho_sandbox_state __rcu *sandbox;
	struct macho_sb_ref_table	*sandbox_refs;
	struct macho_qtn_state __rcu	*quarantine;
	struct macho_resp_state __rcu	*responsibility;
	struct macho_amfi_proc		*amfi_proc;
	char				*pending_container_path; /* Protected by signal_lock. */
	struct hlist_head		signal_watches;
	spinlock_t			signal_lock;
	u32				original_parent_version;
	u32				persona_id;
	u8				task_bg;	/* Serialized by tasklist_lock. */
	u8				coalition_role;
	const struct cred __rcu		*cred;		/* Published under exec_update_lock. */
	bool				sugid;
	bool				allow_low_space_writes;
	bool				entitled_reserve_access;
	bool				darwin_bg_proc;
	u8				dataless_policy;
	u8				disk_iopol;
	u8				disk_bg_iopol;
	u16				vfs_iopol;
	struct rcu_head			rcu;
};

/*
 * Per-address-space state attached via mm_struct::darwin.
 * Subsystem objects tear down in __mmput() (darwin_mm_put); struct darwin_mm
 * itself is freed only in __mmdrop() (darwin_mm_free) after lazy-TLB CPUs
 * switch away.
 */
struct darwin_mm {
	bool				macho;
	u16				process_type;
	u8				task_role;
	bool				utility_clamp;
	bool				unsigned_lv;
	bool				signing_metadata;
	bool				work_interval_access;
	bool				hid_server_access;
	bool				gpu_wrangler_access;
	bool				bluetooth_iokit_access;
	bool				display_pipe_access;
	bool				low_space_write_access;
	u8				vfs_iopol_access;
	bool				hid_event_service_access;
	bool				identitysvc_access;
	bool				event_monitor_access;
	u16				jetsam_band;
	u8				dirty_state;
	bool				pressure_limit_armed;
	u32				memlimit_active_mb;
	u32				memlimit_inactive_mb;
	bool				verity_lv;
	bool				secure_exec;
	int				platform_binary;
	int				cs_restricted;
	u32				platform;
	u32				sdk;
	struct macho_sandbox_entitlements *sandbox_entitlements;
	struct macho_sandbox_mm_cache __rcu *sandbox_cache;
	struct macho_amfi_cs		*amfi_cs;
	u32				file_start;
	unsigned long			shared_cache;
	u64				dyld_info_address;
	u64				dyld_info_size;
	bool				dyld_info_final;
	struct macho_ipc		*ipc;
	struct macho_pthread		*pthread;
	atomic_t			cv_preposts;
	atomic_t			rw_queues;
	bool				shared_submap;
	struct macho_reusable_map	*reusable;
	bool				has_lazyfree;
	bool				has_unixlib;
	atomic_t			unixlib_gen;
	struct macho_surface_client __rcu *surface_client;
	struct cache_snapshot		*shared_snapshot;
};

/*
 * Per-exec state attached lazily via linux_binprm::darwin.
 */
struct darwin_bprm {
	struct macho_spawn_fd_stage		*spawn_fds;
	const struct macho_spawn_bootstrap	*spawn_bootstrap;
	struct macho_audit_session		*spawn_audit;
	pid_t					spawn_pgroup;
	bool					spawn_setpgroup;
	bool					spawn_jetsam_setexec;
	bool					spawn_cpu_monitor;
	bool					spawn_utility_clamp;
	bool					recovery_spawn;
	bool					recovery_proxy_setexec;
	bool					exec_unsandbox;
	u16					spawn_process_type;
	u8					spawn_task_role;
	bool					spawn;
	bool					spawn_start_suspended;
	bool					spawn_disable_aslr;
	u8					spawn_launch_type;
	u32					spawn_platform;
	u32					spawn_dataless_policy;
	u32					spawn_qtn_flags;
	struct macho_amfi_spawn			*spawn_amfi;
};

/*
 * Darwin clone extensions attached via kernel_clone_args::darwin.
 */
struct darwin_clone_args {
	bool				macho_fork;
	bool				spawn_clone;
	bool				internal_thread;
	const struct macho_user_thread	*start;
};

/*
 * Per-inode Darwin cache & code-signature metadata attached via inode::i_darwin.
 */
struct darwin_inode {
	u64				verified_cache_size;
	u64				dir_entry_cookie;
	u64				rsrc_neg_cookie;
	u32				dir_entry_count;
	u32				acl_deny;
	struct macho_inode_cs __rcu	*cs;
	struct rcu_head			rcu;
};

/*
 * Per-fs_struct Darwin pre-chroot policy root attached lazily via fs_struct::darwin.
 */
struct darwin_fs {
	struct path			policy_root;
	struct path			saved_proc_pwd;
	bool				pthread_cwd;
};

#define MACHO_SYNTH_SYMLINK_MAX		255U
#define MACHO_SYNTH_SYMLINK_INO_BASE	0x7fffff00U

struct macho_synth_symlink {
	struct list_head		list;
	u32				ino;
	u16				name_len;
	bool				hidden;
	char				*name;
	char				*target;
};

/*
 * Per-superblock Darwin filesystem type & nounlink serialization via super_block::s_darwin.
 */
struct darwin_sb {
	struct macho_fs_type		*fs_type;
	struct mutex			nounlink_lock;
	struct macho_qtn_mount __rcu	*qtn_mount;
	struct list_head		synth_symlinks;
	unsigned int			synth_count;
	spinlock_t			statfs_src_lock;
	u32				statfs_src_gen[2];
	char				statfs_src[2][64];
	bool				is_apfs_tmpfs;
};

#if IS_BUILTIN(CONFIG_EXT4_FS)
int ext4_macho_create_synth_symlink(struct super_block *sb, const char *name,
				    size_t name_len, const char *target,
				    bool hidden);
#else
static inline int ext4_macho_create_synth_symlink(struct super_block *sb,
						  const char *name,
						  size_t name_len,
						  const char *target,
						  bool hidden)
{
	return -ENOTTY;
}
#endif

/*
 * Per-socket Darwin metadata attached lazily via socket::darwin_sock.
 */
struct darwin_socket {
	u8				necp_uuid[16];
	u8				necp_listen_uuid[16];
	u8				delegated_uuid[16];
	pid_t				delegated_pid;
	u32				traffic_class;
	int				sndlowat;
	s8				ipv6_minmtu;
	__be16				icmp_id;
	u8				cmsg_flags;
	bool				striphdr;
};

/*
 * Per-PID-namespace kext catalog state attached lazily via pid_namespace::darwin.
 */
struct darwin_pid_ns {
	struct macho_kext_catalog	*kext_catalog;
	struct macho_host_exceptions	*host_exceptions;
	struct macho_persona_table	*personas;
	bool				kext_daemon_active;
};

/*
 * Per-fdtable Darwin FD guards and kqueue watched-FD bitmap, attached lazily
 * via fdtable::darwin (0 bytes on struct files_struct).
 */
struct darwin_fdtable {
	struct rcu_head			rcu;
	bool				has_guards;
	unsigned int			max_fds;
	unsigned long			*watched_fds;
	struct darwin_fd_guard		guards[];
};

#define macho_fd_guard			darwin_fd_guard
#define MACHO_GUARD_CLOSE		DARWIN_GUARD_CLOSE
#define MACHO_GUARD_DUP			DARWIN_GUARD_DUP
#define MACHO_GUARD_SOCKET_IPC		DARWIN_GUARD_SOCKET_IPC
#define MACHO_GUARD_FILEPORT		DARWIN_GUARD_FILEPORT
#define MACHO_GUARD_WRITE		DARWIN_GUARD_WRITE
#define MACHO_GUARD_ALL			DARWIN_GUARD_ALL
#define fget_macho_dup			fget_darwin_dup
#define fget_macho_allowed		fget_darwin_allowed
#define fget_task_macho_allowed		fget_task_darwin_allowed
#define macho_open_file_info		darwin_open_file_info
#define macho_fd_link			darwin_fd_link
#define macho_spawn_exec		darwin_spawn_exec

struct darwin_fdtable *darwin_fdtable_alloc(unsigned int max_fds);
struct darwin_fdtable *darwin_files_ensure_fdtable(struct files_struct *files);

static inline void darwin_set_fd_watched_locked(struct files_struct *files,
						unsigned int fd)
{
	struct fdtable *fdt = files_fdtable(files);
	struct darwin_fdtable *dfdt = READ_ONCE(fdt->darwin);

	lockdep_assert_held(&files->file_lock);
	if (likely(dfdt && fd < dfdt->max_fds))
		__set_bit(fd, dfdt->watched_fds);
}

/* Fast inline readers */
extern const struct darwin_task darwin_empty_task;
extern const struct darwin_proc darwin_empty_proc;
extern const struct darwin_mm darwin_empty_mm;
extern const struct darwin_bprm darwin_empty_bprm;
extern const struct darwin_socket darwin_empty_socket;
extern const struct darwin_pid_ns darwin_empty_pid_ns;

static __always_inline struct darwin_task *darwin_task(const struct task_struct *t)
{
	return t ? smp_load_acquire(&t->darwin) : NULL;
}

static __always_inline const struct darwin_task *darwin_task_ro(const struct task_struct *t)
{
	const struct darwin_task *dt = darwin_task(t);

	return dt ?: &darwin_empty_task;
}

/* darwin_task::cancel_flags (pthread cancellation state). */
enum {
	MACHO_CANCEL_PENDING = BIT(0),
	MACHO_CANCEL_CONSUMED = BIT(1),
	MACHO_CANCEL_DISABLED = BIT(2),
	MACHO_CANCEL_INTERRUPT = BIT(3),
	MACHO_CANCEL_WAITING = BIT(4),
};

/*
 * A cancellation-point entry observes the request; libc consumes it.
 * Inline so the uncancelled I/O syscall fast path is one byte load and test.
 */
static __always_inline bool macho_pthread_cancel_pending(void)
{
	u8 flags = READ_ONCE(darwin_task_ro(current)->cancel_flags);

	return unlikely((flags & (MACHO_CANCEL_PENDING | MACHO_CANCEL_DISABLED |
				  MACHO_CANCEL_CONSUMED)) == MACHO_CANCEL_PENDING);
}

static __always_inline bool darwin_task_in_unixlib_syscall(const struct task_struct *t)
{
	const struct darwin_task *dt = darwin_task(t);

	return unlikely(dt && READ_ONCE(dt->unixlib_syscall));
}
#define darwin_unixlib_in_syscall() darwin_task_in_unixlib_syscall(current)

static __always_inline struct darwin_proc *darwin_proc(const struct signal_struct *sig)
{
	return sig ? rcu_dereference_raw(sig->darwin) : NULL;
}

static __always_inline const struct darwin_proc *darwin_proc_ro(const struct signal_struct *sig)
{
	const struct darwin_proc *dp = darwin_proc(sig);

	return dp ?: &darwin_empty_proc;
}

static __always_inline struct darwin_proc *darwin_proc_rcu(const struct signal_struct *sig)
{
	return sig ? rcu_dereference(sig->darwin) : NULL;
}

static __always_inline const struct darwin_proc *darwin_proc_rcu_ro(const struct signal_struct *sig)
{
	const struct darwin_proc *dp = darwin_proc_rcu(sig);

	return dp ?: &darwin_empty_proc;
}

static __always_inline struct darwin_mm *darwin_mm(const struct mm_struct *mm)
{
	return mm ? smp_load_acquire(&mm->darwin) : NULL;
}

static __always_inline const struct darwin_mm *darwin_mm_ro(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return dmm ?: &darwin_empty_mm;
}

static __always_inline bool darwin_mm_is_macho(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return unlikely(dmm && READ_ONCE(dmm->macho));
}

static __always_inline struct darwin_bprm *darwin_bprm(const struct linux_binprm *bprm)
{
	return bprm ? bprm->darwin : NULL;
}

static __always_inline const struct darwin_bprm *darwin_bprm_ro(const struct linux_binprm *bprm)
{
	const struct darwin_bprm *db = darwin_bprm(bprm);

	return db ?: &darwin_empty_bprm;
}

static __always_inline struct darwin_inode *darwin_inode(const struct inode *inode)
{
	return inode ? rcu_dereference_raw(inode->i_darwin) : NULL;
}

static __always_inline struct darwin_inode *darwin_inode_rcu(const struct inode *inode)
{
	return inode ? rcu_dereference(inode->i_darwin) : NULL;
}

static __always_inline struct darwin_sb *darwin_sb(const struct super_block *sb)
{
	return sb ? sb->s_darwin : NULL;
}

static __always_inline struct darwin_socket *darwin_socket(const struct socket *sock)
{
	return sock ? smp_load_acquire(&sock->darwin_sock) : NULL;
}

static __always_inline const struct darwin_socket *darwin_socket_ro(const struct socket *sock)
{
	const struct darwin_socket *ds = darwin_socket(sock);

	return ds ?: &darwin_empty_socket;
}

static __always_inline struct darwin_pid_ns *darwin_pid_ns(const struct pid_namespace *ns)
{
	return ns ? smp_load_acquire(&ns->darwin) : NULL;
}

static __always_inline const struct darwin_pid_ns *darwin_pid_ns_ro(const struct pid_namespace *ns)
{
	const struct darwin_pid_ns *dpn = darwin_pid_ns(ns);

	return dpn ?: &darwin_empty_pid_ns;
}

/* Lazy allocators & lifecycle helpers (implemented in darwin/core/state.c) */
struct darwin_task *darwin_task_alloc(gfp_t gfp);
struct darwin_task *darwin_task_ensure_gfp(struct task_struct *t, gfp_t gfp);
static inline struct darwin_task *darwin_task_ensure(struct task_struct *t)
{
	struct darwin_task *dt = darwin_task(t);

	return likely(dt) ? dt : darwin_task_ensure_gfp(t, GFP_KERNEL);
}
static inline struct darwin_task *darwin_task_ensure_atomic(struct task_struct *t)
{
	struct darwin_task *dt = darwin_task(t);

	return likely(dt) ? dt : darwin_task_ensure_gfp(t, GFP_ATOMIC);
}

struct darwin_proc *darwin_proc_ensure_gfp(struct signal_struct *sig, gfp_t gfp);
static inline struct darwin_proc *darwin_proc_ensure(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);

	return likely(dp) ? dp : darwin_proc_ensure_gfp(sig, GFP_KERNEL);
}
static inline struct darwin_proc *darwin_proc_ensure_atomic(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);

	return likely(dp) ? dp : darwin_proc_ensure_gfp(sig, GFP_ATOMIC);
}

struct darwin_mm *darwin_mm_ensure_gfp(struct mm_struct *mm, gfp_t gfp);
static inline struct darwin_mm *darwin_mm_ensure(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);

	return likely(dmm) ? dmm : darwin_mm_ensure_gfp(mm, GFP_KERNEL);
}

struct darwin_bprm *darwin_bprm_ensure(struct linux_binprm *bprm);

struct darwin_inode *darwin_inode_ensure(struct inode *inode);
static inline u64 darwin_inode_verified_cache_size(const struct inode *inode)
{
	const struct darwin_inode *di = darwin_inode(inode);

	return di ? READ_ONCE(di->verified_cache_size) : 0;
}
int darwin_inode_set_verified_cache_size(struct inode *inode, u64 size);

static inline u32 darwin_inode_acl_deny(const struct inode *inode)
{
	const struct darwin_inode *di = darwin_inode(inode);

	return di ? READ_ONCE(di->acl_deny) : 0;
}
int darwin_inode_set_acl_deny(struct inode *inode, u32 rights);

struct darwin_socket *darwin_socket_ensure_gfp(struct socket *sock, gfp_t gfp);
static inline struct darwin_socket *darwin_socket_ensure(struct socket *sock)
{
	struct darwin_socket *ds = darwin_socket(sock);

	return likely(ds) ? ds : darwin_socket_ensure_gfp(sock, GFP_KERNEL);
}
static inline struct darwin_socket *darwin_socket_ensure_atomic(struct socket *sock)
{
	struct darwin_socket *ds = darwin_socket(sock);

	return likely(ds) ? ds : darwin_socket_ensure_gfp(sock, GFP_ATOMIC);
}

struct darwin_pid_ns *darwin_pid_ns_ensure(struct pid_namespace *ns);

/* An internal thread can share a user group's mm without a Darwin user context. */
static inline bool macho_thread_is_user(const struct task_struct *task)
{
	const struct darwin_task *dt = darwin_task_ro(task);

	return !READ_ONCE(dt->internal_thread) &&
	       !READ_ONCE(dt->unixlib_thread) &&
	       !(READ_ONCE(task->flags) & (PF_KTHREAD | PF_USER_WORKER));
}

/* Internal arch/x86 UMIP helper called from binfmt_macho.c */
#ifdef CONFIG_X86_64
void cr4_update_umip(void);
void darwin_enable_x86_syscalls(void);
#else
static inline void cr4_update_umip(void) {}
static inline void darwin_enable_x86_syscalls(void) {}
#endif

/* Internal VFS/posix_spawn staging helpers shared across darwin/vfs/ */
#define MACHO_SPAWN_MAX_ACTIONS 32

struct open_flags;

struct macho_spawn_fd_stage {
	struct files_struct *files;
	int replaced_count;
	unsigned int replaced[MACHO_SPAWN_MAX_ACTIONS];
};

struct file *macho_spawn_open(const char *path, int flags, umode_t mode,
			      struct files_struct *files);
struct file *macho_file_open(int dfd, struct filename *name,
			     const struct open_flags *op,
			     struct files_struct *files,
			     struct darwin_open_file_info *info);
void macho_set_reserved_cloexec(unsigned int fd);
int macho_spawn_stage_fd(struct files_struct *files, unsigned int fd,
			 struct file *file);
int macho_spawn_stage_close(struct files_struct *files, unsigned int fd);
void macho_spawn_stage_cloexec(struct files_struct *files, const int *keep,
			       int count);
void macho_spawn_commit_files(struct macho_spawn_fd_stage *stage);
void macho_spawn_discard_files(struct files_struct *files);
int macho_check_path_unique(const struct inode *inode);
int macho_chflags_path(const struct path *path, u32 flags);
int macho_cas_bsd_flags(const struct path *path, u32 expected, u32 flags, u32 *actual);
int macho_read_bsd_flags_locked(const struct path *path, u32 *flags);
int macho_store_finder_info(struct mnt_idmap *idmap, struct dentry *dentry,
			    const void *value, size_t size, int flags);
int macho_shm_root(struct path *root);
int macho_shm_check_open(struct dentry *dentry, int open_flag);
int darwin_wait_exec_ready(struct task_struct *task);
void darwin_finish_exec_loading(struct darwin_proc *dp);

#endif /* _DARWIN_STATE_H */
