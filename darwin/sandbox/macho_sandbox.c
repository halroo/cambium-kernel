// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * macOS 26.5 (25F71) Seatbelt Sandbox runtime enforcement, extension grants,
 * and __mac_syscall("Sandbox", ...) dispatch.
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/init_task.h>
#include <linux/kdev_t.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_proc.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sandbox_profile.h>
#include <linux/macho_sandbox_ticket.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/moduleparam.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/pagemap.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seccomp.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tty.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/xattr.h>
#include <uapi/linux/major.h>
#if IS_ENABLED(CONFIG_NET)
#include <net/addrconf.h>
#include <net/ipv6.h>
#include <net/sock.h>
#endif
#if IS_ENABLED(CONFIG_INET)
#include <net/inet_sock.h>
#endif

#include "macho_sandbox_unicode.h"
#include "mount.h"

#define MACHO_SB_MAX_GRANTS		256U
#define MACHO_SB_MAX_REFS		256U
#define MACHO_SB_UNIX_SYSCALL_BITS	560U
#define MACHO_SB_NORM_PATH_CAP		(4U * DARWIN_MAXPATHLEN + 1U)

#define DARWIN_SANDBOX_APPLY			0
#define DARWIN_SANDBOX_APPLY_NAMED		1
#define DARWIN_SANDBOX_CHECK			2
#define DARWIN_SANDBOX_NOTE			3
#define DARWIN_SANDBOX_CONTAINER_PATH		4
#define DARWIN_SANDBOX_EXTENSION_ISSUE		5
#define DARWIN_SANDBOX_EXTENSION_CONSUME	6
#define DARWIN_SANDBOX_EXTENSION_RELEASE	7
#define DARWIN_SANDBOX_EXTENSION_UPDATE_FILE	8
#define DARWIN_SANDBOX_SUSPEND			10
#define DARWIN_SANDBOX_UNSUSPEND		11
#define DARWIN_SANDBOX_SET_CONTAINER_FOR_ID	13
#define DARWIN_SANDBOX_USER_STATE_ITEM_SEND	15
#define DARWIN_SANDBOX_INSPECT			16
#define DARWIN_SANDBOX_CHECK_BULK		21
#define DARWIN_SANDBOX_QUERY_NAMED		22
#define DARWIN_SANDBOX_SECINIT_AUX		24
#define DARWIN_SANDBOX_REF_RETAIN_AUDIT		28
#define DARWIN_SANDBOX_REF_RELEASE		29
#define DARWIN_SANDBOX_INIT_FROM_PID		30
#define DARWIN_SANDBOX_PATTERN_SET		31
#define DARWIN_SANDBOX_GET_APPROVAL_BUF		32
#define DARWIN_SANDBOX_POST_APPROVAL		33
#define DARWIN_SANDBOX_CLEAR_APPROVAL_CACHE	40
#define DARWIN_SANDBOX_TICKLE_APPROVAL		41
#define DARWIN_SANDBOX_EXEMPT_NET_APPROVAL	46
#define DARWIN_SANDBOX_PROC_GET_INFO		51
#define DARWIN_SANDBOX_CHECK_MSG_FILTER		52
#define DARWIN_SANDBOX_MSG_FILTER_RELEASE	53
#define DARWIN_SANDBOX_REGISTER_PROFILE		59
#define DARWIN_SANDBOX_MSG_FILTER_RETAIN	61
#define DARWIN_SANDBOX_REGISTER_APP_BUNDLE	62
#define DARWIN_SANDBOX_UNREGISTER_APP_BUNDLE	63
#define DARWIN_SANDBOX_ENABLE_STATE_FLAG	65
#define DARWIN_SANDBOX_SET_CONTAINER_AUDIT	66
#define DARWIN_SANDBOX_GET_CONTAINER_EXPECTED	67
#define DARWIN_SANDBOX_REGISTER_BASTION		68
#define DARWIN_SANDBOX_REGISTER_SYNC_ROOT	69
#define DARWIN_SANDBOX_CONTAINER_EXCEPTION	71
#define DARWIN_SANDBOX_REGISTER_CONTAINER	75
#define DARWIN_SANDBOX_UNREGISTER_CONTAINER	76
#define DARWIN_SANDBOX_CONTAINER_PROTECTION	77
#define DARWIN_SANDBOX_EXT_UPDATE_BY_FILEID	79
#define DARWIN_SANDBOX_EXT_RELEASE_DETECT_LAST	80
#define DARWIN_SANDBOX_ENABLE_ROOT_TRANSLATION	82
#define DARWIN_SANDBOX_CHECK_FINDER_AUTOMATION	83
#define DARWIN_SANDBOX_REGISTER_DI_BACKING	85
#define DARWIN_SANDBOX_UNREGISTER_DI_BACKING	86
#define DARWIN_SANDBOX_CHECK_STORAGE_CLASS	87
#define DARWIN_SANDBOX_ROOTLESS_PROTECTED_VOL	259
#define DARWIN_SANDBOX_ROOTLESS_PROTECTED_FD	260
#define DARWIN_SANDBOX_ROOTLESS_CLEAR_SC	262
#define DARWIN_SANDBOX_ROOTLESS_CHECK_CLEAR_SC	263

#define DARWIN_ROOTLESS_QUERY_FLAGS	0x20000005ULL
#define DARWIN_ROOTLESS_FILTER_PATH	1ULL
#define DARWIN_ROOTLESS_FILTER_FD	0xf0ULL

#define DARWIN_SB_FLAG_NO_REPORT	0x00000001ULL
#define DARWIN_SB_FLAG_CANONICAL	0x00000002ULL
#define DARWIN_SB_FLAG_NOFOLLOW		0x00000008ULL
#define DARWIN_SB_FLAG_ATTRIBUTION	0x00000100ULL
#define DARWIN_SB_FLAG_TARGET_TOKEN	0x01000000ULL
#define DARWIN_SB_FLAG_RELATED_OUT	0x02000000ULL
#define DARWIN_SB_FLAG_USER_INTENT_OUT	0x08000000ULL
#define DARWIN_SB_FLAG_APPROVAL_OUT	0x10000000ULL
#define DARWIN_SB_FLAG_AUDIT_TOKEN	0x40000000ULL
#define DARWIN_SB_FLAG_UNIQUEID		0x80000000ULL
#define DARWIN_SB_FLAG_SUBJECT_MODE	0xc0000000ULL

#define DARWIN_SB_EXT_FLAG_NOFOLLOW	0x00000020ULL
#define DARWIN_SB_EXT_LOW_VALID_MASK	0x0000e076ULL
#define DARWIN_SB_EXT_BIND_MASK		0x00030000ULL

#define DARWIN_SB_FILT_NONE		0x00ULL
#define DARWIN_SB_FILT_PATH		0x01ULL
#define DARWIN_SB_FILT_POSIX_NAME	0x05ULL
#define DARWIN_SB_FILT_GLOBAL_NAME	0x06ULL
#define DARWIN_SB_FILT_LOCAL_NAME	0x07ULL
#define DARWIN_SB_FILT_CONTROL_NAME	0x0aULL
#define DARWIN_SB_FILT_IOKIT_CONNECTION	0x13ULL
#define DARWIN_SB_FILT_AE_DEST		0x19ULL
#define DARWIN_SB_FILT_AUTH_RIGHT	0x1bULL
#define DARWIN_SB_FILT_PREF_DOMAIN	0x1cULL
#define DARWIN_SB_FILT_KEXT_BUNDLE_ID	0x21ULL
#define DARWIN_SB_FILT_INFO_TYPE	0x22ULL
#define DARWIN_SB_FILT_NOTIFICATION	0x23ULL
#define DARWIN_SB_FILT_SYSCTL_NAME	0x26ULL
#define DARWIN_SB_FILT_NVRAM_VAR	0x2dULL
#define DARWIN_SB_FILT_XPC_NAME		0x32ULL
#define DARWIN_SB_FILT_PROCESS_TARGET	0x34ULL
#define DARWIN_SB_FILT_UNIX_SYSCALL	0x41ULL
#define DARWIN_SB_FILT_STORAGE_CLASS	0x45ULL
#define DARWIN_SB_FILT_MACH_TRAP	0x4bULL
#define DARWIN_SB_FILT_DESCRIPTOR	0xf0ULL
#define DARWIN_SB_FILT_FSID_OBJECTID	0xf1ULL
#define DARWIN_SB_FILT_NETWORK		0xf2ULL

#define DARWIN_XATTR_USER_PREFIX	"user.darwin."
#define DARWIN_XATTR_USER_PREFIX_LEN	(sizeof(DARWIN_XATTR_USER_PREFIX) - 1U)

#define DATA_VOL_PREFIX			"/System/Volumes/Data"
#define DATA_VOL_PREFIX_LEN		(sizeof(DATA_VOL_PREFIX) - 1U)
#define NORM_DATA_VOL_PREFIX		"/system/volumes/data"
#define NORM_DATA_VOL_PREFIX_LEN	(sizeof(NORM_DATA_VOL_PREFIX) - 1U)

static bool macho_sandbox_file_read_strict __read_mostly = true;
module_param_named(enforce, macho_sandbox_file_read_strict, bool, 0644);
MODULE_PARM_DESC(enforce, "Enforce Darwin Seatbelt sandbox checks (0 = permissive dev mode)");

static int __init macho_sandbox_file_read_setup(char *str)
{
	bool enabled;

	if (!str || kstrtobool(str, &enabled))
		return 0;
	WRITE_ONCE(macho_sandbox_file_read_strict, enabled);
	return 1;
}
static int __init macho_sandbox_enforce_setup(char *str)
{
	return macho_sandbox_file_read_setup(str);
}
__setup("macho.sandbox_file_read=", macho_sandbox_file_read_setup);
__setup("macho.sandbox_enforce=", macho_sandbox_enforce_setup);

bool macho_sandbox_strict_enabled(void)
{
	return READ_ONCE(macho_sandbox_file_read_strict);
}

struct macho_sb_grant_entry {
	u64 handle;
	unsigned int refs;
	enum macho_sandbox_ticket_type type;
	char *raw_resource;
	char *ext_class;
	char *norm_target;
};

struct macho_sb_pty_node {
	struct list_head family_link;
	struct list_head global_link;
	const struct tty_struct *master_tty;
	struct dentry *slave_dentry;
	struct mnt_namespace *mnt_ns;
};

struct macho_sb_grant_table {
	refcount_t refs;
	spinlock_t lock;
	atomic_t gen;
	u64 next_handle;
	unsigned int count;
	struct macho_sb_grant_entry entries[MACHO_SB_MAX_GRANTS];
	struct list_head pty_head;
};

struct macho_sandbox_state {
	refcount_t refs;
	struct macho_sandbox_profile *profile;
	struct macho_sb_grant_table *grants;
	spinlock_t meta_lock;
	char *profile_name;
	char *container_path;
	atomic64_t state_flags;
	struct rcu_work rwork;
};

struct macho_sb_ref_entry {
	bool used;
	struct macho_sandbox_state *st;
	struct pid *tgid_pid;
	struct path policy_root;
	int subject_restricted;
	int subject_platform_binary;
	bool subject_is_initproc;
};

struct macho_sb_ref_table {
	struct mutex lock;
	struct macho_sb_ref_entry entries[MACHO_SB_MAX_REFS];
};

struct macho_sb_ext_runtime {
	struct macho_sb_grant_table *grants;
	const struct path *vnode;
};

static DEFINE_SPINLOCK(macho_sb_pty_lock);
static LIST_HEAD(macho_sb_all_pty_grants);
static atomic_t macho_sb_pty_gen = ATOMIC_INIT(1);

#define MACHO_SB_UNIX_CACHE_WORDS	9U	/* 576 >= 560 */
#define MACHO_SB_TRAP_BITS		128U
#define MACHO_SB_TRAP_CACHE_WORDS	2U	/* 128 */
#define MACHO_SB_MIG_UNMAPPED_BIT	351U
#define MACHO_SB_MIG_BITS		352U
#define MACHO_SB_MIG_CACHE_WORDS	6U	/* 384 >= 352 */

#define MACHO_SB_VCACHE_SETS		64U
#define MACHO_SB_VCACHE_WAYS		2U
#define MACHO_SB_VCACHE_SHARDS		8U
#define MACHO_SB_VCACHE_KEY_CAP		184U

#define MACHO_SB_VSLOT_VALID		BIT(0)
#define MACHO_SB_VSLOT_HAS_ALT		BIT(1)
#define MACHO_SB_VSLOT_INITPROC		BIT(2)
#define MACHO_SB_VSLOT_INIT_MNTNS	BIT(3)

struct macho_sb_vnode_slot {
	const struct macho_sandbox_state *st;
	u64 state_flags;
	u32 grants_gen;
	u32 pty_gen;
	u32 hash;
	umode_t mode;
	u16 op;
	u16 phys_len;
	u8 flags;
	s8 status;
	char phys_key[MACHO_SB_VCACHE_KEY_CAP];
};

struct macho_sandbox_mm_cache {
	spinlock_t bm_lock;
	seqcount_spinlock_t bm_seq;
	const struct macho_sandbox_state *bm_st;
	u64 bm_state_flags;
	u32 bm_grants_gen;
	u32 bm_pty_gen;
	bool bm_is_initproc;
	u64 unix_eval[MACHO_SB_UNIX_CACHE_WORDS];
	u64 unix_allow[MACHO_SB_UNIX_CACHE_WORDS];
	u64 trap_eval[MACHO_SB_TRAP_CACHE_WORDS];
	u64 trap_allow[MACHO_SB_TRAP_CACHE_WORDS];
	u64 mig_eval[MACHO_SB_MIG_CACHE_WORDS];
	u64 mig_allow[MACHO_SB_MIG_CACHE_WORDS];

	spinlock_t vlocks[MACHO_SB_VCACHE_SHARDS];
	u8 next_way[MACHO_SB_VCACHE_SETS];
	struct macho_sb_vnode_slot vnodes[MACHO_SB_VCACHE_SETS][MACHO_SB_VCACHE_WAYS];
};

void macho_sandbox_mm_cache_free(struct macho_sandbox_mm_cache *cache)
{
	kvfree(cache);
}

static struct macho_sandbox_mm_cache *sb_mm_cache_ensure(const struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct macho_sandbox_mm_cache *cache, *old;
	gfp_t gfp;

	if (!dmm || !READ_ONCE(dmm->macho))
		return NULL;
	cache = rcu_dereference_raw(dmm->sandbox_cache);
	if (likely(cache))
		return cache;

	gfp = in_task() ? GFP_KERNEL_ACCOUNT : (GFP_NOWAIT | __GFP_NOWARN);
	cache = kvzalloc(sizeof(*cache), gfp);
	if (!cache)
		return NULL;
	spin_lock_init(&cache->bm_lock);
	seqcount_spinlock_init(&cache->bm_seq, &cache->bm_lock);
	for (unsigned int i = 0; i < MACHO_SB_VCACHE_SHARDS; i++)
		spin_lock_init(&cache->vlocks[i]);

	old = unrcu_pointer(cmpxchg_release(&dmm->sandbox_cache,
					    RCU_INITIALIZER(NULL),
					    (struct macho_sandbox_mm_cache __rcu *)cache));
	if (unlikely(old)) {
		kvfree(cache);
		return old;
	}
	return cache;
}

static void sb_grant_entry_clear(struct macho_sb_grant_entry *e)
{
	kfree(e->raw_resource);
	kfree(e->ext_class);
	kfree(e->norm_target);
	memset(e, 0, sizeof(*e));
}

static struct macho_sb_grant_table *sb_grant_table_alloc(void)
{
	struct macho_sb_grant_table *gt;

	gt = kvzalloc(sizeof(*gt), GFP_KERNEL_ACCOUNT);
	if (!gt)
		return NULL;
	refcount_set(&gt->refs, 1);
	spin_lock_init(&gt->lock);
	atomic_set(&gt->gen, 1);
	gt->next_handle = 1;
	INIT_LIST_HEAD(&gt->pty_head);
	return gt;
}

static void sb_grant_table_put(struct macho_sb_grant_table *gt)
{
	struct macho_sb_pty_node *node, *tmp;
	LIST_HEAD(reap);

	if (!gt || !refcount_dec_and_test(&gt->refs))
		return;

	spin_lock(&macho_sb_pty_lock);
	list_for_each_entry_safe(node, tmp, &gt->pty_head, family_link) {
		list_del(&node->family_link);
		list_del(&node->global_link);
		list_add(&node->family_link, &reap);
	}
	spin_unlock(&macho_sb_pty_lock);

	list_for_each_entry_safe(node, tmp, &reap, family_link) {
		list_del(&node->family_link);
		dput(node->slave_dentry);
		kfree(node);
	}

	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		if (gt->entries[i].refs)
			sb_grant_entry_clear(&gt->entries[i]);
	}
	kvfree(gt);
}

static void sb_state_free_work(struct work_struct *work)
{
	struct macho_sandbox_state *st =
		container_of(to_rcu_work(work), struct macho_sandbox_state, rwork);

	sb_grant_table_put(st->grants);
	macho_sandbox_profile_put(st->profile);
	kfree(st->profile_name);
	kfree(st->container_path);
	kfree(st);
}

static void sb_state_put(struct macho_sandbox_state *st)
{
	if (!st || !refcount_dec_and_test(&st->refs))
		return;
	INIT_RCU_WORK(&st->rwork, sb_state_free_work);
	queue_rcu_work(system_dfl_wq, &st->rwork);
}

static void sb_ref_entry_clear(struct macho_sb_ref_entry *e)
{
	if (!e->used)
		return;
	sb_state_put(e->st);
	put_pid(e->tgid_pid);
	path_put(&e->policy_root);
	memset(e, 0, sizeof(*e));
}

static void sb_ref_table_free(struct macho_sb_ref_table *rt)
{
	unsigned int i;

	if (!rt)
		return;
	for (i = 0; i < MACHO_SB_MAX_REFS; i++)
		sb_ref_entry_clear(&rt->entries[i]);
	kvfree(rt);
}

/* Must be called inside rcu_read_lock(). */
static inline struct macho_sandbox_state *sb_signal_rcu(const struct signal_struct *sig)
{
	const struct darwin_proc *dp = darwin_proc_rcu(sig);

	return dp ? rcu_dereference(dp->sandbox) : NULL;
}

int __macho_sandbox_fork(struct signal_struct *child_sig)
{
	struct macho_sandbox_state *st;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (st && !refcount_inc_not_zero(&st->refs))
		st = NULL;
	rcu_read_unlock();

	if (st) {
		struct darwin_proc *dst = darwin_proc_ensure(child_sig);

		if (!dst) {
			sb_state_put(st);
			return -ENOMEM;
		}
		RCU_INIT_POINTER(dst->sandbox, st);
	}
	return 0;
}

void macho_sandbox_exit(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);
	struct macho_sandbox_state *st;
	struct macho_sb_ref_table *refs;

	if (!dp)
		return;
	st = rcu_dereference_protected(dp->sandbox, 1);
	RCU_INIT_POINTER(dp->sandbox, NULL);
	refs = dp->sandbox_refs;
	dp->sandbox_refs = NULL;
	kfree(dp->pending_container_path);
	dp->pending_container_path = NULL;
	sb_ref_table_free(refs);
	sb_state_put(st);
}

/*
 * Called from bprm_committing_creds when execve matched a terminal allow node
 * carrying (with no-sandbox) (0x08). cred_guard_mutex is held by fs/exec.c.
 */
void macho_sandbox_unsandbox_current(void)
{
	struct darwin_proc *dp = darwin_proc(current->signal);
	struct macho_sandbox_state *st;

	if (!dp)
		return;
	st = rcu_dereference_protected(dp->sandbox,
			lockdep_is_held(&current->signal->cred_guard_mutex));
	if (!st)
		return;
	rcu_assign_pointer(dp->sandbox, NULL);
	sb_state_put(st);
}

static inline bool sb_caller_exempt(void)
{
	if (!READ_ONCE(macho_sandbox_file_read_strict))
		return true;
	if (!current->mm || (current->flags & PF_KTHREAD))
		return true;
	if (current_cred() == kernel_cred())
		return true;
	if (unlikely(darwin_unixlib_in_syscall()))
		return true;
	if (READ_ONCE(darwin_task_ro(current)->sandbox_internal_lookup))
		return true;
	return false;
}

/* Must be called inside rcu_read_lock(). */
static inline struct macho_sandbox_state *sb_current_rcu(void)
{
	if (sb_caller_exempt())
		return NULL;
	return sb_signal_rcu(current->signal);
}

bool macho_sandbox_task_confined(struct task_struct *task)
{
	bool confined;

	if (!macho_sandbox_file_read_strict || !task)
		return false;
	rcu_read_lock();
	confined = task->signal && sb_signal_rcu(task->signal) != NULL;
	rcu_read_unlock();
	return confined;
}

bool __macho_sandbox_op_restricted(unsigned int op)
{
	struct macho_sandbox_state *st;
	bool restricted = false;

	if (sb_caller_exempt())
		return false;
	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (st)
		restricted = !macho_sandbox_profile_op_is_baseline_allow(st->profile, op);
	rcu_read_unlock();
	return restricted;
}

/* Must be called inside rcu_read_lock(). */
static bool sb_task_group_has_entitlement_rcu(struct task_struct *leader,
					      const char *key, size_t key_len)
{
	struct task_struct *t;
	bool matched = false;

	if (!leader || !key)
		return false;
	for_each_thread(leader, t) {
		task_lock(t);
		if (t->mm) {
			matched = (macho_sandbox_entitlement(t->mm, key,
							     key_len) == 1);
			task_unlock(t);
			return matched;
		}
		task_unlock(t);
	}
	return false;
}

static bool sb_has_ancestor_entitlement_cb(
	const struct macho_sandbox_eval_ctx *ctx,
	const char *key, size_t key_len)
{
	struct task_struct *subj = (struct task_struct *)ctx->proc_priv;
	struct pid_namespace *ns;
	struct task_struct *cur;
	bool matched = false;
	unsigned int depth;

	if (!subj || !key)
		return false;

	rcu_read_lock();
	ns = task_active_pid_ns(subj);
	cur = subj->group_leader;
	for (depth = 0; depth < 64U && cur && ns; depth++) {
		struct task_struct *parent = rcu_dereference(cur->real_parent);

		if (!parent)
			break;
		parent = parent->group_leader;
		if (parent == cur || same_thread_group(parent, subj))
			break;
		if (pid_nr_ns(task_tgid(parent), ns) <= 0)
			break;
		if (sb_task_group_has_entitlement_rcu(parent, key, key_len)) {
			matched = true;
			break;
		}
		cur = parent;
	}
	rcu_read_unlock();
	return matched;
}

static bool sb_has_responsible_entitlement_cb(
	const struct macho_sandbox_eval_ctx *ctx,
	const char *key, size_t key_len)
{
	struct task_struct *subj = (struct task_struct *)ctx->proc_priv;

	if (!key)
		return false;
	if (!subj && ctx->subject_mm && ctx->subject_mm == current->mm)
		subj = current;
	if (subj)
		return macho_responsibility_has_entitlement(subj, key, key_len);
	if (ctx->subject_mm)
		return macho_sandbox_entitlement(ctx->subject_mm,
						 key, key_len) == 1;
	return false;
}

static bool sb_has_target_entitlement_cb(
	const struct macho_sandbox_eval_ctx *ctx,
	const char *key, size_t key_len)
{
	struct task_struct *target = (struct task_struct *)ctx->target_priv;
	bool matched;

	if (!target || !key)
		return false;
	rcu_read_lock();
	matched = sb_task_group_has_entitlement_rcu(target->group_leader,
						    key, key_len);
	rcu_read_unlock();
	return matched;
}

static void sb_fill_subject_mm(struct macho_sandbox_eval_ctx *ctx,
			       struct task_struct *subj,
			       const struct mm_struct *mm,
			       const struct macho_sandbox_state *st)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	if (dmm && READ_ONCE(dmm->macho)) {
		ctx->subject_mm = mm;
		ctx->subject_restricted = READ_ONCE(dmm->cs_restricted);
		ctx->subject_platform_binary = READ_ONCE(dmm->platform_binary);
	} else {
		ctx->subject_mm = NULL;
		ctx->subject_restricted = 0;
		ctx->subject_platform_binary = 0;
	}
	if (subj)
		ctx->subject_is_initproc = (task_tgid_vnr(subj) == 1);
	ctx->subject_sandboxed = (st != NULL);
	ctx->proc_priv = subj;
	ctx->has_ancestor_entitlement = sb_has_ancestor_entitlement_cb;
	ctx->has_responsible_entitlement = sb_has_responsible_entitlement_cb;
	if (st)
		ctx->state_flags = (u64)atomic64_read(&st->state_flags);
}

static void sb_fill_vnode_inode(struct macho_sandbox_eval_ctx *ctx,
				const struct inode *inode)
{
	unsigned int maj;

	if (!inode)
		return;
	ctx->vnode_mode = inode->i_mode;
	ctx->has_vnode_mode = true;
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode)) {
		maj = imajor(inode);
		ctx->vnode_major = (u16)maj;
		ctx->vnode_minor = (u16)iminor(inode);
		ctx->has_vnode_rdev = true;
		if (S_ISCHR(inode->i_mode) &&
		    (maj == TTY_MAJOR || maj == TTYAUX_MAJOR ||
		     (maj >= UNIX98_PTY_MASTER_MAJOR &&
		      maj < UNIX98_PTY_SLAVE_MAJOR + UNIX98_PTY_MAJOR_COUNT)))
			ctx->vnode_is_tty = true;
	}
}

/* Must be called inside rcu_read_lock() or with task references held. */
static void sb_fill_target_task_rcu(struct macho_sandbox_eval_ctx *ctx,
				    struct task_struct *subj,
				    const struct macho_sandbox_state *subj_st,
				    struct task_struct *target)
{
	const struct macho_sandbox_state *tgt_st;
	struct task_struct *cur;
	u16 mask = 0;
	unsigned int depth;

	if (!subj || !target)
		return;

	tgt_st = target->signal ? sb_signal_rcu(target->signal) : NULL;
	if (same_thread_group(subj, target)) {
		mask |= MACHO_SB_TARGET_SELF | MACHO_SB_TARGET_PGRP |
			MACHO_SB_TARGET_SAME_SANDBOX;
	} else {
		mask |= MACHO_SB_TARGET_OTHERS;
		if (task_pgrp(subj) && task_pgrp(subj) == task_pgrp(target))
			mask |= MACHO_SB_TARGET_PGRP;

		cur = target->group_leader;
		for (depth = 0; depth < 64U && cur; depth++) {
			struct task_struct *parent =
				rcu_dereference(cur->real_parent);

			if (!parent)
				break;
			parent = parent->group_leader;
			if (same_thread_group(parent, subj)) {
				mask |= MACHO_SB_TARGET_CHILDREN;
				break;
			}
			if (parent == cur)
				break;
			cur = parent;
		}

		if (subj_st && tgt_st &&
		    (subj_st == tgt_st || subj_st->profile == tgt_st->profile))
			mask |= MACHO_SB_TARGET_SAME_SANDBOX;
	}

	if (task_tgid_vnr(target) == 1)
		mask |= MACHO_SB_TARGET_INITPROC;

	{
		const struct mm_struct *tmm = ctx->target_mm ?:
					      READ_ONCE(target->mm);
		const struct darwin_mm *tdmm = darwin_mm(tmm);

		if (tdmm && READ_ONCE(tdmm->macho)) {
			ctx->target_restricted = READ_ONCE(tdmm->cs_restricted);
			ctx->target_platform_binary =
				READ_ONCE(tdmm->platform_binary);
			if (ctx->target_platform_binary == 1)
				mask |= MACHO_SB_TARGET_PLATFORM_BINARY;
		} else {
			ctx->target_restricted = 0;
			ctx->target_platform_binary = 0;
		}
	}

	ctx->target_is_initproc = (mask & MACHO_SB_TARGET_INITPROC) != 0;
	ctx->target_sandboxed = (tgt_st != NULL);
	ctx->has_target_attrs = true;
	ctx->target_priv = target->group_leader;
	ctx->has_target_entitlement = sb_has_target_entitlement_cb;
	ctx->target_self = (mask & MACHO_SB_TARGET_SELF) != 0;
	ctx->target_mask = mask;
	ctx->has_target_mask = true;
}

static bool sb_dir_grant_matches(const char *dir, const char *cand)
{
	size_t dlen;

	if (!dir || !cand)
		return false;
	if (dir[0] == '/' && dir[1] == '\0')
		return cand[0] == '/';
	dlen = strlen(dir);
	return !strncmp(cand, dir, dlen) &&
	       (cand[dlen] == '\0' || cand[dlen] == '/');
}

static bool sb_iokit_grant_matches(const char *grant_cls,
				   const struct macho_sandbox_eval_ctx *ctx)
{
	size_t i;

	if (!grant_cls)
		return false;
	for (i = 0; i < ctx->iokit_class_count; i++) {
		if (ctx->iokit_classes[i] &&
		    !strcmp(grant_cls, ctx->iokit_classes[i]))
			return true;
	}
	return false;
}

static bool sb_has_extension_cb(const struct macho_sandbox_eval_ctx *ctx,
				const char *ext_class, size_t class_len)
{
	const struct macho_sb_ext_runtime *rt = ctx->ext_priv;
	struct macho_sb_grant_table *gt;
	bool matched = false;

	if (!rt || !rt->grants || !ext_class)
		return false;
	gt = rt->grants;

	if (rt->vnode && class_len == sizeof("com.apple.sandbox.pty") - 1U &&
	    !memcmp(ext_class, "com.apple.sandbox.pty", class_len)) {
		struct mnt_namespace *mnt_ns = real_mount(rt->vnode->mnt)->mnt_ns;
		struct macho_sb_pty_node *node;

		spin_lock(&macho_sb_pty_lock);
		list_for_each_entry(node, &gt->pty_head, family_link) {
			if (node->slave_dentry == rt->vnode->dentry &&
			    node->mnt_ns == mnt_ns) {
				matched = true;
				break;
			}
		}
		spin_unlock(&macho_sb_pty_lock);
		if (matched)
			return true;
	}

	spin_lock(&gt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		const struct macho_sb_grant_entry *g = &gt->entries[i];
		const char *svc;

		if (!g->refs || strlen(g->ext_class) != class_len ||
		    memcmp(g->ext_class, ext_class, class_len))
			continue;

		switch (g->type) {
		case MACHO_TICKET_GENERIC:
			matched = true;
			break;
		case MACHO_TICKET_FILE_READ:
		case MACHO_TICKET_FILE_READ_WRITE:
		case MACHO_TICKET_NAMED_FILE:
			if ((ctx->has_path &&
			     !strcmp(g->norm_target, ctx->path)) ||
			    (ctx->has_alt_path &&
			     !strcmp(g->norm_target, ctx->alt_path)))
				matched = true;
			break;
		case MACHO_TICKET_DIRECTORY_READ:
		case MACHO_TICKET_DIRECTORY_READ_WRITE:
		case MACHO_TICKET_NAMED_DIRECTORY:
			if ((ctx->has_path &&
			     sb_dir_grant_matches(g->norm_target, ctx->path)) ||
			    (ctx->has_alt_path &&
			     sb_dir_grant_matches(g->norm_target, ctx->alt_path)))
				matched = true;
			break;
		case MACHO_TICKET_MACH:
			svc = ctx->has_global_name ? ctx->global_name :
			      ctx->has_local_name ? ctx->local_name :
			      ctx->has_xpc_name ? ctx->xpc_name : NULL;
			if (svc && !strcmp(g->norm_target, svc))
				matched = true;
			break;
		case MACHO_TICKET_IOKIT_CLASS:
			if (sb_iokit_grant_matches(g->norm_target, ctx))
				matched = true;
			break;
		default:
			break;
		}
		if (matched)
			break;
	}
	spin_unlock(&gt->lock);
	return matched;
}

static bool sb_grant_has_ancestor(const char *grant_norm, const char *anc)
{
	size_t alen;

	if (!grant_norm || grant_norm[0] != '/' || !anc || anc[0] != '/')
		return false;
	if (sb_dir_grant_matches(anc, grant_norm))
		return true;

	/*
	 * Check bidirectional Data-volume (/system/volumes/data/...) <->
	 * logical firmlink alias of grant_norm.
	 */
	if (!strncmp(grant_norm, NORM_DATA_VOL_PREFIX "/",
		     NORM_DATA_VOL_PREFIX_LEN + 1U)) {
		const char *g_log = grant_norm + NORM_DATA_VOL_PREFIX_LEN;

		if (strncmp(g_log, NORM_DATA_VOL_PREFIX,
			    NORM_DATA_VOL_PREFIX_LEN) != 0 &&
		    sb_dir_grant_matches(anc, g_log))
			return true;
	} else if (strcmp(grant_norm, "/") != 0 &&
		   (strncmp(grant_norm, NORM_DATA_VOL_PREFIX,
			    NORM_DATA_VOL_PREFIX_LEN) != 0 ||
		    (grant_norm[NORM_DATA_VOL_PREFIX_LEN] != '\0' &&
		     grant_norm[NORM_DATA_VOL_PREFIX_LEN] != '/'))) {
		alen = strlen(anc);
		if (alen <= NORM_DATA_VOL_PREFIX_LEN) {
			if (sb_dir_grant_matches(anc, NORM_DATA_VOL_PREFIX))
				return true;
		} else if (!strncmp(anc, NORM_DATA_VOL_PREFIX "/",
				    NORM_DATA_VOL_PREFIX_LEN + 1U)) {
			if (sb_dir_grant_matches(anc + NORM_DATA_VOL_PREFIX_LEN,
						 grant_norm))
				return true;
		}
	}
	return false;
}

static bool sb_has_extension_ancestor_cb(
	const struct macho_sandbox_eval_ctx *ctx)
{
	const struct macho_sb_ext_runtime *rt = ctx->ext_priv;
	struct macho_sb_grant_table *gt;
	bool matched = false;

	if (!rt || !rt->grants || !ctx->has_path)
		return false;
	gt = rt->grants;

	spin_lock(&gt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		const struct macho_sb_grant_entry *g = &gt->entries[i];

		if (!g->refs || !g->norm_target)
			continue;
		switch (g->type) {
		case MACHO_TICKET_FILE_READ:
		case MACHO_TICKET_FILE_READ_WRITE:
		case MACHO_TICKET_DIRECTORY_READ:
		case MACHO_TICKET_DIRECTORY_READ_WRITE:
		case MACHO_TICKET_NAMED_FILE:
		case MACHO_TICKET_NAMED_DIRECTORY:
			if (sb_grant_has_ancestor(g->norm_target, ctx->path) ||
			    (ctx->has_alt_path &&
			     sb_grant_has_ancestor(g->norm_target,
						   ctx->alt_path)))
				matched = true;
			break;
		default:
			break;
		}
		if (matched)
			break;
	}
	spin_unlock(&gt->lock);
	return matched;
}

static int sb_eval_to_errno(int status)
{
	if (status > 0)
		return 0;
	if (status < 0)
		return status;
	return -EPERM;
}

static bool sb_is_ascii_nonnull(const char *s, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (unlikely(c == 0 || c >= 0x80))
			return false;
	}
	return true;
}

static void sb_fold_ascii_lower(char *dst, const char *src, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)src[i];

		dst[i] = (char)((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
	}
	dst[len] = '\0';
}

static int sb_normalize_alloc(const char *raw, size_t raw_len,
			      char **out_str, size_t *out_len)
{
	size_t cap;
	char *buf;
	size_t written = 0;
	int ret;

	if (likely(sb_is_ascii_nonnull(raw, raw_len))) {
		buf = kmalloc(raw_len + 1U, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		sb_fold_ascii_lower(buf, raw, raw_len);
		*out_str = buf;
		if (out_len)
			*out_len = raw_len;
		return 0;
	}

	cap = min_t(size_t, 4096U, max_t(size_t, 64U, raw_len * 4U + 16U));
	buf = kmalloc(cap, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	ret = macho_sandbox_normalize_path(raw, raw_len, buf, cap - 1U, &written);
	if (unlikely(ret == -ENOSPC)) {
		kfree(buf);
		cap = max_t(size_t, MACHO_SB_NORM_PATH_CAP, raw_len * 4U + 1U);
		buf = kmalloc(cap, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		ret = macho_sandbox_normalize_path(raw, raw_len, buf, cap - 1U,
						   &written);
	}
	if (ret) {
		kfree(buf);
		return ret;
	}
	buf[written] = '\0';
	*out_str = buf;
	if (out_len)
		*out_len = written;
	return 0;
}

static int sb_normalize_into(const char *raw, size_t raw_len,
			     char *stack_buf, size_t stack_cap,
			     char **heap_out, const char **str_out,
			     size_t *len_out)
{
	size_t written = 0;
	int ret;

	if (likely(raw_len < stack_cap && sb_is_ascii_nonnull(raw, raw_len))) {
		sb_fold_ascii_lower(stack_buf, raw, raw_len);
		*str_out = stack_buf;
		*len_out = raw_len;
		return 0;
	}
	if (stack_cap > 1U && raw_len * 4U + 1U <= stack_cap) {
		ret = macho_sandbox_normalize_path(raw, raw_len, stack_buf,
						   stack_cap - 1U, &written);
		if (!ret) {
			stack_buf[written] = '\0';
			*str_out = stack_buf;
			*len_out = written;
			return 0;
		}
		if (ret != -ENOSPC)
			return ret;
	}
	ret = sb_normalize_alloc(raw, raw_len, heap_out, len_out);
	if (!ret)
		*str_out = *heap_out;
	return ret;
}

static bool sb_subject_in_init_mnt_ns(struct task_struct *subject)
{
	return subject && subject->nsproxy &&
	       subject->nsproxy->mnt_ns == init_task.nsproxy->mnt_ns;
}

static bool sb_has_data_vol_prefix(const char *p)
{
	return !strncmp(p, DATA_VOL_PREFIX, DATA_VOL_PREFIX_LEN) &&
	       (p[DATA_VOL_PREFIX_LEN] == '\0' ||
		p[DATA_VOL_PREFIX_LEN] == '/');
}

static const char *sb_data_volume_logical_candidate(const char *phys_raw)
{
	const char *cand;

	if (strncmp(phys_raw, DATA_VOL_PREFIX "/", DATA_VOL_PREFIX_LEN + 1U))
		return NULL;
	cand = phys_raw + DATA_VOL_PREFIX_LEN;
	if (cand[0] != '/' ||
	    !strncmp(cand, DATA_VOL_PREFIX, DATA_VOL_PREFIX_LEN))
		return NULL;
	return cand;
}

static bool sb_match_data_alias_path(const struct path *policy_root,
				     const struct path *alias,
				     const struct path *target)
{
	return alias->dentry == target->dentry &&
	       alias->mnt->mnt_sb == target->mnt->mnt_sb &&
	       alias->mnt != policy_root->mnt &&
	       target->mnt != policy_root->mnt;
}

static noinline bool sb_verify_vnode_alias(const struct path *policy_root,
					   const char *cand_raw,
					   const struct path *target)
{
	struct darwin_task *dt;
	unsigned int lflags;
	struct path check = {};
	const char *slash;
	bool saved, eq;
	int err;

	if (target->mnt == policy_root->mnt)
		return false;
	dt = darwin_task_ensure(current);
	if (!dt)
		return false;

	slash = strrchr(cand_raw, '/');
	if (slash && slash[1] != '\0' && !d_mountpoint(target->dentry)) {
		size_t dir_len = (slash == cand_raw) ? 1U :
				 (size_t)(slash - cand_raw);
		char dir_stack[384];
		char *dir_heap __free(kfree) = NULL;
		const char *cand_dir;
		struct path alias_dir = {};

		if (slash == cand_raw) {
			cand_dir = "/";
		} else if (likely(dir_len < sizeof(dir_stack))) {
			memcpy(dir_stack, cand_raw, dir_len);
			dir_stack[dir_len] = '\0';
			cand_dir = dir_stack;
		} else {
			dir_heap = kmemdup_nul(cand_raw, dir_len, GFP_KERNEL);
			cand_dir = dir_heap;
		}

		if (likely(cand_dir)) {
			saved = dt->sandbox_internal_lookup;
			WRITE_ONCE(dt->sandbox_internal_lookup, true);
			err = darwin_cached_parent_path(policy_root, cand_dir,
							&alias_dir);
			if (err == 0) {
				const char *leaf = slash + 1;
				size_t leaf_len = strlen(leaf);
				unsigned int seq;
				bool same_child = false;

				rcu_read_lock();
				do {
					const char *dname;
					u32 dlen;

					seq = read_seqbegin(&rename_lock);
					dname = smp_load_acquire(&target->dentry->d_name.name);
					dlen = READ_ONCE(target->dentry->d_name.len);
					same_child =
						READ_ONCE(target->dentry->d_parent) == alias_dir.dentry &&
						!d_unhashed(target->dentry) &&
						dlen == leaf_len &&
						!memcmp(dname, leaf, leaf_len);
				} while (read_seqretry(&rename_lock, seq));
				rcu_read_unlock();

				if (same_child &&
				    inode_permission(mnt_idmap(alias_dir.mnt),
						     d_inode(alias_dir.dentry),
						     MAY_EXEC) == 0) {
					WRITE_ONCE(dt->sandbox_internal_lookup, saved);
					eq = alias_dir.mnt->mnt_sb == target->mnt->mnt_sb &&
					     alias_dir.mnt != policy_root->mnt;
					path_put(&alias_dir);
					return eq;
				}
				path_put(&alias_dir);
			}
			WRITE_ONCE(dt->sandbox_internal_lookup, saved);
			if (err && err != -EAGAIN)
				return false;
		}
	}

	lflags = d_is_symlink(target->dentry) ? 0U : LOOKUP_FOLLOW;
	saved = dt->sandbox_internal_lookup;
	WRITE_ONCE(dt->sandbox_internal_lookup, true);
	err = vfs_path_lookup(policy_root->dentry, policy_root->mnt,
			      cand_raw, lflags, &check);
	WRITE_ONCE(dt->sandbox_internal_lookup, saved);
	if (err)
		return false;
	eq = sb_match_data_alias_path(policy_root, &check, target);
	path_put(&check);
	return eq;
}

static bool sb_verify_dir_alias(const struct path *policy_root,
				const char *cand_dir,
				const struct path *dir)
{
	struct darwin_task *dt = darwin_task_ensure(current);
	struct path alias_dir = {};
	bool saved, eq;
	int err;

	if (!cand_dir || !dt || dir->mnt == policy_root->mnt)
		return false;
	if (!strcmp(cand_dir, "/"))
		return sb_match_data_alias_path(policy_root, policy_root, dir);

	saved = dt->sandbox_internal_lookup;
	WRITE_ONCE(dt->sandbox_internal_lookup, true);
	err = darwin_cached_parent_path(policy_root, cand_dir, &alias_dir);
	if (err == -EAGAIN)
		err = vfs_path_lookup(policy_root->dentry,
				      policy_root->mnt,
				      cand_dir,
				      LOOKUP_FOLLOW | LOOKUP_DIRECTORY,
				      &alias_dir);
	WRITE_ONCE(dt->sandbox_internal_lookup, saved);
	if (err)
		return false;
	eq = sb_match_data_alias_path(policy_root, &alias_dir, dir);
	path_put(&alias_dir);
	return eq;
}

/*
 * Format path relative to policy_root (and mount root when op_uses_mount_path)
 * under a consistent rename_lock snapshot.
 */
static int sb_snapshot_vnode_paths(const struct path *path,
				   const struct path *policy_root,
				   bool need_mount_rel,
				   char *phys_buf, size_t buf_len,
				   char **phys_out,
				   char *mnt_buf, char **mnt_out)
{
	struct path mnt_root = {
		.mnt = path->mnt,
		.dentry = path->mnt->mnt_root,
	};
	unsigned int seq;
	char *p, *m = NULL;

	do {
		seq = read_seqbegin(&rename_lock);
		p = __d_path(path, policy_root, phys_buf, buf_len);
		if (!IS_ERR_OR_NULL(p) && need_mount_rel) {
			if (path->mnt->mnt_root != path->mnt->mnt_sb->s_root)
				m = dentry_path_raw(path->dentry, mnt_buf,
						    buf_len);
			else
				m = __d_path(path, &mnt_root, mnt_buf, buf_len);
		}
	} while (read_seqretry(&rename_lock, seq));

	if (!p)
		return -ENOENT;
	if (IS_ERR(p))
		return PTR_ERR(p);
	if (need_mount_rel) {
		if (!m)
			return -ENOENT;
		if (IS_ERR(m))
			return PTR_ERR(m);
	}
	*phys_out = p;
	if (mnt_out)
		*mnt_out = m;
	return 0;
}

struct sb_vnode_aux {
	const char *issue_class;
	const char *xattr_name;
	u16 fsctl_cmd;
	bool has_fsctl_cmd;
	u16 ioctl_cmd;
	bool has_ioctl_cmd;
	u16 sock_domain;
	bool has_sock_domain;
};

static bool sb_vnode_cache_lookup(const struct mm_struct *subject_mm,
				  const struct macho_sandbox_state *st,
				  bool is_initproc, bool in_init_mnt_ns,
				  unsigned int op, umode_t mode,
				  const char *phys_raw, size_t phys_len,
				  bool has_alt, int *status_out)
{
	const struct darwin_mm *dmm = darwin_mm(subject_mm);
	struct macho_sandbox_mm_cache *cache;
	u64 cur_flags;
	u32 cur_grants, cur_pty, hash;
	unsigned int set;
	spinlock_t *vlock;
	u8 want_flags;

	if (!dmm || !READ_ONCE(dmm->macho))
		return false;
	cache = rcu_dereference_raw(dmm->sandbox_cache);
	if (!cache)
		return false;

	cur_flags = (u64)atomic64_read(&st->state_flags);
	cur_grants = st->grants ? (u32)atomic_read(&st->grants->gen) : 0U;
	cur_pty = (u32)atomic_read(&macho_sb_pty_gen);
	hash = full_name_hash((const void *)(uintptr_t)op, phys_raw, phys_len);
	set = hash & (MACHO_SB_VCACHE_SETS - 1U);
	vlock = &cache->vlocks[set & (MACHO_SB_VCACHE_SHARDS - 1U)];
	want_flags = MACHO_SB_VSLOT_VALID |
		     (has_alt ? MACHO_SB_VSLOT_HAS_ALT : 0U) |
		     (is_initproc ? MACHO_SB_VSLOT_INITPROC : 0U) |
		     (in_init_mnt_ns ? MACHO_SB_VSLOT_INIT_MNTNS : 0U);

	spin_lock(vlock);
	for (unsigned int w = 0; w < MACHO_SB_VCACHE_WAYS; w++) {
		const struct macho_sb_vnode_slot *slot = &cache->vnodes[set][w];

		if (slot->flags == want_flags &&
		    slot->hash == hash &&
		    slot->phys_len == (u16)phys_len &&
		    slot->op == (u16)op &&
		    slot->mode == mode &&
		    slot->st == st &&
		    slot->state_flags == cur_flags &&
		    slot->grants_gen == cur_grants &&
		    slot->pty_gen == cur_pty &&
		    !memcmp(slot->phys_key, phys_raw, phys_len)) {
			*status_out = (int)slot->status;
			spin_unlock(vlock);
			return true;
		}
	}
	spin_unlock(vlock);
	return false;
}

static void sb_vnode_cache_store(const struct mm_struct *subject_mm,
				 const struct macho_sandbox_state *st,
				 u64 pre_flags, u32 pre_grants, u32 pre_pty,
				 bool is_initproc, bool in_init_mnt_ns,
				 unsigned int op, umode_t mode,
				 const char *phys_raw, size_t phys_len,
				 bool has_alt, int status)
{
	struct macho_sandbox_mm_cache *cache;
	struct macho_sb_vnode_slot *slot = NULL;
	u32 hash;
	unsigned int set, victim;
	spinlock_t *vlock;
	u8 want_flags;

	if (status < 0 || status > S8_MAX)
		return;
	cache = sb_mm_cache_ensure(subject_mm);
	if (!cache)
		return;

	hash = full_name_hash((const void *)(uintptr_t)op, phys_raw, phys_len);
	set = hash & (MACHO_SB_VCACHE_SETS - 1U);
	vlock = &cache->vlocks[set & (MACHO_SB_VCACHE_SHARDS - 1U)];
	want_flags = MACHO_SB_VSLOT_VALID |
		     (has_alt ? MACHO_SB_VSLOT_HAS_ALT : 0U) |
		     (is_initproc ? MACHO_SB_VSLOT_INITPROC : 0U) |
		     (in_init_mnt_ns ? MACHO_SB_VSLOT_INIT_MNTNS : 0U);

	spin_lock(vlock);
	if ((u64)atomic64_read(&st->state_flags) != pre_flags ||
	    (st->grants ? (u32)atomic_read(&st->grants->gen) : 0U) != pre_grants ||
	    (u32)atomic_read(&macho_sb_pty_gen) != pre_pty) {
		spin_unlock(vlock);
		return;
	}
	for (unsigned int w = 0; w < MACHO_SB_VCACHE_WAYS; w++) {
		struct macho_sb_vnode_slot *cand = &cache->vnodes[set][w];

		if (!(cand->flags & MACHO_SB_VSLOT_VALID) || cand->st != st ||
		    (cand->hash == hash && cand->phys_len == (u16)phys_len &&
		     cand->op == (u16)op &&
		     !memcmp(cand->phys_key, phys_raw, phys_len))) {
			slot = cand;
			break;
		}
	}
	if (!slot) {
		victim = cache->next_way[set] & 1U;
		cache->next_way[set] = (u8)(victim ^ 1U);
		slot = &cache->vnodes[set][victim];
	}
	slot->st = st;
	slot->state_flags = pre_flags;
	slot->grants_gen = pre_grants;
	slot->pty_gen = pre_pty;
	slot->hash = hash;
	slot->mode = mode;
	slot->op = (u16)op;
	slot->phys_len = (u16)phys_len;
	slot->flags = want_flags;
	slot->status = (s8)status;
	memcpy(slot->phys_key, phys_raw, phys_len + 1U);
	spin_unlock(vlock);
}

static noinline int sb_eval_vnode_uncached(struct macho_sandbox_state *st,
					   struct task_struct *subject,
					   const struct mm_struct *subject_mm,
					   unsigned int op,
					   const struct path *path,
					   const struct inode *inode,
					   const char *phys_raw,
					   size_t phys_len,
					   const char *mnt_raw,
					   const char *alt_raw,
					   const struct sb_vnode_aux *aux)
{
	char norm_stack[384], alt_stack[384];
	char *phys_norm_heap __free(kfree) = NULL;
	char *mnt_norm_heap __free(kfree) = NULL;
	char *alt_norm_heap __free(kfree) = NULL;
	const char *phys_norm = NULL, *alt_norm = NULL;
	size_t phys_nlen = 0, mnt_nlen = 0, alt_nlen = 0;
	struct macho_sb_ext_runtime rt = {
		.grants = st->grants,
		.vnode = path,
	};
	struct macho_sandbox_eval_ctx ctx = {};
	int ret;

	ret = sb_normalize_into(phys_raw, phys_len,
				norm_stack, sizeof(norm_stack),
				&phys_norm_heap, &phys_norm, &phys_nlen);
	if (ret)
		return ret;

	if (mnt_raw) {
		ret = sb_normalize_alloc(mnt_raw, strlen(mnt_raw),
					 &mnt_norm_heap, &mnt_nlen);
		if (ret)
			return ret;
		ctx.mount_path = mnt_norm_heap;
		ctx.mount_path_len = mnt_nlen;
		ctx.has_mount_path = true;
	}

	sb_fill_subject_mm(&ctx, subject, subject_mm, st);
	sb_fill_vnode_inode(&ctx, inode);
	if (aux) {
		if (aux->issue_class) {
			ctx.issue_ext_class = aux->issue_class;
			ctx.issue_ext_class_len = strlen(aux->issue_class);
			ctx.has_issue_ext_class = true;
		}
		if (aux->xattr_name) {
			ctx.xattr_name = aux->xattr_name;
			ctx.xattr_name_len = strlen(aux->xattr_name);
			ctx.has_xattr_name = true;
		}
		if (aux->has_fsctl_cmd) {
			ctx.fsctl_cmd = aux->fsctl_cmd;
			ctx.has_fsctl_cmd = true;
		}
		if (aux->has_ioctl_cmd) {
			ctx.ioctl_cmd = aux->ioctl_cmd;
			ctx.has_ioctl_cmd = true;
		}
		if (aux->has_sock_domain) {
			ctx.sock_domain = aux->sock_domain;
			ctx.has_sock_domain = true;
		}
	}
	ctx.has_extension = sb_has_extension_cb;
	ctx.has_extension_ancestor = sb_has_extension_ancestor_cb;
	ctx.ext_priv = &rt;

	ctx.path = phys_norm;
	ctx.path_len = phys_nlen;
	ctx.has_path = true;

	if (alt_raw) {
		ret = sb_normalize_into(alt_raw, strlen(alt_raw),
					alt_stack, sizeof(alt_stack),
					&alt_norm_heap, &alt_norm, &alt_nlen);
		if (ret)
			return ret;
		ctx.alt_path = alt_norm;
		ctx.alt_path_len = alt_nlen;
		ctx.has_alt_path = true;
	}

	return macho_sandbox_profile_eval_status(st->profile, op, &ctx);
}

static int sb_eval_vnode_for_state(struct macho_sandbox_state *st,
				   struct task_struct *subject,
				   const struct mm_struct *subject_mm,
				   const struct path *policy_root,
				   unsigned int op,
				   const struct path *path,
				   const struct sb_vnode_aux *aux)
{
	bool need_mnt = macho_sandbox_profile_op_uses_mount_path(st->profile, op);
	char phys_stack[384], data_cand_stack[384];
	char *phys_buf __free(kfree) = NULL;
	char *mnt_buf __free(kfree) = NULL;
	char *data_cand_heap __free(kfree) = NULL;
	char *phys_raw = NULL, *mnt_raw = NULL;
	const char *alt_raw = NULL;
	size_t phys_len;
	struct inode *inode = d_backing_inode(path->dentry);
	bool in_init_mnt_ns, is_initproc = false, non_root_mnt, can_cache;
	u64 pre_flags = 0;
	u32 pre_grants = 0, pre_pty = 0;
	int ret, status;

	if (path->mnt->mnt_flags & MNT_INTERNAL)
		return MACHO_SB_EVAL_ALLOW;

	if (likely(!need_mnt))
		ret = sb_snapshot_vnode_paths(path, policy_root, false,
					      phys_stack, sizeof(phys_stack),
					      &phys_raw, NULL, NULL);
	else
		ret = -ENAMETOOLONG;

	if (unlikely(ret == -ENAMETOOLONG)) {
		phys_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!phys_buf)
			return -ENOMEM;
		if (need_mnt) {
			mnt_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
			if (!mnt_buf)
				return -ENOMEM;
		}
		ret = sb_snapshot_vnode_paths(path, policy_root, need_mnt,
					      phys_buf, DARWIN_MAXPATHLEN,
					      &phys_raw, mnt_buf, &mnt_raw);
	}
	if (ret == -ENOENT)
		return MACHO_SB_EVAL_DENY;
	if (ret)
		return ret;

	phys_len = strlen(phys_raw);
	in_init_mnt_ns = !subject || sb_subject_in_init_mnt_ns(subject);
	non_root_mnt = path->mnt != policy_root->mnt;

	can_cache = !need_mnt && !aux && inode &&
		    !S_ISCHR(inode->i_mode) && !S_ISBLK(inode->i_mode) &&
		    phys_len < MACHO_SB_VCACHE_KEY_CAP &&
		    subject && subject_mm &&
		    READ_ONCE(subject->mm) == subject_mm &&
		    task_active_pid_ns(subject) == task_active_pid_ns(current) &&
		    macho_sandbox_profile_op_is_pure_subject(st->profile, op);
	if (likely(can_cache)) {
		is_initproc = (task_tgid_vnr(subject) == 1);
		if (sb_vnode_cache_lookup(subject_mm, st, is_initproc,
					  in_init_mnt_ns, op, inode->i_mode,
					  phys_raw, phys_len, non_root_mnt,
					  &status))
			return status;
		pre_flags = (u64)atomic64_read(&st->state_flags);
		pre_grants = st->grants ? (u32)atomic_read(&st->grants->gen) : 0U;
		pre_pty = (u32)atomic_read(&macho_sb_pty_gen);
	}

	if (in_init_mnt_ns && non_root_mnt) {
		const char *cand = sb_data_volume_logical_candidate(phys_raw);

		if (cand) {
			if (sb_verify_vnode_alias(policy_root, cand, path))
				alt_raw = cand;
		} else if (!sb_has_data_vol_prefix(phys_raw) &&
			   !(phys_len == 1U && phys_raw[0] == '/')) {
			const char *data_cand;

			if (likely(DATA_VOL_PREFIX_LEN + phys_len <
				   sizeof(data_cand_stack))) {
				memcpy(data_cand_stack, DATA_VOL_PREFIX,
				       DATA_VOL_PREFIX_LEN);
				memcpy(data_cand_stack + DATA_VOL_PREFIX_LEN,
				       phys_raw, phys_len + 1U);
				data_cand = data_cand_stack;
			} else {
				data_cand_heap = kasprintf(GFP_KERNEL,
							   DATA_VOL_PREFIX "%s",
							   phys_raw);
				if (!data_cand_heap)
					return -ENOMEM;
				data_cand = data_cand_heap;
			}
			if (sb_verify_vnode_alias(policy_root, data_cand, path))
				alt_raw = data_cand;
		}
	}

	status = sb_eval_vnode_uncached(st, subject, subject_mm, op, path, inode,
					phys_raw, phys_len, mnt_raw, alt_raw, aux);
	if (likely(can_cache && status >= 0))
		sb_vnode_cache_store(subject_mm, st, pre_flags, pre_grants,
				     pre_pty, is_initproc, in_init_mnt_ns,
				     op, inode->i_mode, phys_raw, phys_len,
				     non_root_mnt, status);
	return status;
}

static int sb_check_current_vnode(unsigned int op, const struct path *path,
				  const struct sb_vnode_aux *aux,
				  int *raw_status_out)
{
	struct macho_sandbox_state *st;
	struct path policy_root;
	int status;

	if (raw_status_out)
		*raw_status_out = MACHO_SB_EVAL_ALLOW;
	if (!path || (path->mnt->mnt_flags & MNT_INTERNAL) || sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(st->profile, op)) {
		rcu_read_unlock();
		return 0;
	}
	if (!refcount_inc_not_zero(&st->refs)) {
		rcu_read_unlock();
		return 0;
	}
	rcu_read_unlock();

	darwin_get_policy_root(current->fs, &policy_root);
	status = sb_eval_vnode_for_state(st, current, current->mm,
					 &policy_root, op, path, aux);
	path_put(&policy_root);
	sb_state_put(st);
	if (raw_status_out)
		*raw_status_out = status;
	return sb_eval_to_errno(status);
}

int __macho_sandbox_check_path(unsigned int op, const struct path *path)
{
	return sb_check_current_vnode(op, path, NULL, NULL);
}

int __macho_sandbox_check_exec_path(unsigned int op, const struct path *path,
				    bool *unsandbox_out)
{
	int status = MACHO_SB_EVAL_ALLOW;
	int err;

	err = sb_check_current_vnode(op, path, NULL, &status);
	if (unsandbox_out)
		*unsandbox_out = (!err && status == MACHO_SB_EVAL_ALLOW_NO_SANDBOX);
	return err;
}

int __macho_sandbox_check_xattr(unsigned int op, const struct path *path,
				const char *linux_xattr_name)
{
	const char *xname = linux_xattr_name;
	struct sb_vnode_aux aux = {};

	if (xname) {
		if (!strncmp(xname, DARWIN_XATTR_USER_PREFIX,
			     DARWIN_XATTR_USER_PREFIX_LEN))
			xname += DARWIN_XATTR_USER_PREFIX_LEN;
		else if (!strncmp(xname, "user.", 5U))
			xname += 5U;
		else if (!strncmp(xname, "trusted.darwin.", 15U))
			xname += 15U;
		if (*xname)
			aux.xattr_name = xname;
	}
	return sb_check_current_vnode(op, path, &aux, NULL);
}

int __macho_sandbox_check_fsctl(const struct path *path, unsigned int cmd)
{
	struct sb_vnode_aux aux = {
		.fsctl_cmd = (u16)(cmd & 0xffffU),
		.has_fsctl_cmd = true,
	};

	return sb_check_current_vnode(MACHO_SB_OP_SYSTEM_FSCTL, path, &aux, NULL);
}

int __macho_sandbox_check_ioctl(const struct path *path,
				unsigned int darwin_cmd)
{
	struct sb_vnode_aux aux = {
		.ioctl_cmd = (u16)(darwin_cmd & 0xffffU),
		.has_ioctl_cmd = true,
	};

	return sb_check_current_vnode(MACHO_SB_OP_FILE_IOCTL, path, &aux, NULL);
}

static char *sb_join_dir_leaf(const char *dir_raw, const struct qstr *leaf,
			      size_t *out_len)
{
	size_t dlen = strlen(dir_raw);
	bool root_dir = (dlen == 1U && dir_raw[0] == '/');
	size_t total = (root_dir ? 0U : dlen) + 1U + leaf->len;
	char *joined;

	if (total >= DARWIN_MAXPATHLEN)
		return ERR_PTR(-ENAMETOOLONG);
	joined = kmalloc(total + 1U, GFP_KERNEL);
	if (!joined)
		return ERR_PTR(-ENOMEM);
	if (!root_dir)
		memcpy(joined, dir_raw, dlen);
	joined[root_dir ? 0U : dlen] = '/';
	memcpy(joined + (root_dir ? 1U : dlen + 1U), leaf->name, leaf->len);
	joined[total] = '\0';
	if (out_len)
		*out_len = total;
	return joined;
}

int __macho_sandbox_check_entry(unsigned int op, const struct path *dir,
				const struct qstr *leaf, umode_t mode)
{
	struct macho_sandbox_state *st;
	struct path policy_root;
	bool need_mnt;
	char *dir_buf __free(kfree) = NULL;
	char *mnt_buf __free(kfree) = NULL;
	char *phys_full __free(kfree) = NULL;
	char *mnt_full __free(kfree) = NULL;
	char *phys_norm __free(kfree) = NULL;
	char *mnt_norm __free(kfree) = NULL;
	char *alt_norm __free(kfree) = NULL;
	char *dir_raw = NULL, *mnt_dir_raw = NULL;
	size_t phys_len = 0, mnt_len = 0;
	size_t phys_nlen = 0, mnt_nlen = 0, alt_nlen = 0;
	struct macho_sb_ext_runtime rt = {};
	struct macho_sandbox_eval_ctx ctx = {};
	int ret, status;

	if (!dir || !leaf || (dir->mnt->mnt_flags & MNT_INTERNAL) ||
	    sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(st->profile, op)) {
		rcu_read_unlock();
		return 0;
	}
	if (!refcount_inc_not_zero(&st->refs)) {
		rcu_read_unlock();
		return 0;
	}
	rcu_read_unlock();

	need_mnt = macho_sandbox_profile_op_uses_mount_path(st->profile, op);
	darwin_get_policy_root(current->fs, &policy_root);

	dir_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	if (!dir_buf) {
		ret = -ENOMEM;
		goto out;
	}
	if (need_mnt) {
		mnt_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!mnt_buf) {
			ret = -ENOMEM;
			goto out;
		}
	}

	ret = sb_snapshot_vnode_paths(dir, &policy_root, need_mnt,
				      dir_buf, DARWIN_MAXPATHLEN, &dir_raw,
				      mnt_buf, &mnt_dir_raw);
	if (ret == -ENOENT) {
		ret = -EPERM;
		goto out;
	}
	if (ret)
		goto out;

	phys_full = sb_join_dir_leaf(dir_raw, leaf, &phys_len);
	if (IS_ERR(phys_full)) {
		ret = PTR_ERR(phys_full);
		phys_full = NULL;
		if (ret == -ENAMETOOLONG)
			ret = -EPERM;
		goto out;
	}
	ret = sb_normalize_alloc(phys_full, phys_len, &phys_norm, &phys_nlen);
	if (ret)
		goto out;

	if (need_mnt) {
		mnt_full = sb_join_dir_leaf(mnt_dir_raw, leaf, &mnt_len);
		if (IS_ERR(mnt_full)) {
			ret = PTR_ERR(mnt_full);
			mnt_full = NULL;
			if (ret == -ENAMETOOLONG)
				ret = -EPERM;
			goto out;
		}
		ret = sb_normalize_alloc(mnt_full, mnt_len, &mnt_norm, &mnt_nlen);
		if (ret)
			goto out;
		ctx.mount_path = mnt_norm;
		ctx.mount_path_len = mnt_nlen;
		ctx.has_mount_path = true;
	}

	rt.grants = st->grants;
	sb_fill_subject_mm(&ctx, current, current->mm, st);
	ctx.vnode_mode = mode;
	ctx.has_vnode_mode = true;
	ctx.has_extension = sb_has_extension_cb;
	ctx.has_extension_ancestor = sb_has_extension_ancestor_cb;
	ctx.ext_priv = &rt;

	ctx.path = phys_norm;
	ctx.path_len = phys_nlen;
	ctx.has_path = true;

	if (sb_subject_in_init_mnt_ns(current)) {
		const char *cand = sb_data_volume_logical_candidate(phys_full);

		if (cand) {
			const char *dir_log =
				!strcmp(dir_raw, DATA_VOL_PREFIX) ?
				"/" : sb_data_volume_logical_candidate(dir_raw);

			if (sb_verify_dir_alias(&policy_root, dir_log, dir)) {
				ret = sb_normalize_alloc(cand, strlen(cand),
							 &alt_norm, &alt_nlen);
				if (ret)
					goto out;
				ctx.alt_path = alt_norm;
				ctx.alt_path_len = alt_nlen;
				ctx.has_alt_path = true;
			}
		} else if (!sb_has_data_vol_prefix(phys_full) &&
			   strcmp(phys_full, "/") != 0 &&
			   dir->mnt != policy_root.mnt) {
			char *data_dir __free(kfree) =
				!strcmp(dir_raw, "/") ?
				kstrdup(DATA_VOL_PREFIX, GFP_KERNEL) :
				kasprintf(GFP_KERNEL, DATA_VOL_PREFIX "%s",
					  dir_raw);
			char *data_cand __free(kfree) =
				kasprintf(GFP_KERNEL, DATA_VOL_PREFIX "%s",
					  phys_full);

			if (!data_dir || !data_cand) {
				ret = -ENOMEM;
				goto out;
			}
			if (sb_verify_dir_alias(&policy_root, data_dir, dir)) {
				ret = sb_normalize_alloc(data_cand,
							 strlen(data_cand),
							 &alt_norm, &alt_nlen);
				if (ret)
					goto out;
				ctx.alt_path = alt_norm;
				ctx.alt_path_len = alt_nlen;
				ctx.has_alt_path = true;
			}
		}
	}

	status = macho_sandbox_profile_eval_status(st->profile, op, &ctx);
	ret = sb_eval_to_errno(status);
out:
	path_put(&policy_root);
	sb_state_put(st);
	return ret;
}

void macho_sandbox_pty_grant(struct tty_struct *master_tty,
			     struct dentry *slave_dentry)
{
	struct macho_sandbox_state *st;
	struct macho_sb_grant_table *gt = NULL;
	struct macho_sb_pty_node *node, *cur;
	struct mnt_namespace *mnt_ns;

	if (!macho_sandbox_file_read_strict || !master_tty || !slave_dentry ||
	    !current->nsproxy || !current->nsproxy->mnt_ns)
		return;
	if (macho_sandbox_check_op(MACHO_SB_OP_PSEUDO_TTY))
		return;

	rcu_read_lock();
	st = sb_current_rcu();
	if (st && st->grants && refcount_inc_not_zero(&st->grants->refs))
		gt = st->grants;
	rcu_read_unlock();
	if (!gt)
		return;

	mnt_ns = current->nsproxy->mnt_ns;
	node = kzalloc(sizeof(*node), GFP_KERNEL_ACCOUNT);
	if (!node) {
		sb_grant_table_put(gt);
		return;
	}
	node->master_tty = master_tty;
	node->slave_dentry = dget(slave_dentry);
	node->mnt_ns = mnt_ns;

	spin_lock(&macho_sb_pty_lock);
	list_for_each_entry(cur, &gt->pty_head, family_link) {
		if (cur->master_tty == master_tty &&
		    cur->slave_dentry == slave_dentry &&
		    cur->mnt_ns == mnt_ns) {
			spin_unlock(&macho_sb_pty_lock);
			dput(node->slave_dentry);
			kfree(node);
			sb_grant_table_put(gt);
			return;
		}
	}
	list_add_tail(&node->family_link, &gt->pty_head);
	list_add_tail(&node->global_link, &macho_sb_all_pty_grants);
	atomic_inc(&macho_sb_pty_gen);
	spin_unlock(&macho_sb_pty_lock);

	sb_grant_table_put(gt);
}

void macho_sandbox_pty_revoke(struct tty_struct *master_tty)
{
	struct macho_sb_pty_node *node, *tmp;
	LIST_HEAD(reap);

	if (!macho_sandbox_file_read_strict || !master_tty)
		return;

	spin_lock(&macho_sb_pty_lock);
	list_for_each_entry_safe(node, tmp, &macho_sb_all_pty_grants, global_link) {
		if (node->master_tty == master_tty) {
			list_del(&node->family_link);
			list_del(&node->global_link);
			list_add(&node->family_link, &reap);
		}
	}
	if (!list_empty(&reap))
		atomic_inc(&macho_sb_pty_gen);
	spin_unlock(&macho_sb_pty_lock);

	list_for_each_entry_safe(node, tmp, &reap, family_link) {
		list_del(&node->family_link);
		dput(node->slave_dentry);
		kfree(node);
	}
}

#ifdef CONFIG_TTY
void darwin_sandbox_pty_grant(struct tty_struct *master_tty,
			      struct dentry *slave_dentry)
{
	macho_sandbox_pty_grant(master_tty, slave_dentry);
}

void darwin_sandbox_pty_revoke(struct tty_struct *master_tty)
{
	macho_sandbox_pty_revoke(master_tty);
}
#endif

static int sb_eval_current_ctx(unsigned int op, struct macho_sandbox_eval_ctx *ctx)
{
	struct macho_sandbox_state *st;
	struct macho_sb_ext_runtime rt = {};
	int status;

	if (sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(st->profile, op)) {
		rcu_read_unlock();
		return 0;
	}
	sb_fill_subject_mm(ctx, current, current->mm, st);
	rt.grants = st->grants;
	ctx->has_extension = sb_has_extension_cb;
	ctx->has_extension_ancestor = sb_has_extension_ancestor_cb;
	ctx->ext_priv = &rt;
	status = macho_sandbox_profile_eval_status(st->profile, op, ctx);
	rcu_read_unlock();
	return sb_eval_to_errno(status);
}

int __macho_sandbox_check_op(unsigned int op)
{
	struct macho_sandbox_eval_ctx ctx = {};

	return sb_eval_current_ctx(op, &ctx);
}

int __macho_sandbox_check_target(unsigned int op, bool target_self)
{
	struct macho_sandbox_eval_ctx ctx = {
		.target_self = target_self,
		.target_mask = target_self ?
			(MACHO_SB_TARGET_SELF | MACHO_SB_TARGET_PGRP |
			 MACHO_SB_TARGET_SAME_SANDBOX) :
			MACHO_SB_TARGET_OTHERS,
		.has_target_mask = true,
	};

	if (target_self) {
		const struct darwin_mm *dmm = darwin_mm(current->mm);

		if (dmm && READ_ONCE(dmm->macho)) {
			ctx.target_mm = current->mm;
			ctx.target_restricted = READ_ONCE(dmm->cs_restricted);
			ctx.target_platform_binary =
				READ_ONCE(dmm->platform_binary);
			if (ctx.target_platform_binary == 1)
				ctx.target_mask |= MACHO_SB_TARGET_PLATFORM_BINARY;
		}
		if (task_tgid_vnr(current) == 1)
			ctx.target_mask |= MACHO_SB_TARGET_INITPROC;
		ctx.target_is_initproc =
			(ctx.target_mask & MACHO_SB_TARGET_INITPROC) != 0;
		ctx.target_sandboxed = true;
		ctx.has_target_attrs = true;
	}
	return sb_eval_current_ctx(op, &ctx);
}

static int sb_check_target_task(unsigned int op, struct task_struct *subject,
				struct mm_struct *mm, struct task_struct *target)
{
	struct macho_sandbox_state *st;
	struct macho_sb_ext_runtime rt = {};
	struct macho_sandbox_eval_ctx ctx = {};
	int status;

	rcu_read_lock();
	st = sb_signal_rcu(subject->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(st->profile, op)) {
		rcu_read_unlock();
		return 0;
	}
	sb_fill_subject_mm(&ctx, subject, mm, st);
	sb_fill_target_task_rcu(&ctx, subject, st, target);
	rt.grants = st->grants;
	ctx.has_extension = sb_has_extension_cb;
	ctx.has_extension_ancestor = sb_has_extension_ancestor_cb;
	ctx.ext_priv = &rt;
	status = macho_sandbox_profile_eval_status(st->profile, op, &ctx);
	rcu_read_unlock();
	return sb_eval_to_errno(status);
}

int __macho_sandbox_check_target_task(unsigned int op,
				      struct task_struct *target)
{
	if (!target || sb_caller_exempt())
		return 0;
	return sb_check_target_task(op, current, current->mm, target);
}

int macho_sandbox_check_delegated_signal(struct task_struct *subject, struct mm_struct *mm,
					 struct task_struct *target)
{
	/* An exempt intermediary does not exempt the initiating process. */
	return sb_check_target_task(MACHO_SB_OP_SIGNAL, subject, mm, target);
}

enum sb_bm_kind {
	SB_BM_UNIX = 0,
	SB_BM_TRAP = 1,
	SB_BM_MIG = 2,
};

static noinline int sb_check_syscall_bitmap_slow(unsigned int op,
						 enum sb_bm_kind kind,
						 unsigned int bit,
						 unsigned int max_bits,
						 int raw_val)
{
	struct macho_sandbox_mm_cache *cache = sb_mm_cache_ensure(current->mm);
	struct macho_sandbox_state *st;
	struct macho_sb_ext_runtime rt = {};
	struct macho_sandbox_eval_ctx ctx = {};
	u64 pre_flags;
	u32 pre_grants, pre_pty;
	bool is_init, can_cache;
	int status;

	switch (kind) {
	case SB_BM_UNIX:
		ctx.unix_syscall = (u16)((unsigned int)raw_val & 0xffffU);
		ctx.has_unix_syscall = true;
		break;
	case SB_BM_TRAP:
		ctx.mach_trap = (u16)((unsigned int)raw_val & 0xffffU);
		ctx.has_mach_trap = true;
		break;
	case SB_BM_MIG:
		ctx.mig_routine = raw_val >= 0 ? (u16)raw_val : 0;
		ctx.has_mig_routine = raw_val >= 0;
		break;
	}

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(st->profile, op)) {
		rcu_read_unlock();
		return 0;
	}
	pre_flags = (u64)atomic64_read(&st->state_flags);
	pre_grants = st->grants ? (u32)atomic_read(&st->grants->gen) : 0U;
	pre_pty = (u32)atomic_read(&macho_sb_pty_gen);
	is_init = (task_tgid_vnr(current) == 1);
	can_cache = cache && bit < max_bits &&
		    macho_sandbox_profile_op_is_pure_subject(st->profile, op);

	sb_fill_subject_mm(&ctx, current, current->mm, st);
	ctx.state_flags = pre_flags;
	rt.grants = st->grants;
	ctx.has_extension = sb_has_extension_cb;
	ctx.has_extension_ancestor = sb_has_extension_ancestor_cb;
	ctx.ext_priv = &rt;
	status = macho_sandbox_profile_eval_status(st->profile, op, &ctx);

	if (likely(can_cache && status >= 0)) {
		unsigned int word = bit >> 6;
		u64 mask = BIT_ULL(bit & 63U);

		spin_lock(&cache->bm_lock);
		if (sb_signal_rcu(current->signal) == st &&
		    (u64)atomic64_read(&st->state_flags) == pre_flags &&
		    (st->grants ? (u32)atomic_read(&st->grants->gen) : 0U) == pre_grants &&
		    (u32)atomic_read(&macho_sb_pty_gen) == pre_pty) {
			u64 *ev_arr, *al_arr;

			write_seqcount_begin(&cache->bm_seq);
			if (cache->bm_st != st ||
			    cache->bm_state_flags != pre_flags ||
			    cache->bm_grants_gen != pre_grants ||
			    cache->bm_pty_gen != pre_pty ||
			    cache->bm_is_initproc != is_init) {
				memset(cache->unix_eval, 0, sizeof(cache->unix_eval));
				memset(cache->unix_allow, 0, sizeof(cache->unix_allow));
				memset(cache->trap_eval, 0, sizeof(cache->trap_eval));
				memset(cache->trap_allow, 0, sizeof(cache->trap_allow));
				memset(cache->mig_eval, 0, sizeof(cache->mig_eval));
				memset(cache->mig_allow, 0, sizeof(cache->mig_allow));
				WRITE_ONCE(cache->bm_st, st);
				WRITE_ONCE(cache->bm_state_flags, pre_flags);
				WRITE_ONCE(cache->bm_grants_gen, pre_grants);
				WRITE_ONCE(cache->bm_pty_gen, pre_pty);
				WRITE_ONCE(cache->bm_is_initproc, is_init);
			}
			switch (kind) {
			case SB_BM_UNIX:
				ev_arr = cache->unix_eval;
				al_arr = cache->unix_allow;
				break;
			case SB_BM_TRAP:
				ev_arr = cache->trap_eval;
				al_arr = cache->trap_allow;
				break;
			default:
				ev_arr = cache->mig_eval;
				al_arr = cache->mig_allow;
				break;
			}
			if (status > 0)
				WRITE_ONCE(al_arr[word], al_arr[word] | mask);
			else
				WRITE_ONCE(al_arr[word], al_arr[word] & ~mask);
			WRITE_ONCE(ev_arr[word], ev_arr[word] | mask);
			write_seqcount_end(&cache->bm_seq);
		}
		spin_unlock(&cache->bm_lock);
	}
	rcu_read_unlock();
	return sb_eval_to_errno(status);
}

static inline bool sb_try_syscall_bitmap_rcu(const struct macho_sandbox_state *st,
					     unsigned int op,
					     enum sb_bm_kind kind,
					     unsigned int bit,
					     unsigned int max_bits,
					     int *err_out)
{
	const struct darwin_mm *dmm;
	const struct macho_sandbox_mm_cache *cache;
	u64 cur_flags, mask;
	u32 cur_grants, cur_pty;
	bool is_init, hit, allowed;
	unsigned int word, seq;
	const u64 *ev_arr, *al_arr;

	if (unlikely(bit >= max_bits ||
		     !macho_sandbox_profile_op_is_pure_subject(st->profile, op)))
		return false;
	dmm = darwin_mm(current->mm);
	if (unlikely(!dmm || !READ_ONCE(dmm->macho)))
		return false;
	cache = rcu_dereference(dmm->sandbox_cache);
	if (unlikely(!cache))
		return false;

	cur_flags = (u64)atomic64_read(&st->state_flags);
	cur_grants = st->grants ? (u32)atomic_read(&st->grants->gen) : 0U;
	cur_pty = (u32)atomic_read(&macho_sb_pty_gen);
	is_init = (task_tgid_vnr(current) == 1);
	word = bit >> 6;
	mask = BIT_ULL(bit & 63U);

	switch (kind) {
	case SB_BM_UNIX:
		ev_arr = cache->unix_eval;
		al_arr = cache->unix_allow;
		break;
	case SB_BM_TRAP:
		ev_arr = cache->trap_eval;
		al_arr = cache->trap_allow;
		break;
	default:
		ev_arr = cache->mig_eval;
		al_arr = cache->mig_allow;
		break;
	}

	do {
		u64 ev, al;

		seq = read_seqcount_begin(&cache->bm_seq);
		ev = READ_ONCE(ev_arr[word]);
		al = READ_ONCE(al_arr[word]);
		hit = (READ_ONCE(cache->bm_st) == st &&
		       READ_ONCE(cache->bm_state_flags) == cur_flags &&
		       READ_ONCE(cache->bm_grants_gen) == cur_grants &&
		       READ_ONCE(cache->bm_pty_gen) == cur_pty &&
		       READ_ONCE(cache->bm_is_initproc) == is_init &&
		       (ev & mask) != 0ULL);
		allowed = (al & mask) != 0ULL;
	} while (read_seqcount_retry(&cache->bm_seq, seq));

	if (!hit)
		return false;
	*err_out = allowed ? 0 : -EPERM;
	return true;
}

int __macho_sandbox_check_unix_syscall(unsigned int nr)
{
	struct macho_sandbox_state *st;
	int err;

	if (sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(
			st->profile, MACHO_SB_OP_SYSCALL_UNIX)) {
		rcu_read_unlock();
		return 0;
	}
	if (likely(sb_try_syscall_bitmap_rcu(st, MACHO_SB_OP_SYSCALL_UNIX,
					     SB_BM_UNIX, nr,
					     MACHO_SB_UNIX_SYSCALL_BITS, &err))) {
		rcu_read_unlock();
		return err;
	}
	rcu_read_unlock();
	return sb_check_syscall_bitmap_slow(MACHO_SB_OP_SYSCALL_UNIX,
					    SB_BM_UNIX, nr,
					    MACHO_SB_UNIX_SYSCALL_BITS,
					    (int)(nr & 0xffffU));
}

int __macho_sandbox_check_mach_trap(unsigned int trap_nr)
{
	struct macho_sandbox_state *st;
	int err;

	if (sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(
			st->profile, MACHO_SB_OP_SYSCALL_MACH)) {
		rcu_read_unlock();
		return 0;
	}
	if (likely(sb_try_syscall_bitmap_rcu(st, MACHO_SB_OP_SYSCALL_MACH,
					     SB_BM_TRAP, trap_nr,
					     MACHO_SB_TRAP_BITS, &err))) {
		rcu_read_unlock();
		return err;
	}
	rcu_read_unlock();
	return sb_check_syscall_bitmap_slow(MACHO_SB_OP_SYSCALL_MACH,
					    SB_BM_TRAP, trap_nr,
					    MACHO_SB_TRAP_BITS,
					    (int)(trap_nr & 0xffffU));
}

struct sb_mig_kobj_entry {
	u32 msgh_id;
	u16 kobj_idx;
};

/*
 * Sorted (msgh_id -> kobjidx) table derived from open-source XNU MIG .defs
 * matching XNU ipc_kobject_set_kobjidx() dense filter indices.
 */
static const struct sb_mig_kobj_entry sb_mig_kobj_map[] = {
	{    200U,   0U }, /* host_info */
	{    201U,   1U }, /* host_kernel_version */
	{    202U,   2U }, /* host_page_size */
	{    203U,   3U }, /* mach_memory_object_memory_entry */
	{    204U,   4U }, /* host_processor_info */
	{    205U,   5U }, /* host_get_io_main */
	{    206U,   6U }, /* host_get_clock_service */
	{    207U,   7U }, /* kmod_get_info */
	{    209U,   8U }, /* host_virtual_physical_table_info */
	{    213U,   9U }, /* processor_set_default */
	{    215U,  10U }, /* mach_memory_object_memory_entry_64 */
	{    216U,  11U }, /* host_statistics_from_user */
	{    217U,  12U }, /* host_request_notification */
	{    218U,  13U }, /* host_lockgroup_info */
	{    219U,  14U }, /* host_statistics64_from_user */
	{    220U,  15U }, /* mach_zone_info */
	{    221U,  16U }, /* mach_zone_force_gc */
	{    222U,  17U }, /* host_create_mach_voucher */
	{    225U,  18U }, /* host_set_atm_diagnostic_flag */
	{    227U,  19U }, /* mach_memory_info */
	{    228U,  20U }, /* host_set_multiuser_config_flags */
	{    231U,  21U }, /* mach_zone_info_for_zone */
	{    232U,  22U }, /* mach_zone_info_for_largest_zone */
	{    233U,  23U }, /* mach_zone_get_zlog_zones */
	{    234U,  24U }, /* mach_zone_get_btlog_records */
	{    235U,  25U }, /* mach_memory_info_redacted */
	{    400U,  26U }, /* host_get_boot_info */
	{    401U,  27U }, /* host_reboot */
	{    402U,  28U }, /* host_priv_statistics */
	{    403U,  29U }, /* host_default_memory_manager */
	{    404U,  30U }, /* vm_wire */
	{    405U,  31U }, /* thread_wire */
	{    407U,  32U }, /* host_processors */
	{    412U,  33U }, /* host_get_special_port_from_user */
	{    413U,  34U }, /* host_set_special_port_from_user */
	{    414U,  35U }, /* host_set_exception_ports */
	{    415U,  36U }, /* host_get_exception_ports */
	{    416U,  37U }, /* host_swap_exception_ports */
	{    418U,  38U }, /* mach_vm_wire_external */
	{    419U,  39U }, /* host_processor_sets */
	{    420U,  40U }, /* host_processor_set_priv */
	{    423U,  41U }, /* host_set_UNDServer */
	{    424U,  42U }, /* host_get_UNDServer */
	{    425U,  43U }, /* kext_request */
	{   1000U,  44U }, /* clock_get_time */
	{   1001U,  45U }, /* clock_get_attributes */
	{   1002U,  46U }, /* clock_alarm */
	{   2401U,  47U }, /* exception_raise */
	{   2402U,  48U }, /* exception_raise_state */
	{   2403U,  49U }, /* exception_raise_state_identity */
	{   2405U,  50U }, /* mach_exception_raise */
	{   2406U,  51U }, /* mach_exception_raise_state */
	{   2407U,  52U }, /* mach_exception_raise_state_identity */
	{   2800U,  53U }, /* io_object_get_class */
	{   2801U,  54U }, /* io_object_conforms_to */
	{   2802U,  55U }, /* io_iterator_next */
	{   2803U,  56U }, /* io_iterator_reset */
	{   2804U,  57U }, /* io_service_get_matching_services */
	{   2805U,  58U }, /* io_registry_entry_get_property */
	{   2806U,  59U }, /* io_registry_create_iterator */
	{   2807U,  60U }, /* io_registry_iterator_enter_entry */
	{   2808U,  61U }, /* io_registry_iterator_exit_entry */
	{   2809U,  62U }, /* io_registry_entry_from_path */
	{   2810U,  63U }, /* io_registry_entry_get_name */
	{   2811U,  64U }, /* io_registry_entry_get_properties */
	{   2812U,  65U }, /* io_registry_entry_get_property_bytes */
	{   2813U,  66U }, /* io_registry_entry_get_child_iterator */
	{   2814U,  67U }, /* io_registry_entry_get_parent_iterator */
	{   2815U,  68U }, /* io_connect_map_shared_memory */
	{   2816U,  69U }, /* io_service_close */
	{   2817U,  70U }, /* io_connect_get_service */
	{   2818U,  71U }, /* io_connect_set_notification_port */
	{   2819U,  72U }, /* io_connect_map_memory */
	{   2820U,  73U }, /* io_connect_add_client */
	{   2821U,  74U }, /* io_connect_set_properties */
	{   2822U,  75U }, /* io_connect_method_scalarI_scalarO */
	{   2823U,  76U }, /* io_connect_method_scalarI_structureO */
	{   2824U,  77U }, /* io_connect_method_scalarI_structureI */
	{   2825U,  78U }, /* io_connect_method_structureI_structureO */
	{   2826U,  79U }, /* io_registry_entry_get_path */
	{   2827U,  80U }, /* io_registry_get_root_entry */
	{   2828U,  81U }, /* io_registry_entry_set_properties */
	{   2829U,  82U }, /* io_registry_entry_in_plane */
	{   2830U,  83U }, /* io_object_get_retain_count */
	{   2831U,  84U }, /* io_service_get_busy_state */
	{   2832U,  85U }, /* io_service_wait_quiet */
	{   2833U,  86U }, /* io_registry_entry_create_iterator */
	{   2834U,  87U }, /* io_iterator_is_valid */
	{   2836U,  88U }, /* io_catalog_send_data */
	{   2837U,  89U }, /* io_catalog_terminate */
	{   2838U,  90U }, /* io_catalog_get_data */
	{   2839U,  91U }, /* io_catalog_get_gen_count */
	{   2840U,  92U }, /* io_catalog_module_loaded */
	{   2841U,  93U }, /* io_catalog_reset */
	{   2842U,  94U }, /* io_service_request_probe */
	{   2843U,  95U }, /* io_registry_entry_get_name_in_plane */
	{   2844U,  96U }, /* io_service_match_property_table */
	{   2845U,  97U }, /* io_async_method_scalarI_scalarO */
	{   2846U,  98U }, /* io_async_method_scalarI_structureO */
	{   2847U,  99U }, /* io_async_method_scalarI_structureI */
	{   2848U, 100U }, /* io_async_method_structureI_structureO */
	{   2849U, 101U }, /* io_service_add_notification */
	{   2850U, 102U }, /* io_service_add_interest_notification */
	{   2851U, 103U }, /* io_service_acknowledge_notification */
	{   2852U, 104U }, /* io_connect_get_notification_semaphore */
	{   2853U, 105U }, /* io_connect_unmap_memory */
	{   2854U, 106U }, /* io_registry_entry_get_location_in_plane */
	{   2855U, 107U }, /* io_registry_entry_get_property_recursively */
	{   2856U, 108U }, /* io_service_get_state */
	{   2857U, 109U }, /* io_service_get_matching_services_ool */
	{   2858U, 110U }, /* io_service_match_property_table_ool */
	{   2859U, 111U }, /* io_service_add_notification_ool */
	{   2860U, 112U }, /* io_object_get_superclass */
	{   2861U, 113U }, /* io_object_get_bundle_identifier */
	{   2862U, 114U }, /* io_service_open_extended */
	{   2863U, 115U }, /* io_connect_map_memory_into_task */
	{   2864U, 116U }, /* io_connect_unmap_memory_from_task */
	{   2865U, 117U }, /* io_connect_method */
	{   2866U, 118U }, /* io_connect_async_method */
	{   2867U, 119U }, /* io_connect_set_notification_port_64 */
	{   2868U, 120U }, /* io_service_add_notification_64 */
	{   2869U, 121U }, /* io_service_add_interest_notification_64 */
	{   2870U, 122U }, /* io_service_add_notification_ool_64 */
	{   2871U, 123U }, /* io_registry_entry_get_registry_entry_id */
	{   2872U, 124U }, /* io_connect_method_var_output */
	{   2873U, 125U }, /* io_service_get_matching_service */
	{   2874U, 126U }, /* io_service_get_matching_service_ool */
	{   2875U, 127U }, /* io_service_get_authorization_id */
	{   2876U, 128U }, /* io_service_set_authorization_id */
	{   2877U, 129U }, /* io_server_version */
	{   2878U, 130U }, /* io_registry_entry_get_properties_bin */
	{   2879U, 131U }, /* io_registry_entry_get_property_bin */
	{   2880U, 132U }, /* io_service_get_matching_service_bin */
	{   2881U, 133U }, /* io_service_get_matching_services_bin */
	{   2882U, 134U }, /* io_service_match_property_table_bin */
	{   2883U, 135U }, /* io_service_add_notification_bin */
	{   2884U, 136U }, /* io_service_add_notification_bin_64 */
	{   2885U, 137U }, /* io_registry_entry_get_path_ool */
	{   2886U, 138U }, /* io_registry_entry_from_path_ool */
	{   2887U, 139U }, /* io_device_tree_entry_exists_with_name */
	{   2888U, 140U }, /* io_registry_entry_get_properties_bin_buf */
	{   2889U, 141U }, /* io_registry_entry_get_property_bin_buf */
	{   2890U, 142U }, /* io_service_wait_quiet_with_options */
	{   3000U, 143U }, /* processor_start_from_user */
	{   3001U, 144U }, /* processor_exit_from_user */
	{   3002U, 145U }, /* processor_info */
	{   3003U, 146U }, /* processor_control */
	{   3004U, 147U }, /* processor_assign */
	{   3005U, 148U }, /* processor_get_assignment */
	{   3200U, 149U }, /* mach_port_names */
	{   3201U, 150U }, /* mach_port_type */
	{   3203U, 151U }, /* mach_port_allocate_name */
	{   3204U, 152U }, /* mach_port_allocate */
	{   3205U, 153U }, /* mach_port_destroy */
	{   3206U, 154U }, /* mach_port_deallocate */
	{   3207U, 155U }, /* mach_port_get_refs */
	{   3208U, 156U }, /* mach_port_mod_refs */
	{   3209U, 157U }, /* mach_port_peek */
	{   3210U, 158U }, /* mach_port_set_mscount */
	{   3211U, 159U }, /* mach_port_get_set_status_from_user */
	{   3212U, 160U }, /* mach_port_move_member */
	{   3213U, 161U }, /* mach_port_request_notification */
	{   3214U, 162U }, /* mach_port_insert_right */
	{   3215U, 163U }, /* mach_port_extract_right */
	{   3216U, 164U }, /* mach_port_set_seqno */
	{   3217U, 165U }, /* mach_port_get_attributes_from_user */
	{   3218U, 166U }, /* mach_port_set_attributes */
	{   3219U, 167U }, /* mach_port_allocate_qos */
	{   3220U, 168U }, /* mach_port_allocate_full */
	{   3221U, 169U }, /* task_set_port_space */
	{   3222U, 170U }, /* mach_port_get_srights */
	{   3223U, 171U }, /* mach_port_space_info_from_user */
	{   3224U, 172U }, /* mach_port_dnrequest_info */
	{   3226U, 173U }, /* mach_port_insert_member */
	{   3227U, 174U }, /* mach_port_extract_member */
	{   3228U, 175U }, /* mach_port_get_context_from_user */
	{   3229U, 176U }, /* mach_port_set_context */
	{   3230U, 177U }, /* mach_port_kobject_from_user */
	{   3231U, 178U }, /* mach_port_construct */
	{   3232U, 179U }, /* mach_port_destruct */
	{   3233U, 180U }, /* mach_port_guard */
	{   3234U, 181U }, /* mach_port_unguard */
	{   3235U, 182U }, /* mach_port_space_basic_info */
	{   3236U, 183U }, /* mach_port_special_reply_port_reset_link */
	{   3237U, 184U }, /* mach_port_guard_with_flags */
	{   3238U, 185U }, /* mach_port_swap_guard */
	{   3239U, 186U }, /* mach_port_kobject_description_from_user */
	{   3240U, 187U }, /* mach_port_is_connection_for_service */
	{   3241U, 188U }, /* mach_port_get_service_port_info */
	{   3242U, 189U }, /* mach_port_assert_attributes */
	{   3401U, 190U }, /* task_terminate */
	{   3402U, 191U }, /* task_threads_from_user */
	{   3403U, 192U }, /* _kernelrpc_mach_ports_register3 */
	{   3404U, 193U }, /* _kernelrpc_mach_ports_lookup3 */
	{   3405U, 194U }, /* task_info_from_user */
	{   3406U, 195U }, /* task_set_info */
	{   3407U, 196U }, /* task_suspend */
	{   3408U, 197U }, /* task_resume */
	{   3409U, 198U }, /* task_get_special_port_from_user */
	{   3410U, 199U }, /* task_set_special_port_from_user */
	{   3411U, 200U }, /* thread_create_from_user */
	{   3412U, 201U }, /* thread_create_running_from_user */
	{   3413U, 202U }, /* task_set_exception_ports */
	{   3414U, 203U }, /* task_get_exception_ports_from_user */
	{   3415U, 204U }, /* task_swap_exception_ports */
	{   3418U, 205U }, /* semaphore_create */
	{   3419U, 206U }, /* semaphore_destroy */
	{   3420U, 207U }, /* task_policy_set */
	{   3421U, 208U }, /* task_policy_get */
	{   3433U, 209U }, /* task_get_state */
	{   3434U, 210U }, /* task_set_state */
	{   3435U, 211U }, /* task_set_phys_footprint_limit */
	{   3436U, 212U }, /* task_suspend2_mig */
	{   3437U, 213U }, /* task_resume2_mig */
	{   3438U, 214U }, /* task_purgable_info */
	{   3439U, 215U }, /* task_get_mach_voucher */
	{   3440U, 216U }, /* task_set_mach_voucher */
	{   3441U, 217U }, /* task_swap_mach_voucher */
	{   3442U, 218U }, /* task_generate_corpse */
	{   3443U, 219U }, /* task_map_corpse_info */
	{   3444U, 220U }, /* task_register_dyld_image_infos */
	{   3445U, 221U }, /* task_unregister_dyld_image_infos */
	{   3446U, 222U }, /* task_get_dyld_image_infos */
	{   3447U, 223U }, /* task_register_dyld_shared_cache_image_info */
	{   3448U, 224U }, /* task_register_dyld_set_dyld_state */
	{   3449U, 225U }, /* task_register_dyld_get_process_state */
	{   3450U, 226U }, /* task_map_corpse_info_64 */
	{   3451U, 227U }, /* task_inspect */
	{   3452U, 228U }, /* task_get_exc_guard_behavior */
	{   3453U, 229U }, /* task_set_exc_guard_behavior */
	{   3455U, 230U }, /* mach_task_is_self */
	{   3456U, 231U }, /* task_dyld_process_info_notify_register */
	{   3457U, 232U }, /* task_create_identity_token */
	{   3458U, 233U }, /* task_identity_token_get_task_port */
	{   3459U, 234U }, /* task_dyld_process_info_notify_deregister */
	{   3460U, 235U }, /* task_get_exception_ports_info */
	{   3461U, 236U }, /* task_test_sync_upcall */
	{   3462U, 237U }, /* task_set_corpse_forking_behavior */
	{   3463U, 238U }, /* task_test_async_upcall_propagation */
	{   3464U, 239U }, /* task_map_kcdata_object_64 */
	{   3465U, 240U }, /* task_register_hardened_exception_handler */
	{   3600U, 241U }, /* thread_terminate_from_user */
	{   3601U, 242U }, /* act_get_state_to_user */
	{   3602U, 243U }, /* act_set_state_from_user */
	{   3603U, 244U }, /* thread_get_state_to_user */
	{   3604U, 245U }, /* thread_set_state_from_user */
	{   3605U, 246U }, /* thread_suspend */
	{   3606U, 247U }, /* thread_resume */
	{   3607U, 248U }, /* thread_abort */
	{   3608U, 249U }, /* thread_abort_safely */
	{   3609U, 250U }, /* thread_depress_abort_from_user */
	{   3610U, 251U }, /* thread_get_special_port_from_user */
	{   3611U, 252U }, /* thread_set_special_port */
	{   3612U, 253U }, /* thread_info */
	{   3613U, 254U }, /* thread_set_exception_ports */
	{   3614U, 255U }, /* thread_get_exception_ports_from_user */
	{   3615U, 256U }, /* thread_swap_exception_ports */
	{   3616U, 257U }, /* thread_policy */
	{   3617U, 258U }, /* thread_policy_set */
	{   3618U, 259U }, /* thread_policy_get */
	{   3624U, 260U }, /* thread_set_policy */
	{   3625U, 261U }, /* thread_get_mach_voucher */
	{   3626U, 262U }, /* thread_set_mach_voucher */
	{   3627U, 263U }, /* thread_swap_mach_voucher */
	{   3628U, 264U }, /* thread_convert_thread_state */
	{   3629U, 265U }, /* thread_raise_exception */
	{   3630U, 266U }, /* thread_get_exception_ports_info */
	{   3631U, 267U }, /* thread_adopt_exception_handler */
	{   3632U, 268U }, /* thread_suspend2 */
	{   3633U, 269U }, /* thread_resume2 */
	{   3800U, 270U }, /* vm_region */
	{   3801U, 271U }, /* vm_allocate_external */
	{   3802U, 272U }, /* vm_deallocate */
	{   3803U, 273U }, /* vm_protect */
	{   3804U, 274U }, /* vm_inherit */
	{   3805U, 275U }, /* vm_read */
	{   3806U, 276U }, /* vm_read_list */
	{   3807U, 277U }, /* vm_write */
	{   3808U, 278U }, /* vm_copy */
	{   3809U, 279U }, /* vm_read_overwrite */
	{   3810U, 280U }, /* vm_msync */
	{   3811U, 281U }, /* vm_behavior_set */
	{   3812U, 282U }, /* vm_map_external */
	{   3813U, 283U }, /* vm_machine_attribute */
	{   3814U, 284U }, /* vm_remap_external */
	{   3815U, 285U }, /* task_wire */
	{   3816U, 286U }, /* mach_make_memory_entry */
	{   3817U, 287U }, /* vm_map_page_query */
	{   3818U, 288U }, /* mach_vm_region_info */
	{   3819U, 289U }, /* vm_mapped_pages_info */
	{   3821U, 290U }, /* vm_region_recurse */
	{   3822U, 291U }, /* vm_region_recurse_64 */
	{   3823U, 292U }, /* mach_vm_region_info_64 */
	{   3824U, 293U }, /* vm_region_64 */
	{   3825U, 294U }, /* mach_make_memory_entry_64 */
	{   3826U, 295U }, /* vm_map_64_external */
	{   3830U, 296U }, /* vm_purgable_control_external */
	{   3831U, 297U }, /* vm_map_exec_lockdown */
	{   3832U, 298U }, /* vm_remap_new_external */
	{   3833U, 299U }, /* vm_reallocate */
	{   4000U, 300U }, /* processor_set_statistics */
	{   4005U, 301U }, /* processor_set_tasks */
	{   4009U, 302U }, /* processor_set_info */
	{   4010U, 303U }, /* processor_set_tasks_with_flavor */
	{   4800U, 304U }, /* mach_vm_allocate_external */
	{   4801U, 305U }, /* mach_vm_deallocate_external */
	{   4802U, 306U }, /* mach_vm_protect */
	{   4803U, 307U }, /* mach_vm_inherit */
	{   4804U, 308U }, /* mach_vm_read */
	{   4805U, 309U }, /* mach_vm_read_list */
	{   4806U, 310U }, /* mach_vm_write */
	{   4807U, 311U }, /* mach_vm_copy */
	{   4808U, 312U }, /* mach_vm_read_overwrite */
	{   4809U, 313U }, /* mach_vm_msync */
	{   4810U, 314U }, /* mach_vm_behavior_set */
	{   4811U, 315U }, /* mach_vm_map_external */
	{   4812U, 316U }, /* mach_vm_machine_attribute */
	{   4813U, 317U }, /* mach_vm_remap_external */
	{   4814U, 318U }, /* mach_vm_page_query */
	{   4815U, 319U }, /* mach_vm_region_recurse */
	{   4816U, 320U }, /* mach_vm_region */
	{   4817U, 321U }, /* _mach_make_memory_entry */
	{   4818U, 322U }, /* mach_vm_purgable_control_external */
	{   4819U, 323U }, /* mach_vm_page_info */
	{   4820U, 324U }, /* mach_vm_page_range_query */
	{   4821U, 325U }, /* mach_vm_remap_new_external */
	{   4822U, 326U }, /* mach_vm_deferred_reclamation_buffer_allocate */
	{   4823U, 327U }, /* mach_vm_deferred_reclamation_buffer_flush */
	{   4825U, 328U }, /* mach_vm_range_create */
	{   4826U, 329U }, /* mach_vm_deferred_reclamation_buffer_resize */
	{   4827U, 330U }, /* mach_vm_update_pointers_with_remote_tags */
	{   4828U, 331U }, /* mach_vm_deferred_reclamation_buffer_query */
	{   4829U, 332U }, /* mach_vm_reallocate */
	{   4900U, 333U }, /* mach_memory_entry_purgable_control */
	{   4901U, 334U }, /* mach_memory_entry_access_tracking */
	{   4902U, 335U }, /* mach_memory_entry_ownership_from_user */
	{   4903U, 336U }, /* mach_memory_entry_get_page_counts */
	{   5400U, 337U }, /* mach_voucher_extract_attr_content */
	{   5401U, 338U }, /* mach_voucher_extract_attr_recipe */
	{   5402U, 339U }, /* mach_voucher_extract_all_attr_recipes */
	{   5403U, 340U }, /* mach_voucher_attr_command */
	{   5404U, 341U }, /* mach_voucher_debug_info */
	{   6200U, 342U }, /* UNDAlertCompletedWithResult_rpc */
	{   6201U, 343U }, /* UNDNotificationCreated_rpc */
	{   8000U, 344U }, /* task_restartable_ranges_register */
	{   8001U, 345U }, /* task_restartable_ranges_synchronize */
	{  51471U, 346U }, /* arcade_register_new_upcall */
	{ 716200U, 347U }, /* mach_eventlink_create */
	{ 716201U, 348U }, /* mach_eventlink_destroy */
	{ 716202U, 349U }, /* mach_eventlink_associate */
	{ 716203U, 350U }, /* mach_eventlink_disassociate */
};

static int sb_mig_msgh_id_to_kobj_idx(unsigned int msgh_id)
{
	int lo = 0, hi = (int)ARRAY_SIZE(sb_mig_kobj_map) - 1;

	while (lo <= hi) {
		int mid = lo + ((hi - lo) >> 1);
		u32 cur = sb_mig_kobj_map[mid].msgh_id;

		if (msgh_id == cur)
			return (int)sb_mig_kobj_map[mid].kobj_idx;
		if (msgh_id < cur)
			hi = mid - 1;
		else
			lo = mid + 1;
	}
	return -1;
}

int __macho_sandbox_check_mig_routine(unsigned int mig_id)
{
	struct macho_sandbox_state *st;
	unsigned int bit;
	int kobj_idx, err;

	if (sb_caller_exempt())
		return 0;

	rcu_read_lock();
	st = sb_signal_rcu(current->signal);
	if (!st || macho_sandbox_profile_op_is_baseline_allow(
			st->profile, MACHO_SB_OP_SYSCALL_MIG)) {
		rcu_read_unlock();
		return 0;
	}
	kobj_idx = sb_mig_msgh_id_to_kobj_idx(mig_id);
	bit = kobj_idx >= 0 ? (unsigned int)kobj_idx : MACHO_SB_MIG_UNMAPPED_BIT;
	if (likely(sb_try_syscall_bitmap_rcu(st, MACHO_SB_OP_SYSCALL_MIG,
					     SB_BM_MIG, bit,
					     MACHO_SB_MIG_BITS, &err))) {
		rcu_read_unlock();
		return err;
	}
	rcu_read_unlock();
	return sb_check_syscall_bitmap_slow(MACHO_SB_OP_SYSCALL_MIG,
					    SB_BM_MIG, bit,
					    MACHO_SB_MIG_BITS, kobj_idx);
}

int __macho_sandbox_check_fcntl(unsigned int darwin_cmd)
{
	struct macho_sandbox_eval_ctx ctx = {
		.fcntl_cmd = (u16)(darwin_cmd & 0xffffU),
		.has_fcntl_cmd = true,
	};

	return sb_eval_current_ctx(MACHO_SB_OP_SYSTEM_FCNTL, &ctx);
}

int macho_sandbox_check_mac_syscall(const char *policy_name, int operation)
{
	struct macho_sandbox_eval_ctx ctx = {};

	if (policy_name) {
		ctx.mac_policy = policy_name;
		ctx.mac_policy_len = strlen(policy_name);
		ctx.has_mac_policy = true;
	}
	if (operation >= 0 && operation <= 0xffff) {
		ctx.mac_syscall_nr = (u16)operation;
		ctx.has_mac_syscall_nr = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_SYSTEM_MAC_SYSCALL, &ctx);
}

int macho_sandbox_check_csops_read(unsigned int cs_op)
{
	unsigned int legacy_op;
	int err;

	if (sb_caller_exempt())
		return 0;

	err = macho_sandbox_check_op(MACHO_SB_OP_PROCESS_CODESIGNING);
	if (err)
		return err;

	switch (cs_op) {
	case 0: /* CS_OPS_STATUS */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_STATUS_GET;
		break;
	case 5: /* CS_OPS_CDHASH */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_CDHASH_GET;
		break;
	case 6: /* CS_OPS_PIDOFFSET */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_TEXT_OFFSET_GET;
		break;
	case 7: /* CS_OPS_ENTITLEMENTS_BLOB */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_ENTITLEMENTS_BLOB_GET;
		break;
	case 10: /* CS_OPS_BLOB */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_BLOB_GET;
		break;
	case 11: /* CS_OPS_IDENTITY */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_IDENTITY_GET;
		break;
	case 14: /* CS_OPS_TEAMID */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_TEAMID_GET;
		break;
	case 16: /* CS_OPS_DER_ENTITLEMENTS_BLOB */
		legacy_op = MACHO_SB_OP_PROCESS_LEGACY_CS_ENTITLEMENTS_DER_BLOB_GET;
		break;
	case 17: /* CS_OPS_VALIDATION_CATEGORY */
		return macho_sandbox_check_op(MACHO_SB_OP_PROCESS_INFO_CODESIGNATURE);
	default:
		return 0;
	}

	err = macho_sandbox_check_op(legacy_op);
	if (!err)
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_PROCESS_INFO_CODESIGNATURE);
}

int macho_sandbox_check_csops_clear_installer(bool target_self)
{
	int err;

	err = macho_sandbox_check_target(MACHO_SB_OP_PROCESS_LEGACY_CS_STATUS_SET,
					 target_self);
	if (!err)
		return 0;
	return macho_sandbox_check_op(MACHO_SB_OP_PROCESS_CODESIGNING);
}

int macho_sandbox_check_posix_ipc(unsigned int op, const char *name)
{
	struct macho_sandbox_eval_ctx ctx = {};

	if (!name)
		return -EINVAL;
	ctx.posix_name = name;
	ctx.posix_name_len = strlen(name);
	ctx.has_posix_name = true;
	if (op == MACHO_SB_OP_IPC_POSIX_SEM_CREATE) {
		const struct darwin_mm *dmm = darwin_mm(current->mm);
		u16 smask = MACHO_SB_TARGET_SELF | MACHO_SB_TARGET_PGRP |
			    MACHO_SB_TARGET_SAME_SANDBOX;

		if (dmm && READ_ONCE(dmm->macho) &&
		    READ_ONCE(dmm->platform_binary) == 1)
			smask |= MACHO_SB_TARGET_PLATFORM_BINARY;
		if (task_tgid_vnr(current) == 1)
			smask |= MACHO_SB_TARGET_INITPROC;
		ctx.sem_owner_mask = smask;
		ctx.has_sem_owner_mask = true;
	}
	return sb_eval_current_ctx(op, &ctx);
}

int macho_sandbox_check_mach_lookup(const char *name, bool local)
{
	struct macho_sandbox_eval_ctx ctx = {};

	if (!name)
		return -EINVAL;
	if (local) {
		ctx.local_name = name;
		ctx.local_name_len = strlen(name);
		ctx.has_local_name = true;
	} else {
		ctx.global_name = name;
		ctx.global_name_len = strlen(name);
		ctx.has_global_name = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_MACH_LOOKUP, &ctx);
}

int macho_sandbox_check_mach_register(const char *name, bool local)
{
	struct macho_sandbox_eval_ctx ctx = {};

	if (!name)
		return -EINVAL;
	if (local) {
		ctx.local_name = name;
		ctx.local_name_len = strlen(name);
		ctx.has_local_name = true;
	} else {
		ctx.global_name = name;
		ctx.global_name_len = strlen(name);
		ctx.has_global_name = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_MACH_REGISTER, &ctx);
}

int __macho_sandbox_check_sysctl(const char *name, bool write)
{
	struct macho_sandbox_eval_ctx ctx = {};
	int err;

	if (!name)
		return 0;
	ctx.sysctl_name = name;
	ctx.sysctl_name_len = strlen(name);
	ctx.has_sysctl_name = true;
	err = sb_eval_current_ctx(MACHO_SB_OP_SYSCTL_READ, &ctx);
	if (!err && write) {
		struct macho_sandbox_eval_ctx wctx = {
			.sysctl_name = name,
			.sysctl_name_len = ctx.sysctl_name_len,
			.has_sysctl_name = true,
		};

		err = sb_eval_current_ctx(MACHO_SB_OP_SYSCTL_WRITE, &wctx);
	}
	return err;
}

bool macho_sandbox_iokit_class_prop_allowed(const char * const *classes,
					    size_t class_count,
					    const char *key,
					    bool is_nvram_service)
{
	struct macho_sandbox_eval_ctx ctx = {
		.iokit_classes = classes,
		.iokit_class_count = class_count,
	};

	if (!key || sb_caller_exempt())
		return true;

	if (is_nvram_service && strncmp(key, "IO", 2) != 0 &&
	    strncmp(key, "AAPL,", 5) != 0) {
		ctx.nvram_var = key;
		ctx.nvram_var_len = strlen(key);
		ctx.has_nvram_var = true;
		return sb_eval_current_ctx(MACHO_SB_OP_NVRAM_GET, &ctx) == 0;
	}

	ctx.iokit_prop = key;
	ctx.iokit_prop_len = strlen(key);
	ctx.has_iokit_prop = true;
	return sb_eval_current_ctx(MACHO_SB_OP_IOKIT_GET_PROPERTIES, &ctx) == 0;
}

bool macho_sandbox_iokit_prop_allowed(const char *key, bool is_nvram_service)
{
	return macho_sandbox_iokit_class_prop_allowed(NULL, 0, key,
						      is_nvram_service);
}

int macho_sandbox_check_iokit_open_service(const char * const *service_classes,
					   size_t service_class_count,
					   const char * const *conn_classes,
					   size_t conn_class_count,
					   u32 uc_type)
{
	struct macho_sandbox_eval_ctx ctx = {
		.iokit_classes = service_classes,
		.iokit_class_count = service_class_count,
		.iokit_conn_classes = conn_classes ? conn_classes :
						     service_classes,
		.iokit_conn_class_count = conn_classes ? conn_class_count :
							 service_class_count,
	};

	if (uc_type <= 0xffffU) {
		ctx.iokit_uc_type = (u16)uc_type;
		ctx.has_iokit_uc_type = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_IOKIT_OPEN_SERVICE, &ctx);
}

int macho_sandbox_check_iokit_open_uc(const char * const *uc_classes,
				      size_t uc_class_count,
				      const char * const *conn_classes,
				      size_t conn_class_count)
{
	struct macho_sandbox_eval_ctx ctx = {
		.iokit_classes = uc_classes,
		.iokit_class_count = uc_class_count,
		.iokit_conn_classes = conn_classes ? conn_classes : uc_classes,
		.iokit_conn_class_count = conn_classes ? conn_class_count :
							 uc_class_count,
	};

	return sb_eval_current_ctx(MACHO_SB_OP_IOKIT_OPEN_USER_CLIENT, &ctx);
}

int macho_sandbox_check_iokit_set_prop(const char * const *classes,
				       size_t class_count,
				       const char * const *conn_classes,
				       size_t conn_class_count,
				       const char *key,
				       bool is_nvram_service)
{
	struct macho_sandbox_eval_ctx ctx = {
		.iokit_classes = classes,
		.iokit_class_count = class_count,
		.iokit_conn_classes = conn_classes ? conn_classes : classes,
		.iokit_conn_class_count = conn_classes ? conn_class_count :
							 class_count,
	};

	if (is_nvram_service && key) {
		if (!strcmp(key, "IONVRAM-DELETE-PROPERTY"))
			return sb_eval_current_ctx(MACHO_SB_OP_NVRAM_DELETE, &ctx);
		if (strncmp(key, "IO", 2) != 0 && strncmp(key, "AAPL,", 5) != 0) {
			ctx.nvram_var = key;
			ctx.nvram_var_len = strlen(key);
			ctx.has_nvram_var = true;
			return sb_eval_current_ctx(MACHO_SB_OP_NVRAM_SET, &ctx);
		}
	}

	if (key) {
		ctx.iokit_prop = key;
		ctx.iokit_prop_len = strlen(key);
		ctx.has_iokit_prop = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_IOKIT_SET_PROPERTIES, &ctx);
}

static u16 sb_linux_af_to_darwin(int family)
{
	switch (family) {
	case AF_UNIX:
		return 1U;
	case AF_INET:
		return 2U;
	case AF_INET6:
		return 30U;
	case AF_NETLINK:
		return 17U; /* DARWIN_AF_ROUTE */
	case AF_PACKET:
		return 18U; /* DARWIN_AF_LINK */
	case AF_VSOCK:
		return 40U;
	default:
		return (u16)(family & 0xffff);
	}
}

int __macho_sandbox_check_darwin_socket_create(int darwin_domain,
					       int darwin_type, int protocol)
{
	int stype = darwin_type & SOCK_TYPE_MASK;
	struct macho_sandbox_eval_ctx ctx = {
		.sock_domain = (u16)(darwin_domain & 0xffff),
		.has_sock_domain = true,
		.sock_type = (u16)(stype & 0xffff),
		.has_sock_type = true,
		.sock_proto = (u16)(protocol & 0xffff),
		.has_sock_proto = true,
	};

	if ((darwin_domain == 1 || darwin_domain == 2 || darwin_domain == 30) &&
	    (stype == SOCK_STREAM || stype == SOCK_DGRAM))
		return 0;
	return sb_eval_current_ctx(MACHO_SB_OP_SYSTEM_SOCKET, &ctx);
}

int __macho_sandbox_check_socket_create(int family, int type)
{
	int stype = type & SOCK_TYPE_MASK;

	if ((family == AF_UNIX || family == AF_INET || family == AF_INET6) &&
	    (stype == SOCK_STREAM || stype == SOCK_DGRAM))
		return 0;
	return __macho_sandbox_check_darwin_socket_create(
		sb_linux_af_to_darwin(family), stype, 0);
}

int __macho_sandbox_check_net_bind_unix(const struct path *dir,
					const struct qstr *leaf)
{
	struct macho_sandbox_eval_ctx ctx = {
		.sock_domain = 1U, /* DARWIN_AF_UNIX */
		.has_sock_domain = true,
	};
	int err;

	err = sb_eval_current_ctx(MACHO_SB_OP_NETWORK_BIND, &ctx);
	if (err)
		return err;
	return __macho_sandbox_check_entry(MACHO_SB_OP_FILE_WRITE_CREATE,
					   dir, leaf, S_IFSOCK);
}

int __macho_sandbox_check_net_outbound_unix(const struct path *peer_path)
{
	struct sb_vnode_aux aux = {
		.sock_domain = 1U, /* DARWIN_AF_UNIX */
		.has_sock_domain = true,
	};

	if (!peer_path || !peer_path->dentry || !peer_path->mnt) {
		struct macho_sandbox_eval_ctx ctx = {
			.sock_domain = 1U,
			.has_sock_domain = true,
		};

		return sb_eval_current_ctx(MACHO_SB_OP_NETWORK_OUTBOUND, &ctx);
	}
	return sb_check_current_vnode(MACHO_SB_OP_NETWORK_OUTBOUND, peer_path,
				      &aux, NULL);
}

int __macho_sandbox_check_net_outbound_ctrl(const char *ctrl_name)
{
	struct macho_sandbox_eval_ctx ctx = {
		.sock_domain = 32U, /* DARWIN_AF_SYSTEM */
		.has_sock_domain = true,
		.sock_type = SOCK_DGRAM,
		.has_sock_type = true,
		.sock_proto = 2U, /* SYSPROTO_CONTROL */
		.has_sock_proto = true,
	};

	if (ctrl_name) {
		ctx.control_name = ctrl_name;
		ctx.control_name_len = strlen(ctrl_name);
		ctx.has_control_name = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_NETWORK_OUTBOUND, &ctx);
}

#if IS_ENABLED(CONFIG_NET)
static bool sb_ipv4_is_local(struct net *net, __be32 addr, bool allow_any)
{
	if ((allow_any && addr == htonl(INADDR_ANY)) || ipv4_is_loopback(addr))
		return true;

#if IS_ENABLED(CONFIG_INET)
	{
		struct net_device *dev;
		bool local = false;

		rcu_read_lock();
		for_each_netdev_rcu(net, dev) {
			struct in_device *in_dev = __in_dev_get_rcu(dev);
			const struct in_ifaddr *ifa;

			if (!in_dev)
				continue;
			in_dev_for_each_ifa_rcu(ifa, in_dev) {
				if (ifa->ifa_local == addr) {
					local = true;
					break;
				}
			}
			if (local)
				break;
		}
		rcu_read_unlock();
		return local;
	}
#else
	return false;
#endif
}

static bool sb_ipv6_is_local(struct net *net, const struct in6_addr *addr,
			     bool allow_any)
{
	if ((allow_any && ipv6_addr_any(addr)) || ipv6_addr_loopback(addr))
		return true;
	if (ipv6_addr_v4mapped(addr))
		return sb_ipv4_is_local(net, addr->s6_addr32[3], allow_any);
#if IS_ENABLED(CONFIG_IPV6)
	return ipv6_chk_addr(net, addr, NULL, 0) != 0;
#else
	return false;
#endif
}

static u8 sb_sock_ep_proto(int fam, int sock_type)
{
	u8 p = (fam == AF_INET) ? MACHO_SB_EP_IPV4 :
	       (fam == AF_INET6) ? MACHO_SB_EP_IPV6 : 0U;

	if (sock_type == SOCK_STREAM)
		p |= MACHO_SB_EP_TCP;
	else if (sock_type == SOCK_DGRAM)
		p |= MACHO_SB_EP_UDP;
	return p;
}

static void sb_fill_sock_common(struct macho_sandbox_eval_ctx *ctx,
				struct socket *sock)
{
	int fam = sock->sk->sk_family;
	int stype = sock->type & SOCK_TYPE_MASK;

	ctx->sock_domain = sb_linux_af_to_darwin(fam);
	ctx->has_sock_domain = true;
	ctx->sock_type = (u16)stype;
	ctx->has_sock_type = true;
	ctx->sock_proto = (u16)READ_ONCE(sock->sk->sk_protocol);
	ctx->has_sock_proto = true;

#if IS_ENABLED(CONFIG_INET)
	if (fam == AF_INET || fam == AF_INET6) {
		struct inet_sock *inet = inet_sk(sock->sk);
		struct net *net = sock_net(sock->sk);
		bool is_local = false;

		if (fam == AF_INET)
			is_local = sb_ipv4_is_local(net,
						    READ_ONCE(inet->inet_rcv_saddr),
						    false);
#if IS_ENABLED(CONFIG_IPV6)
		else if (fam == AF_INET6)
			is_local = sb_ipv6_is_local(net, &sock->sk->sk_v6_rcv_saddr,
						    false);
#endif
		ctx->local_proto = sb_sock_ep_proto(fam, stype);
		ctx->local_is_localhost = is_local;
		ctx->local_port = READ_ONCE(inet->inet_num);
		ctx->has_local_ep = true;
	}
#endif
}

int __macho_sandbox_check_net_inbound(struct socket *sock)
{
	struct macho_sandbox_eval_ctx ctx = {};
	int fam;

	if (!sock || !sock->sk || sock->sk->sk_kern_sock || sb_caller_exempt())
		return 0;
	fam = sock->sk->sk_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;
	sb_fill_sock_common(&ctx, sock);
	return sb_eval_current_ctx(MACHO_SB_OP_NETWORK_INBOUND, &ctx);
}

int __macho_sandbox_check_net_bind_inet(struct socket *sock,
					const struct sockaddr *addr, int addrlen)
{
	struct macho_sandbox_eval_ctx ctx = {};
	struct net *net;
	int fam, sock_type;

	if (!sock || !sock->sk || sock->sk->sk_kern_sock || sb_caller_exempt())
		return 0;
	fam = sock->sk->sk_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;

	sb_fill_sock_common(&ctx, sock);
	net = sock_net(sock->sk);
	sock_type = sock->type & SOCK_TYPE_MASK;

	if (addr && fam == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in) &&
	    addr->sa_family == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;

		ctx.local_proto = sb_sock_ep_proto(fam, sock_type);
		ctx.local_is_localhost = sb_ipv4_is_local(net,
							  sin->sin_addr.s_addr,
							  false);
		ctx.local_port = ntohs(sin->sin_port);
		ctx.has_local_ep = true;
	} else if (addr && fam == AF_INET6 &&
		   addrlen >= (int)sizeof(struct sockaddr_in6) &&
		   addr->sa_family == AF_INET6) {
		const struct sockaddr_in6 *sin6 =
			(const struct sockaddr_in6 *)addr;

		ctx.local_proto = sb_sock_ep_proto(fam, sock_type);
		ctx.local_is_localhost = sb_ipv6_is_local(net, &sin6->sin6_addr,
							  false);
		ctx.local_port = ntohs(sin6->sin6_port);
		ctx.has_local_ep = true;
	}
	return sb_eval_current_ctx(MACHO_SB_OP_NETWORK_BIND, &ctx);
}

int __macho_sandbox_check_net_outbound_inet(struct socket *sock,
					    const struct sockaddr *addr,
					    int addrlen)
{
	struct macho_sandbox_eval_ctx ctx = {};
	struct net *net;
	int fam, sock_type;
	bool is_local = false;
	u16 rport = 0;

	if (!sock || !sock->sk || sock->sk->sk_kern_sock || !addr ||
	    sb_caller_exempt())
		return 0;

	fam = sock->sk->sk_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;

	sb_fill_sock_common(&ctx, sock);
	net = sock_net(sock->sk);
	sock_type = sock->type & SOCK_TYPE_MASK;

	if (fam == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in) &&
	    addr->sa_family == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;

		is_local = sb_ipv4_is_local(net, sin->sin_addr.s_addr, true);
		rport = ntohs(sin->sin_port);
	} else if (fam == AF_INET6 &&
		   addrlen >= (int)sizeof(struct sockaddr_in6) &&
		   addr->sa_family == AF_INET6) {
		const struct sockaddr_in6 *sin6 =
			(const struct sockaddr_in6 *)addr;

		is_local = sb_ipv6_is_local(net, &sin6->sin6_addr, true);
		rport = ntohs(sin6->sin6_port);
	}

	ctx.remote_proto = sb_sock_ep_proto(fam, sock_type);
	ctx.remote_is_localhost = is_local;
	ctx.remote_port = rport;
	ctx.has_remote_ep = true;

	if (is_local && (sock_type == SOCK_STREAM || sock_type == SOCK_DGRAM)) {
		ctx.has_remote_localhost = true;
		ctx.remote_proto_host = sock_type == SOCK_STREAM ?
			MACHO_SB_REMOTE_TCP_LOCALHOST :
			MACHO_SB_REMOTE_UDP_LOCALHOST;
	}

	return sb_eval_current_ctx(MACHO_SB_OP_NETWORK_OUTBOUND, &ctx);
}

int __macho_sandbox_check_sockopt(struct socket *sock, int level, int optname,
				  bool set)
{
	struct macho_sandbox_eval_ctx ctx = {};
	int fam;

	if (!sock || !sock->sk || sock->sk->sk_kern_sock || sb_caller_exempt())
		return 0;
	fam = sock->sk->sk_family;
	if (fam != AF_INET && fam != AF_INET6)
		return 0;
	sb_fill_sock_common(&ctx, sock);
	ctx.sockopt_level = (u16)(level & 0xffff);
	ctx.has_sockopt_level = true;
	ctx.sockopt_name = (u16)(optname & 0xffff);
	ctx.has_sockopt_name = true;
	return sb_eval_current_ctx(set ? MACHO_SB_OP_SOCKET_OPTION_SET :
					 MACHO_SB_OP_SOCKET_OPTION_GET, &ctx);
}
#else /* !CONFIG_NET */
int __macho_sandbox_check_net_inbound(struct socket *sock)
{
	return 0;
}

int __macho_sandbox_check_net_bind_inet(struct socket *sock,
					const struct sockaddr *addr, int addrlen)
{
	return 0;
}

int __macho_sandbox_check_net_outbound_inet(struct socket *sock,
					    const struct sockaddr *addr,
					    int addrlen)
{
	return 0;
}

int __macho_sandbox_check_sockopt(struct socket *sock, int level, int optname,
				  bool set)
{
	return 0;
}
#endif /* CONFIG_NET */

/* --- __mac_syscall("Sandbox", ...) implementations --- */

static int sb_copy_user_bounded(u64 ptr, char *buf, size_t cap)
{
	long len;

	if (!ptr)
		return -EINVAL;
	len = strncpy_from_user(buf, u64_to_user_ptr(ptr), cap);
	if (len < 0)
		return (int)len;
	if ((size_t)len == cap)
		return -ENAMETOOLONG;
	return (int)len;
}

static int sb_copy_optional_container(u64 container_ptr, u64 container_len,
				      char **out_cpath)
{
	char *cpath;
	long slen;

	*out_cpath = NULL;
	if (!container_ptr && !container_len)
		return 0;
	if (!container_ptr || container_len <= 1U)
		return -EINVAL;
	if (container_len > DARWIN_MAXPATHLEN)
		return -ENAMETOOLONG;

	slen = strnlen_user(u64_to_user_ptr(container_ptr), container_len);
	if (!slen)
		return -EFAULT;
	if (slen <= 1 || (u64)slen != container_len)
		return -EINVAL;

	cpath = kmalloc(container_len, GFP_KERNEL_ACCOUNT);
	if (!cpath)
		return -ENOMEM;
	if (copy_from_user(cpath, u64_to_user_ptr(container_ptr),
			   container_len)) {
		kfree(cpath);
		return -EFAULT;
	}
	if (cpath[container_len - 1U] != '\0' ||
	    strlen(cpath) != container_len - 1U || cpath[0] != '/') {
		kfree(cpath);
		return -EINVAL;
	}
	*out_cpath = cpath;
	return 0;
}

static int sb_attach_profile_state(struct macho_sandbox_profile *prof,
				   char *prof_name, char *cpath)
{
	struct macho_sb_grant_table *grants;
	struct macho_sandbox_state *st;
	struct darwin_proc *dp;

	guard(mutex)(&current->signal->cred_guard_mutex);
	dp = darwin_proc_ensure(current->signal);
	if (!dp)
		return -ENOMEM;
	if (rcu_dereference_protected(dp->sandbox,
			lockdep_is_held(&current->signal->cred_guard_mutex)))
		return -EPERM;

	grants = sb_grant_table_alloc();
	if (!grants)
		return -ENOMEM;
	st = kzalloc(sizeof(*st), GFP_KERNEL_ACCOUNT);
	if (!st) {
		sb_grant_table_put(grants);
		return -ENOMEM;
	}
	refcount_set(&st->refs, 1);
	spin_lock_init(&st->meta_lock);
	atomic64_set(&st->state_flags, 0);
	st->profile = prof;
	st->grants = grants;
	st->profile_name = prof_name;
	spin_lock(&dp->signal_lock);
	if (!cpath) {
		cpath = dp->pending_container_path;
		dp->pending_container_path = NULL;
	} else {
		kfree(dp->pending_container_path);
		dp->pending_container_path = NULL;
	}
	spin_unlock(&dp->signal_lock);
	st->container_path = cpath;
	rcu_assign_pointer(dp->sandbox, st);
	return 0;
}

static long sb_syscall_apply(const void __user *argument)
{
	struct {
		u64 rules_ptr;
		u64 rules_len;
		u64 container_ptr;
		u64 container_len;
	} req;
	void *blob __free(kvfree) = NULL;
	char *cpath = NULL;
	struct macho_sandbox_profile *prof;
	int err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (req.rules_len < 16U ||
	    req.rules_len > MACHO_SANDBOX_PROFILE_MAX_BYTES)
		return -EINVAL;

	err = sb_copy_optional_container(req.container_ptr, req.container_len,
					 &cpath);
	if (err)
		return err;

	blob = vmemdup_user(u64_to_user_ptr(req.rules_ptr), req.rules_len);
	if (IS_ERR(blob)) {
		err = PTR_ERR(blob);
		blob = NULL;
		kfree(cpath);
		return err;
	}

	prof = macho_sandbox_profile_parse(blob, req.rules_len, NULL);
	if (IS_ERR(prof)) {
		err = PTR_ERR(prof);
		kfree(cpath);
		if (err == -EOPNOTSUPP) {
			struct darwin_proc *dp;

			guard(mutex)(&current->signal->cred_guard_mutex);
			dp = darwin_proc(current->signal);
			if (dp && rcu_dereference_protected(dp->sandbox,
					lockdep_is_held(&current->signal->cred_guard_mutex)))
				return -EPERM;
		}
		return err;
	}

	err = sb_attach_profile_state(prof, NULL, cpath);
	if (err) {
		kfree(cpath);
		macho_sandbox_profile_put(prof);
	}
	return err;
}

static long sb_syscall_named(const void __user *argument, bool apply)
{
	struct {
		u64 name;
		u64 container;
		u64 path_length;
	} req = {};
	char name[256];
	char *cpath = NULL, *pname = NULL;
	struct macho_sandbox_profile *prof;
	long len;
	int err;

	if (copy_from_user(&req, argument, apply ? sizeof(req) : sizeof(req.name)))
		return -EFAULT;
	len = strncpy_from_user(name, u64_to_user_ptr(req.name), sizeof(name));
	if (len < 0)
		return len;
	if (!len)
		return -EINVAL;
	if (len == sizeof(name))
		return -ENAMETOOLONG;

	if (!apply) {
		if (macho_recovery_debug_sandbox_profiles())
			return 0;
		return macho_sandbox_builtin_profile_exists(name) ?
			0 : -EOPNOTSUPP;
	}

	err = sb_copy_optional_container(req.container, req.path_length, &cpath);
	if (err)
		return err;

	if (macho_recovery_debug_sandbox_profiles()) {
		kfree(cpath);
		return 0;
	}

	prof = macho_sandbox_profile_builtin(name);
	if (IS_ERR(prof)) {
		kfree(cpath);
		return PTR_ERR(prof);
	}
	pname = kstrdup(name, GFP_KERNEL_ACCOUNT);
	if (!pname) {
		kfree(cpath);
		macho_sandbox_profile_put(prof);
		return -ENOMEM;
	}

	err = sb_attach_profile_state(prof, pname, cpath);
	if (err) {
		kfree(pname);
		kfree(cpath);
		macho_sandbox_profile_put(prof);
	}
	return err;
}

/*
 * Resolve a live Mach-O target thread-group by (pid, check_ver ? pidversion : any),
 * returning an owned task_struct, mm_struct, and optional macho_sandbox_state ref.
 */
static int sb_resolve_target_proc(pid_t pid, bool check_ver, u64 req_ver,
				  bool check_user_ns,
				  struct task_struct **out_live,
				  struct mm_struct **out_mm,
				  struct macho_sandbox_state **out_st)
{
	struct task_struct *leader, *live = NULL;
	struct mm_struct *mm;
	struct macho_sandbox_state *st = NULL;
	const struct cred *cred = NULL;
	u32 cur_ver;

	if (pid <= 0)
		return -ESRCH;

	rcu_read_lock();
	leader = find_task_by_vpid(pid);
	if (leader && task_active_pid_ns(leader) == task_active_pid_ns(current))
		live = macho_get_live_thread(leader->group_leader);
	if (live) {
		if (check_user_ns)
			cred = get_cred(__task_cred(live));
		st = sb_signal_rcu(live->signal);
		if (st && !refcount_inc_not_zero(&st->refs))
			st = NULL;
	}
	rcu_read_unlock();

	if (!live)
		return -ESRCH;

	if (cred) {
		bool same_ns = (cred->user_ns == current_user_ns());

		put_cred(cred);
		if (!same_ns) {
			sb_state_put(st);
			put_task_struct(live);
			return -EPERM;
		}
	}

	mm = get_task_mm(live);
	if (!mm) {
		sb_state_put(st);
		put_task_struct(live);
		return -ESRCH;
	}

	cur_ver = darwin_mm_is_macho(mm) ? macho_mm_pidversion(mm) : 0U;
	if (check_ver && (!cur_ver || req_ver != cur_ver)) {
		mmput(mm);
		sb_state_put(st);
		put_task_struct(live);
		return -ESRCH;
	}

	if (out_live)
		*out_live = live;
	else
		put_task_struct(live);

	if (out_mm)
		*out_mm = mm;
	else
		mmput(mm);

	if (out_st)
		*out_st = st;
	else
		sb_state_put(st);
	return 0;
}

static long sb_syscall_container_path(const void __user *argument)
{
	struct {
		s64 pid;
		u64 version;
		u64 buffer;
		u64 capacity;
		u64 check_version;
	} q;
	struct task_struct *live = NULL;
	struct mm_struct *mm = NULL;
	struct macho_sandbox_state *st = NULL;
	char *cpath = NULL;
	size_t clen = 0;
	int err;

	if (copy_from_user(&q, argument, sizeof(q)))
		return -EFAULT;
	if (!q.buffer || !q.capacity || q.pid <= 0 || q.pid > INT_MAX ||
	    q.check_version > 1ULL || (!q.check_version && q.version))
		return -EINVAL;
	if (!access_ok(u64_to_user_ptr(q.buffer), q.capacity))
		return -EFAULT;

	if ((pid_t)q.pid != task_tgid_vnr(current)) {
		err = macho_sandbox_check_target(
			MACHO_SB_OP_PROCESS_INFO_SANDBOX_CONTAINER, false);
		if (err)
			return err;
	}

	err = sb_resolve_target_proc((pid_t)q.pid, true,
				     q.check_version ? q.version : 0ULL,
				     (pid_t)q.pid != task_tgid_vnr(current),
				     &live, &mm, &st);
	if (err && !q.check_version) {
		/* When check_version == 0, still require a live Mach-O version != 0. */
		u32 v = 0;

		err = sb_resolve_target_proc((pid_t)q.pid, false, 0,
					     (pid_t)q.pid != task_tgid_vnr(current),
					     &live, &mm, &st);
		if (!err) {
			v = darwin_mm_is_macho(mm) ? macho_mm_pidversion(mm) : 0U;
			if (!v)
				err = -ESRCH;
		}
	}
	if (err) {
		if (mm)
			mmput(mm);
		if (live)
			put_task_struct(live);
		sb_state_put(st);
		return err;
	}

	if (st) {
		spin_lock(&st->meta_lock);
		if (st->container_path) {
			clen = strlen(st->container_path) + 1U;
			if (clen <= q.capacity)
				cpath = kstrdup(st->container_path, GFP_ATOMIC);
		}
		spin_unlock(&st->meta_lock);
	}
	if (!clen && live) {
		struct darwin_proc *dp = darwin_proc(live->signal);

		if (dp) {
			spin_lock(&dp->signal_lock);
			if (dp->pending_container_path) {
				clen = strlen(dp->pending_container_path) + 1U;
				if (clen <= q.capacity)
					cpath = kstrdup(dp->pending_container_path,
							GFP_ATOMIC);
			}
			spin_unlock(&dp->signal_lock);
		}
	}

	mmput(mm);
	put_task_struct(live);
	sb_state_put(st);

	if (!clen)
		return -EOPNOTSUPP;
	if (clen > q.capacity)
		return -ERANGE;
	if (!cpath)
		return -ENOMEM;

	err = copy_to_user(u64_to_user_ptr(q.buffer), cpath, clen) ? -EFAULT : 0;
	kfree(cpath);
	return err;
}

static long sb_syscall_proc_get_info(const void __user *argument)
{
	struct {
		u64 which;
		u64 pid;
		u64 pidversion;
		u64 buf_ptr;
		u64 buflen_inout_ptr;
	} req;
	u64 __user *len_uptr;
	u64 cap = 0;
	struct macho_sandbox_state *st = NULL;
	char *val = NULL;
	size_t req_len = 0;
	int err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.buflen_inout_ptr)
		return -EFAULT;
	if (req.which > 1ULL || !req.pid || req.pid > INT_MAX)
		return req.which > 1ULL ? -EINVAL : -ESRCH;

	len_uptr = (u64 __user *)u64_to_user_ptr(req.buflen_inout_ptr);
	if (get_user(cap, len_uptr))
		return -EFAULT;

	err = sb_resolve_target_proc((pid_t)req.pid, true, req.pidversion,
				     false, NULL, NULL, &st);
	if (err)
		return err;

	if (st) {
		spin_lock(&st->meta_lock);
		if (req.which == 0ULL && st->profile_name && st->profile_name[0]) {
			req_len = strlen(st->profile_name) + 1U;
			val = kstrdup(st->profile_name, GFP_ATOMIC);
		} else if (req.which == 1ULL && st->container_path &&
			   st->container_path[0]) {
			req_len = strlen(st->container_path) + 1U;
			val = kstrdup(st->container_path, GFP_ATOMIC);
		}
		spin_unlock(&st->meta_lock);
	}
	sb_state_put(st);

	if (!req_len) {
		if (req.buf_ptr && cap > 0 &&
		    put_user('\0', (char __user *)u64_to_user_ptr(req.buf_ptr)))
			return -EFAULT;
		return put_user(0ULL, len_uptr);
	}
	if (!val)
		return -ENOMEM;

	if (!req.buf_ptr) {
		kfree(val);
		return put_user((u64)req_len, len_uptr);
	}
	if (cap < req_len) {
		kfree(val);
		if (put_user((u64)req_len, len_uptr))
			return -EFAULT;
		return -ERANGE;
	}
	if (copy_to_user(u64_to_user_ptr(req.buf_ptr), val, req_len) ||
	    put_user((u64)req_len, len_uptr)) {
		kfree(val);
		return -EFAULT;
	}
	kfree(val);
	return 0;
}

static struct macho_sb_ref_table *sb_ensure_ref_table(void)
{
	struct darwin_proc *dp;
	struct macho_sb_ref_table *rt;

	guard(mutex)(&current->signal->cred_guard_mutex);
	dp = darwin_proc_ensure(current->signal);
	if (!dp)
		return NULL;
	if (dp->sandbox_refs)
		return dp->sandbox_refs;
	rt = kvzalloc(sizeof(*rt), GFP_KERNEL_ACCOUNT);
	if (!rt)
		return NULL;
	mutex_init(&rt->lock);
	dp->sandbox_refs = rt;
	return rt;
}

static long sb_syscall_ref_retain(const void __user *argument)
{
	struct {
		u64 pid;
		u64 pidversion;
		u64 ref_out_ptr;
	} req;
	struct task_struct *live = NULL;
	struct mm_struct *mm = NULL;
	struct macho_sandbox_state *st = NULL;
	struct path root = {};
	bool has_root = false;
	struct macho_sb_ref_table *rt;
	const struct darwin_mm *dmm;
	int slot = -1, err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.ref_out_ptr)
		return -EINVAL;
	if (!req.pid || req.pid > INT_MAX)
		return -ESRCH;

	err = sb_resolve_target_proc((pid_t)req.pid, true, req.pidversion,
				     false, &live, &mm, &st);
	if (err)
		return err;

	task_lock(live);
	if (live->fs) {
		darwin_get_policy_root(live->fs, &root);
		has_root = true;
	}
	task_unlock(live);
	if (!has_root) {
		mmput(mm);
		put_task_struct(live);
		sb_state_put(st);
		return -ESRCH;
	}

	rt = sb_ensure_ref_table();
	if (!rt) {
		path_put(&root);
		mmput(mm);
		put_task_struct(live);
		sb_state_put(st);
		return -ENOMEM;
	}

	dmm = darwin_mm(mm);
	mutex_lock(&rt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_REFS; i++) {
		if (!rt->entries[i].used) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		mutex_unlock(&rt->lock);
		path_put(&root);
		mmput(mm);
		put_task_struct(live);
		sb_state_put(st);
		return -ENOSPC;
	}

	rt->entries[slot] = (struct macho_sb_ref_entry){
		.used = true,
		.st = st,
		.tgid_pid = get_pid(task_tgid(live)),
		.policy_root = root,
		.subject_restricted = (dmm && READ_ONCE(dmm->macho)) ?
				      READ_ONCE(dmm->cs_restricted) : 0,
		.subject_platform_binary = (dmm && READ_ONCE(dmm->macho)) ?
					   READ_ONCE(dmm->platform_binary) : 0,
		.subject_is_initproc = (task_tgid_vnr(live) == 1),
	};
	mutex_unlock(&rt->lock);

	mmput(mm);
	put_task_struct(live);

	if (put_user((u64)slot, (u64 __user *)u64_to_user_ptr(req.ref_out_ptr))) {
		mutex_lock(&rt->lock);
		sb_ref_entry_clear(&rt->entries[slot]);
		mutex_unlock(&rt->lock);
		return -EFAULT;
	}
	return 0;
}

static long sb_syscall_ref_release(const void __user *argument)
{
	u64 ref_id;
	struct darwin_proc *dp;
	struct macho_sb_ref_table *rt = NULL;

	if (copy_from_user(&ref_id, argument, sizeof(ref_id)))
		return -EFAULT;
	if (ref_id >= MACHO_SB_MAX_REFS)
		return -EINVAL;

	guard(mutex)(&current->signal->cred_guard_mutex);
	dp = darwin_proc(current->signal);
	if (dp)
		rt = dp->sandbox_refs;
	if (!rt)
		return -EINVAL;

	mutex_lock(&rt->lock);
	if (!rt->entries[ref_id].used) {
		mutex_unlock(&rt->lock);
		return -EINVAL;
	}
	sb_ref_entry_clear(&rt->entries[ref_id]);
	mutex_unlock(&rt->lock);
	return 0;
}

static long sb_syscall_init_from_pid(const void __user *argument)
{
	s64 pid;
	struct macho_sandbox_state *src_st = NULL, *new_st;
	struct macho_sb_grant_table *grants;
	char *pname = NULL, *cpath = NULL;
	struct darwin_proc *dp;
	int err;

	if (copy_from_user(&pid, argument, sizeof(pid)))
		return -EFAULT;
	if (pid <= 0 || pid > INT_MAX)
		return -ESRCH;

	err = sb_resolve_target_proc((pid_t)pid, false, 0, true,
				     NULL, NULL, &src_st);
	if (err)
		return err;
	if (!src_st)
		return 0;

	spin_lock(&src_st->meta_lock);
	if (src_st->profile_name)
		pname = kstrdup(src_st->profile_name, GFP_ATOMIC);
	if (src_st->container_path)
		cpath = kstrdup(src_st->container_path, GFP_ATOMIC);
	spin_unlock(&src_st->meta_lock);

	grants = sb_grant_table_alloc();
	if (!grants) {
		kfree(pname);
		kfree(cpath);
		sb_state_put(src_st);
		return -ENOMEM;
	}
	new_st = kzalloc(sizeof(*new_st), GFP_KERNEL_ACCOUNT);
	if (!new_st) {
		sb_grant_table_put(grants);
		kfree(pname);
		kfree(cpath);
		sb_state_put(src_st);
		return -ENOMEM;
	}
	refcount_set(&new_st->refs, 1);
	spin_lock_init(&new_st->meta_lock);
	atomic64_set(&new_st->state_flags, atomic64_read(&src_st->state_flags));
	macho_sandbox_profile_get(src_st->profile);
	new_st->profile = src_st->profile;
	new_st->grants = grants;
	new_st->profile_name = pname;
	new_st->container_path = cpath;
	sb_state_put(src_st);

	guard(mutex)(&current->signal->cred_guard_mutex);
	dp = darwin_proc_ensure(current->signal);
	if (!dp) {
		sb_state_put(new_st);
		return -ENOMEM;
	}
	if (rcu_dereference_protected(dp->sandbox,
			lockdep_is_held(&current->signal->cred_guard_mutex))) {
		sb_state_put(new_st);
		return -EPERM;
	}
	rcu_assign_pointer(dp->sandbox, new_st);
	return 0;
}

static bool sb_user_spelling_canonical(const char *user_str,
				       const struct path *resolved,
				       const struct path *fs_root)
{
	char *buf __free(kfree) = NULL;
	char *canon;
	const char *log_cand;
	size_t ulen;

	if (!user_str || user_str[0] != '/')
		return false;
	ulen = strlen(user_str);
	if (ulen > 1U && user_str[ulen - 1U] == '/')
		return false;

	buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	if (!buf)
		return false;
	canon = d_path(resolved, buf, DARWIN_MAXPATHLEN);
	if (IS_ERR(canon))
		return false;
	if (!strcmp(user_str, canon))
		return true;

	if (sb_subject_in_init_mnt_ns(current)) {
		log_cand = sb_data_volume_logical_candidate(canon);
		if (log_cand && !strcmp(user_str, log_cand) &&
		    sb_verify_vnode_alias(fs_root, log_cand, resolved))
			return true;
	}
	return false;
}

static long sb_syscall_check(const void __user *argument, bool *handled)
{
	struct {
		u64 result;
		s64 pid;
		u64 operation;
		u64 filter;
		u64 value;
		u64 flags;
	} q;
	u64 __user *verdict_out;
	u64 subj_mode;
	struct task_struct *subj_leader = NULL, *subj_live = NULL;
	struct mm_struct *subj_mm = NULL;
	struct path subj_root = {};
	bool has_subj_root = false;
	struct macho_sandbox_state *subj_st = NULL;
	int ref_restricted = 0, ref_plat_bin = 0;
	bool ref_initproc = false, using_ref = false;
	char op_name[MACHO_SANDBOX_OP_NAME_MAX] = "";
	char *kstr __free(kfree) = NULL;
	char *norm_str __free(kfree) = NULL;
	int op_id, status;
	long ret = 0;

	if (copy_from_user(&q, argument, sizeof(q)))
		return -EFAULT;

	if (q.pid == 1 && q.flags == DARWIN_ROOTLESS_QUERY_FLAGS &&
	    (q.filter == DARWIN_ROOTLESS_FILTER_PATH ||
	     q.filter == DARWIN_ROOTLESS_FILTER_FD)) {
		*handled = false;
		return 0;
	}

	if (!q.result)
		return -EINVAL;
	verdict_out = (u64 __user *)u64_to_user_ptr(q.result);
	subj_mode = q.flags & DARWIN_SB_FLAG_SUBJECT_MODE;

	if (subj_mode == DARWIN_SB_FLAG_SUBJECT_MODE) {
		/* sandbox_check_by_reference: word[6] is caller's ref handle. */
		u64 ref_id;
		struct darwin_proc *dp;
		struct macho_sb_ref_table *rt = NULL;

		if (copy_from_user(&ref_id,
				   (const u8 __user *)argument + sizeof(q),
				   sizeof(ref_id)))
			return -EFAULT;
		if (ref_id >= MACHO_SB_MAX_REFS)
			return -EINVAL;

		scoped_guard(mutex, &current->signal->cred_guard_mutex) {
			dp = darwin_proc(current->signal);
			if (dp)
				rt = dp->sandbox_refs;
		}
		if (!rt)
			return -EINVAL;

		mutex_lock(&rt->lock);
		if (!rt->entries[ref_id].used) {
			mutex_unlock(&rt->lock);
			return -EINVAL;
		}
		subj_st = rt->entries[ref_id].st;
		if (subj_st && !refcount_inc_not_zero(&subj_st->refs))
			subj_st = NULL;
		subj_root = rt->entries[ref_id].policy_root;
		path_get(&subj_root);
		has_subj_root = true;
		ref_restricted = rt->entries[ref_id].subject_restricted;
		ref_plat_bin = rt->entries[ref_id].subject_platform_binary;
		ref_initproc = rt->entries[ref_id].subject_is_initproc;
		if (rt->entries[ref_id].tgid_pid) {
			rcu_read_lock();
			subj_leader = pid_task(rt->entries[ref_id].tgid_pid,
					       PIDTYPE_TGID);
			if (subj_leader)
				subj_live = macho_get_live_thread(
					subj_leader->group_leader);
			rcu_read_unlock();
			if (subj_live)
				subj_mm = get_task_mm(subj_live);
		}
		mutex_unlock(&rt->lock);
		using_ref = true;
	} else {
		if (q.pid <= 0 || q.pid > INT_MAX)
			return -ESRCH;

		rcu_read_lock();
		subj_leader = find_task_by_vpid((pid_t)q.pid);
		if (subj_leader)
			subj_live = macho_get_live_thread(subj_leader->group_leader);
		if (subj_live) {
			subj_st = sb_signal_rcu(subj_live->signal);
			if (subj_st && !refcount_inc_not_zero(&subj_st->refs))
				subj_st = NULL;
		}
		rcu_read_unlock();

		if (!subj_live)
			return -ESRCH;

		subj_mm = get_task_mm(subj_live);
		if (!subj_mm) {
			ret = -ESRCH;
			goto out;
		}
		task_lock(subj_live);
		if (subj_live->fs) {
			darwin_get_policy_root(subj_live->fs, &subj_root);
			has_subj_root = true;
		}
		task_unlock(subj_live);
		if (!has_subj_root) {
			ret = -ESRCH;
			goto out;
		}

		if (subj_mode == DARWIN_SB_FLAG_AUDIT_TOKEN) {
			u64 req_ver;
			u32 cur_ver = macho_mm_pidversion(subj_mm);

			if (copy_from_user(&req_ver,
					   (const u8 __user *)argument + sizeof(q),
					   sizeof(req_ver))) {
				ret = -EFAULT;
				goto out;
			}
			if (!cur_ver || req_ver != cur_ver) {
				ret = put_user(3ULL, verdict_out);
				goto out;
			}
		}
	}

	/* Populate optional extra output words when requested by extended wrappers. */
	if (q.flags & DARWIN_SB_FLAG_USER_INTENT_OUT) {
		u64 out_ptr = 0;

		if (copy_from_user(&out_ptr,
				   (const u8 __user *)argument + 9 * sizeof(u64),
				   sizeof(out_ptr))) {
			ret = -EFAULT;
			goto out;
		}
		if (out_ptr && put_user(0ULL, (u64 __user *)u64_to_user_ptr(out_ptr))) {
			ret = -EFAULT;
			goto out;
		}
	}
	if (q.flags & DARWIN_SB_FLAG_APPROVAL_OUT) {
		u64 approval[2] = {};

		if (copy_from_user(approval,
				   (const u8 __user *)argument + 8 * sizeof(u64),
				   sizeof(approval))) {
			ret = -EFAULT;
			goto out;
		}
		if (approval[1]) {
			u64 __user *len_out = u64_to_user_ptr(approval[1]);
			u64 cap = 0;

			if (get_user(cap, len_out)) {
				ret = -EFAULT;
				goto out;
			}
			if (approval[0] && cap &&
			    put_user('\0', (char __user *)u64_to_user_ptr(approval[0]))) {
				ret = -EFAULT;
				goto out;
			}
			if (put_user(0ULL, len_out)) {
				ret = -EFAULT;
				goto out;
			}
		}
	}
	if (q.flags & DARWIN_SB_FLAG_RELATED_OUT) {
		u64 out_ptr = 0;

		if (copy_from_user(&out_ptr,
				   (const u8 __user *)argument + 13 * sizeof(u64),
				   sizeof(out_ptr))) {
			ret = -EFAULT;
			goto out;
		}
		if (out_ptr && put_user(1ULL, (u64 __user *)u64_to_user_ptr(out_ptr))) {
			ret = -EFAULT;
			goto out;
		}
	}

	if (!q.operation) {
		ret = put_user(subj_st ? 1ULL : 0ULL, verdict_out);
		goto out;
	}

	status = sb_copy_user_bounded(q.operation, op_name, sizeof(op_name));
	if (status < 0) {
		ret = status;
		goto out;
	}
	if (!status) {
		ret = -EINVAL;
		goto out;
	}
	if (!macho_sandbox_file_read_strict) {
		ret = put_user(0ULL, verdict_out);
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_NONE &&
	    !strncmp(op_name, "forbidden-", 10)) {
		ret = put_user(subj_st ? 1ULL : 0ULL, verdict_out);
		goto out;
	}

	op_id = macho_sandbox_op_by_name(op_name);
	if (op_id < 0) {
		ret = -EINVAL;
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_CONTROL_NAME) {
		ret = -EINVAL;
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_PATH) {
		struct path resolved = {};
		unsigned int lflags = (q.flags & DARWIN_SB_FLAG_NOFOLLOW) ?
				      0U : LOOKUP_FOLLOW;
		int lerr;

		kstr = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!kstr) {
			ret = -ENOMEM;
			goto out;
		}
		lerr = sb_copy_user_bounded(q.value, kstr, DARWIN_MAXPATHLEN);
		if (lerr < 0) {
			ret = lerr;
			goto out;
		}
		if (!lerr) {
			lerr = -ENOENT;
			goto path_verdict;
		}
		lerr = user_path_at(AT_FDCWD, u64_to_user_ptr(q.value),
				    lflags, &resolved);
	path_verdict:
		if (lerr == -ENOENT) {
			ret = put_user(2ULL, verdict_out);
			goto out;
		}
		if (lerr == -EPERM) {
			ret = put_user(1ULL, verdict_out);
			goto out;
		}
		if (lerr) {
			ret = lerr;
			goto out;
		}

		if (q.flags & DARWIN_SB_FLAG_CANONICAL) {
			struct path cur_root;
			bool ok;

			get_fs_root(current->fs, &cur_root);
			ok = sb_user_spelling_canonical(kstr, &resolved,
							&cur_root);
			path_put(&cur_root);
			if (!ok) {
				path_put(&resolved);
				ret = put_user(1ULL, verdict_out);
				goto out;
			}
		}

		if (!subj_st) {
			path_put(&resolved);
			ret = put_user(0ULL, verdict_out);
			goto out;
		}

		status = sb_eval_vnode_for_state(subj_st, subj_live,
						 subj_mm, &subj_root,
						 (unsigned int)op_id,
						 &resolved, NULL);
		path_put(&resolved);
		if (status < 0) {
			ret = status;
			goto out;
		}
		ret = put_user(status ? 0ULL : 1ULL, verdict_out);
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_DESCRIPTOR) {
		if (q.value > INT_MAX) {
			ret = -EBADF;
			goto out;
		}
		CLASS(fd_raw, f)((int)q.value);
		if (fd_empty(f)) {
			ret = -EBADF;
			goto out;
		}
		if (!subj_st) {
			ret = put_user(0ULL, verdict_out);
			goto out;
		}
		status = sb_eval_vnode_for_state(subj_st, subj_live,
						 subj_mm, &subj_root,
						 (unsigned int)op_id,
						 &fd_file(f)->f_path, NULL);
		if (status < 0) {
			ret = status;
			goto out;
		}
		ret = put_user(status ? 0ULL : 1ULL, verdict_out);
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_UNIX_SYSCALL) {
		u64 tail[14];
		struct task_struct *t;
		bool seccomp_active = false;

		if (op_id != MACHO_SB_OP_SYSCALL_UNIX) {
			ret = -EINVAL;
			goto out;
		}
		if (copy_from_user(tail,
				   (const u8 __user *)argument + sizeof(q),
				   sizeof(tail))) {
			ret = -EFAULT;
			goto out;
		}
		if (q.value >= MACHO_SB_UNIX_SYSCALL_BITS ||
		    (q.flags & ~(DARWIN_SB_FLAG_SUBJECT_MODE |
				 DARWIN_SB_FLAG_ATTRIBUTION | 0x7fULL)) ||
		    (subj_mm && !macho_mm_pidversion(subj_mm))) {
			ret = -EOPNOTSUPP;
			goto out;
		}
		if (!subj_mode && !(q.flags & DARWIN_SB_FLAG_ATTRIBUTION) &&
		    memchr_inv(tail, 0, sizeof(tail))) {
			ret = -EOPNOTSUPP;
			goto out;
		}
		if (subj_live) {
			rcu_read_lock();
			for_each_thread(subj_live, t) {
				if (seccomp_mode(&t->seccomp) != SECCOMP_MODE_DISABLED ||
				    test_task_syscall_work(t, SYSCALL_USER_DISPATCH)) {
					seccomp_active = true;
					break;
				}
			}
			rcu_read_unlock();
		}
		if (seccomp_active) {
			ret = -EOPNOTSUPP;
			goto out;
		}
		if (!subj_st) {
			ret = put_user(0ULL, verdict_out);
			goto out;
		}
		{
			struct macho_sb_ext_runtime rt = { .grants = subj_st->grants };
			struct macho_sandbox_eval_ctx ctx = {
				.unix_syscall = (u16)q.value,
				.has_unix_syscall = true,
				.has_extension = sb_has_extension_cb,
				.has_extension_ancestor = sb_has_extension_ancestor_cb,
				.ext_priv = &rt,
			};

			if (subj_mm) {
				sb_fill_subject_mm(&ctx, subj_live, subj_mm, subj_st);
			} else if (using_ref) {
				ctx.subject_restricted = ref_restricted;
				ctx.subject_platform_binary = ref_plat_bin;
				ctx.subject_is_initproc = ref_initproc;
				ctx.subject_sandboxed = true;
				ctx.state_flags = (u64)atomic64_read(&subj_st->state_flags);
			}
			status = macho_sandbox_profile_eval_status(subj_st->profile,
								   (unsigned int)op_id,
								   &ctx);
		}
		if (status < 0) {
			ret = status;
			goto out;
		}
		ret = put_user(status ? 0ULL : 1ULL, verdict_out);
		goto out;
	}

	if (q.filter == DARWIN_SB_FILT_PROCESS_TARGET) {
		u64 tgt_pair[2];
		struct task_struct *tgt_leader = NULL, *tgt_live = NULL;
		struct mm_struct *tgt_mm = NULL;
		u32 tgt_cur_ver = 0;

		if (!(q.flags & DARWIN_SB_FLAG_TARGET_TOKEN)) {
			if (op_id == MACHO_SB_OP_SIGNAL) {
				/* Public SIGNAL_NUMBER query without target audit token. */
				if (!subj_st) {
					ret = put_user(0ULL, verdict_out);
					goto out;
				}
				status = macho_sandbox_profile_eval_status(
					subj_st->profile, (unsigned int)op_id, NULL);
				ret = put_user(status > 0 ? 0ULL : 1ULL, verdict_out);
				goto out;
			}
			ret = -ESRCH;
			goto out;
		}
		if (copy_from_user(tgt_pair,
				   (const u8 __user *)argument + 14 * sizeof(u64),
				   sizeof(tgt_pair))) {
			ret = -EFAULT;
			goto out;
		}
		if (tgt_pair[0] == 0 || tgt_pair[0] > INT_MAX) {
			ret = put_user(3ULL, verdict_out);
			goto out;
		}
		rcu_read_lock();
		tgt_leader = find_task_by_vpid((pid_t)tgt_pair[0]);
		if (tgt_leader)
			tgt_live = macho_get_live_thread(tgt_leader->group_leader);
		rcu_read_unlock();
		if (!tgt_live) {
			ret = put_user(3ULL, verdict_out);
			goto out;
		}
		tgt_mm = get_task_mm(tgt_live);
		if (tgt_mm)
			tgt_cur_ver = macho_mm_pidversion(tgt_mm);

		if (!tgt_cur_ver || tgt_pair[1] != tgt_cur_ver) {
			if (tgt_mm)
				mmput(tgt_mm);
			put_task_struct(tgt_live);
			ret = put_user(3ULL, verdict_out);
			goto out;
		}
		if (!subj_st) {
			if (tgt_mm)
				mmput(tgt_mm);
			put_task_struct(tgt_live);
			ret = put_user(0ULL, verdict_out);
			goto out;
		}
		{
			struct macho_sb_ext_runtime rt = { .grants = subj_st->grants };
			struct macho_sandbox_eval_ctx ctx = {
				.target_mm = tgt_mm,
				.has_extension = sb_has_extension_cb,
				.has_extension_ancestor = sb_has_extension_ancestor_cb,
				.ext_priv = &rt,
			};

			if (subj_mm) {
				sb_fill_subject_mm(&ctx, subj_live, subj_mm, subj_st);
			} else if (using_ref) {
				ctx.subject_restricted = ref_restricted;
				ctx.subject_platform_binary = ref_plat_bin;
				ctx.subject_is_initproc = ref_initproc;
				ctx.subject_sandboxed = true;
				ctx.state_flags = (u64)atomic64_read(&subj_st->state_flags);
			}
			if (subj_live) {
				rcu_read_lock();
				sb_fill_target_task_rcu(&ctx, subj_live, subj_st,
							tgt_live);
				rcu_read_unlock();
			} else {
				const struct darwin_mm *tdmm = darwin_mm(tgt_mm);
				u16 tmask = MACHO_SB_TARGET_OTHERS;

				if (task_tgid_vnr(tgt_live) == 1)
					tmask |= MACHO_SB_TARGET_INITPROC;
				if (tdmm && READ_ONCE(tdmm->macho)) {
					ctx.target_restricted =
						READ_ONCE(tdmm->cs_restricted);
					ctx.target_platform_binary =
						READ_ONCE(tdmm->platform_binary);
					if (ctx.target_platform_binary == 1)
						tmask |= MACHO_SB_TARGET_PLATFORM_BINARY;
				}
				rcu_read_lock();
				ctx.target_sandboxed = tgt_live->signal &&
					sb_signal_rcu(tgt_live->signal) != NULL;
				rcu_read_unlock();
				ctx.target_is_initproc =
					(tmask & MACHO_SB_TARGET_INITPROC) != 0;
				ctx.has_target_attrs = true;
				ctx.target_mask = tmask;
				ctx.has_target_mask = true;
			}
			status = macho_sandbox_profile_eval_status(subj_st->profile,
								   (unsigned int)op_id,
								   &ctx);
		}
		if (tgt_mm)
			mmput(tgt_mm);
		put_task_struct(tgt_live);
		if (status < 0) {
			ret = status;
			goto out;
		}
		ret = put_user(status ? 0ULL : 1ULL, verdict_out);
		goto out;
	}

	{
		struct macho_sb_ext_runtime rt = {
			.grants = subj_st ? subj_st->grants : NULL,
		};
		struct macho_sandbox_eval_ctx ctx = {
			.has_extension = sb_has_extension_cb,
			.has_extension_ancestor = sb_has_extension_ancestor_cb,
			.ext_priv = &rt,
		};
		const char *single_iokit_cls = NULL;
		size_t slen = 0;

		switch (q.filter) {
		case DARWIN_SB_FILT_NONE:
			break;
		case DARWIN_SB_FILT_POSIX_NAME:
		case DARWIN_SB_FILT_GLOBAL_NAME:
		case DARWIN_SB_FILT_LOCAL_NAME:
		case DARWIN_SB_FILT_IOKIT_CONNECTION:
		case DARWIN_SB_FILT_AE_DEST:
		case DARWIN_SB_FILT_AUTH_RIGHT:
		case DARWIN_SB_FILT_PREF_DOMAIN:
		case DARWIN_SB_FILT_KEXT_BUNDLE_ID:
		case DARWIN_SB_FILT_INFO_TYPE:
		case DARWIN_SB_FILT_SYSCTL_NAME:
		case DARWIN_SB_FILT_NVRAM_VAR:
		case DARWIN_SB_FILT_XPC_NAME:
		case DARWIN_SB_FILT_STORAGE_CLASS:
			kstr = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
			if (!kstr) {
				ret = -ENOMEM;
				goto out;
			}
			status = sb_copy_user_bounded(q.value, kstr,
						      DARWIN_MAXPATHLEN);
			if (status < 0) {
				ret = status;
				goto out;
			}
			slen = (size_t)status;
			if (q.filter == DARWIN_SB_FILT_POSIX_NAME) {
				if (!slen) {
					ret = -EINVAL;
					goto out;
				}
				ctx.posix_name = kstr;
				ctx.posix_name_len = slen;
				ctx.has_posix_name = true;
			} else if (q.filter == DARWIN_SB_FILT_GLOBAL_NAME) {
				ctx.global_name = kstr;
				ctx.global_name_len = slen;
				ctx.has_global_name = true;
			} else if (q.filter == DARWIN_SB_FILT_LOCAL_NAME) {
				ctx.local_name = kstr;
				ctx.local_name_len = slen;
				ctx.has_local_name = true;
			} else if (q.filter == DARWIN_SB_FILT_IOKIT_CONNECTION) {
				single_iokit_cls = kstr;
				ctx.iokit_classes = &single_iokit_cls;
				ctx.iokit_class_count = 1U;
				ctx.iokit_conn_classes = &single_iokit_cls;
				ctx.iokit_conn_class_count = 1U;
			} else if (q.filter == DARWIN_SB_FILT_AE_DEST) {
				ctx.ae_dest = kstr;
				ctx.ae_dest_len = slen;
				ctx.has_ae_dest = true;
			} else if (q.filter == DARWIN_SB_FILT_XPC_NAME) {
				ctx.xpc_name = kstr;
				ctx.xpc_name_len = slen;
				ctx.has_xpc_name = true;
				ctx.global_name = kstr;
				ctx.global_name_len = slen;
				ctx.has_global_name = true;
			} else if (q.filter == DARWIN_SB_FILT_AUTH_RIGHT) {
				if (op_id != MACHO_SB_OP_AUTH_RIGHT_OBTAIN) {
					ret = -EINVAL;
					goto out;
				}
				ctx.right_name = kstr;
				ctx.right_name_len = slen;
				ctx.has_right_name = true;
			} else if (q.filter == DARWIN_SB_FILT_PREF_DOMAIN) {
				size_t nlen = 0;

				status = sb_normalize_alloc(kstr, slen,
							    &norm_str, &nlen);
				if (status) {
					ret = status;
					goto out;
				}
				ctx.pref_domain = norm_str;
				ctx.pref_domain_len = nlen;
				ctx.has_pref_domain = true;
			} else if (q.filter == DARWIN_SB_FILT_KEXT_BUNDLE_ID) {
				ctx.kext_bundle_id = kstr;
				ctx.kext_bundle_id_len = slen;
				ctx.has_kext_bundle_id = true;
			} else if (q.filter == DARWIN_SB_FILT_INFO_TYPE) {
				ctx.info_type = kstr;
				ctx.info_type_len = slen;
				ctx.has_info_type = true;
			} else if (q.filter == DARWIN_SB_FILT_SYSCTL_NAME) {
				ctx.sysctl_name = kstr;
				ctx.sysctl_name_len = slen;
				ctx.has_sysctl_name = true;
			} else if (q.filter == DARWIN_SB_FILT_NVRAM_VAR) {
				ctx.nvram_var = kstr;
				ctx.nvram_var_len = slen;
				ctx.has_nvram_var = true;
			} else if (q.filter == DARWIN_SB_FILT_STORAGE_CLASS) {
				ctx.storage_class = kstr;
				ctx.storage_class_len = slen;
				ctx.has_storage_class = true;
			}
			break;
		case DARWIN_SB_FILT_NOTIFICATION: {
			struct {
				u64 name_ptr;
				s64 has_payload;
			} nreq;

			if (!q.value) {
				ret = -EINVAL;
				goto out;
			}
			if (copy_from_user(&nreq, u64_to_user_ptr(q.value),
					   sizeof(nreq))) {
				ret = -EFAULT;
				goto out;
			}
			kstr = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
			if (!kstr) {
				ret = -ENOMEM;
				goto out;
			}
			status = sb_copy_user_bounded(nreq.name_ptr, kstr,
						      DARWIN_MAXPATHLEN);
			if (status < 0) {
				ret = status;
				goto out;
			}
			ctx.notif_name = kstr;
			ctx.notif_name_len = (size_t)status;
			ctx.has_notif_name = true;
			ctx.notif_has_payload = (nreq.has_payload != 0);
			break;
		}
		case DARWIN_SB_FILT_MACH_TRAP:
			ctx.mach_trap = (u16)(q.value & 0xffffU);
			ctx.has_mach_trap = true;
			break;
		case DARWIN_SB_FILT_FSID_OBJECTID: {
			u64 fsid_obj[2];

			if (!q.value) {
				ret = -EINVAL;
				goto out;
			}
			if (copy_from_user(fsid_obj, u64_to_user_ptr(q.value),
					   sizeof(fsid_obj))) {
				ret = -EFAULT;
				goto out;
			}
			break;
		}
		case DARWIN_SB_FILT_NETWORK: {
			struct {
				s64 sock_type;
				u64 sa_ptr;
				u64 sa_len;
			} nreq;
			u8 sa_buf[sizeof(struct sockaddr_storage)] = {};
			u8 d_fam, ep_proto = 0;
			bool is_local = false;
			u16 port = 0;

			if (!q.value) {
				ret = -EINVAL;
				goto out;
			}
			if (copy_from_user(&nreq, u64_to_user_ptr(q.value),
					   sizeof(nreq))) {
				ret = -EFAULT;
				goto out;
			}
			if (nreq.sa_len < 4U ||
			    nreq.sa_len > sizeof(sa_buf) || !nreq.sa_ptr) {
				ret = -EINVAL;
				goto out;
			}
			if (copy_from_user(sa_buf, u64_to_user_ptr(nreq.sa_ptr),
					   nreq.sa_len)) {
				ret = -EFAULT;
				goto out;
			}
			/* Darwin BSD sockaddr: byte 0 = sa_len, byte 1 = sa_family. */
			d_fam = sa_buf[1] ? sa_buf[1] : sa_buf[0];
			ctx.sock_domain = d_fam;
			ctx.has_sock_domain = true;
			ctx.sock_type = (u16)(nreq.sock_type & 0xffff);
			ctx.has_sock_type = true;
			if (d_fam == 2U && nreq.sa_len >= 8U) {
				__be16 be_port;
				__be32 be_addr;

				memcpy(&be_port, sa_buf + 2, 2);
				memcpy(&be_addr, sa_buf + 4, 4);
				port = ntohs(be_port);
				ep_proto = MACHO_SB_EP_IPV4;
#if IS_ENABLED(CONFIG_NET)
				is_local = sb_ipv4_is_local(current->nsproxy->net_ns,
							    be_addr, true);
#endif
			} else if (d_fam == 30U && nreq.sa_len >= 24U) {
				__be16 be_port;
				struct in6_addr a6;

				memcpy(&be_port, sa_buf + 2, 2);
				memcpy(&a6, sa_buf + 8, sizeof(a6));
				port = ntohs(be_port);
				ep_proto = MACHO_SB_EP_IPV6;
#if IS_ENABLED(CONFIG_NET)
				is_local = sb_ipv6_is_local(current->nsproxy->net_ns,
							    &a6, true);
#endif
			}
			if (nreq.sock_type == SOCK_STREAM)
				ep_proto |= MACHO_SB_EP_TCP;
			else if (nreq.sock_type == SOCK_DGRAM)
				ep_proto |= MACHO_SB_EP_UDP;
			if (ep_proto) {
				if (op_id == MACHO_SB_OP_NETWORK_OUTBOUND) {
					ctx.remote_proto = ep_proto;
					ctx.remote_is_localhost = is_local;
					ctx.remote_port = port;
					ctx.has_remote_ep = true;
				} else {
					ctx.local_proto = ep_proto;
					ctx.local_is_localhost = is_local;
					ctx.local_port = port;
					ctx.has_local_ep = true;
				}
			}
			break;
		}
		default:
			ret = -EINVAL;
			goto out;
		}

		if (!subj_st) {
			ret = put_user(0ULL, verdict_out);
			goto out;
		}
		if (subj_mm) {
			sb_fill_subject_mm(&ctx, subj_live, subj_mm, subj_st);
		} else if (using_ref) {
			ctx.subject_restricted = ref_restricted;
			ctx.subject_platform_binary = ref_plat_bin;
			ctx.subject_is_initproc = ref_initproc;
			ctx.subject_sandboxed = true;
			ctx.state_flags = (u64)atomic64_read(&subj_st->state_flags);
		}
		status = macho_sandbox_profile_eval_status(subj_st->profile,
							   (unsigned int)op_id,
							   &ctx);
		if (status < 0) {
			ret = status;
			goto out;
		}
		ret = put_user(status ? 0ULL : 1ULL, verdict_out);
	}

out:
	if (has_subj_root)
		path_put(&subj_root);
	if (subj_mm)
		mmput(subj_mm);
	if (subj_live)
		put_task_struct(subj_live);
	sb_state_put(subj_st);
	return ret;
}

static char *sb_join_prefix_suffix(const char *prefix, const char *suffix)
{
	size_t plen, slen = strlen(suffix);

	if (!strcmp(prefix, "/")) {
		if (slen >= DARWIN_MAXPATHLEN)
			return ERR_PTR(-ENAMETOOLONG);
		return kstrdup(suffix, GFP_KERNEL) ?: ERR_PTR(-ENOMEM);
	}
	plen = strlen(prefix);
	if (plen + slen >= DARWIN_MAXPATHLEN)
		return ERR_PTR(-ENAMETOOLONG);
	return kasprintf(GFP_KERNEL, "%s%s", prefix, suffix) ?: ERR_PTR(-ENOMEM);
}

/*
 * Resolve a non-existent extension target path by locating its deepest
 * existing ancestor directory, evaluating FILE_ISSUE_EXTENSION against the
 * caller's sandbox policy (if confined), and returning the canonical path
 * string to encode into the extension token.
 */
static int sb_resolve_missing_ext_target(u64 resource_ptr,
					 const char *ext_class,
					 const struct path *policy_root,
					 char **out_canon)
{
	char *raw_buf __free(kfree) = NULL;
	char *suf_buf __free(kfree) = NULL;
	char *anc_phys_buf __free(kfree) = NULL;
	char *anc_mnt_buf __free(kfree) = NULL;
	char *phys_full __free(kfree) = NULL;
	char *mnt_full __free(kfree) = NULL;
	char *alt_full __free(kfree) = NULL;
	char *phys_norm __free(kfree) = NULL;
	char *mnt_norm __free(kfree) = NULL;
	char *alt_norm __free(kfree) = NULL;
	char *canon_copy = NULL;
	struct path anc_path = {};
	struct macho_sandbox_state *st = NULL;
	char *anc_phys_raw = NULL, *anc_mnt_raw = NULL;
	const char *clean_suffix, *canon_anc;
	size_t suf_pos = DARWIN_MAXPATHLEN - 1U;
	bool found_anc = false, need_mnt = false;
	int rlen, end, err;

	*out_canon = NULL;
	raw_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	suf_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	if (!raw_buf || !suf_buf)
		return -ENOMEM;

	rlen = sb_copy_user_bounded(resource_ptr, raw_buf, DARWIN_MAXPATHLEN);
	if (rlen < 0)
		return rlen;
	if (!rlen)
		return -ENOENT;

	while (rlen > 1 && raw_buf[rlen - 1] == '/')
		raw_buf[--rlen] = '\0';
	if (rlen == 1 && raw_buf[0] == '/')
		return -ENOENT;

	suf_buf[suf_pos] = '\0';
	end = rlen;
	while (end > 0) {
		int slash = end - 1;
		const char *comp, *anc_query;
		size_t clen;

		while (slash >= 0 && raw_buf[slash] != '/')
			slash--;
		comp = raw_buf + slash + 1;
		clen = (size_t)(end - (slash + 1));
		if (!clen) {
			end = slash;
			continue;
		}
		if ((clen == 1U && comp[0] == '.') ||
		    (clen == 2U && comp[0] == '.' && comp[1] == '.'))
			return -ENOENT;
		if (suf_pos < clen + 1U)
			return -ENAMETOOLONG;
		suf_pos -= clen;
		memcpy(suf_buf + suf_pos, comp, clen);
		suf_buf[--suf_pos] = '/';

		while (slash > 0 && raw_buf[slash - 1] == '/')
			slash--;
		if (slash < 0) {
			anc_query = ".";
			end = 0;
		} else if (slash == 0) {
			anc_query = "/";
			end = 0;
		} else {
			raw_buf[slash] = '\0';
			anc_query = raw_buf;
			end = slash;
		}

		err = kern_path(anc_query, LOOKUP_FOLLOW, &anc_path);
		if (!err) {
			struct inode *ainode = d_backing_inode(anc_path.dentry);

			if (!ainode || !S_ISDIR(ainode->i_mode)) {
				path_put(&anc_path);
				return -ENOTDIR;
			}
			found_anc = true;
			break;
		}
		if (err != -ENOENT)
			return err;
	}
	if (!found_anc)
		return -ENOENT;

	clean_suffix = suf_buf + suf_pos;

	rcu_read_lock();
	st = sb_current_rcu();
	if (st && !refcount_inc_not_zero(&st->refs))
		st = NULL;
	rcu_read_unlock();

	if (st)
		need_mnt = macho_sandbox_profile_op_uses_mount_path(
			st->profile, MACHO_SB_OP_FILE_ISSUE_EXTENSION);

	anc_phys_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
	if (!anc_phys_buf) {
		err = -ENOMEM;
		goto out_anc;
	}
	if (need_mnt) {
		anc_mnt_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!anc_mnt_buf) {
			err = -ENOMEM;
			goto out_anc;
		}
	}

	err = sb_snapshot_vnode_paths(&anc_path, policy_root, need_mnt,
				      anc_phys_buf, DARWIN_MAXPATHLEN,
				      &anc_phys_raw, anc_mnt_buf, &anc_mnt_raw);
	if (err) {
		if (err == -ENOENT)
			err = -EPERM;
		goto out_anc;
	}

	phys_full = sb_join_prefix_suffix(anc_phys_raw, clean_suffix);
	if (IS_ERR(phys_full)) {
		err = PTR_ERR(phys_full);
		phys_full = NULL;
		goto out_anc;
	}

	canon_anc = anc_phys_raw;
	if (sb_subject_in_init_mnt_ns(current)) {
		const char *log_anc =
			sb_data_volume_logical_candidate(anc_phys_raw);

		if (log_anc &&
		    sb_verify_vnode_alias(policy_root, log_anc, &anc_path)) {
			canon_anc = log_anc;
			alt_full = sb_join_prefix_suffix(log_anc, clean_suffix);
			if (IS_ERR(alt_full)) {
				err = PTR_ERR(alt_full);
				alt_full = NULL;
				goto out_anc;
			}
		} else if (!sb_has_data_vol_prefix(anc_phys_raw) &&
			   strcmp(anc_phys_raw, "/") != 0 &&
			   anc_path.mnt != policy_root->mnt) {
			char *data_anc __free(kfree) =
				kasprintf(GFP_KERNEL, DATA_VOL_PREFIX "%s",
					  anc_phys_raw);

			if (!data_anc) {
				err = -ENOMEM;
				goto out_anc;
			}
			if (sb_verify_vnode_alias(policy_root, data_anc,
						  &anc_path)) {
				alt_full = sb_join_prefix_suffix(data_anc,
								 clean_suffix);
				if (IS_ERR(alt_full)) {
					err = PTR_ERR(alt_full);
					alt_full = NULL;
					goto out_anc;
				}
			}
		}
	}

	if (st) {
		struct macho_sb_ext_runtime rt = { .grants = st->grants };
		struct macho_sandbox_eval_ctx ctx = {};
		size_t phys_nlen = 0, mnt_nlen = 0, alt_nlen = 0;
		int st_res;

		err = sb_normalize_alloc(phys_full, strlen(phys_full),
					 &phys_norm, &phys_nlen);
		if (err)
			goto out_anc;
		if (need_mnt) {
			mnt_full = sb_join_prefix_suffix(anc_mnt_raw,
							 clean_suffix);
			if (IS_ERR(mnt_full)) {
				err = PTR_ERR(mnt_full);
				mnt_full = NULL;
				goto out_anc;
			}
			err = sb_normalize_alloc(mnt_full, strlen(mnt_full),
						 &mnt_norm, &mnt_nlen);
			if (err)
				goto out_anc;
			ctx.mount_path = mnt_norm;
			ctx.mount_path_len = mnt_nlen;
			ctx.has_mount_path = true;
		}
		if (alt_full) {
			err = sb_normalize_alloc(alt_full, strlen(alt_full),
						 &alt_norm, &alt_nlen);
			if (err)
				goto out_anc;
			ctx.alt_path = alt_norm;
			ctx.alt_path_len = alt_nlen;
			ctx.has_alt_path = true;
		}
		sb_fill_subject_mm(&ctx, current, current->mm, st);
		ctx.issue_ext_class = ext_class;
		ctx.issue_ext_class_len = strlen(ext_class);
		ctx.has_issue_ext_class = true;
		ctx.has_extension = sb_has_extension_cb;
		ctx.has_extension_ancestor = sb_has_extension_ancestor_cb;
		ctx.ext_priv = &rt;
		ctx.path = phys_norm;
		ctx.path_len = phys_nlen;
		ctx.has_path = true;

		st_res = macho_sandbox_profile_eval_status(
			st->profile, MACHO_SB_OP_FILE_ISSUE_EXTENSION, &ctx);
		err = sb_eval_to_errno(st_res);
		if (err)
			goto out_anc;
	}

	canon_copy = sb_join_prefix_suffix(canon_anc, clean_suffix);
	if (IS_ERR(canon_copy)) {
		err = PTR_ERR(canon_copy);
		canon_copy = NULL;
		goto out_anc;
	}
	*out_canon = canon_copy;
	err = 0;

out_anc:
	sb_state_put(st);
	path_put(&anc_path);
	return err;
}

static long sb_syscall_ext_issue(const void __user *argument)
{
	struct {
		u64 class_ptr;
		u64 subtype;
		u64 resource_ptr;
		u64 flags;
		u64 output_ptr;
		u64 target;
		u64 selector;
	} req;
	struct macho_sandbox_ticket_bind bind = {};
	char ext_class[MACHO_SANDBOX_GENERIC_CLASS_MAX];
	struct path policy_root;
	char *token __free(kfree) = NULL;
	u64 bind_bits;
	int len, err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.output_ptr || !req.class_ptr)
		return -EINVAL;
	if (req.subtype > 3ULL ||
	    (req.flags & ~(DARWIN_SB_EXT_LOW_VALID_MASK |
			   DARWIN_SB_EXT_BIND_MASK)))
		return -EOPNOTSUPP;

	bind_bits = (req.flags & DARWIN_SB_EXT_BIND_MASK) >> 16;
	if (bind_bits == 0ULL) {
		if (req.target || req.selector)
			return -EOPNOTSUPP;
		bind.mode = MACHO_TICKET_BIND_NONE;
	} else if (bind_bits == 1ULL) {
		if ((s64)req.target <= 0 || (s64)req.target > INT_MAX ||
		    req.selector)
			return -EINVAL;
		bind.mode = MACHO_TICKET_BIND_PID;
		bind.pid = (u32)req.target;
	} else if (bind_bits == 3ULL) {
		if ((s64)req.target <= 0 || (s64)req.target > INT_MAX ||
		    req.selector > U32_MAX)
			return -EINVAL;
		bind.mode = MACHO_TICKET_BIND_AUDIT;
		bind.pid = (u32)req.target;
		bind.pidversion = (u32)req.selector;
	} else {
		return -EINVAL;
	}

	len = sb_copy_user_bounded(req.class_ptr, ext_class, sizeof(ext_class));
	if (len == -ENAMETOOLONG)
		return -EOPNOTSUPP;
	if (len < 0)
		return len;
	if (!len)
		return -EINVAL;

	darwin_get_policy_root(current->fs, &policy_root);

	switch (req.subtype) {
	case 0: { /* File / directory extension */
		struct path target_path = {};
		char *phys_buf __free(kfree) = NULL;
		char *missing_canon __free(kfree) = NULL;
		char *phys_raw = NULL;
		const char *canon_path;
		struct macho_sandbox_state *st = NULL;
		struct inode *inode;
		unsigned int lflags = (req.flags & DARWIN_SB_EXT_FLAG_NOFOLLOW) ?
				      0U : LOOKUP_FOLLOW;
		bool is_reg, is_dir, is_lnk;

		if (!req.resource_ptr) {
			err = -EINVAL;
			goto out_root;
		}
		err = user_path_at(AT_FDCWD, u64_to_user_ptr(req.resource_ptr),
				   lflags, &target_path);
		if (err == -ENOENT) {
			err = sb_resolve_missing_ext_target(req.resource_ptr,
							    ext_class,
							    &policy_root,
							    &missing_canon);
			if (err)
				goto out_root;
			canon_path = missing_canon;
			is_dir = true;
			goto encode_file_ext;
		}
		if (err)
			goto out_root;

		rcu_read_lock();
		st = sb_current_rcu();
		if (st && !refcount_inc_not_zero(&st->refs))
			st = NULL;
		rcu_read_unlock();
		if (st) {
			struct sb_vnode_aux aux = { .issue_class = ext_class };
			int st_res = sb_eval_vnode_for_state(st, current,
					current->mm, &policy_root,
					MACHO_SB_OP_FILE_ISSUE_EXTENSION,
					&target_path, &aux);

			sb_state_put(st);
			err = sb_eval_to_errno(st_res);
			if (err) {
				path_put(&target_path);
				goto out_root;
			}
		}

		inode = d_backing_inode(target_path.dentry);
		is_reg = inode && S_ISREG(inode->i_mode);
		is_dir = inode && S_ISDIR(inode->i_mode);
		is_lnk = inode && S_ISLNK(inode->i_mode) &&
			 (req.flags & DARWIN_SB_EXT_FLAG_NOFOLLOW);
		if (!is_reg && !is_dir && !is_lnk) {
			path_put(&target_path);
			err = -EOPNOTSUPP;
			goto out_root;
		}

		phys_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!phys_buf) {
			path_put(&target_path);
			err = -ENOMEM;
			goto out_root;
		}
		err = sb_snapshot_vnode_paths(&target_path, &policy_root, false,
					      phys_buf, DARWIN_MAXPATHLEN,
					      &phys_raw, NULL, NULL);
		if (err) {
			path_put(&target_path);
			if (err == -ENOENT)
				err = -EPERM;
			goto out_root;
		}
		canon_path = phys_raw;
		if (sb_subject_in_init_mnt_ns(current)) {
			const char *log_cand =
				sb_data_volume_logical_candidate(phys_raw);

			if (log_cand &&
			    sb_verify_vnode_alias(&policy_root, log_cand,
						  &target_path))
				canon_path = log_cand;
		}
		path_put(&target_path);

	encode_file_ext:
		if (!strcmp(ext_class, "com.apple.app-sandbox.read")) {
			token = macho_sandbox_ticket_encode_bound(
				is_dir ? MACHO_TICKET_DIRECTORY_READ :
					 MACHO_TICKET_FILE_READ,
				canon_path, &policy_root, &bind);
		} else if (!strcmp(ext_class, "com.apple.app-sandbox.read-write")) {
			token = macho_sandbox_ticket_encode_bound(
				is_dir ? MACHO_TICKET_DIRECTORY_READ_WRITE :
					 MACHO_TICKET_FILE_READ_WRITE,
				canon_path, &policy_root, &bind);
		} else {
			token = macho_sandbox_named_path_ticket_encode(
				is_dir, ext_class, canon_path, &policy_root,
				&bind);
		}
		break;
	}
	case 1: { /* Mach service extension */
		char svc[MACHO_SANDBOX_RESOURCE_NAME_MAX];
		struct macho_sandbox_eval_ctx ctx = {};

		len = sb_copy_user_bounded(req.resource_ptr, svc, sizeof(svc));
		if (len < 0) {
			err = len;
			goto out_root;
		}
		if (!len) {
			err = -EINVAL;
			goto out_root;
		}
		ctx.issue_ext_class = ext_class;
		ctx.issue_ext_class_len = strlen(ext_class);
		ctx.has_issue_ext_class = true;
		ctx.global_name = svc;
		ctx.global_name_len = (size_t)len;
		ctx.has_global_name = true;
		err = sb_eval_current_ctx(MACHO_SB_OP_MACH_ISSUE_EXTENSION, &ctx);
		if (err)
			goto out_root;
		token = macho_sandbox_named_ticket_encode_bound(
			MACHO_TICKET_MACH, ext_class, svc, &policy_root, &bind);
		break;
	}
	case 2: { /* IOKit registry entry class extension */
		char reg_cls[MACHO_SANDBOX_RESOURCE_NAME_MAX];
		const char *cls_ptr = reg_cls;
		struct macho_sandbox_eval_ctx ctx = {};

		len = sb_copy_user_bounded(req.resource_ptr, reg_cls,
					   sizeof(reg_cls));
		if (len < 0) {
			err = len;
			goto out_root;
		}
		if (!len) {
			err = -EINVAL;
			goto out_root;
		}
		ctx.issue_ext_class = ext_class;
		ctx.issue_ext_class_len = strlen(ext_class);
		ctx.has_issue_ext_class = true;
		ctx.iokit_classes = &cls_ptr;
		ctx.iokit_class_count = 1U;
		err = sb_eval_current_ctx(MACHO_SB_OP_IOKIT_ISSUE_EXTENSION, &ctx);
		if (err)
			goto out_root;
		token = macho_sandbox_named_ticket_encode_bound(
			MACHO_TICKET_IOKIT_CLASS, ext_class, reg_cls,
			&policy_root, &bind);
		break;
	}
	case 3: { /* Generic extension */
		struct macho_sandbox_eval_ctx ctx = {};

		if (req.resource_ptr) {
			err = -EOPNOTSUPP;
			goto out_root;
		}
		ctx.issue_ext_class = ext_class;
		ctx.issue_ext_class_len = strlen(ext_class);
		ctx.has_issue_ext_class = true;
		err = sb_eval_current_ctx(MACHO_SB_OP_GENERIC_ISSUE_EXTENSION,
					  &ctx);
		if (err)
			goto out_root;
		token = macho_sandbox_ticket_encode_bound(
			MACHO_TICKET_GENERIC, ext_class, &policy_root, &bind);
		break;
	}
	default:
		err = -EOPNOTSUPP;
		goto out_root;
	}

	if (IS_ERR(token)) {
		err = PTR_ERR(token);
		token = NULL;
		goto out_root;
	}

	err = copy_to_user(u64_to_user_ptr(req.output_ptr), token,
			   strlen(token) + 1U) ? -EFAULT : 0;
out_root:
	path_put(&policy_root);
	return err;
}

static int sb_unpack_grant_fields(enum macho_sandbox_ticket_type type,
				  const char *resource,
				  char **out_class, char **out_norm)
{
	const char *cls_src = NULL, *tgt_src = NULL;
	size_t cls_len = 0;
	u8 packed_len = 0;
	char *cls_copy = NULL, *norm_copy = NULL;
	int err;

	switch (type) {
	case MACHO_TICKET_FILE_READ:
	case MACHO_TICKET_DIRECTORY_READ:
		cls_src = "com.apple.app-sandbox.read";
		cls_len = strlen(cls_src);
		tgt_src = resource;
		break;
	case MACHO_TICKET_FILE_READ_WRITE:
	case MACHO_TICKET_DIRECTORY_READ_WRITE:
		cls_src = "com.apple.app-sandbox.read-write";
		cls_len = strlen(cls_src);
		tgt_src = resource;
		break;
	case MACHO_TICKET_GENERIC:
		cls_src = resource;
		cls_len = strlen(resource);
		break;
	case MACHO_TICKET_NAMED_FILE:
	case MACHO_TICKET_NAMED_DIRECTORY:
	case MACHO_TICKET_MACH:
	case MACHO_TICKET_IOKIT_CLASS:
		if (strlen(resource) < 4U ||
		    hex2bin(&packed_len, resource, 1) || !packed_len ||
		    strlen(resource) <= 2U + packed_len)
			return -EINVAL;
		cls_src = resource + 2U;
		cls_len = packed_len;
		tgt_src = resource + 2U + packed_len;
		break;
	default:
		return -EINVAL;
	}

	cls_copy = kmemdup_nul(cls_src, cls_len, GFP_KERNEL_ACCOUNT);
	if (!cls_copy)
		return -ENOMEM;

	if (tgt_src) {
		if (macho_sandbox_file_ticket(type) ||
		    type == MACHO_TICKET_NAMED_FILE ||
		    type == MACHO_TICKET_NAMED_DIRECTORY) {
			err = sb_normalize_alloc(tgt_src, strlen(tgt_src),
						 &norm_copy, NULL);
			if (err) {
				kfree(cls_copy);
				return err;
			}
		} else {
			norm_copy = kstrdup(tgt_src, GFP_KERNEL_ACCOUNT);
			if (!norm_copy) {
				kfree(cls_copy);
				return -ENOMEM;
			}
		}
	}

	*out_class = cls_copy;
	*out_norm = norm_copy;
	return 0;
}

static long sb_syscall_ext_consume(const void __user *argument)
{
	struct {
		u64 token_ptr;
		u64 token_len;
		u64 handle_ptr;
	} req;
	struct macho_sandbox_ticket_bind bind = {};
	char *kbuf __free(kfree) = NULL;
	char *resource = NULL;
	char *ext_class = NULL, *norm_target = NULL;
	enum macho_sandbox_ticket_type type;
	struct path policy_root;
	struct macho_sandbox_state *st = NULL;
	struct macho_sb_grant_table *gt;
	u64 __user *handle_out;
	u64 handle = 0;
	long copied;
	int err, slot = -1;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.token_ptr || !req.handle_ptr ||
	    !req.token_len || req.token_len > MACHO_SANDBOX_TICKET_MAX)
		return -EINVAL;

	handle_out = (u64 __user *)u64_to_user_ptr(req.handle_ptr);
	kbuf = kmalloc(req.token_len, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	copied = strncpy_from_user(kbuf, u64_to_user_ptr(req.token_ptr),
				   req.token_len);
	if (copied < 0)
		return copied;
	if ((u64)copied == req.token_len)
		return -ENAMETOOLONG;

	darwin_get_policy_root(current->fs, &policy_root);
	resource = macho_sandbox_ticket_decode_bound(kbuf, &policy_root,
						     &type, &bind);
	path_put(&policy_root);
	if (IS_ERR(resource)) {
		err = PTR_ERR(resource);
		return err == -EACCES ? -EINVAL : err;
	}

	if (bind.mode != MACHO_TICKET_BIND_NONE) {
		u32 cur_pid = (u32)task_tgid_vnr(current);
		u32 cur_ver = darwin_mm_is_macho(current->mm) ?
			      macho_mm_pidversion(current->mm) : 0U;

		if (cur_pid != bind.pid ||
		    (bind.mode == MACHO_TICKET_BIND_AUDIT &&
		     (!cur_ver || cur_ver != bind.pidversion))) {
			kfree(resource);
			return -EPERM;
		}
	}

	rcu_read_lock();
	st = sb_current_rcu();
	if (st && !refcount_inc_not_zero(&st->refs))
		st = NULL;
	rcu_read_unlock();

	if (!st) {
		kfree(resource);
		return put_user(0ULL, handle_out);
	}

	{
		struct macho_sandbox_eval_ctx cctx = {
			.ext_token_bound =
				(bind.mode != MACHO_TICKET_BIND_NONE),
			.has_ext_token_bound = true,
		};

		err = sb_eval_current_ctx(MACHO_SB_OP_CONSUME_EXTENSION, &cctx);
	}
	if (err) {
		kfree(resource);
		sb_state_put(st);
		return err;
	}

	err = sb_unpack_grant_fields(type, resource, &ext_class, &norm_target);
	if (err) {
		kfree(resource);
		sb_state_put(st);
		return err;
	}

	gt = st->grants;
	spin_lock(&gt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		struct macho_sb_grant_entry *g = &gt->entries[i];

		if (!g->refs) {
			if (slot < 0)
				slot = (int)i;
			continue;
		}
		if (g->type == type && !strcmp(g->raw_resource, resource)) {
			if (g->refs == UINT_MAX) {
				spin_unlock(&gt->lock);
				kfree(norm_target);
				kfree(ext_class);
				kfree(resource);
				sb_state_put(st);
				return -ENOSPC;
			}
			g->refs++;
			handle = g->handle;
			slot = (int)i;
			spin_unlock(&gt->lock);
			kfree(norm_target);
			kfree(ext_class);
			kfree(resource);
			goto copy_out;
		}
	}

	if (slot < 0) {
		spin_unlock(&gt->lock);
		kfree(norm_target);
		kfree(ext_class);
		kfree(resource);
		sb_state_put(st);
		return -ENOSPC;
	}

	handle = gt->next_handle++;
	gt->entries[slot] = (struct macho_sb_grant_entry){
		.handle = handle,
		.refs = 1,
		.type = type,
		.raw_resource = resource,
		.ext_class = ext_class,
		.norm_target = norm_target,
	};
	gt->count++;
	atomic_inc(&gt->gen);
	spin_unlock(&gt->lock);

copy_out:
	if (put_user(handle, handle_out)) {
		struct macho_sb_grant_entry dead = {};

		spin_lock(&gt->lock);
		if (gt->entries[slot].refs && gt->entries[slot].handle == handle) {
			if (--gt->entries[slot].refs == 0) {
				dead = gt->entries[slot];
				memset(&gt->entries[slot], 0, sizeof(dead));
				gt->count--;
				atomic_inc(&gt->gen);
			}
		}
		spin_unlock(&gt->lock);
		sb_grant_entry_clear(&dead);
		sb_state_put(st);
		return -EFAULT;
	}
	sb_state_put(st);
	return 0;
}

static long sb_ext_release_common(u64 handle, bool *is_last_out)
{
	struct macho_sandbox_state *st = NULL;
	struct macho_sb_grant_table *gt;
	struct macho_sb_grant_entry dead = {};
	bool found = false, is_last = false;

	if (is_last_out)
		*is_last_out = false;
	if (!handle)
		return 0;

	rcu_read_lock();
	st = sb_current_rcu();
	if (st && !refcount_inc_not_zero(&st->refs))
		st = NULL;
	rcu_read_unlock();

	if (!st)
		return 0;

	gt = st->grants;
	spin_lock(&gt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		struct macho_sb_grant_entry *g = &gt->entries[i];

		if (g->refs && g->handle == handle) {
			found = true;
			if (--g->refs == 0) {
				is_last = true;
				dead = *g;
				memset(g, 0, sizeof(*g));
				gt->count--;
				atomic_inc(&gt->gen);
			}
			break;
		}
	}
	spin_unlock(&gt->lock);

	kfree(dead.raw_resource);
	kfree(dead.ext_class);
	kfree(dead.norm_target);
	sb_state_put(st);
	if (is_last_out)
		*is_last_out = is_last;
	return found ? 0 : -EINVAL;
}

static long sb_syscall_ext_release(const void __user *argument)
{
	struct {
		u64 handle;
		u64 reserved[2];
	} req;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	return sb_ext_release_common(req.handle, NULL);
}

static long sb_syscall_ext_release_detect_last(const void __user *argument)
{
	struct {
		u64 handle;
		u64 reserved[2];
		u64 is_last_ptr;
	} req;
	bool is_last = false;
	long err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (req.is_last_ptr &&
	    !access_ok(u64_to_user_ptr(req.is_last_ptr), sizeof(u8)))
		return -EFAULT;
	err = sb_ext_release_common(req.handle, &is_last);
	if (err)
		return err;
	if (req.is_last_ptr &&
	    put_user(is_last ? (u8)1 : (u8)0,
		     (u8 __user *)u64_to_user_ptr(req.is_last_ptr)))
		return -EFAULT;
	return 0;
}

static long sb_syscall_ext_update(const void __user *argument, bool by_fileid)
{
	u64 words[3] = {};
	size_t sz = by_fileid ? 3 * sizeof(u64) : 2 * sizeof(u64);
	struct macho_sandbox_state *st = NULL;
	struct macho_sb_grant_table *gt;
	bool found = false;

	if (copy_from_user(words, argument, sz))
		return -EFAULT;
	if (!words[0])
		return 0;

	rcu_read_lock();
	st = sb_current_rcu();
	if (st && !refcount_inc_not_zero(&st->refs))
		st = NULL;
	rcu_read_unlock();
	if (!st)
		return 0;

	gt = st->grants;
	spin_lock(&gt->lock);
	for (unsigned int i = 0; i < MACHO_SB_MAX_GRANTS; i++) {
		if (gt->entries[i].refs && gt->entries[i].handle == words[0]) {
			found = true;
			break;
		}
	}
	spin_unlock(&gt->lock);
	sb_state_put(st);
	return found ? 0 : -EINVAL;
}

static long sb_syscall_enable_state_flag(const void __user *argument)
{
	struct {
		u64 pid;
		u64 pidversion;
		u64 flag_name_ptr;
	} req;
	char fname[256];
	struct macho_sandbox_state *st = NULL;
	int len, bit, err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.pid || req.pid > INT_MAX)
		return -ESRCH;
	len = sb_copy_user_bounded(req.flag_name_ptr, fname, sizeof(fname));
	if (len < 0)
		return len;
	if (!len)
		return -EINVAL;

	err = sb_resolve_target_proc((pid_t)req.pid, true, req.pidversion,
				     false, NULL, NULL, &st);
	if (err)
		return err;
	if (!st)
		return -ENOENT;

	bit = macho_sandbox_profile_state_flag_index(st->profile, fname);
	if (bit >= 0 && bit < 64) {
		atomic64_or(BIT_ULL(bit), &st->state_flags);
		err = 0;
	} else {
		err = -ENOENT;
	}
	sb_state_put(st);
	return err;
}

static long sb_syscall_set_container_audit(const void __user *argument)
{
	struct {
		u64 pid;
		u64 pidversion;
		u64 path_ptr;
	} req;
	char *cpath;
	struct task_struct *live = NULL;
	struct macho_sandbox_state *st = NULL;
	int len, err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.pid || req.pid > INT_MAX)
		return -ESRCH;

	cpath = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL_ACCOUNT);
	if (!cpath)
		return -ENOMEM;
	len = sb_copy_user_bounded(req.path_ptr, cpath, DARWIN_MAXPATHLEN);
	if (len < 0) {
		kfree(cpath);
		return len;
	}
	if (!len || cpath[0] != '/') {
		kfree(cpath);
		return -EINVAL;
	}

	err = sb_resolve_target_proc((pid_t)req.pid, true, req.pidversion,
				     false, &live, NULL, &st);
	if (err) {
		kfree(cpath);
		return err;
	}
	if (!st && live) {
		struct darwin_proc *dp = darwin_proc_ensure(live->signal);

		if (!dp) {
			put_task_struct(live);
			kfree(cpath);
			return -ENOMEM;
		}
		spin_lock(&dp->signal_lock);
		rcu_read_lock();
		st = sb_signal_rcu(live->signal);
		if (st && !refcount_inc_not_zero(&st->refs))
			st = NULL;
		rcu_read_unlock();
		if (!st) {
			char *old = dp->pending_container_path;

			dp->pending_container_path = cpath;
			cpath = old;
		}
		spin_unlock(&dp->signal_lock);
	}
	if (st) {
		char *old;

		spin_lock(&st->meta_lock);
		old = st->container_path;
		st->container_path = cpath;
		cpath = old;
		spin_unlock(&st->meta_lock);
	}
	if (live)
		put_task_struct(live);
	kfree(cpath);
	sb_state_put(st);
	return 0;
}

#define DARWIN_SB_BULK_FLAG_FSID_OBJECTID	0x01ULL
#define DARWIN_SB_BULK_FLAG_NO_REPORT		0x10ULL

static long sb_syscall_check_bulk(const void __user *argument)
{
	struct {
		u64 pid;
		u64 pidversion;
		u64 op_ptr;
		u64 flags;
		u64 count;
		u64 items_ptr;
		u64 results_ptr;
	} req;
	struct {
		u64 fileid;
		u32 fsid[2];
	} obj;
	char op_name[MACHO_SANDBOX_OP_NAME_MAX] = "";
	char *path_buf = NULL;
	struct task_struct *live = NULL;
	struct mm_struct *mm = NULL;
	struct macho_sandbox_state *st = NULL;
	struct path subj_root = {};
	bool has_root = false;
	bool by_fsid;
	int op_id, err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (req.flags & ~(DARWIN_SB_BULK_FLAG_FSID_OBJECTID |
			  DARWIN_SB_BULK_FLAG_NO_REPORT))
		return -EINVAL;
	if (req.count > 4096ULL || (!req.items_ptr && req.count) ||
	    (!req.results_ptr && req.count))
		return -EINVAL;
	if (!req.pid || req.pid > INT_MAX)
		return -ESRCH;

	err = sb_copy_user_bounded(req.op_ptr, op_name, sizeof(op_name));
	if (err < 0)
		return err;
	op_id = macho_sandbox_op_by_name(op_name);
	if (op_id < 0)
		return -EINVAL;

	err = sb_resolve_target_proc((pid_t)req.pid, req.pidversion != 0,
				     req.pidversion, false, &live, &mm, &st);
	if (err)
		return err;

	task_lock(live);
	if (live->fs) {
		darwin_get_policy_root(live->fs, &subj_root);
		has_root = true;
	}
	task_unlock(live);
	if (!has_root) {
		mmput(mm);
		put_task_struct(live);
		sb_state_put(st);
		return -ESRCH;
	}

	by_fsid = (req.flags & DARWIN_SB_BULK_FLAG_FSID_OBJECTID) != 0;
	if (by_fsid && macho_sandbox_file_read_strict && st && req.count) {
		path_buf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		if (!path_buf) {
			path_put(&subj_root);
			mmput(mm);
			put_task_struct(live);
			sb_state_put(st);
			return -ENOMEM;
		}
	}

	err = 0;
	for (u64 i = 0; i < req.count; i++) {
		struct path resolved = {};
		u8 res_val = 0;
		int lerr;

		if (by_fsid) {
			if (copy_from_user(&obj,
					   (const u8 __user *)u64_to_user_ptr(req.items_ptr) +
					   i * sizeof(obj),
					   sizeof(obj))) {
				err = -EFAULT;
				break;
			}
			if (macho_sandbox_file_read_strict && st) {
				long plen = macho_fsgetpath_kernel(obj.fsid[0],
								   obj.fileid,
								   path_buf,
								   DARWIN_MAXPATHLEN);

				if (plen <= 1) {
					res_val = (plen == -ENOENT) ? 2 : 1;
				} else {
					lerr = kern_path(path_buf, 0, &resolved);
					if (lerr == -ENOENT) {
						res_val = 2;
					} else if (lerr) {
						res_val = 1;
					} else {
						int s = sb_eval_vnode_for_state(
							st, live, mm, &subj_root,
							(unsigned int)op_id,
							&resolved, NULL);

						res_val = (s > 0) ? 0 : 1;
						path_put(&resolved);
					}
				}
			}
		} else {
			u64 p_uptr = 0;

			if (copy_from_user(&p_uptr,
					   (const u64 __user *)u64_to_user_ptr(req.items_ptr) + i,
					   sizeof(p_uptr))) {
				err = -EFAULT;
				break;
			}
			lerr = user_path_at(AT_FDCWD, u64_to_user_ptr(p_uptr),
					    LOOKUP_FOLLOW, &resolved);
			if (lerr == -ENOENT) {
				res_val = 2;
			} else if (lerr) {
				res_val = 1;
			} else {
				if (macho_sandbox_file_read_strict && st) {
					int s = sb_eval_vnode_for_state(
						st, live, mm, &subj_root,
						(unsigned int)op_id,
						&resolved, NULL);

					res_val = (s > 0) ? 0 : 1;
				}
				path_put(&resolved);
			}
		}
		if (put_user(res_val,
			     (u8 __user *)u64_to_user_ptr(req.results_ptr) + i)) {
			err = -EFAULT;
			break;
		}
	}

	kfree(path_buf);
	path_put(&subj_root);
	mmput(mm);
	put_task_struct(live);
	sb_state_put(st);
	return err;
}

static bool sb_rootless_protected_path(const struct path *p)
{
	struct super_block *sb = p->mnt->mnt_sb;

	return macho_recovery_verity_volume(sb) ||
	       macho_desktop_system_volume(sb) ||
	       macho_platform_writable_data_path(p);
}

static long sb_syscall_rootless_protected_vol(const void __user *argument,
					      bool by_fd)
{
	struct {
		u64 target;
		u64 out_ptr;
	} req;
	u64 protected_val = 0;
	int err;

	if (copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;
	if (!req.out_ptr)
		return -EINVAL;

	if (by_fd) {
		s64 fd = (s64)req.target;

		if (fd < 0 || fd > INT_MAX)
			return -EBADF;
		CLASS(fd_raw, f)((int)fd);
		if (fd_empty(f))
			return -EBADF;
		if (sb_rootless_protected_path(&fd_file(f)->f_path))
			protected_val = 1ULL;
	} else {
		char *kstr __free(kfree) = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL);
		struct path resolved = {};

		if (!kstr)
			return -ENOMEM;
		err = sb_copy_user_bounded(req.target, kstr, DARWIN_MAXPATHLEN);
		if (err < 0)
			return err;
		if (!err)
			return -ENOENT;
		err = user_path_at(AT_FDCWD, u64_to_user_ptr(req.target),
				   LOOKUP_FOLLOW, &resolved);
		if (err)
			return err;
		if (sb_rootless_protected_path(&resolved))
			protected_val = 1ULL;
		path_put(&resolved);
	}

	return put_user(protected_val,
			(u64 __user *)u64_to_user_ptr(req.out_ptr));
}

static long sb_syscall_fd_compat(const void __user *argument, bool two_words)
{
	u64 words[2] = {};
	size_t sz = two_words ? sizeof(words) : sizeof(words[0]);
	s64 fd;

	if (copy_from_user(words, argument, sz))
		return -EFAULT;
	fd = (s64)words[0];
	if (fd < 0 || fd > INT_MAX)
		return -EBADF;
	CLASS(fd_raw, f)((int)fd);
	return fd_empty(f) ? -EBADF : 0;
}

long macho_sandbox_mac_syscall(int operation, const void __user *argument,
			       bool *handled)
{
	*handled = true;
	switch (operation) {
	case DARWIN_SANDBOX_APPLY:
		return sb_syscall_apply(argument);
	case DARWIN_SANDBOX_APPLY_NAMED:
		return sb_syscall_named(argument, true);
	case DARWIN_SANDBOX_QUERY_NAMED:
		return sb_syscall_named(argument, false);
	case DARWIN_SANDBOX_CHECK:
		return sb_syscall_check(argument, handled);
	case DARWIN_SANDBOX_CONTAINER_PATH:
		return sb_syscall_container_path(argument);
	case DARWIN_SANDBOX_EXTENSION_ISSUE:
		return sb_syscall_ext_issue(argument);
	case DARWIN_SANDBOX_EXTENSION_CONSUME:
		return sb_syscall_ext_consume(argument);
	case DARWIN_SANDBOX_EXTENSION_RELEASE:
		return sb_syscall_ext_release(argument);
	case DARWIN_SANDBOX_EXTENSION_UPDATE_FILE:
		return sb_syscall_ext_update(argument, false);
	case DARWIN_SANDBOX_EXT_UPDATE_BY_FILEID:
		return sb_syscall_ext_update(argument, true);
	case DARWIN_SANDBOX_EXT_RELEASE_DETECT_LAST:
		return sb_syscall_ext_release_detect_last(argument);
	case DARWIN_SANDBOX_REF_RETAIN_AUDIT:
		return sb_syscall_ref_retain(argument);
	case DARWIN_SANDBOX_REF_RELEASE:
		return sb_syscall_ref_release(argument);
	case DARWIN_SANDBOX_INIT_FROM_PID:
		return sb_syscall_init_from_pid(argument);
	case DARWIN_SANDBOX_PROC_GET_INFO:
		return sb_syscall_proc_get_info(argument);
	case DARWIN_SANDBOX_ENABLE_STATE_FLAG:
		return sb_syscall_enable_state_flag(argument);
	case DARWIN_SANDBOX_SET_CONTAINER_AUDIT:
		return sb_syscall_set_container_audit(argument);
	case DARWIN_SANDBOX_CHECK_BULK:
		return sb_syscall_check_bulk(argument);
	case DARWIN_SANDBOX_CLEAR_APPROVAL_CACHE:
		/* Compatibility stub. No approval cache is invalidated by this call. */
		return 0;
	case DARWIN_SANDBOX_NOTE: {
		u64 note_ptr;

		if (copy_from_user(&note_ptr, argument, sizeof(note_ptr)))
			return -EFAULT;
		if (note_ptr && !strnlen_user(u64_to_user_ptr(note_ptr),
					      DARWIN_MAXPATHLEN))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_SUSPEND: {
		s64 pid;

		if (copy_from_user(&pid, argument, sizeof(pid)))
			return -EFAULT;
		return capable(CAP_SYS_ADMIN) ? 0 : -EPERM;
	}
	case DARWIN_SANDBOX_UNSUSPEND:
		return capable(CAP_SYS_ADMIN) ? 0 : -EPERM;
	case DARWIN_SANDBOX_SET_CONTAINER_FOR_ID: {
		u64 req[4];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (!req[0] || !req[1])
			return -EINVAL;
		if (!strnlen_user(u64_to_user_ptr(req[0]), DARWIN_MAXPATHLEN) ||
		    !strnlen_user(u64_to_user_ptr(req[1]), DARWIN_MAXPATHLEN))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_USER_STATE_ITEM_SEND: {
		u64 req[2];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (req[0] && fault_in_readable(u64_to_user_ptr(req[0]), req[1]))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_INSPECT:
		return -EOPNOTSUPP;
	case DARWIN_SANDBOX_SECINIT_AUX: {
		u64 req[5];

		return copy_from_user(req, argument, sizeof(req)) ? -EFAULT : 0;
	}
	case DARWIN_SANDBOX_GET_APPROVAL_BUF:
	case DARWIN_SANDBOX_POST_APPROVAL:
	case DARWIN_SANDBOX_TICKLE_APPROVAL:
		return -ENOENT;
	case DARWIN_SANDBOX_EXEMPT_NET_APPROVAL: {
		u64 req[2];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (req[1] && !strnlen_user(u64_to_user_ptr(req[1]),
					    DARWIN_MAXPATHLEN))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_CHECK_MSG_FILTER: {
		u64 req[9];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (!req[0])
			return -EINVAL;
		return put_user(0ULL, (u64 __user *)u64_to_user_ptr(req[0]));
	}
	case DARWIN_SANDBOX_MSG_FILTER_RELEASE:
	case DARWIN_SANDBOX_MSG_FILTER_RETAIN: {
		u64 h;

		return copy_from_user(&h, argument, sizeof(h)) ? -EFAULT : 0;
	}
	case DARWIN_SANDBOX_REGISTER_PROFILE:
	case DARWIN_SANDBOX_REGISTER_BASTION: {
		u64 req[4];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (req[0] && fault_in_readable(u64_to_user_ptr(req[0]), req[1]))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_GET_CONTAINER_EXPECTED: {
		u64 req[2];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (req[0] && put_user(0ULL, (u64 __user *)u64_to_user_ptr(req[0])))
			return -EFAULT;
		if (req[1] && put_user(0ULL, (u64 __user *)u64_to_user_ptr(req[1])))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_CHECK_FINDER_AUTOMATION: {
		u64 req[5];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (!req[0])
			return -EINVAL;
		return put_user(0ULL, (u64 __user *)u64_to_user_ptr(req[0]));
	}
	case DARWIN_SANDBOX_CHECK_STORAGE_CLASS: {
		u64 req[4];

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		if (!req[3])
			return -EINVAL;
		return put_user((u8)1, (u8 __user *)u64_to_user_ptr(req[3]));
	}
	case DARWIN_SANDBOX_REGISTER_APP_BUNDLE:
	case DARWIN_SANDBOX_UNREGISTER_APP_BUNDLE:
	case DARWIN_SANDBOX_REGISTER_SYNC_ROOT:
	case DARWIN_SANDBOX_REGISTER_CONTAINER:
	case DARWIN_SANDBOX_UNREGISTER_CONTAINER:
	case DARWIN_SANDBOX_REGISTER_DI_BACKING:
	case DARWIN_SANDBOX_UNREGISTER_DI_BACKING:
		return sb_syscall_fd_compat(argument, false);
	case DARWIN_SANDBOX_ROOTLESS_CLEAR_SC: {
		u64 raw_fd = 0;
		s64 fd;

		if (copy_from_user(&raw_fd, argument, sizeof(raw_fd)))
			return -EFAULT;
		fd = (s64)raw_fd;
		if (fd < 0 || fd > INT_MAX)
			return -EBADF;
		{
			CLASS(fd_raw, f)((int)fd);
			const struct path *p;
			struct inode *inode;
			int err;

			if (fd_empty(f))
				return -EBADF;
			p = &fd_file(f)->f_path;
			inode = d_inode(p->dentry);
			if (!mnt_want_write(p->mnt)) {
				inode_lock(inode);
				err = __vfs_removexattr(mnt_idmap(p->mnt), p->dentry,
							"trusted.darwin.com.apple.rootless");
				inode_unlock(inode);
				mnt_drop_write(p->mnt);
				if (err && err != -ENODATA && err != -EOPNOTSUPP)
					return err;
			}
		}
		return 0;
	}
	case DARWIN_SANDBOX_CONTAINER_EXCEPTION: {
		u64 req[5] = {};
		s64 fd;

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		fd = (s64)req[0];
		if (fd < 0 || fd > INT_MAX)
			return -EBADF;
		{
			CLASS(fd_raw, f)((int)fd);

			if (fd_empty(f))
				return -EBADF;
		}
		if ((req[3] && !strnlen_user(u64_to_user_ptr(req[3]), LONG_MAX)) ||
		    (req[4] && !strnlen_user(u64_to_user_ptr(req[4]), LONG_MAX)))
			return -EFAULT;
		return 0;
	}
	case DARWIN_SANDBOX_CONTAINER_PROTECTION: {
		u64 req[2] = {};
		s64 fd;

		if (copy_from_user(req, argument, sizeof(req)))
			return -EFAULT;
		fd = (s64)req[0];
		if (fd < 0 || fd > INT_MAX)
			return -EBADF;
		{
			CLASS(fd_raw, f)((int)fd);

			if (fd_empty(f))
				return -EBADF;
		}
		if (!req[1])
			return -EINVAL;
		return put_user(0ULL, (u64 __user *)u64_to_user_ptr(req[1]));
	}
	case DARWIN_SANDBOX_ENABLE_ROOT_TRANSLATION:
		return macho_sandbox_enable_root_translation();
	case DARWIN_SANDBOX_ROOTLESS_CHECK_CLEAR_SC:
		return sb_syscall_fd_compat(argument, true);
	case DARWIN_SANDBOX_ROOTLESS_PROTECTED_VOL:
		return sb_syscall_rootless_protected_vol(argument, false);
	case DARWIN_SANDBOX_ROOTLESS_PROTECTED_FD:
		return sb_syscall_rootless_protected_vol(argument, true);
	default:
		*handled = false;
		return 0;
	}
}
