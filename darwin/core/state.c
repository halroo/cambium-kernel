// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Lifecycle allocators and teardown for single-pointer Darwin per-object state.
 */
#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/bitmap.h>
#include <linux/compiler.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/macho.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_memory.h>
#include <linux/macho_persona.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_signal.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include "macho_kext_catalog.h"

static DECLARE_WAIT_QUEUE_HEAD(darwin_exec_wq);

static struct kmem_cache *darwin_task_cachep __ro_after_init;

const struct darwin_task darwin_empty_task = {
	.workq_slot = -1,
};
const struct darwin_proc darwin_empty_proc = {
	.persona_id = MACHO_PERSONA_ID_NONE,
};
const struct darwin_mm darwin_empty_mm;
const struct darwin_bprm darwin_empty_bprm;
const struct darwin_socket darwin_empty_socket;
const struct darwin_pid_ns darwin_empty_pid_ns;
const struct darwin_clone_args darwin_fork_args = {
	.macho_fork = true,
};

static int __init darwin_state_init(void)
{
	darwin_task_cachep = KMEM_CACHE(darwin_task, SLAB_PANIC);
	return 0;
}
early_initcall(darwin_state_init);

struct darwin_task *darwin_task_alloc(gfp_t gfp)
{
	struct darwin_task *dt;

	if (unlikely(!darwin_task_cachep))
		return NULL;
	dt = kmem_cache_zalloc(darwin_task_cachep, gfp);
	if (!dt)
		return NULL;
	INIT_HLIST_HEAD(&dt->thread_state_requests);
	dt->workq_slot = -1;
	return dt;
}

struct darwin_task *darwin_task_ensure_gfp(struct task_struct *t, gfp_t gfp)
{
	struct darwin_task *dt = darwin_task(t);
	struct darwin_task *old;

	if (dt)
		return dt;
	dt = darwin_task_alloc(gfp);
	if (!dt)
		return NULL;
	old = cmpxchg_release(&t->darwin, NULL, dt);
	if (unlikely(old)) {
		kmem_cache_free(darwin_task_cachep, dt);
		return old;
	}
	return dt;
}

void darwin_task_free(struct task_struct *t)
{
	struct darwin_task *dt = t->darwin;

	if (!dt)
		return;
	if (dt->signal_delivery)
		macho_signal_release(t);
	t->darwin = NULL;
	kmem_cache_free(darwin_task_cachep, dt);
}

struct darwin_proc *darwin_proc_ensure_gfp(struct signal_struct *sig, gfp_t gfp)
{
	struct darwin_proc *dp = darwin_proc(sig);
	struct darwin_proc *old;

	if (dp)
		return dp;
	dp = kzalloc(sizeof(*dp), gfp);
	if (!dp)
		return NULL;
	INIT_HLIST_HEAD(&dp->signal_watches);
	spin_lock_init(&dp->signal_lock);
	dp->persona_id = MACHO_PERSONA_ID_NONE;
	old = unrcu_pointer(cmpxchg_release(&sig->darwin, RCU_INITIALIZER(NULL),
					    (struct darwin_proc __rcu *)dp));
	if (unlikely(old)) {
		kfree(dp);
		return old;
	}
	return dp;
}

struct darwin_mm *darwin_mm_ensure_gfp(struct mm_struct *mm, gfp_t gfp)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct darwin_mm *old;

	if (dmm)
		return dmm;
	dmm = kzalloc(sizeof(*dmm), gfp);
	if (!dmm)
		return NULL;
	old = cmpxchg_release(&mm->darwin, NULL, dmm);
	if (unlikely(old)) {
		kfree(dmm);
		return old;
	}
	return dmm;
}

int darwin_mm_dup(struct mm_struct *mm, const struct mm_struct *oldmm)
{
	const struct darwin_mm *src = darwin_mm(oldmm);
	struct darwin_mm *dst;

	if (!src)
		return 0;
	dst = kzalloc(sizeof(*dst), GFP_KERNEL);
	if (!dst)
		return -ENOMEM;

	/*
	 * Copy fork-inherited image & entitlement metadata; leave per-mm
	 * IPC, pthread, psynch, jetsam, pressure, and shared-submap fields 0.
	 */
	dst->macho = src->macho;
	dst->process_type = src->process_type;
	dst->utility_clamp = src->utility_clamp;
	dst->unsigned_lv = src->unsigned_lv;
	dst->signing_metadata = src->signing_metadata;
	dst->work_interval_access = src->work_interval_access;
	dst->hid_server_access = src->hid_server_access;
	dst->gpu_wrangler_access = src->gpu_wrangler_access;
	dst->bluetooth_iokit_access = src->bluetooth_iokit_access;
	dst->display_pipe_access = src->display_pipe_access;
	dst->low_space_write_access = src->low_space_write_access;
	dst->vfs_iopol_access = src->vfs_iopol_access;
	dst->hid_event_service_access = src->hid_event_service_access;
	dst->identitysvc_access = src->identitysvc_access;
	dst->event_monitor_access = src->event_monitor_access;
	dst->verity_lv = src->verity_lv;
	dst->secure_exec = src->secure_exec;
	dst->platform_binary = src->platform_binary;
	dst->cs_restricted = src->cs_restricted;
	dst->platform = src->platform;
	dst->sdk = src->sdk;
	if (src->sandbox_entitlements) {
		dst->sandbox_entitlements =
			macho_sandbox_entitlements_dup(src->sandbox_entitlements);
		if (!dst->sandbox_entitlements) {
			kfree(dst);
			return -ENOMEM;
		}
	}
	dst->amfi_cs = macho_amfi_cs_dup(src->amfi_cs);
	dst->file_start = src->file_start;
	dst->shared_cache = src->shared_cache;
	dst->dyld_info_address = src->dyld_info_address;
	dst->dyld_info_size = src->dyld_info_size;
	dst->dyld_info_final = src->dyld_info_final;
	dst->has_unixlib = READ_ONCE(src->has_unixlib);
	if (dst->has_unixlib)
		atomic_set(&dst->unixlib_gen, 1);
	if (src->shared_snapshot)
		dst->shared_snapshot = macho_shared_snapshot_get(src->shared_snapshot);

	smp_store_release(&mm->darwin, dst);
	return 0;
}

bool __darwin_mm_active(const struct mm_struct *mm)
{
	return darwin_mm_is_macho(mm);
}

void __darwin_mm_charge_anon(struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	if (unlikely(dmm && READ_ONCE(dmm->pressure_limit_armed)))
		macho_footprint_charge(mm);
}

bool __darwin_mm_is_shared_submap(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return unlikely(dmm && dmm->shared_submap);
}

bool __darwin_mm_borrows_shared_pmd(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return unlikely(dmm && READ_ONCE(dmm->shared_snapshot) &&
			!dmm->shared_submap);
}

bool __darwin_mm_has_shared_snapshot(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return unlikely(dmm && READ_ONCE(dmm->shared_snapshot));
}

struct mm_struct *__darwin_mm_shared_submap_mm(const struct mm_struct *mm)
{
	const struct darwin_mm *dmm = darwin_mm(mm);

	return dmm ? macho_shared_snapshot_mm(READ_ONCE(dmm->shared_snapshot)) : NULL;
}

void __darwin_mm_exit_mmap(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct cache_snapshot *snap;

	if (!dmm)
		return;
	macho_reusable_destroy(mm);
	if (!dmm->shared_snapshot)
		return;
	snap = dmm->shared_snapshot;
	dmm->shared_snapshot = NULL;
	macho_shared_snapshot_put(snap);
}

void darwin_mm_free(struct mm_struct *mm)
{
	struct darwin_mm *dmm = mm->darwin;

	if (!dmm)
		return;
	mm->darwin = NULL;
	macho_amfi_cs_free(dmm->amfi_cs);
	macho_sandbox_entitlements_free(dmm->sandbox_entitlements);
	macho_sandbox_mm_cache_free(rcu_dereference_raw(dmm->sandbox_cache));
	kfree(dmm);
}

void __darwin_exit_to_user_mode_prepare(struct pt_regs *regs)
{
	const struct darwin_task *dt = darwin_task(current);

	if (unlikely(dt && READ_ONCE(dt->restartable_pending)))
		macho_restartable_fixup(regs);
}

struct darwin_bprm *darwin_bprm_ensure(struct linux_binprm *bprm)
{
	if (!bprm->darwin)
		bprm->darwin = kzalloc(sizeof(*bprm->darwin), GFP_KERNEL);
	return bprm->darwin;
}

bool __darwin_bprm_try_commit_files(struct linux_binprm *bprm)
{
	struct darwin_bprm *db = darwin_bprm(bprm);

	if (!db || !db->spawn_fds)
		return false;
	macho_spawn_commit_files(no_free_ptr(db->spawn_fds));
	return true;
}

void __darwin_bprm_free(struct linux_binprm *bprm)
{
	struct darwin_bprm *db = bprm->darwin;

	macho_quarantine_bprm_free(bprm);
	if (!db)
		return;
	macho_amfi_spawn_free(db->spawn_amfi);
	if (db->spawn_fds)
		macho_spawn_discard_files(no_free_ptr(db->spawn_fds->files));
	bprm->darwin = NULL;
	kfree(db);
}

struct darwin_inode *darwin_inode_ensure(struct inode *inode)
{
	struct darwin_inode *di = darwin_inode(inode);
	struct darwin_inode *old;

	if (di)
		return di;
	di = kzalloc(sizeof(*di), GFP_KERNEL_ACCOUNT);
	if (!di)
		return NULL;
	old = unrcu_pointer(cmpxchg_release(&inode->i_darwin, RCU_INITIALIZER(NULL),
					    (struct darwin_inode __rcu *)di));
	if (unlikely(old)) {
		kfree(di);
		return old;
	}
	return di;
}

int darwin_inode_set_verified_cache_size(struct inode *inode, u64 size)
{
	struct darwin_inode *di = darwin_inode_ensure(inode);

	if (!di)
		return -ENOMEM;
	WRITE_ONCE(di->verified_cache_size, size);
	return 0;
}

int darwin_inode_set_acl_deny(struct inode *inode, u32 rights)
{
	struct darwin_inode *di = darwin_inode(inode);

	if (!di) {
		if (!rights)
			return 0;
		di = darwin_inode_ensure(inode);
		if (!di)
			return -ENOMEM;
	}
	WRITE_ONCE(di->acl_deny, rights);
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_inode_set_acl_deny);

u32 darwin_inode_get_acl_deny(const struct inode *inode)
{
	return darwin_inode_acl_deny(inode);
}
EXPORT_SYMBOL_GPL(darwin_inode_get_acl_deny);

void __darwin_inode_free(struct inode *inode)
{
	struct darwin_inode *di = darwin_inode(inode);

	if (!di)
		return;
	macho_inode_cs_free(inode);
	RCU_INIT_POINTER(inode->i_darwin, NULL);
	kfree_rcu(di, rcu);
}

int darwin_sb_init(struct super_block *s, const char *fs_name)
{
	struct darwin_sb *dsb = kzalloc(sizeof(*dsb), GFP_KERNEL);

	if (!dsb)
		return -ENOMEM;
	dsb->fs_type = macho_get_fs_type(fs_name);
	if (!dsb->fs_type) {
		kfree(dsb);
		return -ENOMEM;
	}
	mutex_init(&dsb->nounlink_lock);
	INIT_LIST_HEAD(&dsb->synth_symlinks);
	spin_lock_init(&dsb->statfs_src_lock);
	s->s_darwin = dsb;
	return 0;
}

int darwin_sb_set_fs_type(struct super_block *s, const char *fs_name)
{
	struct darwin_sb *dsb = s ? s->s_darwin : NULL;
	struct macho_fs_type *new_type, *old_type;

	if (!dsb)
		return -EINVAL;
	new_type = macho_get_fs_type(fs_name);
	if (!new_type)
		return -ENOMEM;
	old_type = xchg(&dsb->fs_type, new_type);
	macho_put_fs_type(old_type);
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_sb_set_fs_type);

void darwin_sb_free(struct super_block *s)
{
	struct darwin_sb *dsb = s->s_darwin;
	struct macho_synth_symlink *synth, *synth_next;

	if (!dsb)
		return;
	s->s_darwin = NULL;
	list_for_each_entry_safe(synth, synth_next, &dsb->synth_symlinks, list) {
		list_del(&synth->list);
		kfree(synth->name);
		kfree(synth->target);
		kfree(synth);
	}
	macho_quarantine_sb_free(dsb);
	macho_put_fs_type(dsb->fs_type);
	kfree(dsb);
}

void darwin_sb_nounlink_lock(struct super_block *s)
{
	mutex_lock(&s->s_darwin->nounlink_lock);
}
EXPORT_SYMBOL_GPL(darwin_sb_nounlink_lock);

void darwin_sb_nounlink_unlock(struct super_block *s)
{
	mutex_unlock(&s->s_darwin->nounlink_lock);
}
EXPORT_SYMBOL_GPL(darwin_sb_nounlink_unlock);

struct darwin_socket *darwin_socket_ensure_gfp(struct socket *sock, gfp_t gfp)
{
	struct darwin_socket *ds = darwin_socket(sock);
	struct darwin_socket *old;

	if (ds)
		return ds;
	ds = kzalloc(sizeof(*ds), gfp);
	if (!ds)
		return NULL;
	old = cmpxchg_release(&sock->darwin_sock, NULL, ds);
	if (unlikely(old)) {
		kfree(ds);
		return old;
	}
	return ds;
}

void darwin_socket_free(struct socket *sock)
{
	struct darwin_socket *ds = sock->darwin_sock;

	if (!ds)
		return;
	sock->darwin_sock = NULL;
	kfree(ds);
}

struct darwin_pid_ns *darwin_pid_ns_ensure(struct pid_namespace *ns)
{
	struct darwin_pid_ns *dpn = darwin_pid_ns(ns);
	struct darwin_pid_ns *old;

	if (dpn)
		return dpn;
	dpn = kzalloc(sizeof(*dpn), GFP_KERNEL);
	if (!dpn)
		return NULL;
	old = cmpxchg_release(&ns->darwin, NULL, dpn);
	if (unlikely(old)) {
		kfree(dpn);
		return old;
	}
	return dpn;
}

void darwin_pid_ns_free(struct pid_namespace *ns)
{
	struct darwin_pid_ns *dpn = ns->darwin;

	if (!dpn)
		return;
	ns->darwin = NULL;
	macho_kext_catalog_free(dpn->kext_catalog);
	macho_host_exceptions_free(dpn->host_exceptions);
	macho_persona_table_free(dpn->personas);
	kfree(dpn);
}

bool __darwin_bsd_dispatch(void)
{
	const struct darwin_task *dt = darwin_task(current);

	return unlikely(dt && dt->bsd_dispatch);
}

int __darwin_fs_copy(struct fs_struct *dst, struct fs_struct *src)
{
	struct darwin_fs *dfs;
	struct path root = {};

	read_seqlock_excl(&src->seq);
	if (src->darwin && src->darwin->policy_root.mnt) {
		root = src->darwin->policy_root;
		path_get(&root);
	}
	read_sequnlock_excl(&src->seq);

	if (!root.mnt)
		return 0;

	dfs = kzalloc(sizeof(*dfs), GFP_KERNEL);
	if (!dfs) {
		path_put(&root);
		return -ENOMEM;
	}
	dfs->policy_root = root;
	dst->darwin = dfs;
	return 0;
}

void __darwin_fs_free(struct fs_struct *fs)
{
	struct darwin_fs *dfs = fs->darwin;

	if (!dfs)
		return;
	fs->darwin = NULL;
	if (dfs->policy_root.dentry)
		path_put(&dfs->policy_root);
	if (dfs->saved_proc_pwd.dentry)
		path_put(&dfs->saved_proc_pwd);
	kfree(dfs);
}

int __darwin_fs_replace_root(struct darwin_fs *dfs, const struct path *old,
			     const struct path *new)
{
	if (!dfs || dfs->policy_root.dentry != old->dentry ||
	    dfs->policy_root.mnt != old->mnt)
		return 0;
	dfs->policy_root = *new;
	return 1;
}

void __darwin_fs_replace_mnt(struct darwin_fs *dfs, struct vfsmount *old_mnt,
			     struct vfsmount *new_mnt, struct vfsmount **out_old)
{
	if (dfs && dfs->policy_root.mnt == old_mnt) {
		*out_old = dfs->policy_root.mnt;
		dfs->policy_root.mnt = mntget(new_mnt);
	}
}

int darwin_set_fs_root(struct fs_struct *fs, const struct path *path)
{
	struct darwin_fs *dfs = READ_ONCE(fs->darwin);
	struct darwin_fs *alloc = NULL;
	struct path old_root, old_pwd = {};

	if (!dfs) {
		alloc = kzalloc(sizeof(*alloc), GFP_KERNEL);
		if (!alloc)
			return -ENOMEM;
	}

	path_get(path);
	write_seqlock(&fs->seq);
	if (!fs->darwin) {
		fs->darwin = alloc;
		alloc = NULL;
	}
	dfs = fs->darwin;
	if (!dfs->policy_root.mnt) {
		dfs->policy_root = fs->root;
		path_get(&dfs->policy_root);
	} else {
		/* XNU also changes the working directory on subsequent chroots. */
		old_pwd = fs->pwd;
		fs->pwd = *path;
		path_get(path);
	}
	old_root = fs->root;
	fs->root = *path;
	write_sequnlock(&fs->seq);

	kfree(alloc);
	if (old_root.dentry)
		path_put(&old_root);
	if (old_pwd.dentry)
		path_put(&old_pwd);
	return 0;
}

void darwin_get_policy_root(struct fs_struct *fs, struct path *root)
{
	read_seqlock_excl(&fs->seq);
	*root = (fs->darwin && fs->darwin->policy_root.mnt) ?
		fs->darwin->policy_root : fs->root;
	path_get(root);
	read_sequnlock_excl(&fs->seq);
}

static bool darwin_task_exec_loading(struct task_struct *task)
{
	bool loading;

	rcu_read_lock();
	loading = READ_ONCE(darwin_proc_ro(task->signal)->exec_loading);
	rcu_read_unlock();
	return loading;
}

int darwin_wait_exec_ready(struct task_struct *task)
{
	if (same_thread_group(task, current) ||
	    likely(!darwin_task_exec_loading(task)))
		return 0;
	return wait_event_killable(darwin_exec_wq,
				   !darwin_task_exec_loading(task));
}

void darwin_finish_exec_loading(struct darwin_proc *dp)
{
	if (dp && READ_ONCE(dp->exec_loading)) {
		smp_store_release(&dp->exec_loading, false);
		wake_up_all(&darwin_exec_wq);
	}
}
