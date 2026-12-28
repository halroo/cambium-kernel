// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin Process Responsibility tracking, chain resolution, attribution, and
 * __mac_syscall("Quarantine", 180..187, ...) operations.
 */

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/macho_audit.h>
#include <linux/macho_cred.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_proc.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_security_bridge.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "macho_plist_xml.h"

#define ENT_XPCPROXY		"com.apple.private.xpc.is.xpcproxy"
#define ENT_SET_ARBITRARY	"com.apple.private.responsibility.set-arbitrary"
#define ENT_SET_TO_OTHER	"com.apple.private.responsibility.set-to-other"
#define ENT_SET_TO_SELF		"com.apple.private.responsibility.set-to-self"
#define ENT_SET_TO_SELF_LAUNCH	"com.apple.private.responsibility.set-to-self.at-launch"
#define ENT_SET_HOSTED_PROPS	"com.apple.private.responsibility.set-hosted-properties"

struct macho_resp_str {
	refcount_t	refs;
	struct rcu_head	rcu;
	u32		len;
	char		str[];
};

struct macho_resp_state {
	struct rcu_head		rcu;
	bool			has_leader;
	bool			initialized;
	pid_t			leader_pid;
	u64			leader_unique_id;
	struct macho_resp_str	*hosted_path;
	struct macho_resp_str	*hosted_team_id;
};

struct qtn_resp_get_args {
	s64	pid;
	u64	pid_out;
	u64	unique_out;
	u64	path_len_inout;
	u64	path_buf;
};
static_assert(sizeof(struct qtn_resp_get_args) == 40);

struct qtn_resp_set_args {
	s64	target_pid;
	s64	responsible_pid;
};
static_assert(sizeof(struct qtn_resp_set_args) == 16);

struct qtn_resp_set_token_args {
	u64	responsible_pid;
	u64	responsible_pidversion;
};
static_assert(sizeof(struct qtn_resp_set_token_args) == 16);

struct qtn_resp_attribution_args {
	u64	target_pid;
	u64	target_pidversion;
	u64	out_responsible_token;
	u64	inout_binary_path_len;
	u64	out_binary_path_buf;
	u64	out_binary_offset;
	u64	inout_team_id_len;
	u64	out_team_id_buf;
	u64	inout_signing_id_len;
	u64	out_signing_id_buf;
	u64	out_user_uuid;
	u64	out_binary_flags;
	u64	inout_entitlements_len;
	u64	out_entitlements_buf;
	u64	inout_hosted_path_len;
	u64	out_hosted_path_buf;
	u64	out_persistent_id;
	u64	out_platform;
	u64	out_sdk;
	u64	out_csflags;
	u64	out_binary_fsid_val0;
	u64	out_binary_objid;
	u64	inout_hosted_team_len;
	u64	out_hosted_team_buf;
	u64	out_binary_id_valid;
};
static_assert(sizeof(struct qtn_resp_attribution_args) == 200);
static_assert(offsetof(struct qtn_resp_attribution_args, out_binary_id_valid) == 0xc0);

static struct macho_resp_str *resp_str_alloc(const char *s, size_t len)
{
	struct macho_resp_str *rs;

	rs = kmalloc(struct_size(rs, str, len + 1), GFP_KERNEL_ACCOUNT);
	if (!rs)
		return NULL;
	refcount_set(&rs->refs, 1);
	rs->len = (u32)len;
	memcpy(rs->str, s, len);
	rs->str[len] = '\0';
	return rs;
}

static struct macho_resp_str *resp_str_get(struct macho_resp_str *rs)
{
	if (rs)
		refcount_inc(&rs->refs);
	return rs;
}

static void resp_str_put_rcu(struct macho_resp_str *rs)
{
	if (rs && refcount_dec_and_test(&rs->refs))
		kfree_rcu(rs, rcu);
}

static void resp_state_free_rcu(struct rcu_head *rcu)
{
	struct macho_resp_state *st =
		container_of(rcu, struct macho_resp_state, rcu);

	resp_str_put_rcu(st->hosted_path);
	resp_str_put_rcu(st->hosted_team_id);
	kfree(st);
}

static u64 resp_task_unique_id_rcu(struct task_struct *leader)
{
	struct pid *tgid = task_tgid(leader);

	return tgid ? tgid->ino : 0;
}

static bool resp_leader_is_live_rcu(struct task_struct *leader)
{
	return leader && !(READ_ONCE(leader->flags) & PF_KTHREAD) &&
	       thread_group_leader(leader) && leader->signal &&
	       atomic_read(&leader->signal->live) > 0 &&
	       resp_task_unique_id_rcu(leader) != 0;
}

static struct task_struct *resp_find_get_live_leader(pid_t pid, u64 *out_uid)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct task_struct *leader;
	u64 uid = 0;

	if (pid <= 0 || !ns)
		return NULL;

	rcu_read_lock();
	leader = pid_task(find_pid_ns(pid, ns), PIDTYPE_TGID);
	if (resp_leader_is_live_rcu(leader) &&
	    task_active_pid_ns(leader) == ns) {
		uid = resp_task_unique_id_rcu(leader);
		if (uid)
			get_task_struct(leader);
		else
			leader = NULL;
	} else {
		leader = NULL;
	}
	rcu_read_unlock();

	if (leader && out_uid)
		*out_uid = uid;
	return leader;
}

static struct mm_struct *resp_pin_leader_mm(struct task_struct *leader,
					    struct task_struct **out_thread)
{
	struct task_struct *t;
	struct mm_struct *mm = NULL;

	if (out_thread)
		*out_thread = NULL;

	if (same_thread_group(leader, current) && current->mm &&
	    mmget_not_zero(current->mm)) {
		if (out_thread)
			*out_thread = get_task_struct(current);
		return current->mm;
	}

	rcu_read_lock();
	for_each_thread(leader, t) {
		if (!macho_thread_is_user(t) || READ_ONCE(t->exit_state) ||
		    (READ_ONCE(t->flags) & PF_EXITING))
			continue;
		task_lock(t);
		if (t->mm && mmget_not_zero(t->mm)) {
			mm = t->mm;
			if (out_thread)
				*out_thread = get_task_struct(t);
			task_unlock(t);
			break;
		}
		task_unlock(t);
	}
	rcu_read_unlock();
	return mm;
}

/*
 * Check whether @task holds boolean entitlement @key == true in sleepable
 * context. Uses the fast DER snapshot first and falls back to AMFI XML
 * attribution facts when DER entitlements are not populated on @mm.
 */
static bool resp_task_has_bool_entitlement(struct task_struct *task,
					   const char *key, size_t key_len)
{
	struct macho_cs_attribution_facts facts = {};
	struct macho_plist_xml doc = {};
	struct mm_struct *mm;
	bool matched = false;
	int der_res = -EOPNOTSUPP;

	if (!task || !key || !key_len)
		return false;

	mm = resp_pin_leader_mm(task->group_leader, NULL);
	if (mm) {
		der_res = macho_sandbox_entitlement(mm, key, key_len);
		mmput(mm);
		if (der_res == 1)
			return true;
		if (der_res == 0)
			return false;
	}

	if (macho_amfi_get_task_attribution_facts(task->group_leader, true,
						  &facts) == 0 &&
	    facts.entitlements_xml && facts.entitlements_xml_len) {
		if (macho_plist_xml_parse(&doc, facts.entitlements_xml,
					  facts.entitlements_xml_len) == 0) {
			const struct macho_plist_xml_node *root =
				macho_plist_xml_resolve(doc.root);

			if (root && root->type == MACHO_PLIST_XML_DICT) {
				const struct macho_plist_xml_node *val =
					macho_plist_xml_resolve(
						macho_plist_xml_dict_find(root,
									  key));

				if (val && val->type == MACHO_PLIST_XML_BOOL &&
				    val->boolean)
					matched = true;
			}
			macho_plist_xml_destroy(&doc);
		}
	}
	kfree(facts.entitlements_xml);
	return matched;
}

#define resp_caller_entitled(lit) \
	resp_task_has_bool_entitlement(current, (lit), sizeof(lit) - 1)

/*
 * Resolve the effective responsible thread-group leader for @target (<= 5
 * hops, unique_id validation, cycle detection, and dead-leader fallback).
 * Completely non-sleeping and safe inside rcu_read_lock().
 */
struct task_struct *macho_responsibility_resolve_leader(struct task_struct *target)
{
	u64 visited[MACHO_RESP_MAX_HOPS + 1];
	unsigned int visited_cnt = 0;
	struct pid_namespace *ns;
	struct task_struct *cur;
	u64 cur_uid;

	if (!target)
		return NULL;

	rcu_read_lock();
	cur = target->group_leader;
	ns = task_active_pid_ns(cur);
	if (!ns || !resp_leader_is_live_rcu(cur)) {
		rcu_read_unlock();
		return NULL;
	}
	cur_uid = resp_task_unique_id_rcu(cur);
	if (!cur_uid) {
		rcu_read_unlock();
		return NULL;
	}
	visited[visited_cnt++] = cur_uid;

	for (unsigned int hops = 0; hops < MACHO_RESP_MAX_HOPS; hops++) {
		const struct darwin_proc *dp = darwin_proc_rcu(cur->signal);
		const struct macho_resp_state *rs =
			dp ? rcu_dereference(dp->responsibility) : NULL;
		struct task_struct *next;
		pid_t cur_pid;
		u64 next_uid;
		bool cycle = false;

		if (!rs || !rs->has_leader)
			break;
		cur_pid = task_tgid_nr_ns(cur, ns);
		if (rs->leader_pid == cur_pid &&
		    rs->leader_unique_id == cur_uid)
			break;
		if (rs->leader_pid <= 0 || !rs->leader_unique_id)
			break;

		next = pid_task(find_pid_ns(rs->leader_pid, ns), PIDTYPE_TGID);
		if (!resp_leader_is_live_rcu(next) ||
		    task_active_pid_ns(next) != ns)
			break;
		next_uid = resp_task_unique_id_rcu(next);
		if (next_uid != rs->leader_unique_id)
			break;

		for (unsigned int i = 0; i < visited_cnt; i++) {
			if (visited[i] == next_uid) {
				cycle = true;
				break;
			}
		}
		if (cycle)
			break;

		visited[visited_cnt++] = next_uid;
		cur = next;
		cur_uid = next_uid;
	}

	get_task_struct(cur);
	rcu_read_unlock();
	return cur;
}

bool macho_responsibility_has_entitlement(struct task_struct *subject,
					  const char *key, size_t key_len)
{
	struct task_struct *leader, *t;
	bool matched = false;

	int der_res = -EOPNOTSUPP;

	if (!subject || !key)
		return false;
	if (key_len && !key[key_len - 1])
		key_len--;
	if (!key_len)
		return false;

	leader = macho_responsibility_resolve_leader(subject);
	if (!leader)
		return false;

	rcu_read_lock();
	for_each_thread(leader, t) {
		if (!macho_thread_is_user(t) || READ_ONCE(t->exit_state) ||
		    (READ_ONCE(t->flags) & PF_EXITING))
			continue;
		task_lock(t);
		if (t->mm) {
			der_res = macho_sandbox_entitlement(t->mm, key,
							    key_len);
			matched = (der_res == 1);
			task_unlock(t);
			break;
		}
		task_unlock(t);
	}
	rcu_read_unlock();
	if (der_res == -EOPNOTSUPP && !in_atomic()) {
		char key_buf[256];

		if (key_len < sizeof(key_buf)) {
			memcpy(key_buf, key, key_len);
			key_buf[key_len] = '\0';
			matched = resp_task_has_bool_entitlement(leader,
								 key_buf,
								 key_len);
		}
	}
	put_task_struct(leader);
	return matched;
}

static int resp_set_leader(struct task_struct *target_leader,
			   pid_t resp_pid, u64 resp_uid,
			   bool require_uninitialized)
{
	struct darwin_proc *dp;
	struct macho_resp_state *new_rs, *old_rs;

	dp = darwin_proc_ensure(target_leader->signal);
	if (!dp)
		return -ENOMEM;

	new_rs = kzalloc(sizeof(*new_rs), GFP_KERNEL_ACCOUNT);
	if (!new_rs)
		return -ENOMEM;

	spin_lock(&dp->signal_lock);
	old_rs = rcu_dereference_protected(dp->responsibility,
					   lockdep_is_held(&dp->signal_lock));
	if (require_uninitialized && old_rs && old_rs->initialized) {
		spin_unlock(&dp->signal_lock);
		kfree(new_rs);
		return -EPERM;
	}
	new_rs->has_leader = true;
	new_rs->initialized = true;
	new_rs->leader_pid = resp_pid;
	new_rs->leader_unique_id = resp_uid;
	if (old_rs) {
		new_rs->hosted_path = resp_str_get(old_rs->hosted_path);
		new_rs->hosted_team_id = resp_str_get(old_rs->hosted_team_id);
	}
	rcu_assign_pointer(dp->responsibility, new_rs);
	spin_unlock(&dp->signal_lock);

	if (old_rs)
		call_rcu(&old_rs->rcu, resp_state_free_rcu);
	return 0;
}

static int resp_find_leader_by_audittoken(u64 raw_pid, u64 raw_pidversion,
					  struct task_struct **out_leader,
					  u64 *out_uid)
{
	struct task_struct *leader;
	struct mm_struct *mm;
	u64 uid = 0;
	u32 ver;
	int err;

	if (raw_pid == 0 || raw_pid > S32_MAX)
		return -ESRCH;

	leader = resp_find_get_live_leader((pid_t)raw_pid, &uid);
	if (!leader)
		return -ESRCH;

	err = darwin_wait_exec_ready(leader);
	if (err) {
		put_task_struct(leader);
		return err;
	}

	mm = resp_pin_leader_mm(leader, NULL);
	if (!mm) {
		put_task_struct(leader);
		return -ESRCH;
	}
	ver = darwin_mm_is_macho(mm) ? macho_mm_pidversion(mm) : 0;
	mmput(mm);

	if (!ver || ver != (u32)raw_pidversion) {
		put_task_struct(leader);
		return -ESRCH;
	}

	*out_leader = leader;
	if (out_uid)
		*out_uid = uid;
	return 0;
}

/* op = 180: QTN_SYSCALL_RESPONSIBILITY_GET (40 bytes) */
static long resp_op_get(const void __user *argument)
{
	struct qtn_resp_get_args req;
	struct task_struct *subj, *resp;
	pid_t resp_pid;
	u64 resp_uid;
	long ret = 0;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	/* Pairing check MUST precede dereferencing path_len_inout or PID lookup. */
	if ((!req.path_len_inout) != (!req.path_buf))
		return -ENOTSUPP;

	if (req.pid <= 0 || req.pid > S32_MAX)
		return -ESRCH;

	subj = resp_find_get_live_leader((pid_t)req.pid, NULL);
	if (!subj)
		return -ESRCH;

	resp = macho_responsibility_resolve_leader(subj);
	put_task_struct(subj);
	if (!resp)
		return -ESRCH;

	rcu_read_lock();
	resp_pid = task_tgid_vnr(resp);
	resp_uid = resp_task_unique_id_rcu(resp);
	rcu_read_unlock();
	if (resp_pid <= 0 || !resp_uid) {
		ret = -ESRCH;
		goto out_put;
	}

	if (req.path_len_inout && req.path_buf) {
		char *kbuf __free(kfree) = NULL;
		struct mm_struct *mm;
		struct file *exe;
		char *resolved;
		u64 cap, actual_len;

		if (copy_from_user(&cap, u64_to_user_ptr(req.path_len_inout),
				   sizeof(cap))) {
			ret = -EFAULT;
			goto out_put;
		}
		ret = darwin_wait_exec_ready(resp);
		if (ret)
			goto out_put;
		mm = resp_pin_leader_mm(resp, NULL);
		if (!mm) {
			ret = -ESRCH;
			goto out_put;
		}
		exe = get_mm_exe_file(mm);
		mmput(mm);
		if (!exe) {
			ret = -ESRCH;
			goto out_put;
		}
		kbuf = kmalloc(DARWIN_MAXPATHLEN, GFP_KERNEL_ACCOUNT);
		if (!kbuf) {
			fput(exe);
			ret = -ENOMEM;
			goto out_put;
		}
		resolved = macho_path_in_root(&exe->f_path, kbuf,
					      DARWIN_MAXPATHLEN);
		fput(exe);
		if (IS_ERR(resolved)) {
			ret = PTR_ERR(resolved);
			goto out_put;
		}
		actual_len = strlen(resolved) + 1;
		if (cap < actual_len) {
			if (copy_to_user(u64_to_user_ptr(req.path_len_inout),
					 &actual_len, sizeof(actual_len)))
				ret = -EFAULT;
			else
				ret = -ERANGE;
			goto out_put;
		}
		/* Copy ONLY actual_len bytes, never cap bytes. */
		if (copy_to_user(u64_to_user_ptr(req.path_buf),
				 resolved, actual_len) ||
		    copy_to_user(u64_to_user_ptr(req.path_len_inout),
				 &actual_len, sizeof(actual_len))) {
			ret = -EFAULT;
			goto out_put;
		}
	}

	if (req.pid_out) {
		s64 out_pid64 = (s64)resp_pid;

		if (copy_to_user(u64_to_user_ptr(req.pid_out),
				 &out_pid64, sizeof(out_pid64))) {
			ret = -EFAULT;
			goto out_put;
		}
	}
	if (req.unique_out) {
		if (copy_to_user(u64_to_user_ptr(req.unique_out),
				 &resp_uid, sizeof(resp_uid))) {
			ret = -EFAULT;
			goto out_put;
		}
	}

out_put:
	put_task_struct(resp);
	return ret;
}

/* op = 181: QTN_SYSCALL_RESPONSIBILITY_SET (16 bytes) */
static long resp_op_set(const void __user *argument)
{
	struct qtn_resp_set_args req;
	struct task_struct *target_leader = NULL;
	struct task_struct *resp_leader = NULL;
	bool has_arbitrary, has_xpcproxy = false;
	bool require_uninit = false;
	u64 resp_uid = 0;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	has_arbitrary = resp_caller_entitled(ENT_SET_ARBITRARY);
	if (req.target_pid == 0) {
		if (!has_arbitrary) {
			has_xpcproxy = resp_caller_entitled(ENT_XPCPROXY);
			if (!has_xpcproxy)
				return -EPERM;
			require_uninit = true;
		}
		/* Fail fast on one-time latch even before target/leader lookup. */
		if (require_uninit) {
			bool already_init;

			rcu_read_lock();
			{
				const struct darwin_proc *dp =
					darwin_proc_rcu(current->signal);
				const struct macho_resp_state *rs =
					dp ? rcu_dereference(dp->responsibility) : NULL;

				already_init = rs && rs->initialized;
			}
			rcu_read_unlock();
			if (already_init)
				return -EPERM;
		}
		target_leader = get_task_struct(current->group_leader);
	} else {
		if (!has_arbitrary)
			return -EPERM;
		if (req.target_pid < 0 || req.target_pid > S32_MAX)
			return -ESRCH;
		target_leader = resp_find_get_live_leader((pid_t)req.target_pid,
							  NULL);
		if (!target_leader)
			return -ESRCH;
	}

	if (req.responsible_pid <= 0 || req.responsible_pid > S32_MAX) {
		put_task_struct(target_leader);
		return -ESRCH;
	}
	resp_leader = resp_find_get_live_leader((pid_t)req.responsible_pid,
						&resp_uid);
	if (!resp_leader) {
		put_task_struct(target_leader);
		return -ESRCH;
	}

	ret = resp_set_leader(target_leader, (pid_t)req.responsible_pid,
			      resp_uid, require_uninit);
	put_task_struct(resp_leader);
	put_task_struct(target_leader);
	return ret;
}

static int resp_copyout_var(u64 len_uptr, u64 buf_uptr,
			    const void *data, size_t req_len,
			    bool *any_erange)
{
	u64 __user *ulen = u64_to_user_ptr(len_uptr);
	void __user *ubuf = u64_to_user_ptr(buf_uptr);
	u64 cap, out_len = req_len;

	if (!buf_uptr) {
		/*
		 * Mode A (responsibility_get_responsible_audit_token_for_audit_token)
		 * passes a non-NULL inout_binary_path_len pointing to 0 with a NULL
		 * out_binary_path_buf. Validate readability and succeed cleanly.
		 */
		if (len_uptr && copy_from_user(&cap, ulen, sizeof(cap)))
			return -EFAULT;
		return 0;
	}
	if (!len_uptr)
		return -EINVAL;
	if (copy_from_user(&cap, ulen, sizeof(cap)))
		return -EFAULT;
	if (req_len == 0) {
		if (copy_to_user(ulen, &out_len, sizeof(out_len)))
			return -EFAULT;
		return 0;
	}
	if (cap < req_len) {
		if (copy_to_user(ulen, &out_len, sizeof(out_len)))
			return -EFAULT;
		*any_erange = true;
		return 0;
	}
	if (copy_to_user(ubuf, data, req_len) ||
	    copy_to_user(ulen, &out_len, sizeof(out_len)))
		return -EFAULT;
	return 0;
}

/* op = 182: QTN_SYSCALL_RESPONSIBILITY_GET_ATTRIBUTION (200 bytes) */
static long resp_op_get_attribution(const void __user *argument)
{
	struct qtn_resp_attribution_args req;
	struct macho_cs_attribution_facts facts = {};
	struct task_struct *subj = NULL, *resp = NULL, *r_thread = NULL;
	struct mm_struct *r_mm = NULL;
	const struct cred *r_cred = NULL;
	struct macho_resp_str *hosted_path = NULL, *hosted_team = NULL;
	char *path_alloc = NULL, *exec_path = NULL;
	size_t exec_path_len = 0, team_len = 0, signing_len = 0;
	size_t hosted_path_len = 0, hosted_team_len = 0, ent_len = 0;
	u32 r_token[8] = {};
	u8 user_uuid[16] = {};
	u8 persistent_id[32] = {};
	u64 binary_offset = 0, binary_flags = 0, csflags = 0, binary_objid = 0;
	u32 platform = 0, sdk = 0;
	s32 binary_fsid_val0 = 0;
	u8 binary_id_valid = 0;
	bool want_cs_facts, any_erange = false;
	pid_t r_pid;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	ret = resp_find_leader_by_audittoken(req.target_pid,
					     req.target_pidversion,
					     &subj, NULL);
	if (ret)
		return ret;

	resp = macho_responsibility_resolve_leader(subj);
	put_task_struct(subj);
	if (!resp)
		return -ESRCH;

	ret = darwin_wait_exec_ready(resp);
	if (ret)
		goto out;

	r_mm = resp_pin_leader_mm(resp, &r_thread);
	if (!r_mm || !r_thread) {
		ret = -ESRCH;
		goto out;
	}
	r_pid = task_tgid_vnr(resp);
	if (r_pid <= 0) {
		ret = -ESRCH;
		goto out;
	}

	if (req.out_responsible_token) {
		struct user_namespace *uns = current_user_ns();
		u32 r_ver = darwin_mm_is_macho(r_mm) ?
			    macho_mm_pidversion(r_mm) : 0;
		kuid_t auid;
		u32 asid;

		r_cred = macho_get_task_cred(r_thread);
		if (!r_ver || !macho_audit_task_token(r_thread, &auid, &asid)) {
			ret = -ESRCH;
			goto out;
		}
		r_token[0] = from_kuid(uns, auid);
		r_token[1] = from_kuid_munged(uns, r_cred->euid);
		r_token[2] = from_kgid_munged(uns, r_cred->egid);
		r_token[3] = from_kuid_munged(uns, r_cred->uid);
		r_token[4] = from_kgid_munged(uns, r_cred->gid);
		r_token[5] = (u32)r_pid;
		r_token[6] = asid;
		r_token[7] = r_ver;
	}

	if (req.out_binary_path_buf || req.out_binary_fsid_val0 ||
	    req.out_binary_objid || req.out_binary_id_valid) {
		struct file *exe = get_mm_exe_file(r_mm);

		if (exe) {
			struct inode *inode = file_inode(exe);
			struct super_block *sb = inode->i_sb;

			if (!(exe->f_path.mnt->mnt_flags & MNT_INTERNAL) &&
			    macho_dev_encodable(sb->s_dev)) {
				binary_fsid_val0 =
					(s32)macho_device_number(sb->s_dev);
				binary_objid = (u64)inode->i_ino;
				binary_id_valid = 1;
			}
			if (req.out_binary_path_buf) {
				path_alloc = kmalloc(DARWIN_MAXPATHLEN,
						     GFP_KERNEL_ACCOUNT);
				if (!path_alloc) {
					fput(exe);
					ret = -ENOMEM;
					goto out;
				}
				exec_path = macho_path_in_root(&exe->f_path,
							       path_alloc,
							       DARWIN_MAXPATHLEN);
				if (!IS_ERR(exec_path))
					exec_path_len = strlen(exec_path) + 1;
				else
					exec_path = NULL;
			}
			fput(exe);
		}
	}

	rcu_read_lock();
	{
		const struct darwin_proc *dp = darwin_proc_rcu(resp->signal);
		const struct macho_resp_state *rs =
			dp ? rcu_dereference(dp->responsibility) : NULL;

		if (rs) {
			hosted_path = resp_str_get(rs->hosted_path);
			hosted_team = resp_str_get(rs->hosted_team_id);
		}
	}
	rcu_read_unlock();
	if (hosted_path)
		hosted_path_len = (size_t)hosted_path->len + 1;
	if (hosted_team)
		hosted_team_len = (size_t)hosted_team->len + 1;

	{
		const struct darwin_mm *dmm = darwin_mm_ro(r_mm);

		binary_offset = dmm->file_start;
		binary_flags = (dmm->platform_binary == 1) ? 1ULL : 0ULL;
		platform = dmm->platform;
		sdk = dmm->sdk;
	}

	want_cs_facts = req.out_binary_offset || req.out_team_id_buf ||
			req.out_signing_id_buf || req.out_binary_flags ||
			req.out_entitlements_buf || req.out_persistent_id ||
			req.out_platform || req.out_sdk || req.out_csflags;
	if (want_cs_facts &&
	    macho_amfi_get_task_attribution_facts(resp,
						  req.out_entitlements_buf != 0,
						  &facts) == 0) {
		binary_offset = facts.slice_offset;
		binary_flags = facts.is_platform_binary ? 1ULL : 0ULL;
		platform = facts.macho_platform;
		sdk = facts.macho_sdk;
		csflags = (u64)facts.csflags;
		if (facts.has_cdhash)
			memcpy(persistent_id, facts.cdhash,
			       sizeof(facts.cdhash));
		if (facts.team_id[0])
			team_len = strnlen(facts.team_id,
					   sizeof(facts.team_id)) + 1;
		if (facts.signing_id[0])
			signing_len = strnlen(facts.signing_id,
					      sizeof(facts.signing_id)) + 1;
		if (facts.entitlements_xml && facts.entitlements_xml_len)
			ent_len = facts.entitlements_xml_len;
	}

	/* Variable-length (inout_len, out_buf) pairs */
	ret = resp_copyout_var(req.inout_binary_path_len,
			       req.out_binary_path_buf,
			       exec_path, exec_path_len, &any_erange);
	if (ret)
		goto out;
	ret = resp_copyout_var(req.inout_team_id_len, req.out_team_id_buf,
			       facts.team_id, team_len, &any_erange);
	if (ret)
		goto out;
	ret = resp_copyout_var(req.inout_signing_id_len, req.out_signing_id_buf,
			       facts.signing_id, signing_len, &any_erange);
	if (ret)
		goto out;
	ret = resp_copyout_var(req.inout_entitlements_len,
			       req.out_entitlements_buf,
			       facts.entitlements_xml, ent_len, &any_erange);
	if (ret)
		goto out;
	ret = resp_copyout_var(req.inout_hosted_path_len,
			       req.out_hosted_path_buf,
			       hosted_path ? hosted_path->str : NULL,
			       hosted_path_len, &any_erange);
	if (ret)
		goto out;
	ret = resp_copyout_var(req.inout_hosted_team_len,
			       req.out_hosted_team_buf,
			       hosted_team ? hosted_team->str : NULL,
			       hosted_team_len, &any_erange);
	if (ret)
		goto out;

	/* Fixed-size scalar and struct outputs */
	if (req.out_responsible_token &&
	    copy_to_user(u64_to_user_ptr(req.out_responsible_token),
			 r_token, sizeof(r_token))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_binary_offset &&
	    copy_to_user(u64_to_user_ptr(req.out_binary_offset),
			 &binary_offset, sizeof(binary_offset))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_user_uuid &&
	    copy_to_user(u64_to_user_ptr(req.out_user_uuid),
			 user_uuid, sizeof(user_uuid))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_binary_flags &&
	    copy_to_user(u64_to_user_ptr(req.out_binary_flags),
			 &binary_flags, sizeof(binary_flags))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_persistent_id &&
	    copy_to_user(u64_to_user_ptr(req.out_persistent_id),
			 persistent_id, sizeof(persistent_id))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_platform &&
	    copy_to_user(u64_to_user_ptr(req.out_platform),
			 &platform, sizeof(platform))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_sdk &&
	    copy_to_user(u64_to_user_ptr(req.out_sdk),
			 &sdk, sizeof(sdk))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_csflags &&
	    copy_to_user(u64_to_user_ptr(req.out_csflags),
			 &csflags, sizeof(csflags))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_binary_fsid_val0 &&
	    copy_to_user(u64_to_user_ptr(req.out_binary_fsid_val0),
			 &binary_fsid_val0, sizeof(binary_fsid_val0))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_binary_objid &&
	    copy_to_user(u64_to_user_ptr(req.out_binary_objid),
			 &binary_objid, sizeof(binary_objid))) {
		ret = -EFAULT;
		goto out;
	}
	if (req.out_binary_id_valid &&
	    copy_to_user(u64_to_user_ptr(req.out_binary_id_valid),
			 &binary_id_valid, sizeof(binary_id_valid))) {
		ret = -EFAULT;
		goto out;
	}

	ret = any_erange ? -ERANGE : 0;

out:
	kfree(facts.entitlements_xml);
	kfree(path_alloc);
	resp_str_put_rcu(hosted_path);
	resp_str_put_rcu(hosted_team);
	if (r_cred)
		put_cred(r_cred);
	if (r_mm)
		mmput(r_mm);
	if (r_thread)
		put_task_struct(r_thread);
	if (resp)
		put_task_struct(resp);
	return ret;
}

/* op = 183 & op = 184: SET_AUDITTOKEN_FOR_SELF / SET_AUDITTOKEN_FOR_CALLER */
static long resp_op_set_audittoken(const void __user *argument, bool allow_xpcproxy)
{
	struct qtn_resp_set_token_args req;
	struct task_struct *resp_leader = NULL;
	bool require_uninit = false;
	u64 resp_uid = 0;
	long ret;

	if (!argument || copy_from_user(&req, argument, sizeof(req)))
		return -EFAULT;

	if (!resp_caller_entitled(ENT_SET_TO_OTHER) &&
	    !resp_caller_entitled(ENT_SET_ARBITRARY)) {
		if (!allow_xpcproxy || !resp_caller_entitled(ENT_XPCPROXY))
			return -EPERM;
		require_uninit = true;
		rcu_read_lock();
		{
			const struct darwin_proc *dp =
				darwin_proc_rcu(current->signal);
			const struct macho_resp_state *rs =
				dp ? rcu_dereference(dp->responsibility) : NULL;

			if (rs && rs->initialized) {
				rcu_read_unlock();
				return -EPERM;
			}
		}
		rcu_read_unlock();
	}

	ret = resp_find_leader_by_audittoken(req.responsible_pid,
					     req.responsible_pidversion,
					     &resp_leader, &resp_uid);
	if (ret)
		return ret;

	ret = resp_set_leader(current->group_leader,
			      (pid_t)req.responsible_pid,
			      resp_uid, require_uninit);
	put_task_struct(resp_leader);
	return ret;
}

/* op = 185: QTN_SYSCALL_RESPONSIBILITY_SET_CALLER_FOR_CALLER */
static long resp_op_set_caller_for_caller(void)
{
	pid_t self_pid;
	u64 self_uid;

	if (!resp_caller_entitled(ENT_SET_TO_SELF) &&
	    !resp_caller_entitled(ENT_SET_ARBITRARY))
		return -EPERM;

	rcu_read_lock();
	self_pid = task_tgid_vnr(current);
	self_uid = resp_task_unique_id_rcu(current->group_leader);
	rcu_read_unlock();
	if (self_pid <= 0 || !self_uid)
		return -ESRCH;

	return resp_set_leader(current->group_leader, self_pid, self_uid, false);
}

/* op = 186 & op = 187: SET_HOSTED_PATH / SET_HOSTED_TEAM_ID */
static long resp_op_set_hosted(const void __user *argument, bool is_path)
{
	size_t max_cap = is_path ? MACHO_RESP_HOSTED_PATH_MAX :
				   MACHO_RESP_HOSTED_TEAM_ID_MAX;
	struct macho_resp_str *new_str = NULL;
	struct macho_resp_state *new_rs, *old_rs;
	struct darwin_proc *dp;
	u64 str_ptr;

	if (!argument || copy_from_user(&str_ptr, argument, sizeof(str_ptr)))
		return -EFAULT;

	if (!resp_caller_entitled(ENT_SET_HOSTED_PROPS) &&
	    !resp_caller_entitled(ENT_SET_ARBITRARY))
		return -EPERM;

	if (str_ptr) {
		char *kbuf __free(kfree) = kmalloc(max_cap, GFP_KERNEL_ACCOUNT);
		long len;

		if (!kbuf)
			return -ENOMEM;
		len = strncpy_from_user(kbuf, u64_to_user_ptr(str_ptr), max_cap);
		if (len < 0)
			return len;
		if ((size_t)len >= max_cap)
			return is_path ? -ENAMETOOLONG : -ERANGE;
		new_str = resp_str_alloc(kbuf, (size_t)len);
		if (!new_str)
			return -ENOMEM;
	}

	dp = darwin_proc_ensure(current->signal);
	if (!dp) {
		resp_str_put_rcu(new_str);
		return -ENOMEM;
	}

	new_rs = kzalloc(sizeof(*new_rs), GFP_KERNEL_ACCOUNT);
	if (!new_rs) {
		resp_str_put_rcu(new_str);
		return -ENOMEM;
	}

	spin_lock(&dp->signal_lock);
	old_rs = rcu_dereference_protected(dp->responsibility,
					   lockdep_is_held(&dp->signal_lock));
	if (old_rs) {
		new_rs->has_leader = old_rs->has_leader;
		new_rs->initialized = old_rs->initialized;
		new_rs->leader_pid = old_rs->leader_pid;
		new_rs->leader_unique_id = old_rs->leader_unique_id;
		new_rs->hosted_path = is_path ? new_str :
				      resp_str_get(old_rs->hosted_path);
		new_rs->hosted_team_id = is_path ?
					 resp_str_get(old_rs->hosted_team_id) :
					 new_str;
	} else {
		if (is_path)
			new_rs->hosted_path = new_str;
		else
			new_rs->hosted_team_id = new_str;
	}
	rcu_assign_pointer(dp->responsibility, new_rs);
	spin_unlock(&dp->signal_lock);

	if (old_rs)
		call_rcu(&old_rs->rcu, resp_state_free_rcu);
	return 0;
}

long macho_responsibility_mac_syscall(int operation,
				      const void __user *argument)
{
	switch (operation) {
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_GET:
		return resp_op_get(argument);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET:
		return resp_op_set(argument);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_GET_ATTRIBUTION:
		return resp_op_get_attribution(argument);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_AUDITTOKEN_SELF:
		return resp_op_set_audittoken(argument, true);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_AUDITTOKEN_CALLER:
		return resp_op_set_audittoken(argument, false);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_CALLER_FOR_CALLER:
		return resp_op_set_caller_for_caller();
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_HOSTED_PATH:
		return resp_op_set_hosted(argument, true);
	case MACHO_QTN_SYSCALL_RESPONSIBILITY_SET_HOSTED_TEAM_ID:
		return resp_op_set_hosted(argument, false);
	default:
		return -ENOTSUPP;
	}
}

int macho_responsibility_fork(struct signal_struct *child_sig)
{
	bool has_leader = false;
	pid_t leader_pid = 0;
	u64 leader_uid = 0;
	struct darwin_proc *dst;
	struct macho_resp_state *new_rs;

	rcu_read_lock();
	{
		const struct darwin_proc *src = darwin_proc_rcu(current->signal);
		const struct macho_resp_state *rs =
			src ? rcu_dereference(src->responsibility) : NULL;

		if (rs && rs->has_leader) {
			has_leader = true;
			leader_pid = rs->leader_pid;
			leader_uid = rs->leader_unique_id;
		}
	}
	rcu_read_unlock();

	if (!has_leader)
		return 0;

	dst = darwin_proc_ensure(child_sig);
	if (!dst)
		return -ENOMEM;

	new_rs = kzalloc(sizeof(*new_rs), GFP_KERNEL_ACCOUNT);
	if (!new_rs)
		return -ENOMEM;

	new_rs->has_leader = true;
	new_rs->initialized = false;
	new_rs->leader_pid = leader_pid;
	new_rs->leader_unique_id = leader_uid;
	RCU_INIT_POINTER(dst->responsibility, new_rs);
	return 0;
}

void macho_responsibility_bprm_commit(const struct linux_binprm *bprm)
{
	const struct darwin_bprm *db = darwin_bprm_ro(bprm);
	bool disclaim = (db->spawn_qtn_flags & MACHO_QTN_SPAWN_DISCLAIM) != 0;
	bool self_at_launch = false;
	struct darwin_proc *dp;
	struct macho_resp_state *old_rs, *new_rs;

	if (!disclaim)
		self_at_launch = resp_caller_entitled(ENT_SET_TO_SELF_LAUNCH);

	if (disclaim || self_at_launch) {
		pid_t self_pid;
		u64 self_uid;

		rcu_read_lock();
		self_pid = task_tgid_vnr(current);
		self_uid = resp_task_unique_id_rcu(current->group_leader);
		rcu_read_unlock();
		if (self_pid <= 0 || !self_uid)
			return;

		dp = darwin_proc_ensure(current->signal);
		if (!dp)
			return;
		new_rs = kzalloc(sizeof(*new_rs), GFP_KERNEL_ACCOUNT);
		if (!new_rs)
			return;

		new_rs->has_leader = true;
		new_rs->initialized = true;
		new_rs->leader_pid = self_pid;
		new_rs->leader_unique_id = self_uid;

		spin_lock(&dp->signal_lock);
		old_rs = rcu_dereference_protected(dp->responsibility,
						   lockdep_is_held(&dp->signal_lock));
		rcu_assign_pointer(dp->responsibility, new_rs);
		spin_unlock(&dp->signal_lock);

		if (old_rs)
			call_rcu(&old_rs->rcu, resp_state_free_rcu);
		return;
	}

	/*
	 * Ordinary execve (or posix_spawn without DISCLAIM): retain inherited
	 * leader delegation, clear per-image hosted properties, and reset the
	 * one-time xpcproxy initialization latch for the new executable image.
	 */
	dp = darwin_proc(current->signal);
	if (!dp || !rcu_access_pointer(dp->responsibility))
		return;

	new_rs = kzalloc(sizeof(*new_rs), GFP_KERNEL_ACCOUNT);
	spin_lock(&dp->signal_lock);
	old_rs = rcu_dereference_protected(dp->responsibility,
					   lockdep_is_held(&dp->signal_lock));
	if (!old_rs || !old_rs->has_leader) {
		rcu_assign_pointer(dp->responsibility, NULL);
		spin_unlock(&dp->signal_lock);
		kfree(new_rs);
		if (old_rs)
			call_rcu(&old_rs->rcu, resp_state_free_rcu);
		return;
	}
	if (!new_rs) {
		old_rs->initialized = false;
		spin_unlock(&dp->signal_lock);
		return;
	}
	new_rs->has_leader = true;
	new_rs->initialized = false;
	new_rs->leader_pid = old_rs->leader_pid;
	new_rs->leader_unique_id = old_rs->leader_unique_id;
	rcu_assign_pointer(dp->responsibility, new_rs);
	spin_unlock(&dp->signal_lock);

	call_rcu(&old_rs->rcu, resp_state_free_rcu);
}

void macho_responsibility_exit(struct signal_struct *sig)
{
	struct darwin_proc *dp = darwin_proc(sig);
	struct macho_resp_state *rs;

	if (!dp)
		return;
	rs = rcu_dereference_protected(dp->responsibility, 1);
	RCU_INIT_POINTER(dp->responsibility, NULL);
	if (rs)
		call_rcu(&rs->rcu, resp_state_free_rcu);
}
