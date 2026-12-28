// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin in-kernel Persona registry and BSD syscall 494 (persona).
 */
#include <linux/cleanup.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_persona.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/user.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

#define MACHO_PERSONA_MAXLOGNAME	255U
#define MACHO_PERSONA_MAXPATHLEN	1024U
#define MACHO_PERSONA_FIRST_ID		501U
#define MACHO_PERSONA_ID_STEP		10U
#define MACHO_MAX_PERSONAS		512U

struct macho_kpersona_info {
	u32 persona_info_version;
	u32 persona_id;
	s32 persona_type;
	u32 persona_gid;
	u32 persona_ngroups;
	u32 persona_groups[16];
	u32 persona_gmuid;
	char persona_name[MACHO_PERSONA_MAXLOGNAME + 1];
	u32 persona_uid;
};

#define MACHO_KPERSONA_INFO_V1_SIZE \
	offsetof(struct macho_kpersona_info, persona_uid)
#define MACHO_KPERSONA_INFO_V2_SIZE \
	sizeof(struct macho_kpersona_info)

static_assert(offsetof(struct macho_kpersona_info, persona_info_version) == 0);
static_assert(offsetof(struct macho_kpersona_info, persona_id) == 4);
static_assert(offsetof(struct macho_kpersona_info, persona_type) == 8);
static_assert(offsetof(struct macho_kpersona_info, persona_gid) == 12);
static_assert(offsetof(struct macho_kpersona_info, persona_ngroups) == 16);
static_assert(offsetof(struct macho_kpersona_info, persona_groups) == 20);
static_assert(offsetof(struct macho_kpersona_info, persona_gmuid) == 84);
static_assert(offsetof(struct macho_kpersona_info, persona_name) == 88);
static_assert(MACHO_KPERSONA_INFO_V1_SIZE == 344);
static_assert(MACHO_KPERSONA_INFO_V2_SIZE == 348);

struct macho_persona_entry {
	struct list_head node;
	u32 id;
	s32 type;
	u32 uid;
	char name[MACHO_PERSONA_MAXLOGNAME + 1];
	char *path;
};

struct macho_persona_table {
	struct mutex lock;
	struct list_head list;
	unsigned int count;
	u32 next_id;
};

static struct macho_persona_table *macho_persona_table_ro(void)
{
	const struct darwin_pid_ns *dpn =
		darwin_pid_ns(task_active_pid_ns(current));

	return dpn ? READ_ONCE(dpn->personas) : NULL;
}

static struct macho_persona_table *macho_persona_table_ensure(void)
{
	struct darwin_pid_ns *dpn =
		darwin_pid_ns_ensure(task_active_pid_ns(current));
	struct macho_persona_table *tbl, *old;

	if (!dpn)
		return NULL;
	tbl = READ_ONCE(dpn->personas);
	if (tbl)
		return tbl;

	tbl = kzalloc(sizeof(*tbl), GFP_KERNEL);
	if (!tbl)
		return NULL;
	mutex_init(&tbl->lock);
	INIT_LIST_HEAD(&tbl->list);
	tbl->next_id = MACHO_PERSONA_FIRST_ID;

	old = cmpxchg_release(&dpn->personas, NULL, tbl);
	if (unlikely(old)) {
		mutex_destroy(&tbl->lock);
		kfree(tbl);
		return old;
	}
	return tbl;
}

void macho_persona_table_free(struct macho_persona_table *table)
{
	struct macho_persona_entry *entry, *tmp;

	if (!table)
		return;
	list_for_each_entry_safe(entry, tmp, &table->list, node) {
		list_del(&entry->node);
		kfree(entry->path);
		kfree(entry);
	}
	mutex_destroy(&table->lock);
	kfree(table);
}

bool macho_persona_privileged(void)
{
	static const char entitlement[] = "com.apple.private.persona-mgmt";

	if (from_kuid(current_user_ns(), current_euid()) == 0)
		return true;
	return macho_sandbox_entitlement(current->mm, entitlement,
					 sizeof(entitlement) - 1) == 1;
}

static struct macho_persona_entry *
macho_persona_find_locked(struct macho_persona_table *tbl, u32 id)
{
	struct macho_persona_entry *entry;

	if (!tbl || id == 0 || id == MACHO_PERSONA_ID_NONE)
		return NULL;
	list_for_each_entry(entry, &tbl->list, node) {
		if (entry->id == id)
			return entry;
	}
	return NULL;
}

bool macho_persona_exists(u32 id)
{
	struct macho_persona_table *tbl = macho_persona_table_ro();

	if (!tbl || id == 0 || id == MACHO_PERSONA_ID_NONE)
		return false;
	guard(mutex)(&tbl->lock);
	return macho_persona_find_locked(tbl, id) != NULL;
}

u32 macho_current_persona_id(void)
{
	const struct darwin_task *dt = darwin_task(current);

	if (unlikely(dt && READ_ONCE(dt->has_adopted_persona)))
		return READ_ONCE(dt->adopted_persona_id);
	return READ_ONCE(darwin_proc_ro(current->signal)->persona_id);
}

static int macho_kpersona_copyin(const void __user *infop,
				 struct macho_kpersona_info *kinfo)
{
	size_t copy_len;
	u32 version;

	if (!infop)
		return -EINVAL;
	memset(kinfo, 0, sizeof(*kinfo));
	kinfo->persona_uid = MACHO_KAUTH_UID_NONE;

	if (get_user(version, (const u32 __user *)infop))
		return -EFAULT;
	switch (version) {
	case MACHO_PERSONA_INFO_V1:
		copy_len = MACHO_KPERSONA_INFO_V1_SIZE;
		break;
	case MACHO_PERSONA_INFO_V2:
		copy_len = MACHO_KPERSONA_INFO_V2_SIZE;
		break;
	default:
		return -EINVAL;
	}
	if (copy_from_user(kinfo, infop, copy_len))
		return -EFAULT;
	kinfo->persona_name[MACHO_PERSONA_MAXLOGNAME] = '\0';
	return 0;
}

static int macho_kpersona_copyout(const struct macho_kpersona_info *src,
				  void __user *infop)
{
	struct macho_kpersona_info out = *src;
	size_t copy_len;
	u32 version;

	if (!infop)
		return -EINVAL;
	if (get_user(version, (const u32 __user *)infop))
		return -EFAULT;
	switch (version) {
	case MACHO_PERSONA_INFO_V1:
		copy_len = MACHO_KPERSONA_INFO_V1_SIZE;
		break;
	case MACHO_PERSONA_INFO_V2:
		copy_len = MACHO_KPERSONA_INFO_V2_SIZE;
		break;
	default:
		return -EINVAL;
	}
	out.persona_info_version = version;
	return copy_to_user(infop, &out, copy_len) ? -EFAULT : 0;
}

static void macho_kpersona_populate(struct macho_kpersona_info *kinfo,
				    const struct macho_persona_entry *entry)
{
	memset(kinfo, 0, sizeof(*kinfo));
	kinfo->persona_info_version = MACHO_PERSONA_INFO_V2;
	kinfo->persona_id = entry->id;
	kinfo->persona_type = entry->type;
	kinfo->persona_uid = entry->uid;
	strscpy(kinfo->persona_name, entry->name, sizeof(kinfo->persona_name));
}

static long macho_persona_alloc_op(void __user *infop, u32 __user *idp,
				   const char __user *pathp, bool with_path)
{
	struct macho_kpersona_info kinfo;
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry, *iter;
	char *path_copy = NULL;
	bool explicit_id;
	u32 assigned_id;
	int err;

	if (!macho_persona_privileged())
		return -EPERM;
	if (!infop || !idp || (with_path && !pathp))
		return -EINVAL;

	err = macho_kpersona_copyin(infop, &kinfo);
	if (err)
		return err;
	if (kinfo.persona_type < MACHO_PERSONA_TYPE_MIN ||
	    kinfo.persona_type > MACHO_PERSONA_TYPE_MAX)
		return -EINVAL;

	if (with_path) {
		char *buf __free(kfree) = kmalloc(MACHO_PERSONA_MAXPATHLEN,
						  GFP_KERNEL);
		long slen;

		if (!buf)
			return -ENOMEM;
		slen = strncpy_from_user(buf, pathp, MACHO_PERSONA_MAXPATHLEN);
		if (slen < 0)
			return slen;
		if (slen >= MACHO_PERSONA_MAXPATHLEN)
			return -ENAMETOOLONG;
		if (slen == 0 || buf[0] != '/')
			return -EINVAL;
		path_copy = kstrdup(buf, GFP_KERNEL);
		if (!path_copy)
			return -ENOMEM;
	}

	tbl = macho_persona_table_ensure();
	if (!tbl) {
		kfree(path_copy);
		return -ENOMEM;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		kfree(path_copy);
		return -ENOMEM;
	}
	entry->type = kinfo.persona_type;
	entry->uid = kinfo.persona_uid;
	entry->path = path_copy;
	strscpy(entry->name, kinfo.persona_name, sizeof(entry->name));

	explicit_id = kinfo.persona_id != 0 &&
		      kinfo.persona_id != MACHO_PERSONA_ID_NONE;

	mutex_lock(&tbl->lock);
	if (tbl->count >= MACHO_MAX_PERSONAS) {
		mutex_unlock(&tbl->lock);
		kfree(entry->path);
		kfree(entry);
		return -EBUSY;
	}

	if (entry->name[0] != '\0') {
		list_for_each_entry(iter, &tbl->list, node) {
			if (!strcmp(iter->name, entry->name)) {
				mutex_unlock(&tbl->lock);
				kfree(entry->path);
				kfree(entry);
				return -EEXIST;
			}
		}
	}

	if (explicit_id) {
		if (macho_persona_find_locked(tbl, kinfo.persona_id)) {
			mutex_unlock(&tbl->lock);
			kfree(entry->path);
			kfree(entry);
			return -EEXIST;
		}
		assigned_id = kinfo.persona_id;
	} else {
		assigned_id = tbl->next_id;
		for (;;) {
			if (assigned_id == 0 || assigned_id >= 0x7fffffffU)
				assigned_id = MACHO_PERSONA_FIRST_ID;
			if (!macho_persona_find_locked(tbl, assigned_id))
				break;
			assigned_id += MACHO_PERSONA_ID_STEP;
		}
		tbl->next_id = assigned_id + MACHO_PERSONA_ID_STEP;
		if (tbl->next_id == 0 || tbl->next_id >= 0x7fffffffU)
			tbl->next_id = MACHO_PERSONA_FIRST_ID;
	}

	entry->id = assigned_id;
	list_add_tail(&entry->node, &tbl->list);
	tbl->count++;
	mutex_unlock(&tbl->lock);

	kinfo.persona_id = assigned_id;
	if (put_user(assigned_id, idp))
		err = -EFAULT;
	else
		err = macho_kpersona_copyout(&kinfo, infop);

	if (unlikely(err)) {
		mutex_lock(&tbl->lock);
		list_for_each_entry(iter, &tbl->list, node) {
			if (iter == entry) {
				list_del(&entry->node);
				tbl->count--;
				kfree(entry->path);
				kfree(entry);
				break;
			}
		}
		mutex_unlock(&tbl->lock);
		return err;
	}

	return 0;
}

static long macho_persona_dealloc_op(const u32 __user *idp)
{
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry;
	u32 id;

	if (!macho_persona_privileged())
		return -EPERM;
	if (!idp)
		return -EINVAL;
	if (get_user(id, idp))
		return -EFAULT;

	tbl = macho_persona_table_ro();
	if (!tbl)
		return -ESRCH;

	mutex_lock(&tbl->lock);
	entry = macho_persona_find_locked(tbl, id);
	if (!entry) {
		mutex_unlock(&tbl->lock);
		return -ESRCH;
	}
	list_del(&entry->node);
	tbl->count--;
	mutex_unlock(&tbl->lock);

	kfree(entry->path);
	kfree(entry);
	return 0;
}

static long macho_persona_get_op(u32 __user *idp)
{
	u32 id;

	if (!idp)
		return -EINVAL;
	id = macho_current_persona_id();
	if (!macho_persona_exists(id))
		return -ESRCH;
	return put_user(id, idp) ? -EFAULT : 0;
}

static long macho_persona_info_op(const u32 __user *idp, void __user *infop)
{
	struct macho_kpersona_info kinfo;
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry;
	u32 id;

	if (!idp || !infop)
		return -EINVAL;
	if (get_user(id, idp))
		return -EFAULT;
	if (!id)
		id = macho_current_persona_id();

	tbl = macho_persona_table_ro();
	if (!tbl)
		return -ESRCH;

	scoped_guard(mutex, &tbl->lock) {
		entry = macho_persona_find_locked(tbl, id);
		if (!entry)
			return -ESRCH;
		macho_kpersona_populate(&kinfo, entry);
	}
	return macho_kpersona_copyout(&kinfo, infop);
}

static long macho_persona_pidinfo_op(const u32 __user *idp, void __user *infop)
{
	struct macho_kpersona_info kinfo;
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry;
	u32 raw_pid, target_id = MACHO_PERSONA_ID_NONE;
	pid_t pid;

	if (!idp || !infop)
		return -EINVAL;
	if (get_user(raw_pid, idp))
		return -EFAULT;
	pid = (pid_t)raw_pid;
	if (pid <= 0)
		return -ESRCH;

	scoped_guard(rcu) {
		struct task_struct *task = find_task_by_vpid(pid);

		if (!task || (READ_ONCE(task->flags) & PF_EXITING))
			return -ESRCH;
		target_id = READ_ONCE(darwin_proc_rcu_ro(task->signal)->persona_id);
	}
	if (target_id == 0 || target_id == MACHO_PERSONA_ID_NONE)
		return -ESRCH;

	tbl = macho_persona_table_ro();
	if (!tbl)
		return -ESRCH;

	scoped_guard(mutex, &tbl->lock) {
		entry = macho_persona_find_locked(tbl, target_id);
		if (!entry)
			return -ESRCH;
		macho_kpersona_populate(&kinfo, entry);
	}
	return macho_kpersona_copyout(&kinfo, infop);
}

static long macho_persona_getpath_op(const u32 __user *idp, char __user *pathp)
{
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry;
	char *path_copy = NULL;
	u32 id;

	if (!idp || !pathp)
		return -EINVAL;
	if (get_user(id, idp))
		return -EFAULT;
	if (!id)
		id = macho_current_persona_id();

	tbl = macho_persona_table_ro();
	if (!tbl)
		return -ESRCH;

	mutex_lock(&tbl->lock);
	entry = macho_persona_find_locked(tbl, id);
	if (!entry) {
		mutex_unlock(&tbl->lock);
		return -ESRCH;
	}
	if (!entry->path) {
		mutex_unlock(&tbl->lock);
		return -ENOENT;
	}
	path_copy = kstrdup(entry->path, GFP_KERNEL);
	mutex_unlock(&tbl->lock);

	if (!path_copy)
		return -ENOMEM;
	if (copy_to_user(pathp, path_copy, strlen(path_copy) + 1)) {
		kfree(path_copy);
		return -EFAULT;
	}
	kfree(path_copy);
	return 0;
}

static long macho_persona_find_op(u32 operation, const void __user *infop,
				  u32 __user *idp, size_t __user *idlenp)
{
	struct macho_kpersona_info kinfo;
	struct macho_persona_table *tbl;
	struct macho_persona_entry *entry;
	u32 *ids __free(kfree) = NULL;
	size_t u_idlen, cap, found = 0;
	bool has_name, has_id, has_type = false;
	int err = 0;

	if (!idlenp)
		return -EINVAL;
	if (get_user(u_idlen, idlenp))
		return -EFAULT;

	if (infop) {
		err = macho_kpersona_copyin(infop, &kinfo);
		if (err) {
			(void)put_user(0, idlenp);
			return err;
		}
	} else if (operation == MACHO_PERSONA_OP_FIND_BY_TYPE && idp) {
		u32 raw_type;

		if (get_user(raw_type, idp))
			return -EFAULT;
		memset(&kinfo, 0, sizeof(kinfo));
		kinfo.persona_id = MACHO_PERSONA_ID_NONE;
		kinfo.persona_type = (s32)raw_type;
	} else {
		(void)put_user(0, idlenp);
		return -EINVAL;
	}

	has_name = kinfo.persona_name[0] != '\0';
	has_id = kinfo.persona_id != 0 &&
		 kinfo.persona_id != MACHO_PERSONA_ID_NONE;
	if (kinfo.persona_type != 0) {
		if (kinfo.persona_type < MACHO_PERSONA_TYPE_MIN ||
		    kinfo.persona_type > MACHO_PERSONA_TYPE_MAX) {
			(void)put_user(0, idlenp);
			return -EINVAL;
		}
		has_type = true;
	}
	if (!has_name && !has_id && !has_type) {
		(void)put_user(0, idlenp);
		return -EINVAL;
	}

	cap = min_t(size_t, u_idlen, MACHO_MAX_PERSONAS);
	if (idp && cap > 0) {
		ids = kcalloc(cap, sizeof(*ids), GFP_KERNEL);
		if (!ids) {
			(void)put_user(0, idlenp);
			return -ENOMEM;
		}
	}

	tbl = macho_persona_table_ro();
	if (tbl) {
		scoped_guard(mutex, &tbl->lock) {
			list_for_each_entry(entry, &tbl->list, node) {
				if (has_name && strcmp(entry->name, kinfo.persona_name))
					continue;
				if (has_id && entry->id != kinfo.persona_id)
					continue;
				if (has_type && entry->type != kinfo.persona_type)
					continue;
				if (ids && found < cap)
					ids[found] = entry->id;
				found++;
			}
		}
	}

	if (ids && found > 0) {
		size_t ncopy = min(found, cap);

		if (copy_to_user(idp, ids, ncopy * sizeof(*ids)))
			err = -EFAULT;
	}
	if (put_user(found, idlenp) && !err)
		err = -EFAULT;
	if (err)
		return err;
	return found ? 0 : -ESRCH;
}

long macho_persona(u32 operation, u32 flags, void __user *infop,
		   u32 __user *idp, size_t __user *idlenp, char __user *pathp)
{
	if (flags != 0)
		return -EINVAL;

	switch (operation) {
	case MACHO_PERSONA_OP_ALLOC:
		return macho_persona_alloc_op(infop, idp, NULL, false);
	case MACHO_PERSONA_OP_PALLOC:
		return macho_persona_alloc_op(infop, idp, pathp, true);
	case MACHO_PERSONA_OP_DEALLOC:
		return macho_persona_dealloc_op(idp);
	case MACHO_PERSONA_OP_GET:
		return macho_persona_get_op(idp);
	case MACHO_PERSONA_OP_INFO:
		return macho_persona_info_op(idp, infop);
	case MACHO_PERSONA_OP_PIDINFO:
		return macho_persona_pidinfo_op(idp, infop);
	case MACHO_PERSONA_OP_FIND:
	case MACHO_PERSONA_OP_FIND_BY_TYPE:
		return macho_persona_find_op(operation, infop, idp, idlenp);
	case MACHO_PERSONA_OP_GETPATH:
		return macho_persona_getpath_op(idp, pathp);
	default:
		return -ENOSYS;
	}
}

int macho_spawn_validate_persona(const void __user *addr, u64 size,
				 struct macho_spawn_persona_info *out,
				 bool *has_out)
{
	*has_out = false;
	if (!size || !addr)
		return 0;
	if (size != sizeof(*out))
		return -ERANGE;
	if (!macho_persona_privileged())
		return -EPERM;
	if (copy_from_user(out, addr, sizeof(*out)))
		return -EFAULT;
	if (out->flags & ~MACHO_SPAWN_PERSONA_ALL_FLAGS)
		return -EINVAL;
	if ((out->flags & MACHO_SPAWN_PERSONA_GROUPS) &&
	    out->ngroups > ARRAY_SIZE(out->groups))
		return -EINVAL;
	if (!macho_persona_exists(out->id))
		return -ESRCH;
	if (from_kuid(current_user_ns(), current_euid()) != 0 &&
	    (((out->flags & MACHO_SPAWN_PERSONA_UID) && out->uid == 0) ||
	     ((out->flags & MACHO_SPAWN_PERSONA_GID) && out->gid == 0)))
		return -EPERM;

	*has_out = true;
	return 0;
}

int macho_spawn_apply_persona(const struct macho_spawn_persona_info *pinfo)
{
	struct darwin_proc *dp;
	const struct cred *old;
	struct cred *new;
	struct user_namespace *ns;
	int err;

	if (!macho_persona_exists(pinfo->id))
		return -ESRCH;

	dp = darwin_proc_ensure(current->signal);
	if (!dp)
		return -ENOMEM;
	WRITE_ONCE(dp->persona_id, pinfo->id);

	if (!(pinfo->flags & (MACHO_SPAWN_PERSONA_UID |
			      MACHO_SPAWN_PERSONA_GID |
			      MACHO_SPAWN_PERSONA_GROUPS)))
		return 0;

	new = prepare_creds();
	if (!new)
		return -ENOMEM;
	old = current_cred();
	ns = new->user_ns;

	if (pinfo->flags & MACHO_SPAWN_PERSONA_GROUPS) {
		struct group_info *gi = groups_alloc(pinfo->ngroups);

		if (!gi) {
			abort_creds(new);
			return -ENOMEM;
		}
		for (u32 i = 0; i < pinfo->ngroups; i++) {
			kgid_t kgid = make_kgid(ns, pinfo->groups[i]);

			if (!gid_valid(kgid)) {
				put_group_info(gi);
				abort_creds(new);
				return -EINVAL;
			}
			gi->gid[i] = kgid;
		}
		groups_sort(gi);
		set_groups(new, gi);
		put_group_info(gi);
	}

	if (pinfo->flags & MACHO_SPAWN_PERSONA_GID) {
		kgid_t kgid = make_kgid(ns, pinfo->gid);

		if (!gid_valid(kgid)) {
			abort_creds(new);
			return -EINVAL;
		}
		new->gid = kgid;
		new->egid = kgid;
		new->sgid = kgid;
		new->fsgid = kgid;
	}

	if (pinfo->flags & MACHO_SPAWN_PERSONA_UID) {
		kuid_t kuid = make_kuid(ns, pinfo->uid);

		if (!uid_valid(kuid)) {
			abort_creds(new);
			return -EINVAL;
		}
		if (!uid_eq(kuid, new->uid)) {
			struct user_struct *user = alloc_uid(kuid);

			if (!user) {
				abort_creds(new);
				return -EAGAIN;
			}
			free_uid(new->user);
			new->user = user;
		}
		new->uid = kuid;
		new->euid = kuid;
		new->suid = kuid;
		new->fsuid = kuid;

		err = security_task_fix_setuid(new, old, LSM_SETID_RES);
		if (err < 0) {
			abort_creds(new);
			return err;
		}
		err = set_cred_ucounts(new);
		if (err < 0) {
			abort_creds(new);
			return err;
		}
	}

	return commit_creds(new);
}
