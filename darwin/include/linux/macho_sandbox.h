/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SANDBOX_H
#define _LINUX_MACHO_SANDBOX_H

#include <linux/errno.h>
#include <linux/types.h>
#include <linux/macho_sandbox_profile.h>

struct dentry;
struct file;
struct inode;
struct macho_sandbox_mm_cache;
struct mm_struct;
struct path;
struct qstr;
struct signal_struct;
struct sockaddr;
struct socket;
struct task_struct;
struct tty_struct;

#ifdef CONFIG_SECURITY_DARWIN_SANDBOX

#include <linux/darwin_state.h>

static __always_inline bool darwin_current_is_sandboxed(void)
{
	const struct darwin_proc *dp = darwin_proc(current->signal);

	return unlikely(dp && rcu_access_pointer(dp->sandbox));
}

bool macho_sandbox_strict_enabled(void);
bool macho_sandbox_task_confined(struct task_struct *task);
bool __macho_sandbox_op_restricted(unsigned int op);
static __always_inline bool macho_sandbox_op_restricted(unsigned int op)
{
	if (likely(!darwin_current_is_sandboxed()))
		return false;
	return __macho_sandbox_op_restricted(op);
}

int __macho_sandbox_fork(struct signal_struct *child_sig);
static __always_inline int macho_sandbox_fork(struct signal_struct *child_sig)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_fork(child_sig);
}
void macho_sandbox_exit(struct signal_struct *sig);
void macho_sandbox_unsandbox_current(void);
void macho_sandbox_mm_cache_free(struct macho_sandbox_mm_cache *cache);

/* __mac_syscall("Sandbox", ...) mediation & dispatch */
int macho_sandbox_check_mac_syscall(const char *policy_name, int operation);
long macho_sandbox_mac_syscall(int operation, const void __user *argument,
			       bool *handled);

/* General / process / syscall / code-signing / exec checks */
int __macho_sandbox_check_op(unsigned int op);
static __always_inline int macho_sandbox_check_op(unsigned int op)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_op(op);
}

int __macho_sandbox_check_target(unsigned int op, bool target_self);
static __always_inline int macho_sandbox_check_target(unsigned int op,
						      bool target_self)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_target(op, target_self);
}

int macho_sandbox_check_delegated_signal(struct task_struct *subject, struct mm_struct *mm,
					 struct task_struct *target);

int __macho_sandbox_check_target_task(unsigned int op,
				      struct task_struct *target);
static __always_inline int
macho_sandbox_check_target_task(unsigned int op, struct task_struct *target)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_target_task(op, target);
}

int __macho_sandbox_check_unix_syscall(unsigned int nr);
static __always_inline int macho_sandbox_check_unix_syscall(unsigned int nr)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_unix_syscall(nr);
}

int __macho_sandbox_check_mach_trap(unsigned int trap_nr);
static __always_inline int macho_sandbox_check_mach_trap(unsigned int trap_nr)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_mach_trap(trap_nr);
}

int __macho_sandbox_check_mig_routine(unsigned int mig_id);
static __always_inline int macho_sandbox_check_mig_routine(unsigned int mig_id)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_mig_routine(mig_id);
}

int macho_sandbox_check_csops_read(unsigned int cs_op);
int macho_sandbox_check_csops_clear_installer(bool target_self);

int __macho_sandbox_check_exec_path(unsigned int op, const struct path *path,
				    bool *unsandbox_out);
static __always_inline int
macho_sandbox_check_exec_path(unsigned int op, const struct path *path,
			      bool *unsandbox_out)
{
	if (likely(!darwin_current_is_sandboxed())) {
		if (unsandbox_out)
			*unsandbox_out = false;
		return 0;
	}
	return __macho_sandbox_check_exec_path(op, path, unsandbox_out);
}

/* VFS / path / xattr / directory-entry / fsctl / ioctl / fcntl checks */
int __macho_sandbox_check_path(unsigned int op, const struct path *path);
static __always_inline int macho_sandbox_check_path(unsigned int op,
						    const struct path *path)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_path(op, path);
}

int __macho_sandbox_check_xattr(unsigned int op, const struct path *path,
				const char *linux_xattr_name);
static __always_inline int
macho_sandbox_check_xattr(unsigned int op, const struct path *path,
			  const char *linux_xattr_name)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_xattr(op, path, linux_xattr_name);
}

int __macho_sandbox_check_entry(unsigned int op, const struct path *dir,
				const struct qstr *leaf, umode_t mode);
static __always_inline int
macho_sandbox_check_entry(unsigned int op, const struct path *dir,
			  const struct qstr *leaf, umode_t mode)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_entry(op, dir, leaf, mode);
}

int __macho_sandbox_check_fsctl(const struct path *path, unsigned int cmd);
static __always_inline int macho_sandbox_check_fsctl(const struct path *path,
						     unsigned int cmd)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_fsctl(path, cmd);
}

int __macho_sandbox_check_ioctl(const struct path *path,
				unsigned int darwin_cmd);
static __always_inline int
macho_sandbox_check_ioctl(const struct path *path, unsigned int darwin_cmd)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_ioctl(path, darwin_cmd);
}

int __macho_sandbox_check_fcntl(unsigned int darwin_cmd);
static __always_inline int macho_sandbox_check_fcntl(unsigned int darwin_cmd)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_fcntl(darwin_cmd);
}

/* PTY slave automatic read grants */
void macho_sandbox_pty_grant(struct tty_struct *master_tty,
			     struct dentry *slave_dentry);
void macho_sandbox_pty_revoke(struct tty_struct *master_tty);

/* POSIX IPC (semaphores & shared memory) */
int macho_sandbox_check_posix_ipc(unsigned int op, const char *name);

/* Mach bootstrap lookup / register */
int macho_sandbox_check_mach_lookup(const char *name, bool local);
int macho_sandbox_check_mach_register(const char *name, bool local);

/* Sysctl read / write */
int __macho_sandbox_check_sysctl(const char *name, bool write);
static __always_inline int macho_sandbox_check_sysctl(const char *name,
						      bool write)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_sysctl(name, write);
}

/* IOKit open, properties & NVRAM variables */
bool macho_sandbox_iokit_prop_allowed(const char *key, bool is_nvram_service);
bool macho_sandbox_iokit_class_prop_allowed(const char * const *classes,
					    size_t class_count,
					    const char *key,
					    bool is_nvram_service);
int macho_sandbox_check_iokit_open_service(const char * const *service_classes,
					   size_t service_class_count,
					   const char * const *conn_classes,
					   size_t conn_class_count,
					   u32 uc_type);
int macho_sandbox_check_iokit_open_uc(const char * const *uc_classes,
				      size_t uc_class_count,
				      const char * const *conn_classes,
				      size_t conn_class_count);
int macho_sandbox_check_iokit_set_prop(const char * const *classes,
				       size_t class_count,
				       const char * const *conn_classes,
				       size_t conn_class_count,
				       const char *key,
				       bool is_nvram_service);

/* Network & socket checks */
int __macho_sandbox_check_socket_create(int family, int type);
static __always_inline int macho_sandbox_check_socket_create(int family,
							     int type)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_socket_create(family, type);
}

int __macho_sandbox_check_darwin_socket_create(int darwin_domain,
					       int darwin_type, int protocol);
static __always_inline int
macho_sandbox_check_darwin_socket_create(int darwin_domain, int darwin_type,
					 int protocol)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_darwin_socket_create(darwin_domain,
							  darwin_type,
							  protocol);
}

int __macho_sandbox_check_net_inbound(struct socket *sock);
static __always_inline int macho_sandbox_check_net_inbound(struct socket *sock)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_inbound(sock);
}

int __macho_sandbox_check_net_bind_inet(struct socket *sock,
					const struct sockaddr *addr,
					int addrlen);
static __always_inline int
macho_sandbox_check_net_bind_inet(struct socket *sock,
				  const struct sockaddr *addr, int addrlen)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_bind_inet(sock, addr, addrlen);
}

int __macho_sandbox_check_net_bind_unix(const struct path *dir,
					const struct qstr *leaf);
static __always_inline int
macho_sandbox_check_net_bind_unix(const struct path *dir,
				  const struct qstr *leaf)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_bind_unix(dir, leaf);
}

int __macho_sandbox_check_net_outbound_inet(struct socket *sock,
					    const struct sockaddr *addr,
					    int addrlen);
static __always_inline int
macho_sandbox_check_net_outbound_inet(struct socket *sock,
				      const struct sockaddr *addr, int addrlen)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_outbound_inet(sock, addr, addrlen);
}

int __macho_sandbox_check_net_outbound_unix(const struct path *peer_path);
static __always_inline int
macho_sandbox_check_net_outbound_unix(const struct path *peer_path)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_outbound_unix(peer_path);
}

int __macho_sandbox_check_net_outbound_ctrl(const char *ctrl_name);
static __always_inline int
macho_sandbox_check_net_outbound_ctrl(const char *ctrl_name)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_net_outbound_ctrl(ctrl_name);
}

int __macho_sandbox_check_sockopt(struct socket *sock, int level, int optname,
				  bool set);
static __always_inline int
macho_sandbox_check_sockopt(struct socket *sock, int level, int optname,
			    bool set)
{
	if (likely(!darwin_current_is_sandboxed()))
		return 0;
	return __macho_sandbox_check_sockopt(sock, level, optname, set);
}

#else /* !CONFIG_SECURITY_DARWIN_SANDBOX */

static inline bool darwin_current_is_sandboxed(void) { return false; }

static inline bool macho_sandbox_strict_enabled(void) { return false; }
static inline bool macho_sandbox_task_confined(struct task_struct *task)
{
	return false;
}
static inline bool macho_sandbox_op_restricted(unsigned int op)
{
	return false;
}
static inline int macho_sandbox_fork(struct signal_struct *child_sig)
{
	return 0;
}
static inline void macho_sandbox_exit(struct signal_struct *sig) { }
static inline void macho_sandbox_unsandbox_current(void) { }
static inline void macho_sandbox_mm_cache_free(struct macho_sandbox_mm_cache *cache) { }
static inline int macho_sandbox_check_mac_syscall(const char *policy_name,
						  int operation)
{
	return 0;
}
static inline long macho_sandbox_mac_syscall(int operation,
					     const void __user *argument,
					     bool *handled)
{
	*handled = false;
	return -ENOSYS;
}
static inline int macho_sandbox_check_op(unsigned int op) { return 0; }
static inline int macho_sandbox_check_target(unsigned int op, bool target_self)
{
	return 0;
}
static inline int macho_sandbox_check_delegated_signal(struct task_struct *subject,
						       struct mm_struct *mm,
						       struct task_struct *target)
{
	return 0;
}
static inline int macho_sandbox_check_target_task(unsigned int op,
						  struct task_struct *target)
{
	return 0;
}
static inline int macho_sandbox_check_unix_syscall(unsigned int nr)
{
	return 0;
}
static inline int macho_sandbox_check_mach_trap(unsigned int trap_nr)
{
	return 0;
}
static inline int macho_sandbox_check_mig_routine(unsigned int mig_id)
{
	return 0;
}
static inline int macho_sandbox_check_csops_read(unsigned int cs_op)
{
	return 0;
}
static inline int macho_sandbox_check_csops_clear_installer(bool target_self)
{
	return 0;
}
static inline int macho_sandbox_check_exec_path(unsigned int op,
						const struct path *path,
						bool *unsandbox_out)
{
	if (unsandbox_out)
		*unsandbox_out = false;
	return 0;
}
static inline int macho_sandbox_check_path(unsigned int op,
					   const struct path *path)
{
	return 0;
}
static inline int macho_sandbox_check_xattr(unsigned int op,
					    const struct path *path,
					    const char *linux_xattr_name)
{
	return 0;
}
static inline int macho_sandbox_check_entry(unsigned int op,
					    const struct path *dir,
					    const struct qstr *leaf,
					    umode_t mode)
{
	return 0;
}
static inline int macho_sandbox_check_fsctl(const struct path *path,
					    unsigned int cmd)
{
	return 0;
}
static inline int macho_sandbox_check_ioctl(const struct path *path,
					    unsigned int darwin_cmd)
{
	return 0;
}
static inline int macho_sandbox_check_fcntl(unsigned int darwin_cmd)
{
	return 0;
}
static inline void macho_sandbox_pty_grant(struct tty_struct *master_tty,
					   struct dentry *slave_dentry) { }
static inline void macho_sandbox_pty_revoke(struct tty_struct *master_tty) { }
static inline int macho_sandbox_check_posix_ipc(unsigned int op,
						const char *name)
{
	return 0;
}
static inline int macho_sandbox_check_mach_lookup(const char *name, bool local)
{
	return 0;
}
static inline int macho_sandbox_check_mach_register(const char *name,
						    bool local)
{
	return 0;
}
static inline int macho_sandbox_check_sysctl(const char *name, bool write)
{
	return 0;
}
static inline bool macho_sandbox_iokit_prop_allowed(const char *key,
						    bool is_nvram_service)
{
	return true;
}
static inline bool macho_sandbox_iokit_class_prop_allowed(
	const char * const *classes, size_t class_count,
	const char *key, bool is_nvram_service)
{
	return true;
}
static inline int macho_sandbox_check_iokit_open_service(
	const char * const *service_classes, size_t service_class_count,
	const char * const *conn_classes, size_t conn_class_count, u32 uc_type)
{
	return 0;
}
static inline int macho_sandbox_check_iokit_open_uc(
	const char * const *uc_classes, size_t uc_class_count,
	const char * const *conn_classes, size_t conn_class_count)
{
	return 0;
}
static inline int macho_sandbox_check_iokit_set_prop(
	const char * const *classes, size_t class_count,
	const char * const *conn_classes, size_t conn_class_count,
	const char *key, bool is_nvram_service)
{
	return 0;
}
static inline int macho_sandbox_check_socket_create(int family, int type)
{
	return 0;
}
static inline int macho_sandbox_check_darwin_socket_create(int darwin_domain,
							   int darwin_type,
							   int protocol)
{
	return 0;
}
static inline int macho_sandbox_check_net_inbound(struct socket *sock)
{
	return 0;
}
static inline int macho_sandbox_check_net_bind_inet(struct socket *sock,
						    const struct sockaddr *addr,
						    int addrlen)
{
	return 0;
}
static inline int macho_sandbox_check_net_bind_unix(const struct path *dir,
						    const struct qstr *leaf)
{
	return 0;
}
static inline int macho_sandbox_check_net_outbound_inet(struct socket *sock,
							const struct sockaddr *addr,
							int addrlen)
{
	return 0;
}
static inline int macho_sandbox_check_net_outbound_unix(const struct path *peer_path)
{
	return 0;
}
static inline int macho_sandbox_check_net_outbound_ctrl(const char *ctrl_name)
{
	return 0;
}
static inline int macho_sandbox_check_sockopt(struct socket *sock, int level,
					      int optname, bool set)
{
	return 0;
}

#endif /* CONFIG_SECURITY_DARWIN_SANDBOX */

#endif /* _LINUX_MACHO_SANDBOX_H */
