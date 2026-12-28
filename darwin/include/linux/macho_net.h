/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_NET_H
#define _LINUX_MACHO_NET_H

#include <linux/errno.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inetdevice.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/socket.h>

struct pt_regs;
struct file;

/*
 * XNU in_ifinit assigns a broadcast sockaddr even for host prefixes.
 * Linux IFA_BROADCAST is optional. Preserve a configured address and
 * derive the subnet broadcast when the device supports it.
 */
static inline __be32 macho_ipv4_broadcast(const struct in_ifaddr *ifa)
{
	if (ifa->ifa_broadcast || !(READ_ONCE(ifa->ifa_dev->dev->flags) & IFF_BROADCAST))
		return ifa->ifa_broadcast;
	return ifa->ifa_local | ~ifa->ifa_mask;
}

static inline bool macho_netdev_is_wifi(const struct net_device *dev)
{
#if IS_ENABLED(CONFIG_CFG80211)
	return dev && READ_ONCE(dev->ieee80211_ptr) != NULL;
#else
	return false;
#endif
}

#define DARWIN_AF_UNSPEC	0
#define DARWIN_AF_UNIX		1
#define DARWIN_AF_INET		2
#define DARWIN_AF_ROUTE		17
#define DARWIN_AF_LINK		18
#define DARWIN_AF_INET6		30
#define DARWIN_AF_SYSTEM	32

#define DARWIN_SYSPROTO_EVENT	1
#define DARWIN_SYSPROTO_CONTROL	2

static inline int macho_socket_family(unsigned int family)
{
	switch (family) {
	case DARWIN_AF_UNIX: return AF_UNIX;
	case DARWIN_AF_INET: return AF_INET;
	case DARWIN_AF_INET6: return AF_INET6;
	default: return -EAFNOSUPPORT;
	}
}

static inline int macho_socket_validate(unsigned int family,
					unsigned int type, unsigned int protocol)
{
	if (family == AF_UNIX) {
		if (type != SOCK_STREAM && type != SOCK_DGRAM && type != SOCK_SEQPACKET)
			return -ESOCKTNOSUPPORT;
		return protocol ? -EPROTONOSUPPORT : 0;
	}
	if (family != AF_INET && family != AF_INET6)
		return -EAFNOSUPPORT;
	if (type == SOCK_STREAM)
		return (!protocol || protocol == IPPROTO_TCP) ? 0 : -EPROTONOSUPPORT;
	if (type == SOCK_DGRAM) {
		if (!protocol || protocol == IPPROTO_UDP)
			return 0;
		if (family == AF_INET && protocol == IPPROTO_ICMP)
			return 0;
		if (family == AF_INET6 && protocol == IPPROTO_ICMPV6)
			return 0;
		return -EPROTONOSUPPORT;
	}
	if (type == SOCK_RAW)
		return protocol <= U8_MAX ? 0 : -EPROTONOSUPPORT;
	return -ESOCKTNOSUPPORT;
}

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_NET)
int macho_bind(int fd, const void __user *address, unsigned int length);
int macho_connect(int fd, const void __user *address, unsigned int length);
long macho_connectx(const struct pt_regs *regs);
long macho_disconnectx(int fd, u32 associd, u32 connid);
long macho_socket_delegate(int domain, int type, int protocol, pid_t epid);
long macho_pid_shutdown_sockets(pid_t pid, int level);
long macho_custom_sockopt(int fd, u32 darwin_level, u32 darwin_opt, void __user *value,
			  unsigned long length_or_ptr, bool set);
int macho_getname(int fd, void __user *address, u32 __user *length, bool peer);
int macho_accept(int fd, void __user *address, u32 __user *length);
int macho_sendto(int fd, void __user *buff, size_t len, unsigned int flags,
		 void __user *addr, u32 addr_len);
int macho_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags,
		   void __user *addr, u32 __user *addr_len);
long macho_socket_msg(int fd, void __user *message, unsigned int flags, bool send);
long macho_socket_msg_x(int fd, void __user *msgp, u32 cnt, unsigned int flags, bool send);
long macho_special_socket(int darwin_domain, int type, int protocol);
long macho_socket_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
bool macho_socket_ioctl_supported(unsigned long request);
long macho_wifi_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
bool macho_is_necp_file(const struct file *file);
long macho_necp_open(int flags);
long macho_necp_client_action(int necp_fd, u32 action, u8 __user *client_id,
			      size_t client_id_len, u8 __user *buffer, size_t buffer_size);
long macho_necp_match_policy(const u8 __user *parameters, size_t parameters_size,
			     void __user *returned_result);
long macho_necp_session_open(int flags);
long macho_necp_session_action(int necp_fd, u32 action, const u8 __user *in_buf,
			       size_t in_len, u8 __user *out_buf, size_t out_len);
long macho_netagent_trigger(const u8 __user *agent_uuid, size_t agent_uuidlen);
long macho_net_qos_guideline(void __user *param, u32 param_len);
int macho_sendfile(int fd, int s, loff_t offset, loff_t __user *unbytes,
		   const void __user *uhdtr, int flags);
#else
static inline int macho_bind(int fd, const void __user *address, unsigned int length)
{
	return -ENOSYS;
}

static inline int macho_connect(int fd, const void __user *address, unsigned int length)
{
	return -ENOSYS;
}

static inline long macho_connectx(const struct pt_regs *regs)
{
	return -ENOSYS;
}

static inline long macho_disconnectx(int fd, u32 associd, u32 connid)
{
	return -ENOSYS;
}

static inline long macho_socket_delegate(int domain, int type, int protocol, pid_t epid)
{
	return -ENOSYS;
}

static inline long macho_pid_shutdown_sockets(pid_t pid, int level)
{
	return -ENOSYS;
}

static inline long macho_custom_sockopt(int fd, u32 darwin_level, u32 darwin_opt,
					void __user *value, unsigned long length_or_ptr, bool set)
{
	return -ENOSYS;
}

static inline int macho_getname(int fd, void __user *address, u32 __user *length, bool peer)
{
	return -ENOSYS;
}
static inline int macho_accept(int fd, void __user *address, u32 __user *length)
{
	return -ENOSYS;
}

static inline int macho_sendto(int fd, void __user *buff, size_t len, unsigned int flags,
			       void __user *addr, u32 addr_len)
{
	return -ENOSYS;
}

static inline int macho_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags,
				 void __user *addr, u32 __user *addr_len)
{
	return -ENOSYS;
}

static inline long macho_socket_msg(int fd, void __user *message, unsigned int flags, bool send)
{
	return -ENOSYS;
}

static inline long macho_socket_msg_x(int fd, void __user *msgp, u32 cnt,
				      unsigned int flags, bool send)
{
	return -ENOSYS;
}

static inline long macho_special_socket(int darwin_domain, int type, int protocol)
{
	if (macho_socket_family(darwin_domain) >= 0)
		return -EINVAL;
	return -EAFNOSUPPORT;
}

static inline long macho_socket_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return -ENOTTY;
}

static inline bool macho_socket_ioctl_supported(unsigned long request)
{
	return false;
}

static inline long macho_wifi_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return -ENOTTY;
}

static inline long macho_necp_open(int flags)
{
	return -ENOSYS;
}

static inline long macho_necp_client_action(int necp_fd, u32 action, u8 __user *client_id,
					    size_t client_id_len, u8 __user *buffer,
					    size_t buffer_size)
{
	return -ENOSYS;
}

static inline long macho_necp_match_policy(const u8 __user *parameters,
					   size_t parameters_size,
					   void __user *returned_result)
{
	return -ENOSYS;
}

static inline long macho_necp_session_open(int flags)
{
	return -ENOSYS;
}

static inline long macho_necp_session_action(int necp_fd, u32 action,
					     const u8 __user *in_buf, size_t in_len,
					     u8 __user *out_buf, size_t out_len)
{
	return -ENOSYS;
}

static inline long macho_netagent_trigger(const u8 __user *agent_uuid, size_t agent_uuidlen)
{
	return -ENOSYS;
}

static inline long macho_net_qos_guideline(void __user *param, u32 param_len)
{
	return -ENOSYS;
}

static inline int macho_sendfile(int fd, int s, loff_t offset,
				 loff_t __user *unbytes,
				 const void __user *uhdtr, int flags)
{
	return -ENOSYS;
}

static inline bool macho_is_necp_file(const struct file *file)
{
	return false;
}

#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_INET)
int macho_inet_getconninfo(struct socket *sock, void __user *arg);
int macho_tcp_sockopt(struct socket *sock, int option, void __user *value,
		      unsigned long length_or_pointer, bool set, u32 len);
#else
static inline int macho_inet_getconninfo(struct socket *sock, void __user *arg)
{
	return -EOPNOTSUPP;
}

static inline int macho_tcp_sockopt(struct socket *sock, int option, void __user *value,
				    unsigned long length_or_pointer, bool set, u32 len)
{
	return -ENOPROTOOPT;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && IS_ENABLED(CONFIG_CIFS)
bool macho_nsmb_ioctl_supported(unsigned long request);
#else
static inline bool macho_nsmb_ioctl_supported(unsigned long request)
{
	return false;
}
#endif

#endif
