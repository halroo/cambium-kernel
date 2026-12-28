// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: net/socket.c. */
#include <linux/bpf-cgroup.h>
#include <linux/cred.h>
#include <linux/darwin_state.h>
#include <linux/ethtool.h>
#include <linux/mm.h>
#include <linux/in6.h>
#include <linux/macho_net.h>
#include <linux/macho_errno.h>
#include <linux/macho_ipc.h>
#include <linux/macho_sandbox.h>
#include <linux/fdtable.h>
#include <linux/icmpv6.h>
#include <asm/ioctls.h>
#include <linux/socket.h>
#include <linux/file.h>
#include <net/scm.h>
#include <linux/splice.h>
#include <linux/net.h>
#include <linux/interrupt.h>
#include <linux/thread_info.h>
#include <linux/rcupdate.h>
#include <linux/netdevice.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/ptp_classify.h>
#include <linux/init.h>
#include <linux/poll.h>
#include <linux/cache.h>
#include <linux/module.h>
#include <linux/highmem.h>
#include <linux/mount.h>
#include <linux/pseudo_fs.h>
#include <linux/security.h>
#include <linux/uio.h>
#include <linux/syscalls.h>
#include <linux/compat.h>
#include <linux/kmod.h>
#include <linux/audit.h>
#include <linux/wireless.h>
#include <linux/nsproxy.h>
#include <linux/magic.h>
#include <linux/slab.h>
#include <linux/xattr.h>
#include <linux/nospec.h>
#include <linux/indirect_call_wrapper.h>
#include <linux/io_uring/net.h>

#include <linux/uaccess.h>
#include <asm/unistd.h>

#include <net/compat.h>
#include <net/wext.h>
#include <net/cls_cgroup.h>

#include <net/inet_ecn.h>
#include <net/sock.h>
#include <net/af_unix.h>
#include <net/ipv6.h>
#include <linux/netfilter.h>

#include <linux/if_tun.h>
#include <linux/ipv6_route.h>
#include <linux/route.h>
#include <linux/termios.h>
#include <linux/sockios.h>
#include <net/busy_poll.h>
#include <linux/errqueue.h>
#include <linux/ptp_clock_kernel.h>
#include <trace/events/sock.h>

#define DARWIN_SOCKADDR_UN_MAX	106

static int macho_sockaddr_to_kernel_ext(const void __user *uaddr, unsigned int length,
					struct sockaddr_storage *address, bool allow_unspec)
{
	u8 *bytes = (u8 *)address;
	int family;

	/* Darwin starts its addresses with a one-byte length and family. */
	if (length < 2 || length > sizeof(*address))
		return -EINVAL;
	memset(address, 0, sizeof(*address));
	if (copy_from_user(address, uaddr, length))
		return -EFAULT;

	if (allow_unspec && bytes[1] == DARWIN_AF_UNSPEC) {
		address->ss_family = AF_UNSPEC;
		return audit_sockaddr(length, address);
	}
	if (bytes[1] == DARWIN_AF_SYSTEM) {
		if (length < 32)
			return -EINVAL;
		address->ss_family = DARWIN_AF_SYSTEM;
		return audit_sockaddr(length, address);
	}
	if (bytes[1] == DARWIN_AF_ROUTE || bytes[1] == DARWIN_AF_LINK) {
		address->ss_family = bytes[1];
		return audit_sockaddr(length, address);
	}

	family = macho_socket_family(bytes[1]);
	if (family < 0)
		return family;
	switch (family) {
	case AF_UNIX:
		/* A Darwin sun_path is a pathname with at most 104 bytes. */
		if (length > DARWIN_SOCKADDR_UN_MAX || (length > 2 && !bytes[2]))
			return -EINVAL;
		break;
	case AF_INET:
		if (length < sizeof(struct sockaddr_in))
			return -EINVAL;
		break;
	case AF_INET6:
		if (length < sizeof(struct sockaddr_in6))
			return -EINVAL;
		break;
	}
	address->ss_family = family;
	return audit_sockaddr(length, address);
}

static int macho_sockaddr_to_kernel(const void __user *uaddr, unsigned int length,
				    struct sockaddr_storage *address)
{
	return macho_sockaddr_to_kernel_ext(uaddr, length, address, false);
}

int macho_bind(int fd, const void __user *uaddr, unsigned int length)
{
	struct socket *sock;
	struct sockaddr_storage address;
	CLASS(fd, f)(fd);
	int err;

	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (unlikely(!sock))
		return -ENOTSOCK;

	err = macho_sockaddr_to_kernel(uaddr, length, &address);
	if (unlikely(err))
		return err;

	return __sys_bind_socket(sock, &address, length);
}

int macho_connect(int fd, const void __user *uaddr, unsigned int length)
{
	struct sockaddr_storage address;
	CLASS(fd, f)(fd);
	int err;

	if (fd_empty(f))
		return -EBADF;
	err = macho_sockaddr_to_kernel_ext(uaddr, length, &address, true);
	if (err)
		return err;
	return __sys_connect_file(fd_file(f), &address, length, 0);
}

static int socket_getname(struct socket *sock, int peer, struct sockaddr_storage *address)
{
	int err;

	if (peer)
		err = security_socket_getpeername(sock);
	else
		err = security_socket_getsockname(sock);
	if (err)
		return err;
	return READ_ONCE(sock->ops)->getname(sock, (struct sockaddr *)address, peer);
}

static int macho_sockaddr_to_user(struct sockaddr_storage *address, int length,
				  void __user *uaddr, u32 __user *ulen, u32 capacity)
{
	u8 *bytes = (u8 *)address;
	u32 family;
	int err;

	if (length < 2 || length > sizeof(*address))
		return -EINVAL;
	switch (address->ss_family) {
	case AF_UNSPEC:
		family = DARWIN_AF_UNSPEC;
		break;
	case AF_UNIX:
		if (length > 2 && !bytes[2])
			return -EAFNOSUPPORT;
		/* Linux can append a terminator to a full Darwin pathname. */
		if (length == DARWIN_SOCKADDR_UN_MAX + 1 && !bytes[length - 1])
			length--;
		if (length > DARWIN_SOCKADDR_UN_MAX)
			return -ENAMETOOLONG;
		family = DARWIN_AF_UNIX;
		break;
	case AF_INET:
		family = DARWIN_AF_INET;
		break;
	case AF_INET6:
		family = DARWIN_AF_INET6;
		break;
	case DARWIN_AF_ROUTE:
	case DARWIN_AF_LINK:
	case DARWIN_AF_SYSTEM:
		family = address->ss_family;
		break;
	default:
		return -EAFNOSUPPORT;
	}

	if (capacity) {
		err = audit_sockaddr(length, address);
		if (err)
			return err;
		bytes[0] = length;
		bytes[1] = family;
		if (copy_to_user(uaddr, address, min_t(u32, capacity, length)))
			return -EFAULT;
	}
	return put_user(length, ulen);
}

int macho_getname(int fd, void __user *uaddr, u32 __user *ulen, bool peer)
{
	struct sockaddr_storage address;
	struct socket *sock;
	CLASS(fd, f)(fd);
	u32 capacity;
	int length;

	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;
	length = socket_getname(sock, peer, &address);
	if (length < 0)
		return length;
	if (get_user(capacity, ulen))
		return -EFAULT;
	return macho_sockaddr_to_user(&address, length, uaddr, ulen, capacity);
}

int macho_accept(int fd, void __user *uaddr, u32 __user *ulen)
{
	struct proto_accept_arg arg = { };
	struct sockaddr_storage address;
	struct socket *lsock, *asock;
	u32 capacity = 0;
	int err, flags, length;

	if (uaddr && get_user(capacity, ulen))
		return -EFAULT;

	CLASS(fd, listening)(fd);
	if (fd_empty(listening))
		return -EBADF;

	/* Darwin inherits nonblocking and NOSIGPIPE status from the listening socket. */
	flags = READ_ONCE(fd_file(listening)->f_flags) & O_NONBLOCK;
	FD_PREPARE(accepted, flags,
		   do_accept(fd_file(listening), &arg, NULL, NULL, flags));
	if (accepted.err)
		return accepted.err;

	if (READ_ONCE(fd_file(listening)->f_mode) & FMODE_MACHO_NOSIGPIPE)
		fd_prepare_file(accepted)->f_mode |= FMODE_MACHO_NOSIGPIPE;
	lsock = sock_from_file(fd_file(listening));
	asock = sock_from_file(fd_prepare_file(accepted));
	if (lsock && asock && memchr_inv(darwin_socket_ro(lsock)->necp_listen_uuid, 0, 16)) {
		struct darwin_socket *ads = darwin_socket_ensure(asock);

		if (ads)
			memcpy(ads->necp_uuid, darwin_socket_ro(lsock)->necp_listen_uuid, 16);
	}

	if (uaddr) {
		if (!asock)
			return -ECONNABORTED;
		length = READ_ONCE(asock->ops)->getname(asock, (struct sockaddr *)&address, 2);
		if (length < 0)
			return -ECONNABORTED;
		err = macho_sockaddr_to_user(&address, length, uaddr, ulen, capacity);
		if (err < 0)
			return err;
	}
	return fd_publish(accepted);
}

int macho_sendto(int fd, void __user *buff, size_t len, unsigned int flags,
		 void __user *addr, u32 addr_len)
{
	struct socket *sock;
	struct sockaddr_storage address;
	int err;
	struct msghdr msg;

	err = import_ubuf(ITER_SOURCE, buff, len, &msg.msg_iter);
	if (unlikely(err))
		return err;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (unlikely(!sock))
		return -ENOTSOCK;

	msg.msg_name = NULL;
	msg.msg_control = NULL;
	msg.msg_controllen = 0;
	msg.msg_namelen = 0;
	msg.msg_ubuf = NULL;
	if (addr) {
		err = macho_sockaddr_to_kernel(addr, addr_len, &address);
		if (err < 0)
			return err;
		msg.msg_name = (struct sockaddr *)&address;
		msg.msg_namelen = addr_len;
	}
	flags &= ~MSG_INTERNAL_SENDMSG_FLAGS;
	if (sock->file->f_flags & O_NONBLOCK)
		flags |= MSG_DONTWAIT;
	if (READ_ONCE(sock->file->f_mode) & FMODE_MACHO_NOSIGPIPE)
		flags |= MSG_NOSIGNAL;
	if (sock->type == SOCK_DGRAM && READ_ONCE(sock->ops)->family == AF_UNIX)
		flags |= MSG_MACHO_UNIX_DGRAM;
	msg.msg_flags = flags;
	return sock_sendmsg(sock, &msg);
}

int macho_recvfrom(int fd, void __user *ubuf, size_t size, unsigned int flags,
		   void __user *addr, u32 __user *addr_len)
{
	struct sockaddr_storage address;
	struct msghdr msg = {
		.msg_name = addr ? (struct sockaddr *)&address : NULL,
	};
	struct socket *sock;
	u32 capacity = 0;
	int err, err2;

	err = import_ubuf(ITER_DEST, ubuf, size, &msg.msg_iter);
	if (unlikely(err))
		return err;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (unlikely(!sock))
		return -ENOTSOCK;

	if (addr && addr_len && get_user(capacity, addr_len))
		return -EFAULT;
	flags &= ~MSG_DARWIN_SOCK_READ;
	if (sock->file->f_flags & O_NONBLOCK)
		flags |= MSG_DONTWAIT;
	err = sock_recvmsg(sock, &msg, flags);

	if (err >= 0 && addr) {
		if (!addr_len)
			err2 = 0;
		else if (!capacity || !msg.msg_namelen)
			err2 = put_user(0, addr_len);
		else
			err2 = macho_sockaddr_to_user(&address, msg.msg_namelen, addr,
						      addr_len, capacity);
		if (err2 < 0)
			err = err2;
	}
	return err;
}

/* These IPv6 options carry one Darwin int. The protocol implementation
 * supplies the actual value and applies the network namespace's policy.
 */
static DEFINE_XARRAY(macho_sock_extra_xa);
static DEFINE_SPINLOCK(macho_sock_extra_lock);

struct macho_sock_extra {
	void (*orig_destruct)(struct sock *sk);
	int tcp_conntimeout;
	int tcp_rxt_conndroptime;
	int tcp_persist_timeout;
	int ip_portrange;
	int ipv6_portrange;
	int ipv6_prefer_tempaddr;
	int net_service_type;
	u32 flags;
	u8 ip_tos_ecn;
};

#define MACHO_SEX_IP_TTL_ZERO		BIT(0)
#define MACHO_SEX_IP_TOS_ECN_SET	BIT(1)
#define MACHO_SEX_IP_DONTFRAG		BIT(2)
#define MACHO_SEX_SO_RANDOMPORT		BIT(3)
#define MACHO_SEX_SO_RECV_TCLASS	BIT(4)
#define MACHO_SEX_SO_WANT_KEV_CLOSED	BIT(5)
#define MACHO_SEX_TCP_NOOPT		BIT(6)
#define MACHO_SEX_TCP_NOTIMEWAIT	BIT(7)
#define MACHO_SEX_TCP_CONNTIMEOUT	BIT(8)
#define MACHO_SEX_TCP_RXT_CONNDROP	BIT(9)
#define MACHO_SEX_TCP_PERSIST_TIMEOUT	BIT(10)

static void macho_sock_extra_destruct(struct sock *sk)
{
	struct macho_sock_extra *extra;
	void (*orig)(struct sock *sk) = NULL;
	unsigned long irqflags;

	spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
	extra = xa_erase(&macho_sock_extra_xa, (unsigned long)sk);
	if (extra)
		orig = extra->orig_destruct;
	spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
	if (orig)
		orig(sk);
	kfree(extra);
}

static struct macho_sock_extra *macho_sock_extra_find(struct sock *sk)
{
	return xa_load(&macho_sock_extra_xa, (unsigned long)sk);
}

static struct macho_sock_extra *macho_sock_extra_ensure(struct sock *sk)
{
	struct macho_sock_extra *extra, *alloc;
	unsigned long irqflags;

	extra = xa_load(&macho_sock_extra_xa, (unsigned long)sk);
	if (likely(extra))
		return extra;
	alloc = kzalloc(sizeof(*alloc), GFP_KERNEL);
	if (!alloc)
		return NULL;
	spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
	extra = xa_load(&macho_sock_extra_xa, (unsigned long)sk);
	if (extra) {
		spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
		kfree(alloc);
		return extra;
	}
	alloc->orig_destruct = READ_ONCE(sk->sk_destruct);
	if (xa_err(xa_store(&macho_sock_extra_xa, (unsigned long)sk, alloc, GFP_ATOMIC))) {
		spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
		kfree(alloc);
		return NULL;
	}
	WRITE_ONCE(sk->sk_destruct, macho_sock_extra_destruct);
	spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
	return alloc;
}

bool macho_sock_tcp_get_opt(struct sock *sk, int darwin_opt, int *out);
int macho_sock_tcp_set_opt(struct sock *sk, int darwin_opt, int val);

bool macho_sock_tcp_get_opt(struct sock *sk, int darwin_opt, int *out)
{
	struct macho_sock_extra *extra;
	unsigned long irqflags;
	bool found = false;

	spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
	extra = macho_sock_extra_find(sk);
	if (extra) {
		switch (darwin_opt) {
		case 0x08: /* TCP_NOOPT */
			*out = !!(extra->flags & MACHO_SEX_TCP_NOOPT);
			found = true;
			break;
		case 0x20: /* TCP_CONNECTIONTIMEOUT */
			if (extra->flags & MACHO_SEX_TCP_CONNTIMEOUT) {
				*out = extra->tcp_conntimeout;
				found = true;
			}
			break;
		case 0x40: /* PERSIST_TIMEOUT */
			*out = (extra->flags & MACHO_SEX_TCP_PERSIST_TIMEOUT) ?
			       extra->tcp_persist_timeout : 0;
			found = true;
			break;
		case 0x80: /* TCP_RXT_CONNDROPTIME */
			if (extra->flags & MACHO_SEX_TCP_RXT_CONNDROP) {
				*out = extra->tcp_rxt_conndroptime;
				found = true;
			}
			break;
		case 0x208: /* TCP_NOTIMEWAIT */
			*out = !!(extra->flags & MACHO_SEX_TCP_NOTIMEWAIT);
			found = true;
			break;
		default:
			break;
		}
	}
	spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
	return found;
}

int macho_sock_tcp_set_opt(struct sock *sk, int darwin_opt, int val)
{
	struct macho_sock_extra *extra = macho_sock_extra_ensure(sk);
	unsigned long irqflags;

	if (!extra)
		return -ENOMEM;
	spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
	switch (darwin_opt) {
	case 0x08:
		if (val)
			extra->flags |= MACHO_SEX_TCP_NOOPT;
		else
			extra->flags &= ~MACHO_SEX_TCP_NOOPT;
		break;
	case 0x20:
		extra->tcp_conntimeout = val;
		extra->flags |= MACHO_SEX_TCP_CONNTIMEOUT;
		break;
	case 0x40:
		extra->tcp_persist_timeout = val;
		extra->flags |= MACHO_SEX_TCP_PERSIST_TIMEOUT;
		break;
	case 0x80:
		extra->tcp_rxt_conndroptime = val;
		extra->flags |= MACHO_SEX_TCP_RXT_CONNDROP;
		break;
	case 0x208:
		if (val)
			extra->flags |= MACHO_SEX_TCP_NOTIMEWAIT;
		else
			extra->flags &= ~MACHO_SEX_TCP_NOTIMEWAIT;
		break;
	default:
		break;
	}
	spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
	return 0;
}

static int macho_ipv6_int_sockopt(struct socket *sock, int option, void __user *value,
				  unsigned long length, bool set, u32 capacity)
{
	u32 __user *user_len = (u32 __user *)length;
	int result = 0, size = sizeof(result), err;

	if (!IS_ENABLED(CONFIG_IPV6))
		return -ENOPROTOOPT;
	if (!sock->sk || sock->sk->sk_family != AF_INET6)
		return -ENOPROTOOPT;
	if ((option == IPV6_MULTICAST_LOOP || option == IPV6_MULTICAST_HOPS) &&
	    sock->sk->sk_type != SOCK_DGRAM && sock->sk->sk_type != SOCK_RAW)
		return -EOPNOTSUPP;

	if (set) {
		if (length != sizeof(result))
			return -EINVAL;
		if (!value)
			return -EFAULT;
		return do_sock_setsockopt(sock, false, SOL_IPV6, option, USER_SOCKPTR(value), size);
	}

	err = security_socket_getsockopt(sock, SOL_IPV6, option);
	if (err)
		return err;
	err = do_ipv6_getsockopt(sock->sk, SOL_IPV6, option, KERNEL_SOCKPTR(&result),
				 KERNEL_SOCKPTR(&size));
	err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sock->sk, SOL_IPV6, option,
						  &result, &size, err);
	if (err)
		return err;
	if (size < 0 || size > sizeof(result))
		return -EINVAL;
	capacity = min_t(u32, capacity, size);
	if (capacity && copy_to_user(value, &result, capacity))
		return -EFAULT;
	return put_user(capacity, user_len);
}

static int macho_unicast_sockopt(struct socket *sock, int level, int option, void __user *value,
				 unsigned long length_or_pointer, bool set, u32 len)
{
#if IS_ENABLED(CONFIG_INET)
	const bool ipv4 = level == IPPROTO_IP;
	const bool traffic_class = ipv4 ? option == IP_TOS : option == IPV6_TCLASS;
	u32 __user *length = (u32 __user *)length_or_pointer;
	struct sock *sk;
	int result, err, size = sizeof(result);

	if ((!ipv4 && level != IPPROTO_IPV6) ||
	    (!traffic_class && option != (ipv4 ? IP_TTL : IPV6_UNICAST_HOPS)))
		return -ENOPROTOOPT;
	sk = sock->sk;
	if (sk->sk_family == AF_UNIX)
		return -EOPNOTSUPP;
	if (sk->sk_family != (ipv4 ? AF_INET : AF_INET6))
		return -EINVAL;
	if (sk->sk_type != SOCK_STREAM && sk->sk_type != SOCK_DGRAM &&
	    sk->sk_type != SOCK_RAW)
		return -EOPNOTSUPP;

	if (set) {
		/* XNU consumes the first int for IPv4 and requires exactly one
		 * int for IPv6.
		 */
		if (length_or_pointer < sizeof(result) ||
		    (!ipv4 && length_or_pointer != sizeof(result)))
			return -EINVAL;
		if (get_user(result, (int __user *)value))
			return -EFAULT;
		if (result > U8_MAX || (!ipv4 && result < -1))
			return -EINVAL;
		if (ipv4)
			result = (u8)result;
		/* XNU allows IP_TTL == 0 and stream IP_TOS with ECN low bits.
		 * Linux rejects zero unicast IPv4 TTL and masks ECN bits on TCP;
		 * persist those exact Darwin values alongside the Linux sockopt.
		 */
		if (ipv4 && !traffic_class) {
			struct macho_sock_extra *extra = macho_sock_extra_ensure(sk);
			unsigned long irqflags;

			if (!extra)
				return -ENOMEM;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			if (!result)
				extra->flags |= MACHO_SEX_IP_TTL_ZERO;
			else
				extra->flags &= ~MACHO_SEX_IP_TTL_ZERO;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			if (!result)
				return 0;
		}
		if (traffic_class && sk->sk_type == SOCK_STREAM && result >= 0) {
			struct macho_sock_extra *extra = macho_sock_extra_ensure(sk);
			unsigned long irqflags;

			if (!extra)
				return -ENOMEM;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra->ip_tos_ecn = result & INET_ECN_MASK;
			extra->flags |= MACHO_SEX_IP_TOS_ECN_SET;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			result &= ~INET_ECN_MASK;
		}
		return do_sock_setsockopt(sock, false, level, option,
					  KERNEL_SOCKPTR(&result), sizeof(result));
	}

	err = security_socket_getsockopt(sock, level, option);
	if (err)
		return err;
	if (ipv4) {
		struct inet_sock *inet = inet_sk(sk);
		struct macho_sock_extra *extra;
		unsigned long irqflags;

		if (traffic_class) {
			result = READ_ONCE(inet->tos);
		} else {
			result = READ_ONCE(inet->uc_ttl);
			if (result < 0)
				result = READ_ONCE(sock_net(sk)->ipv4.sysctl_ip_default_ttl);
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra = macho_sock_extra_find(sk);
			if (extra && (extra->flags & MACHO_SEX_IP_TTL_ZERO))
				result = 0;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
		}
	} else {
#if IS_ENABLED(CONFIG_IPV6)
		struct ipv6_pinfo *np = inet6_sk(sk);

		/* Return the configured value, including the -1 default
		 * sentinel, without deriving a hop limit from the route.
		 */
		result = traffic_class ? READ_ONCE(np->tclass) : READ_ONCE(np->hop_limit);
#else
		return -ENOPROTOOPT;
#endif
	}
	if (traffic_class && sk->sk_type == SOCK_STREAM) {
		struct macho_sock_extra *extra;
		unsigned long irqflags;

		result &= ~INET_ECN_MASK;
		spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
		extra = macho_sock_extra_find(sk);
		if (extra && (extra->flags & MACHO_SEX_IP_TOS_ECN_SET))
			result |= extra->ip_tos_ecn;
		spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
	}
	err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sk, level, option, &result, &size, 0);
	if (err)
		return err;
	if (size < 0 || size > sizeof(result))
		return -EINVAL;
	len = min_t(u32, len, size);
	if (len && copy_to_user(value, &result, len))
		return -EFAULT;
	return put_user(len, length);
#else
	return -ENOPROTOOPT;
#endif
}

struct macho_xucred {
	u32 version;
	u32 uid;
	s16 ngroups;
	u16 pad;
	u32 groups[16];
};

/* Darwin LP64 timeval contains a signed 32-bit usec field and tail padding. */
struct macho_sock_timeval {
	s64 sec;
	s32 usec;
	u32 pad;
};

static_assert(sizeof(struct macho_sock_timeval) == 16);

static int macho_socktimeo(struct socket *sock, int optname, void __user *value,
			   unsigned long length, bool set, u32 len)
{
	struct __kernel_old_timeval native = {};
	struct macho_sock_timeval darwin = {};
	u32 __user *user_len = (u32 __user *)length;
	int native_len = sizeof(native);
	int err;

	if (optname != SO_RCVTIMEO_OLD && optname != SO_SNDTIMEO_OLD)
		return -EINVAL;

	if (set) {
		if ((u32)length < sizeof(darwin))
			return -EINVAL;
		if (copy_from_user(&darwin, value, sizeof(darwin)))
			return -EFAULT;
		if (darwin.sec < 0 || darwin.usec < 0 || darwin.usec >= USEC_PER_SEC)
			return -EDOM;
		/* Avoid turning a finite request into Linux's infinite timeout. */
		if (darwin.sec >= MAX_SCHEDULE_TIMEOUT / HZ - 1)
			return -EOVERFLOW;
		native.tv_sec = darwin.sec;
		native.tv_usec = darwin.usec;
		return do_sock_setsockopt(sock, false, SOL_SOCKET, optname,
					  KERNEL_SOCKPTR(&native), sizeof(native));
	}

	err = do_sock_getsockopt(sock, false, SOL_SOCKET, optname,
				 KERNEL_SOCKPTR(&native), KERNEL_SOCKPTR(&native_len));
	if (err)
		return err;
	if (native_len < 0 || native_len > sizeof(native))
		return -EINVAL;
	if (native.tv_usec < 0 || native.tv_usec >= USEC_PER_SEC)
		return -EDOM;

	/* The socket core stores timeouts in jiffies, rounding up on set. */
	darwin.sec = native.tv_sec;
	darwin.usec = native.tv_usec;
	len = min_t(u32, len, native_len);
	if (len && copy_to_user(value, &darwin, len))
		return -EFAULT;
	return put_user(len, user_len);
}

/* Native buffer limits include Linux's per-packet accounting overhead. */
static int macho_set_sockbuf(struct socket *sock, int option, const void __user *value, u32 length)
{
	int amount;

	if (length < sizeof(amount))
		return -EINVAL;
	if (get_user(amount, (int __user *)value))
		return -EFAULT;
	if (amount < 1)
		return -EINVAL;
	switch (option) {
	case SO_SNDBUF:
		if (amount > READ_ONCE(sysctl_wmem_max))
			return -ENOBUFS;
		break;
	case SO_RCVBUF:
		if (amount > READ_ONCE(sysctl_rmem_max))
			return -ENOBUFS;
		break;
	case SO_RCVLOWAT:
		amount = min(amount, max(1, READ_ONCE(sock->sk->sk_rcvbuf) / 2));
		break;
	default:
		return -EINVAL;
	}
	return do_sock_setsockopt(sock, false, SOL_SOCKET, option,
				  KERNEL_SOCKPTR(&amount), sizeof(amount));
}

/* Darwin boolean socket options return their option bit when enabled. */
static int macho_getsockopt_int(struct socket *sock, int option, u16 true_value,
				void __user *value, u32 __user *length, u32 len)
{
	int result = 0, size = sizeof(result), err;

	err = security_socket_getsockopt(sock, SOL_SOCKET, option);
	if (err)
		return err;
	err = sk_getsockopt(sock->sk, SOL_SOCKET, option, KERNEL_SOCKPTR(&result),
			    KERNEL_SOCKPTR(&size));
	err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sock->sk, SOL_SOCKET, option,
						  &result, &size, err);
	if (err)
		return err;
	if (size < 0 || size > sizeof(result))
		return -EINVAL;
	if (size < sizeof(result))
		memset((u8 *)&result + size, 0, sizeof(result) - size);
	if (true_value && result)
		result = true_value;
	else if (option == SO_ERROR && result > 0)
		result = macho_errno(-result);
	else if (option == SO_SNDBUF || option == SO_RCVBUF)
		result /= 2;
	len = min_t(u32, len, size);
	if (len && copy_to_user(value, &result, len))
		return -EFAULT;
	return put_user(len, length);
}

static int macho_getpeercred(struct socket *sock, void __user *value,
			     u32 __user *length, u32 len)
{
	struct user_namespace *ns = current_user_ns();
	struct macho_xucred out = {};
	struct ucred peer, filtered;
	const struct cred *cred;
	struct sock *sk;
	int err, peer_len = sizeof(peer);

	static_assert(sizeof(out) == 76);

	err = security_socket_getsockopt(sock, SOL_SOCKET, SO_PEERCRED);
	if (err)
		return err;

	sk = sock->sk;
	if (!sk_is_unix(sk))
		return -ENOPROTOOPT;
	if (sock->type != SOCK_STREAM)
		return -EINVAL;

	/* A listener stores its own credentials for later connect; it has no peer. */
	if (READ_ONCE(sk->sk_state) != TCP_ESTABLISHED)
		return -ENOTCONN;
	spin_lock(&sk->sk_peer_lock);
	cred = get_cred(sk->sk_peer_cred);
	peer.pid = pid_vnr(sk->sk_peer_pid);
	spin_unlock(&sk->sk_peer_lock);
	if (!cred)
		return -ENOTCONN;

	peer.uid = from_kuid_munged(ns, cred->euid);
	peer.gid = from_kgid_munged(ns, cred->egid);
	out.uid = peer.uid;
	out.groups[0] = peer.gid;
	out.ngroups = 1;
	for (int i = 0; i < cred->group_info->ngroups &&
	     out.ngroups < ARRAY_SIZE(out.groups); i++) {
		kgid_t gid = cred->group_info->gid[i];

		if (!gid_eq(gid, cred->egid))
			out.groups[out.ngroups++] = from_kgid_munged(ns, gid);
	}
	put_cred(cred);

	/*
	 * The caller uses this as an authentication result. Fail closed if
	 * the native socket policy denies, truncates, or rewrites the tuple.
	 */
	filtered = peer;
	err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sk, SOL_SOCKET, SO_PEERCRED,
						  &filtered, &peer_len, 0);
	if (err)
		return err;
	if (peer_len != sizeof(peer) || filtered.uid != peer.uid ||
	    filtered.gid != peer.gid || filtered.pid != peer.pid)
		return -EACCES;

	/*
	 * The effective gid belongs to SO_PEERCRED. Apply native peer-group
	 * policy as well when supplementary group bytes would be exported.
	 */
	if (out.ngroups > 1 && len > offsetof(struct macho_xucred, ngroups)) {
		u32 groups[ARRAY_SIZE(out.groups) - 1];
		int group_len = (out.ngroups - 1) * sizeof(groups[0]);
		int filtered_len = group_len;

		err = security_socket_getsockopt(sock, SOL_SOCKET, SO_PEERGROUPS);
		if (err)
			return err;
		memcpy(groups, out.groups + 1, group_len);
		err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sk, SOL_SOCKET,
							  SO_PEERGROUPS, groups,
							  &filtered_len, 0);
		if (err)
			return err;
		if (filtered_len != group_len ||
		    memcmp(groups, out.groups + 1, group_len))
			return -EACCES;
	}

	len = min_t(u32, len, sizeof(out));
	if (len && copy_to_user(value, &out, len))
		return -EFAULT;
	return put_user(len, length);
}

#define MACHO_CMSG_IP_PKTINFO		BIT(0)
#define MACHO_CMSG_IP_RECVDSTADDR	BIT(1)
#define MACHO_CMSG_IP_RECVIF		BIT(2)
#define MACHO_CMSG_IPV6_2292PKTINFO	BIT(3)
#define MACHO_CMSG_IPV6_2292HOPLIMIT	BIT(4)

static long macho_local_sockopt(struct socket *sock, u32 darwin_opt,
				void __user *value, unsigned long length_or_ptr,
				bool set, u32 len)
{
	u32 __user *length = (u32 __user *)length_or_ptr;
	struct sock *sk = sock->sk;
	struct pid *peer_pid;
	int err;

	if (set)
		return -EOPNOTSUPP;
	if (darwin_opt == 1) /* LOCAL_PEERCRED */
		return macho_getpeercred(sock, value, length, len);
	err = security_socket_getsockopt(sock, SOL_SOCKET, SO_PEERCRED);
	if (err)
		return err;
	if (sock->type != SOCK_STREAM && sock->type != SOCK_SEQPACKET)
		return -EINVAL;
	if (READ_ONCE(sk->sk_state) != TCP_ESTABLISHED)
		return -ENOTCONN;

	spin_lock(&sk->sk_peer_lock);
	peer_pid = get_pid(sk->sk_peer_pid);
	spin_unlock(&sk->sk_peer_lock);
	if (!peer_pid)
		return -ENOTCONN;

	switch (darwin_opt) {
	case 2: /* LOCAL_PEERPID */
	case 3: { /* LOCAL_PEEREPID */
		s32 vnr = pid_vnr(peer_pid);

		put_pid(peer_pid);
		len = min_t(u32, len, sizeof(vnr));
		if (len && copy_to_user(value, &vnr, len))
			return -EFAULT;
		return put_user(len, length);
	}
	case 4: /* LOCAL_PEERUUID */
	case 5: { /* LOCAL_PEEREUUID */
		u8 uuid[16] = {};
		struct task_struct *task;
		struct mm_struct *mm = NULL;

		rcu_read_lock();
		task = pid_task(peer_pid, PIDTYPE_PID);
		if (task)
			mm = get_task_mm(task);
		rcu_read_unlock();
		put_pid(peer_pid);
		if (mm) {
			macho_copy_executable_uuid(mm, uuid);
			mmput(mm);
		}
		len = min_t(u32, len, sizeof(uuid));
		if (len && copy_to_user(value, uuid, len))
			return -EFAULT;
		return put_user(len, length);
	}
	case 6: { /* LOCAL_PEERTOKEN */
		struct user_namespace *ns = current_user_ns();
		const struct cred *cred;
		u32 token[8] = {};

		spin_lock(&sk->sk_peer_lock);
		cred = get_cred(sk->sk_peer_cred);
		spin_unlock(&sk->sk_peer_lock);
		token[5] = pid_vnr(peer_pid);
		token[6] = token[5];
		token[7] = 1;
		put_pid(peer_pid);
		if (cred) {
			token[0] = from_kuid_munged(ns, cred->uid);
			token[1] = from_kuid_munged(ns, cred->euid);
			token[2] = from_kgid_munged(ns, cred->egid);
			token[3] = from_kuid_munged(ns, cred->uid);
			token[4] = from_kgid_munged(ns, cred->gid);
			put_cred(cred);
		}
		len = min_t(u32, len, sizeof(token));
		if (len && copy_to_user(value, token, len))
			return -EFAULT;
		return put_user(len, length);
	}
	default:
		put_pid(peer_pid);
		return -EOPNOTSUPP;
	}
}

static long macho_copyout_int_opt(int val, void __user *value, u32 __user *length, u32 len)
{
	len = min_t(u32, len, sizeof(val));
	if (len && copy_to_user(value, &val, len))
		return -EFAULT;
	return put_user(len, length);
}

static long macho_passthrough_sockopt(struct socket *sock, int level, int optname,
				      void __user *value, unsigned long length_or_ptr,
				      bool set, u32 min_set_len, bool allow_byte, u32 cap)
{
	u32 __user *ulen = (u32 __user *)length_or_ptr;
	u8 buf[64] = {};
	int klen = sizeof(buf), err;

	if (set) {
		u32 size = (u32)length_or_ptr;

		if (min_set_len && size < min_set_len && !(allow_byte && size == 1))
			return -EINVAL;
		if (size > INT_MAX)
			return -EINVAL;
		return do_sock_setsockopt(sock, false, level, optname,
					  USER_SOCKPTR(value), size);
	}
	klen = min_t(u32, cap, sizeof(buf));
	err = do_sock_getsockopt(sock, false, level, optname,
				 KERNEL_SOCKPTR(buf), KERNEL_SOCKPTR(&klen));
	if (err)
		return err;
	if (klen < 0)
		return -EINVAL;
	cap = min_t(u32, cap, klen);
	if (cap && copy_to_user(value, buf, cap))
		return -EFAULT;
	return put_user(cap, ulen);
}

static int macho_socket_nread(struct socket *sock, struct sock *sk)
{
	const struct proto *prot = READ_ONCE(sk->sk_prot);
	struct sk_buff *skb;
	int amount = 0;
	u64 total = 0;

	if (prot && prot->ioctl) {
		if (prot->ioctl(sk, SIOCINQ, &amount))
			amount = 0;
		return max(0, amount);
	}
	if (IS_ENABLED(CONFIG_UNIX) && sk_is_unix(sk) &&
	    sk->sk_type == SOCK_STREAM) {
		if (READ_ONCE(sk->sk_state) != TCP_LISTEN)
			amount = READ_ONCE(unix_sk(sk)->inq_len);
		return max(0, amount);
	}
	if (READ_ONCE(sk->sk_state) == TCP_LISTEN ||
	    skb_queue_empty_lockless(&sk->sk_receive_queue))
		return 0;

	spin_lock_bh(&sk->sk_receive_queue.lock);
	if (sock->type == SOCK_DGRAM) {
		skb = skb_peek(&sk->sk_receive_queue);
		if (skb)
			total = skb->len;
	} else {
		skb_queue_walk(&sk->sk_receive_queue, skb) {
			total += skb->len;
			if (total >= INT_MAX)
				break;
		}
	}
	spin_unlock_bh(&sk->sk_receive_queue.lock);
	return (int)min_t(u64, total, INT_MAX);
}

/* Keep the descriptor pinned through both policy evaluation and the option operation. */
long macho_custom_sockopt(int fd, u32 darwin_level, u32 darwin_opt,
			  void __user *value, unsigned long length_or_ptr, bool set)
{
	u32 __user *length = (u32 __user *)length_or_ptr;
	u32 capacity = 0, size = (u32)length_or_ptr;
	struct socket *sock;
	struct sock *sk;
	int val = 0, err;

	if (set && !value && size)
		return -EFAULT;
	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;
	if (!set && value && get_user(capacity, length))
		return -EFAULT;
	sk = sock->sk;
	if (!sk)
		return -ENOPROTOOPT;
	err = macho_sandbox_check_sockopt(sock, darwin_level, darwin_opt, set);
	if (err)
		return err;

	if (darwin_level == 0xffff) {
		switch (darwin_opt) {
		case 0x0002: /* SO_ACCEPTCONN */
			if (set)
				return -ENOPROTOOPT;
			return macho_getsockopt_int(sock, SO_ACCEPTCONN, 0x0002,
						    value, length, capacity);
		case 0x0004: /* SO_REUSEADDR */
		case 0x0008: /* SO_KEEPALIVE */
		case 0x0010: /* SO_DONTROUTE */
		case 0x0020: /* SO_BROADCAST */
		case 0x0100: /* SO_OOBINLINE */
		case 0x0200: /* SO_REUSEPORT */
		case 0x0400: /* SO_TIMESTAMP */
		case 0x1025: { /* SO_REUSESHAREUID */
			int lopt = darwin_opt == 0x0004 ? SO_REUSEADDR :
				   darwin_opt == 0x0008 ? SO_KEEPALIVE :
				   darwin_opt == 0x0010 ? SO_DONTROUTE :
				   darwin_opt == 0x0020 ? SO_BROADCAST :
				   darwin_opt == 0x0100 ? SO_OOBINLINE :
				   darwin_opt == 0x0400 ? SO_TIMESTAMP_OLD :
				   SO_REUSEPORT;
			u16 true_val = darwin_opt == 0x1025 ? 1 : darwin_opt;

			if (!set)
				return macho_getsockopt_int(sock, lopt, true_val,
							    value, length, capacity);
			if (size < sizeof(int))
				return -EINVAL;
			return do_sock_setsockopt(sock, false, SOL_SOCKET, lopt,
						  USER_SOCKPTR(value), sizeof(int));
		}
		case 0x0080: /* SO_LINGER (ticks, hz=100) */
		case 0x1080: { /* SO_LINGER_SEC (seconds) */
			struct linger lin = {};
			int klen = sizeof(lin);
			u32 cap = capacity;

			if (set) {
				if (size != sizeof(lin))
					return -EINVAL;
				if (copy_from_user(&lin, value, sizeof(lin)))
					return -EFAULT;
				if (darwin_opt == 0x0080 && lin.l_linger > 0)
					lin.l_linger = DIV_ROUND_UP(lin.l_linger, 100);
				return do_sock_setsockopt(sock, false, SOL_SOCKET, SO_LINGER,
							  KERNEL_SOCKPTR(&lin), sizeof(lin));
			}
			err = do_sock_getsockopt(sock, false, SOL_SOCKET, SO_LINGER,
						 KERNEL_SOCKPTR(&lin), KERNEL_SOCKPTR(&klen));
			if (err)
				return err;
			if (lin.l_onoff)
				lin.l_onoff = 0x0080;
			if (darwin_opt == 0x0080 && lin.l_linger > 0 &&
			    lin.l_linger <= INT_MAX / 100)
				lin.l_linger *= 100;
			cap = min_t(u32, cap, sizeof(lin));
			if (cap && copy_to_user(value, &lin, cap))
				return -EFAULT;
			return put_user(cap, length);
		}
		case 0x1001: /* SO_SNDBUF */
		case 0x1002: /* SO_RCVBUF */
		case 0x1004: /* SO_RCVLOWAT */
			if (set)
				return macho_set_sockbuf(sock, darwin_opt == 0x1001 ? SO_SNDBUF :
							       darwin_opt == 0x1002 ? SO_RCVBUF :
							       SO_RCVLOWAT, value, size);
			return macho_getsockopt_int(sock, darwin_opt == 0x1001 ? SO_SNDBUF :
							  darwin_opt == 0x1002 ? SO_RCVBUF :
							  SO_RCVLOWAT, 0, value, length, capacity);
		case 0x1005: /* SO_SNDTIMEO */
		case 0x1006: /* SO_RCVTIMEO */
			return macho_socktimeo(sock, darwin_opt == 0x1005 ? SO_SNDTIMEO_OLD :
						     SO_RCVTIMEO_OLD, value, length_or_ptr,
					       set, capacity);
		case 0x1007: /* SO_ERROR */
		case 0x1008: /* SO_TYPE */
			if (set)
				return -ENOPROTOOPT;
			return macho_getsockopt_int(sock, darwin_opt == 0x1007 ? SO_ERROR : SO_TYPE,
						    0, value, length, capacity);
		case 0x1003: /* SO_SNDLOWAT */
			if (set) {
				struct darwin_socket *ds;

				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				if (val < 1)
					return -EINVAL;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				WRITE_ONCE(ds->sndlowat, val);
				return 0;
			}
			return macho_copyout_int_opt(max_t(int, 1,
						     READ_ONCE(darwin_socket_ro(sock)->sndlowat)),
						     value, length, capacity);
		case 0x1020: /* SO_NREAD */
			if (set)
				return -ENOPROTOOPT;
			return macho_copyout_int_opt(macho_socket_nread(sock, sk),
						     value, length, capacity);
		case 0x1022: /* SO_NOSIGPIPE */
			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				spin_lock(&sock->file->f_lock);
				if (val)
					sock->file->f_mode |= FMODE_MACHO_NOSIGPIPE;
				else
					sock->file->f_mode &= ~FMODE_MACHO_NOSIGPIPE;
				spin_unlock(&sock->file->f_lock);
				return 0;
			}
			val = (READ_ONCE(sock->file->f_mode) & FMODE_MACHO_NOSIGPIPE) ? 1 : 0;
			return macho_copyout_int_opt(val, value, length, capacity);
		case 0x1024: /* SO_NWRITE */
			if (set)
				return -ENOPROTOOPT;
			val = max(0, sk_wmem_alloc_get(sk));
			return macho_copyout_int_opt(val, value, length, capacity);
		case 0x1086: /* SO_TRAFFIC_CLASS */
			if (set) {
				struct darwin_socket *ds;

				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				WRITE_ONCE(ds->traffic_class, val);
				return 0;
			}
			return macho_copyout_int_opt(READ_ONCE(darwin_socket_ro(sock)->traffic_class),
						     value, length, capacity);
		case 0x1107: /* SO_DELEGATED */
			if (set) {
				struct darwin_socket *ds;

				if (size < sizeof(pid_t))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				WRITE_ONCE(ds->delegated_pid, val);
				return 0;
			}
			return macho_copyout_int_opt(READ_ONCE(darwin_socket_ro(sock)->delegated_pid),
						     value, length, capacity);
		case 0x1108: /* SO_DELEGATED_UUID */
		case 0x1111: /* SO_NECP_CLIENTUUID */
		case 0x1120: { /* SO_NECP_LISTENUUID */
			const u8 *rslot;
			u8 tmp[16];
			u32 cap = capacity;

			if (set) {
				struct darwin_socket *ds;
				u8 *wslot;

				if (size != 16)
					return -EINVAL;
				if (copy_from_user(tmp, value, 16))
					return -EFAULT;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				wslot = darwin_opt == 0x1108 ? ds->delegated_uuid :
					darwin_opt == 0x1111 ? ds->necp_uuid :
					ds->necp_listen_uuid;
				memcpy(wslot, tmp, 16);
				return 0;
			}
			cap = min_t(u32, cap, 16);
			rslot = darwin_opt == 0x1108 ? darwin_socket_ro(sock)->delegated_uuid :
				darwin_opt == 0x1111 ? darwin_socket_ro(sock)->necp_uuid :
				darwin_socket_ro(sock)->necp_listen_uuid;
			if (cap && copy_to_user(value, rslot, cap))
				return -EFAULT;
			return put_user(cap, length);
		}
		case 0x1112: /* SO_NUMRCVPKT */
			if (set)
				return -ENOPROTOOPT;
			return macho_copyout_int_opt(skb_queue_len_lockless(&sk->sk_receive_queue),
						     value, length, capacity);
		case 0x1101: /* SO_ISDEFUNCT */
			if (set)
				return -ENOPROTOOPT;
			return macho_copyout_int_opt(0, value, length, capacity);
		case 0x1119: /* SO_NETSVC_MARKING_LEVEL */
			if (set)
				return -ENOPROTOOPT;
			return macho_copyout_int_opt(1, value, length, capacity);
		case 0x1131: /* SO_RESOLVER_SIGNATURE */
			if (set) {
				if (size && !access_ok(value, size))
					return -EFAULT;
				return 0;
			}
			return put_user(0, length);
		case 0x1134: { /* SO_BINDTODEVICE */
			char ifname[IFNAMSIZ] = {};

			if (!set)
				return macho_passthrough_sockopt(sock, SOL_SOCKET, SO_BINDTODEVICE,
								 value, length_or_ptr, false, 0,
								 false, capacity);
			if (size > IFNAMSIZ)
				return -EINVAL;
			if (size && copy_from_user(ifname, value, size))
				return -EFAULT;
			ifname[IFNAMSIZ - 1] = '\0';
			if (!strcmp(ifname, "lo0"))
				strscpy(ifname, "lo", sizeof(ifname));
			return do_sock_setsockopt(sock, false, SOL_SOCKET, SO_BINDTODEVICE,
						  KERNEL_SOCKPTR(ifname), strlen(ifname) + 1);
		}
		case 0x1136: /* SO_MAX_PACING_RATE */
			return macho_passthrough_sockopt(sock, SOL_SOCKET, SO_MAX_PACING_RATE,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 0x0001: /* SO_DEBUG */
		case 0x0040: /* SO_USELOOPBACK */
		case 0x0800: /* SO_TIMESTAMP_MONOTONIC */
		case 0x2000: /* SO_DONTTRUNC */
		case 0x4000: /* SO_WANTMORE */
		case 0x8000: /* SO_WANTOOBFLAG */
		case 0x10000: /* SO_NOWAKEFROMSLEEP */
		case 0x20000: /* SO_NOAPNFALLBK */
		case 0x40000: /* SO_TIMESTAMP_CONTINUOUS */
		case 0x1023: /* SO_NOADDRERR */
		case 0x1081: /* SO_RESTRICTIONS */
		case 0x1082: /* SO_RANDOMPORT */
		case 0x1087: /* SO_RECV_TRAFFIC_CLASS */
		case 0x1116: /* SO_NET_SERVICE_TYPE */
		case 0x1124: { /* SO_WANT_KEV_SOCKET_CLOSED */
			u32 bit = darwin_opt == 0x1082 ? MACHO_SEX_SO_RANDOMPORT :
				  darwin_opt == 0x1087 ? MACHO_SEX_SO_RECV_TCLASS :
				  darwin_opt == 0x1124 ? MACHO_SEX_SO_WANT_KEV_CLOSED : 0;
			struct macho_sock_extra *extra;
			unsigned long irqflags;

			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				extra = macho_sock_extra_ensure(sk);
				if (!extra)
					return -ENOMEM;
				spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
				if (darwin_opt == 0x1116)
					extra->net_service_type = val;
				else if (val)
					extra->flags |= bit;
				else
					extra->flags &= ~bit;
				spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
				return 0;
			}
			val = 0;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra = macho_sock_extra_find(sk);
			if (extra)
				val = darwin_opt == 0x1116 ? extra->net_service_type :
							     !!(extra->flags & bit);
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			return macho_copyout_int_opt(val, value, length, capacity);
		}
		case 0x1083: /* SO_NP_EXTENSIONS */
		case 0x1090: /* SO_PRIVILEGED_TRAFFIC_CLASS */
		case 0x1100: /* SO_DEFUNCTOK */
		case 0x1102: /* SO_OPPORTUNISTIC */
		case 0x1103: /* SO_FLUSH */
		case 0x1104: /* SO_RECV_ANYIF */
		case 0x1105: /* SO_TRAFFIC_MGT_BACKGROUND */
		case 0x1109: /* SO_NECP_ATTRIBUTES */
		case 0x1113: /* SO_AWDL_UNRESTRICTED */
		case 0x1114: /* SO_EXTENDED_BK_IDLE */
		case 0x1115: /* SO_MARK_CELLFALLBACK */
		case 0x1117: /* SO_QOSMARKING_POLICY_OVERRIDE */
		case 0x1118: /* SO_INTCOPROC_ALLOW */
		case 0x1123: /* SO_STATISTICS_EVENT */
		case 0x1125: /* SO_MARK_KNOWN_TRACKER */
		case 0x1126: /* SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED */
		case 0x1127: /* SO_MARK_WAKE_PKT */
		case 0x1128: /* SO_RECV_WAKE_PKT */
		case 0x1129: /* SO_MARK_APPROVED_APP_DOMAIN */
		case 0x1130: /* SO_FALLBACK_MODE */
		case 0x1135: /* SO_MARK_DOMAIN_INFO_SILENT */
		case 0x1137: /* SO_CONNECTION_IDLE */
			if (set) {
				if (size && !access_ok(value, size))
					return -EFAULT;
				return 0;
			}
			return macho_copyout_int_opt(0, value, length, capacity);
		default:
			return -ENOPROTOOPT;
		}
	}

	/* XNU dispatches non-SOL_SOCKET options on AF_UNIX sockets via uipc_ctloutput. */
	if (sk_is_unix(sk))
		return macho_local_sockopt(sock, darwin_opt, value, length_or_ptr, set, capacity);

	/* Forward PF_SYSTEM (SYSPROTO_CONTROL / SYSPROTO_EVENT) options to socket ops. */
	if (sk->sk_family == AF_UNSPEC &&
	    (darwin_level == DARWIN_SYSPROTO_CONTROL ||
	     darwin_level == DARWIN_SYSPROTO_EVENT)) {
		const struct proto_ops *ops = READ_ONCE(sock->ops);

		if (!ops)
			return -ENOPROTOOPT;
		if (set) {
			if (size > INT_MAX)
				return -EINVAL;
			if (!ops->setsockopt)
				return -ENOPROTOOPT;
			return do_sock_setsockopt(sock, false, darwin_level,
						  darwin_opt,
						  USER_SOCKPTR(value), size);
		}
		if (!ops->getsockopt && !ops->getsockopt_iter)
			return -ENOPROTOOPT;
		return do_sock_getsockopt(sock, false, darwin_level, darwin_opt,
					  USER_SOCKPTR(value),
					  USER_SOCKPTR(length));
	}

	if (darwin_level == IPPROTO_TCP)
		return macho_tcp_sockopt(sock, darwin_opt, value, length_or_ptr, set, capacity);

	if (darwin_level == IPPROTO_IP) {
		switch (darwin_opt) {
		case 2: /* IP_HDRINCL */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_HDRINCL,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 3: /* IP_TOS */
		case 4: /* IP_TTL */
			return macho_unicast_sockopt(sock, IPPROTO_IP,
						     darwin_opt == 3 ? IP_TOS : IP_TTL,
						     value, length_or_ptr, set, capacity);
		case 7:  /* IP_RECVDSTADDR */
		case 20: /* IP_RECVIF */
		case 26: { /* IP_PKTINFO */
			u8 bit = darwin_opt == 26 ? MACHO_CMSG_IP_PKTINFO :
				 darwin_opt == 7 ? MACHO_CMSG_IP_RECVDSTADDR :
				 MACHO_CMSG_IP_RECVIF;
			struct darwin_socket *ds;
			u8 flags_now;

			if (!set) {
				val = (READ_ONCE(darwin_socket_ro(sock)->cmsg_flags) & bit) ? 1 : 0;
				return macho_copyout_int_opt(val, value, length, capacity);
			}
			if (size < sizeof(int))
				return -EINVAL;
			if (get_user(val, (int __user *)value))
				return -EFAULT;
			ds = darwin_socket_ensure(sock);
			if (!ds)
				return -ENOMEM;
			flags_now = READ_ONCE(ds->cmsg_flags);
			if (val)
				flags_now |= bit;
			else
				flags_now &= ~bit;
			WRITE_ONCE(ds->cmsg_flags, flags_now);
			val = (flags_now & (MACHO_CMSG_IP_PKTINFO |
					    MACHO_CMSG_IP_RECVDSTADDR |
					    MACHO_CMSG_IP_RECVIF)) ? 1 : 0;
			return do_sock_setsockopt(sock, false, IPPROTO_IP, IP_PKTINFO,
						  KERNEL_SOCKPTR(&val), sizeof(val));
		}
		case 9: /* IP_MULTICAST_IF */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_MULTICAST_IF,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 10: /* IP_MULTICAST_TTL */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL,
							 value, length_or_ptr, set, 4, true,
							 capacity);
		case 11: /* IP_MULTICAST_LOOP */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP,
							 value, length_or_ptr, set, 4, true,
							 capacity);
		case 12: /* IP_ADD_MEMBERSHIP */
		case 13: /* IP_DROP_MEMBERSHIP */
			if (!set)
				return -ENOPROTOOPT;
			return macho_passthrough_sockopt(sock, IPPROTO_IP,
							 darwin_opt == 12 ? IP_ADD_MEMBERSHIP :
									    IP_DROP_MEMBERSHIP,
							 value, length_or_ptr, true,
							 sizeof(struct ip_mreq), false, capacity);
		case 23: /* IP_STRIPHDR */
			if (set) {
				struct darwin_socket *ds;

				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				WRITE_ONCE(ds->striphdr, !!val);
				return 0;
			}
			val = READ_ONCE(darwin_socket_ro(sock)->striphdr) ? 1 : 0;
			return macho_copyout_int_opt(val, value, length, capacity);
		case 24: /* IP_RECVTTL */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_RECVTTL,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 25: /* IP_BOUND_IF */
			return macho_passthrough_sockopt(sock, SOL_SOCKET, SO_BINDTOIFINDEX,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 27: /* IP_RECVTOS */
			return macho_passthrough_sockopt(sock, IPPROTO_IP, IP_RECVTOS,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 28: { /* IP_DONTFRAG */
			struct macho_sock_extra *extra;
			unsigned long irqflags;

			if (set) {
				int pm;

				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				extra = macho_sock_extra_ensure(sk);
				if (!extra)
					return -ENOMEM;
				pm = val ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
				err = do_sock_setsockopt(sock, false, IPPROTO_IP,
							 IP_MTU_DISCOVER,
							 KERNEL_SOCKPTR(&pm), sizeof(pm));
				if (err)
					return err;
				spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
				if (val)
					extra->flags |= MACHO_SEX_IP_DONTFRAG;
				else
					extra->flags &= ~MACHO_SEX_IP_DONTFRAG;
				spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
				return 0;
			}
			val = 0;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra = macho_sock_extra_find(sk);
			if (extra)
				val = !!(extra->flags & MACHO_SEX_IP_DONTFRAG);
			else
				val = READ_ONCE(inet_sk(sk)->pmtudisc) == IP_PMTUDISC_DO;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			return macho_copyout_int_opt(val, value, length, capacity);
		}
		case 66: { /* IP_MULTICAST_IFINDEX */
			struct ip_mreqn mreqn = {};

			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(mreqn.imr_ifindex, (int __user *)value))
					return -EFAULT;
				return do_sock_setsockopt(sock, false, IPPROTO_IP,
							  IP_MULTICAST_IF,
							  KERNEL_SOCKPTR(&mreqn), sizeof(mreqn));
			}
			return macho_copyout_int_opt(READ_ONCE(inet_sk(sk)->mc_index),
						     value, length, capacity);
		}
		case 19: { /* IP_PORTRANGE */
			struct macho_sock_extra *extra;
			unsigned long irqflags;

			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				if (val < 0 || val > 2)
					return -EINVAL;
				extra = macho_sock_extra_ensure(sk);
				if (!extra)
					return -ENOMEM;
				spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
				extra->ip_portrange = val;
				spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
				return 0;
			}
			val = 0;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra = macho_sock_extra_find(sk);
			if (extra)
				val = extra->ip_portrange;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			return macho_copyout_int_opt(val, value, length, capacity);
		}
		case 65:   /* IP_TRAFFIC_MGT_BACKGROUND */
		case 6969: /* IP_NO_IFT_CELLULAR */
		case 9696: /* IP_OUT_IF */
			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				return get_user(val, (int __user *)value) ? -EFAULT : 0;
			}
			return macho_copyout_int_opt(0, value, length, capacity);
		default:
			return -ENOPROTOOPT;
		}
	}

	if (darwin_level == IPPROTO_IPV6) {
		switch (darwin_opt) {
		case 4:  /* IPV6_UNICAST_HOPS */
		case 36: /* IPV6_TCLASS */
			return macho_unicast_sockopt(sock, IPPROTO_IPV6,
						     darwin_opt == 4 ? IPV6_UNICAST_HOPS :
								       IPV6_TCLASS,
						     value, length_or_ptr, set, capacity);
		case 9: /* IPV6_MULTICAST_IF */
			return macho_ipv6_int_sockopt(sock, IPV6_MULTICAST_IF, value,
						      length_or_ptr, set, capacity);
		case 10: /* IPV6_MULTICAST_HOPS */
			return macho_ipv6_int_sockopt(sock, IPV6_MULTICAST_HOPS, value,
						      length_or_ptr, set, capacity);
		case 11: /* IPV6_MULTICAST_LOOP */
			return macho_ipv6_int_sockopt(sock, IPV6_MULTICAST_LOOP, value,
						      length_or_ptr, set, capacity);
		case 12: /* IPV6_JOIN_GROUP */
		case 13: /* IPV6_LEAVE_GROUP */
			if (!set)
				return -ENOPROTOOPT;
			return macho_passthrough_sockopt(sock, IPPROTO_IPV6,
							 darwin_opt == 12 ? IPV6_ADD_MEMBERSHIP :
									    IPV6_DROP_MEMBERSHIP,
							 value, length_or_ptr, true,
							 sizeof(struct ipv6_mreq), false, capacity);
		case 18: /* ICMP6_FILTER */
			return macho_passthrough_sockopt(sock, IPPROTO_ICMPV6, ICMPV6_FILTER,
							 value, length_or_ptr, set,
							 sizeof(struct icmp6_filter), false,
							 capacity);
		case 19: /* IPV6_2292PKTINFO */
		case 61: /* IPV6_RECVPKTINFO */
			if (set && size == sizeof(int) && !get_user(val, (int __user *)value)) {
				struct darwin_socket *ds = darwin_socket_ensure(sock);

				if (ds) {
					u8 f = READ_ONCE(ds->cmsg_flags);

					if (darwin_opt == 19 && val)
						f |= MACHO_CMSG_IPV6_2292PKTINFO;
					else if (!val || darwin_opt == 61)
						f &= ~MACHO_CMSG_IPV6_2292PKTINFO;
					WRITE_ONCE(ds->cmsg_flags, f);
				}
			}
			return macho_ipv6_int_sockopt(sock, IPV6_RECVPKTINFO, value,
						      length_or_ptr, set, capacity);
		case 20: /* IPV6_2292HOPLIMIT */
		case 37: /* IPV6_RECVHOPLIMIT */
			if (set && size == sizeof(int) && !get_user(val, (int __user *)value)) {
				struct darwin_socket *ds = darwin_socket_ensure(sock);

				if (ds) {
					u8 f = READ_ONCE(ds->cmsg_flags);

					if (darwin_opt == 20 && val)
						f |= MACHO_CMSG_IPV6_2292HOPLIMIT;
					else if (!val || darwin_opt == 37)
						f &= ~MACHO_CMSG_IPV6_2292HOPLIMIT;
					WRITE_ONCE(ds->cmsg_flags, f);
				}
			}
			return macho_ipv6_int_sockopt(sock, IPV6_RECVHOPLIMIT, value,
						      length_or_ptr, set, capacity);
		case 26: /* IPV6_CHECKSUM */
			return macho_ipv6_int_sockopt(sock, IPV6_CHECKSUM, value,
						      length_or_ptr, set, capacity);
		case 27: /* IPV6_V6ONLY */
			return macho_ipv6_int_sockopt(sock, IPV6_V6ONLY, value,
						      length_or_ptr, set, capacity);
		case 35: /* IPV6_RECVTCLASS */
			return macho_ipv6_int_sockopt(sock, IPV6_RECVTCLASS, value,
						      length_or_ptr, set, capacity);
		case 42: /* IPV6_USE_MIN_MTU */
			if (set) {
				struct darwin_socket *ds;

				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				if (val < -1 || val > 1)
					return -EINVAL;
				ds = darwin_socket_ensure(sock);
				if (!ds)
					return -ENOMEM;
				WRITE_ONCE(ds->ipv6_minmtu, (s8)val);
				return 0;
			}
			return macho_copyout_int_opt((int)READ_ONCE(darwin_socket_ro(sock)->ipv6_minmtu),
						     value, length, capacity);
		case 43: /* IPV6_RECVPATHMTU */
			return macho_ipv6_int_sockopt(sock, IPV6_RECVPATHMTU, value,
						      length_or_ptr, set, capacity);
		case 46: /* IPV6_3542PKTINFO */
			return macho_passthrough_sockopt(sock, IPPROTO_IPV6, IPV6_PKTINFO,
							 value, length_or_ptr, set,
							 sizeof(struct in6_pktinfo), false,
							 capacity);
		case 59: /* IPV6_AUTOFLOWLABEL */
			return macho_ipv6_int_sockopt(sock, IPV6_AUTOFLOWLABEL, value,
						      length_or_ptr, set, capacity);
		case 62: /* IPV6_DONTFRAG */
			return macho_ipv6_int_sockopt(sock, IPV6_DONTFRAG, value,
						      length_or_ptr, set, capacity);
		case 125: /* IPV6_BOUND_IF */
			return macho_passthrough_sockopt(sock, SOL_SOCKET, SO_BINDTOIFINDEX,
							 value, length_or_ptr, set, 4, false,
							 capacity);
		case 14: /* IPV6_PORTRANGE */
		case 63: { /* IPV6_PREFER_TEMPADDR */
			struct macho_sock_extra *extra;
			unsigned long irqflags;

			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				if (get_user(val, (int __user *)value))
					return -EFAULT;
				if (darwin_opt == 14 && (val < 0 || val > 2))
					return -EINVAL;
				extra = macho_sock_extra_ensure(sk);
				if (!extra)
					return -ENOMEM;
				spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
				if (darwin_opt == 14)
					extra->ipv6_portrange = val;
				else
					extra->ipv6_prefer_tempaddr = val;
				spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
				return 0;
			}
			val = 0;
			spin_lock_irqsave(&macho_sock_extra_lock, irqflags);
			extra = macho_sock_extra_find(sk);
			if (extra)
				val = darwin_opt == 14 ? extra->ipv6_portrange :
							 extra->ipv6_prefer_tempaddr;
			spin_unlock_irqrestore(&macho_sock_extra_lock, irqflags);
			return macho_copyout_int_opt(val, value, length, capacity);
		}
		case 6969: /* IPV6_NO_IFT_CELLULAR */
		case 9696: /* IPV6_OUT_IF */
			if (set) {
				if (size < sizeof(int))
					return -EINVAL;
				return get_user(val, (int __user *)value) ? -EFAULT : 0;
			}
			return macho_copyout_int_opt(0, value, length, capacity);
		default:
			return -ENOPROTOOPT;
		}
	}

	if (darwin_level == IPPROTO_ICMPV6 && darwin_opt == 18)
		return macho_passthrough_sockopt(sock, IPPROTO_ICMPV6, ICMPV6_FILTER,
						 value, length_or_ptr, set,
						 sizeof(struct icmp6_filter), false, capacity);

	return -ENOPROTOOPT;
}

struct macho_sa_endpoints {
	u32 sae_srcif;
	u64 sae_srcaddr;
	u32 sae_srcaddrlen;
	u64 sae_dstaddr;
	u32 sae_dstaddrlen;
};

static_assert(sizeof(struct macho_sa_endpoints) == 40);

long macho_connectx(const struct pt_regs *regs)
{
	int fd = regs->di;
	const void __user *uendpoints = (const void __user *)regs->si;
	const struct iovec __user *uiov = (const struct iovec __user *)regs->r8;
	unsigned int iovcnt = regs->r9;
	struct {
		u64 len_ptr;
		u64 connid_ptr;
	} stack_args;
	struct macho_sa_endpoints ep;
	struct sockaddr_storage src, dst;
	struct socket *sock;
	u64 __user *ulen;
	u32 __user *uconnid;
	u64 bytes_written = 0;
	u32 cid = 1;
	int err, err1;

	if (regs->sp >= TASK_SIZE_MAX - sizeof(stack_args) - sizeof(u64) ||
	    copy_from_user(&stack_args, (const void __user *)(regs->sp + sizeof(u64)),
			   sizeof(stack_args)))
		return -EFAULT;
	ulen = u64_to_user_ptr(stack_args.len_ptr);
	uconnid = u64_to_user_ptr(stack_args.connid_ptr);

	if (!uendpoints)
		return -EINVAL;
	if (copy_from_user(&ep, uendpoints, sizeof(ep)))
		return -EFAULT;
	if (!ep.sae_dstaddr)
		return -EINVAL;
	if (uiov && (!iovcnt || iovcnt > UIO_MAXIOV || !ulen))
		return -EINVAL;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;

	if (ep.sae_srcaddr) {
		err = macho_sockaddr_to_kernel_ext(u64_to_user_ptr(ep.sae_srcaddr),
						   ep.sae_srcaddrlen, &src, false);
		if (err)
			return err;
	}
	err = macho_sockaddr_to_kernel_ext(u64_to_user_ptr(ep.sae_dstaddr),
					   ep.sae_dstaddrlen, &dst,
					   sock->type == SOCK_DGRAM);
	if (err)
		return err;

	if (ep.sae_srcif) {
		int ifindex = ep.sae_srcif;

		err = sock_setsockopt(sock, SOL_SOCKET, SO_BINDTOIFINDEX,
				      KERNEL_SOCKPTR(&ifindex), sizeof(ifindex));
		if (err)
			return err;
	}
	if (ep.sae_srcaddr) {
		err = __sys_bind_socket(sock, &src, ep.sae_srcaddrlen);
		if (err)
			return err;
	}

	err = connect_socket(sock, &dst, ep.sae_dstaddrlen, sock->file->f_flags);
	if (!err && uiov) {
		struct iovec iovstack[UIO_FASTIOV], *iov = iovstack;
		struct msghdr msg = {};
		long sent;

		sent = import_iovec(ITER_SOURCE, uiov, iovcnt, UIO_FASTIOV,
				    &iov, &msg.msg_iter);
		if (sent < 0)
			err = sent;
		else {
			msg.msg_flags = (sock->file->f_flags & O_NONBLOCK) ? MSG_DONTWAIT : 0;
			if (READ_ONCE(sock->file->f_mode) & FMODE_MACHO_NOSIGPIPE)
				msg.msg_flags |= MSG_NOSIGNAL;
			sent = sock_sendmsg(sock, &msg);
			kfree(iov);
			if (sent >= 0)
				bytes_written = sent;
			else if (sent != -EAGAIN && sent != -EINPROGRESS)
				err = sent;
		}
	}

	if (ulen) {
		err1 = put_user(bytes_written, ulen);
		if (err1 && !err)
			err = err1;
	}
	if (uconnid) {
		err1 = put_user(cid, uconnid);
		if (err1 && !err)
			err = err1;
	}
	return err;
}

long macho_disconnectx(int fd, u32 associd, u32 connid)
{
	struct sockaddr_storage unspec = { .ss_family = AF_UNSPEC };
	struct socket *sock;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;
	if (sock->type == SOCK_DGRAM)
		return connect_socket(sock, &unspec, sizeof(struct sockaddr),
				      sock->file->f_flags);
	return __sys_shutdown_sock(sock, SHUT_RDWR);
}

long macho_socket_delegate(int domain, int type, int protocol, pid_t epid)
{
	int lfamily, err, fd;

	lfamily = macho_socket_family(domain);
	if (lfamily < 0)
		return macho_special_socket(domain, type, protocol);
	err = macho_sandbox_check_darwin_socket_create(domain, type, protocol);
	if (err)
		return err;
	err = macho_socket_validate(lfamily, type, protocol);
	if (err)
		return err;
	fd = __sys_socket(lfamily, type, protocol);
	if (fd >= 0) {
		CLASS(fd, f)(fd);
		struct socket *sock = fd_empty(f) ? NULL : sock_from_file(fd_file(f));

		if (sock) {
			struct darwin_socket *ds = darwin_socket_ensure(sock);

			if (ds)
				WRITE_ONCE(ds->delegated_pid, epid);
		}
	}
	return fd;
}

long macho_pid_shutdown_sockets(pid_t pid, int level)
{
	struct task_struct *task;
	unsigned int fd = 0;
	int err;

	if (level != 1 && level != 2)
		return -EINVAL;
	if (pid <= 0)
		return -ESRCH;

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	if (!capable(CAP_NET_ADMIN) && !same_thread_group(current, task)) {
		put_task_struct(task);
		return -EPERM;
	}
	err = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_SUSPEND_RESUME);
	if (err) {
		put_task_struct(task);
		return err;
	}

	for (;;) {
		struct file *file = NULL;
		struct files_struct *files;
		struct fdtable *fdt;

		task_lock(task);
		files = task->files;
		if (files) {
			rcu_read_lock();
			fdt = files_fdtable(files);
			while (fd < fdt->max_fds) {
				struct file *cand = files_lookup_fd_raw(files, fd++);

				if (cand && get_file_rcu(&cand)) {
					file = cand;
					break;
				}
			}
			rcu_read_unlock();
		}
		task_unlock(task);
		if (!file)
			break;
		if (sock_from_file(file))
			__sys_shutdown_sock(sock_from_file(file), SHUT_RDWR);
		fput(file);
	}
	put_task_struct(task);
	return 0;
}

/* Darwin x86-64 pointers and iovec elements match Linux. Its counts do not. */
struct macho_user_msghdr {
	u64 name;
	u32 namelen, name_pad;
	u64 iov;
	s32 iovlen;
	u32 iov_pad;
	u64 control;
	u32 controllen;
	s32 flags;
};

static_assert(sizeof(struct macho_user_msghdr) == 48);
static_assert(offsetof(struct macho_user_msghdr, controllen) == 40);

#define DARWIN_MSG_PEEK		0x02
#define DARWIN_MSG_EOR		0x08
#define DARWIN_MSG_TRUNC	0x10
#define DARWIN_MSG_CTRUNC	0x20
#define DARWIN_MSG_WAITALL	0x40
#define DARWIN_MSG_DONTWAIT	0x80
#define DARWIN_CMSG_SOL_SOCKET	0xffff
#define DARWIN_CMSG_SCM_RIGHTS	1

struct macho_cmsghdr {
	u32 len;
	s32 level, type;
};

static_assert(sizeof(struct macho_cmsghdr) == 12);

static long macho_send_rights(struct socket *sock, struct msghdr *msg,
			      unsigned int flags, void __user *control, u32 len)
{
	u8 ctl_stack[256] __aligned(sizeof(__kernel_size_t));
	struct macho_cmsghdr header;
	struct cmsghdr *native;
	size_t payload, space;
	long result;

	if (len <= sizeof(header) ||
	    len > ALIGN(sizeof(header) + SCM_MAX_FD * sizeof(int), sizeof(u64)))
		return -EINVAL;
	if (copy_from_user(&header, control, sizeof(header)))
		return -EFAULT;

	if (header.len <= sizeof(header) ||
	    header.len > sizeof(header) + SCM_MAX_FD * sizeof(int))
		return -EINVAL;
	if (len < header.len || len > ALIGN(header.len, sizeof(u64)))
		return -EINVAL;
	payload = header.len - sizeof(header);
	if (payload % sizeof(int))
		return -EINVAL;
	if (header.level != DARWIN_CMSG_SOL_SOCKET || header.type != DARWIN_CMSG_SCM_RIGHTS)
		return -EINVAL;
	space = CMSG_SPACE(payload);
	if (space <= sizeof(ctl_stack)) {
		memset(ctl_stack, 0, space);
		native = (struct cmsghdr *)ctl_stack;
	} else {
		native = kzalloc(space, GFP_KERNEL);
		if (!native)
			return -ENOMEM;
	}
	native->cmsg_len = CMSG_LEN(payload);
	native->cmsg_level = SOL_SOCKET;
	native->cmsg_type = SCM_RIGHTS;
	if (copy_from_user(CMSG_DATA(native), control + sizeof(header), payload)) {
		result = -EFAULT;
		goto out;
	}
	msg->msg_control = native;
	msg->msg_controllen = space;
	msg->msg_flags = flags;
	if (sock->file->f_flags & O_NONBLOCK)
		msg->msg_flags |= MSG_DONTWAIT;
	result = sock_sendmsg(sock, msg);
out:
	if ((u8 *)native != ctl_stack)
		kfree(native);
	return result;
}

static int macho_recv_rights(struct macho_user_msghdr __user *user,
			     const struct macho_user_msghdr *input,
			     struct scm_fp_list *files, u32 flags)
{
	struct macho_cmsghdr header = {
		.level = DARWIN_CMSG_SOL_SOCKET,
		.type = DARWIN_CMSG_SCM_RIGHTS,
	};
	void __user *control = u64_to_user_ptr(input->control);
	int fds_stack[64], *fds = fds_stack;
	int count = 0, limit, i, result = -EFAULT;
	u32 control_len = 0;

	if (files && input->controllen) {
		header.len = sizeof(header) + files->count * sizeof(int);
		control_len = min(header.len, input->controllen);
		if (control_len < header.len)
			flags |= DARWIN_MSG_CTRUNC;

		/* Publish only complete descriptor numbers visible to the caller. */
		limit = control_len > sizeof(header) ?
			(control_len - sizeof(header)) / sizeof(int) : 0;
		if (limit > ARRAY_SIZE(fds_stack)) {
			fds = kmalloc_array(limit, sizeof(*fds), GFP_KERNEL);
			if (!fds)
				return -ENOMEM;
		}
		while (count < limit) {
			int fd;

			result = security_file_receive(files->fp[count]);
			if (result)
				goto out;
			fd = get_unused_fd_flags(0);
			if (fd < 0) {
				result = fd == -EMFILE ? -EMSGSIZE : fd;
				goto out;
			}
			fds[count++] = fd;
		}

		result = -EFAULT;
		if (copy_to_user(control, &header, min_t(u32, sizeof(header), control_len)) ||
		    (count && copy_to_user(control + sizeof(header), fds, count * sizeof(int))))
			goto out;
		if (control_len > sizeof(header) + count * sizeof(int) &&
		    clear_user(control + sizeof(header) + count * sizeof(int),
			       control_len - sizeof(header) - count * sizeof(int)))
			goto out;
	}

	if (put_user(control_len, &user->controllen) || put_user(flags, &user->flags))
		goto out;

	for (i = 0; i < count; i++) {
		struct file *file = get_file(files->fp[i]);

		__receive_sock(file);
		fd_install(fds[i], file);
	}
	result = 0;
out:
	if (result)
		while (count)
			put_unused_fd(fds[--count]);
	if (fds != fds_stack)
		kfree(fds);
	return result;
}

static long macho_send_cmsgs(struct socket *sock, struct msghdr *msg,
			     unsigned int flags, void __user *control, u32 len)
{
	u8 ctl_stack[256] __aligned(sizeof(__kernel_size_t));
	u8 *kbuf = ctl_stack, *dst;
	size_t kcap, koff = 0;
	u32 uoff = 0;
	long result;

	if (len < sizeof(struct macho_cmsghdr) || len > 4096)
		return -EINVAL;
	/* Linux 64-bit cmsghdr adds 4 bytes per header and 8-byte alignment. */
	kcap = (size_t)len * 2 + 64;
	if (kcap <= sizeof(ctl_stack)) {
		memset(ctl_stack, 0, kcap);
	} else {
		kbuf = kzalloc(kcap, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
	}

	while (uoff < len) {
		struct macho_cmsghdr dhdr;
		struct cmsghdr *lhdr;
		u32 payload, ustep;
		int llevel = 0, ltype = 0;
		size_t lpayload;
		int intval = 0;
		bool promote_u8_to_int = false;

		if (len - uoff < sizeof(dhdr)) {
			result = -EINVAL;
			goto out;
		}
		if (copy_from_user(&dhdr, control + uoff, sizeof(dhdr))) {
			result = -EFAULT;
			goto out;
		}
		if (dhdr.len < sizeof(dhdr) || dhdr.len > len - uoff) {
			result = -EINVAL;
			goto out;
		}
		payload = dhdr.len - sizeof(dhdr);
		ustep = ALIGN(dhdr.len, 4);
		if (dhdr.level == DARWIN_CMSG_SOL_SOCKET && dhdr.type == DARWIN_CMSG_SCM_RIGHTS) {
			if (!payload || (payload % sizeof(int)) ||
			    payload > SCM_MAX_FD * sizeof(int)) {
				result = -EINVAL;
				goto out;
			}
			llevel = SOL_SOCKET;
			ltype = SCM_RIGHTS;
			lpayload = payload;
		} else if (dhdr.level == IPPROTO_IP && dhdr.type == 26 /* IP_PKTINFO */) {
			if (payload < sizeof(struct in_pktinfo)) {
				result = -EINVAL;
				goto out;
			}
			llevel = SOL_IP;
			ltype = IP_PKTINFO;
			lpayload = sizeof(struct in_pktinfo);
		} else if (dhdr.level == IPPROTO_IP &&
			   (dhdr.type == 4 || dhdr.type == 24 || dhdr.type == 3)) {
			if (payload != 1 && payload != sizeof(int)) {
				result = -EINVAL;
				goto out;
			}
			llevel = SOL_IP;
			ltype = dhdr.type == 3 ? IP_TOS : IP_TTL;
			lpayload = sizeof(int);
			promote_u8_to_int = (payload == 1);
		} else if (dhdr.level == IPPROTO_IPV6 &&
			   (dhdr.type == 46 || dhdr.type == 19) /* IPV6_PKTINFO */) {
			if (payload < sizeof(struct in6_pktinfo)) {
				result = -EINVAL;
				goto out;
			}
			llevel = SOL_IPV6;
			ltype = IPV6_PKTINFO;
			lpayload = sizeof(struct in6_pktinfo);
		} else if (dhdr.level == IPPROTO_IPV6 &&
			   (dhdr.type == 47 || dhdr.type == 20 || dhdr.type == 36)) {
			if (payload < sizeof(int)) {
				result = -EINVAL;
				goto out;
			}
			llevel = SOL_IPV6;
			ltype = dhdr.type == 36 ? IPV6_TCLASS : IPV6_HOPLIMIT;
			lpayload = sizeof(int);
		} else {
			/* Ignore unsupported Darwin advisory cmsgs (e.g. SCM_TXTIME). */
			uoff = min(len, uoff + ustep);
			continue;
		}

		if (koff + CMSG_SPACE(lpayload) > kcap) {
			result = -EMSGSIZE;
			goto out;
		}
		lhdr = (struct cmsghdr *)(kbuf + koff);
		lhdr->cmsg_len = CMSG_LEN(lpayload);
		lhdr->cmsg_level = llevel;
		lhdr->cmsg_type = ltype;
		dst = CMSG_DATA(lhdr);
		if (promote_u8_to_int) {
			u8 byte_val = 0;

			if (copy_from_user(&byte_val, control + uoff + sizeof(dhdr), 1)) {
				result = -EFAULT;
				goto out;
			}
			intval = byte_val;
			memcpy(dst, &intval, sizeof(intval));
		} else if (copy_from_user(dst, control + uoff + sizeof(dhdr), lpayload)) {
			result = -EFAULT;
			goto out;
		}
		koff += CMSG_SPACE(lpayload);
		uoff = min(len, uoff + ustep);
	}

	msg->msg_control = koff ? kbuf : NULL;
	msg->msg_controllen = koff;
	msg->msg_flags = flags;
	if (sock->file->f_flags & O_NONBLOCK)
		msg->msg_flags |= MSG_DONTWAIT;
	result = sock_sendmsg(sock, msg);
out:
	if (kbuf != ctl_stack)
		kfree(kbuf);
	return result;
}

struct macho_sockaddr_dl_min {
	u8 sdl_len;
	u8 sdl_family;
	u16 sdl_index;
	u8 sdl_type;
	u8 sdl_nlen;
	u8 sdl_alen;
	u8 sdl_slen;
	char sdl_data[24];
};

static int macho_put_user_cmsg(void __user *ubuf, u32 ucap, u32 *uoff, u32 *out_flags,
			       s32 dlevel, s32 dtype, const void *payload, u32 plen)
{
	struct macho_cmsghdr dhdr = {
		.len = sizeof(dhdr) + plen,
		.level = dlevel,
		.type = dtype,
	};
	u32 aligned = ALIGN(dhdr.len, 4);

	if (*uoff + dhdr.len > ucap) {
		*out_flags |= DARWIN_MSG_CTRUNC;
		return 0;
	}
	if (copy_to_user(ubuf + *uoff, &dhdr, sizeof(dhdr)) ||
	    (plen && copy_to_user(ubuf + *uoff + sizeof(dhdr), payload, plen)))
		return -EFAULT;
	if (*uoff + aligned <= ucap) {
		if (aligned > dhdr.len &&
		    clear_user(ubuf + *uoff + dhdr.len, aligned - dhdr.len))
			return -EFAULT;
		*uoff += aligned;
	} else {
		*uoff += dhdr.len;
	}
	return 0;
}

static int macho_recv_inet_cmsgs(struct socket *sock, struct macho_user_msghdr __user *user,
				 const struct macho_user_msghdr *input,
				 const u8 *kbuf, size_t kused, u32 flags)
{
	void __user *ubuf = u64_to_user_ptr(input->control);
	u8 cflags = READ_ONCE(darwin_socket_ro(sock)->cmsg_flags);
	u32 uoff = 0;
	size_t pos = 0;
	int err;

	while (kbuf && pos + sizeof(struct cmsghdr) <= kused) {
		const struct cmsghdr *cm = (const struct cmsghdr *)(kbuf + pos);
		size_t plen, step;
		const u8 *pdata;

		if (cm->cmsg_len < sizeof(*cm) || pos + cm->cmsg_len > kused)
			break;
		plen = cm->cmsg_len - sizeof(*cm);
		pdata = (const u8 *)CMSG_DATA((struct cmsghdr *)cm);
		step = CMSG_ALIGN(cm->cmsg_len);

		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_TIMESTAMP_OLD &&
		    plen >= sizeof(struct __kernel_old_timeval)) {
			const struct __kernel_old_timeval *tv = (const void *)pdata;
			struct macho_sock_timeval dtv = {
				.sec = tv->tv_sec,
				.usec = tv->tv_usec,
			};

			err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
						  DARWIN_CMSG_SOL_SOCKET, 2 /* SCM_TIMESTAMP */,
						  &dtv, sizeof(dtv));
			if (err)
				return err;
		} else if (cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_PKTINFO &&
			   plen >= sizeof(struct in_pktinfo)) {
			const struct in_pktinfo *pi = (const void *)pdata;

			if (cflags & MACHO_CMSG_IP_RECVDSTADDR) {
				err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
							  IPPROTO_IP, 7 /* IP_RECVDSTADDR */,
							  &pi->ipi_addr, sizeof(struct in_addr));
				if (err)
					return err;
			}
			if (cflags & MACHO_CMSG_IP_RECVIF) {
				struct macho_sockaddr_dl_min sdl = {
					.sdl_family = DARWIN_AF_LINK,
					.sdl_index = pi->ipi_ifindex,
					.sdl_type = 6, /* IFT_ETHER */
				};
				struct net_device *dev;

				rcu_read_lock();
				dev = dev_get_by_index_rcu(sock_net(sock->sk), pi->ipi_ifindex);
				if (dev) {
					const char *dname = !strcmp(dev->name, "lo") ? "lo0" : dev->name;
					size_t nlen = min_t(size_t, strlen(dname), 15);
					size_t alen = min_t(size_t, dev->addr_len, 6);

					sdl.sdl_type = dev->type == 772 ? 24 : 6;
					sdl.sdl_nlen = nlen;
					sdl.sdl_alen = alen;
					memcpy(sdl.sdl_data, dname, nlen);
					if (alen)
						memcpy(sdl.sdl_data + nlen, dev->dev_addr, alen);
				}
				rcu_read_unlock();
				sdl.sdl_len = offsetof(struct macho_sockaddr_dl_min, sdl_data) +
					      sdl.sdl_nlen + sdl.sdl_alen;
				err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
							  IPPROTO_IP, 20 /* IP_RECVIF */,
							  &sdl, sdl.sdl_len);
				if (err)
					return err;
			}
			if ((cflags & MACHO_CMSG_IP_PKTINFO) ||
			    !(cflags & (MACHO_CMSG_IP_RECVDSTADDR | MACHO_CMSG_IP_RECVIF))) {
				struct in_pktinfo dpi = {
					.ipi_ifindex = pi->ipi_ifindex,
					.ipi_addr = pi->ipi_addr,
				};

				err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
							  IPPROTO_IP, 26 /* IP_PKTINFO */,
							  &dpi, sizeof(dpi));
				if (err)
					return err;
			}
		} else if (cm->cmsg_level == SOL_IP &&
			   (cm->cmsg_type == IP_TTL || cm->cmsg_type == IP_TOS) &&
			   plen >= 1) {
			u8 byte_val = plen >= sizeof(int) ?
				      (u8)(*(const int *)pdata) : pdata[0];
			s32 dtype = cm->cmsg_type == IP_TTL ? 24 /* IP_RECVTTL */ :
							      27 /* IP_RECVTOS */;

			err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
						  IPPROTO_IP, dtype, &byte_val, 1);
			if (err)
				return err;
		} else if (cm->cmsg_level == SOL_IPV6 && cm->cmsg_type == IPV6_PKTINFO &&
			   plen >= sizeof(struct in6_pktinfo)) {
			s32 dtype = (cflags & MACHO_CMSG_IPV6_2292PKTINFO) ? 19 : 46;

			err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
						  IPPROTO_IPV6, dtype,
						  pdata, sizeof(struct in6_pktinfo));
			if (err)
				return err;
		} else if (cm->cmsg_level == SOL_IPV6 &&
			   (cm->cmsg_type == IPV6_HOPLIMIT || cm->cmsg_type == IPV6_TCLASS) &&
			   plen >= sizeof(int)) {
			s32 dtype = cm->cmsg_type == IPV6_TCLASS ? 36 :
				    (cflags & MACHO_CMSG_IPV6_2292HOPLIMIT) ? 20 : 47;

			err = macho_put_user_cmsg(ubuf, input->controllen, &uoff, &flags,
						  IPPROTO_IPV6, dtype, pdata, sizeof(int));
			if (err)
				return err;
		}
		if (!step)
			break;
		pos += step;
	}

	if (put_user(uoff, &user->controllen) || put_user(flags, &user->flags))
		return -EFAULT;
	return 0;
}

static long macho_socket_msg_one(struct socket *sock, struct macho_user_msghdr __user *user,
				 unsigned int flags, bool send)
{
	u8 kctl_stack[256] __aligned(sizeof(__kernel_size_t));
	struct iovec iovstack[UIO_FASTIOV], *iov = iovstack;
	struct macho_user_msghdr input;
	struct sockaddr_storage address;
	struct scm_cookie rights = {};
	struct msghdr msg = {};
	u8 *kctl = NULL;
	size_t kctl_cap = 0;
	u32 output_flags = 0;
	int family = READ_ONCE(sock->ops)->family;
	bool stream = sock->type == SOCK_STREAM || sock->type == SOCK_SEQPACKET;
	bool is_unix = family == AF_UNIX;
	long result;
	int error;

	/* Darwin returns the copied payload length even when MSG_TRUNC is
	 * supplied on input. Linux would return the complete wire length.
	 */
	if (!stream && !send) {
		if (flags & MSG_TRUNC)
			output_flags |= DARWIN_MSG_TRUNC;
		if (flags & MSG_PEEK)
			output_flags |= DARWIN_MSG_PEEK;
		if (flags & MSG_WAITALL)
			output_flags |= DARWIN_MSG_WAITALL;
		if (flags & MSG_DONTWAIT)
			output_flags |= DARWIN_MSG_DONTWAIT;
		flags &= ~MSG_TRUNC;
	}
	if (flags & ~(send ? MSG_OOB | MSG_DONTROUTE | MSG_DONTWAIT | MSG_NOSIGNAL | MSG_FIN :
			     MSG_OOB | MSG_PEEK | MSG_WAITALL | MSG_DONTWAIT))
		return -EINVAL;
	if (copy_from_user(&input, user, sizeof(input)))
		return -EFAULT;

	if (input.name && (!stream || send)) {
		if (send) {
			if (input.namelen) {
				error = macho_sockaddr_to_kernel(u64_to_user_ptr(input.name),
								 input.namelen, &address);
				if (error)
					return error;
				msg.msg_name = &address;
				msg.msg_namelen = input.namelen;
			}
		} else if (input.namelen) {
			msg.msg_name = &address;
		}
	}
	if (input.iovlen < 0 || input.iovlen > UIO_MAXIOV)
		return -EINVAL;
	if (input.controllen && (!input.control ||
	    !access_ok(u64_to_user_ptr(input.control), input.controllen)))
		return -EFAULT;

	result = import_iovec(send ? ITER_SOURCE : ITER_DEST, u64_to_user_ptr(input.iov),
			      input.iovlen, UIO_FASTIOV, &iov, &msg.msg_iter);
	if (result < 0)
		return result;

	if (send) {
		if (READ_ONCE(sock->file->f_mode) & FMODE_MACHO_NOSIGPIPE)
			flags |= MSG_NOSIGNAL;
		if (is_unix && sock->type == SOCK_DGRAM)
			flags |= MSG_MACHO_UNIX_DGRAM;
		if (input.controllen) {
			if (is_unix)
				result = macho_send_rights(sock, &msg, flags,
							  u64_to_user_ptr(input.control),
							  input.controllen);
			else
				result = macho_send_cmsgs(sock, &msg, flags,
							  u64_to_user_ptr(input.control),
							  input.controllen);
		} else {
			result = __sys_sendmsg_sock(sock, &msg, flags);
		}
		kfree(iov);
		return result;
	}

	if (sock->file->f_flags & O_NONBLOCK)
		flags |= MSG_DONTWAIT;

	if (input.controllen) {
		if (is_unix) {
			msg.msg_flags = MSG_CMSG_MACHO;
			msg.msg_control = &rights;
		} else {
			kctl_cap = clamp_t(size_t, (size_t)input.controllen * 2 + 64, 256, 4096);
			if (kctl_cap <= sizeof(kctl_stack)) {
				memset(kctl_stack, 0, kctl_cap);
				kctl = kctl_stack;
			} else {
				kctl = kzalloc(kctl_cap, GFP_KERNEL);
				if (!kctl) {
					kfree(iov);
					return -ENOMEM;
				}
			}
			msg.msg_control = kctl;
			msg.msg_controllen = kctl_cap;
		}
	}

	result = sock_recvmsg(sock, &msg, flags);
	kfree(iov);
	if (result < 0)
		goto destroy_rights;

	if (input.name) {
		if (!stream && input.namelen && msg.msg_namelen)
			error = macho_sockaddr_to_user(&address, msg.msg_namelen,
					u64_to_user_ptr(input.name), &user->namelen, input.namelen);
		else
			error = put_user(0, &user->namelen);
		if (error) {
			result = error;
			goto destroy_rights;
		}
	}
	if (msg.msg_flags & MSG_EOR)
		output_flags |= DARWIN_MSG_EOR;
	if (msg.msg_flags & MSG_TRUNC)
		output_flags |= DARWIN_MSG_TRUNC;
	if (input.controllen && (msg.msg_flags & MSG_CTRUNC))
		output_flags |= DARWIN_MSG_CTRUNC;

	if (is_unix || !input.controllen)
		error = macho_recv_rights(user, &input, rights.fp, output_flags);
	else
		error = macho_recv_inet_cmsgs(sock, user, &input, kctl,
					      (const u8 *)msg.msg_control - kctl, output_flags);
	if (error)
		result = error;
destroy_rights:
	if (kctl != kctl_stack)
		kfree(kctl);
	scm_destroy(&rights);
	return result;
}

long macho_socket_msg(int fd, void __user *message, unsigned int flags, bool send)
{
	struct socket *sock;
	CLASS(fd, f)(fd);

	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;
	return macho_socket_msg_one(sock, message, flags, send);
}

struct macho_user_msghdr_x {
	struct macho_user_msghdr hdr;
	u64 datalen;
};

static_assert(sizeof(struct macho_user_msghdr_x) == 56);

long macho_socket_msg_x(int fd, void __user *msgp, u32 cnt, unsigned int flags, bool send)
{
	struct macho_user_msghdr_x __user *vec = msgp;
	struct socket *sock;
	CLASS(fd, f)(fd);
	long count = 0, ret = 0;
	u32 i;

	if (!cnt || cnt > UIO_MAXIOV)
		return -EINVAL;
	if (fd_empty(f))
		return -EBADF;
	sock = sock_from_file(fd_file(f));
	if (!sock)
		return -ENOTSOCK;

	for (i = 0; i < cnt; i++) {
		unsigned int cur_flags = flags | (i && !send ? MSG_DONTWAIT : 0);

		ret = macho_socket_msg_one(sock, &vec[i].hdr, cur_flags, send);
		if (ret < 0)
			break;
		if (!send && put_user((u64)ret, &vec[i].datalen)) {
			ret = -EFAULT;
			break;
		}
		count++;
	}
	return count ? count : ret;
}

struct macho_sf_hdtr {
	u64 headers;
	s32 hdr_cnt;
	u32 pad0;
	u64 trailers;
	s32 trl_cnt;
	u32 pad1;
};

static_assert(sizeof(struct macho_sf_hdtr) == 32);

static int macho_sendfile_iov(struct socket *sock, unsigned int msg_flags,
			      u64 uiov, s32 iovcnt, loff_t *sbytes)
{
	struct iovec iovstack[UIO_FASTIOV], *iov = iovstack;
	struct msghdr msg = { .msg_flags = msg_flags };
	ssize_t ret;

	if (iovcnt <= 0 || iovcnt > UIO_MAXIOV)
		return -EINVAL;
	ret = import_iovec(ITER_SOURCE, u64_to_user_ptr(uiov), iovcnt,
			   UIO_FASTIOV, &iov, &msg.msg_iter);
	if (ret < 0)
		return (int)ret;
	if (!iov_iter_count(&msg.msg_iter)) {
		kfree(iov);
		return 0;
	}
	ret = sock_sendmsg(sock, &msg);
	kfree(iov);
	if (ret < 0)
		return (int)ret;
	*sbytes += ret;
	return 0;
}

int macho_sendfile(int fd, int s, loff_t offset, loff_t __user *unbytes,
		   const void __user *uhdtr, int flags)
{
	struct macho_sf_hdtr hdtr = {};
	struct file *in_file, *out_file;
	struct socket *sock;
	unsigned int msg_flags = 0;
	loff_t nbytes = 0, sbytes = 0, file_size, off;
	size_t buf_cap;
	void *buf = NULL;
	int err = 0;
	CLASS(fd, in_f)(fd);
	CLASS(fd, out_f)(s);

	if (fd_empty(in_f)) {
		err = -EBADF;
		goto done;
	}
	in_file = fd_file(in_f);
	if (!(in_file->f_mode & FMODE_READ)) {
		err = -EBADF;
		goto done;
	}
	if (!S_ISREG(file_inode(in_file)->i_mode)) {
		err = -ENOTSUPP;
		goto done;
	}
	if (fd_empty(out_f)) {
		err = -EBADF;
		goto done;
	}
	out_file = fd_file(out_f);
	sock = sock_from_file(out_file);
	if (!sock) {
		err = -ENOTSOCK;
		goto done;
	}
	if (sock->type != SOCK_STREAM) {
		err = -EINVAL;
		goto done;
	}
	if (!sock->sk) {
		err = -ENOTCONN;
		goto done;
	}
	{
		u8 state = READ_ONCE(sock->sk->sk_state);

		if (state != TCP_ESTABLISHED && state != TCP_CLOSE_WAIT &&
		    !sock_flag(sock->sk, SOCK_DONE) &&
		    !(READ_ONCE(sock->sk->sk_shutdown) & SEND_SHUTDOWN) &&
		    !READ_ONCE(sock->sk->sk_err)) {
			err = -ENOTCONN;
			goto done;
		}
	}
	if (offset < 0 || !unbytes || flags != 0) {
		err = -EINVAL;
		goto done;
	}
	if (get_user(nbytes, unbytes)) {
		err = -EFAULT;
		goto done;
	}

	if (out_file->f_flags & O_NONBLOCK)
		msg_flags |= MSG_DONTWAIT;
	if (READ_ONCE(out_file->f_mode) & FMODE_MACHO_NOSIGPIPE)
		msg_flags |= MSG_NOSIGNAL;

	if (uhdtr) {
		if (copy_from_user(&hdtr, uhdtr, sizeof(hdtr))) {
			err = -EFAULT;
			goto done;
		}
		if (hdtr.headers) {
			err = macho_sendfile_iov(sock, msg_flags, hdtr.headers,
						 hdtr.hdr_cnt, &sbytes);
			if (err)
				goto normalize_err;
		}
	}

	file_size = i_size_read(file_inode(in_file));
	if (offset < file_size && (!nbytes || sbytes < nbytes)) {
		loff_t want = file_size - offset;

		if (nbytes && want > nbytes - sbytes)
			want = nbytes - sbytes;
		buf_cap = (size_t)min_t(loff_t, max_t(loff_t, want, PAGE_SIZE), SZ_64K);
		buf = kvmalloc(buf_cap, GFP_KERNEL);
		if (!buf) {
			err = -ENOMEM;
			goto done;
		}

		off = offset;
		while (off < file_size) {
			loff_t rem = file_size - off;
			loff_t read_pos = off;
			size_t chunk, sent_off = 0;
			ssize_t rlen;

			if (nbytes) {
				if (sbytes >= nbytes)
					break;
				rem = min(rem, nbytes - sbytes);
			}
			if (rem <= 0)
				break;
			chunk = (size_t)min_t(loff_t, rem, buf_cap);
			rlen = kernel_read(in_file, buf, chunk, &read_pos);
			if (rlen < 0) {
				err = (int)rlen;
				break;
			}
			if (rlen == 0)
				break;

			while (sent_off < (size_t)rlen) {
				struct kvec kv = {
					.iov_base = (u8 *)buf + sent_off,
					.iov_len = (size_t)rlen - sent_off,
				};
				struct msghdr msg = { .msg_flags = msg_flags };
				int sret;

				sret = kernel_sendmsg(sock, &msg, &kv, 1, kv.iov_len);
				if (sret <= 0) {
					err = sret < 0 ? sret : -EPIPE;
					goto out_file_loop;
				}
				sent_off += sret;
				off += sret;
				sbytes += sret;
			}
			cond_resched();
		}
	}
out_file_loop:
	kvfree(buf);

	if (!err && uhdtr && hdtr.trailers)
		err = macho_sendfile_iov(sock, msg_flags, hdtr.trailers,
					 hdtr.trl_cnt, &sbytes);

normalize_err:
	if (err == -ERESTARTSYS || err == -ERESTARTNOINTR ||
	    err == -ERESTARTNOHAND || err == -EINTR)
		err = sbytes > 0 ? 0 : -EINTR;
done:
	if (unbytes)
		(void)put_user(sbytes, unbytes);
	return err;
}
