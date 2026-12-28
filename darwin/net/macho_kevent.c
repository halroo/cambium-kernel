// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Receive-only Darwin PF_SYSTEM/SYSPROTO_EVENT sockets backed by Linux
 * network device and address notifications.
 */
#include <linux/ctype.h>
#include <linux/file.h>
#include <linux/if_arp.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/kstrtox.h>
#include <linux/macho_kevent.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/security.h>
#include <linux/uaccess.h>
#include <net/addrconf.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/sock.h>
#include <asm/ioctls.h>

#define DARWIN_SYSPROTO_EVENT		1
#define DARWIN_KEV_VENDOR_APPLE		1
#define DARWIN_KEV_VENDOR_CODE_MAX_STR_LEN 200

struct macho_kevent_vendor_code {
	u32 vendor_code;
	char vendor_string[DARWIN_KEV_VENDOR_CODE_MAX_STR_LEN];
};
static_assert(sizeof(struct macho_kevent_vendor_code) == 204);
#define DARWIN_KEV_NETWORK_CLASS	1
#define DARWIN_KEV_INET_SUBCLASS	1
#define DARWIN_KEV_DL_SUBCLASS		2
#define DARWIN_KEV_INET6_SUBCLASS	6

#define DARWIN_KEV_INET_NEW_ADDR	1
#define DARWIN_KEV_INET_ADDR_DELETED	3
#define DARWIN_KEV_INET6_NEW_USER_ADDR	1
#define DARWIN_KEV_INET6_NEW_LL_ADDR	2
#define DARWIN_KEV_INET6_DEFROUTER	6
#define DARWIN_KEV_INET6_ADDR_DELETED	3
#define DARWIN_KEV_DL_SIFFLAGS		1
#define DARWIN_KEV_DL_SIFMTU		3
#define DARWIN_KEV_DL_IF_ATTACHED	9
#define DARWIN_KEV_DL_IF_DETACHED	11
#define DARWIN_KEV_DL_LINK_OFF		12
#define DARWIN_KEV_DL_LINK_ON		13
#define DARWIN_KEV_DL_LINK_ADDR_CHANGED	16

#define DARWIN_IFNET_FAMILY_LOOPBACK	1
#define DARWIN_IFNET_FAMILY_ETHERNET	2
#define DARWIN_IFNET_FAMILY_PPP		6

struct macho_kevent_filter {
	u32 vendor;
	u32 class;
	u32 subclass;
};

struct macho_kevent_header {
	u32 total_size;
	u32 vendor;
	u32 class;
	u32 subclass;
	u32 id;
	u32 code;
};

struct macho_kevent_device {
	u32 family;
	u32 unit;
	char name[16];
};

#if IS_ENABLED(CONFIG_INET)
struct macho_kevent_ipv4 {
	struct macho_kevent_device link;
	__be32 address;
	u32 net;
	u32 netmask;
	u32 subnet;
	u32 subnetmask;
	__be32 broadcast;
	__be32 destination;
};
#endif

struct macho_kevent_sock {
	struct sock sk;
	struct list_head subscriber;
	struct macho_kevent_filter filter;
};

struct macho_kevent_net {
	struct list_head subscribers;
	u32 id;
};

static DEFINE_SPINLOCK(macho_kevent_lock);
static unsigned int macho_kevent_net_id;
static bool macho_kevent_ready __ro_after_init;

static struct macho_kevent_sock *macho_kevent_sk(struct sock *sk)
{
	return container_of(sk, struct macho_kevent_sock, sk);
}

static struct macho_kevent_net *macho_kevent_pernet(struct net *net)
{
	return net_generic(net, macho_kevent_net_id);
}

/* XNU's wildcard at each level skips the rest of the filter. */
static bool macho_kevent_matches(const struct macho_kevent_filter *filter,
				 const struct macho_kevent_header *event)
{
	if (!filter->vendor)
		return true;
	if (filter->vendor != event->vendor)
		return false;
	if (!filter->class)
		return true;
	if (filter->class != event->class)
		return false;
	return !filter->subclass || filter->subclass == event->subclass;
}

void macho_kevent_post_raw(struct net *net, u32 vendor, u32 kev_class,
			   u32 subclass, u32 code, const void *payload,
			   size_t size)
{
	struct macho_kevent_net *state;
	struct macho_kevent_header event = {
		.total_size = sizeof(event) + size,
		.vendor = vendor,
		.class = kev_class,
		.subclass = subclass,
		.code = code,
	};
	struct macho_kevent_sock *sub;
	struct sk_buff *skb;

	if (!macho_kevent_ready || !net)
		return;
	state = macho_kevent_pernet(net);

	spin_lock_bh(&macho_kevent_lock);
	event.id = ++state->id;
	list_for_each_entry(sub, &state->subscribers, subscriber) {
		if (!macho_kevent_matches(&sub->filter, &event))
			continue;
		if (atomic_read(&sub->sk.sk_rmem_alloc) >=
		    READ_ONCE(sub->sk.sk_rcvbuf))
			continue;

		skb = alloc_skb(event.total_size, GFP_ATOMIC);
		if (!skb)
			continue;
		skb_put_data(skb, &event, sizeof(event));
		if (size && payload)
			skb_put_data(skb, payload, size);
		if (__sock_queue_rcv_skb(&sub->sk, skb))
			kfree_skb(skb);
	}
	spin_unlock_bh(&macho_kevent_lock);
}

static void macho_kevent_publish(struct net_device *dev, u32 subclass, u32 code,
				 const void *payload, size_t size)
{
	macho_kevent_post_raw(dev_net(dev), DARWIN_KEV_VENDOR_APPLE,
			      DARWIN_KEV_NETWORK_CLASS, subclass, code,
			      payload, size);
}

static bool macho_kevent_link_data(struct net_device *dev,
				   struct macho_kevent_device *link)
{
	size_t len = strlen(dev->name);
	size_t base = len;

	switch (dev->type) {
	case ARPHRD_LOOPBACK:
		link->family = DARWIN_IFNET_FAMILY_LOOPBACK;
		break;
	case ARPHRD_ETHER:
		link->family = DARWIN_IFNET_FAMILY_ETHERNET;
		break;
	case ARPHRD_PPP:
		link->family = DARWIN_IFNET_FAMILY_PPP;
		break;
	}

	while (base && isdigit(dev->name[base - 1]))
		base--;
	while (base + 1 < len && dev->name[base] == '0')
		base++;

	/* Darwin reconstructs the name as a prefix and a decimal unit. */
	if (base == len) {
		if (strcmp(dev->name, "lo"))
			return false;
		/* Linux names its loopback device lo, Darwin names it lo0. */
	} else if (kstrtou32(dev->name + base, 10, &link->unit)) {
		/* Keep the last digit as the unit if the full suffix overflows. */
		base = len - 1;
		link->unit = dev->name[base] - '0';
	}
	memcpy(link->name, dev->name, base);
	return true;
}

static int macho_kevent_netdev(struct notifier_block *nb, unsigned long action,
			       void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct macho_kevent_device link = {};
	u32 code;

	switch (action) {
	case NETDEV_REGISTER:
		code = DARWIN_KEV_DL_IF_ATTACHED;
		break;
	case NETDEV_UNREGISTER:
		code = DARWIN_KEV_DL_IF_DETACHED;
		break;
	case NETDEV_UP:
		code = netif_carrier_ok(dev) ? DARWIN_KEV_DL_LINK_ON :
					     DARWIN_KEV_DL_SIFFLAGS;
		break;
	case NETDEV_DOWN:
		code = DARWIN_KEV_DL_LINK_OFF;
		break;
	case NETDEV_CHANGE: {
		const struct netdev_notifier_change_info *change = ptr;

		if (change->flags_changed)
			code = DARWIN_KEV_DL_SIFFLAGS;
		else
			code = netif_carrier_ok(dev) ? DARWIN_KEV_DL_LINK_ON :
						     DARWIN_KEV_DL_LINK_OFF;
		break;
	}
	case NETDEV_CHANGEMTU:
		code = DARWIN_KEV_DL_SIFMTU;
		break;
	case NETDEV_CHANGEADDR:
		code = DARWIN_KEV_DL_LINK_ADDR_CHANGED;
		break;
	default:
		return NOTIFY_DONE;
	}

	if (macho_kevent_link_data(dev, &link))
		macho_kevent_publish(dev, DARWIN_KEV_DL_SUBCLASS, code, &link,
				     sizeof(link));
	return NOTIFY_DONE;
}

static struct notifier_block macho_kevent_dev_notifier = {
	.notifier_call = macho_kevent_netdev,
};

#if IS_ENABLED(CONFIG_INET)
static int macho_kevent_inetaddr(struct notifier_block *nb,
				 unsigned long action, void *ptr)
{
	const struct in_ifaddr *ifa = ptr;
	struct net_device *dev = ifa->ifa_dev->dev;
	struct macho_kevent_ipv4 addr = {};
	u32 local = ntohl(ifa->ifa_local);
	u32 code;

	switch (action) {
	case NETDEV_UP:
		code = DARWIN_KEV_INET_NEW_ADDR;
		break;
	case NETDEV_DOWN:
		code = DARWIN_KEV_INET_ADDR_DELETED;
		break;
	default:
		return NOTIFY_DONE;
	}

	if (!macho_kevent_link_data(dev, &addr.link))
		return NOTIFY_DONE;
	addr.address = ifa->ifa_local;
	addr.subnetmask = ntohl(ifa->ifa_mask);
	addr.subnet = local & addr.subnetmask;
	if (IN_CLASSA(local))
		addr.netmask = IN_CLASSA_NET;
	else if (IN_CLASSB(local))
		addr.netmask = IN_CLASSB_NET;
	else
		addr.netmask = IN_CLASSC_NET;
	addr.netmask &= addr.subnetmask;
	addr.net = local & addr.netmask;
	if (dev->flags & IFF_BROADCAST)
		addr.broadcast = htonl(addr.net | ~addr.netmask);
	if (dev->flags & IFF_POINTOPOINT)
		addr.destination = ifa->ifa_address;

	macho_kevent_publish(dev, DARWIN_KEV_INET_SUBCLASS, code, &addr,
			     sizeof(addr));
	return NOTIFY_DONE;
}

static struct notifier_block macho_kevent_inet_notifier = {
	.notifier_call = macho_kevent_inetaddr,
};
#endif

#if IS_ENABLED(CONFIG_IPV6)
struct macho_kevent_sin6 {
	u8 len;
	u8 family;
	__be16 port;
	__be32 flowinfo;
	struct in6_addr addr;
	u32 scope_id;
};

struct macho_kevent_ipv6 {
	struct macho_kevent_device link;
	struct macho_kevent_sin6 ia_addr;
	struct macho_kevent_sin6 ia_net;
	struct macho_kevent_sin6 ia_dstaddr;
	struct macho_kevent_sin6 ia_prefixmask;
	u32 ia_plen;
	u32 ia6_flags;
	u32 ia6t_expire;
	u32 ia6t_preferred;
	u32 ia6t_vltime;
	u32 ia6t_pltime;
	u8 ia_mac[6];
	u8 pad[2];
};

static int macho_kevent_inet6addr(struct notifier_block *nb,
				  unsigned long action, void *ptr)
{
	const struct inet6_ifaddr *ifa = ptr;
	struct net_device *dev = ifa->idev ? ifa->idev->dev : NULL;
	struct macho_kevent_ipv6 ev = {};
	u32 code;

	if (!dev)
		return NOTIFY_DONE;
	switch (action) {
	case NETDEV_UP:
		code = (ipv6_addr_type(&ifa->addr) & IPV6_ADDR_LINKLOCAL) ?
		       DARWIN_KEV_INET6_NEW_LL_ADDR : DARWIN_KEV_INET6_NEW_USER_ADDR;
		break;
	case NETDEV_DOWN:
		code = DARWIN_KEV_INET6_ADDR_DELETED;
		break;
	default:
		return NOTIFY_DONE;
	}
	if (!macho_kevent_link_data(dev, &ev.link))
		return NOTIFY_DONE;
	ev.ia_addr.len = sizeof(ev.ia_addr);
	ev.ia_addr.family = 30; /* DARWIN_AF_INET6 */
	ev.ia_addr.addr = ifa->addr;
	if (ipv6_addr_type(&ifa->addr) & IPV6_ADDR_LINKLOCAL)
		ev.ia_addr.scope_id = dev->ifindex;
	ev.ia_prefixmask.len = sizeof(ev.ia_prefixmask);
	ev.ia_prefixmask.family = 30;
	ipv6_addr_prefix(&ev.ia_prefixmask.addr, &ifa->addr, ifa->prefix_len);
	ev.ia_plen = ifa->prefix_len;
	ev.ia6t_vltime = ifa->valid_lft;
	ev.ia6t_pltime = ifa->prefered_lft;
	if (dev->addr_len >= 6)
		memcpy(ev.ia_mac, dev->dev_addr, 6);
	macho_kevent_publish(dev, DARWIN_KEV_INET6_SUBCLASS, code, &ev, sizeof(ev));
	return NOTIFY_DONE;
}

static struct notifier_block macho_kevent_inet6_notifier = {
	.notifier_call = macho_kevent_inet6addr,
};
#endif

static int macho_kevent_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct macho_kevent_sock *subscriber = macho_kevent_sk(sk);

	spin_lock_bh(&macho_kevent_lock);
	list_del(&subscriber->subscriber);
	spin_unlock_bh(&macho_kevent_lock);

	sock_orphan(sk);
	sock->sk = NULL;
	skb_queue_purge(&sk->sk_receive_queue);
	sock_put(sk);
	return 0;
}

static int macho_kevent_recvmsg(struct socket *sock, struct msghdr *msg,
				size_t size, int flags)
{
	struct sk_buff *skb;
	size_t copied;
	int ret;

	if (flags & (MSG_OOB | MSG_ERRQUEUE))
		return -EOPNOTSUPP;

	skb = skb_recv_datagram(sock->sk, flags, &ret);
	if (!skb)
		return ret;

	copied = min_t(size_t, size, skb->len);
	if (copied < skb->len)
		msg->msg_flags |= MSG_TRUNC;
	ret = skb_copy_datagram_msg(skb, 0, msg, copied);
	if (!ret)
		ret = flags & MSG_TRUNC ? skb->len : copied;
	skb_free_datagram(sock->sk, skb);
	return ret;
}

static __poll_t macho_kevent_poll(struct file *file, struct socket *sock,
				  poll_table *wait)
{
	return datagram_poll(file, sock, wait) &
		~(EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND);
}

static int macho_kevent_sock_ioctl(struct socket *sock, unsigned int cmd,
				   unsigned long arg)
{
	struct sk_buff_head *queue = &sock->sk->sk_receive_queue;
	struct sk_buff *skb;
	int bytes = 0;

	if (cmd != SIOCINQ)
		return -ENOIOCTLCMD;

	spin_lock_bh(&queue->lock);
	skb_queue_walk(queue, skb)
		bytes += skb->len;
	spin_unlock_bh(&queue->lock);
	return put_user(bytes, (int __user *)arg);
}

static const struct proto_ops macho_kevent_ops = {
	.family = AF_UNSPEC,
	.owner = THIS_MODULE,
	.release = macho_kevent_release,
	.bind = sock_no_bind,
	.connect = sock_no_connect,
	.socketpair = sock_no_socketpair,
	.accept = sock_no_accept,
	.getname = sock_no_getname,
	.poll = macho_kevent_poll,
	.ioctl = macho_kevent_sock_ioctl,
	.listen = sock_no_listen,
	.shutdown = sock_no_shutdown,
	.sendmsg = sock_no_sendmsg,
	.recvmsg = macho_kevent_recvmsg,
	.mmap = sock_no_mmap,
};

static struct proto macho_kevent_proto = {
	.name = "MACHO_EVENT",
	.owner = THIS_MODULE,
	.obj_size = sizeof(struct macho_kevent_sock),
};

int macho_kevent_socket(int flags)
{
	struct net *net = current->nsproxy->net_ns;
	struct macho_kevent_sock *subscriber;
	struct socket *sock;
	struct file *file;
	struct sock *sk;
	int fd, ret;

	if (!macho_kevent_ready)
		return -EAFNOSUPPORT;

	ret = security_socket_create(AF_UNSPEC, SOCK_RAW, DARWIN_SYSPROTO_EVENT,
				     0);
	if (ret)
		return ret;
	sock = sock_alloc();
	if (!sock)
		return -ENOMEM;

	sock->type = SOCK_RAW;
	sk = sk_alloc(net, AF_UNSPEC, GFP_KERNEL, &macho_kevent_proto, 0);
	if (!sk) {
		sock_release(sock);
		return -ENOMEM;
	}

	sock->ops = &macho_kevent_ops;
	sock_init_data(sock, sk);
	sk->sk_protocol = DARWIN_SYSPROTO_EVENT;

	subscriber = macho_kevent_sk(sk);
	subscriber->filter.vendor = U32_MAX;
	spin_lock_bh(&macho_kevent_lock);
	list_add(&subscriber->subscriber, &macho_kevent_pernet(net)->subscribers);
	spin_unlock_bh(&macho_kevent_lock);

	ret = security_socket_post_create(sock, AF_UNSPEC, SOCK_RAW,
					  DARWIN_SYSPROTO_EVENT, 0);
	if (ret) {
		sock_release(sock);
		return ret;
	}

	fd = get_unused_fd_flags(flags);
	if (fd < 0) {
		sock_release(sock);
		return fd;
	}
	file = sock_alloc_file(sock, flags, NULL);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}

long macho_kevent_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct socket *sock = sock_from_file(file);
	struct macho_kevent_sock *subscriber;
	struct macho_kevent_filter filter;
	void __user *user = (void __user *)arg;
	u32 id;

	if (!sock || READ_ONCE(sock->ops) != &macho_kevent_ops)
		return -ENOTTY;
	subscriber = macho_kevent_sk(sock->sk);

	switch (cmd) {
	case DARWIN_SIOCSKEVFILT:
		if (copy_from_user(&filter, user, sizeof(filter)))
			return -EFAULT;
		spin_lock_bh(&macho_kevent_lock);
		subscriber->filter = filter;
		spin_unlock_bh(&macho_kevent_lock);
		return 0;
	case DARWIN_SIOCGKEVFILT:
		spin_lock_bh(&macho_kevent_lock);
		filter = subscriber->filter;
		spin_unlock_bh(&macho_kevent_lock);
		return copy_to_user(user, &filter, sizeof(filter)) ? -EFAULT : 0;
	case DARWIN_SIOCGKEVID:
		spin_lock_bh(&macho_kevent_lock);
		id = macho_kevent_pernet(sock_net(sock->sk))->id;
		spin_unlock_bh(&macho_kevent_lock);
		return put_user(id, (u32 __user *)arg);
	case DARWIN_SIOCGKEVVENDOR: {
		struct macho_kevent_vendor_code vc;

		if (copy_from_user(&vc, user, sizeof(vc)))
			return -EFAULT;
		vc.vendor_string[DARWIN_KEV_VENDOR_CODE_MAX_STR_LEN - 1] = '\0';
		if (!strcmp(vc.vendor_string, "com.apple.kernel") ||
		    !strcmp(vc.vendor_string, "com.apple.bsd")) {
			vc.vendor_code = DARWIN_KEV_VENDOR_APPLE;
			return copy_to_user(user, &vc, sizeof(vc)) ? -EFAULT : 0;
		}
		return -ENOENT;
	}
	default:
		return -ENOTSUPP; /* Darwin ENOTSUP (45) */
	}
}

static int __net_init macho_kevent_net_init(struct net *net)
{
	struct macho_kevent_net *state = macho_kevent_pernet(net);

	INIT_LIST_HEAD(&state->subscribers);
	return 0;
}

static struct pernet_operations macho_kevent_pernet_ops = {
	.init = macho_kevent_net_init,
	.id = &macho_kevent_net_id,
	.size = sizeof(struct macho_kevent_net),
};

static int __init macho_kevent_init(void)
{
	int ret;

	ret = register_pernet_subsys(&macho_kevent_pernet_ops);
	if (ret)
		return ret;
	ret = register_netdevice_notifier(&macho_kevent_dev_notifier);
	if (ret)
		goto unregister_pernet;
#if IS_ENABLED(CONFIG_INET)
	ret = register_inetaddr_notifier(&macho_kevent_inet_notifier);
	if (ret) {
		unregister_netdevice_notifier(&macho_kevent_dev_notifier);
		goto unregister_pernet;
	}
#endif
#if IS_ENABLED(CONFIG_IPV6)
	ret = register_inet6addr_notifier(&macho_kevent_inet6_notifier);
	if (ret) {
#if IS_ENABLED(CONFIG_INET)
		unregister_inetaddr_notifier(&macho_kevent_inet_notifier);
#endif
		unregister_netdevice_notifier(&macho_kevent_dev_notifier);
		goto unregister_pernet;
	}
#endif
	macho_kevent_ready = true;
	return 0;

unregister_pernet:
	unregister_pernet_subsys(&macho_kevent_pernet_ops);
	return ret;
}
late_initcall(macho_kevent_init);
