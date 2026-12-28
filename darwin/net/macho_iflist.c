// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin CTL_NET sysctls and PF_ROUTE RTM_GET lookup for Mach-O tasks. */
#include <linux/igmp.h>
#include <linux/if_arp.h>
#include <linux/inetdevice.h>
#include <linux/macho_net.h>
#include <linux/macho_route.h>
#include <linux/macho_sandbox.h>
#include <linux/mm.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/addrconf.h>
#include <net/flow.h>
#include <net/ip_fib.h>
#include <net/ip6_route.h>
#include <net/net_namespace.h>
#include <net/route.h>

#define DARWIN_RTM_VERSION	5
#define DARWIN_RTM_GET		0x04
#define DARWIN_RTM_NEWADDR	0x0c
#define DARWIN_RTM_IFINFO	0x0e
#define DARWIN_RTM_IFINFO2	0x12
#define DARWIN_RTM_NEWMADDR2	0x13
#define DARWIN_RTM_GET2		0x14

#define DARWIN_AF_INET		2
#define DARWIN_AF_ROUTE		17
#define DARWIN_AF_LINK		18
#define DARWIN_AF_INET6		30

#define DARWIN_RTA_DST		BIT(0)
#define DARWIN_RTA_GATEWAY	BIT(1)
#define DARWIN_RTA_NETMASK	BIT(2)
#define DARWIN_RTA_GENMASK	BIT(3)
#define DARWIN_RTA_IFP		BIT(4)
#define DARWIN_RTA_IFA		BIT(5)
#define DARWIN_RTA_AUTHOR	BIT(6)
#define DARWIN_RTA_BRD		BIT(7)

#define DARWIN_RTF_UP		0x00000001
#define DARWIN_RTF_GATEWAY	0x00000002
#define DARWIN_RTF_HOST		0x00000004
#define DARWIN_RTF_DONE		0x00000040
#define DARWIN_RTF_CLONING	0x00000100
#define DARWIN_RTF_STATIC	0x00000800
#define DARWIN_RTF_LOCAL	0x00200000
#define DARWIN_RTF_IFSCOPE	0x01000000

#define DARWIN_RTV_MTU		0x1

#define DARWIN_IFLIST_LIMIT	SZ_16M

struct darwin_ifmsg {
	u16 length;
	u8 version;
	u8 type;
	u32 addrs;
	u32 flags;
	u16 index;
	u16 pad;
};

struct darwin_ifinfo {
	struct darwin_ifmsg header;
	u8 type;
	u8 type_length;
	u8 physical;
	u8 addrlen;
	u8 hdrlen;
	u8 pad[3];
	u32 mtu;
	u32 metric;
	u32 baudrate;
	u32 ipackets, ierrors, opackets, oerrors;
	u32 collisions, ibytes, obytes, imcasts, omcasts, iqdrops;
	u8 remaining[36];
};

struct darwin_ifinfo2 {
	struct darwin_ifmsg header;
	s32 snd_len;
	s32 snd_maxlen;
	s32 snd_drops;
	s32 timer;
	u8 type;
	u8 typelen;
	u8 physical;
	u8 addrlen;
	u8 hdrlen;
	u8 recvquota;
	u8 xmitquota;
	u8 unused1;
	u32 mtu;
	u32 metric;
	u64 baudrate;
	u64 ipackets, ierrors, opackets, oerrors, collisions;
	u64 ibytes, obytes, imcasts, omcasts, iqdrops, noproto;
	u32 recvtiming;
	u32 xmittiming;
	s32 lastchange_sec;
	s32 lastchange_usec;
};

struct darwin_ifaddr {
	struct darwin_ifmsg header;
	u32 metric;
};

struct darwin_ifma2 {
	struct darwin_ifmsg header;
	s32 refcount;
};

struct darwin_rt_metrics {
	u32 locks;
	u32 mtu;
	u32 hopcount;
	s32 expire;
	u32 recvpipe;
	u32 sendpipe;
	u32 ssthresh;
	u32 rtt;
	u32 rttvar;
	u32 pksent;
	u32 filler[4];
};

struct darwin_rt_msghdr {
	u16 msglen;
	u8 version;
	u8 type;
	u16 index;
	u16 pad;
	s32 flags;
	s32 addrs;
	s32 pid;
	s32 seq;
	s32 errno_val;
	s32 use;
	u32 inits;
	struct darwin_rt_metrics rmx;
};

struct darwin_rt_msghdr2 {
	u16 msglen;
	u8 version;
	u8 type;
	u16 index;
	u16 pad;
	s32 flags;
	s32 addrs;
	s32 refcnt;
	s32 parentflags;
	s32 reserved;
	s32 use;
	u32 inits;
	struct darwin_rt_metrics rmx;
};

struct darwin_sdl {
	u8 len;
	u8 family;
	u16 index;
	u8 type;
	u8 nlen, alen, slen;
	u8 data[IFNAMSIZ + MAX_ADDR_LEN];
};

struct darwin_sin {
	u8 len;
	u8 family;
	__be16 port;
	__be32 address;
	u8 pad[8];
};

struct darwin_sin6 {
	u8 len;
	u8 family;
	__be16 port;
	__be32 flowinfo;
	struct in6_addr address;
	u32 scope;
};

static_assert(sizeof(struct darwin_ifinfo) == 112);
static_assert(sizeof(struct darwin_ifinfo2) == 160);
static_assert(sizeof(struct darwin_ifaddr) == 20);
static_assert(sizeof(struct darwin_ifma2) == 20);
static_assert(sizeof(struct darwin_rt_msghdr) == 92);
static_assert(sizeof(struct darwin_rt_msghdr2) == 92);
static_assert(sizeof(struct darwin_sin) == 16);
static_assert(sizeof(struct darwin_sin6) == 28);
static_assert(offsetof(struct darwin_sdl, data) == 8);

struct iflist {
	u8 *data;
	size_t capacity;
	size_t length;
};

static const char *darwin_ifname(const struct net_device *dev)
{
	return !strcmp(dev->name, "lo") ? "lo0" : dev->name;
}

static void iflist_put(struct iflist *list, const void *data, size_t len)
{
	if (list->data && list->length + len <= list->capacity)
		memcpy(list->data + list->length, data, len);
	list->length += len;
}

static struct darwin_ifmsg iflist_header(u16 len, u8 type, u32 addrs,
					 u32 flags, u16 index)
{
	return (struct darwin_ifmsg) {
		.length = len, .version = DARWIN_RTM_VERSION, .type = type,
		.addrs = addrs, .flags = flags, .index = index,
	};
}

static u32 darwin_dev_flags(struct net_device *dev)
{
	const unsigned int common_flags = IFF_UP | IFF_BROADCAST | IFF_DEBUG |
		IFF_LOOPBACK | IFF_POINTOPOINT | IFF_RUNNING | IFF_NOARP |
		IFF_PROMISC | IFF_ALLMULTI;
	unsigned int flags = netif_get_flags(dev);
	u32 out = (flags & common_flags) | (flags & IFF_MULTICAST ? 0x8000 : 0);

	if (!(flags & IFF_LOOPBACK))
		out |= 0x0800; /* IFF_SIMPLEX */
	return out;
}

static void fill_darwin_sdl(struct net_device *dev, struct darwin_sdl *link,
			    bool include_name_and_lladdr)
{
	const char *dname = darwin_ifname(dev);

	memset(link, 0, sizeof(*link));
	link->family = DARWIN_AF_LINK;
	link->index = dev->ifindex;
	switch (dev->type) {
	case ARPHRD_ETHER:
		link->type = 6; /* IFT_ETHER */
		if (include_name_and_lladdr)
			link->alen = min_t(unsigned int, dev->addr_len, MAX_ADDR_LEN);
		break;
	case ARPHRD_LOOPBACK:
		link->type = 24; /* IFT_LOOP */
		break;
	default:
		link->type = 1; /* IFT_OTHER */
		if (include_name_and_lladdr)
			link->alen = min_t(unsigned int, dev->addr_len, MAX_ADDR_LEN);
		break;
	}
	if (include_name_and_lladdr) {
		link->nlen = strnlen(dname, IFNAMSIZ);
		memcpy(link->data, dname, link->nlen);
		if (link->alen)
			memcpy(link->data + link->nlen, dev->dev_addr, link->alen);
	}
	link->len = ALIGN(max_t(unsigned int, 20, 8 + link->nlen + link->alen), 4);
}

static void iflist_link(struct iflist *list, struct net_device *dev, bool v2)
{
	struct rtnl_link_stats64 storage;
	const struct rtnl_link_stats64 *stats;
	struct darwin_sdl link;
	u32 dflags = darwin_dev_flags(dev);

	fill_darwin_sdl(dev, &link, true);

	if (!v2) {
		struct darwin_ifinfo info = {};

		info.header = iflist_header(sizeof(info) + link.len,
					    DARWIN_RTM_IFINFO, DARWIN_RTA_IFP,
					    dflags, dev->ifindex);
		if (list->data) {
			info.type = link.type;
			info.addrlen = link.alen;
			info.hdrlen = min_t(unsigned int, dev->hard_header_len, U8_MAX);
			info.mtu = READ_ONCE(dev->mtu);
			info.baudrate = macho_netdev_is_wifi(dev) ? 100000000U : 1000000000U;
			stats = dev_get_stats(dev, &storage);
			info.ipackets = stats->rx_packets;
			info.ierrors = stats->rx_errors;
			info.opackets = stats->tx_packets;
			info.oerrors = stats->tx_errors;
			info.collisions = stats->collisions;
			info.ibytes = stats->rx_bytes;
			info.obytes = stats->tx_bytes;
			info.imcasts = stats->multicast;
			info.iqdrops = stats->rx_dropped;
		}
		iflist_put(list, &info, sizeof(info));
		iflist_put(list, &link, link.len);
		return;
	}

	{
		struct darwin_ifinfo2 info2 = {};

		info2.header = iflist_header(sizeof(info2) + link.len,
					     DARWIN_RTM_IFINFO2, DARWIN_RTA_IFP,
					     dflags, dev->ifindex);
		if (list->data) {
			info2.snd_maxlen = max_t(int, READ_ONCE(dev->tx_queue_len), 128);
			info2.type = link.type;
			info2.addrlen = link.alen;
			info2.hdrlen = min_t(unsigned int, dev->hard_header_len, U8_MAX);
			info2.mtu = READ_ONCE(dev->mtu);
			info2.baudrate = macho_netdev_is_wifi(dev) ? 300000000ULL : 1000000000ULL;
			stats = dev_get_stats(dev, &storage);
			info2.ipackets = stats->rx_packets;
			info2.ierrors = stats->rx_errors;
			info2.opackets = stats->tx_packets;
			info2.oerrors = stats->tx_errors;
			info2.collisions = stats->collisions;
			info2.ibytes = stats->rx_bytes;
			info2.obytes = stats->tx_bytes;
			info2.imcasts = stats->multicast;
			info2.iqdrops = stats->rx_dropped;
			info2.noproto = stats->rx_nohandler;
		}
		iflist_put(list, &info2, sizeof(info2));
		iflist_put(list, &link, link.len);
	}
}

#if IS_ENABLED(CONFIG_INET)
static struct darwin_sin iflist_ipv4_sockaddr(__be32 address)
{
	return (struct darwin_sin) {
		.len = sizeof(struct darwin_sin), .family = DARWIN_AF_INET,
		.address = address,
	};
}

static size_t compact_ipv4_mask(__be32 mask_be, struct darwin_sin *mask)
{
	const u8 *mask_bytes = (const u8 *)mask;
	size_t mask_len = offsetof(struct darwin_sin, pad);

	if (mask_be) {
		*mask = iflist_ipv4_sockaddr(mask_be);
		while (mask_len > 0 && !mask_bytes[mask_len - 1])
			mask_len--;
		mask->len = mask_len;
		return max_t(size_t, ALIGN(mask_len, 4), 4);
	}
	memset(mask, 0, sizeof(*mask));
	return 4;
}

static void iflist_ipv4(struct iflist *list, struct net_device *dev, bool mcast2)
{
	struct in_device *in_dev = __in_dev_get_rcu(dev);
	const struct in_ifaddr *ifa;

	if (!in_dev)
		return;

	in_dev_for_each_ifa_rcu(ifa, in_dev) {
		unsigned int dev_flags = READ_ONCE(dev->flags);
		u32 addrs = DARWIN_RTA_NETMASK | DARWIN_RTA_IFA;
		struct darwin_sin addr = iflist_ipv4_sockaddr(ifa->ifa_local);
		struct darwin_sin mask;
		struct darwin_sin dst = {};
		struct darwin_ifaddr msg = {};
		size_t mask_len = compact_ipv4_mask(ifa->ifa_mask, &mask);

		if (dev_flags & (IFF_POINTOPOINT | IFF_LOOPBACK))
			dst = iflist_ipv4_sockaddr(ifa->ifa_address);
		else if (dev_flags & IFF_BROADCAST)
			dst = iflist_ipv4_sockaddr(macho_ipv4_broadcast(ifa));

		if (dst.len)
			addrs |= DARWIN_RTA_BRD;
		msg.header = iflist_header(sizeof(msg) + mask_len + sizeof(addr) +
					   dst.len, DARWIN_RTM_NEWADDR, addrs, 0,
					   dev->ifindex);
		iflist_put(list, &msg, sizeof(msg));
		iflist_put(list, &mask, mask_len);
		iflist_put(list, &addr, sizeof(addr));
		if (dst.len)
			iflist_put(list, &dst, sizeof(dst));
	}

	if (mcast2) {
		struct ip_mc_list *im;
		struct darwin_sdl gw_link;

		fill_darwin_sdl(dev, &gw_link, false);
		for (im = rcu_dereference(in_dev->mc_list); im;
		     im = rcu_dereference(im->next_rcu)) {
			struct darwin_sin maddr = iflist_ipv4_sockaddr(im->multiaddr);
			struct darwin_ifma2 ma = {
				.header = iflist_header(sizeof(ma) + gw_link.len + sizeof(maddr),
							DARWIN_RTM_NEWMADDR2,
							DARWIN_RTA_GATEWAY | DARWIN_RTA_IFA,
							0, dev->ifindex),
				.refcount = max_t(s32, READ_ONCE(im->users), 1),
			};

			iflist_put(list, &ma, sizeof(ma));
			iflist_put(list, &gw_link, gw_link.len);
			iflist_put(list, &maddr, sizeof(maddr));
		}
	}
}
#else
static void iflist_ipv4(struct iflist *list, struct net_device *dev, bool mcast2) {}
#endif

#if IS_ENABLED(CONFIG_IPV6)
static bool iflist_ipv6_scoped(const struct in6_addr *addr)
{
	/* fe80::/10 or fec0::/10, both decoded as scoped by Darwin libSystem. */
	return addr->s6_addr[0] == 0xfe && (addr->s6_addr[1] & 0x80);
}

static void fill_ipv6_prefix_mask(unsigned int prefix, struct darwin_sin6 *mask)
{
	memset(mask, 0, sizeof(*mask));
	mask->len = sizeof(*mask);
	mask->family = DARWIN_AF_INET6;
	if (prefix >= 128) {
		memset(mask->address.s6_addr, 0xff, 16);
		return;
	}
	memset(mask->address.s6_addr, 0xff, prefix / 8);
	if (prefix % 8)
		mask->address.s6_addr[prefix / 8] = 0xff << (8 - prefix % 8);
}

static void iflist_ipv6(struct iflist *list, struct net_device *dev, bool mcast2)
{
	struct inet6_dev *in_dev = __in6_dev_get(dev);
	unsigned int dev_flags = READ_ONCE(dev->flags);
	const struct inet6_ifaddr *ifa;

	if (!in_dev)
		return;

	read_lock_bh(&in_dev->lock);
	list_for_each_entry(ifa, &in_dev->addr_list, if_list) {
		u32 addrs = DARWIN_RTA_NETMASK | DARWIN_RTA_IFA;
		struct darwin_sin6 addr = {
			.len = sizeof(addr), .family = DARWIN_AF_INET6, .address = ifa->addr,
		};
		struct darwin_sin6 dst = {
			.len = sizeof(dst), .family = DARWIN_AF_INET6,
		};
		struct darwin_sin6 mask;
		struct darwin_ifaddr msg = {};
		size_t dst_len = 0;

		if (READ_ONCE(ifa->flags) & (IFA_F_TENTATIVE | IFA_F_DADFAILED))
			continue;

		fill_ipv6_prefix_mask(ifa->prefix_len, &mask);
		if (iflist_ipv6_scoped(&addr.address))
			addr.address.s6_addr16[1] = htons(dev->ifindex);
		if ((dev_flags & IFF_LOOPBACK) && ipv6_addr_loopback(&ifa->addr)) {
			dst = addr;
			addrs |= DARWIN_RTA_BRD;
			dst_len = sizeof(dst);
		} else if ((dev_flags & IFF_POINTOPOINT) &&
			   !ipv6_addr_any(&ifa->peer_addr)) {
			dst.address = ifa->peer_addr;
			if (iflist_ipv6_scoped(&dst.address))
				dst.address.s6_addr16[1] = htons(dev->ifindex);
			addrs |= DARWIN_RTA_BRD;
			dst_len = sizeof(dst);
		}
		msg.header = iflist_header(sizeof(msg) + sizeof(mask) + sizeof(addr) +
					   dst_len, DARWIN_RTM_NEWADDR, addrs, 0,
					   dev->ifindex);
		iflist_put(list, &msg, sizeof(msg));
		iflist_put(list, &mask, sizeof(mask));
		iflist_put(list, &addr, sizeof(addr));
		if (dst_len)
			iflist_put(list, &dst, dst_len);
	}
	read_unlock_bh(&in_dev->lock);

	if (mcast2 && (dev_flags & IFF_MULTICAST)) {
		struct darwin_sdl gw_link;
		struct darwin_sin6 all_nodes = {
			.len = sizeof(all_nodes),
			.family = DARWIN_AF_INET6,
		};
		struct darwin_ifma2 ma;

		fill_darwin_sdl(dev, &gw_link, false);
		all_nodes.address.s6_addr[0] = 0xff;
		all_nodes.address.s6_addr[1] = 0x02;
		all_nodes.address.s6_addr16[1] = htons(dev->ifindex);
		all_nodes.address.s6_addr[15] = 0x01;
		ma = (struct darwin_ifma2){
			.header = iflist_header(sizeof(ma) + gw_link.len + sizeof(all_nodes),
						DARWIN_RTM_NEWMADDR2,
						DARWIN_RTA_GATEWAY | DARWIN_RTA_IFA,
						0, dev->ifindex),
			.refcount = 1,
		};
		iflist_put(list, &ma, sizeof(ma));
		iflist_put(list, &gw_link, gw_link.len);
		iflist_put(list, &all_nodes, sizeof(all_nodes));
	}
}
#else
static void iflist_ipv6(struct iflist *list, struct net_device *dev, bool mcast2) {}
#endif

static int iflist_snapshot(struct net *net, struct iflist *list,
			   int af_filter, int ifindex_filter, bool v2)
{
	struct net_device *dev;

	for_each_netdev_rcu(net, dev) {
		if (dev->ifindex <= 0 || dev->ifindex > U16_MAX)
			return -EOVERFLOW;
		if (ifindex_filter > 0 && dev->ifindex != ifindex_filter)
			continue;
		iflist_link(list, dev, v2);
		if (!af_filter || af_filter == DARWIN_AF_INET)
			iflist_ipv4(list, dev, v2);
		if (!af_filter || af_filter == DARWIN_AF_INET6)
			iflist_ipv6(list, dev, v2);
		if (list->length > DARWIN_IFLIST_LIMIT)
			return -EOVERFLOW;
	}
	return 0;
}

static void emit_route_entry(struct iflist *list, bool v2, u16 ifindex,
			     s32 flags, s32 addrs, u32 mtu,
			     const void *dst, size_t dst_len,
			     const void *gw, size_t gw_len,
			     const void *mask, size_t mask_len)
{
	size_t total = sizeof(struct darwin_rt_msghdr) + dst_len + gw_len + mask_len;

	if (!v2) {
		struct darwin_rt_msghdr hdr = {
			.msglen = total,
			.version = DARWIN_RTM_VERSION,
			.type = DARWIN_RTM_GET,
			.index = ifindex,
			.flags = flags,
			.addrs = addrs,
			.inits = DARWIN_RTV_MTU,
			.rmx.mtu = mtu,
		};

		iflist_put(list, &hdr, sizeof(hdr));
	} else {
		struct darwin_rt_msghdr2 hdr2 = {
			.msglen = total,
			.version = DARWIN_RTM_VERSION,
			.type = DARWIN_RTM_GET2,
			.index = ifindex,
			.flags = flags,
			.addrs = addrs,
			.refcnt = 1,
			.inits = DARWIN_RTV_MTU,
			.rmx.mtu = mtu,
		};

		iflist_put(list, &hdr2, sizeof(hdr2));
	}
	if (dst_len)
		iflist_put(list, dst, dst_len);
	if (gw_len)
		iflist_put(list, gw, gw_len);
	if (mask_len)
		iflist_put(list, mask, mask_len);
}

static bool route_flags_match(s32 rflags, bool has_flags_filter, int flags_filter)
{
	return !has_flags_filter || (rflags & flags_filter) != 0;
}

static int route_dump_snapshot(struct net *net, struct iflist *list,
			       int af_filter, bool has_flags_filter,
			       int flags_filter, bool v2)
{
	struct net_device *dev;

#if IS_ENABLED(CONFIG_INET)
	if (!af_filter || af_filter == DARWIN_AF_INET) {
		static const u32 probes[] = { 0x08080808U, 0x01010101U };
		struct net_device *gw_dev = NULL;
		__be32 gw_addr = 0;
		bool found_def = false;
		size_t i;

		rcu_read_lock();
		for (i = 0; i < ARRAY_SIZE(probes); i++) {
			struct flowi4 fl4 = { .daddr = htonl(probes[i]) };
			struct fib_result res = {};

			if (!fib_lookup(net, &fl4, &res, 0) &&
			    res.prefixlen == 0 && res.type == RTN_UNICAST &&
			    res.nhc && res.nhc->nhc_dev) {
				gw_dev = res.nhc->nhc_dev;
				if (res.nhc->nhc_gw_family == AF_INET)
					gw_addr = res.nhc->nhc_gw.ipv4;
				found_def = true;
				break;
			}
		}
		if (found_def && gw_dev) {
			s32 rflags = DARWIN_RTF_UP | DARWIN_RTF_STATIC |
				     (gw_addr ? DARWIN_RTF_GATEWAY : 0);

			if (route_flags_match(rflags, has_flags_filter, flags_filter)) {
				struct darwin_sin dst = iflist_ipv4_sockaddr(0);
				struct darwin_sin mask = {};
				size_t mask_len = compact_ipv4_mask(0, &mask);

				if (gw_addr) {
					struct darwin_sin gw = iflist_ipv4_sockaddr(gw_addr);

					emit_route_entry(list, v2, gw_dev->ifindex, rflags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
							 DARWIN_RTA_NETMASK,
							 READ_ONCE(gw_dev->mtu),
							 &dst, sizeof(dst), &gw, sizeof(gw),
							 &mask, mask_len);
				} else {
					struct darwin_sdl gw_sdl;

					fill_darwin_sdl(gw_dev, &gw_sdl, true);
					emit_route_entry(list, v2, gw_dev->ifindex, rflags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
							 DARWIN_RTA_NETMASK,
							 READ_ONCE(gw_dev->mtu),
							 &dst, sizeof(dst), &gw_sdl, gw_sdl.len,
							 &mask, mask_len);
				}
			}
		}
		rcu_read_unlock();

		for_each_netdev_rcu(net, dev) {
			const struct in_device *in_dev = __in_dev_get_rcu(dev);
			const struct in_ifaddr *ifa;
			struct darwin_sdl gw_sdl;

			if (!in_dev || !(READ_ONCE(dev->flags) & IFF_UP))
				continue;
			fill_darwin_sdl(dev, &gw_sdl, true);
			in_dev_for_each_ifa_rcu(ifa, in_dev) {
				s32 net_flags = DARWIN_RTF_UP | DARWIN_RTF_CLONING;
				s32 host_flags = DARWIN_RTF_UP | DARWIN_RTF_HOST | DARWIN_RTF_LOCAL;

				if (ifa->ifa_mask && ifa->ifa_mask != htonl(0xffffffffU) &&
				    route_flags_match(net_flags, has_flags_filter, flags_filter)) {
					struct darwin_sin dst =
						iflist_ipv4_sockaddr(ifa->ifa_local & ifa->ifa_mask);
					struct darwin_sin mask;
					size_t mlen = compact_ipv4_mask(ifa->ifa_mask, &mask);

					emit_route_entry(list, v2, dev->ifindex, net_flags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
							 DARWIN_RTA_NETMASK,
							 READ_ONCE(dev->mtu),
							 &dst, sizeof(dst), &gw_sdl, gw_sdl.len,
							 &mask, mlen);
				}
				if (route_flags_match(host_flags, has_flags_filter, flags_filter)) {
					struct darwin_sin dst = iflist_ipv4_sockaddr(ifa->ifa_local);

					emit_route_entry(list, v2, dev->ifindex, host_flags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY,
							 READ_ONCE(dev->mtu),
							 &dst, sizeof(dst), &gw_sdl, gw_sdl.len,
							 NULL, 0);
				}
			}
			if (list->length > DARWIN_IFLIST_LIMIT)
				return -EOVERFLOW;
		}
	}
#endif

#if IS_ENABLED(CONFIG_IPV6)
	if (!af_filter || af_filter == DARWIN_AF_INET6) {
		struct flowi6 fl6 = {};
		struct dst_entry *dst6;

		fl6.daddr.s6_addr16[0] = htons(0x2001);
		fl6.daddr.s6_addr16[1] = htons(0x4860);
		fl6.daddr.s6_addr16[2] = htons(0x4860);
		fl6.daddr.s6_addr16[7] = htons(0x8888);
		dst6 = ip6_route_output(net, NULL, &fl6);
		if (dst6 && !dst6->error && dst_dev(dst6) &&
		    !(dst_dev(dst6)->flags & IFF_LOOPBACK)) {
			struct rt6_info *rt6 = dst_rt6_info(dst6);
			struct net_device *gdev = dst_dev(dst6);
			bool has_gw = rt6->rt6i_flags & RTF_GATEWAY;
			s32 rflags = DARWIN_RTF_UP | DARWIN_RTF_STATIC |
				     (has_gw ? DARWIN_RTF_GATEWAY : 0);

			if (route_flags_match(rflags, has_flags_filter, flags_filter)) {
				struct darwin_sin6 d6 = {
					.len = sizeof(d6), .family = DARWIN_AF_INET6,
				};
				struct darwin_sin6 m6;

				fill_ipv6_prefix_mask(0, &m6);
				if (has_gw) {
					struct darwin_sin6 g6 = {
						.len = sizeof(g6),
						.family = DARWIN_AF_INET6,
						.address = rt6->rt6i_gateway,
					};
					if (iflist_ipv6_scoped(&g6.address))
						g6.address.s6_addr16[1] = htons(gdev->ifindex);
					emit_route_entry(list, v2, gdev->ifindex, rflags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
							 DARWIN_RTA_NETMASK,
							 READ_ONCE(gdev->mtu),
							 &d6, sizeof(d6), &g6, sizeof(g6),
							 &m6, sizeof(m6));
				}
			}
		}
		dst_release(dst6);

		for_each_netdev_rcu(net, dev) {
			struct inet6_dev *in_dev = __in6_dev_get(dev);
			const struct inet6_ifaddr *ifa;
			struct darwin_sdl gw_sdl;

			if (!in_dev || !(READ_ONCE(dev->flags) & IFF_UP))
				continue;
			fill_darwin_sdl(dev, &gw_sdl, true);
			read_lock_bh(&in_dev->lock);
			list_for_each_entry(ifa, &in_dev->addr_list, if_list) {
				s32 hflags = DARWIN_RTF_UP | DARWIN_RTF_HOST | DARWIN_RTF_LOCAL;
				struct darwin_sin6 d6 = {
					.len = sizeof(d6),
					.family = DARWIN_AF_INET6,
					.address = ifa->addr,
				};

				if (READ_ONCE(ifa->flags) & (IFA_F_TENTATIVE | IFA_F_DADFAILED))
					continue;
				if (iflist_ipv6_scoped(&d6.address))
					d6.address.s6_addr16[1] = htons(dev->ifindex);
				if (route_flags_match(hflags, has_flags_filter, flags_filter))
					emit_route_entry(list, v2, dev->ifindex, hflags,
							 DARWIN_RTA_DST | DARWIN_RTA_GATEWAY,
							 READ_ONCE(dev->mtu),
							 &d6, sizeof(d6), &gw_sdl, gw_sdl.len,
							 NULL, 0);
			}
			read_unlock_bh(&in_dev->lock);
		}
	}
#endif
	return 0;
}

static long ctl_net_copyout_u32(u32 val, void __user *old, size_t __user *oldlen)
{
	size_t cap = 0;

	if (old) {
		if (oldlen && get_user(cap, oldlen))
			return -EFAULT;
		if (cap < sizeof(val)) {
			if (oldlen && put_user(0, oldlen))
				return -EFAULT;
			return -ENOMEM;
		}
		if (put_user(val, (u32 __user *)old))
			return -EFAULT;
	}
	return oldlen && put_user(sizeof(val), oldlen) ? -EFAULT : 0;
}

static long ctl_net_copyout_zeroes(size_t bytes, void __user *old, size_t __user *oldlen)
{
	size_t cap = 0;

	if (old && bytes) {
		if (oldlen && get_user(cap, oldlen))
			return -EFAULT;
		if (cap < bytes) {
			if (oldlen && put_user(0, oldlen))
				return -EFAULT;
			return -ENOMEM;
		}
		if (clear_user(old, bytes))
			return -EFAULT;
	}
	return oldlen && put_user(bytes, oldlen) ? -EFAULT : 0;
}

static long macho_inet_sysctl(const int *mib, unsigned int namelen,
			      void __user *old, size_t __user *oldlen)
{
	if (namelen != 4)
		return -ENOENT;
	if (mib[1] == DARWIN_AF_INET) {
		switch (mib[2]) {
		case 0: /* IPPROTO_IP */
			switch (mib[3]) {
			case 1:  /* IPCTL_FORWARDING */
			case 8:  /* IPCTL_SOURCEROUTE */
				return ctl_net_copyout_u32(0, old, oldlen);
			case 2:  /* IPCTL_SENDREDIRECTS */
				return ctl_net_copyout_u32(1, old, oldlen);
			case 3:  /* IPCTL_DEFTTL */
				return ctl_net_copyout_u32(64, old, oldlen);
			case 5:  /* IPCTL_RTEXPIRE */
				return ctl_net_copyout_u32(3600, old, oldlen);
			default:
				return ctl_net_copyout_u32(0, old, oldlen);
			}
		case 1: /* IPPROTO_ICMP */
			return ctl_net_copyout_u32(0, old, oldlen);
		case 6: /* IPPROTO_TCP */
			switch (mib[3]) {
			case 3:  /* TCPCTL_MSSDFLT */
				return ctl_net_copyout_u32(1460, old, oldlen);
			case 9:  /* TCPCTL_SENDSPACE */
			case 10: /* TCPCTL_RECVSPACE */
				return ctl_net_copyout_u32(131072, old, oldlen);
			case 13: /* TCPCTL_V6MSSDFLT */
				return ctl_net_copyout_u32(1440, old, oldlen);
			default:
				return ctl_net_copyout_u32(0, old, oldlen);
			}
		case 17: /* IPPROTO_UDP */
			switch (mib[3]) {
			case 1: /* UDPCTL_CHECKSUM */
				return ctl_net_copyout_u32(1, old, oldlen);
			case 3: /* UDPCTL_MAXDGRAM */
				return ctl_net_copyout_u32(65535, old, oldlen);
			case 4: /* UDPCTL_RECVSPACE */
				return ctl_net_copyout_u32(786896, old, oldlen);
			default:
				return ctl_net_copyout_u32(0, old, oldlen);
			}
		default:
			return -ENOENT;
		}
	}
	if (mib[1] == DARWIN_AF_INET6 && (mib[2] == 41 || mib[2] == 0)) {
		switch (mib[3]) {
		case 1:  /* IPV6CTL_FORWARDING */
		case 32: /* IPV6CTL_USETEMPADDR */
			return ctl_net_copyout_u32(0, old, oldlen);
		case 3:  /* IPV6CTL_DEFHLIM */
			return ctl_net_copyout_u32(64, old, oldlen);
		case 12: /* IPV6CTL_ACCEPT_RTADV */
		case 35: /* IPV6CTL_AUTO_LINKLOCAL */
			return ctl_net_copyout_u32(1, old, oldlen);
		default:
			return ctl_net_copyout_u32(0, old, oldlen);
		}
	}
	return -ENOENT;
}

static int macho_route_snapshot_rcu(struct net *net, struct iflist *list,
				    int af, int op, int arg)
{
	if (op == 3 || op == 6)
		return iflist_snapshot(net, list, af, arg, op == 6);
	return route_dump_snapshot(net, list, af,
				   op == 2 || op == 9 || op == 10,
				   (op == 2 || op == 9 || op == 10) ? arg : 0,
				   op == 7 || op == 8 || op == 9);
}

long macho_route_sysctl(const int *mib, unsigned int namelen,
			void __user *old, size_t __user *oldlen,
			const void __user *new, size_t newlen)
{
	struct net *net = current->nsproxy->net_ns;
	struct iflist list = {};
	size_t user_len = 0;
	int af, op, arg, err;

	if (namelen < 3 || namelen > 12 || mib[0] != 4)
		return -ENOSYS;
	if (mib[1] == DARWIN_AF_ROUTE && namelen == 6) {
		char rt_name[64];

		snprintf(rt_name, sizeof(rt_name), "net.routetable.%d.%d.%d.%d",
			 mib[2], mib[3], mib[4], mib[5]);
		err = macho_sandbox_check_sysctl(rt_name, new != NULL || newlen != 0);
		if (err)
			return err;
	}
	if (new || newlen)
		return -EPERM;

	if (mib[1] == DARWIN_AF_INET || mib[1] == DARWIN_AF_INET6)
		return macho_inet_sysctl(mib, namelen, old, oldlen);

	if (mib[1] != DARWIN_AF_ROUTE || namelen != 6)
		return -ENOENT;
	if (!oldlen)
		return -EFAULT;
	if (old && get_user(user_len, oldlen))
		return -EFAULT;

	af = mib[3];
	op = mib[4];
	arg = mib[5];

	if (op == 4) /* NET_RT_STAT */
		return ctl_net_copyout_zeroes(12, old, oldlen);
	if (op == 11) /* NET_RT_NSTAT */
		return ctl_net_copyout_zeroes(48, old, oldlen);
	if (op == 5) /* NET_RT_TRASH */
		return ctl_net_copyout_zeroes(sizeof(int), old, oldlen);
	if (op != 3 && op != 6 && op != 1 && op != 2 &&
	    op != 7 && op != 8 && op != 9 && op != 10)
		return -EINVAL;

	if (!old) {
		rcu_read_lock();
		err = macho_route_snapshot_rcu(net, &list, af, op, arg);
		rcu_read_unlock();
		if (!err && put_user(list.length, oldlen))
			err = -EFAULT;
		return err;
	}

	if (!user_len) {
		rcu_read_lock();
		err = macho_route_snapshot_rcu(net, &list, af, op, arg);
		rcu_read_unlock();
		if (!err && list.length)
			err = -ENOMEM;
	} else {
		size_t alloc_cap = clamp_t(size_t, user_len, SZ_4K, SZ_64K);
		int attempt;

		for (attempt = 0; attempt < 3; attempt++) {
			list.data = kvmalloc(alloc_cap, GFP_KERNEL);
			if (!list.data) {
				err = -ENOMEM;
				break;
			}
			list.capacity = alloc_cap;
			list.length = 0;

			rcu_read_lock();
			err = macho_route_snapshot_rcu(net, &list, af, op, arg);
			rcu_read_unlock();

			if (err)
				break;
			if (user_len < list.length) {
				err = -ENOMEM;
				break;
			}
			if (list.length <= list.capacity)
				break;

			kvfree(list.data);
			list.data = NULL;
			alloc_cap = min_t(size_t,
					  min_t(size_t, user_len, DARWIN_IFLIST_LIMIT),
					  PAGE_ALIGN(list.length + SZ_4K));
			if (alloc_cap < list.length) {
				err = -ENOMEM;
				break;
			}
		}
		if (!err && list.length > list.capacity)
			err = -ENOMEM;
	}

	if (err == -ENOMEM) {
		if (put_user(0, oldlen))
			err = -EFAULT;
	} else if (!err) {
		if ((list.length && copy_to_user(old, list.data, list.length)) ||
		    put_user(list.length, oldlen))
			err = -EFAULT;
	}
	kvfree(list.data);
	return err;
}

ssize_t macho_route_lookup_msg(struct net *net, const u8 *req, size_t req_len,
			       u8 *out, size_t out_cap)
{
	const struct darwin_rt_msghdr *in_hdr;
	const u8 *cur, *end;
	const u8 *dst_sa = NULL;
	int req_ifindex = 0;
	struct iflist reply;
	int bit;

	if (!req || req_len < sizeof(*in_hdr) || !out || out_cap < sizeof(*in_hdr))
		return -EINVAL;
	in_hdr = (const struct darwin_rt_msghdr *)req;
	if (in_hdr->version != DARWIN_RTM_VERSION)
		return -EPROTONOSUPPORT;
	if (in_hdr->type != DARWIN_RTM_GET)
		return -EOPNOTSUPP;
	if (!(in_hdr->addrs & DARWIN_RTA_DST))
		return -EINVAL;

	req_ifindex = in_hdr->index;
	cur = req + sizeof(*in_hdr);
	end = req + min_t(size_t, req_len, in_hdr->msglen ? in_hdr->msglen : req_len);
	for (bit = 0; bit < 8 && cur + 2 <= end; bit++) {
		size_t salen, step;

		if (!(in_hdr->addrs & BIT(bit)))
			continue;
		salen = cur[0] ? cur[0] : 4;
		step = ALIGN(salen, 4);
		if (cur + salen > end)
			break;
		if (bit == 0) {
			dst_sa = cur;
		} else if (bit == 4 && cur[1] == DARWIN_AF_LINK && salen >= 8) {
			u16 idx = *(const u16 *)(cur + 2);
			u8 nlen = cur[5];

			if (idx) {
				req_ifindex = idx;
			} else if (nlen > 0 && (size_t)8 + nlen <= salen && nlen < IFNAMSIZ) {
				char ifname[IFNAMSIZ] = {};
				struct net_device *d;

				memcpy(ifname, cur + 8, nlen);
				if (!strcmp(ifname, "lo0"))
					strscpy(ifname, "lo");
				rcu_read_lock();
				d = dev_get_by_name_rcu(net, ifname);
				if (d)
					req_ifindex = d->ifindex;
				rcu_read_unlock();
			}
		}
		if (step > (size_t)(end - cur))
			break;
		cur += step;
	}
	if (!dst_sa)
		return -EINVAL;

	reply = (struct iflist){ .data = out, .capacity = out_cap };

#if IS_ENABLED(CONFIG_INET)
	if (dst_sa[1] == DARWIN_AF_INET && dst_sa[0] >= 8) {
		const struct darwin_sin *dsin = (const struct darwin_sin *)dst_sa;
		struct flowi4 fl4 = {
			.flowi4_oif = req_ifindex,
			.daddr = dsin->address,
		};
		struct fib_result res = {};
		struct darwin_rt_msghdr out_hdr = {};
		struct darwin_sin r_dst, r_ifa, r_gw, r_mask;
		struct darwin_sdl r_ifp, r_gw_sdl;
		size_t mask_len = 0;
		bool has_gw = false, is_host = false, want_ifp, want_ifa;
		__be32 prefsrc = 0, mask_be = 0;
		u16 out_ifindex;
		u32 out_mtu;

		rcu_read_lock();
		if (fib_lookup(net, &fl4, &res, 0) || !res.nhc || !res.nhc->nhc_dev) {
			rcu_read_unlock();
			return -ESRCH;
		}
		out_ifindex = res.nhc->nhc_dev->ifindex;
		out_mtu = READ_ONCE(res.nhc->nhc_dev->mtu);
		prefsrc = fib_result_prefsrc(net, &res);
		if (!prefsrc)
			prefsrc = inet_select_addr(res.nhc->nhc_dev, dsin->address,
						   RT_SCOPE_UNIVERSE);
		if (res.nhc->nhc_gw_family == AF_INET && res.nhc->nhc_gw.ipv4) {
			has_gw = true;
			r_gw = iflist_ipv4_sockaddr(res.nhc->nhc_gw.ipv4);
		} else {
			fill_darwin_sdl(res.nhc->nhc_dev, &r_gw_sdl, true);
		}
		fill_darwin_sdl(res.nhc->nhc_dev, &r_ifp, true);
		rcu_read_unlock();

		is_host = res.prefixlen >= 32 || res.type == RTN_LOCAL;
		if (!is_host) {
			mask_be = res.prefixlen ?
				  htonl(~0U << (32 - res.prefixlen)) : 0;
			mask_len = compact_ipv4_mask(mask_be, &r_mask);
			r_dst = iflist_ipv4_sockaddr(dsin->address & mask_be);
		} else {
			r_dst = iflist_ipv4_sockaddr(dsin->address);
		}
		want_ifp = !!(in_hdr->addrs & DARWIN_RTA_IFP);
		want_ifa = (in_hdr->addrs & (DARWIN_RTA_IFP | DARWIN_RTA_IFA)) && prefsrc;
		r_ifa = iflist_ipv4_sockaddr(prefsrc);

		out_hdr.version = DARWIN_RTM_VERSION;
		out_hdr.type = DARWIN_RTM_GET;
		out_hdr.index = out_ifindex;
		out_hdr.flags = DARWIN_RTF_UP | DARWIN_RTF_DONE | DARWIN_RTF_STATIC |
				(has_gw ? DARWIN_RTF_GATEWAY : 0) |
				(is_host ? DARWIN_RTF_HOST : 0) |
				(res.type == RTN_LOCAL ? DARWIN_RTF_LOCAL : 0) |
				(req_ifindex ? DARWIN_RTF_IFSCOPE : 0);
		out_hdr.addrs = DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
				(!is_host ? DARWIN_RTA_NETMASK : 0) |
				(want_ifp ? DARWIN_RTA_IFP : 0) |
				(want_ifa ? DARWIN_RTA_IFA : 0);
		out_hdr.pid = task_tgid_vnr(current);
		out_hdr.seq = in_hdr->seq;
		out_hdr.inits = DARWIN_RTV_MTU;
		out_hdr.rmx.mtu = out_mtu;

		iflist_put(&reply, &out_hdr, sizeof(out_hdr));
		iflist_put(&reply, &r_dst, sizeof(r_dst));
		if (has_gw)
			iflist_put(&reply, &r_gw, sizeof(r_gw));
		else
			iflist_put(&reply, &r_gw_sdl, r_gw_sdl.len);
		if (!is_host)
			iflist_put(&reply, &r_mask, mask_len);
		if (want_ifp)
			iflist_put(&reply, &r_ifp, r_ifp.len);
		if (want_ifa)
			iflist_put(&reply, &r_ifa, sizeof(r_ifa));

		if (reply.length > reply.capacity)
			return -ENOBUFS;
		((struct darwin_rt_msghdr *)out)->msglen = reply.length;
		return reply.length;
	}
#endif

#if IS_ENABLED(CONFIG_IPV6)
	if (dst_sa[1] == DARWIN_AF_INET6 && dst_sa[0] >= sizeof(struct darwin_sin6)) {
		const struct darwin_sin6 *dsin6 = (const struct darwin_sin6 *)dst_sa;
		struct flowi6 fl6 = {
			.flowi6_oif = req_ifindex ? req_ifindex : (int)dsin6->scope,
			.daddr = dsin6->address,
		};
		struct dst_entry *dst6;
		struct rt6_info *rt6;
		struct net_device *odev;
		struct in6_addr saddr = {};
		struct darwin_rt_msghdr out_hdr = {};
		struct darwin_sin6 r_dst = *dsin6, r_gw = {}, r_ifa = {};
		struct darwin_sdl r_ifp, r_gw_sdl;
		bool has_gw, have_saddr, want_ifp;
		u16 out_ifindex;
		u32 out_mtu;

		if (iflist_ipv6_scoped(&fl6.daddr)) {
			if (!fl6.flowi6_oif && fl6.daddr.s6_addr16[1])
				fl6.flowi6_oif = ntohs(fl6.daddr.s6_addr16[1]);
			fl6.daddr.s6_addr16[1] = 0;
		}
		dst6 = ip6_route_output(net, NULL, &fl6);
		if (!dst6 || dst6->error || !dst_dev(dst6)) {
			dst_release(dst6);
			return -ESRCH;
		}
		rt6 = dst_rt6_info(dst6);
		odev = dst_dev(dst6);
		out_ifindex = odev->ifindex;
		out_mtu = READ_ONCE(odev->mtu);
		has_gw = !!(rt6->rt6i_flags & RTF_GATEWAY);
		if (has_gw) {
			r_gw.len = sizeof(r_gw);
			r_gw.family = DARWIN_AF_INET6;
			r_gw.address = rt6->rt6i_gateway;
			if (iflist_ipv6_scoped(&r_gw.address))
				r_gw.address.s6_addr16[1] = htons(out_ifindex);
		}
		rcu_read_lock();
		fill_darwin_sdl(odev, &r_gw_sdl, true);
		fill_darwin_sdl(odev, &r_ifp, true);
		rcu_read_unlock();
		have_saddr = !ipv6_dev_get_saddr(net, odev, &fl6.daddr, 0, &saddr);
		dst_release(dst6);

		r_dst.len = sizeof(r_dst);
		r_dst.family = DARWIN_AF_INET6;
		r_dst.port = 0;
		want_ifp = !!(in_hdr->addrs & DARWIN_RTA_IFP);
		if (have_saddr) {
			r_ifa.len = sizeof(r_ifa);
			r_ifa.family = DARWIN_AF_INET6;
			r_ifa.address = saddr;
			if (iflist_ipv6_scoped(&r_ifa.address))
				r_ifa.address.s6_addr16[1] = htons(out_ifindex);
		}

		out_hdr.version = DARWIN_RTM_VERSION;
		out_hdr.type = DARWIN_RTM_GET;
		out_hdr.index = out_ifindex;
		out_hdr.flags = DARWIN_RTF_UP | DARWIN_RTF_DONE | DARWIN_RTF_HOST |
				(has_gw ? DARWIN_RTF_GATEWAY : 0);
		out_hdr.addrs = DARWIN_RTA_DST | DARWIN_RTA_GATEWAY |
				(want_ifp ? DARWIN_RTA_IFP : 0) |
				(have_saddr && (in_hdr->addrs & (DARWIN_RTA_IFP | DARWIN_RTA_IFA)) ?
				 DARWIN_RTA_IFA : 0);
		out_hdr.pid = task_tgid_vnr(current);
		out_hdr.seq = in_hdr->seq;
		out_hdr.inits = DARWIN_RTV_MTU;
		out_hdr.rmx.mtu = out_mtu;

		iflist_put(&reply, &out_hdr, sizeof(out_hdr));
		iflist_put(&reply, &r_dst, sizeof(r_dst));
		if (has_gw)
			iflist_put(&reply, &r_gw, sizeof(r_gw));
		else
			iflist_put(&reply, &r_gw_sdl, r_gw_sdl.len);
		if (want_ifp)
			iflist_put(&reply, &r_ifp, r_ifp.len);
		if (out_hdr.addrs & DARWIN_RTA_IFA)
			iflist_put(&reply, &r_ifa, sizeof(r_ifa));

		if (reply.length > reply.capacity)
			return -ENOBUFS;
		((struct darwin_rt_msghdr *)out)->msglen = reply.length;
		return reply.length;
	}
#endif
	return -EAFNOSUPPORT;
}
