// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin network interface ioctls, PF_ROUTE routing sockets, and
 * PF_SYSTEM/SYSPROTO_CONTROL kernel control sockets for Mach-O tasks.
 */
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/if_arp.h>
#include <linux/if_tun.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/ipv6_route.h>
#include <linux/macho_kevent.h>
#include <linux/macho_net.h>
#include <linux/macho_route.h>
#include <linux/macho_sandbox.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/poll.h>
#include <linux/route.h>
#include <linux/rtnetlink.h>
#include <linux/security.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/sockios.h>
#include <linux/uaccess.h>
#include <net/addrconf.h>
#include <net/flow.h>
#include <net/ip_fib.h>
#include <net/ip6_route.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/route.h>
#include <net/sock.h>
#include <asm/ioctls.h>

/* Socket-level Darwin ioctls ('s') */
#define DARWIN_SIOCSHIWAT		0x80047300U
#define DARWIN_SIOCGHIWAT		0x40047301U
#define DARWIN_SIOCSLOWAT		0x80047302U
#define DARWIN_SIOCGLOWAT		0x40047303U
#define DARWIN_SIOCATMARK		0x40047307U
#define DARWIN_SIOCSPGRP		0x80047308U
#define DARWIN_SIOCGPGRP		0x40047309U
#define DARWIN_SIOCGCONNINFO64		0xc0407398U

/* Kernel control ioctls ('N') */
#define DARWIN_CTLIOCGCOUNT		0x40044e02U
#define DARWIN_CTLIOCGINFO		0xc0644e03U

/* Interface ioctls ('i') */
#define DARWIN_SIOCSIFADDR		0x8020690cU
#define DARWIN_OSIOCGIFADDR		0xc020690dU
#define DARWIN_SIOCSIFDSTADDR		0x8020690eU
#define DARWIN_OSIOCGIFDSTADDR		0xc020690fU
#define DARWIN_SIOCSIFFLAGS		0x80206910U
#define DARWIN_SIOCGIFFLAGS		0xc0206911U
#define DARWIN_OSIOCGIFBRDADDR		0xc0206912U
#define DARWIN_SIOCSIFBRDADDR		0x80206913U
#define DARWIN_OSIOCGIFCONF		0xc00c6914U
#define DARWIN_OSIOCGIFNETMASK		0xc0206915U
#define DARWIN_SIOCSIFNETMASK		0x80206916U
#define DARWIN_SIOCGIFMETRIC		0xc0206917U
#define DARWIN_SIOCSIFMETRIC		0x80206918U
#define DARWIN_SIOCDIFADDR		0x80206919U
#define DARWIN_SIOCAIFADDR		0x8040691aU
#define DARWIN_SIOCGIFADDR		0xc0206921U
#define DARWIN_SIOCGIFDSTADDR		0xc0206922U
#define DARWIN_SIOCGIFBRDADDR		0xc0206923U
#define DARWIN_SIOCGIFCONF		0xc00c6924U
#define DARWIN_SIOCGIFNETMASK		0xc0206925U
#define DARWIN_SIOCADDMULTI		0x80206931U
#define DARWIN_SIOCDELMULTI		0x80206932U
#define DARWIN_SIOCGIFMTU		0xc0206933U
#define DARWIN_SIOCSIFMTU		0x80206934U
#define DARWIN_SIOCGIFPHYS		0xc0206935U
#define DARWIN_SIOCGIFMEDIA		0xc02c6938U
#define DARWIN_SIOCGIFSTATUS		0xc331693dU
#define DARWIN_SIOCGIFDEVMTU		0xc0206944U
#define DARWIN_SIOCGIFXMEDIA		0xc02c6948U
#define DARWIN_SIOCPROTOATTACH		0xc0206950U
#define DARWIN_SIOCPROTODETACH		0xc0206951U
#define DARWIN_SIOCGIFCAP		0xc020695bU
#define DARWIN_SIOCGIFWAKEFLAGS		0xc0206988U
#define DARWIN_SIOCGIFGETRTREFCNT	0xc0206989U
#define DARWIN_SIOCGIFLINKQUALITYMETRIC	0xc020698aU
#define DARWIN_SIOCGIFOPPORTUNISTIC	0xc020698cU
#define DARWIN_SIOCGIFEFLAGS		0xc020698eU
#define DARWIN_SIOCGIFTHROTTLE		0xc0146995U
#define DARWIN_SIOCGIFDELEGATE		0xc020699dU
#define DARWIN_SIOCGIFLLADDR		0xc020699eU
#define DARWIN_SIOCGIFTYPE		0xc020699fU
#define DARWIN_SIOCGIFEXPENSIVE		0xc02069a0U
#define DARWIN_SIOCGIF2KCL		0xc02069a2U
#define DARWIN_SIOCGIFAGENTIDS		0xc02069a7U
#define DARWIN_SIOCGIFINTERFACESTATE	0xc02069aaU
#define DARWIN_SIOCGIFFUNCTIONALTYPE	0xc02069adU
#define DARWIN_SIOCGIFNETSIGNATURE	0xc02869afU
#define DARWIN_SIOCGIFORDER		0xc01069b3U
#define DARWIN_SIOCGIFTIMESTAMPENABLED	0xc02069baU
#define DARWIN_SIOCGIFLOWINTERNET	0xc02069c0U
#define DARWIN_SIOCGIFNAT64PREFIX	0xc06069c1U
#define DARWIN_SIOCGIFNEXUS		0xc06069c3U
#define DARWIN_SIOCGIFPROTOLIST		0xc02069c4U
#define DARWIN_SIOCGIFLOWPOWER		0xc02069c7U
#define DARWIN_SIOCSA80211		0x802869c8U
#define DARWIN_SIOCGA80211		0xc02869c9U
#define DARWIN_SIOCGIFCLAT46ADDR	0xc02469c9U
#define DARWIN_SIOCGIFCONSTRAINED	0xc02069ccU
#define DARWIN_SIOCGIFXFLAGS		0xc02069ceU
#define DARWIN_SIOCGIFNOACKPRIO		0xc02069cfU
#define DARWIN_SIOCGETROUTERMODE	0xc02069d1U
#define DARWIN_SIOCGIFGENERATIONID	0xc02069d9U
#define DARWIN_SIOCGIFULTRACONSTRAINED	0xc02069daU
#define DARWIN_SIOCGIFDIRECTLINK	0xc02069deU
#define DARWIN_SIOCGIFCONGESTEDLINK	0xc02069e2U

/* IPv6 interface ioctls */
#define DARWIN_SIOCSIFADDR_IN6		0x8120690cU
#define DARWIN_SIOCSIFDSTADDR_IN6	0x8120690eU
#define DARWIN_SIOCSIFNETMASK_IN6	0x81206916U
#define DARWIN_SIOCDIFADDR_IN6		0x81206919U
#define DARWIN_SIOCAIFADDR_IN6		0x8080691aU
#define DARWIN_SIOCGIFADDR_IN6		0xc1206921U
#define DARWIN_SIOCGIFDSTADDR_IN6	0xc1206922U
#define DARWIN_SIOCGIFNETMASK_IN6	0xc1206925U
#define DARWIN_SIOCGIFAFLAG_IN6		0xc1206949U
#define DARWIN_SIOCGIFINFO_IN6		0xc030694cU
#define DARWIN_SIOCGIFALIFETIME_IN6	0xc1206951U
#define DARWIN_OSIOCGIFINFO_IN6		0xc030696cU
#define DARWIN_SIOCPROTOATTACH_IN6	0xc080696eU
#define DARWIN_SIOCPROTODETACH_IN6	0xc120696fU
#define DARWIN_SIOCLL_START		0xc0806982U
#define DARWIN_SIOCLL_STOP		0xc1206983U
#define DARWIN_SIOCAUTOCONF_START	0xc1206984U
#define DARWIN_SIOCAUTOCONF_STOP	0xc1206985U

struct darwin_ifreq {
	char name[16];
	union {
		u8 raw[16];
		s16 flags;
		s32 intval;
		u32 uintval;
		u64 u64val;
		struct {
			s32 current_mtu;
			s32 min_mtu;
			s32 max_mtu;
		} devmtu;
		struct {
			s32 reqcap;
			s32 curcap;
		} cap;
		struct {
			u32 type;
			u32 family;
			u32 subfamily;
		} iftype;
		struct {
			u8 len;
			u8 family;
			__be16 port;
			__be32 addr;
			u8 zero[8];
		} sin;
	} u;
};

static_assert(sizeof(struct darwin_ifreq) == 32);

struct darwin_ifconf {
	s32 len;
	u64 req_ptr;
} __packed;

static_assert(sizeof(struct darwin_ifconf) == 12);

struct darwin_ifmediareq {
	char name[16];
	s32 current_media;
	s32 mask;
	s32 status;
	s32 active;
	s32 count;
	u64 ulist_ptr;
} __packed;

static_assert(sizeof(struct darwin_ifmediareq) == 44);

struct darwin_in6_ondireq {
	char name[16];
	u32 linkmtu;
	u32 maxmtu;
	u32 basereachable;
	u32 reachable;
	u32 retrans;
	u32 flags;
	s32 recaltm;
	u8 chlim;
	u8 receivedra;
	u8 collision_count;
	u8 pad;
};

static_assert(sizeof(struct darwin_in6_ondireq) == 48);

struct darwin_sin6_wire {
	u8 len;
	u8 family;
	__be16 port;
	__be32 flowinfo;
	struct in6_addr addr;
	u32 scope_id;
};

struct darwin_in6_ifreq {
	char name[16];
	union {
		struct darwin_sin6_wire addr;
		s32 flags6;
		struct {
			u64 expire;
			u64 preferred;
			u32 vltime;
			u32 pltime;
		} lifetime;
		u8 raw[272];
	} u;
};

static_assert(sizeof(struct darwin_in6_ifreq) == 288);

struct darwin_ifaliasreq {
	char name[16];
	struct {
		u8 len;
		u8 family;
		__be16 port;
		__be32 addr;
		u8 zero[8];
	} addr, broadaddr, mask;
};

static_assert(sizeof(struct darwin_ifaliasreq) == 64);

struct darwin_in6_aliasreq {
	char name[16];
	struct darwin_sin6_wire addr;
	struct darwin_sin6_wire dstaddr;
	struct darwin_sin6_wire prefixmask;
	s32 flags;
	struct {
		u64 expire;
		u64 preferred;
		u32 vltime;
		u32 pltime;
	} lifetime;
};

static_assert(sizeof(struct darwin_in6_aliasreq) == 128);

struct darwin_ctl_info {
	u32 ctl_id;
	char ctl_name[96];
};

static_assert(sizeof(struct darwin_ctl_info) == 100);

__weak long macho_wifi_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return -EOPNOTSUPP;
}

static const char *netif_darwin_name(const struct net_device *dev)
{
	return !strcmp(dev->name, "lo") ? "lo0" : dev->name;
}

static struct net_device *netif_lookup_darwin(struct net *net, const char *raw_name)
{
	char kname[IFNAMSIZ] = {};

	memcpy(kname, raw_name, IFNAMSIZ - 1);
	if (!strcmp(kname, "lo0"))
		strscpy(kname, "lo");
	return dev_get_by_name(net, kname);
}

static u16 netif_darwin_flags16(struct net_device *dev)
{
	const unsigned int common = IFF_UP | IFF_BROADCAST | IFF_DEBUG |
		IFF_LOOPBACK | IFF_POINTOPOINT | IFF_RUNNING | IFF_NOARP |
		IFF_PROMISC | IFF_ALLMULTI;
	unsigned int f = netif_get_flags(dev);
	u16 out = (f & common) | (f & IFF_MULTICAST ? 0x8000U : 0);

	if (!(f & IFF_LOOPBACK))
		out |= 0x0800U; /* IFF_SIMPLEX */
	return out;
}

bool macho_socket_ioctl_supported(unsigned long request)
{
	switch ((u32)request) {
	case DARWIN_SIOCSHIWAT:
	case DARWIN_SIOCGHIWAT:
	case DARWIN_SIOCSLOWAT:
	case DARWIN_SIOCGLOWAT:
	case DARWIN_SIOCATMARK:
	case DARWIN_SIOCSPGRP:
	case DARWIN_SIOCGPGRP:
	case DARWIN_SIOCGCONNINFO64:
	case DARWIN_SIOCSKEVFILT:
	case DARWIN_SIOCGKEVFILT:
	case DARWIN_SIOCGKEVID:
	case DARWIN_CTLIOCGCOUNT:
	case DARWIN_CTLIOCGINFO:
	case DARWIN_SIOCSIFADDR:
	case DARWIN_OSIOCGIFADDR:
	case DARWIN_SIOCSIFDSTADDR:
	case DARWIN_OSIOCGIFDSTADDR:
	case DARWIN_SIOCSIFFLAGS:
	case DARWIN_SIOCGIFFLAGS:
	case DARWIN_OSIOCGIFBRDADDR:
	case DARWIN_SIOCSIFBRDADDR:
	case DARWIN_OSIOCGIFCONF:
	case DARWIN_OSIOCGIFNETMASK:
	case DARWIN_SIOCSIFNETMASK:
	case DARWIN_SIOCGIFMETRIC:
	case DARWIN_SIOCSIFMETRIC:
	case DARWIN_SIOCDIFADDR:
	case DARWIN_SIOCAIFADDR:
	case DARWIN_SIOCGIFADDR:
	case DARWIN_SIOCGIFDSTADDR:
	case DARWIN_SIOCGIFBRDADDR:
	case DARWIN_SIOCGIFCONF:
	case DARWIN_SIOCGIFNETMASK:
	case DARWIN_SIOCADDMULTI:
	case DARWIN_SIOCDELMULTI:
	case DARWIN_SIOCGIFMTU:
	case DARWIN_SIOCSIFMTU:
	case DARWIN_SIOCGIFPHYS:
	case DARWIN_SIOCGIFMEDIA:
	case DARWIN_SIOCGIFSTATUS:
	case DARWIN_SIOCGIFDEVMTU:
	case DARWIN_SIOCGIFXMEDIA:
	case DARWIN_SIOCPROTOATTACH:
	case DARWIN_SIOCPROTODETACH:
	case DARWIN_SIOCGIFCAP:
	case DARWIN_SIOCGIFWAKEFLAGS:
	case DARWIN_SIOCGIFGETRTREFCNT:
	case DARWIN_SIOCGIFLINKQUALITYMETRIC:
	case DARWIN_SIOCGIFOPPORTUNISTIC:
	case DARWIN_SIOCGIFEFLAGS:
	case DARWIN_SIOCGIFTHROTTLE:
	case DARWIN_SIOCGIFDELEGATE:
	case DARWIN_SIOCGIFLLADDR:
	case DARWIN_SIOCGIFTYPE:
	case DARWIN_SIOCGIFEXPENSIVE:
	case DARWIN_SIOCGIF2KCL:
	case DARWIN_SIOCGIFAGENTIDS:
	case DARWIN_SIOCGIFINTERFACESTATE:
	case DARWIN_SIOCGIFFUNCTIONALTYPE:
	case DARWIN_SIOCGIFNETSIGNATURE:
	case DARWIN_SIOCGIFORDER:
	case DARWIN_SIOCGIFTIMESTAMPENABLED:
	case DARWIN_SIOCGIFLOWINTERNET:
	case DARWIN_SIOCGIFNAT64PREFIX:
	case DARWIN_SIOCGIFNEXUS:
	case DARWIN_SIOCGIFPROTOLIST:
	case DARWIN_SIOCGIFLOWPOWER:
	case DARWIN_SIOCSA80211:
	case DARWIN_SIOCGA80211:
	case DARWIN_SIOCGIFCLAT46ADDR:
	case DARWIN_SIOCGIFCONSTRAINED:
	case DARWIN_SIOCGIFXFLAGS:
	case DARWIN_SIOCGIFNOACKPRIO:
	case DARWIN_SIOCGETROUTERMODE:
	case DARWIN_SIOCGIFGENERATIONID:
	case DARWIN_SIOCGIFULTRACONSTRAINED:
	case DARWIN_SIOCGIFDIRECTLINK:
	case DARWIN_SIOCGIFCONGESTEDLINK:
	case DARWIN_SIOCSIFADDR_IN6:
	case DARWIN_SIOCSIFDSTADDR_IN6:
	case DARWIN_SIOCSIFNETMASK_IN6:
	case DARWIN_SIOCDIFADDR_IN6:
	case DARWIN_SIOCAIFADDR_IN6:
	case DARWIN_SIOCGIFADDR_IN6:
	case DARWIN_SIOCGIFDSTADDR_IN6:
	case DARWIN_SIOCGIFNETMASK_IN6:
	case DARWIN_SIOCGIFAFLAG_IN6:
	case DARWIN_SIOCGIFINFO_IN6:
	case DARWIN_SIOCGIFALIFETIME_IN6:
	case DARWIN_OSIOCGIFINFO_IN6:
	case DARWIN_SIOCPROTOATTACH_IN6:
	case DARWIN_SIOCPROTODETACH_IN6:
	case DARWIN_SIOCLL_START:
	case DARWIN_SIOCLL_STOP:
	case DARWIN_SIOCAUTOCONF_START:
	case DARWIN_SIOCAUTOCONF_STOP:
		return true;
	default:
		return false;
	}
}

static long handle_siocgifconf(struct net *net, void __user *uarg)
{
	struct darwin_ifconf ifc;
	struct net_device *dev;
	u8 __user *ubuf;
	u8 *kbuf = NULL;
	size_t kcap = 0;
	s32 cap, off = 0;

	if (copy_from_user(&ifc, uarg, sizeof(ifc)))
		return -EFAULT;
	cap = ifc.len;
	if (cap < 0)
		return -EINVAL;
	ubuf = u64_to_user_ptr(ifc.req_ptr);

	if (ubuf && cap > 0) {
		size_t est = 0;

		/*
		 * Pre-size in a cheap lockless pass for buffers beyond 64 KiB
		 * so large interface/address tables do not repeatedly reallocate
		 * and re-traverse starting from 64 KiB.
		 */
		if (cap > SZ_64K) {
			rcu_read_lock();
			for_each_netdev_rcu(net, dev) {
				est += 16 + 48; /* link-layer ifreq */
#if IS_ENABLED(CONFIG_INET)
				{
					const struct in_device *in_dev = __in_dev_get_rcu(dev);
					const struct in_ifaddr *ifa;

					if (in_dev)
						in_dev_for_each_ifa_rcu(ifa, in_dev)
							est += 32;
				}
#endif
#if IS_ENABLED(CONFIG_IPV6)
				{
					struct inet6_dev *in6_dev = __in6_dev_get(dev);
					const struct inet6_ifaddr *ifa;

					if (in6_dev) {
						read_lock_bh(&in6_dev->lock);
						list_for_each_entry(ifa, &in6_dev->addr_list, if_list)
							est += 44;
						read_unlock_bh(&in6_dev->lock);
					}
				}
#endif
			}
			rcu_read_unlock();
			kcap = clamp_t(size_t, est ? est + 1024 : SZ_64K, SZ_64K, (size_t)cap);
		} else {
			kcap = cap;
		}
		kbuf = kvmalloc(kcap, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
	}

retry:
	off = 0;
	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		const char *dname = netif_darwin_name(dev);
		struct {
			char name[16];
			u8 sdl_len;
			u8 sdl_family;
			u16 sdl_index;
			u8 sdl_type;
			u8 sdl_nlen;
			u8 sdl_alen;
			u8 sdl_slen;
			u8 sdl_data[24];
		} link_rec = {};
		size_t nlen = min_t(size_t, strlen(dname), 15);
		size_t alen = dev->type == ARPHRD_LOOPBACK ? 0 :
			      min_t(size_t, dev->addr_len, 6);
		size_t sa_len = max_t(size_t, 16, 8 + nlen + alen);
		size_t rec_len = 16 + sa_len;

		strscpy(link_rec.name, dname);
		link_rec.sdl_len = 8 + nlen + alen;
		link_rec.sdl_family = DARWIN_AF_LINK;
		link_rec.sdl_index = dev->ifindex;
		link_rec.sdl_type = dev->type == ARPHRD_LOOPBACK ? 24 :
				    (dev->type == ARPHRD_ETHER ? 6 : 1);
		link_rec.sdl_nlen = nlen;
		link_rec.sdl_alen = alen;
		memcpy(link_rec.sdl_data, dname, nlen);
		if (alen)
			memcpy(link_rec.sdl_data + nlen, dev->dev_addr, alen);

		if (ubuf) {
			if (off + (s32)rec_len > cap)
				break;
			if ((size_t)off + rec_len > kcap)
				goto grow_buf;
			memcpy(kbuf + off, &link_rec, rec_len);
		}
		off += rec_len;

#if IS_ENABLED(CONFIG_INET)
		{
			const struct in_device *in_dev = __in_dev_get_rcu(dev);
			const struct in_ifaddr *ifa;

			if (in_dev) {
				in_dev_for_each_ifa_rcu(ifa, in_dev) {
					struct darwin_ifreq ifr4 = {};

					strscpy(ifr4.name, dname);
					ifr4.u.sin.len = 16;
					ifr4.u.sin.family = DARWIN_AF_INET;
					ifr4.u.sin.addr = ifa->ifa_local;
					if (ubuf) {
						if (off + (s32)sizeof(ifr4) > cap)
							goto out_unlock;
						if ((size_t)off + sizeof(ifr4) > kcap)
							goto grow_buf;
						memcpy(kbuf + off, &ifr4, sizeof(ifr4));
					}
					off += sizeof(ifr4);
				}
			}
		}
#endif
#if IS_ENABLED(CONFIG_IPV6)
		{
			struct inet6_dev *in6_dev = __in6_dev_get(dev);
			const struct inet6_ifaddr *ifa6;

			if (in6_dev) {
				read_lock_bh(&in6_dev->lock);
				list_for_each_entry(ifa6, &in6_dev->addr_list, if_list) {
					struct {
						char name[16];
						struct darwin_sin6_wire sin6;
					} ifr6 = {};

					if (READ_ONCE(ifa6->flags) &
					    (IFA_F_TENTATIVE | IFA_F_DADFAILED))
						continue;
					strscpy(ifr6.name, dname);
					ifr6.sin6.len = 28;
					ifr6.sin6.family = DARWIN_AF_INET6;
					ifr6.sin6.addr = ifa6->addr;
					if (ipv6_addr_type(&ifa6->addr) & IPV6_ADDR_LINKLOCAL)
						ifr6.sin6.scope_id = dev->ifindex;
					if (ubuf) {
						if (off + (s32)sizeof(ifr6) > cap) {
							read_unlock_bh(&in6_dev->lock);
							goto out_unlock;
						}
						if ((size_t)off + sizeof(ifr6) > kcap) {
							read_unlock_bh(&in6_dev->lock);
							goto grow_buf;
						}
						memcpy(kbuf + off, &ifr6, sizeof(ifr6));
					}
					off += sizeof(ifr6);
				}
				read_unlock_bh(&in6_dev->lock);
			}
		}
#endif
	}
out_unlock:
	rcu_read_unlock();
	if (ubuf && off > 0 && copy_to_user(ubuf, kbuf, off)) {
		kvfree(kbuf);
		return -EFAULT;
	}
	kvfree(kbuf);
	ifc.len = off;
	return copy_to_user(uarg, &ifc, sizeof(ifc)) ? -EFAULT : 0;

grow_buf:
	rcu_read_unlock();
	if (kcap >= (size_t)cap || kcap >= SZ_16M) {
		if (off > 0 && copy_to_user(ubuf, kbuf, off)) {
			kvfree(kbuf);
			return -EFAULT;
		}
		kvfree(kbuf);
		ifc.len = off;
		return copy_to_user(uarg, &ifc, sizeof(ifc)) ? -EFAULT : 0;
	}
	kvfree(kbuf);
	kcap = min3((size_t)cap, kcap * 2, (size_t)SZ_16M);
	kbuf = kvmalloc(kcap, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	goto retry;
}

static long handle_siocgifmedia(struct net *net, void __user *uarg)
{
	struct darwin_ifmediareq ifm;
	struct net_device *dev;
	s32 active;

	if (copy_from_user(&ifm, uarg, sizeof(ifm)))
		return -EFAULT;
	dev = netif_lookup_darwin(net, ifm.name);
	if (!dev)
		return -ENXIO;

	if (dev->flags & IFF_LOOPBACK) {
		dev_put(dev);
		return -EOPNOTSUPP;
	}
	ifm.mask = 0;
	ifm.status = 1 | ((netif_running(dev) && netif_carrier_ok(dev)) ? 2 : 0);
	if (macho_netdev_is_wifi(dev)) {
		ifm.current_media = 0x80; /* IFM_IEEE80211 | IFM_AUTO */
		active = 0x80;
	} else {
		ifm.current_media = 0x20; /* IFM_ETHER | IFM_AUTO */
		active = 0x00100030;      /* IFM_ETHER | IFM_1000_T | IFM_FDX */
	}
	ifm.active = active;
	dev_put(dev);

	if (ifm.ulist_ptr) {
		if (ifm.count < 1) {
			ifm.count = 1;
			if (copy_to_user(uarg, &ifm, sizeof(ifm)))
				return -EFAULT;
			return -E2BIG;
		}
		if (put_user(active, (s32 __user *)u64_to_user_ptr(ifm.ulist_ptr)))
			return -EFAULT;
	}
	ifm.count = 1;
	return copy_to_user(uarg, &ifm, sizeof(ifm)) ? -EFAULT : 0;
}

static long handle_siocgiforder(struct net *net, void __user *uarg)
{
	struct {
		u32 count;
		u32 reserved;
		u64 indices_ptr;
	} order;
	u32 indices[32];
	u32 total = 0, pass;
	struct net_device *dev;

	if (copy_from_user(&order, uarg, sizeof(order)))
		return -EFAULT;

	rtnl_net_lock(net);
	for (pass = 0; pass < 3; pass++) {
		for_each_netdev(net, dev) {
			bool is_lo = !!(dev->flags & IFF_LOOPBACK);
			bool is_wifi = macho_netdev_is_wifi(dev);

			if ((pass == 0 && (is_lo || is_wifi)) ||
			    (pass == 1 && (is_lo || !is_wifi)) ||
			    (pass == 2 && !is_lo))
				continue;
			if (total < ARRAY_SIZE(indices))
				indices[total] = dev->ifindex;
			total++;
		}
	}
	rtnl_net_unlock(net);

	if (!order.count || !order.indices_ptr) {
		order.count = total;
		return copy_to_user(uarg, &order, sizeof(order)) ? -EFAULT : 0;
	}
	order.count = min3(order.count, total, (u32)ARRAY_SIZE(indices));
	if (order.count &&
	    copy_to_user(u64_to_user_ptr(order.indices_ptr), indices,
			 order.count * sizeof(u32)))
		return -EFAULT;
	return copy_to_user(uarg, &order, sizeof(order)) ? -EFAULT : 0;
}

static unsigned int ipv6_mask_to_plen(const struct in6_addr *mask)
{
	unsigned int plen = 0;
	int i;

	for (i = 0; i < 16; i++) {
		u8 b = mask->s6_addr[i];

		if (b == 0xff) {
			plen += 8;
			continue;
		}
		while (b & 0x80) {
			plen++;
			b <<= 1;
		}
		break;
	}
	return plen;
}

static long handle_ipv6_ioctl(struct net *net, unsigned int cmd, void __user *uarg)
{
#if IS_ENABLED(CONFIG_IPV6)
	if (cmd == DARWIN_SIOCAIFADDR_IN6) {
		struct darwin_in6_aliasreq ifra6;
		struct net_device *dev;
		struct in6_addr src, dst;
		unsigned int plen;
		int err;

		if (copy_from_user(&ifra6, uarg, sizeof(ifra6)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, ifra6.name);
		if (!dev)
			return -ENXIO;
		src = ifra6.addr.addr;
		dst = (ifra6.dstaddr.family == DARWIN_AF_INET6) ?
		      ifra6.dstaddr.addr : in6addr_any;
		if (ipv6_addr_type(&src) & IPV6_ADDR_LINKLOCAL)
			src.s6_addr16[1] = 0;
		if (ipv6_addr_type(&dst) & IPV6_ADDR_LINKLOCAL)
			dst.s6_addr16[1] = 0;
		if (ipv6_addr_any(&src)) {
			dev_put(dev);
			return -EINVAL;
		}
		plen = ipv6_mask_to_plen(&ifra6.prefixmask.addr);
		if (!plen)
			plen = ((dev->flags & IFF_POINTOPOINT) &&
				!ipv6_addr_any(&dst)) ? 128 : 64;
		err = addrconf_kernel_add_ifaddr(net, dev, &src, &dst, plen);
		dev_put(dev);
		return err;
	}

	if (cmd == DARWIN_SIOCGIFINFO_IN6 || cmd == DARWIN_OSIOCGIFINFO_IN6) {
		struct darwin_in6_ondireq ndi = {};
		struct net_device *dev;

		if (copy_from_user(&ndi, uarg, sizeof(ndi)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, ndi.name);
		if (!dev)
			return -ENXIO;
		ndi.linkmtu = READ_ONCE(dev->mtu);
		ndi.maxmtu = READ_ONCE(dev->max_mtu) ? READ_ONCE(dev->max_mtu) : 65535;
		ndi.basereachable = 30000;
		ndi.reachable = 30;
		ndi.retrans = 1000;
		ndi.chlim = 64;
		dev_put(dev);
		return copy_to_user(uarg, &ndi, sizeof(ndi)) ? -EFAULT : 0;
	}

	if (cmd == DARWIN_SIOCPROTOATTACH_IN6 || cmd == DARWIN_SIOCLL_START)
		return 0;

	{
		struct darwin_in6_ifreq ifr6;
		struct net_device *dev;
		struct inet6_dev *idev;
		const struct inet6_ifaddr *ifa;
		struct in6_addr target, peer = {};
		unsigned int found_plen = 64;
		bool found = false;
		s32 aflags = 0;
		u32 vltime = 0xffffffffU, pltime = 0xffffffffU;
		struct in6_addr mask = {};

		if (copy_from_user(&ifr6, uarg, sizeof(ifr6)))
			return -EFAULT;
		if (cmd == DARWIN_SIOCPROTODETACH_IN6 || cmd == DARWIN_SIOCLL_STOP ||
		    cmd == DARWIN_SIOCAUTOCONF_START || cmd == DARWIN_SIOCAUTOCONF_STOP ||
		    cmd == DARWIN_SIOCSIFDSTADDR_IN6 || cmd == DARWIN_SIOCSIFNETMASK_IN6)
			return 0;

		dev = netif_lookup_darwin(net, ifr6.name);
		if (!dev)
			return -ENXIO;
		target = ifr6.u.addr.addr;
		if (ipv6_addr_type(&target) & IPV6_ADDR_LINKLOCAL)
			target.s6_addr16[1] = 0;

		if (cmd == DARWIN_SIOCSIFADDR_IN6) {
			int err;

			if (ipv6_addr_any(&target)) {
				dev_put(dev);
				return -EINVAL;
			}
			err = addrconf_kernel_add_ifaddr(net, dev, &target, NULL, 64);
			dev_put(dev);
			return err;
		}

		rcu_read_lock();
		idev = __in6_dev_get(dev);
		if (idev) {
			read_lock_bh(&idev->lock);
			list_for_each_entry(ifa, &idev->addr_list, if_list) {
				if (ipv6_addr_any(&target) ||
				    ipv6_addr_equal(&ifa->addr, &target)) {
					u32 f = READ_ONCE(ifa->flags);

					found = true;
					target = ifa->addr;
					peer = ifa->peer_addr;
					found_plen = ifa->prefix_len;
					if (f & IFA_F_TEMPORARY)
						aflags |= 0x0080; /* IN6_IFF_TEMPORARY */
					if (f & IFA_F_DEPRECATED)
						aflags |= 0x0010; /* IN6_IFF_DEPRECATED */
					if (f & IFA_F_TENTATIVE)
						aflags |= 0x0002; /* IN6_IFF_TENTATIVE */
					if (!(f & IFA_F_PERMANENT))
						aflags |= 0x0020; /* IN6_IFF_AUTOCONF */
					vltime = ifa->valid_lft;
					pltime = ifa->prefered_lft;
					ipv6_addr_prefix(&mask, &ifa->addr, ifa->prefix_len);
					break;
				}
			}
			read_unlock_bh(&idev->lock);
		}
		rcu_read_unlock();

		if (cmd == DARWIN_SIOCDIFADDR_IN6) {
			int err;

			if (!found) {
				dev_put(dev);
				return -EADDRNOTAVAIL;
			}
			err = addrconf_kernel_del_ifaddr(net, dev->ifindex,
							 &target, found_plen);
			dev_put(dev);
			return err;
		}

		if (cmd == DARWIN_SIOCGIFDSTADDR_IN6 &&
		    (dev->flags & IFF_POINTOPOINT)) {
			if (!found || ipv6_addr_any(&peer)) {
				dev_put(dev);
				return -EADDRNOTAVAIL;
			}
			if (ipv6_addr_type(&peer) & IPV6_ADDR_LINKLOCAL)
				peer.s6_addr16[1] = htons(dev->ifindex);
			target = peer;
		} else if (found &&
			   (ipv6_addr_type(&target) & IPV6_ADDR_LINKLOCAL)) {
			target.s6_addr16[1] = htons(dev->ifindex);
		}
		dev_put(dev);
		if (!found)
			return -EADDRNOTAVAIL;

		memset(&ifr6.u, 0, sizeof(ifr6.u));
		switch (cmd) {
		case DARWIN_SIOCGIFAFLAG_IN6:
			ifr6.u.flags6 = aflags;
			break;
		case DARWIN_SIOCGIFALIFETIME_IN6:
			ifr6.u.lifetime.vltime = vltime;
			ifr6.u.lifetime.pltime = pltime;
			break;
		case DARWIN_SIOCGIFNETMASK_IN6:
			ifr6.u.addr.len = 28;
			ifr6.u.addr.family = DARWIN_AF_INET6;
			ifr6.u.addr.addr = mask;
			break;
		case DARWIN_SIOCGIFADDR_IN6:
		case DARWIN_SIOCGIFDSTADDR_IN6:
			ifr6.u.addr.len = 28;
			ifr6.u.addr.family = DARWIN_AF_INET6;
			ifr6.u.addr.addr = target;
			break;
		default:
			return -EOPNOTSUPP;
		}
		return copy_to_user(uarg, &ifr6, sizeof(ifr6)) ? -EFAULT : 0;
	}
#else
	return -EAFNOSUPPORT;
#endif
}

/* Kernel control socket definitions */
#define KCTL_ID_NSTAT		1
#define KCTL_ID_NETSRC		2
#define KCTL_ID_NECP		3
#define KCTL_ID_NETAGENT	4
#define KCTL_ID_FLOWDIVERT	5
#define KCTL_ID_ADVISORY	6
#define KCTL_ID_CFIL		7
#define KCTL_ID_UTUN		8

static const char * const macho_kctl_names[] = {
	[KCTL_ID_NSTAT]		= "com.apple.network.statistics",
	[KCTL_ID_NETSRC]	= "com.apple.netsrc",
	[KCTL_ID_NECP]		= "com.apple.net.necp_control",
	[KCTL_ID_NETAGENT]	= "com.apple.net.netagent",
	[KCTL_ID_FLOWDIVERT]	= "com.apple.flow-divert",
	[KCTL_ID_ADVISORY]	= "com.apple.network.advisory",
	[KCTL_ID_CFIL]		= "com.apple.content-filter",
	[KCTL_ID_UTUN]		= "com.apple.net.utun_control",
};

static long handle_ctliocginfo(void __user *uarg)
{
	struct darwin_ctl_info info;
	size_t i;

	if (copy_from_user(&info, uarg, sizeof(info)))
		return -EFAULT;
	info.ctl_name[sizeof(info.ctl_name) - 1] = '\0';

	if (info.ctl_name[0]) {
		for (i = 1; i < ARRAY_SIZE(macho_kctl_names); i++) {
			if (!strcmp(info.ctl_name, macho_kctl_names[i])) {
				info.ctl_id = i;
				return copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
			}
		}
		return -ENOENT;
	}
	if (info.ctl_id >= 1 && info.ctl_id < ARRAY_SIZE(macho_kctl_names)) {
		strscpy_pad(info.ctl_name, macho_kctl_names[info.ctl_id]);
		return copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
	}
	return -ENOENT;
}

long macho_socket_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct socket *sock = sock_from_file(file);
	void __user *uarg = (void __user *)arg;
	struct net *net;
	struct darwin_ifreq ifr;
	struct net_device *dev;
	int val = 0, err = 0;

	if (!sock || !sock->sk)
		return -ENOTSOCK;
	net = sock_net(sock->sk);

	switch (cmd) {
	case DARWIN_SIOCGCONNINFO64:
		return macho_inet_getconninfo(sock, uarg);

	case DARWIN_SIOCSKEVFILT:
	case DARWIN_SIOCGKEVFILT:
	case DARWIN_SIOCGKEVID:
		return macho_kevent_ioctl(file, cmd, arg);

	case DARWIN_CTLIOCGCOUNT:
		val = ARRAY_SIZE(macho_kctl_names) - 1;
		return put_user(val, (int __user *)uarg);
	case DARWIN_CTLIOCGINFO:
		return handle_ctliocginfo(uarg);

	case DARWIN_SIOCSA80211:
	case DARWIN_SIOCGA80211:
		return macho_wifi_ioctl(file, cmd, arg);

	case DARWIN_SIOCSHIWAT:
		if (get_user(val, (int __user *)uarg))
			return -EFAULT;
		if (val < 1)
			return -EINVAL;
		return do_sock_setsockopt(sock, false, SOL_SOCKET, SO_SNDBUF,
					  KERNEL_SOCKPTR(&val), sizeof(val));
	case DARWIN_SIOCGHIWAT:
		val = max(1, READ_ONCE(sock->sk->sk_sndbuf) / 2);
		return put_user(val, (int __user *)uarg);
	case DARWIN_SIOCSLOWAT:
		if (get_user(val, (int __user *)uarg))
			return -EFAULT;
		if (val < 1)
			return -EINVAL;
		WRITE_ONCE(sock->sk->sk_rcvlowat, val);
		return 0;
	case DARWIN_SIOCGLOWAT:
		val = max(1, READ_ONCE(sock->sk->sk_rcvlowat));
		return put_user(val, (int __user *)uarg);
	case DARWIN_SIOCATMARK:
		if (READ_ONCE(sock->ops)->ioctl) {
			err = READ_ONCE(sock->ops)->ioctl(sock, SIOCATMARK,
							  (unsigned long)&val);
			if (err < 0)
				val = 0;
		}
		return put_user(val, (int __user *)uarg);
	case DARWIN_SIOCSPGRP:
		if (get_user(val, (int __user *)uarg))
			return -EFAULT;
		return f_setown(file, val, 1);
	case DARWIN_SIOCGPGRP:
		val = f_getown(file);
		return put_user(val, (int __user *)uarg);

	case DARWIN_SIOCGIFCONF:
	case DARWIN_OSIOCGIFCONF:
		return handle_siocgifconf(net, uarg);
	case DARWIN_SIOCGIFMEDIA:
	case DARWIN_SIOCGIFXMEDIA:
		return handle_siocgifmedia(net, uarg);
	case DARWIN_SIOCGIFORDER:
		return handle_siocgiforder(net, uarg);

	case DARWIN_SIOCSIFADDR_IN6:
	case DARWIN_SIOCSIFDSTADDR_IN6:
	case DARWIN_SIOCSIFNETMASK_IN6:
	case DARWIN_SIOCDIFADDR_IN6:
	case DARWIN_SIOCAIFADDR_IN6:
	case DARWIN_SIOCGIFADDR_IN6:
	case DARWIN_SIOCGIFDSTADDR_IN6:
	case DARWIN_SIOCGIFNETMASK_IN6:
	case DARWIN_SIOCGIFAFLAG_IN6:
	case DARWIN_SIOCGIFINFO_IN6:
	case DARWIN_SIOCGIFALIFETIME_IN6:
	case DARWIN_OSIOCGIFINFO_IN6:
	case DARWIN_SIOCPROTOATTACH_IN6:
	case DARWIN_SIOCPROTODETACH_IN6:
	case DARWIN_SIOCLL_START:
	case DARWIN_SIOCLL_STOP:
	case DARWIN_SIOCAUTOCONF_START:
	case DARWIN_SIOCAUTOCONF_STOP:
		return handle_ipv6_ioctl(net, cmd, uarg);

	case DARWIN_SIOCAIFADDR: {
#if IS_ENABLED(CONFIG_INET)
		struct darwin_ifaliasreq ifra;
		struct ifreq kifr = {};
		struct sockaddr_in *sin = (struct sockaddr_in *)&kifr.ifr_addr;

		if (copy_from_user(&ifra, uarg, sizeof(ifra)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, ifra.name);
		if (!dev)
			return -ENXIO;
		if (!ifra.addr.addr) {
			dev_put(dev);
			return -EINVAL;
		}
		strscpy(kifr.ifr_name, dev->name);
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = ifra.addr.addr;
		err = devinet_ioctl(net, SIOCSIFADDR, &kifr);
		if (!err && ifra.broadaddr.addr) {
			memset(&kifr.ifr_addr, 0, sizeof(kifr.ifr_addr));
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = ifra.broadaddr.addr;
			err = devinet_ioctl(net,
					    (dev->flags & IFF_POINTOPOINT) ?
					    SIOCSIFDSTADDR : SIOCSIFBRDADDR,
					    &kifr);
		}
		if (!err && ifra.mask.addr &&
		    (!(dev->flags & IFF_POINTOPOINT) ||
		     ifra.mask.addr != htonl(0xffffffffU))) {
			memset(&kifr.ifr_addr, 0, sizeof(kifr.ifr_addr));
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = ifra.mask.addr;
			err = devinet_ioctl(net, SIOCSIFNETMASK, &kifr);
		}
		dev_put(dev);
		return err;
#else
		return -EAFNOSUPPORT;
#endif
	}

	case DARWIN_SIOCGIFSTATUS: {
		char name[16];

		if (copy_from_user(name, uarg, sizeof(name)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, name);
		if (!dev)
			return -ENXIO;
		dev_put(dev);
		return clear_user((u8 __user *)uarg + 16, 801) ? -EFAULT : 0;
	}
	case DARWIN_SIOCGIFTHROTTLE: {
		struct {
			char name[16];
			u32 level;
		} thr;

		if (copy_from_user(&thr, uarg, sizeof(thr)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, thr.name);
		if (!dev)
			return -ENXIO;
		dev_put(dev);
		thr.level = 0;
		return copy_to_user(uarg, &thr, sizeof(thr)) ? -EFAULT : 0;
	}
	case DARWIN_SIOCGIFNAT64PREFIX:
	case DARWIN_SIOCGIFCLAT46ADDR:
	case DARWIN_SIOCGIFNEXUS:
		/* No NAT64, CLAT46, or Skywalk user-space nexus attached; BSD sockets active. */
		return -ENOENT;

	case DARWIN_SIOCGIFNETSIGNATURE: {
		struct {
			char name[16];
			u8 family;
			u8 len;
			u16 flags;
			u8 data[20];
		} ns;

		if (copy_from_user(&ns, uarg, sizeof(ns)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, ns.name);
		if (!dev)
			return -ENXIO;
		if (!(dev->flags & IFF_UP) || !netif_carrier_ok(dev)) {
			dev_put(dev);
			return -ENOENT;
		}
		memset(ns.data, 0, sizeof(ns.data));
		ns.data[0] = ns.family ? ns.family : DARWIN_AF_INET;
		ns.data[1] = dev->ifindex;
		if (dev->addr_len >= 6)
			memcpy(&ns.data[2], dev->dev_addr, 6);
		ns.len = 20;
		dev_put(dev);
		return copy_to_user(uarg, &ns, sizeof(ns)) ? -EFAULT : 0;
	}
	case DARWIN_SIOCGIFPROTOLIST: {
		struct {
			char name[16];
			u32 count;
			u32 reserved;
			u64 list_ptr;
		} pl;
		const u32 protos[2] = { DARWIN_AF_INET, DARWIN_AF_INET6 };

		if (copy_from_user(&pl, uarg, sizeof(pl)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, pl.name);
		if (!dev)
			return -ENXIO;
		dev_put(dev);
		if (!pl.list_ptr) {
			pl.count = 2;
		} else {
			pl.count = min_t(u32, pl.count, 2);
			if (pl.count &&
			    copy_to_user(u64_to_user_ptr(pl.list_ptr), protos,
					 pl.count * sizeof(u32)))
				return -EFAULT;
		}
		return copy_to_user(uarg, &pl, sizeof(pl)) ? -EFAULT : 0;
	}
	case DARWIN_SIOCGIFAGENTIDS: {
		struct {
			char name[16];
			u32 count;
			u32 pad;
			u64 uuids_ptr;
		} ag;

		if (copy_from_user(&ag, uarg, sizeof(ag)))
			return -EFAULT;
		dev = netif_lookup_darwin(net, ag.name);
		if (!dev)
			return -ENXIO;
		dev_put(dev);
		ag.count = 0;
		return copy_to_user(uarg, &ag, sizeof(ag)) ? -EFAULT : 0;
	}
	}

	if (copy_from_user(&ifr, uarg, sizeof(ifr)))
		return -EFAULT;
	dev = netif_lookup_darwin(net, ifr.name);
	if (!dev)
		return -ENXIO;

	switch (cmd) {
	case DARWIN_SIOCGIFFLAGS: {
		u16 fl = netif_darwin_flags16(dev);

		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.flags = (s16)fl;
		break;
	}
	case DARWIN_SIOCSIFFLAGS: {
		unsigned int mask = IFF_UP | IFF_PROMISC | IFF_ALLMULTI | IFF_DEBUG;
		unsigned int target = (u16)ifr.u.flags & mask;

		if (!ns_capable(net->user_ns, CAP_NET_ADMIN)) {
			err = -EPERM;
			break;
		}
		rtnl_lock();
		err = dev_change_flags(dev, (dev->flags & ~mask) | target, NULL);
		rtnl_unlock();
		break;
	}
	case DARWIN_SIOCGIFMTU:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.intval = READ_ONCE(dev->mtu);
		break;
	case DARWIN_SIOCSIFMTU:
		if (!ns_capable(net->user_ns, CAP_NET_ADMIN)) {
			err = -EPERM;
			break;
		}
		rtnl_lock();
		err = dev_set_mtu(dev, ifr.u.intval);
		rtnl_unlock();
		break;
	case DARWIN_SIOCGIFDEVMTU:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.devmtu.current_mtu = READ_ONCE(dev->mtu);
		ifr.u.devmtu.min_mtu = max_t(s32, READ_ONCE(dev->min_mtu), 72);
		ifr.u.devmtu.max_mtu = READ_ONCE(dev->max_mtu) ? READ_ONCE(dev->max_mtu) : 65535;
		break;
	case DARWIN_SIOCGIFMETRIC:
	case DARWIN_SIOCGIFPHYS:
	case DARWIN_SIOCGIFWAKEFLAGS:
	case DARWIN_SIOCGIFOPPORTUNISTIC:
	case DARWIN_SIOCGIFDELEGATE:
	case DARWIN_SIOCGIFEXPENSIVE:
	case DARWIN_SIOCGIF2KCL:
	case DARWIN_SIOCGIFLOWINTERNET:
	case DARWIN_SIOCGIFLOWPOWER:
	case DARWIN_SIOCGIFCONSTRAINED:
	case DARWIN_SIOCGIFXFLAGS:
	case DARWIN_SIOCGIFNOACKPRIO:
	case DARWIN_SIOCGETROUTERMODE:
	case DARWIN_SIOCGIFULTRACONSTRAINED:
	case DARWIN_SIOCGIFDIRECTLINK:
	case DARWIN_SIOCGIFCONGESTEDLINK:
	case DARWIN_SIOCGIFTIMESTAMPENABLED:
		memset(&ifr.u, 0, sizeof(ifr.u));
		break;
	case DARWIN_SIOCSIFMETRIC:
	case DARWIN_SIOCADDMULTI:
	case DARWIN_SIOCDELMULTI:
	case DARWIN_SIOCPROTOATTACH:
	case DARWIN_SIOCPROTODETACH:
		break;
	case DARWIN_SIOCGIFCAP:
		memset(&ifr.u, 0, sizeof(ifr.u));
		if (!(dev->flags & IFF_LOOPBACK)) {
			ifr.u.cap.reqcap = 0x03; /* IFCAP_RXCSUM | IFCAP_TXCSUM */
			ifr.u.cap.curcap = 0x03;
		}
		break;
	case DARWIN_SIOCGIFGETRTREFCNT:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.uintval = (dev->flags & IFF_UP) ? 1 : 0;
		break;
	case DARWIN_SIOCGIFLINKQUALITYMETRIC:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.intval = (netif_running(dev) && netif_carrier_ok(dev)) ? 100 : -2;
		break;
	case DARWIN_SIOCGIFEFLAGS:
		memset(&ifr.u, 0, sizeof(ifr.u));
		if (!(dev->flags & IFF_LOOPBACK))
			ifr.u.u64val = 0x2000ULL; /* IFEF_ARPLL */
		break;
	case DARWIN_SIOCGIFINTERFACESTATE:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.uintval = (netif_running(dev) && netif_carrier_ok(dev)) ? 1 : 0;
		break;
	case DARWIN_SIOCGIFGENERATIONID:
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.u64val = dev->ifindex;
		break;
	case DARWIN_SIOCGIFLLADDR:
		memset(&ifr.u, 0, sizeof(ifr.u));
		if (dev->type == ARPHRD_LOOPBACK || !dev->addr_len) {
			err = -EADDRNOTAVAIL;
			break;
		}
		ifr.u.raw[0] = min_t(u8, dev->addr_len, 14);
		ifr.u.raw[1] = DARWIN_AF_LINK;
		memcpy(&ifr.u.raw[2], dev->dev_addr, ifr.u.raw[0]);
		break;
	case DARWIN_SIOCGIFTYPE:
		memset(&ifr.u, 0, sizeof(ifr.u));
		if (dev->type == ARPHRD_LOOPBACK) {
			ifr.u.iftype.type = 24; /* IFT_LOOP */
			ifr.u.iftype.family = 1;
		} else if (dev->type != ARPHRD_ETHER) {
			ifr.u.iftype.type = 1;  /* IFT_OTHER */
			ifr.u.iftype.family = 7; /* IFNET_FAMILY_UTUN */
		} else {
			ifr.u.iftype.type = 6;  /* IFT_ETHER */
			ifr.u.iftype.family = 2;
			if (macho_netdev_is_wifi(dev))
				ifr.u.iftype.subfamily = 3; /* IFRTYPE_SUBFAMILY_WIFI */
		}
		break;
	case DARWIN_SIOCSIFADDR:
	case DARWIN_SIOCSIFDSTADDR:
	case DARWIN_SIOCSIFBRDADDR:
	case DARWIN_SIOCSIFNETMASK: {
#if IS_ENABLED(CONFIG_INET)
		struct ifreq kifr = {};
		struct sockaddr_in *sin = (struct sockaddr_in *)&kifr.ifr_addr;
		unsigned int kcmd = SIOCSIFADDR;

		if (cmd == DARWIN_SIOCSIFDSTADDR)
			kcmd = SIOCSIFDSTADDR;
		else if (cmd == DARWIN_SIOCSIFBRDADDR)
			kcmd = SIOCSIFBRDADDR;
		else if (cmd == DARWIN_SIOCSIFNETMASK)
			kcmd = SIOCSIFNETMASK;
		else if (!ifr.u.sin.addr) {
			err = inet_kernel_del_ifa(net, dev, 0);
			break;
		}
		strscpy(kifr.ifr_name, dev->name);
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = ifr.u.sin.addr;
		err = devinet_ioctl(net, kcmd, &kifr);
		break;
#else
		err = -EAFNOSUPPORT;
		break;
#endif
	}
	case DARWIN_SIOCDIFADDR:
#if IS_ENABLED(CONFIG_INET)
		err = inet_kernel_del_ifa(net, dev, ifr.u.sin.addr);
#else
		err = -EAFNOSUPPORT;
#endif
		break;
	case DARWIN_SIOCGIFFUNCTIONALTYPE:
		memset(&ifr.u, 0, sizeof(ifr.u));
		if (dev->type == ARPHRD_LOOPBACK)
			ifr.u.uintval = 1; /* IFRTYPE_FUNCTIONAL_LOOPBACK */
		else if (macho_netdev_is_wifi(dev))
			ifr.u.uintval = 3; /* IFRTYPE_FUNCTIONAL_WIFI_INFRA */
		else
			ifr.u.uintval = 2; /* IFRTYPE_FUNCTIONAL_WIRED */
		break;
	case DARWIN_SIOCGIFADDR:
	case DARWIN_OSIOCGIFADDR:
	case DARWIN_SIOCGIFNETMASK:
	case DARWIN_OSIOCGIFNETMASK:
	case DARWIN_SIOCGIFBRDADDR:
	case DARWIN_OSIOCGIFBRDADDR:
	case DARWIN_SIOCGIFDSTADDR:
	case DARWIN_OSIOCGIFDSTADDR: {
#if IS_ENABLED(CONFIG_INET)
		const struct in_device *in_dev;
		const struct in_ifaddr *ifa;
		__be32 out_ip = 0;
		bool found = false;

		rcu_read_lock();
		in_dev = __in_dev_get_rcu(dev);
		if (in_dev) {
			in_dev_for_each_ifa_rcu(ifa, in_dev) {
				found = true;
				if (cmd == DARWIN_SIOCGIFNETMASK ||
				    cmd == DARWIN_OSIOCGIFNETMASK)
					out_ip = ifa->ifa_mask;
				else if (cmd == DARWIN_SIOCGIFBRDADDR ||
					 cmd == DARWIN_OSIOCGIFBRDADDR)
					out_ip = macho_ipv4_broadcast(ifa);
				else if (cmd == DARWIN_SIOCGIFDSTADDR ||
					 cmd == DARWIN_OSIOCGIFDSTADDR)
					out_ip = ifa->ifa_address;
				else
					out_ip = ifa->ifa_local;
				break;
			}
		}
		rcu_read_unlock();
		if (!found) {
			err = -EADDRNOTAVAIL;
			break;
		}
		memset(&ifr.u, 0, sizeof(ifr.u));
		ifr.u.sin.len = 16;
		ifr.u.sin.family = DARWIN_AF_INET;
		ifr.u.sin.addr = out_ip;
		break;
#else
		err = -EAFNOSUPPORT;
		break;
#endif
	}
	default:
		err = -ENOTTY;
		break;
	}

	dev_put(dev);
	if (err)
		return err;
	if (_IOC_DIR(cmd) & _IOC_READ || (cmd & 0x40000000U))
		return copy_to_user(uarg, &ifr, sizeof(ifr)) ? -EFAULT : 0;
	return 0;
}

/*
 * PF_SYSTEM / SYSPROTO_CONTROL kernel control sockets
 */
#define MACHO_KCTL_MAX_AGENTS		64U
#define MACHO_KCTL_MAX_NSTAT_SRCS	256U

#define DARWIN_NETAGENT_MSG_REGISTER		1U
#define DARWIN_NETAGENT_MSG_UNREGISTER		2U
#define DARWIN_NETAGENT_MSG_UPDATE		3U
#define DARWIN_NETAGENT_MSG_GET			4U
#define DARWIN_NETAGENT_MSG_ASSERT		6U
#define DARWIN_NETAGENT_MSG_UNASSERT		7U
#define DARWIN_NETAGENT_MSG_ASSIGN_NEXUS	11U
#define DARWIN_NETAGENT_MSG_ASSIGN_GROUP	20U

#define DARWIN_NETAGENT_OPT_REGISTER		1
#define DARWIN_NETAGENT_OPT_UNREGISTER		2
#define DARWIN_NETAGENT_OPT_UPDATE		3
#define DARWIN_NETAGENT_OPT_ASSIGN_NEXUS_LEGACY	4
#define DARWIN_NETAGENT_OPT_USE_COUNT_LEGACY	5
#define DARWIN_NETAGENT_OPT_ASSIGN_NEXUS	11
#define DARWIN_NETAGENT_OPT_USE_COUNT		16
#define DARWIN_NETAGENT_OPT_ASSIGN_GROUP	20
#define DARWIN_NETAGENT_OPT_ADD_TOKEN		21
#define DARWIN_NETAGENT_OPT_FLUSH_TOKENS	22
#define DARWIN_NETAGENT_OPT_TOKEN_COUNT		23
#define DARWIN_NETAGENT_OPT_TOKEN_LOW_WATER	24
#define DARWIN_NETAGENT_OPT_RESET_CLIENT_ERR	27
#define DARWIN_NETAGENT_OPT_ENABLE_SESSION_MODE	28
#define DARWIN_NETAGENT_OPT_UNREGISTER_ALL	29

#define DARWIN_NETAGENT_FLAGS_RESPONSE		0x01U
#define DARWIN_NETAGENT_STRUCT_HDR_SIZE		216U
#define DARWIN_NETAGENT_MAX_DATA_SIZE		4096U
#define DARWIN_NETAGENT_MAX_TOKENS		256U

#define DARWIN_KEV_VENDOR_APPLE		1U
#define DARWIN_KEV_NETWORK_CLASS	1U
#define DARWIN_KEV_NETAGENT_SUBCLASS	9U
#define DARWIN_KEV_NETAGENT_REGISTERED	1U
#define DARWIN_KEV_NETAGENT_UNREGISTERED 2U
#define DARWIN_KEV_NETAGENT_UPDATED	3U

struct darwin_netagent_hdr {
	u8 message_type;
	u8 message_flags;
	u8 _pad[2];
	u32 message_id;
	u32 message_error;
	u32 message_payload_length;
};

static_assert(sizeof(struct darwin_netagent_hdr) == 16);

struct macho_netagent_entry {
	struct list_head node;
	u8 uuid[16];
	u64 use_count;
	u32 token_count;
	u32 token_low_water;
};

struct macho_nstat_src {
	struct list_head node;
	u64 srcref;
	u32 provider;
	u32 ifindex;
	u32 filter;
};

#define DARWIN_UTUN_OPT_FLAGS			1
#define DARWIN_UTUN_OPT_IFNAME			2
#define DARWIN_UTUN_OPT_EXT_IFDATA_STATS	3
#define DARWIN_UTUN_OPT_INC_IFDATA_STATS_IN	4
#define DARWIN_UTUN_OPT_INC_IFDATA_STATS_OUT	5
#define DARWIN_UTUN_OPT_SET_DELEGATE_INTERFACE	15
#define DARWIN_UTUN_OPT_MAX_PENDING_PACKETS	16

#define DARWIN_UTUN_FLAGS_NO_OUTPUT		0x0001U
#define DARWIN_UTUN_FLAGS_NO_INPUT		0x0002U
#define DARWIN_UTUN_FLAGS_ENABLE_PROC_UUID	0x0004U

struct darwin_utun_stats_param {
	u64 packets;
	u64 bytes;
	u64 errors;
};

static_assert(sizeof(struct darwin_utun_stats_param) == 24);

struct macho_kctl_sock {
	struct sock sk;
	u32 ctl_id;
	u32 ctl_unit;
	bool ctl_bound;
	u64 next_srcref;
	struct list_head agents;
	u32 agent_count;
	bool agent_session_mode;
	u64 default_use_count;
	struct list_head nstat_srcs;
	u32 nstat_src_count;
	u32 nstat_watching_mask;
	struct file *utun_file;
	struct net_device *utun_dev;
	wait_queue_head_t *utun_tun_wqh;
	wait_queue_entry_t utun_wq_entry;
	u32 utun_ext_flags;
	int utun_ext_ifdata_stats;
	u32 utun_max_pending;
	u32 utun_delegate_ifindex;
	char utun_ifname[IFNAMSIZ];
};

static struct macho_kctl_sock *macho_kctl_sk(struct sock *sk)
{
	return container_of(sk, struct macho_kctl_sock, sk);
}

static void kctl_enqueue_reply(struct sock *sk, const void *data, size_t len)
{
	struct sk_buff *skb;

	if (!len)
		return;
	skb = alloc_skb(len, GFP_KERNEL);
	if (!skb)
		return;
	skb_put_data(skb, data, len);
	if (__sock_queue_rcv_skb(sk, skb))
		kfree_skb(skb);
}

struct darwin_netsrc_req {
	u32 ver;
	u32 ifscope;
	u8 dst[28];
};

struct darwin_netsrc_repv1 {
	u8 src[28];
	u16 flags;
	u16 label;
	u16 precedence;
	u16 dstlabel;
	u16 dstprecedence;
	u16 unused;
};

struct darwin_netsrc_repv2 {
	u8 src[28];
	u32 min_rtt;
	u32 connection_attempts;
	u32 connection_successes;
	u32 flags;
	u16 label;
	u16 precedence;
	u16 dstlabel;
	u16 dstprecedence;
	u16 ifindex;
	u16 unused;
};

static_assert(sizeof(struct darwin_netsrc_req) == 36);
static_assert(sizeof(struct darwin_netsrc_repv1) == 40);
static_assert(sizeof(struct darwin_netsrc_repv2) == 56);

static int kctl_handle_netsrc(struct sock *sk, const u8 *buf, size_t len)
{
	struct net *net = sock_net(sk);
	struct darwin_netsrc_req req = {};
	struct darwin_netsrc_repv2 rep2 = {};
	u8 dst_af;

	if (len < 16)
		return -EINVAL;
	memcpy(&req, buf, min(len, sizeof(req)));
	dst_af = req.dst[1];

#if IS_ENABLED(CONFIG_INET)
	if (dst_af == DARWIN_AF_INET) {
		__be32 daddr = *(__be32 *)(req.dst + 4);
		struct flowi4 fl4 = {
			.flowi4_oif = req.ifscope,
			.daddr = daddr,
		};
		struct fib_result res = {};
		__be32 saddr = 0;

		rcu_read_lock();
		if (!fib_lookup(net, &fl4, &res, 0) && res.nhc && res.nhc->nhc_dev) {
			saddr = fib_result_prefsrc(net, &res);
			if (!saddr)
				saddr = inet_select_addr(res.nhc->nhc_dev, daddr,
							 RT_SCOPE_UNIVERSE);
			rep2.ifindex = res.nhc->nhc_dev->ifindex;
			rep2.flags = 0x20U | /* NETSRC_FLAG_ROUTEABLE */
				     (!(res.nhc->nhc_gw_family == AF_INET &&
					res.nhc->nhc_gw.ipv4) ? 0x40U : 0);
		}
		rcu_read_unlock();
		if (!saddr)
			return -EHOSTUNREACH;
		rep2.src[0] = 16;
		rep2.src[1] = DARWIN_AF_INET;
		memcpy(rep2.src + 4, &saddr, 4);
	} else
#endif
#if IS_ENABLED(CONFIG_IPV6)
	if (dst_af == DARWIN_AF_INET6 && len >= sizeof(req)) {
		struct in6_addr daddr;
		struct flowi6 fl6 = { .flowi6_oif = req.ifscope };
		struct dst_entry *dst6;
		struct in6_addr saddr = {};

		memcpy(&daddr, req.dst + 8, sizeof(daddr));
		if (daddr.s6_addr[0] == 0xfe && (daddr.s6_addr[1] & 0x80)) {
			if (!fl6.flowi6_oif && daddr.s6_addr16[1])
				fl6.flowi6_oif = ntohs(daddr.s6_addr16[1]);
			daddr.s6_addr16[1] = 0;
		}
		fl6.daddr = daddr;
		dst6 = ip6_route_output(net, NULL, &fl6);
		if (!dst6 || dst6->error || !dst_dev(dst6) ||
		    ipv6_dev_get_saddr(net, dst_dev(dst6), &daddr, 0, &saddr)) {
			dst_release(dst6);
			return -EHOSTUNREACH;
		}
		rep2.ifindex = dst_dev(dst6)->ifindex;
		rep2.flags = 0x20U |
			     (!(dst_rt6_info(dst6)->rt6i_flags & RTF_GATEWAY) ? 0x40U : 0);
		dst_release(dst6);
		rep2.src[0] = 28;
		rep2.src[1] = DARWIN_AF_INET6;
		memcpy(rep2.src + 8, &saddr, sizeof(saddr));
		if (saddr.s6_addr[0] == 0xfe && (saddr.s6_addr[1] & 0x80)) {
			u32 scope = rep2.ifindex;

			memcpy(rep2.src + 24, &scope, 4);
		}
	} else
#endif
	{
		return -EAFNOSUPPORT;
	}

	if (req.ver == 1) {
		struct darwin_netsrc_repv1 rep1 = {};

		memcpy(rep1.src, rep2.src, sizeof(rep1.src));
		rep1.flags = rep2.flags & 0x1f;
		kctl_enqueue_reply(sk, &rep1, sizeof(rep1));
	} else {
		kctl_enqueue_reply(sk, &rep2, sizeof(rep2));
	}
	return 0;
}

#define DARWIN_NSTAT_MSG_SUCCESS		0U
#define DARWIN_NSTAT_MSG_ERROR			1U
#define DARWIN_NSTAT_MSG_ADD_SRC		1001U
#define DARWIN_NSTAT_MSG_ADD_ALL_SRCS		1002U
#define DARWIN_NSTAT_MSG_REM_SRC		1003U
#define DARWIN_NSTAT_MSG_QUERY_SRC		1004U
#define DARWIN_NSTAT_MSG_GET_SRC_DESC		1005U
#define DARWIN_NSTAT_MSG_SET_FILTER		1006U
#define DARWIN_NSTAT_MSG_GET_UPDATE		1007U
#define DARWIN_NSTAT_MSG_SUBSCRIBE_SYSINFO	1008U
#define DARWIN_NSTAT_MSG_GET_DETAILS		1009U

#define DARWIN_NSTAT_MSG_SRC_ADDED		10001U
#define DARWIN_NSTAT_MSG_SRC_REMOVED		10002U
#define DARWIN_NSTAT_MSG_SRC_DESC		10003U
#define DARWIN_NSTAT_MSG_SRC_COUNTS		10004U
#define DARWIN_NSTAT_MSG_SRC_UPDATE		10006U
#define DARWIN_NSTAT_MSG_SRC_DETAILS		10008U

#define DARWIN_NSTAT_PROVIDER_ROUTE		1U
#define DARWIN_NSTAT_PROVIDER_TCP_KERNEL	2U
#define DARWIN_NSTAT_PROVIDER_TCP_USERLAND	3U
#define DARWIN_NSTAT_PROVIDER_UDP_KERNEL	4U
#define DARWIN_NSTAT_PROVIDER_UDP_USERLAND	5U
#define DARWIN_NSTAT_PROVIDER_IFNET		6U
#define DARWIN_NSTAT_PROVIDER_SYSINFO		7U
#define DARWIN_NSTAT_PROVIDER_QUIC_USERLAND	8U
#define DARWIN_NSTAT_PROVIDER_CONN_USERLAND	9U
#define DARWIN_NSTAT_PROVIDER_UDP_SUBFLOW	10U
#define DARWIN_NSTAT_PROVIDER_LAST		10U

#define DARWIN_NSTAT_FILTER_SUPPRESS_SRC_ADDED	0x00100000ULL

struct darwin_nstat_hdr {
	u64 context;
	u32 type;
	u16 length;
	u16 flags;
};

struct darwin_nstat_error {
	struct darwin_nstat_hdr hdr;
	u32 error;
	u32 pad;
};

struct darwin_nstat_src_added {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
	u32 provider;
	u32 pad;
};

struct darwin_nstat_src_removed {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
};

struct darwin_nstat_counts {
	u64 rxpackets;
	u64 rxbytes;
	u64 txpackets;
	u64 txbytes;
	u64 cell_rxbytes;
	u64 cell_txbytes;
	u64 wifi_rxbytes;
	u64 wifi_txbytes;
	u64 wired_rxbytes;
	u64 wired_txbytes;
	u32 rxduplicatebytes;
	u32 rxoutoforderbytes;
	u32 txretransmit;
	u32 connectattempts;
	u32 connectsuccesses;
	u32 min_rtt;
	u32 avg_rtt;
	u32 var_rtt;
};

struct darwin_nstat_msg_src_counts {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
	u64 event_flags;
	struct darwin_nstat_counts counts;
};

struct darwin_nstat_msg_src_desc_hdr {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
	u64 event_flags;
	u32 provider;
	u32 reserved;
};

struct darwin_nstat_msg_src_update_hdr {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
	u64 event_flags;
	struct darwin_nstat_counts counts;
	u32 provider;
	u32 reserved;
};

struct darwin_nstat_msg_src_details_hdr {
	struct darwin_nstat_hdr hdr;
	u64 srcref;
	u64 event_flags;
	u8 detailed_counts[448];
	u32 provider;
	u32 reserved;
};

struct darwin_nstat_ifnet_desc {
	u64 threshold;
	u32 ifindex;
	u8 link_status[84];
	u32 type;
	char description[128];
	char name[17];
	u8 reserved[3];
};

static_assert(sizeof(struct darwin_nstat_hdr) == 16);
static_assert(sizeof(struct darwin_nstat_error) == 24);
static_assert(sizeof(struct darwin_nstat_src_added) == 32);
static_assert(sizeof(struct darwin_nstat_src_removed) == 24);
static_assert(sizeof(struct darwin_nstat_counts) == 112);
static_assert(sizeof(struct darwin_nstat_msg_src_counts) == 144);
static_assert(sizeof(struct darwin_nstat_msg_src_desc_hdr) == 40);
static_assert(sizeof(struct darwin_nstat_msg_src_update_hdr) == 152);
static_assert(sizeof(struct darwin_nstat_msg_src_details_hdr) == 488);
static_assert(sizeof(struct darwin_nstat_ifnet_desc) == 248);

static size_t nstat_provider_desc_len(u32 provider)
{
	switch (provider) {
	case DARWIN_NSTAT_PROVIDER_ROUTE:
		return 120;
	case DARWIN_NSTAT_PROVIDER_TCP_KERNEL:
	case DARWIN_NSTAT_PROVIDER_TCP_USERLAND:
	case DARWIN_NSTAT_PROVIDER_QUIC_USERLAND:
		return 336;
	case DARWIN_NSTAT_PROVIDER_UDP_KERNEL:
	case DARWIN_NSTAT_PROVIDER_UDP_USERLAND:
	case DARWIN_NSTAT_PROVIDER_UDP_SUBFLOW:
		return 280;
	case DARWIN_NSTAT_PROVIDER_IFNET:
		return sizeof(struct darwin_nstat_ifnet_desc);
	case DARWIN_NSTAT_PROVIDER_SYSINFO:
		return 4;
	case DARWIN_NSTAT_PROVIDER_CONN_USERLAND:
		return 200;
	default:
		return 0;
	}
}

static u64 nstat_alloc_srcref(struct macho_kctl_sock *ksk)
{
	u64 ref = ++ksk->next_srcref;

	if (!ref || ref == ~0ULL)
		ref = ++ksk->next_srcref ? ksk->next_srcref : ++ksk->next_srcref;
	return ref;
}

static struct macho_nstat_src *nstat_find_src(struct macho_kctl_sock *ksk, u64 srcref)
{
	struct macho_nstat_src *src;

	list_for_each_entry(src, &ksk->nstat_srcs, node) {
		if (src->srcref == srcref)
			return src;
	}
	return NULL;
}

static void nstat_enqueue_error(struct sock *sk, u64 context, u32 darwin_err)
{
	struct darwin_nstat_error errmsg = {
		.hdr = {
			.context = context,
			.type = DARWIN_NSTAT_MSG_ERROR,
			.length = sizeof(errmsg),
		},
		.error = darwin_err,
	};

	kctl_enqueue_reply(sk, &errmsg, sizeof(errmsg));
}

static void nstat_enqueue_success(struct sock *sk, u64 context, u16 flags)
{
	struct darwin_nstat_hdr ok = {
		.context = context,
		.type = DARWIN_NSTAT_MSG_SUCCESS,
		.length = sizeof(ok),
		.flags = flags,
	};

	kctl_enqueue_reply(sk, &ok, sizeof(ok));
}

static void nstat_fill_src_data(struct net *net, const struct macho_nstat_src *src,
				struct darwin_nstat_counts *counts,
				u8 *desc_out, size_t desc_len)
{
	struct net_device *dev;

	if (counts)
		memset(counts, 0, sizeof(*counts));
	if (desc_out && desc_len)
		memset(desc_out, 0, desc_len);

	if (src->provider != DARWIN_NSTAT_PROVIDER_IFNET || !src->ifindex)
		return;

	rcu_read_lock();
	dev = dev_get_by_index_rcu(net, src->ifindex);
	if (dev) {
		if (counts) {
			struct rtnl_link_stats64 storage;
			const struct rtnl_link_stats64 *st = dev_get_stats(dev, &storage);

			counts->rxpackets = st->rx_packets;
			counts->rxbytes = st->rx_bytes;
			counts->txpackets = st->tx_packets;
			counts->txbytes = st->tx_bytes;
			if (macho_netdev_is_wifi(dev)) {
				counts->wifi_rxbytes = st->rx_bytes;
				counts->wifi_txbytes = st->tx_bytes;
			} else if (!(dev->flags & IFF_LOOPBACK)) {
				counts->wired_rxbytes = st->rx_bytes;
				counts->wired_txbytes = st->tx_bytes;
			}
		}
		if (desc_out && desc_len >= sizeof(struct darwin_nstat_ifnet_desc)) {
			struct darwin_nstat_ifnet_desc *ifd = (void *)desc_out;

			ifd->ifindex = dev->ifindex;
			ifd->type = dev->type == ARPHRD_LOOPBACK ? 24 : 6;
			strscpy(ifd->name, netif_darwin_name(dev), sizeof(ifd->name));
		}
	}
	rcu_read_unlock();
}

static void nstat_emit_src_reply(struct macho_kctl_sock *ksk,
				 const struct macho_nstat_src *src,
				 u32 req_type, u64 context)
{
	struct net *net = sock_net(&ksk->sk);
	size_t dlen = nstat_provider_desc_len(src->provider);

	if (req_type == DARWIN_NSTAT_MSG_QUERY_SRC) {
		struct darwin_nstat_msg_src_counts msg = {
			.hdr = {
				.context = context,
				.type = DARWIN_NSTAT_MSG_SRC_COUNTS,
				.length = sizeof(msg),
			},
			.srcref = src->srcref,
		};

		nstat_fill_src_data(net, src, &msg.counts, NULL, 0);
		kctl_enqueue_reply(&ksk->sk, &msg, sizeof(msg));
		return;
	}

	if (req_type == DARWIN_NSTAT_MSG_GET_SRC_DESC) {
		u8 pkt[sizeof(struct darwin_nstat_msg_src_desc_hdr) + 336] = {};
		struct darwin_nstat_msg_src_desc_hdr *dh = (void *)pkt;
		size_t total = sizeof(*dh) + dlen;

		dh->hdr.context = context;
		dh->hdr.type = DARWIN_NSTAT_MSG_SRC_DESC;
		dh->hdr.length = total;
		dh->srcref = src->srcref;
		dh->provider = src->provider;
		nstat_fill_src_data(net, src, NULL, pkt + sizeof(*dh), dlen);
		kctl_enqueue_reply(&ksk->sk, pkt, total);
		return;
	}

	if (req_type == DARWIN_NSTAT_MSG_GET_UPDATE) {
		u8 pkt[sizeof(struct darwin_nstat_msg_src_update_hdr) + 336] = {};
		struct darwin_nstat_msg_src_update_hdr *uh = (void *)pkt;
		size_t total = sizeof(*uh) + dlen;

		uh->hdr.context = context;
		uh->hdr.type = DARWIN_NSTAT_MSG_SRC_UPDATE;
		uh->hdr.length = total;
		uh->srcref = src->srcref;
		uh->provider = src->provider;
		nstat_fill_src_data(net, src, &uh->counts, pkt + sizeof(*uh), dlen);
		kctl_enqueue_reply(&ksk->sk, pkt, total);
		return;
	}

	if (req_type == DARWIN_NSTAT_MSG_GET_DETAILS) {
		u8 *pkt;
		struct darwin_nstat_msg_src_details_hdr *dt;
		size_t total = sizeof(*dt) + dlen;

		pkt = kzalloc(total, GFP_KERNEL);
		if (!pkt)
			return;
		dt = (void *)pkt;
		dt->hdr.context = context;
		dt->hdr.type = DARWIN_NSTAT_MSG_SRC_DETAILS;
		dt->hdr.length = total;
		dt->srcref = src->srcref;
		dt->provider = src->provider;
		nstat_fill_src_data(net, src, NULL, pkt + sizeof(*dt), dlen);
		kctl_enqueue_reply(&ksk->sk, pkt, total);
		kfree(pkt);
	}
}

static struct macho_nstat_src *nstat_add_src_locked(struct macho_kctl_sock *ksk,
						    u32 provider, u32 ifindex,
						    u64 context, bool send_added)
{
	struct macho_nstat_src *src;

	if (ksk->nstat_src_count >= MACHO_KCTL_MAX_NSTAT_SRCS)
		return NULL;
	src = kzalloc(sizeof(*src), GFP_KERNEL);
	if (!src)
		return NULL;
	src->srcref = nstat_alloc_srcref(ksk);
	src->provider = provider;
	src->ifindex = ifindex;
	list_add_tail(&src->node, &ksk->nstat_srcs);
	ksk->nstat_src_count++;

	if (send_added) {
		struct darwin_nstat_src_added added = {
			.hdr = {
				.context = context,
				.type = DARWIN_NSTAT_MSG_SRC_ADDED,
				.length = sizeof(added),
			},
			.srcref = src->srcref,
			.provider = provider,
		};

		kctl_enqueue_reply(&ksk->sk, &added, sizeof(added));
	}
	return src;
}

static int kctl_handle_nstat(struct macho_kctl_sock *ksk, const u8 *buf, size_t len)
{
	struct darwin_nstat_hdr hdr;

	if (len < sizeof(hdr))
		return -EINVAL;
	memcpy(&hdr, buf, sizeof(hdr));

	switch (hdr.type) {
	case DARWIN_NSTAT_MSG_ADD_SRC: {
		u32 provider, ifindex = 0;

		if (len < 24)
			return -EINVAL;
		provider = *(const u32 *)(buf + 16);
		if (provider < 1 || provider > DARWIN_NSTAT_PROVIDER_LAST) {
			nstat_enqueue_error(&ksk->sk, hdr.context, 2 /* ENOENT */);
			return 0;
		}
		if (provider == DARWIN_NSTAT_PROVIDER_IFNET && len >= 40)
			ifindex = *(const u32 *)(buf + 32);
		if (!nstat_add_src_locked(ksk, provider, ifindex, hdr.context, true))
			nstat_enqueue_error(&ksk->sk, hdr.context, 12 /* ENOMEM */);
		return 0;
	}

	case DARWIN_NSTAT_MSG_ADD_ALL_SRCS: {
		u64 filter;
		u32 provider;
		bool send_added;

		if (len < 56)
			return -EINVAL;
		filter = *(const u64 *)(buf + 16);
		provider = *(const u32 *)(buf + 32);
		if (provider < 1 || provider > DARWIN_NSTAT_PROVIDER_LAST) {
			nstat_enqueue_error(&ksk->sk, hdr.context, 2 /* ENOENT */);
			return 0;
		}
		if (ksk->nstat_watching_mask & BIT(provider)) {
			nstat_enqueue_error(&ksk->sk, hdr.context, 37 /* EALREADY */);
			return 0;
		}
		ksk->nstat_watching_mask |= BIT(provider);
		send_added = !(filter & DARWIN_NSTAT_FILTER_SUPPRESS_SRC_ADDED);

		if (provider == DARWIN_NSTAT_PROVIDER_IFNET) {
			u32 ifindices[16];
			unsigned int n_ifs = 0, i;
			struct net_device *dev;

			rcu_read_lock();
			for_each_netdev_rcu(sock_net(&ksk->sk), dev) {
				if (n_ifs >= ARRAY_SIZE(ifindices))
					break;
				ifindices[n_ifs++] = dev->ifindex;
			}
			rcu_read_unlock();
			for (i = 0; i < n_ifs; i++)
				nstat_add_src_locked(ksk, provider, ifindices[i],
						     hdr.context, send_added);
		}
		nstat_enqueue_success(&ksk->sk, hdr.context, 0);
		return 0;
	}

	case DARWIN_NSTAT_MSG_REM_SRC: {
		struct macho_nstat_src *src;
		struct darwin_nstat_src_removed rem;
		u64 srcref;

		if (len < 24)
			return -EINVAL;
		srcref = *(const u64 *)(buf + 16);
		src = nstat_find_src(ksk, srcref);
		if (!src) {
			nstat_enqueue_error(&ksk->sk, hdr.context, 2 /* ENOENT */);
			return 0;
		}
		list_del(&src->node);
		ksk->nstat_src_count--;
		kfree(src);

		rem = (struct darwin_nstat_src_removed){
			.hdr = {
				.context = 0,
				.type = DARWIN_NSTAT_MSG_SRC_REMOVED,
				.length = sizeof(rem),
			},
			.srcref = srcref,
		};
		kctl_enqueue_reply(&ksk->sk, &rem, sizeof(rem));
		return 0;
	}

	case DARWIN_NSTAT_MSG_QUERY_SRC:
	case DARWIN_NSTAT_MSG_GET_SRC_DESC:
	case DARWIN_NSTAT_MSG_GET_UPDATE:
	case DARWIN_NSTAT_MSG_GET_DETAILS: {
		u64 srcref = len >= 24 ? *(const u64 *)(buf + 16) : ~0ULL;
		struct macho_nstat_src *src;

		if (srcref == ~0ULL) {
			list_for_each_entry(src, &ksk->nstat_srcs, node)
				nstat_emit_src_reply(ksk, src, hdr.type, 0);
			nstat_enqueue_success(&ksk->sk, hdr.context, 0);
			return 0;
		}
		src = nstat_find_src(ksk, srcref);
		if (!src) {
			nstat_enqueue_error(&ksk->sk, hdr.context, 2 /* ENOENT */);
			return 0;
		}
		nstat_emit_src_reply(ksk, src, hdr.type, hdr.context);
		return 0;
	}

	case DARWIN_NSTAT_MSG_SET_FILTER: {
		if (len >= 28) {
			u64 srcref = *(const u64 *)(buf + 16);
			u32 flt = *(const u32 *)(buf + 24);
			struct macho_nstat_src *src;

			list_for_each_entry(src, &ksk->nstat_srcs, node) {
				if (srcref == ~0ULL || src->srcref == srcref)
					src->filter = flt;
			}
		}
		nstat_enqueue_success(&ksk->sk, hdr.context, 0);
		return 0;
	}

	case DARWIN_NSTAT_MSG_SUBSCRIBE_SYSINFO:
		nstat_enqueue_success(&ksk->sk, hdr.context, 0);
		return 0;

	default:
		nstat_enqueue_error(&ksk->sk, hdr.context, 22 /* EINVAL */);
		return 0;
	}
}

static struct macho_netagent_entry *netagent_find_entry(struct macho_kctl_sock *ksk,
							const u8 uuid[16])
{
	struct macho_netagent_entry *ag;

	list_for_each_entry(ag, &ksk->agents, node) {
		if (!uuid || !memcmp(ag->uuid, uuid, 16))
			return ag;
	}
	return NULL;
}

static void netagent_post_kev(struct macho_kctl_sock *ksk, u32 code, const u8 uuid[16])
{
	macho_kevent_post_raw(sock_net(&ksk->sk), DARWIN_KEV_VENDOR_APPLE,
			      DARWIN_KEV_NETWORK_CLASS, DARWIN_KEV_NETAGENT_SUBCLASS,
			      code, uuid, 16);
}

static void netagent_clear_all_locked(struct macho_kctl_sock *ksk, bool post_kev)
{
	struct macho_netagent_entry *ag, *tmp;

	list_for_each_entry_safe(ag, tmp, &ksk->agents, node) {
		u8 uuid[16];

		memcpy(uuid, ag->uuid, 16);
		list_del(&ag->node);
		ksk->agent_count--;
		kfree(ag);
		if (post_kev)
			netagent_post_kev(ksk, DARWIN_KEV_NETAGENT_UNREGISTERED, uuid);
	}
}

static int netagent_register_or_update_locked(struct macho_kctl_sock *ksk,
					      const u8 uuid[16], bool is_update)
{
	struct macho_netagent_entry *ag = netagent_find_entry(ksk, uuid);

	if (is_update) {
		if (!ag && !ksk->agent_session_mode)
			ag = netagent_find_entry(ksk, NULL);
		if (!ag)
			return -ENOENT;
		memcpy(ag->uuid, uuid, 16);
		netagent_post_kev(ksk, DARWIN_KEV_NETAGENT_UPDATED, uuid);
		return 0;
	}

	if (!ksk->agent_session_mode && !list_empty(&ksk->agents)) {
		if (ag) {
			netagent_post_kev(ksk, DARWIN_KEV_NETAGENT_UPDATED, uuid);
			return 0;
		}
		return -EINVAL;
	}
	if (ag)
		return -EEXIST;
	if (ksk->agent_count >= MACHO_KCTL_MAX_AGENTS)
		return -ENOMEM;

	ag = kzalloc(sizeof(*ag), GFP_KERNEL);
	if (!ag)
		return -ENOMEM;
	memcpy(ag->uuid, uuid, 16);
	list_add_tail(&ag->node, &ksk->agents);
	ksk->agent_count++;
	netagent_post_kev(ksk, DARWIN_KEV_NETAGENT_REGISTERED, uuid);
	return 0;
}

static int kctl_handle_netagent(struct macho_kctl_sock *ksk, const u8 *buf, size_t len)
{
	struct darwin_netagent_hdr req, rep;

	if (len < sizeof(req))
		return -EINVAL;
	memcpy(&req, buf, sizeof(req));

	switch (req.message_type) {
	case DARWIN_NETAGENT_MSG_REGISTER:
	case DARWIN_NETAGENT_MSG_UPDATE: {
		u8 uuid[16] = {};

		if (len >= sizeof(req) + 16)
			memcpy(uuid, buf + sizeof(req), 16);
		if (req.message_type == DARWIN_NETAGENT_MSG_UPDATE &&
		    list_empty(&ksk->agents))
			(void)netagent_register_or_update_locked(ksk, uuid, false);
		else
			(void)netagent_register_or_update_locked(
				ksk, uuid, req.message_type == DARWIN_NETAGENT_MSG_UPDATE);
		break;
	}
	case DARWIN_NETAGENT_MSG_UNREGISTER:
		netagent_clear_all_locked(ksk, true);
		break;
	default:
		break;
	}

	rep = (struct darwin_netagent_hdr){
		.message_type = req.message_type,
		.message_flags = DARWIN_NETAGENT_FLAGS_RESPONSE,
		.message_id = req.message_id,
		.message_error = 0,
		.message_payload_length = 0,
	};
	kctl_enqueue_reply(&ksk->sk, &rep, sizeof(rep));
	return 0;
}

static int macho_utun_tun_wake(wait_queue_entry_t *wq_entry, unsigned int mode,
			       int sync, void *key)
{
	struct macho_kctl_sock *ksk =
		container_of(wq_entry, struct macho_kctl_sock, utun_wq_entry);

	ksk->sk.sk_data_ready(&ksk->sk);
	return 0;
}

static size_t macho_utun_hdr_len(const struct macho_kctl_sock *ksk)
{
	return (READ_ONCE(ksk->utun_ext_flags) & DARWIN_UTUN_FLAGS_ENABLE_PROC_UUID) ?
	       20 : 4;
}

static int macho_kctl_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct macho_kctl_sock *ksk;
	struct macho_nstat_src *ns, *ntmp;
	struct file *utun_file = NULL;
	struct net_device *utun_dev = NULL;
	wait_queue_head_t *utun_wqh = NULL;

	if (!sk)
		return 0;
	ksk = macho_kctl_sk(sk);
	lock_sock(sk);
	netagent_clear_all_locked(ksk, true);
	list_for_each_entry_safe(ns, ntmp, &ksk->nstat_srcs, node) {
		list_del(&ns->node);
		kfree(ns);
	}
	ksk->nstat_src_count = 0;
	utun_wqh = ksk->utun_tun_wqh;
	utun_file = ksk->utun_file;
	utun_dev = ksk->utun_dev;
	ksk->utun_tun_wqh = NULL;
	WRITE_ONCE(ksk->utun_file, NULL);
	ksk->utun_dev = NULL;
	release_sock(sk);

	if (utun_wqh)
		remove_wait_queue(utun_wqh, &ksk->utun_wq_entry);
	if (utun_dev)
		dev_put(utun_dev);
	if (utun_file)
		fput(utun_file);

	sock_orphan(sk);
	sock->sk = NULL;
	skb_queue_purge(&sk->sk_receive_queue);
	sock_put(sk);
	return 0;
}

static int macho_kctl_bind(struct socket *sock, struct sockaddr_unsized *uaddr,
			   int addr_len)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	const u8 *b = (const u8 *)uaddr;
	u16 sysaddr;
	u32 sc_id, sc_unit;
	int err;

	if (addr_len < 32)
		return -EINVAL;
	sysaddr = *(const u16 *)(b + 2);
	sc_id = *(const u32 *)(b + 4);
	sc_unit = *(const u32 *)(b + 8);
	if (sysaddr != DARWIN_SYSPROTO_CONTROL)
		return -EINVAL;
	if (sc_id < 1 || sc_id >= ARRAY_SIZE(macho_kctl_names))
		return -ENOENT;
	err = macho_sandbox_check_net_outbound_ctrl(macho_kctl_names[sc_id]);
	if (err)
		return err;

	lock_sock(sock->sk);
	if (sock->state == SS_CONNECTED || ksk->ctl_bound) {
		release_sock(sock->sk);
		return -EINVAL;
	}
	ksk->ctl_id = sc_id;
	ksk->ctl_unit = sc_unit;
	ksk->ctl_bound = true;
	if (sc_id == KCTL_ID_UTUN)
		ksk->utun_max_pending = 1;
	release_sock(sock->sk);
	return 0;
}

static int macho_kctl_connect(struct socket *sock, struct sockaddr_unsized *uaddr,
			      int addr_len, int flags)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	const u8 *b = (const u8 *)uaddr;
	u16 sysaddr;
	u32 sc_id, sc_unit;
	int err;

	if (addr_len < 32)
		return -EINVAL;
	sysaddr = *(const u16 *)(b + 2);
	sc_id = *(const u32 *)(b + 4);
	sc_unit = *(const u32 *)(b + 8);
	if (sysaddr != DARWIN_SYSPROTO_CONTROL)
		return -EINVAL;
	if (sc_id < 1 || sc_id >= ARRAY_SIZE(macho_kctl_names))
		return -ENOENT;
	err = macho_sandbox_check_net_outbound_ctrl(macho_kctl_names[sc_id]);
	if (err)
		return err;

	lock_sock(sock->sk);
	if (sock->state == SS_CONNECTED) {
		release_sock(sock->sk);
		return -EISCONN;
	}
	if (ksk->ctl_bound) {
		if (ksk->ctl_id != sc_id) {
			release_sock(sock->sk);
			return -EINVAL;
		}
		if (!sc_unit)
			sc_unit = ksk->ctl_unit;
	}

	if (sc_id == KCTL_ID_UTUN) {
		struct net_device *tdev = NULL;
		struct socket *tun_sock;
		struct file *tfile;
		u32 unit = sc_unit;

		tfile = tun_kernel_open(sock_net(sock->sk), &unit, &tdev);
		if (IS_ERR(tfile)) {
			release_sock(sock->sk);
			return PTR_ERR(tfile);
		}
		tun_sock = tun_get_socket(tfile);
		if (IS_ERR(tun_sock)) {
			if (tdev)
				dev_put(tdev);
			fput(tfile);
			release_sock(sock->sk);
			return PTR_ERR(tun_sock);
		}
		ksk->ctl_id = sc_id;
		ksk->ctl_unit = unit;
		ksk->ctl_bound = true;
		if (!ksk->utun_max_pending)
			ksk->utun_max_pending = 1;
		snprintf(ksk->utun_ifname, IFNAMSIZ, "utun%u", unit - 1);
		ksk->utun_dev = tdev;
		WRITE_ONCE(ksk->utun_file, tfile);
		ksk->utun_tun_wqh = sk_sleep(tun_sock->sk);
		if (ksk->utun_tun_wqh) {
			init_waitqueue_func_entry(&ksk->utun_wq_entry,
						  macho_utun_tun_wake);
			add_wait_queue(ksk->utun_tun_wqh, &ksk->utun_wq_entry);
		}
		sock->state = SS_CONNECTED;
		WRITE_ONCE(sock->sk->sk_state, TCP_ESTABLISHED);
		release_sock(sock->sk);
		return 0;
	}

	ksk->ctl_id = sc_id;
	ksk->ctl_unit = sc_unit ? sc_unit : 1;
	ksk->ctl_bound = true;
	sock->state = SS_CONNECTED;
	WRITE_ONCE(sock->sk->sk_state, TCP_ESTABLISHED);
	release_sock(sock->sk);
	return 0;
}

static int macho_kctl_getname(struct socket *sock, struct sockaddr *uaddr, int peer)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	u8 *b = (u8 *)uaddr;

	if (peer && sock->state != SS_CONNECTED)
		return -ENOTCONN;
	memset(b, 0, 32);
	uaddr->sa_family = DARWIN_AF_SYSTEM;
	*(u16 *)(b + 2) = DARWIN_SYSPROTO_CONTROL;
	*(u32 *)(b + 4) = ksk->ctl_id;
	*(u32 *)(b + 8) = ksk->ctl_unit;
	return 32;
}

static int macho_utun_sendmsg(struct macho_kctl_sock *ksk, const u8 *buf, size_t size)
{
	size_t hdr_len = macho_utun_hdr_len(ksk);
	struct file *tfile;
	struct socket *tun_sock;
	struct msghdr kmsg = {};
	struct kvec kv;
	size_t pkt_len;
	u32 af;
	u8 ipver;
	int ret;

	if (size < hdr_len)
		return -EINVAL;
	if (READ_ONCE(ksk->utun_ext_flags) & DARWIN_UTUN_FLAGS_NO_INPUT)
		return (int)size;

	af = ntohl(*(const __be32 *)buf);
	pkt_len = size - hdr_len;
	if (!pkt_len)
		return -EINVAL;
	ipver = buf[hdr_len] >> 4;
	if (af == DARWIN_AF_INET) {
		if (pkt_len < 20 || ipver != 4)
			return -EINVAL;
	} else if (af == DARWIN_AF_INET6) {
		if (pkt_len < 40 || ipver != 6)
			return -EINVAL;
	} else {
		return -EAFNOSUPPORT;
	}

	lock_sock(&ksk->sk);
	tfile = ksk->utun_file ? get_file(ksk->utun_file) : NULL;
	release_sock(&ksk->sk);
	if (!tfile)
		return -ENOTCONN;

	tun_sock = tun_get_socket(tfile);
	if (IS_ERR(tun_sock)) {
		fput(tfile);
		return PTR_ERR(tun_sock);
	}
	kv.iov_base = (void *)(buf + hdr_len);
	kv.iov_len = pkt_len;
	iov_iter_kvec(&kmsg.msg_iter, ITER_SOURCE, &kv, 1, pkt_len);
	ret = READ_ONCE(tun_sock->ops)->sendmsg(tun_sock, &kmsg, pkt_len);
	fput(tfile);
	return ret < 0 ? ret : (int)size;
}

static int macho_kctl_sendmsg(struct socket *sock, struct msghdr *msg, size_t size)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	u8 *buf;
	int err = 0;

	if (sock->state != SS_CONNECTED)
		return -ENOTCONN;
	if (size > SZ_64K)
		return -EMSGSIZE;
	buf = kvmalloc(max_t(size_t, size, 1), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (size && !copy_from_iter_full(buf, size, &msg->msg_iter)) {
		kvfree(buf);
		return -EFAULT;
	}
	if (READ_ONCE(ksk->ctl_id) == KCTL_ID_UTUN) {
		err = macho_utun_sendmsg(ksk, buf, size);
		kvfree(buf);
		return err;
	}
	lock_sock(sock->sk);
	if (ksk->ctl_id == KCTL_ID_NETSRC)
		err = kctl_handle_netsrc(sock->sk, buf, size);
	else if (ksk->ctl_id == KCTL_ID_NSTAT)
		err = kctl_handle_nstat(ksk, buf, size);
	else if (ksk->ctl_id == KCTL_ID_NETAGENT)
		err = kctl_handle_netagent(ksk, buf, size);
	release_sock(sock->sk);
	kvfree(buf);
	return err ? err : (int)size;
}

static int macho_utun_recvmsg(struct socket *sock, struct msghdr *msg,
			      size_t size, int flags)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	size_t hdr_len = macho_utun_hdr_len(ksk);
	struct file *tfile;
	struct socket *tun_sock;
	u8 *pkt_buf;
	int ret;

	if (sock->state != SS_CONNECTED)
		return -ENOTCONN;
	if (sock->file && (sock->file->f_flags & O_NONBLOCK))
		flags |= MSG_DONTWAIT;

	lock_sock(&ksk->sk);
	tfile = ksk->utun_file ? get_file(ksk->utun_file) : NULL;
	release_sock(&ksk->sk);
	if (!tfile)
		return -ENOTCONN;

	tun_sock = tun_get_socket(tfile);
	if (IS_ERR(tun_sock)) {
		fput(tfile);
		return PTR_ERR(tun_sock);
	}

	pkt_buf = kvmalloc(SZ_64K, GFP_KERNEL);
	if (!pkt_buf) {
		fput(tfile);
		return -ENOMEM;
	}

	for (;;) {
		struct msghdr kmsg = {};
		struct kvec kv = { .iov_base = pkt_buf, .iov_len = SZ_64K };
		u8 hdr[20] = {};
		size_t total, to_copy, hdr_copy, pkt_copy;
		u8 ipver;

		iov_iter_kvec(&kmsg.msg_iter, ITER_DEST, &kv, 1, SZ_64K);
		ret = READ_ONCE(tun_sock->ops)->recvmsg(
			tun_sock, &kmsg, SZ_64K, flags & (MSG_DONTWAIT | MSG_TRUNC));
		if (ret < 0)
			break;
		if (ret == 0 ||
		    (READ_ONCE(ksk->utun_ext_flags) & DARWIN_UTUN_FLAGS_NO_OUTPUT)) {
			if (flags & MSG_DONTWAIT) {
				ret = -EAGAIN;
				break;
			}
			continue;
		}
		ipver = pkt_buf[0] >> 4;
		if (ipver == 6)
			*(__be32 *)hdr = htonl(DARWIN_AF_INET6);
		else
			*(__be32 *)hdr = htonl(DARWIN_AF_INET);

		total = hdr_len + (size_t)ret;
		to_copy = min_t(size_t, size, total);
		if (to_copy < total)
			msg->msg_flags |= MSG_TRUNC;
		hdr_copy = min_t(size_t, to_copy, hdr_len);
		pkt_copy = to_copy - hdr_copy;
		if ((hdr_copy && copy_to_iter(hdr, hdr_copy, &msg->msg_iter) != hdr_copy) ||
		    (pkt_copy && copy_to_iter(pkt_buf, pkt_copy, &msg->msg_iter) != pkt_copy)) {
			ret = -EFAULT;
			break;
		}
		ret = (flags & MSG_TRUNC) ? (int)total : (int)to_copy;
		break;
	}

	kvfree(pkt_buf);
	fput(tfile);
	return ret;
}

static int macho_kctl_recvmsg(struct socket *sock, struct msghdr *msg,
			      size_t size, int flags)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	struct sk_buff *skb;
	size_t copied;
	int ret;

	if (flags & (MSG_OOB | MSG_ERRQUEUE))
		return -EOPNOTSUPP;
	if (READ_ONCE(ksk->ctl_id) == KCTL_ID_UTUN)
		return macho_utun_recvmsg(sock, msg, size, flags);
	skb = skb_recv_datagram(sock->sk, flags, &ret);
	if (!skb)
		return ret;
	copied = min_t(size_t, size, skb->len);
	if (copied < skb->len)
		msg->msg_flags |= MSG_TRUNC;
	ret = skb_copy_datagram_msg(skb, 0, msg, copied);
	if (!ret)
		ret = (flags & MSG_TRUNC) ? skb->len : copied;
	skb_free_datagram(sock->sk, skb);
	return ret;
}

static int macho_kctl_netagent_setopt(struct macho_kctl_sock *ksk, int optname,
				      sockptr_t optval, unsigned int optlen)
{
	struct macho_netagent_entry *ag;
	size_t hdr_off = ksk->agent_session_mode ? 16 : 0;
	u8 uuid[16] = {};

	switch (optname) {
	case DARWIN_NETAGENT_OPT_ENABLE_SESSION_MODE:
		if (!list_empty(&ksk->agents))
			return -EEXIST;
		ksk->agent_session_mode = true;
		return 0;

	case DARWIN_NETAGENT_OPT_REGISTER:
	case DARWIN_NETAGENT_OPT_UPDATE: {
		u32 data_size = 0;

		if (optlen < 16 ||
		    optlen > DARWIN_NETAGENT_STRUCT_HDR_SIZE + DARWIN_NETAGENT_MAX_DATA_SIZE)
			return -EINVAL;
		if (copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		if (optlen >= DARWIN_NETAGENT_STRUCT_HDR_SIZE) {
			if (copy_from_sockptr_offset(&data_size, optval, 212, sizeof(data_size)))
				return -EFAULT;
			if (data_size > DARWIN_NETAGENT_MAX_DATA_SIZE ||
			    optlen != DARWIN_NETAGENT_STRUCT_HDR_SIZE + data_size)
				return -EINVAL;
		}
		return netagent_register_or_update_locked(
			ksk, uuid, optname == DARWIN_NETAGENT_OPT_UPDATE);
	}

	case DARWIN_NETAGENT_OPT_UNREGISTER:
		if (!ksk->agent_session_mode) {
			netagent_clear_all_locked(ksk, true);
			return 0;
		}
		if (optlen < 16)
			return -EINVAL;
		if (copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, uuid);
		if (ag) {
			list_del(&ag->node);
			ksk->agent_count--;
			kfree(ag);
			netagent_post_kev(ksk, DARWIN_KEV_NETAGENT_UNREGISTERED, uuid);
		}
		return 0;

	case DARWIN_NETAGENT_OPT_UNREGISTER_ALL:
		netagent_clear_all_locked(ksk, true);
		return 0;

	case DARWIN_NETAGENT_OPT_ASSIGN_NEXUS:
	case DARWIN_NETAGENT_OPT_ASSIGN_NEXUS_LEGACY:
	case DARWIN_NETAGENT_OPT_ASSIGN_GROUP:
		if (optlen < hdr_off + 16)
			return -EINVAL;
		if (hdr_off && copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		return ag ? 0 : -ENOENT;

	case DARWIN_NETAGENT_OPT_USE_COUNT:
	case DARWIN_NETAGENT_OPT_USE_COUNT_LEGACY: {
		u64 cnt = 0;

		if (optlen != hdr_off + sizeof(cnt))
			return -EINVAL;
		if (hdr_off && copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		if (copy_from_sockptr_offset(&cnt, optval, hdr_off, sizeof(cnt)))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag) {
			if (hdr_off)
				return -ENOENT;
			ksk->default_use_count = cnt;
			return 0;
		}
		ag->use_count = cnt;
		return 0;
	}

	case DARWIN_NETAGENT_OPT_ADD_TOKEN:
		if (optlen < hdr_off || optlen > hdr_off + DARWIN_NETAGENT_MAX_DATA_SIZE)
			return -EINVAL;
		if (hdr_off && copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag)
			return -ENOENT;
		if (ag->token_count >= DARWIN_NETAGENT_MAX_TOKENS)
			return -EINVAL;
		ag->token_count++;
		return 0;

	case DARWIN_NETAGENT_OPT_FLUSH_TOKENS:
	case DARWIN_NETAGENT_OPT_RESET_CLIENT_ERR:
		if (hdr_off && optlen != 16)
			return -EINVAL;
		if (hdr_off && copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag)
			return -ENOENT;
		ag->token_count = 0;
		return 0;

	case DARWIN_NETAGENT_OPT_TOKEN_LOW_WATER: {
		u32 low = 0;

		if (optlen != hdr_off + sizeof(low))
			return -EINVAL;
		if (hdr_off && copy_from_sockptr(uuid, optval, 16))
			return -EFAULT;
		if (copy_from_sockptr_offset(&low, optval, hdr_off, sizeof(low)))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag)
			return -ENOENT;
		ag->token_low_water = low;
		return 0;
	}

	default:
		return -ENOPROTOOPT;
	}
}

static int macho_kctl_netagent_getopt(struct macho_kctl_sock *ksk, int optname,
				      char __user *optval, int __user *optlen)
{
	struct macho_netagent_entry *ag;
	size_t hdr_off = ksk->agent_session_mode ? 16 : 0;
	u8 uuid[16] = {};
	int len = 0;

	if (!optval || !optlen)
		return -EINVAL;
	if (get_user(len, optlen))
		return -EFAULT;

	switch (optname) {
	case DARWIN_NETAGENT_OPT_USE_COUNT:
	case DARWIN_NETAGENT_OPT_USE_COUNT_LEGACY: {
		u64 cnt;

		if ((size_t)len != hdr_off + sizeof(cnt))
			return -EINVAL;
		if (hdr_off && copy_from_user(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag) {
			if (hdr_off)
				return -ENOENT;
			cnt = ksk->default_use_count;
		} else {
			cnt = ag->use_count;
		}
		if (copy_to_user(optval + hdr_off, &cnt, sizeof(cnt)))
			return -EFAULT;
		return put_user((int)(hdr_off + sizeof(cnt)), optlen);
	}

	case DARWIN_NETAGENT_OPT_TOKEN_COUNT:
	case DARWIN_NETAGENT_OPT_TOKEN_LOW_WATER: {
		u32 val;

		if ((size_t)len != hdr_off + sizeof(val))
			return -EINVAL;
		if (hdr_off && copy_from_user(uuid, optval, 16))
			return -EFAULT;
		ag = netagent_find_entry(ksk, hdr_off ? uuid : NULL);
		if (!ag)
			return -ENOENT;
		val = optname == DARWIN_NETAGENT_OPT_TOKEN_COUNT ?
		      ag->token_count : ag->token_low_water;
		if (copy_to_user(optval + hdr_off, &val, sizeof(val)))
			return -EFAULT;
		return put_user((int)(hdr_off + sizeof(val)), optlen);
	}

	default:
		return -ENOPROTOOPT;
	}
}

static int macho_kctl_utun_setopt(struct socket *sock, struct macho_kctl_sock *ksk,
				  int optname, sockptr_t optval, unsigned int optlen)
{
	struct net *net = sock_net(&ksk->sk);

	switch (optname) {
	case DARWIN_UTUN_OPT_FLAGS: {
		u32 fl = 0;

		if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
			return -EPERM;
		if (optlen != sizeof(u32))
			return -EMSGSIZE;
		if (sock->state == SS_CONNECTED || ksk->utun_file)
			return -EINVAL;
		if (copy_from_sockptr(&fl, optval, sizeof(fl)))
			return -EFAULT;
		WRITE_ONCE(ksk->utun_ext_flags, fl);
		return 0;
	}
	case DARWIN_UTUN_OPT_EXT_IFDATA_STATS: {
		int en = 0;

		if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
			return -EPERM;
		if (optlen != sizeof(int))
			return -EMSGSIZE;
		if (sock->state != SS_CONNECTED || !ksk->utun_file)
			return -EINVAL;
		if (copy_from_sockptr(&en, optval, sizeof(en)))
			return -EFAULT;
		ksk->utun_ext_ifdata_stats = en ? 1 : 0;
		return 0;
	}
	case DARWIN_UTUN_OPT_INC_IFDATA_STATS_IN:
	case DARWIN_UTUN_OPT_INC_IFDATA_STATS_OUT: {
		struct darwin_utun_stats_param st;

		if (optlen < sizeof(st))
			return -EINVAL;
		if (sock->state != SS_CONNECTED || !ksk->utun_file ||
		    !ksk->utun_ext_ifdata_stats)
			return -EINVAL;
		if (copy_from_sockptr(&st, optval, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case DARWIN_UTUN_OPT_SET_DELEGATE_INTERFACE: {
		char dname[IFNAMSIZ] = {};
		struct net_device *ddev;

		if (!ns_capable(net->user_ns, CAP_NET_ADMIN))
			return -EPERM;
		if (optlen > IFNAMSIZ - 1)
			return -EMSGSIZE;
		if (sock->state != SS_CONNECTED || !ksk->utun_file)
			return -EINVAL;
		if (!optlen) {
			ksk->utun_delegate_ifindex = 0;
			return 0;
		}
		if (copy_from_sockptr(dname, optval, optlen))
			return -EFAULT;
		ddev = netif_lookup_darwin(net, dname);
		if (!ddev)
			return -ENXIO;
		ksk->utun_delegate_ifindex = ddev->ifindex;
		dev_put(ddev);
		return 0;
	}
	case DARWIN_UTUN_OPT_MAX_PENDING_PACKETS: {
		u32 mp = 0;

		if (optlen != sizeof(u32))
			return -EMSGSIZE;
		if (copy_from_sockptr(&mp, optval, sizeof(mp)))
			return -EFAULT;
		if (!mp)
			return -EINVAL;
		ksk->utun_max_pending = mp;
		return 0;
	}
	default:
		return -ENOPROTOOPT;
	}
}

static int macho_kctl_utun_getopt(struct socket *sock, struct macho_kctl_sock *ksk,
				  int optname, char __user *optval, int __user *optlen)
{
	int len = 0;

	if (!optval || !optlen)
		return -EINVAL;
	if (get_user(len, optlen))
		return -EFAULT;
	if (len < 0)
		return -EINVAL;

	switch (optname) {
	case DARWIN_UTUN_OPT_FLAGS: {
		u32 fl = READ_ONCE(ksk->utun_ext_flags);

		if (len != sizeof(u32))
			return -EMSGSIZE;
		if (copy_to_user(optval, &fl, sizeof(fl)))
			return -EFAULT;
		return put_user((int)sizeof(fl), optlen);
	}
	case DARWIN_UTUN_OPT_EXT_IFDATA_STATS:
		if (len != sizeof(int))
			return -EMSGSIZE;
		if (copy_to_user(optval, &ksk->utun_ext_ifdata_stats, sizeof(int)))
			return -EFAULT;
		return put_user((int)sizeof(int), optlen);
	case DARWIN_UTUN_OPT_IFNAME: {
		size_t need;

		if (sock->state != SS_CONNECTED || !ksk->utun_file ||
		    !ksk->utun_ifname[0])
			return -EINVAL;
		need = strlen(ksk->utun_ifname) + 1;
		if ((size_t)len < need)
			return -EMSGSIZE;
		if (copy_to_user(optval, ksk->utun_ifname, need))
			return -EFAULT;
		return put_user((int)need, optlen);
	}
	case DARWIN_UTUN_OPT_MAX_PENDING_PACKETS: {
		u32 mp = ksk->utun_max_pending ? ksk->utun_max_pending : 1;

		if (len != sizeof(u32))
			return -EMSGSIZE;
		if (copy_to_user(optval, &mp, sizeof(mp)))
			return -EFAULT;
		return put_user((int)sizeof(mp), optlen);
	}
	default:
		return -ENOPROTOOPT;
	}
}

static const struct proto_ops macho_kctl_ops;

static int macho_kctl_setsockopt(struct socket *sock, int level, int optname,
				 sockptr_t optval, unsigned int optlen)
{
	struct macho_kctl_sock *ksk;
	int err = 0;

	if (READ_ONCE(sock->ops) != &macho_kctl_ops)
		return -ENOPROTOOPT;
	if (level != DARWIN_SYSPROTO_CONTROL)
		return -EINVAL;
	ksk = macho_kctl_sk(sock->sk);
	if (sock->state != SS_CONNECTED && !READ_ONCE(ksk->ctl_bound))
		return -ENOTCONN;

	lock_sock(sock->sk);
	if (ksk->ctl_id == KCTL_ID_UTUN)
		err = macho_kctl_utun_setopt(sock, ksk, optname, optval, optlen);
	else if (sock->state != SS_CONNECTED)
		err = -ENOTCONN;
	else if (ksk->ctl_id == KCTL_ID_NETAGENT)
		err = macho_kctl_netagent_setopt(ksk, optname, optval, optlen);
	release_sock(sock->sk);
	return err;
}

static int macho_kctl_getsockopt(struct socket *sock, int level, int optname,
				 char __user *optval, int __user *optlen)
{
	struct macho_kctl_sock *ksk;
	int zero = 0, len = 0, err;

	if (READ_ONCE(sock->ops) != &macho_kctl_ops)
		return -ENOPROTOOPT;
	if (level != DARWIN_SYSPROTO_CONTROL)
		return -EINVAL;
	ksk = macho_kctl_sk(sock->sk);
	if (sock->state != SS_CONNECTED && !READ_ONCE(ksk->ctl_bound))
		return -ENOTCONN;

	if (READ_ONCE(ksk->ctl_id) == KCTL_ID_UTUN) {
		lock_sock(sock->sk);
		err = macho_kctl_utun_getopt(sock, ksk, optname, optval, optlen);
		release_sock(sock->sk);
		return err;
	}
	if (sock->state != SS_CONNECTED)
		return -ENOTCONN;
	if (ksk->ctl_id == KCTL_ID_NETAGENT) {
		lock_sock(sock->sk);
		err = macho_kctl_netagent_getopt(ksk, optname, optval, optlen);
		release_sock(sock->sk);
		return err;
	}

	if (optlen && get_user(len, optlen))
		return -EFAULT;
	len = clamp_t(int, len, 0, sizeof(zero));
	if (optval && len && copy_to_user(optval, &zero, len))
		return -EFAULT;
	if (optlen && put_user(len, optlen))
		return -EFAULT;
	return 0;
}

static __poll_t macho_kctl_poll(struct file *file, struct socket *sock,
				poll_table *wait)
{
	struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);
	struct file *tfile;

	if (READ_ONCE(ksk->ctl_id) != KCTL_ID_UTUN)
		return datagram_poll(file, sock, wait);

	sock_poll_wait(file, sock, wait);
	tfile = READ_ONCE(ksk->utun_file);
	if (!tfile || !tfile->f_op->poll)
		return EPOLLERR;
	return tfile->f_op->poll(tfile, NULL);
}

static int macho_sk_queue_ioctl(struct socket *sock, unsigned int cmd,
				unsigned long arg)
{
	struct sk_buff_head *queue = &sock->sk->sk_receive_queue;
	struct sk_buff *skb;
	int bytes = 0;

	if (cmd != SIOCINQ)
		return -ENOIOCTLCMD;
	if (READ_ONCE(sock->ops) == &macho_kctl_ops) {
		struct macho_kctl_sock *ksk = macho_kctl_sk(sock->sk);

		if (READ_ONCE(ksk->ctl_id) == KCTL_ID_UTUN) {
			struct file *tfile;
			struct socket *tun_sock;
			int peek = 0;

			lock_sock(&ksk->sk);
			tfile = ksk->utun_file ? get_file(ksk->utun_file) : NULL;
			release_sock(&ksk->sk);
			if (tfile) {
				tun_sock = tun_get_socket(tfile);
				if (!IS_ERR(tun_sock) &&
				    READ_ONCE(tun_sock->ops)->peek_len)
					peek = READ_ONCE(tun_sock->ops)->peek_len(tun_sock);
				fput(tfile);
			}
			if (peek > 0)
				bytes = peek + (int)macho_utun_hdr_len(ksk);
			return put_user(bytes, (int __user *)arg);
		}
	}
	spin_lock_bh(&queue->lock);
	skb_queue_walk(queue, skb)
		bytes += skb->len;
	spin_unlock_bh(&queue->lock);
	return put_user(bytes, (int __user *)arg);
}

static const struct proto_ops macho_kctl_ops = {
	.family = AF_UNSPEC,
	.owner = THIS_MODULE,
	.release = macho_kctl_release,
	.bind = macho_kctl_bind,
	.connect = macho_kctl_connect,
	.socketpair = sock_no_socketpair,
	.accept = sock_no_accept,
	.getname = macho_kctl_getname,
	.poll = macho_kctl_poll,
	.ioctl = macho_sk_queue_ioctl,
	.listen = sock_no_listen,
	.shutdown = sock_no_shutdown,
	.setsockopt = macho_kctl_setsockopt,
	.getsockopt = macho_kctl_getsockopt,
	.sendmsg = macho_kctl_sendmsg,
	.recvmsg = macho_kctl_recvmsg,
	.mmap = sock_no_mmap,
};

static struct proto macho_kctl_proto = {
	.name = "MACHO_KCTL",
	.owner = THIS_MODULE,
	.obj_size = sizeof(struct macho_kctl_sock),
};

/*
 * PF_ROUTE live routing sockets
 */
struct macho_route_sock {
	struct sock sk;
	struct list_head subscriber;
	int af_filter;
};

struct macho_route_net {
	struct list_head subscribers;
};

static DEFINE_SPINLOCK(macho_route_lock);
static unsigned int macho_route_net_id;
static bool macho_route_ready __ro_after_init;

static struct macho_route_sock *macho_route_sk(struct sock *sk)
{
	return container_of(sk, struct macho_route_sock, sk);
}

static struct macho_route_net *macho_route_pernet(struct net *net)
{
	return net_generic(net, macho_route_net_id);
}

static void macho_route_broadcast(struct net *net, int af, const void *msg, size_t len)
{
	struct macho_route_net *rnet;
	struct macho_route_sock *sub;
	struct sk_buff *skb;

	if (!macho_route_ready || !net || !len)
		return;
	rnet = macho_route_pernet(net);

	spin_lock_bh(&macho_route_lock);
	list_for_each_entry(sub, &rnet->subscribers, subscriber) {
		if (sub->af_filter && af && sub->af_filter != af)
			continue;
		if (READ_ONCE(sub->sk.sk_shutdown) & RCV_SHUTDOWN)
			continue;
		if (atomic_read(&sub->sk.sk_rmem_alloc) >=
		    READ_ONCE(sub->sk.sk_rcvbuf))
			continue;
		skb = alloc_skb(len, GFP_ATOMIC);
		if (!skb)
			continue;
		skb_put_data(skb, msg, len);
		if (__sock_queue_rcv_skb(&sub->sk, skb))
			kfree_skb(skb);
	}
	spin_unlock_bh(&macho_route_lock);
}

static int macho_route_netdev_event(struct notifier_block *nb,
				    unsigned long action, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	const char *dname;
	struct {
		u16 length;
		u8 version;
		u8 type;
		u32 addrs;
		u32 flags;
		u16 index;
		u16 pad;
		u8 ifdata[96];
		u8 sdl[40];
	} pkt = {};
	size_t nlen, alen, sdl_len;

	if (action != NETDEV_UP && action != NETDEV_DOWN &&
	    action != NETDEV_CHANGE && action != NETDEV_REGISTER)
		return NOTIFY_DONE;
	if (dev->ifindex <= 0 || dev->ifindex > U16_MAX)
		return NOTIFY_DONE;

	dname = netif_darwin_name(dev);
	nlen = min_t(size_t, strlen(dname), 15);
	alen = dev->type == ARPHRD_LOOPBACK ? 0 : min_t(size_t, dev->addr_len, 6);
	sdl_len = ALIGN(max_t(size_t, 20, 8 + nlen + alen), 4);

	pkt.length = 112 + sdl_len;
	pkt.version = 5;
	pkt.type = 0x0e; /* RTM_IFINFO */
	pkt.addrs = BIT(4); /* RTA_IFP */
	pkt.flags = netif_darwin_flags16(dev);
	pkt.index = dev->ifindex;
	pkt.ifdata[0] = dev->type == ARPHRD_LOOPBACK ? 24 :
			(dev->type == ARPHRD_ETHER ? 6 : 1);
	pkt.ifdata[3] = alen;
	*(u32 *)(pkt.ifdata + 8) = READ_ONCE(dev->mtu);

	pkt.sdl[0] = sdl_len;
	pkt.sdl[1] = DARWIN_AF_LINK;
	*(u16 *)(pkt.sdl + 2) = dev->ifindex;
	pkt.sdl[4] = pkt.ifdata[0];
	pkt.sdl[5] = nlen;
	pkt.sdl[6] = alen;
	memcpy(pkt.sdl + 8, dname, nlen);
	if (alen)
		memcpy(pkt.sdl + 8 + nlen, dev->dev_addr, alen);

	macho_route_broadcast(dev_net(dev), 0, &pkt, pkt.length);
	return NOTIFY_DONE;
}

static struct notifier_block macho_route_dev_nb = {
	.notifier_call = macho_route_netdev_event,
};

#if IS_ENABLED(CONFIG_INET)
static int macho_route_inetaddr_event(struct notifier_block *nb,
				      unsigned long action, void *ptr)
{
	const struct in_ifaddr *ifa = ptr;
	struct net_device *dev = ifa->ifa_dev ? ifa->ifa_dev->dev : NULL;
	struct {
		u16 length;
		u8 version;
		u8 type;
		u32 addrs;
		u32 flags;
		u16 index;
		u16 pad;
		u32 metric;
		u8 mask[16];
		u8 ifa_sa[16];
		u8 brd_sa[16];
	} pkt = {};
	__be32 brd_ip = 0;
	bool has_brd;

	if (!dev || (action != NETDEV_UP && action != NETDEV_DOWN))
		return NOTIFY_DONE;

	if (dev->flags & IFF_POINTOPOINT)
		brd_ip = ifa->ifa_address;
	else if (dev->flags & IFF_BROADCAST)
		brd_ip = macho_ipv4_broadcast(ifa);
	has_brd = brd_ip || (dev->flags & IFF_BROADCAST);
	pkt.version = 5;
	pkt.type = action == NETDEV_UP ? 0x0c /* RTM_NEWADDR */ : 0x0d /* RTM_DELADDR */;
	pkt.addrs = BIT(2) | BIT(5) | (has_brd ? BIT(7) : 0);
	pkt.index = dev->ifindex;

	pkt.mask[0] = 16;
	pkt.mask[1] = DARWIN_AF_INET;
	memcpy(pkt.mask + 4, &ifa->ifa_mask, 4);

	pkt.ifa_sa[0] = 16;
	pkt.ifa_sa[1] = DARWIN_AF_INET;
	memcpy(pkt.ifa_sa + 4, &ifa->ifa_local, 4);

	if (has_brd) {
		pkt.brd_sa[0] = 16;
		pkt.brd_sa[1] = DARWIN_AF_INET;
		memcpy(pkt.brd_sa + 4, &brd_ip, 4);
	}
	pkt.length = 20 + 16 + 16 + (has_brd ? 16 : 0);
	macho_route_broadcast(dev_net(dev), DARWIN_AF_INET, &pkt, pkt.length);
	return NOTIFY_DONE;
}

static struct notifier_block macho_route_inet_nb = {
	.notifier_call = macho_route_inetaddr_event,
};
#endif

static int macho_route_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct macho_route_sock *rsk;

	if (!sk)
		return 0;
	rsk = macho_route_sk(sk);
	spin_lock_bh(&macho_route_lock);
	list_del(&rsk->subscriber);
	spin_unlock_bh(&macho_route_lock);

	sock_orphan(sk);
	sock->sk = NULL;
	skb_queue_purge(&sk->sk_receive_queue);
	sock_put(sk);
	return 0;
}

static int macho_route_shutdown(struct socket *sock, int how)
{
	struct sock *sk = sock->sk;
	int mask = 0;

	if (how == SHUT_RD)
		mask = RCV_SHUTDOWN;
	else if (how == SHUT_WR)
		mask = SEND_SHUTDOWN;
	else if (how == SHUT_RDWR)
		mask = SHUTDOWN_MASK;
	else
		return -EINVAL;

	lock_sock(sk);
	sk->sk_shutdown |= mask;
	sk->sk_state_change(sk);
	release_sock(sk);
	return 0;
}

static int macho_route_modify(struct net *net, u8 rtm_type, u8 *req, size_t size)
{
	u16 rtm_index;
	s32 rtm_flags, rtm_addrs;
	const u8 *dst_sa = NULL, *gw_sa = NULL, *mask_sa = NULL, *ifp_sa = NULL;
	size_t off = 92; /* sizeof(struct darwin_rt_msghdr) */
	struct net_device *dev = NULL;
	int ifindex = 0, bit, err = 0;

	if (size < off)
		return 0;
	rtm_index = *(const u16 *)(req + 4);
	rtm_flags = *(const s32 *)(req + 8);
	rtm_addrs = *(const s32 *)(req + 12);

	for (bit = 0; bit < 8 && off < size; bit++) {
		const u8 *sa;
		size_t sa_len, adv;

		if (!(rtm_addrs & BIT(bit)))
			continue;
		sa = req + off;
		sa_len = sa[0];
		adv = sa_len ? ALIGN(sa_len, 4) : 4;
		if (off + min_t(size_t, max_t(size_t, sa_len, 2), adv) > size)
			break;
		if (bit == 0)
			dst_sa = sa;
		else if (bit == 1)
			gw_sa = sa;
		else if (bit == 2)
			mask_sa = sa;
		else if (bit == 4)
			ifp_sa = sa;
		if (off + adv > size)
			break;
		off += adv;
	}

	if (!dst_sa || dst_sa[0] < 2)
		return -EINVAL;

	if (rtm_index)
		ifindex = rtm_index;
	if (gw_sa && gw_sa[0] >= 8 && gw_sa[1] == DARWIN_AF_LINK) {
		u16 sdl_idx = *(const u16 *)(gw_sa + 2);
		u8 nlen = gw_sa[5];

		if (sdl_idx) {
			ifindex = sdl_idx;
		} else if (nlen && (size_t)8 + nlen <= gw_sa[0]) {
			char raw[IFNAMSIZ] = {};

			memcpy(raw, gw_sa + 8, min_t(size_t, nlen, IFNAMSIZ - 1));
			dev = netif_lookup_darwin(net, raw);
			if (!dev)
				return -ENODEV;
		}
	}
	if (!dev && !ifindex && ifp_sa && ifp_sa[0] >= 8 && ifp_sa[1] == DARWIN_AF_LINK) {
		u16 sdl_idx = *(const u16 *)(ifp_sa + 2);
		u8 nlen = ifp_sa[5];

		if (sdl_idx) {
			ifindex = sdl_idx;
		} else if (nlen && (size_t)8 + nlen <= ifp_sa[0]) {
			char raw[IFNAMSIZ] = {};

			memcpy(raw, ifp_sa + 8, min_t(size_t, nlen, IFNAMSIZ - 1));
			dev = netif_lookup_darwin(net, raw);
			if (!dev)
				return -ENODEV;
		}
	}
	if (dev) {
		ifindex = dev->ifindex;
		dev_put(dev);
	}

	if (dst_sa[1] == DARWIN_AF_INET) {
#if IS_ENABLED(CONFIG_INET)
		struct rtentry rt = {};
		struct sockaddr_in *sin;
		__be32 dst_ip = 0, gw_ip = 0, mask_ip = htonl(0xffffffffU);

		if (dst_sa[0] >= 8)
			memcpy(&dst_ip, dst_sa + 4, 4);
		if (gw_sa && gw_sa[1] == DARWIN_AF_INET && gw_sa[0] >= 8)
			memcpy(&gw_ip, gw_sa + 4, 4);
		if (!(rtm_flags & 0x4 /* RTF_HOST */) && mask_sa) {
			u8 mlen = mask_sa[0];

			mask_ip = 0;
			if (mlen > 4)
				memcpy(&mask_ip, mask_sa + 4,
				       min_t(size_t, mlen - 4, 4));
		}

		sin = (struct sockaddr_in *)&rt.rt_dst;
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = dst_ip & mask_ip;

		sin = (struct sockaddr_in *)&rt.rt_genmask;
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = mask_ip;

		rt.rt_flags = RTF_UP;
		if ((rtm_flags & 0x4 /* RTF_HOST */) || mask_ip == htonl(0xffffffffU))
			rt.rt_flags |= RTF_HOST;
		if ((rtm_flags & 0x2 /* RTF_GATEWAY */) && gw_ip) {
			sin = (struct sockaddr_in *)&rt.rt_gateway;
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = gw_ip;
			rt.rt_flags |= RTF_GATEWAY;
		}

		if (rtm_type == 0x03 /* RTM_CHANGE */)
			(void)ip_rt_ioctl_ifindex(net, SIOCDELRT, &rt, ifindex);
		err = ip_rt_ioctl_ifindex(net,
					  rtm_type == 0x02 ? SIOCDELRT : SIOCADDRT,
					  &rt, ifindex);
		if (err == -EEXIST && rtm_type == 0x03)
			err = 0;
		return err;
#else
		return -EAFNOSUPPORT;
#endif
	}

	if (dst_sa[1] == DARWIN_AF_INET6) {
#if IS_ENABLED(CONFIG_IPV6)
		struct in6_rtmsg rt6 = {};

		if (dst_sa[0] < 24)
			return -EINVAL;
		memcpy(&rt6.rtmsg_dst, dst_sa + 8, 16);
		if (ipv6_addr_type(&rt6.rtmsg_dst) & IPV6_ADDR_LINKLOCAL)
			rt6.rtmsg_dst.s6_addr16[1] = 0;

		if (rtm_flags & 0x4 /* RTF_HOST */) {
			rt6.rtmsg_dst_len = 128;
		} else if (mask_sa && mask_sa[0] > 8) {
			struct in6_addr m6 = {};

			memcpy(&m6, mask_sa + 8,
			       min_t(size_t, mask_sa[0] - 8, 16));
			rt6.rtmsg_dst_len = ipv6_mask_to_plen(&m6);
		} else if (!mask_sa) {
			rt6.rtmsg_dst_len = 128;
		}

		rt6.rtmsg_flags = RTF_UP;
		if (rt6.rtmsg_dst_len == 128)
			rt6.rtmsg_flags |= RTF_HOST;
		if ((rtm_flags & 0x2 /* RTF_GATEWAY */) &&
		    gw_sa && gw_sa[1] == DARWIN_AF_INET6 && gw_sa[0] >= 24) {
			memcpy(&rt6.rtmsg_gateway, gw_sa + 8, 16);
			if (ipv6_addr_type(&rt6.rtmsg_gateway) & IPV6_ADDR_LINKLOCAL)
				rt6.rtmsg_gateway.s6_addr16[1] = 0;
			if (!ipv6_addr_any(&rt6.rtmsg_gateway))
				rt6.rtmsg_flags |= RTF_GATEWAY;
		}
		rt6.rtmsg_ifindex = ifindex;
		rt6.rtmsg_metric = 256;

		if (rtm_type == 0x03 /* RTM_CHANGE */)
			(void)ipv6_route_ioctl(net, SIOCDELRT, &rt6);
		err = ipv6_route_ioctl(net,
				       rtm_type == 0x02 ? SIOCDELRT : SIOCADDRT,
				       &rt6);
		if (err == -EEXIST && rtm_type == 0x03)
			err = 0;
		return err;
#else
		return -EAFNOSUPPORT;
#endif
	}

	return 0;
}

static int macho_route_sendmsg(struct socket *sock, struct msghdr *msg, size_t size)
{
	struct sock *sk = sock->sk;
	u8 req[512];
	u8 reply[512];
	ssize_t rlen;

	if (size < 4 || size > sizeof(req))
		return -EINVAL;
	if (!copy_from_iter_full(req, size, &msg->msg_iter))
		return -EFAULT;

	if (req[3] == 0x04 /* RTM_GET */) {
		rlen = macho_route_lookup_msg(sock_net(sk), req, size,
					      reply, sizeof(reply));
		if (rlen < 0)
			return rlen;
		if (!(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN))
			kctl_enqueue_reply(sk, reply, rlen);
		return size;
	}

	if (req[3] == 0x01 || req[3] == 0x02 || req[3] == 0x03 || req[3] == 0x05 /* RTM_LOCK */) {
		int err;

		if (!ns_capable(sock_net(sk)->user_ns, CAP_NET_ADMIN))
			return -EPERM;
		if (req[3] == 0x05 /* RTM_LOCK */) {
			rlen = macho_route_lookup_msg(sock_net(sk), req, size,
						      reply, sizeof(reply));
			if (rlen < 0)
				return rlen;
			if (size >= 20) {
				*(u32 *)(req + 8) |= 0x40; /* RTF_DONE */
				*(s32 *)(req + 16) = task_tgid_vnr(current);
				if (!(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN))
					kctl_enqueue_reply(sk, req, size);
			}
			return size;
		}
		err = macho_route_modify(sock_net(sk), req[3], req, size);
		if (err < 0)
			return err;
		if (size >= 20) {
			*(u32 *)(req + 8) |= 0x40; /* RTF_DONE */
			*(s32 *)(req + 16) = task_tgid_vnr(current);
			if (!(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN))
				kctl_enqueue_reply(sk, req, size);
		}
		return size;
	}
	return -EOPNOTSUPP;
}

static const struct proto_ops macho_route_ops = {
	.family = AF_UNSPEC,
	.owner = THIS_MODULE,
	.release = macho_route_release,
	.bind = sock_no_bind,
	.connect = sock_no_connect,
	.socketpair = sock_no_socketpair,
	.accept = sock_no_accept,
	.getname = sock_no_getname,
	.poll = datagram_poll,
	.ioctl = macho_sk_queue_ioctl,
	.listen = sock_no_listen,
	.shutdown = macho_route_shutdown,
	.sendmsg = macho_route_sendmsg,
	.recvmsg = macho_kctl_recvmsg,
	.mmap = sock_no_mmap,
};

static struct proto macho_route_proto = {
	.name = "MACHO_ROUTE",
	.owner = THIS_MODULE,
	.obj_size = sizeof(struct macho_route_sock),
};

static long create_custom_macho_socket(struct net *net, int sock_type, int protocol,
				       struct proto *prot, const struct proto_ops *ops,
				       struct sock **out_sk)
{
	struct socket *sock;
	struct file *file;
	struct sock *sk;
	int fd, ret;

	ret = security_socket_create(AF_UNSPEC, sock_type, protocol, 0);
	if (ret)
		return ret;
	sock = sock_alloc();
	if (!sock)
		return -ENOMEM;
	sock->type = sock_type;

	sk = sk_alloc(net, AF_UNSPEC, GFP_KERNEL, prot, 0);
	if (!sk) {
		sock_release(sock);
		return -ENOMEM;
	}
	sock->ops = ops;
	sock_init_data(sock, sk);
	sk->sk_protocol = protocol;
	if (prot == &macho_kctl_proto) {
		struct macho_kctl_sock *ksk = macho_kctl_sk(sk);

		INIT_LIST_HEAD(&ksk->agents);
		INIT_LIST_HEAD(&ksk->nstat_srcs);
	} else if (prot == &macho_route_proto) {
		INIT_LIST_HEAD(&macho_route_sk(sk)->subscriber);
	}

	ret = security_socket_post_create(sock, AF_UNSPEC, sock_type, protocol, 0);
	if (ret) {
		sock_release(sock);
		return ret;
	}
	fd = get_unused_fd_flags(0);
	if (fd < 0) {
		sock_release(sock);
		return fd;
	}
	file = sock_alloc_file(sock, 0, NULL);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	if (out_sk)
		*out_sk = sk;
	fd_install(fd, file);
	return fd;
}

long macho_special_socket(int darwin_domain, int type, int protocol)
{
	struct net *net = current->nsproxy->net_ns;
	struct sock *sk = NULL;
	long fd;
	int err;

	if (macho_socket_family(darwin_domain) >= 0)
		return -EINVAL;
	err = macho_sandbox_check_darwin_socket_create(darwin_domain, type,
						       protocol);
	if (err)
		return err;

	if (darwin_domain == DARWIN_AF_SYSTEM) {
		if (!protocol) {
			if (type == SOCK_RAW)
				return macho_kevent_socket(0);
			if (type == SOCK_DGRAM || type == SOCK_STREAM)
				return create_custom_macho_socket(net, type,
								  DARWIN_SYSPROTO_CONTROL,
								  &macho_kctl_proto,
								  &macho_kctl_ops, NULL);
			return -ESOCKTNOSUPPORT;
		}
		if (protocol == DARWIN_SYSPROTO_EVENT) {
			if (type != SOCK_RAW)
				return -EPROTOTYPE;
			return macho_kevent_socket(0);
		}
		if (protocol == DARWIN_SYSPROTO_CONTROL) {
			if (type != SOCK_DGRAM && type != SOCK_STREAM)
				return -EPROTOTYPE;
			return create_custom_macho_socket(net, type, protocol,
							  &macho_kctl_proto,
							  &macho_kctl_ops, NULL);
		}
		return -EPROTONOSUPPORT;
	}

	if (darwin_domain == DARWIN_AF_ROUTE) {
		if (type != SOCK_RAW)
			return -ESOCKTNOSUPPORT;
		if (!macho_route_ready)
			return -EAFNOSUPPORT;
		fd = create_custom_macho_socket(net, SOCK_RAW, protocol,
						&macho_route_proto,
						&macho_route_ops, &sk);
		if (fd >= 0 && sk) {
			struct macho_route_sock *rsk = macho_route_sk(sk);

			rsk->af_filter = protocol;
			spin_lock_bh(&macho_route_lock);
			list_add(&rsk->subscriber,
				 &macho_route_pernet(net)->subscribers);
			spin_unlock_bh(&macho_route_lock);
		}
		return fd;
	}

	return -EAFNOSUPPORT;
}

static int __net_init macho_route_net_init(struct net *net)
{
	struct macho_route_net *rnet = macho_route_pernet(net);

	INIT_LIST_HEAD(&rnet->subscribers);
	return 0;
}

static struct pernet_operations macho_route_pernet_ops = {
	.init = macho_route_net_init,
	.id = &macho_route_net_id,
	.size = sizeof(struct macho_route_net),
};

static int __init macho_netif_init(void)
{
	int ret;

	ret = register_pernet_subsys(&macho_route_pernet_ops);
	if (ret)
		return ret;
	ret = register_netdevice_notifier(&macho_route_dev_nb);
	if (ret) {
		unregister_pernet_subsys(&macho_route_pernet_ops);
		return ret;
	}
#if IS_ENABLED(CONFIG_INET)
	ret = register_inetaddr_notifier(&macho_route_inet_nb);
	if (ret) {
		unregister_netdevice_notifier(&macho_route_dev_nb);
		unregister_pernet_subsys(&macho_route_pernet_ops);
		return ret;
	}
#endif
	macho_route_ready = true;
	return 0;
}
late_initcall(macho_netif_init);
