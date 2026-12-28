// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin Network Extension Control Policy (NECP) compatibility subsystem
 * backed by live Linux net_device state, FIB route lookups, and HMAC-SHA256
 * resolver answer signing for Network.framework, CFNetwork, and mDNSResponder.
 */
#include <crypto/sha2.h>
#include <crypto/utils.h>
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/if_arp.h>
#include <linux/inet.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/macho_ipc.h>
#include <linux/macho_net.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/nsproxy.h>
#include <linux/once.h>
#include <linux/poll.h>
#include <linux/random.h>
#include <linux/rtnetlink.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>
#include <linux/wait.h>
#include <net/addrconf.h>
#include <net/flow.h>
#include <net/ip_fib.h>
#include <net/ip6_route.h>
#include <net/net_namespace.h>
#include <net/route.h>

#define NECP_OPEN_FLAG_MASK			0x07

#define NECP_CLIENT_ACTION_ADD				1
#define NECP_CLIENT_ACTION_REMOVE			2
#define NECP_CLIENT_ACTION_COPY_PARAMETERS		3
#define NECP_CLIENT_ACTION_COPY_RESULT			4
#define NECP_CLIENT_ACTION_COPY_LIST			5
#define NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE	6
#define NECP_CLIENT_ACTION_AGENT			7
#define NECP_CLIENT_ACTION_COPY_AGENT			8
#define NECP_CLIENT_ACTION_COPY_INTERFACE		9
#define NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS	11
#define NECP_CLIENT_ACTION_AGENT_USE			12
#define NECP_CLIENT_ACTION_MAP_SYSCTLS			13
#define NECP_CLIENT_ACTION_UPDATE_CACHE			14
#define NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE		15
#define NECP_CLIENT_ACTION_COPY_UPDATED_RESULT		16
#define NECP_CLIENT_ACTION_ADD_FLOW			17
#define NECP_CLIENT_ACTION_REMOVE_FLOW			18
#define NECP_CLIENT_ACTION_CLAIM			19
#define NECP_CLIENT_ACTION_SIGN				20
#define NECP_CLIENT_ACTION_GET_INTERFACE_ADDRESS	21
#define NECP_CLIENT_ACTION_ACQUIRE_AGENT_TOKEN		22
#define NECP_CLIENT_ACTION_VALIDATE			23
#define NECP_CLIENT_ACTION_GET_SIGNED_CLIENT_ID		24
#define NECP_CLIENT_ACTION_SET_SIGNED_CLIENT_ID		25
#define NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL	26
#define NECP_CLIENT_ACTION_GET_FLOW_STATISTICS		27

#define NECP_PARAM_BOUND_INTERFACE	9
#define NECP_PARAM_IP_PROTOCOL		11
#define NECP_PARAM_LOCAL_ADDRESS	12
#define NECP_PARAM_REMOTE_ADDRESS	13
#define NECP_PARAM_PROHIBIT_INTERFACE	100
#define NECP_PARAM_PROHIBIT_IF_TYPE	101
#define NECP_PARAM_REQUIRE_IF_TYPE	111
#define NECP_PARAM_REMOTE_ENDPOINT	201
#define NECP_PARAM_RESOLVER_TAG		203
#define NECP_PARAM_FLAGS		250

#define NECP_PARAM_FLAG_MULTIPATH	0x0001U
#define NECP_PARAM_FLAG_BROWSE		0x0002U
#define NECP_PARAM_FLAG_LISTENER	0x0008U
#define NECP_PARAM_FLAG_INBOUND		0x4000U

#define NECP_RESULT_CLIENT_ID		1
#define NECP_RESULT_POLICY_RESULT	2
#define NECP_RESULT_INTERFACE_INDEX	5
#define NECP_RESULT_FLAGS		7
#define NECP_RESULT_INTERFACE		8
#define NECP_RESULT_INTERFACE_OPTION	9
#define NECP_RESULT_EFFECTIVE_MTU	10
#define NECP_RESULT_FLOW		11
#define NECP_RESULT_FLOW_ID		16
#define NECP_RESULT_GATEWAY		212
#define NECP_RESULT_LINK_QUALITY	218

#define NECP_RFLAG_IS_LOCAL		0x000001U
#define NECP_RFLAG_IS_DIRECT		0x000002U
#define NECP_RFLAG_HAS_IPV4		0x000004U
#define NECP_RFLAG_HAS_IPV6		0x000008U
#define NECP_RFLAG_SATISFIED		0x000020U
#define NECP_RFLAG_FLOW_ASSIGNED	0x000040U
#define NECP_RFLAG_FLOW_VIABLE		0x000080U
#define NECP_RFLAG_ALLOW_QOS_MARKING	0x001000U
#define NECP_RFLAG_GLOBAL_INTERNET	0x100000U

#define NECP_IF_FLAG_HAS_NETMASK	0x0080U
#define NECP_IF_FLAG_HAS_BROADCAST	0x0100U
#define NECP_IF_FLAG_SUPPORTS_MULTICAST	0x0200U
#define NECP_IF_FLAG_HAS_DNS		0x0400U
#define NECP_IF_FLAG_IPV4_ROUTABLE	0x1000U
#define NECP_IF_FLAG_IPV6_ROUTABLE	0x2000U

struct necp_tlv_hdr {
	u8 type;
	u32 length;
} __packed;

static_assert(sizeof(struct necp_tlv_hdr) == 5);

struct necp_res_iface {
	u32 generation;
	u32 index;
};

static_assert(sizeof(struct necp_res_iface) == 8);

struct necp_iface_opt {
	u32 interface_index;
	u32 interface_generation;
	u8 nexus_agent[16];
};

static_assert(sizeof(struct necp_iface_opt) == 24);

struct necp_if_sig {
	u8 signature[20];
	u8 signature_len;
};

struct darwin_necp_interface_details {
	char name[24]; /* IFXNAMSIZ == IFNAMSIZ + 8 */
	u32 index;
	u32 generation;
	u32 functional_type;
	u32 delegate_index;
	u32 flags;
	u32 mtu;
	struct necp_if_sig ipv4_signature;
	struct necp_if_sig ipv6_signature;
	u32 ipv4_netmask;
	u32 ipv4_broadcast;
	u32 tso_max_segment_size_v4;
	u32 tso_max_segment_size_v6;
	u32 hwcsum_flags;
	u8 radio_type;
	u8 radio_channel;
	u8 l4s_mode;
};

static_assert(sizeof(struct darwin_necp_interface_details) == 116);

struct darwin_necp_stat_counts {
	u64 rxpackets;
	u64 rxbytes;
	u64 txpackets;
	u64 txbytes;
	u32 rxduplicatebytes;
	u32 rxoutoforderbytes;
	u32 txretransmit;
	u32 connectattempts;
	u32 connectsuccesses;
	u32 min_rtt;
	u32 avg_rtt;
	u32 var_rtt;
	u32 route_flags;
	u32 pad;
};

static_assert(sizeof(struct darwin_necp_stat_counts) == 72);

struct darwin_necp_aggregate_result {
	u32 routing_result;
	u32 routing_result_parameter;
	u32 filter_control_unit;
	u32 flow_divert_aggregate_unit;
	u32 routed_interface_index;
	u32 policy_id;
	u32 skip_policy_id;
	u8 netagents[16][16];
	u32 netagent_use_flags[16];
	u8 remove_netagent_types[4][64];
	u8 nat64_prefixes[4][20];
	u8 mss_recommended;
	u8 pad[3];
};

static_assert(sizeof(struct darwin_necp_aggregate_result) == 688);

struct darwin_necp_flow_stats_req {
	u32 stats_type;
	u32 stats_version;
	u32 stats_size;
	u32 pad;
	u64 stats_addr;
};

static_assert(sizeof(struct darwin_necp_flow_stats_req) == 24);

struct darwin_necp_add_flow_hdr {
	u8 agent_uuid[16];
	u8 registration_id[16];
	u16 flags;
	u16 stats_request_count;
} __packed;

static_assert(sizeof(struct darwin_necp_add_flow_hdr) == 36);

/* Exact XNU SKMEM_SYSCTL_VERSION 3 layout from bsd/skywalk/os_sysctls_private.h */
#define DARWIN_SKMEM_SYSCTL_TCP_LIST \
	X(s32, bg_target_qdelay, 40) \
	X(s32, bg_allowed_increase, 8) \
	X(s32, bg_tether_shift, 1) \
	X(u32, bg_ss_fltsz, 2) \
	X(s32, use_newreno, 0) \
	X(s32, cubic_tcp_friendliness, 0) \
	X(s32, cubic_fast_convergence, 0) \
	X(s32, cubic_use_minrtt, 0) \
	X(s32, delayed_ack, 3) \
	X(s32, recvbg, 0) \
	X(s32, drop_synfin, 1) \
	X(s32, slowlink_wsize, 8192) \
	X(s32, maxseg_unacked, 8) \
	X(s32, rfc3465, 1) \
	X(s32, rfc3465_lim2, 1) \
	X(s32, recv_allowed_iaj, 5) \
	X(u32, doautorcvbuf, 1) \
	X(u32, autorcvbufmax, 2 * 1024 * 1024) \
	X(s32, rcvsspktcnt, 512) \
	X(s32, path_mtu_discovery, 1) \
	X(s32, local_slowstart_flightsize, 8) \
	X(u32, ecn_setup_percentage, 50) \
	X(s32, ecn, 1) \
	X(s32, packetchain, 50) \
	X(s32, socket_unlocked_on_output, 1) \
	X(s32, min_iaj_win, 16) \
	X(s32, acc_iaj_react_limit, 200) \
	X(u32, autosndbufinc, 8 * 1024) \
	X(u32, autosndbufmax, 2 * 1024 * 1024) \
	X(u32, rtt_recvbg, 1) \
	X(u32, recv_throttle_minwin, 16 * 1024) \
	X(s32, enable_tlp, 1) \
	X(s32, sack, 1) \
	X(s32, sack_maxholes, 128) \
	X(s32, sack_globalmaxholes, 65536) \
	X(s32, mssdflt, 512) \
	X(s32, v6mssdflt, 1024) \
	X(s32, fastopen_backlog, 10) \
	X(s32, fastopen, 3) \
	X(s32, minmss, 216) \
	X(s32, icmp_may_rst, 1) \
	X(s32, rtt_min, 100) \
	X(s32, rexmt_slop, 200) \
	X(s32, randomize_ports, 0) \
	X(s32, win_scale_factor, 3) \
	X(s32, keepinit, 75 * 1000) \
	X(s32, keepidle, 120 * 60 * 1000) \
	X(s32, keepintvl, 75 * 1000) \
	X(s32, keepcnt, 8) \
	X(s32, msl, 15 * 1000) \
	X(u32, max_persist_timeout, 0) \
	X(s32, always_keepalive, 0) \
	X(u32, timer_fastmode_idlemax, 10) \
	X(s32, broken_peer_syn_rexmit_thres, 10) \
	X(s32, pmtud_blackhole_detection, 1) \
	X(u32, pmtud_blackhole_mss, 1200) \
	X(s32, sendspace, 128 * 1024) \
	X(s32, recvspace, 128 * 1024) \
	X(u32, microuptime_init, 0) \
	X(u32, now_init, 0) \
	X(u32, challengeack_limit, 10) \
	X(s32, init_rtt_from_cache, 1) \
	X(u32, autotunereorder, 1) \
	X(u32, do_ack_compression, 1) \
	X(u32, ack_compression_rate, 5) \
	X(s32, cubic_minor_fixes, 1) \
	X(s32, cubic_rfc_compliant, 1) \
	X(s32, randomize_timestamps, 1) \
	X(u32, ledbat_plus_plus, 1) \
	X(u32, use_ledbat, 0) \
	X(u32, rledbat, 1) \
	X(u32, use_min_curr_rtt, 1) \
	X(u32, fin_timeout, 30) \
	X(u32, accurate_ecn, 0) \
	X(s32, tso, 1) \
	X(s32, awdl_rtobase, 100) \
	X(s32, rack, 1) \
	X(s32, l4s, 0) \
	X(s32, link_heuristics_flags, 0) \
	X(s32, link_heuristics_rto_min, 0) \
	X(s32, rst_rlc_enable, 1) \
	X(u32, rst_rlc_bucket_ms, 100) \
	X(s32, rst_rlc_use_ts, 1) \
	X(s32, rst_rlc_verbose, 0) \
	X(s32, use_rto_deadline, 0) \
	X(s32, rto_deadline_sojourn_factor, 75) \
	X(s32, allow_syn_prio, 0)

struct darwin_skmem_sysctl {
	u32 version;
	struct {
#define X(type, field, defval) type field;
		DARWIN_SKMEM_SYSCTL_TCP_LIST
#undef X
	} tcp;
	struct {
		struct {
			u32 throttle_best_effort;
		} ipc;
	} kern;
};

static const struct darwin_skmem_sysctl default_skmem_sysctl = {
	.version = 3,
	.tcp = {
#define X(type, field, defval) .field = (defval),
		DARWIN_SKMEM_SYSCTL_TCP_LIST
#undef X
	},
};

#define NECP_STATS_ARENA_SIZE		SZ_64K
#define NECP_STATS_GRANULE		64U
#define NECP_STATS_ARENA_SLOTS		(NECP_STATS_ARENA_SIZE / NECP_STATS_GRANULE)
#define NECP_MAX_FLOW_STATS_SLOTS	9U

struct macho_necp_stats_arena {
	struct list_head node;
	unsigned long uaddr;
	DECLARE_BITMAP(used, NECP_STATS_ARENA_SLOTS);
	DECLARE_BITMAP(recycled, NECP_STATS_ARENA_SLOTS);
};

struct macho_necp_stats_slot {
	struct macho_necp_stats_arena *arena;
	u16 bit;
	u16 nslots;
	unsigned long uaddr;
};

struct necp_gen_stamp {
	bool valid;
	int v4_addr_gen;
	int v4_rt_gen;
	int v6_addr_gen;
	int v6_rt_gen;
	u64 netif_gen;
};

struct macho_necp_flow {
	struct list_head node;
	u8 flow_id[16];
	u32 ifindex;
	u32 flags;
	bool result_read;
	u8 stats_slot_count;
	struct macho_necp_stats_slot stats_slots[NECP_MAX_FLOW_STATS_SLOTS];
	struct macho_necp_stats_slot nexus_slot;
};

struct macho_necp_client {
	struct list_head node;
	u8 client_id[16];
	u8 *params;
	size_t params_len;
	u8 result[512];
	size_t result_len;
	u32 routed_ifindex;
	u32 result_flags;
	bool result_read;
	struct necp_gen_stamp eval_stamp;
	struct macho_necp_stats_slot nexus_slot;
	struct list_head flows;
};

struct macho_necp_fd {
	struct list_head global_node;
	struct mutex lock;
	wait_queue_head_t wq;
	struct net *net;
	int open_flags;
	bool dirty;
	unsigned long sysctl_uaddr;
	struct list_head stats_arenas;
	struct list_head clients;
};

static DEFINE_MUTEX(macho_necp_list_lock);
static LIST_HEAD(macho_necp_fds);
static atomic_t macho_necp_policy_seq = ATOMIC_INIT(10);
static atomic64_t macho_necp_netif_gen = ATOMIC64_INIT(1);
static u8 macho_necp_hmac_secret[32];

static void necp_compute_hmac(const u8 client_id[16], u32 sign_type,
			      const u8 *data, size_t data_len, u8 out_tag[32])
{
	struct hmac_sha256_ctx ctx;

	get_random_once(macho_necp_hmac_secret, sizeof(macho_necp_hmac_secret));
	hmac_sha256_init_usingrawkey(&ctx, macho_necp_hmac_secret,
				     sizeof(macho_necp_hmac_secret));
	hmac_sha256_update(&ctx, client_id, 16);
	hmac_sha256_update(&ctx, (const u8 *)&sign_type, sizeof(sign_type));
	if (data && data_len)
		hmac_sha256_update(&ctx, data, data_len);
	hmac_sha256_final(&ctx, out_tag);
}

static size_t necp_tlv_append(u8 *buf, size_t cap, size_t off,
			      u8 type, const void *val, u32 len)
{
	struct necp_tlv_hdr hdr = { .type = type, .length = len };

	if (off + sizeof(hdr) + len > cap)
		return off;
	memcpy(buf + off, &hdr, sizeof(hdr));
	if (len && val)
		memcpy(buf + off + sizeof(hdr), val, len);
	return off + sizeof(hdr) + len;
}

static u32 necp_dev_functional_type(const struct net_device *dev)
{
	if (dev->type == ARPHRD_LOOPBACK)
		return 1; /* IFRTYPE_FUNCTIONAL_LOOPBACK */
	if (macho_netdev_is_wifi(dev))
		return 3; /* IFRTYPE_FUNCTIONAL_WIFI_INFRA */
	return 2; /* IFRTYPE_FUNCTIONAL_WIRED */
}

static bool necp_dev_has_v4(struct net_device *dev, __be32 *mask_out, __be32 *brd_out)
{
#if IS_ENABLED(CONFIG_INET)
	const struct in_device *in_dev;
	const struct in_ifaddr *ifa;
	bool has = false;

	rcu_read_lock();
	in_dev = __in_dev_get_rcu(dev);
	if (in_dev) {
		in_dev_for_each_ifa_rcu(ifa, in_dev) {
			has = true;
			if (mask_out)
				*mask_out = ifa->ifa_mask;
			if (brd_out)
				*brd_out = macho_ipv4_broadcast(ifa);
			break;
		}
	}
	rcu_read_unlock();
	return has;
#else
	return false;
#endif
}

static bool necp_dev_has_v6(struct net_device *dev)
{
#if IS_ENABLED(CONFIG_IPV6)
	struct inet6_dev *idev;
	const struct inet6_ifaddr *ifa;
	bool has = false;

	rcu_read_lock();
	idev = __in6_dev_get(dev);
	if (idev) {
		read_lock_bh(&idev->lock);
		list_for_each_entry(ifa, &idev->addr_list, if_list) {
			if (!(READ_ONCE(ifa->flags) & (IFA_F_TENTATIVE | IFA_F_DADFAILED))) {
				has = true;
				break;
			}
		}
		read_unlock_bh(&idev->lock);
	}
	rcu_read_unlock();
	return has;
#else
	return false;
#endif
}

struct necp_parsed_params {
	int bound_ifindex;
	u8 require_if_type;
	u8 prohibit_if_type;
	char prohibit_ifname[IFNAMSIZ];
	u32 client_flags;
	u8 remote_af;
	__be32 remote_v4;
	struct in6_addr remote_v6;
	u32 remote_v6_scope;
};

static void necp_parse_params(struct net *net, const u8 *buf, size_t len,
			      struct necp_parsed_params *out)
{
	size_t off = 0;

	memset(out, 0, sizeof(*out));
	while (off + sizeof(struct necp_tlv_hdr) <= len) {
		struct necp_tlv_hdr hdr;
		const u8 *val;

		memcpy(&hdr, buf + off, sizeof(hdr));
		off += sizeof(hdr);
		if (hdr.length > len - off)
			break;
		val = buf + off;
		off += hdr.length;

		switch (hdr.type) {
		case NECP_PARAM_BOUND_INTERFACE:
			if (hdr.length > 0) {
				char ifname[IFNAMSIZ] = {};
				struct net_device *dev;

				memcpy(ifname, val, min_t(size_t, hdr.length, IFNAMSIZ - 1));
				if (!strcmp(ifname, "lo0"))
					strscpy(ifname, "lo");
				rcu_read_lock();
				dev = dev_get_by_name_rcu(net, ifname);
				if (dev)
					out->bound_ifindex = dev->ifindex;
				rcu_read_unlock();
			}
			break;
		case NECP_PARAM_PROHIBIT_INTERFACE:
			if (hdr.length > 0) {
				memcpy(out->prohibit_ifname, val,
				       min_t(size_t, hdr.length, IFNAMSIZ - 1));
				if (!strcmp(out->prohibit_ifname, "lo0"))
					strscpy(out->prohibit_ifname, "lo");
			}
			break;
		case NECP_PARAM_PROHIBIT_IF_TYPE:
			if (hdr.length >= 1)
				out->prohibit_if_type = val[0];
			break;
		case NECP_PARAM_REQUIRE_IF_TYPE:
			if (hdr.length >= 1)
				out->require_if_type = val[0];
			break;
		case NECP_PARAM_FLAGS:
			if (hdr.length >= sizeof(u32))
				memcpy(&out->client_flags, val, sizeof(u32));
			break;
		case NECP_PARAM_REMOTE_ADDRESS:
			if (hdr.length >= 9 && val[2] == DARWIN_AF_INET) {
				out->remote_af = DARWIN_AF_INET;
				memcpy(&out->remote_v4, val + 5, 4);
			} else if (hdr.length >= 29 && val[2] == DARWIN_AF_INET6) {
				out->remote_af = DARWIN_AF_INET6;
				memcpy(&out->remote_v6, val + 9, 16);
				memcpy(&out->remote_v6_scope, val + 25, 4);
			}
			break;
		case NECP_PARAM_REMOTE_ENDPOINT:
			if (!out->remote_af && hdr.length >= 8 && val[1] == DARWIN_AF_INET) {
				out->remote_af = DARWIN_AF_INET;
				memcpy(&out->remote_v4, val + 4, 4);
			} else if (!out->remote_af && hdr.length >= 28 &&
				   val[1] == DARWIN_AF_INET6) {
				out->remote_af = DARWIN_AF_INET6;
				memcpy(&out->remote_v6, val + 8, 16);
				memcpy(&out->remote_v6_scope, val + 24, 4);
			} else if (!out->remote_af && hdr.length > 8 && val[1] == 0) {
				char host[64] = {};
				size_t hlen = min_t(size_t, hdr.length - 8, sizeof(host) - 1);
				__be32 v4 = 0;

				memcpy(host, val + 8, hlen);
				if (in4_pton(host, -1, (u8 *)&v4, '\0', NULL)) {
					out->remote_af = DARWIN_AF_INET;
					out->remote_v4 = v4;
				}
			}
			break;
		}
	}
}

static bool necp_dev_allowed(const struct net_device *dev,
			     const struct necp_parsed_params *p)
{
	u32 ftype = necp_dev_functional_type(dev);

	if (p->bound_ifindex && dev->ifindex != p->bound_ifindex)
		return false;
	if (p->require_if_type && ftype != p->require_if_type)
		return false;
	if (p->prohibit_if_type && ftype == p->prohibit_if_type)
		return false;
	if (p->prohibit_ifname[0] && !strcmp(dev->name, p->prohibit_ifname))
		return false;
	return true;
}

static void necp_evaluate_params(struct net *net, const u8 *params, size_t params_len,
				 const u8 client_id[16], u8 *out_tlvs, size_t out_cap,
				 size_t *out_len, u32 *out_ifindex, u32 *out_flags)
{
	struct necp_parsed_params p;
	struct net_device *chosen = NULL;
	u32 flags = NECP_RFLAG_ALLOW_QOS_MARKING;
	u32 policy_pass = 1;
	u32 mtu = 1500;
	u8 gw_ep[28] = {};
	bool has_gw = false, is_local = false, is_direct = false;
	bool has_v4 = false, has_v6 = false, global_net = false;
	u32 ifindex = 0;
	size_t off = 0;

	necp_parse_params(net, params, params_len, &p);

#if IS_ENABLED(CONFIG_INET)
	if (p.remote_af == DARWIN_AF_INET && p.remote_v4) {
		struct flowi4 fl4 = {
			.flowi4_oif = p.bound_ifindex,
			.daddr = p.remote_v4,
		};
		struct fib_result res = {};

		rcu_read_lock();
		if (!fib_lookup(net, &fl4, &res, 0) && res.nhc && res.nhc->nhc_dev &&
		    necp_dev_allowed(res.nhc->nhc_dev, &p)) {
			chosen = res.nhc->nhc_dev;
			dev_hold(chosen);
			is_local = res.type == RTN_LOCAL || (chosen->flags & IFF_LOOPBACK);
			if (res.nhc->nhc_gw_family == AF_INET && res.nhc->nhc_gw.ipv4) {
				has_gw = true;
				gw_ep[0] = 16;
				gw_ep[1] = DARWIN_AF_INET;
				memcpy(gw_ep + 4, &res.nhc->nhc_gw.ipv4, 4);
				if (res.prefixlen == 0)
					global_net = true;
			} else {
				is_direct = true;
			}
		}
		rcu_read_unlock();
	}
#endif

#if IS_ENABLED(CONFIG_IPV6)
	if (!chosen && p.remote_af == DARWIN_AF_INET6 && !ipv6_addr_any(&p.remote_v6)) {
		struct flowi6 fl6 = {
			.flowi6_oif = p.bound_ifindex ? p.bound_ifindex : (int)p.remote_v6_scope,
			.daddr = p.remote_v6,
		};
		struct dst_entry *dst6;

		if (fl6.daddr.s6_addr[0] == 0xfe && (fl6.daddr.s6_addr[1] & 0x80)) {
			if (!fl6.flowi6_oif && fl6.daddr.s6_addr16[1])
				fl6.flowi6_oif = ntohs(fl6.daddr.s6_addr16[1]);
			fl6.daddr.s6_addr16[1] = 0;
		}
		dst6 = ip6_route_output(net, NULL, &fl6);
		if (dst6 && !dst6->error && dst_dev(dst6) &&
		    necp_dev_allowed(dst_dev(dst6), &p)) {
			struct rt6_info *rt6 = dst_rt6_info(dst6);

			chosen = dst_dev(dst6);
			dev_hold(chosen);
			is_local = !!(chosen->flags & IFF_LOOPBACK);
			if (rt6->rt6i_flags & RTF_GATEWAY) {
				has_gw = true;
				gw_ep[0] = 28;
				gw_ep[1] = DARWIN_AF_INET6;
				memcpy(gw_ep + 8, &rt6->rt6i_gateway, 16);
				global_net = true;
			} else {
				is_direct = true;
			}
		}
		dst_release(dst6);
	}
#endif

	bool has_remote_addr = (p.remote_af == DARWIN_AF_INET && p.remote_v4) ||
			       (p.remote_af == DARWIN_AF_INET6 && !ipv6_addr_any(&p.remote_v6));

	if (!chosen && !has_remote_addr) {
#if IS_ENABLED(CONFIG_INET)
		struct flowi4 fl4 = {
			.flowi4_oif = p.bound_ifindex,
			.daddr = htonl(0x08080808U),
		};
		struct fib_result res = {};

		rcu_read_lock();
		if (!fib_lookup(net, &fl4, &res, 0) && res.nhc && res.nhc->nhc_dev &&
		    necp_dev_allowed(res.nhc->nhc_dev, &p)) {
			chosen = res.nhc->nhc_dev;
			dev_hold(chosen);
			if (res.nhc->nhc_gw_family == AF_INET && res.nhc->nhc_gw.ipv4) {
				has_gw = true;
				gw_ep[0] = 16;
				gw_ep[1] = DARWIN_AF_INET;
				memcpy(gw_ep + 4, &res.nhc->nhc_gw.ipv4, 4);
				global_net = true;
			}
		}
		rcu_read_unlock();
#endif
#if IS_ENABLED(CONFIG_IPV6)
		if (!chosen) {
			struct flowi6 fl6 = {
				.flowi6_oif = p.bound_ifindex,
			};
			struct dst_entry *dst6;

			fl6.daddr.s6_addr[0] = 0x20;
			dst6 = ip6_route_output(net, NULL, &fl6);
			if (dst6 && !dst6->error && dst_dev(dst6) &&
			    necp_dev_allowed(dst_dev(dst6), &p)) {
				struct rt6_info *rt6 = dst_rt6_info(dst6);

				chosen = dst_dev(dst6);
				dev_hold(chosen);
				if (rt6->rt6i_flags & RTF_GATEWAY) {
					has_gw = true;
					gw_ep[0] = 28;
					gw_ep[1] = DARWIN_AF_INET6;
					memcpy(gw_ep + 8, &rt6->rt6i_gateway, 16);
					global_net = true;
				}
			}
			dst_release(dst6);
		}
#endif
	}

	if (!chosen && (p.bound_ifindex ||
			(p.client_flags & (NECP_PARAM_FLAG_LISTENER |
					   NECP_PARAM_FLAG_BROWSE |
					   NECP_PARAM_FLAG_INBOUND)))) {
		struct net_device *dev;
		int pass;

		rcu_read_lock();
		for (pass = 0; pass < 2 && !chosen; pass++) {
			for_each_netdev_rcu(net, dev) {
				bool lo = !!(dev->flags & IFF_LOOPBACK);

				if ((pass == 0 && lo) || (pass == 1 && !lo))
					continue;
				if (!netif_running(dev) || (!lo && !netif_carrier_ok(dev)))
					continue;
				if (!necp_dev_allowed(dev, &p))
					continue;
				if (!necp_dev_has_v4(dev, NULL, NULL) && !necp_dev_has_v6(dev))
					continue;
				chosen = dev;
				dev_hold(chosen);
				is_local = lo;
				is_direct = !lo;
				break;
			}
		}
		rcu_read_unlock();
	}

	if (chosen) {
		ifindex = chosen->ifindex;
		mtu = READ_ONCE(chosen->mtu);
		has_v4 = necp_dev_has_v4(chosen, NULL, NULL);
		has_v6 = necp_dev_has_v6(chosen);
		dev_put(chosen);

		flags |= NECP_RFLAG_SATISFIED | NECP_RFLAG_FLOW_VIABLE;
		if (has_v4)
			flags |= NECP_RFLAG_HAS_IPV4;
		if (has_v6)
			flags |= NECP_RFLAG_HAS_IPV6;
		if (is_local)
			flags |= NECP_RFLAG_IS_LOCAL;
		if (is_direct)
			flags |= NECP_RFLAG_IS_DIRECT;
		if (global_net)
			flags |= NECP_RFLAG_GLOBAL_INTERNET;
	} else if (p.client_flags & (NECP_PARAM_FLAG_LISTENER | NECP_PARAM_FLAG_BROWSE)) {
		flags |= NECP_RFLAG_SATISFIED;
	}

	if (out_tlvs && out_cap) {
		s8 lqm = 100;

		off = necp_tlv_append(out_tlvs, out_cap, off,
				      NECP_RESULT_FLAGS, &flags, sizeof(flags));
		if (client_id)
			off = necp_tlv_append(out_tlvs, out_cap, off,
					      NECP_RESULT_CLIENT_ID, client_id, 16);
		off = necp_tlv_append(out_tlvs, out_cap, off,
				      NECP_RESULT_POLICY_RESULT, &policy_pass,
				      sizeof(policy_pass));
		if (ifindex) {
			struct necp_res_iface rif = {
				.generation = ifindex,
				.index = ifindex,
			};

			off = necp_tlv_append(out_tlvs, out_cap, off,
					      NECP_RESULT_INTERFACE_INDEX,
					      &ifindex, sizeof(ifindex));
			off = necp_tlv_append(out_tlvs, out_cap, off,
					      NECP_RESULT_EFFECTIVE_MTU,
					      &mtu, sizeof(mtu));
			off = necp_tlv_append(out_tlvs, out_cap, off,
					      NECP_RESULT_LINK_QUALITY,
					      &lqm, sizeof(lqm));
			if (has_gw)
				off = necp_tlv_append(out_tlvs, out_cap, off,
						      NECP_RESULT_GATEWAY,
						      gw_ep, sizeof(gw_ep));
			off = necp_tlv_append(out_tlvs, out_cap, off,
					      NECP_RESULT_INTERFACE,
					      &rif, sizeof(rif));
		}
		if (p.client_flags & (NECP_PARAM_FLAG_MULTIPATH |
				      NECP_PARAM_FLAG_LISTENER |
				      NECP_PARAM_FLAG_BROWSE)) {
			struct net_device *dev;

			if (ifindex) {
				struct necp_iface_opt ropt = {
					.interface_index = ifindex,
					.interface_generation = ifindex,
				};

				off = necp_tlv_append(out_tlvs, out_cap, off,
						      NECP_RESULT_INTERFACE_OPTION,
						      &ropt, sizeof(ropt));
			}
			rcu_read_lock();
			for_each_netdev_rcu(net, dev) {
				struct necp_iface_opt mopt = {};

				if ((dev->flags & IFF_LOOPBACK) ||
				    dev->ifindex == (int)ifindex ||
				    !netif_running(dev) || !necp_dev_allowed(dev, &p))
					continue;
				mopt.interface_index = dev->ifindex;
				mopt.interface_generation = dev->ifindex;
				off = necp_tlv_append(out_tlvs, out_cap, off,
						      NECP_RESULT_INTERFACE_OPTION,
						      &mopt, sizeof(mopt));
			}
			rcu_read_unlock();
		}
	}

	if (out_len)
		*out_len = off;
	if (out_ifindex)
		*out_ifindex = ifindex;
	if (out_flags)
		*out_flags = flags;
}

static void necp_capture_gen_stamp(const struct net *net,
				   struct necp_gen_stamp *stamp)
{
	*stamp = (struct necp_gen_stamp){
		.valid = true,
#if IS_ENABLED(CONFIG_INET)
		.v4_addr_gen = atomic_read(&net->ipv4.dev_addr_genid),
		.v4_rt_gen = rt_genid_ipv4(net),
#endif
#if IS_ENABLED(CONFIG_IPV6)
		.v6_addr_gen = atomic_read(&net->ipv6.dev_addr_genid),
		.v6_rt_gen = rt_genid_ipv6(net),
#endif
		.netif_gen = (u64)atomic64_read(&macho_necp_netif_gen),
	};
}

static void necp_refresh_client_locked(struct macho_necp_fd *nfd,
				       struct macho_necp_client *cli,
				       bool mark_unread_if_changed)
{
	struct necp_gen_stamp cur;
	u8 new_res[sizeof(cli->result)];
	size_t new_len = 0;
	u32 new_if = 0, new_flags = 0;

	necp_capture_gen_stamp(nfd->net, &cur);
	if (cli->eval_stamp.valid &&
	    cli->eval_stamp.v4_addr_gen == cur.v4_addr_gen &&
	    cli->eval_stamp.v4_rt_gen == cur.v4_rt_gen &&
	    cli->eval_stamp.v6_addr_gen == cur.v6_addr_gen &&
	    cli->eval_stamp.v6_rt_gen == cur.v6_rt_gen &&
	    cli->eval_stamp.netif_gen == cur.netif_gen)
		return;

	necp_evaluate_params(nfd->net, cli->params, cli->params_len, cli->client_id,
			     new_res, sizeof(new_res), &new_len, &new_if, &new_flags);
	cli->eval_stamp = cur;
	if (new_len != cli->result_len || memcmp(new_res, cli->result, new_len)) {
		memcpy(cli->result, new_res, new_len);
		cli->result_len = new_len;
		cli->routed_ifindex = new_if;
		cli->result_flags = new_flags;
		if (mark_unread_if_changed)
			cli->result_read = false;
	}
}

static bool necp_client_has_unread_flows(const struct macho_necp_client *cli)
{
	const struct macho_necp_flow *fl;

	list_for_each_entry(fl, &cli->flows, node) {
		if (!fl->result_read)
			return true;
	}
	return false;
}

static bool necp_fd_has_readable_locked(struct macho_necp_fd *nfd)
{
	struct macho_necp_client *cli;

	if (nfd->dirty) {
		nfd->dirty = false;
		list_for_each_entry(cli, &nfd->clients, node)
			necp_refresh_client_locked(nfd, cli, true);
	}
	list_for_each_entry(cli, &nfd->clients, node) {
		if (!cli->result_read || necp_client_has_unread_flows(cli))
			return true;
	}
	return false;
}

static __poll_t macho_necp_poll(struct file *file, poll_table *wait)
{
	struct macho_necp_fd *nfd = file->private_data;
	__poll_t mask = 0;

	poll_wait(file, &nfd->wq, wait);
	mutex_lock(&nfd->lock);
	if (necp_fd_has_readable_locked(nfd))
		mask |= EPOLLIN | EPOLLRDNORM;
	mutex_unlock(&nfd->lock);
	return mask;
}

static void necp_free_stats_slot_locked(struct macho_necp_stats_slot *slot)
{
	if (!slot->arena || !slot->nslots)
		return;
	bitmap_set(slot->arena->recycled, slot->bit, slot->nslots);
	bitmap_clear(slot->arena->used, slot->bit, slot->nslots);
	memset(slot, 0, sizeof(*slot));
}

static void necp_free_flow_locked(struct macho_necp_flow *fl)
{
	u8 i;

	for (i = 0; i < fl->stats_slot_count; i++)
		necp_free_stats_slot_locked(&fl->stats_slots[i]);
	necp_free_stats_slot_locked(&fl->nexus_slot);
	kfree(fl);
}

static void necp_free_client_locked(struct macho_necp_client *cli)
{
	struct macho_necp_flow *fl, *tmp;

	list_for_each_entry_safe(fl, tmp, &cli->flows, node) {
		list_del(&fl->node);
		necp_free_flow_locked(fl);
	}
	necp_free_stats_slot_locked(&cli->nexus_slot);
	kvfree(cli->params);
	kfree(cli);
}

static int macho_necp_release(struct inode *inode, struct file *file)
{
	struct macho_necp_fd *nfd = file->private_data;
	struct macho_necp_client *cli, *tmp;
	struct macho_necp_stats_arena *arena, *atmp;

	if (!nfd)
		return 0;
	mutex_lock(&macho_necp_list_lock);
	list_del_init(&nfd->global_node);
	mutex_unlock(&macho_necp_list_lock);

	mutex_lock(&nfd->lock);
	list_for_each_entry_safe(cli, tmp, &nfd->clients, node) {
		list_del(&cli->node);
		necp_free_client_locked(cli);
	}
	list_for_each_entry_safe(arena, atmp, &nfd->stats_arenas, node) {
		list_del(&arena->node);
		kfree(arena);
	}
	mutex_unlock(&nfd->lock);

	put_net(nfd->net);
	kfree(nfd);
	return 0;
}

static const struct file_operations macho_necp_fops = {
	.owner = THIS_MODULE,
	.poll = macho_necp_poll,
	.release = macho_necp_release,
};

long macho_necp_open(int flags)
{
	struct macho_necp_fd *nfd;
	struct file *file;
	int fd;

	if (flags & ~NECP_OPEN_FLAG_MASK)
		return -EINVAL;

	nfd = kzalloc(sizeof(*nfd), GFP_KERNEL);
	if (!nfd)
		return -ENOMEM;

	mutex_init(&nfd->lock);
	init_waitqueue_head(&nfd->wq);
	INIT_LIST_HEAD(&nfd->stats_arenas);
	INIT_LIST_HEAD(&nfd->clients);
	INIT_LIST_HEAD(&nfd->global_node);
	nfd->net = get_net(current->nsproxy->net_ns);
	nfd->open_flags = flags;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		put_net(nfd->net);
		kfree(nfd);
		return fd;
	}
	file = anon_inode_getfile("[darwin-necp]", &macho_necp_fops, nfd, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		put_net(nfd->net);
		kfree(nfd);
		return PTR_ERR(file);
	}

	mutex_lock(&macho_necp_list_lock);
	list_add_tail(&nfd->global_node, &macho_necp_fds);
	mutex_unlock(&macho_necp_list_lock);

	fd_install(fd, file);
	return fd;
}

static struct macho_necp_client *necp_find_client_or_flow(struct macho_necp_fd *nfd,
							  const u8 id[16],
							  struct macho_necp_flow **out_flow)
{
	struct macho_necp_client *cli;
	struct macho_necp_flow *fl;

	if (out_flow)
		*out_flow = NULL;
	list_for_each_entry(cli, &nfd->clients, node) {
		if (!memcmp(cli->client_id, id, 16))
			return cli;
		list_for_each_entry(fl, &cli->flows, node) {
			if (!memcmp(fl->flow_id, id, 16)) {
				if (out_flow)
					*out_flow = fl;
				return cli;
			}
		}
	}
	return NULL;
}

static size_t necp_append_flow_tlv(u8 *buf, size_t cap, size_t off,
				   const struct macho_necp_flow *fl, u32 base_flags)
{
	u8 inner[64];
	size_t ioff = 0;
	u32 fflags = NECP_RFLAG_FLOW_ASSIGNED | NECP_RFLAG_FLOW_VIABLE |
		     (base_flags & (NECP_RFLAG_HAS_IPV4 | NECP_RFLAG_HAS_IPV6));
	struct necp_res_iface rif = {
		.generation = fl->ifindex,
		.index = fl->ifindex,
	};

	ioff = necp_tlv_append(inner, sizeof(inner), ioff,
			       NECP_RESULT_FLOW_ID, fl->flow_id, 16);
	ioff = necp_tlv_append(inner, sizeof(inner), ioff,
			       NECP_RESULT_FLAGS, &fflags, sizeof(fflags));
	ioff = necp_tlv_append(inner, sizeof(inner), ioff,
			       NECP_RESULT_INTERFACE, &rif, sizeof(rif));
	return necp_tlv_append(buf, cap, off, NECP_RESULT_FLOW, inner, ioff);
}

static unsigned long necp_alloc_stats_slot_locked(struct macho_necp_fd *nfd,
						  u32 size,
						  struct macho_necp_stats_slot *out_slot)
{
	struct macho_necp_stats_arena *arena;
	unsigned long addr, bit, uaddr;
	unsigned int nslots;
	u32 aligned;

	if (size > NECP_STATS_ARENA_SIZE)
		return 0;
	aligned = ALIGN(max_t(u32, size, NECP_STATS_GRANULE), NECP_STATS_GRANULE);
	nslots = aligned / NECP_STATS_GRANULE;
	if (!nslots || nslots > NECP_STATS_ARENA_SLOTS)
		return 0;

	list_for_each_entry(arena, &nfd->stats_arenas, node) {
		unsigned long start = 0;

		while (start + nslots <= NECP_STATS_ARENA_SLOTS) {
			bit = bitmap_find_next_zero_area(arena->used,
							 NECP_STATS_ARENA_SLOTS,
							 start, nslots, 0);
			if (bit >= NECP_STATS_ARENA_SLOTS)
				break;
			bitmap_set(arena->used, bit, nslots);
			uaddr = arena->uaddr + bit * NECP_STATS_GRANULE;
			if (find_next_bit(arena->recycled, bit + nslots, bit) <
			    bit + nslots) {
				if (clear_user((void __user *)uaddr, aligned)) {
					start = bit + nslots;
					continue;
				}
				bitmap_clear(arena->recycled, bit, nslots);
			}
			if (out_slot) {
				out_slot->arena = arena;
				out_slot->bit = (u16)bit;
				out_slot->nslots = (u16)nslots;
				out_slot->uaddr = uaddr;
			}
			return uaddr;
		}
	}

	arena = kzalloc(sizeof(*arena), GFP_KERNEL);
	if (!arena)
		return 0;
	addr = vm_mmap(NULL, 0, NECP_STATS_ARENA_SIZE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(addr)) {
		kfree(arena);
		return 0;
	}
	arena->uaddr = addr;
	bitmap_set(arena->used, 0, nslots);
	list_add(&arena->node, &nfd->stats_arenas);
	if (out_slot) {
		out_slot->arena = arena;
		out_slot->bit = 0;
		out_slot->nslots = (u16)nslots;
		out_slot->uaddr = addr;
	}
	return addr;
}

static long necp_handle_copy_interface(struct net *net, const u8 __user *uclient,
				       size_t client_len, u8 __user *ubuf, size_t buf_len)
{
	struct darwin_necp_interface_details det = {};
	struct net_device *dev;
	u32 ifindex = 0;
	__be32 mask = 0, brd = 0;

	if (!uclient || client_len != sizeof(u32) || !ubuf || buf_len < 64)
		return -EINVAL;
	if (copy_from_user(&ifindex, uclient, sizeof(u32)))
		return -EFAULT;
	if (!ifindex)
		return -ENOENT;

	dev = dev_get_by_index(net, ifindex);
	if (!dev)
		return -ENOENT;

	strscpy(det.name, !strcmp(dev->name, "lo") ? "lo0" : dev->name);
	det.index = dev->ifindex;
	det.generation = dev->ifindex;
	det.functional_type = necp_dev_functional_type(dev);
	det.mtu = READ_ONCE(dev->mtu);
	if (dev->flags & IFF_MULTICAST)
		det.flags |= NECP_IF_FLAG_SUPPORTS_MULTICAST;
	if (necp_dev_has_v4(dev, &mask, &brd)) {
		det.flags |= NECP_IF_FLAG_IPV4_ROUTABLE | NECP_IF_FLAG_HAS_DNS;
		if (mask) {
			det.flags |= NECP_IF_FLAG_HAS_NETMASK;
			det.ipv4_netmask = (__force u32)mask;
		}
		if (brd && (dev->flags & IFF_BROADCAST)) {
			det.flags |= NECP_IF_FLAG_HAS_BROADCAST;
			det.ipv4_broadcast = (__force u32)brd;
		}
		det.ipv4_signature.signature[0] = DARWIN_AF_INET;
		det.ipv4_signature.signature[1] = dev->ifindex;
		if (dev->addr_len >= 6)
			memcpy(&det.ipv4_signature.signature[2], dev->dev_addr, 6);
		det.ipv4_signature.signature_len = 20;
	}
	if (necp_dev_has_v6(dev))
		det.flags |= NECP_IF_FLAG_IPV6_ROUTABLE;
	det.tso_max_segment_size_v4 = 65535;
	det.tso_max_segment_size_v6 = 65535;
	dev_put(dev);

	if (copy_to_user(ubuf, &det, min(buf_len, sizeof(det))))
		return -EFAULT;
	return 0;
}

static long necp_handle_get_if_addr(struct net *net, const u8 __user *uclient,
				    size_t client_len, u8 __user *ubuf, size_t buf_len)
{
	u8 sa[128] = {};
	struct net_device *dev;
	u32 ifindex = 0;

	if (!uclient || client_len != sizeof(u32) || !ubuf ||
	    buf_len < 16 || buf_len > sizeof(sa))
		return -EINVAL;
	if (copy_from_user(&ifindex, uclient, sizeof(u32)) ||
	    copy_from_user(sa, ubuf, buf_len))
		return -EFAULT;
	if (!ifindex)
		return -ENOENT;

	dev = dev_get_by_index(net, ifindex);
	if (!dev)
		return -ENOENT;

#if IS_ENABLED(CONFIG_INET)
	if (sa[1] == DARWIN_AF_INET && buf_len >= 16) {
		__be32 daddr = *(__be32 *)(sa + 4);
		__be32 saddr = inet_select_addr(dev, daddr, RT_SCOPE_UNIVERSE);

		dev_put(dev);
		if (!saddr)
			return -EADDRNOTAVAIL;
		memset(sa, 0, 16);
		sa[0] = 16;
		sa[1] = DARWIN_AF_INET;
		memcpy(sa + 4, &saddr, 4);
		return copy_to_user(ubuf, sa, 16) ? -EFAULT : 0;
	}
#endif
#if IS_ENABLED(CONFIG_IPV6)
	if (sa[1] == DARWIN_AF_INET6 && buf_len >= 28) {
		struct in6_addr daddr, saddr = {};
		int err;

		memcpy(&daddr, sa + 8, 16);
		if (daddr.s6_addr[0] == 0xfe && (daddr.s6_addr[1] & 0x80))
			daddr.s6_addr16[1] = 0;
		err = ipv6_dev_get_saddr(net, dev, &daddr, 0, &saddr);
		dev_put(dev);
		if (err)
			return -EADDRNOTAVAIL;
		memset(sa, 0, 28);
		sa[0] = 28;
		sa[1] = DARWIN_AF_INET6;
		memcpy(sa + 8, &saddr, 16);
		if (saddr.s6_addr[0] == 0xfe && (saddr.s6_addr[1] & 0x80))
			memcpy(sa + 24, &ifindex, 4);
		return copy_to_user(ubuf, sa, 28) ? -EFAULT : 0;
	}
#endif
	dev_put(dev);
	return -EINVAL;
}

long macho_necp_client_action(int necp_fd, u32 action, u8 __user *client_id,
			      size_t client_id_len, u8 __user *buffer, size_t buffer_size)
{
	struct macho_necp_fd *nfd;
	CLASS(fd, f)(necp_fd);
	long ret = 0;

	if (fd_empty(f))
		return -EBADF;
	if (fd_file(f)->f_op != &macho_necp_fops)
		return -EINVAL;
	nfd = fd_file(f)->private_data;

	switch (action) {
	case NECP_CLIENT_ACTION_ADD: {
		struct macho_necp_client *cli;

		if (!client_id || client_id_len != 16 || !buffer ||
		    !buffer_size || buffer_size > 2048)
			return -EINVAL;
		cli = kzalloc(sizeof(*cli), GFP_KERNEL);
		if (!cli)
			return -ENOMEM;
		INIT_LIST_HEAD(&cli->flows);
		cli->params = kvmalloc(buffer_size, GFP_KERNEL);
		if (!cli->params) {
			kfree(cli);
			return -ENOMEM;
		}
		cli->params_len = buffer_size;
		if (copy_from_user(cli->params, buffer, buffer_size)) {
			necp_free_client_locked(cli);
			return -EFAULT;
		}
		generate_random_uuid(cli->client_id);
		cli->client_id[15] &= ~0x01; /* even = client UUID */
		if (copy_to_user(client_id, cli->client_id, 16)) {
			necp_free_client_locked(cli);
			return -EFAULT;
		}

		mutex_lock(&nfd->lock);
		necp_refresh_client_locked(nfd, cli, true);
		cli->result_read = false;
		list_add_tail(&cli->node, &nfd->clients);
		mutex_unlock(&nfd->lock);
		wake_up_interruptible(&nfd->wq);
		return 0;
	}

	case NECP_CLIENT_ACTION_REMOVE:
	case NECP_CLIENT_ACTION_REMOVE_FLOW: {
		u8 id[16];
		struct macho_necp_client *cli;
		struct macho_necp_flow *fl = NULL;

		if (!client_id || client_id_len != 16)
			return -EINVAL;
		if (copy_from_user(id, client_id, 16))
			return -EFAULT;

		mutex_lock(&nfd->lock);
		cli = necp_find_client_or_flow(nfd, id, &fl);
		if (!cli) {
			ret = -ENOENT;
		} else if (fl) {
			list_del(&fl->node);
			necp_free_flow_locked(fl);
		} else {
			list_del(&cli->node);
			necp_free_client_locked(cli);
		}
		mutex_unlock(&nfd->lock);
		return ret;
	}

	case NECP_CLIENT_ACTION_COPY_PARAMETERS:
	case NECP_CLIENT_ACTION_COPY_RESULT:
	case NECP_CLIENT_ACTION_COPY_UPDATED_RESULT:
	case NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL: {
		u8 id[16] = {};
		bool wildcard;
		struct macho_necp_client *cli = NULL;
		struct macho_necp_flow *single_fl = NULL, *fl;
		u8 out[1024];
		size_t out_len = 0;

		if (!buffer || !buffer_size)
			return -EINVAL;
		if (client_id) {
			if (client_id_len != 16)
				return -ERANGE;
			if (copy_from_user(id, client_id, 16))
				return -EFAULT;
		}
		wildcard = !memchr_inv(id, 0, 16);

		if (action == NECP_CLIENT_ACTION_COPY_PARAMETERS) {
			if (wildcard)
				return -EINVAL;
			mutex_lock(&nfd->lock);
			cli = necp_find_client_or_flow(nfd, id, NULL);
			if (!cli) {
				mutex_unlock(&nfd->lock);
				return -ENOENT;
			}
			if (buffer_size < cli->params_len) {
				mutex_unlock(&nfd->lock);
				return -EINVAL;
			}
			if (copy_to_user(buffer, cli->params, cli->params_len)) {
				mutex_unlock(&nfd->lock);
				return -EFAULT;
			}
			ret = cli->params_len;
			mutex_unlock(&nfd->lock);
			return ret;
		}

		mutex_lock(&nfd->lock);
		if (nfd->dirty) {
			nfd->dirty = false;
			list_for_each_entry(cli, &nfd->clients, node)
				necp_refresh_client_locked(nfd, cli, true);
			cli = NULL;
		}

		if (wildcard) {
			list_for_each_entry(cli, &nfd->clients, node) {
				if (!cli->result_read || necp_client_has_unread_flows(cli))
					break;
			}
			if (list_entry_is_head(cli, &nfd->clients, node)) {
				mutex_unlock(&nfd->lock);
				return 0;
			}
		} else {
			cli = necp_find_client_or_flow(nfd, id, &single_fl);
			if (!cli) {
				mutex_unlock(&nfd->lock);
				return -ENOENT;
			}
			necp_refresh_client_locked(nfd, cli, true);
		}

		if ((action == NECP_CLIENT_ACTION_COPY_UPDATED_RESULT ||
		     action == NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL) &&
		    cli->result_read && !necp_client_has_unread_flows(cli)) {
			mutex_unlock(&nfd->lock);
			return 0;
		}

		memcpy(out, cli->result, cli->result_len);
		out_len = cli->result_len;
		if (single_fl) {
			out_len = necp_append_flow_tlv(out, sizeof(out), out_len,
						       single_fl, cli->result_flags);
		} else {
			list_for_each_entry(fl, &cli->flows, node)
				out_len = necp_append_flow_tlv(out, sizeof(out), out_len,
							       fl, cli->result_flags);
		}

		if (buffer_size < out_len) {
			if (action == NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL) {
				cli->result_read = true;
				list_for_each_entry(fl, &cli->flows, node)
					fl->result_read = true;
			}
			mutex_unlock(&nfd->lock);
			return -EINVAL;
		}

		if (copy_to_user(buffer, out, out_len)) {
			mutex_unlock(&nfd->lock);
			return -EFAULT;
		}
		cli->result_read = true;
		if (single_fl) {
			single_fl->result_read = true;
		} else {
			list_for_each_entry(fl, &cli->flows, node)
				fl->result_read = true;
		}
		mutex_unlock(&nfd->lock);
		return out_len;
	}

	case NECP_CLIENT_ACTION_ADD_FLOW: {
		u8 cid[16];
		u8 fbuf[256] = {};
		struct darwin_necp_add_flow_hdr *fhdr = (void *)fbuf;
		struct macho_necp_client *cli;
		struct macho_necp_flow *fl;
		size_t trailer_off;
		u16 i;

		if (!client_id || client_id_len != 16 || !buffer ||
		    buffer_size < sizeof(*fhdr) || buffer_size > sizeof(fbuf))
			return -EINVAL;
		if (copy_from_user(cid, client_id, 16) ||
		    copy_from_user(fbuf, buffer, buffer_size))
			return -EFAULT;

		/* No Skywalk user-space nexus channels are attached; BSD sockets active. */
		if (fhdr->flags & 0x01 /* NECP_CLIENT_FLOW_FLAGS_ALLOW_NEXUS */)
			return -EINVAL;

		fl = kzalloc(sizeof(*fl), GFP_KERNEL);
		if (!fl)
			return -ENOMEM;
		generate_random_uuid(fl->flow_id);
		fl->flow_id[15] |= 0x01; /* odd = flow UUID */

		mutex_lock(&nfd->lock);
		cli = necp_find_client_or_flow(nfd, cid, NULL);
		if (!cli) {
			mutex_unlock(&nfd->lock);
			kfree(fl);
			return -ENOENT;
		}
		necp_refresh_client_locked(nfd, cli, false);
		fl->ifindex = cli->routed_ifindex;
		fl->flags = fhdr->flags;
		fl->result_read = false;

		trailer_off = sizeof(*fhdr) +
			      (size_t)fhdr->stats_request_count *
			      sizeof(struct darwin_necp_flow_stats_req);
		if ((fhdr->flags & 0x10 /* NECP_CLIENT_FLOW_FLAGS_OVERRIDE_ADDRESS */) &&
		    trailer_off + 8 <= buffer_size) {
			const u8 *osa = fbuf + trailer_off;
			struct necp_parsed_params p;

			necp_parse_params(nfd->net, cli->params, cli->params_len, &p);
#if IS_ENABLED(CONFIG_INET)
			if (osa[1] == DARWIN_AF_INET && trailer_off + 8 <= buffer_size) {
				struct flowi4 fl4 = {
					.flowi4_oif = p.bound_ifindex,
					.daddr = *(__be32 *)(osa + 4),
				};
				struct fib_result res = {};

				rcu_read_lock();
				if (!fib_lookup(nfd->net, &fl4, &res, 0) &&
				    res.nhc && res.nhc->nhc_dev &&
				    necp_dev_allowed(res.nhc->nhc_dev, &p))
					fl->ifindex = res.nhc->nhc_dev->ifindex;
				rcu_read_unlock();
			}
#endif
		}

		if ((fhdr->flags & 0x40) && memchr_inv(fhdr->registration_id, 0, 16))
			memcpy(fl->flow_id, fhdr->registration_id, 16);
		memcpy(fhdr->registration_id, fl->flow_id, 16);

		for (i = 0; i < fhdr->stats_request_count; i++) {
			size_t roff = sizeof(*fhdr) +
				      (size_t)i * sizeof(struct darwin_necp_flow_stats_req);
			struct darwin_necp_flow_stats_req sreq;
			struct macho_necp_stats_slot *slot_out = NULL;

			if (roff + sizeof(sreq) > buffer_size)
				break;
			memcpy(&sreq, fbuf + roff, sizeof(sreq));
			if (fl->stats_slot_count < NECP_MAX_FLOW_STATS_SLOTS)
				slot_out = &fl->stats_slots[fl->stats_slot_count];
			sreq.stats_addr = necp_alloc_stats_slot_locked(nfd, sreq.stats_size,
								       slot_out);
			if (sreq.stats_addr && slot_out)
				fl->stats_slot_count++;
			memcpy(fbuf + roff, &sreq, sizeof(sreq));
		}

		list_add_tail(&fl->node, &cli->flows);
		mutex_unlock(&nfd->lock);

		if (copy_to_user(buffer, fbuf, buffer_size))
			return -EFAULT;
		wake_up_interruptible(&nfd->wq);
		return 0;
	}

	case NECP_CLIENT_ACTION_COPY_LIST: {
		u32 req_cnt = 0, total = 0;
		struct macho_necp_client *cli;

		if (!buffer || buffer_size < sizeof(u32))
			return -EINVAL;
		if (copy_from_user(&req_cnt, buffer, sizeof(u32)))
			return -EFAULT;

		mutex_lock(&nfd->lock);
		list_for_each_entry(cli, &nfd->clients, node) {
			if (total < req_cnt &&
			    sizeof(u32) + (size_t)(total + 1) * 16 <= buffer_size) {
				if (copy_to_user(buffer + sizeof(u32) + (size_t)total * 16,
						 cli->client_id, 16)) {
					mutex_unlock(&nfd->lock);
					return -EFAULT;
				}
			}
			total++;
		}
		mutex_unlock(&nfd->lock);
		return copy_to_user(buffer, &total, sizeof(u32)) ? -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_COPY_INTERFACE:
		return necp_handle_copy_interface(nfd->net, client_id, client_id_len,
						  buffer, buffer_size);

	case NECP_CLIENT_ACTION_GET_INTERFACE_ADDRESS:
		return necp_handle_get_if_addr(nfd->net, client_id, client_id_len,
					       buffer, buffer_size);

	case NECP_CLIENT_ACTION_MAP_SYSCTLS: {
		u64 uaddr;

		if (!buffer || buffer_size != sizeof(u64))
			return -EINVAL;
		mutex_lock(&nfd->lock);
		if (!nfd->sysctl_uaddr) {
			unsigned long mapped = vm_mmap(NULL, 0, PAGE_SIZE,
						       PROT_READ | PROT_WRITE,
						       MAP_PRIVATE | MAP_ANONYMOUS, 0);
			if (IS_ERR_VALUE(mapped)) {
				mutex_unlock(&nfd->lock);
				return (long)mapped;
			}
			if (copy_to_user((void __user *)mapped, &default_skmem_sysctl,
					 sizeof(default_skmem_sysctl))) {
				mutex_unlock(&nfd->lock);
				return -EFAULT;
			}
			nfd->sysctl_uaddr = mapped;
		}
		uaddr = nfd->sysctl_uaddr;
		mutex_unlock(&nfd->lock);
		return copy_to_user(buffer, &uaddr, sizeof(uaddr)) ? -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS: {
		struct darwin_necp_stat_counts stats = {};

		if (!client_id || client_id_len != 16 || !buffer ||
		    buffer_size < 68)
			return -EINVAL;
		return copy_to_user(buffer, &stats, min(buffer_size, sizeof(stats))) ?
		       -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_AGENT_USE: {
		struct {
			u8 uuid[16];
			u64 out_use_count;
		} ause;

		if (!buffer || buffer_size < sizeof(ause))
			return -EINVAL;
		if (copy_from_user(&ause, buffer, sizeof(ause)))
			return -EFAULT;
		ause.out_use_count = 1;
		return copy_to_user(buffer, &ause, sizeof(ause)) ? -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_SIGN: {
		u8 *sbuf;
		u8 tag[32];
		u32 sign_type;

		if (!client_id || client_id_len < 20 || client_id_len > 4096 ||
		    !buffer || buffer_size != 32)
			return -EINVAL;
		sbuf = memdup_user(client_id, client_id_len);
		if (IS_ERR(sbuf))
			return PTR_ERR(sbuf);
		memcpy(&sign_type, sbuf + 16, sizeof(sign_type));
		necp_compute_hmac(sbuf, sign_type, sbuf + 20, client_id_len - 20, tag);
		kfree(sbuf);
		return copy_to_user(buffer, tag, sizeof(tag)) ? -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_VALIDATE: {
		u8 *vbuf;
		u8 expected[32];
		u32 sign_type;
		bool ok;

		if (!client_id || client_id_len < 52 || client_id_len > 4128)
			return -EINVAL;
		vbuf = memdup_user(client_id, client_id_len);
		if (IS_ERR(vbuf))
			return PTR_ERR(vbuf);
		memcpy(&sign_type, vbuf + 48, sizeof(sign_type));
		necp_compute_hmac(vbuf + 32, sign_type, vbuf + 52,
				  client_id_len - 52, expected);
		ok = !crypto_memneq(vbuf, expected, 32);
		kfree(vbuf);
		return ok ? 0 : -EACCES;
	}

	case NECP_CLIENT_ACTION_GET_SIGNED_CLIENT_ID: {
		u32 req_type = 0;
		struct {
			u8 uuid[16];
			u32 sig_len;
			u8 sig[32];
		} __packed out = { .sig_len = 32 };

		if (!client_id || client_id_len != sizeof(u32) ||
		    !buffer || buffer_size < sizeof(out))
			return -EINVAL;
		if (copy_from_user(&req_type, client_id, sizeof(u32)))
			return -EFAULT;
		if (req_type != 1)
			return -ENOENT;
		if (current->mm)
			macho_copy_executable_uuid(current->mm, out.uuid);
		necp_compute_hmac(out.uuid, req_type, NULL, 0, out.sig);
		return copy_to_user(buffer, &out, sizeof(out)) ? -EFAULT : 0;
	}

	case NECP_CLIENT_ACTION_SET_SIGNED_CLIENT_ID:
	case NECP_CLIENT_ACTION_CLAIM:
	case NECP_CLIENT_ACTION_UPDATE_CACHE:
	case NECP_CLIENT_ACTION_AGENT:
		return 0;

	case NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE: {
		struct {
			u32 id;
			u32 type;
			u32 ver;
			u32 size;
			u64 uaddr;
		} bufreq;
		u8 cid[16] = {};
		bool have_cid = false;

		if (client_id && client_id_len == 16) {
			if (copy_from_user(cid, client_id, 16))
				return -EFAULT;
			have_cid = true;
		}

		if (buffer && buffer_size == sizeof(bufreq) &&
		    !copy_from_user(&bufreq, buffer, sizeof(bufreq)) &&
		    bufreq.id == 0xbf) {
			struct macho_necp_stats_slot tmp_slot = {};
			struct macho_necp_stats_slot *target = &tmp_slot;

			mutex_lock(&nfd->lock);
			if (have_cid) {
				struct macho_necp_flow *fl = NULL;
				struct macho_necp_client *cli;

				cli = necp_find_client_or_flow(nfd, cid, &fl);
				if (fl)
					target = &fl->nexus_slot;
				else if (cli)
					target = &cli->nexus_slot;
			}
			if (target->uaddr &&
			    (u32)target->nslots * NECP_STATS_GRANULE >=
			    max_t(u32, bufreq.size, NECP_STATS_GRANULE)) {
				bufreq.uaddr = target->uaddr;
			} else {
				if (target->uaddr)
					necp_free_stats_slot_locked(target);
				bufreq.uaddr = necp_alloc_stats_slot_locked(nfd, bufreq.size,
									    target);
			}
			mutex_unlock(&nfd->lock);
			if (!bufreq.uaddr)
				return -ENOMEM;
			return copy_to_user(buffer, &bufreq, sizeof(bufreq)) ?
			       -EFAULT : 0;
		}
		return -ENOENT;
	}

	case NECP_CLIENT_ACTION_COPY_AGENT:
	case NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE:
	case NECP_CLIENT_ACTION_ACQUIRE_AGENT_TOKEN:
		return -ENOENT;

	case NECP_CLIENT_ACTION_GET_FLOW_STATISTICS: {
		struct {
			u8 tcpi[424];
			u8 transport_proto;
			u8 pad[3];
		} flow_stats = {};
		u8 fid[16];
		struct macho_necp_flow *fl = NULL;
		struct macho_necp_client *cli;

		static_assert(sizeof(flow_stats) == 428);
		if (!client_id || client_id_len != sizeof(fid))
			return -EINVAL;
		if (copy_from_user(fid, client_id, sizeof(fid)))
			return -EFAULT;
		if (!buffer || buffer_size < sizeof(flow_stats))
			return -EINVAL;
		if (copy_from_user(&flow_stats, buffer, sizeof(flow_stats)))
			return -EFAULT;
		if (flow_stats.transport_proto != IPPROTO_TCP)
			return -ENOTSUPP; /* Darwin ENOTSUP (45) */
		mutex_lock(&nfd->lock);
		cli = necp_find_client_or_flow(nfd, fid, &fl);
		if (cli && fl) {
			memset(flow_stats.tcpi, 0, sizeof(flow_stats.tcpi));
			ret = copy_to_user(buffer, &flow_stats, sizeof(flow_stats)) ? -EFAULT : 0;
		} else {
			ret = 0;
		}
		mutex_unlock(&nfd->lock);
		return ret;
	}

	default:
		return -EINVAL;
	}
}

long macho_necp_match_policy(const u8 __user *parameters, size_t parameters_size,
			     void __user *returned_result)
{
	struct darwin_necp_aggregate_result res = {
		.routing_result = 1, /* NECP_POLICY_RESULT_PASS */
	};
	u8 *kparams;
	u32 ifindex = 0;

	if (!parameters || !parameters_size || parameters_size > 1024 ||
	    !returned_result)
		return -EINVAL;
	kparams = memdup_user(parameters, parameters_size);
	if (IS_ERR(kparams))
		return PTR_ERR(kparams);

	necp_evaluate_params(current->nsproxy->net_ns, kparams, parameters_size,
			     NULL, NULL, 0, NULL, &ifindex, NULL);
	kfree(kparams);
	res.routed_interface_index = ifindex;
	return copy_to_user(returned_result, &res, sizeof(res)) ? -EFAULT : 0;
}

/*
 * Temporary pass-through policy session table stub for nesessionmanager/networkd;
 * full per-app content-filter/VPN policy rule evaluation is deferred.
 */
struct macho_necp_session_policy {
	struct list_head node;
	u32 id;
	u32 tlv_len;
	u8 tlv[];
};

struct macho_necp_session {
	struct mutex lock;
	struct list_head policies;
	u32 count;
};

#define NECP_SESSION_MAX_POLICIES	256
#define NECP_SESSION_MAX_POLICY_LEN	65536
#define NECP_TLV_POLICY_ID		5

static int macho_necp_session_release(struct inode *inode, struct file *file)
{
	struct macho_necp_session *sess = file->private_data;
	struct macho_necp_session_policy *pol, *tmp;

	if (!sess)
		return 0;
	list_for_each_entry_safe(pol, tmp, &sess->policies, node) {
		list_del(&pol->node);
		kvfree(pol);
	}
	kfree(sess);
	return 0;
}

static const struct file_operations macho_necp_session_fops = {
	.owner = THIS_MODULE,
	.release = macho_necp_session_release,
};

bool macho_is_necp_file(const struct file *file)
{
	return file && (file->f_op == &macho_necp_fops ||
			file->f_op == &macho_necp_session_fops);
}

long macho_necp_session_open(int flags)
{
	struct macho_necp_session *sess;
	struct file *file;
	int fd;

	if (flags)
		return -EINVAL;
	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return -ENOMEM;
	mutex_init(&sess->lock);
	INIT_LIST_HEAD(&sess->policies);
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		kfree(sess);
		return fd;
	}
	file = anon_inode_getfile("[darwin-necp-session]", &macho_necp_session_fops,
				  sess, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		kfree(sess);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}

static struct macho_necp_session_policy *
necp_session_find_policy_locked(struct macho_necp_session *sess, u32 id)
{
	struct macho_necp_session_policy *pol;

	list_for_each_entry(pol, &sess->policies, node)
		if (pol->id == id)
			return pol;
	return NULL;
}

long macho_necp_session_action(int necp_fd, u32 action, const u8 __user *in_buf,
			       size_t in_len, u8 __user *out_buf, size_t out_len)
{
	struct macho_necp_session *sess;
	struct macho_necp_session_policy *pol, *tmp;
	CLASS(fd, f)(necp_fd);
	u32 id;

	if (fd_empty(f))
		return -EBADF;
	if (fd_file(f)->f_op != &macho_necp_session_fops)
		return -EINVAL;
	sess = fd_file(f)->private_data;
	if (!sess)
		return -EINVAL;
	if (in_len && (!in_buf || !access_ok(in_buf, in_len)))
		return -EFAULT;
	if (out_len && (!out_buf || !access_ok(out_buf, out_len)))
		return -EFAULT;

	switch (action) {
	case 1: /* NECP_SESSION_ACTION_POLICY_ADD */
		if (!out_buf || out_len < sizeof(u32))
			return -EINVAL;
		if (!in_buf || !in_len || in_len > NECP_SESSION_MAX_POLICY_LEN)
			return -EINVAL;
		pol = kvzalloc(struct_size(pol, tlv, in_len), GFP_KERNEL);
		if (!pol)
			return -ENOMEM;
		if (copy_from_user(pol->tlv, in_buf, in_len)) {
			kvfree(pol);
			return -EFAULT;
		}
		pol->tlv_len = in_len;
		mutex_lock(&sess->lock);
		if (sess->count >= NECP_SESSION_MAX_POLICIES) {
			mutex_unlock(&sess->lock);
			kvfree(pol);
			return -ENOMEM;
		}
		id = (u32)atomic_inc_return(&macho_necp_policy_seq);
		pol->id = id;
		list_add_tail(&pol->node, &sess->policies);
		sess->count++;
		mutex_unlock(&sess->lock);
		return copy_to_user(out_buf, &id, sizeof(u32)) ? -EFAULT : 0;
	case 2: { /* NECP_SESSION_ACTION_POLICY_GET */
		long ret = 0;

		if (!in_buf || in_len < sizeof(u32))
			return -EINVAL;
		if (copy_from_user(&id, in_buf, sizeof(u32)))
			return -EFAULT;
		mutex_lock(&sess->lock);
		pol = necp_session_find_policy_locked(sess, id);
		if (!pol) {
			ret = -ENOENT;
		} else if (!out_buf || out_len < pol->tlv_len) {
			ret = -EINVAL;
		} else if (copy_to_user(out_buf, pol->tlv, pol->tlv_len)) {
			ret = -EFAULT;
		}
		mutex_unlock(&sess->lock);
		return ret;
	}
	case 3: { /* NECP_SESSION_ACTION_POLICY_DELETE */
		long ret = 0;

		if (!in_buf || in_len < sizeof(u32))
			return -EINVAL;
		if (copy_from_user(&id, in_buf, sizeof(u32)))
			return -EFAULT;
		mutex_lock(&sess->lock);
		pol = necp_session_find_policy_locked(sess, id);
		if (!pol) {
			ret = -ENOENT;
		} else {
			list_del(&pol->node);
			sess->count--;
			kvfree(pol);
		}
		mutex_unlock(&sess->lock);
		return ret;
	}
	case 4: /* NECP_SESSION_ACTION_POLICY_APPLY_ALL */
		return 0;
	case 5: { /* NECP_SESSION_ACTION_POLICY_LIST_ALL */
		const size_t tlv_size = 1 + sizeof(u32) + sizeof(u32);
		size_t needed, off = 0;
		long ret = 0;

		mutex_lock(&sess->lock);
		needed = (size_t)sess->count * tlv_size;
		if (needed && (!out_buf || out_len < needed)) {
			ret = -EINVAL;
		} else {
			list_for_each_entry(pol, &sess->policies, node) {
				u8 tlv_hdr[5];
				u32 len_field = sizeof(u32);

				tlv_hdr[0] = NECP_TLV_POLICY_ID;
				memcpy(tlv_hdr + 1, &len_field, sizeof(u32));
				if (copy_to_user(out_buf + off, tlv_hdr, sizeof(tlv_hdr)) ||
				    copy_to_user(out_buf + off + sizeof(tlv_hdr),
						 &pol->id, sizeof(u32))) {
					ret = -EFAULT;
					break;
				}
				off += tlv_size;
			}
		}
		mutex_unlock(&sess->lock);
		return ret;
	}
	case 6: /* NECP_SESSION_ACTION_POLICY_DELETE_ALL */
		mutex_lock(&sess->lock);
		list_for_each_entry_safe(pol, tmp, &sess->policies, node) {
			list_del(&pol->node);
			kvfree(pol);
		}
		sess->count = 0;
		mutex_unlock(&sess->lock);
		return 0;
	case 11: { /* NECP_SESSION_ACTION_POLICY_DUMP_ALL */
		u32 total = 0;
		size_t off = sizeof(u32);
		long ret = 0;

		if (!out_buf || out_len < sizeof(u32))
			return -EINVAL;
		mutex_lock(&sess->lock);
		list_for_each_entry(pol, &sess->policies, node) {
			size_t entry_len = sizeof(u32) + sizeof(u32) + pol->tlv_len;

			if (off + entry_len > out_len)
				break;
			if (copy_to_user(out_buf + off, &pol->id, sizeof(u32)) ||
			    copy_to_user(out_buf + off + sizeof(u32),
					 &pol->tlv_len, sizeof(u32)) ||
			    copy_to_user(out_buf + off + 2 * sizeof(u32),
					 pol->tlv, pol->tlv_len)) {
				ret = -EFAULT;
				break;
			}
			off += entry_len;
			total += entry_len;
		}
		mutex_unlock(&sess->lock);
		if (ret)
			return ret;
		return copy_to_user(out_buf, &total, sizeof(u32)) ? -EFAULT : 0;
	}
	case 12: /* NECP_SESSION_ACTION_ADD_DOMAIN_FILTER */
	case 15: /* NECP_SESSION_ACTION_ADD_DOMAIN_TRIE */
		if (!out_buf || out_len < sizeof(u32))
			return -EINVAL;
		id = (u32)atomic_inc_return(&macho_necp_policy_seq);
		return copy_to_user(out_buf, &id, sizeof(u32)) ? -EFAULT : 0;
	case 18: { /* NECP_SESSION_ACTION_TRIE_DUMP_ALL */
		u8 zero = 0;

		if (!out_buf || out_len < 1)
			return -EINVAL;
		return copy_to_user(out_buf, &zero, 1) ? -EFAULT : 0;
	}
	default:
		if (action >= 1 && action <= 18)
			return 0;
		return -EINVAL;
	}
}

long macho_netagent_trigger(const u8 __user *agent_uuid, size_t agent_uuidlen)
{
	u8 uuid[16];

	if (!agent_uuid || agent_uuidlen != 16)
		return -EINVAL;
	if (copy_from_user(uuid, agent_uuid, sizeof(uuid)))
		return -EFAULT;
	return -ENOENT;
}

long macho_net_qos_guideline(void __user *param, u32 param_len)
{
	if (!param || !param_len)
		return -EINVAL;
	if (!access_ok(param, param_len))
		return -EFAULT;
	return 0;
}

static void necp_notify_net_change(struct net *net)
{
	struct macho_necp_fd *nfd;

	atomic64_inc(&macho_necp_netif_gen);
	mutex_lock(&macho_necp_list_lock);
	list_for_each_entry(nfd, &macho_necp_fds, global_node) {
		if (nfd->net != net)
			continue;
		WRITE_ONCE(nfd->dirty, true);
		wake_up_interruptible(&nfd->wq);
	}
	mutex_unlock(&macho_necp_list_lock);
}

static int macho_necp_netdev_event(struct notifier_block *nb,
				   unsigned long action, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (action == NETDEV_UP || action == NETDEV_DOWN ||
	    action == NETDEV_CHANGE || action == NETDEV_CHANGEMTU ||
	    action == NETDEV_CHANGENAME || action == NETDEV_CHANGEADDR ||
	    action == NETDEV_REGISTER || action == NETDEV_UNREGISTER)
		necp_notify_net_change(dev_net(dev));
	return NOTIFY_DONE;
}

static struct notifier_block macho_necp_dev_nb = {
	.notifier_call = macho_necp_netdev_event,
};

#if IS_ENABLED(CONFIG_INET)
static int macho_necp_inetaddr_event(struct notifier_block *nb,
				     unsigned long action, void *ptr)
{
	const struct in_ifaddr *ifa = ptr;

	if (ifa->ifa_dev && ifa->ifa_dev->dev)
		necp_notify_net_change(dev_net(ifa->ifa_dev->dev));
	return NOTIFY_DONE;
}

static struct notifier_block macho_necp_inet_nb = {
	.notifier_call = macho_necp_inetaddr_event,
};
#endif

#if IS_ENABLED(CONFIG_IPV6)
static int macho_necp_inet6addr_event(struct notifier_block *nb,
				      unsigned long action, void *ptr)
{
	const struct inet6_ifaddr *ifa = ptr;

	if (ifa->idev && ifa->idev->dev)
		necp_notify_net_change(dev_net(ifa->idev->dev));
	return NOTIFY_DONE;
}

static struct notifier_block macho_necp_inet6_nb = {
	.notifier_call = macho_necp_inet6addr_event,
};
#endif

static int __init macho_necp_init(void)
{
	register_netdevice_notifier(&macho_necp_dev_nb);
#if IS_ENABLED(CONFIG_INET)
	register_inetaddr_notifier(&macho_necp_inet_nb);
#endif
#if IS_ENABLED(CONFIG_IPV6)
	register_inet6addr_notifier(&macho_necp_inet6_nb);
#endif
	return 0;
}
late_initcall(macho_necp_init);
