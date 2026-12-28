// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/bpf-cgroup.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/if_arp.h>
#include <linux/macho_errno.h>
#include <linux/macho_net.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/sockptr.h>
#include <linux/tcp.h>
#include <linux/uaccess.h>
#include <net/inet_common.h>
#include <net/ipv6.h>
#include <net/sock.h>
#include <net/tcp.h>

extern bool macho_sock_tcp_get_opt(struct sock *sk, int darwin_opt, int *out);
extern int macho_sock_tcp_set_opt(struct sock *sk, int darwin_opt, int val);

struct macho_tcp_connection_info {
	u8 tcpi_state;
	u8 tcpi_snd_wscale;
	u8 tcpi_rcv_wscale;
	u8 pad1;
	u32 tcpi_options;
	u32 tcpi_flags;
	u32 tcpi_rto;
	u32 tcpi_maxseg;
	u32 tcpi_snd_ssthresh;
	u32 tcpi_snd_cwnd;
	u32 tcpi_snd_wnd;
	u32 tcpi_snd_sbbytes;
	u32 tcpi_rcv_wnd;
	u32 tcpi_rttcur;
	u32 tcpi_srtt;
	u32 tcpi_rttvar;
	u32 tcpi_tfo_bits;
	u64 tcpi_txpackets;
	u64 tcpi_txbytes;
	u64 tcpi_txretransmitbytes;
	u64 tcpi_rxpackets;
	u64 tcpi_rxbytes;
	u64 tcpi_rxoutoforderbytes;
	u64 tcpi_txretransmitpackets;
};

static_assert(sizeof(struct macho_tcp_connection_info) == 112);

static u8 macho_tcp_state_from_linux(u8 state)
{
	switch (state) {
	case TCP_CLOSE:		return 0; /* TCPS_CLOSED */
	case TCP_LISTEN:	return 1; /* TCPS_LISTEN */
	case TCP_SYN_SENT:	return 2; /* TCPS_SYN_SENT */
	case TCP_SYN_RECV:
	case TCP_NEW_SYN_RECV:	return 3; /* TCPS_SYN_RECEIVED */
	case TCP_ESTABLISHED:	return 4; /* TCPS_ESTABLISHED */
	case TCP_CLOSE_WAIT:	return 5; /* TCPS_CLOSE_WAIT */
	case TCP_FIN_WAIT1:	return 6; /* TCPS_FIN_WAIT_1 */
	case TCP_CLOSING:	return 7; /* TCPS_CLOSING */
	case TCP_LAST_ACK:	return 8; /* TCPS_LAST_ACK */
	case TCP_FIN_WAIT2:	return 9; /* TCPS_FIN_WAIT_2 */
	case TCP_TIME_WAIT:	return 10; /* TCPS_TIME_WAIT */
	default:		return 0;
	}
}

/*
 * XNU netinet/tcp_private.h uses #pragma pack(4), including for the
 * 64-bit counters. TCP_INFO and the CIAUX_TCP payload have the same ABI.
 */
struct macho_tcp_info {
	u8 state, options, snd_wscale, rcv_wscale;
	u32 flags, rto, snd_mss, rcv_mss;
	u32 rttcur, srtt, rttvar, rttbest;
	u32 snd_ssthresh, snd_cwnd, rcv_space, snd_wnd;
	u32 snd_nxt, rcv_nxt;
	s32 last_outif;
	u32 snd_sbbytes;
	u64 txpackets, txbytes, txretransmitbytes, txunacked;
	u64 rxpackets, rxbytes, rxduplicatebytes, rxoutoforderbytes;
	u64 snd_bw;
	u8 synrexmits, unused1;
	u16 unused2;
	u64 cell_stats[4], wifi_stats[4], wired_stats[4];
	u32 connstatus;
	u16 tfo_bits, ecn_if_bits;
	u32 ecn_recv_ce, ecn_recv_cwr, rcvoopack, pawsdrop;
	u32 sack_recovery_episode, reordered_pkts, dsack_sent, dsack_recvd, flowhash;
	u64 txretransmitpackets;
	u32 rcv_srtt, client_accecn_state, server_accecn_state;
	u64 ecn_capable_packets_sent, ecn_capable_packets_acked;
	u64 ecn_capable_packets_marked, ecn_capable_packets_lost;
	u64 received_ce_packets, received_ect0_bytes, received_ect1_bytes, received_ce_bytes;
	u64 delivered_ect0_bytes, delivered_ect1_bytes, delivered_ce_bytes;
	u64 flow_control_total_time, rcvwnd_limited_total_time;
	u64 pacing_rate, max_pacing_rate;
} __packed __aligned(4);

static_assert(sizeof(struct macho_tcp_info) == 424);
static_assert(offsetof(struct macho_tcp_info, txpackets) == 68);
static_assert(offsetof(struct macho_tcp_info, txretransmitpackets) == 284);
static_assert(offsetof(struct macho_tcp_info, pacing_rate) == 408);

struct macho_inet_path {
	u32 ifindex;
	u16 if_bits;
};

/*
 * Linux caches the output route, not the last device used after a reroute.
 * Leave the index zero if no route is cached, even on a bound socket.
 */
static struct macho_inet_path macho_inet_path(struct sock *sk)
{
	struct macho_inet_path path = {};
	const struct net_device *dev;
	struct dst_entry *dst;

	rcu_read_lock();
	dst = __sk_dst_get(sk);
	dev = dst ? dst_dev_rcu(dst) : NULL;
	if (dev) {
		path.ifindex = READ_ONCE(dev->ifindex);
		if (READ_ONCE(dev->flags) & IFF_LOOPBACK)
			path.if_bits = BIT(5); /* local peer */
		else if (macho_netdev_is_wifi(dev))
			path.if_bits = BIT(7); /* Wi-Fi */
		else if (dev->type == ARPHRD_ETHER)
			path.if_bits = BIT(8); /* wired */
	}
	rcu_read_unlock();
	return path;
}

static u32 macho_tcp_window_bytes(u32 packets, u32 mss)
{
	return min_t(u64, (u64)packets * mss, U32_MAX);
}

/*
 * Linux does not retain XNU's duplicate/out-of-order byte counts,
 * per-medium traffic history or probe status. Leave unavailable counters
 * zero, including the private bandwidth measurement and flow ID.
 */
static void macho_tcp_fill_info(struct sock *sk, const struct tcp_info *info,
				struct macho_inet_path path, struct macho_tcp_info *ti)
{
	struct tcp_sock *tp = tcp_sk(sk);
	bool slow;

	ti->state = macho_tcp_state_from_linux(info->tcpi_state);
	ti->options = info->tcpi_options & (TCPI_OPT_TIMESTAMPS | TCPI_OPT_SACK |
					   TCPI_OPT_WSCALE | TCPI_OPT_ECN);
	ti->snd_wscale = info->tcpi_snd_wscale;
	ti->rcv_wscale = info->tcpi_rcv_wscale;
	if (info->tcpi_ca_state >= TCP_CA_Recovery || info->tcpi_backoff)
		ti->flags |= BIT(0); /* TCPI_FLAG_LOSSRECOVERY */
	ti->last_outif = path.ifindex;
	ti->ecn_if_bits = path.if_bits;
	if (info->tcpi_ecn_mode == TCPI_ECN_MODE_RFC3168 ||
	    info->tcpi_ecn_mode == TCPI_ECN_MODE_ACCECN)
		ti->ecn_if_bits |= BIT(2); /* ECN negotiated */
	ti->snd_mss = info->tcpi_snd_mss;
	ti->rcv_mss = info->tcpi_rcv_mss;
	ti->srtt = info->tcpi_rtt / USEC_PER_MSEC;
	ti->rcv_srtt = info->tcpi_rcv_rtt / USEC_PER_MSEC;
	ti->rttvar = info->tcpi_rttvar / USEC_PER_MSEC;
	if (info->tcpi_min_rtt != U32_MAX)
		ti->rttbest = info->tcpi_min_rtt / USEC_PER_MSEC;
	ti->snd_ssthresh = info->tcpi_snd_ssthresh == TCP_INFINITE_SSTHRESH ?
		U32_MAX : macho_tcp_window_bytes(info->tcpi_snd_ssthresh, ti->snd_mss);
	ti->snd_cwnd = macho_tcp_window_bytes(info->tcpi_snd_cwnd, ti->snd_mss);
	ti->snd_wnd = info->tcpi_snd_wnd;
	ti->txpackets = info->tcpi_segs_out;
	ti->txbytes = info->tcpi_bytes_sent;
	ti->txretransmitbytes = info->tcpi_bytes_retrans;
	ti->txretransmitpackets = info->tcpi_total_retrans;
	ti->rxpackets = info->tcpi_segs_in;
	ti->rxbytes = info->tcpi_bytes_received;
	ti->rcvoopack = info->tcpi_rcv_ooopack;
	ti->ecn_recv_ce = info->tcpi_received_ce;
	ti->received_ce_packets = info->tcpi_received_ce;
	ti->ecn_capable_packets_marked = info->tcpi_delivered_ce;
	ti->received_ect0_bytes = info->tcpi_received_e0_bytes;
	ti->received_ect1_bytes = info->tcpi_received_e1_bytes;
	ti->received_ce_bytes = info->tcpi_received_ce_bytes;
	ti->delivered_ect0_bytes = info->tcpi_delivered_e0_bytes;
	ti->delivered_ect1_bytes = info->tcpi_delivered_e1_bytes;
	ti->delivered_ce_bytes = info->tcpi_delivered_ce_bytes;
	ti->rcvwnd_limited_total_time = info->tcpi_rwnd_limited;
	if (info->tcpi_pacing_rate != U64_MAX)
		ti->pacing_rate = info->tcpi_pacing_rate;
	ti->max_pacing_rate = info->tcpi_max_pacing_rate;

	/*
	 * tcp_get_info() takes its own lock. Sample sequence-space deltas
	 * together to count queued payload without skb memory overhead.
	 */
	slow = lock_sock_fast(sk);
	if (sk->sk_state != TCP_LISTEN && sk->sk_state != TCP_CLOSE) {
		ti->snd_nxt = tp->snd_nxt;
		ti->rcv_nxt = tp->rcv_nxt;
		ti->rttcur = tp->rack.rtt_us / USEC_PER_MSEC;
		ti->rcv_space = tcp_receive_window(tp);
		ti->txunacked = tp->snd_nxt - tp->snd_una;
		if (sk->sk_state != TCP_SYN_SENT && sk->sk_state != TCP_SYN_RECV)
			ti->snd_sbbytes = tp->write_seq - tp->snd_una;
		if (tp->packets_out)
			ti->rto = info->tcpi_rto / USEC_PER_MSEC;
		if (tp->syn_data)
			ti->tfo_bits |= BIT(3);
		if (tp->syn_data_acked)
			ti->tfo_bits |= BIT(4);
		if (tp->syn_fastopen_child)
			ti->tfo_bits |= BIT(5);
	}
	unlock_sock_fast(sk, slow);
}

static int macho_tcp_get_connection_info(struct socket *sock, bool private_info,
					 void __user *value, u32 __user *length, u32 len)
{
	struct macho_tcp_connection_info out = {};
	struct macho_tcp_info ti = {};
	struct macho_inet_path path = {};
	struct tcp_info info;
	struct sock *sk = sock->sk;
	const void *data;
	int err;

	err = security_socket_getsockopt(sock, SOL_TCP, TCP_INFO);
	if (err)
		return err;
	if (!len)
		return put_user(0, length);
	if (private_info)
		path = macho_inet_path(sk);
	tcp_get_info(sk, &info);
	macho_tcp_fill_info(sk, &info, path, &ti);
	if (private_info) {
		data = &ti;
		len = min_t(u32, len, sizeof(ti));
	} else {
		out.tcpi_state = ti.state;
		out.tcpi_snd_wscale = ti.snd_wscale;
		out.tcpi_rcv_wscale = ti.rcv_wscale;
		out.tcpi_options = ti.options;
		out.tcpi_flags = ti.flags & BIT(0);
		if (info.tcpi_reord_seen)
			out.tcpi_flags |= BIT(1); /* TCPCI_FLAG_REORDERING_DETECTED */
		out.tcpi_rto = ti.rto;
		out.tcpi_maxseg = ti.snd_mss;
		out.tcpi_snd_ssthresh = ti.snd_ssthresh;
		out.tcpi_snd_cwnd = ti.snd_cwnd;
		out.tcpi_snd_wnd = ti.snd_wnd;
		out.tcpi_snd_sbbytes = ti.snd_sbbytes;
		out.tcpi_rcv_wnd = ti.rcv_space;
		out.tcpi_rttcur = ti.rttcur;
		out.tcpi_srtt = ti.srtt;
		out.tcpi_rttvar = ti.rttvar;
		out.tcpi_tfo_bits = ti.tfo_bits;
		out.tcpi_txpackets = ti.txpackets;
		out.tcpi_txbytes = ti.txbytes;
		out.tcpi_txretransmitbytes = ti.txretransmitbytes;
		out.tcpi_rxpackets = ti.rxpackets;
		out.tcpi_rxbytes = ti.rxbytes;
		out.tcpi_rxoutoforderbytes = ti.rxoutoforderbytes;
		out.tcpi_txretransmitpackets = ti.txretransmitpackets;
		data = &out;
		len = min_t(u32, len, sizeof(out));
	}
	if (copy_to_user(value, data, len))
		return -EFAULT;
	return put_user(len, length);
}

/* XNU sys/socket_private.h, so_cinforeq64. Preserve input padding. */
struct macho_cinforeq64 {
	u32 cid, flags, ifindex;
	s32 error;
	u64 src;
	u32 src_len, pad1;
	u64 dst;
	u32 dst_len, aux_type;
	u64 aux_data;
	u32 aux_len, pad2;
};

static_assert(sizeof(struct macho_cinforeq64) == 64);
static_assert(offsetof(struct macho_cinforeq64, aux_data) == 48);

#define MACHO_CIF_CONNECTED	0x02
#define MACHO_CIF_BOUND_IF	0x10
#define MACHO_CIF_BOUND_IP	0x20
#define MACHO_CIF_BOUND_PORT	0x40
#define MACHO_CIF_PREFERRED	0x80
#define MACHO_CIAUX_TCP		1

union macho_inet_endpoint {
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
	struct {
		u8 len, family;
	};
};

/*
 * Read the PCB tuple even before connect and after disconnect. getpeername
 * would fail with ENOTCONN instead of returning a zero peer in those states.
 */
static void macho_inet_endpoints(struct sock *sk, union macho_inet_endpoint *src,
				 union macho_inet_endpoint *dst)
{
	const struct inet_sock *inet = inet_sk(sk);

#if IS_ENABLED(CONFIG_IPV6)
	if (sk->sk_family == AF_INET6) {
		src->len = dst->len = sizeof(struct sockaddr_in6);
		src->family = dst->family = DARWIN_AF_INET6;
		src->v6.sin6_port = inet->inet_sport;
		src->v6.sin6_addr = ipv6_addr_any(&sk->sk_v6_rcv_saddr) ?
			inet6_sk(sk)->saddr : sk->sk_v6_rcv_saddr;
		dst->v6.sin6_port = inet->inet_dport;
		dst->v6.sin6_addr = sk->sk_v6_daddr;
		src->v6.sin6_scope_id = ipv6_iface_scope_id(&src->v6.sin6_addr,
							 sk->sk_bound_dev_if);
		dst->v6.sin6_scope_id = ipv6_iface_scope_id(&dst->v6.sin6_addr,
							 sk->sk_bound_dev_if);
		return;
	}
#endif
	src->len = dst->len = sizeof(struct sockaddr_in);
	src->family = dst->family = DARWIN_AF_INET;
	src->v4.sin_port = inet->inet_sport;
	src->v4.sin_addr.s_addr = inet->inet_rcv_saddr ?: inet->inet_saddr;
	dst->v4.sin_port = inet->inet_dport;
	dst->v4.sin_addr.s_addr = inet->inet_daddr;
}

static int macho_conninfo_copy(u64 user, u32 *len, const void *data, u32 size)
{
	if (!*len) {
		*len = size;
	} else if (user) {
		*len = min(*len, size);
		if (copy_to_user(u64_to_user_ptr(user), data, *len))
			return -EFAULT;
	}
	return 0;
}

int macho_inet_getconninfo(struct socket *sock, void __user *arg)
{
	union macho_inet_endpoint src = {}, dst = {};
	struct macho_cinforeq64 req;
	struct macho_inet_path path;
	struct sock *sk = sock->sk;
	bool slow;
	int err;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (!sk_is_inet(sk))
		return -EOPNOTSUPP;
	if (req.cid != 0 && req.cid != 1 && req.cid != U32_MAX)
		return -EINVAL;

	slow = lock_sock_fast(sk);
	path = macho_inet_path(sk);
	req.ifindex = path.ifindex;
	err = READ_ONCE(sk->sk_err); /* Unlike SO_ERROR, do not consume it. */
	req.error = err ? macho_errno(-err) : 0;
	req.flags = 0;
	if ((1U << sk->sk_state) & (TCPF_ESTABLISHED | TCPF_CLOSE_WAIT |
				    TCPF_FIN_WAIT1 | TCPF_FIN_WAIT2 |
				    TCPF_CLOSING | TCPF_LAST_ACK))
		req.flags |= MACHO_CIF_CONNECTED | MACHO_CIF_PREFERRED;
	if (sk->sk_bound_dev_if)
		req.flags |= MACHO_CIF_BOUND_IF;
	/* XNU tests !INP_INADDR_ANY and !INP_ANONPORT. Before the PCB
	 * selects an address or ephemeral port both bits are still clear.
	 */
	if ((sk->sk_userlocks & SOCK_BINDADDR_LOCK) || !inet_sk(sk)->inet_dport)
		req.flags |= MACHO_CIF_BOUND_IP;
	if ((sk->sk_userlocks & SOCK_BINDPORT_LOCK) || !inet_sk(sk)->inet_sport)
		req.flags |= MACHO_CIF_BOUND_PORT;
	macho_inet_endpoints(sk, &src, &dst);
	unlock_sock_fast(sk, slow);

	err = macho_conninfo_copy(req.src, &req.src_len, &src, src.len);
	if (err)
		return err;
	err = macho_conninfo_copy(req.dst, &req.dst_len, &dst, dst.len);
	if (err)
		return err;
	if (sk_is_tcp(sk)) {
		struct macho_tcp_info ti = {};

		req.aux_type = MACHO_CIAUX_TCP;
		if (req.aux_len && req.aux_data) {
			struct tcp_info info;

			tcp_get_info(sk, &info);
			macho_tcp_fill_info(sk, &info, path, &ti);
		}
		err = macho_conninfo_copy(req.aux_data, &req.aux_len, &ti, sizeof(ti));
		if (err)
			return err;
	} else {
		req.aux_type = 0;
		req.aux_len = 0;
	}
	return copy_to_user(arg, &req, sizeof(req)) ? -EFAULT : 0;
}

/* @darwin_option is the untranslated Darwin IPPROTO_TCP option number. */
int macho_tcp_sockopt(struct socket *sock, int darwin_option, void __user *value,
		      unsigned long length_or_pointer, bool set, u32 len)
{
	u32 __user *length = (u32 __user *)length_or_pointer;
	int result = 0, size = sizeof(result), err, linux_option = 0;
	bool millis_from_seconds = false, benign_stub = false;
	struct sock *sk;

	sk = sock->sk;
	if (!sk_is_tcp(sk))
		return -ENOPROTOOPT;

	switch (darwin_option) {
	case 0x01: /* TCP_NODELAY */
		linux_option = TCP_NODELAY;
		break;
	case 0x02: /* TCP_MAXSEG */
		linux_option = TCP_MAXSEG;
		break;
	case 0x04: /* TCP_NOPUSH */
		linux_option = TCP_CORK;
		break;
	case 0x10: /* TCP_KEEPALIVE */
		linux_option = TCP_KEEPIDLE;
		break;
	case 0x20: /* TCP_CONNECTIONTIMEOUT */
	case 0x80: /* TCP_RXT_CONNDROPTIME */
		linux_option = TCP_USER_TIMEOUT;
		millis_from_seconds = true;
		break;
	case 0x101: /* TCP_KEEPINTVL */
		linux_option = TCP_KEEPINTVL;
		break;
	case 0x102: /* TCP_KEEPCNT */
		linux_option = TCP_KEEPCNT;
		break;
	case 0x103: /* TCP_SENDMOREACKS */
		linux_option = TCP_QUICKACK;
		break;
	case 0x105: /* TCP_FASTOPEN */
	case 0x218: /* TCP_FASTOPEN_FORCE_ENABLE */
		linux_option = READ_ONCE(sk->sk_state) == TCP_LISTEN ?
			       TCP_FASTOPEN : TCP_FASTOPEN_CONNECT;
		break;
	case 0x106: /* TCP_CONNECTION_INFO */
	case 0x200: /* TCP_INFO */
		if (set)
			return -ENOPROTOOPT;
		return macho_tcp_get_connection_info(sock, darwin_option == 0x200,
						     value, length, len);
	case 0x201: /* TCP_NOTSENT_LOWAT */
		linux_option = TCP_NOTSENT_LOWAT;
		break;
	case 0x08:  /* TCP_NOOPT */
	case 0x40:  /* PERSIST_TIMEOUT */
	case 0x100: /* TCP_RXT_FINDROP */
	case 0x104: /* TCP_ENABLE_ECN */
	case 0x202: /* TCP_MEASURE_SND_BW */
	case 0x205: /* TCP_ADAPTIVE_READ_TIMEOUT */
	case 0x207: /* TCP_ADAPTIVE_WRITE_TIMEOUT */
	case 0x208: /* TCP_NOTIMEWAIT */
	case 0x209: /* TCP_DISABLE_BLACKHOLE_DETECTION */
	case 0x210: /* TCP_ECN_MODE */
	case 0x211: /* TCP_KEEPALIVE_OFFLOAD */
	case 0x215: /* TCP_RXT_MINIMUM_TIMEOUT */
	case 0x21b: /* TCP_ENABLE_L4S */
		benign_stub = true;
		break;
	default:
		return -ENOPROTOOPT;
	}

	if (darwin_option == 0x08 || darwin_option == 0x40 || darwin_option == 0x208) {
		if (set) {
			if (length_or_pointer < sizeof(int))
				return -EINVAL;
			if (get_user(result, (int __user *)value))
				return -EFAULT;
			if (darwin_option == 0x40 && result < 0)
				return -EINVAL;
			return macho_sock_tcp_set_opt(sk, darwin_option, result);
		}
		result = 0;
		(void)macho_sock_tcp_get_opt(sk, darwin_option, &result);
		len = min_t(u32, len, sizeof(result));
		if (len && copy_to_user(value, &result, len))
			return -EFAULT;
		return put_user(len, length);
	}

	if (benign_stub) {
		if (set) {
			if (length_or_pointer < sizeof(int))
				return -EINVAL;
			return get_user(result, (int __user *)value) ? -EFAULT : 0;
		}
		result = 0;
		len = min_t(u32, len, sizeof(result));
		if (len && copy_to_user(value, &result, len))
			return -EFAULT;
		return put_user(len, length);
	}

	if (set) {
		if (length_or_pointer > INT_MAX)
			return -EINVAL;
		if (millis_from_seconds || darwin_option == 0x201 ||
		    darwin_option == 0x105 || darwin_option == 0x218) {
			if (length_or_pointer < sizeof(int))
				return -EINVAL;
			if (get_user(result, (int __user *)value))
				return -EFAULT;
			if (millis_from_seconds) {
				int secs;

				if (result < 0 || result > INT_MAX / 1000)
					return -EINVAL;
				secs = result;
				err = macho_sock_tcp_set_opt(sk, darwin_option, secs);
				if (err)
					return err;
				result *= 1000;
			} else if (darwin_option == 0x201) {
				if (result < 0)
					return -EINVAL;
				if (result == 0)
					result = U32_MAX;
			} else {
				result = result ? 1 : 0;
			}
			err = do_sock_setsockopt(sock, false, SOL_TCP, linux_option,
						 KERNEL_SOCKPTR(&result), sizeof(result));
			if ((darwin_option == 0x105 || darwin_option == 0x218) &&
			    err == -EOPNOTSUPP)
				return 0;
			return err;
		}
		return do_sock_setsockopt(sock, false, SOL_TCP, linux_option,
					  USER_SOCKPTR(value), length_or_pointer);
	}

	if (millis_from_seconds && macho_sock_tcp_get_opt(sk, darwin_option, &result)) {
		len = min_t(u32, len, sizeof(result));
		if (len && copy_to_user(value, &result, len))
			return -EFAULT;
		return put_user(len, length);
	}

	err = security_socket_getsockopt(sock, SOL_TCP, linux_option);
	if (err)
		return err;
	err = do_tcp_getsockopt(sk, SOL_TCP, linux_option, KERNEL_SOCKPTR(&result),
				KERNEL_SOCKPTR(&size));
	err = BPF_CGROUP_RUN_PROG_GETSOCKOPT_KERN(sk, SOL_TCP, linux_option, &result,
						  &size, err);
	if (err)
		return err;
	if (size < 0 || size > sizeof(result))
		return -EINVAL;
	if (size < sizeof(result))
		memset((u8 *)&result + size, 0, sizeof(result) - size);
	if (darwin_option == 0x01 && result)
		result = 0x4; /* Darwin TF_NODELAY */
	else if (millis_from_seconds && result > 0)
		result /= 1000;
	else if (darwin_option == 0x201 && (u32)result == U32_MAX)
		result = 0;
	len = min_t(u32, len, size);
	if (len && copy_to_user(value, &result, len))
		return -EFAULT;
	return put_user(len, length);
}
