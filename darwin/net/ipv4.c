// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin IPv4 ICMP dgram (ping) and raw socket header synthesis and STRIPHDR.
 */
#include <linux/bitops.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/errno.h>
#include <linux/icmp.h>
#include <linux/ip.h>
#include <linux/net.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/socket.h>
#include <linux/uio.h>
#include <net/checksum.h>
#include <net/ip.h>
#include <net/sock.h>

static inline bool darwin_net_current(void)
{
	return darwin_task_ro(current)->bsd_dispatch || darwin_mm_is_macho(current->mm);
}

bool darwin_ping_allow_unpriv(void)
{
	/* XNU icmp_dgram_attach allows unprivileged SOCK_DGRAM ICMP sockets. */
	return darwin_net_current();
}

void darwin_ping_v4_save_id(struct sock *sk, __be16 id)
{
	if (darwin_net_current() && sk->sk_socket) {
		struct darwin_socket *ds = darwin_socket_ensure_atomic(sk->sk_socket);

		if (ds)
			WRITE_ONCE(ds->icmp_id, id);
	}
}

bool darwin_ping_v4_recvmsg(struct sock *sk, struct sk_buff *skb, int family,
			    struct msghdr *msg, size_t len,
			    int *copied_out, int *err_out)
{
	const struct darwin_socket *ds;
	bool strip;
	size_t hdr_len, total, chunk, icmp_copied, copied;
	__be16 saved_id;
	int err = 0;

	if (family != AF_INET || !darwin_net_current() || !sk->sk_socket)
		return false;

	ds = darwin_socket_ro(sk->sk_socket);
	strip = READ_ONCE(ds->striphdr);
	hdr_len = strip ? 0 : sizeof(struct iphdr);
	total = hdr_len + skb->len;
	saved_id = READ_ONCE(ds->icmp_id);

	copied = total;
	if (copied > len) {
		msg->msg_flags |= MSG_TRUNC;
		copied = len;
	}
	if (!strip && copied > 0) {
		struct iphdr iph = *ip_hdr(skb);

		iph.ihl = sizeof(struct iphdr) >> 2;
		/* XNU ip_icmp.c delivers ip_len = ICMP payload length in host order. */
		iph.tot_len = (__force __be16)(u16)skb->len;
		iph.frag_off = (__force __be16)ntohs(iph.frag_off);
		chunk = min_t(size_t, copied, sizeof(iph));
		if (copy_to_iter(&iph, chunk, &msg->msg_iter) != chunk) {
			*err_out = -EFAULT;
			return true;
		}
	}
	icmp_copied = copied > hdr_len ? copied - hdr_len : 0;
	if (icmp_copied > 0) {
		struct icmphdr icmph;
		size_t head = min_t(size_t, icmp_copied, sizeof(icmph));

		if (skb->len >= sizeof(icmph) &&
		    !skb_copy_bits(skb, 0, &icmph, sizeof(icmph))) {
			if ((icmph.type == ICMP_ECHOREPLY || icmph.type == ICMP_ECHO) &&
			    saved_id && icmph.un.echo.id != saved_id) {
				__sum16 csum = icmph.checksum;
				__wsum diff = csum_add(csum_unfold(csum),
						       (__force __wsum)(u16)~icmph.un.echo.id);

				diff = csum_add(diff, (__force __wsum)saved_id);
				icmph.un.echo.id = saved_id;
				icmph.checksum = csum_fold(diff);
			}
			if (copy_to_iter(&icmph, head, &msg->msg_iter) != head) {
				*err_out = -EFAULT;
				return true;
			}
			if (icmp_copied > head)
				err = skb_copy_datagram_msg(skb, head, msg,
							    icmp_copied - head);
		} else {
			err = skb_copy_datagram_msg(skb, 0, msg, icmp_copied);
		}
	}
	*copied_out = copied;
	*err_out = err;
	return true;
}

void darwin_raw_send_hdrinc(struct iphdr *iph)
{
	/* BSD/Darwin IP_HDRINCL callers supply ip_off in host byte order. */
	if (darwin_net_current())
		iph->frag_off = htons((__force u16)iph->frag_off);
}

bool darwin_raw_recvmsg(struct sock *sk, struct sk_buff *skb,
			struct msghdr *msg, size_t len,
			size_t *copied_out, int *err_out)
{
	unsigned int iphlen;
	bool strip;
	size_t copied;
	int err = 0;

	if (!darwin_net_current() || !sk->sk_socket)
		return false;

	iphlen = ip_hdrlen(skb);
	strip = READ_ONCE(darwin_socket_ro(sk->sk_socket)->striphdr);

	if (strip && skb->len >= iphlen) {
		size_t payload = skb->len - iphlen;

		copied = payload;
		if (len < copied) {
			msg->msg_flags |= MSG_TRUNC;
			copied = len;
		}
		*copied_out = copied;
		*err_out = skb_copy_datagram_msg(skb, iphlen, msg, copied);
		return true;
	}
	if (!strip && skb->len >= sizeof(struct iphdr) && iphlen >= sizeof(struct iphdr)) {
		struct iphdr iph;
		size_t head_copy;

		copied = skb->len;
		if (len < copied) {
			msg->msg_flags |= MSG_TRUNC;
			copied = len;
		}
		if (skb_copy_bits(skb, 0, &iph, sizeof(iph))) {
			*err_out = -EFAULT;
			return true;
		}
		/* XNU rip_input converts ip_len (minus hlen) and ip_off to host order. */
		iph.tot_len = (__force __be16)(u16)(skb->len > iphlen ? skb->len - iphlen : 0);
		iph.frag_off = (__force __be16)ntohs(iph.frag_off);
		head_copy = min_t(size_t, copied, sizeof(iph));
		if (copy_to_iter(&iph, head_copy, &msg->msg_iter) != head_copy) {
			*err_out = -EFAULT;
			return true;
		}
		if (copied > head_copy)
			err = skb_copy_datagram_msg(skb, head_copy, msg, copied - head_copy);
		*copied_out = copied;
		*err_out = err;
		return true;
	}
	return false;
}
