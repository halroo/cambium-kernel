/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_ROUTE_H
#define _LINUX_MACHO_ROUTE_H

#include <linux/errno.h>
#include <linux/types.h>

struct net;

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_NET)
long macho_route_sysctl(const int *mib, unsigned int namelen,
			void __user *old, size_t __user *oldlen,
			const void __user *new, size_t newlen);
ssize_t macho_route_lookup_msg(struct net *net, const u8 *req, size_t req_len,
			       u8 *out, size_t out_cap);
#else
static inline long macho_route_sysctl(const int *mib, unsigned int namelen,
				     void __user *old, size_t __user *oldlen,
				     const void __user *new, size_t newlen)
{
	return -ENOSYS;
}

static inline ssize_t macho_route_lookup_msg(struct net *net, const u8 *req,
					     size_t req_len, u8 *out, size_t out_cap)
{
	return -ENOSYS;
}
#endif
#endif
