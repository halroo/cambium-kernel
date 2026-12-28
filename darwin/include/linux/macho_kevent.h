/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_KEVENT_H
#define _LINUX_MACHO_KEVENT_H

#include <linux/errno.h>

#define DARWIN_SIOCGKEVID	0x40046501U
#define DARWIN_SIOCSKEVFILT	0x800c6502U
#define DARWIN_SIOCGKEVFILT	0x400c6503U
#define DARWIN_SIOCGKEVVENDOR	0xc0cc6504U

struct file;
struct net;

#if defined(CONFIG_NET) && defined(CONFIG_BINFMT_MACHO)
int macho_kevent_socket(int flags);
long macho_kevent_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
void macho_kevent_post_raw(struct net *net, u32 vendor, u32 kev_class,
			   u32 subclass, u32 code, const void *payload,
			   size_t size);
#else
static inline int macho_kevent_socket(int flags)
{
	return -EAFNOSUPPORT;
}

static inline long macho_kevent_ioctl(struct file *file, unsigned int cmd,
				      unsigned long arg)
{
	return -ENOTTY;
}

static inline void macho_kevent_post_raw(struct net *net, u32 vendor,
					 u32 kev_class, u32 subclass, u32 code,
					 const void *payload, size_t size)
{
}
#endif

#endif /* _LINUX_MACHO_KEVENT_H */
