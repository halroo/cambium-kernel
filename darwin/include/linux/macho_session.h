/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SESSION_H
#define _LINUX_MACHO_SESSION_H

#include <linux/compiler_types.h>
#include <linux/errno.h>

struct pid;
#ifdef CONFIG_BINFMT_MACHO
long macho_getlogin(void __user *dst, unsigned int size);
long macho_setlogin(const char __user *src);
#else
static inline long macho_getlogin(void __user *dst, unsigned int size) { return -ENOSYS; }
static inline long macho_setlogin(const char __user *src) { return -ENOSYS; }
#endif
#endif
