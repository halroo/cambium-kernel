/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_POSIX_SEM_H
#define _LINUX_MACHO_POSIX_SEM_H

#include <linux/types.h>

#define DARWIN_PSEM_OPEN	0x0200010c
#define DARWIN_PSEM_CLOSE	0x0200010d
#define DARWIN_PSEM_UNLINK	0x0200010e
#define DARWIN_PSEM_WAIT	0x0200010f
#define DARWIN_PSEM_TRYWAIT	0x02000110
#define DARWIN_PSEM_POST	0x02000111
#define DARWIN_PSEM_WAIT_NOCANCEL	0x020001a4

long macho_posix_sem_open(const char __user *name, int flags, umode_t mode, int value);
long macho_posix_sem_unlink(const char __user *name);
int macho_posix_sem_close(unsigned int fd);
int macho_posix_sem_post(unsigned int fd);
int macho_posix_sem_wait(unsigned int fd, bool try_only, bool cancelable);

#endif
