/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_CORE_MACHO_UNIXLIB_H
#define _DARWIN_CORE_MACHO_UNIXLIB_H

#include <linux/types.h>
#include <uapi/linux/macho_unixlib.h>

struct darwin_task;
struct mm_struct;
struct path;

bool darwin_unixlib_enter_syscall(struct mm_struct *mm, struct darwin_task *dt,
				  unsigned long ip);
int darwin_unixlib_bootstrap(const char *host_relpath,
			     struct darwin_unixlib_boot *out);
int darwin_unixlib_open_in_root(const char *relpath, int flags);
bool darwin_unixlib_root_ready(void);

#endif /* _DARWIN_CORE_MACHO_UNIXLIB_H */
