/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_MACHO_UNIXLIB_H
#define _UAPI_LINUX_MACHO_UNIXLIB_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define DARWIN_UNIXLIB_ABI_VERSION 1
#define DARWIN_UNIXLIB_PATH_MAX 256

struct darwin_unixlib_root_req {
	__u32 abi_version;
	__u32 flags;
	char path[DARWIN_UNIXLIB_PATH_MAX];
};

struct darwin_unixlib_boot {
	__u32 abi_version;
	__u32 reserved0;
	__u64 interp_base;
	__u64 interp_entry;
	__u64 host_base;
	__u64 host_entry;
	__u64 host_phdr;
	__u16 host_phent;
	__u16 host_phnum;
	__s32 render_fd;
};

struct darwin_unixlib_boot_req {
	__u32 abi_version;
	__u32 flags;
	char host_path[DARWIN_UNIXLIB_PATH_MAX];
	struct darwin_unixlib_boot out;
};

#define DARWIN_UNIXLIB_SET_ROOT		_IOW('U', 0, struct darwin_unixlib_root_req)
#define DARWIN_UNIXLIB_BOOTSTRAP	_IOWR('U', 1, struct darwin_unixlib_boot_req)

#endif /* _UAPI_LINUX_MACHO_UNIXLIB_H */
