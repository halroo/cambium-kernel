/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SANDBOX_TICKET_H
#define _LINUX_MACHO_SANDBOX_TICKET_H

#include <linux/limits.h>
#include <linux/types.h>

#define MACHO_SANDBOX_GENERIC_CLASS_MAX 128

struct path;

enum macho_sandbox_ticket_type {
	MACHO_TICKET_FILE_READ,
	MACHO_TICKET_GENERIC,
	MACHO_TICKET_MACH,
	MACHO_TICKET_DIRECTORY_READ,
	MACHO_TICKET_FILE_READ_WRITE,
	MACHO_TICKET_DIRECTORY_READ_WRITE,
	MACHO_TICKET_IOKIT_CLASS,
	MACHO_TICKET_NAMED_FILE,
	MACHO_TICKET_NAMED_DIRECTORY,
};

enum macho_sandbox_ticket_bind_mode {
	MACHO_TICKET_BIND_NONE = 0,
	MACHO_TICKET_BIND_PID = 1,
	MACHO_TICKET_BIND_AUDIT = 3,
};

struct macho_sandbox_ticket_bind {
	u8 mode;
	u32 pid;
	u32 pidversion;
};

static inline bool macho_sandbox_file_ticket(enum macho_sandbox_ticket_type type)
{
	return type == MACHO_TICKET_FILE_READ || type == MACHO_TICKET_FILE_READ_WRITE ||
	       type == MACHO_TICKET_DIRECTORY_READ || type == MACHO_TICKET_DIRECTORY_READ_WRITE;
}

/* Bounded Mach service and IOKit registry class names, including NUL. */
#define MACHO_SANDBOX_RESOURCE_NAME_MAX 256
#define MACHO_SANDBOX_NAMED_KEY_MAX \
	(2 + MACHO_SANDBOX_GENERIC_CLASS_MAX + MACHO_SANDBOX_RESOURCE_NAME_MAX - 1)

/* Two hexadecimal digits, the class, and a terminated canonical pathname. */
#define MACHO_SANDBOX_FILE_KEY_MAX (2 + MACHO_SANDBOX_GENERIC_CLASS_MAX - 1 + PATH_MAX)
/* 25F71 libsandbox's issue buffer, including the terminating NUL. */
#define MACHO_SANDBOX_TICKET_MAX 0x3ff0

char *macho_sandbox_ticket_encode_bound(enum macho_sandbox_ticket_type type,
					const char *resource,
					const struct path *root,
					const struct macho_sandbox_ticket_bind *bind);
char *macho_sandbox_named_ticket_encode_bound(enum macho_sandbox_ticket_type type,
					      const char *class, const char *name,
					      const struct path *root,
					      const struct macho_sandbox_ticket_bind *bind);
char *macho_sandbox_named_path_ticket_encode(bool is_dir, const char *class,
					     const char *path,
					     const struct path *root,
					     const struct macho_sandbox_ticket_bind *bind);

static inline char *macho_sandbox_ticket_encode(enum macho_sandbox_ticket_type type,
						const char *resource,
						const struct path *root)
{
	return macho_sandbox_ticket_encode_bound(type, resource, root, NULL);
}

static inline char *macho_sandbox_named_ticket_encode(enum macho_sandbox_ticket_type type,
						      const char *class,
						      const char *name,
						      const struct path *root)
{
	return macho_sandbox_named_ticket_encode_bound(type, class, name, root, NULL);
}

static inline char *macho_sandbox_named_file_ticket_encode(const char *class,
							   const char *path,
							   const struct path *root)
{
	return macho_sandbox_named_path_ticket_encode(false, class, path, root, NULL);
}

int macho_sandbox_named_ticket_key(const char *class, const char *name,
				   char key[MACHO_SANDBOX_NAMED_KEY_MAX]);
char *macho_sandbox_ticket_decode_bound(const char *token, const struct path *root,
					enum macho_sandbox_ticket_type *type,
					struct macho_sandbox_ticket_bind *bind_out);

static inline char *macho_sandbox_ticket_decode(const char *token,
						const struct path *root,
						enum macho_sandbox_ticket_type *type)
{
	return macho_sandbox_ticket_decode_bound(token, root, type, NULL);
}

#endif
