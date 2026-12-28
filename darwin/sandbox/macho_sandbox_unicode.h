/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_SANDBOX_UNICODE_H
#define _FS_MACHO_SANDBOX_UNICODE_H

#include <linux/types.h>

/*
 * Normalize a resolved pathname to Unicode 17 canonical caseless form.
 * Output is not NUL-terminated. Discard it on error, including -ENOSPC.
 */
int macho_sandbox_normalize_path(const char *input, size_t length, char *out,
				size_t capacity, size_t *written);

#endif /* _FS_MACHO_SANDBOX_UNICODE_H */
