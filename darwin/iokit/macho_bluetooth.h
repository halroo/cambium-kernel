/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_MACHO_BLUETOOTH_H
#define _DARWIN_MACHO_BLUETOOTH_H

#include <linux/types.h>

#if IS_ENABLED(CONFIG_BT)
u64 macho_bluetooth_cookie(void);
int macho_io_bluetooth_changed(void);
#else
static inline u64 macho_bluetooth_cookie(void) { return 0; }
#endif

static inline bool macho_bluetooth_present(void)
{
	return macho_bluetooth_cookie() != 0;
}
#endif
