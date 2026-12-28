/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_HID_H
#define _LINUX_MACHO_HID_H

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/types.h>

#define MACHO_HID_POINTER_NAME_LEN 128
#define MACHO_HID_DESKTOP_USAGE_PAGE 1
#define MACHO_HID_MOUSE_USAGE 2
#define MACHO_HID_KEYBOARD_USAGE 6
#define MACHO_HID_KEY_USAGE_PAGE 7

struct macho_hid_pointer_info {
	u64 cookie;
	u16 bustype;
	u16 vendor;
	u16 product;
	u16 version;
	u32 buttons;
	char name[MACHO_HID_POINTER_NAME_LEN];
	u16 usage_page;
	u16 usage;
	bool built_in;
};

struct macho_hid_pointer_report {
	/* Relative counts, or normalized 16.16 positions for absolute devices. */
	s32 x, y;
	bool absolute;
	u32 buttons, changed;
	u16 key_usage;
	bool key_down;
	u64 time_ns;
};

struct macho_hid_pointer_subscription;

#if IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_INPUT)
/* At least one registered keyboard or pointer is available. */
bool macho_hid_available(void);
/* Copy the first connected pointer whose cookie is greater than @after. */
bool macho_hid_pointer_next(u64 after, struct macho_hid_pointer_info *info);
bool macho_hid_pointer_get(u64 cookie, struct macho_hid_pointer_info *info);
/* Enumerate connected pointers and keyboards by their service cookie. */
bool macho_hid_service_next(u64 after, struct macho_hid_pointer_info *info);
bool macho_hid_service_get(u64 cookie, struct macho_hid_pointer_info *info);
u64 macho_hid_pointer_topology_version(void);
u64 macho_hid_idle_ns(void);
/*
 * Subscription operations may sleep. The callback runs in input atomic context
 * and must not call subscription operations. Unsubscribe also frees subscriptions
 * whose devices have disconnected, and waits for any running callback.
 * Subscribe returns a subscription or an ERR_PTR().
 */
struct macho_hid_pointer_subscription *
macho_hid_pointer_subscribe(u64 cookie,
			    void (*report)(void *context,
				   const struct macho_hid_pointer_report *packet),
			    void *context);
void macho_hid_pointer_unsubscribe(struct macho_hid_pointer_subscription *sub);
#else
static inline bool macho_hid_available(void)
{
	return false;
}

static inline bool macho_hid_pointer_next(u64 after, struct macho_hid_pointer_info *info)
{
	return false;
}

static inline bool macho_hid_pointer_get(u64 cookie, struct macho_hid_pointer_info *info)
{
	return false;
}

static inline bool macho_hid_service_next(u64 after, struct macho_hid_pointer_info *info)
{
	return false;
}

static inline bool macho_hid_service_get(u64 cookie, struct macho_hid_pointer_info *info)
{
	return false;
}

static inline u64 macho_hid_pointer_topology_version(void)
{
	return 0;
}

static inline struct macho_hid_pointer_subscription *
macho_hid_pointer_subscribe(u64 cookie,
			    void (*report)(void *context,
				   const struct macho_hid_pointer_report *packet),
			    void *context)
{
	return ERR_PTR(-ENODEV);
}

static inline void macho_hid_pointer_unsubscribe(struct macho_hid_pointer_subscription *sub)
{
}

static inline u64 macho_hid_idle_ns(void)
{
	return 0;
}
#endif

#endif /* _LINUX_MACHO_HID_H */
