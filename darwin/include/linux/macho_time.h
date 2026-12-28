/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_TIME_H
#define _LINUX_MACHO_TIME_H

#include <linux/types.h>

struct timekeeper;
struct timezone;

long macho_gettimeofday(void __user *timeval, struct timezone __user *timezone,
			u64 __user *absolute);
long macho_settimeofday(const void __user *timeval,
			const struct timezone __user *timezone);
long macho_adjtime(const void __user *delta, void __user *olddelta);
long macho_ntp_adjtime(void __user *timex);

#ifdef CONFIG_BINFMT_MACHO
void macho_update_commpage_time(const struct timekeeper *tk);
void macho_touch_approx_time(void);
void macho_publish_raw_time(u64 raw_ns);
#else
static inline void macho_update_commpage_time(const struct timekeeper *tk) {}
static inline void macho_touch_approx_time(void) {}
static inline void macho_publish_raw_time(u64 raw_ns) {}
#endif
#endif
