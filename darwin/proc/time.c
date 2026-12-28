// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/ktime.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_time.h>
#include <linux/math64.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/spinlock.h>
#include <linux/time.h>
#include <linux/timekeeping.h>
#include <linux/timex.h>
#include <linux/uaccess.h>

struct macho_timeval {
	s64 seconds;
	s32 microseconds;
	u32 reserved;
};

struct macho_timex {
	u32 modes;
	u32 reserved;
	s64 offset;
	s64 freq;
	s64 maxerror;
	s64 esterror;
	s32 status;
	u32 status_padding;
	s64 constant;
	s64 precision;
	s64 tolerance;
	s64 ppsfreq;
	s64 jitter;
	s32 shift;
	u32 shift_padding;
	s64 stabil;
	s64 jitcnt;
	s64 calcnt;
	s64 errcnt;
	s64 stbcnt;
};

static_assert(sizeof(struct macho_timeval) == 16);
static_assert(sizeof(struct macho_timex) == 136);

/* Darwin's timezone is independent of the Linux boot-time clock warp. */
static DEFINE_SPINLOCK(macho_timezone_lock);
static struct timezone macho_timezone;
static bool macho_timezone_set;

static int macho_time_authorize(void)
{
	static const char entitlement[] = "com.apple.private.settime";
	int ret;

	/* XNU's entitlement exception uses verified executable metadata. */
	if (macho_sandbox_entitlement(current->mm, entitlement,
				      sizeof(entitlement) - 1) == 1)
		return 0;

	ret = macho_sandbox_check_op(MACHO_SB_OP_SYSTEM_SET_TIME);
	if (ret)
		return ret;

	return uid_eq(current_euid(), GLOBAL_ROOT_UID) ? 0 : -EPERM;
}

/* The third argument optionally returns the absolute clock at the same instant. */
long macho_gettimeofday(void __user *timeval, struct timezone __user *timezone,
			u64 __user *absolute)
{
	struct system_time_snapshot sample;

	if (absolute) {
		ktime_get_snapshot_id(CLOCK_REALTIME, &sample);
		if (!sample.valid)
			return -EIO;
	}
	if (timeval) {
		struct timespec64 ts;
		struct macho_timeval value = {};

		if (absolute)
			ts = ktime_to_timespec64(sample.systime);
		else
			ktime_get_real_ts64(&ts);
		value.seconds = ts.tv_sec;
		value.microseconds = ts.tv_nsec / NSEC_PER_USEC;
		if (copy_to_user(timeval, &value, sizeof(value)))
			return -EFAULT;
	}
	if (timezone) {
		struct timezone value;

		spin_lock(&macho_timezone_lock);
		value = macho_timezone_set ? macho_timezone : sys_tz;
		spin_unlock(&macho_timezone_lock);
		if (copy_to_user(timezone, &value, sizeof(value)))
			return -EFAULT;
	}
	if (absolute && put_user((u64)ktime_to_ns(sample.monoraw), absolute))
		return -EFAULT;
	return 0;
}

long macho_settimeofday(const void __user *timeval,
			const struct timezone __user *timezone)
{
	struct timespec64 ts;
	struct timezone tz;
	int ret;

	ret = macho_time_authorize();
	if (ret)
		return ret;
	if (timeval) {
		struct macho_timeval value;

		if (copy_from_user(&value, timeval, sizeof(value)))
			return -EFAULT;
		if (value.seconds < 0 || value.microseconds < 0 ||
		    check_add_overflow(value.seconds, value.microseconds / USEC_PER_SEC,
				       &ts.tv_sec))
			return -EPERM;
		ts.tv_nsec = (value.microseconds % USEC_PER_SEC) * NSEC_PER_USEC;
	}
	if (timezone && copy_from_user(&tz, timezone, sizeof(tz)))
		return -EFAULT;

	ret = security_settime64(timeval ? &ts : NULL, timezone ? &tz : NULL);
	if (ret)
		return ret;
	if (timeval) {
		ret = do_settimeofday64(&ts);
		if (ret)
			return ret;
	}
	if (timezone) {
		spin_lock(&macho_timezone_lock);
		macho_timezone = tz;
		macho_timezone_set = true;
		spin_unlock(&macho_timezone_lock);
	}
	return 0;
}

long macho_adjtime(const void __user *delta, void __user *olddelta)
{
	struct __kernel_timex tx = { .modes = ADJ_ADJTIME | ADJ_OFFSET_SINGLESHOT };
	struct macho_timeval value;
	s64 seconds;
	int ret;

	ret = macho_time_authorize();
	if (ret)
		return ret;
	if (copy_from_user(&value, delta, sizeof(value)))
		return -EFAULT;
	if (check_mul_overflow(value.seconds, (s64)USEC_PER_SEC, &seconds) ||
	    check_add_overflow(seconds, value.microseconds, &tx.offset))
		return -ERANGE;
	ret = security_settime64(NULL, NULL);
	if (ret)
		return ret;
	ret = do_adjtimex(&tx);
	if (ret < 0)
		return ret;
	if (olddelta) {
		value = (struct macho_timeval){};
		value.seconds = div_s64_rem(tx.offset, USEC_PER_SEC, &value.microseconds);
		if (value.microseconds < 0) {
			value.seconds--;
			value.microseconds += USEC_PER_SEC;
		}
		if (copy_to_user(olddelta, &value, sizeof(value)))
			return -EFAULT;
	}
	return 0;
}

/* These Darwin mode bits agree with the native values and units. */
#define MACHO_NTP_MODES (ADJ_FREQUENCY | ADJ_MAXERROR | ADJ_ESTERROR | ADJ_MICRO | ADJ_NANO)
#define MACHO_NTP_STATUS (STA_PLL | STA_FLL | STA_UNSYNC | STA_FREQHOLD | \
			  STA_CLOCKERR | STA_NANO | STA_MODE | STA_CLK)
#define MACHO_NTP_FREQ_LIMIT ((s64)MAXFREQ * (1 << 16) / NSEC_PER_USEC)

long macho_ntp_adjtime(void __user *timex)
{
	struct __kernel_timex tx = {};
	struct macho_timex input, output;
	int ret;

	if (copy_from_user(&input, timex, sizeof(input)))
		return -EFAULT;
	if (input.modes) {
		ret = macho_time_authorize();
		if (ret)
			return ret;
		ret = security_settime64(NULL, NULL);
		if (ret)
			return ret;

		/* Do not forward Linux-specific mode bits or silently clamp error estimates. */
		if (input.modes & ~MACHO_NTP_MODES)
			return -EOPNOTSUPP;
		if (((input.modes & ADJ_MAXERROR) &&
		     (input.maxerror < 0 || input.maxerror > NTP_PHASE_LIMIT)) ||
		    ((input.modes & ADJ_ESTERROR) &&
		     (input.esterror < 0 || input.esterror > NTP_PHASE_LIMIT)))
			return -ERANGE;
		tx.modes = input.modes;
		tx.freq = clamp_t(s64, input.freq, -MACHO_NTP_FREQ_LIMIT, MACHO_NTP_FREQ_LIMIT);
		tx.maxerror = input.maxerror;
		tx.esterror = input.esterror;
	}
	ret = do_adjtimex(&tx);
	if (ret < 0)
		return ret;

	output = (struct macho_timex){
		.modes = input.modes,
		.offset = tx.offset,
		.freq = tx.freq,
		.maxerror = tx.maxerror,
		.esterror = tx.esterror,
		.status = tx.status & MACHO_NTP_STATUS,
		.constant = tx.constant,
		.precision = tx.status & STA_NANO ? tx.precision : tx.precision / NSEC_PER_USEC,
		.tolerance = MAXFREQ * ((1 << 16) / NSEC_PER_USEC),
	};
	if (copy_to_user(timex, &output, sizeof(output)))
		return -EFAULT;
	return output.status & (STA_UNSYNC | STA_CLOCKERR) ? TIME_ERROR : TIME_OK;
}
