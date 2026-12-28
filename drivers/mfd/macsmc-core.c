// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Apple SMC core framework
 * Copyright (C) 2026 Atharva Tiwari <atharvatiwarilinuxdev@gmail.com>
 */

#include <linux/bitfield.h>
#include <linux/byteorder/generic.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/mfd/core.h>
#include <linux/mfd/macsmc.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/unaligned.h>

static const struct mfd_cell apple_smc_rtkit_devs[] = {
	MFD_CELL_NAME("macsmc-input"),
	MFD_CELL_NAME("macsmc-power"),
	MFD_CELL_OF("macsmc-gpio", NULL, NULL, 0, 0, "apple,smc-gpio"),
	MFD_CELL_OF("macsmc-hwmon", NULL, NULL, 0, 0, "apple,smc-hwmon"),
	MFD_CELL_OF("macsmc-reboot", NULL, NULL, 0, 0, "apple,smc-reboot"),
	MFD_CELL_OF("macsmc-rtc", NULL, NULL, 0, 0, "apple,smc-rtc"),
};

/*
 * There isn't device tree on acpi backend, so we need to use
 * apple_smc_key_exists to register mfd devs
 */
static const struct mfd_cell apple_smc_acpi_common[] = {
	MFD_CELL_NAME("macsmc-hwmon"),
	MFD_CELL_NAME("macsmc-power"),
};

static const struct mfd_cell apple_smc_acpi_rtc[] = {
	MFD_CELL_NAME("macsmc-rtc"),
};

static const struct mfd_cell apple_smc_acpi_wdt[] = {
	MFD_CELL_NAME("macsmc-wdt"),
};

int apple_smc_read(struct apple_smc *smc, smc_key key, void *buf, size_t size)
{
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	guard(mutex)(&smc->mutex);
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	if (smc->fallback_key_count && key == SMC_KEY(#KEY)) {
		__be32 be_cnt;

		if (size != sizeof(be_cnt))
			return -EINVAL;
		be_cnt = cpu_to_be32(smc->key_count);
		memcpy(buf, &be_cnt, sizeof(be_cnt));
		return sizeof(be_cnt);
	}
	return smc->be->read(smc->be_cookie, key, buf, size);
}
EXPORT_SYMBOL(apple_smc_read);

static bool apple_smc_baremetal_block_write(smc_key key, const void *buf, size_t size)
{
	if (!IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF))
		return false;
	if (!buf || !size)
		return true;

	switch (key) {
	case __SMC_KEY('M', 'B', 'S', 'E'): {
		u32 raw, be;

		if (size != sizeof(u32))
			return true;
		raw = get_unaligned((const u32 *)buf);
		be = get_unaligned_be32(buf);
		if (raw == SMC_KEY(phra) || raw == SMC_KEY(rest) ||
		    raw == SMC_KEY(panb) || raw == SMC_KEY(pane) ||
		    be == SMC_KEY(phra) || be == SMC_KEY(rest) ||
		    be == SMC_KEY(panb) || be == SMC_KEY(pane))
			return false;
		pr_warn_ratelimited("baremetal-hw-guard: blocking SMC MBSE poweroff/sleep write (0x%08x)\n",
				    raw);
		return true;
	}
	case __SMC_KEY('C', 'H', '0', 'I'):
	case __SMC_KEY('C', 'H', '0', 'C'):
	case __SMC_KEY('C', 'H', 'T', 'E'):
	case __SMC_KEY('C', 'H', '0', 'B'):
	case __SMC_KEY('C', 'H', '0', 'K'):
		if (memchr_inv(buf, 0, size)) {
			pr_warn_ratelimited("baremetal-hw-guard: blocking non-zero SMC charge-inhibit write (key=0x%08x)\n",
					    key);
			return true;
		}
		return false;
	case __SMC_KEY('O', 'S', 'W', 'D'):
		if (!memchr_inv(buf, 0, size)) {
			pr_warn_ratelimited("baremetal-hw-guard: blocking zero write to SMC OSWD watchdog\n");
			return true;
		}
		return false;
	default:
		return false;
	}
}

int apple_smc_write(struct apple_smc *smc, smc_key key, const void *buf, size_t size)
{
	if (apple_smc_baremetal_block_write(key, buf, size))
		return -EPERM;
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	guard(mutex)(&smc->mutex);
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	return smc->be->write(smc->be_cookie, key, buf, size);
}
EXPORT_SYMBOL(apple_smc_write);

int apple_smc_enter_atomic(struct apple_smc *smc)
{
	WRITE_ONCE(smc->atomic_mode, true);
	guard(mutex)(&smc->mutex);
	return smc->be->enter_atomic(smc->be_cookie);
}
EXPORT_SYMBOL(apple_smc_enter_atomic);

int apple_smc_write_atomic(struct apple_smc *smc, smc_key key, const void *buf, size_t size)
{
	unsigned long flags = 0;
	bool locked;
	int ret, wait_us;

	if (apple_smc_baremetal_block_write(key, buf, size))
		return -EPERM;

	WRITE_ONCE(smc->atomic_mode, true);
	for (wait_us = 0; wait_us < 50000 && mutex_is_locked(&smc->mutex); wait_us += 100)
		udelay(100);

	locked = spin_trylock_irqsave(&smc->lock, flags);
	if (!locked && !oops_in_progress && system_state < SYSTEM_RESTART) {
		spin_lock_irqsave(&smc->lock, flags);
		locked = true;
	}
	ret = smc->be->write_atomic(smc->be_cookie, key, buf, size);
	if (locked)
		spin_unlock_irqrestore(&smc->lock, flags);
	return ret;
}
EXPORT_SYMBOL(apple_smc_write_atomic);

int apple_smc_rw(struct apple_smc *smc, smc_key key, const void *wbuf, size_t wsize,
		void *rbuf, size_t rsize)
{
	if (apple_smc_baremetal_block_write(key, wbuf, wsize))
		return -EPERM;
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	guard(mutex)(&smc->mutex);
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	return smc->be->rw(smc->be_cookie, key, wbuf, wsize, rbuf, rsize);
}
EXPORT_SYMBOL(apple_smc_rw);

int apple_smc_get_key_by_index(struct apple_smc *smc, int index, smc_key *key)
{
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	guard(mutex)(&smc->mutex);
	int ret;

	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	if (smc->fallback_key_count) {
		if (index < 0 || (u32)index >= smc->fallback_key_count)
			return -EINVAL;
		*key = smc->fallback_keys[index].key;
		return 0;
	}

	ret = smc->be->get_key_by_index(smc->be_cookie, index, key);
	*key = swab32(*key);

	return ret;
}
EXPORT_SYMBOL(apple_smc_get_key_by_index);

int apple_smc_get_key_info(struct apple_smc *smc, smc_key key, struct apple_smc_key_info *info)
{
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	guard(mutex)(&smc->mutex);
	if (unlikely(READ_ONCE(smc->atomic_mode)))
		return -EBUSY;
	if (smc->fallback_key_count) {
		for (u32 i = 0; i < smc->fallback_key_count; i++) {
			if (smc->fallback_keys[i].key != key)
				continue;
			if (info) {
				info->type_code = smc->fallback_keys[i].type_code;
				info->size = smc->fallback_keys[i].size;
				info->flags = smc->fallback_keys[i].flags;
			}
			return 0;
		}
		return -ENOENT;
	}
	return smc->be->get_key_info(smc->be_cookie, key, info);
}
EXPORT_SYMBOL(apple_smc_get_key_info);

static DEFINE_MUTEX(apple_smc_primary_lock);
static struct apple_smc *apple_smc_primary;

struct apple_smc *apple_smc_get_primary(void)
{
	struct apple_smc *smc;

	guard(mutex)(&apple_smc_primary_lock);
	smc = apple_smc_primary;
	if (smc)
		get_device(smc->dev);
	return smc;
}
EXPORT_SYMBOL_GPL(apple_smc_get_primary);

void apple_smc_put_primary(struct apple_smc *smc)
{
	if (smc)
		put_device(smc->dev);
}
EXPORT_SYMBOL_GPL(apple_smc_put_primary);

int apple_smc_read_osk(u8 out[64])
{
	static const char qemu_unconfigured_prefix[] = "This is a dummy key.";
	struct apple_smc *smc = apple_smc_get_primary();
	int r0, r1;

	if (!smc)
		return -ENODEV;
	r0 = apple_smc_read(smc, SMC_KEY(OSK0), out, 32);
	r1 = apple_smc_read(smc, SMC_KEY(OSK1), out + 32, 32);
	apple_smc_put_primary(smc);
	if (r0 != 32 || r1 != 32) {
		memzero_explicit(out, 64);
		return -ENOENT;
	}
	if (!memchr_inv(out, 0, 64) ||
	    !memcmp(out, qemu_unconfigured_prefix,
		    sizeof(qemu_unconfigured_prefix) - 1)) {
		memzero_explicit(out, 64);
		return -EINVAL;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(apple_smc_read_osk);

static void apple_smc_clear_primary(void *data)
{
	struct apple_smc *smc = data;

	guard(mutex)(&apple_smc_primary_lock);
	if (apple_smc_primary == smc)
		WRITE_ONCE(apple_smc_primary, NULL);
}

int apple_smc_emergency_reset(bool arm_oswd)
{
	struct apple_smc *smc = READ_ONCE(apple_smc_primary);
	int ret_nati = -ENODEV, ret_oswd = -ENODEV;

	if (!smc || !smc->be || !smc->be->write_atomic)
		return -ENODEV;

	WRITE_ONCE(smc->atomic_mode, true);
	if (smc->be->enter_atomic)
		smc->be->enter_atomic(smc->be_cookie);

	if (apple_smc_write_u16_atomic(smc, SMC_KEY(NATi), (u16)(10U << 8)) >= 0 &&
	    apple_smc_write_u8_atomic(smc, SMC_KEY(NATJ), 2) >= 0)
		ret_nati = 0;

	if (arm_oswd &&
	    apple_smc_write_u16_atomic(smc, SMC_KEY(OSWD), (u16)(10U << 8)) >= 0)
		ret_oswd = 0;

	return (!ret_nati || !ret_oswd) ? 0 : -EIO;
}
EXPORT_SYMBOL_GPL(apple_smc_emergency_reset);

static void apple_smc_disable_notifications(void *data)
{
	struct apple_smc *smc = data;

	guard(mutex)(&smc->mutex);
	smc->be->disable_notifications(smc->be_cookie);
}

static int apple_smc_probe_minimal_keys(struct apple_smc *smc)
{
	/*
	 * Standard architectural SMC base keys sorted lexicographically by
	 * FourCC, used when minimal SMC firmware implements direct READ_KEY
	 * (0x10) without exposing the #KEY / GET_KEY_BY_INDEX directory.
	 */
	static const struct apple_smc_fallback_key candidates[] = {
		{ __SMC_KEY('M', 'S', 'S', 'D'), __SMC_KEY('s', 'i', '8', ' '), 1,  APPLE_SMC_READABLE },
		{ __SMC_KEY('M', 'S', 'S', 'P'), __SMC_KEY('u', 'i', '8', ' '), 1,  APPLE_SMC_READABLE },
		{ __SMC_KEY('N', 'A', 'T', 'J'), __SMC_KEY('u', 'i', '8', ' '), 1,  APPLE_SMC_READABLE },
		{ __SMC_KEY('N', 'A', 'T', 'i'), __SMC_KEY('u', 'i', '1', '6'), 2,  APPLE_SMC_READABLE },
		{ __SMC_KEY('O', 'S', 'K', '0'), __SMC_KEY('c', 'h', '8', '*'), 32, APPLE_SMC_READABLE },
		{ __SMC_KEY('O', 'S', 'K', '1'), __SMC_KEY('c', 'h', '8', '*'), 32, APPLE_SMC_READABLE },
		{ __SMC_KEY('O', 'S', 'W', 'D'), __SMC_KEY('u', 'i', '1', '6'), 2,  APPLE_SMC_READABLE },
		{ __SMC_KEY('R', 'E', 'V', ' '), __SMC_KEY('v', 'e', 'r', 's'), 6,  APPLE_SMC_READABLE },
	};
	struct apple_smc_fallback_key *found;
	u8 scratch[32];
	u32 n = 0;

	found = devm_kcalloc(smc->dev, ARRAY_SIZE(candidates) + 1,
			     sizeof(*found), GFP_KERNEL);
	if (!found)
		return -ENOMEM;

	found[n++] = (struct apple_smc_fallback_key){
		.key = SMC_KEY(#KEY),
		.type_code = __SMC_KEY('u', 'i', '3', '2'),
		.size = 4,
		.flags = APPLE_SMC_READABLE,
	};

	for (size_t i = 0; i < ARRAY_SIZE(candidates); i++) {
		int r = smc->be->read(smc->be_cookie, candidates[i].key,
				      scratch, candidates[i].size);

		if (r == candidates[i].size ||
		    (smc->be->get_key_info &&
		     smc->be->get_key_info(smc->be_cookie, candidates[i].key, NULL) >= 0))
			found[n++] = candidates[i];
	}
	memzero_explicit(scratch, sizeof(scratch));

	if (n <= 1)
		return -ENOENT;

	smc->fallback_keys = found;
	smc->fallback_key_count = n;
	smc->key_count = n;
	smc->first_key = found[0].key;
	smc->last_key = found[n - 1].key;
	return 0;
}

int apple_smc_probe(struct device *dev, const struct apple_smc_backend_ops *ops,
		void *cookie, struct blocking_notifier_head *event_handlers, bool is_acpi)
{
	struct apple_smc *smc;
	__be32 count;
	int ret;

	smc = devm_kzalloc(dev, sizeof(*smc), GFP_KERNEL);
	if (!smc)
		return -ENOMEM;

	smc->dev = dev;
	smc->be_cookie = cookie;
	smc->be = ops;
	smc->is_acpi = is_acpi;
	smc->event_handlers = event_handlers;
	mutex_init(&smc->mutex);
	spin_lock_init(&smc->lock);

	for (int try_idx = 0; try_idx < 3; try_idx++) {
		ret = apple_smc_read_u32(smc, SMC_KEY(#KEY), &count);
		if (ret == 0 && be32_to_cpu(count) > 0) {
			smc->key_count = be32_to_cpu(count);
			ret = apple_smc_get_key_by_index(smc, 0, &smc->first_key);
			if (ret == 0)
				ret = apple_smc_get_key_by_index(smc, smc->key_count - 1,
								 &smc->last_key);
		} else if (ret == 0) {
			ret = -ENOENT;
		}
		if (ret == 0)
			break;
		msleep(20);
	}
	if (ret < 0) {
		int mret = apple_smc_probe_minimal_keys(smc);

		if (mret < 0)
			return ret;
	}

	dev_set_drvdata(dev, smc);

	ret = devm_add_action_or_reset(dev, apple_smc_disable_notifications, smc);
	if (ret)
		return ret;

	scoped_guard(mutex, &apple_smc_primary_lock) {
		if (!apple_smc_primary)
			WRITE_ONCE(apple_smc_primary, smc);
	}
	ret = devm_add_action_or_reset(dev, apple_smc_clear_primary, smc);
	if (ret)
		return ret;

	if (smc->is_acpi) {
		ret = devm_mfd_add_devices(dev, -1, apple_smc_acpi_common,
			ARRAY_SIZE(apple_smc_acpi_common), NULL, 0, NULL);
		if (ret < 0)
			return ret;

		if (apple_smc_key_exists(smc, SMC_KEY(CLKO))) {
			ret = devm_mfd_add_devices(dev, -1, apple_smc_acpi_rtc,
				ARRAY_SIZE(apple_smc_acpi_rtc), NULL, 0, NULL);
			if (ret < 0)
				return ret;
		}

		if (apple_smc_key_exists(smc, SMC_KEY(OSWD)) ||
		    (apple_smc_key_exists(smc, SMC_KEY(NATi)) &&
		     apple_smc_key_exists(smc, SMC_KEY(NATJ)))) {
			ret = devm_mfd_add_devices(dev, -1, apple_smc_acpi_wdt,
				ARRAY_SIZE(apple_smc_acpi_wdt), NULL, 0, NULL);
			if (ret < 0)
				return ret;
		}

	} else
		ret = devm_mfd_add_devices(dev, -1, apple_smc_rtkit_devs,
			ARRAY_SIZE(apple_smc_rtkit_devs), NULL, 0, NULL);
	if (ret < 0)
		return ret;

	dev_info(dev, "Successfully Initialized (%d keys First key: %p4ch Last key: %p4ch)\n",
			smc->key_count, &smc->first_key, &smc->last_key);
	return 0;
}
EXPORT_SYMBOL(apple_smc_probe);

MODULE_AUTHOR("Atharva Tiwari <atharvatiwarilinuxdev@gmail.com>");
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("Apple SMC core");
