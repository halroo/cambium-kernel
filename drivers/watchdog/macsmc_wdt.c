// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Apple SMC Watchdog Driver
 *
 * Copyright (C) 2026 Atharva Tiwari <atharvatiwarilinuxdev@gmail.com>
 */

#include <linux/delay.h>
#include <linux/mfd/macsmc.h>
#include <linux/notifier.h>
#include <linux/platform_device.h>
#include <linux/reboot.h>
#include <linux/watchdog.h>

#define WATCHDOG_TIMEOUT 60 /* 60 sec default timeout */

static bool nowayout = WATCHDOG_NOWAYOUT;
module_param(nowayout, bool, 0);
MODULE_PARM_DESC(nowayout, "Watchdog cannot be stopped once started default="
		 __MODULE_STRING(WATCHDOG_NOWAYOUT) ")");

static int timeout = WATCHDOG_TIMEOUT; /* in secounds */
module_param(timeout, int, 0);
MODULE_PARM_DESC(timeout,
		 "Watchdog timeout in seconds. 1 <= timeout <= 255, default="
		 __MODULE_STRING(WATCHDOG_TIMEOUT) ".");

struct macsmc_wdt {
	struct watchdog_device wdd;
	struct apple_smc *smc;
	struct notifier_block reboot_nb;
	bool has_oswd; /* T2 / modern OS watchdog countdown key */
	bool has_nati; /* Legacy NATi countdown + NATJ action flag */
	bool rebooting;
};

static int macsmc_wdt_write_timeout(struct macsmc_wdt *drv, unsigned int timeout)
{
	int ret;

	/*
	 * On Apple T2 Macs (where OSWD is present), Stock macOS feeds ONLY OSWD
	 * during normal runtime and leaves NATi=0, NATJ=0 untouched; writing
	 * NATJ=2 arms T2's Ninja force-restart action timer immediately. Reserve
	 * NATi/NATJ for pre-OSWD Macs or explicit reboot/panic reset paths.
	 */
	if (drv->has_oswd) {
		ret = apple_smc_write_u16(drv->smc, SMC_KEY(OSWD), (u16)(timeout << 8));
		if (ret < 0)
			return ret;
	} else if (drv->has_nati) {
		if (timeout == 0) {
			ret = apple_smc_write_u8(drv->smc, SMC_KEY(NATJ), 0);
			if (ret < 0)
				return ret;
		}
		ret = apple_smc_write_u16(drv->smc, SMC_KEY(NATi), (u16)(timeout << 8));
		if (ret < 0)
			return ret;

		if (timeout != 0) {
			ret = apple_smc_write_u8(drv->smc, SMC_KEY(NATJ), 2);
			if (ret < 0)
				return ret;
		}
	}

	return 0;
}

static int macsmc_wdt_set_timeout(struct watchdog_device *wdd, unsigned int timeout)
{
	struct macsmc_wdt *drv = watchdog_get_drvdata(wdd);
	int ret;

	if (READ_ONCE(drv->rebooting))
		return 0;

	if (watchdog_active(wdd)) {
		ret = macsmc_wdt_write_timeout(drv, timeout);
		if (ret)
			return ret;
	}

	wdd->timeout = timeout;

	return 0;
}

static int macsmc_wdt_start(struct watchdog_device *wdd)
{
	return macsmc_wdt_write_timeout(watchdog_get_drvdata(wdd), wdd->timeout);
}

static int macsmc_wdt_stop(struct watchdog_device *wdd)
{
	struct macsmc_wdt *drv = watchdog_get_drvdata(wdd);

	if (READ_ONCE(drv->rebooting))
		return 0;
	if (IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF))
		return macsmc_wdt_write_timeout(drv, max_t(unsigned int, wdd->timeout, 60U));
	return macsmc_wdt_write_timeout(drv, 0);
}

static int macsmc_wdt_ping(struct watchdog_device *wdd)
{
	struct macsmc_wdt *drv = watchdog_get_drvdata(wdd);
	int ret;

	if (READ_ONCE(drv->rebooting))
		return 0;

	if (drv->has_oswd)
		ret = apple_smc_write_u16(drv->smc, SMC_KEY(OSWD), (u16)(wdd->timeout << 8));
	else if (drv->has_nati)
		ret = apple_smc_write_u16(drv->smc, SMC_KEY(NATi), (u16)(wdd->timeout << 8));
	else
		ret = 0;

	if (ret < 0)
		return ret;

	return 0;
}

static void macsmc_wdt_arm_atomic_reset(struct macsmc_wdt *drv, u16 timeout_sec,
					bool arm_oswd)
{
	int retry;

	WRITE_ONCE(drv->rebooting, true);
	WRITE_ONCE(drv->smc->atomic_mode, true);
	if (drv->smc->be->enter_atomic)
		drv->smc->be->enter_atomic(drv->smc->be_cookie);
	if (drv->has_nati) {
		for (retry = 0; retry < 5; retry++) {
			if (apple_smc_write_u16_atomic(drv->smc, SMC_KEY(NATi),
						       (u16)(timeout_sec << 8)) >= 0 &&
			    apple_smc_write_u8_atomic(drv->smc, SMC_KEY(NATJ), 2) >= 0)
				break;
			mdelay(50);
		}
	}
	if (arm_oswd && drv->has_oswd) {
		for (retry = 0; retry < 5; retry++) {
			if (apple_smc_write_u16_atomic(drv->smc, SMC_KEY(OSWD),
						       (u16)(timeout_sec << 8)) >= 0)
				break;
			mdelay(50);
		}
	}
}

static int macsmc_wdt_restart(struct watchdog_device *wdd, unsigned long action, void *data)
{
	struct macsmc_wdt *drv = watchdog_get_drvdata(wdd);
	int attempt, sec;

	/*
	 * Arm BOTH NATJ=2 + NATi=1 AND OSWD=1 on the first pass (NATJ=2 + NATi=1
	 * triggers Apple T2's ~15s Force Restart timer, while OSWD=1 starts the
	 * independent ~175s BridgeOS hardware watchdog backup). If T2 has not yet
	 * reset after 25s (e.g. if an interrupted runtime SMC transaction collided
	 * with the initial atomic write), re-arm ONLY NATi=1, NATJ=2 every 25s
	 * without refreshing OSWD so OSWD's ~175s countdown continues uninterrupted.
	 * Under CONFIG_DARWIN_BAREMETAL_NO_POWEROFF we must NEVER return from this
	 * handler, because x86 fallback reset paths (efi_reboot, acpi_reboot, 0xcf9)
	 * drop Apple T2 boards into S5 poweroff.
	 */
	for (attempt = 0;
	     IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF) || attempt < 1;
	     attempt++) {
		macsmc_wdt_arm_atomic_reset(drv, 10, attempt == 0);
		if (!IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF)) {
			mdelay(5000);
			break;
		}
		for (sec = 0; sec < 30; sec++)
			mdelay(1000);
	}
	return 0;
}

static int macsmc_wdt_restart_prep(struct sys_off_data *data)
{
	struct macsmc_wdt *drv = data->cb_data;

	macsmc_wdt_arm_atomic_reset(drv, 10, true);
	return NOTIFY_DONE;
}

static int macsmc_wdt_reboot_notify(struct notifier_block *nb, unsigned long code, void *unused)
{
	struct macsmc_wdt *drv = container_of(nb, struct macsmc_wdt, reboot_nb);

	if (code == SYS_RESTART || IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF)) {
		/*
		 * Use atomic MMIO/PIO SMC writes instead of mutex/IRQ-backed
		 * apple_smc_write() so pre-reboot watchdog arming never blocks
		 * behind concurrent battery/hwmon SMC transactions.
		 */
		macsmc_wdt_arm_atomic_reset(drv, 10, true);
	} else {
		macsmc_wdt_write_timeout(drv, 0);
	}
	return NOTIFY_DONE;
}

static const struct watchdog_ops macsmc_wdt_ops = {
	.owner =	THIS_MODULE,
	.start =	macsmc_wdt_start,
	.stop  =	macsmc_wdt_stop,
	.set_timeout =	macsmc_wdt_set_timeout,
	.ping =		macsmc_wdt_ping,
	.restart =	macsmc_wdt_restart,
};

static const struct watchdog_info macsmc_wdt_info = {
	.options = WDIOF_SETTIMEOUT | WDIOF_KEEPALIVEPING | WDIOF_MAGICCLOSE,
	.identity = "Macsmc Watchdog timer",
};

static int macsmc_wdt_probe(struct platform_device *pdev)
{
	struct macsmc_wdt *drv;
	int ret;

	drv = devm_kzalloc(&pdev->dev, sizeof(struct macsmc_wdt), GFP_KERNEL);
	if (!drv)
		return -ENOMEM;

	drv->smc = dev_get_drvdata(pdev->dev.parent);
	/*
	 * Apple T2 ACPI SMC exposes BOTH OSWD (the active BridgeOS hardware
	 * watchdog timer) and NATi/NATJ (where NATJ=2 selects Force Restart).
	 * Drive both whenever present instead of treating them as mutually exclusive.
	 */
	drv->has_nati = apple_smc_key_exists(drv->smc, SMC_KEY(NATi)) &&
			apple_smc_key_exists(drv->smc, SMC_KEY(NATJ));
	drv->has_oswd = apple_smc_key_exists(drv->smc, SMC_KEY(OSWD));

	drv->wdd.parent = &pdev->dev;
	drv->wdd.ops = &macsmc_wdt_ops;
	drv->wdd.info = &macsmc_wdt_info;
	drv->wdd.min_timeout = 1;
	drv->wdd.max_timeout = 255;
	drv->wdd.timeout = WATCHDOG_TIMEOUT;
	watchdog_init_timeout(&drv->wdd, timeout, &pdev->dev);
	watchdog_set_nowayout(&drv->wdd,
			      IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF) ? true : nowayout);
	watchdog_set_restart_priority(&drv->wdd, 255);
	if (!IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF))
		watchdog_stop_on_unregister(&drv->wdd);
	watchdog_set_drvdata(&drv->wdd, drv);

	if (IS_ENABLED(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF)) {
		if (macsmc_wdt_write_timeout(drv, drv->wdd.timeout) == 0) {
			drv->wdd.max_hw_heartbeat_ms = drv->wdd.timeout * 1000U;
			set_bit(WDOG_HW_RUNNING, &drv->wdd.status);
		}
	}

	drv->reboot_nb.notifier_call = macsmc_wdt_reboot_notify;
	ret = devm_register_reboot_notifier(&pdev->dev, &drv->reboot_nb);
	if (ret)
		return ret;

	ret = devm_register_sys_off_handler(&pdev->dev,
					    SYS_OFF_MODE_RESTART_PREPARE,
					    SYS_OFF_PRIO_HIGH,
					    macsmc_wdt_restart_prep, drv);
	if (ret)
		return ret;

	return devm_watchdog_register_device(&pdev->dev, &drv->wdd);
}

static struct platform_driver macsmc_wdt_driver = {
	.probe = macsmc_wdt_probe,
	.driver = {
		.name = "macsmc-wdt",
	},
};
module_platform_driver(macsmc_wdt_driver);

MODULE_AUTHOR("Atharva Tiwari <atharvatiwarilinuxdev@gmail.com>");
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("Apple SMC Watchdog Driver");
MODULE_ALIAS("platform:macsmc-wdt");
