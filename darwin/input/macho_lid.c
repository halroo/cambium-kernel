// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Handle lid transitions only after the installed desktop has opted in. */
#include <linux/init.h>
#include <linux/input.h>
#include <linux/macho_fb.h>
#include <linux/moduleparam.h>
#include <linux/power_supply.h>
#include <linux/slab.h>
#include <linux/suspend.h>
#include <linux/workqueue.h>

static bool sleep_on_close;
module_param(sleep_on_close, bool, 0600);
MODULE_PARM_DESC(sleep_on_close, "Suspend on lid close unless using an external display on AC");

/* The worker owns no input device reference. Device removal (including
 * removal during suspend) must never wait for the PM transition itself. */
static atomic_t closed_lids = ATOMIC_INIT(0);

static void macho_lid_suspend(struct work_struct *work)
{
	unsigned int count;
	int err;

	if (!READ_ONCE(sleep_on_close) || !atomic_read(&closed_lids))
		return;
	if (macho_fb_external_display_active() && power_supply_is_system_supplied() > 0)
		return;
	if (!pm_get_wakeup_count(&count, true) || !atomic_read(&closed_lids) ||
	    !READ_ONCE(sleep_on_close) || !pm_save_wakeup_count(count))
		return;
	err = pm_suspend(mem_sleep_current);
	if (err && err != -EBUSY)
		pr_warn_ratelimited("macho-lid: suspend failed (%d)\n", err);
}

static DECLARE_DELAYED_WORK(macho_lid_work, macho_lid_suspend);

struct macho_lid {
	struct input_handle handle;
	bool closed;
};

static void macho_lid_event(struct input_handle *handle, unsigned int type,
			    unsigned int code, int value)
{
	struct macho_lid *lid = container_of(handle, struct macho_lid, handle);

	if (type != EV_SW || code != SW_LID || lid->closed == !!value)
		return;
	lid->closed = !!value;
	if (!value) {
		atomic_dec(&closed_lids);
		return;
	}
	atomic_inc(&closed_lids);
	if (READ_ONCE(sleep_on_close))
		mod_delayed_work(system_dfl_wq, &macho_lid_work, msecs_to_jiffies(500));
}

static int macho_lid_connect(struct input_handler *handler, struct input_dev *dev,
			     const struct input_device_id *id)
{
	struct macho_lid *lid = kzalloc_obj(*lid);
	int err;

	if (!lid)
		return -ENOMEM;
	lid->handle.dev = dev;
	lid->handle.handler = handler;
	lid->handle.name = "macho-lid";
	err = input_register_handle(&lid->handle);
	if (err)
		goto free_lid;
	err = input_open_device(&lid->handle);
	if (!err)
		return 0;
	input_unregister_handle(&lid->handle);
free_lid:
	kfree(lid);
	return err;
}

static void macho_lid_disconnect(struct input_handle *handle)
{
	struct macho_lid *lid = container_of(handle, struct macho_lid, handle);

	input_close_device(handle);
	input_unregister_handle(handle);
	if (lid->closed)
		atomic_dec(&closed_lids);
	kfree(lid);
}

static const struct input_device_id macho_lid_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_SWBIT,
		.evbit = { BIT_MASK(EV_SW) },
		.swbit = { BIT_MASK(SW_LID) },
	},
	{}
};

static struct input_handler macho_lid_handler = {
	.name = "macho-lid",
	.id_table = macho_lid_ids,
	.connect = macho_lid_connect,
	.disconnect = macho_lid_disconnect,
	.event = macho_lid_event,
};

static int __init macho_lid_init(void)
{
	return input_register_handler(&macho_lid_handler);
}
device_initcall(macho_lid_init);
