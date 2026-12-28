// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin user-client backends for Ambient Light Sensor (AppleHIDALSService),
 * Keyboard Backlight (IOHIDDevice 0xFF00:0x000F / IOHIDLibUserClient), and
 * AppleSMC (AppleSMCClient 168-byte YPCEvent ABI).
 */

#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/leds.h>
#include <linux/list.h>
#include <linux/macho_hid_shmem.h>
#include <linux/macho_sensors.h>
#include <linux/math.h>
#include <linux/mfd/macsmc.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#if IS_REACHABLE(CONFIG_IIO)
#include <linux/iio/consumer.h>
#include <linux/iio/iio.h>
#include <linux/iio/types.h>
MODULE_IMPORT_NS("IIO_CONSUMER");
#endif

#if IS_REACHABLE(CONFIG_LEDS_CLASS)
extern struct rw_semaphore leds_list_lock;
extern struct list_head leds_list;
#endif

/*
 * Convert a big-endian IEEE-754 binary32 float bit pattern into a non-negative
 * integer u32 using pure integer shifts (no FPU instructions in kernel).
 */
static u32 ieee754_f32_bits_to_u32(u32 bits)
{
	u32 sign = bits >> 31;
	u32 exp = (bits >> 23) & 0xffU;
	u32 mant = (bits & 0x7fffffU) | BIT(23);
	u32 shift;

	if (sign || exp < 127U)
		return 0;
	if (exp == 0xffU || exp - 127U >= 31U)
		return MACHO_ALS_MAX_LUX;

	shift = exp - 127U;
	if (shift >= 23U)
		return mant << (shift - 23U);
	return mant >> (23U - shift);
}

/*
 * ============================================================================
 * 1. Ambient Light Sensor (AppleHIDALSService / IOHIDEventServiceUserClient)
 * ============================================================================
 */

struct macho_als_event_envelope {
	u64 timestamp;
	u64 sender_id;
	u32 options;
	u32 attribute_length;
	u32 event_count;
} __packed __aligned(4);

struct macho_als_hid_event_data {
	u32 size;
	u32 type;
	u32 options;
	u8 depth;
	u8 reserved[3];
	u32 level;
	u32 ch0;
	u32 ch1;
	u32 ch2;
	u32 ch3;
	u8 brightness_changed;
	u8 color_space;
	u8 pad[2];
	u64 color_component0;
	u64 color_component1;
	u64 color_component2;
	u64 color_temperature;
	u64 illuminance;
} __packed __aligned(4);

struct macho_als_hid_wire_event {
	struct macho_als_event_envelope envelope;
	struct macho_als_hid_event_data als;
} __packed __aligned(4);

static_assert(sizeof(struct macho_als_event_envelope) == 28);
static_assert(sizeof(struct macho_als_hid_event_data) == MACHO_ALS_EVENT_DATA_SIZE);
static_assert(sizeof(struct macho_als_hid_wire_event) == MACHO_ALS_HID_EVENT_SIZE);

#if IS_REACHABLE(CONFIG_IIO)
struct macho_als_iio_match {
	struct iio_dev *best_dev;
	const struct iio_chan_spec *light_chan;
	const struct iio_chan_spec *cct_chan;
	int best_score;
};

static int macho_als_match_iio_dev(struct device *dev, void *data)
{
	struct macho_als_iio_match *m = data;
	const struct iio_chan_spec *light = NULL;
	const struct iio_chan_spec *cct = NULL;
	const char *dname = dev_name(dev);
	struct iio_dev *indio_dev;
	int i, score;

	if (!dname || strncmp(dname, "iio:device", 10) != 0)
		return 0;

	indio_dev = dev_to_iio_dev(dev);
	if (!indio_dev || !indio_dev->channels || indio_dev->num_channels <= 0)
		return 0;

	for (i = 0; i < indio_dev->num_channels; i++) {
		if (indio_dev->channels[i].type == IIO_LIGHT && !light)
			light = &indio_dev->channels[i];
		else if (indio_dev->channels[i].type == IIO_COLORTEMP && !cct)
			cct = &indio_dev->channels[i];
	}
	if (!light)
		return 0;

	if (indio_dev->name && !strcmp(indio_dev->name, "als"))
		score = 3;
	else if (indio_dev->name && !strcmp(indio_dev->name, "acpi-als"))
		score = 2;
	else
		score = 1;

	if (score > m->best_score) {
		if (m->best_dev)
			iio_device_put(m->best_dev);
		m->best_dev = iio_device_get(indio_dev);
		m->light_chan = light;
		m->cct_chan = cct;
		m->best_score = score;
	}
	return 0;
}

static bool macho_als_iio_available(void)
{
	struct macho_als_iio_match m = {};

	bus_for_each_dev(&iio_bus_type, NULL, &m, macho_als_match_iio_dev);
	if (!m.best_dev)
		return false;
	iio_device_put(m.best_dev);
	return true;
}

static int macho_als_iio_read(u32 *lux_out, u32 *cct_kelvin_out)
{
	struct macho_als_iio_match m = {};
	struct iio_channel chan = {};
	int val = 0, cct_val = 0;
	int ret;

	bus_for_each_dev(&iio_bus_type, NULL, &m, macho_als_match_iio_dev);
	if (!m.best_dev || !m.light_chan)
		return -ENODEV;

	chan.indio_dev = m.best_dev;
	chan.channel = m.light_chan;
	ret = iio_read_channel_processed(&chan, &val);
	if (ret < 0) {
		iio_device_put(m.best_dev);
		return ret;
	}

	if (cct_kelvin_out && m.cct_chan) {
		struct iio_channel cct_chan = {
			.indio_dev = m.best_dev,
			.channel = m.cct_chan,
		};

		if (iio_read_channel_processed(&cct_chan, &cct_val) < 0 ||
		    cct_val < 0)
			cct_val = 0;
	}

	iio_device_put(m.best_dev);

	if (val < 0)
		val = 0;
	*lux_out = min_t(u32, (u32)val, MACHO_ALS_MAX_LUX);
	if (cct_kelvin_out)
		*cct_kelvin_out = (u32)max(cct_val, 0);
	return 0;
}
#else
static bool macho_als_iio_available(void)
{
	return false;
}

static int macho_als_iio_read(u32 *lux_out, u32 *cct_kelvin_out)
{
	return -ENODEV;
}
#endif /* IS_REACHABLE(CONFIG_IIO) */

static bool macho_als_smc_available(void)
{
	struct apple_smc *smc = apple_smc_get_primary();
	bool ok = false;

	if (!smc)
		return false;
	ok = apple_smc_key_exists(smc, SMC_KEY(ALV0));
	apple_smc_put_primary(smc);
	return ok;
}

static int macho_als_smc_read(u32 *lux_out, u32 *cct_kelvin_out)
{
	struct apple_smc_key_info kinfo = {};
	struct apple_smc *smc;
	u8 buf[32] = {};
	u32 lux = 0;
	int ret;

	smc = apple_smc_get_primary();
	if (!smc)
		return -ENODEV;

	ret = apple_smc_get_key_info(smc, SMC_KEY(ALV0), &kinfo);
	if (ret < 0 || !kinfo.size || kinfo.size > sizeof(buf)) {
		apple_smc_put_primary(smc);
		return ret < 0 ? ret : -EINVAL;
	}

	ret = apple_smc_read(smc, SMC_KEY(ALV0), buf, kinfo.size);
	apple_smc_put_primary(smc);
	if (ret < 0)
		return ret;

	if (kinfo.type_code == SMC_KEY(ui8) && kinfo.size >= 1) {
		lux = buf[0];
	} else if (kinfo.type_code == SMC_KEY(ui16) && kinfo.size >= 2) {
		lux = get_unaligned_be16(buf);
	} else if (kinfo.type_code == SMC_KEY(fpe2) && kinfo.size >= 2) {
		lux = get_unaligned_be16(buf) >> 2;
	} else if (kinfo.type_code == SMC_KEY(ui32) && kinfo.size >= 4) {
		lux = get_unaligned_be32(buf);
	} else if (kinfo.type_code == __SMC_KEY('f', 'l', 't', ' ') &&
		   kinfo.size >= 4) {
		lux = ieee754_f32_bits_to_u32(get_unaligned_be32(buf));
	} else if (kinfo.size >= 10) {
		u32 fbits = get_unaligned_be32(&buf[6]);

		lux = fbits ? ieee754_f32_bits_to_u32(fbits) :
			      get_unaligned_be16(&buf[2]);
	} else if (kinfo.size >= 6) {
		lux = get_unaligned_be16(&buf[2]);
	} else if (kinfo.size >= 4) {
		lux = get_unaligned_be32(buf);
	} else if (kinfo.size >= 2) {
		lux = get_unaligned_be16(buf);
	} else {
		lux = buf[0];
	}

	*lux_out = min(lux, MACHO_ALS_MAX_LUX);
	if (cct_kelvin_out)
		*cct_kelvin_out = 0;
	return 0;
}

bool macho_als_available(void)
{
	return macho_als_iio_available() || macho_als_smc_available();
}

int macho_als_read_lux(u32 *lux_out, u32 *cct_kelvin_out)
{
	int ret;

	if (!lux_out)
		return -EINVAL;

	ret = macho_als_iio_read(lux_out, cct_kelvin_out);
	if (ret == 0)
		return 0;

	return macho_als_smc_read(lux_out, cct_kelvin_out);
}

size_t macho_als_format_hid_event_sender(u8 out_buf[MACHO_ALS_HID_EVENT_SIZE],
					 u64 timestamp_ns, u64 sender_id,
					 u32 lux, u32 cct_kelvin)
{
	struct macho_als_hid_wire_event ev = {};
	u32 clamped_lux = min(lux, MACHO_ALS_MAX_LUX);

	ev.envelope.timestamp = timestamp_ns;
	ev.envelope.sender_id = sender_id;
	ev.envelope.options = 0;
	ev.envelope.attribute_length = 0;
	ev.envelope.event_count = 1;

	ev.als.size = MACHO_ALS_EVENT_DATA_SIZE;
	ev.als.type = MACHO_HID_EVENT_TYPE_ALS;
	ev.als.options = 0;
	ev.als.depth = 0;
	ev.als.level = clamped_lux;
	ev.als.ch0 = clamped_lux;
	ev.als.brightness_changed = 1;
	ev.als.color_space = 0;
	ev.als.color_temperature = u32_to_ieee754_double_bits(cct_kelvin);
	ev.als.illuminance = u32_to_ieee754_double_bits(clamped_lux);

	memcpy(out_buf, &ev, sizeof(ev));
	return sizeof(ev);
}

size_t macho_als_format_hid_event(u8 out_buf[MACHO_ALS_HID_EVENT_SIZE],
				  u64 timestamp_ns, u32 lux, u32 cct_kelvin)
{
	return macho_als_format_hid_event_sender(out_buf, timestamp_ns, 0,
						 lux, cct_kelvin);
}

/* IOHIDEventServiceUserClient external method selectors */
enum {
	MACHO_ALS_UC_OPEN		= 0,
	MACHO_ALS_UC_CLOSE		= 1,
	MACHO_ALS_UC_COPY_EVENT		= 2,
	MACHO_ALS_UC_SET_ELEMENT_VALUE	= 3,
	MACHO_ALS_UC_COPY_MATCHING_EVENT = 4,
};

struct macho_als_client {
	struct macho_hid_event_queue *queue;
	u64 sender_id;
	macho_als_wake_fn wake_cb;
	void *wake_ctx;
	struct mutex lock;
	struct delayed_work poll_work;
	u32 report_interval_us;
	u32 last_lux;
	u32 last_cct;
	bool have_last;
	bool open;
};

static void macho_als_poll_emit(struct macho_als_client *client, bool force)
{
	u8 ev_buf[MACHO_ALS_HID_EVENT_SIZE];
	u32 lux = 0, cct = 0;
	bool do_wake = false;

	if (macho_als_read_lux(&lux, &cct) < 0)
		return;

	scoped_guard(mutex, &client->lock) {
		if (!client->open)
			return;
		if (!force && client->have_last &&
		    client->last_lux == lux && client->last_cct == cct)
			return;

		client->last_lux = lux;
		client->last_cct = cct;
		client->have_last = true;
		macho_als_format_hid_event_sender(ev_buf, ktime_get_boottime_ns(),
						  client->sender_id, lux, cct);
		macho_hid_event_queue_push_raw(client->queue, ev_buf,
					       sizeof(ev_buf));
		do_wake = true;
	}

	if (do_wake && client->wake_cb)
		client->wake_cb(client->wake_ctx);
}

static void macho_als_poll_work_fn(struct work_struct *work)
{
	struct macho_als_client *client = container_of(to_delayed_work(work),
						       struct macho_als_client,
						       poll_work);
	u32 interval_us;
	bool still_open;

	macho_als_poll_emit(client, false);

	scoped_guard(mutex, &client->lock) {
		still_open = client->open;
		interval_us = client->report_interval_us;
	}

	if (still_open)
		schedule_delayed_work(&client->poll_work,
				      usecs_to_jiffies(interval_us));
}

struct macho_als_client *macho_als_client_create(u64 sender_id,
						 macho_als_wake_fn wake_cb,
						 void *wake_ctx)
{
	struct macho_als_client *client;

	if (!macho_als_available())
		return ERR_PTR(-ENODEV);

	client = kzalloc_obj(*client);
	if (!client)
		return ERR_PTR(-ENOMEM);

	client->queue = macho_hid_event_queue_create(sender_id);
	if (IS_ERR(client->queue)) {
		int err = PTR_ERR(client->queue);

		kfree(client);
		return ERR_PTR(err);
	}

	client->sender_id = sender_id;
	client->wake_cb = wake_cb;
	client->wake_ctx = wake_ctx;
	client->report_interval_us = MACHO_ALS_REPORT_INTERVAL_DEFAULT_US;
	mutex_init(&client->lock);
	INIT_DELAYED_WORK(&client->poll_work, macho_als_poll_work_fn);
	return client;
}

static void macho_als_client_stop(struct macho_als_client *client)
{
	scoped_guard(mutex, &client->lock) {
		client->open = false;
	}
	cancel_delayed_work_sync(&client->poll_work);
}

void macho_als_client_destroy(struct macho_als_client *client)
{
	if (!client)
		return;

	macho_als_client_stop(client);
	macho_hid_event_queue_destroy(client->queue);
	kfree(client);
}

void macho_als_client_set_report_interval(struct macho_als_client *client,
					  u32 interval_us)
{
	u32 clamped;
	bool reschedule = false;

	if (!client)
		return;

	clamped = clamp(interval_us ? interval_us :
				      MACHO_ALS_REPORT_INTERVAL_DEFAULT_US,
			MACHO_ALS_REPORT_INTERVAL_MIN_US,
			MACHO_ALS_REPORT_INTERVAL_MAX_US);

	scoped_guard(mutex, &client->lock) {
		client->report_interval_us = clamped;
		reschedule = client->open;
	}

	if (reschedule)
		mod_delayed_work(system_percpu_wq, &client->poll_work,
				 usecs_to_jiffies(clamped));
}

u32 macho_als_client_get_report_interval(const struct macho_als_client *client)
{
	if (!client)
		return MACHO_ALS_REPORT_INTERVAL_DEFAULT_US;
	return READ_ONCE(client->report_interval_us);
}

struct macho_hid_event_queue *macho_als_client_queue(struct macho_als_client *client)
{
	return client ? client->queue : NULL;
}

bool macho_als_client_pending(struct macho_als_client *client)
{
	return client && macho_hid_event_queue_pending(client->queue);
}

int macho_als_client_map(struct macho_als_client *client, u32 memory_type,
			 u64 options, u64 requested_address, u64 *address,
			 u64 *size, u64 *map_id)
{
	if (!client)
		return -EINVAL;
	return macho_hid_event_queue_map(client->queue, memory_type, options,
					 requested_address, address, size,
					 map_id);
}

int macho_als_client_unmap(struct macho_als_client *client, u32 memory_type,
			   u64 address, u64 map_id)
{
	if (!client)
		return -EINVAL;
	return macho_hid_event_queue_unmap(client->queue, memory_type,
					   address, map_id);
}

u32 macho_als_client_method(struct macho_als_client *client, u32 selector,
			    const u64 *in_scalars, u32 in_scalar_count,
			    const void *in_struct, size_t in_size,
			    u64 *out_scalars, u32 *io_out_scalar_count,
			    void *out_struct, size_t *io_out_size)
{
	u32 lux = 0, cct = 0, interval_us;

	if (!client)
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;

	if (io_out_scalar_count)
		*io_out_scalar_count = 0;

	switch (selector) {
	case MACHO_ALS_UC_OPEN:
		scoped_guard(mutex, &client->lock) {
			client->open = true;
			client->have_last = false;
			interval_us = client->report_interval_us;
		}
		macho_als_poll_emit(client, true);
		schedule_delayed_work(&client->poll_work,
				      usecs_to_jiffies(interval_us));
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_ALS_UC_CLOSE:
		macho_als_client_stop(client);
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_ALS_UC_COPY_EVENT:
		if (in_scalar_count < 1 || !in_scalars || !io_out_size)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		if (in_scalars[0] != MACHO_HID_EVENT_TYPE_ALS) {
			*io_out_size = 0;
			return MACHO_SENSOR_IORETURN_UNSUPPORTED;
		}
		if (!out_struct || *io_out_size < MACHO_ALS_HID_EVENT_SIZE)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		if (macho_als_read_lux(&lux, &cct) < 0)
			return MACHO_SENSOR_IORETURN_NO_DEVICE;

		*io_out_size = macho_als_format_hid_event_sender(
			out_struct, ktime_get_boottime_ns(),
			client->sender_id, lux, cct);
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_ALS_UC_SET_ELEMENT_VALUE:
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_ALS_UC_COPY_MATCHING_EVENT:
		if (!out_struct || !io_out_size ||
		    *io_out_size < MACHO_ALS_HID_EVENT_SIZE)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		if (macho_als_read_lux(&lux, &cct) < 0)
			return MACHO_SENSOR_IORETURN_NO_DEVICE;

		*io_out_size = macho_als_format_hid_event_sender(
			out_struct, ktime_get_boottime_ns(),
			client->sender_id, lux, cct);
		return MACHO_SENSOR_IORETURN_SUCCESS;

	default:
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;
	}
}

/*
 * ============================================================================
 * 2. Keyboard Backlight (IOHIDDevice 0xFF00:0x000F + IOHIDLibUserClient)
 * ============================================================================
 */

/*
 * Valid HID Report Descriptor matching Apple Keyboard Backlight
 * (UsagePage 0xFF00, Usage 0x000F):
 *   Feature Report ID 1 (UsagePage 0xFF70):
 *     Usage 0x01: 16-bit brightness level (0..255)
 *     Usage 0x02: 16-bit fade duration ms (0..10000)
 *   Feature Report ID 3 (UsagePage 0xFF70):
 *     Usage 0x03: 8-bit enable (0..1)
 *     Usage 0x04: 16-bit enable fade duration ms (0..10000)
 */
static const u8 macho_kbd_bl_hid_rdesc[] = {
	0x06, 0x00, 0xff,		/* Usage Page (Vendor Defined 0xFF00) */
	0x09, 0x0f,			/* Usage (0x0F - Keyboard Backlight) */
	0xa1, 0x01,			/* Collection (Application) */

	/* Feature Report ID 1: Level + Level Fade Speed */
	0x85, 0x01,			/*   Report ID (1) */
	0x06, 0x70, 0xff,		/*   Usage Page (Vendor 0xFF70) */
	0x09, 0x01,			/*   Usage (0x01 - Level) */
	0x15, 0x00,			/*   Logical Minimum (0) */
	0x26, 0xff, 0x00,		/*   Logical Maximum (255) */
	0x75, 0x10,			/*   Report Size (16) */
	0x95, 0x01,			/*   Report Count (1) */
	0xb1, 0x02,			/*   Feature (Data,Var,Abs) */
	0x09, 0x02,			/*   Usage (0x02 - Level Fade Speed) */
	0x15, 0x00,			/*   Logical Minimum (0) */
	0x26, 0x10, 0x27,		/*   Logical Maximum (10000) */
	0x75, 0x10,			/*   Report Size (16) */
	0x95, 0x01,			/*   Report Count (1) */
	0xb1, 0x02,			/*   Feature (Data,Var,Abs) */

	/* Feature Report ID 3: Enable + Enable Fade Speed */
	0x85, 0x03,			/*   Report ID (3) */
	0x06, 0x70, 0xff,		/*   Usage Page (Vendor 0xFF70) */
	0x09, 0x03,			/*   Usage (0x03 - Enable) */
	0x15, 0x00,			/*   Logical Minimum (0) */
	0x25, 0x01,			/*   Logical Maximum (1) */
	0x75, 0x08,			/*   Report Size (8) */
	0x95, 0x01,			/*   Report Count (1) */
	0xb1, 0x02,			/*   Feature (Data,Var,Abs) */
	0x09, 0x04,			/*   Usage (0x04 - Enable Fade Speed) */
	0x15, 0x00,			/*   Logical Minimum (0) */
	0x26, 0x10, 0x27,		/*   Logical Maximum (10000) */
	0x75, 0x10,			/*   Report Size (16) */
	0x95, 0x01,			/*   Report Count (1) */
	0xb1, 0x02,			/*   Feature (Data,Var,Abs) */

	0xc0,				/* End Collection */
};

const u8 *macho_kbd_backlight_report_descriptor(size_t *len_out)
{
	if (len_out)
		*len_out = sizeof(macho_kbd_bl_hid_rdesc);
	return macho_kbd_bl_hid_rdesc;
}

#if IS_REACHABLE(CONFIG_LEDS_CLASS)
static struct led_classdev *macho_kbd_bl_find_led_locked(void)
{
	struct led_classdev *cdev, *best = NULL;
	int best_score = 0;

	list_for_each_entry(cdev, &leds_list, node) {
		const char *name;
		int score = 0;

		if (cdev->flags & LED_UNREGISTERING)
			continue;

		name = (cdev->dev && dev_name(cdev->dev)) ?
		       dev_name(cdev->dev) : cdev->name;
		if (!name)
			continue;

		if (!strcmp(name, ":white:kbd_backlight"))
			score = 3;
		else if (strstr(name, "kbd_backlight"))
			score = 2;

		if (score > best_score) {
			best = cdev;
			best_score = score;
			if (score == 3)
				break;
		}
	}
	return best;
}

static bool macho_kbd_bl_led_available(u32 *max_brightness_out)
{
	struct led_classdev *cdev;
	u32 max_br = 0;

	down_read(&leds_list_lock);
	cdev = macho_kbd_bl_find_led_locked();
	if (cdev)
		max_br = cdev->max_brightness ? cdev->max_brightness :
						MACHO_KBD_BL_MAX_LOGICAL;
	up_read(&leds_list_lock);

	if (!cdev)
		return false;
	if (max_brightness_out)
		*max_brightness_out = max_br;
	return true;
}

static int macho_kbd_bl_led_get(u32 *brightness_out, u32 *max_out)
{
	struct led_classdev *cdev;
	u32 cur, max_br;
	int ret;

	down_read(&leds_list_lock);
	cdev = macho_kbd_bl_find_led_locked();
	if (!cdev) {
		up_read(&leds_list_lock);
		return -ENODEV;
	}

	mutex_lock(&cdev->led_access);
	ret = led_update_brightness(cdev);
	cur = cdev->brightness;
	max_br = cdev->max_brightness ? cdev->max_brightness :
					MACHO_KBD_BL_MAX_LOGICAL;
	mutex_unlock(&cdev->led_access);
	up_read(&leds_list_lock);

	if (ret < 0)
		return ret;
	if (brightness_out)
		*brightness_out = min(cur, max_br);
	if (max_out)
		*max_out = max_br;
	return 0;
}

static int macho_kbd_bl_led_set(u32 brightness)
{
	struct led_classdev *cdev;
	u32 max_br, clamped;
	int ret = 0;

	down_read(&leds_list_lock);
	cdev = macho_kbd_bl_find_led_locked();
	if (!cdev) {
		up_read(&leds_list_lock);
		return -ENODEV;
	}

	mutex_lock(&cdev->led_access);
	max_br = cdev->max_brightness ? cdev->max_brightness :
					MACHO_KBD_BL_MAX_LOGICAL;
	clamped = min(brightness, max_br);
	if (cdev->brightness_set_blocking)
		ret = led_set_brightness_sync(cdev, clamped);
	else
		led_set_brightness(cdev, clamped);
	mutex_unlock(&cdev->led_access);
	up_read(&leds_list_lock);
	return ret;
}
#else
static bool macho_kbd_bl_led_available(u32 *max_brightness_out)
{
	return false;
}

static int macho_kbd_bl_led_get(u32 *brightness_out, u32 *max_out)
{
	return -ENODEV;
}

static int macho_kbd_bl_led_set(u32 brightness)
{
	return -ENODEV;
}
#endif /* IS_REACHABLE(CONFIG_LEDS_CLASS) */

static bool macho_kbd_bl_smc_available(u32 *max_brightness_out)
{
	struct apple_smc *smc = apple_smc_get_primary();
	bool ok = false;

	if (!smc)
		return false;
	ok = apple_smc_key_exists(smc, SMC_KEY(LKSB));
	apple_smc_put_primary(smc);
	if (ok && max_brightness_out)
		*max_brightness_out = MACHO_KBD_BL_MAX_LOGICAL;
	return ok;
}

static int macho_kbd_bl_smc_get(u32 *brightness_out, u32 *max_out)
{
	struct apple_smc_key_info kinfo = {};
	struct apple_smc *smc;
	u8 buf[8] = {};
	u32 cur;
	int ret;

	smc = apple_smc_get_primary();
	if (!smc)
		return -ENODEV;

	ret = apple_smc_get_key_info(smc, SMC_KEY(LKSB), &kinfo);
	if (ret < 0 || !kinfo.size || kinfo.size > sizeof(buf)) {
		apple_smc_put_primary(smc);
		return ret < 0 ? ret : -EINVAL;
	}

	ret = apple_smc_read(smc, SMC_KEY(LKSB), buf, kinfo.size);
	apple_smc_put_primary(smc);
	if (ret < 0)
		return ret;

	if (kinfo.size >= 2 && kinfo.type_code == SMC_KEY(ui16))
		cur = min_t(u32, get_unaligned_be16(buf) >> 4,
			    MACHO_KBD_BL_MAX_LOGICAL);
	else
		cur = buf[0];

	if (brightness_out)
		*brightness_out = cur;
	if (max_out)
		*max_out = MACHO_KBD_BL_MAX_LOGICAL;
	return 0;
}

static int macho_kbd_bl_smc_set(u32 brightness)
{
	struct apple_smc_key_info kinfo = {};
	struct apple_smc *smc;
	u8 buf[8] = {};
	u32 clamped = min(brightness, MACHO_KBD_BL_MAX_LOGICAL);
	int ret;

	smc = apple_smc_get_primary();
	if (!smc)
		return -ENODEV;

	ret = apple_smc_get_key_info(smc, SMC_KEY(LKSB), &kinfo);
	if (ret < 0 || !kinfo.size || kinfo.size > sizeof(buf)) {
		apple_smc_put_primary(smc);
		return ret < 0 ? ret : -EINVAL;
	}

	if (kinfo.size >= 2 && kinfo.type_code == SMC_KEY(ui16))
		put_unaligned_be16((u16)(clamped << 4), buf);
	else
		buf[0] = (u8)clamped;

	ret = apple_smc_write(smc, SMC_KEY(LKSB), buf, kinfo.size);
	apple_smc_put_primary(smc);
	return ret < 0 ? ret : 0;
}

bool macho_kbd_backlight_available(u32 *max_brightness_out)
{
	if (macho_kbd_bl_led_available(max_brightness_out))
		return true;
	return macho_kbd_bl_smc_available(max_brightness_out);
}

int macho_kbd_backlight_get(u32 *brightness_out, u32 *max_out)
{
	int ret;

	ret = macho_kbd_bl_led_get(brightness_out, max_out);
	if (ret != -ENODEV)
		return ret;
	return macho_kbd_bl_smc_get(brightness_out, max_out);
}

int macho_kbd_backlight_set(u32 brightness)
{
	int ret;

	ret = macho_kbd_bl_led_set(brightness);
	if (ret != -ENODEV)
		return ret;
	return macho_kbd_bl_smc_set(brightness);
}

/*
 * IOHIDLibUserClient 24-byte shared memory element record (IOHIDElementValue)
 * and 96-byte descriptor entry (IOHIDElementStruct).
 */
#define MACHO_IOHID_ELEM_VALUE_SIZE		24U
#define MACHO_IOHID_ELEM_FLAGS_AND_SIZE		(MACHO_IOHID_ELEM_VALUE_SIZE << 8)

#define MACHO_IOHID_ELEM_TYPE_FEATURE		257U
#define MACHO_IOHID_ELEM_TYPE_COLLECTION	513U
#define MACHO_IOHID_COLLECTION_TYPE_APPLICATION	1U
#define MACHO_IOHID_ELEM_FLAG_VARIABLE		2U

#define MACHO_IOHID_REPORT_TYPE_FEATURE		2U

struct macho_iohid_element_value_shm {
	u32 cookie;
	u32 flags_and_size;
	u64 timestamp;
	u32 generation;
	u32 value;
} __packed;

struct macho_iohid_element_struct {
	u32 cookie_min;
	u32 cookie_max;
	u32 parent_cookie;
	u32 type;
	u32 collection_type;
	u32 flags;
	u32 usage_page;
	u32 usage_min;
	u32 usage_max;
	s32 min;
	s32 max;
	s32 scaled_min;
	s32 scaled_max;
	u32 size;
	u32 report_size;
	u32 report_count;
	u32 report_id;
	u32 unit;
	u32 unit_exponent;
	u32 duplicate_value_size;
	u32 duplicate_index;
	u32 bytes;
	u32 value_size;
	u32 raw_report_count;
} __packed;

static_assert(sizeof(struct macho_iohid_element_value_shm) == 24);
static_assert(sizeof(struct macho_iohid_element_struct) == 96);

static const struct macho_iohid_element_struct
macho_kbd_bl_elements[MACHO_KBD_BL_ELEMENT_COUNT] = {
	/* Cookie 1: Top-level Application Collection 0xFF00:0x000F */
	[0] = {
		.cookie_min = 1,
		.cookie_max = 1,
		.parent_cookie = 0,
		.type = MACHO_IOHID_ELEM_TYPE_COLLECTION,
		.collection_type = MACHO_IOHID_COLLECTION_TYPE_APPLICATION,
		.flags = 0,
		.usage_page = MACHO_KBD_BL_USAGE_PAGE,
		.usage_min = MACHO_KBD_BL_USAGE,
		.usage_max = MACHO_KBD_BL_USAGE,
		.value_size = MACHO_IOHID_ELEM_VALUE_SIZE,
	},
	/* Cookie 2: Feature Report 1, Usage 0xFF70:0x0001 (level 0..255) */
	[1] = {
		.cookie_min = 2,
		.cookie_max = 2,
		.parent_cookie = 1,
		.type = MACHO_IOHID_ELEM_TYPE_FEATURE,
		.flags = MACHO_IOHID_ELEM_FLAG_VARIABLE,
		.usage_page = MACHO_KBD_BL_ELEMENT_USAGE_PAGE,
		.usage_min = 1,
		.usage_max = 1,
		.min = 0,
		.max = 255,
		.scaled_min = 0,
		.scaled_max = 255,
		.size = 16,
		.report_size = 16,
		.report_count = 1,
		.report_id = 1,
		.bytes = 2,
		.value_size = MACHO_IOHID_ELEM_VALUE_SIZE,
		.raw_report_count = 1,
	},
	/* Cookie 3: Feature Report 1, Usage 0xFF70:0x0002 (levelFadeSpeed) */
	[2] = {
		.cookie_min = 3,
		.cookie_max = 3,
		.parent_cookie = 1,
		.type = MACHO_IOHID_ELEM_TYPE_FEATURE,
		.flags = MACHO_IOHID_ELEM_FLAG_VARIABLE,
		.usage_page = MACHO_KBD_BL_ELEMENT_USAGE_PAGE,
		.usage_min = 2,
		.usage_max = 2,
		.min = 0,
		.max = 10000,
		.scaled_min = 0,
		.scaled_max = 10000,
		.size = 16,
		.report_size = 16,
		.report_count = 1,
		.report_id = 1,
		.bytes = 2,
		.value_size = MACHO_IOHID_ELEM_VALUE_SIZE,
		.raw_report_count = 1,
	},
	/* Cookie 4: Feature Report 3, Usage 0xFF70:0x0003 (enable 0..1) */
	[3] = {
		.cookie_min = 4,
		.cookie_max = 4,
		.parent_cookie = 1,
		.type = MACHO_IOHID_ELEM_TYPE_FEATURE,
		.flags = MACHO_IOHID_ELEM_FLAG_VARIABLE,
		.usage_page = MACHO_KBD_BL_ELEMENT_USAGE_PAGE,
		.usage_min = 3,
		.usage_max = 3,
		.min = 0,
		.max = 1,
		.scaled_min = 0,
		.scaled_max = 1,
		.size = 8,
		.report_size = 8,
		.report_count = 1,
		.report_id = 3,
		.bytes = 1,
		.value_size = MACHO_IOHID_ELEM_VALUE_SIZE,
		.raw_report_count = 1,
	},
	/* Cookie 5: Feature Report 3, Usage 0xFF70:0x0004 (enableFadeSpeed) */
	[4] = {
		.cookie_min = 5,
		.cookie_max = 5,
		.parent_cookie = 1,
		.type = MACHO_IOHID_ELEM_TYPE_FEATURE,
		.flags = MACHO_IOHID_ELEM_FLAG_VARIABLE,
		.usage_page = MACHO_KBD_BL_ELEMENT_USAGE_PAGE,
		.usage_min = 4,
		.usage_max = 4,
		.min = 0,
		.max = 10000,
		.scaled_min = 0,
		.scaled_max = 10000,
		.size = 16,
		.report_size = 16,
		.report_count = 1,
		.report_id = 3,
		.bytes = 2,
		.value_size = MACHO_IOHID_ELEM_VALUE_SIZE,
		.raw_report_count = 1,
	},
};

/* IOHIDLibUserClient external method selectors 0..16 */
enum {
	MACHO_HIDLIB_UC_DEVICE_IS_VALID		= 0,
	MACHO_HIDLIB_UC_OPEN			= 1,
	MACHO_HIDLIB_UC_CLOSE			= 2,
	MACHO_HIDLIB_UC_CREATE_QUEUE		= 3,
	MACHO_HIDLIB_UC_DISPOSE_QUEUE		= 4,
	MACHO_HIDLIB_UC_ADD_ELEMENT_TO_QUEUE	= 5,
	MACHO_HIDLIB_UC_REMOVE_ELEMENT_FROM_QUEUE = 6,
	MACHO_HIDLIB_UC_QUEUE_HAS_ELEMENT	= 7,
	MACHO_HIDLIB_UC_START_QUEUE		= 8,
	MACHO_HIDLIB_UC_STOP_QUEUE		= 9,
	MACHO_HIDLIB_UC_UPDATE_ELEMENT_VALUES	= 10,
	MACHO_HIDLIB_UC_POST_ELEMENT_VALUES	= 11,
	MACHO_HIDLIB_UC_GET_REPORT		= 12,
	MACHO_HIDLIB_UC_SET_REPORT		= 13,
	MACHO_HIDLIB_UC_GET_ELEMENT_COUNT	= 14,
	MACHO_HIDLIB_UC_GET_ELEMENTS		= 15,
	MACHO_HIDLIB_UC_SET_QUEUE_ASYNC_PORT	= 16,
};

struct macho_kbd_bl_client {
	struct macho_hid_raw_shmem *elem_shmem;
	struct macho_hid_event_queue *dummy_queue;
	struct mutex lock;
	u32 level;		/* 0..255 logical */
	u32 level_fade_ms;	/* 0..10000 */
	u32 enable;		/* 0..1 */
	u32 enable_fade_ms;	/* 0..10000 */
	bool explicit_disable;
	bool open;
};

static u32 macho_kbd_bl_to_logical(u32 raw, u32 max_br)
{
	if (!max_br)
		return 0;
	if (max_br == MACHO_KBD_BL_MAX_LOGICAL)
		return min(raw, MACHO_KBD_BL_MAX_LOGICAL);
	return min_t(u32,
		     DIV_ROUND_CLOSEST(raw * MACHO_KBD_BL_MAX_LOGICAL, max_br),
		     MACHO_KBD_BL_MAX_LOGICAL);
}

static u32 macho_kbd_bl_from_logical(u32 logical, u32 max_br)
{
	u32 clamped = min(logical, MACHO_KBD_BL_MAX_LOGICAL);

	if (!max_br || max_br == MACHO_KBD_BL_MAX_LOGICAL)
		return clamped;
	return DIV_ROUND_CLOSEST(clamped * max_br, MACHO_KBD_BL_MAX_LOGICAL);
}

static int macho_kbd_bl_refresh_shmem_locked(struct macho_kbd_bl_client *client)
{
	struct macho_iohid_element_value_shm *shm =
		macho_hid_raw_shmem_ptr(client->elem_shmem);
	u32 raw_cur = 0, max_br = MACHO_KBD_BL_MAX_LOGICAL;
	u64 now = ktime_get_boottime_ns();
	u32 logical;
	int ret;

	if (!shm)
		return -ENODEV;

	ret = macho_kbd_backlight_get(&raw_cur, &max_br);
	if (ret)
		return ret;
	logical = macho_kbd_bl_to_logical(raw_cur, max_br);
	client->level = logical;
	client->enable = logical > 0 ? 1U : 0U;
	if (logical > 0)
		client->explicit_disable = false;

	WRITE_ONCE(shm[1].value, client->level);
	WRITE_ONCE(shm[1].timestamp, now);
	WRITE_ONCE(shm[1].generation, READ_ONCE(shm[1].generation) + 1);

	WRITE_ONCE(shm[2].value, client->level_fade_ms);
	WRITE_ONCE(shm[3].value, client->enable);
	WRITE_ONCE(shm[3].timestamp, now);
	WRITE_ONCE(shm[3].generation, READ_ONCE(shm[3].generation) + 1);

	WRITE_ONCE(shm[4].value, client->enable_fade_ms);
	return 0;
}

static int macho_kbd_bl_apply_hw_locked(struct macho_kbd_bl_client *client)
{
	u32 max_br;
	u32 target_logical = client->enable ? client->level : 0U;
	u32 target_hw;

	if (!macho_kbd_backlight_available(&max_br))
		return -ENODEV;
	target_hw = macho_kbd_bl_from_logical(target_logical, max_br);
	return macho_kbd_backlight_set(target_hw);
}

struct macho_kbd_bl_client *macho_kbd_bl_client_create(void)
{
	struct macho_iohid_element_value_shm *shm;
	struct macho_kbd_bl_client *client;
	unsigned int i;

	if (!macho_kbd_backlight_available(NULL))
		return ERR_PTR(-ENODEV);

	client = kzalloc_obj(*client);
	if (!client)
		return ERR_PTR(-ENOMEM);

	/*
	 * macho_hid_raw_shmem_create calls shmem_file_setup("darwin-kbdbl-elem",
	 * PAGE_SIZE, EMPTY_VMA_FLAGS) and maps a zeroed page into kernel vmap.
	 */
	client->elem_shmem = macho_hid_raw_shmem_create("darwin-kbdbl-elem",
							PAGE_SIZE);
	if (IS_ERR(client->elem_shmem)) {
		int err = PTR_ERR(client->elem_shmem);

		kfree(client);
		return ERR_PTR(err);
	}

	mutex_init(&client->lock);
	shm = macho_hid_raw_shmem_ptr(client->elem_shmem);
	for (i = 0; i < MACHO_KBD_BL_ELEMENT_COUNT; i++) {
		shm[i].cookie = i + 1;
		shm[i].flags_and_size = MACHO_IOHID_ELEM_FLAGS_AND_SIZE;
		shm[i].timestamp = 0;
		shm[i].generation = 1;
		shm[i].value = 0;
	}

	scoped_guard(mutex, &client->lock) {
		macho_kbd_bl_refresh_shmem_locked(client);
	}
	return client;
}

void macho_kbd_bl_client_destroy(struct macho_kbd_bl_client *client)
{
	if (!client)
		return;

	if (client->dummy_queue)
		macho_hid_event_queue_destroy(client->dummy_queue);
	macho_hid_raw_shmem_destroy(client->elem_shmem);
	kfree(client);
}

int macho_kbd_bl_client_map(struct macho_kbd_bl_client *client, u32 memory_type,
			    u64 options, u64 requested_address, u64 *address,
			    u64 *size, u64 *map_id)
{
	if (!client)
		return -EINVAL;

	if (memory_type == 0) {
		scoped_guard(mutex, &client->lock) {
			macho_kbd_bl_refresh_shmem_locked(client);
		}
		return macho_hid_raw_shmem_map(client->elem_shmem, 0, options,
					       requested_address, address,
					       size, map_id);
	}

	if (memory_type == 1) {
		scoped_guard(mutex, &client->lock) {
			if (!client->dummy_queue) {
				struct macho_hid_event_queue *q =
					macho_hid_event_queue_create(0);
				if (IS_ERR(q))
					return PTR_ERR(q);
				client->dummy_queue = q;
			}
		}
		return macho_hid_event_queue_map(client->dummy_queue, 0,
						 options, requested_address,
						 address, size, map_id);
	}

	return -EINVAL;
}

int macho_kbd_bl_client_unmap(struct macho_kbd_bl_client *client, u32 memory_type,
			      u64 address, u64 map_id)
{
	if (!client)
		return -EINVAL;

	if (memory_type == 0)
		return macho_hid_raw_shmem_unmap(client->elem_shmem, 0,
						 address, map_id);
	if (memory_type == 1 && client->dummy_queue)
		return macho_hid_event_queue_unmap(client->dummy_queue, 0,
						   address, map_id);
	return -EINVAL;
}

static u32 macho_kbd_bl_post_elements(struct macho_kbd_bl_client *client,
				      const u64 *in_scalars,
				      u32 in_scalar_count,
				      const void *in_struct,
				      size_t in_size)
{
	struct macho_iohid_element_value_shm *shm =
		macho_hid_raw_shmem_ptr(client->elem_shmem);
	bool saw_level = false, saw_enable = false;
	size_t i, count;

	if (!shm)
		return MACHO_SENSOR_IORETURN_ERROR;

	guard(mutex)(&client->lock);

	if (in_struct && in_size >= sizeof(u32)) {
		const u8 *p = in_struct;

		count = in_size / sizeof(u32);
		for (i = 0; i < count; i++) {
			u32 cookie = get_unaligned_le32(p + i * sizeof(u32));

			if (cookie == 2)
				saw_level = true;
			else if (cookie == 3)
				client->level_fade_ms =
					min_t(u32, READ_ONCE(shm[2].value), 10000U);
			else if (cookie == 4)
				saw_enable = true;
			else if (cookie == 5)
				client->enable_fade_ms =
					min_t(u32, READ_ONCE(shm[4].value), 10000U);
		}
	} else if (in_scalars && in_scalar_count > 0) {
		for (i = 0; i < in_scalar_count; i++) {
			u32 cookie = (u32)in_scalars[i];

			if (cookie == 2)
				saw_level = true;
			else if (cookie == 3)
				client->level_fade_ms =
					min_t(u32, READ_ONCE(shm[2].value), 10000U);
			else if (cookie == 4)
				saw_enable = true;
			else if (cookie == 5)
				client->enable_fade_ms =
					min_t(u32, READ_ONCE(shm[4].value), 10000U);
		}
	} else {
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
	}

	if (saw_level) {
		client->level = min_t(u32, READ_ONCE(shm[1].value),
				      MACHO_KBD_BL_MAX_LOGICAL);
		WRITE_ONCE(shm[1].value, client->level);
	}

	if (saw_enable) {
		client->enable = READ_ONCE(shm[3].value) ? 1U : 0U;
		client->explicit_disable = (client->enable == 0U);
		WRITE_ONCE(shm[3].value, client->enable);
	} else if (saw_level) {
		u32 shm_en = READ_ONCE(shm[3].value) ? 1U : 0U;

		if (shm_en) {
			client->enable = 1U;
			client->explicit_disable = false;
		} else if (!client->explicit_disable) {
			client->enable = client->level > 0 ? 1U : 0U;
			WRITE_ONCE(shm[3].value, client->enable);
		}
	}

	if (saw_level || saw_enable) {
		if (macho_kbd_bl_apply_hw_locked(client) < 0)
			return MACHO_SENSOR_IORETURN_ERROR;
	}

	return MACHO_SENSOR_IORETURN_SUCCESS;
}

static u32 macho_kbd_bl_get_report(struct macho_kbd_bl_client *client,
				   const u64 *in_scalars, u32 in_scalar_count,
				   void *out_struct, size_t *io_out_size)
{
	u32 report_type, report_id;
	u8 *out = out_struct;

	if (!in_scalars || in_scalar_count < 2 || !out_struct || !io_out_size)
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;

	report_type = (u32)in_scalars[0];
	report_id = (u32)in_scalars[1];
	if (report_type != MACHO_IOHID_REPORT_TYPE_FEATURE)
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;

	guard(mutex)(&client->lock);
	if (macho_kbd_bl_refresh_shmem_locked(client))
		return MACHO_SENSOR_IORETURN_ERROR;

	switch (report_id) {
	case 1:
		if (*io_out_size < 5)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		out[0] = 1;
		put_unaligned_le16((u16)client->level, &out[1]);
		put_unaligned_le16((u16)client->level_fade_ms, &out[3]);
		*io_out_size = 5;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case 3:
		if (*io_out_size < 4)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		out[0] = 3;
		out[1] = (u8)(client->enable ? 1 : 0);
		put_unaligned_le16((u16)client->enable_fade_ms, &out[2]);
		*io_out_size = 4;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	default:
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;
	}
}

static u32 macho_kbd_bl_set_report(struct macho_kbd_bl_client *client,
				   const u64 *in_scalars, u32 in_scalar_count,
				   const void *in_struct, size_t in_size)
{
	struct macho_iohid_element_value_shm *shm =
		macho_hid_raw_shmem_ptr(client->elem_shmem);
	const u8 *buf = in_struct;
	u32 report_type, report_id;

	if (!in_scalars || in_scalar_count < 2 || !in_struct || !in_size)
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;

	report_type = (u32)in_scalars[0];
	report_id = (u32)in_scalars[1];
	if (report_type != MACHO_IOHID_REPORT_TYPE_FEATURE)
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;

	/* Skip leading Report ID byte when present on wire */
	if (buf[0] == (u8)report_id &&
	    ((report_id == 1 && in_size >= 5) ||
	     (report_id == 3 && in_size >= 4))) {
		buf++;
		in_size--;
	}

	guard(mutex)(&client->lock);
	switch (report_id) {
	case 1:
		if (in_size < 4)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		client->level = min_t(u32, get_unaligned_le16(&buf[0]),
				      MACHO_KBD_BL_MAX_LOGICAL);
		client->level_fade_ms = min_t(u32, get_unaligned_le16(&buf[2]),
					      10000U);
		if (!client->explicit_disable && client->level > 0)
			client->enable = 1U;
		if (shm) {
			WRITE_ONCE(shm[1].value, client->level);
			WRITE_ONCE(shm[2].value, client->level_fade_ms);
			WRITE_ONCE(shm[3].value, client->enable);
		}
		break;

	case 3:
		if (in_size < 3)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		client->enable = buf[0] ? 1U : 0U;
		client->explicit_disable = (client->enable == 0U);
		client->enable_fade_ms = min_t(u32, get_unaligned_le16(&buf[1]),
					       10000U);
		if (shm) {
			WRITE_ONCE(shm[3].value, client->enable);
			WRITE_ONCE(shm[4].value, client->enable_fade_ms);
		}
		break;

	default:
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;
	}

	if (macho_kbd_bl_apply_hw_locked(client) < 0)
		return MACHO_SENSOR_IORETURN_ERROR;
	return MACHO_SENSOR_IORETURN_SUCCESS;
}

u32 macho_kbd_bl_client_method(struct macho_kbd_bl_client *client, u32 selector,
			       const u64 *in_scalars, u32 in_scalar_count,
			       const void *in_struct, size_t in_size,
			       u64 *out_scalars, u32 *io_out_scalar_count,
			       void *out_struct, size_t *io_out_size)
{
	u32 avail_scalars = io_out_scalar_count ? *io_out_scalar_count : 0;

	if (!client)
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;

	if (io_out_scalar_count)
		*io_out_scalar_count = 0;

	switch (selector) {
	case MACHO_HIDLIB_UC_DEVICE_IS_VALID:
		if (!out_scalars || avail_scalars < 2 || !io_out_scalar_count)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		out_scalars[0] = 1;
		out_scalars[1] = 1;
		*io_out_scalar_count = 2;
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_OPEN:
		scoped_guard(mutex, &client->lock) {
			client->open = true;
			macho_kbd_bl_refresh_shmem_locked(client);
		}
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_CLOSE:
		scoped_guard(mutex, &client->lock) {
			client->open = false;
		}
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_CREATE_QUEUE:
		if (out_scalars && avail_scalars >= 1 && io_out_scalar_count) {
			out_scalars[0] = 1;
			*io_out_scalar_count = 1;
		}
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_QUEUE_HAS_ELEMENT:
		if (out_scalars && avail_scalars >= 1 && io_out_scalar_count) {
			out_scalars[0] = 0;
			*io_out_scalar_count = 1;
		}
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_DISPOSE_QUEUE:
	case MACHO_HIDLIB_UC_ADD_ELEMENT_TO_QUEUE:
	case MACHO_HIDLIB_UC_REMOVE_ELEMENT_FROM_QUEUE:
	case MACHO_HIDLIB_UC_START_QUEUE:
	case MACHO_HIDLIB_UC_STOP_QUEUE:
	case MACHO_HIDLIB_UC_SET_QUEUE_ASYNC_PORT:
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_UPDATE_ELEMENT_VALUES:
		scoped_guard(mutex, &client->lock) {
			if (macho_kbd_bl_refresh_shmem_locked(client))
				return MACHO_SENSOR_IORETURN_ERROR;
		}
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_POST_ELEMENT_VALUES:
		if (io_out_size)
			*io_out_size = 0;
		return macho_kbd_bl_post_elements(client, in_scalars,
						  in_scalar_count,
						  in_struct, in_size);

	case MACHO_HIDLIB_UC_GET_REPORT:
		return macho_kbd_bl_get_report(client, in_scalars,
					       in_scalar_count,
					       out_struct, io_out_size);

	case MACHO_HIDLIB_UC_SET_REPORT:
		if (io_out_size)
			*io_out_size = 0;
		return macho_kbd_bl_set_report(client, in_scalars,
					       in_scalar_count,
					       in_struct, in_size);

	case MACHO_HIDLIB_UC_GET_ELEMENT_COUNT:
		if (!out_scalars || avail_scalars < 2 || !io_out_scalar_count)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		out_scalars[0] = MACHO_KBD_BL_ELEMENT_COUNT;
		out_scalars[1] = 0;
		*io_out_scalar_count = 2;
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;

	case MACHO_HIDLIB_UC_GET_ELEMENTS:
		if (!in_scalars || in_scalar_count < 1 || !io_out_size)
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		if (in_scalars[0] == 1) {
			*io_out_size = 0;
			return MACHO_SENSOR_IORETURN_SUCCESS;
		}
		if (in_scalars[0] != 0 || !out_struct ||
		    *io_out_size < sizeof(macho_kbd_bl_elements))
			return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
		memcpy(out_struct, macho_kbd_bl_elements,
		       sizeof(macho_kbd_bl_elements));
		*io_out_size = sizeof(macho_kbd_bl_elements);
		return MACHO_SENSOR_IORETURN_SUCCESS;

	default:
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;
	}
}

/*
 * ============================================================================
 * 3. AppleSMCClient (libSMC.dylib 168-byte SMCKeyData_t YPCEvent ABI)
 * ============================================================================
 */

struct macho_smc_vers {
	u8 major;
	u8 minor;
	u8 build;
	u8 reserved;
	u16 release;
};

struct macho_smc_plimit_data {
	u16 version;
	u16 length;
	u32 cpu_plimit;
	u32 gpu_plimit;
	u32 mem_plimit;
};

struct macho_smc_key_info_data {
	u32 data_size;
	u32 data_type;
	u8 data_attributes;
	u8 reserved[3];
};

struct macho_smc_param {
	u32 key;
	struct macho_smc_vers vers;
	u16 pad0;
	struct macho_smc_plimit_data plimit;
	struct macho_smc_key_info_data key_info;
	u8 result;
	u8 status;
	u8 data8;
	u8 pad1;
	u32 data32;
	u8 bytes[120];
};

static_assert(offsetof(struct macho_smc_param, key_info.data_size) == 0x1c);
static_assert(offsetof(struct macho_smc_param, key_info.data_type) == 0x20);
static_assert(offsetof(struct macho_smc_param, key_info.data_attributes) == 0x24);
static_assert(offsetof(struct macho_smc_param, result) == 0x28);
static_assert(offsetof(struct macho_smc_param, data8) == 0x2a);
static_assert(offsetof(struct macho_smc_param, data32) == 0x2c);
static_assert(offsetof(struct macho_smc_param, bytes) == 0x30);
static_assert(sizeof(struct macho_smc_param) == MACHO_SMC_STRUCT_SIZE);

bool macho_smc_available(void)
{
#if IS_ENABLED(CONFIG_MFD_MACSMC_CORE) || IS_REACHABLE(CONFIG_MFD_MACSMC_CORE)
	struct apple_smc *smc = apple_smc_get_primary();

	if (!smc)
		return false;
	apple_smc_put_primary(smc);
	return true;
#else
	return false;
#endif
}

#if IS_ENABLED(CONFIG_MFD_MACSMC_CORE) || IS_REACHABLE(CONFIG_MFD_MACSMC_CORE)
static u32 macho_smc_classify_error(struct apple_smc *smc, smc_key key,
				    u32 requested_size, bool is_write,
				    int err, u8 *smc_result_out)
{
	struct apple_smc_key_info kinfo = {};

	if (err == -EPERM)
		return MACHO_SENSOR_IORETURN_NOT_PRIVILEGED;

	if (apple_smc_get_key_info(smc, key, &kinfo) < 0) {
		*smc_result_out = MACHO_SMC_RESULT_KEY_NOT_FOUND;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}
	if (kinfo.size != requested_size) {
		*smc_result_out = MACHO_SMC_RESULT_KEY_SIZE_MISMATCH;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}
	if (!is_write && !(kinfo.flags & APPLE_SMC_READABLE)) {
		*smc_result_out = MACHO_SMC_RESULT_KEY_NOT_READABLE;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}
	if (is_write && !(kinfo.flags & APPLE_SMC_WRITABLE)) {
		*smc_result_out = MACHO_SMC_RESULT_KEY_NOT_WRITABLE;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}
	return MACHO_SENSOR_IORETURN_ERROR;
}
#endif

u32 macho_smc_client_method(u32 selector, const void *in_struct, size_t in_size,
			    void *out_struct, size_t *io_out_size)
{
#if IS_ENABLED(CONFIG_MFD_MACSMC_CORE) || IS_REACHABLE(CONFIG_MFD_MACSMC_CORE)
	struct apple_smc_key_info kinfo = {};
	const struct macho_smc_param *in;
	struct macho_smc_param *out;
	struct apple_smc *smc;
	u32 ioret = MACHO_SENSOR_IORETURN_SUCCESS;
	u32 size, wsize;
	int ret;

	if (selector == MACHO_SMC_CLIENT_OPEN ||
	    selector == MACHO_SMC_CLIENT_CLOSE) {
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}

	if (selector != MACHO_SMC_HANDLE_YPC_EVENT)
		return MACHO_SENSOR_IORETURN_UNSUPPORTED;

	if (!in_struct || !out_struct || !io_out_size ||
	    in_size != MACHO_SMC_STRUCT_SIZE ||
	    *io_out_size < MACHO_SMC_STRUCT_SIZE)
		return MACHO_SENSOR_IORETURN_BAD_ARGUMENT;

	/* Check privilege upfront before acquiring SMC for write commands */
	in = in_struct;
	if (in->data8 == MACHO_SMC_CMD_WRITE_KEY &&
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return MACHO_SENSOR_IORETURN_NOT_PRIVILEGED;

	smc = apple_smc_get_primary();
	if (!smc)
		return MACHO_SENSOR_IORETURN_NO_DEVICE;

	/* Copy input safely in case in_struct and out_struct alias */
	{
		struct macho_smc_param req = *in;

		out = out_struct;
		memset(out, 0, sizeof(*out));
		out->key = req.key;
		out->data8 = req.data8;
		*io_out_size = MACHO_SMC_STRUCT_SIZE;

		switch (req.data8) {
		case MACHO_SMC_CMD_READ_KEY:
			size = req.key_info.data_size;
			if (!size || size > sizeof(out->bytes)) {
				ioret = MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
				break;
			}
			out->key_info.data_size = size;
			ret = apple_smc_read(smc, req.key, out->bytes, size);
			if (ret < 0)
				ioret = macho_smc_classify_error(
					smc, req.key, size, false, ret,
					&out->result);
			break;

		case MACHO_SMC_CMD_WRITE_KEY:
			size = req.key_info.data_size;
			if (!size || size > sizeof(req.bytes)) {
				ioret = MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
				break;
			}
			out->key_info.data_size = size;
			ret = apple_smc_write(smc, req.key, req.bytes, size);
			if (ret < 0)
				ioret = macho_smc_classify_error(
					smc, req.key, size, true, ret,
					&out->result);
			break;

		case MACHO_SMC_CMD_GET_KEY_FROM_INDEX:
			if (req.data32 >= smc->key_count) {
				out->result = MACHO_SMC_RESULT_KEY_INDEX_RANGE_ERROR;
				break;
			}
			ret = apple_smc_get_key_by_index(smc, (int)req.data32,
							 &out->key);
			if (ret < 0)
				out->result = MACHO_SMC_RESULT_KEY_NOT_FOUND;
			break;

		case MACHO_SMC_CMD_GET_KEY_INFO:
			ret = apple_smc_get_key_info(smc, req.key, &kinfo);
			if (ret < 0) {
				out->result = MACHO_SMC_RESULT_KEY_NOT_FOUND;
				break;
			}
			out->key_info.data_size = kinfo.size;
			out->key_info.data_type = kinfo.type_code;
			out->key_info.data_attributes = kinfo.flags;
			break;

		case MACHO_SMC_CMD_READ_PKEY:
			if (!smc->be || !smc->be->rw) {
				ioret = MACHO_SENSOR_IORETURN_UNSUPPORTED;
				break;
			}
			size = req.key_info.data_size;
			wsize = req.data32 ? req.data32 : size;
			if (!size || size > sizeof(out->bytes) ||
			    !wsize || wsize > sizeof(req.bytes)) {
				ioret = MACHO_SENSOR_IORETURN_BAD_ARGUMENT;
				break;
			}
			out->key_info.data_size = size;
			ret = apple_smc_rw(smc, req.key, req.bytes, wsize,
					   out->bytes, size);
			if (ret < 0)
				ioret = macho_smc_classify_error(
					smc, req.key, size, false, ret,
					&out->result);
			break;

		default:
			ioret = MACHO_SENSOR_IORETURN_UNSUPPORTED;
			break;
		}
	}

	apple_smc_put_primary(smc);
	return ioret;
#else
	if (selector == MACHO_SMC_CLIENT_OPEN ||
	    selector == MACHO_SMC_CLIENT_CLOSE) {
		if (io_out_size)
			*io_out_size = 0;
		return MACHO_SENSOR_IORETURN_SUCCESS;
	}
	return MACHO_SENSOR_IORETURN_NO_DEVICE;
#endif
}
