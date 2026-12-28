// SPDX-License-Identifier: GPL-2.0-only OR MIT

#include <linux/atomic.h>
#include <linux/bits.h>
#include <linux/device.h>
#include <linux/init.h>
#include <linux/input.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/macho_hid.h>
#include <linux/minmax.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

#define MACHO_HID_POINTER_MAX_COOKIE GENMASK_ULL(59, 0)
#define MACHO_HID_MAX_PENDING_KEYS 16

struct macho_hid_key_transition {
	u16 usage;
	bool down;
};

struct macho_hid_handle {
	struct input_handle handle;
	struct list_head pointer_node;
	struct macho_hid_pointer_info pointer;
	/* The input device's event_lock protects the list and packet state. */
	struct list_head subscribers;
	struct macho_hid_pointer_report pending;
	struct macho_hid_key_transition pending_keys[MACHO_HID_MAX_PENDING_KEYS];
	unsigned int pending_key_count;
	u32 reported_buttons;
	bool is_touchpad, is_abs_pointer;
	bool touch_active, touch_tracking, saw_abs_x, saw_abs_y;
	s32 last_abs_x, last_abs_y, cur_abs_x, cur_abs_y;
	s32 rem_x, rem_y, abs_scale_x, abs_scale_y;
};

struct macho_hid_pointer_subscription {
	struct list_head node;
	struct macho_hid_handle *hid;
	void (*report)(void *context, const struct macho_hid_pointer_report *packet);
	void *context;
};

static atomic_t macho_hid_devices = ATOMIC_INIT(0);
static atomic64_t macho_hid_last_event_ns;
static DEFINE_SPINLOCK(macho_hid_pointer_lock);
/* Serializes subscription changes with input handle disconnection. */
static DEFINE_MUTEX(macho_hid_subscription_lock);
static LIST_HEAD(macho_hid_pointers);
static u64 macho_hid_last_cookie;
static u64 macho_hid_topology_version;

bool macho_hid_available(void)
{
	return atomic_read(&macho_hid_devices) != 0;
}

static bool macho_hid_is_pointer(const struct macho_hid_pointer_info *info)
{
	return !info->usage || info->usage == MACHO_HID_MOUSE_USAGE;
}

static bool macho_hid_next(u64 after, struct macho_hid_pointer_info *info, bool pointer_only)
{
	struct macho_hid_handle *hid;

	guard(spinlock_irqsave)(&macho_hid_pointer_lock);
	list_for_each_entry(hid, &macho_hid_pointers, pointer_node) {
		if (hid->pointer.cookie > after &&
		    (!pointer_only || macho_hid_is_pointer(&hid->pointer))) {
			*info = hid->pointer;
			return true;
		}
	}
	return false;
}

static bool macho_hid_get(u64 cookie, struct macho_hid_pointer_info *info, bool pointer_only)
{
	struct macho_hid_pointer_info found;

	if (!cookie || !macho_hid_next(cookie - 1, &found, pointer_only) ||
	    found.cookie != cookie)
		return false;
	*info = found;
	return true;
}

bool macho_hid_pointer_next(u64 after, struct macho_hid_pointer_info *info)
{
	return macho_hid_next(after, info, true);
}

bool macho_hid_pointer_get(u64 cookie, struct macho_hid_pointer_info *info)
{
	return macho_hid_get(cookie, info, true);
}

bool macho_hid_service_next(u64 after, struct macho_hid_pointer_info *info)
{
	return macho_hid_next(after, info, false);
}

bool macho_hid_service_get(u64 cookie, struct macho_hid_pointer_info *info)
{
	return macho_hid_get(cookie, info, false);
}

u64 macho_hid_pointer_topology_version(void)
{
	guard(spinlock_irqsave)(&macho_hid_pointer_lock);
	return macho_hid_topology_version;
}

u64 macho_hid_idle_ns(void)
{
	u64 last = atomic64_read(&macho_hid_last_event_ns);
	u64 now = ktime_get_raw_ns();

	return last && now > last ? now - last : 0;
}

static struct macho_hid_handle *macho_hid_pointer_find(u64 cookie)
{
	struct macho_hid_handle *hid;

	lockdep_assert_held(&macho_hid_subscription_lock);
	guard(spinlock_irqsave)(&macho_hid_pointer_lock);
	list_for_each_entry(hid, &macho_hid_pointers, pointer_node) {
		if (hid->pointer.cookie == cookie)
			return hid;
	}
	return NULL;
}

struct macho_hid_pointer_subscription *
macho_hid_pointer_subscribe(u64 cookie,
			    void (*report)(void *context,
				   const struct macho_hid_pointer_report *packet),
			    void *context)
{
	struct macho_hid_pointer_subscription *sub;
	struct macho_hid_handle *hid;
	struct input_dev *dev;
	unsigned int button;
	bool first;
	int error;

	if (!report)
		return ERR_PTR(-EINVAL);
	if (!cookie)
		return ERR_PTR(-ENODEV);
	sub = kmalloc_obj(*sub);
	if (!sub)
		return ERR_PTR(-ENOMEM);

	guard(mutex)(&macho_hid_subscription_lock);
	hid = macho_hid_pointer_find(cookie);
	if (!hid) {
		error = -ENODEV;
		goto free_sub;
	}

	/* The device callback only reads this list, under event_lock. */
	first = list_empty(&hid->subscribers);
	if (first) {
		error = input_open_device(&hid->handle);
		if (error)
			goto free_sub;
	}

	sub->hid = hid;
	sub->report = report;
	sub->context = context;
	dev = hid->handle.dev;
	scoped_guard(spinlock_irq, &dev->event_lock) {
		if (first) {
			hid->pending = (struct macho_hid_pointer_report){};
			hid->pending_key_count = 0;
			hid->touch_active = false;
			hid->touch_tracking = false;
			hid->saw_abs_x = false;
			hid->saw_abs_y = false;
			hid->rem_x = 0;
			hid->rem_y = 0;
			if (macho_hid_is_pointer(&hid->pointer)) {
				for (button = BTN_LEFT; button <= BTN_TASK; button++) {
					if (test_bit(button, dev->key))
						hid->pending.buttons |= BIT(button - BTN_LEFT);
				}
			}
			hid->reported_buttons = hid->pending.buttons;
		}
		list_add_tail(&sub->node, &hid->subscribers);
	}
	return sub;

free_sub:
	kfree(sub);
	return ERR_PTR(error);
}

void macho_hid_pointer_unsubscribe(struct macho_hid_pointer_subscription *sub)
{
	struct macho_hid_handle *hid;

	if (!sub)
		return;

	guard(mutex)(&macho_hid_subscription_lock);
	hid = sub->hid;
	if (hid) {
		scoped_guard(spinlock_irq, &hid->handle.dev->event_lock)
			list_del(&sub->node);
		if (list_empty(&hid->subscribers))
			input_close_device(&hid->handle);
	}
	kfree(sub);
}

/* Standard USB HID Usage Page 0x07 (Keyboard/Keypad) codes for Linux EV_KEY. */
static const u8 macho_hid_key_usage[] = {
	[KEY_A] = 0x04, [KEY_B] = 0x05, [KEY_C] = 0x06, [KEY_D] = 0x07,
	[KEY_E] = 0x08, [KEY_F] = 0x09, [KEY_G] = 0x0a, [KEY_H] = 0x0b,
	[KEY_I] = 0x0c, [KEY_J] = 0x0d, [KEY_K] = 0x0e, [KEY_L] = 0x0f,
	[KEY_M] = 0x10, [KEY_N] = 0x11, [KEY_O] = 0x12, [KEY_P] = 0x13,
	[KEY_Q] = 0x14, [KEY_R] = 0x15, [KEY_S] = 0x16, [KEY_T] = 0x17,
	[KEY_U] = 0x18, [KEY_V] = 0x19, [KEY_W] = 0x1a, [KEY_X] = 0x1b,
	[KEY_Y] = 0x1c, [KEY_Z] = 0x1d,
	[KEY_1] = 0x1e, [KEY_2] = 0x1f, [KEY_3] = 0x20, [KEY_4] = 0x21,
	[KEY_5] = 0x22, [KEY_6] = 0x23, [KEY_7] = 0x24, [KEY_8] = 0x25,
	[KEY_9] = 0x26, [KEY_0] = 0x27,
	[KEY_ENTER] = 0x28, [KEY_ESC] = 0x29, [KEY_BACKSPACE] = 0x2a,
	[KEY_TAB] = 0x2b, [KEY_SPACE] = 0x2c, [KEY_MINUS] = 0x2d,
	[KEY_EQUAL] = 0x2e, [KEY_LEFTBRACE] = 0x2f, [KEY_RIGHTBRACE] = 0x30,
	[KEY_BACKSLASH] = 0x31, [KEY_SEMICOLON] = 0x33, [KEY_APOSTROPHE] = 0x34,
	[KEY_GRAVE] = 0x35, [KEY_COMMA] = 0x36, [KEY_DOT] = 0x37,
	[KEY_SLASH] = 0x38, [KEY_CAPSLOCK] = 0x39,
	[KEY_F1] = 0x3a, [KEY_F2] = 0x3b, [KEY_F3] = 0x3c, [KEY_F4] = 0x3d,
	[KEY_F5] = 0x3e, [KEY_F6] = 0x3f, [KEY_F7] = 0x40, [KEY_F8] = 0x41,
	[KEY_F9] = 0x42, [KEY_F10] = 0x43, [KEY_F11] = 0x44, [KEY_F12] = 0x45,
	[KEY_SYSRQ] = 0x46, [KEY_SCROLLLOCK] = 0x47, [KEY_PAUSE] = 0x48,
	[KEY_INSERT] = 0x49, [KEY_HOME] = 0x4a, [KEY_PAGEUP] = 0x4b,
	[KEY_DELETE] = 0x4c, [KEY_END] = 0x4d, [KEY_PAGEDOWN] = 0x4e,
	[KEY_RIGHT] = 0x4f, [KEY_LEFT] = 0x50, [KEY_DOWN] = 0x51, [KEY_UP] = 0x52,
	[KEY_NUMLOCK] = 0x53, [KEY_KPSLASH] = 0x54, [KEY_KPASTERISK] = 0x55,
	[KEY_KPMINUS] = 0x56, [KEY_KPPLUS] = 0x57, [KEY_KPENTER] = 0x58,
	[KEY_KP1] = 0x59, [KEY_KP2] = 0x5a, [KEY_KP3] = 0x5b, [KEY_KP4] = 0x5c,
	[KEY_KP5] = 0x5d, [KEY_KP6] = 0x5e, [KEY_KP7] = 0x5f, [KEY_KP8] = 0x60,
	[KEY_KP9] = 0x61, [KEY_KP0] = 0x62, [KEY_KPDOT] = 0x63,
	[KEY_102ND] = 0x64, [KEY_KPEQUAL] = 0x67,
	[KEY_LEFTCTRL] = 0xe0, [KEY_LEFTSHIFT] = 0xe1,
	[KEY_LEFTALT] = 0xe2, [KEY_LEFTMETA] = 0xe3,
	[KEY_RIGHTCTRL] = 0xe4, [KEY_RIGHTSHIFT] = 0xe5,
	[KEY_RIGHTALT] = 0xe6, [KEY_RIGHTMETA] = 0xe7,
};

/* IOHID absolute positions are fractions of the logical axis range. */
static s32 macho_hid_absolute_axis(struct input_dev *dev, unsigned int axis)
{
	s32 min = input_abs_get_min(dev, axis);
	s32 max = input_abs_get_max(dev, axis);
	s32 value = input_abs_get_val(dev, axis);

	if (max <= min || value <= min)
		return 0;
	if (value >= max)
		return 1 << 16;
	return div_u64(((s64)value - min) << 16, (s64)max - min);
}

static void macho_hid_event(struct input_handle *handle, unsigned int type,
			    unsigned int code, int value)
{
	struct macho_hid_handle *hid = container_of(handle, struct macho_hid_handle, handle);
	struct macho_hid_pointer_subscription *sub;
	struct macho_hid_pointer_report *pending = &hid->pending;

	if (list_empty(&hid->subscribers))
		return;

	if (hid->pointer.usage == MACHO_HID_KEYBOARD_USAGE) {
		if (type == EV_SYN && code == SYN_DROPPED) {
			hid->pending_key_count = 0;
		} else if (type == EV_KEY && (value == 0 || value == 1)) {
			u8 usage = code < ARRAY_SIZE(macho_hid_key_usage) ?
				   macho_hid_key_usage[code] : 0;

			if (usage && hid->pending_key_count < ARRAY_SIZE(hid->pending_keys))
				hid->pending_keys[hid->pending_key_count++] =
					(struct macho_hid_key_transition){
						.usage = usage,
						.down = value == 1,
					};
		} else if (type == EV_SYN && code == SYN_REPORT && hid->pending_key_count) {
			u64 now = ktime_get_raw_ns();

			atomic64_set(&macho_hid_last_event_ns, now);
			for (unsigned int i = 0; i < hid->pending_key_count; i++) {
				struct macho_hid_pointer_report key_report = {
					.key_usage = hid->pending_keys[i].usage,
					.key_down = hid->pending_keys[i].down,
					.time_ns = now,
				};

				list_for_each_entry(sub, &hid->subscribers, node)
					sub->report(sub->context, &key_report);
			}
			hid->pending_key_count = 0;
		}
		return;
	}

	if (!macho_hid_is_pointer(&hid->pointer))
		return;

	if (type == EV_SYN && code == SYN_DROPPED) {
		pending->x = 0;
		pending->y = 0;
		hid->touch_tracking = false;
		hid->saw_abs_x = false;
		hid->saw_abs_y = false;
		hid->rem_x = 0;
		hid->rem_y = 0;
		return;
	}

	if (type == EV_REL && code == REL_X)
		pending->x = clamp_t(s64, (s64)pending->x + value, S32_MIN, S32_MAX);
	else if (type == EV_REL && code == REL_Y)
		pending->y = clamp_t(s64, (s64)pending->y + value, S32_MIN, S32_MAX);
	else if ((hid->is_touchpad || hid->is_abs_pointer) && type == EV_ABS && code == ABS_X) {
		hid->cur_abs_x = value;
		hid->saw_abs_x = true;
	} else if ((hid->is_touchpad || hid->is_abs_pointer) && type == EV_ABS && code == ABS_Y) {
		hid->cur_abs_y = value;
		hid->saw_abs_y = true;
	} else if (hid->is_touchpad && type == EV_KEY &&
		   (code == BTN_TOUCH || code == BTN_TOOL_FINGER)) {
		if (value == 1 && !hid->touch_active) {
			hid->touch_active = true;
			hid->touch_tracking = false;
			hid->rem_x = 0;
			hid->rem_y = 0;
		} else if (!value && code == BTN_TOUCH) {
			hid->touch_active = false;
			hid->touch_tracking = false;
			hid->rem_x = 0;
			hid->rem_y = 0;
		}
	} else if (type == EV_KEY && code >= BTN_LEFT && code <= BTN_TASK) {
		if (value == 1)
			pending->buttons |= BIT(code - BTN_LEFT);
		else if (!value)
			pending->buttons &= ~BIT(code - BTN_LEFT);
	} else if (type == EV_SYN && code == SYN_REPORT) {
		pending->changed = pending->buttons ^ hid->reported_buttons;
		if (hid->is_abs_pointer) {
			if (!hid->saw_abs_x && !hid->saw_abs_y && !pending->changed)
				return;
			/* input core suppresses unchanged axes, including on clicks. */
			pending->absolute = true;
			pending->x = macho_hid_absolute_axis(handle->dev, ABS_X);
			pending->y = macho_hid_absolute_axis(handle->dev, ABS_Y);
		} else if (hid->is_touchpad) {
			if (hid->touch_active) {
				if (!hid->touch_tracking) {
					if (hid->saw_abs_x)
						hid->last_abs_x = hid->cur_abs_x;
					if (hid->saw_abs_y)
						hid->last_abs_y = hid->cur_abs_y;
					if (hid->saw_abs_x || hid->saw_abs_y)
						hid->touch_tracking = true;
				} else {
					if (hid->saw_abs_x) {
						s64 raw = (s64)hid->cur_abs_x - hid->last_abs_x + hid->rem_x;
						s64 step = div_s64_rem(raw, hid->abs_scale_x, &hid->rem_x);

						pending->x = clamp_t(s64, (s64)pending->x + step,
								      S32_MIN, S32_MAX);
						hid->last_abs_x = hid->cur_abs_x;
					}
					if (hid->saw_abs_y) {
						s64 raw = (s64)hid->cur_abs_y - hid->last_abs_y + hid->rem_y;
						s64 step = div_s64_rem(raw, hid->abs_scale_y, &hid->rem_y);

						pending->y = clamp_t(s64, (s64)pending->y + step,
								      S32_MIN, S32_MAX);
						hid->last_abs_y = hid->cur_abs_y;
					}
				}
			}
		}
		hid->saw_abs_x = false;
		hid->saw_abs_y = false;
		if (!pending->absolute && !pending->x && !pending->y && !pending->changed)
			return;
		pending->time_ns = ktime_get_raw_ns();
		atomic64_set(&macho_hid_last_event_ns, pending->time_ns);
		list_for_each_entry(sub, &hid->subscribers, node)
			sub->report(sub->context, pending);
		hid->reported_buttons = pending->buttons;
		pending->x = 0;
		pending->y = 0;
	}
}

static bool macho_hid_is_keyboard(const struct input_dev *dev)
{
	return test_bit(EV_KEY, dev->evbit) && test_bit(KEY_A, dev->keybit) &&
	       test_bit(KEY_ENTER, dev->keybit);
}

static bool macho_hid_is_touchpad(const struct input_dev *dev)
{
	return test_bit(EV_KEY, dev->evbit) && test_bit(EV_ABS, dev->evbit) &&
	       test_bit(ABS_X, dev->absbit) && test_bit(ABS_Y, dev->absbit) &&
	       test_bit(BTN_LEFT, dev->keybit) &&
	       (test_bit(BTN_TOUCH, dev->keybit) || test_bit(BTN_TOOL_FINGER, dev->keybit)) &&
	       !test_bit(INPUT_PROP_DIRECT, dev->propbit);
}

static bool macho_hid_device_is_builtin(const struct input_dev *dev)
{
	const struct device *p;

	if (dev->id.bustype == BUS_I8042 || dev->id.bustype == BUS_HOST ||
	    dev->id.bustype == BUS_VIRTUAL || dev->id.bustype == BUS_SPI ||
	    dev->id.bustype == BUS_I2C)
		return true;
	if (dev->name && (strstr(dev->name, "Internal") ||
			  strstr(dev->name, "VirtIO") ||
			  strstr(dev->name, "AT Translated")))
		return true;
	if (dev->phys && (strstr(dev->phys, "bce") ||
			  strstr(dev->phys, "virtio") ||
			  strstr(dev->phys, "isa")))
		return true;
	for (p = dev->dev.parent; p; p = p->parent) {
		const char *dname = dev_name(p);
		const char *drv = p->driver ? p->driver->name : NULL;

		if ((dname && (strstr(dname, "bce") || strstr(dname, "virtio"))) ||
		    (drv && (strstr(drv, "apple-bce") || strstr(drv, "bce-vhci") ||
			     strstr(drv, "virtio"))))
			return true;
	}
	return false;
}

static void macho_hid_publish_service(struct macho_hid_handle *hid, u16 usage)
{
	struct input_dev *dev = hid->handle.dev;
	struct macho_hid_pointer_info *info = &hid->pointer;
	unsigned int button;

	info->bustype = dev->id.bustype;
	info->vendor = dev->id.vendor;
	info->product = dev->id.product;
	info->version = dev->id.version;
	info->usage_page = MACHO_HID_DESKTOP_USAGE_PAGE;
	info->usage = usage;
	info->built_in = macho_hid_device_is_builtin(dev);
	if (dev->name)
		strscpy(info->name, dev->name);
	if (usage == MACHO_HID_MOUSE_USAGE)
		for (button = BTN_LEFT; button <= BTN_TASK; button++)
			info->buttons += test_bit(button, dev->keybit);

	guard(spinlock_irqsave)(&macho_hid_pointer_lock);
	if (macho_hid_last_cookie == MACHO_HID_POINTER_MAX_COOKIE)
		return;
	info->cookie = ++macho_hid_last_cookie;
	list_add_tail(&hid->pointer_node, &macho_hid_pointers);
	macho_hid_topology_version++;
}

static int macho_hid_connect(struct input_handler *handler,
			     struct input_dev *dev,
			     const struct input_device_id *id)
{
	struct macho_hid_handle *hid;
	int error;

	hid = kzalloc_obj(*hid);
	if (!hid)
		return -ENOMEM;

	hid->handle.dev = dev;
	hid->handle.handler = handler;
	hid->handle.name = handler->name;
	INIT_LIST_HEAD(&hid->subscribers);

	/* Keep the handle closed: availability only depends on registration. */
	error = input_register_handle(&hid->handle);
	if (error) {
		kfree(hid);
		return error;
	}

	if (test_bit(EV_KEY, dev->evbit) && test_bit(EV_REL, dev->evbit) &&
	    test_bit(REL_X, dev->relbit) &&
	    test_bit(REL_Y, dev->relbit) && test_bit(BTN_LEFT, dev->keybit)) {
		macho_hid_publish_service(hid, MACHO_HID_MOUSE_USAGE);
	} else if (macho_hid_is_touchpad(dev)) {
		s64 span_x = (s64)input_abs_get_max(dev, ABS_X) - input_abs_get_min(dev, ABS_X);
		s64 span_y = (s64)input_abs_get_max(dev, ABS_Y) - input_abs_get_min(dev, ABS_Y);

		hid->is_touchpad = true;
		hid->abs_scale_x = max_t(s32, 1, div_s64(span_x, 1200));
		hid->abs_scale_y = max_t(s32, 1, div_s64(span_y, 900));
		macho_hid_publish_service(hid, MACHO_HID_MOUSE_USAGE);
	} else if (test_bit(EV_KEY, dev->evbit) && test_bit(EV_ABS, dev->evbit) &&
		   test_bit(ABS_X, dev->absbit) && test_bit(ABS_Y, dev->absbit) &&
		   test_bit(BTN_LEFT, dev->keybit)) {
		hid->is_abs_pointer = true;
		macho_hid_publish_service(hid, MACHO_HID_MOUSE_USAGE);
	} else if (macho_hid_is_keyboard(dev)) {
		macho_hid_publish_service(hid, MACHO_HID_KEYBOARD_USAGE);
	}

	atomic64_cmpxchg(&macho_hid_last_event_ns, 0, ktime_get_raw_ns());
	atomic_inc(&macho_hid_devices);
	return 0;
}

static void macho_hid_disconnect(struct input_handle *handle)
{
	struct macho_hid_handle *hid = container_of(handle, struct macho_hid_handle, handle);
	struct macho_hid_pointer_subscription *sub, *next;

	if (hid->pointer.cookie) {
		guard(mutex)(&macho_hid_subscription_lock);
		scoped_guard(spinlock_irqsave, &macho_hid_pointer_lock) {
			list_del(&hid->pointer_node);
			macho_hid_topology_version++;
		}
		if (!list_empty(&hid->subscribers)) {
			scoped_guard(spinlock_irq, &handle->dev->event_lock) {
				list_for_each_entry_safe(sub, next, &hid->subscribers, node) {
					list_del(&sub->node);
					sub->hid = NULL;
				}
			}
			input_close_device(handle);
		}
	}
	atomic_dec(&macho_hid_devices);
	input_unregister_handle(handle);
	kfree(hid);
}

static const struct input_device_id macho_hid_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT |
			 INPUT_DEVICE_ID_MATCH_KEYBIT,
		.evbit = { BIT_MASK(EV_KEY) },
		.keybit = { BIT_MASK(KEY_A) | BIT_MASK(KEY_ENTER) },
	},
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT |
			 INPUT_DEVICE_ID_MATCH_KEYBIT |
			 INPUT_DEVICE_ID_MATCH_RELBIT,
		.evbit = { BIT_MASK(EV_KEY) | BIT_MASK(EV_REL) },
		.keybit = { [BIT_WORD(BTN_LEFT)] = BIT_MASK(BTN_LEFT) },
		.relbit = { BIT_MASK(REL_X) | BIT_MASK(REL_Y) },
	},
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT |
			 INPUT_DEVICE_ID_MATCH_KEYBIT |
			 INPUT_DEVICE_ID_MATCH_ABSBIT,
		.evbit = { BIT_MASK(EV_KEY) | BIT_MASK(EV_ABS) },
		.keybit = { [BIT_WORD(BTN_LEFT)] = BIT_MASK(BTN_LEFT) },
		.absbit = { BIT_MASK(ABS_X) | BIT_MASK(ABS_Y) },
	},
	{ }
};

static struct input_handler macho_hid_handler = {
	.connect = macho_hid_connect,
	.disconnect = macho_hid_disconnect,
	.event = macho_hid_event,
	.name = "macho-hid",
	.id_table = macho_hid_ids,
};

static int __init macho_hid_init(void)
{
	return input_register_handler(&macho_hid_handler);
}
device_initcall(macho_hid_init);
