// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin /dev/usb_hid_kbd and /dev/usb_hid_mouse evdev event translation.
 */
#include <linux/bitmap.h>
#include <linux/cleanup.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/input.h>
#include <linux/input/hid-keyboard.h>
#include <linux/limits.h>
#include <linux/minmax.h>
#include <linux/mm_types.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "evdev_internal.h"

struct evdev_macho_keyboard {
	u32 sequence;
	DECLARE_BITMAP(reported, 256);
	DECLARE_BITMAP(target, 256);
};

struct evdev_macho_mouse {
	s64 dx, dy, wheel;
	u32 sequence;
	u8 buttons, reported_buttons;
	bool pending, dropped;
};

struct darwin_evdev_client {
	struct mutex lock;
	bool is_keyboard;
	union {
		struct evdev_macho_keyboard kbd;
		struct evdev_macho_mouse mouse;
	};
};

struct evdev_macho_event {
	__le32 sequence;
	u8 index, buttons;
	s8 dx, dy, wheel;
	u8 flags;
	__le16 abs_y;
};

static_assert(sizeof(struct evdev_macho_event) == 12);

static const unsigned int evdev_macho_buttons[] = {
	BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA,
};

static void evdev_macho_sync(struct evdev_client *client)
{
	struct evdev_macho_mouse *mouse = &client->darwin_client->mouse;
	struct input_dev *dev = client->evdev->handle.dev;
	unsigned long flags;
	int i;

	/* Take a button snapshot and discard stale events as one operation. */
	spin_lock_irqsave(&dev->event_lock, flags);
	spin_lock(&client->buffer_lock);
	mouse->buttons = 0;
	for (i = 0; i < ARRAY_SIZE(evdev_macho_buttons); i++)
		if (test_bit(evdev_macho_buttons[i], dev->key))
			mouse->buttons |= BIT(i);
	client->tail = client->packet_head = client->head;
	spin_unlock(&client->buffer_lock);
	spin_unlock_irqrestore(&dev->event_lock, flags);
}

void darwin_evdev_sync(struct evdev_client *client)
{
	if (client->darwin_client && !client->darwin_client->is_keyboard)
		evdev_macho_sync(client);
}
EXPORT_SYMBOL_GPL(darwin_evdev_sync);

int darwin_evdev_open(struct evdev_client *client, struct file *file)
{
	struct input_dev *dev = client->evdev->handle.dev;
	struct darwin_evdev_client *dc;
	char path[sizeof("/dev/usb_hid_mouse")], *name;
	bool keyboard;

	if (!darwin_mm_is_macho(current->mm))
		return 0;
	name = d_path(&file->f_path, path, sizeof(path));
	if (IS_ERR(name))
		return 0;
	keyboard = !strcmp(name, "/dev/usb_hid_kbd");
	if (!keyboard && strcmp(name, "/dev/usb_hid_mouse"))
		return 0;
	if ((file->f_mode & (FMODE_READ | FMODE_WRITE)) != FMODE_READ)
		return -EACCES;
	if (keyboard) {
		if (!test_bit(KEY_A, dev->keybit) || !test_bit(KEY_ENTER, dev->keybit))
			return -ENODEV;
	} else if (!test_bit(REL_X, dev->relbit) || !test_bit(REL_Y, dev->relbit) ||
		   !test_bit(BTN_LEFT, dev->keybit)) {
		return -ENODEV;
	}

	dc = kzalloc(sizeof(*dc), GFP_KERNEL);
	if (!dc)
		return -ENOMEM;
	mutex_init(&dc->lock);
	dc->is_keyboard = keyboard;
	client->darwin_client = dc;
	return 0;
}
EXPORT_SYMBOL_GPL(darwin_evdev_open);

void darwin_evdev_release(struct evdev_client *client)
{
	kfree(client->darwin_client);
	client->darwin_client = NULL;
}
EXPORT_SYMBOL_GPL(darwin_evdev_release);

static u8 evdev_key_usage(unsigned int code)
{
	const unsigned char *entry;

	if (!code || code == KEY_UNKNOWN || code > U8_MAX)
		return 0;
	entry = memchr(hid_keyboard + 4, code, 0xe8 - 4);
	return entry ? entry - hid_keyboard : 0;
}

static ssize_t evdev_macho_read_key(struct evdev_client *client, char __user *buffer,
				    size_t count)
{
	struct darwin_evdev_client *dc = client->darwin_client;
	struct evdev_macho_keyboard *kbd = &dc->kbd;
	struct input_dev *dev = client->evdev->handle.dev;
	DECLARE_BITMAP(changed, 256);
	struct {
		__le32 sequence;
		u8 usage, down, reserved[2];
	} record = {};
	struct input_event event;
	unsigned long code;
	unsigned int limit = client->bufsize;
	int ret;

	if (count < sizeof(record))
		return -EINVAL;
	ret = mutex_lock_interruptible(&dc->lock);
	if (ret)
		return ret;
	if (!READ_ONCE(client->evdev->exist) || READ_ONCE(client->revoked)) {
		ret = -ENODEV;
		goto out;
	}
	while (bitmap_equal(kbd->target, kbd->reported, 256) && limit-- &&
	       evdev_fetch_next_event(client, &event)) {
		if (event.type == EV_SYN && event.code == SYN_DROPPED) {
			scoped_guard(spinlock_irq, &dev->event_lock) {
				guard(spinlock)(&client->buffer_lock);
				client->tail = client->packet_head = client->head;
				bitmap_zero(kbd->target, 256);
				for_each_set_bit(code, dev->key, KEY_CNT) {
					u8 usage = evdev_key_usage(code);

					if (usage)
						__set_bit(usage, kbd->target);
				}
			}
		} else if (event.type == EV_KEY && event.value != 2) {
			u8 usage = evdev_key_usage(event.code);

			if (usage)
				__assign_bit(usage, kbd->target, event.value);
		}
	}
	ret = -EAGAIN;
	bitmap_xor(changed, kbd->target, kbd->reported, 256);
	code = find_first_bit(changed, 256);
	if (code == 256)
		goto out;
	record.sequence = cpu_to_le32(kbd->sequence + 1);
	record.usage = code;
	record.down = test_bit(code, kbd->target);
	ret = -EFAULT;
	if (copy_to_user(buffer, &record, sizeof(record)))
		goto out;
	kbd->sequence++;
	__assign_bit(code, kbd->reported, record.down);
	ret = sizeof(record);
out:
	mutex_unlock(&dc->lock);
	return ret;
}

static void evdev_macho_mouse_event(struct evdev_client *client,
				    const struct input_event *event)
{
	struct evdev_macho_mouse *mouse = &client->darwin_client->mouse;
	int i;

	if (event->type == EV_SYN) {
		if (event->code == SYN_DROPPED) {
			mouse->dx = mouse->dy = mouse->wheel = 0;
			mouse->dropped = true;
		} else if (event->code == SYN_REPORT) {
			if (mouse->dropped) {
				evdev_macho_sync(client);
				mouse->dropped = false;
			}
			mouse->pending = mouse->dx || mouse->dy || mouse->wheel ||
					 mouse->buttons != mouse->reported_buttons;
		}
		return;
	}
	if (mouse->dropped)
		return;

	if (event->type == EV_REL) {
		switch (event->code) {
		case REL_X:
			mouse->dx += event->value;
			break;
		case REL_Y:
			mouse->dy += event->value;
			break;
		case REL_WHEEL:
			mouse->wheel += event->value;
			break;
		}
	} else if (event->type == EV_KEY && event->value != 2) {
		for (i = 0; i < ARRAY_SIZE(evdev_macho_buttons); i++) {
			if (event->code == evdev_macho_buttons[i]) {
				if (event->value)
					mouse->buttons |= BIT(i);
				else
					mouse->buttons &= ~BIT(i);
				break;
			}
		}
	}
}

static ssize_t evdev_macho_read_mouse(struct evdev_client *client,
				      char __user *buffer, size_t count)
{
	struct darwin_evdev_client *dc = client->darwin_client;
	struct evdev_macho_mouse *mouse = &dc->mouse;
	struct evdev_macho_event record = {};
	struct input_event event;
	unsigned int limit = client->bufsize;
	ssize_t ret;

	if (count < sizeof(record))
		return -EINVAL;
	ret = mutex_lock_interruptible(&dc->lock);
	if (ret)
		return ret;

	ret = -ENODEV;
	if (!READ_ONCE(client->evdev->exist) || READ_ONCE(client->revoked))
		goto out;

	while (!mouse->pending && limit-- && evdev_fetch_next_event(client, &event))
		evdev_macho_mouse_event(client, &event);
	ret = -EAGAIN;
	if (!mouse->pending)
		goto out;

	record.sequence = cpu_to_le32(mouse->sequence + 1);
	record.buttons = mouse->buttons;
	record.dx = clamp_t(s64, mouse->dx, S8_MIN, S8_MAX);
	record.dy = clamp_t(s64, mouse->dy, S8_MIN, S8_MAX);
	record.wheel = clamp_t(s64, mouse->wheel, S8_MIN, S8_MAX);
	ret = -EFAULT;
	if (copy_to_user(buffer, &record, sizeof(record)))
		goto out;

	mouse->sequence++;
	mouse->reported_buttons = mouse->buttons;
	mouse->dx -= record.dx;
	mouse->dy -= record.dy;
	mouse->wheel -= record.wheel;
	mouse->pending = mouse->dx || mouse->dy || mouse->wheel;
	ret = sizeof(record);
out:
	mutex_unlock(&dc->lock);
	return ret;
}

ssize_t darwin_evdev_read(struct evdev_client *client, char __user *buffer,
			  size_t count)
{
	if (client->darwin_client->is_keyboard)
		return evdev_macho_read_key(client, buffer, count);
	return evdev_macho_read_mouse(client, buffer, count);
}
EXPORT_SYMBOL_GPL(darwin_evdev_read);
