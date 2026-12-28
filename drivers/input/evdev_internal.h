/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _DRIVERS_INPUT_EVDEV_INTERNAL_H
#define _DRIVERS_INPUT_EVDEV_INTERNAL_H

#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/input.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/wait.h>

struct evdev_client;
#ifdef CONFIG_BINFMT_MACHO
struct darwin_evdev_client;
#endif

struct evdev {
	int open;
	struct input_handle handle;
	struct evdev_client __rcu *grab;
	struct list_head client_list;
	spinlock_t client_lock; /* protects client_list */
	struct mutex mutex;
	struct device dev;
	struct cdev cdev;
	bool exist;
};

struct evdev_client {
	unsigned int head;
	unsigned int tail;
	unsigned int packet_head; /* [future] position of the first element of next packet */
	spinlock_t buffer_lock; /* protects access to buffer, head and tail */
	wait_queue_head_t wait;
	struct fasync_struct *fasync;
	struct evdev *evdev;
	struct list_head node;
	enum input_clock_type clk_type;
	bool revoked;
	unsigned long *evmasks[EV_CNT];
#ifdef CONFIG_BINFMT_MACHO
	struct darwin_evdev_client *darwin_client;
#endif
	unsigned int bufsize;
	struct input_event buffer[] __counted_by(bufsize);
};

static inline int evdev_fetch_next_event(struct evdev_client *client,
					 struct input_event *event)
{
	int have_event;

	spin_lock_irq(&client->buffer_lock);

	have_event = client->packet_head != client->tail;
	if (have_event) {
		*event = client->buffer[client->tail++];
		client->tail &= client->bufsize - 1;
	}

	spin_unlock_irq(&client->buffer_lock);

	return have_event;
}

static inline bool darwin_evdev_active(const struct evdev_client *client)
{
#if defined(CONFIG_BINFMT_MACHO) && IS_ENABLED(CONFIG_INPUT_EVDEV)
	return unlikely(client->darwin_client != NULL);
#else
	return false;
#endif
}

#endif /* _DRIVERS_INPUT_EVDEV_INTERNAL_H */
