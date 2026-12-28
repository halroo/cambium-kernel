/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _MACHO_SURFACE_EVENT_H
#define _MACHO_SURFACE_EVENT_H

#include <linux/list.h>
#include <linux/types.h>

struct macho_io_async;
struct macho_ipc;
struct macho_ipc_port;
struct macho_endpoint;
struct file;
struct poll_table_struct;
struct macho_surface_backing;
struct macho_surface_client;
struct macho_surface_event;
struct macho_surface_event_view;

struct macho_surface_event_wait {
	struct list_head link;
	struct macho_surface_client *client;
	struct macho_endpoint *reference;
	bool cancelled;
};

struct macho_surface_transaction_match {
	struct macho_endpoint *reference;
	u64 threshold;
	bool write;
};

struct macho_surface_transaction_query {
	struct macho_surface_transaction_match *matches;
	u32 written, total, filtered;
};

struct macho_surface_wait {
	struct macho_surface_backing *backing;
	struct macho_surface_event_wait transaction;
	struct macho_surface_transaction_query dependencies;
	bool dependencies_captured;
	u32 next;
	u64 sequence, threshold, write_through;
};

/* Port lookup, mapping and listener registration use the IPC namespace lock. */
int macho_surface_event_create(struct macho_ipc *ipc, u64 options, u64 *reply);
struct macho_surface_event *macho_surface_event_find(struct macho_ipc *ipc, u32 name);
struct macho_endpoint *macho_surface_event_hold(struct macho_ipc *ipc, u32 name);
struct macho_surface_event *macho_surface_event_from_endpoint(const struct macho_endpoint *endpoint);
struct macho_surface_event *macho_surface_event_get(struct macho_surface_event *event);
void macho_surface_event_put(void *event);
u64 macho_surface_event_read(const struct macho_surface_event *event);
u64 macho_surface_event_options(const struct macho_surface_event *event);
struct file *macho_surface_event_value_file(struct macho_surface_event *event);
__poll_t macho_surface_event_poll(struct macho_surface_event *event, struct file *file,
				 struct poll_table_struct *wait, u64 observed);
int macho_surface_event_query(struct macho_ipc_port *right, struct macho_surface_event *event,
			      u64 *reply);
void macho_surface_event_unmap(struct macho_surface_event_view *view);
int macho_surface_event_signal(struct macho_surface_event *event, u64 value);
int macho_surface_event_publish(struct macho_surface_event *event, u64 value);
/* Takes ownership of the send reference while the wait is active. */
void macho_surface_event_wait_begin(struct macho_surface_client *client,
				    struct macho_endpoint *reference,
				    struct macho_surface_event_wait *wait);
int macho_surface_event_wait_finish(struct macho_surface_event_wait *wait,
				     u64 value, u32 timeout_ms);
int macho_surface_event_wait_value(struct macho_surface_event *event,
				   u64 target_value, u64 timeout_ms);
int macho_surface_wait_write_transactions(struct macho_surface_backing *backing,
					  u32 timeout_ms);
int macho_surface_event_add_listener(struct macho_surface_client *client,
				      const struct macho_io_async *async);
int macho_surface_event_remove_listener(struct macho_surface_client *client, u64 token);
int macho_surface_event_notify(struct macho_surface_client *client,
				struct macho_surface_event *event, const u64 *args);

int macho_surface_append_transaction(struct macho_surface_backing *backing,
				      struct macho_endpoint *reference, u64 threshold, bool write);
int macho_surface_query_transactions(struct macho_surface_backing *backing, u64 capacity,
				     u32 filter, bool prune,
				     struct macho_surface_transaction_query *query);
void macho_surface_put_transaction_query(struct macho_surface_transaction_query *query);
void macho_surface_prune_transactions(struct macho_surface_backing *backing);

#endif /* _MACHO_SURFACE_EVENT_H */
