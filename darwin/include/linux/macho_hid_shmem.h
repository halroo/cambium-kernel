/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_HID_SHMEM_H
#define _LINUX_MACHO_HID_SHMEM_H

#include <linux/types.h>

struct macho_hid_session;
struct macho_hid_event_queue;
struct macho_hid_pointer_report;
struct macho_hid_raw_shmem;

/* The connection owner serializes operations and validates the calling task. */
struct macho_hid_session *macho_hid_session_create(void);
void macho_hid_session_destroy(struct macho_hid_session *session);
int macho_hid_session_initialize(struct macho_hid_session *session, u64 version);
bool macho_hid_session_events_open(void);
int macho_hid_session_map(struct macho_hid_session *session, u32 memory_type,
			  u64 options, u64 requested_address, u64 *address,
			  u64 *size, u64 *map_id);
int macho_hid_session_unmap(struct macho_hid_session *session, u32 memory_type,
			    u64 address, u64 map_id);

/* The authorized connection owns the queue and quiesces producers before destroy. */
struct macho_hid_event_queue *macho_hid_event_queue_create(u64 sender_id);
void macho_hid_event_queue_destroy(struct macho_hid_event_queue *queue);
int macho_hid_event_queue_map(struct macho_hid_event_queue *queue, u32 memory_type,
			      u64 options, u64 requested_address, u64 *address,
			      u64 *size, u64 *map_id);
int macho_hid_event_queue_unmap(struct macho_hid_event_queue *queue, u32 memory_type,
				u64 address, u64 map_id);
/* Push and pending can run in atomic context. Push returns a wakeup decision. */
bool macho_hid_event_queue_push(struct macho_hid_event_queue *queue,
				const struct macho_hid_pointer_report *report);
bool macho_hid_event_queue_push_raw(struct macho_hid_event_queue *queue,
				    const void *payload, u32 payload_size);
bool macho_hid_event_queue_pending(struct macho_hid_event_queue *queue);

/* Generic shmem region for IOHIDLibUserClient element value tables. */
struct macho_hid_raw_shmem *macho_hid_raw_shmem_create(const char *name,
						       unsigned long size);
void macho_hid_raw_shmem_destroy(struct macho_hid_raw_shmem *shmem);
void *macho_hid_raw_shmem_ptr(struct macho_hid_raw_shmem *shmem);
int macho_hid_raw_shmem_map(struct macho_hid_raw_shmem *shmem, u32 memory_type,
			    u64 options, u64 requested_address, u64 *address,
			    u64 *size, u64 *map_id);
int macho_hid_raw_shmem_unmap(struct macho_hid_raw_shmem *shmem, u32 memory_type,
			      u64 address, u64 map_id);

#endif /* _LINUX_MACHO_HID_SHMEM_H */
