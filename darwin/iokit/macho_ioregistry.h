/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_IOREGISTRY_H
#define _FS_MACHO_IOREGISTRY_H

#include <linux/types.h>

struct mm_struct;
struct macho_endpoint;
struct macho_io_service;
struct macho_io_predicate;
struct macho_io_iterator;
struct macho_io_provider;
struct io_tree;

struct macho_io_match_value {
	const struct io_tree *tree;
	u32 offset;
};

struct macho_io_match_table {
	struct macho_io_match_value predicate;
	struct macho_io_match_value properties;
};

struct macho_io_match_value macho_io_match_find(struct macho_io_match_value dict,
						const char *key);
bool macho_io_match_equal(struct macho_io_match_value a, struct macho_io_match_value b);
bool macho_io_match_number(struct macho_io_match_value value, u64 *number);
bool macho_io_match_dict(struct macho_io_match_value value);
bool macho_io_match_array(struct macho_io_match_value value);
bool macho_io_match_next(struct macho_io_match_value array, struct macho_io_match_value *item);
bool macho_io_match_has_keys(struct macho_io_match_value dict, struct macho_io_match_value keys);
bool macho_io_match_property(const struct macho_io_match_table *table, const char *key);

/* The framework treats backend_kind/cookie as opaque routing information. */
struct macho_io_service_description {
	u64 entry_id, parent_id, backend_cookie;
	u32 backend_kind;
	const char *name;
	const char *location; /* Optional registry location, separate from name. */
	const char * const *classes; /* Concrete class followed by its ancestors. */
	u32 class_count;
	const void *properties; /* Complete OSSerializeBinary typed dictionary. */
	u32 properties_size;
	/* Permanent code, called under the registry lock. Do not retain the tables
	 * or call back into the registry. NULL has base IOService matching semantics.
	 */
	bool (*match_property_table)(const struct macho_io_match_table *table);
};

/* Immutable, independently retained property snapshot. */
struct macho_io_property_snapshot {
	const void *data;
	u32 size;
};

struct macho_io_string_property {
	const char *key;
	const char *value;
};

/* Construct a driver entry with string properties on the initialized IOService plane. */
struct macho_io_service *
macho_io_service_create_with_strings(const struct macho_io_service_description *description,
				     const struct macho_io_string_property *props, u32 count);

enum macho_io_service_state {
	MACHO_IO_SERVICE_ATTACHED,
	MACHO_IO_SERVICE_PUBLISHED,
	MACHO_IO_SERVICE_MATCHED,
	MACHO_IO_SERVICE_TERMINATED,
};

enum macho_io_notification_type {
	MACHO_IO_NOTIFY_PUBLISH = 100,
	MACHO_IO_NOTIFY_MATCHED = 101,
	MACHO_IO_NOTIFY_TERMINATED = 102,
	MACHO_IO_NOTIFY_FIRST_PUBLISH = 103,
	MACHO_IO_NOTIFY_FIRST_MATCH = 104,
};

/*
 * Service creation initializes the root and snapshot providers before insertion.
 * A zero parent_id attaches the service directly to the root.
 * All constructors return an owned reference or ERR_PTR(-errno). Descriptions
 * and serialized data are copied; no backend instance reference is retained.
 * get/put are safe under ipc->lock: final put only schedules deferred release.
 */
struct macho_io_service *
macho_io_service_create(const struct macho_io_service_description *description);
/* Internal to root initialization and the service constructor. */
struct macho_io_service *
macho_io_registry_insert(const struct macho_io_service_description *description);
struct macho_io_service *macho_io_service_get(struct macho_io_service *service);
void macho_io_service_put(struct macho_io_service *service);
const struct macho_io_service_description *
macho_io_service_description(const struct macho_io_service *service);
/* Description properties fields are constructor inputs; use the snapshot getter. */
enum macho_io_service_state macho_io_service_state(struct macho_io_service *service);
bool macho_io_service_is_service(const struct macho_io_service *service);
u64 macho_io_service_state_bits(struct macho_io_service *service);
bool macho_io_service_in_plane(struct macho_io_service *service);
int macho_io_service_path(struct macho_io_service *service, char *buffer, u32 size);
int macho_io_service_class_name(struct macho_io_service *service, char *buffer, size_t size);
int macho_io_class_superclass(const char *name, char *buffer, size_t size);
struct macho_io_service *macho_io_service_from_path(const char *path);
struct macho_io_service *macho_io_service_find(u64 entry_id, bool allow_terminated);
struct macho_io_service *macho_io_service_lookup(u32 backend_kind, u64 backend_cookie);
struct macho_io_property_snapshot *macho_io_service_properties(struct macho_io_service *service);
struct macho_io_property_snapshot *macho_io_properties_create(const void *data, u32 size);
void macho_io_properties_put(struct macho_io_property_snapshot *snapshot);
/* NULL output means all keys are allowed; otherwise the caller owns the copy. */
bool macho_io_service_property_allowed(const struct macho_io_service *service, const char *key);
int macho_io_properties_copy_filtered(struct macho_io_service *service,
				      struct macho_io_property_snapshot *snapshot,
				      void **data, u32 *size);
u64 macho_io_service_property_generation(struct macho_io_service *service);
int macho_io_service_copy_property_buf(struct macho_io_service *service, const char *key,
				       u32 options, u32 *inline_buf, u32 inline_words,
				       const void **data, void **heap_data, u32 *size);
int macho_io_service_copy_property(struct macho_io_service *service, const char *key,
				   u32 options, void **data, u32 *size);
/* Validates a private OOL snapshot and may normalize binary number padding. */
int macho_io_validate_property_object(void *data, u32 size, bool *dict, bool *empty_dict);
bool macho_io_property_object_get_u64(const void *data, u32 size,
				      const char *key, u64 *out, bool *is_bool);
int macho_io_service_set_properties(struct macho_io_service *service,
				    const void *data, u32 size);
int macho_io_xml_scalar_properties(const void *data, u32 size, void **result, u32 *bytes);
/* Return an owned dictionary snapshot. New keys replace old values. */
struct macho_io_property_snapshot *
macho_io_properties_merge(const void *base, u32 base_size, const void *patch, u32 patch_size);
int macho_io_service_register_properties(struct macho_io_service *service,
					 struct macho_io_property_snapshot *snapshot);
int macho_io_service_extend_properties(struct macho_io_service *service,
				       struct macho_io_property_snapshot *base,
				       const void *data, u32 size);
int macho_io_service_restore_properties(struct macho_io_service *service,
					struct macho_io_property_snapshot *snapshot);
/* Publication/matching are explicit events. A property replacement is neither. */
int macho_io_service_publish(struct macho_io_service *service);
int macho_io_service_matched(struct macho_io_service *service);
/* A synchronous registerService cycle: both event sets prepared before commit. */
int macho_io_service_register(struct macho_io_service *service);
/* No allocation, backend teardown or endpoint delivery occurs in terminate. */
void macho_io_service_terminate(struct macho_io_service *service);

/*
 * Snapshot providers serialize source enumeration and reconciliation with this
 * separate mutex. Lock BEFORE collecting descriptors, then reconcile + unlock.
 * Reconcile prepares every allocation before atomically replacing the provider
 * set; omissions terminate old records. Descriptors are copied on success.
 */
struct macho_io_provider *macho_io_provider_create(void);
void macho_io_provider_lock(struct macho_io_provider *provider);
void macho_io_provider_unlock(struct macho_io_provider *provider);
int macho_io_provider_reconcile(struct macho_io_provider *provider,
		const struct macho_io_service_description *descriptions, u32 count,
		enum macho_io_service_state state);
void macho_io_provider_destroy(struct macho_io_provider *provider);

/* Synchronous matching and subscriptions use passive search predicates. */
struct macho_io_predicate *macho_io_predicate_compile(const void *data, u32 size);
void macho_io_predicate_put(struct macho_io_predicate *predicate);
bool macho_io_service_matches(struct macho_io_service *service,
			      const struct macho_io_predicate *predicate);
struct macho_io_service *macho_io_service_match_first(const struct macho_io_predicate *predicate);
struct macho_io_iterator *macho_io_service_matching(const struct macho_io_predicate *predicate);
struct macho_io_iterator *macho_io_service_children(u64 parent_id);
struct macho_io_iterator *macho_io_service_parents(u64 entry_id);

enum macho_io_registry_iter_options {
	MACHO_IO_REGISTRY_RECURSIVE = 1,
	MACHO_IO_REGISTRY_PARENTS = 2,
};

struct macho_io_iterator *macho_io_registry_iterator_create(struct macho_io_service *origin,
							    u32 options);

/*
 * Subscribe + initial enumeration are atomic with service state transitions.
 * A subscriber owns its compiled predicate copy. It is not armed until empty
 * NEXT. Binding takes its own wake send right; it can follow registration.
 */
struct macho_io_iterator *macho_io_notification_create(
		const struct macho_io_predicate *predicate, enum macho_io_notification_type type,
		const void *references, u32 reference_count);
struct macho_io_iterator *macho_io_interest_create(struct macho_io_service *service,
						  const void *references, u32 reference_count,
						  bool power);
void macho_io_power_acknowledge(u64 token);
#ifdef CONFIG_PM_SLEEP
/* Called synchronously from serialized PM events, with no registry/provider locks. */
void macho_io_service_power_notify(struct macho_io_service *service, bool on, u32 state, u32 flags);
void macho_io_display_wrangler_power(bool on);
void macho_io_fb_power(bool awake);
void macho_io_fb_wait_for_sleep(unsigned long deadline);
#endif
int macho_io_notification_bind(struct macho_io_iterator *iterator,
			       struct macho_endpoint *wake, u32 remote_name);
void macho_io_iterator_get(struct macho_io_iterator *iterator);
void macho_io_iterator_put(struct macho_io_iterator *iterator);
bool macho_io_iterator_owned(struct macho_io_iterator *iterator, struct mm_struct *owner);
/*
 * begin locks the iterator across reply construction; every begin, including
 * empty or ERR_PTR, must be paired with end. A returned service is an owned
 * reference for the reply. end commits consumption on success. A failed reply
 * to a notification retains the event and rearms delivery.
 */
struct macho_io_service *macho_io_iterator_begin(struct macho_io_iterator *iterator);
void macho_io_iterator_end(struct macho_io_iterator *iterator, bool success);
void macho_io_iterator_reset(struct macho_io_iterator *iterator);
bool macho_io_iterator_valid(struct macho_io_iterator *iterator);
int macho_io_iterator_enter(struct macho_io_iterator *iterator);
int macho_io_iterator_exit(struct macho_io_iterator *iterator);

#endif
