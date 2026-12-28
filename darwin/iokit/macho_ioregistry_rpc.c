// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Mach RPC transport for provider-independent registry objects and iterators. */
#include <linux/err.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "macho_ioregistry_rpc.h"

#define IO_NO_DEVICE 0xe00002c0U
#define IO_NO_MEMORY 0xe00002bdU
#define IO_BAD_ARGUMENT 0xe00002c2U
#define IO_UNSUPPORTED 0xe00002c7U
#define IO_NOT_FOUND 0xe00002f0U
#define IO_NOT_PERMITTED 0xe00002e2U
#define IO_NO_SPACE 0xe00002dbU
#define IO_VM_ERROR 0xe00002c8U
#define IO_NAME_SIZE 128
#define IO_PATH_SIZE 512
#define IO_PATH_INBAND_SIZE 4096

u32 macho_io_registry_error(int error)
{
	switch (error) {
	case -EPERM: return IO_NOT_PERMITTED;
	case -ENOMEM: return IO_NO_MEMORY;
	case -ENOENT: return IO_NOT_FOUND;
	case -ENODEV: return IO_NO_DEVICE;
	case -EOPNOTSUPP: return IO_UNSUPPORTED;
	case -ENOSPC: return IO_NO_SPACE;
	default: return IO_BAD_ARGUMENT;
	}
}

int macho_io_record_iterator_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 s32 id, u32 size)
{
	struct macho_io_iterator *iterator;
	struct macho_io_service *service;
	struct macho_ipc_port *port;
	int result;

	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	scoped_guard(mutex, &ipc->lock) {
		port = rpc->destination;
		if (!port ||
		    (port->kind != MACHO_PORT_IO_NOTIFICATION &&
		     port->kind != MACHO_PORT_IO_SERVICE_ITERATOR) ||
		    !macho_io_iterator_owned(port->io_iterator, current->mm))
			return MACH_SEND_INVALID_DEST;
		iterator = port->io_iterator;
		macho_io_iterator_get(iterator);
	}
	if (id == MIG_IO_ITERATOR_NEXT) {
		service = macho_io_iterator_begin(iterator);
		if (IS_ERR(service)) {
			result = macho_rpc_error(ipc, rpc, id,
						 macho_io_registry_error(PTR_ERR(service)));
		} else if (service) {
			struct macho_port_reply reply = {
				.header = macho_reply_header(rpc, id, sizeof(reply)),
				.count = 1, .descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
			};

			reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
			result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
						 MACHO_PORT_IO_SERVICE, (unsigned long)service);
		} else {
			result = macho_rpc_error(ipc, rpc, id, IO_NO_DEVICE);
		}
		macho_io_iterator_end(iterator, !result);
	} else if (id == MIG_IO_ITERATOR_RESET) {
		macho_io_iterator_reset(iterator);
		result = macho_rpc_error(ipc, rpc, id, 0);
	} else if (id == MIG_IO_ITERATOR_VALID) {
		struct { struct macho_mig_result result; u32 valid; } reply = {
			.valid = macho_io_iterator_valid(iterator),
		};

		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	} else if (id == MIG_IO_ITERATOR_ENTER || id == MIG_IO_ITERATOR_EXIT) {
		int error = id == MIG_IO_ITERATOR_ENTER ?
			macho_io_iterator_enter(iterator) : macho_io_iterator_exit(iterator);

		result = macho_rpc_error(ipc, rpc, id, error ? macho_io_registry_error(error) : 0);
	} else {
		result = macho_rpc_error(ipc, rpc, id, IO_UNSUPPORTED);
	}
	macho_io_iterator_put(iterator);
	return result;
}

static int record_string(struct macho_ipc *ipc, const struct macho_rpc *rpc, s32 id,
			 const char *text)
{
	struct {
		struct macho_mig_result result;
		u32 offset, length;
		char text[IO_PATH_SIZE];
	} reply = {};
	u32 length = strlen(text) + 1;
	u32 limit = id == MIG_IO_GET_PATH ? IO_PATH_SIZE : IO_NAME_SIZE;
	u32 size = offsetof(typeof(reply), text) + ALIGN(length, 4);

	if (length > limit)
		return macho_rpc_error(ipc, rpc, id, IO_NO_SPACE);
	reply.length = length;
	memcpy(reply.text, text, length);
	reply.result.header = macho_reply_header(rpc, id, size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, size, MACHO_PORT_LOCAL, 0);
}

static bool record_is_class(const struct macho_io_service_description *desc, const char *name)
{
	for (u32 i = 0; i < desc->class_count; i++)
		if (!strcmp(name, desc->classes[i]))
			return true;
	return false;
}

static int record_conforms(struct macho_io_service *service, struct macho_ipc *ipc,
			   const struct macho_rpc *rpc, u32 size)
{
	const struct macho_io_service_description *desc = macho_io_service_description(service);
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 offset, length;
		char name[128];
	} request;
	struct { struct macho_mig_result result; u32 value; } reply = {};
	const u32 prefix = offsetof(typeof(request), name);

	if (size < prefix || size > sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.offset || !request.length || request.length > sizeof(request.name) ||
	    size != prefix + ALIGN(request.length, 4) ||
	    strnlen(request.name, request.length) != request.length - 1)
		return macho_rpc_error(ipc, rpc, MIG_IO_CONFORMS_TO, IO_BAD_ARGUMENT);
	reply.value = record_is_class(desc, request.name);
	reply.result.header = macho_reply_header(rpc, MIG_IO_CONFORMS_TO, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static const char *record_request_string(const u32 **cursor, size_t *left)
{
	const u32 *field = *cursor;
	const char *text;
	u32 length, padded;

	if (*left < 8 || field[0])
		return NULL;
	length = field[1];
	if (!length || length > 128)
		return NULL;
	padded = ALIGN(length, 4);
	if (*left < 8 + padded)
		return NULL;
	text = (const char *)(field + 2);
	if (strnlen(text, length) != length - 1)
		return NULL;
	*left -= 8 + padded;
	*cursor += 2 + padded / 4;
	return text;
}

static int record_properties(struct macho_io_service *service, struct macho_ipc *ipc,
			     const struct macho_rpc *rpc, s32 id, u32 size, bool *handled)
{
	void *value __free(kvfree) = NULL;
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor descriptor;
		u8 ndr[8];
		u32 length[2], ool_count;
	} __packed reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor = { .type = MACH_MSG_OOL_DESCRIPTOR },
	};
	struct macho_io_property_snapshot *snapshot = NULL;
	u32 inline_buf[64];
	const void *data;
	u64 address, capacity;
	u32 length;
	int error = 0;

	static_assert(sizeof(reply) == 64);
	static_assert(offsetof(typeof(reply), ndr) == 44);
	static_assert(offsetof(typeof(reply), length) == 52);
	static_assert(offsetof(typeof(reply), ool_count) == 60);
	*handled = true;
	if (id == MIG_IO_PROPERTY_BINARY) {
		struct { u32 options; u64 address, capacity; } __packed buffer;
		struct {
			struct macho_msg_header header;
			u8 ndr[8];
			u32 body[2 * (2 + 128 / 4) + sizeof(buffer) / 4];
		} request;
		const u32 prefix = offsetof(typeof(request), body);
		const u32 *cursor = request.body;
		const char *plane, *key;
		size_t left = size >= prefix ? size - prefix : 0;

		if (size < prefix || size > sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, size) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		plane = record_request_string(&cursor, &left);
		key = record_request_string(&cursor, &left);
		if (!plane || !key || !*key || left != sizeof(buffer))
			return macho_rpc_error(ipc, rpc, id, IO_BAD_ARGUMENT);
		memcpy(&buffer, cursor, sizeof(buffer));
		if (!macho_io_service_property_allowed(service, key))
			return macho_rpc_error(ipc, rpc, id, IO_NOT_PERMITTED);
		if (*plane && strcmp(plane, "IOService")) {
			*handled = false;
			return 0;
		}
		if (buffer.options & ~3U)
			return macho_rpc_error(ipc, rpc, id, IO_UNSUPPORTED);
		/* Native recursion requires both bit 0 and a nonempty plane. */
		error = macho_io_service_copy_property_buf(service, key,
							   *plane ? buffer.options : 0,
							   inline_buf, ARRAY_SIZE(inline_buf),
							   &data, &value, &length);
		if (error)
			return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(error));
		address = buffer.address;
		capacity = buffer.capacity;
	} else {
		struct {
			struct macho_msg_header header;
			u8 ndr[8];
			u64 address, capacity;
		} request;

		if (size != sizeof(request))
			return MACH_SEND_INVALID_HEADER;
		if (macho_rpc_read(rpc, 0, &request, size) ||
		    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
			return MACH_SEND_INVALID_DATA;
		snapshot = macho_io_service_properties(service);
		if (IS_ERR(snapshot))
			return macho_rpc_error(ipc, rpc, id,
					       macho_io_registry_error(PTR_ERR(snapshot)));
		length = snapshot->size;
		error = macho_io_properties_copy_filtered(service, snapshot,
							  &value, &length);
		if (error) {
			macho_io_properties_put(snapshot);
			return macho_rpc_error(ipc, rpc, id,
					       macho_io_registry_error(error));
		}
		data = value ?: snapshot->data;
		address = request.address;
		capacity = request.capacity;
	}
	if (address && capacity >= length) {
		if (copy_to_user(u64_to_user_ptr(address), data, length)) {
			error = macho_rpc_error(ipc, rpc, id, IO_VM_ERROR);
		} else {
			reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
			memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
			reply.length[0] = length;
			error = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
						MACHO_PORT_LOCAL, 0);
		}
	} else {
		u8 *ool __free(kvfree) = NULL;
		struct macho_msg *msg;

		if (length) {
			if (value) {
				ool = no_free_ptr(value);
			} else {
				ool = kvmalloc(length, GFP_KERNEL_ACCOUNT);
				if (!ool) {
					macho_io_properties_put(snapshot);
					return macho_rpc_error(ipc, rpc, id, IO_NO_MEMORY);
				}
				memcpy(ool, data, length);
			}
		}
		msg = macho_msg_alloc(sizeof(reply));
		if (!msg) {
			macho_io_properties_put(snapshot);
			return MACH_SEND_NO_BUFFER;
		}
		reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
		reply.descriptor.copy = MACH_MSG_VIRTUAL_COPY;
		reply.descriptor.size = length;
		memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
		reply.ool_count = length;
		memcpy(msg->data, &reply, sizeof(reply));
		msg->ool_data = no_free_ptr(ool);
		msg->ool_data_count = 1;
		error = macho_rpc_publish(rpc, msg);
	}
	macho_io_properties_put(snapshot);
	return error;
}

static int record_match_table(struct macho_io_service *service, struct macho_ipc *ipc,
			      const struct macho_rpc *rpc, u32 size)
{
	struct { struct macho_msg_header header; u8 ndr[8]; u32 length; } request;
	struct { struct macho_mig_result result; u32 matches; } reply = {};
	struct macho_io_predicate *predicate;
	s32 id = MIG_IO_MATCH_PROPERTY_TABLE_BIN;

	if (size < sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)))
		return MACH_SEND_INVALID_DATA;
	if (memcmp(request.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.length > 4096 || ALIGN(request.length, 4) != size - sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (sizeof(request) > rpc->request_size ||
	    request.length > rpc->request_size - sizeof(request))
		return MACH_SEND_INVALID_DATA;
	predicate = macho_io_predicate_compile(rpc->request + sizeof(request), request.length);
	if (IS_ERR(predicate))
		return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(PTR_ERR(predicate)));
	reply.matches = macho_io_service_matches(service, predicate);
	macho_io_predicate_put(predicate);
	reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int record_iterator_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc, s32 id,
				 struct macho_io_iterator *iterator)
{
	struct macho_port_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};

	if (IS_ERR(iterator))
		return macho_rpc_error(ipc, rpc, id, macho_io_registry_error(PTR_ERR(iterator)));
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	/* A missing plane has no iterator, as in IOUserIterator::withIterator(NULL). */
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply),
			       iterator ? MACHO_PORT_IO_SERVICE_ITERATOR : MACHO_PORT_LOCAL,
			       (unsigned long)iterator);
}

static int record_path_reply(struct macho_io_service *service, struct macho_ipc *ipc,
			     const struct macho_rpc *rpc, s32 id)
{
	char *path __free(kfree) = NULL;
	const u32 capacity = id == MIG_IO_GET_PATH ? IO_PATH_SIZE : IO_PATH_INBAND_SIZE;
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor descriptor;
		u8 ndr[8];
		u32 offset, length;
		u8 payload[]; /* Padded in-band path followed by zero OOL count. */
	} *reply __free(kfree) = NULL;
	u32 length, size;
	int error;

	static_assert(offsetof(typeof(*reply), payload) == 60);
	path = kzalloc(capacity, GFP_KERNEL_ACCOUNT);
	if (!path)
		return macho_rpc_error(ipc, rpc, id, IO_NO_MEMORY);
	error = macho_io_service_path(service, path, capacity);
	if (error)
		return macho_rpc_error(ipc, rpc, id, error == -ENOSPC && id == MIG_IO_GET_PATH ?
				       IO_BAD_ARGUMENT : macho_io_registry_error(error));
	if (id == MIG_IO_GET_PATH)
		return record_string(ipc, rpc, id, path);
	length = strlen(path) + 1;
	size = sizeof(*reply) + ALIGN(length, 4) + sizeof(u32);
	reply = kzalloc(size, GFP_KERNEL_ACCOUNT);
	if (!reply)
		return macho_rpc_error(ipc, rpc, id, IO_NO_MEMORY);
	reply->header = macho_reply_header(rpc, id, size);
	reply->header.bits |= MACH_MSGH_BITS_COMPLEX;
	reply->count = 1;
	reply->descriptor.type = MACH_MSG_OOL_DESCRIPTOR;
	memcpy(reply->ndr, macho_ndr, sizeof(reply->ndr));
	reply->length = length;
	memcpy(reply->payload, path, length);
	return macho_rpc_reply(ipc, rpc, reply, size, MACHO_PORT_LOCAL, 0);
}

static bool record_plane_rpc(struct macho_io_service *service, struct macho_ipc *ipc,
			     const struct macho_rpc *rpc, s32 id, u32 size, int *result)
{
	const struct macho_io_service_description *desc = macho_io_service_description(service);
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		u32 body[2 + IO_NAME_SIZE / sizeof(u32) + 1];
	} request;
	const u32 prefix = offsetof(typeof(request), body);
	const u32 *cursor = request.body;
	bool create = id == MIG_IO_CREATE_ENTRY_ITERATOR;
	const char *plane;
	size_t left;
	bool detached;

	if (size < prefix || size > sizeof(request)) {
		*result = MACH_SEND_INVALID_HEADER;
		return true;
	}
	if (macho_rpc_read(rpc, 0, &request, size) ||
	    memcmp(request.ndr, macho_ndr, sizeof(macho_ndr))) {
		*result = MACH_SEND_INVALID_DATA;
		return true;
	}
	left = size - prefix;
	plane = record_request_string(&cursor, &left);
	if (!plane || left != (create ? sizeof(*cursor) : 0)) {
		*result = macho_rpc_error(ipc, rpc, id, IO_BAD_ARGUMENT);
		return true;
	}
	detached = macho_io_service_state(service) == MACHO_IO_SERVICE_TERMINATED;
	/* Other live planes remain the responsibility of their plane provider. */
	if (*plane && strcmp(plane, "IOService") &&
	    (!detached || create || id == MIG_IO_GET_NAME_IN_PLANE ||
	     id == MIG_IO_GET_LOCATION_IN_PLANE))
		return false;
	switch (id) {
	case MIG_IO_GET_NAME_IN_PLANE:
		*result = record_string(ipc, rpc, id, desc->name);
		break;
	case MIG_IO_GET_LOCATION_IN_PLANE:
		*result = desc->location ? record_string(ipc, rpc, id, desc->location) :
			macho_rpc_error(ipc, rpc, id, IO_NOT_FOUND);
		break;
	case MIG_IO_GET_PATH:
	case MIG_IO_GET_PATH_OOL:
		*result = *plane && !detached ? record_path_reply(service, ipc, rpc, id) :
			macho_rpc_error(ipc, rpc, id, IO_BAD_ARGUMENT);
		break;
	case MIG_IO_IN_PLANE: {
		struct { struct macho_mig_result result; u32 present; } reply = {};

		reply.present = macho_io_service_in_plane(service);
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		*result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
		break;
	}
	case MIG_IO_GET_CHILD_ITERATOR:
	case MIG_IO_GET_PARENT_ITERATOR: {
		struct macho_io_iterator *iterator = NULL;

		if (*plane)
			iterator = id == MIG_IO_GET_PARENT_ITERATOR ?
				macho_io_service_parents(desc->entry_id) :
				macho_io_service_children(desc->entry_id);
		*result = record_iterator_reply(ipc, rpc, id, iterator);
		break;
	}
	case MIG_IO_CREATE_ENTRY_ITERATOR:
		*result = *plane ? record_iterator_reply(ipc, rpc, id,
					macho_io_registry_iterator_create(service, *cursor)) :
			macho_rpc_error(ipc, rpc, id, IO_BAD_ARGUMENT);
		break;
	default:
		return false;
	}
	return true;
}


bool macho_io_record_rpc(struct macho_io_service *service, struct macho_ipc *ipc,
			 const struct macho_rpc *rpc, const struct macho_msg_header *header,
			 int *result)
{
	const struct macho_io_service_description *desc = macho_io_service_description(service);
	s32 id = header->id;
	u32 size = header->size;

	switch (id) {
	case MIG_IO_CONFORMS_TO:
		*result = record_conforms(service, ipc, rpc, size);
		return true;
	case MIG_IO_PROPERTY_BINARY:
	case MIG_IO_PROPERTIES_BINARY: {
		bool handled;

		*result = record_properties(service, ipc, rpc, id, size, &handled);
		return handled;
	}
	case MIG_IO_GET_NAME_IN_PLANE:
	case MIG_IO_GET_LOCATION_IN_PLANE:
	case MIG_IO_GET_PATH:
	case MIG_IO_GET_PATH_OOL:
	case MIG_IO_IN_PLANE:
	case MIG_IO_GET_CHILD_ITERATOR:
	case MIG_IO_GET_PARENT_ITERATOR:
	case MIG_IO_CREATE_ENTRY_ITERATOR:
		return record_plane_rpc(service, ipc, rpc, id, size, result);
	case MIG_IO_MATCH_PROPERTY_TABLE_BIN:
		*result = record_match_table(service, ipc, rpc, size);
		return true;
	case MIG_IO_MATCH_PROPERTY_TABLE_OOL:
		*result = macho_io_service_match_property_table_ool(service, ipc, rpc, size);
		return true;
	case MIG_IO_GET_CLASS:
	case MIG_IO_GET_NAME:
	case MIG_IO_GET_ENTRY_ID:
	case MIG_IO_GET_STATE:
		if (size != sizeof(struct macho_msg_header)) {
			*result = MACH_SEND_INVALID_HEADER;
			return true;
		}
		break;
	default:
		return false;
	}
	if (id == MIG_IO_GET_CLASS) {
		char class_name[IO_NAME_SIZE];
		int error = macho_io_service_class_name(service, class_name, sizeof(class_name));

		*result = error ? macho_rpc_error(ipc, rpc, id, macho_io_registry_error(error)) :
				  record_string(ipc, rpc, id, class_name);
	} else if (id == MIG_IO_GET_NAME) {
		*result = record_string(ipc, rpc, id, desc->name);
	} else if (id == MIG_IO_GET_ENTRY_ID) {
		struct { struct macho_mig_result result; u64 entry_id; } __packed reply = {};

		static_assert(sizeof(reply) == 44);
		reply.entry_id = desc->entry_id;
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		*result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	} else {
		struct {
			struct macho_mig_result result;
			u64 state;
			u32 busy;
			u64 accumulated_busy;
		} __packed reply = {};

		static_assert(sizeof(reply) == 56);
		/* The global registry root is an IORegistryEntry, not an IOService. */
		if (!record_is_class(desc, "IOService")) {
			*result = macho_rpc_error(ipc, rpc, id, IO_BAD_ARGUMENT);
			return true;
		}
		reply.state = macho_io_service_state_bits(service);
		reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		*result = macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	return true;
}

#define IO_MAX_OOL_MATCHING_BYTES	(64 * 1024)
#define IO_MAX_OOL_PATH_BYTES		(4096 * 1024)

struct io_ool_object_reply {
	struct macho_msg_header header;
	u32 count;
	struct macho_port_descriptor descriptor;
	u8 ndr[8];
	u32 ret_code;
	u32 result;
} __packed;
static_assert(sizeof(struct io_ool_object_reply) == 56);

static int io_ool_object_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       s32 id, u32 io_result, enum macho_port_kind kind,
			       unsigned long object, struct macho_endpoint *wake)
{
	struct io_ool_object_reply reply = {
		.header = macho_reply_header(rpc, id, sizeof(reply)),
		.count = 1,
		.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
		.result = io_result,
	};

	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	if (wake)
		return macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
						     kind, object, NULL, wake);
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), kind, object);
}

static int io_ool_matching_copy(const struct macho_rpc *rpc, s32 id, u32 size,
				u8 **out_buf, u32 *out_len)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor desc;
		u8 ndr[8];
		u32 matching_cnt;
	} __packed req;
	u8 *buf;
	int err;

	static_assert(sizeof(req) == 56);
	if (size != sizeof(req))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &req, sizeof(req)) ||
	    memcmp(req.ndr, macho_ndr, sizeof(macho_ndr)))
		return MACH_SEND_INVALID_DATA;
	if (req.count != 1 || req.desc.type != MACH_MSG_OOL_DESCRIPTOR ||
	    req.desc.size != req.matching_cnt ||
	    !req.matching_cnt || req.matching_cnt > IO_MAX_OOL_MATCHING_BYTES)
		return MACH_SEND_INVALID_DATA;
	buf = kvmalloc(req.matching_cnt, GFP_KERNEL_ACCOUNT);
	if (!buf)
		return MACH_SEND_NO_BUFFER;
	err = macho_take_ool_bytes(buf, &req.desc);
	if (err) {
		kvfree(buf);
		return err;
	}
	*out_buf = buf;
	*out_len = req.matching_cnt;
	return 0;
}

int macho_io_service_get_matching_services_ool(struct macho_ipc *ipc,
					       const struct macho_rpc *rpc, u32 size)
{
	const s32 id = MIG_IO_MATCH_SERVICES_OOL;
	struct macho_io_predicate *predicate;
	struct macho_io_iterator *iterator;
	u8 *matching = NULL;
	u32 matching_cnt = 0;
	int err;

	err = io_ool_matching_copy(rpc, id, size, &matching, &matching_cnt);
	if (err)
		return err;
	predicate = macho_io_predicate_compile(matching, matching_cnt);
	kvfree(matching);
	if (IS_ERR(predicate))
		return io_ool_object_reply(ipc, rpc, id,
					   macho_io_registry_error(PTR_ERR(predicate)),
					   MACHO_PORT_LOCAL, 0, NULL);
	iterator = macho_io_service_matching(predicate);
	macho_io_predicate_put(predicate);
	if (IS_ERR(iterator))
		return io_ool_object_reply(ipc, rpc, id,
					   macho_io_registry_error(PTR_ERR(iterator)),
					   MACHO_PORT_LOCAL, 0, NULL);
	return io_ool_object_reply(ipc, rpc, id, 0,
				   MACHO_PORT_IO_SERVICE_ITERATOR,
				   (unsigned long)iterator, NULL);
}

int macho_io_service_get_matching_service_ool(struct macho_ipc *ipc,
					      const struct macho_rpc *rpc, u32 size)
{
	const s32 id = MIG_IO_MATCH_SERVICE_OOL;
	struct macho_io_predicate *predicate;
	struct macho_io_service *service;
	u8 *matching = NULL;
	u32 matching_cnt = 0;
	int err;

	err = io_ool_matching_copy(rpc, id, size, &matching, &matching_cnt);
	if (err)
		return err;
	predicate = macho_io_predicate_compile(matching, matching_cnt);
	kvfree(matching);
	if (IS_ERR(predicate))
		return io_ool_object_reply(ipc, rpc, id,
					   macho_io_registry_error(PTR_ERR(predicate)),
					   MACHO_PORT_LOCAL, 0, NULL);
	service = macho_io_service_match_first(predicate);
	macho_io_predicate_put(predicate);
	if (!service)
		return io_ool_object_reply(ipc, rpc, id, IO_NOT_FOUND,
					   MACHO_PORT_LOCAL, 0, NULL);
	return io_ool_object_reply(ipc, rpc, id, 0,
				   MACHO_PORT_IO_SERVICE,
				   (unsigned long)service, NULL);
}

int macho_io_service_match_property_table_ool(struct macho_io_service *service,
					      struct macho_ipc *ipc,
					      const struct macho_rpc *rpc, u32 size)
{
	const s32 id = MIG_IO_MATCH_PROPERTY_TABLE_OOL;
	struct {
		struct macho_mig_result result;
		u32 io_result;
		u32 matches;
	} __packed reply = {};
	struct macho_io_predicate *predicate;
	u8 *matching = NULL;
	u32 matching_cnt = 0;
	int err;

	static_assert(sizeof(reply) == 44);
	if (!service)
		return MACH_SEND_INVALID_DEST;
	err = io_ool_matching_copy(rpc, id, size, &matching, &matching_cnt);
	if (err)
		return err;
	predicate = macho_io_predicate_compile(matching, matching_cnt);
	kvfree(matching);
	if (IS_ERR(predicate)) {
		reply.io_result = macho_io_registry_error(PTR_ERR(predicate));
	} else {
		reply.matches = macho_io_service_matches(service, predicate);
		macho_io_predicate_put(predicate);
	}
	reply.result.header = macho_reply_header(rpc, id, sizeof(reply));
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static int io_add_notification_ool_common(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc,
					  s32 id, u32 size, bool is_64)
{
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor matching_desc;
		struct macho_port_descriptor wake_desc;
		u8 ndr[8];
		u32 type_offset, type_count;
		u8 data[];
	} *req;
	const size_t ref_elem = is_64 ? sizeof(u64) : sizeof(u32);
	u32 remaining, type_size, matching_cnt, ref_cnt;
	enum macho_io_notification_type ntype;
	struct macho_io_predicate *predicate;
	struct macho_io_iterator *iterator;
	struct macho_ipc_port *port;
	struct macho_endpoint *wake = NULL;
	const char *notification;
	u64 refs[8] = {};
	u8 *matching = NULL;
	int err;

	if (size < sizeof(*req) + 2 * sizeof(u32) ||
	    size > sizeof(*req) + IO_NAME_SIZE + 2 * sizeof(u32) + 8 * sizeof(u64))
		return MACH_SEND_INVALID_HEADER;
	req = macho_rpc_memdup(rpc, 0, size);
	if (IS_ERR(req))
		return PTR_ERR(req) == -ENOMEM ? MACH_SEND_NO_BUFFER : MACH_SEND_INVALID_DATA;
	if (req->count != 2 ||
	    req->matching_desc.type != MACH_MSG_OOL_DESCRIPTOR ||
	    req->wake_desc.type != MACH_MSG_PORT_DESCRIPTOR ||
	    req->wake_desc.disposition != MACH_MSG_TYPE_MAKE_SEND) {
		kfree(req);
		return MACH_SEND_INVALID_HEADER;
	}
	if (memcmp(req->ndr, macho_ndr, sizeof(macho_ndr))) {
		kfree(req);
		return MACH_SEND_INVALID_DATA;
	}
	remaining = size - sizeof(*req);
	type_size = ALIGN(req->type_count, sizeof(u32));
	if (req->type_offset || !req->type_count || req->type_count > IO_NAME_SIZE ||
	    remaining < type_size + 2 * sizeof(u32) ||
	    strnlen(req->data, req->type_count) != req->type_count - 1) {
		kfree(req);
		return io_ool_object_reply(ipc, rpc, id, IO_BAD_ARGUMENT,
					   MACHO_PORT_LOCAL, 0, NULL);
	}
	memcpy(&matching_cnt, req->data + type_size, sizeof(matching_cnt));
	memcpy(&ref_cnt, req->data + type_size + sizeof(u32), sizeof(ref_cnt));
	remaining -= type_size + 2 * sizeof(u32);
	if (ref_cnt > 8 || remaining != ref_cnt * ref_elem ||
	    req->matching_desc.size != matching_cnt ||
	    !matching_cnt || matching_cnt > IO_MAX_OOL_MATCHING_BYTES) {
		kfree(req);
		return io_ool_object_reply(ipc, rpc, id, IO_BAD_ARGUMENT,
					   MACHO_PORT_LOCAL, 0, NULL);
	}
	if (is_64) {
		if (ref_cnt)
			memcpy(refs, req->data + type_size + 2 * sizeof(u32),
			       ref_cnt * sizeof(u64));
	} else {
		u32 r32[8];

		if (ref_cnt) {
			memcpy(r32, req->data + type_size + 2 * sizeof(u32),
			       ref_cnt * sizeof(u32));
			for (u32 i = 0; i < ref_cnt; i++)
				refs[i] = r32[i];
		}
	}
	notification = (const char *)req->data;
	if (!strcmp(notification, "IOServicePublish"))
		ntype = MACHO_IO_NOTIFY_PUBLISH;
	else if (!strcmp(notification, "IOServiceMatched"))
		ntype = MACHO_IO_NOTIFY_MATCHED;
	else if (!strcmp(notification, "IOServiceTerminate") ||
		 !strcmp(notification, "IOServiceWillTerminate"))
		ntype = MACHO_IO_NOTIFY_TERMINATED;
	else if (!strcmp(notification, "IOServiceFirstPublish"))
		ntype = MACHO_IO_NOTIFY_FIRST_PUBLISH;
	else if (!strcmp(notification, "IOServiceFirstMatch"))
		ntype = MACHO_IO_NOTIFY_FIRST_MATCH;
	else {
		kfree(req);
		return io_ool_object_reply(ipc, rpc, id, IO_UNSUPPORTED,
					   MACHO_PORT_LOCAL, 0, NULL);
	}

	mutex_lock(&ipc->lock);
	port = macho_port_find(ipc, req->wake_desc.name);
	if (port && port->receive && port->endpoint && !port->special_reply && !port->timer)
		wake = macho_make_send_hold(port->endpoint);
	mutex_unlock(&ipc->lock);
	if (!wake) {
		kfree(req);
		return MACH_SEND_INVALID_RIGHT;
	}
	matching = kvmalloc(matching_cnt, GFP_KERNEL_ACCOUNT);
	if (!matching) {
		macho_send_drop(wake);
		kfree(req);
		return MACH_SEND_NO_BUFFER;
	}
	err = macho_take_ool_bytes(matching, &req->matching_desc);
	kfree(req);
	if (err) {
		kvfree(matching);
		macho_send_drop(wake);
		return err;
	}
	predicate = macho_io_predicate_compile(matching, matching_cnt);
	kvfree(matching);
	if (IS_ERR(predicate)) {
		macho_send_drop(wake);
		return io_ool_object_reply(ipc, rpc, id,
					   macho_io_registry_error(PTR_ERR(predicate)),
					   MACHO_PORT_LOCAL, 0, NULL);
	}
	iterator = macho_io_notification_create(predicate, ntype, refs, ref_cnt);
	macho_io_predicate_put(predicate);
	if (IS_ERR(iterator)) {
		macho_send_drop(wake);
		return io_ool_object_reply(ipc, rpc, id,
					   macho_io_registry_error(PTR_ERR(iterator)),
					   MACHO_PORT_LOCAL, 0, NULL);
	}
	return io_ool_object_reply(ipc, rpc, id, 0,
				   MACHO_PORT_IO_NOTIFICATION,
				   (unsigned long)iterator, wake);
}

int macho_io_service_add_notification_ool(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc, u32 size)
{
	return io_add_notification_ool_common(ipc, rpc, MIG_IO_ADD_NOTIFICATION_OOL,
					      size, false);
}

int macho_io_service_add_notification_ool_64(struct macho_ipc *ipc,
					     const struct macho_rpc *rpc, u32 size)
{
	return io_add_notification_ool_common(ipc, rpc, MIG_IO_ADD_NOTIFICATION_OOL_64,
					      size, true);
}

int macho_io_registry_entry_from_path_ool(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc, u32 size)
{
	const s32 id = MIG_IO_FROM_PATH_OOL;
	struct {
		struct macho_msg_header header;
		u32 count;
		struct macho_ool_data_descriptor path_desc;
		u8 ndr[8];
		u32 path_offset, path_count;
		u8 data[];
	} *req;
	struct macho_io_service *service;
	u32 remaining, path_size, path_ool_cnt;
	char *ool_path = NULL;
	const char *cpath;
	int err;

	if (size < sizeof(*req) + sizeof(u32) ||
	    size > sizeof(*req) + IO_PATH_INBAND_SIZE + sizeof(u32))
		return MACH_SEND_INVALID_HEADER;
	req = macho_rpc_memdup(rpc, 0, size);
	if (IS_ERR(req))
		return PTR_ERR(req) == -ENOMEM ? MACH_SEND_NO_BUFFER : MACH_SEND_INVALID_DATA;
	if (req->count != 1 || req->path_desc.type != MACH_MSG_OOL_DESCRIPTOR) {
		kfree(req);
		return MACH_SEND_INVALID_HEADER;
	}
	if (memcmp(req->ndr, macho_ndr, sizeof(macho_ndr))) {
		kfree(req);
		return MACH_SEND_INVALID_DATA;
	}
	remaining = size - sizeof(*req);
	path_size = ALIGN(req->path_count, sizeof(u32));
	if (req->path_offset || !req->path_count || req->path_count > IO_PATH_INBAND_SIZE ||
	    remaining != path_size + sizeof(u32) ||
	    strnlen(req->data, req->path_count) != req->path_count - 1) {
		kfree(req);
		return io_ool_object_reply(ipc, rpc, id, IO_BAD_ARGUMENT,
					   MACHO_PORT_LOCAL, 0, NULL);
	}
	memcpy(&path_ool_cnt, req->data + path_size, sizeof(path_ool_cnt));
	if (req->data[0]) {
		cpath = (const char *)req->data;
	} else {
		if (!path_ool_cnt || path_ool_cnt > IO_MAX_OOL_PATH_BYTES ||
		    req->path_desc.size != path_ool_cnt) {
			kfree(req);
			return io_ool_object_reply(ipc, rpc, id, IO_BAD_ARGUMENT,
						   MACHO_PORT_LOCAL, 0, NULL);
		}
		ool_path = kvmalloc(path_ool_cnt, GFP_KERNEL_ACCOUNT);
		if (!ool_path) {
			kfree(req);
			return MACH_SEND_NO_BUFFER;
		}
		err = macho_take_ool_bytes(ool_path, &req->path_desc);
		if (err) {
			kvfree(ool_path);
			kfree(req);
			return err;
		}
		if (ool_path[path_ool_cnt - 1]) {
			kvfree(ool_path);
			kfree(req);
			return io_ool_object_reply(ipc, rpc, id, IO_BAD_ARGUMENT,
						   MACHO_PORT_LOCAL, 0, NULL);
		}
		cpath = ool_path;
	}
	service = macho_io_service_from_path(cpath);
	kvfree(ool_path);
	kfree(req);
	if (!service)
		return io_ool_object_reply(ipc, rpc, id, IO_NOT_FOUND,
					   MACHO_PORT_LOCAL, 0, NULL);
	return io_ool_object_reply(ipc, rpc, id, 0,
				   MACHO_PORT_IO_SERVICE,
				   (unsigned long)service, NULL);
}
