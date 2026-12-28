/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_IOREGISTRY_RPC_H
#define _FS_MACHO_IOREGISTRY_RPC_H

#include "macho_ipc_internal.h"
#include "macho_ioregistry.h"

int macho_io_record_iterator_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 s32 id, u32 size);
/*
 * The caller retains service throughout the RPC. false leaves backend methods
 * and explicit non-IOService planes to their provider; no reference is consumed.
 */
bool macho_io_record_rpc(struct macho_io_service *service, struct macho_ipc *ipc,
			 const struct macho_rpc *rpc, const struct macho_msg_header *header,
			 int *result);
u32 macho_io_registry_error(int error);

/* OOL registry/matching RPC handlers for IPC dispatch wiring (MIG 2857/2858/2859/2870/2874/2886). */
int macho_io_service_get_matching_services_ool(struct macho_ipc *ipc,
					       const struct macho_rpc *rpc, u32 size);
int macho_io_service_match_property_table_ool(struct macho_io_service *service,
					      struct macho_ipc *ipc,
					      const struct macho_rpc *rpc, u32 size);
int macho_io_service_add_notification_ool(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc, u32 size);
int macho_io_service_add_notification_ool_64(struct macho_ipc *ipc,
					     const struct macho_rpc *rpc, u32 size);
int macho_io_service_get_matching_service_ool(struct macho_ipc *ipc,
					      const struct macho_rpc *rpc, u32 size);
int macho_io_registry_entry_from_path_ool(struct macho_ipc *ipc,
					  const struct macho_rpc *rpc, u32 size);

#endif
