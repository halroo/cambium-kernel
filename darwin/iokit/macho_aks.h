/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_IOKIT_MACHO_AKS_H
#define _DARWIN_IOKIT_MACHO_AKS_H

#include <linux/types.h>
#include <linux/uuid.h>

struct macho_endpoint;
struct macho_io_service;
struct macho_aks_user_client;
struct macho_acm_user_client;

/* Fixed IORegistry entry IDs under IOResources (0x4000000000000102ULL). */
#define MACHO_IO_AKS_DEFAULT_PARENT_ID		0x4000000000000102ULL
#define MACHO_IO_AKS_ENTRY_ID			0x400000000000010dULL
#define MACHO_IO_ACM_ENTRY_ID			0x400000000000010eULL

/* Maximum IOKit external-method buffer sizes for .kb blobs and DER payloads. */
#define MACHO_AKS_IO_MAX_STRUCT_IN		(4U * 1024U * 1024U)
#define MACHO_AKS_IO_MAX_STRUCT_OUT		(256U * 1024U)

/* Platform UUID helper shared with AppleAPFSVolume identity generation. */
void macho_aks_get_platform_uuid(uuid_t *out);
int macho_aks_fv_verify_blob(const void *blob, size_t blob_len,
			     const void *pass, size_t pass_len);

/* AppleKeyStore IORegistry & UserClient lifecycle. */
int macho_aks_iokit_register_service(u64 parent_entry_id, u32 backend_kind);
struct macho_io_service *macho_aks_iokit_get_service(void);
const char * const *macho_aks_iokit_service_classes(size_t *count_out);
const char * const *macho_aks_iokit_uc_classes(size_t *count_out);
u32 macho_aks_iokit_open(u32 connect_type,
			 struct macho_aks_user_client **uc_out);
u32 macho_aks_iokit_close(struct macho_aks_user_client *uc);
void macho_aks_iokit_release(void *kobject);
struct macho_io_service *
macho_aks_iokit_uc_service(struct macho_aks_user_client *uc);
struct macho_io_service *
macho_aks_iokit_uc_entry(struct macho_aks_user_client *uc);
void macho_aks_iokit_set_notification_port(struct macho_aks_user_client *uc,
					   u32 notify_type,
					   struct macho_endpoint *wake,
					   u64 reference);
u32 macho_aks_iokit_call_method(struct macho_aks_user_client *uc,
				u32 selector,
				const u64 *scalar_in, u32 scalar_in_count,
				const void *struct_in, size_t struct_in_size,
				u64 *scalar_out, u32 *scalar_out_count,
				void *struct_out, size_t *struct_out_size);

/* AppleCredentialManager IORegistry & UserClient lifecycle. */
int macho_acm_iokit_register_service(u64 parent_entry_id, u32 backend_kind);
struct macho_io_service *macho_acm_iokit_get_service(void);
const char * const *macho_acm_iokit_service_classes(size_t *count_out);
const char * const *macho_acm_iokit_uc_classes(size_t *count_out);
u32 macho_acm_iokit_open(u32 connect_type,
			 struct macho_acm_user_client **uc_out);
u32 macho_acm_iokit_close(struct macho_acm_user_client *uc);
void macho_acm_iokit_release(void *kobject);
struct macho_io_service *
macho_acm_iokit_uc_service(struct macho_acm_user_client *uc);
struct macho_io_service *
macho_acm_iokit_uc_entry(struct macho_acm_user_client *uc);
u32 macho_acm_iokit_call_method(struct macho_acm_user_client *uc,
				u32 selector,
				const u64 *scalar_in, u32 scalar_in_count,
				const void *struct_in, size_t struct_in_size,
				u64 *scalar_out, u32 *scalar_out_count,
				void *struct_out, size_t *struct_out_size);

#endif /* _DARWIN_IOKIT_MACHO_AKS_H */
