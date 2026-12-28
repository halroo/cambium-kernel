/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_REIMS_H
#define _FS_MACHO_REIMS_H

#include <linux/types.h>
#include <uapi/linux/macho_reims.h>

struct macho_io_service;
struct macho_ipc;
struct macho_reims_client;
struct mm_struct;

#define MACHO_REIMS_SCALARS	8
#define MACHO_REIMS_INPUT_MAX	16384
#define MACHO_REIMS_OUTPUT_MAX	32768
#define MACHO_REIMS_IOGPU_TYPE		5
#define MACHO_REIMS_GL_DRAWABLE_TYPE	7
#define MACHO_REIMS_SURFACE2_TYPE	0x20

struct macho_reims_record {
	u64 id;
	u32 selector;
	u32 status;
	u32 scalar_count;
	u32 struct_size;
	u32 scalar_capacity;
	u32 struct_capacity;
	u64 scalars[MACHO_REIMS_SCALARS];
};

bool macho_reims_available(void);
struct macho_reims_client *macho_reims_open(u64 cookie, u32 type,
					    struct mm_struct *owner);
struct macho_reims_client *macho_reims_get(struct macho_reims_client *client);
void macho_reims_put(struct macho_reims_client *client);
void macho_reims_close(struct macho_reims_client *client);
u32 macho_reims_client_type(const struct macho_reims_client *client);
struct macho_io_service *macho_reims_service(struct macho_reims_client *client);
u32 macho_reims_method(struct macho_reims_client *client, struct macho_ipc *ipc,
		       const struct macho_reims_record *request, const void *input,
		       struct macho_reims_record *reply, void *output);

#endif /* _FS_MACHO_REIMS_H */
