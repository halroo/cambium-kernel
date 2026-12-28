/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _DARWIN_IPC_MACHO_SYSV_H
#define _DARWIN_IPC_MACHO_SYSV_H

#include <linux/ipc.h>
#include <linux/types.h>

/* The Darwin LP64 SysV control structures use four-byte alignment. */
struct macho_ipc_perm {
	u32 uid;
	u32 gid;
	u32 cuid;
	u32 cgid;
	u16 mode;
	u16 seq;
	s32 key;
};

struct macho_semid_ds {
	struct macho_ipc_perm perm;
	u32 reserved_base;
	u16 nsems;
	u16 pad;
	s64 otime;
	u32 reserved_otime;
	s64 ctime;
	u32 reserved_ctime[5];
} __packed __aligned(4);

struct macho_msqid_ds {
	struct macho_ipc_perm perm;
	u32 reserved_links[2];
	u64 cbytes;
	u64 qnum;
	u64 qbytes;
	s32 lspid;
	s32 lrpid;
	s64 stime;
	u32 reserved_stime;
	s64 rtime;
	u32 reserved_rtime;
	s64 ctime;
	u32 reserved_ctime[5];
} __packed __aligned(4);

struct macho_shmid_ds {
	struct macho_ipc_perm perm;
	u64 segsz;
	s32 lpid;
	s32 cpid;
	u16 nattch;
	u16 pad;
	s64 atime;
	s64 dtime;
	s64 ctime;
	u64 reserved;
} __packed __aligned(4);

static_assert(sizeof(struct macho_ipc_perm) == 24);
static_assert(sizeof(struct macho_semid_ds) == 72);
static_assert(sizeof(struct macho_msqid_ds) == 116);
static_assert(sizeof(struct macho_shmid_ds) == 76);

static inline struct macho_ipc_perm macho_ipc_stat(const struct ipc64_perm *in)
{
	return (struct macho_ipc_perm) {
		.uid = in->uid,
		.gid = in->gid,
		.cuid = in->cuid,
		.cgid = in->cgid,
		.mode = in->mode & 0777,
		.seq = in->seq,
		.key = in->key,
	};
}

static inline void macho_ipc_set(struct ipc64_perm *out, struct macho_ipc_perm in)
{
	out->uid = in.uid;
	out->gid = in.gid;
	out->mode = in.mode;
}

#endif /* _DARWIN_IPC_MACHO_SYSV_H */
