// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/darwin.h>
#include <linux/ipc.h>
#include <linux/ipc_namespace.h>
#include <linux/msg.h>
#include <linux/nsproxy.h>
#include <linux/sem.h>
#include <linux/shm.h>
#include <linux/uaccess.h>
#include <uapi/linux/shm.h>
#include "macho_sysv.h"

#define SHM_DEST	01000	/* segment will be destroyed on last detach */

unsigned long darwin_sysv_copy_msqid_to_user(void __user *buf,
					     const struct msqid64_ds *in)
{
	struct macho_msqid_ds out = {
		.perm = macho_ipc_stat(&in->msg_perm),
		.cbytes = in->msg_cbytes,
		.qnum = in->msg_qnum,
		.qbytes = in->msg_qbytes,
		.lspid = in->msg_lspid,
		.lrpid = in->msg_lrpid,
		.stime = in->msg_stime,
		.rtime = in->msg_rtime,
		.ctime = in->msg_ctime,
	};

	return copy_to_user(buf, &out, sizeof(out));
}

int darwin_sysv_copy_msqid_from_user(struct msqid64_ds *out,
				     const void __user *buf)
{
	struct ipc_namespace *ns = current->nsproxy->ipc_ns;
	struct macho_msqid_ds wire;

	if (copy_from_user(&wire, buf, sizeof(wire)))
		return -EFAULT;
	if (!wire.qbytes)
		return -EINVAL;
	if (wire.qbytes > ns->msg_ctlmnb)
		wire.qbytes = ns->msg_ctlmnb;
	macho_ipc_set(&out->msg_perm, wire.perm);
	out->msg_qbytes = wire.qbytes;
	return 0;
}

unsigned long darwin_sysv_copy_semid_to_user(void __user *buf,
					     const struct semid64_ds *in)
{
	struct macho_semid_ds out = {
		.perm = macho_ipc_stat(&in->sem_perm),
		.nsems = in->sem_nsems,
		.otime = in->sem_otime,
		.ctime = in->sem_ctime,
	};

	out.perm.mode |= 01000; /* SEM_ALLOC */
	return copy_to_user(buf, &out, sizeof(out));
}

int darwin_sysv_copy_semid_from_user(struct semid64_ds *out,
				     const void __user *buf)
{
	struct macho_semid_ds wire;

	if (copy_from_user(&wire, buf, sizeof(wire)))
		return -EFAULT;
	macho_ipc_set(&out->sem_perm, wire.perm);
	return 0;
}

unsigned long darwin_sysv_copy_shmid_to_user(void __user *buf,
					     const struct shmid64_ds *in)
{
	struct macho_shmid_ds out = {
		.perm = macho_ipc_stat(&in->shm_perm),
		.segsz = in->shm_segsz,
		.lpid = in->shm_lpid,
		.cpid = in->shm_cpid,
		.nattch = in->shm_nattch,
		.atime = in->shm_atime,
		.dtime = in->shm_dtime,
		.ctime = in->shm_ctime,
	};

	out.perm.mode |= 0x0800; /* SHMSEG_ALLOCATED */
	if (in->shm_perm.mode & SHM_DEST)
		out.perm.mode |= 0x0400; /* SHMSEG_REMOVED */
	return copy_to_user(buf, &out, sizeof(out));
}

int darwin_sysv_copy_shmid_from_user(struct shmid64_ds *out,
				     const void __user *buf)
{
	struct macho_shmid_ds wire;

	if (copy_from_user(&wire, buf, sizeof(wire)))
		return -EFAULT;
	macho_ipc_set(&out->shm_perm, wire.perm);
	return 0;
}
