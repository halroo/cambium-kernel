// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Sysctls used by the x86_64 Darwin user ABI. */
#include <linux/cred.h>
#include <linux/macho_cred.h>
#include <linux/capability.h>
#include <linux/dcache.h>
#include <linux/dmi.h>
#include <linux/file.h>
#include <linux/init.h>
#include <linux/kdev_t.h>
#include <linux/macho_fs.h>
#include <linux/macho_host.h>
#include <linux/macho_ipc.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_pressure.h>
#include <linux/macho_proc.h>
#include <linux/macho_route.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_wait.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/nospec.h>
#include <linux/once.h>
#include <linux/pid_namespace.h>
#include <linux/printk.h>
#include <linux/random.h>
#include <linux/sched/cputime.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/timekeeping.h>
#include <linux/topology.h>
#include <linux/tty.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/uuid.h>
#include <linux/vmalloc.h>
#include <linux/vmstat.h>
#include <asm/apic.h>
#include <asm/cpufeature.h>
#include <asm/cpuid/api.h>
#include <asm/mpspec.h>
#include <asm/page.h>
#include <asm/processor.h>
#include <asm/tsc.h>

#define DARWIN_CTL_SYSCTL	0
#define DARWIN_SYSCTL_NAME	1
#define DARWIN_SYSCTL_NAME2OID	3
#define DARWIN_SYSCTL_OIDFMT	4

#define DARWIN_CTL_KERN		1
#define DARWIN_KERN_ARGMAX	8
#define DARWIN_KERN_HOSTID	11
#define DARWIN_KERN_PROC		14
#define DARWIN_KERN_PROC_ALL	0
#define DARWIN_KERN_PROC_PID	1
#define DARWIN_KERN_PROC_PGRP	2
#define DARWIN_KERN_PROC_TTY	3
#define DARWIN_KERN_PROC_UID	4
#define DARWIN_KERN_PROC_RUID	5
#define DARWIN_KERN_BOOTTIME	21
#define DARWIN_KERN_PROCARGS2	49

#define DARWIN_CTL_VM		2
#define DARWIN_VM_LOADAVG	2
#define DARWIN_VM_SWAPUSAGE	5
/* These names receive dynamic OIDs in Darwin. */
#define DARWIN_KERN_BOOTARGS	0x10000
enum {
	DARWIN_KERN_RELEASE_TYPE = DARWIN_KERN_BOOTARGS + 1,
	DARWIN_KERN_PRODUCT_VERSION,
	DARWIN_KERN_IOS_SUPPORT_VERSION,
	DARWIN_KERN_VARIANT_STATUS,
	DARWIN_KERN_BOOTSESSIONUUID,
	DARWIN_KERN_HV_VMM_PRESENT,
	DARWIN_KERN_WQ_MAX_THREADS,
	DARWIN_KERN_BOOTUUID,
	DARWIN_KERN_DYLD_FLAGS,
	DARWIN_KERN_INITPROC_SPAWNED,
	DARWIN_KERN_MINIMALBOOT,
	DARWIN_KERN_SERVERPERFMODE,
	DARWIN_KERN_BOOTOBJECTSPATH,
	DARWIN_KERN_BOOTCACHE,
	DARWIN_KERN_PRNG_USER_RESEED,
	DARWIN_KERN_PRNG_SCHEDULED_RESEED,
	DARWIN_KERN_PRNG_SCHEDULED_RESEED_MAX,
	DARWIN_KERN_PRNG_ENTROPY_MAX_SAMPLE,
	DARWIN_KERN_GRADE_CPUTYPE,
	DARWIN_KERN_MEMORYSTATUS_VM_PRESSURE_LEVEL,
	DARWIN_KERN_TCSM_AVAILABLE,
	DARWIN_KERN_WILLSHUTDOWN,
};
#define DARWIN_HW_OSENVIRONMENT	0x10000
#define DARWIN_HW_MEMPATH	0x10001
#define DARWIN_CTL_HW		6
#define DARWIN_HW_MODEL		2
#define DARWIN_HW_NCPU		3
#define DARWIN_HW_BYTEORDER	4
#define DARWIN_HW_CPU_FREQ	15
#define DARWIN_HW_CACHELINESIZE	16
#define DARWIN_HW_L1ICACHESIZE	17
#define DARWIN_HW_L1DCACHESIZE	18
#define DARWIN_HW_L2CACHESIZE	20
#define DARWIN_HW_L3CACHESIZE	22
#define DARWIN_HW_TB_FREQ	23
#define DARWIN_HW_ACTIVECPU	25
enum {
	DARWIN_HW_CPUTYPE = 0x10100,
	DARWIN_HW_CPUSUBTYPE,
	DARWIN_HW_CPU64BIT_CAPABLE,
	DARWIN_HW_CPUFAMILY,
	DARWIN_HW_PHYSICALCPU,
	DARWIN_HW_PHYSICALCPU_MAX,
	DARWIN_HW_LOGICALCPU,
	DARWIN_HW_LOGICALCPU_MAX,
	DARWIN_HW_OPTIONAL,
	DARWIN_HW_TBFREQUENCY,
	DARWIN_HW_CPUFREQUENCY,
	DARWIN_HW_CPUFREQUENCY_MIN,
	DARWIN_HW_CPUFREQUENCY_MAX,
	DARWIN_HW_PACKAGES,
	DARWIN_HW_NPERFLEVELS,
	DARWIN_HW_PERFLEVEL0,
};
enum {
	DARWIN_HW_PERFLEVEL_PHYSICALCPU = 1,
	DARWIN_HW_PERFLEVEL_PHYSICALCPU_MAX,
	DARWIN_HW_PERFLEVEL_LOGICALCPU,
	DARWIN_HW_PERFLEVEL_LOGICALCPU_MAX,
	DARWIN_HW_PERFLEVEL_L1ICACHESIZE,
	DARWIN_HW_PERFLEVEL_L1DCACHESIZE,
	DARWIN_HW_PERFLEVEL_L2CACHESIZE,
	DARWIN_HW_PERFLEVEL_CPUSPERL2,
	DARWIN_HW_PERFLEVEL_L3CACHESIZE,
	DARWIN_HW_PERFLEVEL_CPUSPERL3,
	DARWIN_HW_PERFLEVEL_NAME,
};
#define DARWIN_HW_OPTIONAL_ARM64	0x10000
#define DARWIN_HW_OPTIONAL_AVX512F	0x10010
#define DARWIN_HW_OPTIONAL_AVX512CD	0x10011
#define DARWIN_HW_OPTIONAL_AVX512DQ	0x10012
#define DARWIN_HW_OPTIONAL_AVX512BW	0x10013
#define DARWIN_HW_OPTIONAL_AVX512VL	0x10014
#define DARWIN_HW_OPTIONAL_AVX512IFMA	0x10015
#define DARWIN_HW_OPTIONAL_AVX512VBMI	0x10016
#define DARWIN_HW_TARGET	26
#define DARWIN_CTL_VFS		3
#define DARWIN_VFS_GENERIC	0
#define DARWIN_VFS_MAXTYPENUM	1
#define DARWIN_VFS_CONF		2
/* Locally assigned dynamic OID. */
#define DARWIN_VFS_VFSIDLIST	0x10000
#define DARWIN_VFS_CTLBYFSID	0x10002
#define DARWIN_VFS_APFS		0x10003
#define DARWIN_VFS_APFS_ROSP	1
/* Dynamic OIDs observed on the Intel Recovery 25F71 boot. */
#define DARWIN_HW_EPHEMERAL_STORAGE 0x10002
#define DARWIN_HW_OPTIONAL_X86_64 0x10003
#define DARWIN_HW_USE_KERNELMANAGERD 0x10004
#define DARWIN_HW_TARGETTYPE 0x10005
#define DARWIN_VM_SWAPFILEPREFIX 0x10000
#define DARWIN_VM_COMPRESSOR_MODE 0x10001
#define DARWIN_VM_PAGE_FREE_COUNT 0x10002
#define DARWIN_VM_PAGE_PAGEABLE_INTERNAL_COUNT 0x10003
#define DARWIN_VM_COMPRESSOR 0x10010
#define DARWIN_VM_COMPRESSOR_SUB_MODE 1
#define DARWIN_CTL_MACHDEP	7
#define DARWIN_MACHDEP_CPU_SIGNATURE 0x10000
#define DARWIN_MACHDEP_CPU	0x10100
#define DARWIN_MACHDEP_CPU_VENDOR	1
#define DARWIN_MACHDEP_CPU_BRAND_STRING	2
#define DARWIN_MACHDEP_CPU_FEATURES	3
#define DARWIN_MACHDEP_CPU_CORE_COUNT	4
#define DARWIN_MACHDEP_CPU_THREAD_COUNT	5
#define DARWIN_VFS_ROOT_UNMOUNTED_CLEANLY 0x10001
#define DARWIN_NET_NECP_DROP_DEST_LEVEL 0x10000
#define DARWIN_NET_NECP_DROP_ALL_LEVEL 0x10001
#define DARWIN_NET_NECP_PASS_LOOPBACK 0x10002
#define DARWIN_NET_NECP_PASS_INTERPOSE 0x10003
#define DARWIN_NET_NECP_ARENA_COUNT 0x10004
#define DARWIN_NET_INET6_SEND_OPMODE 0x10005
#define DARWIN_HW_PRODUCT 0x10006
#define DARWIN_KERN_SKYWALK_DEFAULT_DROP 0x10050
#define DARWIN_KERN_SKYWALK_IP_REASS 0x10051
#define DARWIN_KERN_POSIX_SEM_MAX 0x10052
#define DARWIN_KERN_SYSV	42
#define DARWIN_KERN_SYSV_SHMMAX	0x10001
#define DARWIN_KERN_SYSV_SHMMIN	0x10002
#define DARWIN_KERN_SYSV_SHMMNI	0x10003
#define DARWIN_KERN_SYSV_SHMSEG	0x10004
#define DARWIN_KERN_SYSV_SHMALL	0x10005
#define DARWIN_KERN_SYSV_SEMMNI	0x10006
#define DARWIN_KERN_SYSV_SEMMNS	0x10007
#define DARWIN_KERN_SYSV_SEMMNU	0x10008
#define DARWIN_KERN_SYSV_SEMMSL	0x10009
#define DARWIN_KERN_SYSV_SEMUME	0x1000a
#ifndef DARWIN_CTL_SECURITY
#define DARWIN_CTL_SECURITY	103
#endif
#define DARWIN_SECURITY_LOCKDOWN_MODE_STATE 0x10000
#define DARWIN_SECURITY_IMG4_IGNITION_BLOB  0x10001
#ifndef DARWIN_SECURITY_MAC
#define DARWIN_SECURITY_MAC	101
#endif
#define DARWIN_MAC_SANDBOX	122
#define DARWIN_ROOT_TRANSLATION_ENABLED	101
/* Locally assigned dynamic leaf in the sandbox node. */
#define DARWIN_SANDBOX_SENTINEL	0x10000
#define DARWIN_CTL_MAXNAME	12
#define DARWIN_SYSCTL_NAME_MAX	1024

static bool macho_recovery_boot __ro_after_init;
static DEFINE_MUTEX(macho_osversion_lock);
static char macho_osversion[256];
static char macho_boot_versions[DARWIN_KERN_VARIANT_STATUS - DARWIN_KERN_RELEASE_TYPE][48];
static u64 macho_variant_status;
static char *macho_mempath;
static char macho_darwin_bootargs[1024] __ro_after_init;

static int __init macho_set_darwin_bootargs(char *value)
{
	size_t len = strnlen(value, sizeof(macho_darwin_bootargs));

	if (len == sizeof(macho_darwin_bootargs))
		pr_warn("macho: darwin_bootargs exceeds %zu bytes\n",
			sizeof(macho_darwin_bootargs) - 1);
	else
		memcpy(macho_darwin_bootargs, value, len + 1);
	return 1;
}
__setup("macho.darwin_bootargs=", macho_set_darwin_bootargs);

static int __init macho_set_osenvironment(char *value)
{
	if (!strcmp(value, "recoveryos"))
		macho_recovery_boot = true;
	else
		pr_warn("macho: unsupported boot environment '%s'\n", value);
	return 1;
}
__setup("macho.osenvironment=", macho_set_osenvironment);

static bool macho_recovery_service_compat __ro_after_init;

static int __init macho_set_recovery_service_compat(char *value)
{
	if (kstrtobool(value, &macho_recovery_service_compat))
		pr_warn("macho: invalid recovery_service_compat setting\n");
	return 1;
}
__setup("macho.recovery_service_compat=", macho_set_recovery_service_compat);

bool macho_recovery_service_compat_enabled(void)
{
	return macho_recovery_service_compat && macho_platform_compat_boot(macho_recovery_boot);
}

static bool macho_debug_allow_queries __ro_after_init;

static int __init macho_set_debug_sandbox_queries(char *value)
{
	if (kstrtobool(value, &macho_debug_allow_queries))
		pr_warn("macho: invalid debug_sandbox_queries setting\n");
	return 1;
}
__setup("macho.debug_sandbox_queries=", macho_set_debug_sandbox_queries);

bool macho_recovery_debug_sandbox_queries(void)
{
	return macho_debug_allow_queries && macho_platform_compat_boot(macho_recovery_boot);
}

static bool macho_debug_stub_profiles __ro_after_init;

static int __init macho_set_debug_sandbox_profiles(char *value)
{
	if (kstrtobool(value, &macho_debug_stub_profiles))
		pr_warn("macho: invalid debug_sandbox_profiles setting\n");
	return 1;
}
__setup("macho.debug_sandbox_profiles=", macho_set_debug_sandbox_profiles);

bool macho_recovery_debug_sandbox_profiles(void)
{
	return macho_debug_stub_profiles && macho_platform_compat_boot(macho_recovery_boot);
}

static uuid_t macho_platform_uuid __ro_after_init;
static char macho_platform_uuid_text[UUID_STRING_LEN + 1] __ro_after_init;
static bool macho_platform_uuid_dmi __initdata;
static DEFINE_MUTEX(macho_boot_uuid_lock);
static uuid_t macho_boot_uuid;

static bool __init macho_valid_hw_uuid(const uuid_t *uuid)
{
	return !uuid_is_null(uuid) && memchr_inv(uuid->b, 0xff, UUID_SIZE) != NULL;
}

static int __init macho_set_platform_uuid(char *value)
{
	uuid_t uuid;

	if (!strcmp(value, "dmi") || !strcmp(value, "smbios")) {
		macho_platform_uuid_dmi = true;
		return 1;
	}
	if (!strncmp(value, "dmi:", 4) || !strncmp(value, "smbios:", 7)) {
		const char *fallback = strchr(value, ':') + 1;

		macho_platform_uuid_dmi = true;
		if (strlen(fallback) == UUID_STRING_LEN &&
		    !uuid_parse(fallback, &uuid) && macho_valid_hw_uuid(&uuid))
			macho_platform_uuid = uuid;
		else
			pr_warn("macho: invalid fallback platform UUID\n");
		return 1;
	}
	if (strlen(value) != UUID_STRING_LEN || uuid_parse(value, &uuid) || uuid_is_null(&uuid))
		pr_warn("macho: invalid guest platform UUID\n");
	else
		macho_platform_uuid = uuid;
	return 1;
}
__setup("macho.platform_uuid=", macho_set_platform_uuid);

static void __init macho_platform_uuid_from_dmi(void)
{
	const char *dmi_uuid;
	uuid_t uuid;

	dmi_uuid = dmi_get_system_info(DMI_PRODUCT_UUID);
	if (dmi_uuid && strlen(dmi_uuid) == UUID_STRING_LEN &&
	    !uuid_parse(dmi_uuid, &uuid) && macho_valid_hw_uuid(&uuid)) {
		macho_platform_uuid = uuid;
		pr_info("macho: adopted platform UUID %pUb from SMBIOS\n", &macho_platform_uuid);
	} else if (uuid_is_null(&macho_platform_uuid)) {
		pr_warn("macho: SMBIOS product UUID unavailable; gethostuuid unconfigured\n");
	}
}

static int __init macho_platform_uuid_init(void)
{
	if (macho_platform_uuid_dmi)
		macho_platform_uuid_from_dmi();
	if (!uuid_is_null(&macho_platform_uuid))
		snprintf(macho_platform_uuid_text, sizeof(macho_platform_uuid_text),
			 "%pUB", &macho_platform_uuid);
	return 0;
}
subsys_initcall(macho_platform_uuid_init);

/* IOPlatformExpertDevice publishes the same identity that gethostuuid
 * returns. An unconfigured platform has no IOPlatformUUID property. */
const char *macho_host_uuid_string(void)
{
	return macho_platform_uuid_text[0] ? macho_platform_uuid_text : NULL;
}

long macho_gethostuuid(u8 __user *uuid_buf, const void __user *timeoutp)
{
	struct {
		s64 sec, nsec;
	} timeout;

	if (copy_from_user(&timeout, timeoutp, sizeof(timeout)))
		return -EFAULT;
	/* XNU uses the timeout for IOKit publication. Our UUID is set at boot. */
	if (uuid_is_null(&macho_platform_uuid))
		return -EWOULDBLOCK;
	return copy_to_user(uuid_buf, macho_platform_uuid.b, UUID_SIZE) ? -EFAULT : 0;
}

/* Darwin x86_64 timeval, including the tail padding transferred by sysctl. */
struct macho_boottime {
	s64 sec;
	s32 usec;
	u32 reserved;
};

static_assert(sizeof(struct macho_boottime) == 16);
static_assert(offsetof(struct macho_boottime, usec) == 8);

/* Values and layout of x86-64 Darwin sysctl.h:struct kinfo_proc.
 * Keep obsolete fields, padding and kernel pointers zero.
 */
struct macho_kinfo_proc {
	s64 start_sec;
	s32 start_usec;
	u8 reserved0[20];
	u32 flags;
	u8 state;
	u8 reserved1[3];
	s32 pid;
	u8 reserved2[108];
	s64 runtime_sec;
	s32 runtime_usec;
	u8 reserved3[78];
	s8 nice;
	char comm[17];
	u8 reserved4[20];
	u16 exit_status;
	u8 reserved5[110];
	u32 ruid, suid, rgid, sgid;
	u8 reserved6[12];
	u32 euid;
	u16 ngroups;
	u8 reserved7[2];
	u32 groups[16];
	u8 reserved8[68];
	s32 ppid, pgid;
	u8 reserved9[4];
	u32 tty_dev;
	s32 tty_pgid;
	u8 reserved10[32];
	u32 eflags;
	u8 reserved11[32];
};

static_assert(sizeof(struct macho_kinfo_proc) == 648);
static_assert(offsetof(struct macho_kinfo_proc, comm) == 243);
static_assert(offsetof(struct macho_kinfo_proc, ruid) == 392);
static_assert(offsetof(struct macho_kinfo_proc, ppid) == 560);

static void macho_proc_ids(struct macho_kinfo_proc *record, struct task_struct *task,
			   struct pid_namespace *ns)
{
	const struct cred *cred = macho_task_cred_rcu(task);
	struct user_namespace *user_ns = current_user_ns();
	unsigned long flags;
	struct tty_struct *tty;
	struct pid *pgid;
	dev_t device;
	int i;

	record->ppid = task_ppid_nr_ns(task, ns);
	record->pgid = task_pgrp_nr_ns(task, ns);
	record->ruid = from_kuid_munged(user_ns, cred->uid);
	record->suid = from_kuid_munged(user_ns, cred->suid);
	record->rgid = from_kgid_munged(user_ns, cred->gid);
	record->sgid = from_kgid_munged(user_ns, cred->sgid);
	record->euid = from_kuid_munged(user_ns, cred->euid);
	record->groups[0] = from_kgid_munged(user_ns, cred->egid);
	record->ngroups = min_t(int, cred->group_info->ngroups + 1, ARRAY_SIZE(record->groups));
	for (i = 1; i < record->ngroups; i++)
		record->groups[i] = from_kgid_munged(user_ns, cred->group_info->gid[i - 1]);

	if (task_session_nr_ns(task, ns) == record->pid)
		record->eflags |= 0x02; /* EPROC_SLEADER */
	record->tty_dev = U32_MAX; /* NODEV */
	record->tty_pgid = -1;
	if (!lock_task_sighand(task, &flags))
		return;

	tty = task->signal->tty;
	if (tty) {
		device = tty_devnum(tty);
		if (macho_dev_encodable(device)) {
			record->tty_dev = macho_device_number(device);
			record->eflags |= 0x01; /* EPROC_CTTY */
			record->flags |= 0x02; /* P_CONTROLT */
		}
		pgid = tty_get_pgrp(tty);
		record->tty_pgid = pid_nr_ns(pgid, ns);
		put_pid(pgid);
	}
	unlock_task_sighand(task, &flags);
}

static bool macho_proc_selected(const struct macho_kinfo_proc *record, int selector, u32 value)
{
	switch (selector) {
	case DARWIN_KERN_PROC_ALL:
		return true;
	case DARWIN_KERN_PROC_PID:
		return record->pid == value;
	case DARWIN_KERN_PROC_PGRP:
		return record->pgid == value;
	case DARWIN_KERN_PROC_TTY:
		return record->tty_dev != U32_MAX && record->tty_dev == value;
	case DARWIN_KERN_PROC_UID:
		return record->euid == value;
	case DARWIN_KERN_PROC_RUID:
		return record->ruid == value;
	default:
		return false;
	}
}

static void macho_proc_stats(struct macho_kinfo_proc *record, struct task_struct *task,
			     const struct timespec64 *boot)
{
	struct timespec64 time = ns_to_timespec64(task->start_boottime);
	u64 utime, stime;
	unsigned int signal_flags;
	int status = 0;
	bool zombie;

	signal_flags = READ_ONCE(task->signal->flags);
	zombie = READ_ONCE(task->exit_state) && thread_group_leader(task) &&
		 READ_ONCE(task->thread_node.next) == &task->signal->thread_head;
	if (zombie)
		status = (signal_flags & SIGNAL_GROUP_EXIT) ?
			 READ_ONCE(task->signal->group_exit_code) : READ_ONCE(task->exit_code);

	record->flags |= 0x04; /* P_LP64 */
	if (zombie || (signal_flags & SIGNAL_GROUP_EXIT))
		record->flags |= 0x2000; /* P_WEXIT */
	if (zombie) {
		record->state = 5; /* SZOMB */
		status = macho_wait_status(status);
		if (status >= 0)
			record->exit_status = status;
	} else {
		/* An individual thread sleeping or exiting does not change p_stat. */
		record->state = signal_flags & SIGNAL_STOP_STOPPED ? 4 : 2; /* SSTOP, SRUN */
	}

	time = timespec64_add(time, *boot);
	record->start_sec = time.tv_sec;
	record->start_usec = time.tv_nsec / NSEC_PER_USEC;
	thread_group_cputime_adjusted(task, &utime, &stime);
	time = ns_to_timespec64(utime + stime);
	record->runtime_sec = time.tv_sec;
	record->runtime_usec = time.tv_nsec / NSEC_PER_USEC;
	record->nice = task_nice(task);
	get_task_comm(record->comm, task);
}

/* XNU supplies a dotted name, including the arguments of node handlers. */
static int macho_sysctl_check_numbered(const char *prefix, const int *args,
				       unsigned int count, bool write)
{
	char name[32 + 10 * DARWIN_CTL_MAXNAME];
	size_t used = strscpy(name, prefix);

	for (unsigned int i = 0; i < count; i++) {
		char number[10];

		snprintf(number, sizeof(number), "%d", args[i]);
		used += scnprintf(name + used, sizeof(name) - used, ".%s", number);
	}
	return macho_sandbox_check_sysctl(name, write);
}

static long macho_sysctl_proc(const int *mib, unsigned int count,
			      void __user *old, size_t __user *oldlen,
			      const void __user *new, size_t newlen)
{
	static const char *const names[] = {
		[DARWIN_KERN_PROC_ALL] = "kern.proc.all",
		[DARWIN_KERN_PROC_PID] = "kern.proc.pid",
		[DARWIN_KERN_PROC_PGRP] = "kern.proc.pgrp",
		[DARWIN_KERN_PROC_TTY] = "kern.proc.tty",
		[DARWIN_KERN_PROC_UID] = "kern.proc.uid",
		[DARWIN_KERN_PROC_RUID] = "kern.proc.ruid",
	};
	int selector = mib[2];
	u32 value = mib[3];
	struct pid_namespace *ns = task_active_pid_ns(current);
	struct macho_kinfo_proc record;
	struct timespec64 boot;
	size_t capacity = 0, written = 0;
	int nr = 1, err = 0;

	if (selector < DARWIN_KERN_PROC_ALL || selector > DARWIN_KERN_PROC_RUID ||
	    !names[selector])
		return -EOPNOTSUPP;
	if (new)
		return -EPERM;
	if (oldlen && get_user(capacity, oldlen))
		return -EFAULT;

	err = macho_sysctl_check_numbered(names[array_index_nospec(selector, ARRAY_SIZE(names))],
					  mib + 3, count - 3, newlen != 0);
	if (err)
		return err;

	if (old)
		getboottime64(&boot);

	if (selector == DARWIN_KERN_PROC_PID) {
		s32 target_pid = (s32)value;

		if (target_pid > 0) {
			struct task_struct *task;

			rcu_read_lock();
			task = pid_task(find_pid_ns(target_pid, ns), PIDTYPE_TGID);
			if (task && thread_group_leader(task) &&
			    !(READ_ONCE(task->flags) & PF_KTHREAD)) {
				memset(&record, 0, sizeof(record));
				record.pid = target_pid;
				macho_proc_ids(&record, task, ns);
				if (old)
					macho_proc_stats(&record, task, &boot);
				rcu_read_unlock();

				if (old) {
					if (capacity < sizeof(record)) {
						err = -ENOMEM;
					} else if (copy_to_user(old, &record, sizeof(record))) {
						return -EFAULT;
					} else {
						written = sizeof(record);
					}
				} else {
					written = sizeof(record);
				}
			} else {
				rcu_read_unlock();
			}
		}
		if (!old)
			written += 5 * sizeof(record);
		return oldlen && put_user(written, oldlen) ? -EFAULT : err;
	}

	for (;;) {
		struct task_struct *task;
		struct pid *pid;

		rcu_read_lock();
		pid = find_ge_pid(nr, ns);
		if (!pid) {
			rcu_read_unlock();
			break;
		}
		nr = pid_nr_ns(pid, ns);
		task = pid_task(pid, PIDTYPE_TGID);
		if (!task || (READ_ONCE(task->flags) & PF_KTHREAD)) {
			rcu_read_unlock();
			nr++;
			continue;
		}

		memset(&record, 0, sizeof(record));
		record.pid = nr++;
		macho_proc_ids(&record, task, ns);
		if (!macho_proc_selected(&record, selector, value)) {
			rcu_read_unlock();
			continue;
		}
		if (old)
			macho_proc_stats(&record, task, &boot);
		rcu_read_unlock();

		if (old) {
			if (capacity - written < sizeof(record)) {
				err = -ENOMEM;
				break;
			}
			if (copy_to_user(old + written, &record, sizeof(record)))
				return -EFAULT;
		}
		written += sizeof(record);
	}

	/* Darwin's size estimate leaves room for five processes to appear. */
	if (!old)
		written += 5 * sizeof(record);
	return oldlen && put_user(written, oldlen) ? -EFAULT : err;
}

static long macho_sysctl_read(const void *value, size_t size,
			     void __user *old, size_t __user *oldlen)
{
	size_t capacity = 0;

	if (old) {
		if (oldlen && get_user(capacity, oldlen))
			return -EFAULT;
		if (capacity < size) {
			if (oldlen && put_user(0, oldlen))
				return -EFAULT;
			return -ENOMEM;
		}
		if (copy_to_user(old, value, size))
			return -EFAULT;
	}
	return oldlen && put_user(size, oldlen) ? -EFAULT : 0;
}

static long macho_sysctl_read_quad_compat(u64 val, void __user *old,
					  size_t __user *oldlen)
{
	size_t capacity = 0;

	if (old && oldlen && !get_user(capacity, oldlen) &&
	    capacity == sizeof(u32)) {
		u32 val32 = min_t(u64, val, U32_MAX);

		return macho_sysctl_read(&val32, sizeof(val32), old, oldlen);
	}
	return macho_sysctl_read(&val, sizeof(val), old, oldlen);
}

/* XNU's legacy host ID is a system-wide, writable int initialized to zero. */
static DEFINE_MUTEX(macho_hostid_lock);
static s32 macho_hostid;

static long macho_sysctl_hostid(void __user *old, size_t __user *oldlen,
			       const void __user *new, size_t newlen)
{
	size_t capacity = 0;
	s32 value;
	long ret = 0;

	/* A zero-length input is a read in the Darwin sysctl ABI. */
	if (!newlen)
		new = NULL;
	if (oldlen && get_user(capacity, oldlen))
		capacity = SIZE_MAX;
	if (new && !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;

	scoped_guard(mutex, &macho_hostid_lock) {
		if (old && capacity < sizeof(value)) {
			ret = -ENOMEM;
		} else if (old && put_user(macho_hostid, (s32 __user *)old)) {
			return -EFAULT;
		} else if (new) {
			if (newlen == sizeof(s64)) {
				s64 wide;

				if (get_user(wide, (const s64 __user *)new))
					return -EFAULT;
				if (wide < S32_MIN || wide > S32_MAX)
					return -ERANGE;
				value = wide;
			} else {
				if (newlen < sizeof(value))
					return -EINVAL;
				if (get_user(value, (const s32 __user *)new))
					return -EFAULT;
			}
			macho_hostid = value;
		}
	}

	/* The value handler commits before the syscall publishes its output length. */
	if (oldlen && put_user(ret ? 0 : sizeof(value), oldlen))
		return -EFAULT;
	return ret;
}

static long macho_sysctl_bootsessionuuid(void __user *old, size_t __user *oldlen,
					const void __user *new)
{
	char value[UUID_STRING_LEN + 1];
	uuid_t uuid;

	if (new)
		return -EPERM;

	mutex_lock(&macho_boot_uuid_lock);
	if (uuid_is_null(&macho_boot_uuid))
		uuid_gen(&macho_boot_uuid);
	uuid = macho_boot_uuid;
	mutex_unlock(&macho_boot_uuid_lock);

	snprintf(value, sizeof(value), "%pUb", uuid.b);
	return macho_sysctl_read(value, sizeof(value), old, oldlen);
}

static long macho_sysctl_boottime(void __user *old, size_t __user *oldlen,
				 const void __user *new, size_t newlen)
{
	struct macho_boottime value = {};
	struct timespec64 boot;

	if (new && newlen)
		return -EPERM;
	getboottime64(&boot);
	value.sec = boot.tv_sec;
	value.usec = boot.tv_nsec / NSEC_PER_USEC;
	return macho_sysctl_read(&value, sizeof(value), old, oldlen);
}

/* Darwin x86_64 sysctl.h kinds and the static OID flags exposed by OIDFMT. */
#define DARWIN_CTLTYPE_NODE	1
#define DARWIN_CTLTYPE_INT	2
#define DARWIN_CTLTYPE_STRING	3
#define DARWIN_CTLTYPE_QUAD	4
#define DARWIN_CTLTYPE_STRUCT	5
#define DARWIN_CTLFLAG_RD	0x80000000U
#define DARWIN_CTLFLAG_WR	0x40000000U
#define DARWIN_CTLFLAG_ANYBODY	0x10000000U
#define DARWIN_CTLFLAG_MASKED	0x04000000U
#define DARWIN_CTLFLAG_KERN	0x01000000U
#define DARWIN_CTLFLAG_LOCKED	0x00800000U
#define DARWIN_CTLFLAG_OID2	0x00400000U
#define DARWIN_CTLFLAG_PERMANENT 0x00200000U

#define DARWIN_CTLFLAG_RW	(DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_WR)

#define DARWIN_HW_CPU_OID(name, oid) \
	{ "hw." #name, { DARWIN_CTL_HW, oid }, \
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN | \
	  DARWIN_CTLFLAG_LOCKED, "I" }
#define DARWIN_HW_OPTIONAL_OID(name, oid) \
	{ "hw.optional." #name, { DARWIN_CTL_HW, DARWIN_HW_OPTIONAL, oid }, \
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN | \
	  DARWIN_CTLFLAG_LOCKED, "I" }
#define DARWIN_HW_X86_FEATURE_OID(name, feature) DARWIN_HW_OPTIONAL_OID(name, (feature) + 1)

static const struct macho_named_oid {
	const char *name;
	int mib[4];
	u32 kind;
	const char *format;
} macho_named_oids[] = {
	{ "kern.ostype", { DARWIN_CTL_KERN, 1 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.osrelease", { DARWIN_CTL_KERN, 2 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.version", { DARWIN_CTL_KERN, 4 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.maxproc", { DARWIN_CTL_KERN, 6 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RW, "I" },
	{ "kern.argmax", { DARWIN_CTL_KERN, DARWIN_KERN_ARGMAX },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.procargs2", { DARWIN_CTL_KERN, DARWIN_KERN_PROCARGS2 },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "S" },
	{ "kern.hostname", { DARWIN_CTL_KERN, 10 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW, "A" },
	{ "kern.hostid", { DARWIN_CTL_KERN, DARWIN_KERN_HOSTID },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED | DARWIN_CTLFLAG_OID2 | DARWIN_CTLFLAG_PERMANENT, "I" },
	{ "kern.safeboot", { DARWIN_CTL_KERN, 66 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "I" },
	{ "kern.bootuuid", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTUUID },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.dyld_flags", { DARWIN_CTL_KERN, DARWIN_KERN_DYLD_FLAGS },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "I" },
	{ "kern.initproc_spawned", { DARWIN_CTL_KERN, DARWIN_KERN_INITPROC_SPAWNED },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "I" },
	{ "kern.minimalboot", { DARWIN_CTL_KERN, DARWIN_KERN_MINIMALBOOT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "I" },
	{ "kern.serverperfmode", { DARWIN_CTL_KERN, DARWIN_KERN_SERVERPERFMODE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "hw.ephemeral_storage", { 6, DARWIN_HW_EPHEMERAL_STORAGE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "security.mac.lockdown_mode_state", { DARWIN_CTL_SECURITY, DARWIN_SECURITY_LOCKDOWN_MODE_STATE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "security.mac.img4.ignition_blob", { DARWIN_CTL_SECURITY, DARWIN_SECURITY_IMG4_IGNITION_BLOB },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD, "A" },
	{ "kern.bootobjectspath", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTOBJECTSPATH },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.BootCache", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTCACHE },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.grade_cputype", { DARWIN_CTL_KERN, DARWIN_KERN_GRADE_CPUTYPE },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_ANYBODY |
	  DARWIN_CTLFLAG_MASKED | DARWIN_CTLFLAG_LOCKED, "S" },
	{ "kern.memorystatus_vm_pressure_level",
	  { DARWIN_CTL_KERN, DARWIN_KERN_MEMORYSTATUS_VM_PRESSURE_LEVEL },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	DARWIN_HW_CPU_OID(ncpu, DARWIN_HW_NCPU),
	DARWIN_HW_CPU_OID(activecpu, DARWIN_HW_ACTIVECPU),
	DARWIN_HW_CPU_OID(byteorder, DARWIN_HW_BYTEORDER),
	DARWIN_HW_CPU_OID(cputype, DARWIN_HW_CPUTYPE),
	DARWIN_HW_CPU_OID(cpusubtype, DARWIN_HW_CPUSUBTYPE),
	DARWIN_HW_CPU_OID(cpu64bit_capable, DARWIN_HW_CPU64BIT_CAPABLE),
	DARWIN_HW_CPU_OID(cpufamily, DARWIN_HW_CPUFAMILY),
	DARWIN_HW_CPU_OID(physicalcpu, DARWIN_HW_PHYSICALCPU),
	DARWIN_HW_CPU_OID(physicalcpu_max, DARWIN_HW_PHYSICALCPU_MAX),
	DARWIN_HW_CPU_OID(logicalcpu, DARWIN_HW_LOGICALCPU),
	DARWIN_HW_CPU_OID(logicalcpu_max, DARWIN_HW_LOGICALCPU_MAX),
	DARWIN_HW_OPTIONAL_OID(arm64, DARWIN_HW_OPTIONAL_ARM64),
	DARWIN_HW_OPTIONAL_OID(avx512f, DARWIN_HW_OPTIONAL_AVX512F),
	DARWIN_HW_OPTIONAL_OID(avx512cd, DARWIN_HW_OPTIONAL_AVX512CD),
	DARWIN_HW_OPTIONAL_OID(avx512dq, DARWIN_HW_OPTIONAL_AVX512DQ),
	DARWIN_HW_OPTIONAL_OID(avx512bw, DARWIN_HW_OPTIONAL_AVX512BW),
	DARWIN_HW_OPTIONAL_OID(avx512vl, DARWIN_HW_OPTIONAL_AVX512VL),
	DARWIN_HW_OPTIONAL_OID(avx512ifma, DARWIN_HW_OPTIONAL_AVX512IFMA),
	DARWIN_HW_OPTIONAL_OID(avx512vbmi, DARWIN_HW_OPTIONAL_AVX512VBMI),
	DARWIN_HW_X86_FEATURE_OID(x86_64, X86_FEATURE_LM),
	DARWIN_HW_X86_FEATURE_OID(floatingpoint, X86_FEATURE_FPU),
	DARWIN_HW_X86_FEATURE_OID(mmx, X86_FEATURE_MMX),
	DARWIN_HW_X86_FEATURE_OID(sse, X86_FEATURE_XMM),
	DARWIN_HW_X86_FEATURE_OID(sse2, X86_FEATURE_XMM2),
	DARWIN_HW_X86_FEATURE_OID(sse3, X86_FEATURE_XMM3),
	DARWIN_HW_X86_FEATURE_OID(supplementalsse3, X86_FEATURE_SSSE3),
	DARWIN_HW_X86_FEATURE_OID(sse4_1, X86_FEATURE_XMM4_1),
	DARWIN_HW_X86_FEATURE_OID(sse4_2, X86_FEATURE_XMM4_2),
	DARWIN_HW_X86_FEATURE_OID(aes, X86_FEATURE_AES),
	DARWIN_HW_X86_FEATURE_OID(avx1_0, X86_FEATURE_AVX),
	DARWIN_HW_X86_FEATURE_OID(avx2_0, X86_FEATURE_AVX2),
	DARWIN_HW_X86_FEATURE_OID(fma, X86_FEATURE_FMA),
	DARWIN_HW_X86_FEATURE_OID(f16c, X86_FEATURE_F16C),
	DARWIN_HW_X86_FEATURE_OID(enfstrg, X86_FEATURE_ERMS),
	DARWIN_HW_X86_FEATURE_OID(bmi1, X86_FEATURE_BMI1),
	DARWIN_HW_X86_FEATURE_OID(bmi2, X86_FEATURE_BMI2),
	DARWIN_HW_X86_FEATURE_OID(adx, X86_FEATURE_ADX),
	DARWIN_HW_X86_FEATURE_OID(rdrand, X86_FEATURE_RDRAND),
	DARWIN_HW_X86_FEATURE_OID(rdseed, X86_FEATURE_RDSEED),
	/* Keep the previously assigned numeric alias. */
	{ "hw.optional.x86_64", { DARWIN_CTL_HW, DARWIN_HW_OPTIONAL_X86_64 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.prng.user_reseed_count", { DARWIN_CTL_KERN, DARWIN_KERN_PRNG_USER_RESEED },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD, "Q" },
	{ "vfs.generic.root_unmounted_cleanly", { DARWIN_CTL_VFS, DARWIN_VFS_ROOT_UNMOUNTED_CLEANLY },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.necp.drop_dest_level", { 4, DARWIN_NET_NECP_DROP_DEST_LEVEL },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.necp.drop_all_level", { 4, DARWIN_NET_NECP_DROP_ALL_LEVEL },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.necp.pass_loopback", { 4, DARWIN_NET_NECP_PASS_LOOPBACK },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.necp.pass_interpose", { 4, DARWIN_NET_NECP_PASS_INTERPOSE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.necp.arena_count", { 4, DARWIN_NET_NECP_ARENA_COUNT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.inet6.send.opmode", { 4, DARWIN_NET_INET6_SEND_OPMODE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.inet.tcp.mssdflt", { 4, 2, 6, 3 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.inet.tcp.v6mssdflt", { 4, 2, 6, 13 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "net.inet.udp.maxdgram", { 4, 2, 17, 3 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.ipc.maxsockbuf", { DARWIN_CTL_KERN, 32, 1 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.skywalk.netif.default_drop", { DARWIN_CTL_KERN, DARWIN_KERN_SKYWALK_DEFAULT_DROP },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.skywalk.flowswitch.ip_reass", { DARWIN_CTL_KERN, DARWIN_KERN_SKYWALK_IP_REASS },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.posix.sem.max", { DARWIN_CTL_KERN, DARWIN_KERN_POSIX_SEM_MAX },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.shmmax", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SHMMAX },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.shmmin", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SHMMIN },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.shmmni", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SHMMNI },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.shmseg", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SHMSEG },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.shmall", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SHMALL },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "kern.sysv.semmni", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SEMMNI },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.sysv.semmns", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SEMMNS },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.sysv.semmnu", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SEMMNU },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.sysv.semmsl", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SEMMSL },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.sysv.semume", { DARWIN_CTL_KERN, DARWIN_KERN_SYSV, DARWIN_KERN_SYSV_SEMUME },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.product", { DARWIN_CTL_HW, DARWIN_HW_PRODUCT },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "kern.prng.scheduled_reseed_count", { DARWIN_CTL_KERN, DARWIN_KERN_PRNG_SCHEDULED_RESEED },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD, "Q" },
	{ "hw.use_kernelmanagerd", { 6, DARWIN_HW_USE_KERNELMANAGERD },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "hw.targettype", { 6, DARWIN_HW_TARGETTYPE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD, "I" },
	{ "kern.prng.scheduled_reseed_max_sample_count", { DARWIN_CTL_KERN, DARWIN_KERN_PRNG_SCHEDULED_RESEED_MAX },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD, "Q" },
	{ "kern.prng.entropy_max_sample_count", { DARWIN_CTL_KERN, DARWIN_KERN_PRNG_ENTROPY_MAX_SAMPLE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD, "Q" },
	{ "vm.loadavg", { DARWIN_CTL_VM, DARWIN_VM_LOADAVG },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED,
	  "S,loadavg" },
	{ "vm.swapusage", { DARWIN_CTL_VM, DARWIN_VM_SWAPUSAGE },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED,
	  "S,xsw_usage" },
	{ "vm.swapfileprefix", { DARWIN_CTL_VM, DARWIN_VM_SWAPFILEPREFIX },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW, "A" },
	{ "vm.compressor_mode", { DARWIN_CTL_VM, DARWIN_VM_COMPRESSOR_MODE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "vm.compressor.mode",
	  { DARWIN_CTL_VM, DARWIN_VM_COMPRESSOR, DARWIN_VM_COMPRESSOR_SUB_MODE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "vm.page_free_count", { DARWIN_CTL_VM, DARWIN_VM_PAGE_FREE_COUNT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "vm.page_pageable_internal_count",
	  { DARWIN_CTL_VM, DARWIN_VM_PAGE_PAGEABLE_INTERNAL_COUNT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "machdep.cpu.signature", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				    DARWIN_MACHDEP_CPU_SIGNATURE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "machdep.cpu.vendor", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				 DARWIN_MACHDEP_CPU_VENDOR },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "machdep.cpu.brand_string", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				       DARWIN_MACHDEP_CPU_BRAND_STRING },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "machdep.cpu.features", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				   DARWIN_MACHDEP_CPU_FEATURES },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "machdep.cpu.core_count", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				     DARWIN_MACHDEP_CPU_CORE_COUNT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "machdep.cpu.thread_count", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU,
				       DARWIN_MACHDEP_CPU_THREAD_COUNT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "machdep.cpu.signature", { DARWIN_CTL_MACHDEP, DARWIN_MACHDEP_CPU_SIGNATURE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.maxfilesperproc", { DARWIN_CTL_KERN, 29 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RW, "I" },
	{ "kern.netboot", { DARWIN_CTL_KERN, 40 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "I" },
	{ "kern.procname", { DARWIN_CTL_KERN, 62 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW, "A" },
	{ "kern.boottime", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTTIME },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "S,timeval" },
	{ "kern.usrstack64", { DARWIN_CTL_KERN, 59 },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD, "Q" },
	{ "kern.osversion", { DARWIN_CTL_KERN, 65 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.bootargs", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTARGS },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.osreleasetype", { DARWIN_CTL_KERN, DARWIN_KERN_RELEASE_TYPE },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.osproductversion", { DARWIN_CTL_KERN, DARWIN_KERN_PRODUCT_VERSION },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.iossupportversion", { DARWIN_CTL_KERN, DARWIN_KERN_IOS_SUPPORT_VERSION },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_KERN, "A" },
	{ "kern.osvariant_status", { DARWIN_CTL_KERN, DARWIN_KERN_VARIANT_STATUS },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_MASKED, "Q" },
	{ "kern.bootsessionuuid", { DARWIN_CTL_KERN, DARWIN_KERN_BOOTSESSIONUUID },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "kern.hv_vmm_present", { DARWIN_CTL_KERN, DARWIN_KERN_HV_VMM_PRESENT },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.wq_max_threads", { DARWIN_CTL_KERN, DARWIN_KERN_WQ_MAX_THREADS },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.machine", { 6, 1 },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "hw.model", { 6, DARWIN_HW_MODEL },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED |
	  DARWIN_CTLFLAG_LOCKED, "A" },
	{ "hw.target", { 6, DARWIN_HW_TARGET },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED |
	  DARWIN_CTLFLAG_LOCKED | DARWIN_CTLFLAG_OID2 | DARWIN_CTLFLAG_PERMANENT, "A" },
	/* The exported numeric MIB is Darwin's legacy int pagesize_compat. */
	{ "hw.pagesize", { 6, 7 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED, "I" },
	{ "hw.cachelinesize", { 6, DARWIN_HW_CACHELINESIZE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.l1icachesize", { 6, DARWIN_HW_L1ICACHESIZE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.l1dcachesize", { 6, DARWIN_HW_L1DCACHESIZE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.l2cachesize", { 6, DARWIN_HW_L2CACHESIZE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.l3cachesize", { 6, DARWIN_HW_L3CACHESIZE },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.tbfrequency", { DARWIN_CTL_HW, DARWIN_HW_TBFREQUENCY },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.tbfrequency", { DARWIN_CTL_HW, DARWIN_HW_TB_FREQ },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.cpufrequency", { DARWIN_CTL_HW, DARWIN_HW_CPUFREQUENCY },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.cpufrequency", { DARWIN_CTL_HW, DARWIN_HW_CPU_FREQ },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_MASKED |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.cpufrequency_min", { DARWIN_CTL_HW, DARWIN_HW_CPUFREQUENCY_MIN },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.cpufrequency_max", { DARWIN_CTL_HW, DARWIN_HW_CPUFREQUENCY_MAX },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "Q" },
	{ "hw.packages", { DARWIN_CTL_HW, DARWIN_HW_PACKAGES },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.nperflevels", { DARWIN_CTL_HW, DARWIN_HW_NPERFLEVELS },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.physicalcpu",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_PHYSICALCPU },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.physicalcpu_max",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_PHYSICALCPU_MAX },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.logicalcpu",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_LOGICALCPU },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.logicalcpu_max",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_LOGICALCPU_MAX },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.l1icachesize",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_L1ICACHESIZE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.l1dcachesize",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_L1DCACHESIZE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.l2cachesize",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_L2CACHESIZE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.cpusperl2",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_CPUSPERL2 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.l3cachesize",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_L3CACHESIZE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.cpusperl3",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_CPUSPERL3 },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.perflevel0.name",
	  { DARWIN_CTL_HW, DARWIN_HW_PERFLEVEL0, DARWIN_HW_PERFLEVEL_NAME },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN |
	  DARWIN_CTLFLAG_LOCKED, "A" },
	{ "kern.tcsm_available", { DARWIN_CTL_KERN, DARWIN_KERN_TCSM_AVAILABLE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "kern.willshutdown", { DARWIN_CTL_KERN, DARWIN_KERN_WILLSHUTDOWN },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "I" },
	{ "hw.memsize", { 6, 24 },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "Q" },
	{ "hw.osenvironment", { 6, DARWIN_HW_OSENVIRONMENT },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_KERN, "A" },
	{ "hw.mempath", { 6, DARWIN_HW_MEMPATH },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RW, "A" },
	{ "vfs.generic.vfsidlist", { DARWIN_CTL_VFS, DARWIN_VFS_GENERIC, DARWIN_VFS_VFSIDLIST },
	  DARWIN_CTLTYPE_STRUCT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2 | DARWIN_CTLFLAG_PERMANENT, "S,fsid" },
	{ "vfs.generic.ctlbyfsid", { DARWIN_CTL_VFS, DARWIN_VFS_GENERIC, DARWIN_VFS_CTLBYFSID },
	  DARWIN_CTLTYPE_NODE | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_ANYBODY | DARWIN_CTLFLAG_OID2, "N" },
	{ "vfs.generic.apfs.rosp", { DARWIN_CTL_VFS, DARWIN_VFS_GENERIC, DARWIN_VFS_APFS, DARWIN_VFS_APFS_ROSP },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_ANYBODY | DARWIN_CTLFLAG_OID2, "I" },
	{ "security.mac.sandbox.root_translation_enabled",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_SANDBOX,
	    DARWIN_ROOT_TRANSLATION_ENABLED },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_ANYBODY |
	  DARWIN_CTLFLAG_MASKED | DARWIN_CTLFLAG_OID2, "I" },
	{ "security.mac.sandbox.sentinel",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_SANDBOX,
	    DARWIN_SANDBOX_SENTINEL },
	  DARWIN_CTLTYPE_STRING | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED, "A" },
	{ "security.mac.amfi.allow_only_platform_code",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_ALLOW_ONLY_PLATFORM_CODE },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RW | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "I" },
	{ "security.mac.amfi.developer_mode_status",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_DEVELOPER_MODE_STATUS },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "Q" },
	{ "security.mac.amfi.developer_mode_resolved",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_DEVELOPER_MODE_RESOLVED },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "Q" },
	{ "security.mac.amfi.restricted_execution_mode_status",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_RESTRICTED_EXECUTION_MODE_STATUS },
	  DARWIN_CTLTYPE_QUAD | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "Q" },
	{ "security.mac.amfi.qa_root_certs_allowed",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_QA_ROOT_CERTS_ALLOWED },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "I" },
	{ "security.mac.amfi.unsigned_code_policy",
	  { DARWIN_CTL_SECURITY, DARWIN_SECURITY_MAC, DARWIN_MAC_AMFI,
	    DARWIN_AMFI_UNSIGNED_CODE_POLICY },
	  DARWIN_CTLTYPE_INT | DARWIN_CTLFLAG_RD | DARWIN_CTLFLAG_LOCKED |
	  DARWIN_CTLFLAG_OID2, "I" },
};

static size_t macho_oid_length(const struct macho_named_oid *oid)
{
	if (oid->mib[3])
		return 4;
	return oid->mib[2] ? 3 : 2;
}

static const struct macho_named_oid *macho_find_mib(const int *mib, unsigned int count)
{
	for (size_t i = 0; i < ARRAY_SIZE(macho_named_oids); i++) {
		const struct macho_named_oid *oid = &macho_named_oids[i];

		if (count == macho_oid_length(oid) && !memcmp(mib, oid->mib, count * sizeof(*mib)))
			return oid;
	}
	return NULL;
}

struct macho_sysctl_output {
	void __user *buffer;
	size_t capacity;
	size_t written;
};

/* SYSCTL_OUT emits each segment whole and reports the prior length on ENOMEM. */
static int macho_sysctl_emit(struct macho_sysctl_output *out, const void *data, size_t length)
{
	if (out->buffer) {
		if (out->capacity - out->written < length)
			return -ENOMEM;
		if (copy_to_user(out->buffer + out->written, data, length))
			return -EFAULT;
	}
	out->written += length;
	return 0;
}

static int macho_sysctl_oidfmt(const struct macho_named_oid *oid, unsigned int count,
			      struct macho_sysctl_output *out)
{
	u32 kind = oid->kind;
	int error;

	if (count == 2)
		kind |= DARWIN_CTLFLAG_LOCKED | DARWIN_CTLFLAG_OID2 | DARWIN_CTLFLAG_PERMANENT;
	error = macho_sysctl_emit(out, &kind, sizeof(kind));
	if (error)
		return error;
	return macho_sysctl_emit(out, oid->format, strlen(oid->format) + 1);
}

static int macho_sysctl_name(const int *mib, unsigned int count, struct macho_sysctl_output *out)
{
	static const char * const roots[] = {
		[DARWIN_CTL_SYSCTL] = "sysctl",
		[DARWIN_CTL_KERN] = "kern",
		[DARWIN_CTL_VM] = "vm",
		[DARWIN_CTL_VFS] = "vfs",
		[4] = "net",
		[DARWIN_CTL_HW] = "hw",
		[DARWIN_CTL_MACHDEP] = "machdep",
	};
	const struct macho_named_oid *oid = count >= 2 ? macho_find_mib(mib, 2) : NULL;
	const struct macho_named_oid *full = count >= 3 ? macho_find_mib(mib, count) : NULL;
	const char *next_component = full ? full->name : NULL;
	int error;

	for (unsigned int i = 0; i < count; i++) {
		/* XNU uses a ten-byte buffer for unrecognized numeric components. */
		char number[10];
		const char *component = NULL;
		size_t length;

		if (!i && (unsigned int)mib[i] < ARRAY_SIZE(roots))
			component = roots[mib[i]];
		else if (!i && mib[i] == DARWIN_CTL_SECURITY)
			component = "security";
		else if (i == 1 && mib[0] == DARWIN_CTL_SECURITY &&
			 mib[1] == DARWIN_SECURITY_MAC)
			component = "mac";
		else if (i == 1 && oid)
			component = strchr(oid->name, '.') + 1;

		/* Text aliases that map to legacy numeric compat leaves. */
		if (i == 1 && mib[0] == 6 && mib[1] == 7)
			component = "pagesize_compat";
		else if (i == 1 && mib[0] == 6 && mib[1] == DARWIN_HW_CPU_FREQ)
			component = "cpufrequency_compat";
		else if (i == 1 && mib[0] == 6 && mib[1] == DARWIN_HW_TB_FREQ)
			component = "tbfrequency_compat";
		if (!component) {
			snprintf(number, sizeof(number), "%d", mib[i]);
			component = number;
		}
		if (next_component) {
			const char *end = strchrnul(next_component, '.');

			component = next_component;
			length = end - component;
			next_component = *end ? end + 1 : NULL;
		} else {
			length = strlen(component);
		}
		if (i) {
			error = macho_sysctl_emit(out, ".", 1);
			if (error)
				return error;
		}
		error = macho_sysctl_emit(out, component, length);
		if (error)
			return error;
	}
	return macho_sysctl_emit(out, "", 1);
}

static long macho_sysctl_metadata(const int *mib, unsigned int count, void __user *old,
				size_t __user *oldlen, const void __user *new, size_t newlen)
{
	struct macho_sysctl_output out = { .buffer = old };
	int error;

	if (new)
		return -EPERM;
	if (old && oldlen && get_user(out.capacity, oldlen))
		return -EFAULT;
	if (mib[1] == DARWIN_SYSCTL_NAME) {
		error = macho_sysctl_check_numbered("sysctl.name", mib + 2, count - 2,
						  newlen != 0);
		if (error)
			return error;
		error = macho_sysctl_name(mib + 2, count - 2, &out);
	} else {
		const struct macho_named_oid *oid;

		if (count < 4 || count > 6)
			return -ENOENT;
		oid = macho_find_mib(mib + 2, count - 2);
		if (!oid)
			return -ENOENT;
		error = macho_sysctl_check_numbered("sysctl.oidfmt", mib + 2, count - 2,
						  newlen != 0);
		if (error)
			return error;
		error = macho_sysctl_oidfmt(oid, count - 2, &out);
	}

	if ((!error || error == -ENOMEM) && oldlen && put_user(out.written, oldlen))
		return -EFAULT;
	return error;
}

static const struct macho_named_oid *macho_find_oid(const char __user *name, size_t len,
						    bool log_unknown)
{
	const struct macho_named_oid *oid = ERR_PTR(-ENOENT);
	char stack_key[128];
	char *heap_key = NULL;
	char *key;

	if (!len || len >= DARWIN_SYSCTL_NAME_MAX)
		return ERR_PTR(len ? -ENAMETOOLONG : -EINVAL);
	if (likely(len < sizeof(stack_key))) {
		if (copy_from_user(stack_key, name, len))
			return ERR_PTR(-EFAULT);
		stack_key[len] = 0;
		key = stack_key;
	} else {
		heap_key = memdup_user_nul(name, len);
		if (IS_ERR(heap_key))
			return ERR_CAST(heap_key);
		key = heap_key;
	}
	len = strnlen(key, len);
	if (len && key[len - 1] == '.')
		key[len - 1] = 0;
	for (size_t i = 0; i < ARRAY_SIZE(macho_named_oids); i++) {
		if (key[0] == macho_named_oids[i].name[0] &&
		    !strcmp(key, macho_named_oids[i].name)) {
			oid = &macho_named_oids[i];
			break;
		}
	}
	if (log_unknown && IS_ERR(oid) && *key)
		pr_debug_ratelimited("name2oid-fail: name=%.63s len=%zu comm=%s\n",
				     key, len, current->comm);
	kfree(heap_key);
	return oid;
}

struct macho_vfsconf {
	u32 reserved1;
	char name[16];
	s32 typenum;
	s32 refcount;
	s32 flags;
	u32 reserved2;
	u32 reserved3;
};

static_assert(sizeof(struct macho_vfsconf) == 40);

static long macho_sysctl_vfs(const int mib[4], unsigned int count,
			    void __user *old, size_t __user *oldlen,
			    const void __user *new, size_t newlen)
{
	struct macho_vfsconf conf = {};
	int max_type, error;

	if (mib[2] == DARWIN_VFS_VFSIDLIST) {
		if (count != 3)
			return -ENOTDIR;
		error = macho_sandbox_check_sysctl("vfs.generic.vfsidlist",
						   new != NULL && newlen != 0);
		if (error)
			return error;
		if (new && newlen)
			return -EPERM;
		return macho_vfsidlist(old, oldlen);
	}
	if (mib[2] == DARWIN_VFS_CTLBYFSID) {
		if (count != 4)
			return -ENOTDIR;
		error = macho_sandbox_check_sysctl("vfs.generic.ctlbyfsid",
						   mib[3] == 0x00010002);
		if (error)
			return error;
		return macho_vfs_ctlbyfsid(mib[3], old, oldlen, new, newlen);
	}
	if (mib[2] == DARWIN_VFS_APFS) {
		int rosp;

		if (count != 4 || mib[3] != DARWIN_VFS_APFS_ROSP)
			return -ENOENT;
		error = macho_sandbox_check_sysctl("vfs.generic.apfs.rosp",
						   new != NULL && newlen != 0);
		if (error)
			return error;
		if (new)
			return -EPERM;
		rosp = macho_boot_rosp_active() ? 1 : 0;
		return macho_sysctl_read(&rosp, sizeof(rosp), old, oldlen);
	}
	if (mib[2] == DARWIN_VFS_MAXTYPENUM) {
		if (count != 3)
			return -ENOTDIR;
		error = macho_sandbox_check_sysctl("vfs.generic.maxtypenum",
						   new != NULL);
		if (error)
			return error;
	}
	if (new)
		return -EPERM;
	switch (mib[2]) {
	case DARWIN_VFS_MAXTYPENUM:
		max_type = macho_fs_type_max();
		return macho_sysctl_read(&max_type, sizeof(max_type), old, oldlen);
	case DARWIN_VFS_CONF:
		if (count != 4)
			return -EISDIR;
		conf.typenum = mib[3];
		conf.refcount = macho_fs_type_conf(conf.typenum, conf.name, sizeof(conf.name));
		if (conf.refcount < 0)
			return conf.refcount;
		error = macho_sysctl_check_numbered("vfs.generic.conf", mib + 3, 1,
						  newlen != 0);
		if (error)
			return error;
		return macho_sysctl_read(&conf, sizeof(conf), old, oldlen);
	default:
		return -ENOENT;
	}
}

/* XNU's Intel display-model to Darwin CPUFAMILY mapping, with ISA-matched fallbacks. */
u32 macho_cpu_family(void)
{
	enum {
		PENRYN = 0x78ea4fbcU, NEHALEM = 0x6b5a4cd2U, WESTMERE = 0x573b5eecU,
		SANDYBRIDGE = 0x5490b78cU, IVYBRIDGE = 0x1f65e835U, HASWELL = 0x10b282dcU,
		BROADWELL = 0x582ed09cU, SKYLAKE = 0x37fc219fU, KABYLAKE = 0x0f817246U,
		ICELAKE = 0x38435547U, COMETLAKE = 0x1cf8a03eU,
	};
	static const u32 family[] = {
		[0x17] = PENRYN,
		[0x1a] = NEHALEM, [0x1e] = NEHALEM, [0x1f] = NEHALEM, [0x2e] = NEHALEM,
		[0x25] = WESTMERE, [0x2c] = WESTMERE, [0x2f] = WESTMERE,
		[0x2a] = SANDYBRIDGE, [0x2d] = SANDYBRIDGE,
		[0x3a] = IVYBRIDGE, [0x3e] = IVYBRIDGE,
		[0x3c] = HASWELL, [0x3f] = HASWELL, [0x45] = HASWELL, [0x46] = HASWELL,
		[0x3d] = BROADWELL, [0x47] = BROADWELL,
		[0x4e] = SKYLAKE, [0x55] = SKYLAKE, [0x5e] = SKYLAKE,
		[0x8e] = KABYLAKE, [0x9e] = KABYLAKE,
		[0x7d] = ICELAKE, [0x7e] = ICELAKE, [0x9f] = ICELAKE,
		[0xa5] = COMETLAKE,
	};
	unsigned int model = boot_cpu_data.x86_model;

	if (!macho_cpu_has_avx_state())
		return boot_cpu_has(X86_FEATURE_XMM4_2) ? WESTMERE : PENRYN;
	if (boot_cpu_data.x86_vendor == X86_VENDOR_INTEL && boot_cpu_data.x86 == 6 &&
	    model < ARRAY_SIZE(family) && family[model])
		return family[model];
	if (boot_cpu_has(X86_FEATURE_AVX2) && boot_cpu_has(X86_FEATURE_FMA) &&
	    boot_cpu_has(X86_FEATURE_BMI1) && boot_cpu_has(X86_FEATURE_BMI2))
		return HASWELL;
	return SANDYBRIDGE;
}

static long macho_sysctl_cpu_grade(void __user *old, size_t __user *oldlen,
				  const void __user *new, size_t newlen)
{
	u32 arch[2] = {};
	int grade;

	if (new) {
		if (newlen < sizeof(arch))
			return -EINVAL;
		if (copy_from_user(arch, new, sizeof(arch)))
			return -EFAULT;
	}
	grade = macho_cpu_grade(arch[0], arch[1]);
	return macho_sysctl_read(&grade, sizeof(grade), old, oldlen);
}

static long macho_sysctl_hw_cpu(int oid, void __user *old, size_t __user *oldlen,
			       const void __user *new)
{
	struct macho_host_basic_info info = {};
	u32 value;

	if (new)
		return -EPERM;
	if (oid == DARWIN_HW_CPUFAMILY) {
		value = macho_cpu_family();
	} else if (oid == DARWIN_HW_CPU64BIT_CAPABLE || oid == DARWIN_HW_OPTIONAL_X86_64) {
		value = boot_cpu_has(X86_FEATURE_LM);
	} else if (oid == DARWIN_HW_BYTEORDER) {
		value = 1234; /* Darwin LITTLE_ENDIAN */
	} else {
		macho_host_basic_info(&info);
		switch (oid) {
		case DARWIN_HW_NCPU:
			value = info.max_cpus;
			break;
		case DARWIN_HW_ACTIVECPU:
			value = info.avail_cpus;
			break;
		case DARWIN_HW_CPUTYPE:
			value = info.cpu_type;
			break;
		case DARWIN_HW_CPUSUBTYPE:
			value = info.cpu_subtype;
			break;
		case DARWIN_HW_PHYSICALCPU:
			value = info.physical_cpu;
			break;
		case DARWIN_HW_PHYSICALCPU_MAX:
			value = info.physical_cpu_max;
			break;
		case DARWIN_HW_LOGICALCPU:
			value = info.logical_cpu;
			break;
		case DARWIN_HW_LOGICALCPU_MAX:
			value = info.logical_cpu_max;
			break;
		default:
			return -ENOENT;
		}
	}
	return macho_sysctl_read(&value, sizeof(value), old, oldlen);
}

static long macho_sysctl_hw_optional(int oid, void __user *old, size_t __user *oldlen,
				    const void __user *new)
{
	int mib[] = { DARWIN_CTL_HW, DARWIN_HW_OPTIONAL, oid };
	u32 value = 0;

	if (!macho_find_mib(mib, ARRAY_SIZE(mib)))
		return -ENOENT;
	if (new)
		return -EPERM;
	if (oid > 0 && oid <= NCAPINTS * 32) {
		int feature = array_index_nospec(oid - 1, NCAPINTS * 32);

		value = boot_cpu_has(feature);
		if (feature == X86_FEATURE_AVX || feature == X86_FEATURE_AVX2 ||
		    feature == X86_FEATURE_FMA || feature == X86_FEATURE_F16C)
			value &= macho_cpu_has_avx_state();
	} else if (macho_cpu_has_avx512_state()) {
		switch (oid) {
		case DARWIN_HW_OPTIONAL_AVX512F:
			value = boot_cpu_has(X86_FEATURE_AVX512F);
			break;
		case DARWIN_HW_OPTIONAL_AVX512CD:
			value = boot_cpu_has(X86_FEATURE_AVX512CD);
			break;
		case DARWIN_HW_OPTIONAL_AVX512DQ:
			value = boot_cpu_has(X86_FEATURE_AVX512DQ);
			break;
		case DARWIN_HW_OPTIONAL_AVX512BW:
			value = boot_cpu_has(X86_FEATURE_AVX512BW);
			break;
		case DARWIN_HW_OPTIONAL_AVX512VL:
			value = boot_cpu_has(X86_FEATURE_AVX512VL);
			break;
		case DARWIN_HW_OPTIONAL_AVX512IFMA:
			value = boot_cpu_has(X86_FEATURE_AVX512IFMA);
			break;
		case DARWIN_HW_OPTIONAL_AVX512VBMI:
			value = boot_cpu_has(X86_FEATURE_AVX512VBMI);
			break;
		default:
			break;
		}
	}
	return macho_sysctl_read(&value, sizeof(value), old, oldlen);
}

static u64 macho_cpu_frequency_hz(void)
{
	unsigned int khz = tsc_khz ?: cpu_khz;

	return (u64)(khz ?: 2400000U) * 1000ULL;
}

static long macho_sysctl_hw_perflevel0(int oid, void __user *old, size_t __user *oldlen,
				       const void __user *new)
{
	struct macho_host_basic_info info = {};
	u32 value;

	if (new)
		return -EPERM;
	if (oid == DARWIN_HW_PERFLEVEL_NAME)
		return macho_sysctl_read("Performance", sizeof("Performance"), old, oldlen);

	macho_host_basic_info(&info);
	switch (oid) {
	case DARWIN_HW_PERFLEVEL_PHYSICALCPU:
		value = info.physical_cpu;
		break;
	case DARWIN_HW_PERFLEVEL_PHYSICALCPU_MAX:
		value = info.physical_cpu_max;
		break;
	case DARWIN_HW_PERFLEVEL_LOGICALCPU:
	case DARWIN_HW_PERFLEVEL_CPUSPERL2:
	case DARWIN_HW_PERFLEVEL_CPUSPERL3:
		value = info.logical_cpu;
		break;
	case DARWIN_HW_PERFLEVEL_LOGICALCPU_MAX:
		value = info.logical_cpu_max;
		break;
	case DARWIN_HW_PERFLEVEL_L1ICACHESIZE:
	case DARWIN_HW_PERFLEVEL_L1DCACHESIZE:
		value = 32768;
		break;
	case DARWIN_HW_PERFLEVEL_L2CACHESIZE:
		value = boot_cpu_data.x86_cache_size >= 256 &&
			boot_cpu_data.x86_cache_size <= 2048 ?
			(u32)boot_cpu_data.x86_cache_size * 1024U : 262144U;
		break;
	case DARWIN_HW_PERFLEVEL_L3CACHESIZE:
		value = boot_cpu_data.x86_cache_size > 2048 &&
			boot_cpu_data.x86_cache_size <= (U32_MAX / 1024U) ?
			(u32)boot_cpu_data.x86_cache_size * 1024U : 8388608U;
		break;
	default:
		return -ENOENT;
	}
	return macho_sysctl_read(&value, sizeof(value), old, oldlen);
}

struct macho_loadavg {
	u32 ldavg[3];
	u32 reserved;
	s64 fscale;
};

static_assert(sizeof(struct macho_loadavg) == 24);
static_assert(offsetof(struct macho_loadavg, fscale) == 16);

struct macho_xsw_usage {
	u64 xsu_total;
	u64 xsu_avail;
	u64 xsu_used;
	u32 xsu_pagesize;
	u32 xsu_encrypted;
};

static_assert(sizeof(struct macho_xsw_usage) == 32);

static long macho_sysctl_vm(const int *mib, unsigned int count, void __user *old,
			    size_t __user *oldlen, const void __user *new)
{
	if (count == 3 && mib[1] == DARWIN_VM_COMPRESSOR &&
	    mib[2] == DARWIN_VM_COMPRESSOR_SUB_MODE) {
		u32 mode = 4;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&mode, sizeof(mode), old, oldlen);
	}
	if (count != 2)
		return -ENOENT;

	switch (mib[1]) {
	case DARWIN_VM_LOADAVG: {
		unsigned long loads[3] = {};
		struct macho_loadavg la = { .fscale = FIXED_1 };

		if (new)
			return -EPERM;
		static_assert(FIXED_1 == 2048);
		get_avenrun(loads, 0, 0);
		la.ldavg[0] = (u32)min_t(unsigned long, loads[0], U32_MAX);
		la.ldavg[1] = (u32)min_t(unsigned long, loads[1], U32_MAX);
		la.ldavg[2] = (u32)min_t(unsigned long, loads[2], U32_MAX);
		return macho_sysctl_read(&la, sizeof(la), old, oldlen);
	}
	case DARWIN_VM_SWAPUSAGE: {
		struct sysinfo si = {};
		struct macho_xsw_usage sw = {};

		if (new)
			return -EPERM;
		si_swapinfo(&si);
		sw.xsu_total = (u64)si.totalswap << PAGE_SHIFT;
		sw.xsu_avail = (u64)si.freeswap << PAGE_SHIFT;
		sw.xsu_used = sw.xsu_total >= sw.xsu_avail ?
			      sw.xsu_total - sw.xsu_avail : 0;
		sw.xsu_pagesize = PAGE_SIZE;
		sw.xsu_encrypted = 1;
		return macho_sysctl_read(&sw, sizeof(sw), old, oldlen);
	}
	case DARWIN_VM_SWAPFILEPREFIX: {
		static const char swap_prefix[] = "/private/var/vm/swapfile";

		if (new)
			return -EPERM;
		return macho_sysctl_read(swap_prefix, sizeof(swap_prefix), old, oldlen);
	}
	case DARWIN_VM_COMPRESSOR_MODE: {
		u32 mode = 4;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&mode, sizeof(mode), old, oldlen);
	}
	case DARWIN_VM_PAGE_FREE_COUNT: {
		u32 free_pages = (u32)min_t(unsigned long,
					    global_zone_page_state(NR_FREE_PAGES),
					    U32_MAX);

		if (new)
			return -EPERM;
		return macho_sysctl_read(&free_pages, sizeof(free_pages), old, oldlen);
	}
	case DARWIN_VM_PAGE_PAGEABLE_INTERNAL_COUNT: {
		unsigned long anon = global_node_page_state(NR_ACTIVE_ANON) +
				     global_node_page_state(NR_INACTIVE_ANON);
		u32 internal_pages = (u32)min_t(unsigned long, anon, U32_MAX);

		if (new)
			return -EPERM;
		return macho_sysctl_read(&internal_pages, sizeof(internal_pages),
					 old, oldlen);
	}
	default:
		return -ENOENT;
	}
}

#define DARWIN_ARG_MAX		1048576
#define DARWIN_PROCARGS_MAX_VM	SZ_256K

static long macho_sysctl_procargs2(int target_pid, void __user *old,
				   size_t __user *oldlen,
				   const void __user *new, size_t newlen)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	unsigned long arg_start, arg_end, env_start, env_end;
	size_t capacity = 0, argv_span, vm_span, exec_len, hdr_len, total_len;
	char *path_buf __free(kfree) = NULL;
	char *vm_buf __free(kvfree) = NULL;
	char *out_buf __free(kvfree) = NULL;
	char comm[TASK_COMM_LEN] = {};
	const char *exec_path = NULL;
	struct task_struct *task;
	struct mm_struct *mm;
	struct file *exe;
	int got = 0, error;
	s32 argc = 0;

	error = macho_sysctl_check_numbered("kern.procargs2", &target_pid, 1,
					    newlen != 0);
	if (error)
		return error;
	if (new)
		return -EPERM;
	if (!oldlen || target_pid <= 0)
		return -EINVAL;
	if (old) {
		if (get_user(capacity, oldlen))
			return -EFAULT;
		if (capacity < sizeof(s32))
			return -EINVAL;
	}

	rcu_read_lock();
	task = pid_task(find_pid_ns(target_pid, ns), PIDTYPE_TGID);
	if (!task || (READ_ONCE(task->flags) & PF_KTHREAD)) {
		rcu_read_unlock();
		return -EINVAL;
	}
	{
		const struct cred *tcred = macho_task_cred_rcu(task);
		const struct cred *ccred = current_cred();
		bool permitted = uid_eq(ccred->euid, GLOBAL_ROOT_UID) ||
				 uid_eq(ccred->uid, tcred->uid) ||
				 uid_eq(ccred->euid, tcred->uid) ||
				 uid_eq(ccred->uid, tcred->euid);

		if (!permitted && !capable(CAP_SYS_PTRACE)) {
			rcu_read_unlock();
			return -EINVAL;
		}
	}
	get_task_struct(task);
	rcu_read_unlock();

	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return -EINVAL;
	}

	path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!path_buf) {
		mmput(mm);
		put_task_struct(task);
		return -ENOMEM;
	}

	exe = get_mm_exe_file(mm);
	if (exe) {
		char *p = d_path(&exe->f_path, path_buf, PATH_MAX);

		if (IS_ERR(p))
			p = dentry_path_raw(exe->f_path.dentry, path_buf, PATH_MAX);
		if (!IS_ERR(p))
			exec_path = p;
		fput(exe);
	}
	if (!exec_path) {
		get_task_comm(comm, task);
		exec_path = comm;
	}

	spin_lock(&mm->arg_lock);
	arg_start = mm->arg_start;
	arg_end = mm->arg_end;
	env_start = mm->env_start;
	env_end = mm->env_end;
	spin_unlock(&mm->arg_lock);
	mmput(mm);

	argv_span = arg_end > arg_start ?
		    min_t(unsigned long, arg_end - arg_start, DARWIN_PROCARGS_MAX_VM) : 0;
	if (env_end > arg_end && env_start >= arg_end &&
	    env_end - arg_start <= DARWIN_PROCARGS_MAX_VM)
		vm_span = env_end - arg_start;
	else
		vm_span = argv_span;

	if (vm_span > 0) {
		vm_buf = kvzalloc(vm_span + 1, GFP_KERNEL_ACCOUNT);
		if (!vm_buf) {
			put_task_struct(task);
			return -ENOMEM;
		}
		got = access_process_vm(task, arg_start, vm_buf, vm_span, 0);
	}
	put_task_struct(task);

	exec_len = strlen(exec_path);
	hdr_len = ALIGN(sizeof(s32) + exec_len + 1, sizeof(u32));

	if (got > 0) {
		size_t arg_bytes = min_t(size_t, (size_t)got, argv_span);
		size_t pos = 0;

		vm_buf[got - 1] = '\0';
		if (arg_bytes > 0)
			vm_buf[arg_bytes - 1] = '\0';
		while (pos < arg_bytes) {
			size_t slen = strnlen(vm_buf + pos, arg_bytes - pos);

			argc++;
			pos += slen + 1;
		}
		if (argc <= 0)
			argc = 1;
		total_len = hdr_len + (size_t)got + 1;
	} else {
		argc = 1;
		total_len = hdr_len + exec_len + 2;
	}

	if (!old) {
		size_t est = ALIGN(total_len + 64, sizeof(u32));

		return put_user(est, oldlen) ? -EFAULT : 0;
	}

	out_buf = kvzalloc(total_len, GFP_KERNEL_ACCOUNT);
	if (!out_buf)
		return -ENOMEM;
	memcpy(out_buf, &argc, sizeof(argc));
	memcpy(out_buf + sizeof(argc), exec_path, exec_len + 1);
	if (got > 0)
		memcpy(out_buf + hdr_len, vm_buf, (size_t)got);
	else
		memcpy(out_buf + hdr_len, exec_path, exec_len + 1);

	total_len = min(capacity, total_len);
	if (copy_to_user(old, out_buf, total_len))
		return -EFAULT;
	return put_user(total_len, oldlen) ? -EFAULT : 0;
}

/* The Darwin feature list is CPUID leaf 1, with the public XNU spelling
 * and ordering. Use the same usable capabilities as hw.optional.*.
 */
static long macho_sysctl_cpu_features(void __user *old, size_t __user *oldlen)
{
	static const struct {
		u16 bit;
		char name[10];
	} features[] = {
#define CPU_NAME(f, n) { X86_FEATURE_##f, n }
#define CPU_FLAG(f) CPU_NAME(f, #f)
		CPU_FLAG(FPU), CPU_FLAG(VME), CPU_FLAG(DE), CPU_FLAG(PSE),
		CPU_FLAG(TSC), CPU_FLAG(MSR), CPU_FLAG(PAE), CPU_FLAG(MCE),
		CPU_FLAG(CX8), CPU_FLAG(APIC), CPU_FLAG(SEP), CPU_FLAG(MTRR),
		CPU_FLAG(PGE), CPU_FLAG(MCA), CPU_FLAG(CMOV), CPU_FLAG(PAT),
		CPU_FLAG(PSE36), CPU_NAME(PN, "PSN"), CPU_NAME(CLFLUSH, "CLFSH"),
		CPU_FLAG(DS), CPU_FLAG(ACPI), CPU_FLAG(MMX), CPU_FLAG(FXSR),
		CPU_NAME(XMM, "SSE"), CPU_NAME(XMM2, "SSE2"), CPU_NAME(SELFSNOOP, "SS"),
		CPU_NAME(HT, "HTT"), CPU_NAME(ACC, "TM"), CPU_FLAG(PBE),
		CPU_NAME(XMM3, "SSE3"), CPU_FLAG(PCLMULQDQ), CPU_FLAG(DTES64),
		CPU_NAME(MWAIT, "MON"), CPU_FLAG(DSCPL), CPU_FLAG(VMX), CPU_FLAG(SMX),
		CPU_FLAG(EST), CPU_FLAG(TM2), CPU_FLAG(SSSE3), CPU_FLAG(CID),
		CPU_FLAG(FMA), CPU_FLAG(CX16), CPU_NAME(XTPR, "TPR"), CPU_FLAG(PDCM),
		CPU_NAME(XMM4_1, "SSE4.1"), CPU_NAME(XMM4_2, "SSE4.2"),
		CPU_NAME(X2APIC, "x2APIC"), CPU_FLAG(MOVBE), CPU_FLAG(POPCNT),
		CPU_FLAG(AES), CPU_NAME(HYPERVISOR, "VMM"), CPU_FLAG(PCID),
		CPU_FLAG(XSAVE), CPU_FLAG(OSXSAVE), CPU_NAME(SDBG, "SEGLIM64"),
		CPU_NAME(TSC_DEADLINE_TIMER, "TSCTMR"), CPU_NAME(AVX, "AVX1.0"),
		CPU_FLAG(RDRAND), CPU_FLAG(F16C),
#undef CPU_FLAG
#undef CPU_NAME
	};
	char names[ARRAY_SIZE(features) * sizeof(features[0].name)];
	size_t i, len = 0;
	bool avx = macho_cpu_has_avx_state();

	for (i = 0; i < ARRAY_SIZE(features); i++) {
		u16 bit = features[i].bit;
		size_t n;

		if (!boot_cpu_has(bit))
			continue;
		if (!avx && (bit == X86_FEATURE_AVX || bit == X86_FEATURE_FMA ||
			     bit == X86_FEATURE_F16C))
			continue;
		if (len)
			names[len++] = ' ';
		n = strlen(features[i].name);
		memcpy(names + len, features[i].name, n);
		len += n;
	}
	names[len++] = 0;
	return macho_sysctl_read(names, len, old, oldlen);
}

static u32 macho_package_cores __ro_after_init;
static u32 macho_package_threads __ro_after_init;

/*
 * XNU caches the boot package's hardware counts independently of CPU
 * scheduling. Linux topology_num_*_per_package() includes empty hotplug
 * slots, so count present APIC IDs in order, grouping SMT siblings.
 */
static int __init macho_cpu_package_init(void)
{
	unsigned int pkg_shift = topology_get_domain_shift(TOPO_PKG_DOMAIN);
	unsigned int core_shift = topology_get_domain_shift(TOPO_CORE_DOMAIN);
	unsigned int package = cpuid_to_apicid[0] >> pkg_shift;
	unsigned int apicid, prev_core = UINT_MAX;

	for_each_set_bit(apicid, phys_cpu_present_map, MAX_LOCAL_APIC) {
		if ((apicid >> pkg_shift) != package)
			continue;
		macho_package_threads++;
		if ((apicid >> core_shift) != prev_core) {
			prev_core = apicid >> core_shift;
			macho_package_cores++;
		}
	}
	if (!macho_package_threads)
		macho_package_cores = macho_package_threads = 1;
	return 0;
}
subsys_initcall(macho_cpu_package_init);

static long macho_sysctl_machdep_cpu(int oid, void __user *old, size_t __user *oldlen,
				    const void __user *new)
{
	const char *text;

	if (new)
		return -EPERM;
	switch (oid) {
	case DARWIN_MACHDEP_CPU_SIGNATURE: {
		u32 signature = cpuid_eax(1);

		return macho_sysctl_read(&signature, sizeof(signature), old, oldlen);
	}
	case DARWIN_MACHDEP_CPU_VENDOR:
		text = boot_cpu_data.x86_vendor_id;
		break;
	case DARWIN_MACHDEP_CPU_BRAND_STRING:
		text = boot_cpu_data.x86_model_id;
		break;
	case DARWIN_MACHDEP_CPU_FEATURES:
		return macho_sysctl_cpu_features(old, oldlen);
	case DARWIN_MACHDEP_CPU_CORE_COUNT:
		return macho_sysctl_read(&macho_package_cores, sizeof(macho_package_cores),
					 old, oldlen);
	case DARWIN_MACHDEP_CPU_THREAD_COUNT:
		return macho_sysctl_read(&macho_package_threads, sizeof(macho_package_threads),
					 old, oldlen);
	default:
		return -ENOENT;
	}
	return macho_sysctl_read(text, strlen(text) + 1, old, oldlen);
}

static long macho_sysctl_value(const int *mib, unsigned int count, void __user *old,
			       size_t __user *oldlen, const void __user *new, size_t newlen)
{
	const int page_size = PAGE_SIZE;

	if (mib[0] == DARWIN_CTL_VM)
		return macho_sysctl_vm(mib, count, old, oldlen, new);
	if (mib[0] == DARWIN_CTL_HW) {
		if (count == 3 && mib[1] == DARWIN_HW_OPTIONAL)
			return macho_sysctl_hw_optional(mib[2], old, oldlen, new);
		if (count == 3 && mib[1] == DARWIN_HW_PERFLEVEL0)
			return macho_sysctl_hw_perflevel0(mib[2], old, oldlen, new);
		if (count == 2 &&
		    (mib[1] == DARWIN_HW_NCPU || mib[1] == DARWIN_HW_BYTEORDER ||
		     mib[1] == DARWIN_HW_ACTIVECPU || mib[1] == DARWIN_HW_OPTIONAL_X86_64 ||
		     (mib[1] >= DARWIN_HW_CPUTYPE && mib[1] <= DARWIN_HW_LOGICALCPU_MAX)))
			return macho_sysctl_hw_cpu(mib[1], old, oldlen, new);
		if (count == 2 && mib[1] == DARWIN_HW_TBFREQUENCY) {
			if (new)
				return -EPERM;
			return macho_sysctl_read_quad_compat(1000000000ULL, old, oldlen);
		}
		if (count == 2 && mib[1] == DARWIN_HW_TB_FREQ) {
			u32 tb_hz = 1000000000U;

			if (new)
				return -EPERM;
			return macho_sysctl_read(&tb_hz, sizeof(tb_hz), old, oldlen);
		}
		if (count == 2 &&
		    (mib[1] == DARWIN_HW_CPUFREQUENCY ||
		     mib[1] == DARWIN_HW_CPUFREQUENCY_MIN ||
		     mib[1] == DARWIN_HW_CPUFREQUENCY_MAX)) {
			if (new)
				return -EPERM;
			return macho_sysctl_read_quad_compat(macho_cpu_frequency_hz(),
							     old, oldlen);
		}
		if (count == 2 && mib[1] == DARWIN_HW_CPU_FREQ) {
			u32 cpu_hz = (u32)min_t(u64, macho_cpu_frequency_hz(), U32_MAX);

			if (new)
				return -EPERM;
			return macho_sysctl_read(&cpu_hz, sizeof(cpu_hz), old, oldlen);
		}
		if (count == 2 &&
		    (mib[1] == DARWIN_HW_PACKAGES || mib[1] == DARWIN_HW_NPERFLEVELS)) {
			u32 one = 1;

			if (new)
				return -EPERM;
			return macho_sysctl_read(&one, sizeof(one), old, oldlen);
		}
	}
	if (mib[0] == DARWIN_CTL_MACHDEP) {
		if (count == 3 && mib[1] == DARWIN_MACHDEP_CPU)
			return macho_sysctl_machdep_cpu(mib[2], old, oldlen, new);
		if (count == 2 && mib[1] == DARWIN_MACHDEP_CPU_SIGNATURE)
			return macho_sysctl_machdep_cpu(mib[1], old, oldlen, new);
	}
	if (count == 2 && mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_GRADE_CPUTYPE)
		return macho_sysctl_cpu_grade(old, oldlen, new, newlen);

	if (count == 4 && mib[0] == DARWIN_CTL_SECURITY && mib[1] == DARWIN_SECURITY_MAC &&
	    mib[2] == DARWIN_MAC_SANDBOX) {
		switch (mib[3]) {
		case DARWIN_ROOT_TRANSLATION_ENABLED: {
			int enabled = macho_sandbox_root_translation_enabled();

			if (new)
				return -EPERM;
			return macho_sysctl_read(&enabled, sizeof(enabled), old, oldlen);
		}
		case DARWIN_SANDBOX_SENTINEL: {
			static u32 boot_tag;
			char suffix[sizeof(".sb-00000000")];

			if (new)
				return -EPERM;
			/*
			 * _amkrtemp uses this public tag to name temporary files.
			 * It is independent of Recovery's Data root translation;
			 * file access is decided independently by the VFS.
			 */
			get_random_once(&boot_tag, sizeof(boot_tag));
			snprintf(suffix, sizeof(suffix), ".sb-%08x", boot_tag);
			return macho_sysctl_read(suffix, sizeof(suffix), old, oldlen);
		}
		}
	}

	if (count == 4 && mib[0] == DARWIN_CTL_SECURITY && mib[1] == DARWIN_SECURITY_MAC &&
	    mib[2] == DARWIN_MAC_AMFI)
		return macho_amfi_sysctl(mib[3], old, oldlen, new, newlen);

	if (mib[0] == DARWIN_CTL_KERN &&
	    mib[1] >= DARWIN_KERN_RELEASE_TYPE && mib[1] <= DARWIN_KERN_VARIANT_STATUS) {
		int ret;

		/* launchd publishes these values after reading the system volume. */
		guard(mutex)(&macho_osversion_lock);
		if (new && task_tgid_nr(current) != 1)
			return -EPERM;
		if (mib[1] == DARWIN_KERN_VARIANT_STATUS) {
			u64 value;

			if (new && macho_variant_status)
				return -EPERM;
			if (new && newlen != sizeof(value))
				return -EINVAL;
			if (new && copy_from_user(&value, new, sizeof(value)))
				return -EFAULT;
			ret = macho_sysctl_read(&macho_variant_status, sizeof(value), old, oldlen);
			if (!ret && new)
				macho_variant_status = value;
		} else {
			char *version = macho_boot_versions[mib[1] - DARWIN_KERN_RELEASE_TYPE];
			char value[sizeof(macho_boot_versions[0])] = {};

			if (new && *version)
				return -EPERM;
			if (new && newlen > sizeof(value))
				return -EINVAL;
			if (new && copy_from_user(value, new, newlen))
				return -EFAULT;
			if (value[sizeof(value) - 1])
				return -EINVAL;
			ret = macho_sysctl_read(version, strlen(version) + 1, old, oldlen);
			if (!ret && new)
				memcpy(version, value, sizeof(value));
		}
		return ret;
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_ARGMAX) {
		s32 argmax = DARWIN_ARG_MAX;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&argmax, sizeof(argmax), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PROCARGS2)
		return -EINVAL;
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_HOSTID)
		return macho_sysctl_hostid(old, oldlen, new, newlen);
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 66) {
		u32 safe_boot = 0;	/* kern.safeboot: never in safe boot */

		return macho_sysctl_read(&safe_boot, sizeof(safe_boot), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 29) {
		u32 max_files = 10240;	/* kern.maxfilesperproc */

		return macho_sysctl_read(&max_files, sizeof(max_files), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTUUID) {
		char boot_uuid[40];

		macho_io_get_boot_uuid(boot_uuid);
		return macho_sysctl_read(boot_uuid, strlen(boot_uuid) + 1, old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_DYLD_FLAGS) {
		u32 dyld_flags = 0;

		return macho_sysctl_read(&dyld_flags, sizeof(dyld_flags), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_INITPROC_SPAWNED) {
		u32 spawned = 1;

		return macho_sysctl_read(&spawned, sizeof(spawned), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_MINIMALBOOT) {
		u32 minimal = 0;

		return macho_sysctl_read(&minimal, sizeof(minimal), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_SERVERPERFMODE) {
		u32 perfmode = 0;

		return macho_sysctl_read(&perfmode, sizeof(perfmode), old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_EPHEMERAL_STORAGE) {
		u32 ephemeral = 0;

		return macho_sysctl_read(&ephemeral, sizeof(ephemeral), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_SECURITY && mib[1] == DARWIN_SECURITY_LOCKDOWN_MODE_STATE) {
		u32 lockdown = 0;

		return macho_sysctl_read(&lockdown, sizeof(lockdown), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTOBJECTSPATH) {
		static const char empty_path[] = "";

		return macho_sysctl_read(empty_path, sizeof(empty_path), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTCACHE) {
		static const char bootcache[] = "0";

		return macho_sysctl_read(bootcache, sizeof(bootcache), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PRNG_USER_RESEED) {
		u64 reseed = 0;

		return macho_sysctl_read(&reseed, sizeof(reseed), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_VFS && mib[1] == DARWIN_VFS_ROOT_UNMOUNTED_CLEANLY) {
		u32 clean = 0;

		return macho_sysctl_read(&clean, sizeof(clean), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PRNG_SCHEDULED_RESEED) {
		u64 reseed = 0;

		return macho_sysctl_read(&reseed, sizeof(reseed), old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_USE_KERNELMANAGERD) {
		/* XNU's macOS default selects the user-space extension manager. */
		u32 use = 1;

		return macho_sysctl_read(&use, sizeof(use), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PRNG_SCHEDULED_RESEED_MAX) {
		u64 max_sample = 0;

		return macho_sysctl_read(&max_sample, sizeof(max_sample), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PRNG_ENTROPY_MAX_SAMPLE) {
		u64 max_entropy = 0;

		return macho_sysctl_read(&max_entropy, sizeof(max_entropy), old, oldlen);
	}
	if (mib[0] == 2 && mib[1] == DARWIN_VM_SWAPFILEPREFIX) {
		static const char swap_prefix[] = "/private/var/vm/swapfile";

		return macho_sysctl_read(swap_prefix, sizeof(swap_prefix), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_MEMORYSTATUS_VM_PRESSURE_LEVEL) {
		u32 level = macho_pressure_level();

		if (new)
			return -EPERM;
		return macho_sysctl_read(&level, sizeof(level), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN &&
	    (mib[1] == DARWIN_KERN_TCSM_AVAILABLE ||
	     mib[1] == DARWIN_KERN_WILLSHUTDOWN)) {
		u32 zero = 0;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&zero, sizeof(zero), old, oldlen);
	}
	if (count == 2 && mib[0] == 6 &&
	    (mib[1] == DARWIN_HW_CACHELINESIZE ||
	     mib[1] == DARWIN_HW_L1ICACHESIZE ||
	     mib[1] == DARWIN_HW_L1DCACHESIZE ||
	     mib[1] == DARWIN_HW_L2CACHESIZE ||
	     mib[1] == DARWIN_HW_L3CACHESIZE)) {
		u64 size;

		if (new)
			return -EPERM;
		switch (mib[1]) {
		case DARWIN_HW_CACHELINESIZE:
			size = boot_cpu_data.x86_cache_alignment ?: L1_CACHE_BYTES;
			break;
		case DARWIN_HW_L1ICACHESIZE:
		case DARWIN_HW_L1DCACHESIZE:
			size = 32768;
			break;
		case DARWIN_HW_L2CACHESIZE:
			size = boot_cpu_data.x86_cache_size >= 256 &&
			       boot_cpu_data.x86_cache_size <= 2048 ?
			       (u64)boot_cpu_data.x86_cache_size * 1024 : 262144;
			break;
		default:
			size = boot_cpu_data.x86_cache_size > 2048 ?
			       (u64)boot_cpu_data.x86_cache_size * 1024 : 8388608;
			break;
		}
		return macho_sysctl_read_quad_compat(size, old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_TARGETTYPE) {
		u32 target = 0;

		return macho_sysctl_read(&target, sizeof(target), old, oldlen);
	}
	if (mib[0] == 4 && mib[1] == DARWIN_NET_NECP_DROP_DEST_LEVEL) {
		u32 drop = 0;

		return macho_sysctl_read(&drop, sizeof(drop), old, oldlen);
	}
	if (mib[0] == 4 && (mib[1] == DARWIN_NET_NECP_DROP_ALL_LEVEL ||
			    mib[1] == DARWIN_NET_INET6_SEND_OPMODE)) {
		u32 zero = 0;

		return macho_sysctl_read(&zero, sizeof(zero), old, oldlen);
	}
	if (mib[0] == 4 && (mib[1] == DARWIN_NET_NECP_PASS_LOOPBACK ||
			    mib[1] == DARWIN_NET_NECP_PASS_INTERPOSE ||
			    mib[1] == DARWIN_NET_NECP_ARENA_COUNT)) {
		u32 one = 1;

		return macho_sysctl_read(&one, sizeof(one), old, oldlen);
	}
	if (count == 4 && mib[0] == 4 && mib[1] == 2) {
		u32 val = (mib[2] == 6 && mib[3] == 3) ? 1460 :
			  (mib[2] == 6 && mib[3] == 13) ? 1440 :
			  (mib[2] == 17 && mib[3] == 3) ? 65535 : 0;

		if (!val)
			return -ENOENT;
		return macho_sysctl_read(&val, sizeof(val), old, oldlen);
	}
	if (count == 3 && mib[0] == DARWIN_CTL_KERN && mib[1] == 32 && mib[2] == 1) {
		u32 maxsockbuf = 8388608;

		return macho_sysctl_read(&maxsockbuf, sizeof(maxsockbuf), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN &&
	    (mib[1] == DARWIN_KERN_SKYWALK_DEFAULT_DROP ||
	     mib[1] == DARWIN_KERN_SKYWALK_IP_REASS)) {
		u32 zero = 0;

		return macho_sysctl_read(&zero, sizeof(zero), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_POSIX_SEM_MAX) {
		s64 sem_max = 10000;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&sem_max, sizeof(sem_max), old, oldlen);
	}
	if (count == 3 && mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_SYSV) {
		s64 qval;
		s32 ival;

		if (new)
			return -EPERM;
		switch (mib[2]) {
		case DARWIN_KERN_SYSV_SHMMAX:
			qval = 4 * 1024 * 1024;
			return macho_sysctl_read(&qval, sizeof(qval), old, oldlen);
		case DARWIN_KERN_SYSV_SHMMIN:
			qval = 1;
			return macho_sysctl_read(&qval, sizeof(qval), old, oldlen);
		case DARWIN_KERN_SYSV_SHMMNI:
			qval = 32;
			return macho_sysctl_read(&qval, sizeof(qval), old, oldlen);
		case DARWIN_KERN_SYSV_SHMSEG:
			qval = 8;
			return macho_sysctl_read(&qval, sizeof(qval), old, oldlen);
		case DARWIN_KERN_SYSV_SHMALL:
			qval = 1024;
			return macho_sysctl_read(&qval, sizeof(qval), old, oldlen);
		case DARWIN_KERN_SYSV_SEMMNI:
		case DARWIN_KERN_SYSV_SEMMNS:
		case DARWIN_KERN_SYSV_SEMMNU:
		case DARWIN_KERN_SYSV_SEMMSL:
			ival = 87381;
			return macho_sysctl_read(&ival, sizeof(ival), old, oldlen);
		case DARWIN_KERN_SYSV_SEMUME:
			ival = 10;
			return macho_sysctl_read(&ival, sizeof(ival), old, oldlen);
		default:
			return -ENOENT;
		}
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_PRODUCT) {
		if (new)
			return -EPERM;
		return macho_sysctl_read("Mac", sizeof("Mac"), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_SECURITY && mib[1] == DARWIN_SECURITY_IMG4_IGNITION_BLOB) {
		static const char empty_blob[] = "";

		return macho_sysctl_read(empty_blob, sizeof(empty_blob), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 40) {
		u32 netboot = 0;	/* kern.netboot: not netbooted */

		return macho_sysctl_read(&netboot, sizeof(netboot), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 62) {
		char proc_name[2 * 16] = {};	/* kern.procname: 2*MAXCOMLEN */
		size_t copy = strnlen(current->comm,
				      min(sizeof(current->comm), sizeof(proc_name) - 1));
		long ret;

		memcpy(proc_name, current->comm, copy);
		ret = macho_sysctl_read(proc_name, sizeof(proc_name), old, oldlen);
		if (!ret && new)
			return -EPERM;	/* setting the name is not modelled yet */
		return ret;
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 10) {
		char previous[sizeof(utsname()->nodename)];
		char next[sizeof(previous)] = {};
		long ret;

		if (new) {
			if (!ns_capable(current->nsproxy->uts_ns->user_ns, CAP_SYS_ADMIN))
				return -EPERM;
			if (newlen > sizeof(next))
				return -ENAMETOOLONG;
			if (copy_from_user(next, new, newlen))
				return -EFAULT;
			if (next[sizeof(next) - 1])
				return -ENAMETOOLONG;
		}
		down_read(&uts_sem);
		strscpy(previous, utsname()->nodename);
		up_read(&uts_sem);
		ret = macho_sysctl_read(previous, strlen(previous) + 1, old, oldlen);
		if (!ret && new) {
			down_write(&uts_sem);
			strscpy_pad(utsname()->nodename, next);
			uts_proc_notify(UTS_PROC_HOSTNAME);
			up_write(&uts_sem);
		}
		return ret;
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 1) {
		if (new)
			return -EPERM;
		return macho_sysctl_read("Darwin", sizeof("Darwin"), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 2) {
		const char *release = macho_platform_abi_release();

		if (new)
			return -EPERM;
		return macho_sysctl_read(release, strlen(release) + 1, old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 65) {
		char update[sizeof(macho_osversion)];
		long ret;

		/* The userspace build string starts empty and can be set at boot. */
		if (new) {
			if (!capable(CAP_SYS_ADMIN))
				return -EPERM;
			if (newlen >= sizeof(update))
				return -EINVAL;
			if (copy_from_user(update, new, newlen))
				return -EFAULT;
			update[newlen] = 0;
		}
		mutex_lock(&macho_osversion_lock);
		ret = macho_sysctl_read(macho_osversion, strlen(macho_osversion) + 1, old, oldlen);
		if (!ret && new)
			strscpy(macho_osversion, update);
		mutex_unlock(&macho_osversion_lock);
		return ret;
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 6) {
		int limit = macho_max_processes();

		if (new)
			return -EPERM;
		return macho_sysctl_read(&limit, sizeof(limit), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 4) {
		if (new)
			return -EPERM;
		return macho_sysctl_read(linux_banner, strlen(linux_banner) + 1, old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == 59) {
		struct mm_struct *mm = current->mm;
		struct vm_area_struct *stack;
		unsigned long top = 0;

		if (new)
			return -EPERM;
		mmap_read_lock(mm);
		stack = vma_lookup(mm, mm->start_stack);
		if (stack)
			top = stack->vm_end;
		mmap_read_unlock(mm);
		return top ? macho_sysctl_read(&top, sizeof(top), old, oldlen) : -ENOENT;
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTTIME)
		return macho_sysctl_boottime(old, oldlen, new, newlen);
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTSESSIONUUID)
		return macho_sysctl_bootsessionuuid(old, oldlen, new);
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_HV_VMM_PRESENT) {
		int present = boot_cpu_has(X86_FEATURE_HYPERVISOR);

		if (new)
			return -EPERM;
		return macho_sysctl_read(&present, sizeof(present), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_WQ_MAX_THREADS) {
		int max_threads = 512;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&max_threads, sizeof(max_threads), old, oldlen);
	}
	if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_BOOTARGS) {
		if (new)
			return -EPERM;
		return macho_sysctl_read(macho_darwin_bootargs,
					 strlen(macho_darwin_bootargs) + 1, old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == 1) {
		if (new)
			return -EPERM;
		return macho_sysctl_read("x86_64", sizeof("x86_64"), old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_TARGET) {
		if (new && newlen)
			return -EPERM;
		/* Intel XNU returns an empty target without a bridge-model. */
		return macho_sysctl_read("", sizeof(""), old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_MODEL) {
		const char *model = dmi_get_system_info(DMI_PRODUCT_NAME);

		if (new)
			return -EPERM;
		if (!model || !*model)
			model = init_utsname()->machine;
		return macho_sysctl_read(model, strlen(model) + 1, old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_OSENVIRONMENT) {
		if (new)
			return -EPERM;
		if (!macho_recovery_boot)
			return -EINVAL;
		return macho_sysctl_read("recoveryos", sizeof("recoveryos"), old, oldlen);
	}
	if (mib[0] == 6 && mib[1] == DARWIN_HW_MEMPATH) {
		char *path;

		/* Only init publishes the jetsam plist path. Reading it requires
		 * a private entitlement that the compatibility layer does not grant.
		 */
		if (!new || task_tgid_nr(current) != 1)
			return -EPERM;
		if (newlen > DARWIN_MAXPATHLEN)
			return -EOVERFLOW;
		path = memdup_user_nul(new, newlen);
		if (IS_ERR(path))
			return PTR_ERR(path);
		kfree(xchg(&macho_mempath, path));
		return 0;
	}
	if (mib[0] == 6 && mib[1] == 24) {
		u64 bytes = (u64)totalram_pages() << PAGE_SHIFT;

		if (new)
			return -EPERM;
		return macho_sysctl_read(&bytes, sizeof(bytes), old, oldlen);
	}
	if (mib[0] != 6 || mib[1] != 7)
		return -ENOSYS;
	if (new && newlen)
		return -EPERM;
	return macho_sysctl_read(&page_size, sizeof(page_size), old, oldlen);
}

static long macho_sysctl_named_value(const struct macho_named_oid *oid, bool byname,
				     void __user *old, size_t __user *oldlen,
				     const void __user *new, size_t newlen)
{
	const char *name = oid->name;
	int error;

	if (!byname && oid->mib[0] == DARWIN_CTL_HW) {
		if (oid->mib[1] == 7)
			name = "hw.pagesize_compat";
		else if (oid->mib[1] == DARWIN_HW_CPU_FREQ)
			name = "hw.cpufrequency_compat";
		else if (oid->mib[1] == DARWIN_HW_TB_FREQ)
			name = "hw.tbfrequency_compat";
	}

	error = macho_sandbox_check_sysctl(name, new != NULL);
	if (error)
		return error;

	return macho_sysctl_value(oid->mib, macho_oid_length(oid), old, oldlen, new, newlen);
}

long macho_sysctlbyname(const char __user *name, size_t namelen,
		       void __user *old, size_t __user *oldlen,
		       const void __user *new, size_t newlen)
{
	const struct macho_named_oid *oid = macho_find_oid(name, namelen, false);

	/* XNU only supplies an input pointer to the handler for a nonempty input. */
	if (!newlen)
		new = NULL;
	if (IS_ERR(oid))
		return PTR_ERR(oid);
	if (oid->mib[0] == DARWIN_CTL_VFS && oid->mib[1] == DARWIN_VFS_GENERIC)
		return macho_sysctl_vfs(oid->mib, macho_oid_length(oid), old, oldlen, new, newlen);
	return macho_sysctl_named_value(oid, true, old, oldlen, new, newlen);
}

long macho_sysctl(const int __user *name, unsigned int count,
		  void __user *old, size_t __user *oldlen,
		  const void __user *new, size_t newlen)
{
	const struct macho_named_oid *oid;
	int mib[DARWIN_CTL_MAXNAME] = {};

	if (!newlen)
		new = NULL;
	if (count >= 2 && count <= ARRAY_SIZE(mib)) {
		if (copy_from_user(mib, name, count * sizeof(*mib)))
			return -EFAULT;
		if (mib[0] == DARWIN_CTL_SYSCTL &&
		    (mib[1] == DARWIN_SYSCTL_NAME || mib[1] == DARWIN_SYSCTL_OIDFMT))
			return macho_sysctl_metadata(mib, count, old, oldlen, new, newlen);
	}

	if (count == 3 && mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PROCARGS2)
		return macho_sysctl_procargs2(mib[2], old, oldlen, new, newlen);

	if (count == 3 || count == 4) {
		if (mib[0] == DARWIN_CTL_VFS && mib[1] == DARWIN_VFS_GENERIC)
			return macho_sysctl_vfs(mib, count, old, oldlen, new, newlen);
		if (mib[0] == DARWIN_CTL_KERN && mib[1] == DARWIN_KERN_PROC) {
			if (count == 3 && mib[2] != DARWIN_KERN_PROC_ALL)
				return -EINVAL;
			return macho_sysctl_proc(mib, count, old, oldlen, new, newlen);
		}
	}

	/* CTL_SYSCTL.NAME2OID translates its input string to a numeric MIB. */
	if (count == 2 && mib[0] == DARWIN_CTL_SYSCTL && mib[1] == DARWIN_SYSCTL_NAME2OID) {
		oid = macho_find_oid(new, newlen, true);
		if (IS_ERR(oid))
			return PTR_ERR(oid);
		return macho_sysctl_read(oid->mib, macho_oid_length(oid) * sizeof(*mib),
					 old, oldlen);
	}

	if (count == 2 ||
	    ((count == 3 || count == 4) &&
	     (mib[0] == DARWIN_CTL_SECURITY || mib[0] == DARWIN_CTL_KERN ||
	      mib[0] == DARWIN_CTL_VM || mib[0] == 4)) ||
	    (count == 3 && ((mib[0] == DARWIN_CTL_HW &&
			     (mib[1] == DARWIN_HW_OPTIONAL ||
			      mib[1] == DARWIN_HW_PERFLEVEL0)) ||
			    (mib[0] == DARWIN_CTL_MACHDEP && mib[1] == DARWIN_MACHDEP_CPU)))) {
		oid = macho_find_mib(mib, count);
		if (oid)
			return macho_sysctl_named_value(oid, false, old, oldlen, new, newlen);
		if (count == 3 && ((mib[0] == DARWIN_CTL_HW &&
				    (mib[1] == DARWIN_HW_OPTIONAL ||
				     mib[1] == DARWIN_HW_PERFLEVEL0)) ||
				   (mib[0] == DARWIN_CTL_MACHDEP && mib[1] == DARWIN_MACHDEP_CPU)))
			return mib[0] == DARWIN_CTL_MACHDEP && new ? -EPERM : -ENOENT;
	}
	return macho_route_sysctl(mib, count, old, oldlen, new, newlen);
}
