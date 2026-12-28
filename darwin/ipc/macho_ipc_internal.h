/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _FS_MACHO_IPC_INTERNAL_H
#define _FS_MACHO_IPC_INTERNAL_H

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/idr.h>
#include <linux/list.h>
#include <linux/macho_audit.h>
#include <linux/macho_host.h>
#include <linux/macho_ipc.h>
#include <linux/macho_kqueue.h>
#include <linux/macho_sched.h>
#include <linux/mm_types.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sizes.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#define MACH_TRAP_TIMER_CREATE		0x0100005b
#define MACH_TRAP_TIMER_DESTROY		0x0100005c
#define MACH_TRAP_TIMER_ARM		0x0100005d
#define MACH_TRAP_TIMER_CANCEL		0x0100005e
#define MACH_TRAP_TIMER_ARM_LEEWAY	0x0100005f
#define MACH_TRAP_TIMEBASE_INFO         0x01000059
#define MACH_TRAP_WAIT_UNTIL            0x0100005a
#define MACH_TRAP_IO_USER_CLIENT	0x01000064
#define MACH_TRAP_VM_ALLOCATE            0x0100000a
#define MACH_TRAP_VM_PURGABLE_CONTROL    0x0100000b
#define MACH_TRAP_VM_DEALLOCATE          0x0100000c
#define MACH_TRAP_VM_PROTECT             0x0100000e
#define MACH_TRAP_EXCLAVES_CTL           0x01000058
#define MACH_TRAP_VM_MAP                 0x0100000f
#define MACH_TRAP_PORT_ALLOCATE         0x01000010
#define MACH_TRAP_PORT_DEALLOCATE       0x01000012
#define MACH_TRAP_PORT_MOD_REFS         0x01000013
#define MACH_TRAP_PORT_TYPE		0x0100004c
#define MACH_TRAP_GENERATE_ACTIVITY_ID  0x0100002b
#define MACH_TRAP_TASK_NAME_FOR_PID	0x0100002c
#define MACH_TRAP_TASK_FOR_PID		0x0100002d
#define MACH_TRAP_PID_FOR_TASK		0x0100002e
#define MACH_TRAP_HOST_VOUCHER_CREATE	0x01000046
#define MACH_TRAP_PORT_NOTIFICATION	0x0100004d
#define MACH_TRAP_PORT_MOVE_MEMBER	0x01000014
#define MACH_TRAP_PORT_INSERT_MEMBER	0x01000016
#define MACH_TRAP_PORT_EXTRACT_MEMBER	0x01000017
#define MACH_TRAP_PORT_INSERT_RIGHT     0x01000015
#define MACH_TRAP_PORT_CONSTRUCT        0x01000018
#define MACH_TRAP_PORT_DESTRUCT         0x01000019
#define MACH_TRAP_REPLY_PORT            0x0100001a
#define MACH_TRAP_TASK_SELF             0x0100001c
#define MACH_TRAP_THREAD_SELF		0x0100001b
#define MACH_TRAP_HOST_SELF             0x0100001d
#define MACH_TRAP_MSG                   0x0100001f
#define MACH_TRAP_SEMAPHORE_SIGNAL              0x01000021
#define MACH_TRAP_SEMAPHORE_SIGNAL_ALL          0x01000022
#define MACH_TRAP_SEMAPHORE_SIGNAL_THREAD       0x01000023
#define MACH_TRAP_SEMAPHORE_WAIT                0x01000024
#define MACH_TRAP_SEMAPHORE_WAIT_SIGNAL         0x01000025
#define MACH_TRAP_SEMAPHORE_TIMEDWAIT           0x01000026
#define MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL    0x01000027
#define MACH_TRAP_PORT_GET_ATTRIBUTES	0x01000028
#define MACH_TRAP_PORT_GUARD		0x01000029
#define MACH_TRAP_PORT_UNGUARD		0x0100002a
#define MACH_TRAP_MSG2                  0x0100002f
#define MACH_TRAP_MACX_SWAPON		0x01000030
#define MACH_TRAP_MACX_SWAPOFF		0x01000031
#define MACH_TRAP_SPECIAL_REPLY_PORT     0x01000032
#define MACH_TRAP_MACX_TRIGGERS		0x01000033
#define MACH_TRAP_MACX_BACKING_STORE_SUSPEND	0x01000034
#define MACH_TRAP_MACX_BACKING_STORE_RECOVERY	0x01000035
#define MACH_TRAP_PFZ_EXIT		0x0100003a
#define MACH_TRAP_SWTCH_PRI		0x0100003b
#define MACH_TRAP_SWTCH			0x0100003c
#define MACH_TRAP_THREAD_SWITCH		0x0100003d
#define MACH_TRAP_CLOCK_SLEEP		0x0100003e
#define MACH_TRAP_BOOTSTRAP_CLAIM       0x0100ff00
#define MACHO_BOOTSTRAP_FD              198
#define MACHO_BOOTSTRAP_SEND_FD         _IO('M', 0)
#define MACHO_BOOTSTRAP_PID_SEND_FD     _IOW('M', 1, int)

#define MACH_TASK_SELF_NAME		1
#define MACH_HOST_SELF_NAME		0x103
#define MACH_PORT_INDEX_SHIFT		8
#define MACH_PORT_FIRST_INDEX		2
#define MACH_PORT_TABLE_INITIAL		(MACH_PORT_FIRST_INDEX + 64)
/* The Intel reference profile allows a 7 MiB table of 24-byte entries. */
#define MACH_PORT_TABLE_MAX		305834
#define MACH_QUEUE_LIMIT_DEFAULT	5
#define MACH_QUEUE_LIMIT_MAX		1024
#define MACH_QUEUE_LIMIT_KERNEL		65534
#define MACH_INLINE_LIMIT		SZ_256K	/* MACH_MSG_SIZE_RELIABLE */
#define MACH_OOL_DATA_LIMIT		SZ_64M
/* Bound the prior-right scans under ipc->lock during descriptor copyin. */
#define MACH_INLINE_PORT_LIMIT		256
#define MACH_OOL_DATA_DESCRIPTOR_LIMIT	32

#define MACH_PORT_CONTEXT_AS_GUARD	0x01U
#define MACH_PORT_QLIMIT		0x02U
#define MACH_PORT_TEMPOWNER		0x04U
#define MACH_PORT_IMPORTANCE_RECEIVER	0x08U
#define MACH_PORT_INSERT_SEND_RIGHT	0x10U
#define MACH_PORT_STRICT_GUARD		0x20U
#define MACH_PORT_DENAP_RECEIVER		0x40U
#define MACH_PORT_IMMOVABLE_RECEIVE	0x80U
#define MACH_PORT_TG_BLOCK_TRACKING	0x200U
#define MACH_PORT_SERVICE		0x400U
#define MACH_PORT_CONNECTION		0x800U
#define MACH_PORT_REPLY			0x1000U
#define MACH_PORT_ENFORCE_REPLY		0x2000U
#define MACH_PORT_CONNECTION_PORT_ARRAY	0x10000U
#define MACH_SERVICE_DOMAIN_SYSTEM	1
#define MACH_SERVICE_DOMAIN_BOOTSTRAP	7
#define MACH_PORT_ANONYMOUS_SERVICE	(U32_MAX - 1)
#define MACH_VOUCHER_KEY_BANK		3
#define MACH_VOUCHER_ATTR_COPY		1
#define MACH_VOUCHER_ATTR_AUTO_REDEEM	4
#define MACH_VOUCHER_ATTR_SEND_PREPROCESS 5
#define MACH_VOUCHER_BANK_CREATE	610
#define MACH_VOUCHER_BANK_MODIFY_PERSONA 611
#define MACH_VOUCHER_RECIPE_MAX		5120
#define MACH_VOUCHER_ARRAY_TOO_LARGE	(-307U)

#define MACH_RIGHT_SEND			0
#define MACH_RIGHT_RECEIVE		1
#define MACH_RIGHT_SEND_ONCE		2
#define MACH_RIGHT_PORT_SET		3
#define MACH_RIGHT_DEAD_NAME		4
#define MACH_RIGHT_NUMBER		6
#define MACH_PORT_TYPE_SEND		BIT(16)
#define MACH_PORT_TYPE_RECEIVE		BIT(17)
#define MACH_PORT_TYPE_SEND_ONCE	BIT(18)
#define MACH_PORT_TYPE_PORT_SET		BIT(19)
#define MACH_PORT_TYPE_DEAD_NAME	BIT(20)
#define MACH_PORT_TYPE_SPREQUEST_DELAYED BIT(29)
#define MACH_PORT_TYPE_SPREQUEST	BIT(30)
#define MACH_PORT_TYPE_DNREQUEST	BIT(31)
#define MACH_MSGH_BITS_COMPLEX		BIT(31)
#define MACH_MSG_PORT_DESCRIPTOR	0
#define MACH_MSG_TYPE_PORT_RECEIVE	16
#define MACH_MSG_TYPE_PORT_SEND		17
#define MACH_MSG_TYPE_PORT_SEND_ONCE	18
#define MACH_MSG_TYPE_COPY_SEND		19
#define MACH_MSG_TYPE_MAKE_SEND		20
#define MACH_MSG_TYPE_MAKE_SEND_ONCE	21
#define MACH_MSG_VOUCHER_SHIFT		16
#define MACH_MSG_VOUCHER_MASK		(0x1fU << MACH_MSG_VOUCHER_SHIFT)
#define MACH_SEND_MSG			0x001
#define MACH_RCV_MSG			0x002
#define MACH_SEND_TIMEOUT		0x010
#define MACH_SEND_OVERRIDE		0x020
#define MACH_SEND_NOTIFY		0x080
#define MACH_RCV_TIMEOUT		0x100
#define MACH_MSG_STRICT_REPLY		MACHO_KEVENT_STRICT_REPLY
#define MACH_SEND_FILTER_NONFATAL	0x010000
#define MACH_SEND_NOIMPORTANCE		0x040000
#define MACH_RCV_SYNC_WAIT		0x4000
#define MACH_SEND_SYNC_OVERRIDE		0x100000
#define MACH_SEND_PROPAGATE_QOS		0x200000
/*
 * XNU redirects turnstile donations when a special reply transfers the
 * service receive right. The compatibility scheduler has no corresponding
 * turnstile handoff. The bit does not change Mach rights or delivery.
 */
#define MACH_SEND_SYNC_BOOTSTRAP_CHECKIN	0x800000
#define MACH_RCV_TRAILER_SEQNO		(1U << 24)
#define MACH_RCV_TRAILER_SENDER		(2U << 24)
#define MACH_RCV_TRAILER_AUDIT		(3U << 24)
#define MACH_RCV_TRAILER_CTX		(4U << 24)

#define MACH64_MSG_VECTOR		BIT_ULL(32)
#define MACH64_SEND_KOBJECT_CALL	BIT_ULL(33)
#define MACH64_SEND_MQ_CALL		BIT_ULL(34)
#define MACH64_SEND_ANY			BIT_ULL(35)

#define MIG_BAD_ID			(-303)
#define MIG_PORT_TYPE			3201
#define MIG_PORT_ALLOCATE_NAME		3203
#define MIG_PORT_ALLOCATE		3204
#define MIG_PORT_DESTROY		3205
#define MIG_PORT_DEALLOCATE		3206
#define MIG_PORT_GET_REFS		3207
#define MIG_PORT_MOD_REFS		3208
#define MIG_PORT_PEEK			3209
#define MIG_PORT_MOVE_MEMBER		3212
#define MIG_PORT_REQUEST_NOTIFICATION	3213
#define MIG_PORT_INSERT_RIGHT		3214
#define MIG_PORT_EXTRACT_RIGHT		3215
#define MIG_PORT_GET_ATTRIBUTES		3217
#define MIG_PORT_SET_ATTRIBUTES		3218
#define MIG_PORT_INSERT_MEMBER		3226
#define MIG_PORT_EXTRACT_MEMBER		3227
#define MIG_PORT_GET_CONTEXT		3228
#define MIG_PORT_SET_CONTEXT		3229
#define MIG_PORT_DESTRUCT		3232
#define MIG_PORT_GUARD			3233
#define MIG_PORT_UNGUARD		3234
#define MIG_PORT_IS_CONNECTION_FOR_SERVICE	3240
#define MIG_PORT_ASSERT_ATTRIBUTES	3242
#define MACH_PORT_LIMITS_INFO		1
#define MACH_PORT_TEMPOWNER_FLAVOR	4
#define MACH_PORT_IMPORTANCE_RECEIVER_FLAVOR	5
#define MACH_PORT_DENAP_RECEIVER_FLAVOR	6
#define MACH_PORT_RECEIVE_STATUS	2
#define MACH_PORT_RECEIVE_STATUS_WORDS	10
#define MACH_PORT_INFO_EXT		7
#define MACH_PORT_GUARD_INFO		8
#define MACH_PORT_STATUS_TEMPOWNER	BIT(0)
#define MACH_PORT_STATUS_GUARDED	BIT(1)
#define MACH_PORT_STATUS_STRICT_GUARD	BIT(2)
#define MACH_PORT_STATUS_IMP_DONATION	BIT(3)
#define MACH_PORT_STATUS_TASKPTR	BIT(5)
#define MACH_PORT_STATUS_IMMOVABLE	BIT(6)
#define MACH_PORT_INFO_MAX_WORDS	17
#define MIG_TASK_GET_SPECIAL_PORT	3409
#define MIG_TASK_PORTS_REGISTER		3403
#define MIG_TASK_PORTS_LOOKUP		3404
#define MIG_TASK_THREADS		3402
#define MIG_TASK_INFO			3405
#define MIG_TASK_SUSPEND		3407
#define MIG_TASK_RESUME			3408
#define MIG_TASK_SET_EXCEPTION_PORTS	3413
#define MIG_TASK_GET_EXCEPTION_PORTS	3414
#define MIG_TASK_SWAP_EXCEPTION_PORTS	3415
#define MACH_TASK_BASIC_INFO_64		5
#define MACH_TASK_AUDIT_TOKEN		15
#define MACH_TASK_DYLD_INFO		17
#define MACH_TASK_BASIC_INFO		20
#define MACH_TASK_VM_INFO		22
#define MACH_POLICY_TIMESHARE		1
#define MIG_TASK_SET_SPECIAL_PORT	3410
#define MIG_THREAD_GET_STATE		3603
#define MIG_THREAD_SET_STATE		3604
#define MIG_THREAD_SUSPEND		3605
#define MIG_THREAD_RESUME		3606
#define MIG_THREAD_INFO			3612
#define MIG_THREAD_SET_EXCEPTION_PORTS	3613
#define MIG_THREAD_GET_EXCEPTION_PORTS	3614
#define MIG_THREAD_SWAP_EXCEPTION_PORTS	3615
#define MIG_THREAD_POLICY		3616
#define MIG_THREAD_POLICY_SET		3617
#define MIG_THREAD_POLICY_GET		3618
#define MIG_THREAD_GET_MACH_VOUCHER	3625
#define MIG_THREAD_SET_MACH_VOUCHER	3626
#define MIG_THREAD_SWAP_MACH_VOUCHER	3627
#define MIG_MACH_VOUCHER_ATTR_COMMAND	5403

#define MACH_THREAD_EXTENDED_POLICY		1
#define MACH_THREAD_TIME_CONSTRAINT_POLICY	2
#define MACH_THREAD_PRECEDENCE_POLICY		3
#define MACH_THREAD_AFFINITY_POLICY		4
#define MACH_THREAD_BACKGROUND_POLICY		5
#define MACH_THREAD_LATENCY_QOS_POLICY		7
#define MACH_THREAD_THROUGHPUT_QOS_POLICY	8
#define MACH_THREAD_POLICY_MAX_WORDS		16
#define MACH_TASK_BOOTSTRAP_PORT	4
#define MACH_TASK_ACCESS_PORT		9
#define MACH_TASK_DEBUG_CONTROL_PORT	10
#define MACHO_SYNC_POLICY_FIFO		0
#define MACHO_SYNC_POLICY_LIFO		2

#define MIG_SEMAPHORE_CREATE		3418
#define MIG_SEMAPHORE_DESTROY		3419
#define MIG_TASK_POLICY_SET		3420
#define MIG_TASK_POLICY_GET		3421
#define MIG_TASK_SET_INFO		3406
#define MIG_TASK_GET_MACH_VOUCHER	3439
#define MIG_TASK_SET_MACH_VOUCHER	3440
#define MIG_TASK_SWAP_MACH_VOUCHER	3441
#define MIG_TASK_IS_SELF		3455
#define MIG_TASK_CREATE_IDENTITY_TOKEN	3457
#define MIG_TASK_IDENTITY_TOKEN_GET_PORT 3458
#define MACH_TASK_CATEGORY_POLICY	1
#define MACH_TASK_FOREGROUND_APPLICATION 1
#define MACH_TASK_BACKGROUND_APPLICATION 2
#define MACH_TASK_CONTROL_APPLICATION	3
#define MACH_TASK_GRAPHICS_SERVER	4
#define MACH_TASK_DEFAULT_APPLICATION	7
#define MACH_TASK_BASE_QOS_POLICY	8
#define MACH_TASK_POLICY_MAX_WORDS	16
#define MACH_TASK_POLICY_STATE		4
#define MACH_TASK_IMP_RECEIVER		BIT_ULL(0)
#define MACH_TASK_IMP_DONOR		BIT_ULL(1)
#define MACH_TASK_IMP_LIVE_DONOR	BIT_ULL(2)
#define MACH_TASK_DENAP_RECEIVER	BIT_ULL(3)
#define MACH_LATENCY_TAG		0xff0000U
#define MACH_THROUGHPUT_TAG		0xfe0000U
#define MIG_HOST_INFO			200
#define MIG_HOST_KERNEL_VERSION		201
#define MIG_HOST_PAGE_SIZE		202
#define MIG_KMOD_GET_INFO		207
#define MIG_PROCESSOR_SET_DEFAULT	213
#define MIG_HOST_STATISTICS64		219
#define MIG_HOST_GET_SPECIAL_PORT	412
#define MIG_HOST_SET_SPECIAL_PORT	413
#define MIG_HOST_SET_EXCEPTION_PORTS	414
#define MIG_HOST_GET_EXCEPTION_PORTS	415
#define MIG_HOST_SWAP_EXCEPTION_PORTS	416
#define MIG_HOST_PROCESSOR_SETS		419
#define MIG_HOST_PROCESSOR_SET_PRIV	420
#define MIG_KEXT_REQUEST		425
#define MIG_PROCESSOR_SET_STATISTICS	4000
#define MIG_RESTARTABLE_REGISTER	8000
#define MIG_RESTARTABLE_SYNCHRONIZE	8001
#define MIG_HOST_GET_CLOCK_SERVICE	206
#define MIG_CLOCK_GET_TIME		1000
#define MIG_CLOCK_GET_ATTRIBUTES	1001
#define MIG_PORT_NAMES			3200
#define MIG_PORT_SET_MSCOUNT		3210
#define MIG_PORT_GET_SET_STATUS		3211
#define MIG_PORT_SET_SEQNO		3216
#define MIG_PORT_GET_SRIGHTS		3222
#define MIG_PORT_CONSTRUCT		3231
#define MACH_PORT_DNREQUESTS_SIZE	3
#define MACH_PORT_SERVICE_THROTTLED	9
#define MACHO_SYNC_POLICY_PREPOST	4
#define MACH_PROCESSOR_SET_LOAD_INFO	4
#define MACH_LOAD_SCALE			1000
#define MACH_VM_PROT_IS_MASK		0x40U
#define MACH_MAP_MEM_LEDGER_TAGGED	0x002000U
#define MACH_MAP_MEM_PURGABLE_KERNEL_ONLY 0x004000U
#define MACH_MAP_MEM_NAMED_CREATE	0x020000U
#define MACH_MAP_MEM_PURGABLE		0x040000U
#define MACH_MAP_MEM_USE_DATA_ADDR	0x100000U
#define MACH_MAP_MEM_VM_COPY		0x200000U
#define MACH_MAP_MEM_VM_SHARE		0x400000U
#define MIG_VM32_BEHAVIOR_SET		3811
#define MIG_VM_ALLOCATE			4800
#define MIG_VM_DEALLOCATE		4801
#define MIG_VM_PROTECT			4802
#define MIG_VM_INHERIT			4803
#define MIG_VM_READ			4804
#define MIG_VM_READ_LIST		4805
#define MIG_VM_WRITE			4806
#define MIG_VM_COPY			4807
#define MIG_VM_READ_OVERWRITE		4808
#define MIG_VM_MSYNC			4809
#define MIG_VM_BEHAVIOR_SET		4810
#define MIG_VM_MAP			4811
#define MIG_VM_MACHINE_ATTRIBUTE	4812
#define MIG_VM_REMAP			4813
#define MIG_VM_PAGE_QUERY		4814
#define MIG_VM_REGION_RECURSE		4815
#define MIG_VM_REGION			4816
#define MIG_MAKE_MEMORY_ENTRY_64	4817
#define MIG_VM_PURGABLE_CONTROL		4818
#define MIG_VM_PAGE_INFO		4819
#define MIG_VM_PAGE_RANGE_QUERY		4820
#define MIG_VM_REMAP_NEW		4821
#define MIG_MEMORY_ENTRY_PURGABLE_CONTROL 4900
#define MIG_MEMORY_ENTRY_OWNERSHIP	4902
#define MIG_MEMORY_ENTRY_GET_PAGE_COUNTS 4903
#define MIG_REPLY_ID_OFFSET		100
#define HOST_BASIC_INFO			1
#define HOST_PRIORITY_INFO		5
#define SYSTEM_CLOCK			0
#define CALENDAR_CLOCK			1
#define MACH_CPU_THREADTYPE_INTEL_HTT	1

#define KERN_SUCCESS			0
#define KERN_INVALID_ADDRESS		1
#define KERN_PROTECTION_FAILURE		2
#define KERN_NO_SPACE			3
#define KERN_INVALID_ARGUMENT		4
#define KERN_FAILURE			5
#define KERN_RESOURCE_SHORTAGE		6
#define KERN_NO_ACCESS			8
#define KERN_MEMORY_ERROR		10
#define KERN_ALREADY_IN_SET		11
#define KERN_NOT_IN_SET			12
#define KERN_NAME_EXISTS		13
#define KERN_ABORTED			14
#define KERN_TERMINATED			37
#define KERN_INVALID_NAME		15
#define KERN_INVALID_TASK		16
#define KERN_INVALID_RIGHT		17
#define KERN_INVALID_VALUE		18
#define KERN_INVALID_CAPABILITY		20
#define KERN_RIGHT_EXISTS		21
#define KERN_INVALID_PROCESSOR_SET	26
#define KERN_POLICY_LIMIT		27
#define KERN_INVALID_POLICY		28
#define KERN_INVALID_OBJECT		29
#define KERN_ALREADY_WAITING		30
#define KERN_NOT_SUPPORTED		46
#define KERN_NOT_WAITING		48
#define KERN_OPERATION_TIMED_OUT	49
#define KERN_POLICY_STATIC		51
#define KERN_DENIED			53
#define KERN_NOT_FOUND			56

#define MACH_SEND_INVALID_DATA		0x10000002
#define MACH_SEND_INVALID_DEST		0x10000003
#define MACH_SEND_INVALID_VOUCHER	0x10000005
#define MACH_SEND_TIMED_OUT		0x10000004
#define MACH_SEND_INTERRUPTED		0x10000007
#define MACH_SEND_MSG_TOO_SMALL		0x10000008
#define MACH_SEND_INVALID_REPLY		0x10000009
#define MACH_SEND_INVALID_RIGHT		0x1000000a
#define MACH_SEND_INVALID_NOTIFY	0x1000000b
#define MACH_SEND_INVALID_MEMORY	0x1000000c
#define MACH_SEND_NO_BUFFER		0x1000000d
#define MACH_SEND_TOO_LARGE		0x1000000e
#define MACH_SEND_INVALID_HEADER	0x10000010
#define MACH_SEND_INVALID_OPTIONS	0x10000013
#define MACH_SEND_AUX_TOO_SMALL		0x10000018
#define MACH_SEND_AUX_TOO_LARGE		0x10000019
#define MACH_RCV_INVALID_ARGUMENTS	0x10004013
#define MACH_RCV_INVALID_NAME		0x10004002
#define MACH_RCV_TIMED_OUT		0x10004003
#define MACH_RCV_INTERRUPTED		0x10004005
#define MACH_RCV_PORT_CHANGED		0x10004006
#define MACH_RCV_PORT_DIED		0x10004009
#define MACH_RCV_TOO_LARGE		0x10004004
#define MACH_RCV_INVALID_NOTIFY		0x10004007
#define MACH_RCV_INVALID_DATA		0x10004008
#define MACH_RCV_HEADER_ERROR		0x1000400b
#define MACH_MSG_IPC_SPACE		0x00002000
#define MACH_RCV_BODY_ERROR		0x1000400c
#define MACH_MSG_VM_SPACE		0x00001000
#define MACH_RCV_INVALID_ARGUMENTS	0x10004013

struct macho_msg_header {
	u32 bits, size, remote, local, voucher;
	s32 id;
};

struct macho_msg_trailer {
	u32 type, size;
};

struct macho_audit_trailer {
	struct macho_msg_trailer header;
	u32 sequence, sender[2], audit[8];
};

struct macho_av_trailer {
	struct macho_audit_trailer audit;
	u32 context[2], filter, label;
};

static_assert(sizeof(struct macho_audit_trailer) == 52);
static_assert(offsetofend(struct macho_av_trailer, context) == 60);
static_assert(sizeof(struct macho_av_trailer) == 68);


#define MIG_HOST_GET_IO_MAIN		205
#define MIG_IO_GET_CLASS		2800
#define MIG_IO_CONFORMS_TO		2801
#define MIG_IO_ITERATOR_NEXT		2802
#define MIG_IO_ITERATOR_RESET		2803
#define MIG_IO_CREATE_ITERATOR		2806
#define MIG_IO_ITERATOR_ENTER		2807
#define MIG_IO_ITERATOR_EXIT		2808
#define MIG_IO_FROM_PATH		2809
#define MIG_IO_GET_NAME			2810
#define MIG_IO_GET_CHILD_ITERATOR	2813
#define MIG_IO_GET_PARENT_ITERATOR	2814
#define MIG_IO_CLOSE			2816
#define MIG_IO_CONNECT_GET_SERVICE	2817
#define MIG_IO_CONNECT_ADD_CLIENT	2820
#define MIG_IO_CONNECT_SET_PROPERTIES	2821
#define MIG_IO_GET_PATH			2826
#define MIG_IO_GET_ROOT			2827
#define MIG_IO_SET_PROPERTIES		2828
#define MIG_IO_IN_PLANE			2829
#define MIG_IO_GET_RETAIN_COUNT		2830
#define MIG_IO_GET_BUSY_STATE		2831
#define MIG_IO_WAIT_QUIET		2832
#define MIG_IO_CREATE_ENTRY_ITERATOR	2833
#define MIG_IO_ITERATOR_VALID		2834
#define MIG_IO_CATALOG_SEND_DATA		2836
#define MIG_IO_CATALOG_TERMINATE		2837
#define MIG_IO_CATALOG_GET_DATA		2838
#define MIG_IO_CATALOG_GET_GEN_COUNT		2839
#define MIG_IO_CATALOG_MODULE_LOADED		2840
#define MIG_IO_CATALOG_RESET		2841
#define MIG_IO_GET_NAME_IN_PLANE	2843
#define MIG_IO_GET_LOCATION_IN_PLANE	2854
#define MIG_IO_GET_STATE		2856
#define MIG_IO_MATCH_SERVICES_OOL	2857
#define MIG_IO_MATCH_PROPERTY_TABLE_OOL	2858
#define MIG_IO_ADD_NOTIFICATION_OOL	2859
#define MIG_IO_GET_SUPERCLASS		2860
#define MIG_IO_OPEN_EXTENDED		2862
#define MIG_IO_MAP_MEMORY		2863
#define MIG_IO_UNMAP_MEMORY		2864
#define MIG_IO_CONNECT_METHOD		2865
#define MIG_IO_CONNECT_ASYNC_METHOD	2866
#define MIG_IO_SET_NOTIFICATION_PORT	2867
#define MIG_IO_SERVICE_GET_MATCHING_SERVICES_OLD 2804
#define MIG_IO_SERVICE_MATCH_PROPERTY_TABLE_OLD 2844
#define MIG_IO_SERVICE_ADD_NOTIFICATION_OLD 2849
#define MIG_IO_SERVICE_ADD_NOTIFICATION_64_OLD 2868
#define MIG_IO_SERVICE_GET_MATCHING_SERVICE_OLD 2873
#define MIG_IO_ADD_INTEREST_NOTIFICATION 2869
#define MIG_IO_ADD_NOTIFICATION_OOL_64	2870
#define MIG_IO_GET_ENTRY_ID		2871
#define MIG_IO_CONNECT_METHOD_VAR_OUTPUT 2872
#define MIG_IO_MATCH_SERVICE_OOL	2874
#define MIG_IO_SERVER_VERSION		2877
#define MIG_IO_MATCH_BINARY		2880
#define MIG_IO_MATCH_SERVICES_BINARY	2881
#define MIG_IO_WAIT_QUIET_OPTIONS	2890
#define MIG_IO_MATCH_PROPERTY_TABLE_BIN	2882
#define MIG_IO_MATCH_NOTIFICATION_BINARY 2884
#define MIG_IO_GET_PATH_OOL		2885
#define MIG_IO_FROM_PATH_OOL		2886
#define MIG_IO_PROPERTIES_BINARY	2888
#define MIG_IO_PROPERTY_BINARY		2889

static const u8 macho_ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };

struct macho_direct_reply;
struct macho_msg;

struct macho_rpc {
	const u8 *request;
	u32 request_size;
	u32 source, reply_name;
	struct macho_ipc_port *destination;
	struct macho_endpoint **reply; /* Send-once right consumed by publish. */
	struct macho_direct_reply *direct;
};

bool macho_rpc_read(const struct macho_rpc *rpc, size_t offset, void *out, size_t size);
void *macho_rpc_memdup(const struct macho_rpc *rpc, size_t offset, size_t size);
int macho_rpc_publish(const struct macho_rpc *rpc, struct macho_msg *msg);

struct macho_mig_result {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 result;
};

struct macho_port_descriptor {
	u32 name, pad;
	u16 pad2;
	u8 disposition, type;
};

#define MACH_MSG_OOL_DESCRIPTOR 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR 2
#define MACH_MSG_PHYSICAL_COPY 0
#define MACH_MSG_VIRTUAL_COPY 1
#define MACH_OOL_PORT_LIMIT 128

struct macho_ool_ports_descriptor {
	u64 address;
	u8 deallocate, copy, disposition, type;
	u32 count;
} __packed __aligned(4);

struct macho_ool_data_descriptor {
	u64 address;
	u8 deallocate, copy, pad, type;
	u32 size;
} __packed __aligned(4);

static_assert(sizeof(struct macho_ool_data_descriptor) == 16);
static_assert(offsetof(struct macho_ool_data_descriptor, type) ==
	      offsetof(struct macho_port_descriptor, type));

int macho_take_ool_bytes(u8 *data, const struct macho_ool_data_descriptor *d);

struct macho_thread_object;

struct macho_thread_right {
	struct macho_thread_object *object;
	u8 kind;
};

enum macho_port_kind : u8;

struct macho_ool_right {
	struct macho_thread_right thread;
	struct macho_endpoint *endpoint;
	struct macho_io_service *service;
	struct macho_audit_session *audit_session;
	u32 name;
	enum macho_port_kind singleton_kind;
	bool move_send;
};

static_assert(sizeof(struct macho_ool_ports_descriptor) == 16);
static_assert(offsetof(struct macho_ool_ports_descriptor, type) ==
	      offsetof(struct macho_port_descriptor, type));

#define MACH_REGISTERED_PORT_COUNT 3

struct macho_registered_ports_body {
	struct macho_msg_header header;
	u32 count;
	struct macho_port_descriptor ports[MACH_REGISTERED_PORT_COUNT];
};

static_assert(sizeof(struct macho_registered_ports_body) == 64);

struct macho_port_reply {
	struct macho_msg_header header;
	u32 count;
	struct macho_port_descriptor descriptor;
};

struct macho_inline_port_body {
	struct macho_msg_header header;
	u32 count;
	struct macho_port_descriptor descriptors[];
};

static_assert(offsetof(struct macho_inline_port_body, descriptors) == 28);

enum macho_port_kind : u8 {
	MACHO_PORT_LOCAL,
	MACHO_PORT_SYSTEM_CLOCK,
	MACHO_PORT_CALENDAR_CLOCK,
	MACHO_PORT_PROCESSOR_SET,
	MACHO_PORT_CLOCK_END,
	MACHO_PORT_SEMAPHORE,
	MACHO_PORT_TASK,
	MACHO_PORT_TASK_NAME,
	MACHO_PORT_THREAD,
	MACHO_PORT_THREAD_READ,
	MACHO_PORT_THREAD_INSPECT,
	MACHO_PORT_AUDIT_SESSION,
	MACHO_PORT_BANK_VOUCHER,
	MACHO_PORT_IO_MAIN,
	/* IOService plane ancestry, from the global root down to fbdev display nodes. */
	MACHO_PORT_IO_ROOT,
	MACHO_PORT_IO_PLATFORM,
	MACHO_PORT_IO_FB_PROVIDER,
	MACHO_PORT_IO_FB,
	MACHO_PORT_IO_PM_PARENT,
	MACHO_PORT_IO_PM_CONNECTION,
	MACHO_PORT_IO_PM_DOMAIN,
	MACHO_PORT_IO_HID_SYSTEM,
	MACHO_PORT_IO_RESOURCES,
	MACHO_PORT_IO_GPU_WRANGLER,
	MACHO_PORT_IO_REGISTRY_ITERATOR,
	MACHO_PORT_IO_ITERATOR,
	MACHO_PORT_IO_PM_MATCH_ITERATOR,
	MACHO_PORT_IO_HID_MATCH_ITERATOR,
	MACHO_PORT_IO_GPU_WRANGLER_MATCH_ITERATOR,
	MACHO_PORT_IO_RESOURCES_MATCH_ITERATOR,
	MACHO_PORT_IO_EMPTY_SERVICE_NOTIFICATION,
	MACHO_PORT_IO_GENERAL_INTEREST,
	MACHO_PORT_IO_FB_CHILD_ITERATOR,
	MACHO_PORT_IO_CONNECTION,
	MACHO_PORT_IO_HID_CONNECTION,
	MACHO_PORT_IO_GPU_WRANGLER_CONNECTION,
	MACHO_PORT_MEMORY_ENTRY,
	MACHO_PORT_IO_PM_USER_CLIENT,
	MACHO_PORT_IO_SURFACE_ROOT,
	MACHO_PORT_IO_SURFACE_MATCH_ITERATOR,
	MACHO_PORT_IO_SURFACE_USER_CLIENT,
	MACHO_PORT_IO_SURFACE_EVENT,
	MACHO_PORT_IO_POINTER_SERVICE,
	MACHO_PORT_IO_POINTER_ITERATOR,
	MACHO_PORT_IO_POINTER_CONNECTION,
	MACHO_PORT_IO_MEDIA,
	MACHO_PORT_IO_MEDIA_DEVICE,
	MACHO_PORT_IO_PARTITION_SCHEME,
	MACHO_PORT_IO_MEDIA_MATCH_ITERATOR,
	MACHO_PORT_IO_MEDIA_DEVICE_MATCH_ITERATOR,
	MACHO_PORT_IO_PARTITION_SCHEME_MATCH_ITERATOR,
	MACHO_PORT_TASK_IDENTITY_TOKEN,
	MACHO_PORT_TASK_READ,
	MACHO_PORT_TASK_INSPECT,
	MACHO_PORT_IO_FB_DISPLAY,
	MACHO_PORT_IO_HID_PARAM_CLIENT,
	MACHO_PORT_IO_BLUETOOTH_CONTROLLER,
	MACHO_PORT_IO_BLUETOOTH_MATCH_ITERATOR,
	MACHO_PORT_IO_BLUETOOTH_CLIENT,
	MACHO_PORT_IO_HID_SERVICE_ITERATOR,
	MACHO_PORT_IO_LIFS_SERVICE,
	MACHO_PORT_IO_LIFS_MATCH_ITERATOR,
	MACHO_PORT_IO_LIFS_CLIENT,
	MACHO_PORT_IO_NVRAM,
	MACHO_PORT_IO_NVRAM_MATCH_ITERATOR,
	MACHO_PORT_IO_DT_ITERATOR,
	MACHO_PORT_IO_SERVICE,
	MACHO_PORT_IO_NOTIFICATION,
	MACHO_PORT_IO_SERVICE_ITERATOR,
	MACHO_PORT_IO_DISPLAY_WRANGLER,
	MACHO_PORT_IO_ACCELERATION_CLIENT,
	MACHO_PORT_IO_REIMS_ACCELERATOR,
	MACHO_PORT_IO_REIMS_CLIENT,
	MACHO_PORT_IO_REIMS_PIPE,
	MACHO_PORT_HOST_SELF, /* Synthetic host right in kernel replies. */
	MACHO_PORT_IO_GRAPHICS_CONTROL,
	MACHO_PORT_IO_GRAPHICS_CONTROL_CLIENT,
	MACHO_PORT_IO_NETWORK_STACK,
	MACHO_PORT_IO_NETWORK_STACK_CLIENT,
	MACHO_PORT_IO_NET_SERVICE,
	MACHO_PORT_IO_AUDIO_DEVICE,
	MACHO_PORT_IO_AUDIO_ENGINE,
	MACHO_PORT_IO_AUDIO_STREAM,
	MACHO_PORT_IO_AUDIO_CONTROL,
	MACHO_PORT_IO_AUDIO_ENGINE_CLIENT,
	MACHO_PORT_IO_AUDIO_CONTROL_CLIENT,
	MACHO_PORT_IO_DT_EFI,
	MACHO_PORT_IO_DT_EFI_PLATFORM,
	MACHO_PORT_IO_AMFI_SERVICE,
	MACHO_PORT_IO_AMFI_CLIENT,
	MACHO_PORT_IO_DISKIMAGE_CLIENT,
	MACHO_PORT_IO_AKS_SERVICE,
	MACHO_PORT_IO_AKS_CLIENT,
	MACHO_PORT_IO_ACM_SERVICE,
	MACHO_PORT_IO_ACM_CLIENT,
	MACHO_PORT_IO_APFS_CLIENT,
};

static_assert(sizeof(struct macho_port_reply) == 40);
static_assert(sizeof(struct macho_mig_result) == 36);

#define MACHO_WATCH_QOS_LEVELS 31
#define MACHO_WATCHPORT_LIMIT 128

struct macho_watch_target;
struct macho_no_senders;
struct macho_service_identity;
struct macho_msg;
struct macho_pointer_client;
struct macho_bluetooth_client;
struct macho_hid_session;
struct macho_surface_client;
struct macho_reims_client;
struct macho_reims_pipe;
struct macho_surface_backing;
struct macho_name_request;
struct macho_io_service;
struct pci_dev;
struct macho_io_iterator;

enum macho_work_interval_operation {
	WORK_INTERVAL_CREATE = 1,
	WORK_INTERVAL_DESTROY = 2,
	WORK_INTERVAL_NOTIFY = 3,
	WORK_INTERVAL_CREATE2 = 4,
	WORK_INTERVAL_JOIN = 5,
	WORK_INTERVAL_START = 6,
	WORK_INTERVAL_UPDATE = 7,
	WORK_INTERVAL_FINISH = 8,
	WORK_INTERVAL_GET_FLAGS = 9,
	WORK_INTERVAL_SET_NAME = 10,
	WORK_INTERVAL_SET_WORKLOAD_ID = 11,
};

#define WORK_INTERVAL_JOINABLE			0x1U
#define WORK_INTERVAL_GROUP			0x2U
#define WORK_INTERVAL_UNRESTRICTED		0x4U
#define WORK_INTERVAL_ENABLE_AUTO_JOIN		0x8U
#define WORK_INTERVAL_ENABLE_DEFERRED_FINISH	0x10U
#define WORK_INTERVAL_FINISH_AT_DEADLINE	0x40U
#define WORK_INTERVAL_HAS_WORKLOAD_ID		0x80U
#define WORK_INTERVAL_ENABLE_TELEMETRY_DATA	0x100U
#define WORK_INTERVAL_CREATE_FLAGS_MASK		(WORK_INTERVAL_JOINABLE | \
						 WORK_INTERVAL_GROUP | \
						 WORK_INTERVAL_UNRESTRICTED | \
						 WORK_INTERVAL_ENABLE_AUTO_JOIN | \
						 WORK_INTERVAL_ENABLE_DEFERRED_FINISH | \
						 WORK_INTERVAL_FINISH_AT_DEADLINE | \
						 WORK_INTERVAL_HAS_WORKLOAD_ID | \
						 WORK_INTERVAL_ENABLE_TELEMETRY_DATA)
#define WORK_INTERVAL_TYPE_MASK			0xf0000000U
#define WORK_INTERVAL_TYPE_DEFAULT		0x00000000U
#define WORK_INTERVAL_TYPE_COREAUDIO		0x10000000U
#define WORK_INTERVAL_TYPE_RENDER		0x20000000U
#define WORK_INTERVAL_TYPE_CA_CLIENT		0x30000000U
#define WORK_INTERVAL_TYPE_HID			0x40000000U
#define WORK_INTERVAL_TYPE_COREMEDIA		0x50000000U
#define WORK_INTERVAL_TYPE_ARKIT		0x60000000U
#define WORK_INTERVAL_TYPE_FRAME_COMPOSITOR	0x70000000U
#define WORK_INTERVAL_NAME_MAX			32
#define WORK_INTERVAL_WORKLOAD_ID_NAME_MAX	64
#define WORK_INTERVAL_WORKLOAD_ID_HAS_ID	0x1U
#define WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED	0x2U
#define WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED 0x8U
#define WORK_INTERVAL_WORKLOAD_ID_SET_FLAGS_MASK 0xeU
#define WORK_INTERVAL_WORKLOAD_ID_INPUT_FLAGS_MASK 0xfU

struct macho_work_interval_workload_id_params {
	u32 flags;
	u32 create_flags;
	u64 name_ptr;
	u64 syscall_mask[2];
};

struct macho_work_interval_instance {
	u64 wi_id, instance_id;
	u64 start, finish, deadline, complexity;
	u32 create_flags, flags;
	u64 telemetry[5];
};

struct macho_work_interval_params {
	u64 id;
	u32 port;
	u32 flags;
};

struct macho_work_interval_notification {
	u64 start, finish, deadline, next_start;
	u32 notify_flags, create_flags;
};

struct macho_work_interval {
	refcount_t refs;
	struct mutex lock;
	u64 id, creator;
	u32 creator_version, flags, wlid_flags;
	struct macho_work_interval_notification last_notification;
	bool joined;
	char name[WORK_INTERVAL_NAME_MAX];
	char wlid_name[WORK_INTERVAL_WORKLOAD_ID_NAME_MAX];
};

struct macho_endpoint {
	refcount_t refs;
	struct rcu_head rcu;
	struct macho_work_interval *work_interval;
	struct file *fileport;
	/* Kernel objects can also have ordinary, transferable send rights. */
	enum macho_port_kind kobject_kind;
	void *kobject;
	void (*kobject_release)(void *object);
	struct mutex lock;
	spinlock_t set_ready_lock;
	wait_queue_head_t readable, writable;
	struct list_head messages, members, ready_members, sets, notifications;
	struct mutex notify_lock, send_lock;
	struct macho_no_senders *no_senders;
	struct macho_msg *port_destroyed;
	atomic_t send_holders, send_once_holders, make_send_count;
	atomic64_t set_generation;
	/* slots_used counts both queued messages and outstanding send reservations. */
	unsigned int queued, slots_used, qlimit, receiving, pending_receive_transfers;
	u64 generation;
	u32 sequence, receive_epoch;
	bool dead, claimed, receive_in_transit, port_set, reply_port, timer_port;
	bool special_reply, sync_linked, exception_reply;
	const void *sync_ipc_note;
	bool importance_receiver, temporary_owner, service_throttled;
	bool immovable_receive, immovable_send, enforce_reply, connection_move_once;
	struct macho_service_identity *service, *forward_service;
	struct macho_watch_target *watch, *importance_watch;
	struct macho_endpoint *importance_destination;
	u32 boost_count;
	u32 watch_waiters[MACHO_WATCH_QOS_LEVELS];
};

struct macho_watch_target {
	struct pid *thread;
	struct mm_struct *mm;
	unsigned int count;
	u32 assertions;
	u8 effective_penalty;
	bool bound;
	struct macho_endpoint *ports[];
};

struct macho_watch_wait {
	struct macho_endpoint *port;
	unsigned int penalty;
};

struct macho_port_membership {
	struct list_head set_link, member_link, ready_link;
	struct macho_endpoint *set, *member;
	u32 name;
	struct macho_ipc_port *entry;
};

struct macho_task_generation {
	u64 exec_id;
	u32 pidversion;
};

struct macho_inline_right {
	struct macho_thread_right thread;
	struct macho_endpoint *endpoint;
	struct macho_endpoint *task_lifetime;
	struct pid *task;
	union {
		struct macho_task_generation generation;
		u64 registry_cookie;
		struct macho_io_service *registry_service;
		struct macho_audit_session *audit_session;
	};
	struct macho_ipc_port *reserved;
	u32 source, output;
	u8 disposition;
	u8 task_kind;
	bool committed;
	enum macho_port_kind object_kind;
};

struct macho_msg_aux_header {
	u32 size, reserved;
};

struct macho_msg_vector {
	u64 data, receive;
	u32 send_size, receive_size;
};

static_assert(sizeof(struct macho_msg_vector) == 24);

struct macho_msg_vectors {
	struct macho_msg_vector msg, aux;
	u32 receive_count;
	u16 priority, override_priority;
};

struct macho_receive_aux {
	void __user *buffer;
	u32 capacity, actual, receiver;
	bool linear;
};

struct macho_msg {
	struct list_head list;
	struct macho_endpoint *reply_endpoint, *transfer_endpoint, *notification_destination;
	struct macho_endpoint *destination_right, *registration_send;
	struct macho_bank_account *bank_reply, *bank_origin;
	const struct cred *sender;
	struct pid *sender_pid;
	struct macho_inline_right *inline_ports;
	u32 inline_count, ool_data_count;
	struct macho_ool_right *ool_ports;
	u8 *ool_data;
	struct macho_ool_right *registered_reply;
	u32 ool_count, ool_port_count;
	kuid_t login_uid;
	u32 session, sequence, sender_version, sender_persona_id;
	u8 sender_uuid[16];
	u32 notify_remote_name;
	unsigned int size;
	struct macho_msg_aux_header *aux;
	u16 priority, override_priority, importance;
	u8 inline_ports_cap;
	enum macho_port_kind transferred_kind;
	u64 transferred_value;
	struct mm_struct *hid_owner;
	bool inline_ports_embedded:1, aux_embedded:1;
	bool move_receive:1, reply_send:1, transfer_send:1, destination_once:1;
	bool bank_voucher:1, bank_reply_adopted:1;
	bool importance_donation:1, port_destroyed_notification:1;
	u32 data[]; /* Header and inline payload followed by room for the requested trailer. */
};

struct macho_semaphore_waiter {
	struct list_head link;
	struct task_struct *task;
	int result;
};

struct macho_semaphore {
	refcount_t refs;
	struct rcu_head rcu;
	spinlock_t lock;
	struct list_head waiters;
	struct list_head owner_node;
	struct macho_ipc *owner;
	u32 count;
	bool lifo;
	bool destroyed;
};

struct macho_port_options {
	u32 flags, qlimit;
	u64 reserved[2];
};

static_assert(sizeof(struct macho_port_options) == 24);

struct macho_service_info {
	char name[255];
	u8 domain;
};

static_assert(sizeof(struct macho_service_info) == 256);

/* Each service registration owns a distinct, immutable identity. */
struct macho_service_identity {
	refcount_t refs;
	struct macho_service_info info;
	u32 launchd_name, launchd_pidversion;
	u64 launchd_context;
	enum macho_recovery_service_role receiver_role;
};

struct macho_timer {
	struct hrtimer clock;
	struct work_struct delivery;
	struct macho_endpoint *endpoint;
	atomic_t work_active;
	u64 deadline;
};

/* Immutable provenance only. These identities grant no credentials. */
struct macho_bank_account {
	refcount_t refs;
	struct pid *holder, *merchant;
	const struct cred *holder_cred, *merchant_cred;
	u32 holder_version, merchant_version;
	u32 holder_persona_id;
	u8 holder_uuid[16];
};

struct macho_memory_entry {
	struct file *backing;
	/* Page-aligned backing offset plus the entry's data offset within that page. */
	u64 offset, size;
	u32 protection;
};

struct macho_io_dt_cursor {
	u8 origin, current_node, next;
};

struct macho_io_dt_iterator {
	struct macho_io_dt_cursor stack[8];
	u8 depth;
	bool parents, recursive;
};

struct macho_ipc_port {
	struct macho_timer *timer;
	struct macho_name_request *request;
	struct file *fb_mapping;
	struct file *fb_cursor;
	struct macho_endpoint *endpoint, *registration_send;
	struct macho_surface_event_view *surface_event_view;
	struct macho_endpoint *task_lifetime;
	struct pid *thread, *target_task;
	struct macho_thread_object *thread_object;
	bool thread_owner;
	struct macho_audit_session *audit_session;
	struct macho_bank_account *bank_account;
	union {
		struct {
			u64 fb_cookie;
			bool fb_child_consumed;
			bool singleton_match_consumed;
			bool fb_shared;
		};
		struct macho_memory_entry *memory_entry;
		struct macho_task_generation task_name;
		struct macho_hid_session *hid_session;
		struct macho_pointer_client *pointer_client;
		struct macho_surface_client *surface_client;
		struct macho_reims_client *reims_client;
		struct macho_reims_pipe *reims_pipe;
		struct macho_bluetooth_client *bluetooth_client;
		struct macho_io_service *io_service;
		struct macho_io_iterator *io_iterator;
		struct {
			u32 version;
			u32 type;
			bool open;
		} gpu_wrangler_client;
		struct {
			struct list_head ids;
			bool open;
		} acceleration_client;
		struct {
			u64 only_cookie, after, version;
		} pointer_iterator;
		struct {
			u64 only_cookie, topology;
			u32 index;
		} media_iterator;
		bool user_client_open;
		struct macho_io_dt_iterator dt_iterator;
		struct {
			u64 version;
			u64 pointer_version, pointer_origin, pointer_cursor;
			union {
				u64 media_origin;
				u64 fb_origin;
			};
			u64 media_cookie;
			u8 media_position;
			enum macho_port_kind origin;
			unsigned int position;
			bool recursive, parents, power, hid_available, hid_emitted;
			u8 graphics_position, depth;
			bool fb_child_pending, entered, nvram_emitted;
		} registry_iterator;
	};
	enum macho_port_kind kind;
	u32 name;
	u16 refs; /* Send or dead-name references. */
	unsigned int rpc_users;
	bool rpc_detached;
	u64 context;
	bool receive, send_once, guarded, strict_guard, special_reply;
	bool receive_pending; /* Reserve the name until descriptor copyout completes. */
	bool voucher_adopted, service_handoff;
	struct hlist_node obj_node;
	struct rcu_head rcu;
};
static_assert(offsetof(struct macho_ipc_port, singleton_match_consumed) >=
	      offsetofend(struct macho_ipc_port, fb_cookie));

struct macho_restartable_range {
	u64 location;
	u16 length, recovery;
	u32 flags;
};
static_assert(sizeof(struct macho_restartable_range) == 16);

struct macho_restartable_ranges {
	struct mutex sync_lock;
	unsigned int count;
	struct macho_restartable_range entries[];
};

#define MACHO_EXCEPTION_TYPES		14
#define MACHO_EXCEPTION_DEFAULT		1
#define MACHO_EXCEPTION_STATE		2
#define MACHO_EXCEPTION_STATE_IDENTITY	3
#define MACHO_EXCEPTION_IDENTITY_PROTECTED 4
#define MACHO_EXCEPTION_STATE_IDENTITY_PROTECTED 5
#define MACHO_EXCEPTION_BACKTRACE_PREFERRED BIT(29)
#define MACHO_EXCEPTION_ERRORS		BIT(30)
#define MACHO_EXCEPTION_CODES		BIT(31)
#define MACHO_EXCEPTION_FLAGS		GENMASK(31, 29)

struct macho_exception_action {
	struct macho_endpoint *port;
	u32 behavior, flavor;
	bool dead;
};

struct macho_task_control {
	struct list_head owned, incoming;
	u32 stop_count;
	struct mutex exception_lock;
	struct macho_exception_action actions[MACHO_EXCEPTION_TYPES];
};

struct macho_ipc {
	struct mutex lock;
	struct list_head owned_semaphores;
	struct macho_task_control control;
	struct macho_endpoint *bootstrap;
	struct macho_endpoint *debug_control;
	struct macho_endpoint *task_access;
	struct macho_endpoint *task_lifetime;
	struct macho_watch_target *watch_target;
	u32 watch_assertions;
	u64 watch_transitions;
	struct macho_ool_right registered_ports[MACH_REGISTERED_PORT_COUNT];
	struct macho_restartable_ranges *restartable;
	unsigned long restartable_min, restartable_max;
	struct idr ports;
	DECLARE_HASHTABLE(port_by_obj, 8);
	u8 *generations;
	u32 port_table_end;
	u32 base_latency, base_throughput;
	u32 conclave_mb;
	u16 task_refs, host_refs;
	u32 pidversion;
	u64 ledger_id;
	u8 executable_uuid[16];
	bool record_event;
	bool system_mount_authority, recovery_image;
	enum macho_recovery_service_role service_receiver;
	u64 recovery_proxy_uniqueid;
	u64 parent_uniqueid;
	u64 retired_utime_base, retired_stime_base;
	unsigned long reported_rss_peak;
	unsigned long reported_internal_peak, reported_external_peak, reported_reusable_peak;
	u32 clock_names[MACHO_PORT_CLOCK_END];
	u32 bank_voucher;
};

static inline struct macho_ipc_port *macho_port_find(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port = idr_find(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);

	if (port && READ_ONCE(port->receive_pending) && !READ_ONCE(port->refs))
		return NULL;
	return port && READ_ONCE(port->name) == name ? port : NULL;
}

static inline struct macho_ipc_port *macho_port_find_send_rcu(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *port;

	RCU_LOCKDEP_WARN(!rcu_read_lock_held(),
			 "macho_port_find_send_rcu() without rcu_read_lock()");
	if (unlikely(name < (MACH_PORT_FIRST_INDEX << MACH_PORT_INDEX_SHIFT) ||
		     name == U32_MAX))
		return NULL;
	port = idr_find(&ipc->ports, name >> MACH_PORT_INDEX_SHIFT);
	if (!port || READ_ONCE(port->name) != name ||
	    !READ_ONCE(port->refs) || READ_ONCE(port->send_once) ||
	    READ_ONCE(port->rpc_detached))
		return NULL;
	return port;
}

static inline struct macho_msg_header macho_reply_header(const struct macho_rpc *rpc,
							 s32 request_id, u32 size)
{
	return (struct macho_msg_header) {
		.bits = MACH_MSG_TYPE_PORT_SEND_ONCE << 8,
		.size = size,
		.local = rpc->reply_name,
		.id = request_id + MIG_REPLY_ID_OFFSET,
	};
}

/* Core Mach IPC helpers shared with fs/macho_vm.c and fs/macho_iokit.c. */
struct macho_task_target {
	struct task_struct *leader, *thread;
	struct mm_struct *mm;
	struct macho_ipc *ipc;
};

/* A successful lookup holds the target's exec read lock until put. */
u32 macho_task_target_get(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			  u32 name, enum macho_port_kind required,
			  struct macho_task_target *target);
void macho_task_target_put(struct macho_task_target *target);
void macho_task_control_init(struct macho_ipc *ipc);
void macho_task_control_destroy(struct macho_ipc *ipc);
void macho_task_exception_inherit(struct macho_ipc *ipc, struct macho_ipc *parent);
u32 macho_exception_action_validate(u32 mask, u32 port_name, u32 behavior,
				    u32 flavor);
void macho_task_exception_install(struct macho_ipc *ipc, u32 mask,
				  const struct macho_exception_action *action);
int macho_task_hold_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, s32 id);
int macho_exception_prepare(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			    s32 id, u32 size, bool setting, bool returning,
			    u32 *mask_out, struct macho_exception_action *replacement,
			    struct macho_msg **msg_out, bool *rpc_replied);
int macho_exception_commit(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			   s32 id, struct mutex *lock,
			   struct macho_exception_action *actions,
			   u32 mask, bool setting, bool returning,
			   struct macho_exception_action *replacement,
			   struct macho_msg *msg);
int macho_task_exception_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      s32 id, u32 size);
int macho_host_exception_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      s32 id, u32 size, bool host_priv);
bool macho_task_exception_snapshot(struct mm_struct *mm, u32 code,
				    struct macho_exception_action *action);
int macho_exception_port_copyin(struct macho_ipc *ipc,
				const struct macho_port_descriptor *desc,
				struct macho_exception_action *action);
void macho_thread_stop_synchronize(struct task_struct *thread);
struct macho_endpoint *macho_endpoint_alloc(void);
void macho_endpoint_put(struct macho_endpoint *endpoint);
struct macho_endpoint *macho_send_hold(struct macho_endpoint *endpoint);
struct macho_endpoint *macho_make_send_hold(struct macho_endpoint *endpoint);
void macho_send_drop(struct macho_endpoint *endpoint);
u32 macho_endpoint_send_name(struct macho_ipc *ipc, struct macho_endpoint *endpoint,
			     bool send_once, bool *added);
void macho_transfer_port_put(struct macho_ipc *ipc, u32 name);
struct macho_io_async {
	struct macho_endpoint *wake;
	u64 references[8];
	u32 reference_count;
};
int macho_io_async_send(const struct macho_io_async *async, struct mm_struct *owner,
			u32 result, const u64 *words, u32 count);
int macho_endpoint_enqueue(struct macho_endpoint *endpoint, struct macho_msg *msg,
			   bool bypass_qlimit, struct macho_watch_wait *wait);
unsigned int macho_endpoint_name_locked(struct macho_ipc *ipc,
					struct macho_endpoint *endpoint,
					bool receive, bool send_once);
struct macho_msg *macho_msg_alloc(unsigned int size);
struct macho_msg *macho_msg_alloc_kernel(unsigned int size);
void macho_msg_free(struct macho_msg *msg);
int macho_msg_receive(struct macho_ipc *ipc, void __user *buffer,
		      u32 capacity, u32 name, u32 options, u32 timeout);
void macho_port_remove(struct macho_ipc *ipc, struct macho_ipc_port *port, u32 name);
int macho_rpc_reply_with_endpoint(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				  const void *data, unsigned int size,
				  enum macho_port_kind transferred_kind, u64 value,
				  struct macho_endpoint *transfer,
				  struct macho_endpoint *registration_send);
int macho_rpc_reply(struct macho_ipc *ipc, const struct macho_rpc *rpc,
		    const void *data, unsigned int size,
		    enum macho_port_kind transferred_kind, u64 value);
int macho_rpc_error(struct macho_ipc *ipc, const struct macho_rpc *rpc,
		    s32 request_id, u32 error);
struct task_struct *macho_get_live_thread(struct task_struct *task);
bool macho_task_name_thread_matches(struct task_struct *thread, const struct cred *cred,
				    u32 version);
bool macho_task_name_allowed(struct task_struct *task, const struct cred *target);

/* Mach VM and memory-entry operations (fs/macho_vm.c). */
void macho_memory_entry_put(struct macho_memory_entry *entry);
bool macho_is_memory_entry(const struct file *file);
int macho_make_memory_entry_64(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_memory_entry_purgable_control_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					    u32 size);
int macho_memory_entry_ownership_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_memory_entry_get_page_counts_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					   u32 size);
int macho_vm_allocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_deallocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_protect_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_inherit_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_read_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_read_list_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_write_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_region_recurse_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_region_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_copy_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_read_overwrite_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_msync_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_behavior_set_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_map_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_machine_attribute_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_remap_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_purgable_control_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_info_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_range_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_remap_new_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
long macho_vm_map_anon(struct macho_ipc *ipc, u32 task,
		       unsigned long __user *out, unsigned long size,
		       u32 mach_flags, u32 prot, unsigned long mask);
long macho_vm_map_trap(struct macho_ipc *ipc, const struct pt_regs *regs);
long macho_vm_protect_trap(struct macho_ipc *ipc, const struct pt_regs *regs);
long macho_vm_purgable_control_trap(struct macho_ipc *ipc, const struct pt_regs *regs);
long macho_vm_deallocate(struct macho_ipc *ipc, u32 task,
			 unsigned long addr, unsigned long size);

/* IOKit registry and UserClient operations (fs/macho_iokit.c). */
bool macho_io_registry_port(enum macho_port_kind kind);
struct macho_io_service *macho_io_pci_service_create(u64 entry_id, const struct pci_dev *dev,
						     const char *model);
/*
 * IO_SERVICE init borrows value and acquires the name's own reference;
 * abort/destroy release that reference. Its reply message keeps its reference
 * until free, including name reuse and failed copyout. Task-bound iterator
 * init instead adopts on successful name publication: abort leaves ownership
 * with the message, destroy releases it, and receive clears transferred_value.
 */
int macho_io_port_init(struct macho_ipc_port *port, enum macho_port_kind kind, u64 value);
void macho_io_port_publish(struct macho_ipc_port *port);
void macho_io_port_abort(struct macho_ipc_port *port);
void macho_io_port_destroy(struct macho_ipc_port *port, struct mm_struct *mm);
void macho_io_audio_owner_exit(struct mm_struct *mm);
void macho_io_port_detach(struct macho_ipc_port *port);
void macho_io_abort_transfer(enum macho_port_kind kind, u64 value);
bool macho_is_surface_port(const struct file *file);
struct macho_surface_backing *macho_io_surface_lookup(struct macho_ipc *ipc, u32 id);
u32 macho_fb_cursor_memory_entry(struct macho_ipc *ipc, u64 start, u64 end,
				 struct macho_memory_entry *entry);
int macho_io_set_properties(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			    const struct macho_msg_header *header, enum macho_port_kind kind);
int macho_io_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
		 const struct macho_msg_header *header);
u32 macho_io_user_client_trap(struct macho_ipc *ipc, const struct pt_regs *regs);

/* Interactive Darwin QoS synchronization helpers (darwin/proc/sched.c). */
#define MACHO_SYNC_SPIN_ITERS	48U
bool macho_sched_task_is_interactive(const struct task_struct *p);
bool macho_sched_can_adaptive_spin(void);
void macho_sched_note_interactive_sync(const struct task_struct *waker,
				       const struct task_struct *wakee);
void macho_sched_wake_task(struct task_struct *p, bool sync);
void macho_sched_wake_task_sync(struct task_struct *p);

#endif /* _FS_MACHO_IPC_INTERNAL_H */
