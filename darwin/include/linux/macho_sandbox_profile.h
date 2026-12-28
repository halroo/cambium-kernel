/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SANDBOX_PROFILE_H
#define _LINUX_MACHO_SANDBOX_PROFILE_H

#include <linux/refcount.h>
#include <linux/types.h>

struct mm_struct;

#define MACHO_SANDBOX_PROFILE_MIN_BYTES	16U
#define MACHO_SANDBOX_PROFILE_MAX_BYTES	(1024U * 1024U)
#define MACHO_SANDBOX_OP_COUNT		200U
#define MACHO_SANDBOX_MAX_NODES		32768U
#define MACHO_SANDBOX_OP_NAME_MAX	53U

#define MACHO_SANDBOX_FLAG_DISABLE_CALLOUTS	0x0001U
#define MACHO_SANDBOX_VALID_FLAGS		0x701fU

#define MACHO_SB_EVAL_DENY			0
#define MACHO_SB_EVAL_ALLOW			1
#define MACHO_SB_EVAL_ALLOW_NO_SANDBOX		2

/* Target relationship bitmask bits for filter 0x0e / 0x8e (1..7). */
#define MACHO_SB_TARGET_SELF			(1U << 1)
#define MACHO_SB_TARGET_PGRP			(1U << 2)
#define MACHO_SB_TARGET_OTHERS			(1U << 3)
#define MACHO_SB_TARGET_CHILDREN		(1U << 4)
#define MACHO_SB_TARGET_SAME_SANDBOX		(1U << 5)
#define MACHO_SB_TARGET_INITPROC		(1U << 6)
#define MACHO_SB_TARGET_PLATFORM_BINARY		(1U << 7)

/* Endpoint proto_mask bits for filters 0x08 (local) and 0x09 (remote). */
#define MACHO_SB_EP_IPV4			0x01U
#define MACHO_SB_EP_IPV6			0x02U
#define MACHO_SB_EP_TCP				0x04U
#define MACHO_SB_EP_UDP				0x08U

#define MACHO_SB_REMOTE_TCP_LOCALHOST		0x0107U
#define MACHO_SB_REMOTE_UDP_LOCALHOST		0x010bU

/* Stable evaluator IDs. Compiled profiles can have a different wire order. */
enum macho_sandbox_op {
	MACHO_SB_OP_DEFAULT = 0,
	MACHO_SB_OP_APPLEEVENT_SEND = 1,
	MACHO_SB_OP_AUTH_RIGHT_OBTAIN = 2,
	MACHO_SB_OP_BOOT_ARG_SET = 3,
	MACHO_SB_OP_CONSUME_EXTENSION = 4,
	MACHO_SB_OP_DEVICE_ALL = 5,
	MACHO_SB_OP_DEVICE_CAMERA = 6,
	MACHO_SB_OP_DEVICE_MICROPHONE = 7,
	MACHO_SB_OP_DARWIN_NOTIFICATION_POST = 8,
	MACHO_SB_OP_DISTRIBUTED_NOTIFICATION_POST = 9,
	MACHO_SB_OP_DYNAMIC_CODE_GENERATION = 10,
	MACHO_SB_OP_FILE_ALL = 11,
	MACHO_SB_OP_FILE_CHROOT = 12,
	MACHO_SB_OP_FILE_CLONE = 13,
	MACHO_SB_OP_FILE_GRAFT = 14,
	MACHO_SB_OP_FILE_IOCTL = 15,
	MACHO_SB_OP_FILE_ISSUE_EXTENSION = 16,
	MACHO_SB_OP_FILE_LINK = 17,
	MACHO_SB_OP_FILE_LOCK = 18,
	MACHO_SB_OP_FILE_MAP_EXECUTABLE = 19,
	MACHO_SB_OP_FILE_MKNOD = 20,
	MACHO_SB_OP_FILE_MOUNT = 21,
	MACHO_SB_OP_FILE_MOUNT_UPDATE = 22,
	MACHO_SB_OP_FILE_READ_ALL = 23,
	MACHO_SB_OP_FILE_READ_DATA = 24,
	MACHO_SB_OP_FILE_READ_METADATA = 25,
	MACHO_SB_OP_FILE_READ_XATTR = 26,
	MACHO_SB_OP_FILE_REVOKE = 27,
	MACHO_SB_OP_FILE_SEARCH = 28,
	MACHO_SB_OP_FILE_TEST_EXISTENCE = 29,
	MACHO_SB_OP_FILE_UNGRAFT = 30,
	MACHO_SB_OP_FILE_UNMOUNT = 31,
	MACHO_SB_OP_FILE_WRITE_ALL = 32,
	MACHO_SB_OP_FILE_WRITE_ACL = 33,
	MACHO_SB_OP_FILE_WRITE_CREATE = 34,
	MACHO_SB_OP_FILE_WRITE_DATA = 35,
	MACHO_SB_OP_FILE_WRITE_FINDERINFO = 36,
	MACHO_SB_OP_FILE_WRITE_FLAGS = 37,
	MACHO_SB_OP_FILE_WRITE_MODE = 38,
	MACHO_SB_OP_FILE_WRITE_OWNER = 39,
	MACHO_SB_OP_FILE_WRITE_SETUGID = 40,
	MACHO_SB_OP_FILE_WRITE_TIMES = 41,
	MACHO_SB_OP_FILE_WRITE_UNLINK = 42,
	MACHO_SB_OP_FILE_WRITE_XATTR = 43,
	MACHO_SB_OP_FS_QUOTA_ALL = 44,
	MACHO_SB_OP_FS_QUOTA_GET = 45,
	MACHO_SB_OP_FS_QUOTA_ON = 46,
	MACHO_SB_OP_FS_QUOTA_OFF = 47,
	MACHO_SB_OP_FS_QUOTA_SET_ALL = 48,
	MACHO_SB_OP_FS_QUOTA_SET_LIMITS = 49,
	MACHO_SB_OP_FS_QUOTA_SET_USAGE = 50,
	MACHO_SB_OP_FS_QUOTA_STAT = 51,
	MACHO_SB_OP_FS_QUOTA_SYNC = 52,
	MACHO_SB_OP_FS_RENAME = 53,
	MACHO_SB_OP_FS_SNAPSHOT_ALL = 54,
	MACHO_SB_OP_FS_SNAPSHOT_CREATE = 55,
	MACHO_SB_OP_FS_SNAPSHOT_DELETE = 56,
	MACHO_SB_OP_FS_SNAPSHOT_MOUNT = 57,
	MACHO_SB_OP_FS_SNAPSHOT_REVERT = 58,
	MACHO_SB_OP_GENERIC_ISSUE_EXTENSION = 59,
	MACHO_SB_OP_QTN_USER = 60,
	MACHO_SB_OP_HID_CONTROL = 61,
	MACHO_SB_OP_IOKIT_ALL = 62,
	MACHO_SB_OP_IOKIT_GET_PROPERTIES = 63,
	MACHO_SB_OP_IOKIT_ISSUE_EXTENSION = 64,
	MACHO_SB_OP_IOKIT_OPEN_ALL = 65,
	MACHO_SB_OP_IOKIT_OPEN_USER_CLIENT = 66,
	MACHO_SB_OP_IOKIT_OPEN_SERVICE = 67,
	MACHO_SB_OP_IOKIT_SET_PROPERTIES = 68,
	MACHO_SB_OP_IPC_ALL = 69,
	MACHO_SB_OP_IPC_POSIX_ALL = 70,
	MACHO_SB_OP_IPC_POSIX_SEM_ALL = 71,
	MACHO_SB_OP_IPC_POSIX_SEM_CREATE = 72,
	MACHO_SB_OP_IPC_POSIX_SEM_OPEN = 73,
	MACHO_SB_OP_IPC_POSIX_SEM_POST = 74,
	MACHO_SB_OP_IPC_POSIX_SEM_UNLINK = 75,
	MACHO_SB_OP_IPC_POSIX_SEM_WAIT = 76,
	MACHO_SB_OP_IPC_POSIX_SHM_ALL = 77,
	MACHO_SB_OP_IPC_POSIX_SHM_READ_DATA = 78,
	MACHO_SB_OP_IPC_POSIX_SHM_WRITE_ALL = 79,
	MACHO_SB_OP_IPC_POSIX_SHM_WRITE_CREATE = 80,
	MACHO_SB_OP_IPC_POSIX_SHM_WRITE_DATA = 81,
	MACHO_SB_OP_IPC_POSIX_SHM_WRITE_UNLINK = 82,
	MACHO_SB_OP_IPC_SYSV_ALL = 83,
	MACHO_SB_OP_IPC_SYSV_MSG = 84,
	MACHO_SB_OP_IPC_SYSV_SEM = 85,
	MACHO_SB_OP_IPC_SYSV_SHM = 86,
	MACHO_SB_OP_JOB_CREATION = 87,
	MACHO_SB_OP_LSOPEN = 88,
	MACHO_SB_OP_MACH_ALL = 89,
	MACHO_SB_OP_MACH_BOOTSTRAP = 90,
	MACHO_SB_OP_MACH_CROSS_DOMAIN_LOOKUP = 91,
	MACHO_SB_OP_MACH_DERIVE_PORT = 92,
	MACHO_SB_OP_MACH_HOST_ALL = 93,
	MACHO_SB_OP_MACH_HOST_EXCEPTION_PORT_SET = 94,
	MACHO_SB_OP_MACH_HOST_SPECIAL_PORT_SET = 95,
	MACHO_SB_OP_MACH_ISSUE_EXTENSION = 96,
	MACHO_SB_OP_MACH_LOOKUP = 97,
	MACHO_SB_OP_MACH_PRIV_ALL = 98,
	MACHO_SB_OP_MACH_PRIV_HOST_PORT = 99,
	MACHO_SB_OP_MACH_PRIV_TASK_PORT = 100,
	MACHO_SB_OP_MACH_REGISTER = 101,
	MACHO_SB_OP_MACH_TASK_ALL = 102,
	MACHO_SB_OP_MACH_TASK_EXCEPTION_PORT_SET = 103,
	MACHO_SB_OP_MACH_TASK_INSPECT = 104,
	MACHO_SB_OP_MACH_TASK_NAME = 105,
	MACHO_SB_OP_MACH_TASK_READ = 106,
	MACHO_SB_OP_MACH_TASK_SPECIAL_PORT_ALL = 107,
	MACHO_SB_OP_MACH_TASK_SPECIAL_PORT_GET = 108,
	MACHO_SB_OP_MACH_TASK_SPECIAL_PORT_SET = 109,
	MACHO_SB_OP_NECP_CLIENT_OPEN = 110,
	MACHO_SB_OP_NETWORK_ALL = 111,
	MACHO_SB_OP_NETWORK_INBOUND = 112,
	MACHO_SB_OP_NETWORK_BIND = 113,
	MACHO_SB_OP_NETWORK_OUTBOUND = 114,
	MACHO_SB_OP_NVRAM_ALL = 115,
	MACHO_SB_OP_NVRAM_DELETE = 116,
	MACHO_SB_OP_NVRAM_GET = 117,
	MACHO_SB_OP_NVRAM_SET = 118,
	MACHO_SB_OP_OPENDIRECTORY_USER_MODIFY = 119,
	MACHO_SB_OP_PROCESS_ALL = 120,
	MACHO_SB_OP_PROCESS_CODESIGNING = 121,
	MACHO_SB_OP_PROCESS_EXEC_ALL = 122,
	MACHO_SB_OP_PROCESS_EXEC_INTERPRETER = 123,
	MACHO_SB_OP_PROCESS_FORK = 124,
	MACHO_SB_OP_PROCESS_INFO_ALL = 125,
	MACHO_SB_OP_PROCESS_INFO_CODESIGNATURE = 126,
	MACHO_SB_OP_PROCESS_INFO_DIRTYCONTROL = 127,
	MACHO_SB_OP_PROCESS_INFO_LEDGER = 128,
	MACHO_SB_OP_PROCESS_INFO_LISTPIDS = 129,
	MACHO_SB_OP_PROCESS_INFO_PIDINFO = 130,
	MACHO_SB_OP_PROCESS_INFO_PIDFDINFO = 131,
	MACHO_SB_OP_PROCESS_INFO_PIDFILEPORTINFO = 132,
	MACHO_SB_OP_PROCESS_INFO_RUSAGE = 133,
	MACHO_SB_OP_PROCESS_INFO_SANDBOX_CONTAINER = 134,
	MACHO_SB_OP_PROCESS_INFO_SETCONTROL = 135,
	MACHO_SB_OP_PROCESS_IOPOLICY_ALL = 136,
	MACHO_SB_OP_PROCESS_IOPOLICY_GET = 137,
	MACHO_SB_OP_PROCESS_IOPOLICY_SET = 138,
	MACHO_SB_OP_PROCESS_LEGACY_CS_ALL = 139,
	MACHO_SB_OP_PROCESS_LEGACY_CS_BLOB_GET = 140,
	MACHO_SB_OP_PROCESS_LEGACY_CS_CDHASH_GET = 141,
	MACHO_SB_OP_PROCESS_LEGACY_CS_ENTITLEMENTS_BLOB_GET = 142,
	MACHO_SB_OP_PROCESS_LEGACY_CS_ENTITLEMENTS_DER_BLOB_GET = 143,
	MACHO_SB_OP_PROCESS_LEGACY_CS_IDENTITY_GET = 144,
	MACHO_SB_OP_PROCESS_LEGACY_CS_STATUS_ALL = 145,
	MACHO_SB_OP_PROCESS_LEGACY_CS_STATUS_GET = 146,
	MACHO_SB_OP_PROCESS_LEGACY_CS_STATUS_SET = 147,
	MACHO_SB_OP_PROCESS_LEGACY_CS_TEAMID_GET = 148,
	MACHO_SB_OP_PROCESS_LEGACY_CS_TEXT_OFFSET_GET = 149,
	MACHO_SB_OP_PSEUDO_TTY = 150,
	MACHO_SB_OP_SANDBOX_CHECK = 151,
	MACHO_SB_OP_SIGNAL = 152,
	MACHO_SB_OP_SOCKET_IOCTL = 153,
	MACHO_SB_OP_SOCKET_OPTION_ALL = 154,
	MACHO_SB_OP_SOCKET_OPTION_GET = 155,
	MACHO_SB_OP_SOCKET_OPTION_SET = 156,
	MACHO_SB_OP_SYSCALL_ALL = 157,
	MACHO_SB_OP_SYSCALL_UNIX = 158,
	MACHO_SB_OP_SYSCALL_MACH = 159,
	MACHO_SB_OP_SYSCALL_MIG = 160,
	MACHO_SB_OP_SYSCTL_ALL = 161,
	MACHO_SB_OP_SYSCTL_READ = 162,
	MACHO_SB_OP_SYSCTL_WRITE = 163,
	MACHO_SB_OP_SYSTEM_ALL = 164,
	MACHO_SB_OP_SYSTEM_ACCT = 165,
	MACHO_SB_OP_SYSTEM_AUDIT = 166,
	MACHO_SB_OP_SYSTEM_AUTOMOUNT = 167,
	MACHO_SB_OP_SYSTEM_DEBUG = 168,
	MACHO_SB_OP_SYSTEM_FCNTL = 169,
	MACHO_SB_OP_SYSTEM_FSCTL = 170,
	MACHO_SB_OP_SYSTEM_INFO = 171,
	MACHO_SB_OP_SYSTEM_KAS_INFO = 172,
	MACHO_SB_OP_SYSTEM_KEXT_ALL = 173,
	MACHO_SB_OP_SYSTEM_KEXT_LOAD = 174,
	MACHO_SB_OP_SYSTEM_KEXT_UNLOAD = 175,
	MACHO_SB_OP_SYSTEM_KEXT_QUERY = 176,
	MACHO_SB_OP_SYSTEM_MAC_ALL = 177,
	MACHO_SB_OP_SYSTEM_MAC_LABEL = 178,
	MACHO_SB_OP_SYSTEM_MAC_SYSCALL = 179,
	MACHO_SB_OP_SYSTEM_MEMORYSTATUS_CONTROL = 180,
	MACHO_SB_OP_SYSTEM_NECP_CLIENT_ACTION = 181,
	MACHO_SB_OP_SYSTEM_NFSSVC = 182,
	MACHO_SB_OP_SYSTEM_PACKAGE_CHECK = 183,
	MACHO_SB_OP_SYSTEM_PRIVILEGE = 184,
	MACHO_SB_OP_SYSTEM_REBOOT = 185,
	MACHO_SB_OP_SYSTEM_SCHED = 186,
	MACHO_SB_OP_SYSTEM_SET_TIME = 187,
	MACHO_SB_OP_SYSTEM_SOCKET = 188,
	MACHO_SB_OP_SYSTEM_SUSPEND_RESUME = 189,
	MACHO_SB_OP_SYSTEM_SWAP = 190,
	MACHO_SB_OP_USER_PREFERENCE_ALL = 191,
	MACHO_SB_OP_USER_PREFERENCE_READ = 192,
	MACHO_SB_OP_MANAGED_PREFERENCE_READ = 193,
	MACHO_SB_OP_USER_PREFERENCE_WRITE = 194,
	MACHO_SB_OP_EXCEPTION_ENTITLEMENT = 195,
	MACHO_SB_OP_STORAGE_CLASS_MAP = 196,
	MACHO_SB_OP_PROCESS_EXEC_UPDATE_LABEL = 197,
	MACHO_SB_OP_QTN_EXEC = 198,
	MACHO_SB_OP_QTN_EXEC_NO_QUARANTINE = 199,
};

struct macho_sandbox_profile;

struct macho_sandbox_eval_ctx {
	const char *path;
	size_t path_len;
	bool has_path;

	const char *alt_path;
	size_t alt_path_len;
	bool has_alt_path;

	const char *mount_path;
	size_t mount_path_len;
	bool has_mount_path;

	const char *xattr_name;
	size_t xattr_name_len;
	bool has_xattr_name;

	const char *posix_name;
	size_t posix_name_len;
	bool has_posix_name;

	const char *global_name;
	size_t global_name_len;
	bool has_global_name;

	const char *local_name;
	size_t local_name_len;
	bool has_local_name;

	const char *xpc_name;
	size_t xpc_name_len;
	bool has_xpc_name;

	/* Local & remote IP endpoint descriptors (0x08 / 0x09). */
	u8 local_proto;
	bool local_is_localhost;
	u16 local_port;
	bool has_local_ep;

	u8 remote_proto;
	bool remote_is_localhost;
	u16 remote_port;
	bool has_remote_ep;

	/* Legacy shorthand kept compatible with remote_proto_host callers. */
	u16 remote_proto_host;
	bool has_remote_localhost;

	const char *control_name;
	size_t control_name_len;
	bool has_control_name;

	/* Socket creation / option domain, type, protocol, level, optname. */
	u16 sock_domain;
	bool has_sock_domain;
	u16 sock_type;
	bool has_sock_type;
	u16 sock_proto;
	bool has_sock_proto;
	u16 sockopt_level;
	bool has_sockopt_level;
	u16 sockopt_name;
	bool has_sockopt_name;

	/* Target relationship bitmask (MACHO_SB_TARGET_*) and legacy target_self. */
	bool target_self;
	u16 target_mask;
	bool has_target_mask;
	const struct mm_struct *target_mm;
	int target_restricted;
	int target_platform_binary;
	bool target_is_initproc;
	bool target_sandboxed;
	bool has_target_attrs;

	u16 sem_owner_mask;
	bool has_sem_owner_mask;

	u16 fsctl_cmd;
	bool has_fsctl_cmd;

	u16 ioctl_cmd;
	bool has_ioctl_cmd;

	u16 fcntl_cmd;
	bool has_fcntl_cmd;

	/* IOKit class ancestry chains, property key, and user-client type. */
	const char * const *iokit_classes;
	size_t iokit_class_count;
	const char * const *iokit_conn_classes;
	size_t iokit_conn_class_count;
	const char *iokit_prop;
	size_t iokit_prop_len;
	bool has_iokit_prop;
	u16 iokit_uc_type;
	bool has_iokit_uc_type;
	u16 iokit_method;
	bool has_iokit_method;

	const char *issue_ext_class;
	size_t issue_ext_class_len;
	bool has_issue_ext_class;

	const char *right_name;
	size_t right_name_len;
	bool has_right_name;

	const char *pref_domain;
	size_t pref_domain_len;
	bool has_pref_domain;

	const char *ae_dest;
	size_t ae_dest_len;
	bool has_ae_dest;

	const char *kext_bundle_id;
	size_t kext_bundle_id_len;
	bool has_kext_bundle_id;

	const char *info_type;
	size_t info_type_len;
	bool has_info_type;

	const char *notif_name;
	size_t notif_name_len;
	bool has_notif_name;
	bool notif_has_payload;

	const char *storage_class;
	size_t storage_class_len;
	bool has_storage_class;

	const char *proc_path;
	size_t proc_path_len;
	bool has_proc_path;

	const char *mac_policy;
	size_t mac_policy_len;
	bool has_mac_policy;
	u16 mac_syscall_nr;
	bool has_mac_syscall_nr;

	umode_t vnode_mode;
	bool has_vnode_mode;
	bool vnode_is_tty;
	u16 vnode_major;
	u16 vnode_minor;
	bool has_vnode_rdev;
	u32 file_attr_mask;

	const char *sysctl_name;
	size_t sysctl_name_len;
	bool has_sysctl_name;

	int subject_restricted;
	int subject_platform_binary;
	bool subject_is_initproc;
	bool subject_sandboxed;

	u16 reboot_flags;
	bool has_reboot_flags;

	bool ext_token_bound;
	bool has_ext_token_bound;

	const char *nvram_var;
	size_t nvram_var_len;
	bool has_nvram_var;

	u16 unix_syscall;
	bool has_unix_syscall;

	u16 mach_trap;
	bool has_mach_trap;

	u16 mig_routine;
	bool has_mig_routine;

	u64 state_flags;

	const struct mm_struct *subject_mm;

	bool (*has_extension)(const struct macho_sandbox_eval_ctx *ctx,
			      const char *ext_class, size_t class_len);
	bool (*has_extension_ancestor)(const struct macho_sandbox_eval_ctx *ctx);
	const void *ext_priv;

	bool (*has_ancestor_entitlement)(const struct macho_sandbox_eval_ctx *ctx,
					 const char *key, size_t key_len);
	bool (*has_responsible_entitlement)(const struct macho_sandbox_eval_ctx *ctx,
					    const char *key, size_t key_len);
	bool (*has_target_entitlement)(const struct macho_sandbox_eval_ctx *ctx,
				       const char *key, size_t key_len);
	const void *proc_priv;
	const void *target_priv;
};

struct macho_sandbox_root_diag {
	u16 node_idx;
	u8 node_tag;
	u8 node_code;
	int error;
};

struct macho_sandbox_node_diag {
	u8 tag;
	u8 filter;
	u64 incompatible_type_mask;
};

struct macho_sandbox_diag {
	bool roots_reached;
	bool acyclic;
	u16 decoded_nodes;
	u16 incompatible_nodes;
	u16 rejected_ops;
	const char *early_reason;
	int early_index;
	struct macho_sandbox_root_diag ops[MACHO_SANDBOX_OP_COUNT];
	struct macho_sandbox_node_diag nodes[MACHO_SANDBOX_MAX_NODES];
};

struct macho_sandbox_profile *macho_sandbox_profile_parse(const void *data,
							  size_t len,
							  struct macho_sandbox_diag *diag);
bool macho_sandbox_builtin_profile_exists(const char *name);
struct macho_sandbox_profile *macho_sandbox_profile_builtin(const char *name);
int macho_sandbox_profile_state_flag_index(const struct macho_sandbox_profile *profile,
					   const char *flag_name);

void macho_sandbox_profile_get(struct macho_sandbox_profile *profile);
void macho_sandbox_profile_put(struct macho_sandbox_profile *profile);

const char *macho_sandbox_op_name(unsigned int op);
int macho_sandbox_op_by_name(const char *name);

bool macho_sandbox_profile_op_uses_mount_path(const struct macho_sandbox_profile *profile,
					      unsigned int op);
bool macho_sandbox_profile_op_is_pure_subject(const struct macho_sandbox_profile *profile,
					      unsigned int op);
bool macho_sandbox_profile_op_is_baseline_allow(const struct macho_sandbox_profile *profile,
						unsigned int op);

/*
 * Returns MACHO_SB_EVAL_ALLOW (1) or MACHO_SB_EVAL_ALLOW_NO_SANDBOX (2) if
 * allowed, MACHO_SB_EVAL_DENY (0) if denied, or negative errno on error.
 */
int macho_sandbox_profile_eval_status(const struct macho_sandbox_profile *profile,
				      unsigned int op,
				      const struct macho_sandbox_eval_ctx *ctx);

/* Returns true if allowed, false if denied or error. */
bool macho_sandbox_profile_eval(const struct macho_sandbox_profile *profile,
				unsigned int op,
				const struct macho_sandbox_eval_ctx *ctx);

#endif /* _LINUX_MACHO_SANDBOX_PROFILE_H */
