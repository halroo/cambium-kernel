// SPDX-License-Identifier: GPL-2.0-only OR MIT
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#endif
#include <linux/ctype.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_sandbox_profile.h>
#include <linux/net.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/types.h>
#include <linux/unaligned.h>

#ifndef ALIGN
#define ALIGN(x, a)	(((x) + ((size_t)(a) - 1U)) & ~((size_t)(a) - 1U))
#endif

/* Wire node tags and terminal flags. */
#define SB_NODE_CONDITIONAL		0U
#define SB_NODE_TERMINAL		1U
#define SB_TERM_DENY			0x01U
#define SB_TERM_REPORT			0x04U
#define SB_TERM_NO_SANDBOX		0x08U
#define SB_TERM_INLINE_MOD		0x8000U
#define SB_TERM_OPERAND_VALID_MASK	0x802bU
#define SB_MOD_MESSAGE_FILTER		21U

/* Base conditional filter codes (0x01..0x7f; 0x80 bit selects regex / bitmask). */
#define SB_FILT_PATH			0x01U
#define SB_FILT_MOUNT_REL_PATH		0x02U
#define SB_FILT_XATTR			0x03U
#define SB_FILT_FILE_MODE		0x04U
#define SB_FILT_POSIX_IPC_NAME		0x05U
#define SB_FILT_GLOBAL_NAME		0x06U
#define SB_FILT_LOCAL_NAME		0x07U
#define SB_FILT_LOCAL_ENDPOINT		0x08U
#define SB_FILT_REMOTE_ENDPOINT		0x09U
#define SB_FILT_CONTROL_NAME		0x0aU
#define SB_FILT_SOCKET_DOMAIN		0x0bU
#define SB_FILT_SOCKET_TYPE		0x0cU
#define SB_FILT_SOCKET_PROTO		0x0dU
#define SB_FILT_TARGET			0x0eU
#define SB_FILT_FSCTL_CMD		0x0fU
#define SB_FILT_IOCTL_CMD		0x10U
#define SB_FILT_IOKIT_CLASS		0x11U
#define SB_FILT_IOKIT_PROPERTY		0x12U
#define SB_FILT_IOKIT_CONNECTION	0x13U
#define SB_FILT_DEVICE_MAJOR		0x14U
#define SB_FILT_DEVICE_MINOR		0x15U
#define SB_FILT_DEVICE_CONFORMS_TO	0x16U
#define SB_FILT_EXTENSION		0x17U
#define SB_FILT_EXTENSION_CLASS		0x18U
#define SB_FILT_AE_DEST			0x19U
#define SB_FILT_SYSTEM_ATTR		0x1aU
#define SB_FILT_AUTH_RIGHT		0x1bU
#define SB_FILT_PREF_DOMAIN		0x1cU
#define SB_FILT_VNODE_TYPE		0x1dU
#define SB_FILT_ENTITLEMENT_LOAD	0x1eU
#define SB_FILT_ENTITLEMENT_BOOL_VAL	0x1fU
#define SB_FILT_ENTITLEMENT_STR_VAL	0x20U
#define SB_FILT_KEXT_BUNDLE_ID		0x21U
#define SB_FILT_INFO_TYPE		0x22U
#define SB_FILT_NOTIFICATION_NAME	0x23U
#define SB_FILT_NOTIFICATION_PAYLOAD	0x24U
#define SB_FILT_SEMAPHORE_OWNER		0x25U
#define SB_FILT_SYSCTL_NAME		0x26U
#define SB_FILT_PROCESS_PATH		0x27U
#define SB_FILT_ROOTLESS_BOOT_DEVICE	0x28U
#define SB_FILT_ROOTLESS_DISK		0x29U
#define SB_FILT_SUBJECT_ATTR		0x2bU
#define SB_FILT_NVRAM_VAR		0x2dU
#define SB_FILT_CSR			0x2eU
#define SB_FILT_XPC_SERVICE_NAME	0x32U
#define SB_FILT_REBOOT_FLAGS		0x36U
#define SB_FILT_DATAVAULT_DISK		0x37U
#define SB_FILT_EXT_PATH_ANCESTOR	0x38U
#define SB_FILT_FILE_ATTR		0x39U
#define SB_FILT_STORAGE_CLASS		0x3aU
#define SB_FILT_STORAGE_CLASS_EXT	0x3bU
#define SB_FILT_IOKIT_USB_INTF_CLASS	0x3cU
#define SB_FILT_IOKIT_USB_INTF_SUBCLASS	0x3dU
#define SB_FILT_ANCESTOR_ENTITLEMENT	0x3fU
#define SB_FILT_UNIX_SYSCALL		0x41U
#define SB_FILT_TARGET_ENTITLEMENT	0x42U
#define SB_FILT_IOKIT_REG_ENTRY_ATTR	0x43U
#define SB_FILT_USER_INTENT_EXTENSION	0x44U
#define SB_FILT_STORAGE_CLASS_NAME	0x45U
#define SB_FILT_IOKIT_METHOD		0x49U
#define SB_FILT_IOKIT_TRAP		0x4aU
#define SB_FILT_MACH_TRAP		0x4bU
#define SB_FILT_MIG_ROUTINE		0x4cU
#define SB_FILT_IOKIT_UC_TYPE		0x4dU
#define SB_FILT_FCNTL_CMD		0x4eU
#define SB_FILT_SOCKOPT_LEVEL		0x4fU
#define SB_FILT_SOCKOPT_NAME		0x50U
#define SB_FILT_MAC_POLICY_NAME		0x51U
#define SB_FILT_MAC_SYSCALL_NR		0x52U
#define SB_FILT_STATE_FLAG		0x55U
#define SB_FILT_RESPONSIBLE_ENTITLEMENT	0x56U
#define SB_FILT_ENTITLEMENT		0x57U
#define SB_FILT_ENTITLEMENT_PRESENT	0x58U
#define SB_FILT_PROFILE_FLAG		0x5dU
#define SB_FILT_EXT_TOKEN_ATTR		0x63U
#define SB_FILT_TARGET_ATTR		0x67U
#define SB_FILT_EXCEPTION_ENTITLEMENT	0x68U

#define SB_PAT_STACK_MAX		32U
#define SB_RX_FAST_CODE_MAX		256U
#define SB_RX_FAST_MB_MAX		16U

static const char *const sb_op_names[MACHO_SANDBOX_OP_COUNT] = {
	[0] = "default",
	[1] = "appleevent-send",
	[2] = "authorization-right-obtain",
	[3] = "boot-arg-set",
	[4] = "consume-extension",
	[5] = "device*",
	[6] = "device-camera",
	[7] = "device-microphone",
	[8] = "darwin-notification-post",
	[9] = "distributed-notification-post",
	[10] = "dynamic-code-generation",
	[11] = "file*",
	[12] = "file-chroot",
	[13] = "file-clone",
	[14] = "file-graft",
	[15] = "file-ioctl",
	[16] = "file-issue-extension",
	[17] = "file-link",
	[18] = "file-lock",
	[19] = "file-map-executable",
	[20] = "file-mknod",
	[21] = "file-mount",
	[22] = "file-mount-update",
	[23] = "file-read*",
	[24] = "file-read-data",
	[25] = "file-read-metadata",
	[26] = "file-read-xattr",
	[27] = "file-revoke",
	[28] = "file-search",
	[29] = "file-test-existence",
	[30] = "file-ungraft",
	[31] = "file-unmount",
	[32] = "file-write*",
	[33] = "file-write-acl",
	[34] = "file-write-create",
	[35] = "file-write-data",
	[36] = "file-write-finderinfo",
	[37] = "file-write-flags",
	[38] = "file-write-mode",
	[39] = "file-write-owner",
	[40] = "file-write-setugid",
	[41] = "file-write-times",
	[42] = "file-write-unlink",
	[43] = "file-write-xattr",
	[44] = "fs-quota*",
	[45] = "fs-quota-get",
	[46] = "fs-quota-on",
	[47] = "fs-quota-off",
	[48] = "fs-quota-set*",
	[49] = "fs-quota-set-limits",
	[50] = "fs-quota-set-usage",
	[51] = "fs-quota-stat",
	[52] = "fs-quota-sync",
	[53] = "fs-rename",
	[54] = "fs-snapshot*",
	[55] = "fs-snapshot-create",
	[56] = "fs-snapshot-delete",
	[57] = "fs-snapshot-mount",
	[58] = "fs-snapshot-revert",
	[59] = "generic-issue-extension",
	[60] = "qtn-user",
	[61] = "hid-control",
	[62] = "iokit*",
	[63] = "iokit-get-properties",
	[64] = "iokit-issue-extension",
	[65] = "iokit-open*",
	[66] = "iokit-open-user-client",
	[67] = "iokit-open-service",
	[68] = "iokit-set-properties",
	[69] = "ipc*",
	[70] = "ipc-posix*",
	[71] = "ipc-posix-sem*",
	[72] = "ipc-posix-sem-create",
	[73] = "ipc-posix-sem-open",
	[74] = "ipc-posix-sem-post",
	[75] = "ipc-posix-sem-unlink",
	[76] = "ipc-posix-sem-wait",
	[77] = "ipc-posix-shm*",
	[78] = "ipc-posix-shm-read-data",
	[79] = "ipc-posix-shm-write*",
	[80] = "ipc-posix-shm-write-create",
	[81] = "ipc-posix-shm-write-data",
	[82] = "ipc-posix-shm-write-unlink",
	[83] = "ipc-sysv*",
	[84] = "ipc-sysv-msg",
	[85] = "ipc-sysv-sem",
	[86] = "ipc-sysv-shm",
	[87] = "job-creation",
	[88] = "lsopen",
	[89] = "mach*",
	[90] = "mach-bootstrap",
	[91] = "mach-cross-domain-lookup",
	[92] = "mach-derive-port",
	[93] = "mach-host*",
	[94] = "mach-host-exception-port-set",
	[95] = "mach-host-special-port-set",
	[96] = "mach-issue-extension",
	[97] = "mach-lookup",
	[98] = "mach-priv*",
	[99] = "mach-priv-host-port",
	[100] = "mach-priv-task-port",
	[101] = "mach-register",
	[102] = "mach-task*",
	[103] = "mach-task-exception-port-set",
	[104] = "mach-task-inspect",
	[105] = "mach-task-name",
	[106] = "mach-task-read",
	[107] = "mach-task-special-port*",
	[108] = "mach-task-special-port-get",
	[109] = "mach-task-special-port-set",
	[110] = "necp-client-open",
	[111] = "network*",
	[112] = "network-inbound",
	[113] = "network-bind",
	[114] = "network-outbound",
	[115] = "nvram*",
	[116] = "nvram-delete",
	[117] = "nvram-get",
	[118] = "nvram-set",
	[119] = "opendirectory-user-modify",
	[120] = "process*",
	[121] = "process-codesigning",
	[122] = "process-exec*",
	[123] = "process-exec-interpreter",
	[124] = "process-fork",
	[125] = "process-info*",
	[126] = "process-info-codesignature",
	[127] = "process-info-dirtycontrol",
	[128] = "process-info-ledger",
	[129] = "process-info-listpids",
	[130] = "process-info-pidinfo",
	[131] = "process-info-pidfdinfo",
	[132] = "process-info-pidfileportinfo",
	[133] = "process-info-rusage",
	[134] = "process-info-sandbox-container",
	[135] = "process-info-setcontrol",
	[136] = "process-iopolicy*",
	[137] = "process-iopolicy-get",
	[138] = "process-iopolicy-set",
	[139] = "process-legacy-codesigning*",
	[140] = "process-legacy-codesigning-blob-get",
	[141] = "process-legacy-codesigning-cdhash-get",
	[142] = "process-legacy-codesigning-entitlements-blob-get",
	[143] = "process-legacy-codesigning-entitlements-der-blob-get",
	[144] = "process-legacy-codesigning-identity-get",
	[145] = "process-legacy-codesigning-status*",
	[146] = "process-legacy-codesigning-status-get",
	[147] = "process-legacy-codesigning-status-set",
	[148] = "process-legacy-codesigning-teamid-get",
	[149] = "process-legacy-codesigning-text-offset-get",
	[150] = "pseudo-tty",
	[151] = "sandbox-check",
	[152] = "signal",
	[153] = "socket-ioctl",
	[154] = "socket-option*",
	[155] = "socket-option-get",
	[156] = "socket-option-set",
	[157] = "syscall*",
	[158] = "syscall-unix",
	[159] = "syscall-mach",
	[160] = "syscall-mig",
	[161] = "sysctl*",
	[162] = "sysctl-read",
	[163] = "sysctl-write",
	[164] = "system*",
	[165] = "system-acct",
	[166] = "system-audit",
	[167] = "system-automount",
	[168] = "system-debug",
	[169] = "system-fcntl",
	[170] = "system-fsctl",
	[171] = "system-info",
	[172] = "system-kas-info",
	[173] = "system-kext*",
	[174] = "system-kext-load",
	[175] = "system-kext-unload",
	[176] = "system-kext-query",
	[177] = "system-mac*",
	[178] = "system-mac-label",
	[179] = "system-mac-syscall",
	[180] = "system-memorystatus-control",
	[181] = "system-necp-client-action",
	[182] = "system-nfssvc",
	[183] = "system-package-check",
	[184] = "system-privilege",
	[185] = "system-reboot",
	[186] = "system-sched",
	[187] = "system-set-time",
	[188] = "system-socket",
	[189] = "system-suspend-resume",
	[190] = "system-swap",
	[191] = "user-preference*",
	[192] = "user-preference-read",
	[193] = "managed-preference-read",
	[194] = "user-preference-write",
	[195] = "exception-entitlement",
	[196] = "storage-class-map",
	[197] = "process-exec-update-label",
	[MACHO_SB_OP_QTN_EXEC] = "qtn-exec",
	[MACHO_SB_OP_QTN_EXEC_NO_QUARANTINE] = "qtn-exec-no-quarantine",
};

struct sb_pool_str {
	u32 off;
	u16 len;
};

struct sb_regex_mb {
	u16 pc;
	u16 after_pc;
	u16 soff;
	u8 slen;
};

struct sb_regex_v3 {
	u32 code_off;
	u16 code_len;
	u32 spool_off;
	u16 spool_len;
	u32 mb_first;
	u16 mb_count;
};

struct sb_node {
	u8 tag;
	u8 code;
	u8 is_cstr;
	u16 operand;
	u16 match_idx;
	u16 miss_idx;
	u32 payload_off;
	u16 payload_len;
	u16 aux_u16;
};

struct macho_sandbox_profile {
	refcount_t refs;
#ifdef __KERNEL__
	struct rcu_head rcu;
#endif
	u16 flags;
	u16 node_count;
	u16 regex_count;
	u16 indexed_policy_count;
	u8 pattern_var_count;
	u8 state_flag_count;
	u8 enabled_pflag_count;
	u8 tested_pflag_count;
	u8 op_count;
	u16 roots[MACHO_SANDBOX_OP_COUNT];
	bool op_uses_mount_path[MACHO_SANDBOX_OP_COUNT];
	bool op_uses_dynamic_proc[MACHO_SANDBOX_OP_COUNT];
	u32 pool_len;
	struct sb_regex_v3 *regexes;
	struct sb_regex_mb *regex_mbs;
	struct sb_pool_str *pattern_vars;
	struct sb_pool_str *state_flags;
	bool *tested_pflag_vals;
	struct sb_node *nodes;
	u8 *pool;
	u8 blob[];
};

const char *macho_sandbox_op_name(unsigned int op)
{
	if (op >= MACHO_SANDBOX_OP_COUNT)
		return NULL;
	return sb_op_names[op];
}

int macho_sandbox_op_by_name(const char *name)
{
	unsigned int i;

	if (!name)
		return -EINVAL;
	for (i = 0; i < MACHO_SANDBOX_OP_COUNT; i++) {
		if (!strcmp(name, sb_op_names[i]))
			return (int)i;
	}
	return -EINVAL;
}

static void *sb_alloc_zero(size_t size)
{
#ifdef __KERNEL__
	return kvzalloc(size, GFP_KERNEL);
#else
	return calloc(1, size);
#endif
}

static void sb_free_mem(void *ptr)
{
#ifdef __KERNEL__
	kvfree(ptr);
#else
	free(ptr);
#endif
}

static void *sb_alloc_atomic(size_t size)
{
#ifdef __KERNEL__
	return kzalloc(size, GFP_NOWAIT | __GFP_NOWARN);
#else
	return calloc(1, size);
#endif
}

static void sb_free_atomic(void *ptr)
{
#ifdef __KERNEL__
	kfree(ptr);
#else
	free(ptr);
#endif
}

#ifdef __KERNEL__
static void macho_sandbox_profile_free_rcu(struct rcu_head *rcu)
{
	struct macho_sandbox_profile *profile =
		container_of(rcu, struct macho_sandbox_profile, rcu);

	kvfree(profile);
}
#endif

void macho_sandbox_profile_get(struct macho_sandbox_profile *profile)
{
	if (profile)
		refcount_inc(&profile->refs);
}

void macho_sandbox_profile_put(struct macho_sandbox_profile *profile)
{
	if (!profile)
		return;
	if (refcount_dec_and_test(&profile->refs)) {
#ifdef __KERNEL__
		call_rcu(&profile->rcu, macho_sandbox_profile_free_rcu);
#else
		sb_free_mem(profile);
#endif
	}
}

int macho_sandbox_profile_state_flag_index(const struct macho_sandbox_profile *profile,
					   const char *flag_name)
{
	size_t flen;
	u8 i;

	if (!profile || !flag_name)
		return -EINVAL;
	flen = strlen(flag_name);
	for (i = 0; i < profile->state_flag_count; i++) {
		const struct sb_pool_str *s = &profile->state_flags[i];

		if (s->len == flen &&
		    !memcmp(profile->pool + s->off, flag_name, flen))
			return (int)i;
	}
	return -ENOENT;
}

static int sb_pool_slice(const u8 *pool, size_t pool_len, u16 idx,
			 u32 *out_off, u16 *out_len)
{
	size_t off = (size_t)idx * 8U;
	u16 plen;

	if (off + 2U > pool_len)
		return -EINVAL;
	plen = get_unaligned_le16(pool + off);
	if (!plen || plen > pool_len - off - 2U)
		return -EINVAL;
	*out_off = (u32)(off + 2U);
	*out_len = plen;
	return 0;
}

static bool sb_is_printable_cstr(const u8 *str, u16 pay_len)
{
	u16 i;

	if (pay_len < 2U || str[pay_len - 1U] != '\0')
		return false;
	for (i = 0; i < pay_len - 1U; i++) {
		if (str[i] < 0x20U || str[i] > 0x7eU)
			return false;
	}
	return true;
}

static int sb_validate_ascii_cstr(const u8 *pool, size_t pool_len, u16 idx,
				  u32 *out_off, u16 *out_strlen)
{
	u32 pay_off;
	u16 pay_len;
	const u8 *str;
	int ret;

	ret = sb_pool_slice(pool, pool_len, idx, &pay_off, &pay_len);
	if (ret)
		return ret;
	str = pool + pay_off;
	if (!sb_is_printable_cstr(str, pay_len))
		return -EINVAL;
	*out_off = pay_off;
	*out_strlen = pay_len - 1U;
	return 0;
}

static int sb_validate_pattern(const u8 *buf, u16 len, u8 pattern_var_count)
{
	u8 stack_bits[64];
	u8 *valid_pcs = stack_bits;
	size_t bitmap_bytes = ((size_t)len + 7U) / 8U;
	size_t pc = 0;
	int ret = 0;

	if (!len)
		return -EINVAL;
	if (bitmap_bytes > sizeof(stack_bits)) {
		valid_pcs = sb_alloc_zero(bitmap_bytes);
		if (!valid_pcs)
			return -ENOMEM;
	} else {
		memset(stack_bits, 0, bitmap_bytes);
	}

	while (pc < len) {
		u8 op = buf[pc];

		valid_pcs[pc >> 3] |= (u8)(1U << (pc & 7U));
		if (op == 0x00 || op == 0x05 || op == 0x06 ||
		    op == 0x07 || op == 0x0a || op == 0x0f) {
			pc += 1U;
		} else if (op == 0x01) {
			u16 var_idx;

			if (pc + 3U > len) {
				ret = -EINVAL;
				goto out;
			}
			var_idx = get_unaligned_le16(buf + pc + 1U);
			if (var_idx >= pattern_var_count) {
				ret = -EINVAL;
				goto out;
			}
			pc += 3U;
		} else if (op >= 0x10U && op <= 0x1fU) {
			u8 var_idx = op & 0x0fU;

			if (var_idx >= pattern_var_count) {
				ret = -EINVAL;
				goto out;
			}
			pc += 1U;
		} else if (op == 0x02 || op == 0x03) {
			if (pc + 2U > len || buf[pc + 1] == 0) {
				ret = -EINVAL;
				goto out;
			}
			pc += 2U;
		} else if (op == 0x04) {
			size_t run;

			if (pc + 2U > len) {
				ret = -EINVAL;
				goto out;
			}
			run = 65U + buf[pc + 1];
			if (pc + 2U + run > len ||
			    memchr(buf + pc + 2U, '\0', run)) {
				ret = -EINVAL;
				goto out;
			}
			pc += 2U + run;
		} else if (op == 0x08) {
			if (pc + 3U > len) {
				ret = -EINVAL;
				goto out;
			}
			pc += 3U;
		} else if (op == 0x09) {
			size_t run;

			if (pc + 3U > len) {
				ret = -EINVAL;
				goto out;
			}
			run = 321U + get_unaligned_le16(buf + pc + 1U);
			if (pc + 3U + run > len ||
			    memchr(buf + pc + 3U, '\0', run)) {
				ret = -EINVAL;
				goto out;
			}
			pc += 3U + run;
		} else if (op == 0x0b) {
			size_t k, j;

			if (pc + 2U > len) {
				ret = -EINVAL;
				goto out;
			}
			k = (size_t)(buf[pc + 1] & 0x7fU) + 1U;
			if (pc + 2U + 2U * k > len) {
				ret = -EINVAL;
				goto out;
			}
			for (j = 0; j < k; j++) {
				u8 lo = buf[pc + 2U + 2U * j];
				u8 hi = buf[pc + 3U + 2U * j];

				if (lo > hi) {
					ret = -EINVAL;
					goto out;
				}
			}
			pc += 2U + 2U * k;
		} else if (op >= 0x40U && op <= 0x7fU) {
			size_t run = (size_t)(op - 0x3fU);

			if (pc + 1U + run > len ||
			    memchr(buf + pc + 1U, '\0', run)) {
				ret = -EINVAL;
				goto out;
			}
			pc += 1U + run;
		} else if (op >= 0x80U) {
			pc += 1U;
		} else {
			ret = -EOPNOTSUPP;
			goto out;
		}
	}

	if (pc != len) {
		ret = -EINVAL;
		goto out;
	}

	/* Verify every forward branch lands on an instruction boundary. */
	pc = 0;
	while (pc < len) {
		u8 op = buf[pc];

		if (op == 0x00 || op == 0x05 || op == 0x06 ||
		    op == 0x07 || op == 0x0a || op == 0x0f ||
		    (op >= 0x10U && op <= 0x1fU)) {
			pc += 1U;
		} else if (op == 0x01) {
			pc += 3U;
		} else if (op == 0x02 || op == 0x03) {
			pc += 2U;
		} else if (op == 0x04) {
			pc += 2U + 65U + buf[pc + 1];
		} else if (op == 0x08) {
			size_t rel = get_unaligned_le16(buf + pc + 1U);
			size_t tgt = pc + 132U + rel;

			if (tgt >= len || !(valid_pcs[tgt >> 3] & (1U << (tgt & 7U)))) {
				ret = -EINVAL;
				goto out;
			}
			pc += 3U;
		} else if (op == 0x09) {
			pc += 3U + 321U + get_unaligned_le16(buf + pc + 1U);
		} else if (op == 0x0b) {
			size_t k = (size_t)(buf[pc + 1] & 0x7fU) + 1U;

			pc += 2U + 2U * k;
		} else if (op >= 0x40U && op <= 0x7fU) {
			pc += 1U + (size_t)(op - 0x3fU);
		} else {
			size_t tgt = pc + 2U + (size_t)(op & 0x7fU);

			if (tgt >= len || !(valid_pcs[tgt >> 3] & (1U << (tgt & 7U)))) {
				ret = -EINVAL;
				goto out;
			}
			pc += 1U;
		}
	}

out:
	if (valid_pcs != stack_bits)
		sb_free_mem(valid_pcs);
	return ret;
}

static bool sb_is_lower_hex(u8 c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static bool sb_match_canonical_uuid(const char *s, size_t rem)
{
	static const u8 hyphens[36] = {
		[8] = 1, [13] = 1, [18] = 1, [23] = 1,
	};
	size_t i;

	if (rem < 36U)
		return false;
	for (i = 0; i < 36U; i++) {
		u8 c = (u8)s[i];

		if (hyphens[i]) {
			if (c != '-')
				return false;
		} else if (!sb_is_lower_hex(c)) {
			return false;
		}
	}
	return true;
}

static bool sb_eval_pattern_var(const struct macho_sandbox_profile *profile,
				u16 var_idx, const char *input, size_t in_len,
				size_t *pos)
{
	const struct sb_pool_str *vs;
	const char *vname;

	if (var_idx >= profile->pattern_var_count)
		return false;
	vs = &profile->pattern_vars[var_idx];
	vname = (const char *)(profile->pool + vs->off);
	if (vs->len == 8U && !memcmp(vname, "any_uuid", 8U)) {
		if (sb_match_canonical_uuid(input + *pos, in_len - *pos)) {
			*pos += 36U;
			return true;
		}
	}
	return false;
}

static bool sb_eval_pattern(const struct macho_sandbox_profile *profile,
			    const u8 *buf, u16 len,
			    const char *input, size_t in_len)
{
	size_t stack[SB_PAT_STACK_MAX];
	size_t sp = 0;
	size_t pc = 0;
	size_t pos = 0;
	bool matched = true;
	bool retry_active = false;
	size_t retry_pc = 0;
	size_t retry_pos = 0;
	size_t retry_sp = 0;

	if (!input)
		return false;

	while (pc < len) {
		u8 op = buf[pc];

		if (op == 0x00) {
			matched = (pos == in_len);
			pc += 1U;
		} else if (op == 0x01) {
			u16 var_idx = get_unaligned_le16(buf + pc + 1U);

			matched = sb_eval_pattern_var(profile, var_idx,
						      input, in_len, &pos);
			pc += 3U;
		} else if (op >= 0x10U && op <= 0x1fU) {
			matched = sb_eval_pattern_var(profile, op & 0x0fU,
						      input, in_len, &pos);
			pc += 1U;
		} else if (op == 0x02) {
			const u8 *found = memchr(input + pos, buf[pc + 1], in_len - pos);

			if (found) {
				matched = true;
				pos = (size_t)((const char *)found - input) + 1U;
			} else {
				matched = false;
			}
			pc += 2U;
		} else if (op == 0x03) {
			const u8 *found = memchr(input + pos, buf[pc + 1], in_len - pos);

			if (found) {
				matched = true;
				pos = (size_t)((const char *)found - input) + 1U;
				retry_active = true;
				retry_pc = pc;
				retry_pos = pos;
				retry_sp = sp;
			} else {
				matched = false;
				retry_active = false;
			}
			pc += 2U;
		} else if (op == 0x04) {
			size_t run = 65U + buf[pc + 1];

			if (in_len - pos >= run &&
			    !memcmp(input + pos, buf + pc + 2U, run)) {
				matched = true;
				pos += run;
			} else {
				matched = false;
			}
			pc += 2U + run;
		} else if (op == 0x05) {
			if (!sp)
				return false;
			pos = stack[sp - 1U];
			pc += 1U;
		} else if (op == 0x06) {
			if (sp >= SB_PAT_STACK_MAX)
				return false;
			stack[sp++] = pos;
			pc += 1U;
		} else if (op == 0x07) {
			if (!sp)
				return false;
			sp--;
			pc += 1U;
		} else if (op == 0x08) {
			if (!matched)
				pc = pc + 132U + get_unaligned_le16(buf + pc + 1U);
			else
				pc += 3U;
		} else if (op == 0x09) {
			size_t run = 321U + get_unaligned_le16(buf + pc + 1U);

			if (in_len - pos >= run &&
			    !memcmp(input + pos, buf + pc + 3U, run)) {
				matched = true;
				pos += run;
			} else {
				matched = false;
			}
			pc += 3U + run;
		} else if (op == 0x0a) {
			return true;
		} else if (op == 0x0b) {
			u8 hdr = buf[pc + 1];
			size_t k = (size_t)(hdr & 0x7fU) + 1U;
			const u8 *ranges = buf + pc + 2U;

			if (!(hdr & 0x80U)) {
				bool ok = false;

				if (pos < in_len) {
					u8 ch = (u8)input[pos];
					size_t j;

					for (j = 0; j < k; j++) {
						if (ch >= ranges[2U * j] &&
						    ch <= ranges[2U * j + 1U]) {
							ok = true;
							break;
						}
					}
				}
				if (ok) {
					matched = true;
					pos++;
				} else {
					matched = false;
				}
			} else {
				while (pos < in_len) {
					u8 ch = (u8)input[pos];
					bool ok = false;
					size_t j;

					for (j = 0; j < k; j++) {
						if (ch >= ranges[2U * j] &&
						    ch <= ranges[2U * j + 1U]) {
							ok = true;
							break;
						}
					}
					if (!ok)
						break;
					pos++;
				}
				matched = true;
			}
			pc += 2U + 2U * k;
		} else if (op == 0x0f) {
			if (matched) {
				pc += 1U;
			} else if (retry_active) {
				pc = retry_pc;
				pos = retry_pos;
				sp = retry_sp;
			} else {
				return false;
			}
		} else if (op >= 0x40U && op <= 0x7fU) {
			size_t run = (size_t)(op - 0x3fU);

			if (in_len - pos >= run &&
			    !memcmp(input + pos, buf + pc + 1U, run)) {
				matched = true;
				pos += run;
			} else {
				matched = false;
			}
			pc += 1U + run;
		} else {
			if (!matched)
				pc = pc + 2U + (size_t)(op & 0x7fU);
			else
				pc += 1U;
		}
	}

	return false;
}

/*
 * Validate and decode a libMatch v3 regex pool object (magic 00 00 00 03 +
 * le16 code_len + code[code_len] + spool[spool_len]). If mb_out is NULL,
 * validates and populates out->mb_count; otherwise writes mb_out[0..mb_count-1].
 */
static int sb_decode_regex_v3(const u8 *pool, size_t pool_len, u16 idx,
			      struct sb_regex_v3 *out, struct sb_regex_mb *mb_out)
{
	u8 stack_bits[64];
	u8 *valid_pcs = stack_bits;
	u32 pay_off;
	u16 pay_len, code_len, spool_len, mb_count = 0;
	const u8 *pay, *code;
	size_t bitmap_bytes, pc;
	int ret;

	ret = sb_pool_slice(pool, pool_len, idx, &pay_off, &pay_len);
	if (ret)
		return ret;
	if (pay_len < 7U)
		return -EINVAL;

	pay = pool + pay_off;
	if (get_unaligned_be32(pay) != 3U)
		return -EOPNOTSUPP;
	code_len = get_unaligned_le16(pay + 4U);
	if (!code_len || 6U + (size_t)code_len > pay_len)
		return -EINVAL;

	code = pay + 6U;
	spool_len = pay_len - 6U - code_len;
	bitmap_bytes = ((size_t)code_len + 7U) / 8U;
	if (bitmap_bytes > sizeof(stack_bits)) {
		valid_pcs = sb_alloc_zero(bitmap_bytes);
		if (!valid_pcs)
			return -ENOMEM;
	} else {
		memset(stack_bits, 0, bitmap_bytes);
	}

	/* Pass 1: verify instruction framing and spool bounds. */
	pc = 0;
	while (pc < code_len) {
		u8 op = code[pc];
		u8 low = op & 0x0fU;
		size_t ilen = 0;

		valid_pcs[pc >> 3] |= (u8)(1U << (pc & 7U));

		if ((op & 0x03U) == 0U) {
			u8 slen = op >> 2;
			u16 soff;

			if (!op || pc + 3U > code_len) {
				ret = -EINVAL;
				goto out;
			}
			soff = get_unaligned_le16(code + pc + 1U);
			if ((size_t)soff + slen > spool_len) {
				ret = -EINVAL;
				goto out;
			}
			if (slen >= 2U) {
				if (mb_out) {
					mb_out[mb_count].pc = (u16)pc;
					mb_out[mb_count].after_pc = (u16)(pc + 3U);
					mb_out[mb_count].soff = soff;
					mb_out[mb_count].slen = slen;
				}
				mb_count++;
			}
			ilen = 3U;
		} else if (low == 0x02U) {
			if (op != 0x02U || pc + 2U > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 2U;
		} else if (low == 0x03U) {
			size_t k = op >> 4;

			if (k < 2U || pc + 1U + 3U * k > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 1U + 3U * k;
		} else if (low == 0x05U || low == 0x06U || low == 0x07U) {
			if (pc + 2U > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 2U;
		} else if (low == 0x09U) {
			if ((op >> 4) > 4U) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 1U;
		} else if (low == 0x0aU) {
			if (op != 0x0aU || pc + 3U > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 3U;
		} else if (low == 0x0bU || low == 0x0dU) {
			size_t k = op >> 4;

			if (!k || pc + 1U + 2U * k > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 1U + 2U * k;
		} else if (low == 0x0fU) {
			size_t m = op >> 4;

			if (!m || pc + 2U * m - 1U > code_len) {
				ret = -EINVAL;
				goto out;
			}
			ilen = 2U * m - 1U;
		} else {
			ret = -EINVAL;
			goto out;
		}
		pc += ilen;
	}

	if (pc != code_len) {
		ret = -EINVAL;
		goto out;
	}

	/* Pass 2: verify every jump / switch / split target lands on valid_pcs. */
	pc = 0;
	while (pc < code_len) {
		u8 op = code[pc];
		u8 low = op & 0x0fU;

		if ((op & 0x03U) == 0U) {
			pc += 3U;
		} else if (low == 0x02U || low == 0x05U ||
			   low == 0x06U || low == 0x07U) {
			pc += 2U;
		} else if (low == 0x03U) {
			size_t k = op >> 4;
			size_t j;

			for (j = 0; j < k; j++) {
				u16 tgt = get_unaligned_le16(code + pc + 1U + 3U * j);

				if (tgt >= code_len ||
				    !(valid_pcs[tgt >> 3] & (1U << (tgt & 7U)))) {
					ret = -EINVAL;
					goto out;
				}
			}
			pc += 1U + 3U * k;
		} else if (low == 0x09U) {
			pc += 1U;
		} else if (low == 0x0aU) {
			u16 tgt = get_unaligned_le16(code + pc + 1U);

			if (tgt >= code_len ||
			    !(valid_pcs[tgt >> 3] & (1U << (tgt & 7U)))) {
				ret = -EINVAL;
				goto out;
			}
			pc += 3U;
		} else if (low == 0x0bU || low == 0x0dU) {
			pc += 1U + 2U * (size_t)(op >> 4);
		} else { /* low == 0x0fU */
			size_t m = op >> 4;
			size_t j;

			for (j = 0; j + 1U < m; j++) {
				u16 tgt = get_unaligned_le16(code + pc + 1U + 2U * j);

				if (tgt >= code_len ||
				    !(valid_pcs[tgt >> 3] & (1U << (tgt & 7U)))) {
					ret = -EINVAL;
					goto out;
				}
			}
			pc += 2U * m - 1U;
		}
	}

	out->code_off = pay_off + 6U;
	out->code_len = code_len;
	out->spool_off = pay_off + 6U + code_len;
	out->spool_len = spool_len;
	out->mb_count = mb_count;

out:
	if (valid_pcs != stack_bits)
		sb_free_mem(valid_pcs);
	return ret;
}

static inline bool sb_bit_test(const u8 *bmap, u16 idx)
{
	return (bmap[idx >> 3] & (1U << (idx & 7U))) != 0;
}

static inline void sb_bit_set(u8 *bmap, u16 idx)
{
	bmap[idx >> 3] |= (u8)(1U << (idx & 7U));
}

static inline bool sb_rx_push(u8 *vis, u16 *work, size_t *wlen,
			      u16 code_len, u32 tgt)
{
	if (tgt < code_len && !sb_bit_test(vis, (u16)tgt)) {
		sb_bit_set(vis, (u16)tgt);
		work[(*wlen)++] = (u16)tgt;
		return true;
	}
	return false;
}

static bool sb_rx_char_in_ranges(u8 ch, const u8 *ranges, size_t k)
{
	size_t j;

	for (j = 0; j < k; j++) {
		u8 lo = ranges[2U * j];
		u8 hi = ranges[2U * j + 1U];

		/* Unsigned 8-bit modular wrap-around range check (e.g. [^/]). */
		if ((u8)(ch - lo) <= (u8)(hi - lo))
			return true;
	}
	return false;
}

/*
 * Bounded Thompson NFA evaluator for libMatch v3 regex bytecode.
 * Guaranteed O(code_len * (in_len + 1)) worst-case time with cycle-proof
 * visited-PC bitmaps per input offset.
 */
static bool sb_eval_regex_v3(const struct macho_sandbox_profile *profile,
			     u16 regex_idx, const char *input, size_t in_len)
{
	u8 s_cur[SB_RX_FAST_CODE_MAX / 8U];
	u8 s_nxt[SB_RX_FAST_CODE_MAX / 8U];
	u8 s_vis[SB_RX_FAST_CODE_MAX / 8U];
	u16 s_work[SB_RX_FAST_CODE_MAX];
	u64 s_future[SB_RX_FAST_MB_MAX];
	void *dyn_buf = NULL;
	u8 *cur_bits = s_cur, *nxt_bits = s_nxt, *vis_bits = s_vis;
	u16 *work = s_work;
	u64 *mb_future = s_future;
	const struct sb_regex_v3 *rx;
	const struct sb_regex_mb *mbs;
	const u8 *code, *spool;
	u16 code_len, mb_count;
	size_t bmap_bytes, pos;
	bool matched = false;

	if (!input || regex_idx >= profile->regex_count)
		return false;

	rx = &profile->regexes[regex_idx];
	code_len = rx->code_len;
	mb_count = rx->mb_count;
	code = profile->pool + rx->code_off;
	spool = profile->pool + rx->spool_off;
	mbs = profile->regex_mbs ? profile->regex_mbs + rx->mb_first : NULL;
	bmap_bytes = ((size_t)code_len + 7U) / 8U;

	if (code_len > SB_RX_FAST_CODE_MAX || mb_count > SB_RX_FAST_MB_MAX) {
		size_t need = ALIGN(3U * bmap_bytes, 8U) +
			      ALIGN((size_t)code_len * sizeof(u16), 8U) +
			      (size_t)mb_count * sizeof(u64);

		dyn_buf = sb_alloc_atomic(need);
		if (!dyn_buf)
			return false;
		cur_bits = (u8 *)dyn_buf;
		nxt_bits = cur_bits + bmap_bytes;
		vis_bits = nxt_bits + bmap_bytes;
		work = (u16 *)((u8 *)dyn_buf + ALIGN(3U * bmap_bytes, 8U));
		mb_future = (u64 *)((u8 *)work +
				    ALIGN((size_t)code_len * sizeof(u16), 8U));
	} else {
		memset(s_cur, 0, bmap_bytes);
		if (mb_count)
			memset(s_future, 0, (size_t)mb_count * sizeof(u64));
	}

	sb_bit_set(cur_bits, 0U);

	for (pos = 0; pos <= in_len; pos++) {
		size_t wlen = 0, wi, byte_i;
		bool any_future = false;
		u8 ch;

		memset(vis_bits, 0, bmap_bytes);
		for (byte_i = 0; byte_i < bmap_bytes; byte_i++) {
			u8 b = cur_bits[byte_i];

			while (b) {
				unsigned int bit = __builtin_ctz(b);
				u16 pc0 = (u16)((byte_i << 3) + bit);

				b &= (u8)(b - 1U);
				sb_rx_push(vis_bits, work, &wlen, code_len, pc0);
			}
		}

		/* Compute cycle-safe epsilon closure at pos. */
		for (wi = 0; wi < wlen; wi++) {
			u16 pc = work[wi];
			u8 op = code[pc];
			u8 low = op & 0x0fU;

			if ((op & 0x03U) == 0U)
				continue;
			if (low == 0x05U) {
				matched = true;
				goto out;
			}
			if (low == 0x06U || low == 0x07U) {
				sb_rx_push(vis_bits, work, &wlen, code_len, pc + 2U);
			} else if (low == 0x09U) {
				u8 sub = op >> 4;

				if ((sub == 1U && pos == 0U) ||
				    (sub == 2U && pos == in_len) ||
				    sub == 3U)
					sb_rx_push(vis_bits, work, &wlen, code_len,
						   pc + 1U);
			} else if (low == 0x0aU) {
				u16 tgt = get_unaligned_le16(code + pc + 1U);

				sb_rx_push(vis_bits, work, &wlen, code_len, tgt);
			} else if (low == 0x0dU) {
				size_t k = op >> 4;

				sb_rx_push(vis_bits, work, &wlen, code_len,
					   (u32)(pc + 1U + 2U * k));
			} else if (low == 0x0fU) {
				size_t m = op >> 4;
				size_t j;

				sb_rx_push(vis_bits, work, &wlen, code_len,
					   (u32)(pc + 2U * m - 1U));
				for (j = 0; j + 1U < m; j++) {
					u16 tgt = get_unaligned_le16(code + pc + 1U +
								     2U * j);

					sb_rx_push(vis_bits, work, &wlen, code_len,
						   tgt);
				}
			}
		}

		if (pos == in_len)
			break;

		/* Step to pos + 1 consuming input[pos]. */
		ch = (u8)input[pos];
		memset(nxt_bits, 0, bmap_bytes);

		/* Deliver any multi-byte spool literals completing at pos + 1. */
		for (wi = 0; wi < mb_count; wi++) {
			u64 f = mb_future[wi];

			if (f & 1ULL) {
				if (mbs[wi].after_pc < code_len)
					sb_bit_set(nxt_bits, mbs[wi].after_pc);
			}
			f >>= 1;
			mb_future[wi] = f;
			if (f)
				any_future = true;
		}

		if (!wlen && !any_future) {
			u8 acc = 0;

			for (byte_i = 0; byte_i < bmap_bytes; byte_i++)
				acc |= nxt_bits[byte_i];
			if (!acc)
				break;
		}

		for (wi = 0; wi < wlen; wi++) {
			u16 pc = work[wi];
			u8 op = code[pc];
			u8 low = op & 0x0fU;

			if ((op & 0x03U) == 0U) {
				u8 slen = op >> 2;
				u16 soff = get_unaligned_le16(code + pc + 1U);

				if (in_len - pos >= slen &&
				    !memcmp(input + pos, spool + soff, slen)) {
					if (slen == 1U) {
						if (pc + 3U < code_len)
							sb_bit_set(nxt_bits, pc + 3U);
					} else {
						u16 m;

						for (m = 0; m < mb_count; m++) {
							if (mbs[m].pc == pc) {
								mb_future[m] |= 1ULL << (slen - 2U);
								break;
							}
						}
					}
				}
			} else if (low == 0x02U) {
				if (ch == code[pc + 1U] && pc + 2U < code_len)
					sb_bit_set(nxt_bits, pc + 2U);
			} else if (low == 0x03U) {
				size_t k = op >> 4;
				size_t j;

				for (j = 0; j < k; j++) {
					if (ch == code[pc + 1U + 3U * j + 2U]) {
						u16 tgt = get_unaligned_le16(
							code + pc + 1U + 3U * j);

						sb_bit_set(nxt_bits, tgt);
					}
				}
			} else if (op == 0x09U) {
				if (pc + 1U < code_len)
					sb_bit_set(nxt_bits, pc + 1U);
			} else if (op == 0x39U) {
				sb_bit_set(nxt_bits, pc);
			} else if (low == 0x0bU) {
				size_t k = op >> 4;

				if (sb_rx_char_in_ranges(ch, code + pc + 1U, k) &&
				    pc + 1U + 2U * k < code_len)
					sb_bit_set(nxt_bits, (u16)(pc + 1U + 2U * k));
			} else if (low == 0x0dU) {
				size_t k = op >> 4;

				if (sb_rx_char_in_ranges(ch, code + pc + 1U, k))
					sb_bit_set(nxt_bits, pc);
			}
		}

		memcpy(cur_bits, nxt_bits, bmap_bytes);
	}

out:
	if (dyn_buf)
		sb_free_atomic(dyn_buf);
	return matched;
}

static bool sb_base_is_string_filter(u8 base)
{
	switch (base) {
	case 0x01U: case 0x02U: case 0x03U: case 0x05U:
	case 0x06U: case 0x07U: case 0x0aU: case 0x11U:
	case 0x12U: case 0x13U: case 0x18U: case 0x19U:
	case 0x1bU: case 0x1cU: case 0x20U: case 0x21U:
	case 0x22U: case 0x23U: case 0x26U: case 0x27U:
	case 0x2dU: case 0x30U: case 0x31U: case 0x32U:
	case 0x33U: case 0x35U: case 0x3eU: case 0x45U:
	case 0x46U: case 0x48U: case 0x51U: case 0x5aU:
	case 0x5bU: case 0x61U: case 0x69U:
		return true;
	default:
		return false;
	}
}

static bool sb_base_is_int_filter(u8 base)
{
	switch (base) {
	case 0x04U: case 0x0bU: case 0x0cU: case 0x0dU:
	case 0x0eU: case 0x0fU: case 0x10U: case 0x14U:
	case 0x15U: case 0x1aU: case 0x1dU: case 0x1fU:
	case 0x2aU: case 0x2bU: case 0x2cU: case 0x2fU:
	case 0x34U: case 0x39U: case 0x40U: case 0x41U:
	case 0x47U: case 0x49U: case 0x4aU: case 0x4bU:
	case 0x4cU: case 0x4dU: case 0x4eU: case 0x4fU:
	case 0x50U: case 0x52U: case 0x53U: case 0x54U:
	case 0x59U: case 0x5cU: case 0x5eU: case 0x5fU:
	case 0x60U: case 0x62U: case 0x64U: case 0x65U:
	case 0x66U:
		return true;
	default:
		return false;
	}
}

static int sb_decode_terminal_node(const u8 *raw, const u8 *pool, size_t pool_len,
				   u16 indexed_policy_count, struct sb_node *nd)
{
	u16 operand = nd->operand;
	u16 aux0 = nd->match_idx;
	u16 aux1 = nd->miss_idx;

	if (operand & ~SB_TERM_OPERAND_VALID_MASK)
		return -EINVAL;

	if (operand & SB_TERM_INLINE_MOD) {
		u8 mod_id = raw[4];

		if (mod_id == SB_MOD_MESSAGE_FILTER &&
		    aux1 >= indexed_policy_count)
			return -EINVAL;
		return 0;
	}

	if ((aux0 & 0xffU) == 0U) {
		if (aux0 != 0U || aux1 != 0U)
			return -EINVAL;
		return 0;
	}

	{
		size_t count = aux0 & 0xffU;
		size_t off = (size_t)aux1 * 8U;
		size_t d;

		if ((aux0 >> 8) != 0U || off + 4U * count > pool_len)
			return -EINVAL;
		for (d = 0; d < count; d++) {
			u8 mod_id = pool[off + 4U * d];
			u16 pidx = get_unaligned_le16(pool + off + 4U * d + 2U);

			if (mod_id == SB_MOD_MESSAGE_FILTER &&
			    pidx >= indexed_policy_count)
				return -EINVAL;
		}
	}
	return 0;
}

static int sb_decode_node(const u8 *raw, const u8 *pool, size_t pool_len,
			  u16 node_count, u16 regex_count,
			  u8 pattern_var_count, u8 state_flag_count,
			  u8 tested_pflag_count, u16 indexed_policy_count,
			  struct sb_node *nd)
{
	u8 tag = raw[0];
	u8 code = raw[1];
	u16 operand = get_unaligned_le16(raw + 2);
	u16 match_idx = get_unaligned_le16(raw + 4);
	u16 miss_idx = get_unaligned_le16(raw + 6);
	bool is_80 = (code & 0x80U) != 0U;
	u8 base = code & 0x7fU;
	int ret;

	memset(nd, 0, sizeof(*nd));
	nd->tag = tag;
	nd->code = code;
	nd->operand = operand;
	nd->match_idx = match_idx;
	nd->miss_idx = miss_idx;

	if (tag == SB_NODE_TERMINAL)
		return sb_decode_terminal_node(raw, pool, pool_len,
					       indexed_policy_count, nd);
	if (tag != SB_NODE_CONDITIONAL)
		return -EINVAL;
	if (match_idx >= node_count || miss_idx >= node_count)
		return -EINVAL;

	if (sb_base_is_string_filter(base)) {
		if (is_80) {
			if (operand >= regex_count)
				return -EINVAL;
			return 0;
		}
		ret = sb_pool_slice(pool, pool_len, operand,
				    &nd->payload_off, &nd->payload_len);
		if (ret)
			return ret;
		if ((base == SB_FILT_MAC_POLICY_NAME ||
		     base == SB_FILT_ENTITLEMENT_STR_VAL) &&
		    sb_is_printable_cstr(pool + nd->payload_off, nd->payload_len)) {
			nd->is_cstr = 1U;
			nd->payload_len--;
			return 0;
		}
		return sb_validate_pattern(pool + nd->payload_off,
					   nd->payload_len, pattern_var_count);
	}

	if (sb_base_is_int_filter(base)) {
		if (is_80) {
			size_t off = (size_t)operand * 8U;
			u16 ver, width;

			if (off + 4U > pool_len)
				return -EINVAL;
			ver = get_unaligned_le16(pool + off);
			width = get_unaligned_le16(pool + off + 2U);
			if (ver != 1U)
				return -EOPNOTSUPP;
			if (!width || width > 8190U || off + 4U + width > pool_len)
				return -EINVAL;
			nd->payload_off = (u32)(off + 4U);
			nd->payload_len = width;
			return 0;
		}
		if (base == SB_FILT_FILE_MODE && (operand & ~07777U))
			return -EINVAL;
		if (base == SB_FILT_VNODE_TYPE &&
		    !(operand >= 1U && operand <= 7U) && operand != 0xffffU)
			return -EOPNOTSUPP;
		if (base == SB_FILT_TARGET &&
		    (operand < 1U || operand > 7U))
			return -EOPNOTSUPP;
		return 0;
	}

	if (!is_80 && (base == SB_FILT_LOCAL_ENDPOINT ||
		       base == SB_FILT_REMOTE_ENDPOINT)) {
		size_t off = (size_t)operand * 8U;
		u8 proto_mask, host_kind;

		if (off + 4U > pool_len)
			return -EINVAL;
		proto_mask = pool[off];
		host_kind = pool[off + 1U];
		if (host_kind > 1U || (proto_mask & ~0x1fU))
			return -EOPNOTSUPP;
		nd->aux_u16 = get_unaligned_le16(pool + off);
		nd->payload_len = get_unaligned_le16(pool + off + 2U);
		return 0;
	}

	if (!is_80 && (base == SB_FILT_NOTIFICATION_PAYLOAD ||
		       base == SB_FILT_ROOTLESS_BOOT_DEVICE ||
		       base == SB_FILT_ROOTLESS_DISK ||
		       base == SB_FILT_DATAVAULT_DISK ||
		       base == SB_FILT_EXT_PATH_ANCESTOR ||
		       base == SB_FILT_STORAGE_CLASS_EXT))
		return operand <= 1U ? 0 : -EINVAL;

	if (!is_80 && base == SB_FILT_REBOOT_FLAGS)
		return 0;

	if (!is_80 && base == SB_FILT_SEMAPHORE_OWNER)
		return (operand >= 1U && operand <= 7U) ? 0 : -EOPNOTSUPP;

	if (!is_80 && (base == SB_FILT_CSR ||
		       base == SB_FILT_IOKIT_USB_INTF_CLASS ||
		       base == SB_FILT_IOKIT_USB_INTF_SUBCLASS ||
		       base == SB_FILT_IOKIT_REG_ENTRY_ATTR ||
		       base == SB_FILT_EXT_TOKEN_ATTR ||
		       base == SB_FILT_TARGET_ATTR))
		return 0;

	if (!is_80 && (base == SB_FILT_DEVICE_CONFORMS_TO ||
		       base == SB_FILT_EXTENSION ||
		       base == SB_FILT_ENTITLEMENT_LOAD ||
		       base == SB_FILT_STORAGE_CLASS ||
		       base == SB_FILT_ANCESTOR_ENTITLEMENT ||
		       base == SB_FILT_TARGET_ENTITLEMENT ||
		       base == SB_FILT_USER_INTENT_EXTENSION ||
		       base == SB_FILT_RESPONSIBLE_ENTITLEMENT ||
		       base == SB_FILT_ENTITLEMENT ||
		       base == SB_FILT_ENTITLEMENT_PRESENT ||
		       base == SB_FILT_EXCEPTION_ENTITLEMENT)) {
		return sb_validate_ascii_cstr(pool, pool_len, operand,
					      &nd->payload_off, &nd->payload_len);
	}

	if (!is_80 && base == SB_FILT_STATE_FLAG)
		return operand < state_flag_count ? 0 : -EINVAL;

	if (!is_80 && base == SB_FILT_PROFILE_FLAG)
		return operand < tested_pflag_count ? 0 : -EINVAL;

	return -EOPNOTSUPP;
}

static bool sb_check_acyclic(const struct sb_node *nodes, u16 node_count,
			     u8 *color, u16 *stack, u8 *stage)
{
	u16 start;

	for (start = 0; start < node_count; start++) {
		size_t sp = 0;

		if (color[start] != 0)
			continue;
		stack[0] = start;
		stage[0] = 0;
		sp = 1U;

		while (sp > 0) {
			u16 idx = stack[sp - 1U];
			const struct sb_node *nd = &nodes[idx];

			if (stage[sp - 1U] == 0) {
				color[idx] = 1;
				if (nd->tag == SB_NODE_TERMINAL) {
					color[idx] = 2;
					sp--;
					continue;
				}
				stage[sp - 1U] = 1;
				if (color[nd->match_idx] == 1)
					return false;
				if (color[nd->match_idx] == 0) {
					stack[sp] = nd->match_idx;
					stage[sp] = 0;
					sp++;
				}
			} else if (stage[sp - 1U] == 1) {
				stage[sp - 1U] = 2;
				if (color[nd->miss_idx] == 1)
					return false;
				if (color[nd->miss_idx] == 0) {
					stack[sp] = nd->miss_idx;
					stage[sp] = 0;
					sp++;
				}
			} else {
				color[idx] = 2;
				sp--;
			}
		}
	}
	return true;
}

static void sb_analyze_op_root(const struct sb_node *nodes, u16 node_count,
			       u16 root_idx, u8 *seen, u16 *queue,
			       bool *uses_mnt_out, bool *uses_dyn_proc_out)
{
	size_t head = 0, tail = 0;
	bool uses_mnt = false, uses_dyn = false;

	memset(seen, 0, node_count);
	seen[root_idx] = 1;
	queue[tail++] = root_idx;

	while (head < tail) {
		const struct sb_node *nd = &nodes[queue[head++]];
		u8 base;

		if (nd->tag == SB_NODE_TERMINAL)
			continue;
		base = nd->code & 0x7fU;
		if (base == SB_FILT_MOUNT_REL_PATH)
			uses_mnt = true;
		else if (base == SB_FILT_ANCESTOR_ENTITLEMENT ||
			 base == SB_FILT_RESPONSIBLE_ENTITLEMENT)
			uses_dyn = true;
		if (!seen[nd->match_idx]) {
			seen[nd->match_idx] = 1;
			queue[tail++] = nd->match_idx;
		}
		if (!seen[nd->miss_idx]) {
			seen[nd->miss_idx] = 1;
			queue[tail++] = nd->miss_idx;
		}
	}
	*uses_mnt_out = uses_mnt;
	*uses_dyn_proc_out = uses_dyn;
}

#define SB_OP_COUNT_25F71	198U
#define SB_OP_COUNT_25G342	200U

/*
 * The 200-root compiler moves qtn-user from slot 60 to 152 and inserts
 * two distinct quarantine operations immediately before it. Normalize
 * once at load time so policy checks and graph analysis share stable IDs.
 */
static unsigned int sb_root_slot(unsigned int op, unsigned int count)
{
	if (count == SB_OP_COUNT_25F71 || op < MACHO_SB_OP_QTN_USER)
		return op;
	if (op == MACHO_SB_OP_QTN_USER)
		return 152;
	if (op <= MACHO_SB_OP_PSEUDO_TTY)
		return op - 1;
	if (op == MACHO_SB_OP_QTN_EXEC)
		return 150;
	if (op == MACHO_SB_OP_QTN_EXEC_NO_QUARANTINE)
		return 151;
	return op + 2;
}

struct macho_sandbox_profile *macho_sandbox_profile_parse(const void *data,
							  size_t len,
							  struct macho_sandbox_diag *diag)
{
	const u8 *raw = data;
	const u8 *raw_pool;
	u16 flags, node_count, base_prof_idx, regex_count, indexed_policy_count;
	u8 op_count, pattern_var_count, state_flag_count;
	u8 enabled_pflag_count, tested_pflag_count;
	size_t table_entries, roots_off, nodes_off, pool_off, pool_len;
	size_t total_mb = 0, alloc_size, off;
	size_t pat_var_tbl_off, st_flag_tbl_off, en_pflag_tbl_off;
	size_t ts_pflag_tbl_off, idx_pol_tbl_off;
	struct sb_pool_str *en_pflags = NULL;
	struct macho_sandbox_profile *p = NULL;
	void *graph_scratch = NULL;
	u8 *color, *stage;
	u16 *stack;
	unsigned int i, op;
	int err;

	if (diag) {
		memset(diag, 0, sizeof(*diag));
		diag->early_index = -1;
	}

	if (!raw || len < MACHO_SANDBOX_PROFILE_MIN_BYTES ||
	    len > MACHO_SANDBOX_PROFILE_MAX_BYTES) {
		if (diag)
			diag->early_reason = "profile buffer length out of bounds";
		return ERR_PTR(-EINVAL);
	}

	flags = get_unaligned_le16(raw + 0);
	node_count = get_unaligned_le16(raw + 2);
	op_count = raw[4];
	pattern_var_count = raw[5];
	state_flag_count = raw[6];
	enabled_pflag_count = raw[7];
	tested_pflag_count = raw[8];
	base_prof_idx = get_unaligned_le16(raw + 10);
	regex_count = get_unaligned_le16(raw + 12);
	indexed_policy_count = get_unaligned_le16(raw + 14);

	if (flags & ~MACHO_SANDBOX_VALID_FLAGS) {
		if (diag)
			diag->early_reason = "unsupported header flags";
		return ERR_PTR(-EOPNOTSUPP);
	}
	if (!node_count || node_count > MACHO_SANDBOX_MAX_NODES) {
		if (diag)
			diag->early_reason = "node_count out of bounds";
		return ERR_PTR(-EINVAL);
	}
	if (op_count != SB_OP_COUNT_25F71 && op_count != SB_OP_COUNT_25G342) {
		if (diag)
			diag->early_reason = "unsupported operation table size";
		return ERR_PTR(-EOPNOTSUPP);
	}
	if (raw[9] != 0U) {
		if (diag)
			diag->early_reason = "non-zero header reserved byte";
		return ERR_PTR(-EOPNOTSUPP);
	}

	table_entries = (size_t)regex_count + pattern_var_count +
			state_flag_count + enabled_pflag_count +
			tested_pflag_count + indexed_policy_count;
	pat_var_tbl_off = 16U + 2U * (size_t)regex_count;
	st_flag_tbl_off = pat_var_tbl_off + 2U * (size_t)pattern_var_count;
	en_pflag_tbl_off = st_flag_tbl_off + 2U * (size_t)state_flag_count;
	ts_pflag_tbl_off = en_pflag_tbl_off + 2U * (size_t)enabled_pflag_count;
	idx_pol_tbl_off = ts_pflag_tbl_off + 2U * (size_t)tested_pflag_count;
	roots_off = 16U + 2U * table_entries;
	nodes_off = (roots_off + 2U * op_count + 7U) & ~7UL;
	if (nodes_off > len || (size_t)node_count * 8U > len - nodes_off) {
		if (diag)
			diag->early_reason = "profile truncated before pool";
		return ERR_PTR(-EINVAL);
	}
	pool_off = nodes_off + (size_t)node_count * 8U;
	pool_len = len - pool_off;
	raw_pool = raw + pool_off;

	/* Pre-validate regexes and count multi-byte spool instructions. */
	for (i = 0; i < regex_count; i++) {
		u16 r_idx = get_unaligned_le16(raw + 16U + 2U * i);
		struct sb_regex_v3 tmp_rx = {};

		err = sb_decode_regex_v3(raw_pool, pool_len, r_idx, &tmp_rx, NULL);
		if (err) {
			if (diag) {
				diag->early_reason = "indexed regex validation failed";
				diag->early_index = (int)i;
			}
			return ERR_PTR(err);
		}
		total_mb += tmp_rx.mb_count;
	}

	if (flags & 0x0004U) {
		u32 b_off;
		u16 b_len;

		err = sb_validate_ascii_cstr(raw_pool, pool_len, base_prof_idx,
					     &b_off, &b_len);
		if (err) {
			if (diag)
				diag->early_reason = "invalid base profile string";
			return ERR_PTR(err);
		}
	}

	for (i = 0; i < indexed_policy_count; i++) {
		u16 pidx = get_unaligned_le16(raw + idx_pol_tbl_off + 2U * i);

		if (pidx >= node_count) {
			if (diag) {
				diag->early_reason = "indexed policy root out of bounds";
				diag->early_index = (int)i;
			}
			return ERR_PTR(-EINVAL);
		}
	}

	alloc_size = sizeof(*p) +
		     ALIGN((size_t)regex_count * sizeof(*p->regexes), 8U) +
		     ALIGN(total_mb * sizeof(*p->regex_mbs), 8U) +
		     ALIGN((size_t)pattern_var_count * sizeof(*p->pattern_vars), 8U) +
		     ALIGN((size_t)state_flag_count * sizeof(*p->state_flags), 8U) +
		     ALIGN((size_t)tested_pflag_count * sizeof(*p->tested_pflag_vals), 8U) +
		     ALIGN((size_t)node_count * sizeof(*p->nodes), 8U) +
		     pool_len;
	p = sb_alloc_zero(alloc_size);
	if (!p)
		return ERR_PTR(-ENOMEM);

	refcount_set(&p->refs, 1);
	p->flags = flags;
	p->op_count = op_count;
	p->node_count = node_count;
	p->regex_count = regex_count;
	p->indexed_policy_count = indexed_policy_count;
	p->pattern_var_count = pattern_var_count;
	p->state_flag_count = state_flag_count;
	p->enabled_pflag_count = enabled_pflag_count;
	p->tested_pflag_count = tested_pflag_count;
	p->pool_len = (u32)pool_len;

	off = 0;
	if (regex_count) {
		p->regexes = (struct sb_regex_v3 *)(p->blob + off);
		off += ALIGN((size_t)regex_count * sizeof(*p->regexes), 8U);
	}
	if (total_mb) {
		p->regex_mbs = (struct sb_regex_mb *)(p->blob + off);
		off += ALIGN(total_mb * sizeof(*p->regex_mbs), 8U);
	}
	if (pattern_var_count) {
		p->pattern_vars = (struct sb_pool_str *)(p->blob + off);
		off += ALIGN((size_t)pattern_var_count * sizeof(*p->pattern_vars), 8U);
	}
	if (state_flag_count) {
		p->state_flags = (struct sb_pool_str *)(p->blob + off);
		off += ALIGN((size_t)state_flag_count * sizeof(*p->state_flags), 8U);
	}
	if (tested_pflag_count) {
		p->tested_pflag_vals = (bool *)(p->blob + off);
		off += ALIGN((size_t)tested_pflag_count * sizeof(*p->tested_pflag_vals), 8U);
	}
	p->nodes = (struct sb_node *)(p->blob + off);
	off += ALIGN((size_t)node_count * sizeof(*p->nodes), 8U);
	p->pool = p->blob + off;
	if (pool_len)
		memcpy(p->pool, raw_pool, pool_len);

	/* Populate decoded regex descriptors and multi-byte literal slots. */
	{
		u32 mb_cursor = 0;

		for (i = 0; i < regex_count; i++) {
			u16 r_idx = get_unaligned_le16(raw + 16U + 2U * i);
			struct sb_regex_mb *dst_mb =
				p->regex_mbs ? p->regex_mbs + mb_cursor : NULL;

			err = sb_decode_regex_v3(p->pool, pool_len, r_idx,
						 &p->regexes[i], dst_mb);
			if (err)
				goto fail;
			p->regexes[i].mb_first = mb_cursor;
			mb_cursor += p->regexes[i].mb_count;
		}
	}

	/* Validate pattern variable, state flag, and profile flag tables. */
	for (i = 0; i < pattern_var_count; i++) {
		u16 idx = get_unaligned_le16(raw + pat_var_tbl_off + 2U * i);

		err = sb_validate_ascii_cstr(p->pool, pool_len, idx,
					     &p->pattern_vars[i].off,
					     &p->pattern_vars[i].len);
		if (err) {
			if (diag) {
				diag->early_reason = "pattern variable string invalid";
				diag->early_index = (int)i;
			}
			goto fail;
		}
	}

	for (i = 0; i < state_flag_count; i++) {
		u16 idx = get_unaligned_le16(raw + st_flag_tbl_off + 2U * i);

		err = sb_validate_ascii_cstr(p->pool, pool_len, idx,
					     &p->state_flags[i].off,
					     &p->state_flags[i].len);
		if (err) {
			if (diag) {
				diag->early_reason = "state flag string invalid";
				diag->early_index = (int)i;
			}
			goto fail;
		}
	}

	if (enabled_pflag_count) {
		en_pflags = sb_alloc_zero((size_t)enabled_pflag_count *
					  sizeof(*en_pflags));
		if (!en_pflags) {
			err = -ENOMEM;
			goto fail;
		}
		for (i = 0; i < enabled_pflag_count; i++) {
			u16 idx = get_unaligned_le16(raw + en_pflag_tbl_off + 2U * i);

			err = sb_validate_ascii_cstr(p->pool, pool_len, idx,
						     &en_pflags[i].off,
						     &en_pflags[i].len);
			if (err) {
				if (diag) {
					diag->early_reason = "enabled profile flag invalid";
					diag->early_index = (int)i;
				}
				goto fail;
			}
		}
	}

	for (i = 0; i < tested_pflag_count; i++) {
		u16 idx = get_unaligned_le16(raw + ts_pflag_tbl_off + 2U * i);
		u32 t_off;
		u16 t_len;
		unsigned int j;

		err = sb_validate_ascii_cstr(p->pool, pool_len, idx,
					     &t_off, &t_len);
		if (err) {
			if (diag) {
				diag->early_reason = "tested profile flag invalid";
				diag->early_index = (int)i;
			}
			goto fail;
		}
		for (j = 0; j < enabled_pflag_count; j++) {
			if (en_pflags[j].len == t_len &&
			    !memcmp(p->pool + en_pflags[j].off,
				    p->pool + t_off, t_len)) {
				p->tested_pflag_vals[i] = true;
				break;
			}
		}
	}

	for (op = 0; op < op_count; op++) {
		unsigned int slot = sb_root_slot(op, op_count);
		u16 r = get_unaligned_le16(raw + roots_off + 2U * slot);

		if (r >= node_count) {
			if (diag) {
				diag->early_reason = "operation root index out of bounds";
				diag->early_index = (int)slot;
			}
			err = -EINVAL;
			goto fail;
		}
		p->roots[op] = r;
	}

	for (i = 0; i < node_count; i++) {
		err = sb_decode_node(raw + nodes_off + 8U * i, p->pool, pool_len,
				     node_count, regex_count, pattern_var_count,
				     state_flag_count, tested_pflag_count,
				     indexed_policy_count, &p->nodes[i]);
		if (err) {
			if (diag) {
				diag->early_reason = "node record validation failed";
				diag->early_index = (int)i;
			}
			goto fail;
		}
		if (diag) {
			diag->nodes[i].tag = p->nodes[i].tag;
			diag->nodes[i].filter = p->nodes[i].code;
		}
	}

	if (diag) {
		diag->roots_reached = true;
		diag->decoded_nodes = node_count;
	}

	graph_scratch = sb_alloc_zero((size_t)node_count * (2U + sizeof(u16)));
	if (!graph_scratch) {
		err = -ENOMEM;
		goto fail;
	}
	stack = (u16 *)graph_scratch;
	color = (u8 *)(stack + node_count);
	stage = color + node_count;

	if (!sb_check_acyclic(p->nodes, node_count, color, stack, stage)) {
		if (diag)
			diag->acyclic = false;
		err = -EINVAL;
		goto fail;
	}
	if (diag)
		diag->acyclic = true;

	for (op = 0; op < op_count; op++) {
		u16 root_idx = p->roots[op];

		if (diag) {
			diag->ops[op].node_idx = root_idx;
			diag->ops[op].node_tag = p->nodes[root_idx].tag;
			diag->ops[op].node_code = p->nodes[root_idx].code;
		}
		sb_analyze_op_root(p->nodes, node_count, root_idx, color, stack,
				   &p->op_uses_mount_path[op],
				   &p->op_uses_dynamic_proc[op]);
	}

	sb_free_mem(graph_scratch);
	sb_free_mem(en_pflags);
	return p;

fail:
	sb_free_mem(graph_scratch);
	sb_free_mem(en_pflags);
	sb_free_mem(p);
	return ERR_PTR(err);
}

/* --- Kernel Builtin Named Profiles (call = 1 / call = 22) --- */

enum sb_builtin_id {
	SB_BUILTIN_NO_INTERNET = 0,
	SB_BUILTIN_NO_NETWORK,
	SB_BUILTIN_NO_WRITE,
	SB_BUILTIN_NO_WRITE_EXCEPT_TEMP,
	SB_BUILTIN_PURE_COMPUTATION,
	SB_BUILTIN_OPENDIRECTORYD,
	SB_BUILTIN_ENDPOINTSECURITYD,
	SB_BUILTIN_COREBRIGHTNESSD,
	SB_BUILTIN_COUNT
};

static const char *const sb_builtin_names[SB_BUILTIN_COUNT] = {
	[SB_BUILTIN_NO_INTERNET] = "no-internet",
	[SB_BUILTIN_NO_NETWORK] = "no-network",
	[SB_BUILTIN_NO_WRITE] = "no-write",
	[SB_BUILTIN_NO_WRITE_EXCEPT_TEMP] = "no-write-except-temporary",
	[SB_BUILTIN_PURE_COMPUTATION] = "pure-computation",
	[SB_BUILTIN_OPENDIRECTORYD] = "com.apple.opendirectoryd",
	[SB_BUILTIN_ENDPOINTSECURITYD] = "com.apple.endpointsecurity.endpointsecurityd",
	[SB_BUILTIN_COREBRIGHTNESSD] = "com.apple.corebrightnessd",
};

static int sb_lookup_builtin_id(const char *name)
{
	unsigned int i;

	if (!name)
		return -ENOENT;
	for (i = 0; i < SB_BUILTIN_COUNT; i++) {
		if (!strcmp(name, sb_builtin_names[i]))
			return (int)i;
	}
	return -ENOENT;
}

bool macho_sandbox_builtin_profile_exists(const char *name)
{
	return sb_lookup_builtin_id(name) >= 0;
}

/*
 * Pattern bytecode for temporary directories in "no-write-except-temporary":
 * matches /tmp(/|$), /private/tmp(/|$), /var/tmp(/|$), /private/var/tmp(/|$),
 * /var/folders(/|$), and /private/var/folders(/|$).
 */
static const u8 sb_temp_paths_pat[] = {
	0x40, '/', 0x0f,
	/* "private/" optional prefix */
	0x47, 'p', 'r', 'i', 'v', 'a', 't', 'e', 0x82, 0x40, '/', 0x0f,
	/* "tmp" + (/|$) */
	0x42, 't', 'm', 'p', 0x86, 0x40, '/', 0x80, 0x0a, 0x00, 0x0f, 0x0a,
	/* "var/" */
	0x43, 'v', 'a', 'r', '/', 0x0f,
	/* "tmp" + (/|$) */
	0x42, 't', 'm', 'p', 0x86, 0x40, '/', 0x80, 0x0a, 0x00, 0x0f, 0x0a,
	/* "folders" + (/|$) */
	0x46, 'f', 'o', 'l', 'd', 'e', 'r', 's', 0x0f,
	0x40, '/', 0x80, 0x0a, 0x00, 0x0f, 0x0a,
};

struct macho_sandbox_profile *macho_sandbox_profile_builtin(const char *name)
{
	int bid = sb_lookup_builtin_id(name);
	u16 node_count = 2U;
	size_t pool_len = 0, alloc_size;
	struct macho_sandbox_profile *p;
	unsigned int op;

	if (bid < 0)
		return ERR_PTR(-EOPNOTSUPP);

	if (bid == SB_BUILTIN_NO_INTERNET) {
		node_count = 7U;
	} else if (bid == SB_BUILTIN_NO_WRITE_EXCEPT_TEMP) {
		node_count = 3U;
		pool_len = sizeof(sb_temp_paths_pat);
	} else if (bid == SB_BUILTIN_PURE_COMPUTATION) {
		node_count = 3U;
	}

	alloc_size = sizeof(*p) +
		     ALIGN((size_t)node_count * sizeof(*p->nodes), 8U) +
		     pool_len;
	p = sb_alloc_zero(alloc_size);
	if (!p)
		return ERR_PTR(-ENOMEM);

	refcount_set(&p->refs, 1);
	p->op_count = MACHO_SANDBOX_OP_COUNT;
	p->node_count = node_count;
	p->pool_len = (u32)pool_len;
	p->nodes = (struct sb_node *)p->blob;
	p->pool = p->blob + ALIGN((size_t)node_count * sizeof(*p->nodes), 8U);

	/* node[0] = ALLOW, node[1] = DENY */
	p->nodes[0].tag = SB_NODE_TERMINAL;
	p->nodes[0].code = 0x00U;
	p->nodes[1].tag = SB_NODE_TERMINAL;
	p->nodes[1].code = SB_TERM_DENY | SB_TERM_REPORT;

	for (op = 0; op < MACHO_SANDBOX_OP_COUNT; op++)
		p->roots[op] = (bid == SB_BUILTIN_PURE_COMPUTATION) ? 1U : 0U;

	p->roots[MACHO_SB_OP_FILE_WRITE_SETUGID] = 1U;
	p->roots[MACHO_SB_OP_JOB_CREATION] = 1U;
	p->roots[MACHO_SB_OP_SYSTEM_KAS_INFO] = 1U;
	p->roots[MACHO_SB_OP_STORAGE_CLASS_MAP] = 1U;

	switch (bid) {
	case SB_BUILTIN_NO_NETWORK:
		p->roots[MACHO_SB_OP_NETWORK_ALL] = 1U;
		p->roots[MACHO_SB_OP_NETWORK_INBOUND] = 1U;
		p->roots[MACHO_SB_OP_NETWORK_BIND] = 1U;
		p->roots[MACHO_SB_OP_NETWORK_OUTBOUND] = 1U;
		p->roots[MACHO_SB_OP_SYSTEM_SOCKET] = 1U;
		break;

	case SB_BUILTIN_NO_INTERNET:
		/*
		 * Allow AF_UNIX path, AF_SYSTEM control-name, or localhost IP
		 * endpoints; deny remote Internet endpoints.
		 */
		/* node[2]: local localhost (proto=0x03 IPv4|IPv6, host_kind=1) */
		p->nodes[2] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_LOCAL_ENDPOINT,
			.match_idx = 0U,
			.miss_idx = 1U,
			.aux_u16 = 0x0103U,
		};
		/* node[3]: remote localhost (proto=0x03 IPv4|IPv6, host_kind=1) */
		p->nodes[3] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_REMOTE_ENDPOINT,
			.match_idx = 0U,
			.miss_idx = 1U,
			.aux_u16 = 0x0103U,
		};
		/* node[4]: socket-domain AF_UNIX (1) for bind/inbound */
		p->nodes[4] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_SOCKET_DOMAIN,
			.operand = 1U,
			.match_idx = 0U,
			.miss_idx = 2U,
		};
		/* node[5]: AF_SYSTEM control-name -> allow, else node[3] */
		p->nodes[5] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_SOCKET_DOMAIN,
			.operand = 32U,
			.match_idx = 0U,
			.miss_idx = 3U,
		};
		/* node[6]: AF_UNIX socket-domain (1) -> allow, else node[5] */
		p->nodes[6] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_SOCKET_DOMAIN,
			.operand = 1U,
			.match_idx = 0U,
			.miss_idx = 5U,
		};
		p->roots[MACHO_SB_OP_NETWORK_INBOUND] = 4U;
		p->roots[MACHO_SB_OP_NETWORK_BIND] = 4U;
		p->roots[MACHO_SB_OP_NETWORK_OUTBOUND] = 6U;
		break;

	case SB_BUILTIN_NO_WRITE:
	case SB_BUILTIN_NO_WRITE_EXCEPT_TEMP: {
		u16 target_node = 1U;

		if (bid == SB_BUILTIN_NO_WRITE_EXCEPT_TEMP) {
			memcpy(p->pool, sb_temp_paths_pat, sizeof(sb_temp_paths_pat));
			p->nodes[2] = (struct sb_node){
				.tag = SB_NODE_CONDITIONAL,
				.code = SB_FILT_PATH,
				.match_idx = 0U,
				.miss_idx = 1U,
				.payload_off = 0U,
				.payload_len = sizeof(sb_temp_paths_pat),
			};
			target_node = 2U;
		}
		for (op = MACHO_SB_OP_FILE_WRITE_ALL;
		     op <= MACHO_SB_OP_FILE_WRITE_XATTR; op++) {
			if (op != MACHO_SB_OP_FILE_WRITE_SETUGID)
				p->roots[op] = target_node;
		}
		p->roots[MACHO_SB_OP_FILE_MKNOD] = target_node;
		p->roots[MACHO_SB_OP_FILE_CLONE] = target_node;
		p->roots[MACHO_SB_OP_FILE_LINK] = target_node;
		p->roots[MACHO_SB_OP_FILE_MOUNT] = 1U;
		p->roots[MACHO_SB_OP_FILE_MOUNT_UPDATE] = 1U;
		p->roots[MACHO_SB_OP_FILE_UNMOUNT] = 1U;
		p->roots[MACHO_SB_OP_FS_RENAME] = 1U;
		for (op = MACHO_SB_OP_FS_SNAPSHOT_ALL;
		     op <= MACHO_SB_OP_FS_SNAPSHOT_REVERT; op++)
			p->roots[op] = 1U;
		break;
	}

	case SB_BUILTIN_PURE_COMPUTATION:
		/* Allow signal to self and sysctl-read. */
		p->nodes[2] = (struct sb_node){
			.tag = SB_NODE_CONDITIONAL,
			.code = SB_FILT_TARGET,
			.operand = 1U,
			.match_idx = 0U,
			.miss_idx = 1U,
		};
		p->roots[MACHO_SB_OP_SIGNAL] = 2U;
		p->roots[MACHO_SB_OP_SYSCTL_READ] = 0U;
		break;

	default:
		break;
	}

	return p;
}

bool macho_sandbox_profile_op_uses_mount_path(const struct macho_sandbox_profile *profile,
					      unsigned int op)
{
	if (!profile || op >= profile->op_count)
		return false;
	return profile->op_uses_mount_path[op];
}

bool macho_sandbox_profile_op_is_pure_subject(const struct macho_sandbox_profile *profile,
					      unsigned int op)
{
	if (!profile || op >= profile->op_count)
		return false;
	return !profile->op_uses_dynamic_proc[op];
}

bool macho_sandbox_profile_op_is_baseline_allow(const struct macho_sandbox_profile *profile,
						unsigned int op)
{
	const struct sb_node *nd;

	if (!profile || op >= profile->op_count)
		return false;
	nd = &profile->nodes[profile->roots[op]];
	if (nd->tag != SB_NODE_TERMINAL || (nd->code & SB_TERM_DENY))
		return false;
	/*
	 * Do not short-circuit exec operations when (with no-sandbox) is set on
	 * the terminal allow node, so execve sees MACHO_SB_EVAL_ALLOW_NO_SANDBOX.
	 */
	if ((op == MACHO_SB_OP_PROCESS_EXEC_ALL ||
	     op == MACHO_SB_OP_PROCESS_EXEC_INTERPRETER) &&
	    (nd->code & SB_TERM_NO_SANDBOX))
		return false;
	return true;
}

/* --- Profile Decision DAG Evaluation --- */

static bool sb_eval_str_node(const struct macho_sandbox_profile *p,
			     const struct sb_node *nd, bool has_val,
			     const char *val, size_t val_len)
{
	const u8 *pay;

	if (!has_val || !val)
		return false;
	if (nd->code & 0x80U)
		return sb_eval_regex_v3(p, nd->operand, val, val_len);
	pay = p->pool + nd->payload_off;
	if (nd->is_cstr)
		return val_len == nd->payload_len &&
		       !memcmp(val, pay, val_len);
	return sb_eval_pattern(p, pay, nd->payload_len, val, val_len);
}

static bool sb_eval_str_array_node(const struct macho_sandbox_profile *p,
				   const struct sb_node *nd,
				   const char * const *arr, size_t count)
{
	size_t i;

	if (!arr || !count)
		return false;
	for (i = 0; i < count; i++) {
		if (arr[i] &&
		    sb_eval_str_node(p, nd, true, arr[i], strlen(arr[i])))
			return true;
	}
	return false;
}

static bool sb_eval_bitmask_val(const struct macho_sandbox_profile *p,
				const struct sb_node *nd, u16 val)
{
	const u8 *bits = p->pool + nd->payload_off;
	u16 byte_idx = val >> 3;

	if (byte_idx >= nd->payload_len)
		return false;
	return (bits[byte_idx] & (1U << (val & 7U))) != 0;
}

static bool sb_eval_int_node(const struct macho_sandbox_profile *p,
			     const struct sb_node *nd, bool has_val, u16 val)
{
	if (!has_val)
		return false;
	if (nd->code & 0x80U)
		return sb_eval_bitmask_val(p, nd, val);
	return val == nd->operand;
}

static bool sb_eval_endpoint(const struct sb_node *nd, bool has_ep,
			     u8 ep_proto, bool ep_localhost, u16 ep_port)
{
	u8 proto_mask = (u8)(nd->aux_u16 & 0xffU);
	u8 host_kind = (u8)(nd->aux_u16 >> 8);
	u16 want_port = nd->payload_len;
	u8 fam_mask = proto_mask & 0x03U;
	u8 l4_mask = proto_mask & 0x0cU;

	if (!has_ep)
		return false;
	if (fam_mask && !(ep_proto & fam_mask))
		return false;
	if (l4_mask && !(ep_proto & l4_mask))
		return false;
	if (host_kind == 1U && !ep_localhost)
		return false;
	if (want_port != 0U && ep_port != want_port)
		return false;
	return true;
}

static bool sb_vnode_type_matches(const struct macho_sandbox_eval_ctx *ctx,
				  u16 vtype)
{
	umode_t m;

	if (!ctx->has_vnode_mode)
		return false;
	m = ctx->vnode_mode;
	switch (vtype) {
	case 1U:
		return S_ISREG(m);
	case 2U:
		return S_ISDIR(m);
	case 3U:
		return S_ISBLK(m);
	case 4U:
		return S_ISCHR(m);
	case 5U:
		return S_ISLNK(m);
	case 6U:
		return S_ISSOCK(m);
	case 7U:
		return S_ISFIFO(m);
	case 0xffffU:
		return S_ISCHR(m) && ctx->vnode_is_tty;
	default:
		return false;
	}
}

static bool sb_eval_proc_attr(u16 attr, int restricted, int platform_binary,
			      bool is_initproc, bool is_sandboxed)
{
	switch (attr) {
	case 2U: /* is-restricted */
		return restricted > 0;
	case 3U: /* is-initproc */
		return is_initproc;
	case 4U: /* is-platform-binary */
		return platform_binary > 0;
	case 5U: /* is-sandboxed */
		return is_sandboxed;
	case 9U: /* is-apple-signed-executable */
		return platform_binary > 0;
	default:
		return false;
	}
}

static int sb_eval_node_cond(const struct macho_sandbox_profile *p,
			     const struct sb_node *nd,
			     const struct macho_sandbox_eval_ctx *ctx,
			     const char **loaded_ent, u16 *loaded_ent_len)
{
	const u8 *pay = p->pool + nd->payload_off;
	bool is_80 = (nd->code & 0x80U) != 0U;
	u8 base = nd->code & 0x7fU;

	switch (base) {
	case SB_FILT_PATH:
		/*
		 * A verified firmlink pair differs by the Data volume prefix.
		 * Match the logical name regardless of the lookup mount. The
		 * physical name remains available to extension callbacks.
		 */
		if (ctx->has_alt_path && ctx->alt_path_len < ctx->path_len)
			return sb_eval_str_node(p, nd, true, ctx->alt_path,
						ctx->alt_path_len);
		return sb_eval_str_node(p, nd, ctx->has_path, ctx->path,
					ctx->path_len);
	case SB_FILT_MOUNT_REL_PATH:
		return sb_eval_str_node(p, nd, ctx->has_mount_path,
					ctx->mount_path, ctx->mount_path_len);
	case SB_FILT_XATTR:
		return sb_eval_str_node(p, nd, ctx->has_xattr_name,
					ctx->xattr_name, ctx->xattr_name_len);
	case SB_FILT_FILE_MODE:
		if (!ctx->has_vnode_mode)
			return 0;
		if (is_80)
			return sb_eval_bitmask_val(p, nd, ctx->vnode_mode & 07777U);
		return ((ctx->vnode_mode & 07777U) & nd->operand) != 0U;
	case SB_FILT_POSIX_IPC_NAME:
		return sb_eval_str_node(p, nd, ctx->has_posix_name,
					ctx->posix_name, ctx->posix_name_len);
	case SB_FILT_GLOBAL_NAME:
		return sb_eval_str_node(p, nd, ctx->has_global_name,
					ctx->global_name, ctx->global_name_len);
	case SB_FILT_LOCAL_NAME:
		return sb_eval_str_node(p, nd, ctx->has_local_name,
					ctx->local_name, ctx->local_name_len);
	case SB_FILT_LOCAL_ENDPOINT:
		return sb_eval_endpoint(nd, ctx->has_local_ep,
					ctx->local_proto, ctx->local_is_localhost,
					ctx->local_port);
	case SB_FILT_REMOTE_ENDPOINT:
		if (ctx->has_remote_ep)
			return sb_eval_endpoint(nd, true, ctx->remote_proto,
						ctx->remote_is_localhost,
						ctx->remote_port);
		if (ctx->has_remote_localhost)
			return nd->payload_len == 0U &&
			       ctx->remote_proto_host == nd->aux_u16;
		return 0;
	case SB_FILT_CONTROL_NAME:
		return sb_eval_str_node(p, nd, ctx->has_control_name,
					ctx->control_name, ctx->control_name_len);
	case SB_FILT_SOCKET_DOMAIN:
		return sb_eval_int_node(p, nd, ctx->has_sock_domain,
					ctx->sock_domain);
	case SB_FILT_SOCKET_TYPE:
		return sb_eval_int_node(p, nd, ctx->has_sock_type,
					ctx->sock_type);
	case SB_FILT_SOCKET_PROTO:
		return sb_eval_int_node(p, nd, ctx->has_sock_proto,
					ctx->sock_proto);
	case SB_FILT_TARGET: {
		u16 tmask = ctx->has_target_mask ? ctx->target_mask :
			    (ctx->target_self ? MACHO_SB_TARGET_SELF :
						MACHO_SB_TARGET_OTHERS);
		u16 bit;

		if (!is_80)
			return (tmask & (1U << nd->operand)) != 0U;
		for (bit = 1U; bit <= 7U; bit++) {
			if ((tmask & (1U << bit)) &&
			    sb_eval_bitmask_val(p, nd, bit))
				return 1;
		}
		return 0;
	}
	case SB_FILT_FSCTL_CMD:
		return sb_eval_int_node(p, nd, ctx->has_fsctl_cmd,
					ctx->fsctl_cmd);
	case SB_FILT_IOCTL_CMD:
		return sb_eval_int_node(p, nd, ctx->has_ioctl_cmd,
					ctx->ioctl_cmd);
	case SB_FILT_IOKIT_CLASS:
		return sb_eval_str_array_node(p, nd, ctx->iokit_classes,
					      ctx->iokit_class_count);
	case SB_FILT_IOKIT_PROPERTY:
		return sb_eval_str_node(p, nd, ctx->has_iokit_prop,
					ctx->iokit_prop, ctx->iokit_prop_len);
	case SB_FILT_IOKIT_CONNECTION:
		return sb_eval_str_array_node(p, nd, ctx->iokit_conn_classes,
					      ctx->iokit_conn_class_count);
	case SB_FILT_DEVICE_MAJOR:
		return sb_eval_int_node(p, nd, ctx->has_vnode_rdev,
					ctx->vnode_major);
	case SB_FILT_DEVICE_MINOR:
		return sb_eval_int_node(p, nd, ctx->has_vnode_rdev,
					ctx->vnode_minor);
	case SB_FILT_DEVICE_CONFORMS_TO: {
		size_t i;

		if (!ctx->iokit_classes)
			return 0;
		for (i = 0; i < ctx->iokit_class_count; i++) {
			const char *cls = ctx->iokit_classes[i];

			if (cls && strlen(cls) == nd->payload_len &&
			    !memcmp(cls, pay, nd->payload_len))
				return 1;
		}
		return 0;
	}
	case SB_FILT_EXTENSION:
	case SB_FILT_USER_INTENT_EXTENSION:
		return ctx->has_extension &&
		       ctx->has_extension(ctx, (const char *)pay, nd->payload_len);
	case SB_FILT_EXTENSION_CLASS:
		return sb_eval_str_node(p, nd, ctx->has_issue_ext_class,
					ctx->issue_ext_class,
					ctx->issue_ext_class_len);
	case SB_FILT_AE_DEST:
		return sb_eval_str_node(p, nd, ctx->has_ae_dest,
					ctx->ae_dest, ctx->ae_dest_len);
	case SB_FILT_SYSTEM_ATTR:
		/* apple-internal / internal debug flags are false on release kernel. */
		return 0;
	case SB_FILT_AUTH_RIGHT:
		return sb_eval_str_node(p, nd, ctx->has_right_name,
					ctx->right_name, ctx->right_name_len);
	case SB_FILT_PREF_DOMAIN:
		return sb_eval_str_node(p, nd, ctx->has_pref_domain,
					ctx->pref_domain, ctx->pref_domain_len);
	case SB_FILT_VNODE_TYPE:
		if (!is_80)
			return sb_vnode_type_matches(ctx, nd->operand);
		{
			u16 vt;

			for (vt = 1U; vt <= 7U; vt++) {
				if (sb_vnode_type_matches(ctx, vt) &&
				    sb_eval_bitmask_val(p, nd, vt))
					return 1;
			}
			return 0;
		}
	case SB_FILT_ENTITLEMENT_LOAD:
		*loaded_ent = (const char *)pay;
		*loaded_ent_len = nd->payload_len;
		if (!ctx->subject_mm)
			return 0;
		return macho_sandbox_entitlement(ctx->subject_mm,
						 *loaded_ent,
						 *loaded_ent_len) == 1;
	case SB_FILT_ENTITLEMENT_BOOL_VAL: {
		int ent = 0;

		if (ctx->subject_mm && *loaded_ent)
			ent = macho_sandbox_entitlement(ctx->subject_mm,
							*loaded_ent,
							*loaded_ent_len);
		return (ent == 1) == (nd->operand != 0U);
	}
	case SB_FILT_ENTITLEMENT_STR_VAL:
		/* TODO: evaluate the string value. A miss can lead to either policy result. */
		return 0;
	case SB_FILT_KEXT_BUNDLE_ID:
		return sb_eval_str_node(p, nd, ctx->has_kext_bundle_id,
					ctx->kext_bundle_id,
					ctx->kext_bundle_id_len);
	case SB_FILT_INFO_TYPE:
		return sb_eval_str_node(p, nd, ctx->has_info_type,
					ctx->info_type, ctx->info_type_len);
	case SB_FILT_NOTIFICATION_NAME:
		return sb_eval_str_node(p, nd, ctx->has_notif_name,
					ctx->notif_name, ctx->notif_name_len);
	case SB_FILT_NOTIFICATION_PAYLOAD: {
		bool has_pay = ctx->has_notif_name && ctx->notif_has_payload;

		return has_pay == (nd->operand != 0U);
	}
	case SB_FILT_SEMAPHORE_OWNER: {
		u16 smask = ctx->has_sem_owner_mask ? ctx->sem_owner_mask :
			    (ctx->has_target_mask ? ctx->target_mask : 0U);

		return (smask & (1U << nd->operand)) != 0U;
	}
	case SB_FILT_SYSCTL_NAME:
		return sb_eval_str_node(p, nd, ctx->has_sysctl_name,
					ctx->sysctl_name, ctx->sysctl_name_len);
	case SB_FILT_PROCESS_PATH:
		return sb_eval_str_node(p, nd, ctx->has_proc_path,
					ctx->proc_path, ctx->proc_path_len);
	case SB_FILT_ROOTLESS_BOOT_DEVICE:
	case SB_FILT_ROOTLESS_DISK:
	case SB_FILT_DATAVAULT_DISK:
	case SB_FILT_STORAGE_CLASS_EXT:
		return nd->operand == 0U;
	case SB_FILT_SUBJECT_ATTR:
		if (!is_80)
			return sb_eval_proc_attr(nd->operand,
						 ctx->subject_restricted,
						 ctx->subject_platform_binary,
						 ctx->subject_is_initproc,
						 ctx->subject_sandboxed);
		{
			u16 attr;

			for (attr = 0U; attr <= 17U; attr++) {
				if (sb_eval_proc_attr(attr,
						      ctx->subject_restricted,
						      ctx->subject_platform_binary,
						      ctx->subject_is_initproc,
						      ctx->subject_sandboxed) &&
				    sb_eval_bitmask_val(p, nd, attr))
					return 1;
			}
			return 0;
		}
	case SB_FILT_NVRAM_VAR:
		return sb_eval_str_node(p, nd, ctx->has_nvram_var,
					ctx->nvram_var, ctx->nvram_var_len);
	case SB_FILT_CSR:
	case SB_FILT_IOKIT_USB_INTF_CLASS:
	case SB_FILT_IOKIT_USB_INTF_SUBCLASS:
	case SB_FILT_IOKIT_REG_ENTRY_ATTR:
		/* TODO: CSR, USB interface and registry predicates currently always miss. */
		return 0;
	case SB_FILT_XPC_SERVICE_NAME:
		return sb_eval_str_node(p, nd, ctx->has_xpc_name,
					ctx->xpc_name, ctx->xpc_name_len);
	case SB_FILT_REBOOT_FLAGS:
		if (!ctx->has_reboot_flags)
			return 0;
		return ((ctx->reboot_flags & nd->operand) != 0U) ||
		       (!ctx->reboot_flags && !nd->operand);
	case SB_FILT_EXT_PATH_ANCESTOR: {
		bool is_anc;

		if (!ctx->has_path)
			return 0;
		is_anc = ctx->has_extension_ancestor &&
			 ctx->has_extension_ancestor(ctx);
		return is_anc == (nd->operand != 0U);
	}
	case SB_FILT_FILE_ATTR:
		if (!is_80)
			return nd->operand < 32U &&
			       (ctx->file_attr_mask & (1U << nd->operand)) != 0U;
		return 0;
	case SB_FILT_STORAGE_CLASS:
		return ctx->has_storage_class && ctx->storage_class &&
		       ctx->storage_class_len == nd->payload_len &&
		       !memcmp(ctx->storage_class, pay, nd->payload_len);
	case SB_FILT_ANCESTOR_ENTITLEMENT:
		return ctx->has_ancestor_entitlement &&
		       ctx->has_ancestor_entitlement(ctx, (const char *)pay,
						     nd->payload_len);
	case SB_FILT_UNIX_SYSCALL:
		return sb_eval_int_node(p, nd, ctx->has_unix_syscall,
					ctx->unix_syscall);
	case SB_FILT_TARGET_ENTITLEMENT:
		if (ctx->target_mm)
			return macho_sandbox_entitlement(ctx->target_mm,
							 (const char *)pay,
							 nd->payload_len) == 1;
		return ctx->has_target_entitlement &&
		       ctx->has_target_entitlement(ctx, (const char *)pay,
						   nd->payload_len);
	case SB_FILT_STORAGE_CLASS_NAME:
		return sb_eval_str_node(p, nd, ctx->has_storage_class,
					ctx->storage_class,
					ctx->storage_class_len);
	case SB_FILT_IOKIT_METHOD:
		return sb_eval_int_node(p, nd, ctx->has_iokit_method,
					ctx->iokit_method);
	case SB_FILT_MACH_TRAP:
		return sb_eval_int_node(p, nd, ctx->has_mach_trap,
					ctx->mach_trap);
	case SB_FILT_MIG_ROUTINE:
		return sb_eval_int_node(p, nd, ctx->has_mig_routine,
					ctx->mig_routine);
	case SB_FILT_IOKIT_UC_TYPE:
		return sb_eval_int_node(p, nd, ctx->has_iokit_uc_type,
					ctx->iokit_uc_type);
	case SB_FILT_FCNTL_CMD:
		return sb_eval_int_node(p, nd, ctx->has_fcntl_cmd,
					ctx->fcntl_cmd);
	case SB_FILT_SOCKOPT_LEVEL:
		return sb_eval_int_node(p, nd, ctx->has_sockopt_level,
					ctx->sockopt_level);
	case SB_FILT_SOCKOPT_NAME:
		return sb_eval_int_node(p, nd, ctx->has_sockopt_name,
					ctx->sockopt_name);
	case SB_FILT_MAC_POLICY_NAME:
		return sb_eval_str_node(p, nd, ctx->has_mac_policy,
					ctx->mac_policy, ctx->mac_policy_len);
	case SB_FILT_MAC_SYSCALL_NR:
		return sb_eval_int_node(p, nd, ctx->has_mac_syscall_nr,
					ctx->mac_syscall_nr);
	case SB_FILT_STATE_FLAG:
		return nd->operand < 64U &&
		       (ctx->state_flags & (1ULL << nd->operand)) != 0ULL;
	case SB_FILT_RESPONSIBLE_ENTITLEMENT:
		if (ctx->has_responsible_entitlement)
			return ctx->has_responsible_entitlement(
				ctx, (const char *)pay, nd->payload_len);
		if (!ctx->subject_mm)
			return 0;
		return macho_sandbox_entitlement(ctx->subject_mm,
						 (const char *)pay,
						 nd->payload_len) == 1;
	case SB_FILT_ENTITLEMENT:
	case SB_FILT_ENTITLEMENT_PRESENT:
	case SB_FILT_EXCEPTION_ENTITLEMENT:
		if (!ctx->subject_mm)
			return 0;
		return macho_sandbox_entitlement(ctx->subject_mm,
						 (const char *)pay,
						 nd->payload_len) == 1;
	case SB_FILT_PROFILE_FLAG:
		return nd->operand < p->tested_pflag_count &&
		       p->tested_pflag_vals[nd->operand];
	case SB_FILT_EXT_TOKEN_ATTR:
		return nd->operand == 0U &&
		       ctx->has_ext_token_bound && ctx->ext_token_bound;
	case SB_FILT_TARGET_ATTR:
		if (!ctx->has_target_attrs)
			return 0;
		return sb_eval_proc_attr(nd->operand,
					 ctx->target_restricted,
					 ctx->target_platform_binary,
					 ctx->target_is_initproc,
					 ctx->target_sandboxed);
	default:
		return 0;
	}
}

int macho_sandbox_profile_eval_status(const struct macho_sandbox_profile *profile,
				      unsigned int op,
				      const struct macho_sandbox_eval_ctx *ctx)
{
	static const struct macho_sandbox_eval_ctx sb_empty_ctx;
	const struct macho_sandbox_eval_ctx *c = ctx ? ctx : &sb_empty_ctx;
	const char *loaded_ent = NULL;
	u16 loaded_ent_len = 0;
	u16 cur;

	if (!profile || op >= profile->op_count)
		return MACHO_SB_EVAL_DENY;

	cur = profile->roots[op];
	for (unsigned int step = 0; step <= profile->node_count; step++) {
		const struct sb_node *nd = &profile->nodes[cur];
		int cond;

		if (nd->tag == SB_NODE_TERMINAL) {
			if (nd->code & SB_TERM_DENY)
				return MACHO_SB_EVAL_DENY;
			return (nd->code & SB_TERM_NO_SANDBOX) ?
				MACHO_SB_EVAL_ALLOW_NO_SANDBOX :
				MACHO_SB_EVAL_ALLOW;
		}
		cond = sb_eval_node_cond(profile, nd, c,
					 &loaded_ent, &loaded_ent_len);
		if (cond < 0)
			return cond;
		cur = cond ? nd->match_idx : nd->miss_idx;
	}
	return MACHO_SB_EVAL_DENY;
}

bool macho_sandbox_profile_eval(const struct macho_sandbox_profile *profile,
				unsigned int op,
				const struct macho_sandbox_eval_ctx *ctx)
{
	return macho_sandbox_profile_eval_status(profile, op, ctx) > 0;
}
