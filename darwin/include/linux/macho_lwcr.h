/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * AppleMobileFileIntegrity (AMFI) & Lightweight Code Requirements
 * (LWCR) interfaces for Darwin compatibility on Linux (x86_64 LP64).
 */
#ifndef _LINUX_MACHO_LWCR_H
#define _LINUX_MACHO_LWCR_H

#include <linux/compiler_types.h>
#include <linux/errno.h>
#include <linux/macho_security_bridge.h>
#include <linux/sizes.h>
#include <linux/types.h>

struct file;
struct linux_binprm;
struct macho_amfi_cs;
struct macho_amfi_proc;
struct macho_amfi_spawn;
struct macho_amfi_user_client;
struct macho_io_service;
struct mm_struct;
struct signal_struct;
struct task_struct;

/* XNU CS_MAX_BLOB_SIZE, shared by exec and file signature readers. */
#define MACHO_CS_MAX_FILE_SIGNATURE	(SZ_32M + SZ_8M)

/* Code-signing magic numbers & SuperBlob slot selectors */
#define MACHO_CSMAGIC_CODEDIRECTORY			0xfade0c02U
#define MACHO_CSMAGIC_EMBEDDED_SIGNATURE		0xfade0cc0U
#define MACHO_CSMAGIC_BLOBWRAPPER			0xfade0b01U
#define MACHO_CSMAGIC_EMBEDDED_ENTITLEMENTS		0xfade7171U
#define MACHO_CSMAGIC_EMBEDDED_DER_ENTITLEMENTS		0xfade7172U
#define MACHO_CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT	0xfade8181U

#define MACHO_CSSLOT_CODEDIRECTORY			0U
#define MACHO_CSSLOT_INFOSLOT				1U
#define MACHO_CSSLOT_REQUIREMENTS			2U
#define MACHO_CSSLOT_ENTITLEMENTS			5U
#define MACHO_CSSLOT_DER_ENTITLEMENTS			7U
#define MACHO_CSSLOT_LAUNCH_CONSTRAINT_SELF		8U
#define MACHO_CSSLOT_LAUNCH_CONSTRAINT_PARENT		9U
#define MACHO_CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE	10U
#define MACHO_CSSLOT_LIBRARY_CONSTRAINT			11U
#define MACHO_CSSLOT_ALTERNATE_CODEDIRECTORIES		0x1000U
#define MACHO_CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT	0x1005U
#define MACHO_CSSLOT_SIGNATURESLOT			0x10000U

/* Code-signing status flags (CS_*) */
#define MACHO_AMFI_CS_VALID			0x00000001U
#define MACHO_AMFI_CS_ADHOC			0x00000002U
#define MACHO_AMFI_CS_GET_TASK_ALLOW		0x00000004U
#define MACHO_AMFI_CS_INSTALLER			0x00000008U
#define MACHO_AMFI_CS_FORCED_LV			0x00000010U
#define MACHO_AMFI_CS_INVALID_ALLOWED		0x00000020U
#define MACHO_AMFI_CS_HARD			0x00000100U
#define MACHO_AMFI_CS_KILL			0x00000200U
#define MACHO_AMFI_CS_CHECK_EXPIRATION		0x00000400U
#define MACHO_AMFI_CS_RESTRICT			0x00000800U
#define MACHO_AMFI_CS_ENFORCEMENT		0x00001000U
#define MACHO_AMFI_CS_REQUIRE_LV		0x00002000U
#define MACHO_AMFI_CS_ENTITLEMENTS_VALIDATED	0x00004000U
#define MACHO_AMFI_CS_NVRAM_UNRESTRICTED	0x00008000U
#define MACHO_AMFI_CS_RUNTIME			0x00010000U
#define MACHO_AMFI_CS_LINKER_SIGNED		0x00020000U
#define MACHO_AMFI_CS_PLATFORM_BINARY		0x04000000U
#define MACHO_AMFI_CS_PLATFORM_PATH		0x08000000U
#define MACHO_AMFI_CS_DEBUGGED			0x10000000U
#define MACHO_AMFI_CS_SIGNED			0x20000000U
#define MACHO_AMFI_CS_DEV_CODE			0x40000000U
#define MACHO_AMFI_CS_DATAVAULT_CONTROLLER	0x80000000U

#define MACHO_AMFI_CS_ALLOWED_MACHO \
	(MACHO_AMFI_CS_ADHOC | MACHO_AMFI_CS_HARD | MACHO_AMFI_CS_KILL | \
	 MACHO_AMFI_CS_CHECK_EXPIRATION | MACHO_AMFI_CS_RESTRICT | \
	 MACHO_AMFI_CS_ENFORCEMENT | MACHO_AMFI_CS_REQUIRE_LV | \
	 MACHO_AMFI_CS_RUNTIME | MACHO_AMFI_CS_LINKER_SIGNED)

/* Code-signing validation categories */
enum macho_cs_validation_category {
	MACHO_CS_VAL_CAT_INVALID	= 0,
	MACHO_CS_VAL_CAT_PLATFORM	= 1,
	MACHO_CS_VAL_CAT_TESTFLIGHT	= 2,
	MACHO_CS_VAL_CAT_DEVELOPMENT	= 3,
	MACHO_CS_VAL_CAT_APP_STORE	= 4,
	MACHO_CS_VAL_CAT_ENTERPRISE	= 5,
	MACHO_CS_VAL_CAT_DEVELOPER_ID	= 6,
	MACHO_CS_VAL_CAT_LOCAL_SIGNING	= 7,
	MACHO_CS_VAL_CAT_ROSETTA	= 8,
	MACHO_CS_VAL_CAT_OOPJIT		= 9,
	MACHO_CS_VAL_CAT_NONE		= 10,
};

/* __mac_syscall("AMFI", op, arg) operation numbers (25F71) */
enum macho_amfi_mac_op {
	AMFI_OP_CHECK_DYLD_POLICY_SELF		= 90,
	AMFI_OP_CDHASH_IN_TRUSTCACHE		= 95,
	AMFI_OP_GET_BOOTARG_STATE		= 96,
	AMFI_OP_GET_LOCAL_SIGNING_PRIVATE_KEY	= 97,
	AMFI_OP_GET_LOCAL_SIGNING_PUBLIC_KEY	= 98,
	AMFI_OP_SET_LOCAL_SIGNING_PUBLIC_KEY	= 99,
	AMFI_OP_AUTHORIZE_LOCAL_SIGNING		= 100,
	AMFI_OP_MATCH_PROCESS			= 102,
	AMFI_OP_REM_ENABLE			= 103,
	AMFI_OP_REM_STATUS			= 104,
};

/* dyld policy input/output bitmasks (op = 90) */
#define AMFI_DYLD_IN_SIMULATOR			0x001ULL
#define AMFI_DYLD_IN_HAS_RESTRICT_SECTION	0x002ULL
#define AMFI_DYLD_IN_IS_ENCRYPTED		0x004ULL

#define AMFI_DYLD_OUT_ALLOW_AT_PATH			0x001ULL
#define AMFI_DYLD_OUT_ALLOW_PATH_VARS			0x002ULL
#define AMFI_DYLD_OUT_ALLOW_CUSTOM_SHARED_CACHE		0x004ULL
#define AMFI_DYLD_OUT_ALLOW_FALLBACK_PATHS		0x008ULL
#define AMFI_DYLD_OUT_ALLOW_PRINT_VARS			0x010ULL
#define AMFI_DYLD_OUT_ALLOW_FAILED_LIBRARY_INSERTION	0x020ULL
#define AMFI_DYLD_OUT_ALLOW_LIBRARY_INTERPOSING		0x040ULL
#define AMFI_DYLD_OUT_ALLOW_EMBEDDED_VARS		0x080ULL
#define AMFI_DYLD_OUT_ALLOW_DEBUGGING_UNRESTRAINED	0x100ULL
#define AMFI_DYLD_OUT_ALLOW_INLINE_TC			0x200ULL

struct amfi_dyld_policy_args {
	u64 flags_in;
	u64 flags_out_ptr;
};

struct amfi_cdhash_tc_args {
	u8  cdhash[20];
	u32 reserved;
	u64 in_trustcache_out;
};

struct amfi_key_buf_args {
	u64 buf;
	u64 len;
};

#define AMFI_LOCAL_SIGNING_PRIVKEY_LEN	145U
#define AMFI_LOCAL_SIGNING_PUBKEY_LEN	97U
#define AMFI_CDHASH_LEN			20U

/* LWCR process match wire ABI (op = 102) */
#define AMFI_LWCR_MAX_DER_SIZE		16384U
#define AMFI_LWCR_MESSAGE_SIZE		1024U
#define AMFI_LWCR_RESULT_SIZE		1028U

enum amfi_lwcr_result_code {
	AMFI_LWCR_MATCH		= 0,
	AMFI_LWCR_NO_MATCH	= 1,
	AMFI_LWCR_INVALID_LWCR	= 2,
	AMFI_LWCR_UNSUPPORTED	= 3,
	AMFI_LWCR_STALE_TOKEN	= 4,
	AMFI_LWCR_INVALID_BUFFER = 5,
};

struct amfi_lwcr_match_result {
	u32  code;
	char message[AMFI_LWCR_MESSAGE_SIZE];
};

struct amfi_lwcr_match_request {
	u32 token[8];
	u64 constraint;
	u32 length;
	u32 reserved1;
	u64 result;
	u32 capacity;
	u32 reserved2;
};

/* Shared kernel code-signing process fact snapshot */
struct darwin_cs_process_facts {
	pid_t		pid;
	u32		pidversion;
	u32		audit_token[8];

	bool		is_signed;
	bool		is_platform_binary;
	bool		is_init_proc;
	bool		is_sip_protected;
	bool		on_system_volume;
	bool		in_tc_with_ccat;

	u32		validation_category;
	u64		csflags;
	u32		macho_platform;
	u32		macho_sdk;
	u64		slice_offset;

	u8		cdhash[AMFI_CDHASH_LEN];
	bool		has_cdhash;

	char		signing_id[128];
	size_t		signing_id_len;
	bool		has_signing_id;

	char		team_id[64];
	size_t		team_id_len;
	bool		has_team_id;

	const u8	*xml_entitlements;
	size_t		xml_entitlements_len;
	const u8	*der_entitlements;
	size_t		der_entitlements_len;
};

/* sysctl security.mac.amfi.* MIB identifiers */
#define DARWIN_MAC_AMFI					0x10010

enum macho_amfi_sysctl_leaf {
	DARWIN_AMFI_ALLOW_ONLY_PLATFORM_CODE		= 1,
	DARWIN_AMFI_DEVELOPER_MODE_STATUS		= 2,
	DARWIN_AMFI_DEVELOPER_MODE_RESOLVED		= 3,
	DARWIN_AMFI_RESTRICTED_EXECUTION_MODE_STATUS	= 4,
	DARWIN_AMFI_QA_ROOT_CERTS_ALLOWED		= 5,
	DARWIN_AMFI_UNSIGNED_CODE_POLICY		= 6,
};

/* AppleMobileFileIntegrity IORegistry & UserClient constants */
#define MACHO_IO_AMFI_ENTRY_ID			0x400000000000010cULL
#define MACHO_IO_AMFI_DEFAULT_PARENT_ID		0x4000000000000102ULL /* IOResources */

#define MACHO_AMFI_IO_SUCCESS			0U
#define MACHO_AMFI_IO_NO_MEMORY			0xe00002bdU
#define MACHO_AMFI_IO_BAD_ARGUMENT		0xe00002c2U
#define MACHO_AMFI_IO_UNSUPPORTED		0xe00002c7U
#define MACHO_AMFI_IO_VM_ERROR			0xe00002c8U
#define MACHO_AMFI_IO_NOT_OPEN			0xe00002cdU
#define MACHO_AMFI_IO_NOT_PERMITTED		0xe00002e2U

#ifdef CONFIG_BINFMT_MACHO

/* 1. __mac_syscall("AMFI", op, arg) */
long macho_amfi_mac_syscall(int operation, const void __user *argument);

/* 2. Embedded & parent launch-constraint evaluation */
bool macho_parent_constraint_matches(const u8 *der, size_t length,
				     const char *parent_identifier);
int macho_verify_platform_parent_constraint(struct file *file,
					    const char *parent_signing_id);

/* 3. Exec code-signing snapshot, launch constraints & lifecycle */
int macho_amfi_bprm_check_and_setup(struct linux_binprm *bprm,
				    u64 slice_start, u64 slice_size,
				    u32 macho_platform, u32 macho_sdk);
int macho_amfi_verify_library_constraint(struct mm_struct *mm,
					 struct file *library_file,
					 u64 slice_start);
struct macho_amfi_cs *macho_amfi_cs_dup(struct macho_amfi_cs *cs);
void macho_amfi_cs_free(struct macho_amfi_cs *cs);
int macho_amfi_proc_fork(struct signal_struct *child_sig);
void macho_amfi_proc_free(struct signal_struct *sig);

int macho_amfi_query_process_facts(pid_t pid, u32 expected_pidversion,
				   struct darwin_cs_process_facts *out,
				   struct macho_amfi_cs **cs_hold_out);

/* 4. posix_spawn "AMFI" MAC policy extension */
int macho_amfi_spawn_prepare(const void __user *der_uptr, size_t der_len,
			     struct macho_amfi_spawn **out);
int macho_amfi_spawn_prepare_kernel(const u8 *der, size_t der_len,
				    struct macho_amfi_spawn **out);
int macho_amfi_spawn_parse_mac_area(const void __user *area_addr, u64 area_size,
				    struct macho_amfi_spawn **out);
struct macho_amfi_spawn *macho_amfi_spawn_get(struct macho_amfi_spawn *sp);
void macho_amfi_spawn_free(struct macho_amfi_spawn *sp);

/* 5. AppleMobileFileIntegrity IORegistry service & UserClient */
int macho_amfi_iokit_register_service(u64 parent_entry_id, u32 backend_kind);
struct macho_io_service *macho_amfi_iokit_get_service(void);
int macho_amfi_iokit_superclass(const char *class_name, char *buffer,
				size_t size);
const char * const *macho_amfi_iokit_service_classes(size_t *count_out);
const char * const *macho_amfi_iokit_uc_classes(size_t *count_out);
u32 macho_amfi_iokit_open(u32 connect_type,
			  struct macho_amfi_user_client **uc_out);
u32 macho_amfi_iokit_close(struct macho_amfi_user_client *uc);
void macho_amfi_iokit_release(void *kobject);
struct macho_io_service *
macho_amfi_iokit_uc_service(struct macho_amfi_user_client *uc);
struct macho_io_service *
macho_amfi_iokit_uc_entry(struct macho_amfi_user_client *uc);
u32 macho_amfi_iokit_external_method(struct macho_amfi_user_client *uc,
				     u32 selector,
				     const u64 *scalar_in, u32 scalar_in_count,
				     const void *struct_in, size_t struct_in_size,
				     u64 *scalar_out, u32 *scalar_out_count,
				     void *struct_out, size_t *struct_out_size);

/* 6. sysctl security.mac.amfi.* */
long macho_amfi_sysctl(int leaf, void __user *oldp, size_t __user *oldlenp,
		       const void __user *newp, size_t newlen);
long macho_amfi_sysctl_byname(const char *name, void __user *oldp,
			      size_t __user *oldlenp,
			      const void __user *newp, size_t newlen);
bool macho_amfi_developer_mode_enabled(void);
bool macho_amfi_rem_enabled(void);
bool macho_amfi_only_platform_code_allowed(void);

#else /* !CONFIG_BINFMT_MACHO */

static inline long macho_amfi_mac_syscall(int operation,
					  const void __user *argument)
{
	return -EOPNOTSUPP;
}

static inline bool macho_parent_constraint_matches(const u8 *der, size_t length,
						   const char *parent_identifier)
{
	return false;
}

static inline int macho_verify_platform_parent_constraint(struct file *file,
							  const char *parent_signing_id)
{
	return -ENOSYS;
}

static inline struct macho_amfi_cs *macho_amfi_cs_dup(struct macho_amfi_cs *cs)
{
	return NULL;
}

static inline void macho_amfi_cs_free(struct macho_amfi_cs *cs)
{
}

static inline int macho_amfi_proc_fork(struct signal_struct *child_sig)
{
	return 0;
}

static inline void macho_amfi_proc_free(struct signal_struct *sig)
{
}

static inline void macho_amfi_spawn_free(struct macho_amfi_spawn *sp)
{
}

#endif /* CONFIG_BINFMT_MACHO */

#endif /* _LINUX_MACHO_LWCR_H */
