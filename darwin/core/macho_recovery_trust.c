// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Admission policy for measured Intel macOS platforms. */
#include <crypto/sha2.h>
#include <linux/blkdev.h>
#include <linux/cred.h>
#include <linux/macho_cred.h>
#include <linux/dm-verity-loadpin.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hex.h>
#include <linux/init.h>
#include <linux/initrd.h>
#include <linux/limits.h>
#include <linux/macho.h>
#include <linux/macho_fs.h>
#include <linux/macho_ipc.h>
#include <linux/macho_lwcr.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/user_namespace.h>

#include "macho_cs_internal.h"

#define MACHO_TC_HEADER		24
#define MACHO_TC_ENTRY_SIZE	24
#define MACHO_CDHASH_SIZE	20
#define MACHO_MAX_TRUST_CACHES	3

struct macho_platform_verity_root {
	u8 digest[SHA256_DIGEST_SIZE];
	bool has_darwin_metadata;
	bool can_be_system_root;
};

struct macho_platform_trust_cache {
	const char *name;
	const char *cache_path;
	u8 *cache;
	size_t cache_size;
	size_t payload_offset;
	u8 cache_sha256[SHA256_DIGEST_SIZE];
	u8 alt_cache_sha256[SHA256_DIGEST_SIZE];
	bool has_alt_sha256;
};

/* Keep launch authorities and receiver roles paired with their signed build. */
struct macho_platform_identities {
	u8 launchd[MACHO_CDHASH_SIZE];
	u8 xpcproxy[MACHO_CDHASH_SIZE];
	u8 receivers[MACHO_RECOVERY_SERVICE_COUNT][2][MACHO_CDHASH_SIZE];
};

struct macho_platform_profile {
	const char *name;
	const char *desktop_arg;
	const char *abi_release;
	const struct macho_platform_identities *identities;
	const struct macho_platform_trust_cache *caches;
	unsigned int cache_count;
	const struct macho_platform_verity_root *roots;
	unsigned int root_count;
};

static const struct macho_platform_identities identities_25f71 = {
	.launchd = {
		0xad, 0xa8, 0xd7, 0x6b, 0xcd, 0x3f, 0xfb, 0x81, 0x2a, 0xee,
		0xd5, 0x5c, 0xa3, 0xaf, 0x94, 0x48, 0x38, 0x2a, 0xbe, 0x66,
	},
	.xpcproxy = {
		0x50, 0x3f, 0x6d, 0xec, 0xce, 0x3a, 0x74, 0xcc, 0x77, 0x43,
		0xb2, 0xea, 0x48, 0x57, 0x34, 0xd7, 0x1d, 0x22, 0x4a, 0xd8,
	},
	.receivers = {
		[MACHO_RECOVERY_SERVICE_POWERD][0] = {
			0x35, 0x95, 0x39, 0xfc, 0xae, 0x1d, 0xd5, 0xb8, 0x2d, 0x4b,
			0x28, 0xdc, 0xcd, 0x94, 0xd4, 0xaf, 0x5d, 0x78, 0x55, 0xee,
		},
		[MACHO_RECOVERY_SERVICE_LAUNCHSERVICES][0] = {
			0x60, 0x84, 0x3f, 0xc0, 0x03, 0x23, 0x14, 0x83, 0x2e, 0x5e,
			0x94, 0xad, 0xbf, 0xec, 0x70, 0xde, 0xec, 0x29, 0x3f, 0x83,
		},
		[MACHO_RECOVERY_SERVICE_CF][0] = {
			0x25, 0x78, 0xfc, 0x93, 0xd1, 0xde, 0xb9, 0xa8, 0xb6, 0xca,
			0xc0, 0x78, 0x5a, 0xa6, 0x09, 0x3f, 0xb7, 0xb4, 0x39, 0x99,
		},
		/* The original cfprefsd x86_64h slice shares the same service role. */
		[MACHO_RECOVERY_SERVICE_CF][1] = {
			0x13, 0x68, 0x11, 0xda, 0x60, 0x5c, 0x6d, 0x13, 0x6d, 0x70,
			0x20, 0x7e, 0x08, 0x86, 0xa2, 0xf6, 0x0b, 0x8f, 0xe4, 0xd1,
		},
		[MACHO_RECOVERY_SERVICE_HID][0] = {
			0x6d, 0x9d, 0xa3, 0xca, 0x08, 0xc2, 0x8f, 0x2d, 0x43, 0xeb,
			0xd3, 0x9b, 0xb6, 0x9a, 0x79, 0x20, 0x86, 0x02, 0x88, 0x3e,
		},
		[MACHO_RECOVERY_SERVICE_RUNNINGBOARD][0] = {
			0x9f, 0x8f, 0xe5, 0xd4, 0xbc, 0x83, 0xbf, 0x45, 0xbd, 0xf6,
			0x62, 0x99, 0x60, 0x2b, 0x7c, 0x6a, 0x96, 0xa1, 0x26, 0xdb,
		},
		[MACHO_RECOVERY_SERVICE_TCC][0] = {
			0x76, 0xad, 0x43, 0xd5, 0x52, 0x5e, 0x46, 0x10, 0x33, 0xfa,
			0x03, 0xc0, 0x35, 0xb9, 0x90, 0x94, 0xfe, 0x60, 0x4f, 0x39,
		},
		[MACHO_RECOVERY_SERVICE_DISTNOTED][0] = {
			0x19, 0x3a, 0x14, 0x55, 0x3e, 0x45, 0xee, 0x65, 0x1c, 0x23,
			0xf0, 0x2b, 0x9c, 0xa2, 0x8c, 0x48, 0xe6, 0x22, 0x81, 0xcc,
		},
	},
};

static const struct macho_platform_verity_root recovery_roots[] = {
	{
		/* Reproducible conversion with APFS metadata. */
		.digest = {
			0x51, 0x65, 0x14, 0x1d, 0xc1, 0xc3, 0x77, 0x02,
			0x8b, 0x0b, 0xc1, 0xc1, 0x13, 0x7b, 0x2f, 0x81,
			0xb0, 0x72, 0xd1, 0x2d, 0xa9, 0x36, 0x56, 0xe5,
			0x66, 0x09, 0x22, 0x87, 0xe0, 0xde, 0x22, 0xb4,
		},
		.has_darwin_metadata = true,
		.can_be_system_root = true,
	}, {
		.digest = {
			0x1d, 0x06, 0xd3, 0xe0, 0xdc, 0xe4, 0xee, 0xe9,
			0x16, 0x7f, 0xcf, 0x0a, 0xc0, 0xc0, 0xa7, 0x61,
			0xbc, 0xcb, 0x56, 0x8e, 0x79, 0x66, 0xc9, 0x6f,
			0x20, 0x09, 0x15, 0xa9, 0x89, 0x36, 0xa5, 0x34,
		},
		.can_be_system_root = true,
	},
};

static u8 recovery_trust_cache[48095] __ro_after_init;

/* Apple OTA BaseSystem.dmg.x86.trustcache and its read-only ext4 conversions. */
static const struct macho_platform_trust_cache recovery_caches[] = {{
	.name = "25F71 Intel Recovery",
	.cache_path = "/macho-recovery.trustcache",
	.cache = recovery_trust_cache,
	.cache_size = sizeof(recovery_trust_cache),
	.payload_offset = 23,
	.cache_sha256 = {
		0x1e, 0xf4, 0x9e, 0xfd, 0x2f, 0x10, 0x7e, 0xe8,
		0x1b, 0x1c, 0xdd, 0x05, 0x2f, 0x81, 0xe0, 0x8d,
		0x9d, 0xeb, 0xae, 0xc0, 0x5f, 0x69, 0x23, 0xb8,
		0xcc, 0x13, 0xaf, 0x03, 0x92, 0x30, 0x8b, 0xb3,
	},
}};

static const struct macho_platform_profile recovery_profile = {
	.abi_release = "25.5.0",
	.identities = &identities_25f71,
	.name = "25F71 Intel Recovery",
	.caches = recovery_caches,
	.cache_count = ARRAY_SIZE(recovery_caches),
	.roots = recovery_roots,
	.root_count = ARRAY_SIZE(recovery_roots),
};

static const struct macho_platform_verity_root desktop_roots[] = {
	{
		/* Independently mounted Preboot with the original OS/App Cryptexes. */
		.digest = {
			0xcb, 0xa9, 0x2b, 0x73, 0x52, 0xd5, 0xf6, 0x21,
			0x09, 0xea, 0x34, 0x99, 0xf7, 0xcb, 0xc2, 0xff,
			0x7e, 0xa3, 0xb4, 0xc5, 0xf6, 0x48, 0x6a, 0x00,
			0xdb, 0xa1, 0x18, 0xf0, 0xeb, 0xb7, 0x3d, 0x21,
		},
		.has_darwin_metadata = true,
	}, {
		/* System with canonical Cryptex paths; also retains baseline contents. */
		.digest = {
			0xde, 0xb3, 0x0d, 0xff, 0xb0, 0xb5, 0x14, 0x9d,
			0x2c, 0x3e, 0xa6, 0xf0, 0x51, 0xcd, 0x40, 0x48,
			0xa1, 0x7d, 0xf1, 0x5a, 0x3b, 0xb1, 0xe4, 0xaf,
			0xc4, 0x84, 0x8b, 0xb5, 0xd5, 0x93, 0x6f, 0x21,
		},
		.has_darwin_metadata = true,
		.can_be_system_root = true,
	}, {
		/* Original desktop image for cold-boot baseline replay. */
		.digest = {
			0x4d, 0xf6, 0x84, 0xcc, 0x3d, 0x9f, 0xbf, 0xff,
			0x12, 0x9a, 0x25, 0xf8, 0xf4, 0x26, 0x4e, 0x3e,
			0x19, 0x48, 0x9b, 0xba, 0x99, 0x70, 0x8c, 0xe7,
			0x08, 0xbb, 0xb2, 0xd6, 0xb3, 0xf3, 0x8d, 0xef,
		},
		.has_darwin_metadata = true,
		.can_be_system_root = true,
	},
};

static u8 desktop_trust_cache[363865] __ro_after_init;
static u8 cryptex_system_trust_cache[4703] __ro_after_init;
static u8 cryptex_app_trust_cache[2039] __ro_after_init;

/* Original Intel BuildManifest: x86,StaticTrustCache and both Cryptex1 caches. */
static const struct macho_platform_trust_cache desktop_caches[] = {{
	.name = "25F71 Intel Desktop",
	.cache_path = "/macho-platform.trustcache",
	.cache = desktop_trust_cache,
	.cache_size = sizeof(desktop_trust_cache),
	.payload_offset = 25,
	.cache_sha256 = {
		0xb1, 0x87, 0x8a, 0xff, 0xaf, 0x4a, 0x99, 0x0e,
		0x93, 0x7f, 0xd9, 0x82, 0x93, 0x67, 0x77, 0x1b,
		0x15, 0x52, 0x44, 0x18, 0x50, 0x6a, 0x0b, 0xe6,
		0x4f, 0xbf, 0xce, 0x4f, 0xf4, 0xd1, 0xa5, 0xbb,
	},
}, {
	.name = "25F71 Intel Cryptex system",
	.cache_path = "/macho-cryptex-system.trustcache",
	.cache = cryptex_system_trust_cache,
	.cache_size = sizeof(cryptex_system_trust_cache),
	.payload_offset = 23,
	.cache_sha256 = {
		0x2b, 0x92, 0x37, 0xb9, 0xaf, 0x6b, 0x5a, 0xb0,
		0x54, 0x13, 0x81, 0x89, 0x80, 0x50, 0x75, 0x84,
		0x3f, 0x5d, 0x4c, 0x92, 0xf1, 0x8e, 0x2d, 0x59,
		0x54, 0x7a, 0x3c, 0xb2, 0x06, 0x01, 0x65, 0x4e,
	},
}, {
	.name = "25F71 Intel Cryptex app",
	.cache_path = "/macho-cryptex-app.trustcache",
	.cache = cryptex_app_trust_cache,
	.cache_size = sizeof(cryptex_app_trust_cache),
	.payload_offset = 23,
	.cache_sha256 = {
		0x62, 0xfe, 0x1b, 0xc4, 0x6f, 0xd7, 0x1c, 0xe0,
		0x03, 0xb1, 0x70, 0x40, 0x42, 0x5c, 0xde, 0xb4,
		0x91, 0xc6, 0xab, 0x7a, 0x3c, 0xa7, 0xbf, 0x27,
		0x3d, 0x49, 0x79, 0x04, 0x08, 0x08, 0xa8, 0x03,
	},
}};

static const struct macho_platform_profile desktop_25f71 = {
	.desktop_arg = "25f71-desktop",
	.abi_release = "25.5.0",
	.identities = &identities_25f71,
	.name = "25F71 Intel Desktop",
	.caches = desktop_caches,
	.cache_count = ARRAY_SIZE(desktop_caches),
	.roots = desktop_roots,
	.root_count = ARRAY_SIZE(desktop_roots),
};

/* Stock 25G342 Intel CodeDirectories checked against the static trust cache. */
static const struct macho_platform_identities identities_25g342 = {
	.launchd = {
		0x37, 0xf0, 0xbd, 0x2d, 0x98, 0xb5, 0x1f, 0x4e, 0x46, 0x14,
		0x27, 0xb7, 0x96, 0x2a, 0x0b, 0xf6, 0xc7, 0x2a, 0x6d, 0x02,
	},
	.xpcproxy = {
		0xed, 0xe6, 0x98, 0xf3, 0x56, 0xe3, 0x84, 0xa9, 0xfb, 0xd4,
		0x69, 0x7a, 0x07, 0xf9, 0xb4, 0xf5, 0xcb, 0xb2, 0x19, 0x75,
	},
	.receivers = {
		[MACHO_RECOVERY_SERVICE_POWERD][0] = {
			0x11, 0x72, 0xff, 0xb4, 0x7f, 0x61, 0x7b, 0xba, 0x5b, 0x99,
			0xf7, 0x42, 0xcc, 0x35, 0xe0, 0x5b, 0xe4, 0x41, 0xd6, 0xe9,
		},
		[MACHO_RECOVERY_SERVICE_LAUNCHSERVICES][0] = {
			0xa0, 0xee, 0xa2, 0x78, 0x95, 0xaa, 0x55, 0x64, 0x86, 0x35,
			0x1c, 0xe4, 0x71, 0x96, 0x0c, 0x4a, 0x5e, 0x2c, 0xba, 0x33,
		},
		[MACHO_RECOVERY_SERVICE_CF][0] = {
			0x97, 0x18, 0x0f, 0x95, 0xef, 0xac, 0xde, 0x00, 0x0b, 0x54,
			0xe2, 0xab, 0x2b, 0x1a, 0xe3, 0x5c, 0x2e, 0x76, 0x22, 0xef,
		},
		[MACHO_RECOVERY_SERVICE_CF][1] = {
			0xe3, 0x63, 0xa6, 0x03, 0xf4, 0xdc, 0x40, 0x3d, 0x4d, 0x13,
			0x25, 0x65, 0x4f, 0xa6, 0x9a, 0x3c, 0x2a, 0x29, 0x06, 0xc7,
		},
		[MACHO_RECOVERY_SERVICE_HID][0] = {
			0x80, 0x74, 0x17, 0x49, 0xbf, 0x4d, 0x15, 0x14, 0xbf, 0x70,
			0x6c, 0x14, 0x2c, 0xb0, 0xc6, 0xdf, 0xc6, 0x01, 0x56, 0x30,
		},
		[MACHO_RECOVERY_SERVICE_RUNNINGBOARD][0] = {
			0xa2, 0xd5, 0xcc, 0x4e, 0x75, 0xd7, 0x69, 0xf8, 0x4a, 0xb7,
			0x00, 0x4e, 0xb9, 0xe2, 0x18, 0x35, 0xe7, 0xd9, 0x25, 0xc2,
		},
		[MACHO_RECOVERY_SERVICE_TCC][0] = {
			0x43, 0xbe, 0x80, 0x74, 0xad, 0x87, 0x78, 0x5d, 0x3f, 0xc2,
			0xa6, 0x74, 0x9a, 0x47, 0x96, 0xc9, 0x70, 0x5e, 0x18, 0x08,
		},
		[MACHO_RECOVERY_SERVICE_DISTNOTED][0] = {
			0xf8, 0x06, 0xa5, 0x8f, 0x0f, 0x04, 0x54, 0x93, 0x1b, 0x31,
			0xc7, 0x76, 0x47, 0x37, 0x43, 0xc6, 0xbe, 0x74, 0xd0, 0x75,
		},
		[MACHO_RECOVERY_SERVICE_DISTNOTED][1] = {
			0xd1, 0xa7, 0xbf, 0x1a, 0x7f, 0xfc, 0x06, 0x64, 0x9e, 0xa4,
			0xc1, 0x61, 0x5c, 0x40, 0x99, 0x90, 0x23, 0x6b, 0x9a, 0x31,
		},
	},
};

#define MACHO_25G342_STATIC_ROOTS	3
#define MACHO_25G342_MAX_ROOTS		5

static struct macho_platform_verity_root roots_25g342[MACHO_25G342_MAX_ROOTS] __ro_after_init = {
	{
		/* The build selects the configured System root. */
		.has_darwin_metadata = true,
		.can_be_system_root = true,
	}, {
		/* Original 25G342 desktop System image for cold-boot baseline replay. */
		.digest = {
			0x88, 0xaa, 0xa0, 0x06, 0x08, 0x27, 0xf2, 0x77,
			0x6f, 0xdb, 0x64, 0xd6, 0xd0, 0x19, 0xa1, 0x27,
			0xe6, 0xe1, 0x3a, 0x94, 0x22, 0x32, 0xcb, 0xcb,
			0xd9, 0xb0, 0xf7, 0x83, 0xcf, 0xfd, 0x3f, 0xef,
		},
		.has_darwin_metadata = true,
		.can_be_system_root = true,
	}, {
		/* Preboot */
		.digest = {
			0x6a, 0x68, 0x46, 0x6a, 0x08, 0x69, 0x07, 0xcd,
			0x57, 0x47, 0xf1, 0x95, 0x59, 0x47, 0x03, 0x75,
			0x58, 0x53, 0xd5, 0x0e, 0x7a, 0x43, 0x96, 0xfa,
			0x52, 0xd8, 0x13, 0xf8, 0x12, 0xaf, 0xf9, 0xbe,
		},
		.has_darwin_metadata = true,
	},
};

static u8 platform_cache_25g342[364105] __ro_after_init;
static u8 cryptex_system_cache_25g342[3719] __ro_after_init;
static u8 cryptex_app_cache_25g342[1415] __ro_after_init;

static const struct macho_platform_trust_cache caches_25g342[] = {{
	.name = "25G342 Intel Desktop",
	.cache_path = "/macho-platform.trustcache",
	.cache = platform_cache_25g342,
	.cache_size = sizeof(platform_cache_25g342),
	.payload_offset = 25,
	.cache_sha256 = {
		0xda, 0x1a, 0x3b, 0x50, 0x64, 0xeb, 0x48, 0xa2,
		0x61, 0x01, 0x26, 0x60, 0x92, 0x40, 0xcc, 0x43,
		0x5d, 0x36, 0x02, 0x9d, 0x5e, 0xa4, 0x67, 0x4b,
		0x6a, 0xa5, 0x19, 0x2d, 0xf1, 0x07, 0xa6, 0x87,
	},
	/* Sealed on-device /System/Library/Security/OSLaunchPolicyData (IM4P "ltrs"). */
	.has_alt_sha256 = true,
	.alt_cache_sha256 = {
		0x3a, 0x46, 0x26, 0xd8, 0x44, 0x2d, 0xac, 0xf3,
		0xcc, 0x9d, 0xb0, 0xf9, 0x5c, 0x66, 0x38, 0xfb,
		0xe1, 0x35, 0xce, 0x8e, 0x04, 0x97, 0xfa, 0xe3,
		0x23, 0xe3, 0x27, 0xef, 0x32, 0xa1, 0xc6, 0x1d,
	},
}, {
	.name = "25G342 Intel Cryptex system",
	.cache_path = "/macho-cryptex-system.trustcache",
	.cache = cryptex_system_cache_25g342,
	.cache_size = sizeof(cryptex_system_cache_25g342),
	.payload_offset = 23,
	.cache_sha256 = {
		0x93, 0xfe, 0x9e, 0x93, 0x81, 0xa4, 0x97, 0xb0,
		0xac, 0x5f, 0x0a, 0xf6, 0x54, 0xa1, 0xdb, 0x83,
		0xa3, 0x73, 0xf5, 0x5e, 0x19, 0x26, 0x3b, 0x7d,
		0x26, 0x49, 0x9f, 0x20, 0x81, 0xe9, 0x4d, 0xa3,
	},
}, {
	.name = "25G342 Intel Cryptex app",
	.cache_path = "/macho-cryptex-app.trustcache",
	.cache = cryptex_app_cache_25g342,
	.cache_size = sizeof(cryptex_app_cache_25g342),
	.payload_offset = 23,
	.cache_sha256 = {
		0x6a, 0x6e, 0x3e, 0x02, 0xed, 0x46, 0xe9, 0x8e,
		0x77, 0xaf, 0x4d, 0x45, 0x3e, 0x7c, 0x83, 0x49,
		0x5a, 0xfe, 0x89, 0x1e, 0xab, 0xa1, 0x20, 0x43,
		0x92, 0xd6, 0xf8, 0x3b, 0x0c, 0x5a, 0xff, 0xc7,
	},
}};

static struct macho_platform_profile desktop_25g342 __ro_after_init = {
	.desktop_arg = "25g342-desktop",
	.abi_release = "25.6.0",
	.identities = &identities_25g342,
	.name = "25G342 Intel Desktop",
	.caches = caches_25g342,
	.cache_count = ARRAY_SIZE(caches_25g342),
	.roots = roots_25g342,
	.root_count = MACHO_25G342_STATIC_ROOTS,
};

struct macho_trust_table {
	const u8 *entries;
	u32 count;
};

static struct macho_trust_table macho_trust_tables[MACHO_MAX_TRUST_CACHES] __ro_after_init;
static unsigned int macho_trust_table_count __ro_after_init;
static atomic_t macho_trustcache_gen = ATOMIC_INIT(1);
static const struct macho_platform_profile *macho_active_profile __ro_after_init =
	&recovery_profile;
static const struct macho_platform_profile *desktop_requested __ro_after_init;
static bool recovery_requested __initdata;
static bool native_helper_requested __initdata;
static u8 native_helper_sha256[SHA256_DIGEST_SIZE] __initdata;
static struct file *macho_native_helper __ro_after_init;

static int __init macho_platform_profile_setup(char *value)
{
	static const struct macho_platform_profile * const desktops[] __initconst = {
		&desktop_25f71,
		&desktop_25g342,
	};

	macho_active_profile = NULL;
	desktop_requested = NULL;
	for (unsigned int i = 0; value && i < ARRAY_SIZE(desktops); i++) {
		if (!strcmp(value, desktops[i]->desktop_arg)) {
			desktop_requested = desktops[i];
			return 0;
		}
	}
	return -EINVAL;
}
early_param("macho.platform_profile", macho_platform_profile_setup);

static int __init macho_recovery_trust_setup(char *value)
{
	return kstrtobool(value, &recovery_requested);
}
early_param("macho.recovery_trust_cache", macho_recovery_trust_setup);

static int __init macho_native_helper_setup(char *value)
{
	native_helper_requested = value && strlen(value) == 2 * SHA256_DIGEST_SIZE &&
				  !hex2bin(native_helper_sha256, value, SHA256_DIGEST_SIZE);
	return native_helper_requested ? 0 : -EINVAL;
}
early_param("macho.native_helper_sha256", macho_native_helper_setup);

static const u8 *macho_trust_entry(const u8 *entries, unsigned int i)
{
	return entries + (size_t)i * MACHO_TC_ENTRY_SIZE;
}

static bool __init macho_platform_cache_load(const struct macho_platform_trust_cache *cache,
					     struct macho_trust_table *table)
{
	const u8 *payload, *entries;
	u8 digest[SHA256_DIGEST_SIZE];
	struct file *file;
	size_t entries_size;
	loff_t pos = 0;
	ssize_t bytes = -1;
	u32 count;

	if (cache->payload_offset > cache->cache_size ||
	    cache->cache_size - cache->payload_offset < MACHO_TC_HEADER)
		goto reject;
	entries_size = cache->cache_size - cache->payload_offset - MACHO_TC_HEADER;

	wait_for_initramfs();
	file = filp_open(cache->cache_path, O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		goto reject;
	if (S_ISREG(file_inode(file)->i_mode) &&
	    i_size_read(file_inode(file)) == cache->cache_size)
		bytes = kernel_read(file, cache->cache, cache->cache_size, &pos);
	fput(file);
	if (bytes != cache->cache_size)
		goto reject;

	sha256(cache->cache, cache->cache_size, digest);
	payload = cache->cache + cache->payload_offset;
	if ((memcmp(digest, cache->cache_sha256, sizeof(digest)) &&
	     (!cache->has_alt_sha256 ||
	      memcmp(digest, cache->alt_cache_sha256, sizeof(digest)))) ||
	    get_unaligned_le32(payload) != 2)
		goto reject;

	count = get_unaligned_le32(payload + 20);
	if (entries_size % MACHO_TC_ENTRY_SIZE || count != entries_size / MACHO_TC_ENTRY_SIZE)
		goto reject;
	entries = payload + MACHO_TC_HEADER;
	for (u32 i = 1; i < count; i++)
		if (memcmp(macho_trust_entry(entries, i - 1), macho_trust_entry(entries, i),
			   MACHO_CDHASH_SIZE) >= 0)
			goto reject;
	table->entries = entries;
	table->count = count;
	pr_info("Mach-O: verified original %s trust-cache artifact\n", cache->name);
	return true;

reject:
	pr_warn("Mach-O: %s trust-cache admission unavailable\n", cache->name);
	return false;
}

static bool __init macho_platform_trust_load(const struct macho_platform_profile *profile)
{
	if (!profile->cache_count || profile->cache_count > ARRAY_SIZE(macho_trust_tables))
		return false;
	for (unsigned int i = 0; i < profile->cache_count; i++)
		if (!macho_platform_cache_load(&profile->caches[i], &macho_trust_tables[i]))
			return false;
	/* Publish membership only after the complete profile has authenticated. */
	smp_store_release(&macho_trust_table_count, profile->cache_count);
	atomic_inc_return_release(&macho_trustcache_gen);
	return true;
}

static int __init macho_native_helper_verify(struct file *file)
{
	u8 *buffer __free(kvfree) = NULL;
	loff_t size = i_size_read(file_inode(file)), pos = 0;
	size_t buf_size = SZ_64K;
	struct sha256_ctx ctx;
	u8 digest[SHA256_DIGEST_SIZE];

	if (size <= 0 || size > SZ_2M)
		return -EFBIG;
	buffer = kvmalloc(buf_size, GFP_KERNEL);
	if (!buffer) {
		buf_size = PAGE_SIZE;
		buffer = kmalloc(buf_size, GFP_KERNEL);
		if (!buffer)
			return -ENOMEM;
	}
	sha256_init(&ctx);
	while (pos < size) {
		size_t chunk = min_t(loff_t, buf_size, size - pos);
		ssize_t bytes = kernel_read(file, buffer, chunk, &pos);

		if (bytes <= 0)
			return bytes ?: -EIO;
		sha256_update(&ctx, buffer, bytes);
	}
	sha256_final(&ctx, digest);
	return memcmp(digest, native_helper_sha256, sizeof(digest)) ? -EKEYREJECTED : 0;
}

static int __init macho_native_helper_pin(void)
{
	struct path path __free(path_put) = {};
	struct path root __free(path_put) = {};
	struct file *file __free(fput) = NULL;
	struct inode *inode;
	int ret;

	/* The desktop trust-cache loader waited for initramfs before this runs. */
	get_fs_root(current->fs, &root);
	if (root.mnt->mnt_sb->s_type != &rootfs_fs_type)
		return -EACCES;
	ret = kern_path("/macho-platform-helper", LOOKUP_NO_SYMLINKS | LOOKUP_NO_XDEV, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	if (path.mnt != root.mnt || !S_ISREG(inode->i_mode) ||
	    !uid_eq(inode->i_uid, GLOBAL_ROOT_UID))
		return -EACCES;
	file = dentry_open(&path, O_RDONLY, current_cred());
	if (IS_ERR(file))
		return PTR_ERR(file);
	ret = deny_write_access(file);
	if (ret)
		return ret;
	ret = macho_native_helper_verify(file);
	if (ret) {
		allow_write_access(file);
		return ret;
	}
	/* Trust the host boot digest and keep the exact inode write-denied. */
	macho_native_helper = no_free_ptr(file);
	pr_info("Mach-O: pinned boot-configured native platform helper\n");
	return 0;
}

static int __init macho_rootfs_verity_geometry_load(const char *geom_path,
						    u8 digest_out[SHA256_DIGEST_SIZE])
{
	struct path path __free(path_put) = {};
	struct path root __free(path_put) = {};
	struct file *file __free(fput) = NULL;
	u8 salt_digest[SHA256_DIGEST_SIZE];
	unsigned long long blocks = 0;
	struct inode *inode;
	char buf[256];
	loff_t size, pos = 0;
	ssize_t bytes;
	const char *p, *tok;
	int ret;

	/* The desktop trust-cache loader waited for initramfs before this runs. */
	get_fs_root(current->fs, &root);
	if (root.mnt->mnt_sb->s_type != &rootfs_fs_type)
		return -EACCES;
	ret = kern_path(geom_path, LOOKUP_NO_SYMLINKS | LOOKUP_NO_XDEV, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	if (path.mnt != root.mnt || !S_ISREG(inode->i_mode) ||
	    !uid_eq(inode->i_uid, GLOBAL_ROOT_UID))
		return -EACCES;
	size = i_size_read(inode);
	if (size <= 0 || size >= (loff_t)sizeof(buf))
		return -EINVAL;
	file = dentry_open(&path, O_RDONLY, current_cred());
	if (IS_ERR(file))
		return PTR_ERR(file);
	bytes = kernel_read(file, buf, size, &pos);
	if (bytes != size)
		return -EIO;
	buf[size] = '\0';

	p = buf;
	if (*p < '1' || *p > '9')
		return -EINVAL;
	while (*p >= '0' && *p <= '9') {
		unsigned int d = (unsigned int)(*p - '0');

		if (blocks > (ULLONG_MAX - d) / 10)
			return -ERANGE;
		blocks = blocks * 10 + d;
		p++;
	}
	if (!blocks || blocks > U64_MAX / 4096 || (*p != ' ' && *p != '\t'))
		return -EINVAL;
	while (*p == ' ' || *p == '\t')
		p++;

	tok = p;
	while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))
		p++;
	if ((size_t)(p - tok) != 2 * SHA256_DIGEST_SIZE ||
	    (*p != ' ' && *p != '\t') ||
	    hex2bin(digest_out, tok, SHA256_DIGEST_SIZE))
		return -EINVAL;
	while (*p == ' ' || *p == '\t')
		p++;

	tok = p;
	while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))
		p++;
	if ((size_t)(p - tok) != 2 * SHA256_DIGEST_SIZE ||
	    hex2bin(salt_digest, tok, SHA256_DIGEST_SIZE))
		return -EINVAL;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return *p == '\0' ? 0 : -EINVAL;
}

static void __init macho_25g342_admit_rootfs_geometry(const char *geom_path,
						      const char *label,
						      bool can_be_system_root)
{
	u8 digest[SHA256_DIGEST_SIZE];
	int ret;

	if (desktop_25g342.root_count >= ARRAY_SIZE(roots_25g342))
		return;
	ret = macho_rootfs_verity_geometry_load(geom_path, digest);
	if (ret == -ENOENT)
		return;
	if (ret) {
		pr_warn("Mach-O: rejected initramfs %s geometry (%s): %d\n",
			label, geom_path, ret);
		return;
	}
	for (unsigned int i = 0; i < desktop_25g342.root_count; i++) {
		const struct macho_platform_verity_root *r = &roots_25g342[i];

		if (r->has_darwin_metadata &&
		    r->can_be_system_root == can_be_system_root &&
		    !memcmp(r->digest, digest, sizeof(digest)))
			return;
	}
	memcpy(roots_25g342[desktop_25g342.root_count].digest, digest, sizeof(digest));
	roots_25g342[desktop_25g342.root_count].has_darwin_metadata = true;
	roots_25g342[desktop_25g342.root_count].can_be_system_root = can_be_system_root;
	desktop_25g342.root_count++;
	pr_info("Mach-O: admitted initramfs %s verity root anchor\n", label);
}

static int __init macho_platform_trust_init(void)
{
	int ret;

	if (desktop_requested) {
		if (desktop_requested == &desktop_25g342) {
			const char *digest = CONFIG_DARWIN_25G342_SYSTEM_ROOT;

			if (digest[0]) {
				if (strlen(digest) != 2 * SHA256_DIGEST_SIZE ||
				    hex2bin(roots_25g342[0].digest, digest, SHA256_DIGEST_SIZE)) {
					pr_err("Mach-O: invalid built-in System root digest\n");
					return 0;
				}
			} else {
				roots_25g342[0] = roots_25g342[1];
			}
		}
		/* An explicit profile grants no platform policy until the cache verifies. */
		if (!macho_platform_trust_load(desktop_requested))
			return 0;
		if (desktop_requested == &desktop_25g342) {
			macho_25g342_admit_rootfs_geometry("/verity.geometry", "System", true);
			macho_25g342_admit_rootfs_geometry("/preboot-verity.geometry",
							   "Preboot", false);
		}
		macho_active_profile = desktop_requested;
		if (native_helper_requested) {
			ret = macho_native_helper_pin();
			if (ret)
				pr_warn("Mach-O: native platform helper rejected: %d\n", ret);
		}
	} else if (macho_active_profile == &recovery_profile && recovery_requested) {
		macho_platform_trust_load(&recovery_profile);
	}
	return 0;
}
late_initcall(macho_platform_trust_init);

static bool macho_desktop_active(void)
{
	return macho_active_profile && macho_active_profile->desktop_arg;
}

const char *macho_platform_abi_release(void)
{
	if (macho_active_profile)
		return macho_active_profile->abi_release;
	return recovery_profile.abi_release;
}

bool macho_platform_compat_boot(bool recovery_boot)
{
	return macho_desktop_active() ||
	       (macho_active_profile == &recovery_profile && recovery_boot);
}

u32 macho_trustcache_generation(void)
{
	return (u32)atomic_read_acquire(&macho_trustcache_gen);
}

static u32 macho_trust_table_categories(const struct macho_trust_table *table,
					const u8 digest[MACHO_CDHASH_SIZE])
{
	u32 low = 0, high = table->count;

	while (low < high) {
		u32 mid = low + (high - low) / 2;
		const u8 *entry = macho_trust_entry(table->entries, mid);
		int compare = memcmp(digest, entry, MACHO_CDHASH_SIZE);

		if (compare < 0)
			high = mid;
		else if (compare > 0)
			low = mid + 1;
		else if (entry[20] == 2 && !entry[21] && !entry[23] && entry[22] < 32)
			return BIT(entry[22]);
		else
			return 0;
	}
	return 0;
}

u32 macho_recovery_categories(const u8 digest[MACHO_CDHASH_SIZE])
{
	unsigned int count = smp_load_acquire(&macho_trust_table_count);
	u32 mask = 0;

	for (unsigned int i = 0; i < count; i++)
		mask |= macho_trust_table_categories(&macho_trust_tables[i], digest);
	return mask;
}

bool macho_recovery_member(const u8 digest[MACHO_CDHASH_SIZE], u32 categories)
{
	return (macho_recovery_categories(digest) & categories) != 0;
}

static const struct macho_platform_verity_root *
macho_platform_verity_root(const struct macho_platform_profile *profile, struct super_block *sb)
{
	if (!profile || sb->s_magic != EXT4_SUPER_MAGIC || !sb_rdonly(sb) || !sb->s_bdev ||
	    !bdev_read_only(sb->s_bdev))
		return NULL;
	for (unsigned int i = 0; i < profile->root_count; i++) {
		const struct macho_platform_verity_root *root = &profile->roots[i];

		if (dm_verity_loadpin_matches_root(sb->s_bdev, root->digest, sizeof(root->digest)))
			return root;
	}
	return NULL;
}

bool macho_desktop_system_volume(struct super_block *sb)
{
	const struct macho_platform_verity_root *root =
		macho_platform_verity_root(macho_active_profile, sb);

	return macho_desktop_active() && root && root->can_be_system_root &&
	       root->has_darwin_metadata;
}

bool macho_platform_native_helper(struct file *file)
{
	struct path root __free(path_put) = {};
	const struct path *path = &file->f_path;
	const unsigned int flags = MNT_READONLY | MNT_NOSUID;

	if (!macho_desktop_active() || !macho_native_helper ||
	    file_inode(file) != file_inode(macho_native_helper) ||
	    path->dentry != path->mnt->mnt_root ||
	    (READ_ONCE(path->mnt->mnt_flags) & flags) != flags)
		return false;
	get_fs_root(current->fs, &root);
	return root.dentry == root.mnt->mnt_root && root.dentry == root.mnt->mnt_sb->s_root &&
	       macho_desktop_system_volume(root.mnt->mnt_sb) &&
	       path_is_under(path, &root);
}

bool macho_platform_writable_data_path(const struct path *path)
{
	struct path root __free(path_put) = {}, data __free(path_put) = {};
	struct inode *inode = d_inode(path->dentry);
	struct super_block *sb;

	if (!inode || !current->fs)
		return false;
	sb = inode->i_sb;
	if (!macho_desktop_active() || sb->s_magic != EXT4_SUPER_MAGIC ||
	    __mnt_is_readonly(path->mnt))
		return false;
	get_fs_root(current->fs, &root);
	if (root.dentry != root.mnt->mnt_root || root.dentry != root.mnt->mnt_sb->s_root ||
	    !macho_desktop_system_volume(root.mnt->mnt_sb) ||
	    !path_is_under(path, &root))
		return false;
	if (vfs_path_lookup(root.dentry, root.mnt, "System/Volumes/Data",
			    LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &data))
		return false;
	/* Firmlinks expose Data subtrees through additional bind mounts. */
	return data.mnt != root.mnt && data.dentry == data.mnt->mnt_root &&
	       data.dentry == sb->s_root && data.mnt->mnt_sb == sb &&
	       !__mnt_is_readonly(data.mnt);
}

bool macho_platform_writable_data_file(struct file *file)
{
	return macho_platform_writable_data_path(&file->f_path);
}

bool macho_recovery_metadata_volume(struct super_block *sb)
{
	const struct macho_platform_verity_root *root =
		macho_platform_verity_root(macho_active_profile, sb);

	return root && root->has_darwin_metadata;
}

bool macho_recovery_verity_volume(struct super_block *sb)
{
	return macho_platform_verity_root(macho_active_profile, sb) != NULL;
}

bool macho_recovery_verity_file(struct file *file)
{
	return macho_lv_verity_file(file) && macho_recovery_verity_volume(file_inode(file)->i_sb);
}

bool macho_platform_cache_file(struct file *file)
{
	if (macho_active_profile == &recovery_profile)
		return macho_lv_verity_file(file);
	return macho_active_profile && macho_recovery_verity_file(file);
}

static int macho_verify_launchd(struct task_struct *task)
{
	const struct cred *cred;
	struct mm_struct *mm;
	struct file *exe;
	bool root;
	int ret = -EACCES;

	if (task_tgid_nr(task) != 1)
		return -EACCES;
	cred = macho_get_task_cred(task);
	root = cred->user_ns == &init_user_ns && uid_eq(cred->uid, GLOBAL_ROOT_UID) &&
		uid_eq(cred->euid, GLOBAL_ROOT_UID);
	put_cred(cred);
	if (!root)
		return -EACCES;
	mm = get_task_mm(task);
	if (!mm)
		return -EACCES;
	exe = macho_ipc_is_recovery_image(mm) ? get_mm_exe_file(mm) : NULL;
	mmput(mm);
	if (!exe)
		return -EACCES;
	if (macho_recovery_verity_file(exe))
		ret = macho_recovery_verify_code(exe, macho_active_profile->identities->launchd,
						 BIT(2), 9);
	fput(exe);
	return ret;
}

int macho_recovery_spawn_parent(void)
{
	return macho_verify_launchd(current);
}

enum macho_recovery_service_role macho_recovery_service_receiver(const u8 cdhash[20])
{
	const struct macho_platform_identities *ids;

	if (!macho_active_profile || !macho_recovery_member(cdhash, BIT(1)))
		return MACHO_RECOVERY_SERVICE_NONE;
	ids = macho_active_profile->identities;
	for (unsigned int role = 1; role < ARRAY_SIZE(ids->receivers); role++)
		for (unsigned int slice = 0; slice < ARRAY_SIZE(ids->receivers[role]); slice++)
			if (!memcmp(cdhash, ids->receivers[role][slice], MACHO_CDHASH_SIZE))
				return role;
	return MACHO_RECOVERY_SERVICE_NONE;
}

static int macho_verified_init_parent(void)
{
	struct task_struct *parent;
	int ret;

	rcu_read_lock();
	parent = get_task_struct(rcu_dereference(current->real_parent));
	rcu_read_unlock();
	ret = macho_verify_launchd(parent);
	put_task_struct(parent);
	return ret;
}

int macho_recovery_proxy_parent(void)
{
	/* Ordinary exec and fork never mint or inherit this launch authority. */
	if (!macho_ipc_is_recovery_proxy(current->mm))
		return -EACCES;
	return macho_verified_init_parent();
}

static bool macho_current_system_file(struct file *file)
{
	struct path root __free(path_put) = {}, preboot __free(path_put) = {};
	struct path cryptexes __free(path_put) = {};
	const struct macho_platform_verity_root *vroot;
	const struct path *path = &file->f_path;
	struct super_block *sb = path->mnt->mnt_sb;

	get_fs_root(current->fs, &root);
	if (root.dentry != root.mnt->mnt_root || root.dentry != root.mnt->mnt_sb->s_root ||
	    !macho_desktop_system_volume(root.mnt->mnt_sb) || !path_is_under(path, &root))
		return false;
	if (sb == root.mnt->mnt_sb)
		return true;

	/* Admit OS/App Cryptexes on the authenticated Preboot verity mount. */
	vroot = macho_platform_verity_root(macho_active_profile, sb);
	if (!vroot || vroot->can_be_system_root || !vroot->has_darwin_metadata ||
	    !__mnt_is_readonly(path->mnt))
		return false;
	if (vfs_path_lookup(root.dentry, root.mnt, "System/Volumes/Preboot",
			    LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &preboot))
		return false;
	if (preboot.mnt == root.mnt || preboot.dentry != preboot.mnt->mnt_root ||
	    preboot.dentry != sb->s_root || preboot.mnt->mnt_sb != sb ||
	    !__mnt_is_readonly(preboot.mnt))
		return false;
	if (vfs_path_lookup(preboot.dentry, preboot.mnt, "Cryptexes",
			    LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &cryptexes))
		return false;
	return cryptexes.mnt == preboot.mnt && path_is_under(path, &cryptexes);
}

int macho_recovery_spawn_target(struct file *file, u8 launch_type, bool *proxy, bool proxy_setexec)
{
	bool desktop_system;
	u32 service_cats;
	int ret;

	/* These original categories permit launch type 1 on the system
	 * volume with validation category 1. Categories 1 and 5 accept the
	 * authenticated init parent already checked by the spawn path.
	 * Category 5 includes Recovery's original authd XPC service.
	 */
	if (!macho_recovery_verity_file(file))
		return -EACCES;

	desktop_system = macho_desktop_active() &&
			 macho_current_system_file(file);

	/*
	 * The desktop category 2 default permits code on the system volume
	 * or an authorized AuthAPFS volume, independent of launch type.
	 * The authenticated desktop System and Preboot Cryptex volumes
	 * provide this constraint.
	 */
	if (desktop_system) {
		ret = macho_recovery_verify_code(file, NULL, BIT(2), 0);
		if (ret != -ENOEXEC && ret != -EACCES)
			return ret;
	}

	if (launch_type == 3) {
		/* Categories 14 and 15: application and system UI-agent launches,
		 * validated system image, authenticated init/proxy parent.
		 * Unknown embedded constraints remain rejected by the signature verifier.
		 */
		if (!desktop_system)
			return -EACCES;
		ret = proxy_setexec ? macho_recovery_proxy_parent() : macho_verified_init_parent();
		if (ret)
			return ret;
		ret = macho_recovery_verify_code(file, NULL, BIT(14) | BIT(15), 0);
		if (ret == -ENOEXEC || ret == -EACCES)
			ret = macho_verify_platform_constraint_launch(
				file, launch_type, "com.apple.xpc.launchd");
		return ret == -ENOEXEC ? -EACCES : ret;
	}
	if (launch_type == 2) {
		if (!desktop_system)
			return -EACCES;
		ret = proxy_setexec ? macho_recovery_proxy_parent() : macho_verified_init_parent();
		if (ret)
			return ret;
		service_cats = BIT(1) | BIT(3) | BIT(4) | BIT(5) | BIT(12);
		ret = macho_recovery_verify_code(file, NULL, service_cats, 0);
		if (ret == -ENOEXEC || ret == -EACCES)
			ret = macho_verify_platform_constraint_launch(
				file, launch_type, "com.apple.xpc.launchd");
		return ret == -ENOEXEC ? -EACCES : ret;
	}
	service_cats = BIT(1) | BIT(3) | BIT(5) | BIT(12);
	if (desktop_system)
		service_cats |= BIT(4);
	ret = macho_recovery_verify_code(file, NULL, service_cats, 0);
	if (ret != -ENOEXEC && ret != -EACCES)
		return ret;

	if (proxy_setexec && macho_desktop_active()) {
		/* Categories 15 and 20 on launch type 1 require the current system volume. */
		if (!desktop_system)
			return -EACCES;

		/*
		 * Revalidate the launchd parent at this admission point. The verified
		 * selected profile's launchd CDHash binds the CodeDirectory signing identifier.
		 */
		ret = macho_recovery_proxy_parent();
		if (ret)
			return ret;
		/*
		 * Trust-cache categories 15 (system UI-agent bundles) and 20 without
		 * embedded constraint overrides satisfy the desktop launchd-parent
		 * constraint directly; binaries carrying embedded slots 8..10 fail
		 * slot==0 verification with -ENOEXEC and proceed to LWCR evaluation.
		 */
		ret = macho_recovery_verify_code(file, NULL, BIT(15) | BIT(20), 0);
		if (ret != -ENOEXEC && ret != -EACCES)
			return ret;
		ret = macho_verify_platform_constraint_launch(
			file, launch_type, "com.apple.xpc.launchd");
		return ret == -ENOEXEC ? -EACCES : ret;
	}

	/* Only a direct launchd spawn may establish a new proxy instance. */
	if (!proxy)
		return -EACCES;
	ret = macho_recovery_verify_code(file, macho_active_profile->identities->xpcproxy,
					 BIT(3), 8);
	if (!ret) {
		*proxy = true;
		return 0;
	}
	if (desktop_system && (ret == -ENOEXEC || ret == -EACCES) &&
	    !macho_verified_init_parent()) {
		ret = macho_recovery_verify_code(file, NULL, BIT(15) | BIT(20), 0);
		if (ret == -ENOEXEC || ret == -EACCES)
			ret = macho_verify_platform_constraint_launch(
				file, launch_type, "com.apple.xpc.launchd");
	}
	return ret == -ENOEXEC ? -EACCES : ret;
}
