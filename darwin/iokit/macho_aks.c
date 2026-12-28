// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Linux-cryptography-backed AppleKeyStore (AppleKeyStoreUserClient) and
 * AppleCredentialManager (AppleCredentialManagerUserClient) for Darwin userland.
 *
 * Cryptographic backing:
 *  - Deterministic machine root key via HMAC-SHA256 over platform/DMI UUID
 *  - PBKDF2-HMAC-SHA256 (crypto_shash "hmac(sha256)") per-bag Passcode KEK
 *  - RFC 3394 AES-256 Key Wrap (<crypto/aes.h>) with 0xA6A6A6A6A6A6A6A6 IV check
 *  - AES-256-GCM (crypto_aead "gcm(aes)") for variable-length authenticated blobs
 *  - NIST P-256 ECDH (crypto_kpp "ecdh-nist-p256") + HKDF-SHA256 for Class B
 *    asymmetric wrapping while locked and aks_ref_key_* (selector 0x2b) DER ops
 *  - Standard big-endian 4CC TLV .kb serialization authenticated by HMAC-SHA256
 */

#include <crypto/aead.h>
#include <crypto/aes.h>
#include <crypto/algapi.h>
#include <crypto/ecdh.h>
#include <crypto/hash.h>
#include <crypto/kpp.h>
#include <crypto/sha2.h>
#include <linux/atomic.h>
#include <linux/byteorder/generic.h>
#include <linux/cleanup.h>
#include <linux/ctype.h>
#include <linux/dmi.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kstrtox.h>
#include <linux/list.h>
#include <linux/macho_sandbox.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/uuid.h>

#include "../ipc/macho_ipc_internal.h"
#include "macho_aks.h"
#include "macho_ioregistry.h"

/* IOKit & AppleKeyStore return codes verified against 25G342 userland. */
#define MACHO_AKS_IO_SUCCESS			0x00000000U
#define MACHO_AKS_IO_ERROR			0xe00002bcU
#define MACHO_AKS_IO_NO_MEMORY			0xe00002bdU
#define MACHO_AKS_IO_NOT_PRIVILEGED		0xe00002c1U
#define MACHO_AKS_IO_BAD_ARGUMENT		0xe00002c2U
#define MACHO_AKS_IO_UNSUPPORTED		0xe00002c7U
#define MACHO_AKS_IO_IPC_ERROR			0xe00002caU
#define MACHO_AKS_IO_NOT_READY			0xe00002ceU
#define MACHO_AKS_IO_NOT_OPEN			0xe00002cdU
#define MACHO_AKS_IO_NO_SPACE			0xe00002dbU
#define MACHO_AKS_IO_NOT_PERMITTED		0xe00002e2U
#define MACHO_AKS_IO_BAD_MEDIA			0xe00002e6U
#define MACHO_AKS_IO_NOT_FOUND			0xe00002f0U

#define MACHO_AKS_ERR_BAD_PASSWORD		0xe007c008U
#define MACHO_AKS_ERR_NO_MEMORY			0xe007c00aU
#define MACHO_AKS_ERR_DECODE			0xe007c013U
#define MACHO_AKS_ERR_POLICY			0xe007c018U

/* Lock-state flags (AppleKeyStoreInterface.h & 25G342 AppleKeyStore.framework). */
#define AKS_LOCK_STATE_UNLOCKED			0x00000000U
#define AKS_LOCK_STATE_LOCKED			0x00000001U
#define AKS_LOCK_STATE_BEEN_UNLOCKED		0x00000004U
#define AKS_LOCK_STATE_NO_PIN			0x00000008U

/* Key classes (AppleKeyStoreInterface.h / cprotect.h). */
#define AKS_KEY_CLASS_A				1U
#define AKS_KEY_CLASS_B				2U
#define AKS_KEY_CLASS_C				3U
#define AKS_KEY_CLASS_D				4U
#define AKS_KEY_CLASS_E				5U
#define AKS_KEY_CLASS_F				6U
#define AKS_KEY_CLASS_AK			7U
#define AKS_KEY_CLASS_CK			8U
#define AKS_KEY_CLASS_DK			9U
#define AKS_KEY_CLASS_AKU			10U
#define AKS_KEY_CLASS_CKU			11U
#define AKS_KEY_CLASS_DKU			12U
#define AKS_KEY_CLASS_AKPU			13U

#define AKS_NUM_SYM_CLASSES			4U /* A(0), C(1), D(2), F(3) */
#define AKS_MAX_KEYBAGS				64U
#define AKS_MAX_PERSONAS			8U
#define AKS_MAX_ACM_CONTEXTS			128U
#define AKS_MAX_SECRET_LEN			512U
#define AKS_PBKDF2_DEFAULT_ITER			10000U
#define AKS_PBKDF2_MAX_ITER			200000U
#define AKS_AES_KW_IV_LEN			8U
#define AKS_SYM_KEY_LEN				32U
#define AKS_WRAPPED_SYM_KEY_LEN			(AKS_SYM_KEY_LEN + AKS_AES_KW_IV_LEN)
#define AKS_GCM_IV_LEN				12U
#define AKS_GCM_TAG_LEN				16U

/* Big-endian 4CC tags for .kb keybag blobs. */
#define AKS_KB_TAG_DATA				0x44415441U /* 'DATA' */
#define AKS_KB_TAG_SIGN				0x5349474eU /* 'SIGN' */
#define AKS_KB_TAG_VERS				0x56455253U /* 'VERS' */
#define AKS_KB_TAG_TYPE				0x54595045U /* 'TYPE' */
#define AKS_KB_TAG_UUID				0x55554944U /* 'UUID' */
#define AKS_KB_TAG_HMCK				0x484d434bU /* 'HMCK' */
#define AKS_KB_TAG_WRAP				0x57524150U /* 'WRAP' */
#define AKS_KB_TAG_SALT				0x53414c54U /* 'SALT' */
#define AKS_KB_TAG_ITER				0x49544552U /* 'ITER' */
#define AKS_KB_TAG_CLAS				0x434c4153U /* 'CLAS' */
#define AKS_KB_TAG_WPKY				0x57504b59U /* 'WPKY' */
#define AKS_KB_TAG_PBKY				0x50424b59U /* 'PBKY' */

#define AKS_KB_WRAP_DEVICE			1U
#define AKS_KB_WRAP_PASSCODE			2U

#define AKS_CLASS_B_MAGIC			0x42534b41U /* 'AKSB' LE */
#define AKS_REFKEY_BLOB_MAGIC			0x524b5731U /* '1WKR' LE */
#define AKS_FV_BLOB_MAGIC			0x46564231U /* '1BVF' LE */

/* ACM 8-byte command header magic ("DRCS" LE). */
#define ACM_CMD_MAGIC				0x53435244U
#define ACM_SERVER_VERSION			0x02U
#define ACM_ENV_CONTEXT_POOL_INFO		69U
#define ACM_CREATE_REPLY_SIZE			21U
#define ACM_CONTEXT_DATA_ENCODING_SEED		13U
#define ACM_DATA_PARAM_ENCODED			14U
#define ACM_DATA_MAX_PARAMS			10U
/* Backend-selected width. The native field length is not yet verified. */
#define ACM_ENCODING_SEED_SIZE			32U

/* ==========================================================================
 * Section 1: Platform UUID & Real Linux Kernel Cryptography Primitives
 * ========================================================================== */

static DEFINE_SPINLOCK(aks_platform_uuid_lock);
static uuid_t aks_cached_platform_uuid;
static bool aks_platform_uuid_ready;

/* Compatibility identity only. A synthetic UUID cannot attest to hardware. */
static const uuid_t aks_fallback_platform_uuid =
	UUID_INIT(0x534d4249, 0x4f53, 0x4461,
		  0x72, 0x77, 0x69, 0x6e, 0x4c, 0x69, 0x6e, 0x78);

static bool aks_parse_uuid_token(const char *s, size_t len, uuid_t *out)
{
	char buf[UUID_STRING_LEN + 1];

	if (len != UUID_STRING_LEN)
		return false;
	memcpy(buf, s, UUID_STRING_LEN);
	buf[UUID_STRING_LEN] = '\0';
	if (uuid_parse(buf, out) < 0 || uuid_is_null(out))
		return false;
	return true;
}

static bool aks_read_dmi_uuid(uuid_t *out)
{
	const char *dmi = dmi_get_system_info(DMI_PRODUCT_UUID);

	if (!dmi || strlen(dmi) != UUID_STRING_LEN)
		return false;
	if (uuid_parse(dmi, out) < 0 || uuid_is_null(out))
		return false;
	return true;
}

void macho_aks_get_platform_uuid(uuid_t *out)
{
	unsigned long flags;
	uuid_t resolved = aks_fallback_platform_uuid;
	const char *cmdline;

	if (!out)
		return;

	spin_lock_irqsave(&aks_platform_uuid_lock, flags);
	if (aks_platform_uuid_ready) {
		*out = aks_cached_platform_uuid;
		spin_unlock_irqrestore(&aks_platform_uuid_lock, flags);
		return;
	}
	spin_unlock_irqrestore(&aks_platform_uuid_lock, flags);

	aks_read_dmi_uuid(&resolved);

	cmdline = saved_command_line;
	if (cmdline) {
		const char *p = strstr(cmdline, "macho.platform_uuid=");

		if (p) {
			const char *val = p + strlen("macho.platform_uuid=");
			const char *end = val;
			size_t vlen;

			while (*end && !isspace(*end))
				end++;
			vlen = (size_t)(end - val);

			if ((vlen == 3 && ! strncasecmp(val, "dmi", 3)) ||
			    (vlen == 6 && !strncasecmp(val, "smbios", 6))) {
				aks_read_dmi_uuid(&resolved);
			} else if (vlen > 4 && !strncasecmp(val, "dmi:", 4)) {
				if (!aks_read_dmi_uuid(&resolved))
					aks_parse_uuid_token(val + 4, vlen - 4, &resolved);
			} else if (vlen > 7 && !strncasecmp(val, "smbios:", 7)) {
				if (!aks_read_dmi_uuid(&resolved))
					aks_parse_uuid_token(val + 7, vlen - 7, &resolved);
			} else {
				aks_parse_uuid_token(val, vlen, &resolved);
			}
		}
	}

	spin_lock_irqsave(&aks_platform_uuid_lock, flags);
	if (!aks_platform_uuid_ready) {
		aks_cached_platform_uuid = resolved;
		aks_platform_uuid_ready = true;
	}
	*out = aks_cached_platform_uuid;
	spin_unlock_irqrestore(&aks_platform_uuid_lock, flags);
}

static DEFINE_MUTEX(aks_hmac_lock);
static struct crypto_shash *aks_hmac_tfm;

static int aks_hmac_sha256(const u8 *key, size_t key_len,
			   const u8 *data, size_t data_len,
			   u8 out[SHA256_DIGEST_SIZE])
{
	static const u8 zero_key = 0;
	int err;

	guard(mutex)(&aks_hmac_lock);
	if (!aks_hmac_tfm) {
		struct crypto_shash *tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);

		if (IS_ERR(tfm))
			return PTR_ERR(tfm);
		aks_hmac_tfm = tfm;
	}

	err = crypto_shash_setkey(aks_hmac_tfm,
				  key_len ? key : &zero_key,
				  key_len ? (unsigned int)key_len : 1U);
	if (err)
		return err;

	{
		SHASH_DESC_ON_STACK(desc, aks_hmac_tfm);

		desc->tfm = aks_hmac_tfm;
		err = crypto_shash_digest(desc, data, (unsigned int)data_len, out);
		shash_desc_zero(desc);
	}
	return err;
}

static int aks_hmac_sha256_two(const u8 *key, size_t key_len,
			       const u8 *d1, size_t l1,
			       const u8 *d2, size_t l2,
			       u8 out[SHA256_DIGEST_SIZE])
{
	static const u8 zero_key = 0;
	int err;

	guard(mutex)(&aks_hmac_lock);
	if (!aks_hmac_tfm) {
		struct crypto_shash *tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);

		if (IS_ERR(tfm))
			return PTR_ERR(tfm);
		aks_hmac_tfm = tfm;
	}

	err = crypto_shash_setkey(aks_hmac_tfm,
				  key_len ? key : &zero_key,
				  key_len ? (unsigned int)key_len : 1U);
	if (err)
		return err;

	{
		SHASH_DESC_ON_STACK(desc, aks_hmac_tfm);

		desc->tfm = aks_hmac_tfm;
		err = crypto_shash_init(desc);
		if (!err && l1)
			err = crypto_shash_update(desc, d1, (unsigned int)l1);
		if (!err && l2)
			err = crypto_shash_update(desc, d2, (unsigned int)l2);
		if (!err)
			err = crypto_shash_final(desc, out);
		shash_desc_zero(desc);
	}
	return err;
}

static int aks_device_root_key(u8 out[AKS_SYM_KEY_LEN])
{
	static const char label[] = "darwin-on-linux-aks-device-root-v1";
	uuid_t plat;

	macho_aks_get_platform_uuid(&plat);
	return aks_hmac_sha256((const u8 *)label, sizeof(label) - 1,
			       plat.b, sizeof(plat.b), out);
}

/* RFC 8018 PBKDF2-HMAC-SHA256 deriving a 32-byte key. */
static int aks_pbkdf2_sha256(const u8 *pass, size_t pass_len,
			     const u8 *salt, size_t salt_len,
			     u32 iterations, u8 out[SHA256_DIGEST_SIZE])
{
	u8 u[SHA256_DIGEST_SIZE];
	u8 acc[SHA256_DIGEST_SIZE];
	__be32 block_idx = cpu_to_be32(1);
	u32 i, j;
	int err;

	if (!iterations)
		iterations = 1;
	if (iterations > AKS_PBKDF2_MAX_ITER)
		iterations = AKS_PBKDF2_MAX_ITER;

	err = aks_hmac_sha256_two(pass, pass_len,
				  salt, salt_len,
				  (const u8 *)&block_idx, sizeof(block_idx),
				  u);
	if (err)
		return err;
	memcpy(acc, u, sizeof(acc));

	for (i = 1; i < iterations; i++) {
		u8 next_u[SHA256_DIGEST_SIZE];

		if ((i & 1023U) == 0)
			cond_resched();
		err = aks_hmac_sha256(pass, pass_len, u, sizeof(u), next_u);
		if (err) {
			memzero_explicit(u, sizeof(u));
			memzero_explicit(acc, sizeof(acc));
			return err;
		}
		memcpy(u, next_u, sizeof(u));
		memzero_explicit(next_u, sizeof(next_u));
		for (j = 0; j < SHA256_DIGEST_SIZE; j++)
			acc[j] ^= u[j];
	}

	memcpy(out, acc, SHA256_DIGEST_SIZE);
	memzero_explicit(u, sizeof(u));
	memzero_explicit(acc, sizeof(acc));
	return 0;
}

/* RFC 5869 HKDF-SHA256 (up to 64 bytes output). */
static int aks_hkdf_sha256(const u8 *ikm, size_t ikm_len,
			   const u8 *salt, size_t salt_len,
			   const u8 *info, size_t info_len,
			   u8 *okm, size_t okm_len)
{
	static const u8 zero_salt[SHA256_DIGEST_SIZE] = {};
	u8 prk[SHA256_DIGEST_SIZE];
	u8 t[SHA256_DIGEST_SIZE];
	size_t done = 0;
	u8 counter = 1;
	int err;

	if (okm_len > 255U * SHA256_DIGEST_SIZE)
		return -EINVAL;

	err = aks_hmac_sha256(salt && salt_len ? salt : zero_salt,
			      salt && salt_len ? salt_len : sizeof(zero_salt),
			      ikm, ikm_len, prk);
	if (err)
		return err;

	while (done < okm_len) {
		u8 step_in[SHA256_DIGEST_SIZE + 128 + 1];
		size_t pos = 0;
		size_t chunk;

		if (info_len > 128) {
			memzero_explicit(prk, sizeof(prk));
			return -EINVAL;
		}
		if (counter > 1) {
			memcpy(step_in, t, SHA256_DIGEST_SIZE);
			pos += SHA256_DIGEST_SIZE;
		}
		if (info && info_len) {
			memcpy(step_in + pos, info, info_len);
			pos += info_len;
		}
		step_in[pos++] = counter++;

		err = aks_hmac_sha256(prk, sizeof(prk), step_in, pos, t);
		memzero_explicit(step_in, sizeof(step_in));
		if (err) {
			memzero_explicit(prk, sizeof(prk));
			memzero_explicit(t, sizeof(t));
			return err;
		}
		chunk = min_t(size_t, SHA256_DIGEST_SIZE, okm_len - done);
		memcpy(okm + done, t, chunk);
		done += chunk;
	}

	memzero_explicit(prk, sizeof(prk));
	memzero_explicit(t, sizeof(t));
	return 0;
}

/*
 * RFC 3394 AES-256 Key Wrap / Unwrap directly on <crypto/aes.h>.
 * Plaintext must be an 8-byte multiple in [16, 256]; ciphertext is plain_len + 8.
 */
static const u8 aks_rfc3394_iv[8] = {
	0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6
};

static int aks_aes256_kw_wrap(const u8 kek[AES_KEYSIZE_256],
			      const u8 *plain, size_t plain_len,
			      u8 *out)
{
#if IS_ENABLED(CONFIG_CRYPTO_LIB_AES)
	struct aes_key aes;
	u8 a[8], b[16];
	size_t n, i, j;
	int err;

	if (plain_len < 16 || plain_len > 256 || (plain_len & 7U))
		return -EINVAL;

	err = aes_preparekey(&aes, kek, AES_KEYSIZE_256);
	if (err)
		return err;

	n = plain_len >> 3;
	memcpy(a, aks_rfc3394_iv, 8);
	memcpy(out + 8, plain, plain_len);

	for (j = 0; j <= 5; j++) {
		for (i = 1; i <= n; i++) {
			u64 t = (u64)(n * j + i);
			u64 a_val;

			memcpy(b, a, 8);
			memcpy(b + 8, out + i * 8, 8);
			aes_encrypt(&aes, b, b);
			a_val = get_unaligned_be64(b) ^ t;
			put_unaligned_be64(a_val, a);
			memcpy(out + i * 8, b + 8, 8);
		}
	}
	memcpy(out, a, 8);

	memzero_explicit(&aes, sizeof(aes));
	memzero_explicit(a, sizeof(a));
	memzero_explicit(b, sizeof(b));
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int aks_aes256_kw_unwrap(const u8 kek[AES_KEYSIZE_256],
				const u8 *wrapped, size_t wrapped_len,
				u8 *out)
{
#if IS_ENABLED(CONFIG_CRYPTO_LIB_AES)
	struct aes_key aes;
	u8 a[8], b[16];
	size_t n, i;
	int j, err;

	if (wrapped_len < 24 || wrapped_len > 264 || (wrapped_len & 7U))
		return -EINVAL;

	err = aes_preparekey(&aes, kek, AES_KEYSIZE_256);
	if (err)
		return err;

	n = (wrapped_len >> 3) - 1;
	memcpy(a, wrapped, 8);
	memcpy(out, wrapped + 8, n * 8);

	for (j = 5; j >= 0; j--) {
		for (i = n; i >= 1; i--) {
			u64 t = (u64)(n * (size_t)j + i);
			u64 a_val = get_unaligned_be64(a) ^ t;

			put_unaligned_be64(a_val, b);
			memcpy(b + 8, out + (i - 1) * 8, 8);
			aes_decrypt(&aes, b, b);
			memcpy(a, b, 8);
			memcpy(out + (i - 1) * 8, b + 8, 8);
		}
	}

	err = crypto_memneq(a, aks_rfc3394_iv, 8) ? -EBADMSG : 0;
	if (err)
		memzero_explicit(out, n * 8);

	memzero_explicit(&aes, sizeof(aes));
	memzero_explicit(a, sizeof(a));
	memzero_explicit(b, sizeof(b));
	return err;
#else
	return -EOPNOTSUPP;
#endif
}

/* AES-256-GCM authenticated encryption / decryption. */
static int aks_aes256_gcm_crypt(bool encrypt,
				const u8 key[AES_KEYSIZE_256],
				const u8 iv[AKS_GCM_IV_LEN],
				const u8 *aad, size_t aad_len,
				const u8 *in, size_t in_len,
				u8 *out, u8 tag[AKS_GCM_TAG_LEN])
{
#if IS_ENABLED(CONFIG_CRYPTO_AEAD)
	struct crypto_aead *tfm;
	struct aead_request *req;
	struct scatterlist sg;
	DECLARE_CRYPTO_WAIT(wait);
	size_t buf_len;
	u8 iv_copy[AKS_GCM_IV_LEN];
	u8 *buf;
	int err;

	if (aad_len > SZ_64K || in_len > SZ_1M)
		return -EINVAL;

	tfm = crypto_alloc_aead("gcm(aes)", 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);

	err = crypto_aead_setauthsize(tfm, AKS_GCM_TAG_LEN);
	if (err)
		goto free_tfm;
	err = crypto_aead_setkey(tfm, key, AES_KEYSIZE_256);
	if (err)
		goto free_tfm;

	buf_len = aad_len + in_len + AKS_GCM_TAG_LEN;
	buf = kzalloc(max_t(size_t, buf_len, 16), GFP_KERNEL);
	if (!buf) {
		err = -ENOMEM;
		goto free_tfm;
	}

	if (aad && aad_len)
		memcpy(buf, aad, aad_len);
	if (in && in_len)
		memcpy(buf + aad_len, in, in_len);
	if (!encrypt)
		memcpy(buf + aad_len + in_len, tag, AKS_GCM_TAG_LEN);
	memcpy(iv_copy, iv, AKS_GCM_IV_LEN);

	req = aead_request_alloc(tfm, GFP_KERNEL);
	if (!req) {
		err = -ENOMEM;
		goto free_buf;
	}

	sg_init_one(&sg, buf, (unsigned int)buf_len);
	aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG |
				       CRYPTO_TFM_REQ_MAY_SLEEP,
				  crypto_req_done, &wait);
	aead_request_set_ad(req, (unsigned int)aad_len);
	aead_request_set_crypt(req, &sg, &sg,
			       (unsigned int)(encrypt ? in_len : in_len + AKS_GCM_TAG_LEN),
			       iv_copy);

	err = crypto_wait_req(encrypt ? crypto_aead_encrypt(req) :
					crypto_aead_decrypt(req),
			      &wait);
	if (!err) {
		if (out && in_len)
			memcpy(out, buf + aad_len, in_len);
		if (encrypt)
			memcpy(tag, buf + aad_len + in_len, AKS_GCM_TAG_LEN);
	}

	aead_request_free(req);
free_buf:
	memzero_explicit(iv_copy, sizeof(iv_copy));
	kfree_sensitive(buf);
free_tfm:
	crypto_free_aead(tfm);
	return err;
#else
	return -EOPNOTSUPP;
#endif
}

/*
 * NIST P-256 field arithmetic for RFC 6090 compact X-only & SEC1 compressed
 * public-key decompression, paired with Linux crypto_kpp("ecdh-nist-p256").
 */
static const u64 p256_p[4] = {
	0xffffffffffffffffULL,
	0x00000000ffffffffULL,
	0x0000000000000000ULL,
	0xffffffff00000001ULL,
};

static const u64 p256_b[4] = {
	0x3bce3c3e27d2604bULL,
	0x651d06b0cc53b0f6ULL,
	0xb3ebbd55769886bcULL,
	0x5ac635d8aa3a93e7ULL,
};

/* (p - 1) / 2 in big-endian bytes for RFC 6090 canonical Y <= (p - 1) / 2 check. */
static const u8 p256_half_p_be[32] = {
	0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
	0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

/* (p + 1) / 4 for square root mod p (since p == 3 mod 4). */
static const u64 p256_sqrt_exp[4] = {
	0x0000000000000000ULL,
	0x0000000040000000ULL,
	0x4000000000000000ULL,
	0x3fffffffc0000000ULL,
};

static void p256_from_be(const u8 in[32], u64 out[4])
{
	out[3] = get_unaligned_be64(in);
	out[2] = get_unaligned_be64(in + 8);
	out[1] = get_unaligned_be64(in + 16);
	out[0] = get_unaligned_be64(in + 24);
}

static void p256_to_be(const u64 in[4], u8 out[32])
{
	put_unaligned_be64(in[3], out);
	put_unaligned_be64(in[2], out + 8);
	put_unaligned_be64(in[1], out + 16);
	put_unaligned_be64(in[0], out + 24);
}

static int p256_cmp(const u64 a[4], const u64 b[4])
{
	int i;

	for (i = 3; i >= 0; i--) {
		if (a[i] > b[i])
			return 1;
		if (a[i] < b[i])
			return -1;
	}
	return 0;
}

static u64 p256_add_raw(u64 r[4], const u64 a[4], const u64 b[4])
{
	unsigned __int128 c = 0;
	int i;

	for (i = 0; i < 4; i++) {
		c += (unsigned __int128)a[i] + b[i];
		r[i] = (u64)c;
		c >>= 64;
	}
	return (u64)c;
}

static u64 p256_sub_raw(u64 r[4], const u64 a[4], const u64 b[4])
{
	unsigned __int128 borrow = 0;
	int i;

	for (i = 0; i < 4; i++) {
		unsigned __int128 ai = a[i];
		unsigned __int128 bi = (unsigned __int128)b[i] + borrow;

		r[i] = (u64)(ai - bi);
		borrow = ai < bi ? 1 : 0;
	}
	return (u64)borrow;
}

static void p256_mod_add(u64 r[4], const u64 a[4], const u64 b[4])
{
	u64 tmp[4];
	u64 c = p256_add_raw(r, a, b);

	if (c || p256_cmp(r, p256_p) >= 0)
		p256_sub_raw(r, r, p256_p);
	memzero_explicit(tmp, sizeof(tmp));
}

static void p256_mod_sub(u64 r[4], const u64 a[4], const u64 b[4])
{
	if (p256_sub_raw(r, a, b))
		p256_add_raw(r, r, p256_p);
}

/* Generic shift-and-add modular reduction of 512-bit product mod p_256. */
static void p256_mod_mul(u64 r[4], const u64 a[4], const u64 b[4])
{
	u64 prod[8] = {};
	u64 rem[4] = {};
	int i, j, bit;

	for (i = 0; i < 4; i++) {
		unsigned __int128 carry = 0;

		for (j = 0; j < 4; j++) {
			unsigned __int128 cur = prod[i + j] +
				(unsigned __int128)a[i] * b[j] + carry;

			prod[i + j] = (u64)cur;
			carry = cur >> 64;
		}
		prod[i + 4] = (u64)carry;
	}

	for (bit = 511; bit >= 0; bit--) {
		u64 in_bit = (prod[bit >> 6] >> (bit & 63)) & 1ULL;
		u64 c = (rem[3] >> 63) & 1ULL;

		rem[3] = (rem[3] << 1) | (rem[2] >> 63);
		rem[2] = (rem[2] << 1) | (rem[1] >> 63);
		rem[1] = (rem[1] << 1) | (rem[0] >> 63);
		rem[0] = (rem[0] << 1) | in_bit;
		if (c || p256_cmp(rem, p256_p) >= 0)
			p256_sub_raw(rem, rem, p256_p);
	}
	memcpy(r, rem, sizeof(rem));
}

static void p256_mod_exp(u64 r[4], const u64 base[4], const u64 exp[4])
{
	u64 acc[4] = { 1, 0, 0, 0 };
	int bit;

	for (bit = 255; bit >= 0; bit--) {
		p256_mod_mul(acc, acc, acc);
		if ((exp[bit >> 6] >> (bit & 63)) & 1ULL)
			p256_mod_mul(acc, acc, base);
	}
	memcpy(r, acc, sizeof(acc));
}

/*
 * Recover Y from 32-byte X on NIST P-256:
 *  want_parity < 0 : RFC 6090 canonical Y = min(Y, p - Y) (Apple ccec_compact)
 *  want_parity 0/1 : SEC1 compressed parity (Y & 1) == want_parity
 */
static int aks_p256_decompress_x(const u8 x_be[32], int want_parity, u8 y_be[32])
{
	u64 x[4], x2[4], x3[4], three_x[4], rhs[4], y[4], y2[4], neg_y[4];

	p256_from_be(x_be, x);
	if (p256_cmp(x, p256_p) >= 0)
		return -EINVAL;

	p256_mod_mul(x2, x, x);
	p256_mod_mul(x3, x2, x);
	p256_mod_add(three_x, x, x);
	p256_mod_add(three_x, three_x, x);
	p256_mod_sub(rhs, x3, three_x);
	p256_mod_add(rhs, rhs, p256_b);

	p256_mod_exp(y, rhs, p256_sqrt_exp);
	p256_mod_mul(y2, y, y);
	if (p256_cmp(y2, rhs) != 0)
		return -EINVAL;

	p256_sub_raw(neg_y, p256_p, y);
	if (want_parity < 0) {
		if (p256_cmp(neg_y, y) < 0)
			memcpy(y, neg_y, sizeof(y));
	} else {
		if ((int)(y[0] & 1ULL) != (want_parity & 1))
			memcpy(y, neg_y, sizeof(y));
	}
	p256_to_be(y, y_be);
	return 0;
}

static int aks_p256_kpp_op(const u8 priv[32], const u8 *peer_xy64,
			   u8 *out_buf, unsigned int out_len)
{
#if IS_ENABLED(CONFIG_CRYPTO_ECDH)
	struct crypto_kpp *tfm;
	struct kpp_request *req = NULL;
	struct ecdh params = {
		.key = (char *)priv,
		.key_size = 32,
	};
	DECLARE_CRYPTO_WAIT(wait);
	struct scatterlist src_sg, dst_sg;
	unsigned int enc_len;
	char *enc_buf = NULL;
	u8 *heap_in = NULL;
	u8 *heap_out = NULL;
	int err;

	tfm = crypto_alloc_kpp("ecdh-nist-p256", 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);

	enc_len = crypto_ecdh_key_len(&params);
	enc_buf = kmalloc(enc_len, GFP_KERNEL);
	heap_out = kzalloc(out_len, GFP_KERNEL);
	if (!enc_buf || !heap_out) {
		err = -ENOMEM;
		goto out;
	}

	err = crypto_ecdh_encode_key(enc_buf, enc_len, &params);
	if (err)
		goto out;
	err = crypto_kpp_set_secret(tfm, enc_buf, enc_len);
	if (err)
		goto out;

	req = kpp_request_alloc(tfm, GFP_KERNEL);
	if (!req) {
		err = -ENOMEM;
		goto out;
	}

	kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG |
				      CRYPTO_TFM_REQ_MAY_SLEEP,
				 crypto_req_done, &wait);
	sg_init_one(&dst_sg, heap_out, out_len);
	kpp_request_set_output(req, &dst_sg, out_len);

	if (peer_xy64) {
		heap_in = kmemdup(peer_xy64, 64, GFP_KERNEL);
		if (!heap_in) {
			err = -ENOMEM;
			goto out;
		}
		sg_init_one(&src_sg, heap_in, 64);
		kpp_request_set_input(req, &src_sg, 64);
		err = crypto_wait_req(crypto_kpp_compute_shared_secret(req), &wait);
	} else {
		kpp_request_set_input(req, NULL, 0);
		err = crypto_wait_req(crypto_kpp_generate_public_key(req), &wait);
	}

	if (!err)
		memcpy(out_buf, heap_out, out_len);

out:
	if (req)
		kpp_request_free(req);
	kfree_sensitive(heap_in);
	kfree_sensitive(heap_out);
	kfree_sensitive(enc_buf);
	crypto_free_kpp(tfm);
	return err;
#else
	return -EOPNOTSUPP;
#endif
}

static int aks_p256_gen_keypair_from_seed(const u8 *det_seed,
					  u8 priv[32], u8 pub_xy[64])
{
	int attempt, err;

	for (attempt = 0; attempt < 64; attempt++) {
		if (det_seed) {
			char info[32];
			int n = scnprintf(info, sizeof(info),
					  "aks-det-p256-%d", attempt);

			if (aks_hkdf_sha256(det_seed, 32, NULL, 0,
					    (const u8 *)info, (size_t)n,
					    priv, 32))
				continue;
		} else {
			get_random_bytes(priv, 32);
		}
		err = aks_p256_kpp_op(priv, NULL, pub_xy, 64);
		if (err)
			continue;
		/* Ensure canonical RFC 6090 Y <= (p - 1) / 2 for compact export. */
		if (memcmp(pub_xy + 32, p256_half_p_be, 32) <= 0)
			return 0;
	}
	memzero_explicit(priv, 32);
	return -EAGAIN;
}

static int aks_p256_gen_keypair(u8 priv[32], u8 pub_xy[64])
{
	return aks_p256_gen_keypair_from_seed(NULL, priv, pub_xy);
}

static int aks_p256_shared_secret(const u8 priv[32],
				  const u8 *peer_pub, size_t peer_len,
				  u8 shared_x[32])
{
	u8 peer_xy[64];
	int err;

	if (peer_len == 65 && peer_pub[0] == 0x04) {
		memcpy(peer_xy, peer_pub + 1, 64);
	} else if (peer_len == 64) {
		memcpy(peer_xy, peer_pub, 64);
	} else if (peer_len == 33 && (peer_pub[0] == 0x02 || peer_pub[0] == 0x03)) {
		memcpy(peer_xy, peer_pub + 1, 32);
		err = aks_p256_decompress_x(peer_xy, peer_pub[0] & 1, peer_xy + 32);
		if (err)
			return err;
	} else if (peer_len == 32) {
		memcpy(peer_xy, peer_pub, 32);
		err = aks_p256_decompress_x(peer_xy, -1, peer_xy + 32);
		if (err)
			return err;
	} else {
		return -EINVAL;
	}

	return aks_p256_kpp_op(priv, peer_xy, shared_x, 32);
}

/* ==========================================================================
 * Section 2: Minimal ASN.1 DER Codec for AppleKeyStore (ccder SET/SEQUENCE)
 * ========================================================================== */

struct aks_der_buf {
	u8	*data;
	size_t	cap;
	size_t	len;
	bool	overflow;
};

static void aks_der_put_byte(struct aks_der_buf *b, u8 v)
{
	if (b->len < b->cap)
		b->data[b->len++] = v;
	else
		b->overflow = true;
}

static void aks_der_put_bytes(struct aks_der_buf *b, const void *src, size_t n)
{
	if (b->len + n <= b->cap) {
		if (n)
			memcpy(b->data + b->len, src, n);
		b->len += n;
	} else {
		b->overflow = true;
	}
}

static size_t aks_der_len_size(size_t len)
{
	if (len < 0x80)
		return 1;
	if (len <= 0xff)
		return 2;
	if (len <= 0xffff)
		return 3;
	return 5;
}

static void aks_der_put_tl(struct aks_der_buf *b, u8 tag, size_t len)
{
	aks_der_put_byte(b, tag);
	if (len < 0x80) {
		aks_der_put_byte(b, (u8)len);
	} else if (len <= 0xff) {
		aks_der_put_byte(b, 0x81);
		aks_der_put_byte(b, (u8)len);
	} else if (len <= 0xffff) {
		aks_der_put_byte(b, 0x82);
		aks_der_put_byte(b, (u8)(len >> 8));
		aks_der_put_byte(b, (u8)len);
	} else {
		aks_der_put_byte(b, 0x84);
		aks_der_put_byte(b, (u8)(len >> 24));
		aks_der_put_byte(b, (u8)(len >> 16));
		aks_der_put_byte(b, (u8)(len >> 8));
		aks_der_put_byte(b, (u8)len);
	}
}

static void aks_der_put_tlv(struct aks_der_buf *b, u8 tag,
			    const void *val, size_t len)
{
	aks_der_put_tl(b, tag, len);
	aks_der_put_bytes(b, val, len);
}

static void aks_der_put_u64(struct aks_der_buf *b, u64 val)
{
	u8 tmp[9];
	size_t n = 0;
	int shift;

	for (shift = 56; shift > 0; shift -= 8) {
		if ((val >> shift) & 0xff)
			break;
	}
	if (((val >> shift) & 0x80) != 0)
		tmp[n++] = 0x00;
	for (; shift >= 0; shift -= 8)
		tmp[n++] = (u8)((val >> shift) & 0xff);
	aks_der_put_tlv(b, 0x02, tmp, n);
}

static void aks_der_put_kv_u64(struct aks_der_buf *items,
			       const char *key, u64 val)
{
	u8 val_buf[16];
	struct aks_der_buf vb = { .data = val_buf, .cap = sizeof(val_buf) };
	size_t klen = strlen(key);
	size_t k_tlv = 1 + aks_der_len_size(klen) + klen;

	aks_der_put_u64(&vb, val);
	aks_der_put_tl(items, 0x30, k_tlv + vb.len);
	aks_der_put_tlv(items, 0x0c, key, klen);
	aks_der_put_bytes(items, val_buf, vb.len);
}

static void aks_der_put_kv_octets(struct aks_der_buf *items,
				  const char *key,
				  const void *data, size_t data_len)
{
	size_t klen = strlen(key);
	size_t k_tlv = 1 + aks_der_len_size(klen) + klen;
	size_t v_tlv = 1 + aks_der_len_size(data_len) + data_len;

	aks_der_put_tl(items, 0x30, k_tlv + v_tlv);
	aks_der_put_tlv(items, 0x0c, key, klen);
	aks_der_put_tlv(items, 0x04, data, data_len);
}

static void aks_der_put_kv_raw(struct aks_der_buf *items,
			       const char *key,
			       const void *raw_der, size_t raw_len)
{
	size_t klen = strlen(key);
	size_t k_tlv = 1 + aks_der_len_size(klen) + klen;

	aks_der_put_tl(items, 0x30, k_tlv + raw_len);
	aks_der_put_tlv(items, 0x0c, key, klen);
	aks_der_put_bytes(items, raw_der, raw_len);
}

static int aks_der_wrap_set(const struct aks_der_buf *items,
			    void *out, size_t *io_size)
{
	struct aks_der_buf top = { .data = out, .cap = *io_size };

	if (items->overflow)
		return -ENOSPC;
	aks_der_put_tl(&top, 0x31, items->len);
	aks_der_put_bytes(&top, items->data, items->len);
	if (top.overflow)
		return -ENOSPC;
	*io_size = top.len;
	return 0;
}

static int aks_der_next_tlv(const u8 **p, const u8 *end,
			    u8 *tag_out, const u8 **val_out, size_t *len_out,
			    const u8 **tlv_start, size_t *tlv_len)
{
	const u8 *cur = *p;
	u8 tag, lb;
	size_t len = 0;

	if (cur >= end || end - cur < 2)
		return -EINVAL;
	if (tlv_start)
		*tlv_start = cur;
	tag = *cur++;
	lb = *cur++;
	if ((lb & 0x80) == 0) {
		len = lb;
	} else {
		unsigned int nbytes = lb & 0x7f;
		unsigned int i;

		if (!nbytes || nbytes > 4 || (size_t)(end - cur) < nbytes)
			return -EINVAL;
		for (i = 0; i < nbytes; i++)
			len = (len << 8) | *cur++;
	}
	if ((size_t)(end - cur) < len)
		return -EINVAL;

	*tag_out = tag;
	*val_out = cur;
	*len_out = len;
	if (tlv_len && tlv_start)
		*tlv_len = (size_t)((cur + len) - *tlv_start);
	*p = cur + len;
	return 0;
}

struct aks_der_val {
	u8		tag;
	const u8	*val;
	size_t		len;
	const u8	*tlv;
	size_t		tlv_len;
};

static bool aks_der_dict_find(const u8 *der, size_t der_len,
			      const char *key, struct aks_der_val *out)
{
	const u8 *p = der;
	const u8 *end = der + der_len;
	const u8 *set_val;
	size_t set_len, klen = strlen(key);
	u8 top_tag;

	if (aks_der_next_tlv(&p, end, &top_tag, &set_val, &set_len, NULL, NULL))
		return false;
	if (top_tag != 0x31 && top_tag != 0x30)
		return false;

	p = set_val;
	end = set_val + set_len;
	while (p < end) {
		const u8 *seq_val, *sp, *send;
		const u8 *k_val, *v_val, *v_tlv;
		size_t seq_len, k_len, v_len, v_tlv_len;
		u8 seq_tag, k_tag, v_tag;

		if (aks_der_next_tlv(&p, end, &seq_tag, &seq_val, &seq_len,
				     NULL, NULL))
			return false;
		if (seq_tag != 0x30)
			continue;
		sp = seq_val;
		send = seq_val + seq_len;
		if (aks_der_next_tlv(&sp, send, &k_tag, &k_val, &k_len,
				     NULL, NULL))
			continue;
		if (k_tag != 0x0c || k_len != klen || memcmp(k_val, key, klen))
			continue;
		if (aks_der_next_tlv(&sp, send, &v_tag, &v_val, &v_len,
				     &v_tlv, &v_tlv_len))
			return false;
		if (out) {
			out->tag = v_tag;
			out->val = v_val;
			out->len = v_len;
			out->tlv = v_tlv;
			out->tlv_len = v_tlv_len;
		}
		return true;
	}
	return false;
}

static bool aks_der_dict_get_u64(const u8 *der, size_t der_len,
				 const char *key, u64 *out)
{
	struct aks_der_val v;
	u64 acc = 0;
	size_t i;

	if (!aks_der_dict_find(der, der_len, key, &v))
		return false;
	if (v.tag != 0x02 || !v.len || v.len > 9)
		return false;
	for (i = 0; i < v.len; i++)
		acc = (acc << 8) | v.val[i];
	*out = acc;
	return true;
}

/* Unpack _aks_pack_data items: [u32 count] ([u32 len][bytes][align4])*. */
static int aks_unpack_item(const void *buf, size_t buf_len, u32 index,
			   const u8 **data_out, size_t *len_out)
{
	const u8 *p = buf;
	u32 count, i;
	size_t off = 4;

	if (!buf || buf_len < 4)
		return -EINVAL;
	count = get_unaligned_le32(p);
	if (index >= count)
		return -ENOENT;

	for (i = 0; i <= index; i++) {
		u32 item_len;
		size_t padded;

		if (off + 4 > buf_len)
			return -EINVAL;
		item_len = get_unaligned_le32(p + off);
		off += 4;
		if (item_len > buf_len - off)
			return -EINVAL;
		if (i == index) {
			*data_out = p + off;
			*len_out = item_len;
			return 0;
		}
		padded = ALIGN((size_t)item_len, 4);
		if (padded > buf_len - off)
			return -EINVAL;
		off += padded;
	}
	return -ENOENT;
}

/* ==========================================================================
 * Section 3: Shared ACM & AKS State Structures
 * ========================================================================== */

struct aks_acm_context {
	bool	in_use;
	u8	ext_handle[16];
	bool	has_encoding_seed;
	u32	cs_id;
	u32	flags;
	bool	has_passphrase;
	u32	cred_type;
	u32	cred_scope;
	u32	passphrase_len;
	u8	passphrase[AKS_MAX_SECRET_LEN];
	u32	data_len;
	u8	data[256];
	u8	encoding_seed[ACM_ENCODING_SEED_SIZE];
};

struct aks_sym_class_slot {
	u32	clas;
	u8	uuid[16];
	u32	wrap_flags;
	u8	wrapped_key[AKS_WRAPPED_SYM_KEY_LEN];
	u8	raw_key[AKS_SYM_KEY_LEN];
	bool	raw_valid;
};

struct aks_persona_entry {
	bool	in_use;
	u8	uuid[16];
	u32	uid;
	u32	flags;
};

struct aks_keybag {
	bool				in_use;
	s32				handle;
	u32				bag_type;
	s32				uid;
	u8				uuid[16];
	u8				user_uuid[16];
	u8				group_uuid[16];
	u8				volume_uuid[16];
	u8				salt[32];
	u32				iter;
	u8				wrapped_hmck[AKS_WRAPPED_SYM_KEY_LEN];
	bool				has_passcode;
	bool				locked;
	bool				first_unlocked;
	u32				failed_attempts;
	u32				generation;
	struct aks_sym_class_slot	sym[AKS_NUM_SYM_CLASSES];
	/* Asymmetric Class B (P-256 public key always available, priv wiped on lock). */
	u8				class_b_uuid[16];
	u32				class_b_wrap_flags;
	u8				class_b_pub[65]; /* 0x04 || X[32] || Y[32] */
	u8				class_b_wrapped_priv[AKS_WRAPPED_SYM_KEY_LEN];
	u8				class_b_priv[32];
	bool				class_b_priv_valid;
	struct aks_persona_entry	personas[AKS_MAX_PERSONAS];
};

struct aks_class_b_wrapped_hdr {
	__le32	magic;
	u8	y_parity;
	u8	reserved[3];
	u8	eph_x[32];
} __packed;

struct aks_refkey_wrapped_blob {
	__le32	magic;
	__le32	key_type;
	__le32	key_class;
	u8	iv[AKS_GCM_IV_LEN];
	u8	ct[32];
	u8	tag[AKS_GCM_TAG_LEN];
} __packed;

#define AKS_FV_BLOB_TYPE_TOKEN			(1U << 2)
#define AKS_FV_WRAP_BY_VERIFIER			(1U << 3)
#define AKS_FV_BLOB_UNBOUND			(1U << 27)
#define AKS_FV_BLOB_LEGACY_LEN			84U

struct aks_fv_wrapped_blob {
	__le32	magic;
	__le32	flags;
	u8	salt[32];
	__le32	iter;
	u8	wrapped_key[AKS_WRAPPED_SYM_KEY_LEN];
	u8	kid[16];
	u8	uuid[16];
} __packed;

struct macho_aks_user_client {
	struct list_head	node;
	struct macho_io_service	*service;
	struct macho_io_service	*uc_svc;
	struct mutex		notify_lock;
	struct macho_endpoint	*wake;
	u64			wake_ref;
	u32			wake_type;
	bool			closed;
};

struct macho_acm_user_client {
	struct macho_io_service	*service;
	struct macho_io_service	*uc_svc;
	bool			closed;
};

static DEFINE_MUTEX(aks_state_lock);
static DEFINE_MUTEX(aks_uc_list_lock);
static LIST_HEAD(aks_uc_list);

static struct aks_keybag aks_bags[AKS_MAX_KEYBAGS];
static s32 aks_next_bag_handle = 1;
static s32 aks_system_bag_handle;
static s32 aks_backup_bag_handle;
static bool aks_primary_identity_set;
static u8 aks_primary_user_uuid[16];
static u8 aks_primary_group_uuid[16];
static u8 aks_primary_keybag_uuid[16];
static u32 aks_last_uid = 501;
static u64 aks_kext_options;

static bool aks_stash_valid;
static s32 aks_stash_bag_handle;
static u8 aks_stash_iv[AKS_GCM_IV_LEN];
static u8 aks_stash_ct[AKS_SYM_KEY_LEN];
static u8 aks_stash_tag[AKS_GCM_TAG_LEN];

static bool aks_session_secret_valid;
static size_t aks_session_secret_len;
static u8 aks_session_secret[AKS_MAX_SECRET_LEN];

static struct aks_acm_context aks_acm_ctxs[AKS_MAX_ACM_CONTEXTS];
static u32 aks_next_acm_cs_id = 1;
static u8 aks_acm_env_vars[64][128];
static u32 aks_acm_env_lens[64];
static u8 aks_acm_log_level = 1;

static const u32 aks_sym_classes[AKS_NUM_SYM_CLASSES] = {
	AKS_KEY_CLASS_A,
	AKS_KEY_CLASS_C,
	AKS_KEY_CLASS_D,
	AKS_KEY_CLASS_F,
};

static DEFINE_MUTEX(aks_iokit_lock);
static struct macho_io_service *aks_iokit_service;
static struct macho_io_service *acm_iokit_service;
static atomic64_t aks_next_uc_id = ATOMIC64_INIT(0x7e10000000000100ULL);

static const char * const aks_io_service_class_chain[] = {
	"AppleKeyStore",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const aks_io_uc_class_chain[] = {
	"AppleKeyStoreUserClient",
	"IOUserClient",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const aks_io_conn_lineage[] = {
	"AppleKeyStore",
	"IOResources",
	"IOPlatformExpertDevice",
};

static const char * const acm_io_service_class_chain[] = {
	"AppleCredentialManager",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const acm_io_uc_class_chain[] = {
	"AppleCredentialManagerUserClient",
	"IOUserClient",
	"IOService",
	"IORegistryEntry",
	"OSObject",
};

static const char * const acm_io_conn_lineage[] = {
	"AppleCredentialManager",
	"IOResources",
	"IOPlatformExpertDevice",
};

/* ==========================================================================
 * Section 4: Lock-State Notifications & Keybag Cryptographic Operations
 * ========================================================================== */

struct aks_mach_notification {
	struct macho_msg_header	header;
	u32			type;
	u32			pad;
	u64			reference;
	u64			state;
} __packed;

static void aks_notify_lock_state_changed(u32 new_lock_state)
{
	struct {
		struct macho_endpoint *wake;
		u64 ref;
		u32 type;
	} targets[16];
	struct macho_aks_user_client *uc;
	struct macho_io_service *svc;
	u32 count = 0, i;

	scoped_guard(mutex, &aks_uc_list_lock) {
		list_for_each_entry(uc, &aks_uc_list, node) {
			if (READ_ONCE(uc->closed))
				continue;
			scoped_guard(mutex, &uc->notify_lock) {
				if (uc->wake && count < ARRAY_SIZE(targets)) {
					targets[count].wake = macho_send_hold(uc->wake);
					targets[count].ref = uc->wake_ref;
					targets[count].type = uc->wake_type;
					count++;
				}
			}
		}
	}

	for (i = 0; i < count; i++) {
		struct macho_msg *msg =
			macho_msg_alloc_kernel(sizeof(struct aks_mach_notification));

		if (msg) {
			struct aks_mach_notification *n = (void *)msg->data;

			n->header.bits = MACH_MSG_TYPE_PORT_SEND << 8;
			n->header.size = sizeof(*n);
			n->header.id = 0x414b53; /* AKS notification message */
			n->type = targets[i].type;
			n->pad = 0;
			n->reference = targets[i].ref;
			n->state = new_lock_state;
			if (macho_endpoint_enqueue(targets[i].wake, msg, true, NULL))
				macho_msg_free(msg);
		}
		macho_send_drop(targets[i].wake);
	}

	/* Also trigger IOGeneralInterest on AppleKeyStore for _AKSEventsRegister. */
	svc = macho_aks_iokit_get_service();
	if (svc) {
		struct macho_io_property_snapshot *snap = macho_io_service_properties(svc);

		if (snap) {
			(void)macho_io_service_restore_properties(svc, snap);
			macho_io_properties_put(snap);
		}
		macho_io_service_put(svc);
	}
}

static u32 aks_normalize_base_class(u32 key_class)
{
	switch (key_class & 0x1fU) {
	case AKS_KEY_CLASS_A:
	case AKS_KEY_CLASS_AK:
	case AKS_KEY_CLASS_AKU:
	case AKS_KEY_CLASS_AKPU:
		return AKS_KEY_CLASS_A;
	case AKS_KEY_CLASS_B:
		return AKS_KEY_CLASS_B;
	case AKS_KEY_CLASS_C:
	case AKS_KEY_CLASS_CK:
	case AKS_KEY_CLASS_CKU:
		return AKS_KEY_CLASS_C;
	case AKS_KEY_CLASS_F:
		return AKS_KEY_CLASS_F;
	case AKS_KEY_CLASS_D:
	case AKS_KEY_CLASS_E:
	case AKS_KEY_CLASS_DK:
	case AKS_KEY_CLASS_DKU:
	default:
		return AKS_KEY_CLASS_D;
	}
}

static bool aks_class_uses_passcode(u32 base_class, bool bag_has_passcode)
{
	if (!bag_has_passcode)
		return false;
	return base_class == AKS_KEY_CLASS_A ||
	       base_class == AKS_KEY_CLASS_B ||
	       base_class == AKS_KEY_CLASS_C;
}

static int aks_derive_slot_kek(const u8 root_key[AKS_SYM_KEY_LEN],
			       const u8 *passcode_kek,
			       const u8 bag_uuid[16],
			       u32 base_class, bool use_passcode,
			       u8 out_kek[AKS_SYM_KEY_LEN])
{
	u8 info[32 + 16 + 4 + 8];
	size_t pos = 0;
	__be32 cls_be = cpu_to_be32(base_class);

	if (use_passcode) {
		if (!passcode_kek)
			return -EACCES;
		memcpy(info, passcode_kek, AKS_SYM_KEY_LEN);
		pos += AKS_SYM_KEY_LEN;
	} else {
		memcpy(info, "dev-only", 8);
		pos += 8;
	}
	memcpy(info + pos, bag_uuid, 16);
	pos += 16;
	memcpy(info + pos, &cls_be, 4);
	pos += 4;

	{
		int rc = aks_hmac_sha256(root_key, AKS_SYM_KEY_LEN, info, pos, out_kek);

		memzero_explicit(info, sizeof(info));
		return rc;
	}
}

static struct aks_acm_context *aks_acm_find_locked(const u8 ext_handle[16])
{
	unsigned int i;

	if (!ext_handle)
		return NULL;
	for (i = 0; i < AKS_MAX_ACM_CONTEXTS; i++) {
		if (aks_acm_ctxs[i].in_use &&
		    !crypto_memneq(aks_acm_ctxs[i].ext_handle, ext_handle, 16))
			return &aks_acm_ctxs[i];
	}
	return NULL;
}

/*
 * Copy secret from user pointer (or inline buffer) and resolve ACM 16-byte
 * external-form credential handle if is_acm is set or buffer matches a live ACM context.
 */
static int aks_resolve_secret_locked(u64 user_ptr, s64 raw_len,
				     const void *inline_buf, size_t inline_len,
				     bool is_acm,
				     u8 out_secret[AKS_MAX_SECRET_LEN],
				     size_t *out_len)
{
	u8 tmp[AKS_MAX_SECRET_LEN];
	size_t len = 0;

	*out_len = 0;
	if (inline_buf && inline_len) {
		if (inline_len > AKS_MAX_SECRET_LEN)
			return -EINVAL;
		memcpy(tmp, inline_buf, inline_len);
		len = inline_len;
	} else if (user_ptr && raw_len > 0) {
		if (raw_len > AKS_MAX_SECRET_LEN)
			return -EINVAL;
		if (copy_from_user(tmp, u64_to_user_ptr(user_ptr), (size_t)raw_len))
			return -EFAULT;
		len = (size_t)raw_len;
	} else if (!user_ptr && raw_len > 0) {
		return -EINVAL;
	}

	if (len == 16) {
		struct aks_acm_context *ctx = aks_acm_find_locked(tmp);

		if (ctx) {
			if (ctx->has_passphrase && ctx->passphrase_len) {
				memcpy(out_secret, ctx->passphrase, ctx->passphrase_len);
				*out_len = ctx->passphrase_len;
			}
			memzero_explicit(tmp, sizeof(tmp));
			return 0;
		}
		if (is_acm) {
			memzero_explicit(tmp, sizeof(tmp));
			return -ENOENT;
		}
	} else if (is_acm && len > 0) {
		/* Check if an ACM handle was packed via _aks_pack_data. */
		const u8 *item = NULL;
		size_t item_len = 0;

		if (!aks_unpack_item(tmp, len, 0, &item, &item_len) &&
		    item_len == 16) {
			struct aks_acm_context *ctx = aks_acm_find_locked(item);

			if (ctx) {
				if (ctx->has_passphrase && ctx->passphrase_len) {
					memcpy(out_secret, ctx->passphrase,
					       ctx->passphrase_len);
					*out_len = ctx->passphrase_len;
				}
				memzero_explicit(tmp, sizeof(tmp));
				return 0;
			}
		}
	}

	if (len) {
		memcpy(out_secret, tmp, len);
		*out_len = len;
	}
	memzero_explicit(tmp, sizeof(tmp));
	return 0;
}

/*
 * FileVault / SecureToken (_aks_fv_*) DER SEQUENCE helpers and AES-256-KW
 * cryptographic verifier & access-token wrapping matching 25G342 userland.
 */
static bool aks_fv_parse_blob(const void *buf, size_t len,
			      struct aks_fv_wrapped_blob *out)
{
	struct aks_der_val v;

	if (!buf || !len || !out)
		return false;

	memset(out, 0, sizeof(*out));
	if ((len == sizeof(*out) || len == AKS_FV_BLOB_LEGACY_LEN) &&
	    get_unaligned_le32(buf) == AKS_FV_BLOB_MAGIC) {
		memcpy(out, buf, len);
		return true;
	}
	if ((aks_der_dict_find(buf, len, "wk", &v) ||
	     aks_der_dict_find(buf, len, "d", &v)) &&
	    v.tag == 0x04 &&
	    (v.len == sizeof(*out) || v.len == AKS_FV_BLOB_LEGACY_LEN) &&
	    get_unaligned_le32(v.val) == AKS_FV_BLOB_MAGIC) {
		memcpy(out, v.val, v.len);
		return true;
	}
	return false;
}

static int aks_fv_read_input(const void *struct_in, size_t struct_in_size,
			     const u64 *scalar_in, u32 scalar_in_count,
			     u32 ptr_idx, const u8 **buf_out,
			     size_t *len_out, u8 **alloc_out)
{
	u8 *copy;
	size_t ulen;

	*buf_out = NULL;
	*len_out = 0;
	*alloc_out = NULL;

	if (struct_in && struct_in_size > 0) {
		*buf_out = struct_in;
		*len_out = struct_in_size;
		return 0;
	}
	if (scalar_in && scalar_in_count >= ptr_idx + 2 &&
	    scalar_in[ptr_idx] && scalar_in[ptr_idx + 1] > 0) {
		if (scalar_in[ptr_idx + 1] > SZ_64K)
			return -EINVAL;
		ulen = (size_t)scalar_in[ptr_idx + 1];
		copy = kmalloc(ulen, GFP_KERNEL_ACCOUNT);
		if (!copy)
			return -ENOMEM;
		if (copy_from_user(copy, u64_to_user_ptr(scalar_in[ptr_idx]),
				   ulen)) {
			kfree(copy);
			return -EFAULT;
		}
		*buf_out = copy;
		*len_out = ulen;
		*alloc_out = copy;
		return 0;
	}
	return 0;
}

static bool aks_fv_parse_seq(const u8 *der, size_t der_len,
			     struct aks_der_val *items, size_t max_items,
			     size_t *count_out)
{
	const u8 *p = der, *end = der + der_len, *seq_val;
	size_t seq_len, cnt = 0;
	u8 top_tag;

	*count_out = 0;
	if (!der || !der_len)
		return false;
	if (aks_der_next_tlv(&p, end, &top_tag, &seq_val, &seq_len,
			     NULL, NULL) || top_tag != 0x30)
		return false;

	p = seq_val;
	end = seq_val + seq_len;
	while (p < end && cnt < max_items) {
		if (aks_der_next_tlv(&p, end, &items[cnt].tag,
				     &items[cnt].val, &items[cnt].len,
				     &items[cnt].tlv, &items[cnt].tlv_len))
			return false;
		cnt++;
	}
	*count_out = cnt;
	return true;
}

static int aks_fv_encode_seq_blob(void *out, size_t cap, size_t *out_size,
				  const void *blob, size_t blob_len)
{
	size_t inner = 1 + aks_der_len_size(blob_len) + blob_len;
	struct aks_der_buf b = { .data = out, .cap = cap };

	if (!out)
		return -EINVAL;
	aks_der_put_tl(&b, 0x30, inner);
	aks_der_put_tlv(&b, 0x04, blob, blob_len);
	if (b.overflow)
		return -ENOSPC;
	*out_size = b.len;
	return 0;
}

static int aks_fv_encode_seq_key(void *out, size_t cap, size_t *out_size,
				 const u8 raw_key[AKS_SYM_KEY_LEN],
				 u32 key_type)
{
	__le32 kt = cpu_to_le32(key_type);
	size_t inner = (1 + aks_der_len_size(AKS_SYM_KEY_LEN) + AKS_SYM_KEY_LEN) +
		       (1 + 1 + sizeof(kt));
	struct aks_der_buf b = { .data = out, .cap = cap };

	if (!out)
		return -EINVAL;
	aks_der_put_tl(&b, 0x30, inner);
	aks_der_put_tlv(&b, 0x04, raw_key, AKS_SYM_KEY_LEN);
	aks_der_put_tlv(&b, 0x04, &kt, sizeof(kt));
	if (b.overflow)
		return -ENOSPC;
	*out_size = b.len;
	return 0;
}

static int aks_fv_encode_seq_blob_and_key(void *out, size_t cap,
					  size_t *out_size,
					  const struct aks_fv_wrapped_blob *fvb,
					  const u8 raw_key[AKS_SYM_KEY_LEN],
					  u32 key_type)
{
	__le32 kt = cpu_to_le32(key_type);
	size_t inner = (1 + aks_der_len_size(sizeof(*fvb)) + sizeof(*fvb)) +
		       (1 + aks_der_len_size(AKS_SYM_KEY_LEN) + AKS_SYM_KEY_LEN) +
		       (1 + 1 + sizeof(kt));
	struct aks_der_buf b = { .data = out, .cap = cap };

	if (!out)
		return -EINVAL;
	aks_der_put_tl(&b, 0x30, inner);
	aks_der_put_tlv(&b, 0x04, fvb, sizeof(*fvb));
	aks_der_put_tlv(&b, 0x04, raw_key, AKS_SYM_KEY_LEN);
	aks_der_put_tlv(&b, 0x04, &kt, sizeof(kt));
	if (b.overflow)
		return -ENOSPC;
	*out_size = b.len;
	return 0;
}

static u32 aks_fv_wrap_blob(struct aks_fv_wrapped_blob *fvb,
			    const u8 raw_key[AKS_SYM_KEY_LEN],
			    u32 extra_flags,
			    const u8 *secret, size_t secret_len,
			    const u8 *verifier_raw_key,
			    const u8 *kid16, const u8 *uuid16)
{
	u8 root_key[32], pass_kek[32], kek[32];
	u32 flags = extra_flags;
	int err;

	if (aks_device_root_key(root_key))
		return MACHO_AKS_IO_ERROR;

	memset(fvb, 0, sizeof(*fvb));
	fvb->magic = cpu_to_le32(AKS_FV_BLOB_MAGIC);
	fvb->iter = cpu_to_le32(AKS_PBKDF2_DEFAULT_ITER);
	get_random_bytes(fvb->salt, sizeof(fvb->salt));
	if (kid16)
		memcpy(fvb->kid, kid16, 16);
	else
		get_random_bytes(fvb->kid, sizeof(fvb->kid));
	if (uuid16)
		memcpy(fvb->uuid, uuid16, 16);

	if (verifier_raw_key) {
		flags |= AKS_FV_WRAP_BY_VERIFIER;
		err = aks_hmac_sha256_two(root_key, 32,
					  verifier_raw_key, 32,
					  fvb->salt, sizeof(fvb->salt), kek);
	} else if (secret && secret_len > 0 && !(flags & AKS_FV_BLOB_UNBOUND)) {
		flags |= AKS_KB_WRAP_PASSCODE;
		err = aks_pbkdf2_sha256(secret, secret_len,
					fvb->salt, sizeof(fvb->salt),
					AKS_PBKDF2_DEFAULT_ITER, pass_kek);
		if (!err)
			err = aks_hmac_sha256(root_key, 32, pass_kek, 32, kek);
	} else {
		err = aks_hmac_sha256(root_key, 32,
				      fvb->salt, sizeof(fvb->salt), kek);
	}
	fvb->flags = cpu_to_le32(flags);
	memzero_explicit(pass_kek, sizeof(pass_kek));
	memzero_explicit(root_key, sizeof(root_key));
	if (err) {
		memzero_explicit(kek, sizeof(kek));
		return MACHO_AKS_IO_ERROR;
	}

	err = aks_aes256_kw_wrap(kek, raw_key, AKS_SYM_KEY_LEN,
				 fvb->wrapped_key);
	memzero_explicit(kek, sizeof(kek));
	return err ? MACHO_AKS_IO_ERROR : MACHO_AKS_IO_SUCCESS;
}

static u32 aks_fv_unwrap_blob(const struct aks_fv_wrapped_blob *fvb,
			      const u8 *secret, size_t secret_len,
			      const u8 *verifier_raw_key,
			      u8 out_raw_key[AKS_SYM_KEY_LEN])
{
	u8 root_key[32], pass_kek[32], kek[32];
	u32 flags = le32_to_cpu(fvb->flags);
	int err;

	if (le32_to_cpu(fvb->magic) != AKS_FV_BLOB_MAGIC)
		return MACHO_AKS_ERR_DECODE;
	if (aks_device_root_key(root_key))
		return MACHO_AKS_IO_ERROR;

	if (flags & AKS_FV_WRAP_BY_VERIFIER) {
		if (!verifier_raw_key) {
			memzero_explicit(root_key, sizeof(root_key));
			return MACHO_AKS_ERR_BAD_PASSWORD;
		}
		err = aks_hmac_sha256_two(root_key, 32,
					  verifier_raw_key, 32,
					  fvb->salt, sizeof(fvb->salt), kek);
	} else if (flags & AKS_KB_WRAP_PASSCODE) {
		if (!secret || !secret_len) {
			memzero_explicit(root_key, sizeof(root_key));
			return MACHO_AKS_ERR_BAD_PASSWORD;
		}
		err = aks_pbkdf2_sha256(secret, secret_len,
					fvb->salt, sizeof(fvb->salt),
					clamp_t(u32, le32_to_cpu(fvb->iter),
						1U, AKS_PBKDF2_MAX_ITER),
					pass_kek);
		if (!err)
			err = aks_hmac_sha256(root_key, 32, pass_kek, 32, kek);
	} else {
		err = aks_hmac_sha256(root_key, 32,
				      fvb->salt, sizeof(fvb->salt), kek);
	}
	memzero_explicit(pass_kek, sizeof(pass_kek));
	memzero_explicit(root_key, sizeof(root_key));
	if (err) {
		memzero_explicit(kek, sizeof(kek));
		return MACHO_AKS_IO_ERROR;
	}

	err = aks_aes256_kw_unwrap(kek, fvb->wrapped_key,
				   sizeof(fvb->wrapped_key), out_raw_key);
	memzero_explicit(kek, sizeof(kek));
	return err ? MACHO_AKS_ERR_BAD_PASSWORD : MACHO_AKS_IO_SUCCESS;
}

int macho_aks_fv_verify_blob(const void *blob, size_t blob_len,
			     const void *pass, size_t pass_len)
{
	struct aks_fv_wrapped_blob fvb;
	u8 secret[AKS_MAX_SECRET_LEN];
	u8 raw_key[AKS_SYM_KEY_LEN];
	size_t secret_len = 0;
	u32 kr;

	if (!aks_fv_parse_blob(blob, blob_len, &fvb))
		return -EINVAL;
	scoped_guard(mutex, &aks_state_lock) {
		if (pass && pass_len > 0 &&
		    aks_resolve_secret_locked(0, 0, pass, pass_len,
					      false, secret, &secret_len)) {
			memzero_explicit(secret, sizeof(secret));
			return -EINVAL;
		}
	}
	kr = aks_fv_unwrap_blob(&fvb, secret, secret_len, NULL, raw_key);
	memzero_explicit(secret, sizeof(secret));
	memzero_explicit(raw_key, sizeof(raw_key));
	memzero_explicit(&fvb, sizeof(fvb));
	return kr == MACHO_AKS_IO_SUCCESS ? 0 : -EACCES;
}

/* Deterministic identifiers provide neither device secrets nor secure storage. */
static void aks_derive_deterministic_uid_uuid(u32 uid, const char *role, u8 out[16])
{
	u8 digest[SHA256_DIGEST_SIZE];
	uuid_t plat;
	char msg[48];
	int n;

	macho_aks_get_platform_uuid(&plat);
	n = scnprintf(msg, sizeof(msg), "aks-%s-uid-%u", role, uid);
	if (!aks_hmac_sha256(plat.b, sizeof(plat.b), (const u8 *)msg, (size_t)n, digest)) {
		memcpy(out, digest, 16);
		out[6] = (out[6] & 0x0f) | 0x50;
		out[8] = (out[8] & 0x3f) | 0x80;
	}
	memzero_explicit(digest, sizeof(digest));
}

static int aks_init_new_bag_locked(struct aks_keybag *bag, s32 handle,
				   u32 bag_type, s32 uid,
				   const u8 *secret, size_t secret_len,
				   bool deterministic_identity)
{
	u8 root_key[AKS_SYM_KEY_LEN];
	u8 pass_kek[AKS_SYM_KEY_LEN] = {};
	u8 hmck_raw[AKS_SYM_KEY_LEN];
	u8 id_seed[AKS_SYM_KEY_LEN] = {};
	u8 pub_xy[64];
	bool has_pass = secret && secret_len > 0;
	unsigned int i;
	int err;

	err = aks_device_root_key(root_key);
	if (err)
		return err;

	if (deterministic_identity) {
		__le32 uid_le = cpu_to_le32(uid >= 0 ? (u32)uid : 0U);

		err = aks_hkdf_sha256(root_key, sizeof(root_key),
				      (const u8 *)&uid_le, sizeof(uid_le),
				      (const u8 *)"aks-det-bag-seed", 16,
				      id_seed, sizeof(id_seed));
		if (err) {
			memzero_explicit(root_key, sizeof(root_key));
			return err;
		}
	}

	memset(bag, 0, sizeof(*bag));
	bag->in_use = true;
	bag->handle = handle;
	bag->bag_type = bag_type;
	bag->uid = uid;
	if (deterministic_identity) {
		err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
				      (const u8 *)"aks-det-bag-uuid", 16,
				      bag->uuid, sizeof(bag->uuid));
		if (err)
			goto out;
	} else {
		get_random_bytes(bag->uuid, sizeof(bag->uuid));
	}
	bag->uuid[6] = (bag->uuid[6] & 0x0f) | 0x40;
	bag->uuid[8] = (bag->uuid[8] & 0x3f) | 0x80;
	aks_derive_deterministic_uid_uuid(uid >= 0 ? (u32)uid : 501U,
					  "user", bag->user_uuid);
	aks_derive_deterministic_uid_uuid(0, "volgroup", bag->group_uuid);

	if (deterministic_identity) {
		err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
				      (const u8 *)"aks-det-bag-salt", 16,
				      bag->salt, sizeof(bag->salt));
		if (err)
			goto out;
	} else {
		get_random_bytes(bag->salt, sizeof(bag->salt));
	}
	bag->iter = AKS_PBKDF2_DEFAULT_ITER;
	bag->has_passcode = has_pass;
	bag->locked = false;
	bag->first_unlocked = true;
	bag->generation = 1;

	if (deterministic_identity) {
		err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
				      (const u8 *)"aks-det-bag-hmck", 16,
				      hmck_raw, sizeof(hmck_raw));
		if (err)
			goto out;
	} else {
		get_random_bytes(hmck_raw, sizeof(hmck_raw));
	}
	err = aks_aes256_kw_wrap(root_key, hmck_raw, sizeof(hmck_raw),
				 bag->wrapped_hmck);
	memzero_explicit(hmck_raw, sizeof(hmck_raw));
	if (err)
		goto out;

	if (has_pass) {
		err = aks_pbkdf2_sha256(secret, secret_len,
					bag->salt, sizeof(bag->salt),
					bag->iter, pass_kek);
		if (err)
			goto out;
	}

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		struct aks_sym_class_slot *slot = &bag->sym[i];
		u8 slot_kek[AKS_SYM_KEY_LEN];
		bool use_pass = aks_class_uses_passcode(aks_sym_classes[i], has_pass);

		slot->clas = aks_sym_classes[i];
		if (deterministic_identity) {
			char info[32];
			int n;

			n = scnprintf(info, sizeof(info),
				      "aks-det-cls-%u-uuid", slot->clas);
			err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
					      (const u8 *)info, (size_t)n,
					      slot->uuid, sizeof(slot->uuid));
			if (err)
				goto out;
			n = scnprintf(info, sizeof(info),
				      "aks-det-cls-%u-key", slot->clas);
			err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
					      (const u8 *)info, (size_t)n,
					      slot->raw_key, sizeof(slot->raw_key));
			if (err)
				goto out;
		} else {
			get_random_bytes(slot->uuid, sizeof(slot->uuid));
			get_random_bytes(slot->raw_key, sizeof(slot->raw_key));
		}
		slot->raw_valid = true;
		slot->wrap_flags = AKS_KB_WRAP_DEVICE |
				   (use_pass ? AKS_KB_WRAP_PASSCODE : 0);

		err = aks_derive_slot_kek(root_key, use_pass ? pass_kek : NULL,
					  bag->uuid, slot->clas, use_pass, slot_kek);
		if (!err)
			err = aks_aes256_kw_wrap(slot_kek, slot->raw_key,
						 sizeof(slot->raw_key),
						 slot->wrapped_key);
		memzero_explicit(slot_kek, sizeof(slot_kek));
		if (err)
			goto out;
	}

	/* Generate NIST P-256 Class B asymmetric keypair. */
	if (deterministic_identity) {
		err = aks_hkdf_sha256(id_seed, sizeof(id_seed), NULL, 0,
				      (const u8 *)"aks-det-cls-b-uuid", 18,
				      bag->class_b_uuid, sizeof(bag->class_b_uuid));
		if (err)
			goto out;
		err = aks_p256_gen_keypair_from_seed(id_seed,
						     bag->class_b_priv, pub_xy);
	} else {
		get_random_bytes(bag->class_b_uuid, sizeof(bag->class_b_uuid));
		err = aks_p256_gen_keypair(bag->class_b_priv, pub_xy);
	}
	if (err)
		goto out;
	bag->class_b_pub[0] = 0x04;
	memcpy(bag->class_b_pub + 1, pub_xy, 64);
	bag->class_b_priv_valid = true;
	bag->class_b_wrap_flags = AKS_KB_WRAP_DEVICE |
				  (has_pass ? AKS_KB_WRAP_PASSCODE : 0);
	{
		u8 b_kek[AKS_SYM_KEY_LEN];

		err = aks_derive_slot_kek(root_key, has_pass ? pass_kek : NULL,
					  bag->uuid, AKS_KEY_CLASS_B, has_pass, b_kek);
		if (!err)
			err = aks_aes256_kw_wrap(b_kek, bag->class_b_priv,
						 sizeof(bag->class_b_priv),
						 bag->class_b_wrapped_priv);
		memzero_explicit(b_kek, sizeof(b_kek));
	}

out:
	if (err)
		memzero_explicit(bag, sizeof(*bag));
	memzero_explicit(root_key, sizeof(root_key));
	memzero_explicit(pass_kek, sizeof(pass_kek));
	memzero_explicit(id_seed, sizeof(id_seed));
	memzero_explicit(pub_xy, sizeof(pub_xy));
	return err;
}

static struct aks_keybag *aks_alloc_bag_slot_locked(s32 *handle_out)
{
	unsigned int i;

	for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
		if (!aks_bags[i].in_use) {
			if (aks_next_bag_handle <= 0 || aks_next_bag_handle > 0x7ffffff0)
				aks_next_bag_handle = 1;
			*handle_out = aks_next_bag_handle++;
			return &aks_bags[i];
		}
	}
	return NULL;
}

static struct aks_keybag *aks_ensure_system_bag_locked(void)
{
	unsigned int i;
	struct aks_keybag *bag;
	s32 h;

	if (aks_system_bag_handle > 0) {
		for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
			if (aks_bags[i].in_use &&
			    aks_bags[i].handle == aks_system_bag_handle)
				return &aks_bags[i];
		}
	}

	bag = aks_alloc_bag_slot_locked(&h);
	if (!bag)
		return NULL;
	if (aks_init_new_bag_locked(bag, h, 0, 0, NULL, 0, true))
		return NULL;
	aks_system_bag_handle = h;
	if (!aks_primary_identity_set) {
		aks_derive_deterministic_uid_uuid(501, "user", aks_primary_user_uuid);
		aks_derive_deterministic_uid_uuid(0, "volgroup", aks_primary_group_uuid);
		memcpy(aks_primary_keybag_uuid, bag->uuid, 16);
		aks_primary_identity_set = true;
	}
	return bag;
}

static s32 aks_handle_to_uid(s32 handle)
{
	if (handle == -4)
		return 0;
	if (handle <= -10)
		return -handle;
	return -1;
}

static struct aks_keybag *aks_find_bag_locked(s32 handle)
{
	unsigned int i;
	s32 target_uid;

	if (handle > 0) {
		for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
			if (aks_bags[i].in_use && aks_bags[i].handle == handle)
				return &aks_bags[i];
		}
		return NULL;
	}

	target_uid = aks_handle_to_uid(handle);
	if (target_uid >= 0) {
		for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
			if (aks_bags[i].in_use && aks_bags[i].uid == target_uid)
				return &aks_bags[i];
		}
	}

	/* -5 is bad_keybag_handle; all other non-positive virtual handles map to system bag. */
	if (handle != -5)
		return aks_ensure_system_bag_locked();

	return NULL;
}

static inline u32 aks_bag_lock_state_bits(const struct aks_keybag *bag)
{
	u32 bits = bag->locked ? AKS_LOCK_STATE_LOCKED : AKS_LOCK_STATE_UNLOCKED;

	if (bag->first_unlocked)
		bits |= AKS_LOCK_STATE_BEEN_UNLOCKED;
	if (!bag->has_passcode)
		bits |= AKS_LOCK_STATE_NO_PIN;
	return bits;
}

/* Lock a keybag: zeroize Class A and Class B private keys in RAM. */
static void aks_lock_bag_locked(struct aks_keybag *bag)
{
	unsigned int i;

	if (!bag->has_passcode) {
		/* A bag without a passcode has nothing to lock; keep unlocked. */
		bag->locked = false;
		return;
	}

	bag->locked = true;
	bag->generation++;
	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		struct aks_sym_class_slot *slot = &bag->sym[i];

		if (slot->clas == AKS_KEY_CLASS_A ||
		    (slot->clas == AKS_KEY_CLASS_C && !bag->first_unlocked)) {
			memzero_explicit(slot->raw_key, sizeof(slot->raw_key));
			slot->raw_valid = false;
		}
	}
	memzero_explicit(bag->class_b_priv, sizeof(bag->class_b_priv));
	bag->class_b_priv_valid = false;
}

/*
 * Unlock a keybag with a candidate secret:
 * Verifies RFC 3394 AES-256-KW integrity across all passcode-protected classes.
 * Returns MACHO_AKS_ERR_BAD_PASSWORD (0xe007c008) on wrong passcode!
 */
static u32 aks_unlock_bag_with_kek_locked(struct aks_keybag *bag,
					  const u8 pass_kek[AKS_SYM_KEY_LEN])
{
	u8 root_key[AKS_SYM_KEY_LEN];
	u8 unwrapped_sym[AKS_NUM_SYM_CLASSES][AKS_SYM_KEY_LEN] = {};
	u8 unwrapped_b[32] = {};
	unsigned int i;
	int err;

	err = aks_device_root_key(root_key);
	if (err)
		return MACHO_AKS_IO_ERROR;

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		struct aks_sym_class_slot *slot = &bag->sym[i];
		bool use_pass = (slot->wrap_flags & AKS_KB_WRAP_PASSCODE) != 0;
		u8 slot_kek[AKS_SYM_KEY_LEN];

		err = aks_derive_slot_kek(root_key, use_pass ? pass_kek : NULL,
					  bag->uuid, slot->clas, use_pass, slot_kek);
		if (!err)
			err = aks_aes256_kw_unwrap(slot_kek, slot->wrapped_key,
						   sizeof(slot->wrapped_key),
						   unwrapped_sym[i]);
		memzero_explicit(slot_kek, sizeof(slot_kek));
		if (err) {
			bag->failed_attempts++;
			goto fail;
		}
	}

	{
		bool use_pass = (bag->class_b_wrap_flags & AKS_KB_WRAP_PASSCODE) != 0;
		u8 b_kek[AKS_SYM_KEY_LEN];

		err = aks_derive_slot_kek(root_key, use_pass ? pass_kek : NULL,
					  bag->uuid, AKS_KEY_CLASS_B, use_pass, b_kek);
		if (!err)
			err = aks_aes256_kw_unwrap(b_kek, bag->class_b_wrapped_priv,
						   sizeof(bag->class_b_wrapped_priv),
						   unwrapped_b);
		memzero_explicit(b_kek, sizeof(b_kek));
		if (err) {
			bag->failed_attempts++;
			goto fail;
		}
	}

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		memcpy(bag->sym[i].raw_key, unwrapped_sym[i], AKS_SYM_KEY_LEN);
		bag->sym[i].raw_valid = true;
	}
	memcpy(bag->class_b_priv, unwrapped_b, 32);
	bag->class_b_priv_valid = true;
	bag->locked = false;
	bag->first_unlocked = true;
	bag->failed_attempts = 0;
	bag->generation++;

	memzero_explicit(root_key, sizeof(root_key));
	memzero_explicit(unwrapped_sym, sizeof(unwrapped_sym));
	memzero_explicit(unwrapped_b, sizeof(unwrapped_b));
	return MACHO_AKS_IO_SUCCESS;

fail:
	memzero_explicit(root_key, sizeof(root_key));
	memzero_explicit(unwrapped_sym, sizeof(unwrapped_sym));
	memzero_explicit(unwrapped_b, sizeof(unwrapped_b));
	return err == -EBADMSG ? MACHO_AKS_ERR_BAD_PASSWORD : MACHO_AKS_IO_ERROR;
}

static u32 aks_unlock_bag_locked(struct aks_keybag *bag,
				 const u8 *secret, size_t secret_len);

static void aks_record_verified_secret_locked(const u8 *secret, size_t secret_len)
{
	unsigned int i;

	if (!secret || !secret_len || secret_len > AKS_MAX_SECRET_LEN)
		return;
	memzero_explicit(aks_session_secret, sizeof(aks_session_secret));
	memcpy(aks_session_secret, secret, secret_len);
	aks_session_secret_len = secret_len;
	aks_session_secret_valid = true;

	for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
		u32 saved_fails;

		if (!aks_bags[i].in_use || !aks_bags[i].has_passcode ||
		    !aks_bags[i].locked)
			continue;
		saved_fails = aks_bags[i].failed_attempts;
		if (aks_unlock_bag_locked(&aks_bags[i], secret, secret_len) !=
		    MACHO_AKS_IO_SUCCESS)
			aks_bags[i].failed_attempts = saved_fails;
	}
}

static void aks_try_auto_unlock_bag_locked(struct aks_keybag *bag)
{
	unsigned int i;

	if (!bag->has_passcode || !bag->locked)
		return;
	if (aks_session_secret_valid && aks_session_secret_len > 0) {
		if (aks_unlock_bag_locked(bag, aks_session_secret,
					  aks_session_secret_len) ==
		    MACHO_AKS_IO_SUCCESS)
			return;
		bag->failed_attempts = 0;
	}
	for (i = 0; i < AKS_MAX_ACM_CONTEXTS; i++) {
		if (!aks_acm_ctxs[i].in_use || !aks_acm_ctxs[i].has_passphrase ||
		    !aks_acm_ctxs[i].passphrase_len)
			continue;
		if (aks_unlock_bag_locked(bag, aks_acm_ctxs[i].passphrase,
					  aks_acm_ctxs[i].passphrase_len) ==
		    MACHO_AKS_IO_SUCCESS) {
			aks_record_verified_secret_locked(
				aks_acm_ctxs[i].passphrase,
				aks_acm_ctxs[i].passphrase_len);
			return;
		}
		bag->failed_attempts = 0;
	}
}

static u32 aks_unlock_bag_locked(struct aks_keybag *bag,
				 const u8 *secret, size_t secret_len)
{
	u8 pass_kek[AKS_SYM_KEY_LEN] = {};
	u32 ret;

	if (!bag->has_passcode) {
		bag->locked = false;
		bag->first_unlocked = true;
		return MACHO_AKS_IO_SUCCESS;
	}
	if (!secret || !secret_len)
		return MACHO_AKS_ERR_BAD_PASSWORD;

	if (aks_pbkdf2_sha256(secret, secret_len,
			      bag->salt, sizeof(bag->salt),
			      bag->iter, pass_kek))
		return MACHO_AKS_IO_ERROR;

	ret = aks_unlock_bag_with_kek_locked(bag, pass_kek);
	memzero_explicit(pass_kek, sizeof(pass_kek));
	return ret;
}

static u32 aks_change_bag_secret_locked(struct aks_keybag *bag,
					const u8 *old_secret, size_t old_len,
					const u8 *new_secret, size_t new_len)
{
	u8 root_key[AKS_SYM_KEY_LEN];
	u8 new_pass_kek[AKS_SYM_KEY_LEN] = {};
	bool new_has_pass = new_secret && new_len > 0;
	unsigned int i;
	u32 uret;
	int err;

	/* Verify old secret first (and ensure all class keys are unwrapped in RAM). */
	if (bag->has_passcode) {
		uret = aks_unlock_bag_locked(bag, old_secret, old_len);
		if (uret != MACHO_AKS_IO_SUCCESS)
			return uret;
	}

	err = aks_device_root_key(root_key);
	if (err)
		return MACHO_AKS_IO_ERROR;

	get_random_bytes(bag->salt, sizeof(bag->salt));
	bag->iter = AKS_PBKDF2_DEFAULT_ITER;
	if (new_has_pass) {
		err = aks_pbkdf2_sha256(new_secret, new_len,
					bag->salt, sizeof(bag->salt),
					bag->iter, new_pass_kek);
		if (err) {
			memzero_explicit(root_key, sizeof(root_key));
			return MACHO_AKS_IO_ERROR;
		}
	}

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		struct aks_sym_class_slot *slot = &bag->sym[i];
		bool use_pass = aks_class_uses_passcode(slot->clas, new_has_pass);
		u8 slot_kek[AKS_SYM_KEY_LEN];

		slot->wrap_flags = AKS_KB_WRAP_DEVICE |
				   (use_pass ? AKS_KB_WRAP_PASSCODE : 0);
		err = aks_derive_slot_kek(root_key, use_pass ? new_pass_kek : NULL,
					  bag->uuid, slot->clas, use_pass, slot_kek);
		if (!err)
			err = aks_aes256_kw_wrap(slot_kek, slot->raw_key,
						 sizeof(slot->raw_key),
						 slot->wrapped_key);
		memzero_explicit(slot_kek, sizeof(slot_kek));
		if (err)
			break;
	}

	if (!err) {
		u8 b_kek[AKS_SYM_KEY_LEN];

		bag->class_b_wrap_flags = AKS_KB_WRAP_DEVICE |
					  (new_has_pass ? AKS_KB_WRAP_PASSCODE : 0);
		err = aks_derive_slot_kek(root_key,
					  new_has_pass ? new_pass_kek : NULL,
					  bag->uuid, AKS_KEY_CLASS_B,
					  new_has_pass, b_kek);
		if (!err)
			err = aks_aes256_kw_wrap(b_kek, bag->class_b_priv,
						 sizeof(bag->class_b_priv),
						 bag->class_b_wrapped_priv);
		memzero_explicit(b_kek, sizeof(b_kek));
	}

	if (!err) {
		bag->has_passcode = new_has_pass;
		bag->locked = false;
		bag->first_unlocked = true;
		bag->generation++;
	}

	memzero_explicit(root_key, sizeof(root_key));
	memzero_explicit(new_pass_kek, sizeof(new_pass_kek));
	return err ? MACHO_AKS_IO_ERROR : MACHO_AKS_IO_SUCCESS;
}

/* ==========================================================================
 * Section 5: Standard Big-Endian 4CC TLV .kb Serialization & Parsing
 * ========================================================================== */

struct aks_tlv_writer {
	u8	*buf;
	size_t	cap;
	size_t	len;
	bool	overflow;
};

static void aks_tlv_put(struct aks_tlv_writer *w, u32 tag,
			const void *val, u32 vlen)
{
	if (w->len + 8U + (size_t)vlen > w->cap) {
		w->overflow = true;
		return;
	}
	put_unaligned_be32(tag, w->buf + w->len);
	put_unaligned_be32(vlen, w->buf + w->len + 4);
	if (vlen)
		memcpy(w->buf + w->len + 8, val, vlen);
	w->len += 8U + (size_t)vlen;
}

static void aks_tlv_put_u32(struct aks_tlv_writer *w, u32 tag, u32 val)
{
	__be32 be = cpu_to_be32(val);

	aks_tlv_put(w, tag, &be, sizeof(be));
}

static u32 aks_save_bag_tlv_locked(const struct aks_keybag *bag,
				   void *out, size_t *io_size)
{
	u8 root_key[AKS_SYM_KEY_LEN];
	u8 hmck_raw[AKS_SYM_KEY_LEN];
	u8 sig[SHA256_DIGEST_SIZE];
	u8 *body;
	struct aks_tlv_writer bw, top;
	unsigned int i;
	int err;

	if (!out || !io_size)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	err = aks_device_root_key(root_key);
	if (err)
		return MACHO_AKS_IO_ERROR;

	err = aks_aes256_kw_unwrap(root_key, bag->wrapped_hmck,
				   sizeof(bag->wrapped_hmck), hmck_raw);
	memzero_explicit(root_key, sizeof(root_key));
	if (err)
		return MACHO_AKS_IO_ERROR;

	body = kzalloc(SZ_4K, GFP_KERNEL);
	if (!body) {
		memzero_explicit(hmck_raw, sizeof(hmck_raw));
		return MACHO_AKS_IO_NO_MEMORY;
	}

	bw = (struct aks_tlv_writer){ .buf = body, .cap = SZ_4K };
	aks_tlv_put_u32(&bw, AKS_KB_TAG_VERS, 4U);
	aks_tlv_put_u32(&bw, AKS_KB_TAG_TYPE, bag->bag_type);
	aks_tlv_put(&bw, AKS_KB_TAG_UUID, bag->uuid, 16);
	aks_tlv_put(&bw, AKS_KB_TAG_HMCK, bag->wrapped_hmck,
		    sizeof(bag->wrapped_hmck));
	aks_tlv_put_u32(&bw, AKS_KB_TAG_WRAP,
			AKS_KB_WRAP_DEVICE |
			(bag->has_passcode ? AKS_KB_WRAP_PASSCODE : 0));
	aks_tlv_put(&bw, AKS_KB_TAG_SALT, bag->salt, sizeof(bag->salt));
	aks_tlv_put_u32(&bw, AKS_KB_TAG_ITER, bag->iter);

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		const struct aks_sym_class_slot *s = &bag->sym[i];

		aks_tlv_put(&bw, AKS_KB_TAG_UUID, s->uuid, 16);
		aks_tlv_put_u32(&bw, AKS_KB_TAG_CLAS, s->clas);
		aks_tlv_put_u32(&bw, AKS_KB_TAG_WRAP, s->wrap_flags);
		aks_tlv_put(&bw, AKS_KB_TAG_WPKY, s->wrapped_key,
			    sizeof(s->wrapped_key));
	}

	/* Class B record includes PBKY (65-byte X9.62 P-256 public key). */
	aks_tlv_put(&bw, AKS_KB_TAG_UUID, bag->class_b_uuid, 16);
	aks_tlv_put_u32(&bw, AKS_KB_TAG_CLAS, AKS_KEY_CLASS_B);
	aks_tlv_put_u32(&bw, AKS_KB_TAG_WRAP, bag->class_b_wrap_flags);
	aks_tlv_put(&bw, AKS_KB_TAG_WPKY, bag->class_b_wrapped_priv,
		    sizeof(bag->class_b_wrapped_priv));
	aks_tlv_put(&bw, AKS_KB_TAG_PBKY, bag->class_b_pub,
		    sizeof(bag->class_b_pub));

	if (bw.overflow) {
		kfree(body);
		memzero_explicit(hmck_raw, sizeof(hmck_raw));
		return MACHO_AKS_IO_NO_SPACE;
	}

	err = aks_hmac_sha256(hmck_raw, sizeof(hmck_raw), body, bw.len, sig);
	memzero_explicit(hmck_raw, sizeof(hmck_raw));
	if (err) {
		kfree(body);
		return MACHO_AKS_IO_ERROR;
	}

	top = (struct aks_tlv_writer){ .buf = out, .cap = *io_size };
	aks_tlv_put(&top, AKS_KB_TAG_DATA, body, (u32)bw.len);
	aks_tlv_put(&top, AKS_KB_TAG_SIGN, sig, sizeof(sig));
	kfree(body);
	memzero_explicit(sig, sizeof(sig));

	if (top.overflow)
		return MACHO_AKS_IO_NO_SPACE;
	*io_size = top.len;
	return MACHO_AKS_IO_SUCCESS;
}

static struct aks_sym_class_slot *aks_bag_sym_slot(struct aks_keybag *bag, u32 clas)
{
	unsigned int i;

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		if (bag->sym[i].clas == clas)
			return &bag->sym[i];
	}
	return NULL;
}

static u32 aks_load_bag_tlv_locked(const void *blob, size_t blob_len,
				   s32 *handle_out)
{
	const u8 *p = blob;
	const u8 *end = p + blob_len;
	const u8 *data_body = NULL, *sign_body = NULL;
	u32 data_len = 0, sign_len = 0;
	u8 root_key[AKS_SYM_KEY_LEN];
	u8 hmck_raw[AKS_SYM_KEY_LEN];
	u8 calc_sig[SHA256_DIGEST_SIZE];
	struct aks_keybag *bag = NULL;
	struct aks_keybag parsed = {};
	bool got_header_uuid = false, got_hmck = false;
	u8 cur_key_uuid[16] = {};
	u32 cur_clas = 0, cur_wrap = AKS_KB_WRAP_DEVICE;
	bool in_key_entry = false;
	unsigned int i;
	s32 h;
	int err;

	if (!blob || blob_len < 16 || blob_len > MACHO_AKS_IO_MAX_STRUCT_IN)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	while (p + 8 <= end) {
		u32 tag = get_unaligned_be32(p);
		u32 vlen = get_unaligned_be32(p + 4);

		p += 8;
		if (vlen > (size_t)(end - p))
			return MACHO_AKS_ERR_DECODE;
		if (tag == AKS_KB_TAG_DATA) {
			data_body = p;
			data_len = vlen;
		} else if (tag == AKS_KB_TAG_SIGN) {
			sign_body = p;
			sign_len = vlen;
		}
		p += vlen;
	}

	if (!data_body || !sign_body || sign_len != SHA256_DIGEST_SIZE)
		return MACHO_AKS_ERR_DECODE;

	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++)
		parsed.sym[i].clas = aks_sym_classes[i];
	parsed.iter = AKS_PBKDF2_DEFAULT_ITER;

	p = data_body;
	end = data_body + data_len;
	while (p + 8 <= end) {
		u32 tag = get_unaligned_be32(p);
		u32 vlen = get_unaligned_be32(p + 4);
		const u8 *val = p + 8;

		p += 8;
		if (vlen > (size_t)(end - p))
			return MACHO_AKS_ERR_DECODE;
		p += vlen;

		switch (tag) {
		case AKS_KB_TAG_VERS:
			if (vlen != 4 || get_unaligned_be32(val) > 8)
				return MACHO_AKS_ERR_DECODE;
			break;
		case AKS_KB_TAG_TYPE:
			if (vlen == 4)
				parsed.bag_type = get_unaligned_be32(val);
			break;
		case AKS_KB_TAG_UUID:
			if (vlen != 16)
				return MACHO_AKS_ERR_DECODE;
			if (!got_header_uuid) {
				memcpy(parsed.uuid, val, 16);
				got_header_uuid = true;
			} else {
				memcpy(cur_key_uuid, val, 16);
				in_key_entry = true;
			}
			break;
		case AKS_KB_TAG_HMCK:
			if (vlen != AKS_WRAPPED_SYM_KEY_LEN)
				return MACHO_AKS_ERR_DECODE;
			memcpy(parsed.wrapped_hmck, val, vlen);
			got_hmck = true;
			break;
		case AKS_KB_TAG_WRAP:
			if (vlen != 4)
				return MACHO_AKS_ERR_DECODE;
			if (!in_key_entry) {
				if (get_unaligned_be32(val) & AKS_KB_WRAP_PASSCODE)
					parsed.has_passcode = true;
			} else {
				cur_wrap = get_unaligned_be32(val);
				if (cur_wrap & AKS_KB_WRAP_PASSCODE)
					parsed.has_passcode = true;
			}
			break;
		case AKS_KB_TAG_SALT:
			if (vlen == sizeof(parsed.salt))
				memcpy(parsed.salt, val, vlen);
			break;
		case AKS_KB_TAG_ITER:
			if (vlen == 4)
				parsed.iter = clamp_t(u32, get_unaligned_be32(val),
						      1U, AKS_PBKDF2_MAX_ITER);
			break;
		case AKS_KB_TAG_CLAS:
			if (vlen == 4)
				cur_clas = aks_normalize_base_class(get_unaligned_be32(val));
			break;
		case AKS_KB_TAG_WPKY:
			if (vlen != AKS_WRAPPED_SYM_KEY_LEN)
				return MACHO_AKS_ERR_DECODE;
			if (cur_clas == AKS_KEY_CLASS_B) {
				memcpy(parsed.class_b_uuid, cur_key_uuid, 16);
				parsed.class_b_wrap_flags = cur_wrap;
				memcpy(parsed.class_b_wrapped_priv, val, vlen);
			} else {
				struct aks_sym_class_slot *s =
					aks_bag_sym_slot(&parsed, cur_clas);

				if (s) {
					memcpy(s->uuid, cur_key_uuid, 16);
					s->wrap_flags = cur_wrap;
					memcpy(s->wrapped_key, val, vlen);
				}
			}
			break;
		case AKS_KB_TAG_PBKY:
			if (cur_clas == AKS_KEY_CLASS_B && vlen == 65 && val[0] == 0x04)
				memcpy(parsed.class_b_pub, val, 65);
			break;
		default:
			break;
		}
	}

	if (!got_header_uuid || !got_hmck)
		return MACHO_AKS_ERR_DECODE;

	/* Authenticate .kb container against machine root key + HMAC-SHA256. */
	err = aks_device_root_key(root_key);
	if (err)
		return MACHO_AKS_IO_ERROR;

	err = aks_aes256_kw_unwrap(root_key, parsed.wrapped_hmck,
				   sizeof(parsed.wrapped_hmck), hmck_raw);
	if (err) {
		memzero_explicit(root_key, sizeof(root_key));
		return MACHO_AKS_ERR_DECODE;
	}

	err = aks_hmac_sha256(hmck_raw, sizeof(hmck_raw),
			      data_body, data_len, calc_sig);
	memzero_explicit(hmck_raw, sizeof(hmck_raw));
	if (err || crypto_memneq(calc_sig, sign_body, SHA256_DIGEST_SIZE)) {
		memzero_explicit(root_key, sizeof(root_key));
		memzero_explicit(calc_sig, sizeof(calc_sig));
		return MACHO_AKS_ERR_DECODE;
	}
	memzero_explicit(calc_sig, sizeof(calc_sig));

	/* Unwrap device-only slots immediately; passcode slots stay locked! */
	for (i = 0; i < AKS_NUM_SYM_CLASSES; i++) {
		struct aks_sym_class_slot *s = &parsed.sym[i];
		u8 slot_kek[AKS_SYM_KEY_LEN];

		if (s->wrap_flags & AKS_KB_WRAP_PASSCODE) {
			s->raw_valid = false;
			continue;
		}
		err = aks_derive_slot_kek(root_key, NULL, parsed.uuid,
					  s->clas, false, slot_kek);
		if (!err)
			err = aks_aes256_kw_unwrap(slot_kek, s->wrapped_key,
						   sizeof(s->wrapped_key),
						   s->raw_key);
		memzero_explicit(slot_kek, sizeof(slot_kek));
		if (err) {
			memzero_explicit(root_key, sizeof(root_key));
			memzero_explicit(&parsed, sizeof(parsed));
			return MACHO_AKS_ERR_DECODE;
		}
		s->raw_valid = true;
	}

	if (!(parsed.class_b_wrap_flags & AKS_KB_WRAP_PASSCODE)) {
		u8 b_kek[AKS_SYM_KEY_LEN];

		err = aks_derive_slot_kek(root_key, NULL, parsed.uuid,
					  AKS_KEY_CLASS_B, false, b_kek);
		if (!err)
			err = aks_aes256_kw_unwrap(b_kek,
						   parsed.class_b_wrapped_priv,
						   sizeof(parsed.class_b_wrapped_priv),
						   parsed.class_b_priv);
		memzero_explicit(b_kek, sizeof(b_kek));
		if (err) {
			memzero_explicit(root_key, sizeof(root_key));
			memzero_explicit(&parsed, sizeof(parsed));
			return MACHO_AKS_ERR_DECODE;
		}
		parsed.class_b_priv_valid = true;
	}
	memzero_explicit(root_key, sizeof(root_key));

	/* If an identical UUID bag is already loaded, return its handle or replace. */
	for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
		if (aks_bags[i].in_use &&
		    !crypto_memneq(aks_bags[i].uuid, parsed.uuid, 16)) {
			*handle_out = aks_bags[i].handle;
			memzero_explicit(&parsed, sizeof(parsed));
			return MACHO_AKS_IO_SUCCESS;
		}
	}

	bag = aks_alloc_bag_slot_locked(&h);
	if (!bag) {
		memzero_explicit(&parsed, sizeof(parsed));
		return MACHO_AKS_IO_NO_MEMORY;
	}

	{
		uid_t caller_uid = from_kuid(&init_user_ns, current_euid());

		parsed.in_use = true;
		parsed.handle = h;
		parsed.uid = (caller_uid > 0 && caller_uid != (uid_t)-1) ?
			     (s32)caller_uid : -1;
	}
	parsed.locked = parsed.has_passcode;
	parsed.first_unlocked = !parsed.has_passcode;
	parsed.generation = 1;
	aks_derive_deterministic_uid_uuid(parsed.uid > 0 ? (u32)parsed.uid : 501,
					  "user", parsed.user_uuid);
	aks_derive_deterministic_uid_uuid(0, "volgroup", parsed.group_uuid);
	aks_try_auto_unlock_bag_locked(&parsed);
	*bag = parsed;
	memzero_explicit(&parsed, sizeof(parsed));
	*handle_out = h;
	return MACHO_AKS_IO_SUCCESS;
}

/* ==========================================================================
 * Section 6: Wrap / Unwrap & Ref-Key (Selector 0x2b) Cryptographic Handlers
 * ========================================================================== */

static u32 aks_wrap_key_locked(struct aks_keybag *bag, u32 req_class,
			       const u8 *raw_key, size_t raw_len,
			       u8 *out_buf, size_t *io_out_len,
			       u32 *out_actual_class)
{
	u32 base_cls = aks_normalize_base_class(req_class);
	struct aks_sym_class_slot *slot;
	int err;

	if (!raw_key || raw_len < 16 || raw_len > 128 || (raw_len & 7U))
		return MACHO_AKS_IO_BAD_ARGUMENT;

	if (out_actual_class)
		*out_actual_class = req_class;

	/*
	 * Class B supports asymmetric public-key wrapping EVEN WHILE LOCKED
	 * using ephemeral NIST P-256 ECDH + HKDF-SHA256 + RFC 3394 AES-256-KW!
	 */
	if (base_cls == AKS_KEY_CLASS_B) {
		size_t needed = sizeof(struct aks_class_b_wrapped_hdr) + raw_len + 8U;
		struct aks_class_b_wrapped_hdr hdr = {};
		u8 eph_priv[32], eph_pub_xy[64], shared_x[32], wrap_kek[32];

		if (*io_out_len < needed)
			return MACHO_AKS_IO_NO_SPACE;

		err = aks_p256_gen_keypair(eph_priv, eph_pub_xy);
		if (err)
			return MACHO_AKS_IO_ERROR;

		err = aks_p256_shared_secret(eph_priv, bag->class_b_pub,
					     sizeof(bag->class_b_pub), shared_x);
		memzero_explicit(eph_priv, sizeof(eph_priv));
		if (err) {
			memzero_explicit(eph_pub_xy, sizeof(eph_pub_xy));
			return MACHO_AKS_IO_ERROR;
		}

		err = aks_hkdf_sha256(shared_x, sizeof(shared_x),
				      bag->uuid, sizeof(bag->uuid),
				      (const u8 *)"aks-class-b-wrap", 16,
				      wrap_kek, sizeof(wrap_kek));
		memzero_explicit(shared_x, sizeof(shared_x));
		if (err) {
			memzero_explicit(eph_pub_xy, sizeof(eph_pub_xy));
			return MACHO_AKS_IO_ERROR;
		}

		hdr.magic = cpu_to_le32(AKS_CLASS_B_MAGIC);
		hdr.y_parity = eph_pub_xy[63] & 1U;
		memcpy(hdr.eph_x, eph_pub_xy, 32);
		memzero_explicit(eph_pub_xy, sizeof(eph_pub_xy));

		memcpy(out_buf, &hdr, sizeof(hdr));
		err = aks_aes256_kw_wrap(wrap_kek, raw_key, raw_len,
					 out_buf + sizeof(hdr));
		memzero_explicit(wrap_kek, sizeof(wrap_kek));
		if (err)
			return MACHO_AKS_IO_ERROR;

		*io_out_len = needed;
		return MACHO_AKS_IO_SUCCESS;
	}

	slot = aks_bag_sym_slot(bag, base_cls);
	if (!slot)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (!slot->raw_valid)
		return MACHO_AKS_IO_NOT_PERMITTED;
	if (*io_out_len < raw_len + 8U)
		return MACHO_AKS_IO_NO_SPACE;

	err = aks_aes256_kw_wrap(slot->raw_key, raw_key, raw_len, out_buf);
	if (err)
		return MACHO_AKS_IO_ERROR;
	*io_out_len = raw_len + 8U;
	return MACHO_AKS_IO_SUCCESS;
}

static u32 aks_unwrap_key_locked(struct aks_keybag *bag, u32 req_class,
				 const u8 *wrapped, size_t wrapped_len,
				 u8 *out_buf, size_t *io_out_len,
				 u32 *out_actual_class)
{
	u32 base_cls = aks_normalize_base_class(req_class);
	struct aks_sym_class_slot *slot;
	int err;

	if (!wrapped || wrapped_len < 24)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	if (out_actual_class)
		*out_actual_class = req_class;

	if (base_cls == AKS_KEY_CLASS_B) {
		struct aks_class_b_wrapped_hdr hdr;
		u8 eph_comp[33], shared_x[32], wrap_kek[32];
		size_t kw_len, raw_len;

		if (bag->locked || !bag->class_b_priv_valid)
			return MACHO_AKS_IO_NOT_PERMITTED;
		if (wrapped_len < sizeof(hdr) + 24U)
			return MACHO_AKS_IO_BAD_ARGUMENT;

		memcpy(&hdr, wrapped, sizeof(hdr));
		if (le32_to_cpu(hdr.magic) != AKS_CLASS_B_MAGIC)
			return MACHO_AKS_ERR_DECODE;
		kw_len = wrapped_len - sizeof(hdr);
		if (kw_len & 7U)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		raw_len = kw_len - 8U;
		if (*io_out_len < raw_len)
			return MACHO_AKS_IO_NO_SPACE;

		eph_comp[0] = (hdr.y_parity & 1U) ? 0x03 : 0x02;
		memcpy(eph_comp + 1, hdr.eph_x, 32);

		err = aks_p256_shared_secret(bag->class_b_priv, eph_comp,
					     sizeof(eph_comp), shared_x);
		if (err)
			return MACHO_AKS_ERR_DECODE;

		err = aks_hkdf_sha256(shared_x, sizeof(shared_x),
				      bag->uuid, sizeof(bag->uuid),
				      (const u8 *)"aks-class-b-wrap", 16,
				      wrap_kek, sizeof(wrap_kek));
		memzero_explicit(shared_x, sizeof(shared_x));
		if (err)
			return MACHO_AKS_IO_ERROR;

		err = aks_aes256_kw_unwrap(wrap_kek, wrapped + sizeof(hdr),
					   kw_len, out_buf);
		memzero_explicit(wrap_kek, sizeof(wrap_kek));
		if (err)
			return MACHO_AKS_ERR_DECODE;
		*io_out_len = raw_len;
		return MACHO_AKS_IO_SUCCESS;
	}

	slot = aks_bag_sym_slot(bag, base_cls);
	if (!slot)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (!slot->raw_valid ||
	    (base_cls == AKS_KEY_CLASS_A && bag->locked) ||
	    (base_cls == AKS_KEY_CLASS_C && !bag->first_unlocked))
		return MACHO_AKS_IO_NOT_PERMITTED;

	if (wrapped_len > 264 || (wrapped_len & 7U))
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (*io_out_len < wrapped_len - 8U)
		return MACHO_AKS_IO_NO_SPACE;

	err = aks_aes256_kw_unwrap(slot->raw_key, wrapped, wrapped_len, out_buf);
	if (err)
		return MACHO_AKS_ERR_DECODE;
	*io_out_len = wrapped_len - 8U;
	return MACHO_AKS_IO_SUCCESS;
}

/* Obtain 32-byte class encryption key for ref-key wrapping (honors lock state). */
static u32 aks_get_bag_class_secret_locked(struct aks_keybag *bag,
					   u32 key_class,
					   const u8 *opt_acm_or_pass,
					   size_t opt_len,
					   u8 out_key[32])
{
	u32 base_cls = aks_normalize_base_class(key_class);
	struct aks_sym_class_slot *slot;

	if (base_cls == AKS_KEY_CLASS_B)
		base_cls = AKS_KEY_CLASS_A;

	slot = aks_bag_sym_slot(bag, base_cls);
	if (!slot)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	if (slot->raw_valid &&
	    !(base_cls == AKS_KEY_CLASS_A && bag->locked)) {
		memcpy(out_key, slot->raw_key, 32);
		return MACHO_AKS_IO_SUCCESS;
	}

	/* Allow on-the-fly authentication if caller supplied valid ACM handle. */
	if (opt_acm_or_pass && opt_len) {
		u8 resolved[AKS_MAX_SECRET_LEN];
		size_t rlen = 0;

		if (!aks_resolve_secret_locked(0, 0, opt_acm_or_pass, opt_len,
					       true, resolved, &rlen) &&
		    rlen > 0) {
			u8 root_key[AKS_SYM_KEY_LEN], pass_kek[AKS_SYM_KEY_LEN];
			u8 slot_kek[AKS_SYM_KEY_LEN];
			int err;

			err = aks_device_root_key(root_key);
			if (!err)
				err = aks_pbkdf2_sha256(resolved, rlen,
							bag->salt, sizeof(bag->salt),
							bag->iter, pass_kek);
			if (!err)
				err = aks_derive_slot_kek(root_key, pass_kek,
							  bag->uuid, slot->clas,
							  true, slot_kek);
			if (!err)
				err = aks_aes256_kw_unwrap(slot_kek,
							   slot->wrapped_key,
							   sizeof(slot->wrapped_key),
							   out_key);
			memzero_explicit(resolved, sizeof(resolved));
			memzero_explicit(root_key, sizeof(root_key));
			memzero_explicit(pass_kek, sizeof(pass_kek));
			memzero_explicit(slot_kek, sizeof(slot_kek));
			if (!err)
				return MACHO_AKS_IO_SUCCESS;
		}
		memzero_explicit(resolved, sizeof(resolved));
	}

	return MACHO_AKS_IO_NOT_PERMITTED;
}

static u32 aks_unwrap_refkey_locked(struct aks_keybag *bag,
				    const u8 *rk_der, size_t rk_len,
				    const u8 *acmh, size_t acmh_len,
				    u8 out_secret[32], u32 *out_kt, u32 *out_cls)
{
	struct aks_der_val inner_rk, wk_val;
	struct aks_refkey_wrapped_blob wb;
	const u8 *dict = rk_der;
	size_t dict_len = rk_len;
	u8 class_key[32];
	u32 kt, cls, ret;
	int err;

	/* "rk" can be either the inner rk SET or the outer { "rk": SET, "ed": ... }. */
	if (aks_der_dict_find(rk_der, rk_len, "rk", &inner_rk) &&
	    (inner_rk.tag == 0x31 || inner_rk.tag == 0x30)) {
		dict = inner_rk.tlv;
		dict_len = inner_rk.tlv_len;
	}

	if (!aks_der_dict_find(dict, dict_len, "wk", &wk_val) ||
	    wk_val.tag != 0x04 || wk_val.len != sizeof(wb))
		return MACHO_AKS_ERR_DECODE;

	memcpy(&wb, wk_val.val, sizeof(wb));
	if (le32_to_cpu(wb.magic) != AKS_REFKEY_BLOB_MAGIC)
		return MACHO_AKS_ERR_DECODE;

	kt = le32_to_cpu(wb.key_type);
	cls = le32_to_cpu(wb.key_class);

	ret = aks_get_bag_class_secret_locked(bag, cls, acmh, acmh_len, class_key);
	if (ret != MACHO_AKS_IO_SUCCESS)
		return ret;

	err = aks_aes256_gcm_crypt(false, class_key, wb.iv,
				   (const u8 *)&wb, 12,
				   wb.ct, sizeof(wb.ct),
				   out_secret, wb.tag);
	memzero_explicit(class_key, sizeof(class_key));
	if (err)
		return MACHO_AKS_ERR_DECODE;

	if (out_kt)
		*out_kt = kt;
	if (out_cls)
		*out_cls = cls;
	return MACHO_AKS_IO_SUCCESS;
}

static bool aks_key_type_is_ec(u32 kt)
{
	/* Symmetric ref keys are 1/2/3/6; P-256 / P-384 EC ref keys are 4/5/7/8/9/10. */
	return kt == 4 || kt == 5 || kt >= 7;
}

/* Selector 0x2b: __aks_operation (aks_ref_key_* DER engine). */
static u32 aks_handle_operation_locked(s32 handle,
				       const u8 *in_der, size_t in_len,
				       void *out_buf, size_t *io_out_len)
{
	struct aks_keybag *bag;
	struct aks_der_val op_val, acm_val, d_val, rk_val, ed_val, pub_val;
	const u8 *acmh = NULL;
	size_t acmh_len = 0;
	char op[16] = {};
	u8 *work __free(kfree) = NULL;
	u32 ret;
	int err;

	if (!in_der || !in_len || !out_buf || !io_out_len || *io_out_len < 16)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	bag = aks_find_bag_locked(handle);
	if (!bag)
		return MACHO_AKS_IO_NOT_FOUND;

	if (!aks_der_dict_find(in_der, in_len, "o", &op_val) ||
	    op_val.tag != 0x0c || !op_val.len || op_val.len >= sizeof(op))
		return MACHO_AKS_IO_BAD_ARGUMENT;
	memcpy(op, op_val.val, op_val.len);

	if (aks_der_dict_find(in_der, in_len, "acmh", &acm_val) &&
	    acm_val.tag == 0x04) {
		acmh = acm_val.val;
		acmh_len = acm_val.len;
	}

	work = kzalloc(SZ_16K, GFP_KERNEL);
	if (!work)
		return MACHO_AKS_IO_NO_MEMORY;

	/* 1. "oc": aks_ref_key_create */
	if (!strcmp(op, "oc")) {
		u64 bc_u64 = AKS_KEY_CLASS_A, kt_u64 = 4;
		u32 cls, kt;
		u8 class_key[32], secret[32], pub_xy[64], kid[16];
		struct aks_refkey_wrapped_blob wb = {};
		u8 rk_items_mem[512], rk_set_mem[544];
		struct aks_der_buf rk_items = {
			.data = rk_items_mem,
			.cap = sizeof(rk_items_mem),
		};
		struct aks_der_buf top_items = {
			.data = work,
			.cap = SZ_16K,
		};
		size_t rk_set_len = sizeof(rk_set_mem);

		(void)aks_der_dict_get_u64(in_der, in_len, "bc", &bc_u64);
		(void)aks_der_dict_get_u64(in_der, in_len, "kt", &kt_u64);
		cls = (u32)bc_u64;
		kt = (u32)kt_u64;

		ret = aks_get_bag_class_secret_locked(bag, cls, acmh, acmh_len,
						      class_key);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		if (aks_key_type_is_ec(kt)) {
			err = aks_p256_gen_keypair(secret, pub_xy);
			if (err) {
				memzero_explicit(class_key, sizeof(class_key));
				return MACHO_AKS_IO_ERROR;
			}
		} else {
			get_random_bytes(secret, sizeof(secret));
		}

		wb.magic = cpu_to_le32(AKS_REFKEY_BLOB_MAGIC);
		wb.key_type = cpu_to_le32(kt);
		wb.key_class = cpu_to_le32(cls);
		get_random_bytes(wb.iv, sizeof(wb.iv));
		err = aks_aes256_gcm_crypt(true, class_key, wb.iv,
					   (const u8 *)&wb, 12,
					   secret, sizeof(secret),
					   wb.ct, wb.tag);
		memzero_explicit(class_key, sizeof(class_key));
		memzero_explicit(secret, sizeof(secret));
		if (err) {
			memzero_explicit(pub_xy, sizeof(pub_xy));
			return MACHO_AKS_IO_ERROR;
		}

		get_random_bytes(kid, sizeof(kid));
		aks_der_put_kv_u64(&rk_items, "bc", cls);
		aks_der_put_kv_octets(&rk_items, "kid", kid, sizeof(kid));
		aks_der_put_kv_u64(&rk_items, "kt", kt);
		aks_der_put_kv_u64(&rk_items, "kv", 1);
		if (aks_key_type_is_ec(kt))
			/* 32-byte compact X-coordinate for _ccec_compact_import_pub! */
			aks_der_put_kv_octets(&rk_items, "pub", pub_xy, 32);
		aks_der_put_kv_octets(&rk_items, "wk", &wb, sizeof(wb));
		memzero_explicit(pub_xy, sizeof(pub_xy));

		if (aks_der_wrap_set(&rk_items, rk_set_mem, &rk_set_len))
			return MACHO_AKS_IO_NO_SPACE;

		aks_der_put_kv_raw(&top_items, "rk", rk_set_mem, rk_set_len);
		if (aks_der_dict_find(in_der, in_len, "ed", &ed_val) &&
		    ed_val.len > 0)
			aks_der_put_kv_raw(&top_items, "ed",
					   ed_val.tlv, ed_val.tlv_len);

		if (aks_der_wrap_set(&top_items, out_buf, io_out_len))
			return MACHO_AKS_IO_NO_SPACE;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* 2. "odel": aks_ref_key_delete */
	if (!strcmp(op, "odel")) {
		struct aks_der_buf empty = { .data = work, .cap = 64 };

		if (aks_der_wrap_set(&empty, out_buf, io_out_len))
			return MACHO_AKS_IO_NO_SPACE;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* Remaining ref-key operations require "rk". */
	if (!aks_der_dict_find(in_der, in_len, "rk", &rk_val))
		return MACHO_AKS_IO_BAD_ARGUMENT;

	/*
	 * 3. "oe" / "oece": aks_ref_key_encrypt
	 * Note: EC ref-key encrypt can encrypt to the ref key's public key even
	 * when locked if "pub" is present, or using the symmetric/derived key!
	 */
	if (!strcmp(op, "oe") || !strcmp(op, "oece")) {
		struct aks_der_val inner_rk, rk_pub;
		const u8 *rk_dict = rk_val.tlv;
		size_t rk_dict_len = rk_val.tlv_len;
		u8 sym_key[32], iv[AKS_GCM_IV_LEN], tag[AKS_GCM_TAG_LEN];
		u8 eph_pub_xy[64];
		bool used_ecies = false;
		u8 *ct_with_iv;
		struct aks_der_buf items = { .data = work, .cap = SZ_16K };

		if (!aks_der_dict_find(in_der, in_len, "d", &d_val) ||
		    d_val.tag != 0x04 || d_val.len > SZ_8K)
			return MACHO_AKS_IO_BAD_ARGUMENT;

		if (aks_der_dict_find(rk_dict, rk_dict_len, "rk", &inner_rk) &&
		    (inner_rk.tag == 0x31 || inner_rk.tag == 0x30)) {
			rk_dict = inner_rk.tlv;
			rk_dict_len = inner_rk.tlv_len;
		}

		if (aks_der_dict_find(rk_dict, rk_dict_len, "pub", &rk_pub) &&
		    rk_pub.tag == 0x04 &&
		    (rk_pub.len == 32 || rk_pub.len == 64 || rk_pub.len == 65)) {
			u8 eph_priv[32], shared_x[32];

			if (aks_p256_gen_keypair(eph_priv, eph_pub_xy) ||
			    aks_p256_shared_secret(eph_priv, rk_pub.val,
						   rk_pub.len, shared_x) ||
			    aks_hkdf_sha256(shared_x, 32, NULL, 0,
					    (const u8 *)"aks-refkey-ecies", 16,
					    sym_key, 32)) {
				memzero_explicit(eph_priv, sizeof(eph_priv));
				memzero_explicit(shared_x, sizeof(shared_x));
				return MACHO_AKS_IO_ERROR;
			}
			memzero_explicit(eph_priv, sizeof(eph_priv));
			memzero_explicit(shared_x, sizeof(shared_x));
			used_ecies = true;
		} else {
			ret = aks_unwrap_refkey_locked(bag, rk_val.tlv,
						       rk_val.tlv_len,
						       acmh, acmh_len,
						       sym_key, NULL, NULL);
			if (ret != MACHO_AKS_IO_SUCCESS)
				return ret;
		}

		ct_with_iv = kmalloc(AKS_GCM_IV_LEN + d_val.len + 1, GFP_KERNEL);
		if (!ct_with_iv) {
			memzero_explicit(sym_key, sizeof(sym_key));
			return MACHO_AKS_IO_NO_MEMORY;
		}
		get_random_bytes(iv, sizeof(iv));
		memcpy(ct_with_iv, iv, AKS_GCM_IV_LEN);

		err = aks_aes256_gcm_crypt(true, sym_key, iv, NULL, 0,
					   d_val.val, d_val.len,
					   ct_with_iv + AKS_GCM_IV_LEN, tag);
		memzero_explicit(sym_key, sizeof(sym_key));
		if (err) {
			kfree_sensitive(ct_with_iv);
			return MACHO_AKS_IO_ERROR;
		}

		aks_der_put_kv_octets(&items, "iv", iv, AKS_GCM_IV_LEN);
		aks_der_put_kv_octets(&items, "pd", ct_with_iv,
				      AKS_GCM_IV_LEN + d_val.len);
		if (used_ecies) {
			u8 pub65[65];

			pub65[0] = 0x04;
			memcpy(pub65 + 1, eph_pub_xy, 64);
			aks_der_put_kv_octets(&items, "pub", pub65, 65);
			memzero_explicit(pub65, sizeof(pub65));
		}
		aks_der_put_kv_octets(&items, "tag", tag, AKS_GCM_TAG_LEN);
		kfree_sensitive(ct_with_iv);
		memzero_explicit(eph_pub_xy, sizeof(eph_pub_xy));

		if (aks_der_wrap_set(&items, out_buf, io_out_len))
			return MACHO_AKS_IO_NO_SPACE;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* 4. "od" / "oecd": aks_ref_key_decrypt */
	if (!strcmp(op, "od") || !strcmp(op, "oecd")) {
		struct aks_der_val pd_val, tag_val, eph_val;
		u8 priv_or_sym[32], sym_key[32], tag[AKS_GCM_TAG_LEN];
		const u8 *ct_ptr;
		size_t ct_len;
		u8 *plain;
		struct aks_der_buf out_der = {
			.data = out_buf,
			.cap = *io_out_len,
		};
		u32 kt = 0;

		if (!aks_der_dict_find(in_der, in_len, "d", &d_val))
			return MACHO_AKS_IO_BAD_ARGUMENT;

		ret = aks_unwrap_refkey_locked(bag, rk_val.tlv, rk_val.tlv_len,
					       acmh, acmh_len,
					       priv_or_sym, &kt, NULL);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		/* "d" is a nested DER dictionary containing "pd"/"d", "tag", optional "pub". */
		if ((d_val.tag == 0x31 || d_val.tag == 0x30) &&
		    (aks_der_dict_find(d_val.tlv, d_val.tlv_len, "pd", &pd_val) ||
		     aks_der_dict_find(d_val.tlv, d_val.tlv_len, "d", &pd_val)) &&
		    aks_der_dict_find(d_val.tlv, d_val.tlv_len, "tag", &tag_val)) {
			if (pd_val.tag != 0x04 || pd_val.len < AKS_GCM_IV_LEN ||
			    tag_val.tag != 0x04 || tag_val.len != AKS_GCM_TAG_LEN) {
				memzero_explicit(priv_or_sym, sizeof(priv_or_sym));
				return MACHO_AKS_ERR_DECODE;
			}
			if (aks_der_dict_find(d_val.tlv, d_val.tlv_len, "pub", &eph_val) &&
			    eph_val.tag == 0x04) {
				u8 shared_x[32];

				if (aks_p256_shared_secret(priv_or_sym,
							   eph_val.val, eph_val.len,
							   shared_x) ||
				    aks_hkdf_sha256(shared_x, 32, NULL, 0,
						    (const u8 *)"aks-refkey-ecies", 16,
						    sym_key, 32)) {
					memzero_explicit(priv_or_sym, sizeof(priv_or_sym));
					memzero_explicit(shared_x, sizeof(shared_x));
					return MACHO_AKS_ERR_DECODE;
				}
				memzero_explicit(shared_x, sizeof(shared_x));
			} else {
				memcpy(sym_key, priv_or_sym, 32);
			}
			ct_ptr = pd_val.val + AKS_GCM_IV_LEN;
			ct_len = pd_val.len - AKS_GCM_IV_LEN;
			memcpy(tag, tag_val.val, AKS_GCM_TAG_LEN);

			plain = kzalloc(max_t(size_t, ct_len, 1), GFP_KERNEL);
			if (!plain) {
				memzero_explicit(priv_or_sym, sizeof(priv_or_sym));
				memzero_explicit(sym_key, sizeof(sym_key));
				return MACHO_AKS_IO_NO_MEMORY;
			}
			err = aks_aes256_gcm_crypt(false, sym_key, pd_val.val,
						   NULL, 0, ct_ptr, ct_len,
						   plain, tag);
			memzero_explicit(priv_or_sym, sizeof(priv_or_sym));
			memzero_explicit(sym_key, sizeof(sym_key));
			if (err) {
				kfree_sensitive(plain);
				return MACHO_AKS_ERR_DECODE;
			}
			aks_der_put_tlv(&out_der, 0x04, plain, ct_len);
			kfree_sensitive(plain);
			if (out_der.overflow)
				return MACHO_AKS_IO_NO_SPACE;
			*io_out_len = out_der.len;
			return MACHO_AKS_IO_SUCCESS;
		}
		memzero_explicit(priv_or_sym, sizeof(priv_or_sym));
		return MACHO_AKS_ERR_DECODE;
	}

	/* 5. "ow": aks_ref_key_wrap */
	if (!strcmp(op, "ow")) {
		u8 rk_secret[32], wrap_kek[32], wrapped[264];
		struct aks_der_buf out_der = {
			.data = out_buf,
			.cap = *io_out_len,
		};

		if (!aks_der_dict_find(in_der, in_len, "d", &d_val) ||
		    d_val.tag != 0x04 || d_val.len < 16 || d_val.len > 256 ||
		    (d_val.len & 7U))
			return MACHO_AKS_IO_BAD_ARGUMENT;

		ret = aks_unwrap_refkey_locked(bag, rk_val.tlv, rk_val.tlv_len,
					       acmh, acmh_len,
					       rk_secret, NULL, NULL);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		err = aks_hkdf_sha256(rk_secret, 32, NULL, 0,
				      (const u8 *)"aks-refkey-kw", 13,
				      wrap_kek, 32);
		memzero_explicit(rk_secret, sizeof(rk_secret));
		if (!err)
			err = aks_aes256_kw_wrap(wrap_kek, d_val.val, d_val.len,
						 wrapped);
		memzero_explicit(wrap_kek, sizeof(wrap_kek));
		if (err)
			return MACHO_AKS_IO_ERROR;

		aks_der_put_tlv(&out_der, 0x04, wrapped, d_val.len + 8U);
		memzero_explicit(wrapped, sizeof(wrapped));
		if (out_der.overflow)
			return MACHO_AKS_IO_NO_SPACE;
		*io_out_len = out_der.len;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* 6. "ouw": aks_ref_key_unwrap */
	if (!strcmp(op, "ouw")) {
		u8 rk_secret[32], wrap_kek[32], plain[256];
		struct aks_der_val inner_d;
		const u8 *wptr;
		size_t wlen;
		struct aks_der_buf out_der = {
			.data = out_buf,
			.cap = *io_out_len,
		};

		if (!aks_der_dict_find(in_der, in_len, "d", &d_val))
			return MACHO_AKS_IO_BAD_ARGUMENT;
		wptr = d_val.val;
		wlen = d_val.len;
		if (d_val.tag != 0x04 &&
		    aks_der_dict_find(d_val.tlv, d_val.tlv_len, "d", &inner_d) &&
		    inner_d.tag == 0x04) {
			wptr = inner_d.val;
			wlen = inner_d.len;
		}
		if (wlen < 24 || wlen > 264 || (wlen & 7U))
			return MACHO_AKS_IO_BAD_ARGUMENT;

		ret = aks_unwrap_refkey_locked(bag, rk_val.tlv, rk_val.tlv_len,
					       acmh, acmh_len,
					       rk_secret, NULL, NULL);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		err = aks_hkdf_sha256(rk_secret, 32, NULL, 0,
				      (const u8 *)"aks-refkey-kw", 13,
				      wrap_kek, 32);
		memzero_explicit(rk_secret, sizeof(rk_secret));
		if (!err)
			err = aks_aes256_kw_unwrap(wrap_kek, wptr, wlen, plain);
		memzero_explicit(wrap_kek, sizeof(wrap_kek));
		if (err)
			return MACHO_AKS_ERR_DECODE;

		aks_der_put_tlv(&out_der, 0x04, plain, wlen - 8U);
		memzero_explicit(plain, sizeof(plain));
		if (out_der.overflow)
			return MACHO_AKS_IO_NO_SPACE;
		*io_out_len = out_der.len;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* 7. "ock" / "oskc" / "oskc2": aks_ref_key_compute_key (NIST P-256 ECDH) */
	if (!strcmp(op, "ock") || !strcmp(op, "oskc") || !strcmp(op, "oskc2")) {
		u8 priv[32], shared_x[32];
		struct aks_der_buf out_der = {
			.data = out_buf,
			.cap = *io_out_len,
		};

		if (!aks_der_dict_find(in_der, in_len, "pub", &pub_val) ||
		    pub_val.tag != 0x04)
			return MACHO_AKS_IO_BAD_ARGUMENT;

		ret = aks_unwrap_refkey_locked(bag, rk_val.tlv, rk_val.tlv_len,
					       acmh, acmh_len,
					       priv, NULL, NULL);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		err = aks_p256_shared_secret(priv, pub_val.val, pub_val.len,
					     shared_x);
		memzero_explicit(priv, sizeof(priv));
		if (err)
			return MACHO_AKS_IO_BAD_ARGUMENT;

		aks_der_put_tlv(&out_der, 0x04, shared_x, sizeof(shared_x));
		memzero_explicit(shared_x, sizeof(shared_x));
		if (out_der.overflow)
			return MACHO_AKS_IO_NO_SPACE;
		*io_out_len = out_der.len;
		return MACHO_AKS_IO_SUCCESS;
	}

	/* 8. "osgn" / "os" / "oa" / "oga": deterministic digest authentication/attestation */
	if (!strcmp(op, "osgn") || !strcmp(op, "os") ||
	    !strcmp(op, "oa") || !strcmp(op, "oga")) {
		u8 rk_secret[32], sig[SHA256_DIGEST_SIZE];
		const u8 *msg = NULL;
		size_t msg_len = 0;
		struct aks_der_buf out_der = {
			.data = out_buf,
			.cap = *io_out_len,
		};

		if (aks_der_dict_find(in_der, in_len, "d", &d_val) &&
		    d_val.tag == 0x04) {
			msg = d_val.val;
			msg_len = d_val.len;
		}
		ret = aks_unwrap_refkey_locked(bag, rk_val.tlv, rk_val.tlv_len,
					       acmh, acmh_len,
					       rk_secret, NULL, NULL);
		if (ret != MACHO_AKS_IO_SUCCESS)
			return ret;

		err = aks_hmac_sha256(rk_secret, 32, msg, msg_len, sig);
		memzero_explicit(rk_secret, sizeof(rk_secret));
		if (err)
			return MACHO_AKS_IO_ERROR;

		aks_der_put_tlv(&out_der, 0x04, sig, sizeof(sig));
		memzero_explicit(sig, sizeof(sig));
		if (out_der.overflow)
			return MACHO_AKS_IO_NO_SPACE;
		*io_out_len = out_der.len;
		return MACHO_AKS_IO_SUCCESS;
	}

	return MACHO_AKS_IO_UNSUPPORTED;
}

/* ==========================================================================
 * Section 7: Extended Device State (0x23), Configuration (0x1f), & FileVault
 * ========================================================================== */

static u32 aks_encode_extended_state_locked(struct aks_keybag *bag,
					    void *out, size_t *io_size)
{
	u8 items_mem[384];
	struct aks_der_buf items = {
		.data = items_mem,
		.cap = sizeof(items_mem),
	};
	u32 state_bits = 0;

	if (bag->locked)
		state_bits |= AKS_LOCK_STATE_LOCKED;
	if (!bag->has_passcode)
		state_bits |= 0x08U; /* keybag_state_no_pin (0x02 is locking!) */
	if (bag->first_unlocked)
		state_bits |= 0x04U; /* keybag_state_been_unlocked */

	aks_der_put_kv_u64(&items, "bh", (u32)bag->handle);
	aks_der_put_kv_u64(&items, "cxw", 0);
	aks_der_put_kv_u64(&items, "lt", 0);
	aks_der_put_kv_u64(&items, "mua", 10);
	aks_der_put_kv_u64(&items, "sas", 0);
	aks_der_put_kv_u64(&items, "sb", 0);
	aks_der_put_kv_u64(&items, "sfa", bag->failed_attempts);
	aks_der_put_kv_u64(&items, "sgpe", 0);
	aks_der_put_kv_u64(&items, "sgs", bag->generation);
	aks_der_put_kv_u64(&items, "sls", bag->locked ? AKS_LOCK_STATE_LOCKED : 0);
	aks_der_put_kv_u64(&items, "sms", 0);
	aks_der_put_kv_u64(&items, "srcd", 0);
	aks_der_put_kv_u64(&items, "ss", state_bits);
	aks_der_put_kv_octets(&items, "uuuid", bag->user_uuid, 16);

	if (aks_der_wrap_set(&items, out, io_size))
		return MACHO_AKS_IO_NO_SPACE;
	return MACHO_AKS_IO_SUCCESS;
}

static u32 aks_encode_configuration_locked(struct aks_keybag *bag,
					   void *out, size_t *io_size)
{
	u8 items_mem[384];
	struct aks_der_buf items = {
		.data = items_mem,
		.cap = sizeof(items_mem),
	};

	aks_der_put_kv_u64(&items, "bd", 0);
	aks_der_put_kv_u64(&items, "cf", 0);
	aks_der_put_kv_u64(&items, "cpg", bag->generation);
	aks_der_put_kv_u64(&items, "epp", 0);
	aks_der_put_kv_u64(&items, "etp", 0);
	aks_der_put_kv_u64(&items, "gp", 0);
	aks_der_put_kv_octets(&items, "guuid", bag->group_uuid, 16);
	aks_der_put_kv_u64(&items, "mbe", 0);
	aks_der_put_kv_u64(&items, "ms", 0);
	aks_der_put_kv_u64(&items, "mua", 10);
	aks_der_put_kv_u64(&items, "rf", 0);
	aks_der_put_kv_u64(&items, "ri", AKS_PBKDF2_DEFAULT_ITER);
	aks_der_put_kv_u64(&items, "rti", AKS_PBKDF2_DEFAULT_ITER);
	aks_der_put_kv_octets(&items, "uuuid", bag->user_uuid, 16);

	if (aks_der_wrap_set(&items, out, io_size))
		return MACHO_AKS_IO_NO_SPACE;
	return MACHO_AKS_IO_SUCCESS;
}

static u32 aks_encode_primary_identity_locked(void *out, size_t *io_size)
{
	u8 items_mem[256];
	struct aks_der_buf items = {
		.data = items_mem,
		.cap = sizeof(items_mem),
	};

	(void)aks_ensure_system_bag_locked();
	if (!aks_primary_identity_set)
		return MACHO_AKS_IO_NOT_FOUND;

	aks_der_put_kv_octets(&items, "guid", aks_primary_group_uuid, 16);
	aks_der_put_kv_octets(&items, "kid", aks_primary_keybag_uuid, 16);
	aks_der_put_kv_octets(&items, "uuid", aks_primary_user_uuid, 16);

	if (aks_der_wrap_set(&items, out, io_size))
		return MACHO_AKS_IO_NO_SPACE;
	return MACHO_AKS_IO_SUCCESS;
}

/* ==========================================================================
 * Section 8: AppleKeyStore IORegistry & UserClient Method Dispatch
 * ========================================================================== */

int macho_aks_iokit_register_service(u64 parent_entry_id, u32 backend_kind)
{
	static const struct macho_io_string_property props[] = {
		{ "IOClass", "AppleKeyStore" },
		{ "IOProviderClass", "IOResources" },
		{ "IOMatchCategory", "AppleKeyStore" },
		{ "IOUserClientClass", "AppleKeyStoreUserClient" },
		{ "IOResourceMatch", "IOBSD" },
	};
	struct macho_io_service_description desc = {
		.entry_id = MACHO_IO_AKS_ENTRY_ID,
		.parent_id = parent_entry_id ?: MACHO_IO_AKS_DEFAULT_PARENT_ID,
		.backend_kind = backend_kind,
		.name = "AppleKeyStore",
		.classes = aks_io_service_class_chain,
		.class_count = ARRAY_SIZE(aks_io_service_class_chain),
	};
	struct macho_io_service *svc;
	int err;

	guard(mutex)(&aks_iokit_lock);
	if (aks_iokit_service)
		return 0;

	svc = macho_io_service_create_with_strings(&desc, props,
						   ARRAY_SIZE(props));
	if (IS_ERR(svc))
		return PTR_ERR(svc);

	err = macho_io_service_register(svc);
	if (err) {
		macho_io_service_terminate(svc);
		macho_io_service_put(svc);
		return err;
	}
	WRITE_ONCE(aks_iokit_service, svc);
	return 0;
}

struct macho_io_service *macho_aks_iokit_get_service(void)
{
	struct macho_io_service *svc;

	guard(mutex)(&aks_iokit_lock);
	svc = aks_iokit_service;
	return svc ? macho_io_service_get(svc) : NULL;
}

const char * const *macho_aks_iokit_service_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(aks_io_service_class_chain);
	return aks_io_service_class_chain;
}

const char * const *macho_aks_iokit_uc_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(aks_io_uc_class_chain);
	return aks_io_uc_class_chain;
}

u32 macho_aks_iokit_open(u32 connect_type,
			 struct macho_aks_user_client **uc_out)
{
	struct macho_aks_user_client *uc;

	if (!uc_out)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	*uc_out = NULL;

	if (macho_sandbox_check_iokit_open_service(
		    aks_io_service_class_chain,
		    ARRAY_SIZE(aks_io_service_class_chain),
		    aks_io_conn_lineage,
		    ARRAY_SIZE(aks_io_conn_lineage),
		    connect_type) ||
	    macho_sandbox_check_iokit_open_uc(
		    aks_io_uc_class_chain,
		    ARRAY_SIZE(aks_io_uc_class_chain),
		    aks_io_conn_lineage,
		    ARRAY_SIZE(aks_io_conn_lineage)))
		return MACHO_AKS_IO_NOT_PERMITTED;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL_ACCOUNT);
	if (!uc)
		return MACHO_AKS_IO_NO_MEMORY;
	INIT_LIST_HEAD(&uc->node);
	mutex_init(&uc->notify_lock);
	uc->service = macho_aks_iokit_get_service();
	if (uc->service) {
		char comm[TASK_COMM_LEN];
		char creator[64];

		get_task_comm(comm, current->group_leader);
		snprintf(creator, sizeof(creator), "pid %d, %s",
			 task_tgid_vnr(current), comm);
		{
			const struct macho_io_string_property props[] = {
				{ "IOClass", "AppleKeyStoreUserClient" },
				{ "IOUserClientCreator", creator },
			};
			struct macho_io_service_description udesc = {
				.entry_id = (u64)atomic64_inc_return(&aks_next_uc_id),
				.parent_id = MACHO_IO_AKS_ENTRY_ID,
				.name = "AppleKeyStoreUserClient",
				.classes = aks_io_uc_class_chain,
				.class_count = ARRAY_SIZE(aks_io_uc_class_chain),
			};
			struct macho_io_service *uc_svc =
				macho_io_service_create_with_strings(&udesc, props,
								     ARRAY_SIZE(props));

			if (!IS_ERR(uc_svc))
				uc->uc_svc = uc_svc;
		}
	}

	scoped_guard(mutex, &aks_uc_list_lock)
		list_add_tail(&uc->node, &aks_uc_list);

	*uc_out = uc;
	return MACHO_AKS_IO_SUCCESS;
}

void macho_aks_iokit_set_notification_port(struct macho_aks_user_client *uc,
					   u32 notify_type,
					   struct macho_endpoint *wake,
					   u64 reference)
{
	struct macho_endpoint *old = NULL;

	if (!uc || READ_ONCE(uc->closed)) {
		macho_send_drop(wake);
		return;
	}
	scoped_guard(mutex, &uc->notify_lock) {
		old = uc->wake;
		uc->wake = wake;
		uc->wake_ref = reference;
		uc->wake_type = notify_type;
	}
	macho_send_drop(old);
}

u32 macho_aks_iokit_close(struct macho_aks_user_client *uc)
{
	struct macho_endpoint *old_wake = NULL;

	if (!uc)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (xchg(&uc->closed, true))
		return MACHO_AKS_IO_NOT_OPEN;
	scoped_guard(mutex, &uc->notify_lock) {
		old_wake = uc->wake;
		uc->wake = NULL;
	}
	macho_send_drop(old_wake);
	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	return MACHO_AKS_IO_SUCCESS;
}

void macho_aks_iokit_release(void *kobject)
{
	struct macho_aks_user_client *uc = kobject;

	if (!uc)
		return;
	scoped_guard(mutex, &aks_uc_list_lock) {
		if (!list_empty(&uc->node))
			list_del_init(&uc->node);
	}
	(void)macho_aks_iokit_close(uc);
	if (uc->uc_svc)
		macho_io_service_put(uc->uc_svc);
	if (uc->service)
		macho_io_service_put(uc->service);
	kfree(uc);
}

struct macho_io_service *
macho_aks_iokit_uc_service(struct macho_aks_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->service)
		return NULL;
	return macho_io_service_get(uc->service);
}

struct macho_io_service *
macho_aks_iokit_uc_entry(struct macho_aks_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->uc_svc)
		return NULL;
	return macho_io_service_get(uc->uc_svc);
}

u32 macho_aks_iokit_call_method(struct macho_aks_user_client *uc,
				u32 selector,
				const u64 *scalar_in, u32 scalar_in_count,
				const void *struct_in, size_t struct_in_size,
				u64 *scalar_out, u32 *scalar_out_count,
				void *struct_out, size_t *struct_out_size)
{
	u32 max_sc_out = scalar_out_count ? *scalar_out_count : 0;
	size_t max_st_out = struct_out_size ? *struct_out_size : 0;
	bool notify_change = false;
	u32 notify_state = 0;
	u32 ret = MACHO_AKS_IO_SUCCESS;

	if (!uc || READ_ONCE(uc->closed))
		return MACHO_AKS_IO_NOT_OPEN;

	if (scalar_out_count)
		*scalar_out_count = 0;
	if (struct_out_size)
		*struct_out_size = 0;

	/* Selector 0: kAppleKeyStoreUserClientOpen /Selector 1: Close */
	if (selector == 0 || selector == 1)
		return MACHO_AKS_IO_SUCCESS;

	scoped_guard(mutex, &aks_state_lock) {
		(void)aks_ensure_system_bag_locked();

		switch (selector) {
		case 2: { /* create_bag / prederived_change_secret */
			u8 secret[AKS_MAX_SECRET_LEN];
			size_t secret_len = 0;
			u32 bag_type = scalar_in_count >= 1 ? (u32)scalar_in[0] : 0;
			s32 uid = scalar_in_count >= 2 ? (s32)scalar_in[1] : -1;
			u64 sec_ptr = scalar_in_count >= 3 ? scalar_in[2] : 0;
			s64 sec_len = scalar_in_count >= 4 ? (s64)scalar_in[3] : 0;
			bool is_acm = scalar_in_count >= 7 && scalar_in[6] != 0;
			struct aks_keybag *bag;
			s32 h;

			if (max_sc_out < 1)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			if (aks_resolve_secret_locked(sec_ptr, sec_len,
						      struct_in, struct_in_size,
						      is_acm, secret, &secret_len)) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_BAD_ARGUMENT;
			}
			bag = aks_alloc_bag_slot_locked(&h);
			if (!bag) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_NO_MEMORY;
			}
			if (aks_init_new_bag_locked(bag, h, bag_type, uid,
						    secret, secret_len, false)) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_ERROR;
			}
			memzero_explicit(secret, sizeof(secret));
			if (bag_type == 2 && !aks_backup_bag_handle)
				aks_backup_bag_handle = h;
			scalar_out[0] = (u64)(u32)h;
			*scalar_out_count = 1;
			break;
		}

		case 3: { /* save_bag -> big-endian 4CC TLV .kb blob */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t written = max_st_out;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_out || !max_st_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_save_bag_tlv_locked(bag, struct_out, &written);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = written;
			break;
		}

		case 4: { /* unload_bag */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : 0;
			struct aks_keybag *bag;

			if (h <= 0)
				break;
			bag = aks_find_bag_locked(h);
			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (h == aks_system_bag_handle)
				aks_system_bag_handle = 0;
			if (h == aks_backup_bag_handle)
				aks_backup_bag_handle = 0;
			memzero_explicit(bag, sizeof(*bag));
			break;
		}

		case 5: { /* set_system */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			s32 uid_or_type = scalar_in_count >= 2 ? (s32)scalar_in[1] : 0;
			u64 sec_ptr = scalar_in_count >= 3 ? scalar_in[2] : 0;
			s64 sec_len = scalar_in_count >= 4 ? (s64)scalar_in[3] : 0;
			bool is_acm = scalar_in_count >= 5 && scalar_in[4] != 0;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (sec_ptr && sec_len > 0) {
				u8 secret[AKS_MAX_SECRET_LEN];
				size_t secret_len = 0;

				if (aks_resolve_secret_locked(sec_ptr, sec_len,
							      NULL, 0, is_acm,
							      secret, &secret_len)) {
					memzero_explicit(secret, sizeof(secret));
					return MACHO_AKS_IO_BAD_ARGUMENT;
				}
				if (bag->has_passcode) {
					ret = aks_unlock_bag_locked(bag, secret,
								    secret_len);
					if (ret == MACHO_AKS_IO_SUCCESS)
						aks_record_verified_secret_locked(
							secret, secret_len);
				}
				memzero_explicit(secret, sizeof(secret));
				if (ret != MACHO_AKS_IO_SUCCESS)
					return ret;
			}
			aks_system_bag_handle = bag->handle;
			if (uid_or_type >= 0)
				bag->uid = uid_or_type;
			memcpy(aks_primary_keybag_uuid, bag->uuid, 16);
			aks_primary_identity_set = true;
			break;
		}

		case 6: { /* load_bag <- big-endian 4CC TLV .kb blob */
			s32 h = 0;

			if (max_sc_out < 1 || !struct_in || !struct_in_size)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_load_bag_tlv_locked(struct_in, struct_in_size, &h);
			if (ret == MACHO_AKS_IO_SUCCESS) {
				scalar_out[0] = (u64)(u32)h;
				*scalar_out_count = 1;
			}
			break;
		}

		case 7: { /* get_lock_state */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			u32 state;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (max_sc_out < 1)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			state = aks_bag_lock_state_bits(bag);
			scalar_out[0] = state;
			*scalar_out_count = 1;
			break;
		}

		case 8:
		case 0x20:
		case 0x8d: { /* lock_device / lock_cx */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h ?: -1);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			aks_lock_bag_locked(bag);
			notify_change = true;
			notify_state = bag->locked ? AKS_LOCK_STATE_LOCKED : 0;
			break;
		}

		case 9: { /* unlock_device / unlock_device_with_acm */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			u64 sec_ptr = scalar_in_count >= 2 ? scalar_in[1] : 0;
			s64 sec_len = scalar_in_count >= 3 ? (s64)scalar_in[2] : 0;
			bool is_acm = scalar_in_count >= 4 && (scalar_in[3] & 1U);
			struct aks_keybag *bag = aks_find_bag_locked(h ?: -1);
			u8 secret[AKS_MAX_SECRET_LEN];
			size_t secret_len = 0;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (aks_resolve_secret_locked(sec_ptr, sec_len,
						      struct_in, struct_in_size,
						      is_acm, secret, &secret_len)) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_BAD_ARGUMENT;
			}
			ret = aks_unlock_bag_locked(bag, secret, secret_len);
			if (ret == MACHO_AKS_IO_SUCCESS) {
				aks_record_verified_secret_locked(secret,
								  secret_len);
				notify_change = true;
				notify_state = AKS_LOCK_STATE_UNLOCKED;
			}
			memzero_explicit(secret, sizeof(secret));
			break;
		}

		case 10: { /* wrap_key */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			u32 cls = scalar_in_count >= 2 ? (u32)scalar_in[1] : AKS_KEY_CLASS_D;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t out_len = max_st_out;
			u32 actual_cls = cls;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_in || !struct_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_wrap_key_locked(bag, cls,
						  struct_in, struct_in_size,
						  struct_out, &out_len, &actual_cls);
			if (ret == MACHO_AKS_IO_SUCCESS) {
				*struct_out_size = out_len;
				if (max_sc_out >= 1) {
					scalar_out[0] = actual_cls;
					*scalar_out_count = 1;
				}
			}
			break;
		}

		case 11: { /* unwrap_key */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			u32 cls = scalar_in_count >= 2 ? (u32)scalar_in[1] : AKS_KEY_CLASS_D;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t out_len = max_st_out;
			u32 actual_cls = cls;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_in || !struct_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_unwrap_key_locked(bag, cls,
						    struct_in, struct_in_size,
						    struct_out, &out_len, &actual_cls);
			if (ret == MACHO_AKS_IO_SUCCESS) {
				*struct_out_size = out_len;
				if (max_sc_out >= 1) {
					scalar_out[0] = actual_cls;
					*scalar_out_count = 1;
				}
			}
			break;
		}

		case 12: { /* unlock_bag / test_stashed_kek */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			u64 sec_ptr = scalar_in_count >= 2 ? scalar_in[1] : 0;
			s64 sec_len = scalar_in_count >= 3 ? (s64)scalar_in[2] : 0;
			bool is_acm = scalar_in_count >= 4 && (scalar_in[3] & 1U);
			struct aks_keybag *bag = aks_find_bag_locked(h);
			u8 secret[AKS_MAX_SECRET_LEN];
			size_t secret_len = 0;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (aks_resolve_secret_locked(sec_ptr, sec_len,
						      struct_in, struct_in_size,
						      is_acm, secret, &secret_len)) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_BAD_ARGUMENT;
			}
			ret = aks_unlock_bag_locked(bag, secret, secret_len);
			if (ret == MACHO_AKS_IO_SUCCESS) {
				aks_record_verified_secret_locked(secret,
								  secret_len);
				notify_change = true;
				notify_state = AKS_LOCK_STATE_UNLOCKED;
			}
			memzero_explicit(secret, sizeof(secret));
			break;
		}

		case 13: { /* lock_bag */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			aks_lock_bag_locked(bag);
			notify_change = true;
			notify_state = bag->locked ? AKS_LOCK_STATE_LOCKED : 0;
			break;
		}

		case 14:
		case 0x41: { /* get_system */
			s32 uid_or_h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag =
				aks_find_bag_locked(uid_or_h > 0 ? -uid_or_h : uid_or_h);

			if (!bag)
				bag = aks_ensure_system_bag_locked();
			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (max_sc_out >= 1) {
				scalar_out[0] = (u64)(u32)bag->handle;
				*scalar_out_count = 1;
			}
			break;
		}

		case 15: { /* change_secret (12 scalars) or akstest_new_key (2 scalars) */
			if (scalar_in_count == 2 && max_st_out >= 32) {
				get_random_bytes(struct_out, 32);
				*struct_out_size = 32;
				break;
			}
			if (scalar_in_count >= 7) {
				s32 h = (s32)scalar_in[0];
				bool is_acm = scalar_in[2] != 0 ||
					      (scalar_in_count >= 12 &&
					       (scalar_in[11] & 1U));
				u64 old_ptr = scalar_in[3];
				s64 old_len = (s64)scalar_in[4];
				u64 new_ptr = scalar_in[5];
				s64 new_len = (s64)scalar_in[6];
				struct aks_keybag *bag = aks_find_bag_locked(h);
				u8 old_sec[AKS_MAX_SECRET_LEN];
				u8 new_sec[AKS_MAX_SECRET_LEN];
				size_t old_slen = 0, new_slen = 0;

				if (!bag)
					return MACHO_AKS_IO_NOT_FOUND;
				if (aks_resolve_secret_locked(old_ptr, old_len,
							      NULL, 0, is_acm,
							      old_sec, &old_slen) ||
				    aks_resolve_secret_locked(new_ptr, new_len,
							      NULL, 0, is_acm,
							      new_sec, &new_slen)) {
					memzero_explicit(old_sec, sizeof(old_sec));
					memzero_explicit(new_sec, sizeof(new_sec));
					return MACHO_AKS_IO_BAD_ARGUMENT;
				}
				ret = aks_change_bag_secret_locked(bag,
								   old_sec, old_slen,
								   new_sec, new_slen);
				memzero_explicit(old_sec, sizeof(old_sec));
				memzero_explicit(new_sec, sizeof(new_sec));
				if (ret == MACHO_AKS_IO_SUCCESS && max_sc_out >= 1) {
					scalar_out[0] = bag->generation;
					*scalar_out_count = 1;
				}
			}
			break;
		}

		case 16:
		case 0x36:
		case 0x56:
		case 0x5d: { /* kext_set_options / kext_get_options */
			if (selector == 0x56) {
				if (scalar_in_count >= 2 && scalar_in[0] == 1)
					aks_kext_options = scalar_in[1];
				if (max_sc_out >= 1) {
					scalar_out[0] = aks_kext_options;
					*scalar_out_count = 1;
				}
			} else if (struct_out && max_st_out >= 4) {
				u8 items_mem[64];
				struct aks_der_buf items = {
					.data = items_mem,
					.cap = sizeof(items_mem),
				};
				size_t sz = max_st_out;

				aks_der_put_kv_u64(&items, "cf", aks_kext_options);
				if (!aks_der_wrap_set(&items, struct_out, &sz))
					*struct_out_size = sz;
			}
			break;
		}

		case 0x11:
		case 0x12:
		case 0x13:
		case 0x14:
		case 0x15:
		case 0x16:
		case 0x17: { /* get_bag_uuid & backup key drain helpers */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (struct_out && max_st_out >= 16) {
				memcpy(struct_out, bag->uuid, 16);
				*struct_out_size = 16;
			}
			if (max_sc_out >= 1) {
				scalar_out[0] = 0;
				*scalar_out_count = 1;
			}
			break;
		}

		case 0x18:
		case 0x71: { /* rewrap_key_for_backup / backup_rewrap_key */
			s32 src_h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			s32 dst_h = scalar_in_count >= 2 ? (s32)scalar_in[1] :
				    (aks_backup_bag_handle ?: -1);
			u32 cls = scalar_in_count >= 3 ? (u32)scalar_in[2] : AKS_KEY_CLASS_A;
			struct aks_keybag *src_bag = aks_find_bag_locked(src_h);
			struct aks_keybag *dst_bag = aks_find_bag_locked(dst_h);
			u8 raw_key[256];
			size_t raw_len = sizeof(raw_key);
			size_t out_len = max_st_out;

			if (!src_bag || !dst_bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_in || !struct_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_unwrap_key_locked(src_bag, cls,
						    struct_in, struct_in_size,
						    raw_key, &raw_len, NULL);
			if (ret == MACHO_AKS_IO_SUCCESS)
				ret = aks_wrap_key_locked(dst_bag, cls,
							  raw_key, raw_len,
							  struct_out, &out_len, NULL);
			memzero_explicit(raw_key, sizeof(raw_key));
			if (ret == MACHO_AKS_IO_SUCCESS) {
				*struct_out_size = out_len;
				if (max_sc_out >= 1) {
					scalar_out[0] = cls;
					*scalar_out_count = 1;
				}
			}
			break;
		}

		case 0x1a:
		case 0x1b:
		case 0x64:
		case 0x65:
		case 0x69:
		case 0x91:
			/* assert_hold / drop / promote / consume / change_secret_epilogue / heartbeat */
			break;

		case 0x1e:
		case 0x26:
			/* set_prederived_configuration / auth_token_create */
			if (struct_out && max_st_out >= 32) {
				u8 root_key[AKS_SYM_KEY_LEN];

				if (!aks_device_root_key(root_key)) {
					(void)aks_hmac_sha256(root_key, 32,
							      struct_in, struct_in_size,
							      struct_out);
					*struct_out_size = 32;
				}
				memzero_explicit(root_key, sizeof(root_key));
			}
			break;

		case 0x1f: { /* get_configuration (DER dictionary) */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t sz = max_st_out;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_out || !max_st_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_encode_configuration_locked(bag, struct_out, &sz);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = sz;
			break;
		}

		case 0x21: { /* aks_stash_create_for_bag_and_kek */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			u64 sec_ptr = scalar_in_count >= 2 ? scalar_in[1] : 0;
			s64 sec_len = scalar_in_count >= 3 ? (s64)scalar_in[2] : 0;
			bool is_acm = scalar_in_count >= 7 && scalar_in[6] != 0;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			u8 secret[AKS_MAX_SECRET_LEN], pass_kek[32], root_key[32];
			size_t secret_len = 0;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (aks_resolve_secret_locked(sec_ptr, sec_len,
						      struct_in, struct_in_size,
						      is_acm, secret, &secret_len)) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_BAD_ARGUMENT;
			}
			if (bag->has_passcode) {
				ret = aks_unlock_bag_locked(bag, secret, secret_len);
				if (ret != MACHO_AKS_IO_SUCCESS) {
					memzero_explicit(secret, sizeof(secret));
					return ret;
				}
				aks_record_verified_secret_locked(secret,
								  secret_len);
				(void)aks_pbkdf2_sha256(secret, secret_len,
							bag->salt, sizeof(bag->salt),
							bag->iter, pass_kek);
			} else {
				memset(pass_kek, 0, sizeof(pass_kek));
			}
			memzero_explicit(secret, sizeof(secret));

			if (!aks_device_root_key(root_key)) {
				get_random_bytes(aks_stash_iv, sizeof(aks_stash_iv));
				if (!aks_aes256_gcm_crypt(true, root_key, aks_stash_iv,
							  bag->uuid, 16,
							  pass_kek, 32,
							  aks_stash_ct, aks_stash_tag)) {
					aks_stash_bag_handle = bag->handle;
					aks_stash_valid = true;
				}
			}
			memzero_explicit(root_key, sizeof(root_key));
			memzero_explicit(pass_kek, sizeof(pass_kek));
			if (struct_out && max_st_out >= 60) {
				u8 *o = struct_out;

				memcpy(o, aks_stash_iv, 12);
				memcpy(o + 12, aks_stash_ct, 32);
				memcpy(o + 44, aks_stash_tag, 16);
				*struct_out_size = 60;
			}
			break;
		}

		case 0x22: { /* aks_stash_load */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] :
				(aks_stash_bag_handle ?: -1);
			struct aks_keybag *bag = aks_find_bag_locked(h);
			u8 root_key[32], pass_kek[32];

			if (!bag || !aks_stash_valid)
				return MACHO_AKS_IO_NOT_FOUND;
			if (aks_device_root_key(root_key) ||
			    aks_aes256_gcm_crypt(false, root_key, aks_stash_iv,
						 bag->uuid, 16,
						 aks_stash_ct, 32,
						 pass_kek, aks_stash_tag)) {
				memzero_explicit(root_key, sizeof(root_key));
				return MACHO_AKS_IO_NOT_PERMITTED;
			}
			memzero_explicit(root_key, sizeof(root_key));
			ret = aks_unlock_bag_with_kek_locked(bag, pass_kek);
			memzero_explicit(pass_kek, sizeof(pass_kek));
			if (ret == MACHO_AKS_IO_SUCCESS) {
				notify_change = true;
				notify_state = AKS_LOCK_STATE_UNLOCKED;
			}
			break;
		}

		case 0x24:
		case 0x33:
		case 0x35:
		case 0x42:
		case 0x5f:
		case 0xa0:
			/* stash commit / enable / persist / stage */
			break;

		case 0x25: /* stash_destroy */
			aks_stash_valid = false;
			memzero_explicit(aks_stash_ct, sizeof(aks_stash_ct));
			memzero_explicit(aks_stash_tag, sizeof(aks_stash_tag));
			break;

		case 0x23:
		case 0x8b:
		case 0x8e: { /* get_extended_device_state / internal_state / memento_state */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t sz = max_st_out;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_out || !max_st_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_encode_extended_state_locked(bag, struct_out, &sz);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = sz;
			break;
		}

		case 0x28: { /* aks_generation */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (max_sc_out >= 1) {
				scalar_out[0] = bag->generation;
				*scalar_out_count = 1;
			}
			break;
		}

		case 0x29:
		case 0x2a: { /* aks_fdr_hmac_data */
			u8 root_key[AKS_SYM_KEY_LEN], mac[SHA256_DIGEST_SIZE];

			if (!struct_out || max_st_out < SHA256_DIGEST_SIZE)
				return MACHO_AKS_IO_NO_SPACE;
			if (aks_device_root_key(root_key) ||
			    aks_hmac_sha256(root_key, 32,
					    struct_in, struct_in_size, mac)) {
				memzero_explicit(root_key, sizeof(root_key));
				return MACHO_AKS_IO_ERROR;
			}
			memzero_explicit(root_key, sizeof(root_key));
			memcpy(struct_out, mac, SHA256_DIGEST_SIZE);
			memzero_explicit(mac, sizeof(mac));
			*struct_out_size = SHA256_DIGEST_SIZE;
			break;
		}

		case 0x2b: { /* __aks_operation (aks_ref_key_* DER) */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			size_t sz = max_st_out;

			ret = aks_handle_operation_locked(h, struct_in,
							  struct_in_size,
							  struct_out, &sz);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = sz;
			break;
		}

		case 0x37:
		case 0x57:
			/* unload_session_bags / invalidate_bag */
			break;

		case 0x43: { /* create_sync_bag_with_acm */
			struct aks_keybag *bag;
			s32 h;

			if (max_sc_out < 1)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			bag = aks_alloc_bag_slot_locked(&h);
			if (!bag)
				return MACHO_AKS_IO_NO_MEMORY;
			if (aks_init_new_bag_locked(bag, h, 3, -1, NULL, 0, false))
				return MACHO_AKS_IO_ERROR;
			scalar_out[0] = (u64)(u32)h;
			*scalar_out_count = 1;
			break;
		}

		case 0x44: { /* aks_copy_volume_cookie_persona */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!struct_out || max_st_out < 16)
				return MACHO_AKS_IO_NO_SPACE;
			memcpy(struct_out, bag->uuid, 16);
			*struct_out_size = 16;
			break;
		}

		case 0x6d:
		case 0x6e:
		case 0x6f:
		case 0x70: { /* volume keybag mapping & backup_copy_current_bag_uuid */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				bag = aks_ensure_system_bag_locked();
			if (bag && struct_out && max_st_out >= 16) {
				memcpy(struct_out, bag->uuid, 16);
				*struct_out_size = 16;
			}
			break;
		}

		/*
		 * FileVault / SecureToken VEK & KEK operations (0x4a..0x55, 0x63)
		 * matching 25G342 AppleKeyStore.framework DER SEQUENCE wire ABI
		 * and real PBKDF2-HMAC-SHA256 + RFC 3394 AES-256-KW wrapping.
		 */
		case 0x4c: { /* _aks_fv_new_kek / _aks_fv_new_verifier */
			struct aks_fv_wrapped_blob fvb = {};
			struct aks_der_val items[4] = {}, acm_v;
			u8 raw_key[AKS_SYM_KEY_LEN], secret[AKS_MAX_SECRET_LEN];
			const u8 *in_ptr = NULL, *uuid16 = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0, secret_len = 0, out_sz = 0;
			int err;

			err = aks_fv_read_input(struct_in, struct_in_size,
						scalar_in, scalar_in_count, 1,
						&in_ptr, &in_len, &u_copy);
			if (err)
				return err == -ENOMEM ? MACHO_AKS_IO_NO_MEMORY :
							MACHO_AKS_IO_BAD_ARGUMENT;

			if (in_ptr && aks_fv_parse_seq(in_ptr, in_len, items,
						       ARRAY_SIZE(items), &cnt)) {
				if (cnt >= 2 && items[1].tag == 0x04 && items[1].len > 0)
					(void)aks_resolve_secret_locked(0, 0,
									items[1].val,
									items[1].len,
									false, secret,
									&secret_len);
				if (cnt >= 3 && items[2].tag == 0x04 && items[2].len == 16)
					uuid16 = items[2].val;
			} else if (in_ptr &&
				   aks_der_dict_find(in_ptr, in_len, "acmh", &acm_v) &&
				   acm_v.tag == 0x04) {
				(void)aks_resolve_secret_locked(0, 0,
								acm_v.val, acm_v.len,
								true, secret, &secret_len);
			}

			get_random_bytes(raw_key, sizeof(raw_key));
			ret = aks_fv_wrap_blob(&fvb, raw_key, 0,
					       secret, secret_len, NULL,
					       NULL, uuid16);
			kfree(u_copy);
			memzero_explicit(secret, sizeof(secret));
			memzero_explicit(raw_key, sizeof(raw_key));
			if (ret != MACHO_AKS_IO_SUCCESS)
				return ret;

			if (struct_out && max_st_out > 0) {
				if (aks_fv_encode_seq_blob(struct_out, max_st_out,
							   &out_sz, &fvb, sizeof(fvb)))
					return MACHO_AKS_IO_NO_SPACE;
				*struct_out_size = out_sz;
			}
			break;
		}

		case 0x4a:
		case 0x63: { /* _aks_fv_new_vek / new_access_token / new_sibling_vek */
			struct aks_fv_wrapped_blob fvb = {}, in_blob = {};
			struct aks_der_val items[5] = {}, acm_v;
			u8 raw_key[AKS_SYM_KEY_LEN], v_raw[AKS_SYM_KEY_LEN];
			u8 secret[AKS_MAX_SECRET_LEN];
			const u8 *in_ptr = NULL, *uuid16 = NULL, *kid16 = NULL;
			const u8 *v_key_ptr = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0, secret_len = 0, out_sz = 0;
			u64 param_flags = 0;
			u32 extra_flags = AKS_FV_BLOB_TYPE_TOKEN;
			bool have_raw = false;
			int err;

			err = aks_fv_read_input(struct_in, struct_in_size,
						scalar_in, scalar_in_count, 0,
						&in_ptr, &in_len, &u_copy);
			if (err)
				return err == -ENOMEM ? MACHO_AKS_IO_NO_MEMORY :
							MACHO_AKS_IO_BAD_ARGUMENT;

			if (in_ptr && aks_fv_parse_seq(in_ptr, in_len, items,
						       ARRAY_SIZE(items), &cnt)) {
				if (cnt >= 1 && items[0].tag == 0x04 && items[0].len >= 16)
					param_flags = get_unaligned_le64(items[0].val + 8);
				if (selector == 0x4a) {
					bool has_ver = false;

					if (param_flags & 0x80ULL)
						extra_flags |= AKS_FV_BLOB_UNBOUND;
					if (cnt >= 4 && items[3].tag == 0x04 &&
					    items[3].len == 16)
						uuid16 = items[3].val;

					if (cnt >= 3 && items[2].tag == 0x04 &&
					    aks_fv_parse_blob(items[2].val,
							      items[2].len,
							      &in_blob)) {
						has_ver = true;
						if (items[1].tag == 0x04 &&
						    items[1].len > 0)
							(void)aks_resolve_secret_locked(
								0, 0, items[1].val,
								items[1].len, false,
								secret, &secret_len);
					} else if (cnt >= 2 && items[1].tag == 0x04 &&
						   aks_fv_parse_blob(items[1].val,
								     items[1].len,
								     &in_blob)) {
						has_ver = true;
						if (cnt >= 3 && items[2].tag == 0x04 &&
						    items[2].len > 0)
							(void)aks_resolve_secret_locked(
								0, 0, items[2].val,
								items[2].len, false,
								secret, &secret_len);
					} else {
						if (cnt >= 2 && items[1].tag == 0x04 &&
						    items[1].len > 0)
							(void)aks_resolve_secret_locked(
								0, 0, items[1].val,
								items[1].len, false,
								secret, &secret_len);
						else if (cnt >= 3 && items[2].tag == 0x04 &&
							 items[2].len > 0)
							(void)aks_resolve_secret_locked(
								0, 0, items[2].val,
								items[2].len, false,
								secret, &secret_len);
					}

					if (has_ver) {
						ret = aks_fv_unwrap_blob(&in_blob,
									 secret,
									 secret_len,
									 NULL, v_raw);
						if (ret != MACHO_AKS_IO_SUCCESS) {
							kfree(u_copy);
							memzero_explicit(secret, sizeof(secret));
							return ret;
						}
						v_key_ptr = v_raw;
						if (!uuid16 &&
						    memchr_inv(in_blob.uuid, 0, 16))
							uuid16 = in_blob.uuid;
					}
				} else { /* 0x63: _aks_fv_new_sibling_vek */
					if (cnt >= 3 && items[2].tag == 0x04 &&
					    items[2].len == 16)
						uuid16 = items[2].val;
					if (cnt >= 2 && items[1].tag == 0x04 &&
					    aks_fv_parse_blob(items[1].val,
							      items[1].len,
							      &in_blob)) {
						if (aks_fv_unwrap_blob(&in_blob, NULL,
								       0, NULL,
								       raw_key) ==
						    MACHO_AKS_IO_SUCCESS)
							have_raw = true;
						if (memchr_inv(in_blob.kid, 0, 16))
							kid16 = in_blob.kid;
					}
				}
			} else if (in_ptr &&
				   aks_der_dict_find(in_ptr, in_len, "acmh", &acm_v) &&
				   acm_v.tag == 0x04) {
				(void)aks_resolve_secret_locked(0, 0,
								acm_v.val, acm_v.len,
								true, secret, &secret_len);
			}

			if (!have_raw)
				get_random_bytes(raw_key, sizeof(raw_key));
			ret = aks_fv_wrap_blob(&fvb, raw_key, extra_flags,
					       secret, secret_len, v_key_ptr,
					       kid16, uuid16);
			kfree(u_copy);
			memzero_explicit(secret, sizeof(secret));
			memzero_explicit(v_raw, sizeof(v_raw));
			if (ret != MACHO_AKS_IO_SUCCESS) {
				memzero_explicit(raw_key, sizeof(raw_key));
				return ret;
			}

			if (struct_out && max_st_out > 0) {
				if (aks_fv_encode_seq_blob_and_key(struct_out,
								   max_st_out,
								   &out_sz,
								   &fvb, raw_key,
								   1U)) {
					memzero_explicit(raw_key, sizeof(raw_key));
					return MACHO_AKS_IO_NO_SPACE;
				}
				*struct_out_size = out_sz;
			}
			memzero_explicit(raw_key, sizeof(raw_key));
			break;
		}

		case 0x4b: { /* _aks_fv_unwrap_vek_with_acm / _aks_fv_verify_user */
			struct aks_fv_wrapped_blob ver_fvb = {}, vek_fvb = {};
			struct aks_der_val items[6] = {}, blob_v, acm_v;
			u8 secret[AKS_MAX_SECRET_LEN];
			u8 v_raw[AKS_SYM_KEY_LEN], raw_key[AKS_SYM_KEY_LEN];
			const u8 *in_ptr = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0, secret_len = 0, out_sz = 0;
			bool has_ver = false, has_vek = false;
			int err;

			err = aks_fv_read_input(struct_in, struct_in_size,
						scalar_in, scalar_in_count, 0,
						&in_ptr, &in_len, &u_copy);
			if (err || !in_ptr || !in_len) {
				kfree(u_copy);
				return err == -ENOMEM ? MACHO_AKS_IO_NO_MEMORY :
							MACHO_AKS_IO_BAD_ARGUMENT;
			}

			if (aks_fv_parse_seq(in_ptr, in_len, items,
					     ARRAY_SIZE(items), &cnt)) {
				if (cnt >= 3 && items[1].tag == 0x04 &&
				    aks_fv_parse_blob(items[1].val, items[1].len,
						      &ver_fvb)) {
					has_ver = true;
					if (items[2].tag == 0x04 && items[2].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[2].val,
							items[2].len, false,
							secret, &secret_len);
				} else {
					if (cnt >= 2 && items[1].tag == 0x04 &&
					    items[1].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[1].val,
							items[1].len, false,
							secret, &secret_len);
					if (cnt >= 3 && items[2].tag == 0x04 &&
					    items[2].len > 0) {
						if (!aks_fv_parse_blob(items[2].val,
								       items[2].len,
								       &ver_fvb)) {
							kfree(u_copy);
							memzero_explicit(secret, sizeof(secret));
							return MACHO_AKS_ERR_DECODE;
						}
						has_ver = true;
					}
				}
				if (!secret_len && cnt >= 5 &&
				    items[4].tag == 0x04 && items[4].len > 0)
					(void)aks_resolve_secret_locked(
						0, 0, items[4].val, items[4].len,
						true, secret, &secret_len);
				if (cnt >= 4 && items[3].tag == 0x04 &&
				    items[3].len > 0) {
					if (!aks_fv_parse_blob(items[3].val,
							       items[3].len,
							       &vek_fvb)) {
						kfree(u_copy);
						memzero_explicit(secret, sizeof(secret));
						return MACHO_AKS_ERR_DECODE;
					}
					has_vek = true;
				}
			} else {
				if (!aks_fv_parse_blob(in_ptr, in_len, &vek_fvb) &&
				    !((aks_der_dict_find(in_ptr, in_len, "wk", &blob_v) ||
				       aks_der_dict_find(in_ptr, in_len, "d", &blob_v)) &&
				      aks_fv_parse_blob(blob_v.val, blob_v.len, &vek_fvb))) {
					kfree(u_copy);
					return MACHO_AKS_ERR_DECODE;
				}
				has_vek = true;
				if (aks_der_dict_find(in_ptr, in_len, "acmh", &acm_v) &&
				    acm_v.tag == 0x04)
					(void)aks_resolve_secret_locked(
						0, 0, acm_v.val, acm_v.len,
						true, secret, &secret_len);
			}
			kfree(u_copy);

			if (!has_ver && !has_vek) {
				memzero_explicit(secret, sizeof(secret));
				return MACHO_AKS_IO_BAD_ARGUMENT;
			}
			if (has_ver) {
				ret = aks_fv_unwrap_blob(&ver_fvb, secret,
							 secret_len, NULL, v_raw);
				if (ret != MACHO_AKS_IO_SUCCESS) {
					memzero_explicit(secret, sizeof(secret));
					memzero_explicit(v_raw, sizeof(v_raw));
					return ret;
				}
				memcpy(raw_key, v_raw, sizeof(raw_key));
			}
			if (has_vek) {
				ret = aks_fv_unwrap_blob(&vek_fvb, secret,
							 secret_len,
							 has_ver ? v_raw : NULL,
							 raw_key);
				if (ret != MACHO_AKS_IO_SUCCESS) {
					memzero_explicit(secret, sizeof(secret));
					memzero_explicit(v_raw, sizeof(v_raw));
					memzero_explicit(raw_key, sizeof(raw_key));
					return ret;
				}
			}
			memzero_explicit(secret, sizeof(secret));
			memzero_explicit(v_raw, sizeof(v_raw));

			if (struct_out && max_st_out > 0) {
				if (aks_fv_encode_seq_key(struct_out, max_st_out,
							  &out_sz, raw_key, 1U)) {
					memzero_explicit(raw_key, sizeof(raw_key));
					return MACHO_AKS_IO_NO_SPACE;
				}
				*struct_out_size = out_sz;
			}
			memzero_explicit(raw_key, sizeof(raw_key));
			break;
		}

		case 0x4d: { /* _aks_fv_rewrap_kek / _aks_fv_rewrap_verifier */
			struct aks_fv_wrapped_blob old_fvb = {}, new_fvb = {};
			struct aks_der_val items[6] = {};
			u8 old_sec[AKS_MAX_SECRET_LEN], new_sec[AKS_MAX_SECRET_LEN];
			u8 raw_key[AKS_SYM_KEY_LEN];
			const u8 *in_ptr = NULL, *new_uuid = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0, old_len = 0, new_len = 0, out_sz = 0;
			u32 preserved_flags;
			int err;

			err = aks_fv_read_input(struct_in, struct_in_size,
						scalar_in, scalar_in_count, 0,
						&in_ptr, &in_len, &u_copy);
			if (err || !in_ptr || !in_len) {
				kfree(u_copy);
				return err == -ENOMEM ? MACHO_AKS_IO_NO_MEMORY :
							MACHO_AKS_IO_BAD_ARGUMENT;
			}

			if (aks_fv_parse_seq(in_ptr, in_len, items,
					     ARRAY_SIZE(items), &cnt) && cnt >= 5) {
				if (items[1].tag == 0x04 && items[1].len > 0)
					(void)aks_resolve_secret_locked(
						0, 0, items[1].val, items[1].len,
						false, old_sec, &old_len);
				if (items[3].tag == 0x04 && items[3].len == 16)
					new_uuid = items[3].val;
				if (items[2].tag == 0x04 &&
				    aks_fv_parse_blob(items[2].val, items[2].len,
						      &old_fvb)) {
					if (items[4].tag == 0x04 && items[4].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[4].val,
							items[4].len, false,
							new_sec, &new_len);
				} else if (items[4].tag == 0x04 &&
					   aks_fv_parse_blob(items[4].val,
							     items[4].len,
							     &old_fvb)) {
					if (items[2].tag == 0x04 && items[2].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[2].val,
							items[2].len, false,
							new_sec, &new_len);
				} else {
					kfree(u_copy);
					memzero_explicit(old_sec, sizeof(old_sec));
					memzero_explicit(new_sec, sizeof(new_sec));
					return MACHO_AKS_ERR_DECODE;
				}
			} else if (!aks_fv_parse_blob(in_ptr, in_len, &old_fvb)) {
				kfree(u_copy);
				return MACHO_AKS_ERR_DECODE;
			}
			kfree(u_copy);

			ret = aks_fv_unwrap_blob(&old_fvb, old_sec, old_len,
						 NULL, raw_key);
			memzero_explicit(old_sec, sizeof(old_sec));
			if (ret != MACHO_AKS_IO_SUCCESS) {
				memzero_explicit(new_sec, sizeof(new_sec));
				memzero_explicit(raw_key, sizeof(raw_key));
				return ret;
			}

			preserved_flags = le32_to_cpu(old_fvb.flags) &
					  AKS_FV_BLOB_TYPE_TOKEN;
			ret = aks_fv_wrap_blob(&new_fvb, raw_key, preserved_flags,
					       new_sec, new_len, NULL,
					       memchr_inv(old_fvb.kid, 0, 16) ?
					       old_fvb.kid : NULL,
					       new_uuid ? new_uuid : old_fvb.uuid);
			memzero_explicit(new_sec, sizeof(new_sec));
			memzero_explicit(raw_key, sizeof(raw_key));
			if (ret != MACHO_AKS_IO_SUCCESS)
				return ret;

			if (struct_out && max_st_out > 0) {
				if (aks_fv_encode_seq_blob(struct_out, max_st_out,
							   &out_sz, &new_fvb,
							   sizeof(new_fvb)))
					return MACHO_AKS_IO_NO_SPACE;
				*struct_out_size = out_sz;
			}
			break;
		}

		case 0x4e: { /* _aks_fv_get_size */
			if (max_sc_out >= 1) {
				scalar_out[0] = sizeof(struct aks_fv_wrapped_blob);
				*scalar_out_count = 1;
			}
			break;
		}

		case 0x4f: { /* _aks_fv_import */
			struct aks_fv_wrapped_blob fvb = {};
			struct aks_der_val items[4] = {};
			u8 raw_key[AKS_SYM_KEY_LEN];
			const u8 *in_ptr = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0, out_sz = 0;
			int err;

			err = aks_fv_read_input(struct_in, struct_in_size,
						scalar_in, scalar_in_count, 0,
						&in_ptr, &in_len, &u_copy);
			if (err)
				return err == -ENOMEM ? MACHO_AKS_IO_NO_MEMORY :
							MACHO_AKS_IO_BAD_ARGUMENT;

			if (in_ptr && aks_fv_parse_seq(in_ptr, in_len, items,
						       ARRAY_SIZE(items), &cnt) &&
			    cnt >= 2 && items[1].tag == 0x04) {
				if (!aks_fv_parse_blob(items[1].val, items[1].len, &fvb)) {
					if (items[1].len == AKS_SYM_KEY_LEN)
						memcpy(raw_key, items[1].val,
						       AKS_SYM_KEY_LEN);
					else
						get_random_bytes(raw_key, sizeof(raw_key));
					ret = aks_fv_wrap_blob(&fvb, raw_key,
							       AKS_FV_BLOB_TYPE_TOKEN,
							       NULL, 0, NULL, NULL, NULL);
					memzero_explicit(raw_key, sizeof(raw_key));
				}
			} else if (!in_ptr || !aks_fv_parse_blob(in_ptr, in_len, &fvb)) {
				get_random_bytes(raw_key, sizeof(raw_key));
				ret = aks_fv_wrap_blob(&fvb, raw_key,
						       AKS_FV_BLOB_TYPE_TOKEN,
						       NULL, 0, NULL, NULL, NULL);
				memzero_explicit(raw_key, sizeof(raw_key));
			}
			kfree(u_copy);
			if (ret != MACHO_AKS_IO_SUCCESS)
				return ret;

			if (struct_out && max_st_out > 0) {
				if (aks_fv_encode_seq_blob(struct_out, max_st_out,
							   &out_sz, &fvb, sizeof(fvb)))
					return MACHO_AKS_IO_NO_SPACE;
				*struct_out_size = out_sz;
			}
			break;
		}

		case 0x54: { /* _aks_fv_set_protection */
			static const u8 empty_seq_octets[4] = {
				0x30, 0x02, 0x04, 0x00,
			};
			u64 fv_op = scalar_in_count >= 1 ? scalar_in[0] : 0;

			/*
			 * 0x11 (_aks_fv_owners_exist) & 0x1a (_aks_fv_sidp_status)
			 * query Apple Silicon SEP SIDP volume ownership. Returning
			 * 0xe00002e6 tells x86_64 userland ownership is unsupported.
			 */
			if (fv_op == 0x11 || fv_op == 0x1a)
				return MACHO_AKS_IO_BAD_MEDIA;

			if (fv_op == 0x03 || fv_op == 0x12) {
				struct aks_fv_wrapped_blob ver_fvb = {}, tok_fvb = {};
				struct aks_fv_wrapped_blob bound_fvb = {};
				struct aks_der_val items[5] = {};
				u8 secret[AKS_MAX_SECRET_LEN];
				u8 v_raw[AKS_SYM_KEY_LEN], tok_raw[AKS_SYM_KEY_LEN];
				const u8 *in_ptr = NULL;
				u8 *u_copy = NULL;
				size_t in_len = 0, cnt = 0, secret_len = 0, out_sz = 0;
				bool has_ver = false, has_tok = false;
				int err;

				err = aks_fv_read_input(struct_in, struct_in_size,
							scalar_in, scalar_in_count, 2,
							&in_ptr, &in_len, &u_copy);
				if (err || !in_ptr ||
				    !aks_fv_parse_seq(in_ptr, in_len, items,
						      ARRAY_SIZE(items), &cnt) ||
				    cnt < 4) {
					kfree(u_copy);
					return err == -ENOMEM ?
						MACHO_AKS_IO_NO_MEMORY :
						MACHO_AKS_IO_BAD_ARGUMENT;
				}

				if (items[1].tag == 0x04 &&
				    aks_fv_parse_blob(items[1].val, items[1].len,
						      &ver_fvb)) {
					has_ver = true;
					if (items[2].tag == 0x04 && items[2].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[2].val,
							items[2].len, false,
							secret, &secret_len);
				} else if (items[2].tag == 0x04 &&
					   aks_fv_parse_blob(items[2].val,
							     items[2].len,
							     &ver_fvb)) {
					has_ver = true;
					if (items[1].tag == 0x04 && items[1].len > 0)
						(void)aks_resolve_secret_locked(
							0, 0, items[1].val,
							items[1].len, false,
							secret, &secret_len);
				}
				if (items[3].tag == 0x04 && items[3].len > 0) {
					if (!aks_fv_parse_blob(items[3].val,
							       items[3].len,
							       &tok_fvb)) {
						kfree(u_copy);
						memzero_explicit(secret, sizeof(secret));
						return MACHO_AKS_ERR_DECODE;
					}
					has_tok = true;
				}
				kfree(u_copy);

				if (!has_ver || (fv_op == 0x03 && !has_tok)) {
					memzero_explicit(secret, sizeof(secret));
					return MACHO_AKS_IO_BAD_ARGUMENT;
				}

				ret = aks_fv_unwrap_blob(&ver_fvb, secret,
							 secret_len, NULL, v_raw);
				if (ret != MACHO_AKS_IO_SUCCESS) {
					memzero_explicit(secret, sizeof(secret));
					memzero_explicit(v_raw, sizeof(v_raw));
					return ret;
				}

				if (has_tok) {
					ret = aks_fv_unwrap_blob(
						&tok_fvb, secret, secret_len,
						(le32_to_cpu(tok_fvb.flags) &
						 AKS_FV_WRAP_BY_VERIFIER) ?
						v_raw : NULL, tok_raw);
					if (ret != MACHO_AKS_IO_SUCCESS) {
						memzero_explicit(secret, sizeof(secret));
						memzero_explicit(v_raw, sizeof(v_raw));
						memzero_explicit(tok_raw, sizeof(tok_raw));
						return ret;
					}
				}
				memzero_explicit(secret, sizeof(secret));

				if (fv_op == 0x03) { /* _aks_fv_bind_access_token */
					ret = aks_fv_wrap_blob(
						&bound_fvb, tok_raw,
						AKS_FV_BLOB_TYPE_TOKEN,
						NULL, 0, v_raw,
						memchr_inv(tok_fvb.kid, 0, 16) ?
						tok_fvb.kid : NULL,
						ver_fvb.uuid);
					memzero_explicit(v_raw, sizeof(v_raw));
					memzero_explicit(tok_raw, sizeof(tok_raw));
					if (ret != MACHO_AKS_IO_SUCCESS)
						return ret;
					if (struct_out && max_st_out > 0) {
						if (aks_fv_encode_seq_blob(
							struct_out, max_st_out,
							&out_sz, &bound_fvb,
							sizeof(bound_fvb)))
							return MACHO_AKS_IO_NO_SPACE;
						*struct_out_size = out_sz;
					}
					break;
				}
				memzero_explicit(v_raw, sizeof(v_raw));
				memzero_explicit(tok_raw, sizeof(tok_raw));
			}

			if (struct_out && max_st_out >= sizeof(empty_seq_octets)) {
				memcpy(struct_out, empty_seq_octets,
				       sizeof(empty_seq_octets));
				*struct_out_size = sizeof(empty_seq_octets);
			}
			break;
		}

		case 0x50:
		case 0x53:
		case 0x55: { /* delete_verifier / _aks_fv_get_blob_state */
			struct aks_fv_wrapped_blob fvb = {};
			struct aks_der_val items[4] = {};
			static const u8 zero_sr[8] = {};
			u8 kid16[16] = {}, id16[16] = {};
			const u8 *in_ptr = NULL;
			u8 *u_copy = NULL;
			size_t in_len = 0, cnt = 0;
			u64 kt = 2, f_flags = 0;

			if (selector == 0x55 &&
			    !aks_fv_read_input(struct_in, struct_in_size,
					       scalar_in, scalar_in_count, 0,
					       &in_ptr, &in_len, &u_copy) &&
			    in_ptr) {
				bool parsed = false;

				if (aks_fv_parse_seq(in_ptr, in_len, items,
						     ARRAY_SIZE(items), &cnt) &&
				    cnt >= 2 && items[1].tag == 0x04)
					parsed = aks_fv_parse_blob(items[1].val,
								   items[1].len,
								   &fvb);
				else
					parsed = aks_fv_parse_blob(in_ptr, in_len,
								   &fvb);

				if (parsed) {
					u32 fl = le32_to_cpu(fvb.flags);

					kt = (fl & AKS_FV_BLOB_TYPE_TOKEN) ? 1ULL : 2ULL;
					if (fl & AKS_FV_BLOB_UNBOUND)
						f_flags |= AKS_FV_BLOB_UNBOUND;
					memcpy(kid16, fvb.kid, 16);
					memcpy(id16, fvb.uuid, 16);
				}
			}
			kfree(u_copy);

			if (struct_out && max_st_out >= 32) {
				u8 items_mem[256];
				struct aks_der_buf dict = {
					.data = items_mem,
					.cap = sizeof(items_mem),
				};
				size_t sz = max_st_out;

				aks_der_put_kv_u64(&dict, "kt", kt);
				aks_der_put_kv_octets(&dict, "kid", kid16, 16);
				aks_der_put_kv_octets(&dict, "id", id16, 16);
				aks_der_put_kv_u64(&dict, "f", f_flags);
				aks_der_put_kv_u64(&dict, "kv", 1);
				aks_der_put_kv_octets(&dict, "sr", zero_sr, 8);
				aks_der_put_kv_u64(&dict, "sfa", 0);
				aks_der_put_kv_u64(&dict, "sfao", 0);
				aks_der_put_kv_u64(&dict, "mua", 10);
				aks_der_put_kv_u64(&dict, "sb", 0);
				aks_der_put_kv_u64(&dict, "sbo", 0);
				aks_der_put_kv_u64(&dict, "ss", 0);
				aks_der_put_kv_u64(&dict, "vgsg", 0);
				if (aks_der_wrap_set(&dict, struct_out, &sz))
					return MACHO_AKS_IO_NO_SPACE;
				*struct_out_size = sz;
			}
			break;
		}

		case 0x60:
		case 0x75: { /* keybag_persona_create / create_with_flags */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			const u8 *p_uuid = NULL;
			size_t p_len = 0;
			unsigned int i;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (aks_unpack_item(struct_in, struct_in_size, 0,
					    &p_uuid, &p_len) || p_len != 16)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			for (i = 0; i < AKS_MAX_PERSONAS; i++) {
				if (!bag->personas[i].in_use ||
				    !crypto_memneq(bag->personas[i].uuid, p_uuid, 16)) {
					bag->personas[i].in_use = true;
					memcpy(bag->personas[i].uuid, p_uuid, 16);
					bag->personas[i].uid =
						scalar_in_count >= 2 ? (u32)scalar_in[1] : 0;
					bag->personas[i].flags =
						scalar_in_count >= 4 ? (u32)scalar_in[3] : 0;
					break;
				}
			}
			break;
		}

		case 0x61: { /* keybag_persona_list */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			u8 *o = struct_out;
			u32 count = 0;
			size_t pos = 4;
			unsigned int i;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!o || max_st_out < 4)
				return MACHO_AKS_IO_NO_SPACE;
			for (i = 0; i < AKS_MAX_PERSONAS; i++) {
				if (!bag->personas[i].in_use)
					continue;
				if (pos + 24 > max_st_out)
					break;
				memcpy(o + pos, bag->personas[i].uuid, 16);
				put_unaligned_le32(bag->personas[i].uid, o + pos + 16);
				put_unaligned_le32(bag->personas[i].flags, o + pos + 20);
				pos += 24;
				count++;
			}
			put_unaligned_le32(count, o);
			*struct_out_size = pos;
			break;
		}

		case 0x62: { /* keybag_persona_delete */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			const u8 *p_uuid = NULL;
			size_t p_len = 0;
			unsigned int i;

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!aks_unpack_item(struct_in, struct_in_size, 0,
					     &p_uuid, &p_len) && p_len == 16) {
				for (i = 0; i < AKS_MAX_PERSONAS; i++) {
					if (bag->personas[i].in_use &&
					    !crypto_memneq(bag->personas[i].uuid,
							   p_uuid, 16))
						memset(&bag->personas[i], 0,
						       sizeof(bag->personas[i]));
				}
			}
			break;
		}

		/* AKSIdentity* & Keychain Backup selectors (0x76..0x84, 0x8f, 0x99, 0x9a) */
		case 0x76:
		case 0x8f: { /* AKSIdentity create / load in applekeystored */
			s32 uid = scalar_in_count >= 1 ? (s32)scalar_in[0] : 501;
			struct aks_keybag *bag = aks_find_bag_locked(uid > 0 ? -uid : uid);
			const u8 *u_uuid = NULL, *sec_item = NULL;
			size_t u_len = 0, s_len = 0;
			u8 secret[AKS_MAX_SECRET_LEN];
			size_t secret_len = 0;
			s32 h;

			if (!aks_unpack_item(struct_in, struct_in_size, 0,
					     &u_uuid, &u_len) && u_len != 16)
				u_uuid = NULL;
			if (!aks_unpack_item(struct_in, struct_in_size, 1,
					     &sec_item, &s_len) && s_len > 0)
				(void)aks_resolve_secret_locked(0, 0, sec_item, s_len,
								true, secret, &secret_len);

			if (!bag || (uid >= 10 && bag->uid != uid)) {
				bag = aks_alloc_bag_slot_locked(&h);
				if (!bag) {
					memzero_explicit(secret, sizeof(secret));
					return MACHO_AKS_IO_NO_MEMORY;
				}
				if (aks_init_new_bag_locked(bag, h, 0,
							    uid >= 0 ? uid : 501,
							    secret, secret_len,
							    true)) {
					memzero_explicit(secret, sizeof(secret));
					return MACHO_AKS_IO_ERROR;
				}
			}
			memzero_explicit(secret, sizeof(secret));
			if (u_uuid)
				memcpy(bag->user_uuid, u_uuid, 16);
			if (uid > 0)
				aks_last_uid = (u32)uid;
			memcpy(aks_primary_user_uuid, bag->user_uuid, 16);
			memcpy(aks_primary_group_uuid, bag->group_uuid, 16);
			memcpy(aks_primary_keybag_uuid, bag->uuid, 16);
			aks_primary_identity_set = true;

			if (max_sc_out >= 1) {
				scalar_out[0] = (u64)(u32)bag->handle;
				*scalar_out_count = 1;
			}
			if (struct_out && max_st_out >= 16) {
				memcpy(struct_out, bag->uuid, 16);
				*struct_out_size = 16;
			}
			break;
		}

		case 0x79: { /* AKSIdentityUnload */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : 0;
			s32 target_uid = aks_handle_to_uid(h);
			unsigned int i;

			if (target_uid >= 10) {
				for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
					if (aks_bags[i].in_use &&
					    aks_bags[i].uid == target_uid &&
					    aks_bags[i].handle != aks_system_bag_handle)
						memzero_explicit(&aks_bags[i],
								 sizeof(aks_bags[i]));
				}
			}
			break;
		}

		case 0x7a: { /* AKSIdentityLockInternal */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			aks_lock_bag_locked(bag);
			notify_change = true;
			notify_state = bag->locked ? AKS_LOCK_STATE_LOCKED : 0;
			break;
		}

		case 0x7b:
		case 0x99:
		case 0x9a: { /* AKSIdentityUnlockInternal */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] : -3;
			struct aks_keybag *bag = aks_find_bag_locked(h);
			const u8 *item = NULL;
			size_t item_len = 0;
			u8 secret[AKS_MAX_SECRET_LEN];
			size_t secret_len = 0;
			bool is_acm = (selector == 0x9a);

			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (!aks_unpack_item(struct_in, struct_in_size, 0,
					     &item, &item_len) && item_len > 0) {
				if (aks_resolve_secret_locked(0, 0, item, item_len,
							      is_acm, secret, &secret_len)) {
					memzero_explicit(secret, sizeof(secret));
					return MACHO_AKS_IO_BAD_ARGUMENT;
				}
			}
			ret = aks_unlock_bag_locked(bag, secret, secret_len);
			memzero_explicit(secret, sizeof(secret));
			if (ret == MACHO_AKS_IO_SUCCESS) {
				s32 uid = aks_handle_to_uid(h);

				if (uid > 0)
					aks_last_uid = (u32)uid;
				notify_change = true;
				notify_state = AKS_LOCK_STATE_UNLOCKED;
			}
			break;
		}

		case 0x7d: { /* AKSIdentityGetPrimary */
			size_t sz = max_st_out;

			if (!struct_out || !max_st_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_encode_primary_identity_locked(struct_out, &sz);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = sz;
			break;
		}

		case 0x7e: { /* __transfer_primary_identity / AKSIdentitySetPrimary */
			s32 dst_h = scalar_in_count >= 4 ? (s32)scalar_in[3] : -1;
			struct aks_keybag *bag = aks_find_bag_locked(dst_h);
			s32 uid = aks_handle_to_uid(dst_h);

			if (!bag)
				bag = aks_ensure_system_bag_locked();
			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			if (uid >= 0) {
				aks_derive_deterministic_uid_uuid((u32)uid, "user",
								  aks_primary_user_uuid);
				aks_last_uid = (u32)uid;
			} else {
				memcpy(aks_primary_user_uuid, bag->user_uuid, 16);
			}
			memcpy(aks_primary_group_uuid, bag->group_uuid, 16);
			memcpy(aks_primary_keybag_uuid, bag->uuid, 16);
			aks_primary_identity_set = true;
			break;
		}

		case 0x80: { /* AKSGetLastUser */
			u8 items_mem[128];
			struct aks_der_buf items = {
				.data = items_mem,
				.cap = sizeof(items_mem),
			};
			size_t sz = max_st_out;

			if (!struct_out || max_st_out < 16)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			aks_der_put_kv_u64(&items, "uid", aks_last_uid);
			aks_der_put_kv_octets(&items, "uuid", aks_primary_user_uuid, 16);
			if (aks_der_wrap_set(&items, struct_out, &sz))
				return MACHO_AKS_IO_NO_SPACE;
			*struct_out_size = sz;
			break;
		}

		case 0x81: { /* aks_kc_backup_wrap_key */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] :
				(aks_backup_bag_handle ?: -1);
			struct aks_keybag *bag = aks_find_bag_locked(h);
			size_t out_len = max_st_out;

			if (!bag)
				bag = aks_ensure_system_bag_locked();
			if (!bag || !struct_in || !struct_out)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			ret = aks_wrap_key_locked(bag, AKS_KEY_CLASS_D,
						  struct_in, struct_in_size,
						  struct_out, &out_len, NULL);
			if (ret == MACHO_AKS_IO_SUCCESS)
				*struct_out_size = out_len;
			break;
		}

		case 0x82:
		case 0x84: { /* aks_backup_copy_bag_uuid / aks_kc_backup_get_uuid */
			s32 h = scalar_in_count >= 1 ? (s32)scalar_in[0] :
				(aks_backup_bag_handle ?: -1);
			struct aks_keybag *bag = aks_find_bag_locked(h);

			if (!bag)
				bag = aks_ensure_system_bag_locked();
			if (!bag || !struct_out || max_st_out < 16)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			memcpy(struct_out, bag->uuid, 16);
			*struct_out_size = 16;
			break;
		}

		case 0x83: { /* aks_kc_backup_get_handle */
			struct aks_keybag *bag;

			if (max_sc_out < 1)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			bag = aks_backup_bag_handle ?
			      aks_find_bag_locked(aks_backup_bag_handle) :
			      aks_ensure_system_bag_locked();
			if (!bag)
				return MACHO_AKS_IO_NOT_FOUND;
			scalar_out[0] = (u64)(u32)bag->handle;
			*scalar_out_count = 1;
			break;
		}

		case 0x9e: { /* AKSGetStashStats (ccder SEQUENCE of [5]..[0] uints) */
			if (struct_out && max_st_out >= 20) {
				u8 der[20] = {
					0x30, 0x12,
					0x85, 0x01, 0x00,
					0x84, 0x01, 0x00,
					0x83, 0x01, aks_stash_valid ? 1 : 0,
					0x82, 0x01, 0x00,
					0x81, 0x01, 0x00,
					0x80, 0x01, 0x00,
				};

				memcpy(struct_out, der, sizeof(der));
				*struct_out_size = sizeof(der);
			}
			break;
		}

		case 0xa3: { /* AKSGetKeyBagStats: exact 16-byte structOut! */
			u8 *stats = struct_out;
			u8 loaded = 0, locked_cnt = 0;
			unsigned int i;

			if (!stats || max_st_out < 16)
				return MACHO_AKS_IO_BAD_ARGUMENT;
			for (i = 0; i < AKS_MAX_KEYBAGS; i++) {
				if (!aks_bags[i].in_use)
					continue;
				if (loaded < 255)
					loaded++;
				if (aks_bags[i].locked && locked_cnt < 255)
					locked_cnt++;
			}
			memset(stats, 0, 16);
			stats[0] = AKS_MAX_KEYBAGS;
			stats[1] = loaded;
			stats[2] = locked_cnt;
			stats[3] = loaded > locked_cnt ? (u8)(loaded - locked_cnt) : 0;
			stats[4] = aks_stash_valid ? 1 : 0;
			*struct_out_size = 16;
			break;
		}

		default:
			/* Return clean zeroed output for optional SE/smartcard queries. */
			if (max_sc_out >= 1) {
				scalar_out[0] = 0;
				*scalar_out_count = 1;
			}
			break;
		}
	}

	if (notify_change)
		aks_notify_lock_state_changed(notify_state);
	return ret;
}

/* ==========================================================================
 * Section 9: AppleCredentialManager IORegistry & UserClient Command Engine
 * ========================================================================== */

int macho_acm_iokit_register_service(u64 parent_entry_id, u32 backend_kind)
{
	static const struct macho_io_string_property props[] = {
		{ "IOClass", "AppleCredentialManager" },
		{ "IOProviderClass", "IOResources" },
		{ "IOMatchCategory", "AppleCredentialManager" },
		{ "IOUserClientClass", "AppleCredentialManagerUserClient" },
		{ "IOResourceMatch", "IOBSD" },
	};
	struct macho_io_service_description desc = {
		.entry_id = MACHO_IO_ACM_ENTRY_ID,
		.parent_id = parent_entry_id ?: MACHO_IO_AKS_DEFAULT_PARENT_ID,
		.backend_kind = backend_kind,
		.name = "AppleCredentialManager",
		.classes = acm_io_service_class_chain,
		.class_count = ARRAY_SIZE(acm_io_service_class_chain),
	};
	struct macho_io_service *svc;
	int err;

	guard(mutex)(&aks_iokit_lock);
	if (acm_iokit_service)
		return 0;

	svc = macho_io_service_create_with_strings(&desc, props,
						   ARRAY_SIZE(props));
	if (IS_ERR(svc))
		return PTR_ERR(svc);

	err = macho_io_service_register(svc);
	if (err) {
		macho_io_service_terminate(svc);
		macho_io_service_put(svc);
		return err;
	}
	WRITE_ONCE(acm_iokit_service, svc);
	return 0;
}

struct macho_io_service *macho_acm_iokit_get_service(void)
{
	struct macho_io_service *svc;

	guard(mutex)(&aks_iokit_lock);
	svc = acm_iokit_service;
	return svc ? macho_io_service_get(svc) : NULL;
}

const char * const *macho_acm_iokit_service_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(acm_io_service_class_chain);
	return acm_io_service_class_chain;
}

const char * const *macho_acm_iokit_uc_classes(size_t *count_out)
{
	if (count_out)
		*count_out = ARRAY_SIZE(acm_io_uc_class_chain);
	return acm_io_uc_class_chain;
}

u32 macho_acm_iokit_open(u32 connect_type,
			 struct macho_acm_user_client **uc_out)
{
	struct macho_acm_user_client *uc;

	if (!uc_out)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	*uc_out = NULL;

	if (macho_sandbox_check_iokit_open_service(
		    acm_io_service_class_chain,
		    ARRAY_SIZE(acm_io_service_class_chain),
		    acm_io_conn_lineage,
		    ARRAY_SIZE(acm_io_conn_lineage),
		    connect_type) ||
	    macho_sandbox_check_iokit_open_uc(
		    acm_io_uc_class_chain,
		    ARRAY_SIZE(acm_io_uc_class_chain),
		    acm_io_conn_lineage,
		    ARRAY_SIZE(acm_io_conn_lineage)))
		return MACHO_AKS_IO_NOT_PERMITTED;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL_ACCOUNT);
	if (!uc)
		return MACHO_AKS_IO_NO_MEMORY;
	uc->service = macho_acm_iokit_get_service();
	if (uc->service) {
		char comm[TASK_COMM_LEN];
		char creator[64];

		get_task_comm(comm, current->group_leader);
		snprintf(creator, sizeof(creator), "pid %d, %s",
			 task_tgid_vnr(current), comm);
		{
			const struct macho_io_string_property props[] = {
				{ "IOClass", "AppleCredentialManagerUserClient" },
				{ "IOUserClientCreator", creator },
			};
			struct macho_io_service_description udesc = {
				.entry_id = (u64)atomic64_inc_return(&aks_next_uc_id),
				.parent_id = MACHO_IO_ACM_ENTRY_ID,
				.name = "AppleCredentialManagerUserClient",
				.classes = acm_io_uc_class_chain,
				.class_count = ARRAY_SIZE(acm_io_uc_class_chain),
			};
			struct macho_io_service *uc_svc =
				macho_io_service_create_with_strings(&udesc, props,
								     ARRAY_SIZE(props));

			if (!IS_ERR(uc_svc))
				uc->uc_svc = uc_svc;
		}
	}

	*uc_out = uc;
	return MACHO_AKS_IO_SUCCESS;
}

u32 macho_acm_iokit_close(struct macho_acm_user_client *uc)
{
	if (!uc)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (xchg(&uc->closed, true))
		return MACHO_AKS_IO_NOT_OPEN;
	if (uc->uc_svc)
		macho_io_service_terminate(uc->uc_svc);
	return MACHO_AKS_IO_SUCCESS;
}

void macho_acm_iokit_release(void *kobject)
{
	struct macho_acm_user_client *uc = kobject;

	if (!uc)
		return;
	(void)macho_acm_iokit_close(uc);
	if (uc->uc_svc)
		macho_io_service_put(uc->uc_svc);
	if (uc->service)
		macho_io_service_put(uc->service);
	kfree(uc);
}

struct macho_io_service *
macho_acm_iokit_uc_service(struct macho_acm_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->service)
		return NULL;
	return macho_io_service_get(uc->service);
}

struct macho_io_service *
macho_acm_iokit_uc_entry(struct macho_acm_user_client *uc)
{
	if (!uc || READ_ONCE(uc->closed) || !uc->uc_svc)
		return NULL;
	return macho_io_service_get(uc->uc_svc);
}

static struct aks_acm_context *aks_acm_alloc_locked(const u8 *fixed_ext, u32 flags)
{
	unsigned int i;

	for (i = 0; i < AKS_MAX_ACM_CONTEXTS; i++) {
		if (!aks_acm_ctxs[i].in_use) {
			struct aks_acm_context *ctx = &aks_acm_ctxs[i];

			memset(ctx, 0, sizeof(*ctx));
			ctx->in_use = true;
			if (fixed_ext)
				memcpy(ctx->ext_handle, fixed_ext, 16);
			else
				get_random_bytes(ctx->ext_handle, 16);
			if (!aks_next_acm_cs_id)
				aks_next_acm_cs_id = 1;
			ctx->cs_id = aks_next_acm_cs_id++;
			ctx->flags = flags;
			return ctx;
		}
	}
	return NULL;
}

/* Only the first 26 bytes of the pool report are known to be required. */
struct acm_context_pool_info {
	__le16	total;
	__le16	reusable_capacity;
	u8	unknown_4[2];
	__le16	disposable_used;
	__le16	reusable_used;
	u8	unknown_10[16];
} __packed;

static u32 aks_acm_pool_info_locked(u8 *out, size_t max_out, size_t *out_size)
{
	struct acm_context_pool_info info = {};
	unsigned int i;
	u16 used = 0;

	static_assert(sizeof(info) == 26);
	static_assert(ARRAY_SIZE(aks_acm_ctxs) <= U16_MAX);
	if (!out || max_out < sizeof(info))
		return MACHO_AKS_IO_NO_SPACE;

	/*
	 * All current contexts remain reusable until explicitly deleted.
	 * There is no separate quota or consume-on-use path yet. Count live
	 * slots once, even when clients reopen the same external form.
	 */
	for (i = 0; i < ARRAY_SIZE(aks_acm_ctxs); i++)
		used += aks_acm_ctxs[i].in_use;
	info.total = cpu_to_le16(ARRAY_SIZE(aks_acm_ctxs));
	info.reusable_capacity = info.total;
	info.reusable_used = cpu_to_le16(used);
	memcpy(out, &info, sizeof(info));
	*out_size = sizeof(info);
	return MACHO_AKS_IO_SUCCESS;
}

struct acm_encrypted_image {
	__le32	magic;
	__le32	cred_type;
	__le32	cred_scope;
	__le32	secret_len;
	u8	iv[AKS_GCM_IV_LEN];
	u8	tag[AKS_GCM_TAG_LEN];
	u8	ct[AKS_MAX_SECRET_LEN];
} __packed;

#define ACM_IMAGE_MAGIC		0x41434d49U /* 'IMCA' */

static __always_inline bool
aks_acm_empty_owner_preflight_locked(const u8 *payload, size_t plen)
{
	static const char policy[] = "DeviceOwnerAuthentication";
	const struct aks_acm_context *ctx;
	const size_t flag = sizeof(ctx->ext_handle) + sizeof(policy);

	/* NUL-terminated policy, preflight byte, extra word, parameter count. */
	if (plen != flag + 1 + 2 * sizeof(u32) ||
	    memcmp(payload + sizeof(ctx->ext_handle), policy, sizeof(policy)) ||
	    payload[flag] != 1 || get_unaligned_le32(payload + flag + 1) ||
	    get_unaligned_le32(payload + flag + 5))
		return false;

	ctx = aks_acm_find_locked(payload);
	return ctx && !ctx->has_passphrase && !ctx->passphrase_len &&
	       !ctx->cred_type && !ctx->cred_scope && !ctx->data_len;
}

/* A request ends at the parameter list, a stored list may precede another record. */
static u32 aks_acm_data_params(const u8 *p, size_t avail, bool exact, size_t *size)
{
	size_t pos = sizeof(u32);
	u32 count, i;
	bool supported = true;

	if (avail < pos)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	count = get_unaligned_le32(p);
	if (count > ACM_DATA_MAX_PARAMS)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	for (i = 0; i < count; i++) {
		u32 type, len;

		if (avail - pos < 2 * sizeof(u32))
			return MACHO_AKS_IO_BAD_ARGUMENT;
		type = get_unaligned_le32(p + pos);
		len = get_unaligned_le32(p + pos + 4);
		pos += 2 * sizeof(u32);
		if (len > avail - pos)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		if (count != 1 || type != ACM_DATA_PARAM_ENCODED || len != 1)
			supported = false;
		pos += len;
	}
	if (exact && pos != avail)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	if (!supported)
		return MACHO_AKS_IO_UNSUPPORTED;
	*size = pos;
	return MACHO_AKS_IO_SUCCESS;
}

/* Store each SetData record verbatim, including its packed parameter list. */
static u32 aks_acm_context_data_locked(bool set, const u8 *payload, size_t plen,
				       u8 *out, size_t max_out, size_t *out_size)
{
	struct aks_acm_context *ctx;
	size_t len, params_off, params_len;
	size_t pos = 0, old_size = 0;
	u8 *value;
	u32 type, ret;

	if (set) {
		if (plen < 28)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		len = get_unaligned_le32(payload + 20);
		if (len > plen - 28)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		params_off = 24 + len;
	} else {
		if (plen < 25 || payload[20] > 1)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		params_off = 21;
	}
	ret = aks_acm_data_params(payload + params_off, plen - params_off,
				  true, &params_len);
	if (ret != MACHO_AKS_IO_SUCCESS)
		return ret;

	ctx = aks_acm_find_locked(payload);
	if (!ctx)
		return MACHO_AKS_IO_NOT_FOUND;
	if (ctx->data_len > sizeof(ctx->data))
		return MACHO_AKS_IO_ERROR;
	type = get_unaligned_le32(payload + 16);
	/*
	 * Read-only metadata has the lifetime of the context. Keep it out
	 * of the caller's record store so neither consumes the other's space.
	 * Context deletion explicitly wipes both.
	 */
	if (type == ACM_CONTEXT_DATA_ENCODING_SEED) {
		if (set)
			return MACHO_AKS_IO_NOT_PERMITTED;
		if (params_len != sizeof(u32))
			return MACHO_AKS_IO_UNSUPPORTED;
		value = ctx->encoding_seed;
		len = sizeof(ctx->encoding_seed);
		goto reply;
	}
	while (pos < ctx->data_len) {
		const u8 *record = ctx->data + pos;
		size_t left = ctx->data_len - pos;
		size_t stored_params_len;

		if (left < 3 * sizeof(u32))
			return MACHO_AKS_IO_ERROR;
		len = get_unaligned_le32(record + 4);
		if (len > left - 8 ||
		    aks_acm_data_params(record + 8 + len, left - 8 - len, false,
					&stored_params_len) != MACHO_AKS_IO_SUCCESS)
			return MACHO_AKS_IO_ERROR;
		if (get_unaligned_le32(record) == type) {
			/* Replace by type, but never convert or mix representations. */
			if (!set && (stored_params_len != params_len ||
				     memcmp(record + 8 + len, payload + params_off,
					    params_len)))
				return MACHO_AKS_IO_NOT_FOUND;
			old_size = 8 + len + stored_params_len;
			break;
		}
		pos += 8 + len + stored_params_len;
	}

	if (set) {
		size_t size = plen - 16;
		size_t retained = ctx->data_len - old_size;

		if (size > sizeof(ctx->data) - retained)
			return MACHO_AKS_IO_NO_SPACE;
		if (size != old_size && retained > pos)
			memmove(ctx->data + pos + size, ctx->data + pos + old_size,
				retained - pos);
		memcpy(ctx->data + pos, payload + 16, size);
		ctx->data_len = retained + size;
		if (size < old_size)
			memzero_explicit(ctx->data + ctx->data_len, old_size - size);
		return MACHO_AKS_IO_SUCCESS;
	}

	/*
	 * Pending native verification, distinguish a stored empty value
	 * (length zero) from an absent type (NOT_FOUND).
	 */
	if (!old_size)
		return MACHO_AKS_IO_NOT_FOUND;
	value = ctx->data + pos + 8;
	len = old_size - 8 - params_len;
reply:
	if (payload[20]) {
		if (!out || max_out < sizeof(u32))
			return MACHO_AKS_IO_NO_SPACE;
		put_unaligned_le32(len, out);
		*out_size = sizeof(u32);
	} else if (len) {
		if (!out || max_out < len)
			return MACHO_AKS_IO_NO_SPACE;
		if (type == ACM_CONTEXT_DATA_ENCODING_SEED && !ctx->has_encoding_seed) {
			get_random_bytes(value, ACM_ENCODING_SEED_SIZE);
			ctx->has_encoding_seed = true;
		}
		memcpy(out, value, len);
		*out_size = len;
	}
	return MACHO_AKS_IO_SUCCESS;
}

static u32 aks_acm_perform_command_locked(const u8 *in, size_t in_size,
					  u8 *out, size_t *io_out_size)
{
	size_t max_out = *io_out_size;
	const u8 *payload;
	size_t plen;
	u32 magic;
	u8 cmd;

	*io_out_size = 0;
	if (!in || in_size < 8)
		return MACHO_AKS_IO_BAD_ARGUMENT;

	magic = get_unaligned_le32(in);
	if (magic != ACM_CMD_MAGIC)
		return MACHO_AKS_IO_BAD_ARGUMENT;
	cmd = in[4];
	payload = in + 8;
	plen = in_size - 8;

	switch (cmd) {
	case 0x16: { /* getServerVersion */
		if (!out || max_out < 1)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		out[0] = (plen >= 1 && payload[0]) ? payload[0] : ACM_SERVER_VERSION;
		*io_out_size = 1;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x24: { /* ACMContextCreate */
		struct aks_acm_context *ctx;

		if (plen)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		if (!out || max_out < ACM_CREATE_REPLY_SIZE)
			return MACHO_AKS_IO_NO_SPACE;
		ctx = aks_acm_alloc_locked(NULL, 0);
		if (!ctx)
			return MACHO_AKS_IO_NO_MEMORY;
		memcpy(out, ctx->ext_handle, sizeof(ctx->ext_handle));
		out[16] = aks_acm_log_level;
		put_unaligned_le32(ctx->cs_id, out + 17);
		*io_out_size = ACM_CREATE_REPLY_SIZE;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x34: { /* ACMContextCreateWithFlags */
		struct aks_acm_context *ctx;
		u8 resp[21] = {};
		size_t copy_len;

		ctx = aks_acm_alloc_locked(NULL, 1U);
		if (!ctx)
			return MACHO_AKS_IO_NO_MEMORY;
		memcpy(resp, ctx->ext_handle, 16);
		put_unaligned_le32(ctx->cs_id, resp + 16);
		resp[20] = 0;
		copy_len = min_t(size_t, max_out, sizeof(resp));
		if (out && copy_len)
			memcpy(out, resp, copy_len);
		*io_out_size = copy_len;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x12:
	case 0x25: { /* ACMContextCreateWithExternalForm */
		struct aks_acm_context *ctx;
		u8 resp[9] = {};
		size_t want = cmd == 0x25 ? 9 : 5;
		size_t copy_len;

		if (plen < 16)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload);
		if (!ctx)
			ctx = aks_acm_alloc_locked(payload, 0);
		if (!ctx)
			return MACHO_AKS_IO_NO_MEMORY;
		put_unaligned_le32(ctx->cs_id, resp);
		copy_len = min_t(size_t, max_out, want);
		if (out && copy_len)
			memcpy(out, resp, copy_len);
		*io_out_size = copy_len;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x13: { /* ACMContextGetExternalForm */
		struct aks_acm_context *ctx;

		if (plen < 16)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload);
		if (!ctx)
			return MACHO_AKS_IO_NOT_FOUND;
		if (out && max_out >= 16) {
			memcpy(out, ctx->ext_handle, 16);
			*io_out_size = 16;
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x02: { /* ACMContextDelete */
		struct aks_acm_context *ctx;

		if (plen < 16)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload);
		if (ctx)
			memzero_explicit(ctx, sizeof(*ctx));
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x05:
	case 0x0f: { /* AddCredentialWithScope / ReplacePassphraseCredentialsWithScope */
		struct aks_acm_context *ctx;
		u32 cred_type = 0, sec_len = 0, scope = 0;
		const u8 *sec_bytes = NULL;

		if (plen < 16)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload);
		if (!ctx)
			ctx = aks_acm_alloc_locked(payload, 0);
		if (!ctx)
			return MACHO_AKS_IO_NO_MEMORY;

		/*
		 * _SerializeAddCredential layout:
		 *  [0..15]  16B context externalForm
		 *  [16..47] 32B credential header: [0] u32 type, [28] u32 secret_len
		 *  [48..48+secret_len] secret/passphrase bytes
		 *  [48+secret_len..] u32 scope
		 */
		if (plen >= 16 + 32) {
			cred_type = get_unaligned_le32(payload + 16);
			sec_len = get_unaligned_le32(payload + 16 + 0x1c);
			if (sec_len <= AKS_MAX_SECRET_LEN &&
			    16U + 32U + sec_len <= plen) {
				sec_bytes = payload + 16 + 32;
				if (16U + 32U + sec_len + 4U <= plen)
					scope = get_unaligned_le32(payload + 16 +
								   32 + sec_len);
			} else {
				sec_len = 0;
			}
		}

		memzero_explicit(ctx->passphrase, sizeof(ctx->passphrase));
		if (sec_bytes && sec_len) {
			memcpy(ctx->passphrase, sec_bytes, sec_len);
			ctx->passphrase_len = sec_len;
			ctx->has_passphrase = true;
		} else {
			ctx->passphrase_len = 0;
			ctx->has_passphrase = true;
		}
		ctx->cred_type = cred_type;
		ctx->cred_scope = scope;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x06:
	case 0x09:
	case 0x10: { /* RemoveCredentials* */
		struct aks_acm_context *ctx;

		if (plen >= 16) {
			ctx = aks_acm_find_locked(payload);
			if (ctx) {
				memzero_explicit(ctx->passphrase,
						 sizeof(ctx->passphrase));
				ctx->passphrase_len = 0;
				ctx->has_passphrase = false;
			}
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x04: { /* ACMContextContainsCredentialType[Ex] */
		const struct aks_acm_context *ctx;
		u32 type;

		if (plen != 24)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		/* Nonzero Ex parameters have no confirmed matching semantics. */
		if (get_unaligned_le32(payload + 20))
			return MACHO_AKS_IO_UNSUPPORTED;
		if (!out || max_out < sizeof(u32))
			return MACHO_AKS_IO_NO_SPACE;
		ctx = aks_acm_find_locked(payload);
		if (!ctx)
			return MACHO_AKS_IO_NOT_FOUND;
		type = get_unaligned_le32(payload + 16);
		put_unaligned_le32(ctx->has_passphrase && ctx->cred_type == type,
				   out);
		*io_out_size = sizeof(u32);
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x0d: { /* ContainsPassphraseCredentialWithPurpose */
		struct aks_acm_context *ctx = plen >= 16 ?
					      aks_acm_find_locked(payload) : NULL;

		if (out && max_out >= 1) {
			memset(out, 0, min_t(size_t, max_out, 4));
			out[0] = (ctx && ctx->has_passphrase) ? 1 : 0;
			*io_out_size = min_t(size_t, max_out, 4);
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x19: { /* ACMGetEnvironmentVariable */
		u32 idx, vlen;

		if (plen < 4)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		idx = get_unaligned_le32(payload);
		/* Read-only, outside the writable environment variable table. */
		if (idx == ACM_ENV_CONTEXT_POOL_INFO) {
			if (plen != sizeof(idx))
				return MACHO_AKS_IO_BAD_ARGUMENT;
			return aks_acm_pool_info_locked(out, max_out, io_out_size);
		}
		if (idx >= ARRAY_SIZE(aks_acm_env_lens) || !aks_acm_env_lens[idx]) {
			*io_out_size = 0;
			return MACHO_AKS_IO_SUCCESS;
		}
		vlen = aks_acm_env_lens[idx];
		if (!out || max_out < vlen)
			return MACHO_AKS_IO_NO_SPACE;
		memcpy(out, aks_acm_env_vars[idx], vlen);
		*io_out_size = vlen;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x2c: { /* ACMSetEnvironmentVariable */
		u32 idx, req_len;

		if (plen < 12)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		idx = get_unaligned_le32(payload);
		req_len = get_unaligned_le32(payload + 8);
		if (idx >= ARRAY_SIZE(aks_acm_env_lens) ||
		    req_len > sizeof(aks_acm_env_vars[0]))
			return MACHO_AKS_IO_BAD_ARGUMENT;
		if (req_len == 0 || plen < 44 + req_len) {
			aks_acm_env_lens[idx] = 0;
			memset(aks_acm_env_vars[idx], 0,
			       sizeof(aks_acm_env_vars[0]));
		} else {
			memcpy(aks_acm_env_vars[idx], payload + 44, req_len);
			aks_acm_env_lens[idx] = req_len;
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x1d:
	case 0x2f: /* ACMPing */
		return MACHO_AKS_IO_SUCCESS;

	case 0x28: /* ACMContextSetData */
	case 0x29: /* ACMContextGetData */
		return aks_acm_context_data_locked(cmd == 0x28, payload, plen,
						   out, max_out, io_out_size);

	case 0x30: { /* ACMContextLoadFromImage */
		struct aks_acm_context *ctx;
		struct acm_encrypted_image img;
		u8 root_key[32];
		u32 slen;
		u8 resp[21] = {};
		size_t copy_len;

		if (plen < 6 + 16)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_alloc_locked(NULL, 0);
		if (!ctx)
			return MACHO_AKS_IO_NO_MEMORY;

		if (plen >= 6 + offsetof(struct acm_encrypted_image, ct)) {
			size_t avail = min_t(size_t, plen - 6, sizeof(img));

			memset(&img, 0, sizeof(img));
			memcpy(&img, payload + 6, avail);
			slen = le32_to_cpu(img.secret_len);
			if (le32_to_cpu(img.magic) == ACM_IMAGE_MAGIC &&
			    slen <= AKS_MAX_SECRET_LEN &&
			    !aks_device_root_key(root_key) &&
			    !aks_aes256_gcm_crypt(false, root_key, img.iv,
						  NULL, 0, img.ct, slen,
						  ctx->passphrase, img.tag)) {
				ctx->passphrase_len = slen;
				ctx->has_passphrase = true;
				ctx->cred_type = le32_to_cpu(img.cred_type);
				ctx->cred_scope = le32_to_cpu(img.cred_scope);
			}
			memzero_explicit(root_key, sizeof(root_key));
			memzero_explicit(&img, sizeof(img));
		}

		memcpy(resp, ctx->ext_handle, 16);
		put_unaligned_le32(ctx->cs_id, resp + 16);
		copy_len = min_t(size_t, max_out, sizeof(resp));
		if (out && copy_len)
			memcpy(out, resp, copy_len);
		*io_out_size = copy_len;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x31: { /* ACMContextUnloadToImage (AES-256-GCM encrypted image) */
		struct aks_acm_context *ctx;
		struct acm_encrypted_image img = {};
		u8 root_key[32];
		size_t img_bytes;

		if (plen < 20 || !out || max_out < 64)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload + 4);
		if (!ctx)
			return MACHO_AKS_IO_NOT_FOUND;

		if (aks_device_root_key(root_key))
			return MACHO_AKS_IO_ERROR;
		img.magic = cpu_to_le32(ACM_IMAGE_MAGIC);
		img.cred_type = cpu_to_le32(ctx->cred_type);
		img.cred_scope = cpu_to_le32(ctx->cred_scope);
		img.secret_len = cpu_to_le32(ctx->passphrase_len);
		get_random_bytes(img.iv, sizeof(img.iv));
		if (aks_aes256_gcm_crypt(true, root_key, img.iv, NULL, 0,
					 ctx->passphrase, ctx->passphrase_len,
					 img.ct, img.tag)) {
			memzero_explicit(root_key, sizeof(root_key));
			return MACHO_AKS_IO_ERROR;
		}
		memzero_explicit(root_key, sizeof(root_key));

		img_bytes = offsetof(struct acm_encrypted_image, ct) +
			    ctx->passphrase_len;
		if (6U + img_bytes > max_out)
			return MACHO_AKS_IO_NO_SPACE;
		out[0] = 1;
		put_unaligned_le16(6, out + 1);
		put_unaligned_le16((u16)img_bytes, out + 3);
		out[5] = 0;
		memcpy(out + 6, &img, img_bytes);
		memzero_explicit(&img, sizeof(img));
		*io_out_size = 6U + img_bytes;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x32: { /* ACMSecContextGetUnlockSecret */
		struct aks_acm_context *ctx;
		size_t need;

		if (plen < 16 || !out || max_out < 1)
			return MACHO_AKS_IO_BAD_ARGUMENT;
		ctx = aks_acm_find_locked(payload);
		if (!ctx)
			return MACHO_AKS_IO_NOT_FOUND;
		need = 1U + (ctx->has_passphrase ? ctx->passphrase_len : 0);
		if (max_out < need)
			return MACHO_AKS_IO_NO_SPACE;
		out[0] = ctx->has_passphrase ? 1 : 0;
		if (ctx->has_passphrase && ctx->passphrase_len)
			memcpy(out + 1, ctx->passphrase, ctx->passphrase_len);
		*io_out_size = need;
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x33: { /* ACMSEPControl (_LibSer_SEPControlResponse_Deserialize: [u32 len][bytes]) */
		if (out && max_out >= 4) {
			put_unaligned_le32(0, out);
			*io_out_size = 4;
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	case 0x03: /* ACMContextVerifyPolicyWithPreflight */
		if (aks_acm_empty_owner_preflight_locked(payload, plen)) {
			/*
			 * Report one unmet requirement, never an authentication.
			 * TODO: verify the native password leaf (here type 1),
			 * state, priority and flags against a native preflight.
			 * Policy evaluation and credentials are independent of this.
			 */
			static const __le32 reply[] = {
				0,				/* unsatisfied */
				cpu_to_le32(1), 0, 0,		/* type, state, priority */
				cpu_to_le32(sizeof(u32)), 0,	/* size, payload */
			};

			if (!out || max_out < sizeof(reply))
				return MACHO_AKS_IO_NO_SPACE;
			memcpy(out, reply, sizeof(reply));
			*io_out_size = sizeof(reply);
			return MACHO_AKS_IO_SUCCESS;
		}
		fallthrough;
	default: {
		/* Policy / ACL verification & auxiliary queries: zeroed response. */
		if (out && max_out > 0) {
			size_t fill = min_t(size_t, max_out, 16);

			memset(out, 0, fill);
			*io_out_size = fill;
		}
		return MACHO_AKS_IO_SUCCESS;
	}
	}
}

u32 macho_acm_iokit_call_method(struct macho_acm_user_client *uc,
				u32 selector,
				const u64 *scalar_in, u32 scalar_in_count,
				const void *struct_in, size_t struct_in_size,
				u64 *scalar_out, u32 *scalar_out_count,
				void *struct_out, size_t *struct_out_size)
{
	u32 max_sc_out = scalar_out_count ? *scalar_out_count : 0;

	if (!uc || READ_ONCE(uc->closed))
		return MACHO_AKS_IO_NOT_OPEN;

	if (scalar_out_count)
		*scalar_out_count = 0;

	switch (selector) {
	case 0: { /* performCommand */
		size_t out_sz = struct_out_size ? *struct_out_size : 0;
		u32 ret;

		if (struct_out_size)
			*struct_out_size = 0;
		scoped_guard(mutex, &aks_state_lock)
			ret = aks_acm_perform_command_locked(struct_in,
							     struct_in_size,
							     struct_out,
							     &out_sz);
		if (ret == MACHO_AKS_IO_SUCCESS && struct_out_size)
			*struct_out_size = out_sz;
		return ret;
	}

	case 2: { /* updateLogLevel / getLogLevel */
		if (struct_out_size)
			*struct_out_size = 0;
		scoped_guard(mutex, &aks_state_lock) {
			if (scalar_in_count >= 1)
				aks_acm_log_level = (u8)scalar_in[0];
			else if (struct_in && struct_in_size >= 1)
				aks_acm_log_level = *(const u8 *)struct_in;
			if (max_sc_out >= 1 && scalar_out) {
				scalar_out[0] = aks_acm_log_level;
				*scalar_out_count = 1;
			}
		}
		return MACHO_AKS_IO_SUCCESS;
	}

	default:
		if (struct_out_size)
			*struct_out_size = 0;
		if (max_sc_out >= 1 && scalar_out) {
			scalar_out[0] = 0;
			*scalar_out_count = 1;
		}
		return MACHO_AKS_IO_SUCCESS;
	}
}
