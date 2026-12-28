// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <crypto/sha2.h>
#include <crypto/utils.h>
#include <linux/array_size.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/hex.h>
#include <linux/macho_sandbox_ticket.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/user_namespace.h>

#include "mount.h"

/* Each prefix is part of the authenticated domain. */
static const char *const ticket_prefixes[] = {
	[MACHO_TICKET_FILE_READ] = "macho-sb-read-v1:",
	[MACHO_TICKET_FILE_READ_WRITE] = "macho-sb-rw-v1:",
	[MACHO_TICKET_DIRECTORY_READ] = "macho-sb-dir-v1:",
	[MACHO_TICKET_DIRECTORY_READ_WRITE] = "macho-sb-dir-rw-v1:",
	[MACHO_TICKET_GENERIC] = "macho-sb-generic-v1:",
	[MACHO_TICKET_MACH] = "macho-sb-mach-v1:",
	[MACHO_TICKET_IOKIT_CLASS] = "macho-sb-iokit-class-v1:",
	[MACHO_TICKET_NAMED_FILE] = "macho-sb-nf-v1:",
	[MACHO_TICKET_NAMED_DIRECTORY] = "macho-sb-nd-v1:",
};

struct ticket_scope {
	__le64 mount_namespace;
	__le64 user_namespace;
	__le64 root_mount;
	u8 bind_mode;
	u8 pad[3];
	__le32 target_pid;
	__le32 target_pidver;
};

#define TICKET_FIXED_HEX (2 * (sizeof(struct ticket_scope) + SHA256_DIGEST_SIZE))

static DEFINE_MUTEX(ticket_key_lock);
static struct hmac_sha256_key ticket_key;
static bool ticket_key_ready;

static int ticket_prepare_key(void)
{
	u8 seed[SHA256_DIGEST_SIZE];
	int ret;

	if (smp_load_acquire(&ticket_key_ready))
		return 0;

	guard(mutex)(&ticket_key_lock);
	if (ticket_key_ready)
		return 0;

	ret = wait_for_random_bytes();
	if (ret)
		return ret;
	get_random_bytes(seed, sizeof(seed));
	hmac_sha256_preparekey(&ticket_key, seed, sizeof(seed));
	memzero_explicit(seed, sizeof(seed));
	smp_store_release(&ticket_key_ready, true);
	return 0;
}

static int ticket_current_scope(const struct path *root,
				const struct macho_sandbox_ticket_bind *bind,
				struct ticket_scope *scope)
{
	u64 mount_ns, user_ns, root_mount = 0;

	if (!root || !root->mnt || !current->nsproxy || !current->nsproxy->mnt_ns)
		return -EOPNOTSUPP;

	mount_ns = current->nsproxy->mnt_ns->ns.ns_id;
	user_ns = current_user_ns()->ns.ns_id;
	if (root->dentry == root->mnt->mnt_root)
		root_mount = real_mount(root->mnt)->mnt_id_unique;
	if (!mount_ns || !user_ns || !root_mount)
		return -EOPNOTSUPP;

	memset(scope, 0, sizeof(*scope));
	scope->mount_namespace = cpu_to_le64(mount_ns);
	scope->user_namespace = cpu_to_le64(user_ns);
	scope->root_mount = cpu_to_le64(root_mount);
	if (bind && bind->mode != MACHO_TICKET_BIND_NONE) {
		if (bind->mode != MACHO_TICKET_BIND_PID &&
		    bind->mode != MACHO_TICKET_BIND_AUDIT)
			return -EINVAL;
		scope->bind_mode = bind->mode;
		scope->target_pid = cpu_to_le32(bind->pid);
		if (bind->mode == MACHO_TICKET_BIND_AUDIT)
			scope->target_pidver = cpu_to_le32(bind->pidversion);
	}
	return 0;
}

static bool ticket_valid_path(const char *path, size_t length)
{
	size_t start = 1, i;

	if (!length || length >= PATH_MAX || path[0] != '/' ||
	    memchr(path, '\0', length))
		return false;
	if (length == 1)
		return true;

	for (i = 1; i <= length; i++) {
		size_t component;

		if (i != length && path[i] != '/')
			continue;
		component = i - start;
		if (!component ||
		    (component == 1 && path[start] == '.') ||
		    (component == 2 && path[start] == '.' && path[start + 1] == '.'))
			return false;
		start = i + 1;
	}
	return true;
}

/* A two-digit lowercase hex class length separates the two raw fields. */
int macho_sandbox_named_ticket_key(const char *class, const char *name,
				   char key[MACHO_SANDBOX_NAMED_KEY_MAX])
{
	size_t class_len, name_len;

	if (!class || !name)
		return -EINVAL;
	class_len = strnlen(class, MACHO_SANDBOX_GENERIC_CLASS_MAX);
	name_len = strnlen(name, MACHO_SANDBOX_RESOURCE_NAME_MAX);
	if (!class_len || !name_len)
		return -EINVAL;
	if (class_len == MACHO_SANDBOX_GENERIC_CLASS_MAX ||
	    name_len == MACHO_SANDBOX_RESOURCE_NAME_MAX)
		return -ENAMETOOLONG;

	hex_byte_pack(key, class_len);
	memcpy(key + 2, class, class_len);
	memcpy(key + 2 + class_len, name, name_len + 1);
	return 0;
}

static size_t ticket_resource_limit(enum macho_sandbox_ticket_type type)
{
	switch (type) {
	case MACHO_TICKET_FILE_READ:
	case MACHO_TICKET_FILE_READ_WRITE:
	case MACHO_TICKET_DIRECTORY_READ:
	case MACHO_TICKET_DIRECTORY_READ_WRITE:
		return PATH_MAX;
	case MACHO_TICKET_NAMED_FILE:
	case MACHO_TICKET_NAMED_DIRECTORY:
		return MACHO_SANDBOX_FILE_KEY_MAX;
	case MACHO_TICKET_GENERIC:
		return MACHO_SANDBOX_GENERIC_CLASS_MAX;
	case MACHO_TICKET_MACH:
	case MACHO_TICKET_IOKIT_CLASS:
		return MACHO_SANDBOX_NAMED_KEY_MAX;
	}
	return 0;
}

static bool ticket_valid_resource(enum macho_sandbox_ticket_type type,
				  const char *resource, size_t length)
{
	u8 class_len;
	char prefix[2];

	if (!length || length >= ticket_resource_limit(type))
		return false;
	if (macho_sandbox_file_ticket(type))
		return ticket_valid_path(resource, length);
	if (memchr(resource, '\0', length))
		return false;
	if (type == MACHO_TICKET_GENERIC)
		return true;

	if (length < 4 || hex2bin(&class_len, resource, 1) ||
	    !class_len || class_len >= MACHO_SANDBOX_GENERIC_CLASS_MAX ||
	    length <= 2 + class_len)
		return false;
	hex_byte_pack(prefix, class_len);
	if (memcmp(prefix, resource, sizeof(prefix)))
		return false;
	if (type == MACHO_TICKET_NAMED_FILE ||
	    type == MACHO_TICKET_NAMED_DIRECTORY)
		return ticket_valid_path(resource + 2 + class_len,
					 length - 2 - class_len);
	return length - 2 - class_len < MACHO_SANDBOX_RESOURCE_NAME_MAX;
}

static int ticket_mac(const char *prefix, size_t prefix_length,
		      const struct ticket_scope *scope, const char *resource,
		      size_t length, u8 *mac)
{
	struct hmac_sha256_ctx ctx;
	int ret = ticket_prepare_key();

	if (ret)
		return ret;

	hmac_sha256_init(&ctx, &ticket_key);
	hmac_sha256_update(&ctx, (const u8 *)prefix, prefix_length);
	hmac_sha256_update(&ctx, (const u8 *)scope, sizeof(*scope));
	hmac_sha256_update(&ctx, (const u8 *)resource, length);
	hmac_sha256_final(&ctx, mac);
	return 0;
}

char *macho_sandbox_ticket_encode_bound(enum macho_sandbox_ticket_type type,
					const char *resource,
					const struct path *root,
					const struct macho_sandbox_ticket_bind *bind)
{
	u8 mac[SHA256_DIGEST_SIZE];
	struct ticket_scope scope;
	const char *prefix;
	char *token, *hex;
	size_t length, prefix_length;
	int ret;

	if (!resource || (unsigned int)type >= ARRAY_SIZE(ticket_prefixes))
		return ERR_PTR(-EINVAL);
	prefix = ticket_prefixes[type];
	prefix_length = strlen(prefix);
	length = strnlen(resource, ticket_resource_limit(type));
	if (!ticket_valid_resource(type, resource, length))
		return ERR_PTR(-EINVAL);
	if (prefix_length + TICKET_FIXED_HEX + 2 * length + 1 > MACHO_SANDBOX_TICKET_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	ret = ticket_current_scope(root, bind, &scope);
	if (ret)
		return ERR_PTR(ret);
	ret = ticket_mac(prefix, prefix_length, &scope, resource, length, mac);
	if (ret)
		return ERR_PTR(ret);

	token = kmalloc(prefix_length + TICKET_FIXED_HEX + 2 * length + 1, GFP_KERNEL);
	if (!token)
		return ERR_PTR(-ENOMEM);

	memcpy(token, prefix, prefix_length);
	hex = token + prefix_length;
	hex = bin2hex(hex, &scope, sizeof(scope));
	hex = bin2hex(hex, resource, length);
	hex = bin2hex(hex, mac, sizeof(mac));
	*hex = '\0';
	return token;
}

char *macho_sandbox_named_ticket_encode_bound(enum macho_sandbox_ticket_type type,
					      const char *class, const char *name,
					      const struct path *root,
					      const struct macho_sandbox_ticket_bind *bind)
{
	char *key;
	char *tok;
	int ret;

	if (type != MACHO_TICKET_MACH && type != MACHO_TICKET_IOKIT_CLASS)
		return ERR_PTR(-EINVAL);
	key = kmalloc(MACHO_SANDBOX_NAMED_KEY_MAX, GFP_KERNEL);
	if (!key)
		return ERR_PTR(-ENOMEM);
	ret = macho_sandbox_named_ticket_key(class, name, key);
	if (ret) {
		kfree(key);
		return ERR_PTR(ret);
	}
	tok = macho_sandbox_ticket_encode_bound(type, key, root, bind);
	kfree(key);
	return tok;
}

char *macho_sandbox_named_path_ticket_encode(bool is_dir, const char *class,
					     const char *path,
					     const struct path *root,
					     const struct macho_sandbox_ticket_bind *bind)
{
	enum macho_sandbox_ticket_type type = is_dir ?
		MACHO_TICKET_NAMED_DIRECTORY : MACHO_TICKET_NAMED_FILE;
	size_t class_len, path_len;
	char *key, *token;

	if (!class || !path)
		return ERR_PTR(-EINVAL);
	class_len = strnlen(class, MACHO_SANDBOX_GENERIC_CLASS_MAX);
	if (!class_len)
		return ERR_PTR(-EINVAL);
	if (class_len == MACHO_SANDBOX_GENERIC_CLASS_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	path_len = strnlen(path, PATH_MAX);
	if (path_len == PATH_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	key = kmalloc(2 + class_len + path_len + 1, GFP_KERNEL);
	if (!key)
		return ERR_PTR(-ENOMEM);
	hex_byte_pack(key, class_len);
	memcpy(key + 2, class, class_len);
	memcpy(key + 2 + class_len, path, path_len + 1);
	token = macho_sandbox_ticket_encode_bound(type, key, root, bind);
	kfree(key);
	return token;
}

char *macho_sandbox_ticket_decode_bound(const char *token, const struct path *root,
					enum macho_sandbox_ticket_type *type,
					struct macho_sandbox_ticket_bind *bind_out)
{
	u8 received[SHA256_DIGEST_SIZE], expected[SHA256_DIGEST_SIZE];
	struct ticket_scope encoded_scope, current_scope;
	size_t length, prefix_length, resource_length;
	const char *prefix, *hex, *p;
	unsigned int candidate;
	char *resource;
	int ret;

	if (!token || !type)
		return ERR_PTR(-EINVAL);
	length = strnlen(token, MACHO_SANDBOX_TICKET_MAX);
	if (length == MACHO_SANDBOX_TICKET_MAX)
		return ERR_PTR(-EINVAL);

	for (candidate = 0; candidate < ARRAY_SIZE(ticket_prefixes); candidate++) {
		prefix = ticket_prefixes[candidate];
		prefix_length = strlen(prefix);
		if (length >= prefix_length && !memcmp(token, prefix, prefix_length))
			break;
	}
	if (candidate == ARRAY_SIZE(ticket_prefixes))
		return ERR_PTR(-EINVAL);

	if (length < prefix_length + TICKET_FIXED_HEX + 2)
		return ERR_PTR(-EINVAL);
	resource_length = length - prefix_length - TICKET_FIXED_HEX;
	if (resource_length % 2)
		return ERR_PTR(-EINVAL);
	resource_length /= 2;
	if (resource_length >= ticket_resource_limit(candidate))
		return ERR_PTR(-EINVAL);

	hex = token + prefix_length;
	for (p = hex; *p; p++)
		if ((*p < '0' || *p > '9') && (*p < 'a' || *p > 'f'))
			return ERR_PTR(-EINVAL);

	resource = kmalloc(resource_length + 1, GFP_KERNEL);
	if (!resource)
		return ERR_PTR(-ENOMEM);

	ret = -EINVAL;
	if (hex2bin((u8 *)&encoded_scope, hex, sizeof(encoded_scope)) ||
	    hex2bin((u8 *)resource, hex + 2 * sizeof(encoded_scope), resource_length) ||
	    hex2bin(received, hex + 2 * (sizeof(encoded_scope) + resource_length),
		    sizeof(received)) ||
	    !ticket_valid_resource(candidate, resource, resource_length))
		goto invalid;
	resource[resource_length] = '\0';

	if (encoded_scope.bind_mode != MACHO_TICKET_BIND_NONE &&
	    encoded_scope.bind_mode != MACHO_TICKET_BIND_PID &&
	    encoded_scope.bind_mode != MACHO_TICKET_BIND_AUDIT)
		goto invalid;
	if (encoded_scope.pad[0] || encoded_scope.pad[1] || encoded_scope.pad[2])
		goto invalid;

	ret = ticket_mac(prefix, prefix_length, &encoded_scope, resource, resource_length,
			 expected);
	if (ret)
		goto invalid;
	ret = -EACCES;
	if (crypto_memneq(received, expected, sizeof(received)))
		goto invalid;
	ret = ticket_current_scope(root, NULL, &current_scope);
	if (ret)
		goto invalid;
	if (encoded_scope.mount_namespace != current_scope.mount_namespace ||
	    encoded_scope.user_namespace != current_scope.user_namespace ||
	    encoded_scope.root_mount != current_scope.root_mount) {
		ret = -EACCES;
		goto invalid;
	}

	if (bind_out) {
		bind_out->mode = encoded_scope.bind_mode;
		bind_out->pid = le32_to_cpu(encoded_scope.target_pid);
		bind_out->pidversion = le32_to_cpu(encoded_scope.target_pidver);
	}
	*type = candidate;
	return resource;

invalid:
	kfree(resource);
	return ERR_PTR(ret);
}
