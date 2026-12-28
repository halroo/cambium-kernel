// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin /dev/nsmb cloning control device and smbfs VFS mount integration
 * backed by Linux's native SMB2/SMB3 client (fs/smb/client).
 */

#include <linux/cleanup.h>
#include <linux/cred.h>
#include <linux/ctype.h>
#include <linux/darwin.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/inet.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/macho_fs.h>
#include <linux/macho_net.h>
#include <linux/magic.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <net/sock.h>
#include <uapi/linux/mount.h>

#include "internal.h"

#define SMB_IOC_STRUCT_VERSION		170U

/* Darwin SMB virtual-circuit and capability flags (open-source apple smb). */
#define DARWIN_SMBV_SMB2		0x00000002U
#define DARWIN_SMBV_SIGNING		0x00000004U
#define DARWIN_SMBV_SMB30		0x00000800U
#define DARWIN_SMBV_ENCRYPT_PASSWORD	0x00001000U
#define DARWIN_SMBV_SMB311		0x00002000U
#define DARWIN_SMBV_GUEST_ACCESS	0x00400000U
#define DARWIN_SMBV_ANONYMOUS_ACCESS	0x00800000U

/*
 * Return standard SMB capabilities without bit 31 (SMB_CAP_EXT_SECURITY) so
 * SMBClient.framework passes NTLMv2 credentials directly via SMBIOC_SSNSETUP
 * and delegates full SMB3.1.1 authentication to the kernel SMB3 driver.
 */
#define DARWIN_SMB_RET_CAPS_DIRECT	0x0000007cU
#define DARWIN_SMB_RET_VC_FLAGS_SMB3	(DARWIN_SMBV_SMB2 | \
					 DARWIN_SMBV_SIGNING | \
					 DARWIN_SMBV_SMB30 | \
					 DARWIN_SMBV_ENCRYPT_PASSWORD)

#define DARWIN_SMB2_SHARE_TYPE_DISK	1U
#define DARWIN_SMB2_SHARE_TYPE_PIPE	2U
#define DARWIN_SMB_SHARE_ATTRS_DEFAULT	0x0000002eU

/* Darwin /dev/nsmb ('n', 101..140) ioctl commands (SMBClient 6.0.1 / 25G342). */
#define DARWIN_SMBIOC_AUTH_INFO		0xc0386e65U
#define DARWIN_SMBIOC_AUTH_INFO_ALT	0xc0386e66U
#define DARWIN_SMBIOC_FIND_VC		0xc4386e69U
#define DARWIN_SMBIOC_NTWRK_IDENTITY	0x81e06e6aU
#define DARWIN_SMBIOC_NEGOTIATE		0xc4386e6dU
#define DARWIN_SMBIOC_SSNSETUP		0x83406e6eU
#define DARWIN_SMBIOC_TCON		0xc1106e6fU
#define DARWIN_SMBIOC_TDIS		0x81106e70U
#define DARWIN_SMBIOC_SESSSTATE		0x40026e72U
#define DARWIN_SMBIOC_CANCEL_SESSION	0x40026e73U
#define DARWIN_SMBIOC_VC_PROPERTIES	0xc3286e74U
#define DARWIN_SMBIOC_GET_OS_LANMAN	0x42006e75U
#define DARWIN_SMBIOC_CHECK_SUBMOUNT	0xc0206e76U
#define DARWIN_SMBIOC_SHARE_PROPERTIES	0xc0186e7dU
#define DARWIN_SMBIOC_NIC_INFO		0x80186e7fU
#define DARWIN_SMBIOC_GET_NOTIFIER_PID	0x40046e81U
#define DARWIN_SMBIOC_CLIENT_INFO	0xde106e83U
#define DARWIN_SMBIOC_MULTICHANNEL_CFG	0xc0206e84U

/* Darwin smbfs ('z') fsctl commands. */
#define DARWIN_SMBFS_FSCTL_BRL		0xc0287a11U
#define DARWIN_SMBFS_FSCTL_UNIQUE_ID	0xc5987a13U
#define DARWIN_SMBFS_FSCTL_VC_SOCKADDR	0x40807a14U
#define DARWIN_SMBFS_FSCTL_BRL2		0xc0387a17U
#define DARWIN_SMBFS_FSCTL_VC_SOCKADDR2	0x40907a1eU

#define DARWIN_SMBFS_GET_ACCESS_INFO	1
#define DARWIN_SMB_CONNECTED_BY_USER	0
#define DARWIN_SMB_CONNECTED_BY_GUEST	1
#define DARWIN_SMB_CONNECTED_BY_ANON	2

#define DARWIN_EEXIST			17
#define DARWIN_ENOENT			2

#define CIFS_MAGIC_NUMBER		0xff534d42UL
#define SMB2_MAGIC_NUMBER		0xfe534d42UL

struct darwin_sockaddr_in {
	u8 sin_len;
	u8 sin_family;
	__be16 sin_port;
	struct in_addr sin_addr;
	u8 sin_zero[8];
};

struct darwin_sockaddr_in6 {
	u8 sin6_len;
	u8 sin6_family;
	__be16 sin6_port;
	__be32 sin6_flowinfo;
	struct in6_addr sin6_addr;
	u32 sin6_scope_id;
};

struct darwin_smbioc_ossn {
	u32 ioc_reconnect_wait_time;
	u32 ioc_owner;
	char ioc_srvname[256];
	char ioc_localname[16];
};

struct darwin_smbioc_negotiate {
	u32 ioc_version;
	u32 ioc_extra_flags;
	u32 ioc_ret_caps;
	u32 ioc_ret_vc_flags;
	s32 ioc_saddr_len;
	s32 ioc_laddr_len;
	u32 ioc_ntstatus;
	u32 ioc_errno;
	u8 ioc_client_guid[16];
	u64 ioc_saddr;
	u64 ioc_laddr;
	u32 ioc_userflags;
	u32 ioc_max_client_size;
	u32 ioc_max_target_size;
	u32 ioc_pad0;
	struct darwin_smbioc_ossn ioc_ssn;
	char ioc_user[136];
	u32 ioc_negotiate_token_len;
	u32 ioc_pad1;
	u64 ioc_negotiate_token;
	s32 ioc_max_resp_timeout;
	u32 ioc_pad2;
	u64 ioc_reserved;
	u8 ioc_ext[0x228];
};

static_assert(sizeof(struct darwin_smbioc_negotiate) == 0x438);
static_assert(offsetof(struct darwin_smbioc_negotiate, ioc_saddr) == 0x30);
static_assert(offsetof(struct darwin_smbioc_negotiate, ioc_ssn) == 0x50);
static_assert(offsetof(struct darwin_smbioc_negotiate, ioc_ssn.ioc_srvname) == 0x58);
static_assert(offsetof(struct darwin_smbioc_negotiate, ioc_negotiate_token_len) == 0x1f0);
static_assert(offsetof(struct darwin_smbioc_negotiate, ioc_negotiate_token) == 0x1f8);

struct darwin_smbioc_setup {
	u32 ioc_version;
	u32 ioc_userflags;
	u32 ioc_gss_client_nt;
	u32 ioc_gss_client_size;
	u64 ioc_gss_client_name;
	u32 ioc_gss_target_nt;
	u32 ioc_gss_target_size;
	u64 ioc_gss_target_name;
	char ioc_user[136];
	char ioc_password[136];
	char ioc_domain[256];
	u64 ioc_reserved;
	u8 ioc_ext[0x100];
};

static_assert(sizeof(struct darwin_smbioc_setup) == 0x340);
static_assert(offsetof(struct darwin_smbioc_setup, ioc_user) == 0x28);
static_assert(offsetof(struct darwin_smbioc_setup, ioc_password) == 0xb0);
static_assert(offsetof(struct darwin_smbioc_setup, ioc_domain) == 0x138);

struct darwin_smbioc_share {
	u32 ioc_version;
	u32 ioc_optional_support;
	u16 ioc_fstype;
	u16 ioc_pad[3];
	char ioc_share[248];
	u64 ioc_reserved;
};

static_assert(sizeof(struct darwin_smbioc_share) == 0x110);
static_assert(offsetof(struct darwin_smbioc_share, ioc_share) == 0x10);

struct darwin_smbioc_vc_properties {
	u32 ioc_version;
	u32 ioc_reserved;
	u32 uid;
	u32 smb1_caps;
	u32 smb2_caps;
	u32 smb3_pad;
	u64 flags;
	u64 misc_flags;
	u32 hflags;
	u32 hflags2;
	u64 txmax;
	u64 rxmax;
	u64 wxmax;
	u8 tail[0x2e0];
};

static_assert(sizeof(struct darwin_smbioc_vc_properties) == 0x328);
static_assert(offsetof(struct darwin_smbioc_vc_properties, flags) == 0x18);
static_assert(offsetof(struct darwin_smbioc_vc_properties, wxmax) == 0x40);

struct darwin_smbioc_share_properties {
	u32 ioc_version;
	u32 ioc_reserved;
	u32 share_caps;
	u32 share_flags;
	u32 share_type;
	u32 attributes;
};

static_assert(sizeof(struct darwin_smbioc_share_properties) == 0x18);

struct darwin_smbioc_os_lanman {
	char native_os[256];
	char native_lanman[256];
};

static_assert(sizeof(struct darwin_smbioc_os_lanman) == 0x200);

/* macOS 25G342 (SMBClient 6.0.1) smb_mount_args with 64-bit altflags. */
struct darwin_smb_mount_args {
	s32 version;
	s32 dev;
	u64 altflags;
	s32 kernel_log_level;
	u32 uid;
	u32 gid;
	u16 file_mode;
	u16 dir_mode;
	u32 path_len;
	s32 unique_id_len;
	char path[1024];
	char url_fromname[1024];
	u8 unique_id[1280];
	char volume_name[1024];
	u8 tail[0x8a0];
};

static_assert(sizeof(struct darwin_smb_mount_args) == 0x19c8);
static_assert(offsetof(struct darwin_smb_mount_args, path) == 0x28);
static_assert(offsetof(struct darwin_smb_mount_args, url_fromname) == 0x428);
static_assert(offsetof(struct darwin_smb_mount_args, unique_id) == 0x828);
static_assert(offsetof(struct darwin_smb_mount_args, volume_name) == 0xd28);

struct darwin_unique_smb_share_id {
	s32 connection_type;
	s32 flags;
	s32 error;
	s32 unique_id_len;
	u8 unique_id[1280];
	char user[136];
};

static_assert(sizeof(struct darwin_unique_smb_share_id) == 0x598);

struct macho_nsmb_dev {
	struct mutex lock;
	bool negotiated;
	bool authenticated;
	bool tree_connected;
	struct sockaddr_storage kaddr;
	int kaddr_len;
	u8 darwin_saddr[128];
	u32 darwin_saddr_len;
	u32 userflags;
	char srvname[256];
	char user[136];
	char password[136];
	char domain[256];
	char share[248];
};

struct macho_smb_mount_info {
	struct list_head list;
	const struct super_block *sb;
	dev_t s_dev;
	u32 userflags;
	s32 unique_id_len;
	u32 darwin_saddr_len;
	u8 darwin_saddr[128];
	u8 unique_id[1280];
	char user[136];
	char volume_name[256];
	char url_fromname[1024];
};

static DEFINE_SPINLOCK(macho_smb_mounts_lock);
static LIST_HEAD(macho_smb_mounts);

static bool macho_is_smb_sb(const struct super_block *sb)
{
	return sb && (sb->s_magic == SMB2_MAGIC_NUMBER ||
		      sb->s_magic == CIFS_MAGIC_NUMBER);
}

bool macho_nsmb_ioctl_supported(unsigned long request)
{
	u32 cmd = (u32)request;
	u32 group = (cmd >> 8) & 0xffU;
	u32 nr = cmd & 0xffU;

	return request == cmd && group == 'n' && nr >= 101U && nr <= 140U;
}

static int macho_nsmb_parse_sockaddr(const void __user *uaddr, s32 ulen,
				     struct sockaddr_storage *kaddr,
				     int *kaddr_len,
				     u8 darwin_out[128], u32 *darwin_len)
{
	u8 raw[128] = {};
	u8 family;

	if (!uaddr || ulen < 4 || ulen > (s32)sizeof(raw))
		return -EINVAL;
	if (copy_from_user(raw, uaddr, ulen))
		return -EFAULT;

	family = raw[1];
	memset(kaddr, 0, sizeof(*kaddr));

	if (family == DARWIN_AF_INET) {
		const struct darwin_sockaddr_in *dsin;
		struct sockaddr_in *sin = (struct sockaddr_in *)kaddr;

		if (ulen < (s32)sizeof(struct darwin_sockaddr_in))
			return -EINVAL;
		dsin = (const struct darwin_sockaddr_in *)raw;
		sin->sin_family = AF_INET;
		sin->sin_port = dsin->sin_port ? dsin->sin_port : htons(445);
		sin->sin_addr = dsin->sin_addr;
		*kaddr_len = sizeof(*sin);

		memcpy(darwin_out, dsin, sizeof(*dsin));
		darwin_out[0] = sizeof(*dsin);
		darwin_out[1] = DARWIN_AF_INET;
		if (!dsin->sin_port)
			((struct darwin_sockaddr_in *)darwin_out)->sin_port =
				htons(445);
		*darwin_len = sizeof(*dsin);
		return 0;
	}

	if (family == DARWIN_AF_INET6) {
		const struct darwin_sockaddr_in6 *dsin6;
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)kaddr;

		if (ulen < (s32)sizeof(struct darwin_sockaddr_in6))
			return -EINVAL;
		dsin6 = (const struct darwin_sockaddr_in6 *)raw;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = dsin6->sin6_port ? dsin6->sin6_port : htons(445);
		sin6->sin6_flowinfo = dsin6->sin6_flowinfo;
		sin6->sin6_addr = dsin6->sin6_addr;
		sin6->sin6_scope_id = dsin6->sin6_scope_id;
		*kaddr_len = sizeof(*sin6);

		memcpy(darwin_out, dsin6, sizeof(*dsin6));
		darwin_out[0] = sizeof(*dsin6);
		darwin_out[1] = DARWIN_AF_INET6;
		if (!dsin6->sin6_port)
			((struct darwin_sockaddr_in6 *)darwin_out)->sin6_port =
				htons(445);
		*darwin_len = sizeof(*dsin6);
		return 0;
	}

	return -EAFNOSUPPORT;
}

static int macho_nsmb_probe_tcp(struct sockaddr_storage *kaddr, int kaddr_len)
{
	struct net *net = current->nsproxy ? current->nsproxy->net_ns : &init_net;
	struct socket *sock = NULL;
	int err;

	err = sock_create_kern(net, kaddr->ss_family, SOCK_STREAM, IPPROTO_TCP,
			       &sock);
	if (err < 0)
		return err;

	if (sock->sk)
		sock->sk->sk_sndtimeo = msecs_to_jiffies(5000);
	err = kernel_connect(sock, (struct sockaddr_unsized *)kaddr,
			     kaddr_len, 0);
	sock_release(sock);
	return err;
}

int macho_smbfs_mount_volume(struct path *target, u32 flags,
			     const void __user *data);
bool macho_smbfs_statfs_source(const struct super_block *sb, char *out,
			       size_t cap);
bool macho_smbfs_volume_label(const struct super_block *sb, char *out,
			      size_t cap);
int macho_smbfs_fsctl(const struct path *path, u32 cmd, void __user *data);

static int macho_nsmb_open(struct inode *inode, struct file *file)
{
	struct macho_nsmb_dev *dev;

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;
	mutex_init(&dev->lock);
	file->private_data = dev;
	return 0;
}

static int macho_nsmb_release(struct inode *inode, struct file *file)
{
	struct macho_nsmb_dev *dev = file->private_data;

	if (dev) {
		mutex_destroy(&dev->lock);
		kfree_sensitive(dev);
	}
	return 0;
}

static long macho_nsmb_ioctl_negotiate(struct macho_nsmb_dev *dev,
				       void __user *uarg, bool find_only)
{
	struct darwin_smbioc_negotiate *neg __free(kfree) = NULL;
	struct sockaddr_storage kaddr;
	u8 darwin_saddr[128];
	u32 darwin_saddr_len = 0;
	int kaddr_len = 0;
	int err;

	neg = kmalloc(sizeof(*neg), GFP_KERNEL);
	if (!neg)
		return -ENOMEM;
	if (copy_from_user(neg, uarg, sizeof(*neg)))
		return -EFAULT;
	if (neg->ioc_version != SMB_IOC_STRUCT_VERSION)
		return -EINVAL;

	if (find_only) {
		neg->ioc_errno = DARWIN_ENOENT;
		if (copy_to_user(uarg, neg, sizeof(*neg)))
			return -EFAULT;
		return -ENOENT;
	}

	err = macho_nsmb_parse_sockaddr(u64_to_user_ptr(neg->ioc_saddr),
					neg->ioc_saddr_len, &kaddr, &kaddr_len,
					darwin_saddr, &darwin_saddr_len);
	if (err)
		return err;

	err = macho_nsmb_probe_tcp(&kaddr, kaddr_len);
	if (err)
		return err;

	scoped_guard(mutex, &dev->lock) {
		dev->kaddr = kaddr;
		dev->kaddr_len = kaddr_len;
		memcpy(dev->darwin_saddr, darwin_saddr, sizeof(darwin_saddr));
		dev->darwin_saddr_len = darwin_saddr_len;
		neg->ioc_ssn.ioc_srvname[sizeof(neg->ioc_ssn.ioc_srvname) - 1] = '\0';
		strscpy(dev->srvname, neg->ioc_ssn.ioc_srvname,
			sizeof(dev->srvname));
		neg->ioc_user[sizeof(neg->ioc_user) - 1] = '\0';
		if (neg->ioc_user[0])
			strscpy(dev->user, neg->ioc_user, sizeof(dev->user));
		dev->userflags = neg->ioc_userflags;
		dev->negotiated = true;
	}

	neg->ioc_ret_caps = DARWIN_SMB_RET_CAPS_DIRECT;
	neg->ioc_ret_vc_flags = DARWIN_SMB_RET_VC_FLAGS_SMB3;
	neg->ioc_ntstatus = 0;
	neg->ioc_errno = 0;
	neg->ioc_negotiate_token_len = 0;

	return copy_to_user(uarg, neg, sizeof(*neg)) ? -EFAULT : 0;
}

static long macho_nsmb_ioctl_ssnsetup(struct macho_nsmb_dev *dev,
				      const void __user *uarg)
{
	struct darwin_smbioc_setup *setup;
	long ret = 0;

	setup = kmalloc(sizeof(*setup), GFP_KERNEL);
	if (!setup)
		return -ENOMEM;
	if (copy_from_user(setup, uarg, sizeof(*setup))) {
		ret = -EFAULT;
		goto out;
	}
	if (setup->ioc_version != SMB_IOC_STRUCT_VERSION) {
		ret = -EINVAL;
		goto out;
	}

	setup->ioc_user[sizeof(setup->ioc_user) - 1] = '\0';
	setup->ioc_password[sizeof(setup->ioc_password) - 1] = '\0';
	setup->ioc_domain[sizeof(setup->ioc_domain) - 1] = '\0';

	scoped_guard(mutex, &dev->lock) {
		if (!dev->negotiated) {
			ret = -ENOTCONN;
			goto out;
		}
		dev->userflags = setup->ioc_userflags;
		strscpy(dev->user, setup->ioc_user, sizeof(dev->user));
		strscpy(dev->password, setup->ioc_password,
			sizeof(dev->password));
		strscpy(dev->domain, setup->ioc_domain, sizeof(dev->domain));
		dev->authenticated = true;
	}

out:
	kfree_sensitive(setup);
	return ret;
}

static long macho_nsmb_ioctl_tcon(struct macho_nsmb_dev *dev,
				  void __user *uarg)
{
	struct darwin_smbioc_share *sh __free(kfree) = NULL;

	sh = kmalloc(sizeof(*sh), GFP_KERNEL);
	if (!sh)
		return -ENOMEM;
	if (copy_from_user(sh, uarg, sizeof(*sh)))
		return -EFAULT;
	if (sh->ioc_version != SMB_IOC_STRUCT_VERSION)
		return -EINVAL;

	sh->ioc_share[sizeof(sh->ioc_share) - 1] = '\0';
	if (!sh->ioc_share[0])
		return -EINVAL;

	scoped_guard(mutex, &dev->lock) {
		if (!dev->negotiated)
			return -ENOTCONN;
		strscpy(dev->share, sh->ioc_share, sizeof(dev->share));
		dev->tree_connected = true;
	}

	sh->ioc_optional_support = 0;
	sh->ioc_fstype = 0;
	return copy_to_user(uarg, sh, sizeof(*sh)) ? -EFAULT : 0;
}

static long macho_nsmb_ioctl_tdis(struct macho_nsmb_dev *dev,
				  const void __user *uarg)
{
	u32 version = 0;

	if (uarg && copy_from_user(&version, uarg, sizeof(version)))
		return -EFAULT;
	if (uarg && version != SMB_IOC_STRUCT_VERSION)
		return -EINVAL;

	scoped_guard(mutex, &dev->lock)
		dev->tree_connected = false;
	return 0;
}

static long macho_nsmb_ioctl_vc_props(struct macho_nsmb_dev *dev,
				      void __user *uarg)
{
	struct darwin_smbioc_vc_properties *props __free(kfree) = NULL;
	u64 vc_flags = DARWIN_SMB_RET_VC_FLAGS_SMB3 | DARWIN_SMBV_SMB311;

	props = kzalloc(sizeof(*props), GFP_KERNEL);
	if (!props)
		return -ENOMEM;
	if (copy_from_user(&props->ioc_version, uarg,
			   sizeof(props->ioc_version)))
		return -EFAULT;
	if (props->ioc_version != SMB_IOC_STRUCT_VERSION)
		return -EINVAL;

	scoped_guard(mutex, &dev->lock)
		vc_flags |= dev->userflags &
			    (DARWIN_SMBV_GUEST_ACCESS |
			     DARWIN_SMBV_ANONYMOUS_ACCESS);

	props->uid = from_kuid_munged(current_user_ns(), current_euid());
	props->smb1_caps = DARWIN_SMB_RET_CAPS_DIRECT;
	props->smb2_caps = 0x3fU;
	props->flags = vc_flags;
	props->txmax = SZ_1M;
	props->rxmax = SZ_1M;
	props->wxmax = SZ_1M;
	return copy_to_user(uarg, props, sizeof(*props)) ? -EFAULT : 0;
}

static long macho_nsmb_ioctl_share_props(struct macho_nsmb_dev *dev,
					 void __user *uarg)
{
	struct darwin_smbioc_share_properties props = {};
	bool is_ipc = false;

	if (copy_from_user(&props, uarg, sizeof(props)))
		return -EFAULT;
	if (props.ioc_version != SMB_IOC_STRUCT_VERSION)
		return -EINVAL;

	scoped_guard(mutex, &dev->lock)
		is_ipc = !strcasecmp(dev->share, "IPC$");

	props.share_caps = 0;
	props.share_flags = 0;
	props.share_type = is_ipc ? DARWIN_SMB2_SHARE_TYPE_PIPE :
				    DARWIN_SMB2_SHARE_TYPE_DISK;
	props.attributes = is_ipc ? 0 : DARWIN_SMB_SHARE_ATTRS_DEFAULT;
	return copy_to_user(uarg, &props, sizeof(props)) ? -EFAULT : 0;
}

static long macho_nsmb_unlocked_ioctl(struct file *file, unsigned int cmd,
				      unsigned long arg)
{
	struct macho_nsmb_dev *dev = file->private_data;
	void __user *uarg = (void __user *)arg;

	if (!dev)
		return -EBADF;

	switch (cmd) {
	case DARWIN_SMBIOC_FIND_VC:
		return macho_nsmb_ioctl_negotiate(dev, uarg, true);
	case DARWIN_SMBIOC_NEGOTIATE:
		return macho_nsmb_ioctl_negotiate(dev, uarg, false);
	case DARWIN_SMBIOC_SSNSETUP:
		return macho_nsmb_ioctl_ssnsetup(dev, uarg);
	case DARWIN_SMBIOC_TCON:
		return macho_nsmb_ioctl_tcon(dev, uarg);
	case DARWIN_SMBIOC_TDIS:
		return macho_nsmb_ioctl_tdis(dev, uarg);
	case DARWIN_SMBIOC_SESSSTATE: {
		u16 state = 2; /* SMBIOD_ST_VCACTIVE */

		return put_user(state, (u16 __user *)uarg);
	}
	case DARWIN_SMBIOC_CANCEL_SESSION: {
		u16 dummy = 0;

		return put_user(dummy, (u16 __user *)uarg);
	}
	case DARWIN_SMBIOC_VC_PROPERTIES:
		return macho_nsmb_ioctl_vc_props(dev, uarg);
	case DARWIN_SMBIOC_GET_OS_LANMAN: {
		struct darwin_smbioc_os_lanman *lm __free(kfree) = NULL;

		lm = kzalloc(sizeof(*lm), GFP_KERNEL);
		if (!lm)
			return -ENOMEM;
		strscpy(lm->native_os, "SMB 3.1.1", sizeof(lm->native_os));
		strscpy(lm->native_lanman, "SMB 3.1.1",
			sizeof(lm->native_lanman));
		return copy_to_user(uarg, lm, sizeof(*lm)) ? -EFAULT : 0;
	}
	case DARWIN_SMBIOC_SHARE_PROPERTIES:
		return macho_nsmb_ioctl_share_props(dev, uarg);
	case DARWIN_SMBIOC_CHECK_SUBMOUNT: {
		u8 sub[32];

		if (copy_from_user(sub, uarg, sizeof(sub)))
			return -EFAULT;
		if (*(const u32 *)sub != SMB_IOC_STRUCT_VERSION)
			return -EINVAL;
		memset(sub + 24, 0, 8);
		return copy_to_user(uarg, sub, sizeof(sub)) ? -EFAULT : 0;
	}
	case DARWIN_SMBIOC_NIC_INFO: {
		u8 nic_info[24];

		return copy_from_user(nic_info, uarg, sizeof(nic_info)) ?
		       -EFAULT : 0;
	}
	case DARWIN_SMBIOC_GET_NOTIFIER_PID: {
		s32 pid = task_tgid_vnr(current);

		return put_user(pid, (s32 __user *)uarg);
	}
	case DARWIN_SMBIOC_CLIENT_INFO: {
		u32 version = 0;

		if (copy_from_user(&version,
				   (const u8 __user *)uarg + 0x1e00,
				   sizeof(version)))
			return -EFAULT;
		return version == SMB_IOC_STRUCT_VERSION ? 0 : -EINVAL;
	}
	case DARWIN_SMBIOC_MULTICHANNEL_CFG:
	case DARWIN_SMBIOC_NTWRK_IDENTITY:
	case DARWIN_SMBIOC_AUTH_INFO:
	case DARWIN_SMBIOC_AUTH_INFO_ALT: {
		u32 version = 0;

		if (copy_from_user(&version, uarg, sizeof(version)))
			return -EFAULT;
		return version == SMB_IOC_STRUCT_VERSION ? 0 : -EINVAL;
	}
	default:
		if (macho_nsmb_ioctl_supported(cmd)) {
			u32 len = (cmd >> 16) & 0x1fffU;

			if (len && !access_ok(uarg, len))
				return -EFAULT;
			return -ENOTSUPP;
		}
		return -ENOTTY;
	}
}

static const struct file_operations macho_nsmb_fops = {
	.owner		= THIS_MODULE,
	.open		= macho_nsmb_open,
	.release	= macho_nsmb_release,
	.unlocked_ioctl	= macho_nsmb_unlocked_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

static struct miscdevice macho_nsmb_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "nsmb",
	.fops	= &macho_nsmb_fops,
	.mode	= 0666,
};

static struct miscdevice macho_nsmb0_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "nsmb0",
	.fops	= &macho_nsmb_fops,
	.mode	= 0666,
};

static int macho_smb_append_escaped(char *dst, size_t cap, size_t *off,
				    const char *key, const char *val)
{
	int n;

	n = scnprintf(dst + *off, cap - *off, "%s%s=", *off ? "," : "", key);
	if (n <= 0 || *off + n >= cap - 1)
		return -ENAMETOOLONG;
	*off += n;

	for (const char *p = val; *p; p++) {
		if (*p == '\n' || *p == '\r')
			return -EINVAL;
		if (*p == ',') {
			if (*off + 2 >= cap - 1)
				return -ENAMETOOLONG;
			dst[(*off)++] = ',';
			dst[(*off)++] = ',';
		} else {
			if (*off + 1 >= cap - 1)
				return -ENAMETOOLONG;
			dst[(*off)++] = *p;
		}
	}
	dst[*off] = '\0';
	return 0;
}

static void macho_smb_sanitize_host(const char *in, const char *fallback_ip,
				    char *out, size_t cap)
{
	const char *s = in;
	size_t i = 0;

	if (!s || !s[0]) {
		strscpy(out, fallback_ip, cap);
		return;
	}
	if (*s == '[')
		s++;
	while (*s && *s != ']' && *s != '/' && *s != '\\' && i + 1 < cap) {
		/* Strip :port from IPv4/DNS srvname; replace ':' in IPv6 UNC. */
		if (*s == ':') {
			if (!strchr(s + 1, ':'))
				break;
			out[i++] = '-';
			s++;
			continue;
		}
		out[i++] = *s++;
	}
	out[i] = '\0';
	if (!out[0])
		strscpy(out, fallback_ip, cap);
}

static unsigned long macho_smb_ms_flags(u32 darwin_flags)
{
	unsigned long native = 0;

	if (darwin_flags & 0x00000001U)
		native |= MS_RDONLY;
	if (darwin_flags & 0x00000002U)
		native |= MS_SYNCHRONOUS;
	if (darwin_flags & 0x00000004U)
		native |= MS_NOEXEC;
	if (darwin_flags & 0x00000008U)
		native |= MS_NOSUID;
	if (darwin_flags & 0x00000010U)
		native |= MS_NODEV;
	if (darwin_flags & 0x10000000U)
		native |= MS_NOATIME;
	return native;
}

static void macho_smb_record_mount(const struct path *target,
				   const struct darwin_smb_mount_args *args,
				   const char *fallback_url,
				   const char *share_name,
				   const char *user_name,
				   u32 userflags,
				   const u8 darwin_saddr[128],
				   u32 darwin_saddr_len)
{
	struct path mounted __free(path_put) = *target;
	struct macho_smb_mount_info *info, *iter, *tmp;
	struct super_block *sb;

	path_get(&mounted);
	while (follow_down_one(&mounted))
		;
	sb = mounted.mnt->mnt_sb;
	if (!macho_is_smb_sb(sb))
		return;

	info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return;

	info->sb = sb;
	info->s_dev = sb->s_dev;
	info->userflags = userflags;
	info->darwin_saddr_len = min_t(u32, darwin_saddr_len,
				       sizeof(info->darwin_saddr));
	memcpy(info->darwin_saddr, darwin_saddr, info->darwin_saddr_len);

	if (args->unique_id_len > 0 &&
	    args->unique_id_len <= (s32)sizeof(info->unique_id)) {
		info->unique_id_len = args->unique_id_len;
		memcpy(info->unique_id, args->unique_id, args->unique_id_len);
	}
	strscpy(info->user, user_name, sizeof(info->user));
	strscpy(info->volume_name,
		args->volume_name[0] ? args->volume_name : share_name,
		sizeof(info->volume_name));
	strscpy(info->url_fromname,
		args->url_fromname[0] ? args->url_fromname : fallback_url,
		sizeof(info->url_fromname));

	guard(spinlock)(&macho_smb_mounts_lock);
	list_for_each_entry_safe(iter, tmp, &macho_smb_mounts, list) {
		if (iter->sb == sb || iter->s_dev == sb->s_dev) {
			list_del(&iter->list);
			kfree(iter);
		}
	}
	list_add(&info->list, &macho_smb_mounts);
}

int macho_smbfs_mount_volume(struct path *target, u32 flags,
			     const void __user *data)
{
	struct darwin_smb_mount_args *args __free(kfree) = NULL;
	char *unc __free(kfree) = NULL;
	char *opts = NULL;
	struct sockaddr_storage kaddr;
	u8 darwin_saddr[128] = {};
	u32 darwin_saddr_len = 0;
	u32 userflags = 0;
	char srvname[256] = {};
	char share[248] = {};
	char user[136] = {};
	char password[136] = {};
	char domain[256] = {};
	char ip_str[INET6_ADDRSTRLEN + 8] = {};
	char host_unc[256] = {};
	u16 port = 445, fmode, dmode;
	kuid_t kuid;
	kgid_t kgid;
	uid_t uid;
	gid_t gid;
	size_t off = 0;
	int ret;

	if (!data)
		return -EINVAL;

	args = kmalloc(sizeof(*args), GFP_KERNEL);
	unc = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!args || !unc)
		return -ENOMEM;

	if (copy_from_user(args, data, sizeof(*args)))
		return -EFAULT;
	if (args->version != (s32)SMB_IOC_STRUCT_VERSION || args->dev < 0)
		return -EINVAL;

	args->path[sizeof(args->path) - 1] = '\0';
	args->url_fromname[sizeof(args->url_fromname) - 1] = '\0';
	args->volume_name[sizeof(args->volume_name) - 1] = '\0';

	{
		CLASS(fd, f)(args->dev);
		struct macho_nsmb_dev *nsmb;

		if (fd_empty(f) || fd_file(f)->f_op != &macho_nsmb_fops)
			return -EBADF;
		nsmb = fd_file(f)->private_data;
		if (!nsmb)
			return -EBADF;

		scoped_guard(mutex, &nsmb->lock) {
			if (!nsmb->negotiated || !nsmb->share[0])
				return -ENOTCONN;
			kaddr = nsmb->kaddr;
			memcpy(darwin_saddr, nsmb->darwin_saddr,
			       sizeof(darwin_saddr));
			darwin_saddr_len = nsmb->darwin_saddr_len;
			userflags = nsmb->userflags;
			strscpy(srvname, nsmb->srvname, sizeof(srvname));
			strscpy(share, nsmb->share, sizeof(share));
			strscpy(user, nsmb->user, sizeof(user));
			strscpy(password, nsmb->password, sizeof(password));
			strscpy(domain, nsmb->domain, sizeof(domain));
		}
	}

	if (kaddr.ss_family == AF_INET) {
		const struct sockaddr_in *sin =
			(const struct sockaddr_in *)&kaddr;

		snprintf(ip_str, sizeof(ip_str), "%pI4", &sin->sin_addr);
		port = ntohs(sin->sin_port) ?: 445;
	} else if (kaddr.ss_family == AF_INET6) {
		const struct sockaddr_in6 *sin6 =
			(const struct sockaddr_in6 *)&kaddr;

		snprintf(ip_str, sizeof(ip_str), "%pI6c", &sin6->sin6_addr);
		port = ntohs(sin6->sin6_port) ?: 445;
	} else {
		ret = -EAFNOSUPPORT;
		goto out_sensitive;
	}

	macho_smb_sanitize_host(srvname, ip_str, host_unc, sizeof(host_unc));
	if (args->path_len > 0 && args->path[0]) {
		char *sub = args->path;

		for (char *p = sub; *p; p++) {
			if (*p == '\\')
				*p = '/';
		}
		while (*sub == '/')
			sub++;
		if (*sub)
			snprintf(unc, PATH_MAX, "//%s/%s/%s",
				 host_unc, share, sub);
		else
			snprintf(unc, PATH_MAX, "//%s/%s", host_unc, share);
	} else {
		snprintf(unc, PATH_MAX, "//%s/%s", host_unc, share);
	}

	kuid = make_kuid(current_user_ns(), args->uid);
	if (!uid_valid(kuid))
		kuid = current_fsuid();
	kgid = make_kgid(current_user_ns(), args->gid);
	if (!gid_valid(kgid))
		kgid = current_fsgid();
	uid = from_kuid(&init_user_ns, kuid);
	gid = from_kgid(&init_user_ns, kgid);

	fmode = (args->file_mode & 0777U) ?: 0755U;
	dmode = (args->dir_mode & 0777U) ?: 0755U;

	opts = (char *)__get_free_page(GFP_KERNEL);
	if (!opts) {
		ret = -ENOMEM;
		goto out_sensitive;
	}

	off = scnprintf(opts, PAGE_SIZE,
			"vers=default,ip=%s,port=%u,uid=%u,gid=%u,forceuid,forcegid,"
			"file_mode=0%03o,dir_mode=0%03o,iocharset=utf8,"
			"user_xattr,mfsymlinks,noperm,mapposix",
			ip_str, port, uid, gid, fmode, dmode);

	if (userflags & DARWIN_SMBV_ANONYMOUS_ACCESS) {
		ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
					       "username", "");
		if (!ret)
			ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
						       "password", "");
	} else if (userflags & DARWIN_SMBV_GUEST_ACCESS) {
		ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
					       "username",
					       user[0] ? user : "guest");
		if (!ret)
			ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
						       "password", "");
	} else {
		ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
					       "username", user);
		if (!ret)
			ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
						       "password", password);
		if (!ret && domain[0])
			ret = macho_smb_append_escaped(opts, PAGE_SIZE, &off,
						       "domain", domain);
	}
	if (ret)
		goto out_free_opts;

	ret = path_mount(unc, target, "smb3", macho_smb_ms_flags(flags), opts);
	if (!ret)
		macho_smb_record_mount(target, args, unc, share, user,
				       userflags, darwin_saddr,
				       darwin_saddr_len);

out_free_opts:
	memzero_explicit(opts, PAGE_SIZE);
	free_page((unsigned long)opts);
out_sensitive:
	memzero_explicit(password, sizeof(password));
	return ret;
}

bool macho_smbfs_statfs_source(const struct super_block *sb, char *out,
			       size_t cap)
{
	const struct macho_smb_mount_info *iter;

	if (!macho_is_smb_sb(sb) || !cap)
		return false;

	scoped_guard(spinlock, &macho_smb_mounts_lock) {
		list_for_each_entry(iter, &macho_smb_mounts, list) {
			if (iter->sb == sb && iter->s_dev == sb->s_dev) {
				strscpy(out, iter->url_fromname, cap);
				return true;
			}
		}
	}
	strscpy(out, "//smb/share", cap);
	return true;
}

bool macho_smbfs_volume_label(const struct super_block *sb, char *out,
			      size_t cap)
{
	const struct macho_smb_mount_info *iter;

	if (!macho_is_smb_sb(sb) || !cap)
		return false;

	scoped_guard(spinlock, &macho_smb_mounts_lock) {
		list_for_each_entry(iter, &macho_smb_mounts, list) {
			if (iter->sb == sb && iter->s_dev == sb->s_dev) {
				strscpy(out, iter->volume_name, cap);
				return true;
			}
		}
	}
	strscpy(out, "SMB Share", cap);
	return true;
}

int macho_smbfs_fsctl(const struct path *path, u32 cmd, void __user *data)
{
	const struct super_block *sb;

	if (!path || !path->mnt)
		return -EINVAL;
	sb = path->mnt->mnt_sb;
	if (!macho_is_smb_sb(sb))
		return -ENOTTY;

	switch (cmd) {
	case DARWIN_SMBFS_FSCTL_UNIQUE_ID: {
		struct darwin_unique_smb_share_id *req __free(kfree) = NULL;
		const struct macho_smb_mount_info *iter;
		bool found = false;

		if (!data)
			return -EINVAL;
		req = kmalloc(sizeof(*req), GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (copy_from_user(req, data, sizeof(*req)))
			return -EFAULT;

		req->error = 0;
		scoped_guard(spinlock, &macho_smb_mounts_lock) {
			list_for_each_entry(iter, &macho_smb_mounts, list) {
				if (iter->sb != sb || iter->s_dev != sb->s_dev)
					continue;
				found = true;
				if ((req->flags & DARWIN_SMBFS_GET_ACCESS_INFO) ||
				    (req->unique_id_len == iter->unique_id_len &&
				     req->unique_id_len >= 0 &&
				     req->unique_id_len <= (s32)sizeof(iter->unique_id) &&
				     !memcmp(iter->unique_id, req->unique_id,
					     req->unique_id_len))) {
					if (iter->userflags & DARWIN_SMBV_GUEST_ACCESS) {
						req->connection_type =
							DARWIN_SMB_CONNECTED_BY_GUEST;
						strscpy(req->user, "Guest",
							sizeof(req->user));
					} else if (iter->userflags &
						   DARWIN_SMBV_ANONYMOUS_ACCESS) {
						req->connection_type =
							DARWIN_SMB_CONNECTED_BY_ANON;
						req->user[0] = '\0';
					} else {
						req->connection_type =
							DARWIN_SMB_CONNECTED_BY_USER;
						strscpy(req->user, iter->user,
							sizeof(req->user));
					}
					req->error = DARWIN_EEXIST;
				}
				break;
			}
		}
		if (!found && (req->flags & DARWIN_SMBFS_GET_ACCESS_INFO)) {
			req->connection_type = DARWIN_SMB_CONNECTED_BY_USER;
			req->error = DARWIN_EEXIST;
		}
		return copy_to_user(data, req, sizeof(*req)) ? -EFAULT : 0;
	}
	case DARWIN_SMBFS_FSCTL_VC_SOCKADDR:
	case DARWIN_SMBFS_FSCTL_VC_SOCKADDR2: {
		u32 out_cap = (cmd >> 16) & 0x1fffU;
		u32 dst_off = cmd == DARWIN_SMBFS_FSCTL_VC_SOCKADDR2 ? 0x10U : 0U;
		u8 saddr[144] = {};
		const struct macho_smb_mount_info *iter;
		bool have_addr = false;

		if (!data || out_cap > sizeof(saddr) || out_cap <= dst_off)
			return -EINVAL;
		scoped_guard(spinlock, &macho_smb_mounts_lock) {
			list_for_each_entry(iter, &macho_smb_mounts, list) {
				if (iter->sb == sb && iter->s_dev == sb->s_dev &&
				    iter->darwin_saddr_len > 0) {
					memcpy(saddr + dst_off,
					       iter->darwin_saddr,
					       min_t(u32, iter->darwin_saddr_len,
						     out_cap - dst_off));
					have_addr = true;
					break;
				}
			}
		}
		if (!have_addr)
			return -EINVAL;
		return copy_to_user(data, saddr, out_cap) ? -EFAULT : 0;
	}
	case DARWIN_SMBFS_FSCTL_BRL:
	case DARWIN_SMBFS_FSCTL_BRL2:
		if (d_is_dir(path->dentry))
			return -EISDIR;
		return -ENOTSUPP;
	default:
		return -ENOTTY;
	}
}

static int __init macho_smb_init(void)
{
	int err;

	err = misc_register(&macho_nsmb_miscdev);
	if (err)
		return err;
	err = misc_register(&macho_nsmb0_miscdev);
	if (err) {
		misc_deregister(&macho_nsmb_miscdev);
		return err;
	}
	return 0;
}
device_initcall(macho_smb_init);
