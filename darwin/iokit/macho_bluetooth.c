// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* A live HCI user channel and its published H4 terminal form one provider.
 * The descriptor is owned by the bridge. Its last close also handles failure
 * of the userspace provider without polling sysfs on IOKit lookups.
 */
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/magic.h>
#include <linux/major.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/user_namespace.h>
#include <net/bluetooth/bluetooth.h>
#include <net/bluetooth/hci_sock.h>
#include <net/sock.h>

#include "macho_bluetooth.h"

static DEFINE_MUTEX(provider_lock);
static struct file *active_provider;
static u64 next_cookie, active_cookie;

u64 macho_bluetooth_cookie(void)
{
	return READ_ONCE(active_cookie);
}

static int check_terminal(const char *name, struct inode *slave)
{
	struct path path;
	int ret;

	ret = kern_path(name, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	ret = d_inode(path.dentry) == slave ? 0 : -ENODEV;
	path_put(&path);
	return ret;
}

static int check_bridge(int hci_fd, int slave_fd)
{
	struct sockaddr_storage addr;
	struct sockaddr_hci *hci = (struct sockaddr_hci *)&addr;
	struct socket *sock;
	struct inode *slave;
	int ret;

	CLASS(fd, channel)(hci_fd);
	CLASS(fd, terminal)(slave_fd);
	if (fd_empty(channel) || fd_empty(terminal))
		return -EBADF;
	sock = sock_from_file(fd_file(channel));
	if (!sock || !sock->sk || sock->sk->sk_family != AF_BLUETOOTH ||
	    sock->sk->sk_protocol != BTPROTO_HCI)
		return -ENOTSOCK;
	ret = kernel_getsockname(sock, (struct sockaddr *)&addr);
	if (ret < 0)
		return ret;
	if (ret != sizeof(*hci) || hci->hci_channel != HCI_CHANNEL_USER ||
	    hci->hci_dev == HCI_DEV_NONE)
		return -ENODEV;

	slave = file_inode(fd_file(terminal));
	if (!S_ISCHR(slave->i_mode) || slave->i_sb->s_magic != DEVPTS_SUPER_MAGIC ||
	    imajor(slave) < UNIX98_PTY_SLAVE_MAJOR ||
	    imajor(slave) >= UNIX98_PTY_SLAVE_MAJOR + UNIX98_PTY_MAJOR_COUNT)
		return -ENOTTY;
	ret = check_terminal("/dev/cu.BLTH", slave);
	return ret ?: check_terminal("/dev/tty.BLTH", slave);
}

static ssize_t provider_write(struct file *file, const char __user *buf,
			      size_t len, loff_t *pos)
{
	struct { s32 hci_fd, slave_fd; } bridge;
	int ret;

	if (!ns_capable(&init_user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (len != sizeof(bridge))
		return -EINVAL;
	if (copy_from_user(&bridge, buf, len))
		return -EFAULT;
	ret = check_bridge(bridge.hci_fd, bridge.slave_fd);
	if (ret)
		return ret;
	guard(mutex)(&provider_lock);
	if (active_provider)
		return -EBUSY;
	/* A terminated IOService can outlive its transport in a client or
	 * notification queue. Even a reused hci index is a new lifetime.
	 */
	active_provider = file;
	WRITE_ONCE(active_cookie, ++next_cookie);
	ret = macho_io_bluetooth_changed();
	if (ret) {
		WRITE_ONCE(active_cookie, 0);
		active_provider = NULL;
		macho_io_bluetooth_changed();
		return ret;
	}
	return len;
}

static int provider_release(struct inode *inode, struct file *file)
{
	guard(mutex)(&provider_lock);
	if (file == active_provider) {
		WRITE_ONCE(active_cookie, 0);
		active_provider = NULL;
		macho_io_bluetooth_changed();
	}
	return 0;
}

static const struct file_operations provider_fops = {
	.open = nonseekable_open,
	.write = provider_write,
	.release = provider_release,
};

static struct miscdevice provider_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "darwin-bt-provider",
	.mode = 0600,
	.fops = &provider_fops,
};

static int __init macho_bluetooth_init(void)
{
	return misc_register(&provider_device);
}
late_initcall(macho_bluetooth_init);
