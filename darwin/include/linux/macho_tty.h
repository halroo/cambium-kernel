/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_TTY_H
#define _LINUX_MACHO_TTY_H

#include <linux/errno.h>
#include <linux/stddef.h>
#include <linux/types.h>

struct file;
struct path;
struct tty_struct;
struct wait_queue_head;

#define DARWIN_TIOCFLUSH   0x80047410U
#define DARWIN_TIOCGETD    0x4004741aU
#define DARWIN_TIOCSETD    0x8004741bU
#define DARWIN_TIOCDRAIN   0x2000745eU
#define DARWIN_TIOCSTART   0x2000746eU
#define DARWIN_TIOCSTOP    0x2000746fU
#define DARWIN_TIOCOUTQ    0x40047473U
#define DARWIN_TIOCPTYUNLK 0x20007452U
#define DARWIN_TIOCPTYGNAME 0x40807453U
#define DARWIN_TIOCPTYGRANT 0x20007454U

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_TTY)
unsigned int n_tty_read_count(struct tty_struct *tty);
struct wait_queue_head *tty_macho_pty_read_wait(struct file *file);
unsigned int tty_macho_pty_read_count(struct file *file);
#else
static inline struct wait_queue_head *tty_macho_pty_read_wait(struct file *file)
{
	return NULL;
}
static inline unsigned int tty_macho_pty_read_count(struct file *file)
{
	return 0;
}
#endif

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_UNIX98_PTYS)
long ptm_macho_ioctl(struct tty_struct *tty, unsigned int cmd, void __user *arg);
static inline int tty_macho_revoke_pty(const struct path *path)
{
	return darwin_tty_revoke_pty(path);
}
#else
static inline long ptm_macho_ioctl(struct tty_struct *tty, unsigned int cmd,
				    void __user *arg)
{
	return -ENOTTY;
}
static inline int tty_macho_revoke_pty(const struct path *path)
{
	return -EOPNOTSUPP;
}
#endif

long macho_ioctl(unsigned int fd, long cmd, unsigned long arg, unsigned long request);

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_TTY)
long tty_macho_ioctl(struct file *file, unsigned int cmd, void __user *arg);
static inline bool tty_macho_file_revoked(const struct file *file)
{
	return darwin_tty_file_revoked(file);
}
int tty_macho_pgrp_ioctl(struct tty_struct *tty, unsigned int cmd, int __user *arg);
int tty_macho_mode_ioctl(struct tty_struct *tty, unsigned int cmd, void __user *arg);
#else
static inline long tty_macho_ioctl(struct file *file, unsigned int cmd, void __user *arg)
{
	return -ENOTTY;
}
static inline bool tty_macho_file_revoked(const struct file *file)
{
	return false;
}
#endif

#endif
