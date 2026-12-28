/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_KQUEUE_H
#define _LINUX_MACHO_KQUEUE_H

#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/types.h>

#define MACHO_MSG_AUX_LIMIT		1024U

#define MACHO_KEVENT_RECEIVE		0x00000002U
#define MACHO_KEVENT_LARGE		0x00000004U
#define MACHO_KEVENT_LARGE_IDENTITY	0x00000008U
#define MACHO_KEVENT_STRICT_REPLY	0x00000200U
#define MACHO_KEVENT_VOUCHER		0x00000800U
#define MACHO_KEVENT_GUARDED_DESC	0x00001000U
#define MACHO_KEVENT_SYNC_PEEK		0x00008000U
#define MACHO_KEVENT_TRAILER_MASK	0x0f000000U
#define MACHO_KEVENT_TRAILER_AV		0x07000000U
#define MACHO_KEVENT_TOO_LARGE		0x10004004
#define MACHO_KEVENT_INVALID_NAME	0x10004002
#define MACHO_KEVENT_TIMED_OUT		0x10004003
#define MACHO_KEVENT_PORT_DIED		0x10004009

struct macho_kevent {
	u64 ident;
	s16 filter;
	u16 flags;
	s32 qos;
	u64 udata;
	u32 fflags, xflags;
	s64 data;
	u64 ext[4];
};

static_assert(sizeof(struct macho_kevent) == 72);
static_assert(offsetof(struct macho_kevent, ext) == 40);

struct macho_endpoint;
struct macho_sync_ipc_stash;
struct pt_regs;
struct task_struct;
struct files_struct;
struct file;


#define MACHO_NOTE_EXIT         0x80000000U
#define MACHO_NOTE_FORK         0x40000000U
#define MACHO_NOTE_EXEC         0x20000000U
#define MACHO_NOTE_REAP         0x10000000U
#define MACHO_NOTE_SIGNAL       0x08000000U
#define MACHO_NOTE_EXITSTATUS   0x04000000U
#define MACHO_NOTE_EXIT_DETAIL  0x02000000U
struct inode;
struct wait_queue_entry;
struct macho_vnode_watch;
struct macho_fs_watch;
struct macho_proc_watch;
struct macho_read_watch;

#define MACHO_VNODE_NOTE_FUNLOCK	0x0100U

#define MACHO_READ_LIMIT		65536U
#define MACHO_NOTE_LOWAT		0x1U
#define MACHO_EVFILT_READ		(-1)
#define MACHO_EVFILT_WRITE		(-2)
#define MACHO_EVFILT_FS			(-9)
#define MACHO_EVFILT_SOCK		(-13)
#define MACHO_EVFILT_SOCK_ALL_MASK	0x0000ffffU
#define MACHO_VQ_MOUNT			0x0008U
#define MACHO_VQ_UNMOUNT		0x0010U
#define MACHO_VQ_UPDATE			0x0100U

static inline bool macho_is_io_filter(s16 filter)
{
	return filter == MACHO_EVFILT_READ || filter == MACHO_EVFILT_WRITE ||
	       filter == MACHO_EVFILT_SOCK;
}

#ifdef CONFIG_BINFMT_MACHO
struct macho_read_watch *macho_read_attach(const struct macho_kevent *change,
					   struct wait_queue_entry *notify);
void macho_read_detach(struct macho_read_watch *watch);
void macho_read_touch(struct macho_read_watch *watch, const struct macho_kevent *change);
int macho_read_poll(struct macho_read_watch *watch, const struct macho_kevent *config,
		    struct macho_kevent *out);
struct macho_vnode_watch *macho_vnode_attach(unsigned int fd, u32 notes,
					   struct wait_queue_entry *wait);
void macho_vnode_detach(struct macho_vnode_watch *watch,
			struct wait_queue_entry *wait);
bool macho_vnode_ready(struct macho_vnode_watch *watch);
bool macho_vnode_closed(struct macho_vnode_watch *watch);
int macho_vnode_take(struct macho_vnode_watch *watch, u32 *notes, bool clear);
int macho_vnode_set_notes(struct macho_vnode_watch *watch, u32 notes);
void macho_vnode_clear(struct macho_vnode_watch *watch);
void macho_vnode_notify_inode(struct inode *inode, u32 notes);
struct macho_fs_watch *macho_fs_watch_attach(const struct macho_kevent *change,
					     struct wait_queue_entry *wait);
void macho_fs_watch_detach(struct macho_fs_watch *watch,
			   struct wait_queue_entry *wait);
bool macho_fs_watch_ready(struct macho_fs_watch *watch);
bool macho_fs_watch_take(struct macho_fs_watch *watch, u32 *fflags);
void macho_fs_watch_set_notes(struct macho_fs_watch *watch, u32 fflags);
void macho_kqueue_close_fd(struct files_struct *files, unsigned int fd, struct file *file);
struct macho_vnode_fsmark;
void macho_vnode_revoke_fd(struct files_struct *files, unsigned int fd,
			   struct file *old_file, struct file *new_file,
			   struct macho_vnode_fsmark **detached_head);
void macho_vnode_flush_revoked_marks(struct macho_vnode_fsmark *head);
struct macho_proc_watch *macho_proc_attach(const struct macho_kevent *change,
					   struct wait_queue_entry *wait);
void macho_proc_detach(struct macho_proc_watch *watch, struct wait_queue_entry *wait);
bool macho_proc_ready(struct macho_proc_watch *watch);
bool macho_proc_take(struct macho_proc_watch *watch, struct macho_kevent *event);
int macho_proc_set_notes(struct macho_proc_watch *watch, u32 notes);
void macho_proc_notify(struct task_struct *task, u32 note, int status);
void macho_fs_event_signal(u32 hint);
bool macho_is_kqueue_file(const struct file *file);
long macho_kqueue_create(void);
long macho_guarded_kqueue_create(const u64 __user *guard, u32 guard_flags);
struct macho_kqueue;
struct wait_queue_head;
struct macho_kqueue *macho_workq_read_queue(struct wait_queue_head *wait);
void macho_workq_read_free(struct macho_kqueue *queue);
int macho_workq_read_update(struct macho_kqueue *queue, const struct macho_kevent *change);
bool macho_workq_read_take(struct macho_kqueue *queue, struct macho_kevent *event);
u64 macho_workq_read_sequence(struct macho_kqueue *queue);
int macho_workq_kevent_change(const struct macho_kevent *change);
long macho_kevent_legacy(const struct pt_regs *regs);
long macho_kevent64(const struct pt_regs *regs);
long macho_kevent_qos(const struct pt_regs *regs);
long macho_kevent_id(const struct pt_regs *regs);
struct macho_endpoint *macho_kevent_attach(u32 name, struct wait_queue_entry *wait);
void macho_kevent_detach(struct macho_endpoint *endpoint, struct wait_queue_entry *wait);
int macho_kevent_ready(struct macho_endpoint *endpoint, u32 name, u64 *generation, u32 *member);
int macho_kevent_receive(struct macho_endpoint *endpoint, struct macho_kevent *event,
			 void __user *buffer, u32 capacity, u16 *importance,
			 struct macho_sync_ipc_stash *stash, bool *has_more);
#else
static inline void macho_vnode_notify_inode(struct inode *inode, u32 notes) {}
static inline void macho_kqueue_close_fd(struct files_struct *files, unsigned int fd,
				       struct file *file) {}
static inline void macho_proc_notify(struct task_struct *task, u32 note, int status) {}
static inline void macho_fs_event_signal(u32 hint) {}
static inline bool macho_is_kqueue_file(const struct file *file)
{
	return false;
}

static inline long macho_kqueue_create(void)
{
	return -ENOSYS;
}

static inline long macho_guarded_kqueue_create(const u64 __user *guard, u32 guard_flags)
{
	return -ENOSYS;
}

static inline long macho_kevent_legacy(const struct pt_regs *regs)
{
	return -ENOSYS;
}

static inline long macho_kevent64(const struct pt_regs *regs)
{
	return -ENOSYS;
}

static inline long macho_kevent_qos(const struct pt_regs *regs)
{
	return -ENOSYS;
}
static inline long macho_kevent_id(const struct pt_regs *regs)
{
	return -ENOSYS;
}
#endif
#endif
