/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SIGNAL_H
#define _LINUX_MACHO_SIGNAL_H

#include <linux/types.h>

#define DARWIN_SIGACTION 0x0200002e
#define DARWIN_SIGPROCMASK 0x02000030
#define DARWIN_SIGPENDING 0x02000034
#define DARWIN_SIGSUSPEND 0x0200006f
#define DARWIN_SIGRETURN 0x020000b8
#define DARWIN_PTHREAD_SIGMASK 0x02000149
#define DARWIN_SIGWAIT 0x0200014a
#define DARWIN_SIGSUSPEND_NOCANCEL 0x0200019a
#define DARWIN_SIGWAIT_NOCANCEL 0x020001a6

static inline bool macho_sigsuspend_nr(long nr)
{
	return nr == DARWIN_SIGSUSPEND || nr == DARWIN_SIGSUSPEND_NOCANCEL;
}

int macho_sigprocmask(int how, const u32 __user *mask, u32 __user *previous,
		      bool pthread);
int macho_sigpending(u32 __user *osv);
int macho_sigwait(const u32 __user *uset, int __user *usig, bool cancelable);
int macho_sigsuspend(u32 mask);
unsigned int macho_signal_from_linux(unsigned int signal);
int macho_signal_to_linux(unsigned int signal);
int macho_kill_group(pid_t pid, int sig, bool posix);
void macho_signal_spawn_stop(void);
void macho_signal_exec_stop(void);
int macho_sigaction(unsigned int signal, const void __user *new_action,
		    void __user *old_action);

struct macho_signal_watch;
struct wait_queue_entry;
struct task_struct;
struct pt_regs;
struct ksignal;

int macho_classic_signal_action(unsigned long handler, unsigned long trampoline, u32 flags);
int macho_setup_signal(struct ksignal *ksig, struct pt_regs *regs);
int macho_return_from_signal(struct pt_regs *regs, bool *altstack_only);
int macho_signal_fork(struct task_struct *child);
void macho_signal_release(struct task_struct *task);

struct macho_signal_watch *macho_signal_watch_attach(u64 ident, struct wait_queue_entry *wait);
void macho_signal_watch_detach(struct macho_signal_watch *watch);
bool macho_signal_watch_ready(struct macho_signal_watch *watch);
s64 macho_signal_watch_take(struct macho_signal_watch *watch);

#endif
