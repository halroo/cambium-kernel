/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_PRESSURE_H
#define _LINUX_MACHO_PRESSURE_H

#include <linux/types.h>

#define MACHO_EVFILT_MEMORYSTATUS	(-14)

struct macho_kevent;
struct macho_pressure_note;
struct mm_struct;

enum macho_pressure_note_result {
	MACHO_PRESSURE_NOTE_NONE,
	MACHO_PRESSURE_NOTE_KEEP,
	MACHO_PRESSURE_NOTE_DROP,
};

#ifdef CONFIG_BINFMT_MACHO
u32 macho_pressure_level(void);
void macho_pressure_reclaim(bool stalled);
void macho_pressure_owner_exit(struct mm_struct *mm);

/*
 * The queue serializes its operations and owns the returned note. The
 * notification callback must be safe under an IRQ-disabled spinlock.
 */
struct macho_pressure_note *macho_pressure_note_attach(struct mm_struct *mm,
					     const struct macho_kevent *event,
					     void (*notify)(void *context), void *context);
void macho_pressure_note_detach(struct macho_pressure_note *note);
bool macho_pressure_note_matches(const struct macho_pressure_note *note,
				 const struct macho_kevent *event);
int macho_pressure_note_change(struct macho_pressure_note *note, const struct macho_kevent *event,
			       bool *ready);
enum macho_pressure_note_result macho_pressure_note_take(struct macho_pressure_note *note,
							 struct macho_kevent *out);
#else
static inline void macho_pressure_reclaim(bool stalled) {}
static inline void macho_pressure_owner_exit(struct mm_struct *mm) {}
#endif

#endif
