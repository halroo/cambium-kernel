/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_SHARED_IO_H
#define _ASM_X86_SHARED_IO_H

#include <linux/types.h>

static __always_inline void __outb(u8 value, u16 port)
{
#ifdef CONFIG_DARWIN_BAREMETAL_NO_POWEROFF
	if (port == 0xcf9 || (port == 0x64 && value == 0xfe))
		return;
#endif
	asm volatile("outb %b0, %w1"
		     : : "a"(value), "Nd"(port));
}

static __always_inline void __outw(u16 value, u16 port)
{
#ifdef CONFIG_DARWIN_BAREMETAL_NO_POWEROFF
	if (port == 0xcf8 || port == 0xcf9)
		return;
#endif
	asm volatile("outw %w0, %w1"
		     : : "a"(value), "Nd"(port));
}

static __always_inline void __outl(u32 value, u16 port)
{
#ifdef CONFIG_DARWIN_BAREMETAL_NO_POWEROFF
	if (port == 0xcf9)
		return;
#endif
	asm volatile("outl %0, %w1"
		     : : "a"(value), "Nd"(port));
}

#define BUILDIO_IN(bwl, bw, type)					\
static __always_inline type __in##bwl(u16 port)				\
{									\
	type value;							\
	asm volatile("in" #bwl " %w1, %" #bw "0"			\
		     : "=a"(value) : "Nd"(port));			\
	return value;							\
}

BUILDIO_IN(b, b, u8)
BUILDIO_IN(w, w, u16)
BUILDIO_IN(l,  , u32)
#undef BUILDIO_IN

#define inb __inb
#define inw __inw
#define inl __inl
#define outb __outb
#define outw __outw
#define outl __outl

#endif
