# SPDX-License-Identifier: GPL-2.0-only OR MIT
#
# Darwin/XNU compatibility subsystem
#

ccflags-y := \
	-I$(srctree)/darwin/include \
	-I$(srctree)/darwin/core \
	-I$(srctree)/darwin/ipc \
	-I$(srctree)/darwin/iokit \
	-I$(srctree)/darwin/graphics \
	-I$(srctree)/darwin/audio \
	-I$(srctree)/fs \
	-I$(srctree)/mm \
	-I$(srctree)/kernel

# Ensure fpu_signal.c resolves "internal.h" to arch/x86/kernel/fpu/internal.h
CFLAGS_REMOVE_arch/x86/fpu_signal.o := -I$(srctree)/fs -I$(srctree)/mm -I$(srctree)/kernel
CFLAGS_arch/x86/fpu_signal.o := -I$(srctree)/arch/x86/kernel/fpu

# Ensure VM translation units resolve "internal.h" and "vma.h" to mm/
CFLAGS_REMOVE_vm/madvise.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/madvise.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/reusable.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/reusable.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/mincore.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/mincore.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/mmap.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/mmap.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/mprotect.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/mprotect.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/msync.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/msync.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/shared_pmd.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/shared_pmd.o += -I$(srctree)/mm
CFLAGS_REMOVE_vm/macho_vm.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_vm/macho_vm.o += -I$(srctree)/mm
CFLAGS_REMOVE_core/unixlib.o := -I$(srctree)/fs -I$(srctree)/kernel
CFLAGS_core/unixlib.o += -I$(srctree)/mm

CFLAGS_proc/psynch.o += -I$(srctree)/kernel/futex
CFLAGS_proc/sched.o += -I$(srctree)/kernel/sched
CFLAGS_vfs/mount.o += -I$(srctree)/fs
CFLAGS_vfs/ext4.o += -I$(srctree)/fs/ext4
CFLAGS_block/disk_ioctl.o += -I$(srctree)/block
CFLAGS_core/macho_diskimage.o += -I$(srctree)/block
CFLAGS_core/macho_apfs.o += -I$(srctree)/block
CFLAGS_graphics/drm_macho_client.o := \
	-I$(srctree)/drivers/gpu/drm \
	-I$(srctree)/drivers/gpu/drm/clients
CFLAGS_input/tty.o += -I$(srctree)/drivers/tty
CFLAGS_input/evdev.o += -I$(srctree)/drivers/input
CFLAGS_audio/macho_audio.o := -I$(srctree)/sound/core

# Architecture support
ifeq ($(CONFIG_X86_64),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	arch/x86/syscall_64.o \
	arch/x86/tlb.o \
	arch/x86/process.o \
	arch/x86/macho_signal.o \
	arch/x86/fpu_signal.o \
	arch/x86/macho_thread_state.o
endif

# Core binary loader, shared region, identity, and trust
obj-$(CONFIG_BINFMT_MACHO) += \
	core/state.o \
	core/unixlib.o \
	core/binfmt_macho.o \
	core/macho_protected.o \
	core/macho_lwcr.o \
	core/macho_quarantine.o \
	core/macho_shared_region.o \
	core/macho_plist_xml.o \
	core/macho_kext_catalog.o \
	core/macho_identity.o \
	core/macho_cache_signature.o \
	core/macho_recovery_trust.o

ifeq ($(CONFIG_BLOCK),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	block/disk_ioctl.o \
	core/macho_diskimage.o \
	core/macho_apfs.o
endif

# Process, pthread/workloop, synchronization, and sysctl
obj-$(CONFIG_BINFMT_MACHO) += \
	proc/macho_proc.o \
	proc/macho_responsibility.o \
	proc/macho_task_control.o \
	proc/macho_pthread.o \
	proc/macho_rwlock.o \
	proc/macho_ulock.o \
	proc/macho_sysctl.o \
	proc/macho_audit.o \
	proc/macho_coalition.o \
	proc/macho_persona.o \
	proc/macho_cpu_monitor.o \
	proc/macho_session.o \
	proc/psynch.o \
	proc/posix_sem.o \
	proc/time.o \
	proc/cred.o \
	proc/sched.o \
	proc/sys.o \
	proc/signal.o \
	proc/ptrace.o \
	proc/wait.o \
	proc/fork.o

# Mach & SysV IPC
obj-$(CONFIG_BINFMT_MACHO) += \
	ipc/macho_ipc.o
ifeq ($(CONFIG_SYSVIPC),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	ipc/sysv.o
endif

# Seatbelt Sandbox LSM
obj-$(CONFIG_SECURITY_DARWIN_SANDBOX) += \
	sandbox/lsm.o \
	sandbox/macho_sandbox.o \
	sandbox/macho_sandbox_profile.o \
	sandbox/macho_sandbox_ticket.o \
	sandbox/macho_sandbox_unicode.o

# Mach VM and memory pressure
obj-$(CONFIG_BINFMT_MACHO) += \
	vm/macho_vm.o \
	vm/macho_memory.o \
	vm/macho_pressure.o \
	vm/reusable.o \
	vm/madvise.o \
	vm/mincore.o \
	vm/mmap.o \
	vm/mprotect.o \
	vm/msync.o \
	vm/shared_pmd.o

# VFS, ACLs, kqueue, and FSEvents
obj-$(CONFIG_BINFMT_MACHO) += \
	vfs/acl.o \
	vfs/macho_kqueue.o \
	vfs/macho_fsevents.o \
	vfs/fcntl.o \
	vfs/fdesc.o \
	vfs/fdguard.o \
	vfs/fstype.o \
	vfs/ioctl.o \
	vfs/mount.o \
	vfs/namei.o \
	vfs/open.o \
	vfs/readdir.o \
	vfs/read_write.o \
	vfs/select.o \
	vfs/spawn.o \
	vfs/stat.o \
	vfs/statfs.o \
	vfs/utimes.o \
	vfs/xattr.o

ifeq ($(CONFIG_EXT4_FS),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	vfs/ext4.o
endif

# Networking
ifneq ($(CONFIG_BT),)
obj-$(CONFIG_BINFMT_MACHO) += iokit/macho_bluetooth.o
endif

ifeq ($(CONFIG_NET),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	net/socket.o \
	net/macho_kevent.o \
	net/macho_necp.o \
	net/macho_netif.o \
	net/macho_wifi.o \
	net/macho_iflist.o
endif

ifeq ($(CONFIG_INET),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	net/tcp.o \
	net/ipv4.o
endif

ifneq ($(CONFIG_CIFS),)
obj-$(CONFIG_BINFMT_MACHO) += \
	net/macho_smb.o
endif

# IOKit and IORegistry
obj-$(CONFIG_BINFMT_MACHO) += \
	iokit/macho_aks.o \
	iokit/macho_iokit.o \
	iokit/macho_ioregistry.o \
	iokit/macho_ioregistry_rpc.o

# Graphics, IOSurface, Reims, and DRM KMS client
obj-$(CONFIG_BINFMT_MACHO) += \
	graphics/macho_reims.o \
	graphics/macho_reims_display.o \
	graphics/macho_surface.o \
	graphics/macho_surface_layout.o
obj-$(CONFIG_DRM_CLIENT_MACHO) += \
	graphics/drm_macho_client.o

obj-$(CONFIG_DARWIN_REMOTE_PRIME_SELFTEST) += graphics/macho_surface_prime_selftest.o

# Input, HID, sensors, and TTY
obj-$(CONFIG_BINFMT_MACHO) += \
	input/macho_hid_shmem.o \
	input/macho_sensors.o \
	camera/macho_camera.o
ifeq ($(CONFIG_INPUT),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	input/macho-hid.o
ifeq ($(CONFIG_SUSPEND),y)
ifneq ($(CONFIG_DARWIN_BAREMETAL_NO_POWEROFF),y)
obj-$(CONFIG_BINFMT_MACHO) += input/macho_lid.o
endif
endif
endif
ifneq ($(CONFIG_INPUT_EVDEV),)
obj-$(CONFIG_BINFMT_MACHO) += \
	input/evdev.o
endif
ifeq ($(CONFIG_TTY),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	input/tty.o
endif

# Audio
ifeq ($(CONFIG_SND_PCM),y)
obj-$(CONFIG_BINFMT_MACHO) += \
	audio/macho_audio.o
endif
ifneq ($(CONFIG_SND_PCM_OSS),)
obj-$(CONFIG_BINFMT_MACHO) += \
	audio/oss.o
endif
