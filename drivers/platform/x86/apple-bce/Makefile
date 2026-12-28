# SPDX-License-Identifier: GPL-2.0
obj-$(CONFIG_APPLE_BCE) += apple-bce.o

apple-bce-y := \
	apple_bce.o \
	mailbox.o \
	queue.o \
	queue_dma.o \
	vhci/vhci.o \
	vhci/queue.o \
	vhci/transfer.o \
	audio/audio.o \
	audio/protocol.o \
	audio/protocol_bce.o \
	audio/pcm.o

ccflags-y += -DWITHOUT_NVME_PATCH
