# SPDX-License-Identifier: GPL-2.0-only
# Modified by Cambium on 2026-12-21 for the Linux 7.3.5 APFS port.
#
# Makefile for the Apple file system.
#

ccflags-y += -I$(srctree)/darwin/include

obj-$(CONFIG_APFS_FS) += apfs.o

apfs-y := btree.o compress.o dir.o extents.o file.o inode.o key.o libzbitmap.o \
	  lzfse/lzfse_decode.o lzfse/lzfse_decode_base.o lzfse/lzfse_fse.o \
	  lzfse/lzvn_decode_base.o message.o namei.o node.o object.o snapshot.o \
	  spaceman.o super.o symlink.o transaction.o unicode.o xattr.o xfield.o
