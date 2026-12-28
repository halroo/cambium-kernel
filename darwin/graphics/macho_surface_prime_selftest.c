// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Opt-in preflight for the production Reims-exported IOSurface DMA-BUF. */
#include <asm/hypervisor.h>
#include <drm/intel/i915_prime_selftest.h>
#include <linux/capability.h>
#include <linux/dma-buf.h>
#include <linux/fdtable.h>
#include <linux/init.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/shmem_fs.h>
#include <linux/string.h>
#include <linux/uaccess.h>

static int check_export_mapping(struct dma_buf *buf, unsigned long surface_addr)
{
	struct vm_area_struct *surface_vma, *buf_vma;
	unsigned long addr;
	u32 value;
	int err = 0;

	addr = vm_mmap(buf->file, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		       MAP_SHARED, 0);
	if (IS_ERR_VALUE(addr))
		return (long)addr;
	mmap_read_lock(current->mm);
	surface_vma = vma_lookup(current->mm, surface_addr);
	buf_vma = vma_lookup(current->mm, addr);
	/*
	 * IOSurface installs private inode operations to prevent reopening the
	 * backing file. Check the shmem address_space shared by the client
	 * clone and the DMA-BUF VMA, independently of those file operations.
	 */
	if (!surface_vma || !surface_vma->vm_file || !buf_vma ||
	    !buf_vma->vm_file || buf_vma->vm_file == buf->file ||
	    !shmem_mapping(buf_vma->vm_file->f_mapping) ||
	    buf_vma->vm_file->f_mapping != surface_vma->vm_file->f_mapping)
		err = -EUCLEAN;
	mmap_read_unlock(current->mm);
	if (!err && (put_user(0xf1452a03U, (u32 __user *)addr) ||
		     get_user(value, (u32 __user *)surface_addr)))
		err = -EFAULT;
	if (!err && value != 0xf1452a03U)
		err = -EIO;
	vm_munmap(addr, PAGE_SIZE);
	return err;
}

static int run_test(bool intel)
{
	const struct macho_surface_layout layout = {
		.width = PAGE_SIZE / 4, .height = 1,
		.bytes_per_row = PAGE_SIZE, .alloc_size = PAGE_SIZE,
		.bytes_per_element = 4, .element_width = 1, .element_height = 1,
		.pixel_format = 0x42475241,
	};
	struct macho_surface_client *client;
	struct macho_surface_backing *backing;
	struct macho_surface_mapping mapping;
	struct dma_buf *buf;
	u64 modifier;
	u32 pitch, flags;
	int fd, err;

	client = macho_surface_client_create();
	if (IS_ERR(client))
		return PTR_ERR(client);
	err = macho_surface_create(client, &layout, &mapping);
	if (err)
		goto destroy;
	backing = macho_surface_export(client, mapping.id);
	if (IS_ERR(backing)) {
		err = PTR_ERR(backing);
		goto destroy;
	}
	fd = macho_surface_get_dmabuf_fd(backing, &pitch, &modifier, &flags);
	macho_surface_put(backing);
	if (fd < 0) {
		err = fd;
		goto destroy;
	}
	buf = dma_buf_get(fd);
	close_fd(fd);
	if (IS_ERR(buf)) {
		err = PTR_ERR(buf);
		goto destroy;
	}
	err = check_export_mapping(buf, mapping.address);
	if (!err && intel) {
		typeof(&i915_mock_prime_mmap_ownership) check;

		check = symbol_get(i915_mock_prime_mmap_ownership);
		if (!check) {
			err = -EOPNOTSUPP;
		} else {
			err = check(buf);
			symbol_put(i915_mock_prime_mmap_ownership);
		}
	}
	dma_buf_put(buf);
destroy:
	macho_surface_client_destroy(client);
	return err;
}

static ssize_t test_write(struct file *file, const char __user *data,
			  size_t count, loff_t *pos)
{
	char command[16];
	bool intel;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!count || count >= sizeof(command))
		return -EINVAL;
	if (copy_from_user(command, data, count))
		return -EFAULT;
	command[count] = '\0';
	if (sysfs_streq(command, "reims"))
		intel = false;
	else if (sysfs_streq(command, "i915_mock"))
		intel = true;
	else
		return -EINVAL;
	err = run_test(intel);
	if (err)
		return err;
	pr_info("surface-prime: %s shared mmap ownership OK\n",
		intel ? "Reims import into mock i915 and native i915 shmem" : "Reims shmem");
	return count;
}

static const struct proc_ops test_ops = {
	.proc_write = test_write,
};

static bool enabled __ro_after_init;

static int __init enable_surface_prime_selftest(char *suffix)
{
	if (*suffix)
		return 0;
	enabled = true;
	return 1;
}
__setup("baremetal.surface_prime_selftest", enable_surface_prime_selftest);

static int __init surface_prime_selftest_init(void)
{
	if (!enabled || !hypervisor_is_type(X86_HYPER_KVM))
		return 0;
	return proc_create("baremetal_surface_prime_selftest", 0200, NULL, &test_ops) ? 0 : -ENOMEM;
}
late_initcall(surface_prime_selftest_init);
