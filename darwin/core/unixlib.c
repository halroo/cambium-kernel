// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * In-process dual-ABI Unixlib loader, RIP-gated native Linux syscall entry,
 * and isolated VFS root confinement (/reims-unixroot) for Darwin Mach-O tasks.
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/seqlock.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "macho_unixlib.h"

#include "internal.h"

#define UNIXLIB_DEFAULT_INTERP	"lib64/ld-linux-x86-64.so.2"
#define UNIXLIB_DEFAULT_HOST	"reims/m2v-unix-host"
#define UNIXLIB_MAX_PHDRS	32
#define UNIXLIB_MAX_ELF_SPAN	SZ_256M

static DEFINE_SEQLOCK(unixlib_root_lock);
static struct path unixlib_root_path;
static bool unixlib_root_installed;

bool darwin_unixlib_root_ready(void)
{
	return READ_ONCE(unixlib_root_installed);
}

bool __darwin_unixlib_in_syscall(void)
{
	const struct darwin_task *dt = darwin_task(current);

	return unlikely(dt && READ_ONCE(dt->unixlib_syscall));
}

void darwin_unixlib_syscall_exit(void)
{
	struct darwin_task *dt = darwin_task(current);

	if (likely(dt))
		WRITE_ONCE(dt->unixlib_syscall, false);
}

static bool unixlib_grab_root(struct path *out)
{
	bool ok = false;

	read_seqlock_excl(&unixlib_root_lock);
	if (unixlib_root_installed && unixlib_root_path.mnt && unixlib_root_path.dentry) {
		*out = unixlib_root_path;
		path_get(out);
		ok = true;
	}
	read_sequnlock_excl(&unixlib_root_lock);
	return ok;
}

bool __darwin_unixlib_get_root(struct path *out, bool rcu, unsigned int *seq)
{
	unsigned int s;

	if (!darwin_unixlib_in_syscall())
		return false;

	if (rcu) {
		do {
			s = read_seqbegin(&unixlib_root_lock);
			if (!unixlib_root_installed || !unixlib_root_path.mnt)
				return false;
			*out = unixlib_root_path;
			if (seq)
				*seq = __read_seqcount_begin(&out->dentry->d_seq);
		} while (read_seqretry(&unixlib_root_lock, s));
		return true;
	}

	if (!unixlib_grab_root(out))
		return false;
	if (seq)
		*seq = 0;
	return true;
}

bool darwin_unixlib_path_allowed(const struct path *path)
{
	struct path root;
	bool ok;

	if (!path || !path->mnt || !path->dentry)
		return false;
	if (!unixlib_grab_root(&root))
		return false;
	ok = path_is_under(path, &root);
	path_put(&root);
	return ok;
}

void darwin_unixlib_tag_mmap(struct file *file, unsigned long prot,
			     u32 *max_prot, vma_flags_t *vma_flags)
{
	struct darwin_mm *dmm;

	if (likely(!darwin_unixlib_in_syscall()))
		return;
	if (!file || !(prot & PROT_EXEC) || (prot & PROT_WRITE))
		return;
	if (!S_ISREG(file_inode(file)->i_mode) || path_noexec(&file->f_path))
		return;
	dmm = darwin_mm(current->mm);
	if (!dmm || !READ_ONCE(dmm->has_unixlib))
		return;
	if (!darwin_unixlib_path_allowed(&file->f_path))
		return;

	/* Enforce strict W^X on all unixlib executable segments. */
	*max_prot &= ~PROT_WRITE;
	vma_flags_set(vma_flags, VMA_MACHO_UNIXLIB_BIT);
	darwin_unixlib_vma_closed(current->mm);
}

static void darwin_unixlib_reset_ip_cache(struct darwin_task *dt, u32 gen)
{
	memset(dt->unixlib_ip_lo, 0, sizeof(dt->unixlib_ip_lo));
	memset(dt->unixlib_ip_hi, 0, sizeof(dt->unixlib_ip_hi));
	memset(dt->non_unixlib_ip_lo, 0, sizeof(dt->non_unixlib_ip_lo));
	memset(dt->non_unixlib_ip_hi, 0, sizeof(dt->non_unixlib_ip_hi));
	dt->unixlib_ip_slot = 0;
	dt->non_unixlib_ip_slot = 0;
	dt->unixlib_ip_gen = gen;
}

void darwin_unixlib_vma_closed(struct mm_struct *mm)
{
	struct darwin_mm *dmm = mm ? darwin_mm(mm) : NULL;

	if (dmm && READ_ONCE(dmm->has_unixlib)) {
		/* Wrap avoiding 0 so 0 remains the uninitialized per-task generation. */
		if (atomic_inc_return(&dmm->unixlib_gen) == 0)
			atomic_inc(&dmm->unixlib_gen);
	}
}

bool darwin_unixlib_enter_syscall(struct mm_struct *mm, struct darwin_task *dt,
				  unsigned long ip)
{
	struct darwin_mm *dmm = darwin_mm(mm);
	struct vm_area_struct *vma;
	u32 gen;
	u8 slot;

	if (likely(!dmm || !READ_ONCE(dmm->has_unixlib)))
		return false;

	gen = (u32)atomic_read(&dmm->unixlib_gen);
	if (likely(dt->unixlib_ip_gen == gen && gen != 0)) {
		for (unsigned int i = 0; i < UNIXLIB_NEG_IP_CACHE_SLOTS; i++) {
			unsigned long hi = dt->non_unixlib_ip_hi[i];

			if (!hi)
				break;
			if (likely(ip >= dt->non_unixlib_ip_lo[i] && ip < hi))
				return false;
		}
		for (unsigned int i = 0; i < UNIXLIB_IP_CACHE_SLOTS; i++) {
			unsigned long hi = dt->unixlib_ip_hi[i];

			if (!hi)
				break;
			if (ip >= dt->unixlib_ip_lo[i] && ip < hi) {
				WRITE_ONCE(dt->unixlib_syscall, true);
				return true;
			}
		}
	} else {
		darwin_unixlib_reset_ip_cache(dt, gen);
	}

	if (mmap_read_lock_killable(mm))
		return false;
	gen = (u32)atomic_read(&dmm->unixlib_gen);
	if (dt->unixlib_ip_gen != gen)
		darwin_unixlib_reset_ip_cache(dt, gen);
	vma = vma_lookup(mm, ip);
	if (!vma || !(vma->vm_flags & VM_EXEC) || (vma->vm_flags & VM_WRITE) ||
	    !vma_test(vma, VMA_MACHO_UNIXLIB_BIT)) {
		if (vma && gen != 0) {
			slot = dt->non_unixlib_ip_slot &
			       (UNIXLIB_NEG_IP_CACHE_SLOTS - 1U);
			dt->non_unixlib_ip_lo[slot] = vma->vm_start;
			dt->non_unixlib_ip_hi[slot] = vma->vm_end;
			dt->non_unixlib_ip_slot =
				(slot + 1U) & (UNIXLIB_NEG_IP_CACHE_SLOTS - 1U);
		}
		mmap_read_unlock(mm);
		return false;
	}
	slot = dt->unixlib_ip_slot & (UNIXLIB_IP_CACHE_SLOTS - 1U);
	dt->unixlib_ip_lo[slot] = vma->vm_start;
	dt->unixlib_ip_hi[slot] = vma->vm_end;
	dt->unixlib_ip_slot = (slot + 1U) & (UNIXLIB_IP_CACHE_SLOTS - 1U);
	mmap_read_unlock(mm);

	WRITE_ONCE(dt->unixlib_syscall, true);
	return true;
}

static struct file *unixlib_open_rel_file(const struct path *root,
					  const char *relpath, int open_flags)
{
	struct path target;
	struct file *file;
	int err;

	while (*relpath == '/')
		relpath++;
	if (!*relpath)
		return ERR_PTR(-EINVAL);

	err = vfs_path_lookup(root->dentry, root->mnt, relpath, LOOKUP_FOLLOW,
			      &target);
	if (err)
		return ERR_PTR(err);
	if (!path_is_under(&target, root)) {
		path_put(&target);
		return ERR_PTR(-EXDEV);
	}
	file = dentry_open(&target, open_flags, current_cred());
	path_put(&target);
	return file;
}

int darwin_unixlib_open_in_root(const char *relpath, int flags)
{
	struct darwin_task *dt = darwin_task_ensure(current);
	struct path root;
	struct file *file;
	bool prev_internal;
	int fd;

	if (!dt)
		return -ENOMEM;
	if (!unixlib_grab_root(&root))
		return -ENODEV;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		path_put(&root);
		return fd;
	}

	prev_internal = dt->sandbox_internal_lookup;
	WRITE_ONCE(dt->sandbox_internal_lookup, true);
	file = unixlib_open_rel_file(&root, relpath, flags | O_CLOEXEC);
	WRITE_ONCE(dt->sandbox_internal_lookup, prev_internal);
	path_put(&root);

	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}

struct unixlib_mapped_elf {
	u64 base;
	u64 entry;
	u64 phdr;
	u16 phent;
	u16 phnum;
};

static int unixlib_map_pie_elf(struct file *file, struct unixlib_mapped_elf *out)
{
	struct elf64_phdr phdrs[UNIXLIB_MAX_PHDRS];
	struct elf64_hdr ehdr;
	u64 min_va = U64_MAX, max_va = 0, span, load_bias;
	unsigned long rsv;
	loff_t pos = 0;
	ssize_t n;
	size_t ph_bytes;
	u16 i;

	if (!S_ISREG(file_inode(file)->i_mode) || path_noexec(&file->f_path))
		return -EACCES;

	n = kernel_read(file, &ehdr, sizeof(ehdr), &pos);
	if (n != sizeof(ehdr))
		return -ENOEXEC;
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
	    ehdr.e_type != ET_DYN || ehdr.e_machine != EM_X86_64 ||
	    ehdr.e_phentsize != sizeof(struct elf64_phdr) ||
	    ehdr.e_phnum < 1 || ehdr.e_phnum > UNIXLIB_MAX_PHDRS)
		return -ENOEXEC;

	ph_bytes = (size_t)ehdr.e_phnum * sizeof(struct elf64_phdr);
	pos = ehdr.e_phoff;
	n = kernel_read(file, phdrs, ph_bytes, &pos);
	if (n != (ssize_t)ph_bytes)
		return -ENOEXEC;

	for (i = 0; i < ehdr.e_phnum; i++) {
		u64 lo, hi;

		if (phdrs[i].p_type != PT_LOAD)
			continue;
		if ((phdrs[i].p_flags & (PF_W | PF_X)) == (PF_W | PF_X))
			return -ENOEXEC;
		if (phdrs[i].p_filesz > phdrs[i].p_memsz)
			return -ENOEXEC;
		lo = phdrs[i].p_vaddr & PAGE_MASK;
		hi = PAGE_ALIGN(phdrs[i].p_vaddr + phdrs[i].p_memsz);
		if (hi <= lo)
			continue;
		if (lo < min_va)
			min_va = lo;
		if (hi > max_va)
			max_va = hi;
	}
	if (min_va >= max_va || (max_va - min_va) > UNIXLIB_MAX_ELF_SPAN)
		return -ENOEXEC;
	span = max_va - min_va;

	rsv = vm_mmap_pgoff(NULL, 0, span, PROT_NONE,
			    MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(rsv))
		return (int)rsv;
	load_bias = (u64)rsv - min_va;
	memset(out, 0, sizeof(*out));

	for (i = 0; i < ehdr.e_phnum; i++) {
		const struct elf64_phdr *ph = &phdrs[i];
		u64 seg_start, seg_off, pad, filesz_map, memsz_map;
		unsigned long prot = 0, m;

		if (ph->p_type != PT_LOAD || !ph->p_memsz)
			continue;
		seg_start = ph->p_vaddr & PAGE_MASK;
		seg_off = ph->p_offset & PAGE_MASK;
		pad = ph->p_vaddr - seg_start;
		filesz_map = PAGE_ALIGN(pad + ph->p_filesz);
		memsz_map = PAGE_ALIGN(pad + ph->p_memsz);

		if (ph->p_flags & PF_R)
			prot |= PROT_READ;
		if (ph->p_flags & PF_W)
			prot |= PROT_WRITE;
		if (ph->p_flags & PF_X)
			prot |= PROT_EXEC;

		if (filesz_map > 0) {
			vma_flags_t vflags = (ph->p_flags & PF_X) ?
					     mk_vma_flags(VMA_MACHO_UNIXLIB_BIT) :
					     EMPTY_VMA_FLAGS;

			m = vm_mmap_with_flags(file, load_bias + seg_start,
					       filesz_map, prot,
					       MAP_PRIVATE | MAP_FIXED,
					       seg_off >> PAGE_SHIFT, vflags);
			if (IS_ERR_VALUE(m)) {
				vm_munmap(rsv, span);
				return (int)m;
			}
		}

		if ((ph->p_flags & PF_W) && ph->p_memsz > ph->p_filesz) {
			u64 bss_start = load_bias + ph->p_vaddr + ph->p_filesz;
			u64 first_end = PAGE_ALIGN(bss_start);

			if (first_end > bss_start) {
				u64 zlen = min_t(u64, ph->p_memsz - ph->p_filesz,
						 first_end - bss_start);
				if (clear_user((void __user *)(uintptr_t)bss_start, zlen)) {
					vm_munmap(rsv, span);
					return -EFAULT;
				}
			}
			if (memsz_map > filesz_map) {
				m = vm_mmap_pgoff(NULL,
						  load_bias + seg_start + filesz_map,
						  memsz_map - filesz_map, prot,
						  MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
						  0);
				if (IS_ERR_VALUE(m)) {
					vm_munmap(rsv, span);
					return (int)m;
				}
			}
		}

		if (ehdr.e_phoff >= ph->p_offset &&
		    ehdr.e_phoff < ph->p_offset + ph->p_filesz) {
			out->phdr = load_bias + ph->p_vaddr +
				    (ehdr.e_phoff - ph->p_offset);
		}
	}

	out->base = load_bias;
	out->entry = load_bias + ehdr.e_entry;
	out->phent = ehdr.e_phentsize;
	out->phnum = ehdr.e_phnum;
	return 0;
}

int darwin_unixlib_bootstrap(const char *host_relpath,
			     struct darwin_unixlib_boot *out)
{
	struct mm_struct *mm = current->mm;
	struct darwin_mm *dmm = mm ? darwin_mm(mm) : NULL;
	struct darwin_task *dt = darwin_task_ensure(current);
	struct unixlib_mapped_elf interp = {}, host = {};
	struct file *interp_file, *host_file;
	struct path root;
	bool prev_internal, prev_unixlib;
	int err;

	if (!mm || !dmm || !dt)
		return -EINVAL;
	if (!unixlib_grab_root(&root))
		return -ENODEV;

	prev_internal = dt->sandbox_internal_lookup;
	prev_unixlib = dt->unixlib_syscall;
	WRITE_ONCE(dt->sandbox_internal_lookup, true);
	WRITE_ONCE(dt->unixlib_syscall, true);

	if (atomic_read(&dmm->unixlib_gen) == 0)
		atomic_set(&dmm->unixlib_gen, 1);
	WRITE_ONCE(dmm->has_unixlib, true);

	interp_file = unixlib_open_rel_file(&root, UNIXLIB_DEFAULT_INTERP, O_RDONLY);
	if (IS_ERR(interp_file)) {
		err = PTR_ERR(interp_file);
		goto out_restore;
	}
	host_file = unixlib_open_rel_file(&root,
					  (host_relpath && *host_relpath) ?
					  host_relpath : UNIXLIB_DEFAULT_HOST,
					  O_RDONLY);
	if (IS_ERR(host_file)) {
		fput(interp_file);
		err = PTR_ERR(host_file);
		goto out_restore;
	}

	err = unixlib_map_pie_elf(interp_file, &interp);
	if (!err)
		err = unixlib_map_pie_elf(host_file, &host);

	fput(host_file);
	fput(interp_file);
	if (err)
		goto out_restore;

	darwin_unixlib_vma_closed(mm);
	memset(out, 0, sizeof(*out));
	out->abi_version = DARWIN_UNIXLIB_ABI_VERSION;
	out->interp_base = interp.base;
	out->interp_entry = interp.entry;
	out->host_base = host.base;
	out->host_entry = host.entry;
	out->host_phdr = host.phdr;
	out->host_phent = host.phent;
	out->host_phnum = host.phnum;
	out->render_fd = -1;

out_restore:
	WRITE_ONCE(dt->unixlib_syscall, prev_unixlib);
	WRITE_ONCE(dt->sandbox_internal_lookup, prev_internal);
	path_put(&root);
	return err;
}

static int unixlib_set_root_ioctl(const void __user *argp)
{
	struct darwin_unixlib_root_req req;
	struct path new_root, old_root = {};
	bool had_old = false;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.abi_version != DARWIN_UNIXLIB_ABI_VERSION || req.flags)
		return -EINVAL;
	req.path[sizeof(req.path) - 1] = '\0';
	if (req.path[0] != '/')
		return -EINVAL;

	err = kern_path(req.path, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &new_root);
	if (err)
		return err;

	write_seqlock(&unixlib_root_lock);
	if (unixlib_root_installed) {
		old_root = unixlib_root_path;
		had_old = true;
	}
	unixlib_root_path = new_root;
	WRITE_ONCE(unixlib_root_installed, true);
	write_sequnlock(&unixlib_root_lock);

	if (had_old)
		path_put(&old_root);
	return 0;
}

static int unixlib_bootstrap_ioctl(void __user *argp)
{
	struct darwin_unixlib_boot_req req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.abi_version != DARWIN_UNIXLIB_ABI_VERSION || req.flags)
		return -EINVAL;
	req.host_path[sizeof(req.host_path) - 1] = '\0';
	if (strstr(req.host_path, ".."))
		return -EINVAL;

	err = darwin_unixlib_bootstrap(req.host_path, &req.out);
	if (err)
		return err;
	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long darwin_unixlib_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	switch (cmd) {
	case DARWIN_UNIXLIB_SET_ROOT:
		return unixlib_set_root_ioctl((const void __user *)arg);
	case DARWIN_UNIXLIB_BOOTSTRAP:
		return unixlib_bootstrap_ioctl((void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations darwin_unixlib_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = darwin_unixlib_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice darwin_unixlib_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "darwin-unixlib",
	.fops = &darwin_unixlib_fops,
	.mode = 0600,
};

static int __init darwin_unixlib_init(void)
{
	return misc_register(&darwin_unixlib_dev);
}
device_initcall(darwin_unixlib_init);
