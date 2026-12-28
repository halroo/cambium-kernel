// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <asm/mmu_context.h>
#include <asm/tlbflush.h>
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/huge_mm.h>
#include <linux/init.h>
#include <linux/macho_memory.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pgtable.h>
#include <linux/pkeys.h>
#include <linux/refcount.h>
#include <linux/rmap.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/shmem_fs.h>
#include <linux/shrinker.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

struct macho_memory_pins {
	struct mm_struct *mm;
	unsigned long nr_pages;
	bool writable;
	struct page *pages[];
};

struct macho_memory_mapping {
	struct file *backing;
	u32 maximum;
};

static int macho_memory_pin_release(struct inode *inode, struct file *file)
{
	struct macho_memory_pins *pins = file->private_data;

	/* PFN mappings do not propagate consumer PTE dirtiness to source folios. */
	unpin_user_pages_dirty_lock(pins->pages, pins->nr_pages, pins->writable);
	atomic64_sub(pins->nr_pages, &pins->mm->pinned_vm);
	mmdrop(pins->mm);
	kvfree(pins);
	return 0;
}

static int macho_memory_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_memory_pin_ops = {
	.open = macho_memory_open,
	.release = macho_memory_pin_release,
};

static const struct file_operations macho_memory_alias_ops;
static const struct vm_operations_struct macho_memory_alias_vm_ops;
static const struct file_operations macho_cow_shmem_fops;
static const struct vm_operations_struct macho_cow_shmem_vm_ops;
static const struct file_operations macho_purgable_fops;
static int macho_memory_alias_prepare_backing(struct vm_area_desc *desc,
				      const struct file *backing);

bool macho_memory_is_purgable_backed(const struct file *backing)
{
	return backing && backing->f_op == &macho_purgable_fops;
}

bool macho_memory_is_purgable_vma(const struct vm_area_struct *vma)
{
	return vma && vma->vm_file &&
	       macho_memory_is_purgable_backed(macho_memory_backing_file(vma->vm_file));
}

bool macho_memory_anon_view(const struct vm_area_struct *vma)
{
	return vma_is_anonymous(vma) ||
	       vma->vm_ops == &macho_memory_alias_vm_ops ||
	       vma->vm_ops == &macho_cow_shmem_vm_ops ||
	       macho_memory_is_purgable_vma(vma);
}

bool macho_memory_is_cow_backed(const struct file *backing)
{
	return backing && backing->f_op == &macho_cow_shmem_fops;
}

bool macho_memory_is_cow_vma(const struct vm_area_struct *vma)
{
	return vma->vm_ops == &macho_cow_shmem_vm_ops;
}

bool macho_memory_is_pfn_backed(const struct file *backing)
{
	return backing->f_op == &macho_memory_alias_ops;
}

bool macho_memory_is_pagecache_backed(const struct file *backing)
{
	struct inode *inode = file_inode(backing);

	return S_ISREG(inode->i_mode) && !IS_DAX(inode) &&
	       (backing->f_mode & FMODE_READ) && backing->f_op->mmap_prepare &&
	       backing->f_mapping == inode->i_mapping &&
	       !shmem_mapping(backing->f_mapping) &&
	       !macho_memory_is_pfn_backed(backing);
}

static bool macho_memory_filemap_ops(const struct vm_operations_struct *ops)
{
	return ops && ops->fault == filemap_fault &&
	       (!ops->map_pages || ops->map_pages == filemap_map_pages) &&
	       !ops->mapped && !ops->open && !ops->close && !ops->mprotect;
}

bool macho_memory_is_shmem_backed(struct file *backing)
{
	struct inode *inode = file_inode(backing);

	return shmem_file(backing) && backing->f_op == inode->i_fop &&
	       backing->f_mapping == inode->i_mapping &&
	       (backing->f_mode & FMODE_READ) && backing->f_op->mmap_prepare;
}

static struct file *macho_memory_pin_locked(struct mm_struct *mm,
					   struct vm_area_struct *vma,
					   unsigned long start,
					   unsigned long nr_pages, bool writable)
{
	struct macho_memory_pins *pins;
	unsigned int gup_flags = FOLL_LONGTERM;
	struct file *file;
	unsigned long pinned_total = 0;
	int error;

	if ((!vma_is_anonymous(vma) && !vma->vm_file) ||
	    vma_test_any(vma, VMA_IO_BIT, VMA_PFNMAP_BIT, VMA_MIXEDMAP_BIT,
			 VMA_MERGEABLE_BIT))
		return ERR_PTR(-EFAULT);
	if (!vma_test(vma, VMA_READ_BIT) && !vma_test(vma, VMA_MAYREAD_BIT))
		return ERR_PTR(-EACCES);
	if (!vma_test(vma, VMA_READ_BIT))
		gup_flags |= FOLL_FORCE;
	if (writable) {
		if (!vma_is_cow_mapping(vma) && !vma_test(vma, VMA_MAYWRITE_BIT))
			return ERR_PTR(-EACCES);
		gup_flags |= FOLL_WRITE;
		/* A remap may export a writable maximum from a currently read-only VMA. */
		if (!vma_test(vma, VMA_WRITE_BIT))
			gup_flags |= FOLL_FORCE;
	}
	if (nr_pages > (totalram_pages() >> 1))
		return ERR_PTR(-ENOMEM);

	pins = kvmalloc(struct_size(pins, pages, nr_pages),
			GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
	if (!pins)
		return ERR_PTR(-ENOMEM);

	/* Account backend pins independently of the explicit mlock limit. */
	atomic64_add(nr_pages, &mm->pinned_vm);
	/* Long-term pins resolve pending private COW even for read-only exports. */
	while (pinned_total < nr_pages) {
		unsigned long batch = min_t(unsigned long, nr_pages - pinned_total, 16384UL);
		long got;

		if (fatal_signal_pending(current)) {
			error = -EINTR;
			goto unpin;
		}
		got = pin_user_pages_remote(mm, start + (pinned_total << PAGE_SHIFT),
					    batch, gup_flags,
					    pins->pages + pinned_total, NULL);
		if (got <= 0) {
			error = got < 0 ? (int)got : -EFAULT;
			goto unpin;
		}
		pinned_total += (unsigned long)got;
		if ((unsigned long)got < batch) {
			error = -EFAULT;
			goto unpin;
		}
	}
	pins->mm = mm;
	pins->nr_pages = nr_pages;
	pins->writable = writable;
	mmgrab(mm);
	file = anon_inode_getfile("[macho-memory-pins]", &macho_memory_pin_ops, pins, O_RDWR);
	if (!IS_ERR(file))
		return file;
	mmdrop(mm);
	error = PTR_ERR(file);
unpin:
	if (pinned_total > 0)
		unpin_user_pages(pins->pages, pinned_total);
	atomic64_sub(nr_pages, &mm->pinned_vm);
	kvfree(pins);
	return ERR_PTR(error);
}

static int macho_memory_limit_vma(struct vm_area_desc *desc, u32 maximum)
{
	if ((vma_desc_test(desc, VMA_EXEC_BIT) && !(maximum & PROT_EXEC)) ||
	    (vma_desc_test(desc, VMA_READ_BIT) && !(maximum & PROT_READ)) ||
	    (vma_desc_test(desc, VMA_WRITE_BIT) && !(maximum & PROT_WRITE)))
		return -EACCES;
	vma_desc_set_flags(desc, VMA_DONTEXPAND_BIT, VMA_DONTDUMP_BIT);
	if (!(maximum & PROT_EXEC))
		vma_desc_clear_flags(desc, VMA_MAYEXEC_BIT);
	if (!(maximum & PROT_READ))
		vma_desc_clear_flags(desc, VMA_MAYREAD_BIT);
	if (!(maximum & PROT_WRITE))
		vma_desc_clear_flags(desc, VMA_MAYWRITE_BIT);
	return 0;
}

static int macho_memory_mmap_prepare(struct vm_area_desc *desc)
{
	const struct macho_memory_mapping *mapping = desc->file->private_data;
	struct file *backing = mapping->backing;
	bool pfn_backed = macho_memory_is_pfn_backed(backing);
	int error;

	if (pfn_backed && !vma_desc_test(desc, VMA_SHARED_BIT))
		return -EINVAL;
	/* Keep restrictions applied by do_mmap(), including noexec and seals. */
	if (((mapping->maximum & PROT_EXEC) && !vma_desc_test(desc, VMA_MAYEXEC_BIT)) ||
	    ((mapping->maximum & PROT_WRITE) && !vma_desc_test(desc, VMA_MAYWRITE_BIT)))
		return -EACCES;
	error = macho_memory_limit_vma(desc, mapping->maximum);
	if (error)
		return error;
	if (pfn_backed)
		return macho_memory_alias_prepare_backing(desc, backing);
	if (macho_memory_is_pagecache_backed(backing)) {
		struct vm_area_desc native = *desc;

		if (!vma_desc_test(desc, VMA_MAYSHARE_BIT))
			return -EOPNOTSUPP;
		native.file = backing;
		native.vm_file = backing;
		error = vfs_mmap_prepare(backing, &native);
		if (error)
			return error;
		if (native.vm_file != backing) {
			if (native.vm_file)
				fput(native.vm_file);
			return -EOPNOTSUPP;
		}
		if (!macho_memory_filemap_ops(native.vm_ops) || native.private_data ||
		    native.pgoff != desc->pgoff || native.action.type != MMAP_NOTHING ||
		    pgprot_val(native.page_prot) != pgprot_val(desc->page_prot) ||
		    !vma_flags_same_pair(&native.vma_flags, &desc->vma_flags))
			return -EOPNOTSUPP;
		/* Keep the per-map file, which shares the original address_space. */
		desc->vm_ops = native.vm_ops;
		return 0;
	}
	/* Native shmem faults enforce the current EOF, including after truncate. */
	return backing->f_op->mmap_prepare(desc);
}

static int macho_memory_mapping_release(struct inode *inode, struct file *file)
{
	struct macho_memory_mapping *mapping = file->private_data;

	fput(mapping->backing);
	kfree(mapping);
	return 0;
}

static const struct file_operations macho_memory_mapping_ops = {
	.open = macho_memory_open,
	.mmap_prepare = macho_memory_mmap_prepare,
	.release = macho_memory_mapping_release,
};

struct file *macho_memory_backing_file(struct file *file)
{
	if (file->f_op == &macho_memory_mapping_ops) {
		const struct macho_memory_mapping *mapping = file->private_data;

		return mapping->backing;
	}
	return file;
}

struct file *macho_memory_mapping(struct file *backing, u32 maximum)
{
	struct macho_memory_mapping *mapping;
	struct file *file;
	bool pagecache = macho_memory_is_pagecache_backed(backing);
	bool shmem = macho_memory_is_shmem_backed(backing);
	bool cow = macho_memory_is_cow_backed(backing);
	bool purgable = macho_memory_is_purgable_backed(backing);
	bool pfn = macho_memory_is_pfn_backed(backing);
	int flags = O_RDWR;

	if (maximum & ~MACH_VM_PROT_ALL)
		return ERR_PTR(-EINVAL);
	if (pagecache && (maximum & PROT_WRITE))
		return ERR_PTR(-EOPNOTSUPP);
	if ((maximum & PROT_EXEC) && pagecache && path_noexec(&backing->f_path))
		return ERR_PTR(-EACCES);
	if (!pagecache && !shmem && !cow && !purgable && !pfn)
		return ERR_PTR(-EINVAL);
	if (pagecache || ((shmem || cow || purgable) && !(backing->f_mode & FMODE_WRITE)))
		flags = O_RDONLY;
	if (shmem || cow || purgable)
		flags |= backing->f_flags & O_NOATIME;

	mapping = kmalloc_obj(*mapping, GFP_KERNEL_ACCOUNT);
	if (!mapping)
		return ERR_PTR(-ENOMEM);
	file = alloc_file_clone(backing, flags, &macho_memory_mapping_ops);
	if (IS_ERR(file)) {
		kfree(mapping);
		return file;
	}
	mapping->backing = get_file(backing);
	mapping->maximum = maximum;
	file->private_data = mapping;
	if (pagecache)
		file_ra_state_init(&file->f_ra, file->f_mapping);
	return file;
}

struct macho_memory_alias_page {
	struct page *page;
	struct file *owner;
};

struct macho_memory_alias {
	unsigned long nr_pages;
	u32 maximum;
	bool jit;
	struct macho_memory_alias_page pages[];
};

static void macho_memory_alias_free(struct macho_memory_alias *alias)
{
	unsigned long i;

	for (i = 0; i < alias->nr_pages; i++)
		if (alias->pages[i].owner)
			fput(alias->pages[i].owner);
	kvfree(alias);
}

static int macho_memory_alias_release(struct inode *inode, struct file *file)
{
	macho_memory_alias_free(file->private_data);
	return 0;
}

#define MACHO_ALIAS_PREFAULT_PAGES	64UL
#define MACHO_ALIAS_PREFAULT_BACK	15UL

static bool macho_memory_pte_present(pmd_t *pmd, unsigned long addr)
{
	pte_t *ptep = pte_offset_map(pmd, addr);
	bool present;

	if (!ptep)
		return false;
	present = !pte_none(ptep_get(ptep));
	pte_unmap(ptep);
	return present;
}

static vm_fault_t macho_memory_alias_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct macho_memory_alias *alias = vma->vm_private_data;
	unsigned long pmd_start, pmd_end, back;
	unsigned int budget = MACHO_ALIAS_PREFAULT_PAGES - 1;
	vm_fault_t ret;

	if (vmf->pgoff >= alias->nr_pages)
		return VM_FAULT_SIGBUS;
	ret = vmf_insert_pfn(vma, vmf->address,
			     page_to_pfn(alias->pages[vmf->pgoff].page));
	if (ret != VM_FAULT_NOPAGE || !vmf->pmd)
		return ret;

	pmd_start = max(vma->vm_start, vmf->address & PMD_MASK);
	pmd_end = pmd_addr_end(vmf->address, vma->vm_end);
	back = min_t(unsigned long, MACHO_ALIAS_PREFAULT_BACK,
		     (vmf->address - pmd_start) >> PAGE_SHIFT);

	for (unsigned long i = 1; i <= back && budget; i++, budget--) {
		unsigned long addr = vmf->address - (i << PAGE_SHIFT);
		unsigned long pgoff = vmf->pgoff - i;

		if (macho_memory_pte_present(vmf->pmd, addr))
			break;
		if (vmf_insert_pfn(vma, addr,
				   page_to_pfn(alias->pages[pgoff].page)) !=
		    VM_FAULT_NOPAGE)
			break;
	}

	for (unsigned long addr = vmf->address + PAGE_SIZE, pgoff = vmf->pgoff + 1;
	     budget && addr < pmd_end && pgoff < alias->nr_pages;
	     addr += PAGE_SIZE, pgoff++, budget--) {
		if (macho_memory_pte_present(vmf->pmd, addr))
			break;
		if (vmf_insert_pfn(vma, addr,
				   page_to_pfn(alias->pages[pgoff].page)) !=
		    VM_FAULT_NOPAGE)
			break;
	}
	return ret;
}

static const struct vm_operations_struct macho_memory_alias_vm_ops = {
	.fault = macho_memory_alias_fault,
};

static int macho_memory_alias_prepare_backing(struct vm_area_desc *desc,
				      const struct file *backing)
{
	struct macho_memory_alias *alias = backing->private_data;
	int error;

	if (!vma_desc_test(desc, VMA_SHARED_BIT))
		return -EACCES;
	error = macho_memory_limit_vma(desc, alias->maximum);
	if (error)
		return error;
	if (desc->pgoff >= alias->nr_pages ||
	    vma_desc_pages(desc) > alias->nr_pages - desc->pgoff)
		return -EINVAL;
	desc->private_data = alias;
	desc->vm_ops = &macho_memory_alias_vm_ops;
	vma_desc_set_flags(desc, VMA_PFNMAP_BIT);
	if (alias->jit)
		vma_desc_set_flags(desc, VMA_MACHO_JIT_BIT);
	return 0;
}

static int macho_memory_alias_prepare(struct vm_area_desc *desc)
{
	return macho_memory_alias_prepare_backing(desc, desc->file);
}

unsigned long macho_memory_alias_zero_span(struct vm_area_struct *vma,
					   unsigned long addr,
					   unsigned long limit,
					   struct page **present_page)
{
	const struct macho_memory_alias *alias;
	unsigned long pgoff, cur;

	if (present_page)
		*present_page = NULL;
	if (!vma || vma->vm_ops != &macho_memory_alias_vm_ops)
		return 0;
	alias = vma->vm_private_data;
	if (!alias)
		return 0;
	pgoff = vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT);
	if (pgoff >= alias->nr_pages)
		return 0;
	if (alias->pages[pgoff].page != ZERO_PAGE(0)) {
		if (present_page) {
			get_page(alias->pages[pgoff].page);
			*present_page = alias->pages[pgoff].page;
		}
		return 0;
	}
	for (cur = (addr & PAGE_MASK) + PAGE_SIZE, pgoff++;
	     cur < limit && pgoff < alias->nr_pages;
	     cur += PAGE_SIZE, pgoff++) {
		if (alias->pages[pgoff].page != ZERO_PAGE(0))
			break;
	}
	return min(cur, limit) - addr;
}

static const struct file_operations macho_memory_alias_ops = {
	.owner = THIS_MODULE,
	.open = macho_memory_open,
	.mmap_prepare = macho_memory_alias_prepare,
	.release = macho_memory_alias_release,
};

static int macho_memory_alias_span(struct mm_struct *mm, struct vm_area_struct *vma,
				   unsigned long start, unsigned long nr_pages,
				   bool writable,
				   struct macho_memory_alias_page *pages)
{
	const struct macho_memory_pins *pins = NULL;
	const struct macho_memory_alias *alias = NULL;
	unsigned long i, offset = vma->vm_pgoff + ((start - vma->vm_start) >> PAGE_SHIFT);
	struct file *file = vma->vm_file;

	if (file && vma->vm_ops == &macho_memory_alias_vm_ops) {
		alias = vma->vm_private_data;
		if (offset >= alias->nr_pages || nr_pages > alias->nr_pages - offset)
			return -EFAULT;
		get_file(file);
	} else {
		file = macho_memory_pin_locked(mm, vma, start, nr_pages, writable);
		if (IS_ERR(file))
			return PTR_ERR(file);
		pins = file->private_data;
		offset = 0;
	}

	/* One reference per span keeps its original pin ownership alive. */
	pages[0].owner = file;
	for (i = 0; i < nr_pages; i++)
		pages[i].page = pins ? pins->pages[offset + i] : alias->pages[offset + i].page;
	return 0;
}

static struct file *macho_memory_shared_source(struct vm_area_struct *vma)
{
	struct file *file = vma->vm_file;

	if (!file || !vma_test(vma, VMA_MAYSHARE_BIT) || vma->vm_private_data ||
	    vma_test_any(vma, VMA_IO_BIT, VMA_PFNMAP_BIT, VMA_MIXEDMAP_BIT,
			 VMA_HUGETLB_BIT))
		return NULL;
	return macho_memory_backing_file(file);
}

static struct file *macho_memory_shared_backing(struct mm_struct *mm,
					       unsigned long start, unsigned long end,
					       struct macho_memory_alias_request *request,
					       u32 maximum)
{
	struct vm_area_struct *vma = vma_lookup(mm, start);
	struct file *backing = macho_memory_shared_source(vma);
	unsigned long addr, pgoff;

	if (!backing)
		return ERR_PTR(-EOPNOTSUPP);
	/* The caller has already checked that the entire interval is mapped. */
	pgoff = vma->vm_pgoff + ((start - vma->vm_start) >> PAGE_SHIFT);

	if (macho_memory_is_shmem_backed(backing) ||
	    macho_memory_is_cow_backed(backing) ||
	    macho_memory_is_purgable_backed(backing)) {
		if ((maximum & PROT_WRITE) && !(backing->f_mode & FMODE_WRITE))
			return ERR_PTR(-EACCES);
		/* VMA splits are allowed if the byte range is still contiguous. */
		for (addr = start; addr < end; addr = vma->vm_end) {
			unsigned long expected;

			vma = vma_lookup(mm, addr);
			if ((!vma_is_shmem(vma) && !macho_memory_is_cow_vma(vma) &&
			     !macho_memory_is_purgable_vma(vma)) ||
			    macho_memory_shared_source(vma) != backing ||
			    check_add_overflow(pgoff, (addr - start) >> PAGE_SHIFT, &expected) ||
			    vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT) != expected)
				return ERR_PTR(-EOPNOTSUPP);
		}
	} else if (!(maximum & PROT_WRITE) &&
		   macho_memory_is_pagecache_backed(backing)) {
		/* Allow contiguous multi-VMA read-only pagecache spans. */
		for (addr = start; addr < end; addr = vma->vm_end) {
			unsigned long expected;

			vma = vma_lookup(mm, addr);
			if (!macho_memory_filemap_ops(vma->vm_ops) ||
			    macho_memory_shared_source(vma) != backing ||
			    check_add_overflow(pgoff, (addr - start) >> PAGE_SHIFT, &expected) ||
			    vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT) != expected)
				return ERR_PTR(-EOPNOTSUPP);
		}
	} else {
		return ERR_PTR(-EOPNOTSUPP);
	}

	request->pgoff = pgoff;
	return get_file(backing);
}

struct file *macho_memory_alias_mm(struct mm_struct *mm, unsigned long start,
				   struct macho_memory_alias_request *request)
{
	struct macho_memory_alias *alias = NULL;
	unsigned long addr, end, size = request->size;
	unsigned long nr_pages;
	u32 current_prot = MACH_VM_PROT_ALL;
	u32 max_prot = current_prot;
	struct vm_area_struct *vma;
	struct file *file;
	bool shared_file = false;
	bool jit = true;
	int error;

	if (!mm || !size || !PAGE_ALIGNED(start | size))
		return ERR_PTR(-EINVAL);
	if (check_add_overflow(start, size, &end) || end > TASK_SIZE)
		return ERR_PTR(-EFAULT);
	if (mmap_read_lock_killable(mm))
		return ERR_PTR(-EINTR);

	vma = vma_lookup(mm, start);
	error = -EFAULT;
	if (!vma)
		goto unlock;
	if (request->single) {
		end = min(end, vma->vm_end);
		size = end - start;
	}
	/* Agree on the export rights before choosing the pin mode for any span. */
	for (addr = start; addr < end;) {
		vma = vma_lookup(mm, addr);
		if (!vma || userfaultfd_armed(vma)) {
			error = -EFAULT;
			goto unlock;
		}
		current_prot &= vma->vm_flags & MACH_VM_PROT_ALL;
		max_prot &= (vma->vm_flags >> 4) & MACH_VM_PROT_ALL;
		jit &= vma_test(vma, VMA_MACHO_JIT_BIT);
		if (!macho_memory_anon_view(vma) &&
		    !(vma->vm_file && (vma->vm_flags & VM_EXEC))) {
			current_prot &= ~PROT_EXEC;
			max_prot &= ~PROT_EXEC;
		}
		if (vma->vm_file && vma->vm_ops != &macho_memory_alias_vm_ops &&
		    vma_test(vma, VMA_MAYSHARE_BIT))
			shared_file = true;
		addr = vma->vm_end;
	}
	if (request->named) {
		u32 requested = request->protection;

		if (request->mask_protection)
			requested &= current_prot;
		if (!requested || (requested & ~(current_prot & max_prot))) {
			error = -EACCES;
			goto unlock;
		}
		current_prot = requested;
		max_prot = requested;
	}

	if (shared_file) {
		file = macho_memory_shared_backing(mm, start, end, request, max_prot);
		if (!IS_ERR(file)) {
			mmap_read_unlock(mm);
			goto success;
		}
		if (PTR_ERR(file) != -EOPNOTSUPP) {
			error = PTR_ERR(file);
			goto unlock;
		}
		/* Fall through to page-pinned alias for mixed/split shared ranges. */
	}

	nr_pages = size >> PAGE_SHIFT;
	error = -ENOMEM;
	if (nr_pages > (totalram_pages() >> 1))
		goto unlock;

	alias = kvzalloc(struct_size(alias, pages, nr_pages),
			 GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
	if (!alias)
		goto unlock;
	alias->nr_pages = nr_pages;
	alias->maximum = max_prot;
	alias->jit = jit;

	for (addr = start; addr < end;) {
		unsigned long next;

		vma = vma_lookup(mm, addr);
		next = min(end, vma->vm_end);
		error = macho_memory_alias_span(mm, vma, addr, (next - addr) >> PAGE_SHIFT,
						max_prot & PROT_WRITE,
						alias->pages + ((addr - start) >> PAGE_SHIFT));
		if (error)
			goto unlock;
		addr = next;
	}
	mmap_read_unlock(mm);

	if (max_prot & PROT_EXEC) {
		struct file *carrier __free(fput) = NULL;

		/*
		 * anon_inodefs is noexec. Give an executable anonymous view a
		 * shmem file for its VFS mapping, while faults still use the
		 * original pinned pages. There are no pages to reserve here.
		 */
		carrier = shmem_file_setup("[macho-exec-alias]", size,
					   mk_vma_flags(VMA_NORESERVE_BIT));
		if (IS_ERR(carrier)) {
			error = PTR_ERR(carrier);
			carrier = NULL;
			goto free_alias;
		}
		file = alloc_file_clone(carrier, O_RDWR, &macho_memory_alias_ops);
		if (!IS_ERR(file))
			file->private_data = alias;
	} else {
		file = anon_inode_getfile("[macho-memory-alias]", &macho_memory_alias_ops,
					  alias, O_RDWR);
	}
	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		goto free_alias;
	}
	request->pgoff = 0;
success:
	request->size = size;
	request->protection = current_prot;
	request->maximum = max_prot;
	return file;

unlock:
	mmap_read_unlock(mm);
free_alias:
	if (alias)
		macho_memory_alias_free(alias);
	return ERR_PTR(error);
}

struct file *macho_memory_alias(unsigned long start,
				struct macho_memory_alias_request *request)
{
	return macho_memory_alias_mm(current->mm, start, request);
}

struct macho_cow_shmem {
	struct file *shmem;
	const struct vm_operations_struct *shmem_vm_ops;
	struct mutex lock;
	struct list_head shrink_link;
	unsigned long nr_pages;
	unsigned long pending_pages;
	unsigned long scan_cursor;
	refcount_t users;
	bool shared_writable;
	bool dying;
	struct page *pages[];
};

#define MACHO_COW_SHRINK_RESERVE_PAGES	1024L
#define MACHO_COW_PENDING_SOFT_CAP	4096L

static DEFINE_SPINLOCK(macho_cow_shrink_lock);
static LIST_HEAD(macho_cow_shrink_list);
static atomic_long_t macho_cow_pending_total;

static void macho_cow_account_materialized(struct macho_cow_shmem *cow)
{
	bool accounted = false;

	scoped_guard(spinlock, &macho_cow_shrink_lock) {
		if (cow->pending_pages) {
			accounted = true;
			if (--cow->pending_pages == 0 &&
			    !list_empty(&cow->shrink_link))
				list_del_init(&cow->shrink_link);
		}
	}
	if (accounted)
		atomic_long_dec(&macho_cow_pending_total);
}

static int macho_cow_materialize_page(struct macho_cow_shmem *cow, pgoff_t pgoff,
				      unsigned long *materialized_out)
{
	struct inode *inode = file_inode(cow->shmem);
	unsigned long materialized = 0;
	struct folio *dst = NULL;
	unsigned long nr;
	pgoff_t base;
	bool fresh;
	int err;

	lockdep_assert_held(&cow->lock);
	if (!cow->pages[pgoff]) {
		if (materialized_out)
			*materialized_out = 0;
		return 0;
	}

	err = shmem_get_folio(inode, pgoff, ((loff_t)pgoff + 1) << PAGE_SHIFT,
			      &dst, SGP_WRITE);
	if (err)
		return err;

	base = dst->index;
	nr = folio_nr_pages(dst);
	fresh = !folio_test_uptodate(dst);
	for (unsigned long i = 0; i < nr; i++) {
		unsigned long idx = base + i;
		struct page *sub = folio_page(dst, i);
		struct page *src = idx < cow->nr_pages ? cow->pages[idx] : NULL;

		if (src) {
			copy_highpage(sub, src);
			smp_store_release(&cow->pages[idx], NULL);
			put_page(src);
			macho_cow_account_materialized(cow);
			materialized++;
		} else if (fresh) {
			clear_highpage(sub);
		}
	}
	flush_dcache_folio(dst);
	folio_mark_uptodate(dst);
	folio_mark_dirty(dst);
	folio_unlock(dst);
	folio_put(dst);
	if (materialized_out)
		*materialized_out = materialized;
	return 0;
}

static vm_fault_t macho_cow_shmem_fault(struct vm_fault *vmf)
{
	struct file *backing = macho_memory_backing_file(vmf->vma->vm_file);
	struct macho_cow_shmem *cow = backing->private_data;
	const struct vm_operations_struct *ops = READ_ONCE(cow->shmem_vm_ops);
	pgoff_t pgoff = vmf->pgoff;

	if (unlikely(pgoff >= cow->nr_pages || !ops))
		return VM_FAULT_SIGBUS;
	if (unlikely(smp_load_acquire(&cow->pages[pgoff]))) {
		mutex_lock(&cow->lock);
		if (cow->pages[pgoff]) {
			int err = macho_cow_materialize_page(cow, pgoff, NULL);

			if (unlikely(err)) {
				mutex_unlock(&cow->lock);
				return err == -ENOMEM ? VM_FAULT_OOM : VM_FAULT_SIGBUS;
			}
		}
		mutex_unlock(&cow->lock);
	}
	return ops->fault(vmf);
}

static const struct vm_operations_struct macho_cow_shmem_vm_ops = {
	.fault = macho_cow_shmem_fault,
};

static int macho_cow_mmap_prepare(struct vm_area_desc *desc)
{
	struct file *backing = macho_memory_backing_file(desc->file);
	struct macho_cow_shmem *cow = backing->private_data;
	struct vm_area_desc native = *desc;
	int err;

	native.file = cow->shmem;
	native.vm_file = cow->shmem;
	err = cow->shmem->f_op->mmap_prepare(&native);
	if (err)
		return err;
	if (native.vm_file != cow->shmem) {
		if (native.vm_file)
			fput(native.vm_file);
		return -EOPNOTSUPP;
	}
	if (vma_desc_test(desc, VMA_SHARED_BIT) &&
	    vma_desc_test(desc, VMA_MAYWRITE_BIT)) {
		scoped_guard(mutex, &cow->lock)
			cow->shared_writable = true;
	}
	if (!READ_ONCE(cow->shmem_vm_ops))
		WRITE_ONCE(cow->shmem_vm_ops, native.vm_ops);
	/*
	 * Prevent shmem_fault on zero holes and khugepaged from allocating or
	 * collapsing multi-page folios across unmaterialized cow->pages[] slots.
	 */
	vma_desc_set_flags(desc, VMA_NOHUGEPAGE_BIT);
	desc->vm_ops = &macho_cow_shmem_vm_ops;
	return 0;
}

static void macho_cow_shmem_free(struct macho_cow_shmem *cow)
{
	for (unsigned long i = 0; i < cow->nr_pages; i++) {
		if (cow->pages[i])
			put_page(cow->pages[i]);
	}
	if (cow->shmem)
		fput(cow->shmem);
	mutex_destroy(&cow->lock);
	kvfree(cow);
}

static void macho_cow_shmem_put(struct macho_cow_shmem *cow)
{
	if (refcount_dec_and_test(&cow->users))
		macho_cow_shmem_free(cow);
}

static int macho_cow_shmem_release(struct inode *inode, struct file *file)
{
	struct macho_cow_shmem *cow = file->private_data;
	unsigned long rem = 0;

	scoped_guard(spinlock, &macho_cow_shrink_lock) {
		WRITE_ONCE(cow->dying, true);
		if (!list_empty(&cow->shrink_link))
			list_del_init(&cow->shrink_link);
		rem = cow->pending_pages;
		cow->pending_pages = 0;
	}
	if (rem)
		atomic_long_sub(rem, &macho_cow_pending_total);
	macho_cow_shmem_put(cow);
	return 0;
}

/*
 * Demote unmapped orphan CoW-pinned pages into swappable shmem folios so stale
 * memory-entry ports held by sleeping daemons release unmapped anonymous folios
 * immediately instead of pinning them on the anonymous LRU.
 */
static struct macho_cow_shmem *macho_cow_next_demote_candidate(void)
{
	struct macho_cow_shmem *cow = NULL, *iter;

	spin_lock(&macho_cow_shrink_lock);
	list_for_each_entry(iter, &macho_cow_shrink_list, shrink_link) {
		if (!iter->dying && iter->pending_pages &&
		    refcount_inc_not_zero(&iter->users)) {
			cow = iter;
			list_move_tail(&cow->shrink_link, &macho_cow_shrink_list);
			break;
		}
	}
	spin_unlock(&macho_cow_shrink_lock);
	return cow;
}

static unsigned long macho_cow_demote_entry(struct macho_cow_shmem *cow,
					    unsigned long budget)
{
	unsigned long entry_scanned = 0, entry_freed = 0, mapped_seen = 0;

	if (!mutex_trylock(&cow->lock))
		return 0;

	while (entry_freed < budget && entry_scanned < cow->nr_pages &&
	       !READ_ONCE(cow->dying)) {
		unsigned long idx = cow->scan_cursor;
		struct page *page;

		if (idx >= cow->nr_pages)
			idx = 0;
		cow->scan_cursor = idx + 1;
		entry_scanned++;

		page = cow->pages[idx];
		if (!page)
			continue;
		if (folio_mapped(page_folio(page))) {
			if (!entry_freed && ++mapped_seen >= 64)
				break;
			continue;
		}
		{
			unsigned long materialized = 0;

			if (macho_cow_materialize_page(cow, idx, &materialized))
				break;
			entry_freed += materialized;
		}
		cond_resched();
	}
	mutex_unlock(&cow->lock);
	return entry_freed;
}

static void macho_cow_demote_work_fn(struct work_struct *work)
{
	unsigned int stalled = 0;

	while (atomic_long_read(&macho_cow_pending_total) >
	       MACHO_COW_PENDING_SOFT_CAP && stalled < 16) {
		struct macho_cow_shmem *cow = macho_cow_next_demote_candidate();
		unsigned long freed;

		if (!cow)
			break;
		freed = macho_cow_demote_entry(cow, 1024);
		macho_cow_shmem_put(cow);
		if (freed)
			stalled = 0;
		else
			stalled++;
		cond_resched();
	}
}

static DECLARE_WORK(macho_cow_demote_work, macho_cow_demote_work_fn);

static unsigned long macho_cow_shrink_count(struct shrinker *shrink,
					    struct shrink_control *sc)
{
	long pending = atomic_long_read(&macho_cow_pending_total) -
		       MACHO_COW_SHRINK_RESERVE_PAGES;

	return pending > 0 ? (unsigned long)pending : SHRINK_EMPTY;
}

static unsigned long macho_cow_shrink_scan(struct shrinker *shrink,
					   struct shrink_control *sc)
{
	unsigned long budget = sc->nr_to_scan;
	unsigned long freed = 0, inspected_entries = 0;

	if ((sc->gfp_mask & (__GFP_FS | __GFP_IO)) != (__GFP_FS | __GFP_IO))
		return SHRINK_STOP;

	while (freed < budget && inspected_entries < 32) {
		struct macho_cow_shmem *cow = macho_cow_next_demote_candidate();

		if (!cow)
			break;
		inspected_entries++;
		freed += macho_cow_demote_entry(cow, budget - freed);
		macho_cow_shmem_put(cow);
	}
	return freed;
}

static int __init macho_cow_shrinker_init(void)
{
	struct shrinker *shrinker;

	shrinker = shrinker_alloc(0, "macho-cow-shmem");
	if (!shrinker)
		return -ENOMEM;
	shrinker->count_objects = macho_cow_shrink_count;
	shrinker->scan_objects = macho_cow_shrink_scan;
	shrinker->batch = 512;
	shrinker->seeks = DEFAULT_SEEKS;
	shrinker_register(shrinker);
	return 0;
}
core_initcall(macho_cow_shrinker_init);

static const struct file_operations macho_cow_shmem_fops = {
	.open = macho_memory_open,
	.mmap_prepare = macho_cow_mmap_prepare,
	.release = macho_cow_shmem_release,
};

bool macho_memory_cow_page_pending(struct file *file, unsigned long pgoff)
{
	struct file *backing = macho_memory_backing_file(file);
	struct macho_cow_shmem *cow;

	if (!macho_memory_is_cow_backed(backing))
		return false;
	cow = backing->private_data;
	return pgoff < cow->nr_pages && READ_ONCE(cow->pages[pgoff]) != NULL;
}

/*
 * A read-only snapshot consumer can use a pending page without populating
 * shmem. The caller holds mmap_lock and has already excluded private PTEs
 * and swap entries. Never hold a page-table lock across cow->lock.
 * Materialization by a fault or the shrinker clears the slot under this
 * same mutex, so take an independent reference before dropping it.
 */
struct page *macho_memory_cow_get_pending(struct vm_area_struct *vma, unsigned long addr)
{
	struct macho_cow_shmem *cow;
	struct page *page;
	pgoff_t index;

	mmap_assert_locked(vma->vm_mm);
	if (!macho_memory_is_cow_vma(vma) || userfaultfd_armed(vma))
		return NULL;
	cow = macho_memory_backing_file(vma->vm_file)->private_data;
	index = linear_page_index(vma, addr);
	if (index >= cow->nr_pages || !READ_ONCE(cow->pages[index]))
		return NULL;
	guard(mutex)(&cow->lock);
	page = cow->pages[index];
	if (page)
		get_page(page);
	return page;
}

/*
 * Fast O(1) probe before falling back to a full 4 KiB memchr_inv scan.
 * Sampling first, second, middle, and tail 64-bit words catches both
 * header-populated and tail-populated pages in ~3 cachelines.
 */
static inline bool macho_page_probe_nonzero(const void *kaddr)
{
	const u64 *w = kaddr;

	return (w[0] | w[1] |
		w[(PAGE_SIZE / sizeof(u64)) / 2] |
		w[(PAGE_SIZE / sizeof(u64)) - 1]) != 0;
}

static inline bool macho_page_is_nonzero_full(const void *kaddr)
{
	return macho_page_probe_nonzero(kaddr) ||
	       memchr_inv(kaddr, 0, PAGE_SIZE) != NULL;
}

static int macho_cow_dup_nonzero_page(struct page *src, struct page **out)
{
	const void *kaddr = kmap_local_page(src);
	bool non_zero = macho_page_is_nonzero_full(kaddr);
	struct page *dst;

	kunmap_local(kaddr);
	if (!non_zero) {
		*out = NULL;
		return 0;
	}
	dst = alloc_page(GFP_HIGHUSER_MOVABLE);
	if (!dst)
		return -ENOMEM;
	copy_highpage(dst, src);
	*out = dst;
	return 0;
}

static int macho_cow_dup_nonzero_buf(const void *buf, struct page **out)
{
	struct page *dst;

	if (!macho_page_is_nonzero_full(buf)) {
		*out = NULL;
		return 0;
	}
	dst = alloc_page(GFP_HIGHUSER_MOVABLE);
	if (!dst)
		return -ENOMEM;
	memcpy_to_page(dst, 0, buf, PAGE_SIZE);
	*out = dst;
	return 0;
}

static int macho_cow_flatten_span(struct macho_cow_shmem *dst_cow,
				  struct vm_area_struct *src_vma,
				  unsigned long snap_start,
				  unsigned long span_start,
				  unsigned long span_end,
				  bool force_private_copy,
				  unsigned long *pending_out)
{
	struct file *src_backing = macho_memory_backing_file(src_vma->vm_file);
	struct macho_cow_shmem *src_cow = src_backing->private_data;
	unsigned long dst_idx = (span_start - snap_start) >> PAGE_SHIFT;
	pgoff_t src_pgoff = src_vma->vm_pgoff +
			    ((span_start - src_vma->vm_start) >> PAGE_SHIFT);
	unsigned long nr = (span_end - span_start) >> PAGE_SHIFT;
	unsigned long added = 0;
	int err = 0;

	mutex_lock(&src_cow->lock);
	for (unsigned long i = 0; i < nr; i++) {
		pgoff_t pgoff = src_pgoff + i;
		struct page *p;
		struct folio *entry, *sfolio = NULL;

		if (unlikely(pgoff >= src_cow->nr_pages)) {
			err = -EFAULT;
			break;
		}
		p = src_cow->pages[pgoff];
		if (p) {
			if (force_private_copy) {
				err = macho_cow_dup_nonzero_page(p, &dst_cow->pages[dst_idx + i]);
				if (err)
					break;
				if (dst_cow->pages[dst_idx + i])
					added++;
			} else {
				get_page(p);
				dst_cow->pages[dst_idx + i] = p;
				added++;
			}
			continue;
		}

		entry = filemap_get_entry(src_cow->shmem->f_mapping, pgoff);
		if (!entry)
			continue;
		if (!xa_is_value(entry) && !force_private_copy &&
		    !src_cow->shared_writable && folio_test_uptodate(entry)) {
			struct page *sp = folio_file_page(entry, pgoff);

			get_page(sp);
			folio_put(entry);
			dst_cow->pages[dst_idx + i] = sp;
			added++;
			continue;
		}
		if (!xa_is_value(entry))
			folio_put(entry);

		err = shmem_get_folio(file_inode(src_cow->shmem), pgoff, 0,
				      &sfolio, SGP_READ);
		if (err)
			break;
		if (sfolio) {
			struct page *sp = folio_file_page(sfolio, pgoff);

			folio_unlock(sfolio);
			if (!force_private_copy && !src_cow->shared_writable) {
				get_page(sp);
				dst_cow->pages[dst_idx + i] = sp;
				added++;
			} else {
				err = macho_cow_dup_nonzero_page(sp, &dst_cow->pages[dst_idx + i]);
				if (!err && dst_cow->pages[dst_idx + i])
					added++;
			}
			folio_put(sfolio);
			if (err)
				break;
		}
	}
	mutex_unlock(&src_cow->lock);
	if (pending_out)
		*pending_out += added;
	return err;
}

static int macho_cow_check_vmas(struct mm_struct *mm, unsigned long start,
				unsigned long end, bool foreign,
				unsigned long required_vm_flags, u32 *avail_out)
{
	u32 avail = PROT_READ | PROT_WRITE | PROT_EXEC;

	for (unsigned long cursor = start; cursor < end; ) {
		struct vm_area_struct *vma = vma_lookup(mm, cursor);

		if (!vma)
			return -EFAULT;
		if ((vma->vm_flags & required_vm_flags) != required_vm_flags ||
		    !arch_vma_access_permitted(vma, false, false, foreign))
			return -EACCES;
		if (!(vma->vm_flags & VM_WRITE))
			avail &= ~PROT_WRITE;
		if (!(vma->vm_flags & VM_EXEC))
			avail &= ~PROT_EXEC;
		cursor = min(end, vma->vm_end);
	}
	if (avail_out)
		*avail_out = avail;
	return 0;
}

static inline void macho_cow_note_tlb(unsigned long addr,
				      unsigned long *flush_start,
				      unsigned long *flush_end)
{
	if (addr < *flush_start)
		*flush_start = addr;
	if (addr + PAGE_SIZE > *flush_end)
		*flush_end = addr + PAGE_SIZE;
}

#define MACHO_COW_ZERO_CAND_BATCH	64

struct macho_cow_zero_cand {
	unsigned long addr;
	struct page *page;
	bool anon;
};

static inline bool macho_cow_share_pte_locked(struct mm_struct *mm,
					      struct macho_cow_shmem *cow,
					      unsigned long snap_start,
					      unsigned long cur, pte_t *ptep,
					      pte_t pte, struct page *page,
					      bool is_anon,
					      bool src_shared_writable,
					      bool has_ref,
					      unsigned long *flush_start,
					      unsigned long *flush_end,
					      unsigned long *pending)
{
	struct folio *folio = page_folio(page);

	if (folio_test_anon(folio)) {
		if (!has_ref)
			folio_get(folio);
		if (PageAnonExclusive(page)) {
			pte_t old = ptep_get_and_clear(mm, cur, ptep);

			if (unlikely(folio_try_share_anon_rmap_pte(folio, page))) {
				set_pte_at(mm, cur, ptep, old);
				if (!has_ref)
					folio_put(folio);
				return false;
			}
			set_pte_at(mm, cur, ptep, pte_wrprotect(old));
			if (pte_write(old))
				macho_cow_note_tlb(cur, flush_start, flush_end);
		} else if (unlikely(pte_write(pte))) {
			ptep_set_wrprotect(mm, cur, ptep);
			macho_cow_note_tlb(cur, flush_start, flush_end);
		}
		cow->pages[(cur - snap_start) >> PAGE_SHIFT] = page;
		(*pending)++;
		return true;
	}
	if (!is_anon && !src_shared_writable) {
		if (!has_ref)
			get_page(page);
		cow->pages[(cur - snap_start) >> PAGE_SHIFT] = page;
		(*pending)++;
		return true;
	}
	return false;
}

struct file *macho_memory_cow_snapshot(struct mm_struct *mm,
				       unsigned long start, unsigned long end,
				       const char *name, bool force_mayread,
				       unsigned long required_vm_flags,
				       u32 *prot_inout)
{
	unsigned long nr_pages = (end - start) >> PAGE_SHIFT;
	bool foreign = force_mayread || mm != current->mm;
	unsigned int gup_flags = force_mayread ? FOLL_FORCE : 0;
	unsigned long flush_start = ULONG_MAX, flush_end = 0;
	unsigned long pending = 0;
	struct vm_area_struct *vma = NULL, *locked_vma = NULL;
	void *scratch __free(kfree) = NULL;
	struct macho_cow_shmem *cow;
	struct file *shmem, *backing;
	bool write_locked = false;
	u32 avail = 0;
	int err;

	if (start >= end || !PAGE_ALIGNED(start | end))
		return ERR_PTR(-EINVAL);

	shmem = shmem_file_setup(name, end - start,
				 mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(shmem))
		return shmem;
	cow = kvzalloc(struct_size(cow, pages, nr_pages), GFP_KERNEL_ACCOUNT);
	if (!cow) {
		fput(shmem);
		return ERR_PTR(-ENOMEM);
	}
	mutex_init(&cow->lock);
	INIT_LIST_HEAD(&cow->shrink_link);
	refcount_set(&cow->users, 1);
	cow->shmem = shmem;
	cow->nr_pages = nr_pages;

	backing = alloc_file_clone(shmem, O_RDWR, &macho_cow_shmem_fops);
	if (IS_ERR(backing)) {
		err = PTR_ERR(backing);
		macho_cow_shmem_free(cow);
		return ERR_PTR(err);
	}
	backing->private_data = cow;

	if (mmap_write_lock_killable(mm)) {
		err = -EINTR;
		goto out_put;
	}
	write_locked = true;

	err = macho_cow_check_vmas(mm, start, end, foreign, required_vm_flags,
				   &avail);
	if (err)
		goto out_unlock;
	if (prot_inout) {
		u32 raw = *prot_inout;
		u32 req = raw & MACH_VM_PROT_ALL;

		if (raw & 0x40U /* VM_PROT_IS_MASK */) {
			req &= avail;
		} else if (req & ~avail) {
			err = -EACCES;
			goto out_unlock;
		}
		*prot_inout = req;
	}

	for (unsigned long addr = start; addr < end; ) {
		unsigned long limit;
		unsigned long dst_idx = (addr - start) >> PAGE_SHIFT;

		if (fatal_signal_pending(current)) {
			err = -EINTR;
			goto out_unlock;
		}
		if (!vma || addr >= vma->vm_end)
			vma = vma_lookup(mm, addr);
		if (unlikely(!vma)) {
			err = -EFAULT;
			goto out_unlock;
		}
		limit = min(end, vma->vm_end);

		if ((vma_is_anonymous(vma) ||
		     (macho_memory_is_cow_vma(vma) && !(vma->vm_flags & VM_SHARED))) &&
		    !userfaultfd_armed(vma)) {
			bool is_anon = vma_is_anonymous(vma);
			unsigned long span_end = 0;
			pgd_t *pgd;
			p4d_t *p4d;
			pud_t *pud;
			pmd_t *pmd = NULL;
			pmd_t pmdval = __pmd(0);

			if (locked_vma != vma) {
				vma_start_write(vma);
				locked_vma = vma;
			}

			pgd = pgd_offset(mm, addr);
			if (pgd_none(*pgd)) {
				span_end = pgd_addr_end(addr, limit);
			} else if (!unlikely(pgd_bad(*pgd))) {
				p4d = p4d_offset(pgd, addr);
				if (p4d_none(*p4d)) {
					span_end = p4d_addr_end(addr, limit);
				} else if (!unlikely(p4d_bad(*p4d))) {
					pud = pud_offset(p4d, addr);
					if (pud_none(*pud)) {
						span_end = pud_addr_end(addr, limit);
					} else if (!pud_leaf(*pud) && !unlikely(pud_bad(*pud))) {
						pmd = pmd_offset(pud, addr);
						if (pmd_trans_huge(*pmd))
							split_huge_pmd(vma, pmd, addr);
						pmdval = pmdp_get_lockless(pmd);
						if (pmd_none(pmdval))
							span_end = pmd_addr_end(addr, limit);
					}
				}
			}

			if (span_end) {
				if (!is_anon) {
					err = macho_cow_flatten_span(cow, vma, start,
								     addr, span_end,
								     false, &pending);
					if (err)
						goto out_unlock;
				}
				addr = span_end;
				cond_resched();
				continue;
			}

			if (pmd && pmd_present(pmdval) && !pmd_leaf(pmdval) &&
			    !unlikely(pmd_bad(pmdval)) &&
			    !pmd_is_macho_shared_borrow(mm, pmdval)) {
				unsigned long pmd_end = pmd_addr_end(addr, limit);
				unsigned long hole_start = 0, hole_end = 0;
				struct macho_cow_shmem *src_cow = NULL;
				bool src_shared_writable = true;
				struct macho_cow_zero_cand cands[MACHO_COW_ZERO_CAND_BATCH];
				unsigned int nr_cands = 0;
				spinlock_t *ptl;
				pte_t *ptep;

				if (!is_anon) {
					struct file *sb = macho_memory_backing_file(vma->vm_file);

					src_cow = sb->private_data;
					src_shared_writable = READ_ONCE(src_cow->shared_writable);
				}

				ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
				if (ptep) {
					unsigned long cur = addr;

					for (; cur < pmd_end; cur += PAGE_SIZE, ptep++) {
						pte_t pte = ptep_get(ptep);
						struct page *page;
						struct folio *folio;
						const void *kaddr;
						bool fast_nonzero;

						if (pte_none(pte)) {
							if (is_anon)
								continue;
							hole_start = cur;
							hole_end = cur + PAGE_SIZE;
							for (ptep++; hole_end < pmd_end;
							     hole_end += PAGE_SIZE, ptep++) {
								if (!pte_none(ptep_get(ptep)))
									break;
							}
							ptep -= (hole_end - cur) >> PAGE_SHIFT;
							break;
						}
						if (!pte_present(pte))
							break;
						if (is_zero_pfn(pte_pfn(pte)))
							continue;
						page = vm_normal_page(vma, cur, pte);
						if (!page)
							break;
						kaddr = kmap_local_page(page);
						fast_nonzero = macho_page_probe_nonzero(kaddr);
						kunmap_local(kaddr);

						if (fast_nonzero) {
							if (!macho_cow_share_pte_locked(
									mm, cow, start, cur,
									ptep, pte, page,
									is_anon,
									src_shared_writable,
									false,
									&flush_start,
									&flush_end,
									&pending))
								break;
							continue;
						}

						/*
						 * Candidate zero page: defer the 4 KiB
						 * memchr_inv scan until after ptl unlock.
						 */
						folio = page_folio(page);
						if (!folio_test_anon(folio) &&
						    (is_anon || src_shared_writable))
							break;
						folio_get(folio);
						cands[nr_cands++] = (struct macho_cow_zero_cand) {
							.addr = cur,
							.page = page,
							.anon = folio_test_anon(folio),
						};
						if (nr_cands == MACHO_COW_ZERO_CAND_BATCH) {
							cur += PAGE_SIZE;
							ptep++;
							break;
						}
					}
					pte_unmap_unlock(ptep - ((cur - addr) >> PAGE_SHIFT), ptl);

					if (nr_cands) {
						u64 nonzero_mask = 0;

						for (unsigned int i = 0; i < nr_cands; i++) {
							const void *kaddr = kmap_local_page(cands[i].page);
							bool nz = memchr_inv(kaddr, 0, PAGE_SIZE) != NULL;

							kunmap_local(kaddr);
							if (nz)
								nonzero_mask |= BIT_ULL(i);
							else
								folio_put(page_folio(cands[i].page));
						}

						if (nonzero_mask) {
							unsigned long first_nz = cands[__ffs64(nonzero_mask)].addr;
							pte_t *base_ptep = pte_offset_map_lock(mm, pmd, first_nz, &ptl);
							u64 dup_mask = 0;

							if (base_ptep) {
								for (unsigned int i = 0; i < nr_cands; i++) {
									unsigned long caddr;
									pte_t *cptep, cpte;
									struct page *cpage;

									if (!(nonzero_mask & BIT_ULL(i)))
										continue;
									caddr = cands[i].addr;
									cptep = base_ptep + ((caddr - first_nz) >> PAGE_SHIFT);
									cpte = ptep_get(cptep);
									cpage = pte_present(cpte) ?
										vm_normal_page(vma, caddr, cpte) : NULL;
									if (likely(cpage == cands[i].page) &&
									    macho_cow_share_pte_locked(
											mm, cow, start, caddr,
											cptep, cpte, cpage,
											is_anon,
											src_shared_writable,
											true,
											&flush_start,
											&flush_end,
											&pending))
										continue;
									/* Defer sleeping page allocation until after ptl unlock. */
									dup_mask |= BIT_ULL(i);
								}
								pte_unmap_unlock(base_ptep, ptl);
							} else {
								dup_mask = nonzero_mask;
							}

							for (unsigned int i = 0; dup_mask && i < nr_cands; i++) {
								unsigned long caddr;

								if (!(dup_mask & BIT_ULL(i)))
									continue;
								caddr = cands[i].addr;
								err = macho_cow_dup_nonzero_page(
										cands[i].page,
										&cow->pages[(caddr - start) >> PAGE_SHIFT]);
								folio_put(page_folio(cands[i].page));
								if (err) {
									for (unsigned int j = i + 1; j < nr_cands; j++) {
										if (dup_mask & BIT_ULL(j))
											folio_put(page_folio(cands[j].page));
									}
									goto out_unlock;
								}
								if (cow->pages[(caddr - start) >> PAGE_SHIFT])
									pending++;
							}
						}
					}

					if (hole_end > hole_start) {
						err = macho_cow_flatten_span(cow, vma, start,
									     hole_start, hole_end,
									     false, &pending);
						if (err)
							goto out_unlock;
						addr = hole_end;
						cond_resched();
						continue;
					}
					if (cur > addr) {
						addr = cur;
						cond_resched();
						continue;
					}
				}
			}
		}

		if (vma->vm_ops == &macho_memory_alias_vm_ops) {
			const struct macho_memory_alias *alias = vma->vm_private_data;
			unsigned long off = vma->vm_pgoff + ((addr - vma->vm_start) >> PAGE_SHIFT);

			if (unlikely(off >= alias->nr_pages)) {
				err = -EFAULT;
				goto out_unlock;
			}
			err = macho_cow_dup_nonzero_page(alias->pages[off].page,
							 &cow->pages[dst_idx]);
			if (err)
				goto out_unlock;
			if (cow->pages[dst_idx])
				pending++;
			addr += PAGE_SIZE;
			cond_resched();
			continue;
		}

		if (vma->vm_file && (vma->vm_flags & VM_SHARED) &&
		    !userfaultfd_missing(vma)) {
			struct file *sb = macho_memory_backing_file(vma->vm_file);
			pgoff_t spgoff = vma->vm_pgoff +
					 ((addr - vma->vm_start) >> PAGE_SHIFT);

			if (macho_memory_is_cow_backed(sb)) {
				err = macho_cow_flatten_span(cow, vma, start, addr,
							     addr + PAGE_SIZE, true,
							     &pending);
				if (err)
					goto out_unlock;
				addr += PAGE_SIZE;
				cond_resched();
				continue;
			}
			if (macho_memory_is_shmem_backed(sb) ||
			    macho_memory_is_purgable_backed(sb)) {
				struct folio *sfolio = NULL;

				err = shmem_get_folio(file_inode(sb), spgoff, 0,
						      &sfolio, SGP_READ);
				if (err)
					goto out_unlock;
				if (sfolio) {
					struct page *sp = folio_file_page(sfolio, spgoff);

					folio_unlock(sfolio);
					err = macho_cow_dup_nonzero_page(sp, &cow->pages[dst_idx]);
					folio_put(sfolio);
					if (err)
						goto out_unlock;
					if (cow->pages[dst_idx])
						pending++;
				}
				addr += PAGE_SIZE;
				cond_resched();
				continue;
			}
		}

		/* Rare fallback: swapped-out, DMA-pinned, file pagecache, or device VMA. */
		if (flush_end > flush_start) {
			flush_tlb_mm_range(mm, flush_start, flush_end, PAGE_SHIFT, false);
			flush_start = ULONG_MAX;
			flush_end = 0;
		}
		mmap_write_unlock(mm);
		write_locked = false;
		locked_vma = NULL;
		vma = NULL;

		if (mmap_read_lock_killable(mm)) {
			err = -EINTR;
			goto out_put;
		}
		vma = vma_lookup(mm, addr);
		if (!vma) {
			mmap_read_unlock(mm);
			err = -EFAULT;
			goto out_put;
		}
		if ((vma->vm_flags & required_vm_flags) != required_vm_flags ||
		    !arch_vma_access_permitted(vma, false, false, foreign)) {
			mmap_read_unlock(mm);
			err = -EACCES;
			goto out_put;
		}
		if ((vma->vm_flags & (VM_IO | VM_PFNMAP)) &&
		    vma->vm_ops && vma->vm_ops->access) {
			int copied = 0;

			if (!scratch) {
				scratch = kmalloc(PAGE_SIZE, GFP_KERNEL_ACCOUNT);
				if (!scratch) {
					mmap_read_unlock(mm);
					err = -ENOMEM;
					goto out_put;
				}
			}
			while (copied < PAGE_SIZE) {
				int bytes = vma->vm_ops->access(vma, addr + copied,
								scratch + copied,
								PAGE_SIZE - copied, 0);
				if (bytes <= 0 || bytes > PAGE_SIZE - copied) {
					mmap_read_unlock(mm);
					err = bytes < 0 ? bytes : -EFAULT;
					goto out_put;
				}
				copied += bytes;
			}
			mmap_read_unlock(mm);
			err = macho_cow_dup_nonzero_buf(scratch, &cow->pages[dst_idx]);
			if (err)
				goto out_put;
			if (cow->pages[dst_idx])
				pending++;
		} else {
			struct page *gup_page = NULL;
			long pinned = get_user_pages_remote(mm, addr, 1, gup_flags,
							    &gup_page, NULL);
			mmap_read_unlock(mm);
			if (pinned != 1) {
				err = pinned < 0 ? (int)pinned : -EFAULT;
				goto out_put;
			}
			err = macho_cow_dup_nonzero_page(gup_page, &cow->pages[dst_idx]);
			put_page(gup_page);
			if (err)
				goto out_put;
			if (cow->pages[dst_idx])
				pending++;
		}

		vma = NULL;
		addr += PAGE_SIZE;
		if (addr < end) {
			if (mmap_write_lock_killable(mm)) {
				err = -EINTR;
				goto out_put;
			}
			write_locked = true;
			err = macho_cow_check_vmas(mm, addr, end, foreign,
						   required_vm_flags, NULL);
			if (err)
				goto out_unlock;
		}
	}

	if (write_locked) {
		if (flush_end > flush_start)
			flush_tlb_mm_range(mm, flush_start, flush_end, PAGE_SHIFT, false);
		mmap_write_unlock(mm);
	}
	if (pending) {
		long total;

		scoped_guard(spinlock, &macho_cow_shrink_lock) {
			cow->pending_pages = pending;
			total = atomic_long_add_return(pending,
						       &macho_cow_pending_total);
			list_add_tail(&cow->shrink_link, &macho_cow_shrink_list);
		}
		if (total > MACHO_COW_PENDING_SOFT_CAP)
			schedule_work(&macho_cow_demote_work);
	}
	return backing;

out_unlock:
	if (write_locked) {
		if (flush_end > flush_start)
			flush_tlb_mm_range(mm, flush_start, flush_end, PAGE_SHIFT, false);
		mmap_write_unlock(mm);
	}
out_put:
	fput(backing);
	return ERR_PTR(err);
}

/* Purgeable VM object backing (shared between named entries and VM_FLAGS_PURGABLE). */
#define MACHO_VM_PURGABLE_SET_STATE		0
#define MACHO_VM_PURGABLE_GET_STATE		1
#define MACHO_VM_PURGABLE_PURGE_ALL		2
#define MACHO_VM_PURGABLE_NONVOLATILE		0
#define MACHO_VM_PURGABLE_VOLATILE		1
#define MACHO_VM_PURGABLE_EMPTY			2
#define MACHO_VM_PURGABLE_DENY			3
#define MACHO_VM_PURGABLE_STATE_MASK		0x3
#define MACHO_VM_PURGABLE_GROUP_SHIFT		8
#define MACHO_VM_PURGABLE_GROUP_MASK		(0x7 << MACHO_VM_PURGABLE_GROUP_SHIFT)
#define MACHO_VM_PURGABLE_DEBUG_EMPTY		(0x1 << 12)
#define MACHO_VM_PURGABLE_ALL_MASKS		(0x3 | (1 << 4) | (1 << 5) | (1 << 6) | \
						 (7 << 8) | (3 << 12) | (1 << 16))

struct macho_purgable_obj {
	struct file *shmem;
	struct mutex lock;
	struct list_head volatile_link;
	refcount_t refs;
	s32 state;
	u8 group;
	bool kernel_only;
	bool debug_empty;
	bool dying;
};

static DEFINE_SPINLOCK(macho_purgable_list_lock);
static LIST_HEAD(macho_purgable_volatile_list);

static void macho_purgable_free(struct macho_purgable_obj *obj)
{
	if (obj->shmem)
		fput(obj->shmem);
	mutex_destroy(&obj->lock);
	kfree(obj);
}

static void macho_purgable_put(struct macho_purgable_obj *obj)
{
	if (refcount_dec_and_test(&obj->refs))
		macho_purgable_free(obj);
}

static int macho_purgable_mmap_prepare(struct vm_area_desc *desc)
{
	struct file *backing = macho_memory_backing_file(desc->file);
	struct macho_purgable_obj *obj = backing->private_data;
	struct vm_area_desc native = *desc;
	int err;

	native.file = obj->shmem;
	native.vm_file = obj->shmem;
	err = obj->shmem->f_op->mmap_prepare(&native);
	if (err)
		return err;
	if (native.vm_file != obj->shmem) {
		if (native.vm_file)
			fput(native.vm_file);
		return -EOPNOTSUPP;
	}
	desc->vm_ops = native.vm_ops;
	return 0;
}

static int macho_purgable_release(struct inode *inode, struct file *file)
{
	struct macho_purgable_obj *obj = file->private_data;

	scoped_guard(spinlock, &macho_purgable_list_lock) {
		WRITE_ONCE(obj->dying, true);
		if (!list_empty(&obj->volatile_link))
			list_del_init(&obj->volatile_link);
	}
	macho_purgable_put(obj);
	return 0;
}

static const struct file_operations macho_purgable_fops = {
	.open = macho_memory_open,
	.mmap_prepare = macho_purgable_mmap_prepare,
	.release = macho_purgable_release,
};

struct file *macho_memory_purgable_create(size_t size, bool kernel_only)
{
	struct macho_purgable_obj *obj;
	struct file *shmem, *file;

	shmem = shmem_file_setup("[darwin-purgable]", size,
				 mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(shmem))
		return shmem;
	obj = kzalloc(sizeof(*obj), GFP_KERNEL_ACCOUNT);
	if (!obj) {
		fput(shmem);
		return ERR_PTR(-ENOMEM);
	}
	mutex_init(&obj->lock);
	INIT_LIST_HEAD(&obj->volatile_link);
	refcount_set(&obj->refs, 1);
	obj->shmem = shmem;
	obj->state = MACHO_VM_PURGABLE_NONVOLATILE;
	obj->kernel_only = kernel_only;

	file = alloc_file_clone(shmem, O_RDWR, &macho_purgable_fops);
	if (IS_ERR(file)) {
		macho_purgable_free(obj);
		return file;
	}
	file->private_data = obj;
	return file;
}

u32 macho_memory_purgable_control_file(struct file *backing, s32 control,
				       s32 *state, bool allow_purge_all)
{
	struct macho_purgable_obj *obj;
	s32 old_state, new_state;

	if (control == MACHO_VM_PURGABLE_PURGE_ALL) {
		if (!allow_purge_all)
			return 4; /* KERN_INVALID_ARGUMENT */
		macho_memory_purgable_purge_all();
		return 0; /* KERN_SUCCESS */
	}
	if (control != MACHO_VM_PURGABLE_SET_STATE &&
	    control != MACHO_VM_PURGABLE_GET_STATE)
		return 4; /* KERN_INVALID_ARGUMENT */
	if (!macho_memory_is_purgable_backed(backing))
		return 4; /* KERN_INVALID_ARGUMENT */
	if (control == MACHO_VM_PURGABLE_SET_STATE &&
	    ((*state & ~MACHO_VM_PURGABLE_ALL_MASKS) != 0 ||
	     (*state & MACHO_VM_PURGABLE_STATE_MASK) == MACHO_VM_PURGABLE_DENY))
		return 4; /* KERN_INVALID_ARGUMENT */

	obj = backing->private_data;
	guard(mutex)(&obj->lock);
	old_state = obj->state;
	if (control == MACHO_VM_PURGABLE_GET_STATE) {
		*state = old_state;
		return 0; /* KERN_SUCCESS */
	}
	if (obj->kernel_only)
		return 2; /* KERN_PROTECTION_FAILURE */

	if (*state & MACHO_VM_PURGABLE_DEBUG_EMPTY)
		obj->debug_empty = true;
	new_state = *state & MACHO_VM_PURGABLE_STATE_MASK;
	if (new_state == MACHO_VM_PURGABLE_VOLATILE &&
	    (old_state == MACHO_VM_PURGABLE_EMPTY || obj->debug_empty))
		new_state = MACHO_VM_PURGABLE_EMPTY;

	if (new_state == MACHO_VM_PURGABLE_EMPTY) {
		shmem_truncate_range(file_inode(obj->shmem), 0, (loff_t)-1);
		scoped_guard(spinlock, &macho_purgable_list_lock) {
			if (!list_empty(&obj->volatile_link))
				list_del_init(&obj->volatile_link);
		}
	} else if (new_state == MACHO_VM_PURGABLE_VOLATILE) {
		obj->group = (*state & MACHO_VM_PURGABLE_GROUP_MASK) >>
			     MACHO_VM_PURGABLE_GROUP_SHIFT;
		scoped_guard(spinlock, &macho_purgable_list_lock) {
			if (!obj->dying && list_empty(&obj->volatile_link))
				list_add_tail(&obj->volatile_link,
					      &macho_purgable_volatile_list);
		}
	} else {
		scoped_guard(spinlock, &macho_purgable_list_lock) {
			if (!list_empty(&obj->volatile_link))
				list_del_init(&obj->volatile_link);
		}
	}

	obj->state = new_state;
	*state = old_state;
	return 0; /* KERN_SUCCESS */
}

void macho_memory_purgable_purge_all(void)
{
	for (;;) {
		struct macho_purgable_obj *obj = NULL, *iter;

		scoped_guard(spinlock, &macho_purgable_list_lock) {
			list_for_each_entry(iter, &macho_purgable_volatile_list,
					    volatile_link) {
				if (!iter->dying && refcount_inc_not_zero(&iter->refs)) {
					obj = iter;
					list_del_init(&obj->volatile_link);
					break;
				}
			}
		}
		if (!obj)
			break;
		scoped_guard(mutex, &obj->lock) {
			if (obj->state == MACHO_VM_PURGABLE_VOLATILE) {
				shmem_truncate_range(file_inode(obj->shmem), 0, (loff_t)-1);
				obj->state = MACHO_VM_PURGABLE_EMPTY;
			}
		}
		macho_purgable_put(obj);
		cond_resched();
	}
}

int macho_memory_backing_page_counts(struct file *backing, u64 offset, u64 size,
				     u64 *resident, u64 *dirty, u64 *swapped)
{
	pgoff_t first, count;
	u64 res = 0, drt = 0, swp = 0;

	if (!backing)
		return -EINVAL;
	first = (offset & PAGE_MASK) >> PAGE_SHIFT;
	count = (PAGE_ALIGN((offset & ~PAGE_MASK) + size)) >> PAGE_SHIFT;

	if (macho_memory_is_pfn_backed(backing)) {
		const struct macho_memory_alias *alias = backing->private_data;
		pgoff_t limit = min_t(pgoff_t, first + count, alias->nr_pages);

		for (pgoff_t i = first; i < limit; i++) {
			struct page *p = alias->pages[i].page;

			if (!p || p == ZERO_PAGE(0))
				continue;
			res++;
			if (folio_test_dirty(page_folio(p)) || (alias->maximum & PROT_WRITE))
				drt++;
		}
	} else {
		struct address_space *mapping = backing->f_mapping;

		if (macho_memory_is_purgable_backed(backing)) {
			struct macho_purgable_obj *obj = backing->private_data;
			mapping = obj->shmem->f_mapping;
		} else if (macho_memory_is_cow_backed(backing)) {
			struct macho_cow_shmem *cow = backing->private_data;

			guard(mutex)(&cow->lock);
			for (pgoff_t i = 0; i < count && first + i < cow->nr_pages; i++) {
				if (cow->pages[first + i]) {
					res++;
					drt++;
				} else {
					struct folio *f = filemap_get_entry(cow->shmem->f_mapping,
									    first + i);
					if (!f)
						continue;
					if (xa_is_value(f)) {
						swp++;
					} else {
						if (folio_test_uptodate(f)) {
							res++;
							if (folio_test_dirty(f))
								drt++;
						}
						folio_put(f);
					}
				}
			}
			goto done;
		}

		if (!mapping)
			return -EINVAL;
		for (pgoff_t i = 0; i < count; i++) {
			struct folio *f = filemap_get_entry(mapping, first + i);

			if (!f)
				continue;
			if (xa_is_value(f)) {
				if (shmem_mapping(mapping))
					swp++;
			} else {
				if (folio_test_uptodate(f)) {
					res++;
					if (folio_test_dirty(f))
						drt++;
				}
				folio_put(f);
			}
		}
	}
done:
	if (resident)
		*resident = res;
	if (dirty)
		*dirty = drt;
	if (swapped)
		*swapped = swp;
	return 0;
}
