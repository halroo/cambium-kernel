// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin mprotect(), VM_PROT_COPY, and VM_PROT_SET_MAXIMUM support.
 */

#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mman.h>
#include <linux/pagewalk.h>
#include <linux/shmem_fs.h>
#include <linux/userfaultfd_k.h>
#include <linux/macho_ipc.h>
#include <linux/macho_memory.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>

#include "internal.h"

static int macho_copy_pte_entry(pte_t *ptep, unsigned long addr,
				unsigned long end, struct mm_walk *walk)
{
	pte_t pte = ptep_get(ptep);
	struct page *page;

	if (!pte_present(pte))
		return 0;
	page = vm_normal_page(walk->vma, addr, pte);
	/*
	 * Private file pages already fault to anonymous copies on write.
	 * An anonymous page can instead be reused in place. If it is
	 * pinned, splitting its backing from any existing aliases needs
	 * a separate operation.
	 */
	if (page && PageAnon(page) && folio_maybe_dma_pinned(page_folio(page)))
		return -EACCES;
	return 0;
}

static int macho_copy_pmd_entry(pmd_t *pmdp, unsigned long addr,
				unsigned long end, struct mm_walk *walk)
{
	pmd_t pmd = pmdp_get_lockless(pmdp);

	/* Decline huge leaves and migration entries without splitting them. */
	if (pmd_none(pmd) || pmd_is_macho_shared_borrow_addr(walk->mm, addr, pmd)) {
		walk->action = ACTION_CONTINUE;
		return 0;
	}
	return !pmd_present(pmd) || pmd_leaf(pmd) ? -EACCES : 0;
}

static int macho_copy_pud_entry(pud_t *pudp, unsigned long addr,
				unsigned long end, struct mm_walk *walk)
{
	pud_t pud = pudp_get(pudp);

	if (pud_none(pud)) {
		walk->action = ACTION_CONTINUE;
		return 0;
	}
	return !pud_present(pud) || pud_leaf(pud) ? -EACCES : 0;
}

static const struct mm_walk_ops macho_copy_walk_ops = {
	.pud_entry = macho_copy_pud_entry,
	.pmd_entry = macho_copy_pmd_entry,
	.pte_entry = macho_copy_pte_entry,
	.walk_lock = PGWALK_WRLOCK,
};

static bool macho_copy_private_vma(struct vm_area_struct *vma)
{
	struct file *file = vma->vm_file;
	struct inode *inode;

	if (vma_is_sealed(vma) || vma_is_macho_permanent(vma) || userfaultfd_armed(vma) ||
	    (vma->vm_flags & (VM_MAYSHARE | VM_SHARED | VM_IO |
			      VM_PFNMAP | VM_MIXEDMAP |
			      VM_HUGETLB | VM_SHADOW_STACK)))
		return false;
	if (vma_is_anonymous(vma))
		return true;
	if (!file || vma->vm_private_data || !vma->vm_ops)
		return false;
	inode = file_inode(file);
	return S_ISREG(inode->i_mode) && !IS_DAX(inode) &&
	       file->f_mapping == inode->i_mapping &&
	       (vma->vm_ops->fault == filemap_fault || vma_is_shmem(vma) ||
		macho_memory_is_cow_vma(vma));
}

int macho_check_private_copy_range(struct mm_struct *mm, unsigned long start,
				   unsigned long end, unsigned long prot)
{
	VMA_ITERATOR(vmi, mm, start);
	vm_flags_t required = (calc_vm_prot_bits(prot, 0) & (VM_READ | VM_EXEC)) << 4;
	struct vm_area_struct *vma;

	for_each_vma_range(vmi, vma, end) {
		int error;

		if (vma->vm_start > start)
			return -ENOMEM;
		if (!macho_copy_private_vma(vma) || (required & ~vma->vm_flags))
			return -EACCES;
		/*
		 * The mmap write lock excludes new Mach alias pins. The walker
		 * also write-locks each VMA against concurrent user faults.
		 */
		error = walk_page_range_vma(vma, start, min(end, vma->vm_end),
					    &macho_copy_walk_ops, NULL);
		if (error)
			return error;
		start = vma->vm_end;
	}
	return start >= end ? 0 : -ENOMEM;
}

int macho_check_mprotect_max_range(struct mm_struct *mm, unsigned long start,
				   unsigned long end, vm_flags_t maximum)
{
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;

	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > start)
			return -ENOMEM;
		if (vma_is_sealed(vma) || (maximum & ~vma->vm_flags))
			return -EACCES;
		start = vma->vm_end;
	}
	return start >= end ? 0 : -ENOMEM;
}

bool macho_mprotect_deny_wx(struct vm_area_struct *vma, vm_flags_t newflags)
{
	/* Intel Darwin allows W+X on anonymous views without CS enforcement. */
	return darwin_mm_is_macho(current->mm) &&
	       (newflags & (VM_WRITE | VM_EXEC)) == (VM_WRITE | VM_EXEC) &&
	       !macho_memory_anon_view(vma) &&
	       !(vma_is_anon_shmem(vma) && vma->vm_file &&
		 IS_PRIVATE(file_inode(vma->vm_file)));
}

static bool macho_try_expand_stack_mprotect(unsigned long start, size_t len)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long addr = start & PAGE_MASK;
	bool expanded = false;

	if (!len || mmap_write_lock_killable(mm))
		return false;
	vma = find_vma(mm, addr);
	if (vma && vma->vm_start > addr && (vma->vm_flags & VM_GROWSDOWN) &&
	    vma->vm_end - addr <= rlimit(RLIMIT_STACK))
		expanded = find_extend_vma_locked(mm, addr) != NULL;
	mmap_write_unlock(mm);
	return expanded;
}

int macho_mprotect(unsigned long start, size_t len, unsigned long prot, bool copy)
{
	int err = do_mprotect_pkey(start, len, prot, -1, copy, false);

	if (unlikely(err == -ENOMEM) && macho_try_expand_stack_mprotect(start, len))
		err = do_mprotect_pkey(start, len, prot, -1, copy, false);
	return err;
}

int macho_mprotect_max(unsigned long start, size_t len, unsigned long prot)
{
	int err;

	if (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC))
		return -EINVAL;
	err = do_mprotect_pkey(start, len, prot, -1, false, true);
	if (unlikely(err == -ENOMEM) && macho_try_expand_stack_mprotect(start, len))
		err = do_mprotect_pkey(start, len, prot, -1, false, true);
	return err;
}
