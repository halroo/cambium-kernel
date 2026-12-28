// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin task footprint accounting and dyld shared-region PMD borrowing.
 */

#include <linux/hugetlb.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/pgalloc.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/macho_memory.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>

#include <asm/tlb.h>
#include <asm/tlbflush.h>

#include "internal.h"

u64 macho_footprint_from_internal(struct mm_struct *mm, unsigned long pages)
{
	return ((u64)pages + get_mm_counter_sum(mm, MM_SWAPENTS)) << PAGE_SHIFT;
}

u64 macho_footprint_bytes(struct mm_struct *mm)
{
	unsigned long anon = get_mm_counter_sum(mm, MM_ANONPAGES);

	return macho_footprint_from_internal(mm, anon - min(anon, macho_reusable_pages(mm)));
}

#ifdef CONFIG_SPLIT_PTE_PTLOCKS
static inline bool macho_vma_can_borrow_pmd(const struct vm_area_struct *vma,
					    unsigned long pmd_addr)
{
	return vma_test(vma, VMA_MACHO_SHARED_PMD_BIT) &&
		!(vma->vm_flags & (VM_WRITE | VM_SHARED | VM_MAYBE_GUARD |
				   VM_UFFD_MISSING | VM_UFFD_WP)) &&
		!READ_ONCE(vma->anon_vma) &&
		vma->vm_mm && !darwin_mm_ro(vma->vm_mm)->shared_submap &&
		READ_ONCE(darwin_mm_ro(vma->vm_mm)->shared_snapshot) &&
		pmd_addr >= vma->vm_start &&
		pmd_addr + PMD_SIZE <= vma->vm_end;
}

static pmd_t *macho_lookup_present_pmd(struct mm_struct *mm, unsigned long addr)
{
	pgd_t *pgd = pgd_offset(mm, addr);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	if (pgd_none(*pgd) || unlikely(pgd_bad(*pgd)))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || unlikely(p4d_bad(*p4d)))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_leaf(*pud) || unlikely(pud_bad(*pud)))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (!pmd_present(*pmd) || pmd_leaf(*pmd) || unlikely(pmd_bad(*pmd)))
		return NULL;
	return pmd;
}

static void macho_unshare_borrowed_pmd(struct vm_area_struct *vma, pmd_t *pmd,
				       unsigned long addr)
{
	struct mm_struct *mm = vma->vm_mm;
	unsigned long pmd_addr = addr & PMD_MASK;
	spinlock_t *pml = pmd_lock(mm, pmd);
	bool cleared = false;

	if (pmd_is_macho_shared_borrow(mm, *pmd)) {
		macho_borrow_pmd_clear(pmd);
		cleared = true;
	}
	spin_unlock(pml);
	if (cleared)
		flush_tlb_range(vma, pmd_addr, pmd_addr + PMD_SIZE);
}

void __macho_copy_borrowed_pmd(struct vm_area_struct *dst_vma,
			       struct mm_struct *src_mm, pmd_t *dst_pmd,
			       pmd_t *src_pmd, unsigned long addr,
			       unsigned long next)
{
	struct mm_struct *dst_mm = dst_vma->vm_mm;

	if (next - addr == PMD_SIZE &&
	    macho_vma_can_borrow_pmd(dst_vma, addr & PMD_MASK)) {
		pmd_t src_val = pmdp_get_lockless(src_pmd);
		spinlock_t *dst_pml = pmd_lock(dst_mm, dst_pmd);

		if (pmd_none(*dst_pmd) &&
		    pmd_is_macho_shared_borrow(src_mm, src_val)) {
			pgtable_t pgt = pmd_pgtable(src_val);

			macho_borrow_pmd_get(pgt);
			pmd_populate(dst_mm, dst_pmd, pgt);
		}
		spin_unlock(dst_pml);
	}
}

void __macho_unshare_pmd_tlb(struct mmu_gather *tlb, pmd_t *pmd,
			     unsigned long addr)
{
	spinlock_t *pml = pmd_lock(tlb->mm, pmd);

	if (pmd_is_macho_shared_borrow(tlb->mm, *pmd)) {
		macho_borrow_pmd_clear(pmd);
		tlb_flush_pte_range(tlb, addr & PMD_MASK, PMD_SIZE);
		tlb->cleared_pmds = 1;
		tlb->unshared_tables = 1;
	}
	spin_unlock(pml);
}

void macho_prewire_shared_pmd(struct mm_struct *mm, struct vm_area_struct *vma,
			      struct mm_struct *shared_mm, unsigned long pmd_addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd, *spmd;
	spinlock_t *pml;

	pmd_addr &= PMD_MASK;
	if (!macho_vma_can_borrow_pmd(vma, pmd_addr))
		return;
	rcu_read_lock();
	spmd = macho_lookup_present_pmd(shared_mm, pmd_addr);
	rcu_read_unlock();
	if (!spmd)
		return;

	pgd = pgd_offset(mm, pmd_addr);
	p4d = p4d_alloc(mm, pgd, pmd_addr);
	if (!p4d)
		return;
	pud = pud_alloc(mm, p4d, pmd_addr);
	if (!pud)
		return;
	pmd = pmd_alloc(mm, pud, pmd_addr);
	if (!pmd || !pmd_none(*pmd))
		return;

	rcu_read_lock();
	spmd = macho_lookup_present_pmd(shared_mm, pmd_addr);
	if (spmd) {
		pmd_t sval = pmdp_get_lockless(spmd);

		if (pmd_present(sval) && !pmd_leaf(sval) && !pmd_bad(sval) &&
		    ptdesc_is_macho_shared(page_ptdesc(pmd_page(sval)))) {
			pml = pmd_lock(mm, pmd);
			if (pmd_none(*pmd) && !READ_ONCE(vma->anon_vma)) {
				pgtable_t pgt = pmd_pgtable(sval);

				macho_borrow_pmd_get(pgt);
				pmd_populate(mm, pmd, pgt);
			}
			spin_unlock(pml);
		}
	}
	rcu_read_unlock();
}

static bool macho_try_install_shared_pmd_rcu(struct vm_fault *vmf,
					     struct cache_snapshot *snap,
					     struct mm_struct *shared_mm)
{
	struct vm_area_struct *vma = vmf->vma;
	struct mm_struct *mm = vma->vm_mm;
	unsigned long pmd_addr = vmf->address & PMD_MASK;
	pmd_t *spmd;
	pte_t *spte;
	bool present = false;

	rcu_read_lock();
	spmd = macho_lookup_present_pmd(shared_mm, vmf->address);
	if (spmd) {
		pmd_t sval = pmdp_get_lockless(spmd);

		if (pmd_present(sval) && !pmd_leaf(sval) && !pmd_bad(sval) &&
		    ptdesc_is_macho_shared(page_ptdesc(pmd_page(sval)))) {
			spte = pte_offset_map(&sval, vmf->address);
			if (spte) {
				present = pte_present(ptep_get_lockless(spte));
				pte_unmap(spte);
			}
			if (present) {
				if (pmd_none(*vmf->pmd)) {
					spinlock_t *pml = pmd_lock(mm, vmf->pmd);

					if (pmd_none(*vmf->pmd) &&
					    !READ_ONCE(vma->anon_vma)) {
						pgtable_t pgt = pmd_pgtable(sval);

						macho_borrow_pmd_get(pgt);
						pmd_populate(mm, vmf->pmd, pgt);
					}
					spin_unlock(pml);
					macho_shared_snapshot_record_pmd(snap, pmd_addr);
				}
			}
		}
	}
	rcu_read_unlock();
	return present;
}

static vm_fault_t macho_fault_shared_submap(struct vm_fault *vmf, bool *handled)
{
	struct vm_area_struct *vma = vmf->vma;
	struct mm_struct *mm = vma->vm_mm;
	unsigned long pmd_addr = vmf->address & PMD_MASK;
	struct cache_snapshot *snap = READ_ONCE(darwin_mm_ro(mm)->shared_snapshot);
	struct mm_struct *shared_mm = macho_shared_snapshot_mm(snap);
	struct vm_area_struct *svma;
	unsigned int sflags;
	vm_fault_t sret;
	pmd_t *spmd;

	*handled = false;
	if (!shared_mm)
		return 0;

	if (macho_try_install_shared_pmd_rcu(vmf, snap, shared_mm)) {
		*handled = true;
		return VM_FAULT_NOPAGE;
	}

	if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
		vma_end_read(vma);
		*handled = true;
		return VM_FAULT_RETRY;
	}

	mmap_read_lock(shared_mm);
	svma = vma_lookup(shared_mm, vmf->address);
	if (unlikely(!svma || svma->vm_file != vma->vm_file ||
		     linear_page_index(svma, vmf->address) != vmf->pgoff)) {
		mmap_read_unlock(shared_mm);
		return 0;
	}

	sflags = FAULT_FLAG_REMOTE | (vmf->flags & FAULT_FLAG_INSTRUCTION);
	sret = __handle_mm_fault(svma, vmf->address, sflags);
	if (unlikely(sret & VM_FAULT_ERROR)) {
		mmap_read_unlock(shared_mm);
		*handled = true;
		return sret;
	}

	spmd = macho_lookup_present_pmd(shared_mm, vmf->address);
	if (spmd) {
		pmd_t sval = pmdp_get_lockless(spmd);

		if (pmd_present(sval) && !pmd_leaf(sval) && !pmd_bad(sval) &&
		    ptdesc_is_macho_shared(page_ptdesc(pmd_page(sval)))) {
			if (pmd_none(*vmf->pmd)) {
				spinlock_t *pml = pmd_lock(mm, vmf->pmd);

				if (pmd_none(*vmf->pmd) &&
				    !READ_ONCE(vma->anon_vma)) {
					pgtable_t pgt = pmd_pgtable(sval);

					macho_borrow_pmd_get(pgt);
					pmd_populate(mm, vmf->pmd, pgt);
				}
				spin_unlock(pml);
				macho_shared_snapshot_record_pmd(snap, pmd_addr);
			}
			mmap_read_unlock(shared_mm);
			*handled = true;
			return (sret & VM_FAULT_MAJOR) | VM_FAULT_NOPAGE;
		}
	}
	mmap_read_unlock(shared_mm);
	return 0;
}

bool __macho_handle_shared_pmd_fault(struct vm_fault *vmf, vm_fault_t *ret)
{
	struct vm_area_struct *vma = vmf->vma;
	struct mm_struct *mm = vma->vm_mm;
	unsigned int flags = vmf->flags;

	if (pmd_is_macho_shared_borrow(mm, vmf->orig_pmd)) {
		if ((flags & (FAULT_FLAG_WRITE | FAULT_FLAG_UNSHARE)) ||
		    !macho_vma_can_borrow_pmd(vma, vmf->address & PMD_MASK)) {
			if (flags & (FAULT_FLAG_WRITE | FAULT_FLAG_UNSHARE)) {
				*ret = vmf_anon_prepare(vmf);
				if (*ret)
					return true;
			}
			macho_unshare_borrowed_pmd(vma, vmf->pmd, vmf->address);
			vmf->orig_pmd = pmdp_get_lockless(vmf->pmd);
		} else {
			bool handled = false;

			*ret = macho_fault_shared_submap(vmf, &handled);
			if (handled)
				return true;
			macho_unshare_borrowed_pmd(vma, vmf->pmd, vmf->address);
			vmf->orig_pmd = pmdp_get_lockless(vmf->pmd);
		}
	} else if (pmd_none(vmf->orig_pmd) &&
		   !(flags & (FAULT_FLAG_WRITE | FAULT_FLAG_UNSHARE)) &&
		   macho_vma_can_borrow_pmd(vma, vmf->address & PMD_MASK)) {
		bool handled = false;

		*ret = macho_fault_shared_submap(vmf, &handled);
		if (handled)
			return true;
		vmf->orig_pmd = pmdp_get_lockless(vmf->pmd);
	}

	return false;
}
#endif /* CONFIG_SPLIT_PTE_PTLOCKS */
