// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin madvise() and VM_BEHAVIOR_* compatibility.
 */

#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pagewalk.h>
#include <linux/rmap.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/swap.h>
#include <linux/leafops.h>
#include <linux/userfaultfd_k.h>
#include <linux/macho_memory.h>

#include <asm/tlb.h>

#include "internal.h"

static int macho_validate_reusable_vma(struct vm_area_struct *vma,
				       int behavior)
{
	bool jit = vma_test(vma, VMA_MACHO_JIT_BIT);

	if ((!vma_is_anonymous(vma) && !macho_memory_is_cow_vma(vma)) ||
	    (vma->vm_flags & (VM_SHARED | VM_SPECIAL | VM_HUGETLB |
			      VM_MERGEABLE | VM_GROWSDOWN)))
		return -EOPNOTSUPP;
	if (behavior == DARWIN_MADV_FREE_REUSABLE &&
	    !(vma->vm_flags & VM_WRITE) && !jit)
		return -EPERM;
	if (((!(vma->vm_flags & VM_READ) || (vma->vm_flags & VM_EXEC)) &&
	     !jit) ||
	    (vma->vm_flags & (VM_MAYREAD | VM_MAYWRITE)) !=
	    (VM_MAYREAD | VM_MAYWRITE) ||
	    (vma->vm_flags & (VM_LOCKED_MASK | VM_DONTCOPY | VM_WIPEONFORK)))
		return -EINVAL;
	if (behavior != DARWIN_MADV_CAN_REUSE && userfaultfd_armed(vma))
		return -EOPNOTSUPP;
	return 0;
}

static int macho_validate_reusable(struct mm_struct *mm, unsigned long start,
				   unsigned long end, int behavior)
{
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;

	for_each_vma_range(vmi, vma, end) {
		int err;

		if (vma->vm_start > start)
			return -EFAULT;
		err = macho_validate_reusable_vma(vma, behavior);
		if (err)
			return err;
		start = vma->vm_end;
	}
	return start < end ? -EFAULT : 0;
}

/*
 * Reclaim checks the folio dirty bit before discarding either a huge PMD
 * or an anonymous PTE. A small folio might still be queued for lazy-free
 * reclassification on another CPU; large folios bypass that per-CPU cache.
 * Even a single reused page vetoes physical discard of the whole folio.
 * Only the requested subrange loses its reusable credit. No split, no
 * fault of discarded pages, and no invalidation of adjacent credits.
 */
static int macho_reuse_pmd(pmd_t *pmd, unsigned long start, unsigned long end,
			   struct mm_walk *walk)
{
	struct vm_area_struct *vma = walk->vma;
	struct folio *folio;
	spinlock_t *ptl;
	pte_t *pte, *first;
	unsigned long addr;

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	ptl = pmd_trans_huge_lock(pmd, vma);
	if (ptl) {
		pmd_t entry = pmdp_get(pmd);

		if (!pmd_present(entry)) {
			spin_unlock(ptl);
			if (pmd_is_migration_entry(entry)) {
				pmd_migration_entry_wait(vma->vm_mm, pmd);
				walk->action = ACTION_AGAIN;
			}
			return 0;
		}
		folio = vm_normal_folio_pmd(vma, start, entry);
		if (folio && folio_test_lazyfree(folio) && !folio_test_dirty(folio))
			folio_mark_dirty(folio);
		spin_unlock(ptl);
		return 0;
	}
#endif
	first = pte_offset_map_lock(vma->vm_mm, pmd, start, &ptl);
	if (!first) {
		walk->action = ACTION_AGAIN;
		return 0;
	}

	for (pte = first, addr = start; addr < end; pte++, addr += PAGE_SIZE) {
		pte_t entry = ptep_get(pte);

		if (!pte_present(entry)) {
			if (softleaf_is_migration(softleaf_from_pte(entry))) {
				pte_unmap_unlock(first, ptl);
				migration_entry_wait(vma->vm_mm, pmd, addr);
				walk->action = ACTION_AGAIN;
				return 0;
			}
			continue;
		}
		folio = vm_normal_folio(vma, addr, entry);
		if (!folio || !folio_test_anon(folio) || folio_test_dirty(folio))
			continue;
		if (folio_test_large(folio) ? !folio_test_lazyfree(folio) :
		    folio_mapcount(folio) != 1)
			continue;
		folio_mark_dirty(folio);
	}
	pte_unmap_unlock(first, ptl);
	cond_resched();
	return 0;
}

/*
 * Linux madvise_free_pte_range() clears pte_dirty and marks !folio_test_dirty
 * folios lazyfree without checking folio_mapcount, which is unsafe on fork
 * copy-on-write VMAs (such as launchd). Like XNU on shadowed vm_objects, skip
 * destructive lazy-free marking on VMAs with fork shadows while succeeding.
 */
static bool macho_vma_has_cow_shadows(struct vm_area_struct *vma)
{
	struct anon_vma *anon_vma = READ_ONCE(vma->anon_vma);
	bool has_shadows = false;

	if (macho_memory_is_cow_vma(vma))
		return true;
	if (anon_vma) {
		anon_vma_lock_read(anon_vma);
		has_shadows = anon_vma->root != anon_vma ||
			      anon_vma->num_children > 1;
		anon_vma_unlock_read(anon_vma);
	}
	return has_shadows;
}

/* Caller holds mmap_lock across the contiguous msync range. */
void macho_msync_advise_vma(struct vm_area_struct *vma, unsigned long start,
			    unsigned long end, bool kill)
{
	struct mm_struct *mm = vma->vm_mm;
	struct mmu_gather tlb;

	if (vma->vm_flags & (VM_LOCKED_MASK | VM_SPECIAL | VM_HUGETLB))
		return;
	if (kill && macho_vma_has_cow_shadows(vma))
		return;

	/* Only anonymous pages can be made discardable by MS_KILLPAGES. */
	if (!kill || !vma_is_anonymous(vma)) {
		madvise_cold_vma(vma, start, end);
		return;
	}

	/* Keep the same safe lazy-free configurations as Darwin MADV_FREE. */
	if ((!(vma->vm_flags & VM_WRITE) && !vma_test(vma, VMA_MACHO_JIT_BIT)) ||
	    userfaultfd_armed(vma))
		return;
	if (darwin_mm_ensure(mm))
		WRITE_ONCE(darwin_mm(mm)->has_lazyfree, true);
	tlb_gather_mmu(&tlb, mm);
	madvise_free_vma(mm, vma, &tlb, start, end, false);
	tlb_finish_mmu(&tlb);
}

static bool macho_should_lazyfree_free(unsigned long start, unsigned long end)
{
	return end - start > SZ_256K ||
	       si_mem_available() < (totalram_pages() / 6);
}

/*
 * Only the two edge PMDs can contain both live and surrendered data.
 * Under memory pressure let Linux split them for immediate lazy discard.
 * Full PMDs and ordinary page tables always use the native path.
 */
static void macho_reusable_trim(struct vm_area_struct *vma, unsigned long *start,
				unsigned long *end)
{
	unsigned long first = *start, last = *end;
	unsigned long next = pmd_addr_end(first, last);

	if (!IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) ||
	    !((first | last) & ~PMD_MASK) || userfaultfd_armed(vma) ||
	    si_mem_available() < totalram_pages() / 6)
		return;
	if (next - first < PMD_SIZE && macho_reusable_defer_pmd(vma, first, next))
		*start = next;
	if (next < last && (last & ~PMD_MASK) &&
	    macho_reusable_defer_pmd(vma, last & PMD_MASK, last))
		*end = last & PMD_MASK;
}

/*
 * A single locked VMA needs no maple-tree walk. Otherwise mmap_lock covers
 * the whole preflighted range, including the second pass after the TLB flush.
 */
static int macho_reusable_locked(struct mm_struct *mm, struct vm_area_struct *single,
				  unsigned long start, unsigned long end, int behavior)
{
	const struct mm_walk_ops reuse_ops = {
		.pmd_entry = macho_reuse_pmd,
		.walk_lock = single ? PGWALK_VMA_RDLOCK_VERIFY : PGWALK_RDLOCK,
	};
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;
	struct mmu_gather tlb;
	bool release = behavior == DARWIN_MADV_FREE_REUSABLE;
	bool gathered = false;
	int error = 0;

	if (behavior == DARWIN_MADV_CAN_REUSE)
		return 0;
	if (!release && !READ_ONCE(darwin_mm_ro(mm)->has_lazyfree))
		return 0;

	for (vma = single ?: vma_find(&vmi, end); vma;
	     vma = single ? NULL : vma_find(&vmi, end)) {
		unsigned long s = max(start, vma->vm_start);
		unsigned long e = min(end, vma->vm_end);

		if (!vma_is_anonymous(vma) || macho_vma_has_cow_shadows(vma))
			continue;
		if (release) {
			if (macho_reusable_defer_pte(vma, s, e))
				continue;
			macho_reusable_trim(vma, &s, &e);
			if (s == e)
				continue;
			if (!gathered) {
				if (darwin_mm_ensure(mm))
					WRITE_ONCE(darwin_mm(mm)->has_lazyfree, true);
				tlb_gather_mmu(&tlb, mm);
				gathered = true;
			}
			error = madvise_free_vma(mm, vma, &tlb, s, e, !!single);
		} else {
			error = walk_page_range_vma(vma, s, e, &reuse_ops, NULL);
		}
		if (error)
			break;
	}
	if (!gathered)
		return error;
	tlb_finish_mmu(&tlb);
	lru_add_drain();
	if (error)
		return error;

	/* Only the lazy-free pages actually present after the drain qualify. */
	if (single) {
		macho_reusable_mark(single, start, end, true);
	} else {
		vma_iter_set(&vmi, start);
		for_each_vma_range(vmi, vma, end) {
			if (!vma_is_anonymous(vma) || macho_vma_has_cow_shadows(vma))
				continue;
			macho_reusable_mark(vma, max(start, vma->vm_start),
					    min(end, vma->vm_end), false);
		}
	}
	return 0;
}

static int macho_madvise_reusable_mm(struct mm_struct *mm,
				     unsigned long start, unsigned long end,
				     int behavior)
{
	struct vm_area_struct *single = NULL;
	int error;

	if (behavior == DARWIN_MADV_FREE_REUSABLE)
		macho_reusable_prepare(mm);

	if (mm == current->mm) {
		single = lock_vma_under_rcu(mm, start);
		if (single && (start < single->vm_start || end > single->vm_end ||
			       userfaultfd_armed(single))) {
			vma_end_read(single);
			single = NULL;
		}
	}

	if (single) {
		error = macho_validate_reusable_vma(single, behavior);
	} else {
		error = mmap_read_lock_killable(mm);
		if (error)
			return error;
		error = macho_validate_reusable(mm, start, end, behavior);
	}
	if (!error)
		error = macho_reusable_locked(mm, single, start, end, behavior);
	if (!error && behavior == DARWIN_MADV_FREE_REUSE)
		macho_reusable_clear(mm, start, end);
	if (single)
		vma_end_read(single);
	else
		mmap_read_unlock(mm);
	if (!error && behavior == DARWIN_MADV_FREE_REUSE &&
	    unlikely(READ_ONCE(darwin_mm_ro(mm)->pressure_limit_armed)))
		macho_footprint_charge(mm);
	return error;
}

/*
 * Darwin MADV_FREE / VM_BEHAVIOR_FREE: validate contiguous VMA coverage with
 * no holes, and mark pages lazyfree under per-VMA RCU lock for bulk releases
 * or under memory pressure so rapidly recycled small slabs avoid TLB shootdowns.
 */
static int macho_madvise_free_mm(struct mm_struct *mm, unsigned long start,
				 unsigned long end)
{
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;
	unsigned long cur = start;
	struct mmu_gather tlb;
	bool do_lazyfree = macho_should_lazyfree_free(start, end);
	bool gathered = false;
	bool any_anon = false;
	int error;

	if (mm == current->mm) {
		vma = lock_vma_under_rcu(mm, start);
		if (vma) {
			if (start >= vma->vm_start && end <= vma->vm_end &&
			    !userfaultfd_armed(vma)) {
				error = 0;
				if (do_lazyfree &&
				    vma_is_anonymous(vma) &&
				    ((vma->vm_flags & VM_WRITE) ||
				     vma_test(vma, VMA_MACHO_JIT_BIT)) &&
				    !(vma->vm_flags & (VM_SHARED | VM_LOCKED_MASK |
						       VM_SPECIAL | VM_HUGETLB |
						       VM_PFNMAP)) &&
				    !macho_vma_has_cow_shadows(vma)) {
					if (darwin_mm_ensure(mm))
						WRITE_ONCE(darwin_mm(mm)->has_lazyfree, true);
					tlb_gather_mmu(&tlb, mm);
					error = madvise_free_vma(mm, vma, &tlb,
								 start, end, true);
					tlb_finish_mmu(&tlb);
				}
				vma_end_read(vma);
				return error;
			}
			vma_end_read(vma);
		}
	}

	error = mmap_read_lock_killable(mm);
	if (error)
		return error;

	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > cur) {
			mmap_read_unlock(mm);
			return -EFAULT;
		}
		if (do_lazyfree &&
		    vma_is_anonymous(vma) &&
		    ((vma->vm_flags & VM_WRITE) ||
		     vma_test(vma, VMA_MACHO_JIT_BIT)) &&
		    !(vma->vm_flags & (VM_SHARED | VM_LOCKED_MASK |
				       VM_SPECIAL | VM_HUGETLB | VM_PFNMAP)) &&
		    !userfaultfd_armed(vma))
			any_anon = true;
		cur = vma->vm_end;
	}
	if (cur < end) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	if (!any_anon) {
		mmap_read_unlock(mm);
		return 0;
	}

	vma_iter_set(&vmi, start);
	for_each_vma_range(vmi, vma, end) {
		unsigned long s = max(start, vma->vm_start);
		unsigned long e = min(end, vma->vm_end);

		if (!vma_is_anonymous(vma) ||
		    (!(vma->vm_flags & VM_WRITE) &&
		     !vma_test(vma, VMA_MACHO_JIT_BIT)) ||
		    (vma->vm_flags & (VM_SHARED | VM_LOCKED_MASK |
				      VM_SPECIAL | VM_HUGETLB | VM_PFNMAP)) ||
		    userfaultfd_armed(vma) ||
		    macho_vma_has_cow_shadows(vma))
			continue;
		if (!gathered) {
			if (darwin_mm_ensure(mm))
				WRITE_ONCE(darwin_mm(mm)->has_lazyfree, true);
			tlb_gather_mmu(&tlb, mm);
			gathered = true;
		}
		error = madvise_free_vma(mm, vma, &tlb, s, e, false);
		if (error)
			break;
	}
	if (gathered)
		tlb_finish_mmu(&tlb);
	mmap_read_unlock(mm);
	return error;
}

static int macho_madvise_zero_wired_mm(struct mm_struct *mm,
				       unsigned long start, unsigned long end)
{
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;
	int error;

	error = mmap_read_lock_killable(mm);
	if (error)
		return error;
	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > start) {
			error = -EFAULT;
			break;
		}
		if (!(vma->vm_flags & VM_WRITE) ||
		    vma_test(vma, VMA_MACHO_JIT_BIT)) {
			error = -EPERM;
			break;
		}
		start = vma->vm_end;
	}
	if (!error && start < end)
		error = -EFAULT;
	mmap_read_unlock(mm);
	return error;
}

static int macho_madvise_zero_mm(struct mm_struct *mm, unsigned long start,
				 unsigned long end)
{
	VMA_ITERATOR(vmi, mm, start);
	struct vm_area_struct *vma;
	unsigned long cur = start;
	int error;

	error = mmap_read_lock_killable(mm);
	if (error)
		return error;
	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > cur) {
			error = -EFAULT;
			break;
		}
		if (!(vma->vm_flags & VM_WRITE) || (vma->vm_flags & VM_EXEC) ||
		    vma_test(vma, VMA_MACHO_JIT_BIT)) {
			error = -EPERM;
			break;
		}
		if (!vma_is_anonymous(vma) || vma_is_sealed(vma) ||
		    (vma->vm_flags & (VM_SHARED | VM_LOCKED_MASK |
				      VM_SPECIAL | VM_HUGETLB))) {
			error = -EOPNOTSUPP;
			break;
		}
		cur = vma->vm_end;
	}
	if (!error && cur < end)
		error = -EFAULT;
	mmap_read_unlock(mm);
	if (error)
		return error;

	error = do_madvise(mm, start, end - start, MADV_DONTNEED);
	return error == -ENOMEM ? -EFAULT : error;
}

int macho_madvise_mm(struct mm_struct *mm, unsigned long start, size_t len,
		     int behavior)
{
	unsigned long end;
	int linux_behav;
	int error;

	if (!mm || behavior < DARWIN_MADV_NORMAL || behavior > DARWIN_MADV_ZERO)
		return -EINVAL;
	if (check_add_overflow(start, len, &end))
		return -EINVAL;
	if (!len)
		return (start & PAGE_MASK) > TASK_SIZE ? -ENOMEM : 0;
	if (check_add_overflow(end, PAGE_SIZE - 1, &end))
		return -EINVAL;
	start &= PAGE_MASK;
	end &= PAGE_MASK;
	if (end > TASK_SIZE || (mm->start_code && start < mm->start_code))
		return -ENOMEM;
	if (start == end)
		return 0;

	switch (behavior) {
	case DARWIN_MADV_NORMAL:
		linux_behav = MADV_NORMAL;
		break;
	case DARWIN_MADV_RANDOM:
		linux_behav = MADV_RANDOM;
		break;
	case DARWIN_MADV_SEQUENTIAL:
		linux_behav = MADV_SEQUENTIAL;
		break;
	case DARWIN_MADV_WILLNEED:
		error = do_madvise(mm, start, end - start, MADV_WILLNEED);
		if (error == -EBADF)
			return 0;
		return error == -ENOMEM ? -EFAULT : error;
	case DARWIN_MADV_DONTNEED:
		/*
		 * XNU MADV_DONTNEED deactivates LRU pages via VM_SYNC_DEACTIVATE
		 * and never zeroes or discards anonymous memory.
		 */
		linux_behav = MADV_COLD;
		break;
	case DARWIN_MADV_PAGEOUT:
		/* XNU release kernels (non-MACH_ASSERT) return ENOTSUP (45). */
		return -EOPNOTSUPP;
	case DARWIN_MADV_FREE:
		return macho_madvise_free_mm(mm, start, end);
	case DARWIN_MADV_ZERO_WIRED_PAGES:
		return macho_madvise_zero_wired_mm(mm, start, end);
	case DARWIN_MADV_FREE_REUSABLE:
	case DARWIN_MADV_FREE_REUSE:
	case DARWIN_MADV_CAN_REUSE:
		return macho_madvise_reusable_mm(mm, start, end, behavior);
	case DARWIN_MADV_ZERO:
		return macho_madvise_zero_mm(mm, start, end);
	default:
		return -EINVAL;
	}

	error = do_madvise(mm, start, end - start, linux_behav);
	return error == -ENOMEM ? -EFAULT : error;
}

int macho_madvise(unsigned long start, size_t len, int behavior)
{
	int err = macho_madvise_mm(current->mm, start, len, behavior);

	return err == -EFAULT ? -EINVAL : err;
}
