// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Resident pages surrendered with MADV_FREE_REUSABLE are still in RSS.
 * Keep their charge separate from ordinary Linux lazy-free and MADV_FREE.
 * One sparse bitmap covers a PMD. Count either a clean lazy-free page
 * or the surrendered part of an exclusive mixed-use huge mapping.
 * Invalidation and allocation failure err toward charging.
 */
#include <linux/bitmap.h>
#include <linux/darwin_state.h>
#include <linux/mm.h>
#include <linux/huge_mm.h>
#include <linux/macho_memory.h>
#include <linux/mmu_notifier.h>
#include <linux/pagewalk.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/userfaultfd_k.h>
#include <linux/xarray.h>

#include "internal.h"

struct macho_reusable_map {
	struct mmu_notifier notifier;
	struct xarray entries;
	atomic_long_t pages;
};

struct reusable_region {
	DECLARE_BITMAP(bits, PTRS_PER_PTE);
};

static struct macho_reusable_map *reusable_map(struct mm_struct *mm)
{
	/* Pairs with the publishing cmpxchg in macho_reusable_prepare(). */
	return smp_load_acquire(&darwin_mm_ro(mm)->reusable);
}

unsigned long macho_reusable_pages(struct mm_struct *mm)
{
	struct macho_reusable_map *map = reusable_map(mm);

	return map ? atomic_long_read(&map->pages) : 0;
}

static void reusable_remove(struct macho_reusable_map *map, unsigned long start,
			    unsigned long end)
{
	unsigned long index = start >> PMD_SHIFT, flags;
	struct reusable_region *region;

	if (start >= end || xa_empty(&map->entries))
		return;
	xa_lock_irqsave(&map->entries, flags);
	xa_for_each_range(&map->entries, index, region, start >> PMD_SHIFT,
			  (end - 1) >> PMD_SHIFT) {
		unsigned long base = index << PMD_SHIFT;
		unsigned int first = (max(start, base) - base) >> PAGE_SHIFT;
		unsigned int limit = DIV_ROUND_UP(min(end - base, PMD_SIZE), PAGE_SIZE);
		unsigned int old, left;

		old = bitmap_weight(region->bits, PTRS_PER_PTE);
		bitmap_clear(region->bits, first, limit - first);
		left = bitmap_weight(region->bits, PTRS_PER_PTE);
		atomic_long_sub(old - left, &map->pages);
		if (!left) {
			__xa_erase(&map->entries, index);
			kfree(region);
		}
	}
	xa_unlock_irqrestore(&map->entries, flags);
}

void macho_reusable_clear(struct mm_struct *mm, unsigned long start, unsigned long end)
{
	struct macho_reusable_map *map = reusable_map(mm);

	if (map)
		reusable_remove(map, start, end);
}

/* Runs after PTE teardown, including unmap, remap, reclaim and COW. */
static void reusable_invalidate(struct mmu_notifier *mn, const struct mmu_notifier_range *range)
{
	struct macho_reusable_map *map = container_of(mn, struct macho_reusable_map, notifier);

	if (range->event != MMU_NOTIFY_SOFT_DIRTY && range->event != MMU_NOTIFY_PROTECTION_VMA)
		reusable_remove(map, range->start, range->end);
}

static struct mmu_notifier *reusable_alloc(struct mm_struct *mm)
{
	struct macho_reusable_map *map = kzalloc_obj(*map, GFP_KERNEL_ACCOUNT);

	if (!map)
		return ERR_PTR(-ENOMEM);
	xa_init_flags(&map->entries, XA_FLAGS_LOCK_IRQ);
	return &map->notifier;
}

static void reusable_free(struct mmu_notifier *mn)
{
	struct macho_reusable_map *map = container_of(mn, struct macho_reusable_map, notifier);
	struct reusable_region *region;
	unsigned long index;

	xa_for_each(&map->entries, index, region)
		kfree(region);
	xa_destroy(&map->entries);
	kfree(map);
}

static const struct mmu_notifier_ops reusable_ops = {
	.alloc_notifier = reusable_alloc,
	.free_notifier = reusable_free,
	.invalidate_range_end = reusable_invalidate,
};

/* Called before taking the advice range locks. No shadow state is inherited. */
void macho_reusable_prepare(struct mm_struct *mm)
{
	struct darwin_mm *dmm = darwin_mm_ensure(mm);
	struct macho_reusable_map *map;
	struct mmu_notifier *mn;

	if (!dmm || READ_ONCE(dmm->reusable))
		return;
	mn = mmu_notifier_get(&reusable_ops, mm);
	if (IS_ERR(mn))
		return;
	map = container_of(mn, struct macho_reusable_map, notifier);
	if (cmpxchg(&dmm->reusable, NULL, map))
		mmu_notifier_put(mn);
}

void macho_reusable_destroy(struct mm_struct *mm)
{
	struct macho_reusable_map *map = xchg(&darwin_mm(mm)->reusable, NULL);

	if (map)
		mmu_notifier_put(&map->notifier);
}

/* PTL -> entries. Never sleep or try to reclaim while holding either lock. */
static bool reusable_add(struct macho_reusable_map *map, unsigned long index,
			 const unsigned long *bits)
{
	struct reusable_region *region;
	unsigned int old;
	unsigned long flags;
	bool stored = false;

	if (bitmap_empty(bits, PTRS_PER_PTE))
		return false;
	xa_lock_irqsave(&map->entries, flags);
	region = xa_load(&map->entries, index);
	if (!region) {
		gfp_t gfp = GFP_NOWAIT | __GFP_ACCOUNT | __GFP_NOWARN;

		region = kzalloc_obj(*region, gfp);
		if (!region)
			goto out;
		if (xa_is_err(__xa_store(&map->entries, index, region, gfp))) {
			kfree(region);
			goto out;
		}
	}
	old = bitmap_weight(region->bits, PTRS_PER_PTE);
	bitmap_or(region->bits, region->bits, bits, PTRS_PER_PTE);
	atomic_long_add(bitmap_weight(region->bits, PTRS_PER_PTE) - old, &map->pages);
	stored = true;
out:
	xa_unlock_irqrestore(&map->entries, flags);
	return stored;
}

/*
 * The Darwin reusable ledger describes the owner's surrendered pages.
 * A PMD has only one dirty bit. With live neighbours we cannot safely
 * clear that bit, nor can we discard a subsequently written subpage.
 * Keep the folio on normal anonymous reclaim (swap preserves its data),
 * recording only the offered subrange. A later full release goes through
 * MADV_FREE. Never coalesce old hints into permission to discard new data.
 */
bool macho_reusable_defer_pmd(struct vm_area_struct *vma, unsigned long start,
			       unsigned long end)
{
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	struct macho_reusable_map *map = reusable_map(vma->vm_mm);
	DECLARE_BITMAP(bits, PTRS_PER_PTE) = {};
	struct folio *folio;
	spinlock_t *ptl;
	pmd_t *pmd, entry;
	bool stored = false;

	if (!map || (vma->vm_flags & VM_LOCKED_MASK))
		return false;
	pmd = mm_find_pmd(vma->vm_mm, start);
	if (!pmd)
		return false;
	ptl = pmd_trans_huge_lock(pmd, vma);
	if (!ptl)
		return false;
	entry = pmdp_get(pmd);
	if (!pmd_present(entry) || !pmd_trans_huge(entry) || is_huge_zero_pmd(entry))
		goto out;
	folio = vm_normal_folio_pmd(vma, start, entry);
	if (!folio || !folio_test_anon(folio) || folio_maybe_mapped_shared(folio))
		goto out;
	bitmap_set(bits, pte_index(start), (end - start) >> PAGE_SHIFT);
	stored = reusable_add(map, start >> PMD_SHIFT, bits);
out:
	spin_unlock(ptl);
	return stored;
#else
	return false;
#endif
}

bool macho_reusable_defer_pte(struct vm_area_struct *vma, unsigned long start,
			       unsigned long end)
{
	struct mm_struct *mm = vma->vm_mm;
	struct macho_reusable_map *map = reusable_map(mm);
	unsigned long addr, next;

	if (!map || end <= start || end - start > SZ_256K ||
	    (vma->vm_flags & VM_LOCKED_MASK) || userfaultfd_armed(vma) ||
	    si_mem_available() < totalram_pages() / 6)
		return false;

	for (addr = start; addr < end; addr = next) {
		DECLARE_BITMAP(bits, PTRS_PER_PTE) = {};
		spinlock_t *ptl;
		pte_t *first, *ptep;
		unsigned long p;
		pmd_t *pmd;
		bool any = false;

		next = pmd_addr_end(addr, end);
		pmd = mm_find_pmd(mm, addr);
		if (!pmd)
			continue;
		if (macho_reusable_defer_pmd(vma, addr, next))
			continue;
		if (pmd_none(pmdp_get_lockless(pmd)))
			continue;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
		ptl = pmd_trans_huge_lock(pmd, vma);
		if (ptl) {
			pmd_t entry = pmdp_get(pmd);
			bool zero = pmd_present(entry) && is_huge_zero_pmd(entry);

			spin_unlock(ptl);
			if (zero)
				continue;
			return false;
		}
#endif
		first = pte_offset_map_lock(mm, pmd, addr, &ptl);
		if (!first)
			return false;
		for (ptep = first, p = addr; p < next; ptep++, p += PAGE_SIZE) {
			pte_t pte = ptep_get(ptep);
			struct folio *folio;

			if (!pte_present(pte))
				continue;
			folio = vm_normal_folio(vma, p, pte);
			if (!folio || !folio_test_anon(folio) ||
			    folio_maybe_mapped_shared(folio))
				continue;
			__set_bit(pte_index(p), bits);
			any = true;
		}
		if (any && !reusable_add(map, addr >> PMD_SHIFT, bits)) {
			pte_unmap_unlock(first, ptl);
			return false;
		}
		pte_unmap_unlock(first, ptl);
	}
	return true;
}

bool __darwin_mm_forbids_zeropage(const struct mm_struct *mm)
{
	return darwin_mm_active(mm) &&
	       READ_ONCE(darwin_mm_ro(mm)->pressure_limit_armed);
}

struct reusable_walk {
	struct macho_reusable_map *map;
	bool retry;
	bool pending_lru;
	bool queued_lazyfree;
};

static bool reusable_folio(struct folio *folio)
{
	return folio && folio_test_anon(folio) && !folio_test_swapbacked(folio) &&
	       !folio_test_dirty(folio);
}

static bool reusable_pending_small_folio(struct folio *folio)
{
	return folio && !folio_test_large(folio) && folio_test_anon(folio) &&
	       !folio_test_dirty(folio) && !folio_test_ksm(folio) &&
	       !folio_test_swapcache(folio) && !folio_test_unevictable(folio) &&
	       folio_mapcount(folio) == 1;
}

static int reusable_walk_pmd(pmd_t *pmd, unsigned long start, unsigned long end,
			     struct mm_walk *walk)
{
	struct reusable_walk *rw = walk->private;
	DECLARE_BITMAP(bits, PTRS_PER_PTE) = {};
	unsigned long addr;
	spinlock_t *ptl;
	pte_t *first;

	ptl = pmd_trans_huge_lock(pmd, walk->vma);
	if (ptl) {
		pmd_t entry = pmdp_get(pmd);

		if (pmd_present(entry) && pmd_trans_huge(entry) && !is_huge_zero_pmd(entry) &&
		    !pmd_dirty(entry) && reusable_folio(pmd_folio(entry))) {
			bitmap_set(bits, pte_index(start), (end - start) >> PAGE_SHIFT);
			reusable_add(rw->map, start >> PMD_SHIFT, bits);
		}
		spin_unlock(ptl);
		return 0;
	}

	first = pte_offset_map_lock(walk->mm, pmd, start, &ptl);
	if (!first)
		return 0;
	for (addr = start; addr < end; addr += PAGE_SIZE) {
		pte_t pte = ptep_get(first + ((addr - start) >> PAGE_SHIFT));

		if (pte_present(pte) && !pte_dirty(pte)) {
			struct folio *folio = vm_normal_folio(walk->vma, addr, pte);

			if (reusable_folio(folio)) {
				__set_bit(pte_index(addr), bits);
			} else if (reusable_pending_small_folio(folio)) {
				if (!rw->retry) {
					rw->pending_lru = true;
				} else if (folio_test_lru(folio)) {
					folio_mark_lazyfree(folio);
					rw->queued_lazyfree = true;
					__set_bit(pte_index(addr), bits);
				}
			}
		}
	}
	reusable_add(rw->map, start >> PMD_SHIFT, bits);
	pte_unmap_unlock(first, ptl);
	cond_resched();
	return 0;
}

void macho_reusable_mark(struct vm_area_struct *vma, unsigned long start,
			 unsigned long end, bool vma_read_locked)
{
	struct macho_reusable_map *map = reusable_map(vma->vm_mm);
	struct reusable_walk rw = { .map = map };
	const struct mm_walk_ops ops = {
		.pmd_entry = reusable_walk_pmd,
		.walk_lock = vma_read_locked ? PGWALK_VMA_RDLOCK_VERIFY : PGWALK_RDLOCK,
	};

	if (!map)
		return;
	walk_page_range_vma(vma, start, end, &ops, &rw);
	if (!rw.pending_lru)
		return;

	/*
	 * Small folios faulted or queued for lazy-free on another CPU before a
	 * migration can remain in that CPU's per-CPU LRU batch past a local
	 * lru_add_drain(). Drain remote batches and finish any newly exposed
	 * clean exclusive small folios only when the first pass observed one.
	 */
	lru_add_drain_all();
	rw.retry = true;
	walk_page_range_vma(vma, start, end, &ops, &rw);
	if (rw.queued_lazyfree)
		lru_add_drain();
}
