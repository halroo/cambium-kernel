// SPDX-License-Identifier: GPL-2.0-only
/* Linux implementation lineage: mm/mincore.c. */
#include <linux/gfp.h>
#include <linux/hugetlb.h>
#include <linux/leafops.h>
#include <linux/macho_memory.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pagewalk.h>
#include <linux/pgtable.h>
#include <linux/rmap.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/uaccess.h>

#include "internal.h"

#define DARWIN_MINCORE_INCORE		0x01
#define DARWIN_MINCORE_REFERENCED	0x02
#define DARWIN_MINCORE_MODIFIED		0x04
#define DARWIN_MINCORE_PAGED_OUT	0x20
#define DARWIN_MINCORE_COPIED		0x40
#define DARWIN_MINCORE_ANONYMOUS	0x80

static inline u8 macho_mincore_from_disp(u32 disp)
{
	u8 flags = 0;

	if (disp & DARWIN_VM_PAGE_QUERY_PRESENT)
		flags |= DARWIN_MINCORE_INCORE;
	if (disp & DARWIN_VM_PAGE_QUERY_REF)
		flags |= DARWIN_MINCORE_REFERENCED;
	if (disp & DARWIN_VM_PAGE_QUERY_DIRTY)
		flags |= DARWIN_MINCORE_MODIFIED;
	if (disp & DARWIN_VM_PAGE_QUERY_PAGED_OUT)
		flags |= DARWIN_MINCORE_PAGED_OUT;
	if (disp & DARWIN_VM_PAGE_QUERY_COPIED)
		flags |= DARWIN_MINCORE_COPIED;
	if (!(disp & DARWIN_VM_PAGE_QUERY_EXTERNAL))
		flags |= DARWIN_MINCORE_ANONYMOUS;
	return flags;
}

static bool macho_vma_is_external(const struct vm_area_struct *vma)
{
	return vma->vm_file && !macho_memory_anon_view(vma) &&
	       !shmem_mapping(vma->vm_file->f_mapping);
}

static bool macho_vma_has_shadow(const struct vm_area_struct *vma)
{
	struct anon_vma *anon_vma;
	bool has_shadow = false;

	if (vma->vm_flags & VM_SHARED)
		return false;
	if (vma->vm_file)
		return true;
	anon_vma = READ_ONCE(vma->anon_vma);
	if (anon_vma) {
		anon_vma_lock_read(anon_vma);
		has_shadow = anon_vma->root != anon_vma ||
			     anon_vma->num_children > 1;
		anon_vma_unlock_read(anon_vma);
	}
	return has_shadow;
}

static u32 macho_query_file_page(struct address_space *mapping, pgoff_t index,
				 bool external)
{
	struct folio *folio = filemap_get_entry(mapping, index);
	u32 disp = external ? DARWIN_VM_PAGE_QUERY_EXTERNAL : 0;

	if (!folio)
		return disp;
	if (xa_is_value(folio)) {
		if (shmem_mapping(mapping)) {
			if (mincore_swap(radix_to_swp_entry(folio), true))
				disp |= DARWIN_VM_PAGE_QUERY_PRESENT;
			else
				disp |= DARWIN_VM_PAGE_QUERY_PAGED_OUT;
		}
		return disp;
	}
	if (folio_test_uptodate(folio)) {
		disp |= DARWIN_VM_PAGE_QUERY_PRESENT;
		if (folio_test_referenced(folio))
			disp |= DARWIN_VM_PAGE_QUERY_REF;
		if (folio_test_dirty(folio))
			disp |= DARWIN_VM_PAGE_QUERY_DIRTY;
	}
	folio_put(folio);
	return disp;
}

static u32 macho_query_vma_file_page(struct vm_area_struct *vma, pgoff_t index)
{
	if (macho_memory_is_cow_vma(vma) &&
	    macho_memory_cow_page_pending(vma->vm_file, index))
		return DARWIN_VM_PAGE_QUERY_PRESENT;
	return macho_query_file_page(vma->vm_file->f_mapping, index,
				     macho_vma_is_external(vma));
}

struct macho_page_query_walk {
	u8 *mincore_vec;
	u32 *disp_vec;
	unsigned long written;
};

static inline void macho_pq_emit(struct macho_page_query_walk *ctx, u32 disp)
{
	if (ctx->mincore_vec)
		*ctx->mincore_vec++ = macho_mincore_from_disp(disp);
	else
		*ctx->disp_vec++ = disp;
	ctx->written++;
}

static inline void macho_pq_emit_fill(struct macho_page_query_walk *ctx,
				      u32 disp, unsigned long nr)
{
	if (ctx->mincore_vec) {
		memset(ctx->mincore_vec, macho_mincore_from_disp(disp), nr);
		ctx->mincore_vec += nr;
	} else {
		for (unsigned long i = 0; i < nr; i++)
			ctx->disp_vec[i] = disp;
		ctx->disp_vec += nr;
	}
	ctx->written += nr;
}

static int macho_pq_unmapped_range(unsigned long addr, unsigned long end,
				   __always_unused int depth,
				   struct mm_walk *walk)
{
	struct macho_page_query_walk *ctx = walk->private;
	struct vm_area_struct *vma = walk->vma;
	unsigned long nr = (end - addr) >> PAGE_SHIFT;

	if (!vma) {
		/*
		 * Per XNU vm_map.c:18610 + kern_mman.c:1627: unmapped holes have
		 * raw disposition 0, so mincore() adds MINCORE_ANONYMOUS because
		 * VM_PAGE_QUERY_PAGE_EXTERNAL is clear.
		 */
		macho_pq_emit_fill(ctx, 0, nr);
	} else if (vma->vm_file) {
		pgoff_t pgoff = linear_page_index(vma, addr);

		for (unsigned long i = 0; i < nr; i++, pgoff++)
			macho_pq_emit(ctx, macho_query_vma_file_page(vma, pgoff));
	} else {
		macho_pq_emit_fill(ctx, 0, nr);
	}
	return 0;
}

static int macho_pq_pud_entry(pud_t *pudp, unsigned long addr,
			      unsigned long end, struct mm_walk *walk)
{
	pud_t pud = pudp_get(pudp);

	if (pud_is_huge(pud)) {
		struct macho_page_query_walk *ctx = walk->private;
		unsigned long nr = (end - addr) >> PAGE_SHIFT;
		u32 disp = DARWIN_VM_PAGE_QUERY_PRESENT;

		if (macho_vma_is_external(walk->vma))
			disp |= DARWIN_VM_PAGE_QUERY_EXTERNAL;
		if (pud_young(pud))
			disp |= DARWIN_VM_PAGE_QUERY_REF;
		if (pud_dirty(pud))
			disp |= DARWIN_VM_PAGE_QUERY_DIRTY;
		macho_pq_emit_fill(ctx, disp, nr);
		walk->action = ACTION_CONTINUE;
	}
	return 0;
}

#ifdef CONFIG_HUGETLB_PAGE
static int macho_pq_hugetlb_entry(pte_t *ptep, unsigned long hmask,
				  unsigned long addr, unsigned long next,
				  struct mm_walk *walk)
{
	struct macho_page_query_walk *ctx = walk->private;
	unsigned long nr = (next - addr) >> PAGE_SHIFT;
	pte_t pte = huge_ptep_get(walk->mm, addr, ptep);
	u32 disp = 0;

	if (pte_present(pte)) {
		disp = DARWIN_VM_PAGE_QUERY_PRESENT;
		if (macho_vma_is_external(walk->vma))
			disp |= DARWIN_VM_PAGE_QUERY_EXTERNAL;
		if (pte_young(pte))
			disp |= DARWIN_VM_PAGE_QUERY_REF;
		if (pte_dirty(pte))
			disp |= DARWIN_VM_PAGE_QUERY_DIRTY;
	}
	macho_pq_emit_fill(ctx, disp, nr);
	return 0;
}
#endif

static int macho_pq_pte_range(pmd_t *pmd, unsigned long addr,
			      unsigned long end, struct mm_walk *walk)
{
	struct macho_page_query_walk *ctx = walk->private;
	struct vm_area_struct *vma = walk->vma;
	bool vma_external = macho_vma_is_external(vma);
	bool vma_private = !(vma->vm_flags & VM_SHARED);
	bool vma_shadow = macho_vma_has_shadow(vma);
	unsigned long nr = (end - addr) >> PAGE_SHIFT;
	spinlock_t *ptl;
	pte_t *ptep;

	ptl = pmd_trans_huge_lock(pmd, vma);
	if (ptl) {
		pmd_t pmde = pmdp_get(pmd);
		u32 disp = DARWIN_VM_PAGE_QUERY_PRESENT;
		struct folio *folio = vm_normal_folio_pmd(vma, addr, pmde);

		if (vma_external && !(folio && folio_test_anon(folio)))
			disp |= DARWIN_VM_PAGE_QUERY_EXTERNAL;
		if (vma_private && folio && folio_test_anon(folio) &&
		    (vma->vm_file || (vma_shadow && folio_mapcount(folio) == 1)))
			disp |= DARWIN_VM_PAGE_QUERY_COPIED;
		if (pmd_young(pmde))
			disp |= DARWIN_VM_PAGE_QUERY_REF;
		if (pmd_dirty(pmde))
			disp |= DARWIN_VM_PAGE_QUERY_DIRTY;
		if (folio && folio_test_lazyfree(folio))
			disp |= DARWIN_VM_PAGE_QUERY_REUSABLE;
		spin_unlock(ptl);
		macho_pq_emit_fill(ctx, disp, nr);
		cond_resched();
		return 0;
	}

	ptep = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
	if (!ptep) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	for (; addr != end; ptep++, addr += PAGE_SIZE) {
		pte_t pte = ptep_get(ptep);
		u32 disp;

		if (pte_none(pte) || pte_is_marker(pte)) {
			if (vma->vm_file)
				disp = macho_query_vma_file_page(vma,
								 linear_page_index(vma, addr));
			else
				disp = 0;
		} else if (pte_present(pte)) {
			struct page *page = vm_normal_page(vma, addr, pte);
			struct folio *folio = page ? page_folio(page) : NULL;
			bool is_anon_page = page && PageAnon(page);

			disp = DARWIN_VM_PAGE_QUERY_PRESENT;
			if (vma_external && !is_anon_page)
				disp |= DARWIN_VM_PAGE_QUERY_EXTERNAL;
			if (vma_private && is_anon_page &&
			    (vma->vm_file ||
			     (vma_shadow && folio && folio_mapcount(folio) == 1)))
				disp |= DARWIN_VM_PAGE_QUERY_COPIED;
			if (pte_young(pte))
				disp |= DARWIN_VM_PAGE_QUERY_REF;
			if (pte_dirty(pte))
				disp |= DARWIN_VM_PAGE_QUERY_DIRTY;
			if (folio && folio_test_lazyfree(folio))
				disp |= DARWIN_VM_PAGE_QUERY_REUSABLE;
		} else {
			const softleaf_t entry = softleaf_from_pte(pte);

			if (mincore_swap(entry, false))
				disp = DARWIN_VM_PAGE_QUERY_PRESENT;
			else
				disp = DARWIN_VM_PAGE_QUERY_PAGED_OUT;
		}
		macho_pq_emit(ctx, disp);
	}
	pte_unmap_unlock(ptep - 1, ptl);
	cond_resched();
	return 0;
}

static const struct mm_walk_ops macho_pq_walk_ops = {
	.pud_entry	= macho_pq_pud_entry,
	.pmd_entry	= macho_pq_pte_range,
	.pte_hole	= macho_pq_unmapped_range,
#ifdef CONFIG_HUGETLB_PAGE
	.hugetlb_entry	= macho_pq_hugetlb_entry,
#endif
	.walk_lock	= PGWALK_RDLOCK,
};

/*
 * Darwin mincore(2) rounds [addr, addr + len) outward to page boundaries,
 * succeeds with 0 when len == 0, never fails with ENOMEM on unmapped holes
 * (reporting MINCORE_ANONYMOUS because VM_PAGE_QUERY_PAGE_EXTERNAL is clear),
 * and returns Darwin MINCORE_* disposition bits including MINCORE_COPIED.
 */
long macho_mincore(unsigned long addr_in, size_t len, unsigned char __user *vec)
{
	unsigned long start, end_raw, end, pages;
	unsigned char *tmp;
	long ret = 0;

	if (!len)
		return 0;
	if (check_add_overflow(addr_in, len, &end_raw))
		return -EINVAL;
	start = addr_in & PAGE_MASK;
	end = PAGE_ALIGN(end_raw);
	if (!end || end > TASK_SIZE || start >= TASK_SIZE)
		return -EINVAL;

	pages = (end - start) >> PAGE_SHIFT;
	if (!access_ok(vec, pages))
		return -EFAULT;

	tmp = kmalloc(min_t(unsigned long, pages, PAGE_SIZE), GFP_KERNEL_ACCOUNT);
	if (!tmp)
		return -ENOMEM;

	while (pages) {
		unsigned long chunk = min_t(unsigned long, pages, PAGE_SIZE);
		unsigned long chunk_end = start + (chunk << PAGE_SHIFT);
		struct macho_page_query_walk ctx = {
			.mincore_vec = tmp,
		};

		if (mmap_read_lock_killable(current->mm)) {
			ret = -EINTR;
			break;
		}
		ret = walk_page_range(current->mm, start, chunk_end,
				      &macho_pq_walk_ops, &ctx);
		mmap_read_unlock(current->mm);
		if (ret < 0)
			break;
		if (copy_to_user(vec, tmp, chunk)) {
			ret = -EFAULT;
			break;
		}
		pages -= chunk;
		vec += chunk;
		start = chunk_end;
		ret = 0;
	}
	kfree(tmp);
	return ret;
}

int macho_vm_page_query_mm(struct mm_struct *mm, unsigned long addr,
			   u32 *disposition, u32 *ref_count,
			   u64 *object_id, u64 *offset, u32 *depth)
{
	unsigned long page_addr = addr & PAGE_MASK;
	struct vm_area_struct *vma;
	u32 disp = 0;
	struct macho_page_query_walk ctx = {
		.disp_vec = &disp,
	};
	int ret;

	if (page_addr >= TASK_SIZE)
		return -EFAULT;
	if (mmap_read_lock_killable(mm))
		return -EINTR;
	vma = vma_lookup(mm, page_addr);
	if (!vma) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	ret = walk_page_range_vma(vma, page_addr, page_addr + PAGE_SIZE,
				  &macho_pq_walk_ops, &ctx);
	if (!ret) {
		if (disposition)
			*disposition = disp;
		if (ref_count)
			*ref_count = vma->vm_file ? (u32)file_count(vma->vm_file) : 1U;
		if (object_id) {
			unsigned long id_src = vma->vm_file ?
				(unsigned long)file_inode(vma->vm_file) :
				(unsigned long)vma;
			*object_id = (u64)id_src;
		}
		if (offset)
			*offset = vma->vm_file ?
				((u64)linear_page_index(vma, page_addr) << PAGE_SHIFT) :
				(u64)(page_addr - vma->vm_start);
		if (depth)
			*depth = (disp & DARWIN_VM_PAGE_QUERY_COPIED) ? 0U :
				 (macho_vma_has_shadow(vma) ? 1U : 0U);
	}
	mmap_read_unlock(mm);
	return ret;
}

int macho_vm_page_range_query_mm(struct mm_struct *mm, unsigned long start,
				 unsigned long end, u32 *dispositions,
				 unsigned long max_pages,
				 unsigned long *written_out)
{
	unsigned long req_pages, walk_end;
	struct macho_page_query_walk ctx = {
		.disp_vec = dispositions,
	};
	int ret;

	if (start >= end || !PAGE_ALIGNED(start | end) || end > TASK_SIZE)
		return -EINVAL;
	req_pages = min((end - start) >> PAGE_SHIFT, max_pages);
	if (!req_pages) {
		if (written_out)
			*written_out = 0;
		return 0;
	}
	walk_end = start + (req_pages << PAGE_SHIFT);

	if (mmap_read_lock_killable(mm))
		return -EINTR;
	ret = walk_page_range(mm, start, walk_end, &macho_pq_walk_ops, &ctx);
	mmap_read_unlock(mm);
	if (!ret && written_out)
		*written_out = ctx.written;
	return ret;
}

struct macho_vma_stats_walk {
	u32 resident;
	u32 shared_now_private;
	u32 swapped;
	u32 dirtied;
	u32 reusable;
	u32 private_resident;
	u32 shared_resident;
	bool vma_shared;
	bool vma_private_file;
	bool vma_shadow;
};

static int macho_vma_stats_pmd(pmd_t *pmd, unsigned long addr,
			       unsigned long end, struct mm_walk *walk)
{
	struct macho_vma_stats_walk *st = walk->private;
	struct vm_area_struct *vma = walk->vma;
	unsigned long nr = (end - addr) >> PAGE_SHIFT;
	spinlock_t *ptl;
	pte_t *ptep;

	ptl = pmd_trans_huge_lock(pmd, vma);
	if (ptl) {
		pmd_t pmde = pmdp_get(pmd);
		struct folio *folio = vm_normal_folio_pmd(vma, addr, pmde);
		bool is_anon = folio && folio_test_anon(folio);

		st->resident += nr;
		if (pmd_dirty(pmde) || is_anon)
			st->dirtied += nr;
		if (folio && folio_test_lazyfree(folio))
			st->reusable += nr;
		if (st->vma_shared) {
			st->shared_resident += nr;
		} else if (st->vma_private_file) {
			if (is_anon) {
				st->shared_now_private += nr;
				st->private_resident += nr;
			} else {
				st->shared_resident += nr;
			}
		} else if (st->vma_shadow && folio && folio_mapcount(folio) > 1) {
			st->shared_resident += nr;
		} else {
			st->private_resident += nr;
		}
		spin_unlock(ptl);
		cond_resched();
		return 0;
	}

	ptep = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
	if (!ptep) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	for (; addr != end; ptep++, addr += PAGE_SIZE) {
		pte_t pte = ptep_get(ptep);

		if (pte_none(pte) || pte_is_marker(pte))
			continue;
		if (pte_present(pte)) {
			struct page *page = vm_normal_page(vma, addr, pte);
			struct folio *folio = page ? page_folio(page) : NULL;
			bool is_anon = page && PageAnon(page);

			if (is_zero_pfn(pte_pfn(pte)))
				continue;
			st->resident++;
			if (pte_dirty(pte) || (folio && folio_test_dirty(folio)))
				st->dirtied++;
			if (folio && folio_test_lazyfree(folio))
				st->reusable++;
			if (st->vma_shared) {
				st->shared_resident++;
			} else if (st->vma_private_file) {
				if (is_anon) {
					st->shared_now_private++;
					st->private_resident++;
				} else {
					st->shared_resident++;
				}
			} else if (st->vma_shadow && folio && folio_mapcount(folio) > 1) {
				st->shared_resident++;
			} else {
				st->private_resident++;
			}
		} else {
			const softleaf_t entry = softleaf_from_pte(pte);

			if (mincore_swap(entry, false)) {
				st->resident++;
				if (st->vma_shared)
					st->shared_resident++;
				else
					st->private_resident++;
			} else {
				st->swapped++;
			}
		}
	}
	pte_unmap_unlock(ptep - 1, ptl);
	cond_resched();
	return 0;
}

static const struct mm_walk_ops macho_vma_stats_walk_ops = {
	.pmd_entry	= macho_vma_stats_pmd,
	.walk_lock	= PGWALK_RDLOCK,
};

/* Caller holds mmap_read_lock(vma->vm_mm). */
void macho_vm_vma_page_stats(struct vm_area_struct *vma,
			     u32 *resident, u32 *shared_now_private,
			     u32 *swapped, u32 *dirtied, u32 *reusable,
			     u32 *private_resident, u32 *shared_resident)
{
	struct macho_vma_stats_walk st = {
		.vma_shared = !!(vma->vm_flags & VM_SHARED),
		.vma_private_file = !!(vma->vm_file && !(vma->vm_flags & VM_SHARED)),
		.vma_shadow = macho_vma_has_shadow(vma),
	};

	if (!(vma->vm_flags & (VM_IO | VM_PFNMAP)))
		walk_page_range_vma(vma, vma->vm_start, vma->vm_end,
				    &macho_vma_stats_walk_ops, &st);

	if (resident)
		*resident = st.resident;
	if (shared_now_private)
		*shared_now_private = st.shared_now_private;
	if (swapped)
		*swapped = st.swapped;
	if (dirtied)
		*dirtied = st.dirtied;
	if (reusable)
		*reusable = st.reusable;
	if (private_resident)
		*private_resident = st.private_resident;
	if (shared_resident)
		*shared_resident = st.shared_resident;
}
