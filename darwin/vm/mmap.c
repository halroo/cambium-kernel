// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin mmap, resilient codesign vnode mappings, permanent VMA munmap,
 * MAP_JIT, and shared-region submap allocation/VMA cloning.
 */

#include <linux/file.h>
#include <linux/fs.h>
#include <linux/khugepaged.h>
#include <linux/lockdep.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mman.h>
#include <linux/perf_event.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/security.h>
#include <linux/uprobes.h>
#include <linux/userfaultfd_k.h>
#include <linux/macho_memory.h>
#include <linux/macho_sandbox.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>

#include <asm/tlb.h>

#include "internal.h"

unsigned long do_mmap_macho(struct file *file, unsigned long addr,
			    unsigned long len, unsigned long prot, u32 max_prot,
			    unsigned long flags, vma_flags_t vma_flags,
			    unsigned long pgoff, unsigned long *populate,
			    struct list_head *uf)
{
	return __do_mmap(file, addr, len, prot, max_prot,
			 flags, vma_flags, pgoff, populate, uf);
}

unsigned long macho_mmap_resilient(unsigned long addr, unsigned long len,
				   unsigned long prot, unsigned long flags,
				   unsigned long fd, unsigned long offset)
{
	if (!PAGE_ALIGNED(offset))
		return -EINVAL;

	/*
	 * Darwin's vnode mmap normalizes writable protection to readable.
	 * The regular file/COW path retains Linux page fault behavior.
	 */
	if (prot & PROT_WRITE)
		prot |= PROT_READ;
	return mmap_pgoff_with_flags(addr, len, prot, flags, fd,
				     offset >> PAGE_SHIFT,
				     mk_vma_flags(VMA_MACHO_RESILIENT_CODESIGN_BIT));
}

unsigned long macho_mmap_jit(unsigned long addr, unsigned long len,
			     unsigned long prot)
{
	if (macho_sandbox_check_op(MACHO_SB_OP_DYNAMIC_CODE_GENERATION))
		return -EINVAL;
	/* Retain the mapping's JIT identity across VMA splits and private fork. */
	return vm_mmap_with_flags(NULL, addr, len, prot,
				  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
				  0, mk_vma_flags(VMA_MACHO_JIT_BIT));
}

int macho_munmap_permanent(unsigned long start, size_t len)
{
	struct mm_struct *mm = current->mm;
	unsigned long cursor, end;
	LIST_HEAD(uf);
	int err = 0;

	if (offset_in_page(start) || len > TASK_SIZE - start)
		return -EINVAL;
	len = PAGE_ALIGN(len);
	if (!len)
		return 0;
	end = start + len;

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	for (cursor = start; cursor < end;) {
		struct vm_area_struct *vma = find_vma(mm, cursor);

		if (!vma || vma->vm_start >= end)
			break;
		if (vma_is_sealed(vma)) {
			err = -EPERM;
			goto out;
		}
		cursor = vma->vm_end;
	}

	/*
	 * XNU vm_map_delete leaves permanent entries in place while clearing
	 * both current and maximum permissions to VM_PROT_NONE.
	 */
	for (cursor = start; cursor < end;) {
		struct vm_area_struct *vma = find_vma(mm, cursor);
		unsigned long seg_start, seg_end;

		if (!vma || vma->vm_start >= end)
			break;
		seg_start = max(cursor, vma->vm_start);
		seg_end = min(end, vma->vm_end);
		if (vma_is_macho_permanent(vma)) {
			VMA_ITERATOR(vmi, mm, seg_start);
			struct vm_area_struct *cur, *prev;
			struct mmu_gather tlb;
			vm_flags_t newflags;

			zap_vma_range(vma, seg_start, seg_end - seg_start);
			cur = vma_find(&vmi, seg_end);
			prev = vma_prev(&vmi);
			if (seg_start > cur->vm_start)
				prev = cur;
			cur = vma_next(&vmi);
			newflags = cur->vm_flags &
				   ~(VM_READ | VM_WRITE | VM_EXEC |
				     VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC);
			tlb_gather_mmu(&tlb, mm);
			err = mprotect_fixup(&vmi, &tlb, cur, &prev,
					     seg_start, seg_end, newflags);
			tlb_finish_mmu(&tlb);
		} else {
			err = do_munmap(mm, seg_start, seg_end - seg_start, &uf);
		}
		if (err)
			break;
		cursor = seg_end;
	}
out:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	return err;
}

static struct lock_class_key macho_submap_mmap_lock_key;

struct mm_struct *macho_submap_alloc(void)
{
	struct mm_struct *mm = mm_alloc();

	if (!mm)
		return NULL;
	if (!darwin_mm_ensure(mm)) {
		mmput(mm);
		return NULL;
	}
	mm_flags_set(MMF_OOM_SKIP, mm);
	mm->task_size = TASK_SIZE;
	darwin_mm(mm)->shared_submap = true;
	lockdep_set_class(&mm->mmap_lock, &macho_submap_mmap_lock_key);
	lru_gen_add_mm(mm);
	lru_gen_use_mm(mm);
#ifdef CONFIG_MEMCG
	RCU_INIT_POINTER(mm->owner, NULL);
#endif
	return mm;
}

int macho_submap_clone_vma(struct mm_struct *submap,
			   const struct vm_area_struct *src)
{
	struct vm_area_struct *vma;
	int err;

	if (!submap || !src || !src->vm_file)
		return -EINVAL;

	mmap_write_lock(submap);
	if (find_vma_intersection(submap, src->vm_start, src->vm_end)) {
		mmap_write_unlock(submap);
		return -EEXIST;
	}
	vma = vm_area_alloc(submap);
	if (!vma) {
		mmap_write_unlock(submap);
		return -ENOMEM;
	}
	vma->vm_start = src->vm_start;
	vma->vm_end = src->vm_end;
	vma_set_pgoff(vma, src->vm_pgoff);
	vma_set_anon_pgoff(vma, 0);
	vma->flags = src->flags;
	vma_flags_clear(&vma->flags, VMA_MACHO_SHARED_PMD_BIT,
			VMA_LOCKED_BIT, VMA_LOCKONFAULT_BIT);
	vma->vm_page_prot = vm_get_page_prot(vma->vm_flags);
	vma->vm_file = get_file(src->vm_file);
	vma->vm_ops = src->vm_ops;
	vma->vm_private_data = src->vm_private_data;
	if (vma->vm_ops && vma->vm_ops->open)
		vma->vm_ops->open(vma);
	err = vma_link(submap, vma);
	if (err) {
		vma_close(vma);
		fput(vma->vm_file);
		vm_area_free(vma);
	} else {
		vm_stat_account(submap, vma->vm_flags, vma_pages(vma));
	}
	mmap_write_unlock(submap);
	return err;
}

bool macho_mm_can_fast_attach_shared(struct mm_struct *mm)
{
	return vma_flags_empty(&mm->def_vma_flags) &&
	       !mm_flags_test(MMF_HAS_MDWE, mm) &&
	       !mm_flags_test(MMF_VM_MERGE_ANY, mm);
}

void macho_shared_templates_account(const struct macho_shared_vma_template *templates,
				    unsigned int ntemplates,
				    unsigned long *total_pages,
				    unsigned long *data_pages,
				    unsigned long *accounted_pages)
{
	unsigned long total = 0, data = 0, accounted = 0;

	for (unsigned int i = 0; i < ntemplates; i++) {
		const struct macho_shared_vma_template *t = &templates[i];
		unsigned long pglen = (t->end - t->start) >> PAGE_SHIFT;
		vm_flags_t vm_flags = vma_flags_to_legacy(t->flags);

		total += pglen;
		if (!is_exec_mapping(vm_flags) && !is_stack_mapping(vm_flags) &&
		    is_data_mapping(vm_flags))
			data += pglen;
		if (vma_flags_test(&t->flags, VMA_ACCOUNT_BIT))
			accounted += pglen;
	}
	*total_pages = total;
	*data_pages = data;
	*accounted_pages = accounted;
}

/*
 * Fast bulk VMA attachment for finalized dyld shared-cache snapshots into a
 * freshly verified empty [MACHO_SHARED_REGION_START, region_end) range.
 * Preserves 1-for-1 RLIMIT_AS, RLIMIT_DATA, VM_ACCOUNT / Committed_AS,
 * vm_stat_account, rmap i_mmap interval-tree linking, khugepaged, perf, and
 * uprobe semantics while eliminating ~200 full __do_mmap() round-trips.
 */
int macho_attach_shared_vmas(struct mm_struct *mm,
			     const struct macho_shared_vma_template *templates,
			     unsigned int ntemplates,
			     unsigned long total_pages,
			     unsigned long data_pages,
			     unsigned long accounted_pages,
			     struct list_head *uf)
{
	const vma_flags_t ro_flags = mk_vma_flags(VMA_READ_BIT);
	const vma_flags_t rw_flags = mk_vma_flags(VMA_READ_BIT, VMA_WRITE_BIT);
	unsigned long remaining_accounted = accounted_pages;
	unsigned int mapped = 0;
	int err = 0;

	mmap_assert_write_locked(mm);
	if (!ntemplates)
		return 0;
	if (mm->map_count + ntemplates - 1 > get_sysctl_max_map_count())
		return -ENOMEM;
	if (!may_expand_vm(mm, &ro_flags, total_pages))
		return -ENOMEM;
	if (data_pages && !may_expand_vm(mm, &rw_flags, data_pages))
		return -ENOMEM;
	if (accounted_pages) {
		err = security_vm_enough_memory_mm(mm, accounted_pages);
		if (err)
			return err;
	}

	while (mapped < ntemplates) {
		const struct macho_shared_vma_template *t = &templates[mapped];
		unsigned long pglen = (t->end - t->start) >> PAGE_SHIFT;
		struct vm_area_struct *vma;

		vma = vm_area_alloc(mm);
		if (!vma) {
			err = -ENOMEM;
			break;
		}
		vma->vm_start = t->start;
		vma->vm_end = t->end;
		vma_set_pgoff(vma, t->pgoff);
		vma_set_anon_pgoff(vma, t->start >> PAGE_SHIFT);
		vma->flags = t->flags;
		vma->vm_file = get_file(t->file);
		vma->vm_ops = t->vm_ops;
		vma->vm_private_data = t->vm_private_data;
		vma_set_page_prot(vma);

		err = vma_link(mm, vma);
		if (err) {
			fput(vma->vm_file);
			vm_area_free(vma);
			break;
		}
		if (vma_test(vma, VMA_ACCOUNT_BIT))
			remaining_accounted -= pglen;
		khugepaged_enter_vma(vma, vma->vm_flags);
		perf_event_mmap(vma);
		vm_stat_account(mm, vma->vm_flags, pglen);
		uprobe_mmap(vma);
		mapped++;
	}

	if (unlikely(err)) {
		if (remaining_accounted)
			vm_unacct_memory(remaining_accounted);
		while (mapped) {
			const struct macho_shared_vma_template *t =
				&templates[--mapped];

			do_munmap(mm, t->start, t->end - t->start, uf);
		}
		return err;
	}

	VM_WARN_ON_ONCE(remaining_accounted != 0);
	return 0;
}
