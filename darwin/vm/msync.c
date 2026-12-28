// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/file.h>
#include <linux/folio_batch.h>
#include <linux/fs.h>
#include <linux/macho_memory.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/rmap.h>
#include <linux/sched.h>
#include <linux/shmem_fs.h>
#include <linux/swap.h>

#include "internal.h"

#define DARWIN_MS_ASYNC		0x01
#define DARWIN_MS_INVALIDATE	0x02
#define DARWIN_MS_KILLPAGES	0x04
#define DARWIN_MS_DEACTIVATE	0x08
#define DARWIN_MS_SYNC		0x10

static void macho_msync_invalidate(struct address_space *mapping, pgoff_t first,
				   pgoff_t last)
{
	struct folio_batch batch;
	pgoff_t index = first;
	unsigned int i;

	/* Drain temporary LRU references before trying to remove clean folios. */
	lru_add_drain();
	folio_batch_init(&batch);
	while (filemap_get_folios(mapping, &index, last, &batch)) {
		for (i = 0; i < folio_batch_count(&batch); i++) {
			struct folio *folio = batch.folios[i];

			if (!folio_trylock(folio))
				continue;
			if (folio_mapping(folio) == mapping && folio->index >= first &&
			    folio_next_index(folio) - 1 <= last &&
			    !folio_test_dirty(folio) && !folio_test_writeback(folio) &&
			    !folio_test_unevictable(folio) && !folio_maybe_dma_pinned(folio)) {
				/* Reclaim unmaps file folios while preserving mlocked aliases. */
				if (folio_mapped(folio))
					try_to_unmap(folio, TTU_SPLIT_HUGE_PMD);
				mapping_evict_folio(mapping, folio);
			}
			folio_unlock(folio);
		}
		folio_batch_release(&batch);
		cond_resched();
	}
}

static int macho_msync_file(struct file *file, pgoff_t first, pgoff_t last,
			   int flags)
{
	struct address_space *mapping = file->f_mapping;
	loff_t fstart = (loff_t)first << PAGE_SHIFT;
	loff_t fend = ((loff_t)last << PAGE_SHIFT) | (PAGE_SIZE - 1);
	int error;

	/* Darwin defaults to synchronous writeback. */
	if (flags & DARWIN_MS_ASYNC)
		error = filemap_flush_range(mapping, fstart, fend);
	else if (file->f_op->fsync)
		error = vfs_fsync_range(file, fstart, fend, 1);
	else
		error = file_write_and_wait_range(file, fstart, fend);
	if (error)
		return -EIO;
	/* Async writeback may leave dirty or in-flight folios to normal reclaim. */
	if (flags & DARWIN_MS_INVALIDATE)
		macho_msync_invalidate(mapping, first, last);
	return 0;
}

long macho_msync_mm(struct mm_struct *mm, unsigned long start, size_t len,
		    u32 vm_sync_flags, bool align_start)
{
	struct vm_area_struct *vma;
	bool kill = vm_sync_flags & DARWIN_VM_SYNC_KILLPAGES;
	bool deactivate = vm_sync_flags & DARWIN_VM_SYNC_DEACTIVATE;
	bool advise = kill || deactivate;
	bool contiguous = vm_sync_flags & DARWIN_VM_SYNC_CONTIGUOUS;
	bool reusable = vm_sync_flags & DARWIN_VM_SYNC_REUSABLEPAGES;
	int bsd_flags = 0;
	unsigned long end;
	int error = 0;

	if (!mm)
		return -EINVAL;
	start = untagged_addr(start);
	if (vm_sync_flags & ~(DARWIN_VM_SYNC_ASYNCHRONOUS |
			      DARWIN_VM_SYNC_SYNCHRONOUS |
			      DARWIN_VM_SYNC_INVALIDATE |
			      DARWIN_VM_SYNC_KILLPAGES |
			      DARWIN_VM_SYNC_DEACTIVATE |
			      DARWIN_VM_SYNC_CONTIGUOUS |
			      DARWIN_VM_SYNC_REUSABLEPAGES))
		return -EINVAL;
	if ((vm_sync_flags & (DARWIN_VM_SYNC_SYNCHRONOUS | DARWIN_VM_SYNC_ASYNCHRONOUS)) ==
	    (DARWIN_VM_SYNC_SYNCHRONOUS | DARWIN_VM_SYNC_ASYNCHRONOUS))
		return -EINVAL;
	if (!len)
		return align_start ? -EINVAL : 0;
	if (align_start && offset_in_page(start))
		return -EINVAL;
	if (check_add_overflow(start, len, &end) ||
	    check_add_overflow(end, PAGE_SIZE - 1, &end))
		return -EINVAL;
	start &= PAGE_MASK;
	end &= PAGE_MASK;
	if (end > TASK_SIZE)
		return -ENOMEM;
	if ((advise || reusable) && !IS_ENABLED(CONFIG_ADVISE_SYSCALLS))
		return -EINVAL;

	if (reusable)
		return macho_madvise_mm(mm, start, end - start,
					DARWIN_MADV_FREE_REUSABLE);

	if (vm_sync_flags & DARWIN_VM_SYNC_ASYNCHRONOUS)
		bsd_flags |= DARWIN_MS_ASYNC;
	if (vm_sync_flags & DARWIN_VM_SYNC_SYNCHRONOUS)
		bsd_flags |= DARWIN_MS_SYNC;
	if (vm_sync_flags & DARWIN_VM_SYNC_INVALIDATE)
		bsd_flags |= DARWIN_MS_INVALIDATE;

	mmap_read_lock(mm);
	while (start < end) {
		struct file *file;
		unsigned long next;
		pgoff_t first, last;

		vma = vma_lookup(mm, start);
		if (!vma) {
			if (contiguous) {
				error = -ENOMEM;
				break;
			}
			vma = find_vma(mm, start);
			if (!vma || vma->vm_start >= end)
				break;
			start = vma->vm_start;
		}
		next = min(end, vma->vm_end);
		if (IS_ENABLED(CONFIG_ADVISE_SYSCALLS) && advise) {
			macho_msync_advise_vma(vma, start, next, kill);
			start = next;
			continue;
		}

		file = vma->vm_file;
		if (!file || !(vma->vm_flags & VM_MAYSHARE) ||
		    (vma->vm_flags & (VM_IO | VM_PFNMAP | VM_MIXEDMAP | VM_HUGETLB)) ||
		    shmem_mapping(file->f_mapping) ||
		    macho_memory_is_purgable_vma(vma)) {
			start = next;
			continue;
		}
		first = linear_page_index(vma, start);
		last = linear_page_index(vma, next - 1);
		if (last > (LLONG_MAX >> PAGE_SHIFT)) {
			error = -EINVAL;
			break;
		}

		file = get_file(macho_memory_backing_file(file));
		mmap_read_unlock(mm);
		error = macho_msync_file(file, first, last, bsd_flags);
		fput(file);
		if (error || next == end)
			return error;
		start = next;
		mmap_read_lock(mm);
	}
	mmap_read_unlock(mm);
	return error;
}

long macho_msync(unsigned long start, size_t len, int flags)
{
	u32 vm_sync_flags = DARWIN_VM_SYNC_CONTIGUOUS;

	if ((flags & (DARWIN_MS_SYNC | DARWIN_MS_ASYNC)) ==
	    (DARWIN_MS_SYNC | DARWIN_MS_ASYNC))
		return -EINVAL;
	if (flags & DARWIN_MS_ASYNC)
		vm_sync_flags |= DARWIN_VM_SYNC_ASYNCHRONOUS;
	if (flags & DARWIN_MS_SYNC)
		vm_sync_flags |= DARWIN_VM_SYNC_SYNCHRONOUS;
	if (flags & DARWIN_MS_INVALIDATE)
		vm_sync_flags |= DARWIN_VM_SYNC_INVALIDATE;
	if (flags & DARWIN_MS_KILLPAGES)
		vm_sync_flags |= DARWIN_VM_SYNC_KILLPAGES;
	if (flags & DARWIN_MS_DEACTIVATE)
		vm_sync_flags |= DARWIN_VM_SYNC_DEACTIVATE;
	return macho_msync_mm(current->mm, start, len, vm_sync_flags, true);
}
