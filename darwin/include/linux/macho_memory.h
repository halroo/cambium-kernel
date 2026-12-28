/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_MEMORY_H
#define _LINUX_MACHO_MEMORY_H

#include <linux/mm_types.h>
#include <linux/types.h>

struct cache_snapshot;
struct file;
struct mm_struct;
struct vm_area_struct;

#define MACH_VM_PURGABLE	0x00000002U
#define MACH_VM_TAG_MASK	0xff000000U
#define MACH_VM_PROT_ALL		(PROT_READ | PROT_WRITE | PROT_EXEC)

#define DARWIN_MADV_NORMAL		0
#define DARWIN_MADV_RANDOM		1
#define DARWIN_MADV_SEQUENTIAL		2
#define DARWIN_MADV_WILLNEED		3
#define DARWIN_MADV_DONTNEED		4
#define DARWIN_MADV_FREE		5
#define DARWIN_MADV_ZERO_WIRED_PAGES	6
#define DARWIN_MADV_FREE_REUSABLE	7
#define DARWIN_MADV_FREE_REUSE		8
#define DARWIN_MADV_CAN_REUSE		9
#define DARWIN_MADV_PAGEOUT		10
#define DARWIN_MADV_ZERO		11
#define DARWIN_MADV_MAX			11

#define DARWIN_VM_SYNC_ASYNCHRONOUS	0x01U
#define DARWIN_VM_SYNC_SYNCHRONOUS	0x02U
#define DARWIN_VM_SYNC_INVALIDATE	0x04U
#define DARWIN_VM_SYNC_KILLPAGES	0x08U
#define DARWIN_VM_SYNC_DEACTIVATE	0x10U
#define DARWIN_VM_SYNC_CONTIGUOUS	0x20U
#define DARWIN_VM_SYNC_REUSABLEPAGES	0x40U

#define DARWIN_VM_PAGE_QUERY_PRESENT		0x001U
#define DARWIN_VM_PAGE_QUERY_FICTITIOUS		0x002U
#define DARWIN_VM_PAGE_QUERY_REF		0x004U
#define DARWIN_VM_PAGE_QUERY_DIRTY		0x008U
#define DARWIN_VM_PAGE_QUERY_PAGED_OUT		0x010U
#define DARWIN_VM_PAGE_QUERY_COPIED		0x020U
#define DARWIN_VM_PAGE_QUERY_SPECULATIVE	0x040U
#define DARWIN_VM_PAGE_QUERY_EXTERNAL		0x080U
#define DARWIN_VM_PAGE_QUERY_REUSABLE		0x800U

#ifdef CONFIG_BINFMT_MACHO
int macho_madvise_mm(struct mm_struct *mm, unsigned long start, size_t len, int behavior);
int macho_madvise(unsigned long start, size_t len, int behavior);
long macho_minherit(unsigned long addr, size_t len, int inherit);
u64 macho_footprint_bytes(struct mm_struct *mm);
u64 macho_footprint_from_internal(struct mm_struct *mm, unsigned long pages);
void macho_reusable_prepare(struct mm_struct *mm);
bool macho_reusable_defer_pmd(struct vm_area_struct *vma, unsigned long start,
			       unsigned long end);
bool macho_reusable_defer_pte(struct vm_area_struct *vma, unsigned long start,
			       unsigned long end);
void macho_reusable_mark(struct vm_area_struct *vma, unsigned long start,
			 unsigned long end, bool vma_read_locked);
void macho_reusable_clear(struct mm_struct *mm, unsigned long start, unsigned long end);
unsigned long macho_reusable_pages(struct mm_struct *mm);
void macho_reusable_destroy(struct mm_struct *mm);
void macho_footprint_charge(struct mm_struct *mm);
bool __darwin_mm_forbids_zeropage(const struct mm_struct *mm);

bool macho_memory_is_pfn_backed(const struct file *backing);
bool macho_memory_is_pagecache_backed(const struct file *backing);
bool macho_memory_is_shmem_backed(struct file *backing);
bool macho_memory_is_cow_backed(const struct file *backing);
bool macho_memory_is_cow_vma(const struct vm_area_struct *vma);
bool macho_memory_is_purgable_backed(const struct file *backing);
bool macho_memory_is_purgable_vma(const struct vm_area_struct *vma);
struct file *macho_memory_purgable_create(size_t size, bool kernel_only);
u32 macho_memory_purgable_control_file(struct file *backing, s32 control,
				       s32 *state, bool allow_purge_all);
void macho_memory_purgable_purge_all(void);
int macho_memory_backing_page_counts(struct file *backing, u64 offset, u64 size,
				     u64 *resident, u64 *dirty, u64 *swapped);
bool macho_memory_cow_page_pending(struct file *file, unsigned long pgoff);
struct page *macho_memory_cow_get_pending(struct vm_area_struct *vma, unsigned long addr);
bool macho_memory_anon_view(const struct vm_area_struct *vma);
struct file *macho_memory_cow_snapshot(struct mm_struct *mm,
				       unsigned long start, unsigned long end,
				       const char *name, bool force_mayread,
				       unsigned long required_vm_flags,
				       u32 *available_prot);
/* Borrow the backing file while the mapping file is alive. */
struct file *macho_memory_backing_file(struct file *file);
long macho_vm_deallocate_current(unsigned long addr, unsigned long size);
long macho_mincore(unsigned long addr, size_t len, unsigned char __user *vec);
int macho_vm_page_query_mm(struct mm_struct *mm, unsigned long addr,
			   u32 *disposition, u32 *ref_count,
			   u64 *object_id, u64 *offset, u32 *depth);
int macho_vm_page_range_query_mm(struct mm_struct *mm, unsigned long start,
				 unsigned long end, u32 *dispositions,
				 unsigned long max_pages,
				 unsigned long *written_out);
void macho_vm_vma_page_stats(struct vm_area_struct *vma,
			     u32 *resident, u32 *shared_now_private,
			     u32 *swapped, u32 *dirtied, u32 *reusable,
			     u32 *private_resident, u32 *shared_resident);
long macho_msync_mm(struct mm_struct *mm, unsigned long start, size_t len,
		    u32 vm_sync_flags, bool align_start);
long macho_msync(unsigned long start, size_t len, int flags);
void macho_msync_advise_vma(struct vm_area_struct *vma, unsigned long start,
			   unsigned long end, bool kill);
unsigned long macho_mmap_jit(unsigned long addr, unsigned long len, unsigned long prot);
unsigned long macho_mmap_resilient(unsigned long addr, unsigned long len, unsigned long prot,
				   unsigned long flags, unsigned long fd, unsigned long offset);
unsigned long do_mmap_macho(struct file *file, unsigned long addr,
			    unsigned long len, unsigned long prot, u32 max_prot,
			    unsigned long flags, vma_flags_t vma_flags,
			    unsigned long pgoff, unsigned long *populate,
			    struct list_head *uf);

struct cache_snapshot *macho_shared_snapshot_get(struct cache_snapshot *snapshot);
void macho_shared_snapshot_put(struct cache_snapshot *snapshot);
struct mm_struct *macho_shared_snapshot_mm(const struct cache_snapshot *snapshot);
void macho_shared_snapshot_record_pmd(struct cache_snapshot *snapshot, unsigned long pmd_addr);

struct mm_struct *macho_submap_alloc(void);
int macho_submap_clone_vma(struct mm_struct *submap, const struct vm_area_struct *src);
void macho_prewire_shared_pmd(struct mm_struct *mm, struct vm_area_struct *vma,
			      struct mm_struct *shared_mm, unsigned long pmd_addr);
void macho_premap_file_vma(struct vm_area_struct *vma,
			   unsigned long start, unsigned long end);

struct macho_shared_vma_template {
	struct file *file;
	unsigned long start;
	unsigned long end;
	pgoff_t pgoff;
	vma_flags_t flags;
	const struct vm_operations_struct *vm_ops;
	void *vm_private_data;
};

bool macho_mm_can_fast_attach_shared(struct mm_struct *mm);
void macho_shared_templates_account(const struct macho_shared_vma_template *templates,
				    unsigned int ntemplates,
				    unsigned long *total_pages,
				    unsigned long *data_pages,
				    unsigned long *accounted_pages);
int macho_attach_shared_vmas(struct mm_struct *mm,
			     const struct macho_shared_vma_template *templates,
			     unsigned int ntemplates,
			     unsigned long total_pages,
			     unsigned long data_pages,
			     unsigned long accounted_pages,
			     struct list_head *uf);

void macho_submap_note_tlb_unmap(void);
void macho_submap_flush_tlb_pending(void);

/* Return a new shared mapping file holding a reference to backing. */
struct file *macho_memory_mapping(struct file *backing, u32 maximum);

struct macho_memory_alias_request {
	unsigned long size;
	unsigned long pgoff;
	u32 protection;
	u32 maximum;
	bool named;
	bool mask_protection;
	bool single;
};

/*
 * Retain the source pages and return the size and protections of the alias.
 * For a named entry, protection on input specifies the rights to export.
 */
struct file *macho_memory_alias_mm(struct mm_struct *mm, unsigned long start,
				   struct macho_memory_alias_request *request);
struct file *macho_memory_alias(unsigned long start,
				struct macho_memory_alias_request *request);
unsigned long macho_memory_alias_zero_span(struct vm_area_struct *vma,
					   unsigned long addr,
					   unsigned long limit,
					   struct page **present_page);
#else
static inline void macho_footprint_charge(struct mm_struct *mm) {}
#endif

#endif
