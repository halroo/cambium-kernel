// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Darwin Mach virtual memory traps, MIG RPCs, and named memory entries. */
#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/highmem.h>
#include <linux/kthread.h>
#include <linux/macho_fs.h>
#include <linux/macho_memory.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/rmap.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/uaccess.h>
#include <linux/userfaultfd_k.h>
#include <linux/workqueue.h>

#include "internal.h"
#include <asm/mmu_context.h>
#include <asm/tlb.h>

#include "macho_ipc_internal.h"

#ifndef MIG_VM_ALLOCATE
#define MIG_VM_ALLOCATE			4800
#endif
#ifndef MIG_VM_DEALLOCATE
#define MIG_VM_DEALLOCATE		4801
#endif
#ifndef MIG_VM_INHERIT
#define MIG_VM_INHERIT			4803
#endif
#ifndef MIG_VM_READ_LIST
#define MIG_VM_READ_LIST		4805
#endif
#ifndef MIG_VM_READ_OVERWRITE
#define MIG_VM_READ_OVERWRITE		4808
#endif
#ifndef MIG_VM_MSYNC
#define MIG_VM_MSYNC			4809
#endif
#ifndef MIG_VM_MACHINE_ATTRIBUTE
#define MIG_VM_MACHINE_ATTRIBUTE	4812
#endif
#ifndef MIG_VM_PAGE_QUERY
#define MIG_VM_PAGE_QUERY		4814
#endif
#ifndef MIG_VM_PURGABLE_CONTROL
#define MIG_VM_PURGABLE_CONTROL		4818
#endif
#ifndef MIG_VM_PAGE_INFO
#define MIG_VM_PAGE_INFO		4819
#endif
#ifndef MIG_VM_PAGE_RANGE_QUERY
#define MIG_VM_PAGE_RANGE_QUERY		4820
#endif
#ifndef MIG_MEMORY_ENTRY_GET_PAGE_COUNTS
#define MIG_MEMORY_ENTRY_GET_PAGE_COUNTS 4903
#endif

/* Exported RPC/trap prototypes (to be moved into macho_ipc_internal.h by integrator). */
int macho_memory_entry_get_page_counts_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_allocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_deallocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_inherit_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_read_overwrite_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_read_list_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_msync_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_machine_attribute_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_info_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
int macho_vm_page_range_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);
long macho_vm_purgable_control_trap(struct macho_ipc *ipc, const struct pt_regs *regs);
int macho_vm_purgable_control_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size);

struct macho_memory_entry_ext {
	struct macho_memory_entry base; /* Must remain first. */
	bool is_copy;
	bool is_named_create;
};

void macho_memory_entry_put(struct macho_memory_entry *entry)
{
	if (entry) {
		if (entry->backing)
			fput(entry->backing);
		kfree(container_of(entry, struct macho_memory_entry_ext, base));
	}
}

static int macho_memory_entry_open(struct inode *inode, struct file *file)
{
	return -EPERM;
}

static int macho_memory_entry_release(struct inode *inode, struct file *file)
{
	macho_memory_entry_put(file->private_data);
	return 0;
}

static const struct file_operations macho_memory_entry_ops = {
	.open = macho_memory_entry_open,
	.release = macho_memory_entry_release,
};

bool macho_is_memory_entry(const struct file *file)
{
	return file && file->f_op == &macho_memory_entry_ops;
}

#define MACH_VM_ANYWHERE		0x1U
#define MACH_VM_4GB_CHUNK		0x4U
#define MACH_VM_RANDOM_ADDR		0x8U
#define MACH_VM_NO_CACHE		0x10U
#define MACH_VM_RESILIENT_CODESIGN	0x20U
#define MACH_VM_RESILIENT_MEDIA		0x40U
#define MACH_VM_PERMANENT		0x80U
#define MACH_VM_OVERWRITE		0x4000U
#define MACH_VM_SUPERPAGE_MASK		0x00070000U
#define MACH_VM_RETURN_DATA_ADDR	0x00100000U
#define MACH_VM_GUARD_OBJECT_OPTOUT	0x00400000U
#define MACH_VM_PROT_COPY		0x10UL
#define MACH_VM_INHERIT_SHARE		0
#define MACH_VM_INHERIT_COPY		1
#define MACH_VM_INHERIT_NONE		2

static u32 macho_vm_allowed_map_flags(bool anonymous)
{
	u32 flags = MACH_VM_ANYWHERE | MACH_VM_4GB_CHUNK |
		    MACH_VM_RANDOM_ADDR | MACH_VM_NO_CACHE |
		    MACH_VM_RESILIENT_CODESIGN | MACH_VM_RESILIENT_MEDIA |
		    MACH_VM_PERMANENT | MACH_VM_OVERWRITE |
		    MACH_VM_SUPERPAGE_MASK | MACH_VM_GUARD_OBJECT_OPTOUT |
		    MACH_VM_TAG_MASK;

	/* Keep new purgeable allocations in their initial nonvolatile state. */
	if (anonymous)
		flags |= MACH_VM_PURGABLE;
	return flags;
}

static bool macho_vm_task_is_self(struct macho_ipc *ipc, u32 task)
{
	return task == MACH_TASK_SELF_NAME && READ_ONCE(ipc->task_refs);
}

static u32 macho_vm_target_get(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			       u32 name, enum macho_port_kind required,
			       struct macho_task_target *target, bool *is_self)
{
	u32 port_name = rpc ? rpc->source : name;

	if (port_name == MACH_TASK_SELF_NAME) {
		if (!READ_ONCE(ipc->task_refs))
			return KERN_INVALID_TASK;
		*target = (struct macho_task_target) {
			.leader = current->group_leader,
			.thread = current,
			.mm = current->mm,
			.ipc = ipc,
		};
		*is_self = true;
		return KERN_SUCCESS;
	}
	*is_self = false;
	return macho_task_target_get(ipc, rpc, name, required, target);
}

static void macho_vm_target_put(struct macho_task_target *target, bool is_self)
{
	if (!is_self)
		macho_task_target_put(target);
}

static long macho_vm_errno(long err)
{
	switch (err) {
	case 0:
		return KERN_SUCCESS;
	case -EACCES:
	case -EPERM:
		return KERN_PROTECTION_FAILURE;
	case -ENOMEM:
	case -EEXIST:
		return KERN_NO_SPACE;
	case -EINVAL:
		return KERN_INVALID_ARGUMENT;
	default:
		return KERN_FAILURE;
	}
}

static u32 macho_cow_errno(long err)
{
	switch (err) {
	case 0:
		return KERN_SUCCESS;
	case -EINTR:
		return KERN_ABORTED;
	case -EFAULT:
		return KERN_INVALID_ADDRESS;
	case -EACCES:
	case -EPERM:
		return KERN_PROTECTION_FAILURE;
	case -ENOMEM:
		return KERN_RESOURCE_SHORTAGE;
	case -EINVAL:
		return KERN_INVALID_ARGUMENT;
	default:
		return KERN_FAILURE;
	}
}

static bool macho_vm_has_mapping_access(struct vm_area_struct *vma);
static u32 macho_vm_access_mapping(struct vm_area_struct *vma, unsigned long address,
				   void *buffer, int length, bool write);
static void macho_vm_copy_page(struct vm_area_struct *vma, struct page *page,
			       unsigned long address, void *buffer, size_t bytes, bool write);
static u32 macho_vm_copy_error(long error);

/*
 * Inspect [addr, limit) within one VMA under mmap_read_lock(mm). Returns the
 * contiguous byte span at addr that is provably zero without faulting; when
 * zero bytes are returned, *present_page may hold a referenced resident page
 * or an unmaterialized snapshot page. The caller must put it after use.
 * For an anonymous destination, extend *clear_span only over populated PTEs.
 */
static unsigned long macho_vm_anon_zero_span(struct mm_struct *mm,
					     struct vm_area_struct *vma,
					     unsigned long addr,
					     unsigned long limit,
					     struct page **present_page,
					     unsigned long *clear_span)
{
	bool anon = vma_is_anonymous(vma) && !userfaultfd_missing(vma);
	unsigned long pmd_end, cur;
	spinlock_t *ptl;
	pte_t *ptep;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pmd_t pmdval;

	if (present_page)
		*present_page = NULL;
	if (vma->vm_flags & VM_PFNMAP)
		return macho_memory_alias_zero_span(vma, addr, limit, present_page);

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd)) {
		if (!anon)
			goto missing;
		return pgd_addr_end(addr, limit) - addr;
	}
	if (unlikely(pgd_bad(*pgd)))
		return 0;

	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d)) {
		if (!anon)
			goto missing;
		return p4d_addr_end(addr, limit) - addr;
	}
	if (unlikely(p4d_bad(*p4d)))
		return 0;

	pud = pud_offset(p4d, addr);
	if (pud_none(*pud)) {
		if (!anon)
			goto missing;
		return pud_addr_end(addr, limit) - addr;
	}
	if (pud_leaf(*pud) || unlikely(pud_bad(*pud)))
		return 0;

	pmd = pmd_offset(pud, addr);
	pmdval = pmdp_get_lockless(pmd);
	if (pmd_none(pmdval)) {
		if (!anon)
			goto missing;
		return pmd_addr_end(addr, limit) - addr;
	}
	if (!pmd_present(pmdval))
		return 0;
	if (pmd_leaf(pmdval)) {
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
		ptl = pmd_lock(mm, pmd);
		pmdval = *pmd;
		if (pmd_present(pmdval) && pmd_trans_huge(pmdval) &&
		    !pmd_protnone(pmdval)) {
			if (is_huge_zero_pmd(pmdval)) {
				spin_unlock(ptl);
				return pmd_addr_end(addr, limit) - addr;
			}
			if (present_page && !macho_vm_has_mapping_access(vma)) {
				struct page *page = vm_normal_page_pmd(vma, addr, pmdval);

				if (page && folio_try_get(page_folio(page)))
					*present_page = page +
						((addr & ~HPAGE_PMD_MASK) >> PAGE_SHIFT);
			}
			spin_unlock(ptl);
			return 0;
		}
		spin_unlock(ptl);
#endif
		return 0;
	}
	if (unlikely(pmd_bad(pmdval)) || pmd_is_macho_shared_borrow(mm, pmdval))
		return 0;

	pmd_end = pmd_addr_end(addr, limit);
	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		return 0;
	for (cur = addr; cur < pmd_end; cur += PAGE_SIZE, ptep++) {
		pte_t pte = ptep_get(ptep);

		if (pte_none(pte)) {
			if (anon)
				continue;
			if (cur == addr) {
				pte_unmap_unlock(ptep, ptl);
				goto missing;
			}
			break;
		}
		if (pte_present(pte) && is_zero_pfn(pte_pfn(pte)))
			continue;
		if (cur == addr && clear_span && pte_present(pte)) {
			unsigned long end = min(pmd_end - addr, SZ_64K);

			for (unsigned long n = PAGE_SIZE; n < end; n += PAGE_SIZE) {
				pte_t next = ptep_get(ptep + (n >> PAGE_SHIFT));

				if (!pte_present(next) || is_zero_pfn(pte_pfn(next)))
					break;
				*clear_span = n + PAGE_SIZE;
			}
		}
		if (cur == addr && present_page && pte_present(pte) &&
		    !macho_vm_has_mapping_access(vma)) {
			struct page *page = vm_normal_page(vma, addr, pte);

			if (page && folio_try_get(page_folio(page)))
				*present_page = page;
		}
		break;
	}
	pte_unmap_unlock(ptep - ((cur - addr) >> PAGE_SHIFT), ptl);
	return cur - addr;

missing:
	if (present_page && vma->vm_file)
		*present_page = macho_memory_cow_get_pending(vma, addr);
	return 0;
}

struct macho_memory_entry_request {
	struct macho_port_reply parent;
	u8 ndr[8];
	u64 size, offset;
	u32 protection;
} __packed;

struct macho_memory_entry_reply {
	struct macho_port_reply port;
	u8 ndr[8];
	u64 size;
} __packed;

static_assert(sizeof(struct macho_memory_entry_request) == 68);
static_assert(sizeof(struct macho_memory_entry_reply) == 56);

/* A copied entry owns its bytes independently of later source writes/unmaps. */
static u32 macho_memory_entry_snapshot(struct mm_struct *mm, u64 start, u64 end,
				       u32 *protection,
				       struct macho_memory_entry *entry)
{
	u32 prot = *protection;
	struct file *file;

	file = macho_memory_cow_snapshot(mm, start, end,
					 "[darwin-memory-entry-copy]", false,
					 VM_READ, &prot);
	if (IS_ERR(file))
		return macho_cow_errno(PTR_ERR(file));
	entry->backing = file;
	entry->offset = 0;
	entry->size = end - start;
	*protection = prot;
	return KERN_SUCCESS;
}

static u32 macho_memory_entry_lookup(struct macho_ipc *ipc, u32 port_name,
				     struct macho_memory_entry_ext *out)
{
	struct macho_ipc_port *port;
	struct file *file;

	guard(mutex)(&ipc->lock);
	port = macho_port_find(ipc, port_name);
	if (!port || !port->refs || port->send_once || port->kind != MACHO_PORT_LOCAL ||
	    !port->endpoint || READ_ONCE(port->endpoint->dead))
		return KERN_INVALID_ARGUMENT;
	file = port->endpoint->fileport;
	if (!macho_is_memory_entry(file))
		return KERN_INVALID_ARGUMENT;
	*out = *(const struct macho_memory_entry_ext *)file->private_data;
	get_file(out->base.backing);
	return KERN_SUCCESS;
}

int macho_make_memory_entry_64(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				      u32 size)
{
	struct macho_memory_entry_reply reply = {
		.port.header = macho_reply_header(rpc, MIG_MAKE_MEMORY_ENTRY_64, sizeof(reply)),
		.port.count = 1,
		.port.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};
	struct macho_memory_entry_request request;
	struct macho_memory_alias_request alias_request;
	struct macho_memory_entry_ext *ext;
	struct macho_memory_entry_ext parent = {};
	struct macho_memory_entry *entry;
	struct macho_endpoint *endpoint;
	struct macho_task_target target;
	struct file *file;
	u64 start, end, data_offset;
	u32 result, protection;
	bool copy, share, use_data_addr, named_create, purgable, purgable_kernel_only;
	bool has_parent = false, has_target = false, is_self = false;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.parent.count != 1 ||
	    request.parent.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.parent.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;
	copy = request.protection & MACH_MAP_MEM_VM_COPY;
	share = request.protection & MACH_MAP_MEM_VM_SHARE;
	use_data_addr = request.protection & MACH_MAP_MEM_USE_DATA_ADDR;
	named_create = request.protection & MACH_MAP_MEM_NAMED_CREATE;
	purgable = request.protection & MACH_MAP_MEM_PURGABLE;
	purgable_kernel_only = request.protection & MACH_MAP_MEM_PURGABLE_KERNEL_ONLY;
	has_parent = request.parent.descriptor.name != 0;
	if ((request.protection & ~(MACH_VM_PROT_ALL | MACH_VM_PROT_IS_MASK |
				    MACH_MAP_MEM_LEDGER_TAGGED |
				    MACH_MAP_MEM_PURGABLE_KERNEL_ONLY |
				    MACH_MAP_MEM_NAMED_CREATE |
				    MACH_MAP_MEM_PURGABLE |
				    MACH_MAP_MEM_VM_COPY | MACH_MAP_MEM_VM_SHARE |
				    MACH_MAP_MEM_USE_DATA_ADDR)) ||
	    !(request.protection & MACH_VM_PROT_ALL) ||
	    ((purgable || purgable_kernel_only) &&
	     (!named_create || (purgable_kernel_only && !purgable) ||
	      !(request.protection & PROT_WRITE))) ||
	    (named_create && (copy || share || use_data_addr)) ||
	    (copy && share) || (use_data_addr && !copy && !share && !has_parent) ||
	    !request.size)
		return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, KERN_INVALID_ARGUMENT);

	if (has_parent) {
		result = macho_memory_entry_lookup(ipc, request.parent.descriptor.name, &parent);
		if (result)
			return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, result);
		if (parent.is_copy) {
			fput(parent.base.backing);
			return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64,
					       KERN_INVALID_ARGUMENT);
		}
	}

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result) {
		if (has_parent)
			fput(parent.base.backing);
		return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, result);
	}
	has_target = true;

	ext = kzalloc(sizeof(*ext), GFP_KERNEL_ACCOUNT);
	if (!ext) {
		result = KERN_RESOURCE_SHORTAGE;
		goto out_err;
	}
	entry = &ext->base;

	/* Sub-entry derivation from a valid non-copy parent memory entry. */
	if (has_parent && !named_create && !copy && !share) {
		u64 parent_page_off = parent.base.offset & PAGE_MASK;
		u64 parent_data_off = parent.base.offset & ~PAGE_MASK;
		u64 req_off = request.offset;
		u64 raw_end, map_start, map_end, new_page_off;
		u32 req_prot = request.protection & MACH_VM_PROT_ALL;

		if (use_data_addr &&
		    check_add_overflow(req_off, parent_data_off, &req_off)) {
			result = KERN_INVALID_ARGUMENT;
			goto entry_ready;
		}
		if (check_add_overflow(req_off, request.size, &raw_end)) {
			result = KERN_INVALID_ARGUMENT;
			goto entry_ready;
		}
		map_start = req_off & PAGE_MASK;
		map_end = PAGE_ALIGN(raw_end);
		if (map_end <= map_start || map_end > parent.base.size ||
		    check_add_overflow(parent_page_off, map_start, &new_page_off)) {
			result = KERN_INVALID_ARGUMENT;
			goto entry_ready;
		}
		if (request.protection & MACH_VM_PROT_IS_MASK)
			req_prot &= parent.base.protection;
		if (!req_prot || (req_prot & parent.base.protection) != req_prot) {
			result = KERN_PROTECTION_FAILURE;
			goto entry_ready;
		}
		data_offset = use_data_addr ? (req_off - map_start) : 0;
		entry->backing = get_file(parent.base.backing);
		entry->offset = new_page_off;
		entry->size = map_end - map_start;
		request.protection = req_prot;
		ext->is_copy = false;
		ext->is_named_create = false;
		result = KERN_SUCCESS;
		goto entry_ready;
	}

	if (check_add_overflow(request.offset, request.size, &end) ||
	    end > target.mm->task_size) {
		result = KERN_INVALID_ADDRESS;
		goto entry_ready;
	}
	start = request.offset & PAGE_MASK;
	data_offset = use_data_addr ? request.offset - start : 0;
	end = PAGE_ALIGN(end);

	if (named_create) {
		size_t length = end - start;

		if (purgable)
			file = macho_memory_purgable_create(length, purgable_kernel_only);
		else
			file = shmem_file_setup("[darwin-memory-entry-named]", length,
						mk_vma_flags(VMA_NORESERVE_BIT));
		if (IS_ERR(file)) {
			result = macho_vm_errno(PTR_ERR(file));
		} else {
			entry->backing = file;
			entry->offset = 0;
			entry->size = length;
			ext->is_named_create = true;
			result = KERN_SUCCESS;
		}
		goto entry_ready;
	}
	if (copy) {
		protection = request.protection;
		result = macho_memory_entry_snapshot(target.mm, start, end, &protection, entry);
		if (!result) {
			request.protection = protection;
			ext->is_copy = true;
		}
		goto entry_ready;
	}
	result = is_self ? macho_fb_cursor_memory_entry(ipc, start, end, entry) :
			   KERN_INVALID_ADDRESS;
	if (!result && (request.protection & PROT_EXEC)) {
		fput(entry->backing);
		entry->backing = NULL;
		result = KERN_NOT_SUPPORTED;
	}
	if (result == KERN_INVALID_ADDRESS) {
		alias_request = (struct macho_memory_alias_request) {
			.size = end - start,
			.protection = request.protection & MACH_VM_PROT_ALL,
			.named = true,
			.mask_protection = request.protection & MACH_VM_PROT_IS_MASK,
			.single = !share,
		};
		file = macho_memory_alias_mm(target.mm, start, &alias_request);
		if (IS_ERR(file)) {
			switch (PTR_ERR(file)) {
			case -EFAULT:
				break;
			case -ENOMEM:
				result = KERN_RESOURCE_SHORTAGE;
				break;
			case -EOPNOTSUPP:
				result = KERN_NOT_SUPPORTED;
				break;
			default:
				result = macho_vm_errno(PTR_ERR(file));
				break;
			}
		} else {
			entry->backing = file;
			entry->offset = (u64)alias_request.pgoff << PAGE_SHIFT;
			entry->size = alias_request.size;
			request.protection = alias_request.protection;
			result = KERN_SUCCESS;
		}
	}
entry_ready:
	if (has_target)
		macho_vm_target_put(&target, is_self);
	if (has_parent)
		fput(parent.base.backing);
	if (result) {
		kfree(ext);
		return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, result);
	}

	entry->offset += data_offset;
	entry->protection = request.protection & MACH_VM_PROT_ALL;
	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		macho_memory_entry_put(entry);
		return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, KERN_RESOURCE_SHORTAGE);
	}
	file = anon_inode_getfile("[darwin-memory-entry]", &macho_memory_entry_ops,
				 entry, O_RDONLY);
	if (IS_ERR(file)) {
		macho_memory_entry_put(entry);
		macho_endpoint_put(endpoint);
		return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, KERN_RESOURCE_SHORTAGE);
	}
	endpoint->fileport = file;
	reply.port.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(reply.ndr));
	reply.size = entry->size - data_offset;
	result = macho_rpc_reply_with_endpoint(ipc, rpc, &reply, sizeof(reply),
					      MACHO_PORT_LOCAL, 0, endpoint, NULL);
	macho_endpoint_put(endpoint);
	return result;

out_err:
	if (has_target)
		macho_vm_target_put(&target, is_self);
	if (has_parent)
		fput(parent.base.backing);
	return macho_rpc_error(ipc, rpc, MIG_MAKE_MEMORY_ENTRY_64, result);
}

static bool macho_rpc_dest_is_memory_entry(struct macho_ipc *ipc, const struct macho_rpc *rpc)
{
	guard(mutex)(&ipc->lock);
	return rpc->destination && rpc->destination->kind == MACHO_PORT_LOCAL &&
	       rpc->destination->endpoint &&
	       macho_is_memory_entry(rpc->destination->endpoint->fileport);
}

static bool macho_rpc_dest_get_memory_entry(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					    struct macho_memory_entry_ext *out)
{
	struct file *file;

	guard(mutex)(&ipc->lock);
	if (!rpc->destination || rpc->destination->kind != MACHO_PORT_LOCAL ||
	    !rpc->destination->endpoint)
		return false;
	file = rpc->destination->endpoint->fileport;
	if (!macho_is_memory_entry(file))
		return false;
	*out = *(const struct macho_memory_entry_ext *)file->private_data;
	get_file(out->base.backing);
	return true;
}

int macho_memory_entry_purgable_control_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					    u32 size)
{
	struct {
		struct macho_msg_header header;
		u8 ndr[8];
		s32 control;
		s32 state;
	} __packed request;
	struct {
		struct macho_mig_result result;
		s32 state;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_MEMORY_ENTRY_PURGABLE_CONTROL,
						    sizeof(reply)),
	};
	struct macho_memory_entry_ext ext;
	s32 state;
	u32 result;

	static_assert(sizeof(request) == 40);
	static_assert(sizeof(reply) == 40);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	/*
	 * Per XNU osfmk/vm/vm_memory_entry.c:1474-1546, user-space memory entry
	 * purgable_control only allows SET_STATE (0) and GET_STATE (1);
	 * VM_PURGABLE_PURGE_ALL (2) and kernel-only controls return
	 * KERN_INVALID_ARGUMENT, as do copy entries or partial sub-entries.
	 */
	if (request.control != 0 && request.control != 1)
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_PURGABLE_CONTROL,
				       KERN_INVALID_ARGUMENT);
	if (!macho_rpc_dest_get_memory_entry(ipc, rpc, &ext))
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_PURGABLE_CONTROL,
				       KERN_INVALID_ARGUMENT);
	if (ext.is_copy || ext.base.offset != 0 || !ext.is_named_create) {
		fput(ext.base.backing);
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_PURGABLE_CONTROL,
				       KERN_INVALID_ARGUMENT);
	}
	state = request.state;
	result = macho_memory_purgable_control_file(ext.base.backing, request.control,
						    &state, false);
	fput(ext.base.backing);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_PURGABLE_CONTROL, result);

	reply.state = state;
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

int macho_memory_entry_get_page_counts_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc,
					   u32 size)
{
	struct {
		struct macho_mig_result result;
		u64 resident_cnt;
		u64 dirty_cnt;
		u64 swapped_cnt;
	} __packed reply = {
		.result.header = macho_reply_header(rpc, MIG_MEMORY_ENTRY_GET_PAGE_COUNTS,
						    sizeof(reply)),
	};
	struct macho_memory_entry_ext ext;
	u64 resident = 0, dirty = 0, swapped = 0;
	int err;

	static_assert(sizeof(reply) == 60);
	if (size != sizeof(struct macho_msg_header))
		return MACH_SEND_INVALID_HEADER;
	if (!macho_rpc_dest_get_memory_entry(ipc, rpc, &ext))
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_GET_PAGE_COUNTS,
				       KERN_INVALID_ARGUMENT);
	if (ext.is_copy) {
		fput(ext.base.backing);
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_GET_PAGE_COUNTS,
				       KERN_INVALID_ARGUMENT);
	}
	err = macho_memory_backing_page_counts(ext.base.backing, ext.base.offset,
					       ext.base.size, &resident, &dirty, &swapped);
	fput(ext.base.backing);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_GET_PAGE_COUNTS,
				       KERN_INVALID_ARGUMENT);

	reply.resident_cnt = resident;
	reply.dirty_cnt = dirty;
	reply.swapped_cnt = swapped;
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

int macho_memory_entry_ownership_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct {
		struct macho_port_reply owner;
		u8 ndr[8];
		s32 ledger_tag;
		s32 ledger_flags;
	} __packed request;
	u32 result = KERN_SUCCESS;

	static_assert(sizeof(request) == 56);
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.owner.count != 1 ||
	    request.owner.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.owner.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;
	if (!macho_rpc_dest_is_memory_entry(ipc, rpc) ||
	    request.ledger_tag < -1 || request.ledger_tag > 5 ||
	    (request.ledger_flags & ~0x5))
		return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_OWNERSHIP, KERN_INVALID_ARGUMENT);
	if (request.owner.descriptor.name == MACH_TASK_SELF_NAME) {
		if (!READ_ONCE(ipc->task_refs))
			result = KERN_INVALID_ARGUMENT;
	} else if (request.owner.descriptor.name) {
		scoped_guard(mutex, &ipc->lock) {
			struct macho_ipc_port *p = macho_port_find(ipc,
								   request.owner.descriptor.name);

			if (!p || !p->refs || p->send_once ||
			    (p->kind != MACHO_PORT_TASK &&
			     p->kind != MACHO_PORT_TASK_IDENTITY_TOKEN))
				result = KERN_INVALID_ARGUMENT;
		}
	}
	/* Compat stub: per-entry VM ledger ownership transfer is accepted as a no-op. */
	return macho_rpc_error(ipc, rpc, MIG_MEMORY_ENTRY_OWNERSHIP, result);
}


struct macho_vm_copy_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 source, size, destination;
} __packed;

static_assert(sizeof(struct macho_vm_copy_request) == 56);

static bool macho_vm_copy_permitted(struct vm_area_struct *vma,
				    vm_flags_t permission, bool foreign)
{
	bool write = permission == VM_WRITE;

	return (vma->vm_flags & permission) &&
	       !(write && (vma->vm_flags & VM_SHADOW_STACK)) &&
	       arch_vma_access_permitted(vma, write, false, foreign);
}

static u32 macho_vm_copy_check_range(struct mm_struct *mm, unsigned long address,
				     unsigned long end, vm_flags_t permission,
				     bool *file_backed)
{
	while (address < end) {
		struct vm_area_struct *vma = vma_lookup(mm, address);

		if (!vma)
			return KERN_INVALID_ADDRESS;
		if (!macho_vm_copy_permitted(vma, permission, mm != current->mm))
			return KERN_PROTECTION_FAILURE;
		if (file_backed && vma->vm_file)
			*file_backed = true;
		address = vma->vm_end;
	}
	return KERN_SUCCESS;
}

static bool macho_vm_has_mapping_access(struct vm_area_struct *vma)
{
	/* These VMA types cannot be acquired with GUP. */
	return (vma->vm_flags & (VM_IO | VM_PFNMAP)) && vma->vm_ops && vma->vm_ops->access;
}

static u32 macho_vm_copy_error(long error)
{
	return error == -ENOMEM ? KERN_RESOURCE_SHORTAGE : KERN_INVALID_ADDRESS;
}

static u32 macho_vm_access_mapping(struct vm_area_struct *vma, unsigned long address,
				   void *buffer, int length, bool write)
{
	while (length) {
		int bytes = vma->vm_ops->access(vma, address, buffer, length,
					       write ? FOLL_WRITE : 0);

		if (bytes <= 0 || bytes > length)
			return macho_vm_copy_error(bytes);
		address += bytes;
		buffer += bytes;
		length -= bytes;
	}
	return KERN_SUCCESS;
}

static void macho_vm_copy_page(struct vm_area_struct *vma, struct page *page,
			       unsigned long address, void *buffer, size_t bytes, bool write)
{
	void *mapped = kmap_local_page(page);
	unsigned long offset = offset_in_page(address);

	if (write) {
		copy_to_user_page(vma, page, address, mapped + offset, buffer, bytes);
		set_page_dirty_lock(page);
	} else {
		copy_from_user_page(vma, page, address, buffer, mapped + offset, bytes);
	}
	kunmap_local(mapped);
}

/* Acquire every ordinary page before writing any of the range. */
static u32 macho_vm_prepare_pages(struct mm_struct *mm, unsigned long start,
				 unsigned long end, struct page **pages, bool write)
{
	unsigned int gup_flags = write ? FOLL_WRITE : 0;

	while (start < end) {
		struct vm_area_struct *vma = vma_lookup(mm, start);
		unsigned long next = min(end, vma->vm_end);
		unsigned long count = (next - start) >> PAGE_SHIFT;

		if (macho_vm_has_mapping_access(vma)) {
			if (!arch_vma_access_permitted(vma, write, false, true))
				return KERN_PROTECTION_FAILURE;
		} else {
			/* GUP must hold our mmap lock across validation and transfer. */
			long pinned = get_user_pages_remote(mm, start, count, gup_flags,
							    pages, NULL);

			if (pinned != count)
				return macho_vm_copy_error(pinned);
		}
		pages += count;
		start = next;
	}
	return KERN_SUCCESS;
}

static u32 macho_vm_transfer(struct mm_struct *mm, unsigned long address,
			     void *buffer, size_t size, bool write)
{
	unsigned long end;
	struct page **pages __free(kvfree) = NULL;
	unsigned long batch_pages;
	u32 result;

	if (!size)
		return KERN_SUCCESS;
	if (check_add_overflow(address, size, &end) || end > TASK_SIZE)
		return KERN_INVALID_ADDRESS;
	batch_pages = min_t(unsigned long,
			    (PAGE_ALIGN(end) - (address & PAGE_MASK)) >> PAGE_SHIFT,
			    1024UL);
	pages = kvcalloc(batch_pages, sizeof(*pages), GFP_KERNEL_ACCOUNT);
	if (!pages)
		return KERN_RESOURCE_SHORTAGE;
	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	result = macho_vm_copy_check_range(mm, address, end, write ? VM_WRITE : VM_READ,
					   NULL);
	if (result)
		goto unlock;
	while (address < end) {
		unsigned long chunk_start = address & PAGE_MASK;
		unsigned long chunk_pages = min_t(unsigned long,
						  (PAGE_ALIGN(end) - chunk_start) >> PAGE_SHIFT,
						  batch_pages);
		unsigned long chunk_end = min(end, chunk_start + (chunk_pages << PAGE_SHIFT));

		memset(pages, 0, chunk_pages * sizeof(*pages));
		result = macho_vm_prepare_pages(mm, chunk_start,
						chunk_start + (chunk_pages << PAGE_SHIFT),
						pages, write);
		if (!result) {
			for (unsigned long i = 0; i < chunk_pages && address < chunk_end; i++) {
				struct vm_area_struct *vma = vma_lookup(mm, address);
				unsigned long offset = offset_in_page(address);
				size_t bytes = min_t(size_t, chunk_end - address,
						     PAGE_SIZE - offset);

				if (pages[i]) {
					macho_vm_copy_page(vma, pages[i], address, buffer,
							   bytes, write);
				} else {
					result = macho_vm_access_mapping(vma, address, buffer,
									 bytes, write);
					if (result)
						break;
				}
				buffer += bytes;
				address += bytes;
			}
		}
		for (unsigned long i = 0; i < chunk_pages; i++) {
			if (pages[i])
				put_page(pages[i]);
		}
		if (result)
			break;
		if (address < end && fatal_signal_pending(current)) {
			result = KERN_ABORTED;
			break;
		}
	}
unlock:
	mmap_read_unlock(mm);
	return result;
}

struct macho_vm_read_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
} __packed;

struct macho_vm_read_reply {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_ool_data_descriptor data;
	u8 ndr[8];
	u32 count;
};

static_assert(sizeof(struct macho_vm_read_request) == 48);
static_assert(sizeof(struct macho_vm_read_reply) == 56);

int macho_vm_read_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_read_request request;
	struct macho_vm_read_reply reply = {
		.header = macho_reply_header(rpc, MIG_VM_READ, sizeof(reply)),
		.descriptors = 1,
		.data = {
			.copy = MACH_MSG_VIRTUAL_COPY,
			.type = MACH_MSG_OOL_DESCRIPTOR,
		},
	};
	struct macho_task_target target;
	void *snapshot __free(kvfree) = NULL;
	struct macho_msg *msg;
	bool is_self;
	int result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	/* Per XNU osfmk/vm/vm_user.c:376, size must fit mach_msg_type_number_t. */
	if (request.size > U32_MAX)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ, KERN_INVALID_ARGUMENT);
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ, result);
	if (request.size) {
		if (request.size > (totalram_pages() << (PAGE_SHIFT - 1))) {
			result = KERN_RESOURCE_SHORTAGE;
			goto put_target;
		}
		snapshot = kvmalloc(request.size, GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
		result = KERN_RESOURCE_SHORTAGE;
		if (!snapshot)
			goto put_target;
		result = macho_vm_transfer(target.mm, request.address, snapshot, request.size, false);
	}
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ, result);

	msg = macho_msg_alloc(sizeof(reply));
	if (!msg)
		return MACH_SEND_NO_BUFFER;
	reply.header.bits |= MACH_MSGH_BITS_COMPLEX;
	reply.data.size = reply.count = request.size;
	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	memcpy(msg->data, &reply, sizeof(reply));
	msg->ool_data_count = reply.descriptors;
	msg->ool_data = no_free_ptr(snapshot);
	return macho_rpc_publish(rpc, msg);
}

struct macho_vm_write_request {
	struct macho_msg_header header;
	u32 descriptors;
	struct macho_ool_data_descriptor data;
	u8 ndr[8];
	u64 address;
	u32 count;
} __packed;

static_assert(sizeof(struct macho_vm_write_request) == 64);

int macho_vm_write_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_write_request request;
	struct macho_task_target target;
	void *snapshot __free(kvfree) = NULL;
	bool is_self;
	u64 end;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.descriptors != 1 || request.data.type != MACH_MSG_OOL_DESCRIPTOR ||
	    request.data.copy > MACH_MSG_VIRTUAL_COPY || request.data.deallocate > 1 ||
	    request.data.size != request.count)
		return MACH_SEND_INVALID_DATA;
	if (request.count > MACH_OOL_DATA_LIMIT)
		return MACH_SEND_TOO_LARGE;
	/* Snapshot the sender's OOL bytes before borrowing any target address space. */
	if (request.count) {
		if (check_add_overflow(request.data.address, (u64)request.count, &end) ||
		    end > TASK_SIZE)
			return MACH_SEND_INVALID_MEMORY;
		snapshot = kvmalloc(request.count, GFP_KERNEL_ACCOUNT);
		if (!snapshot)
			return MACH_SEND_NO_BUFFER;
		if (copy_from_user(snapshot, u64_to_user_ptr(request.data.address), request.count))
			return MACH_SEND_INVALID_MEMORY;
		if (request.data.deallocate &&
		    vm_munmap(request.data.address & PAGE_MASK,
			      PAGE_ALIGN(end) - (request.data.address & PAGE_MASK)))
			return MACH_SEND_INVALID_MEMORY;
	}
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_WRITE, result);
	result = macho_vm_transfer(target.mm, request.address, snapshot, request.count, true);
	macho_vm_target_put(&target, is_self);
	return macho_rpc_error(ipc, rpc, MIG_VM_WRITE, result);
}

struct macho_vm_region_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address;
	union {
		u32 depth;
		u32 flavor;
	};
	u32 count;
} __packed;

#define MACH_VM_REGION_BASIC_INFO_64		9
#define MACH_VM_REGION_BASIC_INFO		10
#define MACH_VM_REGION_EXTENDED_INFO_LEGACY	11
#define MACH_VM_REGION_TOP_INFO			12
#define MACH_VM_REGION_EXTENDED_INFO		13

#define MACH_SM_COW		1
#define MACH_SM_PRIVATE		2
#define MACH_SM_EMPTY		3
#define MACH_SM_SHARED		4

/* Both BASIC flavors of mach_vm_region return the 64-bit info layout. */
struct macho_vm_region_basic_info {
	u32 protection, maximum, inheritance, shared, reserved;
	u64 offset;
	u32 behavior;
	u16 wired, padding;
} __packed;

struct macho_vm_region_extended_info {
	u32 protection, user_tag;
	u32 pages_resident, pages_shared_now_private;
	u32 pages_swapped_out, pages_dirtied, ref_count;
	u16 shadow_depth;
	u8 external_pager, share_mode;
	u32 pages_reusable;
} __packed;

struct macho_vm_region_top_info {
	u32 obj_id, ref_count;
	u32 private_pages_resident, shared_pages_resident;
	u8 share_mode, pad[3];
} __packed;

struct macho_vm_region_basic_reply {
	struct macho_port_reply object;
	u8 ndr[8];
	u64 address, size;
	u32 count;
	union {
		struct macho_vm_region_basic_info basic;
		struct macho_vm_region_extended_info extended;
		struct macho_vm_region_top_info top;
	} info;
} __packed;

static_assert(sizeof(struct macho_vm_region_basic_info) == 36);
static_assert(sizeof(struct macho_vm_region_extended_info) == 36);
static_assert(offsetof(struct macho_vm_region_extended_info, pages_reusable) == 32);
static_assert(sizeof(struct macho_vm_region_top_info) == 20);
static_assert(offsetof(struct macho_vm_region_basic_reply, info) == 68);
static_assert(sizeof(struct macho_vm_region_basic_reply) == 104);

static u32 macho_vm_region_inheritance(struct vm_area_struct *vma)
{
	if (vma->vm_flags & VM_DONTCOPY)
		return MACH_VM_INHERIT_NONE;
	if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE))
		return MACH_VM_INHERIT_SHARE;
	return MACH_VM_INHERIT_COPY;
}

static u32 macho_vm_region_behavior(struct vm_area_struct *vma)
{
	return vma->vm_flags & VM_RAND_READ ? 1 :
		vma->vm_flags & VM_SEQ_READ ? 2 : 0;
}

static u8 macho_vm_region_share_mode(struct vm_area_struct *vma)
{
	if (vma->vm_flags & VM_SHARED)
		return MACH_SM_SHARED;
	if (vma_is_cow_mapping(vma))
		return MACH_SM_COW;
	return MACH_SM_PRIVATE;
}

int macho_vm_region_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_region_basic_reply reply = {
		.object.count = 1,
		.object.descriptor.disposition = MACH_MSG_TYPE_PORT_SEND,
	};
	struct macho_vm_region_request request;
	struct macho_task_target target;
	struct vm_area_struct *vma;
	u32 required_count, reply_size;
	bool is_self;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;

	switch (request.flavor) {
	case MACH_VM_REGION_BASIC_INFO:
	case MACH_VM_REGION_BASIC_INFO_64:
		required_count = sizeof(reply.info.basic) / sizeof(u32);
		break;
	case MACH_VM_REGION_EXTENDED_INFO:
		required_count = sizeof(reply.info.extended) / sizeof(u32);
		break;
	case MACH_VM_REGION_EXTENDED_INFO_LEGACY:
		required_count = offsetof(struct macho_vm_region_extended_info,
					  pages_reusable) / sizeof(u32);
		break;
	case MACH_VM_REGION_TOP_INFO:
		required_count = sizeof(reply.info.top) / sizeof(u32);
		break;
	default:
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION, KERN_INVALID_ARGUMENT);
	}
	if (request.count < required_count)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION, KERN_INVALID_ARGUMENT);
	reply.count = required_count;

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION, result);
	result = KERN_ABORTED;
	if (mmap_read_lock_killable(target.mm))
		goto put_target;
	vma = request.address < target.mm->task_size ?
		find_vma(target.mm, request.address) : NULL;
	result = KERN_INVALID_ADDRESS;
	if (!vma)
		goto unlock;

	reply.address = vma->vm_start;
	reply.size = vma->vm_end - vma->vm_start;
	if (request.flavor == MACH_VM_REGION_BASIC_INFO ||
	    request.flavor == MACH_VM_REGION_BASIC_INFO_64) {
		reply.info.basic.protection = vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC);
		reply.info.basic.maximum = (vma->vm_flags >> 4) & (VM_READ | VM_WRITE | VM_EXEC);
		reply.info.basic.inheritance = macho_vm_region_inheritance(vma);
		reply.info.basic.shared = !!(vma->vm_flags & (VM_SHARED | VM_MAYSHARE));
		reply.info.basic.offset = vma->vm_file ? (u64)vma->vm_pgoff << PAGE_SHIFT : 0;
		reply.info.basic.behavior = macho_vm_region_behavior(vma);
		reply.info.basic.wired = !!(vma->vm_flags & VM_LOCKED);
	} else {
		u32 resident = 0, shared_now_priv = 0, swapped = 0;
		u32 dirtied = 0, reusable = 0, priv_res = 0, shared_res = 0;
		u32 ref_count = vma->vm_file ? (u32)file_count(vma->vm_file) : 1U;
		u8 share_mode = macho_vm_region_share_mode(vma);

		macho_vm_vma_page_stats(vma, &resident, &shared_now_priv, &swapped,
					&dirtied, &reusable, &priv_res, &shared_res);
		if (request.flavor == MACH_VM_REGION_TOP_INFO) {
			unsigned long obj_src = vma->vm_file ?
				(unsigned long)file_inode(vma->vm_file) :
				(unsigned long)vma;

			reply.info.top.obj_id = (u32)(obj_src ^ (obj_src >> 32)) ?: 1U;
			reply.info.top.ref_count = ref_count ?: 1U;
			reply.info.top.private_pages_resident = priv_res;
			reply.info.top.shared_pages_resident = shared_res;
			reply.info.top.share_mode = (resident || swapped || vma->vm_file) ?
				share_mode : MACH_SM_EMPTY;
		} else {
			reply.info.extended.protection =
				vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC);
			reply.info.extended.user_tag = 0;
			reply.info.extended.pages_resident = resident;
			reply.info.extended.pages_shared_now_private = shared_now_priv;
			reply.info.extended.pages_swapped_out = swapped;
			reply.info.extended.pages_dirtied = dirtied;
			reply.info.extended.ref_count = ref_count ?: 1U;
			reply.info.extended.shadow_depth =
				(share_mode == MACH_SM_COW && shared_now_priv) ? 1 : 0;
			reply.info.extended.external_pager =
				vma->vm_file && !macho_memory_anon_view(vma) &&
				!shmem_mapping(vma->vm_file->f_mapping);
			reply.info.extended.share_mode = share_mode;
			if (request.flavor == MACH_VM_REGION_EXTENDED_INFO)
				reply.info.extended.pages_reusable = reusable;
		}
	}
	result = KERN_SUCCESS;
unlock:
	mmap_read_unlock(target.mm);
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION, result);

	reply_size = offsetof(struct macho_vm_region_basic_reply, info) +
		     reply.count * sizeof(u32);
	reply.object.header = macho_reply_header(rpc, MIG_VM_REGION, reply_size);
	reply.object.header.bits |= MACH_MSGH_BITS_COMPLEX;
	memcpy(reply.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, reply_size, MACHO_PORT_LOCAL, 0);
}

/* Apple vm_region_submap_info_64, packed to the MIG four-byte ABI. */
struct macho_vm_region_info {
	u32 protection, maximum, inheritance;
	u64 offset;
	u32 tag, resident, private, swapped, dirtied, references;
	u16 shadow_depth;
	u8 external_pager, share_mode;
	u32 is_submap, behavior, object_id;
	u16 wired, flags;
	u32 reusable;
	u64 object_id_full;
} __packed;

struct macho_vm_region_reply {
	struct macho_mig_result result;
	u64 address, size;
	u32 depth, count;
	struct macho_vm_region_info info;
} __packed;

struct macho_vm_region_short_info {
	u32 protection, maximum, inheritance;
	u64 offset;
	u32 tag, references;
	u16 shadow_depth;
	u8 external_pager, share_mode;
	u32 is_submap, behavior, object_id;
	u16 wired, flags;
} __packed;

static_assert(sizeof(struct macho_vm_region_request) == 48);
static_assert(sizeof(struct macho_vm_region_info) == 76);
static_assert(sizeof(struct macho_vm_region_short_info) == 48);
static_assert(offsetof(struct macho_vm_region_reply, info) == 60);

int macho_vm_region_recurse_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_region_request request;
	struct macho_vm_region_reply reply = {};
	struct macho_task_target target;
	struct vm_area_struct *vma;
	u32 result, reply_size;
	bool is_self;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.count < 12)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION_RECURSE, KERN_INVALID_ARGUMENT);
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION_RECURSE, result);
	result = KERN_ABORTED;
	if (mmap_read_lock_killable(target.mm))
		goto put_target;
	vma = request.address < TASK_SIZE ? find_vma(target.mm, request.address) : NULL;
	result = KERN_INVALID_ADDRESS;
	if (!vma)
		goto unlock;
	reply.address = vma->vm_start;
	reply.size = vma->vm_end - vma->vm_start;
	/* Linux exposes a flat address space, so the returned leaf depth is zero. */
	reply.count = request.count >= 19 ? 19 : request.count >= 17 ? 17 :
		request.count >= 16 ? 16 : 12;
	reply.info.protection = vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC);
	reply.info.maximum = (vma->vm_flags >> 4) & (VM_READ | VM_WRITE | VM_EXEC);
	reply.info.inheritance = macho_vm_region_inheritance(vma);
	reply.info.offset = vma->vm_file ? (u64)vma->vm_pgoff << PAGE_SHIFT : 0;
	reply.info.external_pager = vma->vm_file && !macho_memory_is_cow_vma(vma);
	reply.info.share_mode = vma->vm_flags & VM_SHARED ? 4 /* SM_SHARED */ :
		vma_is_cow_mapping(vma) ? 1 /* SM_COW */ : 2 /* SM_PRIVATE */;
	reply.info.behavior = macho_vm_region_behavior(vma);
	reply.info.wired = !!(vma->vm_flags & VM_LOCKED);
	/* TODO: Mach object identity, user tags and per-object page accounting. */
	result = KERN_SUCCESS;
unlock:
	mmap_read_unlock(target.mm);
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REGION_RECURSE, result);
	if (reply.count == 12) {
		struct macho_vm_region_short_info short_info = {
			.protection = reply.info.protection,
			.maximum = reply.info.maximum,
			.inheritance = reply.info.inheritance,
			.offset = reply.info.offset,
			.external_pager = reply.info.external_pager,
			.share_mode = reply.info.share_mode,
			.behavior = reply.info.behavior,
			.wired = reply.info.wired,
		};

		memcpy(&reply.info, &short_info, sizeof(short_info));
	}
	reply_size = offsetof(struct macho_vm_region_reply, info) + reply.count * sizeof(u32);
	reply.result.header = macho_reply_header(rpc, MIG_VM_REGION_RECURSE, reply_size);
	memcpy(reply.result.ndr, macho_ndr, sizeof(macho_ndr));
	return macho_rpc_reply(ipc, rpc, &reply, reply_size, MACHO_PORT_LOCAL, 0);
}

/*
 * Copy one non-zero page directly into a writable private anonymous VMA under
 * mmap_read_lock(mm): overwrites exclusive present pages in-place (preserving
 * live Mach shared-alias pins) and populates unfaulted pte_none slots with an
 * unzeroed folio via map_anon_folio_pte_nopf(), avoiding #PF and clear_highpage.
 */
static int macho_vm_install_anon_copy(struct mm_struct *mm,
				      struct vm_area_struct *dvma,
				      unsigned long dst_addr,
				      struct page *src_page)
{
	struct folio *folio;
	spinlock_t *ptl;
	pte_t *ptep, pte;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pmd_t pmdval;

	if (!vma_is_anonymous(dvma) || (dvma->vm_flags & VM_SHARED) ||
	    !(dvma->vm_flags & VM_WRITE) || userfaultfd_armed(dvma))
		return -EAGAIN;
	if (unlikely(!READ_ONCE(dvma->anon_vma)) && anon_vma_prepare(dvma))
		return -ENOMEM;

	pgd = pgd_offset(mm, dst_addr);
	p4d = p4d_alloc(mm, pgd, dst_addr);
	if (!p4d)
		return -ENOMEM;
	pud = pud_alloc(mm, p4d, dst_addr);
	if (!pud)
		return -ENOMEM;
	if (unlikely(pud_leaf(*pud) || pud_bad(*pud)))
		return -EAGAIN;
	pmd = pmd_alloc(mm, pud, dst_addr);
	if (!pmd)
		return -ENOMEM;
	pmdval = pmdp_get_lockless(pmd);
	if (unlikely(!pmd_none(pmdval) && !pmd_present(pmdval)))
		return -EAGAIN;
	if (pmd_leaf(pmdval)) {
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
		ptl = pmd_lock(mm, pmd);
		pmdval = *pmd;
		if (pmd_present(pmdval) && pmd_trans_huge(pmdval) &&
		    !pmd_protnone(pmdval) && pmd_write(pmdval) &&
		    !is_huge_zero_pmd(pmdval)) {
			struct page *page = vm_normal_page_pmd(dvma, dst_addr, pmdval);

			if (page && PageAnon(page) && PageAnonExclusive(page)) {
				struct page *subpage = page +
					((dst_addr & ~HPAGE_PMD_MASK) >> PAGE_SHIFT);
				pmd_t entry = pmd_mkdirty(pmd_mkyoung(pmdval));

				copy_highpage(subpage, src_page);
				if (pmdp_set_access_flags(dvma,
						dst_addr & HPAGE_PMD_MASK,
						pmd, entry, 1))
					update_mmu_cache_pmd(dvma, dst_addr, pmd);
				spin_unlock(ptl);
				return 0;
			}
		}
		spin_unlock(ptl);
#endif
		return -EAGAIN;
	}
	/* pmd_bad() only classifies non-leaf page tables, not empty slots. */
	if (!pmd_none(pmdval) &&
	    (unlikely(pmd_bad(pmdval)) || pmd_is_macho_shared_borrow(mm, pmdval)))
		return -EAGAIN;
	if (pte_alloc(mm, pmd))
		return -ENOMEM;

	ptep = pte_offset_map_lock(mm, pmd, dst_addr, &ptl);
	if (!ptep)
		return -EAGAIN;
	pte = ptep_get(ptep);
	if (pte_present(pte) && pte_write(pte)) {
		struct page *dst_page = vm_normal_page(dvma, dst_addr, pte);

		if (dst_page && PageAnonExclusive(dst_page)) {
			copy_highpage(dst_page, src_page);
			set_pte_at(mm, dst_addr, ptep, pte_mkdirty(pte_mkyoung(pte)));
			pte_unmap_unlock(ptep, ptl);
			return 0;
		}
	}
	if (!pte_none(pte)) {
		pte_unmap_unlock(ptep, ptl);
		return -EAGAIN;
	}
	pte_unmap_unlock(ptep, ptl);

	folio = vma_alloc_folio(GFP_HIGHUSER_MOVABLE, 0, dvma, dst_addr);
	if (!folio)
		return -ENOMEM;
	if (mem_cgroup_charge(folio, mm, GFP_KERNEL)) {
		folio_put(folio);
		return -ENOMEM;
	}
	folio_throttle_swaprate(folio, GFP_KERNEL);
	copy_highpage(&folio->page, src_page);
	__folio_mark_uptodate(folio);

	ptep = pte_offset_map_lock(mm, pmd, dst_addr, &ptl);
	if (!ptep) {
		folio_put(folio);
		return -EAGAIN;
	}
	if (unlikely(!pte_none(ptep_get(ptep)) || userfaultfd_missing(dvma))) {
		pte_unmap_unlock(ptep, ptl);
		folio_put(folio);
		return -EAGAIN;
	}
	map_anon_folio_pte_nopf(folio, ptep, dvma, dst_addr, false);
	inc_mm_counter(mm, MM_ANONPAGES);
	pte_unmap_unlock(ptep, ptl);
	return 0;
}

static u32 macho_vm_copy_self_sparse(struct mm_struct *mm, unsigned long source,
				     unsigned long destination, unsigned long size)
{
	void *page_buf __free(kfree) = NULL;
	bool locked = false;
	unsigned int batch = 0;

	for (unsigned long off = 0; off < size; ) {
		struct vm_area_struct *svma, *dvma;
		struct page *src_page = NULL;
		unsigned long span, src_zero;

		if (fatal_signal_pending(current)) {
			if (locked)
				mmap_read_unlock(mm);
			return KERN_ABORTED;
		}
		if (locked && batch >= 64) {
			mmap_read_unlock(mm);
			locked = false;
			batch = 0;
			cond_resched();
		}
		if (!locked) {
			if (mmap_read_lock_killable(mm))
				return KERN_ABORTED;
			locked = true;
			batch = 0;
		}
		batch++;
		svma = vma_lookup(mm, source + off);
		dvma = vma_lookup(mm, destination + off);
		if (!svma || !macho_vm_copy_permitted(svma, VM_READ, false) ||
		    !dvma || !macho_vm_copy_permitted(dvma, VM_WRITE, false)) {
			u32 err = (!svma || !dvma) ? KERN_INVALID_ADDRESS :
						     KERN_PROTECTION_FAILURE;

			mmap_read_unlock(mm);
			return err;
		}
		span = min3(size - off,
			    svma->vm_end - (source + off),
			    dvma->vm_end - (destination + off));
		src_zero = macho_vm_anon_zero_span(mm, svma, source + off,
						   source + off + span,
						   &src_page, NULL);
		if (src_page) {
			const void *kaddr = kmap_local_page(src_page);
			bool all_zero = !memchr_inv(kaddr, 0, PAGE_SIZE);

			kunmap_local(kaddr);
			if (all_zero) {
				put_page(src_page);
				src_page = NULL;
				src_zero = PAGE_SIZE;
			}
		}
		/* Nonzero pages need no preliminary walk of the destination holes. */
		if (src_zero) {
			unsigned long addr = destination + off;
			unsigned long chunk = min_t(unsigned long, src_zero, SZ_64K);

			if (vma_is_anonymous(dvma) && !userfaultfd_armed(dvma)) {
				unsigned long skip;

				chunk = PAGE_SIZE;
				skip = macho_vm_anon_zero_span(mm, dvma, addr,
							       addr + src_zero, NULL, &chunk);
				if (skip) {
					off += skip;
					continue;
				}
			}
			mmap_read_unlock(mm);
			locked = false;
			if (clear_user((void __user *)addr, chunk))
				return KERN_INVALID_ADDRESS;
			off += chunk;
			cond_resched();
			continue;
		}
		if (src_page) {
			const void *kaddr;
			int inst = macho_vm_install_anon_copy(mm, dvma,
							      destination + off,
							      src_page);

			if (!inst) {
				put_page(src_page);
				off += PAGE_SIZE;
				continue;
			}
			if (inst == -ENOMEM) {
				put_page(src_page);
				mmap_read_unlock(mm);
				return KERN_RESOURCE_SHORTAGE;
			}
			if (!page_buf) {
				page_buf = kmalloc(PAGE_SIZE, GFP_KERNEL_ACCOUNT);
				if (!page_buf) {
					put_page(src_page);
					mmap_read_unlock(mm);
					return KERN_RESOURCE_SHORTAGE;
				}
			}
			kaddr = kmap_local_page(src_page);
			memcpy(page_buf, kaddr, PAGE_SIZE);
			kunmap_local(kaddr);
			put_page(src_page);
			mmap_read_unlock(mm);
			locked = false;
			if (copy_to_user((void __user *)(destination + off),
					 page_buf, PAGE_SIZE))
				return KERN_INVALID_ADDRESS;
			off += PAGE_SIZE;
			cond_resched();
			continue;
		}
		if (!page_buf) {
			page_buf = kmalloc(PAGE_SIZE, GFP_KERNEL_ACCOUNT);
			if (!page_buf) {
				mmap_read_unlock(mm);
				return KERN_RESOURCE_SHORTAGE;
			}
		}
		mmap_read_unlock(mm);
		locked = false;
		if (copy_from_user(page_buf, (const void __user *)(source + off), PAGE_SIZE))
			return KERN_INVALID_ADDRESS;
		/* Faulting the source dropped mmap_lock. Check the current mapping. */
		if (!memchr_inv(page_buf, 0, PAGE_SIZE)) {
			unsigned long addr = destination + off;

			if (mmap_read_lock_killable(mm))
				return KERN_ABORTED;
			dvma = vma_lookup(mm, addr);
			if (dvma && macho_vm_copy_permitted(dvma, VM_WRITE, false) &&
			    vma_is_anonymous(dvma) && !userfaultfd_armed(dvma) &&
			    macho_vm_anon_zero_span(mm, dvma, addr, addr + PAGE_SIZE,
						    NULL, NULL)) {
				locked = true;
				batch = 1;
				off += PAGE_SIZE;
				continue;
			}
			mmap_read_unlock(mm);
		}
		if (copy_to_user((void __user *)(destination + off), page_buf, PAGE_SIZE))
			return KERN_INVALID_ADDRESS;
		off += PAGE_SIZE;
		cond_resched();
	}
	if (locked)
		mmap_read_unlock(mm);
	return KERN_SUCCESS;
}

static u32 macho_vm_copy_self(const struct macho_vm_copy_request *request)
{
	struct mm_struct *mm = current->mm;
	unsigned long source = request->source, destination = request->destination;
	unsigned long source_end, destination_end;
	unsigned long size = request->size;
	bool source_file = false, dest_file = false;
	void *heap_buf __free(kvfree) = NULL;
	u8 stack_buf[512];
	void *buf = stack_buf;
	size_t buf_size = sizeof(stack_buf);
	bool backward;
	u32 result;

	if (!size)
		return KERN_SUCCESS;
	if (check_add_overflow(source, size, &source_end) || source_end > TASK_SIZE ||
	    check_add_overflow(destination, size, &destination_end) || destination_end > TASK_SIZE)
		return KERN_INVALID_ADDRESS;

	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	result = macho_vm_copy_check_range(mm, source, source_end, VM_READ, &source_file);
	if (!result)
		result = macho_vm_copy_check_range(mm, destination, destination_end, VM_WRITE,
						   &dest_file);
	mmap_read_unlock(mm);
	if (result)
		return result;

	if ((source >= destination_end || destination >= source_end) &&
	    PAGE_ALIGNED(source | destination) && size >= PAGE_SIZE) {
		unsigned long aligned = size & PAGE_MASK;

		result = macho_vm_copy_self_sparse(mm, source, destination, aligned);
		if (result || aligned == size)
			return result;
		source += aligned;
		destination += aligned;
		size -= aligned;
	}

	if (size > sizeof(stack_buf)) {
		buf_size = min_t(unsigned long, size, SZ_64K);
		heap_buf = kvmalloc(buf_size, GFP_KERNEL_ACCOUNT | __GFP_NORETRY | __GFP_NOWARN);
		if (!heap_buf)
			return KERN_RESOURCE_SHORTAGE;
		buf = heap_buf;
	}
	if ((source_file && size > buf_size &&
	     fault_in_readable((const char __user *)source, size)) ||
	    (dest_file && fault_in_safe_writeable((const char __user *)destination, size)))
		return KERN_INVALID_ADDRESS;

	backward = destination > source && destination < source_end;
	for (unsigned long rem = size, off = 0; rem; ) {
		size_t chunk = min_t(unsigned long, rem, buf_size);
		unsigned long pos = backward ? rem - chunk : off;

		if (copy_from_user(buf, (const void __user *)(source + pos), chunk) ||
		    copy_to_user((void __user *)(destination + pos), buf, chunk))
			return KERN_INVALID_ADDRESS;
		rem -= chunk;
		off += chunk;
		if (rem) {
			if (fatal_signal_pending(current))
				return KERN_ABORTED;
			cond_resched();
		}
	}
	return KERN_SUCCESS;
}

int macho_vm_copy_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_copy_request request;
	u32 result;

	if (rpc->source != MACH_TASK_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_copy_self(&request);
	return macho_rpc_error(ipc, rpc, MIG_VM_COPY, result);
}

/* Called with mmap_lock held across both address selection and installation. */
static unsigned long macho_vm_aligned_address(struct mm_struct *mm,
					      unsigned long hint,
					      unsigned long size, unsigned long mask)
{
	struct vm_unmapped_area_info info = {
		.flags = VM_UNMAPPED_AREA_TOPDOWN,
		.length = size,
		.low_limit = max(mm->start_code, PAGE_ALIGN(mmap_min_addr)),
		.high_limit = mm->mmap_base,
		.align_mask = mask,
	};
	unsigned long addr;

	mmap_assert_write_locked(mm);
	if (hint) {
		struct vm_area_struct *next, *prev;

		if (size >= PMD_SIZE && mask < PMD_SIZE - 1) {
			unsigned long pmd_hint = ALIGN(hint, PMD_SIZE);

			if (pmd_hint >= info.low_limit && pmd_hint <= TASK_SIZE - size) {
				next = find_vma_prev(mm, pmd_hint, &prev);
				if ((!next || pmd_hint + size <= vm_start_gap(next)) &&
				    (!prev || pmd_hint >= vm_end_gap(prev)))
					return pmd_hint;
			}
		}
		hint = ALIGN(hint, mask + 1);
		if (hint >= info.low_limit && hint <= TASK_SIZE - size) {
			next = find_vma_prev(mm, hint, &prev);
			if ((!next || hint + size <= vm_start_gap(next)) &&
			    (!prev || hint >= vm_end_gap(prev)))
				return hint;
		}
	}

	if (info.high_limit > info.low_limit) {
		if (size >= PMD_SIZE && mask < PMD_SIZE - 1) {
			info.align_mask = PMD_SIZE - 1;
			addr = vm_unmapped_area(&info);
			if (!IS_ERR_VALUE(addr))
				return addr;
			info.align_mask = mask;
		}
		addr = vm_unmapped_area(&info);
		if (!IS_ERR_VALUE(addr))
			return addr;
	}

	/* Use the full task window if the usual randomized range has no fit. */
	info.flags = 0;
	info.high_limit = TASK_SIZE;
	if (size >= PMD_SIZE && mask < PMD_SIZE - 1) {
		info.align_mask = PMD_SIZE - 1;
		addr = vm_unmapped_area(&info);
		if (!IS_ERR_VALUE(addr))
			return addr;
		info.align_mask = mask;
	}
	return vm_unmapped_area(&info);
}

struct macho_vm_map_request {
	struct macho_port_reply object;
	u8 ndr[8];
	u64 address, size, mask;
	u32 flags;
	u64 offset;
	u32 copy, protection, maximum, inheritance;
} __packed;

struct macho_vm_map_reply {
	struct macho_mig_result result;
	u64 address;
} __packed;

static_assert(sizeof(struct macho_vm_map_request) == 100);
static_assert(sizeof(struct macho_vm_map_reply) == 44);

static u32 macho_vm_map_region(const struct macho_vm_map_request *request,
			       const struct macho_memory_entry *entry,
			       const struct task_struct *target, u64 *address)
{
	struct mm_struct *mm = current->mm;
	bool anywhere = request->flags & MACH_VM_ANYWHERE;
	bool return_data_addr = request->flags & MACH_VM_RETURN_DATA_ADDR;
	unsigned long addr = request->address & PAGE_MASK, mapped, populate;
	unsigned long mask = request->mask, size = request->size;
	unsigned long data_offset = 0;
	/* Inheritance governs fork. Only copy requests a private entry mapping. */
	bool private_entry = entry && request->copy;
	unsigned long flags = (entry && !private_entry) ||
			      (!entry && request->inheritance == MACH_VM_INHERIT_SHARE) ?
			      MAP_SHARED : MAP_PRIVATE;
	pgoff_t pgoff = 0;
	u32 maximum = request->maximum & MACH_VM_PROT_ALL;
	u32 prot = request->protection & MACH_VM_PROT_ALL;
	struct file *file = NULL, *security_file;
	bool pagecache = entry && macho_memory_is_pagecache_backed(entry->backing);
	bool file_backed = pagecache ||
			   (entry && (macho_memory_is_shmem_backed(entry->backing) ||
				      macho_memory_is_cow_backed(entry->backing) ||
				      macho_memory_is_purgable_backed(entry->backing)));
	vma_flags_t vma_flags = EMPTY_VMA_FLAGS;
	LIST_HEAD(uf);
	long error;

	if (entry) {
		if (request->maximum & MACH_VM_PROT_IS_MASK)
			maximum &= entry->protection;
		if (request->protection & MACH_VM_PROT_IS_MASK)
			prot &= entry->protection;
		if ((prot | maximum) & ~entry->protection)
			return KERN_INVALID_RIGHT;
	}
	prot &= maximum;
	if ((request->flags & ~(macho_vm_allowed_map_flags(!entry) | MACH_VM_RETURN_DATA_ADDR)) ||
	    (anywhere && (request->flags & MACH_VM_OVERWRITE)) ||
	    ((request->protection | request->maximum) & ~(MACH_VM_PROT_ALL | MACH_VM_PROT_IS_MASK)) ||
	    request->inheritance > MACH_VM_INHERIT_NONE ||
	    mask == ULONG_MAX || (mask & (mask + 1)) || !size)
		return KERN_INVALID_ARGUMENT;
	if ((prot & PROT_READ) && !(maximum & PROT_EXEC) &&
	    (current->personality & READ_IMPLIES_EXEC))
		return KERN_PROTECTION_FAILURE;
	if (size > TASK_SIZE || mask >= TASK_SIZE)
		return KERN_NO_SPACE;
	if (!entry)
		size = PAGE_ALIGN(size);
	if (anywhere) {
		if (addr < mm->start_code || addr >= TASK_SIZE)
			addr = 0;
	} else if (addr < mm->start_code || addr >= TASK_SIZE ||
		   size > TASK_SIZE - addr || (addr & mask)) {
		return KERN_NO_SPACE;
	}
	if (!anywhere)
		flags |= (request->flags & MACH_VM_OVERWRITE) ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	else if (mask >= PAGE_SIZE || (!entry && size >= PMD_SIZE))
		flags |= MAP_FIXED_NOREPLACE;
	if (request->inheritance == MACH_VM_INHERIT_NONE)
		vma_flags_set(&vma_flags, VMA_DONTCOPY_BIT);
	if (request->flags & MACH_VM_PERMANENT)
		vma_flags_set(&vma_flags, VMA_MACHO_PERMANENT_BIT);

	if (entry) {
		u64 offset;

		/* These backends only export shared views. */
		if (private_entry && (pagecache || macho_memory_is_pfn_backed(entry->backing)))
			return KERN_NOT_SUPPORTED;
		if (!return_data_addr && !PAGE_ALIGNED(request->offset))
			return KERN_INVALID_ARGUMENT;
		if (check_add_overflow(request->offset, entry->offset & ~PAGE_MASK, &offset) ||
		    offset >= entry->size || size > entry->size - offset)
			return KERN_INVALID_ARGUMENT;
		data_offset = offset & ~PAGE_MASK;
		size = PAGE_ALIGN(size + data_offset);
		if (!anywhere && size > TASK_SIZE - addr)
			return KERN_NO_SPACE;
		pgoff = ((entry->offset & PAGE_MASK) + (offset & PAGE_MASK)) >> PAGE_SHIFT;
		file = macho_memory_mapping(entry->backing, maximum);
		if (IS_ERR(file))
			return PTR_ERR(file) == -EOPNOTSUPP ? KERN_NOT_SUPPORTED :
			       macho_vm_errno(PTR_ERR(file));
	} else if (request->flags & MACH_VM_PURGABLE) {
		file = macho_memory_purgable_create(size, false);
		if (IS_ERR(file))
			return macho_vm_errno(PTR_ERR(file));
		flags = (flags & ~MAP_PRIVATE) | MAP_SHARED;
	} else if ((flags & MAP_SHARED) && maximum != MACH_VM_PROT_ALL) {
		/* An unmergeable VMA lets us set its maximum before releasing mmap_lock. */
		file = shmem_file_setup("darwin-vm-map", size,
					mk_vma_flags(VMA_NORESERVE_BIT));
		if (IS_ERR(file))
			return macho_vm_errno(PTR_ERR(file));
	} else {
		flags |= MAP_ANONYMOUS | MAP_NORESERVE;
	}

	security_file = file_backed ? entry->backing : file;
	error = security_mmap_file(security_file, prot, flags);
	if (!error && file_backed)
		error = fsnotify_mmap_perm(security_file, prot, (loff_t)pgoff << PAGE_SHIFT, size);
	if (error)
		goto put_file;
	error = mmap_write_lock_killable(mm);
	if (error)
		goto put_file;
	if (target) {
		unsigned long pages = size >> PAGE_SHIFT;

		/* do_mmap() would otherwise use the kernel worker's limits. */
		if (mm->total_vm + pages > task_rlimit(target, RLIMIT_AS) >> PAGE_SHIFT) {
			error = -ENOMEM;
			goto unlock;
		}
		if (vma_flags_test(&mm->def_vma_flags, VMA_LOCKED_BIT) &&
		    mm->locked_vm + pages > task_rlimit(target, RLIMIT_MEMLOCK) >> PAGE_SHIFT &&
		    !capable(CAP_IPC_LOCK)) {
			error = -EAGAIN;
			goto unlock;
		}
	}
	if (anywhere && (mask >= PAGE_SIZE || (!entry && size >= PMD_SIZE))) {
		addr = macho_vm_aligned_address(mm, addr, size, mask);
		if (IS_ERR_VALUE(addr)) {
			error = addr;
			goto unlock;
		}
	}

	mapped = do_mmap_macho(file, addr, size, prot,
			       entry ? MACH_VM_PROT_ALL : maximum,
			       flags, vma_flags, pgoff, &populate, &uf);
	if (IS_ERR_VALUE(mapped)) {
		error = mapped;
		goto unlock;
	}
	*address = mapped + (return_data_addr ? data_offset : 0);
unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (!error && populate)
		mm_populate(mapped, populate);
put_file:
	if (file)
		fput(file);
	return error == -EOPNOTSUPP ? KERN_NOT_SUPPORTED : macho_vm_errno(error);
}

struct macho_vm_map_work {
	struct work_struct work;
	const struct macho_vm_map_request *request;
	const struct macho_memory_entry *entry;
	const struct task_struct *target;
	const struct cred *cred;
	struct mm_struct *mm;
	u64 address;
	u32 result;
};

static void macho_vm_map_work(struct work_struct *work)
{
	struct macho_vm_map_work *map = container_of(work, struct macho_vm_map_work, work);
	unsigned int personality = current->personality;
	struct mem_cgroup *memcg, *old_memcg;
	const struct cred *old_cred;

	memcg = get_mem_cgroup_from_mm(map->mm);
	old_memcg = set_active_memcg(memcg);
	old_cred = override_creds(map->cred);
	current->personality = READ_ONCE(map->target->personality);
	kthread_use_mm(map->mm);
	map->result = macho_vm_map_region(map->request, map->entry, map->target, &map->address);
	kthread_unuse_mm(map->mm);
	current->personality = personality;
	revert_creds(old_cred);
	set_active_memcg(old_memcg);
	mem_cgroup_put(memcg);
}

static u32 macho_vm_map_remote(struct macho_ipc *ipc, const struct macho_rpc *rpc,
                               const struct macho_vm_map_request *request,
                               const struct macho_memory_entry *entry, u64 *address)
{
	struct macho_task_target target;
	struct macho_vm_map_work map;
	u32 result;

	result = macho_task_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target);
	if (result)
		return result;
	map = (struct macho_vm_map_work) {
		.request = request,
		.entry = entry,
		.target = target.thread,
		.cred = current_cred(),
		.mm = target.mm,
	};
	/* The worker borrows the live address space while exec is excluded. */
	INIT_WORK_ONSTACK(&map.work, macho_vm_map_work);
	queue_work(system_dfl_wq, &map.work);
	flush_work(&map.work);
	destroy_work_on_stack(&map.work);
	macho_task_target_put(&target);
	*address = map.address;
	return map.result;
}

static u32 macho_vm_map_entry(struct macho_ipc *ipc, const struct macho_rpc *rpc,
			      const struct macho_vm_map_request *request, u64 *address)
{
	struct macho_memory_entry entry;
	struct file *file;
	struct macho_ipc_port *port;
	u32 result;

	scoped_guard(mutex, &ipc->lock) {
		port = macho_port_find(ipc, request->object.descriptor.name);
		if (!port || !port->refs || port->send_once || port->kind != MACHO_PORT_LOCAL ||
		    !port->endpoint || READ_ONCE(port->endpoint->dead))
			return KERN_INVALID_OBJECT;
		file = port->endpoint->fileport;
		if (!macho_is_memory_entry(file))
			return KERN_INVALID_OBJECT;
		entry = *(const struct macho_memory_entry *)file->private_data;
		get_file(entry.backing);
	}

	if (rpc->source == MACH_TASK_SELF_NAME)
		result = macho_vm_map_region(request, &entry, NULL, address);
	else
		result = macho_vm_map_remote(ipc, rpc, request, &entry, address);
	fput(entry.backing);
	return result;
}

int macho_vm_map_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_MAP, sizeof(reply)),
	};
	struct macho_vm_map_request request;
	u64 address;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.object.count != 1 ||
	    request.object.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.object.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;
	if (request.object.descriptor.name)
		result = macho_vm_map_entry(ipc, rpc, &request, &address);
	else if (rpc->source != MACH_TASK_SELF_NAME)
		result = macho_vm_map_remote(ipc, rpc, &request, NULL, &address);
	else
		result = macho_vm_map_region(&request, NULL, NULL, &address);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_MAP, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	reply.address = address;
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_remap_request {
	struct macho_port_reply task;
	u8 ndr[8];
	u64 address, size, mask;
	u32 flags;
	u64 source;
	u32 copy, inheritance;
} __packed;

struct macho_vm_remap_reply {
	struct macho_mig_result result;
	u64 address;
	u32 protection, maximum;
} __packed;

static_assert(sizeof(struct macho_vm_remap_request) == 92);
static_assert(sizeof(struct macho_vm_remap_reply) == 52);

#define MACH_VM_REMAP_USER_FLAGS	(MACH_VM_ANYWHERE | MACH_VM_RANDOM_ADDR | \
					 MACH_VM_OVERWRITE | MACH_VM_RETURN_DATA_ADDR | \
					 MACH_VM_RESILIENT_CODESIGN | \
					 MACH_VM_RESILIENT_MEDIA | MACH_VM_TAG_MASK)

static u32 macho_vm_remap_inspect_source(struct mm_struct *mm,
					 unsigned long start, unsigned long end,
					 bool require_read,
					 u32 *cur_prot_out, u32 *max_prot_out,
					 bool *all_anon_out)
{
	u32 cur_prot = MACH_VM_PROT_ALL;
	u32 max_prot = MACH_VM_PROT_ALL;
	bool all_anon = true;

	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	for (unsigned long addr = start; addr < end; ) {
		struct vm_area_struct *vma = vma_lookup(mm, addr);

		if (!vma) {
			mmap_read_unlock(mm);
			return KERN_INVALID_ADDRESS;
		}
		if (require_read && !(vma->vm_flags & VM_MAYREAD)) {
			mmap_read_unlock(mm);
			return KERN_PROTECTION_FAILURE;
		}
		cur_prot &= vma->vm_flags & MACH_VM_PROT_ALL;
		max_prot &= (vma->vm_flags >> 4) & MACH_VM_PROT_ALL;
		all_anon &= macho_memory_anon_view(vma);
		addr = min(end, vma->vm_end);
	}
	mmap_read_unlock(mm);
	if (cur_prot_out)
		*cur_prot_out = cur_prot;
	if (max_prot_out)
		*max_prot_out = max_prot;
	if (all_anon_out)
		*all_anon_out = all_anon;
	return KERN_SUCCESS;
}

/*
 * Fast path for legacy mach_vm_remap(..., copy=TRUE) over a single clean
 * verity-backed file VMA in current->mm: faults directly through the immutable
 * file without allocating a CoW snapshot.
 */
static u32 macho_vm_remap_try_verity_copy(const struct macho_vm_remap_request *request,
					  struct macho_vm_remap_reply *reply,
					  bool *handled)
{
	struct mm_struct *mm = current->mm;
	unsigned long addr = request->address & PAGE_MASK;
	unsigned long source = request->source;
	unsigned long size = PAGE_ALIGN(request->size);
	unsigned long mask = request->mask;
	bool anywhere = request->flags & MACH_VM_ANYWHERE;
	unsigned long flags = MAP_PRIVATE, prot, mapped, populate;
	vma_flags_t map_flags = EMPTY_VMA_FLAGS;
	struct vm_area_struct *vma;
	struct file *file;
	vm_flags_t source_flags;
	pgoff_t pgoff, file_pages;
	u32 result;
	long error;
	LIST_HEAD(uf);

	*handled = false;
	if (!PAGE_ALIGNED(source) || (request->flags & MACH_VM_RETURN_DATA_ADDR) ||
	    (request->flags & MACH_VM_RESILIENT_CODESIGN))
		return KERN_SUCCESS;
	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	vma = vma_lookup(mm, source);
	if (!vma) {
		mmap_read_unlock(mm);
		return KERN_INVALID_ADDRESS;
	}
	source_flags = vma->vm_flags;
	if (source + size > vma->vm_end || !vma->vm_file ||
	    (source_flags & (VM_MAYSHARE | VM_SPECIAL | VM_HUGETLB)) ||
	    (source_flags & (VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC)) !=
	    (VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC)) {
		mmap_read_unlock(mm);
		return KERN_SUCCESS;
	}
	file = get_file(vma->vm_file);
	pgoff = vma->vm_pgoff + ((source - vma->vm_start) >> PAGE_SHIFT);
	mmap_read_unlock(mm);

	if (!macho_lv_verity_file(file)) {
		fput(file);
		return KERN_SUCCESS;
	}
	*handled = true;
	file_pages = DIV_ROUND_UP_ULL(i_size_read(file_inode(file)), PAGE_SIZE);
	if (pgoff >= file_pages || (size >> PAGE_SHIFT) > file_pages - pgoff) {
		result = KERN_INVALID_ADDRESS;
		goto put_file;
	}
	prot = source_flags & VM_ACCESS_FLAGS;
	if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) ||
	    ((prot & (PROT_READ | PROT_EXEC)) == PROT_READ &&
	     (current->personality & READ_IMPLIES_EXEC))) {
		result = KERN_PROTECTION_FAILURE;
		goto put_file;
	}
	if (anywhere) {
		if (addr < mm->start_code || addr > TASK_SIZE - size)
			addr = 0;
	} else if (addr < mm->start_code || addr > TASK_SIZE - size || (addr & mask)) {
		result = KERN_NO_SPACE;
		goto put_file;
	}
	flags |= request->flags & MACH_VM_OVERWRITE ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	if (request->inheritance == MACH_VM_INHERIT_NONE)
		map_flags = mk_vma_flags(VMA_DONTCOPY_BIT);

	error = security_mmap_file(file, prot, flags);
	if (!error)
		error = fsnotify_mmap_perm(file, prot, (loff_t)pgoff << PAGE_SHIFT, size);
	if (!error)
		error = mmap_write_lock_killable(mm);
	if (error) {
		result = macho_vm_errno(error);
		goto put_file;
	}
	vma = vma_lookup(mm, source);
	if (!vma || source + size > vma->vm_end || vma->vm_file != file ||
	    vma->vm_flags != source_flags ||
	    vma->vm_pgoff + ((source - vma->vm_start) >> PAGE_SHIFT) != pgoff) {
		result = KERN_INVALID_ADDRESS;
		goto unlock;
	}
	vma_start_write(vma);
	if (vma->anon_vma) {
		*handled = false;
		result = KERN_SUCCESS;
		goto unlock;
	}
	if (anywhere) {
		addr = macho_vm_aligned_address(mm, addr, size, mask);
		if (IS_ERR_VALUE(addr)) {
			result = macho_vm_errno(addr);
			goto unlock;
		}
	}
	mapped = do_mmap(file, addr, size, prot, flags, map_flags, pgoff, &populate, &uf);
	if (IS_ERR_VALUE(mapped)) {
		result = macho_vm_errno(mapped);
		goto unlock;
	}
	reply->address = mapped;
	reply->protection = prot;
	reply->maximum = MACH_VM_PROT_ALL;
	result = KERN_SUCCESS;
unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (*handled && !result && populate)
		mm_populate(mapped, populate);
put_file:
	fput(file);
	return result;
}

static u32 macho_vm_remap_common(struct macho_ipc *ipc, const struct macho_rpc *rpc,
				 bool legacy, u32 src_port, u64 target_addr,
				 u64 req_size, u64 mask, u32 flags, u64 source,
				 u32 copy, u32 in_prot, u32 in_max, u32 inheritance,
				 struct macho_vm_remap_reply *reply)
{
	struct macho_task_target target;
	struct macho_memory_entry entry = {};
	struct macho_vm_map_request map = {};
	enum macho_port_kind src_required;
	unsigned long start, end;
	u32 src_cur_prot = 0, src_max_prot = 0;
	u32 eff_prot, eff_max;
	bool all_anon = false, is_self;
	bool return_data_addr;
	u64 mapped;
	u32 result;

	if (!req_size || copy > 1 || inheritance > MACH_VM_INHERIT_NONE ||
	    mask == ULONG_MAX || (mask & (mask + 1)))
		return KERN_INVALID_ARGUMENT;
	if (flags & ~MACH_VM_REMAP_USER_FLAGS)
		return KERN_INVALID_ARGUMENT;
	if ((flags & MACH_VM_ANYWHERE) && (flags & MACH_VM_OVERWRITE))
		return KERN_INVALID_ARGUMENT;
	if ((flags & MACH_VM_RESILIENT_MEDIA) && !copy)
		return KERN_INVALID_ARGUMENT;
	if (!legacy) {
		if (((in_prot | in_max) & ~MACH_VM_PROT_ALL) || (in_prot & ~in_max))
			return KERN_INVALID_ARGUMENT;
		if ((in_max & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
			return KERN_PROTECTION_FAILURE;
		flags |= MACH_VM_RETURN_DATA_ADDR;
		if (flags & MACH_VM_RESILIENT_CODESIGN)
			in_prot = in_max = PROT_READ;
	}
	if (mask >= TASK_SIZE || req_size > TASK_SIZE)
		return KERN_NO_SPACE;
	if (check_add_overflow(source, req_size, &end) || end > TASK_SIZE)
		return KERN_INVALID_ADDRESS;
	start = source & PAGE_MASK;
	end = PAGE_ALIGN(end);
	if (end <= start)
		return KERN_INVALID_ADDRESS;
	return_data_addr = !!(flags & MACH_VM_RETURN_DATA_ADDR);

	/* Check destination authority first, then look up source task. */
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return result;
	macho_vm_target_put(&target, is_self);

	src_required = (!legacy && (copy || in_max == PROT_READ || in_max == 0)) ?
		       MACHO_PORT_TASK_READ : MACHO_PORT_TASK;
	result = macho_vm_target_get(ipc, NULL, src_port, src_required, &target, &is_self);
	if (result)
		return result;
	if (end > target.mm->task_size) {
		result = KERN_INVALID_ADDRESS;
		goto put_src;
	}

	result = macho_vm_remap_inspect_source(target.mm, start, end, !!copy,
					       &src_cur_prot, &src_max_prot,
					       &all_anon);
	if (result)
		goto put_src;

	if (legacy) {
		eff_prot = src_cur_prot;
		eff_max = src_max_prot;
		if (flags & MACH_VM_RESILIENT_CODESIGN) {
			eff_prot &= PROT_READ;
			eff_max &= PROT_READ;
		}
		if ((eff_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) &&
		    !all_anon) {
			result = KERN_PROTECTION_FAILURE;
			goto put_src;
		}
	} else {
		if (!copy && (in_max & ~src_max_prot)) {
			result = KERN_PROTECTION_FAILURE;
			goto put_src;
		}
		if (copy && (in_max & PROT_EXEC) && !(src_max_prot & PROT_EXEC)) {
			result = KERN_PROTECTION_FAILURE;
			goto put_src;
		}
		eff_prot = in_prot;
		eff_max = in_max;
	}

	if (copy) {
		entry.size = end - start;
		entry.offset = 0;
		entry.protection = eff_max;
		entry.backing = macho_memory_cow_snapshot(target.mm, start, end,
							  "[darwin-vm-remap-copy]",
							  true, VM_MAYREAD, NULL);
		macho_vm_target_put(&target, is_self);
		if (IS_ERR(entry.backing))
			return macho_cow_errno(PTR_ERR(entry.backing));
	} else {
		struct macho_memory_alias_request alias_req = {
			.size = end - start,
		};
		struct file *backing = macho_memory_alias_mm(target.mm, start, &alias_req);

		macho_vm_target_put(&target, is_self);
		if (IS_ERR(backing)) {
			long err = PTR_ERR(backing);

			return err == -EFAULT ? KERN_INVALID_ADDRESS :
			       err == -EOPNOTSUPP ? KERN_NOT_SUPPORTED :
			       macho_vm_errno(err);
		}
		if (!legacy && (eff_max & ~alias_req.maximum)) {
			fput(backing);
			return KERN_PROTECTION_FAILURE;
		}
		if (legacy) {
			eff_prot = alias_req.protection;
			eff_max = alias_req.maximum;
			if (flags & MACH_VM_RESILIENT_CODESIGN) {
				eff_prot &= PROT_READ;
				eff_max &= PROT_READ;
			}
		}
		entry.backing = backing;
		entry.offset = (u64)alias_req.pgoff << PAGE_SHIFT;
		entry.size = alias_req.size;
		entry.protection = alias_req.maximum;
	}

	map = (struct macho_vm_map_request) {
		.address = target_addr,
		.size = return_data_addr ? req_size : (end - start),
		.mask = mask,
		.flags = flags & (MACH_VM_ANYWHERE | MACH_VM_RANDOM_ADDR |
				  MACH_VM_OVERWRITE | MACH_VM_RETURN_DATA_ADDR |
				  MACH_VM_TAG_MASK),
		.offset = return_data_addr ? (source - start) : 0,
		.copy = copy ? (inheritance != MACH_VM_INHERIT_SHARE) : 0,
		.protection = eff_prot,
		.maximum = eff_max,
		.inheritance = inheritance,
	};
	if (rpc->source == MACH_TASK_SELF_NAME)
		result = macho_vm_map_region(&map, &entry, NULL, &mapped);
	else
		result = macho_vm_map_remote(ipc, rpc, &map, &entry, &mapped);
	fput(entry.backing);
	if (!result) {
		reply->address = mapped;
		reply->protection = eff_prot;
		reply->maximum = eff_max;
	}
	return result;

put_src:
	macho_vm_target_put(&target, is_self);
	return result;
}

int macho_vm_remap_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_remap_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_REMAP, sizeof(reply)),
	};
	struct macho_vm_remap_request request;
	bool handled = false;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.task.count != 1 ||
	    request.task.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.task.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	if (rpc->source == MACH_TASK_SELF_NAME &&
	    macho_vm_task_is_self(ipc, request.task.descriptor.name) &&
	    request.copy == 1 && request.size &&
	    request.inheritance <= MACH_VM_INHERIT_NONE &&
	    !(request.flags & ~MACH_VM_REMAP_USER_FLAGS) &&
	    !((request.flags & MACH_VM_ANYWHERE) && (request.flags & MACH_VM_OVERWRITE)) &&
	    request.mask != ULONG_MAX && !(request.mask & (request.mask + 1)) &&
	    request.size <= TASK_SIZE && request.mask < TASK_SIZE &&
	    request.source <= TASK_SIZE - PAGE_ALIGN(request.size)) {
		result = macho_vm_remap_try_verity_copy(&request, &reply, &handled);
	}
	if (!handled) {
		result = macho_vm_remap_common(ipc, rpc, true,
					       request.task.descriptor.name,
					       request.address, request.size,
					       request.mask, request.flags,
					       request.source, request.copy,
					       0, 0, request.inheritance, &reply);
	}
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REMAP, result);

	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_remap_new_request {
	struct macho_port_reply task;
	u8 ndr[8];
	u64 address, size, mask;
	u32 flags;
	u64 source;
	u32 copy, protection, maximum, inheritance;
} __packed;

static_assert(sizeof(struct macho_vm_remap_new_request) == 100);

int macho_vm_remap_new_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_remap_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_REMAP_NEW, sizeof(reply)),
	};
	struct macho_vm_remap_new_request request;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.task.count != 1 ||
	    request.task.descriptor.disposition != MACH_MSG_TYPE_COPY_SEND ||
	    request.task.descriptor.type != MACH_MSG_PORT_DESCRIPTOR)
		return MACH_SEND_INVALID_HEADER;

	/* COPY_SEND gives XNU a transient send right, never a caller uref. */
	result = macho_vm_remap_common(ipc, rpc, false,
				       request.task.descriptor.name,
				       request.address, request.size,
				       request.mask, request.flags,
				       request.source, request.copy,
				       request.protection, request.maximum,
				       request.inheritance, &reply);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_REMAP_NEW, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

long macho_vm_map_anon(struct macho_ipc *ipc, u32 task,
			      unsigned long __user *out, unsigned long size,
			      u32 mach_flags, u32 prot, unsigned long mask)
{
	struct mm_struct *mm = current->mm;
	bool anywhere = mach_flags & MACH_VM_ANYWHERE;
	unsigned long orig_addr, addr, mapped, populate;
	unsigned long flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
	vma_flags_t vma_flags = EMPTY_VMA_FLAGS;
	struct file *purgable_file __free(fput) = NULL;
	bool faulted = false;
	LIST_HEAD(uf);
	long result;

	if (!macho_vm_task_is_self(ipc, task))
		return KERN_INVALID_TASK;
	if ((mach_flags & ~macho_vm_allowed_map_flags(true)) ||
	    (anywhere && (mach_flags & MACH_VM_OVERWRITE)) ||
	    (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC)))
		return KERN_INVALID_ARGUMENT;
	if (get_user(addr, out))
		return KERN_INVALID_ADDRESS;
	if (!size)
		return put_user(0UL, out) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
	if (size > TASK_SIZE || mask >= TASK_SIZE)
		return KERN_NO_SPACE;

	size = PAGE_ALIGN(size);
	addr &= PAGE_MASK;
	if (anywhere) {
		if (addr < mm->start_code || addr >= TASK_SIZE)
			addr = 0;
	} else if (addr < mm->start_code || addr >= TASK_SIZE ||
		   size > TASK_SIZE - addr || (addr & mask)) {
		return KERN_NO_SPACE;
	}
	if (mach_flags & MACH_VM_PURGABLE) {
		purgable_file = macho_memory_purgable_create(size, false);
		if (IS_ERR(purgable_file)) {
			result = macho_vm_errno(PTR_ERR(purgable_file));
			purgable_file = NULL;
			return result;
		}
		flags = MAP_SHARED;
	}
	if (!anywhere)
		flags |= (mach_flags & MACH_VM_OVERWRITE) ? MAP_FIXED : MAP_FIXED_NOREPLACE;
	else if (mask >= PAGE_SIZE || size >= PMD_SIZE)
		flags |= MAP_FIXED_NOREPLACE;
	if (mach_flags & MACH_VM_PERMANENT)
		vma_flags = mk_vma_flags(VMA_MACHO_PERMANENT_BIT);

	result = security_mmap_file(purgable_file, prot, flags);
	if (result)
		return macho_vm_errno(result);
	orig_addr = addr;

retry:
	if (mmap_write_lock_killable(mm))
		return KERN_FAILURE;

	addr = orig_addr;
	if (anywhere && (mask >= PAGE_SIZE || size >= PMD_SIZE)) {
		addr = macho_vm_aligned_address(mm, addr, size, mask);
		if (IS_ERR_VALUE(addr)) {
			result = macho_vm_errno(addr);
			goto unlock;
		}
	}
	mapped = do_mmap(purgable_file, addr, size, prot, flags, vma_flags,
			 0, &populate, &uf);
	if (IS_ERR_VALUE(mapped)) {
		result = macho_vm_errno(mapped);
	} else if (unlikely(copy_to_user_nofault(out, &mapped, sizeof(mapped)))) {
		if (mach_flags & MACH_VM_PERMANENT) {
			struct vm_area_struct *vma = vma_lookup(mm, mapped);

			if (vma) {
				vma_start_write(vma);
				vma_clear_flags(vma, VMA_MACHO_PERMANENT_BIT);
			}
		}
		/*
		 * An mmap writer cannot replace the reservation before rollback.
		 * Fault in cold or CoW output pages only when nofault copyout misses.
		 */
		if (do_munmap(mm, mapped, size, &uf)) {
			result = KERN_FAILURE;
		} else if (!faulted) {
			mmap_write_unlock(mm);
			userfaultfd_unmap_complete(mm, &uf);
			if (fault_in_safe_writeable((char __user *)out, sizeof(*out)))
				return KERN_INVALID_ADDRESS;
			faulted = true;
			goto retry;
		} else {
			result = KERN_INVALID_ADDRESS;
		}
	} else {
		result = KERN_SUCCESS;
	}
unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (!result && populate)
		mm_populate(mapped, populate);
	return result;
}

/*
 * The six-register fast trap supplies only an anonymous zero-offset
 * mapping, with default inheritance and no caller-defined maximum
 * protection. Other VM objects use the separate mach_vm_map MIG RPC.
 */
long macho_vm_map_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	unsigned long mask = regs->r10;

	if (mask == ULONG_MAX || (mask & (mask + 1)) || !regs->dx)
		return KERN_INVALID_ARGUMENT;

	return macho_vm_map_anon(ipc, regs->di, (unsigned long __user *)regs->si,
				 regs->dx, (u32)regs->r8 & ~MACH_VM_RETURN_DATA_ADDR,
				 regs->r9, mask);
}

struct macho_vm_protect_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u32 maximum, protection;
} __packed;

static_assert(sizeof(struct macho_vm_protect_request) == 56);

struct macho_vm_protect_work {
	struct work_struct work;
	struct macho_task_target *target;
	const struct cred *cred;
	unsigned long start, length, protection;
	bool copy, maximum;
	int error;
};

static void macho_vm_protect_work(struct work_struct *work)
{
	struct macho_vm_protect_work *protect = container_of(work, typeof(*protect), work);
	unsigned int personality = current->personality;
	struct mem_cgroup *memcg, *old_memcg;
	const struct cred *old_cred;

	memcg = get_mem_cgroup_from_mm(protect->target->mm);
	old_memcg = set_active_memcg(memcg);
	old_cred = override_creds(protect->cred);
	current->personality = READ_ONCE(protect->target->thread->personality);
	kthread_use_mm(protect->target->mm);
	protect->error = protect->maximum ?
		macho_mprotect_max(protect->start, protect->length, protect->protection) :
		macho_mprotect(protect->start, protect->length, protect->protection, protect->copy);
	kthread_unuse_mm(protect->target->mm);
	current->personality = personality;
	revert_creds(old_cred);
	set_active_memcg(old_memcg);
	mem_cgroup_put(memcg);
}

static u32 macho_vm_protect(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 name,
			   u64 addr, u64 size, bool maximum, u32 protection)
{
	unsigned long start = addr & PAGE_MASK;
	bool copy = protection & MACH_VM_PROT_COPY;
	unsigned long prot = protection & ~MACH_VM_PROT_COPY;
	struct macho_task_target target;
	struct macho_vm_protect_work protect;
	bool is_self;
	u64 end;
	u32 result;

	if ((maximum && copy) || (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC)))
		return KERN_INVALID_ARGUMENT;
	if (copy && (prot & PROT_EXEC))
		return KERN_PROTECTION_FAILURE;
	result = macho_vm_target_get(ipc, rpc, name, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return result;
	if (!size)
		goto put_target;
	result = KERN_INVALID_ADDRESS;
	if (start < target.mm->start_code ||
	    check_add_overflow(addr, size, &end) || end > TASK_SIZE)
		goto put_target;

	protect = (struct macho_vm_protect_work) {
		.target = &target,
		.cred = current_cred(),
		.start = start,
		.length = PAGE_ALIGN(end) - start,
		.protection = prot,
		.copy = copy,
		.maximum = maximum,
	};
	if (target.mm == current->mm) {
		protect.error = maximum ? macho_mprotect_max(start, protect.length, prot) :
			macho_mprotect(start, protect.length, prot, copy);
	} else {
		INIT_WORK_ONSTACK(&protect.work, macho_vm_protect_work);
		queue_work(system_dfl_wq, &protect.work);
		flush_work(&protect.work);
		destroy_work_on_stack(&protect.work);
	}
	result = protect.error == -ENOMEM ? KERN_INVALID_ADDRESS : macho_vm_errno(protect.error);
put_target:
	macho_vm_target_put(&target, is_self);
	return result;
}

int macho_vm_protect_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_protect_request request;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_protect(ipc, rpc, 0, request.address, request.size,
				 request.maximum, request.protection);
	return macho_rpc_error(ipc, rpc, MIG_VM_PROTECT, result);
}

long macho_vm_protect_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	return macho_vm_protect(ipc, NULL, regs->di, regs->si, regs->dx, regs->r10, regs->r8);
}

long macho_vm_deallocate_current(unsigned long addr, unsigned long size)
{
	unsigned long start = addr & PAGE_MASK;
	unsigned long end;

	if (!size)
		return KERN_SUCCESS;
	if (start < current->mm->start_code ||
	    check_add_overflow(addr, size, &end) || end > TASK_SIZE)
		return KERN_INVALID_ADDRESS;
	return macho_vm_errno(vm_munmap(start, PAGE_ALIGN(end) - start));
}

long macho_vm_deallocate(struct macho_ipc *ipc, u32 task,
			unsigned long addr, unsigned long size)
{
	if (!macho_vm_task_is_self(ipc, task))
		return KERN_INVALID_TASK;
	return macho_vm_deallocate_current(addr, size);
}

struct macho_vm_behavior_set_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address;
	u64 size;
	s32 behavior;
} __packed;

struct macho_vm32_behavior_set_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u32 address;
	u32 size;
	s32 behavior;
} __packed;

static_assert(sizeof(struct macho_vm_behavior_set_request) == 52);
static_assert(sizeof(struct macho_vm32_behavior_set_request) == 44);

static int macho_vm_behavior_to_madvise(s32 vm_behavior, int *madv_out)
{
	switch (vm_behavior) {
	case 0: /* VM_BEHAVIOR_DEFAULT */
		*madv_out = DARWIN_MADV_NORMAL;
		return 0;
	case 1: /* VM_BEHAVIOR_RANDOM */
		*madv_out = DARWIN_MADV_RANDOM;
		return 0;
	case 2: /* VM_BEHAVIOR_SEQUENTIAL */
	case 3: /* VM_BEHAVIOR_RSEQNTL */
		*madv_out = DARWIN_MADV_SEQUENTIAL;
		return 0;
	case 4:  /* VM_BEHAVIOR_WILLNEED */
	case 5:  /* VM_BEHAVIOR_DONTNEED */
	case 6:  /* VM_BEHAVIOR_FREE */
	case 7:  /* VM_BEHAVIOR_ZERO_WIRED_PAGES */
	case 8:  /* VM_BEHAVIOR_REUSABLE */
	case 9:  /* VM_BEHAVIOR_REUSE */
	case 10: /* VM_BEHAVIOR_CAN_REUSE */
	case 11: /* VM_BEHAVIOR_PAGEOUT */
	case 12: /* VM_BEHAVIOR_ZERO */
		*madv_out = vm_behavior - 1;
		return 0;
	default:
		return -EINVAL;
	}
}

static u32 macho_vm_behavior_errno(int err)
{
	switch (err) {
	case 0:
		return KERN_SUCCESS;
	case -EFAULT:
		return KERN_INVALID_ADDRESS;
	case -ENOMEM:
		return KERN_NO_SPACE;
	case -EPERM:
	case -EACCES:
		return KERN_PROTECTION_FAILURE;
	case -EOPNOTSUPP:
		return KERN_NO_ACCESS;
	case -EINTR:
	case -ERESTARTSYS:
		return KERN_ABORTED;
	case -EINVAL:
		return KERN_INVALID_ARGUMENT;
	default:
		return KERN_FAILURE;
	}
}

int macho_vm_behavior_set_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_task_target target;
	u64 address, length;
	s32 vm_behavior;
	u32 req_id, result;
	int darwin_madv;
	bool is_self;
	int err;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;

	if (size == sizeof(struct macho_vm_behavior_set_request)) {
		struct macho_vm_behavior_set_request req64;

		if (macho_rpc_read(rpc, 0, &req64, sizeof(req64)) ||
		    memcmp(req64.ndr, macho_ndr, sizeof(req64.ndr)))
			return MACH_SEND_INVALID_DATA;
		req_id = req64.header.id;
		address = req64.address;
		length = req64.size;
		vm_behavior = req64.behavior;
	} else if (size == sizeof(struct macho_vm32_behavior_set_request)) {
		struct macho_vm32_behavior_set_request req32;
		u32 end32;

		if (macho_rpc_read(rpc, 0, &req32, sizeof(req32)) ||
		    memcmp(req32.ndr, macho_ndr, sizeof(req32.ndr)))
			return MACH_SEND_INVALID_DATA;
		if (req32.header.id != MIG_VM32_BEHAVIOR_SET)
			return MACH_SEND_INVALID_HEADER;
		req_id = req32.header.id;
		if (check_add_overflow(req32.address, req32.size, &end32))
			return macho_rpc_error(ipc, rpc, req_id, KERN_INVALID_ARGUMENT);
		address = req32.address;
		length = req32.size;
		vm_behavior = req32.behavior;
	} else {
		return MACH_SEND_INVALID_HEADER;
	}

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, req_id, result);

	if (macho_vm_behavior_to_madvise(vm_behavior, &darwin_madv)) {
		result = KERN_INVALID_ARGUMENT;
		goto put_target;
	}
	if (address > ULONG_MAX || length > ULONG_MAX) {
		result = KERN_NO_SPACE;
		goto put_target;
	}

	err = macho_madvise_mm(target.mm, (unsigned long)address,
			       (size_t)length, darwin_madv);
	result = macho_vm_behavior_errno(err);
put_target:
	macho_vm_target_put(&target, is_self);
	return macho_rpc_error(ipc, rpc, req_id, result);
}

/* ---- Additional Mach VM RPCs & BSD minherit (for integrator dispatch) ---- */

struct macho_vm_allocate_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u32 flags;
} __packed;

static_assert(sizeof(struct macho_vm_allocate_request) == 52);

int macho_vm_allocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_map_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_ALLOCATE, sizeof(reply)),
	};
	struct macho_vm_allocate_request request;
	struct macho_vm_map_request map = {};
	u64 address = 0;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (!request.size) {
		struct macho_task_target target;
		bool is_self;

		result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
		if (result)
			return macho_rpc_error(ipc, rpc, MIG_VM_ALLOCATE, result);
		macho_vm_target_put(&target, is_self);
		reply.address = 0;
		memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
		return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
	}
	map = (struct macho_vm_map_request) {
		.address = request.address,
		.size = request.size,
		.mask = 0,
		.flags = request.flags,
		.protection = PROT_READ | PROT_WRITE,
		.maximum = MACH_VM_PROT_ALL,
		.inheritance = MACH_VM_INHERIT_COPY,
	};
	if (rpc->source == MACH_TASK_SELF_NAME)
		result = macho_vm_map_region(&map, NULL, NULL, &address);
	else
		result = macho_vm_map_remote(ipc, rpc, &map, NULL, &address);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_ALLOCATE, result);

	reply.address = address;
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_deallocate_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
} __packed;

static_assert(sizeof(struct macho_vm_deallocate_request) == 48);

struct macho_vm_deallocate_work {
	struct work_struct work;
	struct mm_struct *mm;
	unsigned long start, length;
	long error;
};

static void macho_vm_deallocate_work_fn(struct work_struct *work)
{
	struct macho_vm_deallocate_work *w = container_of(work, typeof(*w), work);

	kthread_use_mm(w->mm);
	w->error = vm_munmap(w->start, w->length);
	kthread_unuse_mm(w->mm);
}

int macho_vm_deallocate_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_deallocate_request request;
	struct macho_task_target target;
	bool is_self;
	u64 end;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_DEALLOCATE, result);
	if (!request.size)
		goto put_target;
	if ((request.address & PAGE_MASK) < target.mm->start_code ||
	    check_add_overflow(request.address, request.size, &end) ||
	    end > target.mm->task_size) {
		result = KERN_INVALID_ADDRESS;
		goto put_target;
	}
	if (target.mm == current->mm) {
		result = macho_vm_deallocate_current(request.address, request.size);
	} else {
		unsigned long start = request.address & PAGE_MASK;
		struct macho_vm_deallocate_work w = {
			.mm = target.mm,
			.start = start,
			.length = PAGE_ALIGN(end) - start,
		};

		INIT_WORK_ONSTACK(&w.work, macho_vm_deallocate_work_fn);
		queue_work(system_dfl_wq, &w.work);
		flush_work(&w.work);
		destroy_work_on_stack(&w.work);
		result = macho_vm_errno(w.error);
	}
put_target:
	macho_vm_target_put(&target, is_self);
	return macho_rpc_error(ipc, rpc, MIG_VM_DEALLOCATE, result);
}

static u32 macho_vm_inherit_mm(struct mm_struct *mm, u64 address, u64 size, u32 inherit)
{
	unsigned long start, end, cursor;
	int behav;

	if (inherit > MACH_VM_INHERIT_NONE)
		return KERN_INVALID_ARGUMENT;
	if (!size)
		return KERN_SUCCESS;
	if (check_add_overflow(address, size, &end) ||
	    check_add_overflow(end, PAGE_SIZE - 1, &end) ||
	    end > mm->task_size)
		return KERN_INVALID_ARGUMENT;
	start = address & PAGE_MASK;
	end &= PAGE_MASK;
	if (start == end)
		return KERN_SUCCESS;

	behav = (inherit == MACH_VM_INHERIT_NONE) ? MADV_DONTFORK : MADV_DOFORK;
	/*
	 * Per XNU osfmk/vm/vm_map.c:6245, vm_map_inherit skips unmapped holes
	 * and succeeds over unmapped ranges.
	 */
	for (cursor = start; cursor < end; ) {
		struct vm_area_struct *vma;
		unsigned long seg_start, seg_end;
		bool skip;
		int err;

		if (mmap_read_lock_killable(mm))
			return KERN_ABORTED;
		vma = find_vma(mm, cursor);
		if (!vma || vma->vm_start >= end) {
			mmap_read_unlock(mm);
			break;
		}
		seg_start = max(cursor, vma->vm_start);
		seg_end = min(end, vma->vm_end);
		skip = !!(vma->vm_flags & (VM_IO | VM_PFNMAP));
		mmap_read_unlock(mm);

		if (!skip) {
			err = do_madvise(mm, seg_start, seg_end - seg_start, behav);
			if (err && err != -ENOMEM)
				return macho_vm_errno(err);
		}
		cursor = seg_end;
	}
	return KERN_SUCCESS;
}

long macho_minherit(unsigned long addr, size_t len, int inherit)
{
	u32 kr;

	if (inherit < 0 || inherit > MACH_VM_INHERIT_NONE)
		return -EINVAL;
	kr = macho_vm_inherit_mm(current->mm, addr, len, (u32)inherit);
	switch (kr) {
	case KERN_SUCCESS:
		return 0;
	case KERN_PROTECTION_FAILURE:
		return -EACCES;
	case KERN_ABORTED:
		return -EINTR;
	default:
		return -EINVAL;
	}
}

struct macho_vm_inherit_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u32 inheritance;
} __packed;

static_assert(sizeof(struct macho_vm_inherit_request) == 52);

int macho_vm_inherit_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_inherit_request request;
	struct macho_task_target target;
	bool is_self;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_INHERIT, result);
	result = macho_vm_inherit_mm(target.mm, request.address, request.size,
				     request.inheritance);
	macho_vm_target_put(&target, is_self);
	return macho_rpc_error(ipc, rpc, MIG_VM_INHERIT, result);
}

struct macho_vm_read_overwrite_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size, data;
} __packed;

struct macho_vm_read_overwrite_reply {
	struct macho_mig_result result;
	u64 outsize;
} __packed;

static_assert(sizeof(struct macho_vm_read_overwrite_request) == 56);
static_assert(sizeof(struct macho_vm_read_overwrite_reply) == 44);

int macho_vm_read_overwrite_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_read_overwrite_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_READ_OVERWRITE, sizeof(reply)),
	};
	struct macho_vm_read_overwrite_request request;
	struct macho_task_target target;
	bool is_self;
	u32 result = KERN_SUCCESS;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_OVERWRITE, result);

	if (!request.size) {
		reply.outsize = 0;
		goto put_target;
	}
	if (target.mm == current->mm) {
		struct macho_vm_copy_request copy_req = {
			.source = request.address,
			.size = request.size,
			.destination = request.data,
		};

		result = macho_vm_copy_self(&copy_req);
	} else {
		unsigned long src_end, dst_end;
		size_t buf_sz = min_t(u64, request.size, SZ_64K);
		void *buf __free(kvfree) = NULL;

		if (check_add_overflow((unsigned long)request.address,
				       (unsigned long)request.size, &src_end) ||
		    src_end > target.mm->task_size ||
		    check_add_overflow((unsigned long)request.data,
				       (unsigned long)request.size, &dst_end) ||
		    dst_end > TASK_SIZE) {
			result = KERN_INVALID_ADDRESS;
			goto put_target;
		}
		if (mmap_read_lock_killable(target.mm)) {
			result = KERN_ABORTED;
			goto put_target;
		}
		result = macho_vm_copy_check_range(target.mm, request.address,
						   src_end, VM_READ, NULL);
		mmap_read_unlock(target.mm);
		if (result)
			goto put_target;

		if (mmap_read_lock_killable(current->mm)) {
			result = KERN_ABORTED;
			goto put_target;
		}
		result = macho_vm_copy_check_range(current->mm, request.data,
						   dst_end, VM_WRITE, NULL);
		mmap_read_unlock(current->mm);
		if (result)
			goto put_target;

		buf = kvmalloc(buf_sz, GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
		if (!buf) {
			result = KERN_RESOURCE_SHORTAGE;
			goto put_target;
		}
		for (u64 off = 0; off < request.size; ) {
			size_t chunk = min_t(u64, request.size - off, buf_sz);

			result = macho_vm_transfer(target.mm, request.address + off,
						   buf, chunk, false);
			if (result)
				break;
			if (copy_to_user(u64_to_user_ptr(request.data + off), buf, chunk)) {
				result = KERN_INVALID_ADDRESS;
				break;
			}
			off += chunk;
			if (off < request.size && fatal_signal_pending(current)) {
				result = KERN_ABORTED;
				break;
			}
		}
	}
	if (!result)
		reply.outsize = request.size;
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_OVERWRITE, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

#define MACH_VM_READ_LIST_MAX	256

struct macho_vm_read_entry {
	u64 address;
	u64 size;
} __packed;

struct macho_vm_read_list_request {
	struct macho_msg_header header;
	u8 ndr[8];
	struct macho_vm_read_entry data_list[MACH_VM_READ_LIST_MAX];
	u32 count;
} __packed;

struct macho_vm_read_list_reply {
	struct macho_mig_result result;
	struct macho_vm_read_entry data_list[MACH_VM_READ_LIST_MAX];
} __packed;

static_assert(sizeof(struct macho_vm_read_list_request) == 4132);
static_assert(sizeof(struct macho_vm_read_list_reply) == 4132);

int macho_vm_read_list_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_read_list_request *req __free(kvfree) = NULL;
	struct macho_vm_read_list_reply *reply __free(kvfree) = NULL;
	struct macho_task_target target;
	bool is_self;
	u32 result = KERN_SUCCESS;

	if (size != sizeof(*req))
		return MACH_SEND_INVALID_HEADER;
	req = kvmalloc(sizeof(*req), GFP_KERNEL_ACCOUNT);
	if (!req)
		return MACH_SEND_NO_BUFFER;
	if (macho_rpc_read(rpc, 0, req, sizeof(*req)) ||
	    memcmp(req->ndr, macho_ndr, sizeof(req->ndr)))
		return MACH_SEND_INVALID_DATA;
	if (req->count > MACH_VM_READ_LIST_MAX)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_LIST, KERN_INVALID_ARGUMENT);

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_LIST, result);

	reply = kvzalloc(sizeof(*reply), GFP_KERNEL_ACCOUNT);
	if (!reply) {
		macho_vm_target_put(&target, is_self);
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_LIST, KERN_RESOURCE_SHORTAGE);
	}
	memcpy(reply->data_list, req->data_list, sizeof(reply->data_list));

	for (u32 i = 0; i < req->count; i++) {
		u64 src_addr = reply->data_list[i].address;
		u64 len = reply->data_list[i].size;
		unsigned long mapped, map_len;
		void *buf __free(kvfree) = NULL;
		u32 item_err = KERN_SUCCESS;

		if (!len) {
			reply->data_list[i].address = 0;
			reply->data_list[i].size = 0;
			continue;
		}
		if (len > TASK_SIZE || len > (totalram_pages() << (PAGE_SHIFT - 1))) {
			item_err = KERN_RESOURCE_SHORTAGE;
			goto item_fail;
		}
		map_len = PAGE_ALIGN((unsigned long)len);
		buf = kvmalloc(min_t(u64, len, SZ_64K), GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
		if (!buf) {
			item_err = KERN_RESOURCE_SHORTAGE;
			goto item_fail;
		}
		mapped = vm_mmap(NULL, 0, map_len, PROT_READ | PROT_WRITE,
				 MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(mapped)) {
			item_err = macho_vm_errno(mapped);
			goto item_fail;
		}
		for (u64 off = 0; off < len; ) {
			size_t chunk = min_t(u64, len - off, SZ_64K);

			item_err = macho_vm_transfer(target.mm, src_addr + off,
						     buf, chunk, false);
			if (item_err)
				break;
			if (copy_to_user((void __user *)(mapped + off), buf, chunk)) {
				item_err = KERN_INVALID_ADDRESS;
				break;
			}
			off += chunk;
		}
		if (!item_err) {
			reply->data_list[i].address = mapped;
			continue;
		}
		vm_munmap(mapped, map_len);
item_fail:
		result = item_err;
		reply->data_list[i].address = 0;
		reply->data_list[i].size = 0;
	}
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_READ_LIST, result);

	reply->result.header = macho_reply_header(rpc, MIG_VM_READ_LIST, sizeof(*reply));
	memcpy(reply->result.ndr, macho_ndr, sizeof(reply->result.ndr));
	return macho_rpc_reply(ipc, rpc, reply, sizeof(*reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_msync_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u32 sync_flags;
} __packed;

static_assert(sizeof(struct macho_vm_msync_request) == 52);

int macho_vm_msync_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_msync_request request;
	struct macho_task_target target;
	bool is_self;
	u32 result;
	long err;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_MSYNC, result);
	err = macho_msync_mm(target.mm, (unsigned long)request.address,
			     (size_t)request.size, request.sync_flags, false);
	macho_vm_target_put(&target, is_self);
	result = err == -ENOMEM ? KERN_INVALID_ADDRESS :
		 err == -EFAULT ? KERN_INVALID_ADDRESS :
		 macho_vm_errno(err);
	return macho_rpc_error(ipc, rpc, MIG_VM_MSYNC, result);
}

#define MACH_MATTR_CACHE		1
#define MACH_MATTR_VAL_OFF		0
#define MACH_MATTR_VAL_ON		1
#define MACH_MATTR_VAL_GET		2
#define MACH_MATTR_VAL_CACHE_FLUSH	6
#define MACH_MATTR_VAL_DCACHE_FLUSH	7
#define MACH_MATTR_VAL_ICACHE_FLUSH	8
#define MACH_MATTR_VAL_CACHE_SYNC	9
#define MACH_MATTR_VAL_GET_INFO		10

struct macho_vm_machine_attribute_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u32 attribute;
	s32 value;
} __packed;

struct macho_vm_machine_attribute_reply {
	struct macho_mig_result result;
	s32 value;
} __packed;

static_assert(sizeof(struct macho_vm_machine_attribute_request) == 56);
static_assert(sizeof(struct macho_vm_machine_attribute_reply) == 40);

int macho_vm_machine_attribute_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_machine_attribute_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_MACHINE_ATTRIBUTE, sizeof(reply)),
	};
	struct macho_vm_machine_attribute_request request;
	struct macho_task_target target;
	bool is_self;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_MACHINE_ATTRIBUTE, result);

	reply.value = request.value;
	if (!request.size) {
		result = KERN_SUCCESS;
		goto put_target;
	}
	{
		unsigned long start = request.address & PAGE_MASK;
		unsigned long end;

		if (check_add_overflow((unsigned long)request.address,
				       (unsigned long)request.size, &end) ||
		    check_add_overflow(end, PAGE_SIZE - 1, &end) ||
		    end > target.mm->task_size) {
			result = KERN_INVALID_ADDRESS;
			goto put_target;
		}
		end &= PAGE_MASK;
		if (request.attribute != MACH_MATTR_CACHE) {
			result = KERN_INVALID_ADDRESS;
			goto put_target;
		}
		if (mmap_read_lock_killable(target.mm)) {
			result = KERN_ABORTED;
			goto put_target;
		}
		for (unsigned long cur = start; cur < end; ) {
			struct vm_area_struct *vma = vma_lookup(target.mm, cur);

			if (!vma) {
				mmap_read_unlock(target.mm);
				result = KERN_FAILURE;
				goto put_target;
			}
			cur = min(end, vma->vm_end);
		}
		mmap_read_unlock(target.mm);

		switch (request.value) {
		case MACH_MATTR_VAL_GET:
			reply.value = MACH_MATTR_VAL_ON;
			result = KERN_SUCCESS;
			break;
		case MACH_MATTR_VAL_CACHE_FLUSH:
		case MACH_MATTR_VAL_DCACHE_FLUSH:
		case MACH_MATTR_VAL_ICACHE_FLUSH:
		case MACH_MATTR_VAL_CACHE_SYNC:
			mb();
			result = KERN_SUCCESS;
			break;
		case MACH_MATTR_VAL_OFF:
		case MACH_MATTR_VAL_ON:
		case MACH_MATTR_VAL_GET_INFO:
			result = KERN_SUCCESS;
			break;
		default:
			result = KERN_INVALID_ARGUMENT;
			break;
		}
	}
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_MACHINE_ATTRIBUTE, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_page_query_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 offset;
} __packed;

struct macho_vm_page_query_reply {
	struct macho_mig_result result;
	s32 disposition;
	s32 ref_count;
} __packed;

static_assert(sizeof(struct macho_vm_page_query_request) == 40);
static_assert(sizeof(struct macho_vm_page_query_reply) == 44);

int macho_vm_page_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_page_query_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_PAGE_QUERY, sizeof(reply)),
	};
	struct macho_vm_page_query_request request;
	struct macho_task_target target;
	u32 disp = 0, refs = 0;
	bool is_self;
	u32 result;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_QUERY, result);

	err = macho_vm_page_query_mm(target.mm, (unsigned long)request.offset,
				     &disp, &refs, NULL, NULL, NULL);
	macho_vm_target_put(&target, is_self);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_QUERY,
				       err == -EFAULT ? KERN_INVALID_ADDRESS :
				       err == -EINTR ? KERN_ABORTED : KERN_FAILURE);
	reply.disposition = (s32)disp;
	reply.ref_count = (s32)refs;
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

#define MACH_VM_PAGE_INFO_BASIC		1

struct macho_vm_page_info_basic {
	s32 disposition;
	s32 ref_count;
	u64 object_id;
	u64 offset;
	s32 depth;
	s32 pad;
} __packed;

struct macho_vm_page_info_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address;
	s32 flavor;
	u32 count;
} __packed;

struct macho_vm_page_info_reply {
	struct macho_mig_result result;
	u32 count;
	struct macho_vm_page_info_basic info;
} __packed;

static_assert(sizeof(struct macho_vm_page_info_basic) == 32);
static_assert(sizeof(struct macho_vm_page_info_request) == 48);
static_assert(sizeof(struct macho_vm_page_info_reply) == 72);

int macho_vm_page_info_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_page_info_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_PAGE_INFO, sizeof(reply)),
		.count = sizeof(reply.info) / sizeof(u32),
	};
	struct macho_vm_page_info_request request;
	struct macho_task_target target;
	u32 disp = 0, refs = 0, depth = 0;
	u64 obj_id = 0, off = 0;
	bool is_self;
	u32 result;
	int err;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (request.flavor != MACH_VM_PAGE_INFO_BASIC || request.count < reply.count)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_INFO, KERN_INVALID_ARGUMENT);
	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_INFO, result);

	err = macho_vm_page_query_mm(target.mm, (unsigned long)request.address,
				     &disp, &refs, &obj_id, &off, &depth);
	macho_vm_target_put(&target, is_self);
	if (err)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_INFO,
				       err == -EFAULT ? KERN_INVALID_ADDRESS :
				       err == -EINTR ? KERN_ABORTED : KERN_FAILURE);
	reply.info.disposition = (s32)disp;
	reply.info.ref_count = (s32)refs;
	reply.info.object_id = obj_id;
	reply.info.offset = off;
	reply.info.depth = (s32)depth;
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

struct macho_vm_page_range_query_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address, size;
	u64 dispositions, dispositions_count;
} __packed;

struct macho_vm_page_range_query_reply {
	struct macho_mig_result result;
	u64 dispositions_count;
} __packed;

static_assert(sizeof(struct macho_vm_page_range_query_request) == 64);
static_assert(sizeof(struct macho_vm_page_range_query_reply) == 44);

int macho_vm_page_range_query_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_page_range_query_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_PAGE_RANGE_QUERY, sizeof(reply)),
	};
	struct macho_vm_page_range_query_request request;
	struct macho_task_target target;
	u64 disp_bytes, disp_end;
	unsigned long start, end, total_written = 0, rem_slots;
	u32 *tmp __free(kfree) = NULL;
	bool is_self;
	u32 result;

	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;
	if (check_mul_overflow(request.dispositions_count, (u64)sizeof(u32), &disp_bytes) ||
	    check_add_overflow(request.dispositions, disp_bytes, &disp_end) ||
	    disp_end > TASK_SIZE)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_RANGE_QUERY, KERN_INVALID_ARGUMENT);

	result = macho_vm_target_get(ipc, rpc, 0, MACHO_PORT_TASK_READ, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_RANGE_QUERY, result);

	if (!request.size || !request.dispositions_count) {
		reply.dispositions_count = request.dispositions_count;
		goto put_target;
	}
	if (check_add_overflow((unsigned long)request.address,
			       (unsigned long)request.size, &end) ||
	    check_add_overflow(end, PAGE_SIZE - 1, &end) ||
	    end > target.mm->task_size) {
		result = KERN_INVALID_ARGUMENT;
		goto put_target;
	}
	start = request.address & PAGE_MASK;
	end &= PAGE_MASK;

	tmp = kmalloc_array(1024, sizeof(u32), GFP_KERNEL_ACCOUNT);
	if (!tmp) {
		result = KERN_RESOURCE_SHORTAGE;
		goto put_target;
	}
	rem_slots = (unsigned long)request.dispositions_count;
	while (start < end && rem_slots) {
		unsigned long chunk_pages = min3((end - start) >> PAGE_SHIFT,
						 rem_slots, 1024UL);
		unsigned long chunk_end = start + (chunk_pages << PAGE_SHIFT);
		unsigned long written = 0;
		int err;

		err = macho_vm_page_range_query_mm(target.mm, start, chunk_end,
						   tmp, chunk_pages, &written);
		if (err) {
			result = err == -EINTR ? KERN_ABORTED : KERN_INVALID_ARGUMENT;
			goto put_target;
		}
		if (copy_to_user(u64_to_user_ptr(request.dispositions +
						 total_written * sizeof(u32)),
				 tmp, written * sizeof(u32))) {
			result = KERN_INVALID_ADDRESS;
			goto put_target;
		}
		total_written += written;
		rem_slots -= written;
		start = chunk_end;
		if (start < end && rem_slots && fatal_signal_pending(current)) {
			result = KERN_ABORTED;
			goto put_target;
		}
	}
	reply.dispositions_count = total_written;
put_target:
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PAGE_RANGE_QUERY, result);
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}

static u32 macho_vm_purgable_control_mm(struct mm_struct *mm, u64 address,
					s32 control, s32 *state)
{
	struct vm_area_struct *vma;
	struct file *backing;
	u32 result;

	if (control == 2 /* VM_PURGABLE_PURGE_ALL */) {
		macho_memory_purgable_purge_all();
		return KERN_SUCCESS;
	}
	if (control != 0 /* SET_STATE */ && control != 1 /* GET_STATE */)
		return KERN_INVALID_ARGUMENT;
	if (address >= mm->task_size)
		return KERN_INVALID_ADDRESS;
	if (mmap_read_lock_killable(mm))
		return KERN_ABORTED;
	vma = vma_lookup(mm, address & PAGE_MASK);
	if (!vma) {
		mmap_read_unlock(mm);
		return KERN_INVALID_ADDRESS;
	}
	if (control != 1 && !(vma->vm_flags & VM_WRITE)) {
		mmap_read_unlock(mm);
		return KERN_PROTECTION_FAILURE;
	}
	if (!macho_memory_is_purgable_vma(vma)) {
		mmap_read_unlock(mm);
		return KERN_INVALID_ARGUMENT;
	}
	backing = get_file(macho_memory_backing_file(vma->vm_file));
	mmap_read_unlock(mm);

	result = macho_memory_purgable_control_file(backing, control, state, false);
	fput(backing);
	return result;
}

long macho_vm_purgable_control_trap(struct macho_ipc *ipc, const struct pt_regs *regs)
{
	u32 target = (u32)regs->di;
	u64 address = regs->si;
	s32 control = (s32)regs->dx;
	int __user *state_ptr = (int __user *)regs->r10;
	s32 state = 0;
	u32 result;

	/* Per XNU mach_kernelrpc.c:139, return MACH_SEND_INVALID_DEST for non-self fallback. */
	if (!macho_vm_task_is_self(ipc, target))
		return MACH_SEND_INVALID_DEST;
	if (get_user(state, state_ptr))
		return KERN_INVALID_ADDRESS;
	result = macho_vm_purgable_control_mm(current->mm, address, control, &state);
	if (result == KERN_SUCCESS && put_user(state, state_ptr))
		return KERN_INVALID_ADDRESS;
	return result;
}

struct macho_vm_purgable_control_request {
	struct macho_msg_header header;
	u8 ndr[8];
	u64 address;
	s32 control;
	s32 state;
} __packed;

struct macho_vm_purgable_control_reply {
	struct macho_mig_result result;
	s32 state;
} __packed;

static_assert(sizeof(struct macho_vm_purgable_control_request) == 48);
static_assert(sizeof(struct macho_vm_purgable_control_reply) == 40);

int macho_vm_purgable_control_rpc(struct macho_ipc *ipc, const struct macho_rpc *rpc, u32 size)
{
	struct macho_vm_purgable_control_reply reply = {
		.result.header = macho_reply_header(rpc, MIG_VM_PURGABLE_CONTROL, sizeof(reply)),
	};
	struct macho_vm_purgable_control_request request;
	struct macho_task_target target;
	enum macho_port_kind required;
	s32 state;
	bool is_self;
	u32 result;

	if (rpc->source == MACH_HOST_SELF_NAME)
		return MACH_SEND_INVALID_DEST;
	if (size != sizeof(request))
		return MACH_SEND_INVALID_HEADER;
	if (macho_rpc_read(rpc, 0, &request, sizeof(request)) ||
	    memcmp(request.ndr, macho_ndr, sizeof(request.ndr)))
		return MACH_SEND_INVALID_DATA;

	required = (request.control == 1 /* GET_STATE */) ?
		   MACHO_PORT_TASK_READ : MACHO_PORT_TASK;
	result = macho_vm_target_get(ipc, rpc, 0, required, &target, &is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PURGABLE_CONTROL, result);

	state = request.state;
	result = macho_vm_purgable_control_mm(target.mm, request.address,
					      request.control, &state);
	macho_vm_target_put(&target, is_self);
	if (result)
		return macho_rpc_error(ipc, rpc, MIG_VM_PURGABLE_CONTROL, result);

	reply.state = state;
	memcpy(reply.result.ndr, macho_ndr, sizeof(reply.result.ndr));
	return macho_rpc_reply(ipc, rpc, &reply, sizeof(reply), MACHO_PORT_LOCAL, 0);
}
