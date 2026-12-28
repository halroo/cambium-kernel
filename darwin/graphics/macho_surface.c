// SPDX-License-Identifier: GPL-2.0-only OR MIT

#include <drm/drm_cache.h>
#include <linux/anon_inodes.h>
#include <linux/darwin_state.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/dma-resv.h>
#include <linux/file.h>
#include <linux/folio_batch.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/iosys-map.h>
#include <linux/kfifo.h>
#include <linux/macho_surface.h>
#include <linux/macho_surface_layout.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/scatterlist.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/swap.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <uapi/linux/macho_reims.h>

#include "macho_ipc_internal.h"
#include "macho_reims_display.h"
#include "macho_surface.h"
#include "macho_surface_event.h"

MODULE_IMPORT_NS("DMA_BUF");

#define SURFACE_MAX_BYTES		SZ_128M
/* Reserve at most a quarter of each global budget for one connection. */
#define SURFACE_CLIENT_SHARE		4
#define SURFACE_SLOT_BYTES		SZ_256K
#define SURFACE_SEED_OFFSET		12
#define SURFACE_USE_CATEGORIES		2
#define SURFACE_LOCK_READ_ONLY		1
#define SURFACE_LOCK_AVOID_SYNC		2
#define SURFACE_LOCK_OPTIONS		(SURFACE_LOCK_READ_ONLY | SURFACE_LOCK_AVOID_SYNC)
#define SURFACE_EVENT_LIMIT		4096
#define SURFACE_EVENT_VIEW_LIMIT	16384
#define SURFACE_EVENT_LISTENERS		256
#define SURFACE_EVENT_PENDING		1024
#define SURFACE_TRANSACTION_LIMIT	1024
#define SURFACE_TRANSACTION_TOTAL	16384
#define SURFACE_TRANSACTION_SKIP_READ	1
#define SURFACE_TRANSACTION_SKIP_WRITE	2
#define SURFACE_MAX_VALUES		MACHO_SURFACE_MAX_VALUES
#define SURFACE_MAX_VALUE_KEY_LEN	MACHO_SURFACE_MAX_VALUE_KEY_LEN
#define SURFACE_MAX_VALUE_BYTES		(256U * 1024U)

struct macho_surface_kv {
	struct list_head link;
	char *key;
	size_t key_len;
	u8 *obj_bytes;
	size_t obj_len;
};

struct macho_surface_dmabuf {
	struct file *pixels;
	/* The dma-buf reservation lock serializes DMA maps and kernel vmaps. */
	unsigned int users;
	struct page **pages;
	bool truncate_on_release;
};

struct macho_surface_backing {
	refcount_t refs;
	struct rcu_head rcu;
	atomic_t display_attachments;
	atomic_t port_files;
	unsigned int mappings; /* Protected by surface_account_lock. */
	struct mutex lock;
	struct file *pixels;
	struct file *metadata;
	struct folio *use_folio; /* Retained from first use through last release. */
	struct dma_buf *shmem_dmabuf;
	struct macho_surface_dmabuf *shmem_dmabuf_priv;
	/* A returned display view stays valid for the caller's backing ref. */
	struct iosys_map display_map;
	struct macho_surface_layout layout;
	unsigned long bytes;
	wait_queue_head_t wait;
	struct list_head holders; /* Active mappings, protected by lock. */
	struct list_head transactions;
	struct list_head pending_writes, deferred_writes;
	u64 write_serial;
	atomic64_t sync_sequence;
	unsigned int readers, transaction_count;
	u32 id, seed, use_count[SURFACE_USE_CATEGORIES];
	u64 generation, cpu_epoch, gpu_epoch;
	u64 dmabuf_flushed_cpu_epoch;
	bool writer, has_gpu_write;
	u32 plane_count;
	u32 cache_mode;
	u32 subsampling;
	u32 purgeable_state;
	u32 base_offset;
	struct macho_surface_plane planes[MACHO_SURFACE_MAX_PLANES];
	struct list_head values;
	u32 value_count;
	size_t value_bytes;
	u32 values_generation;
	u8 *values_dict_blob;
	u32 values_dict_size;
};

struct macho_surface {
	struct rcu_head rcu;
	struct list_head release_link, holder_link;
	struct macho_surface_client *client;
	struct macho_surface_mapping mapping;
	struct macho_surface_backing *backing;
	struct file *pixels;
	struct file *metadata;
	struct file *client_data;
	unsigned int readers;
	u8 in_use_mask;
	bool writer;
};

struct macho_surface_transaction {
	struct list_head link;
	struct macho_surface_transaction_match dependency;
};

struct macho_surface_span {
	struct file *file;
	unsigned long address;
	unsigned long size;
};

struct macho_surface_client {
	struct rcu_head rcu;
	struct macho_surface_client __rcu *mm_next;
	struct hlist_node mm_node;
	struct xarray surfaces;
	struct macho_surface_span comm_page;
	struct list_head notifiers;
	struct list_head releasing;
	spinlock_t event_lock;
	struct list_head event_listeners, event_waits;
	struct list_head event_pending, event_ready;
	struct delayed_work event_delivery;
	struct mm_struct *owner;
	unsigned long bytes;
	unsigned int count, event_listener_count, event_pending_count;
	struct pid *opener;
	u64 mapping_charges, count_refusals, byte_refusals;
	bool event_closed;
};

/* Lock ordering: event->lock nests outside client->event_lock. */
struct macho_surface_event {
	refcount_t refs;
	spinlock_t lock;
	struct file *file;
	struct folio *folio;
	wait_queue_head_t changed;
	struct list_head notifications;
	u64 value, trace_id, options;
};

struct macho_surface_event_view {
	struct file *file;
	struct mm_struct *owner;
	u64 address;
};

struct surface_event_listener {
	struct list_head link;
	struct macho_io_async async;
};

struct surface_notifier {
	struct list_head link;
	struct macho_surface_client *client;
	struct delayed_work delivery;
	DECLARE_KFIFO_PTR(ready, u32);
	struct macho_io_async async;
	u64 input[3];
};

struct surface_event_notification {
	struct list_head client_link, event_link;
	struct macho_surface_client *client;
	struct macho_surface_event *event;
	struct macho_io_async async;
	u64 words[4];
};

static atomic_t surface_event_count, surface_event_view_count;
static atomic64_t surface_event_trace_id;

struct macho_surface_file {
	const struct file_operations *shmem_ops;
	const struct vm_operations_struct *shmem_vm_ops;
	struct vm_operations_struct vm_ops;
	bool revoked;
};

static DEFINE_XARRAY_ALLOC1(surface_xa);
static DEFINE_SPINLOCK(surface_clients_lock);
static DECLARE_HASHTABLE(surface_clients_by_mm, 8);
static DEFINE_MUTEX(surface_account_lock);
static unsigned long surface_byte_limit __ro_after_init;
static unsigned int surface_slot_limit __ro_after_init;
static unsigned long surface_bytes;
static u64 surface_backing_refusals, surface_mapping_refusals;
static unsigned int surface_count, surface_mapping_count;
static atomic_t surface_transaction_count;
static u64 surface_generation;
static u32 surface_next_id = 1;

/*
 * Count mapping charges separately from published backing stores. A shared
 * backing consumes global storage once, but each client pins its full size.
 * A prepared removal still holds its charge until the final remove.
 */
static int __maybe_unused macho_surface_stats_show(struct seq_file *m, void *unused)
{
	struct macho_surface_client *client;
	unsigned int bucket;

	guard(mutex)(&surface_account_lock);
	seq_printf(m, "global bytes=%lu limit=%lu backings=%u mappings=%u slots=%u backing_refusals=%llu mapping_refusals=%llu\n",
		   surface_bytes, surface_byte_limit, surface_count, surface_mapping_count,
		   surface_slot_limit, surface_backing_refusals, surface_mapping_refusals);
	guard(spinlock)(&surface_clients_lock);
	hash_for_each(surface_clients_by_mm, bucket, client, mm_node) {
		pid_t pid = pid_vnr(client->opener);

		if (!pid)
			continue;
		seq_printf(m, "opener=%d bytes=%lu mappings=%u releasing=%zu charges=%llu count_refusals=%llu byte_refusals=%llu\n",
			   pid, client->bytes, client->count, list_count_nodes(&client->releasing),
			   client->mapping_charges, client->count_refusals, client->byte_refusals);
		if (seq_has_overflowed(m))
			break;
	}
	return 0;
}

static unsigned long surface_resident_bytes(struct file **slot)
{
	/*
	 * Pair with publication after accounting. Removal under the account
	 * mutex precedes fput. Sampling nrpages never faults shmem in.
	 */
	struct file *file = smp_load_acquire(slot);

	return file ? READ_ONCE(file->f_mapping->nrpages) << PAGE_SHIFT : 0;
}

/*
 * Keep the full walk out of the accounting and allocation paths. The account
 * mutex pins xarray entries and stabilizes mapping charges, including prepared
 * removals. Other holders are sampled independently and may overlap or change
 * during a read. Never take a backing lock under the accounting lock.
 */
static int __maybe_unused macho_surface_holders_show(struct seq_file *m, void *unused)
{
	struct holder_stats {
		unsigned long count, bytes, refs, mappings;
		unsigned long ports, displays, unclassified;
		unsigned long pixel_resident, metadata_resident, port_pixel_resident;
	} buckets[2] = {};
	struct macho_surface_backing *b;
	unsigned long id;

	scoped_guard(mutex, &surface_account_lock) {
		xa_for_each(&surface_xa, id, b) {
			struct holder_stats *s = &buckets[!!b->mappings];
			unsigned int ports = atomic_read(&b->port_files);
			unsigned int displays = atomic_read(&b->display_attachments);
			unsigned long pixels = surface_resident_bytes(&b->pixels);

			s->count++;
			s->pixel_resident += pixels;
			s->metadata_resident += surface_resident_bytes(&b->metadata);
			if (ports)
				s->port_pixel_resident += pixels;
			s->bytes += b->bytes + PAGE_SIZE;
			s->refs += refcount_read(&b->refs);
			s->mappings += b->mappings;
			s->ports += ports;
			s->displays += displays;
			if (!b->mappings && !ports && !displays)
				s->unclassified++;
		}
	}
	for (unsigned int i = 0; i < ARRAY_SIZE(buckets); i++) {
		const struct holder_stats *s = &buckets[i];

		seq_printf(m,
			   "mapped=%u backings=%lu bytes=%lu refs=%lu mappings=%lu port_files=%lu gpu_blocks=%lu renderer_files=%lu displays=%lu unclassified=%lu pixel_resident=%lu metadata_resident=%lu port_pixel_resident=%lu\n",
			   i, s->count, s->bytes, s->refs, s->mappings,
			   s->ports, 0UL, 0UL, s->displays,
			   s->unclassified, s->pixel_resident, s->metadata_resident,
			   s->port_pixel_resident);
	}
	return 0;
}

static int __init macho_surface_init(void)
{
	/*
	 * Keep the existing 1 GiB pool on small guests. On larger machines
	 * budget one eighth of RAM, capped at 4 GiB. Scale the independent
	 * object limit at the original density of 4096 slots per GiB.
	 */
	surface_byte_limit = clamp_t(unsigned long, totalram_pages() << (PAGE_SHIFT - 3),
				     SZ_1G, SZ_4G);
	surface_slot_limit = surface_byte_limit / SURFACE_SLOT_BYTES;
	proc_create_single("darwin_iosurface", 0400, NULL, macho_surface_stats_show);
	proc_create_single("darwin_iosurface_holders", 0400, NULL, macho_surface_holders_show);
	return 0;
}
device_initcall(macho_surface_init);

static int macho_surface_account(struct macho_surface_backing *backing)
{
	unsigned long bytes = backing->bytes + PAGE_SIZE;
	u32 id;
	int err;

	guard(mutex)(&surface_account_lock);
	if (surface_count >= surface_slot_limit || bytes > surface_byte_limit - surface_bytes) {
		surface_backing_refusals++;
		return -ENOSPC;
	}
	if (surface_generation == U64_MAX)
		return -EOVERFLOW;

	err = xa_alloc_cyclic(&surface_xa, &id, backing, XA_LIMIT(1, INT_MAX),
			      &surface_next_id, GFP_KERNEL);
	if (err < 0)
		return err;

	backing->id = id;
	backing->generation = ++surface_generation;
	surface_bytes += bytes;
	surface_count++;
	return 0;
}

static int macho_surface_charge_mapping(struct macho_surface_client *client,
					struct macho_surface_backing *backing)
{
	unsigned long bytes = backing->bytes + 2 * PAGE_SIZE;

	guard(mutex)(&surface_account_lock);
	if (client->count >= surface_slot_limit / SURFACE_CLIENT_SHARE) {
		client->count_refusals++;
		return -ENOSPC;
	}
	if (bytes > surface_byte_limit / SURFACE_CLIENT_SHARE - client->bytes) {
		client->byte_refusals++;
		return -ENOSPC;
	}
	if (surface_mapping_count >= surface_slot_limit ||
	    PAGE_SIZE > surface_byte_limit - surface_bytes) {
		surface_mapping_refusals++;
		return -ENOSPC;
	}

	client->mapping_charges++;
	client->bytes += bytes;
	client->count++;
	surface_bytes += PAGE_SIZE;
	backing->mappings++;
	surface_mapping_count++;
	return 0;
}

static void macho_surface_uncharge_mapping(struct macho_surface_client *client,
					   struct macho_surface_backing *backing)
{
	unsigned long bytes = backing->bytes + 2 * PAGE_SIZE;

	guard(mutex)(&surface_account_lock);
	client->bytes -= bytes;
	client->count--;
	surface_bytes -= PAGE_SIZE;
	backing->mappings--;
	surface_mapping_count--;
}

static int macho_surface_backing_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_surface_backing_ops = {
	.open = macho_surface_backing_open,
};

static vm_fault_t macho_surface_fault(struct vm_fault *vmf)
{
	struct macho_surface_file *state = vmf->vma->vm_file->private_data;

	if (unlikely(READ_ONCE(state->revoked)))
		return VM_FAULT_SIGBUS;
	return state->shmem_vm_ops->fault(vmf);
}

static vm_fault_t macho_surface_map_pages(struct vm_fault *vmf, pgoff_t start, pgoff_t end)
{
	struct macho_surface_file *state = vmf->vma->vm_file->private_data;

	if (unlikely(READ_ONCE(state->revoked)))
		return 0;
	return state->shmem_vm_ops->map_pages(vmf, start, end);
}

static int macho_surface_mmap_prepare(struct vm_area_desc *desc)
{
	struct macho_surface_file *state = desc->file->private_data;
	int err;

	if (READ_ONCE(state->revoked) || vma_desc_test(desc, VMA_EXEC_BIT))
		return -EPERM;
	vma_desc_clear_flags(desc, VMA_MAYEXEC_BIT);
	if (!(desc->file->f_mode & FMODE_WRITE))
		vma_desc_clear_flags(desc, VMA_MAYWRITE_BIT);
	vma_desc_set_flags(desc, VMA_DONTCOPY_BIT, VMA_DONTDUMP_BIT,
			   VMA_DONTEXPAND_BIT);
	err = state->shmem_ops->mmap_prepare(desc);
	if (err)
		return err;

	state->shmem_vm_ops = desc->vm_ops;
	state->vm_ops = *desc->vm_ops;
	state->vm_ops.fault = macho_surface_fault;
	if (state->vm_ops.map_pages)
		state->vm_ops.map_pages = macho_surface_map_pages;
	desc->vm_ops = &state->vm_ops;
	return 0;
}

static int macho_surface_mapping_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static const struct file_operations macho_surface_mapping_ops = {
	.mmap_prepare = macho_surface_mmap_prepare,
	.get_unmapped_area = shmem_get_unmapped_area,
	.release = macho_surface_mapping_release,
};

static struct file *macho_surface_backing_file(const char *name, unsigned long size)
{
	struct file *file;
	struct inode *inode;

	/*
	 * Charge shmem pages as they are instantiated. Surface reservations
	 * bound the full mapped sizes, including pages not yet faulted in.
	 */
	file = shmem_file_setup(name, size, mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(file))
		return file;

	inode = file_inode(file);
	inode->i_fop = &macho_surface_backing_ops;
	inode->i_flags |= S_IMMUTABLE;
	return file;
}

static struct file *macho_surface_clone_file(struct file *backing, bool write)
{
	struct macho_surface_file *state;
	struct file *file;

	state = kzalloc_obj(*state);
	if (!state)
		return ERR_PTR(-ENOMEM);
	file = alloc_file_clone(backing, write ? O_RDWR : O_RDONLY,
				&macho_surface_mapping_ops);
	if (IS_ERR(file)) {
		kfree(state);
		return file;
	}
	state->shmem_ops = backing->f_op;
	file->private_data = state;
	return file;
}

const struct macho_surface_layout *macho_surface_info(struct macho_surface_backing *backing,
						      u32 *id, u64 *generation)
{
	if (id)
		*id = backing->id;
	if (generation)
		*generation = backing->generation;
	return &backing->layout;
}

static int macho_surface_map_perm(struct file *file, unsigned long size,
				  unsigned long *out_prot)
{
	unsigned long prot = PROT_READ | ((file->f_mode & FMODE_WRITE) ? PROT_WRITE : 0);
	int err;

	err = security_mmap_file(file, prot, MAP_SHARED);
	if (err)
		return err;
	err = fsnotify_mmap_perm(file, prot, 0, size);
	if (err)
		return err;
	*out_prot = prot;
	return 0;
}

static int macho_surface_map_one(struct file *file, unsigned long size, u64 *address)
{
	struct mm_struct *mm = current->mm;
	unsigned long mapped, populate = 0, prot;
	LIST_HEAD(uf);
	int err;

	err = macho_surface_map_perm(file, size, &prot);
	if (err)
		return err;
	if (mmap_write_lock_killable(mm))
		return -EINTR;
	mapped = do_mmap(file, 0, size, prot, MAP_SHARED, EMPTY_VMA_FLAGS,
			 0, &populate, &uf);
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (IS_ERR_VALUE(mapped))
		return (int)mapped;
	if (unlikely(populate))
		mm_populate(mapped, populate);
	*address = mapped;
	return 0;
}

static bool macho_surface_span_intact(struct mm_struct *owner,
				      const struct macho_surface_span *span)
{
	struct vm_area_struct *vma;

	if (!span->file || !span->address)
		return false;
	vma = vma_lookup(owner, span->address);
	return vma && vma->vm_file == span->file && vma->vm_start == span->address &&
	       vma->vm_end - vma->vm_start == span->size && !userfaultfd_armed(vma);
}

/* Share a TLB gather only across touching, independently verified mappings. */
static void macho_surface_unmap_locked(struct mm_struct *owner,
				       const struct macho_surface_span *spans,
				       unsigned int nspans, struct list_head *uf)
{
	unsigned int i = 0;

	while (i < nspans) {
		const struct macho_surface_span *span = &spans[i];
		unsigned long start, end;
		unsigned int first = i++;

		if (!macho_surface_span_intact(owner, span))
			continue;
		start = span->address;
		end = start + span->size;
		while (i < nspans) {
			span = &spans[i];
			if (span->address != end && span->address + span->size != start)
				break;
			if (!macho_surface_span_intact(owner, span))
				break;
			start = min(start, span->address);
			end = max(end, span->address + span->size);
			i++;
		}
		/* A sealed neighbour must not prevent removal of the other spans. */
		if (do_munmap(owner, start, end - start, uf) && i > first + 1)
			for (unsigned int j = first; j < i; j++)
				do_munmap(owner, spans[j].address, spans[j].size, uf);
	}
}

static void macho_surface_zap_aliases_locked(struct mm_struct *owner, struct file *file)
{
	struct vm_area_struct *batch[16];
	struct address_space *mapping;
	struct vm_area_struct *vma;
	unsigned int count = 0;
	bool overflow = false;

	/* Moved, split or sealed aliases may remain in the owner's mm. */
	mapping = file->f_mapping;
	if (mapping && mapping_mapped(mapping)) {
		i_mmap_lock_read(mapping);
		mapping_rmap_tree_foreach(vma, mapping, 0, ULONG_MAX) {
			if (vma->vm_mm != owner || vma->vm_file != file)
				continue;
			if (count < ARRAY_SIZE(batch)) {
				batch[count++] = vma;
			} else {
				overflow = true;
				break;
			}
		}
		i_mmap_unlock_read(mapping);

		if (unlikely(overflow)) {
			VMA_ITERATOR(vmi, owner, 0);

			for_each_vma(vmi, vma) {
				if (vma->vm_file != file)
					continue;
				vma_start_write(vma);
				zap_vma_range(vma, vma->vm_start, vma->vm_end - vma->vm_start);
			}
		} else {
			for (unsigned int i = 0; i < count; i++) {
				vma = batch[i];
				vma_start_write(vma);
				zap_vma_range(vma, vma->vm_start, vma->vm_end - vma->vm_start);
			}
		}
	}
}

static void macho_surface_revoke_spans(struct mm_struct *owner,
				       const struct macho_surface_span *spans,
				       unsigned int nspans)
{
	bool any_mapped = false;
	LIST_HEAD(uf);

	for (unsigned int i = 0; i < nspans; i++) {
		struct macho_surface_file *state;

		if (!spans[i].file)
			continue;
		state = spans[i].file->private_data;
		WRITE_ONCE(state->revoked, true);
		if (spans[i].address)
			any_mapped = true;
	}

	if (any_mapped && mmget_not_zero(owner)) {
		mmap_write_lock(owner);
		macho_surface_unmap_locked(owner, spans, nspans, &uf);
		for (unsigned int i = 0; i < nspans; i++) {
			if (spans[i].file && spans[i].address)
				macho_surface_zap_aliases_locked(owner, spans[i].file);
		}
		mmap_write_unlock(owner);
		userfaultfd_unmap_complete(owner, &uf);
		mmput_async(owner);
	}

	for (unsigned int i = 0; i < nspans; i++) {
		if (spans[i].file)
			fput(spans[i].file);
	}
}

/*
 * Temporary selector 32 stub. Only the user pointer is known. Supply an
 * empty, read-only page per connection pending a contract for its contents,
 * permissions and lifetime. The IPC namespace lock serializes these calls.
 */
int macho_surface_comm_page(struct macho_surface_client *client, u64 *address)
{
	struct macho_surface_span *span = &client->comm_page;
	struct file *backing, *file;
	int err;

	if (current->mm != client->owner)
		return -EPERM;
	if (span->file) {
		struct vm_area_struct *vma;
		bool valid;

		mmap_read_lock(client->owner);
		vma = vma_lookup(client->owner, span->address);
		valid = vma && vma->vm_file == span->file && !vma->vm_pgoff &&
			vma->vm_start == span->address && (vma->vm_flags & VM_READ);
		mmap_read_unlock(client->owner);
		if (valid) {
			*address = span->address;
			return 0;
		}
		/* Only revoke mappings of our own file, never a replacement. */
		macho_surface_revoke_spans(client->owner, span, 1);
		*span = (struct macho_surface_span) {};
	}

	backing = macho_surface_backing_file("darwin-iosurface-comm", PAGE_SIZE);
	if (IS_ERR(backing))
		return PTR_ERR(backing);
	file = macho_surface_clone_file(backing, false);
	fput(backing);
	if (IS_ERR(file))
		return PTR_ERR(file);
	err = macho_surface_map_one(file, PAGE_SIZE, address);
	if (err) {
		fput(file);
		return err;
	}
	*span = (struct macho_surface_span) { file, *address, PAGE_SIZE };
	return 0;
}

static void surface_event_free_notification(struct surface_event_notification *notification)
{
	macho_send_drop(notification->async.wake);
	macho_surface_event_put(notification->event);
	kfree(notification);
}

static void surface_event_discard_notifications(struct list_head *list)
{
	struct surface_event_notification *notification, *next;

	list_for_each_entry_safe(notification, next, list, client_link)
		surface_event_free_notification(notification);
}

struct macho_surface_event *macho_surface_event_get(struct macho_surface_event *event)
{
	refcount_inc(&event->refs);
	return event;
}

void macho_surface_event_put(void *object)
{
	struct macho_surface_event *event = object;

	if (!event || !refcount_dec_and_test(&event->refs))
		return;
	WARN_ON_ONCE(!list_empty(&event->notifications));
	if (event->folio)
		folio_put(event->folio);
	fput(event->file);
	atomic_dec(&surface_event_count);
	kfree(event);
}

u64 macho_surface_event_read(const struct macho_surface_event *event)
{
	return smp_load_acquire(&event->value);
}

u64 macho_surface_event_options(const struct macho_surface_event *event)
{
	return event->options;
}

struct file *macho_surface_event_value_file(struct macho_surface_event *event)
{
	return get_file(event->file);
}

__poll_t macho_surface_event_poll(struct macho_surface_event *event, struct file *file,
				  struct poll_table_struct *wait, u64 observed)
{
	poll_wait(file, &event->changed, wait);
	return macho_surface_event_read(event) != observed ? EPOLLIN | EPOLLRDNORM : 0;
}

struct macho_surface_event *macho_surface_event_from_endpoint(const struct macho_endpoint *endpoint)
{
	if (endpoint && endpoint->kobject_kind == MACHO_PORT_IO_SURFACE_EVENT)
		return endpoint->kobject;
	return NULL;
}

static struct macho_endpoint *surface_event_reference(struct macho_ipc *ipc, u32 name)
{
	struct macho_ipc_port *right;

	lockdep_assert_held(&ipc->lock);
	right = macho_port_find(ipc, name);
	if (!right || !right->refs || right->send_once || right->receive ||
	    !macho_surface_event_from_endpoint(right->endpoint))
		return NULL;
	return right->endpoint;
}

struct macho_surface_event *macho_surface_event_find(struct macho_ipc *ipc, u32 name)
{
	return macho_surface_event_from_endpoint(surface_event_reference(ipc, name));
}

struct macho_endpoint *macho_surface_event_hold(struct macho_ipc *ipc, u32 name)
{
	return macho_send_hold(surface_event_reference(ipc, name));
}

void macho_surface_event_unmap(struct macho_surface_event_view *view)
{
	struct macho_surface_span span;

	if (!view)
		return;
	span = (struct macho_surface_span) {
		.file = view->file,
		.address = view->address,
		.size = PAGE_SIZE,
	};
	macho_surface_revoke_spans(view->owner, &span, 1);
	mmdrop(view->owner);
	atomic_dec(&surface_event_view_count);
	kfree(view);
}

static int surface_event_map(struct macho_ipc_port *right, struct macho_surface_event *event)
{
	struct macho_surface_event_view *view __free(kfree) = NULL;
	struct file *file;
	int error = -ENOSPC;

	if (right->surface_event_view)
		return 0;
	if (atomic_inc_return(&surface_event_view_count) > SURFACE_EVENT_VIEW_LIMIT)
		goto uncharge;
	view = kzalloc_obj(*view, GFP_KERNEL_ACCOUNT);
	if (!view) {
		error = -ENOMEM;
		goto uncharge;
	}
	file = macho_surface_clone_file(event->file, false);
	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		goto uncharge;
	}
	error = macho_surface_map_one(file, PAGE_SIZE, &view->address);
	if (error) {
		fput(file);
		goto uncharge;
	}
	view->file = file;
	view->owner = current->mm;
	mmgrab(view->owner);
	right->surface_event_view = no_free_ptr(view);
	return 0;
uncharge:
	atomic_dec(&surface_event_view_count);
	return error;
}

static void surface_event_reference_release(void *object);

int macho_surface_event_create(struct macho_ipc *ipc, u64 options, u64 *reply)
{
	struct macho_surface_event *event;
	struct macho_endpoint *endpoint;
	struct macho_ipc_port *right;
	struct folio *folio = NULL;
	struct file *file;
	int error = -ENOSPC;
	u32 name;

	lockdep_assert_held(&ipc->lock);
	if (options > 1)
		return -EINVAL;
	if (atomic_inc_return(&surface_event_count) > SURFACE_EVENT_LIMIT)
		goto uncharge;
	event = kzalloc_obj(*event, GFP_KERNEL_ACCOUNT);
	if (!event) {
		error = -ENOMEM;
		goto uncharge;
	}
	file = macho_surface_backing_file("darwin-iosurface-event", PAGE_SIZE);
	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		goto free_event;
	}
	error = shmem_get_folio(file_inode(file), 0, PAGE_SIZE, &folio, SGP_CACHE);
	if (error) {
		fput(file);
		goto free_event;
	}
	folio_mark_dirty(folio);
	mapping_set_unevictable(file->f_mapping);
	folio_unlock(folio);

	endpoint = macho_endpoint_alloc();
	if (!endpoint) {
		error = -ENOMEM;
		folio_put(folio);
		fput(file);
		goto free_event;
	}
	refcount_set(&event->refs, 1);
	spin_lock_init(&event->lock);
	INIT_LIST_HEAD(&event->notifications);
	init_waitqueue_head(&event->changed);
	event->file = file;
	event->folio = folio;
	event->options = options;
	event->trace_id = atomic64_inc_return(&surface_event_trace_id);
	endpoint->kobject_kind = MACHO_PORT_IO_SURFACE_EVENT;
	endpoint->kobject_release = surface_event_reference_release;
	endpoint->kobject = event;
	name = macho_endpoint_name_locked(ipc, endpoint, false, false);
	if (name) {
		right = macho_port_find(ipc, name);
		error = surface_event_map(right, event);
		if (error) {
			macho_port_remove(ipc, right, name);
		} else {
			reply[0] = name;
			reply[1] = right->surface_event_view->address;
		}
	}
	macho_endpoint_put(endpoint);
	return error;
free_event:
	kfree(event);
uncharge:
	atomic_dec(&surface_event_count);
	return error;
}

int macho_surface_event_query(struct macho_ipc_port *right, struct macho_surface_event *event,
			      u64 *reply)
{
	int error;

	error = surface_event_map(right, event);
	if (error)
		return error;
	reply[0] = macho_surface_event_read(event);
	reply[1] = right->surface_event_view->address;
	reply[2] = event->trace_id;
	reply[3] = event->options;
	return 0;
}

static void surface_event_queue_notification(struct surface_event_notification *notification)
{
	struct macho_surface_client *client = notification->client;

	lockdep_assert_held(&client->event_lock);
	if (!client->event_closed) {
		list_move_tail(&notification->client_link, &client->event_ready);
		queue_delayed_work(system_percpu_wq, &client->event_delivery, 0);
	}
}

static int surface_event_publish(struct macho_surface_event *event, u64 value)
{
	struct surface_event_notification *notification, *next;
	void *page;

	if (!event->options && value <= macho_surface_event_read(event))
		return 0;
	scoped_guard(spinlock, &event->lock) {
		if (value == event->value || (!event->options && value < event->value))
			break;
		page = kmap_local_folio(event->folio, 0);
		smp_store_release((u64 *)page, value);
		kunmap_local(page);
		smp_store_release(&event->value, value);
		wake_up_all(&event->changed);
		list_for_each_entry_safe(notification, next, &event->notifications, event_link) {
			if (value < notification->words[2])
				continue;
			list_del_init(&notification->event_link);
			scoped_guard(spinlock, &notification->client->event_lock)
				surface_event_queue_notification(notification);
		}
	}
	return 0;
}

static void surface_event_reference_release(void *object)
{
	struct macho_surface_event *event = object;

	/* IOSurfaceSharedEventReference::free signals all remaining thresholds. */
	if (refcount_read(&event->refs) > 1)
		surface_event_publish(event, U64_MAX);
	macho_surface_event_put(event);
}

int macho_surface_event_publish(struct macho_surface_event *event, u64 value)
{
	return surface_event_publish(event, value);
}

int macho_surface_event_signal(struct macho_surface_event *event, u64 value)
{
	return surface_event_publish(event, value);
}

void macho_surface_event_wait_begin(struct macho_surface_client *client,
				    struct macho_endpoint *reference,
				    struct macho_surface_event_wait *wait)
{
	guard(spinlock)(&client->event_lock);
	wait->client = client;
	wait->reference = reference;
	list_add_tail(&wait->link, &client->event_waits);
}

static int surface_event_end_wait(struct macho_surface_event_wait *wait, int error)
{
	scoped_guard(spinlock, &wait->client->event_lock) {
		if (wait->cancelled)
			error = -EBADF;
		list_del_init(&wait->link);
	}
	macho_send_drop(wait->reference);
	wait->reference = NULL;
	wait->client = NULL;
	if (error == -ERESTARTSYS)
		return -EINTR;
	return error == -ETIME ? -ETIMEDOUT : error;
}

int macho_surface_event_wait_finish(struct macho_surface_event_wait *wait,
				    u64 value, u32 timeout_ms)
{
	struct macho_surface_event *event = macho_surface_event_from_endpoint(wait->reference);
	int error;

	error = wait_event_interruptible_hrtimeout(event->changed,
			macho_surface_event_read(event) >= value || READ_ONCE(wait->cancelled),
			ms_to_ktime(timeout_ms));
	return surface_event_end_wait(wait, error);
}

int macho_surface_event_wait_value(struct macho_surface_event *event,
				   u64 target_value, u64 timeout_ms)
{
	int error;

	if (!event)
		return -EINVAL;
	if (macho_surface_event_read(event) >= target_value)
		return 0;
	if (!timeout_ms)
		return -ETIMEDOUT;
	if (timeout_ms >= U64_MAX / NSEC_PER_MSEC)
		error = wait_event_interruptible(event->changed,
				macho_surface_event_read(event) >= target_value);
	else
		error = wait_event_interruptible_hrtimeout(event->changed,
				macho_surface_event_read(event) >= target_value,
				ms_to_ktime(timeout_ms));
	if (error == -ERESTARTSYS)
		return -EINTR;
	return error == -ETIME ? -ETIMEDOUT : error;
}

/*
 * A direct command may have been scheduled before Vulkan has installed
 * its fence, and host mirror merges can outlive that fence. Do not put
 * this dependency on dma_resv: the producer would wait on itself.
 */
struct macho_surface_write {
	struct list_head link;
	struct macho_surface_backing *backing;
	u64 serial;
	/* The sync file retires all of its reservations before release. */
	struct reims_iogpu_sync *owner;
};

struct macho_surface_write *macho_surface_begin_write(struct macho_surface_backing *backing,
						    struct reims_iogpu_sync *sync, bool deferred)
{
	struct macho_surface_write *write = kmalloc_obj(*write, GFP_KERNEL_ACCOUNT);

	if (!write)
		return ERR_PTR(-ENOMEM);
	write->backing = macho_surface_get(backing);
	write->owner = sync;
	guard(mutex)(&backing->lock);
	write->serial = ++backing->write_serial;
	list_add_tail(&write->link,
		      deferred ? &backing->deferred_writes : &backing->pending_writes);
	return write;
}

static bool surface_write_prefix_done(struct list_head *writes, u64 through)
{
	struct macho_surface_write *first;

	first = list_first_entry_or_null(writes, struct macho_surface_write, link);
	return !first || first->serial > through;
}

static bool surface_writes_done_locked(struct macho_surface_backing *backing, u64 through,
				       bool scanout)
{
	lockdep_assert_held(&backing->lock);
	/* Displaying the current frame can itself unblock an external producer. */
	return surface_write_prefix_done(&backing->pending_writes, through) &&
	       (scanout || surface_write_prefix_done(&backing->deferred_writes, through));
}

static bool surface_writes_done(struct macho_surface_backing *backing, u64 through, bool scanout)
{
	guard(mutex)(&backing->lock);
	return surface_writes_done_locked(backing, through, scanout);
}

int macho_surface_wait_write_transactions(struct macho_surface_backing *backing,
					  u32 timeout_ms)
{
	struct macho_surface_transaction_query query = {};
	ktime_t deadline;
	u64 through = 0;
	int err;

	if (!backing)
		return 0;
	/* Later submissions must not extend this frame's wait indefinitely. */
	deadline = ktime_add_ms(ktime_get(), timeout_ms);
	scoped_guard(mutex, &backing->lock) {
		if (!list_empty(&backing->pending_writes))
			through = backing->write_serial;
	}
	if (through) {
		err = wait_event_interruptible_hrtimeout(backing->wait,
				surface_writes_done(backing, through, true),
				ktime_sub(deadline, ktime_get()));
		if (err)
			return err == -ETIME ? -ETIMEDOUT :
			       (err == -ERESTARTSYS ? -EINTR : err);
	}
	err = macho_surface_query_transactions(backing, U64_MAX,
					       SURFACE_TRANSACTION_SKIP_READ,
					       true, &query);
	if (err || !query.written)
		return err;

	for (u32 i = 0; i < query.written; i++) {
		const struct macho_surface_transaction_match *dep = &query.matches[i];
		struct macho_surface_event *event =
			macho_surface_event_from_endpoint(dep->reference);
		ktime_t rem;

		if (!event || macho_surface_event_read(event) >= dep->threshold)
			continue;
		rem = ktime_sub(deadline, ktime_get());
		if (rem <= 0) {
			err = -ETIMEDOUT;
			break;
		}
		err = wait_event_interruptible_hrtimeout(event->changed,
				macho_surface_event_read(event) >= dep->threshold,
				rem);
		if (err) {
			err = err == -ETIME ? -ETIMEDOUT :
			      (err == -ERESTARTSYS ? -EINTR : err);
			break;
		}
	}
	macho_surface_prune_transactions(backing);
	macho_surface_put_transaction_query(&query);
	return err;
}

static void surface_event_deliver(struct work_struct *work)
{
	struct macho_surface_client *client = container_of(to_delayed_work(work),
							   struct macho_surface_client,
							   event_delivery);
	struct surface_event_notification *notification;
	int error;

	for (;;) {
		scoped_guard(spinlock, &client->event_lock) {
			if (client->event_closed || list_empty(&client->event_ready))
				return;
			notification = list_first_entry(&client->event_ready,
							struct surface_event_notification,
							client_link);
			list_del_init(&notification->client_link);
		}

		/* Never acquire a Mach endpoint lock while holding client->event_lock. */
		error = macho_io_async_send(&notification->async, client->owner, KERN_SUCCESS,
					    notification->words, ARRAY_SIZE(notification->words));
		scoped_guard(spinlock, &client->event_lock) {
			if (!client->event_closed && (error == -ENOMEM || error == MACH_SEND_NO_BUFFER)) {
				list_add_tail(&notification->client_link, &client->event_ready);
				mod_delayed_work(system_percpu_wq, &client->event_delivery, 1);
				return;
			}
			if (client->event_pending_count)
				client->event_pending_count--;
		}
		surface_event_free_notification(notification);
	}
}

/*
 * A registration owns its wake right until cancellation has drained the
 * worker. Only IDs cross the workqueue boundary, never borrowed mappings.
 */
static void surface_notifier_deliver(struct work_struct *work)
{
	struct surface_notifier *notifier = container_of(to_delayed_work(work),
							 struct surface_notifier, delivery);
	struct macho_surface_client *client = notifier->client;
	u64 words[2] = {};
	u32 id;
	int error;

	for (;;) {
		scoped_guard(spinlock, &client->event_lock) {
			if (client->event_closed || list_empty(&notifier->link) ||
			    !kfifo_peek(&notifier->ready, &id))
				return;
		}

		/*
		 * IOAsyncCallback2 receives the surface ID in args[1].
		 * TODO: result and args[0] are unverified zero placeholders.
		 */
		words[1] = id;
		error = macho_io_async_send(&notifier->async, client->owner, KERN_SUCCESS,
					    words, ARRAY_SIZE(words));
		scoped_guard(spinlock, &client->event_lock) {
			if (client->event_closed || list_empty(&notifier->link))
				return;
			if (error == -ENOMEM || error == MACH_SEND_NO_BUFFER) {
				mod_delayed_work(system_percpu_wq, &notifier->delivery, 1);
				return;
			}
			kfifo_skip(&notifier->ready);
		}
	}
}

/*
 * backing->lock pins each mapping and its client. A final port fput can
 * run in another task, without any IPC namespace lock. Nest event_lock
 * inside backing->lock and leave all endpoint operations to the worker.
 */
static void surface_notify_unused(struct macho_surface_backing *backing)
{
	struct macho_surface *surface;

	lockdep_assert_held(&backing->lock);
	list_for_each_entry(surface, &backing->holders, holder_link) {
		struct macho_surface_client *client = surface->client;
		struct surface_notifier *notifier;

		if (list_empty(&client->notifiers))
			continue;
		guard(spinlock)(&client->event_lock);
		if (client->event_closed)
			continue;
		list_for_each_entry(notifier, &client->notifiers, link) {
			if (!kfifo_put(&notifier->ready, backing->id)) {
				pr_warn_ratelimited("darwin: IOSurface notifier queue full, dropped ID %u\n",
						    backing->id);
				continue;
			}
			if (kfifo_len(&notifier->ready) == 1)
				queue_delayed_work(system_percpu_wq, &notifier->delivery, 0);
		}
	}
}

/* Selectors 17/18 use a namespace separate from shared-event listeners. */
int macho_surface_notifier_register(struct macho_surface_client *client,
				    const struct macho_io_async *async, const u64 *input)
{
	struct surface_notifier *notifier;
	int err;

	notifier = kmalloc_obj(*notifier, GFP_KERNEL_ACCOUNT);
	if (!notifier)
		return -ENOMEM;
	/* Reserve bounded queue space here, never allocate on last use. */
	err = kfifo_alloc(&notifier->ready, SURFACE_EVENT_PENDING, GFP_KERNEL_ACCOUNT);
	if (err) {
		kfree(notifier);
		return err;
	}
	notifier->client = client;
	INIT_DELAYED_WORK(&notifier->delivery, surface_notifier_deliver);
	notifier->async = *async;
	notifier->async.wake = macho_make_send_hold(async->wake);
	memcpy(notifier->input, input, sizeof(notifier->input));
	scoped_guard(spinlock, &client->event_lock)
		list_add(&notifier->link, &client->notifiers);
	return 0;
}

static void surface_notifier_destroy(struct surface_notifier *notifier)
{
	scoped_guard(spinlock, &notifier->client->event_lock)
		list_del_init(&notifier->link);
	cancel_delayed_work_sync(&notifier->delivery);
	kfifo_free(&notifier->ready);
	macho_send_drop(notifier->async.wake);
	kfree(notifier);
}

void macho_surface_notifier_invalidate(struct macho_surface_client *client, u64 context)
{
	struct surface_notifier *notifier;

	list_for_each_entry(notifier, &client->notifiers, link) {
		if (notifier->input[1] == context) {
			surface_notifier_destroy(notifier);
			return;
		}
	}
}

static struct surface_event_listener *surface_event_listener_find(struct macho_surface_client *client,
								  u64 token)
{
	struct surface_event_listener *listener;

	list_for_each_entry(listener, &client->event_listeners, link)
		if (listener->async.references[2] == token)
			return listener;
	return NULL;
}

int macho_surface_event_add_listener(struct macho_surface_client *client,
				     const struct macho_io_async *async)
{
	struct surface_event_listener *listener;

	if (surface_event_listener_find(client, async->references[2]))
		return -EINVAL;
	if (client->event_listener_count >= SURFACE_EVENT_LISTENERS)
		return -ENOSPC;
	listener = kzalloc_obj(*listener, GFP_KERNEL_ACCOUNT);
	if (!listener)
		return -ENOMEM;
	listener->async = *async;
	listener->async.wake = macho_send_hold(async->wake);
	list_add_tail(&listener->link, &client->event_listeners);
	client->event_listener_count++;
	return 0;
}

static void surface_event_listener_destroy(struct macho_surface_client *client,
					   struct surface_event_listener *listener)
{
	list_del(&listener->link);
	client->event_listener_count--;
	macho_send_drop(listener->async.wake);
	kfree(listener);
}

int macho_surface_event_remove_listener(struct macho_surface_client *client, u64 token)
{
	struct surface_event_listener *listener = surface_event_listener_find(client, token);

	if (!listener)
		return -EINVAL;
	surface_event_listener_destroy(client, listener);
	return 0;
}

int macho_surface_event_notify(struct macho_surface_client *client,
			       struct macho_surface_event *event, const u64 *args)
{
	struct surface_event_listener *listener = surface_event_listener_find(client, args[1]);
	struct surface_event_notification *notification;

	if (!listener)
		return -EINVAL;
	notification = kzalloc_obj(*notification, GFP_KERNEL_ACCOUNT);
	if (!notification)
		return -ENOMEM;
	notification->client = client;
	notification->event = macho_surface_event_get(event);
	/* An armed notification owns its wake right after listener removal. */
	notification->async = listener->async;
	notification->async.wake = macho_send_hold(listener->async.wake);
	notification->words[0] = args[3];
	notification->words[1] = args[2];
	notification->words[2] = args[4];
	notification->words[3] = args[4] >> 32;
	scoped_guard(spinlock, &event->lock) {
		scoped_guard(spinlock, &client->event_lock) {
			if (!client->event_closed &&
			    client->event_pending_count < SURFACE_EVENT_PENDING) {
				client->event_pending_count++;
				if (event->value >= args[4]) {
					INIT_LIST_HEAD(&notification->event_link);
					list_add_tail(&notification->client_link,
						      &client->event_ready);
					queue_delayed_work(system_percpu_wq,
							   &client->event_delivery, 0);
				} else {
					list_add_tail(&notification->client_link,
						      &client->event_pending);
					list_add_tail(&notification->event_link,
						      &event->notifications);
				}
				return 0;
			}
		}
	}
	surface_event_free_notification(notification);
	return -ENOSPC;
}

static void macho_surface_truncate(struct file *file)
{
	struct inode *inode;

	if (!file)
		return;

	inode = file_inode(file);
	inode_lock(inode);
	i_size_write(inode, 0);
	unmap_mapping_range(file->f_mapping, 0, 0, 1);
	shmem_truncate_range(inode, 0, (uoff_t)-1);
	unmap_mapping_range(file->f_mapping, 0, 0, 1);
	inode_unlock(inode);
	fput(file);
}

struct macho_surface_backing *macho_surface_get(struct macho_surface_backing *backing)
{
	if (backing)
		refcount_inc(&backing->refs);
	return backing;
}

static void surface_transactions_free(struct list_head *transactions)
{
	struct macho_surface_transaction *transaction, *next;

	list_for_each_entry_safe(transaction, next, transactions, link) {
		macho_send_drop(transaction->dependency.reference);
		kfree(transaction);
		atomic_dec(&surface_transaction_count);
	}
}

void macho_surface_display_attach(struct macho_surface_backing *backing)
{
	if (backing)
		atomic_inc(&backing->display_attachments);
}

void macho_surface_display_detach(struct macho_surface_backing *backing)
{
	if (backing)
		atomic_dec(&backing->display_attachments);
}

static void surface_values_free_list(struct list_head *values)
{
	struct macho_surface_kv *kv, *next;

	if (!values->next)
		return;
	list_for_each_entry_safe(kv, next, values, link) {
		list_del(&kv->link);
		kfree(kv->key);
		kfree(kv->obj_bytes);
		kfree(kv);
	}
}

void macho_surface_put(struct macho_surface_backing *backing)
{
	if (!backing || !refcount_dec_and_test(&backing->refs))
		return;

	scoped_guard(mutex, &surface_account_lock) {
		xa_erase(&surface_xa, backing->id);
		surface_bytes -= backing->bytes + PAGE_SIZE;
		surface_count--;
	}
	surface_transactions_free(&backing->transactions);
	surface_values_free_list(&backing->values);
	kfree(backing->values_dict_blob);
	if (backing->shmem_dmabuf) {
		unmap_mapping_range(backing->pixels->f_mapping, 0, 0, 1);
		if (iosys_map_is_set(&backing->display_map))
			dma_buf_vunmap_unlocked(backing->shmem_dmabuf, &backing->display_map);
		WRITE_ONCE(backing->shmem_dmabuf_priv->truncate_on_release, true);
		fput(backing->pixels);
		backing->pixels = NULL;
		dma_buf_put(backing->shmem_dmabuf);
	} else {
		macho_surface_truncate(backing->pixels);
	}
	macho_surface_truncate(backing->metadata);
	kfree_rcu(backing, rcu);
}

static void macho_surface_sync_changed(struct macho_surface_backing *backing)
{
	atomic64_inc(&backing->sync_sequence);
	wake_up_all(&backing->wait);
}

static void macho_surface_writer_done(struct macho_surface_backing *backing)
{
	lockdep_assert_held(&backing->lock);
	backing->writer = false;
	macho_surface_sync_changed(backing);
}

/*
 * Hold the metadata folio while any use is outstanding. The last release
 * (including file teardown) must be able to publish zero without allocating
 * memory or reading a swapped-out page. Only backing->lock writers touch
 * this aligned pair of counts.
 */
static int macho_surface_write_use_count(struct macho_surface_backing *backing)
{
	u64 packed = ((u64)backing->use_count[1] << 32) | backing->use_count[0];
	struct folio *folio = backing->use_folio;
	void *metadata;
	int err;

	lockdep_assert_held(&backing->lock);
	if (!folio) {
		mapping_set_unevictable(backing->metadata->f_mapping);
		err = shmem_get_folio(file_inode(backing->metadata), 0, PAGE_SIZE,
				      &folio, SGP_CACHE);
		if (err) {
			mapping_clear_unevictable(backing->metadata->f_mapping);
			return err;
		}
		folio_mark_dirty(folio);
		folio_unlock(folio);
		backing->use_folio = folio;
	}
	metadata = kmap_local_folio(folio, 0);
	smp_store_release((u64 *)(metadata + MACHO_SURFACE_META_USE_COUNT_OFFSET), packed);
	kunmap_local(metadata);
	if (!packed) {
		backing->use_folio = NULL;
		mapping_clear_unevictable(backing->metadata->f_mapping);
		if (folio_test_unevictable(folio)) {
			struct folio_batch batch;

			folio_batch_init(&batch);
			folio_batch_add(&batch, folio);
			check_move_unevictable_folios(&batch);
		}
		folio_put(folio);
	}
	return 0;
}

static int macho_surface_acquire_use(struct macho_surface_backing *backing, u32 category)
{
	int err;

	lockdep_assert_held(&backing->lock);
	if (backing->use_count[category] == U32_MAX)
		return -EOVERFLOW;
	backing->use_count[category]++;
	err = macho_surface_write_use_count(backing);
	if (err)
		backing->use_count[category]--;
	return err;
}

static void macho_surface_release_uses(struct macho_surface_backing *backing, u8 mask)
{
	lockdep_assert_held(&backing->lock);
	for (unsigned int cat = 0; cat < SURFACE_USE_CATEGORIES; cat++) {
		if (mask & BIT(cat))
			backing->use_count[cat]--;
	}
	macho_surface_write_use_count(backing);
	/* Only ordinary uses have a known notification contract. */
	if ((mask & BIT(0)) && !backing->use_count[0])
		surface_notify_unused(backing);
}

static int macho_surface_port_open(struct inode *inode, struct file *file)
{
	return -EPERM;
}

static int macho_surface_port_release(struct inode *inode, struct file *file)
{
	struct macho_surface_backing *backing = file->private_data;

	if (!backing)
		return 0;
	scoped_guard(mutex, &backing->lock) {
		atomic_dec(&backing->port_files);
		macho_surface_release_uses(backing, BIT(0));
	}
	macho_surface_put(backing);
	return 0;
}

/* A transferable surface capability, never a descriptor for its backing file. */
static const struct file_operations macho_surface_port_ops = {
	.open = macho_surface_port_open,
	.release = macho_surface_port_release,
};

bool macho_is_surface_port(const struct file *file)
{
	return file && file->f_op == &macho_surface_port_ops;
}

struct file *macho_surface_port_file(struct macho_surface_backing *backing)
{
	struct file *file;
	int err;

	/*
	 * Each exported capability contributes one ordinary use, independent
	 * of the exporting client's own traps. Copied and in-flight rights
	 * share this file and keep that use until the final right is gone.
	 */
	file = anon_inode_getfile("[darwin-iosurface]", &macho_surface_port_ops, NULL, O_RDONLY);
	if (IS_ERR(file))
		return file;
	scoped_guard(mutex, &backing->lock) {
		err = macho_surface_acquire_use(backing, 0);
		if (!err) {
			atomic_inc(&backing->port_files);
			file->private_data = backing;
		}
	}
	if (err) {
		fput(file);
		return ERR_PTR(err);
	}
	return file;
}

static void macho_surface_free(struct macho_surface_client *client,
			       struct macho_surface *surface)
{
	struct macho_surface_backing *backing = surface->backing;
	struct file *client_data = surface->client_data;
	const struct macho_surface_span spans[3] = {
		/* The two single pages often share a gap away from the pixel buffer. */
		{ surface->metadata, surface->mapping.metadata_address, PAGE_SIZE },
		{ client_data, surface->mapping.client_data_address, PAGE_SIZE },
		{ surface->pixels, surface->mapping.address, backing->bytes },
	};

	scoped_guard(mutex, &backing->lock) {
		list_del_init(&surface->holder_link);
		if (surface->in_use_mask)
			macho_surface_release_uses(backing, surface->in_use_mask);
		backing->readers -= surface->readers;
		if (surface->writer)
			macho_surface_writer_done(backing);
		else
			macho_surface_sync_changed(backing);
	}

	if (client_data)
		get_file(client_data);
	macho_surface_revoke_spans(client->owner, spans, ARRAY_SIZE(spans));
	if (client_data)
		macho_surface_truncate(client_data);

	macho_surface_uncharge_mapping(client, backing);
	macho_surface_put(backing);
	kfree_rcu(surface, rcu);
}

struct macho_surface_client *macho_surface_client_create(void)
{
	struct macho_surface_client *client;
	struct darwin_mm *dmm;

	if (!current->mm)
		return ERR_PTR(-EINVAL);
	dmm = darwin_mm_ensure(current->mm);
	if (!dmm)
		return ERR_PTR(-ENOMEM);
	client = kzalloc_obj(*client);
	if (!client)
		return ERR_PTR(-ENOMEM);
	INIT_HLIST_NODE(&client->mm_node);
	xa_init(&client->surfaces);
	INIT_LIST_HEAD(&client->releasing);
	INIT_LIST_HEAD(&client->notifiers);
	spin_lock_init(&client->event_lock);
	INIT_LIST_HEAD(&client->event_listeners);
	INIT_LIST_HEAD(&client->event_waits);
	INIT_LIST_HEAD(&client->event_pending);
	INIT_LIST_HEAD(&client->event_ready);
	INIT_DELAYED_WORK(&client->event_delivery, surface_event_deliver);
	client->opener = get_task_pid(current, PIDTYPE_TGID);
	client->owner = current->mm;
	mmgrab(client->owner);
	scoped_guard(spinlock, &surface_clients_lock) {
		hash_add(surface_clients_by_mm, &client->mm_node, (unsigned long)client->owner);
		RCU_INIT_POINTER(client->mm_next,
				 rcu_dereference_protected(dmm->surface_client,
							   lockdep_is_held(&surface_clients_lock)));
		rcu_assign_pointer(dmm->surface_client, client);
	}
	return client;
}

void macho_surface_client_destroy(struct macho_surface_client *client)
{
	struct macho_surface *surface, *next_surface;
	struct surface_event_listener *listener, *next_listener;
	struct surface_notifier *notifier, *next_notifier;
	struct macho_surface_event_wait *wait, *next_wait;
	struct surface_event_notification *notification;
	struct darwin_mm *dmm;
	unsigned long index;
	LIST_HEAD(discard);

	if (!client)
		return;
	dmm = darwin_mm(client->owner);
	scoped_guard(spinlock, &surface_clients_lock) {
		hash_del(&client->mm_node);
		if (dmm) {
			struct macho_surface_client __rcu **pp = &dmm->surface_client;
			struct macho_surface_client *cur;

			while ((cur = rcu_dereference_protected(*pp,
					lockdep_is_held(&surface_clients_lock))) != NULL) {
				if (cur == client) {
					rcu_assign_pointer(*pp,
						rcu_dereference_protected(client->mm_next,
							lockdep_is_held(&surface_clients_lock)));
					break;
				}
				pp = &cur->mm_next;
			}
		}
	}
	put_pid(client->opener);

	scoped_guard(spinlock, &client->event_lock) {
		client->event_closed = true;
		list_for_each_entry_safe(wait, next_wait, &client->event_waits, link) {
			list_del_init(&wait->link);
			WRITE_ONCE(wait->cancelled, true);
			wake_up_all(&macho_surface_event_from_endpoint(wait->reference)->changed);
		}
	}
	cancel_delayed_work_sync(&client->event_delivery);

	for (;;) {
		struct macho_surface_event *event = NULL;

		scoped_guard(spinlock, &client->event_lock) {
			notification = list_first_entry_or_null(&client->event_pending,
								struct surface_event_notification,
								client_link);
			if (notification)
				event = macho_surface_event_get(notification->event);
		}
		if (!event)
			break;
		scoped_guard(spinlock, &event->lock) {
			scoped_guard(spinlock, &client->event_lock) {
				if (!list_empty(&notification->client_link)) {
					list_del_init(&notification->event_link);
					list_move_tail(&notification->client_link, &discard);
					if (client->event_pending_count)
						client->event_pending_count--;
				}
			}
		}
		macho_surface_event_put(event);
	}
	scoped_guard(spinlock, &client->event_lock) {
		list_splice_tail_init(&client->event_ready, &discard);
		client->event_pending_count = 0;
	}
	surface_event_discard_notifications(&discard);
	list_for_each_entry_safe(notifier, next_notifier, &client->notifiers, link)
		surface_notifier_destroy(notifier);
	if (client->comm_page.file)
		macho_surface_revoke_spans(client->owner, &client->comm_page, 1);
	list_for_each_entry_safe(listener, next_listener, &client->event_listeners, link)
		surface_event_listener_destroy(client, listener);
	xa_for_each(&client->surfaces, index, surface) {
		xa_erase(&client->surfaces, index);
		macho_surface_free(client, surface);
	}
	xa_destroy(&client->surfaces);
	list_for_each_entry_safe(surface, next_surface, &client->releasing, release_link) {
		list_del_init(&surface->release_link);
		macho_surface_free(client, surface);
	}
	mmdrop(client->owner);
	kfree_rcu(client, rcu);
}

static struct macho_surface *macho_surface_find(struct macho_surface_client *client,
						u32 id)
{
	return xa_load(&client->surfaces, id);
}

struct macho_surface_backing *macho_surface_lookup_mm(struct mm_struct *mm, u32 id)
{
	const struct darwin_mm *dmm;
	struct macho_surface_client *client;
	struct macho_surface *surface;

	if (unlikely(!mm || !id))
		return NULL;
	dmm = darwin_mm(mm);
	if (unlikely(!dmm))
		return NULL;

	guard(rcu)();
	for (client = rcu_dereference(dmm->surface_client);
	     client;
	     client = rcu_dereference(client->mm_next)) {
		surface = xa_load(&client->surfaces, id);
		if (surface) {
			struct macho_surface_backing *backing = READ_ONCE(surface->backing);

			if (likely(backing && refcount_inc_not_zero(&backing->refs)))
				return backing;
		}
	}
	return NULL;
}

static int macho_surface_map_backing(struct macho_surface_client *client,
				     struct macho_surface_backing *backing,
				     struct macho_surface_mapping *mapping)
{
	struct mm_struct *mm = current->mm;
	struct macho_surface *surface;
	struct file *file, *private;
	unsigned long prot_px, prot_meta, prot_cd;
	unsigned long addr_px, addr_meta, addr_cd;
	unsigned long pop_px = 0, pop_meta = 0, pop_cd = 0;
	LIST_HEAD(uf);
	int err;

	surface = kzalloc_obj(*surface);
	if (!surface)
		return -ENOMEM;
	err = macho_surface_charge_mapping(client, backing);
	if (err) {
		kfree(surface);
		return err;
	}

	INIT_LIST_HEAD(&surface->release_link);
	INIT_LIST_HEAD(&surface->holder_link);
	surface->client = client;
	refcount_inc(&backing->refs);
	surface->backing = backing;
	surface->mapping.id = backing->id;
	surface->mapping.generation = backing->generation;

	file = macho_surface_clone_file(backing->pixels, true);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto free_surface;
	}
	surface->pixels = file;
	file = macho_surface_clone_file(backing->metadata, false);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto free_surface;
	}
	surface->metadata = file;
	private = macho_surface_backing_file("darwin-iosurface-client", PAGE_SIZE);
	if (IS_ERR(private)) {
		err = PTR_ERR(private);
		goto free_surface;
	}
	file = macho_surface_clone_file(private, true);
	fput(private);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto free_surface;
	}
	surface->client_data = file;

	err = macho_surface_map_perm(surface->pixels, backing->bytes, &prot_px);
	if (err)
		goto free_surface;
	err = macho_surface_map_perm(surface->metadata, PAGE_SIZE, &prot_meta);
	if (err)
		goto free_surface;
	err = macho_surface_map_perm(surface->client_data, PAGE_SIZE, &prot_cd);
	if (err)
		goto free_surface;

	if (mmap_write_lock_killable(mm)) {
		err = -EINTR;
		goto free_surface;
	}
	addr_px = do_mmap(surface->pixels, 0, backing->bytes, prot_px,
			  MAP_SHARED, EMPTY_VMA_FLAGS, 0, &pop_px, &uf);
	if (IS_ERR_VALUE(addr_px)) {
		err = (int)addr_px;
		mmap_write_unlock(mm);
		userfaultfd_unmap_complete(mm, &uf);
		goto free_surface;
	}
	surface->mapping.address = addr_px;

	addr_meta = do_mmap(surface->metadata, 0, PAGE_SIZE, prot_meta,
			    MAP_SHARED, EMPTY_VMA_FLAGS, 0, &pop_meta, &uf);
	if (IS_ERR_VALUE(addr_meta)) {
		err = (int)addr_meta;
		mmap_write_unlock(mm);
		userfaultfd_unmap_complete(mm, &uf);
		goto free_surface;
	}
	surface->mapping.metadata_address = addr_meta;

	addr_cd = do_mmap(surface->client_data, 0, PAGE_SIZE, prot_cd,
			  MAP_SHARED, EMPTY_VMA_FLAGS, 0, &pop_cd, &uf);
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (IS_ERR_VALUE(addr_cd)) {
		err = (int)addr_cd;
		goto free_surface;
	}
	surface->mapping.client_data_address = addr_cd;

	if (unlikely(pop_px))
		mm_populate(addr_px, pop_px);
	if (unlikely(pop_meta))
		mm_populate(addr_meta, pop_meta);
	if (unlikely(pop_cd))
		mm_populate(addr_cd, pop_cd);

	scoped_guard(mutex, &backing->lock) {
		err = xa_insert(&client->surfaces, backing->id, surface, GFP_KERNEL_ACCOUNT);
		if (!err)
			list_add(&surface->holder_link, &backing->holders);
	}
	if (err)
		goto free_surface;
	*mapping = surface->mapping;
	return 0;

free_surface:
	macho_surface_free(client, surface);
	return err;
}

static int surface_values_write_metadata_locked(struct macho_surface_backing *backing)
{
	struct inode *inode;
	struct folio *folio;
	void *metadata;
	int err;

	lockdep_assert_held(&backing->lock);
	if (!backing->metadata)
		return 0;
	inode = file_inode(backing->metadata);
	err = shmem_get_folio(inode, 0, PAGE_SIZE, &folio, SGP_CACHE);
	if (err)
		return err;
	metadata = kmap_local_folio(folio, 0);
	WRITE_ONCE(*(u32 *)(metadata + MACHO_SURFACE_META_VALUES_GEN_OFFSET),
		   backing->values_generation);
	WRITE_ONCE(*(u32 *)(metadata + MACHO_SURFACE_META_VALUES_SIZE_OFFSET),
		   backing->values_dict_size);
	WRITE_ONCE(*(u8 *)(metadata + MACHO_SURFACE_META_PIXEL_CAST_OFFSET),
		   backing->layout.pixel_casting_allowed ? 1 : 0);
	kunmap_local(metadata);
	folio_mark_dirty(folio);
	folio_unlock(folio);
	folio_put(folio);
	return 0;
}

static int surface_values_rebuild_locked(struct macho_surface_backing *backing)
{
	struct macho_surface_kv *kv;
	size_t total = 2 * sizeof(u32);
	size_t off = 0;
	u8 *blob;
	u32 idx = 0;
	int err;

	lockdep_assert_held(&backing->lock);
	list_for_each_entry(kv, &backing->values, link)
		total += sizeof(u32) + ALIGN(kv->key_len + 1, sizeof(u32)) +
			 kv->obj_len;

	if (total > SURFACE_MAX_VALUE_BYTES)
		return -ENOSPC;

	blob = kzalloc(total, GFP_KERNEL_ACCOUNT);
	if (!blob)
		return -ENOMEM;

	put_unaligned_le32(MACHO_IO_SERIALIZE_MAGIC, blob + off);
	off += sizeof(u32);
	put_unaligned_le32(MACHO_IO_SERIALIZE_END |
			   MACHO_IO_SERIALIZE_DICTIONARY |
			   backing->value_count, blob + off);
	off += sizeof(u32);

	list_for_each_entry(kv, &backing->values, link) {
		size_t kalign = ALIGN(kv->key_len + 1, sizeof(u32));

		put_unaligned_le32(MACHO_IO_SERIALIZE_SYMBOL |
				   (u32)(kv->key_len + 1), blob + off);
		off += sizeof(u32);
		memcpy(blob + off, kv->key, kv->key_len);
		off += kalign;

		memcpy(blob + off, kv->obj_bytes, kv->obj_len);
		if (++idx == backing->value_count) {
			u32 hdr = get_unaligned_le32(blob + off);

			put_unaligned_le32(hdr | MACHO_IO_SERIALIZE_END,
					   blob + off);
		}
		off += kv->obj_len;
	}

	kfree(backing->values_dict_blob);
	backing->values_dict_blob = blob;
	backing->values_dict_size = (u32)total;
	backing->values_generation = (backing->values_generation | 1U) + 2U;
	err = surface_values_write_metadata_locked(backing);
	return err;
}

static int surface_values_upsert_one_locked(struct macho_surface_backing *backing,
					    const char *key, size_t key_len,
					    const u8 *obj_bytes, size_t obj_len)
{
	struct macho_surface_kv *kv;
	u8 *new_obj;
	char *new_key;

	lockdep_assert_held(&backing->lock);
	if (!key || !key_len || key_len > SURFACE_MAX_VALUE_KEY_LEN ||
	    memchr(key, '\0', key_len) ||
	    !obj_bytes || !obj_len || (obj_len % sizeof(u32)) != 0 ||
	    obj_len > SURFACE_MAX_VALUE_BYTES)
		return -EINVAL;

	list_for_each_entry(kv, &backing->values, link) {
		if (kv->key_len == key_len && !memcmp(kv->key, key, key_len)) {
			size_t next_bytes = backing->value_bytes - kv->obj_len +
					    obj_len;

			if (next_bytes > SURFACE_MAX_VALUE_BYTES)
				return -ENOSPC;
			new_obj = kmemdup(obj_bytes, obj_len, GFP_KERNEL_ACCOUNT);
			if (!new_obj)
				return -ENOMEM;
			kfree(kv->obj_bytes);
			kv->obj_bytes = new_obj;
			kv->obj_len = obj_len;
			backing->value_bytes = next_bytes;
			return 0;
		}
	}

	if (backing->value_count >= SURFACE_MAX_VALUES ||
	    backing->value_bytes + key_len + obj_len > SURFACE_MAX_VALUE_BYTES)
		return -ENOSPC;

	kv = kzalloc_obj(*kv, GFP_KERNEL_ACCOUNT);
	new_key = kmemdup_nul(key, key_len, GFP_KERNEL_ACCOUNT);
	new_obj = kmemdup(obj_bytes, obj_len, GFP_KERNEL_ACCOUNT);
	if (!kv || !new_key || !new_obj) {
		kfree(new_obj);
		kfree(new_key);
		kfree(kv);
		return -ENOMEM;
	}
	kv->key = new_key;
	kv->key_len = key_len;
	kv->obj_bytes = new_obj;
	kv->obj_len = obj_len;
	list_add_tail(&kv->link, &backing->values);
	backing->value_count++;
	backing->value_bytes += key_len + obj_len;
	return 0;
}

int macho_surface_create_ext(struct macho_surface_client *client,
			     const struct macho_surface_ext_layout *ext,
			     struct macho_surface_mapping *mapping)
{
	const struct macho_surface_layout *layout;
	struct macho_surface_backing *backing;
	struct file *file;
	int err;

	if (!ext || !client || !mapping)
		return -EINVAL;
	layout = &ext->base;
	if (!current->mm || !layout->alloc_size ||
	    layout->alloc_size > SURFACE_MAX_BYTES ||
	    ext->plane_count > MACHO_SURFACE_MAX_PLANES)
		return -EINVAL;
	if (current->mm != client->owner || current->personality & READ_IMPLIES_EXEC)
		return -EPERM;

	backing = kzalloc_obj(*backing);
	if (!backing)
		return -ENOMEM;
	refcount_set(&backing->refs, 1);
	mutex_init(&backing->lock);
	init_waitqueue_head(&backing->wait);
	INIT_LIST_HEAD(&backing->holders);
	INIT_LIST_HEAD(&backing->transactions);
	INIT_LIST_HEAD(&backing->pending_writes);
	INIT_LIST_HEAD(&backing->deferred_writes);
	INIT_LIST_HEAD(&backing->values);
	backing->layout = *layout;
	backing->plane_count = ext->plane_count;
	backing->cache_mode = ext->cache_mode;
	backing->subsampling = ext->subsampling;
	backing->purgeable_state = ext->purgeability <= MACHO_SURFACE_PURGEABLE_EMPTY ?
				   ext->purgeability :
				   MACHO_SURFACE_PURGEABLE_NONVOLATILE;
	backing->base_offset = ext->base_offset;
	if (ext->plane_count)
		memcpy(backing->planes, ext->planes,
		       ext->plane_count * sizeof(ext->planes[0]));
	backing->bytes = PAGE_ALIGN(layout->alloc_size);
	err = macho_surface_account(backing);
	if (err) {
		kfree(backing);
		return err;
	}

	file = macho_surface_backing_file(layout->name[0] ? layout->name : "darwin-iosurface-pixels",
					  backing->bytes);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto put_backing;
	}
	/* The holder snapshot can already see this charged backing. */
	smp_store_release(&backing->pixels, file);
	file = macho_surface_backing_file("darwin-iosurface-metadata", PAGE_SIZE);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto put_backing;
	}
	/* Publish this file independently to surface_resident_bytes(). */
	smp_store_release(&backing->metadata, file);

	scoped_guard(mutex, &backing->lock) {
		if (ext->init_prop_count) {
			for (u32 i = 0; i < ext->init_prop_count; i++) {
				const struct macho_surface_init_prop *p =
					&ext->init_props[i];

				err = surface_values_upsert_one_locked(
					backing, p->key, p->key_len,
					p->obj_bytes, p->obj_len);
				if (err)
					break;
			}
			if (!err)
				err = surface_values_rebuild_locked(backing);
		} else {
			err = surface_values_write_metadata_locked(backing);
		}
	}
	if (err)
		goto put_backing;

	err = macho_surface_map_backing(client, backing, mapping);
put_backing:
	macho_surface_put(backing);
	return err;
}

int macho_surface_create(struct macho_surface_client *client,
			 const struct macho_surface_layout *layout,
			 struct macho_surface_mapping *mapping)
{
	struct macho_surface_ext_layout ext = {};

	if (!layout)
		return -EINVAL;
	ext.base = *layout;
	return macho_surface_create_ext(client, &ext, mapping);
}

struct macho_surface_backing *macho_surface_export(struct macho_surface_client *client, u32 id)
{
	struct macho_surface *surface;

	if (current->mm != client->owner)
		return ERR_PTR(-EPERM);
	surface = macho_surface_find(client, id);
	if (!surface)
		return ERR_PTR(-ENOENT);
	refcount_inc(&surface->backing->refs);
	return surface->backing;
}

int macho_surface_import(struct macho_surface_client *client,
			 struct macho_surface_backing *backing,
			 struct macho_surface_mapping *mapping,
			 struct macho_surface_layout *layout)
{
	struct macho_surface *surface;
	int err;

	if (current->mm != client->owner || current->personality & READ_IMPLIES_EXEC)
		return -EPERM;

	surface = macho_surface_find(client, backing->id);
	if (surface) {
		*mapping = (struct macho_surface_mapping) {
			.id = backing->id,
			.generation = backing->generation,
			.address = U64_MAX,
		};
	} else {
		err = macho_surface_map_backing(client, backing, mapping);
		if (err)
			return err;
	}
	*layout = backing->layout;
	return 0;
}

int macho_surface_prepare_remove(struct macho_surface_client *client, u32 id)
{
	struct macho_surface *surface;

	if (current->mm != client->owner)
		return -EPERM;
	scoped_guard(spinlock, &surface_clients_lock) {
		surface = xa_erase(&client->surfaces, id);
		if (surface)
			list_add_tail(&surface->release_link, &client->releasing);
	}
	if (!surface)
		return -ENOENT;
	scoped_guard(mutex, &surface->backing->lock)
		list_del_init(&surface->holder_link);
	return 0;
}

int macho_surface_remove(struct macho_surface_client *client, u32 id)
{
	struct macho_surface *surface = NULL, *iter;

	if (current->mm != client->owner)
		return -EPERM;
	scoped_guard(spinlock, &surface_clients_lock) {
		list_for_each_entry(iter, &client->releasing, release_link) {
			if (iter->mapping.id == id) {
				list_del_init(&iter->release_link);
				surface = iter;
				break;
			}
		}
		if (!surface)
			surface = xa_erase(&client->surfaces, id);
	}
	if (!surface)
		return -ENOENT;
	macho_surface_free(client, surface);
	return 0;
}

void macho_surface_rollback(struct macho_surface_client *client,
			    const struct macho_surface_mapping *mapping)
{
	struct macho_surface *surface;

	if (mapping->address == U64_MAX)
		return;
	surface = macho_surface_find(client, mapping->id);
	if (!surface || surface->mapping.generation != mapping->generation ||
	    surface->mapping.address != mapping->address)
		return;
	xa_erase(&client->surfaces, mapping->id);
	macho_surface_free(client, surface);
}

static int macho_surface_copy_seed(u32 __user *user_seed, u32 seed)
{
	if (user_seed && copy_to_user_nofault(user_seed, &seed, sizeof(seed)))
		return -EFAULT;
	return 0;
}

static int macho_surface_advance_seed(struct macho_surface_backing *backing,
				      u32 __user *user_seed)
{
	struct inode *inode = file_inode(backing->metadata);
	struct folio *folio;
	u32 seed = backing->seed + 1;
	void *metadata;
	int err;

	err = shmem_get_folio(inode, 0, PAGE_SIZE, &folio, SGP_CACHE);
	if (err)
		return err;
	err = macho_surface_copy_seed(user_seed, seed);
	if (!err) {
		metadata = kmap_local_folio(folio, 0);
		WRITE_ONCE(*(u32 *)(metadata + SURFACE_SEED_OFFSET), seed);
		kunmap_local(metadata);
		folio_mark_dirty(folio);
		backing->seed = seed;
	}
	folio_unlock(folio);
	folio_put(folio);
	return err;
}

int macho_surface_end_write(struct macho_surface_write *write, bool publish)
{
	struct macho_surface_backing *backing = write->backing;
	u32 surface_id = 0;
	u64 generation = 0;
	bool notify_display = false;
	int err = 0;

	scoped_guard(mutex, &backing->lock) {
		list_del(&write->link);
		if (publish) {
			err = macho_surface_advance_seed(backing, NULL);
			if (!err) {
				backing->has_gpu_write = true;
				backing->gpu_epoch++;
				if (atomic_read(&backing->display_attachments) > 0) {
					surface_id = backing->id;
					generation = backing->generation;
					notify_display = true;
				}
			}
			macho_surface_sync_changed(backing);
		} else {
			wake_up_all(&backing->wait);
		}
	}
	if (notify_display)
		macho_reims_display_surface_gpu_write(surface_id, generation);
	macho_surface_put(backing);
	kfree(write);
	return err;
}

static bool surface_transaction_completed(const struct macho_surface_transaction *transaction)
{
	const struct macho_surface_transaction_match *dep = &transaction->dependency;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(dep->reference);

	return macho_surface_event_read(event) >= dep->threshold;
}

int macho_surface_append_transaction(struct macho_surface_backing *backing,
				     struct macho_endpoint *reference, u64 threshold, bool write)
{
	struct macho_surface_transaction *transaction __free(kfree) = NULL;
	struct macho_surface_event *event = macho_surface_event_from_endpoint(reference);
	int error;

	guard(mutex)(&backing->lock);
	if (macho_surface_event_read(event) >= threshold)
		return 0;
	if (backing->transaction_count >= SURFACE_TRANSACTION_LIMIT)
		return -ENOSPC;
	if (atomic_inc_return(&surface_transaction_count) > SURFACE_TRANSACTION_TOTAL) {
		error = -ENOSPC;
		goto uncharge;
	}
	transaction = kzalloc_obj(*transaction, GFP_KERNEL_ACCOUNT);
	if (!transaction) {
		error = -ENOMEM;
		goto uncharge;
	}
	if (write) {
		error = macho_surface_advance_seed(backing, NULL);
		if (error)
			goto uncharge;
	}
	transaction->dependency.reference = macho_send_hold(reference);
	transaction->dependency.threshold = threshold;
	transaction->dependency.write = write;
	list_add_tail(&transaction->link, &backing->transactions);
	backing->transaction_count++;
	retain_and_null_ptr(transaction);
	return 0;
uncharge:
	atomic_dec(&surface_transaction_count);
	return error;
}

static void surface_transactions_prune_locked(struct macho_surface_backing *backing,
					      struct list_head *retired)
{
	struct macho_surface_transaction *transaction, *next;

	lockdep_assert_held(&backing->lock);
	list_for_each_entry_safe(transaction, next, &backing->transactions, link)
		if (surface_transaction_completed(transaction)) {
			list_move_tail(&transaction->link, retired);
			backing->transaction_count--;
		}
}

void macho_surface_prune_transactions(struct macho_surface_backing *backing)
{
	LIST_HEAD(retired);

	scoped_guard(mutex, &backing->lock)
		surface_transactions_prune_locked(backing, &retired);
	surface_transactions_free(&retired);
}

static bool surface_transaction_matches(const struct macho_surface_transaction_match *dep, u32 filter)
{
	return !(filter & (dep->write ? SURFACE_TRANSACTION_SKIP_WRITE :
				       SURFACE_TRANSACTION_SKIP_READ));
}

static int surface_transactions_collect_locked(struct macho_surface_backing *backing, u64 capacity,
					       u32 filter,
					       struct macho_surface_transaction_query *query)
{
	struct macho_surface_transaction *transaction;
	u32 i = 0;

	lockdep_assert_held(&backing->lock);
	query->total = backing->transaction_count;
	list_for_each_entry(transaction, &backing->transactions, link)
		if (surface_transaction_matches(&transaction->dependency, filter))
			query->filtered++;
	query->written = min_t(u64, capacity, query->filtered);
	if (!query->written)
		return 0;
	query->matches = kvmalloc_array(query->written, sizeof(*query->matches), GFP_KERNEL_ACCOUNT);
	if (!query->matches) {
		query->written = 0;
		return -ENOMEM;
	}
	list_for_each_entry(transaction, &backing->transactions, link) {
		const struct macho_surface_transaction_match *dep = &transaction->dependency;

		if (i == query->written)
			break;
		if (!surface_transaction_matches(dep, filter))
			continue;
		query->matches[i] = *dep;
		macho_send_hold(dep->reference);
		i++;
	}
	return 0;
}

int macho_surface_query_transactions(struct macho_surface_backing *backing, u64 capacity,
				     u32 filter, bool prune,
				     struct macho_surface_transaction_query *query)
{
	LIST_HEAD(retired);
	int error;

	scoped_guard(mutex, &backing->lock) {
		error = surface_transactions_collect_locked(backing, capacity, filter, query);
		if (error)
			return error;
		if (prune)
			surface_transactions_prune_locked(backing, &retired);
	}
	surface_transactions_free(&retired);
	return 0;
}

void macho_surface_put_transaction_query(struct macho_surface_transaction_query *query)
{
	for (u32 i = 0; i < query->written; i++)
		macho_send_drop(query->matches[i].reference);
	kvfree(query->matches);
}

int macho_surface_wait(struct macho_surface_wait *wait)
{
	struct macho_surface_backing *backing = wait->backing;
	struct macho_surface_event_wait *transaction = &wait->transaction;

	if (transaction->reference) {
		struct macho_surface_event *event =
			macho_surface_event_from_endpoint(transaction->reference);
		int error = wait_event_state(event->changed,
				macho_surface_event_read(event) >= wait->threshold ||
				READ_ONCE(transaction->cancelled), (TASK_KILLABLE | TASK_FREEZABLE));

		return surface_event_end_wait(transaction, error);
	}

	if (wait->write_through)
		return wait_event_state(backing->wait,
				surface_writes_done(backing, wait->write_through, false),
				(TASK_KILLABLE | TASK_FREEZABLE));

	return wait_event_state(backing->wait,
				atomic64_read(&backing->sync_sequence) != wait->sequence,
				(TASK_KILLABLE | TASK_FREEZABLE));
}

void macho_surface_wait_release(struct macho_surface_wait *wait)
{
	macho_surface_put_transaction_query(&wait->dependencies);
	macho_surface_put(wait->backing);
}

static int surface_transaction_wait_begin(struct macho_surface_client *client,
					  struct macho_surface_backing *backing,
					  bool read_only, struct macho_surface_wait *wait)
{
	struct macho_surface_transaction_query *dependencies = &wait->dependencies;
	LIST_HEAD(retired);
	int error;

	if (!wait->dependencies_captured) {
		scoped_guard(mutex, &backing->lock) {
			/* Snapshot direct submissions with the event dependencies. A
			 * later submission can depend on the CPU taking this lock.
			 */
			if (!list_empty(&backing->pending_writes) ||
			    !list_empty(&backing->deferred_writes))
				wait->write_through = backing->write_serial;
			surface_transactions_prune_locked(backing, &retired);
			error = surface_transactions_collect_locked(backing, U64_MAX,
					read_only ? SURFACE_TRANSACTION_SKIP_READ : 0, dependencies);
		}
		surface_transactions_free(&retired);
		if (error)
			return error;
		wait->dependencies_captured = true;
	}
	while (wait->next < dependencies->written) {
		const struct macho_surface_transaction_match *dep = &dependencies->matches[wait->next++];
		struct macho_surface_event *event = macho_surface_event_from_endpoint(dep->reference);

		if (macho_surface_event_read(event) >= dep->threshold)
			continue;
		if (!wait->backing)
			wait->backing = macho_surface_get(backing);
		wait->threshold = dep->threshold;
		macho_surface_event_wait_begin(client, macho_send_hold(dep->reference),
					       &wait->transaction);
		return -EAGAIN;
	}
	return 0;
}

int macho_surface_lock(struct macho_surface_client *client, u32 id,
		       u32 options, u32 __user *seed, struct macho_surface_wait *wait)
{
	struct macho_surface *surface;
	struct macho_surface_backing *backing;
	const bool read_only = options & SURFACE_LOCK_READ_ONLY;
	int err;

	if (current->mm != client->owner)
		return -EPERM;
	surface = macho_surface_find(client, id);
	if (!surface)
		return -ENOENT;
	if (options & ~SURFACE_LOCK_OPTIONS)
		return -EINVAL;
	backing = surface->backing;
	if (wait->backing && wait->backing != backing)
		return -ENOENT;
	err = surface_transaction_wait_begin(client, backing, read_only, wait);
	if (err)
		return err;
	guard(mutex)(&backing->lock);
	if (wait->write_through && surface_writes_done_locked(backing, wait->write_through, false))
		wait->write_through = 0;
	if ((options & SURFACE_LOCK_AVOID_SYNC) && wait->write_through)
		return -ENOLCK;
	if (wait->write_through) {
		if (!wait->backing)
			wait->backing = macho_surface_get(backing);
		wait->sequence = atomic64_read(&backing->sync_sequence);
		return -EAGAIN;
	}
	if (backing->writer || (!read_only && backing->readers))
		return -EBUSY;
	if (!read_only) {
		if (backing->cpu_epoch == U64_MAX)
			return -EOVERFLOW;
		err = macho_surface_advance_seed(backing, seed);
		if (!err) {
			backing->cpu_epoch++;
			backing->writer = true;
			surface->writer = true;
		}
		return err;
	}
	if (backing->readers == UINT_MAX)
		return -EOVERFLOW;

	err = macho_surface_copy_seed(seed, backing->seed);
	if (!err) {
		backing->readers++;
		surface->readers++;
	}
	return err;
}

int macho_surface_unlock(struct macho_surface_client *client, u32 id,
			 u32 options, u32 __user *seed)
{
	struct macho_surface *surface;
	struct macho_surface_backing *backing;
	const bool read_only = options & SURFACE_LOCK_READ_ONLY;
	u32 surface_id = 0;
	u64 generation = 0;
	int err;

	if (current->mm != client->owner)
		return -EPERM;
	surface = macho_surface_find(client, id);
	if (!surface)
		return -ENOENT;
	if (options & ~SURFACE_LOCK_OPTIONS)
		return -EINVAL;
	if (read_only ? !surface->readers : !surface->writer)
		return -EINVAL;
	backing = surface->backing;
	scoped_guard(mutex, &backing->lock) {
		err = macho_surface_copy_seed(seed, backing->seed);
		if (err)
			return err;
		if (read_only) {
			backing->readers--;
			surface->readers--;
		} else {
			surface_id = backing->id;
			generation = backing->generation;
			macho_surface_writer_done(backing);
			surface->writer = false;
		}
	}
	if (!read_only && atomic_read(&backing->display_attachments) > 0)
		macho_reims_display_surface_cpu_write(surface_id, generation);
	return 0;
}

int macho_surface_use_count(struct macho_surface_client *client, u32 id,
			    u32 category, bool increment)
{
	struct macho_surface_backing *backing;
	struct macho_surface *surface;
	u8 bit;
	int err;

	if (current->mm != client->owner)
		return -EPERM;
	if (category >= SURFACE_USE_CATEGORIES)
		return -EINVAL;
	surface = macho_surface_find(client, id);
	if (!surface)
		return -ENOENT;
	bit = BIT(category);
	backing = surface->backing;
	guard(mutex)(&backing->lock);
	if (increment) {
		if (!(surface->in_use_mask & bit)) {
			err = macho_surface_acquire_use(backing, category);
			if (err)
				return err;
			surface->in_use_mask |= bit;
		}
	} else if (surface->in_use_mask & bit) {
		macho_surface_release_uses(backing, bit);
		surface->in_use_mask &= ~bit;
	}
	return 0;
}

/*
 * Exporting a handle does not grant device access. Keep one shmem reference
 * per folio only while an sg table or kernel mapping can reach its pages.
 * As in drm_gem_put_pages(), restore the LRU state even on partial failure.
 */
static void surface_release_pages(struct macho_surface_dmabuf *sbuf, unsigned int count)
{
	struct folio_batch batch;
	unsigned int i = 0;

	mapping_clear_unevictable(sbuf->pixels->f_mapping);
	folio_batch_init(&batch);
	while (i < count) {
		struct folio *folio = page_folio(sbuf->pages[i]);

		i += folio_nr_pages(folio);
		if (!folio_batch_add(&batch, folio) || i >= count) {
			check_move_unevictable_folios(&batch);
			folio_batch_release(&batch);
			cond_resched();
		}
	}
	kvfree(sbuf->pages);
	sbuf->pages = NULL;
}

static int surface_pin_pages(struct dma_buf *buf)
{
	struct macho_surface_dmabuf *sbuf = buf->priv;
	struct address_space *mapping = sbuf->pixels->f_mapping;
	unsigned int count = buf->size >> PAGE_SHIFT;
	unsigned int i = 0;

	dma_resv_assert_held(buf->resv);
	if (sbuf->users) {
		sbuf->users++;
		return 0;
	}

	sbuf->pages = kvmalloc_objs(*sbuf->pages, count);
	if (!sbuf->pages)
		return -ENOMEM;
	mapping_set_unevictable(mapping);
	while (i < count) {
		struct folio *folio = shmem_read_folio(mapping, i);
		unsigned int end;

		if (IS_ERR(folio)) {
			surface_release_pages(sbuf, i);
			return PTR_ERR(folio);
		}
		folio_mark_dirty(folio);
		end = min_t(pgoff_t, count, folio_next_index(folio));
		for (; i < end; i++)
			sbuf->pages[i] = folio_file_page(folio, i);
	}
	drm_clflush_pages(sbuf->pages, count);
	sbuf->users = 1;
	return 0;
}

static void surface_unpin_pages(struct dma_buf *buf)
{
	struct macho_surface_dmabuf *sbuf = buf->priv;

	dma_resv_assert_held(buf->resv);
	if (!--sbuf->users)
		surface_release_pages(sbuf, buf->size >> PAGE_SHIFT);
}

static struct sg_table *macho_surface_dmabuf_map(struct dma_buf_attachment *at,
						 enum dma_data_direction dir)
{
	struct dma_buf *buf = at->dmabuf;
	struct macho_surface_dmabuf *sbuf = buf->priv;
	struct sg_table *sg;
	int ret;

	sg = kzalloc_obj(*sg, GFP_KERNEL);
	if (!sg)
		return ERR_PTR(-ENOMEM);
	ret = surface_pin_pages(buf);
	if (ret)
		goto free_sg;
	ret = sg_alloc_table_from_pages(sg, sbuf->pages, buf->size >> PAGE_SHIFT,
					0, buf->size, GFP_KERNEL);
	if (ret)
		goto unpin;
	ret = dma_map_sgtable(at->dev, sg, dir, DMA_ATTR_SKIP_CPU_SYNC);
	if (ret)
		goto free_table;
	return sg;

free_table:
	sg_free_table(sg);
unpin:
	surface_unpin_pages(buf);
free_sg:
	kfree(sg);
	return ERR_PTR(ret);
}

static void macho_surface_dmabuf_unmap(struct dma_buf_attachment *at,
				       struct sg_table *sg,
				       enum dma_data_direction dir)
{
	dma_unmap_sgtable(at->dev, sg, dir, DMA_ATTR_SKIP_CPU_SYNC);
	sg_free_table(sg);
	kfree(sg);
	surface_unpin_pages(at->dmabuf);
}

static int macho_surface_dmabuf_mmap(struct dma_buf *buf,
				     struct vm_area_struct *vma)
{
	struct macho_surface_dmabuf *sbuf = buf->priv;
	int ret;

	if (!(vma->vm_flags & (VM_SHARED | VM_MAYSHARE)))
		return -EINVAL;
	if (buf->size < vma->vm_end - vma->vm_start)
		return -EINVAL;
	ret = vfs_mmap(sbuf->pixels, vma);
	if (!ret)
		vma_set_file(vma, sbuf->pixels);
	return ret;
}

static int macho_surface_dmabuf_vmap(struct dma_buf *buf, struct iosys_map *map)
{
	struct macho_surface_dmabuf *sbuf = buf->priv;
	void *vaddr;
	int err;

	err = surface_pin_pages(buf);
	if (err)
		return err;
	vaddr = vmap(sbuf->pages, buf->size >> PAGE_SHIFT, VM_MAP, PAGE_KERNEL);
	if (!vaddr) {
		surface_unpin_pages(buf);
		return -ENOMEM;
	}
	iosys_map_set_vaddr(map, vaddr);
	return 0;
}

static void macho_surface_dmabuf_vunmap(struct dma_buf *buf,
					struct iosys_map *map)
{
	vunmap(map->vaddr);
	surface_unpin_pages(buf);
}

static void macho_surface_dmabuf_release(struct dma_buf *buf)
{
	struct macho_surface_dmabuf *sbuf = buf->priv;

	if (READ_ONCE(sbuf->truncate_on_release))
		macho_surface_truncate(sbuf->pixels);
	else
		fput(sbuf->pixels);
	kfree(sbuf);
}

static const struct dma_buf_ops macho_surface_dmabuf_ops = {
	.map_dma_buf = macho_surface_dmabuf_map,
	.unmap_dma_buf = macho_surface_dmabuf_unmap,
	.mmap = macho_surface_dmabuf_mmap,
	.vmap = macho_surface_dmabuf_vmap,
	.vunmap = macho_surface_dmabuf_vunmap,
	.release = macho_surface_dmabuf_release,
	.cpu_cached_sysmem = true,
};

static int macho_surface_ensure_shmem_dmabuf_locked(struct macho_surface_backing *backing)
{
	DEFINE_DMA_BUF_EXPORT_INFO(exp_info);
	struct macho_surface_dmabuf *sbuf;
	struct dma_buf *dmabuf;

	lockdep_assert_held(&backing->lock);
	if (backing->shmem_dmabuf)
		return 0;

	sbuf = kzalloc_obj(*sbuf, GFP_KERNEL);
	if (!sbuf)
		return -ENOMEM;
	sbuf->pixels = get_file(backing->pixels);
	exp_info.exp_name = "macho_surface";
	exp_info.ops = &macho_surface_dmabuf_ops;
	exp_info.size = backing->bytes;
	exp_info.flags = O_RDWR;
	exp_info.priv = sbuf;
	dmabuf = dma_buf_export(&exp_info);
	if (IS_ERR(dmabuf)) {
		fput(sbuf->pixels);
		kfree(sbuf);
		return PTR_ERR(dmabuf);
	}

	backing->shmem_dmabuf_priv = sbuf;
	backing->shmem_dmabuf = dmabuf;
	return 0;
}

int macho_surface_get_dmabuf_fd(struct macho_surface_backing *backing,
				u32 *out_pitch, u64 *out_modifier, u32 *out_flags)
{
	struct dma_buf *dmabuf;
	int fd, err;

	scoped_guard(mutex, &backing->lock) {
		err = macho_surface_ensure_shmem_dmabuf_locked(backing);
		if (err)
			return err;
		dmabuf = backing->shmem_dmabuf;
		get_dma_buf(dmabuf);
		*out_pitch = (u32)backing->layout.bytes_per_row;
		*out_modifier = 0;
		*out_flags = 0;
	}

	fd = dma_buf_fd(dmabuf, O_CLOEXEC);
	if (fd < 0)
		dma_buf_put(dmabuf);
	return fd;
}

/*
 * A different GPU runtime may start reading as soon as the producer is
 * scheduled, before its GPU fence or host mirror is ready. Within a runtime
 * the queue orders its commands. Waiting on its own reservations here would
 * serialize submissions and can block the command needed to make progress.
 * Deferred producers may depend on this read, just as for scanout.
 */
static bool gpu_read_ready(struct macho_surface_backing *backing,
			   struct reims_iogpu_sync *sync, u64 *through)
{
	struct macho_surface_write *write;

	guard(mutex)(&backing->lock);
	if (!*through)
		*through = backing->write_serial;
	list_for_each_entry(write, &backing->pending_writes, link) {
		if (write->serial > *through)
			break;
		if (write->owner != sync)
			return false;
	}
	return true;
}

int macho_surface_iogpu_sync(struct macho_surface_backing *backing,
			     struct reims_iogpu_sync *sync, u32 mode)
{
	u32 surface_id = 0;
	u64 generation = 0;
	bool notify_display = false;
	int err = 0;

	if (mode == MACHO_REIMS_SURFACE_SYNC_BEFORE_READ) {
		u64 through = 0;

		err = wait_event_interruptible_hrtimeout(backing->wait,
							 gpu_read_ready(backing, sync, &through),
							 ms_to_ktime(1000));
		if (err == -ETIME)
			return -ETIMEDOUT;
		return err == -ERESTARTSYS ? -EINTR : err;
	}

	scoped_guard(mutex, &backing->lock) {
		switch (mode) {
		case MACHO_REIMS_SURFACE_SYNC_FLUSH_SHMEM:
			break;
		case MACHO_REIMS_SURFACE_SYNC_AFTER_WRITE:
			err = macho_surface_advance_seed(backing, NULL);
			if (err)
				break;
			backing->has_gpu_write = true;
			backing->gpu_epoch++;
			macho_surface_sync_changed(backing);
			if (atomic_read(&backing->display_attachments) > 0) {
				surface_id = backing->id;
				generation = backing->generation;
				notify_display = true;
			}
			break;
		default:
			err = -EINVAL;
			break;
		}
	}

	if (notify_display)
		macho_reims_display_surface_gpu_write(surface_id, generation);
	return err;
}

struct dma_buf *macho_surface_get_active_dmabuf(struct macho_surface_backing *backing,
						u32 *out_pitch, u32 *out_fourcc,
						u64 *out_modifier)
{
	struct macho_surface_dmabuf *sbuf;
	struct dma_buf *dmabuf;
	u64 target_cpu_epoch;
	bool need_clflush;

	scoped_guard(mutex, &backing->lock) {
		if (backing->writer || backing->plane_count > 1 ||
		    (backing->layout.bytes_per_row & 63U) != 0)
			return NULL;
		if (macho_surface_ensure_shmem_dmabuf_locked(backing))
			return NULL;
		dmabuf = backing->shmem_dmabuf;
		sbuf = backing->shmem_dmabuf_priv;
		get_dma_buf(dmabuf);
		target_cpu_epoch = backing->cpu_epoch;
		need_clflush = !backing->has_gpu_write ||
			       backing->dmabuf_flushed_cpu_epoch != target_cpu_epoch;
		backing->dmabuf_flushed_cpu_epoch = target_cpu_epoch;
		*out_pitch = (u32)backing->layout.bytes_per_row;
		*out_fourcc = backing->layout.pixel_format;
		if (out_modifier)
			*out_modifier = 0;
	}
	if (need_clflush) {
		dma_resv_lock(dmabuf->resv, NULL);
		if (sbuf->users && sbuf->pages)
			drm_clflush_pages(sbuf->pages, dmabuf->size >> PAGE_SHIFT);
		dma_resv_unlock(dmabuf->resv);
	}
	return dmabuf;
}

static inline void macho_surface_convert_row_bgra8(u32 *dst, const u8 *src,
						   u32 count, u32 fourcc)
{
	switch (fourcc) {
	case 0x52474241U: /* 'RGBA' */
	case 0x41424752U:
		for (u32 x = 0; x < count; x++) {
			u32 v = get_unaligned_le32(src + (size_t)x * 4);

			dst[x] = (v & 0xff00ff00U) | ((v & 0xffU) << 16) |
				 ((v >> 16) & 0xffU);
		}
		break;
	case 0x77333072U: /* 'w30r' BGR10A2Unorm */
	case 0x6c313072U: /* 'l10r' */
	case 0x42313041U: /* 'B10A' */
		for (u32 x = 0; x < count; x++) {
			u32 v = get_unaligned_le32(src + (size_t)x * 4);

			dst[x] = 0xff000000U |
				 (((v >> 22) & 0xffU) << 16) |
				 (((v >> 12) & 0xffU) << 8) |
				 ((v >> 2) & 0xffU);
		}
		break;
	case 0x7231306bU: /* 'r10k' RGB10A2Unorm */
		for (u32 x = 0; x < count; x++) {
			u32 v = get_unaligned_le32(src + (size_t)x * 4);

			dst[x] = 0xff000000U |
				 (((v >> 2) & 0xffU) << 16) |
				 (((v >> 12) & 0xffU) << 8) |
				 ((v >> 22) & 0xffU);
		}
		break;
	default: /* 'BGRA' / 32BGRA */
		memcpy(dst, src, (size_t)count * sizeof(u32));
		break;
	}
}

int macho_surface_read_bgra8_frame(struct macho_surface_backing *backing,
				   u32 dst_w, u32 dst_h, u32 *dst_pixels,
				   const u8 **view)
{
	struct dma_buf *wait_buf = NULL;
	u32 copy_w, copy_h, fourcc;
	u64 src_pitch;

	*view = NULL;
	if (!backing || !dst_pixels || !dst_w || !dst_h)
		return -EINVAL;
	if (backing->plane_count > 1 ||
	    backing->layout.bytes_per_element != 4 ||
	    backing->layout.element_width != 1 ||
	    backing->layout.element_height != 1)
		return -EOPNOTSUPP;

	scoped_guard(mutex, &backing->lock) {
		if (backing->shmem_dmabuf) {
			wait_buf = backing->shmem_dmabuf;
			get_dma_buf(wait_buf);
		}
	}
	if (wait_buf) {
		/* A CPU snapshot can share the buffer with other readers. */
		long wait = dma_resv_wait_timeout(wait_buf->resv, DMA_RESV_USAGE_WRITE,
						  true, msecs_to_jiffies(1000));

		dma_buf_put(wait_buf);
		if (wait <= 0)
			return wait ? (int)wait : -ETIMEDOUT;
	}

	guard(mutex)(&backing->lock);
	copy_w = min_t(u64, dst_w, backing->layout.width);
	copy_h = min_t(u64, dst_h, backing->layout.height);
	fourcc = backing->layout.pixel_format;
	/*
	 * Keep a kernel mapping for the lifetime of a borrowed view. For BGRA
	 * let the sink capture changed spans while comparing them, after the
	 * same producer wait as a copied frame. This view is only a source:
	 * display and cursor scans must still use a stable private snapshot.
	 */
	if (backing->shmem_dmabuf && fourcc == 0x42475241U &&
	    backing->layout.width == dst_w && backing->layout.height == dst_h &&
	    backing->layout.bytes_per_row >= (u64)dst_w * sizeof(u32) &&
	    backing->layout.bytes_per_row <= backing->bytes / dst_h) {
		if (iosys_map_is_set(&backing->display_map) ||
		    !dma_buf_vmap_unlocked(backing->shmem_dmabuf, &backing->display_map)) {
			*view = backing->display_map.vaddr;
			return 0;
		}
	}
	if (copy_w < dst_w || copy_h < dst_h)
		memset(dst_pixels, 0, (size_t)dst_w * dst_h * sizeof(u32));

	src_pitch = backing->layout.bytes_per_row;
	if (xa_empty(&backing->pixels->f_mapping->i_pages)) {
		memset(dst_pixels, 0, (size_t)dst_w * dst_h * sizeof(u32));
		return 0;
	}

	for (u32 y = 0; y < copy_h; y++) {
		u64 row_off = (u64)y * src_pitch;
		u32 left_px = copy_w;
		u32 x_off = 0;

		while (left_px) {
			u64 byte_pos = row_off + (u64)x_off * 4;
			struct folio *folio = NULL;
			u32 chunk_px;
			int err;

			err = shmem_get_folio(file_inode(backing->pixels),
					      byte_pos >> PAGE_SHIFT, 0, &folio, SGP_READ);
			if (err)
				return err;
			if (!folio) {
				u64 avail = PAGE_SIZE - offset_in_page(byte_pos);

				chunk_px = min_t(u64, left_px, avail >> 2);
				memset(dst_pixels + (size_t)y * dst_w + x_off, 0,
				       (size_t)chunk_px * sizeof(u32));
			} else {
				size_t foff = offset_in_folio(folio, byte_pos);
				bool high = folio_test_highmem(folio);
				size_t avail = high ? PAGE_SIZE - offset_in_page(byte_pos) :
						      folio_size(folio) - foff;
				const u8 *src;

				folio_unlock(folio);
				chunk_px = min_t(u64, left_px, avail >> 2);
				src = high ? kmap_local_folio(folio, foff) :
					     (const u8 *)folio_address(folio) + foff;
				macho_surface_convert_row_bgra8(dst_pixels + (size_t)y * dst_w + x_off,
								src, chunk_px, fourcc);
				if (high)
					kunmap_local(src);
				folio_put(folio);
			}
			x_off += chunk_px;
			left_px -= chunk_px;
		}
	}
	return 0;
}

void macho_surface_fill_create_output(const struct macho_surface_backing *backing,
				      const struct macho_surface_mapping *mapping,
				      void *result_buf, size_t result_len)
{
	u8 *out = result_buf;
	u64 base_addr = mapping && mapping->address != U64_MAX ?
			mapping->address : 0;
	u64 top_off;
	u32 pcount;

	if (!backing || !out || result_len < MACHO_IO_SURFACE_RESULT_PLANES_OFFSET)
		return;

	pcount = min_t(u32, backing->plane_count, MACHO_SURFACE_MAX_PLANES);
	top_off = pcount ? backing->planes[0].offset : backing->base_offset;

	put_unaligned_le64(top_off, out + MACHO_IO_SURFACE_RESULT_OFFSET_FIELD);
	put_unaligned_le32(pcount, out + MACHO_IO_SURFACE_RESULT_PLANE_COUNT_OFFSET);
	put_unaligned_le16(backing->layout.bytes_per_element,
			   out + MACHO_IO_SURFACE_RESULT_BPE_OFFSET);
	out[MACHO_IO_SURFACE_RESULT_ELEM_W_OFFSET] = backing->layout.element_width;
	out[MACHO_IO_SURFACE_RESULT_ELEM_H_OFFSET] = backing->layout.element_height;
	put_unaligned_le32(backing->cache_mode,
			   out + MACHO_IO_SURFACE_RESULT_CACHE_MODE_OFFSET);
	out[MACHO_IO_SURFACE_RESULT_SUBSAMPLING_OFFSET] =
		(u8)backing->subsampling;
	out[MACHO_IO_SURFACE_RESULT_PROHIBIT_USE_COUNT_OFF] = 0;

	for (u32 i = 0; i < pcount; i++) {
		size_t pos = MACHO_IO_SURFACE_RESULT_PLANES_OFFSET +
			     (size_t)i * sizeof(struct macho_io_surface_plane_wire);
		const struct macho_surface_plane *p = &backing->planes[i];
		struct macho_io_surface_plane_wire wire = {
			.width = p->width,
			.height = p->height,
			.plane_base = base_addr ? base_addr + p->offset : 0,
			.offset = p->offset,
			.bytes_per_row = p->bytes_per_row,
			.size = p->size,
			.bytes_per_element = (u16)p->bytes_per_element,
			.element_width = p->element_width,
			.element_height = p->element_height,
		};

		if (pos + sizeof(wire) > result_len)
			break;
		memcpy(out + pos, &wire, sizeof(wire));
	}
}

struct macho_surface_backing *macho_surface_lookup_by_id(u32 id)
{
	struct macho_surface_backing *backing;

	if (!id)
		return NULL;
	guard(rcu)();
	backing = xa_load(&surface_xa, id);
	if (backing && refcount_inc_not_zero(&backing->refs))
		return backing;
	return NULL;
}

static int surface_extract_key_node(const struct macho_surface_ser_node *kn,
				    const char **out_key, size_t *out_len)
{
	size_t klen;

	if (kn->kind == MACHO_SER_SYMBOL) {
		klen = kn->count;
	} else if (kn->kind == MACHO_SER_STRING) {
		klen = strnlen((const char *)kn->bytes, kn->count);
		if (klen != kn->count && klen + 1 != kn->count)
			return -EINVAL;
	} else {
		return -EINVAL;
	}
	if (!klen || klen > SURFACE_MAX_VALUE_KEY_LEN)
		return -EINVAL;
	*out_key = (const char *)kn->bytes;
	*out_len = klen;
	return 0;
}

static int surface_apply_ser_dict_locked(struct macho_surface_backing *backing,
					 const struct macho_surface_ser_tree *tree,
					 u32 dict_idx)
{
	const struct macho_surface_ser_node *dn = &tree->nodes[dict_idx];

	if (dn->kind != MACHO_SER_DICT)
		return -EINVAL;
	for (u32 i = 0; i < dn->count; i++) {
		u32 k_idx = tree->children[dn->first_child + 2 * i];
		u32 v_idx = tree->children[dn->first_child + 2 * i + 1];
		u8 *frag __free(kfree) = NULL;
		const char *key;
		size_t key_len, frag_len;
		int err;

		err = surface_extract_key_node(&tree->nodes[k_idx], &key,
					       &key_len);
		if (err)
			return err;
		err = macho_surface_ser_emit_fragment(tree, v_idx, &frag,
						      &frag_len);
		if (err)
			return err;
		err = surface_values_upsert_one_locked(backing, key, key_len,
						       frag, frag_len);
		if (err)
			return err;
	}
	return 0;
}

int macho_surface_set_value(struct macho_surface_backing *backing,
			    const void *payload, size_t payload_len,
			    u32 *out_generation)
{
	const u8 *ser = payload;
	struct macho_surface_ser_tree tree = {};
	const struct macho_surface_ser_node *root;
	int err;

	if (!backing || !ser || payload_len < 2 * sizeof(u32))
		return -EINVAL;

	/*
	 * Selector 9 (s_set_value) prefixes a 12-byte { u32 surface_id; u64 flags; }
	 * header before the IOCFSerialize binary payload. Accept either the full
	 * selector structInput or the stripped OSSerializeBinary slice.
	 */
	if (get_unaligned_le32(ser) != MACHO_IO_SERIALIZE_MAGIC) {
		if (payload_len < 12 + 2 * sizeof(u32) ||
		    get_unaligned_le32(ser) != backing->id ||
		    get_unaligned_le32(ser + 12) != MACHO_IO_SERIALIZE_MAGIC)
			return -EINVAL;
		ser += 12;
		payload_len -= 12;
	}

	err = macho_surface_ser_parse(ser, payload_len, &tree);
	if (err)
		return err;

	scoped_guard(mutex, &backing->lock) {
		root = &tree.nodes[tree.root];
		if (root->kind == MACHO_SER_ARRAY && root->count == 2) {
			u32 v_idx = tree.children[root->first_child];
			u32 k_idx = tree.children[root->first_child + 1];
			u8 *frag __free(kfree) = NULL;
			const char *key;
			size_t key_len, frag_len;

			err = surface_extract_key_node(&tree.nodes[k_idx],
						       &key, &key_len);
			if (!err)
				err = macho_surface_ser_emit_fragment(&tree, v_idx,
								      &frag, &frag_len);
			if (!err)
				err = surface_values_upsert_one_locked(backing, key,
								       key_len, frag,
								       frag_len);
		} else if (root->kind == MACHO_SER_ARRAY && root->count == 1) {
			err = surface_apply_ser_dict_locked(backing, &tree,
							    tree.children[root->first_child]);
		} else if (root->kind == MACHO_SER_DICT) {
			err = surface_apply_ser_dict_locked(backing, &tree,
							    tree.root);
		} else {
			err = -EINVAL;
		}

		if (!err)
			err = surface_values_rebuild_locked(backing);
		if (!err && out_generation)
			*out_generation = backing->values_generation;
	}

	macho_surface_ser_free(&tree);
	return err;
}

int macho_surface_copy_value(struct macho_surface_backing *backing,
			     const char *key, void *out_buf,
			     size_t *inout_len, u32 *out_generation)
{
	static const __le32 empty_dict[2] = {
		cpu_to_le32(MACHO_IO_SERIALIZE_MAGIC),
		cpu_to_le32(MACHO_IO_SERIALIZE_END | MACHO_IO_SERIALIZE_DICTIONARY),
	};
	size_t cap;

	if (!backing || !inout_len)
		return -EINVAL;
	cap = *inout_len;

	guard(mutex)(&backing->lock);
	if (out_generation)
		*out_generation = backing->values_generation;

	if (!key || !key[0]) {
		const void *src = backing->values_dict_blob ?:
				  (const void *)empty_dict;
		size_t need = backing->values_dict_blob ?
			      backing->values_dict_size : sizeof(empty_dict);

		*inout_len = need;
		if (!out_buf || cap < need)
			return -ENOSPC;
		memcpy(out_buf, src, need);
		return 0;
	}

	{
		size_t klen = strnlen(key, SURFACE_MAX_VALUE_KEY_LEN + 1);
		struct macho_surface_kv *kv;

		if (klen > SURFACE_MAX_VALUE_KEY_LEN)
			return -EINVAL;
		list_for_each_entry(kv, &backing->values, link) {
			size_t need;
			u8 *dst;
			u32 hdr;

			if (kv->key_len != klen || memcmp(kv->key, key, klen))
				continue;
			need = sizeof(u32) + kv->obj_len;
			*inout_len = need;
			if (!out_buf || cap < need)
				return -ENOSPC;
			dst = out_buf;
			put_unaligned_le32(MACHO_IO_SERIALIZE_MAGIC, dst);
			memcpy(dst + sizeof(u32), kv->obj_bytes, kv->obj_len);
			hdr = get_unaligned_le32(dst + sizeof(u32));
			put_unaligned_le32(hdr | MACHO_IO_SERIALIZE_END,
					   dst + sizeof(u32));
			return 0;
		}
	}
	return -ENOENT;
}

int macho_surface_copy_value_wire(struct macho_surface_backing *backing,
				  const void *in_buf, size_t in_len,
				  void *out_buf, size_t *inout_len)
{
	const char *key = NULL;
	size_t max_key, payload_cap, payload_len;
	u32 gen = 0;
	u8 *out = out_buf;
	int err;

	if (!backing || !in_buf || in_len < 13 || !out_buf || !inout_len)
		return -EINVAL;
	if (get_unaligned_le32(in_buf) != backing->id)
		return -EINVAL;
	max_key = in_len - 12;
	if (!memchr((const u8 *)in_buf + 12, '\0', max_key))
		return -EINVAL;
	key = (const char *)((const u8 *)in_buf + 12);

	if (*inout_len < 12)
		return -ENOSPC;
	payload_cap = *inout_len - 12;
	payload_len = payload_cap;
	err = macho_surface_copy_value(backing, key, out + 12, &payload_len,
				       &gen);
	if (err)
		return err;

	memset(out, 0, 12);
	put_unaligned_le32(gen, out);
	put_unaligned_le32((u32)payload_len, out + 4);
	*inout_len = 12 + payload_len;
	return 0;
}

int macho_surface_remove_value(struct macho_surface_backing *backing,
			       const char *key, u32 *out_generation)
{
	struct macho_surface_kv *kv, *next;
	bool changed = false;
	int err = 0;

	if (!backing)
		return -EINVAL;

	guard(mutex)(&backing->lock);
	if (!key || !key[0]) {
		if (!list_empty(&backing->values)) {
			surface_values_free_list(&backing->values);
			INIT_LIST_HEAD(&backing->values);
			backing->value_count = 0;
			backing->value_bytes = 0;
			changed = true;
		}
	} else {
		size_t klen = strnlen(key, SURFACE_MAX_VALUE_KEY_LEN + 1);

		if (klen > SURFACE_MAX_VALUE_KEY_LEN)
			return -EINVAL;
		list_for_each_entry_safe(kv, next, &backing->values, link) {
			if (kv->key_len == klen && !memcmp(kv->key, key, klen)) {
				list_del(&kv->link);
				backing->value_count--;
				backing->value_bytes -= kv->key_len + kv->obj_len;
				kfree(kv->key);
				kfree(kv->obj_bytes);
				kfree(kv);
				changed = true;
				break;
			}
		}
	}

	if (changed)
		err = surface_values_rebuild_locked(backing);
	if (!err && out_generation)
		*out_generation = backing->values_generation;
	return err;
}

int macho_surface_set_purgeable(struct macho_surface_backing *backing,
				u32 new_state, u32 *old_state)
{
	if (!backing || new_state > MACHO_SURFACE_PURGEABLE_KEEP_CURRENT)
		return -EINVAL;

	guard(mutex)(&backing->lock);
	if (old_state)
		*old_state = backing->purgeable_state;
	if (new_state != MACHO_SURFACE_PURGEABLE_KEEP_CURRENT)
		backing->purgeable_state = new_state;
	return 0;
}

void macho_surface_memory_stats(u64 *in_use_bytes, u64 *limit_bytes)
{
	guard(mutex)(&surface_account_lock);
	if (in_use_bytes)
		*in_use_bytes = surface_bytes;
	if (limit_bytes)
		*limit_bytes = surface_byte_limit;
}
