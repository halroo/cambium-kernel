// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/bitops.h>
#include <linux/darwin_state.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/fs_struct.h>
#include <linux/highmem.h>
#include <linux/init.h>
#include <linux/macho_fs.h>
#include <linux/macho_memory.h>
#include <linux/macho_shared_region.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mnt_namespace.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/pseudo_fs.h>
#include <linux/random.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/swap.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "mount.h"

#define CACHE_FILES		256
#define CACHE_MAPS		2048
#define CACHE_SNAPSHOTS		2
#define CACHE_SNAPSHOT_LIMIT	SZ_512M
#define CACHE_DATA_LIMIT	SZ_128M
#define CONFIG_BYTES		SZ_16K
#define CACHE_MAP_SLIDE_OFFSET	0x138
#define CACHE_MAP_RECORD_SIZE	56
#define CACHE_SLIDE_NOAUTH	0x60U
#define CACHE_X86_TPRO		0x200U
#define CACHE_FILE_CONST	0x04U
#define CACHE_FILE_DIRTY	0x02U
#define CACHE_UUID_OFFSET	0x58
#define CACHE_REGION_OFFSET	0xe0
#define CACHE_SUBCACHE_OFFSET	0x188
#define CACHE_CONFIG_OFFSET	0x1f0
#define CACHE_POINTER_TAG	BIT_ULL(63)
#define CACHE_PAGER_MAGIC	0x44594348
#define CACHE_HOT_PMDS		64
#define CACHE_PREWIRE_PMDS	24
#define CACHE_REGION_PMDS	((MACHO_SHARED_REGION_END - MACHO_SHARED_REGION_START) >> PMD_SHIFT)

struct cache_request_file {
	s32 fd;
	u32 maps, max_slide;
};

struct cache_request_map {
	u64 address, size, offset, slide_size, slide_address;
	u32 maximum, initial;
};

struct cache_map {
	struct cache_request_map request;
	struct file *source;
	struct file *backing;
	u64 slide_offset;
};

struct cache_plan {
	u32 nfiles, nmaps;
	struct cache_request_file files[CACHE_FILES];
	struct cache_request_map user_maps[CACHE_MAPS];
	struct cache_map maps[CACHE_MAPS];
	struct file *sources[CACHE_FILES];
	u64 covered[CACHE_FILES];
	u64 region_end, config_address;
	u64 subcache_start[CACHE_FILES - 2];
	u32 signed_max_slide;
	u8 magic[16];
	u8 subcache_uuid[CACHE_FILES - 2][16];
};

/*
 * Keep at most two trusted datasets, bounded by CACHE_SNAPSHOT_LIMIT each.
 * A registry reference can be reclaimed on another cache miss once the
 * original backing files and their paths are no longer in use elsewhere.
 */
struct cache_snapshot {
	refcount_t refs;
	u32 nfiles, nmaps;
	struct mnt_namespace *mnt_ns;
	struct path root;
	struct path sources[CACHE_FILES - 1];
	struct file *source_files[CACHE_FILES - 1];
	u8 source_prot_mask[CACHE_FILES - 1];
	struct file *pager_ro_backing;
	struct file *pager_rw_backing;
	struct file *config_backing;
	unsigned long config_addr;
	bool unusual_backing_prot;
	struct cache_map maps[CACHE_MAPS];
	struct macho_shared_vma_template *templates;
	unsigned int ntemplates;
	unsigned long total_pages;
	unsigned long data_pages;
	unsigned long accounted_pages;
	bool templates_valid;
	bool fast_ready;
	u64 region_end;
	unsigned int slot;
	u32 slide;
	bool pending;
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	struct mm_struct *shared_mm;
	bool hot_pmd_full;
	atomic_t hot_pmd_claimed;
	unsigned long hot_pmd_addrs[CACHE_HOT_PMDS];
	DECLARE_BITMAP(hot_pmd_seen, CACHE_REGION_PMDS);
#endif
};

static DEFINE_MUTEX(cache_registry_lock);
static DECLARE_WAIT_QUEUE_HEAD(cache_registry_wait);
static unsigned int cache_registry_sequence;
static struct cache_snapshot *cache_registry[CACHE_SNAPSHOTS];

static void cache_snapshot_put(struct cache_snapshot *snapshot)
{
	if (!snapshot || !refcount_dec_and_test(&snapshot->refs))
		return;
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	if (snapshot->shared_mm) {
		synchronize_rcu();
		mmput(snapshot->shared_mm);
	}
#endif
	for (unsigned int i = 0; i < snapshot->nmaps; i++) {
		if (snapshot->maps[i].backing)
			fput(snapshot->maps[i].backing);
		if (snapshot->maps[i].source)
			fput(snapshot->maps[i].source);
	}
	for (unsigned int i = 0; i < snapshot->nfiles; i++) {
		if (snapshot->source_files[i])
			fput(snapshot->source_files[i]);
		path_put(&snapshot->sources[i]);
	}
	path_put(&snapshot->root);
	put_mnt_ns(snapshot->mnt_ns);
	kvfree(snapshot->templates);
	kvfree(snapshot);
}

struct cache_snapshot *macho_shared_snapshot_get(struct cache_snapshot *snapshot)
{
	if (snapshot)
		refcount_inc(&snapshot->refs);
	return snapshot;
}

void macho_shared_snapshot_put(struct cache_snapshot *snapshot)
{
	cache_snapshot_put(snapshot);
}

struct mm_struct *macho_shared_snapshot_mm(const struct cache_snapshot *snapshot)
{
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	return snapshot ? READ_ONCE(snapshot->shared_mm) : NULL;
#else
	return NULL;
#endif
}

void macho_shared_snapshot_record_pmd(struct cache_snapshot *snapshot,
				      unsigned long pmd_addr)
{
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	unsigned long idx;
	unsigned int slot;

	if (!snapshot || READ_ONCE(snapshot->hot_pmd_full))
		return;
	if (pmd_addr < MACHO_SHARED_REGION_START || pmd_addr >= MACHO_SHARED_REGION_END)
		return;
	idx = (pmd_addr - MACHO_SHARED_REGION_START) >> PMD_SHIFT;
	if (test_bit(idx, snapshot->hot_pmd_seen) ||
	    test_and_set_bit(idx, snapshot->hot_pmd_seen))
		return;
	slot = (unsigned int)atomic_fetch_inc(&snapshot->hot_pmd_claimed);
	if (slot >= CACHE_HOT_PMDS) {
		WRITE_ONCE(snapshot->hot_pmd_full, true);
		return;
	}
	WRITE_ONCE(snapshot->hot_pmd_addrs[slot], pmd_addr);
	if (slot + 1 == CACHE_HOT_PMDS)
		WRITE_ONCE(snapshot->hot_pmd_full, true);
#endif
}

static bool cache_snapshot_matches(const struct cache_snapshot *a,
				   const struct cache_snapshot *b)
{
	if (a->nfiles != b->nfiles || a->nmaps != b->nmaps ||
	    a->mnt_ns != b->mnt_ns || !path_equal(&a->root, &b->root))
		return false;
	for (unsigned int i = 0; i < a->nfiles; i++)
		if (!path_equal(&a->sources[i], &b->sources[i]))
			return false;
	return true;
}

static bool cache_snapshot_idle(const struct cache_snapshot *snapshot)
{
	if (snapshot->pending || refcount_read(&snapshot->refs) > 1)
		return false;
	for (unsigned int i = 0; i < snapshot->nmaps; i++) {
		struct file *backing = snapshot->maps[i].backing;
		struct dentry *dentry;

		if (!backing)
			continue;
		dentry = backing->f_path.dentry;
		/* Reopened files hold the backing path, not the original file. */
		guard(spinlock)(&dentry->d_lock);
		if (file_count(backing) > 1 || d_count(dentry) > 1)
			return false;
	}
	return true;
}

static u32 cache_choose_slide(u32 limit)
{
	u32 slide;

	if (!limit)
		return 0;
	slide = get_random_u32_below(limit);
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	if (limit >= PMD_SIZE)
		return ALIGN_DOWN(slide, PMD_SIZE);
#endif
	return ALIGN_DOWN(slide, PAGE_SIZE);
}

/* Borrow existing backing references or reserve one slot to build outside the lock. */
static int cache_snapshot_acquire(struct cache_plan *plan,
				  struct cache_snapshot **builder,
				  struct cache_snapshot **matched, u32 *slide)
{
	struct cache_snapshot *key, *evicted = NULL;
	u32 limit = plan->files[0].max_slide;
	int err;

	/*
	 * An explicit smaller bound is a private mapping. Never let a caller
	 * choose a narrower (possibly fixed) slide policy for future mappers.
	 */
	if (limit != plan->signed_max_slide) {
		*slide = cache_choose_slide(limit);
		return 0;
	}
	/* ~150 KiB with CACHE_MAPS entries: do not depend on an order-6 page. */
	key = kvzalloc(sizeof(*key), GFP_KERNEL_ACCOUNT);
	if (!key)
		return -ENOMEM;
	refcount_set(&key->refs, 1);
	key->nfiles = plan->nfiles - 1;
	key->nmaps = plan->nmaps;
	key->mnt_ns = current->nsproxy->mnt_ns;
	get_mnt_ns(key->mnt_ns);
	get_fs_root(current->fs, &key->root);
	for (unsigned int i = 0; i < key->nfiles; i++) {
		key->sources[i] = plan->sources[i]->f_path;
		path_get(&key->sources[i]);
	}

	for (;;) {
		struct cache_snapshot *match = NULL;
		int free_slot = -1, idle_slot = -1;
		unsigned int sequence;

		err = mutex_lock_killable(&cache_registry_lock);
		if (err)
			break;
		for (unsigned int i = 0; i < ARRAY_SIZE(cache_registry); i++) {
			struct cache_snapshot *item = cache_registry[i];

			if (!item) {
				free_slot = i;
				continue;
			}
			if (cache_snapshot_matches(item, key)) {
				match = item;
				break;
			}
			if (cache_snapshot_idle(item))
				idle_slot = i;
		}

		if (match && match->pending) {
			sequence = cache_registry_sequence;
			mutex_unlock(&cache_registry_lock);
			err = wait_event_killable(cache_registry_wait,
					 READ_ONCE(cache_registry_sequence) != sequence);
			if (err)
				break;
			continue;
		}

		if (match) {
			err = 0;
			if (match->slide && match->slide >= limit) {
				err = -EINVAL;
			} else {
				*slide = match->slide;
				refcount_inc(&match->refs);
				*matched = match;
				for (unsigned int i = 0; i < match->nmaps - 1; i++)
					if (match->maps[i].backing)
						plan->maps[i].backing = get_file(match->maps[i].backing);
			}
		} else {
			int slot = free_slot >= 0 ? free_slot : idle_slot;

			err = -ENOSPC;
			if (slot >= 0) {
				evicted = cache_registry[slot];
				key->slide = cache_choose_slide(limit);
				key->slot = slot;
				key->pending = true;
				refcount_inc(&key->refs);
				cache_registry[slot] = key;
				*slide = key->slide;
				*builder = key;
				key = NULL;
				err = 0;
			}
		}
		mutex_unlock(&cache_registry_lock);
		break;
	}
	cache_snapshot_put(evicted);
	cache_snapshot_put(key);
	return err;
}

static void cache_snapshot_finish(struct cache_snapshot *snapshot,
				  const struct cache_plan *plan, bool success)
{
	if (!snapshot)
		return;
	mutex_lock(&cache_registry_lock);
	if (success) {
		unsigned int first = 0;

		snapshot->region_end = plan->region_end;
		for (unsigned int i = 0; i < snapshot->nfiles; i++) {
			u32 count = plan->files[i].maps;
			u8 mask = 0;

			snapshot->source_files[i] = get_file(plan->sources[i]);
			for (u32 j = 0; j < count; j++) {
				u32 prot = plan->maps[first + j].request.initial;

				if (prot <= (PROT_READ | PROT_WRITE | PROT_EXEC))
					mask |= BIT(prot);
				else
					snapshot->unusual_backing_prot = true;
			}
			snapshot->source_prot_mask[i] = mask;
			first += count;
		}
		for (unsigned int i = 0; i < snapshot->nmaps; i++) {
			u32 prot = plan->maps[i].request.initial;

			snapshot->maps[i].request = plan->maps[i].request;
			snapshot->maps[i].slide_offset = plan->maps[i].slide_offset;
			if (plan->maps[i].source)
				snapshot->maps[i].source = get_file(plan->maps[i].source);
			if (plan->maps[i].backing) {
				struct file *backing = get_file(plan->maps[i].backing);

				snapshot->maps[i].backing = backing;
				if (!plan->maps[i].source) {
					if (prot == PROT_READ && !snapshot->config_backing) {
						snapshot->config_backing = backing;
						snapshot->config_addr =
							plan->maps[i].request.address;
					} else if (prot != PROT_READ)
						snapshot->unusual_backing_prot = true;
				} else if (prot == PROT_READ) {
					if (!snapshot->pager_ro_backing)
						snapshot->pager_ro_backing = backing;
				} else if (prot == (PROT_READ | PROT_WRITE)) {
					if (!snapshot->pager_rw_backing)
						snapshot->pager_rw_backing = backing;
				} else {
					snapshot->unusual_backing_prot = true;
				}
			}
		}
		if (snapshot->templates_valid && snapshot->ntemplates) {
			macho_shared_templates_account(snapshot->templates,
						       snapshot->ntemplates,
						       &snapshot->total_pages,
						       &snapshot->data_pages,
						       &snapshot->accounted_pages);
			snapshot->fast_ready = true;
		} else {
			kvfree(snapshot->templates);
			snapshot->templates = NULL;
			snapshot->ntemplates = 0;
		}
		snapshot->pending = false;
	} else {
		cache_registry[snapshot->slot] = NULL;
	}
	WRITE_ONCE(cache_registry_sequence, cache_registry_sequence + 1);
	mutex_unlock(&cache_registry_lock);
	wake_up_all(&cache_registry_wait);
	if (!success)
		cache_snapshot_put(snapshot);
	cache_snapshot_put(snapshot);
}

static struct cache_snapshot *cache_snapshot_lookup_current(void)
{
	struct mnt_namespace *mnt_ns = current->nsproxy->mnt_ns;
	struct cache_snapshot *result = NULL;
	struct path root;

	get_fs_root(current->fs, &root);
	for (;;) {
		struct cache_snapshot *match = NULL;
		unsigned int matches = 0;
		unsigned int sequence;
		int err;

		err = mutex_lock_killable(&cache_registry_lock);
		if (err) {
			result = ERR_PTR(err);
			break;
		}
		for (unsigned int i = 0; i < ARRAY_SIZE(cache_registry); i++) {
			struct cache_snapshot *item = cache_registry[i];

			if (!item || item->mnt_ns != mnt_ns ||
			    !path_equal(&item->root, &root))
				continue;
			match = item;
			matches++;
		}
		if (matches != 1) {
			mutex_unlock(&cache_registry_lock);
			break;
		}
		if (match->pending) {
			sequence = cache_registry_sequence;
			mutex_unlock(&cache_registry_lock);
			err = wait_event_killable(cache_registry_wait,
					 READ_ONCE(cache_registry_sequence) != sequence);
			if (err) {
				result = ERR_PTR(err);
				break;
			}
			continue;
		}
		refcount_inc(&match->refs);
		result = match;
		mutex_unlock(&cache_registry_lock);
		break;
	}
	path_put(&root);
	return result;
}

struct cache_slide_v2 {
	u32 version, page_size;
	u32 starts_offset, starts_count, extras_offset, extras_count;
	u64 delta_mask, value_add;
};

struct cache_pager {
	struct file *source;
	struct cache_slide_v2 *info;
	u64 source_offset, region_end;
	u32 slide;
};

static struct vfsmount *cache_pager_mnt __ro_after_init;

static int cache_read(struct file *file, void *dst, size_t len, loff_t offset)
{
	ssize_t got = kernel_read(file, dst, len, &offset);

	return got < 0 ? got : got == len ? 0 : -ENOEXEC;
}

static bool cache_contains(u64 limit, u64 start, u64 len)
{
	return start <= limit && len <= limit - start;
}

static int cache_read_layout(struct cache_plan *plan, unsigned int file_index,
			     unsigned int first)
{
	const unsigned int count = plan->files[file_index].maps;
	struct file *file = plan->sources[file_index];
	u64 covered = plan->covered[file_index];
	u8 *header = kmalloc(PAGE_SIZE, GFP_KERNEL_ACCOUNT);
	u32 table;
	u64 linkedit_addr, linkedit_offset;
	int err;

	if (!header)
		return -ENOMEM;
	err = cache_read(file, header, PAGE_SIZE, 0);
	if (err)
		goto out;
	err = -ENOEXEC;
	if (!macho_cache_magic_valid(header) ||
	    get_unaligned_le32(header + CACHE_MAP_SLIDE_OFFSET + 4) != count)
		goto out;
	table = get_unaligned_le32(header + CACHE_MAP_SLIDE_OFFSET);
	if (!cache_contains(PAGE_SIZE, table, count * CACHE_MAP_RECORD_SIZE))
		goto out;
	if (!file_index) {
		u8 subcache[56];
		u32 subcache_offset = get_unaligned_le32(header + CACHE_SUBCACHE_OFFSET);
		u64 start = get_unaligned_le64(header + CACHE_REGION_OFFSET);
		u64 size = get_unaligned_le64(header + CACHE_REGION_OFFSET + 8);
		u64 max_slide = get_unaligned_le64(header + CACHE_REGION_OFFSET + 16);
		u64 cfg_offset = get_unaligned_le64(header + CACHE_CONFIG_OFFSET);

		if (start != MACHO_SHARED_REGION_START || !size ||
		    !cache_contains(MACHO_SHARED_REGION_END, start, size) ||
		    max_slide > U32_MAX || max_slide > size ||
		    plan->files[0].max_slide > max_slide ||
		    get_unaligned_le64(header + CACHE_CONFIG_OFFSET + 8) != CONFIG_BYTES ||
		    !cache_contains(size, cfg_offset, CONFIG_BYTES) ||
		    get_unaligned_le32(header + CACHE_SUBCACHE_OFFSET + 4) != plan->nfiles - 2 ||
		    !cache_contains(covered, subcache_offset,
				    (plan->nfiles - 2) * sizeof(subcache)))
			goto out;
		plan->region_end = start + size;
		plan->signed_max_slide = max_slide;
		plan->config_address = start + cfg_offset;
		memcpy(plan->magic, header, sizeof(plan->magic));
		for (unsigned int i = 0; i < plan->nfiles - 2; i++) {
			char suffix[32] = {};
			u64 offset;

			err = cache_read(file, subcache, sizeof(subcache),
					 (u64)subcache_offset + i * sizeof(subcache));
			if (err)
				goto out;
			err = -ENOEXEC;
			offset = get_unaligned_le64(subcache + 16);
			snprintf(suffix, sizeof(suffix), ".%02u", i + 1);
			if (memcmp(subcache + 24, suffix, sizeof(suffix)) ||
			    !offset || offset >= size ||
			    (i && start + offset <= plan->subcache_start[i - 1]))
				goto out;
			plan->subcache_start[i] = start + offset;
			memcpy(plan->subcache_uuid[i], subcache, sizeof(plan->subcache_uuid[i]));
		}
	} else if (memcmp(header, plan->magic, sizeof(plan->magic)) ||
		   memcmp(header + CACHE_UUID_OFFSET, plan->subcache_uuid[file_index - 1],
			  sizeof(plan->subcache_uuid[0])) ||
		   get_unaligned_le32(header + CACHE_SUBCACHE_OFFSET + 4) ||
		   get_unaligned_le64(header + table) != plan->subcache_start[file_index - 1]) {
		goto out;
	}
	linkedit_addr = get_unaligned_le64(header + table +
					    (count - 1) * CACHE_MAP_RECORD_SIZE);
	linkedit_offset = get_unaligned_le64(header + table +
					      (count - 1) * CACHE_MAP_RECORD_SIZE + 16);
	for (unsigned int i = 0; i < count; ++i) {
		const u8 *entry = header + table + i * CACHE_MAP_RECORD_SIZE;
		struct cache_map *map = &plan->maps[first + i];
		struct cache_request_map *req = &map->request;
		u32 maximum = get_unaligned_le32(entry + 48);
		u32 initial = get_unaligned_le32(entry + 52);
		u64 flags = get_unaligned_le64(entry + 40);
		u32 extensions, max_extensions;
		u64 slide_address;

		*req = plan->user_maps[first + i];
		map->source = file;
		map->slide_offset = get_unaligned_le64(entry + 24);
		extensions = req->slide_size ? CACHE_SLIDE_NOAUTH : 0;
		max_extensions = extensions;
		/*
		 * XNU x86-64 does not activate hardware TPRO for shared regions.
		 * Keep the signed DATA_CONST mapping's read-only initial state
		 * and its writable upper bound for ordinary protection changes.
		 */
		if ((req->maximum & CACHE_X86_TPRO) && (flags & CACHE_FILE_CONST) &&
		    req->slide_size && initial == PROT_READ && req->initial == (initial | extensions) &&
		    maximum == (PROT_READ | PROT_WRITE))
			max_extensions |= CACHE_X86_TPRO;
		if (req->address != get_unaligned_le64(entry) ||
		    req->size != get_unaligned_le64(entry + 8) ||
		    req->offset != get_unaligned_le64(entry + 16) ||
		    req->slide_size != get_unaligned_le64(entry + 32) ||
		    !cache_contains(covered, req->offset, req->size) ||
		    flags & ~(CACHE_FILE_CONST | CACHE_FILE_DIRTY) ||
		    req->maximum != (maximum | max_extensions) ||
		    (req->initial != (initial | extensions) &&
		     (!(flags & CACHE_FILE_CONST) ||
		      req->initial != (initial | PROT_WRITE | extensions))) ||
		    ((req->initial & ~extensions) & ~maximum) ||
		    (initial & ~maximum) || !(maximum & PROT_READ) ||
		    maximum & ~(PROT_READ | PROT_WRITE | PROT_EXEC) ||
		    (maximum & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
			goto out;
		req->initial &= ~extensions;
		req->maximum = maximum;
		if (!req->slide_size) {
			if (req->slide_address)
				goto out;
			continue;
		}
		if (!(maximum & PROT_WRITE) || req->size > CACHE_DATA_LIMIT ||
		    req->slide_size > SZ_1M || map->slide_offset < linkedit_offset ||
		    !cache_contains(covered, map->slide_offset, req->slide_size) ||
		    check_add_overflow(linkedit_addr, map->slide_offset - linkedit_offset,
				       &slide_address) ||
		    slide_address != req->slide_address)
			goto out;
	}
	err = 0;
out:
	kfree(header);
	return err;
}

static int cache_rebase_chain(u8 *page, unsigned int offset,
			     const struct cache_slide_v2 *info, u32 slide, u64 region_end)
{
	const unsigned int shift = __ffs64(info->delta_mask) - 2;

	for (;;) {
		u64 value, delta;

		if (offset > PAGE_SIZE - sizeof(value))
			return -ENOEXEC;
		value = get_unaligned_le64(page + offset);
		delta = (value & info->delta_mask) >> shift;
		value &= ~info->delta_mask;
		if (value) {
			u64 tag = value & CACHE_POINTER_TAG;

			value &= ~CACHE_POINTER_TAG;
			if (check_add_overflow(value, info->value_add, &value) ||
			    check_add_overflow(value, (u64)slide, &value) ||
			    value < MACHO_SHARED_REGION_START || value >= region_end)
				return -ENOEXEC;
			value |= tag;
		}
		put_unaligned_le64(value, page + offset);
		if (!delta)
			return 0;
		if (delta > PAGE_SIZE - offset)
			return -ENOEXEC;
		offset += delta;
	}
}

static int cache_rebase_page(u8 *page, const struct cache_slide_v2 *info,
			     unsigned int index, u32 slide, u64 region_end)
{
	const u8 *bytes = (const u8 *)info;
	u16 start = get_unaligned_le16(bytes + info->starts_offset + 2 * index);

	if (start == 0x4000)
		return 0;
	if (!(start & 0x8000))
		return cache_rebase_chain(page, 4U * start, info, slide, region_end);

	for (unsigned int i = start & 0x3fff; i < info->extras_count; i++) {
		u16 extra = get_unaligned_le16(bytes + info->extras_offset + 2 * i);
		int err = cache_rebase_chain(page, 4U * (extra & 0x3fff),
					   info, slide, region_end);

		if (err || (extra & 0x8000))
			return err;
	}
	return -ENOEXEC;
}

static int cache_source_permission(const struct cache_map *map)
{
	const struct cache_request_map *req = &map->request;
	int err = security_mmap_file(map->source, req->initial, MAP_PRIVATE);

	return err ?: fsnotify_mmap_perm(map->source, req->initial, req->offset, req->size);
}

static int cache_pager_read_source(const struct cache_pager *pager, struct folio *folio)
{
	struct file *file = pager->source;
	struct address_space *mapping = file->f_mapping;
	loff_t pos = pager->source_offset + folio_pos(folio);
	pgoff_t index = pos >> PAGE_SHIFT;
	struct folio *source;
	int err;

	if (!mapping->a_ops->read_folio) {
		u8 *buffer;
		ssize_t bytes;

		buffer = kmalloc(PAGE_SIZE, GFP_NOFS);
		if (!buffer)
			return -ENOMEM;
		/* The map operation authorized access to this source. */
		bytes = __kernel_read(file, buffer, PAGE_SIZE, &pos);
		if (bytes == PAGE_SIZE)
			memcpy_to_page(folio_page(folio, 0), 0, buffer, PAGE_SIZE);
		kfree(buffer);
		return bytes < 0 ? bytes : bytes == PAGE_SIZE ? 0 : -EIO;
	}

	/* The authenticated source cannot refer back to the pager's mapping. */
	bool drop_unslid = false;

	filemap_invalidate_lock_shared(mapping);
	source = read_mapping_folio(mapping, index, file);
	if (IS_ERR(source)) {
		err = PTR_ERR(source);
	} else {
		struct page *page = folio_file_page(source, index);

		drop_unslid = !folio_order(source) && !folio_mapped(source);
		err = copy_mc_highpage(folio_page(folio, 0), page) ? -EIO : 0;
		folio_put(source);
	}
	filemap_invalidate_unlock_shared(mapping);
	if (!err && drop_unslid) {
		lru_add_drain();
		invalidate_mapping_pages(mapping, index, index);
	}
	return err;
}

static int cache_pager_read_folio(struct file *file, struct folio *folio)
{
	const struct cache_pager *pager = folio->mapping->host->i_private;
	int err = -EIO;

	if (folio_order(folio) || folio->index >= pager->info->starts_count)
		goto out;
	err = cache_pager_read_source(pager, folio);
	if (!err) {
		u8 *page = kmap_local_folio(folio, 0);

		err = cache_rebase_page(page, pager->info, folio->index, pager->slide,
					pager->region_end);
		kunmap_local(page);
	}
out:
	/* MAP_PRIVATE provides writable copies without dirtying these pages. */
	folio_end_read(folio, !err);
	return err;
}

static const struct address_space_operations cache_pager_aops = {
	.read_folio = cache_pager_read_folio,
};

static const struct file_operations cache_pager_file_ops = {
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
	.mmap_prepare = generic_file_readonly_mmap_prepare,
};

static void cache_pager_evict_inode(struct inode *inode)
{
	struct cache_pager *pager = inode->i_private;

	truncate_inode_pages_final(inode->i_mapping);
	clear_inode(inode);
	if (pager) {
		fput(pager->source);
		kvfree(pager->info);
		kfree(pager);
	}
}

static const struct super_operations cache_pager_super_ops = {
	.statfs = simple_statfs,
	.drop_inode = inode_just_drop,
	.evict_inode = cache_pager_evict_inode,
};

static int cache_pager_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, CACHE_PAGER_MAGIC);

	if (!ctx)
		return -ENOMEM;
	ctx->ops = &cache_pager_super_ops;
	/* Keep mmap permissions for reopened files as with the shmem backing. */
	fc->s_iflags &= ~SB_I_NOEXEC;
	return 0;
}

static struct file_system_type cache_pager_type = {
	.name = "darwin-cache",
	.init_fs_context = cache_pager_init_fs_context,
	.kill_sb = kill_anon_super,
};

static int __init cache_pager_init(void)
{
	cache_pager_mnt = kern_mount(&cache_pager_type);
	return PTR_ERR_OR_ZERO(cache_pager_mnt);
}
fs_initcall(cache_pager_init);

static int cache_prepare_data(struct cache_map *map, u32 slide, u64 region_end)
{
	const struct cache_request_map *req = &map->request;
	struct cache_slide_v2 *info;
	struct cache_pager *pager;
	struct inode *inode;
	struct file *backing;
	int err;

	if (IS_ERR(cache_pager_mnt))
		return PTR_ERR(cache_pager_mnt);
	if (req->slide_size < sizeof(*info))
		return -ENOEXEC;
	inode = new_inode(cache_pager_mnt->mnt_sb);
	if (!inode)
		return -ENOMEM;
	err = -ENOMEM;
	pager = kzalloc_obj(*pager, GFP_KERNEL_ACCOUNT);
	if (!pager)
		goto put_inode;
	inode->i_private = pager;
	pager->source = get_file(map->source);
	pager->source_offset = req->offset;
	pager->region_end = region_end;
	pager->slide = slide;
	info = kvmalloc(req->slide_size, GFP_KERNEL_ACCOUNT);
	if (!info)
		goto put_inode;
	pager->info = info;
	err = cache_read(map->source, info, req->slide_size, map->slide_offset);
	if (err)
		goto put_inode;
	err = -ENOEXEC;
	if (info->version != 2 || info->page_size != PAGE_SIZE ||
	    !info->delta_mask || __ffs64(info->delta_mask) < 2 ||
	    info->starts_count != req->size >> PAGE_SHIFT ||
	    !cache_contains(req->slide_size, info->starts_offset, 2ULL * info->starts_count) ||
	    !cache_contains(req->slide_size, info->extras_offset, 2ULL * info->extras_count))
		goto put_inode;

	inode->i_ino = get_next_ino();
	inode_init_owner(&nop_mnt_idmap, inode, NULL, S_IFREG | 0444);
	simple_inode_init_ts(inode);
	inode->i_flags |= S_IMMUTABLE;
	i_size_write(inode, req->size);
	inode->i_fop = &cache_pager_file_ops;
	inode->i_mapping->a_ops = &cache_pager_aops;
	backing = alloc_file_pseudo(inode, cache_pager_mnt, "darwin-cache-data",
				    O_RDONLY | O_LARGEFILE, &cache_pager_file_ops);
	if (IS_ERR(backing)) {
		err = PTR_ERR(backing);
		goto put_inode;
	}
	map->backing = backing;
	return 0;

put_inode:
	iput(inode);
	return err;
}

static int cache_prepare_config(struct cache_map *map)
{
	void *bytes;
	loff_t offset = 0;
	ssize_t written;
	int err = 0;

	if (map->request.size != CONFIG_BYTES || map->request.initial != PROT_READ ||
	    map->request.maximum != PROT_READ || map->request.slide_size ||
	    map->request.slide_address)
		return -EINVAL;
	bytes = vmemdup_user(u64_to_user_ptr(map->request.offset), CONFIG_BYTES);
	if (IS_ERR(bytes))
		return PTR_ERR(bytes);
	map->backing = shmem_file_setup("darwin-cache-config", CONFIG_BYTES, EMPTY_VMA_FLAGS);
	if (IS_ERR(map->backing)) {
		err = PTR_ERR(map->backing);
		map->backing = NULL;
	} else {
		written = kernel_write(map->backing, bytes, CONFIG_BYTES, &offset);
		if (written != CONFIG_BYTES) {
			err = written < 0 ? written : -EIO;
		} else {
			struct inode *inode = file_inode(map->backing);

			inode->i_mode = S_IFREG | 0444;
			inode->i_flags |= S_IMMUTABLE;
			if ((map->backing->f_mode & (FMODE_READ | FMODE_WRITE)) ==
			    (FMODE_READ | FMODE_WRITE))
				i_readcount_inc(inode);
			map->backing->f_mode &= ~(FMODE_WRITE | FMODE_CAN_WRITE);
		}
	}
	kvfree(bytes);
	return err;
}

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
static void cache_prewire_hot_pmds(struct mm_struct *mm,
				   struct cache_snapshot *snapshot)
{
	struct vm_area_struct *vma = NULL;
	unsigned int count;

	if (!snapshot || !snapshot->shared_mm || snapshot->pending)
		return;
	/*
	 * Eagerly prewire only the first CACHE_PREWIRE_PMDS (48 MiB core dyld/
	 * libSystem/libobjc/libxpc __TEXT + __DATA_CONST + __LINKEDIT faulted
	 * by PID 1 launchd). GUI frameworks in the 64-slot table / shared_mm
	 * still fault in locklessly via macho_try_install_shared_pmd_rcu(),
	 * while short-lived CLI processes avoid wiring unused GUI PMDs.
	 */
	count = min_t(unsigned int,
		      (unsigned int)atomic_read(&snapshot->hot_pmd_claimed),
		      CACHE_PREWIRE_PMDS);
	for (unsigned int i = 0; i < count; i++) {
		unsigned long pmd_addr = READ_ONCE(snapshot->hot_pmd_addrs[i]);

		if (!pmd_addr)
			continue;
		if (!vma || pmd_addr < vma->vm_start || pmd_addr >= vma->vm_end)
			vma = vma_lookup(mm, pmd_addr);
		if (!vma || !vma_test(vma, VMA_MACHO_SHARED_PMD_BIT) ||
		    pmd_addr < vma->vm_start || pmd_addr + PMD_SIZE > vma->vm_end)
			continue;
		macho_prewire_shared_pmd(mm, vma, snapshot->shared_mm, pmd_addr);
	}
}
#endif

static int cache_check_snapshot_permissions(const struct cache_snapshot *snapshot)
{
	bool has_hsm = false;
	int err;

	for (unsigned int i = 0; i < snapshot->nfiles; i++) {
		struct file *source = snapshot->source_files[i];
		unsigned long mask = snapshot->source_prot_mask[i];
		unsigned int prot;

		err = inode_permission(file_mnt_idmap(source),
				       file_inode(source), MAY_READ);
		if (err)
			return err;
		for_each_set_bit(prot, &mask, 8) {
			err = security_mmap_file(source, prot, MAP_PRIVATE);
			if (err)
				return err;
		}
		if (unlikely(FMODE_FSNOTIFY_HSM(source->f_mode)))
			has_hsm = true;
	}

	if (likely(!snapshot->unusual_backing_prot)) {
		if (snapshot->pager_ro_backing) {
			err = security_mmap_file(snapshot->pager_ro_backing,
						 PROT_READ, MAP_PRIVATE);
			if (err)
				return err;
		}
		if (snapshot->pager_rw_backing) {
			err = security_mmap_file(snapshot->pager_rw_backing,
						 PROT_READ | PROT_WRITE,
						 MAP_PRIVATE);
			if (err)
				return err;
		}
		if (snapshot->config_backing) {
			err = security_mmap_file(snapshot->config_backing,
						 PROT_READ, MAP_PRIVATE);
			if (err)
				return err;
		}
	} else {
		for (unsigned int i = 0; i < snapshot->nmaps; i++) {
			const struct cache_map *map = &snapshot->maps[i];
			struct file *file = map->backing ?: map->source;

			if (map->source && map->backing) {
				err = security_mmap_file(map->source,
							 map->request.initial,
							 MAP_PRIVATE);
				if (err)
					return err;
			}
			err = security_mmap_file(file, map->request.initial,
						 MAP_PRIVATE);
			if (err)
				return err;
		}
	}

	if (unlikely(has_hsm)) {
		for (unsigned int i = 0; i < snapshot->nmaps; i++) {
			const struct cache_map *map = &snapshot->maps[i];
			const struct cache_request_map *req = &map->request;
			struct file *file = map->backing ?: map->source;
			loff_t off = map->backing ? 0 : req->offset;

			if (map->source && map->backing) {
				err = fsnotify_mmap_perm(map->source,
							 req->initial,
							 req->offset,
							 req->size);
				if (err)
					return err;
			}
			err = fsnotify_mmap_perm(file, req->initial, off,
						 req->size);
			if (err)
				return err;
		}
	}
	return 0;
}

static int cache_attach_maps(struct mm_struct *mm, struct cache_snapshot *snapshot,
			     const struct cache_map *maps, unsigned int nmaps,
			     u64 region_end, u64 base, bool check_empty_region)
{
	struct darwin_mm *dmm = darwin_mm_ensure(mm);
	unsigned int mapped = 0;
	bool need_populate = false;
	bool capture_templates = false;
	LIST_HEAD(uf);
	int err;

	if (!dmm)
		return -ENOMEM;

#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
	if (snapshot && snapshot->pending && !snapshot->shared_mm)
		snapshot->shared_mm = macho_submap_alloc();
#endif

	if (!check_empty_region || !snapshot || snapshot->pending) {
		for (unsigned int i = 0; i < nmaps; i++) {
			const struct cache_map *map = &maps[i];
			const struct cache_request_map *req = &map->request;
			struct file *file = map->backing ?: map->source;
			loff_t off = map->backing ? 0 : req->offset;

			err = security_mmap_file(file, req->initial, MAP_PRIVATE);
			if (!err)
				err = fsnotify_mmap_perm(file, req->initial, off,
							 req->size);
			if (err)
				return err;
		}
	}

	if (snapshot && snapshot->pending && nmaps) {
		snapshot->templates = kvcalloc(nmaps,
					       sizeof(*snapshot->templates),
					       GFP_KERNEL_ACCOUNT);
		if (snapshot->templates)
			capture_templates = true;
	}

	if (mmap_write_lock_killable(mm))
		return -EINTR;
	if (READ_ONCE(dmm->shared_cache)) {
		mmap_write_unlock(mm);
		return -EALREADY;
	}
	if (check_empty_region &&
	    find_vma_intersection(mm, MACHO_SHARED_REGION_START, region_end)) {
		mmap_write_unlock(mm);
		return -ENOMEM;
	}

	if (likely(check_empty_region && snapshot && !snapshot->pending &&
		   snapshot->fast_ready &&
		   macho_mm_can_fast_attach_shared(mm))) {
		err = macho_attach_shared_vmas(mm, snapshot->templates,
					       snapshot->ntemplates,
					       snapshot->total_pages,
					       snapshot->data_pages,
					       snapshot->accounted_pages,
					       &uf);
		goto finish_attach;
	}

	if (capture_templates && !macho_mm_can_fast_attach_shared(mm))
		capture_templates = false;

	err = 0;
	while (mapped < nmaps) {
		const struct cache_map *map = &maps[mapped];
		const struct cache_request_map *req = &map->request;
		struct file *file = map->backing ?: map->source;
		unsigned long pgoff = map->backing ? 0 : (req->offset >> PAGE_SHIFT);
		unsigned long populate = 0;
		unsigned long addr;
		vma_flags_t vma_flags = EMPTY_VMA_FLAGS;
		bool share_pmd = false;

		if (!(req->initial & PROT_WRITE) &&
		    (!(req->maximum & PROT_WRITE) ||
		     (map->backing && map->source))) {
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
			if (snapshot && snapshot->shared_mm &&
			    ALIGN(req->address, PMD_SIZE) + PMD_SIZE <=
			    req->address + req->size) {
				vma_flags_set(&vma_flags, VMA_MACHO_SHARED_PMD_BIT,
					      VMA_NOHUGEPAGE_BIT);
				share_pmd = true;
			}
#endif
			if (!share_pmd && !map->backing &&
			    !(req->maximum & PROT_WRITE)) {
				if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
				    req->size >= PMD_SIZE &&
				    !((req->address ^ req->offset) & (PMD_SIZE - 1)))
					vma_flags_set(&vma_flags, VMA_HUGEPAGE_BIT);
				if (!(req->maximum & PROT_EXEC))
					vma_flags_set(&vma_flags, VMA_RAND_READ_BIT);
			}
		}

		addr = do_mmap_macho(file, req->address, req->size, req->initial,
				     req->maximum, MAP_PRIVATE | MAP_FIXED_NOREPLACE,
				     vma_flags, pgoff, &populate, &uf);
		if (IS_ERR_VALUE(addr)) {
			err = addr;
			break;
		}
		if (addr != req->address) {
			do_munmap(mm, addr, req->size, &uf);
			err = -EFAULT;
			break;
		}
		if (unlikely(populate)) {
			need_populate = true;
			capture_templates = false;
		}
		mapped++;

		if (snapshot && snapshot->pending) {
			struct vm_area_struct *vma = vma_lookup(mm, addr);

			if (!vma) {
				err = -EFAULT;
				break;
			}
			if (capture_templates) {
				if (req->initial == PROT_EXEC || !vma->vm_ops ||
				    vma->vm_ops->open || vma->vm_ops->close ||
				    vma->vm_private_data || vma->vm_file != file) {
					capture_templates = false;
				} else if (vma->vm_start == addr &&
					   vma->vm_end == addr + req->size) {
					snapshot->templates[snapshot->ntemplates++] =
						(struct macho_shared_vma_template){
							.file = file,
							.start = addr,
							.end = addr + req->size,
							.pgoff = pgoff,
							.flags = vma->flags,
							.vm_ops = vma->vm_ops,
							.vm_private_data = vma->vm_private_data,
						};
				} else if (snapshot->ntemplates) {
					struct macho_shared_vma_template *prev =
						&snapshot->templates[snapshot->ntemplates - 1];
					unsigned long prev_pages =
						(prev->end - prev->start) >> PAGE_SHIFT;

					if (prev->end == addr &&
					    vma->vm_start == prev->start &&
					    vma->vm_end == addr + req->size &&
					    prev->file == file &&
					    prev->pgoff + prev_pages == pgoff &&
					    !memcmp(&vma->flags, &prev->flags,
						    sizeof(vma->flags)))
						prev->end = addr + req->size;
					else
						capture_templates = false;
				} else {
					capture_templates = false;
				}
			}
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
			if (share_pmd) {
				struct vm_area_struct sub_src = *vma;

				sub_src.vm_start = addr;
				sub_src.vm_end = addr + req->size;
				sub_src.vm_pgoff = pgoff;
				vma_flags_clear(&sub_src.flags,
						VMA_MAYWRITE_BIT,
						VMA_ACCOUNT_BIT);
				err = macho_submap_clone_vma(snapshot->shared_mm, &sub_src);
				if (err)
					break;
			}
#else
			(void)share_pmd;
#endif
		}
	}

	if (err) {
		while (mapped) {
			const struct cache_request_map *req = &maps[--mapped].request;

			do_munmap(mm, req->address, req->size, &uf);
		}
	} else if (capture_templates) {
		snapshot->templates_valid = true;
	}

finish_attach:
	if (!err) {
#if defined(CONFIG_BINFMT_MACHO) && defined(CONFIG_SPLIT_PTE_PTLOCKS)
		if (snapshot && snapshot->shared_mm && !dmm->shared_snapshot) {
			dmm->shared_snapshot = macho_shared_snapshot_get(snapshot);
			cache_prewire_hot_pmds(mm, snapshot);
		}
#endif
		if (snapshot && !snapshot->pending && snapshot->config_addr) {
			struct vm_area_struct *cfg_vma =
				vma_lookup(mm, snapshot->config_addr);

			if (cfg_vma && cfg_vma->vm_file == snapshot->config_backing)
				macho_premap_file_vma(cfg_vma,
						      snapshot->config_addr,
						      snapshot->config_addr +
						      CONFIG_BYTES);
		}
		WRITE_ONCE(dmm->shared_cache, base);
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);

	if (!err && unlikely(need_populate)) {
		for (unsigned int i = 0; i < nmaps; i++)
			mm_populate(maps[i].request.address, maps[i].request.size);
	}
	return err;
}

static int cache_auto_attach(struct mm_struct *mm, u64 *base_out)
{
	struct cache_snapshot *snapshot;
	u64 base;
	int err = -ENOMEM;

	if (atomic_read(&mm->mm_users) != 1 || (current->personality & READ_IMPLIES_EXEC))
		return -ENOMEM;
	snapshot = cache_snapshot_lookup_current();
	if (IS_ERR(snapshot))
		return PTR_ERR(snapshot);
	if (!snapshot)
		return -ENOMEM;

	if (cache_check_snapshot_permissions(snapshot))
		goto out;

	base = MACHO_SHARED_REGION_START + snapshot->slide;
	err = cache_attach_maps(mm, snapshot, snapshot->maps, snapshot->nmaps,
				snapshot->region_end, base, true);
	if (!err)
		*base_out = base;
	else if (err != -EINTR)
		err = -ENOMEM;
out:
	cache_snapshot_put(snapshot);
	return err;
}

/* The shared-region address is per mm; auto-attach an active snapshot on fresh exec. */
long macho_shared_region_check(u64 __user *address)
{
	struct mm_struct *mm = current->mm;
	u64 base = READ_ONCE(darwin_mm_ro(mm)->shared_cache);
	struct vm_area_struct *vma;
	bool mapped;

	/* No map_with_linking path exists. The sentinel forbids it. */
	if ((unsigned long)address == ULONG_MAX)
		return 0;
	if (!address) {
		if (base) {
			struct darwin_mm *dmm = darwin_mm(mm);

			if (dmm)
				WRITE_ONCE(dmm->shared_cache, 0);
		}
		return 0;
	}
	if (!base) {
		int err;

		if (!access_ok(address, sizeof(*address)))
			return -EFAULT;
		err = cache_auto_attach(mm, &base);
		if (!err)
			return put_user(base, address);
		base = READ_ONCE(darwin_mm_ro(mm)->shared_cache);
		if (!base)
			return err;
	}
	mmap_read_lock(mm);
	vma = vma_lookup(mm, base);
	mapped = vma && vma->vm_start == base && vma->vm_file &&
		 vma_test(vma, VMA_EXEC_BIT) && !vma->vm_pgoff;
	mmap_read_unlock(mm);
	if (!mapped)
		return -ENOMEM;
	return put_user(base, address);
}

long macho_shared_region_map(u32 nfiles, const void __user *files,
			    u32 nmaps, const void __user *maps)
{
	struct mm_struct *mm = current->mm;
	struct cache_plan *plan;
	struct cache_snapshot *builder = NULL, *matched = NULL;
	u64 total_data = 0;
	u32 slide = 0;
	unsigned int first = 0;
	int err;

	/* Initial bootstrap only. A sibling must not replace a VMA during rollback. */
	if (atomic_read(&mm->mm_users) != 1 || current->personality & READ_IMPLIES_EXEC)
		return -EBUSY;
	if (READ_ONCE(darwin_mm_ro(mm)->shared_cache))
		return -EALREADY;
	if (nfiles > CACHE_FILES || nmaps > CACHE_MAPS)
		return -EINVAL;
	if (!nfiles || !nmaps)
		return 0;
	plan = kvzalloc(sizeof(*plan), GFP_KERNEL_ACCOUNT);
	if (!plan)
		return -ENOMEM;
	plan->nfiles = nfiles;
	plan->nmaps = nmaps;
	err = -EFAULT;
	if (copy_from_user(plan->files, files, nfiles * sizeof(*plan->files)) ||
	    copy_from_user(plan->user_maps, maps, nmaps * sizeof(*plan->user_maps)))
		goto out;
	err = -EINVAL;
	if (plan->files[nfiles - 1].fd != -1 || plan->files[nfiles - 1].maps != 1 ||
	    plan->files[nfiles - 1].max_slide ||
	    plan->user_maps[0].address != MACHO_SHARED_REGION_START)
		goto out;
	/* Bound every slice before using caller-controlled mapping counts. */
	for (unsigned int i = 0; i < nfiles - 1; i++) {
		u32 count = plan->files[i].maps;

		if (!count || count >= nmaps - first || (i && plan->files[i].max_slide))
			goto out;
		first += count;
	}
	if (first != nmaps - 1)
		goto out;
	first = 0;
	for (unsigned int i = 0; i < nfiles - 1; i++) {
		struct file *file = fget(plan->files[i].fd);

		err = -EBADF;
		if (!file)
			goto out;
		plan->sources[i] = file;
		err = -EINVAL;
		if (i && file_inode(file)->i_sb != file_inode(plan->sources[0])->i_sb)
			goto out;
		err = macho_verify_cache_signature(file, 0, 0, &plan->covered[i]);
		if (err)
			goto out;
		err = cache_read_layout(plan, i, first);
		if (err)
			goto out;
		first += plan->files[i].maps;
	}
	plan->maps[first].request = plan->user_maps[first];
	err = -EINVAL;
	if (plan->maps[first].request.address != plan->config_address)
		goto out;
	/*
	 * Credentials and protections can differ even on cache hits. Check
	 * file-backed mappings' original file before borrowing any snapshot.
	 * Unslid file maps are checked by vm_mmap itself.
	 */
	for (unsigned int i = 0; i < nmaps; i++) {
		const struct cache_map *map = &plan->maps[i];
		const struct cache_request_map *req = &map->request;

		err = -EINVAL;
		if (!req->size || !PAGE_ALIGNED(req->address | req->size | req->offset) ||
		    req->address < MACHO_SHARED_REGION_START ||
		    !cache_contains(plan->region_end, req->address, req->size))
			goto out;
		for (unsigned int j = 0; j < i; j++) {
			const struct cache_request_map *earlier = &plan->maps[j].request;

			if (req->address < earlier->address + earlier->size &&
			    earlier->address < req->address + req->size)
				goto out;
		}
		if (!map->source || !req->slide_size)
			continue;
		total_data += req->size;
		if (total_data > CACHE_SNAPSHOT_LIMIT)
			goto out;
		err = cache_source_permission(map);
		if (err)
			goto out;
	}
	/* Build an immutable read-only backing for the dyld config page. */
	err = cache_prepare_config(&plan->maps[first]);
	if (err)
		goto out;
	err = cache_snapshot_acquire(plan, &builder, &matched, &slide);
	if (err)
		goto out;
	for (unsigned int i = 0; i < nmaps; i++) {
		struct cache_map *map = &plan->maps[i];
		struct cache_request_map *req = &map->request;

		err = -EINVAL;
		if (!cache_contains(plan->region_end, req->address + slide, req->size))
			goto out;
		req->address += slide;
		if (map->source && req->slide_size && !map->backing) {
			err = cache_prepare_data(map, slide, plan->region_end);
			if (err)
				goto out;
		}
	}
	err = cache_attach_maps(mm, builder ?: matched, plan->maps, nmaps,
				plan->region_end, MACHO_SHARED_REGION_START + slide, false);
out:
	cache_snapshot_finish(builder, plan, !err);
	cache_snapshot_put(matched);
	for (unsigned int i = 0; i < nmaps; i++)
		if (plan->maps[i].backing)
			fput(plan->maps[i].backing);
	for (unsigned int i = 0; i < nfiles; i++)
		if (plan->sources[i])
			fput(plan->sources[i]);
	kvfree(plan);
	return err;
}
