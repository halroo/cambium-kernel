// SPDX-License-Identifier: GPL-2.0-only OR MIT

#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/macho_hid.h>
#include <linux/macho_hid_shmem.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/userfaultfd_k.h>
#include <linux/vmalloc.h>

#define HID_SHMEM_VERSION	4
#define HID_QUEUE_ENTRIES	240
#define HID_GLOBAL_MEMORY	0
#define HID_MAP_ANYWHERE	0x00000001
#define HID_MAP_READ_ONLY	0x00001000

/*
 * x86-64 IOHIDFamily EvOffsets, EvGlobals and NXEQElement ABI. NXEvent
 * payloads are zeroed because this driver does not produce input events.
 */
struct macho_hid_queue_entry {
	s32 next;
	s32 semaphore;
	u8 event[88];
};

struct macho_hid_globals {
	s32 cursor_semaphore;
	s32 event_number;
	s32 buttons;
	s32 event_flags;
	s32 vert_retrace_clock;
	s16 cursor_location[2];
	s32 frame;
	s16 work_bounds[4];
	s16 mouse_rect[4];
	s32 version;
	s32 struct_size;
	s32 last_frame;
	s32 screen_cursor_fixed[2];
	s32 desktop_cursor_fixed[2];
	u32 reserved[27];
	u32 cursor_flags;
	s32 moved_mask;
	s32 wait_cursor_semaphore;
	s32 last_event_sent;
	s32 last_event_consumed;
	s32 wait_cursor_up;
	u8 context_timed_out;
	u8 wait_cursor_enabled;
	u8 global_wait_cursor_enabled;
	u8 padding;
	s32 wait_threshold;
	s32 queue_head;
	s32 queue_tail;
	s32 queue_last;
	struct macho_hid_queue_entry queue[HID_QUEUE_ENTRIES];
};

struct macho_hid_memory {
	s32 globals_offset;
	s32 private_offset;
	struct macho_hid_globals globals;
};

static_assert(offsetof(struct macho_hid_globals, version) == 44);
static_assert(offsetof(struct macho_hid_globals, queue_head) == 212);
static_assert(offsetof(struct macho_hid_globals, queue) == 224);
static_assert(sizeof(struct macho_hid_queue_entry) == 96);
static_assert(sizeof(struct macho_hid_globals) == 23264);
static_assert(offsetof(struct macho_hid_memory, globals) == 8);

#define HID_MEMORY_SIZE		sizeof(struct macho_hid_memory)
#define HID_MAPPED_SIZE		PAGE_ALIGN(HID_MEMORY_SIZE)

struct macho_hid_backing {
	struct file *file;
	void *memory;
	struct page **pages;
	unsigned long size;
};

struct macho_hid_session {
	struct macho_hid_backing backing;
};

enum {
	HID_SESSION_CLOSED,
	HID_SESSION_RESERVED,
	HID_SESSION_EVENTS_OPEN,
};

static atomic_t hid_session_open = ATOMIC_INIT(HID_SESSION_CLOSED);
static atomic64_t hid_next_map_id = ATOMIC64_INIT(0);

static int macho_hid_backing_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_hid_backing_ops = {
	.open = macho_hid_backing_open,
};

static void macho_hid_reset_memory(struct macho_hid_session *session, bool clean)
{
	struct macho_hid_memory *memory = session->backing.memory;
	struct macho_hid_globals *globals = &memory->globals;
	s32 event_flags = clean ? 0 : READ_ONCE(globals->event_flags);

	memset(memory, 0, HID_MAPPED_SIZE);
	memory->globals_offset = offsetof(struct macho_hid_memory, globals);
	globals->version = HID_SHMEM_VERSION;
	globals->struct_size = sizeof(*globals);
	globals->event_number = 13;
	globals->event_flags = event_flags;
	globals->wait_cursor_enabled = 1;
	globals->global_wait_cursor_enabled = 1;
	globals->wait_threshold = 12 * (1000 / 16) / 10;

	/* IOHIDSystem starts the cursor at (16, 16) before createShmem. */
	if (!clean) {
		globals->last_frame = 3;
		for (unsigned int i = 0; i < 2; i++) {
			globals->cursor_location[i] = 16;
			globals->screen_cursor_fixed[i] = 16 << 8;
			globals->desktop_cursor_fixed[i] = 16 << 8;
		}
	}

	globals->queue_head = 1;
	globals->queue_tail = 1;
	for (unsigned int i = 0; i < HID_QUEUE_ENTRIES - 1; i++)
		globals->queue[i].next = i + 1;

	for (unsigned int i = 0; i < (HID_MAPPED_SIZE >> PAGE_SHIFT); i++)
		set_page_dirty(session->backing.pages[i]);
}

static int macho_hid_backing_create(struct macho_hid_backing *backing,
				    const char *name, unsigned long size)
{
	unsigned int nr_pages = PAGE_ALIGN(size) >> PAGE_SHIFT;
	unsigned int i = 0;
	struct inode *inode;
	int err = -ENOMEM;

	backing->size = size;
	backing->pages = kcalloc(nr_pages, sizeof(*backing->pages), GFP_KERNEL);
	if (!backing->pages)
		return -ENOMEM;

	backing->file = shmem_file_setup(name, size, EMPTY_VMA_FLAGS);
	if (IS_ERR(backing->file)) {
		err = PTR_ERR(backing->file);
		goto free_pages;
	}

	/*
	 * Only the original file and its kernel-created clones expose shmem
	 * operations. In particular, disallow reopening via procfs map_files.
	 */
	inode = file_inode(backing->file);
	inode->i_fop = &macho_hid_backing_ops;
	inode->i_flags |= S_IMMUTABLE;
	/* The vmap must stay backed by the same pages as future user faults. */
	mapping_set_unevictable(backing->file->f_mapping);

	for (; i < nr_pages; i++) {
		struct page *page = shmem_read_mapping_page(backing->file->f_mapping, i);

		if (IS_ERR(page)) {
			err = PTR_ERR(page);
			goto release_pages;
		}
		backing->pages[i] = page;
		/* The kernel writes through vmap, outside the userspace PTEs. */
		set_page_dirty(page);
	}

	backing->memory = vmap(backing->pages, nr_pages, VM_MAP, PAGE_KERNEL);
	if (backing->memory)
		return 0;

release_pages:
	while (i)
		put_page(backing->pages[--i]);
	fput(backing->file);
free_pages:
	kfree(backing->pages);
	return err;
}

static void macho_hid_backing_destroy(struct macho_hid_backing *backing)
{
	unsigned int nr_pages = PAGE_ALIGN(backing->size) >> PAGE_SHIFT;
	struct inode *inode = file_inode(backing->file);

	/* Revoke every alias, including VMAs moved since they were mapped. */
	vunmap(backing->memory);
	inode_lock(inode);
	truncate_setsize(inode, 0);
	inode_unlock(inode);
	for (unsigned int i = 0; i < nr_pages; i++)
		put_page(backing->pages[i]);
	kfree(backing->pages);
	fput(backing->file);
}

struct macho_hid_session *macho_hid_session_create(void)
{
	struct macho_hid_session *session;
	int err = -ENOMEM;

	if (atomic_cmpxchg(&hid_session_open, HID_SESSION_CLOSED, HID_SESSION_RESERVED))
		return ERR_PTR(-EBUSY);

	session = kzalloc_obj(*session);
	if (!session)
		goto clear_open;

	err = macho_hid_backing_create(&session->backing, "darwin-iohid",
				       HID_MEMORY_SIZE);
	if (err)
		goto free_session;

	macho_hid_reset_memory(session, true);
	return session;

free_session:
	kfree(session);
clear_open:
	atomic_set(&hid_session_open, HID_SESSION_CLOSED);
	return ERR_PTR(err);
}

void macho_hid_session_destroy(struct macho_hid_session *session)
{
	if (!session)
		return;

	atomic_set(&hid_session_open, HID_SESSION_RESERVED);
	macho_hid_backing_destroy(&session->backing);
	kfree(session);
	atomic_set(&hid_session_open, HID_SESSION_CLOSED);
}

int macho_hid_session_initialize(struct macho_hid_session *session, u64 version)
{
	/* The version input to IOHIDSystem::createShmem is unused. */
	macho_hid_reset_memory(session, false);
	atomic_set_release(&hid_session_open, HID_SESSION_EVENTS_OPEN);
	return 0;
}

bool macho_hid_session_events_open(void)
{
	return atomic_read_acquire(&hid_session_open) == HID_SESSION_EVENTS_OPEN;
}

static int macho_hid_backing_map(struct macho_hid_backing *backing, u32 memory_type,
				 u64 options, u64 requested_address, u64 *address,
				 u64 *size, u64 *map_id)
{
	struct mm_struct *mm = current->mm;
	unsigned long mapped_size = PAGE_ALIGN(backing->size);
	unsigned long mapped, populate, addr = 0;
	unsigned long flags = MAP_SHARED;
	unsigned long prot = PROT_READ;
	struct vm_area_struct *vma;
	struct file *file;
	u64 id;
	LIST_HEAD(uf);
	int err;

	if (!mm || memory_type != HID_GLOBAL_MEMORY ||
	    options & ~(HID_MAP_ANYWHERE | HID_MAP_READ_ONLY))
		return -EINVAL;
	if (!(options & HID_MAP_ANYWHERE)) {
		if (!PAGE_ALIGNED(requested_address) ||
		    requested_address > TASK_SIZE - mapped_size)
			return -EINVAL;
		addr = requested_address;
		flags |= MAP_FIXED_NOREPLACE;
	}
	if (!(options & HID_MAP_READ_ONLY))
		prot |= PROT_WRITE;

	if (current->personality & READ_IMPLIES_EXEC)
		return -EPERM;

	/* A distinct file identifies each mapping for failed-reply rollback. */
	file = alloc_file_clone(backing->file, prot & PROT_WRITE ? O_RDWR : O_RDONLY,
				backing->file->f_op);
	if (IS_ERR(file))
		return PTR_ERR(file);
	id = atomic64_inc_return(&hid_next_map_id);
	if (!id)
		id = atomic64_inc_return(&hid_next_map_id);
	file->private_data = (void *)(unsigned long)id;

	err = security_mmap_file(file, prot, flags);
	if (err)
		goto put_file;
	if (mmap_write_lock_killable(mm)) {
		err = -EINTR;
		goto put_file;
	}
	mapped = do_mmap(file, addr, mapped_size, prot, flags,
			 mk_vma_flags(VMA_DONTCOPY_BIT, VMA_DONTDUMP_BIT,
				      VMA_DONTEXPAND_BIT),
			 0, &populate, &uf);
	if (!IS_ERR_VALUE(mapped)) {
		vma = vma_lookup(mm, mapped);
		vma_start_write(vma);
		vma_clear_flags(vma, VMA_MAYEXEC_BIT);
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	if (IS_ERR_VALUE(mapped)) {
		err = mapped;
	} else {
		*address = mapped;
		*size = backing->size;
		*map_id = id;
	}
put_file:
	fput(file);
	return err;
}

static int macho_hid_backing_unmap(struct macho_hid_backing *backing, u32 memory_type,
				   u64 address, u64 map_id)
{
	struct mm_struct *mm = current->mm;
	unsigned long mapped_size = PAGE_ALIGN(backing->size);
	unsigned long start = address, end = start + mapped_size;
	unsigned long cursor = start;
	LIST_HEAD(uf);
	int err = -EINVAL;

	if (!mm || memory_type != HID_GLOBAL_MEMORY || !PAGE_ALIGNED(start) ||
	    start > TASK_SIZE - mapped_size)
		return -EINVAL;
	if (mmap_write_lock_killable(mm))
		return -EINTR;

	while (cursor < end) {
		struct vm_area_struct *vma = vma_lookup(mm, cursor);

		if (!vma || !vma->vm_file ||
		    file_inode(vma->vm_file) != file_inode(backing->file) ||
		    (map_id && map_id != (unsigned long)vma->vm_file->private_data) ||
		    vma->vm_pgoff + ((cursor - vma->vm_start) >> PAGE_SHIFT) !=
		    ((cursor - start) >> PAGE_SHIFT))
			goto unlock;
		cursor = vma->vm_end;
	}
	err = do_munmap(mm, start, mapped_size, &uf);
unlock:
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);
	return err;
}

int macho_hid_session_map(struct macho_hid_session *session, u32 memory_type,
			  u64 options, u64 requested_address, u64 *address,
			  u64 *size, u64 *map_id)
{
	return macho_hid_backing_map(&session->backing, memory_type, options,
				     requested_address, address, size, map_id);
}

int macho_hid_session_unmap(struct macho_hid_session *session, u32 memory_type,
			    u64 address, u64 map_id)
{
	return macho_hid_backing_unmap(&session->backing, memory_type, address, map_id);
}

#define HID_EVENT_QUEUE_CAPACITY	16384
#define HID_EVENT_TYPE_BUTTON		2
#define HID_EVENT_TYPE_KEYBOARD		3
#define HID_EVENT_TYPE_POINTER		17
#define HID_EVENT_ABSOLUTE		BIT(0)
#define HID_EVENT_COLLECTION		BIT(1)

/* IODataQueueMemory and IODataQueueAppendix, with one mach_msg_header_t. */
struct macho_hid_event_memory {
	u32 capacity;
	u32 head;
	u32 tail;
	u8 data[HID_EVENT_QUEUE_CAPACITY];
	u32 appendix_version;
	u32 appendix_message[6];
};

/* IOHIDSystemQueueElement is packed with four-byte alignment. */
struct macho_hid_event_envelope {
	u64 timestamp;
	u64 sender_id;
	u32 options;
	u32 attribute_length;
	u32 event_count;
} __packed __aligned(4);

struct macho_hid_event_data {
	u32 size;
	u32 type;
	u32 options;
	u8 depth;
	u8 reserved[3];
};

/* x, y and z are the bit representations of IEEE binary64 coordinates. */
struct macho_hid_pointer_event {
	struct macho_hid_event_data event;
	u64 x, y, z;
	u32 buttons;
	u32 reserved;
} __packed __aligned(4);

struct macho_hid_button_event {
	struct macho_hid_event_data event;
	u32 buttons;
	u32 pressure;
	u8 number;
	u8 state;
	u16 reserved;
	u32 click_count;
};

struct macho_hid_pointer_entry {
	u32 size;
	struct macho_hid_event_envelope envelope;
	struct macho_hid_pointer_event pointer;
};

struct macho_hid_button_entry {
	struct macho_hid_event_envelope envelope;
	struct macho_hid_button_event button;
};

struct macho_hid_keyboard_event {
	struct macho_hid_event_data event;
	u16 usage_page;
	u16 usage;
	u32 down;
	u32 flags;
	u8 press_count;
	u8 reserved[3];
};

struct macho_hid_keyboard_entry {
	u32 size;
	struct macho_hid_event_envelope envelope;
	struct macho_hid_keyboard_event keyboard;
};

static_assert(offsetof(struct macho_hid_event_memory, data) == 12);
static_assert(sizeof(struct macho_hid_event_memory) == HID_EVENT_QUEUE_CAPACITY + 40);
static_assert(sizeof(struct macho_hid_event_envelope) == 28);
static_assert(sizeof(struct macho_hid_event_data) == 16);
static_assert(sizeof(struct macho_hid_pointer_event) == 48);
static_assert(sizeof(struct macho_hid_button_event) == 32);
static_assert(sizeof(struct macho_hid_keyboard_event) == 32);
static_assert(sizeof(struct macho_hid_pointer_entry) == 80);
static_assert(sizeof(struct macho_hid_button_entry) == 60);
static_assert(sizeof(struct macho_hid_keyboard_entry) == 64);

struct macho_hid_event_queue {
	struct macho_hid_backing backing;
	raw_spinlock_t lock;
	u64 sender_id;
	u32 tail;
};

struct macho_hid_event_queue *macho_hid_event_queue_create(u64 sender_id)
{
	struct macho_hid_event_queue *queue;
	struct macho_hid_event_memory *memory;
	int err;

	queue = kzalloc_obj(*queue);
	if (!queue)
		return ERR_PTR(-ENOMEM);

	err = macho_hid_backing_create(&queue->backing, "darwin-iohid-event",
				       sizeof(*memory));
	if (err) {
		kfree(queue);
		return ERR_PTR(err);
	}

	raw_spin_lock_init(&queue->lock);
	queue->sender_id = sender_id;
	memory = queue->backing.memory;
	memory->capacity = HID_EVENT_QUEUE_CAPACITY;
	return queue;
}

void macho_hid_event_queue_destroy(struct macho_hid_event_queue *queue)
{
	if (!queue)
		return;

	macho_hid_backing_destroy(&queue->backing);
	kfree(queue);
}

int macho_hid_event_queue_map(struct macho_hid_event_queue *queue, u32 memory_type,
			      u64 options, u64 requested_address, u64 *address,
			      u64 *size, u64 *map_id)
{
	return macho_hid_backing_map(&queue->backing, memory_type, options,
				     requested_address, address, size, map_id);
}

int macho_hid_event_queue_unmap(struct macho_hid_event_queue *queue, u32 memory_type,
				u64 address, u64 map_id)
{
	return macho_hid_backing_unmap(&queue->backing, memory_type, address, map_id);
}

static u64 macho_hid_coordinate(s32 value, bool absolute)
{
	u32 magnitude = value < 0 ? -(s64)value : value;
	unsigned int exponent;

	if (!magnitude)
		return 0;

	/* Both signed counts and 16.16 coordinates fit exactly in binary64. */
	exponent = fls(magnitude) - 1;
	return (value < 0 ? BIT_ULL(63) : 0) |
	       ((u64)(1023 + exponent - (absolute ? 16 : 0)) << 52) |
	       ((u64)(magnitude ^ BIT(exponent)) << (52 - exponent));
}

static void macho_hid_write_event(u8 *data, u32 size, u64 sender_id,
				  const struct macho_hid_pointer_report *report)
{
	u32 count = hweight32(report->changed);
	u32 options = report->absolute ? HID_EVENT_ABSOLUTE : 0;
	struct macho_hid_pointer_entry pointer = {
		.size = size - sizeof(u32),
		.envelope = {
			.timestamp = report->time_ns,
			.sender_id = sender_id,
			.options = options,
			.event_count = 1 + count,
		},
		.pointer = {
			.event = {
				.size = sizeof(pointer.pointer),
				.type = HID_EVENT_TYPE_POINTER,
				.options = options | (count ? HID_EVENT_COLLECTION : 0),
			},
			.x = macho_hid_coordinate(report->x, report->absolute),
			.y = macho_hid_coordinate(report->y, report->absolute),
			.buttons = report->buttons,
		},
	};
	unsigned long changed = report->changed;
	unsigned int bit;
	u32 child_count = 0;

	memcpy(data, &pointer, sizeof(pointer));
	data += sizeof(pointer);
	for_each_set_bit(bit, &changed, 32) {
		bool pressed = report->buttons & BIT(bit);
		struct macho_hid_button_entry child = {
			.envelope = {
				.timestamp = report->time_ns,
				.options = HID_EVENT_ABSOLUTE,
				.event_count = ++child_count,
			},
			.button = {
				.event = {
					.size = sizeof(child.button),
					.type = HID_EVENT_TYPE_BUTTON,
					.options = HID_EVENT_ABSOLUTE,
					.depth = 1,
				},
				.buttons = report->buttons,
				.pressure = pressed ? 0x10000 : 0,
				.number = bit + 1,
				.state = pressed,
				.click_count = 1,
			},
		};

		memcpy(data, &child, sizeof(child));
		data += sizeof(child);
	}
}

static void macho_hid_write_keyboard_event(u8 *data, u32 size, u64 sender_id,
					   const struct macho_hid_pointer_report *report)
{
	struct macho_hid_keyboard_entry entry = {
		.size = size - sizeof(u32),
		.envelope = {
			.timestamp = report->time_ns,
			.sender_id = sender_id,
			.options = HID_EVENT_ABSOLUTE,
			.event_count = 1,
		},
		.keyboard = {
			.event = {
				.size = sizeof(entry.keyboard),
				.type = HID_EVENT_TYPE_KEYBOARD,
				.options = HID_EVENT_ABSOLUTE,
			},
			.usage_page = MACHO_HID_KEY_USAGE_PAGE,
			.usage = report->key_usage,
			.down = report->key_down,
			.press_count = 1,
		},
	};

	memcpy(data, &entry, sizeof(entry));
}

static bool macho_hid_valid_head(u32 head)
{
	return head <= HID_EVENT_QUEUE_CAPACITY && IS_ALIGNED(head, sizeof(u32));
}

bool macho_hid_event_queue_push(struct macho_hid_event_queue *queue,
				const struct macho_hid_pointer_report *report)
{
	struct macho_hid_event_memory *memory = queue->backing.memory;
	u32 size = report->key_usage ? sizeof(struct macho_hid_keyboard_entry) :
		   sizeof(struct macho_hid_pointer_entry) +
		   sizeof(struct macho_hid_button_entry) * hweight32(report->changed);
	unsigned long flags;
	bool wake = false;
	u32 head, tail, start;

	if (!report->key_usage && !report->absolute && !report->x && !report->y &&
	    !report->changed)
		return false;

	raw_spin_lock_irqsave(&queue->lock, flags);
	tail = queue->tail;
	/* Pair with the consumer's release of the entries it has read. */
	head = smp_load_acquire(&memory->head);
	if (!macho_hid_valid_head(head))
		goto out;

	start = tail;
	if (tail >= head) {
		if (HID_EVENT_QUEUE_CAPACITY - tail < size) {
			if (head <= size)
				goto full;

			/* Dequeue uses the entry size at the old tail as a wrap marker. */
			if (HID_EVENT_QUEUE_CAPACITY - tail >= sizeof(u32))
				WRITE_ONCE(*(u32 *)(memory->data + tail), size - sizeof(u32));
			start = 0;
		}
	} else if (head - tail <= size) {
		goto full;
	}

	if (report->key_usage)
		macho_hid_write_keyboard_event(memory->data + start, size, queue->sender_id,
					       report);
	else
		macho_hid_write_event(memory->data + start, size, queue->sender_id, report);
	queue->tail = start + size;
	/* The consumer acquires tail before reading the new entry. */
	smp_store_release(&memory->tail, queue->tail);

	if (head != tail) {
		/* Pair with the consumer's empty-queue check after advancing head. */
		smp_mb();
		head = READ_ONCE(memory->head);
	}
	wake = head == tail;
	goto out;

full:
	/* Darwin also requests a wakeup when a full queue drops an event. */
	wake = true;
out:
	raw_spin_unlock_irqrestore(&queue->lock, flags);
	return wake;
}

bool macho_hid_event_queue_push_raw(struct macho_hid_event_queue *queue,
				    const void *payload, u32 payload_size)
{
	struct macho_hid_event_memory *memory;
	u32 aligned_payload, size, head, tail, start;
	unsigned long flags;
	bool wake = false;

	if (!queue || !payload || !payload_size)
		return false;
	aligned_payload = ALIGN(payload_size, sizeof(u32));
	size = sizeof(u32) + aligned_payload;
	if (size >= HID_EVENT_QUEUE_CAPACITY)
		return false;

	memory = queue->backing.memory;
	raw_spin_lock_irqsave(&queue->lock, flags);
	tail = queue->tail;
	head = smp_load_acquire(&memory->head);
	if (!macho_hid_valid_head(head))
		goto out;

	start = tail;
	if (tail >= head) {
		if (HID_EVENT_QUEUE_CAPACITY - tail < size) {
			if (head <= size)
				goto full;
			if (HID_EVENT_QUEUE_CAPACITY - tail >= sizeof(u32))
				WRITE_ONCE(*(u32 *)(memory->data + tail),
					   aligned_payload);
			start = 0;
		}
	} else if (head - tail <= size) {
		goto full;
	}

	WRITE_ONCE(*(u32 *)(memory->data + start), payload_size);
	memcpy(memory->data + start + sizeof(u32), payload, payload_size);
	if (aligned_payload > payload_size)
		memset(memory->data + start + sizeof(u32) + payload_size, 0,
		       aligned_payload - payload_size);
	queue->tail = start + size;
	smp_store_release(&memory->tail, queue->tail);

	if (head != tail) {
		smp_mb();
		head = READ_ONCE(memory->head);
	}
	wake = head == tail;
	goto out;

full:
	wake = true;
out:
	raw_spin_unlock_irqrestore(&queue->lock, flags);
	return wake;
}

struct macho_hid_raw_shmem {
	struct macho_hid_backing backing;
};

struct macho_hid_raw_shmem *macho_hid_raw_shmem_create(const char *name,
						       unsigned long size)
{
	struct macho_hid_raw_shmem *shmem;
	int err;

	if (!size)
		return ERR_PTR(-EINVAL);
	shmem = kzalloc_obj(*shmem);
	if (!shmem)
		return ERR_PTR(-ENOMEM);
	err = macho_hid_backing_create(&shmem->backing, name, size);
	if (err) {
		kfree(shmem);
		return ERR_PTR(err);
	}
	memset(shmem->backing.memory, 0, PAGE_ALIGN(size));
	return shmem;
}

void macho_hid_raw_shmem_destroy(struct macho_hid_raw_shmem *shmem)
{
	if (!shmem)
		return;
	macho_hid_backing_destroy(&shmem->backing);
	kfree(shmem);
}

void *macho_hid_raw_shmem_ptr(struct macho_hid_raw_shmem *shmem)
{
	return shmem ? shmem->backing.memory : NULL;
}

int macho_hid_raw_shmem_map(struct macho_hid_raw_shmem *shmem, u32 memory_type,
			    u64 options, u64 requested_address, u64 *address,
			    u64 *size, u64 *map_id)
{
	return macho_hid_backing_map(&shmem->backing, memory_type, options,
				     requested_address, address, size, map_id);
}

int macho_hid_raw_shmem_unmap(struct macho_hid_raw_shmem *shmem, u32 memory_type,
			      u64 address, u64 map_id)
{
	return macho_hid_backing_unmap(&shmem->backing, memory_type, address,
				       map_id);
}

bool macho_hid_event_queue_pending(struct macho_hid_event_queue *queue)
{
	struct macho_hid_event_memory *memory = queue->backing.memory;
	unsigned long flags;
	bool pending;
	u32 head;

	raw_spin_lock_irqsave(&queue->lock, flags);
	head = READ_ONCE(memory->head);
	pending = macho_hid_valid_head(head) && head != queue->tail;
	raw_spin_unlock_irqrestore(&queue->lock, flags);
	return pending;
}
