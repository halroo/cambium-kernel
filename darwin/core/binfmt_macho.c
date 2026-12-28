// SPDX-License-Identifier: GPL-2.0-only OR MIT
/* Restricted loader for freestanding x86-64 Mach-O executables. */
#include <linux/binfmts.h>
#include <linux/blkdev.h>
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <linux/cred.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dm-verity-loadpin.h>
#include <linux/log2.h>
#include <linux/macho.h>
#include <linux/macho_audit.h>
#include <linux/macho_fs.h>
#include <linux/macho_proc.h>
#include <linux/macho_der.h>
#include <linux/macho_entitlement.h>
#include <linux/macho_lwcr.h>
#include <linux/macho_memory.h>
#include <linux/macho_protected.h>
#include <linux/macho_quarantine.h>
#include <linux/macho_responsibility.h>
#include <linux/macho_sandbox.h>
#include <linux/macho_sched.h>
#include <linux/macho_cred.h>
#include <linux/macho_ipc.h>
#include <linux/macho_signal.h>
#include <linux/macho_resource.h>
#include <linux/user_namespace.h>
#include <linux/macho_time.h>
#include <linux/macho_host.h>
#include <linux/timekeeper_internal.h>
#include <linux/timekeeping.h>
#include <vdso/clocksource.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fsnotify.h>
#include <linux/init.h>
#include <linux/iversion.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/major.h>
#include <linux/math64.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/macho_cpu_monitor.h>
#include <linux/macho_shared_region.h>
#include <linux/highmem.h>
#include <linux/huge_mm.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/once.h>
#include <linux/oom.h>
#include <linux/pagemap.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/security.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/static_call.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/userfaultfd_k.h>
#include <linux/xattr.h>
#include <asm/elf.h>
#include <asm/cpufeature.h>
#include <asm/processor.h>
#ifdef CONFIG_X86
#include <asm/mmu_context.h>
#include <asm/tsc.h>
#endif
#if defined(CONFIG_X86_64) && defined(CONFIG_PARAVIRT_CLOCK)
#include <asm/pvclock.h>
#endif

#include "macho_cs_internal.h"

#define MACHO_SPAWN_PLUGIN_DISABLE_A_KEYS	0x1U
#define MACHO_SPAWN_DATALESS_IOPOLICY		0x4U
#define MACHO_SPAWN_PAGEIN_TELEMETRY		0x8U
#define MACHO_SPAWN_SUPPORTED_OPTIONS		(MACHO_SPAWN_PLUGIN_DISABLE_A_KEYS | \
						 MACHO_SPAWN_DATALESS_IOPOLICY | \
						 MACHO_SPAWN_PAGEIN_TELEMETRY)
#define MACHO_DEFAULT_DYLD		"/usr/lib/dyld"

struct macho_spawn_attributes {
	u16 flags, padding;
	u32 sigdefault, sigmask;
	s32 pgroup;
	s32 binprefs[4], pcontrol;
	u32 process_type;
	u64 cpu_percent, cpu_interval;
	u64 historical_coalition;
	u16 memory_flags, memory_padding;
	s32 memory_defaults[3];
	u64 qos_clamp;
	s32 task_role;
	s32 thread_limit; /* Notification threshold on development and debug kernels. */
	u64 max_address;
	u8 no_smt, mixed_page_size, tecs, policy_padding;
	u32 platform;
	s32 subtypes[4];
	u32 options;
	u32 debug_resource_thresholds[4];
	u32 privileged_crash_behavior;
	u32 dataless_io_policy; /* gated by options */
	u32 alignment;
	u64 privileged_crash_deadline;
	u8 launch_type, reserved;
	u16 security_flags;
	u32 crash_count, throttle_timeout; /* crash report metadata */
	u32 debug_workloop_thresholds[2];
	u32 conclave_limit;
};

/* The kernel reads extension actions from the descriptor, beyond this
 * attribute prefix libSystem keeps pointers for its own bookkeeping.
 */
static_assert(sizeof(struct macho_spawn_attributes) == 192);
#define MACHO_SPAWN_CPUMON_DEFAULTS	0xfe
#define MACHO_SPAWN_CLAMP_UTILITY	1
#define MACHO_SPAWN_CLAMP_MAINTENANCE	3
#define MACHO_SPAWN_JETSAM_INACTIVE_FATAL	0x0008
#define MACHO_SPAWN_JETSAM_REALTIME_AUDIO	0x0010
#define MACHO_SPAWN_JETSAM_RELAUNCH_MASK	0x0030
#define MACHO_SPAWN_SECFLAG_MASK		0x1fffU

static_assert(offsetof(struct macho_spawn_attributes, cpu_percent) == 40);
static_assert(offsetof(struct macho_spawn_attributes, pgroup) == 12);
static_assert(offsetof(struct macho_spawn_attributes, process_type) == 36);
static_assert(offsetof(struct macho_spawn_attributes, thread_limit) == 92);
static_assert(offsetof(struct macho_spawn_attributes, mixed_page_size) == 105);
static_assert(offsetof(struct macho_spawn_attributes, subtypes) == 112);
static_assert(offsetof(struct macho_spawn_attributes, security_flags) == 170);

static bool macho_spawn_native_preference(const struct macho_spawn_attributes *attrs)
{
	unsigned int i;

	/* This loader grades only native x86-64 images. ANY resumes that grading. */
	if (!attrs->binprefs[0])
		return true;
	for (i = 0; i < ARRAY_SIZE(attrs->binprefs); i++) {
		s32 pref = attrs->binprefs[i];
		u32 sub;

		if (!pref)
			break;
		if (pref == -1)
			return true;
		if (pref != MACH_CPU_TYPE_X86_64)
			continue;
		if (attrs->subtypes[i] == -1 || attrs->subtypes[i] == 0)
			return true;
		sub = (u32)attrs->subtypes[i] & ~0x80000000U;
		if (sub == 3U || (sub == 8U && boot_cpu_has(X86_FEATURE_AVX2)))
			return true;
	}
	return false;
}

static bool macho_spawn_platform_supported(u32 platform)
{
	switch (platform) {
	case 0:
	case MACHO_PLATFORM_MACOS:
	case MACHO_PLATFORM_MACCATALYST:
	case MACHO_PLATFORM_IOSSIMULATOR:
	case MACHO_PLATFORM_TVOSSIMULATOR:
	case MACHO_PLATFORM_WATCHOSSIMULATOR:
	case MACHO_PLATFORM_DRIVERKIT:
	case MACHO_PLATFORM_VISIONOSSIMULATOR:
		return true;
	default:
		return false;
	}
}

static int macho_spawn_read_attrs(const void __user *address, u64 length,
				  struct macho_spawn_attributes *data)
{
	struct macho_spawn_attributes attrs;
	int error;

	if (length < sizeof(attrs.flags))
		return -EOPNOTSUPP;
	if (length > PAGE_SIZE)
		return -E2BIG;
	error = copy_struct_from_user(&attrs, sizeof(attrs), address,
				      min_t(u64, length, sizeof(attrs)));
	if (error)
		return error;
	/* Fatal inactive limits and realtime audio/relaunch hints do not alter active kill policy. */
	if (attrs.memory_flags & MACHO_SPAWN_JETSAM_SET)
		attrs.memory_flags &= ~(MACHO_SPAWN_JETSAM_INACTIVE_FATAL |
					MACHO_SPAWN_JETSAM_REALTIME_AUDIO |
					MACHO_SPAWN_JETSAM_RELAUNCH_MASK);
	if (attrs.memory_flags) {
		s32 active = attrs.memory_defaults[1], inactive = attrs.memory_defaults[2];

		if ((active != -1 || inactive != -1) &&
		    (attrs.memory_flags != MACHO_SPAWN_JETSAM_SET ||
		     (active != -1 && active <= 0) ||
		     (inactive != -1 && inactive <= 0)))
			return -EOPNOTSUPP;
	} else {
		for (int i = 0; i < ARRAY_SIZE(attrs.memory_defaults); i++)
			if (attrs.memory_defaults[i] != 0 && attrs.memory_defaults[i] != -1)
				return -EOPNOTSUPP;
	}
	/*
	 * POSIX_SPAWN_SECFLAG_* bits configure checked-allocation and VM security
	 * transition shims in userland malloc; Linux x86_64 has no hardware MTE
	 * backing, so accept valid secflags as advisory transition hints.
	 * Likewise, posix_spawnattr_set_csm_np (psa_no_smt / psa_tecs) and
	 * arm64/telemetry psa_options are accepted as advisory mitigation hints.
	 * The mixed-page-size selector is inactive for the x86_64 ABI.
	 */
	if (!macho_spawn_native_preference(&attrs))
		return -EMACHOBADARCH;
	if (attrs.no_smt > 1 || attrs.tecs > 1 ||
	    !macho_spawn_platform_supported(attrs.platform) ||
	    (attrs.options & ~MACHO_SPAWN_SUPPORTED_OPTIONS) ||
	    (attrs.launch_type > 3 ||
	     (attrs.launch_type == 2 && !macho_platform_compat_boot(false))) ||
	    (attrs.security_flags & ~MACHO_SPAWN_SECFLAG_MASK) ||
	    attrs.pcontrol ||
	    (attrs.cpu_percent && attrs.cpu_percent != MACHO_SPAWN_CPUMON_DEFAULTS) ||
	    attrs.qos_clamp > MACHO_SPAWN_CLAMP_MAINTENANCE ||
	    (attrs.max_address && attrs.max_address != U64_MAX))
		return -EOPNOTSUPP;
	if (attrs.options & MACHO_SPAWN_DATALESS_IOPOLICY) {
		if (!macho_dataless_policy_valid(attrs.dataless_io_policy))
			return -EINVAL;
	} else {
		attrs.dataless_io_policy = 0;
	}
	*data = attrs;
	return 0;
}

static int macho_spawn_jetsam_band(s32 band)
{
	if (band == -1)
		return MACHO_JETSAM_PRIORITY_DEFAULT;
	return band >= 0 && band <= MACHO_JETSAM_PRIORITY_MAX ? band : -EOPNOTSUPP;
}

int macho_spawn_read_child_attrs(const void __user *address, u64 length,
				 struct macho_spawn_child_attrs *child)
{
	struct macho_spawn_attributes attrs;
	int error;

	if (!length)
		return 0;
	error = macho_spawn_read_attrs(address, length, &attrs);
	if (error)
		return error;
	/*
	 * NANO_ALLOCATOR is an advisory libmalloc hint; RESLIDE and
	 * HIGH_BITS_ASLR are accepted as spawn flags while per-process
	 * shared-cache sliding and dedicated high-bit PIE base selection
	 * remain deferred (standard 47-bit mmap ASLR applies).
	 */
	if (attrs.flags & ~(MACHO_SPAWN_SETPGROUP | MACHO_SPAWN_SETSIGDEF | MACHO_SPAWN_SETSIGMASK |
			    MACHO_SPAWN_NANO_ALLOCATOR | MACHO_SPAWN_SETSID |
			    MACHO_SPAWN_RESLIDE | MACHO_SPAWN_CLOEXEC_DEFAULT |
			    MACHO_SPAWN_START_SUSPENDED | MACHO_SPAWN_DISABLE_ASLR |
			    MACHO_SPAWN_HIGH_BITS_ASLR) ||
	    ((attrs.flags & MACHO_SPAWN_SETPGROUP) &&
	     length < offsetofend(struct macho_spawn_attributes, pgroup)) ||
	    (attrs.process_type && attrs.process_type != MACHO_SPAWN_DAEMON_INTERACTIVE &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_STANDARD &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_ADAPTIVE &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_BACKGROUND &&
	     attrs.process_type != MACHO_SPAWN_APP_DEFAULT &&
	     attrs.process_type != MACHO_SPAWN_APP_NONUI) ||
	    (attrs.task_role && (attrs.task_role < 0 || attrs.task_role > 10)) ||
	    attrs.conclave_limit || length < offsetof(struct macho_spawn_attributes, pgroup))
		return -EOPNOTSUPP;

	if (attrs.memory_flags == MACHO_SPAWN_JETSAM_EFFECTIVE &&
	    attrs.memory_defaults[0] == MACHO_JETSAM_PRIORITY_MAX) {
		child->jetsam_band = MACHO_JETSAM_PRIORITY_MAX;
	} else if (attrs.memory_flags) {
		int band = macho_spawn_jetsam_band(attrs.memory_defaults[0]);

		if (attrs.memory_flags != MACHO_SPAWN_JETSAM_SET || band < 0)
			return -EOPNOTSUPP;
		child->jetsam_band = band;
		child->memlimit_active_mb = attrs.memory_defaults[1] > 0 ?
					    attrs.memory_defaults[1] : 0;
		child->memlimit_inactive_mb = attrs.memory_defaults[2] > 0 ?
					      attrs.memory_defaults[2] : 0;
	}

	child->flags = attrs.flags;
	child->cpu_monitor = attrs.cpu_percent == MACHO_SPAWN_CPUMON_DEFAULTS;
	child->utility_clamp = attrs.qos_clamp >= MACHO_SPAWN_CLAMP_UTILITY;
	child->sigdefault = attrs.sigdefault;
	child->sigmask = attrs.sigmask;
	child->pgroup = attrs.pgroup;
	child->launch_type = attrs.launch_type;
	child->platform = attrs.platform;
	child->dataless_policy = attrs.dataless_io_policy;
	child->jetsam_max_priority = attrs.memory_flags == MACHO_SPAWN_JETSAM_EFFECTIVE;
	child->process_type = attrs.process_type;
	child->task_role = attrs.task_role == MACHO_DARWIN_ROLE_UI ?
			   MACHO_TASK_DEFAULT_APPLICATION : 0;
	return 0;
}

int macho_spawn_read_setexec_attrs(const void __user *address, u64 length,
				   struct macho_spawn_setexec_attrs *setexec)
{
	struct macho_spawn_attributes attrs;
	int error;

	if (!length)
		return 0;
	error = macho_spawn_read_attrs(address, length, &attrs);
	if (error)
		return error;
	if (!(attrs.flags & MACHO_SPAWN_SETEXEC))
		return 0;
	if (attrs.flags & ~(MACHO_SPAWN_SETEXEC | MACHO_SPAWN_SETPGROUP |
			    MACHO_SPAWN_SETSIGDEF | MACHO_SPAWN_SETSIGMASK |
			    MACHO_SPAWN_NANO_ALLOCATOR | MACHO_SPAWN_SETSID |
			    MACHO_SPAWN_RESLIDE |
			    MACHO_SPAWN_CLOEXEC_DEFAULT | MACHO_SPAWN_START_SUSPENDED |
			    MACHO_SPAWN_DISABLE_ASLR | MACHO_SPAWN_HIGH_BITS_ASLR) ||
	    ((attrs.flags & MACHO_SPAWN_SETPGROUP) &&
	     length < offsetofend(struct macho_spawn_attributes, pgroup)) ||
	    (attrs.process_type && attrs.process_type != MACHO_SPAWN_DAEMON_INTERACTIVE &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_STANDARD &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_ADAPTIVE &&
	     attrs.process_type != MACHO_SPAWN_DAEMON_BACKGROUND &&
	     attrs.process_type != MACHO_SPAWN_APP_DEFAULT &&
	     attrs.process_type != MACHO_SPAWN_APP_NONUI) ||
	    (attrs.task_role && (attrs.task_role < 0 || attrs.task_role > 10)))
		return -EOPNOTSUPP;
	if (attrs.memory_flags == MACHO_SPAWN_JETSAM_EFFECTIVE &&
	    attrs.memory_defaults[0] == MACHO_JETSAM_PRIORITY_MAX) {
		setexec->jetsam_band = MACHO_JETSAM_PRIORITY_MAX;
		setexec->jetsam_setexec = true;
	} else if (attrs.memory_flags) {
		int band = macho_spawn_jetsam_band(attrs.memory_defaults[0]);

		if (attrs.memory_flags != MACHO_SPAWN_JETSAM_SET || band < 0)
			return -EOPNOTSUPP;
		setexec->jetsam_band = band;
		setexec->jetsam_setexec = true;
		setexec->memlimit_active_mb = attrs.memory_defaults[1] > 0 ?
					      attrs.memory_defaults[1] : 0;
		setexec->memlimit_inactive_mb = attrs.memory_defaults[2] > 0 ?
						attrs.memory_defaults[2] : 0;
	}
	setexec->process_type = attrs.process_type;
	setexec->task_role = attrs.task_role == MACHO_DARWIN_ROLE_UI ?
			     MACHO_TASK_DEFAULT_APPLICATION : 0;
	setexec->cpu_monitor = attrs.cpu_percent == MACHO_SPAWN_CPUMON_DEFAULTS;
	setexec->utility_clamp = attrs.qos_clamp >= MACHO_SPAWN_CLAMP_UTILITY;
	setexec->flags = attrs.flags;
	setexec->pgroup = attrs.pgroup;
	setexec->launch_type = attrs.launch_type;
	setexec->platform = attrs.platform;
	setexec->dataless_policy = attrs.dataless_io_policy;
	setexec->conclave_limit = attrs.conclave_limit;
	return 0;
}

#define MH_MAGIC		0xfeedface
#define MH_CIGAM		0xcefaedfe
#define MH_MAGIC_64		0xfeedfacf
#define MH_CIGAM_64		0xcffaedfe
#define MACHO_FAT_MAGIC		0xcafebabe
#define MACHO_MAX_FAT_ARCHES	32
#define MH_EXECUTE		2
#define MH_DYLIB		6
#define MH_DYLINKER		7
#define MH_BUNDLE		8
#define MH_NOUNDEFS		1
#define LC_SEGMENT_64		0x19
#define LC_UNIXTHREAD		5
#define LC_LOAD_DYLINKER		0xe
#define LC_CODE_SIGNATURE	0x1d
#define LC_DYLIB_CODE_SIGN_DRS	0x2b
#define LC_UUID			0x1b
#define LC_VERSION_MIN_MACOSX	0x24
#define LC_VERSION_MIN_IPHONEOS	0x25
#define LC_VERSION_MIN_TVOS	0x2f
#define LC_VERSION_MIN_WATCHOS	0x30
#define LC_BUILD_VERSION	0x32
#define LC_MAIN			0x80000028
#define LC_ENCRYPTION_INFO	0x21
#define LC_ENCRYPTION_INFO_64	0x2c
#define X86_THREAD_STATE64	4
#define MACH_VM_PROT_RX		5
#define MACHO_VM_PROT_MASK	7
#define SG_HIGHVM		0x1
#define SG_FVMLIB		0x2
#define SG_NORELOC		0x4
#define SG_READ_ONLY		0x10
#define MACHO_SECTION_SIZE	80
/* Bound allocation for load command blocks in this loader. */
#define MACHO_MAX_COMMAND_BYTES	(64UL << 10)
#define MACHO_MAX_SEGMENTS	32

#define MACHO_COMMPAGE_ADDR	0x00007fffffe00000UL
#define MACHO_COMMPAGE_CAPS64		0x10
#define MACHO_COMMPAGE_VERSION		0x1e
#define MACHO_COMMPAGE_CAPS32		0x20
#define MACHO_COMMPAGE_NCPUS		0x22
#define MACHO_COMMPAGE_CACHE_LINE	0x26
#define MACHO_COMMPAGE_ACTIVE_CPUS	0x34
#define MACHO_COMMPAGE_PHYSICAL_CPUS	0x35
#define MACHO_COMMPAGE_LOGICAL_CPUS	0x36
#define MACHO_COMMPAGE_CPU_CLUSTERS	0x37
#define MACHO_COMMPAGE_RAM_BYTES	0x38
#define MACHO_COMMPAGE_CPUFAMILY	0x40
#define MACHO_COMMPAGE_KDEBUG	0x44
#define MACHO_COMMPAGE_KPAGE_SHIFT	0x4d
#define MACHO_COMMPAGE_UPAGE_SHIFT	0x4e

struct macho_header {
	u32 magic, cputype, subtype, filetype;
	u32 ncmds, sizeofcmds, flags, reserved;
};

struct macho_fat_arch {
	__be32 cputype, subtype, offset, size, align;
};

struct macho_segment {
	u32 cmd, cmdsize;
	char name[16];
	u64 vmaddr, vmsize, fileoff, filesize;
	u32 maxprot, initprot, nsects, flags;
};

struct macho_section {
	char name[16], segment[16];
	u64 addr, size;
	u32 offset, align, reloff, nreloc, flags, reserved[3];
};

static_assert(sizeof(struct macho_section) == MACHO_SECTION_SIZE);

struct macho_thread {
	u32 cmd, cmdsize, flavor, count;
	u64 gpr[16], rip, rflags, cs, fs, gs;
};

struct macho_command {
	u32 cmd, cmdsize;
};

struct macho_main {
	u32 cmd, cmdsize;
	u64 entryoff, stacksize;
};

struct macho_dylinker {
	u32 cmd, cmdsize, nameoff;
};

struct macho_image {
	u32 platform, sdk;
	struct macho_slice slice;
	struct macho_parsed_slice_hint cs_hint;
	struct macho_segment segments[MACHO_MAX_SEGMENTS];
	unsigned int nsegments;
	unsigned long low, high;
	unsigned long text, text_filesize;
	unsigned long entry;
	u64 stacksize;
	u64 dyld_info_address, dyld_info_size;
	char *interp;
	bool signing_metadata;
	bool embedded_signature;
	bool has_protected;
	u8 uuid[16];
};

static struct linux_binfmt macho_format;

static struct page *macho_commpage_pages[2] __ro_after_init;
static const struct vm_special_mapping macho_commpage = {
	.name = "[darwin-commpage]",
	.pages = macho_commpage_pages,
};

/* Fixed-position fields read directly by x86_64 mach_absolute_time() and gettimeofday(). */
#define MACHO_CLOCK_OFFSET		0x50
#define MACHO_APPROX_TIME_OFFSET	0x80
#define MACHO_APPROX_TIME_SUPPORTED	0x88
#define MACHO_CONT_TIMEBASE_OFFSET	0xc0
#define MACHO_BOOTTIME_USEC		0xc8
#define MACHO_NEWTIMEOFDAY_OFFSET	0xd0
#define MACHO_TSC_BACKDATE_CYCLES	(1U << 20)
#define MACHO_APPROX_TIME_GRANULARITY_NS 250000ULL

struct macho_clock {
	u64 cycle_base;
	u32 scale, shift;
	u64 base_ns;
	u32 generation;
};

struct macho_timeofday_data {
	u64 timestamp_tick;
	u64 timestamp_sec;
	u64 timestamp_frac;
	u64 ticks_scale;
	u64 ticks_per_sec;
};

static_assert(sizeof(struct macho_timeofday_data) == 40);

static u8 *macho_commpage_data __ro_after_init;

/*
 * When userspace cannot interpolate the counter, a timer can expire between
 * timekeeper ticks. Publish the sampled raw time before delivering the event.
 * A reader with scale == 0 uses only the naturally aligned base_ns. Serialize
 * that single-field update with fallback ticks and clocksource transitions.
 */
static DEFINE_RAW_SPINLOCK(macho_coarse_lock);

void macho_publish_raw_time(u64 now)
{
	u8 *data = smp_load_acquire(&macho_commpage_data);
	struct macho_clock *clock;
	unsigned long flags;

	if (!data)
		return;
	clock = (struct macho_clock *)(data + MACHO_CLOCK_OFFSET);
	if (likely(READ_ONCE(clock->scale)) || READ_ONCE(clock->base_ns) >= now)
		return;

	raw_spin_lock_irqsave(&macho_coarse_lock, flags);
	if (!READ_ONCE(clock->scale) && READ_ONCE(clock->base_ns) < now)
		WRITE_ONCE(clock->base_ns, now);
	raw_spin_unlock_irqrestore(&macho_coarse_lock, flags);
}

static u64 macho_scale_tsc_delta(u64 delta_tsc, u32 scale, u32 shift)
{
	return (u64)((((u128)delta_tsc << shift) * scale) >> 32);
}

/* Called under the Linux timekeeper write lock, including clocksource switches. */
static void __darwin_update_commpage_time(const struct timekeeper *tk)
{
	static u64 last_published_ns;
	static u64 last_gtod_tick;
	u8 *data = smp_load_acquire(&macho_commpage_data);
	const struct tk_read_base *raw = &tk->tkr_raw;
	const struct tk_read_base *mono = &tk->tkr_mono;
	struct macho_clock *clock;
	struct macho_timeofday_data *gtod;
	u32 scale = 0, shift = 0, generation;
	u64 ns_coarse, ns_now, tsc_now = 0, mono_cycles = 0;
	u64 cycle_base, base_ns;
	bool serialize;

	if (!data)
		return;
	clock = (struct macho_clock *)(data + MACHO_CLOCK_OFFSET);
	gtod = (struct macho_timeofday_data *)(data + MACHO_NEWTIMEOFDAY_OFFSET);

	WRITE_ONCE(gtod->timestamp_tick, 0);
	smp_wmb();

	/* mach_continuous_time adds cumulative suspend time to the raw clock. */
	WRITE_ONCE(*(u64 *)(data + MACHO_CONT_TIMEBASE_OFFSET), ktime_to_ns(tk->offs_boot));
	WRITE_ONCE(*(u64 *)(data + MACHO_BOOTTIME_USEC),
		   ktime_to_us(ktime_sub(tk->offs_real, tk->offs_boot)));

	ns_coarse = tk->raw_sec * NSEC_PER_SEC + (raw->xtime_nsec >> raw->shift);
	ns_now = ns_coarse;

	/*
	 * The suspend update has forwarded raw time to the last active cycle.
	 * Freeze interpolation here: a nonstop TSC can advance while asleep.
	 * Resume rebases cycle_last and accounts for sleep in offs_boot only.
	 */
	if (unlikely(timekeeping_suspended))
		goto publish;

	if (raw->clock->vdso_clock_mode == VDSO_CLOCKMODE_TSC &&
	    raw->mult && raw->shift <= 32) {
		/* Darwin computes ((cycles << shift) * scale) >> 32. */
		u32 left = min(32U - fls(raw->mult), 32U - raw->shift);

		shift = 32U - raw->shift - left;
		if (shift < 32) {
			u64 delta_cycles;

			scale = raw->mult << left;
			tsc_now = rdtsc_ordered();
			mono_cycles = tsc_now;
			delta_cycles = (tsc_now - raw->cycle_last) & raw->mask;
			if (!(delta_cycles & ~(raw->mask >> 1)))
				ns_now = tk->raw_sec * NSEC_PER_SEC +
					 mul_u64_u32_add_u64_shr(delta_cycles, raw->mult,
								 raw->xtime_nsec, raw->shift);
		} else {
			shift = 0;
		}
#if defined(CONFIG_X86_64) && defined(CONFIG_PARAVIRT_CLOCK)
	} else if (raw->clock->vdso_clock_mode == VDSO_CLOCKMODE_PVCLOCK &&
		   raw->mult && raw->shift <= 32) {
		struct pvclock_vsyscall_time_info *pvti_va = pvclock_get_pvti_cpu0_va();

		if (pvti_va) {
			const struct pvclock_vcpu_time_info *pvti = &pvti_va->pvti;
			unsigned int ver;
			u64 pv_now;
			u32 mul;
			s8 tsc_shift;
			u8 flags;

			do {
				ver = pvclock_read_begin(pvti);
				flags = pvti->flags;
				tsc_now = rdtsc_ordered();
				pv_now = __pvclock_read_cycles(pvti, tsc_now);
				mul = pvti->tsc_to_system_mul;
				tsc_shift = pvti->tsc_shift;
			} while (pvclock_read_retry(pvti, ver));

			if (flags & PVCLOCK_TSC_STABLE_BIT) {
				if (tsc_shift < 0) {
					if (tsc_shift > -32)
						scale = mul >> -tsc_shift;
				} else if (tsc_shift <= 31) {
					scale = mul;
					shift = (u32)tsc_shift;
				}
			}
			if (scale) {
				u64 delta_pv = (pv_now - raw->cycle_last) & raw->mask;

				if (!(delta_pv & ~(raw->mask >> 1))) {
					mono_cycles = pv_now;
					ns_now = tk->raw_sec * NSEC_PER_SEC +
						 mul_u64_u32_add_u64_shr(delta_pv, raw->mult,
									 raw->xtime_nsec,
									 raw->shift);
				} else {
					scale = 0;
					shift = 0;
				}
			} else {
				shift = 0;
			}
		}
#endif
	}

publish:
	/* The timekeeper serializes all writers of scale and disables IRQs. */
	serialize = !scale || !READ_ONCE(clock->scale);
	if (unlikely(serialize))
		raw_spin_lock(&macho_coarse_lock);
	if (scale) {
		u32 prev_scale = READ_ONCE(clock->scale);
		u32 prev_shift = READ_ONCE(clock->shift);
		u64 prev_cycle_base = READ_ONCE(clock->cycle_base);
		u64 prev_base_ns = READ_ONCE(clock->base_ns);
		u64 prev_eval = prev_base_ns;
		u64 back_tsc, back_ns;

		if (prev_scale && tsc_now >= prev_cycle_base)
			prev_eval = prev_base_ns +
				    macho_scale_tsc_delta(tsc_now - prev_cycle_base,
							  prev_scale, prev_shift);

		ns_now = max3(ns_now, prev_eval, last_published_ns);
		last_published_ns = ns_now;

		back_tsc = min_t(u64, MACHO_TSC_BACKDATE_CYCLES, tsc_now);
		while (back_tsc && macho_scale_tsc_delta(back_tsc, scale, shift) > ns_now)
			back_tsc >>= 1;
		back_ns = macho_scale_tsc_delta(back_tsc, scale, shift);
		cycle_base = tsc_now - back_tsc;
		base_ns = ns_now - back_ns;
	} else {
		u64 prev_base_ns = READ_ONCE(clock->scale) ? 0 : READ_ONCE(clock->base_ns);

		cycle_base = raw->cycle_last;
		base_ns = max3(ns_coarse, prev_base_ns, last_published_ns);
		last_published_ns = base_ns;
	}

	/* A zero scale publishes coarse raw time for non-TSC clocksources. */
	generation = READ_ONCE(clock->generation) + 1;
	WRITE_ONCE(clock->generation, 0);
	smp_wmb();
	WRITE_ONCE(clock->cycle_base, cycle_base);
	WRITE_ONCE(clock->scale, scale);
	WRITE_ONCE(clock->shift, shift);
	WRITE_ONCE(clock->base_ns, base_ns);
	smp_store_release(&clock->generation, generation ? generation : 1);
	if (unlikely(serialize))
		raw_spin_unlock(&macho_coarse_lock);

	{
		atomic64_t *approx = (atomic64_t *)(data + MACHO_APPROX_TIME_OFFSET);
		s64 old_approx = atomic64_read(approx);

		while ((u64)old_approx < last_published_ns) {
			if (atomic64_try_cmpxchg_relaxed(approx, &old_approx,
							 (s64)last_published_ns))
				break;
		}
	}

	if (scale && ns_now > last_gtod_tick && (s64)tk->xtime_sec >= 0 && raw->mult) {
		u64 delta_mono = (mono_cycles - mono->cycle_last) & mono->mask;
		u64 mono_nsec, real_sec, frac, ticks_scale;
		u32 real_nsec;

		if (delta_mono & ~(mono->mask >> 1))
			delta_mono = 0;
		mono_nsec = mul_u64_u32_add_u64_shr(delta_mono, mono->mult,
						    mono->xtime_nsec, mono->shift);
		real_sec = tk->xtime_sec + div_u64_rem(mono_nsec, NSEC_PER_SEC, &real_nsec);
		if ((s64)real_sec >= 0) {
			frac = (u64)real_nsec * 18446744073ULL +
			       mul_u64_u32_shr(real_nsec, 3047529653U, 32) +
			       (1ULL << 32);
			ticks_scale = mul_u64_u32_div(18446744074ULL, mono->mult, raw->mult);
			WRITE_ONCE(gtod->timestamp_sec, real_sec);
			WRITE_ONCE(gtod->timestamp_frac, frac);
			WRITE_ONCE(gtod->ticks_scale, ticks_scale);
			WRITE_ONCE(gtod->ticks_per_sec, NSEC_PER_SEC);
			smp_store_release(&gtod->timestamp_tick, ns_now);
			last_gtod_tick = ns_now;
		}
	}
}

/* x86-64 user instruction capabilities in Darwin commpage bit positions. */
static u64 macho_cpu_capabilities(u32 logical_cpus, u16 line_bytes)
{
	u64 caps = BIT_ULL(7) | BIT_ULL(9) |
		   ((u64)min_t(u32, logical_cpus, U8_MAX) << 16);

	if (boot_cpu_has(X86_FEATURE_MMX))
		caps |= BIT_ULL(0);
	if (cpu_feature_enabled(X86_FEATURE_FXSR)) {
		if (boot_cpu_has(X86_FEATURE_XMM))
			caps |= BIT_ULL(1);
		if (boot_cpu_has(X86_FEATURE_XMM2))
			caps |= BIT_ULL(2);
		if (boot_cpu_has(X86_FEATURE_XMM3))
			caps |= BIT_ULL(3);
		if (boot_cpu_has(X86_FEATURE_SSSE3))
			caps |= BIT_ULL(8);
		if (boot_cpu_has(X86_FEATURE_XMM4_1))
			caps |= BIT_ULL(10);
		if (boot_cpu_has(X86_FEATURE_XMM4_2))
			caps |= BIT_ULL(11);
		if (boot_cpu_has(X86_FEATURE_AES))
			caps |= BIT_ULL(12);
	}
	if (line_bytes == 32)
		caps |= BIT_ULL(4);
	else if (line_bytes == 64)
		caps |= BIT_ULL(5);
	else if (line_bytes == 128)
		caps |= BIT_ULL(6);
	if (logical_cpus <= 1)
		caps |= BIT_ULL(15);
	if (macho_cpu_has_avx_state()) {
		if (boot_cpu_has(X86_FEATURE_AVX))
			caps |= BIT_ULL(24);
		if (boot_cpu_has(X86_FEATURE_F16C))
			caps |= BIT_ULL(26);
		if (boot_cpu_has(X86_FEATURE_FMA))
			caps |= BIT_ULL(28);
		if (boot_cpu_has(X86_FEATURE_AVX2))
			caps |= BIT_ULL(29);
	}
	if (boot_cpu_has(X86_FEATURE_RDRAND))
		caps |= BIT_ULL(25);
	if (boot_cpu_has(X86_FEATURE_ERMS))
		caps |= BIT_ULL(27);
	if (boot_cpu_has(X86_FEATURE_BMI1))
		caps |= BIT_ULL(30);
	if (boot_cpu_has(X86_FEATURE_BMI2))
		caps |= BIT_ULL(31);
	if (boot_cpu_has(X86_FEATURE_ADX))
		caps |= BIT_ULL(34);
	if (boot_cpu_has(X86_FEATURE_RDSEED))
		caps |= BIT_ULL(35);
	if (macho_cpu_has_avx512_state()) {
		caps |= BIT_ULL(38);
		if (boot_cpu_has(X86_FEATURE_AVX512CD))
			caps |= BIT_ULL(39);
		if (boot_cpu_has(X86_FEATURE_AVX512DQ))
			caps |= BIT_ULL(40);
		if (boot_cpu_has(X86_FEATURE_AVX512BW))
			caps |= BIT_ULL(41);
		if (boot_cpu_has(X86_FEATURE_AVX512IFMA))
			caps |= BIT_ULL(42);
		if (boot_cpu_has(X86_FEATURE_AVX512VBMI))
			caps |= BIT_ULL(43);
		if (boot_cpu_has(X86_FEATURE_AVX512VL))
			caps |= BIT_ULL(44);
	}
	return caps;
}

void macho_touch_approx_time(void)
{
	u8 *data = smp_load_acquire(&macho_commpage_data);
	const struct macho_clock *clock;
	atomic64_t *approx;
	u64 cycle_base, base_ns, now;
	u32 gen, scale, shift;
	s64 old;

	if (unlikely(!data))
		return;
	clock = (const struct macho_clock *)(data + MACHO_CLOCK_OFFSET);
	approx = (atomic64_t *)(data + MACHO_APPROX_TIME_OFFSET);
	gen = smp_load_acquire(&clock->generation);
	if (unlikely(!gen))
		return;
	cycle_base = READ_ONCE(clock->cycle_base);
	scale = READ_ONCE(clock->scale);
	shift = READ_ONCE(clock->shift);
	base_ns = READ_ONCE(clock->base_ns);
	smp_rmb();
	if (unlikely(READ_ONCE(clock->generation) != gen))
		return;
	if (likely(scale)) {
		u64 tsc = rdtsc_ordered();

		if (unlikely(tsc < cycle_base))
			return;
		now = base_ns + macho_scale_tsc_delta(tsc - cycle_base, scale, shift);
	} else {
		/*
		 * A dispatch timer may wake more than one waiter in the same
		 * tick. A second sleep can have a later deadline even when no
		 * new hardware tick has advanced the shared time yet.
		 */
		now = ktime_get_raw_ns();
		macho_publish_raw_time(now);
	}
	old = atomic64_read(approx);
	if (now <= (u64)old + MACHO_APPROX_TIME_GRANULARITY_NS)
		return;
	while ((u64)old < now) {
		if (atomic64_try_cmpxchg_relaxed(approx, &old, (s64)now))
			break;
	}
}

static void refresh_macho_commpage_host(u8 *page)
{
	struct macho_host_basic_info info = {};
	u16 line_bytes = boot_cpu_data.x86_clflush_size ?: L1_CACHE_BYTES;
	u64 caps;

	macho_host_basic_info(&info);
	caps = macho_cpu_capabilities(info.logical_cpu_max, line_bytes);
	WRITE_ONCE(*(u64 *)(page + MACHO_COMMPAGE_CAPS64), caps);
	WRITE_ONCE(*(u32 *)(page + MACHO_COMMPAGE_CAPS32), (u32)caps);
	WRITE_ONCE(page[MACHO_COMMPAGE_NCPUS], min_t(u32, info.logical_cpu_max, U8_MAX));
	WRITE_ONCE(*(u16 *)(page + MACHO_COMMPAGE_CACHE_LINE), line_bytes);
	WRITE_ONCE(page[MACHO_COMMPAGE_ACTIVE_CPUS], min_t(u32, info.logical_cpu, U8_MAX));
	WRITE_ONCE(page[MACHO_COMMPAGE_PHYSICAL_CPUS], min_t(u32, info.physical_cpu_max, U8_MAX));
	WRITE_ONCE(page[MACHO_COMMPAGE_LOGICAL_CPUS], min_t(u32, info.logical_cpu_max, U8_MAX));
	WRITE_ONCE(page[MACHO_COMMPAGE_CPU_CLUSTERS], 1);
	WRITE_ONCE(*(u64 *)(page + MACHO_COMMPAGE_RAM_BYTES), info.max_mem);
	WRITE_ONCE(*(u32 *)(page + MACHO_COMMPAGE_CPUFAMILY), macho_cpu_family());
}

static int map_macho_commpage(struct mm_struct *mm)
{
	struct vm_area_struct *vma;
	int err = 0;

	if (!macho_commpage_pages[0])
		return -ENOMEM;
	DO_ONCE_SLEEPABLE(refresh_macho_commpage_host, page_address(macho_commpage_pages[0]));
	if (mmap_write_lock_killable(mm))
		return -EINTR;

	if (find_vma_intersection(mm, MACHO_COMMPAGE_ADDR,
				  MACHO_COMMPAGE_ADDR + PAGE_SIZE)) {
		err = -EEXIST;
		goto out_unlock;
	}

	vma = _install_special_mapping(mm, MACHO_COMMPAGE_ADDR, PAGE_SIZE,
				       VM_READ | VM_MAYREAD | VM_SEALED,
				       &macho_commpage);
	if (IS_ERR(vma))
		err = PTR_ERR(vma);

out_unlock:
	mmap_write_unlock(mm);
	return err;
}


static int put_macho_strings(unsigned long __user **slot, unsigned long *str,
			     int count)
{
	while (count--) {
		long len = strnlen_user((char __user *)*str, MAX_ARG_STRLEN);

		if (!len || len > MAX_ARG_STRLEN)
			return -EFAULT;
		if (put_user(*str, (*slot)++))
			return -EFAULT;
		*str += len;
	}

	return put_user(0UL, (*slot)++);
}

/* Compact the environment before the interpreter can inspect its stack. */
static int put_macho_secure_env(unsigned long __user **slot, unsigned long *str,
				int count)
{
	unsigned long source = *str, dest = *str;

	for (int i = 0; i < count; i++) {
		const char __user *entry = (const char __user *)source;
		char prefix[sizeof("DYLD_") - 1];
		long len = strnlen_user(entry, MAX_ARG_STRLEN);

		if (!len || len > MAX_ARG_STRLEN)
			return -EFAULT;
		if (len > sizeof(prefix)) {
			if (copy_from_user(prefix, entry, sizeof(prefix)))
				return -EFAULT;
			if (!memcmp(prefix, "DYLD_", sizeof(prefix))) {
				source += len;
				continue;
			}
		}
		if (source != dest) {
			char buffer[256];

			for (long done = 0; done < len; ) {
				size_t size = min_t(size_t, sizeof(buffer), len - done);

				if (copy_from_user(buffer, entry + done, size) ||
				    copy_to_user((void __user *)(dest + done), buffer, size))
					return -EFAULT;
				done += size;
			}
		}
		if (put_user(dest, (*slot)++))
			return -EFAULT;
		source += len;
		dest += len;
	}
	if (source != dest && clear_user((void __user *)dest, source - dest))
		return -EFAULT;
	*str = dest;
	return put_user(0UL, (*slot)++);
}

static int create_macho_stack(struct linux_binprm *bprm, unsigned long header,
			      const char *exec_path)
{
	static const char prefix[] = "executable_path=";
	struct mm_struct *mm = current->mm;
	unsigned long str = mm->arg_start;
	unsigned long words = (unsigned long)bprm->argc + bprm->envc + 5;
	struct {
		char ptr_munge[sizeof("ptr_munge=0x") + 16];
		char stack_guard[sizeof("stack_guard=0x") + 16];
		char malloc_entropy[sizeof("malloc_entropy=0x,0x") + 32];
	} entropy = {};
	unsigned long entropy_addr = 0, apple = bprm->exec;
	unsigned long __user *slot;
	struct vm_area_struct *vma;
	size_t path_len = 0;
	int err;

	if (exec_path) {
		u64 token;

		do {
			token = get_random_u64();
		} while (!token);
		snprintf(entropy.ptr_munge, sizeof(entropy.ptr_munge), "ptr_munge=0x%llx", token);
		snprintf(entropy.stack_guard, sizeof(entropy.stack_guard), "stack_guard=0x%llx",
			 get_random_u64() & ~0xffULL);
		snprintf(entropy.malloc_entropy, sizeof(entropy.malloc_entropy),
			 "malloc_entropy=0x%llx,0x%llx", get_random_u64(), get_random_u64());
		path_len = strlen(exec_path) + 1;
		apple = bprm->p - (sizeof(prefix) - 1) - path_len;
		entropy_addr = apple - sizeof(entropy);
		bprm->p = entropy_addr;
		words += 4; /* Mach header and three entropy pointers. */
	}

	bprm->p = round_down(arch_align_stack(bprm->p) -
			     words * sizeof(*slot), 16UL);
	if (mmap_write_lock_killable(mm))
		return -EINTR;
	vma = find_vma(mm, bprm->p);
	if (vma) {
		unsigned long stack_sz = PAGE_ALIGN(min_t(unsigned long,
							  rlimit(RLIMIT_STACK),
							  SZ_64M));
		unsigned long low = bprm->p;

		if (stack_sz && vma->vm_end > stack_sz)
			low = min(low, vma->vm_end - stack_sz);
		vma = find_extend_vma_locked(mm, low);
		if (!vma && low != bprm->p)
			vma = find_extend_vma_locked(mm, bprm->p);
	}
	mmap_write_unlock(mm);
	if (!vma)
		return -EFAULT;

	slot = (unsigned long __user *)bprm->p;
	if (exec_path) {
		char __user *apple_str = (char __user *)apple;

		if (copy_to_user((void __user *)entropy_addr, &entropy, sizeof(entropy)) ||
		    put_user(header, slot++) ||
		    copy_to_user(apple_str, prefix, sizeof(prefix) - 1) ||
		    copy_to_user(apple_str + sizeof(prefix) - 1, exec_path, path_len))
			return -EFAULT;
	}
	if (put_user((unsigned long)bprm->argc, slot++))
		return -EFAULT;

	err = put_macho_strings(&slot, &str, bprm->argc);
	if (err)
		return err;
	mm->arg_end = mm->env_start = str;

	if (darwin_mm_ro(mm)->secure_exec)
		err = put_macho_secure_env(&slot, &str, bprm->envc);
	else
		err = put_macho_strings(&slot, &str, bprm->envc);
	if (err)
		return err;
	mm->env_end = str;

	if (put_user(apple, slot++))
		return -EFAULT;
	if (exec_path &&
	    (put_user(entropy_addr + offsetof(typeof(entropy), ptr_munge), slot++) ||
	     put_user(entropy_addr + offsetof(typeof(entropy), stack_guard), slot++) ||
	     put_user(entropy_addr + offsetof(typeof(entropy), malloc_entropy), slot++)))
		return -EFAULT;
	if (put_user(0UL, slot))
		return -EFAULT;
	return 0;
}

static bool segment_name(const struct macho_segment *segment, const char *name)
{
	return !strncmp(segment->name, name, sizeof(segment->name));
}

/* Find the dyld image list in the interpreter, before applying its slide. */
static bool macho_read_dyld_info(struct macho_image *image,
				 const struct macho_segment *segment)
{
	const struct macho_section *section = (const void *)(segment + 1);

	if (!segment_name(segment, "__DATA") && !segment_name(segment, "__DATA_DIRTY"))
		return true;
	for (unsigned int i = 0; i < segment->nsects; i++, section++) {
		u64 offset;

		if (memcmp(section->name, "__all_image_info", sizeof(section->name)))
			continue;
		if (image->dyld_info_size || !section->size ||
		    memcmp(section->segment, segment->name, sizeof(section->segment)) ||
		    section->addr < segment->vmaddr)
			return false;
		offset = section->addr - segment->vmaddr;
		if (offset > segment->vmsize || section->size > segment->vmsize - offset)
			return false;
		image->dyld_info_address = section->addr;
		image->dyld_info_size = section->size;
	}
	return true;
}

/* Zero-length placeholder sections describe no virtual or file bytes. */
static bool macho_empty_segment(const struct macho_segment *segment)
{
	const struct macho_section *section = (const void *)(segment + 1);

	for (unsigned int i = 0; i < segment->nsects; i++, section++) {
		if (memcmp(section->segment, segment->name, sizeof(section->segment)) ||
		    section->addr != segment->vmaddr || section->size ||
		    section->offset != segment->fileoff || section->align ||
		    section->reloff || section->nreloc || section->flags ||
		    memchr_inv(section->reserved, 0, sizeof(section->reserved)))
			return false;
	}
	return true;
}

/* Unmapped file-backed segments (e.g. __DWARF with vmsize == 0) map no VM pages. */
static bool macho_unmapped_segment_valid(const struct macho_segment *segment)
{
	const struct macho_section *section = (const void *)(segment + 1);
	u64 seg_end = segment->fileoff + segment->filesize;

	if (segment->flags & SG_PROTECTED_VERSION_1)
		return false;
	for (unsigned int i = 0; i < segment->nsects; i++, section++) {
		if (memcmp(section->segment, segment->name, sizeof(section->segment)))
			return false;
		if (section->offset &&
		    (section->offset < segment->fileoff ||
		     section->offset > seg_end ||
		     section->size > seg_end - section->offset))
			return false;
	}
	return true;
}

static bool macho_add_segment(struct macho_image *image,
			      const struct macho_segment *segment, u64 size)
{
	unsigned long end;
	unsigned int i;

	if (!PAGE_ALIGNED(segment->fileoff) || segment->fileoff > size ||
	    segment->filesize > size - segment->fileoff ||
	    (segment->flags & ~(SG_HIGHVM | SG_FVMLIB | SG_READ_ONLY |
				SG_NORELOC | SG_PROTECTED_VERSION_1)) ||
	    (segment->maxprot & ~MACHO_VM_PROT_MASK) ||
	    (segment->initprot & ~segment->maxprot) ||
	    ((segment->initprot & (PROT_EXEC | PROT_WRITE)) == (PROT_EXEC | PROT_WRITE)))
		return false;

	/* XNU ignores unmapped (vmsize == 0) segments after validating file bounds. */
	if (!segment->vmsize) {
		if (segment->vmaddr >= DEFAULT_MAP_WINDOW)
			return false;
		if (!segment->filesize)
			return PAGE_ALIGNED(segment->vmaddr) &&
			       macho_empty_segment(segment);
		return macho_unmapped_segment_valid(segment);
	}

	/*
	 * Bound the demand-mapped range by the user address window. Both
	 * endpoints of the available range are page aligned, so checking
	 * before rounding also protects PAGE_ALIGN(vmsize) and the sum.
	 */
	if (segment->vmaddr >= DEFAULT_MAP_WINDOW || !PAGE_ALIGNED(segment->vmaddr) ||
	    segment->vmsize > DEFAULT_MAP_WINDOW - segment->vmaddr ||
	    segment->filesize > segment->vmsize)
		return false;
	if (image->nsegments == ARRAY_SIZE(image->segments))
		return false;

	end = segment->vmaddr + PAGE_ALIGN(segment->vmsize);

	/*
	 * A writable last file page can be zeroed privately. A read-only
	 * tail can be zero-filled when its file bytes end at the slice EOF,
	 * or when an active SG_PROTECTED_VERSION_1 page is populated into a
	 * private decrypted page.
	 */
	if (segment->filesize && segment->filesize < segment->vmsize &&
	    !PAGE_ALIGNED(segment->filesize) &&
	    !(segment->initprot & PROT_WRITE) &&
	    !macho_segment_is_protected_active(segment->fileoff,
					       segment->filesize,
					       segment->vmsize,
					       segment->flags) &&
	    segment->fileoff + segment->filesize != size)
		return false;

	for (i = 0; i < image->nsegments; i++) {
		const struct macho_segment *prev = &image->segments[i];

		if (segment->vmaddr < prev->vmaddr + PAGE_ALIGN(prev->vmsize) &&
		    prev->vmaddr < end)
			return false;
	}

	image->low = min(image->low, (unsigned long)segment->vmaddr);
	image->high = max(image->high, end);
	image->segments[image->nsegments++] = *segment;
	return true;
}

static bool macho_command_valid(const struct macho_command *cmd, size_t remaining)
{
	return remaining >= sizeof(*cmd) && cmd->cmdsize >= sizeof(*cmd) &&
	       cmd->cmdsize <= remaining && IS_ALIGNED(cmd->cmdsize, 8);
}

static bool macho_signing_command(u32 command)
{
	return command == LC_CODE_SIGNATURE || command == LC_DYLIB_CODE_SIGN_DRS;
}

/* Legacy mobile version commands on x86_64 identify simulator images. */
static u32 macho_legacy_platform(u32 command)
{
	switch (command) {
	case LC_VERSION_MIN_MACOSX: return MACHO_PLATFORM_MACOS;
	case LC_VERSION_MIN_IPHONEOS: return MACHO_PLATFORM_IOSSIMULATOR;
	case LC_VERSION_MIN_TVOS: return MACHO_PLATFORM_TVOSSIMULATOR;
	case LC_VERSION_MIN_WATCHOS: return MACHO_PLATFORM_WATCHOSSIMULATOR;
	default: return 0;
	}
}

static bool macho_is_known_magic(const void *buf)
{
	u32 magic = get_unaligned_le32(buf);

	return magic == MH_MAGIC_64 ||
	       get_unaligned_be32(buf) == MACHO_FAT_MAGIC ||
	       magic == MH_MAGIC || magic == MH_CIGAM_64 ||
	       magic == MH_CIGAM;
}

static bool macho_header_is_execute_arch(const struct macho_header *hdr,
					 u32 cputype, bool match_cpu)
{
	if (hdr->magic == MH_MAGIC_64 || hdr->magic == MH_MAGIC)
		return hdr->filetype == MH_EXECUTE &&
		       (!match_cpu || hdr->cputype == cputype);
	if (hdr->magic == MH_CIGAM_64 || hdr->magic == MH_CIGAM)
		return swab32(hdr->filetype) == MH_EXECUTE &&
		       (!match_cpu || swab32(hdr->cputype) == cputype);
	return false;
}

static int macho_fat_has_execute_slice(struct file *file,
				       const u8 *prebuf, size_t prebuf_len,
				       const struct macho_fat_arch *arches,
				       u32 count)
{
	struct macho_header slice_hdr;

	for (u32 i = 0; i < count; i++) {
		u64 start = be32_to_cpu(arches[i].offset);
		u64 size = be32_to_cpu(arches[i].size);

		if (size < sizeof(slice_hdr))
			continue;
		if (prebuf && start <= prebuf_len &&
		    prebuf_len - start >= sizeof(slice_hdr)) {
			memcpy(&slice_hdr, prebuf + start, sizeof(slice_hdr));
		} else {
			loff_t slice_pos = start;
			ssize_t bytes = kernel_read(file, &slice_hdr,
						    sizeof(slice_hdr),
						    &slice_pos);

			if (bytes < 0)
				return bytes;
			if (bytes != sizeof(slice_hdr))
				continue;
		}
		if (macho_header_is_execute_arch(&slice_hdr,
						 be32_to_cpu(arches[i].cputype),
						 true))
			return 1;
	}
	return 0;
}

/* Verification and loading must select the same CPU-compatible FAT32 slice. */
static int macho_read_slice_prefetched(struct file *file,
				       const u8 *prebuf, size_t prebuf_len,
				       struct macho_slice *slice,
				       struct macho_header *header,
				       bool badarch_ok)
{
	struct macho_fat_arch arches[MACHO_MAX_FAT_ARCHES];
	loff_t file_size = i_size_read(file_inode(file)), pos = 0, arches_end;
	u32 count, subtype = 0, best_grade = 0;
	ssize_t bytes;

	if (file_size < sizeof(*header))
		return -ENOEXEC;
	if (prebuf && prebuf_len >= sizeof(*header)) {
		memcpy(header, prebuf, sizeof(*header));
	} else {
		bytes = kernel_read(file, header, sizeof(*header), &pos);
		if (bytes != sizeof(*header))
			return bytes < 0 ? bytes : -ENOEXEC;
	}
	*slice = (struct macho_slice){ .size = file_size };
	if (header->magic == MH_MAGIC_64) {
		if (macho_cpu_grade(header->cputype, header->subtype))
			return 0;
		return (badarch_ok && header->filetype == MH_EXECUTE) ?
		       -EMACHOBADARCH : -ENOEXEC;
	}
	if (header->magic == MH_MAGIC || header->magic == MH_CIGAM_64 ||
	    header->magic == MH_CIGAM)
		return (badarch_ok &&
			macho_header_is_execute_arch(header, 0, false)) ?
		       -EMACHOBADARCH : -ENOEXEC;
	if (get_unaligned_be32(header) != MACHO_FAT_MAGIC)
		return -ENOEXEC;
	count = get_unaligned_be32((const u8 *)header + 4);
	if (!count || count > ARRAY_SIZE(arches))
		return -ENOEXEC;
	pos = 8;
	if (count * sizeof(*arches) > file_size - pos)
		return -ENOEXEC;
	arches_end = pos + count * sizeof(*arches);
	if (prebuf && prebuf_len >= arches_end) {
		memcpy(arches, prebuf + 8, count * sizeof(*arches));
		pos = arches_end;
	} else {
		bytes = kernel_read(file, arches, count * sizeof(*arches), &pos);
		if (bytes != count * sizeof(*arches))
			return bytes < 0 ? bytes : -ENOEXEC;
	}
	for (u32 i = 0; i < count; i++) {
		u64 start = be32_to_cpu(arches[i].offset);
		u64 size = be32_to_cpu(arches[i].size);
		u32 align = be32_to_cpu(arches[i].align);
		u32 arch_subtype = be32_to_cpu(arches[i].subtype);
		u32 grade;

		if (!size || start < pos || start > file_size || size > file_size - start ||
		    align >= 32 || !IS_ALIGNED(start, 1ULL << align))
			return -ENOEXEC;
		for (u32 j = 0; j < i; j++) {
			u64 prev = be32_to_cpu(arches[j].offset);

			if (prev < start + size && start < prev + be32_to_cpu(arches[j].size))
				return -ENOEXEC;
			if (arches[j].cputype == arches[i].cputype &&
			    arches[j].subtype == arches[i].subtype)
				return -ENOEXEC;
		}
		if (be32_to_cpu(arches[i].cputype) != MACH_CPU_TYPE_X86_64)
			continue;
		if (!PAGE_ALIGNED(start) || size < sizeof(*header))
			return -ENOEXEC;
		grade = macho_cpu_grade(be32_to_cpu(arches[i].cputype), arch_subtype);
		if (grade <= best_grade)
			continue;
		best_grade = grade;
		slice->start = start;
		slice->size = size;
		subtype = arch_subtype;
	}
	if (!slice->start) {
		int has_exec;

		if (!badarch_ok)
			return -ENOEXEC;
		has_exec = macho_fat_has_execute_slice(file, prebuf, prebuf_len,
						       arches, count);
		if (has_exec < 0)
			return has_exec;
		return has_exec ? -EMACHOBADARCH : -ENOEXEC;
	}
	pos = slice->start;
	bytes = kernel_read(file, header, sizeof(*header), &pos);
	if (bytes != sizeof(*header))
		return bytes < 0 ? bytes : -ENOEXEC;
	if (header->magic != MH_MAGIC_64 || header->cputype != MACH_CPU_TYPE_X86_64 ||
	    header->subtype != subtype)
		return -ENOEXEC;
	return 0;
}

static int macho_read_slice(struct file *file, struct macho_slice *slice,
			    struct macho_header *header)
{
	return macho_read_slice_prefetched(file, NULL, 0, slice, header, false);
}

static int macho_read_slice_bprm(struct linux_binprm *bprm,
				 struct macho_slice *slice,
				 struct macho_header *header,
				 bool badarch_ok)
{
	loff_t file_size = i_size_read(file_inode(bprm->file));
	size_t avail = file_size > 0 ?
		       min_t(loff_t, file_size, BINPRM_BUF_SIZE) : 0;

	return macho_read_slice_prefetched(bprm->file,
					   (const u8 *)bprm->buf, avail,
					   slice, header, badarch_ok);
}

static bool macho_lv_ordinary_creds(const struct cred *cred)
{
	return cred->user_ns == &init_user_ns &&
	       uid_eq(cred->uid, cred->euid) && uid_eq(cred->uid, cred->suid) &&
	       uid_eq(cred->uid, cred->fsuid) &&
	       gid_eq(cred->gid, cred->egid) && gid_eq(cred->gid, cred->sgid) &&
	       gid_eq(cred->gid, cred->fsgid);
}

static bool macho_lv_unprivileged(void)
{
	const struct cred *cred = current_cred();

	return macho_lv_ordinary_creds(cred) && !uid_eq(cred->uid, GLOBAL_ROOT_UID) &&
	       !in_group_p(GLOBAL_ROOT_GID) &&
	       cap_isclear(cred->cap_effective) && cap_isclear(cred->cap_permitted) &&
	       cap_isclear(cred->cap_inheritable) && cap_isclear(cred->cap_ambient);
}

static bool macho_lv_same_creds(const struct cred *before, const struct cred *after)
{
	return macho_lv_ordinary_creds(after) && uid_eq(before->uid, after->uid) &&
	       gid_eq(before->gid, after->gid) && before->group_info == after->group_info &&
	       cap_isidentical(before->cap_effective, after->cap_effective) &&
	       cap_isidentical(before->cap_permitted, after->cap_permitted) &&
	       cap_isidentical(before->cap_inheritable, after->cap_inheritable) &&
	       cap_isidentical(before->cap_ambient, after->cap_ambient);
}

static bool macho_file_has_setid(struct file *file)
{
	return READ_ONCE(file_inode(file)->i_mode) & (S_ISUID | S_ISGID);
}

static bool macho_verity_exec_file(struct file *file)
{
#ifdef CONFIG_SECURITY_LOADPIN_VERITY
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;

	return S_ISREG(inode->i_mode) && !path_noexec(&file->f_path) && sb_rdonly(sb) && sb->s_bdev &&
	       bdev_read_only(sb->s_bdev) && dm_verity_loadpin_is_bdev_trusted(sb->s_bdev);
#else
	return false;
#endif
}

bool macho_lv_verity_file(struct file *file)
{
	return !macho_file_has_setid(file) && macho_verity_exec_file(file);
}

static bool macho_platform_verity_exec_file(struct file *file)
{
	return macho_verity_exec_file(file) &&
	       macho_recovery_verity_volume(file_inode(file)->i_sb);
}

static bool macho_signed_library_file(struct file *file)
{
	if (darwin_mm_ro(current->mm)->secure_exec)
		return macho_platform_verity_exec_file(file);
	return macho_recovery_verity_file(file);
}

#define MACHO_CS_VALIDATION_CATEGORY_PLATFORM 1
#define MACHO_CS_VALIDATION_CATEGORY_NONE 10

#define MACHO_CS_VALID		0x00000001
#define MACHO_CS_RESTRICT	0x00000800
#define MACHO_SF_RESTRICTED	0x00080000
#define MACHO_CS_PLATFORM_BINARY 0x04000000
#define MACHO_CS_SIGNED		0x20000000
#define MACHO_CS_EMBEDDED	0xfade0cc0
#define MACHO_CS_DIRECTORY	0xfade0c02
#define MACHO_CS_SHA1		1
#define MACHO_CS_SHA256		2
#define MACHO_CS_SHA256_TRUNC	3
#define MACHO_CS_SHA384		4
#define MACHO_CS_XML		0xfade7171
#define MACHO_CS_DER		0xfade7172

struct macho_cs_range {
	loff_t file_start;
	u64 offset, size;
};

struct macho_cs_blob {
	struct macho_slice slice;
	void *data;
	u32 length, offset;
};

enum macho_recovery_entitlement {
	MACHO_RECOVERY_RECORD_EVENT,
	MACHO_RECOVERY_MOUNT_AUTHORITY,
	MACHO_RECOVERY_HID_SERVER,
	MACHO_RECOVERY_WORK_INTERVAL,
	MACHO_RECOVERY_LOW_SPACE_WRITES,
	MACHO_RECOVERY_GPU_WRANGLER,
	MACHO_RECOVERY_HID_EVENT_SERVICE,
	MACHO_RECOVERY_LIVEFS_CONNECTION,
	MACHO_RECOVERY_LIVEFS_SET_MACH_PORT,
	MACHO_RECOVERY_IDENTITYSVC,
	MACHO_RECOVERY_HID_EVENT_MONITOR,
	MACHO_RECOVERY_EVENT_MONITOR,
	MACHO_RECOVERY_VFS_AUTHORIZED_ACCESS,
	MACHO_RECOVERY_VFS_SKIP_MTIME_UPDATES,
	MACHO_RECOVERY_VFS_DISALLOW_RW_EVTONLY,
	MACHO_RECOVERY_VFS_SUPPORT_LONG_PATHS,
	MACHO_RECOVERY_VFS_ENTITLED_RESERVE,
	MACHO_RECOVERY_BLUETOOTH_IOKIT,
};

static const char * const macho_recovery_entitlement_names[] = {
	[MACHO_RECOVERY_RECORD_EVENT] = "com.apple.private.record_system_event",
	[MACHO_RECOVERY_MOUNT_AUTHORITY] = "com.apple.private.security.system-mount-authority",
	[MACHO_RECOVERY_HID_SERVER] = "com.apple.hid.system.server-access",
	[MACHO_RECOVERY_WORK_INTERVAL] = "com.apple.private.kernel.work-interval",
	[MACHO_RECOVERY_LOW_SPACE_WRITES] = "com.apple.private.vfs.allow-low-space-writes",
	[MACHO_RECOVERY_GPU_WRANGLER] = "com.apple.private.gpuwrangler",
	[MACHO_RECOVERY_HID_EVENT_SERVICE] = "com.apple.hid.system.user-access-service",
	[MACHO_RECOVERY_LIVEFS_CONNECTION] = "com.apple.private.LiveFS.connection",
	[MACHO_RECOVERY_LIVEFS_SET_MACH_PORT] = "com.apple.private.LiveFS.setmachport",
	[MACHO_RECOVERY_IDENTITYSVC] = "com.apple.private.identitysvc",
	[MACHO_RECOVERY_HID_EVENT_MONITOR] = "com.apple.private.hid.client.event-monitor",
	[MACHO_RECOVERY_EVENT_MONITOR] = "com.apple.private.xpc.launchd.event-monitor",
	[MACHO_RECOVERY_VFS_AUTHORIZED_ACCESS] = "com.apple.private.vfs.authorized-access",
	[MACHO_RECOVERY_VFS_SKIP_MTIME_UPDATES] = "com.apple.private.vfs.skip-mtime-updates",
	[MACHO_RECOVERY_VFS_DISALLOW_RW_EVTONLY] = "com.apple.private.vfs.disallow-rw-for-o-evtonly",
	[MACHO_RECOVERY_VFS_SUPPORT_LONG_PATHS] = "com.apple.private.vfs.support-long-paths",
	[MACHO_RECOVERY_VFS_ENTITLED_RESERVE] = "com.apple.private.vfs.entitled-reserve-access",
	[MACHO_RECOVERY_BLUETOOTH_IOKIT] = "com.apple.bluetooth.iokit-user-access",
};
static_assert(ARRAY_SIZE(macho_recovery_entitlement_names) <= 32);

static bool macho_der_entitlement_dict(const u8 *data, size_t length,
				       struct macho_der *dict)
{
	struct macho_der top = { data, data + length }, application, version;

	/* Version 1 DER entitlements wrap a top-level dictionary in APPLICATION 16. */
	return macho_der_take(&top, 0x70, &application) && top.cursor == top.end &&
	       macho_der_take(&application, 0x02, &version) &&
	       macho_der_int_is(&version, 1) &&
	       macho_der_take(&application, 0xb0, dict) &&
	       application.cursor == application.end;
}

struct macho_sandbox_entitlements {
	refcount_t refs;
	u32 length;
	bool non_platform;
	u8 der[];
};

void macho_sandbox_entitlements_free(struct macho_sandbox_entitlements *snapshot)
{
	if (!IS_ERR_OR_NULL(snapshot) && refcount_dec_and_test(&snapshot->refs))
		kvfree(snapshot);
}

struct macho_sandbox_entitlements *
macho_sandbox_entitlements_dup(struct macho_sandbox_entitlements *snapshot)
{
	if (!IS_ERR_OR_NULL(snapshot))
		refcount_inc(&snapshot->refs);
	return snapshot;
}

static bool macho_private_kernel_entitlement(const char *name, size_t length)
{
	return (length >= 18 && !memcmp(name, "com.apple.private.", 18)) ||
	       (length >= 19 && !memcmp(name, "com.apple.rootless.", 19));
}

int macho_sandbox_entitlement(const struct mm_struct *mm, const char *name,
			      size_t length)
{
	const struct darwin_mm *dmm;
	const struct macho_sandbox_entitlements *snapshot;
	struct macho_der dict, entry, key, value;
	bool found = false;
	int result = 0;
	u8 tag;

	/* Mach-O exec publishes the immutable snapshot with the ABI flag. */
	if (!darwin_mm_is_macho(mm))
		return -EOPNOTSUPP;
	dmm = darwin_mm_ro(mm);
	snapshot = dmm->sandbox_entitlements;
	if (IS_ERR_OR_NULL(snapshot))
		return PTR_ERR(snapshot);
	if (!macho_der_entitlement_dict(snapshot->der, snapshot->length, &dict))
		return -EBADMSG;
	if ((snapshot->non_platform || dmm->platform_binary != 1) &&
	    macho_private_kernel_entitlement(name, length))
		return 0;

	while (dict.cursor != dict.end) {
		if (!macho_der_take(&dict, 0x30, &entry) ||
		    !macho_der_take(&entry, 0x0c, &key) ||
		    !macho_der_next(&entry, &tag, &value) || entry.cursor != entry.end)
			return -EBADMSG;
		if (tag == 0x01 && (value.end - value.cursor != 1 ||
				   (*value.cursor != 0xff && *value.cursor != 0)))
			return -EBADMSG;
		if (key.end - key.cursor != length || memcmp(key.cursor, name, length))
			continue;
		if (found)
			return -EBADMSG;
		found = true;
		if (tag == 0x30) {
			struct macho_der element;
			u8 element_tag;

			/* The key-only filter does not match an array value. */
			while (value.cursor != value.end)
				if (!macho_der_next(&value, &element_tag, &element))
					return -EBADMSG;
		} else {
			result = (tag == 0x01 && *value.cursor == 0xff) ? 1 : 0;
		}
	}
	return result;
}

static struct macho_sandbox_entitlements *macho_sandbox_entitlements_copy(
	const u8 *der, u32 length, bool non_platform)
{
	struct macho_sandbox_entitlements *snapshot;

	snapshot = kvmalloc(struct_size(snapshot, der, length), GFP_KERNEL_ACCOUNT);
	if (!snapshot)
		return ERR_PTR(-ENOMEM);
	refcount_set(&snapshot->refs, 1);
	snapshot->length = length;
	snapshot->non_platform = non_platform;
	memcpy(snapshot->der, der, length);
	return snapshot;
}

static u32 macho_recovery_der_entitlements(const u8 *data, size_t length)
{
	struct macho_der dict, entry, key, value;
	u32 seen = 0, flags = 0;
	u8 tag;

	if (!macho_der_entitlement_dict(data, length, &dict))
		return 0;

	while (dict.cursor != dict.end) {
		if (!macho_der_next(&dict, &tag, &entry) || tag != 0x30 ||
		    !macho_der_next(&entry, &tag, &key) || tag != 0x0c ||
		    !macho_der_next(&entry, &tag, &value) || entry.cursor != entry.end)
			return 0;
		for (unsigned int i = 0; i < ARRAY_SIZE(macho_recovery_entitlement_names); i++) {
			const char *name = macho_recovery_entitlement_names[i];
			size_t key_len = key.end - key.cursor;

			if (key_len != strlen(name) || memcmp(key.cursor, name, key_len))
				continue;
			if (!(seen & BIT(i)) && tag == 0x01 &&
			    value.end - value.cursor == 1 && *value.cursor == 0xff)
				flags |= BIT(i);
			else
				flags &= ~BIT(i);
			seen |= BIT(i);
			break;
		}
	}
	return flags;
}

/*
 * Verify code against the authenticated Recovery trust cache. Launch admission
 * also checks its exact constraint slot. Identity and entitlement queries only
 * use metadata authenticated by the file's CodeDirectory.
 */
struct macho_recovery_exec_signature {
	u32 entitlements;
	enum macho_recovery_service_role service_receiver;
};

struct macho_platform_exec_signature {
	const struct macho_slice *slice;
	struct macho_sandbox_entitlements *sandbox_entitlements;
	bool valid;
	bool restricted;
	bool bad_der;
};

static int macho_cs_metadata(const u8 *signature, u32 available, u32 op,
			     const u8 **metadata, u32 *metadata_len);
static int macho_module_code_directory(const u8 *blob, u32 size,
				       const u8 **directory);

static void macho_cs_reset_slice_amfi(struct macho_inode_cs_slice *s)
{
	if (!s)
		return;
	kfree(s->amfi_signing_id);
	s->amfi_signing_id = NULL;
	kfree(s->amfi_team_id);
	s->amfi_team_id = NULL;
	kvfree(s->amfi_xml_blob);
	s->amfi_xml_blob = NULL;
	s->amfi_xml_len = 0;
	kvfree(s->amfi_der_blob);
	s->amfi_der_blob = NULL;
	s->amfi_der_len = 0;
	kvfree(s->amfi_transmuted_der);
	s->amfi_transmuted_der = NULL;
	s->amfi_transmuted_der_len = 0;
	for (unsigned int i = 0; i < MACHO_AMFI_CONSTR_COUNT; i++) {
		kvfree(s->amfi_constraints[i]);
		s->amfi_constraints[i] = NULL;
		s->amfi_constraint_lens[i] = 0;
	}
	s->amfi_inspected = false;
	s->amfi_is_signed = false;
	s->amfi_has_cms = false;
	s->amfi_has_cdhash = false;
	s->amfi_has_info_plist_hash = false;
	s->amfi_disable_lv = false;
	s->amfi_info_plist_hash_len = 0;
	s->amfi_err = 0;
	s->amfi_cd_flags = 0;
	s->amfi_entitlement_csflags = 0;
	memset(s->amfi_cdhash, 0, sizeof(s->amfi_cdhash));
	memset(s->amfi_info_plist_hash, 0, sizeof(s->amfi_info_plist_hash));
}

static void macho_cs_slice_free(struct macho_inode_cs_slice *s)
{
	if (!s)
		return;
	kvfree(s->der_blob);
	kvfree(s->xml_blob);
	kvfree(s->detached_sig);
	kfree(s->signing_id);
	kfree(s->team_id);
	macho_cs_reset_slice_amfi(s);
	kfree(s);
}

static void macho_inode_cs_rcu_free(struct rcu_head *rcu)
{
	struct macho_inode_cs *cs = container_of(rcu, struct macho_inode_cs, rcu);
	struct macho_inode_cs_slice *s, *next;

	for (s = rcu_dereference_raw(cs->slices); s; s = next) {
		next = rcu_dereference_raw(s->next);
		macho_cs_slice_free(s);
	}
	kfree(cs);
}

static void macho_inode_cs_put(struct macho_inode_cs *cs)
{
	if (cs && refcount_dec_and_test(&cs->refs))
		call_rcu(&cs->rcu, macho_inode_cs_rcu_free);
}

void macho_cs_release_slice(struct macho_inode_cs *cs,
			    struct macho_inode_cs_slice *entry,
			    bool owned)
{
	if (owned)
		macho_cs_slice_free(entry);
	else
		macho_inode_cs_put(cs);
}

void macho_inode_cs_invalidate(struct inode *inode)
{
	struct darwin_inode *di = darwin_inode(inode);
	struct macho_inode_cs *cs;

	if (likely(!di))
		return;
	WRITE_ONCE(di->verified_cache_size, 0);
	if (likely(!rcu_access_pointer(di->cs)))
		return;
	spin_lock(&inode->i_lock);
	cs = rcu_dereference_protected(di->cs,
				       lockdep_is_held(&inode->i_lock));
	RCU_INIT_POINTER(di->cs, NULL);
	spin_unlock(&inode->i_lock);
	macho_inode_cs_put(cs);
}
EXPORT_SYMBOL_GPL(macho_inode_cs_invalidate);

void macho_inode_cs_free(struct inode *inode)
{
	struct darwin_inode *di = darwin_inode(inode);
	struct macho_inode_cs *cs = di ? rcu_dereference_raw(di->cs) : NULL;

	if (di)
		WRITE_ONCE(di->verified_cache_size, 0);
	if (!cs)
		return;
	RCU_INIT_POINTER(di->cs, NULL);
	macho_inode_cs_put(cs);
}

static int macho_read_exact_or(struct file *file, void *buf, size_t bytes,
			       loff_t pos, int short_err)
{
	size_t done = 0;

	while (done < bytes) {
		ssize_t n = kernel_read(file, (u8 *)buf + done, bytes - done, &pos);

		if (n <= 0)
			return n < 0 ? (int)n : short_err;
		done += n;
	}
	return 0;
}

static bool macho_verity_fast_ok(struct file *file)
{
#ifdef CONFIG_SECURITY_LOADPIN_VERITY
	struct inode *inode = file_inode(file);
	struct super_block *sb = inode->i_sb;

	return S_ISREG(inode->i_mode) && !path_noexec(&file->f_path) &&
	       sb_rdonly(sb) && sb->s_bdev && bdev_read_only(sb->s_bdev);
#else
	return false;
#endif
}

static bool macho_local_fs_cacheable_magic(unsigned long magic)
{
	switch (magic) {
	case EXT4_SUPER_MAGIC:
	case TMPFS_MAGIC:
	case XFS_SUPER_MAGIC:
	case BTRFS_SUPER_MAGIC:
	case EROFS_SUPER_MAGIC_V1:
	case SQUASHFS_MAGIC:
		return true;
	default:
		return false;
	}
}

static bool macho_local_cacheable_inode(struct file *file)
{
	struct inode *inode = file_inode(file);

	return S_ISREG(inode->i_mode) && !path_noexec(&file->f_path) &&
	       macho_local_fs_cacheable_magic(inode->i_sb->s_magic) &&
	       !inode_is_open_for_write(inode);
}

static bool macho_inode_cs_matches(const struct macho_inode_cs *cs,
				   struct file *file)
{
	struct inode *inode = file_inode(file);
	struct timespec64 mtime, ctime;

	if (cs->verity)
		return macho_verity_fast_ok(file);
	if (!macho_local_cacheable_inode(file))
		return false;
	mtime = inode_get_mtime(inode);
	ctime = inode_get_ctime(inode);
	return cs->iversion == inode_peek_iversion_raw(inode) &&
	       cs->size == i_size_read(inode) &&
	       timespec64_equal(&cs->mtime, &mtime) &&
	       timespec64_equal(&cs->ctime, &ctime);
}

static struct macho_inode_cs *macho_inode_cs_alloc(struct file *file,
						   bool verity)
{
	struct inode *inode = file_inode(file);
	struct macho_inode_cs *cs = kzalloc(sizeof(*cs), GFP_KERNEL_ACCOUNT);

	if (!cs)
		return NULL;
	spin_lock_init(&cs->lock);
	refcount_set(&cs->refs, 1);
	cs->verity = verity;
	if (!verity) {
		cs->iversion = inode_peek_iversion_raw(inode);
		cs->mtime = inode_get_mtime(inode);
		cs->ctime = inode_get_ctime(inode);
		cs->size = i_size_read(inode);
	}
	return cs;
}

static struct macho_inode_cs *macho_inode_cs_get_or_install(struct file *file,
							    bool verity)
{
	struct inode *inode = file_inode(file);
	struct darwin_inode *di;
	struct macho_inode_cs *alloc_cs, *cs, *stale = NULL;

	if (!verity && !macho_local_cacheable_inode(file))
		return NULL;
	di = darwin_inode_ensure(inode);
	if (!di)
		return NULL;

	alloc_cs = macho_inode_cs_alloc(file, verity);
	spin_lock(&inode->i_lock);
	if (!verity && inode_is_open_for_write(inode)) {
		spin_unlock(&inode->i_lock);
		kfree(alloc_cs);
		return NULL;
	}
	cs = rcu_dereference_protected(di->cs,
				       lockdep_is_held(&inode->i_lock));
	if (cs && !macho_inode_cs_matches(cs, file)) {
		stale = cs;
		RCU_INIT_POINTER(di->cs, NULL);
		cs = NULL;
	}
	if (!cs && alloc_cs) {
		rcu_assign_pointer(di->cs, alloc_cs);
		cs = alloc_cs;
		alloc_cs = NULL;
	}
	if (cs && !refcount_inc_not_zero(&cs->refs))
		cs = NULL;
	spin_unlock(&inode->i_lock);
	kfree(alloc_cs);
	macho_inode_cs_put(stale);
	return cs;
}

static bool macho_cs_can_cache_file(struct file *file, bool *verity)
{
	bool is_verity = macho_verity_exec_file(file);

	if (!is_verity && !macho_local_cacheable_inode(file))
		return false;
	*verity = is_verity;
	return true;
}

static int macho_cd_extract_id(const u8 *cd, u32 hash, u32 special,
			       bool team_id, char **out_str)
{
	u32 id_offset = get_unaligned_be32(cd + (team_id ? 48 : 20));
	u32 id_end = hash - special * SHA256_DIGEST_SIZE;
	const u8 *nul;

	*out_str = NULL;
	if ((team_id && get_unaligned_be32(cd + 8) < 0x20200) ||
	    id_offset < 88 || id_offset >= id_end)
		return 0;
	nul = memchr(cd + id_offset, 0, id_end - id_offset);
	if (!nul || nul == cd + id_offset)
		return 0;
	*out_str = kmemdup_nul(cd + id_offset, nul - (cd + id_offset),
			       GFP_KERNEL_ACCOUNT);
	return *out_str ? 0 : -ENOMEM;
}

static void macho_cs_hash_single_page(u8 hash_type, const u8 *data, size_t len,
				      u8 digest[SHA384_DIGEST_SIZE])
{
	if (hash_type == MACHO_CS_SHA1)
		sha1(data, len, digest);
	else if (hash_type == MACHO_CS_SHA384)
		sha384(data, len, digest);
	else
		sha256(data, len, digest);
}

/*
 * Fast paged CodeDirectory digest verifier:
 * 1. When write access is denied (i_writecount < 0), slice_start is page
 *    aligned, and page_size == PAGE_SIZE with SHA-256 / SHA-256-truncated,
 *    batch-fetch resident uptodate folios from file->f_mapping via
 *    filemap_get_folios_contig(), map pairs via kmap_local_folio(), and hash
 *    two 4 KiB pages simultaneously using 2-way interleaved sha256_finup_2x().
 * 2. Any uncached folio holes, unaligned slices, writable-fd verifications,
 *    tail partial pages, or non-SHA256 / non-4K pages stream through 128 KiB
 *    kernel_read chunks (triggering VFS readahead and still using
 *    sha256_finup_2x() on pairs of 4 KiB pages inside the chunk buffer).
 */
int macho_cs_verify_code_pages(struct file *file, loff_t slice_start,
			       u32 code_limit, u8 hash_type, u32 page_size,
			       const u8 *expected_hashes, u32 digest_size,
			       int mismatch_err)
{
	u8 *buf __free(kvfree) = NULL;
	bool is_sha256 = (hash_type == MACHO_CS_SHA256 ||
			  hash_type == MACHO_CS_SHA256_TRUNC);
	bool can_zero_copy = is_sha256 && page_size == PAGE_SIZE &&
			     PAGE_ALIGNED(slice_start) && file->f_mapping &&
			     atomic_read(&file_inode(file)->i_writecount) < 0;
	size_t buf_cap = 0;

	if (!code_limit)
		return 0;

	if (is_sha256 && page_size == PAGE_SIZE) {
		u32 full_pages = code_limit >> PAGE_SHIFT;
		u32 tail_bytes = code_limit & (PAGE_SIZE - 1);
		pgoff_t base_idx = (u64)slice_start >> PAGE_SHIFT;
		u32 slot = 0;

		while (slot < full_pages) {
			if (fatal_signal_pending(current))
				return -EINTR;

			if (can_zero_copy) {
				struct {
					struct folio *folio;
					size_t offset;
				} pages[64];
				struct folio_batch fbatch;
				pgoff_t start = base_idx + slot;
				pgoff_t end = base_idx + full_pages - 1;
				pgoff_t cur_pgoff = start;
				pgoff_t limit_pgoff = min_t(pgoff_t,
					base_idx + full_pages,
					cur_pgoff + ARRAY_SIZE(pages));
				unsigned int nr, npages = 0;

				folio_batch_init(&fbatch);
				nr = filemap_get_folios_contig(file->f_mapping,
							       &start, end,
							       &fbatch);
				for (unsigned int fi = 0;
				     fi < nr && cur_pgoff < limit_pgoff; fi++) {
					struct folio *f = fbatch.folios[fi];
					pgoff_t f_start = f->index;
					pgoff_t f_end = f_start + folio_nr_pages(f);

					if (!folio_test_uptodate(f) ||
					    cur_pgoff < f_start ||
					    cur_pgoff >= f_end)
						break;
					while (cur_pgoff < f_end &&
					       cur_pgoff < limit_pgoff) {
						pages[npages].folio = f;
						pages[npages].offset =
							(size_t)(cur_pgoff - f_start) *
							PAGE_SIZE;
						npages++;
						cur_pgoff++;
					}
				}
				/* Keep batch even when more full pages follow so 100% pair via 2x */
				if (npages > 1 && (npages & 1U) &&
				    slot + npages < full_pages)
					npages &= ~1U;

				for (unsigned int pi = 0; pi + 1 < npages; pi += 2) {
					u8 d1[SHA256_DIGEST_SIZE];
					u8 d2[SHA256_DIGEST_SIZE];
					const u8 *p1 = kmap_local_folio(
						pages[pi].folio,
						pages[pi].offset);
					const u8 *p2 = kmap_local_folio(
						pages[pi + 1].folio,
						pages[pi + 1].offset);

					sha256_finup_2x(NULL, p1, p2,
							PAGE_SIZE, d1, d2);
					kunmap_local(p2);
					kunmap_local(p1);
					if (memcmp(expected_hashes +
						   (size_t)(slot + pi) * digest_size,
						   d1, digest_size) ||
					    memcmp(expected_hashes +
						   (size_t)(slot + pi + 1) * digest_size,
						   d2, digest_size)) {
						folio_batch_release(&fbatch);
						return mismatch_err;
					}
				}
				if (npages & 1U) {
					u8 d1[SHA256_DIGEST_SIZE];
					unsigned int last = npages - 1;
					const u8 *p1 = kmap_local_folio(
						pages[last].folio,
						pages[last].offset);

					sha256(p1, PAGE_SIZE, d1);
					kunmap_local(p1);
					if (memcmp(expected_hashes +
						   (size_t)(slot + last) * digest_size,
						   d1, digest_size)) {
						folio_batch_release(&fbatch);
						return mismatch_err;
					}
				}
				folio_batch_release(&fbatch);
				if (npages > 0) {
					slot += npages;
					cond_resched();
					continue;
				}
			}

			if (!buf) {
				buf_cap = min_t(size_t,
						(size_t)(full_pages - slot) * PAGE_SIZE,
						SZ_128K);
				buf_cap = max_t(size_t, buf_cap, PAGE_SIZE);
				buf = kvmalloc(buf_cap, GFP_KERNEL_ACCOUNT);
				if (!buf)
					return -ENOMEM;
			}

			{
				u32 batch_pages = min_t(u32, full_pages - slot,
							(u32)(buf_cap >> PAGE_SHIFT));
				size_t chunk = (size_t)batch_pages * PAGE_SIZE;
				int err;

				err = macho_read_exact_or(
					file, buf, chunk,
					slice_start + (loff_t)slot * PAGE_SIZE,
					-EIO);
				if (err)
					return err;

				for (u32 pi = 0; pi + 1 < batch_pages; pi += 2) {
					u8 d1[SHA256_DIGEST_SIZE];
					u8 d2[SHA256_DIGEST_SIZE];

					sha256_finup_2x(
						NULL,
						buf + (size_t)pi * PAGE_SIZE,
						buf + (size_t)(pi + 1) * PAGE_SIZE,
						PAGE_SIZE, d1, d2);
					if (memcmp(expected_hashes +
						   (size_t)(slot + pi) * digest_size,
						   d1, digest_size) ||
					    memcmp(expected_hashes +
						   (size_t)(slot + pi + 1) * digest_size,
						   d2, digest_size))
						return mismatch_err;
				}
				if (batch_pages & 1U) {
					u8 d1[SHA256_DIGEST_SIZE];
					u32 last = batch_pages - 1;

					sha256(buf + (size_t)last * PAGE_SIZE,
					       PAGE_SIZE, d1);
					if (memcmp(expected_hashes +
						   (size_t)(slot + last) * digest_size,
						   d1, digest_size))
						return mismatch_err;
				}
				slot += batch_pages;
				cond_resched();
			}
		}

		if (tail_bytes) {
			u8 tail_stack[256];
			u8 *tbuf = buf;
			u8 d1[SHA256_DIGEST_SIZE];
			int err;

			if (!tbuf) {
				if (tail_bytes <= sizeof(tail_stack)) {
					tbuf = tail_stack;
				} else {
					buf = kmalloc(PAGE_SIZE, GFP_KERNEL_ACCOUNT);
					if (!buf)
						return -ENOMEM;
					tbuf = buf;
				}
			}
			err = macho_read_exact_or(
				file, tbuf, tail_bytes,
				slice_start + (loff_t)full_pages * PAGE_SIZE,
				-EIO);
			if (err)
				return err;
			sha256(tbuf, tail_bytes, d1);
			if (memcmp(expected_hashes +
				   (size_t)full_pages * digest_size,
				   d1, digest_size))
				return mismatch_err;
		}
		return 0;
	}

	if (!page_size) {
		union {
			struct sha1_ctx s1;
			struct sha256_ctx s256;
			struct sha384_ctx s384;
		} ctx;
		u8 digest[SHA384_DIGEST_SIZE];

		buf_cap = min_t(size_t, code_limit, SZ_128K);
		buf = kvmalloc(buf_cap, GFP_KERNEL_ACCOUNT);
		if (!buf)
			return -ENOMEM;

		if (hash_type == MACHO_CS_SHA1)
			sha1_init(&ctx.s1);
		else if (hash_type == MACHO_CS_SHA384)
			sha384_init(&ctx.s384);
		else
			sha256_init(&ctx.s256);

		for (u32 done = 0; done < code_limit; ) {
			size_t chunk = min_t(size_t, buf_cap, code_limit - done);
			int err;

			if (fatal_signal_pending(current))
				return -EINTR;
			err = macho_read_exact_or(file, buf, chunk,
						  slice_start + done, -EIO);
			if (err)
				return err;
			if (hash_type == MACHO_CS_SHA1)
				sha1_update(&ctx.s1, buf, chunk);
			else if (hash_type == MACHO_CS_SHA384)
				sha384_update(&ctx.s384, buf, chunk);
			else
				sha256_update(&ctx.s256, buf, chunk);
			done += chunk;
			cond_resched();
		}

		if (hash_type == MACHO_CS_SHA1)
			sha1_final(&ctx.s1, digest);
		else if (hash_type == MACHO_CS_SHA384)
			sha384_final(&ctx.s384, digest);
		else
			sha256_final(&ctx.s256, digest);

		return memcmp(expected_hashes, digest, digest_size) ?
		       mismatch_err : 0;
	}

	/* General fallback for SHA-1 / SHA-384 or non-PAGE_SIZE page_size */
	buf_cap = clamp_t(size_t, round_up((size_t)code_limit, page_size),
			  page_size, SZ_128K);
	buf = kvmalloc(buf_cap, GFP_KERNEL_ACCOUNT);
	if (!buf)
		return -ENOMEM;

	for (u32 done = 0, slot = 0; done < code_limit; ) {
		size_t chunk = min_t(size_t, buf_cap, code_limit - done);
		int err;

		if (fatal_signal_pending(current))
			return -EINTR;
		err = macho_read_exact_or(file, buf, chunk,
					  slice_start + done, -EIO);
		if (err)
			return err;
		for (size_t sub = 0; sub < chunk; sub += page_size, slot++) {
			u8 digest[SHA384_DIGEST_SIZE];
			size_t bytes = min_t(size_t, page_size, chunk - sub);

			macho_cs_hash_single_page(hash_type, buf + sub,
						  bytes, digest);
			if (memcmp(expected_hashes + (size_t)slot * digest_size,
				   digest, digest_size))
				return mismatch_err;
		}
		done += chunk;
		cond_resched();
	}
	return 0;
}

static int macho_validate_module_cd_header(const u8 *blob, u32 blob_size,
					   loff_t slice_size, u32 sig_offset,
					   const u8 **cd_out, u32 *hash_off_out,
					   u32 *code_out, u32 *page_size_out,
					   u32 *digest_size_out,
					   u8 *hash_type_out)
{
	const u8 *cd = NULL;
	u32 length, version, header = 44, slots, special, hash, code, page_size;
	u32 digest_size, ident, team;
	u8 hash_type;
	int err;

	err = macho_module_code_directory(blob, blob_size, &cd);
	if (err)
		return err;
	length = get_unaligned_be32(cd + 4);
	if (length < header)
		return -ENOEXEC;
	version = get_unaligned_be32(cd + 8);
	if (version >= 0x20100)
		header = 48;
	if (version >= 0x20200)
		header = 52;
	if (version >= 0x20300)
		header = 64;
	if (version >= 0x20400)
		header = 88;
	if (version >= 0x20500)
		header = 96;
	if (version >= 0x20600)
		header = 108;
	if (version < 0x20001 || length < header)
		return -ENOEXEC;
	if ((version >= 0x20100 && get_unaligned_be32(cd + 44)) ||
	    (version >= 0x20300 && get_unaligned_be64(cd + 56)))
		return -EOPNOTSUPP;
	hash_type = cd[37];
	switch (hash_type) {
	case MACHO_CS_SHA1:
	case MACHO_CS_SHA256_TRUNC:
		digest_size = SHA1_DIGEST_SIZE;
		break;
	case MACHO_CS_SHA256:
		digest_size = SHA256_DIGEST_SIZE;
		break;
	case MACHO_CS_SHA384:
		digest_size = SHA384_DIGEST_SIZE;
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (cd[36] != digest_size ||
	    (cd[39] != 0 && (cd[39] < 12 || cd[39] > 16)))
		return -ENOEXEC;
	page_size = cd[39] ? (1U << cd[39]) : 0;
	hash = get_unaligned_be32(cd + 16);
	special = get_unaligned_be32(cd + 24);
	slots = get_unaligned_be32(cd + 28);
	code = get_unaligned_be32(cd + 32);
	if (!code || code > slice_size || (sig_offset && code > sig_offset) ||
	    hash < header || hash > length ||
	    special > (hash - header) / digest_size ||
	    slots != (page_size ? DIV_ROUND_UP_ULL(code, page_size) : 1ULL) ||
	    slots > (length - hash) / digest_size)
		return -ENOEXEC;
	ident = get_unaligned_be32(cd + 20);
	team = version >= 0x20200 ? get_unaligned_be32(cd + 48) : 0;
	if (ident < header || ident >= length ||
	    !memchr(cd + ident, 0, length - ident) ||
	    (team && (team < header || team >= length ||
		      !memchr(cd + team, 0, length - team))))
		return -ENOEXEC;

	*cd_out = cd;
	*hash_off_out = hash;
	*code_out = code;
	*page_size_out = page_size;
	*digest_size_out = digest_size;
	*hash_type_out = hash_type;
	return 0;
}

static int macho_inspect_module_superblob(struct file *file,
					  struct macho_inode_cs_slice *entry,
					  const u8 *sig, u32 sig_len,
					  const u8 **verified_cd,
					  const u8 **failed_cd)
{
	const u8 *cd = NULL;
	u32 hash_off = 0, code = 0, page_size = 0, digest_size = 0;
	u8 hash_type = 0;
	int err;

	entry->module_inspected = true;
	if ((entry->filetype != MH_DYLIB && entry->filetype != MH_BUNDLE) ||
	    sig_len < 12) {
		entry->module_err = -ENOEXEC;
		return 0;
	}
	err = macho_validate_module_cd_header(sig, sig_len, entry->slice.size,
					      entry->sig_offset, &cd, &hash_off,
					      &code, &page_size, &digest_size,
					      &hash_type);
	if (err) {
		entry->module_err = err;
		return 0;
	}
	if (cd == *verified_cd) {
		entry->module_err = 0;
		entry->module_covered = page_size ?
					round_up((u64)code, page_size) :
					(u64)code;
		return 0;
	}
	if (cd == *failed_cd) {
		entry->module_err = -EACCES;
		return 0;
	}
	if (macho_platform_verity_exec_file(file)) {
		entry->module_inspected = false;
		return 0;
	}
	err = macho_cs_verify_code_pages(file, entry->slice.start, code,
					 hash_type, page_size, cd + hash_off,
					 digest_size, -EACCES);
	if (err == -ENOMEM || err == -EINTR)
		return err;
	if (err) {
		if (err == -EACCES)
			*failed_cd = cd;
		entry->module_err = err;
		return 0;
	}
	*verified_cd = cd;
	entry->module_err = 0;
	entry->module_covered = page_size ?
				round_up((u64)code, page_size) :
				(u64)code;
	return 0;
}

static int macho_cs_inspect_slice(struct file *file,
				  const struct macho_parsed_slice_hint *hint,
				  struct macho_inode_cs_slice **out)
{
	struct macho_inode_cs_slice *entry;
	const u8 *cd = NULL, *constraint_blob = NULL, *raw_entitlements = NULL;
	const u8 *verified_cd = NULL, *failed_cd = NULL;
	u32 cd_len = 0, constraint_len = 0, raw_entitlements_len = 0;
	u32 offset = 0, bytes = 0, total, count, hash, slots, special;
	u8 sb_constraint_mask = 0, cd_constraint_nonzero_mask = 0;
	u8 single_constraint_slot = 0;
	bool sb_constraint_malformed = false;
	bool has_cms = false, has_launch_constraint = false, has_primary_cd = false;
	bool has_xml_entitlements = false, saw_slot7 = false;
	u8 digest[SHA256_DIGEST_SIZE];
	const u8 *meta;
	u32 meta_len, seen_cd = 0;
	u8 *signature = NULL;
	int ret;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL_ACCOUNT);
	if (!entry)
		return -ENOMEM;
	entry->meta_cdhash_err = -ENOEXEC;
	entry->der_err = -ENOEXEC;
	entry->xml_err = -ENOEXEC;
	entry->module_err = -ENOEXEC;
	entry->amfi_err = -ENOEXEC;

	if (hint) {
		entry->slice = hint->slice;
		entry->filetype = hint->filetype;
		entry->macho_platform = hint->macho_platform;
		entry->macho_sdk = hint->macho_sdk;
		entry->header_reserved = hint->header_reserved;
		entry->header_cmds_bounds_ok = hint->header_cmds_bounds_ok;
		entry->lc_walk_ok = hint->lc_walk_ok;
		entry->has_signing_metadata = hint->has_signing_metadata;
		entry->saw_lc_code_sig = hint->saw_lc_code_sig;
		offset = hint->sig_offset;
		bytes = hint->sig_size;
	} else {
		struct macho_header header;
		char *commands, *cursor, *end;
		bool cmds_ok = true;
		bool found_version = false;

		ret = macho_read_slice(file, &entry->slice, &header);
		if (ret) {
			macho_cs_slice_free(entry);
			return ret;
		}
		entry->filetype = header.filetype;
		entry->header_reserved = header.reserved != 0;
		if (header.ncmds > header.sizeofcmds / sizeof(struct macho_command) ||
		    !header.sizeofcmds || header.sizeofcmds > MACHO_MAX_COMMAND_BYTES ||
		    header.sizeofcmds > entry->slice.size - sizeof(header)) {
			*out = entry;
			return 0;
		}
		entry->header_cmds_bounds_ok = true;
		if (!header.ncmds) {
			*out = entry;
			return 0;
		}

		commands = kmalloc(header.sizeofcmds, GFP_KERNEL_ACCOUNT);
		if (!commands) {
			macho_cs_slice_free(entry);
			return -ENOMEM;
		}
		ret = macho_read_exact_or(file, commands, header.sizeofcmds,
					  entry->slice.start + sizeof(header),
					  -ENOEXEC);
		if (ret) {
			kfree(commands);
			if (ret == -ENOEXEC) {
				*out = entry;
				return 0;
			}
			macho_cs_slice_free(entry);
			return ret;
		}

		cursor = commands;
		end = cursor + header.sizeofcmds;
		for (u32 i = 0; i < header.ncmds; i++) {
			const struct macho_command *cmd = (const void *)cursor;

			if (!macho_command_valid(cmd, end - cursor)) {
				cmds_ok = false;
				break;
			}
			if (macho_signing_command(cmd->cmd))
				entry->has_signing_metadata = true;
			if (cmd->cmd == LC_CODE_SIGNATURE) {
				if (entry->saw_lc_code_sig || cmd->cmdsize != 16) {
					cmds_ok = false;
					break;
				}
				entry->saw_lc_code_sig = true;
				offset = get_unaligned_le32(cursor + 8);
				bytes = get_unaligned_le32(cursor + 12);
				if (bytes &&
				    (offset < sizeof(header) + header.sizeofcmds ||
				     offset > entry->slice.size ||
				     bytes > entry->slice.size - offset)) {
					cmds_ok = false;
					break;
				}
			} else if (!found_version && cmd->cmd == LC_BUILD_VERSION &&
				   cmd->cmdsize >= 24) {
				found_version = true;
				entry->macho_platform =
					get_unaligned_le32(cursor + 8);
				entry->macho_sdk =
					get_unaligned_le32(cursor + 16);
			} else if (!found_version &&
				   macho_legacy_platform(cmd->cmd) &&
				   cmd->cmdsize >= 16) {
				found_version = true;
				entry->macho_platform =
					macho_legacy_platform(cmd->cmd);
				entry->macho_sdk =
					get_unaligned_le32(cursor + 12);
			}
			cursor += cmd->cmdsize;
		}
		kfree(commands);
		if (cmds_ok && cursor == end)
			entry->lc_walk_ok = true;
	}

	if (!entry->header_cmds_bounds_ok || !entry->lc_walk_ok) {
		*out = entry;
		return 0;
	}
	entry->sig_offset = offset;
	entry->sig_size = bytes;
	if (!entry->saw_lc_code_sig) {
		entry->amfi_inspected = true;
		entry->amfi_err = 0;
		*out = entry;
		return 0;
	}
	if (bytes < 8 || bytes > MACHO_CS_MAX_FILE_SIGNATURE) {
		*out = entry;
		return 0;
	}

	signature = kvmalloc(bytes, GFP_KERNEL_ACCOUNT);
	if (!signature) {
		macho_cs_slice_free(entry);
		return -ENOMEM;
	}
	ret = macho_read_exact_or(file, signature, bytes,
				  entry->slice.start + offset, -ENOEXEC);
	if (ret) {
		kvfree(signature);
		if (ret == -ENOEXEC) {
			*out = entry;
			return 0;
		}
		macho_cs_slice_free(entry);
		return ret;
	}
	entry->has_code_sig = true;

	entry->meta_cdhash_err = macho_cs_metadata(signature, bytes, MACHO_CS_OP_CDHASH,
						   &meta, &meta_len);
	if (!entry->meta_cdhash_err && meta) {
		sha256(meta, meta_len, digest);
		memcpy(entry->meta_cdhash, digest, sizeof(entry->meta_cdhash));
		entry->has_meta_cdhash = true;
	}

	entry->der_err = macho_cs_metadata(signature, bytes, MACHO_CS_OP_DER,
					   &meta, &meta_len);
	if (!entry->der_err && meta) {
		entry->der_blob = kvmalloc(meta_len, GFP_KERNEL_ACCOUNT);
		if (!entry->der_blob) {
			ret = -ENOMEM;
			goto err_free;
		}
		memcpy(entry->der_blob, meta, meta_len);
		entry->der_len = meta_len;
	}

	entry->xml_err = macho_cs_metadata(signature, bytes, MACHO_CS_OP_XML,
					   &meta, &meta_len);
	if (!entry->xml_err && meta) {
		entry->xml_blob = kvmalloc(meta_len, GFP_KERNEL_ACCOUNT);
		if (!entry->xml_blob) {
			ret = -ENOMEM;
			goto err_free;
		}
		memcpy(entry->xml_blob, meta, meta_len);
		entry->xml_len = meta_len;
	}

	if (bytes < 12 || (u64)offset + bytes != entry->slice.size ||
	    get_unaligned_be32(signature) != MACHO_CS_EMBEDDED)
		goto inspect_aux;
	total = get_unaligned_be32(signature + 4);
	count = get_unaligned_be32(signature + 8);
	if (total < 12 || total > bytes || count > (total - 12) / 8 || count > 64)
		goto inspect_aux;
	for (u32 i = 0; i < count; i++) {
		const u8 *index = signature + 12 + i * 8;
		u32 slot = get_unaligned_be32(index);
		u32 pos = get_unaligned_be32(index + 4);
		const u8 *blob;
		u32 len;

		if (pos < 12 + count * 8 || pos > total - 8)
			goto inspect_aux;
		blob = signature + pos;
		len = get_unaligned_be32(blob + 4);
		if (len < 8 || len > total - pos)
			goto inspect_aux;
		if (!slot || (slot >= 0x1000 && slot < 0x1005)) {
			u32 bit = slot ? BIT(slot - 0x1000 + 1) : BIT(0);

			if ((seen_cd & bit) || len < 88 ||
			    get_unaligned_be32(blob) != MACHO_CS_DIRECTORY)
				goto inspect_aux;
			seen_cd |= bit;
			if (!slot)
				has_primary_cd = true;
			if (blob[36] == sizeof(digest) && blob[37] == 2) {
				if (cd)
					goto inspect_aux;
				cd = blob;
				cd_len = len;
			}
		} else if (slot == 5) {
			has_xml_entitlements = true;
		} else if (slot == 7) {
			saw_slot7 = true;
			if (raw_entitlements || get_unaligned_be32(blob) != MACHO_CS_DER)
				entry->bad_der_slot7 = true;
			else {
				raw_entitlements = blob;
				raw_entitlements_len = len;
			}
		} else if (slot >= 8 && slot <= 10) {
			u8 cbit = BIT(slot - 8);

			has_launch_constraint = true;
			if ((sb_constraint_mask & cbit) ||
			    get_unaligned_be32(blob) != 0xfade8181) {
				sb_constraint_malformed = true;
			} else {
				sb_constraint_mask |= cbit;
				single_constraint_slot = slot;
				constraint_blob = blob;
				constraint_len = len;
			}
		} else if (slot == 0x10000) {
			if (has_cms || len <= 8 || get_unaligned_be32(blob) != 0xfade0b01)
				goto inspect_aux;
			has_cms = true;
		}
	}
	if (!has_primary_cd || !cd || !has_cms ||
	    cd[36] != sizeof(digest) || cd[37] != 2 ||
	    cd[39] != 12 || get_unaligned_be32(cd + 32) != offset ||
	    get_unaligned_be32(cd + 44) || get_unaligned_be64(cd + 56) ||
	    (get_unaligned_be32(cd + 12) & 0x2))
		goto inspect_aux;
	hash = get_unaligned_be32(cd + 16);
	slots = get_unaligned_be32(cd + 28);
	special = get_unaligned_be32(cd + 24);
	if (hash < 88 || hash > cd_len ||
	    special > (hash - 88) / sizeof(digest) ||
	    slots != DIV_ROUND_UP((u64)offset, SZ_4K) ||
	    slots > (cd_len - hash) / sizeof(digest))
		goto inspect_aux;
	entry->cd_restricted = !!(get_unaligned_be32(cd + 12) & MACHO_CS_RESTRICT);
	entry->empty_entitlements_slots = !saw_slot7 && !has_xml_entitlements &&
		(special < 7 || !memchr_inv(cd + hash - 7 * sizeof(digest), 0, sizeof(digest))) &&
		(special < 5 || !memchr_inv(cd + hash - 5 * sizeof(digest), 0, sizeof(digest)));

	for (unsigned int i = 8; i <= min(special, 10U); i++)
		if (memchr_inv(cd + hash - i * sizeof(digest), 0, sizeof(digest)))
			cd_constraint_nonzero_mask |= BIT(i - 8);
	entry->has_launch_constraint_any = has_launch_constraint || cd_constraint_nonzero_mask;

	if (!sb_constraint_malformed && !sb_constraint_mask && !cd_constraint_nonzero_mask) {
		entry->valid_constraint_slot = 0;
	} else if (!sb_constraint_malformed && is_power_of_2(sb_constraint_mask) &&
		   special >= single_constraint_slot &&
		   !(cd_constraint_nonzero_mask & ~sb_constraint_mask)) {
		entry->valid_constraint_slot = single_constraint_slot;
	} else {
		entry->valid_constraint_slot = 0xff;
	}

	sha256(cd, cd_len, digest);
	memcpy(entry->cdhash, digest, sizeof(entry->cdhash));
	entry->trustcache_gen = macho_trustcache_generation();
	entry->categories_mask = macho_recovery_categories(entry->cdhash);
	if (!entry->categories_mask) {
		entry->platform_state = MACHO_CS_PLAT_UNTRUSTED;
		goto inspect_aux;
	}

	if (entry->valid_constraint_slot >= 8 && entry->valid_constraint_slot <= 10) {
		sha256(constraint_blob, constraint_len, digest);
		if (!memcmp(cd + hash - entry->valid_constraint_slot * sizeof(digest),
			    digest, sizeof(digest)))
			entry->constraint_hash_ok = true;
	}

	if (!entry->bad_der_slot7 && raw_entitlements && special >= 7) {
		sha256(raw_entitlements, raw_entitlements_len, digest);
		if (!memcmp(cd + hash - 7 * sizeof(digest), digest, sizeof(digest))) {
			entry->verified_der_slot7 = true;
			entry->verified_entitlements =
				macho_recovery_der_entitlements(raw_entitlements + 8,
								raw_entitlements_len - 8);
		}
	}
	if (!entry->has_launch_constraint_any)
		entry->service_receiver = macho_recovery_service_receiver(entry->cdhash);

	ret = macho_cd_extract_id(cd, hash, special, false, &entry->signing_id);
	if (ret)
		goto err_free;
	ret = macho_cd_extract_id(cd, hash, special, true, &entry->team_id);
	if (ret)
		goto err_free;

	/*
	 * On the pinned read-only dm-verity system image, dm-verity already
	 * authenticates every 4 KiB block lazily on page fault against the
	 * pinned Merkle root hash, and entry->cdhash has just been matched in
	 * the authenticated trust cache. Avoid reading and hashing unexecuted
	 * pages of cold binaries and bundles upfront; synthetic/non-pinned
	 * test images still verify all CodeDirectory page slots eagerly here.
	 */
	if (!macho_recovery_verity_file(file)) {
		ret = macho_cs_verify_code_pages(file, entry->slice.start,
						 offset, MACHO_CS_SHA256,
						 SZ_4K, cd + hash,
						 sizeof(digest), -EACCES);
		if (ret == -EACCES) {
			failed_cd = cd;
			entry->platform_state = MACHO_CS_PLAT_BAD_PAGES;
			goto inspect_aux;
		}
		if (ret)
			goto err_free;
	}
	verified_cd = cd;
	entry->platform_state = MACHO_CS_PLAT_VERIFIED;

inspect_aux:
	ret = macho_inspect_module_superblob(file, entry, signature, bytes,
					     &verified_cd, &failed_cd);
	if (ret)
		goto err_free;
	ret = macho_amfi_inspect_superblob(file, entry, signature, bytes,
					   verified_cd, failed_cd);
	if (ret)
		goto err_free;

	kvfree(signature);
	*out = entry;
	return 0;

err_free:
	kvfree(signature);
	macho_cs_slice_free(entry);
	return ret;
}

static struct macho_inode_cs_slice *
macho_cs_lookup_cached_slice(struct file *file, struct macho_inode_cs **out_cs)
{
	struct darwin_inode *di = darwin_inode_rcu(file_inode(file));
	struct macho_inode_cs *cs = di ? rcu_dereference(di->cs) : NULL;
	struct macho_inode_cs_slice *s;

	if (out_cs)
		*out_cs = NULL;
	if (!cs || !macho_inode_cs_matches(cs, file))
		return NULL;
	if (out_cs)
		*out_cs = cs;
	for (s = rcu_dereference(cs->slices); s; s = rcu_dereference(s->next)) {
		if (s->platform_state == MACHO_CS_PLAT_UNTRUSTED) {
			u32 cur_gen = macho_trustcache_generation();

			if (READ_ONCE(s->trustcache_gen) != cur_gen) {
				if (macho_recovery_categories(s->cdhash))
					continue;
				WRITE_ONCE(s->trustcache_gen, cur_gen);
			}
		}
		return s;
	}
	return NULL;
}

int macho_cs_acquire_slice_hint(struct file *file,
				const struct macho_parsed_slice_hint *hint,
				bool caller_holds_write_deny,
				struct macho_inode_cs **out_cs,
				struct macho_inode_cs_slice **out_slice,
				bool *owned)
{
	struct macho_inode_cs *cs = NULL;
	struct macho_inode_cs_slice *s, *new_slice = NULL, *winner = NULL;
	bool cacheable = false, verity = false, had_cs = false;
	bool held_deny = false;
	int ret;

	scoped_guard(rcu) {
		s = macho_cs_lookup_cached_slice(file, &cs);
		if (s && (!hint || (s->slice.start == hint->slice.start &&
				    s->slice.size == hint->slice.size)) &&
		    refcount_inc_not_zero(&cs->refs)) {
			*out_cs = cs;
			*out_slice = s;
			*owned = false;
			return 0;
		}
		if (cs) {
			had_cs = true;
			verity = cs->verity;
		}
	}

	if (had_cs)
		cacheable = verity ? macho_verity_fast_ok(file) :
				     macho_local_cacheable_inode(file);
	else
		cacheable = macho_cs_can_cache_file(file, &verity);

	/*
	 * Pin i_writecount < 0 across inspection + cache installation on
	 * non-verity local filesystems. If an open writable fd exists
	 * (deny_write_access returns -ETXTBSY or inode_is_open_for_write is
	 * true), inspect synchronously uncached so live pwrite() tampering is
	 * never masked by cached state.
	 */
	if (!verity) {
		if (!caller_holds_write_deny) {
			if (deny_write_access(file) == 0)
				held_deny = true;
			else
				cacheable = false;
		} else if (inode_is_open_for_write(file_inode(file))) {
			cacheable = false;
		}
	}

	ret = macho_cs_inspect_slice(file, hint, &new_slice);
	if (ret) {
		if (held_deny)
			allow_write_access(file);
		return ret;
	}
	if (!cacheable) {
		if (held_deny)
			allow_write_access(file);
		*out_cs = NULL;
		*out_slice = new_slice;
		*owned = true;
		return 0;
	}

	cs = macho_inode_cs_get_or_install(file, verity);
	if (!cs) {
		if (held_deny)
			allow_write_access(file);
		*out_cs = NULL;
		*out_slice = new_slice;
		*owned = true;
		return 0;
	}

	spin_lock(&cs->lock);
	for (s = rcu_dereference_protected(cs->slices, lockdep_is_held(&cs->lock));
	     s;
	     s = rcu_dereference_protected(s->next, lockdep_is_held(&cs->lock))) {
		if (s->slice.start == new_slice->slice.start &&
		    s->filetype == new_slice->filetype &&
		    !(s->platform_state == MACHO_CS_PLAT_UNTRUSTED &&
		      READ_ONCE(s->trustcache_gen) != macho_trustcache_generation())) {
			winner = s;
			break;
		}
	}
	if (!winner) {
		RCU_INIT_POINTER(new_slice->next, cs->slices);
		rcu_assign_pointer(cs->slices, new_slice);
		winner = new_slice;
		new_slice = NULL;
	}
	spin_unlock(&cs->lock);
	if (held_deny)
		allow_write_access(file);
	macho_cs_slice_free(new_slice);

	*out_cs = cs;
	*out_slice = winner;
	*owned = false;
	return 0;
}

static int macho_cs_acquire_slice(struct file *file, struct macho_inode_cs **out_cs,
				  struct macho_inode_cs_slice **out_slice, bool *owned)
{
	return macho_cs_acquire_slice_hint(file, NULL, false,
					   out_cs, out_slice, owned);
}

static int macho_cs_eval_verify_ref(struct macho_inode_cs *cs,
				    struct macho_inode_cs_slice *entry,
				    u32 filetype, const u8 expected[20],
				    u32 categories, unsigned int constraint_slot,
				    const char **identity_ref, bool team_id,
				    struct macho_recovery_exec_signature *exec,
				    const struct macho_cs_range *library,
				    struct macho_platform_exec_signature *platform)
{
	bool verify_constraints = !identity_ref && !exec && !platform;
	enum macho_recovery_service_role sr;
	u32 cats;

	if (platform && (entry->slice.start != platform->slice->start ||
			 entry->slice.size != platform->slice->size))
		return -ENOEXEC;
	if (!entry->header_cmds_bounds_ok)
		return -ENOEXEC;
	if (library) {
		if (library->file_start != entry->slice.start)
			return -EINVAL;
		if (entry->filetype != MH_BUNDLE && entry->filetype != MH_DYLIB)
			return -ENOEXEC;
	} else if (entry->filetype != filetype) {
		return -ENOEXEC;
	}
	if (!entry->has_code_sig || entry->sig_size < 12 ||
	    entry->sig_size > MACHO_CS_MAX_FILE_SIGNATURE)
		return -ENOEXEC;
	if (library && (library->offset != entry->sig_offset || library->size != entry->sig_size))
		return -EINVAL;

	if (entry->platform_state == MACHO_CS_PLAT_ENOEXEC)
		return -ENOEXEC;
	if (exec && !platform && entry->bad_der_slot7)
		return -ENOEXEC;
	if (verify_constraints) {
		if (entry->valid_constraint_slot == 0xff ||
		    constraint_slot != entry->valid_constraint_slot)
			return -ENOEXEC;
	} else if (constraint_slot) {
		return -ENOEXEC;
	}

	if (expected && memcmp(expected, entry->cdhash, 20))
		return -EACCES;
	cats = READ_ONCE(entry->categories_mask);
	sr = exec ? READ_ONCE(entry->service_receiver) : MACHO_RECOVERY_SERVICE_NONE;
	if (!(cats & categories) ||
	    (exec && !sr && !entry->has_launch_constraint_any)) {
		u32 cur_gen = macho_trustcache_generation();

		if (entry->platform_state == MACHO_CS_PLAT_VERIFIED &&
		    READ_ONCE(entry->trustcache_gen) != cur_gen) {
			if (cs) {
				spin_lock(&cs->lock);
				cats = macho_recovery_categories(entry->cdhash);
				if (!entry->has_launch_constraint_any) {
					sr = macho_recovery_service_receiver(entry->cdhash);
					WRITE_ONCE(entry->service_receiver, sr);
				}
				WRITE_ONCE(entry->categories_mask, cats);
				WRITE_ONCE(entry->trustcache_gen, cur_gen);
				spin_unlock(&cs->lock);
			} else {
				cats = macho_recovery_categories(entry->cdhash);
				if (exec && !entry->has_launch_constraint_any)
					sr = macho_recovery_service_receiver(entry->cdhash);
			}
		}
	}
	if (!(cats & categories))
		return -EACCES;

	if (verify_constraints && constraint_slot && !entry->constraint_hash_ok)
		return -EACCES;
	if (exec && !platform && !entry->verified_entitlements && !sr)
		return -EACCES;
	if (entry->platform_state != MACHO_CS_PLAT_VERIFIED)
		return -EACCES;

	if (platform) {
		platform->valid = !!entry->signing_id;
		platform->restricted = entry->cd_restricted;
		platform->bad_der = entry->bad_der_slot7;
		if (platform->valid && exec && !entry->bad_der_slot7) {
			if (entry->verified_der_slot7 && entry->der_blob && entry->der_len >= 8)
				platform->sandbox_entitlements =
					macho_sandbox_entitlements_copy(entry->der_blob + 8,
									entry->der_len - 8,
									false);
			else if (entry->empty_entitlements_slots)
				platform->sandbox_entitlements = NULL;
		}
	}
	if (identity_ref) {
		const char *src = team_id ? entry->team_id : entry->signing_id;

		if (!src)
			return -ENOENT;
		*identity_ref = src;
	}
	if (exec && !entry->bad_der_slot7) {
		exec->entitlements = entry->verified_entitlements;
		exec->service_receiver = sr;
	}
	return 0;
}

static int macho_recovery_verify_signature_hint(
	struct file *file, const struct macho_parsed_slice_hint *hint,
	bool caller_holds_write_deny, u32 filetype, const u8 expected[20],
	u32 categories, unsigned int constraint_slot,
	char **identity, bool team_id,
	struct macho_recovery_exec_signature *exec,
	const struct macho_cs_range *library,
	struct macho_platform_exec_signature *platform)
{
	struct macho_inode_cs_slice *entry = NULL;
	struct macho_inode_cs *cs = NULL;
	const char *id_ref = NULL;
	bool owned = false;
	int ret;

	ret = macho_cs_acquire_slice_hint(file, hint, caller_holds_write_deny,
					  &cs, &entry, &owned);
	if (ret)
		return ret;
	ret = macho_cs_eval_verify_ref(cs, entry, filetype, expected, categories,
				       constraint_slot, identity ? &id_ref : NULL,
				       team_id, exec, library, platform);
	if (!ret && identity) {
		*identity = kstrdup(id_ref, GFP_KERNEL_ACCOUNT);
		if (!*identity)
			ret = -ENOMEM;
	}
	macho_cs_release_slice(cs, entry, owned);
	return ret;
}

static int macho_recovery_verify_signature(struct file *file, u32 filetype,
					   const u8 expected[20],
					   u32 categories, unsigned int constraint_slot,
					   char **identity, bool team_id,
					   struct macho_recovery_exec_signature *exec,
					   const struct macho_cs_range *library,
					   struct macho_platform_exec_signature *platform)
{
	return macho_recovery_verify_signature_hint(file, NULL, false, filetype,
						    expected, categories,
						    constraint_slot, identity,
						    team_id, exec, library,
						    platform);
}

int macho_recovery_verify_code(struct file *file, const u8 expected[20], u32 categories,
			       unsigned int constraint_slot)
{
	return macho_recovery_verify_signature(file, MH_EXECUTE, expected, categories, constraint_slot,
					       NULL, false, NULL, NULL, NULL);
}

bool macho_recovery_livefs_registration(struct file *file)
{
	const u32 required = BIT(MACHO_RECOVERY_LIVEFS_CONNECTION) |
		BIT(MACHO_RECOVERY_LIVEFS_SET_MACH_PORT);
	struct macho_recovery_exec_signature signature;

	return macho_recovery_verity_file(file) &&
		!macho_recovery_verify_signature(file, MH_EXECUTE, NULL, U32_MAX, 0,
						 NULL, false, &signature, NULL, NULL) &&
		(signature.entitlements & required) == required;
}

int macho_verify_recovery_library_signature(struct file *file, loff_t file_start,
					    u64 offset, u64 size, u64 *covered)
{
	const struct macho_cs_range requested = {
		.file_start = file_start,
		.offset = offset,
		.size = size,
	};
	int ret;

	if (!(file->f_mode & FMODE_READ))
		return -EBADF;
	if (!macho_signed_library_file(file))
		return -EACCES;
	ret = security_file_permission(file, MAY_READ);
	if (ret)
		return ret;
	/* Standalone Recovery libraries use both trust-cache categories 0 and 2. */
	ret = macho_recovery_verify_signature(file, 0, NULL,
					      darwin_mm_ro(current->mm)->secure_exec ?
					      U32_MAX : BIT(0) | BIT(2), 0,
					      NULL, false, NULL, &requested, NULL);
	/* XNU reports the page-rounded end relative to the start of the slice. */
	if (!ret)
		*covered = round_up(requested.offset, SZ_4K);
	return ret;
}

/* Local module metadata has no effect on platform, team or entitlement trust. */
static int macho_module_code_directory(const u8 *blob, u32 size, const u8 **directory)
{
	static const u8 hash_ranks[] = {
		[MACHO_CS_SHA1] = 1,
		[MACHO_CS_SHA256_TRUNC] = 2,
		[MACHO_CS_SHA256] = 3,
		[MACHO_CS_SHA384] = 4,
	};
	u32 length, count, seen = 0;
	unsigned int rank = 0;

	if (size < 8)
		return -ENOEXEC;
	length = get_unaligned_be32(blob + 4);
	if (length < 8 || length > size)
		return -ENOEXEC;
	if (get_unaligned_be32(blob) == MACHO_CS_DIRECTORY) {
		*directory = blob;
		return 0;
	}
	if (get_unaligned_be32(blob) != MACHO_CS_EMBEDDED || length < 12)
		return -ENOEXEC;
	count = get_unaligned_be32(blob + 8);
	if (count > (length - 12) / 8)
		return -ENOEXEC;
	for (u32 i = 0; i < count; i++) {
		const u8 *index = blob + 12 + i * 8;
		u32 slot = get_unaligned_be32(index);
		u32 pos = get_unaligned_be32(index + 4);
		u32 bytes, bit, candidate;
		const u8 *cd;

		if (pos < 12 + count * 8 || pos > length - 8)
			return -ENOEXEC;
		cd = blob + pos;
		bytes = get_unaligned_be32(cd + 4);
		if (bytes < 8 || bytes > length - pos)
			return -ENOEXEC;
		if (slot && (slot < 0x1000 || slot >= 0x1005))
			continue;
		bit = BIT(slot ? slot - 0x1000 + 1 : 0);
		if ((seen & bit) || bytes < 44 || get_unaligned_be32(cd) != MACHO_CS_DIRECTORY)
			return -ENOEXEC;
		seen |= bit;
		candidate = cd[37] < ARRAY_SIZE(hash_ranks) ? hash_ranks[cd[37]] : 0;
		if (candidate > rank) {
			*directory = cd;
			rank = candidate;
		}
	}
	if (!(seen & BIT(0)))
		return -ENOEXEC;
	return rank ? 0 : -EOPNOTSUPP;
}

static int macho_verify_module_pages(struct file *file, const struct macho_cs_blob *sig,
				     u64 *covered)
{
	const u8 *cd = NULL;
	u32 hash_off = 0, code = 0, page_size = 0, digest_size = 0;
	u8 hash_type = 0;
	int err;

	err = macho_validate_module_cd_header(sig->data, sig->length,
					      sig->slice.size, sig->offset,
					      &cd, &hash_off, &code, &page_size,
					      &digest_size, &hash_type);
	if (err)
		return err;
	err = macho_cs_verify_code_pages(file, sig->slice.start, code,
					 hash_type, page_size, cd + hash_off,
					 digest_size, -EACCES);
	if (err)
		return err;
	*covered = page_size ? round_up((u64)code, page_size) : (u64)code;
	return 0;
}

static int macho_eval_cached_module_slice(const struct macho_inode_cs_slice *s,
					  const struct macho_cs_range *requested,
					  u64 *covered)
{
	if (!s->header_cmds_bounds_ok)
		return -ENOEXEC;
	if (requested->file_start != s->slice.start)
		return -EINVAL;
	if (s->filetype != MH_BUNDLE && s->filetype != MH_DYLIB)
		return -ENOEXEC;
	if (!s->lc_walk_ok || !s->has_code_sig || s->sig_size < 12 ||
	    s->sig_size > MACHO_CS_MAX_FILE_SIGNATURE)
		return -ENOEXEC;
	if (requested->offset != s->sig_offset || requested->size != s->sig_size)
		return -EINVAL;
	if (!s->module_inspected)
		return -ENOEXEC;
	if (s->module_err)
		return s->module_err;
	*covered = s->module_covered;
	return 0;
}

int macho_file_signature_metadata(struct file *file, loff_t file_start, u64 blob_offset,
				   u64 size, bool detached, u64 *covered)
{
	struct macho_cs_range requested = {
		.file_start = file_start, .offset = blob_offset, .size = size,
	};
	struct inode *inode = file_inode(file);
	int err;

	if (!(file->f_mode & FMODE_READ) || !S_ISREG(inode->i_mode))
		return -EBADF;
	err = security_file_permission(file, MAY_READ);
	if (err)
		return err;
	if (!detached && !file_start) {
		const struct darwin_inode *di = darwin_inode(inode);

		if (darwin_inode_verified_cache_size(inode))
			return macho_verify_cache_signature(file, blob_offset, size, covered);
		if (!di || !rcu_access_pointer(di->cs) ||
		    inode_is_open_for_write(inode)) {
			char magic[16];
			loff_t pos = 0;
			ssize_t n = kernel_read(file, magic, sizeof(magic), &pos);

			if (n != sizeof(magic))
				return n < 0 ? n : -ENOEXEC;
			if (macho_cache_magic_valid(magic))
				return macho_verify_cache_signature(file, blob_offset, size,
								    covered);
		}
	}
	if (macho_platform_verity_exec_file(file) ||
	    darwin_mm_ro(current->mm)->secure_exec) {
		if (detached)
			return -EOPNOTSUPP;
		return macho_verify_recovery_library_signature(file, file_start, blob_offset,
							      size, covered);
	}
	if (path_noexec(&file->f_path))
		return -EACCES;
	if (size > MACHO_CS_MAX_FILE_SIGNATURE)
		return -E2BIG;
	if (detached) {
		struct macho_inode_cs_slice *new_slice = NULL;
		struct macho_cs_blob sig = {};
		struct macho_header header;
		bool held_deny = false;

		err = macho_read_slice(file, &sig.slice, &header);
		if (err)
			return err;
		if (file_start != sig.slice.start)
			return -EINVAL;
		if (header.filetype != MH_BUNDLE &&
		    header.filetype != MH_DYLIB &&
		    header.filetype != MH_EXECUTE)
			return -ENOEXEC;
		sig.data = vmemdup_user(u64_to_user_ptr(blob_offset), size);
		if (IS_ERR(sig.data))
			return PTR_ERR(sig.data);
		sig.length = size;
		err = macho_verify_module_pages(file, &sig, covered);
		if (err) {
			kvfree(sig.data);
			return err;
		}

		if (deny_write_access(file) == 0)
			held_deny = true;
		err = macho_cs_inspect_slice(file, NULL, &new_slice);
		if (!err) {
			macho_cs_reset_slice_amfi(new_slice);
			new_slice->has_detached_sig = true;
			new_slice->detached_sig = sig.data;
			new_slice->detached_sig_size = (u32)size;
			sig.data = NULL;
			if (header.filetype == MH_BUNDLE ||
			    header.filetype == MH_DYLIB) {
				new_slice->module_inspected = true;
				new_slice->module_err = 0;
				new_slice->module_covered = *covered;
			}
			err = macho_amfi_inspect_superblob(
				file, new_slice, new_slice->detached_sig,
				new_slice->detached_sig_size, NULL, NULL);
			if (!err &&
			    (!new_slice->amfi_is_signed || new_slice->amfi_err))
				err = new_slice->amfi_err == -ELIBBAD ?
				      -ENOEXEC :
				      (new_slice->amfi_err ?: -ENOEXEC);
		}
		if (!err && held_deny && macho_local_cacheable_inode(file)) {
			struct darwin_inode *di = darwin_inode_ensure(inode);
			struct macho_inode_cs *new_cs =
				di ? macho_inode_cs_alloc(file, false) : NULL;

			if (new_cs) {
				struct macho_inode_cs *old_cs;

				RCU_INIT_POINTER(new_slice->next, NULL);
				RCU_INIT_POINTER(new_cs->slices, new_slice);
				new_slice = NULL;
				spin_lock(&inode->i_lock);
				old_cs = rcu_dereference_protected(
					di->cs,
					lockdep_is_held(&inode->i_lock));
				rcu_assign_pointer(di->cs, new_cs);
				spin_unlock(&inode->i_lock);
				macho_inode_cs_put(old_cs);
			}
		}
		if (held_deny)
			allow_write_access(file);
		macho_cs_slice_free(new_slice);
		kvfree(sig.data);
		return err;
	}

	{
		struct macho_inode_cs_slice *s = NULL;
		struct macho_inode_cs *cs = NULL;
		bool owned = false;

		err = macho_cs_acquire_slice_hint(file, NULL, false,
						  &cs, &s, &owned);
		if (err)
			return err;
		err = macho_eval_cached_module_slice(s, &requested, covered);
		macho_cs_release_slice(cs, s, owned);
		return err;
	}
}

static int macho_cs_copy_framed_string(const char *identity, void __user *out,
				       size_t out_size)
{
	__be32 header[2] = {};
	size_t length;

	if (!identity || !identity[0])
		return -ENOENT;
	length = strlen(identity) + 1;
	header[1] = cpu_to_be32(sizeof(header) + length);
	if (copy_to_user(out, header, sizeof(header)))
		return -EFAULT;
	if (out_size < sizeof(header) + length)
		return -ERANGE;
	return copy_to_user((char __user *)out + sizeof(header), identity,
			    length) ? -EFAULT : 0;
}

static int macho_cs_copy_framed_blob(const u8 *blob, u32 blob_len,
				     void __user *out, size_t out_size)
{
	if (out_size < 8)
		return -ERANGE;
	if (out_size < blob_len) {
		__be32 header[2] = { 0, cpu_to_be32(blob_len) };

		return copy_to_user(out, header, sizeof(header)) ?
		       -EFAULT : -ERANGE;
	}
	return copy_to_user(out, blob, blob_len) ? -EFAULT : 0;
}

static int macho_cs_identity(struct file *file, void __user *out, size_t out_size,
			     bool team_id, bool signing_metadata,
			     const struct darwin_amfi_cs_view *view)
{
	struct macho_inode_cs_slice *entry = NULL;
	struct macho_inode_cs *cs = NULL;
	const char *identity = NULL;
	bool owned = false;
	int ret;

	if (out_size < 8)
		return -ERANGE;
	if (macho_platform_verity_exec_file(file)) {
		if (!signing_metadata ||
		    (view->is_signed &&
		     !(view->csflags & (MACHO_AMFI_CS_VALID |
					MACHO_AMFI_CS_DEBUGGED))))
			return -EINVAL;
		ret = macho_cs_acquire_slice(file, &cs, &entry, &owned);
		if (!ret)
			ret = macho_cs_eval_verify_ref(cs, entry, MH_EXECUTE,
						       NULL, U32_MAX, 0,
						       &identity, team_id,
						       NULL, NULL, NULL);
		if (ret == -ENOEXEC || ret == -EACCES)
			ret = -EINVAL;
		else if (!ret)
			ret = macho_cs_copy_framed_string(identity, out,
							  out_size);
		macho_cs_release_slice(cs, entry, owned);
		return ret;
	}

	if (!view->is_signed ||
	    !(view->csflags & (MACHO_AMFI_CS_VALID | MACHO_AMFI_CS_DEBUGGED)))
		return -EINVAL;
	if (macho_file_has_setid(file))
		return -EACCES;
	identity = team_id ? (view->has_team_id ? view->team_id : NULL) :
			     (view->has_signing_id ? view->signing_id : NULL);
	return macho_cs_copy_framed_string(identity, out, out_size);
}

static bool macho_cs_untrusted(int error)
{
	return error == -ENOEXEC || error == -EACCES || error == -ENOENT;
}

/* XNU's Sandbox exec label hook also sets CS_RESTRICT from vnode va_flags. */
static int macho_exec_vnode_restricted(struct file *file)
{
	struct inode *inode = file_inode(file);
	__le32 flags;
	ssize_t size;

	if (!macho_recovery_metadata_volume(inode->i_sb))
		return -EOPNOTSUPP;

	size = __vfs_getxattr(file->f_path.dentry, inode,
			      XATTR_TRUSTED_PREFIX MACHO_BSD_FLAGS_XATTR_NAME,
			      &flags, sizeof(flags));
	if (size == -ENODATA)
		return 0;
	if (size != sizeof(flags))
		return size < 0 ? size : -EIO;
	return !!(le32_to_cpu(flags) & MACHO_SF_RESTRICTED);
}

static int macho_cs_status(struct file *file, int restricted,
			   const struct darwin_amfi_cs_view *view,
			   u32 __user *out, size_t out_size)
{
	u32 status = restricted > 0 ? MACHO_CS_RESTRICT : 0;

	if (!out)
		return 0;
	if (out_size < sizeof(u32))
		return -ERANGE;
	if (macho_platform_verity_exec_file(file)) {
		struct macho_inode_cs_slice *entry = NULL;
		struct macho_inode_cs *cs = NULL;
		const char *identity = NULL;
		bool owned = false;
		int ret;

		/* Use the metadata verifier, without imposing launch constraints. */
		ret = macho_cs_acquire_slice(file, &cs, &entry, &owned);
		if (!ret)
			ret = macho_cs_eval_verify_ref(cs, entry, MH_EXECUTE, NULL, U32_MAX, 0,
						       &identity, false, NULL, NULL, NULL);
		macho_cs_release_slice(cs, entry, owned);
		if (!ret)
			status |= MACHO_CS_VALID | MACHO_CS_PLATFORM_BINARY |
				  MACHO_CS_SIGNED | view->csflags;
		else if (!macho_cs_untrusted(ret))
			return ret;
		status = (status | view->dyn_set) & ~view->dyn_clear;
	} else if (view->is_signed) {
		status = status | view->csflags;
		if (!view->is_platform_binary)
			status &= ~MACHO_CS_PLATFORM_BINARY;
	} else {
		status = (status | view->dyn_set) & ~view->dyn_clear;
	}
	return put_user(status, out);
}

static int macho_cs_metadata(const u8 *signature, u32 available, u32 op,
			     const u8 **metadata, u32 *metadata_len)
{
	const u8 *directory = NULL, *entitlements = NULL;
	u32 len, count, directory_len = 0, entitlements_len = 0, hash_offset;
	u32 slot = op == MACHO_CS_OP_XML ? 5 : 7;
	u8 digest[SHA256_DIGEST_SIZE];
	u32 seen_cd = 0;
	bool has_primary_cd = false;

	*metadata = NULL;
	*metadata_len = 0;
	if (available < 12)
		return -ENOEXEC;
	len = get_unaligned_be32(signature + 4);
	count = get_unaligned_be32(signature + 8);
	if (get_unaligned_be32(signature) != MACHO_CS_EMBEDDED ||
	    len < 12 || len > available || count > (len - 12) / 8 || count > 64)
		return -ENOEXEC;
	for (u32 i = 0; i < count; i++) {
		const u8 *index = signature + 12 + i * 8;
		u32 kind = get_unaligned_be32(index);
		u32 offset = get_unaligned_be32(index + 4);
		const u8 *blob;
		u32 blob_len;

		if (offset < 12 + count * 8 || offset > len - 8)
			return -ENOEXEC;
		blob = signature + offset;
		blob_len = get_unaligned_be32(blob + 4);
		if (blob_len < 8 || blob_len > len - offset)
			return -ENOEXEC;
		if (kind == 0 || (kind >= 0x1000 && kind < 0x1005)) {
			u32 bit = kind ? BIT(kind - 0x1000 + 1) : BIT(0);

			if ((seen_cd & bit) || blob_len < 44 ||
			    get_unaligned_be32(blob) != MACHO_CS_DIRECTORY)
				return -ENOEXEC;
			seen_cd |= bit;
			if (!kind)
				has_primary_cd = true;
			if (blob[36] == SHA256_DIGEST_SIZE && blob[37] == 2) {
				if (directory)
					return -ENOEXEC;
				directory = blob;
				directory_len = blob_len;
			}
		} else if (kind == slot && op != MACHO_CS_OP_CDHASH) {
			if (entitlements || get_unaligned_be32(blob) !=
			    (op == MACHO_CS_OP_XML ? MACHO_CS_XML : MACHO_CS_DER))
				return -ENOEXEC;
			entitlements = blob;
			entitlements_len = blob_len;
		}
	}
	if (!has_primary_cd)
		return -ENOEXEC;
	/* Select the unique SHA-256 CodeDirectory from primary or alternate slots. */
	if (!directory)
		return -EOPNOTSUPP;
	if (op == MACHO_CS_OP_CDHASH) {
		*metadata = directory;
		*metadata_len = directory_len;
		return 0;
	}
	/* Darwin leaves the output untouched for a signed image with no blob. */
	if (!entitlements)
		return 0;
	hash_offset = get_unaligned_be32(directory + 16);
	if (get_unaligned_be32(directory + 24) < slot ||
	    hash_offset > directory_len || hash_offset < 44 + slot * SHA256_DIGEST_SIZE)
		return -ENOEXEC;
	sha256(entitlements, entitlements_len, digest);
	if (memcmp(digest, directory + hash_offset - slot * SHA256_DIGEST_SIZE,
		   sizeof(digest)))
		return -EACCES;
	*metadata = entitlements;
	*metadata_len = entitlements_len;
	return 0;
}

static int macho_cs_copy_slice(struct file *file,
			       const struct macho_inode_cs_slice *entry,
			       loff_t expected_start, u32 op,
			       void __user *out, size_t out_size)
{
	const u8 *metadata;
	u32 metadata_len;
	int ret;

	if (!entry->header_cmds_bounds_ok || !entry->lc_walk_ok ||
	    entry->filetype != MH_EXECUTE || !entry->has_code_sig ||
	    entry->sig_size < 12 ||
	    entry->sig_size > MACHO_CS_MAX_FILE_SIGNATURE ||
	    entry->slice.start != expected_start)
		return -ENOEXEC;
	if (op == MACHO_CS_OP_CDHASH) {
		if (entry->meta_cdhash_err || !entry->has_meta_cdhash)
			return entry->meta_cdhash_err;
		return copy_to_user(out, entry->meta_cdhash, 20) ? -EFAULT : 0;
	}
	if (op == MACHO_CS_OP_BLOB) {
		u8 *raw __free(kvfree) = NULL;

		/* Intel csops reports the entire loaded LC_CODE_SIGNATURE range. */
		if (out_size < 8)
			return -ERANGE;
		if (out_size < entry->sig_size) {
			__be32 header[2] = { 0, cpu_to_be32(entry->sig_size) };

			return copy_to_user(out, header, sizeof(header)) ? -EFAULT : -ERANGE;
		}
		raw = kvmalloc(entry->sig_size, GFP_KERNEL_ACCOUNT);
		if (!raw)
			return -ENOMEM;
		ret = macho_read_exact_or(file, raw, entry->sig_size,
					  entry->slice.start + entry->sig_offset,
					  -ENOEXEC);
		if (ret)
			return ret;
		return copy_to_user(out, raw, entry->sig_size) ? -EFAULT : 0;
	}
	ret = op == MACHO_CS_OP_XML ? entry->xml_err : entry->der_err;
	metadata = op == MACHO_CS_OP_XML ? entry->xml_blob : entry->der_blob;
	metadata_len = op == MACHO_CS_OP_XML ? entry->xml_len : entry->der_len;
	if (ret || !metadata)
		return ret;
	if (out_size < 8)
		return -ERANGE;
	if (out_size < metadata_len) {
		__be32 header[2] = { 0, cpu_to_be32(metadata_len) };

		return copy_to_user(out, header, sizeof(header)) ? -EFAULT : -ERANGE;
	}
	return copy_to_user(out, metadata, metadata_len) ? -EFAULT : 0;
}

static int macho_cs_exec_gate_slice(struct file *file, bool setid, bool plat_verity,
				    struct macho_inode_cs *cs,
				    struct macho_inode_cs_slice *entry)
{
	if (setid) {
		if (!plat_verity)
			return -EACCES;
		return macho_cs_eval_verify_ref(cs, entry, MH_EXECUTE, NULL, U32_MAX, 0,
						NULL, false, NULL, NULL, NULL);
	}
	return 0;
}

static struct mm_struct *macho_cs_pin_mm(pid_t pid)
{
	struct task_struct *target, *thread;
	struct mm_struct *mm;
	struct pid *tgid;
	int ret;

	tgid = find_get_pid(pid);
	target = get_pid_task(tgid, PIDTYPE_TGID);
	put_pid(tgid);
	if (!target)
		return ERR_PTR(-ESRCH);
	/*
	 * Signing metadata remains queryable after the initial pthread exits.
	 * Stabilize exec and pin the image of a remaining thread.
	 */
	ret = darwin_wait_exec_ready(target);
	if (ret) {
		put_task_struct(target);
		return ERR_PTR(ret);
	}
	ret = down_read_killable(&target->signal->exec_update_lock);
	if (ret) {
		put_task_struct(target);
		return ERR_PTR(ret);
	}
	thread = find_lock_task_mm(target);
	mm = thread && !(thread->flags & PF_KTHREAD) ? thread->mm : NULL;
	if (mm)
		mmget(mm);
	if (thread)
		task_unlock(thread);
	up_read(&target->signal->exec_update_lock);
	put_task_struct(target);
	return mm ?: ERR_PTR(-ESRCH);
}

int macho_cs_entitlements(const u32 audit_token[8], u8 **data, u32 *length)
{
	struct macho_inode_cs_slice *entry = NULL;
	struct macho_inode_cs *cs = NULL;
	struct macho_amfi_cs *amfi_cs = NULL;
	struct darwin_amfi_cs_view view;
	struct mm_struct *mm;
	struct file *file;
	bool owned = false, setid, plat_verity = false;
	pid_t pid = audit_token[5];
	int ret;

	*data = NULL;
	*length = 0;
	if (pid <= 0 || !audit_token[7])
		return -ESRCH;
	mm = macho_cs_pin_mm(pid);
	if (IS_ERR(mm))
		return PTR_ERR(mm);

	ret = -ESRCH;
	if (audit_token[7] != macho_mm_pidversion(mm))
		goto out_mm;
	ret = -EACCES;
	if (!darwin_mm_is_macho(mm))
		goto out_mm;
	file = get_mm_exe_file(mm);
	if (!file) {
		ret = -ESRCH;
		goto out_mm;
	}

	amfi_cs = macho_amfi_mm_cs_get(mm);
	macho_amfi_cs_read_view(amfi_cs, &view);

	if (!darwin_mm_ro(mm)->signing_metadata && !view.is_signed) {
		ret = 0;
		goto out_file;
	}
	setid = macho_file_has_setid(file);
	if (setid) {
		plat_verity = macho_platform_verity_exec_file(file);
		if (!plat_verity) {
			ret = -EACCES;
			goto out_file;
		}
	}

	if (macho_lv_verity_file(file)) {
		if (view.is_signed &&
		    !(view.csflags & (MACHO_AMFI_CS_VALID |
				      MACHO_AMFI_CS_DEBUGGED))) {
			ret = 0;
			goto out_file;
		}
		ret = macho_cs_acquire_slice(file, &cs, &entry, &owned);
		if (ret)
			goto out_file;
		ret = macho_cs_exec_gate_slice(file, setid, plat_verity, cs, entry);
		if (ret)
			goto out_slice;
		ret = -ENOEXEC;
		if (!entry->header_cmds_bounds_ok || !entry->lc_walk_ok ||
		    entry->filetype != MH_EXECUTE || !entry->has_code_sig ||
		    entry->sig_size < 12 ||
		    entry->sig_size > MACHO_CS_MAX_FILE_SIGNATURE ||
		    entry->slice.start != darwin_mm_ro(mm)->file_start)
			goto out_slice;
		ret = entry->der_err;
		if (ret)
			goto out_slice;
		if (entry->der_blob) {
			*data = kvmalloc(entry->der_len, GFP_KERNEL_ACCOUNT);
			if (!*data) {
				ret = -ENOMEM;
				goto out_slice;
			}
			memcpy(*data, entry->der_blob, entry->der_len);
			*length = entry->der_len;
			ret = 0;
			goto out_slice;
		}
		if (view.is_signed &&
		    (view.csflags & (MACHO_AMFI_CS_VALID |
				     MACHO_AMFI_CS_DEBUGGED)))
			ret = macho_amfi_cs_copy_entitlements_blob(
				amfi_cs, true, data, length);
		goto out_slice;
	}

	if (!view.is_signed ||
	    !(view.csflags & (MACHO_AMFI_CS_VALID | MACHO_AMFI_CS_DEBUGGED))) {
		ret = 0;
		goto out_file;
	}
	ret = macho_amfi_cs_copy_entitlements_blob(amfi_cs, true, data, length);
	goto out_file;

out_slice:
	macho_cs_release_slice(cs, entry, owned);
out_file:
	macho_amfi_cs_free(amfi_cs);
	fput(file);
out_mm:
	mmput(mm);
	return ret;
}

static bool macho_csops_is_mutating(u32 op)
{
	switch (op) {
	case MACHO_CS_OP_MARKINVALID:
	case MACHO_CS_OP_MARKHARD:
	case MACHO_CS_OP_MARKKILL:
	case MACHO_CS_OP_MARKRESTRICT:
	case MACHO_CS_OP_SET_STATUS:
	case MACHO_CS_OP_CLEARINSTALLER:
	case MACHO_CS_OP_CLEAR_LV:
		return true;
	default:
		return false;
	}
}

#define MACHO_CS_OP_CLEARPLATFORM	13
#define MACHO_CS_OP_CDHASH_WITH_INFO	18

struct macho_csops_cdhash {
	u8 hash[20];
	u8 type;
};

static_assert(sizeof(struct macho_csops_cdhash) == 21);

static bool macho_csops_is_supported(u32 op)
{
	if (macho_csops_is_mutating(op))
		return true;
	switch (op) {
	case MACHO_CS_OP_STATUS:
	case MACHO_CS_OP_CDHASH:
	case MACHO_CS_OP_CDHASH_WITH_INFO:
	case MACHO_CS_OP_PIDOFFSET:
	case MACHO_CS_OP_XML:
	case MACHO_CS_OP_BLOB:
	case MACHO_CS_OP_IDENTITY:
	case MACHO_CS_OP_TEAMID:
	case MACHO_CS_OP_DER:
	case MACHO_CS_OP_VALIDATION_CATEGORY:
		return true;
	default:
		return false;
	}
}

long macho_csops(pid_t pid, u32 op, void __user *out, size_t out_size,
		 const u32 __user *audit_token)
{
	pid_t self_pid = task_tgid_vnr(current);
	bool is_mutate = macho_csops_is_mutating(op);
	struct macho_amfi_cs *amfi_cs = NULL;
	struct darwin_amfi_cs_view view;
	const struct darwin_mm *dmm;
	struct mm_struct *mm;
	struct file *file;
	bool need_mmput = false;
	u32 token[8];
	long ret;

	if (op == MACHO_CS_OP_CLEARPLATFORM)
		return -ENOTSUPP;
	if (!macho_csops_is_supported(op))
		return -EINVAL;
	if (!pid)
		pid = self_pid;
	if (op == MACHO_CS_OP_CLEAR_LV) {
		if (pid != self_pid)
			return -EPERM;
	} else if (is_mutate && pid != self_pid &&
		   !uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
		   !capable(CAP_SYS_ADMIN)) {
		return -EPERM;
	}
	if (pid == self_pid && !audit_token) {
		mm = current->mm;
		if (!mm)
			return -ESRCH;
	} else {
		mm = macho_cs_pin_mm(pid);
		if (IS_ERR(mm))
			return PTR_ERR(mm);
		need_mmput = true;
	}
	if (audit_token) {
		if (copy_from_user(token, audit_token, sizeof(token))) {
			ret = -EFAULT;
			goto out_mm;
		}
		if (token[5] != pid || !token[7] ||
		    token[7] != macho_mm_pidversion(mm)) {
			ret = -ESRCH;
			goto out_mm;
		}
	}
	if (is_mutate)
		ret = macho_sandbox_check_csops_clear_installer(pid == self_pid);
	else
		ret = macho_sandbox_check_csops_read(op);
	if (ret)
		goto out_mm;
	if (op == MACHO_CS_OP_CDHASH && out_size != 20) {
		ret = -EINVAL;
		goto out_mm;
	}
	ret = -EACCES;
	/* macho_verity_lv applies to unsigned libraries. Signed executable
	 * metadata has its own file trust and CodeDirectory checks below.
	 */
	if (!darwin_mm_is_macho(mm))
		goto out_mm;
	dmm = darwin_mm_ro(mm);
	file = get_mm_exe_file(mm);
	if (!file) {
		ret = -ESRCH;
		goto out_mm;
	}

	if (is_mutate) {
		bool kill_target = false;
		u32 set_flags = 0;

		if (op == MACHO_CS_OP_SET_STATUS) {
			if (out_size < sizeof(u32)) {
				ret = -ERANGE;
				goto out_file;
			}
			if (!out || copy_from_user(&set_flags, out, sizeof(u32))) {
				ret = -EFAULT;
				goto out_file;
			}
		}
		ret = macho_amfi_mm_mutate_csflags(mm, op, set_flags,
						   &kill_target);
		if (!ret && op == MACHO_CS_OP_MARKRESTRICT)
			WRITE_ONCE(darwin_mm(mm)->cs_restricted, 1);
		if (!ret && kill_target) {
			struct pid *kpid = find_get_pid(pid);

			if (kpid) {
				kill_pid(kpid, SIGKILL, 1);
				put_pid(kpid);
			}
		}
		goto out_file;
	}

	amfi_cs = macho_amfi_mm_cs_get(mm);
	macho_amfi_cs_read_view(amfi_cs, &view);

	if (op == MACHO_CS_OP_PIDOFFSET) {
		if (out_size < sizeof(u64))
			ret = -ERANGE;
		else
			ret = put_user(dmm->file_start, (u64 __user *)out);
	} else if (op == MACHO_CS_OP_STATUS) {
		ret = macho_cs_status(file, dmm->cs_restricted, &view,
				      (u32 __user *)out, out_size);
	} else if (op == MACHO_CS_OP_IDENTITY || op == MACHO_CS_OP_TEAMID) {
		ret = macho_cs_identity(file, out, out_size,
					op == MACHO_CS_OP_TEAMID,
					dmm->signing_metadata, &view);
	} else if (op == MACHO_CS_OP_CDHASH_WITH_INFO) {
		struct macho_csops_cdhash info = {};

		if (out_size != sizeof(info)) {
			ret = -EINVAL;
		} else if (!view.has_cdhash) {
			ret = -ELIBBAD;
		} else {
			memcpy(info.hash, view.cdhash, sizeof(info.hash));
			info.type = 2; /* CS_HASHTYPE_SHA256 */
			ret = copy_to_user(out, &info, sizeof(info)) ? -EFAULT : 0;
		}
	} else if (op == MACHO_CS_OP_VALIDATION_CATEGORY) {
		if (out_size < sizeof(u32))
			ret = -ERANGE;
		else
			ret = put_user(view.validation_category,
				       (u32 __user *)out);
	} else if (!dmm->signing_metadata && !view.is_signed) {
		ret = op == MACHO_CS_OP_CDHASH ? -ELIBBAD : -EINVAL;
	} else {
		bool setid = macho_file_has_setid(file);
		bool plat_verity = macho_platform_verity_exec_file(file);
		bool lv_verity = plat_verity || macho_lv_verity_file(file);
		bool dyn_valid = view.is_signed &&
				 (view.csflags & (MACHO_AMFI_CS_VALID |
						  MACHO_AMFI_CS_DEBUGGED));

		if (op == MACHO_CS_OP_BLOB && dmm->platform_binary != 1 &&
		    !dyn_valid) {
			ret = -EINVAL;
		} else if (!lv_verity && !dyn_valid) {
			ret = op == MACHO_CS_OP_CDHASH ? -ELIBBAD : -EINVAL;
		} else if (lv_verity && view.is_signed && !dyn_valid) {
			ret = op == MACHO_CS_OP_CDHASH ? -ELIBBAD : -EINVAL;
		} else if (setid && !plat_verity) {
			ret = -EACCES;
		} else if (lv_verity &&
			   (op != MACHO_CS_OP_BLOB || dmm->platform_binary == 1)) {
			struct macho_inode_cs_slice *entry = NULL;
			struct macho_inode_cs *cs = NULL;
			bool owned = false;

			ret = macho_cs_acquire_slice(file, &cs, &entry, &owned);
			if (!ret)
				ret = macho_cs_exec_gate_slice(file, setid,
							       plat_verity,
							       cs, entry);
			if (!ret) {
				if ((op == MACHO_CS_OP_XML && !entry->xml_err &&
				     !entry->xml_blob && entry->der_blob) ||
				    (op == MACHO_CS_OP_DER && !entry->der_err &&
				     !entry->der_blob && entry->xml_blob)) {
					u8 *eblob = NULL;
					u32 elen = 0;

					ret = macho_amfi_cs_copy_entitlements_blob(
						amfi_cs, op == MACHO_CS_OP_DER,
						&eblob, &elen);
					if (!ret && eblob && elen)
						ret = macho_cs_copy_framed_blob(
							eblob, elen, out,
							out_size);
					kvfree(eblob);
				} else {
					ret = macho_cs_copy_slice(
						file, entry, dmm->file_start,
						op, out, out_size);
				}
			}
			macho_cs_release_slice(cs, entry, owned);
		} else if (op == MACHO_CS_OP_CDHASH) {
			if (!view.has_cdhash)
				ret = -ELIBBAD;
			else
				ret = copy_to_user(out, view.cdhash, 20) ?
				      -EFAULT : 0;
		} else if (op == MACHO_CS_OP_BLOB) {
			struct macho_inode_cs_slice *entry = NULL;
			struct macho_inode_cs *cs = NULL;
			bool owned = false;

			ret = macho_cs_acquire_slice(file, &cs, &entry, &owned);
			if (!ret) {
				if (entry->has_detached_sig &&
				    entry->detached_sig &&
				    entry->detached_sig_size >= 12)
					ret = macho_cs_copy_framed_blob(
						entry->detached_sig,
						entry->detached_sig_size,
						out, out_size);
				else
					ret = macho_cs_copy_slice(
						file, entry, dmm->file_start,
						MACHO_CS_OP_BLOB, out,
						out_size);
				macho_cs_release_slice(cs, entry, owned);
			}
		} else {
			u8 *eblob = NULL;
			u32 elen = 0;

			ret = macho_amfi_cs_copy_entitlements_blob(
				amfi_cs, op == MACHO_CS_OP_DER,
				&eblob, &elen);
			if (!ret && eblob && elen)
				ret = macho_cs_copy_framed_blob(
					eblob, elen, out, out_size);
			kvfree(eblob);
		}
	}
out_file:
	macho_amfi_cs_free(amfi_cs);
	fput(file);
out_mm:
	if (need_mmput)
		mmput(mm);
	return ret;
}

static bool macho_host_rootless_kext_file(struct file *file)
{
	static const char kext_class[] = "KernelExtensionManagement";
	char stored[32];
	ssize_t size;

	if (macho_file_has_setid(file))
		return false;
	size = __vfs_getxattr(file->f_path.dentry, file_inode(file),
			      "trusted.darwin.com.apple.rootless",
			      stored, sizeof(stored));
	return size == sizeof(kext_class) - 1 &&
	       !memcmp(stored, kext_class, sizeof(kext_class) - 1);
}

static int macho_lv_eval_slice(struct file *file,
			       struct macho_inode_cs *cs,
			       struct macho_inode_cs_slice *s, loff_t offset,
			       bool allow_unsigned, bool signed_platform,
			       bool generated)
{
	const struct darwin_mm *dmm = darwin_mm_ro(current->mm);
	struct macho_amfi_cs *caller_cs;
	struct darwin_amfi_cs_view cview;
	bool caller_is_platform, caller_requires_lv;

	if (offset != s->slice.start)
		return s->slice.start ? -EINVAL : -EOPNOTSUPP;
	if ((s->filetype != MH_DYLIB && s->filetype != MH_BUNDLE) ||
	    s->header_reserved || !s->header_cmds_bounds_ok || !s->lc_walk_ok)
		return -ENOEXEC;
	if (signed_platform && s->saw_lc_code_sig) {
		struct macho_cs_range req;
		int plat_err;

		if (!s->has_code_sig || s->sig_size < 12 ||
		    s->sig_size > MACHO_CS_MAX_FILE_SIGNATURE)
			return -ENOEXEC;
		req = (struct macho_cs_range){
			.file_start = s->slice.start,
			.offset = s->sig_offset,
			.size = s->sig_size,
		};
		plat_err = macho_cs_eval_verify_ref(
			cs, s, 0, NULL,
			dmm->secure_exec ? U32_MAX : (BIT(0) | BIT(2)),
			0, NULL, false, NULL, &req, NULL);
		if (!plat_err || dmm->secure_exec)
			return plat_err;
	}

	caller_cs = macho_amfi_mm_cs_get(current->mm);
	macho_amfi_cs_read_view(caller_cs, &cview);
	macho_amfi_cs_free(caller_cs);

	caller_is_platform = dmm->platform_binary == 1 ||
			     cview.is_platform_binary;
	caller_requires_lv = dmm->secure_exec ||
		(!cview.disable_lv &&
		 (caller_is_platform ||
		  (cview.csflags & (MACHO_AMFI_CS_REQUIRE_LV |
				    MACHO_AMFI_CS_FORCED_LV))));

	if (s->saw_lc_code_sig || s->has_detached_sig || s->amfi_is_signed) {
		bool target_is_platform;

		if (!s->amfi_is_signed || s->amfi_err)
			return s->amfi_err == -ELIBBAD ?
			       -EACCES : (s->amfi_err ?: -ENOEXEC);
		if (dmm->secure_exec)
			return -EACCES;
		if (!caller_requires_lv)
			return 0;
		target_is_platform = (s->amfi_has_cdhash &&
				      !(s->amfi_cd_flags & MACHO_AMFI_CS_ADHOC) &&
				      s->amfi_has_cms &&
				      (s->amfi_cms_apple_platform ||
				       macho_recovery_categories(s->amfi_cdhash))) ||
				     (generated && !signed_platform &&
				      macho_host_rootless_kext_file(file));
		if (target_is_platform)
			return 0;
		if (!caller_is_platform && cview.has_team_id &&
		    s->amfi_team_id && s->amfi_team_id[0] &&
		    !strcmp(cview.team_id, s->amfi_team_id))
			return 0;
		if (s->amfi_has_cdhash &&
		    macho_amfi_local_signing_authorized(s->amfi_cdhash))
			return 0;
		return -EACCES;
	}

	if (s->has_signing_metadata || caller_requires_lv)
		return -EACCES;
	return generated || (allow_unsigned && s->filetype == MH_DYLIB) ?
	       0 : -EACCES;
}

int macho_lv_check_file(struct file *file, loff_t offset)
{
	const struct darwin_mm *dmm = darwin_mm_ro(current->mm);
	bool signed_platform, allow_unsigned, generated, must_deny_write;
	loff_t size;
	int err;

	if (!(file->f_mode & FMODE_READ) || (file->f_mode & FMODE_PATH) ||
	    !S_ISREG(file_inode(file)->i_mode))
		return -EBADF;
	if (path_noexec(&file->f_path))
		return -EACCES;
	err = security_file_permission(file, MAY_READ);
	if (err)
		return err;
	generated = !dmm->secure_exec && !macho_verity_exec_file(file);
	/* Library provenance is independent of the caller's main executable. */
	signed_platform = macho_signed_library_file(file);
	if (dmm->secure_exec)
		allow_unsigned = false;
	else if (dmm->verity_lv)
		allow_unsigned = macho_lv_ordinary_creds(current_cred()) &&
				 macho_lv_verity_file(file);
	else
		allow_unsigned = dmm->unsigned_lv && macho_lv_unprivileged() &&
				 !path_noexec(&file->f_path) && !macho_file_has_setid(file);

	must_deny_write = dmm->secure_exec;
	if (must_deny_write) {
		err = deny_write_access(file);
		if (err)
			return err;
	}
	size = i_size_read(file_inode(file));
	if (offset < 0 || size < sizeof(struct macho_header) ||
	    offset > size - sizeof(struct macho_header)) {
		err = -EINVAL;
	} else {
		struct macho_inode_cs_slice *s = NULL;
		struct macho_inode_cs *cs = NULL;
		bool owned = false;

		err = macho_cs_acquire_slice_hint(file, NULL, must_deny_write,
						  &cs, &s, &owned);
		if (!err) {
			err = macho_lv_eval_slice(file, cs, s, offset,
						  allow_unsigned,
						  signed_platform,
						  generated);
			macho_cs_release_slice(cs, s, owned);
		}
	}
	if (must_deny_write)
		allow_write_access(file);
	return err;
}

static int parse_macho_image(struct file *file, const u8 *prebuf,
			     size_t prebuf_len, struct macho_image *image,
			     const struct macho_header *header, u32 type)
{
	const struct macho_segment *text = NULL;
	const struct macho_segment *pagezero = NULL;
	const struct macho_thread *thread = NULL;
	const struct macho_main *main = NULL;
	const struct macho_dylinker *dylinker = NULL;
	unsigned long entryoff;
	char *data, *cursor, *end;
	loff_t pos = image->slice.start + sizeof(*header);
	loff_t size = image->slice.size;
	u32 sig_offset = 0, sig_size = 0;
	unsigned int i;
	bool found_version = false;
	bool saw_lc_code_sig = false;
	bool lc_sig_valid = true;
	int err;

	if (header->filetype != type || header->reserved ||
	    !header->ncmds ||
	    header->ncmds > header->sizeofcmds / sizeof(struct macho_command) ||
	    !header->sizeofcmds || header->sizeofcmds > MACHO_MAX_COMMAND_BYTES ||
	    header->sizeofcmds > size - sizeof(*header))
		return -ENOEXEC;

	data = kmalloc(header->sizeofcmds, GFP_KERNEL);
	if (!data)
		return -ENOMEM;

	if (prebuf && image->slice.start == 0 &&
	    sizeof(*header) + header->sizeofcmds <= prebuf_len) {
		memcpy(data, prebuf + sizeof(*header), header->sizeofcmds);
	} else {
		err = kernel_read(file, data, header->sizeofcmds, &pos);
		if (err != header->sizeofcmds) {
			err = err < 0 ? err : -ENOEXEC;
			goto out;
		}
	}

	err = -ENOEXEC;
	cursor = data;
	end = cursor + header->sizeofcmds;
	image->low = ULONG_MAX;
	for (i = 0; i < header->ncmds; i++) {
		const struct macho_command *cmd = (const void *)cursor;

		if (!macho_command_valid(cmd, end - cursor))
			goto out;
		if (macho_signing_command(cmd->cmd))
			image->signing_metadata = true;
		if (cmd->cmd == LC_CODE_SIGNATURE) {
			image->embedded_signature = true;
			if (saw_lc_code_sig || cmd->cmdsize != 16) {
				lc_sig_valid = false;
			} else {
				u32 soff = get_unaligned_le32(cursor + 8);
				u32 sbytes = get_unaligned_le32(cursor + 12);

				saw_lc_code_sig = true;
				sig_offset = soff;
				sig_size = sbytes;
				if (sbytes &&
				    (soff < sizeof(*header) + header->sizeofcmds ||
				     soff > size || sbytes > size - soff))
					lc_sig_valid = false;
			}
		}

		switch (cmd->cmd) {
		case LC_SEGMENT_64: {
			const struct macho_segment *segment = (const void *)cmd;

			if (cmd->cmdsize < sizeof(*segment) ||
			    (cmd->cmdsize - sizeof(*segment)) % MACHO_SECTION_SIZE ||
			    segment->nsects !=
			    (cmd->cmdsize - sizeof(*segment)) / MACHO_SECTION_SIZE)
				goto out;
			if (segment_name(segment, "__PAGEZERO")) {
				if (pagezero || type != MH_EXECUTE || !segment->vmsize ||
				    segment->vmaddr || segment->fileoff || segment->filesize ||
				    segment->maxprot || segment->initprot || segment->nsects ||
				    segment->flags)
					goto out;
				pagezero = segment;
				break;
			}
			if (segment->flags & SG_PROTECTED_VERSION_1) {
				int perr = macho_protected_validate_segment(
					image->slice.start, size,
					segment->vmaddr, segment->vmsize,
					segment->fileoff, segment->filesize,
					segment->initprot, segment->maxprot,
					segment->flags);

				if (perr) {
					err = perr;
					goto out;
				}
				if (macho_segment_is_protected_active(
					    segment->fileoff, segment->filesize,
					    segment->vmsize, segment->flags))
					image->has_protected = true;
			}
			if (!macho_add_segment(image, segment, size))
				goto out;
			if (type == MH_DYLINKER && !macho_read_dyld_info(image, segment))
				goto out;
			if (segment_name(segment, "__TEXT")) {
				if (text || segment->fileoff ||
				    segment->filesize < sizeof(*header) + header->sizeofcmds ||
				    segment->initprot != MACH_VM_PROT_RX)
					goto out;
				text = segment;
			}
			break;
		}
		case LC_VERSION_MIN_MACOSX:
		case LC_VERSION_MIN_IPHONEOS:
		case LC_VERSION_MIN_TVOS:
		case LC_VERSION_MIN_WATCHOS:
		case LC_BUILD_VERSION:
			if (type != MH_EXECUTE)
				break;
			if (found_version)
				goto out;
			found_version = true;
			if (cmd->cmd == LC_BUILD_VERSION) {
				if (cmd->cmdsize < 24)
					goto out;
				image->platform = get_unaligned_le32(cursor + 8);
				image->sdk = get_unaligned_le32(cursor + 16);
			} else {
				if (cmd->cmdsize < 16)
					goto out;
				image->platform = macho_legacy_platform(cmd->cmd);
				image->sdk = get_unaligned_le32(cursor + 12);
			}
			break;
		case LC_UNIXTHREAD:
			if (thread || cmd->cmdsize != sizeof(*thread))
				goto out;
			thread = (const void *)cmd;
			if (thread->flavor != X86_THREAD_STATE64 || thread->count != 42)
				goto out;
			break;
		case LC_UUID:
			if (cmd->cmdsize != sizeof(*cmd) + sizeof(image->uuid))
				goto out;
			memcpy(image->uuid, cmd + 1, sizeof(image->uuid));
			break;
		case LC_MAIN:
			if (main || cmd->cmdsize != sizeof(*main))
				goto out;
			main = (const void *)cmd;
			break;
		case LC_LOAD_DYLINKER:
			if (dylinker || type != MH_EXECUTE ||
			    cmd->cmdsize <= sizeof(*dylinker))
				goto out;
			dylinker = (const void *)cmd;
			break;
		case LC_ENCRYPTION_INFO:
		case LC_ENCRYPTION_INFO_64: {
			int eerr = macho_validate_encryption_info(cmd, size);

			if (eerr) {
				err = eerr;
				goto out;
			}
			if (cmd->cmd == LC_ENCRYPTION_INFO_64 &&
			    cmd->cmdsize >= 24 &&
			    get_unaligned_le32(cursor + 20))
				goto out;
			break;
		}
		}
		cursor += cmd->cmdsize;
	}

	if (cursor != end || !text || (type == MH_DYLINKER && main) ||
	    image->low != text->vmaddr)
		goto out;
	image->text = text->vmaddr;
	image->text_filesize = text->filesize;

	if (type == MH_EXECUTE &&
	    (!pagezero || pagezero->vmsize != image->low || image->low < PAGE_SIZE))
		goto out;

	if (dylinker) {
		const char *name;
		size_t limit, length;

		if ((thread && main) || (!thread && !main) ||
		    dylinker->nameoff < sizeof(*dylinker) ||
		    dylinker->nameoff >= dylinker->cmdsize)
			goto out;
		name = (const char *)dylinker + dylinker->nameoff;
		limit = dylinker->cmdsize - dylinker->nameoff;
		length = strnlen(name, limit);
		if (*name != '/' || length < 2 || length == limit || length >= PATH_MAX)
			goto out;
		image->interp = kmemdup_nul(name, length, GFP_KERNEL);
		if (!image->interp) {
			err = -ENOMEM;
			goto out;
		}
	} else if (type == MH_EXECUTE) {
		/* Keep the freestanding ABI restricted to the original image shape. */
		if (header->ncmds != 3 || image->nsegments != 1 || text->nsects ||
		    (text->flags & ~SG_PROTECTED_VERSION_1) ||
		    text->maxprot != MACH_VM_PROT_RX ||
		    text->filesize != size || text->vmsize != PAGE_ALIGN(text->filesize) ||
		    (header->flags & ~MH_NOUNDEFS))
			goto out;
	}

	if (thread) {
		if (thread->rip < text->vmaddr)
			goto out;
		entryoff = thread->rip - text->vmaddr;
		if (entryoff < sizeof(*header) + header->sizeofcmds ||
		    entryoff >= text->filesize)
			goto out;
		image->entry = text->vmaddr + entryoff;
	} else if (dylinker && main) {
		u64 stack_check;

		if (main->stacksize &&
		    check_add_overflow(main->stacksize, 4ULL * PAGE_SIZE,
				       &stack_check))
			goto out;
		image->stacksize = main->stacksize;
		image->entry = text->vmaddr;
	} else {
		goto out;
	}
	image->cs_hint = (struct macho_parsed_slice_hint){
		.slice = image->slice,
		.filetype = header->filetype,
		.macho_platform = image->platform,
		.macho_sdk = image->sdk,
		.sig_offset = sig_offset,
		.sig_size = sig_size,
		.header_reserved = false,
		.header_cmds_bounds_ok = true,
		.lc_walk_ok = lc_sig_valid,
		.has_signing_metadata = image->signing_metadata,
		.saw_lc_code_sig = saw_lc_code_sig,
	};
	err = 0;
out:
	kfree(data);
	return err;
}

static unsigned long macho_interpreter_address_locked(struct mm_struct *mm,
						      unsigned long minimum,
						      unsigned long size,
						      unsigned long align_mask,
						      unsigned long align_offset)
{
	struct vm_unmapped_area_info info = {
		.length = size,
		.low_limit = max(minimum, mm->mmap_legacy_base),
		.high_limit = MACHO_SHARED_REGION_START,
		.align_mask = align_mask,
		.align_offset = align_offset,
	};
	unsigned long addr;

	if (mm_flags_test(MMF_TOPDOWN, mm)) {
		struct vm_unmapped_area_info topdown = {
			.flags = VM_UNMAPPED_AREA_TOPDOWN,
			.length = size,
			.low_limit = minimum,
			.high_limit = mm->mmap_base,
			.align_mask = align_mask,
			.align_offset = align_offset,
		};

		addr = vm_unmapped_area(&topdown);
		if (!IS_ERR_VALUE(addr))
			return addr;
		if (align_mask) {
			topdown.align_mask = 0;
			topdown.align_offset = 0;
			addr = vm_unmapped_area(&topdown);
			if (!IS_ERR_VALUE(addr))
				return addr;
		}
	}
	addr = vm_unmapped_area(&info);
	if (IS_ERR_VALUE(addr) && align_mask) {
		info.align_mask = 0;
		info.align_offset = 0;
		addr = vm_unmapped_area(&info);
	}
	return addr;
}

static int macho_map_slice_tail(struct file *file, unsigned long addr,
				unsigned long prot, loff_t pos, size_t bytes)
{
	char *data __free(kfree) = NULL;
	unsigned long mapped;
	ssize_t read;
	int err;

	/* Match a file mapping's permission checks before copying into an anonymous page. */
	if (path_noexec(&file->f_path) && (prot & PROT_EXEC))
		return -EPERM;
	err = security_mmap_file(file, prot, MAP_PRIVATE | MAP_FIXED);
	if (!err)
		err = fsnotify_mmap_perm(file, prot, pos, bytes);
	if (err)
		return err;
	data = kmalloc(bytes, GFP_KERNEL_ACCOUNT);
	if (!data)
		return -ENOMEM;
	read = kernel_read(file, data, bytes, &pos);
	if (read != bytes)
		return read < 0 ? read : -EIO;
	mapped = vm_mmap(NULL, addr, PAGE_SIZE, PROT_WRITE,
			 MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(mapped))
		return (long)mapped;
	if (mapped != addr)
		return -ENOEXEC;
	if (copy_to_user((void __user *)addr, data, bytes))
		return -EFAULT;
	return macho_mprotect(addr, PAGE_SIZE, prot, false);
}

static long map_macho_image(struct file *file, const struct macho_image *image,
			    unsigned long minimum, bool slide)
{
	unsigned int order[MACHO_MAX_SEGMENTS];
	struct mm_struct *mm = current->mm;
	unsigned long addr, cursor, mapped, size, delta, populate;
	unsigned long align_mask = 0, align_offset = 0;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	unsigned long best_huge_pages = 0;
	unsigned long collapse_start = 0, collapse_len = 0;
	pgoff_t collapse_pgoff = 0;
#endif
	bool need_anon_check = false, has_post_work = false;
	LIST_HEAD(uf);
	unsigned int i, j;
	int err;

	size = image->high - image->low;
	for (i = 0; i < image->nsegments; i++) {
		unsigned int idx = i;

		for (j = i; j > 0 && image->segments[order[j - 1]].vmaddr >
				     image->segments[idx].vmaddr; j--)
			order[j] = order[j - 1];
		order[j] = idx;
	}

	/* Run LSM and fsnotify mmap permission hooks before taking mmap_write_lock. */
	cursor = image->low;
	for (i = 0; i < image->nsegments; i++) {
		const struct macho_segment *seg = &image->segments[order[i]];
		unsigned long file_pages = PAGE_ALIGN(seg->filesize);
		unsigned long pages = PAGE_ALIGN(seg->vmsize);
		loff_t file_offset = image->slice.start + seg->fileoff;
		bool copy_tail = image->slice.start &&
				 file_pages > image->slice.size - seg->fileoff;
		unsigned long mapped_pages = copy_tail ? file_pages - PAGE_SIZE : file_pages;

		if (seg->vmaddr > cursor)
			need_anon_check = true;
		cursor = seg->vmaddr + pages;

		if (seg->flags & SG_PROTECTED_VERSION_1) {
			err = macho_protected_mmap_check(file, image->slice.start,
							 seg->fileoff,
							 seg->filesize,
							 seg->initprot);
			if (err)
				return err;
			if (seg->filesize)
				has_post_work = true;
		} else {
			if (mapped_pages) {
				err = security_mmap_file(file, seg->initprot,
							 MAP_PRIVATE | MAP_FIXED_NOREPLACE);
				if (!err)
					err = fsnotify_mmap_perm(file, seg->initprot,
								 file_offset, mapped_pages);
				if (err)
					return err;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
				if (slide && (seg->initprot & PROT_EXEC) &&
				    !(seg->initprot & PROT_WRITE) &&
				    mapped_pages >= HPAGE_PMD_SIZE &&
				    mapped_pages > best_huge_pages) {
					best_huge_pages = mapped_pages;
					align_mask = HPAGE_PMD_SIZE - 1;
					align_offset = ((unsigned long)file_offset -
							(seg->vmaddr - image->low)) &
						       (HPAGE_PMD_SIZE - 1);
				}
#endif
			}
			if (copy_tail) {
				need_anon_check = true;
				has_post_work = true;
			} else if (seg->filesize < seg->vmsize && file_pages > seg->filesize &&
				   (seg->initprot & PROT_WRITE)) {
				has_post_work = true;
			}
		}
		if (file_pages < pages) {
			err = security_mmap_file(NULL, seg->initprot,
						 MAP_PRIVATE | MAP_ANONYMOUS |
						 MAP_FIXED_NOREPLACE);
			if (err)
				return err;
		}
	}
	if (cursor < image->high)
		need_anon_check = true;
	if (need_anon_check) {
		err = security_mmap_file(NULL, PROT_NONE,
					 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE);
		if (err)
			return err;
	}

	if (mmap_write_lock_killable(mm))
		return -EINTR;

	addr = slide ? macho_interpreter_address_locked(mm, max(minimum, image->low),
							size, align_mask, align_offset)
		     : image->low;
	if (IS_ERR_VALUE(addr)) {
		mmap_write_unlock(mm);
		return (long)addr;
	}
	if (!slide && find_vma_intersection(mm, addr, addr + size)) {
		mmap_write_unlock(mm);
		return -EEXIST;
	}

	delta = addr - image->low;
	cursor = addr;
	for (i = 0; i < image->nsegments; i++) {
		const struct macho_segment *seg = &image->segments[order[i]];
		unsigned long target = seg->vmaddr + delta;
		unsigned long file_pages = PAGE_ALIGN(seg->filesize);
		unsigned long pages = PAGE_ALIGN(seg->vmsize);
		loff_t file_offset = image->slice.start + seg->fileoff;
		bool copy_tail = image->slice.start &&
				 file_pages > image->slice.size - seg->fileoff;
		unsigned long mapped_pages = copy_tail ? file_pages - PAGE_SIZE : file_pages;

		if (target > cursor) {
			mapped = do_mmap(NULL, cursor, target - cursor, PROT_NONE,
					 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
					 EMPTY_VMA_FLAGS, 0, &populate, &uf);
			if (IS_ERR_VALUE(mapped) || mapped != cursor) {
				mmap_write_unlock(mm);
				userfaultfd_unmap_complete(mm, &uf);
				return IS_ERR_VALUE(mapped) ? (long)mapped : -ENOEXEC;
			}
		}
		if (seg->flags & SG_PROTECTED_VERSION_1) {
			err = macho_protected_mmap_locked(file, target,
							  image->slice.start,
							  seg->fileoff,
							  seg->filesize,
							  seg->initprot,
							  seg->maxprot,
							  &populate, &uf);
			if (err) {
				mmap_write_unlock(mm);
				userfaultfd_unmap_complete(mm, &uf);
				return err;
			}
		} else {
			if (mapped_pages) {
				vma_flags_t seg_vma_flags = EMPTY_VMA_FLAGS;

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
				if (mapped_pages >= HPAGE_PMD_SIZE &&
				    (seg->initprot & PROT_EXEC) &&
				    !(seg->initprot & PROT_WRITE)) {
					loff_t isize = i_size_read(file_inode(file));

					seg_vma_flags = mk_vma_flags(VMA_HUGEPAGE_BIT);
					if (mapped_pages >= 4 * HPAGE_PMD_SIZE &&
					    isize > file_offset) {
						unsigned long max_len = (unsigned long)min_t(
							loff_t, mapped_pages,
							isize - file_offset);
						unsigned long astart = ALIGN(target,
									     HPAGE_PMD_SIZE);
						unsigned long aend = ALIGN_DOWN(
							target + max_len, HPAGE_PMD_SIZE);
						loff_t afoff = file_offset +
							       (astart - target);

						if (aend > astart &&
						    !(afoff & (HPAGE_PMD_SIZE - 1)) &&
						    aend - astart > collapse_len) {
							collapse_start = astart;
							collapse_len = aend - astart;
							collapse_pgoff = afoff >> PAGE_SHIFT;
						}
					}
				}
#endif
				mapped = do_mmap(file, target, mapped_pages, seg->initprot,
						 MAP_PRIVATE | MAP_FIXED_NOREPLACE, seg_vma_flags,
						 file_offset >> PAGE_SHIFT, &populate, &uf);
				if (IS_ERR_VALUE(mapped) || mapped != target) {
					mmap_write_unlock(mm);
					userfaultfd_unmap_complete(mm, &uf);
					return IS_ERR_VALUE(mapped) ? (long)mapped : -ENOEXEC;
				}
			}
			if (copy_tail) {
				mapped = do_mmap(NULL, target + mapped_pages, PAGE_SIZE, PROT_NONE,
						 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
						 EMPTY_VMA_FLAGS, 0, &populate, &uf);
				if (IS_ERR_VALUE(mapped) || mapped != target + mapped_pages) {
					mmap_write_unlock(mm);
					userfaultfd_unmap_complete(mm, &uf);
					return IS_ERR_VALUE(mapped) ? (long)mapped : -ENOEXEC;
				}
			}
		}
		if (file_pages < pages) {
			mapped = do_mmap(NULL, target + file_pages, pages - file_pages,
					 seg->initprot,
					 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
					 EMPTY_VMA_FLAGS, 0, &populate, &uf);
			if (IS_ERR_VALUE(mapped) || mapped != target + file_pages) {
				mmap_write_unlock(mm);
				userfaultfd_unmap_complete(mm, &uf);
				return IS_ERR_VALUE(mapped) ? (long)mapped : -ENOEXEC;
			}
		}
		cursor = target + pages;
	}
	if (cursor < addr + size) {
		mapped = do_mmap(NULL, cursor, addr + size - cursor, PROT_NONE,
				 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
				 EMPTY_VMA_FLAGS, 0, &populate, &uf);
		if (IS_ERR_VALUE(mapped) || mapped != cursor) {
			mmap_write_unlock(mm);
			userfaultfd_unmap_complete(mm, &uf);
			return IS_ERR_VALUE(mapped) ? (long)mapped : -ENOEXEC;
		}
	}
	for (i = 0; i < image->nsegments; i++) {
		const struct macho_segment *seg = &image->segments[order[i]];
		unsigned long target = seg->vmaddr + delta;
		unsigned long file_pages = PAGE_ALIGN(seg->filesize);
		bool copy_tail = image->slice.start &&
				 file_pages > image->slice.size - seg->fileoff;
		unsigned long mapped_pages = copy_tail ? file_pages - PAGE_SIZE : file_pages;
		struct vm_area_struct *vma;

		if ((seg->flags & SG_PROTECTED_VERSION_1) || !mapped_pages ||
		    !(seg->initprot & (PROT_READ | PROT_EXEC)) ||
		    (seg->initprot & PROT_WRITE))
			continue;
		vma = vma_lookup(mm, target);
		if (vma) {
			unsigned long seg_end = target + mapped_pages;
			unsigned long entry_va = image->entry + delta;

			macho_premap_file_vma(vma, target,
					      min(seg_end, target + SZ_64K));
			if ((seg->initprot & PROT_EXEC) &&
			    entry_va >= target + SZ_64K && entry_va < seg_end) {
				unsigned long win = ALIGN_DOWN(entry_va, SZ_64K);

				macho_premap_file_vma(vma, win,
						      min(seg_end, win + SZ_64K));
			}
		}
	}
	mmap_write_unlock(mm);
	userfaultfd_unmap_complete(mm, &uf);

	if (has_post_work) {
		for (i = 0; i < image->nsegments; i++) {
			const struct macho_segment *seg = &image->segments[order[i]];
			unsigned long target = seg->vmaddr + delta;
			unsigned long file_pages = PAGE_ALIGN(seg->filesize);
			loff_t file_offset = image->slice.start + seg->fileoff;
			bool copy_tail = image->slice.start &&
					 file_pages > image->slice.size - seg->fileoff;
			unsigned long mapped_pages = copy_tail ? file_pages - PAGE_SIZE : file_pages;

			if (seg->flags & SG_PROTECTED_VERSION_1) {
				err = macho_protected_populate_segment(
					file, target, image->slice.start,
					seg->fileoff, seg->filesize,
					seg->vmsize, seg->initprot,
					seg->maxprot, seg->flags);
				if (err)
					return err;
			} else if (copy_tail) {
				size_t tail_bytes = seg->filesize - mapped_pages;

				/* Do not map padding or bytes from another slice at a FAT EOF. */
				err = macho_map_slice_tail(file, target + mapped_pages,
							   seg->initprot,
							   file_offset + mapped_pages,
							   tail_bytes);
				if (err)
					return err;
			} else if (seg->filesize < seg->vmsize && file_pages > seg->filesize &&
				   (seg->initprot & PROT_WRITE)) {
				if (clear_user((void __user *)(target + seg->filesize),
					       file_pages - seg->filesize))
					return -EFAULT;
			}
		}
	}
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (collapse_len >= HPAGE_PMD_SIZE &&
	    mapping_pmd_folio_support(file->f_mapping)) {
		struct folio *f = filemap_get_folio(file->f_mapping,
						    collapse_pgoff);
		bool need_collapse = IS_ERR(f) ||
				     folio_order(f) < HPAGE_PMD_ORDER;

		if (!IS_ERR(f))
			folio_put(f);
		if (need_collapse)
			(void)do_madvise(mm, collapse_start, collapse_len,
					 MADV_COLLAPSE);
	}
#endif
	return delta;
}

struct macho_exec_check {
	const char *dyld_path;
	struct file *dyld;
};

static int macho_secure_exec_check(struct linux_binprm *bprm, void *data)
{
	const struct macho_exec_check *check = data;
	int err;

	if (!bprm->secureexec)
		return 0;

	/* XNU RELEASE load_dylinker() requires the default dyld path. */
	if (strcmp(check->dyld_path, MACHO_DEFAULT_DYLD) ||
	    !macho_platform_verity_exec_file(bprm->file) ||
	    !macho_platform_verity_exec_file(check->dyld))
		return -EACCES;

	err = macho_recovery_verify_code(bprm->file, NULL, U32_MAX, 0);
	if (!err)
		err = macho_recovery_verify_signature(check->dyld, MH_DYLINKER, NULL,
						      U32_MAX, 0, NULL, false,
						      NULL, NULL, NULL);
	if (err)
		return err == -ENOEXEC ? -EACCES : err;

	{
		struct darwin_mm *dmm = darwin_mm_ensure(bprm->mm);

		if (!dmm)
			return -ENOMEM;
		dmm->secure_exec = true;
	}
	return 0;
}

/* The private table has already applied close-on-exec. Keep existing slots. */
static int macho_secure_stdio(void)
{
	struct path null_path __free(path_put) = {};

	for (unsigned int fd = 0; fd < 3; fd++) {
		struct inode *inode;
		struct file *file;
		int flags = fd == 0 ? O_RDONLY : O_WRONLY;
		int err;

		if (files_lookup_fd_raw(current->files, fd))
			continue;
		if (!null_path.dentry) {
			err = kern_path("/dev/null", LOOKUP_FOLLOW, &null_path);
			if (err)
				return err;
		}
		inode = d_inode(null_path.dentry);
		if (!S_ISCHR(inode->i_mode) || inode->i_rdev != MKDEV(MEM_MAJOR, 3) ||
		    !may_open_dev(&null_path))
			return -EACCES;
		err = inode_permission(mnt_idmap(null_path.mnt), inode,
				       fd == 0 ? MAY_READ : MAY_WRITE);
		if (err)
			return err;
		CLASS(get_unused_fd, reserved)(0);
		if (reserved < 0)
			return reserved;
		if (reserved != fd)
			return -EBUSY;
		file = dentry_open(&null_path, flags, current_cred());
		if (IS_ERR(file))
			return PTR_ERR(file);
		fd_install(take_fd(reserved), file);
	}
	return 0;
}

struct macho_cached_dyld {
	struct file *file;
	struct inode *inode;
	struct inode *lib_inode;
	struct inode *usr_inode;
	struct inode *root_inode;
	struct super_block *root_sb;
	struct dentry *root_dentry;
	struct macho_image image;
};

static DEFINE_SPINLOCK(macho_cached_dyld_lock);
static struct macho_cached_dyld __rcu *macho_cached_dyld;

static bool macho_try_cached_dyld(struct linux_binprm *bprm,
				  const char *interp_path,
				  struct file **out_file,
				  const struct macho_image **out_img)
{
	struct path caller_root __free(path_put) = {};
	struct macho_cached_dyld *cd;
	struct dentry *de, *lib_de, *usr_de;
	struct mnt_idmap *idmap;
	struct file *file = NULL;

	if (bprm->loader || strcmp(interp_path, MACHO_DEFAULT_DYLD))
		return false;
	if (!rcu_access_pointer(macho_cached_dyld))
		return false;

	get_fs_root(current->fs, &caller_root);
	scoped_guard(rcu) {
		cd = rcu_dereference(macho_cached_dyld);
		if (!cd ||
		    caller_root.mnt != cd->file->f_path.mnt ||
		    caller_root.dentry != cd->root_dentry ||
		    caller_root.mnt->mnt_sb != cd->root_sb ||
		    !macho_verity_fast_ok(cd->file))
			return false;
		de = cd->file->f_path.dentry;
		lib_de = READ_ONCE(de->d_parent);
		usr_de = READ_ONCE(lib_de->d_parent);
		if (d_mountpoint(de) || d_mountpoint(lib_de) ||
		    d_mountpoint(usr_de) || d_unhashed(de))
			return false;
		file = get_file(cd->file);
	}

	idmap = file_mnt_idmap(file);
	if (inode_permission(idmap, cd->root_inode, MAY_EXEC) ||
	    inode_permission(idmap, cd->usr_inode, MAY_EXEC) ||
	    inode_permission(idmap, cd->lib_inode, MAY_EXEC) ||
	    inode_permission(idmap, cd->inode, MAY_EXEC) ||
	    exe_file_deny_write_access(file)) {
		fput(file);
		return false;
	}

	would_dump(bprm, file);
	*out_file = file;
	*out_img = &cd->image;
	return true;
}

static void macho_cache_verity_dyld(struct linux_binprm *bprm,
				    const char *interp_path,
				    struct file *file,
				    const struct macho_image *img)
{
	struct path caller_root __free(path_put) = {};
	struct macho_cached_dyld *cd;
	struct dentry *de, *lib_de, *usr_de;

	if (rcu_access_pointer(macho_cached_dyld) || bprm->loader ||
	    strcmp(interp_path, MACHO_DEFAULT_DYLD) ||
	    !macho_platform_verity_exec_file(file))
		return;

	get_fs_root(current->fs, &caller_root);
	if (caller_root.mnt != file->f_path.mnt ||
	    caller_root.dentry != caller_root.mnt->mnt_sb->s_root)
		return;

	de = file->f_path.dentry;
	lib_de = READ_ONCE(de->d_parent);
	usr_de = READ_ONCE(lib_de->d_parent);
	if (!lib_de || !usr_de || READ_ONCE(usr_de->d_parent) != caller_root.dentry ||
	    d_mountpoint(de) || d_mountpoint(lib_de) || d_mountpoint(usr_de) ||
	    !d_inode(lib_de) || !d_inode(usr_de) || !d_inode(caller_root.dentry))
		return;

	cd = kzalloc(sizeof(*cd), GFP_KERNEL);
	if (!cd)
		return;
	cd->file = get_file(file);
	cd->inode = file_inode(file);
	cd->lib_inode = d_inode(lib_de);
	cd->usr_inode = d_inode(usr_de);
	cd->root_inode = d_inode(caller_root.dentry);
	cd->root_sb = caller_root.mnt->mnt_sb;
	cd->root_dentry = caller_root.dentry;
	cd->image = *img;
	cd->image.interp = NULL;

	spin_lock(&macho_cached_dyld_lock);
	if (!rcu_access_pointer(macho_cached_dyld)) {
		rcu_assign_pointer(macho_cached_dyld, cd);
		cd = NULL;
	}
	spin_unlock(&macho_cached_dyld_lock);
	if (cd) {
		fput(cd->file);
		kfree(cd);
	}
}

static int load_macho_binary(struct linux_binprm *bprm)
{
	const struct darwin_bprm *db_ro = darwin_bprm_ro(bprm);
	struct darwin_bprm *db = darwin_bprm(bprm);
	const struct macho_spawn_bootstrap *bootstrap = db_ro->spawn_bootstrap;
	struct macho_audit_session *audit = db_ro->spawn_audit;
	bool jetsam_setexec = db_ro->spawn_jetsam_setexec;
	bool cpu_monitor = db_ro->spawn_cpu_monitor;
	bool utility_clamp = db_ro->spawn_utility_clamp;
	bool start_suspended = db_ro->spawn_start_suspended;
	bool disable_aslr = db_ro->spawn_disable_aslr;
	u8 launch_type = db_ro->spawn_launch_type;
	u32 platform = db_ro->spawn_platform;
	u32 dataless_policy = db_ro->spawn_dataless_policy;
	bool spawned = db_ro->spawn;
	bool proxy_setexec = db_ro->recovery_proxy_setexec;
	bool platform_file, recovery_image, system_mount_authority;
	struct macho_recovery_exec_signature recovery_signature = {};
	bool record_event, recovery_proxy = false, amfi_signed = false;
	bool recovery_spawn = db_ro->recovery_spawn;
	struct macho_cpu_monitor *monitor = NULL;
	u16 process_type = db_ro->spawn_process_type;
	u8 task_role = db_ro->spawn_task_role;
	struct darwin_mm *dmm;
	struct darwin_proc *dp;
	struct darwin_task *dt;
	struct macho_header header;
	struct macho_slice slice;
	struct macho_platform_exec_signature platform_signature = {
		.slice = &slice,
		.sandbox_entitlements = ERR_PTR(-EOPNOTSUPP),
	};
	struct macho_image *main, *interp_alloc = NULL;
	const struct macho_image *interp = NULL;
	struct file *interpreter = NULL;
	const struct cred *verity_cred = NULL;
	char *exec_path = NULL;
	struct pt_regs *regs;
	struct mm_struct *mm;
	unsigned long entry, stack_top;
	kuid_t old_euid = current_euid();
	kgid_t old_egid = current_egid();
	long slide;
	int err, restricted, platform_binary;

	if (!macho_is_known_magic(bprm->buf))
		return -ENOEXEC;
	err = macho_read_slice_bprm(bprm, &slice, &header,
				    darwin_mm_is_macho(current->mm) ||
				    spawned || recovery_spawn);
	if (err)
		return err;
	if (header.filetype != MH_EXECUTE)
		return -ENOEXEC;

	dmm = darwin_mm_ensure(bprm->mm);
	dp = darwin_proc_ensure(current->signal);
	dt = darwin_task_ensure(current);
	if (!dmm || !dp || !dt)
		return -ENOMEM;

	err = macho_quarantine_bprm_check(bprm);
	if (err)
		return err;

	main = kzalloc_obj(*main);
	if (!main)
		return -ENOMEM;
	main->slice = slice;
	{
		loff_t fsize = i_size_read(file_inode(bprm->file));
		size_t bprm_avail = fsize > 0 ?
				    min_t(loff_t, fsize, BINPRM_BUF_SIZE) : 0;

		err = parse_macho_image(bprm->file, (const u8 *)bprm->buf,
					bprm_avail, main, &header, MH_EXECUTE);
	}
	if (err)
		goto out;

	if (main->interp) {
		if (!macho_try_cached_dyld(bprm, main->interp,
					   &interpreter, &interp)) {
			interpreter = bprm_open_interpreter(bprm, main->interp);
			if (IS_ERR(interpreter)) {
				err = PTR_ERR(interpreter);
				interpreter = NULL;
				goto out;
			}
			would_dump(bprm, interpreter);
			interp_alloc = kzalloc_obj(*interp_alloc);
			if (!interp_alloc) {
				err = -ENOMEM;
				goto out;
			}
			err = macho_read_slice(interpreter, &interp_alloc->slice, &header);
			if (err)
				goto out;
			err = parse_macho_image(interpreter, NULL, 0,
						interp_alloc, &header,
						MH_DYLINKER);
			if (err)
				goto out;
			interp = interp_alloc;
			macho_cache_verity_dyld(bprm, main->interp, interpreter, interp);
		}
	}

	/* The verity exception governs library validation, not exec admission. */
	if (interp && !macho_lv_unprivileged() && macho_lv_ordinary_creds(current_cred()) &&
	    !main->signing_metadata && !interp->signing_metadata &&
	    macho_lv_verity_file(bprm->file) && macho_lv_verity_file(interpreter))
		verity_cred = get_current_cred();

	/* Grant Recovery entitlements only to authenticated images and prevent
	 * a replacement interpreter from acting with their entitlements.
	 */
	platform_file = macho_platform_verity_exec_file(bprm->file);
	recovery_image = platform_file && !macho_file_has_setid(bprm->file) &&
			 (!interpreter || macho_recovery_verity_file(interpreter));
	if (recovery_spawn) {
		if (!macho_platform_compat_boot(false) || platform_file) {
			bool *proxy = launch_type == 1 && !proxy_setexec ?
				      &recovery_proxy : NULL;

			if (!recovery_image) {
				err = -EACCES;
				goto out;
			}
			err = macho_recovery_spawn_target(bprm->file,
							  launch_type, proxy,
							  proxy_setexec);
			if (err)
				goto out;
		} else if (bprm->secureexec || macho_file_has_setid(bprm->file) ||
			   (interpreter && !macho_recovery_verity_file(interpreter))) {
			err = -EACCES;
			goto out;
		}
	}
	/* An unverified embedded signature leaves both predicates unknown. */
	platform_binary = main->embedded_signature ? -EOPNOTSUPP : 0;
	restricted = platform_binary;
	if (!main->embedded_signature)
		platform_signature.sandbox_entitlements = NULL;
	if (platform_file && main->embedded_signature) {
		struct macho_recovery_exec_signature *grants =
			recovery_image ? &recovery_signature : NULL;
		/* Classify the main image independently of the interpreter's trust. */
		int verified = macho_recovery_verify_signature_hint(
			bprm->file, &main->cs_hint, true, MH_EXECUTE, NULL,
			U32_MAX, 0, NULL, false, grants, NULL,
			&platform_signature);

		if (PTR_ERR(platform_signature.sandbox_entitlements) == -ENOMEM) {
			err = -ENOMEM;
			goto out;
		}
		if (verified) {
			platform_binary = verified;
			restricted = verified;
		} else if (platform_signature.valid) {
			platform_binary = 1;
			if (!interpreter || macho_recovery_verity_file(interpreter))
				restricted = platform_signature.restricted ? 1 :
					macho_exec_vnode_restricted(bprm->file);
		}
	}
	record_event = recovery_signature.entitlements & BIT(MACHO_RECOVERY_RECORD_EVENT);
	system_mount_authority = task_tgid_nr(current) == 1 &&
				 (recovery_signature.entitlements & BIT(MACHO_RECOVERY_MOUNT_AUTHORITY));
	if (!proxy_setexec || !macho_recovery_service_compat_enabled())
		recovery_signature.service_receiver = MACHO_RECOVERY_SERVICE_NONE;

	err = macho_protected_admit(main->has_protected, platform_binary);
	if (err)
		goto out;
	if (interp && interp->has_protected) {
		int interp_platform =
			(interpreter &&
			 macho_platform_verity_exec_file(interpreter) &&
			 !macho_recovery_verify_signature_hint(
				 interpreter, &interp->cs_hint, true,
				 MH_DYLINKER, NULL, U32_MAX, 0, NULL,
				 false, NULL, NULL, NULL)) ? 1 : 0;

		err = macho_protected_admit(true, interp_platform);
		if (err)
			goto out;
	}

	err = macho_amfi_bprm_check_and_setup_hint(bprm, &main->cs_hint);
	if (err)
		goto out;
	if (db && db->spawn_amfi) {
		macho_amfi_spawn_free(db->spawn_amfi);
		db->spawn_amfi = NULL;
	}
	{
		struct darwin_amfi_cs_view amfi_view;

		macho_amfi_cs_read_view(READ_ONCE(dmm->amfi_cs), &amfi_view);
		amfi_signed = amfi_view.is_signed;
		if (recovery_spawn && !platform_file &&
		    (!amfi_view.is_signed ||
		     !(amfi_view.csflags & MACHO_AMFI_CS_VALID))) {
			err = -EACCES;
			goto out;
		}
		if (!platform_file) {
			if (amfi_view.is_signed &&
			    (amfi_view.csflags & MACHO_AMFI_CS_VALID)) {
				u8 *sder = NULL;
				u32 sder_len = 0;
				bool filter_priv = !amfi_view.is_platform_binary;

				platform_binary = amfi_view.is_platform_binary ? 1 : 0;
				restricted = ((amfi_view.csflags &
					       MACHO_AMFI_CS_RESTRICT) ||
					      macho_exec_vnode_restricted(bprm->file) > 0) ? 1 : 0;
				err = macho_amfi_cs_copy_sandbox_der(
					READ_ONCE(dmm->amfi_cs), filter_priv,
					&sder, &sder_len);
				if (err == -ENOMEM)
					goto out;
				err = 0;
				if (sder && sder_len) {
					platform_signature.sandbox_entitlements =
						macho_sandbox_entitlements_copy(
							sder, sder_len, true);
					kvfree(sder);
					if (IS_ERR(platform_signature.sandbox_entitlements)) {
						err = PTR_ERR(platform_signature.sandbox_entitlements);
						platform_signature.sandbox_entitlements = NULL;
						goto out;
					}
				} else {
					platform_signature.sandbox_entitlements = NULL;
				}
			}
		} else if (platform_binary == 1 && !platform_signature.bad_der &&
			   IS_ERR(platform_signature.sandbox_entitlements)) {
			u8 *sder = NULL;
			u32 sder_len = 0;

			err = macho_amfi_cs_copy_sandbox_der(
				READ_ONCE(dmm->amfi_cs), false,
				&sder, &sder_len);
			if (err == -ENOMEM)
				goto out;
			err = 0;
			if (sder && sder_len) {
				platform_signature.sandbox_entitlements =
					macho_sandbox_entitlements_copy(
						sder, sder_len, false);
				kvfree(sder);
				if (IS_ERR(platform_signature.sandbox_entitlements)) {
					err = PTR_ERR(platform_signature.sandbox_entitlements);
					platform_signature.sandbox_entitlements = NULL;
					goto out;
				}
			} else {
				platform_signature.sandbox_entitlements = NULL;
			}
		}
	}

	/* This loader consumes the staged Darwin-only policies on exec. */
	/* Exec retains the old task's category. A newly forked spawn child
	 * already has an unspecified category and its parent's process class.
	 */
	if (darwin_mm_is_macho(current->mm)) {
		const struct darwin_mm *cur_dmm = darwin_mm_ro(current->mm);

		dmm->process_type = cur_dmm->process_type;
		dmm->task_role = cur_dmm->task_role;
		dmm->utility_clamp = cur_dmm->utility_clamp;
		if (!jetsam_setexec && !dmm->jetsam_band &&
		    (cur_dmm->memlimit_active_mb || cur_dmm->memlimit_inactive_mb)) {
			dmm->memlimit_active_mb = cur_dmm->memlimit_active_mb;
			dmm->memlimit_inactive_mb = cur_dmm->memlimit_inactive_mb;
			dmm->jetsam_band = cur_dmm->jetsam_band;
		}
	}
	if (process_type)
		dmm->process_type = process_type;
	if (task_role)
		dmm->task_role = task_role;
	if (dmm->process_type == MACHO_SPAWN_DAEMON_ADAPTIVE ||
	    dmm->process_type == MACHO_SPAWN_DAEMON_BACKGROUND) {
		err = macho_sched_check_daemon_background();
		if (err)
			goto out;
	}
	dmm->utility_clamp |= utility_clamp;
	if (dmm->process_type == MACHO_SPAWN_APP_DEFAULT ||
	    dmm->utility_clamp) {
		err = macho_sched_check_fair();
		if (err)
			goto out;
	}
	if (cpu_monitor) {
		monitor = macho_cpu_monitor_prepare();
		if (IS_ERR(monitor)) {
			err = PTR_ERR(monitor);
			monitor = NULL;
			goto out;
		}
	}
	if (db) {
		db->spawn_cpu_monitor = false;
		db->spawn_utility_clamp = false;
		db->spawn_task_role = 0;
		db->spawn_process_type = 0;
		db->spawn_bootstrap = NULL;
		db->spawn_audit = NULL;
		db->spawn_jetsam_setexec = false;
		db->recovery_spawn = false;
		db->spawn_start_suspended = false;
		db->spawn_disable_aslr = false;
		db->spawn_launch_type = 0;
		/* Native macOS accepts its platform hint, including legacy unversioned images. */
		db->spawn_platform = 0;
		db->spawn_dataless_policy = 0;
	}
	WRITE_ONCE(dp->exec_loading, true);
	if (interpreter) {
		struct macho_exec_check check = {
			.dyld_path = main->interp,
			.dyld = interpreter,
		};

		err = begin_new_exec_checked(bprm, macho_secure_exec_check, &check);
	} else {
		err = begin_new_exec(bprm);
	}
	if (err) {
		if (db) {
			db->recovery_spawn = recovery_spawn;
			db->spawn_cpu_monitor = cpu_monitor;
			db->spawn_utility_clamp = utility_clamp;
			db->spawn_task_role = task_role;
			db->spawn_process_type = process_type;
			db->spawn_bootstrap = bootstrap;
			db->spawn_audit = audit;
			db->spawn_jetsam_setexec = jetsam_setexec;
			db->spawn_start_suspended = start_suspended;
			db->spawn_disable_aslr = disable_aslr;
			db->spawn_launch_type = launch_type;
			db->spawn_platform = platform;
			db->spawn_dataless_policy = dataless_policy;
		}
		goto out;
	}

	/*
	 * Preserve task session rights across a secure dynamic exec.
	 * Its bootstrap comes from Mach IPC state or validated spawn actions.
	 */
	mm = current->mm;
	err = macho_ipc_exec(bprm->secureexec && !dmm->secure_exec ? NULL : bprm->old_mm,
			     mm, bprm->secureexec && !dmm->secure_exec ? NULL : bootstrap,
			     bprm->secureexec);
	if (!err && dmm->secure_exec) {
		macho_ipc_record_exec(mm, main->uuid, false, false, false, false,
				      MACHO_RECOVERY_SERVICE_NONE);
	} else if (!err) {
		dmm->hid_server_access = recovery_signature.entitlements &
					 BIT(MACHO_RECOVERY_HID_SERVER);
		dmm->hid_event_service_access = recovery_signature.entitlements &
						BIT(MACHO_RECOVERY_HID_EVENT_SERVICE);
		dmm->gpu_wrangler_access = recovery_signature.entitlements &
					   BIT(MACHO_RECOVERY_GPU_WRANGLER);
		dmm->bluetooth_iokit_access = recovery_signature.entitlements &
					      BIT(MACHO_RECOVERY_BLUETOOTH_IOKIT);
		dmm->display_pipe_access = recovery_signature.entitlements &
					   BIT(MACHO_RECOVERY_HID_EVENT_MONITOR);
		dmm->work_interval_access = recovery_signature.entitlements &
					    BIT(MACHO_RECOVERY_WORK_INTERVAL);
		dmm->low_space_write_access = recovery_signature.entitlements &
					      BIT(MACHO_RECOVERY_LOW_SPACE_WRITES);
		dmm->vfs_iopol_access =
			((recovery_signature.entitlements &
			  BIT(MACHO_RECOVERY_VFS_AUTHORIZED_ACCESS)) ?
			 MACHO_VFS_ENT_IGNORE_PERMISSIONS : 0) |
			((recovery_signature.entitlements &
			  BIT(MACHO_RECOVERY_VFS_SKIP_MTIME_UPDATES)) ?
			 MACHO_VFS_ENT_SKIP_MTIME_UPDATE : 0) |
			((recovery_signature.entitlements &
			  BIT(MACHO_RECOVERY_VFS_DISALLOW_RW_EVTONLY)) ?
			 MACHO_VFS_ENT_DISALLOW_RW_EVTONLY : 0) |
			((recovery_signature.entitlements &
			  BIT(MACHO_RECOVERY_VFS_SUPPORT_LONG_PATHS)) ?
			 MACHO_VFS_ENT_SUPPORT_LONG_PATHS : 0) |
			((recovery_signature.entitlements &
			  BIT(MACHO_RECOVERY_VFS_ENTITLED_RESERVE)) ?
			 MACHO_VFS_ENT_ENTITLED_RESERVE : 0);
		dmm->identitysvc_access = recovery_signature.entitlements &
					  BIT(MACHO_RECOVERY_IDENTITYSVC);
		dmm->event_monitor_access = recovery_signature.entitlements &
					    BIT(MACHO_RECOVERY_EVENT_MONITOR);
		macho_ipc_record_exec(mm, main->uuid, record_event,
				      system_mount_authority, recovery_image, recovery_proxy,
				      recovery_signature.service_receiver);
	}
	if (!err && audit)
		macho_audit_session_install(audit);

	set_personality_64bit();
	if (disable_aslr && !bprm->secureexec)
		current->personality |= ADDR_NO_RANDOMIZE;
	if (!(current->personality & ADDR_NO_RANDOMIZE) && READ_ONCE(randomize_va_space))
		current->flags |= PF_RANDOMIZE;
	macho_cred_exec(true);
	setup_new_exec(bprm);
	if (err)
		goto out;
	if (dmm->secure_exec) {
		err = macho_secure_stdio();
		if (err)
			goto out;
	}

	/*
	 * Move the top-down mmap window below the shared cache while keeping
	 * the randomized displacement selected by arch_pick_mmap_layout().
	 */
	if (mm_flags_test(MMF_TOPDOWN, current->mm))
		current->mm->mmap_base -= DEFAULT_MAP_WINDOW - MACHO_SHARED_REGION_START;

	/* XNU leaves 1 GiB plus a 1 MiB red zone above the downward-growing stack. */
	if (main->stacksize) {
		unsigned long req_stack = PAGE_ALIGN(min_t(u64, main->stacksize,
							   ULONG_MAX - PAGE_SIZE));

		task_lock(current->group_leader);
		if (req_stack > current->signal->rlim[RLIMIT_STACK].rlim_cur)
			current->signal->rlim[RLIMIT_STACK].rlim_cur =
				min(req_stack,
				    current->signal->rlim[RLIMIT_STACK].rlim_max);
		task_unlock(current->group_leader);
	}
	stack_top = randomize_stack_top(MACHO_SHARED_REGION_START - SZ_1G - SZ_1M);
	if (mm_flags_test(MMF_TOPDOWN, current->mm) && stack_top > SZ_128M)
		current->mm->mmap_base = min(current->mm->mmap_base,
					     round_down(stack_top, PAGE_SIZE) - SZ_128M);
	err = setup_arg_pages(bprm, stack_top, EXSTACK_DISABLE_X);
	if (err)
		goto out;
	if (main->high >= bprm->p) {
		err = -ENOEXEC;
		goto out;
	}

	slide = map_macho_image(bprm->file, main, main->low, false);
	if (slide < 0) {
		err = slide;
		goto out;
	}
	err = map_macho_commpage(current->mm);
	if (err)
		goto out;
	/* Finalize the empty record for images that have no dynamic linker. */
	dmm->dyld_info_final = !interp;
	entry = main->entry;
	if (interp) {
		slide = map_macho_image(interpreter, interp, main->high, true);
		if (slide < 0) {
			err = slide;
			goto out;
		}
		entry = interp->entry + slide;
		if (interp->dyld_info_size) {
			dmm->dyld_info_address = interp->dyld_info_address + slide;
			dmm->dyld_info_size = interp->dyld_info_size;
		}
		exec_path = strndup_user((char __user *)bprm->exec, PATH_MAX);
		if (IS_ERR(exec_path)) {
			err = PTR_ERR(exec_path);
			exec_path = NULL;
			goto out;
		}
	}

	err = create_macho_stack(bprm, main->text, exec_path);
	if (err)
		goto out;

	mm = current->mm;
	mm->start_code = main->text;
	mm->end_code = main->text + main->text_filesize;
	mm->start_brk = mm->brk = main->high;
	mm->start_stack = bprm->p;
	/* An ordinary exec clears the prior image's credential history. Keep
	 * host secure-exec restrictions visible to Darwin userspace as well.
	 */
	WRITE_ONCE(dp->sugid, bprm->secureexec ||
		   !uid_eq(old_euid, current_euid()) || !gid_eq(old_egid, current_egid()));
	dmm->platform = main->platform ?: platform;
	dmm->sdk = main->sdk;
	dmm->file_start = main->slice.start;
	dmm->signing_metadata = main->signing_metadata || amfi_signed;
	macho_sandbox_entitlements_free(dmm->sandbox_entitlements);
	dmm->sandbox_entitlements = platform_signature.sandbox_entitlements;
	platform_signature.sandbox_entitlements = NULL;
	dmm->platform_binary = platform_binary;
	dmm->cs_restricted = restricted;
	macho_amfi_mm_sync_exec_policy(mm, platform_binary, restricted);
	DO_ONCE_SLEEPABLE(darwin_enable_x86_syscalls);
	smp_store_release(&dmm->macho, true);
	macho_quarantine_bprm_commit(bprm);
	macho_responsibility_bprm_commit(bprm);
	darwin_finish_exec_loading(dp);
#ifdef CONFIG_X86
	/* The ABI switch happens after exec installed this mm on the CPU. */
	scoped_guard(irqsave)
		cr4_update_umip();
#endif
	dmm->verity_lv = verity_cred && macho_lv_same_creds(verity_cred, current_cred());
	dmm->unsigned_lv = interp && !bprm->secureexec &&
			   !main->signing_metadata && !interp->signing_metadata &&
			   !macho_file_has_setid(bprm->file) &&
			   !macho_file_has_setid(interpreter) &&
			   macho_lv_unprivileged();
	set_binfmt(&macho_format);

	WRITE_ONCE(dt->cancel_flags, 0);
	/* Take the entry PC from the load command and initialize clean registers. */
	regs = current_pt_regs();
	memset(regs, 0, offsetof(struct pt_regs, orig_ax));
	finalize_exec(bprm);
	start_thread(regs, entry, bprm->p);
	macho_dataless_exec(spawned, dataless_policy);
	/* Queue the stop before NOTE_EXEC exposes the image to its launcher. SIGCONT
	 * can then consume either the pending stop or the completed group stop.
	 */
	if (start_suspended)
		macho_signal_spawn_stop();
	macho_signal_exec_stop();
	macho_ipc_restore_watch_qos(current->mm);
	if (monitor) {
		macho_cpu_monitor_commit(monitor);
		monitor = NULL;
	}
out:
	darwin_finish_exec_loading(dp);
	macho_sandbox_entitlements_free(platform_signature.sandbox_entitlements);
	macho_cpu_monitor_put(monitor);
	if (verity_cred)
		put_cred(verity_cred);
	if (interpreter) {
		exe_file_allow_write_access(interpreter);
		fput(interpreter);
	}
	kfree(exec_path);
	kfree(interp_alloc);
	kfree(main->interp);
	kfree(main);
	return err;
}

static struct linux_binfmt macho_format = {
	.load_binary = load_macho_binary,
};

DEFINE_STATIC_CALL_NULL(darwin_commpage_time, __darwin_update_commpage_time);

static int __init init_macho_binfmt(void)
{
	struct timespec64 boot;
	struct page *page;
	u8 *data;

	page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (page) {
		data = page_address(page);
		memcpy(data, "commpage 64-bit", sizeof("commpage 64-bit"));
		/* Revision 14 is _COMM_PAGE_THIS_VERSION for the x86_64 commpage. */
		*(u16 *)(data + MACHO_COMMPAGE_VERSION) = 14;
		/* This prototype has no Darwin kdebug tracing backend. */
		*(u32 *)(data + MACHO_COMMPAGE_KDEBUG) = 0;
		refresh_macho_commpage_host(data);
		/* Publish a valid coarse snapshot before the first mapping. */
		{
			u64 init_ns = ktime_get_raw_ns();

			((struct macho_clock *)(data + MACHO_CLOCK_OFFSET))->base_ns = init_ns;
			((struct macho_clock *)(data + MACHO_CLOCK_OFFSET))->generation = 1;
			*(u64 *)(data + MACHO_APPROX_TIME_OFFSET) = init_ns;
			data[MACHO_APPROX_TIME_SUPPORTED] = 1;
		}
		data[MACHO_COMMPAGE_KPAGE_SHIFT] = PAGE_SHIFT;
		data[MACHO_COMMPAGE_UPAGE_SHIFT] = PAGE_SHIFT;
		getboottime64(&boot);
		*(u64 *)(data + MACHO_BOOTTIME_USEC) = ktime_to_us(timespec64_to_ktime(boot));
		macho_commpage_pages[0] = page;
		smp_store_release(&macho_commpage_data, data);
		static_call_update(darwin_commpage_time, __darwin_update_commpage_time);
	}

	register_binfmt(&macho_format);
	return 0;
}
core_initcall(init_macho_binfmt);
