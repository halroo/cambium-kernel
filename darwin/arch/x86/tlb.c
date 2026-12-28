// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin x86-64 shared-region submap ASID/TLB generation tracking,
 * cross-CPU IPI TLB shootdown, and per-mm CR4.UMIP toggling.
 */
#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/irqflags.h>
#include <linux/macho_memory.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mmu_context.h>
#include <linux/percpu.h>
#include <linux/smp.h>
#include <asm/cpufeature.h>
#include <asm/mmu_context.h>
#include <asm/tlbflush.h>

static atomic64_t macho_submap_tlb_gen = ATOMIC64_INIT(0);
static DEFINE_PER_CPU(u64, macho_cpu_submap_tlb_gen);
static DEFINE_PER_CPU(bool, macho_cpu_submap_active);

static atomic64_t macho_submap_tlb_pending = ATOMIC64_INIT(0);
static atomic64_t macho_submap_tlb_flushed = ATOMIC64_INIT(0);

static bool macho_cpu_submap_tlb_stale(void)
{
	return unlikely(this_cpu_read(macho_cpu_submap_tlb_gen) !=
			atomic64_read(&macho_submap_tlb_gen));
}

void darwin_x86_sync_submap_asids(bool keep_loaded)
{
	u64 gen = atomic64_read(&macho_submap_tlb_gen);

	if (likely(this_cpu_read(macho_cpu_submap_tlb_gen) == gen))
		return;
	x86_tlb_clear_dyn_asids(keep_loaded);
	this_cpu_write(macho_cpu_submap_tlb_gen, gen);
}

void darwin_x86_activate_submap(struct mm_struct *next)
{
	struct cache_snapshot *snap = next != &init_mm ?
		READ_ONCE(darwin_mm_ro(next)->shared_snapshot) : NULL;

	if (snap) {
		struct mm_struct *submap = macho_shared_snapshot_mm(snap);

		this_cpu_write(macho_cpu_submap_active, true);
		if (submap)
			lru_gen_use_mm_if_idle(submap);
	}
}

/*
 * Returns:
 *   0  - submap TLB generation is current; proceed with normal tlb_gen check
 *   1  - stale ASIDs synced and current loaded mm needs no reload; return early
 *  -1  - stale ASIDs synced and current loaded mm must flush/reload CR3
 */
int darwin_x86_submap_same_mm(struct mm_struct *next, u16 prev_asid, u64 next_tlb_gen)
{
	if (likely(!macho_cpu_submap_tlb_stale()))
		return 0;

	darwin_x86_sync_submap_asids(true);
	if (READ_ONCE(darwin_mm_ro(next)->shared_snapshot) ||
	    this_cpu_read(cpu_tlbstate.ctxs[prev_asid].tlb_gen) != next_tlb_gen)
		return -1;
	return 1;
}

void darwin_x86_finish_submap_switch(struct mm_struct *next)
{
	this_cpu_write(macho_cpu_submap_active,
		       next != &init_mm &&
		       READ_ONCE(darwin_mm_ro(next)->shared_snapshot));
}

/*
 * Darwin x86_64 libraries execute SIDT in user mode to read the CPU number
 * encoded in the IDT limit. With UMIP set every such read traps into the
 * kernel for emulation, and the emulated limit does not carry the number.
 * Run Darwin address spaces with UMIP clear; SIDT then reports the fixed
 * read-only cpu_entry_area IDT and its per-CPU limit (see load_cpu_idt()).
 */
void darwin_x86_cr4_update_umip_mm(struct mm_struct *mm)
{
	if (!cpu_feature_enabled(X86_FEATURE_UMIP))
		return;
	if (darwin_mm_is_macho(mm))
		cr4_clear_bits_irqsoff(X86_CR4_UMIP);
	else
		cr4_set_bits_irqsoff(X86_CR4_UMIP);
}

/* Reevaluate after the current address space switches to the Darwin ABI. */
void cr4_update_umip(void)
{
	lockdep_assert_irqs_disabled();
	darwin_x86_cr4_update_umip_mm(this_cpu_read(cpu_tlbstate.loaded_mm));
}

static void do_flush_macho_submap_tlb(void *info)
{
	struct mm_struct *loaded_mm = this_cpu_read(cpu_tlbstate.loaded_mm);

	darwin_x86_sync_submap_asids(true);
	if (loaded_mm == &init_mm || loaded_mm == LOADED_MM_SWITCHING ||
	    !READ_ONCE(darwin_mm_ro(loaded_mm)->shared_snapshot))
		return;
	if (this_cpu_read(cpu_tlbstate_shared.is_lazy)) {
		switch_mm_irqs_off(NULL, &init_mm, NULL);
		return;
	}
	flush_tlb_local();
}

static void macho_flush_submap_tlb(void)
{
	cpumask_t mask;
	int cpu, me;

	atomic64_inc_return(&macho_submap_tlb_gen);
	me = get_cpu();
	local_irq_disable();
	do_flush_macho_submap_tlb(NULL);
	local_irq_enable();

	cpumask_clear(&mask);
	for_each_online_cpu(cpu) {
		if (cpu == me)
			continue;
		if (!READ_ONCE(per_cpu(macho_cpu_submap_active, cpu)))
			continue;
		if (READ_ONCE(per_cpu(cpu_tlbstate_shared.is_lazy, cpu)))
			continue;
		if (READ_ONCE(per_cpu(cpu_tlbstate.loaded_mm, cpu)) == &init_mm)
			continue;
		cpumask_set_cpu(cpu, &mask);
	}
	if (!cpumask_empty(&mask))
		smp_call_function_many(&mask, do_flush_macho_submap_tlb, NULL, 1);
	put_cpu();
}

bool darwin_x86_flush_submap_mm(struct mm_struct *mm)
{
	if (likely(!darwin_mm_ro(mm)->shared_submap))
		return false;
	if (atomic_read(&mm->mm_users) > 0)
		macho_flush_submap_tlb();
	return true;
}

void macho_submap_note_tlb_unmap(void)
{
	atomic64_inc(&macho_submap_tlb_pending);
}

void macho_submap_flush_tlb_pending(void)
{
	s64 pending = atomic64_read(&macho_submap_tlb_pending);
	s64 flushed = atomic64_read(&macho_submap_tlb_flushed);

	if (likely(pending <= flushed))
		return;
	macho_flush_submap_tlb();
	while (pending > flushed &&
	       !atomic64_try_cmpxchg(&macho_submap_tlb_flushed, &flushed, pending))
		;
}
