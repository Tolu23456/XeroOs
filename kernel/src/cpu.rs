//! Per-CPU state.
//!
//! Every CPU owns one `PerCpu` in a fixed array. The address of the active
//! entry is kept in `IA32_GS_BASE`, so `current()` is one `rdmsr` and works from
//! interrupt context without a lock. Fields that are written by another CPU
//! (bring-up) are atomics; the run queue has its own spinlock.

use alloc::collections::VecDeque;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::sync::SpinLock;
use crate::thread::Thread;

pub const MAX_CPUS: usize = 8;

/// `IA32_GS_BASE`: base of the GS segment for the active mode.
const IA32_GS_BASE: u32 = 0xC000_0101;
/// `IA32_KERNEL_GS_BASE`: the kernel base parked while user mode runs.
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

#[repr(C, align(64))]
pub struct PerCpu {
    /// Self-pointer at offset 0 so `current()` is one `gs:[0]` load instead of
    /// an `rdmsr` on every tick and context switch.
    pub self_ptr: AtomicPtr<PerCpu>,
    /// Full PML4 for ring 0. The KPTI entry stub loads it from `gs:[8]`.
    pub kcr3: AtomicU64,
    /// KPTI PML4 for ring 3. The exit stub loads it from `gs:[16]`.
    pub ucr3: AtomicU64,
    pub id: AtomicU32,
    pub apic_id: AtomicU32,
    /// The thread currently executing on this CPU.
    pub current: AtomicPtr<Thread>,
    /// The fallback thread that halts when the run queue is empty.
    pub idle: AtomicPtr<Thread>,
    /// A dead thread whose stack and record can be freed once another thread
    /// runs on this CPU. Set by `thread_exit`/`start_cpu`, drained by the
    /// scheduler. Threads are pinned, so the reaper runs on the same CPU.
    pub reap: AtomicPtr<Thread>,
    pub run_queue: SpinLock<VecDeque<usize>>,
    pub ticks: AtomicU64,
    pub switches: AtomicU64,
    pub online: AtomicBool,
    /// A reschedule IPI is in flight or pending; coalesces wakeups.
    pub resched_pending: AtomicBool,
    /// Kernel stack top loaded by the `syscall` entry stub. Updated on every
    /// context switch so it always names the running thread's stack.
    pub syscall_rsp: AtomicU64,
    /// Scratch slot holding the user RSP while the entry stub switches stacks.
    pub syscall_scratch: AtomicU64,
}

impl PerCpu {
    const fn new() -> Self {
        Self {
            self_ptr: AtomicPtr::new(core::ptr::null_mut()),
            kcr3: AtomicU64::new(0),
            ucr3: AtomicU64::new(0),
            id: AtomicU32::new(0),
            apic_id: AtomicU32::new(0),
            current: AtomicPtr::new(core::ptr::null_mut()),
            idle: AtomicPtr::new(core::ptr::null_mut()),
            reap: AtomicPtr::new(core::ptr::null_mut()),
            run_queue: SpinLock::new(VecDeque::new()),
            ticks: AtomicU64::new(0),
            switches: AtomicU64::new(0),
            online: AtomicBool::new(false),
            resched_pending: AtomicBool::new(false),
            syscall_rsp: AtomicU64::new(0),
            syscall_scratch: AtomicU64::new(0),
        }
    }
}

static CPUS: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];

// The KPTI stubs in `build.rs` address these fields directly.
const _: () = assert!(core::mem::offset_of!(PerCpu, kcr3) == 8);
const _: () = assert!(core::mem::offset_of!(PerCpu, ucr3) == 16);

/// Offsets used by the `syscall` entry stub.
pub const SYSCALL_RSP_OFFSET: usize = core::mem::offset_of!(PerCpu, syscall_rsp);
pub const SYSCALL_SCRATCH_OFFSET: usize = core::mem::offset_of!(PerCpu, syscall_scratch);

/// Point this CPU's GS base at its `PerCpu` and record its identity.
pub fn init(id: usize) -> &'static PerCpu {
    assert!(id < MAX_CPUS, "cpu id {id} out of range");
    let cpu = &CPUS[id];
    cpu.id.store(id as u32, Ordering::Relaxed);
    let kernel_root = crate::memory::pml4_phys() as u64;
    cpu.kcr3.store(kernel_root, Ordering::Relaxed);
    cpu.ucr3.store(kernel_root, Ordering::Relaxed);
    cpu.self_ptr
        .store(cpu as *const PerCpu as *mut PerCpu, Ordering::Relaxed);
    // SAFETY: the address is a live static and this runs on the CPU it names.
    // In kernel mode GS points at `cpu`; `swapgs` parks the user base here.
    unsafe {
        crate::arch::x86_64::wrmsr(IA32_GS_BASE, cpu as *const PerCpu as u64);
        crate::arch::x86_64::wrmsr(IA32_KERNEL_GS_BASE, 0);
    }
    // `gs:0` is valid from here on, so the frame allocator can use this CPU's
    // magazine instead of the global bitmap.
    crate::memory::enable_local_cache();
    cpu
}

/// The `PerCpu` of the calling CPU.
pub fn current() -> &'static PerCpu {
    let ptr: *const PerCpu;
    // SAFETY: every CPU installs a valid self-pointer at GS:0 before using it.
    unsafe {
        asm!(
            "mov {}, gs:[0]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags)
        );
        &*ptr
    }
}

pub fn by_id(id: usize) -> &'static PerCpu {
    &CPUS[id]
}

pub fn online_count() -> usize {
    CPUS.iter()
        .filter(|cpu| cpu.online.load(Ordering::Acquire))
        .count()
}

/// Total context switches across all CPUs.
pub fn total_switches() -> u64 {
    CPUS.iter()
        .map(|cpu| cpu.switches.load(Ordering::Relaxed))
        .sum()
}
