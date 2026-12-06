//! Kernel threads and the per-CPU round-robin scheduler.
//!
//! Every CPU has its own run queue. The timer interrupt calls `schedule`, which
//! requeues the running thread and switches to the next ready one; a thread can
//! also give up the CPU with `yield_now`. Threads are pinned to the CPU that
//! created them in M3; load balancing comes later.
//!
//! Stacks come from the kernel heap for now. That is enough for the handful of
//! threads M3 creates and keeps the allocator work out of the scheduler. A
//! dedicated stack arena replaces it when thread destruction arrives.

use alloc::alloc::{alloc, Layout};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::arch::x86_64::context::{switch_context, Context};
use crate::cpu;

pub const STACK_SIZE: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Ready = 0,
    Running = 1,
    #[allow(dead_code)]
    Blocked = 2,
    Dead = 3,
}

#[allow(dead_code)]
pub struct Thread {
    /// Saved callee-saved registers and stack pointer. Written by the assembly
    /// switch on the owning CPU.
    pub context: Context,
    pub id: u64,
    pub name: &'static str,
    pub state: AtomicU8,
    /// Base of the heap-allocated stack, or 0 for the boot context.
    pub stack: usize,
    pub stack_layout: Option<Layout>,
    pub cpu: AtomicU32,
    pub switches: AtomicU64,
}

// SAFETY: a `Thread` is owned by exactly one CPU at a time. The scheduler
// transfers ownership under the run-queue lock, and the context itself is only
// touched by the CPU currently running the thread.
unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn create(cpu_id: usize, name: &'static str, entry: extern "C" fn(usize) -> !, arg: usize) -> *mut Thread {
    let layout = Layout::from_size_align(STACK_SIZE, 16).expect("invalid stack layout");
    // SAFETY: the layout has a non-zero size.
    let stack = unsafe { alloc(layout) };
    assert!(!stack.is_null(), "thread: out of memory for a stack");

    let stack_top = stack as usize + STACK_SIZE;
    let context = Context::for_thread(entry as usize, arg, stack_top);

    let thread = Box::new(Thread {
        context,
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        name,
        state: AtomicU8::new(State::Ready as u8),
        stack: stack as usize,
        stack_layout: Some(layout),
        cpu: AtomicU32::new(cpu_id as u32),
        switches: AtomicU64::new(0),
    });

    Box::into_raw(thread)
}

/// Create the boot thread and this CPU's idle thread. Interrupts must still be
/// disabled: the timer must not call `schedule` before `current` is valid.
pub fn init() {
    let cpu = cpu::init(0);
    cpu.online.store(true, Ordering::Release);

    // The currently executing boot stack becomes a real thread so the timer can
    // preempt it safely. It exits once the scheduler is started.
    let boot = Box::new(Thread {
        context: Context::zeroed(),
        id: 0,
        name: "boot",
        state: AtomicU8::new(State::Running as u8),
        stack: 0,
        stack_layout: None,
        cpu: AtomicU32::new(0),
        switches: AtomicU64::new(0),
    });
    cpu.current.store(Box::into_raw(boot), Ordering::Relaxed);

    let idle = create(0, "idle", idle_entry, 0);
    cpu.idle.store(idle, Ordering::Relaxed);
}

/// Prepare a non-boot CPU: create its idle thread. `cpu::init` must already have
/// installed this CPU's GS base.
pub fn init_cpu(cpu_id: usize) {
    let cpu = cpu::by_id(cpu_id);
    let idle = create(cpu_id, "idle", idle_entry, 0);
    cpu.idle.store(idle, Ordering::Relaxed);
}

/// Spawn a thread on the calling CPU.
pub fn spawn(name: &'static str, entry: extern "C" fn(usize) -> !, arg: usize) -> *mut Thread {
    let cpu = cpu::current();
    spawn_on(cpu.id.load(Ordering::Relaxed) as usize, name, entry, arg)
}

/// Spawn a thread on a specific CPU's run queue.
///
/// The target CPU is not interrupted; it notices the new thread on its next
/// timer tick. That is enough for M3 and avoids an IPI path before the
/// scheduler has one.
pub fn spawn_on(
    cpu_id: usize,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
) -> *mut Thread {
    let thread = create(cpu_id, name, entry, arg);
    cpu::by_id(cpu_id)
        .run_queue
        .lock()
        .push_back(thread as usize);
    thread
}

/// Give up the CPU for one scheduling round.
pub fn yield_now() {
    let flags = crate::arch::x86_64::save_and_disable_interrupts();
    schedule();
    // SAFETY: `flags` came from this CPU and we are back on the same stack.
    unsafe { crate::arch::x86_64::restore_interrupts(flags) };
}

/// Round-robin scheduling step. Must be called with interrupts disabled.
///
/// When the running thread is preempted, its entire interrupt handler frame is
/// left on its stack; switching back resumes inside the handler and `iretq`
/// returns to the interrupted code.
pub fn schedule() {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    let prev = cpu.current.load(Ordering::Relaxed);
    if prev.is_null() {
        return;
    }

    // SAFETY: `prev` is a live thread owned by this CPU.
    let prev_state = unsafe { (*prev).state.load(Ordering::Relaxed) };
    let idle = cpu.idle.load(Ordering::Relaxed);

    let next = {
        // `schedule` already disabled interrupts on this CPU.
        let mut queue = cpu.run_queue.lock_no_irq();
        if prev_state == State::Running as u8 && prev != idle {
            // SAFETY: as above.
            unsafe { (*prev).state.store(State::Ready as u8, Ordering::Relaxed) };
            queue.push_back(prev as usize);
        }
        queue.pop_front()
    };

    let next = match next {
        Some(addr) => addr as *mut Thread,
        None => idle,
    };
    if next.is_null() {
        return;
    }

    if next == prev {
        // SAFETY: as above.
        unsafe { (*prev).state.store(State::Running as u8, Ordering::Relaxed) };
        return;
    }

    // SAFETY: both pointers are live threads; the run-queue lock is released.
    unsafe {
        (*next).state.store(State::Running as u8, Ordering::Relaxed);
        (*next).switches.fetch_add(1, Ordering::Relaxed);
        (*prev).switches.fetch_add(1, Ordering::Relaxed);
        cpu.current.store(next, Ordering::Relaxed);
        cpu.switches.fetch_add(1, Ordering::Relaxed);
        switch_context(
            core::ptr::addr_of_mut!((*prev).context),
            core::ptr::addr_of!((*next).context),
        );
    }
}

/// Abandon the boot context and enter this CPU's idle thread. Never returns.
pub fn start_cpu() -> ! {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    let prev = cpu.current.load(Ordering::Relaxed);
    if !prev.is_null() {
        // SAFETY: the boot context is live but about to be abandoned.
        unsafe { (*prev).state.store(State::Dead as u8, Ordering::Relaxed) };
    }

    let idle = cpu.idle.load(Ordering::Relaxed);
    assert!(!idle.is_null(), "start_cpu: no idle thread");

    // SAFETY: `idle` is a fresh thread created by `init`/`init_cpu`.
    unsafe {
        (*idle).state.store(State::Running as u8, Ordering::Relaxed);
    }
    cpu.current.store(idle, Ordering::Relaxed);

    let mut boot = Context::zeroed();
    // SAFETY: switching to a brand-new context; the old one is discarded.
    unsafe {
        switch_context(
            &mut boot as *mut Context,
            core::ptr::addr_of!((*idle).context),
        );
    }
    unreachable!("idle thread returned to start_cpu")
}

/// Terminate the calling thread.
pub fn exit() -> ! {
    thread_exit()
}

/// Called by the trampoline if a thread entry function ever returns.
#[no_mangle]
pub extern "C" fn thread_exit() -> ! {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    let prev = cpu.current.load(Ordering::Relaxed);
    if !prev.is_null() {
        // SAFETY: the current thread is live.
        unsafe { (*prev).state.store(State::Dead as u8, Ordering::Relaxed) };
    }

    schedule();
    // A dead thread is never requeued; reaching here would be a scheduler bug.
    crate::arch::x86_64::halt_loop()
}

extern "C" fn idle_entry(_arg: usize) -> ! {
    loop {
        // SAFETY: `hlt` at CPL0 waits for the next interrupt.
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
