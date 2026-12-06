//! Time and the timer interrupt.
//!
//! The LAPIC timer is one-shot and re-arms itself. Each tick advances the
//! global and per-CPU counters, acknowledges the interrupt, arms the next
//! deadline, and asks the scheduler for a new thread. This is the tickless
//! skeleton: the handler chooses the next deadline; a deadline queue replaces
//! the fixed interval when sleeping arrives.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::x86_64::apic;
use crate::cpu;
use crate::thread;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// Calibrate the LAPIC timer and arm the first one-shot. Interrupts stay off.
pub fn init() {
    apic::init();
}

/// Enable interrupts and prove a tick arrives. The scheduler must already be
/// initialized so the timer can preempt the boot thread safely.
pub fn start() {
    crate::arch::x86_64::enable_interrupts();
    self_test();
}

/// Called from the interrupt dispatcher for the timer vector.
pub fn on_timer_tick() {
    let cpu = cpu::current();
    let cpu_id = cpu.id.load(Ordering::Relaxed);
    cpu.ticks.fetch_add(1, Ordering::Relaxed);
    // Only the BSP advances the global clock. Every CPU has its own timer at
    // the same interval, so counting every CPU's ticks would make the global
    // clock run at N times wall speed. Deadlines are expressed in these ticks,
    // so they must match wall time on a machine with any number of CPUs.
    if cpu_id == 0 {
        TICKS.fetch_add(1, Ordering::Relaxed);
    }

    apic::eoi();
    apic::start_one_shot_ms(apic::TICK_MS);

    // Release any blocked IPC that has passed its deadline before choosing the
    // next thread, so a timed-out waiter becomes runnable on this tick.
    thread::check_timeouts(TICKS.load(Ordering::Relaxed));

    // Interrupt gates leave IF clear, which is exactly what `schedule` expects.
    thread::schedule();
}

/// Global tick count since boot.
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

fn self_test() {
    let start = ticks();
    let ok = wait_ticks(3);
    assert!(ok, "timer self-test: no ticks");
    println!("    timer  : ok ({} ticks)", ticks() - start);
}

fn wait_ticks(count: u64) -> bool {
    let target = ticks() + count;
    let start = apic::pm_ticks();
    let timeout = (apic::PM_FREQ * 2) as u32; // two seconds

    while ticks() < target {
        if apic::pm_elapsed(start) > timeout {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}
