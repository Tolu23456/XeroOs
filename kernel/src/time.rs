//! Time and the timer interrupt.
//!
//! M2 runs a single one-shot LAPIC timer that re-arms itself. This is the
//! skeleton of a tickless kernel: the interrupt handler decides the next
//! deadline. A deadline queue replaces the fixed interval when scheduling
//! arrives.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::x86_64::apic;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// Start the timer, enable interrupts, and prove a tick arrives.
pub fn init() {
    apic::init();
    crate::arch::x86_64::enable_interrupts();
    self_test();
}

/// Called from the interrupt dispatcher for the timer vector.
pub fn on_timer_tick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    apic::eoi();
    apic::start_one_shot_ms(apic::TICK_MS);
}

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
        if apic::pm_ticks().wrapping_sub(start) > timeout {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}
