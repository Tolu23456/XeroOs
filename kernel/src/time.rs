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
use crate::sync::SpinLock;
use crate::thread;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// Wall-clock conversion shared by every CPU.
///
/// A tick is one 10 ms interval of the ACPI PM timer, not "one timer IRQ on
/// CPU 0". Any CPU may advance the clock when its LAPIC timer fires, and the
/// PM timer's elapsed count decides how many ticks actually passed. That keeps
/// deadlines tied to wall time even if the BSP is stuck or offline.
struct Clock {
    /// PM-timer value at the last tick boundary.
    last_pm: u32,
}

static CLOCK: SpinLock<Clock> = SpinLock::new(Clock { last_pm: 0 });

/// Calibrate the LAPIC timer and arm the first one-shot. Interrupts stay off.
pub fn init() {
    apic::init();
    let mut clock = CLOCK.lock();
    clock.last_pm = apic::pm_ticks();
    TICKS.store(0, Ordering::Relaxed);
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
    cpu.ticks.fetch_add(1, Ordering::Relaxed);

    apic::eoi();
    apic::start_one_shot_ms(apic::TICK_MS);

    let now = advance();

    // Charge the tick to the job of the thread that was interrupted. Idle is
    // not charged: it is the absence of work, not a job's share. The current
    // pointer is this CPU's own thread, so it cannot be reaped underneath us.
    let current = thread::current();
    let idle = cpu.idle.load(Ordering::Relaxed);
    if !current.is_null() && current != idle {
        // SAFETY: `current` is the live thread running on this CPU.
        unsafe { (*current).job.budget().charge_cpu_tick(now) };
    }

    // Release any blocked IPC that has passed its deadline before choosing the
    // next thread, so a timed-out waiter becomes runnable on this tick.
    thread::check_timeouts(now);

    // Interrupt gates leave IF clear, which is exactly what `schedule` expects.
    thread::schedule();
}

/// Advance the global clock from the PM timer. Safe to call from any CPU's
/// timer interrupt: the lock serializes the read-and-add, and a late CPU
/// catches up every tick that elapsed instead of losing them.
fn advance() -> u64 {
    let per_tick = apic::pm_per_tick();

    // Read the PM timer while holding the lock. If CPUs sampled before taking
    // the lock, a slower CPU could present an older value after a faster one
    // had already advanced `last_pm`, and the unsigned subtraction would look
    // like almost a full counter wrap.
    let mut clock = CLOCK.lock();
    let now_pm = apic::pm_ticks();
    let elapsed = now_pm.wrapping_sub(clock.last_pm) & 0x00FF_FFFF;
    if elapsed >= per_tick {
        let steps = (elapsed / per_tick) as u64;
        clock.last_pm = clock
            .last_pm
            .wrapping_add((steps * per_tick as u64) as u32)
            & 0x00FF_FFFF;
        TICKS.fetch_add(steps, Ordering::Relaxed);
    }
    drop(clock);
    TICKS.load(Ordering::Relaxed)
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
