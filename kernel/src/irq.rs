//! IRQ lines and their routing to domains.
//!
//! A driver does not receive a separate interrupt capability: a `DeviceGrant`
//! owns the line for its function, so the device handle carries both the MMIO
//! authority and the authority to wait for the device's interrupts. A driver
//! waits with `SYS_IRQ_WAIT`; the dispatcher increments the line's counter,
//! acknowledges the controller, and wakes every waiter.
//!
//! Hardware routing goes through the I/O APIC. A device line is programmed
//! masked and is unmasked only when a driver first waits on it, so an
//! unclaimed device cannot deliver into a vector before a waiter exists. The
//! software self-test uses local self-IPIs on the same vector path, so the
//! wait/wake side is exercised even on a machine with no device assigned yet.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::x86_64::apic;
use crate::arch::x86_64::ioapic;
use crate::sync::SpinLock;
use crate::thread::{self, Thread};

/// First vector reserved for device interrupts. `0x40..=0x42` belong to the
/// timer, TLB shootdown, and reschedule IPIs; `0x80` is the syscall gate.
pub const VECTOR_FIRST: u64 = 0x50;
/// Last vector reserved for device interrupts.
pub const VECTOR_LAST: u64 = 0x5F;
/// Vector used by the self-test.
const TEST_VECTOR: u64 = 0x50;
/// GSI used by the I/O APIC read-back check. It is left masked.
const TEST_GSI: u32 = 9;
/// Software-only line the ring-3 device probe waits on. It has no I/O APIC
/// entry; the firer kicks it with a local self-IPI. The GSI is deliberately
/// above every controller entry the test machines expose, so it cannot shadow a
/// real device line.
const GRANT_TEST_VECTOR: u64 = 0x5F;
const GRANT_TEST_GSI: u32 = 0xFE;

pub struct IrqLine {
    vector: u8,
    gsi: u32,
    fired: AtomicU64,
    waiters: SpinLock<Vec<*mut Thread>>,
    /// True when `gsi` has an I/O APIC redirection entry that must be unmasked
    /// for a wait. Software lines leave this false.
    hardware: bool,
    /// True while a hardware line is unmasked for a waiter. `dispatch` clears
    /// it after masking the line, and `wait` sets it again before blocking.
    armed: AtomicBool,
}

// SAFETY: waiter pointers are only dereferenced while the waiter list lock is
// held, and a thread stays alive while it is parked in that list.
unsafe impl Send for IrqLine {}
// SAFETY: the only unsynchronized state is the waiter list, which the lock
// protects; `fired` is atomic.
unsafe impl Sync for IrqLine {}

#[allow(dead_code)] // Driver-facing accessors; used by the first device server.
impl IrqLine {
    pub fn vector(&self) -> u8 {
        self.vector
    }

    pub fn gsi(&self) -> u32 {
        self.gsi
    }

    /// Number of interrupts observed on this line.
    pub fn fired(&self) -> u64 {
        self.fired.load(Ordering::Acquire)
    }
}

static ROUTES: SpinLock<Vec<Arc<IrqLine>>> = SpinLock::new(Vec::new());
static IRQ_DONE: AtomicBool = AtomicBool::new(false);

/// Install a vector for `gsi`, reusing an existing line if the pair matches.
pub fn route(gsi: u32, vector: u8) -> Option<Arc<IrqLine>> {
    if !(VECTOR_FIRST..=VECTOR_LAST).contains(&(vector as u64)) {
        return None;
    }

    let mut routes = ROUTES.lock();
    if let Some(line) = routes
        .iter()
        .find(|line| line.vector == vector || line.gsi == gsi)
    {
        return if line.vector == vector && line.gsi == gsi {
            Some(line.clone())
        } else {
            None
        };
    }

    let line = Arc::new(IrqLine {
        vector,
        gsi,
        fired: AtomicU64::new(0),
        waiters: SpinLock::new(Vec::new()),
        hardware: false,
        armed: AtomicBool::new(false),
    });
    routes.push(line.clone());
    Some(line)
}

/// Claim a hardware GSI for a device grant.
///
/// Reuses the line already routed for `gsi`, otherwise takes the next free
/// device vector and programs the I/O APIC entry masked. The returned line is
/// unmasked by the first `wait`, not here. Returns `None` when the controller
/// is not present yet or the GSI has no redirection entry, so a grant built
/// before IRQ init simply has no interrupt rather than a route that can never
/// fire.
pub fn route_device(gsi: u32) -> Option<Arc<IrqLine>> {
    if gsi == 0 || gsi == 0xFF || !ioapic::present() {
        return None;
    }

    let mut routes = ROUTES.lock();
    if let Some(line) = routes
        .iter()
        .find(|line| line.hardware && line.gsi == gsi)
    {
        return Some(line.clone());
    }

    let vector = ((VECTOR_FIRST + 1)..=VECTOR_LAST)
        .find(|vector| !routes.iter().any(|line| line.vector as u64 == *vector))?
        as u8;
    if !ioapic::route_masked(gsi, vector, apic::id()) {
        return None;
    }

    let line = Arc::new(IrqLine {
        vector,
        gsi,
        fired: AtomicU64::new(0),
        waiters: SpinLock::new(Vec::new()),
        hardware: true,
        armed: AtomicBool::new(false),
    });
    routes.push(line.clone());
    Some(line)
}

/// A software line for the ring-3 device probe. It is created once and shares
/// the normal dispatcher and wait path.
pub fn grant_test_line() -> Arc<IrqLine> {
    route(GRANT_TEST_GSI, GRANT_TEST_VECTOR as u8).expect("irq: grant test line")
}

/// Mask a hardware line and require the next wait to re-arm it. Called when a
/// device capability is revoked so a torn-down driver cannot leave an
/// interrupt firing into a vector it no longer owns.
pub fn disarm(line: &IrqLine) {
    if line.hardware {
        line.armed.store(false, Ordering::Release);
        ioapic::mask(line.gsi);
    }
}

fn lookup(vector: u64) -> Option<Arc<IrqLine>> {
    ROUTES
        .lock()
        .iter()
        .find(|line| line.vector as u64 == vector)
        .cloned()
}

/// Called from the interrupt dispatcher for a device vector. The caller has
/// already switched to the kernel root and cleared `IF`.
pub fn dispatch(vector: u64) {
    let line = lookup(vector);
    apic::eoi();
    let Some(line) = line else {
        return;
    };

    if line.hardware {
        // A PCI INTx line stays asserted until the driver reads the device's
        // ISR. Mask here so a level entry cannot storm while the woken driver
        // runs; the driver's next `wait` unmasks and re-evaluates the line.
        line.armed.store(false, Ordering::Release);
        ioapic::mask(line.gsi);
    }

    line.fired.fetch_add(1, Ordering::Release);
    let mut waiters = line.waiters.lock();
    // Keep the waiter-list lock through each wake. `wake` does not acquire this
    // lock; it only removes the thread from BLOCKED and enqueues it. The waiter
    // cannot finish its syscall's list cleanup and be reaped until it can take
    // this lock, and the pointer is removed before wake can make it runnable.
    // This closes the detach-then-wake lifetime gap without allocating or
    // retaining raw pointers beyond the protected list operation.
    while let Some(waiter) = waiters.pop() {
        // SAFETY: the live waiter remains protected by the list lock until it is
        // removed immediately above and `wake` finishes using the pointer.
        unsafe { thread::wake(waiter) };
    }
}

/// Block until at least one interrupt arrives after this call begins.
///
/// `deadline` is an absolute timer tick, as produced by
/// `thread::deadline_after_ms`.
pub fn wait(line: &IrqLine, deadline: u64) -> Result<u64, u64> {
    let mut first = true;
    loop {
        let current = thread::current();
        let mut waiters = line.waiters.lock();
        // Register before blocking, and read the counter under the same lock.
        // An interrupt that arrives after this point either wakes us or makes
        // the counter differ when we look again.
        let start = line.fired.load(Ordering::Acquire);
        // SAFETY: `current` is the calling thread, which is running now.
        if !unsafe { thread::block_until(current, deadline) } {
            return Err(crate::job::EKILLED);
        }
        waiters.push(current);
        if first {
            first = false;
            if line.hardware {
                // Arm only after the waiter is registered. A level line that is
                // still asserted delivers the moment it is unmasked; doing that
                // before registration would let dispatch drain the interrupt
                // with nobody on the list, and the waiter would then sleep with
                // `fired` already advanced. Syscall entry clears IF and the
                // dispatcher takes this same lock, so a same-CPU delivery waits
                // until after the state is `Blocked` and the lock is dropped.
                line.armed.store(true, Ordering::Release);
                ioapic::unmask(line.gsi);
            }
        }
        drop(waiters);
        thread::yield_now();

        if thread::killed_current() {
            let mut waiters = line.waiters.lock();
            if let Some(index) = waiters.iter().position(|&thread| thread == current) {
                waiters.swap_remove(index);
            }
            return Err(crate::job::EKILLED);
        }

        let now = line.fired.load(Ordering::Acquire);
        if now != start {
            // Synchronize with dispatch even though it may already have
            // detached this entry. This prevents the syscall from returning
            // and its thread record from being reaped while dispatch is still
            // using the waiter pointer under the line lock.
            let mut waiters = line.waiters.lock();
            if let Some(index) = waiters.iter().position(|&thread| thread == current) {
                waiters.swap_remove(index);
            }
            return Ok(now);
        }

        if thread::take_timeout() {
            let mut waiters = line.waiters.lock();
            if let Some(index) = waiters.iter().position(|&thread| thread == current) {
                waiters.swap_remove(index);
                return Err(crate::cap::ETIMEDOUT);
            }
            // A dispatch drained us and the interrupt is visible on the next
            // iteration.
        }

        // A catchable signal interrupts the wait. An interrupt that already
        // fired was returned above, so the driver does not lose a wake.
        if thread::signal_pending() {
            let mut waiters = line.waiters.lock();
            if let Some(index) = waiters.iter().position(|&thread| thread == current) {
                waiters.swap_remove(index);
            }
            return Err(crate::signal::EINTR);
        }
    }
}

/// Map and probe the I/O APIC, then program and mask one entry as a read-back
/// check. Returns whether a controller responded.
pub fn init() -> bool {
    if !ioapic::init() {
        return false;
    }
    if ioapic::route(TEST_GSI, TEST_VECTOR as u8, apic::id()) {
        // The self-test uses the same vector through a self-IPI; leave the
        // hardware line masked so an unassigned GSI cannot fire into it.
        ioapic::mask(TEST_GSI);
    }
    true
}

/// Spawn the software routing test: one thread waits on a line, another sends
/// a self-IPI on the same vector.
pub fn spawn_self_test() {
    if route(TEST_GSI, TEST_VECTOR as u8).is_none() {
        println!("    irq    : FAIL (route)");
        return;
    }
    thread::spawn("irq-wait", irq_waiter, TEST_VECTOR as usize);
    thread::spawn("irq-fire", irq_firer, 0);
}

extern "C" fn irq_waiter(arg: usize) -> ! {
    // The route table owns the line; a lookup gives this thread its own Arc.
    let line = lookup(arg as u64).expect("irq: test line disappeared");
    match wait(&line, thread::deadline_after_ms(1000)) {
        Ok(count) if count >= 1 => IRQ_DONE.store(true, Ordering::Release),
        _ => println!("    irq    : FAIL (no wake)"),
    }
    thread::exit()
}

extern "C" fn irq_firer(_arg: usize) -> ! {
    // Let the waiter register first; if the IPI arrives early the counter still
    // changes and the waiter observes it.
    thread::yield_now();
    apic::send_self(TEST_VECTOR as u32);
    thread::exit()
}

/// Kick the ring-3 device probe's `SYS_IRQ_WAIT`.
///
/// A wait only observes interrupts that arrive after it registers, and the
/// probe reaches the call after an unpredictable number of scheduler slices.
/// Firing every timer tick while the probe is live closes that window. This is
/// the same dispatcher and wake path a hardware line uses; only the source of
/// the vector differs.
pub fn spawn_grant_firer() {
    thread::spawn("irq-grant", grant_firer, 0);
}

extern "C" fn grant_firer(_arg: usize) -> ! {
    for _ in 0..150 {
        if crate::sys::mmio_finished() {
            break;
        }
        apic::send_self(GRANT_TEST_VECTOR as u32);
        let current = thread::current();
        // SAFETY: `current` is the running thread and the timer is the waker.
        let _ = unsafe { thread::block_until(current, thread::deadline_after_ms(1)) };
        thread::yield_now();
    }
    thread::exit()
}

pub fn test_done() -> bool {
    IRQ_DONE.load(Ordering::Acquire)
}

/// Route a hardware line through the I/O APIC and return the line capability.
#[allow(dead_code)] // Used when device discovery hands a line to a driver.
pub fn route_gsi(gsi: u32, vector: u8, apic_id: u32) -> Option<Arc<IrqLine>> {
    let line = route(gsi, vector)?;
    if !ioapic::route(gsi, vector, apic_id) {
        return None;
    }
    Some(line)
}
