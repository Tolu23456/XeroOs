//! IRQ lines and their routing to domains.
//!
//! A capability can name an `IrqLine`. A driver waits on it with
//! `SYS_IRQ_WAIT`; the interrupt dispatcher increments the line's counter,
//! acknowledges the controller, and wakes every waiter. The line object is the
//! only thing the kernel keeps: the vector-to-line table is indexed by vector,
//! and a line is shared by every holder of a capability on it.
//!
//! Hardware routing goes through the I/O APIC. The software self-test uses a
//! local self-IPI on the same vector path, so the wait/wake side is exercised
//! even on a machine with no device assigned yet.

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

pub struct IrqLine {
    vector: u8,
    gsi: u32,
    fired: AtomicU64,
    waiters: SpinLock<Vec<*mut Thread>>,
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
    });
    routes.push(line.clone());
    Some(line)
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

    line.fired.fetch_add(1, Ordering::Release);
    let waiters = {
        let mut waiters = line.waiters.lock();
        core::mem::take(&mut *waiters)
    };
    for waiter in waiters {
        // SAFETY: a registered waiter is a live, blocked thread; the list lock
        // serialized us with its removal.
        unsafe { thread::wake(waiter) };
    }
}

/// Block until at least one interrupt arrives after this call begins.
///
/// `deadline` is an absolute timer tick, or 0 for no deadline.
pub fn wait(line: &IrqLine, deadline: u64) -> Result<u64, u64> {
    loop {
        let current = thread::current();
        let mut waiters = line.waiters.lock();
        // Register before blocking, and read the counter under the same lock.
        // An interrupt that arrives after this point either wakes us or makes
        // the counter differ when we look again.
        let start = line.fired.load(Ordering::Acquire);
        // SAFETY: `current` is the calling thread, which is running now.
        unsafe { thread::block_until(current, deadline) };
        waiters.push(current);
        drop(waiters);
        thread::yield_now();

        let now = line.fired.load(Ordering::Acquire);
        if now != start {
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
