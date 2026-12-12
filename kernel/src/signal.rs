//! Synchronous fault signals (M10 B6a).
//!
//! A ring-3 exception with an installed handler saves the complete user
//! context in the thread record, enters the handler on the user stack, and
//! restores that context through `SYS_SIGRETURN`. The user never supplies the
//! saved `CS`, `SS`, or `RFLAGS`: the kernel forces ring 3 and a safe flag mask.
//!
//! B6a is synchronous only. There is no sender, no user mask, and no pending
//! queue; a handler runs because the calling thread just faulted.

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::user::{copy_to_user, USER_TOP};

pub const SIGILL: u64 = 4;
pub const SIGBUS: u64 = 7;
pub const SIGFPE: u64 = 8;
pub const SIGSEGV: u64 = 11;

/// Number of handler slots in a domain. Signals are small integers; only the
/// four fault signals above are accepted, but indexing stays branch-free.
pub const SIGNAL_SLOTS: usize = 32;

/// A handler may nest at most this deep across distinct signals.
pub const MAX_HANDLER_DEPTH: usize = 4;

/// Deliveries of the same `(rip, value)` pair before the thread is killed.
pub const RETRY_LIMIT: u32 = 3;

/// User code and stack selectors. The CPU's privilege check still applies.
pub const USER_CS: u64 = 0x23;
pub const USER_SS: u64 = 0x1B;

/// Arithmetic flags kept across handler entry and sigreturn.
const ARITHMETIC_FLAGS: u64 = 0x8D5;
/// Arithmetic flags plus bit 1 and IF. Everything else is cleared.
const SAFE_RFLAGS: u64 = ARITHMETIC_FLAGS | 0x202;

/// Offset of the user `RSP` and `SS` slots after `InterruptFrame`.
///
/// The ISR and syscall stubs both build the same layout: fifteen general
/// registers, vector, error code, rip, cs, rflags, rsp, ss.
const USER_RSP_SLOT: usize = 20;
const USER_SS_SLOT: usize = 21;

/// Whether `signal` is a catchable B6a fault signal.
pub fn supported(signal: u64) -> bool {
    matches!(signal, SIGILL | SIGBUS | SIGFPE | SIGSEGV)
}

/// Whether `addr` can name user code or a user restorer.
pub fn valid_address(addr: u64) -> bool {
    addr != 0 && addr < USER_TOP as u64
}

fn signal_for(vector: u64) -> Option<u64> {
    match vector {
        0 => Some(SIGFPE),
        6 => Some(SIGILL),
        13 | 14 => Some(SIGSEGV),
        17 => Some(SIGBUS),
        _ => None,
    }
}

/// The context saved when a handler was entered.
#[derive(Clone, Copy)]
struct SavedContext {
    frame: InterruptFrame,
    rsp: u64,
    ss: u64,
    blocked: u64,
}

/// Per-thread signal state.
///
/// B6a has no asynchronous sender, so this is touched only by the faulting
/// thread (including the interrupt that delivers to it).
pub struct SignalState {
    contexts: [Option<SavedContext>; MAX_HANDLER_DEPTH],
    depth: usize,
    blocked: u64,
    last_rip: u64,
    last_value: u64,
    repeats: u32,
}

impl SignalState {
    pub const fn new() -> Self {
        Self {
            contexts: [None; MAX_HANDLER_DEPTH],
            depth: 0,
            blocked: 0,
            last_rip: 0,
            last_value: 0,
            repeats: 0,
        }
    }

    /// Forget every saved context and the retry history. Used by `exec`, whose
    /// new image did not install the handlers that were active before it.
    pub fn reset(&mut self) {
        self.contexts = [None; MAX_HANDLER_DEPTH];
        self.depth = 0;
        self.blocked = 0;
        self.last_rip = 0;
        self.last_value = 0;
        self.repeats = 0;
    }

    fn push(&mut self, context: SavedContext) -> bool {
        if self.depth >= MAX_HANDLER_DEPTH {
            return false;
        }
        self.contexts[self.depth] = Some(context);
        self.depth += 1;
        true
    }

    fn pop(&mut self) -> Option<SavedContext> {
        if self.depth == 0 {
            return None;
        }
        self.depth -= 1;
        self.contexts[self.depth].take()
    }

    /// Record a delivery attempt. Only the same instruction faulting on the
    /// same value counts toward the limit; a different fault starts over.
    fn allow_retry(&mut self, rip: u64, value: u64) -> bool {
        if self.last_rip == rip && self.last_value == value {
            if self.repeats >= RETRY_LIMIT {
                return false;
            }
            self.repeats += 1;
        } else {
            self.last_rip = rip;
            self.last_value = value;
            self.repeats = 1;
        }
        true
    }
}

/// Try to deliver `vector` to a ring-3 handler.
///
/// Returns `false` when there is no handler or delivery is unsafe; the caller
/// then takes the fatal path and kills the thread. On success the frame now
/// enters the handler at ring 3.
pub fn deliver(frame: &mut InterruptFrame, vector: u64) -> bool {
    if frame.cs & 3 != 3 {
        return false;
    }
    let Some(signal) = signal_for(vector) else {
        return false;
    };
    let current = crate::thread::current();
    if current.is_null() {
        return false;
    }
    // SAFETY: the current thread owns this CPU and is the faulting thread.
    let thread = unsafe { &mut *current };
    if thread.job.killed() {
        return false;
    }
    let Some((handler, restorer)) = thread.domain.signal_action(signal) else {
        return false;
    };
    if thread.signals.blocked & (1 << signal) != 0 {
        return false;
    }

    let value = if vector == 14 {
        crate::arch::x86_64::read_cr2()
    } else {
        0
    };
    if !thread.signals.allow_retry(frame.rip, value) {
        crate::console::force_print(format_args!(
            "xero: signal retry limit reached for signal {signal} at rip={:#x}\n",
            frame.rip,
        ));
        return false;
    }

    // The rest of the ring-3 frame sits after `rflags`.
    // SAFETY: `deliver` is only called for a frame whose `CS` selected ring 3,
    // so the CPU pushed the user RSP and SS slots.
    let raw = frame as *mut InterruptFrame as *mut u64;
    let rsp = unsafe { raw.add(USER_RSP_SLOT).read() };
    let ss = unsafe { raw.add(USER_SS_SLOT).read() };
    if ss & 3 != 3 {
        return false;
    }
    if thread.signals.depth >= MAX_HANDLER_DEPTH {
        return false;
    }

    // Put the restorer at an aligned slot below the interrupted stack. The
    // handler's `ret` then enters user code that calls SYS_SIGRETURN.
    let Some(slot) = (rsp & !15).checked_sub(8) else {
        return false;
    };
    let restorer_bytes = restorer.to_le_bytes();
    if copy_to_user(slot as usize, &restorer_bytes).is_err() {
        return false;
    }

    let saved = SavedContext {
        frame: *frame,
        rsp,
        ss,
        blocked: thread.signals.blocked,
    };
    if !thread.signals.push(saved) {
        return false;
    }
    thread.signals.blocked |= 1 << signal;

    // Enter the handler. Only `rdi` and `rsi` carry arguments; the rest is
    // zeroed so a handler cannot rely on, or leak, the faulting execution.
    frame.rip = handler;
    frame.cs = USER_CS;
    frame.rflags = (frame.rflags & ARITHMETIC_FLAGS) | SAFE_RFLAGS;
    frame.rax = 0;
    frame.rbx = 0;
    frame.rcx = 0;
    frame.rdx = 0;
    frame.rbp = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.r10 = 0;
    frame.r11 = 0;
    frame.r12 = 0;
    frame.r13 = 0;
    frame.r14 = 0;
    frame.r15 = 0;
    frame.rdi = signal;
    frame.rsi = value;
    // SAFETY: the slots are part of this ring-3 frame, as checked above.
    unsafe {
        raw.add(USER_RSP_SLOT).write(slot);
        raw.add(USER_SS_SLOT).write(USER_SS);
    }
    true
}

/// Restore the context saved by the most recent delivery.
///
/// The caller has already checked that the current thread is in a handler.
pub fn sigreturn(frame: &mut InterruptFrame) -> Result<(), u64> {
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU and is returning from its own
    // handler.
    let thread = unsafe { &mut *current };
    let Some(mut saved) = thread.signals.pop() else {
        return Err(crate::user::EINVAL);
    };

    // The saved frame came from the kernel, but a corrupted record must never
    // return to ring 0 or to a non-canonical address.
    let rip = saved.frame.rip;
    if saved.frame.cs & 3 != 3 || saved.ss & 3 != 3 || !valid_address(rip) {
        return Err(crate::user::EINVAL);
    }
    if ((rip as i64) << 16 >> 16) != rip as i64 {
        return Err(crate::user::EINVAL);
    }
    saved.frame.cs = USER_CS;
    saved.frame.rflags = (saved.frame.rflags & ARITHMETIC_FLAGS) | SAFE_RFLAGS;

    *frame = saved.frame;
    // SAFETY: the ring-3 frame has the user RSP and SS slots after `rflags`.
    let raw = frame as *mut InterruptFrame as *mut u64;
    unsafe {
        raw.add(USER_RSP_SLOT).write(saved.rsp);
        raw.add(USER_SS_SLOT).write(USER_SS);
    }
    thread.signals.blocked = saved.blocked;
    Ok(())
}
