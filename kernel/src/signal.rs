//! Signals: synchronous faults (M10 B6a) and asynchronous posts (M10 B6b).
//!
//! A ring-3 exception with an installed handler saves the complete user
//! context in the thread record, enters the handler on the user stack, and
//! restores that context through `SYS_SIGRETURN`. The user never supplies the
//! saved `CS`, `SS`, or `RFLAGS`: the kernel forces ring 3 and a safe flag mask.
//!
//! B6b adds a second source: a job owner holding `KILL` may post a catchable
//! signal to every member through `SYS_JOB_CONTROL` action 3. Pending is one
//! atomic bitmask per thread, so repeated sends coalesce and a sender can never
//! grow kernel memory. A pending, unblocked signal is delivered at the next
//! return-to-user boundary, and a blocked syscall returns [`EINTR`].
//!
//! B6c adds a per-thread alternate stack and the `SIG_ONSTACK` handler flag, so
//! a handler can run when the interrupted stack is the broken resource.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::user::{copy_to_user, USER_TOP};

/// Interrupt. A shell installs a handler so a pipeline can be interrupted
/// from the terminal; without one the default action terminates.
pub const SIGINT: u64 = 2;
/// Quit. Like [`SIGINT`], except a program that never installs a handler
/// takes the terminating default.
pub const SIGQUIT: u64 = 3;
pub const SIGILL: u64 = 4;
pub const SIGBUS: u64 = 7;
pub const SIGFPE: u64 = 8;
/// Unconditional termination. Cannot be caught, blocked, or ignored, so it is
/// the one signal a sender may always post and the one delivery never defers.
pub const SIGKILL: u64 = 9;
pub const SIGUSR1: u64 = 10;
pub const SIGSEGV: u64 = 11;
pub const SIGUSR2: u64 = 12;
pub const SIGTERM: u64 = 15;
/// Child stopped or terminated. The default action is to ignore it, which is
/// why it must never reach the terminating default path: a parent that has not
/// installed a handler still has to survive a child's exit.
pub const SIGCHLD: u64 = 17;

/// Exit status recorded when an uncaught asynchronous signal terminates a
/// process. The low bits carry the signal number.
pub const SIGNAL_STATUS_BASE: u64 = 0x516E_0000;

/// Returned by a blocking syscall when a catchable signal becomes pending.
pub const EINTR: u64 = u64::MAX - 10;

/// Signals a sender may post. Fault signals are synchronous only.
///
/// `SIGINT` and `SIGQUIT` are here because a shell installs handlers for them
/// and expects `kill` to reach those handlers; `SIGCHLD` is here for the same
/// reason, with its default action taken by [`deliver_pending`] instead of the
/// terminating path.
const ASYNC_MASK: u64 =
    (1 << SIGINT) | (1 << SIGQUIT) | (1 << SIGUSR1) | (1 << SIGUSR2) | (1 << SIGTERM) | (1 << SIGCHLD);

/// Signals a return-to-user boundary acts on without asking the domain.
///
/// [`ASYNC_MASK`] plus `SIGKILL`, which no disposition can catch: a delivered
/// `SIGKILL` takes the default path even when the process installed handlers
/// for everything else. A posted signal with no disposition still reaches
/// `deliver_pending`, where the default action decides: termination for the
/// signals whose default terminates, and a silent drop for `SIGCHLD`, whose
/// default is to be ignored — so posting it never ends a process.
const DELIVERABLE_MASK: u64 = ASYNC_MASK | (1 << SIGKILL);

/// Handler flag: run on the thread's alternate stack when one is registered
/// and the thread is not already executing on it.
pub const SIG_ONSTACK: u64 = 1;

/// Smallest and largest alternate stack the kernel accepts, in bytes.
pub const ALTSTACK_MIN: u64 = 4096;
pub const ALTSTACK_MAX: u64 = 1 << 20;

/// Signals `SYS_SIGNAL` may install or name in a mask.
const SUPPORTED_MASK: u64 = (1 << SIGINT)
    | (1 << SIGQUIT)
    | (1 << SIGILL)
    | (1 << SIGBUS)
    | (1 << SIGFPE)
    | (1 << SIGUSR1)
    | (1 << SIGSEGV)
    | (1 << SIGUSR2)
    | (1 << SIGTERM)
    | (1 << SIGCHLD);

/// Signals whose default action is to be ignored.
///
/// A posted signal with no disposition takes this path instead of the
/// terminating default: the bit is dropped and nothing is entered, which is
/// what Linux does for `SIGCHLD` from a parent that never installed a handler.
const DEFAULT_IGNORE_MASK: u64 = 1 << SIGCHLD;

/// Number of handler slots in a domain. Signals are small integers; indexing
/// stays branch-free and an out-of-range bit is rejected before use.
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

/// Whether `signal` can be installed and named in a mask.
pub fn supported(signal: u64) -> bool {
    signal < 64 && SUPPORTED_MASK & (1 << signal) != 0
}

/// Whether `signal` may be posted asynchronously.
pub fn catchable(signal: u64) -> bool {
    signal < 64 && ASYNC_MASK & (1 << signal) != 0
}

/// Whether a sender may name `signal` at all.
///
/// [`catchable`] plus `SIGKILL`, which no mask can block. `kill` accepts both
/// and reports success; only the second one can end a process unconditionally.
pub fn postable(signal: u64) -> bool {
    signal < 64 && (catchable(signal) || signal == SIGKILL)
}

/// Whether every bit in `mask` names a signal the kernel understands.
pub fn valid_mask(mask: u64) -> bool {
    mask & !SUPPORTED_MASK == 0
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
    on_stack: bool,
}

/// Per-thread signal state.
///
/// `pending` and `blocked` are atomics because a sender on another CPU posts a
/// bit and may read the mask before deciding whether the target must be woken.
/// Everything else is touched only by the owning CPU.
pub struct SignalState {
    contexts: [Option<SavedContext>; MAX_HANDLER_DEPTH],
    depth: usize,
    blocked: AtomicU64,
    pending: AtomicU64,
    /// Alternate stack `[base, base + size)`, or a zero size for none.
    stack_base: u64,
    stack_size: u64,
    /// Whether the thread is currently inside a handler on its alternate stack.
    on_stack: bool,
    last_rip: u64,
    last_value: u64,
    repeats: u32,
}

impl SignalState {
    pub const fn new() -> Self {
        Self {
            contexts: [None; MAX_HANDLER_DEPTH],
            depth: 0,
            blocked: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            stack_base: 0,
            stack_size: 0,
            on_stack: false,
            last_rip: 0,
            last_value: 0,
            repeats: 0,
        }
    }

    /// Forget every saved context, pending bit, mask, and retry history. Used
    /// by `exec`, whose new image did not install the handlers that were active
    /// before it.
    pub fn reset(&mut self) {
        self.contexts = [None; MAX_HANDLER_DEPTH];
        self.depth = 0;
        self.blocked.store(0, Ordering::Release);
        self.pending.store(0, Ordering::Release);
        self.stack_base = 0;
        self.stack_size = 0;
        self.on_stack = false;
        self.last_rip = 0;
        self.last_value = 0;
        self.repeats = 0;
    }

    /// Record `signal` as pending. Repeated posts coalesce.
    ///
    /// `SIGKILL` is accepted alongside the catchable set: it cannot be blocked
    /// or ignored, so a sender never has to ask the target's disposition
    /// whether the post will take effect.
    pub fn post(&self, signal: u64) -> bool {
        if !catchable(signal) && signal != SIGKILL {
            return false;
        }
        self.pending.fetch_or(1 << signal, Ordering::SeqCst);
        true
    }

    /// Pending asynchronous bits that the thread is willing to receive now.
    pub fn ready(&self) -> u64 {
        self.pending.load(Ordering::Acquire) & !self.blocked.load(Ordering::Acquire) & DELIVERABLE_MASK
    }

    /// As [`ready`](Self::ready), but with the stronger ordering that pairs
    /// with the post-then-wake race in `thread::block_until`.
    pub fn ready_seqcst(&self) -> u64 {
        self.pending.load(Ordering::SeqCst) & !self.blocked.load(Ordering::SeqCst) & DELIVERABLE_MASK
    }

    fn blocked(&self) -> u64 {
        self.blocked.load(Ordering::Acquire)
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

/// Enter `handler` on a user stack and save the frame.
///
/// The restorer is pushed just below the chosen stack pointer; the handler's
/// `ret` lands there and calls `SYS_SIGRETURN`. The alternate stack is used
/// only when the handler asks for it, the thread registered one, and the
/// thread is not already running on it. A registered stack whose pages are not
/// mapped falls back to the interrupted stack instead of losing the signal.
/// Returns `false` without changing the frame when no stack is usable.
fn enter_handler(
    frame: &mut InterruptFrame,
    thread: &mut crate::thread::Thread,
    signal: u64,
    value: u64,
    handler: u64,
    restorer: u64,
    on_stack: bool,
) -> bool {
    if frame.cs & 3 != 3 {
        return false;
    }
    // The rest of the ring-3 frame sits after `rflags`.
    // SAFETY: `CS` selected ring 3, so the CPU pushed the user RSP and SS slots.
    let raw = frame as *mut InterruptFrame as *mut u64;
    let rsp = unsafe { raw.add(USER_RSP_SLOT).read() };
    let ss = unsafe { raw.add(USER_SS_SLOT).read() };
    if ss & 3 != 3 {
        return false;
    }
    if thread.signals.depth >= MAX_HANDLER_DEPTH {
        return false;
    }

    let restorer_bytes = restorer.to_le_bytes();
    let mut slot = None;
    if on_stack && thread.signals.stack_size != 0 && !thread.signals.on_stack {
        let top = thread.signals.stack_base.wrapping_add(thread.signals.stack_size);
        if let Some(candidate) = (top & !15).checked_sub(8) {
            if candidate >= thread.signals.stack_base
                && copy_to_user(candidate as usize, &restorer_bytes).is_ok()
            {
                slot = Some(candidate);
            }
        }
    }
    let switched = slot.is_some();
    let slot = match slot {
        Some(slot) => slot,
        None => {
            // Put the restorer at an aligned slot below the interrupted stack.
            let Some(slot) = (rsp & !15).checked_sub(8) else {
                return false;
            };
            if copy_to_user(slot as usize, &restorer_bytes).is_err() {
                return false;
            }
            slot
        }
    };

    let saved = SavedContext {
        frame: *frame,
        rsp,
        ss,
        blocked: thread.signals.blocked(),
        on_stack: thread.signals.on_stack,
    };
    if !thread.signals.push(saved) {
        return false;
    }
    thread.signals.on_stack |= switched;
    // Linux blocks the delivered signal and every bit in the action's
    // `sa_mask` while the handler runs; `sigreturn` restores the saved mask.
    let action_mask = thread.domain.signal_mask(signal);
    thread
        .signals
        .blocked
        .fetch_or((1 << signal) | action_mask, Ordering::AcqRel);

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
    let Some((handler, restorer, flags)) = thread.domain.signal_action(signal) else {
        return false;
    };
    if thread.signals.blocked() & (1 << signal) != 0 {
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

    enter_handler(
        frame,
        thread,
        signal,
        value,
        handler,
        restorer,
        flags & SIG_ONSTACK != 0,
    )
}

/// Deliver one pending, unblocked, catchable signal, if any.
///
/// Called at each return-to-user boundary: after a syscall dispatch and after a
/// non-exception interrupt that returns to ring 3. A signal with no handler
/// takes its default action and terminates the process; the caller does not
/// return. A delivery that cannot enter the handler leaves the bit pending, so
/// the next boundary retries instead of silently losing it.
pub fn deliver_pending(frame: &mut InterruptFrame) {
    if frame.cs & 3 != 3 {
        return;
    }
    let current = crate::thread::current();
    if current.is_null() {
        return;
    }
    // SAFETY: the current thread owns this CPU and is the frame's thread.
    let thread = unsafe { &mut *current };
    if thread.job.killed() {
        return;
    }
    let ready = thread.signals.ready();
    if ready == 0 {
        return;
    }
    let signal = ready.trailing_zeros() as u64;
    // `SIGKILL` is not catchable and not deferrable: handler depth, a
    // disposition, or a blocked mask cannot postpone it, so it ends the
    // process here instead of waiting for the slots below to free up.
    if signal == SIGKILL {
        thread
            .signals
            .pending
            .fetch_and(!(1 << SIGKILL), Ordering::AcqRel);
        crate::process::exit_current(SIGNAL_STATUS_BASE + SIGKILL);
        crate::thread::exit();
    }
    // A disposition of `SIG_IGN` (`1`) drops the request: the bit clears and
    // nothing is entered. Only the Linux personality's `rt_sigaction` can
    // store the value; a fault signal is not affected, because the fault path
    // reads the pair and finds no restorer.
    if thread.domain.signal_handler(signal) == 1 {
        thread
            .signals
            .pending
            .fetch_and(!(1 << signal), Ordering::AcqRel);
        return;
    }
    // Leave the bit pending when no more handler frames fit; a later boundary
    // will deliver it after the deepest handler returns.
    if thread.signals.depth >= MAX_HANDLER_DEPTH {
        return;
    }

    let Some((handler, restorer, flags)) = thread.domain.signal_action(signal) else {
        // Default action. A signal whose default is to be ignored — `SIGCHLD`,
        // which a parent posts at a child's exit — is dropped here: the bit
        // clears, nothing is entered, and the process survives, exactly as
        // Linux does for an unhandled `SIGCHLD`. Every other uncaught request
        // ends the process. A job owner that needs an immediate, uncatchable
        // stop still uses kill.
        if DEFAULT_IGNORE_MASK & (1 << signal) != 0 {
            thread
                .signals
                .pending
                .fetch_and(!(1 << signal), Ordering::AcqRel);
            return;
        }
        thread
            .signals
            .pending
            .fetch_and(!(1 << signal), Ordering::AcqRel);
        crate::process::exit_current(SIGNAL_STATUS_BASE + signal);
        crate::thread::exit();
    };

    // Clear before entry: a second post during the handler is a new request.
    thread
        .signals
        .pending
        .fetch_and(!(1 << signal), Ordering::AcqRel);
    if !enter_handler(
        frame,
        thread,
        signal,
        0,
        handler,
        restorer,
        flags & SIG_ONSTACK != 0,
    ) {
        // The user stack or restorer slot was unusable. Keep the request so a
        // later boundary can retry it.
        thread
            .signals
            .pending
            .fetch_or(1 << signal, Ordering::Release);
    }
}

/// Replace the calling thread's blocked mask.
pub fn set_mask(mask: u64) -> Result<(), u64> {
    if !valid_mask(mask) {
        return Err(crate::user::EINVAL);
    }
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU.
    unsafe {
        (*current).signals.blocked.store(mask, Ordering::Release);
    }
    Ok(())
}

/// Replace the calling thread's blocked mask, accepting every signal number
/// the program names.
///
/// The Linux `rt_sigprocmask` path stores the mask a libc passes, minus the
/// two signals no mask may hold: blocking a signal this kernel never delivers
/// costs nothing, and refusing the rest would break a libc that unblocks its
/// internal real-time signals during startup. [`set_mask`] keeps the native
/// personality's stricter check on the bits it understands.
pub fn replace_mask(mask: u64) -> Result<(), u64> {
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU.
    unsafe {
        (*current).signals.blocked.store(mask, Ordering::Release);
    }
    Ok(())
}

/// The calling thread's blocked mask.
pub fn mask() -> Result<u64, u64> {
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU.
    Ok(unsafe { (*current).signals.blocked() })
}

/// Whether `(base, size)` is an acceptable alternate-stack registration.
///
/// A zero pair clears the registration. The kernel validates only the range:
/// the pages need not be mapped until a delivery writes the restorer.
fn valid_altstack(base: u64, size: u64) -> bool {
    if base == 0 && size == 0 {
        return true;
    }
    if base == 0 || size == 0 || base & 0xFFF != 0 || size & 0xFFF != 0 {
        return false;
    }
    if !(ALTSTACK_MIN..=ALTSTACK_MAX).contains(&size) {
        return false;
    }
    match base.checked_add(size) {
        Some(end) => base >= 0x1000 && end <= USER_TOP as u64,
        None => false,
    }
}

/// Replace the calling thread's alternate stack.
pub fn set_altstack(base: u64, size: u64) -> Result<(), u64> {
    if !valid_altstack(base, size) {
        return Err(crate::user::EINVAL);
    }
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU.
    unsafe {
        (*current).signals.stack_base = base;
        (*current).signals.stack_size = size;
    }
    Ok(())
}

/// The calling thread's alternate stack, or `(0, 0)` when none is registered.
pub fn altstack() -> Result<(u64, u64), u64> {
    let current = crate::thread::current();
    if current.is_null() {
        return Err(crate::user::EINVAL);
    }
    // SAFETY: the current thread owns this CPU.
    let state = unsafe { &(*current).signals };
    Ok((state.stack_base, state.stack_size))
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
    thread
        .signals
        .blocked
        .store(saved.blocked, Ordering::Release);
    thread.signals.on_stack = saved.on_stack;
    Ok(())
}
