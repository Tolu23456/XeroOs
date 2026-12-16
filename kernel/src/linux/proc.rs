//! Linux process syscalls: `exit` and `exit_group`.
//!
//! Both end the calling thread and record its status on the process object, so
//! a native supervisor waits exactly as it does for a native child. The status
//! is the value in `rdi`; Linux callers pass the low eight bits of `main`'s
//! return, and the kernel stores what it was given.

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::domain::Domain;

/// `exit(status)` and `exit_group(status)`.
///
/// The thread does not return: the exit path rewrites the frame to continue in
/// ring 0, where the scheduler reaps the thread. `exit_group` differs from
/// `exit` in Linux only when a process has several threads; this kernel's
/// threads of a domain enter the same exit path, so the two are one handler
/// until a Linux `clone` can create more than one.
pub fn exit(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let _ = domain;
    crate::sys::finish_exit(frame, frame.rdi);
    // Unreachable: `finish_exit` directs the return to ring 0.
    0
}
