//! Signal numbers, from `include/uapi/asm-generic/signal.h`.
//!
//! Only the signals the personality can act on are named. A number here is a
//! contract the kernel's signal machinery translates, not a claim that every
//! disposition is implemented: `SIGKILL` always terminates, `SIGCHLD` is
//! ignored by default, and the fault signals keep the handler path M10 built.

/// Hangup. Not deliverable; named for completeness of the number space.
pub const SIGHUP: u64 = 1;
/// Interrupt. Default action terminates.
pub const SIGINT: u64 = 2;
/// Quit. Default action terminates.
pub const SIGQUIT: u64 = 3;
/// Illegal instruction. Synchronous, raised by a fault.
pub const SIGILL: u64 = 4;
/// Breakpoint trap.
pub const SIGTRAP: u64 = 5;
/// Abort.
pub const SIGABRT: u64 = 6;
/// Bus error. Synchronous, raised by a fault.
pub const SIGBUS: u64 = 7;
/// Arithmetic fault. Synchronous, raised by a fault.
pub const SIGFPE: u64 = 8;
/// Unconditional termination. Cannot be caught, blocked, or ignored, so it is
/// the one signal `kill` delivers by ending the process outright.
pub const SIGKILL: u64 = 9;
/// User-defined signal 1.
pub const SIGUSR1: u64 = 10;
/// Segmentation fault. Synchronous, raised by a fault.
pub const SIGSEGV: u64 = 11;
/// User-defined signal 2.
pub const SIGUSR2: u64 = 12;
/// Broken pipe.
pub const SIGPIPE: u64 = 13;
/// Alarm clock.
pub const SIGALRM: u64 = 14;
/// Termination request. Default action terminates.
pub const SIGTERM: u64 = 15;
/// Child stopped or terminated. The default action is to ignore it, which is
/// why it must never be routed through the terminating default path: a parent
/// that has not installed a handler still has to survive a child's exit.
pub const SIGCHLD: u64 = 17;
