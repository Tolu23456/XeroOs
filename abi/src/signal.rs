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
/// Stop. Cannot be caught, blocked, or ignored, and this personality has no
/// stopped state, so no mask may hold it: `rt_sigprocmask` drops the bit.
pub const SIGSTOP: u64 = 19;

/// `sa_handler` value: take the default action.
pub const SIG_DFL: u64 = 0;
/// `sa_handler` value: drop the request instead of delivering it.
pub const SIG_IGN: u64 = 1;

/// `sa_flags`, from `include/uapi/asm-generic/signal.h`. Not every flag is a
/// disposition this kernel implements; the ones it does not implement are
/// rejected by `rt_sigaction` rather than accepted and silently dropped.
pub const SA_NOCLDSTOP: u64 = 0x0000_0001;
pub const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub const SA_SIGINFO: u64 = 0x0000_0004;
/// x86-64 only: `sa_restorer` holds the return trampoline.
pub const SA_RESTORER: u64 = 0x0400_0000;
/// Run the handler on the alternate stack when one is registered.
pub const SA_ONSTACK: u64 = 0x0800_0000;
/// Restart interruptible syscalls instead of failing them with `EINTR`.
pub const SA_RESTART: u64 = 0x1000_0000;
/// Do not block the signal while its handler runs.
pub const SA_NODEFER: u64 = 0x4000_0000;
/// Reset the disposition to the default action on entry to the handler.
pub const SA_RESETHAND: u64 = 0x8000_0000;

/// `rt_sigprocmask` `how` values, from `include/uapi/asm-generic/signal.h`.
pub const SIG_BLOCK: u64 = 0;
pub const SIG_UNBLOCK: u64 = 1;
pub const SIG_SETMASK: u64 = 2;
