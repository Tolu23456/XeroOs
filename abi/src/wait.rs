//! `wait4` option flags, from `include/uapi/asm-generic/wait.h`.
//!
//! The status word a caller receives back is decoded with the macros those
//! headers define; the kernel writes the raw Linux encoding, so a program
//! compiles against the same layout it would on Linux.

/// Return immediately instead of blocking when no child has exited yet.
pub const WNOHANG: u64 = 1;
/// Report stopped children. xero has no stop state, so this is accepted and
/// never satisfied by a stopped child.
pub const WUNTRACED: u64 = 2;
/// Report children resumed from a stop. Same caveat as `WUNTRACED`.
pub const WCONTINUED: u64 = 8;
