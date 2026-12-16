//! Linux errno values, from `include/uapi/asm-generic/errno-base.h` and
//! `errno.h`.
//!
//! A Linux syscall reports failure by returning `-errno` in `rax`. These are
//! *not* xero's own codes; the personality translates one to the other, because
//! xero numbers its errors from `-1` and Linux already uses `-1` for `EPERM`.

pub const EPERM: u64 = 1;
pub const ENOENT: u64 = 2;
pub const ESRCH: u64 = 3;
pub const EINTR: u64 = 4;
pub const EIO: u64 = 5;
pub const ENXIO: u64 = 6;
pub const E2BIG: u64 = 7;
pub const ENOEXEC: u64 = 8;
pub const EBADF: u64 = 9;
pub const ECHILD: u64 = 10;
pub const EAGAIN: u64 = 11;
pub const ENOMEM: u64 = 12;
pub const EACCES: u64 = 13;
pub const EFAULT: u64 = 14;
pub const EBUSY: u64 = 16;
pub const EEXIST: u64 = 17;
pub const EXDEV: u64 = 18;
pub const ENODEV: u64 = 19;
pub const ENOTDIR: u64 = 20;
pub const EISDIR: u64 = 21;
pub const EINVAL: u64 = 22;
pub const ENFILE: u64 = 23;
pub const EMFILE: u64 = 24;
pub const ENOTTY: u64 = 25;
pub const ETXTBSY: u64 = 26;
pub const EFBIG: u64 = 27;
pub const ENOSPC: u64 = 28;
pub const ESPIPE: u64 = 29;
pub const EROFS: u64 = 30;
pub const EMLINK: u64 = 31;
pub const EPIPE: u64 = 32;
pub const ERANGE: u64 = 34;
pub const EDEADLK: u64 = 35;
pub const ENAMETOOLONG: u64 = 36;
pub const ENOSYS: u64 = 38;
pub const ENOTEMPTY: u64 = 39;
pub const ELOOP: u64 = 40;
pub const EOVERFLOW: u64 = 75;
pub const ENOTSUP: u64 = 95;
pub const ETIMEDOUT: u64 = 110;
pub const ESTALE: u64 = 116;

/// The signed return value a Linux syscall reports for `code`.
pub const fn fail(code: u64) -> i64 {
    -(code as i64)
}
