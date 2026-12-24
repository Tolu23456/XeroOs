//! `prlimit64` resources, from `include/uapi/asm-generic/resource.h`.

/// CPU time in seconds.
pub const RLIMIT_CPU: u64 = 0;
/// Largest file size, in bytes.
pub const RLIMIT_FSIZE: u64 = 1;
/// Largest data segment, in bytes.
pub const RLIMIT_DATA: u64 = 2;
/// Largest stack segment, in bytes.
pub const RLIMIT_STACK: u64 = 3;
/// Largest core file, in bytes.
pub const RLIMIT_CORE: u64 = 4;
/// Resident set size, in bytes.
pub const RLIMIT_RSS: u64 = 5;
/// Number of processes for one real user id.
pub const RLIMIT_NPROC: u64 = 6;
/// Number of open descriptors.
pub const RLIMIT_NOFILE: u64 = 7;
/// Locked memory, in bytes.
pub const RLIMIT_MEMLOCK: u64 = 8;
/// Address space, in bytes.
pub const RLIMIT_AS: u64 = 9;
/// Number of file locks.
pub const RLIMIT_LOCKS: u64 = 10;
/// Pending signals for one user.
pub const RLIMIT_SIGPENDING: u64 = 11;
/// Bytes in POSIX message queues.
pub const RLIMIT_MSGQUEUE: u64 = 12;
/// Nice value ceiling.
pub const RLIMIT_NICE: u64 = 13;
/// Real-time priority ceiling.
pub const RLIMIT_RTPRIO: u64 = 14;
/// Real-time throttling budget, in microseconds.
pub const RLIMIT_RTTIME: u64 = 15;

/// "no limit", the value every unenforced resource reports.
pub const RLIM_INFINITY: u64 = u64::MAX;
