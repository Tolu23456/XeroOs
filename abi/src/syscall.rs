//! x86-64 syscall numbers, from `arch/x86/include/uapi/asm/unistd_64.h`.
//!
//! The kernel's Linux personality dispatches on these values, and a program
//! that targets the personality calls them. They are unrelated to xero's own
//! syscall numbers: the personality is selected per domain, so the same
//! register (`rax`) means one namespace or the other, never both. Numbers
//! marked unimplemented are transcribed so headers can name them, but the
//! dispatcher deliberately returns `ENOSYS` for them until they are built.

pub const READ: u64 = 0;
pub const WRITE: u64 = 1;
pub const OPEN: u64 = 2;
pub const CLOSE: u64 = 3;
pub const STAT: u64 = 4;
pub const FSTAT: u64 = 5;
pub const LSTAT: u64 = 6;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const POLL: u64 = 7;
pub const LSEEK: u64 = 8;
pub const MMAP: u64 = 9;
pub const MPROTECT: u64 = 10;
pub const MUNMAP: u64 = 11;
pub const BRK: u64 = 12;
pub const RT_SIGACTION: u64 = 13;
pub const RT_SIGPROCMASK: u64 = 14;
pub const RT_SIGRETURN: u64 = 15;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const IOCTL: u64 = 16;
pub const PREAD64: u64 = 17;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const PWRITE64: u64 = 18;
pub const READV: u64 = 19;
pub const WRITEV: u64 = 20;
pub const ACCESS: u64 = 21;
pub const PIPE: u64 = 22;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const SELECT: u64 = 23;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const SCHED_YIELD: u64 = 24;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const MREMAP: u64 = 25;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const MADVISE: u64 = 28;
pub const DUP: u64 = 32;
pub const DUP2: u64 = 33;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const NANOSLEEP: u64 = 35;
pub const GETPID: u64 = 39;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const SOCKET: u64 = 41;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const CONNECT: u64 = 42;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const ACCEPT: u64 = 43;
pub const CLONE: u64 = 56;
pub const FORK: u64 = 57;
pub const VFORK: u64 = 58;
pub const EXECVE: u64 = 59;
pub const EXIT: u64 = 60;
pub const WAIT4: u64 = 61;
pub const KILL: u64 = 62;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const UNAME: u64 = 63;
pub const FCNTL: u64 = 72;
pub const GETCWD: u64 = 79;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const CHDIR: u64 = 80;
pub const RENAME: u64 = 82;
pub const MKDIR: u64 = 83;
pub const RMDIR: u64 = 84;
pub const UNLINK: u64 = 87;
pub const READLINK: u64 = 89;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const GETTIMEOFDAY: u64 = 96;
pub const GETUID: u64 = 102;
pub const GETGID: u64 = 104;
pub const GETEUID: u64 = 107;
pub const GETEGID: u64 = 108;
pub const GETPPID: u64 = 110;
pub const SET_TID_ADDRESS: u64 = 218;
pub const GETDENTS64: u64 = 217;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const CLOCK_GETTIME: u64 = 228;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const CLOCK_NANOSLEEP: u64 = 230;
pub const EXIT_GROUP: u64 = 231;
pub const OPENAT: u64 = 257;
pub const MKDIRAT: u64 = 258;
pub const NEWFSTATAT: u64 = 262;
pub const UNLINKAT: u64 = 263;
pub const RENAMEAT: u64 = 264;
pub const READLINKAT: u64 = 267;
pub const RENAMEAT2: u64 = 316;
pub const DUP3: u64 = 292;
pub const PIPE2: u64 = 293;
pub const GETRANDOM: u64 = 318;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const STATX: u64 = 332;
pub const RSEQ: u64 = 334;
pub const ARCH_PRCTL: u64 = 158;
/// `arch_prctl` code: set the thread's `FS` base to the argument.
pub const ARCH_SET_FS: u64 = 0x1002;
/// `arch_prctl` code: write the thread's `FS` base to the argument pointer.
pub const ARCH_GET_FS: u64 = 0x1003;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const FUTEX: u64 = 202;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const SCHED_GETAFFINITY: u64 = 204;
/// Linux ABI number that xero recognizes but does not dispatch (`ENOSYS`).
pub const CLOCK_GETRES: u64 = 229;
pub const PRLIMIT64: u64 = 302;
pub const SET_ROBUST_LIST: u64 = 273;
