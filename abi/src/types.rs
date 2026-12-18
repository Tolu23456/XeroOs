//! Structure layouts the kernel writes back or reads.
//!
//! These are the x86-64 UAPI layouts, which are the layouts every libc already
//! compiles against. Sizes are asserted where a mistake would be silent
//! corruption rather than a compile error.

#![allow(non_camel_case_types)]

/// `struct timespec` from `include/uapi/linux/time.h`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// `struct timeval` from `include/uapi/linux/time.h`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

/// `struct iovec` from `include/uapi/linux/uio.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Iovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

/// `struct pollfd` from `include/uapi/asm-generic/poll.h`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// `sigset_t`: one 64-bit word on x86-64.
pub type SigSet = u64;

/// The kernel's `struct sigaction` on x86-64, from
/// `arch/x86/include/uapi/asm/sigcontext.h` and `include/uapi/asm-generic/signal.h`.
///
/// `sa_restorer` holds the return trampoline. A program without `SA_RESTORER`
/// must still provide one, or the kernel cannot return from the handler.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Sigaction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: SigSet,
}

/// The x86-64 kernel `struct stat`, from
/// `arch/x86/include/uapi/asm/stat.h`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub __pad0: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: i64,
    pub blocks: i64,
    pub atime: i64,
    pub atime_nsec: u64,
    pub mtime: i64,
    pub mtime_nsec: u64,
    pub ctime: i64,
    pub ctime_nsec: u64,
    pub __unused: [i64; 3],
}

/// `struct linux_dirent64` from `include/uapi/linux/dirent.h`, without the
/// flexible name. A full record is this header followed by the NUL-terminated
/// name and padding to 8 bytes.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Dirent64 {
    pub ino: u64,
    pub off: i64,
    pub reclen: u16,
    pub file_type: u8,
}

/// File type values used in `Dirent64::file_type` and `Stat::mode`.
pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IRUSR: u32 = 0o400;
pub const S_IWUSR: u32 = 0o200;
pub const S_IXUSR: u32 = 0o100;
pub const S_IRGRP: u32 = 0o040;
pub const S_IWGRP: u32 = 0o020;
pub const S_IXGRP: u32 = 0o010;
pub const S_IROTH: u32 = 0o004;
pub const S_IWOTH: u32 = 0o002;
pub const S_IXOTH: u32 = 0o001;

/// `struct rlimit`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Rlimit {
    pub current: u64,
    pub max: u64,
}

/// `struct rusage` from `include/uapi/linux/resource.h`.
///
/// `wait4` fills this with zeroes: the kernel does not yet account per-process
/// resource use, but the structure must be the right size and shape or a libc
/// that reads it would walk off the end of what the kernel wrote.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Rusage {
    pub utime: Timeval,
    pub stime: Timeval,
    pub maxrss: i64,
    pub ixrss: i64,
    pub idrss: i64,
    pub isrss: i64,
    pub minflt: i64,
    pub majflt: i64,
    pub nswap: i64,
    pub inblock: i64,
    pub oublock: i64,
    pub msgsnd: i64,
    pub msgrcv: i64,
    pub nsignals: i64,
    pub nvcsw: i64,
    pub nivcsw: i64,
}

const _: () = assert!(core::mem::size_of::<Timespec>() == 16);
const _: () = assert!(core::mem::size_of::<Timeval>() == 16);
const _: () = assert!(core::mem::size_of::<Iovec>() == 16);
const _: () = assert!(core::mem::size_of::<PollFd>() == 8);
const _: () = assert!(core::mem::size_of::<Sigaction>() == 32);
const _: () = assert!(core::mem::size_of::<Stat>() == 144);
// The record header as the kernel lays it out: 8 + 8 + 2 + 1, padded to the
// 8-byte alignment the following name already requires.
const _: () = assert!(core::mem::size_of::<Dirent64>() == 24);
const _: () = assert!(core::mem::size_of::<Rlimit>() == 16);
// Two timevals (32) plus fourteen machine words (112).
const _: () = assert!(core::mem::size_of::<Rusage>() == 144);
