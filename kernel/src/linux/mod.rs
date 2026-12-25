//! The Linux x86-64 syscall personality.
//!
//! xero's own ABI is a capability ABI: a handle names an object, and a syscall
//! number only names an operation. A Linux program has no handles to name, so
//! running one unchanged needs a second ABI under the same trap: the number in
//! `rax` is a Linux number, `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9` are Linux
//! arguments, an fd indexes a per-process table, and failure is `-errno`.
//!
//! The personality is a property of the domain, chosen when the domain is
//! created and inherited by fork and exec. It is read before `rax` is
//! interpreted, so the two number spaces never overlap: a Linux program cannot
//! reach a native syscall by guessing its number, and a native program cannot
//! reach a Linux one. That is the whole security argument. A Linux personality
//! does not gain authority; it gains a different spelling for the authority the
//! kernel already gives it, plus a descriptor table that is itself a capability
//! table with Linux-shaped names.
//!
//! This module is the dispatcher and the shared machinery. The handlers live in
//! the submodules, one per group of related calls.

use alloc::vec::Vec;

use crate::arch::x86_64::interrupts::InterruptFrame;

/// The numeric surface the personality and its programs share.
pub use xero_abi as abi;

pub mod fd;
pub mod fs;
pub mod layout;
pub mod mem;
pub mod pipe;
pub mod proc;
pub mod start;

/// Which syscall ABI a domain's threads speak.
///
/// Stored as a byte so the dispatcher's decision is a single atomic load, and
/// so a domain that is not yet running can be given one without a lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Personality {
    /// xero's capability ABI. The default for every domain.
    Native = 0,
    /// Linux x86-64. Selected by an explicit spawn/exec flag.
    Linux = 1,
}

impl Personality {
    /// The personality with this encoding, or `None` for a value the ABI does
    /// not define.
    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Personality::Native),
            1 => Some(Personality::Linux),
            _ => None,
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Linux-personality state that a domain carries between syscalls.
///
/// The descriptor table, the program break, and the anonymous-mapping floor all
/// belong to the process, so they live on the domain and survive exec. All of
/// them are bounded: the descriptor table has a fixed ceiling and every page
/// the break or a mapping adds is charged to the domain like any other frame.
/// They are process state rather than address-space state, so `fork` copies
/// them: a child that resumed with a fresh break would see an empty heap where
/// its parent had one.
#[derive(Clone)]
pub struct State {
    /// The program break, as `brk` reports it. Equals `brk_base` until the
    /// program asks for heap.
    pub brk_end: usize,
    /// First address of the heap, on the page after the image's last segment.
    pub brk_base: usize,
    /// End of the contiguous range the heap has actually mapped.
    pub brk_mapped: usize,
    /// Heap runs, oldest first, so a shrinking `brk` can release whole runs
    /// without splitting one.
    pub brk_runs: Vec<(usize, usize)>,
    /// Highest address the anonymous allocator may hand out. It walks down from
    /// here, keeping clear of the stack.
    pub mmap_top: usize,
}

impl State {
    /// Fresh state for a domain whose image ends at `image_end`.
    ///
    /// The heap starts on the next page after the image and the anonymous
    /// allocator sits just below the stack, so the two grow toward each other
    /// and the domain's frame budget, not the address layout, is what stops
    /// them.
    pub fn new(image_end: usize) -> Self {
        let brk_base = (image_end + 0xFFF) & !0xFFF;
        Self {
            brk_end: brk_base,
            brk_base,
            brk_mapped: brk_base,
            brk_runs: Vec::new(),
            mmap_top: layout::MMAP_TOP,
        }
    }
}

/// Translate a kernel error code into a positive Linux errno value.
///
/// The kernel numbers its errors from `-1`; Linux also uses `-1`, for `EPERM`,
/// so the two must never be confused. Every kernel code a syscall can return
/// has an entry here; anything else becomes `EIO` rather than leaking a
/// kernel-internal number into a program's `errno`.
pub fn errno(code: u64) -> u64 {
    use crate::cap::{EACCES, EBADF, ENOMEM, ENOENT, ESTALE, ETIMEDOUT};
    use crate::fsproxy::EIO;
    use crate::fs::{EEXIST, EXDEV};
    use crate::process::{ECHILD, ESRCH};
    use crate::user::{EFAULT, EPERM, EINVAL};

    if code == EFAULT {
        abi::errno::EFAULT
    } else if code == EINVAL {
        abi::errno::EINVAL
    } else if code == EBADF {
        abi::errno::EBADF
    } else if code == EACCES {
        abi::errno::EACCES
    } else if code == ENOMEM {
        abi::errno::ENOMEM
    } else if code == ETIMEDOUT {
        abi::errno::ETIMEDOUT
    } else if code == ENOENT {
        abi::errno::ENOENT
    } else if code == EIO {
        abi::errno::EIO
    } else if code == EEXIST {
        abi::errno::EEXIST
    } else if code == ESTALE {
        abi::errno::ESTALE
    } else if code == EXDEV {
        abi::errno::EXDEV
    } else if code == ECHILD {
        abi::errno::ECHILD
    } else if code == ESRCH {
        abi::errno::ESRCH
    } else if code == EPERM {
        abi::errno::EPERM
    } else {
        abi::errno::EIO
    }
}

/// Translate a kernel error code into the negative value reported in `rax`.
pub fn to_linux(code: u64) -> u64 {
    abi::errno::fail(errno(code)) as u64
}

/// Dispatch one Linux syscall and store its result in the frame.
///
/// The caller has already decided the domain is Linux-personality, so every
/// number here means what the Linux ABI says it means. An unimplemented number
/// is `ENOSYS`: a deliberate, testable answer, never a silent zero.
pub fn dispatch(frame: &mut InterruptFrame) {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns its domain for its whole lifetime, and
    // the dispatcher runs with interrupts and preemption disabled.
    let domain = unsafe { &*domain };

    frame.rax = match frame.rax {
        abi::syscall::READ => fs::read(frame, domain),
        abi::syscall::WRITE => fs::write(frame, domain),
        abi::syscall::READV => fs::readv(frame, domain),
        abi::syscall::WRITEV => fs::writev(frame, domain),
        abi::syscall::MPROTECT => mem::mprotect(frame, domain),
        abi::syscall::PREAD64 => fs::pread64(frame, domain),
        abi::syscall::ACCESS => fs::access(frame, domain),
        abi::syscall::OPEN => fs::open(frame, domain),
        abi::syscall::CLOSE => fs::close(frame, domain),
        abi::syscall::STAT => fs::stat(frame, domain),
        abi::syscall::FSTAT => fs::fstat(frame, domain),
        abi::syscall::LSTAT => fs::lstat(frame, domain),
        abi::syscall::LSEEK => fs::lseek(frame, domain),
        abi::syscall::PIPE => fs::pipe(frame, domain),
        abi::syscall::DUP => fs::dup(frame, domain),
        abi::syscall::DUP2 => fs::dup2(frame, domain),
        abi::syscall::EXIT => proc::exit(frame, domain),
        abi::syscall::EXIT_GROUP => proc::exit(frame, domain),
        abi::syscall::FCNTL => fs::fcntl(frame, domain),
        abi::syscall::GETCWD => fs::getcwd(frame, domain),
        abi::syscall::RENAME => fs::rename(frame, domain),
        abi::syscall::MKDIR => fs::mkdir(frame, domain),
        abi::syscall::RMDIR => fs::rmdir(frame, domain),
        abi::syscall::UNLINK => fs::unlink(frame, domain),
        abi::syscall::READLINK => fs::readlink(frame, domain),
        abi::syscall::GETDENTS64 => fs::getdents64(frame, domain),
        abi::syscall::OPENAT => fs::openat(frame, domain),
        abi::syscall::MKDIRAT => fs::mkdirat(frame, domain),
        abi::syscall::NEWFSTATAT => fs::newfstatat(frame, domain),
        abi::syscall::UNLINKAT => fs::unlinkat(frame, domain),
        abi::syscall::RENAMEAT => fs::renameat(frame, domain),
        abi::syscall::READLINKAT => fs::readlinkat(frame, domain),
        abi::syscall::RENAMEAT2 => fs::renameat2(frame, domain),
        abi::syscall::BRK => mem::brk(frame, domain),
        abi::syscall::MMAP => mem::mmap(frame, domain),
        abi::syscall::MUNMAP => mem::munmap(frame, domain),
        abi::syscall::DUP3 => fs::dup3(frame, domain),
        abi::syscall::PIPE2 => fs::pipe2(frame, domain),
        abi::syscall::GETPID => proc::getpid(frame, domain),
        abi::syscall::GETPPID => proc::getppid(frame, domain),
        abi::syscall::GETUID => proc::getuid(frame, domain),
        abi::syscall::GETGID => proc::getgid(frame, domain),
        abi::syscall::GETEUID => proc::geteuid(frame, domain),
        abi::syscall::GETEGID => proc::getegid(frame, domain),
        abi::syscall::GETRANDOM => proc::getrandom(frame, domain),
        abi::syscall::PRLIMIT64 => proc::prlimit64(frame, domain),
        abi::syscall::SET_TID_ADDRESS => proc::set_tid_address(frame, domain),
        abi::syscall::SET_ROBUST_LIST => proc::set_robust_list(frame, domain),
        abi::syscall::RSEQ => proc::rseq(frame, domain),
        abi::syscall::FORK => proc::fork(frame, domain),
        abi::syscall::VFORK => proc::vfork(frame, domain),
        abi::syscall::CLONE => proc::clone(frame, domain),
        abi::syscall::EXECVE => proc::execve(frame, domain),
        abi::syscall::WAIT4 => proc::wait4(frame, domain),
        abi::syscall::KILL => proc::kill(frame, domain),
        abi::syscall::RT_SIGACTION => proc::rt_sigaction(frame, domain),
        abi::syscall::RT_SIGPROCMASK => proc::rt_sigprocmask(frame, domain),
        abi::syscall::RT_SIGRETURN => proc::rt_sigreturn(frame, domain),
        abi::syscall::ARCH_PRCTL => proc::arch_prctl(frame, domain),
        _ => abi::errno::fail(abi::errno::ENOSYS) as u64,
    };
}

/// Deterministic checks of the personality's translation tables.
///
/// The kernel numbers its errors from `-1` and Linux uses `-1` for `EPERM`, so
/// a mapping mistake would silently turn one error into another. That is worth
/// a boot-time assertion rather than a comment.
pub fn self_test() {
    use crate::cap::{EACCES, EBADF, ENOMEM, ENOENT, ESTALE, ETIMEDOUT};
    use crate::fs::{EEXIST, EXDEV};
    use crate::fsproxy::EIO;
    use crate::user::{EFAULT, EINVAL};

    let cases = [
        (EFAULT, 14, "EFAULT"),
        (EINVAL, 22, "EINVAL"),
        (EBADF, 9, "EBADF"),
        (EACCES, 13, "EACCES"),
        (ENOMEM, 12, "ENOMEM"),
        (ETIMEDOUT, 110, "ETIMEDOUT"),
        (ENOENT, 2, "ENOENT"),
        (EIO, 5, "EIO"),
        (EEXIST, 17, "EEXIST"),
        (ESTALE, 116, "ESTALE"),
        (EXDEV, 18, "EXDEV"),
        (crate::process::ECHILD, 10, "ECHILD"),
        (crate::process::ESRCH, 3, "ESRCH"),
        (crate::user::EPERM, 1, "EPERM"),
    ];
    for (kernel, linux, name) in cases {
        assert_eq!(
            to_linux(kernel),
            abi::errno::fail(linux) as u64,
            "linux: {name} translation"
        );
    }
    // A code the table does not know must not leak a kernel-internal value.
    assert_eq!(
        to_linux(crate::elf::EROLLBACK),
        abi::errno::fail(abi::errno::EIO) as u64,
        "linux: unknown code translation"
    );
    assert_eq!(Personality::from_byte(0), Some(Personality::Native));
    assert_eq!(Personality::from_byte(1), Some(Personality::Linux));
    assert_eq!(Personality::from_byte(2), None);
    pipe::self_test();
    println!("    linux  : ok (errno and personality translation)");
}
