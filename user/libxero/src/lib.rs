//! Minimal `no_std` userland runtime for xero.
//!
//! This crate is the whole boundary between a Rust program and the kernel's
//! existing syscall ABI (numbers 0–30 and 37–42). It contains three
//! kinds of code and nothing else:
//!
//! * the `syscall` primitive and thin, `unsafe`-free wrappers over it;
//! * `_start`, the panic handler, and the `mem*` glue a bare-metal static link
//!   needs;
//! * `print!`/`println!` over `SYS_WRITE`, which is the kernel's ambient console
//!   debug path: it needs no capability and is not a transport a service should
//!   use for real output. Programs that own a console capability should write
//!   through it instead.
//!
//! There is no `std` and no `alloc`. A user program is a fixed static image at
//! `0x400000`; every buffer it needs is on its stack or in a mapped memory
//! object, so a heap would add failure paths without adding authority.
//!
//! Wrappers return the kernel's signed result split into a [`Result`]: a
//! non-negative value is success and a negative value is the kernel errno
//! (for example [`EBADF`]). No wrapper panics on a programmer or user error.
//!
//! # Bootstrap ABI
//!
//! Every ELF child, whether created by `SYS_SPAWN_ELF`, `SYS_SPAWN_FDS`, or
//! `SYS_EXEC`, starts with `rsp` at a fixed bootstrap area near the top of its
//! stack. The first five words are a header: magic, `argc`, `argv`, `envp`, and
//! the inherited handle count. The handle numbers follow the header at
//! [`HANDLES_OFFSET`]; `argv` points at a NUL-terminated pointer array and the
//! NUL-terminated strings. `envp` is zero until an environment ABI exists.
//!
//! [`BootInfo`] wraps that area. [`BootInfo::args`] iterates `argv`,
//! [`BootInfo::handles`] reads the inherited handles, and [`BootInfo::arg`]
//! returns one argument. A program that only needs its first handle can call
//! `boot.handle(0)`. The old layout, where `[rsp]` was the first handle, is
//! gone.

#![no_std]

pub mod posix;

use core::ffi::c_void;
use core::fmt;

/// Syscall numbers, fixed by the kernel ABI.
pub mod sys {
    pub const PING: u64 = 0;
    pub const EXIT: u64 = 1;
    pub const WRITE: u64 = 2;
    pub const ENDPOINT_CREATE: u64 = 3;
    pub const SEND: u64 = 4;
    pub const RECV: u64 = 5;
    pub const CLOSE: u64 = 6;
    pub const MEMORY_CREATE: u64 = 8;
    pub const MAP: u64 = 9;
    pub const UNMAP: u64 = 10;
    pub const NAMESPACE_CREATE: u64 = 11;
    pub const BIND: u64 = 12;
    pub const LOOKUP: u64 = 13;
    pub const SPAWN: u64 = 14;
    pub const WAIT: u64 = 15;
    pub const ATTENUATE: u64 = 17;
    pub const REVOKE: u64 = 18;
    pub const JOB_CREATE: u64 = 22;
    pub const JOB_CONTROL: u64 = 23;
    pub const SPAWN_IN: u64 = 24;
    pub const SEND_CAP: u64 = 7;
    pub const OPEN: u64 = 25;
    pub const READ: u64 = 26;
    pub const FILE_WRITE: u64 = 27;
    pub const SEEK: u64 = 28;
    pub const CREATE: u64 = 29;
    pub const UNLINK: u64 = 30;
    pub const RENAME: u64 = 31;
    pub const STAT: u64 = 32;
    pub const ENUMERATE: u64 = 33;
    pub const SYNC: u64 = 34;
    pub const FS_MOUNT: u64 = 35;
    pub const FS_ATTACH: u64 = 36;
    pub const SIGNAL: u64 = 37;
    pub const SIGRETURN: u64 = 38;
    pub const MMAP: u64 = 39;
    pub const SPAWN_ELF: u64 = 40;
    pub const EXEC: u64 = 41;
    pub const SPAWN_FDS: u64 = 42;
    /// `SYS_SPAWN_ELF` flag word bit 63: run the image under the Linux ABI.
    pub const PERSONALITY_LINUX: u64 = 1 << 63;
    /// `SYS_SPAWN_ELF` flag word bit 62: `r9` is the root directory handle.
    pub const PERSONALITY_LINUX_ROOT: u64 = 1 << 62;
    pub const IRQ_WAIT: u64 = 16;
    pub const MMIO_MAP: u64 = 19;
    pub const DMA_MAP: u64 = 20;
    pub const DMA_UNMAP: u64 = 21;
}

/// Capability rights, as the kernel's bitmask. Only the bits a user program
/// needs to name an attenuation are listed.
pub mod rights {
    pub const GRANT: u64 = 1 << 2;
    pub const MAP: u64 = 1 << 4;
    pub const READ: u64 = 1 << 5;
    pub const WRITE: u64 = 1 << 6;
    pub const LOOKUP: u64 = 1 << 9;
}

/// Kernel errno values, as the signed return of a syscall.
pub const EFAULT: i64 = -1;
pub const EINVAL: i64 = -2;
pub const EBADF: i64 = -3;
pub const EACCES: i64 = -4;
pub const ENOMEM: i64 = -5;
pub const ETIMEDOUT: i64 = -6;
pub const ENOENT: i64 = -7;
pub const EIO: i64 = -8;
pub const EEXIST: i64 = -9;
pub const ESTALE: i64 = -10;
pub const EXDEV: i64 = -11;

/// One endpoint message: an optional transferred capability handle followed by
/// four words. The kernel writes this exact layout for `SYS_RECV`.
#[repr(C)]
pub struct Message {
    pub cap: u64,
    pub words: [u64; 4],
}

/// Bootstrap layout shared with `kernel/src/elf.rs`.
pub const BOOTSTRAP_MAGIC: u64 = u64::from_le_bytes(*b"xeroboot");
pub const BOOTSTRAP_BYTES: usize = 2048;
pub const BOOTSTRAP_HEADER_WORDS: usize = 5;
pub const HANDLES_OFFSET: usize = BOOTSTRAP_HEADER_WORDS * 8;
pub const MAX_ARGS: usize = 8;
pub const MAX_ARG_BYTES: usize = 128;

/// The kernel-written header at the top of a fresh stack.
///
/// Constructed by `_start` from the incoming `rsp`. All reads are bounds-checked
/// against the fixed bootstrap area; a malformed pointer yields `None` instead
/// of a fault.
#[repr(C)]
pub struct BootInfo {
    base: usize,
}

impl BootInfo {
    /// Read one 64-bit header word.
    fn word(&self, index: usize) -> u64 {
        // SAFETY: `_start` receives `rsp` inside the mapped bootstrap page, and
        // index is at most four. The kernel wrote the words before entry.
        unsafe { core::ptr::read_unaligned((self.base as *const u64).add(index)) }
    }

    /// Whether the kernel's bootstrap magic is present.
    pub fn valid(&self) -> bool {
        self.word(0) == BOOTSTRAP_MAGIC
    }

    /// Number of arguments, including `argv[0]`.
    pub fn argc(&self) -> usize {
        self.word(1) as usize
    }

    /// Number of inherited handles.
    pub fn handle_count(&self) -> usize {
        self.word(4) as usize
    }

    /// One inherited handle by position.
    pub fn handle(&self, index: usize) -> Option<u64> {
        self.handles().get(index).copied()
    }

    /// The inherited handle array, clamped to the bootstrap area.
    pub fn handles(&self) -> &[u64] {
        let room = (BOOTSTRAP_BYTES - HANDLES_OFFSET) / 8;
        let count = self.handle_count().min(room);
        // SAFETY: the handle array starts at `base + HANDLES_OFFSET` and the
        // kernel wrote `count` words there before entry; `count` is clamped to
        // the bytes that remain in the fixed area.
        unsafe {
            core::slice::from_raw_parts((self.base + HANDLES_OFFSET) as *const u64, count)
        }
    }

    /// One argument by position, or `None` when the index is out of range or
    /// the header's `argv` does not point inside the bootstrap area.
    pub fn arg(&self, index: usize) -> Option<&[u8]> {
        if index >= self.argc() {
            return None;
        }
        let argv = self.word(2) as usize;
        let end = self.base.checked_add(BOOTSTRAP_BYTES)?;
        if argv < self.base || argv >= end {
            return None;
        }
        let slot = argv.checked_add(index.checked_mul(8)?)?;
        if slot.checked_add(8)? > end {
            return None;
        }
        // SAFETY: `slot` is 8 bytes inside the mapped bootstrap area and was
        // written by the kernel before entry.
        let pointer = unsafe { core::ptr::read_unaligned(slot as *const u64) };
        self.cstr(pointer as usize)
    }

    /// Iterate the arguments.
    pub fn args(&self) -> Args<'_> {
        Args {
            info: self,
            index: 0,
        }
    }

    /// No environment ABI exists yet, so the environment is empty.
    pub fn env(&self) -> core::iter::Empty<&[u8]> {
        core::iter::empty()
    }

    /// Decode a NUL-terminated string that must lie inside the bootstrap area.
    fn cstr(&self, pointer: usize) -> Option<&[u8]> {
        let end = self.base.checked_add(BOOTSTRAP_BYTES)?;
        if pointer < self.base || pointer >= end {
            return None;
        }
        let mut len = 0;
        while pointer + len < end {
            // SAFETY: `pointer + len` is inside the mapped bootstrap area.
            let byte = unsafe { *((pointer as *const u8).add(len)) };
            if byte == 0 {
                // SAFETY: the loop found the terminator inside the area.
                return Some(unsafe { core::slice::from_raw_parts(pointer as *const u8, len) });
            }
            len += 1;
        }
        None
    }
}

/// Iterator over [`BootInfo::args`].
pub struct Args<'a> {
    info: &'a BootInfo,
    index: usize,
}

impl<'a> Iterator for Args<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let arg = self.info.arg(self.index)?;
        self.index += 1;
        Some(arg)
    }
}

/// A stack-built argument block for the `*_args` syscalls.
///
/// The block is `count` followed by `(pointer, length)` pairs. It borrows each
/// argument only for the duration of the syscall; the kernel copies every
/// string before it creates a child.
pub struct ArgBlock {
    words: [u64; 1 + MAX_ARGS * 2],
}

impl ArgBlock {
    /// Build a block from argument slices.
    pub fn new(args: &[&[u8]]) -> Result<Self> {
        if args.len() > MAX_ARGS {
            return Err(EINVAL);
        }
        let mut words = [0u64; 1 + MAX_ARGS * 2];
        words[0] = args.len() as u64;
        for (index, arg) in args.iter().enumerate() {
            if arg.len() > MAX_ARG_BYTES || arg.contains(&0) {
                return Err(EINVAL);
            }
            words[1 + index * 2] = arg.as_ptr() as u64;
            words[2 + index * 2] = arg.len() as u64;
        }
        Ok(Self { words })
    }

    fn address(&self) -> u64 {
        self.words.as_ptr() as u64
    }
}

/// A successful result is a non-negative `u64`; a failure is a kernel errno.
pub type Result<T> = core::result::Result<T, i64>;

#[inline]
fn result(raw: i64) -> Result<u64> {
    if raw < 0 {
        Err(raw)
    } else {
        Ok(raw as u64)
    }
}

/// The one hardware boundary in this crate.
///
/// # Safety
///
/// `number` must be a syscall this kernel implements and the argument registers
/// must match that syscall's documented contract. A buffer pointer must be
/// readable/writable in the caller's address space for the length given.
#[inline(always)]
unsafe fn syscall6(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    let ret: i64;
    // SAFETY: the caller upholds the syscall contract; the kernel validates
    // every user pointer before it touches it. `syscall` clobbers rcx/r11.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall3(number: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    // SAFETY: forwarded to `syscall6`, which carries the contract.
    unsafe { syscall6(number, a1, a2, a3, 0, 0, 0) }
}

#[inline(always)]
unsafe fn syscall2(number: u64, a1: u64, a2: u64) -> i64 {
    // SAFETY: forwarded to `syscall6`, which carries the contract.
    unsafe { syscall6(number, a1, a2, 0, 0, 0, 0) }
}

#[inline(always)]
unsafe fn syscall1(number: u64, a1: u64) -> i64 {
    // SAFETY: forwarded to `syscall6`, which carries the contract.
    unsafe { syscall6(number, a1, 0, 0, 0, 0, 0) }
}

#[inline(always)]
unsafe fn syscall0(number: u64) -> i64 {
    // SAFETY: forwarded to `syscall6`, which carries the contract.
    unsafe { syscall6(number, 0, 0, 0, 0, 0, 0) }
}

#[inline]
fn ptr_len(bytes: &[u8]) -> (u64, u64) {
    (bytes.as_ptr() as u64, bytes.len() as u64)
}

/// Leave user mode with `status`. Never returns.
pub fn exit(status: i32) -> ! {
    // SAFETY: SYS_EXIT has no pointer arguments; if it ever returns, parking
    // the thread is safer than running past the end of the program.
    unsafe {
        let _ = syscall1(sys::EXIT, status as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Write bytes to the kernel console. This is an ambient debug path, not a
/// capability-gated stream: any ring-3 program may call it.
pub fn write(bytes: &[u8]) -> Result<usize> {
    let (ptr, len) = ptr_len(bytes);
    // SAFETY: `bytes` is a live slice in this program's address space for `len`.
    result(unsafe { syscall3(sys::WRITE, ptr, len, 0) }).map(|n| n as usize)
}

/// Open `path` relative to `dir`.
///
/// `dir` is either a directory handle, where the path stays inside that
/// subtree, or a namespace handle, where the first component names a mount and
/// the rest is opened inside it. A namespace path needs `LOOKUP` on the
/// namespace; the resolved handle never carries more than the mount entry did.
pub fn open(dir: u64, path: &[u8], flags: u64) -> Result<u64> {
    let (ptr, len) = ptr_len(path);
    // SAFETY: `path` is a live byte slice for `len`.
    result(unsafe { syscall6(sys::OPEN, dir, ptr, len, flags, 0, 0) })
}

/// Read into `buf`, returning the number of bytes read (short at EOF).
pub fn read(file: u64, buf: &mut [u8]) -> Result<usize> {
    let (ptr, len) = ptr_len(buf);
    // SAFETY: `buf` is a live writable slice for `len`.
    result(unsafe { syscall3(sys::READ, file, ptr, len) }).map(|n| n as usize)
}

/// Write `buf` through a writable file handle.
pub fn file_write(file: u64, buf: &[u8]) -> Result<usize> {
    let (ptr, len) = ptr_len(buf);
    // SAFETY: `buf` is a live readable slice for `len`.
    result(unsafe { syscall3(sys::FILE_WRITE, file, ptr, len) }).map(|n| n as usize)
}

/// Move a file description's offset. `whence` is 0 (set), 1 (current), or 2
/// (end), matching the kernel's contract.
pub fn seek(file: u64, offset: i64, whence: u8) -> Result<u64> {
    // SAFETY: the offset is signed by contract; no pointer is involved.
    result(unsafe { syscall3(sys::SEEK, file, offset as u64, whence as u64) })
}

/// `SYS_MMAP` flag: make the private mapping writable.
pub const MMAP_WRITE: u64 = 1;
/// `SYS_MMAP` flag: write the mapping back to the file at `munmap`.
///
/// Requires [`MMAP_WRITE`] and a handle opened for writing. The mapping is
/// still a private copy, not a coherent page cache: two mappings of one file
/// do not observe each other, and the writeback copies the whole mapped range
/// at `munmap`, so the last unmap wins. See ADR-0068.
pub const MMAP_SHARED: u64 = 2;
/// `SYS_MMAP` flag: make the private mapping executable.
///
/// Cannot be combined with [`MMAP_WRITE`] or [`MMAP_SHARED`] (W^X). The handle
/// needs only read access, because readable bytes can already be spawned. See
/// ADR-0069.
pub const MMAP_EXEC: u64 = 4;

/// Map `len` bytes of `file` at `offset`, which must be page-aligned.
///
/// `hint` is a page-aligned address or `0` to let the kernel choose. A private
/// mapping's writes stay in the mapping and never reach the file; with
/// [`MMAP_SHARED`] the mapped range is written back by [`munmap`] instead. A
/// mapping is non-executable unless [`MMAP_EXEC`] asks for it, and bytes past
/// EOF are zero-filled. Returns the mapped base address.
pub fn mmap(file: u64, offset: u64, len: usize, flags: u64, hint: usize) -> Result<usize> {
    // SAFETY: no user pointer is passed; the kernel validates the handle, range,
    // and flags, and writes only to its own mapping table.
    result(unsafe { syscall6(sys::MMAP, file, hint as u64, len as u64, offset, flags, 0) })
        .map(|base| base as usize)
}

/// Remove a private file mapping created by [`mmap`].
pub fn munmap(addr: usize, pages: usize) -> Result<()> {
    // SAFETY: both arguments are plain values; the kernel matches them against
    // its own mapping list before touching any page table.
    result(unsafe { syscall2(sys::UNMAP, addr as u64, pages as u64) }).map(|_| ())
}

/// Create a writable file in `dir` and return its open description.
pub fn create(dir: u64, name: &[u8]) -> Result<u64> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice for `len`; `r10` is the mode word and
    // zero selects a regular file.
    result(unsafe { syscall6(sys::CREATE, dir, ptr, len, 0, 0, 0) })
}

/// Remove a name from `dir`. An open description keeps the bytes alive.
pub fn unlink(dir: u64, name: &[u8]) -> Result<()> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice for `len`; `r10` is the mode word and
    // zero selects a file unlink.
    result(unsafe { syscall6(sys::UNLINK, dir, ptr, len, 0, 0, 0) }).map(|_| ())
}

/// Create a directory named `name` under `dir` and return its handle.
pub fn mkdir(dir: u64, name: &[u8]) -> Result<u64> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice for `len`; `r10` bit 0 asks for a
    // directory and no other mode bit is defined.
    result(unsafe { syscall6(sys::CREATE, dir, ptr, len, 1, 0, 0) })
}

/// Remove an empty directory named `name` from `dir`.
pub fn rmdir(dir: u64, name: &[u8]) -> Result<()> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: as `mkdir`; `r10` bit 0 selects directory removal.
    result(unsafe { syscall6(sys::UNLINK, dir, ptr, len, 1, 0, 0) }).map(|_| ())
}

/// Metadata returned by [`stat`], matching the kernel's 32-byte record.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Stat {
    pub size: u64,
    pub is_dir: u64,
    pub writable: u64,
    pub children: u64,
}

impl Stat {
    pub fn is_dir(&self) -> bool {
        self.is_dir != 0
    }

    pub fn writable(&self) -> bool {
        self.writable != 0
    }
}

/// One name returned by [`enumerate`], matching the kernel's 48-byte record.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DirEntry {
    pub is_dir: u64,
    pub name_len: u64,
    pub name: [u8; 32],
}

impl DirEntry {
    pub const fn empty() -> Self {
        Self {
            is_dir: 0,
            name_len: 0,
            name: [0; 32],
        }
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(self.name.len())]
    }
}

/// Rename `src` in `src_dir` to `dst` in `dst_dir`. Only files move, and both
/// parents must be in the same mount.
pub fn rename(src_dir: u64, src: &[u8], dst_dir: u64, dst: &[u8]) -> Result<()> {
    let (src_ptr, src_len) = ptr_len(src);
    let (dst_ptr, dst_len) = ptr_len(dst);
    // SAFETY: both names are live slices for their lengths; the kernel checks
    // the handles, rights, and mount identity.
    result(unsafe {
        syscall6(
            sys::RENAME, src_dir, src_ptr, src_len, dst_dir, dst_ptr, dst_len,
        )
    })
    .map(|_| ())
}

/// Metadata for `handle` itself when `path` is empty, or for `path` under a
/// directory or namespace handle.
///
/// A namespace handle needs a non-empty path: its first component names a
/// mount, exactly as [`open`] resolves it.
pub fn stat(handle: u64, path: &[u8]) -> Result<Stat> {
    let mut out = Stat::default();
    let (ptr, len) = if path.is_empty() {
        (0, 0)
    } else {
        ptr_len(path)
    };
    // SAFETY: `path` is live for `len`; `out` is a live 32-byte record.
    result(unsafe {
        syscall6(
            sys::STAT,
            handle,
            ptr,
            len,
            &mut out as *mut Stat as u64,
            core::mem::size_of::<Stat>() as u64,
            0,
        )
    })
    .map(|_| out)
}

/// Copy directory entries starting at `cursor`. Returns the number written;
/// advance the cursor by it and stop at zero.
pub fn enumerate(dir: u64, cursor: u64, out: &mut [DirEntry]) -> Result<usize> {
    let (ptr, len) = (
        out.as_mut_ptr() as u64,
        (out.len() * core::mem::size_of::<DirEntry>()) as u64,
    );
    // SAFETY: `out` is a live writable slice of that many bytes.
    result(unsafe { syscall6(sys::ENUMERATE, dir, cursor, ptr, len, 0, 0) })
        .map(|count| count as usize)
}

/// Commit through `level` (0..=2). The volatile backends return sequence `0`.
pub fn sync(handle: u64, level: u64) -> Result<u64> {
    // SAFETY: no pointer arguments; the kernel validates the level and handle.
    result(unsafe { syscall2(sys::SYNC, handle, level) })
}

/// Round-trip through the kernel fast path. Used to make a server delay long
/// enough for a client to be observed with a request outstanding.
pub fn ping() -> Result<()> {
    // SAFETY: no pointer arguments.
    result(unsafe { syscall0(sys::PING) }).map(|_| ())
}

/// Install a narrowed duplicate of `handle` in this domain.
pub fn attenuate(handle: u64, rights: u64) -> Result<u64> {
    // SAFETY: both arguments are plain values; the kernel checks that the
    // requested mask is a subset of the handle's current rights.
    result(unsafe { syscall2(sys::ATTENUATE, handle, rights) })
}

/// Move `handle` through `endpoint`. The sender loses the handle.
pub fn send_cap(endpoint: u64, handle: u64, words: [u64; 4]) -> Result<()> {
    // SAFETY: the kernel validates the endpoint handle, the moved handle, and
    // the four plain words.
    result(unsafe {
        syscall6(
            sys::SEND_CAP,
            endpoint,
            handle,
            words[0],
            words[1],
            words[2],
            words[3],
        )
    })
    .map(|_| ())
}

/// Create a child job charged with the given limits.
pub fn job_create(name: &[u8], frames: u64, threads: u64, children: u64) -> Result<u64> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice; the kernel copies it before return.
    result(unsafe {
        syscall6(
            sys::JOB_CREATE,
            ptr,
            len,
            frames,
            threads,
            children,
            0,
        )
    })
}

/// Kill a job and its descendants. Requires `KILL` on the handle.
pub fn job_kill(job: u64) -> Result<()> {
    // SAFETY: handles are plain values; the kernel validates them.
    result(unsafe { syscall3(sys::JOB_CONTROL, job, 2, 0) }).map(|_| ())
}

/// As [`spawn_fds`], but the child is charged to `job` instead of this job.
pub fn spawn_fds_in(image: &[u8], job: u64, handles: &[u64]) -> Result<u64> {
    spawn_fds_args_in(image, job, handles, &[])
}

/// As [`spawn_fds_args`], but the child is charged to `job` instead of this job.
pub fn spawn_fds_args_in(
    image: &[u8],
    job: u64,
    handles: &[u64],
    args: &[&[u8]],
) -> Result<u64> {
    const MAX_INHERIT: usize = 8;
    if handles.len() > MAX_INHERIT {
        return Err(EINVAL);
    }
    let block = ArgBlock::new(args)?;
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image`, `handles`, and `block` are live for the call.
    result(unsafe {
        syscall6(
            sys::SPAWN_FDS,
            ptr,
            len,
            job,
            handles.as_ptr() as u64,
            handles.len() as u64,
            block.address(),
        )
    })
}

/// Versioned block `SYS_SPAWN_IN` reads when bit 63 of `rdx` is set.
#[repr(C)]
struct SpawnInExtra {
    magic: u32,
    version: u16,
    handle_count: u16,
    argv_count: u32,
    envp_count: u32,
    handles_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    reserved: u64,
}

/// Extended flag in `SYS_SPAWN_IN`'s job argument.
const SPAWN_IN_EXTENDED: u64 = 1 << 63;

/// Spawn a flat image into `job` with inherited handles and arguments.
///
/// `job` of `0` selects the caller's job. The child starts with the same
/// `xeroboot` bootstrap header as an ELF child, so [`BootInfo`] sees the
/// inherited handles and `argv`. This is the extended form of `SYS_SPAWN_IN`;
/// [`spawn_fds`] remains the ELF path.
pub fn spawn_in_fds(image: &[u8], job: u64, handles: &[u64]) -> Result<u64> {
    spawn_in_fds_args(image, job, handles, &[])
}

/// As [`spawn_in_fds`], with arguments.
pub fn spawn_in_fds_args(
    image: &[u8],
    job: u64,
    handles: &[u64],
    args: &[&[u8]],
) -> Result<u64> {
    const MAX_INHERIT: usize = 8;
    if handles.len() > MAX_INHERIT {
        return Err(EINVAL);
    }
    let block = ArgBlock::new(args)?;
    let extra = SpawnInExtra {
        magic: u32::from_le_bytes(*b"SIN1"),
        version: 1,
        handle_count: handles.len() as u16,
        argv_count: args.len() as u32,
        envp_count: 0,
        handles_ptr: handles.as_ptr() as u64,
        argv_ptr: block.address(),
        envp_ptr: 0,
        reserved: 0,
    };
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image`, `handles`, `block`, and `extra` are live for the call.
    result(unsafe {
        syscall6(
            sys::SPAWN_IN,
            ptr,
            len,
            job | SPAWN_IN_EXTENDED,
            0,
            0,
            &extra as *const SpawnInExtra as u64,
        )
    })
}

/// Close a handle.
pub fn close(handle: u64) -> Result<()> {
    // SAFETY: a handle is a plain value; the kernel validates it.
    result(unsafe { syscall1(sys::CLOSE, handle) }).map(|_| ())
}

/// Create a fresh endpoint and return its handle.
pub fn endpoint_create() -> Result<u64> {
    // SAFETY: no pointer arguments.
    result(unsafe { syscall0(sys::ENDPOINT_CREATE) })
}

/// Send four words to `endpoint`, blocking for at most `timeout_ms` (0 selects
/// the kernel's bounded default).
pub fn send(endpoint: u64, words: [u64; 4], timeout_ms: u64) -> Result<()> {
    // SAFETY: words are plain values and the handle is validated by the kernel.
    result(unsafe {
        syscall6(
            sys::SEND,
            endpoint,
            words[0],
            words[1],
            words[2],
            words[3],
            timeout_ms,
        )
    })
    .map(|_| ())
}

/// Receive one message. A transferred capability, if present, is installed in
/// this domain and its handle is returned in [`Message::cap`].
pub fn recv(endpoint: u64, timeout_ms: u64) -> Result<Message> {
    let mut buffer = [0u64; 5];
    // SAFETY: `buffer` is a live writable array of exactly the 40 bytes the
    // kernel writes for one message.
    result(unsafe { syscall3(sys::RECV, endpoint, buffer.as_mut_ptr() as u64, timeout_ms) })?;
    Ok(Message {
        cap: buffer[0],
        words: [buffer[1], buffer[2], buffer[3], buffer[4]],
    })
}

/// Revoke this capability's lineage, invalidating every handle and mapping
/// derived from it. Requires `CONTROL`.
pub fn revoke(handle: u64) -> Result<()> {
    // SAFETY: a handle is a plain value; the kernel validates it.
    result(unsafe { syscall1(sys::REVOKE, handle) }).map(|_| ())
}

/// Create or restart a filesystem mount. `mode` is 0 (create) or 1 (restart).
///
/// The caller must hold the boot `FsManager` with `MOUNT`; `server` is a live
/// process handle and `bootstrap` is an endpoint with `SEND|RECV|GRANT`.
pub fn fs_mount(
    mode: u64,
    manager: u64,
    restart_root: u64,
    server: u64,
    bootstrap: u64,
    timeout_ms: u64,
) -> Result<u64> {
    // SAFETY: every argument is a plain value; the kernel validates handles and
    // the timeout before it performs any handshake.
    result(unsafe {
        syscall6(
            sys::FS_MOUNT,
            mode,
            manager,
            restart_root,
            server,
            bootstrap,
            timeout_ms,
        )
    })
}

/// Attach this domain to a live server-backed directory.
pub fn fs_attach(dir: u64, timeout_ms: u64) -> Result<u64> {
    // SAFETY: handles and the timeout are plain values.
    result(unsafe { syscall3(sys::FS_ATTACH, dir, timeout_ms, 0) })
}

/// Start a flat image as a child process in the caller's job.
///
/// The bytes are mapped verbatim at `CODE_VIRT` rather than parsed as ELF, so a
/// caller can start a two-byte `jmp $` without shipping an ELF. This is the
/// original `SYS_SPAWN` path.
pub fn spawn(image: &[u8]) -> Result<u64> {
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image` is live for `len` bytes for the duration of the call.
    result(unsafe { syscall2(sys::SPAWN, ptr, len) })
}

/// Load a static ELF64 executable into a fresh process.
pub fn spawn_elf(image: &[u8]) -> Result<u64> {
    spawn_elf_args(image, &[])
}

/// Load a static ELF64 executable with arguments.
pub fn spawn_elf_args(image: &[u8], args: &[&[u8]]) -> Result<u64> {
    let block = ArgBlock::new(args)?;
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image` is a live byte slice for `len`, and `block` is live for
    // the duration of the syscall.
    result(unsafe { syscall6(sys::SPAWN_ELF, ptr, len, 0, block.address(), 0, 0) })
}

/// Load a static ELF64 executable under the Linux ABI in `job`, rooted at the
/// directory handle `root`.
///
/// The child runs in a Linux-personality domain whose absolute paths resolve
/// through `root` (a live directory handle carrying `LOOKUP`) and whose
/// stdout/stdin/stderr are the kernel console. `args` becomes the Linux
/// `argc`/`argv` vector; `job` of `0` charges the caller's job.
pub fn spawn_elf_linux_args(
    image: &[u8],
    job: u64,
    root: u64,
    args: &[&[u8]],
) -> Result<u64> {
    let block = ArgBlock::new(args)?;
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image` and `block` are live for the call; the kernel validates
    // `root`, the image bytes, and every user pointer before it acts.
    result(unsafe {
        syscall6(
            sys::SPAWN_ELF,
            ptr,
            len,
            job,
            block.address(),
            sys::PERSONALITY_LINUX | sys::PERSONALITY_LINUX_ROOT,
            root,
        )
    })
}

/// Load a static ELF64 executable and clone `handles` into its table.
///
/// The kernel accepts at most eight handles. The child finds them after the
/// bootstrap header at [`HANDLES_OFFSET`].
pub fn spawn_fds(image: &[u8], handles: &[u64]) -> Result<u64> {
    spawn_fds_args(image, handles, &[])
}

/// As [`spawn_fds`], with arguments.
pub fn spawn_fds_args(image: &[u8], handles: &[u64], args: &[&[u8]]) -> Result<u64> {
    const MAX_INHERIT: usize = 8;
    if handles.len() > MAX_INHERIT {
        return Err(EINVAL);
    }
    let block = ArgBlock::new(args)?;
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image` and `handles` are live slices for their lengths, and
    // `block` is live through the call.
    result(unsafe {
        syscall6(
            sys::SPAWN_FDS,
            ptr,
            len,
            0,
            handles.as_ptr() as u64,
            handles.len() as u64,
            block.address(),
        )
    })
}

/// Replace this process's image with `image`. On success it never returns; on
/// failure the caller keeps running with `Err`.
pub fn exec(image: &[u8]) -> Result<()> {
    exec_args(image, &[])
}

/// As [`exec`], with arguments that replace the current `argv`.
pub fn exec_args(image: &[u8], args: &[&[u8]]) -> Result<()> {
    let block = ArgBlock::new(args)?;
    let (ptr, len) = ptr_len(image);
    // SAFETY: `image` is a live byte slice for `len`, and `block` is live
    // through the call.
    result(unsafe { syscall3(sys::EXEC, ptr, len, block.address()) }).map(|_| ())
}

/// Wait for a process handle and return its exit status.
pub fn wait(process: u64, timeout_ms: u64) -> Result<u64> {
    let mut status = 0u64;
    // SAFETY: `status` is a live writable `u64`; the kernel writes one word.
    result(unsafe {
        syscall3(
            sys::WAIT,
            process,
            &mut status as *mut u64 as u64,
            timeout_ms,
        )
    })
    .map(|_| status)
}

/// Create an empty namespace and return its handle.
pub fn namespace_create() -> Result<u64> {
    // SAFETY: no arguments.
    result(unsafe { syscall0(sys::NAMESPACE_CREATE) })
}

/// Bind `capability` under `name` in `namespace`, moving the capability in.
pub fn bind(namespace: u64, name: &[u8], capability: u64) -> Result<()> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice for `len`.
    result(unsafe { syscall6(sys::BIND, namespace, ptr, len, capability, 0, 0) }).map(|_| ())
}

/// Resolve `name` in `namespace` to a fresh handle.
pub fn lookup(namespace: u64, name: &[u8]) -> Result<u64> {
    let (ptr, len) = ptr_len(name);
    // SAFETY: `name` is a live byte slice for `len`.
    result(unsafe { syscall3(sys::LOOKUP, namespace, ptr, len) })
}

/// Create a zeroed memory object of `pages` pages and return its handle.
pub fn memory_create(pages: u64) -> Result<u64> {
    // SAFETY: a page count is a plain value; the kernel validates it.
    result(unsafe { syscall1(sys::MEMORY_CREATE, pages) })
}

/// Map a memory-object handle at `address`.
pub fn map(memory: u64, address: u64, writable: bool, executable: bool) -> Result<()> {
    let flags = writable as u64 | ((executable as u64) << 1);
    // SAFETY: flags are values; the kernel checks the handle and the range.
    result(unsafe { syscall3(sys::MAP, memory, address, flags) }).map(|_| ())
}

/// Remove `pages` shared pages starting at `address`.
pub fn unmap(address: u64, pages: u64) -> Result<()> {
    // SAFETY: the kernel validates that the range is a live shared mapping.
    result(unsafe { syscall2(sys::UNMAP, address, pages) }).map(|_| ())
}

/// Map device BAR `bar` uncached at `address`; `writable` selects read/write.
pub fn mmio_map(device: u64, bar: u64, address: u64, writable: bool) -> Result<()> {
    // SAFETY: the kernel validates the device handle, the BAR index, and the
    // destination range; the mapping is uncached and non-executable.
    result(unsafe {
        syscall6(
            sys::MMIO_MAP,
            device,
            bar,
            address,
            writable as u64,
            0,
            0,
        )
    })
    .map(|_| ())
}

/// Give `device` DMA access to `memory` pages `first..first+pages` and return
/// the device address (an IOVA, not a physical address).
pub fn dma_map(
    device: u64,
    memory: u64,
    first: u64,
    pages: u64,
    writable: bool,
) -> Result<u64> {
    // SAFETY: the kernel checks both handles, the page range, and the write
    // flag before it programs the device's second-level table.
    result(unsafe {
        syscall6(
            sys::DMA_MAP,
            device,
            memory,
            first,
            pages,
            writable as u64,
            0,
        )
    })
}

/// Remove a DMA mapping previously installed by [`dma_map`].
pub fn dma_unmap(device: u64, iova: u64, pages: u64) -> Result<()> {
    // SAFETY: the kernel requires the range to match one live mapping.
    result(unsafe { syscall3(sys::DMA_UNMAP, device, iova, pages) }).map(|_| ())
}

/// Wait at most `timeout_ms` for the device's interrupt line. Returns the
/// line's interrupt count, or `ETIMEDOUT`.
pub fn irq_wait(device: u64, timeout_ms: u64) -> Result<u64> {
    // SAFETY: the kernel validates the device handle and the timeout.
    result(unsafe { syscall2(sys::IRQ_WAIT, device, timeout_ms) })
}

struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        // The console syscall copies at most 256 bytes; split longer pieces so
        // a formatted argument is never silently truncated.
        for chunk in text.as_bytes().chunks(256) {
            write(chunk).map_err(|_| fmt::Error)?;
        }
        Ok(())
    }
}

/// Implementation detail for [`print!`] and [`println!`].
#[doc(hidden)]
pub fn print(args: fmt::Arguments<'_>) {
    use fmt::Write;
    let _ = Console.write_fmt(args);
}

/// Print to the ambient kernel console.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::print(core::format_args!($($arg)*))
    };
}

/// Print to the ambient kernel console followed by a newline.
#[macro_export]
macro_rules! println {
    () => {
        $crate::print(core::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}

// The program entry point, provided by the user crate.
extern "C" {
    fn xero_main(boot: &BootInfo) -> i32;
}

// `_start` shim. The kernel enters with an unknown stack alignment and `rsp`
// pointing at the bootstrap header. Pass the header address to Rust, then
// align the stack for the SysV call.
core::arch::global_asm!(
    ".section .text",
    ".global _start",
    ".type _start, @function",
    "_start:",
    "    mov rdi, rsp",
    "    and rsp, -16",
    "    call xero_start",
    "    ud2",
    ".size _start, . - _start",
);

#[no_mangle]
extern "C" fn xero_start(bootstrap: u64) -> ! {
    let info = BootInfo {
        base: bootstrap as usize,
    };
    // SAFETY: `xero_main` is supplied by the linked user crate and follows the
    // declared C ABI.
    let status = unsafe { xero_main(&info) };
    exit(status)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = write(b"xero: rust panic\n");
    exit(127)
}

// Bare-metal glue. The target is built without `compiler-builtins-mem`, so
// these are ours; `core` and LLVM lower copies and fills to them.

/// # Safety
///
/// `dst` must be valid for `len` writable bytes and `src` for `len` readable
/// bytes; the ranges may not overlap.
#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    let dst = dst as *mut u8;
    let src = src as *const u8;
    let mut i = 0;
    while i < len {
        // SAFETY: the caller guarantees both ranges are valid for `len`.
        unsafe {
            *dst.add(i) = *src.add(i);
        }
        i += 1;
    }
    dst as *mut c_void
}

/// # Safety
///
/// `dst` and `src` must each be valid for `len` bytes; they may overlap.
#[no_mangle]
pub unsafe extern "C" fn memmove(
    dst: *mut c_void,
    src: *const c_void,
    len: usize,
) -> *mut c_void {
    let dst = dst as *mut u8;
    let src = src as *const u8;
    if (dst as usize) < (src as usize) {
        let mut i = 0;
        while i < len {
            // SAFETY: the caller guarantees both ranges are valid for `len`.
            unsafe {
                *dst.add(i) = *src.add(i);
            }
            i += 1;
        }
    } else if dst as usize != src as usize {
        let mut i = len;
        while i > 0 {
            i -= 1;
            // SAFETY: the caller guarantees both ranges are valid for `len`.
            unsafe {
                *dst.add(i) = *src.add(i);
            }
        }
    }
    dst as *mut c_void
}

/// # Safety
///
/// `dst` must be valid for `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut c_void, value: i32, len: usize) -> *mut c_void {
    let dst = dst as *mut u8;
    let byte = value as u8;
    let mut i = 0;
    while i < len {
        // SAFETY: the caller guarantees the range is writable for `len`.
        unsafe {
            *dst.add(i) = byte;
        }
        i += 1;
    }
    dst as *mut c_void
}

/// # Safety
///
/// `left` and `right` must each be valid for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, len: usize) -> i32 {
    let left = left as *const u8;
    let right = right as *const u8;
    let mut i = 0;
    while i < len {
        // SAFETY: the caller guarantees both ranges are valid for `len`.
        let (a, b) = unsafe { (*left.add(i), *right.add(i)) };
        if a != b {
            return a as i32 - b as i32;
        }
        i += 1;
    }
    0
}

/// Some compiler releases emit `bcmp` for equality comparisons.
///
/// # Safety
///
/// `left` and `right` must each be valid for `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn bcmp(left: *const c_void, right: *const c_void, len: usize) -> i32 {
    // SAFETY: forwarded with the same contract.
    unsafe { memcmp(left, right, len) }
}
