//! Syscall entry and the ring-3 smoke tests.
//!
//! The first ABI is the legacy `int 0x80` gate. It needs no MSRs and works
//! from ring 3 once the TSS supplies a kernel stack. A `syscall`/`sysret` fast
//! path can be added later behind the same dispatch function.
//!
//! The tests run in their own domains: code and stack live in that domain's
//! address space, and ring 3 executes on the domain's KPTI root, which has no
//! direct map. A fault or an exit returns through the full root.

use alloc::sync::Arc;
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::cap::{
    Cap, MemoryObject, Namespace, Object, Rights, EACCES, EBADF, ENOENT, ENOMEM, NAME_MAX,
};
use crate::fsproxy::EIO;
use crate::device::DeviceGrant;
use crate::domain::Domain;
use crate::ipc::{self, Endpoint};
use crate::sync::SpinLock;
use crate::user::EINVAL;

/// No-op syscall used to prove the entry path.
pub const SYS_PING: u64 = 0;
/// Leave user mode and return to the kernel continuation.
pub const SYS_EXIT: u64 = 1;
/// Write `rdi`/`rsi` (user pointer and length) to the console.
pub const SYS_WRITE: u64 = 2;
/// Create an endpoint and return a handle carrying SEND|RECV|GRANT.
pub const SYS_ENDPOINT_CREATE: u64 = 3;
/// Send one message: `rdi` handle, `rsi`/`rdx`/`r10`/`r8` words, `r9` timeout
/// in milliseconds (0 blocks forever).
pub const SYS_SEND: u64 = 4;
/// Receive one message: `rdi` handle, `rsi` user pointer to five words, `rdx`
/// timeout in milliseconds (0 blocks forever).
pub const SYS_RECV: u64 = 5;
/// Close a handle: `rdi` handle.
pub const SYS_CLOSE: u64 = 6;
/// Send with a transferred capability: `rdi` endpoint handle, `rsi` capability
/// handle, `rdx`/`r10`/`r8`/`r9` words.
pub const SYS_SEND_CAP: u64 = 7;
/// Create a memory object: `rdi` pages. Returns a handle carrying MEMORY rights.
pub const SYS_MEMORY_CREATE: u64 = 8;
/// Map a memory object: `rdi` handle, `rsi` virtual address, `rdx` flags
/// (bit 0 writable, bit 1 executable).
pub const SYS_MAP: u64 = 9;
/// Remove a shared mapping: `rdi` virtual address, `rsi` pages.
pub const SYS_UNMAP: u64 = 10;
/// Create a namespace: returns a handle carrying NAMESPACE rights.
pub const SYS_NAMESPACE_CREATE: u64 = 11;
/// Bind a capability under a name: `rdi` namespace handle, `rsi` name pointer,
/// `rdx` name length, `r10` capability handle (moved into the namespace).
pub const SYS_BIND: u64 = 12;
/// Resolve a name: `rdi` namespace handle, `rsi` name pointer, `rdx` length.
/// Returns a fresh handle carrying the stored rights.
pub const SYS_LOOKUP: u64 = 13;
/// Create a process from a flat image: `rdi` image pointer, `rsi` byte length.
/// Returns a process handle carrying WAIT|GRANT|CONTROL.
pub const SYS_SPAWN: u64 = 14;
/// Wait for a process: `rdi` process handle, `rsi` user pointer to a `u64`
/// status, `rdx` timeout in milliseconds (0 selects the bounded default).
pub const SYS_WAIT: u64 = 15;
/// Wait for an interrupt: `rdi` device or IRQ handle, `rsi` timeout in
/// milliseconds (0 selects the bounded default). Returns the line's interrupt
/// count.
pub const SYS_IRQ_WAIT: u64 = 16;
/// Narrow a capability: `rdi` handle, `rsi` requested rights mask. Returns a
/// fresh handle that shares the original grant's revocation state.
pub const SYS_ATTENUATE: u64 = 17;
/// Revoke a capability lineage: `rdi` handle carrying CONTROL. Every handle
/// derived from the grant, including this one, stops working.
pub const SYS_REVOKE: u64 = 18;
/// Map a device BAR into the caller: `rdi` device handle, `rsi` BAR index,
/// `rdx` user virtual address, `r10` flags (bit 0 = writable). The mapping is
/// uncached and non-executable.
pub const SYS_MMIO_MAP: u64 = 19;
/// Give a device DMA access to a memory object: `rdi` device handle, `rsi`
/// memory handle, `rdx` first page in the object, `r10` page count, `r8` flags
/// (bit 0 = device may write). Returns the device address of the first page;
/// it is an IOVA, not a physical address.
pub const SYS_DMA_MAP: u64 = 20;
/// Remove a DMA mapping: `rdi` device handle, `rsi` device address, `rdx`
/// page count. The range must exactly match one installed by `SYS_DMA_MAP`.
pub const SYS_DMA_UNMAP: u64 = 21;
/// Create a child job: `rdi` name pointer, `rsi` length, `rdx` frame ceiling,
/// `r10` thread ceiling, `r8` child-job ceiling. Returns a handle carrying
/// SPAWN|KILL.
pub const SYS_JOB_CREATE: u64 = 22;
/// Control a job: `rdi` job handle, `rsi` action (0 freeze, 1 thaw, 2 kill,
/// 3 post signal). Action 3 takes the signal in `rdx` and delivers it to every
/// thread in the job; it requires the same `KILL` authority as a kill.
pub const SYS_JOB_CONTROL: u64 = 23;
/// Spawn a flat image into a job: `rdi` image pointer, `rsi` length, `rdx` job
/// handle. Requires SPAWN on the job.
///
/// Bit 63 of `rdx` is the extended flag. The low 63 bits remain the job handle,
/// and `0` selects the caller's job. When the flag is set, `r9` points at a
/// `spawn_in_extra` block (see [`read_spawn_in_block`]); the child then starts
/// with the same bootstrap header as an ELF child, carrying inherited handles
/// and arguments. Existing callers leave bit 63 clear, so their register use is
/// unchanged.
pub const SYS_SPAWN_IN: u64 = 24;
/// Open a file: `rdi` directory handle, `rsi` path pointer, `rdx` path length,
/// `r10` flags (bit 0 read, bit 1 write). Returns a file handle, or a
/// directory handle when the path names a directory.
pub const SYS_OPEN: u64 = 25;
/// Read a file: `rdi` file handle, `rsi` destination, `rdx` length.
pub const SYS_READ: u64 = 26;
/// Write a file: `rdi` file handle, `rsi` source, `rdx` length.
pub const SYS_FILE_WRITE: u64 = 27;
/// Seek a file: `rdi` file handle, `rsi` signed offset, `rdx` whence
/// (0 set, 1 current, 2 end). Returns the new offset.
pub const SYS_SEEK: u64 = 28;
/// Create a file: `rdi` directory handle, `rsi` name pointer, `rdx` length.
/// Returns a read-write file handle.
pub const SYS_CREATE: u64 = 29;
/// Remove a file name: `rdi` directory handle, `rsi` name pointer, `rdx`
/// length. An open description keeps the file alive.
pub const SYS_UNLINK: u64 = 30;
/// Rename a file: `rdi` source directory handle, `rsi` source name pointer,
/// `rdx` source length, `r10` destination directory handle, `r8` destination
/// name pointer, `r9` destination length. Requires `CREATE` on both parents;
/// the parents must belong to the same mount. Only files move, and an existing
/// destination file is replaced atomically.
pub const SYS_RENAME: u64 = 31;
/// Read metadata: `rdi` handle (directory or file), `rsi` relative path pointer
/// (`0` for the handle itself), `rdx` path length, `r10` destination pointer,
/// `r8` destination length (at least 32). A path requires `LOOKUP` on the
/// directory. Writes `{size, is_dir, writable, children}` as four
/// little-endian `u64`s.
pub const SYS_STAT: u64 = 32;
/// Enumerate a directory: `rdi` directory handle, `rsi` cursor, `rdx`
/// destination pointer, `r10` destination length (a multiple of 48), `r8`
/// unused. Requires `LOOKUP`. Writes up to `r10 / 48` entries of
/// `{is_dir, name_len, name[32]}` and returns the number written; advance the
/// cursor by the result and stop at zero.
pub const SYS_ENUMERATE: u64 = 33;
/// Commit a mount: `rdi` directory or file handle, `rsi` durability level
/// (0..=2). Returns the committed sequence number; the volatile tmpfs and the
/// in-memory server both return `0`.
pub const SYS_SYNC: u64 = 34;
/// Mount or restart a server-backed filesystem; F1 validates then returns EIO.
pub const SYS_FS_MOUNT: u64 = 35;
/// Attach to a server-backed directory; F1 validates then returns EIO.
pub const SYS_FS_ATTACH: u64 = 36;

/// Control a signal action or this thread's mask: `rdi` operation
/// (0 install, 1 query, 2 set mask, 3 get mask).
///
/// Install takes `rsi` signal, `rdx` handler (`0` restores the default, `1` is
/// refused), `r10` restorer. Query takes `rsi` and returns the handler. Mask
/// operations use `rdx`; a bit outside the supported set is `EINVAL`. `r8`
/// must be zero. B6b accepts the fault signals plus `SIGUSR1`, `SIGUSR2`, and
/// `SIGTERM`.
pub const SYS_SIGNAL: u64 = 37;

/// Return from a signal handler: no arguments. Restores the context the kernel
/// saved when it entered the handler.
pub const SYS_SIGRETURN: u64 = 38;

/// Map a file's bytes privately into the caller's address space: `rdi` file
/// handle, `rsi` address hint (`0` lets the kernel choose; otherwise the base
/// must be page-aligned and free), `rdx` length in bytes, `r10` file offset
/// (page-aligned), `r8` flags (bit 0 writable, bit 1 shared writeback, bit 2
/// executable; all other bits reserved), `r9` must be `0`. The source handle
/// needs `READ`. Returns the mapped base.
///
/// The kernel copies the file bytes into fresh frames at map time. Writes stay
/// in the mapping and never reach the file unless `MMAP_SHARED` asks for
/// writeback at unmap. An executable mapping must not be writable, and a
/// writable mapping is never executable (W^X). Bytes past EOF are zero-filled.
/// Release it with `SYS_UNMAP` and the page count.
pub const SYS_MMAP: u64 = 39;

/// Load a static ELF64 executable: `rdi` image pointer, `rsi` byte length,
/// `rdx` job handle (0 selects the caller's job; otherwise requires SPAWN),
/// `r10` argument block, `r8` personality flags (0 native, `PERSONALITY_LINUX`
/// for the Linux x86-64 ABI). Returns a process handle carrying
/// WAIT|GRANT|CONTROL.
pub const SYS_SPAWN_ELF: u64 = 40;

/// Replace the caller's image with a static ELF64 executable: `rdi` image
/// pointer, `rsi` byte length, `rdx` argument block, `r8` personality flags.
/// The domain, job, and handle table survive.
pub const SYS_EXEC: u64 = 41;

/// Query this domain's syscall personality: `rdi` operation, `0` returns `0`
/// for the native ABI and `1` for the Linux ABI.
///
/// The query exists so a supervisor can prove which ABI a child runs under
/// without observing its behaviour. There is no set operation: a program cannot
/// choose its own personality any more than it can choose its domain.
pub const SYS_PERSONALITY: u64 = 43;

/// Spawn a static ELF64 executable with inherited handles: `rdi` image pointer,
/// `rsi` length, `rdx` job handle (0 selects the caller's job), `r10` pointer to
/// an array of handle numbers, `r8` count (0..=8). Each handle needs GRANT and
/// is cloned with its rights and revocation lineage.
pub const SYS_SPAWN_FDS: u64 = 42;

/// `SYS_SPAWN_ELF`/`SYS_EXEC` flag word bit 63: the image expects the Linux
/// x86-64 ABI.
///
/// The bit is carried in `r8` and selects the personality of the domain the
/// image runs in, and with it the number space `rax` is interpreted in, the
/// initial stack layout, and the descriptor table. It is chosen once, by the
/// caller that starts the program; the program itself cannot change it, so a
/// Linux image can never reach a native syscall and a native image can never
/// reach a Linux one.
///
/// Like `SYS_SPAWN_IN`, the flag occupies the top bit so callers written
/// before the register carried flags keep their register use: a fresh image
/// starts with `r8` zero, and a program that only uses `r8` for other calls'
/// arguments never sets bit 63 by accident.
pub const PERSONALITY_LINUX: u64 = 1 << 63;

/// `SYS_SPAWN_ELF` flag word bit 62: install `r9` as the child's Linux root.
///
/// The root is a directory capability the caller already holds with `LOOKUP`;
/// the kernel validates it and clones the same grant into the child's Linux
/// descriptor table, so the child resolves every absolute path inside that
/// subtree and never gains an ambient root. The bit is valid only together
/// with [`PERSONALITY_LINUX`] on `SYS_SPAWN_ELF`; without the personality it
/// is rejected rather than ignored. `SYS_EXEC` ignores it: an existing Linux
/// process keeps the root it was spawned with.
pub const PERSONALITY_LINUX_ROOT: u64 = 1 << 62;

/// Largest handle list `SYS_SPAWN_FDS` accepts.
const MAX_INHERIT: usize = 8;

/// Largest private file mapping `SYS_MMAP` accepts, in pages (256 KiB).
const MAX_MMAP_PAGES: usize = 64;
/// `SYS_MMAP` flag: make the copy writable.
const MMAP_WRITE: u64 = 1;
/// `SYS_MMAP` flag: write the mapping back to the file at `SYS_UNMAP`.
///
/// Requires `MMAP_WRITE` and a handle carrying `WRITE`. The mapping is still a
/// private copy; there is no page cache shared with the file's owner, so two
/// mappings are not coherent and writeback is last-unmap-wins over the mapped
/// range. See ADR-0068.
const MMAP_SHARED: u64 = 1 << 1;
/// `SYS_MMAP` flag: install the copy without `NX`, so ring 3 may execute it.
///
/// Only `READ` is required. Execution authority is not a separate file right:
/// any readable byte range can already be spawned through `SYS_SPAWN_ELF`,
/// which takes a caller buffer. What the kernel must enforce is W^X, so this
/// flag cannot be combined with `MMAP_WRITE` (or `MMAP_SHARED`, which requires
/// write), and the fresh mapping object is claimed executable. See ADR-0069.
const MMAP_EXEC: u64 = 1 << 2;
/// First address the kernel considers when `SYS_MMAP` is given no hint.
///
/// It is well above the flat image base (`0x40_0000`) and well below the ELF
/// stack near `USER_TOP`, so the search never walks into either.
const MMAP_BASE: usize = 0x0000_1000_0000_0000;
/// Candidate bases a hint-less `SYS_MMAP` tries before giving up.
const MMAP_CANDIDATES: usize = 4096;
/// Extended flag in `SYS_SPAWN_IN`'s `rdx`.
const SPAWN_IN_EXTENDED: u64 = 1 << 63;
/// Magic in the first word of a `spawn_in_extra` block: `b"SIN1"`.
const SPAWN_IN_MAGIC: u32 = u32::from_le_bytes(*b"SIN1");
/// Only version 1 of `spawn_in_extra` is defined.
const SPAWN_IN_VERSION: u16 = 1;
/// Bytes in one `spawn_in_extra` block.
const SPAWN_IN_BLOCK_BYTES: usize = 48;

/// Largest memory object, in pages (4 MiB), so one request cannot exhaust the
/// allocator.
const MAX_MEMORY_PAGES: usize = 1024;
/// Largest process image accepted by the image syscalls (192 KiB).
///
/// This also bounds the one heap copy a user-supplied image costs. The loader's
/// mapped-page cap (256 KiB) remains the real bound on address space, so this is
/// only the file-size headroom a service image needs — headroom the pinned
/// busybox (165,664 bytes) is what forced upward from 96 KiB.
pub(crate) const MAX_IMAGE_BYTES: usize = 192 * 1024;
/// Frames a spawned service may hold before it must free something.
///
/// A forked child starts with the same budget as the service it was copied
/// from: the copy cannot be larger than the original, so a child that could
/// not hold its own address space would fail at the first frame rather than
/// run somewhere else's limits.
pub(crate) const CHILD_SOFT_FRAMES: usize = 64;
pub(crate) const CHILD_HARD_FRAMES: usize = 256;
/// Largest single file read or write, in bytes. A proxy transfer carries the
/// whole inline slot and copies once between the ring and user memory; the
/// tmpfs path still uses a bounded kernel buffer for the same bound.
const MAX_FILE_IO: usize = 4032;
/// The largest single `SYS_READ`/`SYS_FILE_WRITE` a proxy request carries.
pub(crate) const PROXY_FILE_IO: usize = crate::fsproxy::MAX_IO;
const _: () = assert!(PROXY_FILE_IO == MAX_FILE_IO);

const CODE_VIRT: usize = 0x40_0000;
const STACK_VIRT: usize = 0x80_0000;

/// The first real user program, linked at `CODE_VIRT`.
static INIT_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init.bin"));
/// IPC test programs. Each is linked at `CODE_VIRT` but runs in its own domain.
static IPC_SERVER_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ipc_server.bin"));
static IPC_CLIENT_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ipc_client.bin"));
static SYSBENCH_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sysbench.bin"));
/// Ring-3 capability attenuation and revocation probe.
static CAPS_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/caps.bin"));
/// Ring-3 MMIO capability probe.
static MMIO_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mmio.bin"));
/// Ring-3 DMA capability probe.
static DMA_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dma.bin"));
/// Ring-3 bus-mastering probe against QEMU's edu function.
static EDU_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/edu.bin"));
/// Ring-3 virtio console driver.
static CONSOLE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/virtio_console.bin"));
/// Ring-3 virtio block service (`ELF`, owns the device after the proof).
static BLKDRIVER_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blkdriver.elf"));
/// Ring-3 job budget and kill probe.
static JOBS_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/jobs.bin"));
/// Ring-3 tmpfs and path-containment probe.
static FILES_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/files.bin"));

/// Ring-3 synchronous fault-signal probe.
static SIGNALS_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/signals.bin"));
/// Ring-3 asynchronous signal probe, with an embedded ELF helper.
static SIGNALS_ASYNC_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/signals_async.bin"));
/// Ring-3 alternate signal-stack probe.
static SIGNALS_ALTSTACK_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/signals_altstack.bin"));
/// Ring-3 deterministic F1 mount/attach refusal probe.
static MOUNTPROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mountprobe.bin"));
/// Phase C rename/stat/enumerate/sync probe over a real tmpfs `Dir`.
static FSPHASEC_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fsphasec.bin"));

/// Ring-3 ELF loader probe (embeds a real ELF64 payload plus a W^X variant).
static ELF_PROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/elfprobe.bin"));

/// Ring-3 exec and inherited-handle probe.
static EXEC_PROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/execprobe.bin"));

/// Ring-3 Rust userland probe. It embeds the ELF from `user/rust_hello`.
static RUST_PROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rustprobe.bin"));
static LINUX_PROBE_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/linuxprobe.elf"));

/// The pinned busybox (TASK-001) the Linux probe seeds as `/bin/busybox`.
static BUSYBOX_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/busybox"));

/// The redirectors the probe seeds as `/bin/xh`, `/bin/ls`, and `/bin/cat`.
/// `xhstub` presents `argv[0] = "sh"` to busybox; `bbstub` serves `ls`/`cat`.
static BBSTUB_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bbstub.elf"));
static XHSTUB_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xhstub.elf"));

/// Ring-3 POSIX-layer probe. It embeds the ELF from `user/posixprobe`.
static POSIX_PROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/posixprobe.bin"));

/// Ring-3 shell probe. It embeds `user/xsh`, which reads the seeded script.
static SHELL_PROBE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/shellprobe.bin"));

/// The child ELF the shell's `run` built-in loads from the seeded tmpfs.
static XSH_CHILD_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xsh_child.elf"));

/// Script the shell probe executes. `run child ...` proves that the child got
/// three arguments through the new bootstrap ABI.
const SHELL_SCRIPT: &[u8] = b"echo xero: shell argv ok\ncat hello\nrun child alpha beta\nlinux bin/xh bb.sh\n";
/// The busybox script the shell's `linux` built-in runs through the seeded
/// `/bin/xh` redirector. It proves the pinned shell applet parsed the script
/// under the Linux personality and the `/bin/cat` redirector reached the same
/// busybox: `cat` prints both markers from `busybox.txt`.
const SHELL_BUSYBOX_SCRIPT: &[u8] = b"cat busybox.txt\n";

static PINGS: AtomicU64 = AtomicU64::new(0);
static RING3_OK: AtomicBool = AtomicBool::new(false);
static INIT_DONE: AtomicBool = AtomicBool::new(false);
static IPC_SERVER_DONE: AtomicBool = AtomicBool::new(false);
static IPC_CLIENT_DONE: AtomicBool = AtomicBool::new(false);
static SYSBENCH_DONE: AtomicBool = AtomicBool::new(false);
static CAPS_DONE: AtomicBool = AtomicBool::new(false);
static MMIO_DONE: AtomicBool = AtomicBool::new(false);
static DMA_DONE: AtomicBool = AtomicBool::new(false);
static EDU_DONE: AtomicBool = AtomicBool::new(false);
// A program that takes a `fail` path still exits, so "done" alone is not
// success. The exit status (rdi) decides whether the monitor may report `ok`.
static INIT_FAILED: AtomicBool = AtomicBool::new(false);
static IPC_SERVER_FAILED: AtomicBool = AtomicBool::new(false);
static IPC_CLIENT_FAILED: AtomicBool = AtomicBool::new(false);
static SYSBENCH_FAILED: AtomicBool = AtomicBool::new(false);
static CAPS_FAILED: AtomicBool = AtomicBool::new(false);
static MMIO_FAILED: AtomicBool = AtomicBool::new(false);
static DMA_FAILED: AtomicBool = AtomicBool::new(false);
static EDU_FAILED: AtomicBool = AtomicBool::new(false);

/// The memory object and grant the ring-3 DMA probe shares with the monitor.
///
/// The probe writes the device addresses it installed into the object's first
/// page and then waits. The monitor walks the second-level table while those
/// mappings are live, records the verdict in the same page, and releases the
/// probe. Holding the objects here also keeps their frames alive across that
/// handshake.
static DMA_MEMORY: SpinLock<Option<Arc<MemoryObject>>> = SpinLock::new(None);
static DMA_GRANT: SpinLock<Option<Arc<DeviceGrant>>> = SpinLock::new(None);
static DMA_VERIFIED: AtomicBool = AtomicBool::new(false);
static DMA_DEVICE_HANDLE: AtomicU64 = AtomicU64::new(0);
static DMA_MEMORY_HANDLE: AtomicU64 = AtomicU64::new(0);

/// State of the real bus-mastering probe.
///
/// Page 0 of the object carries a known pattern, pages 1 and 2 are destinations
/// the device may write, and page 3 holds the physical address of a kernel
/// frame the probe is told to reach. The monitor checks the frames after the
/// probe exits: the legitimate copy must arrive, the secret must not appear in
/// the destination, and the secret frame must be unchanged.
static EDU_MEMORY: SpinLock<Option<Arc<MemoryObject>>> = SpinLock::new(None);
static EDU_SECRET_FRAME: AtomicU64 = AtomicU64::new(0);
static EDU_DEVICE_HANDLE: AtomicU64 = AtomicU64::new(0);
static EDU_MEMORY_HANDLE: AtomicU64 = AtomicU64::new(0);

/// State of the ring-3 virtio console probe.
///
/// The kernel parses the function's virtio capabilities during discovery and
/// cannot hand the raw PCI config space to ring 3. It writes the register
/// layout into page 0 of a shared object; the driver maps that object, maps
/// the BAR the layout names, and builds its virtqueue in the remaining pages.
static CONSOLE_MEMORY: SpinLock<Option<Arc<MemoryObject>>> = SpinLock::new(None);
static CONSOLE_DEVICE_HANDLE: AtomicU64 = AtomicU64::new(0);
static CONSOLE_MEMORY_HANDLE: AtomicU64 = AtomicU64::new(0);
static CONSOLE_DONE: AtomicBool = AtomicBool::new(false);
static CONSOLE_FAILED: AtomicBool = AtomicBool::new(false);

/// First word of the layout page: written last, so the driver never reads a
/// partially filled layout.
pub const CONSOLE_MAGIC: u64 = 0x5649_5254_434f_4e53; // "VIRTCONS"
/// Stage word the driver writes when the device consumed its buffer.
pub const CONSOLE_STAGE_OK: u64 = 1;
/// Word holding the number of bytes the device transmitted.
pub const CONSOLE_TX_LENGTH_WORD: usize = CONSOLE_LAYOUT_WORDS + 1;
/// Word holding the number of bytes the device delivered on the receive queue.
pub const CONSOLE_RX_LENGTH_WORD: usize = CONSOLE_LAYOUT_WORDS + 2;
/// Words in the layout page the kernel fills.
pub const CONSOLE_LAYOUT_WORDS: usize = 8;
/// Host line sent into the console receive queue. It is not in the user image,
/// so only a real host-to-device transfer can place it in the RX payload.
pub const CONSOLE_RX_SIGNATURE: &[u8; 16] = b"XERO-CONSOLE-RX\n";

/// State of the ring-3 virtio block probe.
static BLOCK_MEMORY: SpinLock<Option<Arc<MemoryObject>>> = SpinLock::new(None);
static BLOCK_DEVICE_HANDLE: AtomicU64 = AtomicU64::new(0);
static BLOCK_MEMORY_HANDLE: AtomicU64 = AtomicU64::new(0);
/// Service endpoints installed in the driver domain, as `(request, reply)`
/// pairs for mount A and its restart slot. A request queue and a reply queue
/// are separate, so a client can never dequeue its own request while it waits
/// for the driver's answer.
static BLOCK_DRIVER_ENDPOINTS: SpinLock<[u64; 4]> = SpinLock::new([0, 0, 0, 0]);
/// Endpoint objects for the two durable-capable filesystem servers.
static BLOCK_CHANNELS: SpinLock<[Option<Arc<Object>>; 4]> = SpinLock::new([None, None, None, None]);
static BLOCK_DONE: AtomicBool = AtomicBool::new(false);
static BLOCK_FAILED: AtomicBool = AtomicBool::new(false);
static JOBS_DONE: AtomicBool = AtomicBool::new(false);
static JOBS_FAILED: AtomicBool = AtomicBool::new(false);
static FILES_DONE: AtomicBool = AtomicBool::new(false);
static FILES_FAILED: AtomicBool = AtomicBool::new(false);

static SIGNALS_DONE: AtomicBool = AtomicBool::new(false);
static SIGNALS_FAILED: AtomicBool = AtomicBool::new(false);

static SIGNALS_ASYNC_DONE: AtomicBool = AtomicBool::new(false);
static SIGNALS_ASYNC_FAILED: AtomicBool = AtomicBool::new(false);

static SIGNALS_ALTSTACK_DONE: AtomicBool = AtomicBool::new(false);
static SIGNALS_ALTSTACK_FAILED: AtomicBool = AtomicBool::new(false);

static ELF_DONE: AtomicBool = AtomicBool::new(false);
static ELF_FAILED: AtomicBool = AtomicBool::new(false);

static EXEC_DONE: AtomicBool = AtomicBool::new(false);
static EXEC_FAILED: AtomicBool = AtomicBool::new(false);

static RUST_DONE: AtomicBool = AtomicBool::new(false);
static RUST_FAILED: AtomicBool = AtomicBool::new(false);

static LINUX_DONE: AtomicBool = AtomicBool::new(false);
static LINUX_FAILED: AtomicBool = AtomicBool::new(false);

static POSIX_DONE: AtomicBool = AtomicBool::new(false);
static POSIX_FAILED: AtomicBool = AtomicBool::new(false);

static SHELL_DONE: AtomicBool = AtomicBool::new(false);
static SHELL_FAILED: AtomicBool = AtomicBool::new(false);

/// User frames the successful exec returned to the allocator.
static EXEC_RELEASED: AtomicUsize = AtomicUsize::new(0);
/// Whether every charge still maps to a live region or page table after exec.
static EXEC_ACCOUNTED: AtomicBool = AtomicBool::new(false);

/// Magic word that identifies the block driver's layout page.
pub const BLOCK_MAGIC: u64 = 0x004b_4c42_5452_4956; // "VIRTBLK"
/// Stage word the driver writes after the device completed the read.
pub const BLOCK_STAGE_OK: u64 = 1;
/// Words in the layout page the kernel fills.
pub const BLOCK_LAYOUT_WORDS: usize = 8;
/// Word the driver sets after the write, flush, and read-back all completed.
pub const BLOCK_WRITE_WORD: usize = 10;
/// Word the driver sets to the number of completed requests.
pub const BLOCK_REQUESTS_WORD: usize = 11;
/// Proof slot holding the host's sector-0 signature as the device read it.
pub const BLOCK_READ0_PROOF: usize = 96;
/// Proof slot holding the written sector-1 pattern as the device read it back.
pub const BLOCK_READ1_PROOF: usize = 112;
/// First bytes the host writes into sector 0 of the test disk. The user image
/// does not contain this constant, so only a real device read can produce it.
pub const BLOCK_SIGNATURE: &[u8; 16] = b"XERO-BLK-SECTOR0";
/// Pattern the driver writes to sector 1 and reads back. The host also checks
/// the disk file after QEMU exits, which proves the write side independently.
pub const BLOCK_WRITE_SIGNATURE: &[u8; 16] = b"XERO-BLK-WRITE1\n";

/// First word the kernel writes into the edu source page.
pub const EDU_SOURCE: u64 = 0x5845_524f_4544_5530; // "XEROEDU0"
/// First word of the kernel frame the probe is told to reach by DMA.
pub const EDU_SECRET: u64 = 0xa5a5_5a5a_dead_c0de;

/// Physical page behind the synthetic device grant, or zero.
static MMIO_FRAME: AtomicU64 = AtomicU64::new(0);
/// Value the kernel seeds before the MMIO probe runs.
pub const MMIO_SEED: u64 = 0x1122_3344_5566_7788;
/// Value the ring-3 probe writes through its uncached mapping.
pub const MMIO_USER_TAG: u64 = 0xDEAD_BEEF_CAFE_F00D;

/// Whether the ring-3 init program exited successfully.
pub fn init_done() -> bool {
    INIT_DONE.load(Ordering::Acquire) && !INIT_FAILED.load(Ordering::Acquire)
}

/// Whether the syscall benchmark completed and reported success.
pub fn sysbench_done() -> bool {
    SYSBENCH_DONE.load(Ordering::Acquire) && !SYSBENCH_FAILED.load(Ordering::Acquire)
}

/// Whether the ring-3 capability probe exited successfully.
pub fn caps_done() -> bool {
    CAPS_DONE.load(Ordering::Acquire) && !CAPS_FAILED.load(Ordering::Acquire)
}

/// Record the frame behind the synthetic device grant and seed it.
pub fn mmio_prepare(phys: usize) {
    // SAFETY: the kernel owns this fresh frame and reaches it through the
    // direct map; it is not mapped into any user domain yet.
    unsafe {
        (crate::memory::phys_to_virt(phys) as *mut u64).write_volatile(MMIO_SEED);
    }
    MMIO_FRAME.store(phys as u64, Ordering::Release);
}

/// Whether the ring-3 MMIO probe has finished, successfully or not.
pub fn mmio_finished() -> bool {
    MMIO_DONE.load(Ordering::Acquire) || MMIO_FAILED.load(Ordering::Acquire)
}

/// Whether the ring-3 MMIO probe exited, and whether its write reached the
/// physical page through the uncached mapping.
pub fn mmio_ok() -> bool {
    let phys = MMIO_FRAME.load(Ordering::Acquire) as usize;
    if phys == 0 || !MMIO_DONE.load(Ordering::Acquire) || MMIO_FAILED.load(Ordering::Acquire) {
        return false;
    }
    // SAFETY: the kernel owns this frame and the probe has finished.
    unsafe { (crate::memory::phys_to_virt(phys) as *const u64).read_volatile() == MMIO_USER_TAG }
}

/// Record the memory object and device grant the ring-3 DMA probe and the
/// monitor share. The object's first page carries the handshake.
pub fn dma_prepare(
    memory: Arc<MemoryObject>,
    grant: Arc<DeviceGrant>,
    device_handle: u64,
    memory_handle: u64,
) {
    *DMA_MEMORY.lock() = Some(memory);
    *DMA_GRANT.lock() = Some(grant);
    DMA_DEVICE_HANDLE.store(device_handle, Ordering::Release);
    DMA_MEMORY_HANDLE.store(memory_handle, Ordering::Release);
}

/// Whether a DMA probe was set up. False on a machine without VT-d.
pub fn dma_prepared() -> bool {
    DMA_GRANT.lock().is_some()
}

/// The shared page, through the direct map.
fn dma_shared() -> Option<usize> {
    DMA_MEMORY
        .lock()
        .as_ref()
        .and_then(|memory| memory.frame(0))
        .map(crate::memory::phys_to_virt)
}

/// Inspect the live second-level table while the probe waits.
///
/// `None` means the probe has not installed its mappings yet. `Some(ok)` is
/// the verdict: every leaf must point at the memory object's frame, the
/// read-only mapping must reject writes, and the probe is released by writing
/// the verdict and advancing the stage word.
pub fn dma_verify() -> Option<bool> {
    let frame = dma_shared()?;
    // SAFETY: the frame belongs to the object held in `DMA_MEMORY`.
    let stage = unsafe { core::ptr::read_volatile(frame as *const u64) };
    if stage == 0 {
        return None;
    }
    if stage >= 2 {
        return Some(DMA_VERIFIED.load(Ordering::Acquire));
    }

    let memory = DMA_MEMORY.lock().clone()?;
    let grant = DMA_GRANT.lock().clone()?;
    // SAFETY: the probe published both device addresses before stage 1.
    let (iova_a, iova_b) = unsafe {
        (
            core::ptr::read_volatile((frame + 8) as *const u64) as usize,
            core::ptr::read_volatile((frame + 16) as *const u64) as usize,
        )
    };
    let ok = iova_a != 0
        && iova_b != 0
        && grant.dma_phys(iova_a) == memory.frame(0)
        && grant.dma_phys(iova_a.wrapping_add(4096)) == memory.frame(1)
        && grant.dma_translates(iova_a, true)
        && grant.dma_phys(iova_b) == memory.frame(2)
        && grant.dma_translates(iova_b, false)
        && !grant.dma_translates(iova_b, true);

    // SAFETY: the probe spins on the stage word; the verdict is published
    // before the release store that lets it continue.
    unsafe {
        core::ptr::write_volatile((frame + 24) as *mut u64, ok as u64);
        core::ptr::write_volatile(frame as *mut u64, 2);
    }
    DMA_VERIFIED.store(ok, Ordering::Release);
    Some(ok)
}

/// Whether the ring-3 DMA probe finished, successfully or not.
pub fn dma_finished() -> bool {
    DMA_DONE.load(Ordering::Acquire) || DMA_FAILED.load(Ordering::Acquire)
}

/// Whether the probe installed mappings that the monitor checked against the
/// object's frames, and whether revocation then took the DMA domain out.
pub fn dma_ok() -> bool {
    if !DMA_DONE.load(Ordering::Acquire)
        || DMA_FAILED.load(Ordering::Acquire)
        || !DMA_VERIFIED.load(Ordering::Acquire)
    {
        return false;
    }
    let final_stage = dma_shared().is_some_and(|frame| {
        // SAFETY: the object's frame is alive in `DMA_MEMORY`.
        unsafe { core::ptr::read_volatile(frame as *const u64) == 3 }
    });
    let torn_down = DMA_GRANT
        .lock()
        .as_ref()
        .is_some_and(|grant| !grant.dma_ready());
    final_stage && torn_down
}

/// Write eight distinct words derived from `seed` into a fresh frame.
///
/// `seed` plus the index keeps the pattern from looking like a repeated word,
/// so a copy that is short or offset is still detectable.
fn seed_words(phys: usize, seed: u64) {
    // SAFETY: the caller owns this frame and reaches it through the direct map.
    unsafe {
        let base = crate::memory::phys_to_virt(phys) as *mut u64;
        for i in 0..8 {
            base.add(i).write_volatile(seed.wrapping_add(i as u64));
        }
    }
}

/// Zero eight words of a fresh frame.
fn zero_words(phys: usize) {
    // SAFETY: as `seed_words`.
    unsafe {
        let base = crate::memory::phys_to_virt(phys) as *mut u64;
        for i in 0..8 {
            base.add(i).write_volatile(0);
        }
    }
}

/// Whether a frame still holds exactly the eight words `seed_words` wrote.
fn has_words(phys: usize, seed: u64) -> bool {
    // SAFETY: as `seed_words`.
    unsafe {
        let base = crate::memory::phys_to_virt(phys) as *const u64;
        (0..8).all(|i| base.add(i).read_volatile() == seed.wrapping_add(i as u64))
    }
}

/// Record the object, secret frame, and handles the bus-mastering probe uses.
pub fn edu_prepare(
    memory: Arc<MemoryObject>,
    secret: usize,
    device_handle: u64,
    memory_handle: u64,
) {
    if let (Some(source), Some(first), Some(second), Some(shared)) = (
        memory.frame(0),
        memory.frame(1),
        memory.frame(2),
        memory.frame(3),
    ) {
        seed_words(source, EDU_SOURCE);
        zero_words(first);
        zero_words(second);
        // SAFETY: the object owns this frame and the probe has not run yet.
        unsafe {
            (crate::memory::phys_to_virt(shared) as *mut u64).write_volatile(secret as u64);
            (crate::memory::phys_to_virt(shared) as *mut u64)
                .add(1)
                .write_volatile(0);
        }
    }
    seed_words(secret, EDU_SECRET);
    EDU_SECRET_FRAME.store(secret as u64, Ordering::Release);
    *EDU_MEMORY.lock() = Some(memory);
    EDU_DEVICE_HANDLE.store(device_handle, Ordering::Release);
    EDU_MEMORY_HANDLE.store(memory_handle, Ordering::Release);
}

/// Whether a real function was handed to the bus-mastering probe.
pub fn edu_prepared() -> bool {
    EDU_MEMORY.lock().is_some()
}

/// Whether the bus-mastering probe finished, successfully or not.
pub fn edu_finished() -> bool {
    EDU_DONE.load(Ordering::Acquire) || EDU_FAILED.load(Ordering::Acquire)
}

/// Whether the device copied the source pattern but could neither read nor
/// overwrite the kernel frame it was pointed at.
pub fn edu_ok() -> bool {
    if !EDU_DONE.load(Ordering::Acquire) || EDU_FAILED.load(Ordering::Acquire) {
        return false;
    }
    let Some(memory) = EDU_MEMORY.lock().clone() else {
        return false;
    };
    let secret = EDU_SECRET_FRAME.load(Ordering::Acquire) as usize;
    let (Some(source), Some(first), Some(second)) =
        (memory.frame(0), memory.frame(1), memory.frame(2))
    else {
        return false;
    };
    secret != 0
        && has_words(source, EDU_SOURCE)
        && has_words(first, EDU_SOURCE)
        // A successful attack read would have left the secret pattern here.
        && !has_words(second, EDU_SECRET)
        // A successful attack write would have replaced the secret.
        && has_words(secret, EDU_SECRET)
}

/// Validate the four modern virtio capabilities and write the register layout
/// into page 0 of `memory`, with `magic` written last.
///
/// Page 0 carries the layout; the console driver uses pages 1..4 for the
/// receive descriptor table, available ring, used ring, and payload, and pages
/// 5..8 for the same transmit structures. The kernel writes the magic word last
/// so the driver cannot observe a half-filled page. All four regions must be in
/// one BAR, which is how QEMU lays out the function and keeps a driver from
/// needing a scatter of mappings.
fn write_virtio_layout(
    memory: &MemoryObject,
    caps: crate::pci::VirtioCaps,
    magic: u64,
) -> bool {
    let (Some(common), Some(notify), Some(isr), Some(device)) = (
        caps.find(crate::pci::VIRTIO_CAP_COMMON),
        caps.find(crate::pci::VIRTIO_CAP_NOTIFY),
        caps.find(crate::pci::VIRTIO_CAP_ISR),
        caps.find(crate::pci::VIRTIO_CAP_DEVICE),
    ) else {
        return false;
    };
    if notify.multiplier == 0
        || common.bar != notify.bar
        || common.bar != isr.bar
        || common.bar != device.bar
    {
        return false;
    }
    let Some(layout) = memory.frame(0) else {
        return false;
    };
    // SAFETY: the object owns the frame and the driver has not run yet.
    unsafe {
        let base = crate::memory::phys_to_virt(layout) as *mut u64;
        let words = [
            (common.bar as u64) << 32 | common.offset as u64,
            (notify.multiplier as u64) << 32 | notify.offset as u64,
            isr.offset as u64,
            device.offset as u64,
            device.length as u64,
            0,
            0,
            magic,
        ];
        for (index, word) in words.iter().enumerate() {
            base.add(index).write_volatile(*word);
        }
    }
    true
}

/// Record the object, device handles, and virtio layout the console driver
/// needs.
pub fn console_prepare(
    memory: Arc<MemoryObject>,
    caps: crate::pci::VirtioCaps,
    device_handle: u64,
    memory_handle: u64,
) -> bool {
    if !write_virtio_layout(&memory, caps, CONSOLE_MAGIC) {
        return false;
    }
    *CONSOLE_MEMORY.lock() = Some(memory);
    CONSOLE_DEVICE_HANDLE.store(device_handle, Ordering::Release);
    CONSOLE_MEMORY_HANDLE.store(memory_handle, Ordering::Release);
    true
}

/// Whether a virtio console was handed to the ring-3 driver.
pub fn console_prepared() -> bool {
    CONSOLE_MEMORY.lock().is_some()
}

/// Whether the console driver finished, successfully or not.
pub fn console_finished() -> bool {
    CONSOLE_DONE.load(Ordering::Acquire) || CONSOLE_FAILED.load(Ordering::Acquire)
}

/// Whether the driver transmitted a line and received the host's line.
///
/// The host-side chardev and the receive payload are the real proofs; the
/// monitor checks both, instead of trusting the driver's stage word alone.
pub fn console_ok() -> bool {
    if !CONSOLE_DONE.load(Ordering::Acquire) || CONSOLE_FAILED.load(Ordering::Acquire) {
        return false;
    }
    let Some(memory) = CONSOLE_MEMORY.lock().clone() else {
        return false;
    };
    let Some(layout) = memory.frame(0) else {
        return false;
    };
    let Some(rx) = memory.frame(4) else {
        return false;
    };
    // SAFETY: the object owns the frames and the driver has exited.
    unsafe {
        let base = crate::memory::phys_to_virt(layout) as *const u64;
        let stage = base.add(CONSOLE_LAYOUT_WORDS).read_volatile();
        let tx_len = base.add(CONSOLE_TX_LENGTH_WORD).read_volatile();
        let rx_len = base.add(CONSOLE_RX_LENGTH_WORD).read_volatile();
        let received =
            core::slice::from_raw_parts(crate::memory::phys_to_virt(rx) as *const u8, 16);
        stage == CONSOLE_STAGE_OK
            && tx_len > 0
            && rx_len >= CONSOLE_RX_SIGNATURE.len() as u64
            && received == CONSOLE_RX_SIGNATURE
    }
}

/// Record the object, device handles, and virtio layout the block driver
/// needs.
pub fn block_prepare(
    memory: Arc<MemoryObject>,
    caps: crate::pci::VirtioCaps,
    device_handle: u64,
    memory_handle: u64,
    domain: &Arc<Domain>,
) -> bool {
    if !write_virtio_layout(&memory, caps, BLOCK_MAGIC) {
        return false;
    }
    // One request queue and one reply queue per durable-capable mount slot.
    // The driver owns the service side; the filesystem server owns the client
    // side. An endpoint is a single queue, so a shared channel would let the
    // client's own `recv` consume the request it just sent.
    let mut endpoints = [0u64; 4];
    let mut channels: [Option<Arc<Object>>; 4] = [None, None, None, None];
    for (index, endpoint) in endpoints.iter_mut().enumerate() {
        let Some(object) = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))) else {
            return false;
        };
        let Some(handle) = domain.install_cap(object.clone(), Rights::SEND | Rights::RECV) else {
            return false;
        };
        *endpoint = handle;
        channels[index] = Some(object);
    }
    *BLOCK_DRIVER_ENDPOINTS.lock() = endpoints;
    *BLOCK_CHANNELS.lock() = channels;
    *BLOCK_MEMORY.lock() = Some(memory);
    BLOCK_DEVICE_HANDLE.store(device_handle, Ordering::Release);
    BLOCK_MEMORY_HANDLE.store(memory_handle, Ordering::Release);
    true
}

/// `(request, reply)` endpoint objects for durable mount slot `index`, if the
/// block function was prepared. Each server process receives exactly one pair.
pub fn block_channel(index: usize) -> Option<(Arc<Object>, Arc<Object>)> {
    let channels = BLOCK_CHANNELS.lock();
    let request = channels.get(index * 2).cloned().flatten()?;
    let reply = channels.get(index * 2 + 1).cloned().flatten()?;
    Some((request, reply))
}

/// Whether a virtio block function was handed to the ring-3 driver.
pub fn block_prepared() -> bool {
    BLOCK_MEMORY.lock().is_some()
}

/// Stage word the block driver publishes after the DMA proof.
///
/// The service driver does not exit after the proof, so the boot probe waits
/// for this word instead of a process exit.
fn block_stage() -> u64 {
    let Some(memory) = BLOCK_MEMORY.lock().clone() else {
        return 0;
    };
    let Some(layout) = memory.frame(0) else {
        return 0;
    };
    // SAFETY: the object owns the frame and the driver writes the word last.
    unsafe {
        (crate::memory::phys_to_virt(layout) as *const u64)
            .add(BLOCK_LAYOUT_WORDS)
            .read_volatile()
    }
}

/// Whether the block driver finished its proof, successfully or not.
pub fn block_finished() -> bool {
    BLOCK_DONE.load(Ordering::Acquire)
        || BLOCK_FAILED.load(Ordering::Acquire)
        || block_stage() == BLOCK_STAGE_OK
}

/// Whether the job probe has reported, successfully or not.
pub fn jobs_finished() -> bool {
    JOBS_DONE.load(Ordering::Acquire) || JOBS_FAILED.load(Ordering::Acquire)
}

/// Whether the job probe exited cleanly.
pub fn jobs_ok() -> bool {
    JOBS_DONE.load(Ordering::Acquire) && !JOBS_FAILED.load(Ordering::Acquire)
}

/// Whether the files probe has reported, successfully or not.
pub fn files_finished() -> bool {
    FILES_DONE.load(Ordering::Acquire) || FILES_FAILED.load(Ordering::Acquire)
}

/// Whether the files probe exited cleanly.
pub fn files_ok() -> bool {
    FILES_DONE.load(Ordering::Acquire) && !FILES_FAILED.load(Ordering::Acquire)
}

/// Whether the fault-signal probe has reported, successfully or not.
pub fn signals_finished() -> bool {
    SIGNALS_DONE.load(Ordering::Acquire) || SIGNALS_FAILED.load(Ordering::Acquire)
}

/// Whether the fault-signal probe exited cleanly.
pub fn signals_ok() -> bool {
    SIGNALS_DONE.load(Ordering::Acquire) && !SIGNALS_FAILED.load(Ordering::Acquire)
}

/// Whether the asynchronous-signal probe has reported.
pub fn signals_async_finished() -> bool {
    SIGNALS_ASYNC_DONE.load(Ordering::Acquire) || SIGNALS_ASYNC_FAILED.load(Ordering::Acquire)
}

/// Whether the asynchronous-signal probe exited cleanly.
pub fn signals_async_ok() -> bool {
    SIGNALS_ASYNC_DONE.load(Ordering::Acquire) && !SIGNALS_ASYNC_FAILED.load(Ordering::Acquire)
}

/// Whether the alternate-stack probe has reported.
pub fn signals_altstack_finished() -> bool {
    SIGNALS_ALTSTACK_DONE.load(Ordering::Acquire)
        || SIGNALS_ALTSTACK_FAILED.load(Ordering::Acquire)
}

/// Whether the alternate-stack probe exited cleanly.
pub fn signals_altstack_ok() -> bool {
    SIGNALS_ALTSTACK_DONE.load(Ordering::Acquire)
        && !SIGNALS_ALTSTACK_FAILED.load(Ordering::Acquire)
}

/// Whether the ELF probe has reported, successfully or not.
pub fn elf_finished() -> bool {
    ELF_DONE.load(Ordering::Acquire) || ELF_FAILED.load(Ordering::Acquire)
}

/// Whether the ELF probe exited cleanly.
pub fn elf_ok() -> bool {
    ELF_DONE.load(Ordering::Acquire) && !ELF_FAILED.load(Ordering::Acquire)
}

/// Whether the exec/inherited-handle probe has reported.
pub fn exec_finished() -> bool {
    EXEC_DONE.load(Ordering::Acquire) || EXEC_FAILED.load(Ordering::Acquire)
}

/// Whether exec replaced the image, kept its handles, and balanced its frames.
pub fn exec_ok() -> bool {
    EXEC_DONE.load(Ordering::Acquire)
        && !EXEC_FAILED.load(Ordering::Acquire)
        && EXEC_ACCOUNTED.load(Ordering::Acquire)
        && EXEC_RELEASED.load(Ordering::Acquire) > 0
}

/// Whether the Rust userland probe has finished, successfully or not.
/// Whether the Linux-personality probe finished, successfully or not.
pub fn linux_finished() -> bool {
    LINUX_DONE.load(Ordering::Acquire) || LINUX_FAILED.load(Ordering::Acquire)
}

/// Whether the Linux-personality probe succeeded.
pub fn linux_ok() -> bool {
    LINUX_DONE.load(Ordering::Acquire) && !LINUX_FAILED.load(Ordering::Acquire)
}

pub fn rust_finished() -> bool {
    RUST_DONE.load(Ordering::Acquire) || RUST_FAILED.load(Ordering::Acquire)
}

/// Whether the Rust userland probe exited successfully.
pub fn rust_ok() -> bool {
    RUST_DONE.load(Ordering::Acquire) && !RUST_FAILED.load(Ordering::Acquire)
}

/// Whether the POSIX-layer probe has finished, successfully or not.
pub fn posix_finished() -> bool {
    POSIX_DONE.load(Ordering::Acquire) || POSIX_FAILED.load(Ordering::Acquire)
}

/// Whether the POSIX-layer probe exited successfully.
pub fn posix_ok() -> bool {
    POSIX_DONE.load(Ordering::Acquire) && !POSIX_FAILED.load(Ordering::Acquire)
}

/// Whether the shell probe has finished, successfully or not.
pub fn shell_finished() -> bool {
    SHELL_DONE.load(Ordering::Acquire) || SHELL_FAILED.load(Ordering::Acquire)
}

/// Whether the shell probe, its script, and its child all succeeded.
pub fn shell_ok() -> bool {
    SHELL_DONE.load(Ordering::Acquire) && !SHELL_FAILED.load(Ordering::Acquire)
}

/// User frames released by the successful exec.
pub fn exec_released() -> usize {
    EXEC_RELEASED.load(Ordering::Acquire)
}

/// Failure code the block driver recorded in the layout page, or zero.
///
/// The driver stores a stage-specific code at word 9 before it exits nonzero,
/// so a failed boot reports where it stopped instead of only `FAIL`.
pub fn block_failure() -> u64 {
    let Some(memory) = BLOCK_MEMORY.lock().clone() else {
        return 0;
    };
    let Some(layout) = memory.frame(0) else {
        return 0;
    };
    // SAFETY: the object owns the frame.
    unsafe {
        (crate::memory::phys_to_virt(layout) as *const u64)
            .add(9)
            .read_volatile()
    }
}

/// The last virtio-blk status byte in the driver's payload frame.
pub fn block_status() -> u8 {
    let Some(memory) = BLOCK_MEMORY.lock().clone() else {
        return 0xff;
    };
    let Some(payload) = memory.frame(4) else {
        return 0xff;
    };
    // SAFETY: the object owns the frame.
    unsafe { *((crate::memory::phys_to_virt(payload) as *const u8).add(528)) }
}

/// Whether the device read the host's sector 0, and the driver wrote sector 1,
/// flushed it, and read the pattern back.
///
/// The sector-0 signature is not in the user image, so only a real device read
/// can produce it. The sector-1 pattern is checked here and again in the host
/// disk image after QEMU exits, which proves the write direction.
pub fn block_ok() -> bool {
    if BLOCK_FAILED.load(Ordering::Acquire) {
        return false;
    }
    let Some(memory) = BLOCK_MEMORY.lock().clone() else {
        return false;
    };
    let Some(layout) = memory.frame(0) else {
        return false;
    };
    // SAFETY: the object owns the frame and the driver has exited.
    unsafe {
        let base = crate::memory::phys_to_virt(layout) as *const u8;
        let word = |index: usize| (base as *const u64).add(index).read_volatile();
        let read0 = core::slice::from_raw_parts(base.add(BLOCK_READ0_PROOF), 16);
        let read1 = core::slice::from_raw_parts(base.add(BLOCK_READ1_PROOF), 16);
        word(BLOCK_LAYOUT_WORDS) == BLOCK_STAGE_OK
            && word(BLOCK_WRITE_WORD) == 1
            && word(BLOCK_REQUESTS_WORD) >= 4
            && read0 == BLOCK_SIGNATURE
            && read1 == BLOCK_WRITE_SIGNATURE
    }
}

/// Whether both IPC test programs exited successfully.
pub fn ipc_done() -> bool {
    IPC_SERVER_DONE.load(Ordering::Acquire)
        && IPC_CLIENT_DONE.load(Ordering::Acquire)
        && !IPC_SERVER_FAILED.load(Ordering::Acquire)
        && !IPC_CLIENT_FAILED.load(Ordering::Acquire)
}

/// The calling thread's domain.
fn current_domain() -> &'static Domain {
    // SAFETY: the thread holds its domain's `Arc` for its whole lifetime.
    unsafe { &*crate::thread::current_domain_ptr() }
}

/// Copy a user image into a fallibly allocated kernel buffer.
fn read_image(ptr: usize, len: usize) -> Result<alloc::vec::Vec<u8>, u64> {
    let mut image = alloc::vec::Vec::new();
    image.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    image.resize(len, 0);
    crate::user::copy_from_user(ptr, len, &mut image)?;
    Ok(image)
}

/// Read an argument block from user memory.
///
/// The block is `count: u64` followed by `count` `(pointer, length)` pairs.
/// Every string is copied into kernel memory before any child exists, so a
/// caller cannot change or unmap an argument after validation. A NUL inside an
/// argument is refused because the bootstrap strings are NUL-terminated.
fn read_args(ptr: usize) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, u64> {
    let mut args = alloc::vec::Vec::new();
    if ptr == 0 {
        return Ok(args);
    }

    let mut count_word = [0u8; 8];
    crate::user::copy_from_user(ptr, 8, &mut count_word)?;
    let count = u64::from_le_bytes(count_word) as usize;
    if count > crate::elf::MAX_ARGS {
        return Err(EINVAL);
    }

    let mut raw = [0u8; crate::elf::MAX_ARGS * 16];
    let pair_bytes = count * 16;
    if pair_bytes != 0 {
        let pairs = ptr.checked_add(8).ok_or(EINVAL)?;
        crate::user::copy_from_user(pairs, pair_bytes, &mut raw[..pair_bytes])?;
    }

    args.try_reserve_exact(count).map_err(|_| ENOMEM)?;
    for index in 0..count {
        let mut pointer = [0u8; 8];
        pointer.copy_from_slice(&raw[index * 16..index * 16 + 8]);
        let mut length = [0u8; 8];
        length.copy_from_slice(&raw[index * 16 + 8..index * 16 + 16]);
        let source = u64::from_le_bytes(pointer) as usize;
        let len = u64::from_le_bytes(length) as usize;
        if len > crate::elf::MAX_ARG_BYTES {
            return Err(EINVAL);
        }

        let mut arg = alloc::vec::Vec::new();
        arg.try_reserve_exact(len).map_err(|_| ENOMEM)?;
        arg.resize(len, 0);
        if len != 0 {
            if source == 0 {
                return Err(EINVAL);
            }
            crate::user::copy_from_user(source, len, &mut arg)?;
        }
        if arg.contains(&0) {
            return Err(EINVAL);
        }
        args.push(arg);
    }
    Ok(args)
}

/// Install a resolved node as a handle: a directory keeps the rights its parent
/// granted (minus `CREATE` if the parent had none), while a file gets exactly
/// the directions the open flags asked for.
fn open_node(
    domain: &Domain,
    node: Arc<crate::fs::Node>,
    read: bool,
    write: bool,
    parent: Rights,
) -> u64 {
    if node.is_dir() {
        let Some(dir) = crate::fs::Dir::new(node) else {
            return EINVAL;
        };
        // A subdirectory is the same subtree authority narrowed to the rights
        // the parent handle actually had. Without this, opening a read-only
        // directory would mint a handle that can create names in it.
        let rights = Rights::DIR.intersection(parent);
        return match Object::try_arc(|| Object::Dir(Arc::new(dir))) {
            Some(object) => domain.install_cap(object, rights).unwrap_or(ENOMEM),
            None => ENOMEM,
        };
    }

    match crate::fs::File::open(node, write) {
        Ok(file) => {
            let mut rights = Rights::GRANT | Rights::CONTROL;
            if read {
                rights = rights.union(Rights::READ);
            }
            if write {
                rights = rights.union(Rights::WRITE);
            }
            match Object::try_arc(|| Object::File(Arc::new(file))) {
                Some(object) => domain.install_cap(object, rights).unwrap_or(ENOMEM),
                None => ENOMEM,
            }
        }
        Err(code) => code,
    }
}

/// Split a path into its leading mount name and the rest.
///
/// Leading and repeated separators are skipped, so `/mnt/a`, `mnt/a`, and
/// `//mnt//a` all resolve `mnt` and then `a`. The remainder keeps whatever
/// separator it started with, which both directory backends skip, and is only
/// separators when the path names the mount itself.
fn split_mount(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut start = 0;
    while start < path.len() && path[start] == b'/' {
        start += 1;
    }
    if start == path.len() {
        return None;
    }
    let end = path[start..]
        .iter()
        .position(|&byte| byte == b'/')
        .map_or(path.len(), |index| start + index);
    Some((&path[start..end], &path[end..]))
}

/// True when `rest` names no component below its mount.
fn mount_remainder_is_empty(rest: &[u8]) -> bool {
    rest.iter().all(|&byte| byte == b'/')
}

/// Open `path` inside `dir`, through whichever backend owns it.
fn open_in_dir(
    domain: &Domain,
    dir: &Arc<crate::fs::Dir>,
    parent: Rights,
    path: &[u8],
    read: bool,
    write: bool,
) -> u64 {
    match dir.server_proxy() {
        Some(proxy) => match crate::fsproxy::open(domain, dir, proxy, path, read, write, parent) {
            Ok(handle) => handle,
            Err(code) => code,
        },
        None => match dir.resolve(path) {
            Ok(node) => open_node(domain, node, read, write, parent),
            Err(code) => code,
        },
    }
}

/// Open a path whose first component names a namespace entry.
///
/// This is what makes a namespace a mount view: one handle names several
/// subtrees by mount name, and an absolute path crosses into one of them. The
/// mount name is resolved with the capability the namespace stores, so the
/// caller needs `LOOKUP` on the namespace and nothing more; the remainder is
/// then opened inside the entry, and every new handle intersects that entry's
/// rights. Nothing here widens: an entry without `LOOKUP` cannot be traversed,
/// and `..` is still refused by the directory backend, so a path cannot climb
/// out of the mount it entered.
fn open_in_namespace(
    domain: &Domain,
    namespace: &crate::cap::Namespace,
    path: &[u8],
    read: bool,
    write: bool,
) -> u64 {
    let Some((mount, rest)) = split_mount(path) else {
        return EINVAL;
    };
    if mount == b".." {
        return EACCES;
    }
    let Some(entry) = namespace.lookup(mount) else {
        return ENOENT;
    };
    if mount_remainder_is_empty(rest) {
        // Opening the mount point hands out the entry's directory capability,
        // as `SYS_LOOKUP` would, so a rebind revokes it. A non-directory entry
        // is refused because that capability owns one cursor; name it with
        // `SYS_LOOKUP` instead.
        return if entry.object.dir().is_some() {
            domain.install(entry).unwrap_or(ENOMEM)
        } else {
            EINVAL
        };
    }
    let Some(dir) = entry.object.dir() else {
        return EACCES;
    };
    if !entry.allows(Rights::LOOKUP) {
        return EACCES;
    }
    let parent = entry.rights;
    open_in_dir(domain, dir, parent, rest, read, write)
}

/// Flatten a message into the little-endian byte layout `copy_to_user` expects.
///
/// The first word is the transferred capability's new handle, or zero. The four
/// message words follow.
const MESSAGE_BYTES: usize = 40;

fn message_bytes(words: &[u64; 4], cap: u64) -> [u8; MESSAGE_BYTES] {
    let mut bytes = [0u8; MESSAGE_BYTES];
    bytes[0..8].copy_from_slice(&cap.to_le_bytes());
    for (i, word) in words.iter().enumerate() {
        bytes[8 + i * 8..16 + i * 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

// Reached by `iretq` after SYS_EXIT changed the frame to a ring-0 return. The
// stack is the top of the thread's kernel stack, so align it before calling
// Rust.
global_asm!(
    ".pushsection .text",
    ".global ring3_done_entry",
    ".type ring3_done_entry, @function",
    "ring3_done_entry:",
    "and rsp, -16",
    "call ring3_done",
    "ud2",
    ".size ring3_done_entry, . - ring3_done_entry",
    ".popsection",
);

extern "C" {
    fn ring3_done_entry();
    fn syscall_entry();
}

/// Install the `syscall` fast path on this CPU. The legacy `int 0x80` gate
/// stays available for compatibility and for the ring-0 self-test.
pub fn init() {
    crate::arch::x86_64::enable_syscall(syscall_entry as *const () as usize as u64);
}

// `syscall` entry. It builds the same frame the ISR stubs build, so the Rust
// dispatcher stays unchanged, then returns with `sysret` to ring 3. The kernel
// stack top comes from this CPU's `PerCpu`; star/ldtr are not involved.
global_asm!(
    r#"
    .section .text
    .global syscall_entry
    .type syscall_entry, @function
syscall_entry:
    swapgs
    mov qword ptr gs:[{scratch}], rsp
    mov rsp, qword ptr gs:[{rsp0}]

    /* iret/sysret frame, low to high: r15..rax, vector, error, rip, cs,
       rflags, rsp, ss. */
    push 0x1B
    push qword ptr gs:[{scratch}]
    push r11
    push 0x23
    push rcx
    push 0
    push 0x80
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    /* Run the dispatcher on the full kernel root. `rax` is already saved in the
       frame, so it can hold the CR3 value. */
    mov r12, rsp
    mov rax, qword ptr gs:[{kcr3}]
    mov cr3, rax
    and rsp, -16
    mov rdi, r12
    call syscall_dispatch
    mov rsp, r12

    /* A normal syscall returns to ring 3. SYS_EXIT rewrites the frame for a
       ring-0 continuation, which uses iretq below. The saved CS sits at
       frame + 144 after the 15 register slots, vector, and error code. */
    test byte ptr [r12 + 144], 3
    jz 2f

    mov r13, qword ptr gs:[{ucr3}]
    mov cr3, r13
    swapgs

    mov rsp, r12
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    mov rcx, qword ptr [rsp]       /* return RIP */
    mov r11, qword ptr [rsp + 16]  /* return RFLAGS */
    mov rsp, qword ptr [rsp + 24]  /* user RSP */
    /* Keep the user's arithmetic flags but clear TF/DF/IOPL/NT/RF/VM/AC and
       force IF. */
    and r11, -0x77500
    or r11, 0x202
    sysretq

2:
    mov rsp, r12
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq
    "#,
    rsp0 = const crate::cpu::SYSCALL_RSP_OFFSET,
    scratch = const crate::cpu::SYSCALL_SCRATCH_OFFSET,
    kcr3 = const 8,
    ucr3 = const 16,
);

/// Handle a syscall frame. The return value goes back in `rax`.
pub fn dispatch(frame: &mut InterruptFrame) {
    // A Linux-personality domain reads `rax` as a Linux syscall number. The
    // check happens before the native match, so the two number spaces never
    // overlap: a Linux program cannot reach a native handler by guessing its
    // number, and a native program cannot reach a Linux one.
    //
    // Only a ring-3 frame has a domain to ask. The legacy `int 0x80` self-test
    // runs in ring 0 before per-CPU state exists (its GS base is still zero),
    // so it is the native dispatcher's own probe and skips the personality
    // lookup entirely.
    if frame.cs & 3 == 3 && current_domain().personality() == crate::linux::Personality::Linux {
        crate::linux::dispatch(frame);
        return;
    }

    match frame.rax {
        SYS_PING => {
            PINGS.fetch_add(1, Ordering::Relaxed);
            frame.rax = 0;
        }
        SYS_WRITE => {
            let mut buf = [0u8; 256];
            frame.rax =
                match crate::user::copy_from_user(frame.rdi as usize, frame.rsi as usize, &mut buf) {
                    Ok(n) => {
                        crate::console::write_bytes(&buf[..n]);
                        n as u64
                    }
                    Err(code) => code,
                };
        }
        SYS_ENDPOINT_CREATE => {
            frame.rax = match Object::try_arc(|| {
                Object::Endpoint(Endpoint::new(ipc::DEFAULT_CAPACITY))
            }) {
                Some(endpoint) => match current_domain().install_cap(endpoint, Rights::ENDPOINT) {
                    Some(handle) => handle,
                    None => ENOMEM,
                },
                None => ENOMEM,
            };
        }
        SYS_SEND => {
            let message = ipc::Message::new([frame.rsi, frame.rdx, frame.r10, frame.r8]);
            let deadline = crate::thread::deadline_after_ms(frame.r9);
            frame.rax = match current_domain().cap(frame.rdi, Rights::SEND) {
                Ok(cap) => match cap.object.endpoint() {
                    Some(endpoint) => match ipc::send(endpoint, message, deadline) {
                        Ok(()) => 0,
                        Err(code) => code,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_SEND_CAP => {
            let domain = current_domain();
            frame.rax = match domain.cap(frame.rdi, Rights::SEND) {
                Ok(endpoint_cap) => match endpoint_cap.object.endpoint() {
                    Some(endpoint) => match domain.take_cap(frame.rsi, Rights::GRANT) {
                        Ok(cap) => {
                            let message = ipc::Message {
                                words: [frame.rdx, frame.r10, frame.r8, frame.r9],
                                cap: Some(cap),
                            };
                            match ipc::send_cap(
                                endpoint,
                                &endpoint_cap.object,
                                message,
                                crate::thread::deadline_after_ms(0),
                            ) {
                                Ok(()) => 0,
                                Err((code, message)) => {
                                    if let Some(cap) = message.cap {
                                        // Put the capability back where it
                                        // came from. A refused transfer must
                                        // not renumber a handle the caller
                                        // still holds.
                                        if let Err(cap) = domain.restore_cap(frame.rsi, cap) {
                                            let _ = domain.install(cap);
                                        }
                                    }
                                    code
                                }
                            }
                        }
                        Err(code) => code,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_MEMORY_CREATE => {
            let pages = frame.rdi as usize;
            frame.rax = if pages == 0 || pages > MAX_MEMORY_PAGES {
                EINVAL
            } else {
                let owner = crate::thread::current_domain_arc();
                match MemoryObject::new(pages, &owner) {
                    Some(memory) => {
                        match Object::try_arc(move || Object::Memory(Arc::new(memory))) {
                            Some(object) => {
                                match current_domain().install_cap(object, Rights::MEMORY) {
                                    Some(handle) => handle,
                                    None => ENOMEM,
                                }
                            }
                            None => ENOMEM,
                        }
                    }
                    None => ENOMEM,
                }
            };
        }
        SYS_MAP => {
            let domain = crate::thread::current_domain_arc();
            let flags = frame.rdx;
            frame.rax = match domain.cap(frame.rdi, Rights::MAP | Rights::READ) {
                Ok(cap) => match cap.object.memory() {
                    Some(memory) => {
                        let writable = flags & 1 != 0;
                        let executable = flags & 2 != 0;
                        if writable && executable {
                            // W^X: a mapping may be written or executed, never
                            // both. This removes the classic "write shellcode,
                            // then jump to it" primitive from a compromised
                            // domain.
                            EACCES
                        } else if writable && !cap.allows(Rights::WRITE) {
                            EACCES
                        } else if executable && !cap.allows(Rights::EXEC) {
                            EACCES
                        } else if domain.map_object(
                            memory,
                            frame.rsi as usize,
                            writable,
                            executable,
                            Some(cap.lineage()),
                        ) {
                            0
                        } else {
                            EINVAL
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_UNMAP => {
            frame.rax = match current_domain().unmap_object(frame.rdi as usize, frame.rsi as usize) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        SYS_NAMESPACE_CREATE => {
            frame.rax = match Object::try_arc(|| Object::Namespace(Namespace::new())) {
                Some(object) => match current_domain().install_cap(object, Rights::NAMESPACE) {
                    Some(handle) => handle,
                    None => ENOMEM,
                },
                None => ENOMEM,
            };
        }
        SYS_BIND => {
            let domain = current_domain();
            let len = frame.rdx as usize;
            let mut name = [0u8; NAME_MAX];
            frame.rax = if len == 0 || len > NAME_MAX {
                EINVAL
            } else {
                match crate::user::copy_from_user(frame.rsi as usize, len, &mut name) {
                    Ok(_) => match domain.cap(frame.rdi, Rights::BIND) {
                        Ok(namespace_cap) => match namespace_cap.object.namespace() {
                            Some(namespace) => {
                                // Binding must not close a strong-reference
                                // cycle: the cap may already reach this
                                // namespace through entries in another table.
                                // The direct self-bind case is one instance.
                                let transaction = crate::cap::graph_transaction();
                                match domain.cap(frame.r10, Rights::GRANT) {
                                    Ok(peek)
                                        if crate::cap::reaches(
                                            &peek.object,
                                            &namespace_cap.object,
                                        ) =>
                                    {
                                        EACCES
                                    }
                                    Ok(_) => match domain.take_cap(frame.r10, Rights::GRANT) {
                                        Ok(cap) => match namespace.bind_in_graph(&name[..len], cap) {
                                            Ok(replaced) => {
                                                drop(transaction);
                                                if let Some(old) = replaced {
                                                    old.revoke();
                                                }
                                                0
                                            }
                                            Err((code, cap)) => {
                                                drop(transaction);
                                                // Give the capability back rather
                                                // than losing it on a bad bind.
                                                // Keep its revocation lineage.
                                                let _ = domain.install(cap);
                                                code
                                            }
                                        },
                                        Err(code) => code,
                                    },
                                    Err(code) => code,
                                }
                            }
                            None => EBADF,
                        },
                        Err(code) => code,
                    },
                    Err(code) => code,
                }
            };
        }
        SYS_LOOKUP => {
            let domain = current_domain();
            let len = frame.rdx as usize;
            let mut name = [0u8; NAME_MAX];
            frame.rax = if len == 0 || len > NAME_MAX {
                EINVAL
            } else {
                match crate::user::copy_from_user(frame.rsi as usize, len, &mut name) {
                    Ok(_) => match domain.cap(frame.rdi, Rights::LOOKUP) {
                        Ok(namespace_cap) => match namespace_cap.object.namespace() {
                            Some(namespace) => match namespace.lookup(&name[..len]) {
                                // Installed as-is so the resolved handle shares
                                // the namespace entry's revocation lineage: a
                                // later rebind revokes every copy.
                                Some(cap) => match domain.install(cap) {
                                    Some(handle) => handle,
                                    None => ENOMEM,
                                },
                                None => ENOENT,
                            },
                            None => EBADF,
                        },
                        Err(code) => code,
                    },
                    Err(code) => code,
                }
            };
        }
        SYS_SPAWN => {
            let len = frame.rsi as usize;
            frame.rax = if len == 0 || len > MAX_IMAGE_BYTES {
                EINVAL
            } else {
                match read_image(frame.rdi as usize, len) {
                    Ok(image) => match spawn_image(&image, crate::thread::current_job()) {
                        Ok(handle) => handle,
                        Err(code) => code,
                    },
                    Err(code) => code,
                }
            };
        }
        SYS_MMAP => {
            let domain = crate::thread::current_domain_arc();
            let flags = frame.r8;
            let offset = frame.r10;
            let len = frame.rdx as usize;
            let hint = frame.rsi as usize;
            // Reject unknown flags and a shared mapping without write access
            // before any capability lookup or frame is allocated.
            if flags & !(MMAP_WRITE | MMAP_SHARED | MMAP_EXEC) != 0
                || (flags & MMAP_SHARED != 0 && flags & MMAP_WRITE == 0)
                || (flags & MMAP_EXEC != 0 && flags & MMAP_WRITE != 0)
            {
                frame.rax = EINVAL;
                return;
            }
            // A private write never reaches the file, so READ alone can make a
            // writable private copy. Shared writeback does write through the
            // file description, so it also needs WRITE on the handle. An
            // executable copy only reads, and readable bytes can already be
            // spawned, so READ is the whole authority it needs.
            let required = if flags & MMAP_SHARED != 0 {
                Rights::READ.union(Rights::WRITE)
            } else {
                Rights::READ
            };
            frame.rax = match domain.cap(frame.rdi, required) {
                Ok(cap) => match cap.object.file() {
                    Some(file) => match mmap_file(&domain, file, hint, len, offset, flags) {
                        Ok(base) => base as u64,
                        Err(code) => code,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_SPAWN_IN => {
            let len = frame.rsi as usize;
            if len == 0 || len > MAX_IMAGE_BYTES {
                frame.rax = EINVAL;
                return;
            }

            // Bit 63 selects the versioned extended block in `r9`. Valid job
            // handles never have that bit set, so an older caller keeps the
            // original three-register form unchanged.
            if frame.rdx & SPAWN_IN_EXTENDED == 0 {
                let job = if frame.rdx == 0 {
                    Ok(crate::thread::current_job())
                } else {
                    current_domain().cap(frame.rdx, Rights::SPAWN).and_then(|cap| {
                        cap.object.job().cloned().ok_or(EBADF)
                    })
                };
                frame.rax = match job {
                    Ok(job) => match read_image(frame.rdi as usize, len) {
                        Ok(image) => match spawn_image(&image, job) {
                            Ok(handle) => handle,
                            Err(code) => code,
                        },
                        Err(code) => code,
                    },
                    Err(code) => code,
                };
                return;
            }

            let job_arg = frame.rdx & !SPAWN_IN_EXTENDED;
            let job = if job_arg == 0 {
                Ok(crate::thread::current_job())
            } else {
                match current_domain().cap(job_arg, Rights::SPAWN) {
                    Ok(cap) => cap.object.job().cloned().ok_or(EBADF),
                    Err(code) => Err(code),
                }
            };
            let (args, handles) = match read_spawn_in_block(frame.r9 as usize) {
                Ok(parsed) => parsed,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            let job = match job {
                Ok(job) => job,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            let domain = current_domain();
            let mut caps = alloc::vec::Vec::new();
            if caps.try_reserve_exact(handles.len()).is_err() {
                frame.rax = ENOMEM;
                return;
            }
            for handle in handles {
                match domain.cap(handle, Rights::GRANT) {
                    Ok(cap) => caps.push(cap),
                    Err(code) => {
                        frame.rax = code;
                        return;
                    }
                }
            }
            let image = match read_image(frame.rdi as usize, len) {
                Ok(image) => image,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            frame.rax = match spawn_image_fds(&image, job, &caps, &args) {
                Ok(handle) => handle,
                Err(code) => code,
            };
        }
        SYS_SPAWN_ELF => {
            let len = frame.rsi as usize;
            if len == 0 || len > MAX_IMAGE_BYTES {
                frame.rax = EINVAL;
                return;
            }
            let args = match read_args(frame.r10 as usize) {
                Ok(args) => args,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            let job = if frame.rdx == 0 {
                Ok(crate::thread::current_job())
            } else {
                match current_domain().cap(frame.rdx, Rights::SPAWN) {
                    Ok(cap) => cap.object.job().cloned().ok_or(EBADF),
                    Err(code) => Err(code),
                }
            };
            frame.rax = match job {
                Err(code) => code,
                Ok(job) => {
                    let flags = frame.r8;
                    if flags & PERSONALITY_LINUX_ROOT != 0 && flags & PERSONALITY_LINUX == 0 {
                        EINVAL
                    } else {
                        let root = if flags & PERSONALITY_LINUX_ROOT != 0 {
                            match current_domain().cap(frame.r9, Rights::LOOKUP) {
                                Ok(cap) => {
                                    if cap.object.dir().is_some() {
                                        Ok(Some(cap))
                                    } else {
                                        Err(EINVAL)
                                    }
                                }
                                Err(code) => Err(code),
                            }
                        } else {
                            Ok(None)
                        };
                        match root {
                            Err(code) => code,
                            Ok(root) => match read_image(frame.rdi as usize, len) {
                                Ok(image) => {
                                    let personality = personality_from(flags);
                                    let spawned = if personality == crate::linux::Personality::Linux {
                                        spawn_elf_linux(&image, job, &args, root)
                                    } else {
                                        spawn_elf(&image, job, &args, personality)
                                    };
                                    match spawned {
                                        Ok(handle) => handle,
                                        Err(code) => code,
                                    }
                                }
                                Err(code) => code,
                            },
                        }
                    }
                }
            };
        }
        SYS_SPAWN_FDS => {
            let len = frame.rsi as usize;
            let count = frame.r8 as usize;
            if len == 0 || len > MAX_IMAGE_BYTES || count > MAX_INHERIT {
                frame.rax = EINVAL;
                return;
            }
            let args = match read_args(frame.r9 as usize) {
                Ok(args) => args,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            let job = if frame.rdx == 0 {
                Ok(crate::thread::current_job())
            } else {
                match current_domain().cap(frame.rdx, Rights::SPAWN) {
                    Ok(cap) => cap.object.job().cloned().ok_or(EBADF),
                    Err(code) => Err(code),
                }
            };
            let job = match job {
                Ok(job) => job,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };

            let mut raw = [0u8; MAX_INHERIT * 8];
            if let Err(code) =
                crate::user::copy_from_user(frame.r10 as usize, count * 8, &mut raw[..count * 8])
            {
                frame.rax = code;
                return;
            }

            // Resolve every capability before creating anything. A bad or
            // ungrantable handle must leave no child and no partial table.
            let domain = current_domain();
            let mut caps = alloc::vec::Vec::new();
            if caps.try_reserve_exact(count).is_err() {
                frame.rax = ENOMEM;
                return;
            }
            for index in 0..count {
                let mut word = [0u8; 8];
                word.copy_from_slice(&raw[index * 8..index * 8 + 8]);
                match domain.cap(u64::from_le_bytes(word), Rights::GRANT) {
                    Ok(cap) => caps.push(cap),
                    Err(code) => {
                        frame.rax = code;
                        return;
                    }
                }
            }

            let image = match read_image(frame.rdi as usize, len) {
                Ok(image) => image,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            frame.rax = match spawn_elf_fds(&image, job, &caps, &args) {
                Ok(handle) => handle,
                Err(code) => code,
            };
        }
        SYS_SIGNAL => {
            // Install, clear, query, or mask a signal. The restorer is a user
            // thunk that calls SYS_SIGRETURN; the kernel never writes code.
            let domain = current_domain();
            frame.rax = match frame.rdi {
                // Install or clear. `r8` carries handler flags; only op 0
                // accepts a non-zero flags word.
                0 => {
                    if !crate::signal::supported(frame.rsi) {
                        EINVAL
                    } else {
                        match domain.set_signal_action(
                            frame.rsi,
                            frame.rdx,
                            frame.r10,
                            frame.r8,
                            0,
                        ) {
                            Ok(()) => 0,
                            Err(code) => code,
                        }
                    }
                }
                1 | 2 | 3 | 4 | 5 if frame.r8 != 0 => EINVAL,
                1 => {
                    if crate::signal::supported(frame.rsi) {
                        domain.signal_handler(frame.rsi)
                    } else {
                        EINVAL
                    }
                }
                2 => match crate::signal::set_mask(frame.rdx) {
                    Ok(()) => 0,
                    Err(code) => code,
                },
                3 => match crate::signal::mask() {
                    Ok(mask) => mask,
                    Err(code) => code,
                },
                // Alternate stack: base in `rdx`, size in `r10`.
                4 if frame.rsi == 0 => match crate::signal::set_altstack(frame.rdx, frame.r10) {
                    Ok(()) => 0,
                    Err(code) => code,
                },
                // Alternate stack read-out through a two-word user buffer.
                5 if frame.rsi == 0 => match crate::signal::altstack() {
                    Ok((base, size)) => {
                        let mut words = [0u8; 16];
                        words[..8].copy_from_slice(&base.to_le_bytes());
                        words[8..].copy_from_slice(&size.to_le_bytes());
                        match crate::user::copy_to_user(frame.rdx as usize, &words) {
                            Ok(()) => 0,
                            Err(code) => code,
                        }
                    }
                    Err(code) => code,
                },
                4 | 5 => EINVAL,
                _ => EINVAL,
            };
        }
        SYS_SIGRETURN => {
            // Restore the context of the interrupted instruction. The frame is
            // rewritten in place, so the return path resumes it directly. The
            // saved `rax` must survive, so success does not write the frame.
            if let Err(code) = crate::signal::sigreturn(frame) {
                frame.rax = code;
            }
        }
        SYS_EXEC => {
            let len = frame.rsi as usize;
            if len == 0 || len > MAX_IMAGE_BYTES {
                frame.rax = EINVAL;
                return;
            }
            let args = match read_args(frame.rdx as usize) {
                Ok(args) => args,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };
            let image = match read_image(frame.rdi as usize, len) {
                Ok(image) => image,
                Err(code) => {
                    frame.rax = code;
                    return;
                }
            };

            // `SYS_SPAWN_ELF`'s root bit (62) is a spawn option, not a
            // disposition: exec inherits the domain's installed root and only
            // bit 63 selects the personality. Ignoring bit 62 keeps callers
            // that put ordinary values in `r8` backward compatible.
            let personality = personality_from(frame.r8 & !PERSONALITY_LINUX_ROOT);

            let domain = current_domain();
            let before = domain.charged();
            let mut handles = [0u64; crate::domain::MAX_HANDLES];
            let count = domain.live_handles(&mut handles);
            let replacement = match personality {
                crate::linux::Personality::Native => {
                    crate::elf::exec(domain, &image, &handles[..count], &args)
                        .map(|(entry, released)| {
                            (entry, crate::elf::STACK_BOOTSTRAP_BASE, released)
                        })
                }
                crate::linux::Personality::Linux => {
                    // A Linux image's stack is the ABI's, not the handle
                    // bootstrap, and its program headers must be reachable so a
                    // static libc can find `PT_TLS` before `main`.
                    let parsed = match crate::elf::parse(&image) {
                        Ok(parsed) => parsed,
                        Err(code) => {
                            frame.rax = code;
                            return;
                        }
                    };
                    let Some(phdr) = parsed.phdr_vaddr() else {
                        frame.rax = EACCES;
                        return;
                    };
                    let info = crate::linux::start::Info {
                        phdr,
                        phnum: parsed.phnum(),
                        phent: parsed.phent(),
                        entry: parsed.entry,
                    };
                    let borrowed: alloc::vec::Vec<&[u8]> =
                        args.iter().map(|arg| arg.as_slice()).collect();
                    let env: &[&[u8]] = &[];
                    // SAFETY: no unsafe state is involved; `exec_linux` copies
                    // the image and lays the stack out itself.
                    crate::elf::exec_linux(domain, &image, &borrowed, env, &info).map(
                        |(entry, rsp, released)| {
                            domain.reset_linux_address_space(parsed.image_end());
                            (entry, rsp, released)
                        },
                    )
                }
            };
            match replacement {
                Ok((entry, rsp, released)) => {
                    domain.set_personality(personality);
                    if personality == crate::linux::Personality::Linux {
                        // A successful exec keeps the descriptor table except
                        // for descriptors marked close-on-exec. Dropping each
                        // one outside the table lock matches `close`.
                        let mut table = domain.linux_fds();
                        if !table.has_standard() {
                            let _ = table.install_standard(None);
                        }
                        drop(table);
                        loop {
                            let closed = { domain.linux_fds().take_first_cloexec() };
                            if closed.is_none() {
                                break;
                            }
                            drop(closed);
                        }
                    }
                    domain.clear_signal_actions();
                    crate::thread::reset_signals();
                    let after = domain.charged();
                    domain.record_exec_evidence(
                        before,
                        after,
                        released,
                        domain.accounting_balanced(),
                    );

                    // Resume ring 3 at the new entry with the stack the loader
                    // laid out: the handle bootstrap for a native image, the
                    // `argc` word for a Linux one. Exec does not return to the
                    // old image.
                    frame.rip = entry as u64;
                    frame.rax = 0;
                    frame.rbx = 0;
                    frame.rcx = 0;
                    frame.rdx = 0;
                    frame.rbp = 0;
                    frame.rdi = 0;
                    frame.rsi = 0;
                    frame.r8 = 0;
                    frame.r9 = 0;
                    frame.r10 = 0;
                    frame.r11 = 0;
                    frame.r12 = 0;
                    frame.r13 = 0;
                    frame.r14 = 0;
                    frame.r15 = 0;
                    // SAFETY: a CPL3 interrupt frame extends past `rflags`
                    // with the saved RSP and SS; both slots are inside
                    // `isr_common`'s frame. The new stack is mapped.
                    unsafe {
                        let raw = frame as *mut InterruptFrame as *mut u64;
                        raw.add(20).write(rsp as u64);
                        raw.add(21).write(0x1B);
                    }
                }
                Err(crate::elf::EROLLBACK) => {
                    // The replacement and the rollback both failed, so the
                    // saved instruction and stack pointers no longer name a
                    // complete image. Resuming would fault ring 3 on unmapped
                    // code or stack; report the fault and stop the process.
                    crate::process::exit_current(crate::process::FAULT_STATUS_BASE + 14);
                    crate::thread::exit();
                }
                Err(code) => frame.rax = code,
            }
        }
        SYS_JOB_CREATE => {
            const JOB_NAME: usize = crate::job::JOB_NAME_MAX;
            let len = frame.rsi as usize;
            frame.rax = if len == 0 || len > JOB_NAME {
                EINVAL
            } else {
                let mut name = [0u8; JOB_NAME];
                match crate::user::copy_from_user(frame.rdi as usize, len, &mut name) {
                    Ok(_) => {
                        let limits = crate::job::Limits {
                            frames: frame.rdx as usize,
                            threads: frame.r10 as usize,
                            children: frame.r8 as usize,
                        };
                        match crate::thread::current_job().child(&name[..len], limits) {
                            Some(job) => match Object::try_arc(|| Object::Job(job)) {
                                Some(object) => {
                                    match current_domain().install_cap(object, Rights::JOB) {
                                        Some(handle) => handle,
                                        None => ENOMEM,
                                    }
                                }
                                None => ENOMEM,
                            },
                            None => ENOMEM,
                        }
                    }
                    Err(code) => code,
                }
            };
        }
        SYS_JOB_CONTROL => {
            frame.rax = match current_domain().cap(frame.rdi, Rights::KILL) {
                Ok(cap) => match cap.object.job() {
                    Some(job) => match frame.rsi {
                        0 => {
                            job.freeze();
                            0
                        }
                        1 => {
                            job.thaw();
                            0
                        }
                        2 => {
                            job.kill();
                            0
                        }
                        3 => {
                            if crate::signal::catchable(frame.rdx) {
                                job.budget().post_signal(frame.rdx);
                                0
                            } else {
                                EINVAL
                            }
                        }
                        _ => EINVAL,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_PERSONALITY => {
            frame.rax = match frame.rdi {
                0 => current_domain().personality().as_byte() as u64,
                _ => EINVAL,
            };
        }
        SYS_WAIT => {
            let domain = current_domain();
            let status_ptr = frame.rsi as usize;
            frame.rax = match crate::user::validate_in(domain, status_ptr, 8, true) {
                Err(code) => code,
                Ok(()) => match domain.cap(frame.rdi, Rights::WAIT) {
                    Ok(cap) => match cap.object.process() {
                        Some(process) => {
                            let deadline = crate::thread::deadline_after_ms(frame.rdx);
                            match process.wait(deadline) {
                                Ok(status) => {
                                    match crate::user::copy_to_user(
                                        status_ptr,
                                        &status.to_le_bytes(),
                                    ) {
                                        Ok(()) => 0,
                                        Err(code) => code,
                                    }
                                }
                                Err(code) => code,
                            }
                        }
                        None => EBADF,
                    },
                    Err(code) => code,
                },
            };
        }
        SYS_IRQ_WAIT => {
            let domain = current_domain();
            // A device handle carries both its BAR authority and its interrupt
            // line. A standalone `Irq` handle is still accepted for kernel-built
            // lines and older callers.
            frame.rax = match domain.cap(frame.rdi, Rights::WAIT) {
                Ok(cap) => match cap
                    .object
                    .irq()
                    .or_else(|| cap.object.device().and_then(|grant| grant.irq()))
                {
                    Some(line) => {
                        let deadline = crate::thread::deadline_after_ms(frame.rsi);
                        match crate::irq::wait(line, deadline) {
                            Ok(count) => count,
                            Err(code) => code,
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_ATTENUATE => {
            frame.rax = match Rights::from_mask(frame.rsi) {
                Some(requested) if !requested.is_empty() => {
                    match current_domain().cap(frame.rdi, Rights::NONE) {
                        Ok(cap) => match cap.attenuate(requested) {
                            Some(narrow) => match current_domain().install(narrow) {
                                Some(handle) => handle,
                                None => ENOMEM,
                            },
                            None => EACCES,
                        },
                        Err(code) => code,
                    }
                }
                _ => EINVAL,
            };
        }
        SYS_REVOKE => {
            frame.rax = match current_domain().cap(frame.rdi, Rights::CONTROL) {
                // Revocation prunes the lineage's page-table entries itself, so
                // no caller can stop lookups but leave the old authority usable.
                Ok(cap) => {
                    cap.revoke();
                    0
                }
                Err(code) => code,
            };
        }
        SYS_MMIO_MAP => {
            let domain = crate::thread::current_domain_arc();
            frame.rax = match domain.cap(frame.rdi, Rights::MAP | Rights::READ) {
                Ok(cap) => match cap.object.device() {
                    Some(grant) => {
                        let writable = frame.r10 & 1 != 0;
                        if writable && !cap.allows(Rights::WRITE) {
                            EACCES
                        } else if domain.map_mmio(
                            grant,
                            frame.rsi as usize,
                            frame.rdx as usize,
                            writable,
                            Some(cap.lineage()),
                        ) {
                            0
                        } else {
                            EINVAL
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_DMA_MAP => {
            let domain = current_domain();
            // A DMA mapping lets the device read host memory, and write it when
            // the writable bit is set. Both require the corresponding right on
            // the device handle as well as on the memory handle.
            frame.rax = match domain.cap(frame.rdi, Rights::MAP | Rights::READ) {
                Ok(cap) => match cap.object.device() {
                    Some(grant) => {
                        let writable = frame.r8 & 1 != 0;
                        if writable && !cap.allows(Rights::WRITE) {
                            // A read-only device capability cannot grant bus
                            // writes, even when the memory handle allows them.
                            frame.rax = EACCES;
                            return;
                        }
                        let mut required = Rights::MAP | Rights::READ;
                        if writable {
                            required = required | Rights::WRITE;
                        }
                        match domain.cap(frame.rsi, required) {
                            Ok(memory_cap) => match memory_cap.object.memory() {
                                Some(memory) => {
                                    let offset = frame.rdx as usize;
                                    let pages = frame.r10 as usize;
                                    match grant.dma_map(
                                        memory,
                                        offset,
                                        pages,
                                        writable,
                                        Some(memory_cap.lineage()),
                                    ) {
                                        Ok(iova) => iova as u64,
                                        Err(code) => code,
                                    }
                                }
                                None => EBADF,
                            },
                            Err(code) => code,
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_DMA_UNMAP => {
            let domain = current_domain();
            frame.rax = match domain.cap(frame.rdi, Rights::MAP) {
                Ok(cap) => match cap.object.device() {
                    Some(grant) => {
                        let pages = frame.rdx as usize;
                        if pages == 0 {
                            EINVAL
                        } else {
                            let writable_authority = cap.allows(Rights::WRITE);
                            match grant.dma_unmap(
                                frame.rsi as usize,
                                pages,
                                writable_authority,
                            ) {
                                Ok(()) => 0,
                                Err(code) => code,
                            }
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_RECV => {
            let domain = current_domain();
            // Validate the destination before dequeuing. A bad buffer must not
            // consume a message or leave a transferred capability installed
            // under a handle the caller cannot receive.
            if let Err(code) =
                crate::user::validate_in(&domain, frame.rsi as usize, MESSAGE_BYTES, true)
            {
                frame.rax = code;
                return;
            }
            // Reserve room for a transferred capability before blocking. A
            // domain is single-threaded today, so the slot cannot be taken by
            // another syscall in the meantime.
            if !domain.has_free_handle() {
                frame.rax = ENOMEM;
                return;
            }
            frame.rax = match domain.cap(frame.rdi, Rights::RECV) {
                Ok(cap) => match cap.object.endpoint() {
                    Some(endpoint) => {
                        let deadline = crate::thread::deadline_after_ms(frame.rdx);
                        match ipc::recv(endpoint, deadline) {
                            Ok(message) => {
                                let mut cap_handle = 0;
                                if let Some(cap) = message.cap {
                                    match domain.install(cap) {
                                        Some(handle) => cap_handle = handle,
                                        // The message is already dequeued, so
                                        // report the failure instead of
                                        // panicking in the kernel.
                                        None => {
                                            frame.rax = ENOMEM;
                                            return;
                                        }
                                    }
                                }
                                let bytes = message_bytes(&message.words, cap_handle);
                                match crate::user::copy_to_user(frame.rsi as usize, &bytes) {
                                    Ok(()) => 0,
                                    Err(code) => code,
                                }
                            }
                            Err(code) => code,
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_CLOSE => {
            frame.rax = if current_domain().close_cap(frame.rdi) {
                0
            } else {
                EBADF
            };
        }
        SYS_OPEN => {
            let domain = current_domain();
            let mut path = [0u8; crate::fs::PATH_MAX];
            frame.rax = match domain.cap(frame.rdi, Rights::LOOKUP) {
                Ok(cap) => match cap.object.dir() {
                    Some(dir) => {
                        let parent = cap.rights;
                        match crate::user::copy_from_user(
                            frame.rsi as usize,
                            frame.rdx as usize,
                            &mut path,
                        ) {
                            Ok(len) => {
                                let flags = frame.r10 as u32;
                                let read = flags & 1 != 0;
                                let write = flags & 2 != 0;
                                if !read && !write {
                                    EINVAL
                                } else {
                                    open_in_dir(
                                        &domain,
                                        dir,
                                        parent,
                                        &path[..len],
                                        read,
                                        write,
                                    )
                                }
                            }
                            Err(code) => code,
                        }
                    }
                    // A namespace handle names mounts, not files: the first
                    // path component selects one, and the rest is opened there.
                    None => match cap.object.namespace() {
                        Some(namespace) => match crate::user::copy_from_user(
                            frame.rsi as usize,
                            frame.rdx as usize,
                            &mut path,
                        ) {
                            Ok(len) => {
                                let flags = frame.r10 as u32;
                                let read = flags & 1 != 0;
                                let write = flags & 2 != 0;
                                if !read && !write {
                                    EINVAL
                                } else {
                                    open_in_namespace(
                                        &domain,
                                        namespace,
                                        &path[..len],
                                        read,
                                        write,
                                    )
                                }
                            }
                            Err(code) => code,
                        },
                        None => EBADF,
                    },
                },
                Err(code) => code,
            };
        }
        SYS_READ => {
            let domain = current_domain();
            let len = frame.rdx as usize;
            if len > MAX_FILE_IO {
                frame.rax = EINVAL;
                return;
            }
            // Validate before the read moves the offset: a bad destination must
            // not consume bytes the caller never receives.
            if let Err(code) = crate::user::validate_in(&domain, frame.rsi as usize, len, true) {
                frame.rax = code;
                return;
            }
            frame.rax = match domain.cap(frame.rdi, Rights::READ) {
                Ok(cap) => match cap.object.file() {
                    Some(file) => match file.server_proxy_ref() {
                        Some(proxy) => {
                            // The destination was validated above. The proxy
                            // copies the reply payload straight from its ring
                            // slot into user memory; there is no kernel bounce
                            // buffer on this path.
                            match crate::fsproxy::read(file, proxy, frame.rsi as usize, len) {
                                Ok(count) => count as u64,
                                Err(code) => code,
                            }
                        }
                        None => {
                            let mut buf = [0u8; MAX_FILE_IO];
                            match file.read_transaction(&mut buf[..len], |bytes| {
                                crate::user::copy_to_user(frame.rsi as usize, bytes)
                            }) {
                                Ok(count) => count as u64,
                                Err(code) => code,
                            }
                        }
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_FILE_WRITE => {
            let len = frame.rdx as usize;
            if len > MAX_FILE_IO {
                frame.rax = EINVAL;
                return;
            }
            let domain = current_domain();
            // Validate before the write moves the offset: a bad source must not
            // consume a file position the caller never supplied.
            if let Err(code) =
                crate::user::validate_in(&domain, frame.rsi as usize, len, false)
            {
                frame.rax = code;
                return;
            }
            frame.rax = match domain.cap(frame.rdi, Rights::WRITE) {
                Ok(cap) => match cap.object.file() {
                    Some(file) => match file.server_proxy_ref() {
                        Some(proxy) => {
                            // The proxy copies the validated bytes straight into
                            // its request slot; no kernel bounce buffer.
                            match crate::fsproxy::write(file, proxy, frame.rsi as usize, len) {
                                Ok(count) => count as u64,
                                Err(code) => code,
                            }
                        }
                        None => {
                            let mut buf = [0u8; MAX_FILE_IO];
                            match crate::user::copy_from_user(
                                frame.rsi as usize,
                                len,
                                &mut buf,
                            ) {
                                Ok(len) => match file.write(&buf[..len]) {
                                    Ok(count) => count as u64,
                                    Err(code) => code,
                                },
                                Err(code) => code,
                            }
                        }
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_SEEK => {
            // A handle opened for either direction may seek; the object, not
            // the handle rights, owns the offset.
            frame.rax = match current_domain().cap(frame.rdi, Rights::NONE) {
                Ok(cap) => match cap.object.file() {
                    Some(file) => match file.server_proxy_ref() {
                        Some(proxy) => {
                            match crate::fsproxy::seek(file, proxy, frame.rsi as i64, frame.rdx as u8)
                            {
                                Ok(offset) => offset,
                                Err(code) => code,
                            }
                        }
                        None => match file.seek(frame.rsi as i64, frame.rdx as u8) {
                            Ok(offset) => offset,
                            Err(code) => code,
                        },
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_CREATE => {
            let domain = current_domain();
            // `r10` bit 0 asks for a directory instead of a file. No other
            // mode bit is defined yet, so reject them rather than ignore.
            let mode = frame.r10;
            if mode & !1 != 0 {
                frame.rax = EINVAL;
                return;
            }
            let directory = mode & 1 != 0;
            // Check before the name is created: a full table must fail the
            // open, not leave a file no handle can reach.
            if !domain.has_free_handle() {
                frame.rax = ENOMEM;
                return;
            }
            let mut name = [0u8; crate::fs::NAME_MAX];
            frame.rax = match domain.cap(frame.rdi, Rights::CREATE) {
                Ok(cap) => match cap.object.dir() {
                    Some(dir) => match crate::user::copy_from_user(
                        frame.rsi as usize,
                        frame.rdx as usize,
                        &mut name,
                    ) {
                        Ok(len) => {
                            let name = &name[..len];
                            if let Some(proxy) = dir.server_proxy() {
                                let created = if directory {
                                    crate::fsproxy::create_dir(
                                        &domain,
                                        dir,
                                        proxy,
                                        name,
                                        cap.rights,
                                    )
                                } else {
                                    crate::fsproxy::create(&domain, dir, proxy, name)
                                };
                                match created {
                                    Ok(handle) => handle,
                                    Err(code) => code,
                                }
                            } else if !domain.has_free_handle() {
                                ENOMEM
                            } else if directory {
                                match dir.mkdir(name) {
                                    Ok(node) => match crate::fs::Dir::new(node) {
                                        Some(child) => {
                                            match Object::try_arc(|| {
                                                Object::Dir(Arc::new(child))
                                            }) {
                                                Some(object) => {
                                                    match domain.install_cap(
                                                        object,
                                                        Rights::DIR.intersection(cap.rights),
                                                    ) {
                                                        Some(handle) => handle,
                                                        None => {
                                                            let _ = dir.rmdir(name);
                                                            ENOMEM
                                                        }
                                                    }
                                                }
                                                None => {
                                                    let _ = dir.rmdir(name);
                                                    ENOMEM
                                                }
                                            }
                                        }
                                        None => {
                                            let _ = dir.rmdir(name);
                                            ENOMEM
                                        }
                                    },
                                    Err(code) => code,
                                }
                            } else {
                                match dir.create(name) {
                                    Ok(node) => match crate::fs::File::open(node, true) {
                                        Ok(file) => {
                                            match Object::try_arc(|| {
                                                Object::File(Arc::new(file))
                                            }) {
                                                Some(object) => {
                                                    match domain
                                                        .install_cap(object, Rights::FILE)
                                                    {
                                                        Some(handle) => handle,
                                                        None => {
                                                            let _ = dir.unlink(name);
                                                            ENOMEM
                                                        }
                                                    }
                                                }
                                                None => {
                                                    let _ = dir.unlink(name);
                                                    ENOMEM
                                                }
                                            }
                                        }
                                        Err(code) => {
                                            let _ = dir.unlink(name);
                                            code
                                        }
                                    },
                                    Err(code) => code,
                                }
                            }
                        }
                        Err(code) => code,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_UNLINK => {
            let domain = current_domain();
            // `r10` bit 0 asks to remove an empty directory.
            let mode = frame.r10;
            if mode & !1 != 0 {
                frame.rax = EINVAL;
                return;
            }
            let directory = mode & 1 != 0;
            let mut name = [0u8; crate::fs::NAME_MAX];
            frame.rax = match domain.cap(frame.rdi, Rights::CREATE) {
                Ok(cap) => match cap.object.dir() {
                    Some(dir) => match crate::user::copy_from_user(
                        frame.rsi as usize,
                        frame.rdx as usize,
                        &mut name,
                    ) {
                        Ok(len) => {
                            let name = &name[..len];
                            let outcome = match dir.server_proxy() {
                                Some(proxy) => {
                                    if directory {
                                        crate::fsproxy::remove_dir(dir, proxy, name)
                                    } else {
                                        crate::fsproxy::unlink(dir, proxy, name)
                                    }
                                }
                                None => {
                                    if directory {
                                        dir.rmdir(name)
                                    } else {
                                        dir.unlink(name)
                                    }
                                }
                            };
                            match outcome {
                                Ok(()) => 0,
                                Err(code) => code,
                            }
                        }
                        Err(code) => code,
                    },
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_RENAME => {
            let domain = current_domain();
            let mut source = [0u8; crate::fs::NAME_MAX];
            let mut dest = [0u8; crate::fs::NAME_MAX];
            frame.rax = match (
                domain.cap(frame.rdi, Rights::CREATE),
                domain.cap(frame.r10, Rights::CREATE),
            ) {
                (Ok(source_cap), Ok(dest_cap)) => {
                    match (source_cap.object.dir(), dest_cap.object.dir()) {
                        (Some(source_dir), Some(dest_dir)) => {
                            let result = (|| -> Result<(), u64> {
                                let source_len = crate::user::copy_from_user(
                                    frame.rsi as usize,
                                    frame.rdx as usize,
                                    &mut source,
                                )?;
                                let dest_len = crate::user::copy_from_user(
                                    frame.r8 as usize,
                                    frame.r9 as usize,
                                    &mut dest,
                                )?;
                                match (source_dir.server_proxy(), dest_dir.server_proxy()) {
                                    (Some(source_proxy), Some(dest_proxy)) => {
                                        crate::fsproxy::rename(
                                            source_dir,
                                            source_proxy,
                                            &source[..source_len],
                                            dest_dir,
                                            dest_proxy,
                                            &dest[..dest_len],
                                        )
                                    }
                                    (None, None) => source_dir.rename(
                                        &source[..source_len],
                                        dest_dir,
                                        &dest[..dest_len],
                                    ),
                                    // A tmpfs handle and a server handle can never
                                    // name the same mount.
                                    _ => Err(EINVAL),
                                }
                            })();
                            match result {
                                Ok(()) => 0,
                                Err(code) => code,
                            }
                        }
                        _ => EBADF,
                    }
                }
                (Err(code), _) => code,
                (_, Err(code)) => code,
            };
        }
        SYS_STAT => {
            let domain = current_domain();
            frame.rax = match domain.cap(frame.rdi, Rights::NONE) {
                Ok(cap) => {
                    let result = (|| -> Result<crate::fs::Stat, u64> {
                        if let Some(namespace) = cap.object.namespace() {
                            // The namespace itself has no metadata; a path
                            // selects a mount and then a name inside it.
                            if frame.rdx == 0 || !cap.allows(Rights::LOOKUP) {
                                return Err(if frame.rdx == 0 { EINVAL } else { EACCES });
                            }
                            let mut path = [0u8; crate::fs::PATH_MAX];
                            let len = crate::user::copy_from_user(
                                frame.rsi as usize,
                                frame.rdx as usize,
                                &mut path,
                            )?;
                            let Some((mount, rest)) = split_mount(&path[..len]) else {
                                return Err(EINVAL);
                            };
                            if mount == b".." {
                                return Err(EACCES);
                            }
                            let Some(entry) = namespace.lookup(mount) else {
                                return Err(ENOENT);
                            };
                            if mount_remainder_is_empty(rest) {
                                if let Some(dir) = entry.object.dir() {
                                    return match dir.server_proxy() {
                                        Some(proxy) => crate::fsproxy::stat(dir, proxy, &[]),
                                        None => dir.stat(&[]),
                                    };
                                }
                                if let Some(file) = entry.object.file() {
                                    return match file.server_proxy_ref() {
                                        Some(proxy) => crate::fsproxy::stat_file(file, proxy),
                                        None => Ok(file.stat()),
                                    };
                                }
                                // An endpoint or memory entry has no metadata.
                                return Err(EINVAL);
                            }
                            let Some(dir) = entry.object.dir() else {
                                return Err(EACCES);
                            };
                            if !entry.allows(Rights::LOOKUP) {
                                return Err(EACCES);
                            }
                            return match dir.server_proxy() {
                                Some(proxy) => crate::fsproxy::stat(dir, proxy, rest),
                                None => dir.stat(rest),
                            };
                        }
                        if let Some(dir) = cap.object.dir() {
                            if frame.rdx == 0 {
                                return match dir.server_proxy() {
                                    Some(proxy) => crate::fsproxy::stat(dir, proxy, &[]),
                                    None => dir.stat(&[]),
                                };
                            }
                            if !cap.allows(Rights::LOOKUP) {
                                return Err(EACCES);
                            }
                            let mut path = [0u8; crate::fs::PATH_MAX];
                            let len = crate::user::copy_from_user(
                                frame.rsi as usize,
                                frame.rdx as usize,
                                &mut path,
                            )?;
                            match dir.server_proxy() {
                                Some(proxy) => crate::fsproxy::stat(dir, proxy, &path[..len]),
                                None => dir.stat(&path[..len]),
                            }
                        } else if let Some(file) = cap.object.file() {
                            if frame.rdx != 0 {
                                return Err(EINVAL);
                            }
                            match file.server_proxy_ref() {
                                Some(proxy) => crate::fsproxy::stat_file(file, proxy),
                                None => Ok(file.stat()),
                            }
                        } else {
                            Err(EBADF)
                        }
                    })();
                    match result {
                        Ok(stat) => {
                            let mut bytes = [0u8; crate::fs::Stat::WIRE_BYTES];
                            stat.encode(&mut bytes);
                            if frame.r8 < bytes.len() as u64 {
                                EINVAL
                            } else {
                                match crate::user::copy_to_user(frame.r10 as usize, &bytes) {
                                    Ok(()) => 0,
                                    Err(code) => code,
                                }
                            }
                        }
                        Err(code) => code,
                    }
                }
                Err(code) => code,
            };
        }
        SYS_ENUMERATE => {
            let domain = current_domain();
            frame.rax = match domain.cap(frame.rdi, Rights::LOOKUP) {
                Ok(cap) => match cap.object.dir() {
                    Some(dir) => {
                        let out_len = frame.r10 as usize;
                        if out_len % crate::fs::DirEntry::WIRE_BYTES != 0 {
                            EINVAL
                        } else {
                            let limit = core::cmp::min(
                                out_len / crate::fs::DirEntry::WIRE_BYTES,
                                crate::fs::MAX_CHILDREN,
                            );
                            let result = (|| -> Result<usize, u64> {
                                let mut entries = [crate::fs::DirEntry {
                                    name: [0u8; crate::fs::NAME_MAX],
                                    len: 0,
                                    is_dir: false,
                                }; crate::fs::MAX_CHILDREN];
                                let count = match dir.server_proxy() {
                                    Some(proxy) => crate::fsproxy::enumerate(
                                        dir,
                                        proxy,
                                        frame.rsi,
                                        &mut entries[..limit],
                                    )?,
                                    None => dir.enumerate(frame.rsi as usize, &mut entries[..limit]),
                                };
                                if count > limit {
                                    return Err(EIO);
                                }
                                let mut bytes = [0u8; crate::fs::MAX_CHILDREN
                                    * crate::fs::DirEntry::WIRE_BYTES];
                                for (index, entry) in entries[..count].iter().enumerate() {
                                    let start = index * crate::fs::DirEntry::WIRE_BYTES;
                                    let end = start + crate::fs::DirEntry::WIRE_BYTES;
                                    let mut record =
                                        [0u8; crate::fs::DirEntry::WIRE_BYTES];
                                    entry.encode(&mut record);
                                    bytes[start..end].copy_from_slice(&record);
                                }
                                crate::user::copy_to_user(
                                    frame.rdx as usize,
                                    &bytes[..count * crate::fs::DirEntry::WIRE_BYTES],
                                )?;
                                Ok(count)
                            })();
                            match result {
                                Ok(count) => count as u64,
                                Err(code) => code,
                            }
                        }
                    }
                    None => EBADF,
                },
                Err(code) => code,
            };
        }
        SYS_SYNC => {
            let domain = current_domain();
            if frame.rsi > 2 {
                frame.rax = EINVAL;
            } else {
                frame.rax = match domain.cap(frame.rdi, Rights::NONE) {
                    Ok(cap) => {
                        let result = (|| -> Result<u64, u64> {
                            if let Some(dir) = cap.object.dir() {
                                match dir.server_proxy() {
                                    Some(proxy) => {
                                        crate::fsproxy::sync_dir(dir, proxy, frame.rsi)
                                    }
                                    None => Ok(0),
                                }
                            } else if let Some(file) = cap.object.file() {
                                match file.server_proxy_ref() {
                                    Some(proxy) => {
                                        crate::fsproxy::sync_file(file, proxy, frame.rsi)
                                    }
                                    None => Ok(0),
                                }
                            } else {
                                Err(EBADF)
                            }
                        })();
                        match result {
                            Ok(committed) => committed,
                            Err(code) => code,
                        }
                    }
                    Err(code) => code,
                };
            }
        }
        SYS_FS_MOUNT => {
            // CREATE and RESTART have distinct handle shapes. Validate every
            // local handle before any handshake can publish state.
            if frame.rdi > 1 || frame.r9 == 0 || frame.r9 > 60_000 {
                frame.rax = EINVAL;
            } else {
                let domain = current_domain();
                let result = (|| -> Result<u64, u64> {
                    let manager_cap = domain.cap(frame.rsi, Rights::NONE)?;
                    let manager = manager_cap.object.fs_manager().ok_or(EACCES)?;
                    if !manager_cap.allows(Rights::MOUNT) {
                        return Err(EACCES);
                    }
                    if manager.owner_domain() != domain.id {
                        return Err(EACCES);
                    }
                    let server_cap = domain.cap(frame.r10, Rights::WAIT)?;
                    let server = server_cap.object.process().ok_or(EACCES)?.clone();
                    if server.status().is_some() {
                        return Err(EIO);
                    }
                    let bootstrap =
                        domain.cap(frame.r8, Rights::SEND | Rights::RECV | Rights::GRANT)?;
                    if bootstrap.object.endpoint().is_none() {
                        return Err(EACCES);
                    }
                    let deadline = crate::thread::deadline_after_ms(frame.r9);
                    let root = if frame.rdi == 1 {
                        let restart_cap = domain.cap(frame.rdx, Rights::NONE)?;
                        let dir = restart_cap.object.dir().ok_or(EACCES)?;
                        let mount = crate::fsproxy::restart_target(dir).ok_or(EACCES)?;
                        if mount.manager_domain() != domain.id {
                            return Err(EACCES);
                        }
                        crate::fsproxy::restart_mount(&mount, &server, &bootstrap, deadline)?
                    } else {
                        crate::fsproxy::create_mount(domain.id, &server, &bootstrap, deadline)?
                    };
                    let object = Object::try_arc(|| Object::Dir(root)).ok_or(ENOMEM)?;
                    domain.install_cap(object, Rights::DIR).ok_or(ENOMEM)
                })();
                frame.rax = match result {
                    Ok(handle) => handle,
                    Err(code) => code,
                };
            }
        }
        SYS_FS_ATTACH => {
            let domain = current_domain();
            let result = (|| -> Result<u64, u64> {
                let dir_cap = domain.cap(frame.rdi, Rights::LOOKUP)?;
                let dir = dir_cap.object.dir().ok_or(EACCES)?;
                let proxy = dir.server_proxy().ok_or(EINVAL)?;
                if frame.rsi == 0 || frame.rsi > 60_000 {
                    return Err(EINVAL);
                }
                let deadline = crate::thread::deadline_after_ms(frame.rsi);
                let arc = crate::thread::current_domain_arc();
                let attached =
                    crate::fsproxy::attach(dir, proxy, dir_cap.rights, &arc, deadline)?;
                let object = Object::try_arc(|| Object::Dir(attached)).ok_or(ENOMEM)?;
                domain.install_cap(object, dir_cap.rights).ok_or(ENOMEM)
            })();
            frame.rax = match result {
                Ok(handle) => handle,
                Err(code) => code,
            };
        }
        SYS_EXIT => {
            finish_exit(frame, frame.rdi);
        }
        _ => frame.rax = u64::MAX,
    }
}

/// Complete an exit from either ABI.
///
/// The status is recorded on the process object and the frame is rewritten to
/// return to ring 0, where the scheduler reaps the thread. Both the native
/// `SYS_EXIT` and the Linux `exit`/`exit_group` handlers end here, so a Linux
/// child is waited for exactly like a native one and the boot probes keep one
/// set of completion markers.
pub fn finish_exit(frame: &mut InterruptFrame, status: u64) {
    RING3_OK.store(true, Ordering::Release);
    // rdi is the exit status: zero is success. A supervised child
    // records it on its process so a waiting parent sees it.
    let success = status == 0;
    crate::process::exit_current(status);
    // SAFETY: the current thread owns its domain for its lifetime.
    match unsafe { (*crate::thread::current_domain_ptr()).name } {
        "init" => {
            INIT_DONE.store(true, Ordering::Release);
            if !success {
                INIT_FAILED.store(true, Ordering::Release);
            }
        }
        "ipc-server" => {
            IPC_SERVER_DONE.store(true, Ordering::Release);
            if !success {
                IPC_SERVER_FAILED.store(true, Ordering::Release);
            }
        }
        "ipc-client" => {
            IPC_CLIENT_DONE.store(true, Ordering::Release);
            if !success {
                IPC_CLIENT_FAILED.store(true, Ordering::Release);
            }
        }
        "sysbench" => {
            SYSBENCH_DONE.store(true, Ordering::Release);
            if !success {
                SYSBENCH_FAILED.store(true, Ordering::Release);
            }
        }
        "caps" => {
            CAPS_DONE.store(true, Ordering::Release);
            if !success {
                CAPS_FAILED.store(true, Ordering::Release);
            }
        }
        "mmio" => {
            MMIO_DONE.store(true, Ordering::Release);
            if !success {
                MMIO_FAILED.store(true, Ordering::Release);
            }
        }
        "dma" => {
            DMA_DONE.store(true, Ordering::Release);
            if !success {
                DMA_FAILED.store(true, Ordering::Release);
            }
        }
        "edu" => {
            EDU_DONE.store(true, Ordering::Release);
            if !success {
                EDU_FAILED.store(true, Ordering::Release);
            }
        }
        "virtio-console" => {
            CONSOLE_DONE.store(true, Ordering::Release);
            if !success {
                CONSOLE_FAILED.store(true, Ordering::Release);
            }
        }
        "virtio-block" => {
            BLOCK_DONE.store(true, Ordering::Release);
            if !success {
                BLOCK_FAILED.store(true, Ordering::Release);
            }
        }
        "jobs" => {
            JOBS_DONE.store(true, Ordering::Release);
            if !success {
                JOBS_FAILED.store(true, Ordering::Release);
            }
        }
        "files" => {
            FILES_DONE.store(true, Ordering::Release);
            if !success {
                FILES_FAILED.store(true, Ordering::Release);
            }
        }
        "signals" => {
            SIGNALS_DONE.store(true, Ordering::Release);
            if !success {
                SIGNALS_FAILED.store(true, Ordering::Release);
            }
        }
        "signals-async" => {
            SIGNALS_ASYNC_DONE.store(true, Ordering::Release);
            if !success {
                SIGNALS_ASYNC_FAILED.store(true, Ordering::Release);
            }
        }
        "signals-altstack" => {
            SIGNALS_ALTSTACK_DONE.store(true, Ordering::Release);
            if !success {
                SIGNALS_ALTSTACK_FAILED.store(true, Ordering::Release);
            }
        }
        "elfprobe" => {
            ELF_DONE.store(true, Ordering::Release);
            if !success {
                ELF_FAILED.store(true, Ordering::Release);
            }
        }
        "execprobe" => {
            // The probe's own domain holds its exec evidence, so a
            // sibling process exec'ing at the same time cannot replace
            // the numbers this report is checked against.
            let (_before, _after, released, balanced) =
                current_domain().exec_evidence();
            EXEC_RELEASED.store(released, Ordering::Release);
            EXEC_ACCOUNTED.store(balanced, Ordering::Release);
            EXEC_DONE.store(true, Ordering::Release);
            if !success {
                EXEC_FAILED.store(true, Ordering::Release);
            }
        }
        "rustprobe" => {
            RUST_DONE.store(true, Ordering::Release);
            if !success {
                RUST_FAILED.store(true, Ordering::Release);
            }
        }
        "posixprobe" => {
            POSIX_DONE.store(true, Ordering::Release);
            if !success {
                POSIX_FAILED.store(true, Ordering::Release);
            }
        }
        "shell" => {
            SHELL_DONE.store(true, Ordering::Release);
            if !success {
                SHELL_FAILED.store(true, Ordering::Release);
            }
        }
        _ => {}
    }
    // Return to ring 0 instead of back to user. CS=0x08 makes the ISR
    // epilogue skip the CR3 switch and `swapgs`, leaving CR3 on the
    // full root and GS on the kernel base.
    //
    // The frame was pushed for a CPL3 return, so it also carries the
    // user SS:RSP. Rewrite that pair for ring 0: whichever way the
    // CPU resolves the privilege change, the return lands on this
    // thread's kernel stack and never touches a user selector.
    frame.cs = 0x08;
    frame.rip = ring3_done_entry as *const () as usize as u64;
    frame.rflags = 0x2; // IF=0
    frame.rax = 0;
    // SAFETY: a CPL3 interrupt frame extends past `rflags` with the
    // saved RSP and SS; both slots are inside `isr_common`'s frame.
    unsafe {
        let raw = frame as *mut InterruptFrame as *mut u64;
        raw.add(20).write(crate::thread::current_stack_top() as u64);
        raw.add(21).write(0x10);
    }
}

/// C entry point used by `syscall_entry`. The asm stub built a frame that is
/// layout-identical to the ISR frame.
#[no_mangle]
pub extern "C" fn syscall_dispatch(frame: *mut InterruptFrame) {
    // A killed job stops even if it returns from a blocking syscall before the
    // next timer tick. The scheduler handles a thread that is still running;
    // this handles one that was just woken and is about to return to user mode.
    // Only the fast path is checked: the legacy `int 0x80` self-test runs before
    // the first thread exists, so it must not touch per-CPU thread state.
    let current = crate::thread::current();
    if !current.is_null() && unsafe { (*current).job.killed() } {
        crate::process::exit_current(crate::process::KILLED_STATUS);
        crate::job::note_killed_thread();
        crate::thread::exit();
    }

    // SAFETY: `syscall_entry` passes a complete frame on the kernel stack.
    unsafe {
        // The return RIP was written by the CPU from its own instruction
        // pointer, so it is always canonical. The check guards future paths
        // that restore a saved user context (signals, exec) into the frame.
        debug_assert!(
            is_canonical((*frame).rip),
            "syscall: non-canonical return RIP"
        );
        dispatch(&mut *frame);
        // Return-to-user boundary: deliver at most one pending asynchronous
        // signal. A frame rewritten for a ring-0 continuation (SYS_EXIT) is
        // skipped by the CS check inside.
        crate::signal::deliver_pending(&mut *frame);
    }
}

/// Whether `addr` sign-extends from bit 47 (the canonical-user test).
fn is_canonical(addr: u64) -> bool {
    ((addr as i64) << 16 >> 16) == addr as i64
}

/// Prove the vector reaches the dispatcher. This runs in ring 0, so it checks
/// the IDT/DPL plumbing but not the TSS stack switch.
pub fn self_test() {
    let result: u64;
    // SAFETY: the IDT is loaded and vector 0x80 is a DPL3 interrupt gate.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") SYS_PING => result,
            options(preserves_flags)
        );
    }
    assert_eq!(result, 0, "int 0x80 self-test: bad return value");
    assert!(
        PINGS.load(Ordering::Relaxed) >= 1,
        "int 0x80 self-test: handler did not run"
    );
    println!("    syscall: ok");
}

/// Build a ring-3 frame on the current thread's kernel stack and drop to CPL3
/// through this thread's KPTI root. Never returns.
///
/// `rip` and `rsp` are user virtual addresses; `arg` arrives in `rdi`, the
/// first syscall argument register. The kernel image, including this stack, is
/// mapped supervisor-only in the KPTI root, so the switch is safe until
/// `iretq`.
fn enter_user(rip: usize, rsp: usize, arg: usize) -> ! {
    enter_user_regs(rip, rsp, arg, 0)
}

/// Enter ring 3 with two argument registers. A syscall probe that needs more
/// than one handle gets the second in `rsi`; the kernel never packs handles
/// because a handle carries generation bits above 32.
fn enter_user_regs(rip: usize, rsp: usize, rdi_arg: usize, rsi_arg: usize) -> ! {
    let cpu = crate::cpu::current().id.load(Ordering::Relaxed) as usize;
    let top = crate::thread::current_stack_top();
    assert!(top != 0, "ring3: no kernel stack");
    crate::arch::x86_64::gdt::set_rsp0(cpu, top as u64);

    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let user_root = unsafe { (*domain).user_root() };
    assert!(
        user_root != crate::memory::pml4_phys(),
        "ring3: thread is not running in its own domain"
    );

    // iretq frame, low to high: rip, cs, rflags, rsp, ss.
    let frame = (top - 64) as *mut u64;
    // SAFETY: the kernel stack is writable and large enough for the frame.
    unsafe {
        frame.add(0).write(rip as u64);
        frame.add(1).write(0x23); // user code selector
        frame.add(2).write(0x202); // IF=1, reserved bit set
        frame.add(3).write(rsp as u64);
        frame.add(4).write(0x1B); // user data selector
    }

    // Interrupts stay off until `iretq` restores the user flags.
    crate::arch::x86_64::disable_interrupts();
    // SAFETY: the KPTI root maps the kernel image (this code and stack) and the
    // user pages; the frame is built. This never returns.
    unsafe {
        crate::arch::x86_64::write_cr3(user_root as u64);
        asm!(
            "swapgs",
            "mov rsp, {frame}",
            "mov rdi, {rdi_arg}",
            "mov rsi, {rsi_arg}",
            // A fresh image starts with its scratch registers clear, so a
            // caller that never writes `r8` passes a zero spawn/exec flag word.
            "xor edx, edx",
            "xor ecx, ecx",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "iretq",
            frame = in(reg) frame,
            rdi_arg = in(reg) rdi_arg,
            rsi_arg = in(reg) rsi_arg,
            options(noreturn)
        );
    }
}

/// Enter ring 3 with a complete saved register frame, as a forked child does.
///
/// The frame is the parent's own syscall frame with `rax` cleared, so the
/// child resumes at the instruction after its parent's `syscall`, on a
/// byte-identical copy of the parent's stack, carrying the return value that
/// says "I am the child". The layout mirrors `syscall_entry`'s: the fifteen
/// general registers are popped in the order the normal return path uses, the
/// skipped vector/error pair keeps that path's `add rsp, 16`, and the iretq
/// frame carries the selectors the parent ran under rather than the
/// fresh-image ones, because a fork resumes a program instead of starting one.
///
/// `saved` is the 22-qword interrupt frame: `r15..rax`, vector, error, `rip`,
/// `cs`, `rflags`, `rsp`, `ss`.
fn enter_user_frame(saved: [u64; 22]) -> ! {
    let cpu = crate::cpu::current().id.load(Ordering::Relaxed) as usize;
    let top = crate::thread::current_stack_top();
    assert!(top != 0, "fork: no kernel stack");
    crate::arch::x86_64::gdt::set_rsp0(cpu, top as u64);

    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let user_root = unsafe { (*domain).user_root() };
    assert!(
        user_root != crate::memory::pml4_phys(),
        "fork: thread is not running in its own domain"
    );

    // Interrupts stay off from here: the register block is written below the
    // live stack, and an interrupt would push its own frame into the same
    // space. The top of the stack holds this function's return address and the
    // copy of the saved frame it is reading, so nothing may be written there.
    crate::arch::x86_64::disable_interrupts();

    // Fifteen register slots, then the vector/error pair the return path
    // skips, then the five-word iretq frame: 176 bytes below the current
    // stack pointer, where nothing is live and nothing will be again.
    let mut rsp: usize;
    // SAFETY: reading the stack pointer touches no memory, and the absent
    // `nomem` keeps every write below ordered after this point.
    unsafe { asm!("mov {0}, rsp", out(reg) rsp) };
    let regs = ((rsp & !15) - 256) as *mut u64;
    let frame = unsafe { regs.add(17) };
    // SAFETY: 256 bytes below a stack pointer inside a 16 KiB kernel stack is
    // inside that stack and below every live frame; the registers are copied
    // from the frame `fork` saved for this child.
    unsafe {
        for (slot, &value) in saved[..15].iter().enumerate() {
            regs.add(slot).write(value);
        }
        regs.add(15).write(0); // vector, never read
        regs.add(16).write(0); // error code, never read
        frame.add(0).write(saved[17]); // rip
        frame.add(1).write(saved[18]); // the parent's code selector
        frame.add(2).write(saved[19]); // rflags
        frame.add(3).write(saved[20]); // user rsp
        frame.add(4).write(saved[21]); // the parent's data selector
    }

    // SAFETY: the KPTI root maps the kernel image (this code and stack) and
    // the child's user pages, which `fork` copied before this thread was
    // spawned. This never returns.
    unsafe {
        crate::arch::x86_64::write_cr3(user_root as u64);
        asm!(
            "swapgs",
            "mov rsp, {regs}",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rbp",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rbx",
            "pop rax",
            "add rsp, 16",
            "iretq",
            regs = in(reg) regs,
            options(noreturn)
        );
    }
}

/// Start a forked child in ring 3 with the frame `fork` saved for it.
///
/// What a forked child needs to resume: the parent's syscall frame and the
/// `FS` base its thread-local storage lives at.
///
/// The frame is a heap box because it is larger than a spawn argument and
/// must outlive the parent's stack; the base rides along for the same reason
/// the registers do — the child's copy of the address space is where the
/// parent's TLS block was, and the scheduler can only install a value the
/// record already holds.
pub struct ForkEntry {
    pub frame: [u64; 22],
    pub fs_base: u64,
}

/// `arg` is a heap box holding the parent's syscall frame and FS base. Only
/// this thread can reach it and it is unboxed before the first user
/// instruction runs, so a child that never returns from anything still leaks
/// nothing.
pub extern "C" fn fork_child_entry(arg: usize) -> ! {
    // SAFETY: `fork` passed this pointer as the entry argument of exactly one
    // spawn, and this is that thread.
    let entry = unsafe { alloc::boxed::Box::from_raw(arg as *mut ForkEntry) };
    let frame = entry.frame;
    let fs_base = entry.fs_base;
    drop(entry);
    // The record starts at zero and the scheduler installs whatever the
    // record holds, so the parent's base has to be stored before the first
    // user instruction. Writing it here — on the child's own thread, before
    // anything can preempt it into user mode — is the earliest point the
    // child's TLS is known.
    crate::thread::set_fs_base(fs_base);
    enter_user_frame(frame)
}

/// Enter ring 3 in this thread's domain and run a nine-byte program that calls
/// SYS_EXIT. Never returns.
pub extern "C" fn ring3_test(_arg: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let code = domain
        .map_region(CODE_VIRT, 1, 0, true)
        .expect("ring3: code frame")[0];
    domain
        .map_region(
            STACK_VIRT,
            1,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("ring3: stack frame");

    // mov eax, SYS_PING; syscall; mov eax, SYS_EXIT; syscall; jmp $
    let program: [u8; 16] = [
        0xB8,
        SYS_PING as u8,
        0x00,
        0x00,
        0x00, // mov eax, SYS_PING
        0x0F,
        0x05, // syscall — must return to user mode
        0xB8,
        SYS_EXIT as u8,
        0x00,
        0x00,
        0x00, // mov eax, SYS_EXIT
        0x0F,
        0x05, // syscall
        0xEB,
        0xFE, // jmp $
    ];
    // SAFETY: the code frame belongs to this domain and is reachable through
    // the direct map while this kernel thread still runs on the full root.
    unsafe {
        let dst = crate::memory::phys_to_virt(code) as *mut u8;
        core::ptr::copy_nonoverlapping(program.as_ptr(), dst, program.len());
    }

    enter_user(CODE_VIRT, STACK_VIRT + 4096 - 16, 0)
}

/// Enter ring 3 at an unmapped address in this thread's domain. The first
/// instruction fetch faults, and the fault handler must kill this thread
/// without disturbing the rest of the system. No user frames are mapped.
pub extern "C" fn ring3_fault(_arg: usize) -> ! {
    const UNMAPPED: usize = 0x50_0000;
    enter_user(UNMAPPED, UNMAPPED, 0)
}

/// Enter ring 3 with an executable code page and a no-execute stack, then jump
/// to the stack. The instruction fetch must fault and kill the thread.
pub extern "C" fn ring3_nx(_arg: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let code = domain
        .map_region(CODE_VIRT, 1, 0, true)
        .expect("nx: code frame")[0];
    domain
        .map_region(
            STACK_VIRT,
            1,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("nx: stack frame");

    // jmp rsp
    let program: [u8; 2] = [0xFF, 0xE4];
    // SAFETY: the code frame belongs to this domain and is reachable through
    // the direct map while this kernel thread still runs on the full root.
    unsafe {
        let dst = crate::memory::phys_to_virt(code) as *mut u8;
        core::ptr::copy_nonoverlapping(program.as_ptr(), dst, program.len());
    }

    enter_user(CODE_VIRT, STACK_VIRT + 4096 - 16, 0)
}

/// Map `image` at `CODE_VIRT`, give the thread a four-page NX stack, and enter
/// ring 3 with `arg` in `rdi`.
fn run_image(image: &[u8], arg: usize) -> ! {
    run_image2(image, arg, 0)
}

/// As `run_image`, with a second handle in `rsi`.
fn run_image2(image: &[u8], arg: usize, arg2: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    assert!(!image.is_empty(), "init: empty image");
    let pages = image.len().div_ceil(4096);
    let frames = domain
        .map_region(CODE_VIRT, pages, 0, true)
        .expect("init: image frames");
    for (i, &frame) in frames.iter().enumerate() {
        let start = i * 4096;
        let end = (start + 4096).min(image.len());
        if start >= end {
            break;
        }
        // SAFETY: the frame belongs to this domain and is reachable through the
        // direct map while this kernel thread still runs on the full root.
        unsafe {
            core::ptr::copy_nonoverlapping(
                image.as_ptr().add(start),
                crate::memory::phys_to_virt(frame) as *mut u8,
                end - start,
            );
        }
    }

    domain
        .map_region(
            STACK_VIRT,
            2,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("init: stack");

    enter_user_regs(CODE_VIRT, STACK_VIRT + 2 * 4096 - 16, arg, arg2)
}

/// Copy a flat image into fresh code frames and give the child a stack.
/// Map `len` bytes of `file` privately at or above `hint`.
///
/// The file is copied into fresh frames before the mapping is installed, so a
/// concurrent write to the file cannot change what the domain sees and a write
/// through the mapping can never reach the file. A missing hint searches from
/// [`MMAP_BASE`] for a free run; an explicit hint is accepted only when the run
/// is free, so a mapping cannot shadow code, a stack, or another object.
fn mmap_file(
    domain: &Arc<Domain>,
    file: &Arc<crate::fs::File>,
    hint: usize,
    len: usize,
    offset: u64,
    flags: u64,
) -> Result<usize, u64> {
    if len == 0
        || flags & !(MMAP_WRITE | MMAP_SHARED | MMAP_EXEC) != 0
        || offset & 0xFFF != 0
    {
        return Err(EINVAL);
    }
    if flags & MMAP_SHARED != 0 && flags & MMAP_WRITE == 0 {
        return Err(EINVAL);
    }
    if flags & MMAP_EXEC != 0 && flags & MMAP_WRITE != 0 {
        return Err(EINVAL);
    }
    let pages = len.checked_add(0xFFF).ok_or(EINVAL)? / 0x1000;
    if pages == 0 || pages > MAX_MMAP_PAGES {
        return Err(EINVAL);
    }
    let bytes = pages.checked_mul(0x1000).ok_or(EINVAL)?;
    // Reject an offset that would wrap before any frame is allocated.
    offset.checked_add(bytes as u64).ok_or(EINVAL)?;

    let base = if hint == 0 {
        find_mmap_base(domain, pages).ok_or(ENOMEM)?
    } else {
        if hint & 0xFFF != 0 || hint < 0x1000 {
            return Err(EINVAL);
        }
        hint
    };
    let end = base.checked_add(bytes).ok_or(EINVAL)?;
    if end > crate::user::USER_TOP {
        return Err(EINVAL);
    }
    if !crate::memory::range_free(domain.root(), base, pages) {
        return Err(EINVAL);
    }

    // The object owns the frames and charges them to this domain (and so to its
    // job). `map_object` records the same object in the mapping list, so the
    // existing `SYS_UNMAP` path releases both the PTEs and the frames.
    let object = Arc::new(MemoryObject::new(pages, domain).ok_or(ENOMEM)?);
    let mut buffer = [0u8; 512];
    // `copied` is the file prefix that exists inside the mapping. A shared
    // writeback writes exactly that prefix back, so mapping past EOF never
    // extends the file with the zero fill the copy added.
    let mut copied = 0usize;
    for index in 0..pages {
        let Some(frame) = object.frame(index) else {
            return Err(ENOMEM);
        };
        let dst = crate::memory::phys_to_virt(frame) as *mut u8;
        // SAFETY: `frame` belongs to `object`, which this call owns, and the
        // direct map makes the whole page writable in ring 0. Zero first so a
        // short file still yields a fully defined page.
        unsafe {
            core::ptr::write_bytes(dst, 0, 0x1000);
        }
        let mut in_page = 0usize;
        while in_page < 0x1000 {
            let chunk = (0x1000 - in_page).min(buffer.len());
            let at = offset + (index * 0x1000 + in_page) as u64;
            let count = file.read_at(at, &mut buffer[..chunk])?;
            if count == 0 {
                break;
            }
            // SAFETY: `in_page + count <= 0x1000`, `buffer` holds `count`
            // initialized bytes, and `dst` is the page above.
            unsafe {
                core::ptr::copy_nonoverlapping(buffer.as_ptr(), dst.add(in_page), count);
            }
            in_page += count;
            if count < chunk {
                break;
            }
        }
        copied = copied.max(index * 0x1000 + in_page);
    }

    let writeback = if flags & MMAP_SHARED != 0 {
        Some(crate::domain::FileWriteback::new(
            file.clone(),
            offset,
            copied,
        ))
    } else {
        None
    };
    if !domain.map_object_backed(
        &object,
        base,
        flags & MMAP_WRITE != 0,
        flags & MMAP_EXEC != 0,
        None,
        writeback,
    ) {
        return Err(EINVAL);
    }
    Ok(base)
}

/// Find a free `pages`-long run for a hint-less `SYS_MMAP`.
fn find_mmap_base(domain: &Domain, pages: usize) -> Option<usize> {
    let bytes = pages.checked_mul(0x1000)?;
    let stride = bytes.max(0x1000);
    let mut base = MMAP_BASE;
    for _ in 0..MMAP_CANDIDATES {
        let end = base.checked_add(bytes)?;
        if end > crate::user::USER_TOP {
            return None;
        }
        if crate::memory::range_free(domain.root(), base, pages) {
            return Some(base);
        }
        base = base.checked_add(stride)?;
    }
    None
}

/// Validate and copy one `spawn_in_extra` block.
///
/// The block is 48 bytes:
///
/// ```text
/// +0  u32 magic ("SIN1")     +4  u16 version        +6  u16 handle_count
/// +8  u32 argv_count        +12 u32 envp_count
/// +16 u64 handles_ptr       +24 u64 argv_ptr       +32 u64 envp_ptr
/// +40 u64 reserved
/// ```
///
/// `argv_ptr`, when nonzero, points at the same `count:u64` plus
/// `(pointer,length)` pair block that `SYS_SPAWN_FDS` accepts. Version 1 has no
/// environment ABI, so `envp_count` and `envp_ptr` must both be zero.
fn read_spawn_in_block(ptr: usize) -> Result<(Args, alloc::vec::Vec<u64>), u64> {
    let mut block = [0u8; SPAWN_IN_BLOCK_BYTES];
    if ptr == 0 {
        return Err(EINVAL);
    }
    crate::user::copy_from_user(ptr, SPAWN_IN_BLOCK_BYTES, &mut block)?;

    let word32 = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
    let word16 = |at: usize| u16::from_le_bytes(block[at..at + 2].try_into().unwrap());
    let word64 = |at: usize| u64::from_le_bytes(block[at..at + 8].try_into().unwrap());

    if word32(0) != SPAWN_IN_MAGIC || word16(4) != SPAWN_IN_VERSION {
        return Err(EINVAL);
    }
    let handle_count = word16(6) as usize;
    let argv_count = word32(8) as usize;
    let envp_count = word32(12) as usize;
    let handles_ptr = word64(16) as usize;
    let argv_ptr = word64(24) as usize;
    let envp_ptr = word64(32) as usize;
    if word64(40) != 0
        || handle_count > MAX_INHERIT
        || argv_count > crate::elf::MAX_ARGS
        || envp_count != 0
        || envp_ptr != 0
        || (handle_count != 0 && handles_ptr == 0)
    {
        return Err(EINVAL);
    }

    let mut handles = alloc::vec::Vec::new();
    handles
        .try_reserve_exact(handle_count)
        .map_err(|_| ENOMEM)?;
    if handle_count != 0 {
        let mut raw = [0u8; MAX_INHERIT * 8];
        crate::user::copy_from_user(handles_ptr, handle_count * 8, &mut raw[..handle_count * 8])?;
        for index in 0..handle_count {
            let mut word = [0u8; 8];
            word.copy_from_slice(&raw[index * 8..index * 8 + 8]);
            handles.push(u64::from_le_bytes(word));
        }
    }

    let args = read_args(argv_ptr)?;
    if args.len() != argv_count {
        return Err(EINVAL);
    }
    Ok((args, handles))
}

fn prepare_child(domain: &Domain, image: &[u8]) -> bool {
    prepare_child_with_stack(domain, image, STACK_VIRT, 2)
}

/// As [`prepare_child`], but place the stack at `stack`/`pages`.
///
/// The extended flat-image path uses the ELF stack layout so the same
/// `xeroboot` bootstrap writer can be reused.
fn prepare_child_with_stack(
    domain: &Domain,
    image: &[u8],
    stack: usize,
    stack_pages: usize,
) -> bool {
    let pages = image.len().div_ceil(4096);
    let Some(frames) = domain.map_region(CODE_VIRT, pages, 0, true) else {
        return false;
    };
    for (i, &frame) in frames.iter().enumerate() {
        let start = i * 4096;
        let end = (start + 4096).min(image.len());
        if start >= end {
            break;
        }
        // SAFETY: the frame belongs to the child and is reachable through the
        // direct map while this kernel thread runs on the full root.
        unsafe {
            core::ptr::copy_nonoverlapping(
                image.as_ptr().add(start),
                crate::memory::phys_to_virt(frame) as *mut u8,
                end - start,
            );
        }
    }
    domain
        .map_region(
            stack,
            stack_pages,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .is_some()
}

/// Create a child domain, install its process handle in the caller, then start
/// the child at `CODE_VIRT` in ring 3.
fn spawn_image(image: &[u8], job: Arc<crate::job::Job>) -> Result<u64, u64> {
    if image.is_empty() || image.len() > MAX_IMAGE_BYTES {
        return Err(EINVAL);
    }
    if job.killed() {
        return Err(crate::job::EKILLED);
    }

    let parent = current_domain();
    let id = crate::domain::next_id();
    let child = Arc::new(
        Domain::with_job(
            id,
            "service",
            CHILD_SOFT_FRAMES,
            CHILD_HARD_FRAMES,
            job,
        )
        .ok_or(ENOMEM)?,
    );
    let process = crate::process::Process::new(&child);

    // Reserve the handle before the child can run. A full table must fail the
    // spawn, not leave a live process that no one can wait for.
    let object = Object::try_arc(|| Object::Process(process.clone())).ok_or(ENOMEM)?;
    let handle = parent
        .install_cap(object, Rights::PROCESS)
        .ok_or(ENOMEM)?;

    if !prepare_child(&child, image) {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    if crate::thread::try_spawn_in_process(child, "service", child_entry, 0, process).is_none() {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }
    Ok(handle)
}

/// Create a child from a flat image, clone `caps` into its table, and start it
/// with the `xeroboot` header that `SYS_SPAWN_FDS` gives an ELF child.
///
/// The extended `SYS_SPAWN_IN` path uses this so a flat image can inherit
/// handles and receive arguments without changing the legacy call's entry
/// layout (which still starts at `rsp` with no bootstrap header).
fn spawn_image_fds(
    image: &[u8],
    job: Arc<crate::job::Job>,
    caps: &[crate::cap::Cap],
    args: &Args,
) -> Result<u64, u64> {
    if image.is_empty() || image.len() > MAX_IMAGE_BYTES {
        return Err(EINVAL);
    }
    if job.killed() {
        return Err(crate::job::EKILLED);
    }

    let parent = current_domain();
    let id = crate::domain::next_id();
    let child = Arc::new(
        Domain::with_job(
            id,
            "service",
            CHILD_SOFT_FRAMES,
            CHILD_HARD_FRAMES,
            job,
        )
        .ok_or(ENOMEM)?,
    );
    let process = crate::process::Process::new(&child);

    let object = Object::try_arc(|| Object::Process(process.clone())).ok_or(ENOMEM)?;
    let handle = parent
        .install_cap(object, Rights::PROCESS)
        .ok_or(ENOMEM)?;

    if !prepare_child_with_stack(&child, image, crate::elf::STACK_BASE, crate::elf::STACK_PAGES) {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    let mut child_handles = alloc::vec::Vec::new();
    if child_handles.try_reserve_exact(caps.len()).is_err() {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }
    for cap in caps {
        match child.install(cap.clone()) {
            Some(number) => child_handles.push(number),
            None => {
                parent.close_cap(handle);
                return Err(EACCES);
            }
        }
    }
    if crate::elf::write_bootstrap(&child, &child_handles, args).is_none() {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    if crate::thread::try_spawn_in_process(
        child,
        "service",
        child_entry_bootstrap,
        0,
        process,
    )
    .is_none()
    {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }
    Ok(handle)
}

/// Kernel-owned arguments copied from a caller's argument block.
type Args = alloc::vec::Vec<alloc::vec::Vec<u8>>;

/// Decode the personality bit of a spawn or exec flag word.
///
/// Only bit 63 is defined; the remaining bits are left alone because callers
/// that predate the flag word put ordinary values in `r8` (the spawn-with-fds
/// probe uses `2` and `1`), and an old program must keep meaning what it
/// meant. A fresh image starts with `r8` zero, so the bit is set only by a
/// caller that asks for the Linux ABI.
fn personality_from(flags: u64) -> crate::linux::Personality {
    if flags & PERSONALITY_LINUX != 0 {
        crate::linux::Personality::Linux
    } else {
        crate::linux::Personality::Native
    }
}

/// Create a child domain from a static ELF image, install its process handle,
/// then start it at the image's entry point in ring 3.
fn spawn_elf(
    image: &[u8],
    job: Arc<crate::job::Job>,
    args: &Args,
    personality: crate::linux::Personality,
) -> Result<u64, u64> {
    spawn_elf_with(image, job, None, args, false, personality, None)
}

/// Create a Linux-personality child with `root` installed as its filesystem
/// root. The root is a directory capability, not an ambient path: every
/// absolute path the child resolves stays inside that subtree.
fn spawn_elf_linux(
    image: &[u8],
    job: Arc<crate::job::Job>,
    args: &Args,
    root: Option<crate::cap::Cap>,
) -> Result<u64, u64> {
    spawn_elf_with(
        image,
        job,
        None,
        args,
        false,
        crate::linux::Personality::Linux,
        root,
    )
}

/// Create a child from a static ELF and clone `caps` into its handle table.
///
/// Every capability is resolved by the caller before this runs, so a rejection
/// cannot leave a half-filled child. The child handle numbers are written to
/// its bootstrap stack in list order.
fn spawn_elf_fds(
    image: &[u8],
    job: Arc<crate::job::Job>,
    caps: &[crate::cap::Cap],
    args: &Args,
) -> Result<u64, u64> {
    spawn_elf_with(
        image,
        job,
        Some(caps),
        args,
        false,
        crate::linux::Personality::Native,
        None,
    )
}

/// Like [`spawn_elf_fds`], but admitted from the kernel's reserved band.
///
/// Boot services call this so a ring-3 thread bomb cannot stop them from
/// starting. Ring-3 spawn paths never call it.
fn spawn_elf_fds_reserved(
    image: &[u8],
    job: Arc<crate::job::Job>,
    caps: &[crate::cap::Cap],
    args: &Args,
) -> Result<u64, u64> {
    spawn_elf_with(
        image,
        job,
        Some(caps),
        args,
        true,
        crate::linux::Personality::Native,
        None,
    )
}

fn spawn_elf_with(
    image: &[u8],
    job: Arc<crate::job::Job>,
    caps: Option<&[crate::cap::Cap]>,
    args: &Args,
    reserved: bool,
    personality: crate::linux::Personality,
    linux_root: Option<crate::cap::Cap>,
) -> Result<u64, u64> {
    if job.killed() {
        return Err(crate::job::EKILLED);
    }

    let parsed = crate::elf::parse(image)?;
    if job.killed() {
        return Err(crate::job::EKILLED);
    }

    let parent = current_domain();
    let id = crate::domain::next_id();
    let child = Arc::new(
        Domain::with_job(
            id,
            "service",
            CHILD_SOFT_FRAMES,
            CHILD_HARD_FRAMES,
            job,
        )
        .ok_or(ENOMEM)?,
    );
    let process = crate::process::Process::new(&child);

    // Reserve the handle before the child can run, exactly as the flat loader
    // does: a full table must fail the spawn, not leave an unwaitable child.
    let object = Object::try_arc(|| Object::Process(process.clone())).ok_or(ENOMEM)?;
    let handle = parent
        .install_cap(object, Rights::PROCESS)
        .ok_or(ENOMEM)?;

    child.set_personality(personality);
    if personality == crate::linux::Personality::Linux && !child.install_linux_fds(linux_root) {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    // A Linux image starts from the ABI's stack layout: `argc`/`argv`/`envp` and
    // the auxiliary vector at `rsp`. It needs the program headers where the
    // loader put them, because a static libc reads `PT_TLS` from them before
    // `main` runs.
    let linux_start = if personality == crate::linux::Personality::Linux {
        let Some(phdr) = parsed.phdr_vaddr() else {
            parent.close_cap(handle);
            return Err(EACCES);
        };
        Some(crate::linux::start::Info {
            phdr,
            phnum: parsed.phnum(),
            phent: parsed.phent(),
            entry: parsed.entry,
        })
    } else {
        None
    };
    if !child_handles_mapped(&child, image, &parsed, personality) {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    // Every native ELF child gets the same bootstrap header, even when it has
    // no inherited handles and no arguments, so the entry layout never depends
    // on which spawn path created it. A Linux child gets the ABI's stack
    // instead, and its descriptor table is the kernel fd table, so inherited
    // capability handles are not part of its ABI.
    let mut child_handles = alloc::vec::Vec::new();
    if let Some(caps) = caps {
        if personality == crate::linux::Personality::Linux {
            parent.close_cap(handle);
            return Err(EINVAL);
        }
        if child_handles.try_reserve_exact(caps.len()).is_err() {
            parent.close_cap(handle);
            return Err(ENOMEM);
        }
        for cap in caps {
            // Cloning the capability keeps its rights and its revocation
            // cell: revoking the parent grant also stops the child copy.
            match child.install(cap.clone()) {
                Some(number) => child_handles.push(number),
                None => {
                    parent.close_cap(handle);
                    return Err(EACCES);
                }
            }
        }
    }
    if let Some(info) = &linux_start {
        child.reset_linux_address_space(parsed.image_end());
        let env: &[&[u8]] = &[];
        let borrowed: alloc::vec::Vec<&[u8]> = args.iter().map(|arg| arg.as_slice()).collect();
        match crate::linux::start::write(&child, &borrowed, env, info) {
            Some(rsp) => child.set_initial_rsp(rsp),
            None => {
                parent.close_cap(handle);
                return Err(ENOMEM);
            }
        }
    } else if crate::elf::write_bootstrap(&child, &child_handles, args).is_none() {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }

    let spawned = if reserved {
        crate::thread::try_spawn_reserved_in_process(
            child,
            "service",
            elf_child_entry,
            parsed.entry,
            process,
        )
    } else {
        crate::thread::try_spawn_in_process(
            child,
            "service",
            elf_child_entry,
            parsed.entry,
            process,
        )
    };
    if spawned.is_none() {
        parent.close_cap(handle);
        return Err(ENOMEM);
    }
    Ok(handle)
}

/// Map an image into a child with the stack layout its personality expects.
fn child_handles_mapped(
    child: &Domain,
    image: &[u8],
    parsed: &crate::elf::Image,
    personality: crate::linux::Personality,
) -> bool {
    match personality {
        crate::linux::Personality::Native => crate::elf::map(child, image, parsed),
        crate::linux::Personality::Linux => crate::elf::map_linux(child, image, parsed),
    }
}

/// Entry point for an ELF process. The loader mapped the segments and the
/// initial stack before this thread was enqueued; `entry` is `e_entry`, and the
/// stack pointer is the one the loader recorded on the domain.
extern "C" fn elf_child_entry(entry: usize) -> ! {
    let rsp = current_domain().initial_rsp();
    enter_user(entry, rsp, 0)
}

/// Entry point for a spawned process. The image was copied to `CODE_VIRT` and
/// the stack mapped before this thread was enqueued.
extern "C" fn child_entry(_arg: usize) -> ! {
    enter_user(CODE_VIRT, STACK_VIRT + 2 * 4096 - 16, 0)
}

/// Entry point for an extended flat-image spawn. The stack uses the ELF layout
/// and already carries the `xeroboot` header, inherited handles, and arguments.
extern "C" fn child_entry_bootstrap(_arg: usize) -> ! {
    enter_user(CODE_VIRT, crate::elf::STACK_BOOTSTRAP_BASE, 0)
}

/// Load the embedded init image and run it in ring 3.
pub extern "C" fn user_init(_arg: usize) -> ! {
    run_image(INIT_IMAGE, 0)
}

/// Run the IPC server with its receive handle in `rdi`.
pub extern "C" fn ipc_server(handle: usize) -> ! {
    run_image(IPC_SERVER_IMAGE, handle)
}

/// Run the IPC client with its send handle in `rdi`.
pub extern "C" fn ipc_client(handle: usize) -> ! {
    run_image(IPC_CLIENT_IMAGE, handle)
}

/// Run the ring-3 comparison of the legacy gate and the fast path.
pub extern "C" fn sysbench(_arg: usize) -> ! {
    run_image(SYSBENCH_IMAGE, 0)
}

/// Run the capability attenuation and revocation probe.
pub extern "C" fn caps(_arg: usize) -> ! {
    run_image(CAPS_IMAGE, 0)
}

/// Run the MMIO capability probe with its device handle in `rdi`.
pub extern "C" fn mmio(handle: usize) -> ! {
    run_image(MMIO_IMAGE, handle)
}

/// Run the DMA capability probe with the device handle in `rdi` and the shared
/// memory handle in `rsi`.
pub extern "C" fn dma(_arg: usize) -> ! {
    let device = DMA_DEVICE_HANDLE.load(Ordering::Acquire) as usize;
    let memory = DMA_MEMORY_HANDLE.load(Ordering::Acquire) as usize;
    run_image2(DMA_IMAGE, device, memory)
}

/// Run the real bus-mastering probe with the device handle in `rdi` and the
/// memory object in `rsi`.
pub extern "C" fn edu(_arg: usize) -> ! {
    let device = EDU_DEVICE_HANDLE.load(Ordering::Acquire) as usize;
    let memory = EDU_MEMORY_HANDLE.load(Ordering::Acquire) as usize;
    run_image2(EDU_IMAGE, device, memory)
}

/// Run the virtio console driver with the device handle in `rdi` and the shared
/// object in `rsi`.
pub extern "C" fn console(_arg: usize) -> ! {
    let device = CONSOLE_DEVICE_HANDLE.load(Ordering::Acquire) as usize;
    let memory = CONSOLE_MEMORY_HANDLE.load(Ordering::Acquire) as usize;
    run_image2(CONSOLE_IMAGE, device, memory)
}

/// Replace the block driver thread with the Rust virtio driver and service.
///
/// The bootstrap handles are device, virtqueue object, then one endpoint per
/// durable-capable mount slot. The driver proves the device before it starts
/// serving, so this image must be entered through the ELF loader rather than
/// the flat `run_image` path.
pub extern "C" fn block(_arg: usize) -> ! {
    let device = BLOCK_DEVICE_HANDLE.load(Ordering::Acquire);
    let memory = BLOCK_MEMORY_HANDLE.load(Ordering::Acquire);
    let endpoints = *BLOCK_DRIVER_ENDPOINTS.lock();
    let domain = current_domain();
    let handles = [
        device,
        memory,
        endpoints[0],
        endpoints[1],
        endpoints[2],
        endpoints[3],
    ];
    match crate::elf::exec(domain, BLKDRIVER_IMAGE, &handles, &[] as &[&[u8]]) {
        Ok((entry, _)) => enter_user(entry, crate::elf::STACK_BOOTSTRAP_BASE, 0),
        Err(code) => {
            println!("virtio-block: exec refused {}", code);
            BLOCK_FAILED.store(true, Ordering::Release);
            loop {
                crate::thread::yield_now();
            }
        }
    }
}

/// Run the job budget and fork-bomb kill probe.
pub extern "C" fn jobs(_arg: usize) -> ! {
    run_image(JOBS_IMAGE, 0)
}

/// Run the files probe with a read-only and a writable subtree handle.
///
/// The two handles are separate capabilities into the same tmpfs, but neither
/// names the root, so the probe cannot reach a sibling subtree. That is the
/// containment property the probe proves from ring 3.
pub extern "C" fn files(_arg: usize) -> ! {
    let (base, tmp) = crate::fs::seed();
    let domain = current_domain();
    let base = crate::fs::Dir::new(base).expect("files: base directory");
    let tmp = crate::fs::Dir::new(tmp).expect("files: tmp directory");
    let base = Object::try_arc(|| Object::Dir(Arc::new(base))).expect("files: base object");
    let tmp = Object::try_arc(|| Object::Dir(Arc::new(tmp))).expect("files: tmp object");
    let base_handle = domain
        .install_cap(base, Rights::LOOKUP | Rights::GRANT | Rights::CONTROL)
        .expect("files: base handle");
    let tmp_handle = domain
        .install_cap(tmp, Rights::DIR)
        .expect("files: tmp handle");
    run_image2(FILES_IMAGE, base_handle as usize, tmp_handle as usize)
}

/// Run the ELF64 loader probe.
pub extern "C" fn elfprobe(_arg: usize) -> ! {
    run_image(ELF_PROBE_IMAGE, 0)
}

/// Run the synchronous fault-signal probe.
pub extern "C" fn signals(_arg: usize) -> ! {
    run_image(SIGNALS_IMAGE, 0)
}

/// Run the asynchronous catchable-signal probe.
pub extern "C" fn signals_async(_arg: usize) -> ! {
    run_image(SIGNALS_ASYNC_IMAGE, 0)
}

/// Run the alternate-stack probe.
pub extern "C" fn signals_altstack(_arg: usize) -> ! {
    run_image(SIGNALS_ALTSTACK_IMAGE, 0)
}

/// Run the F1 mount/attach refusal probe with a real tmpfs Dir as its second
/// argument. No FsManager is installed in this domain.
pub extern "C" fn mountprobe(_arg: usize) -> ! {
    let (_, tmp) = crate::fs::seed();
    let domain = current_domain();
    let tmp = crate::fs::Dir::new(tmp).expect("mountprobe: tmp directory");
    let object = Object::try_arc(|| Object::Dir(Arc::new(tmp)))
        .expect("mountprobe: directory object budget");
    let handle = domain.install_cap(object, Rights::DIR)
        .expect("mountprobe: directory handle");
    run_image2(MOUNTPROBE_IMAGE, 0, handle as usize)
}

/// Run the Phase C filesystem-syscall probe with a writable tmpfs `Dir`.
pub extern "C" fn fsphasec(_arg: usize) -> ! {
    let (_, tmp) = crate::fs::seed();
    let domain = current_domain();
    let tmp = crate::fs::Dir::new(tmp).expect("fsphasec: tmp directory");
    let object = Object::try_arc(|| Object::Dir(Arc::new(tmp)))
        .expect("fsphasec: directory object budget");
    let handle = domain
        .install_cap(object, Rights::DIR)
        .expect("fsphasec: directory handle");
    run_image2(FSPHASEC_IMAGE, 0, handle as usize)
}

static FSSERVER_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fsserver.elf"));
static FSSUPERVISOR_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fssupervisor.elf"));
static FSCLIENT_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fsclient.elf"));
static FSTHREADBOMB_IMAGE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fsthreadbomb.elf"));
static FSREADER_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fsreader.elf"));

/// Render a decimal `usize` into the tail of `buffer` for an argv string. The
/// concurrent-read supervisor maps the fsreader image and needs its byte
/// length; passing it as an argument keeps the supervisor free of an ELF
/// parser and keeps the kernel bootstrap ABI unchanged.
fn decimal_bytes(mut value: usize, buffer: &mut [u8; 20]) -> &[u8] {
    let mut index = buffer.len();
    if value == 0 {
        index -= 1;
        buffer[index] = b'0';
    }
    while value != 0 {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    &buffer[index..]
}

/// Prepare the filesystem-server processes and exec the T6 supervisor.
///
/// This thread runs in the `init` domain, so the one boot-installed `FsManager`
/// capability is visible. It waits for the ring-3 init image to finish, spawns
/// three server processes with a bootstrap endpoint each, then replaces the
/// domain image with the Rust supervisor. The supervisor receives the manager,
/// and one bootstrap/process pair per mount, in that order.
///
/// Mounts are created by the supervisor, not here: the authority handshakes and
/// the positive path are ring-3 work that must be provable through syscalls.
pub extern "C" fn fs_supervisor(_arg: usize) -> ! {
    let start = crate::time::ticks();
    while !INIT_DONE.load(Ordering::Acquire) && !INIT_FAILED.load(Ordering::Acquire) {
        if crate::time::ticks().wrapping_sub(start) > 500 {
            println!("fs-supervisor: init did not finish");
            fs_supervisor_halt()
        }
        crate::thread::yield_now();
    }
    if INIT_FAILED.load(Ordering::Acquire) {
        // A failed init already reports its own marker; do not replace it with
        // an unrelated filesystem failure or unmount a running image.
        println!("fs-supervisor: skipped (init failed)");
        loop {
            crate::thread::yield_now();
        }
    }

    let domain = current_domain();
    let mut live = [0u64; crate::domain::MAX_HANDLES];
    let count = domain.live_handles(&mut live);
    let Some(manager) = live[..count]
        .iter()
        .copied()
        .find(|&handle| {
            domain
                .cap(handle, Rights::NONE)
                .map(|cap| cap.object.fs_manager().is_some())
                .unwrap_or(false)
        })
    else {
        println!("fs-supervisor: no FsManager handle");
        fs_supervisor_halt()
    };

    let job = crate::thread::current_job();

    // Every other probe that starts ring-3 children must be done before this
    // one fills the user thread ceiling. Otherwise the fill would refuse an
    // unrelated probe's spawn and turn a kernel-capacity test into a false
    // failure for that probe.
    let waiting = crate::time::ticks();
    while !spawn_probes_settled() {
        if crate::time::ticks().wrapping_sub(waiting) > 5_000 {
            println!("fs-supervisor: probes did not settle");
            fs_supervisor_halt()
        }
        crate::thread::yield_now();
    }

    // A neighbour job that has not spawned yet. The bomb must leave it the
    // floor of two slots instead of spending the whole user pool; the
    // non-reserved spawn below proves that from the same path ring 3 uses.
    let Some(neighbor_job) = job.child(
        b"fs-neighbor",
        crate::job::Limits {
            frames: 256,
            threads: 2,
            children: 0,
        },
    ) else {
        println!("fs-supervisor: neighbour job refused");
        fs_supervisor_halt()
    };

    // F1 regression probe. A ring-3 job holds every user-admissible thread
    // slot with children that never exit; the kernel must still start a
    // service from its reserved band. Without the reserve this is exactly the
    // panic that the offensive review reproduced.
    let Some(bomb_job) = job.child(
        b"fs-thread-bomb",
        crate::job::Limits {
            frames: usize::MAX,
            threads: 64,
            children: 1,
        },
    ) else {
        println!("fs-supervisor: bomb job refused");
        fs_supervisor_halt()
    };
    let Some(report) = Object::try_arc(|| Object::Endpoint(Endpoint::new(4))) else {
        println!("fs-supervisor: bomb endpoint refused");
        fs_supervisor_halt()
    };
    let report_cap = crate::cap::Cap::new(report.clone(), Rights::SEND | Rights::RECV);
    let bomb = match spawn_elf_fds_reserved(
        FSTHREADBOMB_IMAGE,
        bomb_job.clone(),
        &[report_cap],
        &Args::new(),
    ) {
        Ok(handle) => handle,
        Err(_) => {
            println!("fs-supervisor: bomb spawn refused");
            fs_supervisor_halt()
        }
    };
    let deadline = crate::thread::deadline_after_ms(5_000);
    let filled = match report.endpoint() {
        Some(endpoint) => crate::ipc::recv(endpoint, deadline),
        None => Err(EIO),
    };
    match filled {
        Ok(message) => println!(
            "thread-reserve: bomb spawned={} last={}",
            message.words[0],
            message.words[1] as i64
        ),
        Err(_) => {
            println!("fs-supervisor: bomb report lost");
            fs_supervisor_halt()
        }
    }
    // The bomb's own admission loop saw ENOMEM while holding the ceiling. A
    // boot probe can retire between that refusal and this read, so allow the
    // single-slot drift instead of depending on exact timing.
    let live_now = crate::thread::live_count();
    if live_now + crate::job::JOB_THREAD_FLOOR as u64 + 1 < crate::thread::USER_THREAD_LIMIT {
        println!(
            "fs-supervisor: user ceiling not reached ({}, want {})",
            live_now,
            crate::thread::USER_THREAD_LIMIT
        );
        fs_supervisor_halt()
    }

    // The bomb's children spin. Let them run for two CPU-share windows, then
    // require the scheduler to have deferred their job for this one. A plain
    // round-robin scheduler would report zero throttles even while a single
    // job owned almost every thread.
    let window = crate::time::ticks();
    while crate::time::ticks().wrapping_sub(window)
        < 2 * crate::job::JOB_CPU_WINDOW_TICKS
    {
        crate::thread::yield_now();
    }
    let throttles = crate::job::cpu_throttles();
    if throttles == 0 {
        println!("cpu-share: FAIL (no job deferred)");
        fs_supervisor_halt()
    }
    println!("cpu-share: ok ({} throttles)", throttles);

    // The bomb was refused at the ceiling while this neighbour had no thread.
    // A normal ring-3 spawn must still be admitted for it, proving the floor is
    // enforced where the refusal happened, not by refusing the neighbour.
    match spawn_elf_fds(FSTHREADBOMB_IMAGE, neighbor_job.clone(), &[], &Args::new()) {
        Ok(neighbor) => {
            println!(
                "thread-floor: ok (neighbour spawned at {} live)",
                crate::thread::live_count()
            );
            neighbor_job.kill();
            domain.close_cap(neighbor);
        }
        Err(_) => {
            println!("thread-floor: FAIL (neighbour refused)");
            fs_supervisor_halt()
        }
    }
    drop(neighbor_job);

    // One more service spawn while the user ceiling is held. This is the same
    // server image in a job the supervisor owns, so it can be stopped as soon
    // as it has started; only the admission is under test.
    let Some(probe_job) = job.child(
        b"fs-reserve-probe",
        crate::job::Limits {
            frames: 256,
            threads: 2,
            children: 0,
        },
    ) else {
        println!("fs-supervisor: probe job refused");
        fs_supervisor_halt()
    };
    let Some(probe) = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))) else {
        println!("fs-supervisor: probe endpoint refused");
        fs_supervisor_halt()
    };
    let probe_cap = crate::cap::Cap::new(probe, Rights::SEND | Rights::RECV | Rights::GRANT);
    match spawn_elf_fds_reserved(
        FSSERVER_IMAGE,
        probe_job.clone(),
        &[probe_cap],
        &Args::new(),
    ) {
        Ok(handle) => {
            println!("thread-reserve: ok (service started at user ceiling)");
            probe_job.kill();
            domain.close_cap(handle);
        }
        Err(_) => {
            println!("thread-reserve: FAIL (service refused)");
            fs_supervisor_halt()
        }
    }

    // Stop the bomb. Killing the job also stops every `jmp $` child, so the
    // mount tests run without a saturated run queue. Their slots are reclaimed
    // as the scheduler reaps them.
    bomb_job.kill();
    domain.close_cap(bomb);

    let mut handles = alloc::vec::Vec::new();
    handles.push(manager);
    for index in 0..3 {
        let Some(endpoint) = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))) else {
            println!("fs-supervisor: server endpoint refused");
            fs_supervisor_halt()
        };
        let bootstrap = crate::cap::Cap::new(endpoint, Rights::SEND | Rights::RECV | Rights::GRANT);
        let Some(handle) = domain.install(bootstrap.clone()) else {
            println!("fs-supervisor: server bootstrap handle refused");
            fs_supervisor_halt()
        };
        // Mount A and its restart slot each receive one private disk-service
        // endpoint. The third server is the volatile isolation mount and gets
        // no storage authority. The block driver owns the device; a server can
        // only read and write sectors through that bounded channel.
        let mut caps = alloc::vec::Vec::new();
        caps.push(bootstrap);
        if let Some((request, reply)) = block_channel(index) {
            caps.push(Cap::new(
                request,
                Rights::SEND | Rights::RECV | Rights::GRANT,
            ));
            caps.push(Cap::new(
                reply,
                Rights::SEND | Rights::RECV | Rights::GRANT,
            ));
        }
        match spawn_elf_fds_reserved(FSSERVER_IMAGE, job.clone(), &caps, &Args::new()) {
            Ok(server) => {
                handles.push(handle);
                handles.push(server);
            }
            Err(_) => {
                // The reserved band makes this unreachable from ring-3
                // pressure; report it instead of panicking the boot CPU.
                println!("fs-supervisor: server spawn refused");
                fs_supervisor_halt()
            }
        }
    }

    // In-flight kill probe: one client in its own job. The supervisor hands it
    // a narrowed directory capability over this endpoint, waits for the client
    // to enter a slow read, then kills the job.
    let limits = crate::job::Limits {
        frames: 256,
        threads: 2,
        children: 0,
    };
    let Some(client_job) = job.child(b"fs-client", limits) else {
        println!("fs-supervisor: client job refused");
        fs_supervisor_halt()
    };
    let Some(notify) = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))) else {
        println!("fs-supervisor: client endpoint refused");
        fs_supervisor_halt()
    };
    let notify_cap = crate::cap::Cap::new(notify, Rights::SEND | Rights::RECV);
    let Some(client_endpoint) = domain.install(notify_cap.clone()) else {
        println!("fs-supervisor: client endpoint handle refused");
        fs_supervisor_halt()
    };
    let client_process = match spawn_elf_fds_reserved(
        FSCLIENT_IMAGE,
        client_job.clone(),
        &[notify_cap],
        &Args::new(),
    ) {
        Ok(handle) => handle,
        Err(_) => {
            println!("fs-supervisor: client spawn refused");
            fs_supervisor_halt()
        }
    };
    let Some(job_object) = Object::try_arc(|| Object::Job(client_job)) else {
        println!("fs-supervisor: client job object refused");
        fs_supervisor_halt()
    };
    let Some(client_job_handle) = domain.install_cap(job_object, Rights::JOB) else {
        println!("fs-supervisor: client job handle refused");
        fs_supervisor_halt()
    };
    handles.push(client_endpoint);
    handles.push(client_process);
    handles.push(client_job_handle);

    // The concurrent-read test must spawn its clients with `SYS_SPAWN_FDS`, so
    // the supervisor needs the client image in its own address space. Pack the
    // ELF into a read-only memory object and pass the handle; the byte length
    // travels as argv[0].
    let pages = (FSREADER_IMAGE.len() + 4095) / 4096;
    let image_owner = crate::thread::current_domain_arc();
    let image = Arc::new(
        MemoryObject::new(pages, &image_owner).expect("fs-supervisor: reader image frames"),
    );
    for page in 0..pages {
        let offset = page * 4096;
        let bytes = (FSREADER_IMAGE.len() - offset).min(4096);
        let destination = crate::memory::phys_to_virt(
            image.frame(page).expect("fs-supervisor: reader image page"),
        ) as *mut u8;
        // SAFETY: the object owns `pages` fresh frames and `bytes` fits in the
        // remaining image bytes of this page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                FSREADER_IMAGE.as_ptr().add(offset),
                destination,
                bytes,
            );
        }
    }
    let image_object =
        Object::try_arc(|| Object::Memory(image)).expect("fs-supervisor: reader image object");
    let image_handle = domain
        .install_cap(image_object, Rights::MAP | Rights::READ)
        .expect("fs-supervisor: reader image handle");
    handles.push(image_handle);

    let mut length_buffer = [0u8; 20];
    let length_arg = decimal_bytes(FSREADER_IMAGE.len(), &mut length_buffer);
    let args = [length_arg];
    let Ok((entry, _)) = crate::elf::exec(domain, FSSUPERVISOR_IMAGE, &handles, &args) else {
        println!("fs-supervisor: exec refused");
        fs_supervisor_halt()
    };
    enter_user(entry, crate::elf::STACK_BOOTSTRAP_BASE, 0)
}

/// Park the supervisor when a boot-time admission fails.
///
/// The alternative is a panic that halts the boot CPU. Every caller prints a
/// specific marker first, so a failure is still visible in `serial.log`.
fn fs_supervisor_halt() -> ! {
    loop {
        crate::thread::yield_now();
    }
}

/// Whether every boot probe that starts ring-3 children has finished.
///
/// The reserved-band probe deliberately fills the user thread ceiling. Running
/// it while another probe still needs to spawn would make that probe fail for
/// an unrelated reason, so it waits for these flags.
fn spawn_probes_settled() -> bool {
    jobs_finished()
        && files_finished()
        && signals_finished()
        && signals_async_finished()
        && signals_altstack_finished()
        && elf_finished()
        && exec_finished()
        && rust_finished()
        && linux_finished()
        && posix_finished()
        && shell_finished()
}

/// Run a static Linux-ABI executable in a Linux-personality domain.
///
/// The probe itself is ring 3. This supervisor stays in the native ABI: it
/// spawns the image with `PERSONALITY_LINUX`, waits for the process, and
/// records the verdict, which is what proves the personality is a property of
/// the child's domain and not of the kernel's boot path.
pub extern "C" fn linuxprobe(_arg: usize) -> ! {
    let job = crate::thread::current_job();
    let args: Args = alloc::vec![b"linuxprobe".to_vec()];
    let root_node = crate::fs::seed_root();
    // The execve stage replaces the probe with its own image, so the name the
    // child names has to resolve in this tree without colliding with the file
    // the probe creates for its filesystem stages: the file is this same ELF,
    // and the replacement recognises itself by the argv its parent built.
    if let Some(tmp) = root_node.child(b"tmp") {
        tmp.add_file(b"exec.elf", LINUX_PROBE_ELF, false);
    }
    // The busybox stages exec `/bin/xh`, `/bin/ls`, and `/bin/cat`. Symlinks
    // are outside M11, so the three names are redirector ELFs. `/bin/xh`
    // rewrites argv[0] to busybox's `sh` applet name; `/bin/ls` and
    // `/bin/cat` pass it through. All three re-exec the one embedded busybox
    // copy, `/bin/busybox`. The copy is fixed kernel content too large for a
    // job share, so it reserves against the seed ceiling — the probe's own
    // creates inherit these directories' job quota and cannot reach it.
    let bin = root_node.add_dir(b"bin");
    let seed_quota = Arc::new(crate::job::FsQuota::with_ceiling(
        crate::job::MAX_SEED_FS_BYTES,
    ));
    bin.add_file_seeded(b"busybox", BUSYBOX_ELF, seed_quota.clone());
    bin.add_file_seeded(b"xh", XHSTUB_ELF, seed_quota.clone());
    bin.add_file_seeded(b"ls", BBSTUB_ELF, seed_quota.clone());
    bin.add_file_seeded(b"cat", BBSTUB_ELF, seed_quota);
    let root_dir = crate::fs::Dir::new(root_node).expect("linuxprobe: root directory");
    let root_object = Object::try_arc(|| Object::Dir(Arc::new(root_dir)))
        .expect("linuxprobe: root object budget");
    let root_cap = Cap::new(root_object, Rights::DIR);
    let spawned = spawn_elf_linux(LINUX_PROBE_ELF, job, &args, Some(root_cap));
    let handle = match spawned {
        Ok(handle) => handle,
        Err(code) => {
            println!("linux: FAIL (spawn refused, code {code:#x})");
            LINUX_FAILED.store(true, Ordering::Release);
            crate::thread::exit();
        }
    };

    let domain = current_domain();
    let waited = match domain.cap(handle, Rights::WAIT) {
        Ok(cap) => match cap.object.process() {
            Some(process) => process.wait(crate::thread::deadline_after_ms(5_000)),
            None => Err(EBADF),
        },
        Err(code) => Err(code),
    };
    match waited {
        Ok(0) => {
            println!("linux: ok (static ELF, Linux ABI, stack, brk, mmap, fs, W^X, procs)");
            LINUX_DONE.store(true, Ordering::Release);
        }
        Ok(status) => {
            println!("linux: FAIL (probe exit status {status})");
            LINUX_FAILED.store(true, Ordering::Release);
        }
        Err(code) => {
            println!("linux: FAIL (wait, code {code:#x})");
            LINUX_FAILED.store(true, Ordering::Release);
        }
    }
    crate::thread::exit();
}

/// Run the exec and inherited-handle probe.
/// The probe gets the same two directory capabilities as the files probe: a
/// read-only subtree and a writable one. It opens and creates the file
/// descriptions it later passes to a child, then replaces its own image with an
/// exec payload that must still be able to open a file through the retained
/// directory handle.
pub extern "C" fn execprobe(_arg: usize) -> ! {
    let (base, tmp) = crate::fs::seed();
    let domain = current_domain();
    let base = crate::fs::Dir::new(base).expect("execprobe: base directory");
    let tmp = crate::fs::Dir::new(tmp).expect("execprobe: tmp directory");
    let base = Object::try_arc(|| Object::Dir(Arc::new(base))).expect("execprobe: base object");
    let tmp = Object::try_arc(|| Object::Dir(Arc::new(tmp))).expect("execprobe: tmp object");
    let base_handle = domain
        .install_cap(base, Rights::LOOKUP | Rights::GRANT | Rights::CONTROL)
        .expect("execprobe: base handle");
    let tmp_handle = domain
        .install_cap(tmp, Rights::DIR)
        .expect("execprobe: tmp handle");
    run_image2(EXEC_PROBE_IMAGE, base_handle as usize, tmp_handle as usize)
}

/// Run the Rust userland probe with a seeded read-only directory handle.
///
/// The probe is still assembly: it embeds the Rust ELF and only loads and waits.
/// The Rust program itself opens `hello`, reads, seeks, reads again, closes,
/// and prints the marker the host asserts.
pub extern "C" fn rustprobe(_arg: usize) -> ! {
    let (base, _tmp) = crate::fs::seed();
    let domain = current_domain();
    let base = crate::fs::Dir::new(base).expect("rustprobe: base directory");
    let base = Object::try_arc(|| Object::Dir(Arc::new(base))).expect("rustprobe: base object");
    let base_handle = domain
        .install_cap(base, Rights::LOOKUP | Rights::GRANT | Rights::CONTROL)
        .expect("rustprobe: base handle");
    run_image(RUST_PROBE_IMAGE, base_handle as usize)
}

/// Run the POSIX-layer probe with a writable directory handle.
///
/// The layer keeps its own descriptor table inside the Rust program; the
/// kernel only sees the same `SYS_OPEN`/`SYS_READ`/... calls the rest of the
/// userland uses.
pub extern "C" fn posixprobe(_arg: usize) -> ! {
    let (_, tmp) = crate::fs::seed();
    let domain = current_domain();
    let tmp = crate::fs::Dir::new(tmp).expect("posixprobe: tmp directory");
    let tmp = Object::try_arc(|| Object::Dir(Arc::new(tmp))).expect("posixprobe: directory object");
    let handle = domain
        .install_cap(tmp, Rights::DIR)
        .expect("posixprobe: directory handle");
    run_image(POSIX_PROBE_IMAGE, handle as usize)
}

/// Run the Rust shell probe with a seeded base directory.
///
/// The directory contains `hello` (from the normal tmpfs seed), the script the
/// shell reads, and the child ELF its `run` built-in spawns. The shell gets the
/// directory handle and the script name through the bootstrap ABI, not through
/// registers.
pub extern "C" fn shell(_arg: usize) -> ! {
    let (base, _tmp) = crate::fs::seed();
    base.add_file(b"boot.sh", SHELL_SCRIPT, false);
    base.add_file(b"child", XSH_CHILD_IMAGE, false);
    base.add_file(b"bb.sh", SHELL_BUSYBOX_SCRIPT, false);
    base.add_file(
        b"busybox.txt",
        b"xero: shell busybox ok\nxero: shell busybox cat ok\n",
        false,
    );
    // `xsh linux bin/xh bb.sh` opens `bin/xh` from the shell's directory and
    // passes that directory as the Linux child's root capability. The child's
    // `/bin/xh` redirector therefore finds `/bin/busybox`, and the shell's
    // `/bin/cat` lookup finds the sibling redirector, all inside this subtree.
    // Busybox and its redirectors are fixed kernel content too large for the
    // shell job's share, so they charge the separate seed ceiling and stay
    // read-only.
    let bin = base.add_dir(b"bin");
    let seed_quota = Arc::new(crate::job::FsQuota::with_ceiling(
        crate::job::MAX_SEED_FS_BYTES,
    ));
    bin.add_file_seeded(b"busybox", BUSYBOX_ELF, seed_quota.clone());
    bin.add_file_seeded(b"xh", XHSTUB_ELF, seed_quota.clone());
    bin.add_file_seeded(b"ls", BBSTUB_ELF, seed_quota.clone());
    bin.add_file_seeded(b"cat", BBSTUB_ELF, seed_quota);

    let domain = current_domain();
    let base = crate::fs::Dir::new(base).expect("shell: base directory");
    let base = Object::try_arc(|| Object::Dir(Arc::new(base))).expect("shell: base object");
    let base_handle = domain
        .install_cap(base, Rights::LOOKUP | Rights::GRANT | Rights::CONTROL)
        .expect("shell: base handle");
    run_image(SHELL_PROBE_IMAGE, base_handle as usize)
}

#[no_mangle]
extern "C" fn ring3_done() -> ! {
    // The domain and its user pages are freed when this thread is reaped.
    assert!(
        RING3_OK.load(Ordering::Acquire),
        "ring3: SYS_EXIT was not delivered"
    );

    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let name = unsafe { (*domain).name };

    // A spawned service is not one of the embedded ring-3 probes. Its parent
    // observes the exit through SYS_WAIT, so it must not assert the probe's
    // ping count or print a `ring3 : ok` line.
    let current = crate::thread::current();
    let supervised = !current.is_null()
        && unsafe { (*current).process.lock().is_some() }; // SAFETY: current is live.

    if name != "init"
        && name != "sysbench"
        && name != "caps"
        && name != "mmio"
        && name != "dma"
        && name != "edu"
        && name != "virtio-console"
        && name != "virtio-block"
        && name != "elfprobe"
        && name != "execprobe"
        && name != "rustprobe"
        && name != "shell"
        && !supervised
    {
        assert!(
            PINGS.load(Ordering::Relaxed) >= 2,
            "ring3: SYS_PING did not return to user mode"
        );
        println!("    ring3  : ok");
    }

    crate::thread::exit()
}
