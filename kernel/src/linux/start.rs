//! The initial stack of a Linux-personality process.
//!
//! A Linux program does not receive a handle table and a magic header; it
//! receives the layout the kernel has handed every x86-64 program since the
//! ABI was fixed: `argc`, `argv`, `envp`, and the auxiliary vector at the
//! address in `rsp`, with the strings those arrays point at above them. A libc
//! reads `argc`/`argv` first and walks to `auxv` from there, so the order and
//! the two terminating nulls are the whole contract.
//!
//! The kernel writes this block through the direct map, one stack page at a
//! time, because the stack's frames are not contiguous in physical memory. The
//! initial `rsp` is 16-byte aligned, which is what `_start` in both musl and
//! glibc assumes before it aligns the stack for its own call.

use crate::domain::Domain;
use crate::memory::phys_to_virt;

use super::layout;

/// Most arguments a Linux spawn accepts.
pub const MAX_ARGS: usize = 32;
/// Most bytes in one argument, excluding its NUL.
pub const MAX_ARG_BYTES: usize = 256;
/// Most environment entries a Linux spawn accepts.
pub const MAX_ENV: usize = 32;
/// Most bytes in one environment entry, excluding its NUL.
pub const MAX_ENV_BYTES: usize = 256;
/// Bytes of auxiliary vector data past the type/value pairs, besides strings:
/// the 16-byte `AT_RANDOM` block.
const RANDOM_BYTES: usize = 16;

/// What the stack writer needs to know about the image it is starting.
pub struct Info {
    /// Virtual address of the program headers, for `AT_PHDR`.
    pub phdr: usize,
    /// Number of program headers, for `AT_PHNUM`.
    pub phnum: usize,
    /// Size of one program header, for `AT_PHENT`.
    pub phent: usize,
    /// The image's entry point, for `AT_ENTRY`.
    pub entry: usize,
}

/// One write into a mapped stack, even when the range crosses a page boundary.
struct Writer<'a> {
    domain: &'a Domain,
}

impl Writer<'_> {
    /// Write `bytes` at `virt`, page by page. Returns false if any page of the
    /// range is not mapped in this domain.
    fn bytes(&self, virt: usize, bytes: &[u8]) -> bool {
        let mut done = 0;
        while done < bytes.len() {
            let address = virt + done;
            let page = address & !0xFFF;
            let offset = address & 0xFFF;
            let chunk = (bytes.len() - done).min(0x1000 - offset);
            let Some(phys) = self.domain.translate(page) else {
                return false;
            };
            // SAFETY: `phys` is a frame mapped at `page` in this domain, and the
            // direct map is live on the kernel root while the loader runs.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(done),
                    (phys_to_virt(phys) as *mut u8).add(offset),
                    chunk,
                );
            }
            done += chunk;
        }
        true
    }

    fn word(&self, virt: usize, value: u64) -> bool {
        self.bytes(virt, &value.to_le_bytes())
    }
}

/// Build the Linux initial stack for a freshly loaded image.
///
/// Returns the initial `rsp`, or `None` when the arguments, the environment, or
/// the tables they need do not fit in the stack region. A caller that gets
/// `None` must fail the spawn (or roll the exec back) rather than truncate:
/// a program that silently loses an argument is worse than one that does not
/// start.
pub fn write<A: AsRef<[u8]>, E: AsRef<[u8]>>(
    domain: &Domain,
    args: &[A],
    env: &[E],
    info: &Info,
) -> Option<usize> {
    if args.len() > MAX_ARGS || env.len() > MAX_ENV {
        return None;
    }
    for arg in args {
        if arg.as_ref().len() > MAX_ARG_BYTES {
            return None;
        }
    }
    for entry in env {
        if entry.as_ref().len() > MAX_ENV_BYTES {
            return None;
        }
    }
    // The stack must hold the tables and the strings with room left for the
    // frames a handler and a libc will push immediately.
    let guard = 0x1000;

    let writer = Writer { domain };
    let mut cursor = layout::LINUX_STACK_BASE + layout::LINUX_STACK_PAGES * 0x1000;

    // `AT_RANDOM`: sixteen bytes a libc uses as its stack canary and seed.
    cursor -= RANDOM_BYTES;
    let random = cursor;
    let random_bytes = random_word(cursor as u64);
    if !writer.bytes(random, &random_bytes) {
        return None;
    }

    // Strings, highest address first. `argv[0]` doubles as `AT_EXECFN`.
    let mut arg_ptrs = [0usize; MAX_ARGS];
    let mut env_ptrs = [0usize; MAX_ENV];
    for (index, arg) in args.iter().enumerate() {
        let bytes = arg.as_ref();
        cursor = cursor.checked_sub(bytes.len() + 1)?;
        if !writer.bytes(cursor, bytes) || !writer.bytes(cursor + bytes.len(), &[0]) {
            return None;
        }
        arg_ptrs[index] = cursor;
    }
    for (index, entry) in env.iter().enumerate() {
        let bytes = entry.as_ref();
        cursor = cursor.checked_sub(bytes.len() + 1)?;
        if !writer.bytes(cursor, bytes) || !writer.bytes(cursor + bytes.len(), &[0]) {
            return None;
        }
        env_ptrs[index] = cursor;
    }
    cursor = cursor.checked_sub(layout::PLATFORM.len())?;
    let platform = cursor;
    if !writer.bytes(platform, layout::PLATFORM) {
        return None;
    }
    let execfn = if args.is_empty() { platform } else { arg_ptrs[0] };

    // The auxiliary vector: what a libc needs before `main`, and nothing that
    // claims support for a feature the kernel does not have. `AT_HWCAP` is zero
    // because the personality implements no vector instructions of its own,
    // and `AT_SECURE` is zero because there is no setuid bit to honour.
    let auxv = [
        (layout::AT_PAGESZ, 0x1000),
        (layout::AT_PHDR, info.phdr as u64),
        (layout::AT_PHENT, info.phent as u64),
        (layout::AT_PHNUM, info.phnum as u64),
        (layout::AT_ENTRY, info.entry as u64),
        (layout::AT_BASE, 0),
        (layout::AT_FLAGS, 0),
        (layout::AT_UID, 0),
        (layout::AT_EUID, 0),
        (layout::AT_GID, 0),
        (layout::AT_EGID, 0),
        (layout::AT_SECURE, 0),
        (layout::AT_RANDOM, random as u64),
        (layout::AT_HWCAP, 0),
        (layout::AT_HWCAP2, 0),
        (layout::AT_CLKTCK, 100),
        (layout::AT_PLATFORM, platform as u64),
        (layout::AT_EXECFN, execfn as u64),
        (layout::AT_NULL, 0),
    ];

    // argc, argv[], NULL, envp[], NULL, auxv[]. The table is aligned so `rsp`
    // is 16-byte aligned, as `_start` assumes.
    let words = 1usize
        .checked_add(args.len())?
        .checked_add(1)?
        .checked_add(env.len())?
        .checked_add(1)?
        .checked_add(auxv.len() * 2)?;
    let table = words.checked_mul(8)?;
    let rsp = cursor.checked_sub(table)? & !0xF;
    if rsp < layout::LINUX_STACK_BASE + guard {
        return None;
    }

    let mut at = rsp;
    if !writer.word(at, args.len() as u64) {
        return None;
    }
    at += 8;
    for &ptr in &arg_ptrs[..args.len()] {
        if !writer.word(at, ptr as u64) {
            return None;
        }
        at += 8;
    }
    if !writer.word(at, 0) {
        return None;
    }
    at += 8;
    for &ptr in &env_ptrs[..env.len()] {
        if !writer.word(at, ptr as u64) {
            return None;
        }
        at += 8;
    }
    if !writer.word(at, 0) {
        return None;
    }
    at += 8;
    for &(kind, value) in auxv.iter() {
        if !writer.word(at, kind) || !writer.word(at + 8, value) {
            return None;
        }
        at += 16;
    }
    Some(rsp)
}

/// Sixteen pseudorandom bytes derived from the timer, the caller's address
/// space, and `seed`.
///
/// There is no entropy pool yet, and nothing here is a security boundary: the
/// bytes exist so a libc's canary differs between processes and between boots,
/// and so `getrandom` has something to hand out before one exists. They are
/// cheap to compute and never leave the machine.
pub(crate) fn random_word(seed: u64) -> [u8; RANDOM_BYTES] {
    let mut state = seed ^ crate::time::ticks().rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = [0u8; RANDOM_BYTES];
    for chunk in out.chunks_mut(8) {
        state ^= state >> 30;
        state = state.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        state ^= state >> 27;
        state = state.wrapping_mul(0x94D0_49BB_1331_11EB);
        state ^= state >> 31;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}
