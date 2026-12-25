//! A bounded ELF64 static-executable loader.
//!
//! The loader accepts only what it can check: a canonical ELF64, little-endian,
//! `ET_EXEC`, `EM_X86_64` image with a small number of `PT_LOAD` segments. It
//! rejects everything else with `EINVAL`, and it rejects a segment that asks
//! to be writable and executable with `EACCES`. W^X is a kernel-enforced rule,
//! so the refusal happens here, before a frame is mapped, not in a user-space
//! policy layer that an image could ignore.
//!
//! There is no interpreter, no relocation, and no PIE support. The smallest
//! useful ABI is a fixed entry point and `PT_LOAD`: the kernel maps each
//! segment with exactly the rights the header requests (read, write, execute),
//! copies `p_filesz` bytes, and zeroes the `p_memsz` tail. A later milestone
//! can add `PT_INTERP`, `PT_GNU_STACK`, and relocations without changing this
//! parser's shape.
//!
//! The parser works on a kernel copy of the image. It never dereferences a user
//! pointer; `sys::spawn_elf` validates and copies the range first.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::cap::{EACCES, ENOMEM};
use crate::domain::Domain;
use crate::memory::{phys_to_virt, NX, WRITABLE};
use crate::user::{EINVAL, USER_TOP};

/// ELF identification indices.
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const EI_VERSION: usize = 6;
const EI_OSABI: usize = 7;

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ELFOSABI_SYSV: u8 = 0;

const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
/// Program headers accepted in one image. A static executable needs a small
/// handful; the cap keeps the parser's work bounded.
const MAX_PHDRS: usize = 16;
/// Segments accepted after ignoring non-`PT_LOAD` headers.
const MAX_SEGMENTS: usize = 8;
/// Pages one image may map, including its `.bss`. The file itself is capped at
/// `sys::MAX_IMAGE_BYTES` (192 KiB), so this still adds a bounded BSS allowance.
const MAX_IMAGE_PAGES: usize = 64;

/// The child's four-page, non-executable stack. It sits just below `USER_TOP`,
/// out of the way of the usual `0x400000`-based static link address.
///
/// Eight KiB was not enough once the filesystem server grew a path splitter
/// and a per-attachment table: the server overflowed by a few hundred bytes
/// while formatting a request. Sixteen KiB keeps a static Rust program with a
/// 4 KiB I/O buffer and a 512-byte path frame inside its mapping.
pub const STACK_PAGES: usize = 4;
pub const STACK_TOP: usize = USER_TOP - 0x1000;
pub const STACK_BASE: usize = STACK_TOP - STACK_PAGES * 0x1000;

/// The fixed bootstrap area at the top of a fresh stack.
///
/// The kernel writes one header at [`STACK_BOOTSTRAP_BASE`] and points `rsp`
/// there. The header is five words: magic, `argc`, `argv`, `envp`, and the
/// inherited handle count. The inherited handle numbers follow the header;
/// `argv` and its NUL-terminated strings follow those, so a program reads its
/// authority and its arguments from one agreed layout.
///
/// The area is the upper half of the top stack page, so it needs no extra
/// mapping. The kernel refuses a spawn whose handles or arguments would not
/// fit instead of truncating them.
pub const BOOTSTRAP_BYTES: usize = 2048;
pub const STACK_BOOTSTRAP_BASE: usize = STACK_TOP - BOOTSTRAP_BYTES;

/// First word of the bootstrap header: `b"xeroboot"` little-endian.
pub const BOOTSTRAP_MAGIC: u64 = u64::from_le_bytes(*b"xeroboot");
/// Header words before the inherited handle array.
pub const BOOTSTRAP_HEADER_WORDS: usize = 5;
/// Byte offset of the first inherited handle inside the bootstrap area.
pub const BOOTSTRAP_HANDLES_OFFSET: usize = BOOTSTRAP_HEADER_WORDS * 8;
/// Handles one bootstrap may carry. This matches the domain's handle table, so
/// exec can pass every live handle without a second bound.
pub const MAX_BOOTSTRAP_HANDLES: usize = crate::domain::MAX_HANDLES;
/// Arguments one bootstrap may carry.
pub const MAX_ARGS: usize = 8;
/// Bytes in one argument, excluding its terminating NUL.
pub const MAX_ARG_BYTES: usize = 128;

/// One validated `PT_LOAD` segment.
struct Segment {
    vaddr: usize,
    offset: usize,
    filesz: usize,
    memsz: usize,
    flags: u32,
    /// Page-aligned mapping range.
    start: usize,
    end: usize,
}

impl Segment {
    fn pages(&self) -> usize {
        (self.end - self.start) / 0x1000
    }
}

/// A parsed image: an entry point and its loadable segments.
pub struct Image {
    pub entry: usize,
    segments: Vec<Segment>,
    /// File offset and count of the program header table.
    phoff: usize,
    phnum: usize,
}

impl Image {
    /// Where the program headers land in the loaded image, if a `PT_LOAD`
    /// segment carries them.
    ///
    /// The Linux initial stack must tell a static libc where its headers are
    /// (`AT_PHDR`): musl reads `PT_TLS` from them before `main` runs. A normal
    /// linker places the header table inside the first read-only segment; an
    /// image that does not is refused, because the alternative is a libc that
    /// starts and then faults.
    pub fn phdr_vaddr(&self) -> Option<usize> {
        let end = self.phoff.checked_add(self.phnum.checked_mul(PHDR_SIZE)?)?;
        self.segments
            .iter()
            .find(|segment| {
                self.phoff >= segment.offset && end <= segment.offset + segment.filesz
            })
            .map(|segment| segment.vaddr + (self.phoff - segment.offset))
    }

    /// End of the highest byte the image occupies, page-rounded up.
    ///
    /// The Linux heap starts on the next page.
    pub fn image_end(&self) -> usize {
        self.segments
            .iter()
            .map(|segment| segment.end)
            .max()
            .unwrap_or(0)
    }

    /// Number of program headers, for `AT_PHNUM`.
    pub fn phnum(&self) -> usize {
        self.phnum
    }

    /// Size of one program header, for `AT_PHENT`.
    pub fn phent(&self) -> usize {
        PHDR_SIZE
    }
}

fn read_u16(image: &[u8], at: usize) -> Option<u16> {
    let bytes = image.get(at..at + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(image: &[u8], at: usize) -> Option<u32> {
    let bytes = image.get(at..at + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(image: &[u8], at: usize) -> Option<u64> {
    let mut word = [0u8; 8];
    word.copy_from_slice(image.get(at..at + 8)?);
    Some(u64::from_le_bytes(word))
}

fn to_usize(value: u64) -> Result<usize, u64> {
    usize::try_from(value).map_err(|_| EINVAL)
}

/// Parse and validate an ELF64 image without touching a domain.
///
/// Rejection is total: no partially checked image leaves this function. `EACCES`
/// is reserved for the one policy rule (a writable-executable segment); every
/// malformed field is `EINVAL`.
pub fn parse(image: &[u8]) -> Result<Image, u64> {
    if image.len() < EHDR_SIZE || image.len() > crate::sys::MAX_IMAGE_BYTES {
        return Err(EINVAL);
    }
    if image[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(EINVAL);
    }
    if image[EI_CLASS] != ELFCLASS64
        || image[EI_DATA] != ELFDATA2LSB
        || image[EI_VERSION] != EV_CURRENT
        || image[EI_OSABI] != ELFOSABI_SYSV
    {
        return Err(EINVAL);
    }
    if read_u16(image, 16) != Some(ET_EXEC)
        || read_u16(image, 18) != Some(EM_X86_64)
        || read_u32(image, 20) != Some(1)
        || read_u16(image, 52) != Some(EHDR_SIZE as u16)
        || read_u16(image, 54) != Some(PHDR_SIZE as u16)
    {
        return Err(EINVAL);
    }

    let entry = to_usize(read_u64(image, 24).ok_or(EINVAL)?)?;
    let phoff = to_usize(read_u64(image, 32).ok_or(EINVAL)?)?;
    let phnum = read_u16(image, 56).ok_or(EINVAL)? as usize;
    if phnum == 0 || phnum > MAX_PHDRS || phoff < EHDR_SIZE {
        return Err(EINVAL);
    }
    let ph_end = phoff
        .checked_add(phnum.checked_mul(PHDR_SIZE).ok_or(EINVAL)?)
        .ok_or(EINVAL)?;
    if ph_end > image.len() {
        return Err(EINVAL);
    }

    let mut segments: Vec<Segment> = Vec::with_capacity(MAX_SEGMENTS);
    let mut mapped_pages = 0usize;
    for index in 0..phnum {
        let header = phoff + index * PHDR_SIZE;
        if read_u32(image, header) != Some(PT_LOAD) {
            continue;
        }
        if segments.len() == MAX_SEGMENTS {
            return Err(EINVAL);
        }

        let flags = read_u32(image, header + 4).ok_or(EINVAL)?;
        let offset = to_usize(read_u64(image, header + 8).ok_or(EINVAL)?)?;
        let vaddr = to_usize(read_u64(image, header + 16).ok_or(EINVAL)?)?;
        let filesz = to_usize(read_u64(image, header + 32).ok_or(EINVAL)?)?;
        let memsz = to_usize(read_u64(image, header + 40).ok_or(EINVAL)?)?;
        let align = to_usize(read_u64(image, header + 48).ok_or(EINVAL)?)?;

        // A LOAD segment is readable by definition; x86 has no per-page read
        // bit, so requiring `PF_R` keeps the mapping honest.
        if flags & PF_R == 0 {
            return Err(EINVAL);
        }
        // W^X is policy, not a linker suggestion.
        if flags & PF_W != 0 && flags & PF_X != 0 {
            return Err(EACCES);
        }
        if memsz == 0 || filesz > memsz {
            return Err(EINVAL);
        }
        if align > 1 && !align.is_power_of_two() {
            return Err(EINVAL);
        }
        if align > 1 && vaddr % align != offset % align {
            return Err(EINVAL);
        }
        // Congruence lets the loader copy file bytes at their in-page offset.
        // Without it the virtual and file layouts disagree.
        if vaddr & 0xFFF != offset & 0xFFF || offset < vaddr & 0xFFF {
            return Err(EINVAL);
        }
        if offset.checked_add(filesz).ok_or(EINVAL)? > image.len() {
            return Err(EINVAL);
        }

        let in_page = vaddr & 0xFFF;
        let pages = in_page
            .checked_add(memsz)
            .ok_or(EINVAL)?
            .div_ceil(0x1000);
        if pages > MAX_IMAGE_PAGES {
            return Err(EINVAL);
        }
        let start = vaddr & !0xFFF;
        let end = start
            .checked_add(pages.checked_mul(0x1000).ok_or(EINVAL)?)
            .ok_or(EINVAL)?;
        if start < crate::linux::layout::MMAP_FLOOR || end > USER_TOP {
            return Err(EINVAL);
        }
        // Refuse the native stack and the Linux personality's wider stack at
        // parse time, not only when a mapping later notices the overlap.
        if start < STACK_TOP && end > crate::linux::layout::LINUX_STACK_BASE {
            return Err(EINVAL);
        }
        if start < STACK_TOP && end > STACK_BASE {
            return Err(EINVAL);
        }
        mapped_pages = mapped_pages.checked_add(pages).ok_or(EINVAL)?;
        if mapped_pages > MAX_IMAGE_PAGES {
            return Err(EINVAL);
        }
        // Two segments with different rights cannot share a page in a
        // one-level loader. Refusing the overlap keeps every mapping exact.
        if segments
            .iter()
            .any(|segment| start < segment.end && segment.start < end)
        {
            return Err(EINVAL);
        }

        segments.push(Segment {
            vaddr,
            offset,
            filesz,
            memsz,
            flags,
            start,
            end,
        });
    }

    if segments.is_empty() {
        return Err(EINVAL);
    }
    let entry_ok = segments.iter().any(|segment| {
        segment.flags & PF_X != 0
            && entry >= segment.vaddr
            && entry < segment.vaddr.saturating_add(segment.memsz)
    });
    if !entry_ok {
        return Err(EINVAL);
    }

    Ok(Image {
        entry,
        segments,
        phoff,
        phnum,
    })
}

/// Map a parsed image into `domain` with a fresh stack.
///
/// Returns false only when a frame or page table cannot be allocated. The image
/// was validated by `parse`, so no malformed field can reach this function.
pub fn map(domain: &Domain, image: &[u8], parsed: &Image) -> bool {
    map_inner(domain, image, parsed, false, STACK_BASE, STACK_PAGES)
}

/// Map a parsed image with the Linux personality's larger stack.
///
/// The segments are placed exactly as the native loader places them; only the
/// stack region differs, because a Linux program starts with an argument table
/// and a libc that expect more room above `rsp`.
pub fn map_linux(domain: &Domain, image: &[u8], parsed: &Image) -> bool {
    map_inner(
        domain,
        image,
        parsed,
        false,
        crate::linux::layout::LINUX_STACK_BASE,
        crate::linux::layout::LINUX_STACK_PAGES,
    )
}

/// Sentinel for "no failure armed" in [`INJECTED_MAP_FAILURE`].
const NO_INJECTED_FAILURE: usize = usize::MAX;

/// One-shot fault injection: index of the replacement segment map that fails.
///
/// The boot self-test arms this so it reaches `exec`'s rollback branch
/// deterministically. Exhausting the domain's frame budget would fail at an
/// address that depends on how page tables happen to be laid out, which makes
/// the observed failure a property of the allocator rather than of `exec`.
static INJECTED_MAP_FAILURE: AtomicUsize = AtomicUsize::new(NO_INJECTED_FAILURE);

/// Make the replacement map fail at `index` once, for the self-test.
pub fn inject_map_failure_at(index: usize) {
    INJECTED_MAP_FAILURE.store(index, Ordering::Release);
}

/// Whether an armed failure is still pending.
///
/// The self-test asserts it was consumed, so the switch cannot hide a later
/// spawn or exec failure.
pub fn map_failure_pending() -> bool {
    INJECTED_MAP_FAILURE.load(Ordering::Acquire) != NO_INJECTED_FAILURE
}

fn injected_map_failure(index: usize) -> bool {
    if INJECTED_MAP_FAILURE.load(Ordering::Acquire) != index {
        return false;
    }
    INJECTED_MAP_FAILURE.store(NO_INJECTED_FAILURE, Ordering::Release);
    true
}

fn map_inner(
    domain: &Domain,
    image: &[u8],
    parsed: &Image,
    keep_tables: bool,
    stack_base: usize,
    stack_pages: usize,
) -> bool {
    for (index, segment) in parsed.segments.iter().enumerate() {
        if injected_map_failure(index) {
            return false;
        }
        // The stack is mapped after the segments, and the loader does not
        // replace an existing mapping. Refuse an image that would overlap it
        // instead of leaving two regions on one page.
        if segment.end > stack_base {
            return false;
        }
        let in_page = segment.vaddr & 0xFFF;
        let mut flags = 0;
        if segment.flags & PF_W != 0 {
            flags |= WRITABLE;
        }
        if segment.flags & PF_X == 0 {
            flags |= NX;
        }
        let mapped = if keep_tables {
            domain.map_region_keeping_tables(segment.start, segment.pages(), flags, true)
        } else {
            domain.map_region(segment.start, segment.pages(), flags, true)
        };
        let Some(frames) = mapped else {
            return false;
        };

        let file_start = in_page;
        let file_end = in_page + segment.filesz;
        let mem_end = in_page + segment.memsz;
        for (index, &frame) in frames.iter().enumerate() {
            let page_start = index * 0x1000;
            let page_end = page_start + 0x1000;
            // SAFETY: `frame` belongs to this domain and is reachable through
            // the direct map while the kernel runs on the full root.
            let dst = phys_to_virt(frame) as *mut u8;
            let copy_start = file_start.max(page_start);
            let copy_end = file_end.min(page_end);
            if copy_start < copy_end {
                // SAFETY: `parse` proved the source range is inside `image`,
                // and the destination lies inside this frame.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        image.as_ptr().add(segment.offset + copy_start - file_start),
                        dst.add(copy_start - page_start),
                        copy_end - copy_start,
                    );
                }
            }
            // The allocator zeroes frames, but zero the `.bss` tail explicitly:
            // the loader's contract must not depend on that allocator detail.
            let zero_start = file_end.max(page_start);
            let zero_end = mem_end.min(page_end);
            if zero_start < zero_end {
                // SAFETY: the range is inside this frame and within `memsz`.
                unsafe {
                    core::ptr::write_bytes(
                        dst.add(zero_start - page_start),
                        0,
                        zero_end - zero_start,
                    );
                }
            }
        }
    }

    if keep_tables {
        domain
            .map_region_keeping_tables(stack_base, stack_pages, WRITABLE | NX, true)
            .is_some()
    } else {
        domain
            .map_region(stack_base, stack_pages, WRITABLE | NX, true)
            .is_some()
    }
}

/// Bytes one bootstrap needs, or `None` when a bound is exceeded.
fn bootstrap_size<A: AsRef<[u8]>>(handle_count: usize, args: &[A]) -> Option<usize> {
    if handle_count > MAX_BOOTSTRAP_HANDLES || args.len() > MAX_ARGS {
        return None;
    }
    let mut total = BOOTSTRAP_HANDLES_OFFSET.checked_add(handle_count.checked_mul(8)?)?;
    total = total.checked_add((args.len() + 1).checked_mul(8)?)?;
    for arg in args {
        total = total.checked_add(arg.as_ref().len().checked_add(1)?)?;
    }
    (total <= BOOTSTRAP_BYTES).then_some(total)
}

/// Write the bootstrap header, inherited handles, and arguments.
///
/// The stack was just mapped by [`map`], so the bootstrap page exists. The
/// kernel writes through the direct map; the frames are shared with the user
/// mapping, so the new image sees the values as soon as it runs. `envp` is
/// zero until an environment ABI exists.
pub fn write_bootstrap<A: AsRef<[u8]>>(
    domain: &Domain,
    handles: &[u64],
    args: &[A],
) -> Option<usize> {
    if bootstrap_size(handles.len(), args).is_none() {
        return None;
    }
    let Some(phys) = domain.translate(STACK_BOOTSTRAP_BASE) else {
        return None;
    };

    let mut total = BOOTSTRAP_HANDLES_OFFSET + handles.len() * 8;
    let argv_offset = total;
    total += (args.len() + 1) * 8;
    let strings_offset = total;

    // SAFETY: `STACK_BOOTSTRAP_BASE` is inside the mapped stack region, the
    // destination frames are owned by this domain during the call, and
    // `bootstrap_size` proved every offset and copy below is in bounds.
    unsafe {
        let base = phys_to_virt(phys) as *mut u8;
        let write_word = |offset: usize, value: u64| {
            (base.add(offset) as *mut u64).write_unaligned(value);
        };
        write_word(0, BOOTSTRAP_MAGIC);
        write_word(8, args.len() as u64);
        write_word(16, (STACK_BOOTSTRAP_BASE + argv_offset) as u64);
        write_word(24, 0);
        write_word(32, handles.len() as u64);

        let handle_dst = base.add(BOOTSTRAP_HANDLES_OFFSET) as *mut u64;
        for (index, &handle) in handles.iter().enumerate() {
            handle_dst.add(index).write_unaligned(handle);
        }

        let argv = base.add(argv_offset) as *mut u64;
        let mut string_offset = strings_offset;
        for (index, arg) in args.iter().enumerate() {
            let arg = arg.as_ref();
            argv.add(index).write_unaligned((STACK_BOOTSTRAP_BASE + string_offset) as u64);
            let dst = base.add(string_offset);
            core::ptr::copy_nonoverlapping(arg.as_ptr(), dst, arg.len());
            *dst.add(arg.len()) = 0;
            string_offset += arg.len() + 1;
        }
        argv.add(args.len()).write_unaligned(0);
    }
    Some(STACK_BOOTSTRAP_BASE)
}

/// Internal exec result: neither the replacement nor its rollback completed.
///
/// This is not a userspace errno. `exec` never resumes the old image after
/// returning it, so the syscall path must terminate the process instead of
/// putting this value in `rax`.
pub const EROLLBACK: u64 = u64::MAX - 11;

/// Replace `domain`'s private image with a parsed ELF and a fresh stack.
///
/// The old regions are detached before the new image is mapped, so a failed
/// installation can put the old frames back. The old page tables stay allocated
/// through the attempt, so that restore never fails for lack of memory. If it
/// nevertheless does (a concurrent revocation reclaimed a table), `exec`
/// returns [`EROLLBACK`] and the caller must terminate the process rather than
/// resume it. On success the old frames are returned to the allocator; the
/// caller gets the entry point and the number of user frames that were
/// released, which is the frame-accounting evidence for exec.
pub fn exec<A: AsRef<[u8]>>(
    domain: &Domain,
    image: &[u8],
    handles: &[u64],
    args: &[A],
) -> Result<(usize, usize), u64> {
    let parsed = parse(image)?;
    if bootstrap_size(handles.len(), args).is_none() {
        return Err(ENOMEM);
    }
    install(domain, image, &parsed, STACK_BASE, STACK_PAGES, |domain| {
        write_bootstrap(domain, handles, args)
    })
    .map(|installed| (installed.entry, installed.released))
}

/// Replace a Linux-personality process's image.
///
/// The same rollback contract as [`exec`], with the Linux initial stack: the
/// return value is the entry point, the `rsp` a libc's `_start` expects, and
/// the number of user frames the replacement released.
pub fn exec_linux<A: AsRef<[u8]>, E: AsRef<[u8]>>(
    domain: &Domain,
    image: &[u8],
    args: &[A],
    env: &[E],
    info: &crate::linux::start::Info,
) -> Result<(usize, usize, usize), u64> {
    let parsed = parse(image)?;
    install(
        domain,
        image,
        &parsed,
        crate::linux::layout::LINUX_STACK_BASE,
        crate::linux::layout::LINUX_STACK_PAGES,
        |domain| crate::linux::start::write(domain, args, env, info),
    )
    .map(|installed| (installed.entry, installed.stack, installed.released))
}

/// What a successful image replacement installed.
struct Installed {
    entry: usize,
    /// Address the new image starts with in `rsp`.
    stack: usize,
    released: usize,
}

/// Install a replacement image and its initial stack, rolling back on failure.
///
/// The old regions are detached before the new image is mapped, so a failed
/// installation can put the old frames back. The old page tables stay allocated
/// through the attempt, so that restore never fails for lack of memory. `write`
/// lays out the initial stack and returns the `rsp` the image must start with,
/// or `None` if the layout does not fit.
fn install<F>(
    domain: &Domain,
    image: &[u8],
    parsed: &Image,
    stack_base: usize,
    stack_pages: usize,
    write: F,
) -> Result<Installed, u64>
where
    F: FnOnce(&Domain) -> Option<usize>,
{
    // Shared mappings and their handles survive exec, so the replacement must
    // not land on one. Refuse before detaching anything.
    for segment in &parsed.segments {
        if domain.mapping_overlaps(segment.start, segment.pages()) {
            return Err(EINVAL);
        }
    }
    if domain.mapping_overlaps(stack_base, stack_pages) {
        return Err(EINVAL);
    }

    let old = domain.detach_regions();
    let old_frames: usize = old.iter().map(|region| region.frames.len()).sum();
    let stack = if map_inner(domain, image, parsed, true, stack_base, stack_pages) {
        write(domain)
    } else {
        None
    };
    let Some(stack) = stack else {
        // Remove whatever part of the new image made it in, then rebuild the
        // old one from the frames that were never freed.
        for segment in &parsed.segments {
            domain.release_region(segment.start, segment.pages());
        }
        domain.release_region(stack_base, stack_pages);
        if !domain.restore_regions(old) {
            // The old image is incomplete. Its frames and saves are gone, so
            // the caller must not resume it.
            return Err(EROLLBACK);
        }
        return Err(ENOMEM);
    };

    domain.release_detached(old);
    Ok(Installed {
        entry: parsed.entry,
        stack,
        released: old_frames,
    })
}

fn put_u16(image: &mut [u8], at: usize, value: u16) {
    image[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_phdr(
    image: &mut [u8],
    at: usize,
    flags: u32,
    offset: usize,
    vaddr: usize,
    filesz: usize,
    memsz: usize,
) {
    put_u32(image, at, PT_LOAD);
    put_u32(image, at + 4, flags);
    put_u64(image, at + 8, offset as u64);
    put_u64(image, at + 16, vaddr as u64);
    put_u64(image, at + 32, filesz as u64);
    put_u64(image, at + 40, memsz as u64);
    put_u64(image, at + 48, 0x1000);
}

/// A two-segment image used only by [`self_test`].
fn rollback_test_image() -> Vec<u8> {
    let mut image = alloc::vec![0u8; 0x2010];
    image[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    image[EI_CLASS] = ELFCLASS64;
    image[EI_DATA] = ELFDATA2LSB;
    image[EI_VERSION] = EV_CURRENT;
    image[EI_OSABI] = ELFOSABI_SYSV;
    put_u16(&mut image, 16, ET_EXEC);
    put_u16(&mut image, 18, EM_X86_64);
    put_u32(&mut image, 20, 1);
    put_u64(&mut image, 24, 0x40_0000);
    put_u64(&mut image, 32, EHDR_SIZE as u64);
    put_u16(&mut image, 52, EHDR_SIZE as u16);
    put_u16(&mut image, 54, PHDR_SIZE as u16);
    put_u16(&mut image, 56, 2);
    put_phdr(&mut image, EHDR_SIZE, PF_R | PF_X, 0x1000, 0x40_0000, 16, 16);
    put_phdr(
        &mut image,
        EHDR_SIZE + PHDR_SIZE,
        PF_R | PF_W,
        0x2000,
        0x40_2000,
        8,
        8,
    );
    image[0x1000..0x1010].copy_from_slice(b"replacement text");
    image[0x2000..0x2008].copy_from_slice(b"new data");
    image
}

/// Deterministic check of `exec`'s failed-install rollback.
///
/// The test domain already holds a one-page image plus a stack at the same
/// addresses the replacement uses, so restoring it needs no frame allocation.
/// The replacement is then made to fail after its first segment: the first
/// segment is really installed and must be released, the second is never
/// mapped, and the old image must come back byte-for-byte in its original
/// frames with the domain's accounting balanced.
pub fn self_test() {
    let domain = Domain::with_address_space(19, "exec-rollback", 64, 128)
        .expect("exec-rb: address space");
    const OLD_BASE: usize = 0x40_0000;
    const OLD_TEXT: &[u8] = b"original image";
    assert!(
        domain
            .map_region(OLD_BASE, 1, WRITABLE | NX, true)
            .is_some(),
        "exec-rb: old image map"
    );
    assert!(
        domain
            .map_region(STACK_BASE, STACK_PAGES, WRITABLE | NX, true)
            .is_some(),
        "exec-rb: old stack map"
    );
    let old_text = domain.translate(OLD_BASE).expect("exec-rb: old text frame");
    let old_stack = domain.translate(STACK_BASE).expect("exec-rb: old stack frame");
    // SAFETY: both frames belong to this test domain, and the direct map is
    // live on the kernel root while boot runs this check.
    unsafe {
        core::ptr::copy_nonoverlapping(
            OLD_TEXT.as_ptr(),
            phys_to_virt(old_text) as *mut u8,
            OLD_TEXT.len(),
        );
    }

    let before = domain.charged();
    let image = rollback_test_image();
    inject_map_failure_at(1);
    let result = exec(&domain, &image, &[], &[] as &[&[u8]]);
    assert_eq!(result.err(), Some(ENOMEM), "exec-rb: fault not reported");
    assert!(!map_failure_pending(), "exec-rb: injection not consumed");

    assert_eq!(
        domain.translate(OLD_BASE),
        Some(old_text),
        "exec-rb: old text frame not restored"
    );
    assert_eq!(
        domain.translate(STACK_BASE),
        Some(old_stack),
        "exec-rb: old stack frame not restored"
    );
    assert!(
        domain.translate(0x40_2000).is_none(),
        "exec-rb: rejected segment left mapped"
    );
    assert_eq!(
        domain.charged(),
        before,
        "exec-rb: replacement frames not released"
    );
    assert!(domain.accounting_balanced(), "exec-rb: accounting unbalanced");
    // SAFETY: the restored frame is still owned by this domain.
    let restored = unsafe {
        core::slice::from_raw_parts(phys_to_virt(old_text) as *const u8, OLD_TEXT.len())
    };
    assert_eq!(restored, OLD_TEXT, "exec-rb: old image bytes changed");

    domain.destroy();
    assert_eq!(domain.charged(), 0, "exec-rb: teardown lost frames");
    println!("    exec-rb: ok (failed install restored the old image)");
}
