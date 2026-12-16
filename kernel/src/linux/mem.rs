//! Linux memory syscalls: `write` to a console, `brk`, `mmap`, and `munmap`.
//!
//! Every page these calls add is allocated through the domain, so a Linux
//! program lives inside exactly the same frame budget as a native one. A
//! mapping is never reclaimed under pressure: the heap and anonymous memory are
//! state, not cache, so the hard cap is the only limit and a program that
//! reaches it gets `ENOMEM` from `brk` or `mmap` instead of a page that
//! silently loses its contents.

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::domain::Domain;
use crate::memory::{NX, WRITABLE};

use super::abi;
use super::layout;

/// Largest block `write` copies through the kernel's bounce buffer.
const WRITE_CHUNK: usize = 256;

/// `write(fd, buf, len)` on the console.
///
/// Descriptors 0, 1, and 2 all name the console in the personality's first
/// stage: a terminal accepts writes on any of them, and a program that writes
/// to the wrong one still prints, which is what the console is for. A
/// descriptor the program opened as a file is handled by the file syscalls, not
/// here.
pub fn write(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let fd = frame.rdi;
    let ptr = frame.rsi as usize;
    let len = frame.rdx as usize;
    if fd > 2 {
        return abi::errno::fail(abi::errno::EBADF) as u64;
    }
    if len == 0 {
        return 0;
    }
    // The whole range must be readable before anything reaches the console, so
    // a bad pointer cannot print half a message and then fail.
    if let Err(code) = crate::user::validate_in(domain, ptr, len, false) {
        return super::fail(code);
    }

    let mut buf = [0u8; WRITE_CHUNK];
    let mut written = 0;
    while written < len {
        let chunk = (len - written).min(WRITE_CHUNK);
        match crate::user::copy_from_user(ptr + written, chunk, &mut buf[..chunk]) {
            Ok(n) => {
                crate::console::write_bytes(&buf[..n]);
                written += n;
            }
            Err(code) => return super::fail(code),
        }
    }
    written as u64
}

/// `brk(addr)`.
///
/// Reports the current break when `addr` is zero, moves it up by mapping whole
/// pages, and moves it down by releasing the runs a shrink no longer needs. A
/// growth that would exhaust the domain's frames leaves the break where it was
/// and returns the old value, which is how a program detects `ENOMEM` from the
/// call: it compares the answer with the address it asked for.
pub fn brk(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let requested = frame.rdi as usize;
    let mut state = domain.linux_state();

    if requested == 0 || requested < state.brk_base || requested > state.mmap_top {
        return state.brk_end as u64;
    }

    let newer = (requested + 0xFFF) & !0xFFF;
    if newer > state.brk_mapped {
        let pages = (newer - state.brk_mapped) / 0x1000;
        // Pinned: the heap is program state. Reclaim must not take a page the
        // program still believes it owns.
        let start = state.brk_mapped;
        if domain
            .map_region(start, pages, WRITABLE | NX, true)
            .is_none()
        {
            return state.brk_end as u64;
        }
        state.brk_runs.push((start, pages));
        state.brk_mapped = newer;
    } else if newer < state.brk_mapped {
        // Release only whole runs. A shrink that stops inside a run leaves the
        // rest mapped: the program cannot see the difference, and splitting a
        // region would cost more bookkeeping than the page is worth.
        while let Some(&(base, pages)) = state.brk_runs.last() {
            if base < newer {
                break;
            }
            domain.release_region(base, pages);
            state.brk_runs.pop();
        }
        if let Some(&(base, _)) = state.brk_runs.last() {
            state.brk_mapped = newer.max(base);
        } else {
            state.brk_mapped = state.brk_base;
        }
    }
    state.brk_end = requested;
    requested as u64
}

/// `mmap(addr, len, prot, flags, fd, offset)` for anonymous private memory.
///
/// A file mapping needs a file object behind the descriptor, which the
/// descriptor table gains in the next stage; until then a call that names a
/// descriptor is `ENODEV` rather than a mapping of something else.
pub fn mmap(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    const MAP_SHARED: u64 = abi::mmap::MAP_SHARED;
    const MAP_PRIVATE: u64 = abi::mmap::MAP_PRIVATE;
    const MAP_FIXED: u64 = abi::mmap::MAP_FIXED;
    const MAP_ANONYMOUS: u64 = abi::mmap::MAP_ANONYMOUS;

    let hint = frame.rdi as usize;
    let length = frame.rsi as usize;
    let prot = frame.rdx;
    let flags = frame.r10;
    let fd = frame.r8 as i64;
    let offset = frame.r9;

    if length == 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    let pages = (length + 0xFFF) / 0x1000;
    if pages == 0 || pages > layout::MAX_MAP_PAGES {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
    }
    if flags & MAP_ANONYMOUS == 0 {
        return abi::errno::fail(abi::errno::ENODEV) as u64;
    }
    if flags & MAP_SHARED != 0 && flags & MAP_PRIVATE != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    if fd != -1 {
        return abi::errno::fail(abi::errno::ENODEV) as u64;
    }
    if offset != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }

    let mut page_flags = 0;
    if prot & abi::mmap::PROT_WRITE != 0 {
        page_flags |= WRITABLE;
    }
    if prot & abi::mmap::PROT_EXEC == 0 {
        page_flags |= NX;
    }
    // W^X is a kernel rule, not a convention: no mapping is both.
    if prot & abi::mmap::PROT_WRITE != 0 && prot & abi::mmap::PROT_EXEC != 0 {
        return abi::errno::fail(abi::errno::EACCES) as u64;
    }

    let mut state = domain.linux_state();
    let fixed = flags & MAP_FIXED != 0;
    let base = if fixed {
        if hint == 0 || hint & 0xFFF != 0 || hint < layout::MMAP_FLOOR || hint > state.mmap_top {
            return abi::errno::fail(abi::errno::EINVAL) as u64;
        }
        if !range_free(domain, hint, pages) {
            return abi::errno::fail(abi::errno::EEXIST) as u64;
        }
        hint
    } else if hint != 0
        && hint & 0xFFF == 0
        && hint >= layout::MMAP_FLOOR
        && hint.saturating_add(pages * 0x1000) <= state.mmap_top + 0x1000
        && range_free(domain, hint, pages)
    {
        hint
    } else {
        match find_free(domain, &state, pages) {
            Some(base) => base,
            None => return abi::errno::fail(abi::errno::ENOMEM) as u64,
        }
    };

    if domain
        .map_region(base, pages, page_flags, true)
        .is_none()
    {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
    }
    if base < state.mmap_top {
        state.mmap_top = base;
    }
    base as u64
}

/// `munmap(addr, len)`.
///
/// The address must be page-aligned and the length is rounded up, exactly as
/// Linux specifies. A range that covers several separately mapped runs is
/// released page by page, so a program may unmap across a boundary it did not
/// create.
pub fn munmap(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let addr = frame.rdi as usize;
    let length = frame.rsi as usize;
    if addr & 0xFFF != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    if length == 0 {
        return 0;
    }
    let pages = length / 0x1000 + usize::from(length % 0x1000 != 0);

    let mut released = 0;
    while released < pages {
        let remaining = pages - released;
        let virt = addr + released * 0x1000;
        if domain.release_region(virt, remaining) {
            released = pages;
        } else if domain.release_region(virt, 1) {
            released += 1;
        } else {
            // Not a region: already unmapped, or never mapped. Linux accepts a
            // partial or empty range, so skip the page and keep going.
            released += 1;
        }
    }
    0
}

/// Whether every page of `base..base+pages` is unclaimed.
fn range_free(domain: &Domain, base: usize, pages: usize) -> bool {
    if domain.mapping_overlaps(base, pages) {
        return false;
    }
    (0..pages).all(|index| domain.translate(base + index * 0x1000).is_none())
}

/// Find the highest free run of `pages` below the allocator's ceiling.
fn find_free(
    domain: &Domain,
    state: &super::State,
    pages: usize,
) -> Option<usize> {
    let span = pages.checked_mul(0x1000)?;
    let mut top = state.mmap_top;
    while top >= layout::MMAP_FLOOR {
        let Some(base) = top.checked_sub(span) else {
            return None;
        };
        if base < layout::MMAP_FLOOR {
            return None;
        }
        if range_free(domain, base, pages) {
            return Some(base);
        }
        top = base;
    }
    None
}
