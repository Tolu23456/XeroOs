//! Linux memory syscalls: `brk`, `mmap`, `munmap`, and `mprotect`.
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

    let Some(newer) = requested.checked_add(0xFFF).map(|end| end & !0xFFF) else {
        return state.brk_end as u64;
    };
    if newer < state.brk_base || newer > state.mmap_top {
        return state.brk_end as u64;
    }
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
    const MAP_FIXED_NOREPLACE: u64 = abi::mmap::MAP_FIXED_NOREPLACE;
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
    // Reject oversized requests before rounding: `length + 0xFFF` would wrap
    // for a length near `usize::MAX` and turn an enormous request into a
    // one-page mapping.
    let max_bytes = match layout::MAX_MAP_PAGES.checked_mul(0x1000) {
        Some(bytes) => bytes,
        None => return abi::errno::fail(abi::errno::ENOMEM) as u64,
    };
    if length > max_bytes {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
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
    let noreplace = flags & MAP_FIXED_NOREPLACE != 0;
    if flags & MAP_FIXED != 0 && noreplace {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    let fixed = flags & MAP_FIXED != 0 || noreplace;
    let span = match pages.checked_mul(0x1000) {
        Some(span) => span,
        None => return abi::errno::fail(abi::errno::ENOMEM) as u64,
    };
    let ceiling = match layout::MMAP_TOP.checked_add(0x1000) {
        Some(end) => end,
        None => return abi::errno::fail(abi::errno::ENOMEM) as u64,
    };
    let base = if fixed {
        if hint == 0
            || hint & 0xFFF != 0
            || hint < layout::MMAP_FLOOR
            || hint > state.mmap_top
            || hint.checked_add(span).map_or(true, |end| end > ceiling)
        {
            return abi::errno::fail(abi::errno::EINVAL) as u64;
        }
        if !range_free(domain, hint, pages) {
            return abi::errno::fail(abi::errno::EEXIST) as u64;
        }
        hint
    } else if hint != 0
        && hint & 0xFFF == 0
        && hint >= layout::MMAP_FLOOR
        && hint.checked_add(span).map_or(false, |end| end <= ceiling)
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

/// `mprotect(addr, len, prot)`.
///
/// The range must be page-aligned, non-empty, and entirely mapped: a hole is
/// `ENOMEM`, as Linux reports it, because leaving part of a run at its old
/// permission would make what a program may do with a buffer depend on where
/// the run happened to start. `W^X` is enforced here exactly as in `mmap`: a
/// request for write and execute together is `EACCES`, never a page that is
/// both.
///
/// One permission cannot be taken away on this hardware: a user page is
/// always readable, because there is no read-disable bit below supervisor
/// level. `PROT_READ` therefore changes nothing, and `PROT_NONE` yields a
/// read-only, non-executable page rather than an inaccessible one — the same
/// thing this kernel's `mmap(PROT_NONE)` already yields. A program that uses
/// `PROT_NONE` as a guard still faults on a write to it.
pub fn mprotect(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let addr = frame.rdi as usize;
    let length = frame.rsi as usize;
    let prot = frame.rdx;

    if addr & 0xFFF != 0 || length == 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    const PROT_MASK: u64 =
        abi::mmap::PROT_READ | abi::mmap::PROT_WRITE | abi::mmap::PROT_EXEC;
    if prot & !PROT_MASK != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    if prot & abi::mmap::PROT_WRITE != 0 && prot & abi::mmap::PROT_EXEC != 0 {
        return abi::errno::fail(abi::errno::EACCES) as u64;
    }
    let Some(max_bytes) = layout::MAX_MAP_PAGES.checked_mul(0x1000) else {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
    };
    if length > max_bytes {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
    }
    let pages = length / 0x1000 + usize::from(length % 0x1000 != 0);
    if pages == 0 || pages > layout::MAX_MAP_PAGES {
        return abi::errno::fail(abi::errno::ENOMEM) as u64;
    }

    let mut flags = 0;
    if prot & abi::mmap::PROT_WRITE != 0 {
        flags |= WRITABLE;
    }
    if prot & abi::mmap::PROT_EXEC == 0 {
        flags |= NX;
    }

    match domain.protect_region(addr, pages, flags) {
        Ok(()) => 0,
        Err(code) => abi::errno::fail(super::errno(code)) as u64,
    }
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
    // Bound the walk and every address computed inside it. The per-domain
    // frame budget is far below this cap; the limit exists so an enormous
    // length cannot wrap `addr + released * 0x1000` or spin the kernel.
    if pages > layout::MAX_MAP_PAGES || addr >= crate::user::USER_TOP {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    let Some(span) = pages.checked_mul(0x1000) else {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    };
    if addr.checked_add(span).map_or(true, |end| end > crate::user::USER_TOP) {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }

    let mut released = 0;
    while released < pages {
        let remaining = pages - released;
        let Some(virt) = addr.checked_add(released * 0x1000) else {
            break;
        };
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
