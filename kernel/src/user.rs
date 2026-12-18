//! Validated access to user memory.
//!
//! The kernel never dereferences a raw user pointer. A syscall first proves
//! that every page in the requested range is below `USER_TOP` and present in
//! the caller's domain with the `USER` bit; a write also needs `WRITABLE`.
//! Only then does `copy_from_user` touch the memory. The copy runs with the
//! paging lock held, SMAP temporarily disabled, and interrupts off (the lock
//! disables them), so a timer tick cannot inherit the AC flag.
//!
//! The paging lock is also the pin that makes the range stable across CPUs.
//! Capability revocation, soft-quota reclaim, and domain teardown all take it
//! before clearing a PTE, so a mapping validated under the lock cannot be
//! removed by another CPU before the copy finishes. Local interrupt disabling
//! alone would not provide that.

use crate::domain::Domain;
use crate::memory::{pages_have_flags, with_mapped_pages, PRESENT, USER, WRITABLE};

/// Exclusive top of the low canonical half. Everything at or above this is
/// kernel space.
pub const USER_TOP: usize = 0x0000_8000_0000_0000;

/// The range is not fully mapped in the caller's domain.
pub const EFAULT: u64 = u64::MAX;
/// The request is malformed (for example, larger than the kernel buffer).
pub const EINVAL: u64 = u64::MAX - 1;
/// The operation is not permitted for this caller or this address space, even
/// though the request itself is well formed. `fork` reports it for an address
/// space it cannot duplicate (a device BAR has no metadata to copy).
pub const EPERM: u64 = u64::MAX - 14;

/// Check that `[ptr, ptr + len)` is a user range in `domain` with the requested
/// access. A zero-length request is always valid.
pub fn validate_in(domain: &Domain, ptr: usize, len: usize, write: bool) -> Result<(), u64> {
    if len == 0 {
        return Ok(());
    }

    let Some(end) = ptr.checked_add(len) else {
        return Err(EFAULT);
    };
    if ptr < 0x1000 || end > USER_TOP {
        return Err(EFAULT);
    }

    let mut required = PRESENT | USER;
    if write {
        required |= WRITABLE;
    }
    // One paging-lock acquisition covers the whole range. A 40-byte message or
    // a syscall string used to take the lock once per page.
    if !pages_have_flags(domain.root(), ptr & !0xFFF, end, required) {
        return Err(EFAULT);
    }

    Ok(())
}

/// Validate a range against the calling thread's domain.
#[allow(dead_code)] // Convenience wrapper for a syscall that prechecks its buffer.
pub fn validate(ptr: usize, len: usize, write: bool) -> Result<(), u64> {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns its domain for its whole lifetime.
    unsafe { validate_in(&*domain, ptr, len, write) }
}

/// Copy `len` bytes from a validated user range into `buf`.
///
/// Returns the number of bytes copied, or `EFAULT`/`EINVAL`. The range is
/// validated again under the paging lock, which pins it for the whole copy: a
/// revocation on another CPU cannot remove a page between the check and the
/// access. A failed revalidation is reported as `EFAULT` rather than turning
/// into a supervisor-mode page fault.
pub fn copy_from_user(ptr: usize, len: usize, buf: &mut [u8]) -> Result<usize, u64> {
    if len > buf.len() {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns its domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let Some(end) = ptr.checked_add(len) else {
        return Err(EFAULT);
    };
    if ptr < 0x1000 || end > USER_TOP {
        return Err(EFAULT);
    }

    let copied = with_mapped_pages(domain.root(), ptr & !0xFFF, end, PRESENT | USER, || {
        let smap = crate::arch::x86_64::smap_enabled();
        if smap {
            // SAFETY: SMAP is on and every page was validated under the lock.
            unsafe { crate::arch::x86_64::stac() };
        }
        // SAFETY: the paging lock pins every page in the range as present and
        // user-accessible for the duration of the copy, and `buf` has room for
        // `len` bytes (checked above).
        unsafe {
            core::ptr::copy_nonoverlapping(ptr as *const u8, buf.as_mut_ptr(), len);
        }
        if smap {
            // SAFETY: balances the STAC above.
            unsafe { crate::arch::x86_64::clac() };
        }
    });

    match copied {
        Some(()) => Ok(len),
        None => Err(EFAULT),
    }
}

/// Copy `buf` into a validated, writable user range.
///
/// Returns `EFAULT` on a rejected range. The paging lock pins the range for the
/// whole write, and `AC` is cleared before the lock is released, so interrupts
/// cannot come back on with SMAP bypassed.
pub fn copy_to_user(ptr: usize, buf: &[u8]) -> Result<(), u64> {
    if buf.is_empty() {
        return Ok(());
    }
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns its domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let len = buf.len();
    let Some(end) = ptr.checked_add(len) else {
        return Err(EFAULT);
    };
    if ptr < 0x1000 || end > USER_TOP {
        return Err(EFAULT);
    }

    let copied = with_mapped_pages(
        domain.root(),
        ptr & !0xFFF,
        end,
        PRESENT | USER | WRITABLE,
        || {
            let smap = crate::arch::x86_64::smap_enabled();
            if smap {
                // SAFETY: SMAP is on and every page was validated writable.
                unsafe { crate::arch::x86_64::stac() };
            }
            // SAFETY: the paging lock pins every page in the range as present,
            // user-accessible, and writable for the duration of the copy.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), ptr as *mut u8, len);
            }
            if smap {
                // SAFETY: balances the STAC above.
                unsafe { crate::arch::x86_64::clac() };
            }
        },
    );

    match copied {
        Some(()) => Ok(()),
        None => Err(EFAULT),
    }
}

/// Deterministic checks of the range validator.
pub fn self_test() {
    let domain = crate::domain::Domain::with_address_space(20, "userptr", 64, 128)
        .expect("userptr: address space");
    const V: usize = 0x7000_0000;
    domain
        .map_region(V, 1, WRITABLE, true)
        .expect("userptr: region");

    assert!(validate_in(&domain, V, 16, false).is_ok(), "userptr: read");
    assert!(validate_in(&domain, V, 16, true).is_ok(), "userptr: write");
    assert!(
        validate_in(&domain, V + 4096, 1, false).is_err(),
        "userptr: unmapped page accepted"
    );
    assert!(
        validate_in(&domain, V, 4097, false).is_err(),
        "userptr: range crossed into an unmapped page"
    );
    assert!(
        validate_in(&domain, 0, 16, false).is_err(),
        "userptr: null page accepted"
    );
    assert!(
        validate_in(&domain, crate::memory::KERNEL_BASE + 0x10_0000, 16, false).is_err(),
        "userptr: kernel address accepted"
    );
    assert!(
        validate_in(&domain, usize::MAX - 8, 16, false).is_err(),
        "userptr: wrapping range accepted"
    );

    domain.destroy();
    println!("    userptr: ok");
}
