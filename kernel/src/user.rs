//! Validated access to user memory.
//!
//! The kernel never dereferences a raw user pointer. A syscall first proves
//! that every page in the requested range is below `USER_TOP` and present in
//! the caller's domain with the `USER` bit; a write also needs `WRITABLE`.
//! Only then does `copy_from_user` touch the memory, and it does so with SMAP
//! temporarily disabled and interrupts off so a timer tick cannot inherit the
//! AC flag.

use crate::domain::Domain;
use crate::memory::{translate_flags_in, PRESENT, USER, WRITABLE};

/// Exclusive top of the low canonical half. Everything at or above this is
/// kernel space.
pub const USER_TOP: usize = 0x0000_8000_0000_0000;

/// The range is not fully mapped in the caller's domain.
pub const EFAULT: u64 = u64::MAX;
/// The request is malformed (for example, larger than the kernel buffer).
pub const EINVAL: u64 = u64::MAX - 1;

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

    let mut page = ptr & !0xFFF;
    while page < end {
        let Some((_, flags)) = translate_flags_in(domain.root(), page) else {
            return Err(EFAULT);
        };
        if flags & (PRESENT | USER) != (PRESENT | USER) {
            return Err(EFAULT);
        }
        if write && flags & WRITABLE == 0 {
            return Err(EFAULT);
        }
        page += 4096;
    }

    Ok(())
}

/// Validate a range against the calling thread's domain.
pub fn validate(ptr: usize, len: usize, write: bool) -> Result<(), u64> {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns its domain for its whole lifetime.
    unsafe { validate_in(&*domain, ptr, len, write) }
}

/// Copy `len` bytes from a validated user range into `buf`.
///
/// Returns the number of bytes copied, or `EFAULT`/`EINVAL`. Interrupts are
/// disabled only for the copy itself, so the console write that follows runs
/// with normal preemption.
pub fn copy_from_user(ptr: usize, len: usize, buf: &mut [u8]) -> Result<usize, u64> {
    if len > buf.len() {
        return Err(EINVAL);
    }
    validate(ptr, len, false)?;
    if len == 0 {
        return Ok(0);
    }

    let flags = crate::arch::x86_64::save_and_disable_interrupts();
    let smap = crate::arch::x86_64::smap_enabled();
    if smap {
        // SAFETY: SMAP is on and the range was just validated.
        unsafe { crate::arch::x86_64::stac() };
    }
    // SAFETY: every page in the range is present and user-accessible, and the
    // domain is single-threaded, so its tables cannot change under us.
    unsafe {
        core::ptr::copy_nonoverlapping(ptr as *const u8, buf.as_mut_ptr(), len);
    }
    if smap {
        // SAFETY: balances the STAC above.
        unsafe { crate::arch::x86_64::clac() };
    }
    // SAFETY: `flags` came from this CPU and we are back on the same stack.
    unsafe { crate::arch::x86_64::restore_interrupts(flags) };

    Ok(len)
}

/// Copy `buf` into a validated, writable user range.
///
/// Returns `EFAULT`/`EINVAL` on a rejected range. Interrupts are off only for
/// the copy, and `AC` is cleared before they come back on.
pub fn copy_to_user(ptr: usize, buf: &[u8]) -> Result<(), u64> {
    validate(ptr, buf.len(), true)?;
    if buf.is_empty() {
        return Ok(());
    }

    let flags = crate::arch::x86_64::save_and_disable_interrupts();
    let smap = crate::arch::x86_64::smap_enabled();
    if smap {
        // SAFETY: SMAP is on and the range was just validated as writable.
        unsafe { crate::arch::x86_64::stac() };
    }
    // SAFETY: every page in the range is present, user-accessible, and
    // writable; the domain is single-threaded, so its tables cannot change.
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), ptr as *mut u8, buf.len());
    }
    if smap {
        // SAFETY: balances the STAC above.
        unsafe { crate::arch::x86_64::clac() };
    }
    // SAFETY: `flags` came from this CPU and we are back on the same stack.
    unsafe { crate::arch::x86_64::restore_interrupts(flags) };

    Ok(())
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
