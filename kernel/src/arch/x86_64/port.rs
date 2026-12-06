//! Raw x86 port I/O. Every function here is `unsafe`: the caller must know
//! that the port belongs to it and that the access is legal for the device.

use core::arch::asm;

/// Write a byte to an I/O port.
///
/// # Safety
/// The caller must own `port` and the write must be legal for the device.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Read a byte from an I/O port.
///
/// # Safety
/// The caller must own `port` and the read must be legal for the device.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Read a 32-bit word from an I/O port.
///
/// # Safety
/// The caller must own `port` and the read must be legal for the device.
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "in eax, dx",
            out("eax") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}
