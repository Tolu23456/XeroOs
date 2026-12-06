pub mod port;

use core::arch::asm;

/// Halt the CPU until the next interrupt, forever.
pub fn halt_loop() -> ! {
    loop {
        // SAFETY: `hlt` is always valid at CPL0; it cannot corrupt state.
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

/// Read the current page-table root (CR3).
pub fn read_cr3() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Install a new page-table root.
///
/// # Safety
/// `value` must be the physical address of a valid, 4 KiB-aligned PML4 that
/// maps the currently executing code and stack.
pub unsafe fn write_cr3(value: u64) {
    // SAFETY: the caller guarantees the new table is usable.
    unsafe {
        asm!("mov cr3, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// Invalidate the TLB entry for one page.
pub fn invlpg(virt: u64) {
    // SAFETY: invalidating a TLB entry is always valid at CPL0.
    unsafe {
        asm!("invlpg [{}]", in(reg) virt, options(nomem, nostack, preserves_flags));
    }
}
