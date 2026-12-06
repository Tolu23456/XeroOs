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
