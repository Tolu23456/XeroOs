pub mod apic;
pub mod context;
pub mod gdt;
pub mod interrupts;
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

/// Flush non-global TLB entries by reloading CR3.
pub fn reload_cr3() {
    // SAFETY: reloading the current root only invalidates TLB entries.
    unsafe {
        write_cr3(read_cr3());
    }
}

/// Invalidate the TLB entry for one page.
pub fn invlpg(virt: u64) {
    // SAFETY: invalidating a TLB entry is always valid at CPL0.
    unsafe {
        asm!("invlpg [{}]", in(reg) virt, options(nomem, nostack, preserves_flags));
    }
}

/// Read the time-stamp counter. Not serializing; use it around long intervals.
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is always available on x86_64 and has no side effects.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Read the faulting address of the most recent page fault.
pub fn read_cr2() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Read RFLAGS and disable maskable interrupts. The returned value can be
/// handed to `restore_interrupts`.
#[must_use]
pub fn save_and_disable_interrupts() -> u64 {
    let flags: u64;
    // SAFETY: pushing and popping RFLAGS is balanced, and clearing IF at CPL0
    // is always legal.
    unsafe {
        asm!("pushfq", "pop {}", "cli", out(reg) flags, options(nomem));
    }
    flags
}

/// Restore RFLAGS saved by `save_and_disable_interrupts`.
///
/// # Safety
/// `flags` must come from a previous `save_and_disable_interrupts` on the same
/// CPU and the caller must not be in a context where re-enabling interrupts is
/// unsafe (for example, inside an interrupt gate before `iretq`).
pub unsafe fn restore_interrupts(flags: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("push {}", "popfq", in(reg) flags, options(nomem));
    }
}

/// Enable maskable interrupts.
pub fn enable_interrupts() {
    // SAFETY: the IDT must be loaded before this is called.
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Disable maskable interrupts.
pub fn disable_interrupts() {
    // SAFETY: clearing IF is always valid at CPL0.
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Read a model-specific register.
///
/// # Safety
/// The caller must know that `msr` is valid on this CPU and safe to read.
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Write a model-specific register.
///
/// # Safety
/// The caller must know that `msr` is valid on this CPU and that `value` is a
/// legal value for it.
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}
