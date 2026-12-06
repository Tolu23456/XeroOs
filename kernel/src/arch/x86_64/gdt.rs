//! Kernel GDT.
//!
//! The boot stub and the AP trampoline each install a temporary GDT in low
//! memory. Once the kernel runs from the higher half it installs this GDT, so
//! interrupt delivery and segment reloads no longer depend on the identity map.

use core::arch::{asm, global_asm};

/// 0x00 null, 0x08 64-bit code, 0x10 data, 0x18 32-bit code (bring-up only).
static GDT: [u64; 4] = [
    0,
    0x00AF_9A00_0000_FFFF,
    0x00CF_9200_0000_FFFF,
    0x00CF_9A00_0000_FFFF,
];

#[repr(C, packed)]
struct Pointer {
    limit: u16,
    base: u64,
}

// Reload CS through a far return so the new GDT's code descriptor is actually
// in effect. A far return is the only way to load CS from CPL0; `ljmp` cannot
// take a 64-bit absolute target. The helper preserves the caller's stack: it
// pushes a return target, far-returns to it, and that target does a plain
// `ret` back to the caller.
global_asm!(
    ".pushsection .text",
    ".global xero_reload_cs",
    ".type xero_reload_cs, @function",
    "xero_reload_cs:",
    "push 0x08",
    "lea rax, [rip + 1f]",
    "push rax",
    "retfq",
    "1:",
    "ret",
    ".size xero_reload_cs, . - xero_reload_cs",
    ".popsection",
);

extern "C" {
    fn xero_reload_cs();
}

/// Install the higher-half GDT on this CPU. Call before enabling interrupts and
/// before setting the GS base (loading the data segments clears FS/GS bases).
pub fn load() {
    let pointer = Pointer {
        limit: (core::mem::size_of::<[u64; 4]>() - 1) as u16,
        base: core::ptr::addr_of!(GDT) as u64,
    };

    // SAFETY: `pointer` describes the static GDT, the reloaded selectors are
    // defined in it, and `xero_reload_cs` only changes CS to selector 0x08.
    unsafe {
        asm!(
            "lgdt [{}]",
            in(reg) &pointer,
            options(readonly, nostack, preserves_flags)
        );
        xero_reload_cs();
        asm!(
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "mov fs, ax",
            "mov gs, ax",
            out("ax") _,
            options(nostack, preserves_flags)
        );
    }
}
