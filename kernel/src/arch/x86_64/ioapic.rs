//! The I/O APIC.
//!
//! The controller is MMIO: an index register at `+0` and a data window at
//! `+0x10`. Each redirection entry maps one GSI to a vector and a destination
//! local APIC. The page is mapped uncached at a fixed kernel virtual address,
//! next to the local APIC page.
//!
//! `init` only probes the controller. A route writes the destination high word
//! first, then installs the vector in the low word with the mask clear; masking
//! the entry before the destination is written keeps a half-programmed entry
//! from delivering an interrupt to the wrong CPU.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::memory::{map_page, KERNEL_BASE, WRITABLE};

/// QEMU q35 and most PC chipsets place the I/O APIC here. A full ACPI MADT
/// parse replaces this constant when device discovery lands.
const IOAPIC_PHYS: usize = 0xFEC0_0000;
/// One page after the local APIC mapping (`KERNEL_BASE + 0x4000_0000`).
const IOAPIC_VIRT: usize = KERNEL_BASE + 0x4000_1000;
const PAGE_CACHE_DISABLE: u64 = 1 << 4;

const REG_SEL: usize = 0x00;
const REG_WIN: usize = 0x10;
const REG_VERSION: u32 = 0x01;
const IOREDTBL: u32 = 0x10;

/// Highest usable GSI, or `u32::MAX` when no controller responded.
static MAX_GSI: AtomicU32 = AtomicU32::new(u32::MAX);

fn read(reg: u32) -> u32 {
    // SAFETY: the page is mapped uncached and the two registers are the
    // architectural I/O APIC interface.
    unsafe {
        core::ptr::write_volatile((IOAPIC_VIRT + REG_SEL) as *mut u32, reg);
        core::ptr::read_volatile((IOAPIC_VIRT + REG_WIN) as *const u32)
    }
}

fn write(reg: u32, value: u32) {
    // SAFETY: as above.
    unsafe {
        core::ptr::write_volatile((IOAPIC_VIRT + REG_SEL) as *mut u32, reg);
        core::ptr::write_volatile((IOAPIC_VIRT + REG_WIN) as *mut u32, value);
    }
}

/// Map the controller and record how many GSIs it has.
pub fn init() -> bool {
    map_page(IOAPIC_VIRT, IOAPIC_PHYS, WRITABLE | PAGE_CACHE_DISABLE);

    let version = read(REG_VERSION);
    if version == 0 || version == u32::MAX {
        return false;
    }
    let entries = (version >> 16) & 0xFF;
    if entries == 0 {
        return false;
    }
    MAX_GSI.store(entries - 1, Ordering::Release);
    true
}

/// Whether `init` found a controller.
#[allow(dead_code)] // Device discovery will ask before programming a route.
pub fn present() -> bool {
    MAX_GSI.load(Ordering::Acquire) != u32::MAX
}

/// Highest GSI the controller exposes.
pub fn max_gsi() -> u32 {
    MAX_GSI.load(Ordering::Acquire)
}

/// Program one redirection entry. Returns whether the read-back matched.
pub fn route(gsi: u32, vector: u8, apic_id: u32) -> bool {
    let max = MAX_GSI.load(Ordering::Acquire);
    if max == u32::MAX || gsi > max {
        return false;
    }

    let entry = IOREDTBL + gsi * 2;
    // Fixed delivery, physical destination, active-high, edge-triggered.
    write(entry, vector as u32 | (1 << 16));
    write(entry + 1, apic_id << 24);
    write(entry, vector as u32);

    let low = read(entry);
    low as u8 == vector && low & (1 << 16) == 0
}

/// Mask a line so a probe or a torn-down driver cannot receive it.
pub fn mask(gsi: u32) {
    let max = MAX_GSI.load(Ordering::Acquire);
    if max == u32::MAX || gsi > max {
        return;
    }
    let entry = IOREDTBL + gsi * 2;
    let low = read(entry);
    write(entry, low | (1 << 16));
}
