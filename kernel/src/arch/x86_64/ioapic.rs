//! The I/O APIC.
//!
//! The controller is MMIO: an index register at `+0` and a data window at
//! `+0x10`. Each redirection entry maps one GSI to a vector and a destination
//! local APIC. The page is mapped uncached at a fixed kernel virtual address,
//! next to the local APIC page.
//!
//! The base address and first GSI come from the MADT (`crate::acpi`); the
//! legacy `0xFEC00000` is only a fallback for a machine with no ACPI.
//!
//! `init` only probes the controller. A route writes the destination high word
//! first, then installs the vector in the low word with the mask clear; masking
//! the entry before the destination is written keeps a half-programmed entry
//! from delivering an interrupt to the wrong CPU.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::memory::{map_page, KERNEL_BASE, WRITABLE, NX};
use crate::sync::SpinLock;

/// Legacy address of the first I/O APIC when the firmware describes none.
const IOAPIC_PHYS_FALLBACK: usize = 0xFEC0_0000;
/// One page after the local APIC mapping (`KERNEL_BASE + 0x4000_0000`).
const IOAPIC_VIRT: usize = KERNEL_BASE + 0x4000_1000;
const PAGE_CACHE_DISABLE: u64 = 1 << 4;

const REG_SEL: usize = 0x00;
const REG_WIN: usize = 0x10;
const REG_VERSION: u32 = 0x01;
const IOREDTBL: u32 = 0x10;

/// Highest usable GSI, or `u32::MAX` when no controller responded.
static MAX_GSI: AtomicU32 = AtomicU32::new(u32::MAX);
/// First GSI handled by the controller (normally zero).
static GSI_BASE: AtomicU32 = AtomicU32::new(0);

/// Serializes the index/data register pair.
///
/// The controller has one shared select register. Two CPUs programming
/// different redirection entries can otherwise interleave `SEL`/`WIN`, which
/// masks a revoked line or leaves a required line masked. The lock is held
/// across a whole select/data pair and across each redirection-entry
/// read-modify-write, so `mask` racing `unmask` on the same line cannot lose
/// one side's update.
static WINDOW: SpinLock<()> = SpinLock::new(());

/// One index/data register pair. The caller must hold [`WINDOW`].
fn read(reg: u32) -> u32 {
    // SAFETY: the page is mapped uncached and the two registers are the
    // architectural I/O APIC interface.
    unsafe {
        core::ptr::write_volatile((IOAPIC_VIRT + REG_SEL) as *mut u32, reg);
        core::ptr::read_volatile((IOAPIC_VIRT + REG_WIN) as *const u32)
    }
}

/// As [`read`]. The caller must hold [`WINDOW`].
fn write(reg: u32, value: u32) {
    // SAFETY: as above.
    unsafe {
        core::ptr::write_volatile((IOAPIC_VIRT + REG_SEL) as *mut u32, reg);
        core::ptr::write_volatile((IOAPIC_VIRT + REG_WIN) as *mut u32, value);
    }
}

/// Map the controller and record how many GSIs it has.
pub fn init() -> bool {
    let phys = crate::acpi::ioapic_address().unwrap_or(IOAPIC_PHYS_FALLBACK);
    map_page(IOAPIC_VIRT, phys, WRITABLE | PAGE_CACHE_DISABLE | NX);

    let _guard = WINDOW.lock();
    let version = read(REG_VERSION);
    if version == 0 || version == u32::MAX {
        return false;
    }
    let entries = (version >> 16) & 0xFF;
    if entries == 0 {
        return false;
    }
    GSI_BASE.store(crate::acpi::ioapic_gsi_base(), Ordering::Release);
    MAX_GSI.store(entries - 1, Ordering::Release);
    true
}

/// Redirection-entry index for `gsi`, or `None` when it is not on this
/// controller.
fn entry_for(gsi: u32) -> Option<u32> {
    let max = MAX_GSI.load(Ordering::Acquire);
    let base = GSI_BASE.load(Ordering::Acquire);
    if max == u32::MAX || gsi < base || gsi - base > max {
        return None;
    }
    Some(IOREDTBL + (gsi - base) * 2)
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
    let Some(entry) = entry_for(gsi) else {
        return false;
    };

    // Fixed delivery, physical destination, active-high, edge-triggered.
    let _guard = WINDOW.lock();
    write(entry, vector as u32 | (1 << 16));
    write(entry + 1, apic_id << 24);
    write(entry, vector as u32);

    let low = read(entry);
    low as u8 == vector && low & (1 << 16) == 0
}

/// Program one redirection entry but leave it masked.
///
/// A device grant owns the line and `irq::wait` unmasks it when a driver
/// blocks, so a device cannot deliver into a vector before a waiter exists.
pub fn route_masked(gsi: u32, vector: u8, apic_id: u32) -> bool {
    let Some(entry) = entry_for(gsi) else {
        return false;
    };

    // Mask with the new vector, then set the destination, so a half-programmed
    // entry cannot deliver to a CPU that is not the owner. Fixed delivery,
    // physical destination, active-high, level-triggered: PCI INTx is a level
    // line that stays asserted until the driver reads the device's ISR, so an
    // entry unmasked after the assertion must re-evaluate the current level
    // rather than wait for a new edge.
    let _guard = WINDOW.lock();
    write(entry, vector as u32 | (1 << 16) | (1 << 15));
    write(entry + 1, apic_id << 24);

    let low = read(entry);
    low as u8 == vector && low & (1 << 16) != 0
}

/// Unmask a redirection entry so the device can deliver.
pub fn unmask(gsi: u32) {
    let Some(entry) = entry_for(gsi) else {
        return;
    };
    let _guard = WINDOW.lock();
    let low = read(entry);
    write(entry, low & !(1 << 16));
}

/// Mask a line so a probe or a torn-down driver cannot receive it.
pub fn mask(gsi: u32) {
    let Some(entry) = entry_for(gsi) else {
        return;
    };
    let _guard = WINDOW.lock();
    let low = read(entry);
    write(entry, low | (1 << 16));
}
