//! ACPI table discovery.
//!
//! Early boot finds the RSDP (through the multiboot config-table pointer or by
//! scanning the EBDA and BIOS ROM), walks the RSDT/XSDT to the MADT, and records
//! the enabled local APIC IDs plus the address of the first I/O APIC. The
//! scheduler and the interrupt controller no longer assume QEMU's default
//! layout: `smp` starts every CPU the firmware describes, and `ioapic` programs
//! the controller the firmware names.
//!
//! ACPI tables can live above the 1 GiB direct map, so the reader temporarily
//! maps the pages it needs into a scratch window in the unused upper half.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::memory::multiboot::MultibootInfo;
use crate::memory::{map_page, unmap_page, NX};
use crate::sync::SpinLock;

/// Enabled processor entries recorded from the MADT.
static APIC_IDS: [AtomicU32; crate::cpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; crate::cpu::MAX_CPUS];
static CPU_COUNT: AtomicU32 = AtomicU32::new(0);
/// Physical address of the first I/O APIC, or zero when the MADT has none.
static IOAPIC_ADDRESS: AtomicU32 = AtomicU32::new(0);
static IOAPIC_GSI_BASE: AtomicU32 = AtomicU32::new(0);

/// First PCIe ECAM region reported by the MCFG table.
static ECAM_BASE: AtomicU64 = AtomicU64::new(0);
static ECAM_SEGMENT: AtomicU32 = AtomicU32::new(0);
static ECAM_START_BUS: AtomicU32 = AtomicU32::new(0);
static ECAM_END_BUS: AtomicU32 = AtomicU32::new(0);

/// One function named by a DMAR device scope.
#[derive(Clone, Copy)]
pub struct DeviceScope {
    pub bus: u8,
    pub devfn: u8,
}

impl DeviceScope {
    const EMPTY: Self = Self { bus: 0, devfn: 0 };
}

/// Functions the DMAR device scopes say are behind the remapping unit.
pub const MAX_DMAR_SCOPES: usize = 64;

/// The first DMA remapping unit described by the DMAR table.
#[derive(Clone, Copy)]
struct DmarUnit {
    present: bool,
    base: usize,
    segment: u16,
    /// The unit translates every function on its segment, not just the scopes.
    include_all: bool,
    scope_count: usize,
    scopes: [DeviceScope; MAX_DMAR_SCOPES],
}

impl DmarUnit {
    const EMPTY: Self = Self {
        present: false,
        base: 0,
        segment: 0,
        include_all: false,
        scope_count: 0,
        scopes: [DeviceScope::EMPTY; MAX_DMAR_SCOPES],
    };
}

static DMAR: SpinLock<DmarUnit> = SpinLock::new(DmarUnit::EMPTY);

/// A page-aligned window above the direct map used to read firmware tables.
const WINDOW: usize = crate::memory::KERNEL_BASE + 0x5000_0000;
/// Largest mapping the reader accepts (256 KiB, far more than an ACPI table).
const WINDOW_MAX_PAGES: usize = 64;
static WINDOW_LOCK: SpinLock<()> = SpinLock::new(());

/// Discover ACPI tables from the multiboot info at `mbi_addr`.
///
/// Returns whether a MADT was found and parsed.
pub fn init(mbi_addr: u32) -> bool {
    // SAFETY: the boot stub hands `kernel_main` a valid multiboot info pointer.
    let config_table = unsafe { MultibootInfo::from_addr(mbi_addr) }.config_table as usize;

    let rsdp = if config_table != 0 && rsdp_valid(config_table) {
        config_table
    } else {
        match find_rsdp() {
            Some(addr) => addr,
            None => return false,
        }
    };

    let Some(root) = root_table(rsdp) else {
        return false;
    };
    // ACPI discovery runs before PCI, so the MCFG region is recorded here and
    // consumed by `pci::init`. A missing MCFG is not fatal.
    if let Some(mcfg) = find_table(root, b"MCFG") {
        parse_mcfg(mcfg);
    }
    // The DMAR names the remapping hardware and the functions behind it. It is
    // optional: a machine without an IOMMU boots with DMA unrestricted.
    if let Some(dmar) = find_table(root, b"DMAR") {
        parse_dmar(dmar);
    }
    match find_table(root, b"APIC") {
        Some(madt) => parse_madt(madt),
        None => false,
    }
}

/// Number of enabled CPUs the firmware reported.
pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Acquire) as usize
}

/// The local APIC ID of the `index`th enabled CPU.
pub fn cpu_apic_id(index: usize) -> Option<u32> {
    if index >= cpu_count() {
        return None;
    }
    Some(APIC_IDS[index].load(Ordering::Acquire))
}

/// Physical address of the first I/O APIC, if the MADT named one.
pub fn ioapic_address() -> Option<usize> {
    match IOAPIC_ADDRESS.load(Ordering::Acquire) {
        0 => None,
        address => Some(address as usize),
    }
}

/// First GSI handled by that I/O APIC.
pub fn ioapic_gsi_base() -> u32 {
    IOAPIC_GSI_BASE.load(Ordering::Acquire)
}

/// The first PCIe ECAM region: physical base, segment, first bus, last bus.
///
/// Returns `None` when the firmware supplied no MCFG table.
pub fn pcie_ecam() -> Option<(usize, u16, u8, u8)> {
    let base = ECAM_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    Some((
        base as usize,
        ECAM_SEGMENT.load(Ordering::Acquire) as u16,
        ECAM_START_BUS.load(Ordering::Acquire) as u8,
        ECAM_END_BUS.load(Ordering::Acquire) as u8,
    ))
}

/// The first DMA remapping unit: register base, PCI segment, and whether it
/// covers every function on that segment.
///
/// Returns `None` when the firmware supplied no DMAR table or no DRHD entry.
pub fn dmar_unit() -> Option<(usize, u16, bool)> {
    let unit = *DMAR.lock();
    if unit.present && unit.base != 0 {
        Some((unit.base, unit.segment, unit.include_all))
    } else {
        None
    }
}

/// Number of PCI functions the DMAR device scopes name.
pub fn dmar_scope_count() -> usize {
    DMAR.lock().scope_count
}

/// The `index`th PCI function named by a DMAR device scope.
pub fn dmar_scope(index: usize) -> Option<DeviceScope> {
    let unit = *DMAR.lock();
    if index < unit.scope_count {
        Some(unit.scopes[index])
    } else {
        None
    }
}

/// Whether the DMAR unit claims authority over one PCI function.
pub fn dmar_covers(bus: u8, devfn: u8) -> bool {
    let unit = *DMAR.lock();
    if !unit.present {
        return false;
    }
    if unit.include_all {
        return true;
    }
    unit.scopes[..unit.scope_count]
        .iter()
        .any(|scope| scope.bus == bus && scope.devfn == devfn)
}

/// Run `f` over a slice of physical memory, mapping it into the scratch window.
fn with_window<T>(phys: usize, len: usize, f: impl FnOnce(&[u8]) -> T) -> Option<T> {
    if len == 0 {
        return None;
    }
    let offset = phys & 0xFFF;
    let pages = offset.checked_add(len)?.div_ceil(4096);
    if pages > WINDOW_MAX_PAGES {
        return None;
    }
    let base = phys & !0xFFF;

    let _guard = WINDOW_LOCK.lock();
    for i in 0..pages {
        map_page(WINDOW + i * 4096, base + i * 4096, NX);
    }
    // SAFETY: the pages just mapped cover `phys` through `phys + len`.
    let bytes = unsafe { core::slice::from_raw_parts((WINDOW + offset) as *const u8, len) };
    let result = f(bytes);
    for i in 0..pages {
        unmap_page(WINDOW + i * 4096);
    }
    Some(result)
}

/// Sum of bytes is zero (mod 256) for a valid ACPI checksum.
fn checksum(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .fold(0u8, |sum, &byte| sum.wrapping_add(byte))
        == 0
}

fn rsdp_valid(phys: usize) -> bool {
    with_window(phys, 20, |bytes| {
        &bytes[..8] == b"RSD PTR " && checksum(&bytes[..20])
    })
    .unwrap_or(false)
}

/// Scan the EBDA and the BIOS ROM area for the RSDP signature.
fn find_rsdp() -> Option<usize> {
    // EBDA base lives in the BIOS data area at 0x40:0x0E.
    // SAFETY: 0x40E is the architectural EBDA segment pointer.
    let ebda = unsafe { core::ptr::read_volatile(0x40E as *const u16) } as usize * 16;
    if ebda >= 0x8000 && ebda < 0xA0000 {
        if let Some(addr) = scan_rsdp(ebda, 1024) {
            return Some(addr);
        }
    }
    scan_rsdp(0xE0000, 0x20000)
}

fn scan_rsdp(start: usize, len: usize) -> Option<usize> {
    with_window(start, len, |bytes| {
        if bytes.len() < 20 {
            return None;
        }
        for offset in (0..=bytes.len() - 20).step_by(16) {
            let candidate = &bytes[offset..offset + 20];
            if &candidate[..8] == b"RSD PTR " && checksum(candidate) {
                return Some(start + offset);
            }
        }
        None
    })
    .flatten()
}

/// Return the physical address of the RSDT (or XSDT on ACPI 2.0+) and the
/// size of its entries.
fn root_table(rsdp: usize) -> Option<(usize, usize)> {
    let (revision, rsdt) = with_window(rsdp, 20, |bytes| {
        let revision = bytes[15];
        let rsdt = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
        (revision, rsdt)
    })?;

    if revision >= 2 {
        if let Some((length, xsdt)) = with_window(rsdp, 36, |bytes| {
            let length =
                u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
            let xsdt = u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]) as usize;
            (length, xsdt)
        }) {
            if xsdt != 0
                && length >= 36
                && length <= WINDOW_MAX_PAGES * 4096
                && with_window(rsdp, length, |bytes| checksum(&bytes[..length])).unwrap_or(false)
            {
                return Some((xsdt, 8));
            }
        }
    }

    if rsdt == 0 {
        return None;
    }
    Some((rsdt, 4))
}

/// Walk the root table and return the first table with `signature`.
fn find_table((root, entry_size): (usize, usize), signature: &[u8; 4]) -> Option<usize> {
    let length = with_window(root, 36, |bytes| {
        (
            &bytes[..4] == b"RSDT" || &bytes[..4] == b"XSDT",
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize,
        )
    })?;
    if !length.0 || length.1 < 36 || length.1 > WINDOW_MAX_PAGES * 4096 {
        return None;
    }
    let total = length.1;

    let entries: Vec<usize> = with_window(root, total, |bytes| {
        let count = (bytes.len() - 36) / entry_size;
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let offset = 36 + i * entry_size;
            let address = if entry_size == 8 {
                u64::from_le_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                    bytes[offset + 4],
                    bytes[offset + 5],
                    bytes[offset + 6],
                    bytes[offset + 7],
                ]) as usize
            } else {
                u32::from_le_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ]) as usize
            };
            if address != 0 {
                entries.push(address);
            }
        }
        entries
    })?;

    entries.into_iter().find(|&address| {
        with_window(address, 4, |bytes| &bytes[..4] == signature).unwrap_or(false)
    })
}

/// Parse the MADT: enabled local APICs and the first I/O APIC.
fn parse_madt(phys: usize) -> bool {
    let length = match with_window(phys, 36, |bytes| {
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize
    }) {
        Some(length) if (44..=WINDOW_MAX_PAGES * 4096).contains(&length) => length,
        _ => return false,
    };

    let parsed = with_window(phys, length, |bytes| {
        if !checksum(&bytes[..length]) {
            return false;
        }

        let mut count = 0usize;
        let mut ioapic = 0u32;
        let mut gsi_base = 0u32;
        let mut offset = 44;
        while offset + 2 <= bytes.len() {
            let kind = bytes[offset];
            let entry_len = bytes[offset + 1] as usize;
            if entry_len < 2 || offset + entry_len > bytes.len() {
                break;
            }
            match kind {
                // Processor Local APIC: processor id, APIC id, flags.
                0 if entry_len >= 8 => {
                    let apic_id = bytes[offset + 3] as u32;
                    let flags = u32::from_le_bytes([
                        bytes[offset + 4],
                        bytes[offset + 5],
                        bytes[offset + 6],
                        bytes[offset + 7],
                    ]);
                    if flags & 1 != 0 && count < crate::cpu::MAX_CPUS {
                        APIC_IDS[count].store(apic_id, Ordering::Release);
                        count += 1;
                    }
                }
                // Processor Local x2APIC: reserved, 32-bit APIC id, flags.
                9 if entry_len >= 16 => {
                    let apic_id = u32::from_le_bytes([
                        bytes[offset + 4],
                        bytes[offset + 5],
                        bytes[offset + 6],
                        bytes[offset + 7],
                    ]);
                    let flags = u32::from_le_bytes([
                        bytes[offset + 8],
                        bytes[offset + 9],
                        bytes[offset + 10],
                        bytes[offset + 11],
                    ]);
                    if flags & 1 != 0 && count < crate::cpu::MAX_CPUS {
                        APIC_IDS[count].store(apic_id, Ordering::Release);
                        count += 1;
                    }
                }
                // I/O APIC: id, reserved, address, GSI base.
                1 if entry_len >= 12 && ioapic == 0 => {
                    ioapic = u32::from_le_bytes([
                        bytes[offset + 4],
                        bytes[offset + 5],
                        bytes[offset + 6],
                        bytes[offset + 7],
                    ]);
                    gsi_base = u32::from_le_bytes([
                        bytes[offset + 8],
                        bytes[offset + 9],
                        bytes[offset + 10],
                        bytes[offset + 11],
                    ]);
                }
                _ => {}
            }
            offset += entry_len;
        }

        CPU_COUNT.store(count as u32, Ordering::Release);
        IOAPIC_ADDRESS.store(ioapic, Ordering::Release);
        IOAPIC_GSI_BASE.store(gsi_base, Ordering::Release);
        count != 0
    });

    parsed.unwrap_or(false)
}

/// Parse the MCFG and record the first ECAM region.
fn parse_mcfg(phys: usize) -> bool {
    let length = match with_window(phys, 36, |bytes| {
        if &bytes[..4] != b"MCFG" {
            return 0;
        }
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize
    }) {
        Some(length) if (60..=WINDOW_MAX_PAGES * 4096).contains(&length) => length,
        _ => return false,
    };

    let parsed = with_window(phys, length, |bytes| {
        if !checksum(&bytes[..length]) {
            return None;
        }
        // The MCFG header is followed by eight reserved bytes; the first
        // configuration-space allocation starts at offset 44.
        let mut offset = 44;
        while offset + 16 <= bytes.len() {
            let base = u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]) as usize;
            let segment = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]) as u32;
            let start = bytes[offset + 10];
            let end = bytes[offset + 11];
            if base != 0 && start <= end {
                return Some((base, segment, start, end));
            }
            offset += 16;
        }
        None
    });

    match parsed {
        Some(Some((base, segment, start, end))) => {
            ECAM_BASE.store(base as u64, Ordering::Release);
            ECAM_SEGMENT.store(segment, Ordering::Release);
            ECAM_START_BUS.store(start as u32, Ordering::Release);
            ECAM_END_BUS.store(end as u32, Ordering::Release);
            true
        }
        _ => false,
    }
}

/// Parse the DMAR and record the first remapping unit plus its device scopes.
///
/// The table is a sequence of variable-length structures after the 48-byte
/// header. Only a DRHD (type 0) matters to the DMA-remapping driver: it names
/// the unit's register base, the PCI segment, and the functions it translates.
/// Scope entries for bridges (type 2) are ignored because firmware also emits
/// an endpoint scope for every function behind them; the IOAPIC scope (type 3)
/// belongs to interrupt remapping, which is not enabled yet.
fn parse_dmar(phys: usize) -> bool {
    let length = match with_window(phys, 48, |bytes| {
        if &bytes[..4] != b"DMAR" {
            return 0;
        }
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize
    }) {
        Some(length) if (48..=WINDOW_MAX_PAGES * 4096).contains(&length) => length,
        _ => return false,
    };

    let parsed = with_window(phys, length, |bytes| {
        if !checksum(&bytes[..length]) {
            return DmarUnit::EMPTY;
        }

        let mut unit = DmarUnit::EMPTY;
        let mut offset = 48;
        while offset + 4 <= length {
            let kind = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
            let size = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
            if size < 4 || offset + size > length {
                break;
            }
            if kind == 0 && size >= 16 && !unit.present {
                let flags = bytes[offset + 4];
                unit.base = u64::from_le_bytes([
                    bytes[offset + 8],
                    bytes[offset + 9],
                    bytes[offset + 10],
                    bytes[offset + 11],
                    bytes[offset + 12],
                    bytes[offset + 13],
                    bytes[offset + 14],
                    bytes[offset + 15],
                ]) as usize;
                unit.segment = u16::from_le_bytes([bytes[offset + 6], bytes[offset + 7]]);
                unit.include_all = flags & 1 != 0;
                unit.present = unit.base != 0;

                // Device scopes follow the fixed 16-byte DRHD body.
                let mut scope = offset + 16;
                while scope + 6 <= offset + size {
                    let kind = bytes[scope];
                    let len = bytes[scope + 1] as usize;
                    if len < 6 || scope + len > offset + size {
                        break;
                    }
                    // Type 1 is a PCI endpoint: one path entry, a bus and a
                    // device/function pair.
                    if kind == 1
                        && len >= 8
                        && unit.scope_count < MAX_DMAR_SCOPES
                    {
                        let bus = bytes[scope + 5];
                        let devfn = (bytes[scope + 6] & 0x1F) << 3 | (bytes[scope + 7] & 7);
                        unit.scopes[unit.scope_count] = DeviceScope { bus, devfn };
                        unit.scope_count += 1;
                    }
                    scope += len;
                }
            }
            offset += size;
        }
        unit
    });

    match parsed {
        Some(unit) if unit.present => {
            *DMAR.lock() = unit;
            true
        }
        _ => false,
    }
}
