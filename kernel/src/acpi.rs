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
    /// True for a PCI sub-hierarchy scope (type 2): the bridge itself and every
    /// function on the buses below it, not just the named function.
    pub sub_hierarchy: bool,
}

impl DeviceScope {
    const EMPTY: Self = Self {
        bus: 0,
        devfn: 0,
        sub_hierarchy: false,
    };
}

/// Most remapping units the firmware description may contain.
pub const MAX_DMAR_UNITS: usize = 8;
/// Most device scopes recorded per unit.
pub const MAX_DMAR_SCOPES: usize = 64;

/// One DMA remapping unit described by the DMAR table.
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

/// Every DRHD in the DMAR, in table order.
#[derive(Clone, Copy)]
struct DmarTable {
    count: usize,
    units: [DmarUnit; MAX_DMAR_UNITS],
}

impl DmarTable {
    const EMPTY: Self = Self {
        count: 0,
        units: [DmarUnit::EMPTY; MAX_DMAR_UNITS],
    };
}

static DMAR: SpinLock<DmarTable> = SpinLock::new(DmarTable::EMPTY);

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

/// Number of DMA remapping units the DMAR describes.
pub fn dmar_unit_count() -> usize {
    DMAR.lock().count
}

/// The `index`th DMA remapping unit: register base, PCI segment, and whether it
/// covers every function on that segment.
pub fn dmar_unit(index: usize) -> Option<(usize, u16, bool)> {
    let table = *DMAR.lock();
    table
        .units
        .get(index)
        .filter(|unit| unit.present && unit.base != 0)
        .map(|unit| (unit.base, unit.segment, unit.include_all))
}

/// Number of PCI functions the `unit`th DMAR entry names.
pub fn dmar_scope_count(unit: usize) -> usize {
    let table = *DMAR.lock();
    table
        .units
        .get(unit)
        .filter(|unit| unit.present)
        .map(|unit| unit.scope_count)
        .unwrap_or(0)
}

/// The `index`th PCI function named by the `unit`th DMAR entry.
pub fn dmar_scope(unit: usize, index: usize) -> Option<DeviceScope> {
    let table = *DMAR.lock();
    let unit = table.units.get(unit).filter(|unit| unit.present)?;
    if index < unit.scope_count {
        Some(unit.scopes[index])
    } else {
        None
    }
}

/// The unit that claims authority over one function on PCI segment zero.
///
/// An explicit scope wins over the include-all flag, even when the include-all
/// unit appears earlier in the table: the DRHD that names a function (directly
/// or as part of a type-2 sub-hierarchy) is the one that translates it, and the
/// include-all unit covers only what no other unit claims. A sub-hierarchy
/// scope matches the named bridge and every function below it, found by walking
/// the bridge topology recorded during PCI discovery. Segment zero is the only
/// one the PCI scanner enumerates, so units on other segments are skipped here.
pub fn dmar_unit_for(bus: u8, devfn: u8) -> Option<usize> {
    let table = *DMAR.lock();

    for (index, unit) in table.units[..table.count].iter().enumerate() {
        if !unit.present || unit.segment != 0 {
            continue;
        }
        for scope in &unit.scopes[..unit.scope_count] {
            if scope.bus == bus && scope.devfn == devfn {
                return Some(index);
            }
            if scope.sub_hierarchy
                && crate::pci::is_under(scope.bus, scope.devfn, bus)
            {
                return Some(index);
            }
        }
    }

    table.units[..table.count]
        .iter()
        .position(|unit| unit.present && unit.segment == 0 && unit.include_all)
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
                    // This kernel drives the LAPIC through its xAPIC MMIO page
                    // and writes an 8-bit destination into the ICR. An ID that
                    // does not fit that field cannot be addressed without
                    // truncating onto another CPU, so refuse to publish the
                    // processor. `apic::bind_xapic` keeps every CPU in xAPIC
                    // mode; a platform that only offers wide x2APIC IDs is
                    // reported as a smaller CPU set instead of being
                    // misprogrammed.
                    if flags & 1 != 0
                        && apic_id <= u8::MAX as u32
                        && count < crate::cpu::MAX_CPUS
                    {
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

/// Parse the DMAR and record every remapping unit plus its device scopes.
///
/// The table is a sequence of variable-length structures after the 48-byte
/// header. Every DRHD (type 0) is recorded, in table order, so a machine with
/// more than one remapping unit can attach a function to the unit that actually
/// covers it. Device scopes of type 1 (PCI endpoint) and type 2 (PCI
/// sub-hierarchy) are kept; IOAPIC and MSI scopes belong to interrupt
/// remapping, which is not enabled yet.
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

    let parsed = with_window(phys, length, |bytes| parse_dmar_bytes(&bytes[..length]));
    match parsed {
        Some(table) if table.count != 0 => {
            *DMAR.lock() = table;
            true
        }
        _ => false,
    }
}

/// Parse a DMAR table image without touching the real one.
fn parse_dmar_bytes(bytes: &[u8]) -> DmarTable {
    let mut table = DmarTable::EMPTY;
    if bytes.len() < 48 || &bytes[..4] != b"DMAR" {
        return table;
    }
    let length = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if length < 48 || length > bytes.len() || !checksum(&bytes[..length]) {
        return table;
    }

    let mut offset = 48;
    while offset + 4 <= length {
        let kind = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let size = u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if size < 4 || offset + size > length {
            break;
        }
        if kind == 0 && size >= 16 && table.count < MAX_DMAR_UNITS {
            let mut unit = DmarUnit::EMPTY;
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
                let sub_hierarchy = match kind {
                    1 => false,
                    2 => true,
                    _ => {
                        scope += len;
                        continue;
                    }
                };
                if len >= 8 && unit.scope_count < MAX_DMAR_SCOPES {
                    let bus = bytes[scope + 5];
                    let devfn =
                        (bytes[scope + 6] & 0x1F) << 3 | (bytes[scope + 7] & 0x07);
                    unit.scopes[unit.scope_count] = DeviceScope {
                        bus,
                        devfn,
                        sub_hierarchy,
                    };
                    unit.scope_count += 1;
                }
                scope += len;
            }

            if unit.present {
                table.units[table.count] = unit;
                table.count += 1;
            }
        }
        offset += size;
    }
    table
}

/// Deterministic check of the multi-unit parser: two DRHDs, one endpoint scope,
/// one sub-hierarchy scope, one non-zero segment, and one include-all unit.
/// Builds a table image in memory and never touches the live DMAR.
pub fn dmar_parser_test() -> bool {
    let mut bytes = [0u8; 96];
    bytes[..4].copy_from_slice(b"DMAR");
    bytes[4..8].copy_from_slice(&(96u32).to_le_bytes());
    bytes[8] = 1; // revision

    // DRHD 1: segment 0, scopes only, two scopes.
    let offset = 48;
    bytes[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
    bytes[offset + 2..offset + 4].copy_from_slice(&32u16.to_le_bytes());
    bytes[offset + 4] = 0;
    bytes[offset + 6..offset + 8].copy_from_slice(&0u16.to_le_bytes());
    bytes[offset + 8..offset + 16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    // Endpoint 00:02.0 (devfn 0x10).
    let scope = offset + 16;
    bytes[scope] = 1;
    bytes[scope + 1] = 8;
    bytes[scope + 5] = 0;
    bytes[scope + 6] = 2;
    bytes[scope + 7] = 0;
    // Sub-hierarchy 00:01.0 (devfn 0x08).
    let scope = offset + 24;
    bytes[scope] = 2;
    bytes[scope + 1] = 8;
    bytes[scope + 5] = 0;
    bytes[scope + 6] = 1;
    bytes[scope + 7] = 0;

    // DRHD 2: segment 1, include-all, no scopes.
    let offset = 80;
    bytes[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
    bytes[offset + 2..offset + 4].copy_from_slice(&16u16.to_le_bytes());
    bytes[offset + 4] = 1;
    bytes[offset + 6..offset + 8].copy_from_slice(&1u16.to_le_bytes());
    bytes[offset + 8..offset + 16].copy_from_slice(&0xFED9_1000u64.to_le_bytes());

    let sum = bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    bytes[9] = 0u8.wrapping_sub(sum);

    let parsed = parse_dmar_bytes(&bytes);
    parsed.count == 2
        && parsed.units[0].present
        && parsed.units[0].base == 0xFED9_0000
        && !parsed.units[0].include_all
        && parsed.units[0].scope_count == 2
        && !parsed.units[0].scopes[0].sub_hierarchy
        && parsed.units[0].scopes[0].devfn == 0x10
        && parsed.units[0].scopes[1].sub_hierarchy
        && parsed.units[0].scopes[1].devfn == 0x08
        && parsed.units[1].include_all
        && parsed.units[1].base == 0xFED9_1000
        && parsed.units[1].segment == 1
}
