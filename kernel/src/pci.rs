//! PCIe configuration-space discovery over the ACPI MCFG ECAM window.
//!
//! The firmware describes an Enhanced Configuration Access Mechanism (ECAM)
//! region in the MCFG table. Each PCI function owns one 4 KiB page there, laid
//! out as `base + (bus - start_bus) << 20 + device << 15 + function << 12`.
//! The region is usually above the 1 GiB direct map, so a function's page is
//! mapped into a fixed kernel window for the duration of the read.
//!
//! Enumeration walks the buses reachable from the MCFG range, records the
//! vendor/device/class and BARs of every function, and follows PCI-to-PCI
//! bridges to the buses behind them. This is the discovery half of M8; BAR
//! mapping and device grants are the next increment.

use crate::memory::{map_page, unmap_page, KERNEL_BASE};
use crate::sync::SpinLock;

/// Devices the boot scan will remember.
pub const MAX_DEVICES: usize = 32;

/// A page unused by the ACPI reader (`0x5000_0000`), the APIC mappings, or the
/// kernel image.
const WINDOW: usize = KERNEL_BASE + 0x5100_0000;

/// One function's configuration header.
#[derive(Clone, Copy)]
pub struct Device {
    /// Bus, device, and function packed as `bus << 8 | device << 3 | function`.
    pub address: u16,
    pub vendor: u16,
    pub id: u16,
    /// Base class, subclass, and programming interface, packed driver-style.
    pub class: u32,
    /// Header type with the multifunction bit masked off.
    pub header: u8,
    pub bars: [u32; 6],
    pub irq_line: u8,
    pub irq_pin: u8,
}

impl Device {
    const EMPTY: Self = Self {
        address: 0,
        vendor: 0,
        id: 0,
        class: 0,
        header: 0,
        bars: [0; 6],
        irq_line: 0,
        irq_pin: 0,
    };

    pub fn bus(&self) -> u8 {
        (self.address >> 8) as u8
    }

    pub fn slot(&self) -> u8 {
        ((self.address >> 3) & 0x1F) as u8
    }

    pub fn function(&self) -> u8 {
        (self.address & 7) as u8
    }

    pub fn is_virtio(&self) -> bool {
        self.vendor == 0x1AF4
    }
}

#[derive(Clone, Copy)]
struct Table {
    devices: [Device; MAX_DEVICES],
    count: usize,
}

static TABLE: SpinLock<Table> = SpinLock::new(Table {
    devices: [Device::EMPTY; MAX_DEVICES],
    count: 0,
});

/// Serializes use of the single mapping window.
static WINDOW_LOCK: SpinLock<()> = SpinLock::new(());

struct Scanner {
    ecam: usize,
    start_bus: u8,
    end_bus: u8,
    visited: [bool; 256],
    table: Table,
}

struct Function {
    present: bool,
    device: Device,
    multifunction: bool,
    secondary_bus: u8,
}

impl Scanner {
    fn new(ecam: usize, start_bus: u8, end_bus: u8) -> Self {
        Self {
            ecam,
            start_bus,
            end_bus,
            visited: [false; 256],
            table: Table {
                devices: [Device::EMPTY; MAX_DEVICES],
                count: 0,
            },
        }
    }

    fn scan_bus(&mut self, bus: u8) {
        if self.visited[bus as usize] {
            return;
        }
        self.visited[bus as usize] = true;

        for slot in 0..32u8 {
            let mut function = 0u8;
            loop {
                let address = (bus as u16) << 8 | (slot as u16) << 3 | function as u16;
                let Some(info) = self.read_function(address) else {
                    break;
                };

                if !info.present {
                    if function == 0 {
                        break;
                    }
                } else {
                    if self.table.count < MAX_DEVICES {
                        self.table.devices[self.table.count] = info.device;
                        self.table.count += 1;
                    }
                    // A bridge's secondary bus is reachable even when the
                    // bridge itself is not a virtio device.
                    if info.device.header == 1
                        && info.secondary_bus >= self.start_bus
                        && info.secondary_bus <= self.end_bus
                    {
                        self.scan_bus(info.secondary_bus);
                    }
                }

                if function == 0 {
                    if !info.multifunction {
                        break;
                    }
                    function = 1;
                } else {
                    function += 1;
                    if function >= 8 {
                        break;
                    }
                }
            }
        }
    }

    fn read_function(&self, address: u16) -> Option<Function> {
        with_config(self.ecam, self.start_bus, self.end_bus, address, |cfg| {
            let vendor = u16_at(cfg, 0x00);
            if vendor == 0xFFFF {
                return Function {
                    present: false,
                    device: Device::EMPTY,
                    multifunction: false,
                    secondary_bus: 0,
                };
            }

            let header_type = cfg[0x0E];
            Function {
                present: true,
                device: Device {
                    address,
                    vendor,
                    id: u16_at(cfg, 0x02),
                    class: (u32_at(cfg, 0x08) >> 8) & 0x00FF_FFFF,
                    header: header_type & 0x7F,
                    bars: [
                        u32_at(cfg, 0x10),
                        u32_at(cfg, 0x14),
                        u32_at(cfg, 0x18),
                        u32_at(cfg, 0x1C),
                        u32_at(cfg, 0x20),
                        u32_at(cfg, 0x24),
                    ],
                    irq_line: cfg[0x3C],
                    irq_pin: cfg[0x3D],
                },
                multifunction: header_type & 0x80 != 0,
                secondary_bus: cfg[0x19],
            }
        })
    }
}

/// Discover the ECAM region and enumerate every function behind it.
///
/// Returns whether at least one device was found. Called once on the BSP,
/// before SMP and before any driver can race the mapping window.
pub fn init() -> bool {
    let Some((ecam, segment, start_bus, end_bus)) = crate::acpi::pcie_ecam() else {
        return false;
    };
    if segment != 0 || start_bus > end_bus {
        return false;
    }

    let mut scanner = Scanner::new(ecam, start_bus, end_bus);
    scanner.scan_bus(start_bus);
    let count = scanner.table.count;
    *TABLE.lock() = scanner.table;
    count > 0
}

/// Number of functions recorded by the boot scan.
pub fn count() -> usize {
    TABLE.lock().count
}

/// The `index`th recorded function.
pub fn device(index: usize) -> Option<Device> {
    let table = TABLE.lock();
    if index < table.count {
        Some(table.devices[index])
    } else {
        None
    }
}

/// Physical ECAM base and the bus range it covers.
pub fn ecam() -> Option<(usize, u8, u8)> {
    crate::acpi::pcie_ecam().map(|(base, _, start, end)| (base, start, end))
}

/// Print the scan result and the first few functions.
pub fn self_test() -> bool {
    let table = *TABLE.lock();
    let Some((base, start, end)) = ecam() else {
        println!("  pci             : no ECAM (no MCFG)");
        return false;
    };
    if table.count == 0 {
        println!("  pci             : FAIL (no devices)");
        return false;
    }

    println!(
        "  pci             : ok ({} devices, ecam {base:#x}, bus {start}-{end})",
        count()
    );
    for index in 0..count().min(8) {
        let Some(device) = device(index) else {
            break;
        };
        println!(
            "    pci dev       : {:02x}:{:02x}.{} {:04x}:{:04x} class {:06x} bar0 {:#010x} irq {}/{}{}",
            device.bus(),
            device.slot(),
            device.function(),
            device.vendor,
            device.id,
            device.class,
            device.bars[0],
            device.irq_line,
            device.irq_pin,
            if device.is_virtio() { " virtio" } else { "" }
        );
    }
    true
}

/// Read one function's configuration page through the scratch window.
fn with_config<T>(
    ecam: usize,
    start_bus: u8,
    end_bus: u8,
    address: u16,
    f: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    let bus = (address >> 8) as usize;
    if bus < start_bus as usize || bus > end_bus as usize {
        return None;
    }
    let slot = ((address >> 3) & 0x1F) as usize;
    let function = (address & 7) as usize;
    let phys = ecam + ((bus - start_bus as usize) << 20) + (slot << 15) + (function << 12);

    let _guard = WINDOW_LOCK.lock();
    map_page(WINDOW, phys, 0);
    // SAFETY: `WINDOW` now maps this function's complete 4 KiB ECAM page.
    let bytes = unsafe { core::slice::from_raw_parts(WINDOW as *const u8, 4096) };
    let result = f(bytes);
    unmap_page(WINDOW);
    Some(result)
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
