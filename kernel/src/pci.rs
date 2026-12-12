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

/// One decoded base address register.
///
/// `size` is the number of bytes the BAR claims, derived by writing all ones
/// and reading the mask back. I/O BARs are recorded but not grantable: this
/// kernel maps only memory-mapped device ranges.
#[derive(Clone, Copy)]
pub struct Bar {
    pub base: u64,
    pub size: u64,
    pub is_io: bool,
    pub is_64: bool,
    pub prefetchable: bool,
}

impl Bar {
    pub const EMPTY: Self = Self {
        base: 0,
        size: 0,
        is_io: false,
        is_64: false,
        prefetchable: false,
    };

    /// Whether this BAR names a memory range a driver may map.
    ///
    /// Rejects I/O BARs, unassigned BARs (`base == 0`), and a size that is not
    /// a page-aligned power of two, which would make the mapping bounds
    /// meaningless.
    pub fn is_mmio(&self) -> bool {
        !self.is_io
            && self.base != 0
            && self.base & (self.size.wrapping_sub(1)) == 0
            && self.base.checked_add(self.size).is_some()
            && self.size >= 4096
            // A real BAR is at most a few GiB. Rejecting a mis-sized 64-bit
            // probe here keeps a bogus size from turning into millions of PTE
            // insertions.
            && self.size <= (1 << 32)
            && self.size.is_power_of_two()
    }
}

/// One vendor-specific capability of a virtio function.
///
/// Modern virtio-pci locates its register blocks through the PCI capability
/// list instead of fixed offsets: `bar` and `offset` place the block inside a
/// BAR the driver already maps, and the notify block adds a per-queue
/// multiplier. Parsing this keeps the driver portable across functions that
/// pack the blocks differently.
#[derive(Clone, Copy)]
pub struct VirtioCap {
    pub config_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    /// Doorbell stride, meaningful only for the notify capability.
    pub multiplier: u32,
}

impl VirtioCap {
    pub const EMPTY: Self = Self {
        config_type: 0,
        bar: 0,
        offset: 0,
        length: 0,
        multiplier: 0,
    };
}

/// Configuration types defined by the virtio PCI specification.
pub const VIRTIO_CAP_COMMON: u8 = 1;
pub const VIRTIO_CAP_NOTIFY: u8 = 2;
pub const VIRTIO_CAP_ISR: u8 = 3;
pub const VIRTIO_CAP_DEVICE: u8 = 4;

pub const MAX_VIRTIO_CAPS: usize = 8;

/// The virtio capabilities found on one function, in list order.
#[derive(Clone, Copy)]
pub struct VirtioCaps {
    caps: [VirtioCap; MAX_VIRTIO_CAPS],
    count: u8,
}

impl VirtioCaps {
    pub const EMPTY: Self = Self {
        caps: [VirtioCap::EMPTY; MAX_VIRTIO_CAPS],
        count: 0,
    };

    pub fn iter(&self) -> impl Iterator<Item = &VirtioCap> {
        self.caps[..self.count as usize].iter()
    }

    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// First capability of `config_type`, if present.
    pub fn find(&self, config_type: u8) -> Option<VirtioCap> {
        self.iter().copied().find(|cap| cap.config_type == config_type)
    }
}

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
    /// Decoded BAR geometry; `bars` keeps the raw values for logging.
    pub mmio: [Bar; 6],
    pub irq_line: u8,
    pub irq_pin: u8,
}

impl Device {
    pub(crate) const EMPTY: Self = Self {
        address: 0,
        vendor: 0,
        id: 0,
        class: 0,
        header: 0,
        bars: [0; 6],
        mmio: [Bar::EMPTY; 6],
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

/// The bridge a bus hangs off: the PCI function whose secondary bus is that
/// bus. The root bus has no upstream bridge. This is what lets a DMAR
/// sub-hierarchy scope (type 2) claim every function below a bridge rather than
/// only functions the firmware also lists individually.
#[derive(Clone, Copy)]
struct Upstream {
    bus: u8,
    devfn: u8,
    present: bool,
}

impl Upstream {
    const EMPTY: Self = Self {
        bus: 0,
        devfn: 0,
        present: false,
    };
}

#[derive(Clone, Copy)]
struct Table {
    devices: [Device; MAX_DEVICES],
    count: usize,
    upstream: [Upstream; 256],
}

static TABLE: SpinLock<Table> = SpinLock::new(Table {
    devices: [Device::EMPTY; MAX_DEVICES],
    count: 0,
    upstream: [Upstream::EMPTY; 256],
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
                upstream: [Upstream::EMPTY; 256],
            },
        }
    }

    fn scan_bus(&mut self, bus: u8, bridge: Option<(u8, u8)>) {
        if self.visited[bus as usize] {
            return;
        }
        self.visited[bus as usize] = true;
        if let Some((bridge_bus, bridge_devfn)) = bridge {
            self.table.upstream[bus as usize] = Upstream {
                bus: bridge_bus,
                devfn: bridge_devfn,
                present: true,
            };
        }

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
                        self.scan_bus(
                            info.secondary_bus,
                            Some((bus, address as u8)),
                        );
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
        with_config_mut(self.ecam, self.start_bus, self.end_bus, address, |cfg| {
            let vendor = u16_at(cfg, 0x00);
            if vendor == 0xFFFF {
                return Function {
                    present: false,
                    device: Device::EMPTY,
                    multifunction: false,
                    secondary_bus: 0,
                };
            }

            // Firmware may leave arbitrary functions bus-master-enabled.
            // Disable DMA before probing BARs and keep it disabled until a
            // verified DMA grant explicitly enables this function.
            let command = u16_at(cfg, 0x04);
            write_u16(cfg, 0x04, clear_bus_master(command));
            let header_type = cfg[0x0E];
            let bars = [
                u32_at(cfg, 0x10),
                u32_at(cfg, 0x14),
                u32_at(cfg, 0x18),
                u32_at(cfg, 0x1C),
                u32_at(cfg, 0x20),
                u32_at(cfg, 0x24),
            ];
            let mmio = size_bars(cfg, &bars, header_type & 0x7F);
            Function {
                present: true,
                device: Device {
                    address,
                    vendor,
                    id: u16_at(cfg, 0x02),
                    class: (u32_at(cfg, 0x08) >> 8) & 0x00FF_FFFF,
                    header: header_type & 0x7F,
                    bars,
                    mmio,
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
    scanner.scan_bus(start_bus, None);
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

/// The first virtio function the scan recorded.
pub fn find_virtio() -> Option<Device> {
    let table = TABLE.lock();
    table.devices[..table.count]
        .iter()
        .copied()
        .find(Device::is_virtio)
}

/// Whether a function on `bus` sits below the bridge at (`bridge_bus`,
/// `bridge_devfn`).
///
/// Walks the parent-bridge links recorded during discovery. Whether a function
/// is below a bridge depends only on its bus, so the function number is not
/// needed. The bridge itself is not "below" itself; a DMAR sub-hierarchy scope
/// matches the named bridge through its direct scope entry, and its descendants
/// through this walk.
pub fn is_under(bridge_bus: u8, bridge_devfn: u8, bus: u8) -> bool {
    walk_upstream(&TABLE.lock(), bridge_bus, bridge_devfn, bus)
}

fn walk_upstream(table: &Table, bridge_bus: u8, bridge_devfn: u8, bus: u8) -> bool {
    let mut current = bus;
    let mut visited = [false; 256];
    loop {
        if visited[current as usize] {
            return false;
        }
        visited[current as usize] = true;
        let Some(upstream) = table.upstream.get(current as usize) else {
            return false;
        };
        if !upstream.present {
            return false;
        }
        if upstream.bus == bridge_bus && upstream.devfn == bridge_devfn {
            return true;
        }
        current = upstream.bus;
    }
}

/// Enable memory decoding and, when the function has a DMA domain, bus
/// mastering for a recorded function.
///
/// A PCI function ignores its BAR while memory space is disabled, and its DMA
/// never leaves the device while bus mastering is disabled. Translation is
/// already programmed before this is called, so enabling the master bit only
/// lets the function reach its second-level table, not host memory.
pub fn set_enabled(address: u16, master: bool) -> bool {
    let Some((ecam, _, start, end)) = crate::acpi::pcie_ecam() else {
        return false;
    };
    with_config_mut(ecam, start, end, address, |cfg| {
        let command = command_bits(u16_at(cfg, 0x04), master);
        write_u16(cfg, 0x04, command);
    })
    .is_some()
}

/// The command register a function should hold after `set_enabled`.
///
/// Memory decoding is always on. The bus-master bit follows `master` in both
/// directions: a function without a DMA domain must have it cleared, not merely
/// left at whatever firmware set, or an uncovered device could master host
/// memory after the kernel decided it had no translation.
fn clear_bus_master(current: u16) -> u16 {
    current & !(1 << 2)
}

fn command_bits(current: u16, master: bool) -> u16 {
    let mut command = current | (1 << 1); // memory space
    if master {
        command |= 1 << 2; // bus master
    } else {
        command &= !(1 << 2);
    }
    command
}

/// The first recorded function with this vendor and device id.
pub fn find(vendor: u16, device: u16) -> Option<Device> {
    let table = TABLE.lock();
    table.devices[..table.count]
        .iter()
        .copied()
        .find(|entry| entry.vendor == vendor && entry.id == device)
}

/// Walk the PCI capability list of `address` and collect virtio vendor
/// capabilities.
///
/// The list is bounded and each entry is bounds-checked before its fields are
/// read, so a malformed device cannot make discovery read outside the
/// configuration page or loop forever.
pub fn virtio_caps(address: u16) -> Option<VirtioCaps> {
    let (ecam, _, start, end) = crate::acpi::pcie_ecam()?;
    with_config_mut(ecam, start, end, address, read_virtio_caps)
}

fn read_virtio_caps(cfg: &mut [u8]) -> VirtioCaps {
    let mut caps = VirtioCaps::EMPTY;
    // Status bit 4 says the capability list is valid. A function without it
    // simply yields no capabilities.
    if cfg[0x06] & 0x10 == 0 {
        return caps;
    }
    let mut pointer = (cfg[0x34] & 0xFC) as usize;
    let mut visited = 0;
    while pointer >= 0x40 && pointer + 4 <= cfg.len() && visited < 48 {
        visited += 1;
        let id = cfg[pointer];
        let next = (cfg[pointer + 1] & 0xFC) as usize;
        let length = cfg[pointer + 2] as usize;

        // Vendor-specific capability: the virtio header is 16 bytes, and the
        // notify type adds a 4-byte multiplier.
        if id == 0x09 && length >= 16 && pointer + 16 <= cfg.len() {
            let config_type = cfg[pointer + 3];
            let bar = cfg[pointer + 4];
            let offset = u32_at(cfg, pointer + 8);
            let cap_length = u32_at(cfg, pointer + 12);
            let multiplier = if config_type == VIRTIO_CAP_NOTIFY && length >= 20 {
                u32_at(cfg, pointer + 16)
            } else {
                0
            };
            if (caps.count as usize) < MAX_VIRTIO_CAPS {
                caps.caps[caps.count as usize] = VirtioCap {
                    config_type,
                    bar,
                    offset,
                    length: cap_length,
                    multiplier,
                };
                caps.count += 1;
            }
        }

        if next == 0 || next == pointer {
            break;
        }
        pointer = next;
    }
    caps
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

    // A function without a DMA domain must have bus mastering cleared, not
    // merely left at the firmware value.
    assert_eq!(clear_bus_master(0xFFFF) & (1 << 2), 0, "pci: discovery cleared master");
    assert_eq!(command_bits(0, false), 1 << 1, "pci: master clear");
    assert_eq!(command_bits(0, true) & (1 << 2), 1 << 2, "pci: master set");
    assert_eq!(command_bits(0xFFFF, false) & (1 << 2), 0, "pci: master survived");

    // Sub-hierarchy DMAR scopes rely on the recorded parent-bridge links.
    // Check the walk on a small synthetic topology: bus 0 has bridge 00:01.0
    // leading to bus 1, and bus 1 has bridge 01:00.0 leading to bus 2.
    let mut topology = Table {
        devices: [Device::EMPTY; MAX_DEVICES],
        count: 0,
        upstream: [Upstream::EMPTY; 256],
    };
    topology.upstream[1] = Upstream {
        bus: 0,
        devfn: 0x08,
        present: true,
    };
    topology.upstream[2] = Upstream {
        bus: 1,
        devfn: 0x00,
        present: true,
    };
    assert!(walk_upstream(&topology, 0, 0x08, 1), "pci: direct child");
    assert!(walk_upstream(&topology, 0, 0x08, 2), "pci: nested child");
    assert!(walk_upstream(&topology, 1, 0x00, 2), "pci: inner bridge");
    assert!(!walk_upstream(&topology, 0, 0x08, 0), "pci: root bus");
    assert!(!walk_upstream(&topology, 0, 0x08, 3), "pci: unreachable bus");

    println!(
        "  pci             : ok ({} devices, ecam {base:#x}, bus {start}-{end})",
        count()
    );
    for index in 0..count().min(8) {
        let Some(device) = device(index) else {
            break;
        };
        match (0..6).find(|&i| device.mmio[i].is_mmio()) {
            Some(bar_index) => {
                let bar = device.mmio[bar_index];
                println!(
                    "    pci dev       : {:02x}:{:02x}.{} {:04x}:{:04x} class {:06x} bar{} {:#x}+{:#x} irq {}/{}{}",
                    device.bus(),
                    device.slot(),
                    device.function(),
                    device.vendor,
                    device.id,
                    device.class,
                    bar_index,
                    bar.base,
                    bar.size,
                    device.irq_line,
                    device.irq_pin,
                    if device.is_virtio() { " virtio" } else { "" }
                );
            }
            None => println!(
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
            ),
        }
    }

    // Turn the first virtio function into the grant a driver domain would
    // receive, and print the BAR it may map. This is the bridge between the
    // scan and `SYS_MMIO_MAP`; the ring-3 probe exercises the mapping itself
    // with a synthetic page so the test machine needs no virtio device.
    let virtio = find_virtio();
    let caps = virtio.and_then(|device| virtio_caps(device.address));

    if let Some(device) = virtio {
        let grant = crate::device::DeviceGrant::from_pci(&device);
        // A modern function can also expose a legacy or MSI-X BAR, so the BAR
        // to print is the one the common capability names, not merely the
        // first memory BAR in the header.
        let bar = caps
            .and_then(|caps| caps.find(VIRTIO_CAP_COMMON))
            .map(|cap| cap.bar as usize)
            .filter(|&index| index < 6)
            .and_then(|index| grant.bar(index))
            .or_else(|| (0..6).find_map(|i| grant.bar(i)));
        if let Some(bar) = bar {
            println!(
                "  pci mmio        : ok (virtio {:02x}:{:02x}.{} {:04x}:{:04x} class {:06x} bar {:#x}+{:#x}{}{} irq {}/{})",
                (grant.address >> 8) as u8,
                ((grant.address >> 3) & 0x1F) as u8,
                (grant.address & 7) as u8,
                grant.vendor,
                grant.id,
                grant.class,
                bar.base,
                bar.size,
                if bar.is_64 { " 64-bit" } else { "" },
                if bar.prefetchable { " prefetchable" } else { "" },
                grant.irq_line,
                grant.irq_pin
            );
        }
    }

    // Modern virtio-pci puts its register blocks wherever the capability list
    // says. Require the four blocks a driver needs, and require each to fit in
    // the BAR it names, before a driver is ever handed the function.
    if let Some(device) = virtio {
        let Some(caps) = caps else {
            println!("  pci virtio      : FAIL (no capability list)");
            return false;
        };
        let common = caps.find(VIRTIO_CAP_COMMON);
        let notify = caps.find(VIRTIO_CAP_NOTIFY);
        let isr = caps.find(VIRTIO_CAP_ISR);
        let device_cfg = caps.find(VIRTIO_CAP_DEVICE);
        let mut ok = common.is_some() && notify.is_some() && isr.is_some() && device_cfg.is_some();
        for cap in caps.iter() {
            // Only the four region capabilities name a BAR. The PCI-config
            // capability (type 5) has no region, and unknown types are ignored
            // so a newer function does not fail discovery.
            if !(VIRTIO_CAP_COMMON..=VIRTIO_CAP_DEVICE).contains(&cap.config_type) {
                continue;
            }
            if cap.bar as usize >= 6 {
                ok = false;
                continue;
            }
            let bar = device.mmio[cap.bar as usize];
            if !bar.is_mmio() {
                ok = false;
            }
            let fits = (cap.offset as u64)
                .checked_add(cap.length as u64)
                .is_some_and(|end| end <= bar.size);
            if !fits {
                ok = false;
            }
        }
        if notify.is_some_and(|cap| cap.multiplier == 0) {
            ok = false;
        }
        if !ok {
            println!("  pci virtio      : FAIL (bad capabilities)");
            return false;
        }
        let (common, notify, isr, device_cfg) = (
            common.unwrap(),
            notify.unwrap(),
            isr.unwrap(),
            device_cfg.unwrap(),
        );
        println!(
            "  pci virtio      : ok ({} caps, common bar{}+{:#x}, notify x{}, isr bar{}+{:#x}, device bar{}+{:#x})",
            caps.len(),
            common.bar,
            common.offset,
            notify.multiplier,
            isr.bar,
            isr.offset,
            device_cfg.bar,
            device_cfg.offset
        );
    }

    true
}

/// Read one function's configuration page through the scratch window.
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

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Map one function's configuration page through the scratch window for update.
///
/// Sizing a BAR writes the configuration space, so the caller gets a mutable
/// slice. The ECAM window is still serialized by `WINDOW_LOCK`.
fn with_config_mut<T>(
    ecam: usize,
    start_bus: u8,
    end_bus: u8,
    address: u16,
    f: impl FnOnce(&mut [u8]) -> T,
) -> Option<T> {
    let bus = (address >> 8) as usize;
    if bus < start_bus as usize || bus > end_bus as usize {
        return None;
    }
    let slot = ((address >> 3) & 0x1F) as usize;
    let function = (address & 7) as usize;
    let phys = ecam + ((bus - start_bus as usize) << 20) + (slot << 15) + (function << 12);

    let _guard = WINDOW_LOCK.lock();
    // BAR sizing writes configuration space, and CR0.WP is on, so the scratch
    // window must be mapped writable. Configuration space is never executable.
    map_page(WINDOW, phys, crate::memory::WRITABLE | crate::memory::NX);
    // SAFETY: `WINDOW` now maps this function's complete 4 KiB ECAM page.
    let bytes = unsafe { core::slice::from_raw_parts_mut(WINDOW as *mut u8, 4096) };
    let result = f(bytes);
    unmap_page(WINDOW);
    Some(result)
}

/// Decode BAR base and size by writing all ones and reading the mask back.
///
/// Memory and I/O decode are disabled for the duration, so a probe cannot make
/// the device claim a huge range while another bus master is running. The
/// original command register and BAR values are restored before returning.
/// Called once per function on the BSP before any driver exists.
fn size_bars(cfg: &mut [u8], bars: &[u32; 6], header: u8) -> [Bar; 6] {
    let command = u16_at(cfg, 0x04);
    write_u16(cfg, 0x04, command & !0x3);

    // A type-1 bridge only has two real BARs; its remaining slots are window
    // and bus-number registers, and probing them with all ones would corrupt
    // the bridge topology. A type-2 CardBus header has a different layout
    // again, so it is not probed at all.
    let limit = match header {
        1 => 2,
        2 => 0,
        _ => 6,
    };

    let mut decoded = [Bar::EMPTY; 6];
    let mut index = 0;
    while index < limit {
        let raw = bars[index];
        if raw == 0 || (raw & 1 != 0 && raw & 0xFFFF_FFFC == 0) {
            index += 1;
            continue;
        }

        if raw & 1 != 0 {
            // I/O BAR: the low two bits are flags and the range lives in the
            // low 16 bits of port space.
            let offset = 0x10 + index * 4;
            write_u32(cfg, offset, 0xFFFF_FFFF);
            let probe = u32_at(cfg, offset);
            write_u32(cfg, offset, raw);
            let mask = probe & 0xFFFF & !0x3;
            let size = if mask == 0 {
                0
            } else {
                ((!mask & 0xFFFF).wrapping_add(1)) as u64
            };
            decoded[index] = Bar {
                base: (raw & 0xFFFF & !0x3) as u64,
                size,
                is_io: true,
                is_64: false,
                prefetchable: false,
            };
            index += 1;
            continue;
        }

        let kind = (raw >> 1) & 0x3;
        if kind == 1 {
            // Reserved encoding; do not touch it.
            index += 1;
            continue;
        }
        let is_64 = kind == 2;
        if is_64 && index + 1 >= limit {
            break;
        }

        let offset = 0x10 + index * 4;
        let mut original = raw as u64;
        if is_64 {
            original |= (bars[index + 1] as u64) << 32;
        }
        write_u32(cfg, offset, 0xFFFF_FFFF);
        let mut mask = (u32_at(cfg, offset) & !0xF) as u64;
        if is_64 {
            let high_offset = offset + 4;
            write_u32(cfg, high_offset, 0xFFFF_FFFF);
            mask |= (u32_at(cfg, high_offset) as u64) << 32;
            write_u32(cfg, high_offset, bars[index + 1]);
        }
        write_u32(cfg, offset, raw);

        let size = if mask == 0 {
            0
        } else if is_64 {
            (!mask).wrapping_add(1)
        } else {
            // A 32-bit BAR only owns the low 32 address bits. Flipping all 64
            // would leave the high half set and report an absurd size.
            ((!(mask as u32)).wrapping_add(1)) as u64
        };
        let base = (original & !0xF) & !(size.wrapping_sub(1));
        decoded[index] = Bar {
            base,
            size,
            is_io: false,
            is_64,
            prefetchable: raw & 0x8 != 0,
        };
        index += if is_64 { 2 } else { 1 };
    }

    write_u16(cfg, 0x04, command);
    decoded
}
