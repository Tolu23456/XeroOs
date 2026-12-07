# ADR-0026: PCIe discovery through ACPI MCFG

- **Status:** accepted
- **Date:** 2026-12-07

## Context

M8 needs to find the virtio devices the firmware created. Legacy PCI
configuration space is reached through the `0xCF8`/`0xCFC` I/O ports, which only
work for the first 256 buses and serialize every access through the same pair
of ports. PCI Express instead describes an Enhanced Configuration Access
Mechanism (ECAM) region in the ACPI MCFG table: memory-mapped, one 4 KiB page
per function, and usable by every CPU without port I/O.

The firmware also controls which buses exist. A driver cannot assume bus 0,
device 0, or a fixed ECAM address.

## Decision

- **Read the MCFG in `acpi::init`.** ACPI discovery already walks the
  RSDT/XSDT, so it looks for the `MCFG` signature as well as `APIC` and records
  the first allocation. The allocation array is not at offset 36: the MCFG
  header carries eight reserved bytes, so records start at offset 44. Each
  16-byte record is base address (8), segment (2), first bus (1), last bus (1),
  and four reserved bytes.
- **Map one function page at a time.** The ECAM region is normally above the
  1 GiB direct map. A single 4 KiB page is mapped at
  `KERNEL_BASE + 0x5100_0000` while its configuration header is read, then
  unmapped. A lock serializes the window, so a later runtime config access
  cannot race the boot scan.
- **Walk the hierarchy, not just bus 0.** For each slot the scanner reads
  function 0, follows the multifunction bit, and records every function whose
  vendor is not `0xFFFF`. For a PCI-to-PCI bridge (header type 1) it reads the
  secondary bus number and recurses, with a visited bitmap stopping loops. The
  MCFG start/end bus range bounds the walk.
- **Record what the next increment needs.** Each `pci::Device` keeps the
  vendor, device, class, header type, the six raw BAR values, and the interrupt
  line/pin. The list is capped at 32 functions; larger machines can grow it
  later.
- **Treat "no device" as a flag, not a vendor value.** An empty function is
  returned with `present = false`; recording it as a device whose vendor
  happened to be zero was an early bug and produced dozens of phantom
  `0000:0000` entries.

## Consequences

- QEMU's q35 machine reports six functions: the host bridge, VGA, e1000 NIC,
  ISA bridge, SATA controller, and SMBus controller. Adding
  `-device virtio-serial-pci` adds `1af4:1003` at `00:03.0`, which the scan
  marks `virtio`.
- The scan runs on the BSP before SMP and before any driver, so the single
  mapping window has only one user at that point.
- BARs are recorded raw. Sizing them, recognising 64-bit BARs, mapping them
  uncached into a driver domain, and granting the matching IRQ line are the next
  M8 step, followed by the virtio console and block drivers.
- MSI/MSI-X capability parsing and the IOMMU (DMAR) are still open. The current
  device interrupt path is line-based through the I/O APIC.
