# ADR-0028: MMIO device grants and uncached BAR mapping

- **Status:** accepted
- **Date:** 2026-12-07

## Context

PCIe discovery records where the firmware put each function, but a physical BAR
address is not yet something a driver can use. Three questions had to be
answered before any virtio code:

1. How large is a BAR? The firmware leaves the size implicit; it must be probed.
2. Who owns the range? A global physical address is exactly the ambient
   authority Order III forbids.
3. How does the range appear in a driver? It must be user-accessible (the driver
   runs in ring 3), uncached (device registers are not coherent RAM in the usual
   sense), and never executable.

## Decision

- **Size BARs at scan time, on the BSP.** For each function the scanner disables
  memory and I/O decode in the command register, writes all ones to each BAR,
  reads the mask, and restores the original command and BAR values. A 32-bit BAR
  is sized in 32 bits; a 64-bit BAR (type field `10b`) pairs with the next slot.
  This runs before SMP and before any driver, so no bus master is active while a
  BAR temporarily reads as all ones.
- **Only a well-formed memory BAR is grantable.** `Bar::is_mmio` requires a
  non-I/O BAR, an assigned non-zero base, a size of at least one page, a power of
  two, and a base aligned to that size. A mis-decoded or unassigned BAR is
  recorded for logging but cannot be granted.
- **The grant is a capability, not an address.** `DeviceGrant` holds the
  function identity, decoded BARs, and IRQ line/pin. `Object::Device` wraps it
  and carries `Rights::DEVICE` (`MAP`, `READ`, `WRITE`, `GRANT`, `CONTROL`).
  `EXEC` is deliberately not part of the set. A domain that was not handed the
  handle cannot name the physical range, because the physical address exists
  only inside the grant.
- **Mapping is an explicit syscall.** `SYS_MMIO_MAP` (19) takes a device handle,
  a BAR index, a user virtual address, and a flag word. It requires `MAP|READ`,
  additionally checks `WRITE` for a writable mapping, validates the BAR, refuses
  any address outside the user half or any clash with an existing mapping, and
  installs the pages as `USER|NX|PCD|PWT`. `PCD|PWT` selects the uncached memory
  type; `NX` makes executing a BAR impossible. The mapping is recorded and torn
  down with the domain, and `SYS_UNMAP` can remove it by address and length.
- **The grant is pinned by the mapping.** `MappingOwner` now distinguishes a
  shared `MemoryObject` from a `DeviceGrant`, so the description of a BAR cannot
  disappear while a domain still has PTEs pointing at it.
- **The test does not require a device.** A ring-3 probe receives a synthetic
  one-page grant over a frame the kernel owns. It maps the page, reads the
  kernel's seed, writes a tag, and the monitor verifies the tag through the
  direct map. This exercises the whole syscall and mapping path on a machine
  with no virtio function. The same probe proves a missing BAR, a kernel
  address, and a clashing mapping are refused. When a virtio function is
  attached, the boot log also prints the decoded grant the driver would receive.

## Consequences

- QEMU q35 sizing is now correct: the VGA framebuffer is `0xfd000000+0x1000000`,
  the e1000 BAR is `0xfeb80000+0x20000`, SATA BAR5 is `0xfebd5000+0x1000`, and a
  `virtio-serial-pci` function exposes `1af4:1003` with a 4 KiB MMIO BAR at
  `0xfebd5000`.
- A driver still needs an IRQ grant and a DMA story. MMIO alone lets a driver
  poke registers; it does not yet let the device master memory or wake the
  driver. Those are the next M8 steps, followed by the virtio console and block
  drivers.
- The mapping is uncached but not marked as a distinct memory type through PAT.
  `PCD|PWT` is the architectural uncached encoding and is sufficient for device
  registers; a later refinement can use PAT/UC- if a device needs write-combining
  or a different attribute.
- BAR probing writes configuration space. It is safe only because it runs before
  drivers and with decode disabled; a runtime hot-plug path would need to
  serialize with the owning driver and re-read its BARs.
