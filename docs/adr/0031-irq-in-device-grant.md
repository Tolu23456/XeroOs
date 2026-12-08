# ADR-0031: IRQ lines belong to the device grant

- **Status:** accepted
- **Date:** 2026-12-08

## Context

ADR-0023 made an `IrqLine` a standalone capability: a driver received an
`Object::Irq` handle and a device grant separately. That splits one device into
two authorities and leaves the caller responsible for proving the two belong
together. It also let a device line be armed before any driver existed, and
`SYS_IRQ_WAIT` was not reachable from ring 3 because discovery never built an
`Irq` handle.

A driver should receive one capability for one function. If the handle can map
the BAR, it is the handle that should be able to wait for that function's
interrupt; if it is revoked, both authorities must stop.

## Decision

- **The `DeviceGrant` owns the line.** A grant carries
  `Option<Arc<IrqLine>>`, routed from the function's configuration-space
  interrupt line when discovery creates the grant. `Rights::DEVICE` now includes
  `WAIT`. `SYS_IRQ_WAIT` accepts a device handle and resolves the grant's line;
  the standalone `Object::Irq` path remains for kernel-built lines.
- **Routing is masked until a driver waits.** `irq::route_device` allocates a
  free vector in `0x51..=0x5F`, reuses an existing hardware line for the same
  GSI, and programs the I/O APIC entry with the mask bit set. `irq::wait`
  unmasks the entry the first time a thread blocks on a hardware line. A device
  cannot deliver into a vector before its driver is waiting.
- **The line is fail-closed.** Before `irq::init` maps the controller,
  `route_device` returns `None`, so a grant built early has no interrupt rather
  than an entry that can never fire. A GSI already claimed by a software line is
  refused instead of handing the driver a line that will never be armed.
- **Revocation masks the line.** `Cap::revoke` checks whether the object is a
  device grant and calls `irq::disarm`, which masks the I/O APIC entry and
  clears the armed flag. A later legitimate holder re-arms it by waiting again.
- **The ring-3 proof uses the same handle for MMIO and IRQ.** The `mmio` probe's
  synthetic grant carries a software test line. A kernel thread fires that
  vector on every timer tick until the probe exits, and the probe retries the
  bounded `SYS_IRQ_WAIT` so a kick that lands before the wait registers is not
  lost. Success therefore requires the device handle to carry `WAIT` and the
  dispatcher to wake the blocked thread.

## Consequences

- A device grant is the single capability a driver needs for a function's BARs
  and interrupt. Attenuating the handle can drop `WAIT` while keeping `MAP`, or
  the reverse.
- A driver that loses its capability also stops receiving interrupts; the line
  is no longer left unmasked after revocation.
- The line is programmed edge-triggered, active-high, matching the existing
  `ioapic::route`. PCI INTx is normally level-triggered and active-low; the
  correct polarity and trigger mode come from ACPI `_PRT`, which is not parsed
  yet. Until then a real INTx driver must program the device not to assert a
  level line it cannot deassert, or use MSI/MSI-X.
- The GSI is taken from the interrupt-line byte the firmware left in PCI
  configuration space. That is correct on the QEMU test machine; a machine whose
  firmware leaves legacy values needs `_PRT` mapping.
- Multi-CPU delivery policy is still "route to the CPU that created the grant".
  Affinity and re-routing are later work.

## Still open for M8

- ACPI `_PRT` parsing to derive the real GSI, polarity, and trigger mode.
- MSI/MSI-X, which avoids the I/O APIC for virtio and most modern devices.
- Restricted DMA / IOMMU before a driver can bus-master safely.
- The virtio console and block drivers.
