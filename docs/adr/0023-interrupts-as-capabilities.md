# ADR-0023: Interrupts as capabilities

- **Status:** accepted
- **Date:** 2026-12-07

## Context

M8 starts with IRQ routing. A driver must be able to receive its device's
interrupt without owning the whole interrupt controller, and the kernel must not
run device code. The existing vectors `0x40..=0x42` are kernel IPIs and `0x80`
is the syscall gate; device interrupts need their own range and a way to wake a
blocked driver thread.

## Decision

- **Vectors `0x50..=0x5F` are device vectors.** The dispatcher routes them to
  `irq::dispatch`, which acknowledges the local APIC and wakes the line's
  waiters. A vector outside the reserved range cannot be claimed.
- **An `IrqLine` is an object.** It carries the GSI, vector, an atomic interrupt
  count, and a waiter list. `Object::Irq` wraps an `Arc<IrqLine>`, so a driver
  holds a normal capability with `WAIT|GRANT|CONTROL`; `SYS_IRQ_WAIT` requires
  `WAIT` and blocks on the line with the usual deadline semantics.
- **Wait is edge-counted.** A waiter registers under the line lock before its
  state becomes `Blocked` and remembers the counter value from the same lock.
  An interrupt either wakes it or changes the counter before it looks, so no
  event is lost between the check and the block. A timeout removes itself from
  the wait list before returning.
- **Hardware routing goes through the I/O APIC.** The controller is mapped
  uncached at `KERNEL_BASE + 0x4000_1000`, next to the local APIC page. A route
  masks the entry, writes the destination APIC ID, installs the vector, then
  unmasks and reads the entry back. `init` probes the version register, routes
  GSI 9 to the test vector, and immediately masks it again.
- **The self-test uses a self-IPI.** One thread waits on the line; another sends
  the same vector to its own local APIC. This exercises the dispatcher, EOI,
  counter, and wake path without requiring a device or a PCI scan.
- **The I/O APIC address comes from the MADT.** `acpi` parses the RSDP,
  RSDT/XSDT, and MADT, and exposes the first I/O APIC's address and GSI base.
  `0xFEC00000` remains only as a fallback for a machine with no ACPI.

## Consequences

- A driver can be a normal ring-3 process: claim an IRQ capability, block in
  `SYS_IRQ_WAIT`, and service the device. The kernel never runs device code.
- There is no IRQ acknowledgement protocol beyond the EOI. Level-triggered
  devices need a mask/unmask or "complete" call once a real driver exists;
  edge-triggered virtio queues can use the count as is.
- The I/O APIC is programmed from the BSP only. Destination selection assumes
  the CPU that owns the line is the one that routes it; multi-CPU delivery
  policy is deferred.
- `SYS_IRQ_WAIT` is implemented but not yet reachable from user space because no
  device discovery grants an `Irq` handle. That grant, MMIO mapping, and the
  first virtio queue are the next M8 increment.

## Update (ADR-0031)

Device discovery now attaches the routed line to the `DeviceGrant` instead of
installing a separate `Irq` handle. The `Object::Irq` path and the dispatcher
described here remain, but a driver receives one device handle that carries both
`MAP` and `WAIT`, and revocation masks the line. See
[ADR-0031](0031-irq-in-device-grant.md) for the ownership and arming rules.
