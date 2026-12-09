# ADR-0037: Interrupt-driven virtio completion on a level INTx line

- **Status:** accepted
- **Date:** 2026-12-09

## Context

The console and block drivers proved their queues by polling `used.idx` after
ringing the doorbell. ADR-0031 had already given each `DeviceGrant` its own
routed line and `SYS_IRQ_WAIT`, but no real device used it. Polling hides two
problems a real driver must handle: a PCI INTx line is level-triggered and stays
asserted until the device's interrupt-status register is read, and several
functions can share one GSI.

QEMU reported `Interrupt Mask set, irq is not generated` when a virtio function
asserted the line before the driver's first wait. With an edge-triggered entry,
unmasking later does not re-evaluate the already-high input, so the assertion
was lost; the block probe timed out. A real level line does not have that
failure mode.

## Decision

- **Route PCI lines level-triggered.** `ioapic::route_masked` sets the level bit
  in the redirection entry. Unmasking an entry whose input is already asserted
  therefore delivers the interrupt, instead of waiting for a new edge. The
  polarity remains active-high, which matches the asserted level QEMU presents;
  real polarity comes from ACPI `_PRT`, which is still unparsed.
- **A wake masks until the next wait.** `irq::dispatch` masks a hardware entry
  after EOI and wakes every waiter. `irq::wait` unmasks the entry on each call,
  not only the first. This gives one delivery per wait and re-evaluates a line
  that is still asserted, so a level source cannot storm the CPU while the
  woken driver runs.
- **Drivers drain the ISR.** After every wake, a driver reads its own ISR byte,
  which clears the device's interrupt, and then checks `used.idx`. A wake caused
  by another function on a shared GSI sees a zero ISR and a not-yet-complete
  ring, so it loops instead of treating the wake as success.
- **Completion requires an observed queue interrupt.** Each driver counts waits
  whose ISR had the queue bit set and fails if the used ring completed without
  one. A poll-only driver can therefore no longer pass the probe. The waits are
  bounded (32 waits of 20 ms), so a missing route fails the probe instead of
  hanging the boot.
- **Arm before the doorbell.** Before `DRIVER_OK` and the notify write, each
  driver does a one-millisecond `SYS_IRQ_WAIT` to unmask the entry. The
  completion wait follows the doorbell. If the device asserts between the two,
  the level entry is re-evaluated by the second wait rather than lost.
- **The console and block drivers share the same path.** The console waits for
  both receive and transmit queues; the block driver waits once per request.
  Both use their own device handle for `SYS_IRQ_WAIT`, their own ISR, and their
  own queue. Sharing GSI 10 on the QEMU q35 rig now exercises the multi-waiter
  filter on every boot.

## Consequences

- Both real drivers complete through hardware interrupts, with no polling loop
  left in their transmit, receive, or request paths.
- A missing or misrouted line is a bounded failure, not a hang: the deadlines
  let the monitor report `FAIL` and the boot test exit.
- Dispatcher masking assumes a level source. An edge line that asserts while
  masked will wait for its next edge; such a device needs MSI/MSI-X or a
  different interrupt model.
- Waiters on a shared line wake for any source. Each must filter by its ISR;
  MSI/MSI-X remains the clean fix and is still open.
- The one-millisecond arming wait is a small fixed boot cost per driver and a
  deliberate use of the same syscall path as the real wait.

## Still open

- MSI/MSI-X: a per-function vector, no shared GSI, no I/O APIC for virtio.
- ACPI `_PRT` for real interrupt-line polarity and trigger mode.
- Event suppression and `used`-event index instead of one interrupt per request.
- A block service and the console control/multiport queues on top of these
  interrupt-driven completions.
