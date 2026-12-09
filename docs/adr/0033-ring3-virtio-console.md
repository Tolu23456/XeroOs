# ADR-0033: A ring-3 virtio console driver

- **Status:** accepted
- **Date:** 2026-12-08

## Context

ADR-0028 gave a driver a capability for its BARs, ADR-0031 added its interrupt
line, and ADR-0032 confined its DMA with VT-d. The probes exercised each path
with a synthetic page and with QEMU's `edu` function, but no real driver had
used them together. The first M8 driver should be a real virtio console: small
enough to finish, and dependent on the whole device story (configuration-space
discovery, MMIO, a DMA-shared virtqueue, and a device-visible result).

Modern virtio-pci does not put its registers at fixed offsets. The function
publishes vendor capabilities in the PCI capability list that name a BAR and an
offset for the common, notify, ISR, and device-config regions. A ring-3 driver
cannot read ECAM: the kernel owns configuration space and must not hand it out.
The kernel therefore has to convey the parsed layout without exposing the
function's whole configuration page.

## Decision

- **Parse capabilities in the kernel, on demand.** `pci::virtio_caps` walks the
  bounded capability list of a function, records each virtio region, and
  validates that each region fits the BAR it names before a driver can receive
  the function. Discovery requires all four regions and a nonzero notify
  multiplier. Unknown capability types are ignored so a newer function still
  enumerates.
- **Convey a layout, not config space.** A `SYS_DEVICE_INFO`-style syscall would
  add a user-pointer surface for one boot probe. Instead the kernel writes a
  small layout into page 0 of the driver's shared memory object:
  the common region (`bar << 32 | offset`), the notify region
  (`multiplier << 32 | offset`), the ISR offset, and the device-config offset and
  length. The magic word is written last, so the driver cannot observe a
  half-filled layout. This is the same handshake the `dma` and `edu` probes use
  and it keeps the first driver's kernel surface unchanged.
- **One BAR, nine pages, no scatter.** The console driver requires all four
  regions to live in one BAR, which is how QEMU lays out the function. It maps
  that BAR writable through `SYS_MMIO_MAP`. Supporting one region per BAR later
  only needs more mappings; the layout already carries a BAR index per region.
- **The virtqueues are DMA memory.** The shared object has nine pages: layout,
  receive descriptor table, available ring, used ring, and payload, then the
  same four pages for transmit. The driver installs pages 1..8 in the device's
  second-level table with `SYS_DMA_MAP` and uses the returned device addresses,
  never physical addresses, for `queue_desc`, `queue_driver`, `queue_device`,
  and the descriptor's buffer address. Each queue size is capped at 256 so one
  page holds a descriptor table.
- **Transmit and receive on the same grant.** The driver negotiates
  `VIRTIO_F_VERSION_1`, and `VIRTIO_F_ACCESS_PLATFORM` when offered, enables
  queue 0 for receive and queue 1 for transmit, publishes a writable receive
  buffer and one out-descriptor, writes `DRIVER_OK`, and rings both doorbells.
  It then blocks in `SYS_IRQ_WAIT` on the device handle, drains the ISR, and
  checks both used rings. The wait loop is bounded and treats a wake from a
  shared line as spurious unless the ISR reports a queue interrupt. Completion
  is accepted only after a queue interrupt was actually observed, so a driver
  that merely polled cannot pass the probe.
- **`used.len` is zero for a transmit.** A used-ring entry reports the bytes the
  device wrote into the buffer. A transmit buffer is read by the device, so a
  correct completion can have length zero. The receive entry must report the
  bytes the host sent, and the driver records that length for the monitor.
- **The test harness must make virtio honor the IOMMU.** QEMU's virtio device
  uses the system address space unless `iommu_platform=on`, in which case it
  routes DMA through the emulated IOMMU and advertises `ACCESS_PLATFORM`. The
  test rig sets that property so the driver's device addresses are translated
  by VT-d; without it the device bypasses the IOMMU and the probe would not
  test the bound.
- **Prove both directions end to end.** The console is a bidirectional pipe
  chardev. The peer script waits for the guest's transmit line on `vc0.out`,
  then writes `XERO-CONSOLE-RX` into `vc0.in`. The driver posted its receive
  buffer before transmitting, so the return line cannot race queue setup. The
  boot test requires the transmit line in the host log, and the kernel monitor
  requires the receive payload to contain the host-only signature, which is not
  in the user image.

## Consequences

- The first real driver runs entirely in ring 3 with a device handle, a memory
  handle, and the layout the kernel parsed. It has no raw physical addresses,
  no configuration-space access, and no authority beyond its grant.
- The kernel gains a validated view of a modern virtio function without growing
  the syscall ABI or the per-device table. Capability parsing is invoked by
  discovery and by the driver setup, not on every syscall.
- The shared-page handshake is specific to the embedded boot probes. A future
  user-space service loader will want a `SYS_DEVICE_INFO` that copies the layout
  into a caller-supplied buffer; the layout words are already the structure it
  would return.
- The driver no longer just transmits: the receive queue is posted before the
  doorbell, and the monitor proves a host-to-device transfer by reading the
  payload the device wrote.
- The driver does not open a port through the control queue. A single
  `virtconsole` port needs no open message, and it does not read the
  device-config columns/rows.
- Polling is gone: the driver blocks on the grant's level-triggered INTx line
  and drains the device ISR on each wake. Shared lines wake every waiter, so the
  driver filters the ISR and both used rings and stays bounded.
- `make test` now depends on `-device virtio-serial-pci` and a bidirectional
  pipe chardev with a peer script, so both console directions are exercised on
  every run on both KVM and TCG.

## Still open

- Control queue and multiport, device-config columns and rows, and a proper
  open/close lifecycle.
- A user-space device-info syscall and a loader that starts a driver from a
  namespace entry rather than an embedded image.
- More than one region per BAR, and a function with more than four virtio
  capabilities.
