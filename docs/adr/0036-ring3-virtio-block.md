# ADR-0036: A ring-3 virtio block driver, proven by a host-only signature

- **Status:** accepted
- **Date:** 2026-12-09

## Context

ADR-0033 proved that a ring-3 driver could negotiate a modern virtio function,
build a split virtqueue in DMA memory, and cause the device to emit bytes. A
transmit only exercises the device-read direction: every descriptor buffer and
the request header are read by the device, and `used.len` is legitimately zero.
It does not prove the device can write through a translated buffer, and it does
not prove the driver can interpret data that came back from hardware.

The next M8 driver is virtio block. It is the smallest device that uses both DMA
directions in one transaction: the request header is device-read, the data
buffer is device-written, and the status byte is device-written. It also gives
the kernel monitor a result it can check independently of the driver.

## Decision

- **Reuse the console plumbing.** The kernel already parses the function's
  modern capabilities and writes a layout page through `write_virtio_layout`.
  Block uses the same five-page object and the same layout, only changing the
  magic word to `VIRTBLK`. The driver therefore needs no new syscall and no
  configuration-space access.
- **One read request, three descriptors.** The driver enables the single request
  queue, caps it at 256 entries so one page holds the descriptor table, and
  publishes a chain of header (16 bytes, device-read), data (512 bytes,
  device-write), and status (one byte, device-write). It writes
  `VIRTIO_BLK_T_IN` with sector zero, rings the doorbell, and polls the used
  ring with a bounded loop.
- **The whole queue run is writable to the device.** The descriptor table,
  available ring, used ring, and payload page are installed with one
  `SYS_DMA_MAP` call marked writable, because the device writes the used ring,
  the data buffer, and the status byte. The driver uses the returned device
  addresses for every pointer it gives the device, never physical addresses.
- **The proof is a host-only signature.** `make test` creates a 512-byte disk
  image whose first 16 bytes are `XERO-BLK-SECTOR0`. That constant is not in the
  user image and the driver never writes it. The kernel monitor reads the
  payload frame directly and requires the signature after the driver exits, so
  success can only come from a device write through the driver's VT-d domain.
  The driver's own stage word is checked too, but it is not sufficient.
- **The function must honor the IOMMU.** As with the console, the rig runs
  `virtio-blk-pci` with `disable-legacy=on` and `iommu_platform=on`, so the
  device advertises `ACCESS_PLATFORM` and QEMU translates its DMA through the
  emulated VT-d unit instead of the system address space.
- **Modern function ID.** With legacy disabled, QEMU exposes virtio block as
  `1af4:1042`, distinct from the console's `1af4:1043`. Discovery selects the
  first matching function, gives it its own domain, device grant, and memory
  object, and starts the driver in ring 3.

## Consequences

- The device story now covers both DMA directions and a completed request the
  monitor can validate from host-written state, not from driver bookkeeping.
- A second real driver runs with the same kernel surface as the first: one
  device handle, one memory handle, and a parsed layout. No ABI was added.
- The block driver polls and handles exactly one request. It is a probe, not a
  block service: it does not expose a sector interface, handle interrupts, or
  recover from a device reset.
- `make test` now depends on a raw disk image and one more PCI function, so the
  block path is exercised on every run under both KVM and TCG.
- The host signature lives only in the test fixture. A stale or unrelated disk
  image cannot satisfy the monitor unless the device actually reads it.

## Still open

- Interrupt-driven completion through the grant's `SYS_IRQ_WAIT` line instead of
  polling; the used-ring and ISR paths are already mapped.
- A block service: multiple requests, a sector read/write interface, queue
  draining, and reset/recovery.
- Receive-side virtio console and the control queue (still ADR-0033 open items).
- A user-space device-info syscall and a loader that starts a driver from a
  namespace entry rather than an embedded image.
