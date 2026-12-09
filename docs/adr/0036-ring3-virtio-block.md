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
- **Four requests, one queue.** The driver enables the single request queue,
  caps it at 256 entries so one page holds the descriptor table, and issues:
  read sector 0, write a pattern to sector 1, flush, and read sector 1 back.
  Each request publishes a chain of header (16 bytes, device-read), data (512
  bytes, direction depends on the request), and status (one byte, device-write),
  rings the doorbell, and blocks in `SYS_IRQ_WAIT` for its used-ring entry.
- **The whole queue run is writable to the device.** The descriptor table,
  available ring, used ring, and payload page are installed with one
  `SYS_DMA_MAP` call marked writable, because the device writes the used ring,
  the data buffer, and the status byte. The driver uses the returned device
  addresses for every pointer it gives the device, never physical addresses.
- **The proof covers both directions.** `make test` creates a 4 KiB disk image
  whose first 16 bytes are `XERO-BLK-SECTOR0`. That constant is not in the user
  image and the driver never writes it, so a successful first read can only come
  from the device. The driver then writes `XERO-BLK-WRITE1` to sector 1, flushes
  it, and reads the sector back. The kernel monitor checks a read-back proof copy
  and requires the driver to have negotiated `VIRTIO_BLK_F_FLUSH`; after QEMU
  exits, the boot test independently greps sector 1 of the disk image. A failed
  request reports the stage-specific code the driver recorded.
- **The function must honor the IOMMU.** As with the console, the rig runs
  `virtio-blk-pci` with `disable-legacy=on` and `iommu_platform=on`, so the
  device advertises `ACCESS_PLATFORM` and QEMU translates its DMA through the
  emulated VT-d unit instead of the system address space.
- **Modern function ID.** With legacy disabled, QEMU exposes virtio block as
  `1af4:1042`, distinct from the console's `1af4:1043`. Discovery selects the
  first matching function, gives it its own domain, device grant, and memory
  object, and starts the driver in ring 3.

## Consequences

- The device story now covers both DMA directions, multiple queued requests,
  an explicit flush, and a completed request the monitor can validate from
  host-written state, not from driver bookkeeping.
- A second real driver runs with the same kernel surface as the first: one
  device handle, one memory handle, and a parsed layout. No ABI was added.
- The block driver drives four requests through one queue but is still a probe,
  not a block service: it does not expose a sector interface, process
  concurrent producers, recover from a reset, or handle a device error beyond
  reporting the failing stage.
- `make test` now depends on a raw disk image and one more PCI function, so the
  block path is exercised on every run under both KVM and TCG. The image is
  recreated before each run so a stale sector 1 cannot satisfy the write check.
- The sector-0 signature lives only in the test fixture. A stale or unrelated
  disk image cannot satisfy the monitor unless the device actually reads it.
- The disk was originally one sector, so the write request returned `IOERR` for
  an out-of-range sector. The fixture is now 4 KiB; the failure was real device
  behaviour, not a driver bug, and the stage code made it visible.

## Still open

- A block service: concurrent requests, a sector read/write interface, queue
  draining, error recovery, and reset handling.
- A user-space device-info syscall and a loader that starts a driver from a
  namespace entry rather than an embedded image.
