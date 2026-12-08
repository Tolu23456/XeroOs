# What xero can take from Linux

Reviewed `torvalds/linux` at master commit
`292ac9b693fa0ccb541abb54c60a8507507ce364` (December 2026). This note records
what is actually reusable and what is only prior art, so xero does not
re-invent an algorithm or accidentally import a license.

## Licensing rules out most of the tree

- The kernel is **GPL-2.0-only**. `mm/page_alloc.c`, `include/linux/page-flags.h`,
  `include/linux/find.h`, `mm/slub.c`, and `lib/xarray.c` all carry
  `SPDX-License-Identifier: GPL-2.0` (or `GPL-2.0+`). Copying any of that code
  into xero would make xero a GPL-2.0 derivative. xero has no license decision
  recorded, so this note assumes we must not copy it.
- The **UAPI headers are the exception**. Files under `include/uapi/` and
  `arch/*/include/uapi/` use `GPL-2.0 WITH Linux-syscall-note`. The exception
  (`LICENSES/exceptions/Linux-syscall-note`) says the note covers user programs
  that use kernel services through normal system calls. That makes the UAPI
  headers safe to use as the *interface definition* for a Linux ABI, not as
  kernel source.
- `rust/kernel/` is a wrapper crate over Linux C APIs (`rust/kernel/lib.rs`,
  `SPDX-License-Identifier: GPL-2.0`). It is not a portable Rust kernel library
  and cannot be linked into a non-Linux kernel.

## Reusable as an interface (M11)

When the Linux personality lands, take constants, struct layouts, and syscall
numbers from the UAPI headers instead of inventing them:

- `include/uapi/asm-generic/unistd.h` — `__NR_*` numbering, `__SYSCALL` table.
- `arch/x86/include/uapi/asm/unistd_64.h` — the x86-64 numbers.
- `include/uapi/asm-generic/errno*.h`, `fcntl.h`, `stat.h`, `sockaddr.h`,
  `ioctl.h` — the ABI types and values.
- `include/uapi/linux/` — ioctls, netlink, input, and device interfaces.

Vendor only the subset used, keep the SPDX line and the syscall note, and keep
it in a user-facing ABI crate rather than the kernel. Re-check the license of
any file before copying; a few UAPI files carry different terms.

## Prior art worth mirroring (reimplemented, not copied)

These are the Linux designs that match problems xero is solving now. The Rust
implementations in xero are independent; the references are for comparison and
for choosing parameters.

### Per-CPU page lists

- `include/linux/mmzone.h:820` — `struct per_cpu_pages` has a lock, `count`,
  `high`, `batch`, and per-migratetype lists.
- `mm/page_alloc.c:3337` `__rmqueue_pcplist`, `:3382` `rmqueue_pcplist`,
  `:2966` `__free_frozen_pages`, and `:1465` `free_pcppages_bulk`.

Linux keeps a per-CPU list with a high watermark and a batch size, exactly the
shape of xero's magazine (`BATCH = 16`, `MAGAZINE_CAP = 64`). Two things worth
copying next: Linux **drains a remote CPU's list** rather than failing, and it
**scales the batch** with the number of consecutive frees. xero now steals from
other magazines when the bitmap is dry; it does not yet grow the batch.

### Low-water reserve

- `mm/page_alloc.c:276` — `min_free_kbytes`.
- Zone watermarks (`WMARK_MIN/LOW/HIGH`) in `include/linux/mmzone.h`.

xero's `RESERVE_FRAMES` is the same idea, simplified to one global floor. If
services get memory pressure policies, Linux's three watermarks (min, low,
high) are the model: min is the hard floor, low wakes reclaim, high stops it.

### Detecting a bad or double-freed page

- `mm/page_alloc.c:619` `bad_page`.
- `mm/page_alloc.c:1032` `page_expected_state` and `:1049` `page_bad_reason`.
- `include/linux/page-flags.h:980` `PageBuddy`.
- `mm/page_alloc.c:1526` `VM_WARN_ON_ONCE(PageBuddy(page))`.

Linux stores state in `struct page` flags and checks `PageBuddy`, `_refcount`,
`_mapcount`, and `mapping` before putting a page on the free list. A double free
shows up as a page that is already a buddy (or still has a reference). xero has
no `struct page`, so ADR-0019 uses an explicit four-state array per frame with
CAS transitions. That is the same information, made explicit and lock-free.

Debug builds could add Linux-style **page poisoning** (`mm/page_poison.c`,
`PAGE_POISON`, checked on allocation) to turn a use-after-free into an
immediate, attributed failure. The state machine catches double frees but
cannot catch a stale pointer that was never freed twice.

### Bitmap scanning

- `include/linux/find.h:58` `find_next_bit`, `:168` `find_next_zero_bit`.
- `lib/bitmap.c` for range and aligned-area searches.

xero's bitmap allocator uses `(!word).trailing_zeros()` with a rotating cursor.
That is the hot case. When contiguous or alignment-constrained allocation is
needed (DMA, huge pages), port the *algorithm* of `find_next_zero_bit` and
`bitmap_find_next_zero_area` rather than growing the current scan.

### VT-d and IOMMU

- `drivers/iommu/intel/iommu.c` — domain allocation, context entries,
  second-level page tables, and invalidation.
- `drivers/iommu/intel/dmar.c` — DMAR parsing, DRHD/scope walking, and the
  ACPI table layout.
- `include/linux/intel-iommu.h` — register offsets, `CAP`/`ECAP` bits, context
  entry encoding, and queued-invalidation descriptor formats.

These are GPL-2.0 and are prior art only. xero implements the algorithm from the
public VT-d architecture: an empty root table enables translation fail-closed,
one context entry per covered function with translation type `00b` (second-level
walk, never pass-through), three-level second-level tables for 39-bit AGAW, and
a synchronous queued invalidation batch
(context invalidation, domain IOTLB invalidation with optional drain, wait).
Linux's per-domain structure and DID bitmap are the same shape as xero's
`DmaDomain`; Linux's extra machinery (PASID, ATS, interrupt remapping, sysfs,
and per-device domains) is deliberately out of scope until a driver needs it.

### Virtio split virtqueues

- `drivers/virtio/virtio_ring.c` — split ring implementation, descriptor and
  available/used ring handling, barriers, and notification.
- `drivers/virtio/virtio_pci_modern.c` — capability parsing and common/notify/
  ISR/device-config register access.
- `include/uapi/linux/virtio_ring.h` — descriptor flags and ring layouts.
- `include/uapi/linux/virtio_pci.h` — common-config field offsets and capability
  types.
- `include/uapi/linux/virtio_console.h` — console feature bits and config.

xero implements the split-ring layout directly from the public virtio
specification: a 16-byte descriptor table, a 2-byte-index available ring, and a
used ring whose entries report the descriptor id and bytes written. The driver
negotiates `VIRTIO_F_VERSION_1` (and `ACCESS_PLATFORM` when the function offers
it), installs the rings in its VT-d domain, and rings the doorbell at
`notify.offset + queue_notify_off * multiplier`. Linux's packed ring, indirect
descriptors, event suppression, and per-device virtqueue API are deferred until
a driver needs them. The kernel's capability parser is the same shape as
`virtio_pci_modern.c` but returns a small fixed table instead of mapping config
space.

### SLUB and XArray, for later

- `mm/slub.c` — per-CPU sheaves, size classes, lockless freelists. The next
  step for xero's first-fit 1 MiB heap once thread and domain counts grow.
- `lib/xarray.c` — RCU-friendly radix tree with `xa_store`/`xa_load`. The next
  step for namespaces and handle tables if 64 entries and a linear scan stop
  being enough.
- `include/linux/refcount.h` — checked and saturating reference counts. Rust's
  `Arc` already refuses to overflow, so this is mostly a design reference for
  the C-style objects xero still owns directly.

## What not to take

- Any `.c` or `.h` file from `mm/`, `lib/`, `kernel/`, `arch/x86/`, or `rust/`
  without a deliberate GPL-2.0 decision for xero.
- Linux's data structures wholesale. They assume `struct page`, per-zone
  locking, RCU, and the GPL. xero's invariants are different.
- `rust/kernel`. It wraps Linux internals and is not a general-purpose crate.

## Next concrete uses

1. **M11 Linux ABI:** build a small `xero-abi` crate from the x86-64 UAPI
   headers (syscall numbers, errno, `stat`, `iovec`, `sockaddr`, `pollfd`),
   keeping the syscall-note headers intact.
2. **M8/M9 memory pressure:** add Linux-style low/high watermarks around the
   current reserve, and a debug page-poison option.
3. **Heap and namespaces:** when the simple versions hit their limits, use the
   SLUB size-class and XArray designs as the specification, implemented in Rust.
