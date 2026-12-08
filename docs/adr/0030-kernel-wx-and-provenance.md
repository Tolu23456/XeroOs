# ADR-0030: Kernel W^X, bounded waits, and BAR provenance

- **Status:** accepted
- **Date:** 2026-12-08

## Context

ADR-0029 recorded four hardening items as deferred because each needed a
structural change. Three of them are security properties the kernel can now
enforce without waiting for the device/IOMMU work:

1. **Kernel W^X.** The kernel image and the 1 GiB direct map shared one page
   directory: `KERNEL_BASE + phys` was both the direct map and the address the
   image was linked at. Text could not be read-only without making the direct
   map read-only, and the direct map could not be `NX` without making the
   image `NX`.
2. **Unbounded default waits.** A zero timeout in `SYS_SEND`, `SYS_SEND_CAP`,
   `SYS_RECV`, `SYS_WAIT`, and `SYS_IRQ_WAIT` meant "never wake". A server that
   passed zero could park a thread forever.
3. **BAR provenance.** `SYS_MMIO_MAP` mapped whatever physical base a
   kernel-built `DeviceGrant` named, but nothing checked that the decoded BAR
   was device memory rather than RAM. Firmware or a misdecoded BAR could point
   a driver at kernel or user memory.

## Decision

### Separate the direct map from the identity map

The kernel now builds two independent 1 GiB mappings:

- `PML4[0]` is the bootstrap identity map, still 2 MiB `RWX` huge pages. Only
  the boot path and the AP trampoline need it, and it is removed once every AP
  is online.
- `PML4[511]` is the `KERNEL_BASE` direct map, 2 MiB `RW|NX` huge pages.
  Everything reached through `phys_to_virt` is a frame, a page table, a device
  structure, or user data, never code.

Because the two mappings no longer share a page directory, the direct map can
be `NX` without breaking the AP trampoline.

### Give the image per-section permissions

The linker exports `__text_start`, `__rodata_start`, and `__data_start`; the
sections are already page-aligned. `paging::init` splits every 2 MiB page that
overlaps the image and installs 4 KiB leaf entries:

| Range | Flags |
|---|---|
| low memory / direct map | `PRESENT \| WRITABLE \| NX` |
| `.entry` + `.text` | `PRESENT` (read-only, executable) |
| `.rodata` | `PRESENT \| NX` |
| `.data` + `.bss` | `PRESENT \| WRITABLE \| NX` |

There is no writable alias of text: the image lives inside the direct map, and
the direct map entry for text is the same read-only PTE. This is what makes the
W^X claim real rather than nominal.

`enable_nx` turns on `EFER.NXE` and `CR0.WP` before `memory::init`, because
installing NX bits while `EFER.NXE` is clear is a reserved-bit fault. The AP
trampoline sets `EFER.NXE` before it enables paging for the same reason. The
kernel `wx` self-test reads the leaf entries back and asserts text is
read-only/executable and data plus the direct map are writable/`NX`.

APIC, I/O APIC, ACPI, and PCI ECAM scratch mappings are `NX` too. The PCI
configuration window is now explicitly `WRITABLE`: it writes configuration
space while sizing BARs, and it only worked before because `CR0.WP` was still
off during PCI enumeration.

### Bound every default wait

`thread::deadline_after_ms(0)` now returns `DEFAULT_WAIT_MS` (60 s) instead of
"no deadline". A caller that wants an explicit deadline still gets it, and a
server loop treats `ETIMEDOUT` as "retry", which it already has to handle.

### Reject BARs that overlap usable RAM

`frame::init` records the firmware's usable memory ranges before clamping them
to the direct-map limit. `DeviceGrant::from_pci` drops any BAR that overlaps
that RAM, and `DeviceGrant::bar` re-checks the range when it is used. An
overflow in the fixed range table fails closed. `DeviceGrant::synthetic`, used
only by the boot self-test over a frame the kernel already owns, is explicitly
trusted and bypasses the check.

## Consequences

- The `make test` output now includes `wx : ok (text RX, data and direct map NX)`
  before `hardening` is reported, so the mapping policy is proven in the same
  boot that later runs the ring-3 probes.
- `make test` and `make test ACCEL=tcg` both reach `xero: alive` and `PASS`.
- A zero-timeout receive can no longer block a service forever, though a
  blocked caller still parks only its own thread.
- A device grant can no longer name firmware RAM. This is defence against a bad
  BAR decode, not a substitute for an IOMMU: a driver still programs DMA
  addresses directly through the device's own registers.

## Still open

- **KPTI root permissions.** The per-domain KPTI root still maps the image with
  2 MiB `RWX` huge pages. That root is supervisor-only and is used only for the
  few instructions of the entry stub before `CR3` switches to the full root, so
  ring 3 cannot use the writable mapping. Mirroring the per-section split there
  would cost several page-table frames per domain for a window user mode cannot
  reach.
- **PCID-aware KPTI.** The real syscall cost is the `CR3` reload on entry and
  exit. PCIDs would avoid TLB flushes but need `INVPCID`-correct invalidation on
  unmap; not part of this pass.
- **Restricted DMA / IOMMU.** The next M8 work: address-space isolation for
  device bus-mastering.
