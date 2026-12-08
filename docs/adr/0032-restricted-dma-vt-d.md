# ADR-0032: Restricted DMA through Intel VT-d

- **Status:** accepted
- **Date:** 2026-12-08

## Context

ADR-0028 gave a driver a capability for its BARs and ADR-0031 gave the same
handle its interrupt line. Those authorities still let a function bus-master
anywhere the machine can address: a bug or a compromised driver can overwrite
kernel memory or another domain's frames without ever touching the BAR mapping.
Order II (a component is bounded by what it was granted) requires the DMA path
to be bounded by the capability too.

Three options were considered: bounce buffers in the kernel, a software
translation table, or an IOMMU. Bounce buffers add a copy to every transfer and
still need a device-visible window whose ownership must be managed. A software
table only filters what a cooperative driver asks for. The platform IOMMU is the
only mechanism that enforces the boundary against the device itself, so the
project uses Intel VT-d on the x86_64 target.

## Decision

- **Parse the firmware description, program the unit ourselves.** ACPI DMAR
  parsing records the first DRHD (base, segment, `include_all`) and up to 64
  endpoint scopes. Only segment zero is supported, and only the first unit.
  `iommu::init` maps the register page uncached, reads `CAP`/`ECAP`, requires
  queued invalidation (`ECAP.QI`), and selects 39-bit second-level tables
  (three levels) when `CAP.SAGAW` advertises them, with 48-bit as the fallback.
- **Fail closed.** The root table is published before translation is enabled
  and it starts empty. A function with no context entry faults; a grant the
  DMAR does not cover gets no DMA domain and `SYS_DMA_MAP` returns `EBADF`.
  There is no pass-through default.
- **One domain per grant.** Each `DeviceGrant` covers one PCI function. It owns
  a second-level page table, a DID, and a present context entry with fault
  processing enabled and translation type `00b` (second-level walk). A
  pass-through entry (`10b`) would ignore the page table and defeat the bound,
  so it is never programmed. Context tables are allocated per bus on first use,
  and each root entry is the architectural 16 bytes wide.
- **Device addresses are not physical addresses.** Mappings start at
  `0x1_0000_0000` and grow monotonically, so a driver learns only the ranges the
  kernel installed. The mapping covers exactly the pages of the `MemoryObject`
  the caller names; a read-only mapping has no write bit in the leaf.
- **DMA is capability authority.** The device handle must carry `MAP|READ`,
  and a writable mapping additionally requires `WRITE` on the device handle.
  The memory handle must carry `MAP|READ`, plus `WRITE` when the device may
  write.
  `SYS_DMA_UNMAP` requires the exact device address and page count a previous
  map returned; it cannot probe or clear another range.
- **Queued invalidation is synchronous.** Context and IOTLB invalidation
  descriptors are followed by a wait descriptor whose status word the driver
  polls, with the unit lock held. Domain invalidation sets the read/write drain
  bits when the unit advertises them, so revocation waits for older requests
  instead of only stopping new lookups.
- **Revocation tears the domain down.** `Cap::revoke` calls
  `DeviceGrant::revoke_dma`, which clears the context entry, invalidates that
  device and domain, returns the DID, and frees every second-level table. A
  revoked driver cannot keep bus-mastering into a buffer it mapped before.
- **Coherence is explicit.** Context and page tables live in normal cached RAM.
  Every table write is followed by `clflush` before the hardware may read it.
  QEMU does not advertise `ECAP.Coherent`; using the same path on every unit is
  simpler than branching on a feature whose absence is the common test case.
- **Prove it from ring 3.** The `dma` probe installs two live mappings through
  `SYS_DMA_MAP` and publishes their device addresses in a shared memory object.
  The monitor walks the second-level table and requires every leaf to match the
  object's frames, including a read-only leaf that rejects a writable query.
  The probe then proves an unmapped address, an out-of-range run, an empty run,
  writable DMA through a read-only memory handle, and writable DMA through a
  device handle without `WRITE` are all refused; it revokes the grant and
  confirms new maps and the old unmap fail with `EACCES`.
- **Prove the bound against real hardware.** The synthetic probes only exercise
  the kernel's own tables, so a real bus-mastering function closes the gap. The
  test rig adds QEMU's `edu` function with a 64-bit DMA mask. The kernel gives it
  a grant and domain, seeds a frame the driver is never handed, and publishes
  that frame's physical address in the probe's shared page. The ring-3 `edu`
  probe maps the memory object and BAR, installs three live mappings, and has the
  device copy source -> buffer -> destination; that copy must arrive. It then
  points the device at the secret frame's physical address for a read and a
  write. VT-d must fault both, so a second destination never receives the secret
  and the secret frame stays intact. Finally it returns one live mapping,
  overwrites that frame from the CPU through its still-live user mapping, and
  has the device read the retired device address. A stale translation would
  return the new contents; a correct invalidation does not. Passing this probe
  means a ring-3 driver wielding a real device handle cannot reach memory
  outside its mapping and cannot keep reaching a range it unmapped.
- **Bus mastering follows the domain.** A grant enables memory decoding in the
  function's command register, but sets the bus-master bit only when the DMAR
  gave it a DMA domain. A function without translation stays unable to initiate
  DMA rather than falling back to host physical addresses.

## Consequences

- A driver can no longer DMA into kernel memory, another domain's frames, or a
  BAR it does not own. The device handle is the single authority for MMIO, IRQ,
  and DMA.
- Every grant that owns a function behind the DMAR pays for a context entry and
  a second-level root table even before it maps anything. Table pages are
  allocated on demand and freed on revoke.
- Device addresses are stable for the life of a mapping. An unmapped run returns
  to a coalescing free list and is reused first-fit, so repeated map/unmap does
  not exhaust the 39-bit range. A run becomes reusable only after its IOTLB
  invalidation completed, and a mapping keeps its object's frames alive until
  that invalidation finishes, so a stale device translation can never reach a
  frame that was freed and handed to a new owner.
- Only the first DRHD and segment zero are used. Machines with multiple units,
  or a device behind a non-zero segment, are not supported yet.
- Interrupt remapping and ATS/PASID are not enabled. A device can still
  interrupt the CPU through its line; MSI/MSI-X and interrupt remapping are M8
  follow-ups.
- The QEMU test rig always includes `-device intel-iommu` and `-device edu`, so
  `make test` covers both the translation path and a real bus master
  deterministically. On a machine without a DMAR the `iommu` probes report
  `not present`, the `dma` probe is skipped, and the `edu` probe is absent.

## Still open

- Multiple DRHDs, non-zero segments, and device-scope-to-unit selection.
- Interrupt remapping, MSI/MSI-X, and ATS.
- Passing event-index and interrupt-driven completion to a real driver; the
  virtio console currently polls and leaves its line masked. See ADR-0033.
