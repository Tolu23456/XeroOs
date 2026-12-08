# ADR-0029: Security hardening after the MMIO increment

- **Status:** accepted
- **Date:** 2026-12-07

## Context

An audit of the syscall, capability, domain, paging, and entry paths found four
gaps that mattered for the architecture's promises:

1. **Revocation withdrew authority but left mappings live.** `SYS_REVOKE`
   marked the lineage revoked, so every new lookup failed, but a page or BAR
   already installed in a page table kept working. A driver that had mapped a
   device and then been revoked could still touch registers. That contradicts
   Order III: revoking a grant must remove the ability to use it, not just the
   ability to look it up again.
2. **`SYS_MAP` allowed write-and-execute mappings.** A domain could map its own
   memory writable and executable, recovering the classic "write code, then
   jump to it" primitive even though `EFER.NXE` was enabled.
3. **Thread creation was unbounded from ring 3.** Each `SYS_SPAWN` allocates a
   16 KiB stack and several records from a 1 MiB heap. Nothing stopped a domain
   from repeating `SYS_SPAWN` until the allocator failed; a failed allocation
   went through the alloc-error handler and panicked the kernel. A ring-3
   process could therefore take the machine down without a memory-safety bug.
4. **The heap's size arithmetic was unchecked.** `size + HEADER` and the
   alignment round-up could overflow for a huge layout, producing a small block
   for a large request. Current callers never pass such a size, but the
   allocator should not rely on that.

The audit also confirmed several things were already right: `SYSCALL_FMASK`
clears TF/IF/DF/IOPL/NT/AC; `sysret` clears TF/DF/IOPL/NT/RF/VM/AC and forces
IF; SMEP/SMAP/WP/NX are enabled before user mappings exist; `Bar::is_mmio`
rejects unassigned, misaligned, overflowing, and over-4-GiB ranges; and the
per-frame ownership state makes a double free a no-op.

## Decision

- **Revocation tears down installed mappings.** A mapping now records the
  `Arc<Revocation>` of the capability lineage that created it. `SYS_REVOKE`
  flips the shared cell and then walks a registry of live domains, removing
  every mapping whose lineage is revoked. The PTEs are detached under the
  domain's mapping lock and unmapped after it is released, so the paging lock
  is never taken under the mapping lock. A TLB shootdown flushes the other
  CPUs, bounded by a performance-counter timeout. A revoked lineage also
  refuses to install a new mapping even if a stale handle reaches the path.
- **`SYS_MAP` enforces W^X.** A request that sets both writable and executable
  is refused with `EACCES`. Code pages from the loader remain executable and
  read-only; data and stacks remain writable and `NX`. This is a syscall-boundary
  rule, checked in the kernel rather than trusted to user space.
- **Thread creation has a hard admission cap.** `MAX_THREADS` (40) bounds live
  thread records. `create` reserves a slot with a CAS on the live counter
  before allocating, so concurrent spawns on different CPUs cannot overshoot.
  The cap is sized so 40 stacks (about 640 KiB) fit the 1 MiB heap with room for
  metadata. `SYS_SPAWN` now uses a fallible spawn and reports `ENOMEM` when the
  cap or the stack allocation fails; kernel-internal spawns keep an infallible
  wrapper that panics on a boot-time programming error. A self-test fills two
  slots under an explicit small limit and proves the next admission is refused.
- **Heap arithmetic is checked.** The allocator returns null on an overflowing
  size, and the alignment helper was folded into the checked path.
- **User-pointer validation takes one paging lock per range.** `validate_in`
  previously translated once per page. It now calls `pages_have_flags`, which
  walks the whole `[start, end)` range under a single lock acquisition. This is
  a correctness-preserving optimization on the syscall fast path, not a policy
  change.

### Deferred

These were resolved in [ADR-0030](0030-kernel-wx-and-provenance.md); the
original reasoning is kept here for history.

- **Kernel W^X.** The kernel image and the 1 GiB direct map share one page
  directory of 2 MiB huge pages: `KERNEL_BASE + phys` *is* the direct map. Text
  cannot be mapped read-only without making the whole direct map read-only, and
  the direct map cannot be `NX` without making the image `NX`. Splitting the two
  aliases requires separate page tables plus linker-provided text/rodata/data
  boundaries. That is a larger change than this increment and is recorded here
  rather than rushed.
- **Bounded default waits.** `SYS_SEND`, `SYS_SEND_CAP`, `SYS_RECV`,
  `SYS_WAIT`, and `SYS_IRQ_WAIT` still treat a zero timeout as "no deadline".
  A blocked thread only parks itself; it does not stop the scheduler or another
  domain, so this is not an OS-level hang. A kill/job-control path is the right
  way to bound a service, and belongs with the supervisor work rather than a
  silent default timeout that would change existing semantics.
- **Physical-range provenance.** `SYS_MMIO_MAP` maps whatever physical base a
  `DeviceGrant` names. A grant is only created by the kernel from a scanned
  PCI BAR, so ring 3 cannot choose the base. An untrusted device table or a
  hot-plug path would need an IOMMU or a RAM-range check before that assumption
  changes.

## Consequences

- A revoked memory or MMIO capability stops being usable immediately: the
  handle fails `Cap::allows`, and the pages it installed are gone. The ring-3
  `caps` probe proves this without faulting by mapping a page, revoking it, and
  then mapping a fresh object at the same address; the second map can only
  succeed if the first PTE was removed.
- The device self-test maps a synthetic grant into three domains, revokes it,
  and asserts that all three translations disappear and that a revoked lineage
  cannot remap.
- A fork bomb now receives `ENOMEM` instead of panicking the kernel. The cap is
  a fixed constant for this stage; a per-domain or per-job thread quota is the
  natural next refinement when the supervisor gains job control.
- The syscall benchmark is unchanged within noise; the validation lock saving
  is small compared with the CR3 switches on entry and exit. The scheduler now
  skips the per-CPU CR3 field stores when the next thread shares the current
  full root (two domains never share one, so the user root is unchanged too).
  Repeated runs varied from about 150 to over 2000 cycles per switch on the
  same host, so the micro-change is a redundant-work removal, not a measured
  win; PCID-aware KPTI is the optimization that would actually move the
  syscall numbers and needs INVPCID-correct flushing.
- Kernel W^X was the remaining open hardening item in this increment; it is
  now closed by ADR-0030.
