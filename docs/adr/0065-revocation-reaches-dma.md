# ADR-0065: Capability revocation reaches DMA windows

- **Status:** implemented (security hardening)
- **Date:** 2026-12-15
- **Builds on:** ADR-0040, ADR-0058

## Context

A memory capability authorizes two different kinds of authority. `SYS_MAP`
installs a CPU page-table entry, and `SYS_DMA_MAP` installs a second-level
translation for one device. Both paths recorded the authorizing capability's
revocation lineage, but only the CPU path consulted it.

That left a real gap: revoking a memory capability removed the user's PTE while
the device could keep reading and writing the same frames. The frames stayed
alive because the DMA record held the memory object, so the range was neither
freed nor made unreachable. `SYS_DMA_UNMAP` also required only `MAP`, so a
read-only device holder could withdraw a writable window installed by someone
else.

## Decision

1. `DmaMapping` records the memory capability's `Revocation` lineage and
   whether the window is writable.
2. `Cap::revoke` prunes DMA mappings as well as CPU mappings. Device grants
   register a weak reference in a kernel registry, so revocation can reach
   every attached `DmaDomain` without extending any grant's lifetime. Domains
   whose IOTLB invalidation cannot be confirmed keep the record, the IOVA, and
   the frame reference.
3. The map path revalidates the lineage after installing the leaves, and removes
   the window before returning `EACCES` if a revoke landed in between.
4. Unmapping a writable window requires `WRITE` on the device handle. A
   read-only handle may still unmap a read-only window.
5. The IOMMU self-test installs a window under a fresh lineage, revokes the
   lineage, and proves the translation is gone.

## Consequences

- Revocation is now the single authority-withdrawal operation for both CPU and
  device access to a memory object.
- A failed IOTLB invalidation deliberately leaks the window rather than reusing
  an address that hardware may still translate.
- The grant registry is best-effort and holds only weak references. A grant that
  could not be recorded keeps working; its windows are still removed by device
  revocation or explicit `SYS_DMA_UNMAP`.
