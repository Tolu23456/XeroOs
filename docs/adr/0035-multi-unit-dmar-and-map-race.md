# ADR-0035: Every DRHD, sub-hierarchy scopes, and revocation-safe mapping

- **Status:** accepted
- **Date:** 2026-12-09

## Context

The audit that produced ADR-0034 left two findings open.

- **F5 — DMAR parser and unit selection.** Discovery recorded only the first
  DRHD and only type-1 endpoint scopes. A machine with more than one remapping
  unit, or firmware that described a bridge with a type-2 sub-hierarchy scope
  instead of listing each function, left the affected functions with no DMA
  domain. That failed closed, because bus mastering stayed clear, but those
  devices could not be used at all. Device-scope-to-unit selection was also
  missing: every grant would have attached to the first unit even when another
  unit actually translated it.
- **F6 — map/revoke race.** `SYS_MAP` and `SYS_MMIO_MAP` checked the
  capability's rights, then installed a PTE, then recorded the mapping. A
  revoke that ran between the check and the record could mark the lineage dead,
  prune the recorded mappings, miss the run still being installed, and leave a
  live PTE after the syscall returned success. The current thread model runs one
  thread per domain, so two threads of one domain cannot reach the interleaving
  today; that is an accident of the scheduler, not an enforced property.

## Decision

- **Record every DRHD and every scope type.** The DMAR parser keeps up to eight
  units, each with its own base, segment, include-all flag, and up to 64 scopes.
  It records both type-1 endpoint scopes and type-2 sub-hierarchy scopes, and
  rejects a table whose checksum or structure is invalid.
- **Bring up every unit on segment zero.** `iommu::init` walks the recorded
  units, gives unit `i` its own register window at `REG_WINDOW + i * 0x1000`,
  and allocates a root table and queued-invalidation ring per unit. A unit that
  lacks `ECAP.QI`, lacks a supported `SAGAW`, or fails to enable is skipped.
  Functions it covers then have no domain, so they fail closed.
- **Attach a function to the unit that names it.** Discovery records, for each
  bus, the bridge it hangs off. `dmar_unit_for` matches a direct scope exactly,
  matches a type-2 scope for the named bridge and every bus below it by walking
  those parent links, and respects the include-all flag. `DmaDomain::attach`
  finds the live unit with that DRHD ordinal and programs that unit's context
  entry, DID, and IOTLB. `flush`, `translates`, and `detach` address the same
  unit through the stored ordinal, so a domain can never invalidate a different
  unit's cache.
- **Re-check revocation after installing the run.** `map_object` and
  `map_mmio` keep the pre-install check, then record the mapping and re-check
  the lineage. If it was revoked during the install, the call prunes the
  domain's revoked mappings (which removes this run if it is still recorded),
  performs a TLB shootdown when anything was removed, and returns failure. A
  concurrent revoke that records the mapping first removes it from its side, so
  either direction leaves no live PTE after a successful return. The re-check
  runs without holding the mappings lock, because the prune can shoot down
  remote TLBs and must not do so while another CPU spins on that lock with
  interrupts disabled (ADR-0034).

## Consequences

- A machine with several segment-zero remapping units gets each function
  attached to the correct unit, and a bridge described only by a type-2 scope no
  longer hides the functions below it. The boot log reports the number of units
  that came up.
- The parser and the parent-bridge walk are deterministic, so they run as boot
  self-tests on every machine, including one with no DMAR. QEMU cannot create
  two vIOMMUs on x86, so these self-tests are the coverage for the multi-unit
  path; the single-unit translation path is still proven by the ring-3 `dma`
  and `edu` probes.
- Non-zero PCI segments remain unsupported because the ECAM scanner only
  enumerates segment zero. A DRHD on another segment is parsed but never
  programmed, which is fail-closed.
- The map/revoke re-check adds one atomic load and, only on the losing side, one
  prune scan to a mapping syscall. The common path pays nothing beyond the
  existing pre-check.
- The interleaving itself still has no ring-3 proof, because a domain has one
  thread. It becomes testable when a domain can run more than one thread.

## Still open

- Non-zero PCI segments and a scanner that can reach them.
- A multi-threaded domain, which would let the map/revoke interleaving be
  exercised from ring 3 rather than only argued from the code.
