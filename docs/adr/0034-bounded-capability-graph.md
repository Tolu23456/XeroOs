# ADR-0034: A bounded, cycle-free capability graph

- **Status:** accepted
- **Date:** 2026-12-09

## Context

An adversarial audit of commit `28b4a97` tried to escape the capability model
from ring 3. Two findings were confirmed exploitable:

- **Unbounded reference cycle.** `SYS_SEND_CAP` refused only an endpoint sent
  through itself. An endpoint whose queue held a namespace, while the namespace
  held the endpoint, was an uncollectable strong-reference cycle. A ring-3 loop
  could create these pairs faster than the kernel could reclaim them and drive
  the fixed 1 MiB heap into `alloc_error_handler` and `panic!`. That is a
  system-wide denial of service from an unprivileged domain.
- **Rebind did not revoke mappings.** Replacing a namespace entry called
  `Cap::revoke`, which invalidated lookups but did not prune page-table entries.
  `SYS_REVOKE` did prune, so the two revocation paths disagreed. A client that
  had already resolved and mapped the old capability kept read/write or
  device-BAR authority after re-registration.

The audit also found two fail-open paths: `pci::set_enabled(false)` set the
memory-space bit but never cleared the bus-master bit, and DMA teardown freed
frames and second-level tables even when the IOTLB invalidation failed.

## Decision

- **Reject edges that close a cycle.** Before an endpoint queues a capability,
  or a namespace stores one, the kernel checks whether the object being stored
  can already reach the container by strong references. The walk follows
  queued endpoint capabilities and namespace entries, snapshots each object's
  edges under its own lock, and releases the lock before descending. A cycle is
  refused with `EACCES`; an allocation failure during the walk is also refused,
  because guessing would be fail-open. This also subsumes the old direct
  self-reference checks.
- **Bound the number of live objects.** Every object a domain can name is
  created through `Object::try_arc`, which charges a global counter before the
  allocation and refuses with `ENOMEM` at 512 live objects. `Drop` returns the
  charge. Boot creates a few dozen objects, so the limit leaves room for real
  services while keeping the worst case below a fraction of the heap. A cycle
  that still forms through a path the walk cannot see (for example a blocked
  sender holding a capability on its kernel stack) is now a bounded leak
  instead of an allocation-failure panic.
- **Every revocation is the same revocation.** `Cap::revoke` marks the lineage,
  masks a device's interrupt line, drops its DMA domain, and prunes every
  mapping whose lineage is revoked. `SYS_REVOKE` and a namespace rebind both go
  through it, so no caller can stop lookups while leaving a PTE alive.
  `Namespace::bind` removes the old capability under the entry lock and revokes
  it after releasing that lock: pruning performs a TLB shootdown, and holding a
  lock across an IPI wait can deadlock against a CPU spinning on it with
  interrupts disabled.
- **Clearing a grant clears bus mastering.** `pci::set_enabled(address, false)`
  clears the bus-master bit rather than only setting memory decoding. A function
  without a DMA domain therefore cannot master host memory even if firmware
  left the bit set.
- **Invalidation failure leaks, never reuses.** If the unit does not confirm a
  domain or context invalidation, `unmap` keeps the mapping, its frames, and its
  IOVA, and `detach` leaks the DID, tables, and mapped objects. Returning those
  resources to the allocator could let a stale cached translation reach a new
  owner. A wedged IOMMU costs memory, not isolation.

## Consequences

- An unprivileged domain can no longer exhaust the kernel heap by constructing
  capability cycles, and a rebind now removes the authority it replaced. Both
  are exercised from ring 3: the `caps` probe maps through a resolved
  capability, rebinds the name, and reuses the old address; it then attempts
  the endpoint/namespace cycle 2000 times and requires `EACCES` each time.
- Cycle detection costs a bounded graph walk on `SYS_SEND_CAP` and `SYS_BIND`,
  not on the hot send/receive path. Endpoint and namespace capacities already
  bound each node's out-degree.
- The object budget is global, not per domain. A hostile domain can consume the
  shared budget and make other domains' `SYS_ENDPOINT_CREATE`,
  `SYS_NAMESPACE_CREATE`, `SYS_MEMORY_CREATE`, and process spawn return
  `ENOMEM`. That is a resource-exhaustion nuisance, not a panic or an authority
  violation; per-domain accounting is the next refinement if it matters.
- A failed invalidation intentionally leaks memory. The kernel has no recovery
  path for a wedged VT-d unit, and silently reusing the frames would break the
  guarantee that a revoked mapping is dead.
- DMAR still uses only the first DRHD, segment zero, and direct endpoint scopes.
  A function covered by an additional unit or by a type-2 sub-hierarchy scope
  gets no DMA domain, so bus mastering is cleared and it cannot DMA. That is
  fail-closed but unavailable; multi-unit support is still open.

## Still open

- Multiple DRHDs, non-zero segments, and type-2 scope traversal.
- Per-domain object budgets instead of one global counter.
- Cycle edges through blocked senders' pending messages, which are currently
  bounded by the thread count rather than traversed.
- A map/revoke race between two threads of one domain. The current thread model
  runs one thread per domain, so it is not reachable; a multi-threaded domain
  will need the handle-table operation and the mapping to be atomic with
  respect to revocation.
