# ADR-0010: Per-domain frame accounting and soft quotas

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Order II says nothing may take more than its share, and ADR-0002 settles the
memory-pressure policy: reclaim the least-recently-focused region *inside the
job that caused the pressure*. The frame allocator is currently global, so a
runaway workload can consume every free frame and starve the rest of the
system. There is no per-domain accounting and no fallible allocation path.

The owner chose soft quotas plus an OOM victim over a hard quota with immediate
`ENOMEM`. Soft quotas let a job use spare memory when the system is quiet while
still bounding it under pressure.

## Decision

- **Domains charge frames.** `Domain::alloc_frame` reserves a charge with a
  compare-exchange before touching the global allocator, so concurrent
  allocations cannot overshoot the hard cap. `free_frame` drops the charge.
  The kernel domain is unlimited and uncharged.
- **Regions are the reclaim unit.** Frames are grouped into regions with a
  monotonic focus stamp. `ensure_capacity` reclaims the least-recently-focused
  *unpinned* region of the requesting domain until the request fits under the
  soft share, or nothing reclaimable remains. Pinned regions (code, stacks,
  page tables) are never reclaimed.
- **Soft, then hard.** A domain may grow past its soft share when reclaim has
  nothing to give, but `alloc_frame` returns `None` at the hard cap. The caller
  unwinds its partial allocation, so failure stays local.
- **Reclaim never runs under the paging lock.** `alloc_frame` only allocates and
  charges; `ensure_capacity` performs reclaim and runs before a caller takes the
  paging lock. This keeps the lock order acyclic when regions become user
  mappings.
- **Focus is reported, not inferred.** `focus_region` moves a region to the
  front of the order. The compositor will call it when focus changes; until
  then the boot test drives it directly.

## Consequences

- A domain at its hard cap gets a local failure; other domains are untouched.
- The boot self-test proves both paths: pinned regions make the hard cap fail,
  and a 2-frame request past the soft share reclaims the colder region while
  the warmer one survives.
- The reclaim path is not yet wired to the global allocator's low-water mark.
  Today it is driven by the soft share; a global watermark and cross-domain
  pressure signal arrive with the memory supervisor.
- Regions are identified by their frame set for `focus_region`. That is enough
  while regions are unique runs; shared memory objects will need stable ids.
- Per-domain page tables and KPTI are the next change. Page-table frames will be
  charged through `Domain::alloc_frame` and freed by walking the tree, not
  through the region list.
