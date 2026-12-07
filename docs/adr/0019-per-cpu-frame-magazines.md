# ADR-0019: Per-CPU frame magazines and a global reserve

- **Status:** accepted
- **Date:** 2026-12-06

## Context

The frame allocator was one bitmap behind one global spinlock. Every page
fault, mapping, and teardown on every CPU serialized on that lock, and the
first-fit scan restarted from frame zero. Separately, ADR-0010 notes that a
runaway workload can consume every free frame before the supervisor gets a
chance to reclaim, because the allocator itself has no notion of a floor.

## Decision

- **Magazines in front of the bitmap.** Each CPU owns a small stack of frames.
  `alloc_frame` pops from the local magazine; when it is empty it takes the
  bitmap lock once and refills a batch of 16. `free_frame` pushes locally; when
  the magazine is full it flushes half back to the bitmap. The global lock is
  touched once per batch, not once per frame.
- **The bitmap stays authoritative.** A frame in a magazine keeps its bitmap bit
  set, so the bitmap can never hand the same frame to another CPU. The magazine
  is a cache of *used* frames, not a second free list.
- **Early boot uses the bitmap directly.** Magazines need `gs:0`, which only
  exists after `cpu::init`. Until then `CACHE_READY` is false and every
  allocation goes straight to the bitmap, so boot and the pre-scheduler
  self-tests stay deterministic.
- **A fast free counter.** `FREE` is updated under the bitmap lock whenever a
  frame leaves or returns to the bitmap. `CACHED` counts frames in magazines.
  `free_frames()` returns `FREE + CACHED`, because a cached frame is allocatable
  (locally, or by stealing). Pressure checks read two atomics instead of walking
  the bitmap.
- **Global reserve.** `RESERVE_FRAMES` (256, 1 MiB) is a floor for user domains:
  `Domain::alloc_frame` fails once `free_frames()` is at or below it. The kernel
  domain bypasses the check. The per-domain hard cap remains the primary bound;
  the reserve only guarantees that the machinery which would reclaim a runaway
  job can still run.
- **Per-frame ownership state.** A second array records `FREE`, `OWNED`,
  `CACHED`, or `RESERVED` for every frame. Transitions are compare-and-swap:
  allocating claims `FREE|CACHED -> OWNED`, freeing claims `OWNED -> CACHED`, and
  flushing claims `CACHED -> FREE`. Two CPUs racing to free the same frame have
  exactly one winner; the loser is ignored. This detects a cross-CPU double free
  without taking the bitmap lock, and it also rejects freeing a frame that is
  still cached or permanently reserved. The bitmap remains authoritative for
  scanning; the state array only adds the ownership dimension.
- **No stranded frames.** If the bitmap is empty and the local magazine is dry,
  allocation steals frames from other CPUs' magazines, one magazine lock at a
  time, before reporting exhaustion. The frames stay `CACHED`, so stealing does
  not change the counters. A permanent reservation first flushes every magazine,
  so a reserved frame cannot still be handed out.
- **Invalid addresses.** `free_frame` rejects an unaligned or out-of-range
  address before touching the state array or a magazine.

## Consequences

- The per-frame hot path no longer takes the global allocator lock. The lock is
  still there for refills, flushes, `reserve`, and `stats`.
- A frame freed on one CPU is reused on that CPU first. On a lightly loaded
  system this improves locality; on a busy one, magazines may retain up to 64
  frames per CPU. Those frames are reported as available because another CPU
  can steal them.
- The ownership state costs one byte per frame (256 KiB of `.bss` for the 1 GiB
  direct map). A two-bit packing would cut that to 64 KiB if memory ever
  matters; it does not at this size.
- A double free is now safe, not just detected: the duplicate transition fails
  before the frame is cached or returned to the bitmap. A use-after-free
  (freeing a frame that has since been reallocated to someone else) is still a
  caller bug; the state machine has no generation tag to distinguish the two
  owners.
- `stats().free` includes frames in magazines, so it is the number of frames a
  new caller can still obtain. The deterministic frame and domain-teardown
  self-tests run before magazines are enabled and are unaffected.
- A batch refill can cross the reserve by up to 15 frames. The reserve is a
  guarantee for the kernel, not an exact accounting boundary.
