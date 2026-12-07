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
  frame leaves or returns to the bitmap. It is exact for the bitmap; frames in
  magazines are counted as used. Pressure checks read one atomic instead of
  walking the bitmap.
- **Global reserve.** `RESERVE_FRAMES` (256, 1 MiB) is a floor for user domains:
  `Domain::alloc_frame` fails once the bitmap's free count is at or below it.
  The kernel domain bypasses the check. The per-domain hard cap remains the
  primary bound; the reserve only guarantees that the machinery which would
  reclaim a runaway job can still run.
- **Double frees.** A freed frame is checked against the local magazine before
  it is cached; a duplicate already sitting in another CPU's magazine is not
  detected. The old allocator silently ignored double frees; the magazine keeps
  the local case safe but a cross-CPU double free is now a caller bug.

## Consequences

- The per-frame hot path no longer takes the global allocator lock. The lock is
  still there for refills, flushes, `reserve`, and `stats`.
- A frame freed on one CPU is reused on that CPU first. On a lightly loaded
  system this improves locality; on a busy one, magazines may retain up to 64
  frames per CPU, which the free counter reports as used.
- The free counter is conservative under pressure: cached frames are not
  available to a domain that is checking the reserve. That is the safe
  direction.
- `stats().free` no longer returns to the exact pre-allocation value after a
  free, because the frame may sit in a magazine. The deterministic frame and
  domain-teardown self-tests run before magazines are enabled and are
  unaffected.
- A batch refill can cross the reserve by up to 15 frames. The reserve is a
  guarantee for the kernel, not an exact accounting boundary.
