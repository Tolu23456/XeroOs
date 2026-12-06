# ADR-0004: Memory bring-up (frames, paging, heap)

- **Status:** accepted
- **Date:** 2026-12-06

## Context

M1 needs physical frames, a paging API, and a kernel heap. The boot stub already
identity-maps the first 1 GiB with 2 MiB pages; the kernel is linked at 1 MiB;
QEMU is configured with 512 MiB. The higher-half switch and per-domain page
tables are deliberately later (M4).

## Decision

- **Frame allocator:** a bitmap over 4 KiB frames. The bitmap describes up to
  4 GiB, but only frames below the 1 GiB identity map are handed out until M4.
  Frames outside the firmware's available ranges, and everything below
  `__bss_end`, are reserved at boot. Every allocated frame is zeroed.
- **Paging:** kernel-owned four-level tables in `.bss`, identity-mapping the
  first 1 GiB with 2 MiB huge pages. `map_page`/`unmap_page` split huge pages on
  demand, allocate page tables from the frame allocator, and use `invlpg`;
  splitting reloads CR3 to drop stale huge-page TLB entries.
- **Heap:** a 1 MiB static first-fit free list behind a spinlock, exposed as
  `#[global_allocator]`. It guarantees alignment up to 16 bytes and returns
  null for larger alignments until a slab allocator replaces it.
- **Boot stack:** 128 KiB in `.bss`.

## The stack-overflow lesson

The first implementation reset the frame bitmap with
`*allocator = BitmapAllocator::new()`. `new()` returns a 128 KiB value, and the
compiler materialized that temporary on the boot stack, which was then 64 KiB.
The overflow wrote `0xFF` across `.bss`, including the heap's spinlock, which
deadlocked on first use.

Two rules follow:

1. Large structures are initialized **in place** (`reset()` fills the existing
   bitmap); they are never constructed by value on the stack.
2. The boot stack is a fixed budget, not an infinite resource. It is now
   128 KiB and any future large stack frame must be justified.

## Consequences

- `IDENTITY_LIMIT = 1 GiB` remains the direct-map boundary; ADR-0007 added the
  higher-half mapping but did not enlarge the mapped physical window.
- Page-table frames are not reclaimed when a table becomes empty yet.
- Heap allocations with alignment greater than 16 bytes fail; the slab
  allocator will lift this.
- Frame zeroing costs time on allocation but prevents kernel data from leaking
  into a future domain.
- Per-domain address spaces can reuse the same walk/split helpers; only the
  root and the ownership accounting change.
