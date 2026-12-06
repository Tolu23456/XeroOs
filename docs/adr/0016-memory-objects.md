# ADR-0016: Memory objects and zero-copy mappings

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Handle transfer (ADR-0015) lets a domain pass authority to another domain, but
every message still carries only four words. Bulk data has to be copied through
the kernel, and two domains cannot look at the same bytes. M6 starts with a
refcounted memory object: physical pages with one owner and many mappings.

The design must preserve the existing invariants: a domain pays for what it
allocates, a mapping is only possible with a `MAP` right, and destroying a
domain must not free frames another domain still uses.

## Decision

- **`MemoryObject` owns the frames.** It holds `Vec<usize>` of zeroed physical
  pages and a `Weak<Domain>` back to the domain that paid for them. The weak
  link avoids a cycle: a domain can hold a handle to its own object.
- **The creator pays.** `MemoryObject::new(pages, &owner)` charges each frame to
  the creating domain through `Domain::alloc_frame`, after `ensure_capacity`, so
  the object obeys the same soft/hard quota as any other allocation. Dropping
  the last reference frees the frames through the owner if it still exists, or
  through the global allocator if the owner was destroyed first.
- **Mapping is not ownership.** `Domain::map_object` writes page-table entries
  for the object's frames and records `Mapping { virt, pages }` in a separate
  list. Teardown unmaps those entries but never frees the frames; the object
  frees them when its last `Arc` goes away. `Domain::reclaim_lru` never touches
  shared mappings.
- **No shadowing.** A map request fails if any target page is already mapped, if
  the address is zero or unaligned, or if a page-table frame cannot be
  allocated. A failed multi-page map unwinds the pages it already wrote.
- **Rights.** `Rights` gains `MAP`, `READ`, `WRITE`, and `EXEC`. The creator gets
  `Rights::MEMORY` (`MAP|READ|WRITE|EXEC|GRANT|CONTROL`). A map needs `MAP` and
  `READ`; asking for write also needs `WRITE`, and asking for execute also needs
  `EXEC`. A non-executable mapping sets `NX`, so data pages stay
  non-executable.
- **Syscalls.** `SYS_MEMORY_CREATE` (8, `rdi` pages) returns a handle.
  `SYS_MAP` (9, `rdi` handle, `rsi` virtual address, `rdx` flags: bit 0 write,
  bit 1 execute) maps the object. `SYS_UNMAP` (10, `rdi` address, `rsi` pages)
  removes a mapping previously created by `SYS_MAP`. Objects are capped at 1024
  pages (4 MiB) per request so one call cannot exhaust the allocator.
- **Zero-copy proof.** Two user domains share one page. The client creates it,
  maps it writable at `0x0100_0000`, writes a tag, and transfers the handle; the
  server maps the same object read-only at `0x0200_0000` and reads the tag. The
  monitor asserts `xero: shared memory ok`. A kernel self-test also maps one
  object into two address spaces and checks both roots translate to the same
  physical frame.

## Consequences

- Mapping a large object costs one page-table walk per page, not a copy. The
  object is the only place the frames are accounted.
- There is no copy-on-write and no page-level revocation yet. Unmapping one
  domain does not invalidate the other's mapping; the frames live until the last
  handle is gone.
- Rights are checked at map time only. Once mapped, the PTE carries the
  permission; there is no way to downgrade a live mapping short of unmapping it.
- `SYS_UNMAP` can only remove mappings the kernel recorded through `SYS_MAP`; a
  domain cannot unmap its code or stack through it.
- The object is contiguous only in the sense of a frame list; the mapping is
  contiguous in the virtual range. There is no physical contiguity requirement.
- Shared channels (paired rings) and page-fault-driven demand mapping are still
  open; this ADR covers the object and the direct map path.
