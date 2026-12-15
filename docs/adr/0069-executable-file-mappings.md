# ADR-0069: executable file mappings

- **Status:** implemented (M9 mapping follow-up)
- **Date:** 2026-12-15
- **Builds on:** ADR-0043, ADR-0062, ADR-0063, ADR-0068
- **Amends:** the `SYS_MMAP` flag word, not the syscall number or register map

## Context

ADR-0062 defined `SYS_MMAP` 39 as a private, non-executable copy and left
executable mappings open: "`MAP_SHARED`, writeback, and executable mappings
remain open. Each needs a real wire operation or a new policy decision."

Writeback is now ADR-0068. Executability needed only the policy decision, since
the wire transport already exists: an executable mapping is the same copy of
the same bytes, installed without `NX`. Two questions had to be answered.

First, or not at all: this ADR does not add a file-level `EXEC` right. A process
that can read a file's bytes can already feed them to `SYS_SPAWN_ELF` or
`SYS_EXEC`, which copy a caller buffer into fresh executable frames. Adding an
`EXEC` bit to `SYS_OPEN` and to `Rights::FILE` would therefore add ceremony,
not enforcement, and it would extend the open-flag ABI for no security gain.
What the kernel must enforce is W^X, and that it already can: every mapping
claims a fresh `MemoryObject`, and `MemoryObject::claim` refuses to make one
frame run both writable and executable.

Second, what an executable mapping means for a file. There is no page cache and
no demand paging, so the mapping is a snapshot copied at map time. Executing it
does not validate an entry point, arguments, or an ABI; it only makes the
copied bytes executable. Loading and running a program is still `SYS_SPAWN_ELF`
and `SYS_EXEC`, which parse the image first.

## Decision

### 1. Bit 2 is `MMAP_EXEC`, and it excludes write

`SYS_MMAP`'s `r8` gains one defined bit:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `MMAP_WRITE` | the private copy is writable |
| 1 | `MMAP_SHARED` | the mapped prefix is written back at `SYS_UNMAP` |
| 2 | `MMAP_EXEC` | the private copy is installed without `NX` |

Any other flag bit is `EINVAL`. `MMAP_EXEC` with `MMAP_WRITE` is `EINVAL`
because the request asks for one frame that is both writable and executable.
`MMAP_EXEC` with `MMAP_SHARED` is also `EINVAL`, directly or through the
existing rule that shared requires write. The handle needs `READ` and nothing
more, for the reason above.

The kernel passes the bit to `Domain::map_object_backed` as its `executable`
argument. That function clears `NX` only when the object was claimed
executable, so W^X remains an object property: a mapping cannot become
executable by lying about its flags after the PTE exists.

### 2. Executable and writable copies of one file are separate objects

Two mappings of one file are two `MemoryObject`s. One may be claimed writable
and another executable without violating W^X, because no page is both. The
kernel does not offer a way to make one page writable, flip it to executable,
and keep the frame, so there is no W^X window at all.

### 3. Zero fill is executable, revocation is unchanged

Bytes past EOF are zero-filled by the same copy loop, and the fill is inside
the executable run. That matches the ELF loader, whose `.bss` tail is zeroed in
executable frames; a zero byte decodes as `add [rax], al` and faults on the
first access, which is the intended behavior for data placed past a section.

An executable mapping follows ADR-0068's lifecycle exactly: it is released by
`SYS_UNMAP`, never written back, and discarded without I/O by revocation,
teardown, or a failed `exec` rollback.

## Verification

`fssupervisor` creates `tmp/code` with the six-byte stub `mov eax, 42; ret`,
maps it with `MMAP_EXEC` alone, checks the mapped bytes, serializes instruction
fetch with `CPUID`, and calls the mapping as a C function; the result must be
`42`, which is only reachable if the page is executable. It then asserts that
`MMAP_EXEC | MMAP_WRITE` and `MMAP_EXEC | MMAP_SHARED | MMAP_WRITE` both return
`EINVAL`. The marker is

```
fs-mmap: ok (executable copy, W^X)
```

and `make test` requires it on the first boot.

## Limits

- No demand paging. Mapping a 256 KiB executable range copies all of it before
  the call returns; the cost is the same as a private mapping, not lazy.
- No `msync`, no `mprotect`, and no way to change a mapping's rights after it
  exists. Getting different rights means a new mapping.
- An executable mapping does not make the mapped bytes a process. `SYS_SPAWN_ELF`
  and `SYS_EXEC` remain the only operations that parse an image, choose an entry
  point, and build a stack.
- No per-file execute permission distinct from read. See the context section for
  why that bit would not add enforcement.
