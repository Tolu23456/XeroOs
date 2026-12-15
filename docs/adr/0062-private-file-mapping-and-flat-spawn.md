# ADR-0062: private file mappings and extended flat spawn

- **Status:** implemented
- **Date:** 2026-12-13
- **Builds on:** ADR-0025, ADR-0039, ADR-0041, ADR-0061

## Context

M9 closed the file surface through `SYS_SYNC`, but two gaps remained
deliberately open: a file could be read only through a description cursor, and
the flat-image spawn path (`SYS_SPAWN_IN`) could not give a child arguments or
inherited handles. The ELF path already had both through the `xeroboot`
bootstrap header.

Two ABI changes were needed, so both were proposed and approved before
implementation. The syscall numbers and register conventions are otherwise
fixed by `AGENTS.md`; this ADR records the additions and their limits.

## Decision

### `SYS_MMAP` 39

`SYS_MMAP` takes a file handle and maps a private copy of its bytes into the
caller's address space.

| Register | Meaning |
|---|---|
| `rax` | 39 |
| `rdi` | file handle; requires `READ` |
| `rsi` | address hint; `0` lets the kernel choose, otherwise page-aligned |
| `rdx` | length in bytes, `> 0` |
| `r10` | file offset, page-aligned |
| `r8` | flags; v1 defines only bit 0 `MMAP_WRITE` |
| `r9` | must be `0` |

The kernel copies the file's bytes into fresh frames before installing the
mapping. The frames are a `MemoryObject` charged to the caller's domain and job,
and the existing mapping list and `SYS_UNMAP` path own their lifetime, so no new
unmap form is needed. Bytes past EOF are zero-filled, and the tail of the last
page is zero.

v1 is deliberately narrow:

- **Private only.** Writes stay in the mapping and never reach the file. There
  is no writeback and no shared mapping.
- **Non-executable.** No flag selects `PROT_EXEC`; every mapping is installed
  with `NX`, so `SYS_MMAP` cannot create a writable-executable pair.
- **Bounded.** One mapping is at most `MAX_MMAP_PAGES` (64, 256 KiB). A hint
  must not overlap an existing mapping; a hint-less call searches from
  `MMAP_BASE` for a free run.
- **One backend in v1.** The in-kernel tmpfs supports random access and is
  accepted. A ring-3 server proxy keeps its offset in the server's descriptor
  table, so mapping one returns `EINVAL` rather than disturbing a shared
  description. A later read-at wire operation can lift this without changing
  the syscall ABI.

Errors: `EFAULT` for a bad user copy, `EBADF` for a dead or non-file handle,
`EACCES` for a handle without `READ`, `EINVAL` for a bad flag, alignment,
overlap, zero length, or proxy backend, and `ENOMEM` when a frame or page-table
allocation fails.

### Extended `SYS_SPAWN_IN` 24

Bit 63 of `rdx` selects a versioned block in `r9`. Valid handles never set that
bit, so an old caller is unchanged: its `r8`, `r9`, and `r10` are ignored
exactly as before. The low 63 bits remain the job handle; `0` selects the
caller's job, matching `SYS_SPAWN_ELF` and `SYS_SPAWN_FDS`.

The block is 48 bytes:

```text
+0  u32 magic ("SIN1")     +4  u16 version        +6  u16 handle_count
+8  u32 argv_count        +12 u32 envp_count
+16 u64 handles_ptr       +24 u64 argv_ptr       +32 u64 envp_ptr
+40 u64 reserved
```

`argv_ptr` points at the same `count:u64` plus `(pointer,length)` block that
`SYS_SPAWN_FDS` accepts. Version 1 has no environment ABI, so `envp_count` and
`envp_ptr` must be zero. The magic, version, counts, pointers, and reserved word
are validated before a child is created; every handle is resolved with
`Rights::GRANT` and cloned with its rights and revocation lineage, exactly like
`SYS_SPAWN_FDS`.

The extended child starts with the ELF stack layout: a four-page NX stack just
below `USER_TOP`, `rsp` at `STACK_BOOTSTRAP_BASE`, and the `xeroboot` header
(magic, `argc`, `argv`, `envp = 0`, handle count) followed by the handles,
argument pointer array, and strings. Legacy flat children keep the old entry
layout (`rsp` at the top of a two-page stack, no header), so no existing image
changes.

## Consequences

- `libxero` gains `mmap`, `munmap`, `spawn_in_fds`, and `spawn_in_fds_args`.
- The `files` probe maps a two-page writable view, proves the bytes, zero-fill,
  overlap refusal, reserved-flag and alignment errors, and that a private write
  does not reach the file.
- The `jobs` probe spawns a flat child with one inherited endpoint and one
  argument; the child checks the header and sends a word back through the
  inherited handle.
- Server-backed `mmap` was lifted by ADR-0063's `READ_AT`. `MAP_SHARED` and
  writeback are defined by ADR-0068 as a copy written back at `SYS_UNMAP`; they
  are not coherent shared pages. Executable mappings are defined by ADR-0069 as
  the same copy installed without `NX`, with W^X enforced at the flag word.

## Alternatives considered

- **Reuse `SYS_MAP` 9.** A file handle is not a memory object, and overloading
  the flag word would make an existing call mean two things. Rejected.
- **Map the file frames directly.** The tmpfs owns a growable `Vec<u8>` with no
  object identity per page, and the server owns its bytes behind an RPC
  boundary. A private copy is the only design common to both backends without
  inventing page ownership. Rejected for v1.
- **Require `SYS_SPAWN_FDS` for inheritance.** It works for ELF images, but a
  flat image is the documented programmatic spawn path used by the job probes.
  An optional, versioned extension keeps that path useful without changing the
  legacy register contract.
