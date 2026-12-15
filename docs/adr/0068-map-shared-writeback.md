# ADR-0068: `MAP_SHARED` as writeback at unmap

- **Status:** implemented (M9 durability follow-up)
- **Date:** 2026-12-15
- **Builds on:** ADR-0062, ADR-0063, ADR-0064, ADR-0067
- **Amends:** the `SYS_MMAP` flag word, not the syscall number or register map

## Context

ADR-0062 defined `SYS_MMAP` 39 as a private copy and left `MAP_SHARED`
deliberately open: "shared or writable-through mappings ... need a real wire
operation or a new policy decision". Two things were missing.

First, a wire operation. The protocol had `READ_AT` but no absolute-offset
write, so copying mapped bytes back through a server-owned file would have had
to move the shared open-description cursor.

Second, a policy. The kernel has no page cache, and the tmpfs owns a growable
`Vec<u8>` while a server owns its bytes behind a capability boundary. The
frames installed by `SYS_MMAP` belong to the mapping's `MemoryObject`, not to
the file. There is therefore no page the file and the mapping could share, and
inventing shared page ownership would have to change one backend or the other
before it could change the syscall.

## Decision

### 1. Bit 1 is `MMAP_SHARED`, and it requires bit 0

`SYS_MMAP`'s `r8` gains one defined bit:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `MMAP_WRITE` | the private copy is writable |
| 1 | `MMAP_SHARED` | the mapped prefix is written back to the file at `SYS_UNMAP` |

Bit 2 `MMAP_EXEC` was defined later by ADR-0069 and cannot be combined with
this flag, because shared writeback requires write and an executable mapping
must not be writable.

`MMAP_SHARED` without `MMAP_WRITE` is contradictory and returns `EINVAL`; at
this increment every other flag bit still returned `EINVAL` (ADR-0069 later
defined bit 2). The register map, the syscall number, and `SYS_UNMAP`'s
arguments are unchanged.

A shared mapping also requires `WRITE` on the file handle. A private writable
mapping still needs only `READ`, because its writes never reach the file; the
shared path does reach the file, so the capability that authorizes writing it
must be present at map time. The kernel clones the `Arc<File>` into the mapping
record, so the authority lives exactly as long as the mapping.

### 2. Shared means write-back, not coherence

The mapping is still a fresh copy in fresh frames, exactly the private path.
What changes is that the kernel records `{file, offset, len}` with the mapping.
When `SYS_UNMAP` removes it, the kernel copies the mapped bytes back through
`File::write_at` before clearing the PTEs and dropping the object.

The policy is explicit about what this is not:

- **Not coherent.** Two mappings of one file are snapshots. Neither observes
  the other's writes. POSIX `MAP_SHARED` coherence would require shared page
  ownership, which no backend has.
- **Whole-range, last unmap wins.** There is no dirty tracking, so an unmap
  copies the whole mapped prefix even when the caller changed one byte. A
  concurrent direct write inside that range is overwritten. Tracking dirty
  pages with the x86 dirty bit is a possible later refinement, not part of this
  decision.
- **No extension past the file.** `len` for writeback is the file prefix that
  existed when the mapping was copied, not the page-rounded mapping length.
  Mapping a short file cannot append the zero fill. A byte in the mapping past
  that prefix is dropped on unmap.
- **Unmap only.** Revocation, domain teardown, and a failed `exec` rollback
  discard mappings without I/O. Revocation must stay immediate, and teardown
  must not block in a filesystem request. A process that exits without unmapping
  loses its unsynced mapped writes. This is the same "durability is not a
  guarantee" limit the durable server already documents.
- **Failure is reported once.** If writeback fails, the mapping is still
  removed and `SYS_UNMAP` returns `EIO`. The caller cannot retry by unmapping
  again; the bytes are gone. The PTE run is never left live after the frame
  object is dropped.

### 3. Wire operation `WRITE_AT` 13

Add `WRITE_AT` beside `READ_AT`: file token, `arg0` file offset, inline data,
reply `arg0` bytes written, and the server description offset untouched. The
server marks the tree dirty, checks the node is writable, bounds the result by
`MAX_DATA`, and grows `node.len` exactly like `WRITE`. The kernel wraps it as
`File::write_at`, which the tmpfs implements directly and the proxy forwards in
`MAX_IO` chunks (the same 4032-byte inline slot bound).

## Verification

`fssupervisor` creates `tmp/shared`, writes `shared-mapping-v1`, maps 18 bytes
with `MMAP_SHARED | MMAP_WRITE`, changes the first byte, and proves the file is
still untouched while the mapping is live. `munmap` then makes the file read
`Xhared-mapping-v1`. It also asserts that `MMAP_SHARED` without `MMAP_WRITE`
returns `EINVAL` and that a read-only handle returns `EACCES`.

The first boot then commits the tree through `SYS_SYNC` and restarts mount A.
The reboot boot, which only runs after the host killed the first VM, reads
`tmp/shared` back and prints `fs-reboot: shared writeback survived`, so the
written-back bytes reached a durable generation through the mapped range and
not through a direct file write.

`make test` passes under both KVM and TCG, and the `files` probe still proves
that a private writable mapping does not reach its file and that an undefined
flag is refused.

## Limits

- No cross-mapping coherence, no `msync` equivalent, and no writeback on
  process exit. A caller that needs durability calls `SYS_UNMAP` and then
  `SYS_SYNC`.
- Writeback is one `MAX_IO` request per 4 KiB of mapping, so unmapping 256 KiB
  takes up to 64 proxy round trips. The bound matches `MAX_MMAP_PAGES` and is
  not on the boot path.
- The mapping holds an `Arc<File>`, which keeps one description and its node
  reference alive until unmap. A caller cannot recycle the server's descriptor
  table by closing the handle while a shared mapping still exists.
