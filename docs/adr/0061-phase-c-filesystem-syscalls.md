# ADR-0061: Phase C filesystem syscalls 31–34

- **Status:** implemented (M9 Phase C)
- **Date:** 2026-12-13
- **Builds on:** ADR-0050, ADR-0053, ADR-0058

## Context

ADR-0050 reserved four syscall numbers for the filesystem operations that the
kernel tmpfs and the ring-3 server protocol both needed: rename, stat,
enumerate, and sync. The F1 and T6 slices implemented `SYS_OPEN` through
`SYS_UNLINK` and the server rings, but left 31–34 unassigned, so a ring-3
program could not observe metadata, list a directory, move a name, or ask a
backend to commit.

## Decision

Assign and implement `SYS_RENAME` 31, `SYS_STAT` 32, `SYS_ENUMERATE` 33, and
`SYS_SYNC` 34. The syscall layer checks the handle and rights; the backend
enforces its own policy. Neither backend can widen the caller's authority.

### `SYS_RENAME` 31

`rdi` source `Dir`, `rsi`/`rdx` source name, `r10` destination `Dir`,
`r8`/`r9` destination name. Requires `CREATE` on both directories. Both parents
must belong to the same mount; the tmpfs compares a per-tree mount id and the
proxy compares the mount and epoch, returning `EXDEV` otherwise. Only files
move; a directory is refused with `EACCES`. An existing destination file is
replaced atomically while both directory locks are held; a destination
directory, `.`, `..`, an embedded `/`, or an over-long name is refused. A
same-directory rename takes one lock; a cross-directory rename takes the two
locks in node-address order so concurrent renames cannot deadlock. Open
descriptions and the destination node's bytes survive the move.

### `SYS_STAT` 32

`rdi` a `Dir` or `File` handle, `rsi`/`rdx` an optional relative path, `r10`
destination, `r8` destination length (at least 32). A non-empty path requires
`LOOKUP` on the directory; a path on a file handle, or a missing output buffer,
is `EINVAL`. It writes four little-endian `u64`s: size, is-dir, writable,
children. Metadata is informational; it grants nothing and cannot be used to
name the object. The server answers from a directory token or an
open-description token.

### `SYS_ENUMERATE` 33

`rdi` `Dir`, `rsi` cursor, `rdx` destination, `r10` destination length (a
multiple of 48), `r8` unused. Requires `LOOKUP`. It writes up to
`length / 48` records of `{is_dir, name_len, name[32]}` and returns how many.
The caller advances the cursor by the result and stops at zero. The tmpfs has
no generation counter, so a concurrent mutation is observed by re-reading.
The server caps a reply at its 4 KiB inline slot and the kernel caps one call
at `MAX_CHILDREN`.

### `SYS_SYNC` 34

`rdi` a `Dir` or `File` handle, `rsi` durability level `0..=2`. It returns the
backend's committed sequence. The volatile tmpfs and the in-memory server both
return `0`, which is honest: they cannot promise durability across a crash. A
future durable mount must require `CONTROL` on a mount handle and return its
commit sequence; this slice does not invent that handle type.

### `SYS_CREATE` 29 and `SYS_UNLINK` 30 directory mode

`SYS_CREATE` reads a mode word from `r10`; bit 0 creates an empty directory and
returns a `Dir` handle, and every other bit is `EINVAL`. `SYS_UNLINK` reads the
same mode word; bit 0 removes an empty directory and every other bit is
`EINVAL`. Both require `CREATE` on the parent, exactly like the file forms, so
a directory cannot be created or removed through a handle that could not
create a file. A non-empty directory is refused with `EACCES` because recursive
removal needs a policy the backends do not have, and a mode-0 unlink of a
directory is refused the same way. The mode word is `arg1` on the server wire
protocol.

Because a writable subtree can now nest, the tmpfs bounds node count, not just
bytes: `MAX_TMPFS_NODES` (512) across the mount and `MAX_JOB_FS_NODES` (128)
per job, reserved when a node is created and refunded when its last reference
drops. Without that, a loop that creates an empty directory inside the previous
one pins unbounded kernel heap while charging no bytes. Boot trees and the
stateless proxy placeholder nodes are built before any ring-3 caller exists and
stay outside the counter; their size is fixed by construction, and the
per-domain handle table already bounds the placeholders.

### Server wire operations

The protocol gains `RENAME` (8), `STAT` (9), `ENUMERATE` (10), and `SYNC` (11).
`RENAME` sends the source token as the request token, the destination token in
`arg0`, the source name as the path field, and the destination name in the
payload. `STAT` replies with the 32-byte record above. `ENUMERATE` uses `arg0`
as the cursor and `arg1` as the requested count, and replies with 48-byte
records. `SYNC` uses `arg0` as the level and replies with the sequence in
`arg0`. The server validates every token, name, cursor, and reply bound before
it mutates the tree or fills a slot.

## Consequences

The syscall ABI now covers the filesystem operations the tmpfs and the server
both implement. `EXDEV` joins the errno set in the kernel and `libxero`, and
`SYS_SYNC` has a defined answer for volatile backends instead of an `ENOSYS`
hole.

Two limits are deliberate. Only files can be renamed, because recursive
directory movement needs a cycle-free subtree policy that the tmpfs does not
have. `SYS_SYNC` is a no-op today; a durable backend must add real commit
semantics and a mount/control handle rather than weakening this contract.

The server's table is bounded but recycled: 32 nodes, 16 entries per directory,
4032-byte files, and 16 open descriptions. `UNLINK` clears a node's name and
frees the slot once the last open description closes, and a same-directory
rename that replaces a name now removes the destination before renaming the
source, so an entry earlier in the directory cannot shift the wrong entry. The
phase-C supervisor proves this by running 40 create/write/unlink cycles over a
table that starts with only six seeded nodes. Per-attachment byte accounting is
still open: the mount-wide bound applies, but one attachment can consume it.

## Verification

Boot checks cover both backends:

- `fs-phasec: ok (rename, stat, enumerate, sync)` — a ring-3 flat probe over a
  real tmpfs `Dir`. It also creates a directory, refuses a non-empty `rmdir`,
  creates and unlinks a child, and removes the empty directory.
- `fs-phasec: proxy ok (rename, stat, enumerate, sync)` — the T6 supervisor
  over a live server mount through the request/reply rings. It repeats the
  mkdir/rmdir sequence, checks that a stale directory handle cannot name a
  recycled server slot, and runs 40 create/write/unlink cycles.

Both markers pass under KVM and TCG.

## Non-goals

No directory rename, no recursive removal, no durable journal, no file `mmap`,
no global root, no ambient authority, and no `SYS_FORK`. The syscall numbers
35 and 36 remain the mount/attach decision from ADR-0053.
