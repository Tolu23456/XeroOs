# ADR-0041: Exec and explicit file-description inheritance

- **Status:** accepted
- **Date:** 2026-12-11

## Context

`SYS_SPAWN_ELF` (ADR-0040) creates a new process from a static image, but it
gives the child only the image and a stack. A shell-like program needs two more
things: it must be able to replace its own image without losing the authority it
already holds, and it must be able to start a child with a chosen set of open
descriptions. Duplicating a whole address space implicitly, as `fork` does,
would copy every mapping and every handle at once; that is both a large
implementation and a way to hand a child authority the parent never intended to
pass on.

The handle table already has the right primitive: a `Cap` carries an object, a
right set, and a shared revocation cell. Cloning that value into another domain
passes exactly the authority the parent named, and revoking the original still
revokes the child's copy.

## Decision

### `SYS_EXEC` (41)

- `rdi` is the user image pointer and `rsi` the byte length. The image is
  copied into a bounded kernel buffer with `user::copy_from_user` and parsed by
  the same `elf::parse` used by `SYS_SPAWN_ELF`; the parser is not forked.
- The calling process keeps its domain, its job, and its entire handle table.
  Exec changes the image, not the authority. In particular, a handle the old
  image held is still valid after exec, with the same rights and the same
  revocation lineage.
- The old private regions (code and stack, or any other region the kernel
  mapped into the domain) are **detached** first: their page-table entries are
  removed but their frames are retained. The new image is then mapped into the
  same address space. If mapping or the bootstrap write fails, every partial
  new region is released, the old frames are remapped, and the syscall returns
  `ENOMEM` with the old image runnable. On success the old frames are returned
  to the allocator.
- `EINVAL` (malformed image) and `EACCES` (a `PF_W | PF_X` segment) are
  produced by the parse before anything is detached, so those refusals touch no
  mapping at all.
- A segment or the replacement stack that overlaps an existing shared or device
  mapping is refused with `EINVAL`, also before detaching. Shared mappings and
  their handles survive exec, so the new image may not be installed on top of
  one.
- The return frame is rewritten so ring 3 resumes at the new `e_entry` with a
  fresh two-page NX stack and no general register inherited from the old image.
  Exec never returns to the old code.

### `SYS_SPAWN_FDS` (42)

- `rdi`/`rsi` are the image pointer and length, `rdx` is the job handle (zero
  selects the caller's job, as in `SYS_SPAWN_ELF`), `r10` points at an array of
  handle numbers, and `r8` is the count (`0..=8`). A larger count is `EINVAL`.
- Every listed handle is resolved with `Rights::GRANT` *before* a child domain
  is created. The capabilities are cloned into the child in list order with
  `Cap::clone`, which preserves both the requested rights and the shared
  revocation cell; no fresh lineage is minted. A missing, stale, or ungrantable
  handle returns `EBADF`/`EACCES` and leaves no child, no process handle, and no
  partially filled child table.
- `SYS_SPAWN_IN` (24) keeps its existing ABI and is not reused. The flat
  `SYS_SPAWN` and `SYS_SPAWN_ELF` paths keep their current stack behavior.

### Bootstrap array

A fresh stack has two pages just below `USER_TOP`. For `SYS_SPAWN_FDS` and
`SYS_EXEC`, the kernel reserves the top 512 bytes as a handle array and sets
the initial `rsp` to its base:

```text
rsp + 0x00 : handle 0
rsp + 0x08 : handle 1
rsp + 0x10 : handle 2
...
```

There is no count word; the spawner and the image agree on the list, in the
same way a richer ABI agrees on `argc`. The array is above the initial stack
pointer, so ordinary pushes and the red zone cannot overwrite it. For
`SYS_SPAWN_FDS` the entries are the child handle numbers in the order the parent
listed them. For `SYS_EXEC` they are the caller's live handles in handle-table
order, which is how the new image finds authority it already owned.
`SYS_SPAWN` and `SYS_SPAWN_ELF` are unchanged and still enter with the ordinary
stack top.

### Frame accounting

`Domain::detach_regions` removes every private region from the reclaim list and
clears its PTEs without dropping the frames. `Domain::restore_regions` remaps
them if the replacement cannot be installed. On success `release_detached`
calls `free_frame` for each old frame, and the exec path records the number of
frames released and checks `charged() == owned_frames()` (live region frames
plus page-table frames). A successful exec therefore returns the old image's
frames to the allocator rather than merely forgetting the mappings.

## Proof from ring 3

`execprobe` receives a read-only and a writable directory capability. It opens
`base/hello` read-only and creates `tmp/note`, then:

1. spawns `fds_child` with `SYS_SPAWN_FDS` and the two file descriptions;
2. waits for status 0; the child read the inherited bytes and wrote
   `child wrote\n` through the inherited writable description;
3. reads its own original writable description and gets EOF, proving the child
   advanced the shared description offset;
4. reopens `tmp/note` with a fresh description and reads the child's bytes from
   offset zero, proving the node is shared while descriptions are separate;
5. attenuates the read handle to drop `GRANT`, attempts the spawn again, and
   requires `EACCES`;
6. asks `SYS_EXEC` for a version of the exec payload whose executable segment
   is also writable, requires `EACCES`, and keeps running;
7. asks `SYS_EXEC` for the valid payload. The new image opens `hello` through
   the inherited directory handle, reads it, prints `xero: exec ok`, and exits
   0.

The monitor reports `fds    : ok (child reads, parent sees write)` and
`exec   : ok (image replaced, handles kept)`; the Makefile also requires the
marker and the existing `elf` line.

## Refusal and rollback rules

- Parse and validate the entire image before detaching anything. `EINVAL` and
  `EACCES` therefore leave the old image mapped and running.
- Refuse a replacement whose segments or stack overlap a shared or device
  mapping before detaching anything; those mappings (and their handles) are not
  replaced by exec.
- Resolve every inherited capability before creating a child. A rejected list
  cannot produce a child or a parent process handle.
- If mapping the new image or writing its bootstrap fails, release the partial
  new regions, remap the detached old regions, and return `ENOMEM`. The old
  image is runnable when the syscall returns.
- A killed job still returns `EKILLED` before a child is created.

## Non-goals

- `SYS_FORK`. Implicit authority duplication would copy the address space and
  every handle, and it would let a child inherit objects the parent did not
  explicitly choose. The explicit handle list plus exec covers the shell use
  case without copy-on-write or an ambient handle policy.
- `argv`, `envp`, an auxiliary vector, and a real process entry ABI.
- Close-on-exec, descriptor renumbering, or a per-process descriptor table
  layered over the handle table.
- Replacing shared `MemoryObject` or device mappings during exec. Exec replaces
  the private image regions; shared mappings and their handles stay as they
  were.
- Lazy or file-backed mappings, dynamic linking, and non-x86_64 images.

## Consequences

- Authority survives exec exactly as the handle table describes it, and a child
  receives only the handles the parent listed with `GRANT`.
- Exec retains the old image frames until the replacement is installed, so it
  needs headroom for both images. A domain already at its hard frame cap can
  therefore refuse an exec that would fit after the old image is released; the
  refusal is `ENOMEM` and the old image keeps running.
- An exec refusal is recoverable in ring 3: the old image continues to run and
  can report or retry the failure.
- The bootstrap array is a small, documented ABI rather than a guess at handle
  table indices. It costs at most 512 bytes of the child's stack.
- `fork` remains unavailable; programs that need a child start one explicitly
  with `SYS_SPAWN`, `SYS_SPAWN_ELF`, or `SYS_SPAWN_FDS`.
