# ADR-0039: Files as capabilities — open descriptions and a subtree tmpfs

**Status:** accepted, M9 first increment
**Date:** 2026-12-11

## Context

M7 gave a domain handles to objects and a namespace that resolves a name to a
capability. M8 gave it devices. A program still could not name a file, so there
was no way to build a shell, an image loader for anything larger than a flat
blob, or the Linux personalities later milestones need. M9 introduces the file
object and the first filesystem, and the shape chosen here becomes the base for
every later file-backed service.

The standing constraints are the three Orders: a handle must be the only way to
reach an object, a path must not be able to escape what the caller was granted,
and a hostile program must not be able to grow kernel memory without bound.

## Decision

### Two object classes

- **`Object::Dir`** wraps a directory node. A handle to it carries
  `Rights::DIR` (`LOOKUP | CREATE | GRANT | CONTROL`) or a narrower set. There
  is no global root and no `"/"`: a directory capability names a subtree.
- **`Object::File`** wraps an **open file description**: a shared node plus a
  private 64-bit offset. Cloning the handle, therefore, shares the cursor, the
  same way `dup` does in POSIX. A fresh `SYS_OPEN` creates a fresh description.

The node itself is a plain `fs::Node` holding either file bytes or a directory
entry list. A node never holds a kernel object, so the filesystem cannot
introduce a cycle into the capability graph that ADR-0034 bounds.

### Relative resolution, containment is refusal

`SYS_OPEN` takes a directory handle and a relative path. Resolution walks one
component at a time:

- `""` and `"."` are skipped; a leading or trailing slash is harmless.
- `".."` returns `EACCES`. It is a containment violation, not a step to a
  parent: reaching a parent requires a different capability, which is exactly
  the authority a caller may not have.
- A missing component returns `ENOENT`, a component longer than `NAME_MAX`
  returns `EINVAL`, and a name in another subtree is simply absent.

Because the kernel returns a separate subtree handle to each consumer, two
domains can share one tmpfs while neither can name the other's subtree. That is
a kernel-enforced property, not a naming convention.

### Rights decide the direction at open time

`SYS_OPEN` flags are bit 0 read and bit 1 write. The installed handle carries
exactly `READ`, `WRITE`, or both, plus `GRANT | CONTROL`; the syscall that
performs the operation checks the right before touching the object:

- `SYS_READ` requires `Rights::READ`.
- `SYS_FILE_WRITE` requires `Rights::WRITE`.
- Opening a node that is not writable with the write flag returns `EACCES`, and
  writing through a read-only description returns `EACCES` as well. Both are
  proven separately: the first is an object rule, the second is a handle rule.

`SYS_CREATE` requires `Rights::CREATE` on the directory and returns a
read-write handle. It refuses a duplicate with `EEXIST`, a path separator, `.`
or `..` with `EINVAL`, and a full directory with `ENOMEM`.

### Bounded storage and bounded copies

- `MAX_CHILDREN` (16) names per directory, `MAX_FILE_BYTES` (16 KiB) per
  file, and `MAX_TMPFS_BYTES` (128 KiB) for all files together. Per-file limits
  alone would still let a loop fill several directories and consume a large part
  of the kernel heap; the shared budget is charged atomically on growth and
  released when the last description of a node drops, so an unlinked but open
  file keeps its bytes charged until it is closed.
- `SYS_CREATE` is charged against all three. It creates the name only when the
  handle table has room, and removes it again if the object or handle install
  fails, so a refused create never leaves a name no handle can reach.
- `MAX_FILE_IO` (1024 bytes) bounds the kernel bounce buffer for one read or
  write. A larger request returns `EINVAL`; a caller loops, and a short read is
  legal POSIX behaviour.
- A write past the current end charges the shared budget, grows the file with
  zeroes, and uses `Vec::try_reserve` so allocation failure becomes `ENOMEM`
  instead of a panic; a failed reserve refunds the charge.
- `SYS_SEEK` refuses a negative result and any offset above `MAX_FILE_BYTES`.

### Validate before consuming

Like `SYS_RECV`, `SYS_READ` validates the destination range before it moves the
file offset or copies anything. A bad pointer must not consume bytes the caller
never receives. `SYS_FILE_WRITE` copies the user range into the bounce buffer
first, so the object lock is never held while touching user memory.

### ABI

| Number | Name | Arguments | Returns |
|--------|------|-----------|---------|
| 25 | `SYS_OPEN` | `rdi` dir handle, `rsi` path, `rdx` length, `r10` flags | file or dir handle, or a negative error |
| 26 | `SYS_READ` | `rdi` file handle, `rsi` destination, `rdx` length | bytes read (0 at EOF) |
| 27 | `SYS_FILE_WRITE` | `rdi` file handle, `rsi` source, `rdx` length | bytes written |
| 28 | `SYS_SEEK` | `rdi` file handle, `rsi` signed offset, `rdx` whence | new offset |
| 29 | `SYS_CREATE` | `rdi` dir handle, `rsi` name, `rdx` length | read-write file handle |
| 30 | `SYS_UNLINK` | `rdi` dir handle, `rsi` name, `rdx` length | 0, `ENOENT`, `EACCES`, `EINVAL` |

## Proof

`user/files.S` runs in its own domain with two handles: a read-only `base`
subtree and a writable `tmp` subtree. Stage by stage it proves:

1. open and read `base/hello`, compare every byte, then observe EOF;
2. seek to zero and read a five-byte prefix;
3. a write open of the read-only file returns `EACCES`;
4. `base/../tmp/scratch` returns `EACCES` (containment);
5. `base/missing` returns `ENOENT`;
6. `base/docs` resolves as a directory and `readme` inside it opens and reads;
7. `SYS_CREATE` in `tmp` succeeds, write/seek/read round-trips, and a second
   create returns `EEXIST`;
8. reading a closed handle returns `EBADF`;
9. `tmp/../base/hello` returns `EACCES`, proving the writable subtree cannot
   name the read-only one;
10. a read-only description of a writable file refuses `SYS_FILE_WRITE`;
11. a per-domain namespace binds the subtree under a name, `SYS_LOOKUP`
    resolves it to a fresh handle, and that handle opens the same file. The
    mount view is therefore names-to-capabilities inside a domain, not a kernel
    path table;
12. `SYS_UNLINK` removes a name while the open description still reads the
    bytes it wrote, a second unlink returns `ENOENT`, and a directory is
    refused with `EACCES`.

The monitor prints `files : ok (tmpfs, containment, read-only)` and the boot
test asserts on it. `fs::self_test` additionally checks the kernel-side object
rules, including that a file node cannot be wrapped as a directory.

## Consequences

- The file layer is a kernel object with a stable ABI; moving storage into a
  ring-3 server later keeps `Dir`/`File` as the client-side handles and does not
  change the syscall surface.
- Because `..` is refused rather than resolved, a program cannot walk upward
  even inside one subtree. That is deliberate; `getcwd`-style absolute paths
  require a namespace-provided base handle, not a kernel root.
- The tmpfs is intentionally small and mean: no unlink, rename, permissions,
  timestamps, `mmap`, sparse holes beyond zero fill, or disk backing yet.
- A file description is not yet inherited across `SYS_SPAWN_IN`; descriptor
  inheritance is M10's process work.

## Still open for M9

The filesystem as a restartable ring-3 server, the RPC wire protocol, a
per-domain mount view, `unlink`/`rename`, file `mmap`, descriptor inheritance,
and a block-backed (read-only base, then copy-on-write) filesystem.
