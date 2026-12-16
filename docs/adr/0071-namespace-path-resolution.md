# ADR-0071: a namespace as a mount view

- **Status:** implemented (M9 follow-up)
- **Date:** 2026-12-16
- **Builds on:** ADR-0020, ADR-0050, ADR-0053, ADR-0058
- **Adds:** a path form for `SYS_OPEN` (25) and `SYS_STAT` (32)

## Context

ADR-0020 made a namespace a per-domain table of `name -> Cap`, and ADR-0058
made each mount a server-owned root with a kernel proxy capability. Both pieces
worked, but a program that wanted to reach several mounts had to hold one handle
per mount and call `SYS_LOOKUP` (13) once per name. There was no way to write a
path that crosses from a name into a mount, so every client hard-coded the shape
of its own handle table instead of naming the tree it wanted.

The deferred M9 list called this the unified mount view. The obvious
implementation is a kernel path table mapping prefixes to mounts, which is
exactly the ambient namespace the capability model refuses. The alternative is
to let the namespace object, which already holds the capabilities, do the
resolution: the first path component names an entry, the remainder is opened
inside that entry's own subtree.

## Decision

### 1. No new syscall; dispatch on the handle type

`SYS_OPEN` and `SYS_STAT` already take a handle plus a path. A `Dir` handle
resolves the path relative to its subtree, as before. A `Namespace` handle
interprets an absolute path as `mount/rest`:

- The leading `/`s are skipped, the first component up to the next `/` is the
  mount name, and the remainder (including its `/`) is the path inside it.
- The mount name is resolved with `Namespace::lookup` using the entry's stored
  capability. The caller needs `LOOKUP` on the namespace handle and nothing
  more, because the entry already carries the authority the binder chose to
  publish.
- The remainder is opened by the existing directory path, so a server mount
  goes through `fsproxy::open` and a kernel tmpfs goes through `Dir::resolve`.
  Every new handle intersects the rights of the namespace entry, so a resolved
  path can never be wider than the entry that named the mount.

Handle-type dispatch is additive: no syscall number, no argument layout, and no
`Dir` behaviour changes. A program that never creates a namespace is unaffected.

### 2. An empty remainder hands out the entry capability

`/mount` with no remainder is the mount point itself. For a directory entry the
call installs a clone of the entry capability, exactly as `SYS_LOOKUP` would, so
a rebind of that name revokes the handle. A non-directory entry opened this way
is `EINVAL`, because a `File` capability owns one open description and one
cursor; naming it with `SYS_LOOKUP` is the supported form.

A non-empty remainder requires a directory entry with `LOOKUP`; otherwise the
result is `EACCES`. A missing mount name is `ENOENT`, not a search of another
entry or a fallback to the first mount that happens to contain the file.

### 3. Names are single components

`Namespace::bind_in_graph` now rejects a name that contains `/` or is exactly
`.` or `..`. Without that rule a name could only be reached by a path form the
resolver would split differently, and `.`/`..` would name a mount while looking
like traversal. Names stay at most `NAME_MAX` (32) bytes and the table stays at
64 entries.

### 4. Containment is still the backend's rule

The resolver does not implement its own `..` handling. `split_mount` returns the
remainder verbatim and the existing backend refuses traversal: the kernel tmpfs
returns `EACCES` for `..`, and the server proxy's `split_path` returns `EINVAL`.
Either way a path cannot climb out of the mount it entered, and a sibling mount
is unreachable except by its own name. `mount/../other` therefore fails; it does
not resolve to `other`.

### 5. `SYS_STAT` follows the same shape

A namespace handle needs a non-empty path. With no remainder it stats the entry
object itself (a directory token or a file proxy); with a remainder it requires
`LOOKUP` on the entry and stats through the directory backend, so metadata and
`OPEN` agree about which node a path names. A namespace handle with an empty
path is `EINVAL` because the namespace has no metadata of its own.

## Verification

Ring 3 covers both backends:

- `user/files.S` step 15, on the kernel tmpfs, binds the read-only base subtree
  as `mount`, opens `mount/hello` through the namespace handle and reads it,
  requires `EACCES` for `mount/../hello`, and requires `ENOENT` for
  `missing/hello`.
- `user/fsserver/src/bin/fssupervisor.rs` binds attenuated copies of the two
  server mounts as `a` and `b`, reads `/a/hello` and `/b/hello` through one
  namespace handle, opens `/a` as a directory and enumerates it, stats
  `/a/hello`, and requires a refusal for `/a/../b/hello` and `ENOENT` for
  `/missing/hello`. The monitor reports
  `fs-mount: namespace ok (mounts, paths, refusals)`.

The supervisor binds attenuated copies rather than the live handles, which also
shows that a namespace entry is an independent capability: closing or revoking
the original handle does not disturb the name, and a rebind revokes only what
the name published.

## Limits

- No mount table, no mount point objects, no stacking. A namespace entry is
  still one name to one capability, and a path names exactly one entry.
- No relative namespace paths. The first component is always a mount name:
  `..` there is `EACCES` (a traversal attempt, not a lookup) and `.` names no
  mount, so it is `ENOENT`.
- `SYS_LOOKUP` remains single-name only, so a program that wants a handle for
  an intermediate directory must open it by path.
- A non-directory entry cannot be opened by path, because an open description
  owns one cursor; `SYS_LOOKUP` is the way to name it.
- `SYS_ENUMERATE`, `SYS_CREATE`, `SYS_UNLINK`, `SYS_RENAME`, and `SYS_SYNC` do
  not accept a namespace handle. They take the directory handle that `OPEN`
  returns, which keeps each mutation scoped to a subtree the caller explicitly
  obtained.
