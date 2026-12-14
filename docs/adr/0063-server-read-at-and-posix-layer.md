# ADR-0063: server-backed read-at and the M10 POSIX layer

- **Status:** implemented (M10 complete)
- **Date:** 2026-12-14
- **Builds on:** ADR-0039, ADR-0042, ADR-0050, ADR-0058, ADR-0061, ADR-0062

## Context

ADR-0062 assigned `SYS_MMAP` 39 as a private file mapping in fresh frames, but
left v1 restricted to the in-kernel tmpfs because a ring-3 server proxy kept its
cursor in the server descriptor table. Mapping a proxy would either have moved a
shared cursor or failed.

Furthermore, M10 ("POSIX layer, ELF loader, first real static binary") remained
open after stages B1–B6c delivered the ELF loader, exec, Rust userland, entry
ABI, and signals: the POSIX file-descriptor layer was still missing from
`libxero`.

## Decision

### 1. Filesystem wire protocol: `OP_READ_AT` 12

Add wire operation `OP_READ_AT` 12 to the filesystem server RPC protocol:

- `client_token`: file open-description token
- `arg0`: 64-bit file offset
- `arg1`: requested byte count (bounded by `MAX_IO` / slot size)
- Inline data: none
- Reply: `arg0` holds bytes read, payload carries read bytes into the slot.

Crucially, the server copies bytes at `arg0` without advancing `desc.offset`.
This allows `read_at` on a proxy file to execute randomly without disturbing a
shared description's cursor.

`File::read_at` now transparently dispatches to `fsproxy::read_at` when the
backing is `FileBackend::ServerProxy`. `SYS_MMAP` 39 works identically across
tmpfs and server-backed files.

The supervisor probe proves:
- Server-backed `mmap` reads correct contents.
- Zero-fills past EOF.
- Does not advance the server description's cursor.
- Private writes in ring 3 do not write back to the server.
- `munmap` releases the mapping cleanly.

### 2. POSIX layer in `libxero::posix`

Implement a minimal, allocation-free, stack-allocated POSIX file surface
in `libxero::posix::Fs`:

- Explicit root directory capability (`Fs::new(root)`). No ambient authority.
- Process-local descriptor table (`0..MAX_FDS`):
  - FDs 1 and 2 write to the ambient kernel console (`SYS_WRITE`).
  - FD 0 returns `EBADF` (no console input yet).
  - Regular file and directory descriptors start at 3.
- `open(path, flags)` with POSIX flags:
  - `O_RDONLY`, `O_WRONLY`, `O_RDWR`
  - `O_CREAT`, `O_EXCL`, `O_TRUNC`, `O_APPEND`
  - `O_TRUNC` is emulated by recreating the name.
  - `O_APPEND` seeks to end before each write.
- Operations on descriptors: `read`, `write`, `lseek`, `fstat`, `fsync`,
  `readdir`, `close`.
- Operations on paths relative to root: `stat`, `mkdir`, `unlink`, `rmdir`,
  `rename`.

Path containment is strictly enforced by the kernel: `..` is refused, never
clamped. Absolute paths (with a leading `/`) are interpreted relative to the
root capability.

Ring-3 proof (`posixprobe`) runs inside the boot suite:
- Opens with `O_CREAT | O_RDWR | O_TRUNC`, writes, seeks, reads, verifies bytes.
- Checks `fstat` metadata and calls `fsync`.
- Verifies `O_EXCL` fails with `EEXIST` when the file already exists.
- Creates a subdirectory `sub`, creates `sub/inner`, writes and closes it.
- Renames `posix` to `sub/moved`, verifies old name is `ENOENT`.
- Reads `sub/moved` and checks `stat`.
- Calls `readdir` on `sub`, verifying `inner` and `moved` are listed, then EOF.
- Unlinks files, removes `sub` with `rmdir`, and verifies subsequent accesses
  fail.
- Verifies closed descriptor returns `EBADF`.
- Verifies `O_APPEND` reopens and appends at EOF.

## Consequences

- M10 acceptance criterion is met: POSIX layer, ELF loader, and real static
  binaries run and pass in headless boot under KVM and TCG.
- Both tmpfs and server proxy backends support `SYS_MMAP` 39.
