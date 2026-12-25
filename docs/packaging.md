# Native xero packages

`xpm` is the host-side tool for the native xero package format. A package is an
immutable, content-addressed tree plus a small manifest. The format is native
to xero: it does not import or translate `.deb`, `.rpm`, distro root filesystems,
jails, or installer scripts. A foreign payload, if needed later, is just an
ordinary file in a native bundle.

## Manifest

Every package directory contains `xero.pkg`. It is UTF-8 text with one
`key = value` assignment per line. Blank lines and lines whose first
non-whitespace character is `#` are comments. Values are trimmed, are not
continued, and may not contain NUL. The grammar is deliberately strict:
unknown keys and repeated singleton keys are errors.

```text
name = <package name>
version = <package version>
abi = xero-1
entry = <relative regular-file path>
hash = <64 hexadecimal characters>
requires = <opaque capability request>
requires = <another opaque capability request>
```

`name`, `version`, `abi`, `entry`, and `hash` are required. `requires` may be
repeated; it requests capabilities and never grants them. The only accepted
ABI is `xero-1`, including when a package is inspected on the host. `entry`
must be a relative path in the bundle and must name a regular file. `xpm pack`
ignores the input `hash` value and writes the computed root hash into the
canonical manifest in the bundle.

## Bundle encoding

The file starts with this little-endian header:

```text
bytes 0..4    magic `XPM\0`
bytes 4..6    format version (u16), currently 1
bytes 6..8    reserved (u16), currently zero
bytes 8..12   manifest byte length (u32)
```

The header is followed by the canonical manifest bytes, an entry count (`u32`),
and records in strictly ascending bytewise UTF-8 path order. Each record is:

```text
path length (u32)
path bytes (UTF-8, slash-separated relative path)
mode (u8: 1 regular file, 2 directory, 3 executable)
data length (u64)
data bytes
SHA-256(data) (32 bytes)
```

Directories have zero data bytes and therefore carry the SHA-256 of the empty
string. `xero.pkg` is metadata, not a record; its canonical copy is in the
bundle manifest. The root hash is SHA-256 of the concatenation of the canonical
record encodings, including each record's stored data hash. The manifest's
`hash` is this root hash.

Mode 3 marks an executable regular file. On Unix hosts `xpm pack` classifies a
regular file as executable when any execute permission bit is set, and requires
its contents to be a static x86-64 ELF image the xero loader accepts: at most
192 KiB, ELF64 little-endian System V, `ET_EXEC`, `EM_X86_64`, bounded program
headers, load segments and mapped pages (at most 64), readable non-W^X
segments, page-congruent file offsets, addresses at or above `MMAP_FLOOR`, and
no overlap with the native or 16-page Linux stack region. A non-ELF script with
the execute bit set is rejected rather than silently losing its executable
meaning. Mode 1 and 2 records keep their previous format and semantics, so
existing version-1 bundles still inspect, verify, import, and export; the
bundle format version remains 1. `xpm store export` recreates mode 3 files with
permission `0755` and other files with `0644` (subject to the host umask being
overridden by an explicit descriptor `fchmod`). The pinned 165,664-byte
busybox packs as one mode 3 record and round-trips through inspect, verify,
store import/activate/export, and store verify byte for byte, retaining its
executable bit.

No timestamp, host path, filesystem inode, map iteration order, or other host
metadata is serialized. Records are sorted before encoding, so packing the same
tree twice produces byte-identical output. SHA-256 is implemented in the xpm
source tree and has no external crate dependency.

## Safety and bounds

Packing and decoding reject absolute paths, `..` or `.` components, empty
components, backslashes, NUL, empty paths, duplicate paths, symlinks, and other
non-regular entries. The current compile-time bounds are at most 4,096 records,
64 MiB of aggregate file data, 4 KiB per path, and 64 KiB for the manifest.
Executable records additionally carry the same static-ELF bounds the kernel
loader enforces (192 KiB file, 16 program headers, 8 load segments, 64 mapped
pages). These bounds are constants in `tools/xpm/src/main.rs` so a host build
can select its policy without changing the on-disk format.

`xpm verify` checks each record's data hash first, then recomputes the root hash
and compares it with the manifest. It stops at the first mismatch, prints the
root hash only on success, and exits nonzero on any error. `xpm inspect` prints
the manifest identity, entry, root hash, capability requests, and the sorted
file list without silently accepting malformed records.

There are no signatures in version 1. The reserved header field and the
content-addressed root leave room for a future authenticated extension without
inventing cryptography or making an installer run package code.

## Host store prototype

`xpm` also contains a host-side content-addressed store prototype for the
future M9 package-store filesystem server. It is not an in-system install and
grants no authority: the kernel remains the capability enforcement boundary,
and this tool only manipulates ordinary host files.

The store layout is:

```text
<store>/
  xero.store                 # exact marker: xero-store = 1\n
  objects/<64 hex>           # immutable file bytes named by SHA-256
  bundles/<64 hex>.xpm       # immutable verified bundle record
  names/<name>/<version>     # imported version -> bundle root
  active/<name>              # active generation root
  active/<name>.prev         # rollback generation root
```

The commands are:

```text
xpm store init --store <dir>
xpm store import <bundle.xpm> --store <dir>
xpm store list --store <dir>
xpm store info <name> --store <dir>
xpm store activate <name> <version> --store <dir>
xpm store rollback <name> --store <dir>
xpm store export <name> <dir> --store <dir>
xpm store gc --store <dir>
xpm store verify --store <dir>
```

For example, a host-only round trip is:

```sh
xpm pack demo -o /tmp/demo.xpm
xpm store init --store /tmp/xpm-store
xpm store import /tmp/demo.xpm --store /tmp/xpm-store
xpm store activate demo 1.0 --store /tmp/xpm-store
xpm store export demo /tmp/demo-export --store /tmp/xpm-store
xpm store verify --store /tmp/xpm-store
```

Import verifies the complete bundle before publishing content objects and the
name/version mapping. Activation and rollback publish generation pointers using
same-directory temporary files, `sync_all`, and rename. `gc` validates all
reachable imported, active, and rollback generations before removing anything
unreachable. Names and versions are single validated path components; exports
revalidate bundle paths and write only regular files and directories.

Export is bound to an opened destination directory rather than to a checked
pathname. On Linux the destination is opened with `O_DIRECTORY | O_NOFOLLOW`,
each intermediate directory is created and opened from its parent's bound
handle with the same flags, and every file is created with
`O_CREAT | O_EXCL | O_NOFOLLOW` relative to its bound parent. A concurrent
symlink substitution at any component therefore fails instead of redirecting a
write outside the destination. A symlinked or non-directory destination and a
non-empty destination are refused, and the exported file mode is set on the
opened descriptor. On Linux, packing also binds its walk to opened directory
handles and checks regular-file type, hard-link count, and executable
classification from the opened descriptor rather than from a path lookup;
other Unix hosts keep the path-based fallback.
