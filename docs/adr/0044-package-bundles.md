# ADR-0044: Native xero package bundles

- **Status:** accepted
- **Date:** 2026-12-11

## Context

The xero filesystem and ELF work needs a host-side artifact that can be
created and checked without a running xero system. Existing Linux package
formats encode a distribution's dependency, installation, and privilege model;
importing them would introduce ambient assumptions that conflict with xero's
capability model.

## Decision

`xpm` is a standalone Rust 2021 workspace under `tools/xpm/`. It uses only the
standard library and implements SHA-256 in tree, so it builds offline with the
pinned nightly. Its only commands are:

```text
xpm pack <dir> -o <file>
xpm inspect <file>
xpm verify <file>
```

The native bundle contains a strict `xero.pkg` manifest and an immutable file
tree. Records are sorted by relative path and contain the path, regular-file or
directory mode, byte length, bytes, and SHA-256 of the bytes. The root hash is
SHA-256 of the canonical record stream. No timestamps, host paths, scripts,
or unordered metadata are serialized. The manifest's `hash` is replaced by the
computed root during packing.

The manifest accepts `name`, `version`, `abi`, `entry`, `hash`, and repeated
`requires` keys. All required keys are mandatory, unknown keys are errors, and
the only ABI is `xero-1`. `requires` values are opaque capability requests,
not grants. The entry must name a regular file in the bundle.

The packer and decoder refuse absolute paths, traversal, dot components,
backslashes, NUL, empty or duplicate paths, symlinks, non-regular entries, and
entries above fixed count, path, manifest, and aggregate-byte bounds.

Version 1 has no signatures, compression, network fetching, installation,
package hooks, or foreign package import. The format is the only package format
for xero. If a foreign payload is ever shipped, it is simply a file tree inside
a native xero bundle.

## Consequences

A package can be reproduced and verified on a host without kernel support, and
corruption is detected both at the per-record level and at the root. The
content-addressed root is suitable for a future authenticated extension, but
version 1 does not invent a signature scheme. The small scope keeps package
creation separate from installation and prevents an archive from becoming a
program that the host or installer executes.
