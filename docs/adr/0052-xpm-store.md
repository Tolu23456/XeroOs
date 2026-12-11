# ADR-0052: xpm content-addressed host store

- **Status:** proposed host prototype for M9
- **Date:** 2026-12-11

## Context

The native bundle format in ADR-0044 provides immutable, verified package
artifacts, but it does not define a package store. The future filesystem server
described by ADR-0050 needs a host-tested model for immutable objects, version
mappings, activation, rollback, and reachability collection before its durable
backend exists.

## Decision

Extend the standard-library-only `xpm` host tool with a content-addressed store.
The store is laid out as follows:

```text
<store>/
  xero.store                 # exactly: xero-store = 1\n
  objects/<64 hex>           # immutable file-content bytes, SHA-256 named
  bundles/<64 hex>.xpm       # immutable verified bundle records
  names/<name>/<version>     # root hash for an imported version
  active/<name>              # active root hash
  active/<name>.prev         # previous root hash for rollback
```

Names and versions are validated single path components (ASCII letters, digits,
`.`, `_`, `+`, and `-`, one through 128 bytes). Import fully decodes and
verifies a bundle before publishing its file objects, bundle record, and name
mapping. Existing objects are reused only after their bytes are hashed; a
mismatch is an error, never an overwrite. A repeated version at the same root
is idempotent, while a different root is refused.

Every file publication uses a uniquely named temporary file in the destination
parent, writes all bytes, calls `sync_all`, and renames over the destination.
Activation and rollback are pointer switches: activation verifies the requested
bundle, preserves the current active root in `.prev`, and then publishes the
new pointer; activating the current root leaves `.prev` untouched. Rollback
requires both pointers and swaps them. Export materializes only a missing or
empty destination after revalidating every relative record path and every
object. Garbage collection first validates all roots reachable from imported
versions, active pointers, and rollback pointers; only then does it remove
unreachable objects and bundle records.

Every read is bounded before allocation: bundle inputs and object bytes by
`MAX_BUNDLE_BYTES`, and pointer or mapping files by a small metadata limit, so a
planted file cannot force unbounded allocation ahead of validation. Store
initialization accepts an existing empty directory, but refuses a directory
that already holds unrelated entries; it never sweeps them.

Object bytes are content-addressed so identical file contents are stored once,
corruption is detectable independently of a bundle, and reachability can be
computed without trusting host inode or timestamp metadata. Bundle roots remain
content-addressed by their canonical record stream.

This is a host data-layout prototype, not a capability system. It does not
create authority, install into a running xero system, or bypass kernel checks.
The future filesystem server owns the authoritative store and performs
capability checks; `xpm` only models the data and publication rules on a host.
Its relationship to `docs/rpc/fs.md` is therefore deliberately limited to the
immutable-node, atomic-generation, enumeration, and conservative-GC concepts
that the server may later implement behind its mount boundary.

## Open questions

- What block-backed layout and journal provide the required durability and
  recovery guarantees for pointer publication?
- How should authenticated signatures and key rotation extend the unsigned
  version-1 bundle format?
- What removal and retention policy should govern imported versions and rollback
  roots once a server owns live open references?

## Non-goals

This decision does not implement the ring-3 filesystem server, mount or attach
ABI, new filesystem syscalls, capability enforcement, package installation
hooks, script execution, signatures, network fetching, foreign Linux package
formats, distro root filesystems or jails, compression, or durable block
storage and journal recovery.
