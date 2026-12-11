# T4 handoff prompt — xpm content-addressed store

Paste this file into the phone agent, or tell it to read it from the repository.
This task is host-side Rust only: no compiler for xero, no QEMU, and no kernel
change.

---

You are working on the xero repository:

```text
https://github.com/Tolu23456/XeroOs
```

Read these first, in order:

1. `AGENTS.md` — project rules and reserved files
2. `docs/TASKS.md` — the task you are claiming
3. `docs/packaging.md` — the native bundle format and current CLI
4. `docs/adr/0044-package-bundles.md` — why the format exists
5. `docs/adr/0050-fs-server-rpc.md` and `docs/rpc/fs.md` — the future
   filesystem server the store must agree with
6. `tools/xpm/src/main.rs` — the current implementation and tests

## Task

Claim **T4** in `docs/TASKS.md` and extend `xpm` with a host-side
content-addressed store. The store is the host model of the M9 package store:
it proves the layout, verification, atomic generation switch, and reachability
rules before the ring-3 filesystem server exists.

This is not a capability system. The kernel enforces capabilities; this tool
only manipulates files on the host. Say that plainly in the ADR and do not
claim otherwise.

Do **not** start the ring-3 filesystem server or the mount/attach ABI here.
T2 leaves that decision to the owner, and implementing it would touch reserved
kernel files and the fixed syscall boundary. T4 is host-only.

## Owned paths

Touch nothing outside this list:

```text
tools/xpm/**
docs/adr/0052-xpm-store.md
docs/packaging.md
```

Do **not** edit `Makefile`, `kernel/`, `user/`, `AGENTS.md`, `docs/TASKS.md`,
`docs/MILESTONES.md`, `docs/ARCHITECTURE.md`, or `README.md`.

## Build constraint

`xpm` is a host tool. It must keep using only the standard library, build
offline, and add no dependencies.

`tools/xpm/.cargo/config.toml` pins the owner's host target
`x86_64-unknown-linux-gnu`. Do **not** replace it with the architecture of the
machine you are using; the previous handoff did that and the tool would not
build for the owner. If your machine is not x86_64, run tests with the matching
host triple in the environment instead of committing a config change:

```sh
cd tools/xpm
CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu cargo test --offline
```

Use the triple that matches your machine. The committed config stays
`x86_64-unknown-linux-gnu`.

## Required store layout

```text
<store>/
  xero.store                 # marker: exact text "xero-store = 1\n"
  objects/<64 hex>           # immutable file contents, SHA-256 named
  bundles/<64 hex>.xpm       # immutable verified bundle records
  names/<name>/<version>     # text: root hash for an imported version
  active/<name>              # text: active root hash
  active/<name>.prev         # text: previous root hash, for rollback
```

`<name>` and `<version>` are single path components, never paths.

## Required commands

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

Keep the existing `pack`, `inspect`, and `verify` commands working.

### Behaviour

- **init** creates the marker and directories. If a store already exists with
  the same marker, it succeeds; with a different marker or unrelated entries,
  it fails without changing anything.
- **import** decodes and fully verifies the bundle (record hashes and root
  hash), then publishes each file-content object, the bundle record, and the
  name/version mapping. An existing object is reused only if its bytes hash to
  its name; otherwise the import fails and does not overwrite it. Importing
  the same version at the same root is idempotent. The same version at a
  different root is refused.
- **list** prints one line per imported version: `name version root active`
  or `name version root inactive`.
- **info** prints the versions and roots for one package, the active root, the
  rollback root, and each bundle's entry and `requires` list.
- **activate** resolves the imported version, verifies the bundle, saves the
  current active root as `.prev`, and publishes the new active root. If the
  requested root is already active, it is a no-op and does not destroy the
  rollback point.
- **rollback** swaps the active and previous roots. With no previous root it
  fails and changes nothing.
- **export** materializes the active generation into a directory that is
  missing or empty. It writes exact bytes, creates only directories and regular
  files, refuses symlinks and traversal, and fails if any object is missing or
  corrupt.
- **gc** computes the reachable set from every imported version, the active
  root, and the previous root. It removes unreachable objects and bundle
  records. If any reachable bundle is missing, malformed, or has a missing
  object, gc refuses to sweep. It reports how many objects and bundles it
  removed.
- **verify** checks the marker, every bundle's filename against its manifest
  root, every record hash, every referenced object's bytes, every name mapping,
  and the active/previous roots. It reports counts and exits nonzero on any
  problem.

Use stable exit codes: `0` success, `1` refused or failed, matching the current
CLI style.

## Atomicity and safety

- Every publication is: create a uniquely named temporary file **in the same
  directory**, write and `sync_all`, then `rename` over the destination.
  Never build a destination file in place.
- Do not use symlinks, hard links, install hooks, or subprocesses.
- Validate `name` and `version` as single components before using them in a
  path. Allow ASCII letters, digits, `.`, `_`, `+`, and `-`; length 1 to 128;
  reject `.`, `..`, `/`, `\`, NUL, and control characters.
- The current `parse_manifest` does not validate `name` or `version`. Fix it
  there so every command gets the same rule, and update the tests.
- Re-validate every bundle record's relative path during export. A record must
  stay below the export root.
- Bound all reads with the existing limits. Do not add an unbounded
  `read_to_end` on an input path without a size check.
- A failed import may leave an unreferenced object or bundle; `gc` may remove
  it. A failed activation or rollback must leave the previous active pointer
  unchanged.

## Documentation

Write `docs/adr/0052-xpm-store.md`:

- status: proposed host prototype for M9
- context: the bundle format exists, the store does not
- decision: the layout, atomic publication, activation and rollback as pointer
  switches, conservative GC, and why object bytes are content-addressed
- relationship to `docs/rpc/fs.md`: the future server owns the authoritative
  store and capability checks; this host tool only models the data layout
- open questions: block-backed durability, signatures, removal policy
- non-goals: everything in the task's out-of-scope list

Add a "Host store prototype" section to `docs/packaging.md` with the layout,
the command list, one round-trip example, and the explicit warning that this
is not an in-system install and grants no authority.

## Tests

Add tests that cover at least:

1. init, import, list, activate, export round trip: exported bytes equal the
   original package files.
2. Two versions, activate v2, then rollback restores v1.
3. Activating the already-active version preserves the rollback point.
4. Same version with a different root is refused and leaves the store intact.
5. gc keeps every reachable object, removes a planted orphan object, and the
   store still verifies.
6. A corrupted object is detected by `verify` and by export; gc refuses.
7. An unsafe package name or version (`../x`, `a/b`, `.`, empty) is refused.
8. An existing object with wrong bytes is not silently overwritten.
9. `export` refuses a non-empty destination and never writes outside it.
10. The existing T1 tests still pass.

Tests must use the standard library only and clean up their temporary
directories.

## Verify before the PR

```sh
cd tools/xpm
cargo test --offline
```

Then run one manual round trip:

```sh
# build a small fixture package, then:
xpm store init --store /tmp/xpm-store
xpm store import /tmp/demo.xpm --store /tmp/xpm-store
xpm store list --store /tmp/xpm-store
xpm store activate demo 1.0 --store /tmp/xpm-store
xpm store export demo /tmp/exported --store /tmp/xpm-store
xpm store verify --store /tmp/xpm-store
```

Do not claim a command or test you did not run.

## Steps

```sh
git fetch origin
git switch -c T4-xpm-store origin/master
# implement, document, test
git rebase origin/master
git diff --check
# push and open a PR against master; do not merge
```

If the repository rejects your push, fork it and open the PR from the fork
against `Tolu23456/XeroOs:master`.

## PR body

```text
Task: T4
Owned paths touched: tools/xpm/**, docs/adr/0052-xpm-store.md, docs/packaging.md
Summary: <the store layout and generation model in one paragraph>
Verification: cd tools/xpm && cargo test --offline (N passed); manual round trip above
Integration needed: none (host tool only)
Limitations: <what the prototype does not model, or "none">
```

## Rules

- One task, one PR. Keep the diff inside the owned paths.
- Do not change the committed host target to your own architecture.
- Do not merge `master` into the branch; rebase it.
- Do not touch `prototype/` or `tools/visual/`.
- Do not add a dependency, a network call, an install hook, or a Linux package
  format.
- If a semantic question cannot be settled from the repository, record it as
  an open question in the ADR instead of guessing silently.
