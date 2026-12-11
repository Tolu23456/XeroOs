# T1 handoff prompt — `xpm`

Paste this file into the phone agent, or tell it to read it from the repository.
It assumes the agent can run shell commands and `cargo`. If it cannot, it must
say so instead of claiming a test result.

---

You are working on the xero repository:

```text
https://github.com/Tolu23456/XeroOs
```

Read these first, in order:

1. `AGENTS.md` — project rules and reserved files
2. `docs/MILESTONES.md` — canonical milestones; do not renumber them
3. `docs/TASKS.md` — the task you are claiming
4. `docs/adr/` — the newest decision records for context

## Task

Claim **T1** in `docs/TASKS.md`: the native xero `xpm` bundle format and host
CLI. Read the full T1 section before writing any code. The short version:

- New standalone cargo workspace at `tools/xpm/`, edition 2021, **zero
  external crates**, builds offline with the pinned nightly.
- Implement exactly three commands:
  `xpm pack <dir> -o <file>`, `xpm inspect <file>`, `xpm verify <file>`.
- Deterministic, content-addressed container. Records sorted by path; each
  record carries path, mode, data length, data, and SHA-256 of the data. No
  timestamps, host paths, or hash-map order.
- Implement SHA-256 in-tree. Do not add a dependency.
- Strict manifest `<dir>/xero.pkg` (`key = value`, `#` comments, repeated
  `requires = ...`). Unknown keys are errors. Required: `name`, `version`,
  `abi`, `entry`, `hash`.
- `abi` must be a xero ABI (`xero-1`). Refuse anything else, including a Linux
  ABI.
- Refuse absolute paths, `..`, backslashes, NUL, empty or duplicate paths,
  symlinks, and entries above the configured bounds.
- `verify` recomputes record and root hashes, prints the root hash, and exits
  nonzero on the first mismatch. `inspect` prints name, version, entry, root
  hash, and the file list.

## Scope decision

xero packages are the only package format. No `.deb`/`.rpm` import, no distro
rootfs or jail, no package-manager translation, no install hooks or scripts.
A foreign payload, if one is ever shipped, is just a file tree inside a native
bundle.

## Owned paths

Touch nothing outside this list:

```text
tools/xpm/**
docs/adr/0044-package-bundles.md
docs/packaging.md
```

Do **not** edit `Makefile`, `kernel/`, `user/`, the root `Cargo.toml` or
`Cargo.lock`, `AGENTS.md`, `docs/TASKS.md`, `docs/MILESTONES.md`,
`docs/ARCHITECTURE.md`, or `README.md`.

## Steps

```sh
git fetch origin
git switch -c T1-xpm origin/master
# implement T1 inside the owned paths
cd tools/xpm && cargo test
cd tools/xpm && cargo build --release
git rebase origin/master
git diff --check
# push the branch and open a PR against master; do not merge
```

If the repository rejects your push, fork it and open the PR from the fork
against `Tolu23456/XeroOs:master`.

## PR body

```text
Task: T1
Owned paths touched: <list>
Summary: <what and why>
Verification: <commands and real results; if not run, say "written, not executed">
Integration needed: none expected; otherwise file:line and the exact change
Limitations: <plainly, or "none">
```

## Rules

- One task, one PR. Keep the diff inside the owned paths.
- Never claim a test you did not run.
- Do not merge `master` into the branch; rebase it.
- Do not touch `prototype/` or `tools/visual/`.
- If part of the task cannot be finished, stop and report what is missing
  instead of widening the diff.
