# AGENTS.md — working on xero

xero is a Rust capability-based x86_64 microkernel. This file is for any agent
or contributor starting from the repository without the owner's conversation
history.

## Read first

| Question | File |
|---|---|
| What are the milestones? | [`docs/MILESTONES.md`](docs/MILESTONES.md) — canonical table and status |
| How does the current system work? | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| Why was a decision made? | [`docs/adr/`](docs/adr) — highest numbers are the frontier |
| How do I build and test? | [`README.md`](README.md) and the `Makefile` |
| What may I work on in parallel? | [`docs/TASKS.md`](docs/TASKS.md) |

When asked to list the milestones, use the table in `docs/MILESTONES.md`
verbatim. Do not invent milestone numbers. A `B` stage inside M10 is a slice of
M10, not a new milestone.

## Non-negotiables

- **Never modify `prototype/` or `tools/visual/`.** They are the owner's work.
- **Do not copy Linux source.** Design ideas are fine; only UAPI headers under
  the Linux-syscall-note may be reused verbatim.
- **`unsafe` only at hardware or syscall boundaries**, with a `// SAFETY:`
  comment that states the invariant.
- **The syscall ABI is fixed.** Numbers 0–30 and 40–42 exist. Do not invent a
  number or add `SYS_FORK`; report the need instead.
- **No ambient authority.** New kernel features must be enforced by the kernel
  and provable from ring 3, not merely documented.
- **No committed build artifacts.** `target/`, `build/`, `serial.log`, `*.o`
  are ignored; keep them that way.
- **No network at build time.** The pinned nightly, `rust-src`, and `gcc` are
  all that is guaranteed.

## Build and test

```sh
make build              # kernel + Rust userland
make test               # headless boot, KVM if available
make test ACCEL=tcg     # same, without KVM
```

`make test` boots under a 20 s timeout and asserts marker lines from
`serial.log`. A timing-sensitive TCG failure under host load is usually a
flake; rerun once alone before changing code. If it is deterministic, fix it.

`cargo fmt` is not available for the pinned nightly. Use `git diff --check` and
`cargo build 2>&1 | grep -E "^error|^warning"`.

## Conflict-free handoff

Kernel increments share a few integration files. Parallel work must stay out of
them.

### Reserved integration files (owner only)

Do **not** edit these on a handoff branch unless the task explicitly grants
them:

- `Makefile`
- `kernel/src/main.rs`, `kernel/src/bench.rs`, `kernel/src/sys.rs`
- `kernel/src/fs.rs`, `kernel/src/elf.rs`, `kernel/src/cap.rs`,
  `kernel/src/domain.rs`
- `kernel/build.rs`
- root `Cargo.toml`, `Cargo.lock`
- `user/Cargo.toml`, `user/.cargo/config.toml`, `x86_64-xero-user.json`
- `docs/MILESTONES.md`, `docs/ARCHITECTURE.md`, `README.md`
- `docs/TASKS.md`

A task in `docs/TASKS.md` lists its **owned paths**. Touch nothing else. If the
task needs an integration edit, put the exact file and line in the PR body; the
owner applies it at merge. That is what keeps the PR conflict-free.

### Branch and PR protocol

1. `git fetch origin && git switch -c <task-id>-<slug> origin/master`
2. Read `docs/MILESTONES.md`, `docs/TASKS.md`, and the newest ADRs.
3. Change only the owned paths. Keep one task per branch.
4. Run the task's verification. Never claim a test you did not run.
5. `git rebase origin/master`, then `git diff --check`.
6. Push the branch and open a PR against `master`. Do not merge it.
7. If the PR conflicts, rebase again; do not merge `master` into the branch.

If the agent cannot push to `Tolu23456/XeroOs`, fork it and open the PR from the
fork; the base is still `Tolu23456/XeroOs:master`.

### PR body template

```text
Task: T1
Owned paths touched: <list>
Summary: <what and why>
Verification: <commands and results, or "docs only">
Integration needed: <file:line and the exact change, or "none">
Limitations: <plainly, or "none">
```

### Choosing a task

Pick from `docs/TASKS.md`. Its rows are chosen so their owned paths do not
overlap each other or the reserved files. If no row fits, do not start a kernel
increment on a parallel branch; propose the slice to the owner first.
