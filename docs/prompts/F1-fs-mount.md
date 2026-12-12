# F1 handoff prompt — filesystem mount/attach kernel slice

Paste this file into the phone agent, or tell it to read it from the repository.
It assumes the agent can run shell commands, `cargo`, and QEMU. If it cannot run
a command, it must say so instead of claiming a result.

---

You are working on the xero repository:

```text
https://github.com/Tolu23456/XeroOs
```

Read these first, in this order:

1. `AGENTS.md` — project rules and reserved files
2. `docs/MILESTONES.md` — canonical milestones; do not renumber them
3. `docs/adr/0053-mount-attach-abi.md` — the accepted design you are starting
4. `docs/rpc/fs.md` — protocol version 2 and the two one-way rings
5. `docs/adr/0038-jobs-budgets-and-kill.md`, `docs/adr/0042-rust-userland.md`,
   and the newest ADRs for the capability/process patterns you must reuse

## Task

Implement **F1: the kernel mount/attach slice** from ADR-0053, implementation
step 2. This is the first of three PRs:

- **F1 (this PR):** syscalls 35/36, `FsManager`, `ESTALE`, the trusted
  directory backend tag, the kernel-internal attenuated-transfer helper, the
  proxy lineage tree, and deterministic refusal tests. **No filesystem server
  and no rings.**
- **F2 (next PR):** the ring-3 filesystem server, the two one-way rings, the
  mount and attach handshakes, and the positive `fs-mount:` markers.
- **F3:** restart, stale-epoch, sibling-attachment isolation, and the forged
  request tests.

Do not attempt to finish F2 or F3 here. A validated syscall that cannot yet
complete a server handshake may return `EIO`; that is expected in F1 and is
replaced in F2. If you think a test requires the server, stop and report the
gap instead of widening this PR.

## Scope

Implement:

- `SYS_FS_MOUNT` 35 and `SYS_FS_ATTACH` 36 with the exact ADR argument and
  validation rules.
- `Rights::MOUNT` and `Object::FsManager`. Only the kernel creates a manager;
  no public syscall does. Boot installs one in the `init` domain.
- `ESTALE = u64::MAX - 9` as a kernel error sentinel, not a syscall number.
- A trusted `DirBackend` tag: `KernelTmpfs` or `ServerProxy`. A user buffer
  can never choose it. A server-proxy `Dir` is not constructible from ring 3
  until F2.
- A `pub(crate)` kernel-internal attenuated-transfer helper that applies
  target rights before queueing or installing a capability. It is for mount
  and attachment setup only. Public `SYS_SEND_CAP` behavior must not change.
- A proxy authority chain: a proxy node has a parent link, a revoked flag, and
  participation in `cap::reaches` and cycle rejection. Revoking a node revokes
  its descendants; revoking a child does not revoke its parent or siblings.
- Deterministic refusal tests from ring 3 and kernel self-tests.
- A `mountprobe` ring-3 image and its `make test` marker.

Do **not** implement:

- the ring-3 filesystem server, the handshake protocol, the two 9-page rings,
  request/reply records, or the positive read/write/open proxy path;
- `RENAME`, `STAT`, `ENUMERATE`, or `SYNC` (31–34);
- file `mmap`, block storage, durability, Linux compatibility, or `SYS_FORK`;
- any new syscall number beyond 35/36;
- any change to the semantics of 0–30, 37–38, or 40–42.

## Owned paths

The owner grants these paths for F1 only. Touch nothing else:

```text
kernel/src/fsproxy.rs        (new module)
kernel/src/cap.rs
kernel/src/fs.rs
kernel/src/process.rs
kernel/src/ipc.rs
kernel/src/domain.rs
kernel/src/sys.rs
kernel/src/main.rs
kernel/build.rs
Makefile
user/mountprobe.S            (new flat probe)
```

Do **not** edit `docs/TASKS.md`, `docs/MILESTONES.md`,
`docs/ARCHITECTURE.md`, `README.md`, `AGENTS.md`, the root `Cargo.toml` or
`Cargo.lock`, `user/Cargo.toml`, `prototype/`, or `tools/visual/`. The owner
records status and documentation at merge.

This grant is the explicit exception described by `AGENTS.md`. Keep the diff
inside it. If a non-owned file must change, report `file:line` and the exact
change in the PR body instead of editing it.

## Required behavior

### `SYS_FS_MOUNT` (35)

`rdi` operation, `rsi` manager, `rdx` restart root, `r10` server process,
`r8` bootstrap endpoint, `r9` timeout in milliseconds.

| Operation | Required handles | F1 result |
|---|---|---|
| `CREATE = 0` | `rsi`: `FsManager` with `MOUNT`; `r10`: live `Process` with `WAIT`; `r8`: `Endpoint` with `SEND|RECV|GRANT` | validate all of it, then `EIO` (no server transport yet) |
| `RESTART = 1` | `rsi`: the owning `FsManager` with `MOUNT`; `rdx`: current mount-root `Dir`; `r10`: live replacement `Process` with `WAIT`; `r8`: replacement `Endpoint` with `SEND|RECV|GRANT` | validate all of it, then `EIO` |

Rules:

- timeout is `1..=60000`; zero, larger, or a non-canonical value is `EINVAL`;
- a missing or invalid local handle is `EBADF`;
- a valid handle of the wrong object type, a missing `MOUNT` right, or a
  manager that does not own the mount is `EACCES`;
- a dead server process is `EIO`;
- unknown operations and malformed input are `EINVAL`;
- `FsManager` is not generic `CONTROL`: do not let a `CONTROL` cap stand in for
  it. A distinct object type plus the `MOUNT` right is the authority.
- do not create a control endpoint or publish a mount in F1. A call that
  validates successfully returns `EIO` and leaves no object behind.

### `SYS_FS_ATTACH` (36)

`rdi` live server-backed `Dir` with `LOOKUP`, `rsi` timeout.

- `rdi` naming tmpfs is `EINVAL`;
- an invalid handle is `EBADF`;
- a missing `LOOKUP` right is `EACCES`;
- timeout outside `1..=60000` is `EINVAL`;
- a valid server-backed proxy is `EIO` in F1 (no ring transport yet);
- no user-chosen mount ID, token, endpoint, memory object, or rights mask is
  accepted. Do not add such arguments.

### Backend tag

Add a trusted tag to the directory object, for example:

```rust
pub enum DirBackend {
    KernelTmpfs,
    ServerProxy(ServerProxy), // F1 placeholder; no ring state yet
}
```

Existing `SYS_OPEN`, `SYS_CREATE`, `SYS_UNLINK`, `SYS_READ`,
`SYS_FILE_WRITE`, and `SYS_SEEK` still serve tmpfs exactly as today. A
`ServerProxy` directory returns `EIO` in F1; do not implement a partial RPC.
The tag is kernel-owned and cannot be supplied or changed by a user buffer.

### Attenuated transfer helper

Add one `pub(crate)` helper that takes a source capability and a target rights
mask, and queues or installs the capability with exactly the intersection of
the source rights and the mask. It must never add `GRANT` or any right the
source lacks. It is used only by the future mount/attachment setup. Do not add
an attenuation argument to `SYS_SEND_CAP`.

### Proxy lineage

Implement the property the ADR requires before F2:

- every proxy `Dir`/`File` carries an authority-chain node;
- a node has a parent link, a revoked flag, and is included in `cap::reaches`
  and cycle rejection;
- `SYS_REVOKE` on a proxy handle revokes that node and every descendant;
- revoking a child does not revoke the parent or a sibling;
- a revoked node fails before any RPC is queued, with the existing
  revoked-capability result (`EACCES`) unless the ADR's stale-epoch rule
  applies (`ESTALE`);
- the chain's locks must not be held across a filesystem or IPC operation.

Use the existing `GRAPH_TRANSACTION`/`reaches` conventions. Do not replace the
tmpfs lineage behavior.

### Boot manager

Create exactly one `FsManager` at boot and install it in the `init` domain with
`Rights::MOUNT`. Do not expose a syscall that creates another. A non-`init`
domain must not be able to obtain one.

## Tests and markers

Kernel self-tests (run during boot, before or beside the existing tests):

- lineage: parent -> child -> grandchild; revoke child; child and grandchild
  revoked, parent and sibling live; `reaches` sees the ancestor chain;
- attenuated transfer: queue/install a `GRANT` endpoint capability with a mask
  that removes `GRANT`; the installed capability keeps `SEND`/`RECV` and lacks
  `GRANT`;
- rights: `Rights::ALL` includes `MOUNT`; an unknown right bit is still
  rejected.

Ring-3 `mountprobe` (new domain, no manager):

1. `SYS_FS_MOUNT` with a fabricated handle -> `EBADF`.
2. `SYS_FS_MOUNT` with a real tmpfs `Dir` handle as the manager -> `EACCES`
   (wrong manager), not success.
3. `SYS_FS_MOUNT` with timeout 0 and 60001 -> `EINVAL`.
4. `SYS_FS_MOUNT` with an unknown operation -> `EINVAL`.
5. `SYS_FS_ATTACH` on the tmpfs `Dir` -> `EINVAL`.
6. `SYS_FS_ATTACH` with a fabricated handle -> `EBADF`.
7. `SYS_FS_ATTACH` with timeout 0 and 60001 -> `EINVAL`.
8. The probe cannot obtain a `MOUNT` capability and cannot create a manager.

Print and require one marker:

```text
fs-mount: refusals ok
```

Do not print or require the ADR's full `fs-mount:` success markers; those
belong to F2.

Add the `mountprobe` image to `kernel/build.rs` and the marker to the
`Makefile` probe list. Reuse the existing flat-image probe harness.

## Commands

```sh
git fetch origin
git switch -c F1-fs-mount-kernel origin/master
# implement only the owned paths
cargo build 2>&1 | grep -E '^error|^warning'
make build
make test
make test ACCEL=tcg
git diff --check
cd tools/xpm && cargo test --offline
```

`make test` is the source of truth. If the host has no KVM, `make test` uses
TCG; still run it. If QEMU is unavailable, say exactly which commands did not
run and why. Never claim a passing marker you did not observe in `serial.log`.

## PR

```text
Task: F1
Owned paths touched: <list>
Summary: <what and why>
Verification: <commands and real results, or "written, not executed">
Integration needed: none expected; the owner granted the owned paths for F1.
  Any non-owned file:line and exact change is listed here.
Limitations: no server, rings, handshake, or positive fs-mount path; 35/36
  validate and refuse; F2 owns the server and the full markers.
```

Push the branch and open a PR against `master`; do not merge. If the push is
rejected, fork and open the PR from the fork against `Tolu23456/XeroOs:master`.
Rebase on `origin/master` if the PR conflicts; never merge `master` into the
branch.

## Rules

- One task, one PR. Do not touch `prototype/` or `tools/visual/`.
- Do not invent syscall numbers, add `SYS_FORK`, or widen the ABI.
- `unsafe` only at hardware or syscall boundaries, with a `// SAFETY:` comment
  that states the invariant.
- A capability check must be enforced by the kernel and provable from ring 3.
- If a requirement cannot be met inside the owned paths, stop and report it.
