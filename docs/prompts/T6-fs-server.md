# T6 handoff prompt — filesystem server end-to-end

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
3. `docs/TASKS.md` — the task you are claiming (T6)
4. `docs/adr/0053-mount-attach-abi.md` — the accepted mount/attach boundary
5. `docs/rpc/fs.md` — protocol version 2, the two one-way rings, and the wire
   records
6. `docs/adr/0039-files-and-descriptors.md`,
   `docs/adr/0042-rust-userland.md`,
   `docs/adr/0034-bounded-capability-graph.md`, and the newest ADRs for the
   capability, process, job, and IPC patterns you must reuse
7. `docs/prompts/F1-fs-mount.md` — the slice that already landed, so you do not
   repeat or undo it

## Task

Implement **T6: the server-backed filesystem end-to-end**. The F1 slice already
validates `SYS_FS_MOUNT` (35) and `SYS_FS_ATTACH` (36) and returns `EIO`; replace
that placeholder with a real transport, a ring-3 filesystem server, and the
positive proxy path.

This is a program of work, not one giant diff. Deliver it in phases, each as a
PR against `master`. Do not claim T6 complete until every required marker in
[Definition of done](#definition-of-done) passes.

### Phase A — transport (F2)

- Implement the two one-way 9-page rings per attachment exactly as ADR-0053 and
  `docs/rpc/fs.md` version 2 describe: one control page plus eight 4 KiB slots.
  The request ring is produced by the kernel proxy and read-only to the server;
  the reply ring is produced by the server and read-only to the kernel proxy.
  The application maps neither ring.
- Implement the `MOUNT_INIT`/`MOUNT_READY` and `ATTACH_INIT`/
  `ATTACH_PARENT`/`ATTACH_READY` handshakes, mount IDs, attachment IDs,
  protocol version, and deadline handling.
- Implement a real ring-3 filesystem server that receives the restricted
  control endpoint, maps only its permitted ring rights, and serves a small
  in-memory tree (the block-backed backend is not part of T6).
- Dispatch proxy `Dir` and `File` operations through the existing syscalls 25–30.
  Keep the kernel tmpfs path unchanged and keep it usable under a different
  namespace name.
- Preserve the F1 rules: `SYS_FS_ATTACH` on tmpfs is `EINVAL`, `..` is
  `EACCES`, a missing right is `EACCES`, a forged handle is `EBADF`, a timeout
  outside 1–60000 ms is `EINVAL`, and the server never receives `GRANT`,
  `MOUNT`, or `CONTROL`.

### Phase B — lifecycle (F3)

- Restart: a replacement server must complete its handshake before the epoch
  advances. A failed restart leaves the old mount and epoch published.
- Stale handles: every request and token is checked against mount ID and epoch.
  A well-formed old-epoch proxy returns `ESTALE`; it must not resolve against
  the new epoch.
- Revoke: revoking an attachment blocks its descendants, queues a nonblocking
  detach, and revokes the ring lineages. A sibling attachment and a second
  mount stay live.
- Kill: a client killed with a request outstanding returns `EKILLED` from the
  blocked syscall, and the server cancels or drains the request. Reclaim the
  attachment after its final delegated capability is dropped.
- Refusals: a client cannot create a mount without `MOUNT`, forge a kernel
  token, or widen rights through a server reply.

### Phase C — metadata (only after owner approval)

`rename`, `stat`, `enumerate`, and `sync` are proposed as syscalls 31–34 in
ADR-0050 and ADR-0053. They are **not** part of the implemented ABI yet.
Implement the server-side RPC records and the proxy dispatch for them, but do
**not** assign or claim 31–34 until the owner approves those numbers in the PR.
If the approval is not present, stop before the syscall numbers and say exactly
what is ready and what is blocked. The rest of T6 can land first.

### Not in T6

File `mmap`, block-backed storage, journaling/durability, Linux compatibility,
new package formats, and `SYS_FORK`. File `mmap` and a block backend are
separate slices.

## Scope decision

T6 completes the server split described in M9. The kernel tmpfs remains the
fallback and the F1 refusal tests remain valid. The goal is a real server-backed
`Dir`/`File` reachable from ring 3 through the existing file syscalls, with
restart, epoch, revoke, and isolation proven, not a second filesystem design.
Do not add a parallel user-level filesystem API that bypasses the kernel rights
checks.

## Owned paths

The owner grants these paths for T6 only. Touch nothing else:

```text
kernel/src/fsproxy.rs
kernel/src/fs.rs
kernel/src/cap.rs
kernel/src/domain.rs
kernel/src/ipc.rs
kernel/src/process.rs
kernel/src/sys.rs
kernel/src/main.rs
kernel/src/bench.rs
kernel/build.rs
Makefile
user/mountprobe.S
user/fsprobe.S              (new flat probe)
user/init.S                 (supervisor for the test mount)
user/fsserver/**            (new Rust user image and workspace member)
user/libxero/**
user/Cargo.toml
user/Cargo.lock
docs/rpc/fs.md
docs/adr/0058-fs-server-implementation.md   (new; record implementation decisions)
```

Do **not** edit `docs/TASKS.md`, `docs/MILESTONES.md`,
`docs/ARCHITECTURE.md`, `README.md`, `AGENTS.md`, the root `Cargo.toml` or
`Cargo.lock`, `x86_64-xero-user.json`, `prototype/`, or `tools/visual/`. The
owner records status and documentation at merge.

This grant is the explicit exception described by `AGENTS.md`. Keep the diff
inside it. If a non-owned file must change, report `file:line` and the exact
change in the PR body instead of editing it.

## Required behavior

### Mount creation and restart

Follow ADR-0053 exactly. The supervisor is `init`; it already receives the one
boot-created `FsManager` capability. Record the handle index in a shared
constant or pass it through the existing bootstrap path so the supervisor can
use it without a new syscall. Do not create a second manager.

`SYS_FS_MOUNT CREATE` validates manager, live server process with `WAIT`, and a
bootstrap endpoint with `SEND|RECV|GRANT`. It creates a separate control
endpoint, sends the server an attenuated endpoint with `SEND|RECV` and no
`GRANT`, exchanges `MOUNT_INIT`/`MOUNT_READY`, and only then publishes the mount
and returns the root proxy `Dir`. The bootstrap lineage is revoked after setup.

`SYS_FS_MOUNT RESTART` validates the owning manager, the current root proxy, the
replacement process, and the replacement bootstrap endpoint. The replacement
must be ready before the epoch changes. On success the epoch increments once,
old attachments become stale, and a fresh root proxy is returned. On failure
nothing changes.

### Attach

`SYS_FS_ATTACH` validates a live server-backed `Dir` with `LOOKUP` and a legal
timeout. It creates the two rings and a lifetime endpoint, sends the three
capabilities and the `ATTACH_INIT`/`ATTACH_PARENT` records with one fresh
attachment ID, waits for the matching `ATTACH_READY`, and only then publishes
the attachment. A half-attached proxy must never escape.

The returned `Dir` preserves exactly the input rights. A `File` opened through
it carries the mount ID, epoch, attachment, and server open-description token.
The server cannot widen rights by choosing a reply field.

### Ring protocol

Implement `docs/rpc/fs.md` version 2. At minimum:

- fixed-width request/reply headers with a request ID, operation, status, and
  bounded payload length;
- one in-flight request per slot and a bounded number of slots;
- credit notifications over the lifetime endpoint, not by polling;
- a bounded deadline for each request and for the handshakes;
- exact reply validation before copying bytes into the application or
  installing a handle;
- no replay of mutations under a new request ID. Reads may be retried; create,
  unlink, rename, and write are not.

The kernel proxy validates the caller's handle, rights, lineage, path bounds,
mount ID, epoch, and attachment state before it publishes a request. It copies
at most the existing 1024-byte I/O limit into a request slot. The server never
sees a user pointer, only ring slots.

Use `MemoryObject` and `SYS_MAP` for the rings. Charge the ring pages to the
caller's job. Revoke both ring lineages on detach so a stale server mapping is
pruned. Do not hold the capability graph lock, a namespace lock, or an
attachment lock across a blocking wait; use the F1 transaction conventions and
release before parking.

### Proxy dispatch

Existing syscalls keep their numbers and register ABI. Dispatch on the trusted
`DirBackend`/file backend tag:

- `KernelTmpfs` behaves exactly as today.
- `ServerProxy` sends the RPC above and maps server errors to the ADR table.
- A proxy `Dir` never falls back to local tmpfs resolution.
- A proxy `File` never shares a kernel tmpfs node.

Open rights are the intersection of the parent proxy rights and the requested
mode. `SYS_READ`/`SYS_FILE_WRITE` keep the 1024-byte bound and validate the user
buffer before the reply is copied. `SYS_SEEK` uses the server's open-description
token, not a local `AtomicU64` cursor.

### Server

Add a Rust user image under `user/fsserver/` as a member of the `user`
workspace. It must:

- wait on the bootstrap endpoint, receive the attenuated server endpoint, map
  only its ring rights, and complete the mount handshake;
- serve a small deterministic in-memory tree for the tests: a read-only
  `hello`, a read-only `docs/readme`, and a writable `tmp` directory;
- keep at most 32 in-flight requests per client and a bounded total;
- validate every request field and reply with a status, never with a panic;
- never use the kernel tmpfs through syscalls to implement a proxy operation,
  because that would recurse through the same boundary and hide authority;
- exit cleanly when its control endpoint is revoked or the client detaches.

Add the image to `user/Cargo.toml`, the Makefile user build/strip list, and
`kernel/build.rs` embedding. Follow the existing `xsh`/`xsh_child` pattern.

### Supervisor and probes

Extend `user/init.S` (the `init` domain already holds the manager) to start the
server, create the bootstrap endpoint, call `SYS_FS_MOUNT`, bind the returned
root under a test name, call `SYS_FS_ATTACH` from a second handle, and run the
positive path. The supervisor image can embed the finished server ELF with the
existing `-D..._BIN` plus `.incbin` pattern, spawn it with `SYS_SPAWN_ELF`, and
pass the bootstrap endpoint with `SYS_SPAWN_FDS`; `user/jobs.S` and
`user/shellprobe.S` show the two mechanisms. If the assembly becomes
unmaintainable, a small Rust supervisor is acceptable inside `user/fsserver/**`
or a new member you own; do not add a new syscall to avoid the work.

Keep `user/mountprobe.S` as the refusal probe. Add `user/fsprobe.S` for the
positive proxy path. The kernel spawns the needed domains and monitors
completion through the existing `bench.rs`/`Makefile` marker pattern.

## Definition of done

Emit each marker only after the behavior named by it has been observed. Require
all of these in `serial.log`:

```text
fs-mount: refusals ok
fs-mount: created mount=A epoch=1
fs-mount: attached client=A
fs-mount: read-write ok
fs-mount: restart epoch=2
fs-mount: stale=ESTALE
fs-mount: revoke=EACCES
fs-mount: mount-b-isolated
fs-mount: forged-widened=EACCES
fs-mount: in-flight-killed
fs-rpc: ok (protocol v2, rings, credit)
```

The existing markers must keep passing, especially:

```text
files  : ok (tmpfs, containment, read-only)
fsproxy: ok (lineage, revoke)
```

For phase C, add and require (only after the owner approves 31–34):

```text
fs-meta: rename ok
fs-meta: stat ok
fs-meta: enumerate ok
fs-meta: sync ok
```

Negative checks are part of the proof, not optional: an attach on tmpfs, a
stale epoch request, a forged token, a widened reply, a sibling revoke, a
missing right, a timeout, and a killed client. A test that only prints success
without the refusal is not enough.

## Implementation order

1. Read the F1 code and the ADR/RPC documents. Map every existing structure you
   will reuse: `FsManager`, `DirBackend`, `ServerProxy`, `ProxyNode`, the
   capability lineage, `MemoryObject`, endpoint messages, `Process`, and the
   `SYS_FS_MOUNT`/`SYS_FS_ATTACH` validation branches.
2. Build the ring layout and a kernel-only ring self-test before any server.
3. Add the mount handshake and a minimal server that only answers `MOUNT_READY`.
4. Add attach, one `OPEN`, and one `READ` end to end.
5. Add write, seek, create, unlink, then the refusal and lifecycle cases.
6. Add `user/fsprobe.S`, wire the domains, and make the markers deterministic.
7. Only then start phase C, and only with the owner's number approval.

Keep every phase independently buildable. If a phase cannot land without a
non-owned change, stop and report the exact integration instead of widening the
diff.

## Commands

```sh
git fetch origin
git switch -c T6-fs-server origin/master
# implement only the owned paths
cargo build 2>&1 | grep -E '^error|^warning'
make build
make test
make test ACCEL=tcg
git diff --check
cd tools/xpm && cargo test --offline
```

`make test` is the source of truth. If the host has no QEMU or KVM, say exactly
which commands did not run and why. Never claim a passing marker you did not
observe in `serial.log`. A TCG-only failure under host load may be a flake;
rerun it once alone before changing code.

## PR body

```text
Task: T6 (<phase>)
Owned paths touched: <list>
Summary: <what and why>
Verification: <commands and real results, or "written, not executed">
Integration needed: <file:line and exact change, or "none">
Limitations: <what is not implemented, and which T6 phases remain>
```

Push the branch and open a PR against `master`; do not merge. If the push is
rejected, fork and open the PR from the fork against `Tolu23456/XeroOs:master`.
Rebase on `origin/master` if the PR conflicts; never merge `master` into the
branch.

## Rules

- One task, one branch per phase. Do not touch `prototype/` or `tools/visual/`.
- Do not invent syscall numbers, add `SYS_FORK`, or widen the ABI. Phase C is
  gated on the owner's explicit approval of 31–34.
- `unsafe` only at hardware or syscall boundaries, with a `// SAFETY:` comment
  that states the invariant.
- A capability check must be enforced by the kernel and provable from ring 3.
- The kernel tmpfs must keep working. The server is additive, not a replacement
  that silently changes 25–30 for existing handles.
- Never hold a blocking or namespace lock across an RPC wait.
- If a requirement cannot be met inside the owned paths, stop and report it.
