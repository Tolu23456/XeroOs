# T2 handoff prompt — filesystem server RPC

Paste this file into the phone agent, or tell it to read it from the repository.
This task is docs-only: no compiler, QEMU, or kernel change is required.

---

You are working on the xero repository:

```text
https://github.com/Tolu23456/XeroOs
```

Read these first, in order:

1. `AGENTS.md` — project rules and reserved files
2. `docs/MILESTONES.md` — canonical milestones; M9 is the filesystem
3. `docs/TASKS.md` — the task you are claiming
4. `docs/ARCHITECTURE.md` — the implemented capability and IPC model
5. `docs/adr/0039-files-and-descriptors.md` — current files and rights
6. `docs/adr/0041-exec-and-fd-inheritance.md` — handle inheritance and lineage
7. `kernel/src/fs.rs`, `kernel/src/cap.rs`, and the `SYS_OPEN` through
   `SYS_UNLINK` branches in `kernel/src/sys.rs`

## Task

Claim **T2** in `docs/TASKS.md`: design the RPC protocol between a ring-3
filesystem server and its clients. This is a design task, not an implementation.

Today the tmpfs lives in the kernel and `Dir`/`File` handles are resolved
inside it. M9's remaining work is to move storage into a restarted ring-3
server while the kernel keeps enforcing capability rights. Your document must
make that split concrete enough to implement without inventing semantics later.

## Owned paths

Touch nothing outside this list:

```text
docs/adr/0050-fs-server-rpc.md
docs/rpc/fs.md
```

Do **not** edit code, the `Makefile`, `kernel/`, `user/`, `AGENTS.md`,
`docs/TASKS.md`, `docs/MILESTONES.md`, `docs/ARCHITECTURE.md`, or `README.md`.

## Required content

1. **Operation set and rights.** lookup, open, read, write, seek, create,
   unlink, rename, stat, enumerate, sync, close. For each, name the capability
   right (`LOOKUP`, `CREATE`, `READ`, `WRITE`, `GRANT`, `CONTROL`) and whether
   it is checked by the kernel proxy, the server, or both.
2. **Wire format.** Fixed request/reply header, request IDs, error encoding,
   path encoding and length bounds, endianness, alignment, and maximum message
   size. Decide endpoint messages versus a shared-memory ring for bulk data,
   and justify the choice against the existing IPC and channel work.
3. **Capability semantics.** Paths resolve inside a granted subtree only; `..`
   stays refused; the server never sees a global root and cannot widen rights.
   State exactly what the kernel proxy still enforces if `Dir`/`File` remain
   capability objects.
4. **Identity.** Client handle versus server node/open-description identity.
   Cover shared descriptions after handle cloning and exec, independent
   offsets, unlink-while-open, and revocation lineage.
5. **Failure and lifecycle.** Deadlines, cancellation, client death with
   requests queued, partial writes, server crash, and restart. Define an epoch
   or generation and what a stale handle returns. Say what is idempotent and
   what is not.
6. **Deployment shape.** One server per mount, per namespace, or system-wide?
   Justify against revocation, restart, and the fact that a namespace rebind
   currently revokes the old entry.
7. **Bulk data.** How a read or write larger than one message moves: shared
   memory object layout, credit or flow control, and what "zero-copy" honestly
   means here.
8. **Storage.** In-memory tmpfs now, block-backed later. Include the native
   package store as a use case: immutable files, atomic rename, enumeration,
   and garbage collection.
9. **Concurrency.** Multiple clients, a single server thread versus a pool,
   ordering, and fairness under a stuck client.
10. **ABI gaps.** `rename`, `stat`, `enumerate`, `sync`, and anything else the
    current syscall set cannot express. Propose semantics; do not implement
    them. If a proposed syscall number follows the existing scheme, say so.
11. **Two worked traces.** Open → read → close, and rename with a crash between
    the two steps. Show every message and the resulting state.
12. **Non-goals.** Be explicit: no signatures, no Linux package formats, no
    network, no distribution jail.

Cross-check every claim against the code. Mark anything the current ABI cannot
express instead of pretending it exists.

## Steps

```sh
git fetch origin
git switch -c T2-fs-rpc origin/master
# write the two documents
git rebase origin/master
git diff --check
# push and open a PR against master; do not merge
```

If the repository rejects your push, fork it and open the PR from the fork
against `Tolu23456/XeroOs:master`.

## PR body

```text
Task: T2
Owned paths touched: docs/adr/0050-fs-server-rpc.md, docs/rpc/fs.md
Summary: <the protocol in one paragraph>
Verification: docs only; checked every claim against kernel/src/fs.rs and cap.rs
Integration needed: none (this task changes no code)
Limitations: <what the design leaves to the implementation, or "none">
```

## Rules

- One task, one PR. Keep the diff inside the owned paths.
- Do not claim a test you did not run. This task has no tests.
- Do not merge `master` into the branch; rebase it.
- Do not touch `prototype/` or `tools/visual/`.
- If part of the design cannot be settled from the repository, state the open
  question in the ADR instead of guessing silently.
