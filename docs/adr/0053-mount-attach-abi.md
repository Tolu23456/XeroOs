# ADR-0053: Filesystem mount and attach ABI

- **Status:** accepted for M9 (owner decision, 2026-12-12); syscalls 35 and 36
  are implemented by the F1 validation slice, which refuses with `EIO` until
  the F2 server transport lands
- **Date:** 2026-12-11
- **Supersedes:** the single 17-page bidirectional ring in ADR-0050 for
  server-backed mounts; see the ring decision below

## Context

M9 currently exposes a bounded kernel tmpfs through `Dir` and `File` capabilities. Syscalls 25–30 resolve paths and operate on kernel `fs::Dir`/`fs::File` objects. ADR-0050 describes a future ring-3 filesystem server per mount, but the current kernel has no operation that constructs a server-backed `Dir`, binds a mount epoch to it, or creates a per-client transport attachment.

This ADR fixes that control boundary. It assigns syscall numbers 35 and 36.
The F1 kernel slice implements their validation, the `FsManager` object, the
trusted backend tag, the attenuated-transfer helper, and the proxy authority
chain; it refuses every validated request with `EIO` because no server transport
exists yet. The implemented syscall ABI is therefore 0–30, 35, 36, 37, 38, and
40–42. Numbers 31–34 remain separate proposals for `RENAME`, `STAT`,
`ENUMERATE`, and `SYNC`; this decision does not assign them.

## Current kernel boundary

`Object::Dir` currently contains an `Arc<fs::Dir>` whose authority is a tmpfs subtree. `SYS_OPEN` (25) checks `LOOKUP`, copies a bounded relative path from user memory, resolves it inside that directory, and refuses `..` with `EACCES`. `SYS_CREATE` (29) and `SYS_UNLINK` (30) require `CREATE` on the parent. `SYS_READ` (26), `SYS_FILE_WRITE` (27), and `SYS_SEEK` (28) operate on a kernel `fs::File` shared open description. File reads and writes are bounded to 1024 bytes per syscall and use validated user buffers. There is no ambient global root.

A `Cap` pairs an `Arc<Object>` with rights and a revocation lineage. `SYS_ATTENUATE` (17) can remove rights and keeps the lineage. `SYS_REVOKE` (18) revokes that lineage. `SYS_BIND` (12) moves a `GRANT`-authorized capability into a namespace; `SYS_LOOKUP` (13) installs a clone with the stored rights and lineage. Replacing a namespace name revokes the old stored lineage.

That lineage behavior is flat today. When `SYS_OPEN` creates a child `Dir` or `File`, it installs a fresh capability lineage. Revoking or rebinding a namespace entry therefore does not automatically revoke every already-opened child. A proxy design must not claim descendant revocation from the existing implementation. It needs an explicit parent/child revocation mechanism or an equivalent kernel-checked authority chain.

`SYS_SPAWN_FDS` (42) clones an explicit `GRANT`-checked handle list into a child, preserving rights and lineage. `SYS_EXEC` (41) preserves the current handle table. `SYS_SPAWN_IN` (24) selects a job for a child but does not pass file handles. This design does not imply `SYS_FORK`.

Endpoints carry four `u64` words and at most one transferred capability per message. The default queue depth is eight. `SYS_SEND_CAP` (7) moves a `GRANT`-authorized capability to the queue; `SYS_RECV` (5) installs it in the receiver with the same rights and lineage. Endpoints can block and have deadline support, but they do not provide peer-death notification. `MemoryObject`s are charged to the creator's domain/job; `SYS_MAP` (9) requires `MAP|READ` and also `WRITE` for writable mappings. Revoking an endpoint does not revoke mappings of a separate memory object.

## Options considered

### A. Two explicit mount and attach calls — selected

Add one supervisor-facing call for mount creation/restart and one call for client attachment. They create kernel-recognized proxy objects; clients continue to use the existing file syscalls. Existing endpoints, memory objects, capability transfer, namespaces, and attenuation remain the transport and authority building blocks.

**Advantages:** mount creation and attachment are explicit. The kernel can validate caller rights, retain mount/epoch state, and reject stale requests before dispatch. The server receives only its control endpoint and per-attachment transport capabilities.

**Costs:** two syscall entries (35 and 36), a boot-issued mount-manager capability, a proxy backend in the existing file syscalls, and descendant-revocation support are required.

### B. IPC and namespaces only — rejected for transparent filesystem syscalls

A supervisor can start a server with `SYS_SPAWN_FDS`, transfer endpoints or memory objects with `SYS_SEND_CAP`, and publish capabilities with `SYS_BIND`/`SYS_LOOKUP`. But a namespace stores ordinary capabilities; it cannot turn `Object::Dir(Arc<fs::Dir>)` into a remote proxy. Current `SYS_OPEN` resolves directly against tmpfs. IPC alone can support a separate user-level filesystem library, but it cannot make syscalls 25–30 dispatch to a server-backed directory while preserving kernel rights checks.

### C. One new mount syscall with explicit sub-operations

One `SYS_FS_MOUNT` could multiplex create, restart, and attach operations. That saves a number but combines different handle shapes and authority checks in one entry point. It is viable if the owner wants fewer numbers, provided the sub-operations remain explicit and separately validated.

### D. Implicitly overload an existing syscall — rejected

Making `SYS_OPEN` recognize a special endpoint, treating a namespace name as a mount instruction, or hiding installation inside `SYS_BIND` would conflate path access, namespace updates, and privileged server setup. Current calls carry neither mount-manager authority nor server/epoch arguments.

## Decision: calls 35 and 36

Use Option A. Numbers 31–34 remain ADR-0050 proposals for `RENAME`, `STAT`, `ENUMERATE`, and `SYNC`; this decision does not assign them. Numbers 35 and 36 are assigned here and do not conflict with implemented calls 40–42. They are not implemented by this record; the kernel slice that adds them is the implementation step.

### `SYS_FS_MOUNT` (35)

Arguments use the standard x86-64 syscall registers. `rdi` is the operation. `rsi` is a manager handle. For `RESTART`, `rdx` is the current mount-root `Dir`. `r10` is the server `Process` handle. `r8` is a temporary bootstrap `Endpoint` shared with the server. `r9` is a timeout in milliseconds, bounded to 1–60000. The call returns a fresh server-backed root `Dir` handle or a negative error.

| Operation | Required handles | Effect |
|---|---|---|
| `CREATE = 0` | `rsi`: kernel-issued `FsManager`; `r10`: live server `Process` with `WAIT`; `r8`: bootstrap `Endpoint` with `SEND|RECV|GRANT` | Creates a mount control endpoint, delivers a reduced server endpoint capability through the bootstrap endpoint, negotiates the protocol and root token, assigns a unique mount ID and epoch 1, and returns the root proxy `Dir` with `LOOKUP|CREATE|GRANT` and no generic `CONTROL`. |
| `RESTART = 1` | `rsi`: the `FsManager` that owns this mount; `rdx`: current mount-root `Dir`; `r10`: replacement server `Process` with `WAIT`; `r8`: replacement server's bootstrap `Endpoint` with `SEND|RECV|GRANT` | Delivers a new control endpoint and handshakes with the replacement first. If ready, atomically advances this mount's epoch, swaps the server/process/endpoint, invalidates old attachments, and returns a fresh root `Dir`. |

`FsManager` is a distinct kernel-created object type. It is not generic `CONTROL`, which currently concerns capability control/revocation and must not silently become mount authority or `SYNC` authority. The kernel bootstraps an `FsManager` only to the designated supervisor, recommended as `init`. A manager owns only the mounts it created. The filesystem server and ordinary clients never receive it.

The supervisor starts the server with a temporary bootstrap endpoint using existing process/IPC setup. The server waits on it. `SYS_FS_MOUNT` creates a separate mount control endpoint and sends the server an attenuated endpoint capability with `SEND|RECV` but no `GRANT`. The four-word `MOUNT_INIT` message contains `(tag, mount_id, proposed_epoch, protocol_version)`. The reply is `MOUNT_READY(tag, mount_id, epoch, root_token)`. The kernel publishes no mount until it validates the matching reply. The bootstrap endpoint lineage is revoked after setup, so the temporary channel cannot be retained as lasting mount authority.

The current `SYS_SEND_CAP` and `SYS_SPAWN_FDS` preserve transferred rights; they cannot directly deliver a `GRANT` capability with `GRANT` stripped. Mount setup therefore uses a kernel-internal attenuated-transfer helper that applies target rights before queueing/installing the cap. It reuses endpoint queues and capability installation but does not alter the public transfer syscalls. The helper is approved for mount and attachment setup only; no public syscall gains an attenuation argument.

For restart, the replacement must be ready before the epoch changes. A failed handshake leaves the old published mount and epoch unchanged. If its old server has exited, operations fail promptly with `EIO` until a replacement succeeds. After successful publication, old proxies return `ESTALE`. The supervisor binds the fresh root under the intended namespace name. No global root is installed.

### `SYS_FS_ATTACH` (36)

`rdi` is a live server-backed `Dir` with `LOOKUP`; `rsi` is a timeout in milliseconds bounded to 1–60000. The call creates a bounded attachment for the current capability holder and returns an attached proxy `Dir`. It accepts no user-chosen mount ID, server token, endpoint, memory object, or rights mask.

For each attachment, the kernel creates two directionally restricted shared-memory rings and one lifetime endpoint. The request ring is producer-writable by the kernel proxy and read-only to the server. The reply ring is producer-writable by the server and read-only to the kernel proxy. Each ring is a 9-page `MemoryObject`: one control page and eight 4 KiB slots. Each producer alone updates its control page; the consumer keeps its cursor privately and returns a credit notification over the endpoint after consuming a slot. Endpoint notices use four words `(tag, attachment_id, slot_sequence, epoch)`; request-ready, request-credit, reply-ready, and reply-credit have distinct tags. No control word is writable by both parties. Total ring storage is 18 pages per attachment, charged to the caller's job. The application does not map either ring.

The control handshake uses four-word messages: `ATTACH_INIT(tag, attachment_id, mount_id, epoch)` and `ATTACH_PARENT(tag, parent_token, requested_fs_rights, reserved)`. The rights field carries only filesystem operation rights, never `GRANT` or generic `CONTROL`. The three capability messages carry the same fresh attachment ID: request ring, reply ring, and lifetime endpoint. One capability per message matches the current endpoint message format. The server receives `MAP|READ` for the request ring, `MAP|READ|WRITE` for the reply ring, and `SEND|RECV` for the endpoint. None includes `GRANT` or mount-manager authority. It uses the attachment ID as the opaque client token for this channel. `ATTACH_READY(tag, attachment_id, mount_id, epoch)` acknowledges it. The kernel retains each attachment's revocation state and enough authority to revoke both memory-object lineages, so server mappings can be pruned on detach. As with mount setup, a kernel-internal attenuated-transfer helper is required; current `SYS_SEND_CAP` cannot strip `GRANT` from a transferred cap.

The kernel serializes control handshakes per mount, validates the acknowledgement, and installs the attached `Dir` only after success. If a transfer or acknowledgement fails, the kernel sends a best-effort abort and returns `ENOMEM`, `EIO`, or `ETIMEDOUT`; it never publishes a half-attached proxy. Attaching tmpfs returns `EINVAL`. Calling attach on an identical live proxy returns the same attachment; a second detached attachment is a new attachment, not an unbounded ring per call.

The returned `Dir` preserves exactly the input `Dir` rights. The server token remains opaque kernel metadata. A `File` proxy opened from the attached directory carries the mount ID, epoch, attachment, and server open-description token. The server cannot widen kernel rights by choosing a token or reply field. Before any RPC is published, the kernel validates the caller's handle, rights, revocation chain, path bounds, mount ID, epoch, and attachment state. It intersects requested open rights with the parent's rights.

### Request ownership and data movement

The initial syscall-proxy path makes the **kernel proxy** the request-ring producer. The kernel validates the application's existing syscall buffer, copies at most the current 1024-byte I/O limit into a request slot, and notifies the server through the per-attachment endpoint. The server writes its response into the separate reply ring and notifies the kernel. The kernel validates the reply before copying read bytes to the application. The server's read-only request mapping prevents it from changing a request after the kernel's rights check. The application's lack of a ring mapping prevents it from forging privileged authority fields.

This is zero-copy only between the kernel and server mappings of each ring. Existing user-pointer file syscalls still copy data. The design does not claim application-to-server zero-copy, file `mmap`, or a new bulk-buffer ABI. This decision supersedes ADR-0050's single 17-page bidirectional object and its client-produced request rule for server-backed mounts. The two-object, kernel-proxy-produced layout is now the protocol; `docs/rpc/fs.md` is updated to protocol version 2 and the reconciled layout.

## Proxy representation and migration

Use a kernel-owned backend tag, such as `DirBackend::KernelTmpfs` or `DirBackend::ServerProxy`, and the corresponding distinction for open file descriptions. A user buffer cannot supply this tag. Existing syscalls 25–30 dispatch according to that trusted backend while retaining their register ABI and rights checks. Namespace entries remain names-to-capabilities, so tmpfs and server-backed directories can coexist under different names.

Migration is explicit. The kernel tmpfs continues to serve current directories. The supervisor binds a proxy under a separate name, verifies it, then rebinds consumers as intended. There is no automatic conversion of a tmpfs `Dir` and no ambient current directory.

`SYS_SPAWN_FDS` (42) and `SYS_EXEC` (41) can preserve an attached proxy's object, shared open-description token, and lineage; a copied handle does not create new filesystem rights. `SYS_SPAWN_IN` (24) does not pass handles. This decision records `SYS_SPAWN_FDS` as the handle-inheritance path for proxies; `SYS_SPAWN_IN` remains job-only, and no `SYS_FORK` is added.

## Revocation and descendant authority

The current flat lineage is insufficient for this proxy design. Before implementation, server-backed `SYS_OPEN` must derive a child lineage from the source proxy lineage instead of installing an unrelated fresh lineage. A derived proxy checks its own lineage and every parent lineage before dispatch. Revoking a mounted-root grant therefore revokes every descendant derived from it. `SYS_FS_ATTACH` creates a separate child lineage for that client attachment; revoking one attachment does not revoke sibling attachments. Revoking a child does not revoke its parent or sibling branches.

This requires a kernel revocation tree or an equivalent proxy-specific authority chain. The existing tmpfs lineage behavior is not changed by this proposal. A namespace rebind revokes the old root grant; its server-backed descendants fail before an RPC is queued. A `SYS_REVOKE` on an attachment revokes that client subtree, marks the attachment closed, and revokes the ring mapping lineages. The kernel sends `DETACH` without blocking while holding namespace or mapping locks. A server that retained a stale mapping cannot use it after the revocation path prunes the mapping.

Every attachment reference is held by its derived `Dir` and `File` capabilities. Closing the final reference marks it closed and queues a nonblocking `DETACH`. A domain/job kill cancels blocked syscalls with `EKILLED`; unreferenced proxy handles drop with the domain. A capability intentionally retained in a namespace or transferred to a child through `SYS_SPAWN_FDS` remains live authority. Inherited handles share the attachment and server open description; they do not create new rights.

## Restart, errors, and mount isolation

A `FsMount` stores a unique kernel mount ID, current epoch, server `Process`, control endpoint, protocol state, and manager identity. The server process is checked before dispatch. A dead server causes new calls to fail with `EIO`; an in-flight call has a bounded deadline. Successful restart increments the epoch exactly once, after the replacement is ready. A failed restart does not increment it. Every request, token, and reply is checked against both mount ID and epoch. An epoch-1 token can never resolve in epoch 2. Restarting mount A does not affect mount B.

| Condition | Result |
|---|---|
| Unknown operation, malformed input, or tmpfs passed to attach | `EINVAL` |
| Invalid local handle | `EBADF` |
| Missing right, wrong manager, or attempted rights widening | `EACCES` |
| Object, frame, or bounded queue budget exhausted | `ENOMEM` |
| Handshake or RPC deadline expires | `ETIMEDOUT` |
| Server exits or violates the handshake | `EIO` |
| Well-formed proxy belongs to an old mount epoch | `ESTALE` |
| Revoked lineage or attachment | existing revoked-capability result, currently `EACCES` through `Domain::cap` |

The kernel assigns `ESTALE = u64::MAX - 9` for the proxy error path; it is a kernel error sentinel, not a syscall number, and it must not reuse `EBADF`. `EBADF` must not hide a valid but stale proxy from a previous epoch. In-flight calls follow ADR-0050's commit point: read-only requests may be retried by request ID, while create, unlink, rename, and write are not replayed under a new ID. A timed-out mutation returns `ETIMEDOUT`; the caller re-reads state rather than assuming the mutation did or did not commit.

Mount and attachment objects count toward `MAX_LIVE_OBJECTS`. Their strong references to endpoints, memory objects, process handles, and queued caps must participate in `cap::reaches` and cycle rejection. Teardown releases ring pages only after detach or after the server epoch can no longer access them.

## Ring-3 proof plan

Build a `mountprobe` client and two minimal ring-3 filesystem servers. Emit each monitor marker only after the behavior named by the marker has been observed.

1. `fs-mount: created mount=A epoch=1` — the supervisor uses `FsManager`, completes `MOUNT_INIT`/`MOUNT_READY`, and receives the proxy root.
2. `fs-mount: attached client=A` — the server receives the three capabilities, maps only its permitted ring rights, acknowledges the matching attachment ID, and the kernel publishes the attached `Dir`.
3. `fs-mount: read-write ok` — existing open/read/write/seek/create operations work through the proxy. `..` and read-only writes fail. The server receives no client-forged privileged request.
4. `fs-mount: restart epoch=2` — the supervisor observes the old process exit, starts a replacement, and publishes it through restart.
5. `fs-mount: stale=ESTALE` — saved epoch-1 directory/file handles and a replayed epoch-1 request fail instead of resolving to epoch-2 objects.
6. `fs-mount: revoke=EACCES` — revoking the attachment blocks its descendants and prunes its ring mappings without invalidating a sibling attachment.
7. `fs-mount: mount-b-isolated` — mount B remains readable while mount A restarts; A's old tokens fail.
8. `fs-mount: forged-widened=EACCES` — a client cannot create a mount without manager authority, forge a token into a kernel handle, or widen rights in a server reply.

Kill a client with one request outstanding. Verify the syscall returns `EKILLED`, the server cancels or drains the request, and the attachment is reclaimed after its final delegated capability is dropped. Run under TCG and KVM separately. This record is design only; the probe markers become required when the implementation lands.

## Decisions recorded

| Decision | Selected |
|---|---|
| Mount authority | A distinct boot-issued `FsManager` object, scoped to the mounts it creates. `init` is the supervisor. Generic `CONTROL` is not mount authority. |
| Mount/attach ABI | `SYS_FS_MOUNT` 35 and `SYS_FS_ATTACH` 36 are assigned by this decision. They are not implemented until the kernel slice lands. |
| Server topology | One ring-3 server per mount; a temporary bootstrap endpoint, then a kernel-created restricted control endpoint; ready handshake before publication. Timeout is 1–60000 ms. |
| Capability delivery | A kernel-internal attenuated-transfer helper applies target rights for mount/attachment setup. Public transfer syscalls keep their current preserve-rights behavior. |
| Ring mapping | Two 9-page one-way `MemoryObject`s per attachment: a request ring produced by the kernel proxy and a reply ring produced by the server, each with a control page and eight 4 KiB slots. 18 pages total, charged to the caller's job. The application maps neither ring. This supersedes ADR-0050's 17-page bidirectional layout and protocol version 1. |
| Proxy implementation | Kernel-tagged tmpfs/server-proxy backends; syscalls 25–30 keep their register ABI and dispatch by trusted backend. |
| Descendant revoke | Proxy-specific parent/child lineage chain. Revoking a mount root revokes descendant proxies; revoking one attachment leaves siblings live. |
| Restart | Stable mount ID, epoch increments only after the replacement is ready, old handles return `ESTALE`, failed restart keeps the old epoch. |
| Error sentinel | `ESTALE = u64::MAX - 9`; it is not a syscall number and does not reuse `EBADF`. |
| Client lifetime | Final-cap drop or revoke queues a nonblocking detach; job kill cancels waits with `EKILLED`; namespace-retained authority stays live. |
| Handle inheritance | `SYS_SPAWN_FDS` and `SYS_EXEC` preserve the shared proxy attachment; `SYS_SPAWN_IN` remains job-only. No `SYS_FORK`. |
| Other filesystem calls | `RENAME`, `STAT`, `ENUMERATE`, and `SYNC` remain separate 31–34 proposals; this decision does not assign or implement them. |

## Implementation sequence

1. **Security remediation first.** The current `security/audit-fixes` branch touches `domain.rs`, `sys.rs`, `fs.rs`, and the TLB paths. Land it before the mount slice so the reserved-file integration does not conflict.
2. **Kernel mount/attach slice.** Add 35/36 and `ESTALE`, the `FsManager` object, the proxy backend tag, the attenuated-transfer helper, the proxy lineage tree, and deterministic refusal tests. No server yet.
3. **Ring-3 server and `mountprobe`.** Implement the two one-way rings, the handshake, read/write/open through the proxy, restart, stale-epoch, revoke, isolation, and forged-handle markers.
4. **Remaining filesystem calls.** `RENAME`/`STAT`/`ENUMERATE`/`SYNC` (31–34) are independent follow-ups after the mount boundary is proven.
5. **B6 signals** remains an independent serialized slice and does not block the mount ABI decision.

## Non-goals

This record does not implement a filesystem server or client, edit the kernel, implement syscalls 35/36, implement rename/stat/enumerate/sync, add file `mmap`, add block storage, or promise durable recovery. It grants no ambient root and adds no Linux compatibility or `SYS_FORK`. Assigning 35/36 is a design decision; the ABI changes only when the kernel slice lands.
