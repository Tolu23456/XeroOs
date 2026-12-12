# ADR-0053: Filesystem mount and attach ABI

- **Status:** proposed; no ABI change
- **Date:** 2026-12-11

## Context

M9 currently exposes a bounded kernel tmpfs through `Dir` and `File` capabilities. Syscalls 25–30 resolve paths and operate on kernel `fs::Dir`/`fs::File` objects. ADR-0050 describes a future ring-3 filesystem server per mount, but the current kernel has no operation that constructs a server-backed `Dir`, binds a mount epoch to it, or creates a per-client transport attachment.

This ADR proposes that control boundary. It does not add a syscall, reserve a number, implement a server, or change current behavior. Proposed numbers 35 and 36 are unimplemented. The implemented syscall ABI remains 0–30 and 40–42.

## Current kernel boundary

`Object::Dir` currently contains an `Arc<fs::Dir>` whose authority is a tmpfs subtree. `SYS_OPEN` (25) checks `LOOKUP`, copies a bounded relative path from user memory, resolves it inside that directory, and refuses `..` with `EACCES`. `SYS_CREATE` (29) and `SYS_UNLINK` (30) require `CREATE` on the parent. `SYS_READ` (26), `SYS_FILE_WRITE` (27), and `SYS_SEEK` (28) operate on a kernel `fs::File` shared open description. File reads and writes are bounded to 1024 bytes per syscall and use validated user buffers. There is no ambient global root.

A `Cap` pairs an `Arc<Object>` with rights and a revocation lineage. `SYS_ATTENUATE` (17) can remove rights and keeps the lineage. `SYS_REVOKE` (18) revokes that lineage. `SYS_BIND` (12) moves a `GRANT`-authorized capability into a namespace; `SYS_LOOKUP` (13) installs a clone with the stored rights and lineage. Replacing a namespace name revokes the old stored lineage.

That lineage behavior is flat today. When `SYS_OPEN` creates a child `Dir` or `File`, it installs a fresh capability lineage. Revoking or rebinding a namespace entry therefore does not automatically revoke every already-opened child. A proxy design must not claim descendant revocation from the existing implementation. It needs an explicit parent/child revocation mechanism or an equivalent kernel-checked authority chain.

`SYS_SPAWN_FDS` (42) clones an explicit `GRANT`-checked handle list into a child, preserving rights and lineage. `SYS_EXEC` (41) preserves the current handle table. `SYS_SPAWN_IN` (24) selects a job for a child but does not pass file handles. This design does not imply `SYS_FORK`.

Endpoints carry four `u64` words and at most one transferred capability per message. The default queue depth is eight. `SYS_SEND_CAP` (7) moves a `GRANT`-authorized capability to the queue; `SYS_RECV` (5) installs it in the receiver with the same rights and lineage. Endpoints can block and have deadline support, but they do not provide peer-death notification. `MemoryObject`s are charged to the creator's domain/job; `SYS_MAP` (9) requires `MAP|READ` and also `WRITE` for writable mappings. Revoking an endpoint does not revoke mappings of a separate memory object.

## Options considered

### A. Two explicit mount and attach calls — recommended

Add one supervisor-facing call for mount creation/restart and one call for client attachment. They create kernel-recognized proxy objects; clients continue to use the existing file syscalls. Existing endpoints, memory objects, capability transfer, namespaces, and attenuation remain the transport and authority building blocks.

**Advantages:** mount creation and attachment are explicit. The kernel can validate caller rights, retain mount/epoch state, and reject stale requests before dispatch. The server receives only its control endpoint and per-attachment transport capabilities.

**Costs:** two proposed syscall entries, a boot-issued mount-manager capability, a proxy backend in the existing file syscalls, and descendant-revocation support are required.

### B. IPC and namespaces only — rejected for transparent filesystem syscalls

A supervisor can start a server with `SYS_SPAWN_FDS`, transfer endpoints or memory objects with `SYS_SEND_CAP`, and publish capabilities with `SYS_BIND`/`SYS_LOOKUP`. But a namespace stores ordinary capabilities; it cannot turn `Object::Dir(Arc<fs::Dir>)` into a remote proxy. Current `SYS_OPEN` resolves directly against tmpfs. IPC alone can support a separate user-level filesystem library, but it cannot make syscalls 25–30 dispatch to a server-backed directory while preserving kernel rights checks.

### C. One new mount syscall with explicit sub-operations

One `SYS_FS_MOUNT` could multiplex create, restart, and attach operations. That saves a number but combines different handle shapes and authority checks in one entry point. It is viable if the owner wants fewer numbers, provided the sub-operations remain explicit and separately validated.

### D. Implicitly overload an existing syscall — rejected

Making `SYS_OPEN` recognize a special endpoint, treating a namespace name as a mount instruction, or hiding installation inside `SYS_BIND` would conflate path access, namespace updates, and privileged server setup. Current calls carry neither mount-manager authority nor server/epoch arguments.

## Recommendation: proposed calls 35 and 36

Use Option A, subject to owner approval. Numbers 31–34 remain ADR-0050 proposals for `RENAME`, `STAT`, `ENUMERATE`, and `SYNC`. Proposed numbers 35 and 36 follow those filesystem proposals and do not conflict with implemented calls 40–42. None is reserved or implemented by this ADR.

### Proposed `SYS_FS_MOUNT` (35)

Arguments use the standard x86-64 syscall registers. `rdi` is the operation. `rsi` is a manager handle. For `RESTART`, `rdx` is the current mount-root `Dir`. `r10` is the server `Process` handle. `r8` is a temporary bootstrap `Endpoint` shared with the server. `r9` is a timeout in milliseconds, bounded to 1–60000. The call returns a fresh server-backed root `Dir` handle or a negative error.

| Operation | Required handles | Effect |
|---|---|---|
| `CREATE = 0` | `rsi`: kernel-issued `FsManager`; `r10`: live server `Process` with `WAIT`; `r8`: bootstrap `Endpoint` with `SEND|RECV|GRANT` | Creates a mount control endpoint, delivers a reduced server endpoint capability through the bootstrap endpoint, negotiates the protocol and root token, assigns a unique mount ID and epoch 1, and returns the root proxy `Dir` with `LOOKUP|CREATE|GRANT` and no generic `CONTROL`. |
| `RESTART = 1` | `rsi`: the `FsManager` that owns this mount; `rdx`: current mount-root `Dir`; `r10`: replacement server `Process` with `WAIT`; `r8`: replacement server's bootstrap `Endpoint` with `SEND|RECV|GRANT` | Delivers a new control endpoint and handshakes with the replacement first. If ready, atomically advances this mount's epoch, swaps the server/process/endpoint, invalidates old attachments, and returns a fresh root `Dir`. |

`FsManager` is a distinct kernel-created object type. It is not generic `CONTROL`, which currently concerns capability control/revocation and must not silently become mount authority or `SYNC` authority. The kernel bootstraps an `FsManager` only to the designated supervisor, recommended as `init`. A manager owns only the mounts it created. The filesystem server and ordinary clients never receive it.

The supervisor starts the server with a temporary bootstrap endpoint using existing process/IPC setup. The server waits on it. `SYS_FS_MOUNT` creates a separate mount control endpoint and sends the server an attenuated endpoint capability with `SEND|RECV` but no `GRANT`. The four-word `MOUNT_INIT` message contains `(tag, mount_id, proposed_epoch, protocol_version)`. The reply is `MOUNT_READY(tag, mount_id, epoch, root_token)`. The kernel publishes no mount until it validates the matching reply. The bootstrap endpoint lineage is revoked after setup, so the temporary channel cannot be retained as lasting mount authority.

The current `SYS_SEND_CAP` and `SYS_SPAWN_FDS` preserve transferred rights; they cannot directly deliver a `GRANT` capability with `GRANT` stripped. The mount setup therefore requires a kernel-internal attenuated-transfer helper that applies target rights before queueing/installing the cap. It reuses endpoint queues and capability installation but does not alter the public transfer syscalls. If the owner rejects that helper, the bootstrap rights and delegation risk must be resolved before implementation; do not claim current syscalls can attenuate during transfer.

For restart, the replacement must be ready before the epoch changes. A failed handshake leaves the old published mount and epoch unchanged. If its old server has exited, operations fail promptly with `EIO` until a replacement succeeds. After successful publication, old proxies return `ESTALE`. The supervisor binds the fresh root under the intended namespace name. No global root is installed.

### Proposed `SYS_FS_ATTACH` (36)

`rdi` is a live server-backed `Dir` with `LOOKUP`; `rsi` is a timeout in milliseconds bounded to 1–60000. The call creates a bounded attachment for the current capability holder and returns an attached proxy `Dir`. It accepts no user-chosen mount ID, server token, endpoint, memory object, or rights mask.

For each attachment, the kernel creates two directionally restricted shared-memory rings and one lifetime endpoint. The request ring is producer-writable by the kernel proxy and read-only to the server. The reply ring is producer-writable by the server and read-only to the kernel proxy. Each ring is a 9-page `MemoryObject`: one control page and eight 4 KiB slots. Each producer alone updates its control page; the consumer keeps its cursor privately and returns a credit notification over the endpoint after consuming a slot. Endpoint notices use four words `(tag, attachment_id, slot_sequence, epoch)`; request-ready, request-credit, reply-ready, and reply-credit have distinct tags. No control word is writable by both parties. Total ring storage is 18 pages per attachment, charged to the caller's job. The application does not map either ring.

The control handshake uses four-word messages: `ATTACH_INIT(tag, attachment_id, mount_id, epoch)` and `ATTACH_PARENT(tag, parent_token, requested_fs_rights, reserved)`. The rights field carries only filesystem operation rights, never `GRANT` or generic `CONTROL`. The three capability messages carry the same fresh attachment ID: request ring, reply ring, and lifetime endpoint. One capability per message matches the current endpoint message format. The server receives `MAP|READ` for the request ring, `MAP|READ|WRITE` for the reply ring, and `SEND|RECV` for the endpoint. None includes `GRANT` or mount-manager authority. It uses the attachment ID as the opaque client token for this channel. `ATTACH_READY(tag, attachment_id, mount_id, epoch)` acknowledges it. The kernel retains each attachment's revocation state and enough authority to revoke both memory-object lineages, so server mappings can be pruned on detach. As with mount setup, a kernel-internal attenuated-transfer helper is required; current `SYS_SEND_CAP` cannot strip `GRANT` from a transferred cap.

The kernel serializes control handshakes per mount, validates the acknowledgement, and installs the attached `Dir` only after success. If a transfer or acknowledgement fails, the kernel sends a best-effort abort and returns `ENOMEM`, `EIO`, or `ETIMEDOUT`; it never publishes a half-attached proxy. Attaching tmpfs returns `EINVAL`. Calling attach on a live attached proxy returns a reference to the same attachment rather than allocating an unbounded second ring.

The returned `Dir` preserves exactly the input `Dir` rights. The server token remains opaque kernel metadata. A `File` proxy opened from the attached directory carries the mount ID, epoch, attachment, and server open-description token. The server cannot widen kernel rights by choosing a token or reply field. Before any RPC is published, the kernel validates the caller's handle, rights, revocation chain, path bounds, mount ID, epoch, and attachment state. It intersects requested open rights with the parent's rights.

### Request ownership and data movement

The initial syscall-proxy path makes the **kernel proxy** the request-ring producer. The kernel validates the application's existing syscall buffer, copies at most the current 1024-byte I/O limit into a request slot, and notifies the server through the per-attachment endpoint. The server writes its response into the separate reply ring and notifies the kernel. The kernel validates the reply before copying read bytes to the application. The server's read-only request mapping prevents it from changing a request after the kernel's rights check. The application's lack of a ring mapping prevents it from forging privileged authority fields.

This is zero-copy only between the kernel and server mappings of each ring. Existing user-pointer file syscalls still copy data. The design does not claim application-to-server zero-copy, file `mmap`, or a new bulk-buffer ABI. The current RPC document instead specifies one 17-page bidirectional object with client-produced requests and server-produced replies. That mapping and producer rule conflict with this kernel-proxy design under the current object-wide mapping rights. The owner must choose one model and reconcile the protocol before implementation; section 9 of `docs/rpc/fs.md` records the gap without rewriting the rest of that protocol.

## Proxy representation and migration

Use a kernel-owned backend tag, such as `DirBackend::KernelTmpfs` or `DirBackend::ServerProxy`, and the corresponding distinction for open file descriptions. A user buffer cannot supply this tag. Existing syscalls 25–30 dispatch according to that trusted backend while retaining their register ABI and rights checks. Namespace entries remain names-to-capabilities, so tmpfs and server-backed directories can coexist under different names.

Migration is explicit. The kernel tmpfs continues to serve current directories. The supervisor binds a proxy under a separate name, verifies it, then rebinds consumers as intended. There is no automatic conversion of a tmpfs `Dir` and no ambient current directory.

`SYS_SPAWN_FDS` (42) and `SYS_EXEC` (41) can preserve an attached proxy's object, shared open-description token, and lineage; a copied handle does not create new filesystem rights. `SYS_SPAWN_IN` (24) does not pass handles. The M9 wording about inheritance across `SYS_SPAWN_IN` should be reconciled with M10's explicit `SYS_SPAWN_FDS` support by the owner; this design does not change either syscall.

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

The owner must choose a stable kernel error value for `ESTALE` and confirm in-flight commit/replay behavior against ADR-0050. `EBADF` must not hide a valid but stale proxy from a previous epoch.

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

Kill a client with one request outstanding. Verify the syscall returns `EKILLED`, the server cancels or drains the request, and the attachment is reclaimed after its final delegated capability is dropped. Run under TCG and KVM separately. This ADR requires no source-code changes or test claims.

## Owner decision checklist

| Decision | Recommendation | Owner approval before implementation |
|---|---|---|
| Mount authority | Distinct boot-issued `FsManager` object, scoped to mounts it creates; do not reuse generic `CONTROL`. | Choose the supervisor and delegation policy. |
| Mount/attach ABI | Proposed `SYS_FS_MOUNT` 35 and `SYS_FS_ATTACH` 36. | Approve or renumber; both remain unimplemented. |
| Server topology | One ring-3 server per mount; bootstrap endpoint plus kernel-created restricted control endpoint; ready handshake before publication. | Approve handshake and timeout bounds. |
| Capability delivery | Kernel-internal attenuated transfer for mount/attachment caps; current public transfer preserves rights. | Approve the helper or define another way to prevent unintended `GRANT` delegation. |
| Ring mapping | Two 9-page one-way objects per attachment with producer-only write access; 18 pages total. | Reconcile with ADR-0050's one 17-page bidirectional client-produced object. |
| Proxy implementation | Kernel-tagged tmpfs/proxy backends; current file syscall numbers unchanged. | Approve serialized kernel integration after this design review. |
| Descendant revoke | Proxy-specific parent/child lineage chain; one attachment can be revoked without affecting siblings. | Approve revocation-tree semantics and mapping hooks. |
| Restart | Stable mount ID, kernel epoch increment after ready, old handles `ESTALE`. | Choose the error sentinel and in-flight commit semantics. |
| Client lifetime | Final-cap drop/revoke queues detach; job kill cancels waits; namespace-retained authority stays live. | Confirm retained namespace-cap behavior. |
| Handle inheritance | `SYS_SPAWN_FDS`/`SYS_EXEC` preserve the shared proxy attachment; `SYS_SPAWN_IN` does not pass handles. | Reconcile M9 wording without adding `SYS_FORK`. |
| Other filesystem calls | ADR-0050 proposals 31–34 remain separate. | Approve those numbers independently. |

## Non-goals

This ADR does not implement a filesystem server or client, edit the kernel, change existing syscalls, reserve numbers, implement rename/stat/enumerate/sync, add file `mmap`, add block storage, or promise durable recovery. It grants no ambient root and adds no Linux compatibility or `SYS_FORK`.
