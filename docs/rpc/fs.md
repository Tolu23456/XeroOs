# xero filesystem server RPC

This document specifies the protocol for moving the M9 filesystem storage out of
the kernel and into a restarted ring-3 server. Version 2 is implemented for T6
phases A and B: `SYS_FS_MOUNT`/`SYS_FS_ATTACH` publish real mounts, and
`SYS_OPEN` through `SYS_UNLINK` dispatch through a kernel proxy when the `Dir`
carries the trusted `ServerProxy` tag. The kernel tmpfs remains the default
backend for handles that do not. `RENAME`, `STAT`, `ENUMERATE`, and `SYNC` are
implemented as syscalls 31–34 for both backends; §9 records their exact ABI.

See [`../adr/0058-fs-server-implementation.md`](../adr/0058-fs-server-implementation.md)
for the implemented layout, its limits, and the verification markers.

The protocol preserves the existing object model: a `Dir` capability names a
subtree, a `File` capability names an open file description, and no client or
server receives a global filesystem root.

## 1. Deployment and authority

There is **one filesystem server per mount**, not one server for the whole
machine and not one server per namespace. A mount is a server-owned root plus a
server epoch. A supervisor starts the server with two one-way control
endpoints, then gives each attachment a per-attachment shared-memory ring pair.
Two endpoints are required because an endpoint has one queue and one consumer:
the kernel proxy and the server never receive on the same object. A `Dir` capability for the mount is a kernel proxy
capability whose
lineage identifies the granted subtree and whose server token identifies the
same subtree inside that mount.

A namespace may bind a mount or a subtree under several names. Those names are
only names-to-capabilities, matching the current `Namespace` implementation;
the server does not implement a global name lookup. `SYS_OPEN` and `SYS_STAT`
also take a namespace handle, where the first component of an absolute path is a
mount name and the remainder is resolved inside that mount; the kernel does the
split and the server still sees one relative path below one token. Rebinding a
namespace name uses the existing revocation rule: the old lineage, including
handles already resolved from the name, is revoked. A namespace rebind therefore
cannot leave a client proxy live by accident.

Per-mount servers make failure and revocation local. Restarting a package-store
server invalidates that mount's handles without invalidating unrelated mounts.
A system-wide server would make a single crash and epoch rollover affect every
filesystem capability; per-namespace servers would duplicate storage authority
and make shared open descriptions ambiguous.

The server never receives a stronger capability than the supervisor or client
transfers. `GRANT` is only used by the kernel capability-transfer path to pass
an endpoint or memory object; it is not a filesystem operation and is never
converted into a filesystem right by the server.

## 2. Wire transport and fixed records

### Transport choice

Each mount has two one-way control endpoints, and each attachment has two
one-way shared `MemoryObject`s:

1. `control_in` carries kernel-produced records and requests to the server;
   `control_out` carries server-produced records and reply notifications back;
   and
2. a request ring and a reply ring, each transferred with `SYS_SEND_CAP` and
   mapped read-only for its consumer.

The current server implementation supports up to eight simultaneous
attachments per mount, each with its own request/reply ring pair. Each ring has
eight slots, and each published request takes one of eight non-blocking
credits; a full ring is refused rather than queued without a bound. Up to eight
requests may be in flight per attachment, one per slot. A single mount-wide
drainer receives reply notifications and routes each to the owning attachment
and slot by request ID, so no notification can complete a different request.
The drain also handles a late reply to a killed client instead of
mis-delivering it.

The existing endpoint is a bounded queue of eight messages, each containing four
`u64` words. It is the right control and wakeup primitive, but not a file-data
transport. The existing M6 design already uses a shared page for a user-space
ring and sends only a small endpoint notification through the kernel. This
protocol uses that same pattern rather than expanding the endpoint ABI or
pretending that a four-word message is a bulk channel.

In a server-backed mount the client side of the ring is the kernel proxy for
that attachment, not the application. `control_in` and `control_out` are the
only endpoint queues: one is consumed by the server, the other by the kernel. The application issues the existing
filesystem syscalls; the kernel proxy validates rights, produces requests, and
consumes replies. In the ring protocol below, "client" means that kernel proxy
unless the text explicitly says application. The application maps neither ring.

A four-word control record names its role and the affected attachment. The
request, reply, and detach records use:

```text
word 0: tag   (0x5251 request, 0x5250 reply, 0x4454 detach)
word 1: attachment ID
word 2: request ID
word 3: mount epoch
```

The mount/attach handshake records use the same four-word message shape but put
the mount ID, token/flags, or protocol version in those positions.

The full identifiers in the slot are authoritative; the notification is a wake
hint. The server locates the slot by scanning the attachment's eight request
headers for the notification's request ID and epoch, rather than trusting a
slot index in the notification. A notification whose request ID is no longer in
any slot is dropped without a reply. The implementation sends one notification
per request and per reply; it does not currently coalesce.

### Shared-memory layout and bounds

The attachment uses two independent `MemoryObject`s, one per direction, as
decided by ADR-0053. Each is 9 pages (36 KiB): one control page followed by
eight 4 KiB slots. Every slot starts at an 8-byte boundary, and the maximum
single message, including its header, is 4096 bytes. The request object is
produced by the kernel proxy and mapped read-only by the server; the reply
object is produced by the server and mapped read-only by the kernel proxy.
Total ring storage is 18 pages (72 KiB) per attachment, charged to the caller's
job. The application maps neither object.

The implementation reserves the control page but does not yet publish producer
and consumer cursors in it. Slot ownership is tracked by kernel-side non-blocking
credits, the producer writes the request ID into the slot header before sending
the notification, and the server finds the slot by scanning for that ID. The
consumer reads the request ID from the slot before using its payload. This is
the same single-writer-per-object rule; a future negotiated-cursor version must
keep the slot header authoritative and may not exceed 64 slots or 256 KiB of
slot space per object without a new protocol version.

### 64-byte request/reply header

Every slot begins with this fixed little-endian header. Integer fields are
encoded at the stated byte offsets; the remaining bytes after the header are
payload.

| Offset | Size | Request/reply field |
|---:|---:|---|
| 0 | 4 | magic `XFS1` |
| 4 | 2 | protocol version, currently `2` |
| 6 | 1 | kind: `0` request, `1` reply |
| 7 | 1 | operation code |
| 8 | 4 | flags / request slot index |
| 12 | 4 | status: zero in a request; signed status in a reply |
| 16 | 8 | mount epoch |
| 24 | 8 | request ID |
| 32 | 8 | client object/handle token |
| 40 | 8 | argument 0 |
| 48 | 8 | argument 1 |
| 56 | 4 | payload length |
| 60 | 2 | path length |
| 62 | 2 | reserved, must be zero |

`request_id` is unique for the client epoch and never zero. The client token is
opaque to the server except for the operation-specific token it was given in a
reply. Arguments are operation-specific and are documented below. `path_len`
is a byte count into the payload; a path occupies the first `path_len` bytes.
The remaining payload is operation data or a descriptor list. A request with an
inconsistent length, unknown flags, nonzero reserved field, wrong epoch, or
wrong kind is rejected without changing filesystem state.

Replies use the same header and request ID. `status` is a signed 32-bit error
value widened to the field; zero means success. Negative values are stable
protocol errors, including `-EBADF`, `-EACCES`, `-EINVAL`, `-ENOENT`, `-ENOMEM`,
`-EEXIST`, `-ETIMEDOUT`, `-ECANCELED`, `-ESTALE`, and `-EIO`. The kernel proxy
translates these to the current syscall ABI's `u64` error values where an old
syscall exposes one. The current kernel constants are sentinel `u64` values,
not this wire encoding; the translation is a required implementation detail.

Reply `arg0` is an operation result (byte count, new offset, or returned token),
`arg1` is a secondary result such as a sequence or stat size, and the payload
contains returned bytes. A reply never contains a raw pointer. A path is a raw
byte string, not NUL-terminated or implicitly UTF-8, because the current
filesystem accepts byte paths. It contains no NUL, is at most `PATH_MAX = 128`
bytes, and each component is at most `NAME_MAX = 32` bytes. Empty components
and `.` are ignored for lookup as in `Dir::resolve`; `..` is always refused
with `EACCES`. Create, unlink, and rename names are single components and do
not accept `/`, `.` or `..`.

## 3. Operations and capability rights

The kernel proxy authenticates the client token and capability lineage before a
request reaches the server. The server checks the token's operation rights and
its own node policy as well. The server is not trusted to manufacture a wider
capability: the proxy masks requested rights against the rights in the kernel
`Dir`/`File` capability and rejects a widening request first.

| Operation | Required capability/right | Kernel proxy check | Server check |
|---|---|---|---|
| `LOOKUP` | `LOOKUP` on a `Dir`, or on a `Namespace` for a mount name | live lineage, mount/epoch, subtree token, path bounds, `..` refusal | token is a directory, path stays below token, name exists |
| `OPEN` | `LOOKUP` on parent `Dir`, or on a `Namespace` plus a mount name in the path; requested `READ`/`WRITE` on resulting `File` | parent lineage and requested rights; install a narrowed `File` proxy | node type, read/write policy, open-description creation |
| `READ` | `READ` on `File` | live file lineage, buffer/ring bounds | open description and read permission; offset update |
| `WRITE` | `WRITE` on `File` | live file lineage, source/ring bounds | node writable, quota, write and offset semantics |
| `SEEK` | any live `File` handle (`Rights::NONE` liveness check today) | file token and offset bounds | offset/whence validity |
| `CREATE` | `CREATE` on parent `Dir` | parent lineage, name bounds, handle availability | parent directory, duplicate and quota checks |
| `UNLINK` | `CREATE` on parent `Dir` in the current ABI | parent lineage, name bounds | file-only removal, name existence, open-node lifetime |
| `RENAME` | `CREATE` on source and destination `Dir` | both live subtree lineages and same-mount policy | atomic namespace change, collision/type policy |
| `STAT` | `LOOKUP` on parent or `READ`/lookup token | token and output bounds | metadata visibility and node identity |
| `ENUMERATE` | `LOOKUP` on `Dir` | token and output bounds | directory token and stable enumeration cursor |
| `SYNC` | any live `Dir`/`File` handle (a durable mount will require `CONTROL`) | token and mount identity | flush/commit semantics for the storage backend |
| `CLOSE` | the `File`/`Dir` capability itself | generation and lineage; second close is `EBADF` | release server token; duplicate close is harmless internally |

The current `SYS_OPEN` checks `LOOKUP` on the directory, validates the path,
and creates file rights from the requested flags. The proxy replacement must
also ensure that a server reply cannot turn a read-only proxy into a writable
one. The current `SYS_FILE_WRITE` requires `WRITE`; `SYS_READ` requires `READ`;
`SYS_SEEK` only checks that the handle is a live file; and `SYS_UNLINK` currently
uses `CREATE`. The table records the current policy: `RENAME`, `STAT`,
`ENUMERATE`, and `SYNC` now exist, and their rows describe the implemented
checks rather than a proposal.

`LOOKUP` is an internal operation used by the proxy and is not necessarily a
new user-visible syscall. `OPEN` may combine lookup and open-description
creation in one round trip. A successful directory open returns a narrowed
`Dir` proxy; a successful regular-file open returns a `File` proxy.

## 4. Identity, cloning, exec, unlink, and revocation

There are three distinct identities:

- **Client handle:** a generation-tagged kernel handle in one domain's 64-entry
  table. Reuse of a slot changes its 47-bit generation; a stale handle is
  `EBADF`.
- **Server node ID:** a mount-local identifier for a directory or file node. It
  is not a global pathname and is valid only in the current epoch.
- **Open-description ID:** a mount-local identifier for a shared node plus one
  offset. A `File` proxy points at this ID.

Cloning a `File` capability or transferring it with `GRANT` creates another
client handle pointing at the same open-description ID, so reads, writes, and
seeks share one cursor, exactly as current `fs::File` does. A fresh `OPEN`
creates a fresh open-description ID and an independent offset. `SYS_EXEC`
keeps the domain's handle table and revocation lineage, so an inherited file
proxy continues to point at the same open description after the image changes.

`UNLINK` removes the name-to-node edge but does not destroy the node while an
open-description ID or server reference remains. A later `OPEN` cannot find
the removed name; an existing `READ` or `WRITE` can continue subject to its
rights. The current kernel tmpfs already keeps the `Arc<Node>` alive for this
case.

A kernel `SYS_REVOKE` or namespace rebind marks the proxy lineage revoked. The
proxy removes or invalidates its server token and rejects queued and new calls
without contacting the server. A server must treat a revoked token as
unauthorized even if a stale request was already in a ring slot. Revocation
therefore cannot be undone by restart or by replaying a client handle.

A restart increments the mount epoch. Server node and open-description IDs are
opaque values that include or are checked against that epoch. An old request,
old token, or old reply returns `-ESTALE` (translated to a proxy-level stale
mount error), never a newly allocated object. A revoked lineage remains
revoked across an epoch change; restart is not a capability regrant.

## 5. Operation payloads and bulk data

For small operations, path bytes and metadata fit directly after the 64-byte
header. The following arguments are normative:

- `LOOKUP`: `client_token` is a directory token; path is relative; reply
  `arg0` is a node token and `arg1` is node kind.
- `OPEN`: directory token and relative path; `flags` bit 0 is read and bit 1 is
  write; reply `arg0` is an open-description token and `arg1` is granted rights.
- `READ`: file token, `arg0` requested byte count, and inline output bounded
  by the slot; reply `arg0` is bytes read.
- `WRITE`: file token and inline input bytes bounded by the slot; reply `arg0`
  is bytes committed. A short write is explicit and never silently retried.
- `SEEK`: `arg0` is a signed offset and `arg1` is whence 0/1/2; reply `arg0` is
  the new offset.
- `CREATE` and `UNLINK`: parent directory token plus one name component;
  `arg1` bit 0 selects a directory (`CREATE` makes an empty directory and
  returns its token in `arg0`; `UNLINK` removes an empty directory). All other
  mode bits are reserved and rejected. A file `CREATE` returns a new
  open-description token.
- `RENAME`: source directory token, destination directory token, and two
  component names in the payload. Both parents must be on the same mount.
- `STAT`: token plus a fixed metadata reply containing kind, size, mode,
  generation, and link/name state. It does not expose host inode numbers.
- `ENUMERATE`: directory token and an opaque cursor in `arg0`; reply payload is
  a bounded sequence of `(name length, name, kind, node generation)` entries and
  `arg0` is the number written. Advance the cursor by that count and stop at
  zero; the server does not return a new cursor.
- `SYNC`: mount token or control token and a requested durability level in
  `arg0`; reply reports the committed sequence.
- `READ_AT`: file token, `arg0` file offset, `arg1` requested byte count; reply
  `arg0` is bytes read and payload carries returned bytes without advancing the
  server descriptor offset.
- `WRITE_AT`: file token, `arg0` file offset, inline data bounded by the slot;
  reply `arg0` is bytes committed. It does not advance the server descriptor
  offset and grows the node like `WRITE`. `SYS_MMAP` `MAP_SHARED` uses it to
  copy a mapping back at `SYS_UNMAP` (ADR-0068).
- `CLOSE`: token in `client_token`; no payload; success releases the server
  reference.

The maximum inline data is 4032 bytes, one 4096-byte slot minus the fixed
64-byte header. The current implementation supports only inline data: a larger
read or write must be split by the caller. Each attachment has eight credits;
there is no unbounded queue. A client must not reuse a slot until the reply
releases that credit, and the server must not retain a slot after replying. A
future shared-memory descriptor may carry larger transfers, but the proxy must
still validate that the described range belongs to the client.

With inline data the kernel proxy copies once in each direction: user buffer to
request slot on write, reply slot to user buffer on read. There is no syscall
bounce buffer, but this is not application-to-server zero copy; the server and
its storage backend may copy further. Metadata and control headers use ordinary
copies. A future file `mmap` would be a separate ABI decision and is not implied
by this protocol.

## 6. Blocking, cancellation, and failure

Every request carries a client-selected absolute deadline in `flags`/the
negotiated control area; the implementation must convert it to the existing
millisecond deadline mechanism. A deadline expiry produces `-ETIMEDOUT` if the
server has not committed the operation. A cancel notification names the
request ID. Cancellation is best-effort until the server's commit point; after
commit it returns the committed result rather than pretending to undo a write.

The implemented server keeps at most eight in-flight requests per attachment,
one per slot; the protocol target of 32 per client and 256 globally is future
work. A client with a full request ring receives `-ENOMEM` rather than joining
an unbounded queue. The server schedules across attachments, not by draining
one attachment's ring forever. A stuck attachment consumes only its own credits
and endpoint waiters.

An application or job death closes its attachment endpoint. When a queued
request still needs the ring mappings, the kernel sends the detach without
revoking them and the server unmaps and closes the ring capabilities itself
after the queue has drained. The proxy marks its requests canceled; the server
drops queued requests for that attachment without executing them and releases
tokens and open descriptions. An operation already at its commit point
may complete internally, but no reply is delivered to the dead attachment. A
server must not retain a ring mapping after endpoint teardown.

Reads, lookup, stat, enumerate, and sync-status queries are retryable when the
same request ID is replayed in the same epoch. `CLOSE` is logically idempotent
inside the server, although a second client syscall still returns `EBADF` from
the kernel handle table. `CREATE`, `UNLINK`, and `RENAME` are not safe to repeat
by path: the request ID plus a bounded completion cache makes a retry of the
same request return the original result without repeating it. A new request ID
may legitimately observe `EEXIST` or `ENOENT`.

For writes, the server defines a commit point. Before it, a timeout or crash
means no bytes are visible. After it, the reply reports the committed byte
count. If a client loses the reply, it retries the same request ID, not a new
write. A volatile tmpfs server cannot promise recovery of committed bytes over
a process crash; after restart the epoch changes and the client receives
`ESTALE`/`EIO` and must reopen or recover from its source. A block-backed server
must commit before acknowledging `SYNC`; the durable server appends the node
records that changed to a log, flushes them, writes and flushes a group header
that names and hashes them, and only then returns the new generation. A fresh
image or a full log check-points by writing the whole snapshot to the slot the
newest one does not occupy, publishing a superblock with the generation and
checksums, and restarting the log. Recovery takes the newest valid superblock
and replays groups whose generation follows and whose records match the header
hash, so a crash leaves the previous generation current, a torn tail group is
dropped whole, and a torn image is rejected rather than replayed.

The supervisor restarts the server with a new epoch and rebinds a fresh mount
capability only after storage recovery. Existing namespace entries are not
silently changed: the supervisor explicitly rebinds them, which revokes old
resolved handles under the current namespace semantics. Clients receive a
lifecycle event and must reopen from a newly granted `Dir` capability.

## 7. Storage and package-store use case

The first backend is an in-memory tmpfs with the current bounds as a starting
policy: 16 children per directory, 16 KiB per file, 128 KiB aggregate data,
512 nodes across the mount, 128 nodes per job, and 4032-byte current kernel
proxy I/O chunks. Those are implementation limits, not wire-format
permissions; a server may negotiate larger ring transfers while
retaining a job budget. The durable backend is implemented by
[ADR-0064](../adr/0064-durable-block-filesystem.md): a ring-3 block driver owns
the device, each durable mount registers a two-page window, and two snapshot
slots plus an append-only delta log provide the commit point and recovery.

The native xero package store is an important mount. An `xpm` bundle is verified
before import; its manifest and content-addressed files are installed as
immutable nodes. Package activation creates a complete versioned directory,
then performs one atomic `RENAME` into the active name. Readers holding old
open descriptions continue to see their old node, while new lookups see the
new version. `ENUMERATE` lists package versions and `STAT` exposes size and
immutability without host paths or host inode numbers.

Garbage collection is server policy, not a client unlink loop. The server marks
nodes reachable from the package-store root, active names, retained rollback
names, and live open descriptions; it can unlink only unmarked immutable names.
A later block-backed implementation may compact unreferenced content-addressed
blobs after `SYNC`. It must not collect a node still held by a client open
-description or a capability lineage.

## 8. Concurrency and ordering

The reference implementation should use one serialized metadata executor per
mount, with bounded worker threads for data I/O. Metadata operations affecting
one directory are ordered by the executor. Requests from one client preserve
request-ID order only where they target the same open description; independent
requests may complete out of order, and the request ID pairs each reply.
`RENAME` takes the mount metadata lock and is atomic with respect to lookup,
open, enumerate, and stat.

A worker pool must use fair round-robin admission across client queues and
charge queued work to the client's job. No request may hold a metadata lock
while waiting for a client endpoint or copying client memory. A deadline or
cancellation releases a queued request; a server crash releases all requests
with the epoch rather than blocking the supervisor.

The server must serialize offset updates for one open-description ID. This
matches the current `File::seek`/`read`/`write` locking requirement and prevents
two cloned handles from duplicating or skipping bytes. Separate descriptions
may read the same node concurrently. Directory enumeration uses a cursor tied
to a directory generation; a mutation invalidates or restarts that cursor
rather than returning a silently inconsistent list.

## 9. ABI gaps and implemented Phase C operations

The current syscall set has `SYS_OPEN` 25, `SYS_READ` 26,
`SYS_FILE_WRITE` 27, `SYS_SEEK` 28, `SYS_CREATE` 29, `SYS_UNLINK` 30, and the
Phase C operations `SYS_RENAME` 31, `SYS_STAT` 32, `SYS_ENUMERATE` 33, and
`SYS_SYNC` 34. The following operations and boundaries remain:

- **`MKDIR`/`RMDIR`:** `SYS_CREATE` 29 with `r10` bit 0 set creates an empty
  directory and returns a `Dir` handle; `SYS_UNLINK` 30 with `r10` bit 0 set
  removes an empty directory. Any other mode bit returns `EINVAL`. Both require
  `CREATE` on the parent. A non-empty directory is refused with `EACCES`
  because a recursive policy does not exist, and a mode-0 unlink of a directory
  is refused the same way. On a server mount `r10` becomes wire `arg1`.
- **`RENAME`:** implemented as `SYS_RENAME` 31. Takes source and destination
  `Dir` handles plus two bounded component names (`rdi`/`rsi`/`rdx`,
  `r10`/`r8`/`r9`). Requires `CREATE` on both; both parents must name the same
  mount and epoch, otherwise the call returns `EXDEV`. Only files move. An
  existing destination file is replaced atomically under both directory locks;
  an existing destination directory is refused with `EACCES`. A server mount
  dispatches `RENAME` with the source directory token, the destination token in
  `arg0`, the source name as the path field, and the destination name in the
  payload after it.
- **`STAT`:** implemented as `SYS_STAT` 32. Takes a `Dir` handle and relative
  path, a `Namespace` handle and an absolute mount path, or a live file/dir
  handle (`rdx` zero), and writes a fixed 32-byte struct
  `{size, is_dir, writable, children}` as four little-endian `u64`s to `r10`;
  `r8` must be at least 32. Requires `LOOKUP` for a path and only liveness for
  the object handle; a namespace handle needs a non-empty path. A server mount
  answers `STAT` from either a directory token or an open-description token.
- **`ENUMERATE`:** implemented as `SYS_ENUMERATE` 33. Takes a `Dir` handle,
  cursor, destination, and byte length (`rdx`/`r10`; the length must be a
  multiple of 48). Writes up to `length / 48` records of
  `{is_dir, name_len, name[32]}`, each little-endian, and returns the number
  written. Advance the cursor by the result and stop at zero. Requires
  `LOOKUP`. The tmpfs has no generation counter, so a concurrent mutation is
  observed by re-reading rather than invalidating a cursor.
- **`SYNC`:** implemented as `SYS_SYNC` 34. Takes a `Dir` or `File` handle and
  a durability level (`0..=2`). A volatile mount returns committed sequence
  `0`. A durable mount appends a delta group for levels 1 and 2, flushes the
  changed records, then its header, and returns the new generation; a fresh
  image or a log with no room check-points a full snapshot instead. Level 0
  returns the current generation without writing. The server also writes a
  dirty tree back in the background after its request loop has been idle for
  100 ms; an explicit sync still forces a commit. See ADR-0064 for the image
  layout, ADR-0070 for the log and replay rules, and ADR-0067 for the writeback
  and restart ordering. Requiring `CONTROL` on a mount handle remains open because that
  handle type does not exist.
- **Server bootstrap/mount:** implemented as `SYS_FS_MOUNT` 35 and
  `SYS_FS_ATTACH` 36 (ADR-0053, ADR-0058). A boot-issued `FsManager` held only
  by `init` gates mount creation; the kernel checks mount epochs, publishes a
  server-backed `Dir` proxy, and hands each attachment its own request/reply
  ring pair. Descendant revocation uses the proxy lineage tree. A restarted
  server is a new epoch, and an old proxy returns `ESTALE`. Delivering reduced
  server-side rights uses a kernel-internal attenuated-transfer helper, so the
  server cannot re-grant a mount. File `mmap` remains separate.
- **File bulk mapping:** `SYS_MMAP` 39 maps a file range as a copy in fresh
  frames (ADR-0062), using `READ_AT` on a proxy file (ADR-0063). Bit 0
  `MMAP_WRITE` makes the copy writable; bit 1 `MMAP_SHARED` (ADR-0068) writes
  the mapped prefix back through `WRITE_AT` at `SYS_UNMAP` and requires `WRITE`
  on the handle; bit 2 `MMAP_EXEC` (ADR-0069) installs the copy without `NX` and
  needs only `READ`. Any other bit, `MMAP_SHARED` without `MMAP_WRITE`, and
  `MMAP_EXEC` with `MMAP_WRITE` return `EINVAL`; a handle without `WRITE`
  returns `EACCES` for a shared request. A shared mapping is writeback, not
  coherent shared pages, and an executable mapping is still a copy rather than
  a spawn. The shared-memory rings described here remain explicit I/O bulk
  transport.
- **Ring ownership for a kernel proxy:** ADR-0053 selects two 9-page one-way
  `MemoryObject`s: a kernel-proxy-produced request ring and a server-produced
  reply ring. Each producer has write access and the consumer has read-only
  access. This replaces the earlier 17-page bidirectional/client-produced
  layout and raises the protocol version to 2. Existing syscall I/O is capped at
  4032 bytes and copies once between the ring slot and the validated user
  buffer; this document does not claim application-to-server zero-copy or file
  `mmap`.
- **Atomic transaction/recovery:** no current syscall exposes a transaction or
  journal. Atomic rename and snapshot recovery are server protocol guarantees
  and need no user-visible transaction syscall. The durable server's `SYNC`
  commit point is described in ADR-0064.

Numbers 31–34 are now implemented for the kernel tmpfs and the server-backed
proxy. ADR-0053 assigns 35–36 for mount/attach, and ADR-0058 implements them.
This document adds no kernel code itself and does not change the rest of the
implemented ABI (0–30, 35–38, and 40–42 outside the filesystem range).

## 10. Worked traces

### Trace A: open, read, close

Assume the application holds a live `Dir` proxy handle for `base`, with
`LOOKUP`, and the mount is epoch 7.

1. `SYS_OPEN` validates the handle and copies `hello`; the kernel proxy reserves
   request slot 3 and writes `OPEN` request ID 41: `epoch=7`,
   `client_token=base-token`, flags `READ`, path `hello`.
2. The kernel proxy publishes slot 3 and sends endpoint notification
   `(request, 3, 41, 7)`.
3. The server consumes the slot, resolves `hello` below `base-token`, creates
   open-description ID `od-900`, and replies in reply slot 2 with status 0,
   `arg0=od-900`, rights `READ|GRANT|CONTROL`.
4. The kernel proxy consumes the reply, installs a generation-tagged `File`
   handle `h=0x...` tied to `od-900` and the original lineage, and returns `h`.
5. `SYS_READ(h, 17)` sends `READ` request ID 42 with `client_token=od-900` and
   `arg0=17`. The request has no path and uses an inline or ring data result.
6. The server reads at offset 0, copies `hello from tmpfs\n` into the reply
   data area, advances the shared description offset to 17, and replies
   `status=0, arg0=17`.
7. The kernel proxy copies the reply bytes into the application's validated
   buffer and returns 17 from the syscall. The application maps neither ring.
8. The application invokes `SYS_CLOSE(h)`. The kernel first invalidates the local
   generation and sends `CLOSE` request ID 43 for `od-900`.
9. The server drops its open-description reference and replies status 0. If an
   unlink had removed the name before step 8, the node is freed only now.
10. A second `SYS_READ(h, ...)` returns `EBADF` in the kernel proxy and sends no
    RPC. A replay of request 42 is answered from the same-epoch completion
    cache, not performed a second time.

### Trace B: rename with a crash between internal steps

Assume source parent `versions`, destination parent `active`, and file `v2`.
The client has `CREATE` on both directory proxies. It sends request ID 88:
`RENAME`, source token, destination token, names `v2` and `current`, epoch 7.

1. The server validates both tokens, same mount and epoch, and locks metadata.
2. It records a rename transaction `(88, source, v2, destination, current)` in
   its in-memory undo record (and in the block-backed journal before mutating
   durable state).
3. It removes the `current` destination name if the documented replacement
   policy allows it, marks the transaction `prepared`, and is about to add the
   source node under `active/current`.
4. The server crashes at this point. No reply is sent.
5. The supervisor restarts the server as epoch 8. For tmpfs, volatile state is
   rebuilt from its configured seed and the transaction is lost; for a
   block-backed backend, journal recovery rolls back or completes the whole
   transaction, never exposes a half-renamed directory, and then acknowledges
   `SYNC` only after recovery.
6. The client's request ID 88 and tokens carry epoch 7, so the restarted server
   returns no result for them. The proxy reports `ESTALE` and does not retry a
   rename under a new request ID.
7. The supervisor explicitly rebinds the mount name to a new epoch-8 `Dir`
   capability. That rebind revokes old namespace-derived capabilities.
8. The application reopens the mount and enumerates `active`. It observes either the
   pre-rename state (rollback) or the complete post-rename state (commit), never
   a state in which `current` is absent because the operation crashed halfway.

This trace deliberately distinguishes atomic namespace mutation from durable
survival: tmpfs can be atomic while the server is alive but cannot preserve
state across a process crash; block backing adds journal recovery.

## 11. Non-goals

This protocol does not add signatures, package signing, compression, network
filesystems, network fetch, Linux `.deb` or `.rpm` translation, distro
rootfs/jails, install hooks, or scripts. It does not execute package contents.
It does not create a global root, grant ambient authority, implement `fork`,
implement file `mmap`, or pretend that the current kernel ABI already has
rename, stat, enumerate, sync, mount, epoch, or server restart support.
