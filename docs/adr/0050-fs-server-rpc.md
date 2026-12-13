# ADR-0050: Restartable ring-3 filesystem server RPC

- **Status:** proposed design for M9; implemented by ADR-0058 (server, rings,
  epochs) and ADR-0061 (syscalls 31–34)
- **Date:** 2026-12-11

## Context

M9 currently implements a bounded tmpfs in `kernel/src/fs.rs`. `Dir` handles
name subtrees, `File` handles are open descriptions with shared nodes and
private offsets, and `SYS_OPEN` through `SYS_UNLINK` resolve those objects in
the kernel. This proves containment and rights, but it leaves storage in the
kernel and provides no restart boundary, rename, stat, enumeration, or sync.

The next implementation needs to preserve the capability model while moving
storage into a supervised ring-3 server. The server must not receive an ambient
root, widen a client's authority, or turn a crashed service into a kernel hang.

## Decision

Use **one server per mount**. A mount is a server-owned root plus an epoch. A
namespace binds mount or subtree capabilities to names; it does not become a
global filesystem namespace. Rebinding a name uses the existing namespace
lineage revocation behavior, so old resolved handles stop working. Restarting
one mount invalidates only that mount's handles.

Keep `Dir` and `File` as kernel capability proxies. The proxy validates the
client handle generation, capability rights, mount, epoch, path bounds, and
revocation lineage before dispatch. The server validates its own opaque node or
open-description token, performs path policy and storage operations, and can
never mint a stronger kernel capability. Existing `GRANT` remains a capability
transfer right, not a filesystem right.

Each client receives a bounded endpoint for wakeups and lifecycle events plus a
shared `MemoryObject` containing request and reply rings. The endpoint remains
the control plane because the current IPC queue is bounded to eight four-word
messages. Shared memory is the data plane because M6 already proves a shared
ring with a small endpoint notification. Slots use a fixed 64-byte little-endian
header, 4 KiB maximum slot size, eight request slots, eight reply slots, and
64 KiB of slot space plus a 4 KiB control page; the initial object is 68 KiB.
The protocol has no pointers, timestamps, or host paths.

The header carries magic/version, kind, operation, flags, status, epoch,
request ID, opaque token, two arguments, payload length, and path length.
Paths are length-prefixed raw bytes with the current `PATH_MAX`/`NAME_MAX`
bounds; empty components and `.` are skipped for lookup, while `..` is always
refused. Replies use stable signed wire errors and the proxy translates them to
the current kernel's sentinel `u64` errors.

The operation set is `LOOKUP`, `OPEN`, `READ`, `WRITE`, `SEEK`, `CREATE`,
`UNLINK`, `RENAME`, `STAT`, `ENUMERATE`, `SYNC`, and `CLOSE`. `LOOKUP`/`OPEN`
use `LOOKUP`, data uses `READ`/`WRITE`, mutation uses `CREATE`, and `SYNC`
uses `CONTROL`. `RENAME` requires `CREATE` on both parent directories. The
proxy and server both enforce the relevant authority; the server does not
replace kernel checks. `RENAME`, `STAT`, `ENUMERATE`, `SYNC`, mount attachment,
and file bulk mapping are explicitly ABI gaps, not existing syscalls.

Client handle identity is separate from mount-local node and open-description
IDs. Cloned or transferred `File` handles share one open-description token and
therefore one offset; a fresh open gets an independent offset. `SYS_EXEC`
keeps the handle table and lineage. Unlink removes a name but keeps an open
node alive. Revocation prevents new and queued calls, and restart increments
the epoch; old tokens return `ESTALE` rather than resolving to new objects.

Deadlines and cancellation are bounded. A server has per-client and global
in-flight limits, fair admission, and no lock held while waiting for a client.
Reads and metadata queries are retryable by request ID. Create, unlink, rename,
and write use a commit point and same-epoch completion cache; a retry with a new
ID is not assumed safe. A dead client loses its endpoint and ring mapping; the
server drains its queued requests without executing them and releases its
references. A volatile tmpfs server cannot preserve committed bytes over a
crash; a block-backed server must journal rename/write commits and recover an
all-before-or-all-after state before exposing the new epoch.

The first backend remains in-memory tmpfs. The native xero package store uses
verified immutable files, versioned directories, atomic rename for activation,
enumeration, and reachability-based garbage collection that respects open
references. A later block-backed backend adds durability and journal recovery.

## Consequences

The kernel keeps the security boundary, handle generations, lineage revocation,
and job accounting. The ring-3 server owns names, nodes, offsets, storage
policy, and restart recovery. Small reads and control operations can remain
inline; larger transfers use a granted shared-memory data range. This is
zero-copy only from client to server: the kernel avoids a file-data bounce copy,
but a storage backend may still copy to a device or cache.

A serialized metadata executor with bounded data workers provides atomic rename,
per-open-description offset ordering, and fair multi-client scheduling. The
server has a clear restart epoch but needs a future supervisor/mount ABI to
create proxies and distribute per-client rings. Syscall numbers 31–34 were
reserved by this design for rename, stat, enumerate, and sync and are now
implemented by ADR-0061; this ADR does not itself change the fixed syscall ABI.

## Open implementation questions

- The supervisor-facing mount/attach ABI and the exact creation of a proxy
  `Dir` object are not present in the current kernel and must be designed with
  the owner; they are not hidden in `SYS_OPEN`.
- The durable journal format and `SYNC` durability levels are backend-specific.
  The RPC commit-point rule is fixed, but block layout is not.
- A future file-backed `mmap` must define page-fault and revocation behavior
  separately; shared I/O rings do not imply mapped files.

## Non-goals

No signatures, package installation hooks, Linux package formats, network
filesystem, distro rootfs or jail, script execution, global root, ambient
authority, or implementation of the proposed new syscalls is included.
