# ADR-0058: Server-backed filesystem implementation

- **Status:** accepted and implemented for T6 phases A and B (2026-12-12),
  with the follow-up slice for multiple attachments, concurrent in-flight
  requests, best-effort close on drop, and single-copy proxy I/O (2026-12-13);
  the metadata calls landed as Phase C in
  [ADR-0061](0061-phase-c-filesystem-syscalls.md)
- **Context:** M9 filesystem, ADR-0050, ADR-0053, version 2 of
  [`../rpc/fs.md`](../rpc/fs.md)
- **Leaves open here:** file `mmap` (added by ADR-0062/ADR-0063) and
  block-backed storage (added by
  [ADR-0064](0064-durable-block-filesystem.md))

## Problem

ADR-0053 fixed the `SYS_FS_MOUNT` (35) and `SYS_FS_ATTACH` (36) control
boundary, the per-mount epoch, and the trusted `ServerProxy` backend tag. The F1
slice validated those calls and then returned `EIO`. The kernel tmpfs was still
the only storage that answered `SYS_OPEN` through `SYS_UNLINK`. T6 has to show
that the existing file syscalls can be served by a ring-3 process without
giving either side ambient authority, and that mount restart, revocation, and
client death are enforced by the kernel.

## Decision

### Boot and authority layout

After the `init` image exits, a kernel thread in the `init` domain waits for
`init_done`, finds the one boot `FsManager` capability by its object type, and
spawns one ring-3 filesystem server per mount with a private bootstrap endpoint.
It then `SYS_EXEC`s a ring-3 supervisor with this handle order:

```text
manager,
(bootstrap, process) x 3 mounts,
client endpoint, client process, client job
```

The supervisor, not the kernel, performs the mount and attach handshakes and
every positive-path test. The kernel creates no proxy root before the
supervisor asks; all positives are therefore provable from ring 3 through the
fixed syscall ABI. The boot manager handle is installed first in the `init`
domain, so the manager is handle `0x10001` unless an earlier capability
occupies slot 0.

### Two one-way control endpoints

The protocol document describes one control endpoint per attachment. A single
endpoint has one queue and therefore one consumer; both the kernel proxy and
the server receive on it, so one side's receive consumes the other side's
outbound records. Testing confirmed that this livelocks an attach handshake.

The implementation gives each mount two endpoint objects:

- `control_in` carries kernel-produced records (mount init, ring capabilities,
  attach records, requests, detach). The server owns the receive side; the
  kernel keeps only the send side.
- `control_out` carries server-produced records (mount ready, attach ready,
  reply notifications). The kernel owns the receive side; the server keeps only
  the send side.

This is the same "one producer, one consumer" rule the rings already use. It
adds no wire fields: each record is the existing four-word endpoint message.

### Attachments, rings, credits, and completion

Each attachment has two 9-page `MemoryObject`s: one control page and eight
4096-byte slots. The request object is mapped read-only by the server; the
reply object is mapped read-only by the kernel. One mount accepts up to eight
live attachments, each with its own ring pair, and one server process serves
all of them.

Every request takes one of the attachment's eight credits before it writes a
slot. Credits are non-blocking: when all eight are held the caller receives
`ENOMEM`; there is no unbounded queue. Up to eight requests may therefore be in
flight per attachment, one per slot, and the server processes them in queue
order. `fsproxy::self_test` takes all eight, observes the refusal, releases
one, and observes it return.

The slot index travels in the header `flags` field. The endpoint notification
carries only the tag, attachment ID, request ID, and epoch. The server locates
the slot by scanning the attachment's eight headers for a matching request ID
and epoch instead of trusting a notification slot number or the control page;
that also makes a request whose slot was reused after a timeout impossible to
mis-serve. A notification whose request ID no longer appears in any slot is
dropped without a reply.

Completion is per slot, not per attachment. Each slot records its pending
request ID, the request ID the drainer has already marked done, and an
`untracked` bit for a fire-and-forget close. One mount-wide `draining` flag
elects exactly one drainer; that thread receives the next reply notification
and routes it to the owning attachment and slot by ID. Other waiters spin only
on their own slot. There is no attachment-wide serialization.

A reply for a request ID other than the caller's is drained and ignored. That
covers a late reply to a killed client and a canceled request without letting
one request consume another's result. On timeout or client death the slot is
cleared and its credit released; the eventual reply matches no pending slot and
prints `fsproxy: stale reply drained`.

### Handshakes

Mount creation sends `MOUNT_INIT` and `MOUNT_REPLY_CAP` over the bootstrap
endpoint, each with the attenuated control capability. The server answers
`MOUNT_READY` on `control_out` after it has the capabilities, so the epoch is
published only after the server can serve it. Restart repeats the handshake with
the next epoch; the old control lineages are revoked after the new state is
installed, and old handles resolve to `ESTALE` rather than the replacement
server.

Attach sends `CAP_REQUEST`, `CAP_REPLY`, and `CAP_LIFETIME` records carrying the
two ring capabilities and one lifetime capability. The request ring is sent with
`MAP|READ`, the reply ring with `MAP|READ|WRITE`. `send_cap_attenuated` strips
`GRANT`, so the server never receives `GRANT`, `MOUNT`, or `CONTROL` through
this path. `ATTACH_INIT` and `ATTACH_PARENT` follow; the server answers
`ATTACH_READY` on `control_out`. `ATTACH_DETACH` frees only that attachment's
slot; the mount and its other attachments keep serving. When an outstanding
request still needs the mapping, the kernel sends the detach without revoking
the ring lineages, and the server unmaps and closes those capabilities itself
after the queued work has drained.

### Proxy operations

The kernel keeps every authority check:

- `SYS_OPEN` requires `LOOKUP` on the directory and sends the read/write flags.
  A directory reply installs `Rights::DIR & parent_rights`; a file reply installs
  `READ` and/or `WRITE` exactly as requested, plus `GRANT|CONTROL`. A read-only
  open therefore cannot be widened by writing a forged handle.
- `SYS_READ` and `SYS_FILE_WRITE` require `READ` and `WRITE` before dispatch.
- `SYS_SEEK` requires only a live file proxy at the moment, matching the
  existing tmpfs syscall.
- `SYS_CREATE` and `SYS_UNLINK` require `CREATE` on the parent and validate the
  component before the request.

Every request checks the proxy authority chain (including `ProxyNode`
revocation), the mount epoch, the server process status, the path bounds, and
the attachment. Wire statuses are translated back to the existing sentinel
`u64` errors. A malformed, stale, or short reply is `EIO`; no reply can install
a wider object.

### Failure and death

Service startup is admitted from the kernel's reserved thread band and every
spawn is fallible: a refusal prints a marker and parks the supervisor instead of
panicking the boot CPU. [`0059-reserved-thread-capacity.md`](0059-reserved-thread-capacity.md)
records why the band exists and how a ring-3 thread bomb is tested.

A revoked attachment returns `EACCES` before any request is published. A
restart makes the previous epoch stale. An in-flight test kills a client job
while its read is outstanding: the kernel request is already published, so the
server still completes it, and the next request on that attachment drains the
stale reply. The kernel prints `fsproxy: stale reply drained` only when that
happens, which makes the in-flight claim observable in `serial.log`.

The last reference to a server-backed `File` publishes `OP_CLOSE` on a best-
effort basis. It takes a credit without blocking and uses `try_send`, so a drop
never waits or faults. If no credit is free, the attachment is already closed,
the epoch is stale, or the authority is revoked, the close is skipped and the
descriptor lives until attachment teardown, exactly as before. The reply to a
dropped-close request has no waiter; the drainer matches the `untracked` slot
and reclaims its credit.

### Proxy I/O copies

`SYS_READ` and `SYS_FILE_WRITE` validate the user range and the bound first.
The proxy then copies at most 4032 bytes (one 4096-byte slot minus the fixed
64-byte header) directly between the ring slot and the validated user buffer.
There is no kernel bounce buffer on the proxy path; the tmpfs path keeps its
bounded kernel buffer. A read still uses the reply payload, and a write still uses the
request payload, so the copy count is one per direction plus the server's own
backend copy.

## Verification

`make test` and `make test ACCEL=tcg` require:

```text
fs-mount: refusals ok
fs-mount: created mount=A epoch=1
fs-mount: attached client=A
fs-mount: multi-attach ok
fs-mount: read-write ok
fs-rpc: ok (protocol v2, rings, credit)
fs-mount: close-reclaimed
fs-rpc: big-io ok
fs-mount: restart epoch=2
fs-mount: stale=ESTALE
fs-mount: revoke=EACCES
fs-mount: mount-b-isolated
fs-mount: concurrent-attach ok
fs-mount: forged-widened=EACCES
fs-mount: in-flight-killed
fsproxy: stale reply drained
```

The multi-attach test reads through two attachments on one mount, revokes one,
and proves the survivor still works. The close test runs a 20-iteration
open/close loop against a 16-descriptor server, so a close that never reaches
the server exhausts the table and fails the loop. The big-I/O test writes and
reads 2000 bytes, above the old 1024-byte bounce-buffer bound. The concurrent
test starts two processes that inherit clones of one attached directory
capability and read through the same ring pair; both must complete. The
supervisor asserts the killed client's status is the kernel's `KILLED_STATUS`,
so a client that finished its read before the kill fails the test instead of
printing a false marker.

## Limits

- Up to eight simultaneous attachments per mount. Each attachment has its own
  ring pair and its own eight-credit request bound; the protocol's larger
  32-per-client and 256-global bounds are not implemented. The kernel refuses a
  ninth attach with `ENOMEM` before it allocates a ring pair, so the shared
  server's fixed attachment table cannot overflow.
- Up to eight requests in flight per attachment, one per 4 KiB slot. A ninth
  concurrent request is refused with `ENOMEM` rather than queued.
- Close on the last `File` reference is best effort. It needs a free credit and
  a live attachment; otherwise the server descriptor stays until attachment
  teardown. The close reply is reclaimed asynchronously, so a burst of drops can
  temporarily hold slots.
- File I/O moves at most 4032 bytes per syscall and copies once between the ring
  slot and the validated user buffer. This removes the kernel bounce buffer but
  is still not application-to-server zero copy and not file `mmap`.
- The server scans at most eight slot headers per request to find the request
  ID. That is constant work for this bound; a larger ring would need a slot
  number in the notification or an indexed table.
- The supervisor's in-flight probe uses a bounded server stall. It is sized to
  exceed the supervisor's kill delay on both KVM and TCG, and the killed-status
  and stale-reply checks make a mistimed run fail rather than pass silently.
  The probe client's handoff wait is 60 s so a slow TCG boot cannot make it exit
  before the supervisor reaches the test.
- Metadata syscalls 31–34 are not assigned or implemented. They remain a
  separate owner approval, as ADR-0053 states.
