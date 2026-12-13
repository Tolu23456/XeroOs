# ADR-0058: Server-backed filesystem implementation

- **Status:** accepted and implemented for T6 phases A and B
  (2026-12-12)
- **Context:** M9 filesystem, ADR-0050, ADR-0053, version 2 of
  [`../rpc/fs.md`](../rpc/fs.md)
- **Leaves open:** metadata calls `RENAME`/`STAT`/`ENUMERATE`/`SYNC`
  (proposed 31–34), file `mmap`, and block-backed storage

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

### Rings, credits, and serialization

Each attachment has two 9-page `MemoryObject`s: one control page and eight
4096-byte slots. The request object is mapped read-only by the server; the
reply object is mapped read-only by the kernel. The slot index travels in the
header `flags` field, so a notification names only the attachment and request
ID and the slot index is authoritative in the slot itself.

Every request takes one of eight credits before it writes a slot. Credits are
non-blocking: when all eight are held the caller receives `ENOMEM`; there is no
unbounded queue. The current attachment policy also serializes one request in
flight, so credits are a bound and a testable invariant rather than the main
concurrency mechanism. `fsproxy::self_test` takes all eight, observes the
refusal, releases one, and observes it return.

A reply for a request ID other than the caller's is drained and ignored. That
covers a late reply to a killed client and a canceled request without letting
one request consume another's result.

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
`ATTACH_READY` on `control_out`.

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

## Verification

`make test` and `make test ACCEL=tcg` require:

```text
fs-mount: refusals ok
fs-mount: created mount=A epoch=1
fs-mount: attached client=A
fs-mount: read-write ok
fs-rpc: ok (protocol v2, rings, credit)
fs-mount: restart epoch=2
fs-mount: stale=ESTALE
fs-mount: revoke=EACCES
fs-mount: mount-b-isolated
fs-mount: forged-widened=EACCES
fs-mount: in-flight-killed
fsproxy: stale reply drained
```

The supervisor asserts the killed client's status is the kernel's
`KILLED_STATUS`, so a client that finished its read before the kill fails the
test instead of printing a false marker.

## Limits

- One attachment per mount in this slice. The server keeps one attachment ID
  and one ring pair, so two simultaneous attachments to one mount are not
  supported. A later change can key tokens by attachment.
- One request in flight per attachment. The eight credits bound publishing but
  do not yet allow the documented 32 in-flight requests per client.
- No `CLOSE` request on file drop. A dropped `File` proxy leaves its server
  descriptor until the attachment ends; there are 16 descriptors per server.
- File I/O uses a kernel stack buffer between the ring and the user buffer
  (`MAX_IO` 1024 bytes). This is bounded and validated but is not the
  zero-copy path the protocol describes for large transfers.
- The supervisor's in-flight probe uses a bounded server stall. It is sized to
  exceed the supervisor's kill delay on both KVM and TCG, and the killed-status
  and stale-reply checks make a mistimed run fail rather than pass silently.
- Metadata syscalls 31–34 are not assigned or implemented. They remain a
  separate owner approval, as ADR-0053 states.
