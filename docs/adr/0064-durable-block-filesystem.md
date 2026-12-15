# ADR-0064: Durable block-backed filesystem

- **Status:** implemented (M9 follow-up)
- **Date:** 2026-12-15
- **Builds on:** ADR-0036, ADR-0053, ADR-0058, ADR-0061
- **Resolves:** the block-backed storage item ADR-0058 left open
- **Amended by:** ADR-0070 (a commit appends a delta group; this snapshot
  sequence becomes the checkpoint path)

## Context

ADR-0058 and [`../rpc/fs.md`](../rpc/fs.md) defined the server-backed mount,
the per-mount epoch, and `SYS_SYNC` 34, but every backend was volatile: the
in-memory server returned commit sequence `0`, and a restart always rebuilt the
seed tree. `SYS_MMAP` 39 and the M10 POSIX layer then made the same proxy the
normal file path, so a durable commit and a restart-recovery path were the
remaining M9 storage work.

The kernel already owned a validated modern virtio-pci layout and a five-page
virtqueue object, and `user/virtio_block.S` proved both DMA directions. What was
missing was a place for the device to live after the proof, and a way to give
storage authority to a filesystem server without giving it the device.

## Decision

### 1. One ring-3 device owner, entered through the ELF loader

`user/blkdriver` replaces the flat proof image as the block function's driver.
The kernel allocates the endpoints first, then `elf::exec`s the driver in the
same domain with bootstrap handles:

```text
0  device grant (MMIO + IRQ + DMA)
1  five-page virtqueue memory object
2  mount A request endpoint      3  mount A reply endpoint
4  restart-slot request endpoint 5  restart-slot reply endpoint
```

The driver keeps the existing boot proof: it negotiates `VIRTIO_F_VERSION_1`
and `VIRTIO_BLK_F_FLUSH`, enables the queue in the device's VT-d domain, reads
sector 0 (`XERO-BLK-SECTOR0`), writes and flushes `XERO-BLK-WRITE1` to sector 1,
and reads it back. The monitor still checks the same layout words and the host
still greps sector 1. After the proof the process does not exit; it publishes
stage word 1 and serves requests forever. The kernel's block probe therefore
waits for that word instead of a process exit.

This keeps the only device capability in one process. A filesystem server has
no BAR, IRQ, or DMA handle and cannot name the device.

### 2. Per-mount request and reply endpoints

Each durable-capable server slot receives two endpoints, not one. An endpoint
is a single message queue, so a shared bidirectional channel would let a client
`recv` dequeue the request it had just sent while the driver was polling the
other slot. The kernel creates four endpoint objects for two slots, installs
`SEND|RECV|GRANT` handles in the driver domain, and gives each server the
request and reply handles as bootstrap handles 1 and 2.

Mount A uses slot 0. The spare server process reserved for mount A's restart
uses slot 1. The third isolation mount has no channel and stays volatile.

### 3. Zero-copy sector service

At startup a durable server creates a two-page memory object and maps it
writable. It attenuates a capability to `MAP|READ|WRITE|GRANT`, transfers it to
the driver with `SYS_SEND_CAP`, and waits for the registration reply. The driver
maps the same object at a per-slot address and installs pages `0..2` in the
device's IOMMU domain with `SYS_DMA_MAP`. Requests carry only an operation,
sector, and count; the window is the data buffer, so sector bytes never cross
the driver.

Protocol, four words each:

| Word | Request | Reply |
|---|---|---|
| 0 | `1` read, `2` write, `3` register, `4` flush | status: `0` ok, `1` invalid, `2` I/O error |
| 1 | sector (register: page count) | echoed request sector |
| 2 | sector count | 0 |
| 3 | 0 | 0 |

The driver serializes requests, uses one header/data/status descriptor chain,
waits on the grant's interrupt line with a bounded `SYS_IRQ_WAIT`, and drains
its ISR. A request count is bounded by both the 16-sector window and the page
count the client actually registered, so the device cannot be pointed at an
unmapped IOVA. The echoed sector lets a client reject a late reply to a
timed-out request.

### 4. Double-buffered snapshot layout

The disk image is 1 MiB (2048 sectors). The first two sectors keep the host and
driver proofs.

```text
sector 8           superblock for image slot 0
sector 9           superblock for image slot 1
sectors 16..304    image slot 0  (32 records x 9 sectors)
sectors 304..592   image slot 1  (32 records x 9 sectors)
```

A record is one fixed 4608-byte node: kind, flags, child count, node
generation, length, 16 entries of `{node, name_len, name[32]}`, then up to 4032
data bytes. Nine sectors per record means one record is one service request.

A superblock contains magic `XEROSB01`, version 1, the image sector count, the
committed generation, a data checksum, the slot index, and a header checksum
over those fields. The data checksum is FNV-1a over all 32 records in the slot.

`SYS_SYNC` with level 0 does not write. Levels 1 and 2 commit:

1. encode the live tree into the inactive slot, one record per request;
2. flush the device;
3. write one superblock with generation+1, its slot, and both checksums;
4. flush again;
5. return the new generation as the commit sequence.

ADR-0070 replaced steps 1-5 as the normal commit: a commit appends a delta
group to the log that follows the two snapshot slots, and only check-points
with this whole-slot sequence when the log would not fit or no snapshot exists.
The steps above therefore describe the checkpoint, and the slot-parity rule
that recovery used to apply to the superblock's generation was removed with the
amendment. The device owner, the registered window, the record encoding, both
checksums, and the idle writeback below still hold.

A crash before step 3 leaves the previous superblock and its slot intact. A
torn data write fails the data checksum, and a torn superblock fails the header
checksum. Recovery reads both superblocks, drops invalid ones, and takes the
highest generation whose slot still checks out. If neither is valid the server
seeds the static tree at sequence 0. Open descriptions are not replayed;
`refs` is reset, so a file that was unlinked but still open before a crash is
not resurrected.

The server also commits a dirty tree on its own when its request loop has been
idle for 100 ms, after the client's reply has been sent. That background
writeback is ADR-0067; it uses the same double-buffered commit and does not
change the explicit `SYS_SYNC` levels. A restart retires the old server before
starting the replacement so two servers never publish the same generation.

A volatile mount keeps its historical sequence `0`; the supervisor now asserts
that mount A's sync returns a nonzero generation, writes `tmp/durable`, syncs,
restarts mount A, reattaches, reads the file back, syncs again, and observes a
higher generation. The markers are `fs-durable: ok (snapshot, restart)` and the
emitted per-step lines.

The boot test then runs QEMU a second time against the same disk image. The
second boot takes the recovery path: it reports `fs-durable: recovered seq=...`,
reads `tmp/durable`, `hello`, and `docs/readme` back from the snapshot, checks
that an unlinked name is not resurrected, recommits with a higher generation,
and prints `fs-reboot: ok (durable tree survived a reboot)`. A first boot on a
fresh disk cannot produce the recovery marker, and the second boot cannot reach
the supervisor without a valid snapshot, so the pair proves both directions.

Finally the host corrupts a byte in the newest generation's spare record and
boots a third time. The data checksum rejects that image, recovery falls back to
the previous generation, and the server reports the older sequence; the
supervisor re-reads the file, recommits into the now-stale slot, and prints
`fs-reboot: ok` again. The corrupted record is empty in a valid image, so a
recovery that ignored the checksum would accept the newer generation: the test
fails on the sequence, not on a decode error.

## Limits

- Two durable-capable slots, one outstanding request per slot, 16 sectors per
  request. A 32-node snapshot is 288 sectors plus a superblock per commit.
- Commit is a full snapshot, not a log. It is O(tree size). A dirty tree is
  written back when the server has been idle for 100 ms (ADR-0067), so
  durability is no longer tied to an explicit `SYS_SYNC`, but a crash between a
  reply and the next idle commit still loses the unsynced write. ADR-0070
  amends the first half: a commit appends only the changed records, and this
  whole-slot path remains as the checkpoint when the log is full.
- The block driver polls its two request endpoints with short deadlines and
  runs one request at a time. A hung device is reported as `EIO` to the caller;
  there is no reset-and-retry recovery yet.
- The driver keeps a registered window until the slot is registered again. A
  server that exits without re-registering leaves the mapping in place; the
  kernel still holds the memory object, so the frames are not freed, but the
  authority is not proactively revoked.
- Recovery does not replay a partially applied namespace operation. The
  snapshot is the commit point, so a mutation is either wholly in the last
  committed generation or absent.
