# ADR-0067: Background writeback for the durable filesystem

- **Status:** implemented (M9 durability follow-up)
- **Date:** 2026-12-15
- **Builds on:** ADR-0059, ADR-0064, ADR-0066
- **Extends:** the `SYS_SYNC` contract ADR-0064 left write-only-on-request

## Context

ADR-0064 made a durable mount commit a full snapshot when a client called
`SYS_SYNC` with level 1 or 2. Everything else stayed in the server's static
tree, so a client that wrote and closed a file without syncing lost it on a
crash. That is honest but weak: the server process was idle most of the time,
and the safety of the snapshot layout already depended on a commit being atomic,
not on *who* asked for it.

Two properties had to hold before the server could write without a request:

- the write must not race the client's own `SYS_SYNC`; and
- a server being replaced by a restart must not commit into the same image slot
  as its replacement.

The second is the subtle one. The restart handshake used to start the
replacement while the old server was still alive, and only revoked the old
control endpoints after the replacement published `MOUNT_READY`. An explicit
`SYS_SYNC` in flight at that moment could already overlap the replacement; an
idle server that commits on its own would make that overlap ordinary instead of
rare.

## Decision

### 1. The server tracks a dirty tree

`OP_WRITE`, `OP_CREATE`, `OP_UNLINK`, `OP_CLOSE`, and `OP_RENAME` mark the live
tree dirty before they run. A request that fails early can leave a spurious
mark; the only cost is one extra commit, never a stale snapshot. `OP_OPEN` and
`OP_SEEK` are not tracked: recovery resets open descriptions and offsets, so
neither changes what a record can restore. A volatile mount never marks itself
dirty.

### 2. The request loop commits when it goes idle

`serve` waits `IDLE_MS` (100 ms) for control traffic instead of 60 s. On
`ETIMEDOUT` it commits a dirty tree and loops. The previous reply has already
been delivered, so the writeback overlaps the client instead of delaying it, and
a burst of mutations coalesces into one snapshot at the first quiet gap. The
timeout is also what bounds a retired server's exit: revocation makes its next
receive fail, but a server already blocked in `recv` only notices when its
deadline expires.

An explicit `SYS_SYNC` with level 1 or 2 still forces a commit even when the
tree is clean, and returns the generation it published. Level 0 still never
writes. A successful commit clears the dirty mark; a failed one keeps it, so the
next idle pass retries and the next explicit sync reports `EIO` if the device is
still failing.

### 3. Retire the old server before the replacement recovers

`SYS_FS_MOUNT RESTART` now revokes the old server's control endpoints *before*
the replacement handshake and waits for the old process to exit. The replacement
therefore recovers the old server's final generation. Without this ordering, the
old server could publish generation `G+1` after the replacement recovered `G`;
the replacement's first commit would compute `G+1` too, and the two writers
would share one image slot. The block driver serializes requests, but not whole
commits, so that would be a real torn-snapshot window.

The trade-off is explicit: a restart whose replacement handshake fails leaves
the mount without a live server instead of preserving the old one. The mount can
be restarted again with a fresh process; the alternative is losing or fracturing
the old server's last acknowledged commit.

### 4. Raise the image byte cap to 96 KiB

The durable server image crossed the 64 KiB `MAX_IMAGE_BYTES` limit at 66 KiB
after the writeback code was added, and the ELF loader rejected the boot service.
Raise the byte cap to 96 KiB. The loader's real bound on mapped address space is
unchanged at 64 pages (256 KiB); the byte cap only bounds the one kernel-heap
copy of a user-supplied image, so the extra 32 KiB is bounded and leaves the
service image headroom.

## Verification

The T6 first boot writes `tmp/lazy` and deliberately never syncs it, then prints
`fs-durable: lazy writeback (no sync)`. The host greps the raw disk image for
the payload after the first boot. The second boot, which only starts after the
host killed the first VM, reads `tmp/lazy` back and prints
`fs-reboot: unsynced write survived`, so the bytes can only have reached the
disk through the server's idle writeback.

The reboot boot then recommits and the host corrupts that newest generation's
spare record before a third boot. The third boot must report the previous
generation, proving the checksum still chooses the fallback; it reads the lazy
file and the durable file back and prints `fs-reboot: ok` again. `make test`
passes under both KVM and TCG.

## Limits

- A commit is still a full snapshot, not a log, and costs O(tree size). The
  writeback shortens the window in which a write is unsynced; it does not make
  it zero. A crash between the reply and the next idle commit loses the write.
  ADR-0070 makes the normal commit a delta group, so the background path costs
  only the changed records; the checkpoint path still costs O(tree size).
- An idle commit runs on the request thread, so a commit in progress delays the
  next request until it finishes. There is no separate commit thread.
- A server that cannot exit within the restart deadline is replaced anyway; the
  kernel reports `fsproxy: restart retired a slow server`. The driver still
  serializes the two, and the replacement rewrites the whole slot, but the
  strongest ordering guarantee is lost in that pathological case.
