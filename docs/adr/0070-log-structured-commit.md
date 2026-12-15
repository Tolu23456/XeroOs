# ADR-0070: log-structured commit for the durable filesystem

- **Status:** implemented (M9 follow-up)
- **Date:** 2026-12-15
- **Builds on:** ADR-0064, ADR-0067
- **Replaces:** ADR-0064's rule that every commit rewrites a whole snapshot

## Context

ADR-0064 committed by writing all 32 node records into the inactive slot:
roughly 144 KiB of device traffic for a sync that changed one file. The image
is a fixed 1 MiB and only 576 sectors of it were used by the two snapshot
slots, so the remaining M9 storage item was a log: a commit should cost the
bytes it changed, and a torn tail should be dropped as a unit instead of
falling back a whole snapshot.

The record encoding, slot checksum, superblock format, durability levels, and
the writeback ordering from ADR-0067 already worked. This ADR changes only how
a commit reaches the device and how recovery follows it. `SYS_SYNC`'s
arguments and every wire operation stay the same.

## Decision

### 1. Two snapshot slots, then an append-only log

Sectors of the 1 MiB image:

```text
sector 8         superblock A
sector 9         superblock B
sectors 16..304  image slot 0 (32 records x 9 sectors)
sectors 304..592 image slot 1
sectors 592..2048 append-only delta log (group headers and records)
```

The snapshot layout is ADR-0064's, unchanged, including its header checksum.
One rule from ADR-0064 is gone: a superblock was required to name a slot equal
to `generation & 1`, which was only true while every commit rewrote both slots
in turn. A checkpoint can now land on any even or odd generation, so recovery
picks the newest valid generation and the parity check was deleted.

### 2. A commit appends changed records, then their header

The server keeps a hash of every node's last committed encoding. A commit
encodes all 32 nodes — bounded CPU over a 144 KiB image, cheaper than the
device traffic it avoids — and writes only the records whose encoding changed,
in node-index order, then one 512-byte group header:

| Field | Bytes |
|---|---|
| magic `XEROLOG1` | 8 |
| version | 4 |
| record count | 2 |
| generation | 8 |
| hash of the record bytes | 8 |
| node bitmap | 4 |
| next group sector | 8 |
| hash of the fields above | 8 |

Records are written first and flushed; the header is written last and flushed.
A crash between the two leaves an unreachable group at the append point, which
the next commit overwrites, because `log_pos` only advances after both flushes
succeed. Deriving the changed set from the encoding, rather than marking nodes
dirty at each mutation site, means a missed mark cannot silently lose a change.

### 3. Recovery replays whole groups in generation order

Recovery loads the newest superblock whose slot checksum still matches, then
walks groups from sector 592. A group is applied only when its header
validates, its generation is exactly the previous one plus one, and the hash of
its records equals the header's value. Every record in the group is hashed
before any record is decoded, so a torn record cannot leave half a commit in
the tree. The first group that fails any of those checks ends replay, and that
sector becomes the next append point: a torn tail is dropped as a unit, a stale
era left behind by a checkpoint is ignored because its generations are older
than the snapshot's, and a retry overwrites the failed group. After replay the
committed-hash table is rebuilt from the recovered tree, so the first new
commit compares against what is on the device instead of rewriting everything.

### 4. A commit with nothing changed is an empty group

The generation chain advances by exactly one per commit, so a sync whose
encoding did not change writes a header with `count = 0` and `bitmap = 0` and
still advances the sequence. Skipping the write instead would make the next
group's generation skip a number and break replay. In practice an empty group
is rare: opening a file bumps its node generation, which is part of the
encoding.

### 5. A fresh image or a full log check-points

When a group would not fit before the end of the image, or when no snapshot
exists yet, the commit writes a full snapshot into the slot the newest one does
not occupy (slot 0 on a fresh image), flushes, publishes the superblock,
flushes, and resets the append point to sector 592. Later groups overwrite the
old log from the start; the stale headers there carry older generations, so
replay stops before them without any explicit erase.

### 6. Durability levels are unchanged

Level 0 returns the current generation without writing. Levels 1 and 2 append a
group, and level 2 also reports whether the commit was a log group or a
checkpoint. The idle writeback path and an explicit sync share the same commit
function, so ADR-0067's restart ordering still holds: the old server is retired
before the replacement recovers, so two servers cannot publish one generation.

## Verification

Boot 1 starts `fs-durable: fresh`, check-points generation 1 on the first
level-2 sync, appends groups through generation 4, and asserts
`fs-durable: ok (snapshot, restart)`. The host then requires `XEROLOG1` at
sector 592 and finds the committed file bytes anywhere in the image.

Boot 2 recovers 4, asserts `fs-reboot: unsynced write survived` and
`fs-reboot: shared writeback survived`, recommits 5, and reports
`fs-durable: commit seq=5 log=649`.

The host then tears the first record of generation 5's group and corrupts a
record in the spare snapshot slot. Boot 3 must report
`fs-durable: recovered seq=4`, prove the generation-4 files again, and
recommitting reports the same log sector 649, which shows the torn group was
dropped whole and then overwritten in place. A recovery that applied the torn
record, or that trusted the corrupt spare slot, would report sequence 5 or fail
to decode, so the assertion is on the sequence rather than on a log line.

## Limits

- No compaction. A full log costs one full snapshot rewrite, so the worst case
  is ADR-0064's cost and never worse; a steady state with a hot working set
  will check-point periodically instead of appending forever.
- The log is bounded by the image (1456 sectors, about 161 records). There is no
  space to reclaim a group in place, and no circular log.
- Group and record integrity is a 64-bit FNV-1a hash, not a CRC. It catches torn
  and stale sectors, not an adversary who can write to the image.
- One group is one commit. There is a single server thread, so there is no log
  reservation or concurrent-writer protocol.
- Recovery is serial over the two-page window: it reads every snapshot record
  and then every replayed group, so recovery time grows with the log.
