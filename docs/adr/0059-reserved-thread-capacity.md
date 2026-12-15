# ADR-0059: Reserved thread capacity and a finite root thread ceiling

- **Status:** accepted and implemented (owner decision, 2026-12-13)
- **Context:** M9/M10 scheduling, T6 filesystem server, F1 in
  [`../PENTEST-2026-12-13.md`](../PENTEST-2026-12-13.md)
- **Constants amended by:** [`0066-arena-headroom-for-boot-services.md`](0066-arena-headroom-for-boot-services.md)
  (arena 64, user 56, root 52; the admission model below is unchanged)
- **Leaves open:** the per-job CPU share and ring-3 floor, now recorded in
  [`0060-job-cpu-share-and-thread-floor.md`](0060-job-cpu-share-and-thread-floor.md)

## Problem

The offensive review reproduced a kernel panic from an unprivileged ring-3
program:

- `MAX_THREADS` was a single global pool of 40 slots.
- The root job was created with `Limits::UNLIMITED`, and `SYS_SPAWN` with job
  handle `0` spawns into the caller's job, which for ordinary programs is the
  root job. Per-job accounting therefore never refused the bomb.
- Kernel-side spawns were infallible: `fs_supervisor` called
  `spawn_elf_fds(...).expect("fs-server spawn")`.

Filling the pool with children that never exit made that `expect` fail, and
`panic_handler` halted the boot CPU. Order I says one process must not stop the
system; the boundary was not enforceable from ring 3 because the kernel's own
service admission could be starved by a user job.

## Decision

### One arena, two admission ceilings

`MAX_THREADS` is now 48. Two ceilings divide it:

- `USER_THREAD_LIMIT` (40) is the highest live count a **ring-3** spawn may
  reach. Every `SYS_SPAWN`, `SYS_SPAWN_IN`, `SYS_SPAWN_ELF`, and `SYS_SPAWN_FDS`
  path goes through `thread::try_spawn_in_process`, which uses it.
- `RESERVED_THREADS` (8) is the band above it. Only kernel service startup uses
  `thread::try_spawn_reserved_in_process`. No syscall can name it.

The band is fixed, not proportional, so it cannot become unbounded kernel
memory. Eight slots cover the four T6 service spawns (three servers and the
in-flight client) with headroom.

### The root job has a thread ceiling

`Job::root()` now uses `ROOT_THREAD_LIMIT` (36), not `usize::MAX`. Frames and
children stay unbounded because boot itself needs them; the thread ceiling is
the one a spawn bomb can reach. 36 leaves four slots below the user ceiling, so
a job that fills root cannot also refuse a different job's spawn.

`Job::child` treats a child of root differently from other children: root's own
thread counter does not pay for nested jobs, so clamping a child's request to
"root threads left" would hand out a ceiling that shrinks as boot probes retire.
Children of root are therefore clamped to the arena instead.

### Kernel spawns are fallible and reserved

`spawn_elf_with` takes a `reserved` flag. `fs_supervisor` uses
`spawn_elf_fds_reserved` for every server and the in-flight client, and handles
`Err` by printing a specific marker and parking the supervisor instead of
panicking. `thread::spawn` stays infallible for boot-phase callers that run
before any ring-3 image exists; those call sites cannot be reached by the bomb.

### The regression test is a boot probe, inverted

The reviewer's PoC starts a ring-3 job that never exits and fills the pool. The
boot test does the same on purpose:

1. `fs_supervisor` waits until every probe that spawns ring-3 children has
   finished, so the fill cannot break an unrelated probe.
2. It starts `fsthreadbomb`, which calls `SYS_SPAWN` with a two-byte `jmp $`
   image until the kernel refuses, reports the admitted count, and stays alive.
3. The kernel verifies the user ceiling is held and then starts one more
   service through the reserved band.
4. It kills the bomb job, which stops every child, and continues with the
   normal mount tests.

The child image is killed immediately after the measurement, so the mount tests
do not run against a saturated run queue.

## Verification

`make test` and `make test ACCEL=tcg` require, in addition to the T6 markers:

```text
thread-reserve: bomb spawned=<N> last=-5
thread-reserve: ok (service started at user ceiling)
```

`last=-5` is `ENOMEM`, the refusal the bomb observed while holding the ceiling.
The boot suite also asserts every pre-existing marker, including `jobs : ok
(fork bomb killed` and `xero: alive`.

The exact `jmp $` PoC from the review was re-run against this tree: it no longer
panics, and the reserved probe still starts a server. On this commit its
spinning children still shared the root job with the boot probes, so they could
keep both vCPUs busy and the benchmark tail could miss the harness's 30 s
window. That same-job contention is closed by launcher confinement, recorded in
[`0060-job-cpu-share-and-thread-floor.md`](0060-job-cpu-share-and-thread-floor.md):
`xsh run` now gives each command its own job and kills it afterwards.

## Limits

- The reserved band is eight threads. A kernel service that needs more than
  that at once would need a new decision.
- This ADR fixes admission, not sharing. The per-job CPU quota and the
  ring-3 thread floor that make one job leave room for another are recorded in
  [`0060-job-cpu-share-and-thread-floor.md`](0060-job-cpu-share-and-thread-floor.md).
- `thread::spawn` is still an infallible boot convenience for threads created
  before the scheduler exposes the machine to ring 3. A late boot probe now
  reports a refusal and is skipped instead of panicking.
