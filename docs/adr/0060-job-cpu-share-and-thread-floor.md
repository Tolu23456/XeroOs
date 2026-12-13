# ADR-0060: Per-job CPU share and a ring-3 thread floor

- **Status:** accepted and implemented (owner decision, 2026-12-13)
- **Context:** M9/M10 jobs, T6 filesystem server, F1 in
  [`../PENTEST-2026-12-13.md`](../PENTEST-2026-12-13.md), ADR-0038, ADR-0059
- **Leaves open:** exact CPU-time reporting to ring 3, load balancing, and I/O
  budgets per job

## Problem

ADR-0059 stopped a ring-3 thread bomb from panicking the boot CPU by reserving
an eight-slot kernel band and giving the root job a finite ceiling. Two gaps
remained, both visible in the Order II claim that "a domain cannot starve
another; the scheduler enforces quotas":

1. **Thread admission was still first-come.** A job could request a ceiling up
   to the whole arena, fill the user pool, and refuse a neighbour's spawn. The
   root ceiling helped only a bomb that stayed in root; a child job got a fresh
   ceiling and could spend the same pool.
2. **CPU time was not accounted at all.** Round-robin rotates every thread, so
   a job with thirty spinning children gets roughly thirty times the CPU of a
   one-thread neighbour. The scheduler had no per-job quota to enforce, and the
   `jobs` probe only proved that a syscall-yielding bomb could be killed, not
   that a neighbour kept its share.

Neither is a memory-safety bug, but both let one workload deny service to
another while staying inside its own declared resources. That is the failure
Order II names.

## Decision

### A per-job ring-3 ceiling and a global headroom

`MAX_JOB_RING3_THREADS` is `USER_THREAD_LIMIT - RING3_HEADROOM` (36 of 40). A
child job's requested thread ceiling is clamped to it, and the root job already
uses the same value. No single job can therefore hold every user-admissible
thread record, and four global slots always remain below the ceiling.

A ceiling alone is not enough: boot threads also count against the global
`LIVE` counter, so a bomb in one job can still reach the global ceiling even
while its own job is below 36. The second half is a floor.

### Every live job is guaranteed a small floor

`JOB_THREAD_FLOOR` is two thread records. The kernel keeps a weak registry of
live jobs (`MAX_JOBS` bounds it), pruned on every read. A ring-3 spawn in `job`
is admitted when:

- `LIVE < USER_THREAD_LIMIT`, **and**
- either the pending spawn only brings `job` up to `JOB_THREAD_FLOOR` threads,
  or the free global slots exceed the total deficit of every other live job
  below the floor.

The first clause lets a neighbour always make progress up to its floor. The
second stops a job at or above the floor from spending slots that another job
still needs to reach its floor. A lone job with no neighbours has a deficit of
zero and may still use the whole pool, so the rule costs nothing when there is
no contention.

The check runs inside the same CAS loop that charges the global `LIVE` counter,
so the ceiling remains exact; the floor is a best-effort guarantee when the
remaining capacity is smaller than the combined deficits.

### CPU time is charged per tick to the interrupted thread's job

The timer already runs inside the interrupt for the thread that consumed the
slice. It charges one tick to that thread's job, skipping the idle thread.
`Budget` keeps a lifetime counter and a window counter. A job may consume
`JOB_CPU_QUOTA_TICKS` (14) of a `JOB_CPU_WINDOW_TICKS` (20) window while another
job is runnable.

Scheduling now drains this CPU's ready set, filters killed and frozen threads,
and prefers the first candidate whose job is under quota. An over-quota
candidate is pushed back and the choice continues. If every candidate is over
quota, the first one runs anyway: a lone job must not waste the CPU because no
neighbour exists to take the slice. A `CPU_THROTTLES` counter records the times
a different job was actually preferred.

The quota is per job, not per thread. A job with thirty runnable children still
gets one job's share, which is the property round-robin lacked.

### Kernel-side spawn refusals never panic

`thread::spawn` and `spawn_in` are boot-phase conveniences. They now report
`thread: spawn refused (<name>)` and return null instead of asserting when
admission fails, so a late boot probe cannot turn a saturated pool into a
kernel panic. The paths that must still start under pressure are already
explicit: T6 services use the reserved, fallible `spawn_elf_fds_reserved`, and
`fs_supervisor` parks after printing a marker rather than unwrapping. The same
treatment replaced its init-timeout `panic!`.

`thread::init` and `init_cpu` keep their infallible `create(...).expect(...)`
calls: they run before the scheduler exposes the machine to ring 3, and an AP
idle thread cannot be refused by a user job.

### Launchers must place applications in their own job

The quota is per job. It cannot separate a ring-3 program from the boot probes
when the launcher starts that program in the root job, which is what the boot
shell originally did: `xsh run` passed job handle `0`, so the image and its
children shared the boot job.

`xsh` now creates a child job per `run` (`SYS_JOB_CREATE`), spawns the image
with that handle (`SYS_SPAWN_FDS`'s existing job argument), and kills the job
after `SYS_WAIT` returns. The child's own `SYS_SPAWN` calls land in the same
job, so every descendant is charged together and dies with the command. The
kernel does not need a new syscall or a changed ABI; `fs_supervisor` already
used the same pattern for its client.

This is policy, not ambient authority: a launcher can still choose to share its
own job, and the kernel cannot infer intent. The shell's choice is what makes
the Order II claim true for programs it starts.

## Verification

`make test` (KVM) and `make test ACCEL=tcg` require, in addition to the T6 and
F1 markers:

```text
    job    : ok (budgets, cpu share, floor, <N> throttles)
cpu-share: ok (<N> throttles)
thread-floor: ok (neighbour spawned at <N> live)
xsh: run: isolated job
```

`job::self_test` proves the quota and the window refill, and proves a job at the
floor cannot take the last slot a below-floor neighbour needs while that
neighbour still can. `thread::self_test` builds two jobs and two real thread
records, charges one job past its quota, and requires the scheduler's chooser to
pick the other job; advancing the window must make the first eligible again.

The boot sequence then repeats it end-to-end:

1. A neighbour job is created before the bomb, with no threads yet.
2. `fsthreadbomb` fills the user pool with spinning children. Because the
   neighbour's floor is outstanding, the bomb is refused short of the global
   ceiling.
3. The supervisor waits two CPU-share windows while those children spin, then
   requires `cpu_throttles() > 0`. The marker reported 58 throttles on KVM and
   153 on TCG in the final implementation run.
4. A normal, non-reserved `spawn_elf_fds` into the neighbour succeeds at 39
   live threads: the floor was enforced where the refusal happened.
5. The kernel still starts a service from the reserved band.
6. The exact Appendix A `jmp $` PoC is run through `xsh run child`: it reports
   `hack: spawned=17`, `xsh: child exit 0`, and `xero: shell ok`, and the
   benchmark tail finishes. Its children were confined to the command job and
   killed with it instead of competing with the root job's boot probes.

## Limits

- The window reset is lazy and approximate. A charge racing a reset can be
  counted in the old window; the quota is a fairness bound, not an exact meter.
- The quota is global across CPUs. On two CPUs a job can consume at most 14 of
  the 40 ticks two CPUs produce in a window, which is deliberately conservative.
- Threads are still pinned and there is no load balancing. A job whose threads
  all live on one CPU competes only with candidates on that CPU; the quota
  still applies, but it cannot move work to an idle CPU.
- The floor is two threads. A job that needs more than two before a neighbour
  releases slots can be made to wait; a supervisor that needs a larger
  guarantee must create its child jobs with explicit budgets.
- There is no CPU-time syscall. A workload cannot read its own spend yet, and a
  supervisor cannot use spend as a policy input.
- Job placement is launcher policy. `xsh` isolates each `run`, but a launcher
  that deliberately spawns into its own job shares that job's quota. The kernel
  enforces the budget it is given; it cannot infer that a new image should get
  a new budget.
- This is not an I/O or frame budget. The pressure ladder and device-grant
  accounting remain separate work.
