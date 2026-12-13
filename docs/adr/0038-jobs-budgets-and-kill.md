# ADR-0038: Jobs, budgets, freeze, and kill

- **Status:** accepted
- **Date:** 2026-12-11

## Context

ADR-0029 capped live threads at 40 and made `SYS_SPAWN` fallible, so a ring-3
fork bomb could no longer exhaust the heap. That was a bound on the whole
machine, not a bound on the offender: the bomb still consumed the global cap and
a neighbor could be refused admission. Order II asks that nothing take more than
its share, and Order I asks that nothing refuse to be stopped. Both need a unit
that owns a workload's spend and its lifecycle.

A domain was the only grouping, and it has no parent, no tree, and no stop
operation. Killing a supervisor's application meant killing one process, not
everything it started. `SYS_WAIT` could reap a child, but ambient `SYS_SPAWN`
from a child created a new domain outside any accountability chain.

## Decision

- **A job is the budget and lifecycle unit.** Every `Domain` belongs to exactly
  one `Job`, fixed at construction (`Domain::with_job`). Every thread inherits
  its domain's job. Boot-time domains and the kernel belong to an unlimited root
  job; only the root uses `usize::MAX` limits.
- **Three spend counters, one admission rule.** A job bounds frames, thread
  records, and child jobs. A charge is a CAS against the ceiling before the
  resource is taken and is released when the resource is freed. A child's
  granted frame and thread ceilings are reserved against its parent at admission
  and released when the child is dropped, so sibling grants cannot amplify the
  parent's remaining budget. A live child retains its parent while that
  reservation exists; the parent-to-child edge remains weak, so the tree cannot
  form an `Arc` cycle.
- **The tree is weak from parent to child.** A job holds its children weakly;
  handles, domains, threads, and live children keep a job alive. Dead weak entries
  are pruned on insertion and traversal, and `MAX_JOBS` (64) bounds admission and
  the stored child metadata. Killing a job walks children without allocating and
  kills them too, so an application cannot outlive its tree.
- **Kill is terminal; freeze is not.** State is `Running`, `Frozen`, or `Killed`.
  `kill` is a store that no later `thaw` can reverse. `freeze` and `thaw` are a
  CAS pair, so a killed job stays killed and a frozen one is simply paused.
- **A freeze parks runnable work; it does not merely suspend preemption.** A
  distinct `Parked` thread state separates "paused by a job freeze" from
  "blocked on a primitive". The scheduler parks the running thread when its job
  is frozen, and it parks any ready candidate it selects from a frozen job, so
  work that became ready after the freeze (a wake, a fresh spawn, an already
  queued thread) cannot run. `thaw` unpark's those threads directly; blocked
  threads are left to their own primitive, which parks them again if the job is
  still frozen. A global frozen-job counter keeps the selection check to one
  relaxed load while nothing is frozen.
- **A kill takes parked threads too.** `thread::wake` turns a wake into a park
  when the job is frozen, but a killed job wins: it moves a blocked or parked
  thread to `Ready`. This is what prevents a kill from leaking a permanently
  parked thread and hanging its supervisor's `SYS_WAIT`.
- **Kill is enforced at every point that could keep a workload alive:**
  frame allocation fails at the job ceiling; thread admission fails at the job
  ceiling; `block_until` returns `EKILLED` when the job is already killed; the
  scheduler reaps a killed running thread with `KILLED_STATUS`; a thread that is
  ready but has never been waiting (a fresh spawn, or work queued before the
  kill) is reaped when the scheduler selects it, without executing; and the
  syscall fast path stops a thread that was woken by a kill before it can return
  to user mode. A thread that the kill woke out of a block runs once so it can
  leave its primitive, then dies at the syscall gate or the next tick. A
  workload therefore stops within one scheduling round and one syscall, never
  mid-syscall.
- **Wait-list hygiene is the primitive's job.** A kill wake does not know which
  primitive a thread is waiting on. After every wake, `send`, `recv`, `irq::wait`
  and `Process::wait` check the job and remove their own queue entry before
  returning `EKILLED`. Without this, a reaped thread record could remain in an
  endpoint, line, or process wait list and be woken later as a dangling pointer.
- **Rights and syscalls.** New rights are `SPAWN` (1 << 11) and `KILL`
  (1 << 12); a job handle is installed with `SPAWN | KILL | GRANT | CONTROL`.
  `SYS_JOB_CREATE` (22) takes a name, a frame ceiling, a thread ceiling, and a
  child-job ceiling. `SYS_JOB_CONTROL` (23) takes an action: 0 freeze, 1 thaw,
  2 kill, and requires `KILL`. `SYS_SPAWN_IN` (24) spawns an image into an
  explicit job and requires `SPAWN`. `SYS_SPAWN` keeps its own-job semantics and
  the same two-register ABI, so existing ring-3 images keep their meaning.
- **Proof from ring 3.** The `jobs` probe creates a six-thread job, spawns a
  self-spawning fork bomb into it until the kernel returns `ENOMEM`, and keeps
  making progress while the bomb runs, proving the ceiling binds the offender
  and not the system. It then creates a two-thread job, freezes it, spawns an
  immediate-exit child, and requires a one-tick `SYS_WAIT` to return `ETIMEDOUT`;
  after the thaw the same child must exit with status 0. That is a deterministic
  proof that a frozen job's ready work does not run. Freezing again and killing
  the job instead must return `KILLED_STATUS` for a child that was parked before
  it could run, proving the kill reclaims parked work without executing it.
  Finally it kills the bomb job, requires `SYS_SPAWN_IN` to return `EKILLED`,
  and requires every direct child's status to be `KILLED_STATUS`. The monitor
  also requires the kernel's killed-thread counter to be nonzero, so the
  scheduler path is observed, not just the syscall's return codes.

## Consequences

- A job's ceilings are aggregate: a domain can still hit its own hard cap first.
  Both checks apply, and a frame is charged to the domain and the job.
- A job with no frame budget cannot admit a domain's page tables, so its spawn
  fails closed. A supervisor must budget at least the image plus stack.
- Freeze holds resources. It stops CPU work but keeps frames and threads
  charged; only kill releases them. That is the intended difference between the
  two escalation steps.
- Kill is bounded but not instantaneous: a thread finishes the syscall it is in
  and dies at the next scheduling point. A thread blocked in a primitive is
  woken, removes its wait-list entry, and reports `EKILLED`; a thread spawned
  into a job that is killed concurrently is reclaimed by the scheduler before it
  runs. The interrupted-work window is one timeslice plus one syscall, which is
  why every blocking primitive is also an `EKILLED` point.
- The tree is not a refcount owner. A supervisor that drops its job handle does
  not kill the job; the domains and threads keep it alive. Ending a workload is
  an explicit `SYS_JOB_CONTROL`.
- `SYS_SPAWN_IN` does not yet pass handles to the child, so a child can only
  create objects in its own domain. Handle inheritance belongs with the process
  and file-object work.
- Job records are small and capped at 64, so the control plane cannot drain the
  heap the way an unbounded job tree could.

## Still open

- A time budget: weighted fair share or CPU-time ceilings per job. Current
  budgets cover memory, threads, and child jobs. The per-job CPU window and the
  ring-3 thread floor are recorded in
  [`0060-job-cpu-share-and-thread-floor.md`](0060-job-cpu-share-and-thread-floor.md).
- Per-job I/O budgets (DMA mappings, device grants) and a pressure ladder that
  picks a victim job rather than a region.
- Passing a job handle down to a child as part of `SYS_SPAWN_IN`, so a nested
  application can create its own sub-jobs.
- Freeze is voluntary to the API: a domain that holds a granted handle to its
  own job can pause itself. A supervisor that must never be paused should not
  receive downward `KILL`/`CONTROL` rights on its own job.
