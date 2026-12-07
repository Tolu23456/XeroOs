# ADR-0022: Processes, exit status, and supervision

- **Status:** accepted
- **Date:** 2026-12-07

## Context

M7 needs a process: something a parent can create, wait for, and restart when
it fails. Domains and threads already existed, but nothing tied them together or
carried an exit status out of a dying domain. The ring-3 tests also exited
through a special kernel continuation, so a crash only killed a thread and left
no record for a supervisor.

## Decision

- **A process is a domain plus a thread plus a status.** `Object::Process`
  wraps an `Arc<Process>`. The process holds no strong reference to its domain:
  the child thread owns the domain, so the address space is destroyed as soon as
  the thread is reaped. A parent holding only the process handle cannot keep a
  dead address space alive.
- **Spawn is a kernel syscall over a flat image.** `SYS_SPAWN(ptr, len)` copies
  the image from a validated user range into fresh child code frames, maps a
  two-page NX stack, installs a process handle in the parent, and starts the
  child at `CODE_VIRT` in ring 3. The parent handle is reserved before the child
  is enqueued; a full handle table fails the spawn rather than leaving an
  unwaitable process.
- **Exit status is first-wins.** `SYS_EXIT` and the ring-3 fault path both call
  `Process::exit`. The first status is recorded and every waiter is woken; a
  later exit (a fault racing a normal exit) is ignored. A fault status carries
  `FAULT_STATUS_BASE + vector`, so a supervisor can tell a crash from a
  deliberate nonzero exit.
- **Wait blocks like IPC.** `SYS_WAIT(handle, ptr, timeout)` validates the
  status destination before blocking, registers the waiter under the process
  lock, publishes a deadline, and yields. The exiting side drains the waiters
  under the same lock. A timeout removes itself before returning
  `ETIMEDOUT`.
- **A supervised child is not a test probe.** `ring3_done` skips the ring-3
  ping assertion for a thread that has a process; its parent observes the exit
  through `SYS_WAIT` instead.

## Consequences

- A supervisor can be ordinary ring-3 code: spawn an image, wait, inspect the
  status, and spawn again. `init` now does exactly that: it starts a worker that
  faults, requires a nonzero status, then starts a clean worker and requires
  zero.
- The image is copied into the child's frames. This is deliberately simple and
  avoids a writable parent mapping racing the child's code; a future
  file-backed or shared image path can hand a `MemoryObject` to spawn instead.
- There is no kill, no signal, and no process tree yet. `CONTROL` is reserved
  but not enforced, and a parent that exits before its child only drops its
  process handle; the child keeps running.
- Thread records now carry an optional process pointer. Reaping the thread drops
  the last child-side reference; the record itself is freed with the thread, so
  a parent never dereferences a freed thread to read a status.
- Deferred: per-process names instead of the static `"service"`, a real
  supervisor policy (restart limits, backoff), job control, and `SYS_KILL`.
