# ADR-0009: Thread teardown and user-fault containment

- **Status:** accepted
- **Date:** 2026-12-06

## Context

A thread that exits currently leaks its heap stack and record, and any fault
from ring 3 halts the whole kernel. Both violate the operating model: a runaway
workload must kill only itself, and resources must return to the system. The
hard part is freeing a thread's stack without freeing the stack it is still
standing on.

## Decision

- **Park, then reap.** `thread_exit` marks the thread dead and stores its
  pointer in the per-CPU `reap` slot, then calls `schedule`. The next thread to
  run on that CPU frees the dead thread's heap stack and record. Because
  threads are pinned, the reaper runs on the same CPU that ran the dead thread,
  so no cross-CPU handshake is needed.
- **Drain at safe points.** `schedule` drains the slot at entry and again after
  `switch_context` returns, so a pending thread is freed as soon as another
  thread is demonstrably running on this CPU. The reaper never frees the
  current thread, which covers the window between parking and switching away.
- **Park the boot context too.** `start_cpu` marks the boot thread dead and
  parks it before switching to idle, so the boot record is reclaimed as well.
  Its stack is the original boot stack, not a heap allocation, so only the
  record is freed.
- **User faults kill the thread.** If an exception frame's CS says ring 3, the
  fault handler increments a user-fault counter and calls `thread::exit`
  instead of halting. The killed thread is reaped like any other. Kernel-mode
  faults still halt, because they indicate a kernel bug, not a bad workload.
- **Tests.** A deterministic boot check creates and reaps one thread to prove
  the free path and the live counter. At runtime the monitor spawns four
  immediately-exiting threads and waits for the live count to fall, and a
  second ring-3 smoke test enters at an unmapped address and is killed while
  the rest of the system continues.

## Consequences

- Thread stacks are reclaimed on exit; the live counter is observable.
- A user fault no longer takes down the kernel, which is the first concrete
  instance of Order I: nothing may refuse to stop, and a bad workload stops
  itself.
- The reaper is per-CPU and assumes pinning. Load balancing will need a
  cross-CPU free queue or a remote-free handshake.
- Per-domain frame accounting is still missing; a killed thread's *user* frames
  are not yet charged to or reclaimed by a domain. That arrives with per-domain
  address spaces.
- The fault handler kills the thread but does not yet unwind a user-mode
  syscall or deliver a signal; native exit and wait semantics come with the
  domain model.
