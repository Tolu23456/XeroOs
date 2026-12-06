# ADR-0017: IPC deadlines and cross-CPU wakeups

- **Status:** accepted
- **Date:** 2026-12-06

## Context

A blocking `send` or `recv` waits until the peer acts. If the peer never does,
the caller is parked forever. Order I says nothing may refuse to stop or
detach, so a blocked call needs a way out that the blocked domain controls.
Separately, a wake on a thread pinned to another CPU only became visible at the
next timer tick, so a handoff between two CPUs could stall for up to 10 ms.

## Decision

- **Deadline, not cancellation syscall.** `SYS_SEND` takes a timeout in `r9`
  and `SYS_RECV` takes one in `rdx`, both in milliseconds; `0` means block
  forever. A deadline is an absolute global tick computed before blocking.
  This keeps the common call a single syscall and gives every waiter a bounded
  stop without a second thread to cancel it.
- **One blocked list.** A thread publishes its deadline in a global list and
  then flips to `Blocked`, both under the endpoint lock that already guards the
  wait list. The BSP timer scans the list each tick and wakes expired entries.
  The woken call removes itself from the endpoint wait list before returning
  `ETIMEDOUT`, so a peer cannot deliver into a call that already gave up.
- **Delivery wins a race.** If a sender or receiver acts at the same moment the
  deadline expires, the wake CAS lets only one side win. If delivery won, the
  call takes the message instead of reporting a timeout; the deadline is a
  floor on waiting, not a guarantee of failure.
- **Global clock is BSP-only.** Every CPU runs its own 10 ms timer, so counting
  every CPU's ticks would make the global clock advance at N times wall speed
  and shrink every deadline. Only CPU 0 advances the global tick; per-CPU ticks
  remain for scheduling statistics.
- **Reschedule IPI.** `wake` pushes a thread onto its pinned CPU's run queue.
  If that CPU is not the caller, it sends vector `0x42`. The target clears a
  coalescing flag, acknowledges the APIC, and calls `schedule`, so a woken
  thread runs promptly instead of at the next tick. Repeated wakes while an IPI
  is in flight collapse into one.

## Consequences

- A timeout is measured in whole 10 ms ticks and may fire up to one tick late.
- The blocked list is scanned linearly each tick. It is small because only IPC
  waiters are on it; a deadline heap can replace it when sleeps arrive.
- A thread killed while blocked is not yet removed from the list, because there
  is no asynchronous kill of a blocked thread today. Any future kill path must
  remove the entry before the record is freed.
- The reschedule IPI is advisory: the scheduler still makes the decision, so a
  spurious IPI costs one scheduling pass and nothing else.
