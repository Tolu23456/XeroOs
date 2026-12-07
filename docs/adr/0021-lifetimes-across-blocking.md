# ADR-0021: Lifetimes across blocking, mappings, and exit

- **Status:** accepted
- **Date:** 2026-12-07

## Context

An external audit of the M6/M7 tree found four lifetime bugs that the happy-path
tests did not reach:

1. A `MemoryObject` mapping recorded only `{virt, pages}`. Closing or
   transferring the last handle freed the object's frames while the mapper's
   PTEs still pointed at them, a user-triggerable use-after-free.
2. `check_timeouts` removed a thread from `BLOCKED`, released the lock, then
   called `wake`. Another CPU could wake the thread first, let it exit and be
   reaped, and the timer would dereference a freed thread. It also set
   `timed_out` before winning the state transition, so a real message could be
   reported as a timeout.
3. `ipc::send`/`recv` called `thread::schedule()` directly after dropping the
   endpoint lock. A kernel thread resumed with interrupts disabled, freezing
   its timer and IPIs; because only CPU 0 advances the global tick, this could
   stop every deadline in the system.
4. `SYS_RECV` dequeued the message before validating the user destination. A bad
   pointer lost the message and could leave a transferred capability installed
   under a handle the caller never received; the install path could also panic
   in kernel context.

Two smaller integrity issues came with them: a domain could send an endpoint
through itself and create an uncollectable queue cycle, and a user test program
that took a `fail` path still exited with status zero, so the monitor reported
`ok`.

## Decision

- **A mapping pins the object.** `Object::Memory` holds an
  `Arc<MemoryObject>`, and `Domain::Mapping` stores that `Arc`. The pin is
  dropped only after the PTEs are cleared, in both `unmap_object` and
  `Domain::destroy`. Closing the last handle no longer frees mapped frames.
- **The timeout CAS happens under the `BLOCKED` lock.** A tick claims
  `Blocked -> Ready` before it sets `timed_out` or removes the entry. If a
  sender or receiver already woke the thread, the CAS loses and the timeout is
  not recorded. The winning tick enqueues the thread directly; it never calls
  `wake` after releasing the lock, so a reaped thread cannot be touched.
  `wake` and the timeout path share one `enqueue_ready` helper.
- **Blocking IPC uses `yield_now`.** `yield_now` saves the caller's interrupt
  state, schedules, and restores it, so a kernel thread cannot inherit `IF=0`.
- **Validate the destination before consuming a message.** `SYS_RECV` checks
  the 40-byte user range before `ipc::recv`, and reports `ENOMEM` instead of
  panicking if the reserved handle slot is gone.
- **Reject a self-sent endpoint.** `SYS_SEND_CAP` compares the endpoint object
  with the capability being transferred and returns `EACCES` if they are the
  same. Deeper cycles (an endpoint holding a namespace that holds the endpoint)
  still need a real cycle collector or a rule that endpoints cannot be stored in
  namespaces.
- **Exit status is part of the test contract.** `SYS_EXIT` reads `rdi`; zero is
  success. The `init`, `ipc-server`, and `ipc-client` programs exit nonzero from
  every `fail` path, and `init_done()`/`ipc_done()` require both done and not
  failed.

## Consequences

- A mapping keeps its object alive even when no handles remain. A domain that
  maps once and drops the handle still pays for the frames until it unmaps or
  is destroyed; that is the correct accounting, but it means `SYS_UNMAP` is no
  longer optional for reclaiming a large mapping.
- The timeout path no longer has a window where a woken thread can be reaped
  under the timer. A timeout and a message can still race; the winner is now
  well-defined, and the IPC retry path handles a thread that was popped from a
  wait list by a peer.
- `yield_now` makes a blocked kernel thread schedulable again. The blocking IPC
  test now runs with interrupts live, so a missing wake would show up as a
  timeout instead of a silent hang.
- Exit status checks make the user test suite honest. A failed assertion now
  fails `make test` instead of printing `ok` after a `FAIL` line.
- Unmapping now reclaims empty page-table levels bottom-up. The low-half tables
  are physically shared between the full and KPTI roots, so an intermediate
  table is unlinked once; only the top-level PML4 entry is copied, so it is
  cleared in both roots before the PDPT is freed. Each reclaimed frame is also
  removed from `Domain::tables`, which keeps teardown from freeing a frame that
  the allocator has already reused. The map-failure, unmap, and reclaim paths
  all use the owning variant; `Domain::destroy` still frees the remaining
  tables wholesale.
- Global time no longer belongs to CPU 0. Any CPU may advance the clock from
  the ACPI PM timer while holding the clock lock, and a late CPU catches up
  every elapsed tick. Losing the BSP therefore cannot freeze deadlines. The
  timer interrupt still scans the blocked list; a wheel is a scalability
  improvement, not a correctness requirement.
- Deferred, and recorded here so they are not mistaken for fixed:
  - The blocked list is still a global scan on each tick. It is bounded by the
    number of blocked threads, but a deadline wheel would remove the scan.
  - TLB shootdown on unmap is still absent. The current kernel only adds
    mappings for APs before they start; per-page invalidation on a shared
    address space will need an IPI path.
  - SMP bring-up now discovers APIC IDs and starts every enabled CPU through
    the MADT (ADR-0024); load balancing and per-CPU run-queue migration remain
    future work.
