# ADR-0055: Asynchronous signals, masks, and interrupted syscalls

- **Status:** accepted and implemented for M10 B6b (owner decision,
  2026-12-12); the send path is `SYS_JOB_CONTROL` action 3; alternate signal
  stacks are implemented separately in B6c by
  [ADR-0056](0056-alternate-signal-stacks.md)
- **Date:** 2026-12-12
- **Scope:** asynchronous catchable signals, per-thread masks, and `EINTR`;
  alternate signal stacks moved to B6c

## Context

B6a delivers only synchronous faults: the faulting thread saves its context,
runs a handler, and retries the instruction. A service also needs another
agent to post a catchable signal: a supervisor's timeout, a parent notifying a
child, or a job owner asking its members to stop cleanly.

B6b must post from another CPU without running user code in the sender's
context, never lose a masked signal, and keep the target's saved-context stack
private. The kernel still has no ambient pid lookup: a sender must hold a
capability that already authorizes control of the target.

## Decision

### Catchable signals

Add `SIGUSR1` 10, `SIGUSR2` 12, and `SIGTERM` 15 alongside the B6a fault
signals. They are catchable through the same `SYS_SIGNAL` handler table.
`SIGTERM` is a polite request with a default terminate action; `SYS_JOB_CONTROL`
kill remains the uncatchable, immediate path.

### Pending state

Pending signals are a `u64` bitmask per thread, written atomically. Repeated
sends coalesce; there is no queue and therefore no unbounded kernel allocation.
Only catchable bits can be set. The pending word is cleared on `exec` and is
never inherited by a spawned child.

### Masks

Extend `SYS_SIGNAL`:

| Operation | `rdi` | `rsi` | `rdx` | Returns |
|---|---:|---|---|---|
| install | 0 | signal | handler | 0 |
| query | 1 | signal | - | handler |
| set mask | 2 | - | mask | 0 |
| get mask | 3 | - | - | mask |

Mask bits outside the catchable set are `EINVAL`. A masked asynchronous signal
stays pending until the mask changes. A masked fault signal is not queued: the
synchronous fault path still treats a blocked fault as fatal, as in B6a.

### Delivery

Deliver one pending, unblocked, catchable signal at each return-to-user
boundary:

- after `syscall_dispatch` returns, before `sysretq`, unless the syscall rewrote
  the frame for a ring-0 continuation (`SYS_EXIT`);
- after a non-exception interrupt dispatch whose frame returns to ring 3.

Lowest set bit wins, so delivery is deterministic. The bit is cleared before
the handler is entered; the same context-saving path as B6a is used, including
the restorer and `SYS_SIGRETURN`. A fault delivery does not also drain pending
signals in the same dispatch; the next boundary delivers them.

A pending signal with no handler takes its default action:

- `SIGUSR1`, `SIGUSR2`, `SIGTERM`: terminate the thread/process with status
  `SIGNAL_STATUS_BASE + signo`, where `SIGNAL_STATUS_BASE = 0x516E_0000`.

### Interrupted syscalls

A blocking syscall returns `EINTR = u64::MAX - 10` when a catchable signal
becomes pending while it waits. `ESTALE = u64::MAX - 9` remains the highest
errno in use. The wait primitive removes its own wait-list entry, returns
`EINTR`, and the syscall return path delivers the handler. There is no
`SA_RESTART`; a handler that wants the operation repeated calls it again.

The sender must wake a blocked member so it can observe the pending bit. The
wake uses the existing run-queue transition, but the wait loop decides what to
do: process wait, IRQ wait, and both IPC directions check pending after a wake
and before reblocking. A wake for a signal is not a kill and does not set the
kill flag.

`EINTR` and the wake path are B6b2; B6b1 delivers pending signals at the next
boundary but lets a blocked syscall finish or time out normally.

### Send ABI

Use `SYS_JOB_CONTROL` action 3: `rdi` job handle carrying `KILL`, `rsi = 3`,
`rdx` signal. The job already owns the member list under the lock that `kill`
uses; posting under that lock inherits the existing lifetime discipline, and
no new number is invented. The authority is already termination-strength, so a
catchable request adds no authority. B6b targets the job's own members;
recursive subtree delivery can be added when a job needs it.

A new `SYS_SIGNAL_SEND` 39 was considered and rejected: it would burn an ABI
number and need a race-free process-to-thread lifetime link that the process
record does not currently carry.

## Security invariants

- No pid lookup and no ambient send: the caller needs `KILL` on the job.
- Pending is a fixed `u64`; a sender cannot grow kernel memory by sending.
- The target's saved contexts are touched only by the target CPU.
- Handler and restorer validation, ring-3 selector forcing, flag masking, and
  the retry bound are unchanged from B6a.
- A fault signal is never silently lost: if it is unmasked and has no handler,
  the default action is fatal; if it is masked, the synchronous fault remains
  fatal rather than queued.
- Ring-0 faults are never converted into user signals.

## Tests

B6b1 ring-3 `signals-async` probe:

1. A parent creates a job and a child in it. The child inherits a shared memory
   page, installs `SIGUSR1`, and loops in `SYS_PING`.
2. The parent posts `SIGUSR1` through `SYS_JOB_CONTROL`; the child's handler
   writes a magic word to the shared page and returns through `SYS_SIGRETURN`.
   The parent waits and verifies the magic, proving cross-process delivery.
3. A second child masks `SIGUSR1`, the parent posts, and the child confirms the
   magic is still absent after several syscall boundaries, then unmasks and
   confirms the handler runs. This proves pending is not lost while masked.
4. Querying and setting the mask round-trips, and a bad bit is `EINVAL`.
5. A default-action `SIGTERM` to a child with no handler ends it with
   `SIGNAL_STATUS_BASE + SIGTERM`, which the parent observes through `SYS_WAIT`.

B6b2 adds an `EINTR` probe: a child blocks in `SYS_WAIT` on a process that does
not exit, the parent posts a signal, the wait returns `EINTR`, and the handler
runs before the child resumes after the syscall.

Required markers: `signals-async: ok (post, delivery, mask)` and, for B6b2,
`signals-eintr: ok (blocked wait interrupted)`.

## Non-goals

No queued `sigqueue` payloads, real-time priority, `SIGCHLD`, `SIGKILL`,
`SIGSTOP`/`SIGCONT` semantics, alternate stacks, or POSIX signal numbers as a
Linux personality. Numbers 31–34 remain filesystem proposals, 35–36 remain
mount/attach, 37–38 are B6a, and 39 stays unassigned unless option A is chosen.
