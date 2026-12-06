# ADR-0014: Capability handles and endpoint IPC

- **Status:** accepted; extended by ADR-0015 (capability transfer and the
  five-word receive layout)
- **Date:** 2026-12-06

## Context

M4 gave every domain its own address space, but user code still had no way to
name a kernel object. The ring-3 tests were driven entirely by the kernel, and
the only cross-domain path was the console. M5 needs a real authority boundary:
a domain may only act through handles it was given, and two domains must be able
to exchange a message without sharing memory.

## Decision

### Handles

- Each domain owns a fixed **handle table** of 64 entries. A handle is
  `generation:16 | index:16`, with a 1-based index, so zero is never valid. An
  entry is a `Cap` (an `Arc<Object>` plus a `Rights` mask) and the generation
  it was issued with. Installing or closing a slot bumps the generation, so a
  stale handle returns `EBADF` rather than aliasing a reused slot.
- Rights are `SEND`, `RECV`, `GRANT`, and `CONTROL`. `GRANT` is reserved for
  handle transfer; `CONTROL` covers object lifetime operations. A syscall names
  the right it needs, and the lookup returns `EBADF` for a missing slot and
  `EACCES` for a live handle that lacks the right.
- `Object` is an enum. It starts with `Endpoint` so the handle table stays
  fixed-size and every syscall match is exhaustive as object types are added.
- `close_cap` clears a slot. Dropping the last `Cap` drops the `Arc`, so an
  object lives exactly as long as some domain still holds a reference to it.
  `Domain::destroy` clears the table along with the regions and page tables.

### Endpoints

- An endpoint is a bounded queue (default eight messages) of four `u64` words.
  The first word is conventionally a tag.
- **Fast path:** if a receiver is already blocked, `send` writes the message
  into that thread's `ipc` slot, marks it ready, and wakes it. The message never
  enters the queue.
- Otherwise `send` appends to the queue. If the queue is full it blocks the
  sender; `recv` wakes one blocked sender whenever it drains a message.
- `recv` takes from the queue, or blocks the receiver when the queue is empty.
  A direct handoff is noticed before the queue is examined again.
- One lock covers the queue and both wait lists. Waiters are raw thread
  pointers, valid because a thread only parks there while blocked inside a
  syscall that still owns the endpoint `Arc`. `wake` transitions
  `Blocked -> Ready` and pushes the thread onto its pinned CPU's run queue.
  There is no cross-CPU reschedule IPI yet; a wake on another CPU is noticed at
  the next timer tick.

### Syscalls

| `rax` | Call | Arguments | Returns |
|-------|------|-----------|---------|
| 3 | `SYS_ENDPOINT_CREATE` | — | handle, or `ENOMEM` |
| 4 | `SYS_SEND` | `rdi` handle, `rsi`/`rdx`/`r10`/`r8` words | 0, or `EBADF`/`EACCES` |
| 5 | `SYS_RECV` | `rdi` handle, `rsi` user pointer | 0, or `EBADF`/`EACCES`/`EFAULT` |
| 6 | `SYS_CLOSE` | `rdi` handle | 0, or `EBADF` |

`SYS_RECV` writes the message through `copy_to_user`, so the destination is
validated as a writable user range before the copy. (ADR-0015 adds a leading
transferred-handle word.)

### Bootstrap and proof

- The kernel creates one endpoint before the scheduler starts and installs two
  attenuated capabilities: `RECV|GRANT` in the server domain and `SEND|GRANT` in
  the client domain. `enter_user` now carries one argument in `rdi`, so each
  program starts with its own handle.
- The client sends a tagged message; the server receives it, checks the tag,
  and prints a line. Both then prove the boundary: the server's `SYS_SEND` on
  its receive-only handle and the client's `SYS_RECV` on its send-only handle
  must both return `EACCES`. The monitor reports `ipc: ok` only after both
  domains exit.
- `init` also creates and closes an endpoint handle and checks that the closed
  handle returns `EBADF`.
- `ipc::self_test` checks queue accounting and the full/empty transitions
  without blocking. A kernel-side sender and receiver then use a one-slot
  endpoint: the sender's second `send` blocks until the receiver drains the
  first, so `ipc: ok (blocking)` proves the wake path, not only the queue.

## Consequences

- Handle transfer, duplication, and revocation are not implemented. `GRANT` is
  recorded but unused. Generation tags are in place, so passing a handle in a
  message will not let a stale value name a reused slot.
- Messages are fixed at four words. Bulk data waits for `MemoryObject` and
  `Channel` (M6).
- There are no reply ports, timeouts, or cancellation. A thread blocked on an
  endpoint with no sender stays blocked; that is a deadlock, not a leak, and it
  cannot corrupt another domain.
- A domain is assumed to be single-threaded while a syscall validates and copies
  a user range. Multi-threaded domains will need a stable-mapping guarantee.
- `wake` assumes a thread cannot be woken while it is running. A future
  `SYS_KILL` must remove a victim from every wait list before reaping it.
- The scheduler now has a real `Blocked` state. `schedule` requeues only
  `Running` threads, so a blocked thread is resumed only by an explicit wake.
