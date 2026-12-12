# ADR-0054: Synchronous fault signals

- **Status:** accepted and implemented for M10 B6a (2026-12-12); syscalls 37
  and 38 are assigned to `SYS_SIGNAL` and `SYS_SIGRETURN`
- **Date:** 2026-12-12
- **Scope:** synchronous ring-3 fault delivery only; asynchronous signals are
  B6b

## Context

The current exception path kills the offending ring-3 thread. A process cannot
report a fault, map a missing page in its own address space, or choose a
controlled exit status. M10 B6 needs signals, but full POSIX signal semantics
are too broad for the first slice: they add asynchronous delivery, masks,
interrupted syscalls, alternate stacks, and a large compatibility surface.

B6a proves the security-critical part first: save a ring-3 context, enter a
user handler, return through a syscall, and retry the faulting instruction if
the handler fixed the cause.

## Decision

Add two syscalls:

- `SYS_SIGNAL` 37: install or query a fault handler.
- `SYS_SIGRETURN` 38: restore the context saved when the handler was entered.

Supported signals in B6a are `SIGILL` 4, `SIGBUS` 7, `SIGFPE` 8, and
`SIGSEGV` 11. The handler table is per domain; the saved context, blocked mask,
and handler depth are per thread. Handlers are reset to default on
`SYS_SPAWN_*` and `SYS_EXEC`; a child never inherits a handler that points into
another image.

The kernel saves the complete ring-3 frame in the thread record. The user
handler receives `(signo, value)` and returns through a user-supplied restorer
that calls `SYS_SIGRETURN`. The user cannot rewrite the saved `CS`, `SS`,
`RFLAGS`, `RIP`, or `RSP`.

A fault handler may repair the fault by mapping the missing page and returning;
the faulting instruction then retries. A handler that leaves the fault in place
is terminated after a bounded retry count.

## ABI

### `SYS_SIGNAL` (37)

| Register | Meaning |
|---|---|
| `rdi` | operation: `0` install, `1` query |
| `rsi` | signal number |
| `rdx` | handler address (`0` = default) |
| `r10` | restorer address |
| `r8` | flags, must be zero |

Install returns `0`. Query returns the current handler address, or `0` for the
default. `EINVAL` covers an unsupported signal, a non-canonical or
kernel-space handler/restorer, a nonzero flag, or an attempt to ignore a fault
signal. A user handler requires a nonzero user-space restorer.

`handler = 1` ("ignore") is refused for fault signals. Ignoring a fault would
either lose the fault or spin forever.

### `SYS_SIGRETURN` (38)

Takes no arguments. It restores the most recent saved frame for the calling
thread, restores that frame's signal mask, and returns to the saved `RIP` and
`RSP`. With no handler active on this thread it returns `EINVAL`.

## Fault mapping

| Vector | Signal | Notes |
|---:|---|---|
| 0 | `SIGFPE` | divide error |
| 6 | `SIGILL` | invalid opcode |
| 13 | `SIGSEGV` | general protection |
| 14 | `SIGSEGV` | page fault; `value` is `CR2` |
| 17 | `SIGBUS` | alignment check |

Only faults taken from ring 3 are eligible. A ring-0 fault remains fatal.
Double fault and other fatal exceptions are not converted.

## Delivery

On the return-to-user path after an eligible fault:

1. Select the handler for the signal. If it is the default, terminate with the
   existing fault status.
2. Save the `InterruptFrame`, the old blocked mask, the signal number, and the
   fault value in the thread's bounded signal stack.
3. Mark the signal blocked for the duration of the handler.
4. Write the restorer address at an aligned address below the current user
   `RSP`. If the range is not writable user memory, terminate.
5. Set the handler `RIP`, user `CS`/`SS`, safe user `RFLAGS`, `rdi = signo`,
   `rsi = value`, and zero the other general registers.
6. Return to ring 3 at the handler.

The handler's normal `ret` goes to the restorer. `SYS_SIGRETURN` pops the saved
frame, restores the old blocked mask, and overwrites the syscall frame so the
normal return path resumes the original instruction.

The saved-context stack is bounded to four entries. A deeper nested fault
terminates. Repeating the same `RIP` and `CR2` more than three times
terminates; a different fault resets the count. This prevents a handler that
does not repair the fault from spinning forever.

The handler table uses atomic slots so a concurrent fault sees either the old
or the new action. B6a has no asynchronous sender, so pending state is touched
only by the faulting thread; B6b must revisit cross-CPU pending delivery.

## Security invariants

- The kernel never restores user-supplied `CS`, `SS`, or `RFLAGS`. Selectors
  are forced to ring 3 and dangerous flag bits are cleared.
- The saved context lives only in kernel memory. `SYS_SIGRETURN` cannot be
  pointed at a forged frame.
- Handler and restorer addresses must be canonical user addresses below
  `USER_TOP`. The CPU enforces `NX`; a bad entry faults and is bounded by the
  retry limit.
- The user-stack write is validated with `copy_to_user`. A stack overflow
  terminates instead of corrupting a guard page or kernel memory.
- `SIG_IGN` is refused for fault signals, so a fault cannot be silently
  discarded.
- Job kill is checked before delivery. A killed job never runs a handler, and
  the existing `EKILLED` and scheduler paths are unchanged.
- No new lock is held across fault delivery. Handler slots are atomic; the
  per-thread signal stack is accessed only by the owning thread in B6a.
- Ring-0 faults are never converted into user handlers.

## Tests

Add a ring-3 `signals` probe:

1. Install a `SIGSEGV` handler, fault on an unmapped page, map a memory object
   at the fault address in the handler, call `SYS_SIGRETURN`, and prove the
   faulting instruction retries and succeeds.
2. Fault on a second, independent page and prove delivery runs again, so the
   blocked mask and saved-context stack were restored by the first return.
3. `SYS_SIGRETURN` outside a handler returns `EINVAL`.
4. A kernel-space handler or restorer is refused with `EINVAL`.
5. An unsupported signal, the "ignore" action, a missing restorer, and nonzero
   flags are refused with `EINVAL`.
6. Querying the action reports the default and the installed handler.

The no-handler fatal path is already exercised by the `ring3_fault` probe; the
retry bound is enforced on every delivery but is not separately triggered by
this probe (triggering it would kill the probe).

Required marker: `signals: ok (handler, page repair, sigreturn)`. Run under KVM
and TCG separately.

## Deliberate B6a limitations

- No asynchronous send, job-targeted catchable signals, or `SIGUSR1/2`.
- No user signal mask; the kernel blocks only the delivered signal while its
  handler runs.
- No `EINTR`, `SA_RESTART`, or interruption of blocking syscalls.
- No user-editable context, so no `longjmp` out of a handler or rewriting
  `RIP`.
- No alternate signal stack; a stack-overflow fault terminates.
- No FPU/SIMD state in the saved frame until SSE and `FXSAVE`/`XSAVE` are
  enabled.
- `SYS_SIGRETURN` returns through the syscall path, whose flag mask clears the
  user direction flag. A handler cannot resume a backwards string instruction
  with `DF` intact; the user-visible register values are otherwise restored.
- No `SIGCHLD`, `SIGKILL`, `SIGSTOP`, or `SIGCONT` semantics.

B6b adds job-targeted asynchronous signals, masks, blocking-syscall
interruption, and cross-CPU pending delivery. M11 maps POSIX numbers and flags
onto these kernel primitives later.

## Non-goals

This record does not implement POSIX signals, a Linux personality, asynchronous
delivery, alternate stacks, file-backed `mmap`, or a new process model. It does
not change syscalls 0–30 or 40–42. Numbers 31–34 remain filesystem proposals
and 35–36 remain the mount/attach assignment. The implemented ABI changes only
when the B6a kernel slice lands.
