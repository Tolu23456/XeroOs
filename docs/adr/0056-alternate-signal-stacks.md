# ADR-0056: Alternate signal stacks and handler flags (M10 B6c)

- **Status:** accepted for M10 B6c (owner decision, 2026-12-12); no new
  syscall number, `SYS_SIGNAL` grows two operations and one handler flag
- **Date:** 2026-12-12
- **Extends:** ADR-0054 (fault signals) and ADR-0055 (async signals)
- **Scope:** per-thread alternate stack, `SA_ONSTACK`-style delivery, and
  bounded kernel state; `sigaction` field growth, `SIGKILL`, and `SA_RESTART`
  remain out of scope

## Context

B6a and B6b deliver a catchable signal by writing a restorer address just below
the interrupted user `RSP` and entering the handler there. That is safe for a
fault caused by the application's own stack usage, but it cannot recover a
classic stack overflow or a stack-pointer fault: the kernel writes the restorer
into the very region that is unusable. Every POSIX system solves this with an
alternate signal stack, and ADR-0055 already records alternate stacks as B6c.

The previous ADRs deliberately kept the kernel's signal state bounded and
per-thread: one pending bitmask, one blocked mask, a four-deep saved-context
array. B6c must not change that shape.

## Decision

### ABI: no new syscall number

`SYS_SIGNAL` (37) gains two operations and one handler flag. The existing
register convention is kept: `rdi` selects the operation and `r8` carries a
flags word that B6b required to be zero, so bit 0 is backward compatible.

| Op | Operation | Registers | Result |
|---|---|---|---|
| 0 | install or clear a handler | `rsi` signal, `rdx` handler (`0` clears), `r10` restorer, `r8` flags | `0`, `EINVAL` |
| 1 | query a handler | `rsi` signal | handler address, `EINVAL` |
| 2 | set a mask | `rdx` mask | `0`, `EINVAL` |
| 3 | get a mask | — | mask, `EINVAL` |
| 4 | set the alternate stack | `rdx` base, `r10` size | `0`, `EINVAL` |
| 5 | get the alternate stack | `rdx` user pointer to `[base, size]` | `0`, `EINVAL` |

Flags: bit 0 is `SIG_ONSTACK`, the analogue of `SA_ONSTACK`; every other bit is
`EINVAL`. The flag is stored with the handler in the per-domain handler table,
like the handler and restorer. It grants no authority: the alternate stack is
user memory the thread already mapped.

`SYS_SIGNAL` op 0 remains refused when `r8` names an unknown bit. Op 4 with
`base = 0` and `size = 0` clears the registration; any other half-zero pair is
`EINVAL`. `base` must be 4096-aligned, `size` a multiple of 4096 in
`4 KiB..=1 MiB`, and `base + size` must stay below `USER_TOP` without wrapping.
A bad range is `EINVAL`; the kernel does not touch the pages, so a registered
but unmapped stack costs nothing until a delivery uses it.

Op 5 copies two `u64` words out through the validated user pointer. A pointer
that is not writable user memory returns `EFAULT`, the same code every other
user-copy path returns, rather than faulting the kernel.

### Delivery

`enter_handler` chooses the stack in this order:

1. If the handler's `SIG_ONSTACK` bit is set, the thread has a registered
   alternate stack, and the thread is not already running on it, the restorer
   is written below `base + size` and the handler runs there.
2. Otherwise it keeps the B6a rule: the restorer goes below the interrupted
   `RSP`.

If the alternate-stack restorer write fails the same user-copy validation every
other write uses, delivery falls back to the interrupted stack instead of
dropping the signal or faulting the kernel. That case can only happen when the
registered pages are not present or not writable, which the op-4 validation
does not check.

While a handler entered on the alternate stack runs, the thread records that
fact in its saved context. A nested delivery therefore ignores `SIG_ONSTACK`
and keeps using the current stack, so a faulting handler cannot re-enter the
top of the alternate stack over its own frame. `SYS_SIGRETURN` restores both
the interrupted `RSP` and the previous on-alternate-stack state, so an outer
handler still sees a consistent view after a nested return.

The alternate stack is a pair of `u64` fields in the thread record, and the
flag is one atomic word per signal per domain. No allocation, no new object,
and no charge to a job are involved; the alternate stack is ordinary mapped
user memory that the thread's own page tables already account for.

### Reset and lifetime

`SYS_EXEC` replaces the address space, so `SignalState::reset` clears the
alternate stack with the pending bits, mask, and saved contexts. A thread that
execs a new image must register its stack again. The domain handler table is
already cleared by exec (the old image's handler addresses are gone), so the
`SIG_ONSTACK` bit is cleared with it.

A thread cannot name another thread's stack: the registration is per-thread
and has no handle. Nothing about the alternate stack is inherited across
`SYS_SPAWN_ELF`, `SYS_SPAWN_FDS`, or `SYS_SPAWN_IN`; a new thread starts with
none, like its pending bits and mask.

## Errors

| Condition | Result |
|---|---|
| Unknown operation, unknown flag bit, half-zero stack pair | `EINVAL` |
| Unaligned base or size, out-of-range size, address beyond `USER_TOP` | `EINVAL` |
| Bad signal number or unsupported signal | `EINVAL` |
| Op 5 output pointer not writable user memory | `EFAULT` |
| Alternate stack pages missing at delivery time | fall back to the interrupted stack |

## Ring-3 proof

Extend the signal probes with `signals-altstack` in its own domain:

1. Map a four-page memory object, register it as the alternate stack, and read
   it back through op 5.
2. Install `SIGSEGV` with `SIG_ONSTACK`, fault on an unmapped page, and require
   the handler's `RSP` to lie inside `[base, base + size)`, the magic to
   appear, the page map to succeed, and the store to retry.
3. From inside that handler, clear the mask (the kernel blocks the delivered
   signal while its handler runs), fault on a second unmapped page, and require
   the nested handler to run on the alternate stack at a lower `RSP` than the
   outer handler, proving the `SIG_ONSTACK` choice did not overwrite the outer
   restorer slot.
4. Clear the alternate stack with op 4, fault again, and require the handler to
   run outside the registered range.
5. Require `EINVAL` for an unaligned base, a half-zero pair, an oversized
   range, a range past `USER_TOP`, and an unknown flag bit, require `EFAULT`
   for a bad op-5 pointer, and require the round-trip op 5 to report no stack
   after the clear.

Emit `signals-altstack: ok (onstack, nesting, clear)` only after all of those
observations. The existing `signals`, `signals-async`, and `signals-eintr`
markers must keep passing, because B6c changes the shared entry path.

## Non-goals

This record does not add `sigaction`-style structs, `SA_RESTART`, `SA_NODEFER`,
`sigprocmask` semantics beyond the B6b mask, `SIGKILL`, altstack permission
checks beyond range validation, a new syscall number, or any ambient authority.
