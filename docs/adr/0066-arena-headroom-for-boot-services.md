# ADR-0066: Arena headroom for permanent boot services

- **Status:** implemented (boot capacity)
- **Date:** 2026-12-15
- **Builds on:** ADR-0059, ADR-0064
- **Amends:** the constants in ADR-0059, not its admission model

## Problem

ADR-0059 fixed a fork bomb that could starve kernel service startup by splitting
one 48-slot arena into a 40-slot ring-3 ceiling and an 8-slot reserved band. The
durable filesystem then added services that live for the whole boot: the block
driver, the mount servers, and the supervisor's client. Those are admitted from
the reserved band, but the global live count that `USER_THREAD_LIMIT` compares
against still includes them.

ADR-0059 anticipated four T6 service spawns. A durable boot now keeps five
server processes and the block driver alive before the boot probes finish, so a
48-slot arena leaves roughly half the user ceiling for the probes and their
children. The probes run concurrently and several of them spawn children, so
under scheduling variation a spawn intermittently returned `ENOMEM`:

```text
xero: exec FAIL 3        (SYS_SPAWN_FDS refused)
xero: shell FAIL 1       (SYS_SPAWN refused)
xero: rust FAIL
xero: posix FAIL
    init   : FAIL
```

That is the admission path working as designed, but the capacity no longer
matched the number of permanent services the boot starts.

## Decision

Grow the arena and the heap it draws stacks from:

| Constant | Before | After |
|---|---|---|
| `MAX_THREADS` | 48 | 64 |
| `USER_THREAD_LIMIT` | 40 | 56 |
| `ROOT_THREAD_LIMIT` | 36 | 52 |
| `RESERVED_THREADS` | 8 | 8 |
| kernel heap | 1 MiB | 2 MiB |

Each thread still reserves a 16 KiB stack, so a full arena now takes 1 MiB of
the 2 MiB heap. The other half stays available to capability tables, mapping
records, bootstrap vectors, and ELF staging, which is more headroom than the
previous layout had at all. The heap is a static `.bss` arena, so the growth
does not add a boot-time allocation and the existing image mapping covers it.

## Consequences

- Boot probes can spawn their children while the permanent services are live,
  so the boot suite is no longer sensitive to probe scheduling order.
- The fork-bomb bounds are unchanged in kind: a single job still stops at
  `MAX_JOB_RING3_THREADS` (52), ring-3 spawns still stop below 56 live threads,
  and the reserved band still admits kernel services above that ceiling.
- No syscall, error code, or authority changes. This is capacity, not ABI.
- A future service that adds permanent boot threads should revisit the ratio
  rather than assume the numbers are targets.
