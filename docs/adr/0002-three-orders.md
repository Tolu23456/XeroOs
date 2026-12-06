# ADR-0002: The Three Orders

- **Status:** accepted
- **Date:** 2026-12-06

## Context

The system needs a constitution: a small set of invariants that every subsystem
must preserve, and against which every design can be judged. The owner's
requirements were:

- Every process must respect being killed or detached, by the OS or by the
  user's window-close action.
- A workload that exhausts CPU and memory must take down only itself — never
  the OS, the UI, or unrelated processes.
- Every process has a bounded region, and no process may enter another's region
  without asking.

## Decision

Adopt three orders, in priority order. They are mutually load-bearing.

| Order | Name | Rule |
|-------|------|------|
| I | **Yield** | Nothing may refuse to be stopped or detached. |
| II | **Bound** | Nothing may take more than its share. |
| III | **Consent** | Nothing may touch what it was not given. |

### Settled parameters

| Question | Decision |
|----------|----------|
| Kill deadline `T_kill` | **250 ms**, measured from the supervisor's decision to full resource reclaim |
| Memory-pressure victim | **Least-recently-focused region** inside the job that caused the pressure |
| User data destruction | **Fully reversible** — copy-on-write filesystem, snapshots, versioned names; deletion only unlinks |
| System volume | **Strictly immutable A/B**, signed; updates are staged and atomically switched with rollback |
| Window close `[x]` | **Terminate the whole job** by default |

## Consequences

- `T_kill` forbids uninterruptible kernel operations. A process stuck in the
  kernel is a kernel bug, not a process state. This constrains every driver and
  filesystem server: all operations must be cancellable.
- The victim policy requires the UI/compositor to report focus to the
  supervisor, and the memory accounting to be per-region, not per-page-global.
- "Fully reversible" means the filesystem is versioned from its first commit;
  a non-versioned filesystem would be a regression.
- Immutable A/B means the running system image is mounted read-only and the
  updater never writes it in place.
- Close-terminates-job means applications must checkpoint state on their own;
  there is no "are you sure?" that can hang the system.

## Invariants to test

1. Kill completes within `T_kill` for a hung, spinning, and blocked process.
2. Closing a job releases all its memory, handles, and threads.
3. A job at its hard memory cap gets `ENOMEM`; other jobs are unaffected.
4. The compositor and supervisor keep their latency deadlines at 100% CPU.
5. Under memory pressure, the least-recently-focused region of the offending
   job is reclaimed first.
6. No process can map another's memory without an explicit grant.
