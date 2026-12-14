# Multi-core vCPU and synchronization implementation plan

## Goal

Make xero boot, schedule, synchronize, and pass its acceptance suite reliably on every currently supported CPU count, from one through `MAX_CPUS = 8`. Then reduce contention and prepare the kernel for higher core counts without weakening the Three Orders or changing the syscall ABI.

The first release target is eight QEMU vCPUs. Expanding beyond eight is a separate capacity decision. Load balancing and thread migration are also later work; the current scheduler pins each thread to its creating CPU.

## Current baseline

- `kernel/src/cpu.rs` defines eight statically allocated `PerCpu` records, each with a run queue, current/idle/reap pointers, counters, online state, and reschedule state.
- `kernel/src/smp.rs` discovers enabled processors through ACPI and starts APs one at a time through one patched real-mode trampoline. Each AP installs its per-CPU state and scheduler before reporting online.
- `kernel/src/thread.rs` uses pinned per-CPU round-robin queues and a global 48-thread ceiling. Eight slots are reserved for kernel work; ring-3 admission stops at 40. Each thread has a 16 KiB kernel stack allocated from the kernel heap.
- `kernel/src/sync.rs` provides a non-fair `SpinLock<T>`. It disables local interrupts while held, uses an atomic exchange loop, and restores the prior interrupt state on release.
- `kernel/src/smp.rs` already implements generation-based TLB shootdowns and bounded acknowledgement waits. These paths must remain correct while bring-up and lock behavior change.
- `Makefile` hard-codes two QEMU CPUs. The existing TCG test therefore does not exercise the full supported range by default.
- The December 13 security audit reports that six- and eight-vCPU boots could lose boot probes at the thread limit. Reproduce this at the current commit before changing pool sizes; the audit predates the current checkout.

## Invariants

1. A CPU is not marked online until GS/per-CPU state, GDT, hardening, IDT, APIC, scheduler state, and its idle thread are usable.
2. A thread is on at most one run queue and has at most one owning CPU. Migration remains disabled in this plan.
3. Every shared mutable object has a documented lock or atomic ownership rule. Interrupt-context code never waits on a lock held by preempted code on the same CPU.
4. No spinlock is held across a blocking operation, an unbounded loop, an IPC wait, or device completion.
5. Lock memory ordering must provide mutual exclusion and publication. TLB and DMA invalidation failures keep their existing fail-closed behavior.
6. Resource exhaustion returns a defined error or skips a nonessential probe. It must not panic the kernel or silently omit required acceptance coverage.
7. Every supported CPU-count test checks both successful completion and the required serial markers. A suppressed QEMU exit status is not a passing test.

## Work sequence

### Phase 0 — Establish the test matrix and measure real resource demand

**Work**

- Parameterize the Makefile with `SMP ?= 2` and pass it to QEMU as `-smp $(SMP)`. Keep the existing default for ordinary development.
- Add a documented TCG matrix for 1, 2, 4, 6, and 8 CPUs. Add a KVM run for 2 CPUs when available. TCG is the required portable path.
- Record peak live-thread count, per-CPU idle/worker count, failed spawn count, and the names of any refused kernel threads during the boot suite.
- Reproduce the audit’s six- and eight-CPU failures at the current revision before selecting a fix.
- Make acceptance fail if QEMU exits unexpectedly, required markers are missing, or a required probe was refused. Accept only the intentional timeout after the guest has produced its complete marker set.

**Acceptance**

- `make test SMP=1 ACCEL=tcg`, then `SMP=2,4,6,8`, all finish with the full marker set and the expected timeout status.
- A forced QEMU nonzero exit after printing all markers still fails the Make target.
- The recorded high-water thread count leaves explicit headroom for every CPU’s idle thread and required kernel services.

### Phase 1 — Make CPU capacity and startup state explicit

**Work**

- Define the supported-CPU contract in one place: firmware-enabled CPUs are considered only up to `MAX_CPUS`; excess CPUs are reported as ignored rather than partially initialized.
- Replace the fixed eight-slot kernel-thread reserve with a capacity model derived from maximum CPU count, mandatory per-CPU threads, boot probes, and supervisor/service headroom. Keep ring-3 quotas separate from the kernel reserve.
- Review the 1 MiB kernel heap against stack demand. A 16 KiB stack for each of 48 threads consumes 768 KiB before thread records and other allocations. Prefer a bounded, separately accounted kernel-stack pool or a documented heap increase over raising `MAX_THREADS` without accounting.
- Give each CPU an explicit bring-up state such as `Offline`, `Starting`, `Online`, and `Failed`, with release/acquire publication. Keep the existing `online` API if changing every caller would add risk; the state machine may initially be internal to SMP startup.
- Keep AP startup serialized until per-AP trampoline state no longer aliases the shared page. Preserve bounded AP startup timeouts and report the failed APIC ID.

**Acceptance**

- At each CPU count, every firmware-enabled CPU up to the configured ceiling reaches `Online`, or a bounded and explicit failure is logged.
- A failed AP does not corrupt another CPU’s trampoline, stack, GS base, run queue, or APIC routing.
- The complete boot suite has no failed mandatory kernel-thread admission at eight CPUs.
- Thread and stack allocation failures return a controlled failure and preserve kernel reserve capacity.

### Phase 2 — Specify and harden the spinlock contract

**Work**

- Document that `SpinLock` is non-recursive, offers no starvation guarantee, disables local maskable interrupts, and must protect only short critical sections.
- Change acquisition from repeated write exchanges to a test-and-test-and-set loop: poll with relaxed loads while held, then use an acquire compare/exchange. Use `spin_loop()` while polling. This reduces cache-line write traffic under contention without changing the guard API.
- Add `try_lock()` with the same interrupt-save/restore behavior. On failure it must restore the saved interrupt flags before returning.
- Keep `lock_no_irq()` restricted to call sites that already have interrupts disabled. Add debug assertions where the architecture layer can verify this cheaply.
- Audit lock call sites for nested order, allocation, logging, callbacks, and blocking. Document a small lock-order table for frequently nested global locks. Do not introduce a sleeping mutex until a blocking kernel thread can release and reacquire it safely.
- Decide separately whether ticket-lock fairness is needed. Do not replace all locks preemptively: local interrupt disabling and bounded critical sections are correctness requirements, while fairness should be justified by measured starvation or tail latency.

**Acceptance**

- A two-CPU and eight-CPU contention test increments a shared counter to an exact expected result without lost updates.
- Tests cover nested locks, lock/unlock when interrupts were initially enabled and disabled, and `try_lock` success and failure.
- Contention stress completes under a bounded watchdog. No lock wait occurs with local interrupts enabled if the wait can be interrupted by code that needs the same lock.
- Lock microbenchmarks report uncontended and contended acquisition cost. Correctness gates performance results.

### Phase 3 — Audit cross-CPU publication and interrupt paths

**Work**

- Inventory atomics and raw shared pointers in `cpu.rs`, `thread.rs`, `smp.rs`, APIC/TLB paths, memory management, jobs, process waiters, IRQ waiters, and capability revocation.
- For each shared field, specify its writer, readers, lifetime protection, and required memory ordering. Replace `Relaxed` only when publication or ownership requires stronger ordering; avoid blanket ordering changes.
- Verify wakeup ordering: a producer publishes queue data before sending a reschedule IPI; the target acknowledges/coalesces the IPI and rechecks its queue before sleeping.
- Verify thread lifetime while another CPU can wake, kill, reap, or signal it. Add deterministic interleaving tests for the highest-risk races instead of relying only on stress loops.
- Confirm AP startup masks interrupts until per-CPU interrupt state, run queue, and current/idle thread pointers are valid.

**Acceptance**

- A multi-CPU stress probe repeatedly races wake, timeout, kill, process exit, and reap without stale-pointer access, duplicate queueing, or a thread left permanently blocked.
- A remote CPU can wake an idle CPU promptly through the reschedule IPI; the wake test has a bounded latency threshold under TCG and a separate recorded KVM result.
- TLB shootdown tests still prove acknowledgement from every online CPU and preserve quarantine on timeout.

### Phase 4 — Reduce measured global contention

**Work**

- Capture per-lock acquisition, contention, and wait-time counters in debug builds. Identify hot locks under CPU-bound and allocation-heavy workloads.
- First improve lock scope and shard only measured hotspots. Candidate areas include global blocked-waiter scans, thread admission/reaping, memory/object registries, and shared accounting. Existing per-CPU frame magazines and run queues remain the model for localizing common paths.
- Keep rare global operations serialized if their simplicity is valuable. TLB shootdown, capability revocation, and mount lifecycle are not candidates for casual lock splitting.
- Add bounded batch processing for timer work if the global blocked list becomes a measured interrupt-latency source. Preserve deadline and signal wake ordering.

**Acceptance**

- Under a fixed workload, report throughput, p50/p99 wake latency, context-switch rate, lock contention, and maximum interrupt-disabled duration for 1, 2, 4, and 8 CPUs.
- No CPU-count increase causes a correctness-marker regression, starvation, unbounded interrupt work, or cross-job budget bypass.
- Each sharding change has a before/after benchmark and a specific concurrency test for the changed ownership rule.

### Phase 5 — Decide whether to add load balancing

This phase is a separate design decision, not a prerequisite for eight-CPU support. If pinned workloads leave CPUs idle while runnable queues remain loaded, write an ADR for work stealing or explicit thread migration.

That design must cover ownership transfer, `Thread.cpu`, blocked-thread wakeups, run-queue locking, reaper ownership, current-thread safety, address-space/TLB state, and per-job CPU accounting. Do not move a running thread or its stack. Keep migration disabled until those invariants and race tests are complete.

## Test and benchmark plan

- **Boot matrix:** TCG at 1, 2, 4, 6, and 8 CPUs; KVM at 2 CPUs when available. Assert the full required marker set and QEMU exit status.
- **Scheduler:** CPU-bound and yielding jobs on all CPUs; verify progress per CPU, bounded preemption, no duplicate execution, and stable job CPU-share accounting.
- **Synchronization:** exact shared-counter totals, nested interrupt-state restoration, `try_lock`, high-contention lock acquisition, and watchdog-bounded completion.
- **Wakeups:** remote wake of an idle CPU, repeated/coalesced reschedule IPIs, timeout-versus-message races, and signal/kill wake races.
- **Resource ceilings:** thread exhaustion from ring 3 must return `ENOMEM`; all mandatory kernel threads remain admissible; repeated spawn/exit returns thread, stack, and heap use to baseline.
- **Isolation and teardown:** run capability revocation, user-copy, DMA revoke, process exit/wait, and job kill probes with multiple CPUs online. Verify failed shootdowns retain quarantined resources.
- **Performance:** publish CPU count, emulator/host details, workload, warm-up, sample count, and p50/p99. Do not compare mixed KVM/TCG results as if they were the same platform.

## Suggested work slices

1. **SMP test controls and baseline:** Makefile CPU parameter, marker/exit-status checks, and a short test-matrix document.
2. **Thread/stack capacity:** measure current peak usage, add per-CPU reserve accounting, and prove no mandatory spawn refusal at eight CPUs.
3. **Spinlock semantics:** test-and-test-and-set, `try_lock`, interrupt-state tests, and lock contract documentation.
4. **SMP race coverage:** focused deterministic tests for wake/reap, timeout, reschedule IPI, and shootdown acknowledgement.
5. **Measured contention work:** instrumentation first, then one separately reviewed sharding or queue change per patch.
6. **Optional scheduler scaling ADR:** evaluate migration only after pinned eight-CPU operation and profiling are stable.

Kernel integration files such as `kernel/src/main.rs`, `kernel/src/thread.rs`, `kernel/src/sync.rs`, `kernel/src/cpu.rs`, and `Makefile` are reserved owner work under `AGENTS.md`. Keep the first kernel implementation serialized. Parallel contributors can prepare isolated tests or documentation only when their owned paths do not overlap those integration files.

## Completion criteria

The multi-core support increment is complete when the full suite passes on TCG at every configured CPU count from one to eight, every online CPU makes scheduler progress, the kernel admits all mandatory per-CPU and service threads, and no tested lock or wakeup race violates its documented invariant. Contention improvements are accepted only with measured results and unchanged isolation, resource-accounting, and teardown behavior.
