# xeroOS security audit — 2026-12-13

**Repository:** `Tolu23456/XeroOs`<br>
**Reviewed commit:** `8ee63df` (`origin/master`, after #8 and #9)<br>
**Original review commit:** `6adac48`<br>
**Review branch:** `security/audit-2026-12-13`<br>
**Method:** read-only source review across boot/build, x86_64 architecture, memory/address spaces, process/thread/job lifecycle, capabilities/IPC/user pointers, devices/IOMMU/DMA, filesystem, ELF/exec, signals/syscall boundaries, userland, and `tools/xpm`; active guest probes covered xsh input boundaries, malformed filesystem pointers, resource limits, job kills, and multi-vCPU boot in isolated QEMU TCG.<br>
**Changes to OS source:** none. This branch adds only this report.<br>
**Status note:** findings 1–8 are fixed on `master` after this review. Remediation is recorded under each finding and in *Remediation after this report*. The findings were originally reported against `8ee63df`.

## Executive summary

The audit records **eight security and robustness findings** plus **one test-harness defect**. At the original review commit, four findings had reproducible behavior: an SMP thread-cap panic, an `xpm` directory-replacement race, xsh execution of a truncated over-argument command, and xsh rejection of a script exactly at its buffer limit. The process-exit/waiter lifetime race was the highest-risk source-derived kernel candidate at the review commit. The user-memory copy/revocation race, failed `exec` rollback, and x2APIC mode mismatch were also source-derived.

On `master` at `8ee63df`, finding 6 is fixed: the thread pool is 48 slots with an 8-slot kernel-reserved band, ring-3 spawns stop at 40, and a refused kernel spawn reports `thread: spawn refused (<name>)` and returns null instead of panicking. Six- and eight-vCPU TCG boots no longer panic. The capacity ceiling still binds at those widths, so late boot probes are refused and parts of the boot suite fail; the panic became a reported availability degradation, not a full fix. ADR-0059 and ADR-0060 record the design.

Findings 1–8 are fixed on current `master`: finding 1, 7, and 8 by `ba3570b`
and `a3f742f`, finding 6 by PR #8, and findings 2–5 by `ed4a20d`. The
test-harness `|| true` remains. No
process-wait race harness, user-copy/revocation race, or `exec` rollback fault
injection was run. Severity is triage, not a claim of demonstrated exploitation.
The test-harness issue is not a guest vulnerability and is listed separately.

The checkout also contains a security audit dated 2026-12-12 documenting earlier issues and their reported remediation. Those older findings are not repeated here unless a distinct current-source issue was found.

## Three Orders assessment

| Order | Test result | Assessment |
|---|---|---|
| I — Yield | The frozen child and each of six spinning job members reported the kill status within individual 250-ms `SYS_WAIT` timeouts. | The stop path responded in the tested cases. This did not measure full thread, handle, and memory reclaim against one shared 250-ms deadline. The process-wait use-after-free candidate remains untested. |
| II — Bound | The complete four-vCPU guest suite passed with 64 MiB assigned, including job thread/frame caps and the bounded fork-bomb probe. At the original review commit, separate six- and eight-vCPU runs panicked at the global 40-thread limit. On current `master`, the pool is 48 slots with an 8-slot kernel band; six- and eight-vCPU TCG boots bring the CPUs online without a panic but refuse late boot probes and fail parts of the suite. | Per-job limits held. The reproduced global thread-cap panic is fixed by converting admission failure into a reported refusal; the pool still cannot run the full suite at six or eight vCPUs, both supported widths (`MAX_CPUS` is 8). |
| III — Consent | A null `SYS_OPEN` path pointer returned `EFAULT`; existing containment/read-only probes passed. No new unauthorized filesystem or capability access was reproduced. | The xsh over-argument behavior executes a requested child with truncated arguments, but the child received only the shell's existing directory capability. No authority escalation was demonstrated. The remote revocation/user-copy race remains source-derived. |

The reproduced `xpm` traversal issue affects the host packaging utility, not the guest's filesystem capability boundary. The two xsh findings are command-validation defects, not demonstrated kernel Consent violations.

## Findings

### 1. Process exit may wake a waiter through a freed thread pointer

**Severity:** High<br>
**Confidence:** High<br>
**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `ba3570b`<br>
**Locations:** `kernel/src/process.rs:66-78, 104-138`; `kernel/src/thread.rs:248-260`

`Process::exit` takes the waiter pointers out of `State.waiters` while holding the process lock, then releases that lock before iterating the detached vector and calling `thread::wake`. A concurrent job-kill wake can let a waiting thread leave `Process::wait` and be reaped. Its kill cleanup removes a pointer only from the shared `State.waiters` vector; after `mem::take`, it cannot remove a pointer already moved into `Process::exit`'s local vector. `reap` frees the `Thread` record, after which the exit path can still dereference the stale pointer. The comments at `process.rs:76-78` assume the state lock serializes the wake, but the lock is released before the wake loop runs.

**Trigger:** On separate CPUs, have a thread block in `SYS_WAIT`; let the target exit and detach the waiters; then kill the waiter's job before the target's exit loop reaches that waiter's pointer. The waiter can return and be reaped before the target calls `thread::wake`.

**Impact:** Kernel use-after-free, with potential memory corruption or system halt. The interleaving is source-derived and was not reproduced at runtime.

**Recommendation:** Keep each waiter alive through notification using a lifetime pin/refcount or stable wait token, or use a lock-protected notification protocol that prevents reaping until the detached wake is complete. Add a deterministic race test covering exit, kill, wake, and reap.

**Remediation (`ba3570b`):** `Process::exit` now holds the state lock across the
whole waiter wake loop instead of detaching the pointers first, so a concurrent
job kill cannot reap a waiter between the detach and its `thread::wake`. This is
the same lock order (`process.state` then `thread::BLOCKED`) that
`Job::wake_members` already uses, so it does not invert. `make test` and
`make test ACCEL=tcg` pass. The deterministic exit/kill/wake/reap race test is
still missing.

### 2. Capability revocation can race a validated user-buffer copy

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `ed4a20d`<br>
**Severity:** Medium<br>
**Confidence:** High<br>
**Locations:** `kernel/src/user.rs:61-90, 95-121`; `kernel/src/domain.rs:885-911, 1316-1338`; `kernel/src/arch/x86_64/interrupts.rs:200-246`

`copy_from_user` and `copy_to_user` validate mappings first and then use raw pointer-copy operations. Disabling interrupts around the copy prevents local interrupt scheduling but does not pin the mapping or serialize against a revocation initiated by another CPU/domain. Revocation removes the PTEs through `prune_revoked_mappings`. If that removal lands after validation but before a page is accessed by the copy, the supervisor-mode copy can fault; the kernel's non-user fault path is fatal rather than returning `EFAULT`.

**Trigger:** On SMP, a domain performs a syscall that copies a buffer from/to a shared memory-object mapping while another authorized holder concurrently revokes the mapping lineage. The critical ordering is successful validation followed by PTE removal before the copy accesses a not-present-in-TLB page. This interleaving was not executed.

**Impact:** A peer with the relevant revocation authority can cause a conditional kernel-wide denial of service by racing a recipient's syscall buffer access. No authority escalation is established.

**Recommendation:** Pin or otherwise stabilize validated mappings for the full copy and synchronize revocation/unmap with that pin, or use a fault-contained copy routine that safely reports `EFAULT`. Do not rely on local interrupt disabling to protect against remote CPUs. Add an SMP test that revokes during both copy directions.

**Remediation (`ed4a20d`):** `copy_from_user` and `copy_to_user` validate and
copy inside `with_mapped_pages`, which holds the paging lock across the whole
range check and the copy. `unmap_page_in_domain`, `prune_revoked_mappings`,
soft-quota reclaim, and `Domain::destroy` all take that lock before clearing a
PTE, so a revocation on another CPU cannot remove a page between validation
and access. A range that fails revalidation now returns `EFAULT`; the
supervisor-mode page fault is no longer reachable from this race. SMAP is
re-enabled before the lock is released. The recommended SMP
revoke-during-copy test is still missing; the evidence is the source ordering
plus the KVM and TCG boot suites.

### 3. Failed `exec` rollback can return to a partially unmapped old image

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `ed4a20d`<br>
**Severity:** Medium<br>
**Confidence:** High<br>
**Locations:** `kernel/src/elf.rs:438-455`; `kernel/src/domain.rs:793-824`; `kernel/src/sys.rs:1626-1686`

When replacement-image installation fails, `elf::exec` removes partial new mappings and calls `Domain::restore_regions(old)`. If remapping a detached old region fails, `restore_regions` unmaps any pages restored for that region, frees that region's frames, and returns `false`. `elf::exec` then returns `ENOMEM`; the syscall handler handles that as an ordinary failed `exec`, leaves the saved instruction and stack pointers unchanged, and returns to the old image even though some old regions may no longer exist.

**Trigger:** During an `exec` that has already detached the old image, force replacement installation to fail and then force page-table allocation failure while restoring one or more old regions. The source exposes this failure path; it was not fault-injected.

**Impact:** A recoverable allocation error can become a user-process fault or crash on return to old code/data/stack. It is a rollback-integrity and availability defect, not an authority escalation.

**Recommendation:** Preserve the old image until restoration is guaranteed, reserve resources needed for rollback, or terminate the process if rollback cannot restore a runnable image. Add fault injection for restore-time page-table allocation and assert that the syscall never resumes with incomplete mappings.

**Remediation (`ed4a20d`):** detach now clears only leaf entries and keeps
every page table allocated, and the partial replacement cleanup does the same.
Restoring the old image therefore writes into tables that already exist and
cannot fail for lack of a frame; the old frames are never freed before the
replacement is installed. If a concurrent revocation nevertheless makes the
restore fail, `elf::exec` returns the internal `EROLLBACK` code and the syscall
kills the process with a fault status instead of returning to a partial image.
On success the empty old tables are pruned without touching leaves the new
image reuses, so repeated exec does not accumulate table frames. The
recommended fault-injection test is still missing; KVM and TCG boot the exec
probe and assert that the domain charge equals its owned frames afterwards.

### 4. `xpm pack` can traverse a concurrently substituted directory symlink

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `ed4a20d`<br>
**Severity:** Low<br>
**Confidence:** High<br>
**Location:** `tools/xpm/src/main.rs:906-959`

`collect_tree` calls `symlink_metadata` and rejects symlinks, but then recursively reopens a directory by pathname with `fs::read_dir` (and reads files later by pathname). The check and the later open are not bound to the same inode. A concurrent local writer with permission to mutate the package tree can replace a checked subdirectory with a symlink before recursion. Because `strip_prefix` is lexical, it does not prove that the opened directory remains under the selected package root.

**Trigger:** While `xpm pack` walks a package tree writable by another local process, replace a child directory with a symlink to an outside directory between metadata validation and recursive `read_dir`.

**Impact:** Files outside the intended package tree can be included in a bundle. In a bounded test against the unmodified xpm executable, replacing the checked child directory with a symlink caused the outside canary to appear as `subdir/sentinel.txt` in the resulting package.

**Recommendation:** Traverse using already-open directory handles and no-follow semantics, binding validation and enumeration to the same inode; otherwise detect inode/type changes before recursion and file reads. Add a race-oriented test that verifies outside files are never collected.

**Remediation (`ed4a20d`):** `collect_bundle` opens the package root as a
`DirHandle` and walks it through `/proc/self/fd/N` on Linux, so children are
resolved against the open inode rather than a fresh pathname lookup. Each
subdirectory is opened with `O_NOFOLLOW | O_DIRECTORY` and the handle that is
recursed into is the object whose type was checked. The manifest is read
through the same root handle. Other Unix hosts keep a path fallback and the
documented check-then-open window. The recommended race test has not been
added; the host-side xpm suite and a manual symlink-substitution check are the
available evidence.

### 5. x2APIC inventory is accepted by an xAPIC-only implementation

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `ed4a20d`<br>
**Severity:** Low<br>
**Confidence:** High<br>
**Locations:** `kernel/src/acpi.rs:441-460`; `kernel/src/arch/x86_64/apic.rs:56-93, 160-180`

The MADT parser records enabled Local x2APIC entries, including 32-bit APIC IDs. The APIC driver accesses registers through the xAPIC MMIO page and writes destinations into the 8-bit xAPIC ICR destination field (`dest << 24`). Initialization checks/sets the APIC global-enable bit but does not detect or switch out of x2APIC mode. The repository's prior audit explicitly left this hypothesis unpromoted; this review reports the concrete mode/ID mismatch as a low-severity compatibility/availability issue, not as a privilege or isolation break.

**Trigger:** Boot with x2APIC enabled, or an enabled MADT x2APIC processor entry whose APIC ID exceeds 255. APIC register access or IPI destination delivery can be invalid or truncated under the xAPIC path.

**Impact:** Timer/IPI delivery or AP startup may fail on an affected configuration, reducing availability or preventing boot. This was not tested on hardware or an x2APIC-configured emulator.

**Recommendation:** Implement mode-aware x2APIC access and full-width destination IDs, or explicitly detect and reject unsupported x2APIC mode/IDs before publishing those CPUs as usable.

**Remediation (`ed4a20d`):** `apic::bind_xapic` clears the x2APIC mode bit in
the APIC base MSR and sets enable on the BSP and on each AP before the first
MMIO access, pinning the driver to the xAPIC interface it implements.
`send_ipi` refuses a destination wider than the 8-bit xAPIC field instead of
truncating it. `acpi::parse_madt` no longer publishes an enabled processor
whose APIC ID does not fit that field, so a wide-ID-only configuration boots
with a smaller CPU set rather than sending IPIs to the wrong CPU. The
recommended mode-aware x2APIC path is not implemented; hardware and
x2APIC-configured emulator validation remains outstanding.

### 6. SMP startup can panic when the global thread limit is reached

**Status at `8ee63df`:** Fixed by PR #8 (ADR-0059); the underlying capacity limit remains<br>
**Severity:** Medium (fixed at `8ee63df`)<br>
**Confidence:** High<br>
**Locations:** `kernel/src/thread.rs:34, 46, 159-193, 424-484`; `kernel/src/irq.rs:296-301`; `kernel/src/main.rs:487`

At the original review commit, the kernel limited all live threads to 40, including per-CPU idle and worker threads. `try_spawn_on_process` returned `None` at the limit or when stack allocation failed, and the kernel-only `spawn` wrapper converted either failure into a panic. The boot self-test later called this wrapper to create the `irq-wait` thread.

Under x86_64 QEMU TCG with 512 MiB, the unmodified test worktree panicked during six- and eight-vCPU runs. An instrumented eight-vCPU run identified the failed spawn as `irq-wait` on CPU 0 with 40 live threads. The same six- and eight-vCPU tests passed after raising the limit to 64 only in the disposable test worktree. Earlier four-vCPU stress runs passed. This isolates a live-thread-capacity failure rather than a low-memory failure.

On current `master`, `MAX_THREADS` is 48 with an 8-slot kernel-reserved band (`RESERVED_THREADS`), ring-3 spawns stop at `USER_THREAD_LIMIT` 40, and the boot `spawn` wrapper no longer panics: a refusal prints `thread: spawn refused (<name>)` and returns a null pointer. An eight-vCPU, 512-MiB TCG boot of `8ee63df` brought all eight CPUs online without a panic, so the earlier panic is gone. `MAX_CPUS` is 8, so this is a supported configuration.

The capacity limit itself still binds, so the fix converts a panic into a reported refusal rather than adding headroom. In a six-vCPU TCG boot the kernel printed `xero: alive` without a panic but refused `ipc-drain`, `irq-wait`, and `irq-fire`, and reported `irq`, `ipc (blocking)`, `caps`, and `shell` failures. In an eight-vCPU boot it refused `ipc-block`, `ipc-drain`, `irq-wait`, `irq-fire`, and `monitor`, and the suite did not reach its final checks within the 300-second budget. Both are availability degradation on supported vCPU counts: the boot survives, but probes lose admission and the suite no longer passes. This is not a panic or an isolation break, and the exact set of refused probes varied between runs.

**Impact:** At `6adac48`, a supported SMP configuration could panic during boot instead of reporting or recovering from thread-admission failure. At `8ee63df` it boots but loses boot-probe coverage when the pool is exhausted. The reproduction exercised built-in test threads; it does not establish that an unprivileged user can trigger the same exhaustion in normal operation.

**Recommendation (partly addressed):** The fallible-spawn and reserved-band changes are in place. The remaining action is to size the pool for the supported vCPU maximum (or make boot probes defer/retry) so an eight-vCPU boot runs the full suite, and to add a six- or eight-vCPU regression target that asserts both no panic and the presence of the boot markers.

### 7. xsh dispatches a truncated command after reporting too many arguments

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `a3f742f`<br>
**Severity:** Low<br>
**Confidence:** High<br>
**Location:** `user/xsh/src/main.rs:291-308`

When a script line exceeds `MAX_ARGS`, `run_script` prints `xsh: too many arguments` and sets status 2, but then dispatches the tokens accumulated before the overflow. A test line containing `run child alpha beta gamma delta epsilon zeta eta` printed the error and still spawned `child` with the truncated argument vector `child alpha beta gamma delta epsilon zeta`. The shell probe then failed because the shell exited nonzero.

**Impact:** A malformed or over-limit command can still perform its prefix action. For `run`, the child runs with the shell's existing directory handle and truncated arguments. No capability escalation was observed, so this is not a demonstrated kernel Consent violation.

**Recommendation:** Skip dispatch for the line as soon as token overflow is detected, and preserve the error status while continuing or stopping according to the shell's documented script policy.

**Remediation (`a3f742f`):** `run_script` now sets an overflow flag and skips
dispatch for the whole line, so the truncated prefix never runs. The shell probe
and both boot paths pass.

### 8. xsh rejects a script whose length equals `SCRIPT_MAX`

**Status at `8ee63df`:** Open (source-derived); fixed on `master` by `a3f742f`<br>
**Severity:** Low<br>
**Confidence:** High<br>
**Location:** `user/xsh/src/main.rs:256-281`

`run_script` checks `len == SCRIPT_MAX` before issuing the next read that would discover EOF. A 2047-byte script executed successfully. A 2048-byte script containing the same commands and harmless padding was rejected as `xsh: script: too long` before any command ran.

**Impact:** The effective maximum is one byte below the declared 2048-byte limit. This is a boundary-handling defect, not a demonstrated Three Orders violation.

**Recommendation:** When the buffer reaches its limit, probe for EOF without writing past the buffer; reject only if another byte exists.

**Remediation (`a3f742f`):** at `SCRIPT_MAX` the reader issues a one-byte read
into a scratch buffer: EOF (`Ok(0)`) accepts the script, any byte rejects it as
too long, and an error fails closed. `make test` and `make test ACCEL=tcg`
cover the shell probe.

## Remediation after this report

Eight findings are fixed on `master` after the report:

| Finding | Fix | Commit | Verification |
|---|---|---|---|
| 1. Waiter use-after-free on process exit | `Process::exit` holds the state lock across the wake loop | `ba3570b` | `make test`, `make test ACCEL=tcg` |
| 2. Revocation/user-copy race | user copies run under the paging lock via `with_mapped_pages`; failed revalidation returns `EFAULT` | `ed4a20d` | KVM + TCG boot; SMP revoke-during-copy test still missing |
| 3. Failed `exec` rollback | allocation-free restore keeps detached tables; unrecoverable restore returns `EROLLBACK` and kills the process; empty old tables pruned on success | `ed4a20d` | KVM + TCG exec probe, charge equals owned frames; fault injection still missing |
| 4. `xpm pack` symlink race | traversal bound to open directory handles via `/proc/self/fd` and `O_NOFOLLOW\|O_DIRECTORY` on Linux | `ed4a20d` | host xpm suite; race test still missing |
| 5. x2APIC mode/ID mismatch | xAPIC mode pinned in the APIC base MSR; wide destination IDs refused; wide-ID processors not published | `ed4a20d` | KVM + TCG boot; hardware/x2APIC matrix still missing |
| 6. SMP thread-cap panic | Reserved thread band, fallible spawns, reported refusal (ADR-0059, ADR-0060) | PR #8 | six- and eight-vCPU boots |
| 7. Truncated over-argument line runs | whole-line rejection on token overflow | `a3f742f` | shell probe, KVM + TCG |
| 8. Script exactly `SCRIPT_MAX` rejected | one-byte EOF probe at the limit | `a3f742f` | shell probe, KVM + TCG |

The test-harness `|| true` also remains; `make test` still asserts required
marker lines, so the `PASS` line only proves the markers appeared, not the QEMU
exit status.

M9 filesystem work also landed after this report (T6 server and Phase C
syscalls 31–34, plus empty-directory create/remove and bounded node counts) in
`d6c6fc6`; it is described in ADR-0058, ADR-0061, and
[`MILESTONES.md`](MILESTONES.md) rather than here.

## Test-harness issue (not a guest security finding)

**Severity:** Low<br>
**Location:** `Makefile:122` (QEMU invocation in the `test` target)

The test recipe appends `|| true` to the timed QEMU invocation, discarding both the expected timeout status and any unexpected QEMU failure status. Subsequent checks verify required output markers, but QEMU can still terminate abnormally after the final marker and the recipe can print `PASS`.

**Recommendation:** Capture the exit status, accept only the expected timeout result (or a deliberately defined clean exit), and fail on other statuses. Add a test that forces QEMU to exit nonzero after emitting all required markers.

## Verification performed

- `PATH=/tmp/xero-cross/bin:$PATH make test ACCEL=tcg` — **PASS** on the ARM64 sandbox using x86_64 cross-compilers/binutils and QEMU TCG. The guest printed the expected boot, memory, paging, SMP, IRQ, IOMMU/DMA, filesystem, ELF/exec, IPC, signals, and userland markers; the recipe printed `PASS: xero booted ...`. QEMU was stopped by the test's 30-second timeout as designed. Because the recipe currently suppresses QEMU status, the marker-based PASS is not proof that no abnormal exit occurred after the last marker; see the harness issue above.
- Five repeated four-vCPU TCG stress boots reached the guest test PASS marker and showed no `xero: PANIC` marker. The five runs used the disposable test worktree's 12-second timeout.
- A separate four-vCPU TCG boot passed the complete test suite with 64 MiB assigned to QEMU; the guest reported 63 MiB total and 60 MiB free.
- In the disposable worktree, a ring-3 `SYS_OPEN` call with a null path pointer and length 1 returned `EFAULT`; the extended filesystem probe then completed normally. The complete four-vCPU, 64-MiB guest suite passed.
- The existing job probe was changed only in the disposable worktree so the frozen-child and spinning-child waits used 250-ms timeouts. The frozen child and all six fork-bomb children returned the expected kill status, and the complete suite passed. These per-child waits do not measure total job resource reclaim against a single 250-ms deadline.
- An over-limit xsh script printed `xsh: too many arguments` and nevertheless ran the child with seven received arguments, proving that `run_script` dispatches the truncated prefix after overflow.
- Boundary scripts of 2047 and 2048 bytes were tested. The 2047-byte case passed the shell integration probe; the 2048-byte case printed `xsh: script: too long` and did not execute the script. The latter run failed the normal shell-success marker as expected for this negative test.
- The unmodified kernel at `6adac48` panicked in six- and eight-vCPU TCG runs with 512 MiB. A temporary diagnostic print in the eight-vCPU run reported `THREAD SPAWN FAIL: name=irq-wait cpu=0 live=40`. In the disposable worktree only, increasing `MAX_THREADS` from 40 to 64 let the six- and eight-vCPU tests pass. The temporary instrumentation and Makefile changes were not included in this report branch.
- Rechecked on current `master` (`8ee63df`) after the rebase: `make build` was clean and `make test` passed on the two-vCPU target. A six-vCPU, 512-MiB TCG boot printed `xero: alive` without a panic but refused `ipc-drain`, `irq-wait`, and `irq-fire`, with `irq`, `ipc (blocking)`, `caps`, and `shell` failures. An eight-vCPU, 512-MiB TCG boot brought all eight CPUs online without a panic but refused `ipc-block`, `ipc-drain`, `irq-wait`, `irq-fire`, and `monitor`, and did not reach the final checks within the 300-second budget. This confirms the panic is fixed and shows the pool ceiling still drops boot probes at six and eight vCPUs.
- A bounded race run against the freshly built, unmodified xpm executable made 20,159 atomic directory/symlink exchanges in a temporary package tree. One of 167 pack attempts produced a bundle containing the outside canary as `subdir/sentinel.txt`; the other 166 attempts rejected the symlink state. A separate test-only pause at the check/open boundary also reproduced the traversal. All fixtures and instrumentation stayed under `/tmp`.
- `RUSTUP_TOOLCHAIN=nightly-aarch64-unknown-linux-gnu cargo test --offline --target aarch64-unknown-linux-gnu --manifest-path /home/ubuntu/xeroOS/tools/xpm/Cargo.toml` (run from `/tmp` to avoid the kernel custom-target Cargo config) — **19 passed, 0 failed**.
- `git diff --check` — passed; the working tree was clean before adding this report.

The x86_64 guest was run under emulation; this does not establish behavior on physical hardware or prove timing-sensitive races. The runs did not include deterministic allocator-failure injection, process-wait or revocation race reproducers, sanitizer runs, or destructive host tests.

## Coverage and limitations

The source review covered the repository's boot path and build configuration; x86_64 architecture/interrupt/APIC/SMP/time; frame allocation, paging, heap and address spaces; process/thread/job lifecycle; capabilities, IPC, synchronization and user pointers; PCI, device grants, IRQ routing, IOMMU and DMA; filesystem/mount/descriptor paths; ELF loading and `exec`; signals and syscall-return boundaries; userland libraries/shell/probes; and the host-side `xpm` implementation. Active tests now include xsh over-argument and script-size boundaries, a malformed filesystem pointer, per-child kill waits, existing filesystem containment/read-only/shared-cursor probes, and earlier SMP and xpm race tests. Project guidance and relevant architecture/ADR material were used to interpret intended invariants.

The process-wait, user-copy/revocation, and `exec` rollback triggers remain source-derived and were not reproduced. The xpm directory-replacement race and two xsh defects were reproduced; the thread-cap panic was reproduced at `6adac48` and is fixed at `8ee63df`; the APIC finding needs configuration-specific validation. The guest kill test checked process status within per-process timeout windows, not complete resource reclaim under a shared 250-ms deadline. No physical hardware/firmware matrix, exhaustive fuzzing, deterministic allocator-failure injection, sanitizer run, or formal proof was performed. A clean test run cannot rule out defects outside the exercised path.
