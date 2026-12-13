# xeroOS security audit — 2026-12-13

**Repository:** `Tolu23456/XeroOs`<br>
**Reviewed commit:** `6adac48` (`origin/master`)<br>
**Review branch:** `security/audit-2026-12-13`<br>
**Method:** read-only source review across boot/build, x86_64 architecture, memory/address spaces, process/thread/job lifecycle, capabilities/IPC/user pointers, devices/IOMMU/DMA, filesystem, ELF/exec, signals/syscall boundaries, userland, and `tools/xpm`; project-defined integration and unit tests were run in isolated emulation/host-test configurations.<br>
**Changes to OS source:** none. This branch adds only this report.

## Executive summary

The review identified **five source-level security/robustness candidates**, including a reproduced SMP thread-cap panic and a reproduced `xpm` directory-replacement race, plus **one test-harness defect**. The most serious source-level candidate is a process-exit/waiter lifetime race that can make the kernel wake a freed thread record. Two other kernel candidates involve a user-memory copy racing remote capability revocation and a failed `exec` rollback returning to a partially unmapped old image. The APIC implementation accepts ACPI x2APIC entries while its local-APIC access path is xAPIC-only, which can prevent operation on affected hardware/configurations.

The process-wait, user-copy/revocation, `exec` rollback, and x2APIC candidates remain source-derived. The SMP panic and `xpm` traversal race were reproduced; their test conditions are recorded below. No exploit payload, malicious firmware, process-wait race harness, user-copy/revocation race, or `exec` rollback fault injection was run. Severity is triage, not a claim of demonstrated exploitation. The test-harness issue is not a guest vulnerability and is listed separately.

The checkout also contains a security audit dated 2026-12-12 documenting earlier issues and their reported remediation. Those older findings are not repeated here unless a distinct current-source issue was found.

## Findings

### 1. Process exit may wake a waiter through a freed thread pointer

**Severity:** High<br>
**Confidence:** High<br>
**Locations:** `kernel/src/process.rs:76-88, 118-125`; `kernel/src/thread.rs:189-205`

`Process::exit` takes the waiter pointers out of `State.waiters` while holding the process lock, then releases that lock before iterating the detached vector and calling `thread::wake`. A concurrent job-kill wake can let a waiting thread leave `Process::wait` and be reaped. Its kill cleanup can only remove a pointer from the shared `State.waiters` vector; it cannot remove a pointer already moved into `Process::exit`'s local vector. `reap` frees the `Thread` record, after which the exit path can still dereference the stale pointer.

**Trigger:** On separate CPUs, have a thread block in `SYS_WAIT`; let the target exit and detach the waiters; then kill the waiter's job before the target's exit loop reaches that waiter's pointer. The waiter can return and be reaped before the target calls `thread::wake`.

**Impact:** Kernel use-after-free, with potential memory corruption or system halt. The interleaving is source-derived and was not reproduced at runtime.

**Recommendation:** Keep each waiter alive through notification using a lifetime pin/refcount or stable wait token, or use a lock-protected notification protocol that prevents reaping until the detached wake is complete. Add a deterministic race test covering exit, kill, wake, and reap.

### 2. Capability revocation can race a validated user-buffer copy

**Severity:** Medium<br>
**Confidence:** High<br>
**Locations:** `kernel/src/user.rs:61-88, 95-119`; `kernel/src/domain.rs:885-907, 1320-1338`; `kernel/src/arch/x86_64/interrupts.rs:200-245`

`copy_from_user` and `copy_to_user` validate mappings first and then use raw pointer-copy operations. Disabling interrupts around the copy prevents local interrupt scheduling but does not pin the mapping or serialize against a revocation initiated by another CPU/domain. Revocation removes the PTEs through `prune_revoked_mappings`. If that removal lands after validation but before a page is accessed by the copy, the supervisor-mode copy can fault; the kernel's non-user fault path is fatal rather than returning `EFAULT`.

**Trigger:** On SMP, a domain performs a syscall that copies a buffer from/to a shared memory-object mapping while another authorized holder concurrently revokes the mapping lineage. The critical ordering is successful validation followed by PTE removal before the copy accesses a not-present-in-TLB page. This interleaving was not executed.

**Impact:** A peer with the relevant revocation authority can cause a conditional kernel-wide denial of service by racing a recipient's syscall buffer access. No authority escalation is established.

**Recommendation:** Pin or otherwise stabilize validated mappings for the full copy and synchronize revocation/unmap with that pin, or use a fault-contained copy routine that safely reports `EFAULT`. Do not rely on local interrupt disabling to protect against remote CPUs. Add an SMP test that revokes during both copy directions.

### 3. Failed `exec` rollback can return to a partially unmapped old image

**Severity:** Medium<br>
**Confidence:** High<br>
**Locations:** `kernel/src/elf.rs:438-451`; `kernel/src/domain.rs:793-824`; `kernel/src/sys.rs:1647-1685`

When replacement-image installation fails, `elf::exec` removes partial new mappings and calls `Domain::restore_regions(old)`. If remapping a detached old region fails, `restore_regions` unmaps any pages restored for that region, frees that region's frames, and returns `false`. `elf::exec` then returns `ENOMEM`; the syscall handler handles that as an ordinary failed `exec`, leaves the saved instruction and stack pointers unchanged, and returns to the old image even though some old regions may no longer exist.

**Trigger:** During an `exec` that has already detached the old image, force replacement installation to fail and then force page-table allocation failure while restoring one or more old regions. The source exposes this failure path; it was not fault-injected.

**Impact:** A recoverable allocation error can become a user-process fault or crash on return to old code/data/stack. It is a rollback-integrity and availability defect, not an authority escalation.

**Recommendation:** Preserve the old image until restoration is guaranteed, reserve resources needed for rollback, or terminate the process if rollback cannot restore a runnable image. Add fault injection for restore-time page-table allocation and assert that the syscall never resumes with incomplete mappings.

### 4. `xpm pack` can traverse a concurrently substituted directory symlink

**Severity:** Low<br>
**Confidence:** High<br>
**Location:** `tools/xpm/src/main.rs:913-950`

`collect_tree` calls `symlink_metadata` and rejects symlinks, but then recursively reopens a directory by pathname with `fs::read_dir` (and reads files later by pathname). The check and the later open are not bound to the same inode. A concurrent local writer with permission to mutate the package tree can replace a checked subdirectory with a symlink before recursion. Because `strip_prefix` is lexical, it does not prove that the opened directory remains under the selected package root.

**Trigger:** While `xpm pack` walks a package tree writable by another local process, replace a child directory with a symlink to an outside directory between metadata validation and recursive `read_dir`.

**Impact:** Files outside the intended package tree can be included in a bundle. In a bounded test against the unmodified xpm executable, replacing the checked child directory with a symlink caused the outside canary to appear as `subdir/sentinel.txt` in the resulting package.

**Recommendation:** Traverse using already-open directory handles and no-follow semantics, binding validation and enumeration to the same inode; otherwise detect inode/type changes before recursion and file reads. Add a race-oriented test that verifies outside files are never collected.

### 5. x2APIC inventory is accepted by an xAPIC-only implementation

**Severity:** Low<br>
**Confidence:** High<br>
**Locations:** `kernel/src/acpi.rs:442-459`; `kernel/src/arch/x86_64/apic.rs:56-63, 76-93, 160-180`

The MADT parser records enabled Local x2APIC entries, including 32-bit APIC IDs. The APIC driver accesses registers through the xAPIC MMIO page and writes destinations into the 8-bit xAPIC ICR destination field (`dest << 24`). Initialization checks/sets the APIC global-enable bit but does not detect or switch out of x2APIC mode. The repository's prior audit explicitly left this hypothesis unpromoted; this review reports the concrete mode/ID mismatch as a low-severity compatibility/availability issue, not as a privilege or isolation break.

**Trigger:** Boot with x2APIC enabled, or an enabled MADT x2APIC processor entry whose APIC ID exceeds 255. APIC register access or IPI destination delivery can be invalid or truncated under the xAPIC path.

**Impact:** Timer/IPI delivery or AP startup may fail on an affected configuration, reducing availability or preventing boot. This was not tested on hardware or an x2APIC-configured emulator.

**Recommendation:** Implement mode-aware x2APIC access and full-width destination IDs, or explicitly detect and reject unsupported x2APIC mode/IDs before publishing those CPUs as usable.

### 6. SMP startup can panic when the global thread limit is reached

**Severity:** Medium<br>
**Confidence:** High<br>
**Locations:** `kernel/src/thread.rs:27-34, 143-177, 370-380`; `kernel/src/irq.rs:290-299`; `kernel/src/main.rs:485`

The kernel limits all live threads to 40, including per-CPU idle and worker threads. `try_spawn_on_process` returns `None` at the limit or when stack allocation fails. The kernel-only `spawn` wrapper converts either failure into a panic. The boot self-test later calls this wrapper to create the `irq-wait` thread.

Under x86_64 QEMU TCG with 512 MiB, the unmodified test worktree panicked during six- and eight-vCPU runs. An instrumented eight-vCPU run identified the failed spawn as `irq-wait` on CPU 0 with 40 live threads. The same six- and eight-vCPU tests passed after raising the limit to 64 only in the disposable test worktree. Earlier four-vCPU stress runs passed. This isolates a live-thread-capacity failure rather than a low-memory failure.

**Impact:** A supported SMP configuration can panic during boot instead of reporting or recovering from thread-admission failure. The reproduction exercised built-in test threads and does not establish that an unprivileged user can trigger the same panic in normal operation.

**Recommendation:** Make kernel-thread creation fallible at call sites that can exhaust the cap, reserve admission for essential kernel work, or size the cap to account for per-CPU baseline threads and startup workloads. Add a six- or eight-vCPU regression test that proves boot does not panic at the configured limit.

## Test-harness issue (not a guest security finding)

**Severity:** Low<br>
**Location:** `Makefile:117` (QEMU invocation in the `test` target)

The test recipe appends `|| true` to the timed QEMU invocation, discarding both the expected timeout status and any unexpected QEMU failure status. Subsequent checks verify required output markers, but QEMU can still terminate abnormally after the final marker and the recipe can print `PASS`.

**Recommendation:** Capture the exit status, accept only the expected timeout result (or a deliberately defined clean exit), and fail on other statuses. Add a test that forces QEMU to exit nonzero after emitting all required markers.

## Verification performed

- `PATH=/tmp/xero-cross/bin:$PATH make test ACCEL=tcg` — **PASS** on the ARM64 sandbox using x86_64 cross-compilers/binutils and QEMU TCG. The guest printed the expected boot, memory, paging, SMP, IRQ, IOMMU/DMA, filesystem, ELF/exec, IPC, signals, and userland markers; the recipe printed `PASS: xero booted ...`. QEMU was stopped by the test's 30-second timeout as designed. Because the recipe currently suppresses QEMU status, the marker-based PASS is not proof that no abnormal exit occurred after the last marker; see the harness issue above.
- Five repeated four-vCPU TCG stress boots reached the guest test PASS marker and showed no `xero: PANIC` marker. The five runs used the disposable test worktree's 12-second timeout.
- A separate four-vCPU TCG boot passed the complete test suite with 64 MiB assigned to QEMU; the guest reported 63 MiB total and 60 MiB free.
- The unmodified kernel panicked in six- and eight-vCPU TCG runs with 512 MiB. A temporary diagnostic print in the eight-vCPU run reported `THREAD SPAWN FAIL: name=irq-wait cpu=0 live=40`. In the disposable worktree only, increasing `MAX_THREADS` from 40 to 64 let the six- and eight-vCPU tests pass. The temporary instrumentation and Makefile changes were not included in this report branch.
- A bounded race run against the freshly built, unmodified xpm executable made 20,159 atomic directory/symlink exchanges in a temporary package tree. One of 167 pack attempts produced a bundle containing the outside canary as `subdir/sentinel.txt`; the other 166 attempts rejected the symlink state. A separate test-only pause at the check/open boundary also reproduced the traversal. All fixtures and instrumentation stayed under `/tmp`.
- `RUSTUP_TOOLCHAIN=nightly-aarch64-unknown-linux-gnu cargo test --offline --target aarch64-unknown-linux-gnu --manifest-path /home/ubuntu/xeroOS/tools/xpm/Cargo.toml` (run from `/tmp` to avoid the kernel custom-target Cargo config) — **19 passed, 0 failed**.
- `git diff --check` — passed; the working tree was clean before adding this report.

The x86_64 guest was run under emulation; this does not establish behavior on physical hardware or prove timing-sensitive races. The runs did not include deterministic allocator-failure injection, process-wait or revocation race reproducers, sanitizer runs, or destructive host tests.

## Coverage and limitations

The source review covered the repository's boot path and build configuration; x86_64 architecture/interrupt/APIC/SMP/time; frame allocation, paging, heap and address spaces; process/thread/job lifecycle; capabilities, IPC, synchronization and user pointers; PCI, device grants, IRQ routing, IOMMU and DMA; filesystem/mount/descriptor paths; ELF loading and `exec`; signals and syscall-return boundaries; userland libraries/shell/probes; and the host-side `xpm` implementation. Project guidance and relevant architecture/ADR material were used to interpret intended invariants.

The process-wait, user-copy/revocation, and `exec` rollback triggers remain source-derived and were not reproduced. The thread-cap panic and xpm directory-replacement race were reproduced; the APIC finding needs configuration-specific validation. No physical hardware/firmware matrix, exhaustive fuzzing, deterministic allocator-failure injection, sanitizer run, or formal proof was performed. A clean test run cannot rule out defects outside the exercised path.
