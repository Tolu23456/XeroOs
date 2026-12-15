# xero security and Three Orders audit

**Date:** 2026-12-12  
**Repository:** `Tolu23456/XeroOs`  
**Audited base:** `9f9d18a` (`origin/master`)  
**Audit branch:** `security/three-orders-audit`  
**Method:** static, read-only review of seven repository areas, followed by source spot-checks of the principal findings.

## Executive summary

The static review identified 20 actionable candidates across job accounting, capability graph admission, interrupt and revocation lifetimes, DMA containment, filesystem accounting, package tooling, and the test harness. The most serious candidates concern an IRQ waiter use-after-free, TLB shootdown completion, unsafe DMA/IOMMU failure paths, and kernel resource exhaustion through job-tree bookkeeping.

The source paths and failure handling described below were confirmed by inspection. Concurrent races, hardware-specific preconditions, and timing consequences were not reproduced at runtime. The severity labels are triage ratings, not claims that an exploit was demonstrated.

No suspicious backdoor behavior was confirmed in the inspected files. `prototype/` and `tools/visual/` were excluded by repository instructions. The review did not run a build, boot, QEMU test, stress test, or hardware test.

The user changed the requested deliverable to a Markdown report and commit. This
report is the original static snapshot. Remediation was applied in the follow-up
`security/audit-fixes` commits (`fdc9c17`, `d2b5cb3`) and the per-job tmpfs
increment (ADR-0057); see [Remediation status](#remediation-status).

## Standards used

ADR-0002 defines the orders as:

1. **Yield:** nothing may refuse to be stopped or detached. Full reclaim must complete within 250 ms.
2. **Bound:** nothing may take more than its share.
3. **Consent:** nothing may touch what it was not given.

Severity is High, Medium, or Low. A finding marked High can have a conditional runtime trigger that was not exercised; the report states that condition separately.

## Findings at a glance

| # | Severity | Order | Finding | Location |
|---:|---|---|---|---|
| 1 | High | I, III | IRQ dispatch dereferences detached waiter pointers after releasing their lifetime protection | `kernel/src/irq.rs:191-198`; `kernel/src/thread.rs:194-211` |
| 2 | High | I, III | TLB shootdown timeout can return before remote CPUs flush revoked mappings | `kernel/src/smp.rs:216-238`; `kernel/src/domain.rs:759-781, 1102-1114` |
| 3 | High | III, II | TLB ACK counter can credit an earlier overlapping shootdown | `kernel/src/arch/x86_64/apic.rs:106-118`; `kernel/src/arch/x86_64/interrupts.rs:155-161` |
| 4 | High | III | PCI bus mastering is not cleared for every function before IOMMU setup | `kernel/src/pci.rs:341-358, 767-770`; `kernel/src/main.rs:91-96` |
| 5 | High | III | Partial IOMMU enable failure can free tables hardware may still reference | `kernel/src/iommu.rs:154-175, 418-421` |
| 6 | High | III | DMA attach ignores invalidation failures and may enable the device | `kernel/src/iommu.rs:514-543`; `kernel/src/device.rs:62-67` |
| 7 | High | II | Dropped child jobs leave unbounded weak entries in the job tree | `kernel/src/job.rs:359-366, 419-421`; `kernel/src/sys.rs:1534-1559` |
| 8 | Medium–High | II | Child resource ceilings are copied without reserving aggregate parent capacity | `kernel/src/job.rs:333-349, 369-388`; `kernel/src/domain.rs:874-885` |
| 9 | Medium | II | Concurrent strong-edge checks can race capability edge insertion | `kernel/src/sys.rs:1150-1177, 1258-1284`; `kernel/src/cap.rs:328-369, 397-429` |
| 10 | Medium | I, II | Job kill allocates while traversing descendants | `kernel/src/job.rs:390-397, 419-421` |
| 11 | Medium | I, II | Timer timeout processing allocates in interrupt context | `kernel/src/thread.rs:454-512`; `kernel/src/time.rs:54-61` |
| 12 | Medium | III | Failed partial DMA-map rollback releases an IOVA even if invalidation fails | `kernel/src/iommu.rs:590-600, 643-663` |
| 13 | Medium | II | DMA mapping metadata has no per-job quota and uses infallible allocations | `kernel/src/iommu.rs:549-573, 603-609, 705-718` |
| 14 | Medium | I | DMA revocation polls without a 250 ms deadline or cancellation | `kernel/src/cap.rs:806-817`; `kernel/src/iommu.rs:221-275, 779-823` |
| 15 | Medium | II | Tmpfs capacity is global rather than charged to consuming jobs | `kernel/src/fs.rs:39-66, 305-329` |
| 16 | Medium | Open-description atomicity | Failed-read rollback can rewind a delegated reader's successful progress | `kernel/src/sys.rs:1842-1874`; `kernel/src/fs.rs:360-374` |
| 17 | Medium | II | `xpm pack` reads package inputs fully before checking declared size caps | `tools/xpm/src/main.rs:674-692, 719-780` |
| 18 | Medium | III | `xpm store gc` can follow a symlinked `objects` directory and remove outside files | `tools/xpm/src/main.rs:206-250, 594-605` |
| 19 | Medium | III | A dangling output symlink bypasses `xpm pack`'s refusal check | `tools/xpm/src/main.rs:93-115` |
| 20 | Low | I | Virtio-console test peer may outlive failed or timed-out QEMU | `Makefile:109-115`; `scripts/virtio-console-peer.sh:36-42` |

## Kernel lifecycle and memory findings

### 1. IRQ dispatch can dereference a reaped waiter

**Evidence:** `irq::dispatch` detaches raw `*mut Thread` pointers from `line.waiters` with `mem::take`, drops the list lock, and then calls `thread::wake` on those pointers. A concurrent kill can wake a waiter; the waiter can finish its syscall and be reaped before dispatch reaches its pointer. The list lock no longer protects the detached pointers after the block at lines 191–194.

**Trigger and impact:** On SMP, an IRQ dispatch races job kill and thread reaping. Dispatch may dereference a freed thread record, causing use-after-free, memory corruption, or a kernel halt. This violates Yield and Consent.

**Recommended fix:** Keep each waiter alive through the wake, using a lifetime pin/reference or a protocol that prevents syscall cleanup and reaping until dispatch has finished. Add a deterministic race test covering detach, kill/wake, and reap.

**Coverage:** Existing tests prove ordinary IRQ delivery and a synthetic wake. No inspected test covers the kill/reap interleaving.

### 2. TLB shootdown timeout can report revocation complete early

**Evidence:** `smp::tlb_shootdown` returns after a one-second timeout without confirming all remote acknowledgements. `domain::revoke_mappings` treats the call as complete. `prune_revoked_mappings` unmaps each mapping and drops its backing reference before the shootdown.

**Trigger and impact:** A remote CPU does not handle the TLB IPI before timeout, such as while stalled or with interrupts masked. It may retain a stale translation after the backing frame is eligible for reuse. The wait can also exceed the 250 ms Yield deadline. This violates Consent and Yield.

**Recommended fix:** Make shootdown completion explicit and generation-specific. Do not release backing frames until all CPUs that could hold the address space confirm the flush. On timeout, retain/quarantine the affected mappings and address-space state, and define a bounded failure path. Test missing, delayed, and overlapping acknowledgements, including kill during revoke.

**Coverage:** Ordinary revocation probes cover successful paths. No test injects a missing acknowledgement or measures the kill deadline.

### 3. Concurrent TLB shootdowns share an untagged ACK counter

**Evidence:** Every broadcast resets one global ACK counter. The interrupt handler reloads CR3 and increments that counter without identifying which broadcast it acknowledges. There is no serialization or generation check.

**Trigger and impact:** Two CPUs initiate shootdowns close together. A delayed acknowledgement from the earlier broadcast can be counted by the later caller before every CPU has flushed the later page-table change. This can expose a stale mapping after revocation and violates Consent.

**Recommended fix:** Serialize shootdown requests or use per-CPU, generation-tagged acknowledgements. A CPU must publish acknowledgement for a generation only after reloading CR3 for that generation. Add a controlled overlapping-IPI test.

### 4. Timer timeout handling allocates in interrupt context

**Evidence:** `check_timeouts` allocates a `Vec` and pushes expired thread pointers during each timer tick. Allocation failure reaches the kernel allocation-error handler, which panics and halts.

**Trigger and impact:** A thread expires while the kernel heap cannot satisfy the temporary vector allocation. A normal timeout can halt the OS and affect unrelated jobs, violating Bound and Yield.

**Recommended fix:** Use fixed-capacity storage bounded by `MAX_THREADS` or preallocated per-CPU scratch storage. Test timeout wake under allocator pressure.

### 5. Job-tree child metadata grows after child drop

**Evidence:** Every successful child creation appends a `Weak<Job>` to the parent's `Vec`. Dropping the child releases the live-job and child counters, but no code removes the weak entry. `live_children` filters dead entries into a new vector and leaves the stored list unchanged. `MAX_JOBS` limits simultaneous live jobs, not lifetime create/drop cycles.

**Trigger and impact:** A process repeatedly calls `SYS_JOB_CREATE` and closes the last handle to each child. The parent's vector and traversal work grow without bound. Eventually kernel heap exhaustion can panic the kernel. This violates Bound and undermines Order I availability.

**Recommended fix:** Prune dead weak entries under the tree lock before insertion and during traversal. Bound the stored list by the live-job maximum and use fallible capacity growth. Add ring-3 create/close churn tests that assert metadata remains bounded.

**Coverage:** Existing job self-tests drop one scratch child and check its child counter. They do not check the tree list or exercise repeated create/close churn.

### 6. Child job ceilings are copied, not reserved from ancestors

**Evidence:** `Job::child` snapshots and clamps each child request against the parent's current remaining frames and threads. It reserves only a child-job slot. Descendant allocations charge the child's independent budget and do not charge the parent or ancestors. The job-budget ADR describes ceilings as aggregate.

**Trigger and impact:** A parent with a four-frame remainder can create two children, each with a four-frame ceiling, before using its own budget. Both children can independently consume their copied limits. The same amplification can recur in nested jobs. This violates Bound. Audit severity differed between Medium and High; aggregate behavior is confirmed from source, while runtime exhaustion was not tested.

**Recommended fix:** Enforce subtree-wide frame and thread accounting, or reserve each child's granted ceiling against the parent at admission and release the reservation on child teardown. Add sibling and nested-job tests for frames and threads.

### 7. Job kill may panic while collecting descendants

**Evidence:** `Job::kill` traverses with `live_children`, which collects upgraded children into a newly allocated `Vec`. The allocation-error handler panics and halts the machine.

**Trigger and impact:** Heap exhaustion coincides with killing a job that has descendants. Kill can stop the whole OS instead of stopping and reclaiming the job tree, violating Yield and Bound.

**Recommended fix:** Use an allocation-free bounded traversal sized to `MAX_JOBS` or a preallocated teardown pool. Test kill with descendants under forced low-heap conditions and measure full reclaim against 250 ms.

## Capability graph finding

### 8. Cycle checks race strong-edge insertion

**Evidence:** `SYS_SEND_CAP` and `SYS_BIND` call `cap::reaches` before taking and inserting the capability. The graph walk snapshots objects under separate locks. Namespace mutation serializes only one namespace; there is no graph-wide transaction spanning check and insertion. The endpoint path has the same check/commit gap.

**Trigger and impact:** Two CPUs concurrently add opposite edges between distinct graph objects. Both checks can observe the pre-insertion graph and both can pass. The resulting strong-reference cycle is not collected when external handles close and can consume the globally capped object slots. This violates Bound and undermines graph integrity for Consent.

**Recommended fix:** Serialize check-plus-commit for graph edge insertion, or use generation/version revalidation that prevents stale concurrent commits. For endpoint transfers, do not hold a global graph lock while a sender is parked; perform admission at the actual queue-edge commit. Test concurrent opposite namespace and endpoint edges.

**Coverage:** Existing capability tests reject cycles sequentially, including repeated attempts. They do not race opposite edge insertions.

## Device and DMA findings

### 9. PCI bus mastering is not disabled globally before IOMMU setup

**Evidence:** `size_bars` clears command bits 0–1 but preserves bit 2 (bus master). PCI discovery and BAR probing run before IOMMU initialization. Only functions later given a `DeviceGrant` are individually disabled or enabled.

**Trigger and impact:** Firmware leaves bus mastering set on a function, especially one not granted or one on a system without a usable IOMMU. That function may DMA before translation is active or remain able to DMA outside any grant. This violates Consent and can defeat Bound by corrupting kernel or other-job memory.

**Recommended fix:** Clear bus mastering on every enumerated function before BAR probing and before IOMMU setup. Keep it clear unless a verified DMA domain is attached. Cover failed or skipped remapping units and absent-IOMMU boot cases in tests.

**Coverage:** Existing QEMU probes establish normal DMA-domain behavior. The audit did not test firmware-supplied command-register state.

### 10. IOMMU enable failure may free tables still referenced by hardware

**Evidence:** `Unit::enable` can publish the root address and enable queued invalidation before a later status wait fails. `iommu::init` then frees the root and queue frames without disabling the unit or confirming it is quiescent.

**Trigger and impact:** Hardware accepts part of the enable sequence and times out on a later transition. It may still reference frames returned to the allocator, violating Consent.

**Recommended fix:** Disable translation and queued invalidation, then verify the unit is quiescent before freeing. If quiescence cannot be proven, retain the frames and keep covered devices bus-master-disabled. Fault-inject failures at each enable transition.

### 11. IOMMU attach ignores invalidation failures

**Evidence:** `DmaDomain::attach` writes a context entry, calls context and domain invalidation, discards both boolean results, and returns `Some`. `DeviceGrant::from_pci` uses `dma.is_some()` to enable bus mastering.

**Trigger and impact:** Queued invalidation reports an error or times out during attachment. With cached requester state, the device can be enabled without proof that it uses the intended empty domain. This violates Consent.

**Recommended fix:** Require both invalidations to succeed before returning a domain or enabling bus mastering. On failure, clear the context and retain/quarantine the DID and table frames unless cleanup is confirmed. Inject invalidation failures and assert the device stays disabled.

### 12. Failed partial DMA-map rollback releases IOVA without confirmed invalidation

**Evidence:** If `map_frames` fails after installing some leaves, it clears those leaves, ignores `flush()`'s result, then immediately returns the IOVA to the free list. The local contract says IOVA reuse requires invalidation first. `unmap` correctly retains the mapping and IOVA on flush failure.

**Trigger and impact:** A partial map fails while the IOMMU cannot confirm invalidation, and the device issues a request to a learned IOVA. A stale translation can survive while the same IOVA is reused for another mapping. This violates Consent.

**Recommended fix:** Release the IOVA only after confirmed invalidation. Otherwise quarantine the range and retain backing state, or quarantine the domain. Fault-inject partial map and flush failure.

### 13. DMA mappings can exhaust unaccounted kernel metadata

**Evidence:** User-triggered map paths use `Vec::with_capacity`, `push`, and persistent table/mapping metadata without a per-domain or per-job mapping quota. Kernel allocation failure panics rather than returning `ENOMEM`.

**Trigger and impact:** A process with a device grant repeatedly maps pages at fresh IOVAs until metadata allocation fails. One workload can cause a kernel-wide panic instead of receiving a bounded refusal, violating Bound.

**Recommended fix:** Use fallible reservations, return `ENOMEM`, and impose per-device/per-job limits on live mappings and page-table frames. Test quota exhaustion and allocation failure.

### 14. Synchronous DMA revocation has no 250 ms deadline

**Evidence:** Device revocation synchronously detaches the DMA domain. Each queued-invalidation submit polls up to ten million iterations, potentially more than once, with no wall-clock deadline, yield, or cancellation check.

**Trigger and impact:** A QI completion never arrives and does not report an error. Revocation can remain in an uninterruptible kernel operation beyond ADR-0002's kill deadline. No timing measurement was made on hardware. This violates Yield's implementation guarantee.

**Recommended fix:** Add a bounded deadline and cancellation/quiesce path. On timeout, disable bus mastering and quarantine frames, tables, and domain state. Inject stuck completion and measure end-to-end kill/reclaim latency.

## Filesystem findings

### 15. Tmpfs bytes are a global pool, not charged to jobs

**Evidence:** `TMPFS_BYTES` is a single global counter. `charge` receives no domain or job identity. Writable directory capabilities can be shared or transferred between jobs.

**Trigger and impact:** One job with a shared writable subtree consumes the remaining tmpfs allowance, up to 128 KiB, causing other jobs' writes to fail. The global cap bounds total data but does not enforce per-job share accounting. This violates Bound.

**Recommended fix:** Track storage reservations to the consuming job or a defined owner, as well as a mount-wide hard ceiling. Keep charges until the final open/unlinked node is dropped and refund the right job. Test competing jobs sharing a writable subtree.

### 16. Failed-read rollback can rewind another delegate's progress

**Evidence:** `SYS_READ` advances the shared file offset, copies to user memory, then calls `File::rollback(count)` if the copy fails. `rollback` subtracts from the offset value at rollback time, not the offset saved by that read. The data lock is released between read and rollback. File capabilities share an open description.

**Trigger and impact:** One process's destination mapping is revoked after the read advances the offset. Another delegate completes a read before the first process rolls back. The rollback can rewind the second process's progress, duplicating bytes or leaving the cursor inconsistent. This is an open-description atomicity defect; a direct Three Orders violation was not established.

**Recommended fix:** Serialize read/copy/commit on the shared cursor or use a reservation/commit model that cancels one failed read without subtracting later progress. Add a shared-handle concurrency test with a failing user copy.

## Package tooling and test harness findings

### 17. `xpm pack` reads full inputs before checking size caps

**Evidence:** The manifest is loaded with `read_to_string` before the 64 KiB check in `parse_manifest`. Each package file is loaded with `fs::read` before the aggregate package-size check. The recent store hardening bounds metadata reads, but these source-package paths remain unbounded before validation.

**Trigger and impact:** Packing an oversized or sparse manifest/file can read and allocate far beyond the declared package limits, exhausting host resources. This violates Bound.

**Recommended fix:** Enforce limits during reads with bounded readers. Account remaining aggregate capacity before reading each file, and read at most limit plus one byte to detect overflow. Add oversized manifest, file, and aggregate-size tests.

### 18. `xpm store gc` may delete outside files through a symlinked store component

**Evidence:** `store_init` checks recognized names but does not require `objects`, `bundles`, `names`, and `active` to be real directories. `ensure_store` validates only the marker. GC enumerates `root/objects` and removes unreferenced files there. Filesystem path traversal follows a symlink in the parent component.

**Trigger and impact:** A store with a valid marker has `objects` replaced with a symlink to another directory. Running GC can unlink unrelated files in that target directory. This violates Consent.

**Recommended fix:** Validate every store component with `symlink_metadata` and require its expected file/directory type before use. For race resistance, operate relative to opened directory handles with no-follow semantics. Test symlinks in every internal directory and assert target files remain intact.

### 19. Dangling output symlink bypasses `xpm pack` refusal

**Evidence:** The output symlink check is guarded by `Path::exists()`. That returns false for a dangling symlink. The later create/truncate open follows the symlink and creates its target.

**Trigger and impact:** `xpm pack` receives a dangling symlink as `-o`; it writes at the symlink target instead of rejecting the output path. This violates Consent.

**Recommended fix:** Inspect with `symlink_metadata` regardless of `exists()`. Prefer writing to a temporary file in the same directory and atomically renaming over the destination, so the final path component cannot redirect the write. Test dangling and live symlinks and verify target preservation.

### 20. Virtio-console test peer may outlive failed QEMU

**Evidence:** The Makefile backgrounds the peer without retaining its PID or installing cleanup. The timeout applies only to QEMU. The peer can block on FIFO opens or reads after QEMU exits.

**Trigger and impact:** QEMU fails before opening the FIFO endpoints or times out before establishing them. Repeated test failures can leave blocked host processes. This violates bounded cancellation for the test operation.

**Recommended fix:** Capture the peer PID and trap cleanup on every exit path. Bound peer startup/FIFO operations and test early QEMU failure plus timeout.

## Audit coverage and confidence limits

The seven read-only passes covered capability/IPC, job/process/thread lifecycle, user-memory/ELF/syscall boundaries, boot/SMP/interrupts, PCI/DMA/IOMMU, filesystem, and build/userland/package tooling. They read the repository instructions and ADR-0002 and inspected related tests and history. Spot-checks in the parent session confirmed the current source still contains the principal findings above.

Existing tests cover ordinary capability attenuation and revocation, sequential cycle refusal, basic job budget clamps and kill cascades, standard IRQ delivery, nominal DMA mapping/unmapping, tmpfs path containment, and xpm bundle/store round trips. They do not cover the key races, failure injections, quota amplification, or symlink cases listed above.

The following were not established:

- No end-to-end measurement proves kill and full reclaim within 250 ms for hung, spinning, blocked, or device-bound targets.
- No QEMU boot, build, SMP stress, heap-pressure, fault-injection, or hardware/firmware test was run.
- PCI bus-master state inherited from firmware was not measured on hardware.
- TLB timeout and overlapping-ACK races were not executed.
- IOMMU stale-translation consequences depend on failure timing and hardware cache state; the unsafe error-handling sequence itself is visible in source.
- The x2APIC hypothesis was not promoted: MADT type-9 IDs may exceed 255 while the reviewed APIC path forms xAPIC destinations, but the supported hardware configuration and security impact were not established.
- `prototype/` and `tools/visual/` were not inspected.

## Recommended verification order

1. Reproduce the IRQ waiter kill/reap interleaving. Test TLB revoke with delayed and missing acknowledgements, overlapping shootdowns, and kill during revoke. Verify backing pages are never reused before confirmed completion.
2. Prove bus mastering is cleared before IOMMU initialization. Inject failures in IOMMU enable, attach invalidation, partial-map flush, and detach. Check device enablement, DID reuse, IOVA reuse, and retained frames.
3. Stress create/close child-job churn; test concurrent sibling and nested frame/thread budgets; force low-heap kill and timeout paths.
4. Test shared file reads with an induced copy failure, and cross-job tmpfs quota behavior.
5. Test xpm oversized inputs, dangling output symlinks, symlinked store components, and peer cleanup on QEMU failure.
6. Run `make build`, `make test`, and SMP/QEMU fault and timing tests. Test firmware/IOMMU variations where available. Do not claim the 250 ms invariant until timing covers full resource reclaim.

## Remediation status

Every finding in the original snapshot has code remediation. The table records
where it landed; it does not claim hardware fault injection or timing proof
that the audit itself could not run.

| # | Remediation |
|---:|---|
| 1 | IRQ dispatch keeps the waiter-list lock through each wake, and a returning waiter synchronizes on that lock, so a reaped record cannot be dereferenced. |
| 2 | Revoked mappings are quarantined until a generation-tagged shootdown succeeds; a timeout retains the mapping and backing frames instead of reclaiming them. |
| 3 | TLB acknowledgements are per-APIC-ID and generation-tagged; only one broadcast may be active, and contenders fail closed. |
| 4 | PCI discovery clears the bus-master bit on every enumerated function before BAR probing; only an attached DMA domain re-enables it. |
| 5 | A partial IOMMU enable disables translation and queued invalidation before freeing tables; if quiescence is not proven the frames are retained and later attaches fail closed. |
| 6 | DMA attach requires both context and domain invalidation to succeed before returning a domain; failure withdraws the context and quarantines the DID and root. |
| 7 | Child creation prunes dead weak entries and uses fallible capacity, so create/drop churn stays bounded. |
| 8 | A non-root parent reserves a child's granted frame and thread ceilings at admission and releases them on child drop. |
| 9 | Namespace and endpoint edge insertion hold a graph transaction across reachability check and commit; a parked sender releases it before blocking. |
| 10 | Kill and freeze traverse children under the tree lock with no allocation. |
| 11 | Timeout scanning uses fixed-capacity interrupt-stack storage sized to `MAX_THREADS`. |
| 12 | A failed partial DMA map releases its IOVA only after confirmed invalidation; otherwise it retains the mapping and quarantines the range. |
| 13 | DMA mapping and table growth use fallible reservations with per-device mapping and page caps. |
| 14 | Queued-invalidation waits use the PM timer with a 50 ms bound per operation; timeout paths disable bus mastering and quarantine hardware-visible state. |
| 15 | Tmpfs bytes are charged to the mount ceiling and to the job that owns the node, with a 64 KiB per-job share. See [ADR-0057](adr/0057-per-job-tmpfs-accounting.md). |
| 16 | Read/copy/rollback runs under the shared cursor lock, so a failed copy restores that read's exact start without rewinding a later reader. |
| 17 | Manifest, package-file, and metadata reads use bounded readers and account aggregate capacity before reading. |
| 18 | Store initialization and every operation validate each component with `symlink_metadata` and refuse symlinked or mistyped entries before GC. |
| 19 | Pack inspects the output with `symlink_metadata` regardless of existence and publishes through a same-directory temporary plus rename. |
| 20 | The Makefile captures the console peer PID and traps cleanup on every exit path; peer FIFO waits are bounded. |

Remaining verification, not code, gaps: concurrent opposite-edge insertion under
load, forced IOMMU/QI failure injection on hardware, a scheduler-level 250 ms
reclaim measurement, and QEMU firmware variations. The ordinary boot monitors,
KVM and TCG runs, and `tools/xpm` tests cover the successful paths.

The revocation and exec gaps in that verification order are now closed by boot
self-tests that inject failures ring 3 cannot reach. The `tlbm` check broadcasts
real shootdowns after AP bring-up and proves the initiator gate refuses an
overlapping caller, that generations advance, and that a mapping quarantined
while a shootdown is active is tagged with the following generation;
`domain::self_test` then reclaims synthetic quarantines and asserts frames
survive until their own acknowledged generation. The `exec-rb` check arms a
one-shot replacement-map failure that fires after the first segment, so `exec`
really installs a partial image, releases it, and restores the detached old
image into its original frames with the domain's accounting balanced.
`tools/xpm` covers live and dangling output symlinks, symlinked store
components, and descriptor validation that refuses a directory, symlink, or
hard-linked file substituted at an input path after the pre-check. Still not
executed: delayed or missing TLB acknowledgements from a real AP, IOMMU failure
injection on hardware, and the 250 ms end-to-end reclaim measurement.
