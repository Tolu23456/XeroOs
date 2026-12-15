# xeroOS security audit — 2026-12-14

Scope: all files under `kernel/src` (syscall layer, user-pointer handling, capabilities/quotas, paging/frames/heap, filesystem/proxy, IPC, thread/job/process lifecycle, signals, devices/IRQ/IOMMU/PCI, arch, SMP, ACPI, boot/test harness). No files were edited during the audit itself; fixes H1 and L12 were applied separately.

Summary: **1 High, 7 Medium, 9 Low/latent.** Core user-pointer machinery, capability checks, CAS frame allocator, and capped `DmaDomain` are sound. Most findings are missing caps on metadata growth and check-then-act races around revocation, kill, and interrupt delivery.

## High

### H1. Ring-3-reachable unbounded `Domain::mappings` growth exhausts kernel heap
- Where: `kernel/src/domain.rs:645` (`map_object` push), `domain.rs:729` (`map_mmio` push); `Mapping` struct `domain.rs:86-94`; callers `sys.rs:1354-1388` (`SYS_MAP`), `sys.rs:1984+` (`SYS_MMIO_MAP`); alloc-error panic `main.rs:521`.
- Issue: Every successful one-page `SYS_MAP` at a fresh VA appends a `Mapping` (~56-64 B) to a `Vec` with no count cap and no quota charge. The domain hard frame cap (256) bounds page-table frames, but each PT frame serves 512 one-page mappings, so entries themselves (≈3-6 MiB) exhaust the 1 MiB static kernel heap before the frame cap bites. `Vec::push` is infallible: allocation failure invokes the alloc-error handler, panicking while the mappings spinlock is held with interrupts disabled — whole-kernel hang. `DmaDomain::mappings` shows the intended capped pattern (`iommu.rs:645-657`); domain mappings have neither.
- Fix: Cap mappings per domain (e.g. `MAX_MAPPINGS`), pre-`try_reserve` before installing PTEs, roll back installed pages on failure. Apply the same audit to other ring-3-reachable infallible pushes.

## Medium

### M1. Lost wakeup in `irq::wait`: counter snapshot taken after unmasking
- Where: `kernel/src/irq.rs:210-224`.
- Issue: Level-triggered line still asserted fires the instant it is unmasked — before the waiter registers. Dispatch increments `fired`, re-masks, wakes nobody; `wait` snapshots `start == fired` and blocks for a line that will never re-fire until deadline (60 s default via `sys.rs:1945`).
- Fix: Snapshot `start` (and/or register waiter) before unmasking.

### M2. Lost kill wakeup in `thread::block_until`
- Where: `kernel/src/thread.rs:636-659`.
- Issue: If job killed between check at 636 and `Blocked` store at 653, `job.kill()`'s `wake()` sees state `Running` and misses; recheck at 655 only rescues signal case. Thread blocks anyway; wakes only at deadline (or never for `deadline == 0` waits, `process.rs:91-100`). Repeated occurrences leak thread slots until spawn fails system-wide.
- Fix: After `Blocked` store, recheck `job.killed()` alone: if killed, restore `Running`, remove from `BLOCKED`, return false.

### M3. DMA mappings survive revocation of the memory capability
- Where: `kernel/src/iommu.rs:515-521` (`DmaMapping` has no lineage, no writable bit); map path `sys.rs:2009-2046`; revoke path `cap.rs:848-880`.
- Issue: CPU mappings store lineage and are pruned on revoke; IOMMU mappings store neither lineage nor rights, so a supervisor revoking a memory cap does not stop device access until `SYS_DMA_UNMAP` or device revocation. Map-time check (`sys.rs:2028`) not revalidated after `dma_map` returns. `SYS_DMA_UNMAP` (`sys.rs:2048-2066`) requires only `MAP`, so a read-only DMA grantee can unmap another holder's writable mapping.
- Fix: Store memory cap's `Revocation` lineage (and `writable`) in `DmaMapping`; recheck after insert; hook memory-object revocation to prune/quarantine matching IOMMU mappings; require `WRITE` to unmap a writable DMA mapping.

### M4. `Domain::destroy` quarantine check not atomic with teardown
- Where: `kernel/src/domain.rs:1276-1298`.
- Issue: Destroy checks `has_quarantined_mappings()` then takes tables/mappings vectors. A concurrent revoke that quarantines a mapping in between has its protection defeated: destroy unmaps locally, drops mapping pin, frees region/table frames while a remote CPU may still hold a stale translation. No "destroying" gate, so concurrent `map_object` racing explicit `destroy()` can install PTEs into tables being freed.
- Fix: Set a destroying flag (CAS) that allocators/mappers check; re-verify quarantine under the mappings lock at snapshot time; abort teardown if a quarantined mapping appears.

### M5. fsproxy mount `busy`/`draining` flags can wedge forever if holder thread reaped
- Where: `kernel/src/fsproxy.rs:206,210`, begin/end 243-249, drain_begin/drain_end 251-257, wait_flag 284-297.
- Issue: Bare `AtomicBool`s cleared only by explicit `end()` on holder's stack. If holder's job killed while `Running`, scheduler marks it dead and reaps — `end()` never runs. Mount permanently unusable; mounts never removed from `MOUNTS` registry (bounded at 16 for machine's lifetime).
- Fix: Owner-tag flags with a lease the reap path clears, or acquisition guard whose owner is recorded in `Thread` so reaping releases it; add steal-on-expired-lease fallback.

### M6. Unsynchronized IOAPIC index/data window races
- Where: `kernel/src/arch/x86_64/ioapic.rs:37-55`.
- Issue: Two CPUs performing entry read-modify-writes for different GSIs interleave SEL/WIN pairs. Consequences: disarmed/revoked line unmasked (transient IRQ storm) or intended-unmasked line stays masked (lost interrupts, driver hang).
- Fix: Serialize SEL+WIN pair with a dedicated spinlock around every `read`/`write`.

### M7. `SYS_RECV` validate→dequeue→install→copy TOCTOU loses the message and leaks a handle slot
- Where: `kernel/src/sys.rs:2068-2110`.
- Issue: Validation and copy under separate paging-lock acquisitions. If supervisor revokes/unmaps buffer mapping in between, `copy_to_user` fails after message dequeued and cap installed — user gets `EFAULT`, never learns handle number, slot (of only 64) leaked until domain teardown. On `install → None` path transferred authority silently destroyed even though sender saw success.
- Fix: On copy failure after install, take and drop/revoke that slot before returning error; long-term pin/pre-validate destination pages across dequeue or copy into kernel buffer.

## Low / latent

### L1. fsproxy reply validation field-wise non-atomic; write/seek/sync counts unchecked
- Where: `kernel/src/fsproxy.rs:790-843`.
- Issue: Server keeps reply slot writable after sending notification, so header fields/payload/args can be mixed across snapshots. `write` returns `reply.arg0` unbounded; `seek` returns arbitrary server-supplied offset.
- Fix: Copy whole slot to kernel buffer first, then parse/validate once (including op byte); bound write/seek/sync results.

### L2. IOMMU attach overwrites an occupied context entry
- Where: `kernel/src/iommu.rs:528-555`.
- Issue: `attach()` writes context entry without checking present. If scoped function is also a real discovered device, attaching synthetic grant silently replaces translation root/DID, orphaning real grant's `DmaDomain`.
- Fix: Fail closed if context entry's present bit is set, or track ownership and refuse second attach.

### L3. IOMMU map success path ignores invalidation failure
- Where: `kernel/src/iommu.rs:690`.
- Issue: Inconsistent with fail-closed unmap path: timed-out IOTLB invalidation on success path returns usable IOVA anyway.
- Fix: Treat flush failure like partial-map path: retain mapping record/object reference, quarantine IOVA, return `ENOMEM`.

### L4. Syscall flag/whence truncation and silent bit-ignoring
- Where: `sys.rs:2266,2272` (`frame.rdx as u8` for seek whence); `sys.rs:2139` (open flags truncated to `u32`); `sys.rs:1360-1361` (`SYS_MAP` ignores flag bits ≥ 2).
- Fix: Validate full 64-bit register before narrowing, consistently across handlers.

### L5. Unauthenticated console write and exit-marker side effects
- Where: `sys.rs:1258-1261` (`SYS_WRITE`: any ring-3 domain, no capability check, writes serial); `sys.rs:2717-2718` (`SYS_EXIT` unconditionally sets `RING3_OK`).
- Issue: Any spawned service can inject arbitrary serial lines — including forged boot/test markers — and flip harness oracles without passing anything.
- Fix: Require console-write capability (or gate behind boot-only probe domains); set oracle flags only for named probe/success paths.

### L6. Heap allocator: whole-block shrink leaks tail; double-free corrupts free list
- Where: `kernel/src/memory/heap.rs:96-102` and `dealloc` at `:112-152`.
- Issue: When remainder < MIN_BLOCK, block consumed but `(*cur).size = needed` shrinks recorded size, orphaning up to 15 bytes and breaking coalescing adjacency. `dealloc` inserts into sorted free list with no already-free check (double-free creates self-loop/cycle → subsequent allocations spin with interrupts disabled or hand out duplicate storage).
- Fix: Record true block size on whole-block consumption; add already-free/magic check in `dealloc` (debug assert at minimum).

### L7. `Domain::free_frame` decrements charges unconditionally
- Where: `kernel/src/domain.rs:1167-1174`; global `free_frame` returns `()` discarding CAS result (`memory/frame.rs:562-587`); `release_table_frame` frees even when frame absent from tables list (`domain.rs:510-517`).
- Issue: Global allocator refuses double-frees, but domain still does `charged.fetch_sub(1)` (wraps to `usize::MAX` → domain permanently at cap) and releases job budget (saturating, masking bug).
- Fix: Make `frame::free_frame` return `bool` (actually freed) and only decrement charges on `true`; make `release_table_frame` free only on successful list removal.

### L8. Duplicate static domain ID 24; manager auth compares raw IDs
- Where: `main.rs:409` and `main.rs:467` both use ID 24; restart authorization compares `mount.manager_domain() != domain.id` at `sys.rs:2680`.
- Fix: Renumber one boot domain; preferably store manager as `Arc<Domain>`/weak identity rather than numeric ID.

### L9. SMP trampoline repatched after an AP start timeout
- Where: `kernel/src/smp.rs:185-192`.
- Issue: An AP merely slow can resume executing the blob after it was repatched with another CPU's stack/id fields.
- Fix: On timeout, send INIT to quiesce target and/or use per-CPU trampoline pages; at minimum, do not reuse the page for a subsequent AP.

### L10. Latent: `SYS_UNMAP` has no rights check and no TLB shootdown
- Where: `sys.rs:1389-1395`; `domain.rs:749-772`.
- Issue: Safe today only because domains are single-threaded and threads CPU-pinned. The moment multi-threaded domains or migration land, becomes stale-translation/UAF primitive; any thread in domain can unmap any mapping including device BARs.
- Fix: Route unmap through same shootdown/quarantine machinery as revocation; require explicit right (or document single-thread invariant with debug assert on domain thread count).

### L11. IPC timeout/deliver races lose or indefinitely delay messages
- Where: `kernel/src/ipc.rs:198-235` and `:267-300`.
- Issue: (a) Sender whose timeout fires concurrently with receiver popping can return `ETIMEDOUT` while receiver believes sender will retry and queue — message never queued. (b) Receiver killed after `deliver()` but before it runs returns `EKILLED` and drops delivered message/capability into thread slot, silently destroying transferred cap sender believes delivered. (c) Timeout-vs-pop race can also make sender succeed after deadline.
- Fix: Serialize timeout decision under endpoint lock with explicit per-waiter state (queued/delivered/timed-out) so exactly one side wins; on killed-receiver path, take and drop (or bounce back) any ipc-slot message before returning.

### L12. `SYS_SPAWN_IN` legacy form rejects job handle 0 despite documented semantics
- Where: contract comment `sys.rs:184` ("0 selects the caller's job"); non-extended branch `sys.rs:1530-1543` called `domain.cap(0, SPAWN)` unconditionally (extended path at 1548-1549 handles 0 correctly).
- Fix: Mirror extended path: `rdx == 0` → `current_job()`. (Applied.)

### L13. Legacy `int 0x80` path bypasses the killed check
- Where: `sys.rs:2878+` wrapper (`syscall_dispatch` checks `killed_current`) vs. `arch/x86_64/interrupts.rs` vector `0x80` calling `sys::dispatch` directly.
- Issue: A killed thread using `int 0x80` can keep issuing syscalls until next timer-driven reap (≤1 tick), unlike `syscall` instruction path which converts to exit immediately.
- Fix: Run killed check (and pending-signal delivery) in shared dispatch entry for both vectors.

## Reviewed and found sound

- User pointers (`user.rs`): range validation, pinning under paging lock, per-page revalidation, SMAP handling; snapshot-then-validate in `SYS_SPAWN*`/`SYS_EXEC`.
- ELF loader (`elf.rs`): bounded phdr/segment counts, checked page arithmetic, segment-overlap and stack-overlap rejection, W^X, entry-within-loadable check.
- Capabilities (`cap.rs`): generational handles, graph-transaction cycle prevention, lineage-shared revocation, `install` refusing revoked caps.
- Frame allocator: ownership CAS makes double-free harmless globally (accounting side only is L7).
- Signal delivery (`signal.rs`): saved context kernel-copied; restorer/handler validation and alternate-stack bounds; `cs`/`ss` forced to ring-3 selectors on return.
- PCI/ACPI parsing: BAR sizing restores cleared command register, decode disabled during probing, `is_mmio` power-of-two/alignment enforcement, DMAR/MCFG walks bounds-checked.

Top fixes by priority: H1 (cap `Domain::mappings`), M2/M1 (lost wakeups), M4 (destroy gate), M3 (DMA lineage), M5 (mount flag ownership), M6 (IOAPIC lock).

## Fixes applied this session

- H1: `MAX_MAPPINGS` cap with rollback in `map_object` (`kernel/src/domain.rs`).
- L12: legacy `SYS_SPAWN_IN` job handle 0 → `current_job()` (`kernel/src/sys.rs`).
- M1: `irq::wait` registers the waiter and snapshots `fired` before unmasking the line, under the waiter-list lock (`kernel/src/irq.rs`).
- M2: `thread::block_until` rechecks `job.killed()` after publishing `Blocked`, and the kill/state operations are `SeqCst`, so a kill that read `Running` cannot be missed (`kernel/src/thread.rs`, `kernel/src/job.rs`).
- M3: `DmaMapping` records the authorizing memory lineage and writability; revoking a memory cap prunes matching DMA leaves (with a weak grant registry), the map path revalidates after installing leaves, and removing a writable window requires `WRITE` (`kernel/src/iommu.rs`, `kernel/src/device.rs`, `kernel/src/cap.rs`, `kernel/src/sys.rs`). The IOMMU self-test maps a lineage, revokes it, and proves the translation is gone; the ring-3 `dma` probe revokes the memory grant and proves the device window was already pruned.
- M4: `Domain::destroy` claims a `destroying` gate, rechecks quarantine and revoked owners under the mappings lock, and aborts rather than freeing protected tables; `map_object`/`map_mmio` refuse after the gate is set. `map_mmio` also gained the H1 cap (`kernel/src/domain.rs`).
- M6: the I/O APIC index/data window is serialized by a dedicated spinlock, held across whole select/data pairs and redirection-entry read-modify-writes (`kernel/src/arch/x86_64/ioapic.rs`).
