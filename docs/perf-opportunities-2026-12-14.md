# xeroOS performance optimization opportunities

Ranked by estimated impact (frequency × cost × breadth of effect). See source references.

1. Global `PAGING` SpinLock serializes every page-table operation — `kernel/src/memory/paging.rs:31`. Critical.
2. `copy_from_user`/`copy_to_user` hold `PAGING` lock for entire copy with SMAP off + IRQs off, double validation — `kernel/src/user.rs:70-160`. Critical.
3. `alloc_frame` zeroes every 4 KiB frame on every allocation — `kernel/src/memory/frame.rs:548-559` (`zero_frame` at :291). High.
4. `schedule()` drains run queue into fixed array; `choose_candidate` O(n) — `kernel/src/thread.rs:996-1060`. High.
5. `map_object` acquires `PAGING` lock per page — `kernel/src/domain.rs:590-650`. High.
6. Frame allocator bitmap scan worst case O(4096 words) — `kernel/src/memory/frame.rs:184-201`. Medium-High.
7. IPC endpoint wait-list `position().remove()` O(n) on wake/timeout/kill — `kernel/src/ipc.rs:220,228,239,281,289,305`. Medium.
8. TLB shootdown broadcast IPI + spin-wait for acks on every revoke — `kernel/src/smp.rs:218-280`; `domain.rs:1451-1471`. Medium.
9. FS proxy single drainer, multiple round trips per RPC, spin-wait polling — `kernel/src/fsproxy.rs`. Medium.
10. Kernel heap 1 MiB first-fit under one global SpinLock; thread stacks carved from same arena — `kernel/src/memory/heap.rs:12-179`; `thread.rs:25,34`. Medium-Low.

Implementation deferred: these touch reserved integration files and require benchmarking infrastructure; recommend profiling under QEMU with `make test` markers first.
