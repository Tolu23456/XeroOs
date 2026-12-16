//! M3 scheduler self-tests and benchmarks.
//!
//! Phase 1 runs three CPU-bound workers (two on the BSP, one on the AP) for
//! 500 ms. None of them yields, so progress proves timer preemption and that
//! both CPUs are scheduling independently.
//!
//! Phase 2 runs two yielder threads that bounce the CPU between each other.
//! The last one to finish reports the cost of a scheduler round trip.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::x86_64::apic;
use crate::thread;
use crate::time;

pub const WORKERS: usize = 3;
const BENCH_YIELDS: u64 = 50_000;

pub static WORK: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];

static STOP: AtomicBool = AtomicBool::new(false);
static BENCH_START: AtomicBool = AtomicBool::new(false);
static BENCH_DONE: AtomicU64 = AtomicU64::new(0);
static BENCH_START_PM: AtomicU32 = AtomicU32::new(0);
static BENCH_START_TSC: AtomicU64 = AtomicU64::new(0);

/// CPU-bound worker. It never calls `yield_now`, so only preemption can rotate
/// it with the other threads on its CPU.
pub extern "C" fn worker(arg: usize) -> ! {
    let slot = arg % WORKERS;
    while !STOP.load(Ordering::Relaxed) {
        WORK[slot].fetch_add(1, Ordering::Relaxed);
    }
    thread::exit()
}

/// Exits immediately, so the monitor can watch the reaper reclaim it.
extern "C" fn ephemeral(_arg: usize) -> ! {
    thread::exit()
}

/// Cooperative yielder used to measure a scheduler round trip.
extern "C" fn yielder(_arg: usize) -> ! {
    while !BENCH_START.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    // The first yielder to start records the baseline.
    let now = apic::pm_ticks();
    let _ = BENCH_START_PM.compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire);
    let now_tsc = crate::arch::x86_64::rdtsc();
    let _ = BENCH_START_TSC.compare_exchange(0, now_tsc, Ordering::AcqRel, Ordering::Acquire);

    for _ in 0..BENCH_YIELDS {
        thread::yield_now();
    }

    let finished = BENCH_DONE.fetch_add(1, Ordering::AcqRel);
    if finished == 1 {
        // Last one out computes the result.
        let start = BENCH_START_PM.load(Ordering::Acquire);
        let elapsed = apic::pm_elapsed(start) as u64;
        let elapsed_us = elapsed.saturating_mul(1_000_000) / apic::PM_FREQ;
        let switches = BENCH_YIELDS * 2;
        let ns = elapsed_us.saturating_mul(1000) / switches.max(1);

        let start_tsc = BENCH_START_TSC.load(Ordering::Acquire);
        let cycles = crate::arch::x86_64::rdtsc().wrapping_sub(start_tsc);
        let cycles_per_switch = cycles / switches.max(1);

        println!(
            "    bench  : {} switches, {} us, {} ns/switch, {} cycles/switch",
            switches, elapsed_us, ns, cycles_per_switch
        );
        println!("xero: alive");
    }

    thread::exit()
}

pub extern "C" fn monitor(_arg: usize) -> ! {
    // The DMA probe publishes its live mappings and waits. Check the
    // second-level table before the long scheduler and syscall waits so the
    // probe is released quickly.
    let mut dma_verdict = None;
    if crate::sys::dma_prepared() {
        // The probe starts on the same CPU and may not reach its publish point
        // until the early scheduler tests have rotated. Give it a few seconds
        // before the probe's own bounded wait expires.
        let verify_start = time::ticks();
        while time::ticks().wrapping_sub(verify_start) < 500 {
            if let Some(ok) = crate::sys::dma_verify() {
                dma_verdict = Some(ok);
                break;
            }
            core::hint::spin_loop();
        }
    }

    // Phase 1: sample preemption for 50 ticks (500 ms at the 10 ms tick).
    let start_ticks = time::ticks();
    let start_pm = apic::pm_ticks();
    let pm_timeout = apic::PM_FREQ as u32 / 2;

    while time::ticks().wrapping_sub(start_ticks) < 50 {
        if apic::pm_elapsed(start_pm) > pm_timeout {
            break;
        }
        core::hint::spin_loop();
    }

    // The ring-3 fault thread should have run and been killed by now.
    let fault_start = time::ticks();
    while crate::arch::x86_64::interrupts::user_faults() == 0
        && time::ticks().wrapping_sub(fault_start) < 50
    {
        core::hint::spin_loop();
    }

    let elapsed_ticks = time::ticks().wrapping_sub(start_ticks);
    let bsp_work = WORK[0].load(Ordering::Relaxed) + WORK[1].load(Ordering::Relaxed);
    let ap_work = WORK[2].load(Ordering::Relaxed);
    let switches = crate::cpu::total_switches();

    println!(
        "  scheduler       : {} ticks, {} switches",
        elapsed_ticks, switches
    );
    println!(
        "  work            : bsp {} (2 threads), ap {} (1 thread)",
        bsp_work, ap_work
    );
    print!("  cpus            :");
    for id in 0..crate::cpu::MAX_CPUS {
        let cpu = crate::cpu::by_id(id);
        if cpu.online.load(Ordering::Relaxed) {
            print!(
                " {}/apic {}",
                id,
                cpu.apic_id.load(Ordering::Relaxed)
            );
        }
    }
    println!();

    if crate::cpu::online_count() >= 2 {
        println!("    smp    : ok ({} CPUs online)", crate::cpu::online_count());
    } else {
        println!("    smp    : FAIL");
    }
    if WORK[0].load(Ordering::Relaxed) > 0 && WORK[1].load(Ordering::Relaxed) > 0 {
        println!("    threads: ok (both BSP workers ran)");
    } else {
        println!("    threads: FAIL");
    }
    if ap_work > 0 {
        println!("    apwork : ok (AP worker ran)");
    } else {
        println!("    apwork : FAIL");
    }
    if switches > 0 {
        println!("    preempt: ok ({} switches)", switches);
    } else {
        println!("    preempt: FAIL");
    }
    if crate::arch::x86_64::interrupts::user_faults() > 0 {
        println!("    userfault: ok (thread killed)");
    } else {
        println!("    userfault: FAIL");
    }

    // The NX test jumps to its stack; the fetch must fault.
    let nx_start = time::ticks();
    while crate::arch::x86_64::interrupts::nx_faults() == 0
        && time::ticks().wrapping_sub(nx_start) < 50
    {
        core::hint::spin_loop();
    }
    if crate::arch::x86_64::interrupts::nx_faults() > 0 {
        println!("    nx     : ok (stack is no-execute)");
    } else {
        println!("    nx     : FAIL");
    }

    // The embedded init program must run in ring 3 and exit through SYS_EXIT.
    let init_start = time::ticks();
    while !crate::sys::init_done() && time::ticks().wrapping_sub(init_start) < 50 {
        core::hint::spin_loop();
    }
    if crate::sys::init_done() {
        println!("    init   : ok (ring-3 init ran)");
    } else {
        println!("    init   : FAIL");
    }

    // The ring-3 benchmark compares the legacy gate with syscall/sysret. Its
    // numeric lines come from user space; this line only reports completion.
    let sysbench_start = time::ticks();
    // TCG can spend well over a second on the 8k-call benchmark; wait for
    // completion, not for a particular speed. The probe reports FAIL itself
    // if the numbers are wrong.
    while !crate::sys::sysbench_done() && time::ticks().wrapping_sub(sysbench_start) < 1500 {
        core::hint::spin_loop();
    }
    if crate::sys::sysbench_done() {
        println!("    syscall: ok (fast path benchmark)");
    } else {
        println!("    syscall: FAIL (benchmark did not finish)");
    }

    // The ring-3 capability probe must prove attenuation and revocation are
    // enforced by the kernel, not only by the in-kernel self-test.
    let caps_start = time::ticks();
    // The capability probe deliberately repeats a refused cycle thousands of
    // times, which is slow under TCG. Give it room without weakening the
    // assertion: the monitor still fails if the probe exits nonzero.
    while !crate::sys::caps_done() && time::ticks().wrapping_sub(caps_start) < 900 {
        core::hint::spin_loop();
    }
    if crate::sys::caps_done() {
        println!("    caps   : ok (attenuation and revocation)");
    } else {
        println!("    caps   : FAIL (ring-3 capability probe)");
    }

    // The MMIO probe maps a synthetic device BAR uncached and writes a tag the
    // kernel checks through the direct map.
    let mmio_start = time::ticks();
    while !crate::sys::mmio_ok() && time::ticks().wrapping_sub(mmio_start) < 100 {
        core::hint::spin_loop();
    }
    if crate::sys::mmio_ok() {
        println!("    mmio   : ok (uncached device mapping and irq)");
    } else {
        println!("    mmio   : FAIL (device mapping)");
    }

    // The DMA probe must have finished its refusal and revocation checks.
    if crate::sys::dma_prepared() {
        let dma_start = time::ticks();
        while !crate::sys::dma_finished() && time::ticks().wrapping_sub(dma_start) < 100 {
            core::hint::spin_loop();
        }
        if dma_verdict == Some(true) && crate::sys::dma_ok() {
            println!("    dma    : ok (slpt, refusal, revoke)");
        } else {
            println!("    dma    : FAIL (device dma)");
        }
    } else {
        println!("    dma    : not present");
    }

    // A real function with its own VT-d context must not reach a physical
    // frame the driver was never given, even though the driver owns its BAR.
    if crate::sys::edu_prepared() {
        let edu_start = time::ticks();
        while !crate::sys::edu_finished() && time::ticks().wrapping_sub(edu_start) < 400 {
            core::hint::spin_loop();
        }
        if crate::sys::edu_ok() {
            println!("    edu    : ok (bus-master isolation)");
        } else {
            println!("    edu    : FAIL (bus-master isolation)");
        }
    } else {
        println!("    edu    : not present");
    }

    // The first real driver: a ring-3 virtio console builds a DMA virtqueue and
    // transmits a line the host writes to its chardev. The boot test greps that
    // file, so this line only reports the driver's own verdict.
    if crate::sys::console_prepared() {
        let console_start = time::ticks();
        while !crate::sys::console_finished() && time::ticks().wrapping_sub(console_start) < 400 {
            core::hint::spin_loop();
        }
        if crate::sys::console_ok() {
            println!("    virtio : ok (console tx+rx)");
        } else {
            println!("    virtio : FAIL (console tx+rx)");
        }
    } else {
        println!("    virtio : not present");
    }

    // The second real driver: a ring-3 virtio block read. The monitor compares
    // the device-written DMA buffer with the host's sector-0 signature, which
    // never appears in the user image.
    if crate::sys::block_prepared() {
        let block_start = time::ticks();
        while !crate::sys::block_finished() && time::ticks().wrapping_sub(block_start) < 400 {
            core::hint::spin_loop();
        }
        if crate::sys::block_ok() {
            println!("    virtio : ok (block transfer)");
        } else {
            println!(
                "    virtio : FAIL (block transfer, code {} status {})",
                crate::sys::block_failure(),
                crate::sys::block_status()
            );
        }
    } else {
        println!("    virtio : not present (block)");
    }

    // A ring-3 fork bomb must be bounded by its job and then killable. The
    // probe creates the job, fills it with self-spawning children, kills it,
    // and checks that every child reports the kill status.
    let jobs_start = time::ticks();
    while !crate::sys::jobs_finished() && time::ticks().wrapping_sub(jobs_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::jobs_ok() && crate::job::killed_threads() > 0 {
        println!(
            "    jobs   : ok (fork bomb killed, {} threads)",
            crate::job::killed_threads()
        );
    } else {
        println!(
            "    jobs   : FAIL (done={} killed={})",
            crate::sys::jobs_finished(),
            crate::job::killed_threads()
        );
    }

    // A capability-scoped tmpfs: open, read, seek, create, and containment.
    let files_start = time::ticks();
    while !crate::sys::files_finished() && time::ticks().wrapping_sub(files_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::files_ok() {
        println!("    files  : ok (tmpfs, containment, read-only)");
    } else {
        println!("    files  : FAIL");
    }

    // Synchronous fault signals: a ring-3 handler maps the faulting page and
    // returns, so the interrupted store retries and completes.
    let signals_start = time::ticks();
    while !crate::sys::signals_finished() && time::ticks().wrapping_sub(signals_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::signals_ok() {
        println!("    signals: ok (handler, page repair, sigreturn)");
    } else {
        println!("    signals: FAIL");
    }

    // Asynchronous signals: a job owner posts to a child; masked requests stay
    // pending, and a blocked receive returns EINTR after the handler runs.
    let signals_async_start = time::ticks();
    while !crate::sys::signals_async_finished()
        && time::ticks().wrapping_sub(signals_async_start) < 800
    {
        core::hint::spin_loop();
    }
    if crate::sys::signals_async_ok() {
        println!("    signals: async ok (post, mask, eintr)");
    } else {
        println!("    signals: async FAIL");
    }

    // Alternate stacks: the handler runs on the registered pages, nesting
    // keeps the outer frame, and clearing the registration falls back.
    let altstack_start = time::ticks();
    while !crate::sys::signals_altstack_finished()
        && time::ticks().wrapping_sub(altstack_start) < 800
    {
        core::hint::spin_loop();
    }
    if crate::sys::signals_altstack_ok() {
        println!("    signals: altstack ok (onstack, nesting, clear)");
    } else {
        println!("    signals: altstack FAIL");
    }

    // A ring-3 probe loads a real ELF64 executable, waits for status 0, and
    // requires the loader to refuse a bad header and a writable-executable
    // segment. The payload checks its own zeroed BSS before it exits.
    let elf_start = time::ticks();
    while !crate::sys::elf_finished() && time::ticks().wrapping_sub(elf_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::elf_ok() {
        println!("    elf    : ok (entry, w^x, bad header)");
    } else {
        println!(
            "    elf    : FAIL (done={})",
            crate::sys::elf_finished()
        );
    }

    // A child inherits two file descriptions through SYS_SPAWN_FDS; the parent
    // then replaces its image with SYS_EXEC and opens a file through the handle
    // it still owns.
    let exec_start = time::ticks();
    while !crate::sys::exec_finished() && time::ticks().wrapping_sub(exec_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::exec_ok() {
        // The replacement image is a different size from the probe's own, so
        // the charge legitimately moves. `exec_ok` already requires
        // `accounting_balanced`, which is the real no-leak invariant.
        println!("    fds    : ok (child reads, parent sees write)");
        println!("    exec   : ok (image replaced, handles kept)");
    } else {
        println!(
            "    fds    : FAIL (done={})",
            crate::sys::exec_finished()
        );
        println!(
            "    exec   : FAIL (done={} released={})",
            crate::sys::exec_finished(),
            crate::sys::exec_released()
        );
    }

    // A Rust program built against libxero must load as a static ELF and run
    // its file stages through inherited handles.
    let rust_start = time::ticks();
    while !crate::sys::rust_finished() && time::ticks().wrapping_sub(rust_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::rust_ok() {
        println!("    rust   : ok (libxero, static ELF)");
    } else {
        println!(
            "    rust   : FAIL (done={})",
            crate::sys::rust_finished()
        );
    }

    // A static ELF built for the Linux x86-64 ABI must run in its own
    // personality, with the Linux initial stack and Linux syscall numbers.
    let linux_start = time::ticks();
    while !crate::sys::linux_finished() && time::ticks().wrapping_sub(linux_start) < 800 {
        core::hint::spin_loop();
    }
    if crate::sys::linux_ok() {
        println!("    linux  : ok (Linux ABI, stack, brk, mmap, fs)");
    } else {
        println!(
            "    linux  : FAIL (done={})",
            crate::sys::linux_finished()
        );
    }

    // The POSIX-shaped layer must keep a descriptor table, resolve nested
    // paths, and prove metadata and directory iteration from ring 3.
    let posix_start = time::ticks();
    while !crate::sys::posix_finished() && time::ticks().wrapping_sub(posix_start) < 400 {
        core::hint::spin_loop();
    }
    if crate::sys::posix_ok() {
        println!("    posix  : ok (fd table, paths, metadata)");
    } else {
        println!(
            "    posix  : FAIL (done={})",
            crate::sys::posix_finished()
        );
    }

    // A scripted shell must spawn a child with `argv`, wait for it, and show
    // the child's argument marker on the serial line.
    let shell_start = time::ticks();
    while !crate::sys::shell_finished() && time::ticks().wrapping_sub(shell_start) < 800 {
        core::hint::spin_loop();
    }
    if crate::sys::shell_ok() {
        println!("    shell  : ok (argv, exec child)");
    } else {
        println!(
            "    shell  : FAIL (done={})",
            crate::sys::shell_finished()
        );
    }

    // One user domain must be able to send to another through a capability.
    let ipc_start = time::ticks();
    while !crate::sys::ipc_done() && time::ticks().wrapping_sub(ipc_start) < 50 {
        core::hint::spin_loop();
    }
    if crate::sys::ipc_done() {
        println!("    ipc    : ok (client -> server)");
    } else {
        println!("    ipc    : FAIL");
    }

    let block_start = time::ticks();
    while !crate::ipc::blocking_done() && time::ticks().wrapping_sub(block_start) < 50 {
        core::hint::spin_loop();
    }
    if crate::ipc::blocking_done() && crate::ipc::send_blocks() > 0 {
        println!("    ipc    : ok (blocking)");
    } else {
        println!("    ipc    : FAIL (blocking)");
    }

    // A routed device vector must wake a blocked driver thread.
    let irq_start = time::ticks();
    while !crate::irq::test_done() && time::ticks().wrapping_sub(irq_start) < 50 {
        core::hint::spin_loop();
    }
    if crate::irq::test_done() {
        println!("    irq    : ok (vector routed)");
    } else {
        println!("    irq    : FAIL (no wake)");
    }

    // Spawn a batch of threads that exit at once, then wait for the reaper to
    // bring the live count back down.
    let before = thread::live_count();
    for _ in 0..4 {
        thread::spawn("ephemeral", ephemeral, 0);
    }
    let reap_start = time::ticks();
    while thread::live_count() > before && time::ticks().wrapping_sub(reap_start) < 50 {
        core::hint::spin_loop();
    }
    if thread::live_count() <= before {
        println!(
            "    reap   : ok ({} -> {} live)",
            before + 4,
            thread::live_count()
        );
    } else {
        println!("    reap   : FAIL ({} live)", thread::live_count());
    }

    // Stop the CPU-bound workers and hand the BSP to the yielder pair.
    STOP.store(true, Ordering::Release);
    thread::spawn("yield-a", yielder, 0);
    thread::spawn("yield-b", yielder, 0);
    BENCH_START.store(true, Ordering::Release);

    // The last yielder prints the benchmark and `xero: alive`.
    thread::exit()
}
