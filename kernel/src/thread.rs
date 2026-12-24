//! Kernel threads and the per-CPU round-robin scheduler.
//!
//! Every CPU has its own run queue. The timer interrupt calls `schedule`, which
//! requeues the running thread and switches to the next ready one; a thread can
//! also give up the CPU with `yield_now`. Threads are pinned to the CPU that
//! created them in M3; load balancing comes later.
//!
//! Stacks come from the kernel heap. When a thread exits, its record is parked
//! on the per-CPU `reap` slot; the next thread to run on that CPU frees the
//! stack and the record. Freeing from the exiting thread itself would release
//! the stack it is still standing on, so the handoff is deliberate.

use alloc::alloc::{alloc, dealloc, Layout};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::arch::x86_64::context::{switch_context, Context};
use crate::cpu;
use crate::domain::{self, Domain};
use crate::ipc::Message;
use crate::sync::SpinLock;

pub const STACK_SIZE: usize = 16 * 1024;

/// Hard cap on live thread records.
///
/// Every thread reserves a 16 KiB kernel stack from the 2 MiB heap. Without a
/// bound, a ring-3 fork bomb could exhaust the arena and turn a failed
/// allocation into a kernel panic. 64 threads (about 1 MiB of stacks) leaves
/// the other half of the heap for the kernel's own vectors, and covers the
/// permanent boot services plus a service's reasonable number of children.
pub const MAX_THREADS: u64 = 64;

/// Slots the kernel keeps for its own services.
///
/// A ring-3 spawn is admitted only below [`USER_THREAD_LIMIT`]. Without this
/// band, a job that fills every user slot can make the next kernel service
/// fail to spawn; that is a denial of service by an unprivileged process. The
/// band is fixed and small, so it cannot be turned into unbounded kernel
/// memory, and it is not reachable through any ring-3 call.
pub const RESERVED_THREADS: u64 = 8;

/// Highest live count a ring-3 spawn may reach.
pub const USER_THREAD_LIMIT: u64 = MAX_THREADS - RESERVED_THREADS;

/// Slots below the user ceiling that a single job may never take.
///
/// The headroom is what a neighbour can use when a full job asks for one more
/// thread. [`crate::job::JOB_THREAD_FLOOR`] plus this policy is what makes the
/// refusal happen at the offender, not at the neighbour.
pub const RING3_HEADROOM: u64 = 4;

/// Highest thread count any one ring-3 job may be granted.
pub const MAX_JOB_RING3_THREADS: u64 = USER_THREAD_LIMIT - RING3_HEADROOM;

/// Thread ceiling for the boot/root job.
///
/// An unprivileged `SYS_SPAWN` with job handle `0` lands in the caller's job,
/// which for a boot probe is the root job, so this ceiling bounds a spawn bomb
/// that never creates a job of its own. It is the same per-job share every
/// child job gets, and the global headroom stays available to a neighbour.
pub const ROOT_THREAD_LIMIT: usize = MAX_JOB_RING3_THREADS as usize;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Ready = 0,
    Running = 1,
    Blocked = 2,
    Dead = 3,
    /// Runnable work stopped by a job freeze.
    ///
    /// Distinct from `Blocked` because a thaw resumes a parked thread directly,
    /// while a blocked thread must still be woken by its primitive. A killed
    /// job takes a parked thread too, so a kill never leaves one behind.
    Parked = 4,
}

#[allow(dead_code)]
pub struct Thread {
    /// Saved callee-saved registers and stack pointer. Written by the assembly
    /// switch on the owning CPU.
    pub context: Context,
    pub id: u64,
    pub name: &'static str,
    pub state: AtomicU8,
    /// Base of the heap-allocated stack, or 0 for the boot context.
    pub stack: usize,
    /// Exclusive top of the stack; `RSP0` for a ring-3 entry.
    pub stack_top: usize,
    pub stack_layout: Option<Layout>,
    pub cpu: AtomicU32,
    pub switches: AtomicU64,
    /// The domain this thread belongs to. The scheduler installs its roots.
    pub domain: Arc<Domain>,
    /// A message handed straight to this thread by a blocked-on-send fast path.
    ipc: SpinLock<Option<Message>>,
    /// Absolute timer tick at which a blocked IPC gives up, or 0 for none.
    deadline: AtomicU64,
    /// Set when a deadline expired and woke this thread.
    timed_out: AtomicBool,
    /// The supervised process this thread belongs to, if any. `SYS_EXIT` and
    /// the fault path record the status through it.
    pub process: SpinLock<Option<Arc<crate::process::Process>>>,
    /// Set when a kill moved this thread out of `Blocked`.
    ///
    /// Such a thread may still be in a primitive's wait list, so the scheduler
    /// must let it run once to remove itself instead of reaping it.
    woken_by_kill: AtomicBool,
    /// The job this thread is charged to. Read by the scheduler on every
    /// preemption to decide whether the thread may keep the CPU.
    pub job: Arc<crate::job::Job>,
    /// Fault-signal context. Only the owning CPU touches this.
    pub signals: crate::signal::SignalState,
    /// `IA32_FS_BASE` for this thread's ring-3 code, written by the Linux
    /// personality's `arch_prctl(ARCH_SET_FS)` and installed by the scheduler
    /// on every switch. The kernel itself never reads `FS`.
    pub fs_base: AtomicU64,
}

// SAFETY: a `Thread` is owned by exactly one CPU at a time. The scheduler
// transfers ownership under the run-queue lock, and the context itself is only
// touched by the CPU currently running the thread.
unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Threads whose record is still allocated. Drops when a dead thread is reaped.
static LIVE: AtomicU64 = AtomicU64::new(0);
/// Set once the bootstrap thread exists and `cpu::current()` is safe.
static RUNTIME_READY: AtomicBool = AtomicBool::new(false);

/// Whether `current_job` may read this CPU's current thread.
///
/// Boot self-tests run before `thread::init` installs the per-CPU self-pointer.
/// Callers that need a job before then use a one-off accounting owner instead
/// of dereferencing GS.
pub fn runtime_ready() -> bool {
    RUNTIME_READY.load(Ordering::Acquire)
}

/// Number of threads whose record is still allocated.
pub fn live_count() -> u64 {
    LIVE.load(Ordering::Relaxed)
}

fn create(
    cpu_id: usize,
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Option<Arc<crate::process::Process>>,
) -> Option<*mut Thread> {
    create_capped(cpu_id, domain, name, entry, arg, process, MAX_THREADS)
}

/// Like `create`, but with an explicit admission limit.
///
/// Production always uses `MAX_THREADS`; the self-test passes a small limit so
/// it can prove the admission path rejects the extra thread without allocating
/// a full arena's worth of stacks.
fn create_capped(
    cpu_id: usize,
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Option<Arc<crate::process::Process>>,
    limit: u64,
) -> Option<*mut Thread> {
    let job = domain.job().clone();

    // Admission is charged to the job first, then to the global arena. A job
    // that has spent its thread budget fails here without allocating anything,
    // so a fork bomb stops at its own ceiling rather than at the global one.
    if !job.budget().reserve_thread() {
        return None;
    }

    // Reserve a slot before touching the heap. The CAS loop is the single
    // admission point for thread creation, so concurrent spawns on different
    // CPUs cannot overshoot the cap.
    let mut live = LIVE.load(Ordering::Acquire);
    loop {
        if live >= limit {
            job.budget().release_thread();
            return None;
        }
        // Ring-3 admission keeps a floor for every live job. Kernel boot and
        // reserved service spawns use `MAX_THREADS` and are not subject to it:
        // they are the mechanism that must survive a user thread bomb.
        if limit == USER_THREAD_LIMIT && !crate::job::ring3_room(&job, live) {
            job.budget().release_thread();
            return None;
        }
        match LIVE.compare_exchange_weak(
            live,
            live + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => live = actual,
        }
    }

    let layout = Layout::from_size_align(STACK_SIZE, 16).expect("invalid stack layout");
    // SAFETY: the layout has a non-zero size.
    let stack = unsafe { alloc(layout) };
    if stack.is_null() {
        LIVE.fetch_sub(1, Ordering::AcqRel);
        job.budget().release_thread();
        return None;
    }

    let stack_top = stack as usize + STACK_SIZE;
    let context = Context::for_thread(entry as usize, arg, stack_top);

    let thread = Box::new(Thread {
        context,
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        name,
        state: AtomicU8::new(State::Ready as u8),
        stack: stack as usize,
        stack_top,
        stack_layout: Some(layout),
        cpu: AtomicU32::new(cpu_id as u32),
        switches: AtomicU64::new(0),
        domain,
        job: job.clone(),
        ipc: SpinLock::new(None),
        deadline: AtomicU64::new(0),
        timed_out: AtomicBool::new(false),
        woken_by_kill: AtomicBool::new(false),
        process: SpinLock::new(process),
        signals: crate::signal::SignalState::new(),
        fs_base: AtomicU64::new(0),
    });

    let thread = Box::into_raw(thread);
    // SAFETY: the record is live and freshly built. The reverse link is only
    // read under the process lock, and `reap` clears it under that same lock
    // before the record is freed.
    let attached = unsafe { &(*thread).process }.lock().clone();
    if let Some(process) = attached {
        process.attach_thread(thread);
    }
    job.budget().attach_thread(thread as usize);
    Some(thread)
}

/// Free a dead thread's stack and record.
///
/// # Safety
/// The thread must be dead and no CPU may still be executing on its stack.
unsafe fn reap(thread: *mut Thread) {
    if thread.is_null() {
        return;
    }
    // Detach the process link first, under that process's lock. A signal
    // sender reads the pointer while holding the same lock, so clearing it
    // here is what makes the window between "thread is dead" and "record is
    // freed" invisible to `kill`.
    // SAFETY: `thread` is dead but not yet freed, so the record is readable.
    let process = unsafe { (*thread).process.lock().clone() };
    if let Some(process) = process {
        process.detach_thread(thread);
    }
    // SAFETY: the caller guarantees the thread is dead and unreferenced.
    unsafe {
        let thread_box = Box::from_raw(thread);
        // Leave the job before the record is freed: a kill holds this list
        // while it wakes members, so the pointer cannot be used after this.
        thread_box.job.budget().detach_thread(thread as usize);
        thread_box.job.budget().release_thread();
        if let Some(layout) = thread_box.stack_layout {
            dealloc(thread_box.stack as *mut u8, layout);
        }
        // `thread_box` drops here, releasing the record (and its job reference).
    }
    LIVE.fetch_sub(1, Ordering::Relaxed);
}

/// Free the previous thread this CPU switched away from, if it died.
///
/// Called by the scheduler with interrupts disabled. The pending thread is
/// never the current one: `thread_exit` parks itself and then switches away, so
/// by the time another thread drains the slot it is running on a different
/// stack.
fn reap_pending() {
    let cpu = cpu::current();
    let current = cpu.current.load(Ordering::Relaxed);
    let pending = cpu.reap.load(Ordering::Relaxed);
    if pending.is_null() || pending == current {
        return;
    }
    if cpu
        .reap
        .compare_exchange(pending, core::ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // SAFETY: `pending` is dead and this CPU is not running on it.
        unsafe { reap(pending) };
    }
}

/// Deterministic check of the free path, run once before the scheduler starts.
pub fn self_test() {
    let before = live_count();
    let thread = create(0, domain::kernel(), "reap-test", idle_entry, 0, None)
        .expect("thread: reap test");
    assert_eq!(live_count(), before + 1, "teardown: create did not count");
    // SAFETY: the thread was never scheduled, so nothing runs on its stack.
    unsafe { reap(thread) };
    assert_eq!(live_count(), before, "teardown: reap did not count");

    // Admission must stop at the cap. Use a two-slot limit so the check does
    // not need to allocate the whole arena.
    let limit = before + 2;
    let first = create_capped(0, domain::kernel(), "cap-a", idle_entry, 0, None, limit)
        .expect("thread: cap slot a");
    let second = create_capped(0, domain::kernel(), "cap-b", idle_entry, 0, None, limit)
        .expect("thread: cap slot b");
    assert!(
        create_capped(0, domain::kernel(), "cap-c", idle_entry, 0, None, limit).is_none(),
        "thread: cap admitted an extra thread"
    );
    // SAFETY: neither thread was scheduled.
    unsafe {
        reap(first);
        reap(second);
    }
    assert_eq!(live_count(), before, "thread: cap did not release slots");

    // CPU share: an over-quota job is deferred in favour of a neighbour that
    // is still inside its window. This is the deterministic part of the
    // scheduler, called with two threads that were never queued.
    let root = crate::job::Job::root();
    let limits = crate::job::Limits {
        frames: 128,
        threads: 2,
        children: 0,
    };
    let greedy_job = root
        .child(b"cpu-greedy", limits)
        .expect("thread: greedy job");
    let calm_job = root
        .child(b"cpu-calm", limits)
        .expect("thread: calm job");
    let greedy_domain = Arc::new(
        Domain::with_job(domain::next_id(), "cpu-greedy", 32, 64, greedy_job.clone())
            .expect("thread: greedy domain"),
    );
    let calm_domain = Arc::new(
        Domain::with_job(domain::next_id(), "cpu-calm", 32, 64, calm_job.clone())
            .expect("thread: calm domain"),
    );
    let greedy = create(0, greedy_domain.clone(), "greedy", idle_entry, 0, None)
        .expect("thread: greedy thread");
    let calm = create(0, calm_domain.clone(), "calm", idle_entry, 0, None)
        .expect("thread: calm thread");
    let now = 2_000_000;
    for _ in 0..crate::job::JOB_CPU_QUOTA_TICKS {
        greedy_job.budget().charge_cpu_tick(now);
    }
    let candidates = [greedy, calm];
    assert_eq!(
        choose_candidate(now, &candidates, candidates.len()),
        Some(1),
        "scheduler: over-quota job was not deferred"
    );
    // After the window refills, the first ready thread is eligible again.
    assert_eq!(
        choose_candidate(now + crate::job::JOB_CPU_WINDOW_TICKS, &candidates, candidates.len()),
        Some(0),
        "scheduler: window did not refill"
    );
    // SAFETY: neither thread was queued or scheduled.
    unsafe {
        reap(greedy);
        reap(calm);
    }
    drop(greedy_domain);
    drop(calm_domain);
    assert_eq!(live_count(), before, "thread: cpu test did not release slots");

    println!("    teardown: ok");
}

/// Create the boot thread and this CPU's idle thread. Interrupts must still be
/// disabled: the timer must not call `schedule` before `current` is valid.
pub fn init() {
    let cpu = cpu::init(0);
    cpu.online.store(true, Ordering::Release);

    // The currently executing boot stack becomes a real thread so the timer can
    // preempt it safely. It exits once the scheduler is started.
    let boot = Box::new(Thread {
        context: Context::zeroed(),
        id: 0,
        name: "boot",
        state: AtomicU8::new(State::Running as u8),
        stack: 0,
        stack_top: 0,
        stack_layout: None,
        cpu: AtomicU32::new(0),
        switches: AtomicU64::new(0),
        domain: domain::kernel(),
        job: crate::job::Job::root(),
        ipc: SpinLock::new(None),
        deadline: AtomicU64::new(0),
        timed_out: AtomicBool::new(false),
        woken_by_kill: AtomicBool::new(false),
        process: SpinLock::new(None),
        signals: crate::signal::SignalState::new(),
        fs_base: AtomicU64::new(0),
    });
    LIVE.fetch_add(1, Ordering::Relaxed);
    // The boot thread is reaped like any other, so it must be charged and
    // attached the same way `create` does; otherwise its reap would release a
    // thread slot it never took.
    boot.job.budget().reserve_thread();
    boot.job.budget().attach_thread(core::ptr::addr_of!(*boot) as usize);
    cpu.current.store(Box::into_raw(boot), Ordering::Relaxed);

    let idle = create(0, domain::kernel(), "idle", idle_entry, 0, None)
        .expect("thread: boot idle");
    cpu.idle.store(idle, Ordering::Relaxed);
    RUNTIME_READY.store(true, Ordering::Release);
}

/// Prepare a non-boot CPU: create its idle thread. `cpu::init` must already have
/// installed this CPU's GS base.
pub fn init_cpu(cpu_id: usize) {
    let cpu = cpu::by_id(cpu_id);
    let idle = create(cpu_id, domain::kernel(), "idle", idle_entry, 0, None)
        .expect("thread: cpu idle");
    cpu.idle.store(idle, Ordering::Relaxed);
}

/// Spawn a kernel thread on the calling CPU.
pub fn spawn(name: &'static str, entry: extern "C" fn(usize) -> !, arg: usize) -> *mut Thread {
    spawn_in(domain::kernel(), name, entry, arg)
}

/// Spawn a thread in `domain` on the calling CPU.
pub fn spawn_in(
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
) -> *mut Thread {
    let cpu = cpu::current();
    spawn_on(
        cpu.id.load(Ordering::Relaxed) as usize,
        domain,
        name,
        entry,
        arg,
    )
}

/// Spawn a thread on a specific CPU's run queue.
///
/// The target CPU is not interrupted; it notices the new thread on its next
/// timer tick. That is enough for M3 and avoids an IPI path before the
/// scheduler has one.
pub fn spawn_on(
    cpu_id: usize,
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
) -> *mut Thread {
    spawn_on_process(cpu_id, domain, name, entry, arg, None)
}

fn spawn_on_process(
    cpu_id: usize,
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Option<Arc<crate::process::Process>>,
) -> *mut Thread {
    // Boot-phase spawns run before any ring-3 image exists, so the pool is
    // reached only through the scheduler's own sequence. They use the whole
    // arena; only calls reachable from ring 3 are held to the user ceiling.
    //
    // A refusal must never panic the boot CPU: a ring-3 thread bomb can fill
    // the user pool and make an unrelated late boot probe fail admission. The
    // probe is reported and skipped; the missing marker fails the boot test,
    // which is the correct signal, without halting the machine.
    match try_spawn_on_process(cpu_id, domain, name, entry, arg, process, MAX_THREADS) {
        Some(thread) => thread,
        None => {
            println!("thread: spawn refused ({name})");
            core::ptr::null_mut()
        }
    }
}

/// Fallible spawn used by ring-3 `SYS_SPAWN`.
///
/// Returns `None` when the live-thread cap is reached or the stack cannot be
/// allocated. The caller turns that into `ENOMEM` instead of letting an
/// allocation failure panic the kernel.
pub fn try_spawn_in_process(
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Arc<crate::process::Process>,
) -> Option<*mut Thread> {
    try_spawn_in_process_with(domain, name, entry, arg, process, USER_THREAD_LIMIT)
}

/// Spawn a ring-3 process into the kernel's reserved thread band.
///
/// Only kernel service startup uses this. A ring-3 caller cannot name it: every
/// spawn syscall goes through [`try_spawn_in_process`], which stops at
/// [`USER_THREAD_LIMIT`]. This is what keeps a user thread bomb from stopping
/// a boot service.
pub fn try_spawn_reserved_in_process(
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Arc<crate::process::Process>,
) -> Option<*mut Thread> {
    try_spawn_in_process_with(domain, name, entry, arg, process, MAX_THREADS)
}

fn try_spawn_in_process_with(
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Arc<crate::process::Process>,
    limit: u64,
) -> Option<*mut Thread> {
    let cpu = cpu::current();
    try_spawn_on_process(
        cpu.id.load(Ordering::Relaxed) as usize,
        domain,
        name,
        entry,
        arg,
        Some(process),
        limit,
    )
}

fn try_spawn_on_process(
    cpu_id: usize,
    domain: Arc<Domain>,
    name: &'static str,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
    process: Option<Arc<crate::process::Process>>,
    limit: u64,
) -> Option<*mut Thread> {
    // Any domain that runs a thread may hold user mappings, so join the
    // revocation registry here: it is the one chokepoint every user thread
    // passes through. Registration deduplicates and drops dead entries.
    crate::domain::register(&domain);
    let thread = create_capped(cpu_id, domain, name, entry, arg, process, limit)?;
    cpu::by_id(cpu_id)
        .run_queue
        .lock()
        .push_back(thread as usize);
    Some(thread)
}

/// The thread currently running on this CPU.
pub fn current() -> *mut Thread {
    cpu::current().current.load(Ordering::Relaxed)
}

/// Forget the calling thread's signal state.
///
/// `exec` keeps the thread but replaces the image, so handler frames recorded
/// against the old image must not survive. Only the owning CPU calls this.
pub fn reset_signals() {
    let current = self::current();
    if current.is_null() {
        return;
    }
    // SAFETY: `current` is the live thread on this CPU and we are its owner.
    unsafe { (*current).signals.reset() };
}

/// Post an asynchronous signal to another thread.
///
/// A running thread observes the pending bit at its next return-to-user
/// boundary. A blocked thread must be woken so it can reach that boundary and
/// return `EINTR` from its wait.
///
/// # Safety
/// `thread` must be a live record. The caller holds a lock that keeps it from
/// being reaped, as the job member list does for `kill`.
pub unsafe fn post_signal(thread: *mut Thread, signal: u64) {
    if thread.is_null() {
        return;
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        if !(*thread).signals.post(signal) || (*thread).signals.ready() == 0 {
            return;
        }
        // The `SeqCst` load of `state` pairs with the `SeqCst` store in
        // `block_until`: either this check sees the thread blocked and wakes
        // it, or the waiter's post-store pending check sees this post and
        // aborts itself. Neither side can sleep through the other.
        let state = (*thread).state.load(Ordering::SeqCst);
        if state == State::Blocked as u8 {
            wake(thread);
        }
    }
}

/// Whether the calling thread has a pending, unblocked catchable signal.
pub fn signal_pending() -> bool {
    let current = self::current();
    !current.is_null() && unsafe { (*current).signals.ready() != 0 }
}

/// Install `addr` as the calling thread's `IA32_FS_BASE`.
///
/// The record is written before the MSR so that a preemption between the two
/// installs the same value on the way back in: the scheduler reads only the
/// record.
pub fn set_fs_base(addr: u64) {
    let current = self::current();
    if current.is_null() {
        return;
    }
    // SAFETY: the caller is the thread itself, running on its own CPU, so no
    // other CPU can be reading this record's `fs_base`.
    unsafe { (*current).fs_base.store(addr, Ordering::Release) };
    // SAFETY: `IA32_FS_BASE` is architecturally defined on every x86-64, and
    // the kernel reads no `FS`-relative state, so the user value cannot
    // affect ring 0.
    unsafe {
        crate::arch::x86_64::wrmsr(crate::arch::x86_64::IA32_FS_BASE, addr);
    }
}

/// The calling thread's `IA32_FS_BASE`, as `arch_prctl` reports it.
pub fn fs_base() -> u64 {
    let current = self::current();
    if current.is_null() {
        return 0;
    }
    // SAFETY: the caller is the thread itself, running on its own CPU.
    unsafe { (*current).fs_base.load(Ordering::Acquire) }
}

/// Threads parked in a blocking IPC call, across all CPUs.
///
/// The timer scans this list for expired deadlines. Entries are added just
/// before the state becomes `Blocked` and removed on wake; a `Running` entry is
/// a thread between those two steps and is left for the next tick.
static BLOCKED: SpinLock<Vec<usize>> = SpinLock::new(Vec::new());

/// Mark a thread blocked until `deadline` (0 means no deadline).
///
/// The caller must have arranged a wakeup first, under the same lock that the
/// waker will use.
///
/// Returns `false` without blocking when the thread's job is already killed or
/// a catchable, unblocked signal is pending; the caller distinguishes the two
/// with [`killed_current`] and [`signal_pending`] and reports `EKILLED` or
/// `EINTR`.
///
/// A frozen job still blocks, because a freeze is meant to pause work until it
/// is thawed.
///
/// # Safety
/// `thread` must be the running thread and must not be woken before it is
/// registered with the primitive that will wake it.
pub unsafe fn block_until(thread: *mut Thread, deadline: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    unsafe {
        if (*thread).job.killed() {
            return false;
        }
        // Do not sleep through a signal that is already deliverable.
        if (*thread).signals.ready() != 0 {
            return false;
        }
        (*thread).deadline.store(deadline, Ordering::Relaxed);
        (*thread).timed_out.store(false, Ordering::Relaxed);
        // Publish the deadline before the state flips, so the timer either
        // sees a `Running` thread (and waits) or a `Blocked` thread with a
        // valid deadline.
        BLOCKED.lock().push(thread as usize);
        // SeqCst pairs with the sender's SeqCst `pending` post and `state`
        // read: a post that lands before this store is seen by the check
        // below, and a post that lands after it is seen by the sender's state
        // read, which then wakes us. One side always wins.
        (*thread).state.store(State::Blocked as u8, Ordering::SeqCst);

        // A kill that raced the state flip may have read `Running` and skipped
        // its wake. `killed` and the state transitions are `SeqCst`, so exactly
        // one side observes the other: either the killer sees `Blocked` and
        // wakes us, or this check sees the kill and we abort the block.
        if (*thread).job.killed() {
            (*thread).state.store(State::Running as u8, Ordering::SeqCst);
            BLOCKED.lock().retain(|&entry| entry != thread as usize);
            return false;
        }

        if (*thread).signals.ready_seqcst() != 0 {
            (*thread).state.store(State::Running as u8, Ordering::SeqCst);
            BLOCKED.lock().retain(|&entry| entry != thread as usize);
            return false;
        }
        true
    }
}

/// Wake every blocked thread whose deadline has passed.
///
/// Called from the timer tick. Threads are collected under the list lock and
/// woken after it is released, so `wake` can remove its own entry.
pub fn check_timeouts(now: u64) {
    // The global live-thread cap bounds the number of expired records. Keep
    // this scratch space on the interrupt stack instead of allocating in IRQ
    // context, where allocator exhaustion would halt the kernel.
    let mut expired = [core::ptr::null_mut(); MAX_THREADS as usize];
    let mut expired_len = 0;
    {
        let mut blocked = BLOCKED.lock();
        let mut index = 0;
        while index < blocked.len() {
            let thread = blocked[index] as *mut Thread;
            // SAFETY: entries are live thread records; a dead or ready one is
            // stale and can be dropped from the list.
            let state = unsafe { (*thread).state.load(Ordering::Acquire) };
            // Only a genuinely blocked thread has a deadline to enforce. A
            // ready, dead, or parked thread is a stale entry and is dropped.
            if state == State::Dead as u8
                || state == State::Ready as u8
                || state == State::Parked as u8
            {
                blocked.swap_remove(index);
                continue;
            }
            if state == State::Blocked as u8 {
                let deadline = unsafe { (*thread).deadline.load(Ordering::Relaxed) };
                if deadline != 0 && now >= deadline {
                    // If the global invariant is ever violated, leave this
                    // waiter registered for the next tick rather than claiming
                    // a wake we cannot retain in the bounded scratch array.
                    if expired_len == expired.len() {
                        index += 1;
                        continue;
                    }
                    // Claim the wake while the list lock is held. A sender or
                    // receiver may be racing to wake the same thread; only the
                    // CAS winner owns the transition, and only the winner may
                    // set `timed_out`. Losing here means a real message won,
                    // so the thread must not report a timeout.
                    //
                    // SAFETY: the thread is blocked and about to be woken.
                    let claimed = unsafe {
                        (*thread)
                            .state
                            .compare_exchange(
                                State::Blocked as u8,
                                State::Ready as u8,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    };
                    if claimed {
                        // SAFETY: we own the transition to Ready.
                        unsafe {
                            (*thread).timed_out.store(true, Ordering::Release);
                        }
                        blocked.swap_remove(index);
                        expired[expired_len] = thread;
                        expired_len += 1;
                        continue;
                    }
                }
            }
            index += 1;
        }
    }
    for &thread in &expired[..expired_len] {
        // The thread is already Ready and not yet in a run queue; we are its
        // only enqueuer. Do not call `wake`, which would race the state check.
        // SAFETY: each thread was blocked and is now owned by its CPU.
        unsafe { enqueue_ready(thread) };
    }
}

/// Whether the calling thread was woken by a deadline. Clears the flag.
pub fn take_timeout() -> bool {
    let thread = current();
    if thread.is_null() {
        return false;
    }
    // SAFETY: `thread` is the calling thread.
    unsafe { (*thread).timed_out.swap(false, Ordering::AcqRel) }
}

/// Longest a blocking syscall may park a thread when the caller asks for no
/// deadline.
///
/// Order I requires that no syscall can block forever. A zero timeout used to
/// mean "never wake"; it now means this bound. Server loops must treat
/// `ETIMEDOUT` as "retry", which they already do for explicit deadlines.
pub const DEFAULT_WAIT_MS: u64 = 60_000;

/// Convert a timeout in milliseconds to an absolute timer tick.
///
/// Zero selects `DEFAULT_WAIT_MS` rather than an unbounded wait. A nonzero
/// request always gets at least one tick so it cannot expire before the caller
/// even blocks.
pub fn deadline_after_ms(ms: u64) -> u64 {
    let ms = if ms == 0 { DEFAULT_WAIT_MS } else { ms };
    let ticks = ms
        .div_ceil(crate::arch::x86_64::apic::TICK_MS)
        .max(1);
    crate::time::ticks().wrapping_add(ticks)
}

/// Put a thread that is already `Ready` onto its CPU's run queue.
///
/// The caller must own the Blocked -> Ready transition and must not enqueue the
/// thread twice. Taking the run-queue lock here is safe from the timer: the
/// lock saves and restores the already-disabled interrupt state.
///
/// # Safety
/// `thread` must be a live thread that is `Ready` and not already queued.
unsafe fn enqueue_ready(thread: *mut Thread) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let target = (*thread).cpu.load(Ordering::Relaxed) as usize;
        cpu::by_id(target)
            .run_queue
            .lock()
            .push_back(thread as usize);
        if target != cpu::current().id.load(Ordering::Relaxed) as usize {
            request_resched(target);
        }
    }
}

/// Ask `cpu` to reschedule. Coalesces repeated requests into one IPI.
fn request_resched(cpu: usize) {
    let target = cpu::by_id(cpu);
    if !target.online.load(Ordering::Acquire) {
        return;
    }
    if !target.resched_pending.swap(true, Ordering::AcqRel) {
        crate::arch::x86_64::apic::send_resched(target.apic_id.load(Ordering::Relaxed));
    }
}

/// Make a blocked thread runnable again.
///
/// A frozen job turns the wake into a park: the primitive that woke the thread
/// has already removed it from its own wait list, so the thread is runnable in
/// principle but must not run until a thaw. A killed job always wins over a
/// freeze, so a kill takes parked threads as well as blocked ones.
///
/// # Safety
/// `thread` must be a live thread that is either blocked or already runnable.
/// A thread that is running on another CPU must not be woken.
pub unsafe fn wake(thread: *mut Thread) {
    if thread.is_null() {
        return;
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        let killed = (*thread).job.killed();
        let target = if !killed && (*thread).job.frozen() {
            State::Parked as u8
        } else {
            State::Ready as u8
        };

        loop {
            // `SeqCst` pairs with the waiter's `SeqCst` `Blocked` store and
            // post-store kill check in `block_until`, so a kill and a block
            // cannot both miss each other.
            let state = (*thread).state.load(Ordering::SeqCst);
            let wakable = state == State::Blocked as u8
                || (killed && state == State::Parked as u8);
            if !wakable {
                return;
            }
            // Mark before the transition so a scheduler that observes Ready
            // also observes that the wait list may still name this thread.
            if killed && state == State::Blocked as u8 {
                (*thread).woken_by_kill.store(true, Ordering::Relaxed);
            }
            if (*thread)
                .state
                .compare_exchange(state, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                BLOCKED.lock().retain(|&entry| entry != thread as usize);
                if target == State::Ready as u8 {
                    // The thread may have been parked on another CPU. If that
                    // CPU is idle or busy with something long, an IPI makes it
                    // pick up the ready thread now instead of at the next tick.
                    enqueue_ready(thread);
                }
                return;
            }
        }
    }
}

/// Resume a thread that a freeze parked.
///
/// A thaw calls this for every member. Threads blocked on a primitive are left
/// alone: they are not parked and will wake through their own path, at which
/// point a still-frozen job parks them again.
///
/// # Safety
/// `thread` must be a live member of the job being thawed.
pub unsafe fn unpark(thread: *mut Thread) {
    if thread.is_null() {
        return;
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        if (*thread)
            .state
            .compare_exchange(
                State::Parked as u8,
                State::Ready as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            enqueue_ready(thread);
        }
    }
}

/// Hand `message` to a blocked receiver and wake it.
///
/// # Safety
/// `thread` must be blocked and registered as a receiver on an endpoint.
pub unsafe fn deliver(thread: *mut Thread, message: Message) {
    // SAFETY: guaranteed by the caller. The receiver is not running, so the
    // handoff slot is free.
    unsafe {
        *(*thread).ipc.lock() = Some(message);
        wake(thread);
    }
}

/// Take a directly delivered message, if one is waiting.
pub fn take_ipc() -> Option<Message> {
    let thread = current();
    if thread.is_null() {
        return None;
    }
    // SAFETY: `thread` is the calling thread.
    unsafe { (*thread).ipc.lock().take() }
}

/// Raw pointer to the calling thread's domain.
///
/// The thread holds the `Arc`, so the pointer stays valid until the thread is
/// reaped. A ring-3 entry path uses this instead of cloning the `Arc`, because
/// it never returns and would otherwise leak the reference.
pub fn current_domain_ptr() -> *const Domain {
    let current = cpu::current().current.load(Ordering::Relaxed);
    // SAFETY: `current` is the live thread on this CPU.
    unsafe { (*current).domain.as_ref() as *const Domain }
}

/// Clone the calling thread's domain reference.
///
/// Used when the kernel must keep a domain alive beyond the current call, such
/// as when a memory object records which domain pays for its frames.
pub fn current_domain_arc() -> Arc<Domain> {
    let current = cpu::current().current.load(Ordering::Relaxed);
    // SAFETY: `current` is the live thread on this CPU.
    unsafe { (*current).domain.clone() }
}

    /// The calling thread's job, or the root job from a kernel context.
    pub fn current_job() -> Arc<crate::job::Job> {
        let current = cpu::current().current.load(Ordering::Relaxed);
        if current.is_null() {
            return crate::job::Job::root();
        }
        // SAFETY: `current` is the live thread on this CPU.
        unsafe { (*current).job.clone() }
    }

/// Whether the calling thread's job has been killed.
///
/// Blocking primitives use this after a wake to remove themselves from their
/// own wait lists before returning `EKILLED`; a kill wake does not know which
/// primitive a thread was waiting on.
pub fn killed_current() -> bool {
    let current = current();
    !current.is_null() && unsafe { (*current).job.killed() }
}

/// Top of the calling thread's kernel stack, for a ring-0 return from ring 3.
pub fn current_stack_top() -> usize {
    let current = cpu::current().current.load(Ordering::Relaxed);
    // SAFETY: `current` is the live thread on this CPU.
    unsafe { (*current).stack_top }
}

/// Give up the CPU for one scheduling round.
pub fn yield_now() {
    let flags = crate::arch::x86_64::save_and_disable_interrupts();
    schedule();
    // SAFETY: `flags` came from this CPU and we are back on the same stack.
    unsafe { crate::arch::x86_64::restore_interrupts(flags) };
}

/// Pick the next ready thread, preferring a job that is inside its CPU share.
///
/// Returns the index of a candidate that is not over quota. If every candidate
/// is over quota, the first one is returned so a lone job still gets the CPU;
/// `note_cpu_throttle` is only recorded when a different job was preferred.
fn choose_candidate(now: u64, candidates: &[*mut Thread], count: usize) -> Option<usize> {
    let mut skipped = false;
    for (index, &candidate) in candidates.iter().enumerate().take(count) {
        if candidate.is_null() {
            continue;
        }
        // SAFETY: the caller drained a live thread from this CPU's run queue.
        let over = unsafe { (*candidate).job.budget().over_cpu_quota(now) };
        if !over {
            if skipped {
                crate::job::note_cpu_throttle();
            }
            return Some(index);
        }
        skipped = true;
    }
    candidates.iter().take(count).position(|&thread| !thread.is_null())
}

/// Round-robin scheduling step. Must be called with interrupts disabled.
///
/// When the running thread is preempted, its entire interrupt handler frame is
/// left on its stack; switching back resumes inside the handler and `iretq`
/// returns to the interrupted code.
pub fn schedule() {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    reap_pending();
    let prev = cpu.current.load(Ordering::Relaxed);
    if prev.is_null() {
        return;
    }

    // SAFETY: `prev` is a live thread owned by this CPU.
    let prev_state = unsafe { (*prev).state.load(Ordering::Relaxed) };
    let idle = cpu.idle.load(Ordering::Relaxed);

    // A stopped job must not keep the CPU. Handle the death or the park before
    // taking the run-queue lock, because recording an exit wakes waiters and a
    // wake enqueues on this same queue.
    let mut requeue = prev_state == State::Running as u8 && prev != idle;
    if requeue {
        // SAFETY: `prev` is live and running on this CPU.
        let killed = unsafe { (*prev).job.killed() };
        let frozen = unsafe { (*prev).job.frozen() };
        if killed {
            // SAFETY: this CPU owns `prev`; the reap slot was drained above, so
            // parking here cannot lose an earlier dead thread.
            unsafe {
                if let Some(process) = (*prev).process.lock().clone() {
                    process.exit(crate::process::KILLED_STATUS);
                }
                (*prev).state.store(State::Dead as u8, Ordering::Relaxed);
                cpu.reap.store(prev, Ordering::Release);
            }
            crate::job::note_killed_thread();
            requeue = false;
        } else if frozen {
            // Frozen is not dead: the thread keeps its stack and its pages and
            // is resumed in place by a thaw.
            // SAFETY: as above.
            unsafe { (*prev).state.store(State::Parked as u8, Ordering::Relaxed) };
            requeue = false;
        }
    }

    let check_frozen = crate::job::any_frozen();

    // Drain this CPU's ready set into a fixed array under the queue lock, then
    // filter and choose without it. Killing or parking a candidate can wake a
    // waiter, and a wake enqueues on this same queue, so those paths must not
    // hold the run-queue lock. `MAX_THREADS` bounds the arena, so the array
    // cannot overflow.
    let mut drained = [0usize; MAX_THREADS as usize];
    let scan_len = {
        // `schedule` already disabled interrupts on this CPU.
        let mut queue = cpu.run_queue.lock_no_irq();
        if requeue {
            // SAFETY: as above.
            unsafe { (*prev).state.store(State::Ready as u8, Ordering::Relaxed) };
            queue.push_back(prev as usize);
        }
        let len = queue.len().min(MAX_THREADS as usize);
        for slot in drained.iter_mut().take(len) {
            *slot = queue.pop_front().unwrap_or(0);
        }
        len
    };

    let mut eligible = [core::ptr::null_mut(); MAX_THREADS as usize];
    let mut count = 0;
    for &addr in drained.iter().take(scan_len) {
        let candidate = addr as *mut Thread;
        if candidate.is_null() {
            continue;
        }

        // A killed thread that is only ready must not execute even one slice.
        // A thread that the kill woke out of `Blocked` may still be named by a
        // primitive's wait list, so it must run once to remove itself; the
        // syscall gate or the next tick then stops it. A thread that was
        // already ready (a fresh spawn, or work queued before the kill) has no
        // such list, so it can be reclaimed here. `prev` is still running on
        // this CPU's stack and is handled by the top-of-schedule check.
        // SAFETY: run-queue entries are live threads.
        if candidate != prev && unsafe { (*candidate).job.killed() } {
            // SAFETY: as above.
            if unsafe { !(*candidate).woken_by_kill.load(Ordering::Relaxed) } {
                // SAFETY: the candidate was removed from its run queue and is
                // not running, so neither its stack nor its record is
                // referenced, and no wait list can name it.
                unsafe {
                    (*candidate).state.store(State::Dead as u8, Ordering::Relaxed);
                    if let Some(process) = (*candidate).process.lock().clone() {
                        process.exit(crate::process::KILLED_STATUS);
                    }
                    reap(candidate);
                }
                crate::job::note_killed_thread();
                continue;
            }
        }

        // A frozen job's threads do not run, even if they were made ready
        // before the freeze (a wake, a fresh spawn, or a task that was already
        // queued). Parking them here is what makes freeze hold from the moment
        // it is requested, not just at the next preemption.
        let park =
            check_frozen && unsafe { (*candidate).job.frozen() && !(*candidate).job.killed() };
        if park {
            // SAFETY: as above. A thaw unparks it; a kill still takes it.
            unsafe { (*candidate).state.store(State::Parked as u8, Ordering::Relaxed) };
            continue;
        }

        eligible[count] = candidate;
        count += 1;
    }

    // Prefer a job that is still inside its CPU-share window. If every
    // candidate is over quota, the oldest one runs anyway: a lone job must not
    // waste the CPU just because no neighbour exists to take the slice.
    let now = crate::time::ticks();
    let chosen = choose_candidate(now, &eligible, count);

    {
        let mut queue = cpu.run_queue.lock_no_irq();
        for (index, &thread) in eligible.iter().enumerate().take(count) {
            if Some(index) != chosen {
                queue.push_back(thread as usize);
            }
        }
    }

    let next = match chosen {
        Some(index) => eligible[index],
        None => idle,
    };
    if next.is_null() {
        return;
    }

    if next == prev {
        // SAFETY: as above.
        unsafe { (*prev).state.store(State::Running as u8, Ordering::Relaxed) };
        return;
    }

    // SAFETY: both pointers are live threads; the run-queue lock is released.
    unsafe {
        // Install the next thread's address space before the switch. Every full
        // root maps the kernel higher half, so `prev`'s stack stays valid until
        // `switch_context` has moved to `next`'s stack.
        //
        // Two domains never share a full root (each owns its own), so an
        // unchanged root means an unchanged user root too. Skipping the stores
        // in the common same-domain switch keeps a hot context switch from
        // writing per-CPU state that is already correct.
        let next_root = (*next).domain.root();
        if next_root != (*prev).domain.root() {
            crate::arch::x86_64::write_cr3(next_root as u64);
            cpu.kcr3.store(next_root as u64, Ordering::Relaxed);
            cpu.ucr3
                .store((*next).domain.user_root() as u64, Ordering::Relaxed);
        }
        // A ring-3 entry lands on this thread's own kernel stack.
        if (*next).stack_top != 0 {
            crate::arch::x86_64::gdt::set_rsp0(
                cpu.id.load(Ordering::Relaxed) as usize,
                (*next).stack_top as u64,
            );
            cpu.syscall_rsp
                .store((*next).stack_top as u64, Ordering::Relaxed);
        } else {
            cpu.syscall_rsp.store(0, Ordering::Relaxed);
        }

        // The MSR belongs to the ring-3 thread that runs next. The kernel
        // reads no `FS` state, so installing the user value here cannot
        // affect ring 0, and doing it before the switch means the thread
        // finds its base installed the moment it runs.
        crate::arch::x86_64::wrmsr(
            crate::arch::x86_64::IA32_FS_BASE,
            (*next).fs_base.load(Ordering::Relaxed),
        );
        (*next).state.store(State::Running as u8, Ordering::Relaxed);
        (*next).switches.fetch_add(1, Ordering::Relaxed);
        (*prev).switches.fetch_add(1, Ordering::Relaxed);
        cpu.current.store(next, Ordering::Relaxed);
        cpu.switches.fetch_add(1, Ordering::Relaxed);
        switch_context(
            core::ptr::addr_of_mut!((*prev).context),
            core::ptr::addr_of!((*next).context),
        );
    }

    // We are running again, on this thread's own stack. If the thread that
    // switched to us had died, its stack is now free.
    reap_pending();
}

/// Abandon the boot context and enter this CPU's idle thread. Never returns.
pub fn start_cpu() -> ! {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    reap_pending();
    let prev = cpu.current.load(Ordering::Relaxed);
    if !prev.is_null() {
        // SAFETY: the boot context is live but about to be abandoned.
        unsafe { (*prev).state.store(State::Dead as u8, Ordering::Relaxed) };
        cpu.reap.store(prev, Ordering::Release);
    }

    let idle = cpu.idle.load(Ordering::Relaxed);
    assert!(!idle.is_null(), "start_cpu: no idle thread");

    // SAFETY: `idle` is a fresh thread created by `init`/`init_cpu`.
    unsafe {
        (*idle).state.store(State::Running as u8, Ordering::Relaxed);
    }
    cpu.current.store(idle, Ordering::Relaxed);

    let mut boot = Context::zeroed();
    // SAFETY: switching to a brand-new context; the old one is discarded. The
    // idle thread's `FS` base is zero, and installing it here keeps the rule
    // that every context switch installs the incoming thread's base.
    unsafe {
        crate::arch::x86_64::wrmsr(crate::arch::x86_64::IA32_FS_BASE, 0);
        switch_context(
            &mut boot as *mut Context,
            core::ptr::addr_of!((*idle).context),
        );
    }
    unreachable!("idle thread returned to start_cpu")
}

/// Terminate the calling thread.
pub fn exit() -> ! {
    thread_exit()
}

/// Called by the trampoline if a thread entry function ever returns.
#[no_mangle]
pub extern "C" fn thread_exit() -> ! {
    crate::arch::x86_64::disable_interrupts();

    let cpu = cpu::current();
    reap_pending();
    let prev = cpu.current.load(Ordering::Relaxed);
    if !prev.is_null() {
        // SAFETY: the current thread is live.
        unsafe { (*prev).state.store(State::Dead as u8, Ordering::Relaxed) };
        // Park it; the next thread to run here frees the stack and record.
        cpu.reap.store(prev, Ordering::Release);
    }

    schedule();
    // A dead thread is never requeued; reaching here would be a scheduler bug.
    crate::arch::x86_64::halt_loop()
}

extern "C" fn idle_entry(_arg: usize) -> ! {
    loop {
        // SAFETY: `hlt` at CPL0 waits for the next interrupt.
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
