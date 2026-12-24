//! Processes: a domain plus a thread plus an exit status.
//!
//! The kernel already isolates a domain and schedules a thread. A process ties
//! the two together for supervision: a parent holds a capability on it, can
//! wait for it to finish, and receives the status the child exited with. The
//! process keeps only a weak reference to its domain, because the child thread
//! owns the domain and destroys it when the thread is reaped; a strong link here
//! would keep a dead address space alive for as long as any parent held the
//! process handle.
//!
//! Waiting uses the same blocking rules as IPC: a waiter blocks and registers
//! under the process lock, and the exiting side drains and wakes every waiter
//! while holding that same lock. Exactly one side wins any race, and a woken
//! waiter cannot return from `wait` or be reaped until the wake is delivered.
//!
//! M11c adds the relationships a Linux process tree needs. A forked child
//! records its parent, the parent records the child, and an exit wakes a parent
//! that is waiting for *any* child, not only one waiting on that exact process.
//! The lock order this requires is one-directional: a parent may look at a
//! child's status while holding its own lock, so a child releases its own lock
//! before it wakes its parent. Holding both in the other order would deadlock
//! the moment a parent scanned while a child exited.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::domain::Domain;
use crate::sync::SpinLock;
use crate::thread::{self, Thread};

/// Exit status encoded for a ring-3 fault. The low bits carry the vector, so a
/// supervisor can tell a crash from a deliberate nonzero exit.
pub const FAULT_STATUS_BASE: u64 = 0xFA17_0000;
/// Exit status recorded when a job kill stops a process.
pub const KILLED_STATUS: u64 = 0x4B11_0000;

/// Kernel error: no process is waiting for this child.
///
/// Linux reports this as `ECHILD`; the personality's translation table maps
/// this number, so a caller never sees the kernel's internal encoding.
pub const ECHILD: u64 = u64::MAX - 12;
/// Kernel error: no process names this pid.
pub const ESRCH: u64 = u64::MAX - 13;

/// Most children one process may accumulate before a fork is refused.
///
/// A zombie stays in its parent's list until it is waited for, so an unwaited
/// child is not free: without a bound, forking without waiting would grow this
/// vector without limit. The ceiling is far above any shell's fan-out and turns
/// the pathological case into `EAGAIN` at the process that caused it.
const MAX_CHILDREN: usize = 16;

/// Most processes the pid registry keeps at once.
const MAX_REGISTRY: usize = 128;

struct State {
    status: Option<u64>,
    waiters: Vec<*mut Thread>,
    /// Live children, strongest reference first. A child leaves this list when
    /// it is reaped by `wait`, or when this process is destroyed.
    children: Vec<Arc<Process>>,
    /// The parent this process was forked from, weakly: a parent outliving its
    /// child is the common case, the reverse must not pin an address space.
    parent: Weak<Process>,
    /// The thread this process runs in, if it has one. Guarded by this lock so
    /// a signal sender never dereferences a record the reaper is freeing.
    thread: Option<*mut Thread>,
}

// SAFETY: every pointer in `State` is dereferenced only while the process lock
// is held, and a waiter stays alive until it is woken or removes itself. The
// thread pointer is cleared by the reaper under the same lock before the
// record it names is freed.
unsafe impl Send for State {}

pub struct Process {
    id: u64,
    state: SpinLock<State>,
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);

/// Live processes, weakly, so `kill` can reach a target by pid without keeping
/// a finished process alive. Entries are pruned on every insert, which bounds
/// the vector by the number of live processes rather than by history.
static REGISTRY: SpinLock<Vec<Weak<Process>>> = SpinLock::new(Vec::new());

fn register(process: &Arc<Process>) {
    let mut registry = REGISTRY.lock();
    registry.retain(|entry| entry.strong_count() > 0);
    if registry.len() >= MAX_REGISTRY || registry.try_reserve(1).is_err() {
        return;
    }
    registry.push(Arc::downgrade(process));
}

/// The live process named `pid`, if any.
pub fn lookup(pid: u64) -> Option<Arc<Process>> {
    let mut registry = REGISTRY.lock();
    let found = registry
        .iter()
        .find(|entry| entry.upgrade().is_some_and(|process| process.id() == pid))
        .and_then(|entry| entry.upgrade());
    registry.retain(|entry| entry.strong_count() > 0);
    found
}

/// The calling thread's process, when it is supervised.
pub fn current_process() -> Option<Arc<Process>> {
    let thread = thread::current();
    if thread.is_null() {
        return None;
    }
    // SAFETY: `thread` is the live thread on this CPU.
    unsafe { (*thread).process.lock().clone() }
}

impl Process {
    /// Create a process record. The child thread owns the domain; the process
    /// only carries the identity and the exit status a parent can wait on.
    pub fn new(_domain: &Arc<Domain>) -> Arc<Self> {
        let process = Arc::new(Self {
            id: NEXT_PID.fetch_add(1, Ordering::Relaxed),
            state: SpinLock::new(State {
                status: None,
                waiters: Vec::new(),
                children: Vec::new(),
                parent: Weak::new(),
                thread: None,
            }),
        });
        register(&process);
        process
    }

    /// Create the child half of a fork and link it to `parent`.
    ///
    /// Returns `None` when the parent already holds [`MAX_CHILDREN`] children,
    /// which is the fork bomb's own ceiling: the caller reports `EAGAIN` and no
    /// address space has been copied yet.
    pub fn fork_child(parent: &Arc<Process>) -> Option<Arc<Self>> {
        let child = Arc::new(Self {
            id: NEXT_PID.fetch_add(1, Ordering::Relaxed),
            state: SpinLock::new(State {
                status: None,
                waiters: Vec::new(),
                children: Vec::new(),
                parent: Arc::downgrade(parent),
                thread: None,
            }),
        });
        {
            let mut state = parent.state.lock();
            if state.children.len() >= MAX_CHILDREN || state.children.try_reserve(1).is_err() {
                return None;
            }
            state.children.push(child.clone());
        }
        register(&child);
        Some(child)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// The pid of the process this one was forked from, or `0` for the
    /// initial process, whose parent never existed.
    ///
    /// The parent reference is weak, so a parent that exited and was reaped
    /// first leaves nothing to report: `getppid` then sees 0, where Linux
    /// would name the init process this kernel does not have.
    pub fn parent_id(&self) -> u64 {
        let parent = self.state.lock().parent.clone();
        parent.upgrade().map(|process| process.id()).unwrap_or(0)
    }

    /// Record `thread` as the one this process runs in.
    pub fn attach_thread(&self, thread: *mut Thread) {
        self.state.lock().thread = Some(thread);
    }

    /// Drop `thread` from this process, if it is still the recorded one.
    pub fn detach_thread(&self, thread: *mut Thread) {
        let mut state = self.state.lock();
        if state.thread == Some(thread) {
            state.thread = None;
        }
    }

    /// Drop `child` from this process before it ever runs.
    ///
    /// A fork that fails after the parent/child link was made must not leave a
    /// record with no thread behind it: `wait4` would block on a process that
    /// will never exit. The child was never observable from user mode, so no
    /// status is owed for it.
    pub fn abandon_child(&self, child: &Arc<Process>) {
        let mut state = self.state.lock();
        if let Some(index) = state
            .children
            .iter()
            .position(|entry| Arc::ptr_eq(entry, child))
        {
            state.children.swap_remove(index);
        }
    }

    /// Post `signal` to this process's thread, or test reachability when
    /// `signal` is zero.
    ///
    /// Everything that decides *whether* the sender may signal lives here,
    /// under the lock that keeps the thread record alive, because the pointer
    /// is only valid while this lock is held: the reaper clears it under the
    /// same lock before freeing the record it names.
    pub fn signal(&self, signal: u64, job: &Arc<crate::job::Job>) -> Result<(), u64> {
        let state = self.state.lock();
        let Some(thread) = state.thread else {
            // A process that has finished has nothing left to deliver to, and
            // the pid still names it until the parent reaps it.
            return Ok(());
        };
        // SAFETY: the process lock is held, which is exactly what keeps the
        // reaper from clearing `thread` and freeing the record.
        unsafe {
            if !Arc::ptr_eq(&(*thread).job, job) {
                // Authority does not widen with the personality: a Linux
                // program may only reach processes in its own job.
                return Err(crate::user::EPERM);
            }
            if (*thread).domain.personality() != crate::linux::Personality::Linux {
                return Err(ESRCH);
            }
            if signal == 0 {
                // The existence probe: reachability is all it asks for.
                return Ok(());
            }
            if !crate::signal::postable(signal) {
                return Err(crate::user::EINVAL);
            }
            crate::thread::post_signal(thread, signal);
            Ok(())
        }
    }

    /// Record the exit status and wake every waiter.
    ///
    /// The first exit wins. A later call (for example, the fault path racing a
    /// normal exit) is ignored, so a supervisor never sees the status change.
    ///
    /// The waiter list lock is held across the wake, mirroring a job kill. A
    /// woken waiter removes itself from the list under the same lock before it
    /// can return from `wait`, exit, and be reaped, so this loop never touches
    /// a freed thread record.
    pub fn exit(&self, status: u64) {
        let parent = {
            let mut state = self.state.lock();
            if state.status.is_some() {
                return;
            }
            state.status = Some(status);
            for waiter in core::mem::take(&mut state.waiters) {
                // SAFETY: the waiter is a live record. It cannot leave `wait` or
                // be reaped while `state` is held, because both paths take this
                // lock.
                unsafe { thread::wake(waiter) };
            }
            state.parent.clone()
        };
        // A parent blocked in `wait4` registered on its own list, so the exit
        // has to wake it there too. This process's lock is released first: the
        // parent takes a child's lock while it scans, and holding both locks in
        // that order from this side would deadlock the two.
        if let Some(parent) = parent.upgrade() {
            parent.wake_waiters();
        }
    }

    /// Wake every waiter registered on this process.
    fn wake_waiters(&self) {
        let mut state = self.state.lock();
        for waiter in core::mem::take(&mut state.waiters) {
            // SAFETY: same argument as `exit`: the waiter cannot leave its wait
            // or be reaped while this lock is held.
            unsafe { thread::wake(waiter) };
        }
    }

    /// Current exit status, if the process has finished.
    pub fn status(&self) -> Option<u64> {
        self.state.lock().status
    }

    /// Block until the process exits, or until `deadline` (0 means never).
    pub fn wait(&self, deadline: u64) -> Result<u64, u64> {
        loop {
            let current = thread::current();
            let mut state = self.state.lock();
            if let Some(status) = state.status {
                return Ok(status);
            }

            // SAFETY: `current` is the calling thread, which is running now.
            if !unsafe { thread::block_until(current, deadline) } {
                return Err(if thread::killed_current() {
                    crate::job::EKILLED
                } else {
                    crate::signal::EINTR
                });
            }
            state.waiters.push(current);
            drop(state);
            thread::yield_now();

            // A kill wake can arrive from the job, not this process. Remove the
            // entry so a later exit never wakes a reaped record.
            if thread::killed_current() {
                let mut state = self.state.lock();
                if let Some(index) = state.waiters.iter().position(|&thread| thread == current) {
                    state.waiters.swap_remove(index);
                }
                return Err(crate::job::EKILLED);
            }

            if thread::take_timeout() {
                let mut state = self.state.lock();
                if let Some(index) = state.waiters.iter().position(|&thread| thread == current) {
                    state.waiters.swap_remove(index);
                    return Err(crate::cap::ETIMEDOUT);
                }
                // The exiting side already drained the list and set the status;
                // loop and return it.
            }

            // A catchable signal makes the wait interruptible. Report an exit
            // that raced the signal first: the parent asked for the status and
            // it is available now.
            if thread::signal_pending() {
                let mut state = self.state.lock();
                if let Some(status) = state.status {
                    return Ok(status);
                }
                if let Some(index) = state.waiters.iter().position(|&thread| thread == current) {
                    state.waiters.swap_remove(index);
                }
                return Err(crate::signal::EINTR);
            }
        }
    }

    /// Block until one of this process's children matching `want` has exited.
    ///
    /// `want` is the pid a Linux `wait4` named: a positive pid selects that
    /// child, `-1` selects any child. The scan and the waiter registration
    /// happen under one lock acquisition, so a child that exits in between is
    /// either seen by the scan or wakes the waiter; it cannot be missed.
    ///
    /// Returns the child's pid and its raw exit status. `nohang` reports "no
    /// child has exited yet" as `Ok((0, 0))` instead of blocking. An error is
    /// [`ECHILD`] when no child matches, [`ESRCH`] is never returned here, and
    /// the blocking errors are the ones [`wait`](Self::wait) reports.
    pub fn wait_child(&self, want: i64, deadline: u64, nohang: bool) -> Result<(u64, u64), u64> {
        let current = thread::current();
        loop {
            let mut state = self.state.lock();
            let mut matched = false;
            let mut found: Option<(usize, u64, u64)> = None;
            for (index, child) in state.children.iter().enumerate() {
                if want >= 0 && child.id != want as u64 {
                    continue;
                }
                matched = true;
                // The child's own lock is taken under this one, which is the
                // only nesting direction: `exit` releases it before it comes
                // back here to wake us.
                if let Some(status) = child.status() {
                    found = Some((index, child.id, status));
                    break;
                }
            }
            if let Some((index, pid, status)) = found {
                // Reap: the zombie's status has been handed to the caller, so
                // the parent no longer owes it a slot.
                state.children.swap_remove(index);
                return Ok((pid, status));
            }
            if !matched {
                return Err(ECHILD);
            }
            if nohang {
                return Ok((0, 0));
            }

            // SAFETY: `current` is the calling thread, which is running now.
            if !unsafe { thread::block_until(current, deadline) } {
                return Err(if thread::killed_current() {
                    crate::job::EKILLED
                } else {
                    crate::signal::EINTR
                });
            }
            state.waiters.push(current);
            drop(state);
            thread::yield_now();

            if thread::killed_current() {
                self.remove_waiter(current);
                return Err(crate::job::EKILLED);
            }
            if thread::take_timeout() && self.remove_waiter(current) {
                return Err(crate::cap::ETIMEDOUT);
            }
            if thread::signal_pending() {
                self.remove_waiter(current);
                return Err(crate::signal::EINTR);
            }
        }
    }

    /// Remove `thread` from this process's waiter list. Returns whether it was
    /// still registered: a false means the exiting side already woke it and the
    /// wake must not be reported as a timeout or a signal.
    fn remove_waiter(&self, thread: *mut Thread) -> bool {
        let mut state = self.state.lock();
        match state
            .waiters
            .iter()
            .position(|&entry| entry == thread)
        {
            Some(index) => {
                state.waiters.swap_remove(index);
                true
            }
            None => false,
        }
    }
}

/// Signal the calling thread's process, if it has one.
///
/// Called from `SYS_EXIT` and from the ring-3 fault path. Kernel threads and
/// the original test programs have no process record, so this is a no-op there.
pub fn exit_current(status: u64) {
    let thread = thread::current();
    if thread.is_null() {
        return;
    }
    // SAFETY: `thread` is the calling thread and is alive for this call.
    let process = unsafe { (*thread).process.lock().clone() };
    if let Some(process) = process {
        process.exit(status);
    }
}

/// Deterministic checks that need no scheduling.
pub fn self_test() {
    let domain = Arc::new(Domain::new(30, "process-test", 8, 8));
    let process = Process::new(&domain);
    assert!(process.id() != 0, "process: id");
    assert_eq!(process.status(), None, "process: fresh status");
    process.exit(7);
    assert_eq!(process.status(), Some(7), "process: exit status");
    process.exit(9);
    assert_eq!(process.status(), Some(7), "process: second exit overwrote status");
    assert!(
        lookup(process.id()).is_some_and(|found| found.id() == process.id()),
        "process: registry lookup"
    );
    println!("    process: ok");
}
