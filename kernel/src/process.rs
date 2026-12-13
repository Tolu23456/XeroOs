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

use alloc::sync::Arc;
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

struct State {
    status: Option<u64>,
    waiters: Vec<*mut Thread>,
}

// SAFETY: every pointer in `State` is dereferenced only while the process lock
// is held, and a waiter stays alive until it is woken or removes itself.
unsafe impl Send for State {}

pub struct Process {
    id: u64,
    state: SpinLock<State>,
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);

impl Process {
    /// Create a process record. The child thread owns the domain; the process
    /// only carries the identity and the exit status a parent can wait on.
    pub fn new(_domain: &Arc<Domain>) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_PID.fetch_add(1, Ordering::Relaxed),
            state: SpinLock::new(State {
                status: None,
                waiters: Vec::new(),
            }),
        })
    }

    pub fn id(&self) -> u64 {
        self.id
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
        let mut state = self.state.lock();
        if state.status.is_some() {
            return;
        }
        state.status = Some(status);
        for waiter in core::mem::take(&mut state.waiters) {
            // SAFETY: the waiter is a live record. It cannot leave `wait` or be
            // reaped while `state` is held, because both paths take this lock.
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
    println!("    process: ok");
}
