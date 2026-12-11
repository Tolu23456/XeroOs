//! Jobs: the budget and lifecycle unit above a domain.
//!
//! Order II says nothing may take more than its share, and Order I says nothing
//! may refuse to be stopped. A [`Job`] is where both become mechanism. It owns
//! the counters a workload spends (frames, threads, child jobs) and the state a
//! teardown flips (running, frozen, killed). Every [`Domain`] belongs to
//! exactly one job, so every allocation and every thread is charged somewhere
//! that can be bounded and stopped.
//!
//! The tree matters for containment: killing a job kills its descendants, so a
//! supervisor can end an application and everything it started without knowing
//! what that application spawned.
//!
//! A job never points strongly at a domain, and a domain holds its job strongly
//! only. The thread pointers in [`Budget`] are raw because the thread record
//! owns the reverse edge; a member removes itself under the same lock a kill
//! holds, so a kill never touches a freed record.
//!
//! [`Domain`]: crate::domain::Domain

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::sync::SpinLock;

/// The job was killed while the caller was waiting or allocating.
pub const EKILLED: u64 = u64::MAX - 7;

/// Longest job name, in bytes.
pub const JOB_NAME_MAX: usize = 16;

/// Most live jobs at once. A job tree is a control-plane structure, not a
/// per-request object, so a small cap is enough and keeps a runaway supervisor
/// from growing the kernel heap.
pub const MAX_JOBS: usize = 64;

static LIVE_JOBS: AtomicUsize = AtomicUsize::new(0);

/// Jobs currently frozen.
///
/// The scheduler reads this on every selection to decide whether it must check
/// each candidate's job. Freeze is rare, so the common path is one relaxed load
/// and no job dereference at all.
static FROZEN_JOBS: AtomicUsize = AtomicUsize::new(0);

/// Whether any job is frozen, so the scheduler must check candidates.
pub fn any_frozen() -> bool {
    FROZEN_JOBS.load(Ordering::Relaxed) > 0
}

/// Lifecycle state shared by every domain in a job.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Running = 0,
    Frozen = 1,
    Killed = 2,
}

/// A job's ceilings. `usize::MAX` means unlimited; only the root job uses it.
#[derive(Clone, Copy)]
pub struct Limits {
    pub frames: usize,
    pub threads: usize,
    pub children: usize,
}

impl Limits {
    pub const UNLIMITED: Self = Self {
        frames: usize::MAX,
        threads: usize::MAX,
        children: usize::MAX,
    };
}

/// The spend counters and lifecycle state of one job.
///
/// Domains and threads hold this through an `Arc` so the hot paths (a frame
/// allocation, a scheduler decision) never take a lock just to find out
/// whether they are over budget or killed.
pub struct Budget {
    limits: Limits,
    frames: AtomicUsize,
    threads: AtomicUsize,
    children: AtomicUsize,
    state: AtomicU8,
    /// Live thread records belonging to this job, as raw pointers.
    ///
    /// A kill walks this list to wake blocked members; a reaped thread removes
    /// itself before its record is freed.
    members: SpinLock<Vec<usize>>,
}

impl Budget {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            frames: AtomicUsize::new(0),
            threads: AtomicUsize::new(0),
            children: AtomicUsize::new(0),
            state: AtomicU8::new(State::Running as u8),
            members: SpinLock::new(Vec::new()),
        }
    }

    fn reserve(counter: &AtomicUsize, limit: usize) -> bool {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return false;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(counter: &AtomicUsize, count: usize) {
        let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_sub(count))
        });
    }

    /// Charge one frame, or refuse at the job's ceiling.
    pub fn reserve_frame(&self) -> bool {
        Self::reserve(&self.frames, self.limits.frames)
    }

    pub fn release_frames(&self, count: usize) {
        Self::release(&self.frames, count);
    }

    /// Charge one thread record, or refuse at the job's ceiling.
    pub fn reserve_thread(&self) -> bool {
        Self::reserve(&self.threads, self.limits.threads)
    }

    pub fn release_thread(&self) {
        Self::release(&self.threads, 1);
    }

    /// Charge one child job, or refuse at the job's ceiling.
    pub fn reserve_child(&self) -> bool {
        Self::reserve(&self.children, self.limits.children)
    }

    pub fn release_child(&self) {
        Self::release(&self.children, 1);
    }

    pub fn frames(&self) -> usize {
        self.frames.load(Ordering::Acquire)
    }

    pub fn threads(&self) -> usize {
        self.threads.load(Ordering::Acquire)
    }

    pub fn children(&self) -> usize {
        self.children.load(Ordering::Acquire)
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn killed(&self) -> bool {
        self.state.load(Ordering::Acquire) == State::Killed as u8
    }

    pub fn frozen(&self) -> bool {
        self.state.load(Ordering::Acquire) == State::Frozen as u8
    }

    /// Freeze a running job. A killed job stays killed.
    pub fn freeze(&self) {
        if self
            .state
            .compare_exchange(
                State::Running as u8,
                State::Frozen as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            FROZEN_JOBS.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Resume a frozen job. A killed job stays killed.
    pub fn thaw(&self) {
        if self
            .state
            .compare_exchange(
                State::Frozen as u8,
                State::Running as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            FROZEN_JOBS.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Kill a job. Terminal: no later thaw can revive it.
    pub fn kill(&self) {
        if self.state.swap(State::Killed as u8, Ordering::AcqRel)
            == State::Frozen as u8
        {
            // A frozen job is no longer paused, it is over; keep the scheduler's
            // fast-path counter honest.
            FROZEN_JOBS.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn attach_thread(&self, thread: usize) {
        self.members.lock().push(thread);
    }

    pub fn detach_thread(&self, thread: usize) {
        self.members.lock().retain(|&entry| entry != thread);
    }

    /// Wake every member that is blocked, so it observes the new state.
    ///
    /// The member list lock is held across the wake. A reaped thread removes
    /// itself under the same lock, so no wake can touch a freed record, and the
    /// critical section is bounded by the job's thread ceiling.
    fn wake_members(&self) {
        let members = self.members.lock();
        for &thread in members.iter() {
            // SAFETY: the member list owns a live record until that thread
            // removes itself under this lock during reap.
            unsafe { crate::thread::wake(thread as *mut crate::thread::Thread) };
        }
    }

    /// Resume every member that a freeze parked.
    ///
    /// Blocked members are deliberately untouched: they are not parked, and
    /// their own primitive will resume them. A still-frozen job parks them
    /// again at that point.
    fn unpark_members(&self) {
        let members = self.members.lock();
        for &thread in members.iter() {
            // SAFETY: as in `wake_members`.
            unsafe { crate::thread::unpark(thread as *mut crate::thread::Thread) };
        }
    }
}

struct Children {
    parent: Option<Weak<Job>>,
    list: SpinLock<Vec<Weak<Job>>>,
}

/// A budget with an identity and a place in the job tree.
pub struct Job {
    pub id: u64,
    name: [u8; JOB_NAME_MAX],
    name_len: usize,
    budget: Arc<Budget>,
    tree: Children,
    root: bool,
}

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

impl Job {
    fn new(name: &[u8], limits: Limits, parent: Option<Weak<Job>>, root: bool) -> Option<Arc<Self>> {
        // Admission is charged before the object is built, so a refused job
        // never has to be torn down.
        if LIVE_JOBS.try_update(Ordering::AcqRel, Ordering::Acquire, |live| {
            (live < MAX_JOBS).then_some(live + 1)
        })
        .is_err()
        {
            return None;
        }

        let mut stored = [0u8; JOB_NAME_MAX];
        let len = name.len().min(JOB_NAME_MAX);
        stored[..len].copy_from_slice(&name[..len]);

        Some(Arc::new(Self {
            id: NEXT_JOB.fetch_add(1, Ordering::Relaxed),
            name: stored,
            name_len: len,
            budget: Arc::new(Budget::new(limits)),
            tree: Children {
                parent,
                list: SpinLock::new(Vec::new()),
            },
            root,
        }))
    }

    /// The unlimited job every boot-time domain starts in.
    pub fn root() -> Arc<Job> {
        static ROOT: SpinLock<Option<Arc<Job>>> = SpinLock::new(None);
        let mut root = ROOT.lock();
        if let Some(job) = root.as_ref() {
            return job.clone();
        }
        let job = Job::new(b"root", Limits::UNLIMITED, None, true).expect("job: root admission");
        *root = Some(job.clone());
        job
    }

    pub fn budget(&self) -> &Arc<Budget> {
        &self.budget
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// Create a child job whose ceilings never exceed what this job has left.
    ///
    /// Returns `None` when this job is already killed, the child budget is
    /// exhausted, or the global job ceiling is reached. The state check happens
    /// under the children lock that a kill takes, so a child either appears
    /// before a kill (and is killed with the tree) or is refused.
    pub fn child(self: &Arc<Self>, name: &[u8], request: Limits) -> Option<Arc<Job>> {
        // Read what is left before charging this child, so its ceilings describe
        // the parent's budget and not the parent's budget minus one slot.
        let remaining = Limits {
            frames: self.remaining_frames(),
            threads: self.remaining_threads(),
            children: self.remaining_children(),
        };
        if self.budget.killed() || !self.budget.reserve_child() {
            return None;
        }

        let limits = Limits {
            frames: clamp(request.frames, remaining.frames),
            threads: clamp(request.threads, remaining.threads),
            children: clamp(request.children, remaining.children),
        };

        let child = match Job::new(name, limits, Some(Arc::downgrade(self)), false) {
            Some(child) => child,
            None => {
                self.budget.release_child();
                return None;
            }
        };

        let mut list = self.tree.list.lock();
        if self.budget.killed() {
            drop(list);
            self.budget.release_child();
            return None;
        }
        list.push(Arc::downgrade(&child));
        Some(child)
    }

    fn remaining_frames(&self) -> usize {
        self.budget
            .limits()
            .frames
            .saturating_sub(self.budget.frames())
    }

    fn remaining_threads(&self) -> usize {
        self.budget
            .limits()
            .threads
            .saturating_sub(self.budget.threads())
    }

    fn remaining_children(&self) -> usize {
        self.budget
            .limits()
            .children
            .saturating_sub(self.budget.children())
    }

    /// Stop every thread in this job and every descendant.
    pub fn kill(self: &Arc<Self>) {
        self.budget.kill();
        self.budget.wake_members();
        for child in self.live_children() {
            child.kill();
        }
    }

    /// Pause this job and its descendants without losing their memory.
    pub fn freeze(self: &Arc<Self>) {
        self.budget.freeze();
        for child in self.live_children() {
            child.freeze();
        }
    }

    /// Resume a frozen job tree. A killed branch stays dead.
    pub fn thaw(self: &Arc<Self>) {
        self.budget.thaw();
        // A killed job never revives, so never resume its parked threads.
        if !self.budget.killed() {
            self.budget.unpark_members();
        }
        for child in self.live_children() {
            child.thaw();
        }
    }

    fn live_children(&self) -> Vec<Arc<Job>> {
        let list = self.tree.list.lock();
        list.iter().filter_map(Weak::upgrade).collect()
    }

    pub fn killed(&self) -> bool {
        self.budget.killed()
    }

    pub fn frozen(&self) -> bool {
        self.budget.frozen()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        LIVE_JOBS.fetch_sub(1, Ordering::AcqRel);
        if self.root {
            return;
        }
        if let Some(parent) = self.tree.parent.as_ref().and_then(Weak::upgrade) {
            parent.budget.release_child();
        }
    }
}

/// A child may ask for at most what the parent has not already spent.
fn clamp(request: usize, remaining: usize) -> usize {
    if remaining == usize::MAX {
        request
    } else {
        request.min(remaining)
    }
}

static KILLED_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Record that the scheduler stopped a thread because its job was killed.
pub fn note_killed_thread() {
    KILLED_THREADS.fetch_add(1, Ordering::Relaxed);
}

/// Threads stopped by a job kill since boot, for the monitor.
pub fn killed_threads() -> usize {
    KILLED_THREADS.load(Ordering::Acquire)
}

/// Deterministic checks that need no scheduler.
pub fn self_test() {
    let root = Job::root();
    assert!(root.budget().limits().frames == usize::MAX, "job: root unlimited");

    let bomb = root
        .child(
            b"bomb",
            Limits {
                frames: 8,
                threads: 2,
                children: 1,
            },
        )
        .expect("job: child admission");
    assert_eq!(bomb.name(), b"bomb", "job: name");
    assert!(bomb.id > root.id, "job: id");
    assert_eq!(bomb.budget().limits().threads, 2, "job: thread ceiling");

    assert!(bomb.budget().reserve_thread(), "job: first thread");
    assert!(bomb.budget().reserve_thread(), "job: second thread");
    assert!(
        !bomb.budget().reserve_thread(),
        "job: thread ceiling not enforced"
    );
    bomb.budget().release_thread();
    bomb.budget().release_thread();

    assert!(bomb.budget().reserve_frame(), "job: frame");
    for _ in 0..7 {
        assert!(bomb.budget().reserve_frame(), "job: frame room");
    }
    assert!(!bomb.budget().reserve_frame(), "job: frame ceiling");
    bomb.budget().release_frames(8);

    // A child cannot ask for more than the parent has left.
    let tight = root
        .child(
            b"tight",
            Limits {
                frames: 4,
                threads: 4,
                children: 1,
            },
        )
        .expect("job: tight admission");
    let over = tight
        .child(
            b"over",
            Limits {
                frames: usize::MAX,
                threads: 8,
                children: 8,
            },
        )
        .expect("job: over admission");
    assert_eq!(over.budget().limits().frames, 4, "job: frame clamp");
    assert_eq!(over.budget().limits().threads, 4, "job: thread clamp");
    assert_eq!(over.budget().limits().children, 1, "job: child clamp");

    // Kill is terminal and cascades.
    tight.kill();
    assert!(tight.budget().killed(), "job: kill state");
    assert!(over.budget().killed(), "job: kill cascade");
    tight.thaw();
    assert!(tight.budget().killed(), "job: thaw revived a killed job");
    assert!(
        tight.child(b"late", Limits::UNLIMITED).is_none(),
        "job: killed parent admitted a child"
    );

    // A parent's child budget is released when the child is dropped.
    let before = root.budget().children();
    {
        let scratch = root
            .child(
                b"scratch",
                Limits {
                    frames: 4,
                    threads: 4,
                    children: 0,
                },
            )
            .expect("job: scratch admission");
        assert_eq!(root.budget().children(), before + 1, "job: child charged");
        drop(scratch);
    }
    assert_eq!(root.budget().children(), before, "job: child not released");

    println!("    job    : ok");
}
