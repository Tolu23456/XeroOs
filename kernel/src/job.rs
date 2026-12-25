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

/// A job's ceilings. `usize::MAX` means unlimited. The root job itself is no
/// longer unlimited in threads: only tests that need an unnarrowed child use
/// the all-unlimited form.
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

/// Most tmpfs bytes one job may own at once.
///
/// The mount-wide ceiling in [`crate::fs`] bounds total storage; this per-job
/// share stops one workload from draining that ceiling through a shared
/// writable subtree and starving every sibling. It is deliberately smaller
/// than the mount ceiling so at least two jobs always fit.
pub const MAX_JOB_FS_BYTES: usize = 64 * 1024;

/// Most tmpfs bytes a boot seed may reserve, charged against its own share.
///
/// Everything ring 3 can create or write stays on [`MAX_JOB_FS_BYTES`]:
/// nodes a domain creates inherit the directory's quota, and the seeded
/// files are read-only, so nothing ring 3 holds can reach this ceiling.
/// It exists for fixed kernel content the image cannot shrink — the pinned
/// busybox behind the Linux personality's `/bin` — without widening the
/// per-job bound a ring-3 workload is held to.
pub const MAX_SEED_FS_BYTES: usize = 256 * 1024;

/// Most tmpfs nodes one job may own at once.
///
/// Bytes alone do not bound a tree: a writable directory can nest empty
/// directories, and each node costs kernel heap even with zero data. This
/// keeps one job from taking every node slot in the mount-wide ceiling and
/// refusing a sibling's `mkdir`.
pub const MAX_JOB_FS_NODES: usize = 128;

/// Ring-3 thread records every live job is guaranteed.
///
/// A job below this floor may take a free ring-3 slot even when another job is
/// near the global ceiling. A job at or above it may only take a slot that no
/// other live job still needs to reach the floor. That is what stops one
/// workload from spending the whole user pool and refusing a neighbour's
/// spawn: the neighbour can always make progress up to its floor.
pub const JOB_THREAD_FLOOR: usize = 2;

/// Scheduler ticks in one CPU-share window (10 ms per tick).
pub const JOB_CPU_WINDOW_TICKS: u64 = 20;

/// Ticks one job may consume in a window while another job is runnable.
///
/// A lone job is still allowed to use the whole CPU: the scheduler only defers
/// an over-quota candidate when it can find a candidate from another job. 14 of
/// 20 ticks leaves the neighbour at least 30% of a CPU even when the offender
/// has many spinning threads.
pub const JOB_CPU_QUOTA_TICKS: u64 = 14;

/// Live jobs, weakly held, for the ring-3 floor check.
///
/// The tree is not enough: two sibling subtrees of root each own their spawns,
/// and a job can be alive only because its handle is open. `MAX_JOBS` bounds
/// the list, and dead entries are pruned on every read, so it never accumulates
/// across job churn.
static JOBS: SpinLock<Vec<Weak<Job>>> = SpinLock::new(Vec::new());

/// The tmpfs bytes charged to one job.
///
/// A filesystem node holds an `Arc` of this object rather than the job itself,
/// so an open description keeps paying for its bytes after the job's domains
/// are gone, and a shared node keeps a stable owner. Nothing here points back
/// at a node, so the capability graph cannot grow a cycle through it.
pub struct FsQuota {
    used: AtomicUsize,
    nodes: AtomicUsize,
    /// Bytes this share may hold. A boot seed reserves against
    /// [`MAX_SEED_FS_BYTES`]; every job share uses [`MAX_JOB_FS_BYTES`].
    ceiling: usize,
}

impl FsQuota {
    pub fn new() -> Self {
        Self::with_ceiling(MAX_JOB_FS_BYTES)
    }

    /// A share that may hold up to `ceiling` bytes.
    ///
    /// Only boot seeding uses a ceiling other than [`MAX_JOB_FS_BYTES`];
    /// see there for why the seed bound is separate from the job bound.
    pub fn with_ceiling(ceiling: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            nodes: AtomicUsize::new(0),
            ceiling,
        }
    }

    /// Reserve `bytes` against this share, or refuse at the ceiling.
    pub fn reserve(&self, bytes: usize) -> bool {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = used.checked_add(bytes) else {
                return false;
            };
            if next > self.ceiling {
                return false;
            }
            match self.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    pub fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Reserve one node slot against this job's share.
    pub fn reserve_node(&self) -> bool {
        let mut nodes = self.nodes.load(Ordering::Relaxed);
        loop {
            let Some(next) = nodes.checked_add(1) else {
                return false;
            };
            if next > MAX_JOB_FS_NODES {
                return false;
            }
            match self.nodes.compare_exchange_weak(
                nodes,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => nodes = current,
            }
        }
    }

    pub fn release_node(&self) {
        self.nodes.fetch_sub(1, Ordering::AcqRel);
    }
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
    /// Tmpfs bytes owned by this job's filesystem nodes.
    fs: Arc<FsQuota>,
    state: AtomicU8,
    /// CPU ticks charged to this job since boot.
    cpu_ticks: AtomicU64,
    /// Global tick at which the current CPU-share window began.
    cpu_window_start: AtomicU64,
    /// Ticks this job has spent in the current window.
    cpu_window_ticks: AtomicU64,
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
            fs: Arc::new(FsQuota::new()),
            state: AtomicU8::new(State::Running as u8),
            cpu_ticks: AtomicU64::new(0),
            cpu_window_start: AtomicU64::new(0),
            cpu_window_ticks: AtomicU64::new(0),
            members: SpinLock::new(Vec::new()),
        }
    }

    /// The storage share this job's filesystem nodes charge.
    pub fn fs_quota(&self) -> Arc<FsQuota> {
        self.fs.clone()
    }

    /// Charge one scheduler tick of CPU time to this job.
    ///
    /// Called by the timer for the thread that was running when the tick
    /// arrived. The window is refreshed lazily, so a job that sleeps for longer
    /// than a window starts the next one with a full quota.
    pub fn charge_cpu_tick(&self, now: u64) {
        self.refresh_cpu_window(now);
        self.cpu_window_ticks.fetch_add(1, Ordering::Relaxed);
        self.cpu_ticks.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether this job has spent its CPU share for the current window.
    ///
    /// A scheduler read also refreshes the window. That keeps a job that has
    /// not run for a full window from being throttled by stale usage.
    pub fn over_cpu_quota(&self, now: u64) -> bool {
        self.refresh_cpu_window(now);
        self.cpu_window_ticks.load(Ordering::Relaxed) >= JOB_CPU_QUOTA_TICKS
    }

    /// CPU ticks charged to this job since boot.
    pub fn cpu_ticks(&self) -> u64 {
        self.cpu_ticks.load(Ordering::Acquire)
    }

    fn refresh_cpu_window(&self, now: u64) {
        let mut start = self.cpu_window_start.load(Ordering::Relaxed);
        loop {
            if now.wrapping_sub(start) < JOB_CPU_WINDOW_TICKS {
                return;
            }
            match self.cpu_window_start.compare_exchange_weak(
                start,
                now,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // A racing charge may land between the swap and this store;
                    // it belongs to the new window, so clearing first would
                    // lose it. Store after the swap and accept the small race:
                    // the quota is a fairness bound, not an exact meter.
                    self.cpu_window_ticks.store(0, Ordering::Relaxed);
                    return;
                }
                Err(actual) => start = actual,
            }
        }
    }

    fn reserve(counter: &AtomicUsize, limit: usize) -> bool {
        Self::reserve_amount(counter, limit, 1)
    }

    fn reserve_amount(counter: &AtomicUsize, limit: usize, amount: usize) -> bool {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(amount) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match counter.compare_exchange_weak(
                current,
                next,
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

    fn reserve_frames(&self, count: usize) -> bool {
        Self::reserve_amount(&self.frames, self.limits.frames, count)
    }

    pub fn reserve_threads(&self, count: usize) -> bool {
        Self::reserve_amount(&self.threads, self.limits.threads, count)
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

    fn release_threads(&self, count: usize) {
        Self::release(&self.threads, count);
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
        // `SeqCst` pairs with the waiter's post-`Blocked` kill check in
        // `thread::block_until` and with `wake`'s state load: a kill that
        // missed a thread between its liveness check and its `Blocked` store
        // is observed by that thread, so neither side sleeps forever.
        self.state.load(Ordering::SeqCst) == State::Killed as u8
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
        if self.state.swap(State::Killed as u8, Ordering::SeqCst)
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

    /// Post a catchable signal to every thread in this job.
    ///
    /// Like a kill, this walks the member list under its lock, so a reaping
    /// thread cannot remove and free its record mid-walk. Posting is not a
    /// kill: the job and its threads keep running, and each target decides
    /// through its handler or its default action what the request means.
    pub fn post_signal(&self, signal: u64) {
        if !crate::signal::catchable(signal) {
            return;
        }
        let members = self.members.lock();
        for &thread in members.iter() {
            // SAFETY: the member list owns a live record until that thread
            // removes itself under this lock during reap.
            unsafe {
                crate::thread::post_signal(thread as *mut crate::thread::Thread, signal)
            };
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
    // Children retain the parent while their granted resource reservation is
    // live. The reverse edge remains weak, so the tree cannot form an Arc cycle.
    parent: Option<Arc<Job>>,
    list: SpinLock<Vec<Weak<Job>>>,
}

/// A budget with an identity and a place in the job tree.
pub struct Job {
    pub id: u64,
    name: [u8; JOB_NAME_MAX],
    name_len: usize,
    budget: Arc<Budget>,
    tree: Children,
    parent_reservation: Option<(usize, usize)>,
    root: bool,
}

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

impl Job {
    fn new(
        name: &[u8],
        limits: Limits,
        parent: Option<Arc<Job>>,
        parent_reservation: Option<(usize, usize)>,
        root: bool,
    ) -> Option<Arc<Self>> {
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

        let job = Arc::new(Self {
            id: NEXT_JOB.fetch_add(1, Ordering::Relaxed),
            name: stored,
            name_len: len,
            budget: Arc::new(Budget::new(limits)),
            tree: Children {
                parent,
                list: SpinLock::new(Vec::new()),
            },
            parent_reservation,
            root,
        });

        // Register weakly for the ring-3 floor check. `MAX_JOBS` bounds the
        // list, and the prune keeps dead entries from accumulating.
        let mut list = JOBS.lock();
        list.retain(|entry| entry.strong_count() != 0);
        if list.try_reserve(1).is_ok() {
            list.push(Arc::downgrade(&job));
        }
        drop(list);

        Some(job)
    }

    /// The job every boot-time domain starts in.
    ///
    /// Frames and children stay unbounded because boot itself needs them, but
    /// the thread ceiling is finite and below [`crate::thread::USER_THREAD_LIMIT`].
    /// A thread bomb that lands in this job therefore stops short of the user
    /// ceiling, leaving room for another job to spawn, and the kernel's
    /// reserved band still admits service spawns above that ceiling.
    pub fn root() -> Arc<Job> {
        static ROOT: SpinLock<Option<Arc<Job>>> = SpinLock::new(None);
        let mut root = ROOT.lock();
        if let Some(job) = root.as_ref() {
            return job.clone();
        }
        let limits = Limits {
            frames: usize::MAX,
            threads: crate::thread::ROOT_THREAD_LIMIT,
            children: usize::MAX,
        };
        let job = Job::new(b"root", limits, None, None, true)
            .expect("job: root admission");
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
        // Snapshot before charging the child slot so the child ceiling describes
        // the parent's remaining resource budget, not its remaining child count.
        //
        // The root job is the exception: a child of root is not charged to
        // root's thread counter (only root's own domains are), so clamping to
        // "root threads left" would hand out a ceiling that shrinks as boot
        // probes retire and has nothing to do with the arena. Children of root
        // are bounded by the per-job ring-3 share instead, which leaves the
        // global headroom that every other job's floor depends on.
        let remaining = Limits {
            frames: self.remaining_frames(),
            threads: if self.root {
                crate::thread::MAX_JOB_RING3_THREADS as usize
            } else {
                self.remaining_threads()
                    .min(crate::thread::MAX_JOB_RING3_THREADS as usize)
            },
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
        let reservation = if self.root {
            None
        } else {
            if !self.budget.reserve_frames(limits.frames) {
                self.budget.release_child();
                return None;
            }
            if !self.budget.reserve_threads(limits.threads) {
                self.budget.release_frames(limits.frames);
                self.budget.release_child();
                return None;
            }
            Some((limits.frames, limits.threads))
        };

        let child = match Job::new(
            name,
            limits,
            Some(self.clone()),
            reservation,
            false,
        ) {
            Some(child) => child,
            None => {
                if let Some((frames, threads)) = reservation {
                    self.budget.release_frames(frames);
                    self.budget.release_threads(threads);
                }
                self.budget.release_child();
                return None;
            }
        };

        let mut list = self.tree.list.lock();
        // Dead weak entries must not accumulate across create/drop churn. The
        // live-job ceiling bounds this vector's retained maximum capacity.
        list.retain(|entry| entry.strong_count() != 0);
        if self.budget.killed() || list.try_reserve(1).is_err() {
            drop(list);
            drop(child); // Drop releases the parent slot and resource reservation.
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
        self.visit_children(|child| child.kill());
    }

    /// Pause this job and its descendants without losing their memory.
    pub fn freeze(self: &Arc<Self>) {
        self.budget.freeze();
        self.visit_children(|child| child.freeze());
    }

    /// Resume a frozen job tree. A killed branch stays dead.
    pub fn thaw(self: &Arc<Self>) {
        self.budget.thaw();
        // A killed job never revives, so never resume its parked threads.
        if !self.budget.killed() {
            self.budget.unpark_members();
        }
        self.visit_children(|child| child.thaw());
    }

    /// Visit live children without allocating. The tree lock prevents creation
    /// from racing the snapshot; pruning keeps dead weak entries bounded.
    fn visit_children(&self, mut visit: impl FnMut(&Arc<Job>)) {
        let mut list = self.tree.list.lock();
        list.retain(|entry| entry.strong_count() != 0);
        for entry in list.iter() {
            if let Some(child) = entry.upgrade() {
                visit(&child);
            }
        }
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
        if let Some(parent) = self.tree.parent.as_ref() {
            parent.budget.release_child();
            if let Some((frames, threads)) = self.parent_reservation {
                parent.budget.release_frames(frames);
                parent.budget.release_threads(threads);
            }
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

static CPU_THROTTLES: AtomicUsize = AtomicUsize::new(0);

/// Record that the scheduler deferred an over-quota job for another job.
pub fn note_cpu_throttle() {
    CPU_THROTTLES.fetch_add(1, Ordering::Relaxed);
}

/// Scheduler selections that preferred another job over an over-quota one.
pub fn cpu_throttles() -> usize {
    CPU_THROTTLES.load(Ordering::Acquire)
}

/// Whether a ring-3 spawn for `job` may take the next global thread slot.
///
/// `live` is the current arena count. The job's thread counter has already been
/// charged for the pending thread, so `<= JOB_THREAD_FLOOR` means this spawn
/// only brings the job up to its floor; such a job may always advance while a
/// slot remains, and a neighbour cannot lock it out entirely. A job above the
/// floor may only take a slot beyond the total deficit of every other live job,
/// so it cannot spend the slots they still need to reach their own floor.
pub fn ring3_room(job: &Arc<Job>, live: u64) -> bool {
    if live >= crate::thread::USER_THREAD_LIMIT {
        return false;
    }
    if job.budget.threads() <= JOB_THREAD_FLOOR {
        return true;
    }

    let mut needed = 0usize;
    let mut list = JOBS.lock();
    list.retain(|entry| entry.strong_count() != 0);
    for entry in list.iter() {
        let Some(other) = entry.upgrade() else {
            continue;
        };
        if Arc::as_ptr(&other) == Arc::as_ptr(job) {
            continue;
        }
        let threads = other.budget.threads();
        if threads < JOB_THREAD_FLOOR {
            needed += JOB_THREAD_FLOOR - threads;
        }
    }
    let free = crate::thread::USER_THREAD_LIMIT.saturating_sub(live) as usize;
    free > needed
}

/// Deterministic checks that need no scheduler.
pub fn self_test() {
    let root = Job::root();
    assert!(root.budget().limits().frames == usize::MAX, "job: root unlimited");
    assert_eq!(
        root.budget().limits().threads,
        crate::thread::ROOT_THREAD_LIMIT,
        "job: root thread ceiling"
    );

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

    // A child job gets its own tmpfs share; spending one does not charge the
    // parent or a sibling.
    let bomb_fs = bomb.budget().fs_quota();
    assert!(bomb_fs.reserve(1024), "job: storage share");
    assert_eq!(bomb_fs.used(), 1024, "job: storage charged");
    assert_eq!(
        root.budget().fs_quota().used(),
        0,
        "job: storage not charged to parent"
    );
    bomb_fs.release(1024);
    assert_eq!(bomb_fs.used(), 0, "job: storage refunded");

    // Granted child ceilings reserve aggregate capacity, including nested
    // grants, rather than copying the parent's remaining counters.
    let aggregate = root
        .child(
            b"aggregate",
            Limits {
                frames: 4,
                threads: 4,
                children: 2,
            },
        )
        .expect("job: aggregate admission");
    let first = aggregate
        .child(
            b"first",
            Limits {
                frames: 3,
                threads: 3,
                children: 1,
            },
        )
        .expect("job: first aggregate child");
    let second = aggregate
        .child(
            b"second",
            Limits {
                frames: 3,
                threads: 3,
                children: 0,
            },
        )
        .expect("job: second aggregate child");
    assert_eq!(first.budget().limits().frames, 3, "job: first reservation");
    assert_eq!(second.budget().limits().frames, 1, "job: sibling frame bound");
    assert_eq!(second.budget().limits().threads, 1, "job: sibling thread bound");
    assert!(!aggregate.budget().reserve_frame(), "job: reservation not charged");
    let nested = first
        .child(
            b"nested",
            Limits {
                frames: 3,
                threads: 3,
                children: 0,
            },
        )
        .expect("job: nested reservation");
    assert!(!first.budget().reserve_frame(), "job: nested reservation not charged");
    drop(first);
    assert_eq!(aggregate.remaining_frames(), 0, "job: live descendant lost reservation");
    drop(nested);
    assert_eq!(aggregate.remaining_frames(), 3, "job: reservation not released");
    drop(second);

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

    let churn = root
        .child(
            b"churn",
            Limits {
                frames: 0,
                threads: 0,
                children: 1,
            },
        )
        .expect("job: churn parent");
    for _ in 0..200 {
        let short_lived = churn
            .child(
                b"short",
                Limits {
                    frames: 0,
                    threads: 0,
                    children: 0,
                },
            )
            .expect("job: churn child");
        drop(short_lived);
        churn.visit_children(|_| {});
        assert!(churn.tree.list.lock().len() <= MAX_JOBS, "job: weak list bound");
    }

    // A ring-3 job's requested thread ceiling is clamped to the per-job share,
    // which keeps a fixed headroom below the global user ceiling.
    let capped = root
        .child(
            b"capped",
            Limits {
                frames: 8,
                threads: usize::MAX,
                children: 0,
            },
        )
        .expect("job: capped admission");
    assert_eq!(
        capped.budget().limits().threads,
        crate::thread::MAX_JOB_RING3_THREADS as usize,
        "job: per-job ring-3 ceiling"
    );

    // CPU accounting: quota is spent in a window and refilled by time.
    let cpu = capped.budget();
    let now = 1_000_000;
    for _ in 0..JOB_CPU_QUOTA_TICKS {
        cpu.charge_cpu_tick(now);
    }
    assert_eq!(cpu.cpu_ticks(), JOB_CPU_QUOTA_TICKS, "job: cpu charged");
    assert!(cpu.over_cpu_quota(now), "job: cpu quota not enforced");
    assert!(
        !cpu.over_cpu_quota(now + JOB_CPU_WINDOW_TICKS),
        "job: cpu quota did not refill"
    );

    // Fairness floor: a job above the floor cannot take the last slot another
    // below-floor job still needs; that job itself still can. The counter
    // includes the pending thread, matching the admission call site.
    for _ in 0..=JOB_THREAD_FLOOR {
        assert!(capped.budget().reserve_thread(), "job: floor charge");
    }
    let waiting = root
        .child(
            b"waiting",
            Limits {
                frames: 8,
                threads: 2,
                children: 0,
            },
        )
        .expect("job: waiting admission");
    assert!(
        !ring3_room(&capped, crate::thread::USER_THREAD_LIMIT - 1),
        "job: full job took a neighbour's floor slot"
    );
    assert!(
        ring3_room(&waiting, crate::thread::USER_THREAD_LIMIT - 1),
        "job: below-floor job was refused"
    );
    drop(waiting);
    drop(capped);

    println!(
        "    job    : ok (budgets, cpu share, floor, {} throttles)",
        cpu_throttles()
    );
}
