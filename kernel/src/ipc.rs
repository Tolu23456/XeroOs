//! Endpoints: the first inter-domain communication primitive.
//!
//! An endpoint is a bounded message queue with two wait lists. `send` hands the
//! message straight to a blocked receiver when there is one (the fast path),
//! otherwise it appends to the queue, and blocks the sender only when the queue
//! is full. `recv` takes from the queue, waking a blocked sender, and blocks the
//! receiver when the queue is empty.
//!
//! All endpoint state is under one lock. The wait lists hold raw thread
//! pointers, but a thread only appears there while it is blocked inside a
//! syscall that still owns an `Arc` to the endpoint, so the pointer cannot
//! outlive the wait entry.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::cap::Cap;
use crate::sync::SpinLock;
use crate::thread::{self, Thread};

/// Words in one message. The first word is conventionally a tag.
pub const MESSAGE_WORDS: usize = 4;

/// One endpoint message: four words plus an optional transferred capability.
#[derive(Clone)]
pub struct Message {
    pub words: [u64; MESSAGE_WORDS],
    pub cap: Option<Cap>,
}

impl Message {
    /// A message with no capability attached.
    pub fn new(words: [u64; MESSAGE_WORDS]) -> Self {
        Self { words, cap: None }
    }
}

/// Default queue depth. A full queue blocks the sender rather than dropping
/// messages, so this bounds memory, not correctness.
pub const DEFAULT_CAPACITY: usize = 8;

struct State {
    queue: VecDeque<Message>,
    receivers: VecDeque<*mut Thread>,
    senders: VecDeque<*mut Thread>,
}

// SAFETY: every pointer in `State` is only dereferenced by the holder of the
// endpoint lock, and a thread stays alive while it is parked in a wait list.
unsafe impl Send for State {}

pub struct Endpoint {
    state: SpinLock<State>,
    capacity: usize,
}

impl Endpoint {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "endpoint: zero capacity");
        Self {
            state: SpinLock::new(State {
                queue: VecDeque::new(),
                receivers: VecDeque::new(),
                senders: VecDeque::new(),
            }),
            capacity,
        }
    }

    /// Clone the capabilities queued on this endpoint, for cycle detection.
    ///
    /// Returns `None` if the outgoing edge set cannot be recorded, so the
    /// caller can refuse the operation instead of guessing.
    pub fn strong_edges(&self, out: &mut Vec<Arc<crate::cap::Object>>) -> Option<()> {
        if out.try_reserve(self.capacity).is_err() {
            return None;
        }
        let state = self.state.lock();
        for message in state.queue.iter() {
            if let Some(cap) = &message.cap {
                out.push(cap.object.clone());
            }
        }
        Some(())
    }

    /// Number of messages waiting in the queue.
    pub fn queued(&self) -> usize {
        self.state.lock().queue.len()
    }
}

/// Send one message. Blocks while the queue is full and no receiver is ready.
///
/// `deadline` is an absolute timer tick, or 0 for no deadline. On expiry the
/// message is dropped and `ETIMEDOUT` is returned; the sender removes itself
/// from the wait list first, so a later receiver cannot deliver into a call
/// that has already returned.
pub fn send(endpoint: &Endpoint, message: Message, deadline: u64) -> Result<(), u64> {
    send_inner(endpoint, message, deadline, None).map_err(|(code, _)| code)
}

/// Queue one message without ever blocking.
///
/// Revocation and drop paths use this for advisory records such as a detach.
/// A full queue returns `ENOMEM`; the caller must treat delivery as a hint
/// because the revocation lineage, not the message, is the authority boundary.
pub fn try_send(endpoint: &Endpoint, message: Message) -> Result<(), u64> {
    let mut state = endpoint.state.lock();
    if let Some(receiver) = state.receivers.pop_front() {
        // SAFETY: the receiver is a live, blocked thread.
        unsafe { thread::deliver(receiver, message) };
        return Ok(());
    }
    if state.queue.len() < endpoint.capacity {
        state.queue.push_back(message);
        return Ok(());
    }
    Err(crate::cap::ENOMEM)
}

/// Transfer a capability only at a graph-serialized queue commit. A full queue
/// releases the graph transaction before parking the sender.
pub fn send_cap(
    endpoint: &Endpoint,
    endpoint_object: &Arc<crate::cap::Object>,
    message: Message,
    deadline: u64,
) -> Result<(), (u64, Message)> {
    send_inner(endpoint, message, deadline, Some(endpoint_object))
}

/// Mount/attachment setup only: attenuate before the capability becomes a
/// queued edge. Public SYS_SEND_CAP intentionally does not call this helper.
pub(crate) fn send_cap_attenuated(
    endpoint: &Endpoint,
    endpoint_object: &Arc<crate::cap::Object>,
    cap: Cap,
    target: crate::cap::Rights,
    words: [u64; MESSAGE_WORDS],
    deadline: u64,
) -> Result<(), (u64, Message)> {
    // Mount setup may request a broad mask, but it can never widen the source
    // capability. GRANT is deliberately excluded from this internal path:
    // the future server receives only attenuated operational authority.
    let requested = cap
        .rights
        .intersection(target)
        .without(crate::cap::Rights::GRANT);
    let cap = match cap.attenuate(requested) {
        Some(cap) => cap,
        None => return Err((crate::cap::EACCES, Message { words, cap: Some(cap) })),
    };
    send_cap(endpoint, endpoint_object, Message { words, cap: Some(cap) }, deadline)
}

fn send_inner(
    endpoint: &Endpoint,
    message: Message,
    deadline: u64,
    graph_target: Option<&Arc<crate::cap::Object>>,
) -> Result<(), (u64, Message)> {
    let message = message;
    loop {
        let graph = graph_target.map(|_| crate::cap::graph_transaction());
        if let Some(target) = graph_target {
            if message
                .cap
                .as_ref()
                .is_some_and(|cap| crate::cap::reaches(&cap.object, target))
            {
                return Err((crate::cap::EACCES, message));
            }
        }
        let mut state = endpoint.state.lock();

        // Fast path: hand the message directly to a blocked receiver.
        if let Some(receiver) = state.receivers.pop_front() {
            // SAFETY: the receiver is a live, blocked thread; `deliver` wakes it.
            unsafe { thread::deliver(receiver, message) };
            drop(graph);
            return Ok(());
        }

        if state.queue.len() < endpoint.capacity {
            state.queue.push_back(message);
            drop(graph);
            return Ok(());
        }

        // A full queue is not an edge commit. Release the graph transaction
        // before blocking so an unrelated bind/send cannot be held hostage.
        drop(graph);
        let current = thread::current();
        // SAFETY: `current` is the calling thread, which is running right now.
        if !unsafe { thread::block_until(current, deadline) } {
            let code = if thread::killed_current() {
                crate::job::EKILLED
            } else {
                crate::signal::EINTR
            };
            return Err((code, message));
        }
        state.senders.push_back(current);
        drop(state);
        SEND_BLOCKS.fetch_add(1, Ordering::Relaxed);
        // `yield_now` saves the caller's interrupt state and restores it after
        // the switch. Calling `schedule` directly would leave a kernel thread
        // with interrupts disabled forever, freezing its timer and IPIs.
        thread::yield_now();

        // A kill wake does not know which primitive parked us, so the wait list
        // still holds this pointer until we remove ourselves. Doing it before
        // returning keeps a freed record out of the endpoint's queue.
        if thread::killed_current() {
            let mut state = endpoint.state.lock();
            if let Some(index) = state.senders.iter().position(|&thread| thread == current) {
                state.senders.remove(index);
            }
            return Err((crate::job::EKILLED, message));
        }

        if thread::take_timeout() {
            let mut state = endpoint.state.lock();
            if let Some(index) = state.senders.iter().position(|&thread| thread == current) {
                state.senders.remove(index);
                return Err((crate::cap::ETIMEDOUT, message));
            }
            // A receiver already popped us and made room; retry the send.
        }

        // A catchable signal interrupts a full-queue wait. The message was not
        // queued, so the caller still owns it and can send it again.
        if thread::signal_pending() {
            let mut state = endpoint.state.lock();
            if let Some(index) = state.senders.iter().position(|&thread| thread == current) {
                state.senders.remove(index);
            }
            return Err((crate::signal::EINTR, message));
        }
    }
}

/// Receive one message. Blocks while the queue is empty.
///
/// `deadline` is an absolute timer tick, or 0 for no deadline.
pub fn recv(endpoint: &Endpoint, deadline: u64) -> Result<Message, u64> {
    loop {
        // A sender may have handed the message to us directly.
        if let Some(message) = thread::take_ipc() {
            return Ok(message);
        }

        let mut state = endpoint.state.lock();
        if let Some(message) = state.queue.pop_front() {
            if let Some(sender) = state.senders.pop_front() {
                // SAFETY: the sender is a live, blocked thread.
                unsafe { thread::wake(sender) };
            }
            return Ok(message);
        }

        let current = thread::current();
        // SAFETY: `current` is the calling thread, which is running right now.
        if !unsafe { thread::block_until(current, deadline) } {
            return Err(if thread::killed_current() {
                crate::job::EKILLED
            } else {
                crate::signal::EINTR
            });
        }
        state.receivers.push_back(current);
        drop(state);
        thread::yield_now();

        if thread::killed_current() {
            let mut state = endpoint.state.lock();
            if let Some(index) = state.receivers.iter().position(|&thread| thread == current) {
                state.receivers.remove(index);
            }
            return Err(crate::job::EKILLED);
        }

        if thread::take_timeout() {
            let mut state = endpoint.state.lock();
            if let Some(index) = state.receivers.iter().position(|&thread| thread == current) {
                state.receivers.remove(index);
                return Err(crate::cap::ETIMEDOUT);
            }
            // A sender already popped us; the message is in the handoff slot,
            // so loop and take it.
        }

        // A catchable signal interrupts an empty-queue wait. A message handed
        // over by a sender wins: it is already ours, so return it before
        // reporting the interruption.
        if thread::signal_pending() {
            if let Some(message) = thread::take_ipc() {
                return Ok(message);
            }
            let mut state = endpoint.state.lock();
            if let Some(index) = state.receivers.iter().position(|&thread| thread == current) {
                state.receivers.remove(index);
            }
            return Err(crate::signal::EINTR);
        }
    }
}

/// Report whether the queue is full, for tests.
pub fn is_full(endpoint: &Endpoint) -> bool {
    let state = endpoint.state.lock();
    state.queue.len() >= endpoint.capacity
}

static TEST_ENDPOINT: SpinLock<Option<Arc<Endpoint>>> = SpinLock::new(None);
static SEND_BLOCKS: AtomicU64 = AtomicU64::new(0);
static RECEIVED: AtomicU64 = AtomicU64::new(0);
static BLOCKING_DONE: AtomicBool = AtomicBool::new(false);

/// How many senders have blocked because an endpoint queue was full.
pub fn send_blocks() -> u64 {
    SEND_BLOCKS.load(Ordering::Relaxed)
}

/// Whether the blocking send/receive test has completed.
pub fn blocking_done() -> bool {
    BLOCKING_DONE.load(Ordering::Acquire)
}

/// Spawn a sender and a receiver that force the full-queue path.
///
/// The queue holds one message. The sender sends two, so its second send must
/// block until the receiver drains the first. The receiver waits until the
/// sender has blocked (or sent the first message), so the order in which the
/// two threads are scheduled does not matter.
pub fn spawn_blocking_test() {
    *TEST_ENDPOINT.lock() = Some(Arc::new(Endpoint::new(1)));
    crate::thread::spawn("ipc-block", blocker_entry, 0);
    crate::thread::spawn("ipc-drain", drainer_entry, 0);
}

fn test_endpoint() -> Arc<Endpoint> {
    TEST_ENDPOINT
        .lock()
        .as_ref()
        .expect("ipc: blocking test endpoint missing")
        .clone()
}

extern "C" fn blocker_entry(_arg: usize) -> ! {
    let endpoint = test_endpoint();
    send(&endpoint, Message::new([1, 0, 0, 0]), 0).expect("ipc: first send");
    send(&endpoint, Message::new([2, 0, 0, 0]), 0).expect("ipc: second send");
    thread::exit()
}

extern "C" fn drainer_entry(_arg: usize) -> ! {
    let endpoint = test_endpoint();
    while SEND_BLOCKS.load(Ordering::Relaxed) == 0 && RECEIVED.load(Ordering::Relaxed) == 0 {
        thread::yield_now();
    }
    let first = recv(&endpoint, 0).expect("ipc: first recv");
    let second = recv(&endpoint, 0).expect("ipc: second recv");
    assert_eq!(first.words[0], 1, "ipc: first blocking message");
    assert_eq!(second.words[0], 2, "ipc: second blocking message");
    RECEIVED.store(2, Ordering::Release);
    BLOCKING_DONE.store(true, Ordering::Release);
    thread::exit()
}

/// Deterministic check of queue accounting, without blocking.
pub fn self_test() {
    let endpoint = Endpoint::new(2);
    assert_eq!(endpoint.queued(), 0, "ipc: fresh queue");
    assert!(!is_full(&endpoint), "ipc: fresh queue reported full");
    send(&endpoint, Message::new([1, 2, 3, 4]), 0).expect("ipc: send one");
    send(&endpoint, Message::new([5, 6, 7, 8]), 0).expect("ipc: send two");
    assert_eq!(endpoint.queued(), 2, "ipc: queue depth");
    assert!(is_full(&endpoint), "ipc: full queue not reported");
    assert_eq!(
        recv(&endpoint, 0).expect("ipc: recv one").words,
        [1, 2, 3, 4],
        "ipc: first message"
    );
    assert_eq!(
        recv(&endpoint, 0).expect("ipc: recv two").words,
        [5, 6, 7, 8],
        "ipc: second message"
    );
    assert_eq!(endpoint.queued(), 0, "ipc: drained queue");

    let source = crate::cap::Cap::new(
        crate::cap::Object::try_arc(|| crate::cap::Object::Endpoint(Endpoint::new(1)))
            .expect("ipc: transfer object"),
        crate::cap::Rights::SEND | crate::cap::Rights::RECV | crate::cap::Rights::GRANT,
    );
    let endpoint_object = crate::cap::Object::try_arc(|| crate::cap::Object::Endpoint(Endpoint::new(1)))
        .expect("ipc: transfer endpoint object");
    let endpoint_ref = endpoint_object.endpoint().expect("ipc: transfer endpoint");
    send_cap_attenuated(
        endpoint_ref,
        &endpoint_object,
        source,
        crate::cap::Rights::ALL,
        [9, 0, 0, 0],
        0,
    )
    .ok()
    .expect("ipc: attenuated transfer");
    let message = recv(endpoint_ref, 0).expect("ipc: attenuated receive");
    let transferred = message.cap.expect("ipc: transferred capability");
    assert!(transferred.allows(crate::cap::Rights::SEND | crate::cap::Rights::RECV));
    assert!(!transferred.allows(crate::cap::Rights::GRANT));
    println!("    ipc    : ok (queue, attenuated transfer)");
}
