//! Server-backed filesystem proxy (T6).
//!
//! The kernel still owns every capability check. A `Dir` or `File` whose
//! trusted backend tag is `ServerProxy` dispatches through a per-attachment
//! shared-ring channel to a ring-3 filesystem server. The application maps
//! neither ring; the server maps only the rights the kernel sends it.
//!
//! Each mount can carry up to eight attachments and each attachment can have
//! up to eight requests in flight, one per ring slot. A single mount-wide
//! drainer receives reply notifications and records completion in the owning
//! slot; other waiters spin on their slot until their own request ID arrives.
//! The authority boundary is the same as F1: the kernel validates the handle,
//! rights, lineage, epoch, and bounds before it publishes a request, and
//! validates the reply before it installs a handle or copies bytes back to the
//! caller.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

use crate::cap::{
    Cap, MemoryObject, Object, Rights, EACCES, EBADF, ENOMEM, ENOENT, ETIMEDOUT,
};
use crate::fs::{Dir, DirEntry, File, Stat, NAME_MAX, PATH_MAX};
use crate::ipc::{self, Endpoint, Message};
use crate::memory::phys_to_virt;
use crate::sync::SpinLock;
use crate::user::EINVAL;

/// The server has not completed a valid request, or a reply was malformed.
pub const EIO: u64 = u64::MAX - 7;
/// A proxy from an old mount epoch. This is not a syscall number.
pub const ESTALE: u64 = u64::MAX - 9;

/// Pages in each one-way ring: one control page plus eight slots.
pub const RING_PAGES: usize = 9;
/// Ring slots, and therefore the per-attachment request credit count.
pub const RING_SLOTS: usize = 8;
/// Live attachments a mount may have at once. Matches the server's attachment
/// table, so the server can never be asked to map a ninth ring pair.
const MAX_ATTACHMENTS: usize = 8;
/// Bit `n` set means slot `n` holds a credit.
const ALL_CREDITS: u64 = (1 << RING_SLOTS) - 1;

/// Bounded ring-slot credits. The request ring has one slot per credit and
/// there is no unbounded queue: publishing when every slot is busy is refused,
/// not parked.
struct Credits {
    free: AtomicU64,
}

impl Credits {
    fn new() -> Self {
        Self {
            free: AtomicU64::new(ALL_CREDITS),
        }
    }

    fn take(&self) -> Result<usize, u64> {
        let mut current = self.free.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return Err(ENOMEM);
            }
            let slot = current.trailing_zeros() as usize;
            match self.free.compare_exchange_weak(
                current,
                current & !(1u64 << slot),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(slot),
                Err(value) => current = value,
            }
        }
    }

    fn release(&self, slot: usize) {
        debug_assert!(slot < RING_SLOTS);
        self.free.fetch_or(1u64 << slot, Ordering::Release);
    }

}
/// Bytes in one ring slot.
pub const SLOT_BYTES: usize = 4096;
/// Fixed request/reply header.
pub const HEADER_BYTES: usize = 64;
/// Bytes available for path and data after the header.
pub const MAX_INLINE: usize = SLOT_BYTES - HEADER_BYTES;
/// Wire protocol version this kernel speaks.
pub const PROTOCOL_VERSION: u16 = 2;
/// Largest I/O a single proxy request carries. This is the whole inline slot
/// after the fixed header, not a kernel bounce-buffer size: proxy reads copy
/// straight from the reply slot to user memory and writes copy straight from
/// user memory into the request slot.
pub const MAX_IO: usize = MAX_INLINE;
/// Bound on simultaneously published mounts.
const MAX_MOUNTS: usize = 16;
/// Bound on attachment IDs.
const MAX_ATTACHMENT_ID: u64 = 1 << 32;
/// Timeout for a proxy operation when the caller supplies none.
pub const RPC_TIMEOUT_MS: u64 = 5_000;

// Endpoint notification tags. The server mirrors these values; they are wire
// constants, not capability rights.
pub const TAG_MOUNT_INIT: u64 = 0x4D49;
pub const TAG_MOUNT_REPLY_CAP: u64 = 0x4D4F;
pub const TAG_MOUNT_READY: u64 = 0x4D52;
pub const TAG_CAP_REQUEST: u64 = 0x4351;
pub const TAG_CAP_REPLY: u64 = 0x4352;
pub const TAG_CAP_LIFETIME: u64 = 0x434C;
pub const TAG_ATTACH_INIT: u64 = 0x4149;
pub const TAG_ATTACH_PARENT: u64 = 0x4150;
pub const TAG_ATTACH_READY: u64 = 0x4152;
pub const TAG_REQUEST: u64 = 0x5251;
pub const TAG_REPLY: u64 = 0x5250;
pub const TAG_DETACH: u64 = 0x4454;

/// Operations. These values are the wire operation byte.
pub const OP_OPEN: u8 = 1;
pub const OP_READ: u8 = 2;
pub const OP_WRITE: u8 = 3;
pub const OP_SEEK: u8 = 4;
pub const OP_CREATE: u8 = 5;
pub const OP_UNLINK: u8 = 6;
#[allow(dead_code)]
pub const OP_CLOSE: u8 = 7;
pub const OP_RENAME: u8 = 8;
pub const OP_STAT: u8 = 9;
pub const OP_ENUMERATE: u8 = 10;
pub const OP_SYNC: u8 = 11;
/// Random access read that does not move the server-side description offset.
pub const OP_READ_AT: u8 = 12;
/// Random access write that does not move the server-side description offset.
///
/// `SYS_MMAP` `MAP_SHARED` writeback uses this to copy a mapping back without
/// disturbing a concurrent reader's cursor.
pub const OP_WRITE_AT: u8 = 13;

/// Trusted directory backend tag. User buffers never supply this value.
#[derive(Clone)]
pub enum DirBackend {
    /// The existing in-kernel bounded tmpfs implementation.
    KernelTmpfs,
    /// Ring-backed server proxy.
    ServerProxy(ServerProxy),
}

/// Everything a proxy needs to identify its mount and attachment.
#[derive(Clone)]
pub struct ServerProxy {
    pub(crate) mount: Arc<Mount>,
    /// Epoch captured when this handle was created. A newer epoch makes it
    /// stale rather than silently resolving against the replacement server.
    pub(crate) epoch: u64,
    /// Opaque server subtree or open-description token.
    pub(crate) token: u64,
    /// Present once the proxy names a live attachment.
    pub(crate) attachment: Option<Arc<Attachment>>,
}

impl ServerProxy {
    pub(crate) fn new(
        mount: Arc<Mount>,
        epoch: u64,
        token: u64,
        attachment: Option<Arc<Attachment>>,
    ) -> Self {
        Self {
            mount,
            epoch,
            token,
            attachment,
        }
    }

    fn attachment(&self) -> Result<Arc<Attachment>, u64> {
        self.attachment.clone().ok_or(EINVAL)
    }

    /// True when both proxies name the same mount at the same epoch. A rename
    /// crosses no mount boundary unless this holds.
    pub fn same_mount(&self, other: &ServerProxy) -> bool {
        Arc::ptr_eq(&self.mount, &other.mount) && self.epoch == other.epoch
    }
}

/// A mount's mutable server state.
struct MountState {
    epoch: u64,
    root_token: u64,
    server: Arc<crate::process::Process>,
    /// Kernel-produced requests and client control records. The server owns a
    /// receive-only copy.
    control_in: Arc<Object>,
    control_in_cap: Cap,
    /// Server-produced replies. The kernel owns a receive-only copy. Two
    /// endpoints are required: one queue cannot serve both directions, because
    /// each side's receive would consume the other side's outbound records.
    control_out: Arc<Object>,
    control_out_cap: Cap,
}

/// One published mount. Proxies hold `Arc<Mount>`, so a failed restart cannot
/// free the old epoch out from under a still-open handle.
pub struct Mount {
    id: u64,
    manager_domain: u64,
    state: SpinLock<MountState>,
    /// Serializes attach and restart handshakes on the mount.
    busy: AtomicBool,
    /// Only one thread may receive from `control_out` at a time. A waiter that
    /// holds this drains one notification, routes it to its slot, and releases
    /// it; every other waiter spins on its own slot.
    draining: AtomicBool,
    /// Live attachments, weak so a dead client's proxy is not kept alive by
    /// the mount. A reply may name any attachment on this mount, so the
    /// drainer must be able to route a notification to a sibling's slot.
    attachments: SpinLock<Vec<alloc::sync::Weak<Attachment>>>,
}

impl Mount {
    #[allow(dead_code)]
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn manager_domain(&self) -> u64 {
        self.manager_domain
    }

    fn epoch(&self) -> u64 {
        self.state.lock().epoch
    }

    fn control_in(&self) -> Arc<Object> {
        self.state.lock().control_in.clone()
    }

    fn control_out(&self) -> Arc<Object> {
        self.state.lock().control_out.clone()
    }

    fn server_dead(&self) -> bool {
        self.state.lock().server.status().is_some()
    }

    fn begin(&self, deadline: u64) -> Result<(), u64> {
        wait_flag(&self.busy, deadline)
    }

    fn end(&self) {
        self.busy.store(false, Ordering::Release);
    }

    fn drain_begin(&self, deadline: u64) -> Result<(), u64> {
        wait_flag(&self.draining, deadline)
    }

    fn drain_end(&self) {
        self.draining.store(false, Ordering::Release);
    }

    fn register_attachment(&self, attachment: &Arc<Attachment>) {
        let mut attachments = self.attachments.lock();
        attachments.retain(|entry| entry.strong_count() != 0);
        attachments.push(Arc::downgrade(attachment));
    }

    fn find_attachment(&self, id: u64) -> Option<Arc<Attachment>> {
        self.attachments
            .lock()
            .iter()
            .filter_map(alloc::sync::Weak::upgrade)
            .find(|attachment| attachment.id == id)
    }

    fn attachment_count(&self) -> usize {
        self.attachments
            .lock()
            .iter()
            .filter(|attachment| attachment.strong_count() != 0)
            .count()
    }
}

/// Park on a boolean flag until it is free or the deadline expires. Used for
/// the mount handshake lock and the single reply drainer.
fn wait_flag(flag: &AtomicBool, deadline: u64) -> Result<(), u64> {
    loop {
        if flag
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(());
        }
        if expired(deadline) {
            return Err(ETIMEDOUT);
        }
        crate::thread::yield_now();
    }
}

static NEXT_MOUNT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ATTACHMENT_ID: AtomicU64 = AtomicU64::new(1);
static MOUNTS: SpinLock<Vec<Arc<Mount>>> = SpinLock::new(Vec::new());

fn expired(deadline: u64) -> bool {
    deadline != 0 && crate::time::ticks().wrapping_sub(deadline) < (1u64 << 63)
}

/// Per-slot completion state. `pending` is the request ID published in that
/// slot, `done` is the request ID whose reply the drainer has already recorded,
/// and `untracked` marks a fire-and-forget request (a dropped `File`'s close)
/// whose credit the drainer must reclaim because no thread waits for it.
struct Slot {
    pending: AtomicU64,
    done: AtomicU64,
    untracked: AtomicBool,
}

const FREE_SLOT: Slot = Slot {
    pending: AtomicU64::new(0),
    done: AtomicU64::new(0),
    untracked: AtomicBool::new(false),
};

impl Slot {
    fn reset(&self) {
        self.pending.store(0, Ordering::Release);
        self.done.store(0, Ordering::Release);
        self.untracked.store(false, Ordering::Release);
    }
}

/// A per-client ring attachment.
pub struct Attachment {
    id: u64,
    mount: Arc<Mount>,
    epoch: u64,
    request: Arc<MemoryObject>,
    reply: Arc<MemoryObject>,
    request_cap: Cap,
    reply_cap: Cap,
    lifetime_cap: Cap,
    next_request: AtomicU64,
    closed: AtomicBool,
    /// One credit per ring slot. A request must hold one before it writes a
    /// slot, so at most `RING_SLOTS` requests can be published at once.
    credits: Credits,
    slots: [Slot; RING_SLOTS],
}

impl Attachment {
    #[allow(dead_code)]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Take one ring slot. Non-blocking: a caller that finds no credit is
    /// refused with `ENOMEM` instead of queueing without a bound.
    fn take_credit(&self) -> Result<usize, u64> {
        self.credits.take()
    }

    fn release_credit(&self, slot: usize) {
        self.credits.release(slot);
    }

    fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        // A queued request or a fire-and-forget close still needs a valid server
        // mapping. If anything is outstanding, leave the rings mapped and let
        // the server finish the queue, then unmap them itself when it handles
        // the detach below. Revoking here would pull the page out from under a
        // server that has not consumed the record yet (a user-mode page fault
        // in the server, not an authority check).
        let outstanding = self
            .slots
            .iter()
            .any(|slot| slot.pending.load(Ordering::Acquire) != 0);
        if !outstanding {
            // The server's mappings share these lineages; revoking them prunes
            // the server side as well as any stale kernel mapping.
            self.request_cap.revoke();
            self.reply_cap.revoke();
            self.lifetime_cap.revoke();
        }
        // A detach is only a hint: when the lineages were not revoked above,
        // the server's own unmap on detach releases the mappings. Never block
        // in a drop path.
        let control = self.mount.control_in();
        if let Some(endpoint) = control.endpoint() {
            let message = Message::new([TAG_DETACH, self.id, 0, self.epoch]);
            let _ = ipc::try_send(endpoint, message);
        }
    }
}

/// A proxy authority node. Children are weak so the authority tree cannot keep
/// an otherwise unreachable object alive; revocation never holds a graph or
/// filesystem lock while walking descendants.
pub struct ProxyNode {
    parent: Option<alloc::sync::Weak<ProxyNode>>,
    children: SpinLock<Vec<alloc::sync::Weak<ProxyNode>>>,
    revoked: AtomicBool,
    id: u64,
}

static NEXT_PROXY_NODE: AtomicU64 = AtomicU64::new(1);

impl ProxyNode {
    pub(crate) fn root() -> Arc<Self> {
        Arc::new(Self {
            parent: None,
            children: SpinLock::new(Vec::new()),
            revoked: AtomicBool::new(false),
            id: NEXT_PROXY_NODE.fetch_add(1, Ordering::Relaxed),
        })
    }

    pub(crate) fn child(parent: &Arc<Self>) -> Arc<Self> {
        let child = Arc::new(Self {
            parent: Some(Arc::downgrade(parent)),
            children: SpinLock::new(Vec::new()),
            revoked: AtomicBool::new(false),
            id: NEXT_PROXY_NODE.fetch_add(1, Ordering::Relaxed),
        });
        parent.children.lock().push(Arc::downgrade(&child));
        child
    }

    #[allow(dead_code)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// True when this node or any ancestor was revoked.
    pub(crate) fn is_revoked(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return true;
        }
        let mut current = self.parent.as_ref().and_then(alloc::sync::Weak::upgrade);
        while let Some(node) = current {
            if node.revoked.load(Ordering::Acquire) {
                return true;
            }
            current = node.parent.as_ref().and_then(alloc::sync::Weak::upgrade);
        }
        false
    }

    /// Revoke this node and every descendant, but never its parent or sibling.
    pub(crate) fn revoke(node: &Arc<Self>) {
        node.revoked.store(true, Ordering::Release);
        let children = node.children.lock().clone();
        for child in children.into_iter().filter_map(|child| child.upgrade()) {
            Self::revoke(&child);
        }
    }

    /// Whether `self` is the node or an authority descendant of `ancestor`.
    pub(crate) fn descends_from(&self, ancestor: &Arc<Self>) -> bool {
        if self.id == ancestor.id {
            return true;
        }
        let mut current = self.parent.as_ref().and_then(alloc::sync::Weak::upgrade);
        while let Some(node) = current {
            if node.id == ancestor.id {
                return true;
            }
            current = node.parent.as_ref().and_then(alloc::sync::Weak::upgrade);
        }
        false
    }
}

/// Distinct boot-issued mount authority. Only the boot path constructs one.
pub struct FsManager {
    owner_domain: u64,
}

impl FsManager {
    pub(crate) const fn new(owner_domain: u64) -> Self {
        Self { owner_domain }
    }

    pub(crate) const fn owner_domain(&self) -> u64 {
        self.owner_domain
    }
}

// ---------------------------------------------------------------------------
// Shared ring encoding.
// ---------------------------------------------------------------------------

fn slot_ptr(object: &MemoryObject, index: usize) -> *mut u8 {
    phys_to_virt(object.frame(index).expect("fsproxy: ring page")) as *mut u8
}

fn put_u16(base: *mut u8, offset: usize, value: u16) {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u16, value.to_le()) }
}

fn put_u32(base: *mut u8, offset: usize, value: u32) {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u32, value.to_le()) }
}

fn put_u64(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u64, value.to_le()) }
}

fn get_u8(base: *const u8, offset: usize) -> u8 {
    // SAFETY: `base` points at a mapped slot and `offset` is inside it.
    unsafe { core::ptr::read_volatile(base.add(offset)) }
}

fn get_u16(base: *const u8, offset: usize) -> u16 {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { u16::from_le(core::ptr::read_volatile(base.add(offset) as *const u16)) }
}

fn get_u32(base: *const u8, offset: usize) -> u32 {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { u32::from_le(core::ptr::read_volatile(base.add(offset) as *const u32)) }
}

fn get_u64(base: *const u8, offset: usize) -> u64 {
    // SAFETY: header offsets are naturally aligned inside the slot.
    unsafe { u64::from_le(core::ptr::read_volatile(base.add(offset) as *const u64)) }
}

#[allow(clippy::too_many_arguments)]
fn write_request_header(
    base: *mut u8,
    kind: u8,
    op: u8,
    flags: u32,
    epoch: u64,
    request: u64,
    token: u64,
    arg0: u64,
    arg1: u64,
    payload: usize,
    path: usize,
) {
    // SAFETY: `base` is a 4096-byte slot and every offset below is inside it.
    unsafe {
        for index in 0..HEADER_BYTES {
            core::ptr::write_volatile(base.add(index), 0);
        }
    }
    put_u32(base, 0, u32::from_le_bytes(*b"XFS1"));
    put_u16(base, 4, PROTOCOL_VERSION);
    base_write_u8(base, 6, kind);
    base_write_u8(base, 7, op);
    put_u32(base, 8, flags);
    put_u64(base, 16, epoch);
    put_u64(base, 24, request);
    put_u64(base, 32, token);
    put_u64(base, 40, arg0);
    put_u64(base, 48, arg1);
    put_u32(base, 56, payload as u32);
    put_u16(base, 60, path as u16);
}

fn base_write_u8(base: *mut u8, offset: usize, value: u8) {
    // SAFETY: `base` is a 4096-byte slot and `offset` is inside it.
    unsafe { core::ptr::write_volatile(base.add(offset), value) }
}

struct Reply {
    status: i32,
    arg0: u64,
    arg1: u64,
    payload: usize,
}

fn map_wire_error(status: i32) -> u64 {
    match status {
        -2 => EINVAL,
        -3 => EBADF,
        -4 => EACCES,
        -5 => ENOMEM,
        -6 => ETIMEDOUT,
        -7 => ENOENT,
        -8 => crate::fs::EEXIST,
        -9 => ESTALE,
        -10 => crate::fs::EXDEV,
        _ => EIO,
    }
}

/// Validate the reply in `slot` and record its request ID as complete. Returns
/// true when the notification names a live slot on `mount`; false means the
/// message was stale and is only worth draining.
fn route_reply(mount: &Arc<Mount>, message: &Message) -> bool {
    if message.words[0] != TAG_REPLY || message.cap.is_some() {
        return false;
    }
    let id = message.words[1];
    let request_id = message.words[2];
    if request_id == 0 {
        return false;
    }
    let Some(attachment) = mount.find_attachment(id) else {
        return false;
    };
    // A reply from another epoch belongs to a dead mount generation.
    if message.words[3] != attachment.epoch {
        return false;
    }
    for slot in 0..RING_SLOTS {
        let state = &attachment.slots[slot];
        if state.pending.load(Ordering::Acquire) != request_id {
            continue;
        }
        if state.untracked.load(Ordering::Acquire) {
            // A dropped `File` published this close without a waiter. Reclaim
            // its slot now that the server has answered.
            state.reset();
            attachment.release_credit(slot);
            return true;
        }
        // The waiter revalidates magic, kind, epoch, slot, and request ID in
        // `rpc_inner`; recording completion only awakens it.
        state.done.store(request_id, Ordering::Release);
        return true;
    }
    false
}

/// Run one request through the shared rings. The caller has already checked
/// the handle, rights, lineage, and epoch.
///
/// `user_data` is a validated user write source; `user_out` is a validated user
/// read destination. When present they replace the kernel `data`/`out` slices,
/// so a proxy transfer copies directly between a ring slot and user memory.
#[allow(clippy::too_many_arguments)]
fn rpc(
    attachment: &Attachment,
    proxy_epoch: u64,
    op: u8,
    token: u64,
    arg0: u64,
    arg1: u64,
    path: &[u8],
    data: &[u8],
    user_data: Option<(usize, usize)>,
    out: &mut [u8],
    user_out: Option<(usize, usize)>,
    deadline: u64,
) -> Result<Reply, u64> {
    if attachment.epoch != proxy_epoch || attachment.mount.epoch() != proxy_epoch {
        return Err(ESTALE);
    }
    if attachment.mount.server_dead() {
        return Err(EIO);
    }
    if attachment.closed() {
        return Err(EACCES);
    }
    let data_len = user_data.map(|(_, len)| len).unwrap_or(data.len());
    if path.len() > PATH_MAX || path.len() + data_len > MAX_INLINE {
        return Err(EINVAL);
    }
    let slot = attachment.take_credit()?;
    let outcome = rpc_inner(
        attachment, slot, op, token, arg0, arg1, path, data, user_data, out, user_out, deadline,
    );
    if outcome.is_err() {
        // On timeout or kill the reply may still arrive. Clearing the pending
        // ID makes it a stale notification instead of a result for whichever
        // request reuses the slot next; reply matching is by request ID, never
        // by slot index alone.
        attachment.slots[slot].reset();
    }
    attachment.release_credit(slot);
    outcome
}

#[allow(clippy::too_many_arguments)]
fn rpc_inner(
    attachment: &Attachment,
    slot: usize,
    op: u8,
    token: u64,
    arg0: u64,
    arg1: u64,
    path: &[u8],
    data: &[u8],
    user_data: Option<(usize, usize)>,
    out: &mut [u8],
    user_out: Option<(usize, usize)>,
    deadline: u64,
) -> Result<Reply, u64> {
    let data_len = user_data.map(|(_, len)| len).unwrap_or(data.len());
    let request_id = attachment.next_request.fetch_add(1, Ordering::Relaxed) + 1;
    let base = slot_ptr(&attachment.request, slot + 1);
    let payload = path.len() + data_len;
    let state = &attachment.slots[slot];
    state.reset();
    write_request_header(
        base,
        0,
        op,
        slot as u32,
        attachment.epoch,
        request_id,
        token,
        arg0,
        arg1,
        payload,
        path.len(),
    );
    // SAFETY: the request object has 4096-byte slots and the bounds above keep
    // path plus data inside one slot after the fixed header.
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), base.add(HEADER_BYTES), path.len());
    }
    if let Some((source, len)) = user_data {
        // SAFETY: `base.add(HEADER_BYTES + path.len())` is a kernel mapping of
        // the remaining slot bytes, and `copy_from_user` validates the whole
        // user range before it copies into that slice.
        let slot_data = unsafe {
            core::slice::from_raw_parts_mut(base.add(HEADER_BYTES + path.len()), len)
        };
        crate::user::copy_from_user(source, len, slot_data)?;
    } else {
        // SAFETY: the request object has 4096-byte slots and the bounds above
        // keep path plus data inside one slot after the fixed header.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                base.add(HEADER_BYTES + path.len()),
                data.len(),
            );
        }
    }
    fence(Ordering::Release);
    // Publish the request ID before the notification so a drainer that sees the
    // notification can always find the owning slot.
    state.pending.store(request_id, Ordering::Release);

    let control = attachment.mount.control_in();
    let endpoint = control.endpoint().ok_or(EIO)?;
    ipc::send(
        endpoint,
        Message::new([TAG_REQUEST, attachment.id, request_id, attachment.epoch]),
        deadline,
    )?;

    let replies = attachment.mount.control_out();
    let reply_endpoint = replies.endpoint().ok_or(EIO)?;
    loop {
        if state.done.load(Ordering::Acquire) == request_id {
            break;
        }
        if expired(deadline) {
            return Err(ETIMEDOUT);
        }
        // Exactly one thread receives from the mount's reply endpoint. It may
        // route a sibling attachment's reply; other waiters keep spinning on
        // their own slot.
        match attachment.mount.drain_begin(deadline) {
            Ok(()) => {
                let received = ipc::recv(reply_endpoint, deadline);
                attachment.mount.drain_end();
                match received {
                    Ok(message) => {
                        if !route_reply(&attachment.mount, &message) {
                            // A late reply to a killed client, or a reply for a
                            // request that already timed out. It is not an
                            // authority grant and cannot complete this request.
                            println!("    fsproxy: stale reply drained");
                        }
                    }
                    Err(code) => return Err(code),
                }
            }
            Err(code) => return Err(code),
        }
    }
    fence(Ordering::Acquire);

    let reply = slot_ptr(&attachment.reply, slot + 1) as *const u8;
    if get_u32(reply, 0) != u32::from_le_bytes(*b"XFS1")
        || get_u16(reply, 4) != PROTOCOL_VERSION
        || get_u8(reply, 6) != 1
        || get_u32(reply, 8) != slot as u32
        || get_u64(reply, 16) != attachment.epoch
        || get_u64(reply, 24) != request_id
    {
        println!(
            "    fsproxy: bad reply magic={:#x} slot={} req={} want_slot={} want_req={}",
            get_u32(reply, 0),
            get_u32(reply, 8),
            get_u64(reply, 24),
            slot,
            request_id,
        );
        return Err(EIO);
    }
    let payload_len = get_u32(reply, 56) as usize;
    if payload_len > MAX_INLINE {
        return Err(EIO);
    }
    let status = get_u32(reply, 12) as i32;
    let copy = if let Some((dest, len)) = user_out {
        let copied = payload_len.min(len);
        if copied != 0 {
            // SAFETY: the reply header was validated and `payload_len` is
            // bounded by one slot. `copy_to_user` validates the destination
            // range and is the only copy between the ring and user memory.
            let bytes = unsafe {
                core::slice::from_raw_parts(reply.add(HEADER_BYTES), copied)
            };
            crate::user::copy_to_user(dest, bytes)?;
        }
        copied
    } else {
        let copied = payload_len.min(out.len());
        if copied != 0 {
            // SAFETY: the reply header was validated and `payload_len` is
            // bounded by one slot; `copied` is bounded by both the slot and the
            // caller buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(reply.add(HEADER_BYTES), out.as_mut_ptr(), copied);
            }
        }
        copied
    };
    state.reset();
    Ok(Reply {
        status,
        arg0: get_u64(reply, 40),
        arg1: get_u64(reply, 48),
        payload: copy,
    })
}

fn check_proxy(proxy: &ServerProxy, authority: Option<&Arc<ProxyNode>>) -> Result<Arc<Attachment>, u64> {
    if authority.is_none() {
        return Err(EACCES);
    }
    if authority.is_some_and(|node| node.is_revoked()) {
        return Err(EACCES);
    }
    if proxy.mount.epoch() != proxy.epoch {
        return Err(ESTALE);
    }
    if proxy.mount.server_dead() {
        return Err(EIO);
    }
    proxy.attachment()
}

// ---------------------------------------------------------------------------
// Mount and attachment setup.
// ---------------------------------------------------------------------------

fn send_control_cap(
    control: &Arc<Object>,
    cap: Cap,
    target: Rights,
    words: [u64; 4],
    deadline: u64,
) -> Result<(), u64> {
    let endpoint = control.endpoint().ok_or(EIO)?;
    ipc::send_cap_attenuated(endpoint, control, cap, target, words, deadline)
        .map_err(|(code, _)| code)
}

fn recv_until(
    endpoint: &Endpoint,
    tag: u64,
    id: u64,
    deadline: u64,
) -> Result<Message, u64> {
    loop {
        let message = ipc::recv(endpoint, deadline)?;
        if message.words[0] == tag && (id == 0 || message.words[1] == id) {
            return Ok(message);
        }
    }
}

/// Receive one control record on a mount that may have sibling attachments in
/// flight. Reply notifications for those attachments are routed to their slots
/// instead of being discarded, and the mount-wide drainer lock keeps exactly
/// one thread on `control_out` even while an attach handshake runs.
fn recv_control(
    mount: &Arc<Mount>,
    endpoint: &Endpoint,
    tag: u64,
    id: u64,
    deadline: u64,
) -> Result<Message, u64> {
    loop {
        mount.drain_begin(deadline)?;
        let received = ipc::recv(endpoint, deadline);
        mount.drain_end();
        let message = received?;
        if message.words[0] == tag && (id == 0 || message.words[1] == id) {
            return Ok(message);
        }
        let _ = route_reply(mount, &message);
    }
}

fn handshake(
    mount_id: u64,
    epoch: u64,
    bootstrap: &Cap,
    deadline: u64,
) -> Result<(Arc<Object>, Cap, Arc<Object>, Cap, u64), u64> {
    let bootstrap_endpoint = bootstrap.object.endpoint().ok_or(EINVAL)?;
    let control_in = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))).ok_or(ENOMEM)?;
    let control_out = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))).ok_or(ENOMEM)?;
    let control_in_cap = Cap::new(control_in.clone(), Rights::SEND | Rights::RECV);
    let control_out_cap = Cap::new(control_out.clone(), Rights::SEND | Rights::RECV);
    // Both control capabilities travel over the temporary bootstrap endpoint.
    // The server answers the mount handshake on the reply endpoint it just
    // received, which proves it mapped the intended capability.
    let outcome = (|| -> Result<u64, u64> {
        ipc::send_cap_attenuated(
            bootstrap_endpoint,
            &bootstrap.object,
            control_in_cap.clone(),
            Rights::SEND | Rights::RECV,
            [TAG_MOUNT_INIT, mount_id, epoch, PROTOCOL_VERSION as u64],
            deadline,
        )
        .map_err(|(code, _)| code)?;
        ipc::send_cap_attenuated(
            bootstrap_endpoint,
            &bootstrap.object,
            control_out_cap.clone(),
            Rights::SEND | Rights::RECV,
            [TAG_MOUNT_REPLY_CAP, mount_id, epoch, PROTOCOL_VERSION as u64],
            deadline,
        )
        .map_err(|(code, _)| code)?;
        let reply_endpoint = control_out.endpoint().ok_or(EIO)?;
        let reply = recv_until(reply_endpoint, TAG_MOUNT_READY, mount_id, deadline)?;
        if reply.words[1] != mount_id
            || reply.words[2] != epoch
            || reply.words[3] == 0
            || reply.cap.is_some()
        {
            return Err(EIO);
        }
        Ok(reply.words[3])
    })();
    match outcome {
        Ok(root_token) => Ok((
            control_in,
            control_in_cap,
            control_out,
            control_out_cap,
            root_token,
        )),
        Err(code) => {
            control_in_cap.revoke();
            control_out_cap.revoke();
            Err(code)
        }
    }
}

/// Create a mount after the caller validated the manager, server, bootstrap,
/// and timeout. Returns the root proxy directory.
pub fn create_mount(
    manager_domain: u64,
    server: &Arc<crate::process::Process>,
    bootstrap: &Cap,
    deadline: u64,
) -> Result<Arc<Dir>, u64> {
    {
        let mounts = MOUNTS.lock();
        if mounts.len() >= MAX_MOUNTS {
            return Err(ENOMEM);
        }
    }
    let mount_id = NEXT_MOUNT_ID.fetch_add(1, Ordering::Relaxed);
    let epoch = 1;
    let outcome = handshake(mount_id, epoch, bootstrap, deadline);
    // The bootstrap endpoint was temporary. Revoking its lineage also stops the
    // server's inherited copy from being used as lasting mount authority.
    bootstrap.revoke();
    let (control_in, control_in_cap, control_out, control_out_cap, root_token) = outcome?;
    let mount = Arc::new(Mount {
        id: mount_id,
        manager_domain,
        state: SpinLock::new(MountState {
            epoch,
            root_token,
            server: server.clone(),
            control_in,
            control_in_cap,
            control_out,
            control_out_cap,
        }),
        busy: AtomicBool::new(false),
        draining: AtomicBool::new(false),
        attachments: SpinLock::new(Vec::new()),
    });
    MOUNTS.lock().push(mount.clone());
    Ok(Arc::new(Dir::server_proxy_root(mount, epoch, root_token)))
}

/// Replace a mount's server. The old server is retired before the replacement
/// recovers, so the replacement reads the old server's final generation instead
/// of racing a stale writer on the same image slot. A failure after the retire
/// leaves the mount without a live server; the caller can restart it again with
/// a fresh process.
pub fn restart_mount(
    mount: &Arc<Mount>,
    server: &Arc<crate::process::Process>,
    bootstrap: &Cap,
    deadline: u64,
) -> Result<Arc<Dir>, u64> {
    let old_epoch = mount.epoch();
    let epoch = old_epoch.wrapping_add(1);
    mount.begin(deadline)?;
    // Revoking the control endpoints is how a server is told to stop: its next
    // receive fails and it exits after any request it already accepted. The
    // idle deadline bounds that, and any commit in flight finishes first.
    let (old_in, old_out, old_server) = {
        let state = mount.state.lock();
        (
            state.control_in_cap.clone(),
            state.control_out_cap.clone(),
            state.server.clone(),
        )
    };
    old_in.revoke();
    old_out.revoke();
    if old_server.wait(deadline).is_err() {
        // A server stuck past the caller's deadline is already being torn down
        // by the revoke; report it and continue rather than leaving the mount
        // without a replacement.
        println!("    fsproxy: restart retired a slow server");
    }
    let outcome = handshake(mount.id, epoch, bootstrap, deadline);
    bootstrap.revoke();
    match outcome {
        Ok((control_in, control_in_cap, control_out, control_out_cap, root_token)) => {
            let (old_in, old_out) = {
                let mut state = mount.state.lock();
                state.epoch = epoch;
                state.root_token = root_token;
                state.server = server.clone();
                state.control_in = control_in;
                state.control_out = control_out;
                (
                    core::mem::replace(&mut state.control_in_cap, control_in_cap),
                    core::mem::replace(&mut state.control_out_cap, control_out_cap),
                )
            };
            mount.end();
            // Both were already revoked before the replacement started; drop
            // them outside the mount lock.
            drop(old_in);
            drop(old_out);
            Ok(Arc::new(Dir::server_proxy_root(
                mount.clone(),
                epoch,
                root_token,
            )))
        }
        Err(code) => {
            mount.end();
            Err(code)
        }
    }
}

/// The mount a live proxy directory belongs to, for `SYS_FS_MOUNT RESTART`.
pub fn restart_target(dir: &Dir) -> Option<Arc<Mount>> {
    match dir.backend() {
        DirBackend::ServerProxy(proxy) => Some(proxy.mount.clone()),
        DirBackend::KernelTmpfs => None,
    }
}

/// Attach a client to a server-backed directory. The returned directory keeps
/// exactly the source rights; the kernel proxy checks them before every RPC.
pub fn attach(
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    rights: Rights,
    domain: &Arc<crate::domain::Domain>,
    deadline: u64,
) -> Result<Arc<Dir>, u64> {
    if proxy.mount.epoch() != proxy.epoch {
        return Err(ESTALE);
    }
    if proxy.mount.server_dead() {
        return Err(EIO);
    }
    let authority = dir.authority().ok_or(EACCES)?;
    if authority.is_revoked() {
        return Err(EACCES);
    }
    if let Some(existing) = &proxy.attachment {
        return Ok(Arc::new(Dir::server_proxy_attached(
            proxy.mount.clone(),
            proxy.epoch,
            proxy.token,
            existing.clone(),
            ProxyNode::child(authority),
        )));
    }

    let mount = proxy.mount.clone();
    mount.begin(deadline)?;
    let outcome = (|| -> Result<Arc<Dir>, u64> {
        let attachment_id = NEXT_ATTACHMENT_ID.fetch_add(1, Ordering::Relaxed);
        if attachment_id >= MAX_ATTACHMENT_ID {
            return Err(ENOMEM);
        }
        // The server has a fixed eight-entry attachment table. Refuse here,
        // while the mount handshake lock is held, so a ninth attach can never
        // make the shared server fail and take its live siblings with it.
        if mount.attachment_count() >= MAX_ATTACHMENTS {
            return Err(ENOMEM);
        }
        let request = Arc::new(MemoryObject::new(RING_PAGES, domain).ok_or(ENOMEM)?);
        let reply = Arc::new(MemoryObject::new(RING_PAGES, domain).ok_or(ENOMEM)?);
        let request_object = Object::try_arc(|| Object::Memory(request.clone())).ok_or(ENOMEM)?;
        let reply_object = Object::try_arc(|| Object::Memory(reply.clone())).ok_or(ENOMEM)?;
        let lifetime = Object::try_arc(|| Object::Endpoint(Endpoint::new(8))).ok_or(ENOMEM)?;
        let request_cap = Cap::new(
            request_object,
            Rights::MAP | Rights::READ | Rights::GRANT | Rights::CONTROL,
        );
        let reply_cap = Cap::new(
            reply_object,
            Rights::MAP | Rights::READ | Rights::WRITE | Rights::GRANT | Rights::CONTROL,
        );
        let lifetime_cap = Cap::new(
            lifetime.clone(),
            Rights::SEND | Rights::RECV | Rights::GRANT | Rights::CONTROL,
        );
        let control = mount.control_in();
        send_control_cap(
            &control,
            request_cap.clone(),
            Rights::MAP | Rights::READ,
            [TAG_CAP_REQUEST, attachment_id, mount.id, proxy.epoch],
            deadline,
        )?;
        send_control_cap(
            &control,
            reply_cap.clone(),
            Rights::MAP | Rights::READ | Rights::WRITE,
            [TAG_CAP_REPLY, attachment_id, mount.id, proxy.epoch],
            deadline,
        )?;
        send_control_cap(
            &control,
            lifetime_cap.clone(),
            Rights::SEND | Rights::RECV,
            [TAG_CAP_LIFETIME, attachment_id, mount.id, proxy.epoch],
            deadline,
        )?;
        let endpoint = control.endpoint().ok_or(EIO)?;
        ipc::send(
            endpoint,
            Message::new([TAG_ATTACH_INIT, attachment_id, mount.id, proxy.epoch]),
            deadline,
        )?;
        ipc::send(
            endpoint,
            Message::new([
                TAG_ATTACH_PARENT,
                proxy.token,
                rights.mask() as u64,
                0,
            ]),
            deadline,
        )?;
        let reply_endpoint = mount.control_out();
        let reply_endpoint = reply_endpoint.endpoint().ok_or(EIO)?;
        let ready = recv_control(
            &mount,
            reply_endpoint,
            TAG_ATTACH_READY,
            attachment_id,
            deadline,
        )?;
        if ready.words[2] != mount.id || ready.words[3] != proxy.epoch || ready.cap.is_some() {
            return Err(EIO);
        }
        let attachment = Arc::new(Attachment {
            id: attachment_id,
            mount: mount.clone(),
            epoch: proxy.epoch,
            request,
            reply,
            request_cap,
            reply_cap,
            lifetime_cap,
            next_request: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            credits: Credits::new(),
            slots: [FREE_SLOT; RING_SLOTS],
        });
        mount.register_attachment(&attachment);
        Ok(Arc::new(Dir::server_proxy_attached(
            mount.clone(),
            proxy.epoch,
            proxy.token,
            attachment,
            ProxyNode::child(authority),
        )))
    })();
    mount.end();
    outcome
}

// ---------------------------------------------------------------------------
// Proxy file operations.
// ---------------------------------------------------------------------------

fn deadline() -> u64 {
    crate::thread::deadline_after_ms(RPC_TIMEOUT_MS)
}

/// Open `path` under a proxy directory and return the resulting capability.
pub fn open_cap(
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    path: &[u8],
    read: bool,
    write: bool,
    parent_rights: Rights,
) -> Result<Cap, u64> {
    if !read && !write {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    let flags = (read as u64) | ((write as u64) << 1);
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_OPEN,
        proxy.token,
        flags,
        0,
        path,
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let token = reply.arg0;
    let kind = reply.arg1;
    let child = ProxyNode::child(dir.authority().ok_or(EACCES)?);
    if kind == 1 {
        let proxy = ServerProxy::new(proxy.mount.clone(), proxy.epoch, token, Some(attachment));
        let object = Object::try_arc(|| Object::Dir(Arc::new(Dir::server_proxy_with(proxy, child))))
            .ok_or(ENOMEM)?;
        Ok(Cap::new(object, Rights::DIR.intersection(parent_rights)))
    } else {
        let mut rights = Rights::GRANT | Rights::CONTROL;
        if read {
            rights = rights.union(Rights::READ);
        }
        if write {
            rights = rights.union(Rights::WRITE);
        }
        let proxy = ServerProxy::new(proxy.mount.clone(), proxy.epoch, token, Some(attachment));
        let object = Object::try_arc(|| Object::File(Arc::new(File::server_proxy(proxy, Some(child)))))
            .ok_or(ENOMEM)?;
        Ok(Cap::new(object, rights))
    }
}

/// Open `path` under a proxy directory and install the resulting handle.
pub fn open(
    domain: &crate::domain::Domain,
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    path: &[u8],
    read: bool,
    write: bool,
    parent_rights: Rights,
) -> Result<u64, u64> {
    if !domain.has_free_handle() {
        return Err(ENOMEM);
    }
    let cap = open_cap(dir, proxy, path, read, write, parent_rights)?;
    domain.install(cap).ok_or(ENOMEM)
}

/// Read from a proxy file straight into a validated user destination. The
/// caller checks the range before this runs; the copy here is the only one
/// between the reply slot and user memory.
pub fn read(
    file: &File,
    proxy: &ServerProxy,
    dest: usize,
    len: usize,
) -> Result<usize, u64> {
    if len > MAX_IO {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, file.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_READ,
        proxy.token,
        len as u64,
        0,
        &[],
        &[],
        None,
        &mut [],
        Some((dest, len)),
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let count = reply.arg0 as usize;
    if count > reply.payload || count > len {
        return Err(EIO);
    }
    Ok(count)
}

/// Read at an absolute offset without moving the server-side description
/// cursor. Used by `SYS_MMAP` so one private mapping cannot disturb another
/// thread sharing the same open description.
pub fn read_at(
    file: &File,
    proxy: &ServerProxy,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, u64> {
    if out.is_empty() || out.len() > MAX_IO {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, file.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_READ_AT,
        proxy.token,
        offset,
        out.len() as u64,
        &[],
        &[],
        None,
        out,
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let count = reply.arg0 as usize;
    if count > reply.payload || count > out.len() {
        return Err(EIO);
    }
    Ok(count)
}

/// Write at an absolute offset without moving the server-side description
/// cursor. Used by `SYS_MMAP` `MAP_SHARED` writeback on the unmap path; the
/// data already lives in kernel memory, so `rpc` copies it into the slot.
pub fn write_at(
    file: &File,
    proxy: &ServerProxy,
    offset: u64,
    data: &[u8],
) -> Result<usize, u64> {
    if data.is_empty() || data.len() > MAX_IO {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, file.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_WRITE_AT,
        proxy.token,
        offset,
        0,
        &[],
        data,
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let count = reply.arg0 as usize;
    if count != data.len() {
        return Err(EIO);
    }
    Ok(count)
}

/// Write through a proxy file directly from a validated user source. The copy
/// here is the only one between user memory and the request slot.
pub fn write(
    file: &File,
    proxy: &ServerProxy,
    source: usize,
    len: usize,
) -> Result<usize, u64> {
    if len > MAX_IO {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, file.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_WRITE,
        proxy.token,
        0,
        0,
        &[],
        &[],
        Some((source, len)),
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(reply.arg0 as usize)
}

/// Publish `OP_CLOSE` for a dropped server-backed `File`, best effort.
///
/// This never waits for a reply and never takes the mount handshake lock. The
/// close consumes one ring credit and records its request as untracked; the
/// next request's drainer reclaims the slot when the server answers. If no
/// credit is free the descriptor is left for attachment teardown, exactly as a
/// dropped `File` behaved before this path existed.
pub fn close_dropped(proxy: &ServerProxy) {
    let Some(attachment) = &proxy.attachment else {
        return;
    };
    if attachment.closed() || attachment.epoch != proxy.epoch {
        return;
    }
    let Ok(slot) = attachment.take_credit() else {
        return;
    };
    let request_id = attachment.next_request.fetch_add(1, Ordering::Relaxed) + 1;
    let base = slot_ptr(&attachment.request, slot + 1);
    write_request_header(
        base,
        0,
        OP_CLOSE,
        slot as u32,
        attachment.epoch,
        request_id,
        proxy.token,
        0,
        0,
        0,
        0,
    );
    fence(Ordering::Release);
    let state = &attachment.slots[slot];
    state.reset();
    state.untracked.store(true, Ordering::Release);
    state.pending.store(request_id, Ordering::Release);

    let control = attachment.mount.control_in();
    let Some(endpoint) = control.endpoint() else {
        state.reset();
        attachment.release_credit(slot);
        return;
    };
    if ipc::try_send(
        endpoint,
        Message::new([TAG_REQUEST, attachment.id, request_id, attachment.epoch]),
    )
    .is_err()
    {
        state.reset();
        attachment.release_credit(slot);
    }
}

/// Seek a proxy file.
pub fn seek(file: &File, proxy: &ServerProxy, offset: i64, whence: u8) -> Result<u64, u64> {
    let attachment = check_proxy(proxy, file.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_SEEK,
        proxy.token,
        offset as u64,
        whence as u64,
        &[],
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(reply.arg0)
}

/// Create a file in a proxy directory and return its capability.
pub fn create_cap(
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    name: &[u8],
) -> Result<Cap, u64> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_CREATE,
        proxy.token,
        0,
        0,
        name,
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    // A file create must not hand back a directory token.
    if reply.arg1 != 0 {
        return Err(EIO);
    }
    let child = ProxyNode::child(dir.authority().ok_or(EACCES)?);
    let proxy = ServerProxy::new(proxy.mount.clone(), proxy.epoch, reply.arg0, Some(attachment));
    let object = Object::try_arc(|| Object::File(Arc::new(File::server_proxy(proxy, Some(child)))))
        .ok_or(ENOMEM)?;
    Ok(Cap::new(
        object,
        Rights::GRANT | Rights::CONTROL | Rights::READ | Rights::WRITE,
    ))
}

/// Create a file in a proxy directory and install a read-write handle.
pub fn create(
    domain: &crate::domain::Domain,
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    name: &[u8],
) -> Result<u64, u64> {
    if !domain.has_free_handle() {
        return Err(ENOMEM);
    }
    let cap = create_cap(dir, proxy, name)?;
    domain.install(cap).ok_or(ENOMEM)
}

/// Remove a file name from a proxy directory.
pub fn unlink(dir: &Arc<Dir>, proxy: &ServerProxy, name: &[u8]) -> Result<(), u64> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_UNLINK,
        proxy.token,
        0,
        0,
        name,
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(())
}

/// Create a directory in a proxy parent and return its capability.
pub fn create_dir_cap(
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    name: &[u8],
    parent_rights: Rights,
) -> Result<Cap, u64> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_CREATE,
        proxy.token,
        0,
        1,
        name,
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    // The server reports the created kind in `arg1`; a mismatch means the
    // token does not name what this syscall promised to install.
    if reply.arg1 != 1 {
        return Err(EIO);
    }
    let child = ProxyNode::child(dir.authority().ok_or(EACCES)?);
    let proxy = ServerProxy::new(proxy.mount.clone(), proxy.epoch, reply.arg0, Some(attachment));
    let object = Object::try_arc(|| Object::Dir(Arc::new(Dir::server_proxy_with(proxy, child))))
        .ok_or(ENOMEM)?;
    // A child directory is the same subtree authority narrowed to what the
    // parent handle actually held; otherwise creating a name could mint a
    // handle with MORE rights than the parent (for example, GRANT or CONTROL).
    Ok(Cap::new(object, Rights::DIR.intersection(parent_rights)))
}

/// Create a directory in a proxy parent and install a directory handle.
pub fn create_dir(
    domain: &crate::domain::Domain,
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    name: &[u8],
    parent_rights: Rights,
) -> Result<u64, u64> {
    if !domain.has_free_handle() {
        return Err(ENOMEM);
    }
    let cap = create_dir_cap(dir, proxy, name, parent_rights)?;
    domain.install(cap).ok_or(ENOMEM)
}

/// Remove an empty directory name from a proxy parent.
pub fn remove_dir(dir: &Arc<Dir>, proxy: &ServerProxy, name: &[u8]) -> Result<(), u64> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_UNLINK,
        proxy.token,
        0,
        1,
        name,
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase C: rename, stat, enumerate, and sync.
// ---------------------------------------------------------------------------

fn decode_stat(bytes: &[u8]) -> Stat {
    let field = |offset: usize| {
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(word)
    };
    Stat {
        size: field(0),
        is_dir: field(8) != 0,
        writable: field(16) != 0,
        children: field(24),
    }
}

fn decode_entry(bytes: &[u8]) -> DirEntry {
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[0..8]);
    let is_dir = u64::from_le_bytes(word) != 0;
    word.copy_from_slice(&bytes[8..16]);
    let len = u64::from_le_bytes(word) as usize;
    let mut name = [0u8; NAME_MAX];
    name.copy_from_slice(&bytes[16..16 + NAME_MAX]);
    DirEntry {
        name,
        len: len.min(NAME_MAX),
        is_dir,
    }
}

/// Rename `source_name` in `source` to `dest_name` in `dest`.
///
/// Both handles must name the same mount at the same epoch; the kernel checks
/// that before the request leaves, and the server checks the destination token
/// again. `CREATE` on both parents is checked by the syscall layer.
pub fn rename(
    source: &Arc<Dir>,
    source_proxy: &ServerProxy,
    source_name: &[u8],
    dest: &Arc<Dir>,
    dest_proxy: &ServerProxy,
    dest_name: &[u8],
) -> Result<(), u64> {
    if source_name.is_empty()
        || source_name.len() > NAME_MAX
        || dest_name.is_empty()
        || dest_name.len() > NAME_MAX
    {
        return Err(EINVAL);
    }
    if !source_proxy.same_mount(dest_proxy) {
        return Err(crate::fs::EXDEV);
    }
    let attachment = check_proxy(source_proxy, source.authority())?;
    check_proxy(dest_proxy, dest.authority())?;
    let reply = rpc(
        &attachment,
        source_proxy.epoch,
        OP_RENAME,
        source_proxy.token,
        dest_proxy.token,
        0,
        source_name,
        dest_name,
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(())
}

fn request_stat(
    attachment: &Arc<Attachment>,
    proxy: &ServerProxy,
    path: &[u8],
) -> Result<Stat, u64> {
    if path.len() > PATH_MAX {
        return Err(EINVAL);
    }
    let mut meta = [0u8; Stat::WIRE_BYTES];
    let reply = rpc(
        attachment,
        proxy.epoch,
        OP_STAT,
        proxy.token,
        0,
        0,
        path,
        &[],
        None,
        &mut meta,
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    if reply.payload != Stat::WIRE_BYTES {
        return Err(EIO);
    }
    Ok(decode_stat(&meta))
}

/// Metadata for a path under a proxy directory, or for the directory itself.
pub fn stat(dir: &Arc<Dir>, proxy: &ServerProxy, path: &[u8]) -> Result<Stat, u64> {
    let attachment = check_proxy(proxy, dir.authority())?;
    request_stat(&attachment, proxy, path)
}

/// Metadata for an open proxy description.
pub fn stat_file(file: &File, proxy: &ServerProxy) -> Result<Stat, u64> {
    let attachment = check_proxy(proxy, file.authority())?;
    request_stat(&attachment, proxy, &[])
}

/// Copy up to `out.len()` directory entries starting at `cursor`.
pub fn enumerate(
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    cursor: u64,
    out: &mut [DirEntry],
) -> Result<usize, u64> {
    let attachment = check_proxy(proxy, dir.authority())?;
    if out.is_empty() {
        return Ok(0);
    }
    let mut bytes = [0u8; MAX_IO];
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_ENUMERATE,
        proxy.token,
        cursor,
        out.len() as u64,
        &[],
        &[],
        None,
        &mut bytes,
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    if reply.payload % DirEntry::WIRE_BYTES != 0 {
        return Err(EIO);
    }
    let count = reply.payload / DirEntry::WIRE_BYTES;
    if count > out.len() {
        return Err(EIO);
    }
    for (index, entry) in out.iter_mut().take(count).enumerate() {
        *entry = decode_entry(
            &bytes[index * DirEntry::WIRE_BYTES..(index + 1) * DirEntry::WIRE_BYTES],
        );
    }
    Ok(count)
}

/// Ask the server to commit through `level` and return its sequence number.
pub fn sync_token(token: u64, attachment: &Arc<Attachment>, level: u64) -> Result<u64, u64> {
    let reply = rpc(
        attachment,
        attachment.epoch,
        OP_SYNC,
        token,
        level,
        0,
        &[],
        &[],
        None,
        &mut [],
        None,
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(reply.arg0)
}

/// Sync through a directory handle.
pub fn sync_dir(dir: &Arc<Dir>, proxy: &ServerProxy, level: u64) -> Result<u64, u64> {
    let attachment = check_proxy(proxy, dir.authority())?;
    sync_token(proxy.token, &attachment, level)
}

/// Sync through an open description.
pub fn sync_file(file: &File, proxy: &ServerProxy, level: u64) -> Result<u64, u64> {
    let attachment = check_proxy(proxy, file.authority())?;
    sync_token(proxy.token, &attachment, level)
}

/// Deterministic authority-tree checks used during boot.
pub fn self_test() {
    let parent = ProxyNode::root();
    let child = ProxyNode::child(&parent);
    let grandchild = ProxyNode::child(&child);
    let sibling = ProxyNode::child(&parent);
    assert!(grandchild.descends_from(&parent));
    assert!(!grandchild.is_revoked());
    ProxyNode::revoke(&child);
    assert!(child.is_revoked() && grandchild.is_revoked());
    assert!(!parent.is_revoked() && !sibling.is_revoked());

    // The weak authority chain is still visible to cycle checks even though
    // it is not a strong Arc graph edge. A derived proxy reaches its ancestor.
    let root_dir = Arc::new(Dir::authority_probe(Some(ProxyNode::root())));
    let child_dir = Arc::new(Dir::authority_probe(Some(ProxyNode::child(
        root_dir.authority().expect("fsproxy: root authority"),
    ))));
    let root_object = crate::cap::Object::try_arc(|| crate::cap::Object::Dir(root_dir))
        .expect("fsproxy: root object budget");
    let child_object = crate::cap::Object::try_arc(|| crate::cap::Object::Dir(child_dir))
        .expect("fsproxy: child object budget");
    assert!(
        crate::cap::reaches(&child_object, &root_object),
        "fsproxy: reaches missed proxy ancestor"
    );
    // Credits bound the request ring: eight slots, then a refusal; releasing
    // a slot makes it available again.
    let credits = Credits::new();
    let mut taken = [0usize; RING_SLOTS];
    for (index, slot) in taken.iter_mut().enumerate() {
        *slot = credits.take().expect("fsproxy: ring credit");
        assert_eq!(*slot, index, "fsproxy: credits must be handed out in order");
    }
    assert_eq!(credits.take(), Err(ENOMEM), "fsproxy: credits must not overrun");
    credits.release(taken[3]);
    assert_eq!(credits.take(), Ok(3), "fsproxy: released credit must return");
    println!("    fsproxy: ok (lineage, revoke, 8 credits)");
}
