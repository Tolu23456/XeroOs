//! Server-backed filesystem proxy (T6).
//!
//! The kernel still owns every capability check. A `Dir` or `File` whose
//! trusted backend tag is `ServerProxy` dispatches through a per-attachment
//! shared-ring channel to a ring-3 filesystem server. The application maps
//! neither ring; the server maps only the rights the kernel sends it.
//!
//! One request is in flight per attachment. The attachment lock serializes
//! requests, so the request ID and the two rings stay unambiguous without a
//! second flow-control protocol. The authority boundary is the same as F1:
//! the kernel validates the handle, rights, lineage, epoch, and bounds before
//! it publishes a request, and validates the reply before it installs a handle
//! or copies bytes back to the caller.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

use crate::cap::{
    Cap, MemoryObject, Object, Rights, EACCES, EBADF, ENOMEM, ENOENT, ETIMEDOUT,
};
use crate::fs::{Dir, File, NAME_MAX, PATH_MAX};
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
/// Largest I/O a single proxy request carries, matching the tmpfs syscall cap.
pub const MAX_IO: usize = 1024;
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
    /// Serializes handshakes and requests on the single control endpoint.
    busy: AtomicBool,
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
        loop {
            if self
                .busy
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

    fn end(&self) {
        self.busy.store(false, Ordering::Release);
    }
}

static NEXT_MOUNT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ATTACHMENT_ID: AtomicU64 = AtomicU64::new(1);
static MOUNTS: SpinLock<Vec<Arc<Mount>>> = SpinLock::new(Vec::new());

fn expired(deadline: u64) -> bool {
    deadline != 0 && crate::time::ticks().wrapping_sub(deadline) < (1u64 << 63)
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
    busy: AtomicBool,
    closed: AtomicBool,
    /// One credit per ring slot. A request must hold one before it writes a
    /// slot, so at most `RING_SLOTS` requests can be published even if the
    /// serialization policy above ever changes.
    credits: Credits,
}

impl Attachment {
    #[allow(dead_code)]
    pub fn id(&self) -> u64 {
        self.id
    }

    fn begin(&self, deadline: u64) -> Result<(), u64> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(EACCES);
            }
            if self
                .busy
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

    fn end(&self) {
        self.busy.store(false, Ordering::Release);
    }

    /// Take one ring slot. Non-blocking: a caller that finds no credit is
    /// refused with `ENOMEM` instead of queueing without a bound.
    fn take_credit(&self) -> Result<usize, u64> {
        self.credits.take()
    }

    fn release_credit(&self, slot: usize) {
        self.credits.release(slot);
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        // The server's mappings share these lineages; revoking them prunes the
        // server side as well as any stale kernel mapping.
        self.request_cap.revoke();
        self.reply_cap.revoke();
        self.lifetime_cap.revoke();
        // A detach is only a hint: the revocation above is the authority
        // boundary. Never block in a drop path.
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
        _ => EIO,
    }
}

/// Run one request through the shared rings. The caller has already checked
/// the handle, rights, lineage, and epoch.
fn rpc(
    attachment: &Attachment,
    proxy_epoch: u64,
    op: u8,
    token: u64,
    arg0: u64,
    arg1: u64,
    path: &[u8],
    data: &[u8],
    out: &mut [u8],
    deadline: u64,
) -> Result<Reply, u64> {
    if attachment.epoch != proxy_epoch || attachment.mount.epoch() != proxy_epoch {
        return Err(ESTALE);
    }
    if attachment.mount.server_dead() {
        return Err(EIO);
    }
    if path.len() > PATH_MAX || path.len() + data.len() > MAX_INLINE {
        return Err(EINVAL);
    }
    attachment.begin(deadline)?;
    let outcome = attachment
        .take_credit()
        .and_then(|slot| {
            let result = rpc_inner(
                attachment, slot, op, token, arg0, arg1, path, data, out, deadline,
            );
            attachment.release_credit(slot);
            result
        });
    attachment.end();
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
    out: &mut [u8],
    deadline: u64,
) -> Result<Reply, u64> {
    let request_id = attachment.next_request.fetch_add(1, Ordering::Relaxed) + 1;
    let base = slot_ptr(&attachment.request, slot + 1);
    let payload = path.len() + data.len();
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
        core::ptr::copy_nonoverlapping(
            data.as_ptr(),
            base.add(HEADER_BYTES + path.len()),
            data.len(),
        );
    }
    fence(Ordering::Release);

    let control = attachment.mount.control_in();
    let endpoint = control.endpoint().ok_or(EIO)?;
    ipc::send(
        endpoint,
        Message::new([TAG_REQUEST, attachment.id, request_id, attachment.epoch]),
        deadline,
    )?;

    let expected = [TAG_REPLY, attachment.id, request_id, attachment.epoch];
    let replies = attachment.mount.control_out();
    let reply_endpoint = replies.endpoint().ok_or(EIO)?;
    loop {
        let message = ipc::recv(reply_endpoint, deadline)?;
        if message.words == expected {
            break;
        }
        // A stale detach or a reply for another serialized request is not an
        // authority grant; drop it and keep waiting for this request ID. A
        // reply to a killed client's request is the expected case here.
        println!("    fsproxy: stale reply drained");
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
        return Err(EIO);
    }
    let payload_len = get_u32(reply, 56) as usize;
    if payload_len > MAX_INLINE {
        return Err(EIO);
    }
    let status = get_u32(reply, 12) as i32;
    let copy = payload_len.min(out.len());
    if copy != 0 {
        // SAFETY: the reply header was validated and `payload_len` is bounded
        // by one slot; `copy` is bounded by both the slot and the caller buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(reply.add(HEADER_BYTES), out.as_mut_ptr(), copy);
        }
    }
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
    });
    MOUNTS.lock().push(mount.clone());
    Ok(Arc::new(Dir::server_proxy_root(mount, epoch, root_token)))
}

/// Replace a mount's server. The epoch advances only after the replacement
/// completes its handshake; a failure leaves the old mount untouched.
pub fn restart_mount(
    mount: &Arc<Mount>,
    server: &Arc<crate::process::Process>,
    bootstrap: &Cap,
    deadline: u64,
) -> Result<Arc<Dir>, u64> {
    let old_epoch = mount.epoch();
    let epoch = old_epoch.wrapping_add(1);
    mount.begin(deadline)?;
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
            old_in.revoke();
            old_out.revoke();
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
        let ready = recv_until(reply_endpoint, TAG_ATTACH_READY, attachment_id, deadline)?;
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
            busy: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            credits: Credits::new(),
        });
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
    if !read && !write {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    if !domain.has_free_handle() {
        return Err(ENOMEM);
    }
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
        &mut [],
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
        let rights = Rights::DIR.intersection(parent_rights);
        domain.install_cap(object, rights).ok_or(ENOMEM)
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
        domain.install_cap(object, rights).ok_or(ENOMEM)
    }
}

/// Read from a proxy file into a kernel buffer. The caller validates the user
/// destination before this runs and copies afterwards.
pub fn read(file: &File, proxy: &ServerProxy, out: &mut [u8]) -> Result<usize, u64> {
    let attachment = check_proxy(proxy, file.authority())?;
    let mut buffer = [0u8; MAX_IO];
    let len = out.len().min(buffer.len());
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_READ,
        proxy.token,
        len as u64,
        0,
        &[],
        &[],
        &mut buffer[..len],
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let count = reply.arg0 as usize;
    if count > reply.payload || count > out.len() {
        return Err(EIO);
    }
    out[..count].copy_from_slice(&buffer[..count]);
    Ok(count)
}

/// Write through a proxy file.
pub fn write(file: &File, proxy: &ServerProxy, data: &[u8]) -> Result<usize, u64> {
    let attachment = check_proxy(proxy, file.authority())?;
    if data.len() > MAX_IO {
        return Err(EINVAL);
    }
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_WRITE,
        proxy.token,
        0,
        0,
        &[],
        data,
        &mut [],
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(reply.arg0 as usize)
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
        &mut [],
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(reply.arg0)
}

/// Create a file in a proxy directory and install a read-write handle.
pub fn create(
    domain: &crate::domain::Domain,
    dir: &Arc<Dir>,
    proxy: &ServerProxy,
    name: &[u8],
) -> Result<u64, u64> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(EINVAL);
    }
    let attachment = check_proxy(proxy, dir.authority())?;
    if !domain.has_free_handle() {
        return Err(ENOMEM);
    }
    let reply = rpc(
        &attachment,
        proxy.epoch,
        OP_CREATE,
        proxy.token,
        0,
        0,
        name,
        &[],
        &mut [],
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    let child = ProxyNode::child(dir.authority().ok_or(EACCES)?);
    let proxy = ServerProxy::new(proxy.mount.clone(), proxy.epoch, reply.arg0, Some(attachment));
    let object = Object::try_arc(|| Object::File(Arc::new(File::server_proxy(proxy, Some(child)))))
        .ok_or(ENOMEM)?;
    domain
        .install_cap(
            object,
            Rights::GRANT | Rights::CONTROL | Rights::READ | Rights::WRITE,
        )
        .ok_or(ENOMEM)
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
        &mut [],
        deadline(),
    )?;
    if reply.status != 0 {
        return Err(map_wire_error(reply.status));
    }
    Ok(())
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
