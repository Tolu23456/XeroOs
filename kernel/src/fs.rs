//! A capability-scoped tmpfs and the first file objects.
//!
//! A directory is reached only through a `Dir` capability, and a path is
//! resolved one component at a time inside that subtree. There is no global
//! root and no ambient `/`, so `..` cannot leave the subtree a caller was
//! granted: it is refused rather than clamped, and a domain that holds a
//! different subtree handle cannot name the first tree at all.
//!
//! A file handle is an open file description: the node is shared, the offset
//! lives in the `File` object, and duplicated handles therefore share a cursor
//! exactly like a POSIX descriptor. Only the syscall layer converts user
//! pointers, so this module never touches raw user memory.
//!
//! Storage is bounded: a directory holds at most [`MAX_CHILDREN`] names and a
//! file at most [`MAX_FILE_BYTES`], so a ring-3 loop cannot grow the kernel
//! heap without bound.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::cap::{EACCES, ENOMEM, ENOENT};
use crate::fsproxy::{DirBackend, ProxyNode, ServerProxy};
use crate::job::FsQuota;
use crate::sync::SpinLock;
use crate::user::EINVAL;

/// Longest path component, in bytes.
pub const NAME_MAX: usize = 32;
/// Longest resolved path, in bytes.
pub const PATH_MAX: usize = 128;
/// Largest file this tmpfs holds, in bytes.
pub const MAX_FILE_BYTES: usize = 16 * 1024;
/// Most names one directory holds.
pub const MAX_CHILDREN: usize = 16;
/// Bytes all files in the tmpfs may hold together.
///
/// Per-file limits alone are not enough: sixteen names per directory across a
/// few writable directories would still let a ring-3 loop consume a large part
/// of the kernel heap. This shared budget keeps the whole filesystem small.
/// Boot seeds count against it too — the Linux probe's `/bin` holds one copy
/// of the pinned busybox — so the ceiling covers the fixed seed content plus
/// at least the whole ring-3 share a job may add on top.
pub const MAX_TMPFS_BYTES: usize = 512 * 1024;

/// Nodes all tmpfs trees created by ring 3 may hold together.
///
/// A directory cap alone bounds nothing once directories can nest: a writable
/// subtree could walk down an endless chain of new directories, each one an
/// allocated `Node`. Bytes cannot cover that either, because empty nodes hold
/// no data. This ceiling plus [`crate::job::MAX_JOB_FS_NODES`] bounds the heap a
/// single job can pin with names, and keeps half the slots for a sibling.
pub const MAX_TMPFS_NODES: usize = 512;

static TMPFS_BYTES: AtomicUsize = AtomicUsize::new(0);
static TMPFS_NODES: AtomicUsize = AtomicUsize::new(0);

/// Reserve `bytes` from the mount-wide budget and the owning job's share.
///
/// The global counter bounds total kernel storage; the per-job quota stops one
/// workload from spending the whole mount through a shared writable subtree.
/// A node charges the job that created it and keeps that owner until the last
/// reference drops, which is exactly when the bytes are released.
fn charge(quota: &FsQuota, bytes: usize) -> bool {
    if !charge_global(bytes) {
        return false;
    }
    if !quota.reserve(bytes) {
        uncharge_global(bytes);
        return false;
    }
    true
}

fn charge_global(bytes: usize) -> bool {
    let mut used = TMPFS_BYTES.load(Ordering::Relaxed);
    loop {
        let Some(next) = used.checked_add(bytes) else {
            return false;
        };
        if next > MAX_TMPFS_BYTES {
            return false;
        }
        match TMPFS_BYTES.compare_exchange_weak(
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

fn uncharge_global(bytes: usize) {
    TMPFS_BYTES.fetch_sub(bytes, Ordering::AcqRel);
}

fn uncharge(quota: &FsQuota, bytes: usize) {
    uncharge_global(bytes);
    quota.release(bytes);
}

/// Reserve one node among the mount ceiling and the owning job's share.
///
/// The two counters are separate because node cost is metadata, not file
/// bytes: an empty directory has no data to charge but still holds a `Node`.
fn reserve_node(quota: &FsQuota) -> bool {
    let mut nodes = TMPFS_NODES.load(Ordering::Relaxed);
    loop {
        let Some(next) = nodes.checked_add(1) else {
            return false;
        };
        if next > MAX_TMPFS_NODES {
            return false;
        }
        match TMPFS_NODES.compare_exchange_weak(
            nodes,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(current) => nodes = current,
        }
    }
    if !quota.reserve_node() {
        TMPFS_NODES.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    true
}

fn release_node(quota: &FsQuota) {
    TMPFS_NODES.fetch_sub(1, Ordering::AcqRel);
    quota.release_node();
}

/// The calling job's storage share.
///
/// Boot self-tests run before the scheduler installs a current thread for this
/// CPU, so they get a one-off share. Their nodes stay globally bounded and
/// refund themselves on drop; per-job accounting starts with the first thread.
fn current_quota() -> Arc<FsQuota> {
    if !crate::thread::runtime_ready() {
        return Arc::new(FsQuota::new());
    }
    crate::thread::current_job().budget().fs_quota()
}

/// The name already exists in this directory.
pub const EEXIST: u64 = u64::MAX - 8;
/// A rename tried to cross a mount boundary.
pub const EXDEV: u64 = u64::MAX - 10;

/// One file or directory node. A node holds only data, never another kernel
/// object, so the capability graph cannot grow a cycle through the filesystem.
///
/// A node's name lives behind a lock because `SYS_RENAME` changes it in place:
/// open descriptions and other directory entries may share the same node, so a
/// rename must never reallocate it. Every tmpfs node also carries the identity
/// of the tree that owns it, so a rename can prove both parents belong to the
/// same mount before it moves a name.
pub struct Node {
    name: SpinLock<Name>,
    /// Job whose storage share pays for this node's bytes.
    quota: Arc<FsQuota>,
    /// Identity of the tree this node belongs to. Children inherit it.
    mount: u64,
    /// True when this node holds one of the mount-wide node slots.
    ///
    /// Boot trees and the proxy placeholders are built before any ring-3
    /// caller exists and are bounded by construction, so they start `false`
    /// and skip the refund.
    charged: bool,
    /// Stable filesystem identity reported through the Linux personality's
    /// `st_ino`. Monotonic per node, never a kernel address.
    ino: u64,
    kind: Kind,
}

struct Name {
    len: usize,
    bytes: [u8; NAME_MAX],
}

static NEXT_TMPFS_MOUNT: AtomicU64 = AtomicU64::new(1);

/// Allocate one stable node identity. The block starts well above the small
/// synthetic inode values used for `.`/`..`, directories' getdents cursors,
/// and the console/device descriptors, so the namespaces cannot collide.
fn next_node_ino() -> u64 {
    static NEXT_NODE_INO: AtomicU64 = AtomicU64::new(1 << 32);
    NEXT_NODE_INO.fetch_add(1, Ordering::Relaxed)
}

/// Tag proxy-derived inodes so they never collide with tmpfs node identities
/// or the small synthetic descriptor inodes.
fn proxy_ino(authority: &Arc<crate::fsproxy::ProxyNode>, is_dir: bool) -> u64 {
    (1u64 << 63) | ((authority.id() & ((1u64 << 62) - 1)) << 1) | u64::from(is_dir)
}

enum Kind {
    File {
        data: SpinLock<Vec<u8>>,
        writable: bool,
    },
    Dir {
        entries: SpinLock<Vec<Arc<Node>>>,
    },
}

impl Node {
    fn dir(name: &[u8], quota: Arc<FsQuota>, mount: u64) -> Arc<Self> {
        let mut stored = [0u8; NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Arc::new(Self {
            name: SpinLock::new(Name {
                len: name.len(),
                bytes: stored,
            }),
            quota,
            mount,
            charged: false,
            ino: next_node_ino(),
            kind: Kind::Dir {
                entries: SpinLock::new(Vec::new()),
            },
        })
    }

    fn file(
        name: &[u8],
        data: &[u8],
        writable: bool,
        quota: Arc<FsQuota>,
        mount: u64,
    ) -> Arc<Self> {
        assert!(
            charge(&quota, data.len()),
            "fs: embedded file exceeds the tmpfs budget"
        );
        let mut stored = [0u8; NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Arc::new(Self {
            name: SpinLock::new(Name {
                len: name.len(),
                bytes: stored,
            }),
            quota,
            mount,
            charged: false,
            ino: next_node_ino(),
            kind: Kind::File {
                data: SpinLock::new(data.to_vec()),
                writable,
            },
        })
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir { .. })
    }

    /// Stable filesystem identity for `stat`/`fstat`.
    pub fn inode(&self) -> u64 {
        self.ino
    }

    fn has_name(&self, name: &[u8]) -> bool {
        let stored = self.name.lock();
        &stored.bytes[..stored.len] == name
    }

    /// Give this node a new name while a rename holds the directory locks.
    fn set_name(&self, name: &[u8]) {
        let mut stored = self.name.lock();
        stored.bytes = [0u8; NAME_MAX];
        stored.bytes[..name.len()].copy_from_slice(name);
        stored.len = name.len();
    }

    /// Size, kind, writability, and child count for `SYS_STAT`.
    pub fn stat(&self) -> Stat {
        match &self.kind {
            Kind::File { data, writable } => Stat {
                size: data.lock().len() as u64,
                is_dir: false,
                writable: *writable,
                children: 0,
            },
            Kind::Dir { entries } => Stat {
                size: 0,
                is_dir: true,
                // A directory accepts a child whenever it has room; there is no
                // separate read-only directory bit in the tmpfs.
                writable: true,
                children: entries.lock().len() as u64,
            },
        }
    }

    fn entries(&self) -> Option<&SpinLock<Vec<Arc<Node>>>> {
        match &self.kind {
            Kind::Dir { entries } => Some(entries),
            Kind::File { .. } => None,
        }
    }

    fn data(&self) -> Option<&SpinLock<Vec<u8>>> {
        match &self.kind {
            Kind::File { data, .. } => Some(data),
            Kind::Dir { .. } => None,
        }
    }

    fn writable(&self) -> bool {
        matches!(self.kind, Kind::File { writable: true, .. })
    }

    pub(crate) fn child(&self, name: &[u8]) -> Option<Arc<Node>> {
        let entries = self.entries()?;
        let entries = entries.lock();
        entries.iter().find(|node| node.has_name(name)).cloned()
    }

    /// Add a directory and return it.
    pub(crate) fn add_dir(&self, name: &[u8]) -> Arc<Node> {
        let node = Node::dir(name, self.quota.clone(), self.mount);
        self.entries()
            .expect("fs: add_dir on a file")
            .lock()
            .push(node.clone());
        node
    }

    /// Add a file with fixed contents.
    pub(crate) fn add_file(&self, name: &[u8], data: &[u8], writable: bool) {
        self.entries()
            .expect("fs: add_file on a file")
            .lock()
            .push(Node::file(
                name,
                data,
                writable,
                self.quota.clone(),
                self.mount,
            ));
    }

    /// Add a read-only file charged to `quota` instead of this directory's
    /// share.
    ///
    /// Boot seeding uses this for fixed kernel content too large for a job
    /// share — the pinned busybox the Linux personality runs. The file is
    /// read-only by construction, and nodes ring 3 creates still inherit the
    /// directory's own quota, so a ring-3 workload can neither grow this
    /// file nor charge anything to `quota`.
    pub(crate) fn add_file_seeded(&self, name: &[u8], data: &[u8], quota: Arc<FsQuota>) {
        self.entries()
            .expect("fs: add_file_seeded on a file")
            .lock()
            .push(Node::file(name, data, false, quota, self.mount));
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // The bytes are released only when the last description closes, which
        // is exactly when unlinking a still-open file stops costing memory.
        if let Some(data) = self.data() {
            let bytes = data.lock().len();
            uncharge(&self.quota, bytes);
        }
        if self.charged {
            release_node(&self.quota);
        }
    }
}

/// Reserve a node slot and mark a freshly built node as its holder.
///
/// The node is still uniquely held here, so `Arc::get_mut` always succeeds; a
/// failure would mean a caller shared it too early, and is treated as a
/// refused reservation rather than an unaccounted node.
fn charge_node(node: Arc<Node>, quota: &FsQuota) -> Option<Arc<Node>> {
    if !reserve_node(quota) {
        return None;
    }
    let mut node = node;
    match Arc::get_mut(&mut node) {
        Some(inner) => {
            inner.charged = true;
            Some(node)
        }
        None => {
            release_node(quota);
            None
        }
    }
}

/// Fixed metadata for `SYS_STAT`. The wire encoding is little-endian and
/// exactly [`Stat::WIRE_BYTES`] bytes: size, is-dir, writable, children.
#[derive(Clone, Copy)]
pub struct Stat {
    pub size: u64,
    pub is_dir: bool,
    pub writable: bool,
    pub children: u64,
}

impl Stat {
    pub const WIRE_BYTES: usize = 32;

    pub fn encode(&self, out: &mut [u8; Self::WIRE_BYTES]) {
        out[0..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..16].copy_from_slice(&(self.is_dir as u64).to_le_bytes());
        out[16..24].copy_from_slice(&(self.writable as u64).to_le_bytes());
        out[24..32].copy_from_slice(&self.children.to_le_bytes());
    }
}

/// One name returned by `SYS_ENUMERATE`. The wire encoding is little-endian
/// and exactly [`DirEntry::WIRE_BYTES`] bytes: is-dir, name length, name bytes
/// padded to [`NAME_MAX`].
#[derive(Clone, Copy)]
pub struct DirEntry {
    pub name: [u8; NAME_MAX],
    pub len: usize,
    pub is_dir: bool,
}

const EMPTY_DIR_ENTRY: DirEntry = DirEntry {
    name: [0; NAME_MAX],
    len: 0,
    is_dir: false,
};

impl DirEntry {
    pub const WIRE_BYTES: usize = 8 + 8 + NAME_MAX;

    pub fn encode(&self, out: &mut [u8; Self::WIRE_BYTES]) {
        out[0..8].copy_from_slice(&(self.is_dir as u64).to_le_bytes());
        out[8..16].copy_from_slice(&(self.len as u64).to_le_bytes());
        out[16..].copy_from_slice(&self.name);
    }
}

/// A directory capability's object.
pub struct Dir {
    node: Arc<Node>,
    /// Kernel-owned backend tag; no user buffer can select or mutate it.
    backend: DirBackend,
    /// Present for server proxies; tmpfs retains the historical flat lineage.
    authority: Option<Arc<ProxyNode>>,
}

impl Dir {
    /// Wrap a node, or `None` when it is a file.
    pub fn new(node: Arc<Node>) -> Option<Self> {
        node.is_dir().then_some(Self {
            node,
            backend: DirBackend::KernelTmpfs,
            authority: None,
        })
    }

    /// Construct a server-backed directory root only from kernel code.
    pub(crate) fn server_proxy_root(
        mount: Arc<crate::fsproxy::Mount>,
        epoch: u64,
        token: u64,
    ) -> Self {
        Self::server_proxy_with(ServerProxy::new(mount, epoch, token, None), ProxyNode::root())
    }

    /// Construct a server-backed directory that already names an attachment.
    pub(crate) fn server_proxy_attached(
        mount: Arc<crate::fsproxy::Mount>,
        epoch: u64,
        token: u64,
        attachment: Arc<crate::fsproxy::Attachment>,
        authority: Arc<ProxyNode>,
    ) -> Self {
        Self::server_proxy_with(
            ServerProxy::new(mount, epoch, token, Some(attachment)),
            authority,
        )
    }

    pub(crate) fn server_proxy_with(proxy: ServerProxy, authority: Arc<ProxyNode>) -> Self {
        Self {
            node: Node::dir(b"proxy", current_quota(), 0),
            backend: DirBackend::ServerProxy(proxy),
            authority: Some(authority),
        }
    }

    /// Test-only: attach a proxy authority to an inert backend so the kernel's
    /// capability-graph check can be exercised without a live server.
    pub(crate) fn authority_probe(authority: Option<Arc<ProxyNode>>) -> Self {
        Self {
            node: Node::dir(b"probe", current_quota(), 0),
            backend: DirBackend::KernelTmpfs,
            authority,
        }
    }

    #[allow(dead_code)] // F2 dispatch inspects the backend tag it returns.
    pub fn backend(&self) -> &DirBackend {
        &self.backend
    }

    #[allow(dead_code)]
    pub fn is_server_proxy(&self) -> bool {
        matches!(&self.backend, DirBackend::ServerProxy(_))
    }

    pub(crate) fn server_proxy(&self) -> Option<&ServerProxy> {
        match &self.backend {
            DirBackend::ServerProxy(proxy) => Some(proxy),
            DirBackend::KernelTmpfs => None,
        }
    }

    pub(crate) fn authority(&self) -> Option<&Arc<ProxyNode>> {
        self.authority.as_ref()
    }

    /// Stable inode number for this directory capability.
    pub fn inode(&self) -> u64 {
        self.path_inode(true)
    }

    /// Stable inode for a path looked up through this directory. Tmpfs paths
    /// report their resolved node's identity directly; a server proxy has no
    /// local node for the remote child, so the authority id names the viewed
    /// directory and the kind bit keeps files distinct from directories.
    pub fn path_inode(&self, is_dir: bool) -> u64 {
        match &self.authority {
            Some(authority) => proxy_ino(authority, is_dir),
            None => self.node.inode(),
        }
    }

    /// Resolve a relative path inside this subtree.
    ///
    /// `..` is a containment violation, not a step to the parent: a directory
    /// capability names a subtree, and leaving it requires a different handle.
    pub fn resolve(&self, path: &[u8]) -> Result<Arc<Node>, u64> {
        if path.is_empty() {
            return Err(EINVAL);
        }
        if path.len() > PATH_MAX {
            return Err(EINVAL);
        }
        let mut current = self.node.clone();
        for component in path.split(|&byte| byte == b'/') {
            if component.is_empty() || component == b"." {
                continue;
            }
            if component == b".." {
                return Err(EACCES);
            }
            if component.len() > NAME_MAX {
                return Err(EINVAL);
            }
            current = current.child(component).ok_or(ENOENT)?;
        }
        Ok(current)
    }

    /// Create an empty writable file and return its node.
    pub fn create(&self, name: &[u8]) -> Result<Arc<Node>, u64> {
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(EINVAL);
        }
        if name.contains(&b'/') || name == b"." || name == b".." {
            return Err(EINVAL);
        }
        let entries = self.node.entries().ok_or(EINVAL)?;
        let mut entries = entries.lock();
        if entries.len() >= MAX_CHILDREN {
            return Err(ENOMEM);
        }
        if entries.iter().any(|node| node.has_name(name)) {
            return Err(EEXIST);
        }
        let node = charge_node(
            Node::file(name, &[], true, self.node.quota.clone(), self.node.mount),
            &self.node.quota,
        )
        .ok_or(ENOMEM)?;
        entries.push(node.clone());
        Ok(node)
    }

    /// Create an empty child directory.
    pub fn mkdir(&self, name: &[u8]) -> Result<Arc<Node>, u64> {
        check_name(name)?;
        let entries = self.node.entries().ok_or(EINVAL)?;
        let mut entries = entries.lock();
        if entries.len() >= MAX_CHILDREN {
            return Err(ENOMEM);
        }
        if entries.iter().any(|node| node.has_name(name)) {
            return Err(EEXIST);
        }
        let node = charge_node(
            Node::dir(name, self.node.quota.clone(), self.node.mount),
            &self.node.quota,
        )
        .ok_or(ENOMEM)?;
        entries.push(node.clone());
        Ok(node)
    }

    /// Remove an empty child directory. A non-empty directory needs a recursive
    /// policy that does not exist yet, so it is refused.
    pub fn rmdir(&self, name: &[u8]) -> Result<(), u64> {
        check_name(name)?;
        let entries = self.node.entries().ok_or(EINVAL)?;
        let node = {
            let entries = entries.lock();
            let index = entries
                .iter()
                .position(|node| node.has_name(name))
                .ok_or(ENOENT)?;
            entries[index].clone()
        };
        if !node.is_dir() {
            return Err(EACCES);
        }
        if node.entries().ok_or(EINVAL)?.lock().len() != 0 {
            return Err(EACCES);
        }
        // Re-check under the parent lock: the name may have moved while the
        // child lock was held, and this order (child before parent) cannot
        // deadlock against rename's address-ordered pair.
        let mut entries = entries.lock();
        let Some(index) = entries
            .iter()
            .position(|entry| entry.has_name(name) && Arc::ptr_eq(entry, &node))
        else {
            return Err(ENOENT);
        };
        entries.remove(index);
        Ok(())
    }

    /// Remove a name from this directory.
    ///
    /// Only files are removable; a directory would need a recursive policy that
    /// does not exist yet. An open description keeps the node and its bytes
    /// alive after the name is gone, which is the POSIX unlink property.
    pub fn unlink(&self, name: &[u8]) -> Result<(), u64> {
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(EINVAL);
        }
        if name.contains(&b'/') || name == b"." || name == b".." {
            return Err(EINVAL);
        }
        let entries = self.node.entries().ok_or(EINVAL)?;
        let mut entries = entries.lock();
        let index = entries
            .iter()
            .position(|node| node.has_name(name))
            .ok_or(ENOENT)?;
        if entries[index].is_dir() {
            return Err(EACCES);
        }
        entries.remove(index);
        Ok(())
    }

    /// Metadata for this directory itself or for a relative path below it.
    pub fn stat(&self, path: &[u8]) -> Result<Stat, u64> {
        if path.is_empty() {
            return Ok(self.node.stat());
        }
        Ok(self.resolve(path)?.stat())
    }

    /// Move `source` in this directory to `dest_name` in `dest`.
    ///
    /// Only files move; directories would need a recursive policy that the
    /// tmpfs does not have. Both directories must belong to the same mount,
    /// which the node's mount id proves. An existing destination file is
    /// replaced atomically under both directory locks; an existing destination
    /// directory is refused. A source and destination in the same directory
    /// take one lock; otherwise the two locks are taken in address order so a
    /// pair of concurrent renames cannot deadlock.
    pub fn rename(&self, source: &[u8], dest: &Dir, dest_name: &[u8]) -> Result<(), u64> {
        check_name(source)?;
        check_name(dest_name)?;
        if self.node.mount != dest.node.mount {
            return Err(EXDEV);
        }
        if Arc::ptr_eq(&self.node, &dest.node) {
            let mut entries = self.node.entries().ok_or(EINVAL)?.lock();
            let index = entries
                .iter()
                .position(|node| node.has_name(source))
                .ok_or(ENOENT)?;
            if source == dest_name {
                return Ok(());
            }
            if entries[index].is_dir() {
                return Err(EACCES);
            }
            if let Some(existing) = entries.iter().position(|node| node.has_name(dest_name)) {
                if entries[existing].is_dir() {
                    return Err(EACCES);
                }
                entries[index].set_name(dest_name);
                entries.remove(existing);
            } else {
                entries[index].set_name(dest_name);
            }
            return Ok(());
        }

        let source_dir = self.node.clone();
        let dest_dir = dest.node.clone();
        let (first, second) = if Arc::as_ptr(&source_dir) < Arc::as_ptr(&dest_dir) {
            (source_dir, dest_dir)
        } else {
            (dest_dir, source_dir)
        };
        let first_entries = first.entries().ok_or(EINVAL)?;
        let second_entries = second.entries().ok_or(EINVAL)?;
        let mut first_guard = first_entries.lock();
        let mut second_guard = second_entries.lock();
        let (source_entries, dest_entries) = if Arc::ptr_eq(&first, &self.node) {
            (&mut *first_guard, &mut *second_guard)
        } else {
            (&mut *second_guard, &mut *first_guard)
        };
        let index = source_entries
            .iter()
            .position(|node| node.has_name(source))
            .ok_or(ENOENT)?;
        if source_entries[index].is_dir() {
            return Err(EACCES);
        }
        let existing = dest_entries
            .iter()
            .position(|node| node.has_name(dest_name));
        if let Some(existing) = existing {
            if dest_entries[existing].is_dir() {
                return Err(EACCES);
            }
        } else if dest_entries.len() >= MAX_CHILDREN {
            return Err(ENOMEM);
        }
        let node = source_entries.remove(index);
        node.set_name(dest_name);
        if let Some(existing) = existing {
            dest_entries.remove(existing);
        }
        dest_entries.push(node);
        Ok(())
    }

    /// Copy up to `out.len()` names starting at `cursor` into `out`.
    ///
    /// Returns how many entries were written. A caller advances its cursor by
    /// that count and stops when the result is zero. The tmpfs has no
    /// generation counter: a concurrent mutation is observed by re-reading the
    /// directory, which is the documented weaker contract for this backend.
    pub fn enumerate(&self, cursor: usize, out: &mut [DirEntry]) -> usize {
        let Some(entries) = self.node.entries() else {
            return 0;
        };
        let entries = entries.lock();
        let mut written = 0;
        for node in entries.iter().skip(cursor) {
            if written == out.len() {
                break;
            }
            let name = node.name.lock();
            let mut entry = EMPTY_DIR_ENTRY;
            entry.name[..name.len].copy_from_slice(&name.bytes[..name.len]);
            entry.len = name.len;
            entry.is_dir = node.is_dir();
            out[written] = entry;
            written += 1;
        }
        written
    }
}

fn check_name(name: &[u8]) -> Result<(), u64> {
    if name.is_empty()
        || name.len() > NAME_MAX
        || name.contains(&b'/')
        || name == b"."
        || name == b".."
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// An open file description.
pub struct File {
    node: Arc<Node>,
    offset: AtomicU64,
    /// Kernel-owned backend tag; no user buffer can select or mutate it.
    backend: FileBackend,
    /// File proxies derive their authority from the directory they were
    /// opened through; tmpfs files leave this empty.
    authority: Option<Arc<ProxyNode>>,
}

/// Trusted file backend tag. User buffers never supply this value.
#[derive(Clone)]
pub enum FileBackend {
    /// The existing in-kernel bounded tmpfs implementation.
    KernelTmpfs,
    /// Ring-backed server proxy open description.
    ServerProxy(ServerProxy),
}

impl File {
    /// Open `node`, refusing write access unless the node allows it.
    pub fn open(node: Arc<Node>, write: bool) -> Result<Self, u64> {
        if node.is_dir() {
            return Err(EINVAL);
        }
        if write && !node.writable() {
            return Err(EACCES);
        }
        Ok(Self {
            node,
            offset: AtomicU64::new(0),
            backend: FileBackend::KernelTmpfs,
            authority: None,
        })
    }

    /// Construct a server-backed open description only from kernel code.
    pub(crate) fn server_proxy(proxy: ServerProxy, authority: Option<Arc<ProxyNode>>) -> Self {
        Self {
            node: Node::dir(b"proxy", current_quota(), 0),
            offset: AtomicU64::new(0),
            backend: FileBackend::ServerProxy(proxy),
            authority,
        }
    }

    pub(crate) fn server_proxy_ref(&self) -> Option<&ServerProxy> {
        match &self.backend {
            FileBackend::ServerProxy(proxy) => Some(proxy),
            FileBackend::KernelTmpfs => None,
        }
    }

    pub(crate) fn authority(&self) -> Option<&Arc<ProxyNode>> {
        self.authority.as_ref()
    }

    /// Stable inode number for this open file description.
    pub fn inode(&self) -> u64 {
        match &self.authority {
            Some(authority) => proxy_ino(authority, false),
            None => self.node.inode(),
        }
    }

    /// Read up to `out.len()` bytes at the current offset and advance it.
    pub fn read(&self, out: &mut [u8]) -> usize {
        let Some(data) = self.node.data() else {
            return 0;
        };
        let data = data.lock();
        let offset = self.offset.load(Ordering::Relaxed) as usize;
        if offset >= data.len() {
            return 0;
        }
        let count = out.len().min(data.len() - offset);
        out[..count].copy_from_slice(&data[offset..offset + count]);
        self.offset
            .store((offset + count) as u64, Ordering::Relaxed);
        count
    }

    /// Read at an absolute offset without moving this description's cursor.
    ///
    /// Both backends support it. The in-kernel tmpfs reads its node directly;
    /// a server proxy uses the wire `READ_AT` operation, which leaves the
    /// server-side offset untouched, so `SYS_MMAP` can share an open
    /// description with a concurrent reader. Returns zero once `offset` is at
    /// or past EOF.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, u64> {
        if let FileBackend::ServerProxy(proxy) = &self.backend {
            return crate::fsproxy::read_at(self, proxy, offset, out);
        }
        let Some(data) = self.node.data() else {
            return Err(EINVAL);
        };
        let data = data.lock();
        let start = usize::try_from(offset).map_err(|_| EINVAL)?;
        if start >= data.len() {
            return Ok(0);
        }
        let count = out.len().min(data.len() - start);
        out[..count].copy_from_slice(&data[start..start + count]);
        Ok(count)
    }

    /// Write at the current offset, growing the file with zeroes if needed.
    pub fn write(&self, input: &[u8]) -> Result<usize, u64> {
        if !self.node.writable() {
            return Err(EACCES);
        }
        let Some(data) = self.node.data() else {
            return Err(EINVAL);
        };
        let mut data = data.lock();
        let offset = self.offset.load(Ordering::Relaxed) as usize;
        let end = offset.checked_add(input.len()).ok_or(ENOMEM)?;
        if end > MAX_FILE_BYTES {
            return Err(ENOMEM);
        }
        if end > data.len() {
            let extra = end - data.len();
            // Charge the mount-wide budget and the node owner's job share
            // before allocating, and give both back if the vector cannot grow.
            // The node owns the charge until it drops.
            if !charge(&self.node.quota, extra) {
                return Err(ENOMEM);
            }
            if data.try_reserve(extra).is_err() {
                uncharge(&self.node.quota, extra);
                return Err(ENOMEM);
            }
            data.resize(end, 0);
        }
        data[offset..end].copy_from_slice(input);
        self.offset.store(end as u64, Ordering::Relaxed);
        Ok(input.len())
    }

    /// Discard all bytes of this file.
    ///
    /// Used by the Linux personality's `O_TRUNC`. The data charge is returned
    /// to the mount and the owning job's share, matching what `Drop` would
    /// release once the bytes are gone. A read-only node refuses with `EACCES`.
    pub fn truncate(&self) -> Result<(), u64> {
        if !self.node.writable() {
            return Err(EACCES);
        }
        let Some(data) = self.node.data() else {
            return Err(EINVAL);
        };
        let mut data = data.lock();
        let old = data.len();
        data.clear();
        uncharge(&self.node.quota, old);
        self.offset.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Write at an absolute offset without moving this description's cursor.
    ///
    /// `SYS_MMAP` `MAP_SHARED` writeback uses this so copying a mapping back
    /// cannot disturb a concurrent reader sharing the same description. The
    /// write may grow the file, charged exactly like [`write`](Self::write).
    pub fn write_at(&self, offset: u64, input: &[u8]) -> Result<usize, u64> {
        if let FileBackend::ServerProxy(proxy) = &self.backend {
            return crate::fsproxy::write_at(self, proxy, offset, input);
        }
        if !self.node.writable() {
            return Err(EACCES);
        }
        let Some(data) = self.node.data() else {
            return Err(EINVAL);
        };
        let start = usize::try_from(offset).map_err(|_| EINVAL)?;
        let end = start.checked_add(input.len()).ok_or(ENOMEM)?;
        if end > MAX_FILE_BYTES {
            return Err(ENOMEM);
        }
        let mut data = data.lock();
        if end > data.len() {
            let extra = end - data.len();
            if !charge(&self.node.quota, extra) {
                return Err(ENOMEM);
            }
            if data.try_reserve(extra).is_err() {
                uncharge(&self.node.quota, extra);
                return Err(ENOMEM);
            }
            data.resize(end, 0);
        }
        data[start..end].copy_from_slice(input);
        Ok(input.len())
    }

    /// Metadata for this open description's node.
    pub fn stat(&self) -> Stat {
        self.node.stat()
    }

    /// Move the offset. `whence` is 0 (set), 1 (current), or 2 (end).
    ///
    /// The node's data lock makes the read-old-offset/write-new-offset pair
    /// atomic with respect to a concurrent `read` or `write` on any
    /// description of the same node. A domain may run several threads over one
    /// shared handle, so a bare load/store could otherwise duplicate or skip
    /// bytes.
    pub fn seek(&self, offset: i64, whence: u8) -> Result<u64, u64> {
        let data = self.node.data().ok_or(EINVAL)?;
        let data = data.lock();
        let base = match whence {
            0 => 0i128,
            1 => self.offset.load(Ordering::Relaxed) as i128,
            2 => data.len() as i128,
            _ => return Err(EINVAL),
        };
        let target = base + offset as i128;
        if target < 0 || target > MAX_FILE_BYTES as i128 {
            return Err(EINVAL);
        }
        self.offset.store(target as u64, Ordering::Relaxed);
        Ok(target as u64)
    }

    /// Read and commit the user copy while the shared open-description cursor
    /// remains serialized. If `copy_out` fails, restore this read's exact start
    /// offset before another delegated reader can make progress.
    pub fn read_transaction(
        &self,
        out: &mut [u8],
        copy_out: impl FnOnce(&[u8]) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        let Some(data) = self.node.data() else {
            return Ok(0);
        };
        let data = data.lock();
        let start = self.offset.load(Ordering::Relaxed) as usize;
        if start >= data.len() {
            return Ok(0);
        }
        let count = out.len().min(data.len() - start);
        out[..count].copy_from_slice(&data[start..start + count]);
        self.offset
            .store((start + count) as u64, Ordering::Relaxed);
        match copy_out(&out[..count]) {
            Ok(()) => Ok(count),
            Err(error) => {
                self.offset.store(start as u64, Ordering::Relaxed);
                Err(error)
            }
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        // A server-backed open description owns a server descriptor until the
        // attachment ends. Publish a best-effort close on the last reference so
        // the server can reuse the descriptor. The drop path never waits for a
        // reply: the slot is reclaimed by the next request's drainer.
        if let FileBackend::ServerProxy(proxy) = &self.backend {
            if !self.authority.as_ref().is_some_and(|node| node.is_revoked()) {
                crate::fsproxy::close_dropped(proxy);
            }
        }
    }
}

/// Build the demo tree and return its read-only and writable subtrees.
///
/// The root itself is not returned, so neither handle can name the other
/// subtree. That is the property the ring-3 probe relies on.
pub fn seed() -> (Arc<Node>, Arc<Node>) {
    seed_with(current_quota())
}

/// Build the demo tree and return its root.
///
/// The Linux personality resolves absolute paths and `AT_FDCWD` relative paths
/// against this root, so its supervisor receives the whole tree as one
/// directory capability. The contents are the same demo tree the native probes
/// use: `/base/hello`, `/base/docs/readme`, and `/tmp`.
pub fn seed_root() -> Arc<Node> {
    seed_tree(current_quota())
}

fn seed_tree(quota: Arc<FsQuota>) -> Arc<Node> {
    let root = Node::dir(b"xero", quota, NEXT_TMPFS_MOUNT.fetch_add(1, Ordering::Relaxed));
    let base = root.add_dir(b"base");
    base.add_file(b"hello", b"hello from tmpfs\n", false);
    let docs = base.add_dir(b"docs");
    docs.add_file(b"readme", b"xero tmpfs\n", false);
    let tmp = root.add_dir(b"tmp");
    tmp.add_dir(b"keep");
    root
}

/// Build a demo tree charged to `quota`. The quota self-test uses this to
/// simulate two competing jobs without spawning them.
fn seed_with(quota: Arc<FsQuota>) -> (Arc<Node>, Arc<Node>) {
    let root = seed_tree(quota);
    let base = root.child(b"base").expect("fs: seed base");
    let tmp = root.child(b"tmp").expect("fs: seed tmp");
    (base, tmp)
}

/// Deterministic checks of resolution, sharing, and the write rules.
pub fn self_test() {
    let (base, tmp) = seed();
    let base = Dir::new(base).expect("fs: base is a directory");
    let tmp = Dir::new(tmp).expect("fs: tmp is a directory");

    let hello = base.resolve(b"hello").expect("fs: resolve hello");
    let file = File::open(hello, false).expect("fs: open hello");

    let mut buf = [0u8; 32];
    assert_eq!(file.read(&mut buf), 17, "fs: hello length");
    assert_eq!(&buf[..17], b"hello from tmpfs\n", "fs: hello contents");
    assert_eq!(file.read(&mut buf), 0, "fs: hello eof");
    assert_eq!(file.seek(0, 0), Ok(0), "fs: transaction rewind");
    assert_eq!(
        file.read_transaction(&mut buf, |_| Err(EINVAL)),
        Err(EINVAL),
        "fs: failed read transaction"
    );
    assert_eq!(file.read(&mut buf), 17, "fs: failed read consumed bytes");
    assert_eq!(file.seek(6, 0), Ok(6), "fs: seek");
    assert_eq!(file.read(&mut buf), 11, "fs: seek read");
    assert_eq!(&buf[..11], b"from tmpfs\n", "fs: seek contents");

    // A read-only node refuses a write open, and a handle that was opened for
    // reading cannot be written through.
    assert_eq!(
        File::open(base.resolve(b"hello").unwrap(), true).err(),
        Some(EACCES),
        "fs: read-only open"
    );
    assert_eq!(file.write(b"x").err(), Some(EACCES), "fs: read-only write");

    // Containment: no path escapes the subtree, and a sibling is unreachable.
    assert_eq!(
        base.resolve(b"../tmp").err(),
        Some(EACCES),
        "fs: parent escape"
    );
    assert_eq!(
        tmp.resolve(b"base/hello").err(),
        Some(ENOENT),
        "fs: sibling subtree"
    );

    // Create, write, seek, and read back through the same description.
    let note = tmp.create(b"note").expect("fs: create");
    assert_eq!(tmp.create(b"note").err(), Some(EEXIST), "fs: create twice");
    let note = File::open(note, true).expect("fs: open note");
    assert_eq!(note.write(b"abc"), Ok(3), "fs: write");
    assert_eq!(note.seek(0, 0), Ok(0), "fs: rewind");
    let mut small = [0u8; 8];
    assert_eq!(note.read(&mut small), 3, "fs: read back");
    assert_eq!(&small[..3], b"abc", "fs: read back contents");

    // Directories resolve to files, and a file is not a directory.
    let docs = base.resolve(b"docs").expect("fs: resolve docs");
    assert!(docs.is_dir(), "fs: docs is a directory");
    assert!(
        Dir::new(base.resolve(b"hello").unwrap()).is_none(),
        "fs: file as directory"
    );

    // Unlink drops the name, but an open description keeps the bytes alive.
    let gone = tmp.create(b"gone").expect("fs: create gone");
    let gone = File::open(gone, true).expect("fs: open gone");
    assert_eq!(gone.write(b"abc"), Ok(3), "fs: write gone");
    assert_eq!(tmp.unlink(b"gone"), Ok(()), "fs: unlink");
    assert_eq!(tmp.resolve(b"gone").err(), Some(ENOENT), "fs: gone");
    assert_eq!(gone.seek(0, 0), Ok(0), "fs: gone rewind");
    assert_eq!(gone.read(&mut small), 3, "fs: gone read");
    assert_eq!(&small[..3], b"abc", "fs: gone contents");
    assert_eq!(tmp.unlink(b"gone").err(), Some(ENOENT), "fs: unlink twice");
    assert_eq!(tmp.unlink(b"..").err(), Some(EINVAL), "fs: unlink dotdot");
    assert_eq!(
        base.unlink(b"docs").err(),
        Some(EACCES),
        "fs: unlink directory"
    );

    // Phase C tmpfs primitives: stat, rename, and enumeration.
    let stat = tmp.stat(b"keep").expect("fs: stat keep");
    assert!(stat.is_dir && stat.children == 0, "fs: stat directory");
    let node = tmp.create(b"phasec").expect("fs: create phasec");
    let phasec = File::open(node, true).expect("fs: open phasec");
    assert_eq!(phasec.write(b"xyz"), Ok(3), "fs: write phasec");
    let stat = phasec.stat();
    assert!(
        !stat.is_dir && stat.writable && stat.size == 3,
        "fs: stat open description"
    );
    assert_eq!(tmp.stat(b"phasec").map(|s| s.size), Ok(3), "fs: stat path");
    // Same-directory rename replaces a destination file atomically.
    tmp.create(b"taken").expect("fs: create taken");
    assert_eq!(
        tmp.rename(b"phasec", &tmp, b"taken"),
        Ok(()),
        "fs: rename replace"
    );
    assert_eq!(
        tmp.stat(b"phasec").err(),
        Some(ENOENT),
        "fs: rename removed source name"
    );
    assert_eq!(
        tmp.stat(b"taken").map(|s| s.size),
        Ok(3),
        "fs: rename kept contents"
    );
    // Cross-directory rename inside one mount, and the open description still
    // reaches the moved node.
    assert_eq!(
        tmp.rename(b"taken", &base, b"moved"),
        Ok(()),
        "fs: rename across directories"
    );
    assert_eq!(
        base.stat(b"moved").map(|s| s.size),
        Ok(3),
        "fs: moved bytes"
    );
    assert_eq!(
        phasec.seek(0, 0),
        Ok(0),
        "fs: moved description rewind"
    );
    assert_eq!(phasec.read(&mut small), 3, "fs: moved description read");
    // A different mount, a directory, and dot names are refused.
    let other = Dir::new(seed().1).expect("fs: other mount directory");
    assert_eq!(
        base.rename(b"moved", &other, b"nope"),
        Err(EXDEV),
        "fs: rename across mounts"
    );
    assert_eq!(
        base.rename(b"docs", &base, b"docs2"),
        Err(EACCES),
        "fs: rename directory"
    );
    assert_eq!(
        base.rename(b"moved", &base, b".."),
        Err(EINVAL),
        "fs: rename dotdot"
    );
    assert_eq!(
        base.rename(b"moved", &base, b"moved"),
        Ok(()),
        "fs: rename to same name"
    );
    // Enumeration walks the whole directory and reports types.
    let mut entries = [EMPTY_DIR_ENTRY; MAX_CHILDREN];
    let count = base.enumerate(0, &mut entries);
    assert!(count >= 3, "fs: enumerate count");
    assert!(
        entries[..count]
            .iter()
            .any(|entry| &entry.name[..entry.len] == b"moved" && !entry.is_dir),
        "fs: enumerate moved file"
    );
    assert!(
        entries[..count]
            .iter()
            .any(|entry| &entry.name[..entry.len] == b"docs" && entry.is_dir),
        "fs: enumerate directory"
    );
    assert_eq!(
        base.enumerate(count, &mut entries),
        0,
        "fs: enumerate end"
    );

    // mkdir/rmdir: only an empty directory is removable, a file is not a
    // directory, and an existing name is refused.
    let sub_node = tmp.mkdir(b"sub").expect("fs: mkdir");
    let sub = Dir::new(sub_node).expect("fs: mkdir is a directory");
    assert_eq!(tmp.mkdir(b"sub").err(), Some(EEXIST), "fs: mkdir existing");
    assert_eq!(
        tmp.mkdir(b"note").err(),
        Some(EEXIST),
        "fs: mkdir over file"
    );
    let inner = sub.create(b"inner").expect("fs: mkdir child");
    let inner = File::open(inner, true).expect("fs: mkdir child open");
    assert_eq!(inner.write(b"x"), Ok(1), "fs: mkdir child write");
    assert_eq!(tmp.rmdir(b"sub"), Err(EACCES), "fs: rmdir non-empty");
    assert_eq!(tmp.rmdir(b"note"), Err(EACCES), "fs: rmdir a file");
    sub.unlink(b"inner").expect("fs: mkdir child unlink");
    tmp.rmdir(b"sub").expect("fs: rmdir empty");
    assert_eq!(tmp.stat(b"sub").err(), Some(ENOENT), "fs: rmdir removed");
    drop(inner);

    // Node ceiling: mkdir lets a writable subtree nest, so the per-directory
    // child cap no longer bounds the tree. A job stops at its own node share
    // even when every level is one empty directory, and the slots come back
    // when the tree is dropped.
    let nodes_before = TMPFS_NODES.load(Ordering::Acquire);
    {
        let quota = Arc::new(FsQuota::new());
        let (_, wall) = seed_with(quota);
        let mut deep = Dir::new(wall).expect("fs: node ceiling root");
        // Keep every ancestor handle: a dropped parent also drops the child
        // entry that keeps the tree linked, which would hide the leak the
        // ceiling exists to stop.
        let mut levels = Vec::new();
        for _ in 0..crate::job::MAX_JOB_FS_NODES {
            let node = deep.mkdir(b"n").expect("fs: node ceiling mkdir");
            let child = Dir::new(node).expect("fs: node ceiling dir");
            levels.push(deep);
            deep = child;
        }
        assert_eq!(
            deep.mkdir(b"n").err(),
            Some(ENOMEM),
            "fs: job node share"
        );
    }
    assert_eq!(
        TMPFS_NODES.load(Ordering::Acquire),
        nodes_before,
        "fs: node slots refunded"
    );

    // Per-job storage accounting. One job may fill its own share, but it cannot
    // drain the mount-wide ceiling and starve a sibling. Once `a` is full one
    // more byte is refused; `b` still writes a maximum-size file.
    let a = Arc::new(FsQuota::new());
    let b = Arc::new(FsQuota::new());
    let block = [0u8; MAX_FILE_BYTES];
    {
        let (_, tmp) = seed_with(a.clone());
        let dir = Dir::new(tmp).expect("fs: quota a directory");
        for index in 0..4u8 {
            let name = [b'q', b'0' + index];
            let node = dir.create(&name).expect("fs: quota a create");
            let file = File::open(node, true).expect("fs: quota a open");
            assert_eq!(
                file.write(&block),
                Ok(MAX_FILE_BYTES),
                "fs: quota a fill"
            );
        }
        assert_eq!(a.used(), crate::job::MAX_JOB_FS_BYTES, "fs: quota a full");
        let node = dir.create(b"q4").expect("fs: quota a create q4");
        let file = File::open(node, true).expect("fs: quota a open q4");
        assert_eq!(
            file.write(b"x"),
            Err(ENOMEM),
            "fs: job quota refused one more byte"
        );
    }
    assert_eq!(a.used(), 0, "fs: quota a refunded on drop");
    {
        let (_, tmp) = seed_with(b.clone());
        let dir = Dir::new(tmp).expect("fs: quota b directory");
        let node = dir.create(b"q0").expect("fs: quota b create");
        let file = File::open(node, true).expect("fs: quota b open");
        assert_eq!(
            file.write(&block),
            Ok(MAX_FILE_BYTES),
            "fs: sibling job still has its share"
        );
    }
    assert_eq!(b.used(), 0, "fs: quota b refunded on drop");

    println!("  fs              : ok (tmpfs, containment, read-only)");
}

static READ_TXN_SHARED: SpinLock<Option<Arc<File>>> = SpinLock::new(None);
static READ_TXN_FAIL_ENTERED: AtomicBool = AtomicBool::new(false);
static READ_TXN_B_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static READ_TXN_B_DONE: AtomicBool = AtomicBool::new(false);
static READ_TXN_OK: AtomicBool = AtomicBool::new(false);

/// Race a failed user-copy transaction with another reader over the same open
/// description. The second reader must wait for rollback, then read the same
/// initial bytes rather than having its progress rewound afterward.
pub fn concurrent_read_transaction_self_test() -> bool {
    if crate::cpu::online_count() < 2 {
        println!("  fs-read-txn     : skipped (needs two online CPUs)");
        return true;
    }
    let (base, _) = seed();
    let base = Dir::new(base).expect("fs read test directory");
    let Some(file) = File::open(base.resolve(b"hello").expect("fs read test file"), false).ok() else {
        return false;
    };
    *READ_TXN_SHARED.lock() = Some(Arc::new(file));
    READ_TXN_FAIL_ENTERED.store(false, Ordering::Release);
    READ_TXN_B_ATTEMPTED.store(false, Ordering::Release);
    READ_TXN_B_DONE.store(false, Ordering::Release);
    READ_TXN_OK.store(false, Ordering::Release);

    crate::thread::spawn_on(0, crate::domain::kernel(), "fs-read-fail", read_txn_fail_entry, 0);
    crate::thread::spawn_on(1, crate::domain::kernel(), "fs-read-peer", read_txn_peer_entry, 0);

    let start = crate::time::ticks();
    while !READ_TXN_B_DONE.load(Ordering::Acquire) {
        if crate::time::ticks().wrapping_sub(start) > 1000 {
            return false;
        }
        crate::thread::yield_now();
    }
    let ok = READ_TXN_OK.load(Ordering::Acquire);
    *READ_TXN_SHARED.lock() = None;
    if ok {
        println!("  fs-read-txn     : ok (shared cursor rollback serialized)");
    }
    ok
}

fn shared_read_test_file() -> Arc<File> {
    READ_TXN_SHARED
        .lock()
        .as_ref()
        .expect("fs read transaction test file missing")
        .clone()
}

extern "C" fn read_txn_fail_entry(_arg: usize) -> ! {
    let file = shared_read_test_file();
    let mut buffer = [0u8; 4];
    let result = file.read_transaction(&mut buffer, |_| {
        READ_TXN_FAIL_ENTERED.store(true, Ordering::Release);
        while !READ_TXN_B_ATTEMPTED.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Err(crate::user::EFAULT)
    });
    assert_eq!(result, Err(crate::user::EFAULT), "fs read transaction failure");
    crate::thread::exit()
}

extern "C" fn read_txn_peer_entry(_arg: usize) -> ! {
    let file = shared_read_test_file();
    while !READ_TXN_FAIL_ENTERED.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    READ_TXN_B_ATTEMPTED.store(true, Ordering::Release);
    let mut buffer = [0u8; 4];
    let result = file.read_transaction(&mut buffer, |_| Ok(()));
    READ_TXN_OK.store(result == Ok(4) && &buffer == b"hell", Ordering::Release);
    READ_TXN_B_DONE.store(true, Ordering::Release);
    crate::thread::exit()
}
