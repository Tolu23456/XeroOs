//! F1 filesystem proxy authority and mount-manager placeholders.
//!
//! F1 deliberately has no server transport.  These types establish the
//! kernel-owned distinction and descendant-revocation boundary that F2 will
//! use when it adds the rings and handshake.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sync::SpinLock;

/// The kernel error returned after a validated F1 mount/attach request.
pub const EIO: u64 = u64::MAX - 7;
/// A proxy from an old mount epoch.  This is not a syscall number.
#[allow(dead_code)] // F2 rejects stale proxies with this sentinel.
pub const ESTALE: u64 = u64::MAX - 9;

/// Trusted directory backend tag.  User buffers never supply this value.
#[derive(Clone)]
#[allow(dead_code)] // F2 reads the proxy payload; F1 only needs the tag.
pub enum DirBackend {
    /// The existing in-kernel bounded tmpfs implementation.
    KernelTmpfs,
    /// F1 placeholder for the future ring-backed server proxy.
    ServerProxy(ServerProxy),
}

/// Opaque F1 placeholder.  No ring state or user constructor exists yet.
#[derive(Clone)]
#[allow(dead_code)] // F2 binds mount ID and epoch to a ring server.
pub struct ServerProxy {
    pub(crate) mount_id: u64,
    pub(crate) epoch: u64,
}

impl ServerProxy {
    pub(crate) const fn new(mount_id: u64, epoch: u64) -> Self {
        Self { mount_id, epoch }
    }
}

/// A proxy authority node.  Children are weak so the authority tree cannot
/// keep an otherwise unreachable object alive; revocation never holds a graph
/// or filesystem lock while walking descendants.
pub struct ProxyNode {
    parent: Option<Weak<ProxyNode>>,
    children: SpinLock<Vec<Weak<ProxyNode>>>,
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

    #[allow(dead_code)] // Cycle and request checks compare node identity in F2.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// True when this node or any ancestor was revoked.
    pub(crate) fn is_revoked(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return true;
        }
        let mut current = self.parent.as_ref().and_then(Weak::upgrade);
        while let Some(node) = current {
            if node.revoked.load(Ordering::Acquire) {
                return true;
            }
            current = node.parent.as_ref().and_then(Weak::upgrade);
        }
        false
    }

    /// Revoke this node and every descendant, but never its parent or sibling.
    pub(crate) fn revoke(node: &Arc<Self>) {
        node.revoked.store(true, Ordering::Release);
        let children = node.children.lock().clone();
        for child in children.into_iter().filter_map(|weak| weak.upgrade()) {
            Self::revoke(&child);
        }
    }

    /// Whether `self` is the node or an authority descendant of `ancestor`.
    pub(crate) fn descends_from(&self, ancestor: &Arc<Self>) -> bool {
        if self.id == ancestor.id {
            return true;
        }
        let mut current = self.parent.as_ref().and_then(Weak::upgrade);
        while let Some(node) = current {
            if node.id == ancestor.id {
                return true;
            }
            current = node.parent.as_ref().and_then(Weak::upgrade);
        }
        false
    }
}

/// Distinct boot-issued mount authority.  Only the boot path constructs one.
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

/// Deterministic authority-tree checks used during boot.
pub fn self_test() {
    let parent = ProxyNode::root();
    let child = ProxyNode::child(&parent);
    let grandchild = ProxyNode::child(&child);
    let sibling = ProxyNode::child(&parent);
    assert!(grandchild.descends_from(&parent));
    assert!(grandchild.is_revoked() == false);
    ProxyNode::revoke(&child);
    assert!(child.is_revoked() && grandchild.is_revoked());
    assert!(!parent.is_revoked() && !sibling.is_revoked());

    // The weak authority chain is still visible to cycle checks even though
    // it is not a strong Arc graph edge. A derived proxy reaches its ancestor.
    let root_dir = Arc::new(crate::fs::Dir::server_proxy(1, 1, None));
    let child_dir = Arc::new(crate::fs::Dir::server_proxy(1, 1, root_dir.authority()));
    let root_object = crate::cap::Object::try_arc(|| crate::cap::Object::Dir(root_dir))
        .expect("fsproxy: root object budget");
    let child_object = crate::cap::Object::try_arc(|| crate::cap::Object::Dir(child_dir))
        .expect("fsproxy: child object budget");
    assert!(
        crate::cap::reaches(&child_object, &root_object),
        "fsproxy: reaches missed proxy ancestor"
    );
    println!("    fsproxy: ok (lineage, revoke)");
}
