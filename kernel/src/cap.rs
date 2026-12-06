//! Capability handles.
//!
//! A domain never names a kernel object directly. It holds an index into its
//! own handle table, and the entry pairs a shared reference to the object with
//! the rights the domain was granted on it. That is Order III: a domain can
//! only touch what its table actually contains.
//!
//! Handles are 1-based so that zero is never a valid capability. A handle is
//! only meaningful in the domain that owns the table; the same index in another
//! domain means nothing.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use crate::domain::Domain;
use crate::ipc::Endpoint;
use crate::memory::free_frame;

/// Invalid handle.
pub const EBADF: u64 = u64::MAX - 2;
/// The handle exists but does not carry the requested right.
pub const EACCES: u64 = u64::MAX - 3;
/// The domain's handle table is full.
pub const ENOMEM: u64 = u64::MAX - 4;
/// A blocking IPC operation hit its deadline.
pub const ETIMEDOUT: u64 = u64::MAX - 5;

/// A set of permissions on an object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(u32);

impl Rights {
    pub const SEND: Self = Self(1 << 0);
    pub const RECV: Self = Self(1 << 1);
    /// May be moved into another domain through handle transfer.
    pub const GRANT: Self = Self(1 << 2);
    pub const CONTROL: Self = Self(1 << 3);
    /// May map a `MemoryObject` into an address space.
    pub const MAP: Self = Self(1 << 4);
    pub const READ: Self = Self(1 << 5);
    pub const WRITE: Self = Self(1 << 6);
    pub const EXEC: Self = Self(1 << 7);

    /// Everything an endpoint handle can carry.
    pub const ENDPOINT: Self = Self::SEND
        .union(Self::RECV)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything a memory object handle can carry.
    pub const MEMORY: Self = Self::MAP
        .union(Self::READ)
        .union(Self::WRITE)
        .union(Self::EXEC)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

impl core::ops::BitOr for Rights {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

/// A kernel object a capability can name.
///
/// One enum keeps the handle table fixed-size and lets the match in a syscall
/// stay exhaustive as objects are added.
pub enum Object {
    Endpoint(Endpoint),
    Memory(MemoryObject),
}

impl Object {
    /// The endpoint behind this object, if it is one.
    pub fn endpoint(&self) -> Option<&Endpoint> {
        match self {
            Object::Endpoint(endpoint) => Some(endpoint),
            Object::Memory(_) => None,
        }
    }

    /// The memory object behind this object, if it is one.
    pub fn memory(&self) -> Option<&MemoryObject> {
        match self {
            Object::Memory(memory) => Some(memory),
            Object::Endpoint(_) => None,
        }
    }
}

/// Refcounted physical pages that can be mapped zero-copy into many domains.
///
/// The frames are charged to the domain that created the object, not to the
/// domains that map it. A mapping only writes page-table entries; the object
/// stays the sole owner of the frames. The owner link is weak so a domain that
/// holds a handle to its own object does not keep itself alive.
pub struct MemoryObject {
    pages: usize,
    frames: Vec<usize>,
    owner: Weak<Domain>,
}

impl MemoryObject {
    /// Allocate `pages` zeroed frames charged to `owner`.
    pub fn new(pages: usize, owner: &Arc<Domain>) -> Option<Self> {
        if pages == 0 {
            return None;
        }
        owner.ensure_capacity(pages);
        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            match owner.alloc_frame() {
                Some(frame) => frames.push(frame),
                None => {
                    for &frame in &frames {
                        owner.free_frame(frame);
                    }
                    return None;
                }
            }
        }
        Some(Self {
            pages,
            frames,
            owner: Arc::downgrade(owner),
        })
    }

    /// Number of pages in the object.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Physical frame backing page `index`.
    pub fn frame(&self, index: usize) -> Option<usize> {
        self.frames.get(index).copied()
    }
}

impl Drop for MemoryObject {
    fn drop(&mut self) {
        match self.owner.upgrade() {
            Some(owner) => {
                for &frame in &self.frames {
                    owner.free_frame(frame);
                }
            }
            None => {
                for &frame in &self.frames {
                    free_frame(frame);
                }
            }
        }
    }
}

/// One entry in a domain's handle table.
#[derive(Clone)]
pub struct Cap {
    pub object: Arc<Object>,
    pub rights: Rights,
}

impl Cap {
    pub fn new(object: Arc<Object>, rights: Rights) -> Self {
        Self { object, rights }
    }

    /// Whether this capability carries every right in `required`.
    pub fn allows(&self, required: Rights) -> bool {
        self.rights.contains(required)
    }
}
