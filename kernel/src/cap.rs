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

use alloc::sync::Arc;

use crate::ipc::Endpoint;

/// Invalid handle.
pub const EBADF: u64 = u64::MAX - 2;
/// The handle exists but does not carry the requested right.
pub const EACCES: u64 = u64::MAX - 3;
/// The domain's handle table is full.
pub const ENOMEM: u64 = u64::MAX - 4;

/// A set of permissions on an object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(u32);

impl Rights {
    pub const SEND: Self = Self(1 << 0);
    pub const RECV: Self = Self(1 << 1);
    /// May be copied into another domain when handle transfer lands.
    pub const GRANT: Self = Self(1 << 2);
    pub const CONTROL: Self = Self(1 << 3);

    pub const ALL: Self = Self::SEND
        .union(Self::RECV)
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
}

impl Object {
    /// The endpoint behind this object, if it is one.
    pub fn endpoint(&self) -> Option<&Endpoint> {
        match self {
            Object::Endpoint(endpoint) => Some(endpoint),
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
