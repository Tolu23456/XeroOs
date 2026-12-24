//! The Linux personality's descriptor table.
//!
//! A native domain names authority by handle: a 64-bit value minted by its
//! capability table. A Linux program names authority by a small integer fd
//! and expects 0, 1, and 2 to be the console. This table is the translation:
//! each slot holds either the console, `/dev/null`, a capability on an open
//! file or directory, or one end of a pipe.
//!
//! The table is deliberately bounded ([`MAX_FDS`]) and allocated only for a
//! Linux domain. A native domain never pays for it. Every capability in a
//! slot is still the same `Cap` the native ABI uses, with the same rights and
//! the same revocation lineage, so an fd grants no authority the domain did
//! not already receive when the file was opened through it.
//!
//! `root` is the directory an absolute path, or a relative path through
//! `AT_FDCWD`, resolves against. It is installed when a Linux image is spawned
//! and survives `exec`; fd slots do too, except those marked close-on-exec.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU64;

use crate::cap::Cap;

use super::pipe::PipeEnd;

/// Most descriptors a Linux domain may hold, including 0, 1, and 2.
pub const MAX_FDS: usize = 64;

/// An open directory description.
///
/// The capability carries the subtree and its rights; the cursor belongs to
/// the open description, so `dup` shares one position exactly as POSIX
/// specifies.
pub struct OpenDir {
    pub cap: Cap,
    pub cursor: AtomicU64,
}

impl OpenDir {
    pub fn new(cap: Cap) -> Self {
        Self {
            cap,
            cursor: AtomicU64::new(0),
        }
    }

    /// The subtree behind this description, or `None` for a non-directory cap.
    pub fn dir(&self) -> Option<&Arc<crate::fs::Dir>> {
        self.cap.object.dir()
    }
}

/// What one descriptor names.
#[derive(Clone)]
pub enum FdObject {
    /// Standard input/output/error: the console.
    Console,
    /// `/dev/null`: reads report end-of-file, writes are discarded.
    Null,
    /// An open file capability with whatever rights the open flags requested.
    File(Cap),
    /// An open directory and its shared enumeration cursor.
    Dir(Arc<OpenDir>),
    /// The read end of a pipe.
    PipeRead(Arc<PipeEnd>),
    /// The write end of a pipe.
    PipeWrite(Arc<PipeEnd>),
}

/// One descriptor: its object plus the per-descriptor flags.
#[derive(Clone)]
pub struct Fd {
    pub object: FdObject,
    /// `O_RDONLY`, `O_WRONLY`, or `O_RDWR`.
    pub access: u8,
    pub append: bool,
    pub nonblock: bool,
    /// Whether this descriptor was opened as a directory (for `F_GETFL`).
    pub directory: bool,
    /// Close this descriptor on a successful `exec`.
    pub cloexec: bool,
}

impl Fd {
    pub fn new(object: FdObject, access: u64) -> Self {
        Self {
            object,
            access: access as u8,
            append: false,
            nonblock: false,
            directory: false,
            cloexec: false,
        }
    }

    /// Standard descriptors are read-write on the console.
    pub fn console() -> Self {
        Self {
            object: FdObject::Console,
            access: super::abi::fcntl::O_RDWR as u8,
            append: false,
            nonblock: false,
            directory: false,
            cloexec: false,
        }
    }

    /// Linux `open` status flags for `fcntl(F_GETFL)`.
    pub fn status_flags(&self) -> u64 {
        let mut flags = self.access as u64;
        if self.append {
            flags |= super::abi::fcntl::O_APPEND;
        }
        if self.nonblock {
            flags |= super::abi::fcntl::O_NONBLOCK;
        }
        if self.directory {
            flags |= super::abi::fcntl::O_DIRECTORY;
        }
        flags
    }
}

/// The per-domain descriptor table and the root directory.
pub struct Table {
    /// Directory an absolute path resolves against.
    pub root: Option<Cap>,
    /// Most descriptors the table will hand out, the Linux `RLIMIT_NOFILE`
    /// soft limit in effect. [`MAX_FDS`] is the ceiling it can never exceed;
    /// a program may lower it, and every open and dup then stops at the
    /// lowered number.
    pub nofile: usize,
    /// Slot index is the descriptor; absent slots are free.
    pub fds: Vec<Option<Fd>>,
}

impl Table {
    pub const fn new() -> Self {
        Self {
            root: None,
            nofile: MAX_FDS,
            fds: Vec::new(),
        }
    }

    /// Install the root capability and the three console descriptors.
    ///
    /// Called once for a freshly spawned Linux image. Fails without touching
    /// the table when the small allocation cannot be made, so the spawn can
    /// be refused cleanly.
    pub fn install_standard(&mut self, root: Option<Cap>) -> bool {
        if self.fds.try_reserve_exact(3).is_err() {
            return false;
        }
        self.root = root;
        self.nofile = MAX_FDS;
        self.fds.clear();
        for _ in 0..3 {
            self.fds.push(Some(Fd::console()));
        }
        true
    }

    /// Whether the table has been initialized for a Linux image.
    pub fn has_standard(&self) -> bool {
        self.fds.len() >= 3
    }

    /// Copy descriptor `fd` out of the table.
    pub fn get(&self, fd: usize) -> Option<Fd> {
        self.fds.get(fd).and_then(|slot| slot.clone())
    }

    /// Lowest free descriptor at or above `from`, below the `RLIMIT_NOFILE`
    /// ceiling in effect.
    pub fn find_free(&self, from: usize) -> Option<usize> {
        if from >= self.nofile {
            return None;
        }
        for fd in from..self.nofile {
            if self.fds.get(fd).and_then(|slot| slot.as_ref()).is_none() {
                return Some(fd);
            }
        }
        None
    }

    /// Install `value` at `fd`, returning the descriptor it replaced.
    ///
    /// The caller drops the returned descriptor outside the table lock: its
    /// drop may release a pipe end or a capability. A slot at or beyond the
    /// `RLIMIT_NOFILE` ceiling is refused, which is what makes a lowered
    /// limit real instead of advisory.
    pub fn install(&mut self, fd: usize, value: Fd) -> Result<Option<Fd>, Fd> {
        if fd >= self.nofile {
            return Err(value);
        }
        if self.fds.len() <= fd {
            let extra = fd + 1 - self.fds.len();
            if self.fds.try_reserve(extra).is_err() {
                return Err(value);
            }
            while self.fds.len() <= fd {
                self.fds.push(None);
            }
        }
        Ok(self.fds[fd].replace(value))
    }

    /// Remove descriptor `fd`.
    pub fn remove(&mut self, fd: usize) -> Option<Fd> {
        self.fds.get_mut(fd).and_then(|slot| slot.take())
    }

    /// Copy the installed root capability.
    pub fn root_cap(&self) -> Option<Cap> {
        self.root.clone()
    }

    /// Apply an `RLIMIT_NOFILE` soft limit, clamped to the hard ceiling.
    ///
    /// Returns the value now in effect, which is what a read-back reports.
    pub fn set_nofile(&mut self, requested: usize) -> usize {
        self.nofile = requested.min(MAX_FDS);
        self.nofile
    }

    /// Remove one close-on-exec descriptor, if any.
    ///
    /// The caller drops the returned descriptor outside the table lock, since
    /// dropping the last reference to a proxy file can touch the mount. It
    /// loops until this returns `None` so every marked slot is closed.
    pub fn take_first_cloexec(&mut self) -> Option<Fd> {
        let index = self
            .fds
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|fd| fd.cloexec))?;
        self.remove(index)
    }
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}
