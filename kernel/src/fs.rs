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
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::cap::{EACCES, ENOMEM, ENOENT};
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
pub const MAX_TMPFS_BYTES: usize = 128 * 1024;

static TMPFS_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Reserve `bytes` from the shared storage budget.
fn charge(bytes: usize) -> bool {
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

fn uncharge(bytes: usize) {
    TMPFS_BYTES.fetch_sub(bytes, Ordering::AcqRel);
}

/// The name already exists in this directory.
pub const EEXIST: u64 = u64::MAX - 8;

/// One file or directory node. A node holds only data, never another kernel
/// object, so the capability graph cannot grow a cycle through the filesystem.
pub struct Node {
    name: [u8; NAME_MAX],
    name_len: usize,
    kind: Kind,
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
    fn dir(name: &[u8]) -> Arc<Self> {
        let mut stored = [0u8; NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Arc::new(Self {
            name: stored,
            name_len: name.len(),
            kind: Kind::Dir {
                entries: SpinLock::new(Vec::new()),
            },
        })
    }

    fn file(name: &[u8], data: &[u8], writable: bool) -> Arc<Self> {
        assert!(
            charge(data.len()),
            "fs: embedded file exceeds the tmpfs budget"
        );
        let mut stored = [0u8; NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        Arc::new(Self {
            name: stored,
            name_len: name.len(),
            kind: Kind::File {
                data: SpinLock::new(data.to_vec()),
                writable,
            },
        })
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir { .. })
    }

    fn has_name(&self, name: &[u8]) -> bool {
        &self.name[..self.name_len] == name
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

    fn child(&self, name: &[u8]) -> Option<Arc<Node>> {
        let entries = self.entries()?;
        let entries = entries.lock();
        entries.iter().find(|node| node.has_name(name)).cloned()
    }

    /// Add a directory and return it.
    fn add_dir(&self, name: &[u8]) -> Arc<Node> {
        let node = Node::dir(name);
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
            .push(Node::file(name, data, writable));
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // The bytes are released only when the last description closes, which
        // is exactly when unlinking a still-open file stops costing memory.
        if let Some(data) = self.data() {
            uncharge(data.lock().len());
        }
    }
}

/// A directory capability's object.
pub struct Dir {
    node: Arc<Node>,
}

impl Dir {
    /// Wrap a node, or `None` when it is a file.
    pub fn new(node: Arc<Node>) -> Option<Self> {
        node.is_dir().then_some(Self { node })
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
        let node = Node::file(name, &[], true);
        entries.push(node.clone());
        Ok(node)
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
}

/// An open file description.
pub struct File {
    node: Arc<Node>,
    offset: AtomicU64,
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
        })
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
            // Charge the shared budget before allocating, and give it back if
            // the vector cannot grow. The node owns the charge until it drops.
            if !charge(extra) {
                return Err(ENOMEM);
            }
            if data.try_reserve(extra).is_err() {
                uncharge(extra);
                return Err(ENOMEM);
            }
            data.resize(end, 0);
        }
        data[offset..end].copy_from_slice(input);
        self.offset.store(end as u64, Ordering::Relaxed);
        Ok(input.len())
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

    /// Give back `count` bytes after a read whose destination copy failed.
    ///
    /// The bounce buffer is filled before the user copy, so a concurrent
    /// unmap of the destination can fail the copy after the offset moved. The
    /// rollback keeps a failed syscall from consuming bytes the caller never
    /// received.
    pub fn rollback(&self, count: usize) {
        let Some(data) = self.node.data() else {
            return;
        };
        let _data = data.lock();
        let offset = self.offset.load(Ordering::Relaxed);
        let target = offset.saturating_sub(count as u64);
        self.offset.store(target, Ordering::Relaxed);
    }
}

/// Build the demo tree and return its read-only and writable subtrees.
///
/// The root itself is not returned, so neither handle can name the other
/// subtree. That is the property the ring-3 probe relies on.
pub fn seed() -> (Arc<Node>, Arc<Node>) {
    let root = Node::dir(b"xero");
    let base = root.add_dir(b"base");
    base.add_file(b"hello", b"hello from tmpfs\n", false);
    let docs = base.add_dir(b"docs");
    docs.add_file(b"readme", b"xero tmpfs\n", false);
    let tmp = root.add_dir(b"tmp");
    tmp.add_dir(b"keep");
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

    println!("  fs              : ok (tmpfs, containment, read-only)");
}
