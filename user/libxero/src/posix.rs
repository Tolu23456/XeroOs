//! A small POSIX-shaped layer over the native xero file calls.
//!
//! This is deliberately not a libc. It provides the parts of the POSIX file
//! model that the M10 userland needs and that the kernel ABI can enforce
//! without new authority:
//!
//! * a per-process descriptor table with `open`, `close`, `read`, `write`,
//!   `lseek`, `fstat`, `fsync`, and `readdir`;
//! * `mkdir`, `rmdir`, `unlink`, `rename`, and `stat` by path;
//! * `O_CREAT`, `O_EXCL`, `O_TRUNC`, and `O_APPEND` over that table.
//!
//! Descriptors `1` and `2` write to the ambient console, so a POSIX-style
//! program can report progress before it owns a stream capability. Descriptor
//! `0` has no console input yet and returns `EBADF`. Real files start at `3`.
//!
//! Paths are resolved inside the directory capability the [`Fs`] was built
//! with. `..` is refused by the kernel, not clamped, so this layer can never
//! escape that subtree. There is no working-directory state: every relative
//! path is relative to the same root capability, and an absolute path is
//! treated as root-relative. A future directory-open syscall can add `chdir`
//! without changing this table.
//!
//! The layer keeps no global state. A program owns one [`Fs`] value on its
//! stack, which makes descriptor lifetimes explicit and keeps a static image
//! free of hidden locks.
//!
//! Known native limits: `O_TRUNC` replaces the name with a fresh empty file
//! instead of truncating the existing inode, and `O_APPEND` is a seek plus a
//! write rather than an atomic append. Both differences are recorded here so a
//! caller does not infer a stronger guarantee than the kernel provides.

use crate::{
    close as sys_close, create as sys_create, enumerate as sys_enumerate, file_write as sys_write,
    mkdir as sys_mkdir, open as sys_open, read as sys_read, rename as sys_rename,
    rmdir as sys_rmdir, seek as sys_seek, stat as sys_stat, sync as sys_sync,
    unlink as sys_unlink, DirEntry, EBADF, EEXIST, EINVAL, ENOMEM, ENOENT, Result, Stat,
};

/// Largest path this layer accepts, matching the kernel's `PATH_MAX`.
pub const PATH_MAX: usize = 128;
/// Descriptor table size. Three entries are reserved for stdio.
pub const MAX_FDS: usize = 16;

pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;

#[derive(Clone, Copy)]
struct Descriptor {
    handle: u64,
    flags: u32,
    cursor: u64,
    used: bool,
}

const EMPTY: Descriptor = Descriptor {
    handle: 0,
    flags: 0,
    cursor: 0,
    used: false,
};

/// One process's path root and descriptor table.
pub struct Fs {
    root: u64,
    fds: [Descriptor; MAX_FDS],
}

impl Fs {
    /// Build a table rooted at `root`, a directory handle with `LOOKUP` (and
    /// `CREATE` when the caller wants to create names).
    pub fn new(root: u64) -> Self {
        Self {
            root,
            fds: [EMPTY; MAX_FDS],
        }
    }

    /// The directory capability every path is resolved against.
    pub fn root(&self) -> u64 {
        self.root
    }

    /// Open `path` and return a descriptor.
    pub fn open(&mut self, path: &[u8], flags: u32) -> Result<usize> {
        if path.is_empty() || path.len() > PATH_MAX {
            return Err(EINVAL);
        }
        if flags & !(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND) != 0 {
            return Err(EINVAL);
        }
        let access = flags & O_ACCMODE;
        if access == O_ACCMODE {
            return Err(EINVAL);
        }
        let kernel_flags = kernel_flags(access);

        // `O_TRUNC` is emulated by replacing the name with a fresh file. The
        // kernel has no truncate-in-place operation in the fixed ABI.
        if flags & O_TRUNC != 0 {
            let existed = match self.remove_at(path) {
                Ok(()) => true,
                Err(ENOENT) => false,
                Err(code) => return Err(code),
            };
            if existed && flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return Err(EEXIST);
            }
            if !existed && flags & O_CREAT == 0 {
                return Err(ENOENT);
            }
            let handle = self.create_at(path)?;
            return self.install(handle, flags);
        }

        // The kernel has no exclusive-create flag, so probe first and create
        // only when the name is absent. The race window is the same one the
        // kernel `SYS_CREATE` already closes with `EEXIST`.
        if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
            match sys_open(self.root, path, 1) {
                Ok(handle) => {
                    let _ = sys_close(handle);
                    return Err(EEXIST);
                }
                Err(ENOENT) => {
                    let handle = self.create_at(path)?;
                    return self.install(handle, flags);
                }
                Err(code) => return Err(code),
            }
        }

        match sys_open(self.root, path, kernel_flags) {
            Ok(handle) => self.install(handle, flags),
            Err(ENOENT) if flags & O_CREAT != 0 => {
                let handle = self.create_at(path)?;
                self.install(handle, flags)
            }
            Err(code) => Err(code),
        }
    }

    /// Close `fd`. Standard descriptors are no-ops.
    pub fn close(&mut self, fd: usize) -> Result<()> {
        if fd <= 2 {
            return Ok(());
        }
        let slot = self.slot(fd)?;
        let handle = self.fds[slot].handle;
        self.fds[slot] = EMPTY;
        sys_close(handle)
    }

    /// Read from `fd`, advancing its descriptor offset.
    pub fn read(&mut self, fd: usize, buffer: &mut [u8]) -> Result<usize> {
        if fd == 0 {
            return Err(EBADF);
        }
        if fd == 1 || fd == 2 {
            return Err(EBADF);
        }
        let slot = self.slot(fd)?;
        if self.fds[slot].flags & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        sys_read(self.fds[slot].handle, buffer)
    }

    /// Write to `fd`. Descriptor `1` and `2` are the ambient console.
    pub fn write(&mut self, fd: usize, buffer: &[u8]) -> Result<usize> {
        if fd == 1 || fd == 2 {
            return crate::write(buffer);
        }
        if fd == 0 {
            return Err(EBADF);
        }
        let slot = self.slot(fd)?;
        if self.fds[slot].flags & O_ACCMODE == O_RDONLY {
            return Err(EBADF);
        }
        if self.fds[slot].flags & O_APPEND != 0 {
            sys_seek(self.fds[slot].handle, 0, 2)?;
        }
        sys_write(self.fds[slot].handle, buffer)
    }

    /// Move `fd`'s offset. `whence` is 0 (set), 1 (current), or 2 (end).
    pub fn lseek(&mut self, fd: usize, offset: i64, whence: u8) -> Result<u64> {
        if fd <= 2 {
            return Err(EINVAL);
        }
        let slot = self.slot(fd)?;
        sys_seek(self.fds[slot].handle, offset, whence)
    }

    /// Metadata for `fd`'s open description.
    pub fn fstat(&mut self, fd: usize) -> Result<Stat> {
        if fd <= 2 {
            return Err(EBADF);
        }
        let slot = self.slot(fd)?;
        sys_stat(self.fds[slot].handle, b"")
    }

    /// Commit through `fd`. The volatile backends report sequence `0`.
    pub fn fsync(&mut self, fd: usize) -> Result<u64> {
        if fd <= 2 {
            return Err(EBADF);
        }
        let slot = self.slot(fd)?;
        sys_sync(self.fds[slot].handle, 2)
    }

    /// Copy directory entries from `fd`, returning the number written. The
    /// descriptor remembers its cursor, so callers loop until `0`.
    pub fn readdir(&mut self, fd: usize, out: &mut [DirEntry]) -> Result<usize> {
        if fd <= 2 {
            return Err(EBADF);
        }
        let slot = self.slot(fd)?;
        let count = sys_enumerate(self.fds[slot].handle, self.fds[slot].cursor, out)?;
        self.fds[slot].cursor = self.fds[slot].cursor.saturating_add(count as u64);
        Ok(count)
    }

    /// Metadata for `path`, or for the root when `path` is empty.
    pub fn stat(&mut self, path: &[u8]) -> Result<Stat> {
        if path.len() > PATH_MAX {
            return Err(EINVAL);
        }
        sys_stat(self.root, path)
    }

    /// Create a directory at `path`.
    pub fn mkdir(&mut self, path: &[u8]) -> Result<()> {
        let (parent, name) = split_parent(path)?;
        let dir = self.open_parent(parent)?;
        let created = sys_mkdir(dir, name);
        self.close_parent(parent, dir);
        created.map(|_| ())
    }

    /// Remove the file name at `path`. An open description keeps the bytes.
    pub fn unlink(&mut self, path: &[u8]) -> Result<()> {
        self.remove_at_kind(path, false)
    }

    /// Remove the empty directory at `path`.
    pub fn rmdir(&mut self, path: &[u8]) -> Result<()> {
        self.remove_at_kind(path, true)
    }

    /// Rename the file at `from` to `to`. Both names live in this root
    /// capability, so the operation cannot move a name out of the subtree.
    pub fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<()> {
        let (from_parent, from_name) = split_parent(from)?;
        let (to_parent, to_name) = split_parent(to)?;
        let from_dir = self.open_parent(from_parent)?;
        let to_dir = match self.open_parent(to_parent) {
            Ok(dir) => dir,
            Err(code) => {
                self.close_parent(from_parent, from_dir);
                return Err(code);
            }
        };
        let result = sys_rename(from_dir, from_name, to_dir, to_name);
        self.close_parent(to_parent, to_dir);
        self.close_parent(from_parent, from_dir);
        result
    }

    fn slot(&self, fd: usize) -> Result<usize> {
        if fd < 3 || fd >= MAX_FDS || !self.fds[fd].used {
            return Err(EBADF);
        }
        Ok(fd)
    }

    fn install(&mut self, handle: u64, flags: u32) -> Result<usize> {
        for fd in 3..MAX_FDS {
            if !self.fds[fd].used {
                self.fds[fd] = Descriptor {
                    handle,
                    flags,
                    cursor: 0,
                    used: true,
                };
                return Ok(fd);
            }
        }
        let _ = sys_close(handle);
        Err(ENOMEM)
    }

    fn open_parent(&mut self, parent: &[u8]) -> Result<u64> {
        if parent.is_empty() {
            Ok(self.root)
        } else {
            sys_open(self.root, parent, 1)
        }
    }

    fn close_parent(&self, parent: &[u8], handle: u64) {
        if !parent.is_empty() {
            let _ = sys_close(handle);
        }
    }

    fn create_at(&mut self, path: &[u8]) -> Result<u64> {
        let (parent, name) = split_parent(path)?;
        let dir = self.open_parent(parent)?;
        let created = sys_create(dir, name);
        self.close_parent(parent, dir);
        created
    }

    fn remove_at(&mut self, path: &[u8]) -> Result<()> {
        self.remove_at_kind(path, false)
    }

    fn remove_at_kind(&mut self, path: &[u8], directory: bool) -> Result<()> {
        let (parent, name) = split_parent(path)?;
        let dir = self.open_parent(parent)?;
        let removed = if directory {
            sys_rmdir(dir, name)
        } else {
            sys_unlink(dir, name)
        };
        self.close_parent(parent, dir);
        removed
    }
}

/// Translate the POSIX access mode into the kernel's read/write flag word.
fn kernel_flags(access: u32) -> u64 {
    match access {
        O_WRONLY => 2,
        O_RDWR => 3,
        _ => 1,
    }
}

/// Split `path` into its parent directory path and final component.
///
/// A leading `/` is treated as the root capability. An empty final component is
/// `EINVAL`, so `mkdir("a/")` is refused rather than silently creating `a`.
fn split_parent(path: &[u8]) -> Result<(&[u8], &[u8])> {
    if path.is_empty() || path.len() > PATH_MAX {
        return Err(EINVAL);
    }
    let path = path.strip_prefix(b"/").unwrap_or(path);
    if path.is_empty() || path.ends_with(b"/") {
        return Err(EINVAL);
    }
    if path.split(|&byte| byte == b'/').any(|part| part.is_empty()) {
        return Err(EINVAL);
    }
    match path.iter().rposition(|&byte| byte == b'/') {
        Some(index) => Ok((&path[..index], &path[index + 1..])),
        None => Ok((&[], path)),
    }
}

/// Re-export the error a closed descriptor returns, so callers do not depend
/// on a magic integer.
pub const CLOSED: i64 = EBADF;
