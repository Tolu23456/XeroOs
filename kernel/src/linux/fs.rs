//! Linux filesystem and descriptor syscalls.
//!
//! Every descriptor names a kernel object through the per-domain table in
//! [`super::fd`]. The handlers here translate Linux numbers, flags, and
//! structures to those objects and to the capability rights attached to them:
//! a file opened read-only simply does not carry `WRITE`, a directory handle
//! opens children only through its `LOOKUP`/`CREATE` rights, and a path never
//! escapes the directory it is resolved against because every backend refuses
//! `..`.
//!
//! Errors from the capability/filesystem layer are kernel error codes; they
//! are mapped to positive Linux errno values before a handler returns, and the
//! public entry points turn those into `-errno` in `rax`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::cap::{Cap, Object, Rights};
use crate::domain::Domain;
use crate::fs::{Dir, DirEntry, File, Stat as FsStat};

use super::abi;
use super::fd::{Fd, FdObject, OpenDir};
use super::pipe::PipeEnd;

/// Block size `fstat` reports for every node type.
const BLOCK_SIZE: u64 = 4096;
/// Largest single internal file I/O chunk.
const IO_CHUNK: usize = 4032;
/// Bounce buffer for console writes.
const CONSOLE_CHUNK: usize = 256;
/// One `linux_dirent64` record header before `d_name`: 8 + 8 + 2 + 1.
const DIRENT_HEADER: usize = 19;
/// Largest record we can emit: header, a `NAME_MAX` name, NUL, padded to 8.
const DIRENT_MAX: usize = (DIRENT_HEADER + crate::fs::NAME_MAX + 1 + 7) & !7;

/// Result whose error is a positive Linux errno.
type LResult<T> = Result<T, u64>;

fn lerr<T>(r: Result<T, u64>) -> LResult<T> {
    r.map_err(super::errno)
}

fn finish(r: LResult<u64>) -> u64 {
    match r {
        Ok(value) => value,
        Err(errno) => abi::errno::fail(errno) as u64,
    }
}

/// A bounded NUL-terminated path copied out of user memory.
pub(super) struct Path {
    bytes: [u8; crate::fs::PATH_MAX],
    len: usize,
}

impl Path {
    pub(super) fn slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Copy a NUL-terminated path without trusting its length.
///
/// Each chunk stays inside one user page and inside the fixed buffer; a NUL
/// ends the string. No byte past `PATH_MAX` is read, and a missing terminator
/// is `ENAMETOOLONG`.
///
/// `execve` reads the program's own path through this, so the bounds are the
/// personality's rather than a syscall's.
pub(super) fn copy_path(ptr: usize) -> LResult<Path> {
    let mut path = Path {
        bytes: [0; crate::fs::PATH_MAX],
        len: 0,
    };
    let mut done = 0usize;
    while done < path.bytes.len() {
        let Some(addr) = ptr.checked_add(done) else {
            return Err(abi::errno::EFAULT);
        };
        if addr < 0x1000 {
            return Err(abi::errno::EFAULT);
        }
        let page_left = 0x1000 - (addr & 0xFFF);
        let chunk = (path.bytes.len() - done).min(page_left).min(64);
        let mut tmp = [0u8; 64];
        crate::user::copy_from_user(addr, chunk, &mut tmp[..chunk]).map_err(super::errno)?;
        if let Some(pos) = tmp[..chunk].iter().position(|&byte| byte == 0) {
            path.bytes[done..done + pos].copy_from_slice(&tmp[..pos]);
            path.len = done + pos;
            return Ok(path);
        }
        path.bytes[done..done + chunk].copy_from_slice(&tmp[..chunk]);
        done += chunk;
    }
    Err(abi::errno::ENAMETOOLONG)
}

struct Split<'a> {
    parent: &'a [u8],
    leaf: &'a [u8],
    absolute: bool,
}

/// Split a path into its parent path and final component.
///
/// Trailing slashes are dropped, matching the directory backends; an empty
/// leaf (a path naming a directory root itself) is refused because the callers
/// that need a split all create, remove, or rename a name inside a parent.
fn split_path(path: &[u8]) -> LResult<Split<'_>> {
    if path.is_empty() {
        return Err(abi::errno::ENOENT);
    }
    let absolute = path[0] == b'/';
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    let Some(slash) = trimmed.iter().rposition(|&byte| byte == b'/') else {
        return Ok(Split {
            parent: b"",
            leaf: trimmed,
            absolute,
        });
    };
    let leaf = &trimmed[slash + 1..];
    if leaf.is_empty() {
        return Err(abi::errno::EINVAL);
    }
    let parent = if slash == 0 { b"" } else { &trimmed[..slash] };
    Ok(Split {
        parent,
        leaf,
        absolute,
    })
}

/// A resolved directory together with the rights the path may exercise in it.
#[derive(Clone)]
struct Loc {
    dir: Arc<Dir>,
    rights: Rights,
}

/// The directory a path starts from.
///
/// An absolute path ignores `dirfd` and starts at the installed root; a
/// relative path starts at the root for `AT_FDCWD` or at the directory
/// descriptor named by `dirfd`.
fn base_cap(domain: &Domain, dirfd: i64, absolute: bool) -> LResult<Cap> {
    if absolute || dirfd == abi::fcntl::AT_FDCWD {
        let cap = {
            let table = domain.linux_fds();
            table.root_cap()
        };
        cap.ok_or(abi::errno::ENOENT)
    } else {
        let fd = u64::try_from(dirfd).map_err(|_| abi::errno::EBADF)?;
        let entry = get_fd(domain, fd)?;
        match entry.object {
            FdObject::Dir(open) => Ok(open.cap.clone()),
            _ => Err(abi::errno::ENOTDIR),
        }
    }
}

fn base_loc(domain: &Domain, dirfd: i64, absolute: bool) -> LResult<Loc> {
    let cap = base_cap(domain, dirfd, absolute)?;
    if !cap.allows(Rights::NONE) {
        return Err(abi::errno::EACCES);
    }
    let dir = cap.object.dir().cloned().ok_or(abi::errno::ENOTDIR)?;
    Ok(Loc {
        dir,
        rights: cap.rights,
    })
}

/// Resolve a directory path under `base`, requiring lookup authority.
fn resolve_loc(_domain: &Domain, base: &Loc, path: &[u8]) -> LResult<Loc> {
    if path.is_empty() {
        return Ok(base.clone());
    }
    if !base.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }
    if let Some(proxy) = base.dir.server_proxy() {
        let cap = lerr(crate::fsproxy::open_cap(
            &base.dir,
            proxy,
            path,
            true,
            false,
            base.rights,
        ))?;
        if !cap.allows(Rights::NONE) {
            return Err(abi::errno::EACCES);
        }
        let dir = cap.object.dir().cloned().ok_or(abi::errno::ENOTDIR)?;
        return Ok(Loc {
            dir,
            rights: cap.rights,
        });
    }
    let node = lerr(base.dir.resolve(path))?;
    if !node.is_dir() {
        return Err(abi::errno::ENOTDIR);
    }
    let dir = Arc::new(Dir::new(node).ok_or(abi::errno::ENOTDIR)?);
    Ok(Loc {
        dir,
        rights: base.rights,
    })
}

fn get_fd(domain: &Domain, fd: u64) -> LResult<Fd> {
    let index = usize::try_from(fd).map_err(|_| abi::errno::EBADF)?;
    let entry = {
        let table = domain.linux_fds();
        table.get(index)
    };
    entry.ok_or(abi::errno::EBADF)
}

/// Install a descriptor at the lowest free slot.
fn install_fd(domain: &Domain, fd: Fd) -> LResult<u64> {
    let mut table = domain.linux_fds();
    let Some(slot) = table.find_free(0) else {
        drop(table);
        drop(fd);
        return Err(abi::errno::EMFILE);
    };
    match table.install(slot, fd) {
        Ok(replaced) => {
            drop(table);
            drop(replaced);
            Ok(slot as u64)
        }
        Err(fd) => {
            drop(table);
            drop(fd);
            Err(abi::errno::ENOMEM)
        }
    }
}

/// `write(fd, buf, count)`.
///
/// A regular file write loops over chunks so a write larger than the kernel
/// bounce buffer is not silently truncated; a nonblocking pipe may return a
/// partial count after making progress, which is what POSIX allows.
pub fn write(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(write_at(
        domain,
        frame.rdi,
        frame.rsi as usize,
        frame.rdx as usize,
    ))
}

fn write_at(domain: &Domain, fd: u64, ptr: usize, len: usize) -> LResult<u64> {
    let entry = get_fd(domain, fd)?;
    if len == 0 {
        return Ok(0);
    }
    match entry.object {
        FdObject::Console => {
            crate::user::validate_in(domain, ptr, len, false).map_err(super::errno)?;
            let mut buf = [0u8; CONSOLE_CHUNK];
            let mut done = 0;
            while done < len {
                let chunk = (len - done).min(CONSOLE_CHUNK);
                let copied = crate::user::copy_from_user(ptr + done, chunk, &mut buf[..chunk])
                    .map_err(super::errno)?;
                crate::console::write_bytes(&buf[..copied]);
                done += copied;
            }
            Ok(len as u64)
        }
        FdObject::Null => {
            if entry.access as u64 == abi::fcntl::O_RDONLY {
                return Err(abi::errno::EBADF);
            }
            // The bytes are discarded, but the range is still validated: a
            // program that passes a bad buffer gets `EFAULT` here just as it
            // would from any other descriptor.
            crate::user::validate_in(domain, ptr, len, false).map_err(super::errno)?;
            Ok(len as u64)
        }
        FdObject::File(cap) => {
            if !cap.allows(Rights::WRITE) {
                return Err(abi::errno::EBADF);
            }
            let file = cap.object.file().ok_or(abi::errno::EBADF)?;
            crate::user::validate_in(domain, ptr, len, false).map_err(super::errno)?;
            if entry.append {
                match file.server_proxy_ref() {
                    Some(proxy) => {
                        lerr(crate::fsproxy::seek(file, proxy, 0, 2))?;
                    }
                    None => {
                        lerr(file.seek(0, 2))?;
                    }
                }
            }
            let mut done = 0usize;
            let mut buf = [0u8; IO_CHUNK];
            while done < len {
                let chunk = (len - done).min(IO_CHUNK);
                let count = match file.server_proxy_ref() {
                    Some(proxy) => lerr(crate::fsproxy::write(
                        file,
                        proxy,
                        ptr + done,
                        chunk,
                    ))?,
                    None => {
                        crate::user::copy_from_user(
                            ptr + done,
                            chunk,
                            &mut buf[..chunk],
                        )
                        .map_err(super::errno)?;
                        lerr(file.write(&buf[..chunk]))?
                    }
                };
                done += count;
                if count == 0 || count < chunk && file.server_proxy_ref().is_some() {
                    break;
                }
            }
            Ok(done as u64)
        }
        FdObject::Dir(_) => Err(abi::errno::EISDIR),
        FdObject::PipeWrite(end) => {
            crate::user::validate_in(domain, ptr, len, false).map_err(super::errno)?;
            let mut done = 0usize;
            let mut buf = [0u8; CONSOLE_CHUNK];
            while done < len {
                let chunk = (len - done).min(CONSOLE_CHUNK);
                crate::user::copy_from_user(ptr + done, chunk, &mut buf[..chunk])
                    .map_err(super::errno)?;
                match end.write(&buf[..chunk], entry.nonblock) {
                    Ok(count) => {
                        done += count;
                        if count == 0 {
                            break;
                        }
                    }
                    // A pipe write that made progress reports the partial
                    // count, matching Linux: `write` may return fewer bytes
                    // than requested and the caller learns why from the next
                    // call, not from this one. Keeping the partial count here
                    // is intentional; the error is not dropped silently.
                    Err(errno) if done != 0 => {
                        let _ = errno;
                        break;
                    }
                    Err(errno) => return Err(errno),
                }
            }
            Ok(done as u64)
        }
        FdObject::PipeRead(_) => Err(abi::errno::EBADF),
    }
}

/// `read(fd, buf, count)`.
pub fn read(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(read_at(
        domain,
        frame.rdi,
        frame.rsi as usize,
        frame.rdx as usize,
    ))
}

fn read_at(domain: &Domain, fd: u64, ptr: usize, len: usize) -> LResult<u64> {
    let entry = get_fd(domain, fd)?;
    if len == 0 {
        return Ok(0);
    }
    match entry.object {
        FdObject::Console => {
            crate::user::validate_in(domain, ptr, len, true).map_err(super::errno)?;
            Ok(0)
        }
        FdObject::Null => {
            if entry.access as u64 == abi::fcntl::O_WRONLY {
                return Err(abi::errno::EBADF);
            }
            // End of file. Nothing is written to the buffer, so — as on Linux,
            // where the null device copies nothing — an invalid pointer is not
            // an error: no byte of it is ever touched.
            Ok(0)
        }
        FdObject::File(cap) => {
            if !cap.allows(Rights::READ) {
                return Err(abi::errno::EBADF);
            }
            let file = cap.object.file().ok_or(abi::errno::EBADF)?;
            crate::user::validate_in(domain, ptr, len, true).map_err(super::errno)?;
            let mut done = 0usize;
            let mut buf = [0u8; IO_CHUNK];
            while done < len {
                let chunk = (len - done).min(IO_CHUNK);
                let count = match file.server_proxy_ref() {
                    Some(proxy) => lerr(crate::fsproxy::read(
                        file,
                        proxy,
                        ptr + done,
                        chunk,
                    ))?,
                    None => lerr(file.read_transaction(&mut buf[..chunk], |bytes| {
                        crate::user::copy_to_user(ptr + done, bytes)
                    }))?,
                };
                done += count;
                if count < chunk {
                    break;
                }
            }
            Ok(done as u64)
        }
        FdObject::Dir(_) => Err(abi::errno::EISDIR),
        FdObject::PipeRead(end) => {
            let want = len.min(super::pipe::CAPACITY);
            crate::user::validate_in(domain, ptr, want, true).map_err(super::errno)?;
            let mut buf = [0u8; super::pipe::CAPACITY];
            let count = end.read(&mut buf[..want], entry.nonblock)?;
            if count != 0 {
                crate::user::copy_to_user(ptr, &buf[..count]).map_err(super::errno)?;
            }
            Ok(count as u64)
        }
        FdObject::PipeWrite(_) => Err(abi::errno::EBADF),
    }
}

/// At most this many `iovec` records in one `readv`/`writev`.
const IOV_MAX: u64 = 1024;
/// One x86-64 `struct iovec`: a base pointer and a byte length.
const IOV_SIZE: usize = 16;

/// One `struct iovec` copied out of user memory.
struct IoVec {
    base: usize,
    len: usize,
}

fn copy_iovec(ptr: usize) -> LResult<IoVec> {
    let mut raw = [0u8; IOV_SIZE];
    crate::user::copy_from_user(ptr, IOV_SIZE, &mut raw).map_err(super::errno)?;
    let mut word = [0u8; 8];
    word.copy_from_slice(&raw[..8]);
    let base = u64::from_le_bytes(word) as usize;
    word.copy_from_slice(&raw[8..]);
    let len = u64::from_le_bytes(word) as usize;
    Ok(IoVec { base, len })
}

/// `writev(fd, iov, iovcnt)` — gather-write from a list of buffers.
///
/// The records are copied from user memory before any of their buffers are
/// touched, and the segments are written in order with `write`'s semantics.
/// A short write ends the call. If an error arrives after bytes reached the
/// descriptor, the total already written is returned; otherwise the error is
/// reported, as Linux does.
pub fn writev(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(writev_impl(domain, frame.rdi, frame.rsi as usize, frame.rdx))
}

fn writev_impl(domain: &Domain, fd: u64, iov: usize, count: u64) -> LResult<u64> {
    let _ = get_fd(domain, fd)?;
    if count > IOV_MAX {
        return Err(abi::errno::EINVAL);
    }
    let count = count as usize;
    if count == 0 {
        return Ok(0);
    }
    let bytes = count.checked_mul(IOV_SIZE).ok_or(abi::errno::EINVAL)?;
    crate::user::validate_in(domain, iov, bytes, false).map_err(super::errno)?;
    let mut total = 0u64;
    for index in 0..count {
        let vec = copy_iovec(iov + index * IOV_SIZE)?;
        if vec.len == 0 {
            continue;
        }
        match write_at(domain, fd, vec.base, vec.len) {
            Ok(sent) => {
                total += sent as u64;
                if sent < vec.len as u64 {
                    break;
                }
            }
            Err(_) if total != 0 => break,
            Err(code) => return Err(code),
        }
    }
    Ok(total)
}

/// `readv(fd, iov, iovcnt)` — scatter-read into a list of buffers.
///
/// Segments are filled in order; a short read ends the call so an end of file
/// or a partial pipe read never touches a later buffer. Like `writev`, an
/// error after the first byte is reported as the count already delivered.
pub fn readv(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(readv_impl(domain, frame.rdi, frame.rsi as usize, frame.rdx))
}

fn readv_impl(domain: &Domain, fd: u64, iov: usize, count: u64) -> LResult<u64> {
    let _ = get_fd(domain, fd)?;
    if count > IOV_MAX {
        return Err(abi::errno::EINVAL);
    }
    let count = count as usize;
    if count == 0 {
        return Ok(0);
    }
    let bytes = count.checked_mul(IOV_SIZE).ok_or(abi::errno::EINVAL)?;
    crate::user::validate_in(domain, iov, bytes, false).map_err(super::errno)?;
    let mut total = 0u64;
    for index in 0..count {
        let vec = copy_iovec(iov + index * IOV_SIZE)?;
        if vec.len == 0 {
            continue;
        }
        match read_at(domain, fd, vec.base, vec.len) {
            Ok(got) => {
                total += got as u64;
                if got < vec.len as u64 {
                    break;
                }
            }
            Err(_) if total != 0 => break,
            Err(code) => return Err(code),
        }
    }
    Ok(total)
}

/// `pread64(fd, buf, count, offset)` — read at `offset` without moving the
/// descriptor's position.
///
/// The position stays where it is because the read names its own offset, so
/// two readers of one descriptor cannot disturb each other. A negative offset
/// is `EINVAL`, as Linux reports it; a directory is `EISDIR` and a pipe
/// `ESPIPE`, since neither has an offset to read at.
pub fn pread64(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(pread_impl(
        domain,
        frame.rdi,
        frame.rsi as usize,
        frame.rdx as usize,
        frame.r10,
    ))
}

fn pread_impl(domain: &Domain, fd: u64, ptr: usize, len: usize, offset: u64) -> LResult<u64> {
    if len == 0 {
        return Ok(0);
    }
    if (offset as i64) < 0 {
        return Err(abi::errno::EINVAL);
    }
    let entry = get_fd(domain, fd)?;
    match entry.object {
        FdObject::File(cap) => {
            if !cap.allows(Rights::READ) {
                return Err(abi::errno::EBADF);
            }
            let file = cap.object.file().ok_or(abi::errno::EBADF)?;
            crate::user::validate_in(domain, ptr, len, true).map_err(super::errno)?;
            let mut done = 0usize;
            let mut buf = [0u8; IO_CHUNK];
            while done < len {
                let chunk = (len - done).min(IO_CHUNK);
                let count = lerr(file.read_at(offset + done as u64, &mut buf[..chunk]))?;
                if count != 0 {
                    crate::user::copy_to_user(ptr + done, &buf[..count]).map_err(super::errno)?;
                }
                done += count;
                if count < chunk {
                    break;
                }
            }
            Ok(done as u64)
        }
        FdObject::Dir(_) => Err(abi::errno::EISDIR),
        FdObject::PipeRead(_) | FdObject::PipeWrite(_) => Err(abi::errno::ESPIPE),
        // Neither device has bytes to read at an offset, so both report end
        // of file; the null device still checks the access mode it was
        // opened with.
        FdObject::Console => {
            crate::user::validate_in(domain, ptr, len, true).map_err(super::errno)?;
            Ok(0)
        }
        FdObject::Null => {
            if entry.access as u64 == abi::fcntl::O_WRONLY {
                return Err(abi::errno::EBADF);
            }
            Ok(0)
        }
    }
}

/// `close(fd)`.
pub fn close(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let fd = match usize::try_from(frame.rdi) {
        Ok(fd) => fd,
        Err(_) => return abi::errno::fail(abi::errno::EBADF) as u64,
    };
    let removed = {
        let mut table = domain.linux_fds();
        table.remove(fd)
    };
    if removed.is_some() {
        0
    } else {
        abi::errno::fail(abi::errno::EBADF) as u64
    }
}

fn dup_from(domain: &Domain, old: Fd, min: usize, cloexec: bool) -> LResult<u64> {
    let mut table = domain.linux_fds();
    let Some(slot) = table.find_free(min) else {
        return Err(abi::errno::EMFILE);
    };
    let mut copy = old;
    copy.cloexec = cloexec;
    match table.install(slot, copy) {
        Ok(replaced) => {
            drop(table);
            drop(replaced);
            Ok(slot as u64)
        }
        Err(copy) => {
            drop(table);
            drop(copy);
            Err(abi::errno::ENOMEM)
        }
    }
}

/// `dup(oldfd)`.
pub fn dup(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(dup_impl(frame, domain))
}

fn dup_impl(frame: &mut InterruptFrame, domain: &Domain) -> LResult<u64> {
    let old = get_fd(domain, frame.rdi)?;
    dup_from(domain, old, 0, false)
}

fn dup_to(domain: &Domain, oldfd: u64, newfd: u64, cloexec: bool, dup3: bool) -> LResult<u64> {
    let old = get_fd(domain, oldfd)?;
    let new = usize::try_from(newfd).map_err(|_| abi::errno::EBADF)?;
    // Beyond the `RLIMIT_NOFILE` in effect — which includes the table's own
    // hard ceiling — is `EBADF`, as Linux reports it.
    if new >= domain.linux_fds().nofile {
        return Err(abi::errno::EBADF);
    }
    if oldfd == newfd {
        if dup3 {
            return Err(abi::errno::EINVAL);
        }
        return Ok(newfd);
    }
    let mut copy = old;
    copy.cloexec = cloexec;
    let mut table = domain.linux_fds();
    let replaced = match table.install(new, copy) {
        Ok(replaced) => replaced,
        Err(copy) => {
            drop(table);
            drop(copy);
            return Err(abi::errno::ENOMEM);
        }
    };
    drop(table);
    drop(replaced);
    Ok(newfd)
}

/// `dup2(oldfd, newfd)`.
pub fn dup2(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(dup_to(domain, frame.rdi, frame.rsi, false, false))
}

/// `dup3(oldfd, newfd, flags)`.
pub fn dup3(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    if frame.rdx & !abi::fcntl::O_CLOEXEC != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    finish(dup_to(
        domain,
        frame.rdi,
        frame.rsi,
        frame.rdx & abi::fcntl::O_CLOEXEC != 0,
        true,
    ))
}

/// `pipe2(pipefd, flags)`.
pub fn pipe2(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let flags = frame.rsi;
    if flags & !(abi::fcntl::O_CLOEXEC | abi::fcntl::O_NONBLOCK) != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    finish(pipe_impl(domain, frame.rdi as usize, flags))
}

/// `pipe(pipefd)`.
pub fn pipe(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(pipe_impl(domain, frame.rdi as usize, 0))
}

fn pipe_impl(domain: &Domain, ptr: usize, flags: u64) -> LResult<u64> {
    crate::user::validate_in(domain, ptr, 8, true).map_err(super::errno)?;
    let (read_end, write_end) = PipeEnd::pair();
    let cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
    let nonblock = flags & abi::fcntl::O_NONBLOCK != 0;

    let mut read_fd = Fd::new(FdObject::PipeRead(read_end), abi::fcntl::O_RDONLY);
    read_fd.cloexec = cloexec;
    read_fd.nonblock = nonblock;
    let mut write_fd = Fd::new(FdObject::PipeWrite(write_end), abi::fcntl::O_WRONLY);
    write_fd.cloexec = cloexec;
    write_fd.nonblock = nonblock;

    let (first, second) = {
        let mut table = domain.linux_fds();
        let Some(first) = table.find_free(0) else {
            return Err(abi::errno::EMFILE);
        };
        let Some(second) = table.find_free(first + 1) else {
            return Err(abi::errno::EMFILE);
        };
        let first_old = match table.install(first, read_fd) {
            Ok(old) => old,
            Err(fd) => {
                drop(table);
                drop(fd);
                return Err(abi::errno::ENOMEM);
            }
        };
        let second_old = match table.install(second, write_fd) {
            Ok(old) => old,
            Err(fd) => {
                let _ = table.remove(first);
                drop(table);
                drop(fd);
                return Err(abi::errno::ENOMEM);
            }
        };
        drop(table);
        drop(first_old);
        drop(second_old);
        (first, second)
    };

    let mut bytes = [0u8; 8];
    bytes[0..4].copy_from_slice(&(first as u32).to_le_bytes());
    bytes[4..8].copy_from_slice(&(second as u32).to_le_bytes());
    if let Err(code) = crate::user::copy_to_user(ptr, &bytes) {
        let removed = {
            let mut table = domain.linux_fds();
            (table.remove(first), table.remove(second))
        };
        drop(removed);
        return Err(super::errno(code));
    }
    Ok(0)
}

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;

/// `fcntl(fd, cmd, arg)` for the descriptor commands a libc and shell use.
pub fn fcntl(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let fd = frame.rdi;
    let cmd = frame.rsi;
    let arg = frame.rdx;
    let result = (|| -> LResult<u64> {
        match cmd {
            abi::fcntl::F_DUPFD | abi::fcntl::F_DUPFD_CLOEXEC => {
                let old = get_fd(domain, fd)?;
                let min = usize::try_from(arg).map_err(|_| abi::errno::EINVAL)?;
                if min >= super::fd::MAX_FDS {
                    return Err(abi::errno::EINVAL);
                }
                dup_from(
                    domain,
                    old,
                    min,
                    cmd == abi::fcntl::F_DUPFD_CLOEXEC,
                )
            }
            F_GETFD => {
                let entry = get_fd(domain, fd)?;
                Ok(if entry.cloexec { abi::fcntl::FD_CLOEXEC } else { 0 })
            }
            F_SETFD => {
                let index = usize::try_from(fd).map_err(|_| abi::errno::EBADF)?;
                let mut table = domain.linux_fds();
                let Some(slot) = table.fds.get_mut(index).and_then(|slot| slot.as_mut()) else {
                    return Err(abi::errno::EBADF);
                };
                slot.cloexec = arg & abi::fcntl::FD_CLOEXEC != 0;
                Ok(0)
            }
            F_GETFL => {
                let entry = get_fd(domain, fd)?;
                Ok(entry.status_flags())
            }
            F_SETFL => {
                let index = usize::try_from(fd).map_err(|_| abi::errno::EBADF)?;
                let mut table = domain.linux_fds();
                let Some(slot) = table.fds.get_mut(index).and_then(|slot| slot.as_mut()) else {
                    return Err(abi::errno::EBADF);
                };
                let ignored = abi::fcntl::O_LARGEFILE
                    | abi::fcntl::O_DIRECT
                    | abi::fcntl::O_NOATIME
                    | abi::fcntl::O_SYNC;
                if arg & !(abi::fcntl::O_APPEND | abi::fcntl::O_NONBLOCK | ignored) != 0 {
                    return Err(abi::errno::EINVAL);
                }
                slot.append = arg & abi::fcntl::O_APPEND != 0;
                slot.nonblock = arg & abi::fcntl::O_NONBLOCK != 0;
                Ok(0)
            }
            _ => Err(abi::errno::EINVAL),
        }
    })();
    finish(result)
}

/// `lseek(fd, offset, whence)`.
pub fn lseek(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let entry = get_fd(domain, frame.rdi)?;
        let offset = frame.rsi as i64;
        let whence = frame.rdx;
        if whence > abi::fcntl::SEEK_END {
            return Err(abi::errno::EINVAL);
        }
        match entry.object {
            FdObject::File(cap) => {
                if !cap.allows(Rights::NONE) {
                    return Err(abi::errno::EACCES);
                }
                let file = cap.object.file().ok_or(abi::errno::EBADF)?;
                let offset = match file.server_proxy_ref() {
                    Some(proxy) => {
                        lerr(crate::fsproxy::seek(file, proxy, offset, whence as u8))?
                    }
                    None => lerr(file.seek(offset, whence as u8))?,
                };
                Ok(offset)
            }
            FdObject::Dir(_) => Err(abi::errno::EISDIR),
            // `/dev/null` holds no bytes: reads report EOF and writes are
            // discarded, so its position never moves and every seek lands on
            // the offset the caller named.
            FdObject::Null => {
                if offset < 0 {
                    return Err(abi::errno::EINVAL);
                }
                Ok(offset as u64)
            }
            FdObject::Console | FdObject::PipeRead(_) | FdObject::PipeWrite(_) => {
                Err(abi::errno::ESPIPE)
            }
        }
    })();
    finish(result)
}

#[derive(Clone, Copy)]
enum MetaKind {
    File,
    Dir,
    Fifo,
    Char,
}

fn make_stat(meta: &FsStat, kind: MetaKind, ino: u64) -> abi::types::Stat {
    let mut out = abi::types::Stat::default();
    out.dev = 0;
    out.ino = if ino == 0 { 1 } else { ino };
    out.nlink = match kind {
        MetaKind::Dir => 2,
        _ => 1,
    };
    out.mode = match kind {
        MetaKind::File => {
            abi::types::S_IFREG
                | if meta.writable {
                    0o644
                } else {
                    0o444
                }
        }
        MetaKind::Dir => abi::types::S_IFDIR | 0o755,
        MetaKind::Fifo => abi::types::S_IFIFO | 0o600,
        MetaKind::Char => abi::types::S_IFCHR | 0o666,
    };
    out.uid = 0;
    out.gid = 0;
    out.rdev = 0;
    out.size = match kind {
        MetaKind::Fifo | MetaKind::Char => 0,
        _ => meta.size as i64,
    };
    out.blksize = BLOCK_SIZE as i64;
    out.blocks = ((meta.size + 511) / 512) as i64;
    out
}

fn copy_stat(ptr: usize, stat: &abi::types::Stat) -> LResult<()> {
    // SAFETY: `Stat` is a `repr(C)` structure of integer fields with every byte
    // initialized by `make_stat`, and abi::types asserts its size is 144 bytes.
    // Reading it as bytes is a bytewise copy of a live POD value.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            stat as *const abi::types::Stat as *const u8,
            core::mem::size_of::<abi::types::Stat>(),
        )
    };
    crate::user::copy_to_user(ptr, bytes).map_err(super::errno)
}

fn stat_fd(domain: &Domain, fd: u64) -> LResult<abi::types::Stat> {
    let entry = get_fd(domain, fd)?;
    match entry.object {
        FdObject::Console => Ok(make_stat(
            &FsStat {
                size: 0,
                is_dir: false,
                writable: true,
                children: 0,
            },
            MetaKind::Char,
            1,
        )),
        // `/dev/null`, reported as the character device it is: size zero,
        // writable, and its own inode number so a program can tell it apart
        // from the console.
        FdObject::Null => Ok(make_stat(
            &FsStat {
                size: 0,
                is_dir: false,
                writable: true,
                children: 0,
            },
            MetaKind::Char,
            3,
        )),
        FdObject::File(cap) => {
            if !cap.allows(Rights::NONE) {
                return Err(abi::errno::EACCES);
            }
            let file = cap.object.file().ok_or(abi::errno::EBADF)?;
            let meta = match file.server_proxy_ref() {
                Some(proxy) => lerr(crate::fsproxy::stat_file(file, proxy))?,
                None => file.stat(),
            };
            Ok(make_stat(&meta, MetaKind::File, file.inode()))
        }
        FdObject::Dir(open) => {
            if !open.cap.allows(Rights::NONE) {
                return Err(abi::errno::EACCES);
            }
            let dir = open.dir().ok_or(abi::errno::ENOTDIR)?;
            let meta = match dir.server_proxy() {
                Some(proxy) => lerr(crate::fsproxy::stat(dir, proxy, &[]))?,
                None => lerr(dir.stat(&[]))?,
            };
            Ok(make_stat(&meta, MetaKind::Dir, dir.inode()))
        }
        FdObject::PipeRead(end) => {
            let meta = FsStat {
                size: 0,
                is_dir: false,
                writable: false,
                children: 0,
            };
            let _ = end;
            Ok(make_stat(&meta, MetaKind::Fifo, 5))
        }
        FdObject::PipeWrite(end) => {
            let meta = FsStat {
                size: 0,
                is_dir: false,
                writable: true,
                children: 0,
            };
            let _ = end;
            Ok(make_stat(&meta, MetaKind::Fifo, 6))
        }
    }
}

const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_STATX_SYNC_MASK: u64 = 0x6000;

fn stat_path(domain: &Domain, dirfd: i64, path: &[u8], flags: u64) -> LResult<abi::types::Stat> {
    if flags & !(abi::fcntl::AT_SYMLINK_NOFOLLOW | abi::fcntl::AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_SYNC_MASK) != 0 {
        return Err(abi::errno::EINVAL);
    }
    if path.is_empty() {
        if flags & abi::fcntl::AT_EMPTY_PATH == 0 {
            return Err(abi::errno::ENOENT);
        }
        if dirfd == abi::fcntl::AT_FDCWD {
            let cap = base_cap(domain, dirfd, true)?;
            if !cap.allows(Rights::NONE) {
                return Err(abi::errno::EACCES);
            }
            let dir = cap.object.dir().ok_or(abi::errno::ENOTDIR)?;
            let meta = match dir.server_proxy() {
                Some(proxy) => lerr(crate::fsproxy::stat(dir, proxy, &[]))?,
                None => lerr(dir.stat(&[]))?,
            };
            return Ok(make_stat(&meta, MetaKind::Dir, dir.inode()));
        }
        return stat_fd(domain, dirfd as u64);
    }
    let absolute = path[0] == b'/';
    let base = base_loc(domain, dirfd, absolute)?;
    if !base.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }
    if let Some(proxy) = base.dir.server_proxy() {
        let meta = lerr(crate::fsproxy::stat(&base.dir, proxy, path))?;
        let kind = if meta.is_dir {
            MetaKind::Dir
        } else {
            MetaKind::File
        };
        let ino = base.dir.path_inode(matches!(kind, MetaKind::Dir));
        return Ok(make_stat(&meta, kind, ino));
    }
    let node = lerr(base.dir.resolve(path))?;
    let meta = node.stat();
    let kind = if meta.is_dir {
        MetaKind::Dir
    } else {
        MetaKind::File
    };
    Ok(make_stat(&meta, kind, node.inode()))
}

/// `fstat(fd, statbuf)`.
pub fn fstat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let stat = stat_fd(domain, frame.rdi)?;
        copy_stat(frame.rsi as usize, &stat)?;
        Ok(0)
    })();
    finish(result)
}

/// `newfstatat(dirfd, path, statbuf, flags)`.
pub fn newfstatat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let path = copy_path(frame.rsi as usize)?;
        let stat = stat_path(
            domain,
            frame.rdi as i64,
            path.slice(),
            frame.r10,
        )?;
        copy_stat(frame.rdx as usize, &stat)?;
        Ok(0)
    })();
    finish(result)
}

/// `stat(path, statbuf)`.
pub fn stat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let path = copy_path(frame.rdi as usize)?;
        let stat = stat_path(
            domain,
            abi::fcntl::AT_FDCWD,
            path.slice(),
            0,
        )?;
        copy_stat(frame.rsi as usize, &stat)?;
        Ok(0)
    })();
    finish(result)
}

/// `lstat(path, statbuf)`; with no symlinks this is `stat`.
pub fn lstat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let path = copy_path(frame.rdi as usize)?;
        let stat = stat_path(
            domain,
            abi::fcntl::AT_FDCWD,
            path.slice(),
            abi::fcntl::AT_SYMLINK_NOFOLLOW,
        )?;
        copy_stat(frame.rsi as usize, &stat)?;
        Ok(0)
    })();
    finish(result)
}

/// `readlinkat(dirfd, path, buf, bufsiz)`.
///
/// The tmpfs has no symlinks, so an existing path is refused with `EINVAL`
/// and a missing one with `ENOENT`, as Linux does for a non-link.
pub fn readlinkat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let path = copy_path(frame.rsi as usize)?;
        if path.slice().is_empty() {
            return Err(abi::errno::ENOENT);
        }
        let absolute = path.slice()[0] == b'/';
        let base = base_loc(domain, frame.rdi as i64, absolute)?;
        if !base.rights.contains(Rights::LOOKUP) {
            return Err(abi::errno::EACCES);
        }
        match base.dir.server_proxy() {
            Some(proxy) => {
                lerr(crate::fsproxy::stat(&base.dir, proxy, path.slice()))?;
            }
            None => {
                lerr(base.dir.resolve(path.slice()))?;
            }
        }
        let _ = (frame.rdx, frame.r10);
        Err(abi::errno::EINVAL)
    })();
    finish(result)
}

/// `readlink(path, buf, bufsiz)`.
pub fn readlink(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let mut copied = frame.clone();
    copied.rdi = abi::fcntl::AT_FDCWD as u64;
    copied.rsi = frame.rdi;
    copied.rdx = frame.rsi;
    copied.r10 = frame.rdx;
    readlinkat(&mut copied, domain)
}

// ---------------------------------------------------------------------------
// Path mutation.
// ---------------------------------------------------------------------------

/// `mkdirat(dirfd, path, mode)`.
pub fn mkdirat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let path = copy_path(frame.rsi as usize)?;
        let split = split_path(path.slice())?;
        if split.leaf == b"." || split.leaf == b".." {
            return Err(abi::errno::EEXIST);
        }
        let base = base_loc(domain, frame.rdi as i64, split.absolute)?;
        let parent = resolve_loc(domain, &base, split.parent)?;
        if !parent.rights.contains(Rights::CREATE) {
            return Err(abi::errno::EACCES);
        }
        if let Some(proxy) = parent.dir.server_proxy() {
            let cap = lerr(crate::fsproxy::create_dir_cap(
                &parent.dir,
                proxy,
                split.leaf,
                parent.rights,
            ))?;
            drop(cap);
        } else {
            lerr(parent.dir.mkdir(split.leaf))?;
        }
        Ok(0)
    })();
    finish(result)
}

/// `mkdir(path, mode)`.
pub fn mkdir(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let mut copied = frame.clone();
    copied.rdi = abi::fcntl::AT_FDCWD as u64;
    copied.rsi = frame.rdi;
    copied.rdx = frame.rsi;
    mkdirat(&mut copied, domain)
}

/// `unlinkat(dirfd, path, flags)`.
pub fn unlinkat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let flags = frame.rdx;
        if flags & !abi::fcntl::AT_REMOVEDIR != 0 {
            return Err(abi::errno::EINVAL);
        }
        let remove_dir = flags & abi::fcntl::AT_REMOVEDIR != 0;
        let path = copy_path(frame.rsi as usize)?;
        if path.slice().is_empty() {
            return Err(abi::errno::ENOENT);
        }
        let split = split_path(path.slice())?;
        let base = base_loc(domain, frame.rdi as i64, split.absolute)?;
        let parent = resolve_loc(domain, &base, split.parent)?;
        if !parent.rights.contains(Rights::CREATE) {
            return Err(abi::errno::EACCES);
        }
        if let Some(proxy) = parent.dir.server_proxy() {
            let meta = lerr(crate::fsproxy::stat(&parent.dir, proxy, split.leaf))?;
            if remove_dir {
                if !meta.is_dir {
                    return Err(abi::errno::ENOTDIR);
                }
                lerr(crate::fsproxy::remove_dir(&parent.dir, proxy, split.leaf))?;
            } else {
                if meta.is_dir {
                    return Err(abi::errno::EISDIR);
                }
                lerr(crate::fsproxy::unlink(&parent.dir, proxy, split.leaf))?;
            }
            return Ok(0);
        }
        let node = lerr(parent.dir.resolve(split.leaf))?;
        if remove_dir {
            if !node.is_dir() {
                return Err(abi::errno::ENOTDIR);
            }
            match parent.dir.rmdir(split.leaf) {
                Ok(()) => {}
                Err(code) => {
                    let errno = super::errno(code);
                    return Err(if errno == abi::errno::EACCES {
                        abi::errno::ENOTEMPTY
                    } else {
                        errno
                    });
                }
            }
        } else {
            if node.is_dir() {
                return Err(abi::errno::EISDIR);
            }
            lerr(parent.dir.unlink(split.leaf))?;
        }
        Ok(0)
    })();
    finish(result)
}

/// `unlink(path)`.
pub fn unlink(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let mut copied = frame.clone();
    copied.rdi = abi::fcntl::AT_FDCWD as u64;
    copied.rsi = frame.rdi;
    copied.rdx = 0;
    unlinkat(&mut copied, domain)
}

/// `rmdir(path)`.
pub fn rmdir(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let mut copied = frame.clone();
    copied.rdi = abi::fcntl::AT_FDCWD as u64;
    copied.rsi = frame.rdi;
    copied.rdx = abi::fcntl::AT_REMOVEDIR;
    unlinkat(&mut copied, domain)
}

/// `rename(oldpath, newpath)`.
pub fn rename(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let old_path = copy_path(frame.rdi as usize)?;
        let new_path = copy_path(frame.rsi as usize)?;
        let old_split = split_path(old_path.slice())?;
        let new_split = split_path(new_path.slice())?;
        let old_base = base_loc(domain, abi::fcntl::AT_FDCWD, old_split.absolute)?;
        let new_base = base_loc(domain, abi::fcntl::AT_FDCWD, new_split.absolute)?;
        let old_parent = resolve_loc(domain, &old_base, old_split.parent)?;
        let new_parent = resolve_loc(domain, &new_base, new_split.parent)?;
        if !old_parent.rights.contains(Rights::CREATE)
            || !new_parent.rights.contains(Rights::CREATE)
        {
            return Err(abi::errno::EACCES);
        }
        match (
            old_parent.dir.server_proxy(),
            new_parent.dir.server_proxy(),
        ) {
            (Some(old_proxy), Some(new_proxy)) => {
                lerr(crate::fsproxy::rename(
                    &old_parent.dir,
                    old_proxy,
                    old_split.leaf,
                    &new_parent.dir,
                    new_proxy,
                    new_split.leaf,
                ))?;
            }
            (None, None) => {
                lerr(old_parent.dir.rename(
                    old_split.leaf,
                    &new_parent.dir,
                    new_split.leaf,
                ))?;
            }
            _ => return Err(abi::errno::EXDEV),
        }
        Ok(0)
    })();
    finish(result)
}

/// `renameat(olddirfd, oldpath, newdirfd, newpath)`.
pub fn renameat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(rename_at_impl(
        domain,
        frame.rdi as i64,
        frame.rsi as usize,
        frame.rdx as i64,
        frame.r10 as usize,
        0,
    ))
}

/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)`.
pub fn renameat2(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(rename_at_impl(
        domain,
        frame.rdi as i64,
        frame.rsi as usize,
        frame.rdx as i64,
        frame.r10 as usize,
        frame.r8,
    ))
}

fn rename_at_impl(
    domain: &Domain,
    old_dirfd: i64,
    old_ptr: usize,
    new_dirfd: i64,
    new_ptr: usize,
    flags: u64,
) -> LResult<u64> {
    if flags != 0 {
        return Err(abi::errno::EINVAL);
    }
    let old_path = copy_path(old_ptr)?;
    let new_path = copy_path(new_ptr)?;
    let old_split = split_path(old_path.slice())?;
    let new_split = split_path(new_path.slice())?;
    let old_base = base_loc(domain, old_dirfd, old_split.absolute)?;
    let new_base = base_loc(domain, new_dirfd, new_split.absolute)?;
    let old_parent = resolve_loc(domain, &old_base, old_split.parent)?;
    let new_parent = resolve_loc(domain, &new_base, new_split.parent)?;
    if !old_parent.rights.contains(Rights::CREATE)
        || !new_parent.rights.contains(Rights::CREATE)
    {
        return Err(abi::errno::EACCES);
    }
    match (
        old_parent.dir.server_proxy(),
        new_parent.dir.server_proxy(),
    ) {
        (Some(old_proxy), Some(new_proxy)) => {
            lerr(crate::fsproxy::rename(
                &old_parent.dir,
                old_proxy,
                old_split.leaf,
                &new_parent.dir,
                new_proxy,
                new_split.leaf,
            ))?;
        }
        (None, None) => {
            lerr(old_parent.dir.rename(
                old_split.leaf,
                &new_parent.dir,
                new_split.leaf,
            ))?;
        }
        _ => return Err(abi::errno::EXDEV),
    }
    Ok(0)
}

/// `getdents64(fd, dirp, count)`.
pub fn getdents64(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let dest = frame.rsi as usize;
        let count = frame.rdx as usize;
        if count == 0 {
            return Err(abi::errno::EINVAL);
        }
        let entry = get_fd(domain, frame.rdi)?;
        let FdObject::Dir(open) = entry.object else {
            return Err(abi::errno::ENOTDIR);
        };
        if !open.cap.allows(Rights::LOOKUP) {
            return Err(abi::errno::EACCES);
        }
        let dir = open.dir().ok_or(abi::errno::ENOTDIR)?.clone();
        crate::user::validate_in(domain, dest, count, true).map_err(super::errno)?;

        let empty = DirEntry {
            name: [0; crate::fs::NAME_MAX],
            len: 0,
            is_dir: false,
        };
        let mut cache = [empty; crate::fs::MAX_CHILDREN];
        let mut cache_start: u64 = 0;
        let mut cache_len = 0usize;
        let mut cursor = open.cursor.load(Ordering::Relaxed);
        let mut offset = 0usize;

        while offset < count {
            let mut name = [0u8; crate::fs::NAME_MAX];
            let name_len: usize;
            let is_dir: bool;
            let ino: u64;
            let next_cursor: u64;

            if cursor == 0 {
                name[0] = b'.';
                name_len = 1;
                is_dir = true;
                ino = 1;
                next_cursor = 1;
            } else if cursor == 1 {
                name[0] = b'.';
                name[1] = b'.';
                name_len = 2;
                is_dir = true;
                ino = 2;
                next_cursor = 2;
            } else {
                let index = cursor - 2;
                if !(index >= cache_start && index < cache_start + cache_len as u64) {
                    cache_len = match dir.server_proxy() {
                        Some(proxy) => lerr(crate::fsproxy::enumerate(
                            &dir,
                            proxy,
                            index,
                            &mut cache,
                        ))?,
                        None => {
                            let index = usize::try_from(index)
                                .map_err(|_| abi::errno::EINVAL)?;
                            dir.enumerate(index, &mut cache)
                        }
                    };
                    cache_start = index;
                }
                let position = (index - cache_start) as usize;
                if position >= cache_len {
                    break;
                }
                let item = cache[position];
                let len = item.len.min(crate::fs::NAME_MAX);
                name[..len].copy_from_slice(&item.name[..len]);
                name_len = len;
                is_dir = item.is_dir;
                ino = cursor + 1;
                next_cursor = cursor + 1;
            }

            let reclen = (DIRENT_HEADER + name_len + 1 + 7) & !7;
            if reclen > DIRENT_MAX || offset + reclen > count {
                if offset == 0 {
                    return Err(abi::errno::EINVAL);
                }
                break;
            }
            let mut record = [0u8; DIRENT_MAX];
            record[0..8].copy_from_slice(&ino.to_le_bytes());
            record[8..16].copy_from_slice(&next_cursor.to_le_bytes());
            record[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            record[18] = if is_dir {
                abi::types::DT_DIR
            } else {
                abi::types::DT_REG
            };
            record[DIRENT_HEADER..DIRENT_HEADER + name_len]
                .copy_from_slice(&name[..name_len]);
            record[DIRENT_HEADER + name_len] = 0;
            crate::user::copy_to_user(dest + offset, &record[..reclen])
                .map_err(super::errno)?;
            offset += reclen;
            cursor = next_cursor;
        }
        open.cursor.store(cursor, Ordering::Relaxed);
        Ok(offset as u64)
    })();
    finish(result)
}

/// `getcwd(buf, size)`.
///
/// Relative paths resolve at the installed root and no `chdir` exists, so the
/// process working directory is `/`.
pub fn getcwd(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let _ = domain;
    let ptr = frame.rdi as usize;
    let size = frame.rsi as usize;
    if size == 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    if size < 2 {
        return abi::errno::fail(abi::errno::ERANGE) as u64;
    }
    if let Err(code) = crate::user::copy_to_user(ptr, b"/\0") {
        return abi::errno::fail(super::errno(code)) as u64;
    }
    2
}

fn allowed_open_flags() -> u64 {
    abi::fcntl::O_ACCMODE
        | abi::fcntl::O_CREAT
        | abi::fcntl::O_EXCL
        | abi::fcntl::O_NOCTTY
        | abi::fcntl::O_TRUNC
        | abi::fcntl::O_APPEND
        | abi::fcntl::O_NONBLOCK
        | abi::fcntl::O_DSYNC
        | abi::fcntl::O_DIRECT
        | abi::fcntl::O_LARGEFILE
        | abi::fcntl::O_DIRECTORY
        | abi::fcntl::O_NOFOLLOW
        | abi::fcntl::O_NOATIME
        | abi::fcntl::O_CLOEXEC
        | abi::fcntl::O_SYNC
        | abi::fcntl::O_PATH
}

/// The descriptor object for a device path this personality provides.
///
/// Only the two exact absolute names match. `/dev/tty` is the console the
/// image was spawned with: there is one terminal, no session to attach it to,
/// and no `ctty` to check, so opening it succeeds wherever the process could
/// already write its output.
fn device(path: &[u8]) -> Option<FdObject> {
    match path {
        b"/dev/null" => Some(FdObject::Null),
        b"/dev/tty" => Some(FdObject::Console),
        _ => None,
    }
}

/// `access(path, mode)` — test whether a path could be opened as `mode` asks.
///
/// The test runs against the same capability an `open` would run against, so
/// it answers "would this domain reach the path", not "would this user id be
/// allowed": every Linux process here is the same user, and the authority is
/// the capability. Existence is proved by resolving, `W_OK` consults the
/// node's own writability bit — the same test the open makes — and `R_OK` and
/// `X_OK` are satisfied by a path that resolves, because this filesystem
/// keeps no read or execute bit. Being permissive here is the safe direction:
/// a check cannot grant anything the open it predicts would not grant.
pub fn access(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    // `access(pathname, mode)`: the path travels in `rdi` and the mode in
    // `rsi`, with no descriptor of its own — the lookup starts at the working
    // directory exactly as an absolute path does.
    finish(access_impl(
        domain,
        abi::fcntl::AT_FDCWD,
        frame.rdi as usize,
        frame.rsi,
    ))
}

fn access_impl(domain: &Domain, dirfd: i64, path_ptr: usize, mode: u64) -> LResult<u64> {
    const MODES: u64 =
        abi::fcntl::F_OK | abi::fcntl::X_OK | abi::fcntl::W_OK | abi::fcntl::R_OK;
    if mode & !MODES != 0 {
        return Err(abi::errno::EINVAL);
    }
    let owned = copy_path(path_ptr)?;
    let path = owned.slice();
    if path.is_empty() {
        return Err(abi::errno::ENOENT);
    }
    let absolute = path[0] == b'/';
    let base = base_loc(domain, dirfd, absolute)?;
    if !base.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }
    // The devices an `open` would find without consulting the directory.
    if device(path).is_some() {
        return Ok(0);
    }
    let meta = if let Some(proxy) = base.dir.server_proxy() {
        lerr(crate::fsproxy::stat(&base.dir, proxy, path))?
    } else {
        let node = lerr(base.dir.resolve(path))?;
        node.stat()
    };
    if mode & abi::fcntl::W_OK != 0 && !meta.writable {
        return Err(abi::errno::EACCES);
    }
    Ok(0)
}

/// `openat(dirfd, path, flags, mode)`.
pub fn openat(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(openat_impl(
        domain,
        frame.rdi as i64,
        frame.rsi as usize,
        frame.rdx,
    ))
}

/// `open(path, flags, mode)`.
pub fn open(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(openat_impl(
        domain,
        abi::fcntl::AT_FDCWD,
        frame.rdi as usize,
        frame.rsi,
    ))
}

fn openat_impl(domain: &Domain, dirfd: i64, path_ptr: usize, flags: u64) -> LResult<u64> {
    let path = copy_path(path_ptr)?;
    open_path(domain, dirfd, path.slice(), flags)
}

fn open_path(domain: &Domain, dirfd: i64, path: &[u8], flags: u64) -> LResult<u64> {
    if path.is_empty() {
        return Err(abi::errno::ENOENT);
    }
    if flags & !allowed_open_flags() != 0 {
        return Err(abi::errno::EINVAL);
    }
    let access = flags & abi::fcntl::O_ACCMODE;
    if access == abi::fcntl::O_ACCMODE {
        return Err(abi::errno::EINVAL);
    }
    if flags & abi::fcntl::O_PATH != 0 {
        return Err(abi::errno::EINVAL);
    }
    let absolute = path[0] == b'/';
    let cap = base_cap(domain, dirfd, absolute)?;
    if !cap.allows(Rights::NONE) {
        return Err(abi::errno::EACCES);
    }
    // The two device nodes this personality provides. There is no `dev`
    // directory in the root to resolve through — a device would have to name
    // a descriptor object rather than an inode — so the exact absolute paths
    // are matched here, and everything else under `/dev` falls through to
    // ordinary resolution and reports `ENOENT`. The root capability is asked
    // for first, so a domain with no filesystem authority finds no devices
    // either.
    if let Some(object) = device(path) {
        if flags & abi::fcntl::O_DIRECTORY != 0 {
            return Err(abi::errno::ENOTDIR);
        }
        let mut fd = Fd::new(object, access);
        fd.nonblock = flags & abi::fcntl::O_NONBLOCK != 0;
        fd.cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
        return install_fd(domain, fd);
    }
    let dir = cap.object.dir().cloned().ok_or(abi::errno::ENOTDIR)?;
    let base = Loc {
        dir,
        rights: cap.rights,
    };
    if base.dir.server_proxy().is_some() {
        return open_proxy(domain, &base, path, flags, access);
    }
    if !base.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }

    let read = access != abi::fcntl::O_WRONLY;
    let write = access != abi::fcntl::O_RDONLY;
    let create = flags & abi::fcntl::O_CREAT != 0;

    let mut cleanup: Option<(Arc<Dir>, [u8; crate::fs::NAME_MAX], usize)> = None;
    let built: LResult<Fd> = (|| {
        let node = if create {
            let split = split_path(path)?;
            if split.leaf == b"." || split.leaf == b".." {
                return Err(abi::errno::EINVAL);
            }
            if split.leaf.len() > crate::fs::NAME_MAX {
                return Err(abi::errno::ENAMETOOLONG);
            }
            let parent = resolve_loc(domain, &base, split.parent)?;
            if !parent.rights.contains(Rights::CREATE) {
                return Err(abi::errno::EACCES);
            }
            match parent.dir.resolve(split.leaf) {
                Ok(node) => {
                    if flags & abi::fcntl::O_EXCL != 0 {
                        return Err(abi::errno::EEXIST);
                    }
                    node
                }
                Err(code) => {
                    let errno = super::errno(code);
                    if errno != abi::errno::ENOENT {
                        return Err(errno);
                    }
                    let node = lerr(parent.dir.create(split.leaf))?;
                    let mut name = [0u8; crate::fs::NAME_MAX];
                    name[..split.leaf.len()].copy_from_slice(split.leaf);
                    cleanup = Some((parent.dir.clone(), name, split.leaf.len()));
                    node
                }
            }
        } else {
            let node = lerr(base.dir.resolve(path))?;
            if path.last() == Some(&b'/') && !node.is_dir() {
                return Err(abi::errno::ENOTDIR);
            }
            node
        };

        if node.is_dir() {
            if write || flags & abi::fcntl::O_TRUNC != 0 {
                return Err(abi::errno::EISDIR);
            }
            let child = Dir::new(node).ok_or(abi::errno::ENOTDIR)?;
            let rights = Rights::DIR.intersection(base.rights);
            let object = Object::try_arc(|| Object::Dir(Arc::new(child)))
                .ok_or(abi::errno::ENOMEM)?;
            let cap = Cap::new(object, rights);
            let open = Arc::new(OpenDir::new(cap));
            let mut fd = Fd::new(FdObject::Dir(open), abi::fcntl::O_RDONLY);
            fd.directory = true;
            fd.cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
            return Ok(fd);
        }

        if flags & abi::fcntl::O_DIRECTORY != 0 {
            return Err(abi::errno::ENOTDIR);
        }
        let file = lerr(File::open(node, write))?;
        if write && flags & abi::fcntl::O_TRUNC != 0 {
            lerr(file.truncate())?;
        }
        let mut rights = Rights::GRANT | Rights::CONTROL;
        if read {
            rights = rights.union(Rights::READ);
        }
        if write {
            rights = rights.union(Rights::WRITE);
        }
        let object = Object::try_arc(|| Object::File(Arc::new(file)))
            .ok_or(abi::errno::ENOMEM)?;
        let cap = Cap::new(object, rights);
        let mut fd = Fd::new(FdObject::File(cap), access);
        fd.append = flags & abi::fcntl::O_APPEND != 0;
        fd.nonblock = flags & abi::fcntl::O_NONBLOCK != 0;
        fd.cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
        Ok(fd)
    })();

    let fd = match built {
        Ok(fd) => fd,
        Err(errno) => {
            if let Some((dir, name, len)) = cleanup {
                let _ = dir.unlink(&name[..len]);
            }
            return Err(errno);
        }
    };
    let result = install_fd(domain, fd);
    if result.is_err() {
        if let Some((dir, name, len)) = cleanup {
            let _ = dir.unlink(&name[..len]);
        }
    }
    result
}

fn open_proxy(
    domain: &Domain,
    base: &Loc,
    path: &[u8],
    flags: u64,
    access: u64,
) -> LResult<u64> {
    if !base.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }
    let proxy = base.dir.server_proxy().ok_or(abi::errno::ENOTDIR)?;
    let read = access != abi::fcntl::O_WRONLY;
    let write = access != abi::fcntl::O_RDONLY;
    let create = flags & abi::fcntl::O_CREAT != 0;
    let exclusive = flags & abi::fcntl::O_EXCL != 0;
    let mut cleanup: Option<Arc<Dir>> = None;
    let mut cleanup_name = [0u8; crate::fs::NAME_MAX];
    let mut cleanup_len = 0usize;

    let cap = match lerr(crate::fsproxy::open_cap(
        &base.dir,
        proxy,
        path,
        read,
        write,
        base.rights,
    )) {
        Ok(cap) => {
            if create && exclusive {
                return Err(abi::errno::EEXIST);
            }
            cap
        }
        Err(errno) if errno == abi::errno::ENOENT && create => {
            let split = split_path(path)?;
            if split.leaf.len() > crate::fs::NAME_MAX {
                return Err(abi::errno::ENAMETOOLONG);
            }
            let parent = resolve_loc(domain, base, split.parent)?;
            if !parent.rights.contains(Rights::CREATE) {
                return Err(abi::errno::EACCES);
            }
            let parent_proxy = parent.dir.server_proxy().ok_or(abi::errno::EXDEV)?;
            let created = lerr(crate::fsproxy::create_cap(
                &parent.dir,
                parent_proxy,
                split.leaf,
            ))?;
            let mut rights = Rights::GRANT | Rights::CONTROL;
            if read {
                rights = rights.union(Rights::READ);
            }
            if write {
                rights = rights.union(Rights::WRITE);
            }
            let narrowed = created.attenuate(rights).ok_or(abi::errno::EACCES)?;
            cleanup_name[..split.leaf.len()].copy_from_slice(split.leaf);
            cleanup_len = split.leaf.len();
            cleanup = Some(parent.dir.clone());
            narrowed
        }
        Err(errno) => return Err(errno),
    };

    let fd_result: LResult<Fd> = (|| {
        if cap.object.dir().is_some() {
            if write || flags & abi::fcntl::O_TRUNC != 0 {
                return Err(abi::errno::EISDIR);
            }
            let mut fd = Fd::new(
                FdObject::Dir(Arc::new(OpenDir::new(cap))),
                abi::fcntl::O_RDONLY,
            );
            fd.directory = true;
            fd.cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
            Ok(fd)
        } else {
            if flags & abi::fcntl::O_DIRECTORY != 0 {
                return Err(abi::errno::ENOTDIR);
            }
            if flags & abi::fcntl::O_TRUNC != 0 && cleanup.is_none() {
                return Err(abi::errno::EINVAL);
            }
            let mut fd = Fd::new(FdObject::File(cap), access);
            fd.append = flags & abi::fcntl::O_APPEND != 0;
            fd.nonblock = flags & abi::fcntl::O_NONBLOCK != 0;
            fd.cloexec = flags & abi::fcntl::O_CLOEXEC != 0;
            Ok(fd)
        }
    })();
    let fd = match fd_result {
        Ok(fd) => fd,
        Err(errno) => {
            if let Some(dir) = cleanup {
                if let Some(p) = dir.server_proxy() {
                    let _ = crate::fsproxy::unlink(&dir, p, &cleanup_name[..cleanup_len]);
                }
            }
            return Err(errno);
        }
    };
    let installed = install_fd(domain, fd);
    if installed.is_err() {
        if let Some(dir) = cleanup {
            if let Some(p) = dir.server_proxy() {
                let _ = crate::fsproxy::unlink(&dir, p, &cleanup_name[..cleanup_len]);
            }
        }
    }
    installed
}

/// Read a whole file through the domain's root, bounded by `max` bytes.
///
/// `execve` uses this instead of opening a descriptor: an image must not cost
/// an fd slot, and the bound is applied while reading so a file larger than
/// the ceiling is `E2BIG` rather than an allocation the kernel has to survive.
/// The bytes come back in kernel memory, so the program cannot change the
/// image between the read and the parse.
pub(super) fn read_file_at(domain: &Domain, path: &[u8], max: usize) -> LResult<Vec<u8>> {
    if path.is_empty() {
        return Err(abi::errno::ENOENT);
    }
    let absolute = path[0] == b'/';
    let cap = base_cap(domain, abi::fcntl::AT_FDCWD, absolute)?;
    if !cap.allows(Rights::NONE) {
        return Err(abi::errno::EACCES);
    }
    if !cap.rights.contains(Rights::LOOKUP) {
        return Err(abi::errno::EACCES);
    }
    let dir = cap.object.dir().cloned().ok_or(abi::errno::ENOTDIR)?;

    let file = if let Some(proxy) = dir.server_proxy() {
        let opened = lerr(crate::fsproxy::open_cap(
            &dir,
            proxy,
            path,
            true,
            false,
            cap.rights,
        ))?;
        opened.object.file().cloned().ok_or(abi::errno::EISDIR)?
    } else {
        let node = lerr(dir.resolve(path))?;
        if node.is_dir() {
            return Err(abi::errno::EISDIR);
        }
        Arc::new(lerr(File::open(node, false))?)
    };

    let mut out: Vec<u8> = Vec::new();
    if out.try_reserve_exact(file.stat().size as usize).is_err() {
        return Err(abi::errno::ENOMEM);
    }
    let mut chunk = [0u8; IO_CHUNK];
    let mut offset = 0u64;
    loop {
        let want = (max - offset as usize).min(IO_CHUNK);
        if want == 0 {
            // Exactly `max` bytes have been read: the file is at the ceiling
            // or past it. One more byte distinguishes the two, so a file of
            // exactly the maximum size is still a valid image.
            let mut extra = [0u8; 1];
            let more = lerr(file.read_at(offset, &mut extra))?;
            return if more == 0 {
                Ok(out)
            } else {
                Err(abi::errno::E2BIG)
            };
        }
        let read = lerr(file.read_at(offset, &mut chunk[..want]))?;
        if read == 0 {
            return Ok(out);
        }
        // Reserve before extending: the loop must not panic on a full heap,
        // and the earlier reservation only covers what `stat` promised.
        if out.try_reserve_exact(read).is_err() {
            return Err(abi::errno::ENOMEM);
        }
        out.extend_from_slice(&chunk[..read]);
        offset += read as u64;
    }
}

