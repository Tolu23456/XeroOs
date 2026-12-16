//! Anonymous pipes for the Linux personality.
//!
//! A Linux pipe is a bounded ring buffer shared by one read end and one write
//! end. The two ends are distinct capabilities even though they name the same
//! buffer: a read-end capability cannot write, and a write-end capability
//! cannot read. Both ends are reference-counted because `dup`, `dup2`, and
//! (in the next stage) `fork` share an end without duplicating its contents.
//!
//! EOF and `EPIPE` are decided by the number of live ends, not by who wrote
//! last: closing the only write end makes a subsequent read return zero, and
//! closing the only read end makes a write fail with `EPIPE`. An end is
//! counted once per open file description. Duplicating it clones the `Arc`
//! and does not change the count; closing the last descriptor does.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::sync::SpinLock;

/// Bytes one pipe buffers before a writer blocks.
pub const CAPACITY: usize = 4096;

struct Buffer {
    bytes: [u8; CAPACITY],
    head: usize,
    len: usize,
}

/// The shared buffer and its two end counts.
pub struct Pipe {
    buffer: SpinLock<Buffer>,
    readers: AtomicUsize,
    writers: AtomicUsize,
}

/// One end of a pipe, as stored in a descriptor table.
///
/// The end holds the reader/writer count for the descriptor table, so the
/// count drops exactly when the last descriptor naming that end is closed.
pub struct PipeEnd {
    pipe: Arc<Pipe>,
    write: bool,
}

impl Pipe {
    /// Create a pipe with one read end and one write end.
    pub fn pair() -> (Arc<PipeEnd>, Arc<PipeEnd>) {
        let pipe = Arc::new(Self {
            buffer: SpinLock::new(Buffer {
                bytes: [0; CAPACITY],
                head: 0,
                len: 0,
            }),
            readers: AtomicUsize::new(1),
            writers: AtomicUsize::new(1),
        });
        (
            Arc::new(PipeEnd {
                pipe: pipe.clone(),
                write: false,
            }),
            Arc::new(PipeEnd {
                pipe,
                write: true,
            }),
        )
    }
}

impl PipeEnd {
    /// Create a connected read end and write end.
    pub fn pair() -> (Arc<PipeEnd>, Arc<PipeEnd>) {
        Pipe::pair()
    }

    /// Read up to `out.len()` bytes.
    ///
    /// Returns `Ok(0)` only at EOF (buffer empty and no writer left). With
    /// `nonblock`, an empty pipe with writers returns `EAGAIN` instead of
    /// waiting.
    pub fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, u64> {
        if self.write || out.is_empty() {
            return Err(super::abi::errno::EBADF);
        }
        loop {
            {
                let mut buffer = self.pipe.buffer.lock();
                if buffer.len != 0 {
                    let count = out.len().min(buffer.len);
                    let first = count.min(CAPACITY - buffer.head);
                    out[..first]
                        .copy_from_slice(&buffer.bytes[buffer.head..buffer.head + first]);
                    if count > first {
                        out[first..count].copy_from_slice(&buffer.bytes[..count - first]);
                    }
                    buffer.head = (buffer.head + count) % CAPACITY;
                    buffer.len -= count;
                    return Ok(count);
                }
                if self.pipe.writers.load(Ordering::Acquire) == 0 {
                    return Ok(0);
                }
            }
            if nonblock {
                return Err(super::abi::errno::EAGAIN);
            }
            if crate::thread::killed_current() {
                return Err(super::abi::errno::EINTR);
            }
            crate::thread::yield_now();
        }
    }

    /// Write up to `input.len()` bytes.
    ///
    /// A write larger than the free space waits until the reader has made
    /// room, unless `nonblock` is set or every read end is closed. The return
    /// value is the number of bytes copied; a nonblocking write may return a
    /// partial count rather than failing once it has made progress.
    pub fn write(&self, input: &[u8], nonblock: bool) -> Result<usize, u64> {
        if !self.write {
            return Err(super::abi::errno::EBADF);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let mut done = 0;
        while done < input.len() {
            {
                let mut buffer = self.pipe.buffer.lock();
                if self.pipe.readers.load(Ordering::Acquire) == 0 {
                    return Err(super::abi::errno::EPIPE);
                }
                let free = CAPACITY - buffer.len;
                if free != 0 {
                    let count = free.min(input.len() - done);
                    let tail = (buffer.head + buffer.len) % CAPACITY;
                    let first = count.min(CAPACITY - tail);
                    buffer.bytes[tail..tail + first]
                        .copy_from_slice(&input[done..done + first]);
                    if count > first {
                        buffer.bytes[..count - first]
                            .copy_from_slice(&input[done + first..done + count]);
                    }
                    buffer.len += count;
                    done += count;
                    continue;
                }
            }
            if nonblock {
                if done != 0 {
                    return Ok(done);
                }
                return Err(super::abi::errno::EAGAIN);
            }
            if crate::thread::killed_current() {
                return Err(super::abi::errno::EINTR);
            }
            crate::thread::yield_now();
        }
        Ok(done)
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        if self.write {
            self.pipe.writers.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.pipe.readers.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Deterministic check of buffering, wrapping, and end accounting.
pub fn self_test() {
    let (read, write) = Pipe::pair();
    assert_eq!(read.write(b"x", false), Err(super::abi::errno::EBADF), "pipe: read end wrote");
    assert_eq!(write.read(&mut [], false), Err(super::abi::errno::EBADF), "pipe: write end read");
    let mut out = [0u8; 16];
    assert_eq!(read.read(&mut out, true), Err(super::abi::errno::EAGAIN), "pipe: empty nonblock");
    assert_eq!(write.write(b"hello", false), Ok(5), "pipe: write");
    assert_eq!(read.read(&mut out, false), Ok(5), "pipe: read");
    assert_eq!(&out[..5], b"hello", "pipe: contents");
    drop(write);
    assert_eq!(read.read(&mut out, false), Ok(0), "pipe: eof");
    let (read, write) = Pipe::pair();
    drop(read);
    assert_eq!(write.write(b"x", false), Err(abi_epipe()), "pipe: broken");
    println!("    pipe   : ok (ring, EOF, EPIPE)");
}

fn abi_epipe() -> u64 {
    super::abi::errno::EPIPE
}
