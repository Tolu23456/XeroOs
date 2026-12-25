//! The numeric Linux x86-64 ABI surface.
//!
//! This crate is the single definition of the numbers a Linux-ABI program and
//! the kernel both need: syscall numbers, errno values, `mmap`/`mprotect`
//! flags, `fcntl`/`openat` flags, and the memory layouts of the structures the
//! kernel writes back (`stat`, `sigaction`, `timespec`, `iovec`, `pollfd`).
//!
//! Every value is transcribed from the Linux UAPI headers:
//! `arch/x86/include/uapi/asm/unistd_64.h`, `include/uapi/asm-generic/errno*.h`,
//! `include/uapi/asm-generic/mman-common.h`, `include/uapi/asm-generic/fcntl.h`,
//! and `include/uapi/asm-generic/signal.h`. Those headers carry
//! `GPL-2.0 WITH Linux-syscall-note`, and the note is what makes the numbers
//! usable as an interface. No kernel source is copied here: only the numeric
//! contract and the structure layouts that every libc already depends on.
//!
//! The crate is `no_std` with no dependencies so the kernel and a freestanding
//! ring-3 program can link the same definition. It deliberately contains no
//! logic: the kernel decides what each number does, and this file records only
//! what the number *is*.
//!
//! The number table includes Linux constants even where the kernel's Linux
//! personality does not implement or dispatch them yet; entries documented as
//! unimplemented return `ENOSYS`, never a silent success. Adding a number here
//! is a claim that the kernel or a libc needs the name, not a promise of
//! compatibility.

#![no_std]

pub mod errno;
pub mod fcntl;
pub mod mmap;
pub mod resource;
pub mod signal;
pub mod syscall;
pub mod types;
pub mod wait;
