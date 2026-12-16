//! Address layout of a Linux-personality process.
//!
//! A Linux program is linked against a fixed user address space the way a
//! native image is: text at the image's own virtual addresses, a stack at the
//! top, and two allocators in between. The heap grows up from the end of the
//! image and anonymous mappings grow down from the stack, so neither can reach
//! the other without exhausting the domain's frames first.

use crate::elf::STACK_TOP;

/// Pages of stack a Linux process starts with.
///
/// A static libc spends the stack on `stdio` buffers, the `alloca` path in
/// `vfork`/`exec`, and a signal frame on top of whatever the program was doing.
/// The native four pages is less than one `busybox ls` needs, so the Linux
/// personality gets sixteen.
pub const LINUX_STACK_PAGES: usize = 16;

/// Base of the Linux stack region. `rsp` starts at [`LINUX_STACK_TOP`] minus the
/// initial argument block.
pub const LINUX_STACK_BASE: usize = STACK_TOP - LINUX_STACK_PAGES * 0x1000;

/// Highest address an anonymous mapping may occupy: one page below the stack.
pub const MMAP_TOP: usize = LINUX_STACK_BASE - 0x1000;

/// Lowest address an anonymous mapping may occupy. Below this the loader and a
/// static binary are still placing segments.
pub const MMAP_FLOOR: usize = 0x20_0000;

/// Largest anonymous mapping one call may request, in pages (64 MiB).
///
/// The domain's frame budget is the real bound; this only keeps a hostile
/// length from turning the free-range scan into a long loop.
pub const MAX_MAP_PAGES: usize = 16 * 1024;

/// Auxiliary vector types, from `include/uapi/linux/auxvec.h` and the x86-64
/// additions in `arch/x86/include/uapi/asm/auxvec.h`.
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;

/// `AT_PLATFORM` string: the machine name glibc and musl report.
pub const PLATFORM: &[u8] = b"x86_64\0";
