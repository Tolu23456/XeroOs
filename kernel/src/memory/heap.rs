//! Kernel heap: a first-fit free list over a static 2 MiB arena.
//!
//! This is deliberately simple. It is enough to make `alloc`, `Vec`, `Box`, and
//! friends work in the kernel; a slab allocator can replace it later without
//! changing callers.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;

use crate::sync::SpinLock;

const HEAP_SIZE: usize = 2 * 1024 * 1024;
const HEADER: usize = 16;
const MIN_BLOCK: usize = HEADER + 16;

#[repr(C, align(16))]
struct HeapMem([u8; HEAP_SIZE]);

static mut HEAP_MEM: HeapMem = HeapMem([0; HEAP_SIZE]);

struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

struct Heap {
    head: *mut FreeBlock,
}

// SAFETY: all access is serialized by the surrounding `SpinLock`.
unsafe impl Send for Heap {}

impl Heap {
    const fn new() -> Self {
        Self {
            head: ptr::null_mut(),
        }
    }

    /// # Safety
    /// Must be called exactly once, before any allocation.
    unsafe fn init(&mut self) {
        // SAFETY: taking the address of the static arena does not read it.
        let base = ptr::addr_of_mut!(HEAP_MEM) as usize;
        let block = base as *mut FreeBlock;
        // SAFETY: `HEAP_MEM` is `HEAP_SIZE` bytes and 16-byte aligned.
        unsafe {
            (*block).size = HEAP_SIZE;
            (*block).next = ptr::null_mut();
        }
        self.head = block;
    }

    /// # Safety
    /// `init` must have run. The returned pointer is valid for `layout.size()`
    /// bytes and aligned to `layout.align()` when that alignment is at most 16.
    unsafe fn alloc(&mut self, layout: Layout) -> *mut u8 {
        if layout.align() > 16 {
            return ptr::null_mut();
        }

        let size = match layout.size().max(1).checked_add(15) {
            Some(value) => value & !15,
            None => return ptr::null_mut(),
        };
        let Some(needed) = size.checked_add(HEADER) else {
            return ptr::null_mut();
        };

        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut cur = self.head;

        while !cur.is_null() {
            // SAFETY: every node in the free list is a live `FreeBlock`.
            unsafe {
                let block_size = (*cur).size;
                if block_size < needed {
                    prev = cur;
                    cur = (*cur).next;
                    continue;
                }

                let next = (*cur).next;

                // Carve the tail of the block into a new free block, keeping
                // the list intact by putting it where `cur` was.
                if block_size - needed >= MIN_BLOCK {
                    let rest = (cur as usize + needed) as *mut FreeBlock;
                    (*rest).size = block_size - needed;
                    (*rest).next = next;
                    if prev.is_null() {
                        self.head = rest;
                    } else {
                        (*prev).next = rest;
                    }
                } else if prev.is_null() {
                    self.head = next;
                } else {
                    (*prev).next = next;
                }

                (*cur).size = needed;
                return (cur as *mut u8).add(HEADER);
            }
        }

        ptr::null_mut()
    }

    /// # Safety
    /// `ptr` must have come from `alloc` with a compatible `layout`.
    unsafe fn dealloc(&mut self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }

        // SAFETY: `ptr` points into the arena with a header immediately before it.
        let block = unsafe { ptr.sub(HEADER) as *mut FreeBlock };

        // Find the insertion point (the list is kept sorted by address).
        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut cur = self.head;
        while !cur.is_null() && (cur as usize) < (block as usize) {
            // SAFETY: `cur` is a live free block.
            unsafe {
                prev = cur;
                cur = (*cur).next;
            }
        }

        // SAFETY: `block` is the header of the allocation being freed.
        unsafe {
            (*block).next = cur;
            if prev.is_null() {
                self.head = block;
            } else {
                (*prev).next = block;
            }

            // Coalesce with the following block.
            if !cur.is_null() && (block as usize + (*block).size) == cur as usize {
                (*block).size += (*cur).size;
                (*block).next = (*cur).next;
            }

            // Coalesce with the preceding block.
            if !prev.is_null() && (prev as usize + (*prev).size) == block as usize {
                (*prev).size += (*block).size;
                (*prev).next = (*block).next;
            }
        }
    }
}

struct LockedHeap(SpinLock<Heap>);

// SAFETY: the lock serializes every access to the arena.
unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `Heap::alloc` upholds the allocator contract.
        unsafe { self.0.lock().alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` with the same layout.
        unsafe { self.0.lock().dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap(SpinLock::new(Heap::new()));

pub fn init() {
    let mut guard = ALLOCATOR.0.lock();
    // SAFETY: called once during single-threaded boot, before allocations.
    unsafe {
        guard.init();
    }
}
