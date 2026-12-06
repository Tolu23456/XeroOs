//! Multiboot v1 information structures (the parts we use).

pub const FLAG_MMAP: u32 = 1 << 6;

/// The prefix of the multiboot info structure that we read. All fields are
/// 32-bit, so `repr(C)` has no padding and matches the on-wire layout.
#[repr(C)]
pub struct MultibootInfo {
    pub flags: u32,
    pub mem_lower: u32,
    pub mem_upper: u32,
    pub boot_device: u32,
    pub cmdline: u32,
    pub mods_count: u32,
    pub mods_addr: u32,
    pub syms: [u32; 4],
    pub mmap_length: u32,
    pub mmap_addr: u32,
    pub drives_length: u32,
    pub drives_addr: u32,
    pub config_table: u32,
    pub boot_loader_name: u32,
    pub apm_table: u32,
    pub vbe_control_info: u32,
}

impl MultibootInfo {
    /// # Safety
    /// `addr` must point at a valid multiboot info structure whose magic was
    /// already verified by the caller.
    pub unsafe fn from_addr(addr: u32) -> &'static Self {
        // SAFETY: guaranteed by the caller.
        unsafe { &*(addr as *const Self) }
    }

    pub fn mmap(&self) -> MmapIter {
        if self.flags & FLAG_MMAP == 0 || self.mmap_length == 0 {
            return MmapIter { ptr: 0, end: 0 };
        }
        let start = self.mmap_addr as usize;
        MmapIter {
            ptr: start,
            end: start + self.mmap_length as usize,
        }
    }
}

/// A memory-map entry. The `size` field counts the bytes after itself, so the
/// next entry is at `addr + size + 4`. The struct is packed on the wire.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct MmapEntry {
    pub size: u32,
    pub base: u64,
    pub length: u64,
    pub kind: u32,
}

pub const MMAP_AVAILABLE: u32 = 1;

pub struct MmapIter {
    ptr: usize,
    end: usize,
}

impl Iterator for MmapIter {
    type Item = MmapEntry;

    fn next(&mut self) -> Option<MmapEntry> {
        if self.ptr == 0 || self.ptr + core::mem::size_of::<MmapEntry>() > self.end {
            return None;
        }
        // SAFETY: the multiboot memory map is a packed array of entries.
        let entry = unsafe { core::ptr::read_unaligned(self.ptr as *const MmapEntry) };
        let step = entry.size as usize + 4;
        if step < core::mem::size_of::<MmapEntry>() {
            self.ptr = self.end;
            return None;
        }
        self.ptr += step;
        Some(entry)
    }
}
