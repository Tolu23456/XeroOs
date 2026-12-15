//! xero filesystem server (T6 protocol version 2).
//!
//! The server receives two attenuated one-way control endpoints over its
//! bootstrap endpoint, maps the two one-way rings a client attachment sends it,
//! and serves a small deterministic in-memory tree. It never touches the kernel
//! tmpfs through syscalls: doing so would hide which authority served a name.
//!
//! A server is single-threaded and has no allocator. The tree and the open
//! descriptions are static, and every request is validated before it can move
//! an offset or grow a file.

#![no_std]
#![no_main]

use libxero::{
    attenuate, close, exit, map, memory_create, println, recv, rights, send, send_cap, unmap,
    BootInfo, ETIMEDOUT,
};

/// First request-ring mapping. Read-only to this process. Attachment `n` maps
/// its request ring at `REQ_BASE + n * RING_STRIDE`.
const REQ_BASE: usize = 0x3000_0000;
/// First reply-ring mapping. Writable to this process. Attachment `n` maps its
/// reply ring at `RPY_BASE + n * RING_STRIDE`.
const RPY_BASE: usize = 0x3100_0000;
/// Distance between attachment mappings. Nine pages need 0x9000 bytes; a
/// 1 MiB stride keeps the two directions disjoint and easy to audit.
const RING_STRIDE: usize = 0x0010_0000;
/// Concurrent attachments this server supports on one mount.
const MAX_ATTACH: usize = 8;

const TAG_MOUNT_INIT: u64 = 0x4D49;
const TAG_MOUNT_REPLY_CAP: u64 = 0x4D4F;
const TAG_MOUNT_READY: u64 = 0x4D52;
const TAG_CAP_REQUEST: u64 = 0x4351;
const TAG_CAP_REPLY: u64 = 0x4352;
const TAG_CAP_LIFETIME: u64 = 0x434C;
const TAG_ATTACH_INIT: u64 = 0x4149;
const TAG_ATTACH_PARENT: u64 = 0x4150;
const TAG_ATTACH_READY: u64 = 0x4152;
const TAG_REQUEST: u64 = 0x5251;
const TAG_REPLY: u64 = 0x5250;
const TAG_DETACH: u64 = 0x4454;

const OP_OPEN: u8 = 1;
const OP_READ: u8 = 2;
const OP_WRITE: u8 = 3;
const OP_SEEK: u8 = 4;
const OP_CREATE: u8 = 5;
const OP_UNLINK: u8 = 6;
const OP_CLOSE: u8 = 7;
const OP_RENAME: u8 = 8;
const OP_STAT: u8 = 9;
const OP_ENUMERATE: u8 = 10;
const OP_SYNC: u8 = 11;
const OP_READ_AT: u8 = 12;
/// Random access write that does not move the open description's offset.
const OP_WRITE_AT: u8 = 13;

const PROTOCOL_VERSION: u64 = 2;
/// Milliseconds the request loop waits for control traffic before writing a
/// dirty tree back. A client's last reply has already been sent, so a burst of
/// mutations coalesces into one commit while the client keeps running.
const IDLE_MS: u64 = 100;
const HEADER: usize = 64;
/// Bytes in one ring page/slot.
const SLOT: usize = 4096;
const SLOTS: usize = 8;
/// One control page plus the eight slots, matching the kernel's `RING_PAGES`.
const RING_PAGES: usize = SLOTS + 1;
/// Bytes available after the header in one 4 KiB slot.
const MAX_INLINE: usize = 4096 - HEADER;
const NAME_MAX: usize = 32;
/// Node slots. Six are reserved for the seeded tree; the rest are shared by
/// created files and recycled once an unlink and every open description drop.
const MAX_NODES: usize = 32;
/// Largest file the in-memory backend stores. One inline write can fill a file.
const MAX_DATA: usize = MAX_IO;
const MAX_ENTRIES: usize = 16;
const MAX_DESCS: usize = 16;
const MAX_PATH: usize = 128;
/// Inline I/O bound: a 4 KiB slot minus the fixed header.
const MAX_IO: usize = SLOT - HEADER;
/// Wire size of one enumerate record: is-dir, name length, and name bytes.
const ENTRY_WIRE: usize = 8 + 8 + NAME_MAX;
/// Wire size of the stat record: size, is-dir, writable, children.
const STAT_WIRE: usize = 32;
/// Node whose first read stalls so the supervisor can kill a client with a
/// request outstanding. It is still a normal read-only file later.
const SLOW_NODE: usize = 5;
/// Kernel round trips burned by that stall. Chosen to outlast the supervisor's
/// observation window without dominating boot time.
const SLOW_SPINS: usize = 20_000;
/// Marks an open-description token. Directory tokens are `gen << 32 | node + 1`.
const DESC_TAG: u64 = 0x8000_0000;

/// Negative wire status values. The kernel maps these to its errno set.
const EINVAL: i32 = -2;
const EBADF: i32 = -3;
const EACCES: i32 = -4;
const ENOMEM: i32 = -5;
const ENOENT: i32 = -7;
const EEXIST: i32 = -8;
const ESTALE: i32 = -9;
/// Backend failure. The kernel maps an unknown wire status to `EIO`.
const EIO: i32 = -11;

/// Durable image layout on the block device. Sector 0 keeps the host proof
/// signature and sector 1 the driver's write proof; the filesystem starts at
/// sector 8.
///
/// ```text
/// sector 8        superblock A
/// sector 9        superblock B
/// sectors 16..304 image slot 0 (32 records x 9 sectors)
/// sectors 304..592 image slot 1
/// sectors 592..2048 append-only delta log (group headers and records)
/// ```
const DISK_SB_A: u64 = 8;
const DISK_SLOT_A: u64 = 16;
const DISK_SLOT_B: u64 = 304;
/// The append-only delta log starts after the two snapshot slots and runs to
/// the end of the 1 MiB image.
const DISK_LOG: u64 = DISK_SLOT_B + 288;
const DISK_SECTORS: u64 = 2048;
/// One node record is exactly nine 512-byte sectors so a snapshot record is one
/// device request through the two-page service window.
const RECORD_BYTES: usize = 4608;
const RECORD_SECTORS: u64 = 9;
/// A log group header is one sector: magic, version, record count, generation,
/// records hash, node bitmap, next-group sector, and header hash.
const LOG_MAGIC: &[u8; 8] = b"XEROLOG1";
const LOG_VERSION: u32 = 1;
const LOG_HASHED: usize = 56;
const WIN_BASE: usize = 0x3200_0000;
const WIN_PAGES: usize = 2;
const WIN_BYTES: usize = WIN_PAGES * 4096;
const R_KIND: usize = 0;
const R_FLAGS: usize = 1;
const R_COUNT: usize = 3;
const R_GENERATION: usize = 4;
const R_LEN: usize = 8;
const R_ENTRIES: usize = 16;
const R_ENTRY_BYTES: usize = 2 + NAME_MAX;
const R_DATA: usize = R_ENTRIES + MAX_ENTRIES * R_ENTRY_BYTES;
const SB_BYTES: usize = 512;
const SB_HEADER: usize = 40;
const DISK_MAGIC: &[u8; 8] = b"XEROSB01";
const DISK_VERSION: u32 = 1;

/// Block-service protocol.
const BLK_READ: u64 = 1;
const BLK_WRITE: u64 = 2;
const BLK_REGISTER: u64 = 3;
const BLK_FLUSH: u64 = 4;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone, Copy)]
struct Entry {
    name: [u8; NAME_MAX],
    len: u8,
    node: u8,
}

const EMPTY_ENTRY: Entry = Entry {
    name: [0; NAME_MAX],
    len: 0,
    node: 0,
};

#[derive(Clone, Copy)]
struct Node {
    is_dir: bool,
    writable: bool,
    /// True while some directory entry names this node. An unlinked node stays
    /// alive until the last open description drops.
    named: bool,
    /// Open descriptions pointing at this node.
    refs: u8,
    /// Bumped whenever the slot is recycled. Directory tokens carry this value
    /// so a handle to a removed node cannot name its replacement.
    generation: u32,
    len: usize,
    data: [u8; MAX_DATA],
    entries: [Entry; MAX_ENTRIES],
    count: usize,
}

const EMPTY_NODE: Node = Node {
    is_dir: false,
    writable: false,
    named: false,
    refs: 0,
    generation: 0,
    len: 0,
    data: [0; MAX_DATA],
    entries: [EMPTY_ENTRY; MAX_ENTRIES],
    count: 0,
};

#[derive(Clone, Copy)]
struct Desc {
    node: u8,
    offset: usize,
    used: bool,
}

const EMPTY_DESC: Desc = Desc {
    node: 0,
    offset: 0,
    used: false,
};

static mut TREE: [Node; MAX_NODES] = [EMPTY_NODE; MAX_NODES];
static mut DESCS: [Desc; MAX_DESCS] = [EMPTY_DESC; MAX_DESCS];

/// One durable mount's sector-service channel.
struct Disk {
    request: u64,
    reply: u64,
    window: *mut u8,
    seq: u64,
    active: bool,
    /// The live tree changed after the last successful commit.
    dirty: bool,
    /// Slot of the newest snapshot, meaningful only when `has_snapshot`.
    slot: u32,
    /// Whether a snapshot exists to check-point onto and to recover from.
    has_snapshot: bool,
    /// Next free sector in the append-only delta log.
    log_pos: u64,
    /// Hash of every node's last committed encoding. A commit writes only the
    /// records whose hash changed, so the server never marks nodes dirty at
    /// each mutation site: the encoding is the source of truth.
    hashes: [u64; MAX_NODES],
}

static mut DISK: Disk = Disk {
    request: 0,
    reply: 0,
    window: core::ptr::null_mut(),
    seq: 0,
    active: false,
    dirty: false,
    slot: 0,
    has_snapshot: false,
    log_pos: DISK_LOG,
    hashes: [0; MAX_NODES],
};

struct Server {
    epoch: u64,
    mount_id: u64,
}

// SAFETY: the server is single-threaded. The static tree is only reachable
// through `&mut` in this module, and the entry point never reenters.
unsafe fn tree() -> &'static mut [Node; MAX_NODES] {
    unsafe { &mut *core::ptr::addr_of_mut!(TREE) }
}

// SAFETY: as `tree`; there is exactly one server thread.
unsafe fn descs() -> &'static mut [Desc; MAX_DESCS] {
    unsafe { &mut *core::ptr::addr_of_mut!(DESCS) }
}

// SAFETY: as `tree`; the disk state is only touched by this thread.
unsafe fn disk() -> &'static mut Disk {
    unsafe { &mut *core::ptr::addr_of_mut!(DISK) }
}

// SAFETY: the window is a two-page mapping this server owns for its lifetime.
unsafe fn window() -> &'static mut [u8] {
    let base = unsafe { disk() }.window;
    unsafe { core::slice::from_raw_parts_mut(base, WIN_BYTES) }
}

fn reset_descs() {
    // SAFETY: single server thread.
    unsafe {
        for desc in descs().iter_mut() {
            *desc = EMPTY_DESC;
        }
    }
}

/// Send one sector request over the disk-service channel and wait for the
/// matching reply. The driver echoes the sector, so a late reply to an earlier
/// timed-out request cannot be mistaken for this one.
fn disk_io(op: u64, sector: u64, count: u64) -> Option<()> {
    // SAFETY: single server thread.
    let disk = unsafe { disk() };
    let (request, reply_endpoint) = (disk.request, disk.reply);
    if request == 0 {
        return None;
    }
    if send(request, [op, sector, count, 0], 5_000).is_err() {
        println!("fs-durable: send failed op={} sector={}", op, sector);
        return None;
    }
    let Ok(reply) = recv(reply_endpoint, 5_000) else {
        println!("fs-durable: reply lost op={} sector={}", op, sector);
        return None;
    };
    if reply.words[0] == 0 && reply.words[1] == sector {
        Some(())
    } else {
        println!(
            "fs-durable: io status={} got={} want={}",
            reply.words[0] as i64, reply.words[1], sector
        );
        None
    }
}

/// Register a two-page window with the block driver. The capability is
/// attenuated to mapping and DMA use, then moved to the driver; this server
/// keeps only the mapping.
fn disk_open(boot: &BootInfo) -> bool {
    let (Some(request), Some(reply_endpoint)) = (boot.handle(1), boot.handle(2)) else {
        return false;
    };
    let memory = match memory_create(WIN_PAGES as u64) {
        Ok(memory) => memory,
        Err(code) => {
            println!("fs-durable: memory refused {}", code);
            return false;
        }
    };
    if let Err(code) = map(memory, WIN_BASE as u64, true, false) {
        println!("fs-durable: map refused {}", code);
        return false;
    }
    let mask = rights::MAP | rights::READ | rights::WRITE | rights::GRANT;
    let cap = match attenuate(memory, mask) {
        Ok(cap) => cap,
        Err(code) => {
            println!("fs-durable: attenuate refused {}", code);
            return false;
        }
    };
    if let Err(code) = send_cap(request, cap, [BLK_REGISTER, WIN_PAGES as u64, 0, 0]) {
        println!("fs-durable: register send refused {}", code);
        return false;
    }
    match recv(reply_endpoint, 5_000) {
        Ok(reply) if reply.words[0] == 0 => {
            // SAFETY: single server thread.
            let disk = unsafe { disk() };
            disk.request = request;
            disk.reply = reply_endpoint;
            disk.window = WIN_BASE as *mut u8;
            disk.active = true;
            disk.log_pos = DISK_LOG;
            true
        }
        Ok(reply) => {
            println!("fs-durable: register status={}", reply.words[0] as i64);
            false
        }
        Err(code) => {
            println!("fs-durable: register reply refused {}", code);
            false
        }
    }
}

/// Read one superblock sector. Returns `(generation, image slot, checksum)`.
fn load_superblock(sector: u64) -> Option<(u64, u32, u64)> {
    disk_io(BLK_READ, sector, 1)?;
    // SAFETY: the window is mapped and `disk_io` just filled it.
    let bytes = unsafe { window() };
    if &bytes[..8] != DISK_MAGIC {
        return None;
    }
    let word32 = |at: usize| {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };
    let word64 = |at: usize| {
        u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ])
    };
    if word32(8) != DISK_VERSION
        || word32(12) != (MAX_NODES as u32) * RECORD_SECTORS as u32
        || word32(32) > 1
        || word64(16) == 0
    {
        return None;
    }
    // The header checksum covers the magic, version, image size, generation,
    // slot, and data checksum. A torn metadata sector therefore cannot name a
    // half-written slot with a plausible generation.
    let mut hash = FNV_OFFSET;
    for &byte in &bytes[..SB_HEADER] {
        hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
    }
    if word64(40) != hash {
        return None;
    }
    Some((word64(16), word32(32), word64(24)))
}

fn slot_start(slot: u32) -> u64 {
    if slot == 0 {
        DISK_SLOT_A
    } else {
        DISK_SLOT_B
    }
}

fn checksum_slot(slot: u32) -> Option<u64> {
    let base = slot_start(slot);
    let mut hash = FNV_OFFSET;
    for record in 0..MAX_NODES {
        disk_io(
            BLK_READ,
            base + record as u64 * RECORD_SECTORS,
            RECORD_SECTORS,
        )?;
        // SAFETY: the window is mapped and the request filled it.
        let bytes = unsafe { window() };
        for &byte in &bytes[..RECORD_BYTES] {
            hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
        }
    }
    Some(hash)
}

/// Decode one image record into `tree[index]`.
///
/// A snapshot record was covered by the slot checksum and a log record by its
/// group hash before this runs, so a false return means corruption that
/// preserved the hash rather than an ordinary torn write.
fn decode_record(bytes: &[u8], index: usize) -> bool {
    let kind = bytes[R_KIND];
    let flags = bytes[R_FLAGS];
    let count = bytes[R_COUNT] as usize;
    let generation = u32::from_le_bytes([
        bytes[R_GENERATION],
        bytes[R_GENERATION + 1],
        bytes[R_GENERATION + 2],
        bytes[R_GENERATION + 3],
    ]);
    let len = u32::from_le_bytes([
        bytes[R_LEN],
        bytes[R_LEN + 1],
        bytes[R_LEN + 2],
        bytes[R_LEN + 3],
    ]) as usize;
    if kind > 2 || count > MAX_ENTRIES || len > MAX_DATA {
        return false;
    }
    let mut node = EMPTY_NODE;
    node.generation = generation;
    if kind != 0 {
        // Open descriptions do not survive a restart, so `refs` is reset
        // instead of replayed; otherwise an unlinked node would leak.
        node.is_dir = kind == 1;
        node.writable = flags & 1 != 0;
        node.named = flags & 2 != 0;
        node.count = count;
        node.len = len;
        for entry_index in 0..count {
            let entry = &bytes[R_ENTRIES + entry_index * R_ENTRY_BYTES..];
            let child = entry[0] as usize;
            let name_len = entry[1] as usize;
            if child >= MAX_NODES || name_len > NAME_MAX {
                return false;
            }
            node.entries[entry_index].node = child as u8;
            node.entries[entry_index].len = name_len as u8;
            node.entries[entry_index].name[..name_len].copy_from_slice(&entry[2..2 + name_len]);
        }
        node.data[..len].copy_from_slice(&bytes[R_DATA..R_DATA + len]);
    }
    // SAFETY: single server thread.
    (unsafe { tree() })[index] = node;
    true
}

/// Decode one validated image slot back into the static tree.
fn decode_slot(slot: u32) -> bool {
    let base = slot_start(slot);
    // SAFETY: single server thread.
    let tree = unsafe { tree() };
    for node in tree.iter_mut() {
        *node = EMPTY_NODE;
    }
    for record in 0..MAX_NODES {
        if disk_io(
            BLK_READ,
            base + record as u64 * RECORD_SECTORS,
            RECORD_SECTORS,
        )
        .is_none()
        {
            return false;
        }
        // SAFETY: the window is mapped and the request filled it.
        let bytes = unsafe { window() };
        if !decode_record(bytes, record) {
            return false;
        }
    }
    reset_descs();
    true
}

/// One validated delta-log group header.
struct LogHeader {
    generation: u64,
    count: usize,
    bitmap: u32,
    records_hash: u64,
    next: u64,
}

impl LogHeader {
    /// Node index of the `nth` record in the group.
    fn node(&self, nth: usize) -> Option<usize> {
        let mut remaining = nth;
        for index in 0..MAX_NODES {
            if self.bitmap & (1u32 << index) == 0 {
                continue;
            }
            if remaining == 0 {
                return Some(index);
            }
            remaining -= 1;
        }
        None
    }
}

/// Validate the header of the group that would start at sector `pos`.
fn log_header(bytes: &[u8], pos: u64) -> Option<LogHeader> {
    if &bytes[..8] != LOG_MAGIC {
        return None;
    }
    let word32 = |at: usize| {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };
    let word64 = |at: usize| {
        u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ])
    };
    if word32(8) != LOG_VERSION {
        return None;
    }
    let count = u16::from_le_bytes([bytes[12], bytes[13]]) as usize;
    let generation = word64(16);
    let records_hash = word64(24);
    let bitmap = word32(32);
    let next = word64(40);
    // A commit with no changed records is legal and still advances the
    // generation, so a sync with nothing to write keeps the sequence moving.
    if generation == 0 || count > MAX_NODES {
        return None;
    }
    if bitmap.count_ones() as usize != count {
        return None;
    }
    if next != pos + 1 + count as u64 * RECORD_SECTORS {
        return None;
    }
    // The header checksum covers every field above, so a torn metadata sector
    // cannot advertise a group whose size or generation never existed.
    let mut hash = FNV_OFFSET;
    for &byte in &bytes[..LOG_HASHED] {
        hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
    }
    if word64(56) != hash {
        return None;
    }
    Some(LogHeader {
        generation,
        count,
        bitmap,
        records_hash,
        next,
    })
}

/// Replay the delta log onto the tree recovered from snapshot `current`.
///
/// Groups apply only in generation order, and only after every record in the
/// group hashed to the value its header names. A torn tail is therefore
/// ignored as a whole: recovery falls back to the previous generation instead
/// of applying half a commit. The first header that is absent, invalid, stale,
/// or out of order ends the replay, and that position becomes the next append
/// point, so a retry overwrites the failed group.
fn replay_log(mut current: u64) -> Option<u64> {
    let mut pos = DISK_LOG;
    loop {
        if pos >= DISK_SECTORS {
            break;
        }
        if disk_io(BLK_READ, pos, 1).is_none() {
            return None;
        }
        // SAFETY: the window is mapped and the request filled its first sector.
        let header = {
            let bytes = unsafe { window() };
            log_header(bytes, pos)
        };
        let Some(header) = header else { break };
        if header.generation != current.wrapping_add(1) {
            break;
        }
        // Hash the whole group before touching the tree, so a torn record can
        // never leave a partially applied commit behind.
        let mut hash = FNV_OFFSET;
        for slot in 0..header.count {
            let sector = pos + 1 + slot as u64 * RECORD_SECTORS;
            if disk_io(BLK_READ, sector, RECORD_SECTORS).is_none() {
                return None;
            }
            // SAFETY: the window is mapped and the request filled it.
            let bytes = unsafe { window() };
            for &byte in &bytes[..RECORD_BYTES] {
                hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
            }
        }
        if hash != header.records_hash {
            break;
        }
        for slot in 0..header.count {
            let sector = pos + 1 + slot as u64 * RECORD_SECTORS;
            if disk_io(BLK_READ, sector, RECORD_SECTORS).is_none() {
                return None;
            }
            let Some(index) = header.node(slot) else {
                return None;
            };
            // SAFETY: the window is mapped and the request filled it.
            let bytes = unsafe { window() };
            if !decode_record(bytes, index) {
                return None;
            }
        }
        current = header.generation;
        pos = header.next;
    }
    // SAFETY: single server thread.
    unsafe { disk() }.log_pos = pos;
    Some(current)
}

/// Load the newest valid snapshot and replay the delta log on top of it.
/// Returns the recovered commit sequence.
fn disk_recover() -> Option<u64> {
    let mut candidates = [None; 2];
    candidates[0] = load_superblock(DISK_SB_A);
    candidates[1] = load_superblock(DISK_SB_A + 1);
    let mut tried = [false; 2];
    for _ in 0..2 {
        let mut pick: Option<(usize, (u64, u32, u64))> = None;
        for (index, candidate) in candidates.iter().enumerate() {
            if tried[index] {
                continue;
            }
            let Some(candidate) = candidate else {
                continue;
            };
            if pick.as_ref().map_or(true, |(_, best)| candidate.0 > best.0) {
                pick = Some((index, *candidate));
            }
        }
        let Some((index, (generation, slot, checksum))) = pick else {
            break;
        };
        tried[index] = true;
        if checksum_slot(slot) == Some(checksum) && decode_slot(slot) {
            // SAFETY: single server thread.
            {
                let disk = unsafe { disk() };
                disk.seq = generation;
                disk.slot = slot;
                disk.has_snapshot = true;
                disk.log_pos = DISK_LOG;
            }
            let recovered = replay_log(generation)?;
            // SAFETY: single server thread.
            unsafe { disk() }.seq = recovered;
            commit_hashes(unsafe { tree() });
            return Some(recovered);
        }
    }
    None
}

/// Encode node `index` into a fixed-size image record.
fn encode_node(tree: &[Node; MAX_NODES], index: usize, bytes: &mut [u8]) {
    let record = &mut bytes[..RECORD_BYTES];
    for byte in record.iter_mut() {
        *byte = 0;
    }
    let node = &tree[index];
    let kind = if node.is_dir {
        1
    } else if node.named || node.refs > 0 || node.len > 0 {
        2
    } else {
        0
    };
    record[R_KIND] = kind;
    record[R_GENERATION..R_GENERATION + 4].copy_from_slice(&node.generation.to_le_bytes());
    if kind == 0 {
        return;
    }
    record[R_FLAGS] = (node.writable as u8) | ((node.named as u8) << 1);
    record[R_COUNT] = node.count as u8;
    record[R_LEN..R_LEN + 4].copy_from_slice(&(node.len as u32).to_le_bytes());
    for index in 0..node.count {
        let entry = &node.entries[index];
        let at = R_ENTRIES + index * R_ENTRY_BYTES;
        record[at] = entry.node;
        record[at + 1] = entry.len;
        record[at + 2..at + 2 + entry.len as usize]
            .copy_from_slice(&entry.name[..entry.len as usize]);
    }
    record[R_DATA..R_DATA + node.len].copy_from_slice(&node.data[..node.len]);
}

/// Hash every node's current encoding into the committed-hash table.
///
/// Recovery calls this after replaying the log so the first new commit compares
/// against what is actually on the device instead of rewriting every record.
fn commit_hashes(tree: &[Node; MAX_NODES]) {
    let mut hashes = [0u64; MAX_NODES];
    for index in 0..MAX_NODES {
        // SAFETY: the window is mapped and this thread is the only writer.
        let bytes = unsafe { window() };
        encode_node(tree, index, bytes);
        let mut hash = FNV_OFFSET;
        for &byte in &bytes[..RECORD_BYTES] {
            hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
        }
        hashes[index] = hash;
    }
    // SAFETY: single server thread.
    unsafe { disk() }.hashes = hashes;
}

/// Write a full snapshot into `slot`, flush it, then publish its superblock.
///
/// A crash before the superblock write leaves the previous generation current;
/// a torn image fails its slot checksum at recovery.
fn write_snapshot(tree: &[Node; MAX_NODES], generation: u64, slot: u32) -> bool {
    let base = slot_start(slot);
    let mut hash = FNV_OFFSET;
    for index in 0..MAX_NODES {
        // SAFETY: the window is mapped and this thread is the only writer.
        let bytes = unsafe { window() };
        encode_node(tree, index, bytes);
        for &byte in &bytes[..RECORD_BYTES] {
            hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
        }
        if disk_io(
            BLK_WRITE,
            base + index as u64 * RECORD_SECTORS,
            RECORD_SECTORS,
        )
        .is_none()
        {
            return false;
        }
    }
    if disk_io(BLK_FLUSH, 0, 0).is_none() {
        return false;
    }

    let mut superblock = [0u8; SB_BYTES];
    superblock[..8].copy_from_slice(DISK_MAGIC);
    superblock[8..12].copy_from_slice(&DISK_VERSION.to_le_bytes());
    superblock[12..16]
        .copy_from_slice(&((MAX_NODES as u32) * RECORD_SECTORS as u32).to_le_bytes());
    superblock[16..24].copy_from_slice(&generation.to_le_bytes());
    superblock[24..32].copy_from_slice(&hash.to_le_bytes());
    superblock[32..36].copy_from_slice(&slot.to_le_bytes());
    let mut header_hash = FNV_OFFSET;
    for &byte in &superblock[..SB_HEADER] {
        header_hash = (header_hash ^ byte as u64).wrapping_mul(FNV_PRIME);
    }
    superblock[40..48].copy_from_slice(&header_hash.to_le_bytes());
    // SAFETY: the window is mapped and the image records are already written.
    let bytes = unsafe { window() };
    bytes[..SB_BYTES].copy_from_slice(&superblock);
    if disk_io(BLK_WRITE, DISK_SB_A + slot as u64, 1).is_none() {
        return false;
    }
    disk_io(BLK_FLUSH, 0, 0).is_some()
}

/// Commit according to the requested durability level. A volatile mount keeps
/// its historical sequence of zero.
///
/// A commit appends only the node records whose encoding changed since the last
/// commit: the records are written first, then the group header that names and
/// hashes them. A fresh image, a full rewrite, or a full log check-points by
/// writing a complete snapshot into the slot the newest one does not occupy and
/// restarting the log.
fn disk_commit(tree: &[Node; MAX_NODES], level: u64) -> Option<(u64, Option<u64>)> {
    // SAFETY: single server thread.
    let sequence = unsafe { disk() }.seq;
    if level == 0 {
        return Some((sequence, None));
    }
    let generation = sequence.wrapping_add(1);

    // Encode every node and hash it. This is CPU work over a bounded 144 KiB
    // image, cheaper than the device traffic it avoids, and it means a missed
    // "dirty" mark at a mutation site cannot lose data.
    let mut hashes = [0u64; MAX_NODES];
    let mut bitmap = 0u32;
    let mut count = 0usize;
    for index in 0..MAX_NODES {
        // SAFETY: the window is mapped and this thread is the only writer.
        let bytes = unsafe { window() };
        encode_node(tree, index, bytes);
        let mut hash = FNV_OFFSET;
        for &byte in &bytes[..RECORD_BYTES] {
            hash = (hash ^ byte as u64).wrapping_mul(FNV_PRIME);
        }
        hashes[index] = hash;
        // SAFETY: single server thread.
        if hash != unsafe { disk() }.hashes[index] {
            bitmap |= 1u32 << index;
            count += 1;
        }
    }

    // SAFETY: single server thread.
    let (has_snapshot, current_slot, log_pos) = {
        let disk = unsafe { disk() };
        (disk.has_snapshot, disk.slot, disk.log_pos)
    };
    let need = 1 + count as u64 * RECORD_SECTORS;
    let fits = log_pos
        .checked_add(need)
        .is_some_and(|end| end <= DISK_SECTORS);
    if !has_snapshot || !fits {
        let slot = if has_snapshot { current_slot ^ 1 } else { 0 };
        if !write_snapshot(tree, generation, slot) {
            return None;
        }
        // SAFETY: single server thread.
        let disk = unsafe { disk() };
        disk.slot = slot;
        disk.has_snapshot = true;
        disk.log_pos = DISK_LOG;
        disk.hashes = hashes;
        disk.seq = generation;
        return Some((generation, None));
    }

    let mut written = 0u64;
    let mut records_hash = FNV_OFFSET;
    for index in 0..MAX_NODES {
        if bitmap & (1u32 << index) == 0 {
            continue;
        }
        // SAFETY: the window is mapped and this thread is the only writer.
        let bytes = unsafe { window() };
        encode_node(tree, index, bytes);
        for &byte in &bytes[..RECORD_BYTES] {
            records_hash = (records_hash ^ byte as u64).wrapping_mul(FNV_PRIME);
        }
        disk_io(
            BLK_WRITE,
            log_pos + 1 + written * RECORD_SECTORS,
            RECORD_SECTORS,
        )?;
        written += 1;
    }
    if disk_io(BLK_FLUSH, 0, 0).is_none() {
        return None;
    }

    // The header is written last, after the records are durable. A crash
    // before it leaves an unreachable group that the next commit overwrites.
    let mut header = [0u8; SB_BYTES];
    header[..8].copy_from_slice(LOG_MAGIC);
    header[8..12].copy_from_slice(&LOG_VERSION.to_le_bytes());
    header[12..14].copy_from_slice(&(count as u16).to_le_bytes());
    header[16..24].copy_from_slice(&generation.to_le_bytes());
    header[24..32].copy_from_slice(&records_hash.to_le_bytes());
    header[32..36].copy_from_slice(&bitmap.to_le_bytes());
    let next = log_pos + need;
    header[40..48].copy_from_slice(&next.to_le_bytes());
    let mut header_hash = FNV_OFFSET;
    for &byte in &header[..LOG_HASHED] {
        header_hash = (header_hash ^ byte as u64).wrapping_mul(FNV_PRIME);
    }
    header[56..64].copy_from_slice(&header_hash.to_le_bytes());
    // SAFETY: the window is mapped and the group's records are already durable.
    let bytes = unsafe { window() };
    bytes[..SB_BYTES].copy_from_slice(&header);
    if disk_io(BLK_WRITE, log_pos, 1).is_none() {
        return None;
    }
    if disk_io(BLK_FLUSH, 0, 0).is_none() {
        return None;
    }
    // SAFETY: single server thread.
    let disk = unsafe { disk() };
    disk.log_pos = next;
    disk.hashes = hashes;
    disk.seq = generation;
    Some((generation, Some(log_pos)))
}

/// Commit and report the generation that reached the device.
fn durable_sync(tree: &[Node; MAX_NODES], level: u64) -> Option<u64> {
    // SAFETY: single server thread.
    if !unsafe { disk() }.active {
        return Some(0);
    }
    let committed = disk_commit(tree, level)?;
    let (sequence, log_position) = committed;
    if level != 0 {
        // SAFETY: single server thread; the tree just reached the device.
        unsafe { disk() }.dirty = false;
    }
    if level >= 2 {
        match log_position {
            Some(position) => println!("fs-durable: commit seq={} log={}", sequence, position),
            None => println!("fs-durable: commit seq={} checkpoint", sequence),
        }
    }
    Some(sequence)
}

/// Record that the live tree changed in a way a commit encodes. Only a durable
/// mount tracks it; a volatile mount has nothing to write.
fn mark_dirty() {
    // SAFETY: single server thread.
    let disk = unsafe { disk() };
    if disk.active {
        disk.dirty = true;
    }
}

/// Write a dirty tree back after the client has already received its reply.
/// The request loop calls this only after `IDLE_MS` with no control traffic, so
/// a burst of mutations coalesces into one commit and the writeback overlaps
/// the client. A failed commit keeps the dirty mark: the next explicit
/// `SYS_SYNC` retries it and reports `EIO` if the device is still failing.
fn background_commit() {
    // SAFETY: single server thread.
    if !unsafe { disk() }.active || !unsafe { disk() }.dirty {
        return;
    }
    // SAFETY: single server thread.
    let _ = durable_sync(unsafe { tree() }, 1);
}

fn write_name(entry: &mut Entry, name: &[u8]) {
    entry.name = [0; NAME_MAX];
    entry.name[..name.len()].copy_from_slice(name);
    entry.len = name.len() as u8;
}

fn same_name(entry: &Entry, name: &[u8]) -> bool {
    &entry.name[..entry.len as usize] == name
}

fn add_entry(node: usize, name: &[u8], child: usize) {
    // SAFETY: single server thread; the caller supplies a fresh entry index.
    let tree = unsafe { tree() };
    let index = tree[node].count;
    write_name(&mut tree[node].entries[index], name);
    tree[node].entries[index].node = child as u8;
    tree[node].count += 1;
}

fn set_file(node: usize, contents: &[u8], writable: bool) {
    // SAFETY: single server thread; the caller supplies a node index < 5.
    let tree = unsafe { tree() };
    tree[node].is_dir = false;
    tree[node].writable = writable;
    tree[node].named = true;
    tree[node].len = contents.len();
    tree[node].data[..contents.len()].copy_from_slice(contents);
}

fn set_dir(node: usize, writable: bool) {
    // SAFETY: single server thread.
    let tree = unsafe { tree() };
    tree[node].is_dir = true;
    tree[node].writable = writable;
    tree[node].named = true;
    tree[node].count = 0;
}

fn init_tree() {
    set_dir(0, false);
    set_file(1, b"hello from fs server\n", false);
    set_dir(2, false);
    set_file(3, b"xero filesystem server v2\n", false);
    set_dir(4, true);
    set_file(5, b"slow\n", false);
    add_entry(0, b"hello", 1);
    add_entry(0, b"docs", 2);
    add_entry(0, b"tmp", 4);
    add_entry(0, b"slow", 5);
    add_entry(2, b"readme", 3);
    // SAFETY: single server thread.
    unsafe {
        let descs = descs();
        for desc in descs.iter_mut() {
            *desc = EMPTY_DESC;
        }
    }
}

fn get_u16(base: *const u8, offset: usize) -> u16 {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { u16::from_le(core::ptr::read_volatile(base.add(offset) as *const u16)) }
}

fn get_u32(base: *const u8, offset: usize) -> u32 {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { u32::from_le(core::ptr::read_volatile(base.add(offset) as *const u32)) }
}

fn get_u64(base: *const u8, offset: usize) -> u64 {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { u64::from_le(core::ptr::read_volatile(base.add(offset) as *const u64)) }
}

fn put_u8(base: *mut u8, offset: usize, value: u8) {
    // SAFETY: `offset` is inside the slot.
    unsafe { core::ptr::write_volatile(base.add(offset), value) }
}

fn put_u16(base: *mut u8, offset: usize, value: u16) {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u16, value.to_le()) }
}

fn put_u32(base: *mut u8, offset: usize, value: u32) {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u32, value.to_le()) }
}

fn put_u64(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: header offsets are naturally aligned inside one slot.
    unsafe { core::ptr::write_volatile(base.add(offset) as *mut u64, value.to_le()) }
}

fn copy_from_slot(base: *const u8, offset: usize, out: &mut [u8]) {
    // SAFETY: the caller bounds `offset + out.len()` to one slot.
    unsafe {
        core::ptr::copy_nonoverlapping(base.add(offset), out.as_mut_ptr(), out.len());
    }
}

fn copy_to_slot(base: *mut u8, offset: usize, input: &[u8]) {
    // SAFETY: the caller bounds `offset + input.len()` to one slot.
    unsafe {
        core::ptr::copy_nonoverlapping(input.as_ptr(), base.add(offset), input.len());
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn reply_header(
    reply: *mut u8,
    status: i32,
    slot: usize,
    epoch: u64,
    request: u64,
    token: u64,
    arg0: u64,
    arg1: u64,
    len: usize,
) {
    put_u32(reply, 0, u32::from_le_bytes(*b"XFS1"));
    put_u16(reply, 4, PROTOCOL_VERSION as u16);
    put_u8(reply, 6, 1);
    put_u8(reply, 7, 0);
    put_u32(reply, 8, slot as u32);
    put_u32(reply, 12, status as u32);
    put_u64(reply, 16, epoch);
    put_u64(reply, 24, request);
    put_u64(reply, 32, token);
    put_u64(reply, 40, arg0);
    put_u64(reply, 48, arg1);
    put_u32(reply, 56, len as u32);
    put_u16(reply, 60, 0);
    put_u16(reply, 62, 0);
}

fn split_path(path: &[u8]) -> Option<([[u8; NAME_MAX]; MAX_ENTRIES], usize)> {
    let mut parts = [[0u8; NAME_MAX]; MAX_ENTRIES];
    let mut count = 0;
    let mut start = 0;
    if path.is_empty() || path.len() > MAX_PATH {
        return None;
    }
    for index in 0..=path.len() {
        if index == path.len() || path[index] == b'/' {
            let component = &path[start..index];
            start = index + 1;
            if component.is_empty() || component == b"." {
                continue;
            }
            if component == b".." || component.len() > NAME_MAX || count == MAX_ENTRIES {
                return None;
            }
            parts[count][..component.len()].copy_from_slice(component);
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    Some((parts, count))
}

fn component<'a>(parts: &'a [[u8; NAME_MAX]; MAX_ENTRIES], index: usize) -> &'a [u8] {
    let len = parts[index]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(NAME_MAX);
    &parts[index][..len]
}

fn lookup(tree: &[Node; MAX_NODES], dir: usize, name: &[u8]) -> Option<usize> {
    if !tree[dir].is_dir {
        return None;
    }
    tree[dir].entries[..tree[dir].count]
        .iter()
        .find(|entry| same_name(entry, name))
        .map(|entry| entry.node as usize)
}

fn resolve_from(
    tree: &[Node; MAX_NODES],
    start: usize,
    parts: &[[u8; NAME_MAX]; MAX_ENTRIES],
    count: usize,
) -> Option<usize> {
    let mut node = start;
    for index in 0..count {
        node = lookup(tree, node, component(parts, index))?;
    }
    Some(node)
}

/// True when no directory entry names this node and no open description holds
/// it, so the slot may be recycled.
fn node_free(node: &Node) -> bool {
    !node.named && node.refs == 0
}

/// Clear a node that is both unlinked and unreferenced. An unlinked node with a
/// live open description keeps its bytes until the last description closes.
/// The generation bump happens before the clear so a stale token cannot match
/// the recycled slot.
fn release_node(tree: &mut [Node; MAX_NODES], index: usize) {
    if index < MAX_NODES && node_free(&tree[index]) {
        let generation = tree[index].generation.wrapping_add(1);
        tree[index] = EMPTY_NODE;
        tree[index].generation = generation;
    }
}

fn alloc_desc(tree: &mut [Node; MAX_NODES], node: usize) -> Option<usize> {
    if node >= MAX_NODES || tree[node].refs == u8::MAX {
        return None;
    }
    // SAFETY: single server thread.
    let descs = unsafe { descs() };
    for (index, desc) in descs.iter_mut().enumerate() {
        if !desc.used {
            *desc = Desc {
                node: node as u8,
                offset: 0,
                used: true,
            };
            tree[node].refs += 1;
            return Some(index);
        }
    }
    None
}

fn desc_index(token: u64) -> Option<usize> {
    if token & DESC_TAG == 0 {
        return None;
    }
    let index = (token & !DESC_TAG) as usize;
    if index == 0 || index > MAX_DESCS {
        return None;
    }
    Some(index - 1)
}

/// Drop one open description and release the node it kept alive, if any.
fn release_desc(tree: &mut [Node; MAX_NODES], index: usize) -> bool {
    // SAFETY: single server thread.
    let descs = unsafe { descs() };
    if index >= descs.len() || !descs[index].used {
        return false;
    }
    let node = descs[index].node as usize;
    descs[index] = EMPTY_DESC;
    if node < MAX_NODES && tree[node].refs > 0 {
        tree[node].refs -= 1;
    }
    release_node(tree, node);
    true
}

/// Encode a directory token. The high 32 bits carry the node's generation, so
/// a handle to a removed directory cannot name a recycled slot.
fn node_token(tree: &[Node; MAX_NODES], node: usize) -> u64 {
    ((tree[node].generation as u64) << 32) | (node as u64 + 1)
}

/// Resolve a directory token and reject a wrong or stale generation.
fn dir_node(tree: &[Node; MAX_NODES], token: u64) -> Option<usize> {
    let node = ((token & 0xffff_ffff) as usize).checked_sub(1)?;
    if node >= MAX_NODES || !tree[node].is_dir {
        return None;
    }
    if (token >> 32) as u32 != tree[node].generation {
        return None;
    }
    Some(node)
}

fn desc_token(index: usize) -> u64 {
    DESC_TAG | (index as u64 + 1)
}

/// Dispatch one validated request. A read writes its payload directly into the
/// reply slot; the return value is `(status, arg0, arg1, payload_len)`.
fn dispatch(
    op: u8,
    token: u64,
    arg0: u64,
    arg1: u64,
    path: &[u8],
    data: &[u8],
    reply: *mut u8,
) -> (i32, u64, u64, usize) {
    // SAFETY: single server thread for the whole dispatch.
    let tree = unsafe { tree() };
    // Every operation that changes what a record encodes marks the tree for
    // background writeback. A request that fails early can leave a spurious
    // mark; the cost is one extra commit, never a late one. `OP_OPEN`
    // and `OP_SEEK` are absent because recovery resets open descriptions.
    if matches!(
        op,
        OP_WRITE | OP_WRITE_AT | OP_CREATE | OP_UNLINK | OP_CLOSE | OP_RENAME
    ) {
        mark_dirty();
    }
    match op {
        OP_OPEN => {
            let Some(dir) = dir_node(tree, token) else {
                return (EBADF, 0, 0, 0);
            };
            let Some((parts, count)) = split_path(path) else {
                return (EINVAL, 0, 0, 0);
            };
            let Some(target) = resolve_from(tree, dir, &parts, count) else {
                return (ENOENT, 0, 0, 0);
            };
            let write_requested = arg0 & 2 != 0;
            let read_requested = arg0 & 1 != 0;
            if (!read_requested && !write_requested) || target >= MAX_NODES {
                return (EINVAL, 0, 0, 0);
            }
            if tree[target].is_dir {
                return (0, node_token(tree, target), 1, 0);
            }
            if write_requested && !tree[target].writable {
                return (EACCES, 0, 0, 0);
            }
            match alloc_desc(tree, target) {
                Some(desc) => (0, desc_token(desc), 0, 0),
                None => (ENOMEM, 0, 0, 0),
            }
        }
        OP_READ => {
            let Some(index) = desc_index(token) else {
                return (EBADF, 0, 0, 0);
            };
            // SAFETY: single server thread.
            let desc = (unsafe { descs() })[index];
            if !desc.used || desc.node as usize >= MAX_NODES {
                return (EBADF, 0, 0, 0);
            }
            let node = &tree[desc.node as usize];
            if node.is_dir {
                return (EBADF, 0, 0, 0);
            }
            if desc.node as usize == SLOW_NODE && desc.offset == 0 {
                for _ in 0..SLOW_SPINS {
                    let _ = libxero::ping();
                }
            }
            let want = (arg0 as usize).min(node.len.saturating_sub(desc.offset));
            if want != 0 {
                copy_to_slot(reply, HEADER, &node.data[desc.offset..desc.offset + want]);
            }
            // SAFETY: single server thread.
            (unsafe { descs() })[index].offset += want;
            (0, want as u64, 0, want)
        }
        OP_READ_AT => {
            let Some(index) = desc_index(token) else {
                return (EBADF, 0, 0, 0);
            };
            // SAFETY: single server thread.
            let desc = (unsafe { descs() })[index];
            if !desc.used || desc.node as usize >= MAX_NODES {
                return (EBADF, 0, 0, 0);
            }
            let node = &tree[desc.node as usize];
            if node.is_dir {
                return (EBADF, 0, 0, 0);
            }
            let offset = if arg0 > usize::MAX as u64 {
                return (EINVAL, 0, 0, 0);
            } else {
                arg0 as usize
            };
            let want = (arg1 as usize).min(node.len.saturating_sub(offset));
            if want != 0 {
                copy_to_slot(reply, HEADER, &node.data[offset..offset + want]);
            }
            // Random access must not disturb the open description's cursor.
            (0, want as u64, 0, want)
        }
        OP_WRITE_AT => {
            let Some(index) = desc_index(token) else {
                return (EBADF, 0, 0, 0);
            };
            if data.len() > MAX_IO {
                return (EINVAL, 0, 0, 0);
            }
            // SAFETY: single server thread.
            let desc = (unsafe { descs() })[index];
            if !desc.used || desc.node as usize >= MAX_NODES {
                return (EBADF, 0, 0, 0);
            }
            let offset = if arg0 > usize::MAX as u64 {
                return (EINVAL, 0, 0, 0);
            } else {
                arg0 as usize
            };
            let node = &mut tree[desc.node as usize];
            if node.is_dir || !node.writable {
                return (EACCES, 0, 0, 0);
            }
            let Some(end) = offset.checked_add(data.len()) else {
                return (ENOMEM, 0, 0, 0);
            };
            if end > MAX_DATA {
                return (ENOMEM, 0, 0, 0);
            }
            node.data[offset..end].copy_from_slice(data);
            if end > node.len {
                node.len = end;
            }
            // `MAP_SHARED` writeback must not disturb a reader's cursor, so
            // unlike OP_WRITE this leaves `desc.offset` alone.
            (0, data.len() as u64, 0, 0)
        }
        OP_WRITE => {
            let Some(index) = desc_index(token) else {
                return (EBADF, 0, 0, 0);
            };
            if data.len() > MAX_IO {
                return (EINVAL, 0, 0, 0);
            }
            // SAFETY: single server thread.
            let desc = (unsafe { descs() })[index];
            if !desc.used || desc.node as usize >= MAX_NODES {
                return (EBADF, 0, 0, 0);
            }
            let node = &mut tree[desc.node as usize];
            if node.is_dir || !node.writable {
                return (EACCES, 0, 0, 0);
            }
            let Some(end) = desc.offset.checked_add(data.len()) else {
                return (ENOMEM, 0, 0, 0);
            };
            if end > MAX_DATA {
                return (ENOMEM, 0, 0, 0);
            }
            node.data[desc.offset..end].copy_from_slice(data);
            if end > node.len {
                node.len = end;
            }
            // SAFETY: single server thread.
            (unsafe { descs() })[index].offset = end;
            (0, data.len() as u64, 0, 0)
        }
        OP_SEEK => {
            let Some(index) = desc_index(token) else {
                return (EBADF, 0, 0, 0);
            };
            // SAFETY: single server thread.
            let desc = (unsafe { descs() })[index];
            if !desc.used || desc.node as usize >= MAX_NODES {
                return (EBADF, 0, 0, 0);
            }
            let node = &tree[desc.node as usize];
            let base = match arg1 {
                0 => 0i128,
                1 => desc.offset as i128,
                2 => node.len as i128,
                _ => return (EINVAL, 0, 0, 0),
            };
            let target = base + arg0 as i64 as i128;
            if target < 0 || target > MAX_DATA as i128 {
                return (EINVAL, 0, 0, 0);
            }
            // SAFETY: single server thread.
            (unsafe { descs() })[index].offset = target as usize;
            (0, target as u64, 0, 0)
        }
        OP_CREATE => {
            let Some(dir) = dir_node(tree, token) else {
                return (EBADF, 0, 0, 0);
            };
            // `arg1` bit 0 creates a directory. Reject undefined mode bits.
            if arg1 & !1 != 0 {
                return (EINVAL, 0, 0, 0);
            }
            let directory = arg1 & 1 != 0;
            if path.is_empty()
                || path.len() > NAME_MAX
                || path.contains(&b'/')
                || path == b"."
                || path == b".."
            {
                return (EINVAL, 0, 0, 0);
            }
            if !tree[dir].writable {
                return (EACCES, 0, 0, 0);
            }
            if tree[dir].count >= MAX_ENTRIES {
                return (ENOMEM, 0, 0, 0);
            }
            if tree[dir].entries[..tree[dir].count]
                .iter()
                .any(|entry| same_name(entry, path))
            {
                return (EEXIST, 0, 0, 0);
            }
            let child = (5..MAX_NODES).find(|&index| node_free(&tree[index]));
            let Some(child) = child else {
                return (ENOMEM, 0, 0, 0);
            };
            let generation = tree[child].generation;
            tree[child] = EMPTY_NODE;
            tree[child].generation = generation;
            tree[child].writable = true;
            tree[child].named = true;
            tree[child].is_dir = directory;
            let entry = tree[dir].count;
            write_name(&mut tree[dir].entries[entry], path);
            tree[dir].entries[entry].node = child as u8;
            tree[dir].count += 1;
            if directory {
                // A directory token is stateless, so no description is needed.
                return (0, node_token(tree, child), 1, 0);
            }
            match alloc_desc(tree, child) {
                Some(desc) => (0, desc_token(desc), 0, 0),
                None => {
                    tree[dir].count -= 1;
                    tree[child].named = false;
                    release_node(tree, child);
                    (ENOMEM, 0, 0, 0)
                }
            }
        }
        OP_UNLINK => {
            let Some(dir) = dir_node(tree, token) else {
                return (EBADF, 0, 0, 0);
            };
            if arg1 & !1 != 0 {
                return (EINVAL, 0, 0, 0);
            }
            let directory = arg1 & 1 != 0;
            if path.is_empty() || path.len() > NAME_MAX {
                return (EINVAL, 0, 0, 0);
            }
            if !tree[dir].writable {
                return (EACCES, 0, 0, 0);
            }
            let Some(index) = tree[dir].entries[..tree[dir].count]
                .iter()
                .position(|entry| same_name(entry, path))
            else {
                return (ENOENT, 0, 0, 0);
            };
            let child = tree[dir].entries[index].node as usize;
            if child >= MAX_NODES || tree[child].is_dir != directory {
                return (EACCES, 0, 0, 0);
            }
            if directory && tree[child].count != 0 {
                // Recursive removal needs a policy the backend does not have.
                return (EACCES, 0, 0, 0);
            }
            for slot in index..tree[dir].count - 1 {
                tree[dir].entries[slot] = tree[dir].entries[slot + 1];
            }
            tree[dir].count -= 1;
            tree[child].named = false;
            release_node(tree, child);
            (0, 0, 0, 0)
        }
        OP_RENAME => {
            let Some(source) = dir_node(tree, token) else {
                return (EBADF, 0, 0, 0);
            };
            let Some(dest) = dir_node(tree, arg0) else {
                return (EBADF, 0, 0, 0);
            };
            if path.is_empty()
                || path.len() > NAME_MAX
                || path.contains(&b'/')
                || path == b"."
                || path == b".."
                || data.is_empty()
                || data.len() > NAME_MAX
                || data.contains(&b'/')
                || data == b"."
                || data == b".."
            {
                return (EINVAL, 0, 0, 0);
            }
            if !tree[source].is_dir
                || !tree[dest].is_dir
                || !tree[source].writable
                || !tree[dest].writable
            {
                return (EACCES, 0, 0, 0);
            }
            let Some(source_index) = tree[source].entries[..tree[source].count]
                .iter()
                .position(|entry| same_name(entry, path))
            else {
                return (ENOENT, 0, 0, 0);
            };
            let node = tree[source].entries[source_index].node as usize;
            if node >= MAX_NODES || tree[node].is_dir {
                return (EACCES, 0, 0, 0);
            }
            if source == dest && path == data {
                return (0, 0, 0, 0);
            }
            let existing = tree[dest].entries[..tree[dest].count]
                .iter()
                .position(|entry| same_name(entry, data));
            if let Some(index) = existing {
                let target = tree[dest].entries[index].node as usize;
                if target >= MAX_NODES || tree[target].is_dir {
                    return (EACCES, 0, 0, 0);
                }
                if source == dest && index == source_index {
                    return (0, 0, 0, 0);
                }
            } else if tree[dest].count >= MAX_ENTRIES {
                return (ENOMEM, 0, 0, 0);
            }

            if source == dest {
                let mut src = source_index;
                if let Some(index) = existing {
                    if index == source_index {
                        return (0, 0, 0, 0);
                    }
                    let target = tree[dest].entries[index].node as usize;
                    for slot in index..tree[dest].count - 1 {
                        tree[dest].entries[slot] = tree[dest].entries[slot + 1];
                    }
                    tree[dest].count -= 1;
                    if index < src {
                        src -= 1;
                    }
                    tree[target].named = false;
                    release_node(tree, target);
                }
                write_name(&mut tree[dest].entries[src], data);
            } else {
                for slot in source_index..tree[source].count - 1 {
                    tree[source].entries[slot] = tree[source].entries[slot + 1];
                }
                tree[source].count -= 1;
                if let Some(index) = existing {
                    let target = tree[dest].entries[index].node as usize;
                    for slot in index..tree[dest].count - 1 {
                        tree[dest].entries[slot] = tree[dest].entries[slot + 1];
                    }
                    tree[dest].count -= 1;
                    tree[target].named = false;
                    release_node(tree, target);
                }
                let entry = tree[dest].count;
                write_name(&mut tree[dest].entries[entry], data);
                tree[dest].entries[entry].node = node as u8;
                tree[dest].count += 1;
            }
            (0, 0, 0, 0)
        }
        OP_STAT => {
            let target = if path.is_empty() {
                if let Some(index) = desc_index(token) {
                    // SAFETY: single server thread.
                    let desc = (unsafe { descs() })[index];
                    if !desc.used || desc.node as usize >= MAX_NODES {
                        return (EBADF, 0, 0, 0);
                    }
                    desc.node as usize
                } else {
                    match dir_node(tree, token) {
                        Some(node) => node,
                        None => return (EBADF, 0, 0, 0),
                    }
                }
            } else {
                let Some(dir) = dir_node(tree, token) else {
                    return (EBADF, 0, 0, 0);
                };
                let Some((parts, count)) = split_path(path) else {
                    return (EINVAL, 0, 0, 0);
                };
                let Some(target) = resolve_from(tree, dir, &parts, count) else {
                    return (ENOENT, 0, 0, 0);
                };
                target
            };
            let node = &tree[target];
            let mut meta = [0u8; STAT_WIRE];
            let size = if node.is_dir { 0 } else { node.len as u64 };
            let children = if node.is_dir { node.count as u64 } else { 0 };
            meta[0..8].copy_from_slice(&size.to_le_bytes());
            meta[8..16].copy_from_slice(&(node.is_dir as u64).to_le_bytes());
            meta[16..24].copy_from_slice(&(node.writable as u64).to_le_bytes());
            meta[24..32].copy_from_slice(&children.to_le_bytes());
            copy_to_slot(reply, HEADER, &meta);
            (0, 0, 0, STAT_WIRE)
        }
        OP_ENUMERATE => {
            let Some(dir) = dir_node(tree, token) else {
                return (EBADF, 0, 0, 0);
            };
            let cursor = arg0 as usize;
            if cursor > tree[dir].count {
                return (EINVAL, 0, 0, 0);
            }
            let room = MAX_INLINE / ENTRY_WIRE;
            let want = (arg1 as usize)
                .min(tree[dir].count - cursor)
                .min(room);
            for index in 0..want {
                let entry = tree[dir].entries[cursor + index];
                let child = entry.node as usize;
                let is_dir = child < MAX_NODES && tree[child].is_dir;
                let mut record = [0u8; ENTRY_WIRE];
                record[0..8].copy_from_slice(&(is_dir as u64).to_le_bytes());
                record[8..16].copy_from_slice(&(entry.len as u64).to_le_bytes());
                record[16..16 + NAME_MAX].copy_from_slice(&entry.name);
                copy_to_slot(reply, HEADER + index * ENTRY_WIRE, &record);
            }
            (0, (cursor + want) as u64, 0, want * ENTRY_WIRE)
        }
        OP_SYNC => {
            if arg0 > 2 {
                return (EINVAL, 0, 0, 0);
            }
            let live = if let Some(index) = desc_index(token) {
                // SAFETY: single server thread.
                (unsafe { descs() })[index].used
            } else {
                dir_node(tree, token).is_some()
            };
            if live {
                // A volatile mount keeps sequence zero; a durable mount
                // publishes the generation that reached the disk.
                match durable_sync(tree, arg0) {
                    Some(sequence) => (0, sequence, 0, 0),
                    None => (EIO, 0, 0, 0),
                }
            } else {
                (EBADF, 0, 0, 0)
            }
        }
        OP_CLOSE => {
            if let Some(index) = desc_index(token) {
                if release_desc(tree, index) {
                    (0, 0, 0, 0)
                } else {
                    (EBADF, 0, 0, 0)
                }
            } else {
                (EBADF, 0, 0, 0)
            }
        }
        _ => (EINVAL, 0, 0, 0),
    }
}

fn serve_request(server: &Server, request_id: u64, request_base: *const u8, reply_base: *mut u8) {
    // The notification carries the request ID but not the slot, and page zero
    // of the object is the control page rather than a request header. Find the
    // slot by request ID so a sibling attachment or a reused slot can never
    // make the server answer a stale record.
    let mut found = None;
    for candidate in 0..SLOTS {
        let req = unsafe { request_base.add((candidate + 1) * SLOT) };
        if get_u32(req, 0) == u32::from_le_bytes(*b"XFS1")
            && get_u16(req, 4) == PROTOCOL_VERSION as u16
            && unsafe { core::ptr::read_volatile(req.add(6)) } == 0
            && get_u64(req, 16) == server.epoch
            && get_u64(req, 24) == request_id
        {
            found = Some(candidate);
            break;
        }
    }
    let Some(slot) = found else {
        println!("fs-server: request {} has no live slot", request_id);
        return;
    };
    let req = unsafe { request_base.add((slot + 1) * SLOT) };
    let reply = unsafe { reply_base.add((slot + 1) * SLOT) };
    let epoch = get_u64(req, 16);
    let token = get_u64(req, 32);
    let arg0 = get_u64(req, 40);
    let arg1 = get_u64(req, 48);
    let payload_len = get_u32(req, 56) as usize;
    let path_len = get_u16(req, 60) as usize;
    let op = unsafe { core::ptr::read_volatile(req.add(7)) };

    if epoch != server.epoch
        || payload_len > MAX_INLINE
        || path_len > payload_len
        || path_len > MAX_PATH
    {
        reply_header(reply, ESTALE, slot, server.epoch, request_id, token, 0, 0, 0);
        return;
    }

    // The request and reply occupy the same slot index in their own objects.
    let mut path = [0u8; MAX_PATH];
    copy_from_slot(req, HEADER, &mut path[..path_len]);
    let data_len = payload_len - path_len;
    if data_len > MAX_IO {
        reply_header(reply, EINVAL, slot, server.epoch, request_id, token, 0, 0, 0);
        return;
    }
    let mut data = [0u8; MAX_IO];
    if data_len != 0 {
        copy_from_slot(req, HEADER + path_len, &mut data[..data_len]);
    }

    let (status, arg0_out, arg1_out, out_len) = dispatch(
        op,
        token,
        arg0,
        arg1,
        &path[..path_len],
        &data[..data_len],
        reply,
    );
    reply_header(
        reply,
        status,
        slot,
        server.epoch,
        request_id,
        token,
        arg0_out,
        arg1_out,
        out_len,
    );
}

fn start(boot: &BootInfo) -> i32 {
    let Some(bootstrap) = boot.handle(0) else {
        return 1;
    };
    // The bootstrap endpoint carries two control endpoints. The kernel owns
    // the receive side of `control_in` and the send side of `control_out`, so
    // each message queue has exactly one consumer.
    let message = match recv(bootstrap, 60_000) {
        Ok(message) => message,
        Err(_) => return 2,
    };
    if message.words[0] != TAG_MOUNT_INIT || message.cap == 0 {
        return 3;
    }
    let server = Server {
        mount_id: message.words[1],
        epoch: message.words[2],
    };
    if message.words[3] != PROTOCOL_VERSION {
        return 4;
    }
    let control_in = message.cap;
    let message = match recv(bootstrap, 60_000) {
        Ok(message) => message,
        Err(_) => return 11,
    };
    if message.words[0] != TAG_MOUNT_REPLY_CAP || message.cap == 0 {
        return 12;
    }
    if message.words[1] != server.mount_id
        || message.words[2] != server.epoch
        || message.words[3] != PROTOCOL_VERSION
    {
        return 13;
    }
    let control_out = message.cap;
    let _ = close(bootstrap);

    // Recover durable storage before publishing MOUNT_READY. A mount whose
    // image cannot be read is still usable, but it starts from the seed tree
    // at sequence zero rather than pretending old data survived.
    if disk_open(boot) {
        match disk_recover() {
            Some(sequence) => println!("fs-durable: recovered seq={}", sequence),
            None => {
                init_tree();
                println!("fs-durable: fresh");
            }
        }
    } else {
        init_tree();
    }

    if send(
        control_out,
        [TAG_MOUNT_READY, server.mount_id, server.epoch, 1],
        5_000,
    )
    .is_err()
    {
        return 5;
    }
    serve(&server, control_in, control_out)
}

/// One live attachment's mapped ring pair and the capability handles it was
/// given. The kernel normally revokes those lineages on detach; when it leaves
/// them alive because a queued request still needs the mapping, this server
/// unmaps and closes them itself in the detach branch.
#[derive(Clone, Copy)]
struct Attach {
    id: u64,
    used: bool,
    request_cap: u64,
    reply_cap: u64,
    lifetime_cap: u64,
}

const FREE_ATTACH: Attach = Attach {
    id: 0,
    used: false,
    request_cap: 0,
    reply_cap: 0,
    lifetime_cap: 0,
};

fn attach_index(attachments: &[Attach; MAX_ATTACH], id: u64) -> Option<usize> {
    attachments
        .iter()
        .position(|attachment| attachment.used && attachment.id == id)
}

fn attach_slot(attachments: &mut [Attach; MAX_ATTACH], id: u64) -> Option<usize> {
    if let Some(index) = attach_index(attachments, id) {
        return Some(index);
    }
    let index = attachments.iter().position(|attachment| !attachment.used)?;
    attachments[index] = FREE_ATTACH;
    attachments[index].id = id;
    attachments[index].used = true;
    Some(index)
}

fn request_base(index: usize) -> u64 {
    (REQ_BASE + index * RING_STRIDE) as u64
}

fn reply_base(index: usize) -> u64 {
    (RPY_BASE + index * RING_STRIDE) as u64
}

fn serve(server: &Server, control_in: u64, control_out: u64) -> i32 {
    let mut attachments = [FREE_ATTACH; MAX_ATTACH];
    // The kernel serializes attach handshakes per mount, so one pending ID is
    // enough to answer the ATTACH_PARENT that follows ATTACH_INIT.
    let mut pending = 0u64;
    loop {
        let message = match recv(control_in, IDLE_MS) {
            Ok(message) => message,
            // No control traffic: flush a dirty tree while the client runs.
            Err(code) if code == ETIMEDOUT => {
                background_commit();
                continue;
            }
            // Revocation makes the endpoint unusable; a finished mount is a
            // clean shutdown, not a fault.
            Err(_) => return 0,
        };
        match message.words[0] {
            TAG_CAP_REQUEST => {
                if message.words[2] != server.mount_id || message.words[3] != server.epoch {
                    return 8;
                }
                let id = message.words[1];
                let Some(index) = attach_slot(&mut attachments, id) else {
                    println!("fs-server: attachment table full");
                    return 6;
                };
                if let Err(code) = map(message.cap, request_base(index), false, false) {
                    println!("fs-server: map request {}", code);
                    return 6;
                }
                attachments[index].request_cap = message.cap;
            }
            TAG_CAP_REPLY => {
                let Some(index) = attach_index(&attachments, message.words[1]) else {
                    return 7;
                };
                if let Err(code) = map(message.cap, reply_base(index), true, false) {
                    println!("fs-server: map reply {}", code);
                    return 7;
                }
                attachments[index].reply_cap = message.cap;
            }
            TAG_CAP_LIFETIME => {
                let Some(index) = attach_index(&attachments, message.words[1]) else {
                    return 8;
                };
                attachments[index].lifetime_cap = message.cap;
            }
            TAG_ATTACH_INIT => {
                if message.words[2] != server.mount_id || message.words[3] != server.epoch {
                    return 8;
                }
                if attach_index(&attachments, message.words[1]).is_none() {
                    return 8;
                }
                pending = message.words[1];
            }
            TAG_ATTACH_PARENT => {
                // The parent token selects the subtree. It is a server-owned
                // name hint: the kernel already checked the rights the client
                // opened through, and the server cannot widen them.
                if pending == 0 {
                    return 9;
                }
                if send(
                    control_out,
                    [TAG_ATTACH_READY, pending, server.mount_id, server.epoch],
                    5_000,
                )
                .is_err()
                {
                    return 9;
                }
                pending = 0;
            }
            TAG_REQUEST => {
                let id = message.words[1];
                if message.words[3] != server.epoch {
                    continue;
                }
                let Some(index) = attach_index(&attachments, id) else {
                    // A request whose attachment already detached is not an
                    // authority grant; drop it without a reply.
                    continue;
                };
                let request = message.words[2];
                serve_request(
                    server,
                    request,
                    request_base(index) as *const u8,
                    reply_base(index) as *mut u8,
                );
                if send(
                    control_out,
                    [TAG_REPLY, id, request, server.epoch],
                    5_000,
                )
                .is_err()
                {
                    return 10;
                }
            }
            TAG_DETACH => {
                // Only this attachment goes away. When a request was still
                // queued, the kernel left the mapping alive for us; unmap it
                // and drop the capability handles after the queue has drained.
                // If the kernel already revoked the lineage, both calls fail
                // harmlessly. The slot can then be reused by a later attach.
                if let Some(index) = attach_index(&attachments, message.words[1]) {
                    let attachment = attachments[index];
                    let _ = unmap(request_base(index), RING_PAGES as u64);
                    let _ = unmap(reply_base(index), RING_PAGES as u64);
                    if attachment.request_cap != 0 {
                        let _ = close(attachment.request_cap);
                    }
                    if attachment.reply_cap != 0 {
                        let _ = close(attachment.reply_cap);
                    }
                    if attachment.lifetime_cap != 0 {
                        let _ = close(attachment.lifetime_cap);
                    }
                    attachments[index] = FREE_ATTACH;
                }
            }
            _ => {}
        }
    }
}

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    println!("fs-server: starting");
    let code = start(boot);
    if code != 0 {
        println!("fs-server: failed {}", code);
    }
    exit(code)
}
