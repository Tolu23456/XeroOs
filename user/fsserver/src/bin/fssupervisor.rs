//! T6 filesystem supervisor.
//!
//! The kernel execs this image in the `init` domain after the ring-3 init probe
//! finishes, so the single boot `FsManager` capability is still in the handle
//! table. The kernel also prepared three server processes, each with a private
//! bootstrap endpoint. This supervisor drives the authority handshakes and the
//! positive path only through syscalls; it never sees the server's rings.
//!
//! Handle order from the kernel: manager, (bootstrap, process) for mount A,
//! mount B, and the restarted mount A, then the in-flight client's endpoint,
//! process, and job.

#![no_std]
#![no_main]

use libxero::{
    attenuate, bind, close, create, enumerate, exit, file_write, fs_attach, fs_mount, job_kill,
    map, mkdir, mmap, munmap, namespace_create, open, ping, println, read, recv, rename, revoke,
    rights, rmdir, seek, send_cap, spawn_fds, stat, sync, unlink, wait, BootInfo, DirEntry, EACCES,
    ENOENT, ESTALE, EINVAL, MMAP_EXEC, MMAP_SHARED, MMAP_WRITE,
};

const MODE_CREATE: u64 = 0;
const MODE_RESTART: u64 = 1;
const READ: u64 = 1;
const WRITE: u64 = 2;
const READ_WRITE: u64 = READ | WRITE;
const TIMEOUT_MS: u64 = 5_000;

const HELLO: &[u8] = b"hello from fs server\n";
const README: &[u8] = b"xero filesystem server v2\n";
const DURABLE: &[u8] = b"durable across restart\n";
/// Written on the first boot and deliberately never synced. The server's
/// background writeback must commit it before the reboot.
const LAZY: &[u8] = b"lazy across reboot\n";
/// Initial contents of the `MAP_SHARED` probe file, and the in-place update the
/// mapping writes back at `munmap`.
const SHARED_INITIAL: &[u8] = b"shared-mapping-v1\n";
const SHARED_UPDATED: &[u8] = b"Xhared-mapping-v1\n";
const TAG_ABOUT_TO_READ: u64 = 0x534C4F57;
/// Kernel round trips burned between the client's report and the kill, so the
/// child reaches its slow read before the job dies. The server's stall is much
/// longer than this delay.
const KILL_DELAY_PINGS: usize = 2_000;
/// Status the kernel records when a job kill stops a process.
const KILLED_STATUS: u64 = 0x4B11_0000;
/// Where the supervisor maps the fsreader ELF the kernel handed it.
const READER_IMAGE_BASE: u64 = 0x5000_0000;

struct Handles {
    manager: u64,
    bootstrap_a: u64,
    server_a: u64,
    bootstrap_b: u64,
    server_b: u64,
    bootstrap_c: u64,
    server_c: u64,
    client_endpoint: u64,
    client_process: u64,
    client_job: u64,
    reader_image: u64,
}

fn parse_length(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0usize;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as usize)?;
    }
    Some(value)
}

fn read_exact(dir: u64, path: &[u8], expected: &[u8]) -> bool {
    let handle = match open(dir, path, READ) {
        Ok(handle) => handle,
        Err(code) => {
            println!("fs-mount: read_exact open code={}", code);
            return false;
        }
    };
    let ok = read_exact_handle(handle, expected);
    let _ = close(handle);
    ok
}

fn read_exact_handle(handle: u64, expected: &[u8]) -> bool {
    let mut buffer = [0u8; 64];
    match read(handle, &mut buffer) {
        Ok(count) if count == expected.len() && &buffer[..count] == expected => true,
        Ok(count) => {
            println!("fs-mount: read_exact short count={}", count);
            false
        }
        Err(code) => {
            println!("fs-mount: read_exact read code={}", code);
            false
        }
    }
}

fn fail(step: &str) -> i32 {
    println!("fs-mount: FAIL {}", step);
    1
}

fn fail_code(step: &str, code: i64) -> i32 {
    println!("fs-mount: FAIL {} code={}", step, code);
    1
}

fn run(boot: &BootInfo) -> i32 {
    let Some(manager) = boot.handle(0) else {
        return fail("no manager handle");
    };
    let Some(bootstrap_a) = boot.handle(1) else {
        return fail("no bootstrap A");
    };
    let Some(server_a) = boot.handle(2) else {
        return fail("no server A");
    };
    let Some(bootstrap_b) = boot.handle(3) else {
        return fail("no bootstrap B");
    };
    let Some(server_b) = boot.handle(4) else {
        return fail("no server B");
    };
    let Some(bootstrap_c) = boot.handle(5) else {
        return fail("no bootstrap C");
    };
    let Some(server_c) = boot.handle(6) else {
        return fail("no server C");
    };
    let Some(client_endpoint) = boot.handle(7) else {
        return fail("no client endpoint");
    };
    let Some(client_process) = boot.handle(8) else {
        return fail("no client process");
    };
    let Some(client_job) = boot.handle(9) else {
        return fail("no client job");
    };
    let Some(reader_image) = boot.handle(10) else {
        return fail("no reader image");
    };
    let handles = Handles {
        manager,
        bootstrap_a,
        server_a,
        bootstrap_b,
        server_b,
        bootstrap_c,
        server_c,
        client_endpoint,
        client_process,
        client_job,
        reader_image,
    };

    // Mount A: create, attach, read the read-only tree, then write through the
    // writable directory.
    let mount_a = match fs_mount(
        MODE_CREATE,
        handles.manager,
        0,
        handles.server_a,
        handles.bootstrap_a,
        TIMEOUT_MS,
    ) {
        Ok(handle) => handle,
        Err(code) => return fail_code("create A", code),
    };
    println!("fs-mount: created mount=A epoch=1");

    let client_a = match fs_attach(mount_a, TIMEOUT_MS) {
        Ok(handle) => handle,
        Err(code) => return fail_code("attach A", code),
    };
    println!("fs-mount: attached client=A");

    // A second attachment on the same mount gets its own ring pair. Both read
    // independently; revoking and detaching one must leave the other usable.
    let client_a2 = match fs_attach(mount_a, TIMEOUT_MS) {
        Ok(handle) => handle,
        Err(code) => return fail_code("attach A second", code),
    };
    if !read_exact(client_a, b"hello", HELLO) {
        return fail("read hello on first attachment");
    }
    if !read_exact(client_a2, b"hello", HELLO) {
        return fail("read hello on second attachment");
    }
    if revoke(client_a2).is_err() {
        return fail("revoke second attachment");
    }
    match open(client_a2, b"hello", READ) {
        Err(code) if code == EACCES => {}
        _ => return fail("second attachment still usable after revoke"),
    }
    let _ = close(client_a2);
    if !read_exact(client_a, b"hello", HELLO) {
        return fail("first attachment after sibling detach");
    }
    println!("fs-mount: multi-attach ok");

    // A boot against a disk that already holds a snapshot recovers the tree
    // instead of seeding it. `tmp/durable` is the signal: the fresh path never
    // creates it before the commit, and recovery never runs the seed. Verify
    // the snapshot without replaying the mutating phases, whose names already
    // exist in the recovered tree.
    match open(client_a, b"tmp/durable", READ) {
        Ok(durable) => {
            let mut buffer = [0u8; 32];
            let contents = match read(durable, &mut buffer) {
                Ok(count) if count == DURABLE.len() && &buffer[..count] == DURABLE => true,
                _ => false,
            };
            let _ = close(durable);
            if !contents {
                return fail("reboot durable contents");
            }
            if !read_exact(client_a, b"hello", HELLO) {
                return fail("reboot hello");
            }
            if !read_exact(client_a, b"docs/readme", README) {
                return fail("reboot readme");
            }
            // Nothing synced `tmp/lazy`: only the server's idle writeback can
            // have reached the disk between the first and second boot.
            if !read_exact(client_a, b"tmp/lazy", LAZY) {
                return fail("reboot lazy writeback");
            }
            println!("fs-reboot: unsynced write survived");
            // `tmp/shared` only held SHARED_UPDATED because `SYS_UNMAP` wrote the
            // shared mapping back before the first boot's sync committed it.
            if !read_exact(client_a, b"tmp/shared", SHARED_UPDATED) {
                return fail("reboot shared writeback");
            }
            println!("fs-reboot: shared writeback survived");
            // The snapshot is also the namespace commit point: `phasec` was
            // renamed to `phasec2` and that name unlinked before the commit, so
            // recovery must not resurrect either one.
            match open(client_a, b"tmp/phasec2", READ) {
                Err(code) if code == ENOENT => {}
                _ => return fail("reboot resurrected unlinked name"),
            }
            // A recovered mount can still commit; the generation must advance
            // past the one the previous boot published.
            let sequence = match sync(client_a, 2) {
                Ok(sequence) if sequence > 0 => sequence,
                Ok(sequence) => return fail_code("reboot sequence", sequence as i64),
                Err(code) => return fail_code("reboot sync", code),
            };
            println!("fs-reboot: recommitted seq={}", sequence);
            println!("fs-reboot: ok (durable tree survived a reboot)");
            return 0;
        }
        Err(code) if code == ENOENT => {}
        Err(code) => return fail_code("durable probe", code),
    }

    // Server-backed `SYS_MMAP`: the wire READ_AT operation must copy the bytes
    // without moving the open description's cursor, and a private mapping must
    // not write back through the server.
    let Ok(map_file) = open(client_a, b"hello", READ) else {
        return fail("mmap open hello");
    };
    let mapped = match mmap(map_file, 0, 64, 0, 0) {
        Ok(base) => base,
        Err(code) => return fail_code("mmap hello", code),
    };
    // SAFETY: the kernel installed a readable one-page private mapping at
    // `mapped` and `HELLO.len() < 64`.
    let mapped_bytes = unsafe { core::slice::from_raw_parts(mapped as *const u8, HELLO.len()) };
    if mapped_bytes != HELLO {
        return fail("mmap contents");
    }
    // SAFETY: the same mapping covers the rest of the 64-byte request; the
    // kernel zero-filled past EOF.
    let tail = unsafe {
        core::slice::from_raw_parts((mapped + HELLO.len()) as *const u8, 64 - HELLO.len())
    };
    if tail.iter().any(|&byte| byte != 0) {
        return fail("mmap zero fill");
    }
    let mut cursor = [0u8; 32];
    match read(map_file, &mut cursor) {
        Ok(count) if count == HELLO.len() && &cursor[..count] == HELLO => {}
        _ => return fail("mmap moved the server cursor"),
    }
    if munmap(mapped, 1).is_err() {
        return fail("munmap hello");
    }

    let writable = match mmap(map_file, 0, HELLO.len(), MMAP_WRITE, 0) {
        Ok(base) => base,
        Err(code) => return fail_code("mmap hello writable", code),
    };
    // SAFETY: the mapping is writable for HELLO.len() bytes.
    unsafe {
        *(writable as *mut u8) = b'X';
    }
    if munmap(writable, 1).is_err() {
        return fail("munmap writable hello");
    }
    if seek(map_file, 0, 0).is_err() || !read_exact_handle(map_file, HELLO) {
        return fail("mmap wrote through to the server");
    }
    let _ = close(map_file);
    println!("fs-mmap: ok (server-backed private copy)");

    // `MAP_SHARED` is writeback, not coherence: the mapping is still a private
    // copy, but `SYS_UNMAP` copies the mapped prefix back through the file
    // description. The kernel requires `WRITE` on the handle, so the file is
    // created (read-write) rather than reopened read-only.
    let Ok(shared_dir) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("shared open tmp");
    };
    let Ok(shared) = create(shared_dir, b"shared") else {
        return fail("shared create");
    };
    if file_write(shared, SHARED_INITIAL).is_err() {
        return fail("shared write");
    }
    let shared_map = match mmap(
        shared,
        0,
        SHARED_INITIAL.len(),
        MMAP_SHARED | MMAP_WRITE,
        0,
    ) {
        Ok(base) => base,
        Err(code) => return fail_code("shared mmap", code),
    };
    // SAFETY: the mapping is writable over `SHARED_INITIAL.len()` bytes.
    unsafe {
        *(shared_map as *mut u8) = b'X';
    }
    // Nothing has been written back while the mapping is live.
    if seek(shared, 0, 0).is_err() || !read_exact_handle(shared, SHARED_INITIAL) {
        return fail("shared wrote through before unmap");
    }
    if munmap(shared_map, 1).is_err() {
        return fail("shared munmap");
    }
    // The unmap copied the range back without moving the description cursor on
    // any other request, and the file now holds the mapped bytes.
    if seek(shared, 0, 0).is_err() || !read_exact_handle(shared, SHARED_UPDATED) {
        return fail("shared writeback");
    }
    // Shared without write is contradictory; the kernel refuses it before it
    // allocates any frame.
    match mmap(shared, 0, SHARED_UPDATED.len(), MMAP_SHARED, 0) {
        Err(code) if code == EINVAL => {}
        _ => return fail("shared without write"),
    }
    // A read-only description never gains the WRITE right, so a shared request
    // against it is refused even though the node itself is writable.
    let Ok(shared_ro) = open(client_a, b"tmp/shared", READ) else {
        return fail("shared reopen read-only");
    };
    match mmap(
        shared_ro,
        0,
        SHARED_UPDATED.len(),
        MMAP_SHARED | MMAP_WRITE,
        0,
    ) {
        Err(code) if code == EACCES => {}
        _ => return fail("shared read-only handle"),
    }
    let _ = close(shared_ro);
    let _ = close(shared);
    let _ = close(shared_dir);
    println!("fs-mmap: ok (shared writeback at unmap)");

    // An executable mapping is the same copy installed without `NX`. The stub
    // below is `mov eax, 42; ret`, so calling it proves the page is executable
    // and not merely readable. W^X is enforced at the flag word: exec cannot be
    // combined with write or with shared writeback.
    const CODE: &[u8] = &[0xB8, 42, 0, 0, 0, 0xC3];
    let Ok(code_dir) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("exec open tmp");
    };
    let Ok(code) = create(code_dir, b"code") else {
        return fail("exec create");
    };
    if file_write(code, CODE).is_err() {
        return fail("exec write");
    }
    let code_map = match mmap(code, 0, CODE.len(), MMAP_EXEC, 0) {
        Ok(base) => base,
        Err(code) => return fail_code("exec mmap", code),
    };
    // SAFETY: the kernel installed a one-page readable copy of `CODE` at a
    // page-aligned address.
    let stub_bytes = unsafe { core::slice::from_raw_parts(code_map as *const u8, CODE.len()) };
    if stub_bytes != CODE {
        return fail("exec mapping contents");
    }
    // SAFETY: the kernel cleared NX for this mapping and the bytes are exactly
    // the `mov eax, 42; ret` stub just checked. CPUID serializes the
    // instruction fetch after the kernel wrote the code through the direct map,
    // and the stub obeys the C calling convention this image already uses.
    let answer = unsafe {
        core::arch::x86_64::__cpuid(0);
        let stub: extern "C" fn() -> u64 = core::mem::transmute(code_map);
        stub()
    };
    if answer != 42 {
        return fail_code("exec mapping call", answer as i64);
    }
    if munmap(code_map, 1).is_err() {
        return fail("exec munmap");
    }
    match mmap(code, 0, CODE.len(), MMAP_EXEC | MMAP_WRITE, 0) {
        Err(code) if code == EINVAL => {}
        _ => return fail("exec plus write"),
    }
    match mmap(
        code,
        0,
        CODE.len(),
        MMAP_EXEC | MMAP_SHARED | MMAP_WRITE,
        0,
    ) {
        Err(code) if code == EINVAL => {}
        _ => return fail("exec plus shared"),
    }
    let _ = close(code);
    let _ = close(code_dir);
    println!("fs-mmap: ok (executable copy, W^X)");

    if !read_exact(client_a, b"hello", HELLO) {
        return fail("read hello");
    }
    if !read_exact(client_a, b"docs/readme", README) {
        return fail("read docs/readme");
    }

    let Ok(tmp) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("open tmp");
    };
    let Ok(note) = create(tmp, b"note") else {
        return fail("create note");
    };
    if file_write(note, b"xero").is_err() {
        return fail("write note");
    }
    if seek(note, 0, 0).is_err() {
        return fail("seek note");
    }
    let mut buffer = [0u8; 8];
    match read(note, &mut buffer) {
        Ok(4) if &buffer[..4] == b"xero" => {}
        _ => return fail("read back note"),
    }
    if unlink(tmp, b"note").is_err() {
        return fail("unlink note");
    }
    let _ = close(note);
    let _ = close(tmp);
    println!("fs-mount: read-write ok");

    // Phase C over the server proxy: stat, rename, enumerate, and sync go
    // through the rings rather than the kernel tmpfs.
    let Ok(phasec_dir) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("phasec open tmp");
    };
    let Ok(phasec) = create(phasec_dir, b"phasec") else {
        return fail("phasec create");
    };
    if file_write(phasec, b"abc").is_err() {
        return fail("phasec write");
    }
    match stat(phasec, b"") {
        Ok(info) if info.size == 3 && !info.is_dir() && info.writable() => {}
        _ => return fail("phasec stat handle"),
    }
    if rename(phasec_dir, b"phasec", phasec_dir, b"phasec2").is_err() {
        return fail("phasec rename");
    }
    match stat(phasec_dir, b"phasec") {
        Err(code) if code == ENOENT => {}
        _ => return fail("phasec old name"),
    }
    match stat(phasec_dir, b"phasec2") {
        Ok(info) if info.size == 3 && !info.is_dir() => {}
        _ => return fail("phasec new name"),
    }
    let mut cursor = 0u64;
    let mut found = false;
    loop {
        let mut entries = [DirEntry::empty(); 8];
        let count = match enumerate(phasec_dir, cursor, &mut entries) {
            Ok(count) => count,
            Err(_) => return fail("phasec enumerate"),
        };
        if count == 0 {
            break;
        }
        for entry in &entries[..count] {
            if entry.name() == b"phasec2" && entry.is_dir == 0 {
                found = true;
            }
        }
        cursor += count as u64;
    }
    if !found {
        return fail("phasec enumerate entry");
    }
    match sync(phasec_dir, 2) {
        Ok(_) => {}
        _ => return fail("phasec sync"),
    }
    if unlink(phasec_dir, b"phasec2").is_err() {
        return fail("phasec unlink");
    }
    // Recycle across the whole node table. A create/write/unlink cycle must
    // reuse slots, including when an unlink leaves an open description holding
    // the bytes, or the backend runs out after a handful of files.
    for index in 0..40 {
        let Ok(file) = create(phasec_dir, b"churn") else {
            return fail("phasec churn create");
        };
        if file_write(file, b"zz").is_err() {
            return fail("phasec churn write");
        }
        if index % 2 == 0 {
            let _ = close(file);
            if unlink(phasec_dir, b"churn").is_err() {
                return fail("phasec churn unlink");
            }
        } else {
            if unlink(phasec_dir, b"churn").is_err() {
                return fail("phasec churn unlink");
            }
            let _ = close(file);
        }
    }
    // Directories: mkdir, refuse a non-empty rmdir, then remove the empty one.
    let Ok(sub) = mkdir(phasec_dir, b"sub") else {
        return fail("phasec mkdir");
    };
    let Ok(inner) = create(sub, b"inner") else {
        return fail("phasec mkdir child");
    };
    if file_write(inner, b"q").is_err() {
        return fail("phasec mkdir child write");
    }
    if rmdir(phasec_dir, b"sub").is_ok() {
        return fail("phasec rmdir non-empty");
    }
    if unlink(sub, b"inner").is_err() {
        return fail("phasec mkdir child unlink");
    }
    let _ = close(inner);
    if rmdir(phasec_dir, b"sub").is_err() {
        return fail("phasec rmdir");
    }
    // The still-open directory handle must not name the recycled slot: the
    // server tags directory tokens with a generation.
    if create(sub, b"ghost").is_ok() {
        return fail("phasec stale directory handle");
    }
    let _ = close(sub);

    let _ = close(phasec);
    let _ = close(phasec_dir);
    println!("fs-phasec: proxy ok (rename, stat, enumerate, sync)");

    println!("fs-rpc: ok (protocol v2, rings, credit)");

    // The server has 16 descriptors. Dropping a File must publish CLOSE, or
    // this sequential open/close loop would exhaust the table before the 17th
    // open and fail with ENOMEM.
    for _ in 0..20 {
        let Ok(handle) = open(client_a, b"hello", READ) else {
            return fail("close loop open");
        };
        if close(handle).is_err() {
            return fail("close loop close");
        }
    }
    if !read_exact(client_a, b"hello", HELLO) {
        return fail("read after close loop");
    }
    println!("fs-mount: close-reclaimed");

    // Larger direct proxy I/O: the whole inline slot (4032 bytes), not the old
    // 1024-byte bounce-buffer cap. The server's per-file data limit is 2048, so
    // a 2000-byte write and read proves both directions above 1024.
    let Ok(tmp_big) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("open tmp for big io");
    };
    let Ok(big) = create(tmp_big, b"big") else {
        return fail("create big");
    };
    let mut payload = [0u8; 2000];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    match file_write(big, &payload) {
        Ok(2000) => {}
        _ => return fail("big write"),
    }
    if seek(big, 0, 0).is_err() {
        return fail("big seek");
    }
    let mut readback = [0u8; 2000];
    match read(big, &mut readback) {
        Ok(2000) if readback == payload => {}
        _ => return fail("big read"),
    }
    let _ = close(big);
    if unlink(tmp_big, b"big").is_err() {
        return fail("unlink big");
    }
    let _ = close(tmp_big);
    println!("fs-rpc: big-io ok");

    // Durable storage: write a file, commit it through SYS_SYNC, then restart
    // the mount and read it back from the recovered snapshot. The replacement
    // server recovers before it publishes MOUNT_READY.
    let Ok(durable_dir) = open(client_a, b"tmp", READ_WRITE) else {
        return fail("durable open tmp");
    };
    let Ok(durable) = create(durable_dir, b"durable") else {
        return fail("durable create");
    };
    if file_write(durable, DURABLE).is_err() {
        return fail("durable write");
    }
    let durable_seq = match sync(durable_dir, 2) {
        Ok(sequence) if sequence > 0 => sequence,
        _ => return fail("durable sync"),
    };
    let _ = close(durable);
    let _ = close(durable_dir);
    println!("fs-durable: synced seq={}", durable_seq);

    // Restart: the replacement server completes MOUNT_READY before the epoch
    // advances. The old root handle must now be stale, not silently remapped.
    let Ok(mount_a2) = fs_mount(
        MODE_RESTART,
        handles.manager,
        mount_a,
        handles.server_b,
        handles.bootstrap_b,
        TIMEOUT_MS,
    ) else {
        return fail("restart A");
    };
    println!("fs-mount: restart epoch=2");
    match open(mount_a, b"hello", READ) {
        Err(code) if code == ESTALE => println!("fs-mount: stale=ESTALE"),
        _ => return fail("stale check"),
    }
    let client_a2 = match fs_attach(mount_a2, TIMEOUT_MS) {
        Ok(handle) => handle,
        Err(code) => return fail_code("attach restarted A", code),
    };
    if !read_exact(client_a2, b"tmp/durable", DURABLE) {
        return fail("durable read after restart");
    }
    let recovered_seq = match sync(client_a2, 2) {
        Ok(sequence) if sequence > durable_seq => sequence,
        Ok(sequence) => return fail_code("durable sequence after restart", sequence as i64),
        Err(code) => return fail_code("durable sync after restart", code),
    };
    println!("fs-durable: recommitted seq={}", recovered_seq);
    println!("fs-durable: ok (snapshot, restart)");

    // Background writeback: write a file on the restarted mount and never sync
    // it. The server commits a dirty tree once its request loop goes idle, so
    // the reboot boot must find this in a generation no client asked for.
    let Ok(lazy_dir) = open(client_a2, b"tmp", READ_WRITE) else {
        return fail("lazy open tmp");
    };
    let Ok(lazy) = create(lazy_dir, b"lazy") else {
        return fail("lazy create");
    };
    if file_write(lazy, LAZY).is_err() {
        return fail("lazy write");
    }
    let _ = close(lazy);
    let _ = close(lazy_dir);
    println!("fs-durable: lazy writeback (no sync)");

    // Mount B is a separate mount and a separate server process. Revoking A's
    // attachment must not touch B.
    let mount_b = match fs_mount(
        MODE_CREATE,
        handles.manager,
        0,
        handles.server_c,
        handles.bootstrap_c,
        TIMEOUT_MS,
    ) {
        Ok(handle) => handle,
        Err(code) => return fail_code("create B", code),
    };
    let client_b = match fs_attach(mount_b, TIMEOUT_MS) {
        Ok(handle) => handle,
        Err(code) => return fail_code("attach B", code),
    };

    // A namespace is the per-domain view of several mounts: one handle names
    // both subtrees, and a path crosses into one by mount name. The entries are
    // attenuated copies, so binding them does not consume the handles the
    // probes below still use.
    let view = match namespace_create() {
        Ok(handle) => handle,
        Err(code) => return fail_code("namespace create", code),
    };
    for (name, source) in [
        (&b"a"[..], client_a2),
        (&b"b"[..], client_b),
    ] {
        let Ok(entry) = attenuate(source, rights::LOOKUP | rights::GRANT) else {
            return fail("namespace attenuate");
        };
        if bind(view, name, entry).is_err() {
            return fail("namespace bind");
        }
    }
    // Both mounts answer through the one path form, and the name selects the
    // subtree rather than the first one that happens to hold the file.
    if !read_exact(view, b"/a/hello", HELLO) {
        return fail("namespace path A");
    }
    if !read_exact(view, b"/b/hello", HELLO) {
        return fail("namespace path B");
    }
    // Opening the mount point itself yields its directory capability, so the
    // same form reaches metadata and enumeration.
    let Ok(mount_dir) = open(view, b"/a", READ) else {
        return fail("namespace open mount");
    };
    let mut entries = [DirEntry::empty(); 4];
    match enumerate(mount_dir, 0, &mut entries) {
        Ok(count) if count > 0 => {}
        _ => return fail("namespace enumerate mount"),
    }
    let _ = close(mount_dir);
    match stat(view, b"/a/hello") {
        Ok(meta) if meta.size == HELLO.len() as u64 => {}
        _ => return fail("namespace stat"),
    }
    // `..` must not climb out of the mount the path entered, and a mount that
    // was never bound is `ENOENT` rather than a search of another subtree.
    match open(view, b"/a/../b/hello", READ) {
        Err(_) => {}
        Ok(_) => return fail("namespace escape"),
    }
    match open(view, b"/missing/hello", READ) {
        Err(code) if code == ENOENT => {}
        _ => return fail("namespace missing mount"),
    }
    println!("fs-mount: namespace ok (mounts, paths, refusals)");
    let _ = close(client_a2);

    if revoke(client_a).is_err() {
        return fail("revoke A");
    }
    match open(client_a, b"hello", READ) {
        Err(code) if code == EACCES => println!("fs-mount: revoke=EACCES"),
        _ => return fail("revoke check"),
    }
    if !read_exact(client_b, b"hello", HELLO) {
        return fail("mount B read");
    }
    println!("fs-mount: mount-b-isolated");

    // Two processes spawned with SYS_SPAWN_FDS inherit clones of the same
    // attached directory handle and therefore share one kernel attachment.
    // Their reads are in flight together; the reply drainer must match each by
    // request ID and neither may consume the other's result.
    let Some(length) = boot.arg(0).and_then(parse_length) else {
        return fail("reader image length");
    };
    if map(handles.reader_image, READER_IMAGE_BASE, false, false).is_err() {
        return fail("map reader image");
    }
    // SAFETY: the kernel mapped `length` bytes of the embedded fsreader ELF at
    // READER_IMAGE_BASE and the length argument came from that same image.
    let reader =
        unsafe { core::slice::from_raw_parts(READER_IMAGE_BASE as *const u8, length) };
    let Ok(first_reader) = spawn_fds(reader, &[client_b]) else {
        return fail("spawn first reader");
    };
    let Ok(second_reader) = spawn_fds(reader, &[client_b]) else {
        return fail("spawn second reader");
    };
    match wait(first_reader, TIMEOUT_MS) {
        Ok(0) => {}
        _ => return fail("first concurrent reader"),
    }
    match wait(second_reader, TIMEOUT_MS) {
        Ok(0) => {}
        _ => return fail("second concurrent reader"),
    }
    if !read_exact(client_b, b"hello", HELLO) {
        return fail("read after concurrent readers");
    }
    println!("fs-mount: concurrent-attach ok");

    // A read-only open cannot be widened by the handle table: the kernel checks
    // WRITE before it would send anything to the server.
    let Ok(hello) = open(client_b, b"hello", READ) else {
        return fail("open hello read-only");
    };
    match file_write(hello, b"x") {
        Err(code) if code == EACCES => println!("fs-mount: forged-widened=EACCES"),
        _ => return fail("widened check"),
    }
    let _ = close(hello);

    // In-flight kill. The client receives a narrowed copy of B's directory
    // capability, opens the deliberately slow file, and reports before it
    // blocks. The supervisor kills its job while that read is outstanding.
    // The kernel request is already published, so the server still finishes
    // it; the stale reply must be drained by the next request on B, not
    // mis-delivered as that request's result.
    let Ok(duplicate) = attenuate(client_b, rights::LOOKUP | rights::GRANT) else {
        return fail("attenuate client dir");
    };
    if send_cap(
        handles.client_endpoint,
        duplicate,
        [TAG_ABOUT_TO_READ, 0, 0, 0],
    )
    .is_err()
    {
        return fail("hand client dir");
    }
    match recv(handles.client_endpoint, 60_000) {
        Ok(message) if message.words[0] == TAG_ABOUT_TO_READ => {}
        _ => return fail("client never reported"),
    }
    // Give the client time to enter the slow read, then kill its whole job.
    for _ in 0..KILL_DELAY_PINGS {
        let _ = ping();
    }
    if job_kill(handles.client_job).is_err() {
        return fail("kill client job");
    }
    match wait(handles.client_process, 5_000) {
        Ok(status) if status == KILLED_STATUS => {}
        // A client that finished the read and exited normally was not killed
        // in flight, so this test proved nothing.
        Ok(status) => {
            return fail_code("client finished before kill", status as i64);
        }
        Err(code) => return fail_code("reap client", code),
    }
    if !read_exact(client_b, b"hello", HELLO) {
        return fail("mount B after in-flight kill");
    }
    println!("fs-mount: in-flight-killed");
    0
}

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    println!("fs-supervisor: starting");
    exit(run(boot))
}
