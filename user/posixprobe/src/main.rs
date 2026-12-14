//! Ring-3 proof for the M10 POSIX-shaped layer.
//!
//! The kernel gives this program one writable directory handle. It creates a
//! file, writes and reads it through the descriptor table, checks metadata,
//! creates and renames a nested path, lists the directory, and removes what it
//! created. Every step goes through `libxero::posix`, so a regression in the
//! layer is visible as a distinct exit status and marker.

#![no_std]
#![no_main]

use libxero::posix::{Fs, O_APPEND, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY};
use libxero::{println, write, BootInfo, DirEntry, EBADF, EEXIST, ENOENT};

const CONTENT: &[u8] = b"hello posix\n";
const INNER: &[u8] = b"inner data\n";

fn fail(stage: &str, code: i64) -> i32 {
    let _ = write(b"xero: posix FAIL ");
    let _ = write(stage.as_bytes());
    let _ = write(b" code=");
    let mut digits = [0u8; 20];
    let mut value = code.unsigned_abs();
    let mut index = digits.len();
    if value == 0 {
        index -= 1;
        digits[index] = b'0';
    }
    while value != 0 {
        index -= 1;
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let _ = write(&digits[index..]);
    let _ = write(b"\n");
    1
}

macro_rules! step {
    ($expr:expr, $stage:literal) => {
        match $expr {
            Ok(value) => value,
            Err(code) => return fail($stage, code),
        }
    };
}

fn check(condition: bool, stage: &str) -> Result<(), i32> {
    if condition {
        Ok(())
    } else {
        Err(fail(stage, 0))
    }
}

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(root) = boot.handle(0) else {
        return fail("no directory handle", 0);
    };
    let mut fs = Fs::new(root);

    // A stale name from a previous run must not change this proof.
    let _ = fs.unlink(b"posix");
    let _ = fs.rmdir(b"sub");

    let fd = step!(
        fs.open(b"posix", O_CREAT | O_RDWR | O_TRUNC),
        "open create"
    );
    step!(fs.write(fd, CONTENT), "write");
    step!(fs.lseek(fd, 0, 0), "seek");
    let mut buffer = [0u8; 32];
    let count = step!(fs.read(fd, &mut buffer), "read");
    if let Err(code) = check(
        count == CONTENT.len() && &buffer[..count] == CONTENT,
        "read contents",
    ) {
        return code;
    }
    let info = step!(fs.fstat(fd), "fstat");
    if let Err(code) = check(
        info.size as usize == CONTENT.len() && !info.is_dir() && info.writable(),
        "fstat metadata",
    ) {
        return code;
    }
    step!(fs.fsync(fd), "fsync");
    step!(fs.close(fd), "close");

    match fs.open(b"posix", O_CREAT | O_EXCL | O_RDONLY) {
        Err(code) if code == EEXIST => {}
        Ok(handle) => {
            let _ = fs.close(handle);
            return fail("O_EXCL existed", 0);
        }
        Err(code) => return fail("O_EXCL", code),
    }

    step!(fs.mkdir(b"sub"), "mkdir");
    let inner = step!(
        fs.open(b"sub/inner", O_CREAT | O_WRONLY | O_TRUNC),
        "nested create"
    );
    step!(fs.write(inner, INNER), "nested write");
    step!(fs.close(inner), "nested close");
    step!(fs.rename(b"posix", b"sub/moved"), "rename");

    match fs.open(b"posix", O_RDONLY) {
        Err(code) if code == ENOENT => {}
        _ => return fail("rename left the old name", 0),
    }

    let moved = step!(fs.open(b"sub/moved", O_RDONLY), "open moved");
    let mut reread = [0u8; 32];
    let count = step!(fs.read(moved, &mut reread), "read moved");
    if let Err(code) = check(
        count == CONTENT.len() && &reread[..count] == CONTENT,
        "moved contents",
    ) {
        return code;
    }
    step!(fs.close(moved), "close moved");

    let moved_info = step!(fs.stat(b"sub/moved"), "stat moved");
    if let Err(code) = check(
        moved_info.size as usize == CONTENT.len() && !moved_info.is_dir(),
        "stat metadata",
    ) {
        return code;
    }

    let dir = step!(fs.open(b"sub", O_RDONLY), "open sub");
    let mut entries = [DirEntry::empty(); 8];
    let count = step!(fs.readdir(dir, &mut entries), "readdir");
    let mut saw_inner = false;
    let mut saw_moved = false;
    for entry in &entries[..count] {
        if entry.name() == b"inner" {
            saw_inner = true;
        }
        if entry.name() == b"moved" {
            saw_moved = true;
        }
    }
    if let Err(code) = check(saw_inner && saw_moved, "readdir names") {
        return code;
    }
    let again = step!(fs.readdir(dir, &mut entries), "readdir eof");
    if let Err(code) = check(again == 0, "readdir eof count") {
        return code;
    }
    step!(fs.close(dir), "close sub");

    step!(fs.unlink(b"sub/inner"), "unlink inner");
    step!(fs.unlink(b"sub/moved"), "unlink moved");
    step!(fs.rmdir(b"sub"), "rmdir");
    if fs.unlink(b"sub/moved").is_ok() {
        return fail("unlink after rmdir", 0);
    }

    if !matches!(fs.read(fd, &mut buffer), Err(EBADF)) {
        return fail("closed descriptor still readable", 0);
    }

    // Append is a seek plus write; prove it lands at EOF.
    let append = step!(fs.open(b"posix", O_CREAT | O_WRONLY), "append open");
    step!(fs.write(append, b"one"), "append one");
    step!(fs.close(append), "append close");
    let append = step!(fs.open(b"posix", O_WRONLY | O_APPEND), "append reopen");
    step!(fs.write(append, b"two"), "append two");
    step!(fs.close(append), "append close two");
    let read_back = step!(fs.open(b"posix", O_RDONLY), "append read");
    let mut appended = [0u8; 8];
    let count = step!(fs.read(read_back, &mut appended), "append read back");
    if let Err(code) = check(&appended[..count] == b"onetwo", "append contents") {
        return code;
    }
    step!(fs.close(read_back), "append close read");
    step!(fs.unlink(b"posix"), "cleanup posix");

    println!("xero: posix ok (fd table, paths, metadata)");
    0
}
