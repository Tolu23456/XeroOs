//! T6 concurrent-read client.
//!
//! The supervisor spawns two copies of this image with `SYS_SPAWN_FDS`. Both
//! inherit a clone of the same attached directory capability, so they share one
//! kernel attachment and its ring pair. Each opens the read-only `hello` file,
//! reads it, and exits zero only when the bytes and length match.

#![no_std]
#![no_main]

use libxero::{close, exit, open, println, read, BootInfo};

const READ: u64 = 1;
const HELLO: &[u8] = b"hello from fs server\n";

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(dir) = boot.handle(0) else {
        return 1;
    };
    let Ok(handle) = open(dir, b"hello", READ) else {
        return 2;
    };
    let mut buffer = [0u8; 64];
    let Ok(count) = read(handle, &mut buffer) else {
        return 3;
    };
    let _ = close(handle);
    if count != HELLO.len() || &buffer[..count] != HELLO {
        return 4;
    }
    println!("fs-reader: ok");
    exit(0)
}
