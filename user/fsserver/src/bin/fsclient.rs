//! T6 in-flight test client.
//!
//! The supervisor spawns this image in a separate job and hands it a narrowed
//! directory capability over an endpoint. It opens the server's deliberately
//! slow file, tells the supervisor it is about to issue the read, then blocks
//! in that read. The supervisor kills the job while the request is outstanding.

#![no_std]
#![no_main]

use libxero::{exit, open, println, read, recv, send, BootInfo};

const READ: u64 = 1;
const TAG_ABOUT_TO_READ: u64 = 0x534C4F57;
/// The kernel spawns this client at boot, before the supervisor has run the
/// mount tests that precede the kill test. Under TCG that can take much longer
/// than a few seconds, so wait for the handoff rather than exiting early.
const HANDOFF_TIMEOUT_MS: u64 = 60_000;

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(endpoint) = boot.handle(0) else {
        return 1;
    };
    let Ok(message) = recv(endpoint, HANDOFF_TIMEOUT_MS) else {
        return 2;
    };
    if message.cap == 0 {
        return 3;
    }
    let dir = message.cap;
    let Ok(slow) = open(dir, b"slow", READ) else {
        return 4;
    };
    if send(endpoint, [TAG_ABOUT_TO_READ, 0, 0, 0], 5_000).is_err() {
        return 5;
    }
    let mut buffer = [0u8; 16];
    // The supervisor observes the notification above and kills this job while
    // this read is outstanding, so the call normally does not return.
    if read(slow, &mut buffer).is_ok() {
        println!("fs-client: read returned");
    }
    exit(0)
}
