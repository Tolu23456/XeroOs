#![no_std]
#![no_main]

//! A tiny child used by the `xsh` `run` built-in.
//!
//! It prints its `argc` and every argument from the bootstrap ABI on one line,
//! then exits 0. One `SYS_WRITE` carries the whole line, so other domains
//! cannot interleave their output inside the evidence. The shell checks the
//! exit status; the boot test checks the printed marker.

use libxero::{write, BootInfo};

const PREFIX: &[u8] = b"xsh-child: argc=";
const ARGV: &[u8] = b" argv:";

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let mut line = [0u8; 256];
    let mut len = 0;
    push(&mut line, &mut len, PREFIX);
    push(&mut line, &mut len, &[b'0' + boot.argc().min(9) as u8]);
    push(&mut line, &mut len, ARGV);
    for arg in boot.args() {
        push(&mut line, &mut len, b" ");
        push(&mut line, &mut len, arg);
    }
    push(&mut line, &mut len, b"\n");
    let _ = write(&line[..len]);
    0
}

/// Append `bytes`, dropping the rest of the line if it would overflow.
fn push(line: &mut [u8], len: &mut usize, bytes: &[u8]) {
    let end = (*len + bytes.len()).min(line.len());
    let start = *len;
    if start < end {
        line[start..end].copy_from_slice(&bytes[..end - start]);
        *len = end;
    }
}
