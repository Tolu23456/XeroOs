//! Thread-pool exhaustion probe for the reserved kernel band.
//!
//! A ring-3 job can hold every user-admissible thread slot by starting children
//! that never exit. This program does exactly that: it spawns flat `jmp $`
//! images until the kernel refuses, then reports the admitted count over the
//! endpoint the supervisor gave it. The children stay alive, so the slots stay
//! held until the supervisor kills this job.
//!
//! The point is the other side: the kernel must still be able to start a
//! service while this program holds the user ceiling. The supervisor's
//! `thread-reserve` markers record both halves.

#![no_std]
#![no_main]

use libxero::{ping, send, spawn, write, BootInfo};

/// `jmp $` in 32-bit encoding: a child that never leaves its first
/// instruction and never releases its thread record.
const LOOP: [u8; 2] = [0xEB, 0xFE];

/// Stop even if admission somehow stays open: the supervisor only needs the
/// user ceiling reached, not an unbounded bomb.
const MAX_SPAWNS: u64 = 64;

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(report) = boot.handle(0) else {
        let _ = write(b"fsthreadbomb: no report endpoint\n");
        return 1;
    };

    let mut spawned = 0u64;
    let mut last_error = 0i64;
    while spawned < MAX_SPAWNS {
        match spawn(&LOOP) {
            Ok(_) => spawned += 1,
            Err(code) => {
                // Record why admission stopped so the supervisor can tell a
                // job ceiling from a global one.
                last_error = code;
                break;
            }
        }
    }

    let _ = write(b"fsthreadbomb: done\n");
    let _ = send(report, [spawned, last_error as u64, 0, 0], 1_000);

    // Stay alive: the supervisor measures the held slots while this thread is
    // still one of them. It kills this job as soon as it has the measurement,
    // which also stops every child.
    loop {
        let _ = ping();
    }
}
