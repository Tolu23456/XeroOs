//! Linux process syscalls: identity, fork, exec, wait, and signals.
//!
//! These are the calls that turn a loaded image into a process. `getpid` names
//! it, `fork`/`clone` copy it, `execve` replaces its image, `wait4` reaps what
//! it started, and `kill` reaches it by name. Every one of them is bounded the
//! way the rest of the personality is bounded: a pid registry with a ceiling, a
//! child list with a ceiling, an image read with a ceiling, and argument
//! vectors copied against the same limits the initial-stack writer enforces, so
//! a program cannot make the kernel allocate what the stack could never hold.
//!
//! Errors are positive Linux errno values while a handler runs; [`finish`]
//! writes `-errno` into `rax` on the way out.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::arch::x86_64::interrupts::InterruptFrame;
use crate::domain::Domain;
use crate::process::Process;
use crate::thread;

use super::abi;
use super::fs::{copy_path, read_file_at};

/// Result whose error is a positive Linux errno.
type LResult<T> = Result<T, u64>;

/// Adapt a kernel-coded result to the positive errnos a handler holds.
fn lerr<T>(r: Result<T, u64>) -> LResult<T> {
    r.map_err(super::errno)
}

/// The value a handler returns: `value` on success, `-errno` in `rax` otherwise.
fn finish(r: LResult<u64>) -> u64 {
    match r {
        Ok(value) => value,
        Err(errno) => abi::errno::fail(errno) as u64,
    }
}

/// `exit(status)` and `exit_group(status)`.
///
/// The thread does not return: the exit path rewrites the frame to continue in
/// ring 0, where the scheduler reaps the thread. `exit_group` differs from
/// `exit` in Linux only when a process has several threads; this kernel's
/// threads of a domain enter the same exit path, so the two are one handler
/// until a Linux `clone` can create more than one.
///
/// The status is the value in `rdi`; Linux callers pass the low eight bits of
/// `main`'s return, and the kernel stores what it was given. A process created
/// by `fork` records it the same way, so a parent's `wait4` sees the exit code
/// it is owed.
pub fn exit(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let _ = domain;
    crate::sys::finish_exit(frame, frame.rdi);
    // Unreachable: `finish_exit` directs the return to ring 0.
    0
}

/// `getpid()` — the pid this process was given when it was created.
pub fn getpid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    match crate::process::current_process() {
        Some(process) => process.id(),
        // Every Linux thread is created with a process record, so a missing
        // one is the kernel's own invariant failing. Linux has no pid 0 for a
        // live process, which is how a caller can tell the two apart.
        None => 0,
    }
}

/// `kill(pid, sig)` — deliver `sig` to the process named `pid`.
///
/// The authority check is not the personality's: a Linux program reaches only
/// processes in its own job, and only processes that are themselves Linux. Both
/// rules live on the process object, under the lock that keeps its thread
/// record alive, so a pid cannot be reaped between the lookup and the post.
pub fn kill(frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    let raw = frame.rdi as i64;
    if raw <= 0 {
        // A non-positive pid names a process group. This kernel has none, so
        // nothing can match it.
        return abi::errno::fail(abi::errno::ESRCH) as u64;
    }
    let Some(process) = crate::process::lookup(raw as u64) else {
        return abi::errno::fail(abi::errno::ESRCH) as u64;
    };
    match process.signal(frame.rsi, &thread::current_job()) {
        Ok(()) => 0,
        Err(code) => abi::errno::fail(super::errno(code)) as u64,
    }
}

/// One little-endian machine word out of a structure copied from user memory.
fn word(bytes: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    u64::from_le_bytes(raw)
}

/// `rt_sigaction(sig, act, old, sigsetsize)` — read or replace a disposition.
///
/// The structure is the kernel's own `struct sigaction`, the layout a libc
/// passes. Everything behind it is the personality's existing signal
/// machinery: this translates Linux spellings into it and nothing else. The
/// flags that machinery does not implement (`SA_SIGINFO`, `SA_NODEFER`,
/// `SA_RESETHAND`, and the rest) are rejected rather than accepted and
/// dropped, so a program can tell what it did not get. `sa_mask` is stored
/// with the action and applied while its handler runs, so a handler can defer
/// another signal for the duration of its own execution.
pub fn rt_sigaction(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    if frame.r10 != core::mem::size_of::<abi::types::SigSet>() as u64 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    let signal = frame.rdi;
    // `supported` bounds the slot index and rejects 0, `SIGKILL`, and
    // `SIGSTOP` — signals no disposition can be installed for, which Linux
    // refuses as well.
    if !crate::signal::supported(signal) {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }

    if frame.rsi != 0 {
        let mut raw = [0u8; 32];
        if let Err(code) = crate::user::copy_from_user(frame.rsi as usize, 32, &mut raw) {
            return abi::errno::fail(super::errno(code)) as u64;
        }
        let handler = word(&raw[0..8]);
        let flags = word(&raw[8..16]);
        let restorer = word(&raw[16..24]);
        let action_mask = word(&raw[24..32]);
        const KNOWN: u64 =
            abi::signal::SA_RESTORER | abi::signal::SA_RESTART | abi::signal::SA_ONSTACK;
        if flags & !KNOWN != 0 {
            return abi::errno::fail(abi::errno::EINVAL) as u64;
        }
        let stored = if handler == abi::signal::SIG_IGN {
            domain.set_signal_ignored(signal)
        } else if handler == abi::signal::SIG_DFL {
            domain.set_signal_action(signal, 0, 0, 0, 0)
        } else if flags & abi::signal::SA_RESTORER == 0 {
            // This kernel has no vdso trampoline: without the restorer the
            // handler could not return, so the request is refused.
            Err(crate::user::EINVAL)
        } else {
            let kernel_flags = if flags & abi::signal::SA_ONSTACK != 0 {
                crate::signal::SIG_ONSTACK
            } else {
                0
            };
            domain.set_signal_action(signal, handler, restorer, kernel_flags, action_mask)
        };
        if let Err(code) = stored {
            return abi::errno::fail(super::errno(code)) as u64;
        }
    }

    if frame.rdx != 0 {
        // The read-out reports what is stored — including a disposition the
        // program set before this call — not what this call was passed.
        let handler = domain.signal_handler(signal);
        let (restorer, kernel_flags) = match domain.signal_action(signal) {
            Some((_, restorer, flags)) => (restorer, flags),
            None => (0, 0),
        };
        let mut flags = 0u64;
        if restorer != 0 {
            flags |= abi::signal::SA_RESTORER;
        }
        if kernel_flags & crate::signal::SIG_ONSTACK != 0 {
            flags |= abi::signal::SA_ONSTACK;
        }
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&handler.to_le_bytes());
        raw[8..16].copy_from_slice(&flags.to_le_bytes());
        raw[16..24].copy_from_slice(&restorer.to_le_bytes());
        raw[24..32].copy_from_slice(&domain.signal_mask(signal).to_le_bytes());
        if let Err(code) = crate::user::copy_to_user(frame.rdx as usize, &raw) {
            return abi::errno::fail(super::errno(code)) as u64;
        }
    }
    0
}

/// `rt_sigreturn()` — resume the context the handler interrupted.
///
/// The frame is rewritten in place by the personality's own `sigreturn`, so
/// the value this returns must be the restored frame's `rax`: the dispatcher
/// stores the handler's result over the frame after it runs.
pub fn rt_sigreturn(frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    match crate::signal::sigreturn(frame) {
        Ok(()) => frame.rax,
        Err(code) => abi::errno::fail(super::errno(code)) as u64,
    }
}

/// `arch_prctl(code, addr)` — the calling thread's `FS` base.
///
/// The base is what `%fs`-relative accesses resolve against: a libc places
/// its TLS block there at startup and every `__thread` variable is reached
/// through it. The value is the thread's own and the kernel reads no `FS`
/// state, so a program gains nothing but its own addressing mode; the
/// scheduler reinstalls the recorded value on every switch, which is what
/// makes it survive preemption and migration to another CPU.
pub fn arch_prctl(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    match frame.rdi {
        abi::syscall::ARCH_SET_FS => {
            // The base must name the calling domain's own user memory. Linux
            // otherwise lets a thread point `%fs` anywhere below the task
            // limit and faults only on use; validating the page here turns a
            // silent out-of-domain pointer into the same `EPERM` the top-of-
            // range check reports, while still accepting any offset inside a
            // mapped page (musl and the probe both point at a TLS slot, not a
            // page boundary).
            if frame.rsi >= crate::user::USER_TOP as u64
                || (frame.rsi != 0
                    && domain
                        .translate(frame.rsi as usize)
                        .is_none())
            {
                return abi::errno::fail(abi::errno::EPERM) as u64;
            }
            thread::set_fs_base(frame.rsi);
            0
        }
        abi::syscall::ARCH_GET_FS => {
            let raw = thread::fs_base().to_le_bytes();
            match crate::user::copy_to_user(frame.rsi as usize, &raw) {
                Ok(()) => 0,
                Err(code) => abi::errno::fail(super::errno(code)) as u64,
            }
        }
        _ => abi::errno::fail(abi::errno::EINVAL) as u64,
    }
}

/// `getuid()` — the real user id of the calling process.
///
/// Every Linux process here runs as the same unprivileged user: there is no
/// user namespace to distinguish, and the kernel grants no authority through
/// an id, only through capabilities. Inventing per-process ids would imply a
/// distinction nothing enforces, so the answer is always 0.
pub fn getuid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    0
}

/// `getgid()` — the real group id. See [`getuid`].
pub fn getgid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    0
}

/// `geteuid()` — the effective user id. See [`getuid`].
pub fn geteuid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    0
}

/// `getegid()` — the effective group id. See [`getuid`].
pub fn getegid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    0
}

/// `getppid()` — the pid of the process this one was forked from.
///
/// The parent link is weak, so a parent that exited and was reaped first
/// leaves nothing to report and the answer is 0. This kernel has no init
/// process to reparent orphans to, which is the one behaviour a Linux program
/// could notice: it sees 0 where Linux names pid 1.
pub fn getppid(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    match crate::process::current_process() {
        Some(process) => process.parent_id(),
        None => 0,
    }
}

/// `rt_sigprocmask(how, set, oldset, sigsetsize)` — change the blocked mask.
///
/// The mask belongs to the calling thread, as Linux has it: a signal blocked
/// here stays pending until something unblocks it, and a signal already
/// deliverable is not slept through. `sigsetsize` must be the kernel's 8-byte
/// word and `how` one of the three operations; the two signals no mask may
/// hold are stripped rather than refused, because Linux drops them too and a
/// libc that asks to block everything must not be told it failed.
pub fn rt_sigprocmask(frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        if frame.r10 != core::mem::size_of::<abi::types::SigSet>() as u64 {
            return Err(abi::errno::EINVAL);
        }
        let how = frame.rdi;
        if how > abi::signal::SIG_SETMASK {
            return Err(abi::errno::EINVAL);
        }
        let old = crate::signal::mask().map_err(super::errno)?;
        let mut next = old;
        if frame.rsi != 0 {
            let mut raw = [0u8; 8];
            crate::user::copy_from_user(frame.rsi as usize, 8, &mut raw).map_err(super::errno)?;
            let set = word(&raw);
            next = match how {
                abi::signal::SIG_BLOCK => old | set,
                abi::signal::SIG_UNBLOCK => old & !set,
                _ => set,
            };
            next &= !((1u64 << abi::signal::SIGKILL) | (1u64 << abi::signal::SIGSTOP));
        }
        // The old mask goes out before the new one goes in, so a program that
        // passes the same buffer for both still reads what it asked about.
        if frame.rdx != 0 {
            crate::user::copy_to_user(frame.rdx as usize, &old.to_le_bytes())
                .map_err(super::errno)?;
        }
        if next != old {
            crate::signal::replace_mask(next).map_err(super::errno)?;
        }
        Ok(0)
    })();
    finish(result)
}

/// `set_tid_address(tidptr)` — where this thread's exit should be reported.
///
/// A libc passes the address of its own tid word so a thread-group exit can
/// clear it and wake anyone waiting there. This kernel has no such wakeup:
/// `wait4` is the only way a parent learns of an exit, so the address is not
/// stored. The call returns the tid itself, which is what the caller reads
/// back, and musl's startup check succeeds.
pub fn set_tid_address(frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    let _ = frame.rdi;
    let current = thread::current();
    if current.is_null() {
        return 0;
    }
    // SAFETY: the current thread owns this CPU and outlives the call.
    unsafe { (*current).id }
}

/// `set_robust_list(head, len)` — register the futex robust list.
///
/// The list exists so a kernel can release futexes a thread held when it
/// died. This kernel has no futexes, so there is nothing to release and no
/// state to remember: the request succeeds, and cleanup stays the caller's
/// own business.
pub fn set_robust_list(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    0
}

/// `rseq(rseq, flags, sig, rseq_len)` — register a restartable sequence.
///
/// A restartable sequence is a userspace critical section the kernel restarts
/// when it preempts in the middle. The feature is outside this milestone, so
/// the call reports `ENOSYS`: musl probes it at startup, treats the error as
/// "not available", and continues, which is exactly what the code is for.
pub fn rseq(_frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    abi::errno::fail(abi::errno::ENOSYS) as u64
}

/// `prlimit64(pid, resource, new_limit, old_limit)` — read and set a limit.
///
/// Only the calling process's own limits exist here: `pid` 0 or its own pid,
/// anything else is `ESRCH`. One resource is real — `RLIMIT_NOFILE` is the
/// descriptor table's ceiling, so lowering it stops `open` and `dup` at the
/// new number — and every other resource reports `RLIM_INFINITY`, because the
/// kernel charges no CPU time, address space, or file size and a limit nothing
/// enforces would be a number a program could read and trust for nothing.
pub fn prlimit64(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let result = (|| -> LResult<u64> {
        let own = crate::process::current_process()
            .map(|process| process.id())
            .unwrap_or(0);
        if frame.rdi != 0 && frame.rdi != own {
            return Err(abi::errno::ESRCH);
        }
        let resource = frame.rsi;
        if resource > abi::resource::RLIMIT_RTTIME {
            return Err(abi::errno::EINVAL);
        }
        let nofile = resource == abi::resource::RLIMIT_NOFILE;
        let (current, ceiling) = {
            let table = domain.linux_fds();
            (
                table.nofile as u64,
                super::fd::MAX_FDS as u64,
            )
        };
        let (old_cur, old_max) = if nofile {
            (current, ceiling)
        } else {
            (abi::resource::RLIM_INFINITY, abi::resource::RLIM_INFINITY)
        };
        if frame.rdx != 0 {
            let mut raw = [0u8; 16];
            crate::user::copy_from_user(frame.rdx as usize, 16, &mut raw).map_err(super::errno)?;
            if nofile {
                let requested = word(&raw[0..8]);
                // `RLIM_INFINITY` clamps to the hard ceiling, so a program
                // that lifts the limit gets the most the table allows.
                domain.linux_fds().set_nofile(requested as usize);
            }
        }
        // The fourth argument of the `syscall` instruction arrives in `r10`,
        // not `rcx`: `rcx` is clobbered by `syscall` itself and holds the
        // return RIP by the time the handler runs.
        if frame.r10 != 0 {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&old_cur.to_le_bytes());
            raw[8..16].copy_from_slice(&old_max.to_le_bytes());
            crate::user::copy_to_user(frame.r10 as usize, &raw).map_err(super::errno)?;
        }
        Ok(0)
    })();
    finish(result)
}

/// `getrandom(buf, len, flags)` — fill a buffer with random bytes.
///
/// There is no entropy pool in this kernel yet, so the bytes come from the
/// same timer-and-address derivation the auxiliary vector's `AT_RANDOM`
/// uses: they differ between processes and between boots, but they are not a
/// secret from anything running on the machine. `GRND_NONBLOCK` therefore
/// never reports `EAGAIN`, `GRND_RANDOM` has no effect — as Linux documents
/// it — and `len` is bounded like every other copy out of the kernel.
pub fn getrandom(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    /// `GRND_NONBLOCK`: return `EAGAIN` instead of blocking for entropy.
    const GRND_NONBLOCK: u64 = 0x0001;
    /// `GRND_RANDOM`: read from the entropy pool rather than the stream.
    const GRND_RANDOM: u64 = 0x0002;
    /// Most bytes one call will produce, so a large `len` cannot spin the
    /// kernel for an unbounded time.
    const MAX_LEN: usize = 1 << 20;

    let result = (|| -> LResult<u64> {
        if frame.rdx & !(GRND_NONBLOCK | GRND_RANDOM) != 0 {
            return Err(abi::errno::EINVAL);
        }
        let len = usize::try_from(frame.rsi).map_err(|_| abi::errno::EINVAL)?;
        if len > MAX_LEN {
            return Err(abi::errno::EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let ptr = frame.rdi as usize;
        crate::user::validate_in(domain, ptr, len, true).map_err(super::errno)?;
        let mut done = 0usize;
        while done < len {
            let chunk = (len - done).min(core::mem::size_of::<u64>() * 2);
            // Reseed per chunk from the destination, the clock, and a
            // counter, so two calls into the same buffer do not repeat.
            let seed = (ptr as u64)
                .wrapping_add(done as u64)
                ^ crate::time::ticks().rotate_left(11)
                ^ (done as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let bytes = super::start::random_word(seed);
            crate::user::copy_to_user(ptr + done, &bytes[..chunk]).map_err(super::errno)?;
            done += chunk;
        }
        Ok(len as u64)
    })();
    finish(result)
}

/// `fork()` — copy this process and return the child's pid in the parent.
pub fn fork(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(clone_process(frame, domain))
}

/// `vfork()` — the same copy as [`fork`].
///
/// Linux's `vfork` shares the parent's address space and blocks the parent
/// until the child execs or exits. This kernel's fork is a full copy, and a
/// program that uses `vfork` only to start an image sees the same outcome from
/// a copy: the child either replaces itself or ends, and the parent's memory
/// is never the child's to write. The difference is observable only to a
/// program that writes through the child before it execs, which is exactly the
/// pattern `vfork` exists to discourage.
pub fn vfork(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    finish(clone_process(frame, domain))
}

/// `clone(flags, stack, ...)` — the process form of a copy.
///
/// Only the form that means `fork` is accepted: no sharing flags, an exit
/// signal of `0` or `SIGCHLD`, and no child stack, because the child always
/// resumes on its own copy of the parent's stack. Anything else would build
/// threads that share one address space or one descriptor table, which this
/// kernel does not construct from `clone`.
pub fn clone(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    let flags = frame.rdi;
    let exit_signal = flags & 0xFF;
    if flags & !0xFF != 0 || (exit_signal != 0 && exit_signal != abi::signal::SIGCHLD) {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    if frame.rsi != 0 {
        return abi::errno::fail(abi::errno::EINVAL) as u64;
    }
    finish(clone_process(frame, domain))
}

/// Copy the calling process into a new domain and start it at the instruction
/// after this syscall, with `rax` cleared.
///
/// The order is what makes a failure safe: the address space is copied first,
/// then the process record is linked to the parent, and only then is the child
/// thread created. A failure at any step leaves nothing running and nothing to
/// wait for — the copied frames are released with the child domain, and a
/// linked child with no thread is removed from the parent's list.
fn clone_process(frame: &mut InterruptFrame, domain: &Domain) -> LResult<u64> {
    let parent_process = crate::process::current_process().ok_or(abi::errno::ESRCH)?;

    let child_domain = Arc::new(
        Domain::with_job(
            crate::domain::next_id(),
            "service",
            crate::sys::CHILD_SOFT_FRAMES,
            crate::sys::CHILD_HARD_FRAMES,
            domain.job().clone(),
        )
        .ok_or(abi::errno::ENOMEM)?,
    );
    lerr(domain.fork_into(&child_domain))?;

    let child_process = Process::fork_child(&parent_process).ok_or(abi::errno::EAGAIN)?;

    // The child resumes from a heap copy of this frame: it is larger than the
    // space a spawn argument can be and it must outlive this stack. The one
    // word that differs from the parent's is `rax`, which is what tells the
    // two branches apart; a child that came back with the syscall number
    // would take the parent's path and fork again. The parent's `FS` base
    // comes along because the child's copy of the address space holds the
    // same TLS block at the same address.
    let mut saved = save_frame(frame);
    saved[14] = 0;
    let arg = Box::into_raw(Box::new(crate::sys::ForkEntry {
        frame: saved,
        fs_base: thread::fs_base(),
    })) as usize;
    let spawned = thread::try_spawn_in_process(
        child_domain,
        "linux-fork",
        crate::sys::fork_child_entry,
        arg,
        child_process.clone(),
    );
    if spawned.is_none() {
        // SAFETY: the pointer came from `Box::into_raw` above, and no thread
        // was created to receive it, so nothing else can be holding it.
        unsafe { drop(Box::from_raw(arg as *mut crate::sys::ForkEntry)) };
        parent_process.abandon_child(&child_process);
        return Err(abi::errno::EAGAIN);
    }
    Ok(child_process.id())
}

/// The 22-qword interrupt frame as the return path reads it.
///
/// The saved `rsp` and `ss` sit directly after `rflags` in both stubs, so a
/// ring-3 frame extends two words past the end of `InterruptFrame`. Reading
/// them through the raw pointer is the same access the signal path makes, and
/// this is only ever called on a syscall frame, where both are user values.
fn save_frame(frame: &InterruptFrame) -> [u64; 22] {
    let mut saved = [0u64; 22];
    // SAFETY: the frame is embedded in the kernel stack with the iretq words
    // after `rflags`, and 22 words from its start stay inside that stack.
    unsafe {
        core::ptr::copy_nonoverlapping(
            frame as *const InterruptFrame as *const u64,
            saved.as_mut_ptr(),
            22,
        );
    }
    saved
}

/// `wait4(pid, status, options, rusage)` — reap one child.
///
/// Only children of the calling process are visible, and only a positive pid
/// selects a specific one: this kernel has no process groups, so `pid <= 0`
/// means "any child". The status word is translated from the kernel's encoding
/// to the one Linux programs decode with `WIFEXITED` and friends; `struct
/// rusage` is written as zeroes, because the kernel does not collect the
/// counters it would fill.
pub fn wait4(frame: &mut InterruptFrame, _domain: &Domain) -> u64 {
    finish(wait(frame))
}

fn wait(frame: &InterruptFrame) -> LResult<u64> {
    const KNOWN: u64 = abi::wait::WNOHANG | abi::wait::WUNTRACED | abi::wait::WCONTINUED;
    if frame.rdx & !KNOWN != 0 {
        return Err(abi::errno::EINVAL);
    }
    let nohang = frame.rdx & abi::wait::WNOHANG != 0;
    let want = if frame.rdi as i64 > 0 {
        frame.rdi as i64
    } else {
        -1
    };
    let process = crate::process::current_process().ok_or(abi::errno::ECHILD)?;

    // A bounded wait rather than an infinite one: the deadline is the
    // personality's own default, so a child that never exits fails the caller
    // instead of parking the thread forever.
    let (pid, status) = process
        .wait_child(want, thread::deadline_after_ms(0), nohang)
        .map_err(wait_errno)?;
    if pid == 0 {
        // `WNOHANG` with nothing to reap: Linux leaves `*status` untouched.
        return Ok(0);
    }

    let status = translate_status(status);
    if frame.rsi != 0 {
        lerr(crate::user::copy_to_user(
            frame.rsi as usize,
            &(status as u32).to_le_bytes(),
        ))?;
    }
    if frame.r10 != 0 {
        // What Linux zeroes when it has no counters to report.
        let zeros = [0u8; core::mem::size_of::<abi::types::Rusage>()];
        lerr(crate::user::copy_to_user(frame.r10 as usize, &zeros))?;
    }
    Ok(pid)
}

/// The errno a failed wait reports.
///
/// Two of the kernel's codes are, from inside a wait, exactly what Linux
/// reports: a deliverable signal interrupts the wait, and a killed job ends it.
/// The shared table maps them to other numbers because elsewhere they mean
/// something else, so they are named here instead.
fn wait_errno(code: u64) -> u64 {
    if code == crate::signal::EINTR || code == crate::job::EKILLED {
        abi::errno::EINTR
    } else {
        super::errno(code)
    }
}

/// The Linux `wait` status word for a raw kernel exit status.
///
/// The kernel's encodings are far outside the range a program's own exit code
/// can reach, so the three kinds never collide: a fault, a signal, and a job
/// kill each carry their own base, and everything else is the low byte of the
/// value `exit` was given.
fn translate_status(status: u64) -> u64 {
    use crate::process::{FAULT_STATUS_BASE, KILLED_STATUS};
    use crate::signal::SIGNAL_STATUS_BASE;

    if status == KILLED_STATUS {
        return abi::signal::SIGKILL;
    }
    if (FAULT_STATUS_BASE..FAULT_STATUS_BASE + 32).contains(&status) {
        return fault_signal(status - FAULT_STATUS_BASE);
    }
    if (SIGNAL_STATUS_BASE..SIGNAL_STATUS_BASE + 64).contains(&status) {
        return (status - SIGNAL_STATUS_BASE) & 0x7F;
    }
    // A normal exit: `WIFEXITED` reads the low seven bits as zero and
    // `WEXITSTATUS` reads the byte above them.
    (status & 0xFF) << 8
}

/// The signal a fault at `vector` reports as the cause of death.
fn fault_signal(vector: u64) -> u64 {
    match vector {
        0 | 8 => abi::signal::SIGFPE, // divide error, x87 fault
        4 => abi::signal::SIGTRAP,    // breakpoint
        6 => abi::signal::SIGILL,     // invalid opcode
        17 => abi::signal::SIGBUS,    // alignment check
        _ => abi::signal::SIGSEGV,    // page fault, general protection, ...
    }
}

/// `execve(path, argv, envp)` — replace this process's image.
///
/// The path is resolved through the process's own root and the image read into
/// kernel memory, so the bytes parsed are the bytes loaded. The descriptor
/// table, the pid, the root, and the personality all survive; the address
/// space, the signal dispositions, and the stack do not, exactly as for a
/// native `exec`. Any failure before the replacement leaves the old image
/// running — except for the one case where the old image is already gone, and
/// that one ends the process rather than returning.
pub fn execve(frame: &mut InterruptFrame, domain: &Domain) -> u64 {
    match prepare(frame, domain) {
        Ok(()) => 0,
        Err(errno) => abi::errno::fail(errno) as u64,
    }
}

/// Everything `execve` does before the frame is rewritten to the new image.
///
/// Errors are positive Linux errnos, because that is what every step reports:
/// the path copiers and the image reader speak the personality's numbering
/// already, and the loader's kernel codes are translated once here.
fn prepare(frame: &mut InterruptFrame, domain: &Domain) -> LResult<()> {
    let path = copy_path(frame.rdi as usize)?;
    let argv = read_vector(
        frame.rsi as usize,
        super::start::MAX_ARGS,
        super::start::MAX_ARG_BYTES,
    )?;
    let envp = read_vector(
        frame.rdx as usize,
        super::start::MAX_ENV,
        super::start::MAX_ENV_BYTES,
    )?;
    let image = read_file_at(domain, path.slice(), crate::sys::MAX_IMAGE_BYTES)?;

    // A file that is not an ELF image is `ENOEXEC`, however it failed to
    // parse: the program asked to run something that is not one.
    let parsed = crate::elf::parse(&image).map_err(|_| abi::errno::ENOEXEC)?;
    let phdr = parsed.phdr_vaddr().ok_or(abi::errno::EACCES)?;
    let info = super::start::Info {
        phdr,
        phnum: parsed.phnum(),
        phent: parsed.phent(),
        entry: parsed.entry,
    };

    let before = domain.charged();
    let borrowed: Vec<&[u8]> = argv.iter().map(|arg| arg.as_slice()).collect();
    let env: Vec<&[u8]> = envp.iter().map(|entry| entry.as_slice()).collect();
    let replacement = crate::elf::exec_linux(domain, &image, &borrowed, &env, &info).map(
        |(entry, rsp, released)| {
            domain.reset_linux_address_space(parsed.image_end());
            (entry, rsp, released)
        },
    );
    let (entry, rsp, released) = match replacement {
        Ok(installed) => installed,
        Err(crate::elf::EROLLBACK) => {
            // The replacement and its rollback both failed, so the saved
            // instruction and stack pointers no longer name a complete image.
            // Resuming would fault ring 3 on unmapped code or stack; stop the
            // process instead of returning an errno into an image that cannot
            // be resumed.
            crate::process::exit_current(crate::process::FAULT_STATUS_BASE + 14);
            crate::thread::exit();
        }
        Err(code) => return Err(super::errno(code)),
    };

    // The descriptor table survives, minus close-on-exec slots. Standard
    // descriptors are already installed for a Linux process and a program that
    // closed one expects it to stay closed, so nothing is recreated here.
    loop {
        let closed = { domain.linux_fds().take_first_cloexec() };
        if closed.is_none() {
            break;
        }
        drop(closed);
    }
    domain.clear_signal_actions();
    crate::thread::reset_signals();
    // The old image's TLS block is gone with its address space. The new image
    // establishes its own with `arch_prctl(ARCH_SET_FS)`, so the base starts
    // at zero rather than pointing at whatever the replaced program left.
    thread::set_fs_base(0);
    let after = domain.charged();
    domain.record_exec_evidence(
        before,
        after,
        released,
        domain.accounting_balanced(),
    );

    // Resume ring 3 at the new entry on the stack the loader laid out. The
    // replacement image starts with no general registers inherited from the
    // old image: Linux clears every GPR on exec, and leaving old values behind
    // would let a new program read state its predecessor left in registers.
    frame.rip = entry as u64;
    frame.rax = 0;
    frame.rbx = 0;
    frame.rcx = 0;
    frame.rdx = 0;
    frame.rbp = 0;
    frame.rdi = 0;
    frame.rsi = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.r10 = 0;
    frame.r11 = 0;
    frame.r12 = 0;
    frame.r13 = 0;
    frame.r14 = 0;
    frame.r15 = 0;
    // SAFETY: a ring-3 frame extends past `rflags` with the saved RSP and SS,
    // both of which are inside the stub's frame; the new stack is mapped.
    unsafe {
        let raw = frame as *mut InterruptFrame as *mut u64;
        raw.add(20).write(rsp as u64);
        raw.add(21).write(0x1B);
    }
    Ok(())
}

/// Copy a NULL-terminated vector of NUL-terminated strings out of user memory.
///
/// The ceilings are the ones the initial-stack writer enforces, so a vector
/// this accepts is one the stack can hold: `E2BIG` here is the same answer the
/// writer would have given, returned before any image is touched.
fn read_vector(ptr: usize, max_entries: usize, max_bytes: usize) -> LResult<Vec<Vec<u8>>> {
    if ptr == 0 {
        // A NULL vector is an empty one, which Linux accepts.
        return Ok(Vec::new());
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut index = 0usize;
    loop {
        if index >= max_entries {
            return Err(abi::errno::E2BIG);
        }
        let slot = ptr
            .checked_add(index * core::mem::size_of::<u64>())
            .ok_or(abi::errno::EFAULT)?;
        let mut word = [0u8; core::mem::size_of::<u64>()];
        lerr(crate::user::copy_from_user(slot, word.len(), &mut word))?;
        let address = u64::from_le_bytes(word) as usize;
        if address == 0 {
            return Ok(out);
        }
        let text = read_c_string(address, max_bytes)?;
        if out.try_reserve_exact(1).is_err() {
            return Err(abi::errno::ENOMEM);
        }
        out.push(text);
        index += 1;
    }
}

/// One NUL-terminated string of at most `max` bytes, without its terminator.
///
/// Each read stays inside one user page, so an unmapped page in the middle of
/// a string is `EFAULT` rather than a copy that quietly stops.
fn read_c_string(ptr: usize, max: usize) -> LResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut address = ptr;
    let mut done = 0usize;
    while done < max {
        let page_left = 0x1000 - (address & 0xFFF);
        let chunk = (max - done).min(page_left).min(64);
        let mut tmp = [0u8; 64];
        lerr(crate::user::copy_from_user(address, chunk, &mut tmp[..chunk]))?;
        if let Some(position) = tmp[..chunk].iter().position(|&byte| byte == 0) {
            if out.try_reserve_exact(position).is_err() {
                return Err(abi::errno::ENOMEM);
            }
            out.extend_from_slice(&tmp[..position]);
            return Ok(out);
        }
        if out.try_reserve_exact(chunk).is_err() {
            return Err(abi::errno::ENOMEM);
        }
        out.extend_from_slice(&tmp[..chunk]);
        address += chunk;
        done += chunk;
    }
    // No terminator inside the ceiling: the string is too long to put on the
    // stack, which is the same refusal the stack writer gives.
    Err(abi::errno::E2BIG)
}
