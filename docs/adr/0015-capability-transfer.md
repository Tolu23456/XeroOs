# ADR-0015: Capability transfer over endpoints

- **Status:** accepted
- **Date:** 2026-12-06

## Context

M5 gave domains endpoint handles, and generation tags made stale handles safe.
The next step in the family model is a handshake: a domain must be able to pass
a capability to another domain through the message channel it was already
granted. Without transfer, every shared object would have to be bootstrapped by
the kernel.

## Decision

- **A message carries an optional capability.** `ipc::Message` is four `u64`
  words plus `Option<Cap>`. The queue and the direct-handoff slot both hold the
  whole message, so the capability travels with it.
- **`SYS_SEND_CAP` (7).** `rdi` is the endpoint handle, `rsi` is the capability
  to transfer, and `rdx`/`r10`/`r8`/`r9` are the four words. The endpoint
  handle must carry `SEND`; the transferred handle must carry `GRANT`.
- **Move, not copy.** `Domain::take_cap` removes the sender's handle and bumps
  the slot generation before the message is enqueued. The sender cannot use the
  handle again, even if the message is still in flight.
- **Receive layout.** `SYS_RECV` writes five words to the user pointer: the new
  handle (or zero when the message carried no capability), then the four
  message words. The kernel installs the capability in the receiver's table
  with the rights it already had; the receiver gets a fresh handle.
- **Reserve a slot.** `SYS_RECV` checks for a free handle slot before it
  blocks. If the table is full it returns `ENOMEM` and leaves the message in
  the queue, so the capability is not lost. Domains are single-threaded today,
  so the slot cannot be taken while the receiver waits.
- **Ownership in flight.** Between `SYS_SEND_CAP` and the matching receive the
  capability is owned by the queued message, not by either domain. Dropping the
  endpoint or the queue drops it; a blocked sender holds it on its kernel
  stack.
- **Proof.** The client creates an endpoint, sends its handle to the server,
  and then proves the old handle returns `EBADF`. The server receives a new
  handle, sends and receives on it to show both rights survived, and still gets
  `EACCES` when it tries to send on its receive-only bootstrap handle. The
  monitor asserts `xero: ipc capability moved` and
  `xero: ipc capability transferred`.

## Consequences

- Transfer is move-only. Duplication, attenuation on transfer, and revocation
  are not implemented; a `SYS_DUP`/`SYS_DERIVE` pair comes with the wider
  capability work.
- One capability per message. Bulk handle sets or zero-copy memory objects need
  a different object (M6).
- The four-word payload is still fixed. `SYS_RECV` now writes 40 bytes instead
  of 32; every user program that receives must use the new layout.
- A full receiver table parks the capability in the queue rather than failing
  the send. The sender has already lost its handle, so it cannot retry with a
  different route; a real protocol needs a reply or a timeout.
- A blocked `SYS_SEND_CAP` keeps the capability on the sender's kernel stack.
  If the sender is killed before the message lands, the capability is dropped.
  That is safe, but it means send completion and capability ownership are the
  same event for now.
- Capabilities in the queue hold `Arc<Object>` references. The queue depth is
  bounded, so the reference count is bounded too.
