# ADR-0018: User-space channels over memory objects

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Memory objects (ADR-0016) let two domains map the same frames, and endpoints
(ADR-0014) carry small messages. Bulk data still needs a convention for how a
producer and a consumer use that shared page and how the consumer learns that
new data arrived. The kernel could own a `Channel` object with a ring and
notification state, or the ring protocol could live in user space.

## Decision

- **No kernel `Channel` object yet.** A channel is a user-space layout over a
  `MemoryObject` plus an endpoint for notification. The kernel only moves the
  handle and delivers the notification; it never copies or interprets records.
  This keeps policy (record size, capacity, backpressure) where the services
  that use it can change it.
- **Layout.** One page: an 8-byte tag at offset 0 (a sanity check), a `u64`
  head at 8, a `u64` tail at 16, then fixed-size records of four words starting
  at offset 32. The producer writes a record, advances the head after the record
  is complete, and sends one notification describing how many records are
  ready. The consumer reads up to the head, verifies each record, and advances
  the tail.
- **Notification is separate from data.** The bootstrap endpoint already gives
  the client `SEND` and the server `RECV`, so the client uses it to say "the
  ring has N records" while the records themselves sit in the shared page.
  The endpoint stays the ordering and wakeup mechanism; the memory object is
  the payload.
- **Proof.** The client creates a page, maps it writable, writes four records,
  publishes the head, transfers the handle, and sends a `0xC0FFEE` notification
  with the count. The server maps the same page read-only at a different
  address, checks the tag, receives the notification, and verifies the head,
  the empty tail, and every record. The monitor asserts
  `xero: channel ok (4 records)`.

## Consequences

- A channel costs one shared mapping and one endpoint; no per-channel kernel
  state, no syscall on the data path.
- The ring is single-producer/single-consumer as written. Multiple producers
  need an atomic claim on the head or an external lock; multiple consumers need
  a claim on the tail.
- A full ring has no kernel backpressure: the producer must check the head and
  tail and decide to drop, retry, or block on a user-space signal. That is a
  deliberate deferral until a service needs it.
- The kernel cannot validate record contents, so each side must treat the ring
  as untrusted input, just like any other shared memory.
- A kernel `Channel` object with paired rings and a wait queue remains an option
  if bulk IPC later needs kernel-enforced flow control.
