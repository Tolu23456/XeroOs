# ADR-0027: Capability attenuation and revocation

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The architecture promises Order III: a domain may only touch what it was given,
and a holder may pass on a weaker subset of its rights, revocable at any time.
The implementation before this change did neither:

- `SYS_SEND_CAP` moved a capability with its existing rights unchanged, and
  `SYS_LOOKUP` installed a fresh capability from the namespace-stored rights, so
  a receiver always got everything the object carried.
- `SYS_CLOSE` cleared one handle. Other copies handed to other domains, and
  handles already resolved from a namespace entry, stayed valid. Replacing a
  namespace entry leaked the old authority forever.
- Handle generation was 15 bits (`0x7FFF`). A slot reused 32,767 times wrapped
  and an old handle could name the new occupant: a textbook ABA problem.

These are not cosmetic. Capability transfer that cannot narrow rights is a
privilege-escalation path, and revocation that only closes one handle does not
let a service reclaim authority from a component it no longer trusts.

## Decision

- **Rights masks are kernel-validated.** `Rights::ALL` is the union of every
  defined bit. `Rights::from_mask` rejects any value with a bit outside `ALL`
  and any value that does not fit in a `u32`. A caller cannot introduce
  authority by setting a reserved bit and hoping a future kernel interprets it.
- **Attenuation is a separate syscall.** `SYS_ATTENUATE` (17) takes a handle
  and a mask. It looks the handle up with `Rights::NONE` (a liveness check that
  also fails a revoked handle), calls `Cap::attenuate`, and installs the result.
  `attenuate` refuses unless the requested rights are a subset of the source's
  rights, so the check is `requested ⊆ granted` in the kernel, not a user-space
  convention. An empty mask is rejected with `EINVAL`; there is no way to mint a
  do-nothing capability.
- **Revocation is a shared cell, not a handle operation.** Every capability
  created by `Domain::install_cap` opens an `Arc<Revocation>`. Attenuation
  clones that `Arc` instead of creating a new one, and transfer or namespace
  resolution installs the `Cap` itself (via `Domain::install`) so the lineage is
  preserved. `SYS_REVOKE` (18) requires `CONTROL` and sets the shared flag.
  `Cap::allows` is the single predicate every lookup and syscall uses, so a
  revoked capability fails with `EACCES` on every path, including one added
  later that forgot a special case.
- **Namespace replacement is a revocation point.** Binding over an existing
  name swaps in the new capability and revokes the old lineage. `lookup` skips
  entries whose capability is revoked. A handle a client resolved before a
  service re-registration therefore stops working instead of silently retaining
  the old authority.
- **Generation is 47 bits.** Handles are `generation:47 | index:16` with bit 63
  clear, so they stay positive for user code. A slot must be reused 2^47 times
  before an old handle can alias the new occupant. Retiring a slot outright is
  unnecessary at this scale, and the wider generation costs nothing because
  handles are already 64-bit.

## Consequences

- The two existing rights-only sharing paths keep working: the IPC server gets
  `RECV`, the client `SEND`, and each is still checked. Attenuation now also
  lets a sender derive a weaker handle before transferring it, rather than
  relying on the endpoint to have been created with the right mask.
- A ring-3 `caps` probe proves the behaviour from user mode: attenuate to
  `SEND`, confirm `RECV` is `EACCES`, confirm widening and reserved bits are
  refused, confirm a `SEND`-only handle cannot revoke, then revoke the parent
  and confirm both parent and child fail. A kernel self-test additionally
  covers the `Arc` sharing directly.
- Revocation withdraws authority; it does not close handles or unmap pages.
  Removing an existing mapping or an already-issued device/DMA grant is a
  separate operation. The next security increments are killable waits, a
  non-executable direct map, and a persistent accounting owner for
  `MemoryObject`.
- There is still no per-requester attenuation policy on `lookup`: an entry
  carries the rights it was bound with, and the kernel will not silently widen
  or narrow them. A service that wants weaker clients must bind weaker entries
  or hand out attenuated handles explicitly.
