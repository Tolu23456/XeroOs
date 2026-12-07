# ADR-0020: Capability namespaces

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Capability handles are per-domain slot indices. They name authority inside one
domain, but they cannot be handed to another domain as a name: slot 4 on the
client and slot 4 on the server are unrelated. Endpoints already transfer a
handle from one table to another (ADR-0015), and memory objects share frames
(ADR-0016), but there is no way for a service to publish an entry point that a
client can find later. The supervisor in M7 needs exactly that: start a service,
register it under a name, and let a client resolve the name instead of relying on
a channel established before the service existed.

## Decision

- **A namespace is an object, not a global table.** `Object::Namespace` holds a
  fixed-capacity table of `name -> Cap`. There is no process-wide or system-wide
  name registry in the kernel. Whoever holds a namespace handle chooses which
  names that handle can see, and a domain that holds no namespace handle cannot
  resolve anything. Names are 1..=32 bytes, opaque and compared byte-for-byte.
- **The table owns its entries.** Binding takes ownership of the capability and
  stores a strong reference. A name therefore outlives the domain that bound it,
  and a lookup clones the stored capability into a fresh handle in the caller's
  table. The same endpoint can be handed out many times without the namespace
  being consumed.
- **Bind moves, and a failed bind gives the capability back.** `SYS_BIND` takes
  the capability out of the caller's table before it inserts it, so a binder
  cannot keep using the handle it published. If the bind is rejected (bad name,
  table full) the capability is reinstalled rather than dropped. Losing
  authority because the table was full would be a silent, unrecoverable failure.
- **Rights.** `BIND` adds or replaces a name; `LOOKUP` resolves one. Bind also
  requires `GRANT`, because it moves the capability into another container. The
  `NAMESPACE` preset is `BIND | LOOKUP | GRANT | CONTROL`. A namespace handle
  without `BIND` is read-only; without `LOOKUP` it is write-only. A domain can
  therefore pass out a lookup-only view of a table without giving the recipient
  the power to add names.
- **Replacement, not growth.** Binding an existing name swaps the capability in
  place. New names are refused once the table holds 64 entries, which bounds the
  memory a single binder can pin behind one handle.
- **No namespace-in-namespace.** A namespace that contains itself, or a cycle
  between two namespaces, would hold a strong reference to itself forever. Bind
  rejects a capability whose object is a namespace. A future hierarchical
  namespace needs weak entries or explicit revocation before this restriction can
  lift.
- **Syscalls.** `SYS_NAMESPACE_CREATE` (11) installs a fresh namespace and
  returns its handle. `SYS_BIND` (12) takes `rdi` namespace handle, `rsi` name
  pointer, `rdx` length, `r10` capability handle. `SYS_LOOKUP` (13) takes `rdi`
  namespace handle, `rsi` name pointer, `rdx` length, and returns a new handle or
  `ENOENT`.

## Consequences

- A client can resolve a service that started before the client. The supervisor
  can create a namespace, place it in a domain's table, and let the domain add
  and resolve entries under its own policy.
- Lookup is not attenuated per requester and the resolved handle cannot be
  revoked. A name is a convenience over capability transfer, not an access
  control layer; authority still comes from the rights on the handle the
  namespace hands out.
- Namespaces are flat. There are no directories, no relative names, and no
  inheritance. Those can be built in user space as namespaces of namespaces once
  the kernel can express a weak reference.
- Names are not persistent. A namespace lives only as long as a handle to it
  exists; the kernel has no on-disk registry.
- The kernel self-test covers bind, lookup, replace, miss, and the failed-bind
  hand-back. `init` proves the syscall path: it binds an endpoint as `echo`, sees
  the moved handle return `EBADF`, resolves the name to a fresh handle, and sends
  and receives a message through it.
