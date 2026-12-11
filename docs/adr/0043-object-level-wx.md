# ADR-0043: W^X is a property of a memory object

- **Status:** accepted
- **Date:** 2026-12-11

## Context

`SYS_MAP` refused a single request that asked for both write and execute, but
that is a property of one call, not of the pages. A `MemoryObject` can be
mapped many times and into several domains. A caller could map the same object
writable at one address and executable at another, or send the handle to a
second domain that installs the executable alias. The result is a writable
alias of code, which is exactly the primitive W^X is meant to remove. The
earlier per-call check could not see the other mapping.

## Decision

A `MemoryObject` carries a permanent role, claimed by its first writable or
executable mapping:

- A read-only mapping does not constrain the object.
- A writable mapping claims `WRITE`; an executable mapping claims `EXEC`.
- A later mapping may be read-only or repeat the same role, but the opposite
  role is refused before any page-table entry is installed.
- A single mapping that asks for both roles is always refused.

`Domain::map_object` calls `MemoryObject::claim` after the address and
free-range checks and before installing PTEs, so two CPUs cannot both pass the
check and then install conflicting aliases. `SYS_MAP` keeps its earlier
per-request check so a writable-executable request fails with `EACCES` and does
not consume the object's role.

The claim is permanent. There is no `mprotect`, and a buffer that has been
written cannot later be made executable. A program that needs executable code
loads it through the ELF loader, which maps each private segment with exactly
its header rights; shared data objects remain data.

A failed install after a successful claim (for example, a page-table
allocation failure) leaves the role claimed. This is conservative: the object
may refuse a later executable alias even though no writable PTE was ever
installed. It cannot cause an unsafe mapping.

## Consequences

- W^X now holds across mappings and across domains, not only within one
  syscall.
- The kernel self-test maps one object writable and read-only in two roots,
  then requires an executable alias to be refused.
- There is no way to turn a writable buffer into code in place. That is a
  deliberate limitation; a future `mprotect` would need reference-counted
  roles or a copy to a fresh object, not a weakening of this rule.
- Device mappings are not `MemoryObject`s and keep their own grant checks.

## Non-goals

- Per-mapping `mprotect` or role release.
- Executable shared libraries or a JIT.
- Replacing the ELF loader's per-segment rights with object roles; private
  image segments are not shared objects.
