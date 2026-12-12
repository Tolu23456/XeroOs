# ADR-0057: Per-job tmpfs storage accounting

- **Status:** accepted and implemented (owner decision, 2026-12-12)
- **Context:** M9 kernel tmpfs, M10 job budgets
- **Closes:** audit finding 15 in
  [`../security-audit-2026-12-12.md`](../security-audit-2026-12-12.md)

## Problem

The tmpfs charged every file byte to one global counter. A job that held a
writable directory capability, or shared one with another job, could consume the
whole mount allowance. The global cap kept total kernel memory bounded, but it
did not keep one workload from making every other job's write fail with
`ENOMEM`. Order II says nothing may take more than its share, so the bound needs
an owner.

## Decision

Every filesystem node records the job storage share that pays for its bytes.
There are two ceilings:

- the mount-wide `MAX_TMPFS_BYTES` (128 KiB), unchanged; and
- `MAX_JOB_FS_BYTES` (64 KiB) per job.

A write reserves the growth from both. It charges the mount counter first and
then the owning job's counter; if the job share refuses, the mount charge is
returned immediately. A node decrements both counters when its last reference
drops, so an open description that outlives an unlink keeps paying until it is
closed.

The owner is the job that created the node. A writable subtree shared or
transferred to another job keeps that owner: the audit explicitly permits a
defined owner as well as per-writer charging, and an immutable owner avoids
splitting one file's bytes across several counters when several jobs write the
same description. A job can therefore consume at most its own share through a
shared tree; it cannot reach the remaining mount allowance and starve every
sibling.

The accounting object (`job::FsQuota`) is separate from the job record. A node
holds an `Arc<FsQuota>`, the job holds the same object, and nothing points back
at a node. This keeps a shared node's charge stable after its creating job's
domains are gone, refunds exactly once, and cannot form a capability-graph
cycle. Child jobs receive a fresh share, so nested jobs cannot pool their
allowances.

Boot self-tests run before `thread::init` installs a current thread and per-CPU
pointer. A node created in that window gets a one-off share; it is still bounded
by the mount ceiling and refunds on drop. Per-job accounting starts with the
first scheduler thread.

## Verification

`fs::self_test` now runs two independent shares. One writes four maximum-size
files, reaches exactly `MAX_JOB_FS_BYTES`, and is refused one more byte. A
second share then writes a maximum-size file while the first is full, proving
that one job no longer drains the mount. Both shares return to zero when their
nodes drop.

## Limits

The owner is fixed at node creation. A future per-writer accounting model could
charge growth to whichever job performs the write, but that requires splitting
refunds among contributors and is not needed to close the finding. Directories
do not charge bytes. The mount ceiling still applies on top of every job share.
