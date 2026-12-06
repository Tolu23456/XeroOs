# Milestones

Each milestone is independently bootable and testable. No milestone is a
promise; it is an artifact.

| # | Milestone | Done when |
|---|-----------|-----------|
| M0 | Boot to Rust | Long mode reached, serial prints, `make test` passes |
| M1 | Memory | Frame allocator, paging API, kernel heap, boot self-tests pass |
| M2 | Interrupts | IDT, exception dispatch, LAPIC, one-shot timer, self-tests pass |
| M3 | Threads & SMP | Context switch, per-CPU run queues, second vCPU online, benchmarks |
| M4 | Domains | Per-domain page tables, syscall entry, address-space switching |
| M5 | Capabilities & IPC | Handle tables, rights, endpoints, fastpath send/receive |
| M6 | Zero-copy | Memory objects, shared channels, handle transfer |
| M7 | Family | `init`, namespace, supervisor, first service, crash-and-restart demo |
| M8 | Devices | IRQ routing, virtio console and block as user-space drivers |
| M9 | Files | RPC protocol, VFS server, tmpfs, file handles |
| M10 | Programs | POSIX layer, ELF loader, first real static binary |
| M11 | Linux | Linux syscall personality, run busybox |
| M12 | Network | virtio-net driver, TCP/IP server, sockets |

**Status:** M0–M5 are complete. M6 is partly done: capabilities transfer over
endpoints and `MemoryObject` pages map zero-copy into several domains. Shared
channels (paired rings) are next.

After M12: SMP scaling, IOMMU, live service upgrade, snapshots, Linux ABI
coverage, and performance hardening.
