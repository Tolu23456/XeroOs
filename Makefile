KERNEL_ELF := target/x86_64-xero/debug/xero-kernel

BUILD      := build
PAYLOAD    := $(BUILD)/kernel64.bin
BOOT_OBJ   := $(BUILD)/boot32.o
BOOT_ELF   := $(BUILD)/xero-boot.elf
DISK       := $(BUILD)/disk.img

# Rust userland is a separate workspace. It is built before the kernel so
# build.rs only has to copy the finished ELFs; no cargo runs nested inside the
# kernel's cargo lock. The embedded images are stripped of debug sections but
# keep their exact loadable bytes.
USER_TARGET := user/target/x86_64-xero-user/debug
USER_ELFS   := $(BUILD)/rust_hello.elf $(BUILD)/xsh.elf $(BUILD)/xsh_child.elf \
	$(BUILD)/fsserver.elf $(BUILD)/fssupervisor.elf $(BUILD)/fsclient.elf \
	$(BUILD)/fsthreadbomb.elf $(BUILD)/fsreader.elf $(BUILD)/posixprobe.elf \
	$(BUILD)/blkdriver.elf
USER_STAMP  := $(BUILD)/user.stamp
USER_SOURCES := user/Cargo.toml user/Cargo.lock user/.cargo/config.toml \
	x86_64-xero-user.json user/libxero/Cargo.toml user/libxero/src/lib.rs \
	user/libxero/src/posix.rs \
	user/rust_hello/Cargo.toml user/rust_hello/src/main.rs \
	user/blkdriver/Cargo.toml user/blkdriver/src/main.rs \
	user/xsh/Cargo.toml user/xsh/src/main.rs \
	user/xsh_child/Cargo.toml user/xsh_child/src/main.rs \
	user/posixprobe/Cargo.toml user/posixprobe/src/main.rs \
	user/fsserver/Cargo.toml user/fsserver/src/bin/fsserver.rs \
	user/fsserver/src/bin/fssupervisor.rs user/fsserver/src/bin/fsclient.rs \
	user/fsserver/src/bin/fsthreadbomb.rs user/fsserver/src/bin/fsreader.rs

ACCEL ?= $(shell test -w /dev/kvm && echo kvm || echo tcg)
CPUFLAG := $(if $(filter kvm,$(ACCEL)),-cpu host,-cpu max)

QEMU := qemu-system-x86_64
QEMUFLAGS := -machine q35 -m 512M -smp 2 -display none -monitor none -no-reboot -device intel-iommu
# A real bus-mastering function for the IOMMU probe. Its default DMA mask is
# 28 bits, which would clamp the 0x1_0000_0000 device addresses back into low
# memory; the mask is widened so the probe exercises translation.
QEMUFLAGS += -device edu,dma_mask=0xffffffffffffffff
# A modern-only virtio console for the M8 driver. It is a bidirectional pipe:
# the guest's transmit line appears on `.out`, and the peer script writes the
# receive line into `.in` only after seeing the transmit line, so the boot test
# proves both queue directions. `disable-legacy` makes the function expose only
# the modern capability list, which is the path the driver is written for.
# `iommu_platform=on` makes QEMU route the function's DMA through the emulated
# IOMMU: without it the device uses the system address space and ignores VT-d,
# so the driver's device addresses would not translate.
CONSOLE_PIPE := $(BUILD)/vc0
CONSOLE_PEER := scripts/virtio-console-peer.sh
QEMUFLAGS += -chardev pipe,id=vc0,path=$(CONSOLE_PIPE)
QEMUFLAGS += -device virtio-serial-pci,disable-legacy=on,iommu_platform=on
QEMUFLAGS += -device virtconsole,chardev=vc0
# A modern virtio block function with a raw disk. Sector 0 holds a signature
# the kernel monitor requires from a device read, and sector 1 is written,
# flushed, and read back; the boot test greps the image afterwards. Sectors
# 8..592 hold the durable filesystem's two superblocks and two image slots.
QEMUFLAGS += -drive file=$(DISK),if=none,id=blk0,format=raw
QEMUFLAGS += -device virtio-blk-pci,disable-legacy=on,iommu_platform=on,drive=blk0
# The 32-bit stub is the multiboot kernel; the flat 64-bit image is placed at
# 1 MiB by the loader device. Keeping them separate means the boot ELF stays
# small no matter how large the kernel grows.
LOADFLAGS := -device loader,file=$(PAYLOAD),addr=0x100000,force-raw=on

.PHONY: all build kernel payload run test clean user

all: build

build: $(BOOT_ELF) $(PAYLOAD) $(DISK)

user: $(USER_STAMP)

$(USER_STAMP): $(USER_SOURCES)
	cd user && cargo build --offline
	@mkdir -p $(BUILD)
	@for elf in rust_hello xsh xsh_child fsserver fssupervisor fsclient fsthreadbomb fsreader posixprobe blkdriver; do \
		objcopy --strip-debug $(USER_TARGET)/$$elf $(BUILD)/$$elf.elf || exit 1; \
	done
	@touch $@

# Re-strip from cargo's output if an embedded ELF was deleted but the stamp
# survived. This runs no cargo, so it cannot re-enter the workspace lock.
$(USER_ELFS): $(USER_STAMP)
	@objcopy --strip-debug $(USER_TARGET)/$(notdir $(basename $@)) $@

kernel: $(USER_ELFS)
	XERO_RUST_HELLO_ELF=$(abspath $(BUILD)/rust_hello.elf) \
	XERO_XSH_ELF=$(abspath $(BUILD)/xsh.elf) \
	XERO_XSH_CHILD_ELF=$(abspath $(BUILD)/xsh_child.elf) \
	XERO_BLKDRIVER_ELF=$(abspath $(BUILD)/blkdriver.elf) \
	cargo build

payload: $(PAYLOAD)

$(PAYLOAD): kernel
	@mkdir -p $(BUILD)
	objcopy -O binary $(KERNEL_ELF) $(PAYLOAD)

# Sector 0 of the block test disk. The signature is host-side only; the user
# image never contains it, so the monitor can only observe it after a real
# device read. The remaining sectors give the write request room.
$(DISK):
	@mkdir -p $(BUILD)
	@printf 'XERO-BLK-SECTOR0' > $@
	@truncate -s 1048576 $@

$(BOOT_OBJ): boot/boot32.S boot/boot32.ld
	@mkdir -p $(BUILD)
	cd $(BUILD) && gcc -m32 -c ../boot/boot32.S -o boot32.o

$(BOOT_ELF): $(BOOT_OBJ) boot/boot32.ld
	ld -m elf_i386 -T boot/boot32.ld -o $(BOOT_ELF) $(BOOT_OBJ)

run: build
	@rm -f $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@mkfifo $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@set -eu; peer_pid=; cleanup() { if [ -n "$$peer_pid" ]; then kill "$$peer_pid" 2>/dev/null || true; wait "$$peer_pid" 2>/dev/null || true; fi; rm -f $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out; }; trap cleanup EXIT INT TERM; \
		sh $(CONSOLE_PEER) $(CONSOLE_PIPE).out $(CONSOLE_PIPE).in echo & peer_pid=$$!; \
		$(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) $(LOADFLAGS) -serial stdio -kernel $(BOOT_ELF)

# One guest boot is a hard deadline, not a latency assertion: a KVM boot
# finishes in seconds, while a TCG boot on a loaded host needs well over a
# minute. The suite still fails on a hang because the boot never prints its
# markers.
BOOT_DEADLINE := 30
ifneq ($(filter tcg,$(ACCEL)),)
BOOT_DEADLINE := 300
endif

test: build
	@rm -f serial.log $(BUILD)/serial.reboot.log $(BUILD)/vc0.log $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@mkfifo $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@printf 'XERO-BLK-SECTOR0' > $(DISK)
	@truncate -s 1048576 $(DISK)
	@set -eu; peer_pid=; cleanup() { if [ -n "$$peer_pid" ]; then kill "$$peer_pid" 2>/dev/null || true; wait "$$peer_pid" 2>/dev/null || true; fi; rm -f $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out; }; trap cleanup EXIT INT TERM; \
		sh $(CONSOLE_PEER) $(CONSOLE_PIPE).out $(CONSOLE_PIPE).in - $(BUILD)/vc0.log & peer_pid=$$!; \
		timeout $(BOOT_DEADLINE) $(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) $(LOADFLAGS) -serial file:serial.log -kernel $(BOOT_ELF) || true
	@cat serial.log
	@for probe in "xero: alive" "kernel base     :" "running at      :" "identity map    : dropped" "hardening       :" "tlbm   : ok (generation ack, quarantine, overlap)" "frames : ok" "paging : ok" "split  : ok" "range  : ok" "heap   : ok" "quota  : ok" "domain : ok" "handles: ok" "process: ok" "memobj : ok (zero-copy)" "exec-rb: ok (failed install restored the old image)" "names  : ok" "userptr: ok" "idt    : ok" "syscall: ok (fast path benchmark)" "caps   : ok (attenuation and revocation)" "fsproxy: ok (lineage, revoke" "mmio   : ok" "ring3  : ok" "teardown: ok" "userfault: ok" "nx     : ok" "init   : ok" "hello from ring 3" "user-pointer checks passed" "endpoint handle ok" "xero: namespace ok" "xero: supervisor ok" "ipc    : ok (queue, attenuated transfer)" "ipc    : ok (client -> server)" "ipc    : ok (blocking)" "acpi            :" "ioapic          :" "pci             : ok" "pci virtio      : ok" "iommu           : ok" "iommu dma       : ok" "dev             : ok" "dma    : ok (slpt, refusal, revoke)" "edu    : ok (bus-master isolation)" "virtio : ok (console tx+rx)" "virtio : ok (block transfer)" "irq    : ok (vector routed)" "jobs   : ok (fork bomb killed" "cpu-share: ok (" "thread-floor: ok (" "files  : ok (tmpfs, containment, read-only)" "fs-read-txn     : ok (shared cursor rollback serialized)" "fs              : ok" "signals: ok (handler, page repair, sigreturn)" "signals-eintr: ok (blocked wait interrupted)" "signals-async: ok (post, delivery, mask)" "signals-altstack: ok (onstack, nesting, clear)" "fs-mount: refusals ok" "fs-phasec: ok (rename, stat, enumerate, sync)" "fs-phasec: proxy ok (rename, stat, enumerate, sync)" "fs-mount: created mount=A epoch=1" "fs-mount: attached client=A" "fs-mount: multi-attach ok" "fs-mount: namespace ok (mounts, paths, refusals)" "fs-mmap: ok (server-backed private copy)" "fs-mmap: ok (shared writeback at unmap)" "fs-mmap: ok (executable copy, W^X)" "fs-mount: read-write ok" "fs-mount: close-reclaimed" "fs-rpc: big-io ok" "fs-rpc: ok (protocol v2, rings, credit)" "fs-durable: ok (snapshot, restart)" "fs-durable: lazy writeback (no sync)" "fs-mount: restart epoch=2" "fs-mount: stale=ESTALE" "fs-mount: revoke=EACCES" "fs-mount: mount-b-isolated" "fs-mount: concurrent-attach ok" "fs-mount: forged-widened=EACCES" "fs-mount: in-flight-killed" "fsproxy: stale reply drained" "thread-reserve: ok (service started at user ceiling)" "elf    : ok (entry, w^x, bad header)" "hello from ELF" "fds    : ok (child reads, parent sees write)" "exec   : ok (image replaced, handles kept)" "xero: exec ok" "rust   : ok (libxero, static ELF)" "posix  : ok (fd table, paths, metadata)" "linux-abi: hello from ring 3" "linux-abi: files ok (open, openat, read, write, stat, getdents64, pipe)" "linux  : ok (Linux ABI, stack, brk, mmap, fs)" "linux-abi: syscalls ok (stack, write, brk, mmap, munmap, W^X)" "linux-abi: procs ok (fork, clone, execve, wait4, kill, getpid)" "linux-abi: sig ok (arch_prctl, rt_sigaction, rt_sigreturn)" "linux-abi: misc ok (ids, prlimit, getrandom, dev/null, pread64, mprotect, sigprocmask)" "linux-abi: busybox ok (xh -c, ls, cat, pipes, console)" "linux-abi: exec-child" "linux: ok (static ELF, Linux ABI, stack, brk, mmap, fs, W^X, procs)" "linux  : ok (errno and personality translation)" "xero: rust userland ok" "xero: shell argv ok" "xero: shell busybox ok" "xero: shell busybox cat ok" "xero: shell ok" "xsh: run: isolated job" "xsh-child: argc=3 argv: child alpha beta" "shell  : ok (argv, exec child)" "xero: ipc server received" "xero: ipc capability transferred" "xero: ipc capability moved" "xero: shared memory ok" "xero: channel ok (4 records)" "xero: ipc timeout ok" "reap   : ok" "timer  : ok" "smp    : ok" "threads: ok" "apwork : ok" "preempt: ok" "bench  :"; do \
		grep -q "$$probe" serial.log || { echo "FAIL: missing '$$probe'"; exit 1; }; \
	done
	@if [ -f $(BUILD)/vc0.log ]; then grep -q "hello from virtio console" $(BUILD)/vc0.log || { echo "FAIL: console chardev did not receive output"; exit 1; }; else echo "FAIL: console chardev log missing"; exit 1; fi
	@dd if=$(DISK) bs=512 skip=1 count=1 2>/dev/null | grep -q "XERO-BLK-WRITE1" || { echo "FAIL: block write did not reach the disk image"; exit 1; }
	@dd if=$(DISK) bs=512 skip=8 count=1 2>/dev/null | grep -aq "XEROSB01" || { echo "FAIL: durable superblock missing from disk image"; exit 1; }
	@dd if=$(DISK) bs=512 skip=592 count=1 2>/dev/null | grep -aq "XEROLOG1" || { echo "FAIL: durable delta log missing from disk image"; exit 1; }
	@grep -aq "durable across restart" $(DISK) || { echo "FAIL: durable commit did not reach the disk image"; exit 1; }
	@grep -aq "lazy across reboot" $(DISK) || { echo "FAIL: background writeback did not reach the disk image"; exit 1; }
	@echo "reboot: second boot against the same disk image"
	@rm -f $(BUILD)/serial.reboot.log $(BUILD)/vc0.log $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@mkfifo $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@set -eu; peer_pid=; cleanup() { if [ -n "$$peer_pid" ]; then kill "$$peer_pid" 2>/dev/null || true; wait "$$peer_pid" 2>/dev/null || true; fi; rm -f $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out; }; trap cleanup EXIT INT TERM; \
		sh $(CONSOLE_PEER) $(CONSOLE_PIPE).out $(CONSOLE_PIPE).in - $(BUILD)/vc0.log & peer_pid=$$!; \
		timeout $(BOOT_DEADLINE) $(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) $(LOADFLAGS) -serial file:$(BUILD)/serial.reboot.log -kernel $(BOOT_ELF) || true
	@cat $(BUILD)/serial.reboot.log
	@for probe in "xero: alive" "virtio : ok (console tx+rx)" "virtio : ok (block transfer)" "init   : ok" "xero: shell ok" "fs-durable: recovered seq=" "fs-reboot: unsynced write survived" "fs-reboot: shared writeback survived" "fs-reboot: recommitted seq=" "fs-reboot: ok (durable tree survived a reboot)"; do \
		grep -q "$$probe" $(BUILD)/serial.reboot.log || { echo "FAIL: reboot missing '$$probe'"; exit 1; }; \
	done
	@grep -q "hello from virtio console" $(BUILD)/vc0.log || { echo "FAIL: reboot console chardev did not receive output"; exit 1; }
	@echo "torn: tear the newest log group and corrupt the spare snapshot, then boot again"
	@newest=$$(grep -o "fs-reboot: recommitted seq=[0-9]*" $(BUILD)/serial.reboot.log | head -n 1 | cut -d= -f2); \
	 if [ -z "$$newest" ]; then echo "FAIL: reboot log has no recommitted generation"; exit 1; fi; \
	 log=$$(grep -o "fs-durable: commit seq=$$newest log=[0-9]*" $(BUILD)/serial.reboot.log | tail -n 1 | cut -d= -f3); \
	 if [ -z "$$log" ]; then echo "FAIL: reboot committed no log group"; exit 1; fi; \
	 count=$$(od -An -tu2 -j $$((log * 512 + 12)) -N2 $(DISK) | tr -d ' '); \
	 gen_a=$$(od -An -tu8 -j 4112 -N8 $(DISK) | tr -d ' '); \
	 gen_b=$$(od -An -tu8 -j 4624 -N8 $(DISK) | tr -d ' '); \
	 if [ "$$gen_a" -lt "$$gen_b" ]; then spare=16; else spare=304; fi; \
	 echo "$$newest" > $(BUILD)/torn.expect; \
	 echo "torn: generation $$newest in $$count records at log sector $$log, spare slot $$spare"; \
	 if [ "$$count" -gt 0 ]; then target=$$((log + 1)); else target=$$log; fi; \
	 printf 'TORN-LOG-DATA' | dd of=$(DISK) bs=512 seek=$$target conv=notrunc 2>/dev/null; \
	 printf 'TORN-SLOT-DATA' | dd of=$(DISK) bs=512 seek=$$((spare + 280)) conv=notrunc 2>/dev/null
	@rm -f $(BUILD)/serial.torn.log $(BUILD)/vc0.log $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@mkfifo $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out
	@set -eu; peer_pid=; cleanup() { if [ -n "$$peer_pid" ]; then kill "$$peer_pid" 2>/dev/null || true; wait "$$peer_pid" 2>/dev/null || true; fi; rm -f $(CONSOLE_PIPE).in $(CONSOLE_PIPE).out; }; trap cleanup EXIT INT TERM; \
		sh $(CONSOLE_PEER) $(CONSOLE_PIPE).out $(CONSOLE_PIPE).in - $(BUILD)/vc0.log & peer_pid=$$!; \
		timeout $(BOOT_DEADLINE) $(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) $(LOADFLAGS) -serial file:$(BUILD)/serial.torn.log -kernel $(BOOT_ELF) || true
	@cat $(BUILD)/serial.torn.log
	@newest=$$(cat $(BUILD)/torn.expect); \
	 recovered=$$(grep -o "fs-durable: recovered seq=[0-9]*" $(BUILD)/serial.torn.log | head -n 1 | cut -d= -f2); \
	 if [ -z "$$recovered" ]; then echo "FAIL: torn boot log has no recovered generation"; exit 1; fi; \
	 if [ "$$recovered" -ne $$((newest - 1)) ]; then echo "FAIL: torn boot recovered $$recovered, want $$((newest - 1))"; exit 1; fi; \
	 for probe in "xero: alive" "fs-durable: recovered seq=$$recovered" "fs-reboot: unsynced write survived" "fs-reboot: ok (durable tree survived a reboot)"; do \
		grep -q "$$probe" $(BUILD)/serial.torn.log || { echo "FAIL: torn boot missing '$$probe'"; exit 1; }; \
	done
	@grep -q "hello from virtio console" $(BUILD)/vc0.log || { echo "FAIL: torn boot console chardev did not receive output"; exit 1; }
	@echo "PASS: xero booted (memory, interrupts, threads, SMP, and benchmark ok)"

clean:
	cargo clean
	cd user && cargo clean
	rm -rf $(BUILD) serial.log
