KERNEL_ELF := target/x86_64-xero/debug/xero-kernel

BUILD      := build
PAYLOAD    := $(BUILD)/kernel64.bin
BOOT_OBJ   := $(BUILD)/boot32.o
BOOT_ELF   := $(BUILD)/xero-boot.elf

ACCEL ?= $(shell test -w /dev/kvm && echo kvm || echo tcg)
CPUFLAG := $(if $(filter kvm,$(ACCEL)),-cpu host,-cpu max)

QEMU := qemu-system-x86_64
QEMUFLAGS := -machine q35 -m 512M -smp 2 -display none -monitor none -no-reboot

.PHONY: all build kernel payload run test clean

all: build

build: $(BOOT_ELF)

kernel:
	cargo build

payload: $(PAYLOAD)

$(PAYLOAD): kernel
	@mkdir -p $(BUILD)
	objcopy -O binary $(KERNEL_ELF) $(PAYLOAD)

$(BOOT_OBJ): boot/boot32.S boot/boot32.ld $(PAYLOAD)
	@mkdir -p $(BUILD)
	cd $(BUILD) && gcc -m32 -c ../boot/boot32.S -o boot32.o

$(BOOT_ELF): $(BOOT_OBJ) boot/boot32.ld
	ld -m elf_i386 -T boot/boot32.ld -o $(BOOT_ELF) $(BOOT_OBJ)

run: $(BOOT_ELF)
	$(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) -serial stdio -kernel $(BOOT_ELF)

test: $(BOOT_ELF)
	@rm -f serial.log
	@timeout 20 $(QEMU) $(QEMUFLAGS) -accel $(ACCEL) $(CPUFLAG) -serial file:serial.log -kernel $(BOOT_ELF) || true
	@cat serial.log
	@for probe in "xero: alive" "kernel base     :" "running at      :" "identity map    : dropped" "hardening       :" "frames : ok" "paging : ok" "split  : ok" "range  : ok" "heap   : ok" "quota  : ok" "domain : ok" "handles: ok" "process: ok" "memobj : ok (zero-copy)" "names  : ok" "userptr: ok" "idt    : ok" "syscall: ok (fast path benchmark)" "caps   : ok (attenuation and revocation)" "mmio   : ok" "ring3  : ok" "teardown: ok" "userfault: ok" "nx     : ok" "init   : ok" "hello from ring 3" "user-pointer checks passed" "endpoint handle ok" "xero: namespace ok" "xero: supervisor ok" "ipc    : ok (queue)" "ipc    : ok (client -> server)" "ipc    : ok (blocking)" "acpi            :" "ioapic          :" "pci             : ok" "dev             : ok" "irq    : ok (vector routed)" "xero: ipc server received" "xero: ipc capability transferred" "xero: ipc capability moved" "xero: shared memory ok" "xero: channel ok (4 records)" "xero: ipc timeout ok" "reap   : ok" "timer  : ok" "smp    : ok" "threads: ok" "apwork : ok" "preempt: ok" "bench  :"; do \
		grep -q "$$probe" serial.log || { echo "FAIL: missing '$$probe'"; exit 1; }; \
	done
	@echo "PASS: xero booted (memory, interrupts, threads, SMP, and benchmark ok)"

clean:
	cargo clean
	rm -rf $(BUILD) serial.log
