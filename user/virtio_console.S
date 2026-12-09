/*
 * Ring-3 virtio console driver: transmit and receive.
 *
 * The kernel parses the function's PCI capability list and cannot expose the
 * raw config space to ring 3. It maps a nine-page memory object and writes the
 * register layout into page 0:
 *
 *   [0]  common capability:  bar << 32 | offset
 *   [1]  notify capability:  multiplier << 32 | offset
 *   [2]  ISR offset
 *   [3]  device-config offset
 *   [4]  device-config length
 *   [5]  driver scratch (RX notify address)
 *   [6]  driver scratch (TX notify address)
 *   [7]  magic "VIRTCONS", written last
 *
 * Pages 1..4 are the receive descriptor table, available ring, used ring, and
 * payload; pages 5..8 are the same transmit structures. The driver maps the
 * object and the BAR the layout names, negotiates VIRTIO_F_VERSION_1, installs
 * the run in the device's VT-d domain, posts a receive buffer, transmits one
 * line, and waits for both completions through the grant's interrupt.
 *
 * The host sends a line only after it has read the transmitted one. The kernel
 * monitor checks the receive payload directly, so success is proven by a real
 * host-to-device transfer rather than the driver's bookkeeping.
 *
 * A failure after the object is mapped records a code in [OBJ + 72]. Every
 * `fail` path exits nonzero.
 */

.intel_syntax noprefix

.set OBJ,        0x3000000
.set BAR,        0x4000000
.set RX_DESC,    0x1000            /* object page 1 */
.set RX_AVAIL,   0x2000            /* object page 2 */
.set RX_USED,    0x3000            /* object page 3 */
.set RX_PAYLOAD, 0x4000            /* object page 4 */
.set TX_DESC,    0x5000            /* object page 5 */
.set TX_AVAIL,   0x6000            /* object page 6 */
.set TX_USED,    0x7000            /* object page 7 */
.set TX_PAYLOAD, 0x8000            /* object page 8 */

/* Layout-page fields the driver owns after the kernel fills the page. */
.set RX_NOTIFY_WORD, 40
.set TX_NOTIFY_WORD, 48
.set STAGE_WORD,     64
.set TX_LENGTH_WORD, 72
.set RX_LENGTH_WORD, 80

.set CC_DEV_FEATURE_SELECT, 0x00
.set CC_DEV_FEATURE,        0x04
.set CC_DRV_FEATURE_SELECT, 0x08
.set CC_DRV_FEATURE,        0x0c
.set CC_NUM_QUEUES,         0x12
.set CC_DEVICE_STATUS,      0x14
.set CC_QUEUE_SELECT,       0x16
.set CC_QUEUE_SIZE,         0x18
.set CC_QUEUE_ENABLE,       0x1c
.set CC_QUEUE_NOTIFY_OFF,   0x1e
.set CC_QUEUE_DESC,         0x20
.set CC_QUEUE_DRIVER,       0x28
.set CC_QUEUE_DEVICE,       0x30

.set RX_QUEUE, 0
.set TX_QUEUE, 1
.set VQ_DESC_F_WRITE, 2

.section .text
.global _start
_start:
    mov r12, rdi                /* device handle */
    mov r13, rsi                /* memory object handle */
    mov r15d, OBJ
    mov r14d, BAR

    /* Map the whole nine-page object writable. */
    mov rdi, r13
    mov rsi, r15
    mov edx, 1
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail_nomap

    /* The kernel writes the magic last; anything else means no layout. */
    mov rbp, 10
    movabs rax, 0x56495254434f4e53
    cmp qword ptr [r15 + 56], rax
    jne fail

    /* Decode the layout. */
    mov rax, qword ptr [r15 + 0]
    mov rbx, rax
    shr rbx, 32                 /* common BAR index */
    and eax, 0xffffffff         /* common offset */
    mov rbp, 11
    cmp ebx, 6
    jae fail

    /* Map the control BAR read/write at BAR. */
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r14
    mov r10d, 1                 /* writable */
    mov eax, 19                 /* SYS_MMIO_MAP */
    syscall
    test rax, rax
    jne fail_code_12
    mov eax, dword ptr [r15 + 0] /* common offset (low word) */
    add r14, rax                 /* BAR + common offset */

    /* Reset, acknowledge, and enter the driver state. */
    mov byte ptr [r14 + CC_DEVICE_STATUS], 0
    mov byte ptr [r14 + CC_DEVICE_STATUS], 1     /* ACKNOWLEDGE */
    mov byte ptr [r14 + CC_DEVICE_STATUS], 3     /* ACKNOWLEDGE|DRIVER */

    /* Read the device feature words. */
    mov dword ptr [r14 + CC_DEV_FEATURE_SELECT], 0
    mov eax, dword ptr [r14 + CC_DEV_FEATURE]
    mov dword ptr [r14 + CC_DEV_FEATURE_SELECT], 1
    mov edx, dword ptr [r14 + CC_DEV_FEATURE]

    /* VIRTIO_F_VERSION_1 is bit 32, the low bit of the high word. */
    mov rbp, 13
    test edx, 1
    jz fail

    /* Accept VERSION_1, and ACCESS_PLATFORM when the device offers it, since
       this function sits behind an IOMMU. */
    mov ecx, 1
    test edx, 2
    jz 1f
    or ecx, 2
1:
    xor eax, eax
    mov dword ptr [r14 + CC_DRV_FEATURE_SELECT], 0
    mov dword ptr [r14 + CC_DRV_FEATURE], eax
    mov dword ptr [r14 + CC_DRV_FEATURE_SELECT], 1
    mov dword ptr [r14 + CC_DRV_FEATURE], ecx

    mov byte ptr [r14 + CC_DEVICE_STATUS], 0x0b  /* FEATURES_OK */
    mov rbp, 14
    test byte ptr [r14 + CC_DEVICE_STATUS], 8
    jz fail

    /* Without multiport, queue 0 is the console receive queue and queue 1 is
       the transmit queue. */
    mov rbp, 15
    movzx eax, word ptr [r14 + CC_NUM_QUEUES]
    cmp eax, 2
    jb fail

    /* Install pages 1..8 in the device's second-level table. The device reads
       descriptors and the available ring, and writes the used rings, receive
       payload, and status. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 1                  /* first page of the DMA run */
    mov r10d, 8                 /* RX and TX rings plus payloads */
    mov r8d, 1                  /* device may write */
    mov eax, 20                 /* SYS_DMA_MAP */
    syscall
    test rax, rax
    jle fail_code_17
    mov rbx, rax                /* device address of object page 1 */

    /* Configure the receive queue. */
    mov word ptr [r14 + CC_QUEUE_SELECT], RX_QUEUE
    movzx eax, word ptr [r14 + CC_QUEUE_SIZE]
    test eax, eax
    jz fail_code_16
    cmp eax, 256
    jbe 2f
    mov eax, 256                /* one page holds 256 descriptors */
2:
    mov word ptr [r14 + CC_QUEUE_SIZE], ax
    mov qword ptr [r14 + CC_QUEUE_DESC], rbx
    lea rax, [rbx + 0x1000]
    mov qword ptr [r14 + CC_QUEUE_DRIVER], rax
    lea rax, [rbx + 0x2000]
    mov qword ptr [r14 + CC_QUEUE_DEVICE], rax
    mov word ptr [r14 + CC_QUEUE_ENABLE], 1
    movzx r9d, word ptr [r14 + CC_QUEUE_NOTIFY_OFF]
    call .Lnotify_address
    mov qword ptr [r15 + RX_NOTIFY_WORD], rax

    /* Configure the transmit queue. */
    mov word ptr [r14 + CC_QUEUE_SELECT], TX_QUEUE
    movzx eax, word ptr [r14 + CC_QUEUE_SIZE]
    test eax, eax
    jz fail_code_16
    cmp eax, 256
    jbe 3f
    mov eax, 256
3:
    mov word ptr [r14 + CC_QUEUE_SIZE], ax
    lea rax, [rbx + 0x4000]
    mov qword ptr [r14 + CC_QUEUE_DESC], rax
    lea rax, [rbx + 0x5000]
    mov qword ptr [r14 + CC_QUEUE_DRIVER], rax
    lea rax, [rbx + 0x6000]
    mov qword ptr [r14 + CC_QUEUE_DEVICE], rax
    mov word ptr [r14 + CC_QUEUE_ENABLE], 1
    movzx r9d, word ptr [r14 + CC_QUEUE_NOTIFY_OFF]
    call .Lnotify_address
    mov qword ptr [r15 + TX_NOTIFY_WORD], rax

    /* Receive descriptor 0: the device writes into the RX payload page. */
    lea rax, [rbx + 0x3000]
    mov qword ptr [r15 + RX_DESC + 0], rax
    mov dword ptr [r15 + RX_DESC + 8], 512
    mov word ptr [r15 + RX_DESC + 12], VQ_DESC_F_WRITE
    mov word ptr [r15 + RX_DESC + 14], 0

    /* Publish the receive buffer. */
    mov word ptr [r15 + RX_AVAIL + 0], 0    /* flags */
    mov word ptr [r15 + RX_AVAIL + 2], 1    /* idx */
    mov word ptr [r15 + RX_AVAIL + 4], 0    /* ring[0] = descriptor 0 */
    mov word ptr [r15 + RX_USED + 0], 0
    mov word ptr [r15 + RX_USED + 2], 0
    mov dword ptr [r15 + RX_USED + 4], 0
    mov dword ptr [r15 + RX_USED + 8], 0

    /* Transmit descriptor 0: the device reads the TX payload page. */
    lea rax, [rbx + 0x7000]
    mov qword ptr [r15 + TX_DESC + 0], rax
    mov dword ptr [r15 + TX_DESC + 8], msg_end - msg
    mov word ptr [r15 + TX_DESC + 12], 0    /* flags: device reads */
    mov word ptr [r15 + TX_DESC + 14], 0

    /* Publish the transmit buffer. */
    mov word ptr [r15 + TX_AVAIL + 0], 0
    mov word ptr [r15 + TX_AVAIL + 2], 1
    mov word ptr [r15 + TX_AVAIL + 4], 0
    mov word ptr [r15 + TX_USED + 0], 0
    mov word ptr [r15 + TX_USED + 2], 0
    mov dword ptr [r15 + TX_USED + 4], 0
    mov dword ptr [r15 + TX_USED + 8], 0

    /* Copy the line into the transmit payload. */
    lea rsi, [rip + msg]
    lea rdi, [r15 + TX_PAYLOAD]
    mov ecx, msg_end - msg
    rep movsb

    /* Arm the line before the device can assert it. This short wait only
       unmasks the entry; the completions are serviced by the loop below. */
    mov rdi, r12
    mov esi, 1                  /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall

    /* DRIVER_OK, then make the buffers visible before the doorbells. */
    mov byte ptr [r14 + CC_DEVICE_STATUS], 0x0f
    mfence

    mov rax, qword ptr [r15 + RX_NOTIFY_WORD]
    mov word ptr [rax], RX_QUEUE
    mov rax, qword ptr [r15 + TX_NOTIFY_WORD]
    mov word ptr [rax], TX_QUEUE

    /* Wait for both completions. Each wait unmasks the level-triggered entry,
       so an assertion that arrived while the driver was not blocked is
       delivered. Every wake drains the ISR; a wake from a shared GSI is
       filtered by the two used rings. */
    xor r10d, r10d              /* queue interrupts observed */
    mov ebp, 32                 /* bounded waits: 32 x 20 ms */
.Lwait:
    mov rdi, r12
    mov esi, 20                 /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall
    test rax, rax
    js .Lcheck                  /* timeout: check completion anyway */
    /* Read and clear the ISR at BAR + isr offset. */
    mov eax, dword ptr [r15 + 0]    /* common offset */
    mov rdx, r14
    sub rdx, rax                    /* BAR base */
    mov eax, dword ptr [r15 + 16]   /* ISR offset */
    add rdx, rax
    movzx eax, byte ptr [rdx]
    test al, 1                      /* bit 0: queue interrupt */
    jz .Lcheck
    inc r10d
.Lcheck:
    movzx eax, word ptr [r15 + RX_USED + 2]
    test eax, eax
    jz .Lagain
    movzx edx, word ptr [r15 + TX_USED + 2]
    test edx, edx
    jnz .Lcomplete
.Lagain:
    dec ebp
    jnz .Lwait
    mov rbp, 18
    jmp fail
.Lcomplete:
    /* The used rings alone are not the proof: a queue interrupt must have been
       observed and its ISR drained. */
    test r10d, r10d
    jz fail_code_21

    /* The device processed descriptor 0 on each queue. A transmit is
       read-only from the device's side, so its used length is legitimately
       zero; the receive length is the bytes the host sent. */
    mov eax, dword ptr [r15 + TX_USED + 4]
    test eax, eax
    jnz fail_code_19
    mov eax, dword ptr [r15 + RX_USED + 4]
    test eax, eax
    jnz fail_code_22

    mov eax, dword ptr [r15 + RX_USED + 8]
    test eax, eax
    jz fail_code_22
    mov qword ptr [r15 + RX_LENGTH_WORD], rax

    /* Publish the verdict for the monitor, then report on the serial line. */
    mov qword ptr [r15 + STAGE_WORD], 1
    mov qword ptr [r15 + TX_LENGTH_WORD], msg_end - msg
    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
5:
    jmp 5b

/* rax = BAR + notify region + queue_notify_off * multiplier.
   r14 is BAR + common offset, so remove that offset before adding the notify
   region, which the capability expresses relative to the BAR.
   Preserves r12..r15, rbx, rbp, r10. */
.Lnotify_address:
    mov rax, qword ptr [r15 + 8]
    mov rdx, rax
    shr rdx, 32                 /* multiplier */
    and eax, 0xffffffff         /* notify region offset */
    imul r9, rdx
    add rax, r9
    add rax, r14
    mov ecx, dword ptr [r15 + 0] /* common offset */
    sub rax, rcx
    ret

fail_code_12:
    mov rbp, 12
    jmp fail
fail_code_16:
    mov rbp, 16
    jmp fail
fail_code_17:
    mov rbp, 17
    jmp fail
fail_code_19:
    mov rbp, 19
    jmp fail
fail_code_21:
    mov rbp, 21
    jmp fail
fail_code_22:
    mov rbp, 22
    jmp fail

fail:
    mov qword ptr [r15 + 72], rbp
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT, nonzero status */
    syscall
6:
    jmp 6b

fail_nomap:
    mov edi, 1
    mov eax, 1
    syscall
7:
    jmp 7b

.section .rodata
msg:
    .ascii "xero: hello from virtio console\n"
msg_end:
ok:
    .ascii "xero: virtio console tx+rx ok\n"
ok_end:
bad:
    .ascii "xero: virtio console failed\n"
bad_end:
