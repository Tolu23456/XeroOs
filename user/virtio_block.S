/*
 * Ring-3 virtio block driver: read sector 0.
 *
 * The kernel parses the function's PCI capability list and cannot expose the
 * raw config space to ring 3. It maps a five-page memory object and writes the
 * register layout into page 0:
 *
 *   [0]  common capability:  bar << 32 | offset
 *   [1]  notify capability:  multiplier << 32 | offset
 *   [2]  ISR offset
 *   [3]  device-config offset
 *   [4]  device-config length
 *   [5]  reserved
 *   [6]  reserved
 *   [7]  magic "VIRTBLK", written last
 *
 * The driver maps that object and the BAR the layout names. It negotiates
 * VIRTIO_F_VERSION_1, builds a split virtqueue in the object's remaining pages,
 * installs those pages in the device's VT-d domain, and issues one
 * VIRTIO_BLK_T_IN request for sector 0.
 *
 * The request is three descriptors: a 16-byte header the device reads, a
 * 512-byte data buffer the device writes, and a one-byte status the device
 * writes. The host test writes a signature into sector 0 of the disk image;
 * the user image does not contain that signature, so only a real device read
 * can produce it. The kernel monitor checks the DMA buffer directly.
 *
 * A failure after the object is mapped records a code in [OBJ + 72]. Every
 * `fail` path exits nonzero.
 */

.intel_syntax noprefix

.set OBJ,      0x3000000
.set BAR,      0x4000000
.set DESC,     0x1000            /* object page 1 */
.set AVAIL,    0x2000            /* object page 2 */
.set USED,     0x3000            /* object page 3 */
.set PAYLOAD,  0x4000            /* object page 4 */

.set REQ_HEADER, 0              /* header at page 4 + 0 */
.set REQ_DATA,   16             /* 512-byte data buffer */
.set REQ_STATUS, 528            /* one status byte after the data */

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

.set REQ_QUEUE, 0
.set BLK_T_IN,  0

.section .text
.global _start
_start:
    mov r12, rdi                /* device handle */
    mov r13, rsi                /* memory object handle */
    mov r15d, OBJ
    mov r14d, BAR

    /* Map the whole five-page object writable. */
    mov rdi, r13
    mov rsi, r15
    mov edx, 1
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail_nomap

    /* The kernel writes the magic last; anything else means no layout. */
    mov rbp, 10
    movabs rax, 0x004b4c4254524956  /* "VIRTBLK" */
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

    /* virtio-blk exposes one request queue. */
    mov rbp, 15
    movzx eax, word ptr [r14 + CC_NUM_QUEUES]
    test eax, eax
    jz fail

    mov word ptr [r14 + CC_QUEUE_SELECT], REQ_QUEUE
    movzx eax, word ptr [r14 + CC_QUEUE_SIZE]
    test eax, eax
    jz fail_code_16
    cmp eax, 256
    jbe 2f
    mov eax, 256                /* our descriptor page holds 256 entries */
2:
    mov word ptr [r14 + CC_QUEUE_SIZE], ax

    /* Install pages 1..4 in the device's second-level table. The device reads
       the header and descriptor rings and writes the data, used ring, and
       status, so the run is writable. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 1                  /* first page of the DMA run */
    mov r10d, 4                 /* descriptor, avail, used, payload */
    mov r8d, 1                  /* device may write */
    mov eax, 20                 /* SYS_DMA_MAP */
    syscall
    test rax, rax
    jle fail_code_17
    mov rbx, rax                /* device address of page 1 */

    mov qword ptr [r14 + CC_QUEUE_DESC], rbx
    lea rax, [rbx + 0x1000]
    mov qword ptr [r14 + CC_QUEUE_DRIVER], rax
    lea rax, [rbx + 0x2000]
    mov qword ptr [r14 + CC_QUEUE_DEVICE], rax

    mov word ptr [r14 + CC_QUEUE_ENABLE], 1
    movzx r9d, word ptr [r14 + CC_QUEUE_NOTIFY_OFF]

    /* Request header: type IN, no flags, sector 0. */
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 0], BLK_T_IN
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 4], 0
    mov qword ptr [r15 + PAYLOAD + REQ_HEADER + 8], 0

    /* Status starts at an impossible value so a missing write is visible. */
    mov byte ptr [r15 + PAYLOAD + REQ_STATUS], 0xff

    /* Descriptor 0: header, device reads, next 1. */
    lea rax, [rbx + 0x3000 + REQ_HEADER]
    mov qword ptr [r15 + DESC + 0], rax
    mov dword ptr [r15 + DESC + 8], 16
    mov word ptr [r15 + DESC + 12], 1       /* NEXT */
    mov word ptr [r15 + DESC + 14], 1       /* next = 1 */

    /* Descriptor 1: 512-byte data buffer, device writes, next 2. */
    lea rax, [rbx + 0x3000 + REQ_DATA]
    mov qword ptr [r15 + DESC + 16], rax
    mov dword ptr [r15 + DESC + 24], 512
    mov word ptr [r15 + DESC + 28], 3       /* NEXT | WRITE */
    mov word ptr [r15 + DESC + 30], 2       /* next = 2 */

    /* Descriptor 2: status byte, device writes, end of chain. */
    lea rax, [rbx + 0x3000 + REQ_STATUS]
    mov qword ptr [r15 + DESC + 32], rax
    mov dword ptr [r15 + DESC + 40], 1
    mov word ptr [r15 + DESC + 44], 2       /* WRITE */
    mov word ptr [r15 + DESC + 46], 0

    /* Available ring: publish descriptor 0. */
    mov word ptr [r15 + AVAIL + 0], 0       /* flags */
    mov word ptr [r15 + AVAIL + 2], 1       /* idx */
    mov word ptr [r15 + AVAIL + 4], 0       /* ring[0] = descriptor 0 */

    /* Used ring starts empty. */
    mov word ptr [r15 + USED + 0], 0
    mov word ptr [r15 + USED + 2], 0
    mov dword ptr [r15 + USED + 4], 0
    mov dword ptr [r15 + USED + 8], 0

    /* Arm the line before the device can assert it. This short wait only
       unmasks the entry; the completion itself is serviced by the interrupt
       loop below. */
    mov rdi, r12
    mov esi, 1                  /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall

    /* DRIVER_OK, then make the buffers visible before the doorbell. */
    mov byte ptr [r14 + CC_DEVICE_STATUS], 0x0f
    mfence

    /* Notify address = BAR + notify offset + queue_notify_off * multiplier. */
    mov rax, qword ptr [r15 + 8]
    mov rdx, rax
    shr rdx, 32                 /* multiplier */
    and eax, 0xffffffff         /* notify region offset */
    imul r9, rdx
    add rax, r9
    add rax, r14
    mov word ptr [rax], REQ_QUEUE

    /* Wait for the device's completion interrupt. Each wait unmasks the
       level-triggered entry, so an assertion that arrived earlier is delivered
       too. Every wake drains the ISR, which deasserts the line; a wake from a
       shared GSI is filtered by the used-ring check below. The loop is bounded
       and the device does not need another doorbell. */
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
    movzx eax, word ptr [r15 + USED + 2]
    cmp eax, 1
    je .Lcomplete
    dec ebp
    jnz .Lwait
    mov rbp, 18
    jmp fail
.Lcomplete:
    /* The used ring alone is not the proof: the device's queue interrupt must
       have been observed and its ISR drained. */
    test r10d, r10d
    jz fail_code_21
    /* The completed element must name descriptor 0. */
    mov eax, dword ptr [r15 + USED + 4]
    test eax, eax
    jnz fail_code_19

    /* Status 0 is VIRTIO_BLK_S_OK. */
    cmp byte ptr [r15 + PAYLOAD + REQ_STATUS], 0
    jne fail_code_20

    /* Publish the verdict for the monitor, then report on the serial line. */
    mov qword ptr [r15 + 64], 1
    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
5:
    jmp 5b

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
fail_code_20:
    mov rbp, 20
    jmp fail
fail_code_21:
    mov rbp, 21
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
ok:
    .ascii "xero: virtio block ok\n"
ok_end:
bad:
    .ascii "xero: virtio block failed\n"
bad_end:
