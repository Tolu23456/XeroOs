/*
 * Ring-3 virtio block driver: read, write, flush, read back.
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
 *   [5]  driver scratch (notify address)
 *   [6]  reserved
 *   [7]  magic "VIRTBLK", written last
 *
 * Pages 1..4 are the descriptor table, available ring, used ring, and payload.
 * The driver maps the object and the BAR, negotiates VIRTIO_F_VERSION_1, and
 * installs the queue in the device's VT-d domain. It then issues four requests
 * on one queue:
 *
 *   1. read sector 0 (the host's signature)
 *   2. write a pattern to sector 1
 *   3. flush
 *   4. read sector 1 back and compare the pattern
 *
 * Each request completes through the grant's interrupt. The driver copies the
 * first read into a proof slot in page 0, and the host also checks sector 1 of
 * the disk image after QEMU exits, so both DMA directions are proven outside
 * the driver's own bookkeeping.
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

.set NOTIFY_WORD,   40
.set STAGE_WORD,    64
.set WRITE_WORD,    80
.set REQUESTS_WORD, 88
.set READ0_PROOF,   96
.set READ1_PROOF,   112

.set REQ_HEADER, 0
.set REQ_DATA,   16
.set REQ_STATUS, 528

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
.set BLK_T_IN,    0
.set BLK_T_OUT,   1
.set BLK_T_FLUSH, 4
.set VQ_DESC_F_NEXT,  1
.set VQ_DESC_F_WRITE, 2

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

    /* The host-side proof needs a real write to reach the disk, so require the
       device's FLUSH feature (low word bit 9). A driver that skips it can see
       success from a volatile cache that never reaches the image. */
    mov ecx, 1 << 9
    test eax, ecx
    jz fail_code_23

    /* Accept VERSION_1, and ACCESS_PLATFORM when the device offers it, since
       this function sits behind an IOMMU. Keep FLUSH in the low word. */
    mov edi, 1
    test edx, 2
    jz 1f
    or edi, 2
1:
    xor edx, edx
    mov dword ptr [r14 + CC_DRV_FEATURE_SELECT], 0
    mov dword ptr [r14 + CC_DRV_FEATURE], ecx
    mov dword ptr [r14 + CC_DRV_FEATURE_SELECT], 1
    mov dword ptr [r14 + CC_DRV_FEATURE], edi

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
    call .Lnotify_address
    mov qword ptr [r15 + NOTIFY_WORD], rax

    /* Available ring and used ring start empty. */
    mov word ptr [r15 + AVAIL + 0], 0
    mov word ptr [r15 + AVAIL + 2], 0
    mov word ptr [r15 + USED + 0], 0
    mov word ptr [r15 + USED + 2], 0
    mov dword ptr [r15 + USED + 4], 0
    mov dword ptr [r15 + USED + 8], 0

    /* Request 1: read sector 0. Header (device-read), data (device-write),
       status (device-write). */
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 0], BLK_T_IN
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 4], 0
    mov qword ptr [r15 + PAYLOAD + REQ_HEADER + 8], 0
    mov byte ptr [r15 + PAYLOAD + REQ_STATUS], 0xff

    lea rax, [rbx + 0x3000 + REQ_HEADER]
    mov qword ptr [r15 + DESC + 0], rax
    mov dword ptr [r15 + DESC + 8], 16
    mov word ptr [r15 + DESC + 12], VQ_DESC_F_NEXT
    mov word ptr [r15 + DESC + 14], 1

    lea rax, [rbx + 0x3000 + REQ_DATA]
    mov qword ptr [r15 + DESC + 16], rax
    mov dword ptr [r15 + DESC + 24], 512
    mov word ptr [r15 + DESC + 28], VQ_DESC_F_NEXT | VQ_DESC_F_WRITE
    mov word ptr [r15 + DESC + 30], 2

    lea rax, [rbx + 0x3000 + REQ_STATUS]
    mov qword ptr [r15 + DESC + 32], rax
    mov dword ptr [r15 + DESC + 40], 1
    mov word ptr [r15 + DESC + 44], VQ_DESC_F_WRITE
    mov word ptr [r15 + DESC + 46], 0

    mov word ptr [r15 + AVAIL + 4], 0
    mov word ptr [r15 + AVAIL + 2], 1

    /* Arm the line before the device can assert it. This short wait only
       unmasks the entry; the completions are serviced by later waits. */
    mov rdi, r12
    mov esi, 1                  /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall

    mov byte ptr [r14 + CC_DEVICE_STATUS], 0x0f  /* DRIVER_OK */
    mfence
    call .Lnotify
    xor r10d, r10d              /* queue interrupts observed */
    mov eax, 1
    call .Lwait_used
    cmp dword ptr [r15 + USED + 4], 0
    jne fail_code_19
    cmp byte ptr [r15 + PAYLOAD + REQ_STATUS], 0
    jne fail_code_30

    /* Keep the host signature where the monitor can check it after the data
       buffer is reused for the write. */
    lea rsi, [r15 + PAYLOAD + REQ_DATA]
    lea rdi, [r15 + READ0_PROOF]
    mov ecx, 16
    rep movsb

    /* Request 2: write the pattern to sector 1. */
    lea rdi, [r15 + PAYLOAD + REQ_DATA]
    xor eax, eax
    mov ecx, 512
    rep stosb
    lea rsi, [rip + blk_write]
    lea rdi, [r15 + PAYLOAD + REQ_DATA]
    mov ecx, 16
    rep movsb

    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 0], BLK_T_OUT
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 4], 0
    mov qword ptr [r15 + PAYLOAD + REQ_HEADER + 8], 1
    mov byte ptr [r15 + PAYLOAD + REQ_STATUS], 0xff

    /* Descriptor 1 becomes device-read for the write. */
    mov word ptr [r15 + DESC + 28], VQ_DESC_F_NEXT
    mov word ptr [r15 + AVAIL + 6], 0
    mov word ptr [r15 + AVAIL + 2], 2
    mfence
    call .Lnotify
    mov eax, 2
    call .Lwait_used
    cmp dword ptr [r15 + USED + 12], 0
    jne fail_code_19
    cmp byte ptr [r15 + PAYLOAD + REQ_STATUS], 0
    jne fail_code_31

    /* Request 3: flush, so the host can see the write on disk. Chain is header
       plus status; descriptor 1 is repurposed as the status buffer. */
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 0], BLK_T_FLUSH
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 4], 0
    mov qword ptr [r15 + PAYLOAD + REQ_HEADER + 8], 0
    mov byte ptr [r15 + PAYLOAD + REQ_STATUS], 0xff

    lea rax, [rbx + 0x3000 + REQ_STATUS]
    mov qword ptr [r15 + DESC + 16], rax
    mov dword ptr [r15 + DESC + 24], 1
    mov word ptr [r15 + DESC + 28], VQ_DESC_F_WRITE
    mov word ptr [r15 + DESC + 30], 0
    mov word ptr [r15 + AVAIL + 8], 0
    mov word ptr [r15 + AVAIL + 2], 3
    mfence
    call .Lnotify
    mov eax, 3
    call .Lwait_used
    cmp dword ptr [r15 + USED + 20], 0
    jne fail_code_19
    cmp byte ptr [r15 + PAYLOAD + REQ_STATUS], 0
    jne fail_code_32

    /* Request 4: read sector 1 back. Restore the full three-descriptor chain. */
    lea rdi, [r15 + PAYLOAD + REQ_DATA]
    xor eax, eax
    mov ecx, 512
    rep stosb

    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 0], BLK_T_IN
    mov dword ptr [r15 + PAYLOAD + REQ_HEADER + 4], 0
    mov qword ptr [r15 + PAYLOAD + REQ_HEADER + 8], 1
    mov byte ptr [r15 + PAYLOAD + REQ_STATUS], 0xff

    lea rax, [rbx + 0x3000 + REQ_DATA]
    mov qword ptr [r15 + DESC + 16], rax
    mov dword ptr [r15 + DESC + 24], 512
    mov word ptr [r15 + DESC + 28], VQ_DESC_F_NEXT | VQ_DESC_F_WRITE
    mov word ptr [r15 + DESC + 30], 2

    lea rax, [rbx + 0x3000 + REQ_STATUS]
    mov qword ptr [r15 + DESC + 32], rax
    mov dword ptr [r15 + DESC + 40], 1
    mov word ptr [r15 + DESC + 44], VQ_DESC_F_WRITE
    mov word ptr [r15 + DESC + 46], 0

    mov word ptr [r15 + AVAIL + 10], 0
    mov word ptr [r15 + AVAIL + 2], 4
    mfence
    call .Lnotify
    mov eax, 4
    call .Lwait_used
    cmp dword ptr [r15 + USED + 28], 0
    jne fail_code_19
    cmp byte ptr [r15 + PAYLOAD + REQ_STATUS], 0
    jne fail_code_33

    /* The read-back must be the pattern the driver wrote. */
    lea rsi, [rip + blk_write]
    lea rdi, [r15 + PAYLOAD + REQ_DATA]
    mov ecx, 16
    repe cmpsb
    jne fail_code_34

    /* The driver must have taken at least one device interrupt, not merely
       polled the used ring. */
    test r10d, r10d
    jz fail_code_21

    lea rsi, [r15 + PAYLOAD + REQ_DATA]
    lea rdi, [r15 + READ1_PROOF]
    mov ecx, 16
    rep movsb

    mov qword ptr [r15 + STAGE_WORD], 1
    mov qword ptr [r15 + WRITE_WORD], 1
    mov qword ptr [r15 + REQUESTS_WORD], 4

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
5:
    jmp 5b

/* Ring the request queue. Preserves r12..r15, rbx, rbp, r10. */
.Lnotify:
    mov rax, qword ptr [r15 + NOTIFY_WORD]
    mov word ptr [rax], REQ_QUEUE
    ret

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

/* Wait until the used ring's index reaches eax. Counts queue interrupts in
   r10d. Jumps to `fail` with code 18 on timeout. */
.Lwait_used:
    mov r9d, eax                /* target used index */
    mov ebp, 32                 /* bounded waits: 32 x 20 ms */
.Lwait_loop:
    mov rdi, r12
    mov esi, 20                 /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall
    test rax, rax
    js .Lwait_check             /* timeout: check completion anyway */
    /* Read and clear the ISR at BAR + isr offset. */
    mov eax, dword ptr [r15 + 0]    /* common offset */
    mov rdx, r14
    sub rdx, rax                    /* BAR base */
    mov eax, dword ptr [r15 + 16]   /* ISR offset */
    add rdx, rax
    movzx eax, byte ptr [rdx]
    test al, 1                      /* bit 0: queue interrupt */
    jz .Lwait_check
    inc r10d
.Lwait_check:
    movzx eax, word ptr [r15 + USED + 2]
    cmp eax, r9d
    jae .Lwait_done
    dec ebp
    jnz .Lwait_loop
    mov rbp, 18
    jmp fail
.Lwait_done:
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
fail_code_20:
    mov rbp, 20
    jmp fail
fail_code_30:
    mov rbp, 30
    jmp fail
fail_code_31:
    mov rbp, 31
    jmp fail
fail_code_32:
    mov rbp, 32
    jmp fail
fail_code_33:
    mov rbp, 33
    jmp fail
fail_code_34:
    mov rbp, 34
    jmp fail
fail_code_21:
    mov rbp, 21
    jmp fail
fail_code_23:
    mov rbp, 23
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
blk_write:
    .ascii "XERO-BLK-WRITE1\n"
blk_write_end:
ok:
    .ascii "xero: virtio block ok\n"
ok_end:
bad:
    .ascii "xero: virtio block failed\n"
bad_end:
