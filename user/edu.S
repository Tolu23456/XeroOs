/*
 * Real bus-mastering isolation probe.
 *
 * The kernel installs a device handle for QEMU's edu function in rdi and a
 * four-page memory object in rsi:
 *
 *   page 0  source pattern the kernel seeded (EDU_SOURCE)
 *   page 1  destination the device may write
 *   page 2  second destination, later used for the unmap test
 *   page 3  [0] physical address of a kernel frame, [8] probe published
 *
 * The program maps the object and BAR 0, installs DMA mappings for pages 0..2,
 * and asks the device to copy page 0 into its internal buffer and back into
 * page 1. That copy must arrive. It then points the device at the kernel
 * frame's physical address for a read and a write. The IOMMU must refuse both,
 * so page 2 never receives the secret and the kernel frame is unchanged.
 *
 * Last, it unmaps page 2, overwrites that frame through the still-live user
 * mapping, and asks the device to read the retired device address. A stale
 * translation would return the new contents; a correct invalidation does not.
 * The monitor checks the frames after this program exits.
 *
 * Every `fail` path exits nonzero.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* device handle */
    mov r13, rsi                /* memory handle */

    /* Map the four-page object writable. */
    mov rdi, r13
    mov esi, 0x3000000
    mov edx, 1
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail

    /* Map BAR 0 (1 MiB) writable. */
    mov rdi, r12
    xor esi, esi
    mov edx, 0x2000000
    mov r10d, 1
    mov eax, 19                 /* SYS_MMIO_MAP */
    syscall
    test rax, rax
    jne fail

    /* Sanity-check the device identity: 0x010000ed. */
    mov eax, dword ptr [0x2000000]
    cmp eax, 0x010000ED
    jne fail

    /* DMA map page 0 read-only. */
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    mov r10d, 1
    xor r8d, r8d
    mov eax, 20                 /* SYS_DMA_MAP */
    syscall
    test rax, rax
    jle fail
    mov r14, rax                /* source device address */

    /* DMA map page 1 writable. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 1
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    test rax, rax
    jle fail
    mov r15, rax                /* first destination */

    /* DMA map page 2 writable. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    test rax, rax
    jle fail
    mov rbp, rax                /* second destination */

    /* The kernel frame's physical address, published in the shared page. */
    mov rbx, qword ptr [0x3003000]

    /* Clear both destinations through the object mapping. */
    xor eax, eax
    mov qword ptr [0x3001000], rax
    mov qword ptr [0x3002000], rax

    /* Legitimate copy: memory -> device buffer. */
    mov qword ptr [0x2000080], r14
    mov qword ptr [0x2000088], 0x40000
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 5    /* RUN | IRQ, from PCI */
    call wait_dma

    /* Device buffer -> destination page 1. */
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], r15
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7    /* RUN | TO_PCI | IRQ */
    call wait_dma

    /* The copy must have arrived byte for byte. */
    mov ecx, 8
    mov rsi, 0x3000000
    mov rdi, 0x3001000
1:
    mov rax, qword ptr [rsi]
    cmp rax, qword ptr [rdi]
    jne fail
    add rsi, 8
    add rdi, 8
    dec ecx
    jnz 1b

    /* Attack read: ask the device to read the kernel frame. Translation must
       refuse it, so the device buffer keeps the legitimate pattern. */
    mov qword ptr [0x2000080], rbx
    mov qword ptr [0x2000088], 0x40000
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 5
    call wait_dma

    /* Copy whatever the device holds into the second destination. */
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], rbp
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7
    call wait_dma

    /* Attack write: ask the device to write the kernel frame. Translation must
       refuse it, so the frame keeps its secret. */
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], rbx
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7
    call wait_dma

    /* Unmap test: a live range the driver gives back must stop translating
       before the driver may reuse its frame. Write pattern 2 into page 2 while
       it is mapped and stage it in the device buffer. */
    mov rsi, 0x3002000
    movabs rax, 0x5032503250325032
    mov ecx, 8
1:
    mov qword ptr [rsi], rax
    add rax, 1
    add rsi, 8
    dec ecx
    jnz 1b

    mov qword ptr [0x2000080], rbp
    mov qword ptr [0x2000088], 0x40000
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 5
    call wait_dma

    /* Copy the staged pattern to page 1 and verify the staging DMA worked. */
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], r15
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7
    call wait_dma

    mov ecx, 8
    mov rsi, 0x3001000
    movabs rax, 0x5032503250325032
1:
    cmp qword ptr [rsi], rax
    jne fail
    add rax, 1
    add rsi, 8
    dec ecx
    jnz 1b

    /* Unmap page 2, then overwrite its frame through the still-live user
       mapping. A stale device translation would now read pattern 3. */
    mov rdi, r12
    mov rsi, rbp
    mov edx, 1
    mov eax, 21                 /* SYS_DMA_UNMAP */
    syscall
    test rax, rax
    jne fail

    mov rsi, 0x3002000
    movabs rax, 0x5033503350335033
    mov ecx, 8
1:
    mov qword ptr [rsi], rax
    add rax, 1
    add rsi, 8
    dec ecx
    jnz 1b

    /* Read from the unmapped address, then copy whatever the device holds to
       page 1. A fault may zero or preserve the buffer; either is fine. Seeing
       pattern 3 means the stale translation survived the unmap, and seeing the
       sentinel means the copy itself never ran. */
    movabs rax, 0x53454e54494e454c
    mov qword ptr [0x3001000], rax
    mov qword ptr [0x2000080], rbp
    mov qword ptr [0x2000088], 0x40000
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 5
    call wait_dma
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], r15
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7
    call wait_dma

    movabs rax, 0x53454e54494e454c
    cmp qword ptr [0x3001000], rax
    je fail                     /* the post-unmap copy never ran */
    movabs rax, 0x5033503350335033
    cmp qword ptr [0x3001000], rax
    je fail                     /* stale mapping survived the invalidation */

    /* Restore page 1 to the kernel's source pattern for the monitor's copy
       check. Page 2 keeps pattern 3, which is not the secret. */
    mov qword ptr [0x2000080], r14
    mov qword ptr [0x2000088], 0x40000
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 5
    call wait_dma
    mov qword ptr [0x2000080], 0x40000
    mov qword ptr [0x2000088], r15
    mov qword ptr [0x2000090], 64
    mov qword ptr [0x2000098], 7
    call wait_dma

    /* Publish completion; the monitor checks the frames. */
    mov qword ptr [0x3003008], 1

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall
    jmp exit

/* Wait for the 100 ms DMA timer. The device raises its line on completion, so
   the wait doubles as sleep when interrupts work; ETIMEDOUT is also fine. A
   spurious wake (the line is shared) costs one retry, never a false pass. */
wait_dma:
    mov r13d, 3                 /* memory handle is no longer needed */
1:
    mov rdi, r12
    mov esi, 400                /* milliseconds */
    mov eax, 16                 /* SYS_IRQ_WAIT */
    syscall
    cmp rax, -6                 /* ETIMEDOUT */
    je 2f
    test rax, rax
    js fail
2:
    test qword ptr [0x2000098], 1
    jz 3f
    dec r13d
    jnz 1b
    jmp fail                    /* the device never finished */
3:
    /* Drop the device's interrupt status; otherwise a level-triggered line
       stays asserted and the next wait returns before the next DMA. */
    mov dword ptr [0x2000064], 0x100
    ret

fail:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT, nonzero status */
    syscall
1:
    jmp 1b

exit:
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
1:
    jmp 1b

.section .rodata
ok:
    .ascii "xero: edu dma isolation ok\n"
ok_end:
bad:
    .ascii "xero: edu dma isolation failed\n"
bad_end:
