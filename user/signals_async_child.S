/*
 * Static ELF64 helper for the asynchronous-signal probe (M10 B6b).
 *
 * The parent spawns this image with `SYS_SPAWN_FDS`, inheriting one writable
 * memory object. The bootstrap header's first handle is at `[rsp + 40]`. The
 * child maps that object at 0x60000000 and uses it as a command and status
 * channel:
 *
 *   0x00 magic    handler writes 0x5157
 *   0x08 beat     incremented once per loop iteration
 *   0x10 command  parent writes; child clears after acting
 *   0x18 status   child writes (1 masked, 2 unmasked, 3 waiting, 4 EINTR ok)
 *   0x20 hits     incremented by the handler
 *   0x28 snapshot hits before the interruptible receive
 *
 * Commands: 1 mask SIGUSR1, 2 unmask, 3 exit, 4 interruptible receive.
 * The receive loop repeats until one `SYS_RECV` returns `EINTR` with the
 * handler having run during that call, which only the kernel's return-to-user
 * delivery can guarantee.
 *
 * Every failure exits with status 5.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, [rsp + 40]         /* inherited shared-memory handle */
    sub rsp, 128
    cld

    /* Map the shared object writable at a fixed address. */
    mov rdi, r12
    mov esi, 0x60000000
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail_map

    /* Zero the whole page so the parent sees a clean channel. */
    xor eax, eax
    mov rdi, 0x60000000
    mov ecx, 512
    rep stosq

    /* Create the endpoint the interruptible receive waits on. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    syscall
    test rax, rax
    js fail_endpoint
    mov r13, rax

    /* Install the SIGUSR1 handler. */
    xor edi, edi
    mov esi, 10                 /* SIGUSR1 */
    lea rdx, [rip + handler]
    lea r10, [rip + restorer]
    xor r8d, r8d
    mov eax, 37                 /* SYS_SIGNAL */
    syscall
    test rax, rax
    jne fail_install

loop:
    inc qword ptr [0x60000008]  /* heartbeat */
    mov rax, qword ptr [0x60000010]
    test rax, rax
    jz no_command

    cmp rax, 1
    je cmd_mask
    cmp rax, 2
    je cmd_unmask
    cmp rax, 3
    je cmd_exit
    cmp rax, 4
    je cmd_eintr
    jmp fail_command

cmd_mask:
    mov rdi, 2                  /* set mask */
    xor esi, esi
    mov edx, 1 << 10            /* SIGUSR1 */
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail_mask
    mov qword ptr [0x60000010], 0
    mov qword ptr [0x60000018], 1
    jmp loop

cmd_unmask:
    mov rdi, 2
    xor esi, esi
    xor edx, edx
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail_unmask
    mov qword ptr [0x60000010], 0
    mov qword ptr [0x60000018], 2
    jmp loop

cmd_eintr:
    mov qword ptr [0x60000018], 3
    mov qword ptr [0x60000010], 0
eintr_loop:
    mov rax, qword ptr [0x60000020]
    mov qword ptr [0x60000028], rax
    mov rdi, r13
    lea rsi, [rsp]
    xor edx, edx                /* bounded default wait */
    mov eax, 5                  /* SYS_RECV */
    syscall
    cmp rax, -11                /* EINTR */
    jne fail_not_eintr
    mov rax, qword ptr [0x60000020]
    cmp rax, qword ptr [0x60000028]
    je fail_no_handler
    mov qword ptr [0x60000018], 4
    jmp loop

cmd_exit:
    xor edi, edi
    mov eax, 1
    syscall
    ud2

no_command:
    mov eax, 0                  /* SYS_PING: a return-to-user boundary */
    syscall
    jmp loop

handler:
    cmp rdi, 10
    jne fail_signal
    mov qword ptr [0x60000000], 0x5157
    inc qword ptr [0x60000020]
    ret                         /* to the restorer below the interrupted stack */

restorer:
    mov eax, 38                 /* SYS_SIGRETURN */
    syscall
    ud2

fail_map:        mov bl, 'a'
    jmp fail
fail_endpoint:   mov bl, 'b'
    jmp fail
fail_install:    mov bl, 'c'
    jmp fail
fail_command:    mov bl, 'd'
    jmp fail
fail_mask:       mov bl, 'e'
    jmp fail
fail_unmask:     mov bl, 'f'
    jmp fail
fail_not_eintr:  mov bl, 'g'
    jmp fail
fail_no_handler: mov bl, 'h'
    jmp fail
fail_signal:     mov bl, 'i'
    jmp fail
fail:
    mov byte ptr [0x60000030], bl
    mov byte ptr [0x60000031], 10
    lea rdi, [rip + fail_text]
    mov esi, fail_text_end - fail_text
    mov eax, 2
    syscall
    lea rdi, [0x60000030]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 5
    mov eax, 1                  /* SYS_EXIT */
    syscall
    ud2

.section .rodata
fail_text:
    .ascii "xero: async child FAILED\n"
fail_text_end:
