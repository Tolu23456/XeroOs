.intel_syntax noprefix
.section .text
.global _start
_start:
    sub rsp, 32
    cld
    mov r12, rsi                  /* real tmpfs Dir */
    /* fabricated manager -> EBADF */
    mov edi, 0
    mov esi, 0x123456
    mov r9d, 1
    mov eax, 35
    syscall
    cmp rax, -3
    jne fail
    /* tmpfs Dir as manager -> EACCES */
    mov rsi, r12
    mov eax, 35
    syscall
    cmp rax, -4
    jne fail
    /* timeout bounds and unknown operation are EINVAL */
    mov rsi, r12
    xor r9d, r9d
    mov eax, 35
    syscall
    cmp rax, -2
    jne fail
    mov r9d, 60001
    mov eax, 35
    syscall
    cmp rax, -2
    jne fail
    mov edi, 2
    mov r9d, 1
    mov eax, 35
    syscall
    cmp rax, -2
    jne fail
    /* tmpfs attach is EINVAL */
    mov rdi, r12
    mov esi, 1
    mov eax, 36
    syscall
    cmp rax, -2
    jne fail
    /* fabricated attach is EBADF */
    mov edi, 0x123456
    mov esi, 1
    mov eax, 36
    syscall
    cmp rax, -3
    jne fail
    /* attach timeout bounds are EINVAL after a valid tmpfs handle */
    mov rdi, r12
    xor esi, esi
    mov eax, 36
    syscall
    cmp rax, -2
    jne fail
    mov esi, 60001
    mov eax, 36
    syscall
    cmp rax, -2
    jne fail
    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2
    syscall
    xor edi, edi
    mov eax, 1
    syscall
fail:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall
.section .rodata
ok: .ascii "fs-mount: refusals ok\n"
ok_end:
bad: .ascii "fs-mount: refusals FAIL\n"
bad_end:
