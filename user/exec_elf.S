/*
 * The image installed by SYS_EXEC.
 *
 * Exec keeps the domain, its job, and its whole handle table, so the base
 * directory handle the old image held is still live. The kernel also puts the
 * domain's live handles after the bootstrap header at the top of the fresh
 * stack; [rsp + 40] is the first one. This payload opens `hello`, reads it,
 * prints a marker that only the new image emits, and exits 0.
 *
 * Failure statuses: 5 means the inherited directory handle did not open the
 * file, 6 means the read did not match the file's bytes.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, [rsp + 40]         /* first inherited handle: base directory */
    sub rsp, 64
    cld

    mov rdi, r12
    lea rsi, [rip + hello_name]
    mov edx, hello_name_end - hello_name
    mov r10d, 1                 /* read */
    mov eax, 25                 /* SYS_OPEN */
    syscall
    test rax, rax
    jle fail_open
    mov r13, rax

    mov rdi, r13
    mov rsi, rsp
    mov edx, 32
    mov eax, 26                 /* SYS_READ */
    syscall
    cmp rax, hello_end - hello
    jne fail_read
    lea rdi, [rsp]
    lea rsi, [rip + hello]
    mov ecx, hello_end - hello
    repe cmpsb
    jne fail_read

    lea rdi, [rip + marker]
    mov esi, marker_end - marker
    mov eax, 2                  /* SYS_WRITE */
    syscall

    mov rdi, r13
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

fail_open:
    mov edi, 5
    jmp fail
fail_read:
    mov edi, 6
fail:
    mov eax, 1
    syscall

.section .rodata
hello_name:
    .ascii "hello"
hello_name_end:
hello:
    .ascii "hello from tmpfs\n"
hello_end:
marker:
    .ascii "xero: exec ok\n"
marker_end:
