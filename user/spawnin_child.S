/*
 * Child for the extended `SYS_SPAWN_IN` probe.
 *
 * Unlike the legacy flat spawn path, this image is entered with `rsp` at the
 * `xeroboot` bootstrap area. It proves, from ring 3, that the kernel wrote the
 * header, copied one argument, cloned one handle, and that the cloned handle
 * actually carries authority: the child sends one word to the inherited
 * endpoint. A nonzero exit status names the failed step.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov rax, 0x746f6f626f726578 /* b"xeroboot" */
    cmp qword ptr [rsp], rax
    jne fail1
    cmp qword ptr [rsp + 8], 1              /* one argument */
    jne fail1
    cmp qword ptr [rsp + 24], 0             /* envp is null in this ABI */
    jne fail1
    cmp qword ptr [rsp + 32], 1             /* one inherited handle */
    jne fail1

    /* argv[0] points at the NUL-terminated string "ok". */
    mov rax, [rsp + 16]
    mov rcx, [rax]
    cmp byte ptr [rcx], 'o'
    jne fail2
    cmp byte ptr [rcx + 1], 'k'
    jne fail2
    cmp byte ptr [rcx + 2], 0
    jne fail2

    /* The inherited handle must work: send one word to the parent. */
    mov rdi, [rsp + 40]
    mov rsi, 0x5A5A
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov r9d, 1000               /* timeout in milliseconds */
    mov eax, 4                  /* SYS_SEND */
    syscall
    test rax, rax
    jne fail3

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

fail1:
    mov edi, 1
    jmp exit
fail2:
    mov edi, 2
    jmp exit
fail3:
    mov edi, 3
exit:
    mov eax, 1                  /* SYS_EXIT */
    syscall
    jmp exit
