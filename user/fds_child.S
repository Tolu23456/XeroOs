/*
 * A static ELF64 child that uses inherited file descriptions.
 *
 * `SYS_SPAWN_FDS` puts the child handle numbers after the bootstrap header at
 * the top of the initial stack: [rsp + 40] is the read-only description of
 * `base/hello`, [rsp + 48] the writable description of `tmp/note`. The child
 * reads the first and writes a marker through the second, then exits 0. The
 * parent still owns both descriptions, so this proves the capability was
 * cloned rather than moved.
 *
 * Failure statuses are distinct: 3 means the inherited read failed, 4 means the
 * inherited write failed.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, [rsp + 40]         /* inherited read-only file handle */
    mov r13, [rsp + 48]         /* inherited writable file handle */
    sub rsp, 64                 /* buffer below the bootstrap array */
    cld

    mov rdi, r12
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

    mov rdi, r13
    lea rsi, [rip + marker]
    mov edx, marker_end - marker
    mov eax, 27                 /* SYS_FILE_WRITE */
    syscall
    cmp rax, marker_end - marker
    jne fail_write

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

fail_read:
    mov edi, 3
    mov eax, 1
    syscall

fail_write:
    mov edi, 4
    mov eax, 1
    syscall

.section .rodata
hello:
    .ascii "hello from tmpfs\n"
hello_end:
marker:
    .ascii "child wrote\n"
marker_end:
