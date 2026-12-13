/*
 * Exec and inherited-handle probe.
 *
 * The kernel hands this flat image a read-only directory and a writable one,
 * just like the files probe. From ring 3 it proves:
 *
 *   1. SYS_SPAWN_FDS clones file descriptions into a child, and the child reads
 *      one and writes through the other;
 *   2. the parent's description shares the child's offset, while a freshly
 *      opened description over the same node starts at zero and sees the
 *      child's bytes;
 *   3. a handle attenuated to drop GRANT makes SYS_SPAWN_FDS return EACCES and
 *      creates no child;
 *   4. SYS_EXEC refuses a writable-executable image with EACCES and leaves the
 *      caller running;
 *   5. a valid SYS_EXEC replaces this image, keeps the handle table, and the new
 *      image opens `hello` through the inherited directory handle and prints
 *      `xero: exec ok`.
 *
 * Failure prints `xero: exec FAIL <stage>` and exits nonzero.
 *
 * Stack layout: [rsp+0] read handle, [rsp+8] write handle, [rsp+16] scratch,
 * [rsp+24] child status, [rsp+32..63] read buffer, [rsp+64] stage byte,
 * [rsp+80..95] handle array for the ungrantable spawn.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 128
    cld
    mov rbx, rdi                /* read-only base subtree */
    mov r12, rsi                /* writable tmp subtree */

    /* 1. open base/hello for reading */
    mov rdi, rbx
    lea rsi, [rip + hello_name]
    mov edx, hello_name_end - hello_name
    mov r10d, 1
    mov eax, 25                 /* SYS_OPEN */
    syscall
    test rax, rax
    jle fail1
    mov [rsp], rax

    /* 2. create tmp/note and keep the writable description */
    mov rdi, r12
    lea rsi, [rip + note_name]
    mov edx, note_name_end - note_name
    xor r10d, r10d              /* mode 0: regular file */
    mov eax, 29                 /* SYS_CREATE */
    syscall
    test rax, rax
    jle fail2
    mov [rsp + 8], rax

    /* 3. spawn the child with both descriptions */
    lea rdi, [rip + child_elf]
    mov esi, child_elf_end - child_elf
    xor edx, edx                /* caller's job */
    lea r10, [rsp]
    mov r8d, 2
    xor r9d, r9d                /* no argument block */
    mov eax, 42                 /* SYS_SPAWN_FDS */
    syscall
    test rax, rax
    jle fail3
    mov [rsp + 16], rax

    /* 4. wait for status 0 */
    mov rdi, rax
    lea rsi, [rsp + 24]
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail4
    cmp qword ptr [rsp + 24], 0
    jne fail5

    mov rdi, [rsp + 16]
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    /* 5. the child advanced the shared writable description to EOF */
    mov rdi, [rsp + 8]
    lea rsi, [rsp + 32]
    mov edx, 32
    mov eax, 26                 /* SYS_READ */
    syscall
    test rax, rax
    jne fail5

    /* 6. reopen the node: a fresh description starts at offset zero */
    mov rdi, r12
    lea rsi, [rip + note_name]
    mov edx, note_name_end - note_name
    mov r10d, 1
    mov eax, 25
    syscall
    test rax, rax
    jle fail5
    mov [rsp + 16], rax

    mov rdi, rax
    lea rsi, [rsp + 32]
    mov edx, 32
    mov eax, 26
    syscall
    cmp rax, marker_end - marker
    jne fail5
    lea rdi, [rsp + 32]
    lea rsi, [rip + marker]
    mov ecx, marker_end - marker
    repe cmpsb
    jne fail5

    mov rdi, [rsp + 16]
    mov eax, 6
    syscall

    /* 7. attenuate the read handle until it no longer carries GRANT */
    mov rdi, [rsp]
    mov esi, 40                 /* READ | CONTROL */
    mov eax, 17                 /* SYS_ATTENUATE */
    syscall
    test rax, rax
    jle fail6
    mov [rsp + 16], rax

    /* 8. a spawn with an ungrantable handle is EACCES and makes no child */
    mov rax, [rsp + 16]
    mov [rsp + 80], rax
    mov rax, [rsp + 8]
    mov [rsp + 88], rax
    lea rdi, [rip + child_elf]
    mov esi, child_elf_end - child_elf
    xor edx, edx
    lea r10, [rsp + 80]
    mov r8d, 2
    xor r9d, r9d                /* no argument block */
    mov eax, 42
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail7

    mov rdi, [rsp + 16]
    mov eax, 6
    syscall

    /* 9. exec with a writable-executable image is refused */
    lea rdi, [rip + exec_wx_elf]
    mov esi, exec_wx_elf_end - exec_wx_elf
    xor edx, edx                /* no argument block */
    mov eax, 41                 /* SYS_EXEC */
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail8

    /* 10. a valid exec replaces this image; it never returns */
    lea rdi, [rip + exec_elf]
    mov esi, exec_elf_end - exec_elf
    xor edx, edx                /* no argument block */
    mov eax, 41
    syscall
    jmp fail9

fail1:
    mov bl, '1'
    jmp fail
fail2:
    mov bl, '2'
    jmp fail
fail3:
    mov bl, '3'
    jmp fail
fail4:
    mov bl, '4'
    jmp fail
fail5:
    mov bl, '5'
    jmp fail
fail6:
    mov bl, '6'
    jmp fail
fail7:
    mov bl, '7'
    jmp fail
fail8:
    mov bl, '8'
    jmp fail
fail9:
    mov bl, '9'
fail:
    mov [rsp + 64], bl
    mov byte ptr [rsp + 65], 10
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2                  /* SYS_WRITE */
    syscall
    lea rdi, [rsp + 64]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT */
    syscall

.section .rodata
bad:
    .ascii "xero: exec FAIL "
bad_end:
hello_name:
    .ascii "hello"
hello_name_end:
note_name:
    .ascii "note"
note_name_end:
marker:
    .ascii "child wrote\n"
marker_end:

.balign 16
child_elf:
.incbin CHILD_ELF
child_elf_end:

.balign 16
exec_elf:
.incbin EXEC_ELF
exec_elf_end:

.balign 16
exec_wx_elf:
.incbin WX_EXEC_ELF
exec_wx_elf_end:
