/*
 * A real static ELF64 payload for the loader probe.
 *
 * The loader maps this image from its `PT_LOAD` segments, not as a flat blob.
 * The first check reads a word from `.bss`: fresh frames are zeroed by the
 * allocator and the loader also zeroes the `p_memsz - p_filesz` tail, so a
 * nonzero word means the end-to-end zero-fill contract broke. It then writes
 * through `SYS_WRITE` (syscall 2) and exits 0 through `SYS_EXIT` (syscall 1).
 *
 * Failure statuses are distinct: 3 means the BSS word was not zero, 4 means the
 * write syscall failed.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    cmp qword ptr [rip + bss_word], 0
    jne bad_bss

    mov eax, 2                  /* SYS_WRITE */
    lea rdi, [rip + message]
    mov esi, message_end - message
    syscall
    test rax, rax
    js bad_write

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

bad_bss:
    mov edi, 3
    mov eax, 1
    syscall

bad_write:
    mov edi, 4
    mov eax, 1
    syscall

.section .rodata
message:
    .ascii "hello from ELF\n"
message_end:

.section .bss
.balign 8
bss_word:
    .skip 8
