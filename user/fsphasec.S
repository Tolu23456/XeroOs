/* Phase C filesystem syscall probe: rename, stat, enumerate, sync.
 *
 * Starts with the writable `tmp` directory handle in rsi. A failure prints
 * "fs-phasec: fail <step>" so the serial log names the check that broke.
 */
.intel_syntax noprefix
.section .text
.global _start
_start:
    /* 8 bytes of alignment padding plus the stat and enumerate buffers.
     * Flat probe images are mapped read-only, so every write target lives on
     * the stack. */
    sub rsp, 8 + 32 + 48 * 16
    cld
    mov r12, rsi                  /* tmpfs Dir handle */
    lea rbp, [rsp]                /* stat_buf at [rbp], entries at [rbp+32] */
    xor r10d, r10d                /* CREATE/UNLINK mode: regular file */

    /* 1: create pc1 */
    mov rdi, r12
    lea rsi, [rip + name_one]
    mov edx, name_one_end - name_one
    mov eax, 29
    syscall
    cmp rax, -4096
    jae fail1
    mov r13, rax                  /* open description */

    /* 2: write "abc" through the new description */
    mov rdi, r13
    lea rsi, [rip + payload]
    mov edx, payload_end - payload
    mov eax, 27
    syscall
    cmp rax, payload_end - payload
    jne fail2

    /* 3: stat the open description */
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    mov r10, rbp
    mov r8d, 32
    mov eax, 32
    syscall
    test rax, rax
    jne fail3
    mov rbx, rbp
    /* 4: size 3 */
    cmp qword ptr [rbx], 3
    jne fail4
    /* 5: not a directory */
    cmp qword ptr [rbx + 8], 0
    jne fail5
    /* 6: writable */
    cmp qword ptr [rbx + 16], 1
    jne fail6

    /* 7: rename pc1 -> pc2 in the same directory */
    mov rdi, r12
    lea rsi, [rip + name_one]
    mov edx, name_one_end - name_one
    mov r10, r12
    lea r8, [rip + name_two]
    mov r9d, name_two_end - name_two
    mov eax, 31
    syscall
    test rax, rax
    jne fail7

    /* 8: the old name is gone */
    mov rdi, r12
    lea rsi, [rip + name_one]
    mov edx, name_one_end - name_one
    mov r10, rbp
    mov r8d, 32
    mov eax, 32
    syscall
    cmp rax, -7
    jne fail8

    /* 9: the new name resolves */
    mov rdi, r12
    lea rsi, [rip + name_two]
    mov edx, name_two_end - name_two
    mov r10, rbp
    mov r8d, 32
    mov eax, 32
    syscall
    test rax, rax
    jne fail9

    /* 10: with the same bytes */
    mov rbx, rbp
    cmp qword ptr [rbx], 3
    jne fail10

    /* 11-13: enumerate from cursor 0 until pc2 is found */
    mov r14, 0                    /* cursor */
    xor r15, r15                  /* found flag */
enumerate:
    mov rdi, r12
    mov rsi, r14
    lea rdx, [rbp + 32]
    mov r10d, 48 * 16
    xor r8d, r8d
    mov eax, 33
    syscall
    cmp rax, -4096
    jae fail11
    test rax, rax
    jz enumerated
    add r14, rax
    lea rbx, [rbp + 32]
    mov rcx, rax
scan:
    test rcx, rcx
    jz enumerate
    lea rdi, [rbx + 16]
    lea rsi, [rip + name_two]
    mov edx, name_two_end - name_two
    xor r8d, r8d
compare:
    cmp r8, rdx
    je matched
    mov al, [rdi + r8]
    cmp al, [rsi + r8]
    jne next_entry
    inc r8
    jmp compare
matched:
    cmp qword ptr [rbx], 0        /* pc2 is a file */
    jne fail12
    mov r15, 1
next_entry:
    add rbx, 48
    dec rcx
    jmp scan
enumerated:
    test r15, r15
    jz fail13

    /* 14: sync at level 2 through the directory handle */
    mov rdi, r12
    mov esi, 2
    mov eax, 34
    syscall
    test rax, rax
    jne fail14

    /* 15: clean up */
    mov rdi, r12
    lea rsi, [rip + name_two]
    mov edx, name_two_end - name_two
    xor r10d, r10d                /* mode 0: unlink a file */
    mov eax, 30
    syscall
    test rax, rax
    jne fail15

    /* 16: sync still succeeds afterwards */
    mov rdi, r12
    xor esi, esi
    mov eax, 34
    syscall
    test rax, rax
    jne fail16

    /* 17: mkdir pd through the tmp directory */
    mov rdi, r12
    lea rsi, [rip + dir_name]
    mov edx, dir_name_end - dir_name
    mov r10d, 1
    mov eax, 29
    syscall
    cmp rax, -4096
    jae fail17
    mov r13, rax                  /* pd handle */

    /* 18: create pd/inner */
    mov rdi, r13
    lea rsi, [rip + inner_name]
    mov edx, inner_name_end - inner_name
    xor r10d, r10d                /* mode 0: regular file */
    mov eax, 29
    syscall
    cmp rax, -4096
    jae fail18
    mov r14, rax

    /* 19: rmdir of a non-empty directory is EACCES */
    mov rdi, r12
    lea rsi, [rip + dir_name]
    mov edx, dir_name_end - dir_name
    mov r10d, 1
    mov eax, 30
    syscall
    cmp rax, -4
    jne fail19

    /* 20: unlink the child through the pd handle */
    mov rdi, r13
    lea rsi, [rip + inner_name]
    mov edx, inner_name_end - inner_name
    xor r10d, r10d                /* mode 0: unlink a file */
    mov eax, 30
    syscall
    test rax, rax
    jne fail20

    /* 21: rmdir now succeeds, and the name is gone */
    mov rdi, r12
    lea rsi, [rip + dir_name]
    mov edx, dir_name_end - dir_name
    mov r10d, 1
    mov eax, 30
    syscall
    test rax, rax
    jne fail21
    mov rdi, r12
    lea rsi, [rip + dir_name]
    mov edx, dir_name_end - dir_name
    mov r10, rbp
    mov r8d, 32
    mov eax, 32
    syscall
    cmp rax, -7
    jne fail22

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2
    syscall
    xor edi, edi
    mov eax, 1
    syscall

fail1:  mov al, '1'
        jmp fail_step
fail2:  mov al, '2'
        jmp fail_step
fail3:  mov al, '3'
        jmp fail_step
fail4:  mov al, '4'
        jmp fail_step
fail5:  mov al, '5'
        jmp fail_step
fail6:  mov al, '6'
        jmp fail_step
fail7:  mov al, '7'
        jmp fail_step
fail8:  mov al, '8'
        jmp fail_step
fail9:  mov al, '9'
        jmp fail_step
fail10: mov al, 'a'
        jmp fail_step
fail11: mov al, 'b'
        jmp fail_step
fail12: mov al, 'c'
        jmp fail_step
fail13: mov al, 'd'
        jmp fail_step
fail14: mov al, 'e'
        jmp fail_step
fail15: mov al, 'f'
        jmp fail_step
fail16: mov al, 'g'
        jmp fail_step
fail17: mov al, 'h'
        jmp fail_step
fail18: mov al, 'i'
        jmp fail_step
fail19: mov al, 'j'
        jmp fail_step
fail20: mov al, 'k'
        jmp fail_step
fail21: mov al, 'l'
        jmp fail_step
fail22: mov al, 'm'
fail_step:
    push rax
    mov rdi, rsp
    mov esi, 1
    mov eax, 2
    syscall
    add rsp, 8
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    lea rdi, [rip + newline]
    mov esi, 1
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall

.section .rodata
name_one: .ascii "pc1"
name_one_end:
name_two: .ascii "pc2"
name_two_end:
dir_name: .ascii "pd"
dir_name_end:
inner_name: .ascii "inner"
inner_name_end:
payload: .ascii "abc"
payload_end:
ok: .ascii "fs-phasec: ok (rename, stat, enumerate, sync)\n"
ok_end:
bad: .ascii "fs-phasec: fail "
bad_end:
newline: .ascii "\n"
