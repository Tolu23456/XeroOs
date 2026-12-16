/*
 * Capability-scoped file probe.
 *
 * The kernel hands this process two directory capabilities: a read-only
 * subtree ("base") and a writable one ("tmp"). Neither names the root, so this
 * probe proves from ring 3 that:
 *
 *   - `SYS_OPEN` resolves a relative path and `SYS_READ` returns the bytes and
 *     then EOF;
 *   - `SYS_SEEK` moves the cursor and a short read starts where it was told;
 *   - a read-only file refuses both a write open and a write through a
 *     read-only handle;
 *   - `..` is a containment violation (`EACCES`), not a step to a parent;
 *   - a sibling subtree is not nameable at all (`ENOENT` from the writable
 *     handle for "base/hello");
 *   - a directory resolves to a directory handle, and a file inside it opens;
 *   - `SYS_CREATE` adds a writable file, a second create is `EEXIST`, and
 *     write/seek/read round-trips through the same open description;
 *   - closing a handle invalidates it (`EBADF`);
 *   - the read-only subtree has no CREATE right, so it cannot be grown even
 *     though its files are reachable;
 *   - `SYS_UNLINK` removes a name while an open description keeps its bytes,
 *     and a directory is not removable;
 *   - a per-domain namespace binds the subtree under a name and resolves a
 *     fresh handle that still opens the file, proving the mount view is
 *     names-to-handles rather than a kernel path table;
 *   - the same namespace handle opens a whole path, where the first component
 *     names the mount, and `..` cannot climb out of the mount it entered;
 *   - `SYS_MMAP` copies a file into a private writable mapping, zero-fills
 *     past EOF, refuses an overlap or a reserved flag, and never writes back;
 *   - `SYS_UNMAP` releases that mapping.
 *
 * A failure prints `xero: files FAIL <stage>` and exits nonzero.
 *
 * Layout: [rsp+0..31] read buffer, [rsp+32] hello handle, [rsp+40] docs
 * handle, [rsp+48] note handle, [rsp+56] stage byte.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 64
    cld
    mov byte ptr [rsp + 56], '0'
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
    mov [rsp + 32], rax

    /* 2. read the whole file and compare it */
    mov rdi, [rsp + 32]
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 26                 /* SYS_READ */
    syscall
    cmp rax, hello_text_end - hello_text
    jne fail2
    lea rdi, [rsp]
    lea rsi, [rip + hello_text]
    mov ecx, hello_text_end - hello_text
    repe cmpsb
    jne fail2

    /* 3. a second read at the end returns zero bytes */
    mov rdi, [rsp + 32]
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 26
    syscall
    test rax, rax
    jne fail3

    /* 4. seek back to the start, then read five bytes */
    mov rdi, [rsp + 32]
    xor esi, esi
    xor edx, edx
    mov eax, 28                 /* SYS_SEEK */
    syscall
    test rax, rax
    jne fail4
    mov rdi, [rsp + 32]
    lea rsi, [rsp]
    mov edx, 5
    mov eax, 26
    syscall
    cmp rax, 5
    jne fail4
    lea rdi, [rsp]
    lea rsi, [rip + hello_text]
    mov ecx, 5
    repe cmpsb
    jne fail4

    /* 5. a read-only file refuses a write open */
    mov rdi, rbx
    lea rsi, [rip + hello_name]
    mov edx, hello_name_end - hello_name
    mov r10d, 2
    mov eax, 25
    syscall
    cmp rax, -4                 /* EACCES == u64::MAX - 3 */
    jne fail5

    /* 6. ".." is a containment violation */
    mov rdi, rbx
    lea rsi, [rip + escape]
    mov edx, escape_end - escape
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail6

    /* 7. a missing name is ENOENT */
    mov rdi, rbx
    lea rsi, [rip + missing]
    mov edx, missing_end - missing
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -7                 /* ENOENT */
    jne fail7

    /* 8. a directory resolves to a directory handle */
    mov rdi, rbx
    lea rsi, [rip + docs_name]
    mov edx, docs_name_end - docs_name
    mov r10d, 1
    mov eax, 25
    syscall
    test rax, rax
    jle fail8
    mov [rsp + 40], rax

    mov rdi, [rsp + 40]
    lea rsi, [rip + readme_name]
    mov edx, readme_name_end - readme_name
    mov r10d, 1
    mov eax, 25
    syscall
    test rax, rax
    jle fail8
    mov r13, rax

    mov rdi, r13
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 26
    syscall
    cmp rax, docs_text_end - docs_text
    jne fail8
    lea rdi, [rsp]
    lea rsi, [rip + docs_text]
    mov ecx, docs_text_end - docs_text
    repe cmpsb
    jne fail8

    /* 9. create, write, rewind, and read back a new file */
    mov rdi, r12
    lea rsi, [rip + note_name]
    mov edx, note_name_end - note_name
    xor r10d, r10d              /* mode 0: regular file */
    mov eax, 29                 /* SYS_CREATE */
    syscall
    test rax, rax
    jle fail9
    mov [rsp + 48], rax

    mov rdi, [rsp + 48]
    lea rsi, [rip + abc_text]
    mov edx, abc_text_end - abc_text
    mov eax, 27                 /* SYS_FILE_WRITE */
    syscall
    cmp rax, abc_text_end - abc_text
    jne fail9

    mov rdi, [rsp + 48]
    xor esi, esi
    xor edx, edx
    mov eax, 28
    syscall
    test rax, rax
    jne fail9

    mov rdi, [rsp + 48]
    lea rsi, [rsp]
    mov edx, 3
    mov eax, 26
    syscall
    cmp rax, 3
    jne fail9
    lea rdi, [rsp]
    lea rsi, [rip + abc_text]
    mov ecx, 3
    repe cmpsb
    jne fail9

    /* A second create of the same name must be refused as EEXIST. */
    mov rdi, r12
    lea rsi, [rip + note_name]
    mov edx, note_name_end - note_name
    xor r10d, r10d              /* mode 0: regular file */
    mov eax, 29
    syscall
    cmp rax, -9                 /* EEXIST */
    jne fail9

    /* 10. a closed handle stops working */
    mov rdi, [rsp + 32]
    mov eax, 6                  /* SYS_CLOSE */
    syscall
    test rax, rax
    jne fail10
    mov rdi, [rsp + 32]
    lea rsi, [rsp]
    mov edx, 1
    mov eax, 26
    syscall
    cmp rax, -3                 /* EBADF */
    jne fail10

    /* 11. the writable subtree cannot name the read-only one */
    mov rdi, r12
    lea rsi, [rip + cross]
    mov edx, cross_end - cross
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail11

    /* 12. a read-only handle cannot write, even when the file is writable */
    mov rdi, r12
    lea rsi, [rip + note_name]
    mov edx, note_name_end - note_name
    mov r10d, 1
    mov eax, 25
    syscall
    test rax, rax
    jle fail12
    mov r13, rax

    mov rdi, r13
    lea rsi, [rip + abc_text]
    mov edx, 1
    mov eax, 27
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail12
    mov rdi, r13
    mov eax, 6
    syscall

    /* 13. the read-only subtree carries no CREATE right at all */
    mov rdi, rbx
    lea rsi, [rip + new_name]
    mov edx, new_name_end - new_name
    xor r10d, r10d              /* mode 0: regular file */
    mov eax, 29                 /* SYS_CREATE */
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail13

    /* 14. unlink removes a name, an open description survives it, and a
     * directory is not removable. */
    mov rdi, r12
    lea rsi, [rip + gone_name]
    mov edx, gone_name_end - gone_name
    xor r10d, r10d              /* mode 0: regular file */
    mov eax, 29                 /* SYS_CREATE */
    syscall
    test rax, rax
    jle fail14
    mov r13, rax

    mov rdi, r13
    lea rsi, [rip + abc_text]
    mov edx, abc_text_end - abc_text
    mov eax, 27
    syscall
    cmp rax, abc_text_end - abc_text
    jne fail14

    mov rdi, r13
    xor esi, esi
    xor edx, edx
    mov eax, 28
    syscall
    test rax, rax
    jne fail14

    mov rdi, r12
    lea rsi, [rip + gone_name]
    mov edx, gone_name_end - gone_name
    xor r10d, r10d              /* mode 0: unlink a file */
    mov eax, 30                 /* SYS_UNLINK */
    syscall
    test rax, rax
    jne fail14

    /* The open description still reads the bytes it wrote. */
    mov rdi, r13
    lea rsi, [rsp]
    mov edx, 3
    mov eax, 26
    syscall
    cmp rax, 3
    jne fail14
    lea rdi, [rsp]
    lea rsi, [rip + abc_text]
    mov ecx, 3
    repe cmpsb
    jne fail14

    /* ...but the name no longer resolves. */
    mov rdi, r12
    lea rsi, [rip + gone_name]
    mov edx, gone_name_end - gone_name
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -7                 /* ENOENT */
    jne fail14

    /* A directory is not removable without a recursive policy. */
    mov rdi, r12
    lea rsi, [rip + keep_name]
    mov edx, keep_name_end - keep_name
    xor r10d, r10d              /* mode 0: a file unlink cannot remove it */
    mov eax, 30
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail14

    /* 15. a namespace resolves a name back to the same subtree, and the
     * resolved handle opens a file inside it. This is the mount view: names
     * live in a per-domain namespace object, never in the kernel. */
    mov eax, 11                 /* SYS_NAMESPACE_CREATE */
    syscall
    test rax, rax
    jle fail15
    mov r13, rax
    mov rdi, r13
    lea rsi, [rip + mount_name]
    mov edx, mount_name_end - mount_name
    mov r10, rbx                /* the base handle moves into the namespace */
    mov eax, 12                 /* SYS_BIND */
    syscall
    test rax, rax
    jne fail15

    /* The namespace handle also resolves a whole path: the first component
     * names the mount and the rest is opened inside it. */
    mov rdi, r13
    lea rsi, [rip + mount_path]
    mov edx, mount_path_end - mount_path
    mov r10d, 1
    mov eax, 25                 /* SYS_OPEN */
    syscall
    test rax, rax
    jle fail15
    mov r14, rax
    mov rdi, r14
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 26                 /* SYS_READ */
    syscall
    cmp rax, hello_text_end - hello_text
    jne fail15
    lea rdi, [rsp]
    lea rsi, [rip + hello_text]
    mov ecx, hello_text_end - hello_text
    repe cmpsb
    jne fail15
    mov rdi, r14
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    /* `..` is a containment violation in the mount the path entered, and an
     * unbound mount name is ENOENT rather than a search elsewhere. */
    mov rdi, r13
    lea rsi, [rip + escape_path]
    mov edx, escape_path_end - escape_path
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail15

    mov rdi, r13
    lea rsi, [rip + unmounted_path]
    mov edx, unmounted_path_end - unmounted_path
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -7                 /* ENOENT */
    jne fail15

    mov rdi, r13
    lea rsi, [rip + mount_name]
    mov edx, mount_name_end - mount_name
    mov eax, 13                 /* SYS_LOOKUP */
    syscall
    test rax, rax
    jle fail15
    mov r13, rax

    mov rdi, r13
    lea rsi, [rip + hello_name]
    mov edx, hello_name_end - hello_name
    mov r10d, 1
    mov eax, 25
    syscall
    test rax, rax
    jle fail15
    mov r13, rax

    mov rdi, r13
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 26
    syscall
    cmp rax, hello_text_end - hello_text
    jne fail15
    lea rdi, [rsp]
    lea rsi, [rip + hello_text]
    mov ecx, hello_text_end - hello_text
    repe cmpsb
    jne fail15

    /* 16. the sibling subtree is absent by name, not merely blocked by ".." */
    mov rdi, r12
    lea rsi, [rip + sibling]
    mov edx, sibling_end - sibling
    mov r10d, 1
    mov eax, 25
    syscall
    cmp rax, -7                 /* ENOENT */
    jne fail16

    /* 17. SYS_MMAP gives a private, writable, non-executable view of a file */
    mov rdi, [rsp + 48]
    xor esi, esi                /* hint 0: kernel chooses the base */
    mov edx, 8192               /* two pages, longer than the file */
    xor r10d, r10d              /* offset 0 */
    mov r8d, 1                  /* writable */
    mov eax, 39                 /* SYS_MMAP */
    syscall
    test rax, rax
    jle fail17
    mov [rsp + 24], rax

    /* The bytes are there and the tail past EOF is zero-filled. */
    cmp byte ptr [rax], 'a'
    jne fail17
    cmp byte ptr [rax + 1], 'b'
    jne fail17
    cmp byte ptr [rax + 2], 'c'
    jne fail17
    cmp byte ptr [rax + 3], 0
    jne fail17
    cmp byte ptr [rax + 4096], 0
    jne fail17

    /* Writing the second page stays inside this mapping. */
    mov byte ptr [rax + 4096], 'q'

    /* An overlapping explicit hint must be refused, not silently remapped. */
    mov rdi, [rsp + 48]
    mov rsi, [rsp + 24]
    mov edx, 8192
    xor r10d, r10d
    mov r8d, 1
    mov eax, 39
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail17

    /* Reserved flag bits and unaligned offsets are API errors. */
    mov rdi, [rsp + 48]
    xor esi, esi
    mov edx, 4096
    xor r10d, r10d
    mov r8d, 2                  /* no flag above bit 0 is defined */
    mov eax, 39
    syscall
    cmp rax, -2
    jne fail17
    mov rdi, [rsp + 48]
    xor esi, esi
    mov edx, 4096
    mov r10d, 1                 /* unaligned file offset */
    mov r8d, 1
    mov eax, 39
    syscall
    cmp rax, -2
    jne fail17

    /* Unmap both pages, then prove the private write never reached the file. */
    mov rdi, [rsp + 24]
    mov esi, 2
    mov eax, 10                 /* SYS_UNMAP */
    syscall
    test rax, rax
    jne fail17
    mov rdi, [rsp + 48]
    xor esi, esi
    xor edx, edx
    mov eax, 28                 /* SYS_SEEK */
    syscall
    test rax, rax
    jne fail17
    mov rdi, [rsp + 48]
    lea rsi, [rsp]
    mov edx, 3
    mov eax, 26                 /* SYS_READ */
    syscall
    cmp rax, 3
    jne fail17
    lea rdi, [rsp]
    lea rsi, [rip + abc_text]
    mov ecx, 3
    repe cmpsb
    jne fail17

    lea rdi, [rip + ok_text]
    mov esi, ok_text_end - ok_text
    mov eax, 2                  /* SYS_WRITE */
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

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
    jmp fail
fail10:
    mov bl, 'a'
    jmp fail
fail11:
    mov bl, 'b'
    jmp fail
fail12:
    mov bl, 'c'
    jmp fail
fail13:
    mov bl, 'd'
    jmp fail
fail14:
    mov bl, 'e'
    jmp fail
fail15:
    mov bl, 'f'
    jmp fail
fail16:
    mov bl, 'g'
    jmp fail
fail17:
    mov bl, 'h'
fail:
    mov byte ptr [rsp + 56], bl
    mov byte ptr [rsp + 57], 10
    lea rdi, [rip + fail_text]
    mov esi, fail_text_end - fail_text
    mov eax, 2
    syscall
    lea rdi, [rsp + 56]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall

.section .rodata
hello_name:
    .ascii "hello"
hello_name_end:
docs_name:
    .ascii "docs"
docs_name_end:
readme_name:
    .ascii "readme"
readme_name_end:
note_name:
    .ascii "note"
note_name_end:
escape:
    .ascii "../tmp/scratch"
escape_end:
missing:
    .ascii "missing"
missing_end:
cross:
    .ascii "../base/hello"
cross_end:
sibling:
    .ascii "base/hello"
sibling_end:
new_name:
    .ascii "newfile"
new_name_end:
mount_name:
    .ascii "mount"
mount_name_end:
mount_path:
    .ascii "mount/hello"
mount_path_end:
escape_path:
    .ascii "mount/../hello"
escape_path_end:
unmounted_path:
    .ascii "missing/hello"
unmounted_path_end:
gone_name:
    .ascii "gone"
gone_name_end:
keep_name:
    .ascii "keep"
keep_name_end:
hello_text:
    .ascii "hello from tmpfs\n"
hello_text_end:
docs_text:
    .ascii "xero tmpfs\n"
docs_text_end:
abc_text:
    .ascii "abc"
abc_text_end:
ok_text:
    .ascii "xero: files ok\n"
ok_text_end:
fail_text:
    .ascii "xero: files FAIL "
fail_text_end:
