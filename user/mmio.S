/*
 * MMIO capability test.
 *
 * The kernel installs a device handle in rdi. The grant covers one physical
 * page the kernel seeded with MMIO_SEED. This program:
 *
 *   - maps BAR 0 read/write at 0x2000000 through SYS_MMIO_MAP;
 *   - reads the kernel's seed through the uncached mapping;
 *   - writes a new tag and reads it back;
 *   - proves a bad BAR index and a kernel address are refused;
 *   - proves a second mapping at the same address is refused.
 *
 * The monitor reads the page through the direct map after this program exits
 * and checks the user tag, so the write really reached physical memory.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* device handle */
    mov r13d, 0x2000000         /* user virtual address */

    /* Map BAR 0, writable. */
    mov rdi, r12
    xor esi, esi
    mov rdx, r13
    mov r10d, 1                 /* writable */
    mov eax, 19                 /* SYS_MMIO_MAP */
    syscall
    test rax, rax
    jne fail

    /* The kernel's seed must be visible through the uncached mapping. */
    movabs rax, 0x1122334455667788
    cmp qword ptr [r13], rax
    jne fail

    /* Write a tag and read it back. */
    movabs rax, 0xDEADBEEFCAFEF00D
    mov qword ptr [r13], rax
    cmp qword ptr [r13], rax
    jne fail

    /* A BAR that does not exist must be refused. */
    mov rdi, r12
    mov esi, 5
    mov edx, 0x2100000
    mov r10d, 1
    mov eax, 19
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* A kernel virtual address must be refused. */
    mov rdi, r12
    xor esi, esi
    movabs rdx, 0xffffffff80000000
    mov r10d, 1
    mov eax, 19
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* Mapping the same BAR over the same address must clash. */
    mov rdi, r12
    xor esi, esi
    mov rdx, r13
    mov r10d, 1
    mov eax, 19
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall

    jmp exit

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
    .ascii "xero: mmio mapping ok\n"
ok_end:
bad:
    .ascii "xero: mmio test failed\n"
bad_end:
