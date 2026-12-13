/*
 * Job budget, freeze, and kill probe.
 *
 * Proves Order I and Order II from ring 3, without trusting the kernel's own
 * bookkeeping:
 *
 *   - a job is created with a thread ceiling and a frame ceiling;
 *   - the probe spawns a fork bomb into that job until the job refuses, so the
 *     ceiling, not the global thread cap, is what stops the bomb;
 *   - the bomb keeps running while this process keeps making progress, which is
 *     the point of the probe: a bomb must not stop the system;
 *   - freeze is a pause, not a hint: a child spawned into a frozen job does not
 *     run, so a short `SYS_WAIT` times out, and the same child exits cleanly
 *     after a thaw;
 *   - killing a frozen job reclaims its parked child without running it, so
 *     the status is the kill status rather than the child's clean exit;
 *   - `SYS_JOB_CONTROL` kill drops every process in the job, each child's
 *     `SYS_WAIT` reports the kill status, and the killed job refuses new work
 *     with `EKILLED`;
 *   - the extended `SYS_SPAWN_IN` form gives a flat image the `xeroboot` header,
 *     an argument, and a cloned endpoint handle the child can actually send on.
 *
 * A failure prints `xero: jobs FAIL <stage>` and exits nonzero.
 *
 * Stack: [rsp+0] wait status, [rsp+8..71] eight bomb handles, [rsp+72] the
 * frozen-job child handle, [rsp+80] the pause job handle, [rsp+88..89] stage,
 * [rsp+96..199] extended-spawn block and message scratch, [rsp+200..247] an
 * inherited-message slot and its status.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 256
    mov byte ptr [rsp + 88], '0'
    xor r12, r12                /* bomb job, no job yet */
    mov qword ptr [rsp + 80], 0 /* pause job, no job yet */

    /* The bomb job: name "bomb", 64 frames, 6 threads, 2 child jobs. */
    lea rdi, [rip + bomb_name]
    mov esi, bomb_name_end - bomb_name
    mov edx, 64
    mov r10, 6
    mov r8, 2
    mov eax, 22                 /* SYS_JOB_CREATE */
    syscall
    test rax, rax
    jle fail1
    mov r12, rax

    /* The pause job: two threads, so the thawed child and the killed child can
     * coexist even if the first child's record has not been reaped yet. */
    lea rdi, [rip + pause_name]
    mov esi, pause_name_end - pause_name
    mov edx, 64
    mov r10, 2
    xor r8, r8
    mov eax, 22
    syscall
    test rax, rax
    jle fail8
    mov [rsp + 80], rax

    /* Freeze it before spawning, so the child is admitted but must not run. */
    mov rdi, [rsp + 80]
    xor esi, esi                /* freeze */
    mov eax, 23                 /* SYS_JOB_CONTROL */
    syscall
    test rax, rax
    js fail9

    lea rdi, [rip + exit_image]
    mov esi, exit_image_end - exit_image
    mov rdx, [rsp + 80]
    mov eax, 24                 /* SYS_SPAWN_IN */
    syscall
    test rax, rax
    jle fail10
    mov [rsp + 72], rax

    /* Plenty of timer ticks: if selection ignored the freeze, this child would
     * have run and exited many times over. */
    mov r15, 5000
freeze_spin:
    mov eax, 0                  /* SYS_PING */
    syscall
    dec r15
    jnz freeze_spin

    /* The child must be parked, not finished. */
    mov rdi, [rsp + 72]
    mov rsi, rsp
    mov edx, 1                  /* at least one tick */
    mov eax, 15                 /* SYS_WAIT */
    syscall
    cmp rax, -6                 /* ETIMEDOUT */
    jne fail11

    mov rdi, [rsp + 80]
    mov esi, 1                  /* thaw */
    mov eax, 23
    syscall
    test rax, rax
    js fail12

    /* After the thaw the same child runs and exits with status 0. */
    mov rdi, [rsp + 72]
    mov rsi, rsp
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail13
    mov rax, [rsp]
    test rax, rax
    jne fail13

    /* Freeze again and kill this time. The child is parked before it can run,
     * so the kill must reclaim it without executing a single instruction: its
     * status is the kill status, not the clean 0 it would have exited with. */
    mov rdi, [rsp + 80]
    xor esi, esi                /* freeze */
    mov eax, 23
    syscall
    test rax, rax
    js fail9

    lea rdi, [rip + exit_image]
    mov esi, exit_image_end - exit_image
    mov rdx, [rsp + 80]
    mov eax, 24                 /* SYS_SPAWN_IN */
    syscall
    test rax, rax
    jle fail10
    mov [rsp + 72], rax

    mov r15, 2000
kill_spin:
    mov eax, 0                  /* SYS_PING */
    syscall
    dec r15
    jnz kill_spin

    mov rdi, [rsp + 80]
    mov esi, 2                  /* kill */
    mov eax, 23
    syscall
    test rax, rax
    js fail14

    mov rdi, [rsp + 72]
    mov rsi, rsp
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail13
    mov rax, [rsp]
    cmp rax, 0x4B110000         /* process::KILLED_STATUS */
    jne fail16

    /* 17. extended SYS_SPAWN_IN: a flat image gets the bootstrap header, one
     * argument, and one cloned endpoint handle that it can send on. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    syscall
    test rax, rax
    jle fail17
    mov [rsp + 96], rax         /* parent endpoint handle */
    mov [rsp + 112], rax        /* handles[0] */

    /* ArgBlock: count 1 followed by pointer/length. */
    mov qword ptr [rsp + 128], 1
    lea rax, [rip + ext_arg]
    mov [rsp + 136], rax
    mov qword ptr [rsp + 144], ext_arg_end - ext_arg

    /* spawn_in_extra at [rsp+152], 48 bytes. */
    mov dword ptr [rsp + 152], 0x314e4953 /* "SIN1" */
    mov word ptr [rsp + 156], 1           /* version */
    mov word ptr [rsp + 158], 1           /* handle_count */
    mov dword ptr [rsp + 160], 1          /* argv_count */
    mov dword ptr [rsp + 164], 0          /* envp_count */
    lea rax, [rsp + 112]
    mov [rsp + 168], rax                  /* handles_ptr */
    lea rax, [rsp + 128]
    mov [rsp + 176], rax                  /* argv_ptr */
    mov qword ptr [rsp + 184], 0          /* envp_ptr */
    mov qword ptr [rsp + 192], 0          /* reserved */

    lea rdi, [rip + spawnin_image]
    mov esi, spawnin_image_end - spawnin_image
    mov rdx, r12                /* the bomb job has six threads, none used yet */
    mov rax, 0x8000000000000000
    or rdx, rax                 /* extended flag */
    lea r9, [rsp + 152]
    mov eax, 24                 /* SYS_SPAWN_IN */
    syscall
    test rax, rax
    jle fail17
    mov [rsp + 104], rax

    /* The child must use the inherited handle, not just receive it. */
    mov rdi, [rsp + 96]
    lea rsi, [rsp + 200]
    mov edx, 2000
    mov eax, 5                  /* SYS_RECV */
    syscall
    test rax, rax
    jne fail18
    cmp qword ptr [rsp + 200], 0    /* no capability transferred */
    jne fail18
    cmp qword ptr [rsp + 208], 0x5A5A
    jne fail18

    mov rdi, [rsp + 104]
    lea rsi, [rsp + 240]
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail19
    cmp qword ptr [rsp + 240], 0
    jne fail19

    /* Fill the bomb job until its own ceiling refuses a child. */
    xor r13, r13
spawn_loop:
    lea rdi, [rip + bomb_image]
    mov esi, bomb_image_end - bomb_image
    mov rdx, r12
    mov eax, 24                 /* SYS_SPAWN_IN */
    syscall
    test rax, rax
    jg store_child
    /* The refusal must be the job's own ENOMEM (`u64::MAX - 4` == -5), not a
     * permission failure. */
    cmp rax, -5
    jne fail6
    jmp spawn_done

store_child:
    mov [rsp + 8 + r13*8], rax
    inc r13
    cmp r13, 8
    jb spawn_loop

spawn_done:
    test r13, r13
    jz fail2                    /* not even one child: the budget was useless */
    cmp r13, 8
    jae fail7                   /* never refused: the budget did not bind */

    /* Let the children actually run. This process must survive and make
     * progress while they consume their share; the loop proves both. */
    mov r15, 2000
spin:
    mov eax, 0                  /* SYS_PING */
    syscall
    dec r15
    jnz spin

    /* Kill the whole job. Descendants included. */
    mov rdi, r12
    mov esi, 2                  /* kill */
    mov eax, 23                 /* SYS_JOB_CONTROL */
    syscall
    test rax, rax
    js fail3

    /* A killed job is terminal: admission refuses with EKILLED (-8), so a
     * supervisor cannot restart work inside a job it has ended. */
    lea rdi, [rip + bomb_image]
    mov esi, bomb_image_end - bomb_image
    mov rdx, r12
    mov eax, 24                 /* SYS_SPAWN_IN */
    syscall
    cmp rax, -8
    jne fail4

    /* Every direct child must report the kill status. */
    xor r14, r14
wait_loop:
    cmp r14, r13
    jae killed
    mov rdi, [rsp + 8 + r14*8]
    mov rsi, rsp
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail5
    mov rax, [rsp]
    cmp rax, 0x4B110000         /* process::KILLED_STATUS */
    jne fail15
    inc r14
    jmp wait_loop

killed:
    lea rdi, [rip + ok]
    mov esi, ok_end - ok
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
    mov bl, 'a'
    jmp fail
fail9:
    mov bl, 'b'
    jmp fail
fail10:
    mov bl, 'c'
    jmp fail
fail11:
    mov bl, 'd'
    jmp fail
fail12:
    mov bl, 'e'
    jmp fail
fail13:
    mov bl, 'f'
    jmp fail
fail14:
    mov bl, 'g'
    jmp fail
fail15:
    mov bl, 'h'
    jmp fail
fail16:
    mov bl, 'i'
    jmp fail
fail17:
    mov bl, 'j'
    jmp fail
fail18:
    mov bl, 'k'
    jmp fail
fail19:
    mov bl, 'l'
fail:
    /* A failed probe must not leave a bomb running behind it. */
    mov byte ptr [rsp + 88], bl
    mov byte ptr [rsp + 89], 10
    test r12, r12
    jz no_bomb
    mov rdi, r12
    mov esi, 2
    mov eax, 23
    syscall
no_bomb:
    mov rdi, [rsp + 80]
    test rdi, rdi
    jz report
    mov esi, 2
    mov eax, 23
    syscall
report:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    lea rdi, [rsp + 88]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall

.section .rodata
bomb_name:
    .ascii "bomb"
bomb_name_end:
pause_name:
    .ascii "pause"
pause_name_end:
ext_arg:
    .ascii "ok"
ext_arg_end:
ok:
    .ascii "xero: jobs ok (fork bomb killed)\n"
ok_end:
bad:
    .ascii "xero: jobs FAIL "
bad_end:

.balign 16
bomb_image:
.incbin BOMB_BIN
bomb_image_end:

.balign 16
exit_image:
.incbin EXIT_BIN
exit_image_end:

.balign 16
spawnin_image:
.incbin SPAWNIN_BIN
spawnin_image_end:
