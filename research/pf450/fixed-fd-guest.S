/* Fixed synthetic x86_64 guest. No libc, path, exec, socket, or process syscalls. */
.section .text
.global _start
_start:
    cmpq $2, (%rsp)
    jne fail10
    mov 16(%rsp), %r13
    mov $72, %eax                 /* fcntl(4,F_GETFL) */
    mov $4, %edi
    mov $3, %esi
    xor %edx, %edx
    syscall
    test %rax, %rax
    js fail11
    and $3, %eax
    jne fail11
    mov $9, %eax                  /* mmap(NULL,4096,RW,PRIVATE,4,0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $2, %r10d
    mov $4, %r8d
    xor %r9d, %r9d
    syscall
    test %rax, %rax
    js fail12
    mov %rax, %r12
    mov $3, %eax                  /* close(4) */
    mov $4, %edi
    syscall
    test %rax,%rax
    jne fail12
    cmpb $'n', (%r13)
    jne positive
    cmpb $'x', 1(%r13)
    jne fail14
    cmpb $0, 2(%r13)
    jne fail14
    call *%r12                    /* expected guest NX trap */
    lea nx_bad(%rip), %rsi
    mov $nx_len, %edx
    mov $1, %edi
    mov $1, %eax
    syscall
    mov $13, %edi
    jmp quit
positive:
    cmpl $0x69736f70, (%r13)       /* "posi" */
    jne fail14
    cmpl $0x65766974, 4(%r13)      /* "tive" */
    jne fail14
    cmpb $0, 8(%r13)
    jne fail14
    mov $10, %eax                 /* mprotect RX */
    mov %r12, %rdi
    mov $4096, %esi
    mov $5, %edx
    syscall
    test %rax,%rax
    jne fail15
    call *%r12
    cmp $42, %eax
    jne fail16
    mov $10, %eax                 /* mprotect RW */
    mov %r12, %rdi
    mov $4096, %esi
    mov $3, %edx
    syscall
    test %rax,%rax
    jne fail17
    movb $43, 1(%r12)
    mov $10, %eax                 /* mprotect RX again */
    mov %r12, %rdi
    mov $4096, %esi
    mov $5, %edx
    syscall
    test %rax,%rax
    jne fail18
    call *%r12
    cmp $43,%eax
    jne fail19
    mov $1, %eax                  /* write fixed marker */
    mov $1, %edi
    lea ok(%rip), %rsi
    mov $ok_len, %edx
    syscall
    cmp $ok_len, %rax
    jne fail20
    sub $8,%rsp
    xor %eax,%eax                 /* read exact handshake */
    xor %edi,%edi
    mov %rsp,%rsi
    mov $1,%edx
    syscall
    cmp $1,%rax
    jne fail20
    cmpb $'y',(%rsp)
    jne fail20
    add $8,%rsp
    mov $11,%eax                 /* munmap */
    mov %r12,%rdi
    mov $4096,%esi
    syscall
    test %rax,%rax
    jne fail21
    xor %edi,%edi
    jmp quit
fail10: mov $10,%edi; jmp quit
fail11: mov $11,%edi; jmp quit
fail12: mov $12,%edi; jmp quit
fail14: mov $14,%edi; jmp quit
fail15: mov $15,%edi; jmp quit
fail16: mov $16,%edi; jmp quit
fail17: mov $17,%edi; jmp quit
fail18: mov $18,%edi; jmp quit
fail19: mov $19,%edi; jmp quit
fail20: mov $20,%edi; jmp quit
fail21: mov $21,%edi; jmp quit
quit:
    mov $60,%eax
    syscall
    ud2
.section .rodata
ok: .ascii "PF450_FD_GUEST_RX_AND_SMC_OK_42_43\n"
.set ok_len, .-ok
nx_bad: .ascii "PF450_FD_NX_UNEXPECTED_EXECUTION\n"
.set nx_len, .-nx_bad
.section .note.GNU-stack,"",@progbits
