/* Fixed research-only x86_64 asset guest. The exact 4KiB fixture is embedded
 * as immutable ELF data, then copied into guest anonymous memory. No path,
 * descriptor import, host execution, process creation, or network syscall. */
.section .text
.global _start
_start:
    cmpq $2,(%rsp)
    jne fail10
    mov 16(%rsp),%r13
    mov $9,%eax
    xor %edi,%edi
    mov $4096,%esi
    mov $3,%edx
    mov $0x22,%r10d
    mov $-1,%r8d
    xor %r9d,%r9d
    syscall
    test %rax,%rax
    js fail12
    mov %rax,%r12
    mov %r12,%rdi
    lea fixture_bytes(%rip),%rsi
    mov $4096,%ecx
    cld
    rep movsb
    cmpb $'n',(%r13)
    jne positive
    cmpb $'x',1(%r13)
    jne fail14
    cmpb $0,2(%r13)
    jne fail14
    call *%r12
    lea nx_bad(%rip),%rsi
    mov $nx_len,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    mov $13,%edi
    jmp quit
positive:
    cmpl $0x69736f70,(%r13)
    jne fail14
    cmpl $0x65766974,4(%r13)
    jne fail14
    cmpb $0,8(%r13)
    jne fail14
    mov $10,%eax
    mov %r12,%rdi
    mov $4096,%esi
    mov $5,%edx
    syscall
    test %rax,%rax
    jne fail15
    call *%r12
    cmp $42,%eax
    jne fail16
    mov $10,%eax
    mov %r12,%rdi
    mov $4096,%esi
    mov $3,%edx
    syscall
    test %rax,%rax
    jne fail17
    movb $43,1(%r12)
    mov $10,%eax
    mov %r12,%rdi
    mov $4096,%esi
    mov $5,%edx
    syscall
    test %rax,%rax
    jne fail18
    call *%r12
    cmp $43,%eax
    jne fail19
    mov $1,%eax
    mov $1,%edi
    lea ok_prefix(%rip),%rsi
    mov $prefix_len,%edx
    syscall
    cmp $prefix_len,%rax
    jne fail20
    sub $24,%rsp
    mov %r12,%rax
    mov $16,%ecx
    lea 15(%rsp),%rdi
hex_loop:
    mov %rax,%rdx
    and $15,%edx
    lea hexchars(%rip),%rsi
    mov (%rsi,%rdx),%dl
    mov %dl,(%rdi)
    dec %rdi
    shr $4,%rax
    loop hex_loop
    movb $10,16(%rsp)
    mov $1,%eax
    mov $1,%edi
    mov %rsp,%rsi
    mov $17,%edx
    syscall
    cmp $17,%rax
    jne fail20
    xor %eax,%eax
    xor %edi,%edi
    mov %rsp,%rsi
    mov $1,%edx
    syscall
    cmp $1,%rax
    jne fail20
    cmpb $'y',(%rsp)
    jne fail20
    add $24,%rsp
    mov $11,%eax
    mov %r12,%rdi
    mov $4096,%esi
    syscall
    test %rax,%rax
    jne fail21
    xor %edi,%edi
    jmp quit
fail10: mov $10,%edi; jmp quit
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
ok_prefix: .ascii "PF450_ASSET_GUEST_RX_SMC_OK_42_43 addr="
.set prefix_len,.-ok_prefix
nx_bad: .ascii "PF450_ASSET_NX_UNEXPECTED_EXECUTION\n"
.set nx_len,.-nx_bad
hexchars: .ascii "0123456789abcdef"
.balign 16
fixture_bytes: .incbin "fixture.bin"
.set fixture_len,.-fixture_bytes
.if fixture_len != 4096
.error "unexpected fixture length"
.endif
.section .note.GNU-stack,"",@progbits
