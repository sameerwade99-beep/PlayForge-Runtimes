from pathlib import Path

# Exact upstream QEMU 11.1.4 source-only safety edits. Not a standalone build
# script: callable only after fixed C0 adapter is complete and reviewed.
def once(path, old, new):
    p=Path(path)
    s=p.read_text()
    assert s.count(old)==1,(path,old,s.count(old))
    p.write_text(s.replace(old,new))

def apply_c0_guards():
    p="linux-user/signal.c"
    once(p,"void cpu_loop_exit_sigsegv(CPUState *cpu, vaddr addr,",
    """extern bool pf450_c0_eof_fault(vaddr addr);
static void c0_guard_fault(vaddr addr)
{
    if (pf450_c0_eof_fault(addr)) {
        static const char msg[] = "PF450_C0_BLOCKED_EOF_GUARD_FAULT\\n";
        /* May be reached from signal path. Only async-safe operations. */
        (void)!write(2, msg, sizeof(msg)-1);
        _exit(75);
    }
}
void cpu_loop_exit_sigsegv(CPUState *cpu, vaddr addr,""")
    once(p,"""    if (tcg_ops->record_sigsegv) {""","""    c0_guard_fault(addr);
    if (tcg_ops->record_sigsegv) {""")
    once(p,"""    if (tcg_ops->record_sigbus) {""","""    c0_guard_fault(addr);
    if (tcg_ops->record_sigbus) {""")
    p="linux-user/uaccess.c"
    once(p,"void *lock_user(int type, abi_ulong guest_addr, ssize_t len, bool copy)",
    """extern bool pf450_c0_eof_range(uint64_t addr, uint64_t len);
void *lock_user(int type, abi_ulong guest_addr, ssize_t len, bool copy)""")
    once(p,"""    guest_addr = cpu_untagged_addr(thread_cpu, guest_addr);
    if (!access_ok_untagged(type, guest_addr, len)) {""",
    """    guest_addr = cpu_untagged_addr(thread_cpu, guest_addr);
    if (len > 0 && pf450_c0_eof_range(guest_addr, len)) {
        static const char msg[] = "PF450_C0_BLOCKED_EOF_GUARD_UACCESS\\n";
        (void)!write(2, msg, sizeof(msg)-1);
        _exit(75);
    }
    if (!access_ok_untagged(type, guest_addr, len)) {""")
    p="accel/tcg/user-exec.c"
    once(p,"""        mprotect(g2h_untagged_vaddr(start), last - start + 1,
                 prot & (PAGE_READ | PAGE_EXEC) ? PROT_READ : PROT_NONE);""",
    """        if (mprotect(g2h_untagged_vaddr(start), last - start + 1,
                     prot & (PAGE_READ | PAGE_EXEC) ? PROT_READ : PROT_NONE)) {
            static const char msg[] = "PF450_C0_BLOCKED_SMC_PROTECT\\n";
            (void)!write(2, msg, sizeof(msg)-1);
            _exit(75);
        }""")
    once(p,"""        mprotect((void *)g2h_untagged_vaddr(start), len, prot & PAGE_RWX);""",
    """        if (mprotect((void *)g2h_untagged_vaddr(start), len,
                     prot & PAGE_RWX)) {
            static const char msg[] = "PF450_C0_BLOCKED_SMC_UNPROTECT\\n";
            (void)!write(2, msg, sizeof(msg)-1);
            _exit(75);
        }""")
