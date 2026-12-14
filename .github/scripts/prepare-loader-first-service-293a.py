#!/usr/bin/env python3
"""Run one verified NtAllocateVirtualMemory request from original PE loader.
A narrow Android ABI bridge returns the actual status to the PE stub.
Observe the next boundary without executing it."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
spec=(root/"dlls/ntdll/ntdll.spec").read_text()
assert "-syscall=0x0018 NtAllocateVirtualMemory(" in spec
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static void __attribute__((used,noinline,noreturn)) pf292a_boundary(",r'''struct pf293a_args
{
    ULONG_PTR a[6], service, caller, lr, sp, teb, flags;
};
C_ASSERT(sizeof(struct pf293a_args)==96);

static BOOL pf293a_stack_slot(ULONG_PTR addr)
{
    return !(addr&7) && addr>=pf292a_stack_low &&
           addr<=pf292a_stack_high-sizeof(ULONG_PTR);
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(const struct pf293a_args *a)
{
    ULONG64 host_x18,after;
    void *base=NULL,*caller_base=NULL;
    void **addr;
    SIZE_T *size,requested,readback_len=0;
    MEMORY_BASIC_INFORMATION info;
    ULONG stub[6];
    ULONG type;
    NTSTATUS status;
    __asm__ volatile("mov %0,x18":"=r"(host_x18));
    fprintf(stderr,"PF293A_FIRST_SERVICE_ENTER id=%lx type=%lx protect=%lx zero_bits=%lx\n",
            (unsigned long)a->service,(unsigned long)a->a[4],
            (unsigned long)a->a[5],(unsigned long)a->a[2]);
    if (pf292a_armed!=1 || host_x18!=pf292a_host_x18 ||
        a->teb!=(ULONG_PTR)pf292a_teb || a->sp<pf292a_stack_low ||
        a->sp>=pf292a_stack_high || (a->sp&15) || a->service!=0x18 ||
        !pf292a_rx_image(a->lr,&base) || base!=pf292a_ntdll_base ||
        !pf292a_rx_image(a->lr-20,&base) || base!=pf292a_ntdll_base ||
        !pf292a_rx_image(a->caller,&caller_base) || caller_base!=pf292a_ntdll_base)
    { fprintf(stderr,"PF293A invalid first boundary\n"); _exit(1); }
    memcpy(stub,(const void *)(a->lr-20),sizeof(stub));
    if (stub[0]!=(0xd2800008|(0x18<<5)) || stub[1]!=0xaa1e03e9 ||
        (stub[2]&0xff00001f)!=0x58000010 || stub[3]!=0xf9400210 ||
        stub[4]!=0xd63f0200 || stub[5]!=0xd65f03c0 ||
        KeServiceDescriptorTable[0].ServiceLimit<=0x18 ||
        (ULONG_PTR)KeServiceDescriptorTable[0].ServiceTable[0x18]!=(ULONG_PTR)NtAllocateVirtualMemory)
    { fprintf(stderr,"PF293A service stub or native table mismatch\n"); _exit(1); }
    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY kind=1 service=18 lr=%lx caller=%lx\n",
            (unsigned long)a->lr,(unsigned long)a->caller);
    fprintf(stderr,"PF292A_PE_NTDLL_ORIGIN_RX_OK\n");
    fprintf(stderr,"PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK\n");
    fprintf(stderr,"PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK\n");
    fprintf(stderr,"PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK\n");
    addr=(void **)a->a[1];
    size=(SIZE_T *)a->a[3];
    type=(ULONG)a->a[4];
    if ((HANDLE)a->a[0]!=NtCurrentProcess() || a->a[2] ||
        !pf293a_stack_slot(a->a[1]) || !pf293a_stack_slot(a->a[3]) ||
        addr==(void **)size || a->a[5]!=PAGE_READWRITE ||
        (type!=MEM_RESERVE && type!=(MEM_RESERVE|MEM_COMMIT) && type!=MEM_COMMIT))
    { fprintf(stderr,"PF293A rejected allocation arguments\n"); _exit(1); }
    requested=*size;
    fprintf(stderr,"PF293A_ALLOC_REQUEST base=%p bytes=%lu\n",*addr,(unsigned long)requested);
    if (*addr || !requested || requested>128*1024*1024)
    { fprintf(stderr,"PF293A rejected allocation range\n"); _exit(1); }
    status=NtAllocateVirtualMemory((HANDLE)a->a[0],addr,a->a[2],size,type,(ULONG)a->a[5]);
    fprintf(stderr,"PF293A_NATIVE_ALLOC_STATUS=%08x base=%p bytes=%lu\n",
            (unsigned int)status,*addr,(unsigned long)*size);
    if (status || !*addr || *size<requested ||
        NtQueryVirtualMemory(NtCurrentProcess(),*addr,MemoryBasicInformation,
                             &info,sizeof(info),&readback_len) ||
        info.AllocationBase!=*addr || info.RegionSize<requested ||
        info.State!=((type&MEM_COMMIT)?MEM_COMMIT:MEM_RESERVE) ||
        ((type&MEM_COMMIT) && info.Protect!=PAGE_READWRITE))
    { fprintf(stderr,"PF293A allocation readback failed\n"); _exit(1); }
    fprintf(stderr,"PF293A_NATIVE_ALLOCATION_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if (after!=host_x18) { fprintf(stderr,"PF293A host X18 changed\n"); _exit(1); }
    pf292a_armed=2;
    fprintf(stderr,"PF293A_RETURN_TO_ORIGINAL_PE_STUB\n");
    return status;
}

/* Only armed diagnostic syscall #1. Save arguments and return state below
 * the existing kernel frame; preserve Android x18 during host C execution.
 * The original PE stub's final ret is executed with its original caller LR. */
#define PF293A_FIRST_ASM \
    "adrp x10,pf292a_armed\n\t" \
    "ldr w10,[x10,:lo12:pf292a_armed]\n\t" \
    "cmp w10,#1\n\t" \
    "b.ne 98f\n\t" \
    "mov x11,sp\n\t" \
    "ldr x10,[x18,#0x378]\n\t" \
    "mov sp,x10\n\t" \
    "sub sp,sp,#96\n\t" \
    "stp x0,x1,[sp,#0]\n\t" \
    "stp x2,x3,[sp,#16]\n\t" \
    "stp x4,x5,[sp,#32]\n\t" \
    "stp x8,x9,[sp,#48]\n\t" \
    "stp x30,x11,[sp,#64]\n\t" \
    "mrs x10,NZCV\n\t" \
    "stp x18,x10,[sp,#80]\n\t" \
    "adrp x10,pf292a_host_x18\n\t" \
    "ldr x18,[x10,:lo12:pf292a_host_x18]\n\t" \
    "mov x0,sp\n\t" \
    "bl pf293a_first_service\n\t" \
    "ldr x30,[sp,#56]\n\t" \
    "ldp x16,x17,[sp,#64]\n\t" \
    "ldp x18,x10,[sp,#80]\n\t" \
    "msr NZCV,x10\n\t" \
    "mov sp,x17\n\t" \
    "ret x16\n\t" \
    "98:\n\t"

static void __attribute__((used,noinline,noreturn)) pf292a_boundary(''')
# First request must be the expected syscall; second request is only observed.
one("if (!pf292a_armed || host_x18!=pf292a_host_x18 ||","if (pf292a_armed!=2 || host_x18!=pf292a_host_x18 ||")
one("PF292A_FIRST_PE_BOUNDARY kind=%u service=%lx lr=%lx caller=%lx","PF293A_NEXT_PE_BOUNDARY kind=%u service=%lx lr=%lx caller=%lx")
one(r'''    fprintf(stderr,"PF292A_PE_NTDLL_ORIGIN_RX_OK\n");
    fprintf(stderr,"PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK\n");
    fprintf(stderr,"PF292A_STOP_BEFORE_FIRST_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK\n");
    _exit(0);''',r'''    fprintf(stderr,"PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\n");
    fprintf(stderr,"PF293A_STOP_BEFORE_NEXT_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF293A_FIXED_FIRST_SERVICE_RETURN_OK\n");
    _exit(0);''')
one("#define PF292A_BOUNDARY_ASM(kind,service,caller)\n#endif","#define PF292A_BOUNDARY_ASM(kind,service,caller)\n#define PF293A_FIRST_ASM\n#endif")
one('                   PF292A_BOUNDARY_ASM("1","x8","x9")','                   PF293A_FIRST_ASM\n                   PF292A_BOUNDARY_ASM("1","x8","x9")')
# Preserve guest NZCV even on the unarmed guard path; use non-flag-setting checks.
one(r'''    "cmp w10,#1\n\t" \
    "b.ne 98f\n\t" \''',r'''    "sub w10,w10,#1\n\t" \
    "cbnz w10,98f\n\t" \''')
p.write_text(s)
print("PF293A_SOURCE_READY")
