#!/usr/bin/env python3
"""Bounded consecutive original-loader VM requests after the two proven calls."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* At most eight additional calls, at most 32 MiB newly reserved. */
static struct { ULONG_PTR base; SIZE_T size; } pf295a_ranges[8];
static unsigned int pf295a_count, pf295a_range_count;
static SIZE_T pf295a_total;

static void __attribute__((noreturn)) pf295a_stop(const char *reason)
{
    fprintf(stderr,"PF295A_STOP reason=%s completed=%u\n",reason,pf295a_count);
    if (!pf295a_count) _exit(1);
    fprintf(stderr,"PF295A_FIXED_MEMORY_BATCH_OK count=%u\n",pf295a_count);
    _exit(0);
}

static NTSTATUS pf295a_allocate(const struct pf293a_args *a,ULONG64 host_x18)
{
    void **addr=(void **)a->a[1];
    SIZE_T *size=(SIZE_T *)a->a[3], requested, len=0;
    ULONG type=(ULONG)a->a[4];
    ULONG_PTR old, owner=0, actual;
    SIZE_T owner_size=0;
    MEMORY_BASIC_INFORMATION info;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i;
    fprintf(stderr,"PF295A_REQUEST index=%u service=%lx type=%lx protect=%lx zero_bits=%lx\n",
            pf295a_count+3,(unsigned long)a->service,(unsigned long)a->a[4],
            (unsigned long)a->a[5],(unsigned long)a->a[2]);
    if ((HANDLE)a->a[0]!=NtCurrentProcess() || a->a[2] ||
        !pf293a_stack_slot(a->a[1]) || !pf293a_stack_slot(a->a[3]) ||
        addr==(void **)size || a->a[5]!=PAGE_READWRITE ||
        (a->a[4]!=MEM_RESERVE && a->a[4]!=(MEM_RESERVE|MEM_COMMIT) && a->a[4]!=MEM_COMMIT))
        pf295a_stop("unsupported-allocation-arguments");
    old=(ULONG_PTR)*addr; requested=*size;
    fprintf(stderr,"PF295A_RANGE base=%p bytes=%lu\n",*addr,(unsigned long)requested);
    if (!requested || requested>32*1024*1024) pf295a_stop("allocation-size");
    if (type&MEM_RESERVE)
    {
        if (old || pf295a_range_count>=8 || requested>32*1024*1024-pf295a_total)
            pf295a_stop("reservation-budget-or-address");
    }
    else
    {
        if (old>=pf294a_reserved_base && requested<=pf294a_reserved_size &&
            old-pf294a_reserved_base<=pf294a_reserved_size-requested)
        { owner=pf294a_reserved_base; owner_size=pf294a_reserved_size; }
        for (i=0;i<pf295a_range_count;i++)
            if (old>=pf295a_ranges[i].base && requested<=pf295a_ranges[i].size &&
                old-pf295a_ranges[i].base<=pf295a_ranges[i].size-requested)
            { owner=pf295a_ranges[i].base; owner_size=pf295a_ranges[i].size; break; }
        if (!owner || NtQueryVirtualMemory(NtCurrentProcess(),*addr,MemoryBasicInformation,
                                          &info,sizeof(info),&len) ||
            info.AllocationBase!=(void *)owner || info.State!=MEM_RESERVE ||
            old<(ULONG_PTR)info.BaseAddress || requested>info.RegionSize ||
            old-(ULONG_PTR)info.BaseAddress>info.RegionSize-requested)
            pf295a_stop("commit-outside-owned-reserved-pages");
    }
    status=NtAllocateVirtualMemory((HANDLE)a->a[0],addr,a->a[2],size,type,PAGE_READWRITE);
    fprintf(stderr,"PF295A_NATIVE_STATUS index=%u status=%08x base=%p bytes=%lu\n",
            pf295a_count+3,(unsigned int)status,*addr,(unsigned long)*size);
    actual=(ULONG_PTR)*addr;
    if (status || !actual || *size<requested ||
        NtQueryVirtualMemory(NtCurrentProcess(),*addr,MemoryBasicInformation,&info,sizeof(info),&len) ||
        info.AllocationBase!=(void *)((type&MEM_RESERVE)?actual:owner) ||
        info.BaseAddress!=*addr || info.RegionSize<*size ||
        info.State!=((type&MEM_COMMIT)?MEM_COMMIT:MEM_RESERVE) ||
        ((type&MEM_COMMIT) && info.Protect!=PAGE_READWRITE))
    { fprintf(stderr,"PF295A native allocation readback failed\n"); _exit(1); }
    if (type&MEM_RESERVE)
    {
        if (*size>32*1024*1024-pf295a_total) _exit(1);
        pf295a_ranges[pf295a_range_count].base=actual;
        pf295a_ranges[pf295a_range_count++].size=*size;
        pf295a_total+=*size;
    }
    else if (actual<owner || *size>owner_size || actual-owner>owner_size-*size) _exit(1);
    /* Query-only readback; do not modify pages the loader may use. */
    __asm__ volatile("mov %0,x18":"=r"(after));
    if (after!=host_x18) _exit(1);
    pf295a_count++;
    pf292a_armed++;
    fprintf(stderr,"PF295A_ALLOCATION_READBACK_OK index=%u\n",pf295a_count+2);
    fprintf(stderr,"PF295A_RETURN_TO_PE index=%u\n",pf295a_count+2);
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("if ((phase!=1 && phase!=2) || host_x18!=pf292a_host_x18 ||","if ((phase<1 || phase>10) || host_x18!=pf292a_host_x18 ||")
one('    if (phase==1)\n    {\n    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY',r'''    if (phase>=3)
    {
        if (phase==3)
        {
            fprintf(stderr,"PF294A_NEXT_PE_BOUNDARY kind=1 service=18 lr=%lx caller=%lx\n",
                    (unsigned long)a->lr,(unsigned long)a->caller);
            fprintf(stderr,"PF294A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\n");
            fprintf(stderr,"PF294A_FIXED_SECOND_SERVICE_RETURN_OK\n");
        }
        else fprintf(stderr,"PF295A_PE_RESUMED count=%u\n",pf295a_count);
        return pf295a_allocate(a,host_x18);
    }
    if (phase==1)
    {
    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY''')
# Route only known service 0x18, only phases 1 through 10. No flag changes.
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=''.join(map(asm,["sub w10,w10,#1","cbz w10,97f","sub w10,w10,#1","cbnz w10,98f","97:"]))
new=''.join(map(asm,["sub w10,w10,#1","tbnz w10,#31,98f","sub w10,w10,#10","tbz w10,#31,98f","sub x10,x8,#0x18","cbnz x10,98f"]))
one(old,new)
one("if (pf292a_armed!=3 || host_x18!=pf292a_host_x18 ||","if (pf292a_armed<3 || pf292a_armed>11 || host_x18!=pf292a_host_x18 ||")
one(r'''    fprintf(stderr,"PF294A_STOP_BEFORE_THIRD_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF294A_FIXED_SECOND_SERVICE_RETURN_OK\n");
    _exit(0);''',r'''    fprintf(stderr,"PF294A_FIXED_SECOND_SERVICE_RETURN_OK\n");
    fprintf(stderr,"PF295A_NEXT_PE_BOUNDARY kind=%u service=%lx completed=%u\n",
            kind,(unsigned long)service,pf295a_count);
    if (pf295a_count) fprintf(stderr,"PF295A_PE_RESUMED count=%u\n",pf295a_count);
    pf295a_stop(pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF295A_SOURCE_READY")
