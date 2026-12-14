#!/usr/bin/env python3
"""Execute the observed second allocation only if it commits within the first reservation."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static ULONG_PTR pf294a_reserved_base;
static SIZE_T pf294a_reserved_size;

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("    ULONG type;\n    NTSTATUS status;\n    __asm__ volatile(\"mov %0,x18\":\"=r\"(host_x18));",r'''    ULONG type, phase=pf292a_armed;
    ULONG_PTR requested_base;
    NTSTATUS status;
    __asm__ volatile("mov %0,x18":"=r"(host_x18));''')
one("if (pf292a_armed!=1 || host_x18!=pf292a_host_x18 ||","if ((phase!=1 && phase!=2) || host_x18!=pf292a_host_x18 ||")
one(r'''    fprintf(stderr,"PF293A_FIRST_SERVICE_ENTER id=%lx type=%lx protect=%lx zero_bits=%lx\n",''',r'''    fprintf(stderr,phase==1?"PF293A_FIRST_SERVICE_ENTER id=%lx type=%lx protect=%lx zero_bits=%lx\n":
            "PF294A_SECOND_SERVICE_ENTER id=%lx type=%lx protect=%lx zero_bits=%lx\n",''')
one(r'''    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY kind=1 service=18 lr=%lx caller=%lx\n",''',r'''    if (phase==1)
    {
    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY kind=1 service=18 lr=%lx caller=%lx\n",''')
one(r'''    fprintf(stderr,"PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK\n");''',r'''    fprintf(stderr,"PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK\n");
    }
    else
    {
        fprintf(stderr,"PF293A_NEXT_PE_BOUNDARY kind=1 service=18 lr=%lx caller=%lx\n",
                (unsigned long)a->lr,(unsigned long)a->caller);
        fprintf(stderr,"PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\n");
        fprintf(stderr,"PF293A_FIXED_FIRST_SERVICE_RETURN_OK\n");
        fprintf(stderr,"PF294A_SECOND_SERVICE_MATCH_OK\n");
    }''')
one(r'''    requested=*size;
    fprintf(stderr,"PF293A_ALLOC_REQUEST base=%p bytes=%lu\n",*addr,(unsigned long)requested);
    if (*addr || !requested || requested>128*1024*1024)
    { fprintf(stderr,"PF293A rejected allocation range\n"); _exit(1); }''',r'''    requested=*size;
    requested_base=(ULONG_PTR)*addr;
    fprintf(stderr,phase==1?"PF293A_ALLOC_REQUEST base=%p bytes=%lu\n":
            "PF294A_COMMIT_REQUEST base=%p bytes=%lu\n",*addr,(unsigned long)requested);
    if (phase==1)
    {
        if (requested_base || requested!=65536 || type!=MEM_RESERVE)
        { fprintf(stderr,"PF294A unexpected initial reservation\n"); _exit(1); }
    }
    else
    {
        if (type!=MEM_COMMIT || !requested || !pf294a_reserved_base ||
            requested_base<pf294a_reserved_base ||
            requested>pf294a_reserved_size ||
            requested_base-pf294a_reserved_base>pf294a_reserved_size-requested ||
            NtQueryVirtualMemory(NtCurrentProcess(),*addr,MemoryBasicInformation,
                                 &info,sizeof(info),&readback_len) ||
            info.AllocationBase!=(void *)pf294a_reserved_base ||
            info.State!=MEM_RESERVE)
        { fprintf(stderr,"PF294A rejected second allocation or range\n"); _exit(1); }
        fprintf(stderr,"PF294A_COMMIT_WITHIN_RESERVATION_OK\n");
    }''')
one(r'''    fprintf(stderr,"PF293A_NATIVE_ALLOC_STATUS=%08x base=%p bytes=%lu\n",''',r'''    fprintf(stderr,phase==1?"PF293A_NATIVE_ALLOC_STATUS=%08x base=%p bytes=%lu\n":
            "PF294A_NATIVE_COMMIT_STATUS=%08x base=%p bytes=%lu\n",''')
one("        info.AllocationBase!=*addr || info.RegionSize<requested ||","        info.AllocationBase!=(phase==1?*addr:(void *)pf294a_reserved_base) ||\n        info.BaseAddress!=*addr || info.RegionSize<*size ||")
one(r'''    fprintf(stderr,"PF293A_NATIVE_ALLOCATION_READBACK_OK\n");''',r'''    if (phase==1)
    {
        pf294a_reserved_base=(ULONG_PTR)*addr;
        pf294a_reserved_size=*size;
        fprintf(stderr,"PF293A_NATIVE_ALLOCATION_READBACK_OK\n");
    }
    else
    {
        ULONG_PTR actual=(ULONG_PTR)*addr;
        volatile unsigned char *mem=(volatile unsigned char *)*addr;
        SIZE_T n=*size;
        unsigned char first,last;
        if (actual<pf294a_reserved_base || !n || n>pf294a_reserved_size ||
            actual-pf294a_reserved_base>pf294a_reserved_size-n)
        { fprintf(stderr,"PF294A committed range outside reservation\n"); _exit(1); }
        first=mem[0]; last=mem[n-1];
        if (first || last) { fprintf(stderr,"PF294A expected zero pages\n"); _exit(1); }
        mem[0]=0x5a; mem[n-1]=0xa5;
        if (mem[0]!=0x5a || mem[n-1]!=0xa5)
        { fprintf(stderr,"PF294A memory readback failed\n"); _exit(1); }
        mem[0]=first; mem[n-1]=last;
        fprintf(stderr,"PF294A_COMMITTED_RW_NX_READBACK_OK\n");
    }''')
one(r'''    pf292a_armed=2;
    fprintf(stderr,"PF293A_RETURN_TO_ORIGINAL_PE_STUB\n");''',r'''    pf292a_armed=phase+1;
    fprintf(stderr,phase==1?"PF293A_RETURN_TO_ORIGINAL_PE_STUB\n":
            "PF294A_RETURN_TO_ORIGINAL_PE_STUB\n");''')
# Guard both first and second requests without changing condition flags.
one('    "sub w10,w10,#1\\n\\t" \\'+'\n    "cbnz w10,98f\\n\\t" \\',
    '    "sub w10,w10,#1\\n\\t" \\'+'\n    "cbz w10,97f\\n\\t" \\'+'\n    "sub w10,w10,#1\\n\\t" \\'+'\n    "cbnz w10,98f\\n\\t" \\'+'\n    "97:\\n\\t" \\')
one("if (pf292a_armed!=2 || host_x18!=pf292a_host_x18 ||","if (pf292a_armed!=3 || host_x18!=pf292a_host_x18 ||")
one("PF293A_NEXT_PE_BOUNDARY kind=%u service=%lx lr=%lx caller=%lx","PF294A_NEXT_PE_BOUNDARY kind=%u service=%lx lr=%lx caller=%lx")
one(r'''    fprintf(stderr,"PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\n");
    fprintf(stderr,"PF293A_STOP_BEFORE_NEXT_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF293A_FIXED_FIRST_SERVICE_RETURN_OK\n");
    _exit(0);''',r'''    fprintf(stderr,"PF294A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\n");
    fprintf(stderr,"PF294A_STOP_BEFORE_THIRD_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF294A_FIXED_SECOND_SERVICE_RETURN_OK\n");
    _exit(0);''')
p.write_text(s)
print("PF294A_SOURCE_READY")
