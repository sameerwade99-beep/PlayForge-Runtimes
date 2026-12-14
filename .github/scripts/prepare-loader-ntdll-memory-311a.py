#!/usr/bin/env python3
"""Return native MemoryBasicInformation for the original NTDLL loader entry."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0023 NtQueryVirtualMemory(long ptr long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtQueryVirtualMemory( GetCurrentProcess(), LdrInitializeThunk, MemoryBasicInformation," in (root/"dlls/ntdll/loader.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf310a_done;", "static BOOL pf310a_done;\nstatic BOOL pf311a_done;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf311a_query_ntdll(const struct pf293a_args *a,ULONG64 host_x18)
{
    MEMORY_BASIC_INFORMATION info;
    void *base=NULL;
    ULONG_PTR addr=a->a[1], region;
    ULONG64 after;
    NTSTATUS status;
    fprintf(stderr,"PF311A_MEMORY_REQUEST process=%lx address=%lx class=%lu output=%lx length=%lu retlen=%lx\n",
            (unsigned long)a->a[0],(unsigned long)addr,(unsigned long)a->a[2],
            (unsigned long)a->a[3],(unsigned long)a->a[4],(unsigned long)a->a[5]);
    if(pf311a_done || !pf310a_done || (HANDLE)a->a[0]!=NtCurrentProcess() ||
       addr!=(ULONG_PTR)pLdrInitializeThunk || a->a[2]!=MemoryBasicInformation ||
       a->a[4]!=sizeof(info) || a->a[5] || (a->a[3]&7) ||
       !pf297a_span(a->a[3],sizeof(info),TRUE) ||
       !pf292a_rx_image(addr,&base) || base!=pf292a_ntdll_base)
    { fprintf(stderr,"PF311A rejected unreviewed memory request\n"); _exit(1); }
    fprintf(stderr,"PF311A_ORIGINAL_NTDLL_ENTRY_AND_OUTPUT_OK\n");
    memcpy(&info,(const void *)a->a[3],sizeof(info));
    status=NtQueryVirtualMemory(NtCurrentProcess(),(const void *)addr,MemoryBasicInformation,&info,sizeof(info),NULL);
    fprintf(stderr,"PF311A_NATIVE_MEMORY_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    region=(ULONG_PTR)info.BaseAddress;
    fprintf(stderr,"PF311A_MEMORY_FIELDS allocation=%p region=%p size=%lu state=%lx type=%lx protect=%lx\n",
            info.AllocationBase,info.BaseAddress,(unsigned long)info.RegionSize,
            (unsigned long)info.State,(unsigned long)info.Type,(unsigned long)info.Protect);
    if(info.AllocationBase!=pf292a_ntdll_base || info.State!=MEM_COMMIT ||
       info.Type!=MEM_IMAGE || info.Protect!=PAGE_EXECUTE_READ ||
       addr<region || addr-region>=info.RegionSize)
    { fprintf(stderr,"PF311A native memory identity mismatch\n"); _exit(1); }
    fprintf(stderr,"PF311A_NTDLL_IMAGE_BASE_AND_RX_OK\n");
    memcpy((void *)a->a[3],&info,sizeof(info));
    if(memcmp((void *)a->a[3],&info,sizeof(info))) _exit(1);
    fprintf(stderr,"PF311A_GUEST_MEMORY_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf311a_done=TRUE;
    pf292a_armed=27;
    fprintf(stderr,"PF311A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF311A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>25","phase>26")
one("(phase==25 && a->service==0x19))","(phase==25 && a->service==0x19) || (phase==26 && a->service==0x23))")
one("a->service==0x58?(ULONG_PTR)NtOpenDirectoryObject:(ULONG_PTR)NtQueryInformationProcess)","a->service==0x58?(ULONG_PTR)NtOpenDirectoryObject:\n           a->service==0x19?(ULONG_PTR)NtQueryInformationProcess:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==25 && a->service==0x19)\n    {",r'''    if(phase==26 && a->service==0x23)
    {
        fprintf(stderr,"PF310A_NEXT_PE_BOUNDARY kind=1 service=23\n");
        fprintf(stderr,"PF310A_FIXED_IMAGE_RETURN_OK\n");
        fprintf(stderr,"PF311A_NATIVE_MEMORY_SERVICE_MATCH_OK\n");
        return pf311a_query_ntdll(a,host_x18);
    }
    if(phase==25 && a->service==0x19)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#25","cbnz w10,82f"]
new=["sub w10,w10,#26","cbnz w10,81f","sub x10,x8,#0x23","cbz x10,97f","b 98f","81:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>26 || host_x18","pf292a_armed>27 || host_x18")
one(r'''    pf295a_stop(pf310a_done?"image-information-next-boundary":''',r'''    if(pf311a_done)
    {
        fprintf(stderr,"PF311A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF311A_FIXED_MEMORY_RETURN_OK\n");
    }
    pf295a_stop(pf311a_done?"ntdll-memory-next-boundary":pf310a_done?"image-information-next-boundary":''')
p.write_text(s)
print("PF311A_SOURCE_READY")
