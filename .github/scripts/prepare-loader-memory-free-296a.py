#!/usr/bin/env python3
"""Execute one observed native free service in the isolated loader child."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x001e NtFreeVirtualMemory(long ptr ptr long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static BOOL pf296a_free_done;
static RTL_USER_PROCESS_PARAMETERS *pf296b_initial_params;
static SIZE_T pf296b_initial_size;

/* Record the upstream-created parameter allocation before the PE handoff.
 * Require an exact private, committed, non-executable allocation. */
static void pf296b_capture_initial_params(TEB *teb)
{
    RTL_USER_PROCESS_PARAMETERS *params=teb->Peb->ProcessParameters;
    MEMORY_BASIC_INFORMATION info,next;
    SIZE_T len=0;
    ULONG_PTR base=(ULONG_PTR)params;
    if (!base || (base&4095) ||
        NtQueryVirtualMemory(NtCurrentProcess(),params,MemoryBasicInformation,
                             &info,sizeof(info),&len) ||
        info.BaseAddress!=params || info.AllocationBase!=params ||
        info.State!=MEM_COMMIT || info.Type!=MEM_PRIVATE || info.Protect!=PAGE_READWRITE ||
        info.RegionSize<sizeof(*params) || info.RegionSize>32*1024*1024 ||
        base+info.RegionSize<=base ||
        params->AllocationSize<sizeof(*params) || params->AllocationSize>info.RegionSize ||
        params->Size<sizeof(*params) || params->Size>params->AllocationSize ||
        !(params->Flags&PROCESS_PARAMS_FLAG_NORMALIZED) ||
        NtQueryVirtualMemory(NtCurrentProcess(),(void *)(base+info.RegionSize),
                             MemoryBasicInformation,&next,sizeof(next),&len) ||
        next.AllocationBase==params)
    { fprintf(stderr,"PF296B initial parameter allocation not verified\n"); _exit(1); }
    pf296b_initial_params=params;
    pf296b_initial_size=info.RegionSize;
    fprintf(stderr,"PF296B_INITIAL_PARAMS_OWNED_OK base=%p bytes=%lu\n",
            params,(unsigned long)pf296b_initial_size);
}

/* New parameters must reside entirely in a known committed guest allocation. */
static BOOL pf296b_replacement_ok(void)
{
    RTL_USER_PROCESS_PARAMETERS *params=pf292a_teb->Peb->ProcessParameters;
    ULONG_PTR ptr=(ULONG_PTR)params,owner=0,region;
    SIZE_T size=0,len=0;
    MEMORY_BASIC_INFORMATION info;
    unsigned int i;
    if (!ptr || params==pf296b_initial_params || (ptr&7)) return FALSE;
    if (ptr>=pf294a_reserved_base && ptr-pf294a_reserved_base<pf294a_reserved_size)
    { owner=pf294a_reserved_base; size=pf294a_reserved_size; }
    for (i=0;!owner && i<pf295a_range_count;i++)
        if (ptr>=pf295a_ranges[i].base && ptr-pf295a_ranges[i].base<pf295a_ranges[i].size)
        { owner=pf295a_ranges[i].base; size=pf295a_ranges[i].size; }
    if (!owner || size<sizeof(*params) || ptr-owner>size-sizeof(*params) ||
        NtQueryVirtualMemory(NtCurrentProcess(),params,MemoryBasicInformation,
                             &info,sizeof(info),&len) ||
        info.AllocationBase!=(void *)owner || info.State!=MEM_COMMIT ||
        info.Type!=MEM_PRIVATE || info.Protect!=PAGE_READWRITE) return FALSE;
    region=(ULONG_PTR)info.BaseAddress;
    if (ptr<region || info.RegionSize<sizeof(*params) ||
        ptr-region>info.RegionSize-sizeof(*params) ||
        !(params->Flags&PROCESS_PARAMS_FLAG_NORMALIZED) ||
        params->Size<sizeof(*params) || params->Size>params->AllocationSize ||
        params->AllocationSize>size-(ptr-owner) ||
        params->AllocationSize>info.RegionSize-(ptr-region)) return FALSE;
    fprintf(stderr,"PF296B_PEB_REPLACEMENT_PARAMS_OK old=%p new=%p\n",
            pf296b_initial_params,params);
    return TRUE;
}

static NTSTATUS pf296a_free(const struct pf293a_args *a,ULONG64 host_x18)
{
    void **addr=(void **)a->a[1];
    SIZE_T *size=(SIZE_T *)a->a[2];
    ULONG_PTR old, owner=0, start, end, cursor, region;
    SIZE_T requested, owned_size=0, n, len=0;
    MEMORY_BASIC_INFORMATION info;
    ULONG type=(ULONG)a->a[3];
    unsigned int i;
    ULONG64 after;
    NTSTATUS status;
    fprintf(stderr,"PF296A_FREE_REQUEST process=%lx addr_slot=%lx size_slot=%lx type=%lx\n",
            (unsigned long)a->a[0],(unsigned long)a->a[1],
            (unsigned long)a->a[2],(unsigned long)a->a[3]);
    if (pf296a_free_done || !pf295a_count ||
        (HANDLE)a->a[0]!=NtCurrentProcess() ||
        (a->a[3]!=MEM_RELEASE && a->a[3]!=MEM_DECOMMIT) ||
        (void *)addr==(void *)size ||
        !pf295b_owned_slot(a->a[1]) || !pf295b_owned_slot(a->a[2]))
    { fprintf(stderr,"PF296A rejected free arguments\n"); _exit(1); }
    old=(ULONG_PTR)*addr; requested=*size;
    fprintf(stderr,"PF296A_FREE_RANGE base=%p bytes=%lu\n",*addr,(unsigned long)requested);
    if (!old || (old&4095) || (requested&4095))
    { fprintf(stderr,"PF296A rejected unaligned or null range\n"); _exit(1); }
    if (old>=pf294a_reserved_base && old-pf294a_reserved_base<pf294a_reserved_size)
    { owner=pf294a_reserved_base; owned_size=pf294a_reserved_size; }
    for (i=0;!owner && i<pf295a_range_count;i++)
        if (old>=pf295a_ranges[i].base && old-pf295a_ranges[i].base<pf295a_ranges[i].size)
        { owner=pf295a_ranges[i].base; owned_size=pf295a_ranges[i].size; }
    if (!owner && type==MEM_RELEASE && !requested &&
        old==(ULONG_PTR)pf296b_initial_params && pf296b_initial_size &&
        pf296b_replacement_ok())
    {
        owner=old;
        owned_size=pf296b_initial_size;
        fprintf(stderr,"PF296B_INITIAL_PARAMS_RELEASE_AUTHORIZED\n");
    }
    if (!owner || (type==MEM_RELEASE && (old!=owner || requested)) ||
        (!requested && old!=owner) || requested>owned_size ||
        (requested && old-owner>owned_size-requested))
    { fprintf(stderr,"PF296A rejected free outside owned range\n"); _exit(1); }
    start=old; n=requested?requested:owned_size;
    if (!n || start+n<start) _exit(1);
    end=start+n;
    if ((a->a[1]>=start && a->a[1]<end) || (a->a[2]>=start && a->a[2]<end))
    { fprintf(stderr,"PF296A output slot overlaps free range\n"); _exit(1); }
    for (cursor=start;cursor<end;cursor=region+info.RegionSize)
    {
        if (NtQueryVirtualMemory(NtCurrentProcess(),(void *)cursor,MemoryBasicInformation,
                                 &info,sizeof(info),&len) ||
            info.AllocationBase!=(void *)owner || info.Type!=MEM_PRIVATE ||
            (info.State!=MEM_COMMIT && info.State!=MEM_RESERVE) ||
            (info.State==MEM_COMMIT && info.Protect!=PAGE_READWRITE)) _exit(1);
        region=(ULONG_PTR)info.BaseAddress;
        if (region>cursor || region+info.RegionSize<=cursor) _exit(1);
    }
    fprintf(stderr,"PF296A_FREE_OWNED_RANGE_OK\n");
    status=NtFreeVirtualMemory((HANDLE)a->a[0],addr,size,type);
    fprintf(stderr,"PF296A_NATIVE_FREE_STATUS=%08x base=%p bytes=%lu\n",
            (unsigned int)status,*addr,(unsigned long)*size);
    if (status) _exit(1);
    for (cursor=start;cursor<end;cursor=region+info.RegionSize)
    {
        if (NtQueryVirtualMemory(NtCurrentProcess(),(void *)cursor,MemoryBasicInformation,
                                 &info,sizeof(info),&len) ||
            info.State!=(type==MEM_RELEASE?MEM_FREE:MEM_RESERVE) ||
            (type==MEM_DECOMMIT && info.AllocationBase!=(void *)owner)) _exit(1);
        region=(ULONG_PTR)info.BaseAddress;
        if (region>cursor || region+info.RegionSize<=cursor) _exit(1);
    }
    __asm__ volatile("mov %0,x18":"=r"(after));
    if (after!=host_x18) _exit(1);
    fprintf(stderr,"PF296A_FREE_READBACK_OK type=%lx bytes=%lu\n",
            (unsigned long)type,(unsigned long)n);
    if (old==(ULONG_PTR)pf296b_initial_params)
    {
        if (!pf296b_replacement_ok()) _exit(1);
        fprintf(stderr,"PF296B_INITIAL_PARAMS_RELEASE_READBACK_OK\n");
    }
    pf296a_free_done=TRUE;
    /* Stop at the next genuine PE boundary; no reuse of released ranges. */
    pf292a_armed=11;
    fprintf(stderr,"PF296A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("a->service!=0x18 ||","(a->service!=0x18 && !(phase==4 && a->service==0x1e)) ||")
one("stub[0]!=(0xd2800008|(0x18<<5))","stub[0]!=(0xd2800008|(a->service<<5))")
one("KeServiceDescriptorTable[0].ServiceLimit<=0x18 ||\n        (ULONG_PTR)KeServiceDescriptorTable[0].ServiceTable[0x18]!=(ULONG_PTR)NtAllocateVirtualMemory",r'''KeServiceDescriptorTable[0].ServiceLimit<=a->service ||
        (ULONG_PTR)KeServiceDescriptorTable[0].ServiceTable[a->service]!=
          (a->service==0x18?(ULONG_PTR)NtAllocateVirtualMemory:(ULONG_PTR)NtFreeVirtualMemory)''')
one("    if (phase>=3)\n    {",r'''    if (a->service==0x1e)
    {
        fprintf(stderr,"PF296A_NATIVE_FREE_SERVICE_MATCH_OK\n");
        fprintf(stderr,"PF295A_PE_RESUMED count=%u\n",pf295a_count);
        return pf296a_free(a,host_x18);
    }
    if (phase>=3)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
one(''.join(map(asm,["sub x10,x8,#0x18","cbnz x10,98f"])),
    ''.join(map(asm,["sub x10,x8,#0x18","cbz x10,97f","sub x10,x8,#0x1e","cbnz x10,98f","adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]","sub w10,w10,#4","cbnz w10,98f","97:"])))
one(r'''    pf295a_stop(pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if (pf296a_free_done)
    {
        fprintf(stderr,"PF296A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF296A_FIXED_FREE_RETURN_OK\n");
    }
    pf295a_stop(pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
one("        pf292a_armed=1;\n        pf291a_context_only=FALSE;",
    "        pf296b_capture_initial_params(teb);\n        pf292a_armed=1;\n        pf291a_context_only=FALSE;")
p.write_text(s)
print("PF296B_SOURCE_READY")
