#!/usr/bin/env python3
"""Verify the real pre-startup PEB and a fixed read-only ARM64 PE export."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''/* The same short assembly wrapper as 284A, but preserve the full pointer in x0. */
extern ULONG_PTR pf285a_call_teb_ptr(ULONG_PTR addr,TEB *teb);
__asm__(".text\n"
        ".p2align 2\n"
        ".type pf285a_call_teb_ptr,%function\n"
        "pf285a_call_teb_ptr:\n"
        "hint 34\n"
        "stp x18,x30,[sp,#-16]!\n"
        "mov x18,x1\n"
        "blr x0\n"
        "ldp x18,x30,[sp],#16\n"
        "ret\n"
        ".size pf285a_call_teb_ptr,.-pf285a_call_teb_ptr\n");

static void pf285a_peb_probe(void *ntdll,SIZE_T size)
{
    TEB *teb=NtCurrentTeb();
    PEB *local;
    const API_SET_NAMESPACE *api;
    PROCESS_BASIC_INFORMATION pinfo;
    ULONG plen=0;
    NTSTATUS status;
    const IMAGE_NT_HEADERS64 *nt;
    IMAGE_DATA_DIRECTORY dir;
    const IMAGE_EXPORT_DIRECTORY *exp;
    ULONG_PTR addr,off,result,x18_before,x18_after;
    ULONG words[4],i=0,reg=18;
    if(!teb || offsetof(TEB,Peb)!=0x60 || offsetof(PEB,ApiSetMap)!=0x68 ||
       offsetof(PEB,NumberOfProcessors)!=0xb8 ||
       !pf281a_readable(teb,sizeof(*teb),0,0x68) ||
       teb->Tib.Self!=&teb->Tib)
        fatal_error("PF285A invalid TEB layout or self pointer\n");
    local=teb->Peb;
    if(!local || local!=peb || ((ULONG_PTR)local&7) ||
       !pf279a_range_permissions((ULONG_PTR)local,sizeof(*local),"rw-"))
        fatal_error("PF285A invalid local PEB\n");
    fprintf(stderr,"PF285A_TEB_PEB_LINK_OK\n");
    if(!local->NumberOfProcessors || local->NumberOfProcessors>4096)
        fatal_error("PF285A invalid CPU count\n");
    fprintf(stderr,"PF285A_PEB_CPU_COUNT_OK count=%u\n",(unsigned int)local->NumberOfProcessors);
    api=local->ApiSetMap;
    if(!api || !pf279a_range_permissions((ULONG_PTR)api,sizeof(*api),"r--") ||
       api->Version!=6 || api->Size<sizeof(*api) || api->Size>16*1024*1024 ||
       !api->Count || api->EntryOffset>api->Size ||
       api->Count>(api->Size-api->EntryOffset)/sizeof(API_SET_NAMESPACE_ENTRY) ||
       api->HashOffset>api->Size ||
       api->Count>(api->Size-api->HashOffset)/sizeof(API_SET_HASH_ENTRY) ||
       !pf279a_range_permissions((ULONG_PTR)api,api->Size,"r--"))
        fatal_error("PF285A invalid PEB API set namespace\n");
    fprintf(stderr,"PF285A_PEB_APISET_OK version=6 count=%u\n",(unsigned int)api->Count);
    memset(&pinfo,0,sizeof(pinfo));
    status=NtQueryInformationProcess(NtCurrentProcess(),ProcessBasicInformation,&pinfo,sizeof(pinfo),&plen);
    if(status || plen!=sizeof(pinfo) ||
       pinfo.UniqueProcessId!=(ULONG_PTR)teb->ClientId.UniqueProcess ||
       (pinfo.PebBaseAddress && pinfo.PebBaseAddress!=local))
        fatal_error("PF285A server process query mismatch\n");
    /* Server registration is deliberately deferred until normal startup. */
    if(pinfo.PebBaseAddress)
        fatal_error("PF285A unexpected registered PEB before normal startup\n");
    fprintf(stderr,"PF285A_SERVER_PEB_NOT_REGISTERED_EXPECTED\n");
    if(local->ProcessParameters || local->LdrData || local->ProcessHeap || local->ImageBaseAddress)
        fatal_error("PF285A unexpected initialized process fields\n");
    fprintf(stderr,"PF285A_PROCESS_PARAMETERS_LOADER_HEAP_NOT_INITIALIZED\n");
    nt=pf281a_headers(ntdll,size);
    dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if(dir.Size<sizeof(*exp) || !pf281a_readable(ntdll,size,dir.VirtualAddress,dir.Size))
        fatal_error("PF285A invalid export directory\n");
    exp=(const IMAGE_EXPORT_DIRECTORY *)((char *)ntdll+dir.VirtualAddress);
    if(!exp->NumberOfNames || !exp->NumberOfFunctions ||
       exp->NumberOfNames>65536 || exp->NumberOfFunctions>65536 ||
       !pf281a_readable(ntdll,size,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(ULONG)) ||
       !pf281a_readable(ntdll,size,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(USHORT)) ||
       !pf281a_readable(ntdll,size,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(ULONG)))
        fatal_error("PF285A invalid export tables\n");
    addr=(ULONG_PTR)find_named_export(ntdll,exp,"RtlGetCurrentPeb");
    if(addr<(ULONG_PTR)ntdll || (addr&3) || addr-(ULONG_PTR)ntdll>=size)
        fatal_error("PF285A invalid PEB export\n");
    off=addr-(ULONG_PTR)ntdll;
    if((off>=dir.VirtualAddress && off-dir.VirtualAddress<dir.Size) ||
       !pf281a_readable(ntdll,size,off,sizeof(words)) ||
       !pf279a_range_permissions(addr,sizeof(words),"r-x"))
        fatal_error("PF285A PEB export not direct RX\n");
    memcpy(words,(void *)addr,sizeof(words));
    if(words[i]==0xd503245f) i++;
    if((words[i]&0xffffffe0)==0xaa1203e0 && (words[i]&31)<=15)
        reg=words[i++]&31;
    if(words[i++]!=(0xf9400000u|(12u<<10)|(reg<<5)) || words[i]!=0xd65f03c0)
        fatal_error("PF285A unexpected PEB leaf instructions %08x %08x %08x %08x\n",
                    (unsigned int)words[0],(unsigned int)words[1],(unsigned int)words[2],(unsigned int)words[3]);
    fprintf(stderr,"PF285A_PEB_LEAF_RX_OK RtlGetCurrentPeb\n");
    fprintf(stderr,"PF285A_PEB_CALL_BEGIN\n");
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=pf285a_call_teb_ptr(addr,teb);
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    if(x18_before!=x18_after) fatal_error("PF285A host X18 restoration failed\n");
    fprintf(stderr,"PF285A_HOST_X18_RESTORED\n");
    if(result!=(ULONG_PTR)local) fatal_error("PF285A PEB pointer mismatch\n");
    fprintf(stderr,"PF285A_PE_PEB_POINTER_MATCH_OK\n");
    fprintf(stderr,"PF285A_FIXED_PEB_OK\n");
}

'''+anchor)
anchor='    pf284a_identity_probe(base,basesize,k32,k32size);'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'\n    pf285a_peb_probe(ntdll,ntdll_size);')
p.write_text(s)
print("PF285A_SOURCE_READY")
