#!/usr/bin/env python3
"""Continue the original PE loader through a bounded batch of 0x6c requests."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf317a_done;", "static BOOL pf317a_done;\nstatic unsigned int pf318a_count;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf318a_compare_next(const struct pf293a_args *a,ULONG64 host_x18)
{
    void *left=(void *)a->a[0], *right=(void *)a->a[1];
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got=0;
    ULONG64 after;
    NTSTATUS status,check;
    unsigned int index=pf318a_count+1;
    fprintf(stderr,"PF318A_COMPARE_REQUEST index=%u left=%p right=%p\n",index,left,right);
    if(!pf317a_done || !pf316a_done || !pf317a_kernel32_base || index>4 ||
       right!=pf317a_kernel32_base || !left || left==right ||
       !pf292a_teb || !pf292a_teb->Peb ||
       (left!=pf292a_ntdll_base && left!=pf292a_teb->Peb->ImageBaseAddress))
    { fprintf(stderr,"PF318A rejected unreviewed image pair\n"); _exit(1); }
    memset(&mbi,0,sizeof(mbi));
    check=NtQueryVirtualMemory(NtCurrentProcess(),left,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=left || mbi.BaseAddress!=left ||
       mbi.State!=MEM_COMMIT || mbi.Type!=MEM_IMAGE) _exit(1);
    memset(&mbi,0,sizeof(mbi));
    got=0;
    check=NtQueryVirtualMemory(NtCurrentProcess(),right,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=right || mbi.BaseAddress!=right ||
       mbi.State!=MEM_COMMIT || mbi.Type!=MEM_IMAGE || mbi.Protect!=PAGE_READONLY) _exit(1);
    fprintf(stderr,"PF318A_VERIFIED_IMAGE_PAIR_OK index=%u\n",index);
    check=NtAreMappedFilesTheSame(right,right);
    fprintf(stderr,"PF318A_NATIVE_SELF_STATUS index=%u status=%08x\n",index,(unsigned int)check);
    if(check!=STATUS_SUCCESS) _exit(1);
    status=NtAreMappedFilesTheSame(left,right);
    fprintf(stderr,"PF318A_NATIVE_COMPARE_STATUS index=%u status=%08x\n",index,(unsigned int)status);
    if(status!=STATUS_NOT_SAME_DEVICE) _exit(1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf318a_count++;
    pf292a_armed=pf318a_count==4?35:34;
    fprintf(stderr,"PF318A_HOST_X18_UNCHANGED index=%u\n",index);
    fprintf(stderr,"PF318A_RETURN_TO_PE index=%u\n",index);
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>33","phase>34")
one("(phase==33 && a->service==0x6c))","((phase==33 || phase==34) && a->service==0x6c))")
one("    if(phase==33 && a->service==0x6c)\n    {",r'''    if(phase==34 && a->service==0x6c)
    {
        if(!pf318a_count)
        {
            fprintf(stderr,"PF317A_NEXT_PE_BOUNDARY kind=1 service=6c\n");
            fprintf(stderr,"PF317A_FIXED_COMPARE_RETURN_OK\n");
        }
        fprintf(stderr,"PF318A_NATIVE_COMPARE_SERVICE_MATCH_OK index=%u\n",pf318a_count+1);
        return pf318a_compare_next(a,host_x18);
    }
    if(phase==33 && a->service==0x6c)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#33","cbnz w10,74f"]
new=["sub w10,w10,#34","cbnz w10,73f","sub x10,x8,#0x6c","cbz x10,97f","b 98f","73:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>34 || host_x18","pf292a_armed>35 || host_x18")
one(r'''    pf295a_stop(pf317a_done?"mapped-file-identity-next-boundary":''',r'''    if(pf317a_done)
    {
        fprintf(stderr,"PF318A_NEXT_PE_BOUNDARY kind=%u service=%lx count=%u\n",kind,(unsigned long)service,pf318a_count);
        if(!pf318a_count || kind!=1) _exit(1);
        if(service==0x6c)
        {
            if(pf318a_count!=4) _exit(1);
            fprintf(stderr,"PF318A_COMPARE_BUDGET_REACHED\n");
        }
        else fprintf(stderr,"PF318A_NEXT_DISTINCT_SERVICE_OBSERVED\n");
        fprintf(stderr,"PF318A_FIXED_COMPARE_BATCH_OK count=%u\n",pf318a_count);
    }
    pf295a_stop(pf318a_count?"mapped-file-batch-next-boundary":pf317a_done?"mapped-file-identity-next-boundary":''')
p.write_text(s)
print("PF318A_SOURCE_READY syscall=0x6c max_additional=4")
