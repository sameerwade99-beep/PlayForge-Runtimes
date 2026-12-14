#!/usr/bin/env python3
"""One verified native image-section protection request, then stop."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0050 NtProtectVirtualMemory(long ptr ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "static NTSTATUS perform_relocations(" in loader
assert "SIZE_T size = sec[i].SizeOfRawData;" in loader
assert "&size, PAGE_READWRITE, &protect_old[i]" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static unsigned int pf318a_count;", "static unsigned int pf318a_count;\nstatic BOOL pf319a_done;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static BOOL pf319a_query_range(ULONG_PTR begin,ULONG_PTR end,ULONG *prot)
{
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got;
    ULONG_PTR next;
    ULONG first=0;
    if(begin>=end) return FALSE;
    while(begin<end)
    {
        got=0;
        memset(&mbi,0,sizeof(mbi));
        if(NtQueryVirtualMemory(NtCurrentProcess(),(void *)begin,MemoryBasicInformation,
                                &mbi,sizeof(mbi),&got) || got!=sizeof(mbi) ||
           mbi.AllocationBase!=pf317a_kernel32_base || mbi.Type!=MEM_IMAGE ||
           mbi.State!=MEM_COMMIT || (ULONG_PTR)mbi.BaseAddress>begin ||
           !mbi.RegionSize || mbi.RegionSize>~(ULONG_PTR)0-(ULONG_PTR)mbi.BaseAddress)
            return FALSE;
        next=(ULONG_PTR)mbi.BaseAddress+mbi.RegionSize;
        if(next<=begin) return FALSE;
        if(!first) first=mbi.Protect;
        if(mbi.Protect!=first) return FALSE;
        begin=next;
    }
    *prot=first;
    return TRUE;
}

static NTSTATUS pf319a_protect_image(const struct pf293a_args *a,ULONG64 host_x18)
{
    MEMORY_BASIC_INFORMATION mbi;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    IMAGE_SECTION_HEADER sec;
    SIZE_T got=0, size, rounded_size;
    ULONG_PTR image=(ULONG_PTR)pf317a_kernel32_base, section_off, begin,end,after;
    ULONG_PTR slots[3]={a->a[1],a->a[2],a->a[4]};
    SIZE_T widths[3]={sizeof(void *),sizeof(SIZE_T),sizeof(ULONG)};
    void *base;
    ULONG before=0,old=0,post=0;
    unsigned int i,j;
    NTSTATUS status;
    if(!pf317a_done || !pf318a_count || pf319a_done || !image ||
       (HANDLE)a->a[0]!=NtCurrentProcess() || a->a[3]!=PAGE_READWRITE)
        _exit(1);
    for(i=0;i<3;i++)
    {
        if((slots[i]&(widths[i]-1)) || !pf297a_span(slots[i],widths[i],TRUE))
        { fprintf(stderr,"PF319A rejected output slot %u\n",i); _exit(1); }
        for(j=0;j<i;j++)
            if(slots[i]<slots[j]+widths[j] && slots[j]<slots[i]+widths[i]) _exit(1);
    }
    memcpy(&base,(void *)slots[0],sizeof(base));
    memcpy(&size,(void *)slots[1],sizeof(size));
    fprintf(stderr,"PF319A_PROTECT_REQUEST base=%p size=%lu new=%lx\n",base,(unsigned long)size,(unsigned long)a->a[3]);
    memset(&mbi,0,sizeof(mbi));
    if(NtQueryVirtualMemory(NtCurrentProcess(),(void *)image,MemoryBasicInformation,&mbi,sizeof(mbi),&got) ||
       got!=sizeof(mbi) || mbi.AllocationBase!=(void *)image || mbi.BaseAddress!=(void *)image ||
       mbi.Type!=MEM_IMAGE || mbi.State!=MEM_COMMIT || mbi.Protect!=PAGE_READONLY ||
       mbi.RegionSize<sizeof(dos)) _exit(1);
    memcpy(&dos,(void *)image,sizeof(dos));
    if(dos.e_magic!=IMAGE_DOS_SIGNATURE || dos.e_lfanew<0 ||
       (SIZE_T)dos.e_lfanew>mbi.RegionSize || sizeof(nt)>mbi.RegionSize-(SIZE_T)dos.e_lfanew) _exit(1);
    memcpy(&nt,(void *)(image+dos.e_lfanew),sizeof(nt));
    if(nt.Signature!=IMAGE_NT_SIGNATURE || nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       !(nt.FileHeader.Characteristics&IMAGE_FILE_DLL) || !nt.FileHeader.NumberOfSections ||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       nt.FileHeader.SizeOfOptionalHeader!=sizeof(nt.OptionalHeader) ||
       nt.OptionalHeader.SizeOfImage!=0x1e0000 || nt.OptionalHeader.AddressOfEntryPoint!=0x3acbc)
        _exit(1);
    section_off=(ULONG_PTR)dos.e_lfanew+FIELD_OFFSET(IMAGE_NT_HEADERS64,OptionalHeader)+nt.FileHeader.SizeOfOptionalHeader;
    if(section_off>mbi.RegionSize || sizeof(sec)>mbi.RegionSize-section_off) _exit(1);
    memcpy(&sec,(void *)(image+section_off),sizeof(sec));
    if(!sec.VirtualAddress || sec.VirtualAddress>=nt.OptionalHeader.SizeOfImage ||
       !size || size!=sec.SizeOfRawData || size>nt.OptionalHeader.SizeOfImage-sec.VirtualAddress ||
       (ULONG_PTR)base!=image+sec.VirtualAddress) { fprintf(stderr,"PF319A unexpected section range\n"); _exit(1); }
    begin=(ULONG_PTR)base&~(ULONG_PTR)(page_size-1);
    end=((ULONG_PTR)base+size+page_size-1)&~(ULONG_PTR)(page_size-1);
    if(begin<image+nt.OptionalHeader.SizeOfHeaders || end>image+nt.OptionalHeader.SizeOfImage ||
       !pf319a_query_range(begin,end,&before) ||
       (before!=PAGE_EXECUTE_READ && before!=PAGE_READONLY && before!=PAGE_WRITECOPY && before!=PAGE_READWRITE))
        _exit(1);
    rounded_size=end-begin;
    fprintf(stderr,"PF319A_OWNED_FIRST_SECTION_OK rva=%lx raw=%lu old=%lx\n",
            (unsigned long)sec.VirtualAddress,(unsigned long)size,(unsigned long)before);
    status=NtProtectVirtualMemory(NtCurrentProcess(),&base,&size,PAGE_READWRITE,&old);
    fprintf(stderr,"PF319A_NATIVE_PROTECT_STATUS=%08x old=%lx base=%p size=%lu\n",
            (unsigned int)status,(unsigned long)old,base,(unsigned long)size);
    if(status || (ULONG_PTR)base!=begin || size!=rounded_size || old!=before ||
       !pf319a_query_range(begin,end,&post) || (post!=PAGE_READWRITE && post!=PAGE_WRITECOPY))
        _exit(1);
    fprintf(stderr,"PF319A_NATIVE_RW_NX_READBACK_OK protection=%lx\n",(unsigned long)post);
    memcpy((void *)slots[0],&base,sizeof(base));
    memcpy((void *)slots[1],&size,sizeof(size));
    memcpy((void *)slots[2],&old,sizeof(old));
    if(memcmp((void *)slots[0],&base,sizeof(base)) ||
       memcmp((void *)slots[1],&size,sizeof(size)) || memcmp((void *)slots[2],&old,sizeof(old))) _exit(1);
    fprintf(stderr,"PF319A_GUEST_OUTPUT_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf319a_done=TRUE;
    pf292a_armed=36;
    fprintf(stderr,"PF319A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF319A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>34","phase>35")
one("((phase==33 || phase==34) && a->service==0x6c))","((phase==33 || phase==34) && a->service==0x6c) || ((phase==34 || phase==35) && a->service==0x50))")
one("a->service==0x6c?(ULONG_PTR)NtAreMappedFilesTheSame:(ULONG_PTR)NtQueryVirtualMemory)","a->service==0x6c?(ULONG_PTR)NtAreMappedFilesTheSame:\n           a->service==0x50?(ULONG_PTR)NtProtectVirtualMemory:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==34 && a->service==0x6c)\n    {",r'''    if((phase==34 || phase==35) && a->service==0x50)
    {
        if(!pf318a_count) _exit(1);
        fprintf(stderr,"PF318A_NEXT_PE_BOUNDARY kind=1 service=50 count=%u\n",pf318a_count);
        fprintf(stderr,"PF318A_NEXT_DISTINCT_SERVICE_OBSERVED\n");
        fprintf(stderr,"PF318A_FIXED_COMPARE_BATCH_OK count=%u\n",pf318a_count);
        fprintf(stderr,"PF319A_NATIVE_PROTECT_SERVICE_MATCH_OK\n");
        return pf319a_protect_image(a,host_x18);
    }
    if(phase==34 && a->service==0x6c)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#34","cbnz w10,73f","sub x10,x8,#0x6c","cbz x10,97f","b 98f","73:"]
new=["sub w10,w10,#35","cbnz w10,72f","sub x10,x8,#0x50","cbz x10,97f","b 98f","72:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]",
     "sub w10,w10,#34","cbnz w10,73f","sub x10,x8,#0x50","cbz x10,97f",
     "sub x10,x8,#0x6c","cbz x10,97f","b 98f","73:"]
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>35 || host_x18","pf292a_armed>36 || host_x18")
one(r'''    if(pf317a_done)
    {
        fprintf(stderr,"PF318A_NEXT_PE_BOUNDARY''',r'''    if(pf317a_done && !pf319a_done)
    {
        fprintf(stderr,"PF318A_NEXT_PE_BOUNDARY''')
one(r'''    pf295a_stop(pf318a_count?"mapped-file-batch-next-boundary":''',r'''    if(pf319a_done)
    {
        fprintf(stderr,"PF319A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        if(kind!=1) _exit(1);
        fprintf(stderr,"PF319A_FIXED_PROTECT_RETURN_OK\n");
    }
    pf295a_stop(pf319a_done?"image-protect-next-boundary":pf318a_count?"mapped-file-batch-next-boundary":''')
p.write_text(s)
print("PF319A_SOURCE_READY syscall=0x50")
