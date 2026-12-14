#!/usr/bin/env python3
"""Map only the previously verified kernel32 image section; stop at next PE boundary."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0028 NtMapViewOfSection(long long ptr long long ptr ptr long long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "NtMapViewOfSection( mapping, NtCurrentProcess(), &module, 0, 0, NULL, &len," in loader
assert "ViewShare, 0, PAGE_EXECUTE_READ );" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf315a_query_done,pf315a_close_done;", "static BOOL pf315a_query_done,pf315a_close_done;\nstatic BOOL pf316a_done;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf316a_map_kernel32(const struct pf293a_args *a,ULONG64 host_x18)
{
    ULONG_PTR stack_args[2];
    void *base=NULL;
    SIZE_T size=0,got=0;
    MEMORY_BASIC_INFORMATION mbi;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    ULONG_PTR entry,after;
    NTSTATUS status,check;
    if(!pf315a_close_done || pf316a_done || !pf314a_kernel32_section ||
       (HANDLE)a->a[0]!=pf314a_kernel32_section || (HANDLE)a->a[1]!=NtCurrentProcess() ||
       a->a[3] || a->a[4] || a->a[5] || (ULONG)a->arg7!=ViewShare ||
       (a->a[2]&7) || (a->arg6&7) ||
       !pf297a_span(a->a[2],sizeof(base),TRUE) ||
       !pf297a_span(a->arg6,sizeof(size),TRUE) ||
       (a->a[2]<a->arg6+sizeof(size) && a->arg6<a->a[2]+sizeof(base)) ||
       !pf297a_span(a->sp,sizeof(stack_args),FALSE))
    { fprintf(stderr,"PF316A rejected map arguments\n"); _exit(1); }
    memcpy(stack_args,(const void *)a->sp,sizeof(stack_args));
    memcpy(&base,(const void *)a->a[2],sizeof(base));
    memcpy(&size,(const void *)a->arg6,sizeof(size));
    fprintf(stderr,"PF316A_MAP_REQUEST section=%p base=%p size=%lu inherit=%lu flags=%lx protect=%lx\n",
            pf314a_kernel32_section,base,(unsigned long)size,(unsigned long)(ULONG)a->arg7,
            (unsigned long)(ULONG)stack_args[0],(unsigned long)(ULONG)stack_args[1]);
    if(base || size || (ULONG)stack_args[0] || (ULONG)stack_args[1]!=PAGE_EXECUTE_READ) _exit(1);
    fprintf(stderr,"PF316A_OWNED_SECTION_AND_TEN_ARGS_OK\n");
    status=NtMapViewOfSection(pf314a_kernel32_section,NtCurrentProcess(),&base,0,0,NULL,
                              &size,ViewShare,0,PAGE_EXECUTE_READ);
    fprintf(stderr,"PF316A_NATIVE_MAP_STATUS=%08x base=%p size=%lu\n",
            (unsigned int)status,base,(unsigned long)size);
    if((status && status!=STATUS_IMAGE_NOT_AT_BASE) || !base || size<sizeof(dos) ||
       size>128*1024*1024 || (ULONG_PTR)base>~(ULONG_PTR)0-size) _exit(1);
    memset(&mbi,0,sizeof(mbi));
    check=NtQueryVirtualMemory(NtCurrentProcess(),base,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=base || mbi.BaseAddress!=base ||
       mbi.Type!=MEM_IMAGE || mbi.State!=MEM_COMMIT || mbi.RegionSize<sizeof(dos) ||
       mbi.Protect!=PAGE_READONLY) { fprintf(stderr,"PF316A header region mismatch status=%08x protect=%lx\n",(unsigned int)check,(unsigned long)mbi.Protect); _exit(1); }
    memcpy(&dos,base,sizeof(dos));
    if(dos.e_magic!=IMAGE_DOS_SIGNATURE || dos.e_lfanew<0 ||
       (SIZE_T)dos.e_lfanew>mbi.RegionSize || sizeof(nt)>mbi.RegionSize-(SIZE_T)dos.e_lfanew ||
       (SIZE_T)dos.e_lfanew>size || sizeof(nt)>size-(SIZE_T)dos.e_lfanew) _exit(1);
    memcpy(&nt,(const char *)base+dos.e_lfanew,sizeof(nt));
    if(nt.Signature!=IMAGE_NT_SIGNATURE || nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       !(nt.FileHeader.Characteristics&IMAGE_FILE_DLL) ||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       !nt.OptionalHeader.SizeOfImage || nt.OptionalHeader.SizeOfImage>size ||
       !nt.OptionalHeader.AddressOfEntryPoint ||
       nt.OptionalHeader.AddressOfEntryPoint>=nt.OptionalHeader.SizeOfImage ||
       nt.OptionalHeader.AddressOfEntryPoint!=0x3acbc) _exit(1);
    fprintf(stderr,"PF316A_MAPPED_PE_HEADERS_OK machine=%04x image_size=%lx entry_rva=%lx\n",
            (unsigned int)nt.FileHeader.Machine,(unsigned long)nt.OptionalHeader.SizeOfImage,
            (unsigned long)nt.OptionalHeader.AddressOfEntryPoint);
    entry=(ULONG_PTR)base+nt.OptionalHeader.AddressOfEntryPoint;
    memset(&mbi,0,sizeof(mbi));
    check=NtQueryVirtualMemory(NtCurrentProcess(),(void *)entry,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=base || mbi.Type!=MEM_IMAGE ||
       mbi.State!=MEM_COMMIT || mbi.Protect!=PAGE_EXECUTE_READ)
    { fprintf(stderr,"PF316A entry region mismatch status=%08x protect=%lx\n",(unsigned int)check,(unsigned long)mbi.Protect); _exit(1); }
    fprintf(stderr,"PF316A_MAPPED_ENTRY_RX_OK\n");
    memcpy((void *)a->a[2],&base,sizeof(base));
    memcpy((void *)a->arg6,&size,sizeof(size));
    if(memcmp((void *)a->a[2],&base,sizeof(base)) || memcmp((void *)a->arg6,&size,sizeof(size))) _exit(1);
    fprintf(stderr,"PF316A_GUEST_MAP_OUTPUT_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf316a_done=TRUE;
    pf292a_armed=33;
    fprintf(stderr,"PF316A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF316A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>31","phase>32")
one("(phase==31 && a->service==0x0f))","(phase==31 && a->service==0x0f) || (phase==32 && a->service==0x28))")
one("a->service==0x51?(ULONG_PTR)NtQuerySection:(ULONG_PTR)NtQueryVirtualMemory)","a->service==0x51?(ULONG_PTR)NtQuerySection:\n           a->service==0x28?(ULONG_PTR)NtMapViewOfSection:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==30 && a->service==0x51)\n    {",r'''    if(phase==32 && a->service==0x28)
    {
        fprintf(stderr,"PF315A_NEXT_PE_BOUNDARY kind=1 service=28\n");
        fprintf(stderr,"PF315A_FIXED_QUERY_CLOSE_BATCH_OK\n");
        fprintf(stderr,"PF316A_NATIVE_MAP_SERVICE_MATCH_OK\n");
        return pf316a_map_kernel32(a,host_x18);
    }
    if(phase==30 && a->service==0x51)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#30","cbnz w10,77f"]
new=["sub w10,w10,#32","cbnz w10,75f","sub x10,x8,#0x28","cbz x10,97f","b 98f","75:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>32 || host_x18","pf292a_armed>33 || host_x18")
one(r'''    pf295a_stop(pf315a_close_done?"kernel32-query-close-next-boundary":''',r'''    if(pf316a_done)
    {
        fprintf(stderr,"PF316A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF316A_FIXED_KERNEL32_MAP_RETURN_OK\n");
    }
    pf295a_stop(pf316a_done?"kernel32-map-next-boundary":pf315a_close_done?"kernel32-query-close-next-boundary":''')
p.write_text(s)
print("PF316A_SOURCE_READY")
