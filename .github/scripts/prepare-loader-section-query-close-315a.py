#!/usr/bin/env python3
"""Resume the native loader through its section image query and file close."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
spec=(root/"dlls/ntdll/ntdll.spec").read_text()
assert "-syscall=0x0051 NtQuerySection(long long ptr long ptr)" in spec
assert "-syscall=0x000f NtClose(long)" in spec
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "NtQuerySection( *mapping, SectionImageInformation, image_info, sizeof(*image_info), NULL );" in loader
assert "if (!is_valid_binary( handle, image_info ))" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf314a_done;", "static BOOL pf314a_done;\nstatic BOOL pf315a_query_done,pf315a_close_done;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf315a_query_section(const struct pf293a_args *a,ULONG64 host_x18)
{
    SECTION_IMAGE_INFORMATION image;
    ULONG64 after;
    SIZE_T len=0;
    NTSTATUS status;
    fprintf(stderr,"PF315A_QUERY_REQUEST handle=%p class=%lu output=%lx length=%lu retlen=%lx\n",
            (HANDLE)a->a[0],(unsigned long)(ULONG)a->a[1],(unsigned long)a->a[2],
            (unsigned long)(ULONG)a->a[3],(unsigned long)a->a[4]);
    if(!pf314a_done || pf315a_query_done || !pf314a_kernel32_section ||
       (HANDLE)a->a[0]!=pf314a_kernel32_section ||
       (ULONG)a->a[1]!=SectionImageInformation || (ULONG)a->a[3]!=sizeof(image) ||
       a->a[4] || (a->a[2]&7) || !pf297a_span(a->a[2],sizeof(image),TRUE))
    { fprintf(stderr,"PF315A rejected query arguments\n"); _exit(1); }
    fprintf(stderr,"PF315A_OWNED_SECTION_AND_OUTPUT_OK\n");
    memset(&image,0,sizeof(image));
    status=NtQuerySection(pf314a_kernel32_section,SectionImageInformation,&image,sizeof(image),&len);
    fprintf(stderr,"PF315A_NATIVE_QUERY_STATUS=%08x bytes=%lu machine=%04x size=%lu\n",
            (unsigned int)status,(unsigned long)len,(unsigned int)image.Machine,(unsigned long)image.ImageFileSize);
    if(status || len!=sizeof(image) || image.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       !(image.ImageCharacteristics&IMAGE_FILE_DLL) || !image.ImageContainsCode ||
       image.ImageFileSize!=2162688 || !image.TransferAddress) _exit(1);
    fprintf(stderr,"PF315A_NATIVE_IMAGE_METADATA_OK\n");
    memcpy((void *)a->a[2],&image,sizeof(image));
    if(memcmp((void *)a->a[2],&image,sizeof(image))) _exit(1);
    fprintf(stderr,"PF315A_GUEST_IMAGE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf315a_query_done=TRUE;
    pf292a_armed=31;
    fprintf(stderr,"PF315A_QUERY_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF315A_QUERY_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS pf315a_close_file(const struct pf293a_args *a,ULONG64 host_x18)
{
    HANDLE file=(HANDLE)a->a[0];
    FILE_STANDARD_INFORMATION info;
    IO_STATUS_BLOCK io={0};
    SECTION_IMAGE_INFORMATION image;
    SIZE_T len=0;
    ULONG64 after;
    NTSTATUS status,check;
    fprintf(stderr,"PF315A_CLOSE_REQUEST handle=%p\n",file);
    if(!pf315a_query_done || pf315a_close_done || !pf312a_kernel32_file ||
       file!=pf312a_kernel32_file || file==pf314a_kernel32_section) _exit(1);
    memset(&info,0,sizeof(info));
    check=NtQueryInformationFile(file,&io,&info,sizeof(info),FileStandardInformation);
    if(check || io.Status || io.Information<sizeof(info) || info.Directory ||
       info.EndOfFile.QuadPart!=2162688) _exit(1);
    fprintf(stderr,"PF315A_OWNED_FILE_IDENTITY_OK\n");
    status=NtClose(file);
    fprintf(stderr,"PF315A_NATIVE_CLOSE_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    memset(&io,0,sizeof(io));
    check=NtQueryInformationFile(file,&io,&info,sizeof(info),FileStandardInformation);
    fprintf(stderr,"PF315A_POST_CLOSE_QUERY_STATUS=%08x\n",(unsigned int)check);
    if(check!=STATUS_INVALID_HANDLE) _exit(1);
    fprintf(stderr,"PF315A_CLOSED_FILE_READBACK_OK\n");
    memset(&image,0,sizeof(image));
    check=NtQuerySection(pf314a_kernel32_section,SectionImageInformation,&image,sizeof(image),&len);
    if(check || len!=sizeof(image) || image.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       image.ImageFileSize!=2162688 || !(image.ImageCharacteristics&IMAGE_FILE_DLL)) _exit(1);
    fprintf(stderr,"PF315A_SECTION_SURVIVES_FILE_CLOSE_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf312a_kernel32_file=NULL;
    pf315a_close_done=TRUE;
    pf292a_armed=32;
    fprintf(stderr,"PF315A_CLOSE_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF315A_CLOSE_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>29","phase>31")
one("(phase==29 && a->service==0x4a))","(phase==29 && a->service==0x4a) || (phase==30 && a->service==0x51) || (phase==31 && a->service==0x0f))")
one("a->service==0x4a?(ULONG_PTR)NtCreateSection:(ULONG_PTR)NtQueryVirtualMemory)","a->service==0x4a?(ULONG_PTR)NtCreateSection:\n           a->service==0x51?(ULONG_PTR)NtQuerySection:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==29 && a->service==0x4a)\n    {",r'''    if(phase==30 && a->service==0x51)
    {
        fprintf(stderr,"PF314A_NEXT_PE_BOUNDARY kind=1 service=51\n");
        fprintf(stderr,"PF314A_FIXED_SECTION_RETURN_OK\n");
        fprintf(stderr,"PF315A_NATIVE_QUERY_SERVICE_MATCH_OK\n");
        return pf315a_query_section(a,host_x18);
    }
    if(phase==31 && a->service==0x0f)
    {
        fprintf(stderr,"PF315A_QUERY_NEXT_PE_BOUNDARY_OK service=f\n");
        fprintf(stderr,"PF315A_NATIVE_CLOSE_SERVICE_MATCH_OK\n");
        return pf315a_close_file(a,host_x18);
    }
    if(phase==29 && a->service==0x4a)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#29","cbnz w10,78f"]
new=["sub w10,w10,#30","cbnz w10,77f","sub x10,x8,#0x51","cbz x10,97f","b 98f","77:",
     "sub w10,w10,#1","cbnz w10,76f","sub x10,x8,#0x0f","cbz x10,97f","b 98f","76:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>30 || host_x18","pf292a_armed>32 || host_x18")
one(r'''    pf295a_stop(pf314a_done?"kernel32-section-next-boundary":''',r'''    if(pf315a_close_done)
    {
        fprintf(stderr,"PF315A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF315A_FIXED_QUERY_CLOSE_BATCH_OK\n");
    }
    else if(pf315a_query_done)
        fprintf(stderr,"PF315A_UNEXPECTED_AFTER_QUERY kind=%u service=%lx\n",kind,(unsigned long)service);
    pf295a_stop(pf315a_close_done?"kernel32-query-close-next-boundary":pf315a_query_done?"kernel32-query-unexpected-boundary":pf314a_done?"kernel32-section-next-boundary":''')
p.write_text(s)
print("PF315A_SOURCE_READY")
