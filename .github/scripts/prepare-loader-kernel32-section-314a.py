#!/usr/bin/env python3
"""Verify creation of an image section for the already verified kernel32 file."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x004a NtCreateSection(ptr long ptr ptr long long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "SECTION_MAP_READ | SECTION_MAP_EXECUTE," in loader
assert "NULL, &size, PAGE_EXECUTE_READ, SEC_IMAGE, handle );" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("(unsigned long)out,(unsigned long)stack_args[1]);","(unsigned long)out,(unsigned long)(ULONG)stack_args[1]);")
one("static BOOL pf313a_done;", "static BOOL pf313a_done;\nstatic BOOL pf314a_done;\nstatic HANDLE pf314a_kernel32_section;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf314a_create_section(const struct pf293a_args *a,ULONG64 host_x18)
{
    HANDLE mapping=NULL;
    LARGE_INTEGER maximum;
    SECTION_BASIC_INFORMATION basic;
    SECTION_IMAGE_INFORMATION image;
    SIZE_T basic_len=0,image_len=0;
    NTSTATUS status,check;
    ULONG64 after;
    fprintf(stderr,"PF314A_SECTION_REQUEST access=%lx protect=%lx attributes=%lx file=%p\n",
            (unsigned long)(ULONG)a->a[1],(unsigned long)(ULONG)a->a[4],
            (unsigned long)(ULONG)a->a[5],(HANDLE)a->arg6);
    if(pf314a_done || !pf313a_done || !pf312a_kernel32_file ||
       (HANDLE)a->arg6!=pf312a_kernel32_file ||
       (ULONG)a->a[1]!=(STANDARD_RIGHTS_REQUIRED|SECTION_QUERY|SECTION_MAP_READ|SECTION_MAP_EXECUTE) ||
       a->a[2] || (ULONG)a->a[4]!=PAGE_EXECUTE_READ || (ULONG)a->a[5]!=SEC_IMAGE ||
       (a->a[0]&7) || (a->a[3]&7) ||
       !pf297a_span(a->a[0],sizeof(mapping),TRUE) ||
       !pf297a_span(a->a[3],sizeof(maximum),TRUE) ||
       (a->a[0]<a->a[3]+sizeof(maximum) && a->a[3]<a->a[0]+sizeof(mapping)))
    { fprintf(stderr,"PF314A rejected section arguments\n"); _exit(1); }
    memcpy(&maximum,(const void *)a->a[3],sizeof(maximum));
    if(maximum.QuadPart) _exit(1);
    fprintf(stderr,"PF314A_OWNED_FILE_AND_IMAGE_ARGS_OK\n");
    status=NtCreateSection(&mapping,(ACCESS_MASK)a->a[1],NULL,&maximum,
                           (ULONG)a->a[4],(ULONG)a->a[5],pf312a_kernel32_file);
    fprintf(stderr,"PF314A_NATIVE_SECTION_STATUS=%08x handle=%p\n",(unsigned int)status,mapping);
    if(status || !mapping || mapping==INVALID_HANDLE_VALUE)
    { if(mapping && mapping!=INVALID_HANDLE_VALUE) NtClose(mapping); _exit(1); }
    memset(&basic,0,sizeof(basic));
    memset(&image,0,sizeof(image));
    check=NtQuerySection(mapping,SectionBasicInformation,&basic,sizeof(basic),&basic_len);
    if(check || basic_len!=sizeof(basic) || !(basic.Attributes&SEC_IMAGE) || basic.Size.QuadPart<=0)
    { fprintf(stderr,"PF314A section basic mismatch status=%08x flags=%lx size=%lld\n",(unsigned int)check,(unsigned long)basic.Attributes,(long long)basic.Size.QuadPart); NtClose(mapping); _exit(1); }
    fprintf(stderr,"PF314A_NATIVE_SECTION_IMAGE_FLAG_OK\n");
    check=NtQuerySection(mapping,SectionImageInformation,&image,sizeof(image),&image_len);
    fprintf(stderr,"PF314A_IMAGE_FIELDS status=%08x machine=%04x characteristics=%04x size=%lu entry=%p\n",
            (unsigned int)check,(unsigned int)image.Machine,(unsigned int)image.ImageCharacteristics,
            (unsigned long)image.ImageFileSize,image.TransferAddress);
    if(check || image_len!=sizeof(image) || image.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       !(image.ImageCharacteristics&IMAGE_FILE_DLL) || !image.ImageContainsCode)
    { fprintf(stderr,"PF314A image metadata mismatch\n"); NtClose(mapping); _exit(1); }
    fprintf(stderr,"PF314A_NATIVE_ARM64_DLL_METADATA_OK\n");
    memcpy((void *)a->a[0],&mapping,sizeof(mapping));
    if(memcmp((void *)a->a[0],&mapping,sizeof(mapping))) _exit(1);
    fprintf(stderr,"PF314A_GUEST_SECTION_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf314a_kernel32_section=mapping;
    pf314a_done=TRUE;
    pf292a_armed=30;
    fprintf(stderr,"PF314A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF314A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>28","phase>29")
one("(phase==28 && a->service==0x39))","(phase==28 && a->service==0x39) || (phase==29 && a->service==0x4a))")
one("a->service==0x39?(ULONG_PTR)NtFsControlFile:(ULONG_PTR)NtQueryVirtualMemory)","a->service==0x39?(ULONG_PTR)NtFsControlFile:\n           a->service==0x4a?(ULONG_PTR)NtCreateSection:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==28 && a->service==0x39)\n    {",r'''    if(phase==29 && a->service==0x4a)
    {
        fprintf(stderr,"PF313A_NEXT_PE_BOUNDARY kind=1 service=4a\n");
        fprintf(stderr,"PF313A_FIXED_OBJECT_ID_RETURN_OK\n");
        fprintf(stderr,"PF314A_NATIVE_SECTION_SERVICE_MATCH_OK\n");
        return pf314a_create_section(a,host_x18);
    }
    if(phase==28 && a->service==0x39)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#28","cbnz w10,79f"]
new=["sub w10,w10,#29","cbnz w10,78f","sub x10,x8,#0x4a","cbz x10,97f","b 98f","78:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>29 || host_x18","pf292a_armed>30 || host_x18")
one(r'''    pf295a_stop(pf313a_done?"kernel32-object-id-next-boundary":''',r'''    if(pf314a_done)
    {
        fprintf(stderr,"PF314A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF314A_FIXED_SECTION_RETURN_OK\n");
    }
    pf295a_stop(pf314a_done?"kernel32-section-next-boundary":pf313a_done?"kernel32-object-id-next-boundary":''')
p.write_text(s)
print("PF314A_SOURCE_READY")
