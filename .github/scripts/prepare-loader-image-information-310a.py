#!/usr/bin/env python3
"""Return actual server ProcessImageInformation for the fixed private ARM64 image."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0019 NtQueryInformationProcess(long long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtQueryInformationProcess( GetCurrentProcess(), ProcessImageInformation, &info, sizeof(info), NULL );" in (root/"dlls/ntdll/loader.c").read_text()
assert "extern SECTION_IMAGE_INFORMATION main_image_info;" in (root/"dlls/ntdll/unix/unix_private.h").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf309a_done;", "static BOOL pf309a_done;\nstatic BOOL pf310a_done;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf310a_query_image(const struct pf293a_args *a,ULONG64 host_x18)
{
    SECTION_IMAGE_INFORMATION info;
    ULONG64 after;
    NTSTATUS status;
    fprintf(stderr,"PF310A_IMAGE_REQUEST process=%lx class=%lu output=%lx length=%lu retlen=%lx\n",
            (unsigned long)a->a[0],(unsigned long)a->a[1],(unsigned long)a->a[2],
            (unsigned long)a->a[3],(unsigned long)a->a[4]);
    if(pf310a_done || !pf309a_done || (HANDLE)a->a[0]!=NtCurrentProcess() ||
       a->a[1]!=ProcessImageInformation || a->a[3]!=sizeof(info) || a->a[4] ||
       (a->a[2]&7) || !pf297a_span(a->a[2],sizeof(info),TRUE))
    { fprintf(stderr,"PF310A rejected unreviewed image request\n"); _exit(1); }
    fprintf(stderr,"PF310A_CURRENT_PROCESS_AND_OUTPUT_OK\n");
    memcpy(&info,(const void *)a->a[2],sizeof(info));
    status=NtQueryInformationProcess(NtCurrentProcess(),ProcessImageInformation,&info,sizeof(info),NULL);
    fprintf(stderr,"PF310A_NATIVE_IMAGE_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    fprintf(stderr,"PF310A_IMAGE_FIELDS machine=%04x characteristics=%04x subsystem=%lu entry=%p stack=%lu commit=%lu\n",
            (unsigned int)info.Machine,(unsigned int)info.ImageCharacteristics,
            (unsigned long)info.SubSystemType,info.TransferAddress,
            (unsigned long)info.MaximumStackSize,(unsigned long)info.CommittedStackSize);
    if(info.Machine!=IMAGE_FILE_MACHINE_ARM64 || !info.ImageContainsCode ||
       (info.ImageCharacteristics&IMAGE_FILE_DLL) ||
       info.TransferAddress!=main_image_info.TransferAddress ||
       info.Machine!=main_image_info.Machine ||
       info.ImageCharacteristics!=main_image_info.ImageCharacteristics ||
       info.DllCharacteristics!=main_image_info.DllCharacteristics ||
       info.SubSystemType!=main_image_info.SubSystemType ||
       info.MaximumStackSize!=main_image_info.MaximumStackSize ||
       info.CommittedStackSize!=main_image_info.CommittedStackSize ||
       info.ImageFileSize!=main_image_info.ImageFileSize ||
       info.CheckSum!=main_image_info.CheckSum)
    { fprintf(stderr,"PF310A native image metadata mismatch\n"); _exit(1); }
    fprintf(stderr,"PF310A_NATIVE_MAIN_IMAGE_MATCH_OK\n");
    memcpy((void *)a->a[2],&info,sizeof(info));
    if(memcmp((void *)a->a[2],&info,sizeof(info))) _exit(1);
    fprintf(stderr,"PF310A_GUEST_IMAGE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf310a_done=TRUE;
    pf292a_armed=26;
    fprintf(stderr,"PF310A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF310A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>24","phase>25")
one("(phase==24 && a->service==0x58))","(phase==24 && a->service==0x58) || (phase==25 && a->service==0x19))")
one("a->service==0x17?(ULONG_PTR)NtQueryValueKey:(ULONG_PTR)NtOpenDirectoryObject)","a->service==0x17?(ULONG_PTR)NtQueryValueKey:\n           a->service==0x58?(ULONG_PTR)NtOpenDirectoryObject:(ULONG_PTR)NtQueryInformationProcess)")
one("    if(phase==24 && a->service==0x58)\n    {",r'''    if(phase==25 && a->service==0x19)
    {
        fprintf(stderr,"PF309A_NEXT_PE_BOUNDARY kind=1 service=19\n");
        fprintf(stderr,"PF309A_FIXED_DIRECTORY_RETURN_OK\n");
        fprintf(stderr,"PF310A_NATIVE_IMAGE_SERVICE_MATCH_OK\n");
        return pf310a_query_image(a,host_x18);
    }
    if(phase==24 && a->service==0x58)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#24","cbnz w10,83f"]
new=["sub w10,w10,#25","cbnz w10,82f","sub x10,x8,#0x19","cbz x10,97f","b 98f","82:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>25 || host_x18","pf292a_armed>26 || host_x18")
one(r'''    pf295a_stop(pf309a_done?"known-dlls-next-boundary":''',r'''    if(pf310a_done)
    {
        fprintf(stderr,"PF310A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF310A_FIXED_IMAGE_RETURN_OK\n");
    }
    pf295a_stop(pf310a_done?"image-information-next-boundary":pf309a_done?"known-dlls-next-boundary":''')
p.write_text(s)
print("PF310A_SOURCE_READY")
