#!/usr/bin/env python3
"""Validate the original loader's device-information query on its own directory handle."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0049 NtQueryVolumeInformationFile(long ptr ptr long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one('#include "winternl.h"\n','#include "winioctl.h"\n#include "winternl.h"\n')
one("static BOOL pf297a_open_done;",r'''static BOOL pf297a_open_done;
static HANDLE pf298a_directory;
static BOOL pf298a_volume_done;''')
one("    pf297a_open_done=TRUE;\n    pf292a_armed=12;",r'''    if (directory) pf298a_directory=handle;
    pf297a_open_done=TRUE;
    pf292a_armed=12;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf298a_query_volume(const struct pf293a_args *a,ULONG64 host_x18)
{
    IO_STATUS_BLOCK io={0},check_io={0};
    FILE_FS_DEVICE_INFORMATION info;
    C_ASSERT(sizeof(FILE_FS_DEVICE_INFORMATION)==8);
    FILE_STANDARD_INFORMATION check;
    NTSTATUS status;
    ULONG64 after;
    fprintf(stderr,"PF298A_VOLUME_REQUEST handle=%p length=%lu class=%lu\n",
            (void *)a->a[0],(unsigned long)a->a[3],(unsigned long)a->a[4]);
    if (pf298a_volume_done || !pf297a_open_done || !pf298a_directory ||
        (HANDLE)a->a[0]!=pf298a_directory ||
        a->a[3]!=sizeof(info) || a->a[4]!=FileFsDeviceInformation ||
        (a->a[1]&7) || (a->a[2]&3) ||
        !pf297a_span(a->a[1],sizeof(io),TRUE) ||
        !pf297a_span(a->a[2],sizeof(info),TRUE) ||
        (a->a[1]<a->a[2]+sizeof(info) && a->a[2]<a->a[1]+sizeof(io)))
    { fprintf(stderr,"PF298A rejected volume query arguments\n"); _exit(1); }
    memset(&check,0,sizeof(check));
    status=NtQueryInformationFile(pf298a_directory,&check_io,&check,sizeof(check),FileStandardInformation);
    if (status || check_io.Status || check_io.Information<sizeof(check) || !check.Directory)
    { fprintf(stderr,"PF298A directory handle recheck failed\n"); _exit(1); }
    fprintf(stderr,"PF298A_OWNED_DIRECTORY_AND_OUTPUTS_OK\n");
    memset(&info,0,sizeof(info));
    status=NtQueryVolumeInformationFile(pf298a_directory,&io,&info,sizeof(info),FileFsDeviceInformation);
    fprintf(stderr,"PF298A_NATIVE_VOLUME_STATUS=%08x io=%08x bytes=%lu\n",
            (unsigned int)status,(unsigned int)io.Status,(unsigned long)io.Information);
    if (status || io.Status || io.Information!=sizeof(info) || !info.DeviceType)
    { fprintf(stderr,"PF298A volume response failed validation\n"); _exit(1); }
    fprintf(stderr,"PF298A_DEVICE_INFO_OK type=%lx characteristics=%lx removable=%u\n",
            (unsigned long)info.DeviceType,(unsigned long)info.Characteristics,
            !!(info.Characteristics&FILE_REMOVABLE_MEDIA));
    memcpy((void *)a->a[1],&io,sizeof(io));
    memcpy((void *)a->a[2],&info,sizeof(info));
    if (memcmp((void *)a->a[1],&io,sizeof(io)) ||
        memcmp((void *)a->a[2],&info,sizeof(info))) _exit(1);
    fprintf(stderr,"PF298A_GUEST_OUTPUT_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if (after!=host_x18) _exit(1);
    pf298a_volume_done=TRUE;
    pf292a_armed=13;
    fprintf(stderr,"PF298A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF298A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>11","phase>12")
one("(phase==11 && a->service==0x33))","(phase==11 && a->service==0x33) || (phase==12 && a->service==0x49))")
one("a->service==0x1e?(ULONG_PTR)NtFreeVirtualMemory:(ULONG_PTR)NtOpenFile)","a->service==0x1e?(ULONG_PTR)NtFreeVirtualMemory:\n           a->service==0x33?(ULONG_PTR)NtOpenFile:(ULONG_PTR)NtQueryVolumeInformationFile)")
one("    if (a->service==0x33)\n    {",r'''    if (a->service==0x49)
    {
        fprintf(stderr,"PF297A_NEXT_PE_BOUNDARY kind=1 service=49\n");
        fprintf(stderr,"PF297A_FIXED_OPEN_RETURN_OK\n");
        fprintf(stderr,"PF298A_NATIVE_VOLUME_SERVICE_MATCH_OK\n");
        return pf298a_query_volume(a,host_x18);
    }
    if (a->service==0x33)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#11","cbnz w10,96f"]
new=["sub w10,w10,#12","cbnz w10,95f","sub x10,x8,#0x49","cbz x10,97f","b 98f","95:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>12 || host_x18","pf292a_armed>13 || host_x18")
one(r'''    pf295a_stop(pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if (pf298a_volume_done)
    {
        fprintf(stderr,"PF298A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF298A_FIXED_VOLUME_RETURN_OK\n");
    }
    pf295a_stop(pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF298A_SOURCE_READY")
