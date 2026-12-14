#!/usr/bin/env python3
"""Verify the original loader's read-only open of the pinned kernel32.dll."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0033 NtOpenFile(ptr long ptr ptr long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/loader.c").read_text()
assert 'load_dll( NULL, L"kernel32.dll", 0, &kernel32, FALSE )' in v
assert "FILE_SHARE_READ | FILE_SHARE_DELETE," in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf311a_done;", "static BOOL pf311a_done;\nstatic BOOL pf312a_done;\nstatic HANDLE pf312a_kernel32_file;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf312a_open_kernel32(const struct pf293a_args *a,ULONG64 host_x18)
{
    static const char expected[]="\\??\\c:\\windows\\system32\\kernel32.dll";
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    HANDLE handle=NULL;
    IO_STATUS_BLOCK io,query_io={0};
    FILE_STANDARD_INFORMATION file_info;
    ULONG64 after;
    NTSTATUS status,query_status;
    unsigned int i,count;
    fprintf(stderr,"PF312A_OPEN_REQUEST access=%lx share=%lx options=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[4],(unsigned long)a->a[5]);
    if(pf312a_done || !pf311a_done || (a->a[0]&7) || (a->a[2]&7) || (a->a[3]&7) ||
       !pf297a_span(a->a[0],sizeof(handle),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       !pf297a_span(a->a[3],sizeof(io),TRUE) ||
       (a->a[0]<a->a[3]+sizeof(io) && a->a[3]<a->a[0]+sizeof(handle)))
    { fprintf(stderr,"PF312A rejected output or attribute slots\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF312A rejected attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF312A rejected path span\n"); _exit(1); }
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length);
    buf[count]=0;
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c<32 || c>126) _exit(1);
        ascii[i]=(c>='A' && c<='Z')?c+32:c;
    }
    ascii[count]=0;
    fprintf(stderr,"PF312A_OPEN_PATH %s\n",ascii);
    if(strcmp(ascii,expected) || a->a[1]!=(GENERIC_READ|SYNCHRONIZE) ||
       a->a[4]!=(FILE_SHARE_READ|FILE_SHARE_DELETE) ||
       a->a[5]!=(FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE))
    { fprintf(stderr,"PF312A rejected unreviewed path/access/options\n"); _exit(1); }
    fprintf(stderr,"PF312A_EXACT_KERNEL32_READONLY_PATH_OK\n");
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    memcpy(&io,(const void *)a->a[3],sizeof(io));
    status=NtOpenFile(&handle,(ACCESS_MASK)a->a[1],&attr,&io,(ULONG)a->a[4],(ULONG)a->a[5]);
    fprintf(stderr,"PF312A_NATIVE_OPEN_STATUS=%08x io=%08x handle=%p\n",
            (unsigned int)status,(unsigned int)io.Status,handle);
    if(status || io.Status || !handle || handle==INVALID_HANDLE_VALUE)
    { if(handle && handle!=INVALID_HANDLE_VALUE) NtClose(handle); _exit(1); }
    memset(&file_info,0,sizeof(file_info));
    query_status=NtQueryInformationFile(handle,&query_io,&file_info,sizeof(file_info),FileStandardInformation);
    if(query_status || query_io.Status || query_io.Information<sizeof(file_info) ||
       file_info.Directory || file_info.EndOfFile.QuadPart!=2162688)
    {
        fprintf(stderr,"PF312A file readback mismatch status=%08x bytes=%lld\n",
                (unsigned int)query_status,(long long)file_info.EndOfFile.QuadPart);
        NtClose(handle);
        _exit(1);
    }
    fprintf(stderr,"PF312A_PINNED_FILE_SIZE_OK bytes=%lld\n",(long long)file_info.EndOfFile.QuadPart);
    memcpy((void *)a->a[0],&handle,sizeof(handle));
    memcpy((void *)a->a[3],&io,sizeof(io));
    if(memcmp((void *)a->a[0],&handle,sizeof(handle)) ||
       memcmp((void *)a->a[3],&io,sizeof(io))) _exit(1);
    fprintf(stderr,"PF312A_GUEST_HANDLE_AND_IO_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf312a_kernel32_file=handle;
    pf312a_done=TRUE;
    pf292a_armed=28;
    fprintf(stderr,"PF312A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF312A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>26","phase>27")
one("(phase==26 && a->service==0x23))","(phase==26 && a->service==0x23) || (phase==27 && a->service==0x33))")
one("    if(phase==26 && a->service==0x23)\n    {",r'''    if(phase==27 && a->service==0x33)
    {
        fprintf(stderr,"PF311A_NEXT_PE_BOUNDARY kind=1 service=33\n");
        fprintf(stderr,"PF311A_FIXED_MEMORY_RETURN_OK\n");
        fprintf(stderr,"PF312A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf312a_open_kernel32(a,host_x18);
    }
    if(phase==26 && a->service==0x23)
    {''')
# The existing NtOpenFile table identity check already covers service 0x33.
assert "a->service==0x33?(ULONG_PTR)NtOpenFile:" in s
# Restrict the older System32 directory handling to its original phase.
one("    if (a->service==0x33)\n    {","    if (phase==11 && a->service==0x33)\n    {")
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#26","cbnz w10,81f"]
new=["sub w10,w10,#27","cbnz w10,80f","sub x10,x8,#0x33","cbz x10,97f","b 98f","80:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>27 || host_x18","pf292a_armed>28 || host_x18")
one(r'''    pf295a_stop(pf311a_done?"ntdll-memory-next-boundary":''',r'''    if(pf312a_done)
    {
        fprintf(stderr,"PF312A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF312A_FIXED_KERNEL32_OPEN_RETURN_OK\n");
    }
    pf295a_stop(pf312a_done?"kernel32-open-next-boundary":pf311a_done?"ntdll-memory-next-boundary":''')
p.write_text(s)
print("PF312A_SOURCE_READY")
