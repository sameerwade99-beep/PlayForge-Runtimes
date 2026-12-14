#!/usr/bin/env python3
"""Execute the observed System32 directory open or reviewed core-file open."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0033 NtOpenFile(ptr long ptr ptr long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static BOOL pf297a_open_done;

/* Check the entire span, not just its first word. Writes are restricted to
 * guest stack or tracked private allocations. Read-only strings may also
 * reside in the original NTDLL image. */
static BOOL pf297a_span(ULONG_PTR ptr,SIZE_T n,BOOL write)
{
    MEMORY_BASIC_INFORMATION info;
    SIZE_T len=0,owned_size=0;
    ULONG_PTR owner=0,region;
    unsigned int i;
    if (!ptr || !n || ptr+n<=ptr ||
        NtQueryVirtualMemory(NtCurrentProcess(),(void *)ptr,MemoryBasicInformation,
                             &info,sizeof(info),&len) || info.State!=MEM_COMMIT)
        return FALSE;
    region=(ULONG_PTR)info.BaseAddress;
    if (ptr<region || n>info.RegionSize || ptr-region>info.RegionSize-n) return FALSE;
    if (!write && info.Type==MEM_IMAGE && info.AllocationBase==pf292a_ntdll_base)
        return info.Protect==PAGE_READONLY || info.Protect==PAGE_EXECUTE_READ ||
               info.Protect==PAGE_READWRITE || info.Protect==PAGE_WRITECOPY;
    if (info.Type!=MEM_PRIVATE || info.Protect!=PAGE_READWRITE) return FALSE;
    if (ptr>=pf292a_stack_low && ptr<pf292a_stack_high &&
        n<=pf292a_stack_high-ptr) return TRUE;
    if (ptr>=pf294a_reserved_base && n<=pf294a_reserved_size &&
        ptr-pf294a_reserved_base<=pf294a_reserved_size-n)
    { owner=pf294a_reserved_base; owned_size=pf294a_reserved_size; }
    for (i=0;!owner && i<pf295a_range_count;i++)
        if (ptr>=pf295a_ranges[i].base && n<=pf295a_ranges[i].size &&
            ptr-pf295a_ranges[i].base<=pf295a_ranges[i].size-n)
        { owner=pf295a_ranges[i].base; owned_size=pf295a_ranges[i].size; }
    return owner && owned_size && info.AllocationBase==(void *)owner;
}

static NTSTATUS pf297a_open(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    HANDLE handle=NULL;
    IO_STATUS_BLOCK io={0},query_io={0};
    FILE_STANDARD_INFORMATION file_info;
    ULONG64 after;
    NTSTATUS status,query_status;
    unsigned int i,count;
    BOOL directory;
    static const struct { const char *name; ULONG size; } allowed[]={
        {"\\??\\c:\\windows\\system32\\ntdll.dll",3735552},
        {"\\??\\c:\\windows\\system32\\kernelbase.dll",4456448},
        {"\\??\\c:\\windows\\system32\\kernel32.dll",2162688},
        {"\\??\\c:\\windows\\system32\\apisetschema.dll",196608},
        {"\\??\\c:\\windows\\system32\\cmd.exe",1310720}
    };
    fprintf(stderr,"PF297A_OPEN_REQUEST access=%lx share=%lx options=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[4],(unsigned long)a->a[5]);
    if (pf297a_open_done || !pf296a_free_done ||
        (a->a[0]&7) || (a->a[2]&7) || (a->a[3]&7) ||
        !pf297a_span(a->a[0],sizeof(handle),TRUE) ||
        !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
        !pf297a_span(a->a[3],sizeof(io),TRUE) ||
        (a->a[0]<a->a[3]+sizeof(io) && a->a[3]<a->a[0]+sizeof(handle)))
    { fprintf(stderr,"PF297A rejected open slots\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if (attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
        attr.SecurityQualityOfService || (attr.Attributes & ~OBJ_CASE_INSENSITIVE) ||
        !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF297A rejected object attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if (!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
        name.Length>sizeof(buf)-sizeof(WCHAR) ||
        !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF297A rejected object name span\n"); _exit(1); }
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length);
    buf[count]=0;
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c<32 || c>126) { fprintf(stderr,"PF297A rejected non-ASCII path\n"); _exit(1); }
        ascii[i]=(c>='A' && c<='Z')?c+32:c;
    }
    ascii[count]=0;
    fprintf(stderr,"PF297A_OPEN_PATH %s\n",ascii);
    for(i=0;i<sizeof(allowed)/sizeof(allowed[0]);i++)
        if(!strcmp(ascii,allowed[i].name)) break;
    directory=!strcmp(ascii,"\\??\\c:\\windows\\system32\\") ||
              !strcmp(ascii,"\\??\\c:\\windows\\system32");
    if (directory)
    {
        if (a->a[1]!=(FILE_TRAVERSE|SYNCHRONIZE) ||
            a->a[4]!=(FILE_SHARE_READ|FILE_SHARE_WRITE) ||
            a->a[5]!=(FILE_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT) ||
            attr.Attributes!=OBJ_CASE_INSENSITIVE)
        { fprintf(stderr,"PF297B rejected directory access/options\n"); _exit(1); }
        fprintf(stderr,"PF297B_SYSTEM32_DIRECTORY_REQUEST_OK\n");
    }
    else if(i==sizeof(allowed)/sizeof(allowed[0]) ||
       a->a[1]!=(GENERIC_READ|SYNCHRONIZE) ||
       (a->a[4]!=FILE_SHARE_READ && a->a[4]!=(FILE_SHARE_READ|FILE_SHARE_DELETE)) ||
       a->a[5]!=(FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE))
    { fprintf(stderr,"PF297A rejected unreviewed path/access/options\n"); _exit(1); }
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    fprintf(stderr,"PF297A_READONLY_PACKAGED_PATH_OK\n");
    status=NtOpenFile(&handle,(ACCESS_MASK)a->a[1],&attr,&io,(ULONG)a->a[4],(ULONG)a->a[5]);
    fprintf(stderr,"PF297A_NATIVE_OPEN_STATUS=%08x io=%08x handle=%p\n",
            (unsigned int)status,(unsigned int)io.Status,handle);
    if(status || io.Status || !handle || handle==INVALID_HANDLE_VALUE) _exit(1);
    memset(&file_info,0,sizeof(file_info));
    query_status=NtQueryInformationFile(handle,&query_io,&file_info,sizeof(file_info),FileStandardInformation);
    if(query_status || query_io.Status || query_io.Information<sizeof(file_info) ||
       (directory ? !file_info.Directory :
        (file_info.Directory || file_info.EndOfFile.QuadPart!=allowed[i].size)))
    {
        fprintf(stderr,"PF297A file handle readback failed status=%08x size=%lld\n",
                (unsigned int)query_status,(long long)file_info.EndOfFile.QuadPart);
        NtClose(handle);
        _exit(1);
    }
    if (directory)
        fprintf(stderr,"PF297B_DIRECTORY_HANDLE_READBACK_OK handle=%p\n",handle);
    else
        fprintf(stderr,"PF297A_FILE_HANDLE_READBACK_OK bytes=%lld\n",(long long)file_info.EndOfFile.QuadPart);
    memcpy((void *)a->a[0],&handle,sizeof(handle));
    memcpy((void *)a->a[3],&io,sizeof(io));
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf297a_open_done=TRUE;
    pf292a_armed=12;
    fprintf(stderr,"PF297A_HOST_X18_UNCHANGED\n");
    if (directory) fprintf(stderr,"PF297B_DIRECTORY_RETURN_TO_PE\n");
    fprintf(stderr,"PF297A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>10","phase>11")
one("(a->service!=0x18 && !(phase==4 && a->service==0x1e))",r'''!((phase<=10 && a->service==0x18) ||
          (phase==4 && a->service==0x1e) || (phase==11 && a->service==0x33))''')
one("(a->service==0x18?(ULONG_PTR)NtAllocateVirtualMemory:(ULONG_PTR)NtFreeVirtualMemory)",r'''(a->service==0x18?(ULONG_PTR)NtAllocateVirtualMemory:
           a->service==0x1e?(ULONG_PTR)NtFreeVirtualMemory:(ULONG_PTR)NtOpenFile)''')
one("    if (a->service==0x1e)\n    {",r'''    if (a->service==0x33)
    {
        fprintf(stderr,"PF296A_NEXT_PE_BOUNDARY kind=1 service=33\n");
        fprintf(stderr,"PF296A_FIXED_FREE_RETURN_OK\n");
        fprintf(stderr,"PF297A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf297a_open(a,host_x18);
    }
    if (a->service==0x1e)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#1","tbnz w10,#31,98f","sub w10,w10,#10","tbz w10,#31,98f",
     "sub x10,x8,#0x18","cbz x10,97f","sub x10,x8,#0x1e","cbnz x10,98f",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]",
     "sub w10,w10,#4","cbnz w10,98f","97:"]
new=["sub w10,w10,#11","cbnz w10,96f","sub x10,x8,#0x33","cbz x10,97f","b 98f","96:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>11 || host_x18","pf292a_armed>12 || host_x18")
one(r'''    pf295a_stop(pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if(pf297a_open_done)
    {
        fprintf(stderr,"PF297A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF297A_FIXED_OPEN_RETURN_OK\n");
    }
    pf295a_stop(pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF297B_SOURCE_READY")
