#!/usr/bin/env python3
"""Execute the original version_init system information request and verify return."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0036 NtQuerySystemInformation(long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtQuerySystemInformation( SystemWineVersionInformation, wine_version, sizeof(wine_version), NULL )" in (root/"dlls/ntdll/version.c").read_text()
assert "static char wine_version[256];" in (root/"dlls/ntdll/version.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf299a_key_done;",r'''static BOOL pf299a_key_done;
static BOOL pf300a_system_done;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* version_init writes to static PE NTDLL data, not the guest stack.
 * Verify the entire range belongs to the original image and has RW/NX
 * permissions both in Wine's VM bookkeeping and the host mapping. */
static BOOL pf300a_version_span(ULONG_PTR ptr,SIZE_T n)
{
    MEMORY_BASIC_INFORMATION info;
    SIZE_T len=0;
    ULONG_PTR region;
    unsigned long lo,hi;
    char line[512],perms[5];
    FILE *maps;
    BOOL ok=FALSE;
    if(!ptr || !n || ptr+n<=ptr ||
       NtQueryVirtualMemory(NtCurrentProcess(),(void *)ptr,MemoryBasicInformation,
                            &info,sizeof(info),&len) ||
       info.State!=MEM_COMMIT || info.Type!=MEM_IMAGE ||
       info.AllocationBase!=pf292a_ntdll_base ||
       (info.Protect!=PAGE_READWRITE && info.Protect!=PAGE_WRITECOPY))
        return FALSE;
    region=(ULONG_PTR)info.BaseAddress;
    if(ptr<region || n>info.RegionSize || ptr-region>info.RegionSize-n) return FALSE;
    if(!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while(fgets(line,sizeof(line),maps))
        if(sscanf(line,"%lx-%lx %4s",&lo,&hi,perms)==3 && ptr>=lo && ptr<hi)
        {
            ok=n<=hi-ptr && perms[0]=='r' && perms[1]=='w' && perms[2]=='-';
            break;
        }
    fclose(maps);
    return ok;
}

static NTSTATUS pf300a_query_system(const struct pf293a_args *a,ULONG64 host_x18)
{
    char buf[256];
    const char *field[4],*end,*cursor;
    ULONG returned=0;
    ULONG64 after;
    unsigned int i;
    NTSTATUS status;
    fprintf(stderr,"PF300A_SYSTEM_REQUEST class=%lu length=%lu output=%lx retlen=%lx\n",
            (unsigned long)a->a[0],(unsigned long)a->a[2],
            (unsigned long)a->a[1],(unsigned long)a->a[3]);
    if(pf300a_system_done || !pf299a_key_done ||
       a->a[0]!=SystemWineVersionInformation || a->a[2]!=sizeof(buf) || a->a[3] ||
       !pf300a_version_span(a->a[1],sizeof(buf)))
    { fprintf(stderr,"PF300A rejected unreviewed system query or output span\n"); _exit(1); }
    fprintf(stderr,"PF300A_NTDLL_DATA_RW_NX_OK\n");
    memset(buf,0xa5,sizeof(buf));
    status=NtQuerySystemInformation(SystemWineVersionInformation,buf,sizeof(buf),&returned);
    fprintf(stderr,"PF300A_NATIVE_SYSTEM_STATUS=%08x bytes=%lu\n",
            (unsigned int)status,(unsigned long)returned);
    if(status || returned<4 || returned>sizeof(buf))
    { fprintf(stderr,"PF300A native system response length/status failed\n"); _exit(1); }
    cursor=buf;
    for(i=0;i<4;i++)
    {
        field[i]=cursor;
        end=memchr(cursor,0,buf+returned-cursor);
        if(!end || (i!=1 && end==cursor))
        { fprintf(stderr,"PF300A incomplete version fields\n"); _exit(1); }
        cursor=end+1;
    }
    if(cursor!=buf+returned || strcmp(field[0],"11.0"))
    { fprintf(stderr,"PF300A unexpected version payload\n"); _exit(1); }
    fprintf(stderr,"PF300A_NATIVE_VERSION_FIELDS_OK version=%s host=%s\n",field[0],field[2]);
    memcpy((void *)a->a[1],buf,returned);
    if(memcmp((void *)a->a[1],buf,returned) ||
       !pf300a_version_span(a->a[1],sizeof(buf))) _exit(1);
    fprintf(stderr,"PF300A_GUEST_VERSION_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf300a_system_done=TRUE;
    pf292a_armed=15;
    fprintf(stderr,"PF300A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF300A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>13","phase>14")
one("(phase==13 && a->service==0x12))","(phase==13 && a->service==0x12) || (phase==14 && a->service==0x36))")
one("a->service==0x49?(ULONG_PTR)NtQueryVolumeInformationFile:(ULONG_PTR)NtOpenKey)","a->service==0x49?(ULONG_PTR)NtQueryVolumeInformationFile:\n           a->service==0x12?(ULONG_PTR)NtOpenKey:(ULONG_PTR)NtQuerySystemInformation)")
one("    if (a->service==0x12)\n    {",r'''    if (a->service==0x36)
    {
        fprintf(stderr,"PF299A_NEXT_PE_BOUNDARY kind=1 service=36\n");
        fprintf(stderr,"PF299A_FIXED_KEY_RETURN_OK\n");
        fprintf(stderr,"PF300A_NATIVE_SYSTEM_SERVICE_MATCH_OK\n");
        return pf300a_query_system(a,host_x18);
    }
    if (a->service==0x12)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#13","cbnz w10,94f"]
new=["sub w10,w10,#14","cbnz w10,93f","sub x10,x8,#0x36","cbz x10,97f","b 98f","93:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>14 || host_x18","pf292a_armed>15 || host_x18")
one(r'''    pf295a_stop(pf299a_key_done?"key-return-next-boundary":pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if(pf300a_system_done)
    {
        fprintf(stderr,"PF300A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF300A_FIXED_SYSTEM_RETURN_OK\n");
    }
    pf295a_stop(pf300a_system_done?"system-return-next-boundary":pf299a_key_done?"key-return-next-boundary":pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF300A_SOURCE_READY")
