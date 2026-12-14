#!/usr/bin/env python3
"""Close only the verified current-user root handle and observe original PE return."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x000f NtClose(long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/version.c").read_text()
assert 'NtOpenKey( &config_key, KEY_ALL_ACCESS, &attr )' in v
assert 'NtClose( root );' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf304a_open_done;",r'''static BOOL pf304a_open_done;
static BOOL pf305a_close_done;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf305a_close_user_root(const struct pf293a_args *a,ULONG64 host_x18)
{
    union { ULONG align; BYTE bytes[1024]; } result;
    KEY_NAME_INFORMATION *info=(KEY_NAME_INFORMATION *)result.bytes;
    HANDLE key=(HANDLE)a->a[0];
    ULONG len=0;
    ULONG64 after;
    NTSTATUS status,query;
    unsigned int i;
    size_t count=strlen(pf303a_expected_path);
    fprintf(stderr,"PF305A_CLOSE_REQUEST handle=%p\n",key);
    if(pf305a_close_done || !pf304a_open_done || !pf303a_key_done ||
       !pf304a_user_root || key!=pf304a_user_root || key==INVALID_HANDLE_VALUE ||
       !count || count>=sizeof(pf303a_expected_path))
    { fprintf(stderr,"PF305A rejected unowned handle\n"); _exit(1); }
    memset(&result,0,sizeof(result));
    query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
    if(query || len>sizeof(result) || len<FIELD_OFFSET(KEY_NAME_INFORMATION,Name) ||
       info->NameLength!=count*sizeof(WCHAR) ||
       info->NameLength>len-FIELD_OFFSET(KEY_NAME_INFORMATION,Name))
    { fprintf(stderr,"PF305A root identity readback failed\n"); _exit(1); }
    for(i=0;i<count;i++)
    {
        unsigned int c=info->Name[i];
        if(c>='A' && c<='Z') c+=32;
        if(c!=(unsigned char)pf303a_expected_path[i]) _exit(1);
    }
    fprintf(stderr,"PF305A_VERIFIED_USER_ROOT_HANDLE_OK\n");
    status=NtClose(key);
    fprintf(stderr,"PF305A_NATIVE_CLOSE_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    memset(&result,0,sizeof(result));
    len=0;
    query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
    fprintf(stderr,"PF305A_POST_CLOSE_QUERY_STATUS=%08x\n",(unsigned int)query);
    if(query!=STATUS_INVALID_HANDLE) _exit(1);
    fprintf(stderr,"PF305A_CLOSED_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf304a_user_root=NULL;
    pf305a_close_done=TRUE;
    pf292a_armed=19;
    fprintf(stderr,"PF305A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF305A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>17","phase>18")
one("(phase==17 && a->service==0x12))","(phase==17 && a->service==0x12) || (phase==18 && a->service==0x0f))")
one("a->service==0x21?(ULONG_PTR)NtQueryInformationToken:(ULONG_PTR)NtCreateKey)","a->service==0x21?(ULONG_PTR)NtQueryInformationToken:\n           a->service==0x1d?(ULONG_PTR)NtCreateKey:(ULONG_PTR)NtClose)")
one("    if (phase==17 && a->service==0x12)\n    {",r'''    if (phase==18 && a->service==0x0f)
    {
        fprintf(stderr,"PF304A_NEXT_PE_BOUNDARY kind=1 service=f\n");
        fprintf(stderr,"PF304A_FIXED_CONFIG_RETURN_OK\n");
        fprintf(stderr,"PF305A_NATIVE_CLOSE_SERVICE_MATCH_OK\n");
        return pf305a_close_user_root(a,host_x18);
    }
    if (phase==17 && a->service==0x12)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#17","cbnz w10,90f"]
new=["sub w10,w10,#18","cbnz w10,89f","sub x10,x8,#0x0f","cbz x10,97f","b 98f","89:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>18 || host_x18","pf292a_armed>19 || host_x18")
one(r'''    pf295a_stop(pf304a_open_done?"user-config-open-next-boundary":''',r'''    if(pf305a_close_done)
    {
        fprintf(stderr,"PF305A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF305A_FIXED_CLOSE_RETURN_OK\n");
    }
    pf295a_stop(pf305a_close_done?"user-root-close-next-boundary":pf304a_open_done?"user-config-open-next-boundary":''')
p.write_text(s)
print("PF305A_SOURCE_READY")
