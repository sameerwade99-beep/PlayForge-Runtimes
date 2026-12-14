#!/usr/bin/env python3
"""Open only the observed Software\\Wine key relative to the verified user root."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0012 NtOpenKey(ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/version.c").read_text()
assert 'RtlOpenCurrentUser( KEY_ALL_ACCESS, &root );' in v
assert 'RtlInitUnicodeString( &nameW, L"Software\\\\Wine" );' in v
assert 'NtOpenKey( &config_key, KEY_ALL_ACCESS, &attr )' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf303a_key_done;",r'''static BOOL pf303a_key_done;
static HANDLE pf304a_user_root;
static BOOL pf304a_open_done;''')
one("    pf303a_key_done=TRUE;",r'''    pf304a_user_root=key;
    pf303a_key_done=TRUE;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf304a_open_user_config(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256],expected[256];
    static const char relative[]="software\\wine";
    HANDLE key=NULL;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count;
    int n;
    fprintf(stderr,"PF304A_OPEN_REQUEST access=%lx output=%lx attributes=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[0],(unsigned long)a->a[2]);
    if(pf304a_open_done || !pf303a_key_done || !pf304a_user_root ||
       a->a[1]!=KEY_ALL_ACCESS || (a->a[0]&7) || (a->a[2]&7) ||
       !pf297a_span(a->a[0],sizeof(key),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       (a->a[0]<a->a[2]+sizeof(attr) && a->a[2]<a->a[0]+sizeof(key)))
    { fprintf(stderr,"PF304A rejected unreviewed open spans/access\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory!=pf304a_user_root ||
       attr.SecurityDescriptor || attr.SecurityQualityOfService ||
       attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF304A rejected unreviewed root/attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF304A rejected name span\n"); _exit(1); }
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
    if(strcmp(ascii,relative) || !pf303a_expected_path[0]) _exit(1);
    n=snprintf(expected,sizeof(expected),"%s\\%s",pf303a_expected_path,relative);
    if(n<0 || (size_t)n>=sizeof(expected)) _exit(1);
    fprintf(stderr,"PF304A_VERIFIED_USER_ROOT_AND_RELATIVE_PATH_OK\n");
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    status=NtOpenKey(&key,KEY_ALL_ACCESS,&attr);
    fprintf(stderr,"PF304A_NATIVE_OPEN_STATUS=%08x handle=%p\n",(unsigned int)status,key);
    if(status==STATUS_SUCCESS)
    {
        union { ULONG align; BYTE bytes[1024]; } result;
        KEY_NAME_INFORMATION *info=(KEY_NAME_INFORMATION *)result.bytes;
        ULONG len=0;
        NTSTATUS query;
        memset(&result,0,sizeof(result));
        if(!key || key==INVALID_HANDLE_VALUE || key==pf304a_user_root) _exit(1);
        query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
        if(query || len>sizeof(result) || len<FIELD_OFFSET(KEY_NAME_INFORMATION,Name) ||
           info->NameLength!=(ULONG)n*sizeof(WCHAR) ||
           info->NameLength>len-FIELD_OFFSET(KEY_NAME_INFORMATION,Name))
        { NtClose(key); _exit(1); }
        for(i=0;i<(unsigned int)n;i++)
        {
            unsigned int c=info->Name[i];
            if(c>='A' && c<='Z') c+=32;
            if(c!=(unsigned char)expected[i]) { NtClose(key); _exit(1); }
        }
        fprintf(stderr,"PF304A_EXISTING_CONFIG_READBACK_OK\n");
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
        fprintf(stderr,"PF304A_MISSING_CONFIG_NATIVE_STATUS_OK\n");
    else
    { if(key) NtClose(key); fprintf(stderr,"PF304A unexpected native outcome\n"); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key))) _exit(1);
    fprintf(stderr,"PF304A_GUEST_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf304a_open_done=TRUE;
    pf292a_armed=18;
    fprintf(stderr,"PF304A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF304A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>16","phase>17")
one("(phase==16 && a->service==0x1d))","(phase==16 && a->service==0x1d) || (phase==17 && a->service==0x12))")
# The native table already includes 0x12 from phase 13. Distinguish by phase.
one("    if (a->service==0x1d)\n    {",r'''    if (phase==17 && a->service==0x12)
    {
        fprintf(stderr,"PF303A_NEXT_PE_BOUNDARY kind=1 service=12\n");
        fprintf(stderr,"PF303A_FIXED_KEY_RETURN_OK\n");
        fprintf(stderr,"PF304A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf304a_open_user_config(a,host_x18);
    }
    if (a->service==0x1d)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#16","cbnz w10,91f"]
new=["sub w10,w10,#17","cbnz w10,90f","sub x10,x8,#0x12","cbz x10,97f","b 98f","90:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>17 || host_x18","pf292a_armed>18 || host_x18")
one(r'''    pf295a_stop(pf303a_key_done?"user-key-return-next-boundary":''',r'''    if(pf304a_open_done)
    {
        fprintf(stderr,"PF304A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF304A_FIXED_CONFIG_RETURN_OK\n");
    }
    pf295a_stop(pf304a_open_done?"user-config-open-next-boundary":pf303a_key_done?"user-key-return-next-boundary":''')
p.write_text(s)
print("PF304A_SOURCE_READY")
