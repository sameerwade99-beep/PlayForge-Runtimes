#!/usr/bin/env python3
"""Close the verified NT version key and open the original Win9x fallback."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
spec=(root/"dlls/ntdll/ntdll.spec").read_text()
assert "-syscall=0x000f NtClose(long)" in spec
assert "-syscall=0x0012 NtOpenKey(ptr long ptr)" in spec
v=(root/"dlls/ntdll/version.c").read_text()
assert 'get_nt_registry_version( &registry_version ) ||' in v
assert 'get_win9x_registry_version( &registry_version )' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf307a_done;",r'''static BOOL pf307a_done;
static BOOL pf308a_fallback_missing, pf308a_close_done, pf308a_open_done;
static HANDLE pf308a_win9x_key;''')
one("    case 2:\n        /* Stop after the original fallback result;",r'''    case 2:
        pf308a_fallback_missing=(status==STATUS_OBJECT_NAME_NOT_FOUND ||
                                 status==STATUS_OBJECT_PATH_NOT_FOUND);
        /* Stop after the original fallback result;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf308a_close_version(const struct pf293a_args *a,ULONG64 host_x18)
{
    HANDLE key=(HANDLE)a->a[0];
    static const char expected[]="\\registry\\machine\\software\\microsoft\\windows nt\\currentversion";
    union { ULONG align; BYTE bytes[1024]; } result;
    KEY_NAME_INFORMATION *info=(KEY_NAME_INFORMATION *)result.bytes;
    ULONG len=0;
    ULONG64 after;
    NTSTATUS status,query;
    unsigned int i;
    fprintf(stderr,"PF308A_CLOSE_REQUEST handle=%p\n",key);
    if(pf308a_close_done || !pf307a_done || !pf308a_fallback_missing ||
       !pf307a_nt_key || key!=pf307a_nt_key || key==INVALID_HANDLE_VALUE)
        _exit(1);
    memset(&result,0,sizeof(result));
    query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
    if(query || len>sizeof(result) || len<FIELD_OFFSET(KEY_NAME_INFORMATION,Name) ||
       info->NameLength!=(sizeof(expected)-1)*sizeof(WCHAR) ||
       info->NameLength>len-FIELD_OFFSET(KEY_NAME_INFORMATION,Name)) _exit(1);
    for(i=0;i<sizeof(expected)-1;i++)
    {
        unsigned int c=info->Name[i];
        if(c>='A' && c<='Z') c+=32;
        if(c!=(unsigned char)expected[i]) _exit(1);
    }
    fprintf(stderr,"PF308A_NT_KEY_IDENTITY_OK\n");
    status=NtClose(key);
    fprintf(stderr,"PF308A_NATIVE_CLOSE_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    memset(&result,0,sizeof(result));
    len=0;
    query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
    fprintf(stderr,"PF308A_POST_CLOSE_QUERY_STATUS=%08x\n",(unsigned int)query);
    if(query!=STATUS_INVALID_HANDLE) _exit(1);
    fprintf(stderr,"PF308A_CLOSED_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf307a_nt_key=NULL;
    pf308a_close_done=TRUE;
    pf292a_armed=23;
    fprintf(stderr,"PF308A_CLOSE_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF308A_CLOSE_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS pf308a_open_fallback(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    static const char expected[]="\\registry\\machine\\software\\microsoft\\windows\\currentversion";
    HANDLE key=NULL;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count;
    fprintf(stderr,"PF308A_OPEN_REQUEST access=%lx output=%lx attributes=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[0],(unsigned long)a->a[2]);
    if(!pf308a_close_done || pf308a_open_done || pf307a_nt_key ||
       a->a[1]!=KEY_ALL_ACCESS || (a->a[0]&7) || (a->a[2]&7) ||
       !pf297a_span(a->a[0],sizeof(key),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       (a->a[0]<a->a[2]+sizeof(attr) && a->a[2]<a->a[0]+sizeof(key))) _exit(1);
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE)) _exit(1);
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(name.Length!=(sizeof(expected)-1)*sizeof(WCHAR) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE)) _exit(1);
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length);
    buf[count]=0;
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c>='A' && c<='Z') c+=32;
        if(c!=(unsigned char)expected[i]) _exit(1);
    }
    fprintf(stderr,"PF308A_EXACT_FALLBACK_PATH_OK\n");
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    status=NtOpenKey(&key,KEY_ALL_ACCESS,&attr);
    fprintf(stderr,"PF308A_NATIVE_OPEN_STATUS=%08x handle=%p\n",(unsigned int)status,key);
    if(status==STATUS_SUCCESS)
    {
        union { ULONG align; BYTE bytes[1024]; } result;
        KEY_NAME_INFORMATION *info=(KEY_NAME_INFORMATION *)result.bytes;
        ULONG len=0;
        NTSTATUS query;
        memset(&result,0,sizeof(result));
        if(!key || key==INVALID_HANDLE_VALUE) _exit(1);
        query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
        if(query || len>sizeof(result) || len<FIELD_OFFSET(KEY_NAME_INFORMATION,Name) ||
           info->NameLength!=name.Length || info->NameLength>len-FIELD_OFFSET(KEY_NAME_INFORMATION,Name))
        { NtClose(key); _exit(1); }
        for(i=0;i<count;i++)
        {
            unsigned int c=info->Name[i];
            if(c>='A' && c<='Z') c+=32;
            if(c!=(unsigned char)expected[i]) { NtClose(key); _exit(1); }
        }
        fprintf(stderr,"PF308A_EXISTING_FALLBACK_KEY_OK\n");
        pf308a_win9x_key=key;
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
        fprintf(stderr,"PF308A_MISSING_FALLBACK_KEY_OK\n");
    else { if(key) NtClose(key); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key))) _exit(1);
    fprintf(stderr,"PF308A_GUEST_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf308a_open_done=TRUE;
    pf292a_armed=24;
    fprintf(stderr,"PF308A_OPEN_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF308A_OPEN_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>21","phase>23")
one("(phase==21 && a->service==0x17))","(phase==21 && a->service==0x17) || (phase==22 && a->service==0x0f) || (phase==23 && a->service==0x12))")
one("    if (phase==21 && a->service==0x17)\n    {",r'''    if(phase==22 && a->service==0x0f)
    {
        fprintf(stderr,"PF307A_NEXT_PE_BOUNDARY kind=1 service=f count=%u\n",pf307a_count);
        fprintf(stderr,"PF307A_FIXED_VALUE_BATCH_OK count=%u\n",pf307a_count);
        fprintf(stderr,"PF308A_NATIVE_CLOSE_SERVICE_MATCH_OK\n");
        return pf308a_close_version(a,host_x18);
    }
    if(phase==23 && a->service==0x12)
    {
        fprintf(stderr,"PF308A_CLOSE_NEXT_PE_BOUNDARY_OK service=12\n");
        fprintf(stderr,"PF308A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf308a_open_fallback(a,host_x18);
    }
    if (phase==21 && a->service==0x17)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#21","cbnz w10,86f"]
new=["sub w10,w10,#22","cbnz w10,85f","sub x10,x8,#0x0f","cbz x10,97f","b 98f","85:",
     "sub w10,w10,#1","cbnz w10,84f","sub x10,x8,#0x12","cbz x10,97f","b 98f","84:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>22 || host_x18","pf292a_armed>24 || host_x18")
one(r'''    pf295a_stop(pf307a_done?"version-values-next-boundary":''',r'''    if(pf308a_open_done)
    {
        fprintf(stderr,"PF308A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF308A_FIXED_FALLBACK_BATCH_OK\n");
    }
    pf295a_stop(pf308a_open_done?"version-fallback-next-boundary":pf307a_done?"version-values-next-boundary":''')
p.write_text(s)
print("PF308A_SOURCE_READY")
