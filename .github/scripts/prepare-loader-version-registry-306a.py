#!/usr/bin/env python3
"""Bounded original-loader NT and Win9x version key opens; no registry writes."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0012 NtOpenKey(ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/version.c").read_text()
assert 'L"\\\\Registry\\\\Machine\\\\Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion"' in v
assert 'L"\\\\Registry\\\\Machine\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion"' in v
assert 'get_nt_registry_version( &registry_version ) ||' in v
assert 'get_win9x_registry_version( &registry_version )' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf305a_close_done;",r'''static BOOL pf305a_close_done;
static unsigned int pf306a_open_count;
static BOOL pf306a_nt_missing, pf306a_batch_done;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf306a_open_version_key(const struct pf293a_args *a,ULONG64 host_x18,unsigned int phase)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    static const char *const allowed[]={
        "\\registry\\machine\\software\\microsoft\\windows nt\\currentversion",
        "\\registry\\machine\\software\\microsoft\\windows\\currentversion"
    };
    HANDLE key=NULL;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count,index=phase-19;
    fprintf(stderr,"PF306A_OPEN_REQUEST index=%u access=%lx output=%lx attributes=%lx\n",
            index+1,(unsigned long)a->a[1],(unsigned long)a->a[0],(unsigned long)a->a[2]);
    if(index>1 || pf306a_batch_done || !pf305a_close_done || pf304a_user_root ||
       pf306a_open_count!=index || (index && !pf306a_nt_missing) ||
       a->a[1]!=KEY_ALL_ACCESS || (a->a[0]&7) || (a->a[2]&7) ||
       !pf297a_span(a->a[0],sizeof(key),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       (a->a[0]<a->a[2]+sizeof(attr) && a->a[2]<a->a[0]+sizeof(key)))
    { fprintf(stderr,"PF306A rejected unreviewed request\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF306A rejected attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF306A rejected name span\n"); _exit(1); }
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
    if(strcmp(ascii,allowed[index]))
    { fprintf(stderr,"PF306A rejected unexpected version path\n"); _exit(1); }
    fprintf(stderr,"PF306A_EXACT_VERSION_PATH_OK index=%u\n",index+1);
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    status=NtOpenKey(&key,KEY_ALL_ACCESS,&attr);
    fprintf(stderr,"PF306A_NATIVE_OPEN_STATUS index=%u status=%08x handle=%p\n",
            index+1,(unsigned int)status,key);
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
            if(c!=(unsigned char)ascii[i]) { NtClose(key); _exit(1); }
        }
        fprintf(stderr,"PF306A_EXISTING_VERSION_KEY_OK index=%u\n",index+1);
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
    {
        if(!index) pf306a_nt_missing=TRUE;
        fprintf(stderr,"PF306A_MISSING_VERSION_KEY_OK index=%u\n",index+1);
    }
    else
    { if(key) NtClose(key); fprintf(stderr,"PF306A unexpected native outcome\n"); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key))) _exit(1);
    fprintf(stderr,"PF306A_GUEST_HANDLE_READBACK_OK index=%u\n",index+1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf306a_open_count++;
    pf306a_batch_done=index || !pf306a_nt_missing;
    pf292a_armed=pf306a_batch_done?21:20;
    fprintf(stderr,"PF306A_HOST_X18_UNCHANGED index=%u\n",index+1);
    fprintf(stderr,"PF306A_RETURN_TO_PE index=%u\n",index+1);
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>18","phase>20")
one("(phase==18 && a->service==0x0f))","(phase==18 && a->service==0x0f) || ((phase==19 || phase==20) && a->service==0x12))")
one("    if (phase==18 && a->service==0x0f)\n    {",r'''    if ((phase==19 || phase==20) && a->service==0x12)
    {
        if(phase==19)
        {
            fprintf(stderr,"PF305A_NEXT_PE_BOUNDARY kind=1 service=12\n");
            fprintf(stderr,"PF305A_FIXED_CLOSE_RETURN_OK\n");
        }
        else fprintf(stderr,"PF306A_NT_MISSING_FALLBACK_BOUNDARY_OK\n");
        fprintf(stderr,"PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=%u\n",phase-18);
        return pf306a_open_version_key(a,host_x18,phase);
    }
    if (phase==18 && a->service==0x0f)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#18","cbnz w10,89f"]
new=["sub w10,w10,#19","cbz w10,87f","sub w10,w10,#1","cbnz w10,88f","87:",
     "sub x10,x8,#0x12","cbz x10,97f","b 98f","88:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>19 || host_x18","pf292a_armed>21 || host_x18")
one(r'''    pf295a_stop(pf305a_close_done?"user-root-close-next-boundary":''',r'''    if(pf306a_open_count)
    {
        fprintf(stderr,"PF306A_NEXT_PE_BOUNDARY kind=%u service=%lx count=%u\n",kind,(unsigned long)service,pf306a_open_count);
        if(!pf306a_batch_done) { fprintf(stderr,"PF306A unexpected fallback boundary\n"); _exit(1); }
        fprintf(stderr,"PF306A_FIXED_VERSION_BATCH_OK count=%u\n",pf306a_open_count);
    }
    pf295a_stop(pf306a_batch_done?"version-registry-next-boundary":pf305a_close_done?"user-root-close-next-boundary":''')
p.write_text(s)
print("PF306A_SOURCE_READY")
