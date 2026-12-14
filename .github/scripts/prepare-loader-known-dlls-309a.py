#!/usr/bin/env python3
"""Verify the original loader KnownDlls directory open in the isolated prefix."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0058 NtOpenDirectoryObject(ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/loader.c").read_text()
assert "#define DIRECTORY_ALL_ACCESS            (STANDARD_RIGHTS_REQUIRED | 0xF)" in (root/"include/ddk/wdm.h").read_text()
assert 'L"\\\\KnownDlls"' in v
assert 'NtOpenDirectoryObject( &known_dlls_ntdir, DIRECTORY_ALL_ACCESS, &attr )' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static HANDLE pf308a_win9x_key;",r'''static HANDLE pf308a_win9x_key;
static BOOL pf309a_done;
static HANDLE pf309a_directory;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static BOOL pf309a_object_string(HANDLE key,OBJECT_INFORMATION_CLASS cls,const char *expected)
{
    union { ULONG64 align; BYTE bytes[1024]; } result;
    UNICODE_STRING *name=(UNICODE_STRING *)result.bytes;
    ULONG len=0;
    ULONG_PTR begin=(ULONG_PTR)result.bytes, ptr;
    unsigned int i;
    size_t count=strlen(expected);
    memset(&result,0,sizeof(result));
    if(NtQueryObject(key,cls,result.bytes,sizeof(result),&len) ||
       len<sizeof(*name) || len>sizeof(result) ||
       name->Length!=count*sizeof(WCHAR) || name->MaximumLength<name->Length)
        return FALSE;
    ptr=(ULONG_PTR)name->Buffer;
    if(ptr<begin+sizeof(*name) || ptr>begin+len ||
       name->Length>begin+len-ptr || (ptr&1)) return FALSE;
    for(i=0;i<count;i++)
    {
        unsigned int c=name->Buffer[i];
        if(c>='A' && c<='Z') c+=32;
        if(c!=(unsigned char)expected[i]) return FALSE;
    }
    return TRUE;
}

static NTSTATUS pf309a_open_directory(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[64];
    static const char expected[]="\\knowndlls";
    const ACCESS_MASK directory_all_access=STANDARD_RIGHTS_REQUIRED | 0xF;
    HANDLE key=NULL;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i;
    fprintf(stderr,"PF309A_DIRECTORY_REQUEST access=%lx output=%lx attributes=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[0],(unsigned long)a->a[2]);
    if(pf309a_done || !pf308a_open_done || pf308a_win9x_key || pf307a_nt_key ||
       a->a[1]!=directory_all_access || (a->a[0]&7) || (a->a[2]&7) ||
       !pf300a_version_span(a->a[0],sizeof(key)) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE))
    { fprintf(stderr,"PF309A rejected unreviewed directory request or output\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE)) _exit(1);
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(name.Length!=(sizeof(expected)-1)*sizeof(WCHAR) ||
       name.Length>name.MaximumLength || name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE)) _exit(1);
    memcpy(buf,name.Buffer,name.Length);
    buf[sizeof(expected)-1]=0;
    for(i=0;i<sizeof(expected)-1;i++)
    {
        unsigned int c=buf[i];
        if(c>='A' && c<='Z') c+=32;
        if(c!=(unsigned char)expected[i]) _exit(1);
    }
    fprintf(stderr,"PF309A_EXACT_KNOWNDLLS_PATH_OK\n");
    fprintf(stderr,"PF309A_NTDLL_OUTPUT_RW_NX_OK\n");
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    status=NtOpenDirectoryObject(&key,directory_all_access,&attr);
    fprintf(stderr,"PF309A_NATIVE_DIRECTORY_STATUS=%08x handle=%p\n",(unsigned int)status,key);
    if(status==STATUS_SUCCESS)
    {
        if(!key || key==INVALID_HANDLE_VALUE ||
           !pf309a_object_string(key,ObjectNameInformation,expected) ||
           !pf309a_object_string(key,ObjectTypeInformation,"directory"))
        { if(key) NtClose(key); fprintf(stderr,"PF309A directory identity failed\n"); _exit(1); }
        fprintf(stderr,"PF309A_DIRECTORY_NAME_AND_TYPE_OK\n");
        pf309a_directory=key;
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
        fprintf(stderr,"PF309A_MISSING_DIRECTORY_NATIVE_STATUS_OK\n");
    else { if(key) NtClose(key); fprintf(stderr,"PF309A unexpected native result\n"); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key)) ||
       !pf300a_version_span(a->a[0],sizeof(key))) _exit(1);
    fprintf(stderr,"PF309A_GUEST_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf309a_done=TRUE;
    pf292a_armed=25;
    fprintf(stderr,"PF309A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF309A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>23","phase>24")
one("(phase==23 && a->service==0x12))","(phase==23 && a->service==0x12) || (phase==24 && a->service==0x58))")
one("a->service==0x0f?(ULONG_PTR)NtClose:(ULONG_PTR)NtQueryValueKey)","a->service==0x0f?(ULONG_PTR)NtClose:\n           a->service==0x17?(ULONG_PTR)NtQueryValueKey:(ULONG_PTR)NtOpenDirectoryObject)")
one("    if(phase==22 && a->service==0x0f)\n    {",r'''    if(phase==24 && a->service==0x58)
    {
        fprintf(stderr,"PF308A_NEXT_PE_BOUNDARY kind=1 service=58\n");
        fprintf(stderr,"PF308A_FIXED_FALLBACK_BATCH_OK\n");
        fprintf(stderr,"PF309A_NATIVE_DIRECTORY_SERVICE_MATCH_OK\n");
        return pf309a_open_directory(a,host_x18);
    }
    if(phase==22 && a->service==0x0f)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#22","cbnz w10,85f"]
new=["sub w10,w10,#24","cbnz w10,83f","sub x10,x8,#0x58","cbz x10,97f","b 98f","83:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>24 || host_x18","pf292a_armed>25 || host_x18")
one(r'''    pf295a_stop(pf308a_open_done?"version-fallback-next-boundary":''',r'''    if(pf309a_done)
    {
        fprintf(stderr,"PF309A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF309A_FIXED_DIRECTORY_RETURN_OK\n");
    }
    pf295a_stop(pf309a_done?"known-dlls-next-boundary":pf308a_open_done?"version-fallback-next-boundary":''')
p.write_text(s)
print("PF309A_SOURCE_READY")
