#!/usr/bin/env python3
"""Execute the next original loader registry open, preserving actual native status."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0012 NtOpenKey(ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf298a_volume_done;",r'''static BOOL pf298a_volume_done;
static BOOL pf299a_key_done;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf299a_open_key(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    HANDLE key=NULL;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count;
    static const char expected[]="\\registry\\machine\\system\\currentcontrolset\\control\\session manager";
    fprintf(stderr,"PF299A_KEY_REQUEST access=%lx output=%lx attributes=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[0],(unsigned long)a->a[2]);
    if(pf299a_key_done || !pf298a_volume_done || (a->a[0]&7) || (a->a[2]&7) ||
       !pf297a_span(a->a[0],sizeof(key),TRUE) || !pf297a_span(a->a[2],sizeof(attr),FALSE))
    { fprintf(stderr,"PF299A rejected key argument spans\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF299A rejected key attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF299A rejected key name span\n"); _exit(1); }
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length);
    buf[count]=0;
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c<32 || c>126) { fprintf(stderr,"PF299A rejected non-ASCII key\n"); _exit(1); }
        ascii[i]=(c>='A' && c<='Z')?c+32:c;
    }
    ascii[count]=0;
    fprintf(stderr,"PF299A_KEY_PATH %s\n",ascii);
    if(strcmp(ascii,expected) || a->a[1]!=KEY_QUERY_VALUE)
    { fprintf(stderr,"PF299A rejected unreviewed registry path/access\n"); _exit(1); }
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    fprintf(stderr,"PF299A_READONLY_REGISTRY_REQUEST_OK\n");
    status=NtOpenKey(&key,(ACCESS_MASK)a->a[1],&attr);
    fprintf(stderr,"PF299A_NATIVE_KEY_STATUS=%08x handle=%p\n",(unsigned int)status,key);
    if(status==STATUS_SUCCESS)
    {
        union { ULONG align; BYTE bytes[1024]; } result;
        KEY_NAME_INFORMATION *info=(KEY_NAME_INFORMATION *)result.bytes;
        DWORD len=0;
        NTSTATUS query;
        memset(&result,0,sizeof(result));
        if(!key || key==INVALID_HANDLE_VALUE) _exit(1);
        query=NtQueryKey(key,KeyNameInformation,info,sizeof(result),&len);
        if(query || len>sizeof(result) || len<FIELD_OFFSET(KEY_NAME_INFORMATION,Name) ||
           info->NameLength!=name.Length || info->NameLength>len-FIELD_OFFSET(KEY_NAME_INFORMATION,Name))
        { fprintf(stderr,"PF299A key name readback failed status=%08x\n",(unsigned int)query); NtClose(key); _exit(1); }
        for(i=0;i<count;i++)
        {
            unsigned int c=info->Name[i];
            if(c>='A' && c<='Z') c+=32;
            if(c!=(unsigned char)ascii[i]) { NtClose(key); _exit(1); }
        }
        fprintf(stderr,"PF299A_EXISTING_KEY_READBACK_OK\n");
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
        fprintf(stderr,"PF299A_MISSING_KEY_NATIVE_STATUS_OK\n");
    else
    { fprintf(stderr,"PF299A unexpected native key outcome\n"); if(key) NtClose(key); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key))) _exit(1);
    fprintf(stderr,"PF299A_GUEST_KEY_OUTPUT_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf299a_key_done=TRUE;
    pf292a_armed=14;
    fprintf(stderr,"PF299A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF299A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>12","phase>13")
one("(phase==12 && a->service==0x49))","(phase==12 && a->service==0x49) || (phase==13 && a->service==0x12))")
one("a->service==0x33?(ULONG_PTR)NtOpenFile:(ULONG_PTR)NtQueryVolumeInformationFile)","a->service==0x33?(ULONG_PTR)NtOpenFile:\n           a->service==0x49?(ULONG_PTR)NtQueryVolumeInformationFile:(ULONG_PTR)NtOpenKey)")
one("    if (a->service==0x49)\n    {",r'''    if (a->service==0x12)
    {
        fprintf(stderr,"PF298A_NEXT_PE_BOUNDARY kind=1 service=12\n");
        fprintf(stderr,"PF298A_FIXED_VOLUME_RETURN_OK\n");
        fprintf(stderr,"PF299A_NATIVE_KEY_SERVICE_MATCH_OK\n");
        return pf299a_open_key(a,host_x18);
    }
    if (a->service==0x49)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#12","cbnz w10,95f"]
new=["sub w10,w10,#13","cbnz w10,94f","sub x10,x8,#0x12","cbz x10,97f","b 98f","94:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>13 || host_x18","pf292a_armed>14 || host_x18")
one(r'''    pf295a_stop(pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if(pf299a_key_done)
    {
        fprintf(stderr,"PF299A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF299A_FIXED_KEY_RETURN_OK\n");
    }
    pf295a_stop(pf299a_key_done?"key-return-next-boundary":pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF299A_SOURCE_READY")
