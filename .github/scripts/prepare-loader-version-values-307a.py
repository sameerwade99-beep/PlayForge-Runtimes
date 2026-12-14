#!/usr/bin/env python3
"""Bounded queries of original NT version values; preserve native bytes and status."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0017 NtQueryValueKey(long ptr long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
v=(root/"dlls/ntdll/version.c").read_text()
for name in ("CurrentMajorVersionNumber","CurrentMinorVersionNumber","CurrentVersion","CurrentBuildNumber","CSDVersion"):
    assert 'L"'+name+'"' in v
assert 'char tmp[64];' in v
assert 'KeyValuePartialInformation, tmp, sizeof(tmp)-1, &count' in v
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf306a_nt_missing, pf306a_batch_done;",r'''static BOOL pf306a_nt_missing, pf306a_batch_done;
static HANDLE pf307a_nt_key;
static unsigned int pf307a_count, pf307a_next;
static DWORD pf307a_major;
static BOOL pf307a_done;''')
one("    pf306a_open_count++;",r'''    if(!index && status==STATUS_SUCCESS) pf307a_nt_key=key;
    pf306a_open_count++;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* Preserve guest buffer contents for bytes the original native call does
 * not write. Route only the exact version value sequence on the owned key. */
static NTSTATUS pf307a_query_version(const struct pf293a_args *a,ULONG64 host_x18)
{
    static const char *const allowed[]={
        "currentmajorversionnumber","currentminorversionnumber","currentversion",
        "currentbuildnumber","csdversion"
    };
    UNICODE_STRING name;
    WCHAR buf[128];
    char ascii[128];
    union { ULONG align; BYTE bytes[64]; } out;
    KEY_VALUE_PARTIAL_INFORMATION *info=(KEY_VALUE_PARTIAL_INFORMATION *)out.bytes;
    DWORD returned,old_returned,dword=0;
    BYTE old[63];
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count,index=pf307a_next;
    BOOL is_dword=FALSE;
    fprintf(stderr,"PF307A_QUERY_REQUEST index=%u handle=%p class=%lu length=%lu\n",
            index+1,(HANDLE)a->a[0],(unsigned long)a->a[2],(unsigned long)a->a[4]);
    if(pf307a_done || pf307a_count>=5 || index>=5 || !pf306a_batch_done ||
       pf306a_open_count!=1 || pf306a_nt_missing || !pf307a_nt_key ||
       (HANDLE)a->a[0]!=pf307a_nt_key || a->a[2]!=KeyValuePartialInformation ||
       a->a[4]!=sizeof(old) || (a->a[1]&7) || (a->a[3]&3) || (a->a[5]&3) ||
       !pf297a_span(a->a[1],sizeof(name),FALSE) ||
       !pf297a_span(a->a[3],sizeof(old),TRUE) ||
       !pf297a_span(a->a[5],sizeof(returned),TRUE) ||
       (a->a[3]<a->a[5]+sizeof(returned) && a->a[5]<a->a[3]+sizeof(old)))
    { fprintf(stderr,"PF307A rejected unreviewed value request\n"); _exit(1); }
    memcpy(&name,(const void *)a->a[1],sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
        _exit(1);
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
    { fprintf(stderr,"PF307A rejected unexpected value order index=%u\n",index+1); _exit(1); }
    fprintf(stderr,"PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=%u name=%s\n",index+1,ascii);
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    memcpy(old,(const void *)a->a[3],sizeof(old));
    memcpy(&old_returned,(const void *)a->a[5],sizeof(old_returned));
    memcpy(out.bytes,old,sizeof(old));
    returned=old_returned;
    status=NtQueryValueKey(pf307a_nt_key,&name,KeyValuePartialInformation,
                           out.bytes,sizeof(old),&returned);
    fprintf(stderr,"PF307A_NATIVE_QUERY_STATUS index=%u status=%08x\n",index+1,(unsigned int)status);
    if(status==STATUS_SUCCESS)
    {
        if(returned<FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION,Data) ||
           returned>sizeof(old) ||
           info->DataLength!=returned-FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION,Data))
            _exit(1);
        is_dword=info->Type==REG_DWORD && info->DataLength==sizeof(DWORD);
        if(is_dword) memcpy(&dword,info->Data,sizeof(dword));
        /* The upstream caller reads UTF16 for these successful text values.
         * Refuse malformed/unsupported payloads instead of fabricating data. */
        if(index>=2 && (info->Type!=REG_SZ || (info->DataLength&1) ||
           (index!=4 && !info->DataLength))) _exit(1);
        fprintf(stderr,"PF307A_NATIVE_VALUE_LAYOUT_OK index=%u type=%lu bytes=%lu\n",
                index+1,(unsigned long)info->Type,(unsigned long)info->DataLength);
        if(is_dword) fprintf(stderr,"PF307A_NATIVE_DWORD index=%u value=%lu\n",index+1,(unsigned long)dword);
    }
    else if(status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND)
    {
        if(returned!=old_returned || memcmp(out.bytes,old,sizeof(old))) _exit(1);
        fprintf(stderr,"PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=%u\n",index+1);
    }
    else
    { fprintf(stderr,"PF307A unsupported native query outcome\n"); _exit(1); }
    memcpy((void *)a->a[3],out.bytes,sizeof(old));
    memcpy((void *)a->a[5],&returned,sizeof(returned));
    if(memcmp((void *)a->a[3],out.bytes,sizeof(old)) ||
       memcmp((void *)a->a[5],&returned,sizeof(returned))) _exit(1);
    fprintf(stderr,"PF307A_GUEST_VALUE_READBACK_OK index=%u\n",index+1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf307a_count++;
    switch(index)
    {
    case 0:
        pf307a_major=is_dword?dword:0;
        pf307a_next=is_dword?1:2;
        break;
    case 1:
        pf307a_next=(is_dword && pf307a_major)?3:2;
        break;
    case 2:
        /* Stop after the original fallback result; its parsing determines
         * later requests and is not assumed by this diagnostic. */
        pf307a_done=TRUE;
        break;
    case 3:
        pf307a_next=4;
        break;
    case 4:
        pf307a_done=TRUE;
        break;
    }
    pf292a_armed=pf307a_done?22:21;
    fprintf(stderr,"PF307A_HOST_X18_UNCHANGED index=%u\n",index+1);
    fprintf(stderr,"PF307A_RETURN_TO_PE index=%u\n",index+1);
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>20","phase>21")
one("((phase==19 || phase==20) && a->service==0x12))","((phase==19 || phase==20) && a->service==0x12) || (phase==21 && a->service==0x17))")
one("a->service==0x1d?(ULONG_PTR)NtCreateKey:(ULONG_PTR)NtClose)","a->service==0x1d?(ULONG_PTR)NtCreateKey:\n           a->service==0x0f?(ULONG_PTR)NtClose:(ULONG_PTR)NtQueryValueKey)")
one("    if ((phase==19 || phase==20) && a->service==0x12)\n    {",r'''    if (phase==21 && a->service==0x17)
    {
        if(!pf307a_count)
        {
            fprintf(stderr,"PF306A_NEXT_PE_BOUNDARY kind=1 service=17 count=%u\n",pf306a_open_count);
            fprintf(stderr,"PF306A_FIXED_VERSION_BATCH_OK count=%u\n",pf306a_open_count);
        }
        fprintf(stderr,"PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=%u\n",pf307a_next+1);
        return pf307a_query_version(a,host_x18);
    }
    if ((phase==19 || phase==20) && a->service==0x12)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#19","cbz w10,87f"]
new=["sub w10,w10,#21","cbnz w10,86f","sub x10,x8,#0x17","cbz x10,97f","b 98f","86:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>21 || host_x18","pf292a_armed>22 || host_x18")
one(r'''    pf295a_stop(pf306a_batch_done?"version-registry-next-boundary":''',r'''    if(pf307a_count)
    {
        fprintf(stderr,"PF307A_NEXT_PE_BOUNDARY kind=%u service=%lx count=%u\n",kind,(unsigned long)service,pf307a_count);
        if(!pf307a_done) { fprintf(stderr,"PF307A unexpected query sequence boundary\n"); _exit(1); }
        fprintf(stderr,"PF307A_FIXED_VALUE_BATCH_OK count=%u\n",pf307a_count);
    }
    pf295a_stop(pf307a_done?"version-values-next-boundary":pf306a_batch_done?"version-registry-next-boundary":''')
p.write_text(s)
print("PF307A_SOURCE_READY")
