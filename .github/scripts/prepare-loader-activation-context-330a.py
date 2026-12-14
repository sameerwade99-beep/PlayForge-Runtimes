#!/usr/bin/env python3
"""Verify all three linked IATs, then continue through the original manifest lookup."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0033 NtOpenFile(ptr long ptr ptr long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
act=(root/"dlls/ntdll/actctx.c").read_text()
assert "get_manifest_in_associated_manifest" in act
assert "FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_SYNCHRONOUS_IO_ALERT" in act
assert "actctx_init();" in (root/"dlls/ntdll/loader.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf329a_known_forward;",r'''static BOOL pf329a_known_forward;
static unsigned int pf330a_opens;
static struct { ULONG_PTR addr,source; SIZE_T size; unsigned int count; ULONG old; ULONG64 expected[4096]; } pf330a_iats[3];''')
one(r'''    pf327a_seen[pf327a_pairs++]=pf326a_iat;''',r'''    if(pf327a_pairs>=3 || !pf326a_count || pf326a_count>4096) _exit(1);
    pf330a_iats[pf327a_pairs].addr=pf326a_iat;
    pf330a_iats[pf327a_pairs].source=pf327a_source;
    pf330a_iats[pf327a_pairs].size=pf327a_source_size;
    pf330a_iats[pf327a_pairs].count=pf326a_count;
    pf330a_iats[pf327a_pairs].old=pf326a_old;
    memcpy(pf330a_iats[pf327a_pairs].expected,pf326a_expected,pf326a_count*sizeof(ULONG64));
    pf327a_seen[pf327a_pairs++]=pf326a_iat;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static void pf330a_verify_all_iats(void)
{
    unsigned int i,j,total=0;
    ULONG64 val;
    ULONG prot;
    if(pf327a_pairs!=3 || pf327a_entries!=1347 || pf329a_forward_count!=11 ||
       pf328a_closed!=2 || !pf328a_kernelbase_closed || !pf328a_kernel32_closed ||
       !pf329a_known_forward) _exit(1);
    for(i=0;i<3;i++)
    {
        ULONG_PTR addr=pf330a_iats[i].addr,src=pf330a_iats[i].source;
        SIZE_T size=pf330a_iats[i].size;
        unsigned int count=pf330a_iats[i].count;
        ULONG_PTR begin=addr&~(ULONG_PTR)(page_size-1),end;
        if(count!=(i==0?427:i==1?798:122) || addr<src || addr-src>=size ||
           count*8>size-(addr-src)) _exit(1);
        end=(addr+count*8+page_size-1)&~(ULONG_PTR)(page_size-1);
        if(!pf327a_query_range(begin,end,&prot) || prot!=pf330a_iats[i].old) _exit(1);
        for(j=0;j<count;j++)
        {
            memcpy(&val,pf326a_read(src,size,addr-src+j*8,8),8);
            if(val!=pf330a_iats[i].expected[j])
            { fprintf(stderr,"PF331A_IAT_MISMATCH pair=%u slot=%u\n",i+1,j); _exit(1); }
        }
        total+=count;
        fprintf(stderr,"PF331A_PERSISTENT_IAT_OK pair=%u entries=%u\n",i+1,count);
    }
    if(total!=1347) _exit(1);
    fprintf(stderr,"PF331A_ALL_IAT_READBACK_OK entries=%u\n",total);
}
static void pf330a_prior_frontier(ULONG_PTR service)
{
    pf328a_finish_pair(service);
    pf330a_verify_all_iats();
    pf327a_boundary(1,service);
    fprintf(stderr,"PF328A_NATIVE_FRONTIER kind=1 service=%lx closed=%u pairs=%u entries=%u\n",
            (unsigned long)service,pf328a_closed,pf327a_pairs,pf327a_entries);
    fprintf(stderr,"PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK closed=%u pairs=%u entries=%u\n",
            pf328a_closed,pf327a_pairs,pf327a_entries);
    fprintf(stderr,"PF329A_FIXED_FORWARD_BATCH_OK pairs=%u entries=%u forwards=%u\n",
            pf327a_pairs,pf327a_entries,pf329a_forward_count);
}
static NTSTATUS pf330a_open_manifest(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    HANDLE handle=NULL,prior=NULL;
    IO_STATUS_BLOCK io;
    ULONG64 after;
    NTSTATUS status;
    unsigned int i,count;
    static const char *allowed[]={
        "\\??\\c:\\windows\\system32\\cmd.exe.manifest",
        "\\??\\c:\\windows\\system32\\pf278a.exe.manifest",
        "\\??\\c:\\windows\\system32\\pf279a.exe.manifest",
        "\\??\\c:\\windows\\system32\\pf280a.exe.manifest"
    };
    fprintf(stderr,"PF331A_OPEN_REQUEST index=%u access=%lx share=%lx options=%lx\n",
            pf330a_opens+1,(unsigned long)a->a[1],(unsigned long)a->a[4],(unsigned long)a->a[5]);
    if(pf330a_opens>=4 || (a->a[0]&7) || (a->a[2]&7) || (a->a[3]&7) ||
       !pf297a_span(a->a[0],sizeof(handle),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       !pf297a_span(a->a[3],sizeof(io),TRUE) ||
       (a->a[0]<a->a[3]+sizeof(io) && a->a[3]<a->a[0]+sizeof(handle)))
    { fprintf(stderr,"PF331A_REJECTED_OPEN_SLOTS\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF331A_REJECTED_ATTRIBUTES\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) || !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF331A_REJECTED_PATH_SPAN\n"); _exit(1); }
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length); buf[count]=0;
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c<32 || c>126) _exit(1);
        ascii[i]=(c>='A' && c<='Z')?c+32:c;
    }
    ascii[count]=0;
    fprintf(stderr,"PF331A_OPEN_PATH %s\n",ascii);
    for(i=0;i<sizeof(allowed)/sizeof(allowed[0]);i++)
        if(!strcmp(ascii,allowed[i])) break;
    if(i==sizeof(allowed)/sizeof(allowed[0]) || a->a[1]!=(GENERIC_READ|SYNCHRONIZE) ||
       a->a[4]!=(FILE_SHARE_READ|FILE_SHARE_DELETE) || a->a[5]!=FILE_SYNCHRONOUS_IO_ALERT)
    { fprintf(stderr,"PF331A_UNSUPPORTED_OPEN_REQUEST path=%s\n",ascii); _exit(1); }
    fprintf(stderr,"PF331A_OWNED_MANIFEST_LOOKUP_OK\n");
    name.Buffer=buf; name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    memcpy(&prior,(const void *)a->a[0],sizeof(prior)); handle=prior;
    memcpy(&io,(const void *)a->a[3],sizeof(io));
    status=NtOpenFile(&handle,(ACCESS_MASK)a->a[1],&attr,&io,(ULONG)a->a[4],(ULONG)a->a[5]);
    fprintf(stderr,"PF331A_NATIVE_OPEN_STATUS=%08x\n",(unsigned int)status);
    if(!status)
    { if(handle && handle!=INVALID_HANDLE_VALUE) NtClose(handle); fprintf(stderr,"PF331A_UNEXPECTED_PRESENT_MANIFEST\n"); _exit(1); }
    if(status!=STATUS_OBJECT_NAME_NOT_FOUND && status!=STATUS_OBJECT_PATH_NOT_FOUND &&
       status!=STATUS_NO_SUCH_FILE)
    { fprintf(stderr,"PF331A_UNEXPECTED_OPEN_STATUS=%08x\n",(unsigned int)status); _exit(1); }
    /* Wine 11.0 NtOpenFile delegates to NtCreateFile, which clears *handle
       before resolving the path and returns io->Status for this failure. */
    if(handle!=NULL)
    { fprintf(stderr,"PF331A_UNEXPECTED_NON_NULL_HANDLE\n"); _exit(1); }
    if(io.Status!=status)
    { fprintf(stderr,"PF331A_IO_STATUS_MISMATCH actual=%08x expected=%08x\n",(unsigned int)io.Status,(unsigned int)status); _exit(1); }
    fprintf(stderr,"PF331A_NATIVE_MISSING_HANDLE_NULL_OK prior_nonnull=%u\n",prior!=NULL);
    fprintf(stderr,"PF331A_NATIVE_IO_STATUS_MATCH_OK\n");
    memcpy((void *)a->a[0],&handle,sizeof(handle));
    memcpy((void *)a->a[3],&io,sizeof(io));
    if(memcmp((void *)a->a[0],&handle,sizeof(handle)) ||
       memcmp((void *)a->a[3],&io,sizeof(io))) _exit(1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    fprintf(stderr,"PF331A_REAL_MISSING_MANIFEST_STATUS_OK\n");
    fprintf(stderr,"PF331A_GUEST_OUTPUT_READBACK_OK\n");
    fprintf(stderr,"PF331A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF331A_RETURN_TO_PE index=%u\n",++pf330a_opens);
    pf292a_armed=52;
    return status;
}
static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>51","phase>52")
one("(phase==51 && a->service==0x0f))","(phase==51 && a->service==0x0f) || ((phase==51 || phase==52) && a->service==0x33))")
assert "a->service==0x33?(ULONG_PTR)NtOpenFile:" in s
one("    if(phase==51 && a->service==0x0f)\n    {",r'''    if((phase==51 || phase==52) && a->service==0x33)
    {
        if(!pf330a_opens) pf330a_prior_frontier(a->service);
        fprintf(stderr,"PF331A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf330a_open_manifest(a,host_x18);
    }
    if(phase==51 && a->service==0x0f)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#51","cbnz w10,56f","sub x10,x8,#0x50","cbz x10,97f","sub x10,x8,#0x0f","cbz x10,97f","b 98f"]
new=["sub w10,w10,#52","cbnz w10,55f","sub x10,x8,#0x33","cbz x10,97f","b 98f","55:","adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old[:-1]+["sub x10,x8,#0x33","cbz x10,97f","b 98f"]
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>51 || host_x18","pf292a_armed>52 || host_x18")
one("    if(pf326a_stage || pf328a_closed)\n    {","    if((pf326a_stage || pf328a_closed) && !pf330a_opens)\n    {")
one('    pf295a_stop(pf328a_closed?"section-close-iat-next-boundary":',r'''    if(pf330a_opens)
    {
        if(kind!=1) { fprintf(stderr,"PF331A_INCOMPLETE_MANIFEST_RESUME kind=%u\n",kind); _exit(1); }
        pf330a_verify_all_iats();
        fprintf(stderr,"PF331A_NATIVE_FRONTIER kind=%u service=%lx opens=%u\n",kind,(unsigned long)service,pf330a_opens);
        fprintf(stderr,"PF331A_FIXED_ACTCTX_LOOKUP_BATCH_OK opens=%u entries=1347\n",pf330a_opens);
    }
    pf295a_stop(pf330a_opens?"activation-context-next-boundary":pf328a_closed?"section-close-iat-next-boundary":''')
p.write_text(s)
print("PF331A_SOURCE_READY native manifest lookup plus persistent IAT verification")
