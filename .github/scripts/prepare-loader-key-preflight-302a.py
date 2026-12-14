#!/usr/bin/env python3
"""Inspect the observed NtCreateKey request without executing or altering registry."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x001d NtCreateKey(ptr long ptr long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtCreateKey(KeyHandle, DesiredAccess, &ObjectAttributes, 0, NULL, 0, NULL)" in (root/"dlls/ntdll/reg.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("ULONG_PTR a[6], service, caller, lr, sp, teb, flags;","ULONG_PTR a[6], service, caller, lr, sp, teb, flags, arg6;")
one("C_ASSERT(sizeof(struct pf293a_args)==96);","C_ASSERT(sizeof(struct pf293a_args)==104);")
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
one(''.join(map(asm,["sub sp,sp,#96","stp x0,x1,[sp,#0]"])),''.join(map(asm,["sub sp,sp,#112","str x6,[sp,#96]","stp x0,x1,[sp,#0]"])))
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* Capture only; no registry mutation and no fabricated syscall status. */
static void __attribute__((noreturn)) pf302a_inspect_key(const struct pf293a_args *a,ULONG64 host_x18)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING name;
    WCHAR buf[256];
    char ascii[256];
    static const char prefix[]="\\registry\\user\\s-";
    ULONG64 after;
    unsigned int i,count;
    fprintf(stderr,"PF302A_KEY_REQUEST access=%lx title=%lx class=%lx options=%lx disposition=%lx\n",
            (unsigned long)a->a[1],(unsigned long)a->a[3],(unsigned long)a->a[4],
            (unsigned long)a->a[5],(unsigned long)a->arg6);
    if(!pf301a_token_done || (a->a[0]&7) || (a->a[2]&7) ||
       !pf297a_span(a->a[0],sizeof(HANDLE),TRUE) ||
       !pf297a_span(a->a[2],sizeof(attr),FALSE) ||
       a->a[3] || a->a[4] || a->a[5] || a->arg6)
    { fprintf(stderr,"PF302A rejected unreviewed key argument spans/options\n"); _exit(1); }
    memcpy(&attr,(const void *)a->a[2],sizeof(attr));
    if(attr.Length!=sizeof(attr) || attr.RootDirectory || attr.SecurityDescriptor ||
       attr.SecurityQualityOfService || attr.Attributes!=OBJ_CASE_INSENSITIVE ||
       !pf297a_span((ULONG_PTR)attr.ObjectName,sizeof(name),FALSE))
    { fprintf(stderr,"PF302A rejected key attributes\n"); _exit(1); }
    memcpy(&name,attr.ObjectName,sizeof(name));
    if(!name.Length || (name.Length&1) || name.Length>name.MaximumLength ||
       name.Length>sizeof(buf)-sizeof(WCHAR) ||
       !pf297a_span((ULONG_PTR)name.Buffer,name.Length,FALSE))
    { fprintf(stderr,"PF302A rejected key name span\n"); _exit(1); }
    count=name.Length/sizeof(WCHAR);
    memcpy(buf,name.Buffer,name.Length);
    for(i=0;i<count;i++)
    {
        unsigned int c=buf[i];
        if(c<32 || c>126) _exit(1);
        ascii[i]=(c>='A' && c<='Z')?c+32:c;
    }
    ascii[count]=0;
    if(strncmp(ascii,prefix,sizeof(prefix)-1) || count<=sizeof(prefix)-1) _exit(1);
    for(i=sizeof(prefix)-1;i<count;i++)
        if((ascii[i]<'0' || ascii[i]>'9') && ascii[i]!='-') _exit(1);
    fprintf(stderr,"PF302A_USER_SID_PATH_SHAPE_OK chars=%u\n",count);
    fprintf(stderr,"PF302A_KEY_ARGUMENTS_OBSERVED_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    fprintf(stderr,"PF302A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF302A_STOP_BEFORE_KEY_CREATION\n");
    pf295a_stop("key-create-preflight-no-execution");
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>15","phase>16")
one("(phase==15 && a->service==0x21))","(phase==15 && a->service==0x21) || (phase==16 && a->service==0x1d))")
one("a->service==0x36?(ULONG_PTR)NtQuerySystemInformation:(ULONG_PTR)NtQueryInformationToken)","a->service==0x36?(ULONG_PTR)NtQuerySystemInformation:\n           a->service==0x21?(ULONG_PTR)NtQueryInformationToken:(ULONG_PTR)NtCreateKey)")
one("    if (a->service==0x21)\n    {",r'''    if (a->service==0x1d)
    {
        fprintf(stderr,"PF301A_NEXT_PE_BOUNDARY kind=1 service=1d\n");
        fprintf(stderr,"PF301A_FIXED_TOKEN_RETURN_OK\n");
        fprintf(stderr,"PF302A_NATIVE_KEY_SERVICE_MATCH_OK\n");
        pf302a_inspect_key(a,host_x18);
    }
    if (a->service==0x21)
    {''')
old=["sub w10,w10,#15","cbnz w10,92f"]
new=["sub w10,w10,#16","cbnz w10,91f","sub x10,x8,#0x1d","cbz x10,97f","b 98f","91:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
p.write_text(s)
print("PF302A_SOURCE_READY")
