#!/usr/bin/env python3
"""Execute exactly the observed current-user registry request in a private test prefix."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x001d NtCreateKey(ptr long ptr long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf301a_token_done;",r'''static BOOL pf301a_token_done;
static char pf303a_expected_path[256];
static BOOL pf303a_key_done;''')
# Snapshot the exact native SID before the guest buffer is reused. Match the
# canonical decimal SID form without printing identity data.
one("    user->User.Sid=(PSID)(a->a[2]+sizeof(TOKEN_USER));",r'''    {
        unsigned long long authority=0;
        unsigned int i;
        int n;
        size_t off;
        for(i=0;i<6;i++) authority=(authority<<8)|sid->IdentifierAuthority.Value[i];
        if(authority>0xffffffffULL) _exit(1);
        n=snprintf(pf303a_expected_path,sizeof(pf303a_expected_path),
                   "\\registry\\user\\s-%u-%llu",(unsigned int)sid->Revision,authority);
        if(n<0 || (size_t)n>=sizeof(pf303a_expected_path)) _exit(1);
        off=n;
        for(i=0;i<sid->SubAuthorityCount;i++)
        {
            n=snprintf(pf303a_expected_path+off,sizeof(pf303a_expected_path)-off,
                       "-%lu",(unsigned long)sid->SubAuthority[i]);
            if(n<0 || (size_t)n>=sizeof(pf303a_expected_path)-off) _exit(1);
            off+=n;
        }
    }
    user->User.Sid=(PSID)(a->a[2]+sizeof(TOKEN_USER));''')
one("/* Capture only; no registry mutation and no fabricated syscall status. */\nstatic void __attribute__((noreturn)) pf302a_inspect_key", "/* Only the exact current-user key in the isolated Wine server. */\nstatic NTSTATUS pf302a_inspect_key")
one("    static const char prefix[]=\"\\\\registry\\\\user\\\\s-\";\n    ULONG64 after;",r'''    static const char prefix[]="\\registry\\user\\s-";
    HANDLE key=NULL;
    NTSTATUS status;
    ULONG64 after;''')
one("    if(!pf301a_token_done || (a->a[0]&7) || (a->a[2]&7) ||","    if(pf303a_key_done || !pf301a_token_done || a->a[1]!=KEY_ALL_ACCESS || (a->a[0]&7) || (a->a[2]&7) ||")
one(r'''    fprintf(stderr,"PF302A_STOP_BEFORE_KEY_CREATION\n");
    pf295a_stop("key-create-preflight-no-execution");''',r'''    if(!pf303a_expected_path[0] || strcmp(ascii,pf303a_expected_path))
    { fprintf(stderr,"PF303A rejected nonmatching user SID path\n"); _exit(1); }
    fprintf(stderr,"PF303A_EXACT_USER_SID_PATH_OK\n");
    buf[count]=0;
    name.Buffer=buf;
    name.MaximumLength=name.Length+sizeof(WCHAR);
    attr.ObjectName=&name;
    status=NtCreateKey(&key,KEY_ALL_ACCESS,&attr,0,NULL,0,NULL);
    fprintf(stderr,"PF303A_NATIVE_KEY_STATUS=%08x handle=%p\n",(unsigned int)status,key);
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
        fprintf(stderr,"PF303A_KEY_NAME_READBACK_OK\n");
    }
    else if((status==STATUS_OBJECT_NAME_NOT_FOUND || status==STATUS_OBJECT_PATH_NOT_FOUND) && !key)
        fprintf(stderr,"PF303A_NATIVE_MISSING_PATH_OK\n");
    else
    { if(key) NtClose(key); fprintf(stderr,"PF303A unexpected native key outcome\n"); _exit(1); }
    memcpy((void *)a->a[0],&key,sizeof(key));
    if(memcmp((void *)a->a[0],&key,sizeof(key))) _exit(1);
    fprintf(stderr,"PF303A_GUEST_HANDLE_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf303a_key_done=TRUE;
    pf292a_armed=17;
    fprintf(stderr,"PF303A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF303A_RETURN_TO_PE\n");
    return status;''')
one("        pf302a_inspect_key(a,host_x18);","        return pf302a_inspect_key(a,host_x18);")
one("pf292a_armed>16 || host_x18","pf292a_armed>17 || host_x18")
one(r'''    pf295a_stop(pf301a_token_done?"token-return-next-boundary":''',r'''    if(pf303a_key_done)
    {
        fprintf(stderr,"PF303A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF303A_FIXED_KEY_RETURN_OK\n");
    }
    pf295a_stop(pf303a_key_done?"user-key-return-next-boundary":pf301a_token_done?"token-return-next-boundary":''')
p.write_text(s)
print("PF303A_SOURCE_READY")
