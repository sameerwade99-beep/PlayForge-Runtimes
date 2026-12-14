#!/usr/bin/env python3
"""Verify the original loader's read-only TokenUser query and guest SID pointer."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0021 NtQueryInformationToken(long long ptr long ptr)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtQueryInformationToken(GetCurrentThreadEffectiveToken(), TokenUser, buffer, len, &len)" in (root/"dlls/ntdll/reg.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf300a_system_done;",r'''static BOOL pf300a_system_done;
static BOOL pf301a_token_done;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* TokenUser contains a pointer into its output buffer. Rebase it to
 * the verified guest buffer rather than leaking a temporary host pointer. */
static NTSTATUS pf301a_query_token(const struct pf293a_args *a,ULONG64 host_x18)
{
    union {
        TOKEN_USER align;
        BYTE bytes[sizeof(TOKEN_USER)+sizeof(SID)+sizeof(DWORD)*SID_MAX_SUB_AUTHORITIES];
    } result;
    TOKEN_USER *user=(TOKEN_USER *)result.bytes;
    SID *sid=(SID *)(result.bytes+sizeof(TOKEN_USER));
    ULONG returned=0,readback=0;
    ULONG64 after;
    SIZE_T sid_len;
    NTSTATUS status;
    fprintf(stderr,"PF301A_TOKEN_REQUEST handle=%lx class=%lu length=%lu output=%lx retlen=%lx\n",
            (unsigned long)a->a[0],(unsigned long)a->a[1],(unsigned long)a->a[3],
            (unsigned long)a->a[2],(unsigned long)a->a[4]);
    if(pf301a_token_done || !pf300a_system_done ||
       a->a[0]!=~(ULONG_PTR)5 || a->a[1]!=TokenUser || a->a[3]!=sizeof(result.bytes) ||
       (a->a[2]&7) || (a->a[4]&3) ||
       !pf297a_span(a->a[2],sizeof(result.bytes),TRUE) ||
       !pf297a_span(a->a[4],sizeof(returned),TRUE) ||
       (a->a[2]<a->a[4]+sizeof(returned) && a->a[4]<a->a[2]+sizeof(result.bytes)))
    { fprintf(stderr,"PF301A rejected unreviewed token query or output spans\n"); _exit(1); }
    fprintf(stderr,"PF301A_EFFECTIVE_TOKEN_AND_OUTPUTS_OK\n");
    memset(&result,0,sizeof(result));
    status=NtQueryInformationToken((HANDLE)a->a[0],TokenUser,result.bytes,sizeof(result.bytes),&returned);
    fprintf(stderr,"PF301A_NATIVE_TOKEN_STATUS=%08x bytes=%lu\n",
            (unsigned int)status,(unsigned long)returned);
    if(status || returned<sizeof(TOKEN_USER)+FIELD_OFFSET(SID,SubAuthority) ||
       returned>sizeof(result.bytes) || user->User.Sid!=(PSID)sid ||
       sid->Revision!=SID_REVISION || sid->SubAuthorityCount>SID_MAX_SUB_AUTHORITIES)
    { fprintf(stderr,"PF301A native token response invalid\n"); _exit(1); }
    sid_len=FIELD_OFFSET(SID,SubAuthority)+sid->SubAuthorityCount*sizeof(DWORD);
    if(returned!=sizeof(TOKEN_USER)+sid_len)
    { fprintf(stderr,"PF301A SID length mismatch\n"); _exit(1); }
    fprintf(stderr,"PF301A_NATIVE_SID_OK bytes=%lu subauthorities=%u\n",
            (unsigned long)sid_len,(unsigned int)sid->SubAuthorityCount);
    user->User.Sid=(PSID)(a->a[2]+sizeof(TOKEN_USER));
    memcpy((void *)a->a[2],result.bytes,returned);
    memcpy((void *)a->a[4],&returned,sizeof(returned));
    memcpy(&readback,(const void *)a->a[4],sizeof(readback));
    if(readback!=returned || memcmp((void *)a->a[2],result.bytes,returned) ||
       ((TOKEN_USER *)a->a[2])->User.Sid!=(PSID)(a->a[2]+sizeof(TOKEN_USER)))
    { fprintf(stderr,"PF301A guest SID readback failed\n"); _exit(1); }
    fprintf(stderr,"PF301A_GUEST_SID_POINTER_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf301a_token_done=TRUE;
    pf292a_armed=16;
    fprintf(stderr,"PF301A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF301A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>14","phase>15")
one("(phase==14 && a->service==0x36))","(phase==14 && a->service==0x36) || (phase==15 && a->service==0x21))")
one("a->service==0x12?(ULONG_PTR)NtOpenKey:(ULONG_PTR)NtQuerySystemInformation)","a->service==0x12?(ULONG_PTR)NtOpenKey:\n           a->service==0x36?(ULONG_PTR)NtQuerySystemInformation:(ULONG_PTR)NtQueryInformationToken)")
one("    if (a->service==0x36)\n    {",r'''    if (a->service==0x21)
    {
        fprintf(stderr,"PF300A_NEXT_PE_BOUNDARY kind=1 service=21\n");
        fprintf(stderr,"PF300A_FIXED_SYSTEM_RETURN_OK\n");
        fprintf(stderr,"PF301A_NATIVE_TOKEN_SERVICE_MATCH_OK\n");
        return pf301a_query_token(a,host_x18);
    }
    if (a->service==0x36)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#14","cbnz w10,93f"]
new=["sub w10,w10,#15","cbnz w10,92f","sub x10,x8,#0x21","cbz x10,97f","b 98f","92:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>15 || host_x18","pf292a_armed>16 || host_x18")
one(r'''    pf295a_stop(pf300a_system_done?"system-return-next-boundary":pf299a_key_done?"key-return-next-boundary":pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''',r'''    if(pf301a_token_done)
    {
        fprintf(stderr,"PF301A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF301A_FIXED_TOKEN_RETURN_OK\n");
    }
    pf295a_stop(pf301a_token_done?"token-return-next-boundary":pf300a_system_done?"system-return-next-boundary":pf299a_key_done?"key-return-next-boundary":pf298a_volume_done?"volume-return-next-boundary":pf297a_open_done?"open-return-next-boundary":pf296a_free_done?"free-return-next-boundary":pf295a_count>=8?"budget-reached":"next-service-not-executed");''')
p.write_text(s)
print("PF301A_SOURCE_READY")
