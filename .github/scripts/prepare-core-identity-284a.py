#!/usr/bin/env python3
"""Fixed read-only ARM64 TEB identity leaf calls, compared with live WineServer replies."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''/* Only verified load-and-return leaves may run with the guest TEB in x18.
 * No host C calls, imports, or service dispatch while x18 contains the TEB. */
extern ULONG pf284a_call_teb_leaf(ULONG_PTR addr,TEB *teb);
__asm__(".text\n"
        ".p2align 2\n"
        ".type pf284a_call_teb_leaf,%function\n"
        "pf284a_call_teb_leaf:\n"
        "hint 34\n"
        "stp x18,x30,[sp,#-16]!\n"
        "mov x18,x1\n"
        "blr x0\n"
        "ldp x18,x30,[sp],#16\n"
        "ret\n"
        ".size pf284a_call_teb_leaf,.-pf284a_call_teb_leaf\n");

static void pf284a_identity_call(void *module,SIZE_T size,const char *dll,const char *name,
                                 TEB *teb,SIZE_T offset,ULONG expected)
{
    const IMAGE_NT_HEADERS64 *nt=pf281a_headers(module,size);
    IMAGE_DATA_DIRECTORY dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *exp;
    ULONG_PTR addr,off,x18_before,x18_after;
    ULONG words[4],word,reg=18,i=0,result;
    if(dir.Size<sizeof(*exp) || !pf281a_readable(module,size,dir.VirtualAddress,dir.Size))
        fatal_error("PF284A invalid export directory\n");
    exp=(const IMAGE_EXPORT_DIRECTORY *)((char *)module+dir.VirtualAddress);
    if(!exp->NumberOfNames || !exp->NumberOfFunctions ||
       exp->NumberOfNames>65536 || exp->NumberOfFunctions>65536 ||
       !pf281a_readable(module,size,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(ULONG)) ||
       !pf281a_readable(module,size,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(USHORT)) ||
       !pf281a_readable(module,size,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(ULONG)))
        fatal_error("PF284A invalid export tables\n");
    addr=(ULONG_PTR)find_named_export(module,exp,name);
    if(addr<(ULONG_PTR)module || (addr&3) || addr-(ULONG_PTR)module>=size)
        fatal_error("PF284A invalid identity export %s!%s\n",dll,name);
    off=addr-(ULONG_PTR)module;
    if((off>=dir.VirtualAddress && off-dir.VirtualAddress<dir.Size) ||
       !pf281a_readable(module,size,off,sizeof(words)) ||
       !pf279a_range_permissions(addr,sizeof(words),"r-x"))
        fatal_error("PF284A export not direct RX %s!%s\n",dll,name);
    memcpy(words,(void *)addr,sizeof(words));
    if(words[i]==0xd503245f) i++; /* optional BTI c */
    if((words[i]&0xffffffe0)==0xaa1203e0 && (words[i]&31)<=15)
        reg=words[i++]&31; /* optional mov x0..x15,x18 */
    word=words[i++];
    /* LDR W0 or X0 from the exact verified TEB ClientId field. */
    if((word!=(0xb9400000u|((ULONG)(offset/4)<<10)|(reg<<5)) &&
        word!=(0xf9400000u|((ULONG)(offset/8)<<10)|(reg<<5))) ||
        words[i]!=0xd65f03c0)
        fatal_error("PF284A unexpected identity instructions %s!%s %08x %08x %08x %08x\n",
                    dll,name,(unsigned int)words[0],(unsigned int)words[1],
                    (unsigned int)words[2],(unsigned int)words[3]);
    fprintf(stderr,"PF284A_TEB_LEAF_RX_OK %s!%s\n",dll,name);
    fprintf(stderr,"PF284A_CALL_BEGIN %s!%s\n",dll,name);
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=pf284a_call_teb_leaf(addr,teb);
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    if(x18_before!=x18_after) fatal_error("PF284A host X18 restoration failed\n");
    fprintf(stderr,"PF284A_HOST_X18_RESTORED %s!%s\n",dll,name);
    fprintf(stderr,"PF284A_ID_RESULT %s!%s value=%u expected=%u\n",
            dll,name,(unsigned int)result,(unsigned int)expected);
    if(result!=expected || !result) fatal_error("PF284A identity mismatch\n");
    fprintf(stderr,"PF284A_ID_MATCH_OK %s!%s\n",dll,name);
}

static void pf284a_identity_probe(void *base,SIZE_T basesize,void *k32,SIZE_T k32size)
{
    TEB *teb=NtCurrentTeb();
    PROCESS_BASIC_INFORMATION pinfo;
    THREAD_BASIC_INFORMATION tinfo;
    ULONG plen=0,tlen=0,pid,tid;
    NTSTATUS ps,ts;
    SIZE_T poff=offsetof(TEB,ClientId.UniqueProcess),toff=offsetof(TEB,ClientId.UniqueThread);
    if(!teb || poff!=0x40 || toff!=0x48 ||
       !pf281a_readable(teb,sizeof(*teb),poff,sizeof(HANDLE)*2))
        fatal_error("PF284A invalid TEB identity layout\n");
    pid=HandleToULong(teb->ClientId.UniqueProcess);
    tid=HandleToULong(teb->ClientId.UniqueThread);
    if(!pid || !tid) fatal_error("PF284A empty TEB identity\n");
    memset(&pinfo,0,sizeof(pinfo));
    memset(&tinfo,0,sizeof(tinfo));
    ps=NtQueryInformationProcess(NtCurrentProcess(),ProcessBasicInformation,&pinfo,sizeof(pinfo),&plen);
    ts=NtQueryInformationThread(NtCurrentThread(),ThreadBasicInformation,&tinfo,sizeof(tinfo),&tlen);
    fprintf(stderr,"PF284A_SERVER_QUERY process=%08x thread=%08x\n",(unsigned int)ps,(unsigned int)ts);
    if(ps || ts || plen!=sizeof(pinfo) || tlen!=sizeof(tinfo) ||
       pinfo.UniqueProcessId!=(ULONG_PTR)teb->ClientId.UniqueProcess ||
       tinfo.ClientId.UniqueProcess!=teb->ClientId.UniqueProcess ||
       tinfo.ClientId.UniqueThread!=teb->ClientId.UniqueThread)
        fatal_error("PF284A WineServer identity mismatch\n");
    fprintf(stderr,"PF284A_TEB_SERVER_MATCH_OK pid=%u tid=%u\n",(unsigned int)pid,(unsigned int)tid);
    pf284a_identity_call(base,basesize,"kernelbase.dll","GetCurrentProcessId",teb,poff,pid);
    pf284a_identity_call(base,basesize,"kernelbase.dll","GetCurrentThreadId",teb,toff,tid);
    pf284a_identity_call(k32,k32size,"kernel32.dll","GetCurrentProcessId",teb,poff,pid);
    pf284a_identity_call(k32,k32size,"kernel32.dll","GetCurrentThreadId",teb,toff,tid);
    fprintf(stderr,"PF284A_FIXED_IDENTITY_OK count=4\n");
    fprintf(stderr,"PF284A_DLL_ENTRY_NOT_CALLED\n");
}

'''+anchor)
anchor='    fprintf(stderr,"PF283A_DLL_ENTRY_NOT_CALLED\\n");'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'\n    pf284a_identity_probe(base,basesize,k32,k32size);')
p.write_text(s)
print("PF284A_SOURCE_READY")
