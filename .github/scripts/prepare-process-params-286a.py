#!/usr/bin/env python3
"""Isolated normalized process parameters, allocated through native Wine VM."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static void pf286a_put_string(UNICODE_STRING *out,WCHAR **cursor,const char *ascii)
{
    SIZE_T i,len=strlen(ascii);
    out->Buffer=*cursor;
    out->Length=len*sizeof(WCHAR);
    out->MaximumLength=(len+1)*sizeof(WCHAR);
    for(i=0;i<len;i++) (*cursor)[i]=(unsigned char)ascii[i];
    (*cursor)[len]=0;
    *cursor+=len+1;
}

static void pf286a_verify_string(const RTL_USER_PROCESS_PARAMETERS *params,
                               const UNICODE_STRING *str,const char *expected)
{
    SIZE_T i,len=strlen(expected);
    ULONG_PTR base=(ULONG_PTR)params,ptr=(ULONG_PTR)str->Buffer;
    if(str->Length!=len*sizeof(WCHAR) || str->MaximumLength!=(len+1)*sizeof(WCHAR) ||
       ptr<base || (ptr&1) || ptr-base<sizeof(*params) ||
       ptr-base>params->Size || str->MaximumLength>params->Size-(ptr-base))
        fatal_error("PF286A invalid normalized string bounds\n");
    for(i=0;i<len;i++)
        if(str->Buffer[i]!=(unsigned char)expected[i]) fatal_error("PF286A string mismatch\n");
    if(str->Buffer[len]) fatal_error("PF286A missing string terminator\n");
}

static void pf286a_params_probe(void)
{
    static const char image[]="C:\\windows\\system32\\pf280a.exe";
    static const char command[]="\"C:\\windows\\system32\\pf280a.exe\" --pf286a";
    static const char cwd[]="C:\\windows\\system32";
    static const char dllpath[]="C:\\windows\\system32";
    static const char env[]="PF286A=verified\0SystemRoot=C:\\windows\0";
    TEB *teb=NtCurrentTeb();
    RTL_USER_PROCESS_PARAMETERS *params,*readback;
    PVOID block=NULL;
    SIZE_T i,needed,region,release=0;
    WCHAR *cursor;
    NTSTATUS status;
    if(!teb || teb->Peb!=peb || peb->ProcessParameters ||
       peb->LdrData || peb->ProcessHeap || peb->ImageBaseAddress)
        fatal_error("PF286A unexpected process startup state\n");
    needed=sizeof(*params)+sizeof(WCHAR)*(sizeof(image)+sizeof(command)+sizeof(cwd)+sizeof(dllpath)+sizeof(image)+sizeof(env));
    region=needed;
    status=NtAllocateVirtualMemory(NtCurrentProcess(),&block,0,&region,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(status || !block || region<needed || region>0xffffffffu ||
       !pf279a_range_permissions((ULONG_PTR)block,region,"rw-"))
        fatal_error("PF286A native parameter allocation failed %08x\n",(unsigned int)status);
    fprintf(stderr,"PF286A_NATIVE_VM_RW_NX_OK\n");
    params=block;
    memset(params,0,region);
    params->AllocationSize=region;
    params->Size=needed;
    params->Flags=PROCESS_PARAMS_FLAG_NORMALIZED;
    params->wShowWindow=1;
    params->ProcessGroupId=HandleToULong(teb->ClientId.UniqueProcess);
    cursor=(WCHAR *)(params+1);
    pf286a_put_string(&params->CurrentDirectory.DosPath,&cursor,cwd);
    pf286a_put_string(&params->DllPath,&cursor,dllpath);
    pf286a_put_string(&params->ImagePathName,&cursor,image);
    pf286a_put_string(&params->CommandLine,&cursor,command);
    pf286a_put_string(&params->WindowTitle,&cursor,image);
    params->Environment=cursor;
    params->EnvironmentSize=sizeof(env)*sizeof(WCHAR);
    for(i=0;i<sizeof(env);i++) cursor[i]=(unsigned char)env[i];
    if((char *)(cursor+sizeof(env))-(char *)block!=needed)
        fatal_error("PF286A parameter layout size mismatch\n");
    peb->ProcessParameters=params;
    readback=NtCurrentTeb()->Peb->ProcessParameters;
    if(readback!=params || readback->Size!=needed || readback->AllocationSize!=region ||
       readback->Flags!=PROCESS_PARAMS_FLAG_NORMALIZED ||
       readback->ProcessGroupId!=HandleToULong(teb->ClientId.UniqueProcess))
        fatal_error("PF286A PEB parameter linkage mismatch\n");
    fprintf(stderr,"PF286A_PEB_PARAMS_LINK_OK\n");
    pf286a_verify_string(readback,&readback->ImagePathName,image);
    pf286a_verify_string(readback,&readback->CommandLine,command);
    pf286a_verify_string(readback,&readback->CurrentDirectory.DosPath,cwd);
    pf286a_verify_string(readback,&readback->DllPath,dllpath);
    pf286a_verify_string(readback,&readback->WindowTitle,image);
    fprintf(stderr,"PF286A_FIXED_UTF16_STRINGS_OK count=5\n");
    if(readback->Environment!=cursor || readback->EnvironmentSize!=sizeof(env)*sizeof(WCHAR) ||
       (ULONG_PTR)cursor-(ULONG_PTR)block>needed ||
       readback->EnvironmentSize!=needed-((ULONG_PTR)cursor-(ULONG_PTR)block))
        fatal_error("PF286A invalid environment bounds\n");
    for(i=0;i<sizeof(env);i++)
        if(readback->Environment[i]!=(unsigned char)env[i]) fatal_error("PF286A environment mismatch\n");
    if(cursor[sizeof(env)-1] || cursor[sizeof(env)-2])
        fatal_error("PF286A missing double NUL\n");
    fprintf(stderr,"PF286A_FIXED_ENVIRONMENT_OK count=2\n");
    peb->ProcessParameters=NULL;
    if(NtCurrentTeb()->Peb->ProcessParameters || peb->LdrData || peb->ProcessHeap || peb->ImageBaseAddress)
        fatal_error("PF286A PEB restoration failed\n");
    fprintf(stderr,"PF286A_PEB_RESTORED_OK\n");
    status=NtFreeVirtualMemory(NtCurrentProcess(),&block,&release,MEM_RELEASE);
    if(status) fatal_error("PF286A native parameter release failed %08x\n",(unsigned int)status);
    fprintf(stderr,"PF286A_NATIVE_VM_RELEASE_OK\n");
    fprintf(stderr,"PF286A_FIXED_PROCESS_PARAMS_OK\n");
}

'''+anchor)
anchor='    pf285a_peb_probe(ntdll,ntdll_size);'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'\n    pf286a_params_probe();')
p.write_text(s)
print("PF286A_SOURCE_READY")
