#!/usr/bin/env python3
"""Verify Wine's standard PE-to-Unix linkage and a native read-only service.
Do not enter the ARM64 PE syscall dispatcher until the platform ABI is reviewed."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static BOOL pf276a_writable_data(ULONG_PTR addr)
{
    FILE *maps;
    char line[1024], perms[5];
    unsigned long start,end;
    BOOL ok=FALSE;
    if (!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while (fgets(line,sizeof(line),maps))
    {
        if (sscanf(line,"%lx-%lx %4s",&start,&end,perms)!=3) continue;
        if (addr>=start && addr<end && end-addr>=sizeof(ULONG_PTR))
        {
            ok=perms[0]=='r' && perms[1]=='w' && perms[2]=='-';
            break;
        }
    }
    fclose(maps);
    return ok;
}

static void pf276a_service_probe(void *module, SIZE_T size)
{
    static const char *names[]={
        "DbgUiRemoteBreakin","KiRaiseUserExceptionDispatcher","KiUserExceptionDispatcher",
        "KiUserApcDispatcher","KiUserCallbackDispatcher","LdrInitializeThunk",
        "LdrSystemDllInitBlock","RtlUserThreadStart","__wine_ctrl_routine",
        "__wine_syscall_dispatcher","__wine_unix_call_dispatcher","__wine_unixlib_handle"
    };
    const IMAGE_EXPORT_DIRECTORY *exports;
    ULONG_PTR addr[sizeof(names)/sizeof(names[0])], readback, base=(ULONG_PTR)module;
    ULONG i,len=0;
    PROCESS_BASIC_INFORMATION info;
    NTSTATUS status;
    TEB *teb=NtCurrentTeb();
    exports=get_module_data_dir(module,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if (!exports || !teb || is_arm64ec()) fatal_error("PF276A unexpected diagnostic environment\n");
    for(i=0;i<sizeof(names)/sizeof(names[0]);i++)
    {
        addr[i]=find_named_export(module,exports,names[i]);
        if(addr[i]<base || addr[i]-base>=size)
            fatal_error("PF276A missing required export: %s\n",names[i]);
        if(i>=9 && (size-(addr[i]-base)<sizeof(ULONG_PTR) ||
                    !pf276a_writable_data(addr[i])))
            fatal_error("PF276A invalid existing data slot: %s\n",names[i]);
    }
    fprintf(stderr,"PF276A_REQUIRED_EXPORTS_OK count=12\n");
    fprintf(stderr,"PF276A_EXISTING_RW_NX_SLOTS_OK count=3\n");
    load_ntdll_functions(module);
    memcpy(&readback,(void *)addr[9],sizeof(readback));
    if(readback!=(ULONG_PTR)__wine_syscall_dispatcher) fatal_error("PF276A syscall slot mismatch\n");
    memcpy(&readback,(void *)addr[10],sizeof(readback));
    if(readback!=(ULONG_PTR)__wine_unix_call_dispatcher) fatal_error("PF276A unix slot mismatch\n");
    memcpy(&readback,(void *)addr[11],sizeof(readback));
    if(readback!=(ULONG_PTR)unix_call_funcs) fatal_error("PF276A unix table mismatch\n");
    fprintf(stderr,"PF276A_STANDARD_LINKAGE_READBACK_OK count=3\n");
    memset(&info,0,sizeof(info));
    fprintf(stderr,"PF276A_NATIVE_PROCESS_QUERY_BEGIN\n");
    status=NtQueryInformationProcess(NtCurrentProcess(),ProcessBasicInformation,&info,sizeof(info),&len);
    fprintf(stderr,"PF276A_NATIVE_PROCESS_QUERY_STATUS=%08x length=%u\n",(unsigned int)status,(unsigned int)len);
    if(status || len!=sizeof(info) || !info.UniqueProcessId ||
       info.UniqueProcessId!=(ULONG_PTR)teb->ClientId.UniqueProcess)
        fatal_error("PF276A native process query mismatch\n");
    fprintf(stderr,"PF276A_NATIVE_PROCESS_ID_MATCH_OK\n");
    fprintf(stderr,"PF276A_PE_SYSCALL_DISPATCH=NOT_RUN_ABI_REVIEW_REQUIRED\n");
    fprintf(stderr,"PF276A_FIXED_SERVICE_LINK_OK\n");
}

'''+anchor)
anchor="    pf275a_call_probe(module,size);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf276a_service_probe(module,size);")
p.write_text(s)
print("PF276A_SOURCE_READY")
