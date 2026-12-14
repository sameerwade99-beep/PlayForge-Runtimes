#!/usr/bin/env python3
"""Fixed, separate native startup preflight. No WineBoot or PE entry execution."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/env.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static RTL_USER_PROCESS_PARAMETERS *build_initial_params( void **module )",
"""#ifdef __ANDROID__
static BOOL pf289a_startup_only;
void pf289a_init_startup_info(void);
void pf289a_init_startup_info(void)
{
    if (startup_info_size) { fprintf(stderr,"PF289A unexpected parent startup data\\n"); _exit(1); }
    pf289a_startup_only = TRUE;
    init_startup_info();
    pf289a_startup_only = FALSE;
}
#endif

static RTL_USER_PROCESS_PARAMETERS *build_initial_params( void **module )""")
one("    run_wineboot( env, env_pos );",'''#ifdef __ANDROID__
    if (pf289a_startup_only)
        fprintf(stderr,"PF289A_WINEBOOT_SKIPPED_BY_TEST_DESIGN\\n");
    else
#endif
    run_wineboot( env, env_pos );''')
one("    status = load_main_exe( &nt_name, 0, module );",'''    status = load_main_exe( &nt_name, 0, module );
#ifdef __ANDROID__
    if (pf289a_startup_only)
    {
        fprintf(stderr,"PF289A_NATIVE_MAIN_IMAGE_STATUS=%08x\\n",(unsigned int)status);
        if (!NT_SUCCESS(status) || !*module || main_image_info.Machine!=IMAGE_FILE_MACHINE_ARM64)
        { fprintf(stderr,"PF289A fixed main image load failed\\n"); _exit(1); }
    }
#endif''')
one("    if (status)  /* try launching it through start.exe */",'''#ifdef __ANDROID__
    if (pf289a_startup_only && status)
    { fprintf(stderr,"PF289A refusing alternate loader or start.exe fallback: %08x\\n",(unsigned int)status); _exit(1); }
#endif
    if (status)  /* try launching it through start.exe */''')
p.write_text(s)
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
one(anchor,r'''extern void pf289a_init_startup_info(void);

static void pf289a_startup_probe(void)
{
    static char cmd[]="C:\\windows\\system32\\cmd.exe";
    static const WCHAR expected[]={'C',':','\\','w','i','n','d','o','w','s','\\','s','y','s','t','e','m','3','2','\\','c','m','d','.','e','x','e',0};
    TEB *teb;
    RTL_USER_PROCESS_PARAMETERS *params;
    const IMAGE_NT_HEADERS *nt;
    NTSTATUS status;
    ULONG_PTR entry;
    if (!pf262c_data_root || current_machine!=IMAGE_FILE_MACHINE_ARM64 || main_argc!=2)
        fatal_error("PF289A invalid fixed startup mode\n");
    main_argv[1]=cmd;
    fprintf(stderr,"PF289A_NATIVE_STARTUP_BEGIN\n");
    virtual_init();
    init_environment();
    if (!(teb=virtual_alloc_first_teb())) fatal_error("PF289A TEB allocation failed\n");
    signal_init_threading();
    dbg_init();
    startup_info_size=server_init_process();
    if (startup_info_size) fatal_error("PF289A unexpected startup info from parent\n");
    virtual_map_user_shared_data();
    init_cpu_info();
    init_files();
    fprintf(stderr,"PF289A_NATIVE_SERVER_AND_ENV_OK\n");
    pf289a_init_startup_info();
    params=peb->ProcessParameters;
    if (!params || !peb->ImageBaseAddress || !main_wargv || !main_wargv[0] ||
        !(params->Flags&PROCESS_PARAMS_FLAG_NORMALIZED) ||
        !params->ImagePathName.Buffer || !params->CommandLine.Buffer ||
        !params->Environment || !params->EnvironmentSize ||
        wcsicmp(params->ImagePathName.Buffer,expected))
        fatal_error("PF289A native process parameters invalid\n");
    if (((IMAGE_DOS_HEADER *)peb->ImageBaseAddress)->e_magic!=IMAGE_DOS_SIGNATURE ||
        ((IMAGE_DOS_HEADER *)peb->ImageBaseAddress)->e_lfanew<0 ||
        ((IMAGE_DOS_HEADER *)peb->ImageBaseAddress)->e_lfanew>4096)
        fatal_error("PF289A invalid DOS header\n");
    nt=get_rva(peb->ImageBaseAddress,((IMAGE_DOS_HEADER *)peb->ImageBaseAddress)->e_lfanew);
    if (nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
        (nt->FileHeader.Characteristics&IMAGE_FILE_DLL) || !nt->OptionalHeader.AddressOfEntryPoint ||
        nt->OptionalHeader.AddressOfEntryPoint>=nt->OptionalHeader.SizeOfImage)
        fatal_error("PF289A native main image headers invalid\n");
    entry=(ULONG_PTR)peb->ImageBaseAddress+nt->OptionalHeader.AddressOfEntryPoint;
    if (entry!=(ULONG_PTR)main_image_info.TransferAddress)
        fatal_error("PF289A native main image entry mismatch\n");
    fprintf(stderr,"PF289A_NATIVE_MAIN_IMAGE_AND_PEB_OK\n");
    fprintf(stderr,"PF289A_NATIVE_PROCESS_PARAMETERS_OK\n");
    *(ULONG_PTR *)&peb->CloudFileFlags=get_image_address();
    set_load_order_app_name(main_wargv[0]);
    status=init_thread_stack(teb,0,0,0);
    if (status || !teb->Tib.StackBase || !teb->Tib.StackLimit ||
        (ULONG_PTR)teb->Tib.StackBase<=(ULONG_PTR)teb->Tib.StackLimit)
        fatal_error("PF289A native stack failed %08x\n",(unsigned int)status);
    fprintf(stderr,"PF289A_NATIVE_THREAD_STACK_OK\n");
    status=NtCreateKeyedEvent(&keyed_event,GENERIC_READ|GENERIC_WRITE,NULL,0);
    if (status || !keyed_event) fatal_error("PF289A keyed event failed %08x\n",(unsigned int)status);
    fprintf(stderr,"PF289A_NATIVE_KEYED_EVENT_OK\n");
    fprintf(stderr,"PF289A_UPSTREAM_NTDLL_LOAD_BEGIN\n");
    load_ntdll();
    if (!pLdrInitializeThunk || !pRtlUserThreadStart || !pLdrSystemDllInitBlock)
        fatal_error("PF289A native NTDLL exports missing\n");
    fprintf(stderr,"PF289A_UPSTREAM_NTDLL_LOAD_OK\n");
    load_apiset_dll();
    if (!peb->ApiSetMap) fatal_error("PF289A native API set missing\n");
    fprintf(stderr,"PF289A_UPSTREAM_APISET_OK\n");
    if (peb->LdrData || peb->ProcessHeap || NtCurrentTeb()->Peb!=peb)
        fatal_error("PF289A unexpected PE loader initialization\n");
    fprintf(stderr,"PF289A_STOP_BEFORE_SERVER_INIT_DONE_AND_PE_ENTRY\n");
    fprintf(stderr,"PF289A_NATIVE_STARTUP_PREFLIGHT_OK\n");
    _exit(0);
}

'''+anchor)
one('    if (argc == 2 && !strcmp(argv[1],"--pf273a-map-check")) pf273a_map_probe();',
'''    if (argc == 2 && !strcmp(argv[1],"--pf289a-startup-check")) pf289a_startup_probe();
    if (argc == 2 && !strcmp(argv[1],"--pf273a-map-check")) pf273a_map_probe();''')

# Trace the upstream search without altering its result or fallback rules.
one("    status = open_main_image( nt_name, module, &main_image_info, loadorder, load_machine );",
'''    status = open_main_image( nt_name, module, &main_image_info, loadorder, load_machine );
#ifdef __ANDROID__
    if (getenv("PF289B_STARTUP_PATH_TRACE"))
        fprintf(stderr,"PF289B_MAIN_IMAGE_SEARCH_STATUS=%08x loadorder=%u\\n",(unsigned int)status,(unsigned int)loadorder);
#endif''')
p.write_text(s)
print("PF289A_SOURCE_READY")
