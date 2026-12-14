#!/usr/bin/env python3
"""Isolated diagnostic: native Wine initialization and one fixed PE map, no PE entry."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
anchor="DECLSPEC_EXPORT void __wine_main( int argc, char *argv[] )"
one(anchor,r'''#ifdef __ANDROID__
static void pf273a_map_probe(void)
{
    static WCHAR path[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\',
                           's','y','s','t','e','m','3','2','\\','n','t','d','l','l','.','d','l','l',0};
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING str;
    SECTION_IMAGE_INFORMATION info;
    void *module = NULL;
    SIZE_T size = 0;
    NTSTATUS status;
    char *name;
    if (!pf262c_data_root || current_machine != IMAGE_FILE_MACHINE_ARM64)
        fatal_error("PF273A invalid diagnostic data root or machine\n");
    fprintf(stderr,"PF273A_VIRTUAL_INIT_BEGIN\n");
    virtual_init();
    fprintf(stderr,"PF273A_VIRTUAL_INIT_OK\n");
    init_environment();
    fprintf(stderr,"PF273A_ENVIRONMENT_INIT_OK\n");
    if (!virtual_alloc_first_teb()) fatal_error("PF273A TEB allocation failed\n");
    signal_init_threading();
    dbg_init();
    fprintf(stderr,"PF273A_TEB_READY\n");
    startup_info_size = server_init_process();
    fprintf(stderr,"PF273A_NATIVE_SERVER_INIT_OK\n");
    virtual_map_user_shared_data();
    init_cpu_info();
    init_files();
    fprintf(stderr,"PF273A_SHARED_DATA_FILES_OK\n");
    load_apiset_dll();
    if (!peb->ApiSetMap) fatal_error("PF273A apiset not mapped\n");
    fprintf(stderr,"PF273A_APISET_READONLY_MAP_OK\n");
    init_unicode_string(&str,path);
    InitializeObjectAttributes(&attr,&str,0,0,NULL);
    if (asprintf(&name,"%s/aarch64-windows/ntdll.dll",pf262c_data_root)<0)
        fatal_error("PF273A path allocation failed\n");
    memset(&info,0,sizeof(info));
    fprintf(stderr,"PF273A_NTDLL_PE_MAP_BEGIN\n");
    status = open_builtin_pe_file(name,&attr,&module,&size,&info,0,0,current_machine,FALSE,0);
    free(name);
    fprintf(stderr,"PF273A_NTDLL_MAP_STATUS=%08x\n",(unsigned int)status);
    if (!NT_SUCCESS(status) || !module || !size || info.Machine!=IMAGE_FILE_MACHINE_ARM64)
        fatal_error("PF273A NTDLL map failed\n");
    if (((IMAGE_DOS_HEADER *)module)->e_magic!=IMAGE_DOS_SIGNATURE)
        fatal_error("PF273A invalid mapped image\n");
    fprintf(stderr,"PF273A_NTDLL_PE_MAP_OK bytes=%lu\n",(unsigned long)size);
    fprintf(stderr,"PF273A_STOP_BEFORE_PE_ENTRY_AND_WINEBOOT\n");
    _exit(0);
}
#endif

'''+anchor)
one("    init_paths();\n    if (!getenv( \"WINELOADERNOEXEC\" )",'''    init_paths();
#ifdef __ANDROID__
    if (argc == 2 && !strcmp(argv[1],"--pf273a-map-check")) pf273a_map_probe();
    fatal_error("PF273A diagnostic library accepts only fixed map check\\n");
#endif
    if (!getenv( "WINELOADERNOEXEC" )''')
p.write_text(s)
p=root/"loader/main.c"
s=p.read_text()
one('path = build_path( dir, "libplayforge_ntdll260.so" );','path = build_path( dir, "libpf273a_ntdll.so" );')
p.write_text(s)
print("PF273A_FIXED_PROBE_SOURCE_READY")
