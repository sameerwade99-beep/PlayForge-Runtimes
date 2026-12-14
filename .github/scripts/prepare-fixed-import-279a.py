#!/usr/bin/env python3
"""Fixed single-import diagnostic, not a general Windows loader."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static BOOL pf279a_range_permissions(ULONG_PTR addr,SIZE_T bytes,const char *want)
{
    FILE *maps;
    char line[1024],perms[5];
    unsigned long start,end;
    BOOL ok=FALSE;
    if(!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while(fgets(line,sizeof(line),maps))
    {
        if(sscanf(line,"%lx-%lx %4s",&start,&end,perms)!=3) continue;
        if(addr>=start && addr<end && bytes<=end-addr)
        {
            ok=!memcmp(perms,want,3);
            break;
        }
    }
    fclose(maps);
    return ok;
}

static void pf279a_import_probe(void *ntdll,SIZE_T ntdll_size)
{
    static WCHAR path[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\',
                           's','y','s','t','e','m','3','2','\\','p','f','2','7','9','a','.','e','x','e',0};
    static const ULONG code[]={0xa9bf7bfd,0xb0000000,0x91000000,0xb0000001,0x91002021,0xd2800102,
                               0xb0000009,0xf9402529,0xd63f0120,0x11009c00,0xa8c17bfd,0xd65f03c0};
    static const BYTE data[]={1,2,3,4,5,6,7,8,1,2,3,9,5,6,7,8};
    static const ULONG descriptors[]={0x2038,0,0,0x206c,0x2048,0,0,0,0,0};
    static const ULONGLONG thunks[]={0x2058,0};
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING str;
    HANDLE mapping;
    NTSTATUS status;
    void *module=NULL;
    SIZE_T size=0,off;
    IMAGE_NT_HEADERS64 *nt;
    const IMAGE_EXPORT_DIRECTORY *exports;
    ULONG_PTR base,entry,slot,target,check,x18_before,x18_after;
    ULONG (WINAPI *entry_func)(void);
    ULONG result;
    char *name;
    BYTE *img;
    if(asprintf(&name,"%s/aarch64-windows/pf279a.exe",pf262c_data_root)<0)
        fatal_error("PF279A path allocation failed\n");
    init_unicode_string(&str,path);
    InitializeObjectAttributes(&attr,&str,0,0,NULL);
    fprintf(stderr,"PF279A_EXE_MAP_BEGIN\n");
    status=open_dll_file(name,&attr,&mapping);
    free(name);
    if(status) fatal_error("PF279A open failed %08x\n",(unsigned int)status);
    status=NtMapViewOfSection(mapping,NtCurrentProcess(),&module,0,0,NULL,&size,ViewShare,0,PAGE_EXECUTE_READ);
    NtClose(mapping);
    fprintf(stderr,"PF279A_EXE_MAP_STATUS=%08x\n",(unsigned int)status);
    if((status!=STATUS_SUCCESS && status!=STATUS_IMAGE_NOT_AT_BASE) || !module || size<0x3000)
        fatal_error("PF279A mapping failed\n");
    img=module;
    base=(ULONG_PTR)module;
    if(!pf279a_range_permissions(base,0x400,"r--") ||
       !pf279a_range_permissions(base+0x1000,sizeof(code),"r-x") ||
       !pf279a_range_permissions(base+0x2000,0x76,"rw-"))
        fatal_error("PF279A existing image permissions not verified\n");
    if(((IMAGE_DOS_HEADER *)module)->e_magic!=IMAGE_DOS_SIGNATURE) fatal_error("PF279A DOS header\n");
    off=((IMAGE_DOS_HEADER *)module)->e_lfanew;
    if(off<64 || off>0x400-sizeof(*nt)) fatal_error("PF279A NT header offset\n");
    nt=(IMAGE_NT_HEADERS64 *)(img+off);
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt->FileHeader.Characteristics!=0x22 || nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       (nt->OptionalHeader.DllCharacteristics&0x140)!=0x140 ||
       nt->OptionalHeader.SizeOfImage!=0x3000 || nt->OptionalHeader.NumberOfRvaAndSizes<16 ||
       nt->OptionalHeader.AddressOfEntryPoint!=0x1000 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress!=0x2010 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size!=40 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress!=0x2048 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size!=16 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size)
        fatal_error("PF279A unexpected fixture metadata\n");
    if(memcmp(img+0x1000,code,sizeof(code)) || memcmp(img+0x2000,data,sizeof(data)) ||
       memcmp(img+0x2010,descriptors,sizeof(descriptors)) ||
       memcmp(img+0x2038,thunks,sizeof(thunks)) || memcmp(img+0x2048,thunks,sizeof(thunks)) ||
       memcmp(img+0x205a,"RtlCompareMemory",17) || memcmp(img+0x206c,"ntdll.dll",10))
        fatal_error("PF279A unexpected exact import layout\n");
    fprintf(stderr,"PF279A_FIXED_IMPORT_TABLE_OK count=1\n");
    exports=get_module_data_dir(ntdll,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if(!exports) fatal_error("PF279A missing NTDLL exports\n");
    target=find_named_export(ntdll,exports,"RtlCompareMemory");
    if(target<(ULONG_PTR)ntdll || target-(ULONG_PTR)ntdll>=ntdll_size ||
       (target&3) || !pf279a_range_permissions(target,4,"r-x"))
        fatal_error("PF279A invalid fixed import target\n");
    slot=base+0x2048;
    if(!pf276a_writable_data(slot)) fatal_error("PF279A IAT not existing RW NX data\n");
    fprintf(stderr,"PF279A_IAT_RW_NX_OK\n");
    memcpy((void *)slot,&target,sizeof(target));
    memcpy(&check,(void *)slot,sizeof(check));
    if(check!=target || !pf279a_range_permissions(slot,8,"rw-"))
        fatal_error("PF279A IAT readback failed\n");
    fprintf(stderr,"PF279A_IAT_BIND_READBACK_OK RtlCompareMemory\n");
    entry=base+0x1000;
    entry_func=(void *)entry;
    fprintf(stderr,"PF279A_FIXED_IMPORTED_EXE_ENTRY_BEGIN\n");
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=entry_func();
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    fprintf(stderr,"PF279A_IMPORTED_EXE_RESULT=%u EXPECTED=42\n",(unsigned int)result);
    if(result!=42 || x18_before!=x18_after) fatal_error("PF279A result or ABI mismatch\n");
    fprintf(stderr,"PF279A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF279A_FIXED_IMPORTED_EXE_OK\n");
}

'''+anchor)
anchor="    pf278a_exe_probe();"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf279a_import_probe(module,size);")
p.write_text(s)
print("PF279A_SOURCE_READY")
