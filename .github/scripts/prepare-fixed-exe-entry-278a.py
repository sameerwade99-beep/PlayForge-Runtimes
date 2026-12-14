#!/usr/bin/env python3
"""Map and call the entry of one packaged, import-free ARM64 diagnostic EXE.
This is not normal Windows process startup. No policy changes or arbitrary inputs."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static void pf278a_exe_probe(void)
{
    static WCHAR path[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\',
                           's','y','s','t','e','m','3','2','\\','p','f','2','7','8','a','.','e','x','e',0};
    static const ULONG expected_code[]={0x52800260,0x528002e1,0x0b010000,0xd65f03c0};
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING str;
    HANDLE mapping;
    NTSTATUS status;
    void *module=NULL;
    SIZE_T size=0, off;
    IMAGE_NT_HEADERS64 *nt;
    ULONG_PTR entry,x18_before,x18_after;
    ULONG (WINAPI *entry_func)(void);
    ULONG result;
    char *name,line[1024],perms[5];
    FILE *maps;
    unsigned long start,end;
    BOOL rx=FALSE;
    if (asprintf(&name,"%s/aarch64-windows/pf278a.exe",pf262c_data_root)<0)
        fatal_error("PF278A path allocation failed\n");
    init_unicode_string(&str,path);
    InitializeObjectAttributes(&attr,&str,0,0,NULL);
    fprintf(stderr,"PF278A_EXE_MAP_BEGIN\n");
    status=open_dll_file(name,&attr,&mapping);
    free(name);
    if(status) fatal_error("PF278A section open failed %08x\n",(unsigned int)status);
    status=NtMapViewOfSection(mapping,NtCurrentProcess(),&module,0,0,NULL,&size,ViewShare,0,PAGE_EXECUTE_READ);
    NtClose(mapping);
    fprintf(stderr,"PF278A_EXE_MAP_STATUS=%08x\n",(unsigned int)status);
    if((status!=STATUS_SUCCESS && status!=STATUS_IMAGE_NOT_AT_BASE) || !module || size<4096) fatal_error("PF278A fixed image mapping not verified\n");
    if(((IMAGE_DOS_HEADER *)module)->e_magic!=IMAGE_DOS_SIGNATURE)
        fatal_error("PF278A missing DOS header\n");
    off=((IMAGE_DOS_HEADER *)module)->e_lfanew;
    if(off<64 || off>size-sizeof(*nt)) fatal_error("PF278A invalid NT header offset\n");
    nt=(IMAGE_NT_HEADERS64 *)((char *)module+off);
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       (nt->FileHeader.Characteristics&IMAGE_FILE_DLL) ||
       nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       (nt->FileHeader.Characteristics&IMAGE_FILE_RELOCS_STRIPPED) ||
       (nt->OptionalHeader.DllCharacteristics&0x140)!=0x140 ||
       nt->OptionalHeader.SizeOfImage>size || nt->OptionalHeader.NumberOfRvaAndSizes<16 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size ||
       nt->OptionalHeader.AddressOfEntryPoint<nt->OptionalHeader.SizeOfHeaders ||
       nt->OptionalHeader.AddressOfEntryPoint>size-sizeof(expected_code))
        fatal_error("PF278A unexpected fixed EXE metadata\n");
    entry=(ULONG_PTR)module+nt->OptionalHeader.AddressOfEntryPoint;
    if(entry&3) fatal_error("PF278A unaligned entry\n");
    fprintf(stderr,"PF278A_FIXED_EXE_HEADERS_OK_NO_IMPORTS\n");
    if(!(maps=fopen("/proc/self/maps","r"))) fatal_error("PF278A cannot inspect permissions\n");
    while(fgets(line,sizeof(line),maps))
    {
        if(sscanf(line,"%lx-%lx %4s",&start,&end,perms)!=3) continue;
        if(entry>=start && entry<end && end-entry>=sizeof(expected_code))
        {
            rx=perms[0]=='r' && perms[1]=='-' && perms[2]=='x';
            break;
        }
    }
    fclose(maps);
    if(!rx || memcmp((void *)entry,expected_code,sizeof(expected_code)))
        fatal_error("PF278A entry bytes or existing RX permissions not verified\n");
    fprintf(stderr,"PF278A_EXE_ENTRY_RX_AND_BYTES_OK\n");
    fprintf(stderr,"PF278A_POSITION_INDEPENDENT_ENTRY_VERIFIED\n");
    entry_func=(void *)entry;
    fprintf(stderr,"PF278A_FIXED_EXE_ENTRY_BEGIN\n");
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=entry_func();
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    fprintf(stderr,"PF278A_EXE_ENTRY_RESULT=%u EXPECTED=42\n",(unsigned int)result);
    if(result!=42 || x18_before!=x18_after) fatal_error("PF278A entry result or host ABI mismatch\n");
    fprintf(stderr,"PF278A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF278A_FIXED_EXE_ENTRY_OK\n");
}

'''+anchor)
anchor="    pf277a_query_probe(module,size);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf278a_exe_probe();")
s=s.replace("PF273A_STOP_BEFORE_PE_ENTRY_AND_WINEBOOT","PF278A_STOP_BEFORE_NORMAL_PROCESS_START_AND_WINEBOOT")
p.write_text(s)
print("PF278A_SOURCE_READY")
