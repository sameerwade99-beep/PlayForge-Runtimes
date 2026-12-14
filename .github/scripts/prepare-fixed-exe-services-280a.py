#!/usr/bin/env python3
"""Fixed two-import EXE diagnostic; reuse the previously verified one-service bridge."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static void pf280a_services_probe(void *ntdll,SIZE_T ntdll_size)
{
    static WCHAR path[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\',
                           's','y','s','t','e','m','3','2','\\','p','f','2','8','0','a','.','e','x','e',0};
    static const ULONG code[]={0xa9be7bfd,0xa90153f3,0xaa0003f3,0xaa0103f4,0xb0000000,0x91000000,
        0xb0000001,0x91002021,0xd2800102,0xb0000009,0xf9402d29,0xd63f0120,0xf1000c1f,0x540001e1,
        0x92800000,0x52800001,0xaa1303e2,0x52800603,0xaa1403e4,0xb0000009,0xf9402929,0xd63f0120,
        0x350000c0,0xb9400289,0x7100c13f,0x54000061,0x52800540,0x14000002,0x52800000,0xa94153f3,
        0xa8c27bfd,0xd65f03c0};
    static const BYTE data[]={1,2,3,4,5,6,7,8,1,2,3,9,5,6,7,8};
    static const ULONG descriptors[]={0x2038,0,0,0x2098,0x2050,0,0,0,0,0};
    static const ULONGLONG thunks[]={0x2068,0x2084,0};
    static const char *names[]={"NtQueryInformationProcess","RtlCompareMemory"};
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING str;
    HANDLE mapping;
    NTSTATUS status;
    void *module=NULL;
    SIZE_T size=0,off;
    IMAGE_NT_HEADERS64 *nt;
    const IMAGE_EXPORT_DIRECTORY *exports;
    ULONG_PTR base,target[2],readback,slot,original,bridge,x18_before,x18_after;
    ULONG len=0,result,i,words[6];
    PROCESS_BASIC_INFORMATION info;
    ULONG (WINAPI *entry_func)(PROCESS_BASIC_INFORMATION *,ULONG *);
    char *name;
    BYTE *img;
    if(asprintf(&name,"%s/aarch64-windows/pf280a.exe",pf262c_data_root)<0)
        fatal_error("PF280A path allocation failed\n");
    init_unicode_string(&str,path);
    InitializeObjectAttributes(&attr,&str,0,0,NULL);
    fprintf(stderr,"PF280A_EXE_MAP_BEGIN\n");
    status=open_dll_file(name,&attr,&mapping);
    free(name);
    if(status) fatal_error("PF280A open failed %08x\n",(unsigned int)status);
    status=NtMapViewOfSection(mapping,NtCurrentProcess(),&module,0,0,NULL,&size,ViewShare,0,PAGE_EXECUTE_READ);
    NtClose(mapping);
    fprintf(stderr,"PF280A_EXE_MAP_STATUS=%08x\n",(unsigned int)status);
    if((status!=STATUS_SUCCESS && status!=STATUS_IMAGE_NOT_AT_BASE) || !module || size<0x3000)
        fatal_error("PF280A mapping failed\n");
    img=module;
    base=(ULONG_PTR)module;
    if(!pf279a_range_permissions(base,0x400,"r--") ||
       !pf279a_range_permissions(base+0x1000,sizeof(code),"r-x") ||
       !pf279a_range_permissions(base+0x2000,0xa2,"rw-"))
        fatal_error("PF280A existing image permissions not verified\n");
    if(((IMAGE_DOS_HEADER *)module)->e_magic!=IMAGE_DOS_SIGNATURE) fatal_error("PF280A DOS header\n");
    off=((IMAGE_DOS_HEADER *)module)->e_lfanew;
    if(off<64 || off>0x400-sizeof(*nt)) fatal_error("PF280A NT header offset\n");
    nt=(IMAGE_NT_HEADERS64 *)(img+off);
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt->FileHeader.Characteristics!=0x22 || nt->FileHeader.NumberOfSections!=2 ||
       nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       (nt->OptionalHeader.DllCharacteristics&0x140)!=0x140 ||
       nt->OptionalHeader.SizeOfImage!=0x3000 || nt->OptionalHeader.NumberOfRvaAndSizes<16 ||
       nt->OptionalHeader.AddressOfEntryPoint!=0x1000 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress!=0x2010 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size!=40 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress!=0x2050 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size!=24 ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size ||
       nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size)
        fatal_error("PF280A unexpected fixture metadata\n");
    if(memcmp(img+0x1000,code,sizeof(code)) || memcmp(img+0x2000,data,sizeof(data)) ||
       memcmp(img+0x2010,descriptors,sizeof(descriptors)) ||
       memcmp(img+0x2038,thunks,sizeof(thunks)) || memcmp(img+0x2050,thunks,sizeof(thunks)) ||
       memcmp(img+0x206a,names[0],strlen(names[0])+1) ||
       memcmp(img+0x2086,names[1],strlen(names[1])+1) || memcmp(img+0x2098,"ntdll.dll",10))
        fatal_error("PF280A unexpected exact import layout\n");
    fprintf(stderr,"PF280A_FIXED_IMPORT_TABLE_OK count=2\n");
    exports=get_module_data_dir(ntdll,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if(!exports) fatal_error("PF280A missing NTDLL exports\n");
    for(i=0;i<2;i++)
    {
        target[i]=find_named_export(ntdll,exports,names[i]);
        if(target[i]<(ULONG_PTR)ntdll || target[i]-(ULONG_PTR)ntdll>=ntdll_size ||
           (target[i]&3) || !pf279a_range_permissions(target[i],i?4:24,"r-x"))
            fatal_error("PF280A invalid fixed import target\n");
    }
    slot=find_named_export(ntdll,exports,"__wine_syscall_dispatcher");
    if(slot<(ULONG_PTR)ntdll || slot-(ULONG_PTR)ntdll>=ntdll_size ||
       !pf276a_writable_data(slot)) fatal_error("PF280A dispatcher slot invalid\n");
    memcpy(&original,(void *)slot,sizeof(original));
    memcpy(words,(void *)target[0],sizeof(words));
    if(original!=(ULONG_PTR)__wine_syscall_dispatcher ||
       words[0]!=0xd2800328 || words[1]!=0xaa1e03e9 ||
       KeServiceDescriptorTable[0].ServiceLimit<=0x19 ||
       KeServiceDescriptorTable[0].ServiceTable[0x19]!=(ULONG_PTR)NtQueryInformationProcess)
        fatal_error("PF280A verified service changed\n");
    if(!pf279a_range_permissions(base+0x2050,24,"rw-")) fatal_error("PF280A IAT not RW NX\n");
    memcpy(img+0x2050,target,sizeof(target));
    if(memcmp(img+0x2050,target,sizeof(target)) || memcmp(img+0x2060,&thunks[2],8))
        fatal_error("PF280A IAT readback failed\n");
    fprintf(stderr,"PF280A_IAT_BIND_READBACK_OK count=2\n");
    memset(&info,0,sizeof(info));
    pf277a_info=&info;
    pf277a_len=&len;
    pf277a_hits=0;
    bridge=(ULONG_PTR)pf277a_fixed_bridge;
    entry_func=(void *)(base+0x1000);
    fprintf(stderr,"PF280A_FIXED_EXE_SERVICE_BEGIN\n");
    memcpy((void *)slot,&bridge,sizeof(bridge));
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=entry_func(&info,&len);
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    memcpy((void *)slot,&original,sizeof(original));
    memcpy(&readback,(void *)slot,sizeof(readback));
    pf277a_info=NULL;
    pf277a_len=NULL;
    if(readback!=original) fatal_error("PF280A dispatcher restoration failed\n");
    fprintf(stderr,"PF280A_ORIGINAL_DISPATCHER_RESTORED\n");
    if(x18_before!=x18_after) fatal_error("PF280A host ABI mismatch\n");
    fprintf(stderr,"PF280A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF280A_EXE_RESULT=%u EXPECTED=42 length=%u hits=%u\n",
            (unsigned int)result,(unsigned int)len,pf277a_hits);
    if(result!=42 || len!=sizeof(info) || pf277a_hits!=1 || !info.UniqueProcessId ||
       info.UniqueProcessId!=(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess)
        fatal_error("PF280A result or process identity mismatch\n");
    fprintf(stderr,"PF280A_PROCESS_ID_MATCH_OK\n");
    fprintf(stderr,"PF280A_FIXED_EXE_SERVICES_OK\n");
}

'''+anchor)
anchor="    pf279a_import_probe(module,size);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf280a_services_probe(module,size);")
p.write_text(s)
print("PF280A_SOURCE_READY")
