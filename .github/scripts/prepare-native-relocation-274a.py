#!/usr/bin/env python3
"""Fixed PE relocation diagnostic, preserving kernel permission checks."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/virtual.c"
s=p.read_text()
a=s.index("NTSTATUS virtual_relocate_module( void *module )")
b=s.index("/* set some initial values",a)
part=s[a:b]
def one(t,a,b):
    assert t.count(a)==1,(a,t.count(a))
    return t.replace(a,b)
part=one(part,"    ULONG_PTR image_base;\n","    ULONG_PTR image_base;\n    NTSTATUS pf274a_status;\n")
part=one(part,"        NtProtectVirtualMemory( NtCurrentProcess(), &addr, &size, PAGE_READWRITE, &protect_old[i] );",r'''        if (!size) continue;
        pf274a_status = NtProtectVirtualMemory( NtCurrentProcess(), &addr, &size, PAGE_READWRITE, &protect_old[i] );
        if (pf274a_status)
        {
            fprintf(stderr,"PF274A_RELOC_PROTECT_FAILED section=%.8s status=%08x\n",sec[i].Name,(unsigned int)pf274a_status);
            free(protect_old);
            return pf274a_status;
        }''')
part=one(part,"        NtProtectVirtualMemory( NtCurrentProcess(), &addr, &size, protect_old[i], &protect_old[i] );",r'''        if (!size) continue;
        pf274a_status = NtProtectVirtualMemory( NtCurrentProcess(), &addr, &size, protect_old[i], &protect_old[i] );
        if (pf274a_status)
        {
            fprintf(stderr,"PF274A_RELOC_RESTORE_FAILED section=%.8s status=%08x\n",sec[i].Name,(unsigned int)pf274a_status);
            free(protect_old);
            return pf274a_status;
        }''')
part=one(part,"    free( protect_old );\n    return STATUS_SUCCESS;",r'''    free( protect_old );
    if (!rel) return STATUS_INVALID_IMAGE_FORMAT;
    fprintf(stderr,"PF274A_RELOC_PROTECTIONS_RESTORED\n");
    return STATUS_SUCCESS;''')
p.write_text(s[:a]+part+s[b:])
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
s=one(s,anchor,r'''/* Validate relocations of the one verified ARM64 image, without calling PE code. */
static void pf274a_relocate_probe(void *module, SIZE_T size, NTSTATUS map_status)
{
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_DATA_DIRECTORY dir;
    SIZE_T off, count=0, pos;
    ULONGLONG delta;
    struct pf274a_item { SIZE_T rva; ULONGLONG expected; } *items;
    NTSTATUS status;
    const IMAGE_EXPORT_DIRECTORY *exports;
    const char *names[]={"LdrInitializeThunk","RtlUserThreadStart","KiUserExceptionDispatcher"};
    if (map_status != STATUS_IMAGE_NOT_AT_BASE)
        fatal_error("PF274A relocated-base test not exercised status=%08x\n",(unsigned int)map_status);
    off=((IMAGE_DOS_HEADER *)module)->e_lfanew;
    if (size<sizeof(*nt) || off>size-sizeof(*nt)) fatal_error("PF274A invalid PE header\n");
    nt=(IMAGE_NT_HEADERS64 *)((char *)module+off);
    if (nt->Signature!=IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.SizeOfImage>size || nt->OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_BASERELOC)
        fatal_error("PF274A invalid PE image\n");
    delta=(ULONGLONG)(ULONG_PTR)module-nt->OptionalHeader.ImageBase;
    dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!delta || dir.Size<sizeof(IMAGE_BASE_RELOCATION) || dir.Size>size || dir.VirtualAddress>size-dir.Size)
        fatal_error("PF274A missing or invalid relocation directory\n");
    if (!(items=calloc(dir.Size/sizeof(USHORT),sizeof(*items))))
        fatal_error("PF274A relocation snapshot allocation failed\n");
    for(pos=0;pos<dir.Size;)
    {
        IMAGE_BASE_RELOCATION *rel=(IMAGE_BASE_RELOCATION *)((char *)module+dir.VirtualAddress+pos);
        USHORT *entry;
        SIZE_T n,i;
        if (dir.Size-pos<sizeof(*rel) || rel->SizeOfBlock<sizeof(*rel) ||
            rel->SizeOfBlock>dir.Size-pos || (rel->SizeOfBlock-sizeof(*rel))%sizeof(USHORT))
            fatal_error("PF274A invalid relocation block\n");
        entry=(USHORT *)(rel+1);
        n=(rel->SizeOfBlock-sizeof(*rel))/sizeof(USHORT);
        for(i=0;i<n;i++)
        {
            ULONGLONG old,rva=(ULONGLONG)rel->VirtualAddress+(entry[i]&0xfff);
            if (!(entry[i]>>12)) continue;
            if ((entry[i]>>12)!=IMAGE_REL_BASED_DIR64 || rva>size-sizeof(old))
                fatal_error("PF274A unsupported relocation entry\n");
            memcpy(&old,(char *)module+rva,sizeof(old));
            items[count].rva=(SIZE_T)rva;
            items[count++].expected=old+delta;
        }
        pos+=rel->SizeOfBlock;
    }
    if (!count) fatal_error("PF274A no DIR64 relocation to verify\n");
    fprintf(stderr,"PF274A_RELOC_BEGIN count=%lu\n",(unsigned long)count);
    status=virtual_relocate_module(module);
    fprintf(stderr,"PF274A_RELOC_STATUS=%08x\n",(unsigned int)status);
    if (status) fatal_error("PF274A relocation stopped; no retry\n");
    for(pos=0;pos<count;pos++)
    {
        ULONGLONG value;
        memcpy(&value,(char *)module+items[pos].rva,sizeof(value));
        if (value!=items[pos].expected) fatal_error("PF274A relocation readback mismatch\n");
    }
    free(items);
    fprintf(stderr,"PF274A_DIR64_READBACK_OK count=%lu\n",(unsigned long)count);
    exports=get_module_data_dir(module,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if (!exports) fatal_error("PF274A missing export directory\n");
    for(pos=0;pos<sizeof(names)/sizeof(names[0]);pos++)
    {
        ULONG_PTR addr=(ULONG_PTR)find_named_export(module,exports,names[pos]);
        if (addr<(ULONG_PTR)module || addr-(ULONG_PTR)module>=size)
            fatal_error("PF274A export lookup failed: %s\n",names[pos]);
        fprintf(stderr,"PF274A_EXPORT_FOUND %s\n",names[pos]);
    }
    fprintf(stderr,"PF274A_EXPORT_LOOKUP_OK_NOT_CALLED\n");
}

'''+anchor)
s=one(s,'    fprintf(stderr,"PF273A_STOP_BEFORE_PE_ENTRY_AND_WINEBOOT\\n");','    pf274a_relocate_probe(module,size,status);\n    fprintf(stderr,"PF273A_STOP_BEFORE_PE_ENTRY_AND_WINEBOOT\\n");')
p.write_text(s)
print("PF274A_SOURCE_READY")
