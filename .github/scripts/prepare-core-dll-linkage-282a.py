#!/usr/bin/env python3
"""Relocate two pinned Wine ARM64 DLLs and check two named IAT bindings; no DLL execution."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
# Reuse the already tested DIR64 snapshot and Wine relocation implementation.
a=s.index("static void pf274a_relocate_probe(")
b=s.index("    exports=get_module_data_dir(module,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);",a)
helper=s[a:b]
helper=helper.replace("static void pf274a_relocate_probe(void *module, SIZE_T size, NTSTATUS map_status)",
                      "static void pf282a_relocate(void *module, SIZE_T size, const char *name)")
helper=helper.replace("    const IMAGE_EXPORT_DIRECTORY *exports;\n","")
helper=helper.replace('    const char *names[]={"LdrInitializeThunk","RtlUserThreadStart","KiUserExceptionDispatcher"};\n',"")
helper=helper.replace('    if (map_status != STATUS_IMAGE_NOT_AT_BASE)\n        fatal_error("PF274A relocated-base test not exercised status=%08x\\n",(unsigned int)map_status);\n',
                      '    pf281a_headers(module,size);\n')
helper=helper.replace("PF274A","PF282A")
helper=helper.replace('    if (!delta || dir.Size<sizeof(IMAGE_BASE_RELOCATION)', '    if (!delta) fatal_error("PF282A expected nonpreferred base\\n");\n    if (dir.Size<sizeof(IMAGE_BASE_RELOCATION)')
helper=helper.replace('        IMAGE_BASE_RELOCATION *rel=(IMAGE_BASE_RELOCATION *)((char *)module+dir.VirtualAddress+pos);',
                      '        IMAGE_BASE_RELOCATION *rel=(IMAGE_BASE_RELOCATION *)((char *)module+dir.VirtualAddress+pos);\n        if (!pf281a_readable(module,size,dir.VirtualAddress+pos,sizeof(*rel))) fatal_error("PF282A unreadable relocation header\\n");')
helper=helper.replace('        entry=(USHORT *)(rel+1);',
                      '        if (!pf281a_readable(module,size,dir.VirtualAddress+pos,rel->SizeOfBlock)) fatal_error("PF282A unreadable relocation block\\n");\n        entry=(USHORT *)(rel+1);')
helper=helper.replace('            memcpy(&old,(char *)module+rva,sizeof(old));',
                      '            if (!pf281a_readable(module,size,rva,sizeof(old))) fatal_error("PF282A unreadable relocation target\\n");\n            memcpy(&old,(char *)module+rva,sizeof(old));')
helper=helper.replace('        memcpy(&value,(char *)module+items[pos].rva,sizeof(value));',
                      '        if (!pf281a_readable(module,size,items[pos].rva,sizeof(value))) fatal_error("PF282A relocation readback unreadable\\n");\n        memcpy(&value,(char *)module+items[pos].rva,sizeof(value));')
assert "map_status" not in helper and "PF282A_DIR64_READBACK_OK" in helper
helper+='    fprintf(stderr,"PF282A_DLL_RELOC_OK %s count=%lu\\n",name,(unsigned long)count);\n}\n\n'
binding=r'''/* Bind only the two named, previously observed imports. No generic loader or call. */
static void pf282a_bind(void *source,SIZE_T source_size,const char *source_name,
                       void *target,SIZE_T target_size,const char *target_name,const char *wanted)
{
    const IMAGE_NT_HEADERS64 *sn=pf281a_headers(source,source_size);
    const IMAGE_NT_HEADERS64 *tn=pf281a_headers(target,target_size);
    IMAGE_DATA_DIRECTORY imports=sn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY iat=sn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    IMAGE_DATA_DIRECTORY exports=tn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *exp;
    SIZE_T i,j;
    if(imports.Size<sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
       !pf281a_readable(source,source_size,imports.VirtualAddress,imports.Size) ||
       exports.Size<sizeof(*exp) ||
       !pf281a_readable(target,target_size,exports.VirtualAddress,exports.Size))
        fatal_error("PF282A invalid directory range\n");
    exp=(const IMAGE_EXPORT_DIRECTORY *)((const char *)target+exports.VirtualAddress);
    for(i=0;i<imports.Size/sizeof(IMAGE_IMPORT_DESCRIPTOR);i++)
    {
        const IMAGE_IMPORT_DESCRIPTOR *d=(const IMAGE_IMPORT_DESCRIPTOR *)((const char *)source+imports.VirtualAddress)+i;
        const char *dll;
        if(!d->Name) break;
        dll=pf281a_string(source,source_size,d->Name);
        if(!dll) fatal_error("PF282A invalid dependency name\n");
        if(strcasecmp(dll,target_name)) continue;
        if(!d->OriginalFirstThunk || !d->FirstThunk) fatal_error("PF282A missing separate thunk tables\n");
        for(j=0;j<4096;j++)
        {
            ULONGLONG value,previous,readback;
            SIZE_T lookup=(SIZE_T)d->OriginalFirstThunk+j*8,slot=(SIZE_T)d->FirstThunk+j*8;
            ULONG_PTR addr,fn;
            const char *symbol;
            BOOL was_readonly;
            void *protect_addr;
            SIZE_T protect_size;
            ULONG old_prot,ignored;
            NTSTATUS status;
            if(!pf281a_readable(source,source_size,lookup,8) ||
               !pf281a_readable(source,source_size,slot,8)) fatal_error("PF282A invalid thunk range\n");
            memcpy(&value,(char *)source+lookup,8);
            if(!value) break;
            if(value>>63) continue;
            if(value>source_size || source_size-value<3) fatal_error("PF282A invalid symbol RVA\n");
            symbol=pf281a_string(source,source_size,(SIZE_T)value+2);
            if(!symbol) fatal_error("PF282A invalid import symbol\n");
            if(strcmp(symbol,wanted)) continue;
            if(iat.Size && (iat.Size<8 || slot<iat.VirtualAddress || slot-iat.VirtualAddress>iat.Size-8))
                fatal_error("PF282A slot outside IAT directory\n");
            fn=(ULONG_PTR)find_named_export(target,exp,wanted);
            if(fn<(ULONG_PTR)target || fn-(ULONG_PTR)target>=target_size || (fn&3) ||
               !pf279a_range_permissions(fn,4,"r-x") ||
               (fn-(ULONG_PTR)target>=exports.VirtualAddress &&
                fn-(ULONG_PTR)target-exports.VirtualAddress<exports.Size))
                fatal_error("PF282A invalid direct export\n");
            addr=(ULONG_PTR)source+slot;
            if(addr&7) fatal_error("PF282A unaligned IAT slot\n");
            was_readonly=pf279a_range_permissions(addr,8,"r--");
            if(!was_readonly && !pf279a_range_permissions(addr,8,"rw-"))
                fatal_error("PF282A IAT not non-executable data\n");
            memcpy(&previous,(void *)addr,8);
            if(previous!=value) fatal_error("PF282A unexpected initial IAT value\n");
            if(was_readonly)
            {
                protect_addr=(void *)addr;
                protect_size=8;
                status=NtProtectVirtualMemory(NtCurrentProcess(),&protect_addr,&protect_size,PAGE_READWRITE,&old_prot);
                if(status) fatal_error("PF282A IAT protect failed %08x\n",(unsigned int)status);
            }
            if(!pf279a_range_permissions(addr,8,"rw-")) fatal_error("PF282A IAT not RW NX\n");
            memcpy((void *)addr,&fn,8);
            memcpy(&readback,(void *)addr,8);
            if(readback!=fn) fatal_error("PF282A IAT readback failed\n");
            if(was_readonly)
            {
                status=NtProtectVirtualMemory(NtCurrentProcess(),&protect_addr,&protect_size,old_prot,&ignored);
                if(status) fatal_error("PF282A IAT restore failed %08x\n",(unsigned int)status);
            }
            if(!pf279a_range_permissions(addr,8,was_readonly?"r--":"rw-"))
                fatal_error("PF282A IAT permissions changed\n");
            memcpy(&readback,(void *)addr,8);
            if(readback!=fn) fatal_error("PF282A final IAT readback failed\n");
            fprintf(stderr,"PF282A_IAT_BIND_OK %s -> %s!%s\n",source_name,target_name,wanted);
            fprintf(stderr,"PF282A_IAT_NX_PERMISSIONS_OK %s\n",source_name);
            return;
        }
    }
    fatal_error("PF282A fixed import not found %s -> %s!%s\n",source_name,target_name,wanted);
}

'''
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
one(anchor,helper+binding+anchor)
anchor='    fprintf(stderr,"PF281A_DLL_ENTRY_NOT_CALLED_IAT_NOT_WRITTEN\\n");'
one(anchor,anchor+r'''
    pf282a_relocate(base,basesize,"kernelbase.dll");
    pf282a_relocate(k32,k32size,"kernel32.dll");
    pf282a_bind(base,basesize,"kernelbase.dll",ntdll,ntdll_size,"ntdll.dll","ApiSetQueryApiSetPresenceEx");
    pf282a_bind(k32,k32size,"kernel32.dll",base,basesize,"kernelbase.dll","ActivateActCtx");
    fprintf(stderr,"PF282A_FIXED_CORE_IAT_OK count=2\n");
    fprintf(stderr,"PF282A_DLL_ENTRY_NOT_CALLED\n");''')
p.write_text(s)
print("PF282A_SOURCE_READY")
