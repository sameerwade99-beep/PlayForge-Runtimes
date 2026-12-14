#!/usr/bin/env python3
"""Map the two packaged ARM64 core DLLs; verify dependency targets without executing them."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''/* Fixed packaged modules only. This is a read-only dependency proof, not DLL initialization. */
static BOOL pf281a_readable(const void *module,SIZE_T size,SIZE_T off,SIZE_T bytes)
{
    FILE *maps;
    char line[1024],perm[5];
    unsigned long lo,hi;
    ULONG_PTR addr;
    BOOL ok=FALSE;
    if(!bytes || off>size || bytes>size-off) return FALSE;
    addr=(ULONG_PTR)module+off;
    if(!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while(fgets(line,sizeof(line),maps))
    {
        if(sscanf(line,"%lx-%lx %4s",&lo,&hi,perm)!=3) continue;
        if(addr>=lo && addr<hi && bytes<=hi-addr && perm[0]=='r')
        {
            ok=TRUE;
            break;
        }
    }
    fclose(maps);
    return ok;
}

static const char *pf281a_string(const void *module,SIZE_T size,SIZE_T off)
{
    SIZE_T i;
    const char *p=(const char *)module+off;
    for(i=0;i<256;i++)
    {
        if(!pf281a_readable(module,size,off+i,1)) return NULL;
        if(!p[i]) return i?p:NULL;
        if((unsigned char)p[i]<32 || (unsigned char)p[i]>126) return NULL;
    }
    return NULL;
}

static const IMAGE_NT_HEADERS64 *pf281a_headers(const void *module,SIZE_T size)
{
    SIZE_T off;
    const IMAGE_NT_HEADERS64 *nt;
    if(!pf281a_readable(module,size,0,sizeof(IMAGE_DOS_HEADER)) ||
       ((const IMAGE_DOS_HEADER *)module)->e_magic!=IMAGE_DOS_SIGNATURE)
        fatal_error("PF281A invalid DOS header\n");
    off=((const IMAGE_DOS_HEADER *)module)->e_lfanew;
    if(off<64 || !pf281a_readable(module,size,off,sizeof(*nt)))
        fatal_error("PF281A invalid NT header range\n");
    nt=(const IMAGE_NT_HEADERS64 *)((const char *)module+off);
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       !(nt->FileHeader.Characteristics&IMAGE_FILE_DLL) ||
       nt->OptionalHeader.SizeOfImage>size || nt->OptionalHeader.NumberOfRvaAndSizes<16)
        fatal_error("PF281A invalid ARM64 DLL header\n");
    return nt;
}

static void *pf281a_map_dll(const char *file,const WCHAR *path,SIZE_T *size)
{
    OBJECT_ATTRIBUTES attr;
    UNICODE_STRING str;
    HANDLE mapping;
    NTSTATUS status;
    void *module=NULL;
    char *name;
    if(asprintf(&name,"%s/aarch64-windows/%s",pf262c_data_root,file)<0)
        fatal_error("PF281A path allocation failed\n");
    init_unicode_string(&str,path);
    InitializeObjectAttributes(&attr,&str,0,0,NULL);
    status=open_dll_file(name,&attr,&mapping);
    free(name);
    if(status) fatal_error("PF281A open %s status=%08x\n",file,(unsigned int)status);
    *size=0;
    status=NtMapViewOfSection(mapping,NtCurrentProcess(),&module,0,0,NULL,size,ViewShare,0,PAGE_EXECUTE_READ);
    NtClose(mapping);
    fprintf(stderr,"PF281A_MAP %s status=%08x\n",file,(unsigned int)status);
    if((status!=STATUS_SUCCESS && status!=STATUS_IMAGE_NOT_AT_BASE) || !module || !*size)
        fatal_error("PF281A map failed %s\n",file);
    pf281a_headers(module,*size);
    fprintf(stderr,"PF281A_CORE_DLL_MAP_OK %s\n",file);
    return module;
}

static void pf281a_dependency(void *source,SIZE_T source_size,const char *source_name,
                            void *target,SIZE_T target_size,const char *target_name)
{
    const IMAGE_NT_HEADERS64 *sn=pf281a_headers(source,source_size);
    const IMAGE_NT_HEADERS64 *tn=pf281a_headers(target,target_size);
    IMAGE_DATA_DIRECTORY imports=sn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY exports=tn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *exp;
    SIZE_T i,j;
    if(imports.Size<sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
       !pf281a_readable(source,source_size,imports.VirtualAddress,imports.Size) ||
       exports.Size<sizeof(*exp) || !pf281a_readable(target,target_size,exports.VirtualAddress,exports.Size))
        fatal_error("PF281A invalid directory range\n");
    exp=(const IMAGE_EXPORT_DIRECTORY *)((const char *)target+exports.VirtualAddress);
    if(!exp->NumberOfNames || !exp->NumberOfFunctions ||
       exp->NumberOfNames>65536 || exp->NumberOfFunctions>65536 ||
       !pf281a_readable(target,target_size,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(ULONG)) ||
       !pf281a_readable(target,target_size,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(USHORT)) ||
       !pf281a_readable(target,target_size,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(ULONG)))
        fatal_error("PF281A invalid export tables\n");
    for(i=0;i<imports.Size/sizeof(IMAGE_IMPORT_DESCRIPTOR);i++)
    {
        const IMAGE_IMPORT_DESCRIPTOR *d=(const IMAGE_IMPORT_DESCRIPTOR *)((const char *)source+imports.VirtualAddress)+i;
        const char *dll;
        SIZE_T thunk;
        if(!d->Name) break;
        dll=pf281a_string(source,source_size,d->Name);
        if(!dll) fatal_error("PF281A invalid import name\n");
        if(strcasecmp(dll,target_name)) continue;
        thunk=d->OriginalFirstThunk?d->OriginalFirstThunk:d->FirstThunk;
        if(!thunk) fatal_error("PF281A missing import thunk\n");
        for(j=0;j<4096;j++)
        {
            ULONGLONG value;
            const char *symbol;
            ULONG_PTR address;
            SIZE_T rva=thunk+j*sizeof(value);
            if(!pf281a_readable(source,source_size,rva,sizeof(value)))
                fatal_error("PF281A invalid import thunk range\n");
            memcpy(&value,(const char *)source+rva,sizeof(value));
            if(!value) break;
            if(value>>63) continue;
            if(value>source_size || source_size-value<3) fatal_error("PF281A invalid import symbol RVA\n");
            symbol=pf281a_string(source,source_size,(SIZE_T)value+2);
            if(!symbol) fatal_error("PF281A invalid symbol name\n");
            address=(ULONG_PTR)find_named_export(target,exp,symbol);
            if(address<(ULONG_PTR)target || address-(ULONG_PTR)target>=target_size) continue;
            rva=address-(ULONG_PTR)target;
            if(rva>=exports.VirtualAddress && rva-exports.VirtualAddress<exports.Size) continue;
            if(!pf279a_range_permissions(address,4,"r-x")) continue;
            fprintf(stderr,"PF281A_DEPENDENCY_TARGET_OK %s -> %s!%s\n",source_name,target_name,symbol);
            return;
        }
    }
    fatal_error("PF281A no direct named dependency target %s -> %s\n",source_name,target_name);
}

static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)
{
    static const WCHAR basepath[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\','s','y','s','t','e','m','3','2','\\','k','e','r','n','e','l','b','a','s','e','.','d','l','l',0};
    static const WCHAR k32path[] = {'\\','?','?','\\','C',':','\\','w','i','n','d','o','w','s','\\','s','y','s','t','e','m','3','2','\\','k','e','r','n','e','l','3','2','.','d','l','l',0};
    SIZE_T basesize,k32size;
    void *base=pf281a_map_dll("kernelbase.dll",basepath,&basesize);
    void *k32=pf281a_map_dll("kernel32.dll",k32path,&k32size);
    pf281a_dependency(base,basesize,"kernelbase.dll",ntdll,ntdll_size,"ntdll.dll");
    pf281a_dependency(k32,k32size,"kernel32.dll",base,basesize,"kernelbase.dll");
    fprintf(stderr,"PF281A_CORE_DEPENDENCIES_OK count=2\n");
    fprintf(stderr,"PF281A_DLL_ENTRY_NOT_CALLED_IAT_NOT_WRITTEN\n");
}

'''+anchor)
anchor="    pf280a_services_probe(module,size);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf281a_core_probe(module,size);")
p.write_text(s)
print("PF281A_SOURCE_READY")
