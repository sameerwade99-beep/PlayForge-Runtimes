#!/usr/bin/env python3
"""One fixed, side-effect-free ARM64 PE export call after verified relocation."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static void pf275a_call_probe(void *module, SIZE_T size)
{
    const IMAGE_EXPORT_DIRECTORY *exports;
    ULONG_PTR addr, lo, hi;
    char line[1024], perms[5];
    unsigned long start,end;
    FILE *maps;
    BOOL verified=FALSE;
    SIZE_T (WINAPI *compare)(const void *,const void *,SIZE_T);
    static const BYTE a[]={0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0};
    static const BYTE b[]={0x12,0x34,0x56,0x79,0x9a,0xbc,0xde,0xf0};
    SIZE_T same,partial,empty;
    exports=get_module_data_dir(module,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if (!exports) fatal_error("PF275A missing exports\n");
    addr=(ULONG_PTR)find_named_export(module,exports,"RtlCompareMemory");
    lo=(ULONG_PTR)module;
    hi=lo+size;
    if (addr<lo || addr>=hi || (addr&3))
        fatal_error("PF275A invalid fixed export address\n");
    if (!(maps=fopen("/proc/self/maps","r"))) fatal_error("PF275A cannot inspect memory permissions\n");
    while(fgets(line,sizeof(line),maps))
    {
        if (sscanf(line,"%lx-%lx %4s",&start,&end,perms)!=3) continue;
        if (addr>=start && addr<end)
        {
            verified=perms[0]=='r' && perms[1]=='-' && perms[2]=='x';
            break;
        }
    }
    fclose(maps);
    if (!verified) fatal_error("PF275A export mapping is not read/execute and nonwritable\n");
    fprintf(stderr,"PF275A_EXPORT_RX_VERIFIED\n");
    compare=(void *)addr;
    fprintf(stderr,"PF275A_FIXED_EXPORT_CALL_BEGIN RtlCompareMemory\n");
    same=compare(a,a,sizeof(a));
    partial=compare(a,b,sizeof(a));
    empty=compare(a,b,0);
    fprintf(stderr,"PF275A_RESULTS same=%lu partial=%lu empty=%lu\n",
            (unsigned long)same,(unsigned long)partial,(unsigned long)empty);
    if(same!=8 || partial!=3 || empty!=0)
        fatal_error("PF275A fixed export result mismatch\n");
    fprintf(stderr,"PF275A_FIXED_EXPORT_CALL_OK\n");
}

'''+anchor)
anchor="    pf274a_relocate_probe(module,size,status);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf275a_call_probe(module,size);")
p.write_text(s)
print("PF275A_SOURCE_READY")
