#!/usr/bin/env python3
"""Execute only verified leaf pseudo-handle exports from pinned ARM64 core DLLs."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''/* Both functions have a constant-return implementation in the pinned Wine 11 source.
 * Fail closed unless the actual mapped ARM64 instructions implement that exact leaf. */
static void pf283a_leaf_call(void *module,SIZE_T size,const char *dll,
                             const char *name,ULONG_PTR expected,ULONG movn)
{
    const IMAGE_NT_HEADERS64 *nt=pf281a_headers(module,size);
    IMAGE_DATA_DIRECTORY dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *exp;
    ULONG_PTR addr,off,x18_before,x18_after,result;
    ULONG words[3];
    ULONG_PTR (WINAPI *call)(void);
    if(dir.Size<sizeof(*exp) || !pf281a_readable(module,size,dir.VirtualAddress,dir.Size))
        fatal_error("PF283A invalid export directory %s\n",dll);
    exp=(const IMAGE_EXPORT_DIRECTORY *)((char *)module+dir.VirtualAddress);
    if(!exp->NumberOfNames || !exp->NumberOfFunctions ||
       exp->NumberOfNames>65536 || exp->NumberOfFunctions>65536 ||
       !pf281a_readable(module,size,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(ULONG)) ||
       !pf281a_readable(module,size,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(USHORT)) ||
       !pf281a_readable(module,size,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(ULONG)))
        fatal_error("PF283A invalid export tables %s\n",dll);
    addr=(ULONG_PTR)find_named_export(module,exp,name);
    if(addr<(ULONG_PTR)module || (addr&3) || addr-(ULONG_PTR)module>=size)
        fatal_error("PF283A invalid export %s!%s\n",dll,name);
    off=addr-(ULONG_PTR)module;
    if((off>=dir.VirtualAddress && off-dir.VirtualAddress<dir.Size) ||
       !pf281a_readable(module,size,off,8) || !pf279a_range_permissions(addr,8,"r-x"))
        fatal_error("PF283A export not direct RX %s!%s\n",dll,name);
    memcpy(words,(void *)addr,8);
    if(words[0]==0xd503245f) /* optional BTI c */
    {
        if(!pf281a_readable(module,size,off,12) || !pf279a_range_permissions(addr,12,"r-x"))
            fatal_error("PF283A BTI export range invalid\n");
        memcpy(words,(void *)addr,12);
        if(words[1]!=movn || words[2]!=0xd65f03c0)
            fatal_error("PF283A unexpected leaf instructions %s!%s %08x %08x %08x\n",
                        dll,name,(unsigned int)words[0],(unsigned int)words[1],(unsigned int)words[2]);
    }
    else if(words[0]!=movn || words[1]!=0xd65f03c0)
        fatal_error("PF283A unexpected leaf instructions %s!%s %08x %08x\n",
                    dll,name,(unsigned int)words[0],(unsigned int)words[1]);
    fprintf(stderr,"PF283A_LEAF_RX_BYTES_OK %s!%s\n",dll,name);
    call=(void *)addr;
    fprintf(stderr,"PF283A_CALL_BEGIN %s!%s\n",dll,name);
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    result=call();
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    if(x18_before!=x18_after) fatal_error("PF283A host X18 changed\n");
    fprintf(stderr,"PF283A_HOST_X18_UNCHANGED %s!%s\n",dll,name);
    fprintf(stderr,"PF283A_RESULT %s!%s value=%016llx expected=%016llx\n",
            dll,name,(unsigned long long)result,(unsigned long long)expected);
    if(result!=expected) fatal_error("PF283A unexpected handle\n");
    fprintf(stderr,"PF283A_FIXED_EXPORT_CALL_OK %s!%s\n",dll,name);
}

'''+anchor)
anchor='    fprintf(stderr,"PF282A_DLL_ENTRY_NOT_CALLED\\n");'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+r'''
    pf283a_leaf_call(base,basesize,"kernelbase.dll","GetCurrentProcess",~(ULONG_PTR)0,0x92800000);
    pf283a_leaf_call(base,basesize,"kernelbase.dll","GetCurrentThread",~(ULONG_PTR)1,0x92800020);
    pf283a_leaf_call(k32,k32size,"kernel32.dll","GetCurrentProcess",~(ULONG_PTR)0,0x92800000);
    pf283a_leaf_call(k32,k32size,"kernel32.dll","GetCurrentThread",~(ULONG_PTR)1,0x92800020);
    fprintf(stderr,"PF283A_FIXED_CORE_EXECUTION_OK count=4\n");
    fprintf(stderr,"PF283A_DLL_ENTRY_NOT_CALLED\n");''')
p.write_text(s)
print("PF283A_SOURCE_READY")
