#!/usr/bin/env python3
"""Compare verified loader image mappings; return actual native status."""
from pathlib import Path
import re,sys
root=Path(sys.argv[1])
spec=(root/"dlls/ntdll/ntdll.spec").read_text()
rows=[l for l in spec.splitlines() if re.search(r"\s-syscall(?:=|\s)",l) and not l.lstrip().startswith("#")]
fixed={int(m.group(1),16) for l in rows if (m:=re.search(r"-syscall=0x([0-9a-fA-F]+)",l))}
index=0
for line in rows:
    if "-syscall=" in line: continue
    while index in fixed: index+=1
    if " NtAreMappedFilesTheSame(ptr ptr)" in line:
        assert index==0x6c,index
        break
    index+=1
else: raise AssertionError("missing mapping comparison")
assert "NtAreMappedFilesTheSame( mod->DllBase, module )" in (root/"dlls/ntdll/loader.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf316a_done;", "static BOOL pf316a_done;\nstatic BOOL pf317a_done;\nstatic void *pf317a_kernel32_base;")
one("    pf316a_done=TRUE;", "    pf317a_kernel32_base=base;\n    pf316a_done=TRUE;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf317a_compare_images(const struct pf293a_args *a,ULONG64 host_x18)
{
    void *left=(void *)a->a[0], *right=(void *)a->a[1];
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got=0;
    ULONG64 after;
    NTSTATUS status,check;
    fprintf(stderr,"PF317A_COMPARE_REQUEST left=%p right=%p\n",left,right);
    if(!pf316a_done || pf317a_done || !pf317a_kernel32_base ||
       right!=pf317a_kernel32_base || !left || left==right ||
       !pf292a_teb || !pf292a_teb->Peb ||
       (left!=pf292a_ntdll_base && left!=pf292a_teb->Peb->ImageBaseAddress))
    { fprintf(stderr,"PF317A rejected unreviewed image pair\n"); _exit(1); }
    memset(&mbi,0,sizeof(mbi));
    check=NtQueryVirtualMemory(NtCurrentProcess(),left,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=left || mbi.BaseAddress!=left ||
       mbi.State!=MEM_COMMIT || mbi.Type!=MEM_IMAGE) _exit(1);
    memset(&mbi,0,sizeof(mbi));
    got=0;
    check=NtQueryVirtualMemory(NtCurrentProcess(),right,MemoryBasicInformation,&mbi,sizeof(mbi),&got);
    if(check || got!=sizeof(mbi) || mbi.AllocationBase!=right || mbi.BaseAddress!=right ||
       mbi.State!=MEM_COMMIT || mbi.Type!=MEM_IMAGE || mbi.Protect!=PAGE_READONLY) _exit(1);
    fprintf(stderr,"PF317A_VERIFIED_IMAGE_PAIR_OK\n");
    check=NtAreMappedFilesTheSame(right,right);
    fprintf(stderr,"PF317A_NATIVE_SELF_STATUS=%08x\n",(unsigned int)check);
    if(check!=STATUS_SUCCESS) _exit(1);
    status=NtAreMappedFilesTheSame(left,right);
    fprintf(stderr,"PF317A_NATIVE_COMPARE_STATUS=%08x\n",(unsigned int)status);
    if(status!=STATUS_NOT_SAME_DEVICE) _exit(1);
    fprintf(stderr,"PF317A_DISTINCT_IMAGE_STATUS_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf317a_done=TRUE;
    pf292a_armed=34;
    fprintf(stderr,"PF317A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF317A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>32","phase>33")
one("(phase==32 && a->service==0x28))","(phase==32 && a->service==0x28) || (phase==33 && a->service==0x6c))")
one("a->service==0x28?(ULONG_PTR)NtMapViewOfSection:(ULONG_PTR)NtQueryVirtualMemory)",
    "a->service==0x28?(ULONG_PTR)NtMapViewOfSection:\n           a->service==0x6c?(ULONG_PTR)NtAreMappedFilesTheSame:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==32 && a->service==0x28)\n    {",r'''    if(phase==33 && a->service==0x6c)
    {
        fprintf(stderr,"PF316A_NEXT_PE_BOUNDARY kind=1 service=6c\n");
        fprintf(stderr,"PF316A_FIXED_KERNEL32_MAP_RETURN_OK\n");
        fprintf(stderr,"PF317A_NATIVE_COMPARE_SERVICE_MATCH_OK\n");
        return pf317a_compare_images(a,host_x18);
    }
    if(phase==32 && a->service==0x28)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#32","cbnz w10,75f"]
new=["sub w10,w10,#33","cbnz w10,74f","sub x10,x8,#0x6c","cbz x10,97f","b 98f","74:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>33 || host_x18","pf292a_armed>34 || host_x18")
one(r'''    pf295a_stop(pf316a_done?"kernel32-map-next-boundary":''',r'''    if(pf317a_done)
    {
        fprintf(stderr,"PF317A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF317A_FIXED_COMPARE_RETURN_OK\n");
    }
    pf295a_stop(pf317a_done?"mapped-file-identity-next-boundary":pf316a_done?"kernel32-map-next-boundary":''')
p.write_text(s)
print("PF317A_SOURCE_READY syscall=0x6c")
