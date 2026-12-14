#!/usr/bin/env python3
"""Bounded multi-descriptor native import diagnostics; no arbitrary syscall dispatch."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static ULONG64 pf326a_expected[4096];",r'''static ULONG64 pf326a_expected[4096];
static unsigned int pf327a_pairs,pf327a_entries;
static ULONG_PTR pf327a_seen[32],pf327a_source;
static SIZE_T pf327a_source_size;''')
one("static void pf326a_snapshot(ULONG_PTR requested,SIZE_T bytes)\n{",r'''static BOOL pf327a_query_range(ULONG_PTR begin,ULONG_PTR end,ULONG *prot)
{
    if(begin>=(ULONG_PTR)pf324a_kernelbase_base &&
       end<=(ULONG_PTR)pf324a_kernelbase_base+pf324a_kernelbase_size)
        return pf325a_query_range(begin,end,prot);
    if(begin>=(ULONG_PTR)pf317a_kernel32_base && end<=(ULONG_PTR)pf317a_kernel32_base+0x1e0000)
        return pf319a_query_range(begin,end,prot);
    return FALSE;
}
static void pf327a_select_source(ULONG_PTR addr)
{
    ULONG_PTR base=(ULONG_PTR)pf324a_kernelbase_base,k32=(ULONG_PTR)pf317a_kernel32_base;
    if(addr>=base && addr-base<pf324a_kernelbase_size)
    { pf327a_source=base; pf327a_source_size=pf324a_kernelbase_size; }
    else if(addr>=k32 && addr-k32<0x1e0000)
    { pf327a_source=k32; pf327a_source_size=0x1e0000; }
    else
    { fprintf(stderr,"PF327A_UNSUPPORTED_PROTECTION_ADDRESS=%p\n",(void *)addr); _exit(1); }
}
static void pf326a_snapshot(ULONG_PTR requested,SIZE_T bytes)
{''')
one(r'''    ULONG_PTR src=(ULONG_PTR)pf324a_kernelbase_base,dst=(ULONG_PTR)pf292a_ntdll_base;
    SIZE_T ss=pf324a_kernelbase_size,ds=0x350000,j,k;
    const IMAGE_NT_HEADERS64 *sn=pf326a_headers(src,ss),*dn=pf326a_headers(dst,ds);''',r'''    ULONG_PTR src=pf327a_source,dst=0;
    SIZE_T ss=pf327a_source_size,ds=0,j,k;
    const IMAGE_NT_HEADERS64 *sn=pf326a_headers(src,ss),*dn;
    const char *target;''')
one("    IMAGE_DATA_DIRECTORY exports=dn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];","    IMAGE_DATA_DIRECTORY exports;")
one(r'''    if(pf326a_count || ss!=0x3e0000 || !bytes || bytes%8 || bytes/8>4096 ||
       imports.Size<sizeof(*d) || exports.Size<sizeof(*exp)) _exit(1);''',r'''    if(pf326a_count || !bytes || bytes%8 || bytes/8>4096 ||
       imports.Size<sizeof(*d) || pf327a_pairs>=32) _exit(1);
    for(j=0;j<pf327a_pairs;j++)
        if(pf327a_seen[j]==requested) { fprintf(stderr,"PF327A_REPEATED_IAT_RANGE\n"); _exit(1); }''')
one(r'''    if(!d || !d->OriginalFirstThunk || !d->FirstThunk || d->OriginalFirstThunk==d->FirstThunk) _exit(1);
    fprintf(stderr,"PF326A_IMPORT_DESCRIPTOR name=%s bytes=%lu\n",
            pf326a_string(src,ss,d->Name),(unsigned long)bytes);
    if(strcasecmp(pf326a_string(src,ss,d->Name),"ntdll.dll")) _exit(1);''',r'''    if(!d || !d->OriginalFirstThunk || !d->FirstThunk || d->OriginalFirstThunk==d->FirstThunk)
    { fprintf(stderr,"PF327A_UNSUPPORTED_IAT_DESCRIPTOR address=%p bytes=%lu\n",(void *)requested,(unsigned long)bytes); _exit(1); }
    target=pf326a_string(src,ss,d->Name);
    fprintf(stderr,"PF326A_IMPORT_DESCRIPTOR name=%s bytes=%lu\n",target,(unsigned long)bytes);
    fprintf(stderr,"PF327A_DESCRIPTOR pair=%u source=%s target=%s bytes=%lu\n",pf327a_pairs+1,
            src==(ULONG_PTR)pf324a_kernelbase_base?"kernelbase.dll":"kernel32.dll",target,(unsigned long)bytes);
    if(!strcasecmp(target,"ntdll.dll")) { dst=(ULONG_PTR)pf292a_ntdll_base; ds=0x350000; }
    else if(!strcasecmp(target,"kernelbase.dll")) { dst=(ULONG_PTR)pf324a_kernelbase_base; ds=pf324a_kernelbase_size; }
    else if(!strcasecmp(target,"kernel32.dll")) { dst=(ULONG_PTR)pf317a_kernel32_base; ds=0x1e0000; }
    else { fprintf(stderr,"PF327A_UNSUPPORTED_IMPORT_TARGET=%s\n",target); _exit(1); }
    if(!pf327a_pairs && (src!=(ULONG_PTR)pf324a_kernelbase_base || dst!=(ULONG_PTR)pf292a_ntdll_base))
    { fprintf(stderr,"PF327A_FIRST_DESCRIPTOR_CHANGED\n"); _exit(1); }
    dn=pf326a_headers(dst,ds);
    exports=dn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if(exports.Size<sizeof(*exp)) _exit(1);''')
one(r'''        if(ordinal>=exp->NumberOfFunctions) _exit(1);
        fn=funcs[ordinal];
        if(!fn || (fn>=exports.VirtualAddress && fn-exports.VirtualAddress<exports.Size) ||
           !pf326a_available(dst,ds,fn)) _exit(1);''',r'''        if(ordinal>=exp->NumberOfFunctions)
        { fprintf(stderr,"PF327A_UNRESOLVED_EXPORT target=%s slot=%lu\n",target,(unsigned long)j); _exit(1); }
        fn=funcs[ordinal];
        if(fn>=exports.VirtualAddress && fn-exports.VirtualAddress<exports.Size)
        { fprintf(stderr,"PF327A_FORWARDER_REQUIRES_REVIEW target=%s slot=%lu value=%s\n",target,(unsigned long)j,pf326a_string(dst,ds,fn)); _exit(1); }
        if(!fn || !pf326a_available(dst,ds,fn)) _exit(1);''')
one(r'''    fprintf(stderr,"PF326A_IAT_SNAPSHOT_OK count=%u target=ntdll.dll\n",pf326a_count);''',r'''    fprintf(stderr,"PF326A_IAT_SNAPSHOT_OK count=%u target=%s\n",pf326a_count,target);''')
one(r'''        ULONG_PTR image=(ULONG_PTR)pf324a_kernelbase_base,addr=(ULONG_PTR)base;
        if(requested!=PAGE_READWRITE || addr<image || addr-image>=pf324a_kernelbase_size ||
           !size || size>pf324a_kernelbase_size-(addr-image) || (addr&7)) _exit(1);''',r'''        ULONG_PTR image,addr=(ULONG_PTR)base;
        pf327a_select_source(addr);
        image=pf327a_source;
        if(requested!=PAGE_READWRITE || addr<image || addr-image>=pf327a_source_size ||
           !size || size>pf327a_source_size-(addr-image) || (addr&7)) _exit(1);''')
a=s.index("static NTSTATUS pf326a_protect(")
b=s.index("\n}\n",a)+3
fn=s[a:b]
assert fn.count("pf325a_query_range(")==3
s=s[:a]+fn.replace("pf325a_query_range(","pf327a_query_range(")+s[b:]
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static void pf327a_complete(unsigned int kind,ULONG_PTR service)
{
    ULONG prot;
    if(kind!=1 || pf326a_stage!=2 || !pf326a_count || pf327a_pairs>=32 ||
       !pf327a_query_range(pf326a_begin,pf326a_end,&prot) ||
       (prot!=pf326a_old && !(pf326a_old==PAGE_READWRITE && prot==PAGE_WRITECOPY))) _exit(1);
    pf326a_verify();
    fprintf(stderr,"PF326A_IAT_ORIGINAL_PROTECTION_OK\n");
    if(!pf327a_pairs)
    {
        fprintf(stderr,"PF326A_FIXED_NATIVE_IAT_OK count=%u\n",pf326a_count);
        fprintf(stderr,"PF326A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
    }
    pf327a_seen[pf327a_pairs++]=pf326a_iat;
    pf327a_entries+=pf326a_count;
    fprintf(stderr,"PF327A_IAT_PAIR_OK pair=%u entries=%u total_entries=%u\n",pf327a_pairs,pf326a_count,pf327a_entries);
}
static void pf327a_boundary(unsigned int kind,ULONG_PTR service)
{
    fprintf(stderr,"PF327A_NATIVE_FRONTIER kind=%u service=%lx pairs=%u entries=%u\n",kind,(unsigned long)service,pf327a_pairs,pf327a_entries);
    fprintf(stderr,"PF327A_BOUNDED_IAT_BATCH_OK pairs=%u entries=%u\n",pf327a_pairs,pf327a_entries);
}
static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>50","phase>51")
one("phase==49 || phase==50) && a->service==0x50))","phase==49 || phase==50 || phase==51) && a->service==0x50))")
one("    if((phase==49 || phase==50) && a->service==0x50)\n    {",r'''    if(phase==51 && a->service==0x50)
    {
        pf327a_complete(1,a->service);
        if(pf327a_pairs>=32)
        {
            fprintf(stderr,"PF327A_IAT_BUDGET_REACHED\n");
            pf327a_boundary(1,a->service);
            pf295a_stop("unified-iat-budget");
        }
        pf326a_stage=0;
        pf326a_count=0;
        fprintf(stderr,"PF326A_NATIVE_IAT_PROTECT_SERVICE_MATCH_OK stage=0\n");
        return pf326a_protect(a,host_x18);
    }
    if((phase==49 || phase==50) && a->service==0x50)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#50","cbnz w10,57f"]
new=["sub w10,w10,#51","cbnz w10,56f","sub x10,x8,#0x50","cbz x10,97f","b 98f","56:","adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]
one(''.join(map(asm,old)),''.join(map(asm,new+old)))
one(r'''    if(pf326a_stage)
    {
        ULONG prot;
        if(kind!=1 || pf326a_stage!=2 ||
           !pf325a_query_range(pf326a_begin,pf326a_end,&prot) || prot!=pf326a_old) _exit(1);
        pf326a_verify();
        fprintf(stderr,"PF326A_IAT_ORIGINAL_PROTECTION_OK\n");
        fprintf(stderr,"PF326A_FIXED_NATIVE_IAT_OK count=%u\n",pf326a_count);
        fprintf(stderr,"PF326A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
    }''',r'''    if(pf326a_stage)
    {
        if(pf326a_stage!=2 || kind!=1)
        {
            fprintf(stderr,"PF327A_INCOMPLETE_IAT kind=%u service=%lx stage=%u pairs=%u\n",kind,(unsigned long)service,pf326a_stage,pf327a_pairs);
            _exit(1);
        }
        pf327a_complete(kind,service);
        pf327a_boundary(kind,service);
    }''')
p.write_text(s)
print("PF327A_SOURCE_READY bounded multi-descriptor direct import validation")
