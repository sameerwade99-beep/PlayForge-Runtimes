#!/usr/bin/env python3
"""Independently resolve bounded PE forwarders within the three pinned native images."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static unsigned int pf328a_closed;",r'''static unsigned int pf328a_closed;
static unsigned int pf329a_forward_count;
static BOOL pf329a_known_forward;''')
one("static void pf326a_snapshot(ULONG_PTR requested,SIZE_T bytes)\n{",r'''/* No new DLL loading, no host symbol lookup, no synthetic IAT writes. */
static ULONG_PTR pf329a_resolve(ULONG_PTR image,SIZE_T size,ULONG rva,unsigned int depth)
{
    const IMAGE_NT_HEADERS64 *nt=pf326a_headers(image,size);
    IMAGE_DATA_DIRECTORY dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *exp;
    const ULONG *functions,*names;
    const USHORT *ordinals;
    const char *forward,*dot,*symbol;
    char module[32];
    SIZE_T limit,n,ds,lo,hi,mid;
    ULONG_PTR dst;
    unsigned int ordinal;
    if(!rva || !pf326a_available(image,size,rva) || depth>=8) _exit(1);
    if(rva<dir.VirtualAddress || rva-dir.VirtualAddress>=dir.Size) return image+rva;
    limit=dir.Size-(rva-dir.VirtualAddress);
    n=pf326a_available(image,size,rva);
    if(limit>n) limit=n;
    if(limit>256) limit=256;
    forward=pf326a_read(image,size,rva,limit);
    if(!memchr(forward,0,limit)) _exit(1);
    dot=strrchr(forward,'.');
    if(!dot || dot==forward || !dot[1] || (SIZE_T)(dot-forward)>=sizeof(module)) _exit(1);
    n=dot-forward;
    memcpy(module,forward,n); module[n]=0;
    if(!strcasecmp(module,"ntdll") || !strcasecmp(module,"ntdll.dll"))
    { dst=(ULONG_PTR)pf292a_ntdll_base; ds=0x350000; }
    else if(!strcasecmp(module,"kernelbase") || !strcasecmp(module,"kernelbase.dll"))
    { dst=(ULONG_PTR)pf324a_kernelbase_base; ds=pf324a_kernelbase_size; }
    else if(!strcasecmp(module,"kernel32") || !strcasecmp(module,"kernel32.dll"))
    { dst=(ULONG_PTR)pf317a_kernel32_base; ds=0x1e0000; }
    else { fprintf(stderr,"PF329A_UNSUPPORTED_FORWARD_MODULE=%s\n",module); _exit(1); }
    if(!dst || !ds) _exit(1);
    nt=pf326a_headers(dst,ds);
    dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if(dir.Size<sizeof(*exp) || dir.VirtualAddress>=ds || dir.Size>ds-dir.VirtualAddress) _exit(1);
    exp=pf326a_read(dst,ds,dir.VirtualAddress,sizeof(*exp));
    if(!exp->NumberOfFunctions || exp->NumberOfFunctions>65536 || exp->NumberOfNames>65536) _exit(1);
    functions=pf326a_read(dst,ds,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(*functions));
    symbol=dot+1;
    ordinal=exp->NumberOfFunctions;
    if(*symbol=='#')
    {
        ULONG number=0;
        const char *q=symbol+1;
        if(!*q) _exit(1);
        for(;*q;q++)
        {
            if(*q<'0' || *q>'9' || number>(65535U-(unsigned int)(*q-'0'))/10) _exit(1);
            number=number*10+(*q-'0');
        }
        if(number<exp->Base) _exit(1);
        ordinal=number-exp->Base;
    }
    else if(exp->NumberOfNames)
    {
        names=pf326a_read(dst,ds,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(*names));
        ordinals=pf326a_read(dst,ds,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(*ordinals));
        lo=0; hi=exp->NumberOfNames;
        while(lo<hi)
        {
            int cmp;
            mid=lo+(hi-lo)/2;
            cmp=strcmp(symbol,pf326a_string(dst,ds,names[mid]));
            if(!cmp) { ordinal=ordinals[mid]; break; }
            if(cmp<0) hi=mid; else lo=mid+1;
        }
    }
    if(ordinal>=exp->NumberOfFunctions || !functions[ordinal])
    { fprintf(stderr,"PF329A_UNRESOLVED_FORWARD=%s\n",forward); _exit(1); }
    fprintf(stderr,"PF329A_FORWARD_HOP depth=%u value=%s\n",depth+1,forward);
    return pf329a_resolve(dst,ds,functions[ordinal],depth+1);
}
static void pf326a_snapshot(ULONG_PTR requested,SIZE_T bytes)
{''')
one(r'''        if(fn>=exports.VirtualAddress && fn-exports.VirtualAddress<exports.Size)
        { fprintf(stderr,"PF327A_FORWARDER_REQUIRES_REVIEW target=%s slot=%lu value=%s\n",target,(unsigned long)j,pf326a_string(dst,ds,fn)); _exit(1); }
        if(!fn || !pf326a_available(dst,ds,fn)) _exit(1);
        pf326a_expected[j]=dst+fn;''',r'''        if(fn>=exports.VirtualAddress && fn-exports.VirtualAddress<exports.Size)
        {
            ULONG_PTR resolved=pf329a_resolve(dst,ds,fn,0);
            const char *forward=pf326a_string(dst,ds,fn);
            if(!resolved) _exit(1);
            pf326a_expected[j]=resolved;
            pf329a_forward_count++;
            fprintf(stderr,"PF329A_FORWARD_RESOLVED slot=%lu value=%s address=%p\n",(unsigned long)j,forward,(void *)resolved);
            if(src==(ULONG_PTR)pf317a_kernel32_base && dst==(ULONG_PTR)pf324a_kernelbase_base &&
               j==109 && !strcmp(forward,"ntdll.RtlEnterCriticalSection"))
            {
                if(resolved<(ULONG_PTR)pf292a_ntdll_base ||
                   resolved-(ULONG_PTR)pf292a_ntdll_base>=0x350000) _exit(1);
                pf329a_known_forward=TRUE;
                fprintf(stderr,"PF329A_KNOWN_FORWARD_RESOLVED_OK slot=109\n");
            }
        }
        else
        {
            if(!fn || !pf326a_available(dst,ds,fn)) _exit(1);
            pf326a_expected[j]=dst+fn;
        }''')
one(r'''    pf327a_entries+=pf326a_count;
    fprintf(stderr,"PF327A_IAT_PAIR_OK pair=%u entries=%u total_entries=%u\n",pf327a_pairs,pf326a_count,pf327a_entries);''',r'''    pf327a_entries+=pf326a_count;
    fprintf(stderr,"PF327A_IAT_PAIR_OK pair=%u entries=%u total_entries=%u\n",pf327a_pairs,pf326a_count,pf327a_entries);
    if(pf327a_pairs==2)
    {
        if(!pf329a_known_forward || !pf329a_forward_count ||
           pf327a_source!=(ULONG_PTR)pf317a_kernel32_base || pf326a_count!=798 ||
           pf327a_entries!=1225) _exit(1);
        /* pf327a_complete has verified every actual slot after restoring protection. */
        fprintf(stderr,"PF329A_FORWARD_IAT_READBACK_OK entries=%u forwards=%u\n",pf326a_count,pf329a_forward_count);
    }''')
one(r'''        if(!pf328a_kernelbase_closed || !pf328a_closed) _exit(1);
        fprintf(stderr,"PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK closed=%u pairs=%u entries=%u\n",pf328a_closed,pf327a_pairs,pf327a_entries);''',r'''        if(!pf328a_kernelbase_closed || !pf328a_closed) _exit(1);
        fprintf(stderr,"PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK closed=%u pairs=%u entries=%u\n",pf328a_closed,pf327a_pairs,pf327a_entries);
        if(!pf329a_known_forward || !pf329a_forward_count || pf327a_pairs<2 || pf327a_entries<1225)
        { fprintf(stderr,"PF329A_INCOMPLETE_FORWARD_IAT pairs=%u entries=%u\n",pf327a_pairs,pf327a_entries); _exit(1); }
        fprintf(stderr,"PF329A_FIXED_FORWARD_BATCH_OK pairs=%u entries=%u forwards=%u\n",pf327a_pairs,pf327a_entries,pf329a_forward_count);''')
p.write_text(s)
print("PF329A_SOURCE_READY independent bounded forwarder resolution and IAT verification")
