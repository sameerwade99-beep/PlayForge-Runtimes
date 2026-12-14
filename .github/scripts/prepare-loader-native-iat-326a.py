#!/usr/bin/env python3
"""Verify the original PE loader's first native kernelbase-to-ntdll import binding."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "protect_size *= sizeof(*thunk_list);" in loader
assert "&protect_size, PAGE_READWRITE, &protect_old" in loader
assert "&protect_size, protect_old, &protect_old" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static ULONG64 pf325a_delta;",r'''static ULONG64 pf325a_delta;
static unsigned int pf326a_count,pf326a_stage;
static ULONG_PTR pf326a_iat,pf326a_begin,pf326a_end;
static ULONG pf326a_old;
static ULONG64 pf326a_expected[4096];''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''/* Read only committed, accessible bytes from the two known native PE mappings. */
static SIZE_T pf326a_available(ULONG_PTR image,SIZE_T image_size,ULONG_PTR rva)
{
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got=0,avail;
    ULONG_PTR addr,end;
    if(rva>=image_size || image>~(ULONG_PTR)0-image_size) return 0;
    addr=image+rva;
    if(NtQueryVirtualMemory(NtCurrentProcess(),(void *)addr,MemoryBasicInformation,
                            &mbi,sizeof(mbi),&got) || got!=sizeof(mbi) ||
       mbi.AllocationBase!=(void *)image || mbi.Type!=MEM_IMAGE || mbi.State!=MEM_COMMIT ||
       (mbi.Protect!=PAGE_READONLY && mbi.Protect!=PAGE_READWRITE &&
        mbi.Protect!=PAGE_WRITECOPY && mbi.Protect!=PAGE_EXECUTE_READ) ||
       (ULONG_PTR)mbi.BaseAddress>addr || mbi.RegionSize>~(ULONG_PTR)0-(ULONG_PTR)mbi.BaseAddress)
        return 0;
    end=(ULONG_PTR)mbi.BaseAddress+mbi.RegionSize;
    if(end<=addr) return 0;
    avail=end-addr;
    return avail<image_size-rva?avail:image_size-rva;
}
static const void *pf326a_read(ULONG_PTR image,SIZE_T size,ULONG_PTR rva,SIZE_T len)
{
    if(!len || pf326a_available(image,size,rva)<len) _exit(1);
    return (void *)(image+rva);
}
static const char *pf326a_string(ULONG_PTR image,SIZE_T size,ULONG_PTR rva)
{
    SIZE_T len=pf326a_available(image,size,rva),i;
    const char *p=(void *)(image+rva);
    if(len>256) len=256;
    for(i=0;i<len;i++)
    {
        if(!p[i]) { if(!i) _exit(1); return p; }
        if((unsigned char)p[i]<32 || (unsigned char)p[i]>126) _exit(1);
    }
    _exit(1);
}
static const IMAGE_NT_HEADERS64 *pf326a_headers(ULONG_PTR image,SIZE_T size)
{
    const IMAGE_DOS_HEADER *dos=pf326a_read(image,size,0,sizeof(*dos));
    const IMAGE_NT_HEADERS64 *nt;
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE || dos->e_lfanew<64) _exit(1);
    nt=pf326a_read(image,size,dos->e_lfanew,sizeof(*nt));
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       !(nt->FileHeader.Characteristics&IMAGE_FILE_DLL) ||
       nt->OptionalHeader.SizeOfImage!=size || nt->OptionalHeader.NumberOfRvaAndSizes<16) _exit(1);
    return nt;
}
static void pf326a_snapshot(ULONG_PTR requested,SIZE_T bytes)
{
    ULONG_PTR src=(ULONG_PTR)pf324a_kernelbase_base,dst=(ULONG_PTR)pf292a_ntdll_base;
    SIZE_T ss=pf324a_kernelbase_size,ds=0x350000,j,k;
    const IMAGE_NT_HEADERS64 *sn=pf326a_headers(src,ss),*dn=pf326a_headers(dst,ds);
    IMAGE_DATA_DIRECTORY imports=sn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY iat=sn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    IMAGE_DATA_DIRECTORY exports=dn->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_IMPORT_DESCRIPTOR *d=NULL,*list;
    const IMAGE_EXPORT_DIRECTORY *exp;
    const ULONG *names,*funcs;
    const USHORT *ords;
    ULONG_PTR lookup,slot,fn,value,prior;
    unsigned int ordinal;
    if(pf326a_count || ss!=0x3e0000 || !bytes || bytes%8 || bytes/8>4096 ||
       imports.Size<sizeof(*d) || exports.Size<sizeof(*exp)) _exit(1);
    list=pf326a_read(src,ss,imports.VirtualAddress,imports.Size);
    for(j=0;j<imports.Size/sizeof(*d) && list[j].Name;j++)
    {
        if(src+list[j].FirstThunk!=requested) continue;
        if(d) _exit(1);
        d=&list[j];
    }
    if(!d || !d->OriginalFirstThunk || !d->FirstThunk || d->OriginalFirstThunk==d->FirstThunk) _exit(1);
    fprintf(stderr,"PF326A_IMPORT_DESCRIPTOR name=%s bytes=%lu\n",
            pf326a_string(src,ss,d->Name),(unsigned long)bytes);
    if(strcasecmp(pf326a_string(src,ss,d->Name),"ntdll.dll")) _exit(1);
    if(iat.Size && (d->FirstThunk<iat.VirtualAddress ||
       d->FirstThunk-iat.VirtualAddress>iat.Size || bytes>iat.Size-(d->FirstThunk-iat.VirtualAddress))) _exit(1);
    exp=pf326a_read(dst,ds,exports.VirtualAddress,sizeof(*exp));
    if(!exp->NumberOfFunctions || exp->NumberOfFunctions>65536 ||
       !exp->NumberOfNames || exp->NumberOfNames>65536) _exit(1);
    names=pf326a_read(dst,ds,exp->AddressOfNames,(SIZE_T)exp->NumberOfNames*sizeof(*names));
    funcs=pf326a_read(dst,ds,exp->AddressOfFunctions,(SIZE_T)exp->NumberOfFunctions*sizeof(*funcs));
    ords=pf326a_read(dst,ds,exp->AddressOfNameOrdinals,(SIZE_T)exp->NumberOfNames*sizeof(*ords));
    for(j=0;j<bytes/8;j++)
    {
        lookup=(ULONG_PTR)d->OriginalFirstThunk+j*8;
        slot=(ULONG_PTR)d->FirstThunk+j*8;
        memcpy(&value,pf326a_read(src,ss,lookup,8),8);
        memcpy(&prior,pf326a_read(src,ss,slot,8),8);
        if(!value || prior!=value) _exit(1);
        if(value>>63)
        {
            if((value&0xffff)<exp->Base) _exit(1);
            ordinal=(value&0xffff)-exp->Base;
        }
        else
        {
            const char *symbol=pf326a_string(src,ss,value+2);
            SIZE_T lo=0,hi=exp->NumberOfNames;
            ordinal=exp->NumberOfFunctions;
            while(lo<hi)
            {
                int cmp;
                k=lo+(hi-lo)/2;
                cmp=strcmp(symbol,pf326a_string(dst,ds,names[k]));
                if(!cmp) { ordinal=ords[k]; break; }
                if(cmp<0) hi=k; else lo=k+1;
            }
        }
        if(ordinal>=exp->NumberOfFunctions) _exit(1);
        fn=funcs[ordinal];
        if(!fn || (fn>=exports.VirtualAddress && fn-exports.VirtualAddress<exports.Size) ||
           !pf326a_available(dst,ds,fn)) _exit(1);
        pf326a_expected[j]=dst+fn;
    }
    memcpy(&value,pf326a_read(src,ss,(ULONG_PTR)d->OriginalFirstThunk+bytes,8),8);
    if(value) _exit(1);
    memcpy(&value,pf326a_read(src,ss,(ULONG_PTR)d->FirstThunk+bytes,8),8);
    if(value) _exit(1);
    pf326a_count=bytes/8;
    pf326a_iat=requested;
    fprintf(stderr,"PF326A_IAT_SNAPSHOT_OK count=%u target=ntdll.dll\n",pf326a_count);
}
static void pf326a_verify(void)
{
    unsigned int i;
    ULONG64 value;
    if(!pf326a_count) _exit(1);
    for(i=0;i<pf326a_count;i++)
    {
        memcpy(&value,(void *)(pf326a_iat+i*8),8);
        if(value!=pf326a_expected[i])
        { fprintf(stderr,"PF326A_IAT_MISMATCH index=%u actual=%llx expected=%llx\n",i,
                  (unsigned long long)value,(unsigned long long)pf326a_expected[i]); _exit(1); }
    }
    fprintf(stderr,"PF326A_NATIVE_IAT_READBACK_OK count=%u\n",pf326a_count);
}
static NTSTATUS pf326a_protect(const struct pf293a_args *a,ULONG64 host_x18)
{
    ULONG_PTR slots[3]={a->a[1],a->a[2],a->a[4]},begin,end,after;
    SIZE_T widths[3]={sizeof(void *),sizeof(SIZE_T),sizeof(ULONG)};
    SIZE_T size;
    void *base;
    ULONG before=0,old=0,post=0,requested=(ULONG)a->a[3],saved;
    unsigned int i,j;
    NTSTATUS status;
    if((HANDLE)a->a[0]!=NtCurrentProcess() || a->a[3]!=requested || pf326a_stage>1) _exit(1);
    for(i=0;i<3;i++)
    {
        if((slots[i]&(widths[i]-1)) || !pf297a_span(slots[i],widths[i],TRUE)) _exit(1);
        for(j=0;j<i;j++)
            if(slots[i]<slots[j]+widths[j] && slots[j]<slots[i]+widths[i]) _exit(1);
    }
    memcpy(&base,(void *)slots[0],sizeof(base));
    memcpy(&size,(void *)slots[1],sizeof(size));
    fprintf(stderr,"PF326A_IAT_PROTECT_REQUEST stage=%u base=%p size=%lu new=%lx\n",
            pf326a_stage,(void *)base,(unsigned long)size,(unsigned long)requested);
    if(!pf326a_stage)
    {
        ULONG_PTR image=(ULONG_PTR)pf324a_kernelbase_base,addr=(ULONG_PTR)base;
        if(requested!=PAGE_READWRITE || addr<image || addr-image>=pf324a_kernelbase_size ||
           !size || size>pf324a_kernelbase_size-(addr-image) || (addr&7)) _exit(1);
        begin=addr&~(ULONG_PTR)(page_size-1);
        end=(addr+size+page_size-1)&~(ULONG_PTR)(page_size-1);
        if(!pf325a_query_range(begin,end,&before) ||
           (before!=PAGE_READONLY && before!=PAGE_WRITECOPY && before!=PAGE_READWRITE)) _exit(1);
        pf326a_snapshot(addr,size);
        pf326a_begin=begin; pf326a_end=end; pf326a_old=before;
    }
    else
    {
        begin=pf326a_begin; end=pf326a_end;
        memcpy(&saved,(void *)slots[2],sizeof(saved));
        if(requested!=pf326a_old || saved!=requested || (ULONG_PTR)base!=begin || size!=end-begin ||
           !pf325a_query_range(begin,end,&before) ||
           (before!=PAGE_WRITECOPY && before!=PAGE_READWRITE)) _exit(1);
        pf326a_verify();
    }
    status=NtProtectVirtualMemory(NtCurrentProcess(),&base,&size,requested,&old);
    fprintf(stderr,"PF326A_NATIVE_PROTECT_STATUS stage=%u status=%08x old=%lx\n",pf326a_stage,(unsigned int)status,(unsigned long)old);
    if(status || (ULONG_PTR)base!=begin || size!=end-begin || old!=before ||
       !pf325a_query_range(begin,end,&post) ||
       (post!=requested && !(requested==PAGE_READWRITE && post==PAGE_WRITECOPY))) _exit(1);
    memcpy((void *)slots[0],&base,sizeof(base));
    memcpy((void *)slots[1],&size,sizeof(size));
    memcpy((void *)slots[2],&old,sizeof(old));
    if(memcmp((void *)slots[0],&base,sizeof(base)) || memcmp((void *)slots[1],&size,sizeof(size)) ||
       memcmp((void *)slots[2],&old,sizeof(old))) _exit(1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    fprintf(stderr,"PF326A_GUEST_OUTPUT_READBACK_OK stage=%u\n",pf326a_stage);
    fprintf(stderr,"PF326A_HOST_X18_UNCHANGED stage=%u\n",pf326a_stage);
    fprintf(stderr,"PF326A_RETURN_TO_PE stage=%u\n",pf326a_stage);
    pf326a_stage++;
    pf292a_armed=pf326a_stage==2?51:50;
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>48","phase>50")
one("((phase==46 || phase==47 || phase==48) && a->service==0x50))","((phase==46 || phase==47 || phase==48 || phase==49 || phase==50) && a->service==0x50))")
one("    if((phase==45 || phase==46) && a->service==0x6c)\n    {",r'''    if((phase==49 || phase==50) && a->service==0x50)
    {
        if(phase==49)
        {
            pf325a_final_ledger();
            fprintf(stderr,"PF325A_NEXT_PE_BOUNDARY kind=1 service=50\n");
        }
        fprintf(stderr,"PF326A_NATIVE_IAT_PROTECT_SERVICE_MATCH_OK stage=%u\n",pf326a_stage);
        return pf326a_protect(a,host_x18);
    }
    if((phase==45 || phase==46) && a->service==0x6c)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#48","cbnz w10,59f"]
new=[]
for phase,label in [(50,57),(49,58)]:
    new += [f"sub w10,w10,#{phase}",f"cbnz w10,{label}f","sub x10,x8,#0x50","cbz x10,97f","b 98f",f"{label}:","adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]
one(''.join(map(asm,old)),''.join(map(asm,new+old)))
one("pf292a_armed>49 || host_x18","pf292a_armed>51 || host_x18")
one(r'''    if(pf325a_compare_count)
    {
        if(kind!=1)''',r'''    if(pf325a_compare_count && !pf326a_stage)
    {
        if(kind!=1)''')
one(r'''    pf295a_stop(pf325a_restore_count?"kernelbase-relocation-next-boundary":''',r'''    if(pf326a_stage)
    {
        ULONG prot;
        if(kind!=1 || pf326a_stage!=2 ||
           !pf325a_query_range(pf326a_begin,pf326a_end,&prot) || prot!=pf326a_old) _exit(1);
        pf326a_verify();
        fprintf(stderr,"PF326A_IAT_ORIGINAL_PROTECTION_OK\n");
        fprintf(stderr,"PF326A_FIXED_NATIVE_IAT_OK count=%u\n",pf326a_count);
        fprintf(stderr,"PF326A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
    }
    pf295a_stop(pf326a_stage?"native-iat-next-boundary":pf325a_restore_count?"kernelbase-relocation-next-boundary":''')
p.write_text(s)
print("PF326A_SOURCE_READY native kernelbase IAT protection and readback")
