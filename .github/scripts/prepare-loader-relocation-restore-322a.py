#!/usr/bin/env python3
"""Validate the original loader's DIR64 relocation pass, then restore all recorded protections."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "&size, protect_old[i], &protect_old[i]" in loader
assert "case IMAGE_REL_BASED_DIR64:" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static ULONG_PTR pf321a_begin[12],pf321a_end[12];",r'''static ULONG_PTR pf321a_begin[12],pf321a_end[12];
static unsigned int pf322a_count,pf322a_reloc_count;
static ULONG64 pf322a_delta;
static struct { ULONG_PTR address; ULONG64 expected; } pf322a_reloc[4096];''')
one("static NTSTATUS pf321a_protect_remaining(",r'''static BOOL pf322a_owned(ULONG_PTR ptr,SIZE_T len)
{
    unsigned int i;
    if(!len || ptr>~(ULONG_PTR)0-len) return FALSE;
    for(i=0;i<12;i++)
        if(ptr>=pf321a_begin[i] && ptr<pf321a_end[i] && len<=pf321a_end[i]-ptr)
            return TRUE;
    return FALSE;
}

static void pf322a_snapshot_relocations(void)
{
    ULONG_PTR image=(ULONG_PTR)pf317a_kernel32_base, cursor,end,target;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    IMAGE_BASE_RELOCATION block;
    IMAGE_DATA_DIRECTORY dir;
    ULONG prot;
    unsigned int i,j,count;
    USHORT entry;
    ULONG64 before;
    if(pf321a_count!=7 || pf320a_total!=12 || pf322a_reloc_count) _exit(1);
    for(i=0;i<12;i++)
        if(!pf319a_query_range(pf321a_begin[i],pf321a_end[i],&prot) ||
           (prot!=PAGE_READWRITE && prot!=PAGE_WRITECOPY)) _exit(1);
    /* The unchanged header was independently checked by the preceding protection handler. */
    memcpy(&dos,(void *)image,sizeof(dos));
    if(dos.e_magic!=IMAGE_DOS_SIGNATURE || dos.e_lfanew<0 ||
       (ULONG_PTR)dos.e_lfanew>0x10000-sizeof(nt)) _exit(1);
    memcpy(&nt,(void *)(image+dos.e_lfanew),sizeof(nt));
    if(nt.Signature!=IMAGE_NT_SIGNATURE || nt.OptionalHeader.SizeOfImage!=0x1e0000 ||
       nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_BASERELOC) _exit(1);
    dir=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if(!dir.VirtualAddress || !dir.Size || dir.VirtualAddress>=0x1e0000 ||
       dir.Size>0x1e0000-dir.VirtualAddress ||
       !pf322a_owned(image+dir.VirtualAddress,dir.Size)) _exit(1);
    cursor=image+dir.VirtualAddress;
    end=cursor+dir.Size;
    pf322a_delta=(ULONG64)image-nt.OptionalHeader.ImageBase;
    if(!pf322a_delta) _exit(1);
    while(cursor<end)
    {
        if(end-cursor<sizeof(block)) _exit(1);
        memcpy(&block,(void *)cursor,sizeof(block));
        if(!block.SizeOfBlock)
        {
            while(cursor<end) if(*(const unsigned char *)cursor++) _exit(1);
            break;
        }
        if(block.SizeOfBlock<sizeof(block) || block.SizeOfBlock>end-cursor ||
           (block.SizeOfBlock-sizeof(block))%sizeof(entry) ||
           block.VirtualAddress>=0x1e0000) _exit(1);
        count=(block.SizeOfBlock-sizeof(block))/sizeof(entry);
        for(i=0;i<count;i++)
        {
            memcpy(&entry,(void *)(cursor+sizeof(block)+i*sizeof(entry)),sizeof(entry));
            if((entry>>12)==IMAGE_REL_BASED_ABSOLUTE) continue;
            if((entry>>12)!=IMAGE_REL_BASED_DIR64 || pf322a_reloc_count>=4096) _exit(1);
            target=image+block.VirtualAddress+(entry&0xfff);
            if(!pf322a_owned(target,sizeof(before)) ||
               (target<end && target+sizeof(before)>image+dir.VirtualAddress)) _exit(1);
            for(j=0;j<pf322a_reloc_count;j++)
                if(target<pf322a_reloc[j].address+sizeof(before) &&
                   pf322a_reloc[j].address<target+sizeof(before)) _exit(1);
            memcpy(&before,(void *)target,sizeof(before));
            pf322a_reloc[pf322a_reloc_count].address=target;
            pf322a_reloc[pf322a_reloc_count++].expected=before+pf322a_delta;
        }
        cursor+=block.SizeOfBlock;
    }
    if(!pf322a_reloc_count) _exit(1);
    fprintf(stderr,"PF322A_RELOCATION_SNAPSHOT_OK count=%u delta=%llx\n",pf322a_reloc_count,(unsigned long long)pf322a_delta);
}

static void pf322a_verify_relocations(void)
{
    unsigned int i;
    ULONG64 got;
    if(!pf322a_reloc_count) _exit(1);
    for(i=0;i<pf322a_reloc_count;i++)
    {
        memcpy(&got,(void *)pf322a_reloc[i].address,sizeof(got));
        if(got!=pf322a_reloc[i].expected)
        { fprintf(stderr,"PF322A_RELOCATION_MISMATCH index=%u\n",i); _exit(1); }
    }
    fprintf(stderr,"PF322A_NATIVE_DIR64_READBACK_OK count=%u\n",pf322a_reloc_count);
}

static NTSTATUS pf321a_protect_remaining(''')
one("    pf321a_count++;\n    pf292a_armed=pf321a_count==7?38:37;","    pf321a_count++;\n    if(pf321a_count==7) pf322a_snapshot_relocations();\n    pf292a_armed=pf321a_count==7?38:37;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf322a_restore(const struct pf293a_args *a,ULONG64 host_x18)
{
    unsigned int i=pf322a_count,j,k;
    ULONG_PTR slots[3]={a->a[1],a->a[2],a->a[4]},begin,end,after;
    SIZE_T widths[3]={sizeof(void *),sizeof(SIZE_T),sizeof(ULONG)};
    SIZE_T size;
    void *base;
    ULONG before=0,old=0,post=0,requested=(ULONG)a->a[3],saved;
    NTSTATUS status;
    if(pf321a_count!=7 || pf320a_total!=12 || i>=12 ||
       (HANDLE)a->a[0]!=NtCurrentProcess() || a->a[3]!=pf321a_old[i] ||
       (requested!=PAGE_EXECUTE_READ && requested!=PAGE_READONLY &&
        requested!=PAGE_WRITECOPY && requested!=PAGE_READWRITE)) _exit(1);
    for(j=0;j<3;j++)
    {
        if((slots[j]&(widths[j]-1)) || !pf297a_span(slots[j],widths[j],TRUE)) _exit(1);
        for(k=0;k<j;k++)
            if(slots[j]<slots[k]+widths[k] && slots[k]<slots[j]+widths[j]) _exit(1);
    }
    memcpy(&base,(void *)slots[0],sizeof(base));
    memcpy(&size,(void *)slots[1],sizeof(size));
    memcpy(&saved,(void *)slots[2],sizeof(saved));
    fprintf(stderr,"PF322A_RESTORE_REQUEST index=%u base=%p size=%lu new=%lx\n",i+1,base,(unsigned long)size,(unsigned long)requested);
    if(saved!=requested || (ULONG_PTR)base!=pf321a_begin[i] ||
       size!=pf321a_end[i]-pf321a_begin[i]) _exit(1);
    begin=pf321a_begin[i]; end=pf321a_end[i];
    if(!pf319a_query_range(begin,end,&before) ||
       (before!=PAGE_READWRITE && before!=PAGE_WRITECOPY)) _exit(1);
    fprintf(stderr,"PF322A_OWNED_RESTORE_RANGE_OK index=%u\n",i+1);
    status=NtProtectVirtualMemory(NtCurrentProcess(),&base,&size,requested,&old);
    fprintf(stderr,"PF322A_NATIVE_RESTORE_STATUS index=%u status=%08x old=%lx\n",i+1,(unsigned int)status,(unsigned long)old);
    if(status || (ULONG_PTR)base!=begin || size!=end-begin || old!=before ||
       !pf319a_query_range(begin,end,&post) ||
       (post!=requested && !(requested==PAGE_READWRITE && post==PAGE_WRITECOPY))) _exit(1);
    memcpy((void *)slots[0],&base,sizeof(base));
    memcpy((void *)slots[1],&size,sizeof(size));
    memcpy((void *)slots[2],&old,sizeof(old));
    if(memcmp((void *)slots[0],&base,sizeof(base)) ||
       memcmp((void *)slots[1],&size,sizeof(size)) ||
       memcmp((void *)slots[2],&old,sizeof(old))) _exit(1);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    fprintf(stderr,"PF322A_ORIGINAL_PROTECTION_READBACK_OK index=%u protection=%lx\n",i+1,(unsigned long)post);
    fprintf(stderr,"PF322A_GUEST_OUTPUT_READBACK_OK index=%u\n",i+1);
    fprintf(stderr,"PF322A_HOST_X18_UNCHANGED index=%u\n",i+1);
    fprintf(stderr,"PF322A_RETURN_TO_PE index=%u\n",i+1);
    pf322a_count++;
    pf292a_armed=pf322a_count==12?39:38;
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>37","phase>38")
one("((phase==34 || phase==35 || phase==36 || phase==37) && a->service==0x50))","((phase==34 || phase==35 || phase==36 || phase==37 || phase==38) && a->service==0x50))")
one("    if(phase==37 && a->service==0x50)\n    {",r'''    if(phase==38 && a->service==0x50)
    {
        if(!pf322a_count)
        {
            unsigned int i;
            ULONG prot;
            fprintf(stderr,"PF321A_NEXT_PE_BOUNDARY kind=1 service=50 additional=7 total=12\n");
            if(pf321a_count!=7 || pf320a_total!=12) _exit(1);
            for(i=0;i<12;i++)
            {
                if(!pf321a_old[i] || !pf321a_begin[i] || pf321a_begin[i]>=pf321a_end[i] ||
                   (i && pf321a_begin[i]<pf321a_end[i-1]) ||
                   !pf319a_query_range(pf321a_begin[i],pf321a_end[i],&prot) ||
                   (prot!=PAGE_READWRITE && prot!=PAGE_WRITECOPY)) _exit(1);
                fprintf(stderr,"PF321A_SECTION_LEDGER_OK index=%u old=%lx current=%lx\n",i+1,(unsigned long)pf321a_old[i],(unsigned long)prot);
            }
            fprintf(stderr,"PF321A_ALL_SECTIONS_WRITABLE_OK total=12\n");
            fprintf(stderr,"PF321A_FIXED_PROTECT_COMPLETE_OK additional=7 total=12\n");
            pf322a_verify_relocations();
        }
        fprintf(stderr,"PF322A_NATIVE_RESTORE_SERVICE_MATCH_OK index=%u\n",pf322a_count+1);
        return pf322a_restore(a,host_x18);
    }
    if(phase==37 && a->service==0x50)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#37","cbnz w10,70f"]
new=["sub w10,w10,#38","cbnz w10,69f","sub x10,x8,#0x50","cbz x10,97f","b 98f","69:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>38 || host_x18","pf292a_armed>39 || host_x18")
one(r'''    if(pf321a_count)
    {
        unsigned int i;''',r'''    if(pf321a_count && !pf322a_count)
    {
        unsigned int i;''')
one(r'''    pf295a_stop(pf321a_count?"image-protect-complete-next-boundary":''',r'''    if(pf322a_count)
    {
        unsigned int i;
        ULONG prot;
        fprintf(stderr,"PF322A_NEXT_PE_BOUNDARY kind=%u service=%lx restored=%u\n",kind,(unsigned long)service,pf322a_count);
        if(kind!=1 || pf322a_count!=12) _exit(1);
        for(i=0;i<12;i++)
        {
            if(!pf319a_query_range(pf321a_begin[i],pf321a_end[i],&prot) ||
               (prot!=pf321a_old[i] && !(pf321a_old[i]==PAGE_READWRITE && prot==PAGE_WRITECOPY))) _exit(1);
            fprintf(stderr,"PF322A_FINAL_PROTECTION_LEDGER_OK index=%u\n",i+1);
        }
        fprintf(stderr,"PF322A_FIXED_RELOCATION_RESTORE_OK total=12\n");
    }
    pf295a_stop(pf322a_count?"relocation-restore-next-boundary":pf321a_count?"image-protect-complete-next-boundary":''')
p.write_text(s)
print("PF322A_SOURCE_READY syscall=0x50 restore=12")
