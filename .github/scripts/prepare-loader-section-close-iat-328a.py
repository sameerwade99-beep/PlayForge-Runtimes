#!/usr/bin/env python3
"""Continue bounded native IAT tests through owned image-section closes."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x000f NtClose(long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "if (mapping) NtClose( mapping );" in (root/"dlls/ntdll/loader.c").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static SIZE_T pf327a_source_size;",r'''static SIZE_T pf327a_source_size;
static unsigned int pf328a_closed;
static BOOL pf328a_kernelbase_closed,pf328a_kernel32_closed;''')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf328a_close_section(const struct pf293a_args *a,ULONG64 host_x18)
{
    HANDLE h=(HANDLE)a->a[0];
    SECTION_IMAGE_INFORMATION info;
    SIZE_T len=0,sz;
    ULONG_PTR base,after;
    unsigned int file_size;
    BOOL kernelbase;
    NTSTATUS status,check;
    const IMAGE_NT_HEADERS64 *nt;
    if(!h || !pf327a_pairs || !pf324a_map_done || !pf316a_done || pf328a_closed>=2) _exit(1);
    fprintf(stderr,"PF328A_CLOSE_REQUEST handle=%p pairs=%u\n",h,pf327a_pairs);
    if(h==pf324a_kernelbase_section && !pf328a_kernelbase_closed)
    {
        kernelbase=TRUE; base=(ULONG_PTR)pf324a_kernelbase_base;
        sz=pf324a_kernelbase_size; file_size=4456448;
    }
    else if(h==pf314a_kernel32_section && !pf328a_kernel32_closed && pf328a_kernelbase_closed)
    {
        kernelbase=FALSE; base=(ULONG_PTR)pf317a_kernel32_base;
        sz=0x1e0000; file_size=2162688;
    }
    else { fprintf(stderr,"PF328A_UNSUPPORTED_CLOSE_HANDLE=%p\n",h); _exit(1); }
    memset(&info,0,sizeof(info));
    check=NtQuerySection(h,SectionImageInformation,&info,sizeof(info),&len);
    if(check || len!=sizeof(info) || info.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       info.ImageFileSize!=file_size || !(info.ImageCharacteristics&IMAGE_FILE_DLL) ||
       !info.ImageContainsCode) _exit(1);
    nt=pf326a_headers(base,sz);
    if(nt->OptionalHeader.AddressOfEntryPoint!=(kernelbase?0x83c4c:0x3acbc)) _exit(1);
    fprintf(stderr,"PF328A_OWNED_SECTION_OK module=%s\n",kernelbase?"kernelbase.dll":"kernel32.dll");
    status=NtClose(h);
    fprintf(stderr,"PF328A_NATIVE_CLOSE_STATUS=%08x\n",(unsigned int)status);
    if(status) _exit(1);
    len=0;
    check=NtQuerySection(h,SectionImageInformation,&info,sizeof(info),&len);
    fprintf(stderr,"PF328A_POST_CLOSE_QUERY_STATUS=%08x\n",(unsigned int)check);
    if(check!=STATUS_INVALID_HANDLE) _exit(1);
    nt=pf326a_headers(base,sz);
    if(!pf326a_available(base,sz,nt->OptionalHeader.AddressOfEntryPoint)) _exit(1);
    if(kernelbase) { pf328a_kernelbase_closed=TRUE; pf324a_kernelbase_section=NULL; }
    else { pf328a_kernel32_closed=TRUE; pf314a_kernel32_section=NULL; }
    if(pf326a_count) pf326a_verify();
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf328a_closed++;
    fprintf(stderr,"PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK module=%s\n",kernelbase?"kernelbase.dll":"kernel32.dll");
    fprintf(stderr,"PF328A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF328A_RETURN_TO_PE closed=%u\n",pf328a_closed);
    pf326a_stage=0;
    pf326a_count=0;
    pf292a_armed=51;
    return status;
}
static void pf328a_finish_pair(ULONG_PTR service)
{
    if(pf326a_stage==2)
    {
        pf327a_complete(1,service);
        /* Keep the original 327A proof at its actual first completed frontier. */
        if(pf327a_pairs==1) pf327a_boundary(1,service);
    }
    else if(pf326a_stage || !pf328a_closed)
    { fprintf(stderr,"PF328A_INCOMPLETE_IAT stage=%u service=%lx\n",pf326a_stage,(unsigned long)service); _exit(1); }
}
static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase==49 || phase==50 || phase==51) && a->service==0x50))","phase==49 || phase==50 || phase==51) && a->service==0x50) || (phase==51 && a->service==0x0f))")
one(r'''    if(phase==51 && a->service==0x50)
    {
        pf327a_complete(1,a->service);''',r'''    if(phase==51 && a->service==0x0f)
    {
        pf328a_finish_pair(a->service);
        fprintf(stderr,"PF328A_NATIVE_CLOSE_SERVICE_MATCH_OK\n");
        return pf328a_close_section(a,host_x18);
    }
    if(phase==51 && a->service==0x50)
    {
        pf328a_finish_pair(a->service);''')
# Keep the previous proof at the first boundary but never call a budget stop success for an incomplete new phase.
one('            pf327a_boundary(1,a->service);\n            pf295a_stop("unified-iat-budget");','            pf327a_boundary(1,a->service);\n            fprintf(stderr,"PF328A_BUDGET_REACHED pairs=%u closed=%u\\n",pf327a_pairs,pf328a_closed);\n            _exit(1);')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#51","cbnz w10,56f","sub x10,x8,#0x50","cbz x10,97f","b 98f"]
new=old[:-1]+["sub x10,x8,#0x0f","cbz x10,97f","b 98f"]
one(''.join(map(asm,old)),''.join(map(asm,new)))
one(r'''    if(pf326a_stage)
    {
        if(pf326a_stage!=2 || kind!=1)
        {
            fprintf(stderr,"PF327A_INCOMPLETE_IAT kind=%u service=%lx stage=%u pairs=%u\n",kind,(unsigned long)service,pf326a_stage,pf327a_pairs);
            _exit(1);
        }
        pf327a_complete(kind,service);
        pf327a_boundary(kind,service);
    }''',r'''    if(pf326a_stage || pf328a_closed)
    {
        if(kind!=1 || (pf326a_stage!=0 && pf326a_stage!=2))
        {
            fprintf(stderr,"PF327A_INCOMPLETE_IAT kind=%u service=%lx stage=%u pairs=%u\n",kind,(unsigned long)service,pf326a_stage,pf327a_pairs);
            _exit(1);
        }
        pf328a_finish_pair(service);
        pf327a_boundary(kind,service);
        fprintf(stderr,"PF328A_NATIVE_FRONTIER kind=%u service=%lx closed=%u pairs=%u entries=%u\n",
                kind,(unsigned long)service,pf328a_closed,pf327a_pairs,pf327a_entries);
        if(!pf328a_kernelbase_closed || !pf328a_closed) _exit(1);
        fprintf(stderr,"PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK closed=%u pairs=%u entries=%u\n",pf328a_closed,pf327a_pairs,pf327a_entries);
    }''')
# After close stage is zero, avoid re-entering the earlier final relocation check.
one("if(pf325a_compare_count && !pf326a_stage)","if(pf325a_compare_count && !pf326a_stage && !pf328a_closed)")
one('pf295a_stop(pf326a_stage?"native-iat-next-boundary":','pf295a_stop(pf328a_closed?"section-close-iat-next-boundary":pf326a_stage?"native-iat-next-boundary":')
p.write_text(s)
print("PF328A_SOURCE_READY bounded section close and IAT continuation")
