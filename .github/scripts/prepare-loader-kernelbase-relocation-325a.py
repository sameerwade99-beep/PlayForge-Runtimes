#!/usr/bin/env python3
"""Bounded native kernelbase comparison, relocation and protection-restore diagnostic."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static SIZE_T pf324a_kernelbase_size;",r'''static SIZE_T pf324a_kernelbase_size;
static unsigned int pf325a_compare_count,pf325a_total,pf325a_write_count,pf325a_restore_count,pf325a_reloc_count;
static ULONG pf325a_old[32];
static ULONG_PTR pf325a_begin[32],pf325a_end[32];
static ULONG64 pf325a_delta;
static struct { ULONG_PTR address; ULONG64 expected; } pf325a_reloc[4096];''')
def extract(signature,newname,replacements):
    start=s.index(signature)
    end=s.index("\n}\n",start)+3
    f=s[start:end]
    name=signature.split("(")[0].split()[-1]
    f=f.replace(name,newname)
    for a,b in replacements:
        assert a in f,a
        f=f.replace(a,b)
    return f+"\n"
f=extract("static NTSTATUS pf318a_compare_next(","pf325a_compare",[
    ("PF318A","PF325A"),("pf318a_count","pf325a_compare_count"),("!pf317a_done || !pf316a_done || !pf317a_kernel32_base || index>4","!pf324a_map_done || !pf324a_kernelbase_base || index>8"),
    ("right!=pf317a_kernel32_base","right!=pf324a_kernelbase_base"),
    ("left!=pf292a_ntdll_base && left!=pf292a_teb->Peb->ImageBaseAddress","left!=pf292a_ntdll_base && left!=pf292a_teb->Peb->ImageBaseAddress && left!=pf317a_kernel32_base"),
    ("pf292a_armed=pf325a_compare_count==4?35:34;","pf292a_armed=46;")])
f+=extract("static BOOL pf319a_query_range(","pf325a_query_range",[("pf317a_kernel32_base","pf324a_kernelbase_base")])
f+=extract("static BOOL pf322a_owned(","pf325a_owned",[
    ("i<12","i<pf325a_total"),("pf321a_begin","pf325a_begin"),("pf321a_end","pf325a_end")])
f+=extract("static void pf322a_snapshot_relocations(","pf325a_snapshot_relocations",[
    ("PF322A","PF325A"),("pf322a_","pf325a_"),("pf317a_kernel32_base","pf324a_kernelbase_base"),
    ("pf321a_count!=7 || pf320a_total!=12","!pf325a_total || pf325a_write_count!=pf325a_total"),
    ("i<12","i<pf325a_total"),("pf319a_query_range","pf325a_query_range"),
    ("pf321a_begin","pf325a_begin"),("pf321a_end","pf325a_end"),("0x1e0000","0x3e0000")])
f+=extract("static void pf322a_verify_relocations(","pf325a_verify_relocations",[
    ("PF322A","PF325A"),("pf322a_","pf325a_")])
f+=extract("static NTSTATUS pf319a_protect_image(","pf325a_protect",[
    ("PF319A","PF325A"),("pf317a_kernel32_base","pf324a_kernelbase_base"),
    ("!pf317a_done || !pf318a_count || pf319a_done || !image","!pf324a_map_done || !pf325a_compare_count || !image || pf325a_write_count>=32"),
    ("0x1e0000","0x3e0000"),("0x3acbc","0x83c4c"),
    ("    if(section_off>mbi.RegionSize || sizeof(sec)>mbi.RegionSize-section_off) _exit(1);",
     "    if(!pf325a_total) pf325a_total=nt.FileHeader.NumberOfSections;\n    if(pf325a_total>32 || pf325a_total!=nt.FileHeader.NumberOfSections || pf325a_write_count>=pf325a_total || section_off>mbi.RegionSize || pf325a_total>(mbi.RegionSize-section_off)/sizeof(sec)) _exit(1);\n    section_off+=pf325a_write_count*sizeof(sec);"),
    ("pf319a_query_range","pf325a_query_range"),
    ("    rounded_size=end-begin;","    if(pf325a_write_count && begin<pf325a_end[pf325a_write_count-1]) _exit(1);\n    rounded_size=end-begin;"),
    ("PF325A_OWNED_FIRST_SECTION_OK rva=%lx raw=%lu old=%lx\\n","PF325A_OWNED_SECTION_OK rva=%lx raw=%lu old=%lx\\n"),
    ("    pf319a_done=TRUE;\n    pf292a_armed=36;",
     "    pf325a_old[pf325a_write_count]=old;\n    pf325a_begin[pf325a_write_count]=begin;\n    pf325a_end[pf325a_write_count]=end;\n    pf325a_write_count++;\n    fprintf(stderr,\"PF325A_WRITE_LEDGER_OK index=%u total=%u\\n\",pf325a_write_count,pf325a_total);\n    if(pf325a_write_count==pf325a_total) { pf325a_snapshot_relocations(); pf292a_armed=48; }\n    else pf292a_armed=47;")])
f+=extract("static NTSTATUS pf322a_restore(","pf325a_restore",[
    ("PF322A","PF325A"),("pf322a_count","pf325a_restore_count"),("pf321a_count!=7 || pf320a_total!=12 || i>=12","!pf325a_total || pf325a_write_count!=pf325a_total || i>=pf325a_total"),
    ("pf321a_old","pf325a_old"),("pf321a_begin","pf325a_begin"),("pf321a_end","pf325a_end"),("pf319a_query_range","pf325a_query_range"),
    ("pf292a_armed=pf325a_restore_count==12?39:38;","pf292a_armed=pf325a_restore_count==pf325a_total?49:48;")])
# Independent readback after the entire restore sequence.
f+=r'''static void pf325a_final_ledger(void)
{
    unsigned int i;
    ULONG prot;
    if(!pf325a_total || pf325a_restore_count!=pf325a_total || pf325a_write_count!=pf325a_total) _exit(1);
    for(i=0;i<pf325a_total;i++)
    {
        if(!pf325a_query_range(pf325a_begin[i],pf325a_end[i],&prot) ||
           (prot!=pf325a_old[i] && !(pf325a_old[i]==PAGE_READWRITE && prot==PAGE_WRITECOPY))) _exit(1);
        fprintf(stderr,"PF325A_FINAL_PROTECTION_LEDGER_OK index=%u\n",i+1);
    }
    pf325a_verify_relocations();
    fprintf(stderr,"PF325A_FIXED_KERNELBASE_RELOCATION_RESTORE_OK total=%u relocations=%u\n",pf325a_total,pf325a_reloc_count);
}
'''
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",f+"\nstatic NTSTATUS __attribute__((used,noinline)) pf293a_first_service(")
one("phase>44","phase>48")
one("(phase==44 && a->service==0x28))","(phase==44 && a->service==0x28) || ((phase==45 || phase==46) && a->service==0x6c) || ((phase==46 || phase==47 || phase==48) && a->service==0x50))")
one("    if(phase==40 && a->service==0x39)\n    {",r'''    if((phase==45 || phase==46) && a->service==0x6c)
    {
        if(!pf325a_compare_count)
        {
            if(!pf324a_map_done || !pf324a_id_done || !pf324a_section_done ||
               !pf324a_query_done || !pf324a_close_done || pf323a_kernelbase_file ||
               !pf324a_kernelbase_base || pf324a_kernelbase_size!=0x3e0000) _exit(1);
            fprintf(stderr,"PF324A_NEXT_PE_BOUNDARY kind=1 service=6c\n");
            fprintf(stderr,"PF324A_FIXED_KERNELBASE_MAP_BATCH_OK\n");
        }
        fprintf(stderr,"PF325A_NATIVE_COMPARE_SERVICE_MATCH_OK index=%u\n",pf325a_compare_count+1);
        return pf325a_compare(a,host_x18);
    }
    if((phase==46 || phase==47) && a->service==0x50)
    {
        fprintf(stderr,"PF325A_NATIVE_PROTECT_SERVICE_MATCH_OK index=%u\n",pf325a_write_count+1);
        return pf325a_protect(a,host_x18);
    }
    if(phase==48 && a->service==0x50)
    {
        if(!pf325a_restore_count) pf325a_verify_relocations();
        fprintf(stderr,"PF325A_NATIVE_RESTORE_SERVICE_MATCH_OK index=%u\n",pf325a_restore_count+1);
        return pf325a_restore(a,host_x18);
    }
    if(phase==40 && a->service==0x39)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#44","cbnz w10,63f"]
new=[]
for phase,services,label in [(48,[0x50],59),(47,[0x50],60),(46,[0x6c,0x50],61),(45,[0x6c],62)]:
    new += [f"sub w10,w10,#{phase}",f"cbnz w10,{label}f"]
    for svc in services:
        new += [f"sub x10,x8,#{hex(svc)}","cbz x10,97f"]
    new += ["b 98f",f"{label}:","adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]
one(''.join(map(asm,old)),''.join(map(asm,new+old)))
one("pf292a_armed>45 || host_x18","pf292a_armed>49 || host_x18")
one(r'''    if(pf324a_map_done)
    {
        if(kind!=1''',r'''    if(pf324a_map_done && !pf325a_compare_count)
    {
        if(kind!=1''')
one(r'''    pf295a_stop(pf324a_map_done?"kernelbase-map-next-boundary":''',r'''    if(pf325a_compare_count)
    {
        if(kind!=1) _exit(1);
        pf325a_final_ledger();
        fprintf(stderr,"PF325A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
    }
    pf295a_stop(pf325a_restore_count?"kernelbase-relocation-next-boundary":pf324a_map_done?"kernelbase-map-next-boundary":''')
p.write_text(s)
print("PF325A_SOURCE_READY bounded kernelbase compare, relocate, restore")
