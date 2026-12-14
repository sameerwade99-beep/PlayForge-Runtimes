#!/usr/bin/env python3
"""Continue a bounded sequence of native PE section protection requests."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "SIZE_T size = sec[i].SizeOfRawData;" in loader
assert "&size, PAGE_READWRITE, &protect_old[i]" in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static BOOL pf319a_done;", "static BOOL pf319a_done;\nstatic unsigned int pf320a_count,pf320a_total;")
# Preserve the proven first-section handler, recording the PE section count.
one("    pf319a_done=TRUE;", "    if(nt.FileHeader.NumberOfSections>32) _exit(1);\n    pf320a_total=nt.FileHeader.NumberOfSections;\n    pf319a_done=TRUE;")
# Derive the next-section handler from the previously device-verified routine.
start=s.index("static NTSTATUS pf319a_protect_image(")
end=s.index("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",start)
fn=s[start:end]
def change(a,b):
    global fn
    assert fn.count(a)==1,(a,fn.count(a))
    fn=fn.replace(a,b)
fn=fn.replace("pf319a_protect_image","pf320a_protect_next").replace("PF319A_","PF320A_").replace("PF319A rejected","PF320A rejected").replace("PF319A unexpected","PF320A unexpected")
change("    unsigned int i,j;","    unsigned int i,j,index=pf320a_count+1;")
change("!pf318a_count || pf319a_done || !image ||","!pf318a_count || !pf319a_done || !image || index>4 || index>=pf320a_total ||")
change("       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||","       nt.FileHeader.NumberOfSections!=pf320a_total ||\n       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||")
change("    if(section_off>mbi.RegionSize || sizeof(sec)>mbi.RegionSize-section_off) _exit(1);","    if(section_off>mbi.RegionSize || pf320a_total>(mbi.RegionSize-section_off)/sizeof(sec)) _exit(1);\n    section_off+=index*sizeof(sec);")
change('    fprintf(stderr,"PF320A_PROTECT_REQUEST base=%p size=%lu new=%lx\\n",base,(unsigned long)size,(unsigned long)a->a[3]);','    fprintf(stderr,"PF320A_PROTECT_REQUEST index=%u base=%p size=%lu new=%lx\\n",index+1,base,(unsigned long)size,(unsigned long)a->a[3]);')
change('    fprintf(stderr,"PF320A_OWNED_FIRST_SECTION_OK rva=%lx raw=%lu old=%lx\\n",\n            (unsigned long)sec.VirtualAddress,(unsigned long)size,(unsigned long)before);','    fprintf(stderr,"PF320A_OWNED_NEXT_SECTION_OK index=%u total=%u rva=%lx raw=%lu old=%lx\\n",\n            index+1,pf320a_total,(unsigned long)sec.VirtualAddress,(unsigned long)size,(unsigned long)before);')
change('    fprintf(stderr,"PF320A_NATIVE_PROTECT_STATUS=%08x old=%lx base=%p size=%lu\\n",\n            (unsigned int)status,(unsigned long)old,base,(unsigned long)size);','    fprintf(stderr,"PF320A_NATIVE_PROTECT_STATUS index=%u status=%08x old=%lx base=%p size=%lu\\n",\n            index+1,(unsigned int)status,(unsigned long)old,base,(unsigned long)size);')
change('    fprintf(stderr,"PF320A_NATIVE_RW_NX_READBACK_OK protection=%lx\\n",(unsigned long)post);','    fprintf(stderr,"PF320A_NATIVE_RW_NX_READBACK_OK index=%u protection=%lx\\n",index+1,(unsigned long)post);')
change('    fprintf(stderr,"PF320A_GUEST_OUTPUT_READBACK_OK\\n");','    fprintf(stderr,"PF320A_GUEST_OUTPUT_READBACK_OK index=%u\\n",index+1);')
change("    if(nt.FileHeader.NumberOfSections>32) _exit(1);\n    pf320a_total=nt.FileHeader.NumberOfSections;\n    pf319a_done=TRUE;\n    pf292a_armed=36;","    pf320a_count++;\n    pf292a_armed=(pf320a_count==4 || pf320a_count+1==pf320a_total)?37:36;")
change('    fprintf(stderr,"PF320A_HOST_X18_UNCHANGED\\n");\n    fprintf(stderr,"PF320A_RETURN_TO_PE\\n");','    fprintf(stderr,"PF320A_HOST_X18_UNCHANGED index=%u\\n",index+1);\n    fprintf(stderr,"PF320A_RETURN_TO_PE index=%u\\n",index+1);')
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",fn+"static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(")
one("phase>35","phase>36")
one("((phase==34 || phase==35) && a->service==0x50))","((phase==34 || phase==35 || phase==36) && a->service==0x50))")
one("    if((phase==34 || phase==35) && a->service==0x50)\n    {",r'''    if(phase==36 && a->service==0x50)
    {
        if(!pf320a_count)
        {
            fprintf(stderr,"PF319A_NEXT_PE_BOUNDARY kind=1 service=50\n");
            fprintf(stderr,"PF319A_FIXED_PROTECT_RETURN_OK\n");
        }
        fprintf(stderr,"PF320A_NATIVE_PROTECT_SERVICE_MATCH_OK index=%u\n",pf320a_count+2);
        return pf320a_protect_next(a,host_x18);
    }
    if((phase==34 || phase==35) && a->service==0x50)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#35","cbnz w10,72f"]
new=["sub w10,w10,#36","cbnz w10,71f","sub x10,x8,#0x50","cbz x10,97f","b 98f","71:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>36 || host_x18","pf292a_armed>37 || host_x18")
one(r'''    pf295a_stop(pf319a_done?"image-protect-next-boundary":''',r'''    if(pf319a_done)
    {
        fprintf(stderr,"PF320A_NEXT_PE_BOUNDARY kind=%u service=%lx additional=%u total=%u\n",
                kind,(unsigned long)service,pf320a_count,pf320a_total);
        if(kind!=1 || !pf320a_count) _exit(1);
        if(pf320a_count+1==pf320a_total)
            fprintf(stderr,"PF320A_ALL_SECTIONS_WRITABLE_OK\n");
        else if(pf320a_count==4)
            fprintf(stderr,"PF320A_PROTECT_BUDGET_REACHED\n");
        else if(service!=0x50)
            fprintf(stderr,"PF320A_NEXT_DISTINCT_SERVICE_OBSERVED\n");
        else _exit(1);
        fprintf(stderr,"PF320A_FIXED_PROTECT_BATCH_OK additional=%u total=%u\n",pf320a_count,pf320a_total);
    }
    pf295a_stop(pf320a_count?"image-protect-batch-next-boundary":pf319a_done?"image-protect-next-boundary":''')
p.write_text(s)
print("PF320A_SOURCE_READY syscall=0x50 max_additional=4")
