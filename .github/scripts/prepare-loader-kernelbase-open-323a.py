#!/usr/bin/env python3
"""Continue the original loader through the expected pinned kernelbase read-only open."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0033 NtOpenFile(ptr long ptr ptr long long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
loader=(root/"dlls/ntdll/loader.c").read_text()
assert "status = fixup_imports( wm, load_path );" in loader
assert "FILE_SHARE_READ | FILE_SHARE_DELETE," in loader
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static unsigned int pf322a_count,pf322a_reloc_count;",r'''static unsigned int pf322a_count,pf322a_reloc_count;
static BOOL pf323a_done;
static HANDLE pf323a_kernelbase_file;''')
start=s.index("static NTSTATUS pf312a_open_kernel32(")
# Copy just the proven open routine, not the later handlers inserted before the dispatcher.
end=s.index("\n}\n",start)+3
fn=s[start:end]
def change(a,b):
    global fn
    assert fn.count(a)==1,(a,fn.count(a))
    fn=fn.replace(a,b)
fn=fn.replace("pf312a_open_kernel32","pf323a_open_kernelbase").replace("PF312A","PF323A").replace("kernel32.dll","kernelbase.dll").replace("KERNEL32","KERNELBASE").replace("2162688","4456448")
change("if(pf312a_done || !pf311a_done ||","if(pf323a_done || pf322a_count!=12 || !pf322a_reloc_count ||")
change("    pf312a_kernel32_file=handle;\n    pf312a_done=TRUE;\n    pf292a_armed=28;","    pf323a_kernelbase_file=handle;\n    pf323a_done=TRUE;\n    pf292a_armed=40;")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",fn+"\nstatic NTSTATUS __attribute__((used,noinline)) pf293a_first_service(")
one("phase>38","phase>39")
one("((phase==34 || phase==35 || phase==36 || phase==37 || phase==38) && a->service==0x50))","((phase==34 || phase==35 || phase==36 || phase==37 || phase==38) && a->service==0x50) || (phase==39 && a->service==0x33))")
assert "a->service==0x33?(ULONG_PTR)NtOpenFile:" in s
one("    if(phase==38 && a->service==0x50)\n    {",r'''    if(phase==39 && a->service==0x33)
    {
        unsigned int i;
        ULONG prot;
        if(pf322a_count!=12 || !pf322a_reloc_count) _exit(1);
        fprintf(stderr,"PF322A_NEXT_PE_BOUNDARY kind=1 service=33 restored=12\n");
        for(i=0;i<12;i++)
        {
            if(!pf319a_query_range(pf321a_begin[i],pf321a_end[i],&prot) ||
               (prot!=pf321a_old[i] && !(pf321a_old[i]==PAGE_READWRITE && prot==PAGE_WRITECOPY))) _exit(1);
            fprintf(stderr,"PF322A_FINAL_PROTECTION_LEDGER_OK index=%u\n",i+1);
        }
        pf322a_verify_relocations();
        fprintf(stderr,"PF322A_FIXED_RELOCATION_RESTORE_OK total=12\n");
        fprintf(stderr,"PF323A_NATIVE_OPEN_SERVICE_MATCH_OK\n");
        return pf323a_open_kernelbase(a,host_x18);
    }
    if(phase==38 && a->service==0x50)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#38","cbnz w10,69f"]
new=["sub w10,w10,#39","cbnz w10,68f","sub x10,x8,#0x33","cbz x10,97f","b 98f","68:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>39 || host_x18","pf292a_armed>40 || host_x18")
one(r'''    if(pf322a_count)
    {
        unsigned int i;''',r'''    if(pf322a_count && !pf323a_done)
    {
        unsigned int i;''')
one(r'''    pf295a_stop(pf322a_count?"relocation-restore-next-boundary":''',r'''    if(pf323a_done)
    {
        FILE_STANDARD_INFORMATION info;
        IO_STATUS_BLOCK io={0};
        if(kind!=1 || !pf323a_kernelbase_file ||
           NtQueryInformationFile(pf323a_kernelbase_file,&io,&info,sizeof(info),FileStandardInformation) ||
           io.Status || io.Information<sizeof(info) || info.Directory || info.EndOfFile.QuadPart!=4456448) _exit(1);
        fprintf(stderr,"PF323A_LIVE_KERNELBASE_HANDLE_OK\n");
        fprintf(stderr,"PF323A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF323A_FIXED_KERNELBASE_OPEN_RETURN_OK\n");
    }
    pf295a_stop(pf323a_done?"kernelbase-open-next-boundary":pf322a_count?"relocation-restore-next-boundary":''')
p.write_text(s)
print("PF323A_SOURCE_READY syscall=0x33")
