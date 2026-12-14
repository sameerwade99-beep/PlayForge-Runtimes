#!/usr/bin/env python3
"""Reuse device-verified native handlers for the separately owned kernelbase file and section."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static HANDLE pf323a_kernelbase_file;",r'''static HANDLE pf323a_kernelbase_file;
static HANDLE pf324a_kernelbase_section;
static BOOL pf324a_id_done,pf324a_section_done,pf324a_query_done,pf324a_close_done,pf324a_map_done;
static void *pf324a_kernelbase_base;
static SIZE_T pf324a_kernelbase_size;''')
# Extract only each earlier proven handler, keeping all earlier implementations intact.
def copy(name,new,src,replacements):
    start=s.index("static NTSTATUS "+name+"(")
    end=s.index("\n}\n",start)+3
    f=s[start:end].replace(name,new).replace(src,"PF324A_"+new.split("_")[-1].upper())
    # Use stable uniform marker prefix (the caller supplies distinct suffixes).
    f=f.replace("PF324A_"+new.split("_")[-1].upper()+"_","PF324A_")
    f=f.replace("PF324A_"+new.split("_")[-1].upper()+" ","PF324A ")
    for a,b in replacements:
        assert a in f,a
        f=f.replace(a,b)
    return f
f=copy("pf313a_query_object_id","pf324a_query_object_id","PF313A",[
    ("pf313a_done","pf324a_id_done"),("pf312a_done","pf323a_done"),
    ("pf312a_kernel32_file","pf323a_kernelbase_file"),("2162688","4456448"),("pf292a_armed=29","pf292a_armed=41")])
f+=copy("pf314a_create_section","pf324a_create_section","PF314A",[
    ("pf314a_done","pf324a_section_done"),("pf313a_done","pf324a_id_done"),
    ("pf312a_kernel32_file","pf323a_kernelbase_file"),("pf314a_kernel32_section","pf324a_kernelbase_section"),
    ("!image.ImageContainsCode)","!image.ImageContainsCode || image.ImageFileSize!=4456448)"),("pf292a_armed=30","pf292a_armed=42")])
f+=copy("pf315a_query_section","pf324a_query_section","PF315A",[
    ("pf314a_done","pf324a_section_done"),("pf315a_query_done","pf324a_query_done"),
    ("pf314a_kernel32_section","pf324a_kernelbase_section"),("2162688","4456448"),("pf292a_armed=31","pf292a_armed=43")])
f+=copy("pf315a_close_file","pf324a_close_file","PF315A",[
    ("pf315a_query_done","pf324a_query_done"),("pf315a_close_done","pf324a_close_done"),
    ("pf312a_kernel32_file","pf323a_kernelbase_file"),("pf314a_kernel32_section","pf324a_kernelbase_section"),
    ("2162688","4456448"),("pf292a_armed=32","pf292a_armed=44")])
f+=copy("pf316a_map_kernel32","pf324a_map_kernelbase","PF316A",[
    ("pf315a_close_done","pf324a_close_done"),("pf316a_done","pf324a_map_done"),
    ("pf314a_kernel32_section","pf324a_kernelbase_section"),
    ("nt.OptionalHeader.AddressOfEntryPoint>=nt.OptionalHeader.SizeOfImage ||\n       nt.OptionalHeader.AddressOfEntryPoint!=0x3acbc","nt.OptionalHeader.AddressOfEntryPoint>=nt.OptionalHeader.SizeOfImage ||\n       base==pf317a_kernel32_base || base==pf292a_ntdll_base"),
    ("pf317a_kernel32_base=base;","pf324a_kernelbase_base=base;\n    pf324a_kernelbase_size=size;"),("pf292a_armed=33","pf292a_armed=45")])
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",f+"\nstatic NTSTATUS __attribute__((used,noinline)) pf293a_first_service(")
one("phase>39","phase>44")
one("(phase==39 && a->service==0x33))","(phase==39 && a->service==0x33) || (phase==40 && a->service==0x39) || (phase==41 && a->service==0x4a) || (phase==42 && a->service==0x51) || (phase==43 && a->service==0x0f) || (phase==44 && a->service==0x28))")
one("    if(phase==39 && a->service==0x33)\n    {",r'''    if(phase==40 && a->service==0x39)
    {
        FILE_STANDARD_INFORMATION info;
        IO_STATUS_BLOCK io={0};
        if(!pf323a_done || !pf323a_kernelbase_file ||
           NtQueryInformationFile(pf323a_kernelbase_file,&io,&info,sizeof(info),FileStandardInformation) ||
           io.Status || io.Information<sizeof(info) || info.Directory || info.EndOfFile.QuadPart!=4456448) _exit(1);
        fprintf(stderr,"PF323A_LIVE_KERNELBASE_HANDLE_OK\n");
        fprintf(stderr,"PF323A_NEXT_PE_BOUNDARY kind=1 service=39\n");
        fprintf(stderr,"PF323A_FIXED_KERNELBASE_OPEN_RETURN_OK\n");
        fprintf(stderr,"PF324A_NATIVE_FSCTL_SERVICE_MATCH_OK\n");
        return pf324a_query_object_id(a,host_x18);
    }
    if(phase==41 && a->service==0x4a)
    {
        fprintf(stderr,"PF324A_NATIVE_SECTION_SERVICE_MATCH_OK\n");
        return pf324a_create_section(a,host_x18);
    }
    if(phase==42 && a->service==0x51)
    {
        fprintf(stderr,"PF324A_NATIVE_QUERY_SERVICE_MATCH_OK\n");
        return pf324a_query_section(a,host_x18);
    }
    if(phase==43 && a->service==0x0f)
    {
        fprintf(stderr,"PF324A_NATIVE_CLOSE_SERVICE_MATCH_OK\n");
        return pf324a_close_file(a,host_x18);
    }
    if(phase==44 && a->service==0x28)
    {
        fprintf(stderr,"PF324A_NATIVE_MAP_SERVICE_MATCH_OK\n");
        return pf324a_map_kernelbase(a,host_x18);
    }
    if(phase==39 && a->service==0x33)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#39","cbnz w10,68f"]
new=[]
for phase,svc,label in [(44,0x28,63),(43,0xf,64),(42,0x51,65),(41,0x4a,66),(40,0x39,67)]:
    new += [f"sub w10,w10,#{phase}",f"cbnz w10,{label}f",f"sub x10,x8,#{hex(svc)}","cbz x10,97f","b 98f",f"{label}:",
            "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]
one(''.join(map(asm,old)),''.join(map(asm,new+old)))
one("pf292a_armed>40 || host_x18","pf292a_armed>45 || host_x18")
one(r'''    if(pf323a_done)
    {
        FILE_STANDARD_INFORMATION info;''',r'''    if(pf323a_done && !pf324a_id_done)
    {
        FILE_STANDARD_INFORMATION info;''')
one(r'''    pf295a_stop(pf323a_done?"kernelbase-open-next-boundary":''',r'''    if(pf324a_map_done)
    {
        if(kind!=1 || !pf324a_id_done || !pf324a_section_done || !pf324a_query_done ||
           !pf324a_close_done || pf323a_kernelbase_file || !pf324a_kernelbase_base ||
           !pf324a_kernelbase_size) _exit(1);
        fprintf(stderr,"PF324A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF324A_FIXED_KERNELBASE_MAP_BATCH_OK\n");
    }
    pf295a_stop(pf324a_map_done?"kernelbase-map-next-boundary":pf323a_done?"kernelbase-open-next-boundary":''')
p.write_text(s)
print("PF324A_SOURCE_READY kernelbase object-id,section,query,close,map")
