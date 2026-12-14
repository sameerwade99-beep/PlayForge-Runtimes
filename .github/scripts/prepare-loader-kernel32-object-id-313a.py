#!/usr/bin/env python3
"""Return actual read-only object ID of the verified private kernel32 file."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
assert "-syscall=0x0039 NtFsControlFile(long long ptr ptr ptr long ptr long ptr long)" in (root/"dlls/ntdll/ntdll.spec").read_text()
assert "NtFsControlFile( handle, 0, NULL, NULL, &io, FSCTL_GET_OBJECT_ID, NULL, 0, &fid, sizeof(fid) )" in (root/"dlls/ntdll/loader.c").read_text()
assert "CTL_CODE(FILE_DEVICE_FILE_SYSTEM,  39, METHOD_BUFFERED, FILE_ANY_ACCESS)" in (root/"include/winioctl.h").read_text()
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("#include <sys/types.h>","#include <sys/types.h>\n#include <sys/stat.h>")
one("static BOOL pf312a_done;", "static BOOL pf312a_done;\nstatic BOOL pf313a_done;")
one("    ULONG_PTR a[6], service, caller, lr, sp, teb, flags;\n};\nC_ASSERT(sizeof(struct pf293a_args)==96);","    ULONG_PTR a[6], service, caller, lr, sp, teb, flags;\n    ULONG_PTR x6,x7;\n};\nC_ASSERT(sizeof(struct pf293a_args)==112);")
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",r'''static NTSTATUS pf313a_query_object_id(const struct pf293a_args *a,ULONG64 host_x18)
{
    const ULONG get_object_id=0x0009009c;
    ULONG_PTR stack_args[2],out;
    IO_STATUS_BLOCK io;
    FILE_OBJECTID_BUFFER fid,expected;
    struct stat st;
    int fd,needs_close,rc;
    ULONG64 after;
    NTSTATUS status;
    if(pf313a_done || !pf312a_done || (HANDLE)a->a[0]!=pf312a_kernel32_file ||
       !pf312a_kernel32_file || a->a[1] || a->a[2] || a->a[3] ||
       a->a[5]!=get_object_id || a->x6 || a->x7 ||
       !pf297a_span(a->sp,sizeof(stack_args),FALSE))
    { fprintf(stderr,"PF313A rejected handle or FSCTL arguments\n"); _exit(1); }
    memcpy(stack_args,(const void *)a->sp,sizeof(stack_args));
    out=stack_args[0];
    fprintf(stderr,"PF313A_FSCTL_REQUEST handle=%p code=%lx output=%lx length=%lu\n",
            pf312a_kernel32_file,(unsigned long)a->a[5],(unsigned long)out,(unsigned long)stack_args[1]);
    if((ULONG)stack_args[1]!=sizeof(fid) || (a->a[4]&7) ||
       !pf297a_span(a->a[4],sizeof(io),TRUE) ||
       !pf297a_span(out,sizeof(fid),TRUE) ||
       (a->a[4]<out+sizeof(fid) && out<a->a[4]+sizeof(io)))
    { fprintf(stderr,"PF313A rejected output slots\n"); _exit(1); }
    fprintf(stderr,"PF313A_OWNED_HANDLE_AND_TEN_ARGS_OK\n");
    status=server_get_unix_fd(pf312a_kernel32_file,0,&fd,&needs_close,NULL,NULL);
    if(status) _exit(1);
    memset(&st,0,sizeof(st));
    rc=fstat(fd,&st);
    if(needs_close) close(fd);
    if(rc || !S_ISREG(st.st_mode) || st.st_size!=2162688 || !st.st_ino ||
       sizeof(st.st_dev)>8 || sizeof(st.st_ino)>8) _exit(1);
    memset(&expected,0,sizeof(expected));
    memcpy(expected.ObjectId,&st.st_dev,sizeof(st.st_dev));
    memcpy(expected.ObjectId+8,&st.st_ino,sizeof(st.st_ino));
    memset(&fid,0,sizeof(fid));
    memset(&io,0,sizeof(io));
    status=NtFsControlFile(pf312a_kernel32_file,0,NULL,NULL,&io,get_object_id,NULL,0,&fid,sizeof(fid));
    fprintf(stderr,"PF313A_NATIVE_FSCTL_STATUS=%08x io=%08x bytes=%lu\n",
            (unsigned int)status,(unsigned int)io.Status,(unsigned long)io.Information);
    if(status || io.Status || io.Information!=sizeof(fid) ||
       memcmp(&fid,&expected,sizeof(fid)))
    { fprintf(stderr,"PF313A native object ID mismatch\n"); _exit(1); }
    fprintf(stderr,"PF313A_NATIVE_OBJECT_ID_MATCH_OK\n");
    memcpy((void *)out,&fid,sizeof(fid));
    memcpy((void *)a->a[4],&io,sizeof(io));
    if(memcmp((void *)out,&fid,sizeof(fid)) || memcmp((void *)a->a[4],&io,sizeof(io))) _exit(1);
    fprintf(stderr,"PF313A_GUEST_OBJECT_ID_AND_IO_READBACK_OK\n");
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) _exit(1);
    pf313a_done=TRUE;
    pf292a_armed=29;
    fprintf(stderr,"PF313A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF313A_RETURN_TO_PE\n");
    return status;
}

static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(''')
one("phase>27","phase>28")
one("(phase==27 && a->service==0x33))","(phase==27 && a->service==0x33) || (phase==28 && a->service==0x39))")
one("a->service==0x19?(ULONG_PTR)NtQueryInformationProcess:(ULONG_PTR)NtQueryVirtualMemory)","a->service==0x19?(ULONG_PTR)NtQueryInformationProcess:\n           a->service==0x39?(ULONG_PTR)NtFsControlFile:(ULONG_PTR)NtQueryVirtualMemory)")
one("    if(phase==27 && a->service==0x33)\n    {",r'''    if(phase==28 && a->service==0x39)
    {
        fprintf(stderr,"PF312A_NEXT_PE_BOUNDARY kind=1 service=39\n");
        fprintf(stderr,"PF312A_FIXED_KERNEL32_OPEN_RETURN_OK\n");
        fprintf(stderr,"PF313A_NATIVE_FSCTL_SERVICE_MATCH_OK\n");
        return pf313a_query_object_id(a,host_x18);
    }
    if(phase==27 && a->service==0x33)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#27","cbnz w10,80f"]
new=["sub w10,w10,#28","cbnz w10,79f","sub x10,x8,#0x39","cbz x10,97f","b 98f","79:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one(asm("sub sp,sp,#96"),asm("sub sp,sp,#112"))
one(asm("stp x4,x5,[sp,#32]"),asm("stp x4,x5,[sp,#32]")+asm("stp x6,x7,[sp,#96]"))
one("pf292a_armed>28 || host_x18","pf292a_armed>29 || host_x18")
one(r'''    pf295a_stop(pf312a_done?"kernel32-open-next-boundary":''',r'''    if(pf313a_done)
    {
        fprintf(stderr,"PF313A_NEXT_PE_BOUNDARY kind=%u service=%lx\n",kind,(unsigned long)service);
        fprintf(stderr,"PF313A_FIXED_OBJECT_ID_RETURN_OK\n");
    }
    pf295a_stop(pf313a_done?"kernel32-object-id-next-boundary":pf312a_done?"kernel32-open-next-boundary":''')
p.write_text(s)
print("PF313A_SOURCE_READY")
