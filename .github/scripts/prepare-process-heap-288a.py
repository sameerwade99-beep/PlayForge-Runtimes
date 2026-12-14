#!/usr/bin/env python3
"""Exercise genuine ARM64 NTDLL heap exports in an isolated diagnostic child."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''/* Single-threaded child only. Restore Android x18 for each native service. */
static ULONG_PTR pf288a_host_x18 __attribute__((used));
static unsigned int pf288a_vm_hits, pf288a_alloc_hits, pf288a_free_hits, pf288a_regions_count;
static struct { ULONG_PTR base; SIZE_T size; } pf288a_regions[32];

static BOOL pf288a_owned(ULONG_PTR addr,SIZE_T size)
{
    unsigned int i;
    for(i=0;i<pf288a_regions_count;i++)
        if(addr>=pf288a_regions[i].base && addr-pf288a_regions[i].base<=pf288a_regions[i].size &&
           size<=pf288a_regions[i].size-(addr-pf288a_regions[i].base)) return TRUE;
    return FALSE;
}

static NTSTATUS __attribute__((used,noinline))
pf288a_vm_service(ULONG_PTR a0,ULONG_PTR a1,ULONG_PTR a2,ULONG_PTR a3,
                  ULONG_PTR a4,ULONG_PTR a5,ULONG_PTR number)
{
    void **addr=(void **)a1;
    SIZE_T *size;
    NTSTATUS status;
    ULONG_PTR old;
    ULONG type;
    if(++pf288a_vm_hits>64 || (HANDLE)a0!=NtCurrentProcess() ||
       !pf279a_range_permissions(a1,sizeof(*addr),"rw-"))
        fatal_error("PF288A rejected service %lx\n",(unsigned long)number);
    old=(ULONG_PTR)*addr;
    if(number==0x18)
    {
        size=(SIZE_T *)a3;
        type=(ULONG)a4;
        if(a2 || a5!=PAGE_READWRITE || (type!=MEM_RESERVE && type!=MEM_COMMIT &&
            type!=(MEM_RESERVE|MEM_COMMIT)) ||
           !pf279a_range_permissions(a3,sizeof(*size),"rw-") || !*size || *size>32*1024*1024 ||
           (old && !pf288a_owned(old,*size)) || (!old && pf288a_regions_count>=32))
            fatal_error("PF288A rejected allocation\n");
        status=NtAllocateVirtualMemory((HANDLE)a0,addr,a2,size,type,(ULONG)a5);
        if(!status)
        {
            pf288a_alloc_hits++;
            if(!old)
            {
                pf288a_regions[pf288a_regions_count].base=(ULONG_PTR)*addr;
                pf288a_regions[pf288a_regions_count++].size=*size;
            }
        }
        return status;
    }
    if(number==0x1e)
    {
        unsigned int i;
        size=(SIZE_T *)a2;
        type=(ULONG)a3;
        if(!pf279a_range_permissions(a2,sizeof(*size),"rw-") || !old ||
           (type!=MEM_DECOMMIT && type!=MEM_RELEASE) ||
           (type==MEM_RELEASE && *size) || (type==MEM_DECOMMIT && !*size) ||
           !pf288a_owned(old,*size))
            fatal_error("PF288A rejected release\n");
        if(type==MEM_RELEASE)
        {
            for(i=0;i<pf288a_regions_count;i++) if(pf288a_regions[i].base==old) break;
            if(i==pf288a_regions_count) fatal_error("PF288A release not owned base\n");
        }
        status=NtFreeVirtualMemory((HANDLE)a0,addr,size,type);
        if(!status)
        {
            pf288a_free_hits++;
            if(type==MEM_RELEASE)
                pf288a_regions[i]=pf288a_regions[--pf288a_regions_count];
        }
        return status;
    }
    fatal_error("PF288A unsupported service %lx\n",(unsigned long)number);
    return STATUS_NOT_IMPLEMENTED;
}

static void __attribute__((used,noinline)) pf288a_unexpected_unix(void)
{
    fatal_error("PF288A unexpected PE unix call; stop for ABI review\n");
}

extern ULONG_PTR pf288a_call(ULONG_PTR fn,TEB *teb,ULONG_PTR a0,ULONG_PTR a1,
                            ULONG_PTR a2,ULONG_PTR a3,ULONG_PTR a4,ULONG_PTR a5);
extern void pf288a_vm_bridge(void),pf288a_unix_guard(void);
__asm__(".text\n"
        ".p2align 2\n"
        ".type pf288a_call,%function\n"
        "pf288a_call:\n"
        "hint 34\n"
        "stp x18,x30,[sp,#-16]!\n"
        "adrp x10,pf288a_host_x18\n"
        "str x18,[x10,:lo12:pf288a_host_x18]\n"
        "mov x16,x0\n"
        "mov x18,x1\n"
        "mov x0,x2\n"
        "mov x1,x3\n"
        "mov x2,x4\n"
        "mov x3,x5\n"
        "mov x4,x6\n"
        "mov x5,x7\n"
        "blr x16\n"
        "ldp x18,x30,[sp],#16\n"
        "ret\n"
        ".size pf288a_call,.-pf288a_call\n"
        ".p2align 2\n"
        ".type pf288a_vm_bridge,%function\n"
        "pf288a_vm_bridge:\n"
        "hint 34\n"
        "stp x9,x30,[sp,#-32]!\n"
        "str x18,[sp,#16]\n"
        "adrp x10,pf288a_host_x18\n"
        "ldr x18,[x10,:lo12:pf288a_host_x18]\n"
        "mov x6,x8\n"
        "bl pf288a_vm_service\n"
        "ldr x18,[sp,#16]\n"
        "ldp x9,x30,[sp],#32\n"
        "ret x9\n"
        ".size pf288a_vm_bridge,.-pf288a_vm_bridge\n"
        ".p2align 2\n"
        ".type pf288a_unix_guard,%function\n"
        "pf288a_unix_guard:\n"
        "hint 34\n"
        "adrp x10,pf288a_host_x18\n"
        "ldr x18,[x10,:lo12:pf288a_host_x18]\n"
        "b pf288a_unexpected_unix\n"
        ".size pf288a_unix_guard,.-pf288a_unix_guard\n");

static ULONG_PTR pf288a_export(void *module,SIZE_T size,const char *name,BOOL code)
{
    const IMAGE_NT_HEADERS64 *nt=pf281a_headers(module,size);
    IMAGE_DATA_DIRECTORY d=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *e;
    ULONG_PTR addr,off;
    if(d.Size<sizeof(*e) || !pf281a_readable(module,size,d.VirtualAddress,d.Size))
        fatal_error("PF288A invalid export directory\n");
    e=(const IMAGE_EXPORT_DIRECTORY *)((char *)module+d.VirtualAddress);
    if(!e->NumberOfNames || !e->NumberOfFunctions || e->NumberOfNames>65536 || e->NumberOfFunctions>65536 ||
       !pf281a_readable(module,size,e->AddressOfNames,(SIZE_T)e->NumberOfNames*4) ||
       !pf281a_readable(module,size,e->AddressOfNameOrdinals,(SIZE_T)e->NumberOfNames*2) ||
       !pf281a_readable(module,size,e->AddressOfFunctions,(SIZE_T)e->NumberOfFunctions*4))
        fatal_error("PF288A invalid export tables\n");
    addr=find_named_export(module,e,name);
    off=addr-(ULONG_PTR)module;
    if(addr<(ULONG_PTR)module || off>=size ||
       (off>=d.VirtualAddress && off-d.VirtualAddress<d.Size) ||
       !pf281a_readable(module,size,off,code?64:8) ||
       !pf279a_range_permissions(addr,code?64:8,code?"r-x":"rw-"))
        fatal_error("PF288A invalid export %s\n",name);
    return addr;
}

static void pf288a_check_stub(void *module,SIZE_T size,const char *name,ULONG number,ULONG_PTR slot,ULONG_PTR native)
{
    ULONG_PTR addr=pf288a_export(module,size,name,TRUE),literal;
    ULONG w[6];
    LONG disp;
    memcpy(w,(void *)addr,sizeof(w));
    if(w[0]!=(0xd2800008|(number<<5)) || w[1]!=0xaa1e03e9 ||
       (w[2]&0xff00001f)!=0x58000010 || w[3]!=0xf9400210 ||
       w[4]!=0xd63f0200 || w[5]!=0xd65f03c0)
        fatal_error("PF288A unexpected service stub %s\n",name);
    disp=(LONG)((w[2]>>5)&0x7ffff);
    if(disp&0x40000) disp-=0x80000;
    disp*=4;
    if(disp<16 || disp>48) fatal_error("PF288A invalid stub literal\n");
    memcpy(&literal,(void *)(addr+8+disp),sizeof(literal));
    if(literal!=slot || KeServiceDescriptorTable[0].ServiceLimit<=number ||
       KeServiceDescriptorTable[0].ServiceTable[number]!=native)
        fatal_error("PF288A service table mismatch\n");
}

static ULONG_PTR pf288a_checked_call(ULONG_PTR fn,TEB *teb,ULONG_PTR a0,ULONG_PTR a1,
                                     ULONG_PTR a2,ULONG_PTR a3,ULONG_PTR a4,ULONG_PTR a5)
{
    ULONG_PTR before,after,result;
    __asm__ volatile("mov %0,x18":"=r"(before));
    result=pf288a_call(fn,teb,a0,a1,a2,a3,a4,a5);
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(before!=after) fatal_error("PF288A host x18 changed\n");
    return result;
}

static void pf288a_heap_probe(void *ntdll,SIZE_T size)
{
    TEB *teb=NtCurrentTeb();
    ULONG_PTR create,alloc,realloc_fn,free_fn,size_fn,slot,uslot,original,uoriginal,heap,p,q,large;
    unsigned int i;
    if(!teb || teb->Peb!=peb || peb->ProcessHeap || peb->LdrData || peb->ProcessParameters)
        fatal_error("PF288A unexpected PEB state\n");
    create=pf288a_export(ntdll,size,"RtlCreateHeap",TRUE);
    alloc=pf288a_export(ntdll,size,"RtlAllocateHeap",TRUE);
    realloc_fn=pf288a_export(ntdll,size,"RtlReAllocateHeap",TRUE);
    free_fn=pf288a_export(ntdll,size,"RtlFreeHeap",TRUE);
    size_fn=pf288a_export(ntdll,size,"RtlSizeHeap",TRUE);
    slot=pf288a_export(ntdll,size,"__wine_syscall_dispatcher",FALSE);
    uslot=pf288a_export(ntdll,size,"__wine_unix_call_dispatcher",FALSE);
    pf288a_check_stub(ntdll,size,"NtAllocateVirtualMemory",0x18,slot,(ULONG_PTR)NtAllocateVirtualMemory);
    pf288a_check_stub(ntdll,size,"NtFreeVirtualMemory",0x1e,slot,(ULONG_PTR)NtFreeVirtualMemory);
    original=*(ULONG_PTR *)slot;
    uoriginal=*(ULONG_PTR *)uslot;
    if(original!=(ULONG_PTR)__wine_syscall_dispatcher || uoriginal!=(ULONG_PTR)__wine_unix_call_dispatcher)
        fatal_error("PF288A original dispatchers mismatch\n");
    fprintf(stderr,"PF288A_HEAP_EXPORTS_AND_VM_STUBS_OK\n");
    pf288a_vm_hits=pf288a_alloc_hits=pf288a_free_hits=pf288a_regions_count=0;
    *(ULONG_PTR *)slot=(ULONG_PTR)pf288a_vm_bridge;
    *(ULONG_PTR *)uslot=(ULONG_PTR)pf288a_unix_guard;
    fprintf(stderr,"PF288A_CREATE_HEAP_BEGIN\n");
    heap=pf288a_checked_call(create,teb,HEAP_NO_SERIALIZE,0,0x100000,0x10000,0,0);
    if(!heap || !pf288a_owned(heap,4096) || !pf279a_range_permissions(heap,4096,"rw-") || pf288a_alloc_hits<2)
        fatal_error("PF288A real heap creation failed\n");
    peb->ProcessHeap=(void *)heap;
    if(NtCurrentTeb()->Peb->ProcessHeap!=(void *)heap)
        fatal_error("PF288A PEB heap linkage failed\n");
    fprintf(stderr,"PF288A_CREATE_HEAP_AND_PEB_LINK_OK\n");
    p=pf288a_checked_call(alloc,teb,heap,HEAP_NO_SERIALIZE|HEAP_ZERO_MEMORY,128,0,0,0);
    if(!p || !pf288a_owned(p,128) || !pf279a_range_permissions(p,128,"rw-") ||
       pf288a_checked_call(size_fn,teb,heap,HEAP_NO_SERIALIZE,p,0,0,0)!=128)
        fatal_error("PF288A allocation failed\n");
    for(i=0;i<128;i++) if(((BYTE *)p)[i]) fatal_error("PF288A allocation not zeroed\n");
    for(i=0;i<128;i++) ((BYTE *)p)[i]=(BYTE)(i^0x5a);
    fprintf(stderr,"PF288A_ALLOC_ZERO_SIZE_OK bytes=128\n");
    q=pf288a_checked_call(realloc_fn,teb,heap,HEAP_NO_SERIALIZE|HEAP_ZERO_MEMORY,p,512,0,0);
    if(!q || !pf288a_owned(q,512) || !pf279a_range_permissions(q,512,"rw-") ||
       pf288a_checked_call(size_fn,teb,heap,HEAP_NO_SERIALIZE,q,0,0,0)!=512)
        fatal_error("PF288A reallocation failed\n");
    for(i=0;i<512;i++) if(((BYTE *)q)[i]!=(i<128?(BYTE)(i^0x5a):0))
        fatal_error("PF288A reallocation data mismatch\n");
    fprintf(stderr,"PF288A_REALLOC_PRESERVE_ZERO_OK bytes=512\n");
    if(!(BYTE)pf288a_checked_call(free_fn,teb,heap,HEAP_NO_SERIALIZE,q,0,0,0))
        fatal_error("PF288A free failed\n");
    fprintf(stderr,"PF288A_SMALL_FREE_OK\n");
    /* A large allocation exercises actual VM release, unlike a small heap block. */
    fprintf(stderr,"PF288A_LARGE_ALLOC_BEGIN\n");
    large=pf288a_checked_call(alloc,teb,heap,HEAP_NO_SERIALIZE|HEAP_ZERO_MEMORY,0x100000,0,0,0);
    if(!large || !pf288a_owned(large,0x100000) ||
       !pf279a_range_permissions(large,0x100000,"rw-") ||
       pf288a_checked_call(size_fn,teb,heap,HEAP_NO_SERIALIZE,large,0,0,0)!=0x100000)
        fatal_error("PF288A large allocation failed\n");
    if(((BYTE *)large)[0] || ((BYTE *)large)[0xfffff]) fatal_error("PF288A large data mismatch\n");
    ((BYTE *)large)[0]=0x5a;
    ((BYTE *)large)[0xfffff]=0xa5;
    if(!(BYTE)pf288a_checked_call(free_fn,teb,heap,HEAP_NO_SERIALIZE,large,0,0,0) ||
       !pf288a_free_hits || pf288a_owned(large,1))
        fatal_error("PF288A large release failed\n");
    fprintf(stderr,"PF288A_LARGE_VM_RELEASE_OK\n");
    peb->ProcessHeap=NULL;
    *(ULONG_PTR *)slot=original;
    *(ULONG_PTR *)uslot=uoriginal;
    if(*(ULONG_PTR *)slot!=original || *(ULONG_PTR *)uslot!=uoriginal ||
       NtCurrentTeb()->Peb->ProcessHeap)
        fatal_error("PF288A restoration failed\n");
    fprintf(stderr,"PF288A_DISPATCHERS_PEB_X18_RESTORED\n");
    fprintf(stderr,"PF288A_NATIVE_VM_SERVICES_OK alloc=%u free=%u\n",pf288a_alloc_hits,pf288a_free_hits);
    /* Wine's first process heap cannot be destroyed by RtlDestroyHeap.
     * The isolated child exits immediately after the probe; OS reclaims it. */
    fprintf(stderr,"PF288A_MAIN_HEAP_RECLAIM_ON_CHILD_EXIT\n");
    fprintf(stderr,"PF288A_FIXED_PROCESS_HEAP_OK\n");
}

'''+anchor)
anchor='    pf287a_loader_probe(ntdll,ntdll_size,base,basesize,k32,k32size);'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'\n    pf288a_heap_probe(ntdll,ntdll_size);')
p.write_text(s)
print("PF288A_SOURCE_READY")
