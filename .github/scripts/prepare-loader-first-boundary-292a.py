#!/usr/bin/env python3
"""Allow the original ARM64 PE loader to run to its first native boundary.
No service is performed at that boundary; the isolated child exits."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static ULONG64 pf291a_host_x18;",r'''static ULONG64 pf291a_host_x18;
static unsigned int pf292a_armed __attribute__((used));
static ULONG64 pf292a_host_x18 __attribute__((used));
static TEB *pf292a_teb;
static void *pf292a_ntdll_base;
static ULONG_PTR pf292a_stack_low,pf292a_stack_high;

static BOOL pf292a_rx_image(ULONG_PTR addr,void **base)
{
    MEMORY_BASIC_INFORMATION info;
    SIZE_T len=0;
    FILE *maps;
    char line[512],perms[5];
    unsigned long lo,hi;
    BOOL rx=FALSE;
    if (!addr || (addr&3) ||
        NtQueryVirtualMemory(NtCurrentProcess(),(void *)addr,MemoryBasicInformation,
                             &info,sizeof(info),&len) ||
        info.State!=MEM_COMMIT || info.Type!=MEM_IMAGE || !info.AllocationBase)
        return FALSE;
    if (!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while(fgets(line,sizeof(line),maps))
        if(sscanf(line,"%lx-%lx %4s",&lo,&hi,perms)==3 && addr>=lo && addr<hi)
        { rx=perms[0]=='r' && perms[1]=='-' && perms[2]=='x'; break; }
    fclose(maps);
    if (rx) *base=info.AllocationBase;
    return rx;
}

static void __attribute__((used,noinline,noreturn)) pf292a_boundary(
    unsigned int kind, ULONG_PTR guest_x18, ULONG_PTR lr,
    ULONG_PTR guest_sp, ULONG_PTR service, ULONG_PTR caller)
{
    ULONG64 host_x18;
    void *base=NULL,*caller_base=NULL;
    __asm__ volatile("mov %0,x18":"=r"(host_x18));
    if (!pf292a_armed || host_x18!=pf292a_host_x18 ||
        guest_x18!=(ULONG_PTR)pf292a_teb ||
        guest_sp<pf292a_stack_low || guest_sp>=pf292a_stack_high ||
        (guest_sp&15) || (kind!=1 && kind!=2))
    { fprintf(stderr,"PF292A invalid first boundary context\n"); _exit(1); }
    pf292a_armed=0;
    fprintf(stderr,"PF292A_FIRST_PE_BOUNDARY kind=%u service=%lx lr=%lx caller=%lx\n",
            kind,(unsigned long)service,(unsigned long)lr,(unsigned long)caller);
    if (!pf292a_rx_image(lr,&base) || base!=pf292a_ntdll_base ||
        !pf292a_rx_image(caller,&caller_base) || caller_base!=pf292a_ntdll_base)
    { fprintf(stderr,"PF292A boundary not from original executable NTDLL image\n"); _exit(1); }
    if (kind==1 && ((service>>12)!=0 || service>=KeServiceDescriptorTable[0].ServiceLimit))
    { fprintf(stderr,"PF292A unexpected native syscall number\n"); _exit(1); }
    fprintf(stderr,"PF292A_PE_NTDLL_ORIGIN_RX_OK\n");
    fprintf(stderr,"PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK\n");
    fprintf(stderr,"PF292A_STOP_BEFORE_FIRST_SERVICE_EXECUTION\n");
    fprintf(stderr,"PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK\n");
    _exit(0);
}

/* Probe only: the normal dispatcher path remains untouched after the guard.
 * Capture guest registers, switch to the existing kernel stack, restore
 * Android's platform register before entering host C. No service is called. */
#define PF292A_BOUNDARY_ASM(kind,service,caller) \
    "adrp x10,pf292a_armed\n\t" \
    "ldr w10,[x10,:lo12:pf292a_armed]\n\t" \
    "cbz w10,99f\n\t" \
    "mov x5," caller "\n\t" \
    "mov x4," service "\n\t" \
    "mov x3,sp\n\t" \
    "mov x2,x30\n\t" \
    "mov x1,x18\n\t" \
    "mov w0,#" kind "\n\t" \
    "ldr x10,[x18,#0x378]\n\t" \
    "mov sp,x10\n\t" \
    "adrp x10,pf292a_host_x18\n\t" \
    "ldr x18,[x10,:lo12:pf292a_host_x18]\n\t" \
    "bl pf292a_boundary\n\t" \
    "brk #1\n\t" \
    "99:\n\t"
''')
one(r'''        fprintf(stderr,"PF291A_STOP_BEFORE_LOADER_PE_EXECUTION\n");
        fprintf(stderr,"PF291A_FIXED_LOADER_CONTEXT_OK\n");
        _exit(0);''',r'''        fprintf(stderr,"PF291A_STOP_BEFORE_LOADER_PE_EXECUTION\n");
        fprintf(stderr,"PF291A_FIXED_LOADER_CONTEXT_OK\n");
        if (!pf292a_rx_image((ULONG_PTR)pLdrInitializeThunk,&pf292a_ntdll_base))
        { fprintf(stderr,"PF292A loader entry is not RX image memory\n"); _exit(1); }
        pf292a_teb=teb;
        pf292a_stack_low=low;
        pf292a_stack_high=high;
        pf292a_host_x18=host_x18;
        fprintf(stderr,"PF292A_ORIGINAL_LOADER_ENTRY_RX_OK\n");
        fprintf(stderr,"PF292A_NATIVE_DISPATCHER_RETURN_BEGIN\n");
        pf292a_armed=1;
        pf291a_context_only=FALSE;''')
# The macro is defined in the Android-only diagnostic block above.
one("\n__ASM_GLOBAL_FUNC( __wine_syscall_dispatcher,",r'''
#ifndef __ANDROID__
#define PF292A_BOUNDARY_ASM(kind,service,caller)
#endif
__ASM_GLOBAL_FUNC( __wine_syscall_dispatcher,''')
for name,kind,service,caller in [
    ("__wine_syscall_dispatcher","1","x8","x9"),
    ("__wine_unix_call_dispatcher","2","x1","x30")]:
    a='__ASM_GLOBAL_FUNC( '+name+',\n                   "hint 34\\n\\t" /* bti c */'
    one(a,a+'\n                   PF292A_BOUNDARY_ASM("'+kind+'","'+service+'","'+caller+'")')
p.write_text(s)
print("PF292A_SOURCE_READY")
