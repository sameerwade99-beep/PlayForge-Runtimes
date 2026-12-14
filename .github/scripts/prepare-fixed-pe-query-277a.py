#!/usr/bin/env python3
"""Fixed read-only PE query with an Android ABI preserving diagnostic bridge."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf273a_map_probe(void)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''static PROCESS_BASIC_INFORMATION *pf277a_info;
static ULONG *pf277a_len;
static unsigned int pf277a_hits;

static NTSTATUS __attribute__((used,noinline)) pf277a_fixed_query(HANDLE handle, PROCESSINFOCLASS cls,
                                                                  void *info, ULONG size, ULONG *len,
                                                                  ULONG_PTR number)
{
    if (number!=0x19 || handle!=NtCurrentProcess() || cls!=ProcessBasicInformation ||
        info!=pf277a_info || len!=pf277a_len || size!=sizeof(*pf277a_info) ||
        pf277a_hits++) return STATUS_INVALID_PARAMETER;
    return NtQueryInformationProcess(handle,cls,info,size,len);
}

/* Wine ARM64 stubs save the original return address in x9. This fixed
 * diagnostic bridge uses the host ABI and never writes the platform register. */
extern void pf277a_fixed_bridge(void);
__asm__(".text\n"
        ".p2align 2\n"
        ".type pf277a_fixed_bridge,%function\n"
        "pf277a_fixed_bridge:\n"
        "hint 34\n"
        "stp x9,x30,[sp,#-16]!\n"
        "mov x5,x8\n"
        "bl pf277a_fixed_query\n"
        "ldp x9,x30,[sp],#16\n"
        "ret x9\n"
        ".size pf277a_fixed_bridge,.-pf277a_fixed_bridge\n");

static void pf277a_query_probe(void *module, SIZE_T size)
{
    const IMAGE_EXPORT_DIRECTORY *exports;
    ULONG_PTR addr,slot,original,literal,bridge,base=(ULONG_PTR)module,x18_before,x18_after;
    ULONG words[6],len=0;
    LONG disp;
    PROCESS_BASIC_INFORMATION info;
    NTSTATUS status;
    NTSTATUS (WINAPI *query)(HANDLE,PROCESSINFOCLASS,void *,ULONG,ULONG *);
    FILE *maps;
    char line[1024],perms[5];
    unsigned long start,end;
    BOOL rx=FALSE;
    exports=get_module_data_dir(module,IMAGE_DIRECTORY_ENTRY_EXPORT,NULL);
    if (!exports) fatal_error("PF277A missing exports\n");
    addr=find_named_export(module,exports,"NtQueryInformationProcess");
    slot=find_named_export(module,exports,"__wine_syscall_dispatcher");
    if (size<64 || addr<base || addr-base>size-64 || (addr&3) ||
        slot<base || slot-base>size-sizeof(ULONG_PTR) || !pf276a_writable_data(slot))
        fatal_error("PF277A invalid export or data slot\n");
    if (!(maps=fopen("/proc/self/maps","r"))) fatal_error("PF277A cannot inspect permissions\n");
    while(fgets(line,sizeof(line),maps))
    {
        if(sscanf(line,"%lx-%lx %4s",&start,&end,perms)!=3) continue;
        if(addr>=start && addr<end && end-addr>=64)
        {
            rx=perms[0]=='r' && perms[1]=='-' && perms[2]=='x';
            break;
        }
    }
    fclose(maps);
    if(!rx) fatal_error("PF277A export not RX\n");
    memcpy(words,(void *)addr,sizeof(words));
    if(words[0]!=0xd2800328 || words[1]!=0xaa1e03e9 ||
       (words[2]&0xff00001f)!=0x58000010 ||
       words[3]!=0xf9400210 || words[4]!=0xd63f0200 || words[5]!=0xd65f03c0)
        fatal_error("PF277A unexpected fixed syscall stub encoding\n");
    disp=(LONG)((words[2]>>5)&0x7ffff);
    if(disp&0x40000) disp-=0x80000;
    disp*=4;
    if(disp<16 || disp>48) fatal_error("PF277A unexpected stub literal offset\n");
    memcpy(&literal,(void *)(addr+8+disp),sizeof(literal));
    if(literal!=slot) fatal_error("PF277A unexpected dispatcher literal\n");
    memcpy(&original,(void *)slot,sizeof(original));
    if(original!=(ULONG_PTR)__wine_syscall_dispatcher ||
       KeServiceDescriptorTable[0].ServiceLimit<=0x19 ||
       KeServiceDescriptorTable[0].ServiceTable[0x19]!=(ULONG_PTR)NtQueryInformationProcess)
        fatal_error("PF277A native service table mismatch\n");
    fprintf(stderr,"PF277A_FIXED_STUB_AND_SERVICE_ID_OK\n");
    memset(&info,0,sizeof(info));
    pf277a_info=&info;
    pf277a_len=&len;
    pf277a_hits=0;
    bridge=(ULONG_PTR)pf277a_fixed_bridge;
    query=(void *)addr;
    memcpy((void *)slot,&bridge,sizeof(bridge));
    __asm__ volatile("mov %0,x18":"=r"(x18_before));
    status=query(NtCurrentProcess(),ProcessBasicInformation,&info,sizeof(info),&len);
    __asm__ volatile("mov %0,x18":"=r"(x18_after));
    memcpy((void *)slot,&original,sizeof(original));
    memcpy(&literal,(void *)slot,sizeof(literal));
    pf277a_info=NULL;
    pf277a_len=NULL;
    if(literal!=original) fatal_error("PF277A dispatcher restoration failed\n");
    fprintf(stderr,"PF277A_ORIGINAL_DISPATCHER_RESTORED\n");
    if(x18_before!=x18_after) fatal_error("PF277A host platform register changed\n");
    fprintf(stderr,"PF277A_HOST_X18_UNCHANGED\n");
    fprintf(stderr,"PF277A_PE_QUERY_STATUS=%08x length=%u hits=%u\n",(unsigned int)status,(unsigned int)len,pf277a_hits);
    if(status || len!=sizeof(info) || pf277a_hits!=1 ||
       info.UniqueProcessId!=(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueProcess || !info.UniqueProcessId)
        fatal_error("PF277A fixed query result mismatch\n");
    fprintf(stderr,"PF277A_PE_PROCESS_ID_MATCH_OK\n");
    fprintf(stderr,"PF277A_FIXED_PE_QUERY_BRIDGE_OK\n");
}

'''+anchor)
anchor="    pf276a_service_probe(module,size);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"\n    pf277a_query_probe(module,size);")
p.write_text(s)
print("PF277A_SOURCE_READY")
