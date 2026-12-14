#!/usr/bin/env python3
"""Verify temporary loader metadata for three already mapped ARM64 DLLs, without initialization."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/"dlls/ntdll/unix/loader.c"
s=p.read_text()
anchor="static void pf281a_core_probe(void *ntdll,SIZE_T ntdll_size)"
assert s.count(anchor)==1
s=s.replace(anchor,r'''struct pf287a_loader_block
{
    PEB_LDR_DATA ldr;
    LDR_DATA_TABLE_ENTRY modules[3];
    WCHAR names[3][64];
};

static void pf287a_init_list(LIST_ENTRY *head)
{
    head->Flink=head->Blink=head;
}

static void pf287a_append_list(LIST_ENTRY *head,LIST_ENTRY *node)
{
    node->Flink=head;
    node->Blink=head->Blink;
    head->Blink->Flink=node;
    head->Blink=node;
}

static void pf287a_verify_list(LIST_ENTRY *head,LIST_ENTRY **expected)
{
    LIST_ENTRY *prev=head,*node=head->Flink;
    unsigned int i;
    for(i=0;i<3;i++)
    {
        if(node!=expected[i] || node->Blink!=prev || prev->Flink!=node)
            fatal_error("PF287A list linkage mismatch\n");
        prev=node;
        node=node->Flink;
    }
    if(node!=head || head->Blink!=prev || prev->Flink!=head)
        fatal_error("PF287A invalid list closure\n");
    node=head->Blink;
    for(i=3;i>0;i--)
    {
        if(node!=expected[i-1]) fatal_error("PF287A reverse list mismatch\n");
        node=node->Blink;
    }
    if(node!=head) fatal_error("PF287A invalid reverse closure\n");
}

static void pf287a_loader_probe(void *ntdll,SIZE_T ntdll_size,void *base,SIZE_T basesize,
                                void *k32,SIZE_T k32size)
{
    static const char * const names[]={"ntdll.dll","kernelbase.dll","kernel32.dll"};
    static const char prefix[]="C:\\windows\\system32\\";
    void * const images[]={ntdll,base,k32};
    const SIZE_T sizes[]={ntdll_size,basesize,k32size};
    struct pf287a_loader_block *b;
    PVOID block=NULL;
    SIZE_T region=sizeof(*b),release=0;
    LIST_ENTRY *load[3],*memory[3];
    unsigned int order[]={0,1,2},i,j,tmp;
    TEB *teb=NtCurrentTeb();
    NTSTATUS status;
    if(!teb || teb->Peb!=peb || peb->LdrData || peb->ProcessParameters ||
       peb->ProcessHeap || peb->ImageBaseAddress || offsetof(PEB,LdrData)!=0x18)
        fatal_error("PF287A unexpected startup state\n");
    status=NtAllocateVirtualMemory(NtCurrentProcess(),&block,0,&region,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(status || !block || region<sizeof(*b) || !pf279a_range_permissions((ULONG_PTR)block,region,"rw-"))
        fatal_error("PF287A allocation failed %08x\n",(unsigned int)status);
    b=block;
    memset(b,0,region);
    b->ldr.Length=sizeof(b->ldr);
    /* Do not mark the loader initialized: no DLL entry point has been called. */
    pf287a_init_list(&b->ldr.InLoadOrderModuleList);
    pf287a_init_list(&b->ldr.InMemoryOrderModuleList);
    pf287a_init_list(&b->ldr.InInitializationOrderModuleList);
    fprintf(stderr,"PF287A_NATIVE_VM_RW_NX_OK\n");
    for(i=0;i<3;i++)
    {
        const IMAGE_NT_HEADERS64 *nt=pf281a_headers(images[i],sizes[i]);
        LDR_DATA_TABLE_ENTRY *e=&b->modules[i];
        WCHAR *cursor=b->names[i];
        char full[64];
        SIZE_T len=strlen(names[i]),plen=strlen(prefix);
        ULONG rva=nt->OptionalHeader.AddressOfEntryPoint;
        if(!nt->OptionalHeader.SizeOfImage || nt->OptionalHeader.SizeOfImage>sizes[i] ||
           (rva && (rva>=nt->OptionalHeader.SizeOfImage ||
                    !pf279a_range_permissions((ULONG_PTR)images[i]+rva,4,"r-x"))) ||
           plen+len+1>sizeof(full))
            fatal_error("PF287A invalid mapped image metadata\n");
        memcpy(full,prefix,plen);
        memcpy(full+plen,names[i],len+1);
        e->DllBase=images[i];
        e->SizeOfImage=nt->OptionalHeader.SizeOfImage;
        e->EntryPoint=rva?(char *)images[i]+rva:NULL;
        e->TimeDateStamp=nt->FileHeader.TimeDateStamp;
        e->OriginalBase=nt->OptionalHeader.ImageBase;
        pf286a_put_string(&e->FullDllName,&cursor,full);
        e->BaseDllName.Buffer=e->FullDllName.Buffer+plen;
        e->BaseDllName.Length=len*sizeof(WCHAR);
        e->BaseDllName.MaximumLength=(len+1)*sizeof(WCHAR);
        pf287a_init_list(&e->InInitializationOrderLinks);
        load[i]=&e->InLoadOrderLinks;
        pf287a_append_list(&b->ldr.InLoadOrderModuleList,load[i]);
    }
    for(i=0;i<3;i++)
        for(j=i+1;j<3;j++)
            if((ULONG_PTR)images[order[i]]>(ULONG_PTR)images[order[j]])
            { tmp=order[i]; order[i]=order[j]; order[j]=tmp; }
    for(i=0;i<3;i++)
    {
        unsigned int idx=order[i];
        if(i && (ULONG_PTR)images[idx]-(ULONG_PTR)images[order[i-1]]<b->modules[order[i-1]].SizeOfImage)
            fatal_error("PF287A overlapping image ranges\n");
        memory[i]=&b->modules[idx].InMemoryOrderLinks;
        pf287a_append_list(&b->ldr.InMemoryOrderModuleList,memory[i]);
    }
    peb->LdrData=&b->ldr;
    if(NtCurrentTeb()->Peb->LdrData!=&b->ldr || b->ldr.Length!=sizeof(b->ldr) ||
       b->ldr.Initialized || b->ldr.EntryInProgress || b->ldr.ShutdownInProgress)
        fatal_error("PF287A invalid linked loader state\n");
    fprintf(stderr,"PF287A_PEB_LDR_LINK_OK\n");
    pf287a_verify_list(&peb->LdrData->InLoadOrderModuleList,load);
    pf287a_verify_list(&peb->LdrData->InMemoryOrderModuleList,memory);
    fprintf(stderr,"PF287A_LOAD_ORDER_OK count=3\n");
    fprintf(stderr,"PF287A_MEMORY_ORDER_OK count=3\n");
    for(i=0;i<3;i++)
    {
        LDR_DATA_TABLE_ENTRY *e=CONTAINING_RECORD(load[i],LDR_DATA_TABLE_ENTRY,InLoadOrderLinks);
        const IMAGE_NT_HEADERS64 *nt=pf281a_headers(images[i],sizes[i]);
        SIZE_T len=strlen(names[i]),plen=strlen(prefix);
        if(e!=&b->modules[i] || e->DllBase!=images[i] ||
           e->SizeOfImage!=nt->OptionalHeader.SizeOfImage ||
           e->EntryPoint!=(nt->OptionalHeader.AddressOfEntryPoint?
                           (char *)images[i]+nt->OptionalHeader.AddressOfEntryPoint:NULL) ||
           e->FullDllName.Buffer!=b->names[i] ||
           e->FullDllName.Length!=(plen+len)*sizeof(WCHAR) ||
           e->FullDllName.MaximumLength!=(plen+len+1)*sizeof(WCHAR) ||
           e->BaseDllName.Buffer!=b->names[i]+plen ||
           e->BaseDllName.Length!=len*sizeof(WCHAR) ||
           e->BaseDllName.MaximumLength!=(len+1)*sizeof(WCHAR) ||
           e->BaseDllName.Buffer[len])
            fatal_error("PF287A module record mismatch\n");
        for(j=0;j<plen;j++) if(e->FullDllName.Buffer[j]!=(unsigned char)prefix[j])
            fatal_error("PF287A full path mismatch\n");
        for(j=0;j<len;j++) if(e->BaseDllName.Buffer[j]!=(unsigned char)names[i][j])
            fatal_error("PF287A base name mismatch\n");
        fprintf(stderr,"PF287A_MODULE_METADATA_OK %s\n",names[i]);
    }
    if(b->ldr.InInitializationOrderModuleList.Flink!=&b->ldr.InInitializationOrderModuleList ||
       b->ldr.InInitializationOrderModuleList.Blink!=&b->ldr.InInitializationOrderModuleList ||
       b->ldr.Initialized)
        fatal_error("PF287A initialization list must remain empty\n");
    fprintf(stderr,"PF287A_INIT_LIST_EMPTY_EXPECTED\n");
    peb->LdrData=NULL;
    if(NtCurrentTeb()->Peb->LdrData || peb->ProcessParameters || peb->ProcessHeap || peb->ImageBaseAddress)
        fatal_error("PF287A failed to restore PEB\n");
    fprintf(stderr,"PF287A_PEB_RESTORED_OK\n");
    status=NtFreeVirtualMemory(NtCurrentProcess(),&block,&release,MEM_RELEASE);
    if(status) fatal_error("PF287A release failed %08x\n",(unsigned int)status);
    fprintf(stderr,"PF287A_NATIVE_VM_RELEASE_OK\n");
    fprintf(stderr,"PF287A_FIXED_LOADER_DATA_OK\n");
}

'''+anchor)
anchor='    pf286a_params_probe();'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'\n    pf287a_loader_probe(ntdll,ntdll_size,base,basesize,k32,k32size);')
p.write_text(s)
print("PF287A_SOURCE_READY")
