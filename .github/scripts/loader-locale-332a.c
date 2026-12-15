/* Included in signal_arm64.c only for the isolated Android loader diagnostic.
 * These RVAs are for the pinned ARM64 ntdll.dll, not the host Unix image. */
enum {
    PF332A_SYSTEM_LCID = 0xb2698, PF332A_TABLE = 0xb26a0,
    PF332A_STRINGS = 0xb26a8, PF332A_USER_LCID = 0xb26b0,
    PF332A_NEUTRAL = 0xb26b4, PF332A_CACHE = 0xb26b8,
    PF332A_CACHED_LCID = 0xb26c0, PF332A_FILE_SIZE = 794914
};

static void *pf332a_mapping;
static LCID pf332a_system, pf332a_user;

static void __attribute__((noreturn)) pf332a_fail(const char *reason)
{
    fprintf(stderr,"PF332A_FAILED %s\n",reason);
    _exit(1);
}

static void *pf332a_slot(unsigned int rva, SIZE_T bytes)
{
    ULONG_PTR ptr=(ULONG_PTR)pf292a_ntdll_base+rva;
    if(!pf300a_version_span(ptr,bytes)) pf332a_fail("invalid-ntdll-data");
    return (void *)ptr;
}

/* Wine VM metadata and the Android mapping must both be read-only and NX.
 * A file view can span multiple adjacent host VMAs. */
static BOOL pf332a_readonly(const void *addr, SIZE_T bytes)
{
    MEMORY_BASIC_INFORMATION info;
    SIZE_T len;
    unsigned long lo,hi,pos=(unsigned long)addr,end=pos+bytes;
    FILE *maps;
    char line[512],perms[5];

    if(!addr || end<=pos || (pos & (page_size-1)) ||
       NtQueryVirtualMemory(NtCurrentProcess(),addr,MemoryBasicInformation,&info,sizeof(info),&len) ||
       len!=sizeof(info) || info.BaseAddress!=addr || info.AllocationBase!=addr ||
       info.Type!=MEM_MAPPED || info.State!=MEM_COMMIT || info.Protect!=PAGE_READONLY ||
       info.RegionSize<bytes) return FALSE;
    if(!(maps=fopen("/proc/self/maps","r"))) return FALSE;
    while(pos<end && fgets(line,sizeof(line),maps))
    {
        if(sscanf(line,"%lx-%lx %4s",&lo,&hi,perms)!=3 || hi<=pos) continue;
        if(lo>pos || strncmp(perms,"r--",3)) break;
        pos=hi;
    }
    fclose(maps);
    return pos>=end;
}

/* Compare every mapped byte with the private NLS file verified by the app.
 * No filename, length or path comes from the PE call. */
static void pf332a_check_bytes(const void *addr, const char *name, SIZE_T bytes)
{
    struct stat st;
    char path[4096],buf[4096];
    int fd,n;
    SIZE_T off=0;
    if(build_dir || !data_dir) pf332a_fail("unexpected-data-directory");
    n=snprintf(path,sizeof(path),"%s/nls/%s",data_dir,name);
    if(n<0 || (SIZE_T)n>=sizeof(path)) pf332a_fail("data-path");
    fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=getuid() ||
       (st.st_mode & (S_IWGRP|S_IWOTH)) || st.st_size!=(off_t)bytes)
        pf332a_fail("locale-file");
    while(off<bytes)
    {
        SIZE_T chunk=bytes-off;
        ssize_t got;
        if(chunk>sizeof(buf)) chunk=sizeof(buf);
        got=read(fd,buf,chunk);
        if(got<=0 || memcmp(buf,(const char *)addr+off,got)) pf332a_fail("locale-bytes");
        off+=got;
    }
    close(fd);
}

/* Only parse the pinned table after the full byte comparison. */
static const NLS_LOCALE_HEADER *pf332a_table(void)
{
    const UINT *file=pf332a_mapping;
    const NLS_LOCALE_HEADER *table;
    const NLS_LOCALE_LCID_INDEX *index;
    unsigned int i;

    if(file[4]!=0x2688) pf332a_fail("locale-header");
    table=(const NLS_LOCALE_HEADER *)((const char *)file+file[4]);
    if(table->magic!=0x5344534e || table->lcids_offset!=0x4c ||
       table->nb_lcids!=438 || table->nb_locales!=987 ||
       table->locales_offset!=0x3134 || table->locale_size!=0x148 ||
       table->strings_offset!=0x52844) pf332a_fail("locale-layout");
    index=(const NLS_LOCALE_LCID_INDEX *)((const char *)table+table->lcids_offset);
    for(i=0;i<table->nb_lcids;i++)
        if(index[i].id==pf332a_system && index[i].idx<table->nb_locales) return table;
    pf332a_fail("unknown-system-lcid");
}

static void pf332a_check_cache(void)
{
    const NLS_LOCALE_HEADER *table;
    const void *strings;
    if(!pf332a_readonly(pf332a_mapping,PF332A_FILE_SIZE)) pf332a_fail("mapping-protection");
    table=pf332a_table();
    strings=(const char *)table+table->strings_offset;
    if(memcmp(pf332a_slot(PF332A_CACHE,8),&pf332a_mapping,8) ||
       memcmp(pf332a_slot(PF332A_CACHED_LCID,4),&pf332a_system,4) ||
       memcmp(pf332a_slot(PF332A_SYSTEM_LCID,4),&pf332a_system,4) ||
       memcmp(pf332a_slot(PF332A_TABLE,8),&table,8) ||
       memcmp(pf332a_slot(PF332A_STRINGS,8),&strings,8)) pf332a_fail("pe-locale-cache");
}

static void pf332a_check_x18(ULONG64 host_x18)
{
    ULONG64 after;
    __asm__ volatile("mov %0,x18":"=r"(after));
    if(after!=host_x18) pf332a_fail("host-x18");
}

static NTSTATUS pf332a_init(const struct pf293a_args *a, ULONG64 host_x18)
{
    ULONG_PTR base=(ULONG_PTR)pf292a_ntdll_base;
    LARGE_INTEGER prior,size;
    NTSTATUS status;
    LCID system=0;
    void *addr=NULL;

    if(!pf330a_opens || pf332a_mapping || a->caller!=base+0x484d0 || a->lr!=base+0x64f84 ||
       a->a[0]!=a->sp+48 || a->a[2]!=a->sp+40 ||
       !pf293a_stack_slot(a->a[0]) || !pf293a_stack_slot(a->a[2]) ||
       !pf297a_span(a->a[2],16,TRUE) ||
       (void *)a->a[1]!=pf332a_slot(PF332A_CACHED_LCID,4)) pf332a_fail("init-slots");
    fprintf(stderr,"PF332A_INIT_SERVICE_AND_SLOTS_OK\n");

    /* Wine 11.0 uses a private mapsize. Its third argument is untouched. */
    memcpy(&prior,(void *)a->a[2],sizeof(prior));
    size=prior;
    status=NtInitializeNlsFiles(&addr,&system,&size);
    fprintf(stderr,"PF332A_INIT_STATUS=%08x lcid=%08x\n",(unsigned int)status,(unsigned int)system);
    if(status || !system || size.QuadPart!=prior.QuadPart) pf332a_fail("init-result");
    if(!pf332a_readonly(addr,PF332A_FILE_SIZE)) pf332a_fail("init-mapping");
    pf332a_check_bytes(addr,"locale.nls",PF332A_FILE_SIZE);
    pf332a_mapping=addr;
    pf332a_system=system;
    pf332a_table();
    fprintf(stderr,"PF332A_LOCALE_RO_NX_BYTES_OK\n");
    memcpy((void *)a->a[0],&addr,sizeof(addr));
    memcpy((void *)a->a[1],&system,sizeof(system));
    if(memcmp((void *)a->a[0],&addr,sizeof(addr)) ||
       memcmp((void *)a->a[1],&system,sizeof(system)) ||
       memcmp((void *)a->a[2],&prior,sizeof(prior))) pf332a_fail("init-readback");
    pf332a_check_x18(host_x18);
    fprintf(stderr,"PF332A_INIT_READBACK_SIZE_UNCHANGED_OK\n");
    pf292a_armed=53;
    return status;
}

static NTSTATUS pf332a_query(const struct pf293a_args *a, ULONG64 host_x18)
{
    ULONG_PTR base=(ULONG_PTR)pf292a_ntdll_base;
    NTSTATUS status;
    LCID user=0;
    if(!pf332a_mapping || pf332a_user || a->caller!=base+0x48344 || a->lr!=base+0x63e64 ||
       a->a[0]!=TRUE || (void *)a->a[1]!=pf332a_slot(PF332A_USER_LCID,4))
        pf332a_fail("query-slot");
    pf332a_check_cache();
    fprintf(stderr,"PF332A_PE_LOCALE_CACHE_OK\n");
    status=NtQueryDefaultLocale(TRUE,&user);
    fprintf(stderr,"PF332A_QUERY_STATUS=%08x lcid=%08x\n",(unsigned int)status,(unsigned int)user);
    if(status || !user) pf332a_fail("query-result");
    memcpy((void *)a->a[1],&user,sizeof(user));
    if(memcmp((void *)a->a[1],&user,sizeof(user))) pf332a_fail("query-readback");
    pf332a_user=user;
    pf332a_check_x18(host_x18);
    fprintf(stderr,"PF332A_USER_LOCALE_READBACK_OK\n");
    fprintf(stderr,"PF332A_HOST_X18_UNCHANGED\n");
    pf292a_armed=54;
    return status;
}

static void pf332a_verify_return(unsigned int kind, ULONG_PTR service, ULONG_PTR caller, ULONG_PTR lr)
{
    ULONG_PTR base=(ULONG_PTR)pf292a_ntdll_base;
    LCID neutral=pf332a_user & 0x3ff;
    fprintf(stderr,"PF332A_NATIVE_FRONTIER kind=%u service=%lx\n",kind,(unsigned long)service);
    if(!pf332a_user || kind!=1 || service!=0x9b || caller!=base+0x483f8 || lr!=base+0x64f24)
        pf332a_fail("unexpected-next-service");
    pf332a_check_cache();
    if(memcmp(pf332a_slot(PF332A_USER_LCID,4),&pf332a_user,4) ||
       memcmp(pf332a_slot(PF332A_NEUTRAL,4),&neutral,4)) pf332a_fail("pe-user-locale");
    pf330a_verify_all_iats();
    fprintf(stderr,"PF332A_FIXED_LOCALE_BATCH_OK\n");
}
