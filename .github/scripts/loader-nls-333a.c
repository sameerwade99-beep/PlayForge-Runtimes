/* Wine 11.0 ARM64 locale_init, for the verified en-US locale only.
 * Return addresses and SP-relative slots belong to the pinned PE ntdll. */
static const struct pf333a_request
{
    ULONG type,id;
    unsigned int caller,slot;
    const char *name;
    SIZE_T bytes;
} pf333a_requests[] = {
    {10,    0, 0x483f8,  8, "l_intl.nls",  5564},
    {11, 1252, 0x48428, 24, "c_1252.nls", 66082},
    {11,  437, 0x4845c, 16, "c_437.nls",  66594}
};

static unsigned int pf333a_count;
static ULONG_PTR pf333a_sp;
static void *pf333a_views[3];

static void __attribute__((noreturn)) pf333a_fail(const char *reason)
{
    fprintf(stderr,"PF333A_FAILED completed=%u reason=%s\n",pf333a_count,reason);
    _exit(1);
}

/* Check the pointers installed by PE, never write the PEB from the host. */
static void pf333a_peb(void)
{
    if(!peb || !pf292a_teb || pf292a_teb->Peb!=peb ||
       (pf333a_count>=1 && peb->UnicodeCaseTableData!=pf333a_views[0]) ||
       (pf333a_count>=2 && peb->AnsiCodePageData!=pf333a_views[1]) ||
       (pf333a_count>=3 && peb->OemCodePageData!=pf333a_views[2]))
        pf333a_fail("peb-tables");
}

static NTSTATUS pf333a_section(const struct pf293a_args *a, ULONG64 host_x18)
{
    const struct pf333a_request *req;
    unsigned int i=pf333a_count;
    SIZE_T size=0,expected;
    void *addr=NULL;
    NTSTATUS status;

    if(i>=ARRAY_SIZE(pf333a_requests) || pf292a_armed!=54+i ||
       a->service!=0x9b || a->lr!=(ULONG_PTR)pf292a_ntdll_base+0x64f24)
        pf333a_fail("sequence");
    req=&pf333a_requests[i];
    if(!i)
    {
        pf332a_verify_return(1,a->service,a->caller,a->lr);
        if(pf332a_system!=0x409) pf333a_fail("unsupported-system-lcid");
        pf333a_sp=a->sp;
    }
    pf333a_peb();
    fprintf(stderr,"PF333A_REQUEST index=%u type=%lu id=%lu\n",i+1,
            (unsigned long)a->a[0],(unsigned long)a->a[1]);
    if(a->caller!=(ULONG_PTR)pf292a_ntdll_base+req->caller || a->sp!=pf333a_sp ||
       a->a[0]!=req->type || a->a[1]!=req->id || a->a[2] ||
       a->a[3]!=a->sp+req->slot || a->a[4]!=a->sp+32 ||
       !pf293a_stack_slot(a->a[3]) || !pf293a_stack_slot(a->a[4]) ||
       !pf297a_span(a->a[3],sizeof(addr),TRUE) || !pf297a_span(a->a[4],sizeof(size),TRUE))
        pf333a_fail("request-or-slots");

    status=NtGetNlsSectionPtr(req->type,req->id,NULL,&addr,&size);
    fprintf(stderr,"PF333A_NATIVE_STATUS index=%u status=%08x size=%lu\n",
            i+1,(unsigned int)status,(unsigned long)size);
    expected=(req->bytes+page_size-1)&~(page_size-1);
    if(status || size!=expected || !pf332a_readonly(addr,size))
        pf333a_fail("native-view");
    if(addr==pf332a_mapping || addr==pf333a_views[0] || addr==pf333a_views[1])
        pf333a_fail("reused-view");
    pf332a_check_bytes(addr,req->name,req->bytes);

    memcpy((void *)a->a[3],&addr,sizeof(addr));
    memcpy((void *)a->a[4],&size,sizeof(size));
    if(memcmp((const void *)a->a[3],&addr,sizeof(addr)) ||
       memcmp((const void *)a->a[4],&size,sizeof(size))) pf333a_fail("guest-readback");
    pf332a_check_x18(host_x18);
    pf333a_views[i]=addr;
    pf333a_count++;
    fprintf(stderr,"PF333A_RO_NX_BYTES_AND_READBACK_OK index=%u id=%u\n",i+1,(unsigned int)req->id);
    pf292a_armed=54+pf333a_count;
    return status;
}

/* Validate the single-byte tables produced by the original PE RtlInitNlsTables.
 * CP437 has an additional 256-word glyph table. */
static void pf333a_codepage(const CPTABLEINFO *cp, unsigned int i)
{
    const struct pf333a_request *req=&pf333a_requests[i];
    USHORT *words=pf333a_views[i];
    USHORT *wide=words+(req->bytes-65536)/sizeof(USHORT);
    if(words[0]!=13 || words[1]!=req->id || words[2]!=1 ||
       cp->CodePage!=req->id || cp->MaximumCharacterSize!=1 ||
       cp->DBCSCodePage || cp->DBCSOffsets ||
       cp->MultiByteTable!=words+14 || cp->WideCharTable!=wide ||
       cp->DBCSRanges!=wide-2 || *cp->DBCSRanges ||
       cp->MultiByteTable[0x80]!=(i==1 ? 0x20ac : 0x00c7) ||
       ((const unsigned char *)wide)[cp->MultiByteTable[0x80]]!=0x80)
        pf333a_fail("codepage-layout");
}

static void pf333a_finish(unsigned int kind, ULONG_PTR service)
{
    NLSTABLEINFO info;
    USHORT *cases=pf333a_views[0];
    unsigned int i;

    fprintf(stderr,"PF333A_NATIVE_FRONTIER kind=%u service=%lx count=%u\n",
            kind,(unsigned long)service,pf333a_count);
    if(kind!=1 || pf333a_count!=ARRAY_SIZE(pf333a_requests)) pf333a_fail("incomplete");
    pf332a_check_cache();
    pf333a_peb();
    for(i=0;i<pf333a_count;i++)
    {
        if(!pf332a_readonly(pf333a_views[i],pf333a_requests[i].bytes))
            pf333a_fail("view-protection");
        pf332a_check_bytes(pf333a_views[i],pf333a_requests[i].name,pf333a_requests[i].bytes);
    }
    fprintf(stderr,"PF333A_PEB_AND_VIEWS_OK\n");
    memcpy(&info,pf332a_slot(0xb0480,sizeof(info)),sizeof(info));
    if(info.UpperCaseTable!=cases+2 || info.LowerCaseTable!=cases+2+cases[1])
        pf333a_fail("case-tables");
    pf333a_codepage(&info.AnsiTableInfo,1);
    pf333a_codepage(&info.OemTableInfo,2);
    fprintf(stderr,"PF333A_PE_NLS_TABLES_OK\n");
    pf330a_verify_all_iats();
    fprintf(stderr,"PF333A_FIXED_NLS_SECTIONS_OK\n");
    pf295a_stop("nls-next-boundary");
}
