/* Private to the second startup process. The first process still releases the
 * section at the 334A stop. Only the original PE loader performs relocations. */
static void *pf335a_base;
static SIZE_T pf335a_size;
static BOOL pf335a_map_done;
static ULONG_PTR pf335a_sp, pf335a_old_slot;
static unsigned int pf335a_total,pf335a_write_count,pf335a_restore_count,pf335a_reloc_count;
static ULONG pf335a_old[12];
static ULONG_PTR pf335a_begin[12],pf335a_end[12];
static ULONG64 pf335a_delta;
static struct { ULONG_PTR address; ULONG64 expected; } pf335a_reloc[2140];
static ULONG64 pf335b_image_base;

static void __attribute__((noreturn)) pf335a_fail(const char *reason)
{
    fprintf(stderr,"PF335A_FAILED reason=%s writes=%u restores=%u\n",
            reason,pf335a_write_count,pf335a_restore_count);
    _exit(1);
}

/* Wine 11 map_image_into_view rebases the header and the DIR64 targets
 * to the server's map_addr before the PE loader sees the mapped view.
 * Read the existing section with SECTION_QUERY. Never assign an address. */
static void pf335b_query_base(const void *base,NTSTATUS map_status)
{
    struct pe_image_info image={0};
    NTSTATUS status;
    BOOL valid=FALSE;
    ULONG64 expected;
    if(!pf334a_section || pf335b_image_base) pf335a_fail("section-state");
    SERVER_START_REQ( get_mapping_info )
    {
        req->handle=wine_server_obj_handle(pf334a_section);
        req->access=SECTION_QUERY;
        wine_server_set_reply(req,&image,sizeof(image));
        status=wine_server_call(req);
        if(!status && (reply->flags&SEC_IMAGE) && wine_server_reply_size(reply)==sizeof(image))
            valid=TRUE;
    }
    SERVER_END_REQ;
    fprintf(stderr,"PF335B_BASES status=%08x disk=%llx assigned=%llx view=%p\n",
            (unsigned int)status,(unsigned long long)image.base,
            (unsigned long long)image.map_addr,base);
    if(!valid || image.base!=0x180000000ULL || image.map_size!=0xbe0000 ||
       image.machine!=IMAGE_FILE_MACHINE_ARM64 || image.image_charact!=0x2022 ||
       image.file_size!=12976128 || image.entry_point!=0x8551c ||
       !(image.image_flags&IMAGE_FLAGS_ImageDynamicallyRelocated))
        pf335a_fail("section-metadata");
    expected=image.map_addr ? image.map_addr : image.base;
    if((expected&0xffff) || expected>~(ULONG64)0-image.map_size ||
       map_status!=((ULONG_PTR)base==expected ? STATUS_SUCCESS : STATUS_IMAGE_NOT_AT_BASE))
        pf335a_fail("section-map-status");
    pf335b_image_base=expected;
    fprintf(stderr,"PF335B_SECTION_BASE_AND_STATUS_OK\n");
}

/* Compare all original and intermediate pointers before returning the
 * last RW/NX request to the PE loader. For this pinned DLL, the raw file
 * offsets of .rdata, .data and .reloc are identical to their RVAs. */
static void pf335b_check_fixups(void)
{
    int fd,needs_close;
    unsigned int i;
    ULONG_PTR view=(ULONG_PTR)pf335a_base,prev=0;
    ULONG64 original,current,rva;
    unsigned char bytes[512];
    SIZE_T off,chunk;
    if(!view || !pf335b_image_base || pf335a_reloc_count!=ARRAY_SIZE(pf335a_reloc) ||
       pf335a_delta!=view-pf335b_image_base ||
       server_get_unix_fd(pf334a_section,0,&fd,&needs_close,NULL,NULL))
        pf335a_fail("relocation-source");
    for(off=0;off<0x11b8;off+=chunk)
    {
        chunk=0x11b8-off;
        if(chunk>sizeof(bytes)) chunk=sizeof(bytes);
        if(pread(fd,bytes,chunk,0x8d0000+off)!=(ssize_t)chunk ||
           memcmp(bytes,(const void *)(view+0x8d0000+off),chunk))
            pf335a_fail("relocation-source-table");
    }
    for(i=0;i<pf335a_reloc_count;i++)
    {
        ULONG_PTR addr=pf335a_reloc[i].address;
        if(addr<view+0x90000 || addr>view+0xe0000-sizeof(original) || (addr&7) || addr<=prev ||
           pread(fd,&original,sizeof(original),addr-view)!=(ssize_t)sizeof(original))
            pf335a_fail("relocation-source-slot");
        prev=addr;
        rva=original-0x180000000ULL;
        memcpy(&current,(const void *)addr,sizeof(current));
        if(rva>=0xbe0000 || current!=pf335b_image_base+rva || pf335a_reloc[i].expected!=view+rva)
        {
            fprintf(stderr,"PF335B_FIXUP_MISMATCH index=%u rva=%lx\n",i,(unsigned long)(addr-view));
            pf335a_fail("relocation-values");
        }
    }
    if(needs_close) close(fd);
    fprintf(stderr,"PF335B_DISK_TO_SERVER_TO_VIEW_OK entries=%u\n",pf335a_reloc_count);
}

/* Check that the mapped sections agree with the exact PE used for the APK.
 * The entry is read as data, never called. The Wine region queries have
 * already established a read-only header and an RX entry. */
static void pf335a_check_image(const void *base, SIZE_T size)
{
    static const ULONG rvas[] = {0x10000,0x90000,0xd0000,0xe0000,0xf0000,0x8d0000,
                                 0x8e0000,0x8f0000,0xa10000,0xa60000,0xb50000,0xb70000,0xbe0000};
    static const unsigned char entry[] = {
        0x8b,0xed,0xfe,0x17,0xe3,0x01,0x00,0xb0,0xe6,0x01,0x00,0xd0,0xe4,0x03,0x01,0xaa
    };
    const unsigned char *image=base;
    IMAGE_NT_HEADERS64 nt;
    IMAGE_SECTION_HEADER sec;
    IMAGE_DATA_DIRECTORY reloc;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got=0;
    unsigned int i;

    if(!base || size!=0xbe0000 || base==pf324a_kernelbase_base || base==pf317a_kernel32_base ||
       base==pf292a_ntdll_base || !pf292a_teb || !pf292a_teb->Peb ||
       base==pf292a_teb->Peb->ImageBaseAddress ||
       NtQueryVirtualMemory(NtCurrentProcess(),base,MemoryBasicInformation,&mbi,sizeof(mbi),&got) ||
       got!=sizeof(mbi) || mbi.BaseAddress!=base || mbi.AllocationBase!=base ||
       mbi.Type!=MEM_IMAGE || mbi.State!=MEM_COMMIT || mbi.Protect!=PAGE_READONLY ||
       mbi.RegionSize<0x10000) pf335a_fail("header-region");
    memcpy(&nt,image+0x78,sizeof(nt));
    fprintf(stderr,"PF335B_HEADER base=%llx timestamp=%08x flags=%04x sections=%u headers=%lx directories=%lu\n",
            (unsigned long long)nt.OptionalHeader.ImageBase,(unsigned int)nt.FileHeader.TimeDateStamp,
            (unsigned int)nt.FileHeader.Characteristics,(unsigned int)nt.FileHeader.NumberOfSections,
            (unsigned long)nt.OptionalHeader.SizeOfHeaders,(unsigned long)nt.OptionalHeader.NumberOfRvaAndSizes);
    if(!pf335b_image_base || nt.OptionalHeader.ImageBase!=pf335b_image_base)
        pf335a_fail("server-header-base");
    if(nt.Signature!=IMAGE_NT_SIGNATURE || nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt.FileHeader.NumberOfSections!=12 || nt.FileHeader.TimeDateStamp!=0x6b13fb21 ||
       nt.FileHeader.Characteristics!=0x2022 || nt.FileHeader.SizeOfOptionalHeader!=sizeof(nt.OptionalHeader) ||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       nt.OptionalHeader.SizeOfImage!=size || nt.OptionalHeader.SizeOfHeaders!=0x10000 ||
       nt.OptionalHeader.AddressOfEntryPoint!=0x8551c ||
       nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_BASERELOC)
        pf335a_fail("pinned-headers");
    fprintf(stderr,"PF335B_MAPPED_HEADER_BASE_OK\n");
    reloc=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if(reloc.VirtualAddress!=0x8d0000 || reloc.Size!=0x11b8) pf335a_fail("relocation-directory");
    for(i=0;i<12;i++)
    {
        memcpy(&sec,image+0x78+sizeof(nt)+i*sizeof(sec),sizeof(sec));
        if(sec.VirtualAddress!=rvas[i] || sec.SizeOfRawData!=rvas[i+1]-rvas[i] ||
           sec.PointerToRawData!=rvas[i] || sec.Misc.VirtualSize>sec.SizeOfRawData ||
           !!(sec.Characteristics&IMAGE_SCN_MEM_EXECUTE)!=(i==0) ||
           !!(sec.Characteristics&IMAGE_SCN_MEM_WRITE)!=(i==2)) pf335a_fail("section-layout");
    }
    if(NtQueryVirtualMemory(NtCurrentProcess(),image+0x8551c,MemoryBasicInformation,&mbi,sizeof(mbi),&got) ||
       got!=sizeof(mbi) || mbi.AllocationBase!=base || mbi.Type!=MEM_IMAGE ||
       mbi.State!=MEM_COMMIT || mbi.Protect!=PAGE_EXECUTE_READ ||
       memcmp(image+0x8551c,entry,sizeof(entry))) pf335a_fail("entry-readback");
    fprintf(stderr,"PF335A_PINNED_IMAGE_AND_ENTRY_BYTES_OK sections=12\n");
}

/* The only two accepted protection call sites are the loops in
 * perform_relocations in the pinned ntdll.dll. Each original protection
 * must be read from the exact output cell used for that section. */
static void pf335a_site(const struct pf293a_args *a, BOOL restore)
{
    ULONG_PTR ntdll=(ULONG_PTR)pf292a_ntdll_base;
    unsigned int i=restore?pf335a_restore_count:pf335a_write_count;
    if(!pf335a_map_done || !pf334a_section || i>=12 || a->service!=0x50 ||
       a->lr!=ntdll+0x645c4 || a->caller!=ntdll+(restore?0x46ff8:0x46e3c) ||
       a->a[1]!=a->sp+72 || a->a[2]!=a->sp+64) pf335a_fail("protect-site");
    if(!i && !restore)
    {
        pf335a_sp=a->sp;
        pf335a_old_slot=a->a[4];
        if(!pf297a_span(pf335a_old_slot,12*sizeof(ULONG),TRUE) ||
           (pf335a_old_slot<a->sp+80 && pf335a_old_slot+12*sizeof(ULONG)>a->sp+64))
            pf335a_fail("old-slots");
    }
    if(a->sp!=pf335a_sp || a->a[4]!=pf335a_old_slot+i*sizeof(ULONG))
        pf335a_fail("protection-cell");
}

/* PF335A_HANDLERS */

static void pf335a_finish(unsigned int kind, ULONG_PTR service)
{
    SECTION_IMAGE_INFORMATION image;
    SIZE_T len=0;
    fprintf(stderr,"PF335A_NATIVE_FRONTIER kind=%u service=%lx writes=%u restores=%u\n",
            kind,(unsigned long)service,pf335a_write_count,pf335a_restore_count);
    if(kind!=1 || !pf335a_map_done || pf335a_total!=12 || pf335a_write_count!=12 ||
       pf335a_restore_count!=12 || pf335a_reloc_count!=2140 || !pf334a_section)
        pf335a_fail("incomplete");
    pf335a_final_ledger();
    if(NtClose(pf334a_section) ||
       NtQuerySection(pf334a_section,SectionImageInformation,&image,sizeof(image),&len)!=STATUS_INVALID_HANDLE)
        pf335a_fail("section-close");
    pf334a_section=NULL;
    pf335a_check_image(pf335a_base,pf335a_size);
    pf335a_verify_relocations();
    fprintf(stderr,"PF335A_IMAGE_SURVIVES_SECTION_CLOSE_OK\n");
    pf333a_peb();
    pf332a_check_cache();
    pf330a_verify_all_iats();
    fprintf(stderr,"PF335A_FIXED_SHELL32_MAP_RESTORE_OK\n");
    pf295a_stop("shell32-relocated-next-boundary");
}
