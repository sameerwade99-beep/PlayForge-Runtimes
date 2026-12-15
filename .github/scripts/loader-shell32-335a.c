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

static void __attribute__((noreturn)) pf335a_fail(const char *reason)
{
    fprintf(stderr,"PF335A_FAILED reason=%s writes=%u restores=%u\n",
            reason,pf335a_write_count,pf335a_restore_count);
    _exit(1);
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
    if(nt.Signature!=IMAGE_NT_SIGNATURE || nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       nt.FileHeader.NumberOfSections!=12 || nt.FileHeader.TimeDateStamp!=0x6b13fb21 ||
       nt.FileHeader.Characteristics!=0x2022 || nt.FileHeader.SizeOfOptionalHeader!=sizeof(nt.OptionalHeader) ||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
       nt.OptionalHeader.SizeOfImage!=size || nt.OptionalHeader.SizeOfHeaders!=0x10000 ||
       nt.OptionalHeader.ImageBase!=0x180000000ULL || nt.OptionalHeader.AddressOfEntryPoint!=0x8551c ||
       nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_BASERELOC)
        pf335a_fail("pinned-headers");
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
