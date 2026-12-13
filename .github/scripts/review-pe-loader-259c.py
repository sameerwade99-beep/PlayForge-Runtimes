#!/usr/bin/env python3
"""Build-only Android PE mapping candidate; no APK integration or policy changes."""
from pathlib import Path
import sys

p=Path(sys.argv[1])/"dlls/ntdll/unix/virtual.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a[:100],s.count(a))
    s=s.replace(a,b)

# Read an exact byte range into a private image reservation. Only a section's
# explicitly rounded final sector may have an EOF tail; that tail is zeroed.
anchor="static NTSTATUS map_file_into_view( struct file_view *view, int fd, size_t start, size_t size,"
helper='''#ifdef __ANDROID__
static NTSTATUS android_read_private_pe( int fd, char *addr, size_t size, off_t offset,
                                        BOOL sector_tail )
{
    struct stat st;
    size_t available, done = 0;
    ssize_t count;

    if (offset < 0 || fstat( fd, &st ) < 0 || offset > st.st_size)
        return STATUS_INVALID_IMAGE_FORMAT;
    available = min( size, (size_t)(st.st_size - offset) );
    if (available != size && (!sector_tail || size - available >= 512))
        return STATUS_INVALID_IMAGE_FORMAT;
    while (done < available)
    {
        count = pread( fd, addr + done, available - done, offset + done );
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0)
        {
            ERR( "PF259C PE read failed at %p offset %lld errno %d count %ld\\n",
                 addr + done, (long long)(offset + done), errno, (long)count );
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        done += count;
    }
    if (available < size) memset( addr + available, 0, size - available );
    return STATUS_SUCCESS;
}
#endif

'''
one(anchor,helper+anchor)
anchor='''    /* only try mmap if media is not removable (or if we require write access),
       and if alignment is correct */'''
one(anchor,'''#ifdef __ANDROID__
    /* map_view reserved the PE image privately, without PROT_EXEC. Do not
     * replace that reservation with file mappings while copying private
     * image sections. Never retry after an OS protection denial. */
    if ((view->protect & SEC_IMAGE) && !(vprot & VPROT_WRITE))
    {
        if (host_addr != map_addr || start & page_mask)
            return STATUS_INVALID_IMAGE_FORMAT;
        return android_read_private_pe( fd, map_addr, size, offset, TRUE );
    }
#endif

'''+anchor)
anchor='''    if (!size) return STATUS_INVALID_IMAGE_FORMAT;

    map_size &= ~host_page_mask;'''
one(anchor,'''    if (!size) return STATUS_INVALID_IMAGE_FORMAT;

#ifdef __ANDROID__
    return android_read_private_pe( fd, ptr, size, 0, FALSE );
#endif

    map_size &= ~host_page_mask;''')
anchor='''    /* map the header */

    fstat( fd, &st );'''
one(anchor,'''    /* map the header */

#ifdef __ANDROID__
    /* Restricted research candidate: reject layouts whose semantics require
     * shared writable images, flat W+X mappings or mixed host-page protections.
     * Preserve non-image mappings and all existing kernel enforcement. */
    if (host_page_mask != page_mask || force_exec_prot ||
        (image_info->image_flags & IMAGE_FLAGS_ImageMappedFlat))
    {
        ERR( "PF259C unsupported image layout %s base %p\\n", debugstr_us(nt_name), ptr );
        return STATUS_NOT_SUPPORTED;
    }
    if (fstat( fd, &st ) < 0)
    {
        ERR( "PF259C fstat %s base %p errno %d\\n", debugstr_us(nt_name), ptr, errno );
        return STATUS_INVALID_IMAGE_FORMAT;
    }
#else
    fstat( fd, &st );
#endif''')
anchor='''    if ((status = map_pe_header( view->base, header_size, header_map_size, fd, &removable )))
        return status;'''
one(anchor,'''    if ((status = map_pe_header( view->base, header_size, header_map_size, fd, &removable )))
    {
#ifdef __ANDROID__
        ERR( "PF259C header read failed %s at %p status %#x errno %d\\n",
             debugstr_us(nt_name), ptr, (unsigned int)status, errno );
#endif
        return status;
    }''')
anchor='''    imports = get_data_dir( nt, total_size, IMAGE_DIRECTORY_ENTRY_IMPORT );

    /* check for non page-aligned binary */'''
one(anchor,'''    imports = get_data_dir( nt, total_size, IMAGE_DIRECTORY_ENTRY_IMPORT );

#ifdef __ANDROID__
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        DWORD flags = sec[i].Characteristics;
        if ((flags & IMAGE_SCN_MEM_WRITE) &&
            (flags & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_SHARED)))
        {
            ERR( "PF259C rejected W+X/shared-writable request %s RVA %#x section %.8s flags %#x (not attempted)\\n",
                 debugstr_us(nt_name), sec[i].VirtualAddress, sec[i].Name, flags );
            status = STATUS_INVALID_PAGE_PROTECTION;
            goto done;
        }
        if (sec[i].VirtualAddress & page_mask)
        {
            status = STATUS_INVALID_IMAGE_FORMAT;
            goto done;
        }
    }
#endif

    /* check for non page-aligned binary */''')
anchor='''    set_vprot( view, ptr, ROUND_SIZE( 0, header_size, align_mask ), VPROT_COMMITTED | VPROT_READ );

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)'''
one(anchor,'''#ifdef __ANDROID__
    if (!set_vprot( view, ptr, ROUND_SIZE( 0, header_size, align_mask ), VPROT_COMMITTED | VPROT_READ ))
    {
        int saved = errno;
        ERR( "PF259C header protection failed %s at %p errno %d\\n", debugstr_us(nt_name), ptr, saved );
        status = STATUS_ACCESS_DENIED;
        goto done;
    }
#else
    set_vprot( view, ptr, ROUND_SIZE( 0, header_size, align_mask ), VPROT_COMMITTED | VPROT_READ );
#endif

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)''')
anchor='''        if (!set_vprot( view, ptr + sec[i].VirtualAddress, size, vprot ) && (vprot & VPROT_EXEC))
            ERR( "failed to set %08x protection on %s section %.8s, noexec filesystem?\\n",
                 sec[i].Characteristics, debugstr_us(nt_name), sec[i].Name );'''
one(anchor,'''#ifdef __ANDROID__
        if (!size) continue;
        if (vprot & VPROT_EXEC)
            __builtin___clear_cache( ptr + sec[i].VirtualAddress, ptr + sec[i].VirtualAddress + size );
        if (!set_vprot( view, ptr + sec[i].VirtualAddress, size, vprot ))
        {
            int saved = errno;
            ERR( "PF259C section protection failed %s at %p section %.8s vprot %#x errno %d\\n",
                 debugstr_us(nt_name), ptr + sec[i].VirtualAddress, sec[i].Name, vprot, saved );
            status = STATUS_ACCESS_DENIED;
            goto done;
        }
#else
        if (!set_vprot( view, ptr + sec[i].VirtualAddress, size, vprot ) && (vprot & VPROT_EXEC))
            ERR( "failed to set %08x protection on %s section %.8s, noexec filesystem?\\n",
                 sec[i].Characteristics, debugstr_us(nt_name), sec[i].Name );
#endif''')
anchor='''    limit_low = max( limit_low, (ULONG_PTR)address_space_start );  /* make sure the DOS area remains free */'''
one(anchor,'''#ifdef __ANDROID__
    if (alloc_type & MEM_REPLACE_PLACEHOLDER) return STATUS_NOT_SUPPORTED;
#endif
'''+anchor)
p.write_text(s)
