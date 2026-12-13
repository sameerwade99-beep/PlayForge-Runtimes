#!/usr/bin/env python3
"""Additional review instrumentation for the isolated 259C candidate."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/virtual.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a[:100],s.count(a))
    s=s.replace(a,b)
# Keep the log path independent from the original application's security gate.
# This logs the OS result without retrying a denied mapping or changing errno.
anchor="static inline int mprotect_exec( void *base, size_t size, int unix_prot )"
one(anchor,'''#ifdef __ANDROID__
static int pf260_checked_mprotect( void *base, size_t size, int prot )
{
    int ret, saved;
    if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
    {
        ERR( "PF260_WX_REQUEST_REFUSED base %p size %lu prot %#x (not attempted)\\n",
             base, (unsigned long)size, prot );
        errno = EACCES;
        return -1;
    }
    ret = mprotect( base, size, prot );
    saved = errno;
    if (ret)
        ERR( "PF260_MPROTECT_FAILED base %p size %lu prot %#x errno %d\\n",
             base, (unsigned long)size, prot, saved );
    errno = saved;
    return ret;
}
#endif

'''+anchor)
one('''    if (force_exec_prot && (unix_prot & PROT_READ) && !(unix_prot & PROT_EXEC))''','''#ifdef __ANDROID__
    /* Research build: no forced executable permissions or fallback. */
    if (force_exec_prot && (unix_prot & PROT_READ) && !(unix_prot & PROT_EXEC))
    {
        ERR( "PF260_FORCED_EXEC_REFUSED base %p size %lu prot %#x\\n",
             base, (unsigned long)size, unix_prot );
        errno = EACCES;
        return -1;
    }
    return pf260_checked_mprotect( base, size, unix_prot );
#else
    if (force_exec_prot && (unix_prot & PROT_READ) && !(unix_prot & PROT_EXEC))''')
one('''    return mprotect( base, size, unix_prot );
}''','''    return mprotect( base, size, unix_prot );
#endif
}''')
# Record the image name/range once; later address-based reports can be correlated
# with that range even though file_view does not carry a pathname.
anchor='''    TRACE_(module)( "mapping PE file %s at %p-%p\\n", debugstr_us(nt_name), ptr, ptr + total_size );'''
one(anchor,anchor+'''

#ifdef __ANDROID__
    ERR( "PF260_IMAGE_RANGE %s base %p end %p\\n", debugstr_us(nt_name), ptr, ptr + total_size );
#endif''')
one('''    if (!set_vprot( view, base, size, vprot | VPROT_COMMITTED )) return STATUS_ACCESS_DENIED;''','''#ifdef __ANDROID__
    if ((view->protect & SEC_IMAGE) && is_vprot_exec_write( vprot ))
    {
        ERR( "PF260_IMAGE_WX_REQUEST_REFUSED image_base %p base %p size %lu protect %#x\\n",
             view->base, base, (unsigned long)size, (unsigned int)protect );
        return STATUS_INVALID_PAGE_PROTECTION;
    }
    if (!set_vprot( view, base, size, vprot | VPROT_COMMITTED ))
    {
        int saved = errno;
        ERR( "PF260_PROTECT_FAILED view_base %p base %p size %lu protect %#x errno %d\\n",
             view->base, base, (unsigned long)size, (unsigned int)protect, saved );
        errno = saved;
        return STATUS_ACCESS_DENIED;
    }
#else
    if (!set_vprot( view, base, size, vprot | VPROT_COMMITTED )) return STATUS_ACCESS_DENIED;
#endif''')
# Use the original APK loader naming technique, but keep this candidate isolated.
p.write_text(s)
p=root/"loader/main.c"
s=p.read_text()
one('path = build_path( dir, "ntdll.so" );','path = build_path( dir, "libplayforge_ntdll260.so" );')
p.write_text(s)
