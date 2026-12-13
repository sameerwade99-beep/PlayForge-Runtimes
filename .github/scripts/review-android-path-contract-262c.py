#!/usr/bin/env python3
"""Source-level Android packaging path contract; compile-only, no execution."""
from pathlib import Path
import json,sys
root,layout=map(Path,sys.argv[1:])
m=json.loads(layout.read_text())
mapping=m["name_map"]
assert len(mapping)==27
assert mapping["wine"]=="libplayforge_wine260.so"
assert mapping["wineserver"]=="libplayforge_wineserver260.so"
assert mapping["ntdll.so"]=="libplayforge_ntdll260.so"
companions={k:v for k,v in mapping.items() if k.endswith(".so") and k!="ntdll.so"}
assert len(companions)==24
assert all(v=="libplayforge_wine262_"+k for k,v in companions.items())
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a[:120],s.count(a))
    s=s.replace(a,b)
one("static const char *ntdll_dir;","static const char *ntdll_dir;\n#ifdef __ANDROID__\nstatic const char *pf262c_data_root;\n#endif")
one('    char *p, *path = getenv( "WINEDLLPATH" );\n    int i, count = 0;',
'''    char *p, *path = getenv( "WINEDLLPATH" );
    int i, count = 0;
#ifdef __ANDROID__
    if (pf262c_data_root) path = NULL; /* explicit packaged data root only */
#endif''')
anchor="static void init_paths(void)"
helper='''#ifdef __ANDROID__
/* Compile-only research path contract. The Android application must separately
 * verify the data manifest and authorize any runtime invocation. This helper
 * does not authorize execution or alter the application's security gate. */
static char *pf262c_checked_root( const char *requested )
{
    struct stat st;
    char *path;
    static const char *const required[] = {
        "aarch64-windows/ntdll.dll",
        "aarch64-windows/apisetschema.dll",
        "share/wine/wine.inf"
    };
    unsigned int i;

    if (requested[0] != '/' || !(path = realpath( requested, NULL )))
        fatal_error( "PF262C invalid data root\\\\n" );
    if (strcmp( path, requested ) || stat( path, &st ) || !S_ISDIR(st.st_mode) ||
        st.st_uid != getuid() || (st.st_mode & (S_IWGRP | S_IWOTH)))
        fatal_error( "PF262C unverified data root\\\\n" );
    for (i = 0; i < ARRAY_SIZE(required); ++i)
    {
        char *name = build_path( path, required[i] );
        char *resolved = realpath( name, NULL );
        if (!resolved || strcmp( resolved, name ) || stat( name, &st ) ||
            !S_ISREG(st.st_mode) || st.st_uid != getuid() || (st.st_mode & (S_IWGRP | S_IWOTH)))
            fatal_error( "PF262C missing or invalid packaged data %s\\\\n", name );
        free( resolved );
        free( name );
    }
    return path;
}

static char *pf262c_companion_path( const char *original )
{
    static const struct { const char *original; const char *packaged; } names[] = {
'''+''.join('        {"'+k+'", "'+v+'"},\n' for k,v in sorted(companions.items()))+'''    };
    const char *leaf = strrchr( original, '/' );
    unsigned int i;

    leaf = leaf ? leaf + 1 : original;
    for (i = 0; i < ARRAY_SIZE(names); ++i)
        if (!strcmp( leaf, names[i].original ))
            return build_path( ntdll_dir, names[i].packaged );
    return NULL;
}
#endif

'''
one(anchor,helper+anchor)
one('''    if ((build_dir = remove_tail( ntdll_dir, "/dlls/ntdll" )))''',
'''#ifdef __ANDROID__
    {
        const char *root = getenv( "PF262C_DATA_ROOT" );
        if (root && *root)
        {
            pf262c_data_root = pf262c_checked_root( root );
            dll_dir = pf262c_data_root;
            bin_dir = ntdll_dir;
            data_dir = build_path( pf262c_data_root, "share/wine" );
            wineloader = build_path( ntdll_dir, "libplayforge_wine260.so" );
            ERR( "PF262C packaged path contract native=%s data=%s\\\\n", ntdll_dir, pf262c_data_root );
        }
    }
    if (!pf262c_data_root)
#endif
    if ((build_dir = remove_tail( ntdll_dir, "/dlls/ntdll" )))''')
one('''    if (!is_win64 && alt_build_dir)  /* look for 64-bit server */''',
'''#ifdef __ANDROID__
    if (pf262c_data_root)
        return build_path_and_exec( pid, ntdll_dir, "libplayforge_wineserver260.so", argv );
#endif
    if (!is_win64 && alt_build_dir)  /* look for 64-bit server */''')
one('''        load_builtin_unixlib( *module, ptr );''',
'''#ifdef __ANDROID__
        if (pf262c_data_root)
        {
            char *companion = pf262c_companion_path( ptr );
            if (companion)
            {
                load_builtin_unixlib( *module, companion );
                free( companion );
            }
        }
        else
#endif
        load_builtin_unixlib( *module, ptr );''')
# Keep the upstream preloader, memory and protection logic untouched here.
p.write_text(s)
print("PF262C_PATH_CONTRACT_SOURCE_PREPARED")
