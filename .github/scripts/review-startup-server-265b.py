#!/usr/bin/env python3
"""Compile-only server filename compatibility candidate.
No execution or app authorization changes. The preloader remains unresolved.
"""
from pathlib import Path
import sys,hashlib
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
a='return build_path_and_exec( pid, ntdll_dir, "libplayforge_wineserver260.so", argv );'
b='return build_path_and_exec( pid, ntdll_dir, "libplayforge_native_wineserver.so", argv );'
assert s.count(a)==1 and b not in s
start=s.index("static void preloader_exec( char **argv )")
end=s.index("/* exec the appropriate wine loader",start)
original_preloader=s[start:end]
assert 'asprintf( &argv[0], "%s-preloader", argv[1] );' in original_preloader
s=s.replace(a,b)
assert s[start:end]==original_preloader
p.write_text(s)
print("PF265B_SERVER_FILENAME_SOURCE_CORRECTED")
print("PF265B_PRELOADER_EXEC_UNCHANGED_SHA256="+hashlib.sha256(original_preloader.encode()).hexdigest())
print("PF265B_STARTUP_NOT_AUTHORIZED")
