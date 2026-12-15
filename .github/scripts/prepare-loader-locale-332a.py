#!/usr/bin/env python3
"""Continue the verified manifest lookup through the three fixed Wine 11.0 NLS views."""
from pathlib import Path
import hashlib
import sys

root = Path(sys.argv[1])
ntdll = root / "dlls/ntdll"
spec = (ntdll / "ntdll.spec").read_text()
assert "-syscall NtInitializeNlsFiles(ptr ptr ptr)" in spec
assert "-syscall=0x0015 NtQueryDefaultLocale(long ptr)" in spec
assert "-syscall NtGetNlsSectionPtr(long long long ptr ptr)" in spec
locale = (ntdll / "locale.c").read_text()
assert "NtInitializeNlsFiles( &addr, &cached_lcid, size )" in locale
assert "NtQueryDefaultLocale( TRUE, &user_resource_lcid )" in locale
assert "NtGetNlsSectionPtr( 10, 0, NULL, &case_ptr, &size )" in locale
assert hashlib.sha256((root / "nls/locale.nls").read_bytes()).hexdigest() == \
    "868e5d3a3f115c2649706f566f9741aa3e2c6927c10b3f07d5e4c76b0e403115"

assert "NtGetNlsSectionPtr( 11, ansi_cp, NULL, &ansi_ptr, &size )" in locale
assert "NtGetNlsSectionPtr( 11, oem_cp, NULL, &oem_ptr, &size )" in locale
assert "RtlInitNlsTables( ansi_ptr, oem_ptr, case_ptr, &nls_info )" in locale

target = ntdll / "unix/signal_arm64.c"
s = target.read_text()


def one(old, new):
    global s
    if s.count(old) != 1:
        raise ValueError(f"expected exactly one match for {old!r}")
    s = s.replace(old, new)


def asm(*lines):
    return "".join('    "' + line + r'\n\t" ' + '\\\n' for line in lines)


one("#include <sys/stat.h>", "#include <sys/stat.h>\n#include <fcntl.h>")

# Preserve the 331A checks at the actual return to PE, before handling 0x9e.
start = s.index("    if(pf330a_opens)\n    {")
end = s.index("    pf295a_stop(pf330a_opens?", start)
prior = s[start:end]
assert "PF331A_FIXED_ACTCTX_LOOKUP_BATCH_OK" in prior
one(prior, """    if(pf332a_mapping) pf333a_finish(kind,service);
    pf332a_after_manifest(kind,service);
""")
anchor = "static NTSTATUS __attribute__((used,noinline)) pf293a_first_service("
code = Path(__file__).with_name("loader-locale-332a.c").read_text()
code += "\n" + Path(__file__).with_name("loader-nls-333a.c").read_text()
one(anchor, "static void pf332a_after_manifest(unsigned int kind, ULONG_PTR service)\n{\n" +
    prior + "}\n\n" + code + "\n" + anchor)

# Preserve both the PE stub check and the native service-table identity check.
one("phase>52", "phase>57")
one("pf292a_armed>52", "pf292a_armed>57")
one("((phase==51 || phase==52) && a->service==0x33)) ||",
    """((phase==51 || phase==52) && a->service==0x33) ||
          (phase==52 && a->service==0x9e) || (phase==53 && a->service==0x15) ||
          (phase>=54 && phase<=56 && a->service==0x9b)) ||""")
anchor = "           a->service==0x33?(ULONG_PTR)NtOpenFile:"
one(anchor, """           a->service==0x9e?(ULONG_PTR)NtInitializeNlsFiles:
           a->service==0x15?(ULONG_PTR)NtQueryDefaultLocale:
           a->service==0x9b?(ULONG_PTR)NtGetNlsSectionPtr:
""" + anchor)
anchor = "    if((phase==51 || phase==52) && a->service==0x33)\n"
one(anchor, """    if(phase==52 && a->service==0x9e)
    {
        pf332a_after_manifest(1,a->service);
        return pf332a_init(a,host_x18);
    }
    if(phase==53 && a->service==0x15) return pf332a_query(a,host_x18);
    if(phase>=54 && phase<=56 && a->service==0x9b) return pf333a_section(a,host_x18);
""" + anchor)

# Only NtGetNlsSectionPtr may enter phases 54..56. Phase 57 and every
# other service stop at the original boundary. Preserve the guest flags.
one(asm("sub w10,w10,#52", "cbnz w10,55f", "sub x10,x8,#0x33"),
    asm("sub w10,w10,#54", "tbnz w10,#31,53f", "sub w10,w10,#3", "tbz w10,#31,98f",
        "sub x10,x8,#0x9b", "cbz x10,97f", "b 98f",
        "53:", "adrp x10,pf292a_armed", "ldr w10,[x10,:lo12:pf292a_armed]",
        "sub w10,w10,#53", "cbnz w10,54f", "sub x10,x8,#0x15", "cbz x10,97f", "b 98f",
        "54:", "adrp x10,pf292a_armed", "ldr w10,[x10,:lo12:pf292a_armed]",
        "sub w10,w10,#52", "cbnz w10,55f", "sub x10,x8,#0x9e", "cbz x10,97f",
        "sub x10,x8,#0x33"))
target.write_text(s)
print("PF332A_SOURCE_READY bounded locale initialization and default locale query")
print("PF333A_SOURCE_READY fixed case, ANSI and OEM section checks")
