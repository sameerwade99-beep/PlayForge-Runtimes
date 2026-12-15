#!/usr/bin/env python3
"""Extend the isolated ARM64 diagnostic only in the second, fresh prefix."""
from pathlib import Path
import sys

root = Path(sys.argv[1]) / "dlls/ntdll"
path = root / "unix/signal_arm64.c"
s = path.read_text()
loader = (root / "loader.c").read_text()
assert "status = perform_relocations( *module, nt, map_size )" in loader
assert "NtMapViewOfSection( mapping, NtCurrentProcess(), &module, 0, 0, NULL, &len," in loader
for service, name in [(0x28, "NtMapViewOfSection"), (0x50, "NtProtectVirtualMemory")]:
    assert f"a->service=={service:#x}?(ULONG_PTR){name}:" in s
    assert f"-syscall={service:#06x} {name}(" in (root / "ntdll.spec").read_text()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected one {old!r}")
    return text.replace(old, new)


def one(old, new):
    global s
    s = replace_once(s, old, new)


def function(signature):
    start = s.index("static " + signature + "(")
    return s[start:s.index("\n}\n", start)+3]


# The established metadata checks must run before either releasing the
# section (334A) or returning its mapping (335A). Keep both terminal checks.
finish = function("void pf334a_finish")
before, cleanup = finish.split("    /* We will not return to PE or execute the map request. */")
before = before.replace("pf334a_finish(", "pf334a_validate(").replace("    NTSTATUS status;\n", "")
one(finish, before + """}

static void pf334a_finish(unsigned int kind, ULONG_PTR service)
{
    SECTION_IMAGE_INFORMATION image;
    SIZE_T len=0;
    NTSTATUS status;
    pf334a_validate(kind,service);""" + cleanup)
one("    pf292a_armed=62;", """    {
        const char *test=getenv("PF335A_SHELL32_MAP");
        pf292a_armed=test && !strcmp(test,"1") ? 63 : 62;
    }""")

# Specialize the device-tested kernelbase handlers without sharing their
# state. In particular the shell32 pass cannot update the kernel32 ledger.
mapped = function("NTSTATUS pf324a_map_kernelbase")
for old, new in [
    ("pf324a_map_kernelbase", "pf335a_map"),
    ("pf324a_kernelbase_section", "pf334a_section"),
    ("pf324a_close_done", "pf334a_close_done"),
    ("pf324a_kernelbase_base", "pf335a_base"),
    ("pf324a_kernelbase_size", "pf335a_size"),
    ("pf324a_map_done", "pf335a_map_done"),
    ("PF324A", "PF335A"),
    ("pf292a_armed=45;", "pf292a_armed=64;"),
    ("dos.e_lfanew<0", "dos.e_lfanew!=0x78"),
]:
    assert old in mapped
    mapped = mapped.replace(old, new)
mapped = replace_once(mapped, "    memcpy((void *)a->a[2],&base,sizeof(base));",
                      "    pf335b_query_base(base,status);\n    pf335a_check_image(base,size);\n"
                      "    memcpy((void *)a->a[2],&base,sizeof(base));")

signatures = ["BOOL pf325a_query_range", "BOOL pf325a_owned", "void pf325a_snapshot_relocations",
              "void pf325a_verify_relocations", "NTSTATUS pf325a_protect", "NTSTATUS pf325a_restore",
              "void pf325a_final_ledger"]
batch = "\n".join(map(function, signatures))
batch = replace_once(batch, """    pf321a_old[0]=old;
    pf321a_begin[0]=begin;
    pf321a_end[0]=end;
    pf320a_total=nt.FileHeader.NumberOfSections;
""", "")
# This DLL's timestamp differs from every existing image, so the PE loader
# skips NtAreMappedFilesTheSame. No comparison is synthesized or accepted.
batch = replace_once(batch, "!pf325a_compare_count", "pf335a_size!=0xbe0000")
for old, new in [
    ("pf324a_kernelbase_base", "pf335a_base"), ("pf324a_map_done", "pf335a_map_done"),
    ("PF325A", "PF335A"), ("pf325a_", "pf335a_"),
    ("0x3e0000", "0xbe0000"), ("0x83c4c", "0x8551c"), ("dos.e_lfanew<0", "dos.e_lfanew!=0x78"),
    ("pf335a_total>32", "pf335a_total!=12"), ("pf335a_write_count>=32", "pf335a_write_count>=12"),
    ("pf335a_reloc_count>=4096", "pf335a_reloc_count>=ARRAY_SIZE(pf335a_reloc)"),
    ("if(!pf335a_reloc_count)", "if(pf335a_reloc_count!=ARRAY_SIZE(pf335a_reloc))"),
    ("pf292a_armed=47;", "pf292a_armed=64;"), ("pf292a_armed=48;", "pf292a_armed=65;"),
    ("pf335a_total?49:48;", "pf335a_total?66:65;"),
    ("FIXED_KERNELBASE_RELOCATION_RESTORE_OK", "SHELL32_RELOCATION_RESTORE_OK"),
]:
    assert old in batch, old
    batch = batch.replace(old, new)
batch = replace_once(batch, "if(!pf335a_owned(target,sizeof(before)) ||",
                     "if(target<image+0x90000 || target>image+0xe0000-sizeof(before) ||\n"
                     "               !pf335a_owned(target,sizeof(before)) ||")
assert not any(x in mapped+batch for x in ("pf324a_", "pf325a_", "pf321a_", "pf320a_", "kernelbase"))
batch = replace_once(batch, "pf335a_snapshot_relocations(); pf292a_armed=65;",
                     "pf335a_snapshot_relocations(); pf335b_check_fixups(); pf292a_armed=65;")
code = Path(__file__).with_name("loader-shell32-335a.c").read_text()
code = replace_once(code, "/* PF335A_HANDLERS */", mapped + "\n" + batch)
anchor = "static NTSTATUS __attribute__((used,noinline)) pf293a_first_service("
one(anchor, code + "\n" + anchor)
one("phase>62", "phase>65")
one("pf292a_armed>62", "pf292a_armed>66")
one("(phase==61 && a->service==0x0f)) ||", """(phase==61 && a->service==0x0f) ||
          (phase==63 && a->service==0x28) ||
          ((phase==64 || phase==65) && a->service==0x50)) ||""")
anchor = "    if(phase==57 && a->service==0x33)\n"
one(anchor, r'''    if(phase==63 && a->service==0x28)
    {
        ULONG_PTR ntdll=(ULONG_PTR)pf292a_ntdll_base;
        pf334a_validate(1,a->service);
        if(a->caller!=ntdll+0x408fc || a->lr!=ntdll+0x640c4 ||
           a->a[2]!=a->sp+160 || a->arg6!=a->sp+224) pf335a_fail("map-site");
        fprintf(stderr,"PF335A_NATIVE_MAP_SITE_AND_SERVICE_OK\n");
        return pf335a_map(a,host_x18);
    }
    if((phase==64 || phase==65) && a->service==0x50)
    {
        pf335a_site(a,phase==65);
        if(phase==64) return pf335a_protect(a,host_x18);
        if(!pf335a_restore_count) pf335a_verify_relocations();
        return pf335a_restore(a,host_x18);
    }
''' + anchor)
anchor = "    if(pf334a_open_done) pf334a_finish(kind,service);"
one(anchor, "    if(pf335a_map_done) pf335a_finish(kind,service);\n" + anchor)


def asm(*lines):
    return "".join('    "' + line + r'\n\t" ' + '\\\n' for line in lines)


# Phase 62 remains a mandatory stop for the original 334A test. Stop
# unconditionally in phase 66. Leave NZCV and the existing gate untouched.
anchor = asm("sub w10,w10,#57", "cbnz w10,52f")
dispatch = ""
for phase, service, label in [(63, 0x28, 47), (64, 0x50, 46), (65, 0x50, 45)]:
    dispatch += asm(f"sub w10,w10,#{phase}", f"cbnz w10,{label}f",
                    f"sub x10,x8,#{service:#x}", "cbz x10,97f", "b 98f",
                    f"{label}:", "adrp x10,pf292a_armed", "ldr w10,[x10,:lo12:pf292a_armed]")
one(anchor, dispatch + anchor)
path.write_text(s)
print("PF335A_SOURCE_READY pinned shell32 map, 12 sections and 2140 DIR64 readbacks")
