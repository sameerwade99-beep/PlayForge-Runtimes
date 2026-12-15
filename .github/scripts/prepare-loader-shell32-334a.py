#!/usr/bin/env python3
"""Allow one pinned CMD import through open, file ID, image metadata and file close."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
target = root / "dlls/ntdll/unix/signal_arm64.c"
s = target.read_text()
loader = (root / "dlls/ntdll/loader.c").read_text()
assert "status = fixup_imports( wm, NULL );" in loader
assert "if ((*pwm = find_fileid_module( id )))" in loader


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected one occurrence of {old!r}")
    return text.replace(old, new)


def one(old, new):
    global s
    s = replace_once(s, old, new)


# Keep the device-tested kernel32 handlers intact. Give the new import its
# own state, sizes and phases, with no fallback to a prior module's handles.
names = {
    "pf312a_kernel32_file": "pf334a_file",
    "pf314a_kernel32_section": "pf334a_section",
    "pf312a_done": "pf334a_open_done",
    "pf313a_done": "pf334a_id_done",
    "pf314a_done": "pf334a_section_done",
    "pf315a_query_done": "pf334a_query_done",
    "pf315a_close_done": "pf334a_close_done",
}


def handler(source, name, next_phase):
    start = s.index("static NTSTATUS " + source + "(")
    end = s.index("\n}\n", start) + 3
    body = s[start:end].replace(source, name).replace(source.split("_")[0].upper(), "PF334A")
    for old, new in names.items():
        body = body.replace(old, new)
    body = body.replace("2162688", "12976128")
    body = replace_once(body, f"pf292a_armed={next_phase-30};", f"pf292a_armed={next_phase};")
    if source.startswith("pf312a_"):
        body = replace_once(body, "!pf311a_done", "pf333a_count!=3")
        body = replace_once(body, "kernel32.dll", "shell32.dll")
        body = replace_once(body, "EXACT_KERNEL32_READONLY_PATH_OK", "EXACT_SHELL32_READONLY_PATH_OK")
        body = replace_once(body, "    pf334a_file=handle;",
                            "    pf334a_verify_private_file(handle);\n    pf334a_file=handle;")
    if source.startswith("pf313a_"):
        body = replace_once(body, "if((ULONG)stack_args[1]!=sizeof(fid)",
                            "if(out!=a->sp+32 || (ULONG)stack_args[1]!=sizeof(fid)")
    if source.startswith("pf314a_"):
        body = replace_once(body, "!image.ImageContainsCode)",
                            "!image.ImageContainsCode || image.ImageFileSize!=12976128)")
    assert not any(old in body for old in names)
    assert "kernel32" not in body.lower() and "2162688" not in body
    return body


code = r'''static HANDLE pf334a_file,pf334a_section;
static BOOL pf334a_open_done,pf334a_id_done,pf334a_section_done,pf334a_query_done,pf334a_close_done;
static ULONG_PTR pf334a_sp;

static void __attribute__((noreturn)) pf334a_fail(const char *reason)
{
    fprintf(stderr,"PF334A_FAILED reason=%s\n",reason);
    _exit(1);
}

/* Compare the server handle with the private, SHA-256-checked copy. */
static void pf334a_verify_private_file(HANDLE handle)
{
    const char *prefix=getenv("WINEPREFIX");
    char path[4096];
    struct stat staged,opened;
    int n,fd,needs_close;
    if(!prefix || prefix[0]!='/') pf334a_fail("prefix");
    n=snprintf(path,sizeof(path),"%s/drive_c/windows/system32/shell32.dll",prefix);
    if(n<0 || (SIZE_T)n>=sizeof(path) || lstat(path,&staged) || !S_ISREG(staged.st_mode) ||
       staged.st_uid!=getuid() || (staged.st_mode&0222) || staged.st_size!=12976128)
        pf334a_fail("private-file");
    if(server_get_unix_fd(handle,0,&fd,&needs_close,NULL,NULL)) pf334a_fail("file-descriptor");
    n=fstat(fd,&opened);
    if(needs_close) close(fd);
    if(n || opened.st_dev!=staged.st_dev || opened.st_ino!=staged.st_ino ||
       opened.st_size!=staged.st_size) pf334a_fail("private-identity");
    fprintf(stderr,"PF334A_PRIVATE_SHELL32_IDENTITY_OK\n");
}

'''
# The five services correspond to the successful open_dll_file path.
steps = [
    (57, 0x33, "pf312a_open_kernel32", "pf334a_open"),
    (58, 0x39, "pf313a_query_object_id", "pf334a_file_id"),
    (59, 0x4a, "pf314a_create_section", "pf334a_create"),
    (60, 0x51, "pf315a_query_section", "pf334a_query"),
    (61, 0x0f, "pf315a_close_file", "pf334a_close"),
]
for phase, service, source, name in steps:
    code += handler(source, name, phase+1) + "\n"

code += r'''static void pf334a_finish(unsigned int kind, ULONG_PTR service)
{
    SECTION_IMAGE_INFORMATION image;
    SIZE_T len=0;
    NTSTATUS status;
    fprintf(stderr,"PF334A_NATIVE_FRONTIER kind=%u service=%lx\n",kind,(unsigned long)service);
    if(kind!=1 || service!=0x28 || !pf334a_open_done || !pf334a_id_done ||
       !pf334a_section_done || !pf334a_query_done || !pf334a_close_done ||
       pf334a_file || !pf334a_section) pf334a_fail("incomplete");
    if(NtQuerySection(pf334a_section,SectionImageInformation,&image,sizeof(image),&len) ||
       len!=sizeof(image) || image.Machine!=IMAGE_FILE_MACHINE_ARM64 ||
       image.ImageFileSize!=12976128 || !(image.ImageCharacteristics&IMAGE_FILE_DLL))
        pf334a_fail("section-identity");
    /* We will not return to PE or execute the map request. */
    if(NtClose(pf334a_section)) pf334a_fail("section-close");
    status=NtQuerySection(pf334a_section,SectionImageInformation,&image,sizeof(image),&len);
    if(status!=STATUS_INVALID_HANDLE) pf334a_fail("section-still-open");
    pf334a_section=NULL;
    fprintf(stderr,"PF334A_SECTION_RELEASED_BEFORE_MAP_OK\n");
    pf333a_peb();
    pf332a_check_cache();
    pf330a_verify_all_iats();
    fprintf(stderr,"PF334A_FIXED_SHELL32_METADATA_OK\n");
    pf295a_stop("shell32-before-map");
}

'''
one('    pf295a_stop("nls-next-boundary");', '')
one("    if(pf332a_mapping) pf333a_finish(kind,service);", '''    if(pf334a_open_done) pf334a_finish(kind,service);
    if(pf332a_mapping)
    {
        pf333a_finish(kind,service);
        pf295a_stop("nls-next-boundary");
    }''')
anchor = "static NTSTATUS __attribute__((used,noinline)) pf293a_first_service("
one(anchor, code + anchor)
one("phase>57", "phase>62")
one("pf292a_armed>57", "pf292a_armed>62")
anchor = "(phase>=54 && phase<=56 && a->service==0x9b)"
conditions = [f"(phase=={phase} && a->service=={service:#04x})" for phase, service, _, _ in steps]
one(anchor + ") ||", " ||\n          ".join([anchor] + conditions) + ") ||")
for service, symbol in [(0x33,"NtOpenFile"), (0x39,"NtFsControlFile"), (0x4a,"NtCreateSection"),
                        (0x51,"NtQuerySection"), (0x0f,"NtClose")]:
    assert f"a->service=={service:#04x}?(ULONG_PTR){symbol}:" in s

# 0x46804 and 0x46860 are the two return sites inside open_dll_file
# in the pinned ARM64 ntdll.dll. The guest IO_STATUS_BLOCK is at SP+104.
anchor = "    if(phase==52 && a->service==0x9e)\n"
one(anchor, r'''    if(phase==57 && a->service==0x33)
    {
        pf333a_finish(1,a->service);
        fprintf(stderr,"PF334A_OPEN_SITE rva=%lx\n",(unsigned long)(a->caller-(ULONG_PTR)pf292a_ntdll_base));
        if(a->caller!=(ULONG_PTR)pf292a_ntdll_base+0x46804 ||
           a->lr!=(ULONG_PTR)pf292a_ntdll_base+0x64224 || a->a[3]!=a->sp+104)
            pf334a_fail("open-site");
        pf334a_sp=a->sp;
        return pf334a_open(a,host_x18);
    }
    if(phase==58 && a->service==0x39)
    {
        if(a->caller!=(ULONG_PTR)pf292a_ntdll_base+0x46860 ||
           a->lr!=(ULONG_PTR)pf292a_ntdll_base+0x642e4 ||
           a->sp!=pf334a_sp || a->a[4]!=a->sp+104) pf334a_fail("object-id-site");
        return pf334a_file_id(a,host_x18);
    }
    if(phase==59 && a->service==0x4a) return pf334a_create(a,host_x18);
    if(phase==60 && a->service==0x51) return pf334a_query(a,host_x18);
    if(phase==61 && a->service==0x0f) return pf334a_close(a,host_x18);
''' + anchor)


def asm(lines):
    return "".join('    "' + line + r'\n\t" ' + '\\\n' for line in lines)


# One exact service per phase. Phase 62 always takes the existing stop path.
instructions = []
for phase, service, _, _ in steps:
    label = 109-phase
    instructions.extend([f"sub w10,w10,#{phase}", f"cbnz w10,{label}f",
                         f"sub x10,x8,#{hex(service)}", "cbz x10,97f", "b 98f",
                         f"{label}:", "adrp x10,pf292a_armed", "ldr w10,[x10,:lo12:pf292a_armed]"])
anchor = asm(["sub w10,w10,#54", "tbnz w10,#31,53f"])
one(anchor, asm(instructions) + anchor)
target.write_text(s)
print("PF334A_SOURCE_READY bounded shell32 metadata checks")
