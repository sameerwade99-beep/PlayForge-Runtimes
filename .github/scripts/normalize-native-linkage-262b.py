#!/usr/bin/env python3
"""Offline ELF linkage normalization for the 262A research bundle.
No ELF execution, installation, namespace modifications or Android policy changes.
"""
import hashlib,json,pathlib,re,shutil,subprocess,sys
src,dst=map(pathlib.Path,sys.argv[1:])
dst.mkdir(parents=True,exist_ok=False)
out=dst/"native-apk-candidates"
out.mkdir()
reports=dst/"report"
reports.mkdir()
layout=json.loads((src/"layout.json").read_text())
rows=layout["native_candidates"]
assert len(rows)==27
assert layout["data_count"]==841 and layout["pe_count"]==754
def call(*args):
    return subprocess.check_output(args,text=True)
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def leaf(r):
    return pathlib.PurePosixPath(r["original"]).name
mapping={leaf(r):r["apk_candidate"] for r in rows}
assert len(mapping)==27 and len(set(mapping.values()))==27
assert mapping["ntdll.so"]=="libplayforge_ntdll260.so"
assert mapping["win32u.so"]=="libplayforge_wine262_win32u.so"
assert mapping["wine"]=="libplayforge_wine260.so"
system={"libc.so","libdl.so","libm.so","liblog.so","libandroid.so","libz.so"}
executables={"wine","wineserver"}
def needed(p):
    return call("patchelf","--print-needed",str(p)).splitlines()
def check_elf(p):
    elf=call("readelf","-W","-h","-l","-d",str(p))
    assert "AArch64" in elf and "TEXTREL" not in elf,str(p)
    assert "libc.so.6" not in elf and "ld-linux-aarch64.so.1" not in elf
    loads=[]
    for line in elf.splitlines():
        fields=line.split()
        if fields and fields[0]=="LOAD":
            flags="".join(fields[6:-1])
            assert not ("W" in flags and "E" in flags),(p,line)
            off,va=int(fields[1],16),int(fields[2],16)
            alignment=int(fields[-1],16)
            assert alignment>=4096 and (off-va)%alignment==0,(p,line)
            loads.append({"flags":flags,"align":alignment})
        if fields and fields[0]=="GNU_STACK":
            assert "E" not in "".join(fields[6:-1]),(p,line)
    assert loads
    return elf,loads
def symbol_signature(p):
    result=[]
    for line in call("readelf","-W","--dyn-syms",str(p)).splitlines():
        f=line.split(maxsplit=7)
        if len(f)==8 and f[0].endswith(":") and f[0][:-1].isdigit():
            # Compare symbol names, type, binding and visibility; section
            # indices can legitimately move when the dynamic table is resized.
            name=re.sub(r" \(\d+\)$","",f[7])
            result.append((f[3],f[4],f[5],f[6]=="UND",name))
    return sorted(result)
result=[]
for row in rows:
    old=src/"native-apk-candidates"/row["apk_candidate"]
    p=out/row["apk_candidate"]
    assert old.is_file() and old.stat().st_size==row["bytes"] and sha(old)==row["sha256"]
    before,before_loads=check_elf(old)
    deps=needed(old)
    assert sorted(deps)==sorted(row["needed"])
    shutil.copyfile(old,p)
    lib=leaf(row) not in executables
    args=[]
    for n in deps:
        if n in mapping:
            args.extend(["--replace-needed",n,mapping[n]])
        else:
            assert n in system,(old.name,"unreviewed system dependency",n)
    if lib:
        assert leaf(row).endswith(".so")
        args.extend(["--set-soname",p.name])
    # Preserve the strictest original PT_LOAD alignment during metadata growth.
    page_size=max(x["align"] for x in before_loads)
    assert page_size>=4096 and page_size & (page_size-1)==0
    print("PF262B2_PATCH_PAGE_SIZE",p.name,page_size,flush=True)
    if args:
        subprocess.run(["patchelf","--page-size",str(page_size),*args,str(p)],check=True)
    (reports/(p.name+".before.txt")).write_text(before)
    (reports/(p.name+".after.txt")).write_text(call("readelf","-W","-h","-l","-d",str(p)))
    after,after_loads=check_elf(p)
    expected=[mapping.get(n,n) for n in deps]
    assert sorted(needed(p))==sorted(expected),p.name
    assert symbol_signature(old)==symbol_signature(p),p.name
    if lib:
        assert call("patchelf","--print-soname",str(p)).strip()==p.name
    else:
        assert "/system/bin/linker64" in after
        assert sha(p)==sha(old),"Unexpected loader/server mutation"
    assert min(x["align"] for x in after_loads)>=min(x["align"] for x in before_loads),p.name
    assert max(x["align"] for x in after_loads)>=page_size,p.name
    p.chmod(0o600)
    (reports/(p.name+".before.txt")).write_text(before)
    (reports/(p.name+".after.txt")).write_text(after)
    result.append(dict(original=row["original"],file=p.name,old_sha256=sha(old),sha256=sha(p),bytes=p.stat().st_size,
                       old_needed=deps,needed=expected,soname=p.name if lib else None,
                       load_segments=after_loads,origin=row["origin"]))
    print("PF262B_LINKAGE",p.name,",".join(deps),"->",",".join(expected),sha(p))
all_names={r["file"] for r in result if r["soname"]}
assert all(n in system or n in all_names for r in result for n in r["needed"])
assert all(n not in ("ntdll.so","win32u.so") for r in result for n in r["needed"])
assert len(result)==27
shutil.copyfile(src/"arm64-windows-data262.zip",dst/"arm64-windows-data262.zip")
assert sha(src/"arm64-windows-data262.zip")==sha(dst/"arm64-windows-data262.zip")
for name in ("COPYING.LIB","260a-complete.patch","wine-source-commit.txt","manifest.json","layout.json"):
    shutil.copyfile(src/name,dst/name)
summary={"scope":"Offline DT_NEEDED and DT_SONAME rewrite only; does not establish Android dynamic linker, Wine runtime or GPU compatibility.",
         "native_count":len(result),"native":result,"name_map":mapping,"system_dependencies":sorted({n for r in result for n in r["needed"] if n in system}),
         "data_sha256":sha(dst/"arm64-windows-data262.zip"),
         "unresolved":["Wine internal loader paths to PE and data root","Wine builtin companion dlopen names","WineServer runtime path and socket lifecycle","Android linker namespace and actual dynamic symbol resolution","preloader requirement","existing WineBoot security gate","AMD64 translation on Android"]}
(dst/"linkage.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
(dst/"SCOPE.txt").write_text("Research files only. No APK, no PE or ELF execution. Original device app and security settings untouched. Binary dynamic metadata was rewritten; the original compiler build ID may not describe the resulting file. SHA256 is authoritative for these artifacts.\n")
print("PF262B_NATIVE_FILES=27")
print("PF262B_UNRESOLVED_STATIC_NEEDED=0")
print("PF262B_SYMBOL_SIGNATURES_UNCHANGED")
print("PF262B_NO_WRITABLE_EXECUTABLE_LOAD_SEGMENTS")
print("PF262B_STATIC_LINKAGE_COMPLETE")
