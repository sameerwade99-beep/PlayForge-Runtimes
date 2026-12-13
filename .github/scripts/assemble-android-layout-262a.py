#!/usr/bin/env python3
"""Assemble a split, offline, unexecuted Android runtime candidate.
Never install or execute an ELF or PE, or change Android policy.
"""
import hashlib, json, pathlib, re, shutil, struct, subprocess, sys, tarfile, zipfile
original, native_archive, inventory_file, candidate, out = map(pathlib.Path, sys.argv[1:])
out.mkdir(parents=True, exist_ok=False)
native=out/"native-apk-candidates"
native.mkdir()
report=out/"report"
report.mkdir()
def digest(b): return hashlib.sha256(b).hexdigest()
def valid(n):
    return bool(n) and not n.startswith("/") and "\\" not in n and all(x not in ("",".","..") for x in n.split("/"))
def norm(n): return n.removeprefix("./").rstrip("/")
inventory=json.loads(inventory_file.read_text())
assert len(inventory)==28
original_elf={r["path"]:r for r in inventory}
assert len(original_elf)==28 and all(valid(n) for n in original_elf)
replacement={
    "wine":"libplayforge_wine260.so",
    "ntdll.so":"libplayforge_ntdll260.so",
    "wineserver":"libplayforge_wineserver260.so"
}
# The earlier candidate has an unusually large preloader. Do not ship it
# until its necessity, layout and provenance have been independently reviewed.
exclude={"wine-preloader":"Unreviewed 2,099,287,400-byte preloader; necessity and APK compatibility unresolved."}
rows=[]
seen=set()
with tarfile.open(native_archive,"r|gz") as tf:
    for m in tf:
        name=norm(m.name)
        if name not in original_elf: continue
        assert name not in seen and m.isfile() and not m.islnk()
        seen.add(name)
        pin=original_elf[name]
        assert m.size==pin["bytes"]
        leaf=pathlib.PurePosixPath(name).name
        if leaf in exclude or leaf in replacement: continue
        assert 0<m.size<=64*1024*1024
        b=tf.extractfile(m).read(m.size+1)
        assert len(b)==m.size and digest(b)==pin["sha256"],name
        dest=native/("libplayforge_wine262_"+leaf)
        assert not dest.exists()
        dest.write_bytes(b)
        rows.append(dict(original=name,apk_candidate=dest.name,bytes=len(b),sha256=digest(b),origin="original-ARM64-Bionic"))
assert seen==set(original_elf)
cm=json.loads((candidate/"manifest.json").read_text())
assert cm["source"]=="db11d0fe6a169c457e23d007e20404643d067aa8"
crows={r["path"]:r for r in cm["files"]}
for leaf,filename in replacement.items():
    key="native/"+filename
    b=(candidate/key).read_bytes()
    pin=crows[key]
    assert len(b)==pin["bytes"] and digest(b)==pin["sha256"]
    dest=native/filename
    dest.write_bytes(b)
    src=next(n for n in original_elf if pathlib.PurePosixPath(n).name==leaf)
    rows.append(dict(original=src,apk_candidate=filename,bytes=len(b),sha256=digest(b),origin="260A"))
assert len(rows)==27 and len({r["apk_candidate"] for r in rows})==27
for row in rows:
    p=native/row["apk_candidate"]
    # Files in this research bundle remain inert; not an Android executable directory.
    p.chmod(0o600)
    elf=subprocess.check_output(["readelf","-W","-h","-l","-d",str(p)],text=True)
    assert "AArch64" in elf and "TEXTREL" not in elf,row["original"]
    assert "libc.so.6" not in elf and "ld-linux-aarch64.so.1" not in elf,row["original"]
    row["needed"]=re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",elf)
    row["runpath"]=re.findall(r"\((?:RPATH|RUNPATH)\).*?\[([^\]]+)\]",elf)
    row["stack"]=[x.strip() for x in elf.splitlines() if "GNU_STACK" in x]
    (report/(p.name+".elf.txt")).write_text(elf)
    if pathlib.PurePosixPath(row["original"]).name in ("wine","wineserver"):
        assert "/system/bin/linker64" in elf
    print("PF262A_NATIVE",p.name,row["bytes"],row["sha256"],",".join(row["needed"]))
pe_names={"ntdll.dll","kernelbase.dll","kernel32.dll","wineboot.exe","cmd.exe"}
pe_manifest=[]
total=0
with zipfile.ZipFile(original) as z, zipfile.ZipFile(out/"arm64-windows-data262.zip","w",compression=zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=True) as dst:
    orig_rows=[json.loads(x) for x in z.read("manifest.jsonl").decode().splitlines()]
    assert len(orig_rows)==841 and len({r["path"].casefold() for r in orig_rows})==841
    assert set(z.namelist())=={r["path"] for r in orig_rows}|{"manifest.jsonl","README.txt"}
    for row in orig_rows:
        n=row["path"]
        assert valid(n) and 0<=row["bytes"]<=512*1024*1024
        b=z.read(n)
        assert len(b)==row["bytes"] and digest(b)==row["sha256"]
        total+=len(b)
        leaf=pathlib.PurePosixPath(n).name
        origin="original"
        if n.startswith("aarch64-windows/") and leaf in pe_names:
            key="arm64-pe/"+leaf
            b=(candidate/key).read_bytes()
            assert len(b)==crows[key]["bytes"] and digest(b)==crows[key]["sha256"]
            origin="260A"
        assert not b.startswith(b"\x7fELF"),n
        if n.startswith("aarch64-windows/"):
            assert b[:2]==b"MZ"
            off=struct.unpack_from("<I",b,60)[0]
            assert b[off:off+4]==b"PE\0\0" and struct.unpack_from("<H",b,off+4)[0]==0xaa64
        info=zipfile.ZipInfo(n)
        info.create_system=3
        info.external_attr=0o100600<<16
        info.compress_type=zipfile.ZIP_DEFLATED
        dst.writestr(info,b)
        pe_manifest.append(dict(path=n,bytes=len(b),sha256=digest(b),origin=origin))
    assert total==1052255674
    assert sum(r["path"].startswith("aarch64-windows/") for r in pe_manifest)==754
    assert sum(r["origin"]=="260A" for r in pe_manifest)==5
    paths={r["path"] for r in pe_manifest}
    assert {"aarch64-windows/ntdll.dll","aarch64-windows/apisetschema.dll","share/wine/wine.inf"}<=paths
    dst.writestr("manifest.jsonl","".join(json.dumps(r,sort_keys=True)+"\n" for r in pe_manifest))
    dst.writestr("README.txt","Inert reviewed Windows data only. No ELF payload. No execution or installation authorized by this bundle.\n")
with zipfile.ZipFile(out/"arm64-windows-data262.zip") as z:
    assert z.testzip() is None
    for r in pe_manifest:
        assert digest(z.read(r["path"]))==r["sha256"]
# Native files must ultimately be installed by the signed APK. Data files may
# only be staged in app-private data storage and hash-checked before use.
summary={"scope":"Split package preparation, not a working Wine runtime, not APK installation or PE execution.",
         "native_candidates":sorted(rows,key=lambda x:x["apk_candidate"]),
         "native_count":len(rows),"data_count":len(pe_manifest),"pe_count":754,
         "replaced_pe":5,"excluded":exclude,
         "required_path_contract":{
             "native":"applicationInfo.nativeLibraryDir (signed APK, native ELF only)",
             "windows_data":"app-private verified data root/aarch64-windows (PE only)",
             "wine_data":"app-private verified data root/share/wine",
             "loader_path":"requires reviewed Android packaging adaptation in init_paths",
             "apisetschema_path":"requires explicit PE data-root resolution",
             "wineserver_path":"requires reviewed installed native name resolution",
             "unix_companion_path":"requires reviewed native library name resolution, no loading from data root"
         },
         "unresolved":["native preloader requirement and size","Android loader lookup and native companion name integration","dynamic linker namespace and device library resolution","existing app WineBoot security hold","ARM64 Wine does not translate AMD64"]}
(out/"layout.json").write_text(json.dumps(summary,indent=2)+"\n")
(report/"data-manifest.jsonl").write_text("".join(json.dumps(r,sort_keys=True)+"\n" for r in pe_manifest))
for name in ("COPYING.LIB","260a-complete.patch","wine-source-commit.txt","manifest.json"):
    shutil.copyfile(candidate/name,out/name)
(out/"SCOPE.txt").write_text("Research artifact only. No execution, no device changes, no complete Wine runtime. Preloader omitted deliberately. Prior source and build provenance: Wine 11.0 db11d0fe6a169c457e23d007e20404643d067aa8; original run 47515754827; patched run 49160759398.\n")
print("PF262A_NATIVE_PACKAGE_CANDIDATES=27")
print("PF262A_DATA_FILES=841")
print("PF262A_PE_FILES=754")
print("PF262A_REPLACED_PE=5")
print("PF262A_PRELOADER_EXCLUDED_UNREVIEWED")
print("PF262A_SPLIT_LAYOUT_PREPARED")
