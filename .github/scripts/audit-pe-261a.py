#!/usr/bin/env python3
"""Read-only PE compatibility audit; no execution, extraction or policy changes."""
import collections
import hashlib
import json
import pathlib
import sys
import zipfile
import pefile

archive, candidate, report = map(pathlib.Path, sys.argv[1:])
report.mkdir(parents=True, exist_ok=True)
PAGE=4096
CORE={"ntdll.dll","kernelbase.dll","kernel32.dll","wineboot.exe","cmd.exe"}
PINS={
"ntdll.dll":"053e83e87a22e76c9f892f9cd8017c167868a8fba7d6d1829471d4555570745f",
"kernelbase.dll":"67c4b9a5e19e71393c8d073d6cb77e272e8edd999e67e6edbb6c8c40f857a62f",
"kernel32.dll":"da0ddf2b8dcc002ebe610c2249be960b96f70db8dcf975a199d0396d4c02b6c9",
"wineboot.exe":"9b7be3efe028c4b54d13f3d67dd62b2ef4ab78c37ccccf989bd7f7f0a6897ea1",
"cmd.exe":"2a33b912bff147d128e65393266d36504dd2a8f2576c9071fa862b65a32d9160"}
def sha(b): return hashlib.sha256(b).hexdigest()
def align(n,a): return (n+a-1)&~(a-1)
def valid_name(n):
    p=pathlib.PurePosixPath(n)
    return bool(n) and not n.startswith("/") and "\\" not in n and all(x not in ("",".","..") for x in n.split("/")) and not p.is_absolute()
def inspect(name,b,origin):
    reasons=[]
    sections=[]
    imports=[]
    delayed=[]
    row=dict(name=name,origin=origin,sha256=sha(b),bytes=len(b))
    try:
        pe=pefile.PE(data=b,fast_load=True)
        h=pe.OPTIONAL_HEADER
        if pe.FILE_HEADER.Machine != 0xaa64: reasons.append("MACHINE_NOT_ARM64")
        if h.Magic != 0x20b: reasons.append("NOT_PE32_PLUS")
        sa,fa,im,hs=map(int,(h.SectionAlignment,h.FileAlignment,h.SizeOfImage,h.SizeOfHeaders))
        row.update(machine=hex(pe.FILE_HEADER.Machine),section_alignment=sa,file_alignment=fa,image_size=im,headers_size=hs)
        if sa<PAGE or sa&(PAGE-1): reasons.append("FLAT_OR_NON_PAGE_ALIGNED_IMAGE")
        if not sa or sa&(sa-1): reasons.append("INVALID_SECTION_ALIGNMENT")
        if not fa or fa&(fa-1): reasons.append("INVALID_FILE_ALIGNMENT")
        if not hs or hs>len(b) or hs>im: reasons.append("HEADER_OUT_OF_BOUNDS")
        if not im or im>2**31: reasons.append("IMAGE_SIZE_OUTSIDE_AUDIT_SCOPE")
        if not h.DllCharacteristics&0x100: reasons.append("NX_COMPAT_ABSENT")
        if not h.DllCharacteristics&0x40: reasons.append("DYNAMIC_BASE_ABSENT")
        a=max(PAGE,sa)
        if a&(a-1): a=PAGE
        ranges=[]
        for sec in pe.sections:
            sn=sec.Name.rstrip(b"\0").decode("ascii","replace")
            va,vs,rs,off,flags=map(int,(sec.VirtualAddress,sec.Misc_VirtualSize,sec.SizeOfRawData,sec.PointerToRawData,sec.Characteristics))
            w=bool(flags&0x80000000)
            x=bool(flags&0x20000000)
            shared=bool(flags&0x10000000)
            local=[]
            if w and x: local.append("WRITE_EXECUTE_SECTION")
            if w and shared: local.append("SHARED_WRITABLE_SECTION")
            if va%PAGE: local.append("UNALIGNED_SECTION_RVA")
            mapped=align(vs or rs,a)
            end=va+align((va%a)+mapped,a)
            if va>im or end>align(im,a): local.append("IMAGE_RANGE_OUT_OF_BOUNDS")
            if off and rs:
                begin=off&~511
                read_size=min(align((off%512)+rs,512),mapped)
                if off>=len(b) or begin+read_size>align(len(b),512):
                    local.append("RAW_RANGE_OUT_OF_BOUNDS")
            if mapped:
                page_end=align(va+max(vs or rs,1),PAGE)
                if va<align(hs,PAGE): local.append("HEADER_SECTION_PAGE_OVERLAP")
                for start,stop,prev in ranges:
                    if va<stop and start<page_end: local.append("OVERLAPPING_SECTION_PAGES:"+prev)
                ranges.append((va,page_end,sn))
            sections.append(dict(section=sn,rva=va,virtual_size=vs,raw_size=rs,raw_offset=off,flags=hex(flags),writable=w,executable=x,shared=shared,reasons=local))
            reasons.extend(sn+":"+r for r in local)
        dirs=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
        pe.parse_data_directories(directories=dirs)
        imports=sorted({x.dll.decode("ascii","replace").lower() for x in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[])})
        delayed=sorted({x.dll.decode("ascii","replace").lower() for x in getattr(pe,"DIRECTORY_ENTRY_DELAY_IMPORT",[])})
        row["relocation_blocks"]=len(getattr(pe,"DIRECTORY_ENTRY_BASERELOC",[]))
        row["parse_warnings"]=pe.get_warnings()
        pe.close()
    except Exception as e:
        reasons.append("PE_PARSE_ERROR:"+type(e).__name__+":"+str(e))
    row.update(sections=sections,imports=imports,delay_imports=delayed,reasons=sorted(set(reasons)),static_layout_pass=not reasons)
    return row

with zipfile.ZipFile(archive) as z:
    entries=z.infolist()
    assert len(entries)==len({e.filename.casefold() for e in entries})
    assert all(valid_name(e.filename) and not e.is_dir() for e in entries)
    manifest=[json.loads(x) for x in z.read("manifest.jsonl").decode().splitlines()]
    assert len(manifest)==841
    assert len({r["path"].casefold() for r in manifest})==841
    assert set(z.namelist())=={r["path"] for r in manifest}|{"manifest.jsonl","README.txt"}
    rows={}
    total=0
    for m in manifest:
        name=m["path"]
        assert valid_name(name)
        assert z.getinfo(name).file_size==m["bytes"] and 0<=m["bytes"]<=512*1024*1024
        b=z.read(name)
        assert sha(b)==m["sha256"],name
        total+=len(b)
        if name.startswith("aarch64-windows/"):
            key=pathlib.PurePosixPath(name).name.lower()
            assert key not in rows
            rows[key]=inspect(key,b,"original")
    assert total==1052255674 and len(rows)==754 and CORE<=set(rows)
original=dict(rows)
for name,pin in PINS.items():
    b=(candidate/"arm64-pe"/name).read_bytes()
    assert sha(b)==pin,name
    rows[name]=inspect(name,b,"260A")
def closure(start):
    seen=set()
    missing=collections.defaultdict(list)
    blocked={}
    queue=list(start)
    while queue:
        n=queue.pop()
        if n in seen: continue
        seen.add(n)
        if not rows[n]["static_layout_pass"]: blocked[n]=rows[n]["reasons"]
        for d in rows[n]["imports"]:
            if d not in rows: missing[n].append(d)
            elif d not in seen: queue.append(d)
    return dict(modules=sorted(seen),static_rejections=blocked,unmatched_import_names=dict(missing))
result=dict(
    scope="Static metadata only; not an execution or prefix pass. No changes to device or app security policy.",
    original_data_files=len(manifest),original_bytes=total,original_pe_files=len(original),
    candidate_replacements=sorted(PINS),
    original_layout_pass=sum(x["static_layout_pass"] for x in original.values()),
    candidate_layout_pass=sum(x["static_layout_pass"] for x in rows.values()),
    candidate_layout_rejected=sum(not x["static_layout_pass"] for x in rows.values()),
    core=closure(CORE),wineboot=closure({"wineboot.exe"}),cmd=closure({"cmd.exe"}),
    original_core={n:original[n] for n in sorted(CORE)},
    candidate_core={n:rows[n] for n in sorted(CORE)})
(report/"summary.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
(report/"original-pe.json").write_text(json.dumps(original,indent=2,sort_keys=True)+"\n")
(report/"candidate-pe.json").write_text(json.dumps(rows,indent=2,sort_keys=True)+"\n")
with (report/"rejected.tsv").open("w") as f:
    f.write("file\torigin\treason\n")
    for name,row in sorted(rows.items()):
        for reason in row["reasons"]: f.write(name+"\t"+row["origin"]+"\t"+reason.replace("\n"," ")+"\n")
for k in ("original_data_files","original_pe_files","original_layout_pass","candidate_layout_pass","candidate_layout_rejected"):
    print("PF261A",k,result[k])
for k in ("core","wineboot","cmd"):
    print("PF261A",k,json.dumps(result[k],sort_keys=True))
print("PF261A_STATIC_AUDIT_COMPLETE")
print("No WineBoot, CMD, PE, AMD64 or Vulkan execution performed.")
