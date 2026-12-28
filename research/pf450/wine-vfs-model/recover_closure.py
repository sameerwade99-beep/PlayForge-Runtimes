#!/usr/bin/env python3
"""Recover only original trace-matching public Ubuntu guest data. No installation."""
from __future__ import annotations
import hashlib, json, lzma, pathlib, re, subprocess, tarfile, zipfile, datetime, email.utils, sys
P=pathlib.Path
ROOT=P(sys.argv[1]);ROOT.mkdir(exist_ok=True)
SNAP="20261228T134700Z"
BASE="https://snapshot.ubuntu.com/ubuntu/"+SNAP+"/"
VERSION="2.39-0ubuntu8.12"
PACKAGE="pool/main/g/glibc/libc6_"+VERSION+"_amd64.deb"
INDEX="main/binary-amd64/Packages.xz"
KEYRING="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
TRACE_SHA="9fad1db7dfa9577d1888063bae204df081bfc300990968b50d6d6653553f4bd0"
DYNAMIC_SHA="d46245978febb0fa75a63ffb6576b614d7484dc957f352dbd844c2541fabe5a8"
PINS={
 "ld-linux-x86-64.so.2":"5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f",
 "libc.so.6":"755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a",
 "libdl.so.2":"4dbcca3c01ca84d092b5b7b2610f5835b55fc70a0288dd9d766b40ac9386e2d9",
 "libm.so.6":"5dcc4d25466e29ca390ed6fabb371c69b65dff6fa4e91c34561057a020d6994a",
 "libpthread.so.0":"cd34f895c9d2aa669d5d2654bed6b71210fc9003c3a1e96bb5311a40feb86039",
 "libresolv.so.2":"4dcb01645dbeea5d17f28fd96a730430a808d828b3b7d6a097cfbc311501f69f",
 "librt.so.1":"5a00236da5864e8d1123d74e616713110708d6e3e604188f4f256dab4c6941d4",
 "libutil.so.1":"0cf9051e58789348d681a984d8e6d96334610093289b783539764a3d611921d3"}
def sha(b):return hashlib.sha256(b).hexdigest()
def read_exact(path,digest,size=None):
    b=path.read_bytes();assert sha(b)==digest and (size is None or len(b)==size),path
    return b
def download(rel,dest):
    assert rel==PACKAGE or rel.startswith("dists/noble-") and (rel.endswith("/InRelease") or rel.endswith("/"+INDEX))
    subprocess.run(["curl","--fail","--location","--proto","=https","--proto-redir","=https","--max-time","120","--retry","2","-sS",BASE+rel,"-o",str(dest)],check=True)
def fields(stanza):
    result={}
    for line in stanza.splitlines():
        if not line or line[0].isspace():continue
        k,sep,v=line.partition(":");assert sep and k not in result
        result[k]=v.strip()
    return result
def authenticate_snapshot(pocket):
    entry=ROOT/pocket;entry.mkdir()
    release=entry/"InRelease";plain=entry/"Release.verified"
    download("dists/"+pocket+"/InRelease",release)
    # Trust only preinstalled runner Ubuntu archive keyring. Never fetch a key.
    assert P(KEYRING).is_file()
    with (entry/"gpgv-status.txt").open("wb") as status:
        subprocess.run(["gpgv","--keyring",KEYRING,"--status-fd","1","--output",str(plain),str(release)],stdout=status,check=True)
    status=(entry/"gpgv-status.txt").read_text()
    assert "[GNUPG:] VALIDSIG " in status and "[GNUPG:] GOODSIG " in status
    content=plain.read_text();meta=fields(content)
    assert meta["Suite"]==pocket and meta["Codename"]=="noble" and "amd64" in meta["Architectures"].split()
    now=datetime.datetime.strptime(SNAP,"%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    assert email.utils.parsedate_to_datetime(meta["Date"])<=now
    if "Valid-Until" in meta:assert now<=email.utils.parsedate_to_datetime(meta["Valid-Until"])
    sha_section=content.split("\nSHA256:\n",1)[1]
    entries=[]
    for line in sha_section.splitlines():
        if not line.startswith(" "):break
        h,n,rel=line.split()
        if rel==INDEX:entries.append((h,int(n)))
    assert len(entries)==1
    ih,isz=entries[0];assert re.fullmatch("[0-9a-f]{64}",ih) and 0<isz<16*1024*1024
    index=entry/"Packages.xz";download("dists/"+pocket+"/"+INDEX,index)
    raw=read_exact(index,ih,isz)
    with lzma.open(index,"rb") as f:
        unpacked=f.read(96*1024*1024+1)
    assert len(unpacked)<=96*1024*1024
    matches=[]
    for st in unpacked.decode("utf-8").split("\n\n"):
        if not st.strip():continue
        d=fields(st)
        if d.get("Package")=="libc6" and d.get("Architecture")=="amd64" and d.get("Version")==VERSION:matches.append(d)
    assert len(matches)<=1
    if not matches:return None
    m=matches[0]
    assert m["Filename"]==PACKAGE and re.fullmatch("[0-9a-f]{64}",m["SHA256"]) and 0<int(m["Size"])<16*1024*1024
    (entry/"package-record.json").write_text(json.dumps(m,sort_keys=True,indent=2)+"\n")
    return m,pocket,ih,isz
# This small manifest was deterministically derived from the verified retained
# PlayForge trace ZIP in the host workspace; CI only uses the pinned subset.
trace=read_exact(P(sys.argv[2]),"fd0b195635c04be469d9319636e1b03dd53a9ce3dc388b5caf52a59cc51e5be9")
scope=json.loads(trace);assert scope["source_zip_sha256"]==TRACE_SHA
original=scope["host_glibc_hashes"]
assert {n:h for h,n in (x.split() for x in original)}==PINS
dyn=read_exact(P(sys.argv[3]),DYNAMIC_SHA)
with zipfile.ZipFile(__import__("io").BytesIO(dyn)) as z:
    interp=z.read("interpreter");assert len(interp)==236616 and sha(interp)==PINS["ld-linux-x86-64.so.2"]
    assert z.read("report/interpreter-package.txt").decode().strip()=="libc6:amd64\t"+VERSION
result=None
for pocket in ("noble-updates","noble-security"):
    result=authenticate_snapshot(pocket)
    if result is not None:break
assert result is not None,"exact package version absent from authenticated snapshot"
m,pocket,ih,isz=result
deb=ROOT/"libc6_amd64.deb";download(PACKAGE,deb)
read_exact(deb,m["SHA256"],int(m["Size"]))
fields_raw=subprocess.check_output(["dpkg-deb","-f",str(deb)],text=True)
debfields=fields(fields_raw)
assert debfields["Package"]=="libc6" and debfields["Architecture"]=="amd64" and debfields["Version"]==VERSION
assert debfields["Source"].split()[0]=="glibc"
(ROOT/"package-control.txt").write_text(fields_raw)
# Only read exact eight ordinary package tar members, no package install or extraction to host FS.
out=ROOT/"closure";out.mkdir()
observed={};license_data=None
p=subprocess.Popen(["dpkg-deb","--fsys-tarfile",str(deb)],stdout=subprocess.PIPE)
try:
    with tarfile.open(fileobj=p.stdout,mode="r|*") as tar:
        for item in tar:
            name=item.name.removeprefix("./")
            if name in ("usr/share/doc/libc6/copyright","share/doc/libc6/copyright") and item.isfile():
                assert item.size<=256*1024 and license_data is None
                license_data=tar.extractfile(item).read()
            base=name.rsplit("/",1)[-1]
            if base not in PINS:continue
            if name not in ("lib/x86_64-linux-gnu/"+base,"usr/lib/x86_64-linux-gnu/"+base):continue
            assert item.isfile() and 0<item.size<=16*1024*1024 and base not in observed
            b=tar.extractfile(item).read()
            assert len(b)==item.size and sha(b)==PINS[base] and b[:6]==b"\x7fELF\x02\x01"
            assert int.from_bytes(b[18:20],"little")==62
            if base=="ld-linux-x86-64.so.2":assert b==interp
            observed[base]={"sha256":sha(b),"size":len(b),"package_member":name}
            dest=out/base;dest.write_bytes(b);dest.chmod(0o400)
finally:
    p.stdout.close()
    if p.wait()!=0:raise RuntimeError("package tar extraction")
assert set(observed)==set(PINS)
assert license_data is not None and len(license_data)>0
(ROOT/"libc6-copyright.txt").write_bytes(license_data)
fixtures={"etc/hosts":b"127.0.0.1 localhost\n","etc/nsswitch.conf":b"passwd: files\ngroup: files\nhosts: files\n","etc/resolv.conf":b"","etc/localtime":P("/usr/share/zoneinfo/UTC").read_bytes()}
trace_paths={x["name"]:x for x in scope["external_opened"]}
fixture_rows={}
for name,b in fixtures.items():
    assert len(b)==trace_paths[name]["size"] and sha(b)==trace_paths[name]["sha256"],name
    d=out/("fixture-"+name.split("/")[-1]);d.write_bytes(b);d.chmod(0o400)
    fixture_rows[name]={"size":len(b),"sha256":sha(b),"member":d.name}
# The conventional /lib64 loader alias is a virtual symlink only, not native FS path.
manifest={"snapshot":SNAP,"pocket":pocket,"signed_index_sha256":ih,"signed_index_size":isz,
          "package":PACKAGE,"package_sha256":m["SHA256"],"package_size":int(m["Size"]),"source":"glibc "+VERSION,
          "package_architecture":"amd64","trace_artifact_sha256":TRACE_SHA,"glibc":observed,
          "fixtures":fixture_rows,"virtual_alias":{"/lib64/ld-linux-x86-64.so.2":"../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"}}
blob=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
(ROOT/"closure-manifest.json").write_bytes(blob)
(ROOT/"closure-manifest.sha256").write_text(sha(blob)+"  closure-manifest.json\n")
print("PF450_AUTHENTICATED_EXACT_UBUNTU_LIBC6_SNAPSHOT",pocket,VERSION,m["SHA256"],m["Size"])
print("PF450_ALL_8_ORIGINAL_GLIBC_TRACE_HASHES_AND_RETAINED_INTERPRETER_OK")
print("PF450_ALL_4_SYNTHETIC_FIXTURE_ORIGINAL_TRACE_HASHES_OK")
print("PF450_CLOSURE_DATA_ONLY_MANIFEST",sha(blob))
