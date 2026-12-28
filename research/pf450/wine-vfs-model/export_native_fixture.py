#!/usr/bin/env python3
"""Trusted host-only native catalogue fixture exporter. No guest execution."""
import pathlib,struct,sys,hashlib,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from vfs_model import *
candidate,pe,closure,out=map(pathlib.Path,sys.argv[1:5])
out.mkdir(exist_ok=True)
store=AssetStore(candidate.read_bytes(),pe.read_bytes(),closure.read_bytes())
m=unique_json(store.manifest)
assert m["authenticated_guest_closure_sha256"]==CLOSURE_MANIFEST_SHA
key=Ed25519PrivateKey.generate();pub=key.public_key()
v=Vfs(store,store.manifest,key.sign(store.manifest),pub)
c=v.trusted_register("client");s=v.trusted_register("server")
kind={Kind.RUNTIME.value:1,Kind.PREFIX.value:2,Kind.FIXED_PE.value:3,Kind.DIR.value:4,Kind.LINK.value:5,Kind.SECTION.value:6,Kind.SYSTEM.value:7,Kind.GLIBC.value:8}
offsets={};packhash=sha256();offset=0
with (out/"pack.bin").open("wb") as f:
    for h in sorted({r["sha256"] for r in m["rows"] if "sha256" in r}):
        b=store.get(h);assert digest(b)==h
        offsets[h]=offset;f.write(b);packhash.update(b);offset+=len(b)
assert offset<300*1024*1024
catalogue=bytearray(b"PFWCAT1\0"+struct.pack("<II",len(m["rows"]),0)+bytes.fromhex(digest(store.manifest))+packhash.digest()+struct.pack("<Q",offset))
for r in m["rows"]:
    p=r["path"].encode();t=r.get("target","").encode();h=r.get("sha256")
    flags=int(r["path"] in (PREFIX+"/system.reg",PREFIX+"/user.reg"))|2*int(under_prefix(r["path"]))
    catalogue+=struct.pack("<IHHQQQ32sHHI",r["object_id"],kind[r["kind"]],r["mode"],r["size"],r.get("mtime_ns",0),offsets[h] if h else 0,bytes.fromhex(h) if h else bytes(32),len(p),len(t),flags)+p+t
(out/"catalogue.bin").write_bytes(catalogue)
(out/"catalogue.sig").write_bytes(key.sign(bytes(catalogue)))
(out/"catalogue.pub").write_bytes(pub.public_bytes(Encoding.Raw,PublicFormat.Raw))
(out/"catalogue.json").write_bytes(store.manifest)
# Deterministic known-answer transcript. No token values, no native host FD.
lines=[]
def add(*a):lines.append(" ".join(map(str,a)))
def fileprobe(path):
    h=v.openat(c,path);st=v.fstat(c,h);data=v.pread(c,h,0,min(64,st["size"]))
    add("F",st["id"],st["size"],digest(data));v.close_handle(c,h)
for p in ["/runtime/wine-wow64/bin/wine","/runtime/wine-wow64/bin/wineserver","/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader",PF444_PATH,
          "/lib64/ld-linux-x86-64.so.2","/lib/x86_64-linux-gnu/libc.so.6","/lib/x86_64-linux-gnu/libm.so.6",
          "/etc/hosts","/etc/nsswitch.conf","/etc/resolv.conf","/etc/localtime"]:
    fileprobe(p)
h=v.openat(c,PREFIX+"/dosdevices/c:/pf444.exe");add("ALIAS",v.fstat(c,h)["id"]);v.close_handle(c,h)
d=v.openat(c,"/runtime",O_DIRECTORY);add("DIR",",".join(x[0] for x in v.getdents(c,d,3)));v.close_handle(c,d)
h=v.openat(c,PREFIX+"/system.reg",O_RDWR);b=v.pread(c,h,0,16);add("REG0",digest(b))
v.pwrite(c,h,2,b"PF450");v.seek(c,h,0)
t=v.issue(c,h,s,Kind.PREFIX);j=v.receive(s,t,Kind.PREFIX)
add("COW",digest(v.read(c,h,2)+v.read(s,j,5)));v.close_handle(c,h);v.close_handle(s,j)
tmp=PREFIX+"/native-tmp";h=v.openat(c,tmp,O_CREAT|O_RDWR|O_EXCL);v.write(c,h,b"replacement")
v.ftruncate(c,h,4);v.ftruncate(c,h,12);add("TRUNCATE",digest(v.pread(c,h,0,12)))
v.rename(c,tmp,PREFIX+"/native-new");add("RENAME",int(v.stat(c,PREFIX+"/native-new")["id"]==v.fstat(c,h)["id"]))
v.unlink(c,PREFIX+"/native-new");add("UNLINK",v.fstat(c,h)["nlink"]);v.close_handle(c,h)
h=v.section(c,1327104);v.pwrite(c,h,1327103,b"Q");t=v.issue(c,h,s,Kind.SECTION);j=v.receive(s,t,Kind.SECTION)
add("SECTION",v.fstat(s,j)["size"],digest(v.pread(s,j,1327103,1)));v.close_handle(c,h);v.close_handle(s,j)
v.close()
(out/"expected.txt").write_text("\n".join(lines)+"\n")
print("PF450_WINE_NATIVE_EXACT_SIGNED_CATALOGUE_AND_REFERENCE_TRANSCRIPT",len(m["rows"]),offset,digest(out.joinpath("catalogue.bin").read_bytes()),digest(out.joinpath("expected.txt").read_bytes()))
