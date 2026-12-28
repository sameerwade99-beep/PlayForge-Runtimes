#!/usr/bin/env python3
"""Exact retained-artifact host reference tests. No Wine or guest execution."""
import errno,json,pathlib,sys,zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from vfs_model import *

def denied(code,fn,*args,**kw):
    try:fn(*args,**kw)
    except OSError as e:assert e.errno==code,(e.errno,code);return
    raise AssertionError("unexpected permission")

def invalid(fn,*args):
    try:fn(*args)
    except (ValueError,InvalidSignature):return
    raise AssertionError("unexpected verification")

candidate,pez,tracez=map(pathlib.Path,sys.argv[1:4])
trace_bytes=tracez.read_bytes()
assert digest(trace_bytes)=="9fad1db7dfa9577d1888063bae204df081bfc300990968b50d6d6653553f4bd0"
with zipfile.ZipFile(io.BytesIO(trace_bytes)) as z:
    trace=unique_json(z.read("capability-scope.json"))
    glibc_pins=z.read("host-glibc-only.sha256").decode()
assert trace["successful_returns"]["execve"]==12 and trace["successful_returns"]["clone"]==16 and trace["successful_returns"]["clone3"]==30
assert trace["scm_messages"]["sendmsg:success"]==581 and trace["scm_messages"]["recvmsg:success"]==581
assert trace["accepted_descriptor_types"]["sendmsg:RUNTIME_REGULAR"]==258
assert trace["accepted_descriptor_types"]["sendmsg:PREFIX_REGULAR"]==133
assert trace["accepted_descriptor_types"]["sendmsg:CHROOT_DIRECTORY"]==43
assert trace["accepted_descriptor_types"]["sendmsg:PREFIX_TMPMAP_SHARED_SECTION"]==14
assert trace["accepted_descriptor_types"]["sendmsg:PIPE"]==119
assert trace["accepted_descriptor_types"]["sendmsg:UNIX_STREAM_SOCKET"]==8
assert trace["accepted_descriptor_types"]["sendmsg:SYNTHETIC_STDIO_LOG"]==6
assert trace["permission_requests"]["mprotect:WRITE_EXEC_OK"]==3
assert trace["prefix_diff"]["changed"]==["prefix/system.reg","prefix/user.reg"]
src=AssetStore(candidate.read_bytes(),pez.read_bytes())
print("PF450_WINE_VFS_EXACT_ARCHIVE_MANIFEST_193_BLOBS_264_FILES_PF444_VERIFIED",digest(src.manifest))
invalid(AssetStore,b"",pez.read_bytes())
key=Ed25519PrivateKey.generate();pub=key.public_key();sig=key.sign(src.manifest)
invalid(Vfs,src,src.manifest+b"x",sig,pub)
invalid(Vfs,src,src.manifest,bytes(64),pub)
invalid(Vfs,src,src.manifest,sig,Ed25519PrivateKey.generate().public_key())
v=Vfs(src,src.manifest,sig,pub);c=v.trusted_register("client");s=v.trusted_register("server")
invalid(Vfs,src,src.manifest,sig,pub)
denied(errno.EACCES,v.trusted_register,"other")
root=v.openat(c,"/runtime",O_DIRECTORY)
wine=v.openat(c,"wine-wow64/bin/wine",dirfd=root)
assert v.read(c,wine,4)==b"\x7fELF"
server=v.openat(c,"/runtime/wine-wow64/bin/wineserver")
assert v.pread(c,server,0,4)==b"\x7fELF"
preloader=v.openat(c,"/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader")
assert v.pread(c,preloader,0,4)==b"\x7fELF"
denied(errno.ENOENT,v.openat,c,"/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader")
assert all(x["path"].startswith("/runtime/wine-wow64/") for x in trace["execs"])
p=v.openat(c,PF444_PATH);p2=v.openat(c,PREFIX+"/dosdevices/c:/pf444.exe")
assert v.fstat(c,p)["id"]==v.fstat(c,p2)["id"] and v.pread(c,p,0,2)==b"MZ"
assert v.fstat(c,p)["size"]==252082 and digest(b"".join(v.pread(c,p,o,min(IO_MAX,252082-o)) for o in range(0,252082,IO_MAX)))==PF444_SHA
assert v.readlink(c,PREFIX+"/dosdevices/c:")=="../drive_c"
denied(errno.ELOOP,v.openat,c,PREFIX+"/dosdevices/c:",O_NOFOLLOW)
denied(errno.EROFS,v.openat,c,PF444_PATH,O_RDWR)
denied(errno.EROFS,v.openat,c,"/runtime/wine-wow64/bin/wine",O_RDWR)
denied(errno.EROFS,v.unlink,c,PF444_PATH)
denied(errno.EROFS,v.rename,c,PF444_PATH,PREFIX+"/other.exe")
denied(errno.EINVAL,v.openat,c,PF444_PATH,0x4000) # x86 O_DIRECT, no host reinterpretation
denied(errno.EINVAL,v.openat,c,PF444_PATH,3)
denied(errno.EINVAL,v.openat,c,PF444_PATH,O_TRUNC)
denied(errno.EACCES,v.openat,c,"../../etc/passwd",dirfd=root)
denied(errno.EACCES,v.openat,c,"/proc/self/maps")
denied(errno.EACCES,v.openat,c,"/dev/mem")
denied(errno.EACCES,v.openat,c,"/home/pf401/.ssh")
denied(errno.EINVAL,v.openat,c,"/runtime/prefix/\0oops")
denied(errno.ENOTDIR,v.openat,c,PF444_PATH+"/")
denied(errno.EACCES,v.openat,c,"relative-without-cwd")
denied(errno.EINVAL,v.pread,c,p,-1,1)
denied(errno.EINVAL,v.pread,c,p,0,IO_MAX+1)
print("PF450_WINE_VFS_REAL_WINE_PREFLIGHT_ELF_AND_PF444_DATA_BYTES_ONLY")
# Cross-check every observed runtime open against exact starting manifest.
missing=[];mismatch=[];external=[];matched=0
rows={r["path"]:r for r in unique_json(src.manifest)["rows"]}
for r in trace["actual_opened_retained_files"]:
    path="/"+r["name"];row=rows.get(path)
    if not path.startswith("/runtime/"):
        external.append(path);denied(errno.EACCES,v.openat,c,path);continue
    if not row:
        missing.append(path);continue
    if row["sha256"]!=r["sha256"]:mismatch.append(path);continue
    assert row["size"]==r["size"];matched+=1
assert len(external)==7 and len(glibc_pins.splitlines())==8
assert matched==228 and missing==["/runtime/prefix/.wineserver/server-801-481eb0/lock"] and sorted(mismatch)==[PREFIX+"/system.reg",PREFIX+"/user.reg"],(matched,missing,mismatch)
print("PF450_WINE_VFS_TRACE_FILE_MATCHES",matched,"mutable_registry_after_trace",len(mismatch),"session_lock",len(missing),"external_dependencies_not_in_asset",len(external))
# Shared open-description offsets and strict typed ticket transfer.
assert v.seek(c,wine,0)==0;dup=v.dup(c,wine)
assert v.read(c,wine,4)==b"\x7fELF"
expected=v.pread(c,wine,4,8);assert v.read(c,dup,8)==expected
t=v.issue(c,wine,s,Kind.RUNTIME)
denied(errno.EACCES,v.receive,c,t,Kind.RUNTIME)
denied(errno.EACCES,v.receive,s,t,Kind.PREFIX)
recv=v.receive(s,t,Kind.RUNTIME)
assert v.read(s,recv,4)==v.pread(c,wine,12,4)
denied(errno.EBADF,v.receive,s,t,Kind.RUNTIME)
denied(errno.EBADF,v.read,s,wine,1)
denied(errno.EACCES,v.issue,c,wine,s,Kind.DIR)
fake=Peer(b"other-session","server",s.token)
denied(errno.EACCES,v.receive,fake,t,Kind.RUNTIME)
# Virtual directory handles may transfer; no host descriptor/directory exists.
assert v.seek(c,root,0)==0;td=v.issue(c,root,s,Kind.DIR);rd=v.receive(s,td,Kind.DIR)
first=v.getdents(c,root,1);second=v.getdents(s,rd,1)
assert first[0][0]!=second[0][0]
denied(errno.EISDIR,v.read,c,root,1)
assert v.openat(s,"wine-wow64/bin/wine",dirfd=rd)
# Registry COW, exact initial hash intact, independent opens vs dup shared offset.
reg=PREFIX+"/system.reg";rh=v.openat(c,reg,O_RDWR);orig=v.pread(c,rh,0,24)
orig_sha=rows[reg]["sha256"]
assert digest(src.get(orig_sha))==orig_sha
assert v.pwrite(c,rh,2,b"PF450")==5 and v.pread(c,rh,0,2)==orig[:2]
assert v.pread(c,rh,2,5)==b"PF450" and src.get(orig_sha)[2:7]==orig[2:7]
other=v.openat(s,reg);assert v.read(s,other,7)==orig[:2]+b"PF450"
assert v.seek(c,rh,0)==0
rt=v.issue(c,rh,s,Kind.PREFIX);rr=v.receive(s,rt,Kind.PREFIX)
assert v.read(c,rh,2)==orig[:2] and v.read(s,rr,5)==b"PF450"
# Atomic virtual replacement and open/unlinked identity semantics.
tmp=PREFIX+"/system.reg.pf450tmp";th=v.openat(c,tmp,O_CREAT|O_EXCL|O_RDWR)
assert v.write(c,th,b"replacement")==11
old_id=v.fstat(c,rh)["id"];new_id=v.fstat(c,th)["id"]
denied(errno.EROFS,v.rename,c,tmp,PF444_PATH)
v.rename(c,tmp,reg)
assert v.stat(c,reg)["id"]==new_id and v.fstat(c,rh)["id"]==old_id and v.fstat(c,rh)["nlink"]==0
assert v.pread(c,th,0,11)==b"replacement" and v.pread(c,rh,2,5)==b"PF450"
assert digest(src.get(orig_sha))==orig_sha
v.ftruncate(c,th,4);v.ftruncate(c,th,12)
assert v.pread(c,th,0,12)==b"repl"+bytes(8)
v.unlink(c,reg);assert v.fstat(c,th)["nlink"]==0
denied(errno.ENOENT,v.openat,c,reg)
v.close_handle(c,th)
# Known trace-created prefix directory structure and lock, semantically virtual.
for path in trace["prefix_diff"]["created"]:
    full="/runtime/"+path
    if full.endswith("/lock"):
        h=v.openat(c,full,O_CREAT|O_EXCL|O_RDWR)
        assert v.fstat(c,h)["size"]==0;v.close_handle(c,h)
    else:v.mkdir(c,full)
assert v.stat(c,"/runtime/"+trace["prefix_diff"]["created"][2])["size"]==0
# All three trace tmpmap lengths as data-only sparse sections; alias by typed description.
for size in trace["tmpmap_successful_ftruncate_maxima"].values():
    h=v.section(c,size);t=v.issue(c,h,s,Kind.SECTION);hh=v.receive(s,t,Kind.SECTION)
    assert v.fstat(c,h)["size"]==size and v.pread(s,hh,0,min(size,8))==bytes(min(size,8))
    if size:
        assert v.pwrite(c,h,size-1,b"Q")==1 and v.pread(s,hh,size-1,1)==b"Q"
    v.close_handle(c,h);v.close_handle(s,hh)
denied(errno.EINVAL,v.section,c,SECTION_MAX+1)
# Logical prefix quota: failed operation leaves exact old size.
q1=v.openat(c,PREFIX+"/quota1",O_CREAT|O_RDWR);q2=v.openat(c,PREFIX+"/quota2",O_CREAT|O_RDWR)
v.ftruncate(c,q1,FILE_MAX)
denied(errno.ENOSPC,v.ftruncate,c,q2,FILE_MAX);assert v.fstat(c,q2)["size"]==0
v.unlink(c,PREFIX+"/quota1");v.close_handle(c,q1)
v.unlink(c,PREFIX+"/quota2");v.close_handle(c,q2)
# Dirty quota: write exact 64KiB chunks until cap and verify atomic failure.
q=v.openat(c,PREFIX+"/dirty",O_CREAT|O_RDWR);payload=b"X"*IO_MAX
while sum(len(n.pages)*PAGE for n in v.nodes.values())+IO_MAX<=DIRTY_MAX:
    assert v.write(c,q,payload)==IO_MAX
remaining=DIRTY_MAX-sum(len(n.pages)*PAGE for n in v.nodes.values())
if remaining:
    assert v.write(c,q,b"Y"*remaining)==remaining
saved=v.fstat(c,q)["size"];denied(errno.ENOSPC,v.write,c,q,b"Z")
assert v.fstat(c,q)["size"]==saved
# Wipe retained references on close, drop all handles and tickets.
buffers=[b for n in v.nodes.values() for b in n.pages.values()];assert buffers and any(any(b) for b in buffers)
pending=v.issue(c,wine,s,Kind.RUNTIME)
v.close()
assert v.closed and src.closed and not v.handles and not v.tickets and not v.nodes and not v.paths and not v.peers
assert all(not any(b) for b in buffers)
denied(errno.EBADF,v.receive,s,pending,Kind.RUNTIME)
denied(errno.EBADF,v.read,c,q,1)
assert digest(candidate.read_bytes())==PF403_SHA and digest(pez.read_bytes())==PF444_ZIP_SHA
print("PF450_WINE_VFS_SIGNED_MANIFEST_TYPED_FD_COW_QUOTA_CLEANUP_NEGATIVES_OK_NO_GUEST_EXEC")
