"""PF450 Wine VFS reference model. Host-only data; no emulator or process launch.

The trusted caller supplies exact archived bytes and a pinned public key.
No guest input reaches os/open/pathlib/sockets/exec/mmap or an OS descriptor.
"""
from __future__ import annotations
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
import errno
import io
import json
import secrets
import zipfile

PF403_SHA="daac51f76ae2ff4d9493ca2b6afd3560b5d87a94d31637d5949dfa536c653852"
MANIFEST_SHA="867342aa216a29a37e4599c2e2010c97ede99209d22e43fb649bf300849207c0"
PF444_ZIP_SHA="004f0ad6471380ab7d88cea4b01889866c4ab9fb8850e51381f78b63dcb38a8a"
PF444_SHA="00d04c9f5d885243c122b0425cf053f26e8416acab8720dbcf8ba346369188d7"
CLOSURE_ZIP_SHA="8bb7212423459ae19666e50dc7ccfa4079cb9fded1f4d5e73e5955b3b874b17a"
CLOSURE_MANIFEST_SHA="1475e1e0b00abd7623a493d23da10191d4d3639d0cedb4fcdc4b95589af2075b"
PF444_PATH="/runtime/prefix/drive_c/pf444.exe"
PREFIX="/runtime/prefix"
PAGE=4096
IO_MAX=65536
CACHE_MAX=32*1024*1024
DIRTY_MAX=16*1024*1024
PREFIX_MAX=256*1024*1024
FILE_MAX=32*1024*1024
SECTION_MAX=2*1024*1024
SECTION_TOTAL_MAX=16*1024*1024
MAX_SECTIONS=32
MAX_NODES=512
MAX_HANDLES=512
MAX_TICKETS=64
# Explicit x86_64 target flags; never native host constants.
O_WRONLY=1; O_RDWR=2; O_CREAT=0x40; O_EXCL=0x80; O_TRUNC=0x200
O_APPEND=0x400; O_LARGEFILE=0x8000; O_DIRECTORY=0x10000
O_NOFOLLOW=0x20000; O_CLOEXEC=0x80000
OPEN_ALLOWED=3|O_CREAT|O_EXCL|O_TRUNC|O_APPEND|O_LARGEFILE|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC

def fail(n):
    raise OSError(n, errno.errorcode[n])

def exact(cond):
    if not cond: raise ValueError("PIN_OR_SCHEMA")

def digest(b):
    return sha256(b).hexdigest()

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

def unique_json(raw):
    def pairs(items):
        out={}
        for k,v in items:
            exact(k not in out);out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs)

def checked_path(value):
    if not isinstance(value,str) or not value or any(ord(c)<32 or ord(c)==127 for c in value):fail(errno.EINVAL)
    try:encoded=value.encode("utf-8")
    except UnicodeError:fail(errno.EINVAL)
    if len(encoded)>1024:fail(errno.EINVAL)
    return value

def member_path(p):
    return isinstance(p,str) and p and not p.startswith("/") and all(c not in ("",".","..") for c in p.split("/")) and all(ord(c)>=32 and ord(c)!=127 for c in p)

def under_prefix(p):
    return p==PREFIX or p.startswith(PREFIX+"/")

class Kind(str,Enum):
    RUNTIME="runtime_regular"
    PREFIX="prefix_regular"
    FIXED_PE="fixed_pe"
    DIR="directory"
    LINK="fixed_symlink"
    SECTION="mutable_nx_section"
    SYSTEM="pinned_system_data"
    GLIBC="pinned_glibc"

class AssetStore:
    """Exact archive bytes are trusted-input capability, never guest pathname."""
    def __init__(self, candidate:bytes, pe_zip:bytes, closure_zip:bytes|None=None):
        exact(type(candidate) is bytes and len(candidate)==79526693 and digest(candidate)==PF403_SHA)
        exact(type(pe_zip) is bytes and len(pe_zip)==101958 and digest(pe_zip)==PF444_ZIP_SHA)
        self.z=zipfile.ZipFile(io.BytesIO(candidate),"r")
        names=self.z.namelist();exact(len(names)==len(set(names)))
        raw=self.z.read("manifest.json");exact(len(raw)==59979 and digest(raw)==MANIFEST_SHA)
        m=unique_json(raw);exact(set(m)=={"dirs","files","links","total_bytes"})
        exact(len(m["dirs"])==30 and len(set(m["dirs"]))==30 and len(m["files"])==264)
        exact(m["links"]=={"prefix/dosdevices/c:":"../drive_c"})
        exact(m["total_bytes"]==352262838)
        self.blobs={}
        nodes={"/":{"kind":Kind.DIR.value,"size":0,"mode":0o555},"/runtime":{"kind":Kind.DIR.value,"size":0,"mode":0o555}}
        for d in m["dirs"]:
            exact(member_path(d));path="/runtime/"+d;exact(path not in nodes)
            nodes[path]={"kind":Kind.DIR.value,"size":0,"mode":0o700 if under_prefix(path) else 0o555}
        total=0
        for path,v in m["files"].items():
            exact(member_path(path) and set(v)=={"bytes","mode","mtime_ns","sha256"})
            n=v["bytes"];h=v["sha256"];mode=v["mode"]
            exact(type(n) is int and 0<=n<=16*1024*1024 and type(mode) is int and mode in (0o600,0o700))
            exact(isinstance(h,str) and len(h)==64 and all(c in "0123456789abcdef" for c in h))
            exact(type(v["mtime_ns"]) is int and v["mtime_ns"]>=0)
            if h in self.blobs:exact(self.blobs[h]==n)
            self.blobs[h]=n;total+=n
            path="/runtime/"+path;exact(path not in nodes)
            nodes[path]={"kind":Kind.PREFIX.value if under_prefix(path) else Kind.RUNTIME.value,"size":n,"mode":mode,"sha256":h,"mtime_ns":v["mtime_ns"]}
        exact(total==m["total_bytes"] and len(self.blobs)==193 and sum(self.blobs.values())==231489716)
        for name,target in m["links"].items():
            path="/runtime/"+name;exact(path not in nodes)
            nodes[path]={"kind":Kind.LINK.value,"size":len(target),"mode":0o777,"target":target}
        for path in nodes:
            if path!="/":exact(nodes.get(path.rsplit("/",1)[0] or "/",{}).get("kind")==Kind.DIR.value)
        exact({n for n in names if n.startswith("blobs/")}=={"blobs/"+h for h in self.blobs})
        exact(all(n=="manifest.json" or n=="headless-profile.json" or n.startswith("blobs/") or n.startswith("licenses/") for n in names))
        # Stream every unique blob to verify exact size/hash; no extraction/host exec.
        for h,n in self.blobs.items():
            zi=self.z.getinfo("blobs/"+h);exact(zi.file_size==n)
            st=sha256();count=0
            with self.z.open(zi,"r") as f:
                while (b:=f.read(IO_MAX)):
                    count+=len(b);exact(count<=n);st.update(b)
            exact(count==n and st.hexdigest()==h)
        with zipfile.ZipFile(io.BytesIO(pe_zip),"r") as z:
            exact(set(z.namelist())=={"README.txt","PF444-CPU/PF444-CPU.exe"} and z.getinfo("PF444-CPU/PF444-CPU.exe").file_size==252082)
            self.pe=z.read("PF444-CPU/PF444-CPU.exe")
        exact(len(self.pe)==252082 and digest(self.pe)==PF444_SHA and self.pe[:2]==b"MZ")
        nodes[PF444_PATH]={"kind":Kind.FIXED_PE.value,"size":len(self.pe),"mode":0o444,"sha256":PF444_SHA}
        self.external={};self.closure=closure_zip is not None
        if self.closure:
            exact(type(closure_zip) is bytes and len(closure_zip)==6412839 and digest(closure_zip)==CLOSURE_ZIP_SHA)
            with zipfile.ZipFile(io.BytesIO(closure_zip),"r") as cz:
                raw=cz.read("closure-manifest.json");exact(digest(raw)==CLOSURE_MANIFEST_SHA)
                cm=unique_json(raw)
                exact(cm["package_sha256"]=="d821b41fc59cb4978ecd53bc83e5c964ac15d305c8d2ac4c8a35aebe55010fb9" and digest(cz.read("libc6_amd64.deb"))==cm["package_sha256"])
                exact(cm["snapshot"]=="20261114T000000Z" and cm["package_architecture"]=="amd64" and len(cm["glibc"])==8 and len(cm["fixtures"])==4)
                for path in ("/etc","/lib","/lib64","/lib/x86_64-linux-gnu"):
                    nodes[path]={"kind":Kind.DIR.value,"size":0,"mode":0o555}
                for name,v in cm["glibc"].items():
                    b=cz.read("closure/"+name);exact(len(b)==v["size"] and digest(b)==v["sha256"])
                    self.external[v["sha256"]]=b
                    nodes["/lib/x86_64-linux-gnu/"+name]={"kind":Kind.GLIBC.value,"size":len(b),"mode":0o555,"sha256":v["sha256"]}
                for name,v in cm["fixtures"].items():
                    b=cz.read("closure/"+v["member"]);exact(len(b)==v["size"] and digest(b)==v["sha256"])
                    self.external[v["sha256"]]=b
                    nodes["/"+name]={"kind":Kind.SYSTEM.value,"size":len(b),"mode":0o444,"sha256":v["sha256"]}
                exact(cm["virtual_alias"]=={"/lib64/ld-linux-x86-64.so.2":"../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"})
                for path,target in cm["virtual_alias"].items():nodes[path]={"kind":Kind.LINK.value,"size":len(target),"mode":0o777,"target":target}
        rows=[dict(path=path,object_id=i+1,**nodes[path]) for i,path in enumerate(sorted(nodes))]
        self.manifest=canonical({"version":1,"archive_sha256":PF403_SHA,"source_manifest_sha256":MANIFEST_SHA,
                                 **({"authenticated_guest_closure_sha256":CLOSURE_MANIFEST_SHA} if self.closure else {}),
                                 "fixed_pe_sha256":PF444_SHA,"rows":rows,
                                 "limits":{"io":IO_MAX,"page":PAGE,"cache":CACHE_MAX,"dirty":DIRTY_MAX,"prefix":PREFIX_MAX,
                                           "file":FILE_MAX,"section":SECTION_MAX,"section_total":SECTION_TOTAL_MAX,"sections":MAX_SECTIONS,"nodes":MAX_NODES,"handles":MAX_HANDLES,"tickets":MAX_TICKETS}})
        self.cache=OrderedDict();self.cache_bytes=0;self.closed=False;self.claimed=False
    def get(self,h):
        if self.closed: fail(errno.EBADF)
        if h==PF444_SHA:return self.pe
        if h in self.external:return self.external[h]
        if h not in self.blobs:fail(errno.ENOENT)
        if h in self.cache:self.cache.move_to_end(h);return self.cache[h]
        n=self.blobs[h]
        with self.z.open("blobs/"+h,"r") as f:
            b=f.read(n+1)
        exact(len(b)==n and digest(b)==h)
        while self.cache and self.cache_bytes+n>CACHE_MAX:
            _,v=self.cache.popitem(last=False);self.cache_bytes-=len(v)
        exact(n<=CACHE_MAX)
        self.cache[h]=b;self.cache_bytes+=n
        return b
    def close(self):
        self.cache.clear();self.cache_bytes=0;self.z.close();self.closed=True
        self.pe=b"";self.external.clear()

@dataclass
class Node:
    oid:int
    kind:Kind
    mode:int
    size:int=0
    sha:str|None=None
    target:str|None=None
    mtime_ns:int=0
    mutable:bool=False
    linked:bool=True
    base_limit:int=0
    pages:dict[int,bytearray]=field(default_factory=dict)
    refs:int=0
    prefix:bool=False

@dataclass
class Description:
    node:Node
    access:int
    append:bool
    offset:int=0
    refs:int=0

@dataclass(frozen=True)
class Peer:
    session:bytes
    role:str
    token:bytes

@dataclass(frozen=True)
class Handle:
    session:bytes
    owner:bytes
    value:int

@dataclass(frozen=True)
class Ticket:
    session:bytes
    token:bytes

class Vfs:
    """Reference semantics. Only authenticated trusted peers call this API;
    a future IPC front-end must bind Peer to verified transport credentials.
    """
    def __init__(self, store:AssetStore, manifest:bytes, signature:bytes, pinned_public_key):
        exact(not store.closed and not store.claimed and manifest==store.manifest)
        pinned_public_key.verify(signature,manifest)
        rows=unique_json(manifest)["rows"]
        self.store=store;self.session=secrets.token_bytes(32);self.closed=False
        self.nodes={};self.paths={};self.peers={};self.handles={};self.tickets={}
        self.serial=1
        for r in rows:
            p=r["path"];kind=Kind(r["kind"])
            mutable=p in (PREFIX+"/system.reg",PREFIX+"/user.reg")
            n=Node(r["object_id"],kind,r["mode"],r["size"],r.get("sha256"),r.get("target"),r.get("mtime_ns",0),
                   mutable,True,r["size"],prefix=under_prefix(p))
            self.nodes[n.oid]=n;self.paths[p]=n.oid
            self.serial=max(self.serial,n.oid+1)
        self._limits();store.claimed=True
    def _alive(self):
        if self.closed:fail(errno.EBADF)
    def _peer(self,peer):
        self._alive()
        if not isinstance(peer,Peer) or peer.session!=self.session or self.peers.get(peer.role)!=peer:fail(errno.EACCES)
    def trusted_register(self,role):
        self._alive()
        if role not in ("client","server") or role in self.peers:fail(errno.EACCES)
        p=Peer(self.session,role,secrets.token_bytes(32));self.peers[role]=p;return p
    def _desc(self,peer,h):
        self._peer(peer)
        if not isinstance(h,Handle) or h.session!=self.session or h.owner!=peer.token or h not in self.handles:fail(errno.EBADF)
        return self.handles[h][0]
    def _holder(self,peer,d,cloexec=False):
        self._peer(peer)
        if len(self.handles)>=MAX_HANDLES:fail(errno.EMFILE)
        h=Handle(self.session,peer.token,self.serial);self.serial+=1
        d.refs+=1;self.handles[h]=(d,cloexec);return h
    def _path_for(self,node):
        for p,o in self.paths.items():
            if o==node.oid:return p
        fail(errno.ENOENT)
    def _lookup(self,p):
        if p not in self.paths:fail(errno.ENOENT)
        return self.nodes[self.paths[p]]
    def _resolve(self,peer,path,dirfd=None,missing=False,follow=True):
        self._peer(peer);path=checked_path(path)
        if path.startswith("/"):parts=[]
        elif dirfd is not None:
            n=self._desc(peer,dirfd).node
            if n.kind!=Kind.DIR:fail(errno.ENOTDIR)
            parts=self._path_for(n).strip("/").split("/")
            if parts==[""]:parts=[]
        else:fail(errno.EACCES) # explicit guest cwd not implemented
        todo=path.split("/");links=0
        while todo:
            c=todo.pop(0)
            if c in ("","."):continue
            if c=="..":
                if not parts:fail(errno.EACCES)
                parts.pop();continue
            parts.append(c);p="/"+"/".join(parts)
            if parts[0]!="runtime" and not (self.store.closure and parts[0] in ("etc","lib","lib64")):fail(errno.EACCES)
            # Intermediate components must exist; only final create may be absent.
            rest=bool(todo)
            if p not in self.paths:
                if missing and not rest:return p
                fail(errno.ENOENT)
            n=self.nodes[self.paths[p]]
            if n.kind==Kind.LINK and (rest or follow):
                links+=1
                allowed=(p==PREFIX+"/dosdevices/c:" and n.target=="../drive_c") or (self.store.closure and p=="/lib64/ld-linux-x86-64.so.2" and n.target=="../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
                if links>2 or not allowed:fail(errno.ELOOP)
                parts.pop();todo=n.target.split("/")+todo;continue
            if rest and n.kind!=Kind.DIR:fail(errno.ENOTDIR)
        return "/"+"/".join(parts)
    def _limits(self,extra_dirty=0,extra_size=0):
        if len(self.nodes)>MAX_NODES:fail(errno.ENOSPC)
        if sum(len(n.pages)*PAGE for n in self.nodes.values())+extra_dirty>DIRTY_MAX:fail(errno.ENOSPC)
        if sum(n.size for n in self.nodes.values() if n.prefix and n.kind in (Kind.PREFIX,Kind.FIXED_PE))+extra_size>PREFIX_MAX:fail(errno.ENOSPC)
    def _new(self,p,kind,mode,size=0):
        if len(self.nodes)>=MAX_NODES:fail(errno.ENOSPC)
        if p is not None:
            if p in self.paths:fail(errno.EEXIST)
            parent=self._lookup(p.rsplit("/",1)[0] or "/")
            if parent.kind!=Kind.DIR:fail(errno.ENOTDIR)
            if not under_prefix(p) or p==PREFIX or p==PF444_PATH:fail(errno.EROFS)
        if kind==Kind.SECTION:
            if size>SECTION_MAX:fail(errno.EFBIG)
            if sum(n.kind==Kind.SECTION for n in self.nodes.values())>=MAX_SECTIONS or sum(n.size for n in self.nodes.values() if n.kind==Kind.SECTION)+size>SECTION_TOTAL_MAX:fail(errno.ENOSPC)
        n=Node(self.serial,kind,mode,size,mutable=True,linked=p is not None,prefix=p is not None)
        self.serial+=1;self.nodes[n.oid]=n
        if p is not None:self.paths[p]=n.oid
        return n
    def _open_node(self,peer,n,flags):
        access=flags&3
        if n.kind==Kind.LINK:fail(errno.ELOOP)
        if flags&O_DIRECTORY and n.kind!=Kind.DIR:fail(errno.ENOTDIR)
        if n.kind==Kind.DIR and (access or flags&(O_TRUNC|O_APPEND)):fail(errno.EISDIR)
        if (access or flags&O_TRUNC) and not n.mutable:fail(errno.EROFS)
        if flags&O_TRUNC:
            if not access:fail(errno.EINVAL)
            self._truncate(n,0)
        d=Description(n,access,bool(flags&O_APPEND));n.refs+=1
        try:return self._holder(peer,d,bool(flags&O_CLOEXEC))
        except Exception:n.refs-=1;raise
    def openat(self,peer,path,flags=0,dirfd=None):
        self._peer(peer)
        if type(flags) is not int or flags<0 or flags&~OPEN_ALLOWED or flags&3==3 or flags&O_EXCL and not flags&O_CREAT:fail(errno.EINVAL)
        if flags&O_CREAT and flags&O_DIRECTORY:fail(errno.EINVAL)
        if flags&O_TRUNC and not (flags&3):fail(errno.EINVAL)
        if len(self.handles)>=MAX_HANDLES:fail(errno.EMFILE)
        p=self._resolve(peer,path,dirfd,missing=bool(flags&O_CREAT),follow=not bool(flags&(O_NOFOLLOW|O_EXCL)))
        if p in self.paths:
            if flags&O_CREAT and flags&O_EXCL:fail(errno.EEXIST)
            n=self.nodes[self.paths[p]]
        else:
            if not flags&O_CREAT:fail(errno.ENOENT)
            n=self._new(p,Kind.PREFIX,0o600)
        return self._open_node(peer,n,flags)
    def mkdir(self,peer,path,dirfd=None):
        p=self._resolve(peer,path,dirfd,missing=True,follow=False)
        self._new(p,Kind.DIR,0o700)
    def stat(self,peer,path,dirfd=None,follow=True):
        return self._stat_node(self._lookup(self._resolve(peer,path,dirfd,follow=follow)))
    def _stat_node(self,n):
        return {"id":n.oid,"kind":n.kind.value,"mode":n.mode,"size":n.size,"mtime_ns":n.mtime_ns,"nlink":int(n.linked)}
    def fstat(self,peer,h):
        return self._stat_node(self._desc(peer,h).node)
    def readlink(self,peer,path,dirfd=None):
        n=self._lookup(self._resolve(peer,path,dirfd,follow=False))
        if n.kind!=Kind.LINK:fail(errno.EINVAL)
        return n.target
    def _io(self,offset,count):
        if type(offset) is not int or type(count) is not int or offset<0 or offset>FILE_MAX or count<0 or count>IO_MAX:fail(errno.EINVAL)
    def _page(self,n,index):
        if index in n.pages:return n.pages[index]
        off=index*PAGE;end=min(off+PAGE,n.base_limit)
        raw=self.store.get(n.sha)[off:end] if n.sha and off<end else b""
        return raw+bytes(PAGE-len(raw))
    def _read(self,n,offset,count):
        self._io(offset,count)
        if n.kind==Kind.DIR:fail(errno.EISDIR)
        if n.kind==Kind.LINK:fail(errno.EINVAL)
        end=min(n.size,offset+count);out=bytearray()
        while offset<end:
            page=offset//PAGE;start=offset%PAGE;k=min(end-offset,PAGE-start)
            out.extend(self._page(n,page)[start:start+k]);offset+=k
        return bytes(out)
    def read(self,peer,h,count):
        d=self._desc(peer,h)
        if d.access==O_WRONLY:fail(errno.EBADF)
        b=self._read(d.node,d.offset,count);d.offset+=len(b);return b
    def pread(self,peer,h,offset,count):
        d=self._desc(peer,h)
        if d.access==O_WRONLY:fail(errno.EBADF)
        return self._read(d.node,offset,count)
    def _cap(self,n):return SECTION_MAX if n.kind==Kind.SECTION else FILE_MAX
    def _writable(self,n):
        if not n.mutable or n.kind not in (Kind.PREFIX,Kind.SECTION):fail(errno.EROFS)
    def _write(self,n,offset,data):
        self._writable(n)
        if type(data) is not bytes:fail(errno.EINVAL)
        self._io(offset,len(data));end=offset+len(data)
        if not data:return 0
        if end>self._cap(n):fail(errno.EFBIG)
        if n.kind==Kind.SECTION and sum(x.size for x in self.nodes.values() if x.kind==Kind.SECTION)+max(0,end-n.size)>SECTION_TOTAL_MAX:fail(errno.ENOSPC)
        fresh=[i for i in range(offset//PAGE,(end-1)//PAGE+1) if i not in n.pages]
        self._limits(len(fresh)*PAGE,max(0,end-n.size) if n.prefix else 0)
        additions={i:bytearray(self._page(n,i)) for i in fresh}
        n.pages.update(additions);j=0
        while offset<end:
            page=offset//PAGE;start=offset%PAGE;k=min(end-offset,PAGE-start)
            n.pages[page][start:start+k]=data[j:j+k];offset+=k;j+=k
        n.size=max(n.size,end);n.mtime_ns+=1;return j
    def write(self,peer,h,data):
        d=self._desc(peer,h)
        if not d.access:fail(errno.EBADF)
        offset=d.node.size if d.append else d.offset
        count=self._write(d.node,offset,data)
        if count:d.offset=offset+count
        return count
    def pwrite(self,peer,h,offset,data):
        d=self._desc(peer,h)
        if not d.access:fail(errno.EBADF)
        return self._write(d.node,d.node.size if d.append else offset,data)
    def _truncate(self,n,size):
        self._writable(n)
        if type(size) is not int or size<0:fail(errno.EINVAL)
        if size>self._cap(n):fail(errno.EFBIG)
        if n.kind==Kind.SECTION and sum(x.size for x in self.nodes.values() if x.kind==Kind.SECTION)+max(0,size-n.size)>SECTION_TOTAL_MAX:fail(errno.ENOSPC)
        self._limits(0,max(0,size-n.size) if n.prefix else 0)
        if size<n.size:
            n.base_limit=min(n.base_limit,size)
            for i in list(n.pages):
                if i*PAGE>=size:
                    n.pages[i][:]=bytes(PAGE);del n.pages[i]
                elif (i+1)*PAGE>size:
                    start=size-i*PAGE;n.pages[i][start:]=bytes(PAGE-start)
        if n.size!=size:n.mtime_ns+=1
        n.size=size
    def ftruncate(self,peer,h,size):
        d=self._desc(peer,h)
        if not d.access:fail(errno.EBADF)
        self._truncate(d.node,size)
    def seek(self,peer,h,offset,whence=0):
        d=self._desc(peer,h)
        if type(offset) is not int or whence not in (0,1,2):fail(errno.EINVAL)
        if d.node.kind==Kind.DIR:
            if whence!=0 or offset!=0:fail(errno.EINVAL)
        pos=(0 if whence==0 else d.offset if whence==1 else d.node.size)+offset
        if not 0<=pos<=FILE_MAX:fail(errno.EINVAL)
        d.offset=pos;return pos
    def getdents(self,peer,h,count):
        d=self._desc(peer,h)
        if d.node.kind!=Kind.DIR:fail(errno.ENOTDIR)
        if type(count) is not int or not 1<=count<=128:fail(errno.EINVAL)
        p=self._path_for(d.node);prefix=p.rstrip("/")+"/"
        names=sorted(x[len(prefix):] for x in self.paths if x.startswith(prefix) and x!=p and "/" not in x[len(prefix):])
        start=d.offset;part=names[start:start+count];d.offset+=len(part)
        return [(x,self._stat_node(self._lookup(prefix+x))) for x in part]
    def dup(self,peer,h,cloexec=False):
        return self._holder(peer,self._desc(peer,h),cloexec)
    def _gc(self,n):
        if not n.linked and n.refs==0:
            for b in n.pages.values():b[:]=bytes(PAGE)
            n.pages.clear();self.nodes.pop(n.oid,None)
    def _drop(self,d):
        d.refs-=1
        if d.refs<0:raise AssertionError("description references")
        if not d.refs:d.node.refs-=1;self._gc(d.node)
    def close_handle(self,peer,h):
        d=self._desc(peer,h);del self.handles[h];self._drop(d)
    def unlink(self,peer,path,dirfd=None):
        p=self._resolve(peer,path,dirfd,follow=False);n=self._lookup(p)
        if n.kind==Kind.DIR:fail(errno.EISDIR)
        if not n.mutable:fail(errno.EROFS)
        del self.paths[p];n.linked=False;self._gc(n)
    def rename(self,peer,a,b,dirfd=None):
        x=self._resolve(peer,a,dirfd,follow=False);y=self._resolve(peer,b,dirfd,missing=True,follow=False);n=self._lookup(x)
        if not n.mutable or n.kind!=Kind.PREFIX or not under_prefix(y) or y==PF444_PATH:fail(errno.EROFS)
        if x==y:return
        if y in self.paths:
            old=self._lookup(y)
            if not old.mutable or old.kind!=Kind.PREFIX:fail(errno.EROFS)
            del self.paths[y];old.linked=False;self._gc(old)
        del self.paths[x];self.paths[y]=n.oid
    def section(self,peer,size):
        self._peer(peer)
        if type(size) is not int or not 0<=size<=SECTION_MAX:fail(errno.EINVAL)
        if len(self.handles)>=MAX_HANDLES:fail(errno.EMFILE)
        n=self._new(None,Kind.SECTION,0o600,size)
        return self._open_node(peer,n,O_RDWR)
    def issue(self,source,h,dest,kind):
        self._peer(source);self._peer(dest);d=self._desc(source,h)
        if source==dest or not isinstance(kind,Kind) or kind!=d.node.kind or d.node.kind==Kind.LINK:fail(errno.EACCES)
        if len(self.tickets)>=MAX_TICKETS:fail(errno.ENOSPC)
        t=Ticket(self.session,secrets.token_bytes(32));d.refs+=1;self.tickets[t]=(dest,d,kind)
        return t
    def receive(self,dest,t,kind,cloexec=False):
        self._peer(dest)
        if not isinstance(t,Ticket) or t.session!=self.session or t not in self.tickets:fail(errno.EBADF)
        target,d,actual=self.tickets[t]
        if target!=dest or not isinstance(kind,Kind) or actual!=kind:fail(errno.EACCES)
        h=self._holder(dest,d,cloexec);del self.tickets[t];self._drop(d);return h
    def close(self):
        if self.closed:return
        for t,(peer,d,kind) in list(self.tickets.items()):self._drop(d)
        self.tickets.clear()
        for h,(d,cloexec) in list(self.handles.items()):self._drop(d)
        self.handles.clear()
        for n in self.nodes.values():
            for b in n.pages.values():b[:]=bytes(PAGE)
            n.pages.clear()
        self.paths.clear();self.nodes.clear();self.peers.clear();self.closed=True;self.session=b""
        self.store.close()
