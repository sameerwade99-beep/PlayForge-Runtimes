"""Host-only proof: immutable signed model ZIP slice -> bounded pipe -> cache guest.
No Android package, Wine, game, arbitrary executable or policy change."""
import ctypes,errno,fcntl,hashlib,os,pathlib,re,select,signal,stat,struct,time,zipfile
root=pathlib.Path.cwd()
bundle=root/'model-installed/base-resource.zip'
asset=(root/'guest.data').read_bytes()
engine=str(root/'build/qemu-x86_64')
report=root/'report'
class Identity(ctypes.Structure):
    _fields_=[('dev',ctypes.c_uint64),('ino',ctypes.c_uint64),('size',ctypes.c_uint64),('mode',ctypes.c_uint32),('uid',ctypes.c_uint32)]
def ident(st):return Identity(st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_uid)
lib=ctypes.CDLL(str(root/'libasset-reader.so'),use_errno=True)
lib.pf450_read_fixed_asset.argtypes=[ctypes.c_int,ctypes.c_uint64,ctypes.c_uint64,ctypes.POINTER(Identity),ctypes.c_void_p,ctypes.c_size_t]
lib.pf450_read_fixed_asset.restype=ctypes.c_int
def slice_read(fd,offset,length,x):
    b=ctypes.create_string_buffer(len(asset))
    rc=lib.pf450_read_fixed_asset(fd,offset,length,ctypes.byref(x),b,len(asset))
    return rc,ctypes.get_errno(),b.raw
original_hash=hashlib.sha256(bundle.read_bytes()).hexdigest()
with zipfile.ZipFile(bundle) as z:
    a=z.getinfo('assets/fixed-guest.data')
    assert a.compress_type==zipfile.ZIP_STORED and a.file_size==len(asset) and z.read(a)==asset
    with bundle.open('rb') as f:
        f.seek(a.header_offset);header=f.read(30)
    assert header[:4]==b'PK\x03\x04'
    name_len,extra_len=struct.unpack_from('<HH',header,26)
    offset=a.header_offset+30+name_len+extra_len
assert bundle.read_bytes()[offset:offset+len(asset)]==asset
st=bundle.stat();assert st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o444 and bundle.parent.stat().st_uid==0 and not os.access(bundle,os.W_OK)
try:
    w=os.open(bundle,os.O_WRONLY);os.close(w);raise AssertionError('model package writable')
except OSError as e:assert e.errno in (errno.EACCES,errno.EPERM)
fd=os.open(bundle,os.O_RDONLY|os.O_CLOEXEC)
try:
    x=ident(st);pos=os.lseek(fd,0,os.SEEK_CUR)
    rc,e,verified=slice_read(fd,offset,len(asset),x)
    assert rc==0 and verified==asset and os.lseek(fd,0,os.SEEK_CUR)==pos
    cases=[
        ('wrong_offset',offset+1,len(asset),x),
        ('wrong_length',offset,len(asset)-1,x),
        ('offset_overflow',2**64-1,len(asset),x),
        ('wrong_inode',offset,len(asset),Identity(x.dev,x.ino+1,x.size,x.mode,x.uid)),
        ('wrong_size',offset,len(asset),Identity(x.dev,x.ino,x.size+1,x.mode,x.uid)),
    ]
    for name,off,size,identification in cases:
        rc,e,b=slice_read(fd,off,size,identification)
        assert rc==-1 and b==bytes(len(asset)),(name,rc,e)
        print('PF450_ASSET_HOST_SOURCE_EXPECTED_DENY',name,e)
    link=os.open('/proc/self/fd/'+str(fd),os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        rc,e,b=slice_read(link,offset,len(asset),ident(os.fstat(link)))
        assert rc==-1 and b==bytes(len(asset))
        print('PF450_ASSET_HOST_SOURCE_EXPECTED_DENY symlink_opath',e)
    finally:os.close(link)
finally:os.close(fd)
copy=root/'mutable-source.zip';copy.write_bytes(bundle.read_bytes())
for flags,name in [(os.O_RDWR,'writable_fd'),(os.O_RDONLY,'untrusted_owner')]:
    f=os.open(copy,flags|os.O_CLOEXEC)
    try:
        rc,e,b=slice_read(f,offset,len(asset),ident(os.fstat(f)))
        assert rc==-1 and b==bytes(len(asset))
        print('PF450_ASSET_HOST_SOURCE_EXPECTED_DENY',name,e)
    finally:os.close(f)
wrong=root/'model-installed/altered-resource.zip'
wf=os.open(wrong,os.O_RDONLY|os.O_CLOEXEC)
try:
    rc,e,b=slice_read(wf,offset,len(asset),ident(os.fstat(wf)))
    assert rc==-1 and e==errno.EBADMSG and b==bytes(len(asset)),(rc,e)
    print('PF450_ASSET_HOST_SOURCE_EXPECTED_DENY wrong_hash',e)
finally:os.close(wf)
print('PF450_ASSET_HOST_ROOT_OWNED_IMMUTABLE_MODEL_EXACT_SLICE_OK_SOURCE_FD_CLOSED')
if os.environ.get('PF450_SOURCE_ONLY')=='1':
    raise SystemExit(0)

def launch(args,payload=None,extra=None,bad_regular=False,env=None):
    ri,wi=os.pipe();ro,wo=os.pipe();re,we=os.pipe()
    if payload is None:sr=sw=-1
    elif bad_regular:sr=os.open(bundle,os.O_RDONLY|os.O_CLOEXEC);sw=-1
    else:sr,sw=os.pipe()
    inputs=[ri,wo,we]+([sr] if sr>=0 else [])
    held=[fcntl.fcntl(n,fcntl.F_DUPFD_CLOEXEC,64) for n in inputs]
    extra_copy=fcntl.fcntl(extra,fcntl.F_DUPFD_CLOEXEC,64) if extra is not None else -1
    pid=os.fork()
    if pid==0:
        try:
            for i,n in enumerate(held):os.dup2(n,i)
            if extra_copy>=0:os.dup2(extra_copy,33)
            for entry in os.listdir('/proc/self/fd'):
                n=int(entry)
                if n>=len(held) and (extra_copy<0 or n!=33):
                    try:os.close(n)
                    except OSError as e:
                        if e.errno!=errno.EBADF:raise
            import resource
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            os.execve(engine,[engine,*args],{'LC_ALL':'C'} if env is None else env)
        except BaseException as e:
            os.write(2,repr(e).encode());os._exit(127)
    for n in [ri,wo,we,*held]+([sr] if sr>=0 else [])+([extra_copy] if extra_copy>=0 else []):os.close(n)
    if sw>=0:
        try:
            os.set_blocking(sw,False);done=0;deadline=time.monotonic()+15
            while done<len(payload):
                assert time.monotonic()<deadline,'payload pipe timeout'
                _,ready,_=select.select([],[sw],[],0.2)
                if ready:
                    try:done+=os.write(sw,payload[done:])
                    except BlockingIOError:continue
                    except BrokenPipeError:break
        finally:os.close(sw)
    return pid,wi,ro,re

def collect(p,positive=False):
    pid,wi,ro,stderr_fd=p;out=bytearray();err=bytearray();fds={ro:out,stderr_fd:err};status=None
    deadline=time.monotonic()+25
    try:
        if positive:
            while not re.search(rb'PF450_ASSET_GUEST_RX_SMC_OK_42_43 addr=[0-9a-f]{16}\n',out) or not re.search(rb'PF450_ASSET_HOST_GUEST_BASE=0x[0-9a-f]+\n',err):
                assert time.monotonic()<deadline,(out,err)
                for n in select.select(list(fds),[],[],0.2)[0]:
                    b=os.read(n,4096);assert b,(out,err);fds[n].extend(b)
            base=int(re.search(rb'PF450_ASSET_HOST_GUEST_BASE=0x([0-9a-f]+)',err).group(1),16)
            addr=int(re.search(rb'addr=([0-9a-f]{16})',out).group(1),16)
            rows=[]
            text=(pathlib.Path('/proc')/str(pid)/'maps').read_text()
            (report/'host-maps.txt').write_text(text)
            for line in text.splitlines():
                fields=line.split(None,5);lo,hi=(int(v,16) for v in fields[0].split('-'));perm=fields[1];path=fields[5] if len(fields)>5 else ''
                assert not ('w' in perm and 'x' in perm),line
                assert str(bundle) not in path and '/memfd:pf450-guest-data' not in path,line
                rows.append((lo,hi,perm,fields[3],fields[4],path))
            def data_only(lo,hi):
                pos=lo
                while pos<hi:
                    found=[r for r in rows if r[0]<=pos<r[1]]
                    assert len(found)==1,(hex(pos),found)
                    r=found[0];assert 'x' not in r[2] and '/memfd:tcg-jit' not in r[5],r
                    assert r[5]=='' or r[5].startswith('[anon:'),r
                    pos=min(hi,r[1])
            phoff=struct.unpack_from('<Q',asset,32)[0];entsize,count=struct.unpack_from('<HH',asset,54)
            for i in range(count):
                typ,flags,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',asset,phoff+i*entsize)
                if typ==1 and ms:data_only(base+va,base+va+ms)
            data_only(base+addr,base+addr+4096)
            jit=[r for r in rows if '/memfd:tcg-jit' in r[5]]
            rw=[r for r in jit if 'w' in r[2] and 'x' not in r[2]]
            rx=[r for r in jit if 'x' in r[2] and 'w' not in r[2]]
            assert rw and rx and any(a[3:5]==b[3:5] and a[0]!=b[0] for a in rw for b in rx),(rw,rx)
            links=[]
            for x in (pathlib.Path('/proc')/str(pid)/'fd').iterdir():
                try:links.append(os.readlink(x))
                except FileNotFoundError:pass
            assert not any(str(bundle) in x or 'guest.data' in x or 'fixture.bin' in x for x in links),links
            (report/'host-fd-scope.txt').write_text('no model archive or guest source fd in paused child\n')
            os.write(wi,b'y')
        os.close(wi);wi=-1
        while fds or status is None:
            assert time.monotonic()<deadline,(out,err)
            if fds:
                for n in select.select(list(fds),[],[],0.1)[0]:
                    b=os.read(n,4096)
                    if b:
                        fds[n].extend(b);assert len(out)+len(err)<65536
                    else:fds.pop(n);os.close(n)
            if status is None:
                w,s=os.waitpid(pid,os.WNOHANG)
                if w:status=os.waitstatus_to_exitcode(s)
        return status,bytes(out),bytes(err)
    finally:
        if wi>=0:os.close(wi)
        for n in fds:os.close(n)
        if status is None:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
rc,out,err=collect(launch(['--version']));assert rc==0 and b'11.1.4' in out
rc,out,err=collect(launch(['--pf450-asset-positive'],verified),True)
assert rc==0 and b'PF450_ASSET_FIXED_PIPE_SHA_ELF_OK SOURCE_PIPE_CLOSED_BEFORE_LOADER' in err,(rc,out,err)
print('PF450_ASSET_HOST_RX42_SMC43_ANON_GUEST_NX_HOST_MAPS_SPLIT_WX_NO_SOURCE_FD_OK')
rc,out,err=collect(launch(['--pf450-asset-nx'],verified))
assert rc==-11 and b'PF450_ASSET_NX_UNEXPECTED_EXECUTION' not in out and b'PF450_ASSET_FIXED_PIPE_SHA_ELF_OK' in err,(rc,out,err)
print('PF450_ASSET_HOST_GUEST_NX_GENUINE_SIGSEGV_OK')
cases=[
    ('truncated',['--pf450-asset-positive'],verified[:-1],None,False,None,'PIPE_TRUNCATED'),
    ('extra_bytes',['--pf450-asset-positive'],verified+b'X',None,False,None,'PIPE_EXTRA_OR_ERROR'),
    ('wrong_hash',['--pf450-asset-positive'],bytes([verified[0]^1])+verified[1:],None,False,None,'INPUT_HASH'),
    ('missing_pipe',['--pf450-asset-positive'],None,None,False,None,'INVENTORY'),
    ('regular_source_fd',['--pf450-asset-positive'],verified,None,True,None,'INVENTORY'),
    ('arbitrary_arg',['/untrusted/guest'],verified,None,False,None,'ARGS'),
    ('extra_arg',['--pf450-asset-positive','untrusted'],verified,None,False,None,'ARGS'),
    ('unsafe_env',['--pf450-asset-positive'],verified,None,False,{'LC_ALL':'C','QEMU_CPU':'max'},'ENV'),
    ('extra_fd',['--pf450-asset-positive'],verified,0,False,None,'INVENTORY')
]
for name,args,payload,extra,bad,env,why in cases:
    rc,out,err=collect(launch(args,payload,extra,bad,env))
    assert rc==64 and ('PF450_ASSET_DENY_'+why).encode() in err and b'PF450_ASSET_FIXED_PIPE_SHA_ELF_OK' not in err,(name,rc,out,err)
    print('PF450_ASSET_HOST_CHILD_EXPECTED_DENY',name,why)
assert hashlib.sha256(bundle.read_bytes()).hexdigest()==original_hash and verified==asset
print('PF450_ASSET_HOST_SIGNED_MODEL_SOURCE_UNCHANGED_OK')
print('PF450_ASSET_HOST_PROOF_COMPLETE_NO_ANDROID_APK_NO_WINE_NO_FPS')
