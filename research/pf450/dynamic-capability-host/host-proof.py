"""Host-only fixed two-image capability proof. No Android/Wine/app build."""
import ctypes,errno,fcntl,hashlib,os,pathlib,re,select,signal,socket,stat,struct,tempfile,time,zipfile
root=pathlib.Path.cwd();engine=str(root/'build/qemu-x86_64')
pack=(root/'pack.bin').read_bytes();bundle=root/'model-installed/base-resource.zip'
orig=hashlib.sha256(bundle.read_bytes()).hexdigest()
with zipfile.ZipFile(bundle) as z:
    a=z.getinfo('assets/fixed-pack.data');assert a.compress_type==0 and z.read(a)==pack
    raw=bundle.read_bytes();n,e=struct.unpack_from('<HH',raw,a.header_offset+26);offset=a.header_offset+30+n+e
assert bundle.stat().st_uid==0 and stat.S_IMODE(bundle.stat().st_mode)==0o444 and not os.access(bundle,os.W_OK)
f=os.open(bundle,os.O_RDONLY|os.O_CLOEXEC);x=os.fstat(f);assert x.st_ino==bundle.stat().st_ino and not (x.st_mode&0o222)
verified=os.pread(f,len(pack),offset);assert verified==pack and os.fstat(f).st_ino==x.st_ino;os.close(f)
libc=ctypes.CDLL(None,use_errno=True);assert libc.prctl(36,1,0,0,0)==0
def pipe():return os.pipe2(os.O_CLOEXEC)
def safe_close(fd):
    try:os.close(fd)
    except OSError as e:
        if e.errno!=errno.EBADF:raise
def write_all(fd,data,seconds=10):
    os.set_blocking(fd,False);n=0;end=time.monotonic()+seconds
    try:
        while n<len(data):
            assert time.monotonic()<end,'input timeout'
            if select.select([],[fd],[],.1)[1]:
                try:n+=os.write(fd,data[n:])
                except BlockingIOError:continue
                except BrokenPipeError:break
    finally:os.close(fd)
    return n
def make_child(role,inputs,argv=None,extra=False):
    held=[fcntl.fcntl(n,fcntl.F_DUPFD_CLOEXEC,64) for n in inputs]
    parent=os.getpid();pid=os.fork()
    if pid==0:
        try:
            assert libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==parent
            assert libc.prctl(38,1,0,0,0)==0
            for i,n in enumerate(held):os.dup2(n,i)
            if extra:os.dup2(0,33)
            for x in os.listdir('/proc/self/fd'):
                n=int(x)
                if n>=len(held) and (not extra or n!=33):safe_close(n)
            import resource
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            os.execve(engine,[engine,argv or ('--pf450-dyn-client' if role==1 else '--pf450-dyn-server')],{'LC_ALL':'C'})
        except BaseException as e:
            os.write(2,repr(e).encode());os._exit(127)
    for fd in held:os.close(fd)
    return pid
def spawn_pair(bad=None):
    pair=socket.socketpair()
    for x in pair:x.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    extra_pair=socket.socketpair()
    pr,pw=pipe();scratch,path=tempfile.mkstemp(prefix='pf450-dyn-scratch-');os.unlink(path);os.ftruncate(scratch,8192)
    st=os.fstat(scratch);ps=os.fstat(pr);ss=os.fstat(extra_pair[0].fileno())
    slots=[]
    for i in range(2):
        ri,wi=pipe();ro,wo=pipe();re,we=pipe();si,sw=pipe()
        slots.append([ri,wi,ro,wo,re,we,si,sw])
    procs=[]
    for i in range(2):
        ri,wi,ro,wo,re,we,si,sw=slots[i]
        inp=[ri,wo,we,si,pair[i].fileno(),scratch]+([pr,pw,extra_pair[0].fileno(),extra_pair[1].fileno()] if i==0 else [])
        pid=make_child(i+1,inp,'--arbitrary' if bad=='argv' and i==0 else None,bad=='extra_fd' and i==0)
        procs.append({'pid':pid,'pidfd':os.pidfd_open(pid),'stdin':wi,'out':ro,'err':re,'stdout':bytearray(),'stderr':bytearray(),'status':None})
    for slot in slots:
        for i in (0,3,5,6):os.close(slot[i])
    for x in [*pair,*extra_pair]:x.close()
    os.close(pr);os.close(pw)
    for i,p in enumerate(procs):
        h=[0x504634353044594e,procs[1-i]['pid'],os.getuid(),st.st_dev,st.st_ino,ps.st_dev,ps.st_ino,ss.st_dev,ss.st_ino]
        data=pack
        if i==0:
            if bad=='hash':data=bytes([data[0]^1])+data[1:]
            elif bad=='extra':data+=b'x'
            elif bad=='truncated':data=data[:-1]
            elif bad=='cap':h[6]+=1
        write_all(slots[i][7],struct.pack('<9Q',*h)+data)
    return procs,scratch,st
def pump(ps,timeout,ready=False):
    end=time.monotonic()+timeout
    while True:
        if ready and all(b'CAPS_READY\n' in p['stdout'] for p in ps):return
        if all(p['status'] is not None and p['out']<0 and p['err']<0 for p in ps):return
        if time.monotonic()>=end:raise AssertionError(('timeout',[(p['status'],bytes(p['stdout']),bytes(p['stderr'])) for p in ps]))
        fds={p[key]:(p,key,dest) for p in ps for key,dest in [('out','stdout'),('err','stderr')] if p[key]>=0}
        if fds:
            for fd in select.select(list(fds),[],[],.05)[0]:
                p,k,dest=fds[fd];b=os.read(fd,4096)
                if b:
                    p[dest].extend(b);assert len(p[dest])<65536
                else:os.close(fd);p[k]=-1
        else:time.sleep(.025)
        for p in ps:
            if p['status'] is None:
                w,s=os.waitpid(p['pid'],os.WNOHANG)
                if w:p['status']=os.waitstatus_to_exitcode(s)
        if ready and any(p['status'] is not None for p in ps):raise AssertionError(('premature',[(p['status'],bytes(p['stdout']),bytes(p['stderr'])) for p in ps]))
def destroy(ps):
    for p in ps:
        if p['status'] is None:
            try:signal.pidfd_send_signal(p['pidfd'],signal.SIGKILL)
            except ProcessLookupError:pass
    pump(ps,5)
    for p in ps:
        for k in ('stdin','pidfd','out','err'):
            if p[k]>=0:safe_close(p[k]);p[k]=-1
def data_range(rows,lo,hi,anonymous=True):
    pos=lo
    while pos<hi:
        found=[r for r in rows if r[0]<=pos<r[1]]
        assert len(found)==1,(hex(pos),found)
        r=found[0];assert 'x' not in r[2],r
        if anonymous:assert r[5]=='' or r[5].startswith('[anon:'),r
        pos=min(hi,r[1])
def elf_ranges(data,bias):
    off=struct.unpack_from('<Q',data,32)[0];sz,c=struct.unpack_from('<HH',data,54)
    assert sz==56
    for i in range(c):
        typ,flags,fo,va,pa,fs,ms,al=struct.unpack_from('<IIQQQQQQ',data,off+i*sz)
        if typ==1 and ms:yield bias+va,bias+va+ms
def maps(ps,st):
    for role,p in enumerate(ps,1):
        err=bytes(p['stderr'])
        def field(name):
            m=re.search(name+b'=0x([0-9a-f]+)',err);assert m,(name,err);return int(m[1],16)
        base=field(b'PF450_DYN_HOST_GUEST_BASE');main=field(b'PF450_DYN_MAIN_BIAS');interp=field(b'PF450_DYN_INTERP_BIAS');scratch=field(b'PF450_DYN_SCRATCH_ADDR')
        text=(pathlib.Path('/proc')/str(p['pid'])/'maps').read_text();rows=[]
        (root/'report'/f'host-maps-role{role}.txt').write_text(text)
        for line in text.splitlines():
            f=line.split(None,5);lo,hi=(int(v,16) for v in f[0].split('-'));r=(lo,hi,f[1],f[3],int(f[4]),f[5] if len(f)>5 else '',int(f[2],16))
            assert not ('w' in r[2] and 'x' in r[2]),r
            assert 'base-resource.zip' not in r[5] and 'pack.bin' not in r[5],r
            rows.append(r)
        for a,b in elf_ranges((root/('client' if role==1 else 'server')).read_bytes(),base+main):data_range(rows,a,b)
        for a,b in elf_ranges((root/'interpreter').read_bytes(),base+interp):data_range(rows,a,b)
        dso=re.findall(rb'PF450_DYN_DSO_MAP=0x([0-9a-f]+):(\d+)',err);assert dso,err
        for a,n in dso:data_range(rows,base+int(a,16),base+int(a,16)+int(n))
        data_range(rows,base+scratch,base+scratch+4096,False)
        sr=[r for r in rows if r[4]==st.st_ino and tuple(int(v,16) for v in r[3].split(':'))==(os.major(st.st_dev),os.minor(st.st_dev))]
        assert len(sr)==2 and {r[6] for r in sr}=={0,4096} and all('w' in r[2] and 'x' not in r[2] and r[1]-r[0]==4096 for r in sr),sr
        jit=[r for r in rows if '/memfd:tcg-jit' in r[5]];rw=[r for r in jit if 'w' in r[2] and 'x' not in r[2]];rx=[r for r in jit if 'x' in r[2] and 'w' not in r[2]]
        assert rw and rx and any(a[3:5]==b[3:5] for a in rw for b in rx)
        fds=[]
        for x in (pathlib.Path('/proc')/str(p['pid'])/'fd').iterdir():
            target=os.readlink(x);fds.append(target)
            assert 'base-resource.zip' not in target and 'pack.bin' not in target and not os.path.isdir(x),target
            assert target.startswith(('pipe:','socket:','anon_inode:')) or 'pf450-dyn-scratch-' in target,target
        print('PF450_DYN_HOST_MAPS_ALL_GUEST_NX_SPLIT_WX_TYPED_FD_OK role',role)
def run(mode='positive'):
    ps,fd,st=spawn_pair()
    try:
        pump(ps,20,True);maps(ps,st);assert struct.unpack('<Q',os.pread(fd,8,0))[0]==0x12345679
        if mode=='cancel':
            destroy(ps);assert all(p['status']==-9 for p in ps)
        else:
            for i,p in enumerate(ps):
                os.write(p['stdin'],b'n' if mode=='nx' and i==0 else b'y');os.close(p['stdin']);p['stdin']=-1
            pump(ps,10)
            assert [p['status'] for p in ps]==([-11,0] if mode=='nx' else [0,0]),[(p['status'],p['stdout'],p['stderr']) for p in ps]
            assert all(b'PF450_DYNAMIC_NX_UNEXPECTED' not in p['stdout'] for p in ps)
        print('PF450_DYN_HOST_PAIR',mode,'REAPED_AND_EOF',[(p['status']) for p in ps])
    finally:destroy(ps);os.close(fd)
run();run('nx');run('cancel')
for case,why in [('argv','ARGS'),('extra_fd','INVENTORY'),('hash','PACK_SHA'),('extra','SOURCE_END'),('truncated','SOURCE_TRUNCATED'),('cap','CAP_IDENTITY')]:
    ps,fd,st=spawn_pair(case)
    try:
        end=time.monotonic()+8
        while ps[0]['status'] is None:
            if time.monotonic()>end:raise AssertionError((case,'negative timeout'))
            p=ps[0];f=[x for x in (p['out'],p['err']) if x>=0]
            for x in select.select(f,[],[],.1)[0]:
                key='out' if x==p['out'] else 'err';b=os.read(x,4096)
                if b:p['stdout' if key=='out' else 'stderr'].extend(b)
                else:os.close(x);p[key]=-1
            w,r=os.waitpid(p['pid'],os.WNOHANG)
            if w:p['status']=os.waitstatus_to_exitcode(r)
        assert ps[0]['status']==64 and ('PF450_DYN_DENY_'+why).encode() in ps[0]['stderr'],(case,ps[0])
        print('PF450_DYN_HOST_NEGATIVE',case,why)
    finally:destroy(ps);os.close(fd)
assert hashlib.sha256(bundle.read_bytes()).hexdigest()==orig
print('PF450_DYN_HOST_COMPLETE_NO_ANDROID_NO_WINE_NO_FPS')
