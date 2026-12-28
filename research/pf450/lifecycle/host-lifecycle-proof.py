"""Host-only native supervisor/producer/launcher lifecycle proof."""
import ctypes
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import re
import select
import signal
import stat
import time

root=Path.cwd()
native=root/'native'
supervisor=str(native/'pf450-supervisor')
launcher=str(native/'libplayforge_pf450_launcher.so')
engine=native/'libplayforge_qemu_user_fixed_research.so'
guest=(root/'guest.data').read_bytes();data=(root/'fixture.data').read_bytes()
lib=ctypes.CDLL(str(native/'libproducer.so'),use_errno=True)
lib.pf450_make_fixed_data.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t]
lib.pf450_make_fixed_data.restype=ctypes.c_int
def produce(which,b):
    buf=ctypes.create_string_buffer(b,len(b))
    fd=lib.pf450_make_fixed_data(which,buf,len(b))
    assert fd>=0,ctypes.get_errno()
    assert os.fstat(fd).st_mode&0o7777==0o400
    assert fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY
    assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&0x2f==0x2f
    assert os.pread(fd,len(b),0)==b
    return fd
def denied_produce(which,b):
    buf=ctypes.create_string_buffer(b,len(b));assert lib.pf450_make_fixed_data(which,buf,len(b))==-1
for w,b in [(0,guest[:-1]),(0,bytes([guest[0]^1])+guest[1:]),(2,data),(1,guest)]:
    denied_produce(w,b)
print("PF450_NATIVE_PRODUCER_WRONG_TYPE_HASH_SIZE_DENIED")
# Adopt child of deliberately terminated supervisor for the host-only death test.
libc=ctypes.CDLL(None,use_errno=True);assert libc.prctl(36,1,0,0,0)==0
def start(binary,args,fds=(),extra=None):
    ri,wi=os.pipe();ro,wo=os.pipe();re,we=os.pipe()
    held=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,64) for x in (ri,wo,we,*fds)]
    extra_hold=fcntl.fcntl(extra,fcntl.F_DUPFD_CLOEXEC,64) if extra is not None else -1
    pid=os.fork()
    if pid==0:
        try:
            for i,fd in enumerate(held):os.dup2(fd,i)
            if extra_hold>=0:os.dup2(extra_hold,33)
            for f in os.listdir('/proc/self/fd'):
                n=int(f)
                if n>=len(held) and (extra_hold<0 or n!=33):
                    try:os.close(n)
                    except OSError as e:
                        if e.errno!=errno.EBADF:raise
            import resource
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            os.execve(binary,[binary,*args],{'LC_ALL':'C'})
        except BaseException as e:
            os.write(2,repr(e).encode());os._exit(127)
    for n in [ri,wo,we,*held]+([extra_hold] if extra_hold>=0 else []):os.close(n)
    return pid,wi,ro,re
def read_until(p,marker,timeout=12):
    output=bytearray();deadline=time.monotonic()+timeout
    while marker not in output:
        assert time.monotonic()<deadline,output
        read,_,_=select.select([p[2]],[],[],0.2)
        if read:
            v=os.read(p[2],4096);assert v,output;output.extend(v)
            assert len(output)<65536
    return bytes(output)
def finish(p,prior=b'',close_in=True):
    pid,wi,ro,re=p
    if close_in and wi>=0:os.close(wi);wi=-1
    out=bytearray(prior);err=bytearray();fds={ro:out,re:err}
    deadline=time.monotonic()+12;status=None
    try:
        while fds or status is None:
            assert time.monotonic()<deadline,(out,err)
            for fd in select.select(list(fds),[],[],0.1)[0]:
                v=os.read(fd,4096)
                if v:fds[fd].extend(v)
                else:fds.pop(fd);os.close(fd)
            if status is None:
                w,s=os.waitpid(pid,os.WNOHANG)
                if w:status=os.waitstatus_to_exitcode(s)
        return status,bytes(out),bytes(err)
    finally:
        if wi>=0:os.close(wi)
        for fd in fds:os.close(fd)
        if status is None:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)
def check(mode,expected,paused=None):
    fds=() if mode=='version' else (produce(0,guest),produce(1,data))
    try:
        p=start(supervisor,[mode],fds)
        prior=b''
        if mode=='pause':
            prior=read_until(p,b'PF450_SUPERVISOR_PAUSED pid=')
            # Ensure full marker line before interpreting.
            if not prior.endswith(b'\n'):
                prior+=read_until(p,b'\n')
            if paused=='cancel':os.write(p[1],b'c')
            elif paused=='owner_death':
                os.close(p[1]);p=(p[0],-1,p[2],p[3])
        rc,out,err=finish(p,prior,close_in=False)
        assert rc==0 and ('outcome='+str(expected)+' reaped=1').encode() in out,(mode,paused,rc,out,err)
        if expected in [0,1]:assert b'eof=1' in out,(out,err)
        else:assert b'eof=0' in out,(out,err)
        if mode in ['positive','pause']:
            assert b'maps=1' in out and b'PF450_SUPERVISOR_EXACT_LIVE_PIDFD_OBSERVER_OK' in out,(out,err)
        print("PF450_NATIVE_SUPERVISOR_HOST_OK",mode,paused,out.decode().strip().splitlines()[-1])
        if fds:
            assert os.pread(fds[0],len(guest),0)==guest and os.pread(fds[1],len(data),0)==data
    finally:
        for fd in fds:os.close(fd)
check('version',0)
check('positive',0)
check('nx',1)
check('pause',2,'cancel')
check('pause',3,'owner_death')
check('pause',4,'timeout')
# Real parent-process death rather than merely closing its control pipe.
g=produce(0,guest);d=produce(1,data)
p=start(supervisor,['pause'],(g,d))
try:
    marker=read_until(p,b'PF450_SUPERVISOR_PAUSED pid=')
    if not marker.endswith(b'\n'):marker+=read_until(p,b'\n')
    child=int(re.search(rb'pid=(\d+)',marker).group(1))
    pidfd=os.pidfd_open(child)
    os.kill(p[0],signal.SIGKILL)
    w,s=os.waitpid(p[0],0);assert w==p[0] and os.waitstatus_to_exitcode(s)==-9
    poll=select.poll();poll.register(pidfd,select.POLLIN)
    assert poll.poll(3000),'child survived supervisor death'
    w,s=os.waitpid(child,0);assert w==child and os.waitstatus_to_exitcode(s)==-9
    os.close(pidfd)
    assert b'PF450_SUPERVISOR_EXACT_LIVE_PIDFD_OBSERVER_OK' in marker
    print('PF450_NATIVE_REAL_PARENT_DEATH_PDEATHSIG_CHILD_REAP_OK_HOST_ONLY')
    print('PF450_NATIVE_EXACT_PIDFD_OBSERVER_HOST_OK')
finally:
    for fd in [p[1],p[2],p[3],g,d]:os.close(fd)
# Launcher-only denials. Parent PID is intentionally wrong or nonmatching, or
# exact host permissionless fixture wrapper is moved to an unexpected path.
def reject(binary,args,category,extra=None):
    p=start(binary,args,extra=extra)
    rc,out,err=finish(p,close_in=False)
    assert rc==64 and ('PF450_LAUNCH_DENY_'+category).encode() in err,(rc,out,err)
    print('PF450_NATIVE_LAUNCH_EXPECTED_DENY',category)
reject(launcher,['--version',str(os.getpid()+100000)],'PARENT')
reject(launcher,['/untrusted/host/program',str(os.getpid())],'ARGS')
x=os.open('/dev/null',os.O_RDONLY)
try:reject(launcher,['--version',str(os.getpid())],'FD_INVENTORY',x)
finally:os.close(x)
wrong=root/'wrong-native';wrong.mkdir()
copy=wrong/'libplayforge_pf450_launcher.so';copy.write_bytes(Path(launcher).read_bytes());copy.chmod(0o755)
reject(str(copy),['--version',str(os.getpid())],'NATIVE_DIR')
original=engine.read_bytes()
engine.rename(native/'engine-held')
try:
    engine.write_bytes(bytes([original[0]^1])+original[1:]);engine.chmod(0o755)
    reject(launcher,['--version',str(os.getpid())],'ENGINE_IDENTITY')
finally:
    engine.unlink();(native/'engine-held').rename(engine)
assert hashlib.sha256(engine.read_bytes()).digest()==hashlib.sha256(original).digest()
print("PF450_NATIVE_HOST_LIFECYCLE_PROOF_COMPLETE_NO_ANDROID_BINDER_OR_APK")
