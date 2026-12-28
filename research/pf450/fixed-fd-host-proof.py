"""Trusted HOST test producer. Refuses unsupported memfd semantics, no fallback."""
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import resource
import select
import signal
import stat
import sys
import time

root=Path.cwd()
engine=str(root/'build/qemu-x86_64')
guest=(root/'guest').read_bytes()
data=(root/'fixture.bin').read_bytes()
report=root/'report'
MFD_NOEXEC_SEAL=0x0008
F_SEAL_EXEC=0x0020
REQUIRED=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE|F_SEAL_EXEC

def make(payload, name, keep_rw=False, sealed=True):
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|MFD_NOEXEC_SEAL)
    try:
        assert os.write(fd,payload)==len(payload)
        os.fchmod(fd,0o400)
        if sealed:
            fcntl.fcntl(fd,fcntl.F_ADD_SEALS,REQUIRED)
            assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&REQUIRED==REQUIRED
        orig=os.fstat(fd)
        assert stat.S_IMODE(orig.st_mode)==0o400
        if keep_rw:
            os.lseek(fd,0,os.SEEK_SET)
            result=fd
            fd=-1
            return result
        # Producer owns this already-sealed object. Only it obtains a read-only
        # view; the child receives the view, never a path or writable handle.
        ro=os.open('/proc/self/fd/'+str(fd),os.O_RDONLY|os.O_CLOEXEC)
        try:
            check=os.fstat(ro)
            assert (orig.st_dev,orig.st_ino,orig.st_mode,orig.st_size)==(check.st_dev,check.st_ino,check.st_mode,check.st_size)
            assert fcntl.fcntl(ro,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY
            if sealed:
                assert fcntl.fcntl(ro,fcntl.F_GET_SEALS)&REQUIRED==REQUIRED
            assert os.pread(ro,len(payload),0)==payload
            return ro
        except:
            os.close(ro)
            raise
    finally:
        if fd>=0:
            os.close(fd)

def start(args, fds=(), env=None, extra=None):
    # Give the child only fixed pipe handles and explicitly requested data FDs.
    r0,w0=os.pipe()
    r1,w1=os.pipe()
    r2,w2=os.pipe()
    held=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,64) for x in (r0,w1,w2,*fds)]
    extra_copy=fcntl.fcntl(extra,fcntl.F_DUPFD_CLOEXEC,64) if extra is not None else -1
    pid=os.fork()
    if pid==0:
        try:
            for i,f in enumerate(held):
                os.dup2(f,i)
            if extra_copy>=0:
                os.dup2(extra_copy,33)
            for entry in os.listdir('/proc/self/fd'):
                n=int(entry)
                if n>=len(held) and n!=33:
                    try: os.close(n)
                    except OSError as e:
                        if e.errno != errno.EBADF: raise
            if extra_copy<0:
                try: os.close(33)
                except OSError as e:
                    assert e.errno==errno.EBADF
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            os.execve(engine,[engine,*args],env if env is not None else {'LC_ALL':'C'})
        except BaseException as e:
            os.write(2,('launcher error '+repr(e)).encode())
            os._exit(127)
    for n in [r0,w1,w2,*held]+([extra_copy] if extra_copy>=0 else []):
        os.close(n)
    return pid,w0,r1,r2

def finish(p, handshake=False):
    pid,w0,r1,r2=p
    deadline=time.monotonic()+25
    out=bytearray(); err=bytearray()
    pipes={r1:out,r2:err}
    status=None
    try:
        if handshake:
            while b'PF450_FD_GUEST_RX_AND_SMC_OK_42_43\n' not in out:
                assert time.monotonic()<deadline,'fixed guest handshake timeout'
                ready,_,_=select.select([r1,r2],[],[],1)
                for f in ready:
                    v=os.read(f,4096)
                    assert v, ('pre-handshake EOF',out,err)
                    pipes[f].extend(v)
            maps=Path('/proc')/str(pid)/'maps'
            m=maps.read_text()
            (report/'host-maps.txt').write_text(m)
            for name in ['pf450-guest-data','pf450-fixture-data']:
                rows=[line for line in m.splitlines() if '/memfd:'+name in line]
                assert rows and all('x' not in line.split()[1] for line in rows),rows
            jit=[line for line in m.splitlines() if '/memfd:tcg-jit' in line]
            assert any('w' in line.split()[1] and 'x' not in line.split()[1] for line in jit),jit
            assert any('x' in line.split()[1] and 'w' not in line.split()[1] for line in jit),jit
            assert not any('w' in line.split()[1] and 'x' in line.split()[1] for line in m.splitlines())
            os.write(w0,b'y')
        os.close(w0); w0=-1
        while pipes or status is None:
            assert time.monotonic()<deadline,('wait timeout',out,err)
            if pipes:
                ready,_,_=select.select(list(pipes),[],[],0.1)
                for f in ready:
                    v=os.read(f,4096)
                    if v:
                        pipes[f].extend(v)
                        assert len(out)+len(err)<=65536
                    else:
                        pipes.pop(f); os.close(f)
            if status is None:
                child,s=os.waitpid(pid,os.WNOHANG)
                if child: status=os.waitstatus_to_exitcode(s)
            if not pipes and status is None: time.sleep(0.01)
        return status,bytes(out),bytes(err)
    finally:
        if w0>=0: os.close(w0)
        for f in pipes: os.close(f)
        if status is None:
            try: os.kill(pid,signal.SIGKILL)
            except ProcessLookupError: pass
            os.waitpid(pid,0)

g=make(guest,'pf450-guest-data')
d=make(data,'pf450-fixture-data')
allfds=[g,d]
try:
    rc,out,err=finish(start(['--version']))
    assert rc==0 and b'11.1.4' in out,(rc,out,err)
    rc,out,err=finish(start(['--pf450-fixed-positive'],(g,d)),handshake=True)
    assert rc==0 and b'PF450_FD_GUEST_RX_AND_SMC_OK_42_43' in out and b'PF450_FIXED_DATA_FD_IDENTITY_SEALS_HASH_OK' in err,(rc,out,err)
    print('PF450_FD_HOST_RX_SMC_FILE_DATA_AND_SPLIT_WX_OK')
    # Each timed case owns separate open-file descriptions; the loader reads
    # fd3 and legitimately advances its offset, including in the parent.
    ng=make(guest,'pf450-guest-data'); nd=make(data,'pf450-fixture-data')
    allfds.extend([ng,nd])
    rc,out,err=finish(start(['--pf450-fixed-nx'],(ng,nd)))
    assert rc in (-11,139) and b'PF450_FD_NX_UNEXPECTED_EXECUTION' not in out and b'PF450_FIXED_DATA_FD_IDENTITY_SEALS_HASH_OK' in err,(rc,out,err)
    print('PF450_FD_HOST_NX_TRAP_OK')
    # Keep the original positive result bytes intact, normalize only the
    # readonly producer's offset before using it as the valid negative control.
    assert os.pread(g,len(guest),0)==guest and os.pread(d,len(data),0)==data
    os.lseek(g,0,os.SEEK_SET); os.lseek(d,0,os.SEEK_SET)
    rw=make(guest,'pf450-guest-data',keep_rw=True)
    wrong=make(bytes([guest[0]^1])+guest[1:],'pf450-guest-data')
    short=make(guest[:-1],'pf450-guest-data')
    unsealed=make(guest,'pf450-guest-data',sealed=False)
    wrong_data=make(bytes([data[0]^1])+data[1:],'pf450-fixture-data')
    wrong_offset=make(guest,'pf450-guest-data')
    os.lseek(wrong_offset,1,os.SEEK_SET)
    symlink_fd=os.open('/proc/self/fd/'+str(g),os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    assert stat.S_ISLNK(os.fstat(symlink_fd).st_mode)
    allfds.extend([rw,wrong,short,unsealed,wrong_data,wrong_offset,symlink_fd])
    cases=[
      ('writable',['--pf450-fixed-positive'],(rw,d),None,None,'INPUT'),
      ('wrong_hash',['--pf450-fixed-positive'],(wrong,d),None,None,'INPUT'),
      ('wrong_size',['--pf450-fixed-positive'],(short,d),None,None,'INPUT'),
      ('unsealed',['--pf450-fixed-positive'],(unsealed,d),None,None,'INPUT'),
      ('wrong_data',['--pf450-fixed-positive'],(g,wrong_data),None,None,'INPUT'),
      ('nonzero_offset',['--pf450-fixed-positive'],(wrong_offset,d),None,None,'INPUT'),
      ('symlink_opath',['--pf450-fixed-positive'],(symlink_fd,d),None,None,'INPUT'),
      ('missing_fd',['--pf450-fixed-positive'],(g,),None,None,'INVENTORY'),
      ('extra_fd',['--pf450-fixed-positive'],(g,d),None,d,'INVENTORY'),
      ('path_arg',['/untrusted/guest'],(g,d),None,None,'ARGS'),
      ('extra_arg',['--pf450-fixed-positive','untrusted'],(g,d),None,None,'ARGS'),
      ('unsafe_env',['--pf450-fixed-positive'],(g,d),{'LC_ALL':'C','QEMU_CPU':'max'},None,'ENV')
    ]
    for name,args,fds,env,extra,reason in cases:
        rc,out,err=finish(start(args,fds,env,extra))
        assert rc==64 and ('PF450_FD_DENY_'+reason).encode() in err and b'PF450_FIXED_DATA_FD_IDENTITY_SEALS_HASH_OK' not in err,(name,rc,out,err)
        print('PF450_FD_HOST_EXPECTED_DENY',name,reason)
    assert os.pread(g,len(guest),0)==guest and os.pread(d,len(data),0)==data
    assert os.pread(ng,len(guest),0)==guest and os.pread(nd,len(data),0)==data
    print('PF450_FD_HOST_SOURCE_UNCHANGED_OK')
    print('PF450_FD_HOST_PROOF_COMPLETE_NO_ANDROID_NO_WINE_NO_FPS')
finally:
    for f in allfds:
        os.close(f)
