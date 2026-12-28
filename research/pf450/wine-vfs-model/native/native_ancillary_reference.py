#!/usr/bin/env python3
"""Trusted conventional Linux synthetic ancillary/listener reference. No guest
or broker FD transfer, no network, no user data. Exact private temporary fixture."""
import socket,os,fcntl,struct,array,stat,tempfile,errno
def pair():return socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
def rights(fd):return [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]
def received(anc):
 out=[]
 for level,typ,data in anc:
  if level==socket.SOL_SOCKET and typ==socket.SCM_RIGHTS:
   a=array.array('i');a.frombytes(data[:len(data)//a.itemsize*a.itemsize]);out.extend(a)
 return out
def creds(anc):
 return [struct.unpack('3i',d) for l,t,d in anc if l==socket.SOL_SOCKET and t==socket.SCM_CREDENTIALS]
def fdcount():return len(os.listdir('/proc/self/fd'))
def closefds(f): 
 for x in f:os.close(x)
def expect(err,fn):
 try:fn()
 except OSError as e:assert e.errno==err;return
 raise AssertionError("expected errno")
def band_and_partial():
 a,b=pair();r,w=os.pipe2(os.O_CLOEXEC);base=fdcount()
 try:
  a.sendall(b'P');assert a.sendmsg([b'ABCD'],rights(r))==4;a.sendall(b'Z')
  d,anc,flags,_=b.recvmsg(64,socket.CMSG_SPACE(4),socket.MSG_CMSG_CLOEXEC);fds=received(anc)
  assert d==b'PABCD' and len(fds)==1 and not(flags&socket.MSG_CTRUNC)
  assert fcntl.fcntl(fds[0],fcntl.F_GETFD)&fcntl.FD_CLOEXEC
  os.write(w,b'R');assert os.read(fds[0],1)==b'R';closefds(fds)
  assert b.recv(64)==b'Z'
  assert a.sendmsg([b'WXYZ'],rights(r))==4
  d,anc,flags,_=b.recvmsg(1,socket.CMSG_SPACE(4));fds=received(anc);assert d==b'W' and len(fds)==1
  assert not(fcntl.fcntl(fds[0],fcntl.F_GETFD)&fcntl.FD_CLOEXEC);closefds(fds)
  d,anc,flags,_=b.recvmsg(64,socket.CMSG_SPACE(4));assert d==b'XYZ' and not received(anc)
  assert fdcount()==base
 finally:a.close();b.close();os.close(r);os.close(w)
 print("PF450_NATIVE_ANCILLARY_STREAM_BARRIER_PARTIAL_CLOEXEC_OFFSET_REFERENCE_OK")
def truncation():
 a,b=pair();r,w=os.pipe2(os.O_CLOEXEC);base=fdcount()
 try:
  for cap in (0,socket.CMSG_LEN(4)-1):
   assert a.sendmsg([b'ABCD'],rights(r))==4
   d,anc,flags,_=b.recvmsg(4,cap);assert d==b'ABCD' and (flags&socket.MSG_CTRUNC) and not received(anc);assert fdcount()==base
  assert a.sendmsg([b'ABCD'],rights(r))==4
  assert b.recv(1)==b'A'
  d,anc,flags,_=b.recvmsg(8,socket.CMSG_SPACE(4));assert d==b'BCD' and not received(anc);assert fdcount()==base
  b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
  assert a.sendmsg([b'ABCD'],rights(r))==4
  d,anc,flags,_=b.recvmsg(4,256,socket.MSG_CMSG_CLOEXEC);fds=received(anc)
  assert d==b'ABCD' and creds(anc)==[(os.getpid(),os.getuid(),os.getgid())] and len(fds)==1 and not(flags&socket.MSG_CTRUNC);closefds(fds)
  assert a.sendmsg([b'ABCD'],rights(r))==4
  d,anc,flags,_=b.recvmsg(4,socket.CMSG_SPACE(12));assert d==b'ABCD' and creds(anc)==[(os.getpid(),os.getuid(),os.getgid())] and (flags&socket.MSG_CTRUNC) and not received(anc);assert fdcount()==base
  b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,0)
  assert a.sendmsg([b'ABCD'],rights(r))==4
  d,anc,flags,_=b.recvmsg(4,256);fds=received(anc);assert d==b'ABCD' and not creds(anc) and len(fds)==1;closefds(fds);assert fdcount()==base
 finally:a.close();b.close();os.close(r);os.close(w)
 print("PF450_NATIVE_ANCILLARY_TRUNCATION_PLAIN_READ_PASSCRED_ENABLE_DISABLE_NO_LEAK_OK")
def lifetime():
 a,b=pair();r,w=os.pipe2(os.O_CLOEXEC)
 try:
  assert a.sendmsg([b'ABCD'],rights(r))==4;os.close(r);r=-1
  d,anc,flags,_=b.recvmsg(4,256);fds=received(anc);assert d==b'ABCD' and len(fds)==1
  os.write(w,b'K');assert os.read(fds[0],1)==b'K';closefds(fds)
  r,w2=os.pipe2(os.O_CLOEXEC)
  a.setblocking(False);total=0
  for _ in range(128):
   try:n=a.send(b'S'*65536);total+=n
   except BlockingIOError:break
  else:raise AssertionError("no backpressure")
  base=fdcount();expect(errno.EAGAIN,lambda:a.sendmsg([b'ABCD'],rights(r)))
  got=0
  while got<total:
   d,anc,flags,_=b.recvmsg(min(65536,total-got),256);assert d==b'S'*len(d) and not received(anc);got+=len(d)
  assert fdcount()==base;os.close(w2)
 finally:a.close();b.close();os.close(w); 
 if r>=0:os.close(r)
 print("PF450_NATIVE_ANCILLARY_QUEUED_REF_LIFETIME_EAGAIN_NO_UNSENT_RIGHT_OK")
def fixed_listener():
 base=fdcount();cwd=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
 try:
  with tempfile.TemporaryDirectory(prefix='pf450-native-reference-') as p:
   l=c=a=None;bound=False
   try:
    os.chdir(p)
    l=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    expect(errno.ENOENT,lambda:c.connect('socket'))
    l.bind('socket');bound=True;os.chmod('socket',0o600);st=os.lstat('socket')
    assert stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600
    l.listen(5);c.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);c.connect('socket')
    a,_=l.accept()
    assert not(fcntl.fcntl(a.fileno(),fcntl.F_GETFL)&os.O_NONBLOCK);fcntl.fcntl(a.fileno(),fcntl.F_SETFL,os.O_NONBLOCK)
    assert fcntl.fcntl(a.fileno(),fcntl.F_GETFL)&os.O_NONBLOCK
    a.send(b'1234');d,anc,flags,_=c.recvmsg(4,256);assert d==b'1234' and creds(anc)==[(os.getpid(),os.getuid(),os.getgid())]
    c.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,0);a.send(b'5678');d,anc,flags,_=c.recvmsg(4,256);assert d==b'5678' and not creds(anc)
   finally:
    for q in (a,c,l):
     if q is not None:q.close()
    if bound:os.unlink('socket')
    os.fchdir(cwd)
 finally:os.close(cwd)
 assert fdcount()==base;print("PF450_NATIVE_FIXED_RELATIVE_LISTENER_CONNECT_ACCEPT_MODE0600_NONBLOCK_PASSCRED_CLEANUP_OK")
if __name__=='__main__':
 import sys
 if len(sys.argv)==2 and sys.argv[1]=='listener':fixed_listener()
 else:band_and_partial();truncation();lifetime();fixed_listener()
