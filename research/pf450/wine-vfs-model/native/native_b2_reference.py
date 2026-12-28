#!/usr/bin/env python3
"""Trusted conventional Linux exact one-byte lock and readiness reference.
Private temp fixture, explicit child, no user data or broker/guest host forwarding."""
import os,fcntl,select,socket,tempfile,errno,struct
def fdcount():return len(os.listdir('/proc/self/fd'))
def waitbyte(fd):
 p=select.poll();p.register(fd,select.POLLIN);assert p.poll(5000);v=os.read(fd,1);assert v;return v
def masks(p):
 return dict(p.poll(0))
base=fdcount()
with tempfile.TemporaryDirectory(prefix='pf450-lock-reference-') as d:
 path=d+'/lock';a=os.open(path,os.O_CREAT|os.O_TRUNC|os.O_WRONLY|os.O_CLOEXEC,0o600);b=os.open(path,os.O_WRONLY|os.O_CLOEXEC)
 fcntl.lockf(a,fcntl.LOCK_EX|fcntl.LOCK_NB,1,0,os.SEEK_SET);fcntl.lockf(a,fcntl.LOCK_EX|fcntl.LOCK_NB,1,0,os.SEEK_SET)
 up=os.pipe2(os.O_CLOEXEC);down=os.pipe2(os.O_CLOEXEC);pid=os.fork()
 if pid==0:
  try:
   os.close(up[0]);os.close(down[1]);os.close(a);os.close(b)
   c=os.open(path,os.O_WRONLY|os.O_CLOEXEC)
   try:
    try:fcntl.lockf(c,fcntl.LOCK_EX|fcntl.LOCK_NB,1,0,os.SEEK_SET);raise AssertionError("unexpected lock")
    except OSError as e:assert e.errno in (errno.EACCES,errno.EAGAIN);os.write(up[1],bytes([e.errno]))
    assert waitbyte(down[0])==b'w';os.write(up[1],b'q')
    fcntl.lockf(c,fcntl.LOCK_EX,1,0,os.SEEK_SET);os.write(up[1],b'a')
   finally:os.close(c);os.close(up[1]);os.close(down[0])
   os._exit(0)
  except BaseException:os._exit(1)
 os.close(up[1]);os.close(down[0])
 try:
  err=waitbyte(up[0])[0];assert err in (errno.EACCES,errno.EAGAIN)
  os.write(down[1],b'w');assert waitbyte(up[0])==b'q'
  p=select.poll();p.register(up[0],select.POLLIN);assert not p.poll(25)
  os.close(b);b=-1;assert waitbyte(up[0])==b'a' # close any same-inode fd releases process lock
 finally:
  os.close(a)
  if b>=0:os.close(b)
  os.close(up[0]);os.close(down[1]);wp,st=os.waitpid(pid,0);assert wp==pid and os.WIFEXITED(st) and os.WEXITSTATUS(st)==0
print("PF450_NATIVE_EXACT_POSIX_ONE_BYTE_LOCK_CONFLICT_WAIT_ALIAS_CLOSE_RELEASE_OK",err)
r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
try:
 p=select.poll();p.register(r,select.POLLIN);p.register(w,select.POLLOUT);assert masks(p)=={w:select.POLLOUT}
 cap=fcntl.fcntl(w,fcntl.F_GETPIPE_SZ);data=b'X'*4096
 for _ in range(cap//4096):assert os.writev(w,[data[:1024],data[1024:]])==4096
 assert masks(p)=={r:select.POLLIN};assert os.read(r,4095)==data[:4095]
 try:os.writev(w,[data[:1024],data[1024:]]);raise AssertionError("non-atomic")
 except BlockingIOError:pass
 assert os.read(r,1)==b'X';assert masks(p)=={r:select.POLLIN,w:select.POLLOUT};assert os.writev(w,[data[:1024],data[1024:]])==4096
 os.close(w);w=-1;p.unregister(w if w>=0 else next(k for k,v in masks(p).items() if k!=r))
 assert masks(p)=={r:select.POLLIN|select.POLLHUP}
 while os.read(r,4096):pass
 assert masks(p)=={r:select.POLLHUP}
finally:
 os.close(r)
 if w>=0:os.close(w)
r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);p=select.poll();p.register(w,select.POLLOUT);os.close(r)
m=masks(p)[w];assert m&select.POLLERR;os.close(w)
print("PF450_NATIVE_PIPE_LEVEL_MASKS_WRITEV4096_ATOMIC_ERR_HUP_OK",m)
a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM|socket.SOCK_NONBLOCK)
try:
 p=select.poll();p.register(b,select.POLLIN|select.POLLOUT);assert masks(p)[b.fileno()]==select.POLLOUT
 a.send(b'A');a.shutdown(socket.SHUT_WR);assert masks(p)[b.fileno()]==(select.POLLIN|select.POLLOUT)
 assert b.recv(1)==b'A' and b.recv(1)==b'';assert masks(p)[b.fileno()]==(select.POLLIN|select.POLLOUT)
 b.send(b'B');assert a.recv(1)==b'B';a.close();m=masks(p)[b.fileno()];assert m&select.POLLHUP and m&select.POLLIN
finally:a.close();b.close()
print("PF450_NATIVE_STREAM_SHUT_WR_DIRECTIONAL_EOF_LEVEL_HUP_OK",m)
r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);alias=os.dup(r);ep=select.epoll()
try:
 ep.register(r,select.EPOLLIN);ep.register(alias,select.EPOLLIN);assert ep.poll(0)==[]
 os.write(w,b'X');first=ep.poll(0,1);second=ep.poll(0,1);assert len(first)==len(second)==1 and first[0][0]!=second[0][0]
 assert set(ep.poll(0,128))=={(r,select.EPOLLIN),(alias,select.EPOLLIN)}
 os.close(r);r=-1;assert len(ep.poll(0,128))==2 # registration remains until last open description reference
 os.close(alias);alias=-1;assert ep.poll(0)==[]
finally:
 ep.close();os.close(w)
 if r>=0:os.close(r)
 if alias>=0:os.close(alias)
assert fdcount()==base
print("PF450_NATIVE_EPOLL_LEVEL_DUP_DESCRIPTION_ROUND_ROBIN_LAST_CLOSE_OK")
