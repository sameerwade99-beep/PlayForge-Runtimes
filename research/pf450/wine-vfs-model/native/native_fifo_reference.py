#!/usr/bin/env python3
"""Conventional Linux trusted synthetic reference only, no broker/guest FDs.
Compare required FIFO atomicity/EOF/backpressure categories, not exact kernel queue capacity."""
import os,fcntl,socket,errno
def err(fn,e):
 try:fn()
 except OSError as exc:assert exc.errno==e;return
 raise AssertionError("expected errno")
r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
try:
 cap=fcntl.fcntl(w,fcntl.F_GETPIPE_SZ);atomic=os.fpathconf(w,'PC_PIPE_BUF');assert atomic==4096 and cap>=4096 and cap%4096==0
 err(lambda:os.read(r,1),errno.EAGAIN)
 for i in range(cap//4096):assert os.write(w,bytes([65+i%26])*4096)==4096
 err(lambda:os.write(w,b'Z'),errno.EAGAIN)
 assert os.read(r,4095)==b'A'*4095;err(lambda:os.write(w,b'Q'*4096),errno.EAGAIN);assert os.read(r,1)==b'A'
 assert os.write(w,b'Q'*4096)==4096
 for i in range(1,cap//4096):assert os.read(r,4096)==bytes([65+i%26])*4096
 assert os.read(r,4096)==b'Q'*4096
 os.close(w);w=-1;assert os.read(r,1)==b''
finally:
 os.close(r)
 if w>=0:os.close(w)
r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC);os.close(r);err(lambda:os.write(w,b'Z'),errno.EPIPE);os.close(w)
a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM|socket.SOCK_NONBLOCK)
try:
 payload=b'S'*65536;total=0;partial=False
 for _ in range(64):
  try:n=a.send(payload)
  except BlockingIOError:break
  assert n>0;total+=n;partial|=n<len(payload)
 else:raise AssertionError("no backpressure")
 assert total>0
 got=0
 while got<total:
  buf=b.recv(min(65536,total-got));assert buf==b'S'*len(buf) and buf;got+=len(buf)
 assert got==total
 assert b.send(b'reply')==5;b.close();assert a.recv(64)==b'reply';assert a.recv(1)==b''
 err(lambda:a.send(b'Z'),errno.EPIPE)
finally:
 a.close();b.close()
print("PF450_NATIVE_SYNTHETIC_REFERENCE_PIPE_BUF4096_FIFO_NONBLOCK_EOF_EPIPE_STREAM_BACKPRESSURE_OK", "pipe_capacity",cap,"stream_partial_observed",int(partial))
