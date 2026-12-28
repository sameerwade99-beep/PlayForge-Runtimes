#!/usr/bin/env python3
"""Trusted native stream barrier and PASSCRED timing matrix (no broker/guest)."""
import socket,os,array,struct
def rights(anc):
 out=[]
 for l,t,c in anc:
  if t==socket.SCM_RIGHTS:out.extend(array.array('i',c).tolist())
 for f in out:os.close(f)
 return len(out)
base=len(os.listdir('/proc/self/fd'))
cases=[(b'',1,False,b'A',1,b'BCDZ',0),(b'P',1,False,b'P',0,b'ABCD',1),(b'P',2,False,b'PA',1,b'BCDZ',0),(b'P',64,True,b'PABCD',0,b'Z',0),(b'',1,True,b'A',0,b'BCDZ',0)]
for pre,count,plain,d1,n1,d2,n2 in cases:
 a,b=socket.socketpair();r,w=os.pipe()
 try:
  if pre:a.sendall(pre)
  a.sendmsg([b'ABCD'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[r]))]);a.sendall(b'Z')
  if plain:d=b.recv(count);anc=[]
  else:d,anc,_,_=b.recvmsg(count,256)
  assert d==d1 and rights(anc)==n1
  d,anc,_,_=b.recvmsg(64,256);assert d==d2 and rights(anc)==n2
 finally:a.close();b.close();os.close(r);os.close(w)
 assert len(os.listdir('/proc/self/fd'))==base
for before,after,expected in [(0,1,['nonactual']),(1,0,[]),(1,1,['actual']),(0,0,[])]:
 a,b=socket.socketpair();r,w=os.pipe()
 try:
  b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,before);a.sendmsg([b'ABCD'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[r]))]);b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,after)
  d,anc,flags,_=b.recvmsg(4,256);assert d==b'ABCD';found=[]
  for l,t,c in anc:
   if t==socket.SCM_CREDENTIALS:
    p,u,g=struct.unpack('3i',c);found.append('actual' if (p,u,g)==(os.getpid(),os.getuid(),os.getgid()) else 'nonactual')
  assert rights(anc)==1 and found==expected
 finally:a.close();b.close();os.close(r);os.close(w)
 assert len(os.listdir('/proc/self/fd'))==base
print("PF450_NATIVE_ANCILLARY_BARRIER_PARTIAL_PLAIN_READ_AND_PASSCRED_TIMING_NO_FD_LEAK_OK")
