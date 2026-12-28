#!/usr/bin/env python3
"""Trusted native x86-64 raw recvmsg control-length differential only.
Fixed synthetic socketpairs and private pipe, no broker or guest FD forwarding."""
import ctypes as C,os,socket,struct,array,fcntl
class IOV(C.Structure):_fields_=[('base',C.c_void_p),('len',C.c_size_t)]
class MSG(C.Structure):_fields_=[('name',C.c_void_p),('namelen',C.c_uint32),('iov',C.POINTER(IOV)),('iovlen',C.c_size_t),('control',C.c_void_p),('controllen',C.c_size_t),('flags',C.c_int)]
assert C.sizeof(MSG)==56 and C.sizeof(IOV)==16 and MSG.control.offset==32
lib=C.CDLL(None,use_errno=True);lib.recvmsg.argtypes=[C.c_int,C.POINTER(MSG),C.c_int];lib.recvmsg.restype=C.c_ssize_t
def get(b,cap):
 data=C.create_string_buffer(4);ctrl=C.create_string_buffer(max(cap,1));iov=IOV(C.cast(data,C.c_void_p),4);m=MSG(None,0,C.pointer(iov),1,C.cast(ctrl,C.c_void_p) if cap else None,cap,0)
 n=lib.recvmsg(b.fileno(),C.byref(m),socket.MSG_CMSG_CLOEXEC);assert n==4 and data.raw==b'ABCD'
 at=0;types=[]
 while at+16<=m.controllen:
  length,level,kind=struct.unpack_from('Qii',ctrl.raw,at);assert length>=16 and length<=m.controllen-at and level==socket.SOL_SOCKET
  if kind==socket.SCM_RIGHTS:
   fd=struct.unpack_from('i',ctrl.raw,at+16)[0];assert fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC;os.close(fd)
  elif kind==socket.SCM_CREDENTIALS:
   if length==28:assert struct.unpack_from('3i',ctrl.raw,at+16)==(os.getpid(),os.getuid(),os.getgid())
   else:assert length<28 and m.flags&socket.MSG_CTRUNC
  else:raise AssertionError(kind)
  types.append((kind,length));at+=(length+7)&~7
 return m.controllen,types,bool(m.flags&socket.MSG_CTRUNC)
base=len(os.listdir('/proc/self/fd'))
for passcred in (0,1):
 for cap in (0,19,20,23,24,27,28,31,32,51,52,55,56,256):
  a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM);r,w=os.pipe2(os.O_CLOEXEC)
  try:
   if passcred:b.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
   assert a.sendmsg([b'ABCD'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[r]))])==4
   length,types,trunc=get(b,cap)
   print('PF450_NATIVE_CONTROL_CAP',passcred,cap,length,types,int(trunc))
  finally:a.close();b.close();os.close(r);os.close(w)
  assert len(os.listdir('/proc/self/fd'))==base
print('PF450_NATIVE_X86_CMSG_CONTROL_LENGTH_TABLE_NO_FD_LEAK_OK')
