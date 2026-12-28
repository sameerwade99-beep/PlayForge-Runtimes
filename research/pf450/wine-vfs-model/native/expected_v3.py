#!/usr/bin/env python3
"""Independent virtual stat/statfs vectors for exact authenticated catalogue."""
import json,struct,hashlib,sys,posixpath
rows=json.load(open(sys.argv[1],encoding='utf8'))['rows']; by={r['path']:r for r in rows}
def prefix(p):return p=='/runtime/prefix' or p.startswith('/runtime/prefix/')
def dev(p):return 0x50465732 if prefix(p) else 0x50465731
def stat(r):
 p=r['path'];d=r['kind']=='directory';s=r['kind']=='fixed_symlink'
 links=2+sum(x['kind']=='directory' and x['path']!=p and posixpath.dirname(x['path'])==p for x in rows) if d else 1
 b=bytearray(144);struct.pack_into('<QQQIIIIQqqq',b,0,dev(p),r['object_id'],links,(0o40000 if d else 0o120000 if s else 0o100000)|r['mode'],1001,1001,0,0,r['size'],4096,(r['size']+511)//512)
 for at in (72,88,104):struct.pack_into('<qq',b,at,*divmod(r.get('mtime_ns',0),10**9))
 return b
def fs(r):
 p=r['path'];pre=prefix(p);b=bytearray(120)
 if pre:
  blocks=256*1024*1024//4096;logical=sum(x['size'] for x in rows if prefix(x['path']) and x['kind'] in ('prefix_regular','fixed_pe'))
  free=min(256*1024*1024-logical,16*1024*1024)//4096;files=512;ffree=512-len(rows)
 else:
  filt=[x for x in rows if not prefix(x['path'])];blocks=sum((x['size']+4095)//4096 for x in filt);files=len(filt);free=ffree=0
 struct.pack_into('<QQQQQQQIIQQQ',b,0,0x50465734,4096,blocks,free,free,files,ffree,dev(p),0,255,4096,0 if pre else 1)
 return b
for p in ('/','/runtime','/runtime/prefix','/runtime/prefix/drive_c/pf444.exe','/runtime/wine-wow64/bin/wine','/etc/hosts'):
 r=by[p]; print(p,hashlib.sha256(stat(r)).hexdigest(),hashlib.sha256(fs(r)).hexdigest())
