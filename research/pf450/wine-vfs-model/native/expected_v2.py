#!/usr/bin/env python3
"""Independent reference for exact signed directory serialization, no broker code."""
import json,struct,hashlib,sys,posixpath
rows=json.load(open(sys.argv[1],encoding='utf8'))['rows']; by={r['path']:r for r in rows}
dirs=['/','/runtime','/runtime/prefix','/runtime/prefix/drive_c','/runtime/prefix/drive_c/windows','/runtime/prefix/drive_c/windows/system32','/runtime/wine-wow64/share/wine/fonts','/runtime/prefix/drive_c/windows/winsxs/manifests']
for d in dirs:
 parent=posixpath.dirname(d) or '/'
 entries=[('.',by[d]),('..',by[parent])]
 entries+=sorted([(posixpath.basename(p),r) for p,r in by.items() if p!=d and posixpath.dirname(p)==d],key=lambda x:x[0].encode())
 result=b''
 for i,(name,r) in enumerate(entries,1):
  n=name.encode();kind={'directory':4,'fixed_symlink':10}.get(r['kind'],8);l=(20+len(n)+7)&~7
  result+=struct.pack('<QqHB',r['object_id'],i,l,kind)+n+bytes(l-19-len(n))
 assert len(result)<=32768
 print(d,len(result),hashlib.sha256(result).hexdigest())
