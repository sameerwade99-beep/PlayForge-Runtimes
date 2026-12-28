#!/usr/bin/env python3
"""Independent exact signed closure source slice hashes for V4 bulk test."""
import zipfile,hashlib,sys
z=zipfile.ZipFile(sys.argv[1]);b=z.read('closure/libc.so.6')
assert hashlib.sha256(b).hexdigest()=='755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a'
for q in (b[:794914],b[12345:12345+78336],b[794914:794978]):print(hashlib.sha256(q).hexdigest())
