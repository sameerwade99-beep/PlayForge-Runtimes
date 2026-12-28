#!/usr/bin/env python3
"""Pure candidate x86-64 wire conversion vectors; no syscalls forwarded.
This is not a production adapter or broker cursor implementation."""
import struct, json, sys
FLAGS = 0xb86c3
MODE = {1:0o100000,2:0o100000,3:0o100000,4:0o040000,5:0o120000,6:0o100000,7:0o100000,8:0o100000}
DT = {4:4,5:10}
def flags_ok(f):
    return 0<=f<=0xffffffff and not f&~FLAGS and f&3!=3 and not(f&0x80 and not f&0x40) and not(f&0x40 and f&0x10000) and not(f&0x200 and not f&3)
def stat_layout(dev, oid, size, mode, kind, nlink, uid, gid, at_ns, mt_ns, ct_ns, blocks):
    # allocation/timestamp/dev policy is NOT chosen by this converter; caller must provide it.
    if kind not in MODE or mode&~0o777 or not 0<oid<1<<63 or not 0<=size<1<<63 or not 0<=blocks<1<<63:
        raise ValueError("metadata")
    b=bytearray(144)
    struct.pack_into('<QQQIIIIQqqq',b,0,dev,oid,nlink,MODE[kind]|mode,uid,gid,0,0,size,4096,blocks)
    for at,ns in ((72,at_ns),(88,mt_ns),(104,ct_ns)):
        if not 0<=ns<1<<63: raise ValueError("time")
        struct.pack_into('<qq',b,at,*divmod(ns,1_000_000_000))
    return bytes(b)
def dirent(oid,cookie,kind,n):
    # name already verified by broker; this converter independently checks unsafe bytes.
    if kind not in MODE or not 0<oid<1<<63 or not 0<=cookie<1<<63 or not 0<len(n)<=1024 or b'/' in n or any(x<32 or x==127 for x in n):
        raise ValueError("dirent")
    n.decode('utf8','strict')
    length=(20+len(n)+7)&~7
    b=bytearray(length)
    struct.pack_into('<QqHB',b,0,oid,cookie,length,DT.get(kind,8))
    b[19:19+len(n)]=n
    return bytes(b)
def bad(fn,*args):
    try: fn(*args)
    except (ValueError,UnicodeError,struct.error): return
    raise AssertionError("negative accepted")
# Test all subsets of accepted bits, then all single wrong bits with each legal base.
bits=[1<<i for i in range(32) if FLAGS&(1<<i)]
count=0
for i in range(1<<len(bits)):
    f=sum(bit for j,bit in enumerate(bits) if i&(1<<j))
    expect=(f%4!=3 and not(f&128 and not f&64) and not(f&64 and f&65536) and not(f&512 and f%4==0))
    assert flags_ok(f)==expect
    if expect:
        count+=1
        for k in range(32):
            if not FLAGS&(1<<k): assert not flags_ok(f|(1<<k))
assert not flags_ok(0x4000) # ARM64 O_DIRECTORY is not x86 O_DIRECTORY
assert flags_ok(0x10000|0x80000|0x8000)
for kind in MODE:
    b=stat_layout(17,29,252082,0o500,kind,1,1001,1001,1,1000000002,3000000004,0)
    assert len(b)==144 and struct.unpack_from('<QQQ',b)==(17,29,1)
    assert struct.unpack_from('<IIII',b,24)==(MODE[kind]|0o500,1001,1001,0)
    assert struct.unpack_from('<Qqqq',b,40)==(0,252082,4096,0)
    assert struct.unpack_from('<qqqqqq',b,72)==(0,1,1,2,3,4)
    assert b[120:]==bytes(24)
    for n in (b'.',b'..',b'file',b'longname',b'\xc3\xa9',b'a'*1024):
        d=dirent(29,7,kind,n)
        assert struct.unpack_from('<QqHB',d)==(29,7,len(d),DT.get(kind,8))
        assert len(d)%8==0 and d[19:19+len(n)]==n and not any(d[19+len(n):])
for n in (b'',b'a/b',b'a\0b',b'a\x7f',b'\xff',b'a'*1025): bad(dirent,1,2,4,n)
bad(dirent,1,-1,4,b'a');bad(dirent,1,2,99,b'a')
bad(stat_layout,1,1,0,0o1000,4,1,1,1,0,0,0,0)
if len(sys.argv)==2:
    j=json.load(open(sys.argv[1],encoding='utf8'))
    typ={'runtime_regular':1,'prefix_regular':2,'fixed_pe':3,'directory':4,'fixed_symlink':5,'pinned_system_data':7,'pinned_glibc':8}
    # Actual fixture metadata names verified independently; use path bytes solely as serialization inputs.
    for r in j['rows']:
        n=r['path'].rsplit('/',1)[-1].encode()
        kind=typ[r['kind']]
        if n: assert len(dirent(r['object_id'],r['object_id'],kind,n))%8==0
        b=stat_layout(17,r['object_id'],r['size'],r['mode'],kind,1,1001,1001,0,0,0,0)
        assert struct.unpack_from('<I',b,24)[0]==MODE[kind]|r['mode']
    print('PF450_X86_ABI_ACTUAL_CATALOGUE_NAME_VECTORS',len(j['rows']))
print('PF450_X86_ABI_PURE_CONVERSION_OK flag_accepted=',count,'no_broker_cursor_or_guest_exec=1')
