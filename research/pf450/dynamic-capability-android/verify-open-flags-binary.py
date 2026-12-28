#!/usr/bin/env python3
"""Read exact compiled AArch64 broker openat branch; no execution."""
import hashlib, pathlib, struct, sys
b = pathlib.Path(sys.argv[1]).read_bytes()
expected = int(sys.argv[2], 0)
dirbit = int(sys.argv[3], 0)
h = struct.unpack_from("<16sHHIQQQIHHHHHH", b)
assert h[0][:6] == b"\x7fELF\x02\x01" and h[2] == 183
sections = [struct.unpack_from("<IIQQQQIIQQ", b, h[6]+i*h[-3]) for i in range(h[-2])]
names = {}
for s in sections:
    if s[1] != 2: continue
    st = sections[s[6]]
    strings = b[st[4]:st[4]+st[5]]
    for i in range(s[4], s[4]+s[5], 24):
        n, info, other, sh, va, size = struct.unpack_from("<IBBHQQ",b,i)
        name = strings[n:strings.index(b"\0",n)].decode()
        if name in ("do_syscall","vc_path"):
            assert name not in names or names[name] == (va,size)
            names[name] = (va,size)
assert set(names) == {"do_syscall","vc_path"}
def off(va):
    s=next(s for s in sections if s[3]<=va<s[3]+s[5] and s[1] not in (0,8))
    return s[4]+va-s[3]
def word(va): return struct.unpack_from("<I",b,off(va))[0]
def sx(x,n): return x-(1<<n) if x&(1<<(n-1)) else x
def test_bit(w): return ((w>>19)&31)|((w>>31)<<5)
def movwide(w):
    if w & 0x9f800000 != 0x92800000: return None
    return (w>>29)&3,w&31,(w>>5)&65535,((w>>21)&3)*16
def logical_imm(w):
    if w&0x9f80001f != 0x9200001f or (w>>29)&3 != 3:
        return None
    n=(w>>22)&1;r=(w>>16)&63;s=(w>>10)&63
    j=((n<<6)|(~s&63)).bit_length()-1
    if j<1:return None
    e=1<<j;v=(1<<((s&(e-1))+1))-1;k=r&(e-1)
    v=((v>>k)|(v<<(e-k)))&((1<<e)-1)
    return sum(v<<i for i in range(0,64,e))
mask64=(1<<64)-1
start,size=names["do_syscall"]
path_call=names["vc_path"][0]
matches=[]
for va in range(start,start+size,4):
    w=word(va)
    if w>>26 != 0b100101 or va+4*sx(w&0x3ffffff,26)!=path_call:continue
    # Only openat vc_path call has a directory-flag test after it.
    after=[a for a in range(va+4,min(va+32,start+size),4)
           if word(a)&0x7e000000==0x36000000 and test_bit(word(a))==dirbit]
    if not after:continue
    for a in range(max(start,va-72),va-4,4):
        x=word(a);y=word(a+4)
        if x&0xff20001f==0xea00001f and y&0xff00001f==0x54000001:
            # ANDS XZR, guest flags register, mask register; B.NE.
            rm=(x>>16)&31; rn=(x>>5)&31
            vals={}
            for i in range(max(start,a-24),a,4):
                m=movwide(word(i))
                if m is None:continue
                op,rd,imm,shift=m
                if op==0: vals[rd]=(~(imm<<shift))&mask64
                elif op==2: vals[rd]=imm<<shift
                elif op==3 and rd in vals:vals[rd]=(vals[rd]&~(65535<<shift))|(imm<<shift)
            if rm in vals and ((~vals[rm])&mask64)==expected and any((word(t)&31)==rn for t in after):matches.append((a,va,after[0]))
        elif (imm:=logical_imm(x)) is not None and ((~imm)&mask64)==expected and y&0xff00001f==0x54000001:
            rn=(x>>5)&31
            if any((word(t)&31)==rn for t in after):matches.append((a,va,after[0]))
assert len(matches)==1,matches
a,va,t=matches[0]
print("PF450_BINARY_GATE_OPENAT",hashlib.sha256(b).hexdigest(),"allowed",hex(expected),"directory_bit",dirbit,"ands",hex(a),"vc_path",hex(va),"dir_test",hex(t))
for i in range(a-8,t+4,4):print(hex(i),hex(word(i)))
