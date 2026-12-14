#!/usr/bin/env bash
set -euo pipefail
out="$1"
mkdir -p "$out"
printf 'LIBRARY ntdll.dll\nEXPORTS\n RtlCompareMemory\n' > "$out/pf279a.def"
lld-link /lib "/def:$out/pf279a.def" /machine:arm64 "/out:$out/pf279a.lib"
cat > "$out/pf279a.s" <<'ASM'
.text
.p2align 2
.globl pf279a_entry
pf279a_entry:
    stp x29,x30,[sp,#-16]!
    adrp x0,pf_a
    add x0,x0,:lo12:pf_a
    adrp x1,pf_b
    add x1,x1,:lo12:pf_b
    mov x2,#8
    adrp x9,__imp_RtlCompareMemory
    ldr x9,[x9,:lo12:__imp_RtlCompareMemory]
    blr x9
    add w0,w0,#39
    ldp x29,x30,[sp],#16
    ret
.section .rdata,"dr"
pf_a: .byte 1,2,3,4,5,6,7,8
pf_b: .byte 1,2,3,9,5,6,7,8
ASM
clang --target=aarch64-pc-windows-msvc -c "$out/pf279a.s" -o "$out/pf279a.obj"
lld-link /entry:pf279a_entry /subsystem:console /machine:arm64 /nodefaultlib /dynamicbase /nxcompat /base:0x150000000 /section:.rdata,RW "/out:$out/pf279a.exe" "$out/pf279a.obj" "$out/pf279a.lib"
python3 - "$out/pf279a.exe" <<'PY'
import pathlib,struct,sys
b=pathlib.Path(sys.argv[1]).read_bytes()
u16=lambda o:struct.unpack_from("<H",b,o)[0]
u32=lambda o:struct.unpack_from("<I",b,o)[0]
u64=lambda o:struct.unpack_from("<Q",b,o)[0]
p=u32(60); h=p+24
assert b[:2]==b"MZ" and b[p:p+4]==b"PE\0\0" and u16(p+4)==0xaa64
assert u16(p+22)==0x22 and u16(h)==0x20b
assert u16(h+70)&0x140==0x140 and u32(h+108)>=16
assert u32(h+16)==0x1000 and u32(h+56)==0x3000
for i in (5,9,13,14):
    assert u64(h+112+i*8)==0
assert (u32(h+120),u32(h+124))==(0x2010,40)
assert (u32(h+208),u32(h+212))==(0x2048,16)
sections=h+u16(p+20)
image=bytearray(0x3000)
for i in range(u16(p+6)):
    q=sections+40*i
    va,n,o=u32(q+12),u32(q+16),u32(q+20)
    flags=u32(q+36)
    assert flags&0xa0000000!=0xa0000000
    assert va+n<=len(image) and o+n<=len(b)
    image[va:va+n]=b[o:o+n]
    if va==0x1000: assert flags&0xe0000000==0x60000000
    if va==0x2000: assert flags&0xe0000000==0xc0000000
assert image[0x1000:0x1030]==struct.pack("<12I",0xa9bf7bfd,0xb0000000,0x91000000,0xb0000001,0x91002021,0xd2800102,0xb0000009,0xf9402529,0xd63f0120,0x11009c00,0xa8c17bfd,0xd65f03c0)
assert image[0x2000:0x2010]==bytes([1,2,3,4,5,6,7,8,1,2,3,9,5,6,7,8])
assert struct.unpack_from("<5I",image,0x2010)==(0x2038,0,0,0x206c,0x2048)
assert not any(image[0x2024:0x2038])
lookup,zero=struct.unpack_from("<2Q",image,0x2038)
assert zero==0 and 0x2058<=lookup<=0x205a
assert image[lookup+2:lookup+19]==b"RtlCompareMemory\0"
assert image[0x206c:0x2076]==b"ntdll.dll\0"
assert struct.unpack_from("<2Q",image,0x2048)==(lookup,0)
print("PF279A_FIXED_IMPORT_FIXTURE_BUILD_OK")
PY
llvm-objdump -p -d "$out/pf279a.exe" > "$out/pf279a-disassembly.txt"
