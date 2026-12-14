#!/usr/bin/env bash
set -euo pipefail
out="$1"
mkdir -p "$out"
printf 'LIBRARY ntdll.dll\nEXPORTS\n NtQueryInformationProcess\n RtlCompareMemory\n' > "$out/pf280a.def"
lld-link /lib "/def:$out/pf280a.def" /machine:arm64 "/out:$out/pf280a.lib"
cat > "$out/pf280a.s" <<'ASM'
.text
.p2align 2
.globl pf280a_entry
pf280a_entry:
    stp x29,x30,[sp,#-32]!
    stp x19,x20,[sp,#16]
    mov x19,x0
    mov x20,x1
    adrp x0,pf_a
    add x0,x0,:lo12:pf_a
    adrp x1,pf_b
    add x1,x1,:lo12:pf_b
    mov x2,#8
    adrp x9,__imp_RtlCompareMemory
    ldr x9,[x9,:lo12:__imp_RtlCompareMemory]
    blr x9
    cmp x0,#3
    b.ne fail
    mov x0,#-1
    mov w1,#0
    mov x2,x19
    mov w3,#48
    mov x4,x20
    adrp x9,__imp_NtQueryInformationProcess
    ldr x9,[x9,:lo12:__imp_NtQueryInformationProcess]
    blr x9
    cbnz w0,fail
    ldr w9,[x20]
    cmp w9,#48
    b.ne fail
    mov w0,#42
    b done
fail:
    mov w0,#0
done:
    ldp x19,x20,[sp,#16]
    ldp x29,x30,[sp],#32
    ret
.section .rdata,"dr"
pf_a: .byte 1,2,3,4,5,6,7,8
pf_b: .byte 1,2,3,9,5,6,7,8
ASM
clang --target=aarch64-pc-windows-msvc -c "$out/pf280a.s" -o "$out/pf280a.obj"
lld-link /entry:pf280a_entry /subsystem:console /machine:arm64 /nodefaultlib /dynamicbase /nxcompat /base:0x160000000 /section:.rdata,RW "/out:$out/pf280a.exe" "$out/pf280a.obj" "$out/pf280a.lib"
python3 - "$out/pf280a.exe" <<'PY'
import pathlib,struct,sys
b=pathlib.Path(sys.argv[1]).read_bytes()
u16=lambda o:struct.unpack_from("<H",b,o)[0]
u32=lambda o:struct.unpack_from("<I",b,o)[0]
u64=lambda o:struct.unpack_from("<Q",b,o)[0]
p=u32(60); h=p+24
assert b[:2]==b"MZ" and b[p:p+4]==b"PE\0\0" and u16(p+4)==0xaa64
assert u16(p+22)==0x22 and u16(h)==0x20b
assert u16(h+70)&0x140==0x140 and u32(h+108)>=16
assert u32(h+16)==0x1000 and u32(h+56)==0x3000 and u32(h+60)==0x400
for i in (5,9,13,14): assert u64(h+112+i*8)==0
assert (u32(h+120),u32(h+124))==(0x2010,40)
assert (u32(h+208),u32(h+212))==(0x2050,24)
assert u16(p+6)==2
sections=h+u16(p+20)
image=bytearray(0x3000)
for i in range(u16(p+6)):
    q=sections+40*i
    va,n,o=u32(q+12),u32(q+16),u32(q+20)
    flags=u32(q+36)
    assert va+n<=len(image) and o+n<=len(b)
    image[va:va+n]=b[o:o+n]
    assert (va,flags&0xe0000000) in ((0x1000,0x60000000),(0x2000,0xc0000000))
code=(0xa9be7bfd,0xa90153f3,0xaa0003f3,0xaa0103f4,0xb0000000,0x91000000,0xb0000001,0x91002021,0xd2800102,0xb0000009,0xf9402d29,0xd63f0120,0xf1000c1f,0x540001e1,0x92800000,0x52800001,0xaa1303e2,0x52800603,0xaa1403e4,0xb0000009,0xf9402929,0xd63f0120,0x350000c0,0xb9400289,0x7100c13f,0x54000061,0x52800540,0x14000002,0x52800000,0xa94153f3,0xa8c27bfd,0xd65f03c0)
assert image[0x1000:0x1080]==struct.pack("<32I",*code)
assert image[0x2000:0x2010]==bytes([1,2,3,4,5,6,7,8,1,2,3,9,5,6,7,8])
assert struct.unpack_from("<10I",image,0x2010)==(0x2038,0,0,0x2098,0x2050,0,0,0,0,0)
for rva in (0x2038,0x2050): assert struct.unpack_from("<3Q",image,rva)==(0x2068,0x2084,0)
for rva,name in ((0x2068,b"NtQueryInformationProcess"),(0x2084,b"RtlCompareMemory")):
    assert image[rva:rva+2]==b"\0\0" and image[rva+2:rva+3+len(name)]==name+b"\0"
assert image[0x2098:0x20a2]==b"ntdll.dll\0"
print("PF280A_FIXED_TWO_IMPORT_FIXTURE_BUILD_OK")
PY
llvm-objdump -p -d "$out/pf280a.exe" > "$out/pf280a-disassembly.txt"
