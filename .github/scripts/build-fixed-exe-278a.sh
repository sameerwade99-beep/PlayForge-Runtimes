#!/usr/bin/env bash
set -euo pipefail
out="$1"
mkdir -p "$out"
cat > "$out/pf278a.s" <<'ASM'
.text
.p2align 2
.globl pf278a_entry
pf278a_entry:
    mov w0, #19
    mov w1, #23
    add w0, w0, w1
    ret
ASM
clang --target=aarch64-pc-windows-msvc -c "$out/pf278a.s" -o "$out/pf278a.obj"
lld-link /entry:pf278a_entry /subsystem:console /machine:arm64 /nodefaultlib /dynamicbase /nxcompat /base:0x140000000 "/out:$out/pf278a.exe" "$out/pf278a.obj"
python3 - "$out/pf278a.exe" <<'PY'
import pathlib,struct,sys
b=pathlib.Path(sys.argv[1]).read_bytes()
u16=lambda o:struct.unpack_from("<H",b,o)[0]
u32=lambda o:struct.unpack_from("<I",b,o)[0]
u64=lambda o:struct.unpack_from("<Q",b,o)[0]
assert b[:2]==b"MZ"
p=u32(60); h=p+24
assert b[p:p+4]==b"PE\0\0" and u16(p+4)==0xaa64
assert not (u16(p+22)&0x2000)
assert u16(h)==0x20b and u64(h+24)==0x140000000
assert u16(h+70)&0x140==0x140  # DYNAMIC_BASE and NX_COMPAT
assert not (u16(p+22)&1)  # no RELOCS_STRIPPED flag
assert u32(h+108)>=16
for i in (1,5,9,13,14):
    assert u32(h+112+i*8)==u32(h+116+i*8)==0
entry=u32(h+16)
sections=h+u16(p+20)
matches=0
for i in range(u16(p+6)):
    q=sections+40*i
    va,rawsize,rawptr=u32(q+12),u32(q+16),u32(q+20)
    flags=u32(q+36)
    assert flags&0xa0000000!=0xa0000000
    if va<=entry and entry+16<=va+rawsize:
        off=rawptr+entry-va
        assert flags&0x60000000==0x60000000 and not flags&0x80000000
        assert b[off:off+16]==struct.pack("<4I",0x52800260,0x528002e1,0x0b010000,0xd65f03c0)
        matches+=1
assert matches==1
print("PF278A_FIXED_EXE_BUILD_VERIFIED")
PY
llvm-objdump -d "$out/pf278a.exe" > "$out/pf278a-disassembly.txt"
sha256sum "$out/pf278a.exe"
