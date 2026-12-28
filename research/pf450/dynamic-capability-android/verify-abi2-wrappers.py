#!/usr/bin/env python3
import hashlib,pathlib,re,struct,sys
p=pathlib.Path; root=p(sys.argv[1]); report=root/"report"
for b in (root/"lib/arm64-v8a").glob("*.so"):
    data=b.read_bytes();t=(report/("abi2-"+b.name+".elf")).read_text()
    needed=sorted(set(re.findall(r"Shared library: \[([^\]]+)\]",t)))
    assert not re.search(r'\b(RPATH|RUNPATH|TEXTREL)\b',t)
    if b.name.endswith("_launcher.so"):
        assert needed==["libc.so"] and b"/com.playforge.pf450.dynamicresearchabi2-" in data and b"/com.playforge.pf450.dynamicresearch-" not in data
        assert b"e13c32bcd16e15395763cc76b1d9ce7aa88121b49b16a038b9f6f9847d345c0d" in data
    elif b.name.endswith("_engine.so"):
        assert needed==["libc.so","libm.so"] and hashlib.sha256(data).hexdigest()=="e13c32bcd16e15395763cc76b1d9ce7aa88121b49b16a038b9f6f9847d345c0d"
    else:
        assert needed==["libandroid.so","libc.so","libdl.so"]
        for name in ["readAsset","run","controls","pidfdState"]:assert "Java_com_playforge_pf450_dynamicresearchabi2_NativeBridge_"+name in t
        assert "Java_com_playforge_pf450_dynamicresearch_NativeBridge_" not in t
        assert b"/com.playforge.pf450.dynamicresearchabi2-" in data and b"/com.playforge.pf450.dynamicresearchabi2/cache/pf450-sentinel" in data
        assert b"/com.playforge.pf450.dynamicresearch-" not in data and b"/com.playforge.pf450.dynamicresearch/cache/pf450-sentinel" not in data
        assert hashlib.sha256((root/"lib/arm64-v8a/libpf450_dyn_launcher.so").read_bytes()).hexdigest().encode() in data
        for name in ["ASharedMemory_create","ASharedMemory_getSize","ASharedMemory_setProt"]:assert name in t
    with b.open("rb") as f:
        h=f.read(64);assert h[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HH",h,16)==(3,183)
        off=struct.unpack_from("<Q",h,32)[0];size,count=struct.unpack_from("<HH",h,54);assert size==56 and 0<count<256
        loads=stack=0
        for i in range(count):
            f.seek(off+i*size);typ,flags,o,v,pa,fs,ms,a=struct.unpack("<IIQQQQQQ",f.read(56))
            if typ==1:loads+=1;assert flags&3!=3 and a>=16384 and o%a==v%a and fs<=ms
            elif typ==0x6474e551:stack+=1;assert not flags&1
        assert loads>=2 and stack==1
    print(b.name,len(data),hashlib.sha256(data).hexdigest(),needed)
assert hashlib.sha256((root/"assets/fixed-pack.data").read_bytes()).hexdigest()=="bc5d95f1d68fb4aa59a1dfd881c9aa9fb172b63c723205ca4873864439db8d2e"
print("PF450_VARIANT_WRAPPERS_ONLY_LINK_AND_EXACT_ENGINE_PACK_OK")
