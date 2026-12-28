#!/usr/bin/env python3
"""Derive exact identity-only standalone ABI4 package. No original files changed."""
import pathlib,sys,difflib,shutil
p=pathlib.Path
original,variant,report=map(p,sys.argv[1:])
shutil.copytree(original,variant)
(variant.parent/"lifecycle").mkdir()
shutil.copy2(original.parent/"lifecycle"/"pf_sha256.h",variant.parent/"lifecycle"/"pf_sha256.h")
old="com.playforge.pf450.dynamicresearch";new=old+"abi4"
old_jni="Java_com_playforge_pf450_dynamicresearch_";new_jni="Java_com_playforge_pf450_dynamicresearchabi4_"
java="java/com/playforge/pf450/dynamicresearch/"
expected={"AndroidManifest.xml":(1,0),"fixed-launcher.c":(1,0),"native-supervisor.c":(1,0),"jni.c":(2,4),
          java+"MainActivity.java":(1,0),java+"ProbeService.java":(2,0),java+"NativeBridge.java":(1,0),
          java+"Protocol.java":(4,0),java+"OwnerTokenService.java":(1,0),java+"PhaseGate.java":(1,0)}
out=[]
for name,(package_count,jni_count) in expected.items():
    a=(original/name).read_text()
    assert a.count(old)==package_count and a.count(old_jni)==jni_count,name
    assert new not in a and new_jni not in a
    b=a.replace(old,new).replace(old_jni,new_jni)
    if name=="AndroidManifest.xml":
        assert b.count('android:label="PF450 Dynamic Research"')==1 and b.count('android:versionName="PF450-research-1"')==1
        b=b.replace('android:label="PF450 Dynamic Research"','android:label="PF450 Dynamic Marker Research"').replace('android:versionName="PF450-research-1"','android:versionName="PF450-research-abi4"')
    reverse=b.replace(new,old).replace(new_jni,old_jni)
    if name=="AndroidManifest.xml":reverse=reverse.replace('android:label="PF450 Dynamic Marker Research"','android:label="PF450 Dynamic Research"').replace('android:versionName="PF450-research-abi4"','android:versionName="PF450-research-1"')
    assert reverse==a,name
    (variant/name).write_text(b)
    out+=difflib.unified_diff(a.splitlines(True),b.splitlines(True),fromfile="original/"+name,tofile="abi4/"+name)
for f in original.rglob("*"):
    if f.is_file() and str(f.relative_to(original)) not in expected:assert f.read_bytes()==(variant/f.relative_to(original)).read_bytes(),f
(report/"namespace-only.diff").write_text("".join(out))
print("PF450_VARIANT_EXACT_NAMESPACE_ONLY_REVERSE_OK",len(expected))
