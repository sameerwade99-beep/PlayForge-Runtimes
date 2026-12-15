#!/usr/bin/env bash
set -euo pipefail
root="$RUNNER_TEMP/266c-project"
out="$RUNNER_TEMP/266c-report"
mkdir -p "$root/app/src/main/jniLibs/arm64-v8a" "$root/app/src/main/java/org/playforge/research/bionic266b" "$root/app/src/androidTest/java/org/playforge/research/bionic266b" "$out"
(cd "$RUNNER_TEMP/fixture266a"; sha256sum --strict -c SHA256SUMS)
pre="$RUNNER_TEMP/preloader266b/preloader-static-pie.unexecuted"
echo "072d5b1700926cee9726831cdf94132f45952472adf0c2bd259b3d2072bf67cc  $pre" | sha256sum -c -
test "$(stat -c %s "$pre")" = 39368
cp "$RUNNER_TEMP/fixture266a/fixture.inert" "$root/app/src/main/jniLibs/arm64-v8a/libpf266b_fixture.so"
cp "$pre" "$root/app/src/main/jniLibs/arm64-v8a/libpf266b_preloader.so"
# Verify exact compile-only 265B artifact before staging the single native library.
(cd "$RUNNER_TEMP/ntdll267a"; sha256sum --strict -c candidate.sha256)
candidate="$RUNNER_TEMP/ntdll267a/candidate/libplayforge_ntdll260.so"
test -s "$candidate"
echo "923a29c3b0c6302d50aab07b2558f393530565e3049cc36f8cb01f4ba229c2e4  $candidate" | sha256sum --strict -c -
readelf -W -h -l -d "$candidate" > "$out/ntdll-elf.txt"
python3 - "$candidate" "$out/ntdll-elf.txt" <<'PY'
import pathlib,sys,re,struct
p,t=map(pathlib.Path,sys.argv[1:])
b=p.read_bytes()
assert b[:6]==b'\x7fELF\x02\x01'
assert struct.unpack_from('<HH',b,16)==(3,183)
s=t.read_text()
assert 'TEXTREL' not in s and 'libc.so.6' not in s and 'ld-linux-aarch64' not in s
for line in s.splitlines():
    f=line.split()
    if f and f[0] in ('LOAD','GNU_STACK'):
        flags=''.join(f[6:-1])
        assert not ('W' in flags and 'E' in flags),line
        if f[0]=='GNU_STACK': assert 'E' not in flags,line
        else:
            a=int(f[-1],16)
            assert a>=4096 and (int(f[1],16)-int(f[2],16))%a==0,line
print('PF267A_NTDLL_ELF_REVIEW_OK')
PY
cp "$candidate" "$root/app/src/main/jniLibs/arm64-v8a/libplayforge_ntdll260.so"
sha256sum "$candidate" > "$out/ntdll-input.sha256"
loader="$RUNNER_TEMP/ntdll267a/candidate/libplayforge_wine260.so"
test -s "$loader"
echo "1c658540b34b19fe6358b4c12a76b8ae8884236f45a884690a5c2c52ab6e6021  $loader" | sha256sum --strict -c -
readelf -W -h -l -d "$loader" > "$out/wine-loader-elf.txt"
python3 - "$loader" "$out/wine-loader-elf.txt" <<'PY'
import pathlib,struct,sys
p,t=map(pathlib.Path,sys.argv[1:])
b=p.read_bytes()
assert b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(3,183)
s=t.read_text()
assert '/system/bin/linker64' in s and 'TEXTREL' not in s and 'libc.so.6' not in s
for line in s.splitlines():
    f=line.split()
    if f and f[0] in ('LOAD','GNU_STACK'):
        flags=''.join(f[6:-1])
        assert not ('W' in flags and 'E' in flags),line
        if f[0]=='GNU_STACK': assert 'E' not in flags,line
        else:
            a=int(f[-1],16)
            assert a>=4096 and (int(f[1],16)-int(f[2],16))%a==0,line
print('PF268A_WINE_LOADER_ELF_REVIEW_OK')
PY
cp "$loader" "$root/app/src/main/jniLibs/arm64-v8a/libplayforge_wine260.so"
sha256sum "$loader" > "$out/wine-loader-input.sha256"
(cd "$RUNNER_TEMP/server269b"; sha256sum --strict -c SHA256SUMS)
server="$RUNNER_TEMP/server269b/wineserver"
echo "a6afc23601c28330ac4f7c11c56bb7221c4f96fced41cfe032ac4137fa91a196  $server" | sha256sum --strict -c -
mkdir -p "$root/app/src/main/assets/nls"
cp "$RUNNER_TEMP/server269b/l_intl.nls" "$root/app/src/main/assets/nls/l_intl.nls"
cp "$RUNNER_TEMP/server269b/server-nls.patch" "$out/"
(cd "$RUNNER_TEMP/map273a"; sha256sum --strict -c SHA256SUMS)
for name in libpf273a_ntdll.so libpf273a_wine.so; do
  cp "$RUNNER_TEMP/map273a/$name" "$root/app/src/main/jniLibs/arm64-v8a/$name"
done
cp "$RUNNER_TEMP/map273a/273a-complete.patch" "$out/"
cp "$RUNNER_TEMP/map273a/pf278a.s" "$RUNNER_TEMP/map273a/pf278a-disassembly.txt" "$out/"
cp "$RUNNER_TEMP/map273a/pf279a.s" "$RUNNER_TEMP/map273a/pf279a.def" "$RUNNER_TEMP/map273a/pf279a-disassembly.txt" "$out/"
cp "$RUNNER_TEMP/map273a/pf280a.s" "$RUNNER_TEMP/map273a/pf280a.def" "$RUNNER_TEMP/map273a/pf280a-disassembly.txt" "$out/"
(cd "$RUNNER_TEMP/core272a"; sha256sum --strict -c SHA256SUMS)
python3 - "$RUNNER_TEMP/core272a" "$root/app/src/main/assets/core272a" <<'PY'
import hashlib,json,pathlib,struct,sys,zipfile
src,dst=map(pathlib.Path,sys.argv[1:])
dst.mkdir(parents=True)
wanted=("aarch64-windows/shell32.dll","aarch64-windows/ntdll.dll","aarch64-windows/apisetschema.dll","aarch64-windows/kernelbase.dll","aarch64-windows/kernel32.dll","aarch64-windows/wineboot.exe","aarch64-windows/cmd.exe","share/wine/wine.inf")
archive=src/"arm64-windows-data262.zip"
h=hashlib.sha256()
with archive.open("rb") as f:
    for block in iter(lambda:f.read(1048576),b""): h.update(block)
assert h.hexdigest()==json.loads((src/"linkage.json").read_text())["data_sha256"]
with zipfile.ZipFile(archive) as z:
    rows=[json.loads(x) for x in z.read("manifest.jsonl").decode().splitlines()]
    assert len(rows)==841 and len({x["path"] for x in rows})==841
    pins={x["path"]:x for x in rows}
    manifest=[]
    for name in wanted:
        info=z.getinfo(name)
        row=pins[name]
        assert 0<info.file_size==row["bytes"]<=64*1024*1024
        b=z.read(name)
        assert hashlib.sha256(b).hexdigest()==row["sha256"]
        if name.startswith("aarch64-windows/"):
            assert b[:2]==b"MZ"
            off=struct.unpack_from("<I",b,60)[0]
            assert 64<=off<=len(b)-26
            assert b[off:off+4]==b"PE\0\0" and struct.unpack_from("<H",b,off+4)[0]==0xaa64
            assert struct.unpack_from("<H",b,off+24)[0]==0x20b
        p=dst/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b)
        manifest.append(f"{name}\t{len(b)}\t{row['sha256']}\n")
    for name in ("l_intl.nls","locale.nls","c_1252.nls","c_437.nls"):
        b=(src.parent/"map273a"/name).read_bytes()
        assert 4096<len(b)<=64*1024*1024
        path="share/wine/nls/"+name
        p=dst/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b)
        manifest.append(f"{path}\t{len(b)}\t{hashlib.sha256(b).hexdigest()}\n")
    path="aarch64-windows/pf278a.exe"
    b=(src.parent/"map273a"/"pf278a.exe").read_bytes()
    assert 512<=len(b)<=65536 and b[:2]==b"MZ"
    (dst/path).write_bytes(b)
    manifest.append(f"{path}\t{len(b)}\t{hashlib.sha256(b).hexdigest()}\n")
    path="aarch64-windows/pf279a.exe"
    b=(src.parent/"map273a"/"pf279a.exe").read_bytes()
    assert 512<=len(b)<=65536 and b[:2]==b"MZ"
    (dst/path).write_bytes(b)
    manifest.append(f"{path}\t{len(b)}\t{hashlib.sha256(b).hexdigest()}\n")
    path="aarch64-windows/pf280a.exe"
    b=(src.parent/"map273a"/"pf280a.exe").read_bytes()
    assert 512<=len(b)<=65536 and b[:2]==b"MZ"
    (dst/path).write_bytes(b)
    manifest.append(f"{path}\t{len(b)}\t{hashlib.sha256(b).hexdigest()}\n")
    (dst/"manifest.tsv").write_text("".join(manifest))
# The 332A output slots and return sites belong to this ARM64 PE build.
assert hashlib.sha256((dst/"aarch64-windows/ntdll.dll").read_bytes()).hexdigest()=="053e83e87a22e76c9f892f9cd8017c167868a8fba7d6d1829471d4555570745f"
assert hashlib.sha256((dst/"share/wine/nls/locale.nls").read_bytes()).hexdigest()=="868e5d3a3f115c2649706f566f9741aa3e2c6927c10b3f07d5e4c76b0e403115"
for name,digest in {
    "l_intl.nls": "ad190cb85aa387d3d92a9d97ff254e20bf982a2ea9c11c2cad651ba0f8d20584",
    "c_1252.nls": "e2634ee32da7977d762d2d45be2053309ee718572a7d8bb0034180dc1b0b6b76",
    "c_437.nls": "04d741575060dfcd57d8650f70e65db154944bae95e8dfbe058fadee639e21d0",
}.items():
    assert hashlib.sha256((dst/"share/wine/nls"/name).read_bytes()).hexdigest()==digest,name
print("PF333A_NLS_INPUTS_VERIFIED")
for name,size,digest in (
    ("cmd.exe",1310720,"2a33b912bff147d128e65393266d36504dd2a8f2576c9071fa862b65a32d9160"),
    ("shell32.dll",12976128,"fa500d0e9acc9f41845d73d9c8da5ea32a32ea15e6cdb9420ce6f411f4982da0"),
):
    image=(dst/"aarch64-windows"/name).read_bytes()
    assert len(image)==size and hashlib.sha256(image).hexdigest()==digest,name
print("PF334A_CMD_AND_SHELL32_PINNED")
# Bind the map and protection call sites to the staged PE files.
image=(dst/"aarch64-windows/shell32.dll").read_bytes()
ntdll=(dst/"aarch64-windows/ntdll.dll").read_bytes()
def word(image,rva):
    return struct.unpack_from("<I",image,rva)[0]
for site,stub,svc in ((0x408f8,0x640b0,0x28),(0x46e38,0x645b0,0x50),(0x46ff4,0x645b0,0x50)):
    assert word(ntdll,site)==(0x94000000|((stub-site)//4))
    assert word(ntdll,stub)==(0xd2800008|(svc<<5))
assert word(image,60)==0x78 and word(image,0x78+8)==0x6b13fb21
assert word(image,0x78+40)==0x8551c and word(image,0x78+80)==0xbe0000
assert image[0x8551c:0x8552c].hex()=="8bedfe17e30100b0e60100d0e40301aa"
assert struct.unpack_from("<II",image,0x78+24+112+40)==(0x8d0000,0x11b8)
cursor=0x8d0000
assert struct.unpack_from("<Q",image,0x78+48)[0]==0x180000000
assert struct.unpack_from("<H",image,0x78+94)[0]&0x40
targets=set()
previous=0
while cursor<0x8d11b8:
    page,size=struct.unpack_from("<II",image,cursor)
    assert size>=8 and size%4==0 and cursor+size<=0x8d11b8
    for (entry,) in struct.iter_unpack("<H",image[cursor+8:cursor+size]):
        if entry>>12==0: continue
        target=page+(entry&4095)
        assert entry>>12==10 and 0x90000<=target<=0xe0000-8 and target not in targets
        assert not target&7 and target>previous
        previous=target
        original=struct.unpack_from("<Q",image,target)[0]
        assert 0x180000000<=original<0x180be0000
        targets.add(target)
    cursor+=size
assert len(targets)==2140
print("PF335A_PINNED_MAP_SITES_AND_DIR64_OK")
print("PF335B_DISK_IMAGE_BASE_AND_POINTERS_OK")
print("PF272A_CORE_DATA_BUILD_VERIFIED")
PY

readelf -W -h -l -d "$server" > "$out/wineserver-elf.txt"
python3 - "$server" "$out/wineserver-elf.txt" <<'PY'
import pathlib,struct,sys
p,t=map(pathlib.Path,sys.argv[1:])
b=p.read_bytes()
assert b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(3,183)
s=t.read_text()
assert '/system/bin/linker64' in s and 'TEXTREL' not in s and 'libc.so.6' not in s
for line in s.splitlines():
    f=line.split()
    if f and f[0] in ('LOAD','GNU_STACK'):
        flags=''.join(f[6:-1])
        assert not ('W' in flags and 'E' in flags),line
        if f[0]=='GNU_STACK': assert 'E' not in flags,line
        else:
            a=int(f[-1],16)
            assert a>=4096 and (int(f[1],16)-int(f[2],16))%a==0,line
print('PF269A_WINESERVER_ELF_REVIEW_OK')
PY
cp "$server" "$root/app/src/main/jniLibs/arm64-v8a/libplayforge_native_wineserver.so"
sha256sum "$server" > "$out/wineserver-input.sha256"
mkdir -p "$root/app/src/main/assets/licenses/wine"
cp "$RUNNER_TEMP/ntdll267a/COPYING.LIB" "$root/app/src/main/assets/licenses/wine/"
printf '%s\n' 'Wine 11.0, upstream source: https://github.com/wine-mirror/wine/tree/db11d0fe6a169c457e23d007e20404643d067aa8; candidate patch is supplied in 265B report.' > "$root/app/src/main/assets/licenses/wine/source.txt"
cp "$RUNNER_TEMP/ntdll267a/265b-complete.patch" "$root/app/src/main/assets/licenses/wine/"
cp "$RUNNER_TEMP/server269b/server-nls.patch" "$root/app/src/main/assets/licenses/wine/"
cp "$RUNNER_TEMP/map273a/273a-complete.patch" "$root/app/src/main/assets/licenses/wine/"
ndk=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -Vr | head -1)
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang" -std=c11 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,noexecstack,-z,max-page-size=16384 .github/fixtures/handoff-supervisor-266c.c -o "$root/app/src/main/jniLibs/arm64-v8a/libpf266c_supervisor.so"
cp .github/fixtures/handoff-supervisor-266c.c "$out/"
cat > "$out/ntdll-probe.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    char path[4096];
    ssize_t n=readlink("/proc/self/exe",path,sizeof(path)-1);
    if(n<=0 || n>=(ssize_t)sizeof(path)-1) return 2;
    path[n]=0;
    char *slash=strrchr(path,'/');
    if(!slash) return 2;
    *slash=0;
    char lib[4096];
    if(snprintf(lib,sizeof(lib),"%s/libplayforge_ntdll260.so",path)>=(int)sizeof(lib)) return 2;
    puts("PF267A_DLOPEN_BEGIN");
    void *handle=dlopen(lib,RTLD_NOW|RTLD_LOCAL);
    if(!handle) { const char *e=dlerror(); printf("PF267A_DLOPEN_FAILED %s\n",e?e:"unknown"); return 3; }
    puts("PF267A_DLOPEN_OK");
    dlerror();
    void *symbol=dlsym(handle,"__wine_main");
    const char *error=dlerror();
    if(error || !symbol) { printf("PF267A_SYMBOL_FAILED %s\n",error?error:"null"); return 4; }
    puts("PF267A_WINE_MAIN_SYMBOL_OK_NOT_CALLED");
    puts("PF267A_NTDLL_LINKER_OK");
    return 44;
}
C
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang" -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fPIE -pie -Wl,-z,noexecstack,-z,max-page-size=16384 "$out/ntdll-probe.c" -ldl -o "$root/app/src/main/jniLibs/arm64-v8a/libpf267a_probe.so"
cat > "$root/settings.gradle" <<'EOF'
pluginManagement {
    repositories {
        google()
        maven { url = uri('https://maven-central.storage-download.googleapis.com/maven2/') }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven { url = uri('https://maven-central.storage-download.googleapis.com/maven2/') }
    }
}
rootProject.name = 'PlayForgeIsolatedResearch266B'
include ':app'
EOF
cat > "$root/build.gradle" <<'EOF'
plugins {
    id 'com.android.application' version '8.7.3' apply false
}
EOF
cat > "$root/gradle.properties" <<'EOF'
android.useAndroidX=true
org.gradle.jvmargs=-Xmx1536m -Dfile.encoding=UTF-8
EOF
cat > "$root/app/build.gradle" <<'EOF'
plugins { id 'com.android.application' }
android {
    namespace 'org.playforge.research.bionic266b'
    compileSdk 35
    defaultConfig {
        applicationId 'org.playforge.research.bionic266b.pf335b'
        minSdk 31
        targetSdk 35
        versionCode 82
        versionName '335B-research'
        testInstrumentationRunner 'androidx.test.runner.AndroidJUnitRunner'
        ndk { abiFilters 'arm64-v8a' }
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += ['**/libpf266b_fixture.so','**/libpf266b_preloader.so','**/libpf266c_supervisor.so','**/libpf267a_probe.so','**/libplayforge_ntdll260.so','**/libplayforge_wine260.so','**/libplayforge_native_wineserver.so','**/libpf273a_ntdll.so','**/libpf273a_wine.so']
        }
    }
}
dependencies {
    androidTestImplementation 'androidx.test:runner:1.6.2'
    androidTestImplementation 'androidx.test.ext:junit:1.2.1'
    androidTestImplementation 'junit:junit:4.13.2'
}
EOF
cat > "$root/app/src/main/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:label="PlayForge 335B (Separate Test)" android:theme="@android:style/Theme.Material.Light.NoActionBar" android:allowBackup="false" android:extractNativeLibs="true">
    <activity android:name=".ResearchActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
    </activity>
  </application>
</manifest>
EOF
cat > "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java" <<'EOF'
package org.playforge.research.bionic266b;
import android.app.Activity;
import android.os.Bundle;
import android.widget.*;
import android.content.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.concurrent.TimeUnit;

public final class ResearchActivity extends Activity {
    private TextView report;
    private Button start;
    private File coreDataRoot;
    private boolean expectMissingCore;
    private boolean mapAttempted,mapPassed;
    private int pf327aPassed,pf327aFailed,pf327aBlocked;
    private boolean pf327aIntegrity;
    private void caseResult(String name,String result) {
        if(result.equals("PASS")) pf327aPassed++;
        else if(result.equals("FAIL")) pf327aFailed++;
        else pf327aBlocked++;
        append("PF327A_CASE name="+name+" result="+result);
    }
    private boolean runCase(File supervisor,String name,String mode,String marker) {
        try {
            boolean ok=runFixed(supervisor,mode,marker,name.equals("SHELL32_MAP_RESTORE"));
            caseResult(name,ok?"PASS":"FAIL");
            return ok;
        } catch(Exception e) {
            append("PF327A_CASE_ERROR name="+name+" error="+e);
            caseResult(name,"FAIL");
            return false;
        }
    }
    private final StringBuilder history=new StringBuilder();
    private void append(String text) {
        history.append(text).append('\n');
        final String snapshot=history.toString();
        runOnUiThread(()->report.setText(snapshot));
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout view=new LinearLayout(this);
        view.setOrientation(LinearLayout.VERTICAL);
        final int insetPadding=Math.round(16*getResources().getDisplayMetrics().density);
        getWindow().setDecorFitsSystemWindows(false);
        view.setOnApplyWindowInsetsListener((v,insets)->{
            android.graphics.Insets bars=insets.getInsets(android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
            v.setPadding(bars.left+insetPadding,bars.top+insetPadding,bars.right+insetPadding,bars.bottom+insetPadding);
            return insets;
        });
        view.setPadding(insetPadding,insetPadding,insetPadding,insetPadding);
        view.setBackgroundColor(0xfff5f7fb);
        start=new Button(this);
        start.setText("Run all native diagnostics");
        Button copy=new Button(this);
        copy.setText("Copy full report");
        Button summary=new Button(this);
        summary.setText("Copy short result");
        summary.setAllCaps(false);
        summary.setTextColor(android.graphics.Color.BLACK);
        summary.setBackgroundColor(0xffdbeafe);
        report=new TextView(this);
        report.setTextIsSelectable(true);
        report.setTypeface(android.graphics.Typeface.MONOSPACE);
        ScrollView scroll=new ScrollView(this);
        scroll.addView(report);
        final float density=getResources().getDisplayMetrics().density;
        final int buttonHeight=Math.round(56*density);
        final int margin=Math.round(8*density);
        start.setTextColor(android.graphics.Color.BLACK);
        copy.setTextColor(android.graphics.Color.BLACK);
        start.setBackgroundColor(0xffdbeafe);
        copy.setBackgroundColor(0xffdbeafe);
        start.setAllCaps(false);
        copy.setAllCaps(false);
        LinearLayout.LayoutParams startParams=new LinearLayout.LayoutParams(-1,buttonHeight);
        startParams.bottomMargin=margin;
        LinearLayout.LayoutParams copyParams=new LinearLayout.LayoutParams(-1,buttonHeight);
        copyParams.bottomMargin=margin;
        TextView heading=new TextView(this);
        heading.setText("PlayForge 335B — Separate Test");
        heading.setTextSize(22);
        heading.setTextColor(0xff172033);
        heading.setPadding(0,0,0,margin);
        view.addView(heading,new LinearLayout.LayoutParams(-1,-2));
        report.setTextColor(0xff172033);
        view.addView(scroll,new LinearLayout.LayoutParams(-1,0,1f));
        view.addView(start,startParams);
        view.addView(copy,copyParams);
        view.addView(summary,new LinearLayout.LayoutParams(-1,buttonHeight));
        setContentView(view);
        view.requestApplyInsets();
        report.setText("One manual run: independent native checks, core mapping, relocation, and bounded IAT diagnostics. Not full Wine initialization; no WineBoot.");
        copy.setOnClickListener(v->{
            android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("266C report",report.getText()));
        });
        summary.setOnClickListener(v->{
            String full=report.getText().toString();
            StringBuilder shortResult=new StringBuilder("PlayForge Research 335B — unified result\n");
            StringBuilder cases=new StringBuilder(),latest=new StringBuilder(),errors=new StringBuilder(),proofs=new StringBuilder();
            for(String line:full.split("\\r?\\n")) {
                if(line.startsWith("PF327A_CASE ") || line.startsWith("PF327A_SUITE_") || line.startsWith("PF327A_MISSING_COUNT"))
                    cases.append(line).append('\n');
                else if(line.startsWith("PF327A_MISSING ") || line.startsWith("PF327A_CASE_ERROR") ||
                        line.startsWith("PF327A_UNSUPPORTED") || line.startsWith("PF327A_UNRESOLVED") ||
                        line.startsWith("PF327A_FORWARDER") || line.startsWith("PF327A_INCOMPLETE") || line.startsWith("PF328A_UNSUPPORTED") || line.startsWith("PF328A_INCOMPLETE") || line.startsWith("PF328A_BUDGET") || line.startsWith("PF329A_UNSUPPORTED") || line.startsWith("PF329A_UNRESOLVED") || line.startsWith("PF329A_INCOMPLETE") || line.startsWith("PF331A_UNSUPPORTED") || line.startsWith("PF331A_REJECTED") || line.startsWith("PF331A_UNEXPECTED") || line.startsWith("PF331A_INCOMPLETE") ||
                        line.contains("_MISMATCH") || line.contains("_FAILED") || line.startsWith("PF266C_ERROR"))
                    { if(errors.length()<1800) errors.append(line).append('\n'); }
                else if(line.startsWith("PF335B_")) latest.append(line).append('\n');
                else if(line.startsWith("PF335A_") && !line.contains("index=") &&
                        !line.contains("_REQUEST") && !line.contains("PROTECT_STATUS") &&
                        !line.contains("OWNED_SECTION_OK") && !line.contains("RW_NX_READBACK") &&
                        !line.contains("HOST_X18") && !line.contains("GUEST_OUTPUT") && !line.contains("RETURN_TO_PE"))
                    latest.append(line).append('\n');
                else if(line.startsWith("PF334A_") || line.startsWith("PF333A_") || line.startsWith("PF332A_") || line.startsWith("PF331A_") || line.startsWith("PF329A_") || line.startsWith("PF328A_") || line.startsWith("PF327A_") || line.startsWith("PF326A_") || line.startsWith("PF295A_STOP"))
                    { latest.append(line).append('\n'); if(latest.length()>3300) latest.delete(0,latest.indexOf("\n",latest.length()-2900)+1); }
                else if(line.contains("_VERIFIED") || line.startsWith("PF268A_FULL_WINE_INITIALIZATION=") ||
                        line.startsWith("PF278A_NORMAL_WINDOWS_PROCESS_START=") || line.startsWith("PF266C_WINEBOOT_NOT_AUTHORIZED"))
                    { proofs.append(line).append('\n'); if(proofs.length()>1200) proofs.delete(0,proofs.indexOf("\n",proofs.length()-1000)+1); }
            }
            shortResult.append(cases).append(errors).append(latest).append(proofs);
            android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("335B summary",shortResult.toString()));
        });
        start.setOnClickListener(v->{
            start.setEnabled(false);
            history.setLength(0);
            pf327aPassed=pf327aFailed=pf327aBlocked=0;
            pf327aIntegrity=false;
            new Thread(()->{
                try { runTests(); }
                catch(Exception e) { append("PF266C_ERROR="+e); if(!pf327aIntegrity) caseResult("ASSET_INTEGRITY","FAIL"); else caseResult("UNHANDLED","FAIL"); }
                finally {
                    append("PF268A_FULL_WINE_INITIALIZATION=NOT_RUN");
                    append("PF266C_PE_MAPPING="+(mapPassed?"VERIFIED":mapAttempted?"ATTEMPTED_NOT_VERIFIED":"NOT_RUN"));
                    append("PF266C_PE_ENTRY="+(mapPassed?"FIXED_EXE_ENTRY_VERIFIED":mapAttempted?"ATTEMPTED_NOT_VERIFIED":"NOT_RUN"));
                    append("PF278A_NORMAL_WINDOWS_PROCESS_START=NOT_RUN");
                    append("PF275A_PE_EXPORT_EXECUTION="+(mapPassed?"VERIFIED":mapAttempted?"ATTEMPTED_NOT_VERIFIED":"NOT_RUN"));
                    append("PF266C_WINEBOOT_NOT_AUTHORIZED");
                    append("PF327A_SUITE_TOTAL pass="+pf327aPassed+" fail="+pf327aFailed+" blocked="+pf327aBlocked);
                    append("PF327A_SUITE_RESULT="+(pf327aFailed==0 && pf327aBlocked==0 && pf327aPassed==14?"PASS_BOUNDED":"NOT_FULLY_VERIFIED"));
                    runOnUiThread(()->start.setEnabled(true));
                }
            }).start();
        });
    }
    private void runTests() throws Exception {
        coreDataRoot=null;
        mapAttempted=false; mapPassed=false;
        expectMissingCore=false;
        append("PF266C_START Android="+android.os.Build.VERSION.SDK_INT);
        if(!android.os.Process.is64Bit() || !"aarch64".equals(android.system.Os.uname().machine))
            throw new IOException("Native ARM64 Android required");
        File lib=new File(getApplicationInfo().nativeLibraryDir).getCanonicalFile();
        String[] names={"libpf266b_fixture.so","libpf266b_preloader.so","libpf266c_supervisor.so","libpf267a_probe.so","libplayforge_ntdll260.so","libplayforge_wine260.so","libplayforge_native_wineserver.so","libpf273a_ntdll.so","libpf273a_wine.so"};
        for(String name:names) {
            File f=new File(lib,name);
            if(!f.isFile() || !lib.equals(f.getCanonicalFile().getParentFile())) throw new IOException("Missing "+name);
            MessageDigest sha=MessageDigest.getInstance("SHA-256");
            try(InputStream in=new FileInputStream(f)) {
                byte[] buf=new byte[65536]; int n;
                while((n=in.read(buf))!=-1) sha.update(buf,0,n);
            }
            StringBuilder hex=new StringBuilder();
            for(byte x:sha.digest()) hex.append(String.format(java.util.Locale.ROOT,"%02x",x&255));
            if(name.equals("libpf266b_preloader.so") && !hex.toString().equals("072d5b1700926cee9726831cdf94132f45952472adf0c2bd259b3d2072bf67cc")) throw new IOException("Preloader hash mismatch");
            if(name.equals("libplayforge_ntdll260.so") && !hex.toString().equals("PF267A_PINNED_SHA")) throw new IOException("NTDLL hash mismatch");
            if(name.equals("libplayforge_wine260.so") && !hex.toString().equals("PF268A_LOADER_PINNED_SHA")) throw new IOException("Wine loader hash mismatch");
            if(name.equals("libplayforge_native_wineserver.so") && !hex.toString().equals("PF269B_SERVER_PIN")) throw new IOException("WineServer hash mismatch");
            if(name.equals("libpf273a_ntdll.so") && !hex.toString().equals("PF273A_NTDLL_PIN")) throw new IOException("Diagnostic NTDLL hash mismatch");
            if(name.equals("libpf273a_wine.so") && !hex.toString().equals("PF273A_WINE_PIN")) throw new IOException("Diagnostic loader hash mismatch");
            append("PF266C_FILE "+name+" SHA256="+hex);
        }
        pf327aIntegrity=true;
        caseResult("ASSET_INTEGRITY","PASS");
        File supervisor=new File(lib,names[2]);
        boolean baseline=runCase(supervisor,"BASELINE","direct","PF266A_BIONIC_DIRECT_OK");
        boolean handoff=runCase(supervisor,"PRELOADER_HANDOFF","handoff","PF266A_BIONIC_HANDOFF_OK");
        if(baseline && handoff) append("PF266C_FIXED_NATIVE_HANDOFF_OK");
        boolean linker=runCase(supervisor,"NTDLL_LINKER","ntdll","PF267A_NTDLL_LINKER_OK");
        if(linker) append("PF267A_FIXED_NTDLL_LINKER_OK");
        boolean version=runCase(supervisor,"WINE_VERSION_DIRECT","wine-version","PF268A_VERSION_CHILD_START");
        if(version) append("PF268A_WINE_VERSION_DIRECT_OK");
        boolean wineHandoff=runCase(supervisor,"WINE_VERSION_HANDOFF","wine-handoff","PF268A_VERSION_CHILD_START");
        if(wineHandoff) append("PF268A_WINE_VERSION_HANDOFF_OK");
        if(version && wineHandoff) append("PF268A_FIXED_WINE_VERSION_OK");
        boolean serverVersion=runCase(supervisor,"SERVER_VERSION","server-version","PF269A_SERVER_CHILD_START");
        if(serverVersion) append("PF269A_SERVER_VERSION_OK");
        boolean server=runCase(supervisor,"SERVER_PROTOCOL","server-foreground","PF269A_SERVER_SOCKET_OBSERVED");
        if(server) {
            append("PF269A_FIXED_SERVER_LIFECYCLE_OK");
            append("PF269B_FIXED_SERVER_NLS_OK");
            append("PF270A_FIXED_SERVER_PROTOCOL_OK");
            append("PF271A_FIXED_FIRST_THREAD_OK");
        }
        try {
            coreDataRoot=stageCoreData();
            caseResult("CORE_DATA","PASS");
        } catch(Exception e) {
            append("PF327A_CASE_ERROR name=CORE_DATA error="+e);
            caseResult("CORE_DATA","FAIL");
            caseResult("NEGATIVE_PATH_CONTROL","BLOCKED");
            caseResult("VERIFIED_PATH_CONTROL","BLOCKED");
            caseResult("NATIVE_MAP","BLOCKED");
            caseResult("NATIVE_STARTUP","BLOCKED");
            caseResult("SHELL32_MAP_RESTORE","BLOCKED");
            return;
        }
        File verified=coreDataRoot;
        boolean rejected=false;
        try {
            coreDataRoot=Files.createTempDirectory(getCacheDir().toPath(),"pf272b-empty-").toFile().getCanonicalFile();
            android.system.Os.chmod(coreDataRoot.getPath(),0700);
            expectMissingCore=true;
            rejected=runCase(supervisor,"NEGATIVE_PATH_CONTROL","wine-version","PF262C missing or invalid packaged data");
        } catch(Exception e) {
            append("PF327A_CASE_ERROR name=NEGATIVE_PATH_CONTROL error="+e);
            caseResult("NEGATIVE_PATH_CONTROL","FAIL");
        } finally { expectMissingCore=false; coreDataRoot=verified; }
        if(rejected) append("PF272B_MISSING_DATA_REJECTED_OK");
        boolean accepted=runCase(supervisor,"VERIFIED_PATH_CONTROL","wine-version","PF268A_VERSION_CHILD_START");
        if(accepted) append("PF272B_VERIFIED_DATA_ACCEPTED_OK");
        if(rejected && accepted) {
            append("PF272A_FIXED_WINE_PATHS_OK");
            append("PF272B_FIXED_DIFFERENTIAL_PATH_OK");
        }
        if(!baseline || !handoff || !linker || !accepted || !server) {
            caseResult("NATIVE_MAP","BLOCKED");
            caseResult("NATIVE_STARTUP","BLOCKED");
            caseResult("SHELL32_MAP_RESTORE","BLOCKED");
            return;
        }
        append("PF273A_STAGE=NATIVE_WINE_MAP");
        mapAttempted=true;
        mapPassed=runCase(supervisor,"NATIVE_MAP","wine-map","PF273A_REAL_WINE_CHILD_START");
        if(mapPassed) {
        append("PF273A_FIXED_NATIVE_PE_MAP_OK");
        append("PF274A_FIXED_RELOCATION_OK");
        append("PF275A_FIXED_NATIVE_PE_CALL_OK");
        append("PF276A_FIXED_NATIVE_SERVICE_LINK_OK");
        append("PF277A_FIXED_PE_QUERY_OK");
        append("PF278A_FIXED_EXE_ENTRY_VERIFIED");
        append("PF279A_FIXED_EXE_IMPORT_VERIFIED");
        append("PF280A_FIXED_EXE_SERVICES_VERIFIED");
        append("PF281A_FIXED_CORE_DEPENDENCIES_VERIFIED");
        append("PF282A_FIXED_CORE_LINKAGE_VERIFIED");
        append("PF283A_FIXED_CORE_EXECUTION_VERIFIED");
        append("PF284A_FIXED_CORE_IDENTITY_VERIFIED");
        append("PF285A_FIXED_PROCESS_ENVIRONMENT_VERIFIED");
        append("PF286A_FIXED_PROCESS_PARAMETERS_VERIFIED");
        append("PF287A_FIXED_LOADER_DATA_VERIFIED");
        append("PF288A_FIXED_PROCESS_HEAP_VERIFIED");
        }
        append("PF289A_STAGE=NATIVE_STARTUP_PREFLIGHT");
        if(!runCase(supervisor,"NATIVE_STARTUP","wine-startup","PF289A_NATIVE_STARTUP_BEGIN")) {
            append("PF289A_STOP=NATIVE_STARTUP_PREFLIGHT");
            caseResult("SHELL32_MAP_RESTORE","BLOCKED");
            return;
        }
        append("PF289A_NATIVE_STARTUP_PREFLIGHT_VERIFIED");
        append("PF289B_FIXED_STARTUP_PATHS_VERIFIED");
        append("PF290A_FIXED_SERVER_REGISTRATION_VERIFIED");
        append("PF291A_FIXED_LOADER_CONTEXT_VERIFIED");
        append("PF292A_FIXED_LOADER_FIRST_BOUNDARY_VERIFIED");
        append("PF293A_FIXED_FIRST_SERVICE_RETURN_VERIFIED");
        append("PF294A_FIXED_SECOND_SERVICE_RETURN_VERIFIED");
        append("PF295A_FIXED_MEMORY_BATCH_VERIFIED");
        append("PF295B_FIXED_HEAP_MEMORY_VERIFIED");
        append("PF296A_FIXED_FREE_RETURN_VERIFIED");
        append("PF296B_FIXED_INITIAL_PARAMS_RELEASE_VERIFIED");
        append("PF297A_FIXED_OPEN_RETURN_VERIFIED");
        append("PF297B_FIXED_DIRECTORY_OPEN_VERIFIED");
        append("PF298A_FIXED_VOLUME_RETURN_VERIFIED");
        append("PF299A_FIXED_REGISTRY_RETURN_VERIFIED");
        append("PF300A_FIXED_SYSTEM_RETURN_VERIFIED");
        append("PF301A_FIXED_TOKEN_RETURN_VERIFIED");
        append("PF302A_FIXED_KEY_PREFLIGHT_VERIFIED");
        append("PF303A_FIXED_KEY_RETURN_VERIFIED");
        append("PF304A_FIXED_CONFIG_RETURN_VERIFIED");
        append("PF305A_FIXED_CLOSE_RETURN_VERIFIED");
        append("PF306A_FIXED_VERSION_BATCH_VERIFIED");
        append("PF307A_FIXED_VALUE_BATCH_VERIFIED");
        append("PF308A_FIXED_FALLBACK_BATCH_VERIFIED");
        append("PF309A_FIXED_DIRECTORY_RETURN_VERIFIED");
        append("PF310A_FIXED_IMAGE_RETURN_VERIFIED");
        append("PF311A_FIXED_MEMORY_RETURN_VERIFIED");
        append("PF312A_FIXED_KERNEL32_OPEN_RETURN_VERIFIED");
        append("PF313A_FIXED_OBJECT_ID_RETURN_VERIFIED");
        append("PF314A_FIXED_SECTION_RETURN_VERIFIED");
        append("PF315A_FIXED_QUERY_CLOSE_BATCH_VERIFIED");
        append("PF316A_FIXED_KERNEL32_MAP_RETURN_VERIFIED");
        append("PF317A_FIXED_COMPARE_RETURN_VERIFIED");
        append("PF318A_FIXED_COMPARE_BATCH_VERIFIED");
        append("PF319A_FIXED_PROTECT_RETURN_VERIFIED");
        append("PF320A_FIXED_PROTECT_BATCH_VERIFIED");
        append("PF321A_FIXED_PROTECT_COMPLETE_VERIFIED");
        append("PF322A_FIXED_RELOCATION_RESTORE_VERIFIED");
        append("PF323A_FIXED_KERNELBASE_OPEN_RETURN_VERIFIED");
        append("PF324A_FIXED_KERNELBASE_MAP_BATCH_VERIFIED");
        append("PF325A_FIXED_KERNELBASE_RELOCATION_RESTORE_VERIFIED");
        append("PF326A_FIXED_NATIVE_IAT_VERIFIED");
        append("PF327A_FIXED_BOUNDED_IAT_BATCH_VERIFIED");
        append("PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_VERIFIED");
        append("PF329A_FIXED_FORWARD_BATCH_VERIFIED");
        append("PF331A_FIXED_ACTCTX_LOOKUP_BATCH_VERIFIED");
        append("PF332A_FIXED_LOCALE_BATCH_VERIFIED");
        append("PF333A_FIXED_NLS_SECTIONS_VERIFIED");
        append("PF334A_FIXED_SHELL32_METADATA_VERIFIED");
        if(!mapPassed || pf327aFailed!=0 || pf327aBlocked!=0 || pf327aPassed!=13) {
            caseResult("SHELL32_MAP_RESTORE","BLOCKED");
            return;
        }
        if(runCase(supervisor,"SHELL32_MAP_RESTORE","wine-startup","PF335A_NATIVE_MAP_SITE_AND_SERVICE_OK")) {
            append("PF335A_FIXED_SHELL32_MAP_RESTORE_VERIFIED");
            append("PF335B_DYNAMIC_BASE_VERIFIED");
        }
    }
    private String hashBytes(byte[] data) throws Exception {
        StringBuilder hex=new StringBuilder();
        for(byte b:MessageDigest.getInstance("SHA-256").digest(data)) hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        return hex.toString();
    }
    private File stageCoreData() throws Exception {
        File dir=Files.createTempDirectory(getCacheDir().toPath(),"pf272a-core-").toFile().getCanonicalFile();
        android.system.Os.chmod(dir.getPath(),0700);
        byte[] manifest;
        try(InputStream in=getAssets().open("core272a/manifest.tsv")) { manifest=in.readAllBytes(); }
        if(!hashBytes(manifest).equals("PF272A_MANIFEST_PIN")) throw new IOException("Core data manifest hash mismatch");
        java.util.Set<String> expected=new java.util.HashSet<>(java.util.Arrays.asList(
            "aarch64-windows/shell32.dll","aarch64-windows/ntdll.dll","aarch64-windows/apisetschema.dll","aarch64-windows/kernelbase.dll",
            "aarch64-windows/kernel32.dll","aarch64-windows/wineboot.exe","aarch64-windows/cmd.exe","share/wine/wine.inf","share/wine/nls/l_intl.nls","share/wine/nls/locale.nls",
            "share/wine/nls/c_1252.nls","share/wine/nls/c_437.nls","aarch64-windows/pf278a.exe","aarch64-windows/pf279a.exe","aarch64-windows/pf280a.exe"));
        for(String line:new String(manifest,StandardCharsets.UTF_8).split("\n")) {
            String[] row=line.split("\t");
            if(row.length!=3 || !expected.remove(row[0])) throw new IOException("Unexpected core data path");
            long size=Long.parseLong(row[1]);
            if(size<=0 || size>64L*1024*1024) throw new IOException("Core data size invalid");
            File file=new File(dir,row[0]);
            if(!file.getCanonicalPath().equals(file.getAbsolutePath())) throw new IOException("Invalid core data path");
            File parent=file.getParentFile();
            if(!parent.isDirectory() && !parent.mkdirs()) throw new IOException("Core directory failed");
            android.system.Os.chmod(parent.getPath(),0700);
            MessageDigest sha=MessageDigest.getInstance("SHA-256");
            long total=0;
            try(InputStream in=getAssets().open("core272a/"+row[0]); OutputStream out=new FileOutputStream(file)) {
                byte[] buf=new byte[65536]; int n;
                while((n=in.read(buf))!=-1) {
                    total+=n;
                    if(total>size) throw new IOException("Core data too large");
                    out.write(buf,0,n);
                    sha.update(buf,0,n);
                }
            }
            android.system.Os.chmod(file.getPath(),0600);
            StringBuilder hex=new StringBuilder();
            for(byte x:sha.digest()) hex.append(String.format(java.util.Locale.ROOT,"%02x",x&255));
            if(total!=size || !hex.toString().equals(row[2]) ||
               !hashBytes(Files.readAllBytes(file.toPath())).equals(row[2])) throw new IOException("Core data mismatch: "+row[0]);
            if(row[0].startsWith("aarch64-windows/")) {
                try(RandomAccessFile f=new RandomAccessFile(file,"r")) {
                    if(f.readUnsignedShort()!=0x4d5a) throw new IOException("Missing MZ");
                    f.seek(60);
                    long offset=Integer.toUnsignedLong(Integer.reverseBytes(f.readInt()));
                    if(offset<64 || offset>size-26) throw new IOException("Invalid PE offset");
                    f.seek(offset);
                    if(f.readInt()!=0x50450000 || Short.toUnsignedInt(Short.reverseBytes(f.readShort()))!=0xaa64)
                        throw new IOException("Wrong PE machine");
                    f.seek(offset+24);
                    if(Short.toUnsignedInt(Short.reverseBytes(f.readShort()))!=0x20b) throw new IOException("Wrong PE format");
                }
            }
            append("PF272A_CORE_DATA_OK "+row[0]+" bytes="+total);
        }
        if(!expected.isEmpty()) throw new IOException("Missing core data");
        append("PF280A_CORE_DATA_ROOT_READY files=15");
        return dir;
    }
    private void pf327aMissingMap(String output) {
        int missing=0;
        if(!(output.contains("PF273A_VIRTUAL_INIT_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF273A_VIRTUAL_INIT_OK\")"); }
        if(!(output.contains("PF273A_NATIVE_SERVER_INIT_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF273A_NATIVE_SERVER_INIT_OK\")"); }
        if(!(output.contains("PF273A_APISET_READONLY_MAP_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF273A_APISET_READONLY_MAP_OK\")"); }
        if(!(output.contains("PF273A_NTDLL_PE_MAP_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF273A_NTDLL_PE_MAP_OK\")"); }
        if(!(output.contains("PF274A_RELOC_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF274A_RELOC_STATUS=00000000\")"); }
        if(!(output.contains("PF274A_RELOC_PROTECTIONS_RESTORED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF274A_RELOC_PROTECTIONS_RESTORED\")"); }
        if(!(output.contains("PF274A_DIR64_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF274A_DIR64_READBACK_OK\")"); }
        if(!(output.contains("PF274A_EXPORT_LOOKUP_OK_NOT_CALLED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF274A_EXPORT_LOOKUP_OK_NOT_CALLED\")"); }
        if(!(output.contains("PF275A_EXPORT_RX_VERIFIED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF275A_EXPORT_RX_VERIFIED\")"); }
        if(!(output.contains("PF275A_RESULTS same=8 partial=3 empty=0"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF275A_RESULTS same=8 partial=3 empty=0\")"); }
        if(!(output.contains("PF275A_FIXED_EXPORT_CALL_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF275A_FIXED_EXPORT_CALL_OK\")"); }
        if(!(output.contains("PF276A_REQUIRED_EXPORTS_OK count=12"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_REQUIRED_EXPORTS_OK count=12\")"); }
        if(!(output.contains("PF276A_EXISTING_RW_NX_SLOTS_OK count=3"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_EXISTING_RW_NX_SLOTS_OK count=3\")"); }
        if(!(output.contains("PF276A_STANDARD_LINKAGE_READBACK_OK count=3"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_STANDARD_LINKAGE_READBACK_OK count=3\")"); }
        if(!(output.contains("PF276A_NATIVE_PROCESS_QUERY_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_NATIVE_PROCESS_QUERY_STATUS=00000000\")"); }
        if(!(output.contains("PF276A_NATIVE_PROCESS_ID_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_NATIVE_PROCESS_ID_MATCH_OK\")"); }
        if(!(output.contains("PF276A_FIXED_SERVICE_LINK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF276A_FIXED_SERVICE_LINK_OK\")"); }
        if(!(output.contains("PF277A_FIXED_STUB_AND_SERVICE_ID_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_FIXED_STUB_AND_SERVICE_ID_OK\")"); }
        if(!(output.contains("PF277A_ORIGINAL_DISPATCHER_RESTORED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_ORIGINAL_DISPATCHER_RESTORED\")"); }
        if(!(output.contains("PF277A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF277A_PE_QUERY_STATUS=00000000 length=48 hits=1"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_PE_QUERY_STATUS=00000000 length=48 hits=1\")"); }
        if(!(output.contains("PF277A_PE_PROCESS_ID_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_PE_PROCESS_ID_MATCH_OK\")"); }
        if(!(output.contains("PF277A_FIXED_PE_QUERY_BRIDGE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF277A_FIXED_PE_QUERY_BRIDGE_OK\")"); }
        if(!((output.contains("PF278A_EXE_MAP_STATUS=00000000") || output.contains("PF278A_EXE_MAP_STATUS=40000003")))) { missing++; append("PF327A_MISSING mode=map condition="+"((\"PF278A_EXE_MAP_STATUS=00000000\") || (\"PF278A_EXE_MAP_STATUS=40000003\"))"); }
        if(!(output.contains("PF278A_POSITION_INDEPENDENT_ENTRY_VERIFIED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_POSITION_INDEPENDENT_ENTRY_VERIFIED\")"); }
        if(!(output.contains("PF278A_FIXED_EXE_HEADERS_OK_NO_IMPORTS"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_FIXED_EXE_HEADERS_OK_NO_IMPORTS\")"); }
        if(!(output.contains("PF278A_EXE_ENTRY_RX_AND_BYTES_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_EXE_ENTRY_RX_AND_BYTES_OK\")"); }
        if(!(output.contains("PF278A_EXE_ENTRY_RESULT=42 EXPECTED=42"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_EXE_ENTRY_RESULT=42 EXPECTED=42\")"); }
        if(!(output.contains("PF278A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF278A_FIXED_EXE_ENTRY_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_FIXED_EXE_ENTRY_OK\")"); }
        if(!((output.contains("PF279A_EXE_MAP_STATUS=00000000") || output.contains("PF279A_EXE_MAP_STATUS=40000003")))) { missing++; append("PF327A_MISSING mode=map condition="+"((\"PF279A_EXE_MAP_STATUS=00000000\") || (\"PF279A_EXE_MAP_STATUS=40000003\"))"); }
        if(!(output.contains("PF279A_FIXED_IMPORT_TABLE_OK count=1"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_FIXED_IMPORT_TABLE_OK count=1\")"); }
        if(!(output.contains("PF279A_IAT_RW_NX_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_IAT_RW_NX_OK\")"); }
        if(!(output.contains("PF279A_IAT_BIND_READBACK_OK RtlCompareMemory"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_IAT_BIND_READBACK_OK RtlCompareMemory\")"); }
        if(!(output.contains("PF279A_IMPORTED_EXE_RESULT=42 EXPECTED=42"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_IMPORTED_EXE_RESULT=42 EXPECTED=42\")"); }
        if(!(output.contains("PF279A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF279A_FIXED_IMPORTED_EXE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF279A_FIXED_IMPORTED_EXE_OK\")"); }
        if(!((output.contains("PF280A_EXE_MAP_STATUS=00000000") || output.contains("PF280A_EXE_MAP_STATUS=40000003")))) { missing++; append("PF327A_MISSING mode=map condition="+"((\"PF280A_EXE_MAP_STATUS=00000000\") || (\"PF280A_EXE_MAP_STATUS=40000003\"))"); }
        if(!(output.contains("PF280A_FIXED_IMPORT_TABLE_OK count=2"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_FIXED_IMPORT_TABLE_OK count=2\")"); }
        if(!(output.contains("PF280A_IAT_BIND_READBACK_OK count=2"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_IAT_BIND_READBACK_OK count=2\")"); }
        if(!(output.contains("PF280A_ORIGINAL_DISPATCHER_RESTORED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_ORIGINAL_DISPATCHER_RESTORED\")"); }
        if(!(output.contains("PF280A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF280A_EXE_RESULT=42 EXPECTED=42 length=48 hits=1"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_EXE_RESULT=42 EXPECTED=42 length=48 hits=1\")"); }
        if(!(output.contains("PF280A_PROCESS_ID_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_PROCESS_ID_MATCH_OK\")"); }
        if(!(output.contains("PF280A_FIXED_EXE_SERVICES_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF280A_FIXED_EXE_SERVICES_OK\")"); }
        if(!(output.contains("PF281A_CORE_DLL_MAP_OK kernelbase.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_CORE_DLL_MAP_OK kernelbase.dll\")"); }
        if(!(output.contains("PF281A_CORE_DLL_MAP_OK kernel32.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_CORE_DLL_MAP_OK kernel32.dll\")"); }
        if(!(output.contains("PF281A_DEPENDENCY_TARGET_OK kernelbase.dll -> ntdll.dll!"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_DEPENDENCY_TARGET_OK kernelbase.dll -> ntdll.dll!\")"); }
        if(!(output.contains("PF281A_DEPENDENCY_TARGET_OK kernel32.dll -> kernelbase.dll!"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_DEPENDENCY_TARGET_OK kernel32.dll -> kernelbase.dll!\")"); }
        if(!(output.contains("PF281A_CORE_DEPENDENCIES_OK count=2"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_CORE_DEPENDENCIES_OK count=2\")"); }
        if(!(output.contains("PF281A_DLL_ENTRY_NOT_CALLED_IAT_NOT_WRITTEN"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF281A_DLL_ENTRY_NOT_CALLED_IAT_NOT_WRITTEN\")"); }
        if(!(output.contains("PF282A_DLL_RELOC_OK kernelbase.dll count="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_DLL_RELOC_OK kernelbase.dll count=\")"); }
        if(!(output.contains("PF282A_DLL_RELOC_OK kernel32.dll count="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_DLL_RELOC_OK kernel32.dll count=\")"); }
        if(!(output.contains("PF282A_IAT_BIND_OK kernelbase.dll -> ntdll.dll!ApiSetQueryApiSetPresenceEx"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_IAT_BIND_OK kernelbase.dll -> ntdll.dll!ApiSetQueryApiSetPresenceEx\")"); }
        if(!(output.contains("PF282A_IAT_BIND_OK kernel32.dll -> kernelbase.dll!ActivateActCtx"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_IAT_BIND_OK kernel32.dll -> kernelbase.dll!ActivateActCtx\")"); }
        if(!(output.contains("PF282A_IAT_NX_PERMISSIONS_OK kernelbase.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_IAT_NX_PERMISSIONS_OK kernelbase.dll\")"); }
        if(!(output.contains("PF282A_IAT_NX_PERMISSIONS_OK kernel32.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_IAT_NX_PERMISSIONS_OK kernel32.dll\")"); }
        if(!(output.contains("PF282A_FIXED_CORE_IAT_OK count=2"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_FIXED_CORE_IAT_OK count=2\")"); }
        if(!(output.contains("PF282A_DLL_ENTRY_NOT_CALLED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF282A_DLL_ENTRY_NOT_CALLED\")"); }
        if(!(output.contains("PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_RESULT kernelbase.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_RESULT kernelbase.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff\")"); }
        if(!(output.contains("PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_RESULT kernelbase.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_RESULT kernelbase.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe\")"); }
        if(!(output.contains("PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_RESULT kernel32.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_RESULT kernel32.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff\")"); }
        if(!(output.contains("PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentProcess"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentProcess\")"); }
        if(!(output.contains("PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_RESULT kernel32.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_RESULT kernel32.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe\")"); }
        if(!(output.contains("PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentThread"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentThread\")"); }
        if(!(output.contains("PF283A_FIXED_CORE_EXECUTION_OK count=4"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_FIXED_CORE_EXECUTION_OK count=4\")"); }
        if(!(output.contains("PF283A_DLL_ENTRY_NOT_CALLED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF283A_DLL_ENTRY_NOT_CALLED\")"); }
        if(!(output.contains("PF284A_SERVER_QUERY process=00000000 thread=00000000"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_SERVER_QUERY process=00000000 thread=00000000\")"); }
        if(!(output.contains("PF284A_TEB_SERVER_MATCH_OK pid="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_TEB_SERVER_MATCH_OK pid=\")"); }
        if(!(output.contains("PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_ID_MATCH_OK kernel32.dll!GetCurrentProcessId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_ID_MATCH_OK kernel32.dll!GetCurrentProcessId\")"); }
        if(!(output.contains("PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_ID_MATCH_OK kernel32.dll!GetCurrentThreadId"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_ID_MATCH_OK kernel32.dll!GetCurrentThreadId\")"); }
        if(!(output.contains("PF284A_FIXED_IDENTITY_OK count=4"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_FIXED_IDENTITY_OK count=4\")"); }
        if(!(output.contains("PF284A_DLL_ENTRY_NOT_CALLED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF284A_DLL_ENTRY_NOT_CALLED\")"); }
        if(!(output.contains("PF285A_TEB_PEB_LINK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_TEB_PEB_LINK_OK\")"); }
        if(!(output.contains("PF285A_PEB_CPU_COUNT_OK count="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_PEB_CPU_COUNT_OK count=\")"); }
        if(!(output.contains("PF285A_PEB_APISET_OK version=6 count="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_PEB_APISET_OK version=6 count=\")"); }
        if(!(output.contains("PF285A_SERVER_PEB_NOT_REGISTERED_EXPECTED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_SERVER_PEB_NOT_REGISTERED_EXPECTED\")"); }
        if(!(output.contains("PF285A_PROCESS_PARAMETERS_LOADER_HEAP_NOT_INITIALIZED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_PROCESS_PARAMETERS_LOADER_HEAP_NOT_INITIALIZED\")"); }
        if(!(output.contains("PF285A_PEB_LEAF_RX_OK RtlGetCurrentPeb"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_PEB_LEAF_RX_OK RtlGetCurrentPeb\")"); }
        if(!(output.contains("PF285A_HOST_X18_RESTORED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_HOST_X18_RESTORED\")"); }
        if(!(output.contains("PF285A_PE_PEB_POINTER_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_PE_PEB_POINTER_MATCH_OK\")"); }
        if(!(output.contains("PF285A_FIXED_PEB_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF285A_FIXED_PEB_OK\")"); }
        if(!(output.contains("PF286A_NATIVE_VM_RW_NX_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_NATIVE_VM_RW_NX_OK\")"); }
        if(!(output.contains("PF286A_PEB_PARAMS_LINK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_PEB_PARAMS_LINK_OK\")"); }
        if(!(output.contains("PF286A_FIXED_UTF16_STRINGS_OK count=5"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_FIXED_UTF16_STRINGS_OK count=5\")"); }
        if(!(output.contains("PF286A_FIXED_ENVIRONMENT_OK count=2"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_FIXED_ENVIRONMENT_OK count=2\")"); }
        if(!(output.contains("PF286A_PEB_RESTORED_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_PEB_RESTORED_OK\")"); }
        if(!(output.contains("PF286A_NATIVE_VM_RELEASE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_NATIVE_VM_RELEASE_OK\")"); }
        if(!(output.contains("PF286A_FIXED_PROCESS_PARAMS_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF286A_FIXED_PROCESS_PARAMS_OK\")"); }
        if(!(output.contains("PF287A_NATIVE_VM_RW_NX_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_NATIVE_VM_RW_NX_OK\")"); }
        if(!(output.contains("PF287A_PEB_LDR_LINK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_PEB_LDR_LINK_OK\")"); }
        if(!(output.contains("PF287A_LOAD_ORDER_OK count=3"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_LOAD_ORDER_OK count=3\")"); }
        if(!(output.contains("PF287A_MEMORY_ORDER_OK count=3"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_MEMORY_ORDER_OK count=3\")"); }
        if(!(output.contains("PF287A_MODULE_METADATA_OK ntdll.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_MODULE_METADATA_OK ntdll.dll\")"); }
        if(!(output.contains("PF287A_MODULE_METADATA_OK kernelbase.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_MODULE_METADATA_OK kernelbase.dll\")"); }
        if(!(output.contains("PF287A_MODULE_METADATA_OK kernel32.dll"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_MODULE_METADATA_OK kernel32.dll\")"); }
        if(!(output.contains("PF287A_INIT_LIST_EMPTY_EXPECTED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_INIT_LIST_EMPTY_EXPECTED\")"); }
        if(!(output.contains("PF287A_PEB_RESTORED_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_PEB_RESTORED_OK\")"); }
        if(!(output.contains("PF287A_NATIVE_VM_RELEASE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_NATIVE_VM_RELEASE_OK\")"); }
        if(!(output.contains("PF287A_FIXED_LOADER_DATA_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF287A_FIXED_LOADER_DATA_OK\")"); }
        if(!(output.contains("PF288A_HEAP_EXPORTS_AND_VM_STUBS_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_HEAP_EXPORTS_AND_VM_STUBS_OK\")"); }
        if(!(output.contains("PF288A_CREATE_HEAP_AND_PEB_LINK_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_CREATE_HEAP_AND_PEB_LINK_OK\")"); }
        if(!(output.contains("PF288A_ALLOC_ZERO_SIZE_OK bytes=128"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_ALLOC_ZERO_SIZE_OK bytes=128\")"); }
        if(!(output.contains("PF288A_REALLOC_PRESERVE_ZERO_OK bytes=512"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_REALLOC_PRESERVE_ZERO_OK bytes=512\")"); }
        if(!(output.contains("PF288A_SMALL_FREE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_SMALL_FREE_OK\")"); }
        if(!(output.contains("PF288A_LARGE_VM_RELEASE_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_LARGE_VM_RELEASE_OK\")"); }
        if(!(output.contains("PF288A_DISPATCHERS_PEB_X18_RESTORED"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_DISPATCHERS_PEB_X18_RESTORED\")"); }
        if(!(output.contains("PF288A_NATIVE_VM_SERVICES_OK alloc="))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_NATIVE_VM_SERVICES_OK alloc=\")"); }
        if(!(output.contains("PF288A_MAIN_HEAP_RECLAIM_ON_CHILD_EXIT"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_MAIN_HEAP_RECLAIM_ON_CHILD_EXIT\")"); }
        if(!(output.contains("PF288A_FIXED_PROCESS_HEAP_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF288A_FIXED_PROCESS_HEAP_OK\")"); }
        if(!(output.contains("PF278A_STOP_BEFORE_NORMAL_PROCESS_START_AND_WINEBOOT"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF278A_STOP_BEFORE_NORMAL_PROCESS_START_AND_WINEBOOT\")"); }
        if(!(output.contains("PF273A_WINE_CHILD_EXIT_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF273A_WINE_CHILD_EXIT_OK\")"); }
        if(!(output.contains("PF270A_SERVER_CLEAN_EXIT_OK"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF270A_SERVER_CLEAN_EXIT_OK\")"); }
        if(!(output.contains("PF266C_TIMEOUT=0"))) { missing++; append("PF327A_MISSING mode=map condition="+"(\"PF266C_TIMEOUT=0\")"); }
        append("PF327A_MISSING_COUNT mode=map missing="+missing+" total=134");
    }
    private static final String[] PF_LOCALE_REQUIRED = {
        "PF331A_NATIVE_FRONTIER kind=1 service=9e ",
        "PF332A_INIT_SERVICE_AND_SLOTS_OK",
        "PF332A_INIT_STATUS=00000000",
        "PF332A_LOCALE_RO_NX_BYTES_OK",
        "PF332A_INIT_READBACK_SIZE_UNCHANGED_OK",
        "PF332A_PE_LOCALE_CACHE_OK",
        "PF332A_QUERY_STATUS=00000000",
        "PF332A_USER_LOCALE_READBACK_OK",
        "PF332A_HOST_X18_UNCHANGED",
        "PF332A_NATIVE_FRONTIER kind=1 service=9b",
        "PF332A_FIXED_LOCALE_BATCH_OK",
        "PF333A_RO_NX_BYTES_AND_READBACK_OK index=1 id=0",
        "PF333A_RO_NX_BYTES_AND_READBACK_OK index=2 id=1252",
        "PF333A_RO_NX_BYTES_AND_READBACK_OK index=3 id=437",
        "PF333A_NATIVE_FRONTIER kind=1 ",
        "PF333A_PEB_AND_VIEWS_OK",
        "PF333A_PE_NLS_TABLES_OK",
        "PF333A_FIXED_NLS_SECTIONS_OK",
        "PF334A_EXACT_SHELL32_READONLY_PATH_OK",
        "PF334A_PRIVATE_SHELL32_IDENTITY_OK",
        "PF334A_GUEST_HANDLE_AND_IO_READBACK_OK",
        "PF334A_OWNED_HANDLE_AND_TEN_ARGS_OK",
        "PF334A_NATIVE_OBJECT_ID_MATCH_OK",
        "PF334A_GUEST_OBJECT_ID_AND_IO_READBACK_OK",
        "PF334A_OWNED_FILE_AND_IMAGE_ARGS_OK",
        "PF334A_NATIVE_ARM64_DLL_METADATA_OK",
        "PF334A_GUEST_SECTION_HANDLE_READBACK_OK",
        "PF334A_NATIVE_IMAGE_METADATA_OK",
        "PF334A_GUEST_IMAGE_READBACK_OK",
        "PF334A_OWNED_FILE_IDENTITY_OK",
        "PF334A_CLOSED_FILE_READBACK_OK",
        "PF334A_SECTION_SURVIVES_FILE_CLOSE_OK",
        "PF334A_CLOSE_HOST_X18_UNCHANGED",
        "PF334A_NATIVE_FRONTIER kind=1 service=28"
    };
    private static final String[] PF334A_REQUIRED = {
        "PF334A_SECTION_RELEASED_BEFORE_MAP_OK",
        "PF334A_FIXED_SHELL32_METADATA_OK",
        "PF295A_STOP reason=shell32-before-map "
    };
    private static final String[] PF335A_REQUIRED = {
        "PF335A_NATIVE_MAP_SITE_AND_SERVICE_OK",
        "PF335A_OWNED_SECTION_AND_TEN_ARGS_OK",
        "PF335A_NATIVE_MAP_STATUS=",
        "PF335B_SECTION_BASE_AND_STATUS_OK",
        "PF335B_MAPPED_HEADER_BASE_OK",
        "PF335B_DISK_TO_SERVER_TO_VIEW_OK entries=2140",
        "PF335A_MAPPED_PE_HEADERS_OK machine=aa64 image_size=be0000 entry_rva=8551c",
        "PF335A_MAPPED_ENTRY_RX_OK",
        "PF335A_PINNED_IMAGE_AND_ENTRY_BYTES_OK sections=12",
        "PF335A_GUEST_MAP_OUTPUT_READBACK_OK",
        "PF335A_HOST_X18_UNCHANGED",
        "PF335A_RETURN_TO_PE",
        "PF335A_NATIVE_RW_NX_READBACK_OK",
        "PF335A_WRITE_LEDGER_OK index=12 total=12",
        "PF335A_RELOCATION_SNAPSHOT_OK count=2140 ",
        "PF335A_NATIVE_DIR64_READBACK_OK count=2140",
        "PF335A_ORIGINAL_PROTECTION_READBACK_OK index=12 ",
        "PF335A_GUEST_OUTPUT_READBACK_OK index=12",
        "PF335A_HOST_X18_UNCHANGED index=12",
        "PF335A_NATIVE_FRONTIER kind=1 service=",
        "PF335A_FINAL_PROTECTION_LEDGER_OK index=12",
        "PF335A_SHELL32_RELOCATION_RESTORE_OK total=12 relocations=2140",
        "PF335A_IMAGE_SURVIVES_SECTION_CLOSE_OK",
        "PF335A_FIXED_SHELL32_MAP_RESTORE_OK",
        "PF295A_STOP reason=shell32-relocated-next-boundary completed=1"
    };
    private void pf327aMissingStartup(String output,String[] endProofs) {
        int missing=0;
        if(!(output.contains("PF292A_ORIGINAL_LOADER_ENTRY_RX_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_ORIGINAL_LOADER_ENTRY_RX_OK\")"); }
        if(!(output.contains("PF292A_NATIVE_DISPATCHER_RETURN_BEGIN"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_NATIVE_DISPATCHER_RETURN_BEGIN\")"); }
        if(!(output.contains("PF292A_FIRST_PE_BOUNDARY kind="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_FIRST_PE_BOUNDARY kind=\")"); }
        if(!(output.contains("PF292A_PE_NTDLL_ORIGIN_RX_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_PE_NTDLL_ORIGIN_RX_OK\")"); }
        if(!(output.contains("PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK\")"); }
        if(!(output.contains("PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF293A_NATIVE_ALLOC_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_NATIVE_ALLOC_STATUS=00000000\")"); }
        if(!(output.contains("PF293A_NATIVE_ALLOCATION_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_NATIVE_ALLOCATION_READBACK_OK\")"); }
        if(!(output.contains("PF293A_RETURN_TO_ORIGINAL_PE_STUB"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_RETURN_TO_ORIGINAL_PE_STUB\")"); }
        if(!(output.contains("PF293A_NEXT_PE_BOUNDARY kind="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_NEXT_PE_BOUNDARY kind=\")"); }
        if(!(output.contains("PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\")"); }
        if(!(output.contains("PF294A_SECOND_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_SECOND_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF294A_COMMIT_WITHIN_RESERVATION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_COMMIT_WITHIN_RESERVATION_OK\")"); }
        if(!(output.contains("PF294A_NATIVE_COMMIT_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_NATIVE_COMMIT_STATUS=00000000\")"); }
        if(!(output.contains("PF294A_COMMITTED_RW_NX_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_COMMITTED_RW_NX_READBACK_OK\")"); }
        if(!(output.contains("PF294A_RETURN_TO_ORIGINAL_PE_STUB"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_RETURN_TO_ORIGINAL_PE_STUB\")"); }
        if(!(output.contains("PF294A_NEXT_PE_BOUNDARY kind="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_NEXT_PE_BOUNDARY kind=\")"); }
        if(!(output.contains("PF294A_NEXT_PE_ORIGIN_AND_CONTEXT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_NEXT_PE_ORIGIN_AND_CONTEXT_OK\")"); }
        if(!(output.contains("PF295A_REQUEST index=3"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_REQUEST index=3\")"); }
        if(!(output.contains("PF295A_NATIVE_STATUS index=3 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_NATIVE_STATUS index=3 status=00000000\")"); }
        if(!(output.contains("PF295B_ARGS process="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295B_ARGS process=\")"); }
        if(!(output.contains("PF295B_OUTPUT_SLOT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295B_OUTPUT_SLOT_OK\")"); }
        if(!(output.contains("PF295B_OWNED_ALLOCATION_READBACK_OK index=3"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295B_OWNED_ALLOCATION_READBACK_OK index=3\")"); }
        if(!(output.contains("PF295A_ALLOCATION_READBACK_OK index=3"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_ALLOCATION_READBACK_OK index=3\")"); }
        if(!(output.contains("PF295A_RETURN_TO_PE index=3"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_RETURN_TO_PE index=3\")"); }
        if(!(output.contains("PF295A_PE_RESUMED count="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_PE_RESUMED count=\")"); }
        if(!(output.contains("PF295A_STOP reason="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_STOP reason=\")"); }
        if(!(output.contains("PF295A_FIXED_MEMORY_BATCH_OK count="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF295A_FIXED_MEMORY_BATCH_OK count=\")"); }
        if(!(output.contains("PF296A_NATIVE_FREE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_NATIVE_FREE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF296A_FREE_OWNED_RANGE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_FREE_OWNED_RANGE_OK\")"); }
        if(!(output.contains("PF296A_NATIVE_FREE_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_NATIVE_FREE_STATUS=00000000\")"); }
        if(!(output.contains("PF296A_FREE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_FREE_READBACK_OK\")"); }
        if(!(output.contains("PF296A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF296A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF296A_FIXED_FREE_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296A_FIXED_FREE_RETURN_OK\")"); }
        if(!(output.contains("PF296B_INITIAL_PARAMS_OWNED_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296B_INITIAL_PARAMS_OWNED_OK\")"); }
        if(!(output.contains("PF296B_PEB_REPLACEMENT_PARAMS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296B_PEB_REPLACEMENT_PARAMS_OK\")"); }
        if(!(output.contains("PF296B_INITIAL_PARAMS_RELEASE_AUTHORIZED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296B_INITIAL_PARAMS_RELEASE_AUTHORIZED\")"); }
        if(!(output.contains("PF296B_INITIAL_PARAMS_RELEASE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF296B_INITIAL_PARAMS_RELEASE_READBACK_OK\")"); }
        if(!(output.contains("PF297A_NATIVE_OPEN_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_NATIVE_OPEN_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF297A_READONLY_PACKAGED_PATH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_READONLY_PACKAGED_PATH_OK\")"); }
        if(!(output.contains("PF297A_NATIVE_OPEN_STATUS=00000000 io=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_NATIVE_OPEN_STATUS=00000000 io=00000000\")"); }
        if(!(output.contains("PF297B_SYSTEM32_DIRECTORY_REQUEST_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297B_SYSTEM32_DIRECTORY_REQUEST_OK\")"); }
        if(!(output.contains("PF297B_DIRECTORY_HANDLE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297B_DIRECTORY_HANDLE_READBACK_OK\")"); }
        if(!(output.contains("PF297B_DIRECTORY_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297B_DIRECTORY_RETURN_TO_PE\")"); }
        if(!(output.contains("PF297A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF297A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF297A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF297A_FIXED_OPEN_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF297A_FIXED_OPEN_RETURN_OK\")"); }
        if(!(output.contains("PF298A_NATIVE_VOLUME_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_NATIVE_VOLUME_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF298A_OWNED_DIRECTORY_AND_OUTPUTS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_OWNED_DIRECTORY_AND_OUTPUTS_OK\")"); }
        if(!(output.contains("PF298A_NATIVE_VOLUME_STATUS=00000000 io=00000000 bytes=8"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_NATIVE_VOLUME_STATUS=00000000 io=00000000 bytes=8\")"); }
        if(!(output.contains("PF298A_DEVICE_INFO_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_DEVICE_INFO_OK\")"); }
        if(!(output.contains("PF298A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF298A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF298A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF298A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF298A_FIXED_VOLUME_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF298A_FIXED_VOLUME_RETURN_OK\")"); }
        if(!(output.contains("PF299A_NATIVE_KEY_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_NATIVE_KEY_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF299A_READONLY_REGISTRY_REQUEST_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_READONLY_REGISTRY_REQUEST_OK\")"); }
        if(!(((output.contains("PF299A_NATIVE_KEY_STATUS=00000000") && output.contains("PF299A_EXISTING_KEY_READBACK_OK")) || ((output.contains("PF299A_NATIVE_KEY_STATUS=c0000034") || output.contains("PF299A_NATIVE_KEY_STATUS=c000003a")) && output.contains("PF299A_MISSING_KEY_NATIVE_STATUS_OK"))))) { missing++; append("PF327A_MISSING mode=startup condition="+"(((\"PF299A_NATIVE_KEY_STATUS=00000000\") && (\"PF299A_EXISTING_KEY_READBACK_OK\")) || (((\"PF299A_NATIVE_KEY_STATUS=c0000034\") || (\"PF299A_NATIVE_KEY_STATUS=c000003a\")) && (\"PF299A_MISSING_KEY_NATIVE_STATUS_OK\")))"); }
        if(!(output.contains("PF299A_GUEST_KEY_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_GUEST_KEY_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF299A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF299A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF299A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF299A_FIXED_KEY_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF299A_FIXED_KEY_RETURN_OK\")"); }
        if(!(output.contains("PF300A_NATIVE_SYSTEM_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_NATIVE_SYSTEM_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF300A_NTDLL_DATA_RW_NX_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_NTDLL_DATA_RW_NX_OK\")"); }
        if(!(output.contains("PF300A_NATIVE_SYSTEM_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_NATIVE_SYSTEM_STATUS=00000000\")"); }
        if(!(output.contains("PF300A_NATIVE_VERSION_FIELDS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_NATIVE_VERSION_FIELDS_OK\")"); }
        if(!(output.contains("PF300A_GUEST_VERSION_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_GUEST_VERSION_READBACK_OK\")"); }
        if(!(output.contains("PF300A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF300A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF300A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF300A_FIXED_SYSTEM_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF300A_FIXED_SYSTEM_RETURN_OK\")"); }
        if(!(output.contains("PF301A_NATIVE_TOKEN_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_NATIVE_TOKEN_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF301A_EFFECTIVE_TOKEN_AND_OUTPUTS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_EFFECTIVE_TOKEN_AND_OUTPUTS_OK\")"); }
        if(!(output.contains("PF301A_NATIVE_TOKEN_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_NATIVE_TOKEN_STATUS=00000000\")"); }
        if(!(output.contains("PF301A_NATIVE_SID_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_NATIVE_SID_OK\")"); }
        if(!(output.contains("PF301A_GUEST_SID_POINTER_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_GUEST_SID_POINTER_READBACK_OK\")"); }
        if(!(output.contains("PF301A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF301A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF301A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF301A_FIXED_TOKEN_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF301A_FIXED_TOKEN_RETURN_OK\")"); }
        if(!(output.contains("PF302A_NATIVE_KEY_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF302A_NATIVE_KEY_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF302A_KEY_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF302A_KEY_REQUEST\")"); }
        if(!(output.contains("PF302A_USER_SID_PATH_SHAPE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF302A_USER_SID_PATH_SHAPE_OK\")"); }
        if(!(output.contains("PF302A_KEY_ARGUMENTS_OBSERVED_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF302A_KEY_ARGUMENTS_OBSERVED_OK\")"); }
        if(!(output.contains("PF302A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF302A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF303A_EXACT_USER_SID_PATH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_EXACT_USER_SID_PATH_OK\")"); }
        if(!(output.contains("PF303A_NATIVE_KEY_STATUS="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_NATIVE_KEY_STATUS=\")"); }
        if(!(output.contains("PF303A_GUEST_HANDLE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_GUEST_HANDLE_READBACK_OK\")"); }
        if(!(output.contains("PF303A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF303A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF303A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF303A_FIXED_KEY_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF303A_FIXED_KEY_RETURN_OK\")"); }
        if(!(output.contains("PF304A_NATIVE_OPEN_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_NATIVE_OPEN_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF304A_OPEN_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_OPEN_REQUEST\")"); }
        if(!(output.contains("PF304A_VERIFIED_USER_ROOT_AND_RELATIVE_PATH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_VERIFIED_USER_ROOT_AND_RELATIVE_PATH_OK\")"); }
        if(!(output.contains("PF304A_NATIVE_OPEN_STATUS="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_NATIVE_OPEN_STATUS=\")"); }
        if(!(output.contains("PF304A_GUEST_HANDLE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_GUEST_HANDLE_READBACK_OK\")"); }
        if(!(output.contains("PF304A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF304A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF304A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF304A_FIXED_CONFIG_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF304A_FIXED_CONFIG_RETURN_OK\")"); }
        if(!(output.contains("PF305A_NATIVE_CLOSE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_NATIVE_CLOSE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF305A_CLOSE_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_CLOSE_REQUEST\")"); }
        if(!(output.contains("PF305A_VERIFIED_USER_ROOT_HANDLE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_VERIFIED_USER_ROOT_HANDLE_OK\")"); }
        if(!(output.contains("PF305A_NATIVE_CLOSE_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_NATIVE_CLOSE_STATUS=00000000\")"); }
        if(!(output.contains("PF305A_POST_CLOSE_QUERY_STATUS=c0000008"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_POST_CLOSE_QUERY_STATUS=c0000008\")"); }
        if(!(output.contains("PF305A_CLOSED_HANDLE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_CLOSED_HANDLE_READBACK_OK\")"); }
        if(!(output.contains("PF305A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF305A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF305A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF305A_FIXED_CLOSE_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF305A_FIXED_CLOSE_RETURN_OK\")"); }
        if(!(output.contains("PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=1\")"); }
        if(!(output.contains("PF306A_EXACT_VERSION_PATH_OK index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_EXACT_VERSION_PATH_OK index=1\")"); }
        if(!(output.contains("PF306A_GUEST_HANDLE_READBACK_OK index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_GUEST_HANDLE_READBACK_OK index=1\")"); }
        if(!(output.contains("PF306A_HOST_X18_UNCHANGED index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_HOST_X18_UNCHANGED index=1\")"); }
        if(!(output.contains("PF306A_RETURN_TO_PE index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_RETURN_TO_PE index=1\")"); }
        if(!(output.contains("PF306A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF306A_NEXT_PE_BOUNDARY\")"); }
        if(!((((output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=00000000") && output.contains("PF306A_EXISTING_VERSION_KEY_OK index=1")) && output.contains("PF306A_FIXED_VERSION_BATCH_OK count=1")) || (((output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=c0000034") || output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=c000003a")) && output.contains("PF306A_MISSING_VERSION_KEY_OK index=1")) && output.contains("PF306A_NT_MISSING_FALLBACK_BOUNDARY_OK") && output.contains("PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=2") && output.contains("PF306A_EXACT_VERSION_PATH_OK index=2") && output.contains("PF306A_GUEST_HANDLE_READBACK_OK index=2") && output.contains("PF306A_HOST_X18_UNCHANGED index=2") && output.contains("PF306A_RETURN_TO_PE index=2") && ((output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=00000000") && output.contains("PF306A_EXISTING_VERSION_KEY_OK index=2")) || ((output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=c0000034") || output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=c000003a")) && output.contains("PF306A_MISSING_VERSION_KEY_OK index=2"))) && output.contains("PF306A_FIXED_VERSION_BATCH_OK count=2"))))) { missing++; append("PF327A_MISSING mode=startup condition="+"((((\"PF306A_NATIVE_OPEN_STATUS index=1 status=00000000\") && (\"PF306A_EXISTING_VERSION_KEY_OK index=1\")) && (\"PF306A_FIXED_VERSION_BATCH_OK count=1\")) || ((((\"PF306A_NATIVE_OPEN_STATUS index=1 status=c0000034\") || (\"PF306A_NATIVE_OPEN_STATUS index=1 status=c000003a\")) && (\"PF306A_MISSING_VERSION_KEY_OK index=1\")) && (\"PF306A_NT_MISSING_FALLBACK_BOUNDARY_OK\") && (\"PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=2\") && (\"PF306A_EXACT_VERSION_PATH_OK index"); }
        if(!(((output.contains("PF304A_NATIVE_OPEN_STATUS=00000000") && output.contains("PF304A_EXISTING_CONFIG_READBACK_OK")) || ((output.contains("PF304A_NATIVE_OPEN_STATUS=c0000034") || output.contains("PF304A_NATIVE_OPEN_STATUS=c000003a")) && output.contains("PF304A_MISSING_CONFIG_NATIVE_STATUS_OK"))))) { missing++; append("PF327A_MISSING mode=startup condition="+"(((\"PF304A_NATIVE_OPEN_STATUS=00000000\") && (\"PF304A_EXISTING_CONFIG_READBACK_OK\")) || (((\"PF304A_NATIVE_OPEN_STATUS=c0000034\") || (\"PF304A_NATIVE_OPEN_STATUS=c000003a\")) && (\"PF304A_MISSING_CONFIG_NATIVE_STATUS_OK\")))"); }
        if(!(((output.contains("PF303A_NATIVE_KEY_STATUS=00000000") && output.contains("PF303A_KEY_NAME_READBACK_OK")) || ((output.contains("PF303A_NATIVE_KEY_STATUS=c0000034") || output.contains("PF303A_NATIVE_KEY_STATUS=c000003a")) && output.contains("PF303A_NATIVE_MISSING_PATH_OK"))))) { missing++; append("PF327A_MISSING mode=startup condition="+"(((\"PF303A_NATIVE_KEY_STATUS=00000000\") && (\"PF303A_KEY_NAME_READBACK_OK\")) || (((\"PF303A_NATIVE_KEY_STATUS=c0000034\") || (\"PF303A_NATIVE_KEY_STATUS=c000003a\")) && (\"PF303A_NATIVE_MISSING_PATH_OK\")))"); }
        if(!(output.contains("PF294A_FIXED_SECOND_SERVICE_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF294A_FIXED_SECOND_SERVICE_RETURN_OK\")"); }
        if(!(output.contains("PF293A_FIXED_FIRST_SERVICE_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF293A_FIXED_FIRST_SERVICE_RETURN_OK\")"); }
        if(!(output.contains("PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK\")"); }
        if(!(output.contains("PF291A_NATIVE_SIGNAL_START_BEGIN"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_NATIVE_SIGNAL_START_BEGIN\")"); }
        if(!(output.contains("PF291A_NATIVE_SET_CONTEXT_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_NATIVE_SET_CONTEXT_STATUS=00000000\")"); }
        if(!(output.contains("PF291A_NATIVE_STARTUP_CONTEXT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_NATIVE_STARTUP_CONTEXT_OK\")"); }
        if(!(output.contains("PF291A_LOADER_HANDOFF_FRAME_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_LOADER_HANDOFF_FRAME_OK\")"); }
        if(!(output.contains("PF291A_NATIVE_CONTEXT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_NATIVE_CONTEXT_READBACK_OK\")"); }
        if(!(output.contains("PF291A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF291A_STOP_BEFORE_LOADER_PE_EXECUTION"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_STOP_BEFORE_LOADER_PE_EXECUTION\")"); }
        if(!(output.contains("PF291A_FIXED_LOADER_CONTEXT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF291A_FIXED_LOADER_CONTEXT_OK\")"); }
        if(!(output.contains("PF289B_MAIN_IMAGE_SEARCH_STATUS="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289B_MAIN_IMAGE_SEARCH_STATUS=\")"); }
        if(!(output.contains("PF289A_NATIVE_STARTUP_BEGIN"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_STARTUP_BEGIN\")"); }
        if(!(output.contains("PF289A_NATIVE_SERVER_AND_ENV_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_SERVER_AND_ENV_OK\")"); }
        if(!(output.contains("PF289A_WINEBOOT_SKIPPED_BY_TEST_DESIGN"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_WINEBOOT_SKIPPED_BY_TEST_DESIGN\")"); }
        if(!(output.contains("PF289A_NATIVE_MAIN_IMAGE_AND_PEB_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_MAIN_IMAGE_AND_PEB_OK\")"); }
        if(!(output.contains("PF289A_NATIVE_PROCESS_PARAMETERS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_PROCESS_PARAMETERS_OK\")"); }
        if(!(output.contains("PF289A_NATIVE_THREAD_STACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_THREAD_STACK_OK\")"); }
        if(!(output.contains("PF289A_NATIVE_KEYED_EVENT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_KEYED_EVENT_OK\")"); }
        if(!(output.contains("PF289A_UPSTREAM_NTDLL_LOAD_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_UPSTREAM_NTDLL_LOAD_OK\")"); }
        if(!(output.contains("PF289A_UPSTREAM_APISET_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_UPSTREAM_APISET_OK\")"); }
        if(!(output.contains("PF290A_PREFLIGHT_BOUNDARY_NO_PE_ENTRY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_PREFLIGHT_BOUNDARY_NO_PE_ENTRY\")"); }
        if(!(output.contains("PF290A_SERVER_REGISTRATION_BEGIN"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_SERVER_REGISTRATION_BEGIN\")"); }
        if(!(output.contains("PF290A_NATIVE_SIGNAL_SYSCALL_CONTEXT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_NATIVE_SIGNAL_SYSCALL_CONTEXT_OK\")"); }
        if(!(output.contains("PF290A_SERVER_INIT_DONE_STATUS=00000000 suspend=0"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_SERVER_INIT_DONE_STATUS=00000000 suspend=0\")"); }
        if(!(output.contains("PF290A_SERVER_PEB_TEB_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_SERVER_PEB_TEB_READBACK_OK\")"); }
        if(!(output.contains("PF290A_STOP_BEFORE_SIGNAL_START_THREAD"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_STOP_BEFORE_SIGNAL_START_THREAD\")"); }
        if(!(output.contains("PF290A_FIXED_SERVER_REGISTRATION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF290A_FIXED_SERVER_REGISTRATION_OK\")"); }
        if(!(output.contains("PF289A_NATIVE_STARTUP_PREFLIGHT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF289A_NATIVE_STARTUP_PREFLIGHT_OK\")"); }
        if(!(output.contains("PF273A_WINE_CHILD_EXIT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF273A_WINE_CHILD_EXIT_OK\")"); }
        if(!(output.contains("PF270A_SERVER_CLEAN_EXIT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF270A_SERVER_CLEAN_EXIT_OK\")"); }
        if(!(output.contains("PF266C_TIMEOUT=0"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF266C_TIMEOUT=0\")"); }
        if(!((output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=1") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=1") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=1") && output.contains("PF307A_HOST_X18_UNCHANGED index=1") && output.contains("PF307A_RETURN_TO_PE index=1") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=1")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=1"))) && output.contains("PF307A_NEXT_PE_BOUNDARY") && ((output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=3") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=3") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=3") && output.contains("PF307A_HOST_X18_UNCHANGED index=3") && output.contains("PF307A_RETURN_TO_PE index=3") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=3")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=3"))) && ((output.contains("PF307A_FIXED_VALUE_BATCH_OK count=2")) || (output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=2") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=2") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=2") && output.contains("PF307A_HOST_X18_UNCHANGED index=2") && output.contains("PF307A_RETURN_TO_PE index=2") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=2")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=2"))) && output.contains("PF307A_FIXED_VALUE_BATCH_OK count=3")))) || (output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=2") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=2") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=2") && output.contains("PF307A_HOST_X18_UNCHANGED index=2") && output.contains("PF307A_RETURN_TO_PE index=2") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=2")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=2"))) && output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=4") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=4") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=4") && output.contains("PF307A_HOST_X18_UNCHANGED index=4") && output.contains("PF307A_RETURN_TO_PE index=4") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=4")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=4"))) && output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=5") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=5") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=5") && output.contains("PF307A_HOST_X18_UNCHANGED index=5") && output.contains("PF307A_RETURN_TO_PE index=5") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=5")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=5"))) && output.contains("PF307A_FIXED_VALUE_BATCH_OK count=4")))))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=1\") && (\"PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=1\") && (\"PF307A_GUEST_VALUE_READBACK_OK index=1\") && (\"PF307A_HOST_X18_UNCHANGED index=1\") && (\"PF307A_RETURN_TO_PE index=1\") && (((\"PF307A_NATIVE_QUERY_STATUS index=1 status=00000000\") && (\"PF307A_NATIVE_VALUE_LAYOUT_OK index=1\")) || (((\"PF307A_NATIVE_QUERY_STATUS index=1 status=c0000034\") || (\"PF307A_NATIVE_QUERY_STATUS index=1 status=c000003a\")) &&"); }
        if(!((output.contains("PF308A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF308A_CLOSE_REQUEST") && output.contains("PF308A_NT_KEY_IDENTITY_OK") && output.contains("PF308A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF308A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF308A_CLOSED_HANDLE_READBACK_OK") && output.contains("PF308A_CLOSE_HOST_X18_UNCHANGED") && output.contains("PF308A_CLOSE_RETURN_TO_PE") && output.contains("PF308A_CLOSE_NEXT_PE_BOUNDARY_OK") && output.contains("PF308A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF308A_OPEN_REQUEST") && output.contains("PF308A_EXACT_FALLBACK_PATH_OK") && output.contains("PF308A_GUEST_HANDLE_READBACK_OK") && output.contains("PF308A_OPEN_HOST_X18_UNCHANGED") && output.contains("PF308A_OPEN_RETURN_TO_PE") && output.contains("PF308A_NEXT_PE_BOUNDARY") && output.contains("PF308A_FIXED_FALLBACK_BATCH_OK") && ((output.contains("PF308A_NATIVE_OPEN_STATUS=00000000") && output.contains("PF308A_EXISTING_FALLBACK_KEY_OK")) || ((output.contains("PF308A_NATIVE_OPEN_STATUS=c0000034") || output.contains("PF308A_NATIVE_OPEN_STATUS=c000003a")) && output.contains("PF308A_MISSING_FALLBACK_KEY_OK")))))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF308A_NATIVE_CLOSE_SERVICE_MATCH_OK\") && (\"PF308A_CLOSE_REQUEST\") && (\"PF308A_NT_KEY_IDENTITY_OK\") && (\"PF308A_NATIVE_CLOSE_STATUS=00000000\") && (\"PF308A_POST_CLOSE_QUERY_STATUS=c0000008\") && (\"PF308A_CLOSED_HANDLE_READBACK_OK\") && (\"PF308A_CLOSE_HOST_X18_UNCHANGED\") && (\"PF308A_CLOSE_RETURN_TO_PE\") && (\"PF308A_CLOSE_NEXT_PE_BOUNDARY_OK\") && (\"PF308A_NATIVE_OPEN_SERVICE_MATCH_OK\") && (\"PF308A_OPEN_REQUEST\") && (\"PF308A_EXACT_FALLBACK_PATH_OK\""); }
        if(!((output.contains("PF309A_NATIVE_DIRECTORY_SERVICE_MATCH_OK") && output.contains("PF309A_DIRECTORY_REQUEST") && output.contains("PF309A_EXACT_KNOWNDLLS_PATH_OK") && output.contains("PF309A_NTDLL_OUTPUT_RW_NX_OK") && output.contains("PF309A_GUEST_HANDLE_READBACK_OK") && output.contains("PF309A_HOST_X18_UNCHANGED") && output.contains("PF309A_RETURN_TO_PE") && output.contains("PF309A_NEXT_PE_BOUNDARY") && output.contains("PF309A_FIXED_DIRECTORY_RETURN_OK") && ((output.contains("PF309A_NATIVE_DIRECTORY_STATUS=00000000") && output.contains("PF309A_DIRECTORY_NAME_AND_TYPE_OK")) || ((output.contains("PF309A_NATIVE_DIRECTORY_STATUS=c0000034") || output.contains("PF309A_NATIVE_DIRECTORY_STATUS=c000003a")) && output.contains("PF309A_MISSING_DIRECTORY_NATIVE_STATUS_OK")))))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF309A_NATIVE_DIRECTORY_SERVICE_MATCH_OK\") && (\"PF309A_DIRECTORY_REQUEST\") && (\"PF309A_EXACT_KNOWNDLLS_PATH_OK\") && (\"PF309A_NTDLL_OUTPUT_RW_NX_OK\") && (\"PF309A_GUEST_HANDLE_READBACK_OK\") && (\"PF309A_HOST_X18_UNCHANGED\") && (\"PF309A_RETURN_TO_PE\") && (\"PF309A_NEXT_PE_BOUNDARY\") && (\"PF309A_FIXED_DIRECTORY_RETURN_OK\") && (((\"PF309A_NATIVE_DIRECTORY_STATUS=00000000\") && (\"PF309A_DIRECTORY_NAME_AND_TYPE_OK\")) || (((\"PF309A_NATIVE_DIRECTORY_STATUS"); }
        if(!((output.contains("PF310A_NATIVE_IMAGE_SERVICE_MATCH_OK") && output.contains("PF310A_IMAGE_REQUEST") && output.contains("PF310A_CURRENT_PROCESS_AND_OUTPUT_OK") && output.contains("PF310A_NATIVE_IMAGE_STATUS=00000000") && output.contains("PF310A_IMAGE_FIELDS") && output.contains("PF310A_NATIVE_MAIN_IMAGE_MATCH_OK") && output.contains("PF310A_GUEST_IMAGE_READBACK_OK") && output.contains("PF310A_HOST_X18_UNCHANGED") && output.contains("PF310A_RETURN_TO_PE") && output.contains("PF310A_NEXT_PE_BOUNDARY") && output.contains("PF310A_FIXED_IMAGE_RETURN_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF310A_NATIVE_IMAGE_SERVICE_MATCH_OK\") && (\"PF310A_IMAGE_REQUEST\") && (\"PF310A_CURRENT_PROCESS_AND_OUTPUT_OK\") && (\"PF310A_NATIVE_IMAGE_STATUS=00000000\") && (\"PF310A_IMAGE_FIELDS\") && (\"PF310A_NATIVE_MAIN_IMAGE_MATCH_OK\") && (\"PF310A_GUEST_IMAGE_READBACK_OK\") && (\"PF310A_HOST_X18_UNCHANGED\") && (\"PF310A_RETURN_TO_PE\") && (\"PF310A_NEXT_PE_BOUNDARY\") && (\"PF310A_FIXED_IMAGE_RETURN_OK\"))"); }
        if(!((output.contains("PF311A_NATIVE_MEMORY_SERVICE_MATCH_OK") && output.contains("PF311A_MEMORY_REQUEST") && output.contains("PF311A_ORIGINAL_NTDLL_ENTRY_AND_OUTPUT_OK") && output.contains("PF311A_NATIVE_MEMORY_STATUS=00000000") && output.contains("PF311A_MEMORY_FIELDS") && output.contains("PF311A_NTDLL_IMAGE_BASE_AND_RX_OK") && output.contains("PF311A_GUEST_MEMORY_READBACK_OK") && output.contains("PF311A_HOST_X18_UNCHANGED") && output.contains("PF311A_RETURN_TO_PE") && output.contains("PF311A_NEXT_PE_BOUNDARY") && output.contains("PF311A_FIXED_MEMORY_RETURN_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF311A_NATIVE_MEMORY_SERVICE_MATCH_OK\") && (\"PF311A_MEMORY_REQUEST\") && (\"PF311A_ORIGINAL_NTDLL_ENTRY_AND_OUTPUT_OK\") && (\"PF311A_NATIVE_MEMORY_STATUS=00000000\") && (\"PF311A_MEMORY_FIELDS\") && (\"PF311A_NTDLL_IMAGE_BASE_AND_RX_OK\") && (\"PF311A_GUEST_MEMORY_READBACK_OK\") && (\"PF311A_HOST_X18_UNCHANGED\") && (\"PF311A_RETURN_TO_PE\") && (\"PF311A_NEXT_PE_BOUNDARY\") && (\"PF311A_FIXED_MEMORY_RETURN_OK\"))"); }
        if(!((output.contains("PF312A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF312A_OPEN_REQUEST") && output.contains("PF312A_OPEN_PATH") && output.contains("PF312A_EXACT_KERNEL32_READONLY_PATH_OK") && output.contains("PF312A_NATIVE_OPEN_STATUS=00000000 io=00000000") && output.contains("PF312A_PINNED_FILE_SIZE_OK bytes=2162688") && output.contains("PF312A_GUEST_HANDLE_AND_IO_READBACK_OK") && output.contains("PF312A_HOST_X18_UNCHANGED") && output.contains("PF312A_RETURN_TO_PE") && output.contains("PF312A_NEXT_PE_BOUNDARY") && output.contains("PF312A_FIXED_KERNEL32_OPEN_RETURN_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF312A_NATIVE_OPEN_SERVICE_MATCH_OK\") && (\"PF312A_OPEN_REQUEST\") && (\"PF312A_OPEN_PATH\") && (\"PF312A_EXACT_KERNEL32_READONLY_PATH_OK\") && (\"PF312A_NATIVE_OPEN_STATUS=00000000 io=00000000\") && (\"PF312A_PINNED_FILE_SIZE_OK bytes=2162688\") && (\"PF312A_GUEST_HANDLE_AND_IO_READBACK_OK\") && (\"PF312A_HOST_X18_UNCHANGED\") && (\"PF312A_RETURN_TO_PE\") && (\"PF312A_NEXT_PE_BOUNDARY\") && (\"PF312A_FIXED_KERNEL32_OPEN_RETURN_OK\"))"); }
        if(!((output.contains("PF313A_NATIVE_FSCTL_SERVICE_MATCH_OK") && output.contains("PF313A_FSCTL_REQUEST") && output.contains("PF313A_OWNED_HANDLE_AND_TEN_ARGS_OK") && output.contains("PF313A_NATIVE_FSCTL_STATUS=00000000 io=00000000 bytes=64") && output.contains("PF313A_NATIVE_OBJECT_ID_MATCH_OK") && output.contains("PF313A_GUEST_OBJECT_ID_AND_IO_READBACK_OK") && output.contains("PF313A_HOST_X18_UNCHANGED") && output.contains("PF313A_RETURN_TO_PE") && output.contains("PF313A_NEXT_PE_BOUNDARY") && output.contains("PF313A_FIXED_OBJECT_ID_RETURN_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF313A_NATIVE_FSCTL_SERVICE_MATCH_OK\") && (\"PF313A_FSCTL_REQUEST\") && (\"PF313A_OWNED_HANDLE_AND_TEN_ARGS_OK\") && (\"PF313A_NATIVE_FSCTL_STATUS=00000000 io=00000000 bytes=64\") && (\"PF313A_NATIVE_OBJECT_ID_MATCH_OK\") && (\"PF313A_GUEST_OBJECT_ID_AND_IO_READBACK_OK\") && (\"PF313A_HOST_X18_UNCHANGED\") && (\"PF313A_RETURN_TO_PE\") && (\"PF313A_NEXT_PE_BOUNDARY\") && (\"PF313A_FIXED_OBJECT_ID_RETURN_OK\"))"); }
        if(!((output.contains("PF314A_NATIVE_SECTION_SERVICE_MATCH_OK") && output.contains("PF314A_SECTION_REQUEST") && output.contains("PF314A_OWNED_FILE_AND_IMAGE_ARGS_OK") && output.contains("PF314A_NATIVE_SECTION_STATUS=00000000") && output.contains("PF314A_NATIVE_SECTION_IMAGE_FLAG_OK") && output.contains("PF314A_NATIVE_ARM64_DLL_METADATA_OK") && output.contains("PF314A_GUEST_SECTION_HANDLE_READBACK_OK") && output.contains("PF314A_HOST_X18_UNCHANGED") && output.contains("PF314A_RETURN_TO_PE") && output.contains("PF314A_NEXT_PE_BOUNDARY") && output.contains("PF314A_FIXED_SECTION_RETURN_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF314A_NATIVE_SECTION_SERVICE_MATCH_OK\") && (\"PF314A_SECTION_REQUEST\") && (\"PF314A_OWNED_FILE_AND_IMAGE_ARGS_OK\") && (\"PF314A_NATIVE_SECTION_STATUS=00000000\") && (\"PF314A_NATIVE_SECTION_IMAGE_FLAG_OK\") && (\"PF314A_NATIVE_ARM64_DLL_METADATA_OK\") && (\"PF314A_GUEST_SECTION_HANDLE_READBACK_OK\") && (\"PF314A_HOST_X18_UNCHANGED\") && (\"PF314A_RETURN_TO_PE\") && (\"PF314A_NEXT_PE_BOUNDARY\") && (\"PF314A_FIXED_SECTION_RETURN_OK\"))"); }
        if(!((output.contains("PF315A_NATIVE_QUERY_SERVICE_MATCH_OK") && output.contains("PF315A_OWNED_SECTION_AND_OUTPUT_OK") && output.contains("PF315A_NATIVE_QUERY_STATUS=00000000") && output.contains("PF315A_NATIVE_IMAGE_METADATA_OK") && output.contains("PF315A_GUEST_IMAGE_READBACK_OK") && output.contains("PF315A_QUERY_HOST_X18_UNCHANGED") && output.contains("PF315A_QUERY_RETURN_TO_PE") && output.contains("PF315A_QUERY_NEXT_PE_BOUNDARY_OK") && output.contains("PF315A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF315A_OWNED_FILE_IDENTITY_OK") && output.contains("PF315A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF315A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF315A_CLOSED_FILE_READBACK_OK") && output.contains("PF315A_SECTION_SURVIVES_FILE_CLOSE_OK") && output.contains("PF315A_CLOSE_HOST_X18_UNCHANGED") && output.contains("PF315A_CLOSE_RETURN_TO_PE") && output.contains("PF315A_NEXT_PE_BOUNDARY") && output.contains("PF315A_FIXED_QUERY_CLOSE_BATCH_OK")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF315A_NATIVE_QUERY_SERVICE_MATCH_OK\") && (\"PF315A_OWNED_SECTION_AND_OUTPUT_OK\") && (\"PF315A_NATIVE_QUERY_STATUS=00000000\") && (\"PF315A_NATIVE_IMAGE_METADATA_OK\") && (\"PF315A_GUEST_IMAGE_READBACK_OK\") && (\"PF315A_QUERY_HOST_X18_UNCHANGED\") && (\"PF315A_QUERY_RETURN_TO_PE\") && (\"PF315A_QUERY_NEXT_PE_BOUNDARY_OK\") && (\"PF315A_NATIVE_CLOSE_SERVICE_MATCH_OK\") && (\"PF315A_OWNED_FILE_IDENTITY_OK\") && (\"PF315A_NATIVE_CLOSE_STATUS=00000000\") && (\"PF315"); }
        if(!((output.contains("PF316A_NATIVE_MAP_SERVICE_MATCH_OK") && output.contains("PF316A_OWNED_SECTION_AND_TEN_ARGS_OK") && output.contains("PF316A_MAPPED_PE_HEADERS_OK") && output.contains("PF316A_MAPPED_ENTRY_RX_OK") && output.contains("PF316A_GUEST_MAP_OUTPUT_READBACK_OK") && output.contains("PF316A_HOST_X18_UNCHANGED") && output.contains("PF316A_RETURN_TO_PE") && output.contains("PF316A_NEXT_PE_BOUNDARY") && output.contains("PF316A_FIXED_KERNEL32_MAP_RETURN_OK") && (output.contains("PF316A_NATIVE_MAP_STATUS=00000000") || output.contains("PF316A_NATIVE_MAP_STATUS=40000003"))))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF316A_NATIVE_MAP_SERVICE_MATCH_OK\") && (\"PF316A_OWNED_SECTION_AND_TEN_ARGS_OK\") && (\"PF316A_MAPPED_PE_HEADERS_OK\") && (\"PF316A_MAPPED_ENTRY_RX_OK\") && (\"PF316A_GUEST_MAP_OUTPUT_READBACK_OK\") && (\"PF316A_HOST_X18_UNCHANGED\") && (\"PF316A_RETURN_TO_PE\") && (\"PF316A_NEXT_PE_BOUNDARY\") && (\"PF316A_FIXED_KERNEL32_MAP_RETURN_OK\") && ((\"PF316A_NATIVE_MAP_STATUS=00000000\") || (\"PF316A_NATIVE_MAP_STATUS=40000003\")))"); }
        if(!(output.contains("PF317A_NATIVE_COMPARE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_NATIVE_COMPARE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF317A_COMPARE_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_COMPARE_REQUEST\")"); }
        if(!(output.contains("PF317A_VERIFIED_IMAGE_PAIR_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_VERIFIED_IMAGE_PAIR_OK\")"); }
        if(!(output.contains("PF317A_NATIVE_SELF_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_NATIVE_SELF_STATUS=00000000\")"); }
        if(!(output.contains("PF317A_NATIVE_COMPARE_STATUS=c00000d4"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_NATIVE_COMPARE_STATUS=c00000d4\")"); }
        if(!(output.contains("PF317A_DISTINCT_IMAGE_STATUS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_DISTINCT_IMAGE_STATUS_OK\")"); }
        if(!(output.contains("PF317A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF317A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF317A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF317A_FIXED_COMPARE_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF317A_FIXED_COMPARE_RETURN_OK\")"); }
        if(!(output.contains("PF318A_NATIVE_COMPARE_SERVICE_MATCH_OK index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_NATIVE_COMPARE_SERVICE_MATCH_OK index=1\")"); }
        if(!(output.contains("PF318A_COMPARE_REQUEST index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_COMPARE_REQUEST index=1\")"); }
        if(!(output.contains("PF318A_VERIFIED_IMAGE_PAIR_OK index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_VERIFIED_IMAGE_PAIR_OK index=1\")"); }
        if(!(output.contains("PF318A_NATIVE_SELF_STATUS index=1 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_NATIVE_SELF_STATUS index=1 status=00000000\")"); }
        if(!(output.contains("PF318A_NATIVE_COMPARE_STATUS index=1 status=c00000d4"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_NATIVE_COMPARE_STATUS index=1 status=c00000d4\")"); }
        if(!(output.contains("PF318A_HOST_X18_UNCHANGED index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_HOST_X18_UNCHANGED index=1\")"); }
        if(!(output.contains("PF318A_RETURN_TO_PE index=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_RETURN_TO_PE index=1\")"); }
        if(!(output.contains("PF318A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF318A_FIXED_COMPARE_BATCH_OK count="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF318A_FIXED_COMPARE_BATCH_OK count=\")"); }
        if(!((output.contains("PF318A_NEXT_DISTINCT_SERVICE_OBSERVED") || output.contains("PF318A_COMPARE_BUDGET_REACHED")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF318A_NEXT_DISTINCT_SERVICE_OBSERVED\") || (\"PF318A_COMPARE_BUDGET_REACHED\"))"); }
        if(!(output.contains("PF319A_NATIVE_PROTECT_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_NATIVE_PROTECT_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF319A_PROTECT_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_PROTECT_REQUEST\")"); }
        if(!(output.contains("PF319A_OWNED_FIRST_SECTION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_OWNED_FIRST_SECTION_OK\")"); }
        if(!(output.contains("PF319A_NATIVE_PROTECT_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_NATIVE_PROTECT_STATUS=00000000\")"); }
        if(!(output.contains("PF319A_NATIVE_RW_NX_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_NATIVE_RW_NX_READBACK_OK\")"); }
        if(!(output.contains("PF319A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF319A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF319A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF319A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF319A_FIXED_PROTECT_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF319A_FIXED_PROTECT_RETURN_OK\")"); }
        if(!(output.contains("PF320A_NATIVE_PROTECT_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_NATIVE_PROTECT_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF320A_PROTECT_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_PROTECT_REQUEST\")"); }
        if(!(output.contains("PF320A_OWNED_NEXT_SECTION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_OWNED_NEXT_SECTION_OK\")"); }
        if(!(output.contains("PF320A_NATIVE_PROTECT_STATUS index=2 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_NATIVE_PROTECT_STATUS index=2 status=00000000\")"); }
        if(!(output.contains("PF320A_NATIVE_RW_NX_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_NATIVE_RW_NX_READBACK_OK\")"); }
        if(!(output.contains("PF320A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF320A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF320A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF320A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF320A_FIXED_PROTECT_BATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF320A_FIXED_PROTECT_BATCH_OK\")"); }
        if(!((output.contains("PF320A_ALL_SECTIONS_WRITABLE_OK") || output.contains("PF320A_PROTECT_BUDGET_REACHED") || output.contains("PF320A_NEXT_DISTINCT_SERVICE_OBSERVED")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF320A_ALL_SECTIONS_WRITABLE_OK\") || (\"PF320A_PROTECT_BUDGET_REACHED\") || (\"PF320A_NEXT_DISTINCT_SERVICE_OBSERVED\"))"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF321A_PROTECT_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_PROTECT_REQUEST\")"); }
        if(!(output.contains("PF321A_OWNED_NEXT_SECTION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_OWNED_NEXT_SECTION_OK\")"); }
        if(!(output.contains("PF321A_NATIVE_RW_NX_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_RW_NX_READBACK_OK\")"); }
        if(!(output.contains("PF321A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF321A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF321A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF321A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=6 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=6 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=7 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=7 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=8 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=8 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=9 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=9 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=10 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=10 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=11 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=11 status=00000000\")"); }
        if(!(output.contains("PF321A_NATIVE_PROTECT_STATUS index=12 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_NATIVE_PROTECT_STATUS index=12 status=00000000\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=1 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=1 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=2 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=2 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=3 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=3 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=4 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=4 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=5 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=5 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=6 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=6 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=7 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=7 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=8 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=8 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=9 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=9 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=10 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=10 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=11 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=11 old=\")"); }
        if(!(output.contains("PF321A_SECTION_LEDGER_OK index=12 old="))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_SECTION_LEDGER_OK index=12 old=\")"); }
        if(!(output.contains("PF321A_ALL_SECTIONS_WRITABLE_OK total=12"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_ALL_SECTIONS_WRITABLE_OK total=12\")"); }
        if(!(output.contains("PF321A_FIXED_PROTECT_COMPLETE_OK additional=7 total=12"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF321A_FIXED_PROTECT_COMPLETE_OK additional=7 total=12\")"); }
        if(!(output.contains("PF322A_RELOCATION_SNAPSHOT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_RELOCATION_SNAPSHOT_OK\")"); }
        if(!(output.contains("PF322A_NATIVE_DIR64_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_DIR64_READBACK_OK\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF322A_RESTORE_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_RESTORE_REQUEST\")"); }
        if(!(output.contains("PF322A_OWNED_RESTORE_RANGE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_OWNED_RESTORE_RANGE_OK\")"); }
        if(!(output.contains("PF322A_ORIGINAL_PROTECTION_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_ORIGINAL_PROTECTION_READBACK_OK\")"); }
        if(!(output.contains("PF322A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF322A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF322A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF322A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=1 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=1 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=2 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=2 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=3 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=3 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=4 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=4 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=5 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=5 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=6 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=6 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=7 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=7 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=8 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=8 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=9 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=9 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=10 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=10 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=11 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=11 status=00000000\")"); }
        if(!(output.contains("PF322A_NATIVE_RESTORE_STATUS index=12 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_NATIVE_RESTORE_STATUS index=12 status=00000000\")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=1\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=1 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=2\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=2 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=3\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=3 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=4\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=4 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=5\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=5 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=6\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=6 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=7\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=7 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=8\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=8 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=9\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=9 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=10\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=10 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=11\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=11 \")"); }
        if(!(output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=12\n"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FINAL_PROTECTION_LEDGER_OK index=12 \")"); }
        if(!(output.contains("PF322A_FIXED_RELOCATION_RESTORE_OK total=12"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF322A_FIXED_RELOCATION_RESTORE_OK total=12\")"); }
        if(!(output.contains("PF323A_NATIVE_OPEN_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_NATIVE_OPEN_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF323A_OPEN_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_OPEN_REQUEST\")"); }
        if(!(output.contains("PF323A_OPEN_PATH"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_OPEN_PATH\")"); }
        if(!(output.contains("PF323A_EXACT_KERNELBASE_READONLY_PATH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_EXACT_KERNELBASE_READONLY_PATH_OK\")"); }
        if(!(output.contains("PF323A_NATIVE_OPEN_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_NATIVE_OPEN_STATUS=00000000\")"); }
        if(!(output.contains("PF323A_PINNED_FILE_SIZE_OK bytes=4456448"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_PINNED_FILE_SIZE_OK bytes=4456448\")"); }
        if(!(output.contains("PF323A_GUEST_HANDLE_AND_IO_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_GUEST_HANDLE_AND_IO_READBACK_OK\")"); }
        if(!(output.contains("PF323A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF323A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF323A_LIVE_KERNELBASE_HANDLE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_LIVE_KERNELBASE_HANDLE_OK\")"); }
        if(!(output.contains("PF323A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF323A_FIXED_KERNELBASE_OPEN_RETURN_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF323A_FIXED_KERNELBASE_OPEN_RETURN_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_FSCTL_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_FSCTL_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_FSCTL_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_FSCTL_STATUS=00000000\")"); }
        if(!(output.contains("PF324A_NATIVE_OBJECT_ID_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_OBJECT_ID_MATCH_OK\")"); }
        if(!(output.contains("PF324A_GUEST_OBJECT_ID_AND_IO_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_GUEST_OBJECT_ID_AND_IO_READBACK_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_SECTION_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_SECTION_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_SECTION_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_SECTION_STATUS=00000000\")"); }
        if(!(output.contains("PF324A_NATIVE_ARM64_DLL_METADATA_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_ARM64_DLL_METADATA_OK\")"); }
        if(!(output.contains("PF324A_GUEST_SECTION_HANDLE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_GUEST_SECTION_HANDLE_READBACK_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_QUERY_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_QUERY_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_QUERY_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_QUERY_STATUS=00000000\")"); }
        if(!(output.contains("PF324A_GUEST_IMAGE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_GUEST_IMAGE_READBACK_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_CLOSE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_CLOSE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_CLOSE_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_CLOSE_STATUS=00000000\")"); }
        if(!(output.contains("PF324A_CLOSED_FILE_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_CLOSED_FILE_READBACK_OK\")"); }
        if(!(output.contains("PF324A_SECTION_SURVIVES_FILE_CLOSE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_SECTION_SURVIVES_FILE_CLOSE_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_MAP_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_MAP_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF324A_NATIVE_MAP_STATUS"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NATIVE_MAP_STATUS\")"); }
        if(!(output.contains("PF324A_MAPPED_PE_HEADERS_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_MAPPED_PE_HEADERS_OK\")"); }
        if(!(output.contains("PF324A_MAPPED_ENTRY_RX_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_MAPPED_ENTRY_RX_OK\")"); }
        if(!(output.contains("PF324A_GUEST_MAP_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_GUEST_MAP_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF324A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF324A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF324A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF324A_FIXED_KERNELBASE_MAP_BATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF324A_FIXED_KERNELBASE_MAP_BATCH_OK\")"); }
        if(!((output.contains("PF324A_NATIVE_MAP_STATUS=00000000") || output.contains("PF324A_NATIVE_MAP_STATUS=40000003")))) { missing++; append("PF327A_MISSING mode=startup condition="+"((\"PF324A_NATIVE_MAP_STATUS=00000000\") || (\"PF324A_NATIVE_MAP_STATUS=40000003\"))"); }
        if(!(output.contains("PF325A_NATIVE_COMPARE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_COMPARE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF325A_VERIFIED_IMAGE_PAIR_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_VERIFIED_IMAGE_PAIR_OK\")"); }
        if(!(output.contains("PF325A_NATIVE_SELF_STATUS"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_SELF_STATUS\")"); }
        if(!(output.contains("PF325A_NATIVE_COMPARE_STATUS"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_COMPARE_STATUS\")"); }
        if(!(output.contains("PF325A_NATIVE_PROTECT_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_PROTECT_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF325A_OWNED_SECTION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_OWNED_SECTION_OK\")"); }
        if(!(output.contains("PF325A_NATIVE_PROTECT_STATUS=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_PROTECT_STATUS=00000000\")"); }
        if(!(output.contains("PF325A_NATIVE_RW_NX_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_RW_NX_READBACK_OK\")"); }
        if(!(output.contains("PF325A_WRITE_LEDGER_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_WRITE_LEDGER_OK\")"); }
        if(!(output.contains("PF325A_RELOCATION_SNAPSHOT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_RELOCATION_SNAPSHOT_OK\")"); }
        if(!(output.contains("PF325A_NATIVE_DIR64_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_DIR64_READBACK_OK\")"); }
        if(!(output.contains("PF325A_NATIVE_RESTORE_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_RESTORE_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF325A_NATIVE_RESTORE_STATUS"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_RESTORE_STATUS\")"); }
        if(!(output.contains("PF325A_ORIGINAL_PROTECTION_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_ORIGINAL_PROTECTION_READBACK_OK\")"); }
        if(!(output.contains("PF325A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF325A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF325A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF325A_FINAL_PROTECTION_LEDGER_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_FINAL_PROTECTION_LEDGER_OK\")"); }
        if(!(output.contains("PF325A_FIXED_KERNELBASE_RELOCATION_RESTORE_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_FIXED_KERNELBASE_RELOCATION_RESTORE_OK\")"); }
        if(!(output.contains("PF325A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF325A_NATIVE_SELF_STATUS index=1 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_SELF_STATUS index=1 status=00000000\")"); }
        if(!(output.contains("PF325A_NATIVE_COMPARE_STATUS index=1 status=c00000d4"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_COMPARE_STATUS index=1 status=c00000d4\")"); }
        if(!(output.contains("PF325A_NATIVE_RESTORE_STATUS index=1 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF325A_NATIVE_RESTORE_STATUS index=1 status=00000000\")"); }
        if(!(output.contains("PF326A_NATIVE_IAT_PROTECT_SERVICE_MATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NATIVE_IAT_PROTECT_SERVICE_MATCH_OK\")"); }
        if(!(output.contains("PF326A_IAT_PROTECT_REQUEST"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_IAT_PROTECT_REQUEST\")"); }
        if(!(output.contains("PF326A_IMPORT_DESCRIPTOR"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_IMPORT_DESCRIPTOR\")"); }
        if(!(output.contains("PF326A_IAT_SNAPSHOT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_IAT_SNAPSHOT_OK\")"); }
        if(!(output.contains("PF326A_NATIVE_PROTECT_STATUS"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NATIVE_PROTECT_STATUS\")"); }
        if(!(output.contains("PF326A_NATIVE_IAT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NATIVE_IAT_READBACK_OK\")"); }
        if(!(output.contains("PF326A_GUEST_OUTPUT_READBACK_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_GUEST_OUTPUT_READBACK_OK\")"); }
        if(!(output.contains("PF326A_HOST_X18_UNCHANGED"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_HOST_X18_UNCHANGED\")"); }
        if(!(output.contains("PF326A_RETURN_TO_PE"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_RETURN_TO_PE\")"); }
        if(!(output.contains("PF326A_IAT_ORIGINAL_PROTECTION_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_IAT_ORIGINAL_PROTECTION_OK\")"); }
        if(!(output.contains("PF326A_FIXED_NATIVE_IAT_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_FIXED_NATIVE_IAT_OK\")"); }
        if(!(output.contains("PF326A_NEXT_PE_BOUNDARY"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NEXT_PE_BOUNDARY\")"); }
        if(!(output.contains("PF326A_NATIVE_PROTECT_STATUS stage=0 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NATIVE_PROTECT_STATUS stage=0 status=00000000\")"); }
        if(!(output.contains("PF326A_NATIVE_PROTECT_STATUS stage=1 status=00000000"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NATIVE_PROTECT_STATUS stage=1 status=00000000\")"); }
        if(!(output.contains("PF326A_NEXT_PE_BOUNDARY kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF326A_NEXT_PE_BOUNDARY kind=1\")"); }
        if(!(output.contains("PF327A_IAT_PAIR_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF327A_IAT_PAIR_OK\")"); }
        if(!(output.contains("PF327A_NATIVE_FRONTIER kind=1"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF327A_NATIVE_FRONTIER kind=1\")"); }
        if(!(output.contains("PF327A_BOUNDED_IAT_BATCH_OK"))) { missing++; append("PF327A_MISSING mode=startup condition="+"(\"PF327A_BOUNDED_IAT_BATCH_OK\")"); }
        if(!output.contains("PF328A_NATIVE_CLOSE_SERVICE_MATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_NATIVE_CLOSE_SERVICE_MATCH_OK"); }
        if(!output.contains("PF328A_OWNED_SECTION_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_OWNED_SECTION_OK"); }
        if(!output.contains("PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK"); }
        if(!output.contains("PF328A_HOST_X18_UNCHANGED")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_HOST_X18_UNCHANGED"); }
        if(!output.contains("PF328A_RETURN_TO_PE")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_RETURN_TO_PE"); }
        if(!output.contains("PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK"); }
        if(!output.contains("PF328A_NATIVE_CLOSE_STATUS=00000000")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_NATIVE_CLOSE_STATUS=00000000"); }
        if(!output.contains("PF328A_POST_CLOSE_QUERY_STATUS=c0000008")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_POST_CLOSE_QUERY_STATUS=c0000008"); }
        if(!output.contains("PF328A_NATIVE_FRONTIER kind=1")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_NATIVE_FRONTIER kind=1"); }
        if(!output.contains("PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK module=kernelbase.dll")) { missing++; append("PF327A_MISSING mode=startup marker=PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK module=kernelbase.dll"); }
        if(!output.contains("PF329A_FORWARD_HOP")) { missing++; append("PF327A_MISSING mode=startup marker=PF329A_FORWARD_HOP"); }
        if(!output.contains("PF329A_FORWARD_RESOLVED")) { missing++; append("PF327A_MISSING mode=startup marker=PF329A_FORWARD_RESOLVED"); }
        if(!output.contains("PF329A_KNOWN_FORWARD_RESOLVED_OK slot=109")) { missing++; append("PF327A_MISSING mode=startup marker=PF329A_KNOWN_FORWARD_RESOLVED_OK slot=109"); }
        if(!output.contains("PF329A_FORWARD_IAT_READBACK_OK entries=798")) { missing++; append("PF327A_MISSING mode=startup marker=PF329A_FORWARD_IAT_READBACK_OK entries=798"); }
        if(!output.contains("PF329A_FIXED_FORWARD_BATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF329A_FIXED_FORWARD_BATCH_OK"); }
        if(!output.contains("PF327A_IAT_PAIR_OK pair=2 entries=798 total_entries=1225")) { missing++; append("PF327A_MISSING mode=startup marker=PF327A_IAT_PAIR_OK pair=2 entries=798 total_entries=1225"); }
        if(!output.contains("PF331A_PERSISTENT_IAT_OK pair=1 entries=427")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_PERSISTENT_IAT_OK pair=1 entries=427"); }
        if(!output.contains("PF331A_PERSISTENT_IAT_OK pair=2 entries=798")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_PERSISTENT_IAT_OK pair=2 entries=798"); }
        if(!output.contains("PF331A_PERSISTENT_IAT_OK pair=3 entries=122")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_PERSISTENT_IAT_OK pair=3 entries=122"); }
        if(!output.contains("PF331A_ALL_IAT_READBACK_OK entries=1347")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_ALL_IAT_READBACK_OK entries=1347"); }
        if(!output.contains("PF331A_NATIVE_OPEN_SERVICE_MATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_NATIVE_OPEN_SERVICE_MATCH_OK"); }
        if(!output.contains("PF331A_OWNED_MANIFEST_LOOKUP_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_OWNED_MANIFEST_LOOKUP_OK"); }
        if(!output.contains("PF331A_NATIVE_MISSING_HANDLE_NULL_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_NATIVE_MISSING_HANDLE_NULL_OK"); }
        if(!output.contains("PF331A_NATIVE_IO_STATUS_MATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_NATIVE_IO_STATUS_MATCH_OK"); }
        if(!output.contains("PF331A_REAL_MISSING_MANIFEST_STATUS_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_REAL_MISSING_MANIFEST_STATUS_OK"); }
        if(!output.contains("PF331A_GUEST_OUTPUT_READBACK_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_GUEST_OUTPUT_READBACK_OK"); }
        if(!output.contains("PF331A_HOST_X18_UNCHANGED")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_HOST_X18_UNCHANGED"); }
        if(!output.contains("PF331A_RETURN_TO_PE")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_RETURN_TO_PE"); }
        if(!output.contains("PF331A_NATIVE_FRONTIER kind=1")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_NATIVE_FRONTIER kind=1"); }
        if(!output.contains("PF331A_FIXED_ACTCTX_LOOKUP_BATCH_OK")) { missing++; append("PF327A_MISSING mode=startup marker=PF331A_FIXED_ACTCTX_LOOKUP_BATCH_OK"); }
        for(String required:PF_LOCALE_REQUIRED) {
            if(!output.contains(required)) { missing++; append("PF327A_MISSING mode=startup marker="+required); }
        }
        for(String required:endProofs) {
            if(!output.contains(required)) { missing++; append("PF327A_MISSING mode=startup marker="+required); }
        }
        append("PF327A_MISSING_COUNT mode=startup missing="+missing+" total="+(379+PF_LOCALE_REQUIRED.length+endProofs.length));
    }
    private boolean runFixed(File executable,String mode,String marker,boolean shellMap) throws Exception {
        String[] endProofs=shellMap?PF335A_REQUIRED:PF334A_REQUIRED;
        File log=File.createTempFile("pf266c-", ".log",getCacheDir());
        Process process=null;
        try {
            ProcessBuilder b=new ProcessBuilder(executable.getAbsolutePath(),mode);
            b.directory(getCacheDir()).redirectErrorStream(true).redirectOutput(log);
            b.environment().clear();
            b.environment().put("PATH","/system/bin");
            b.environment().put("HOME",getCacheDir().getCanonicalPath());
            b.environment().put("USER","playforge-research");
            if(coreDataRoot!=null && (mode.equals("wine-version") || mode.equals("wine-map") || mode.equals("wine-startup"))) {
                b.environment().put("PF262C_DATA_ROOT",coreDataRoot.getCanonicalPath());
                append("PF272B_DATA_ROOT="+coreDataRoot.getCanonicalPath());
            }
            File prefix=(mode.equals("server-foreground") || mode.equals("wine-map") || mode.equals("wine-startup")) ? Files.createTempDirectory(getCacheDir().toPath(),"pf269a-").toFile().getCanonicalFile() : new File(getCacheDir(),"pf268a-unused-prefix").getCanonicalFile();
            b.environment().put("WINEPREFIX",prefix.getCanonicalPath());
            if(mode.equals("wine-startup")) {
                if(coreDataRoot==null) throw new IOException("Missing verified core data");
                File drive=new File(prefix,"drive_c");
                File system32=new File(drive,"windows/system32");
                File devices=new File(prefix,"dosdevices");
                if(!system32.mkdirs() || !devices.mkdir()) throw new IOException("Private drive layout failed");
                android.system.Os.symlink("../drive_c",new File(devices,"c:").getPath());
                File source=new File(coreDataRoot,"aarch64-windows/cmd.exe").getCanonicalFile();
                File target=new File(system32,"cmd.exe");
                if(!source.isFile() || source.length()!=1310720) throw new IOException("Missing exact CMD image");
                Files.copy(source.toPath(),target.toPath());
                if(!MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(source.toPath())),
                    MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(target.toPath()))))
                    throw new IOException("CMD copy digest mismatch");
                if(!new File(devices,"c:/windows/system32/cmd.exe").getCanonicalFile().equals(target.getCanonicalFile()))
                    throw new IOException("Private C drive mapping mismatch");
                if(!new File(devices,"c:/windows/system32").getCanonicalFile().equals(system32.getCanonicalFile()) || !system32.isDirectory())
                    throw new IOException("Private System32 directory mapping mismatch");
                for(String dll : new String[]{"kernel32.dll","kernelbase.dll","shell32.dll"}) {
                    File dllSource=new File(coreDataRoot,"aarch64-windows/"+dll).getCanonicalFile();
                    File dllTarget=new File(system32,dll);
                    if(!dllSource.isFile() || !dllSource.getParentFile().equals(new File(coreDataRoot,"aarch64-windows").getCanonicalFile()) ||
                       dllSource.length()<=0 || dllSource.length()>64L*1024*1024 ||
                       (dll.equals("kernel32.dll") && dllSource.length()!=2162688) ||
                       (dll.equals("shell32.dll") && dllSource.length()!=12976128))
                        throw new IOException("Missing exact core DLL: "+dll);
                    byte[] expectedDll=MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(dllSource.toPath()));
                    Files.copy(dllSource.toPath(),dllTarget.toPath());
                    android.system.Os.chmod(dllTarget.getPath(),0400);
                    if(!dllTarget.isFile() || dllTarget.length()!=dllSource.length() ||
                       !MessageDigest.isEqual(expectedDll,MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(dllTarget.toPath()))) ||
                       !new File(devices,"c:/windows/system32/"+dll).getCanonicalFile().equals(dllTarget.getCanonicalFile()))
                        throw new IOException("Private System32 DLL copy mismatch: "+dll);
                    append("PF312B_PRIVATE_DLL_COPY_OK "+dll+" bytes="+dllTarget.length()+" sha256="+hashBytes(Files.readAllBytes(dllTarget.toPath())));
                }
                append("PF312B_PRIVATE_SYSTEM32_CORE_READY");
                append("PF297B_PRIVATE_SYSTEM32_MAPPING_OK");
                b.directory(system32);
                b.environment().put("WINEDLLPATH",coreDataRoot.getCanonicalPath());
                b.environment().put("PF289B_STARTUP_PATH_TRACE","1");
                if(shellMap) b.environment().put("PF335A_SHELL32_MAP","1");
                append("PF289B_PRIVATE_C_DRIVE_AND_CMD_COPY_OK");
            }
            if(mode.equals("server-foreground") || mode.equals("wine-map") || mode.equals("wine-startup")) {
                append("PF269A_PRIVATE_PREFIX_CREATED");
                File nls=new File(prefix,"nls");
                if(!nls.mkdir()) throw new IOException("NLS directory creation failed");
                android.system.Os.chmod(nls.getPath(),0700);
                File table=new File(nls,"l_intl.nls");
                try(InputStream in=getAssets().open("nls/l_intl.nls"); OutputStream out=new FileOutputStream(table)) {
                    byte[] buf=new byte[65536]; int n;
                    while((n=in.read(buf))!=-1) out.write(buf,0,n);
                }
                android.system.Os.chmod(table.getPath(),0600);
                byte[] digest=MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(table.toPath()));
                StringBuilder hex=new StringBuilder();
                for(byte x:digest) hex.append(String.format(java.util.Locale.ROOT,"%02x",x&255));
                if(!hex.toString().equals("PF269B_NLS_PIN")) throw new IOException("NLS hash mismatch");
                append("PF269B_NLS_DATA_VERIFIED");
                b.environment().put("PF269B_NLS_DIR",nls.getCanonicalPath());
            }
            process=b.start();
            process.getOutputStream().close();
            boolean done=process.waitFor(35,TimeUnit.SECONDS);
            if(!done) process.destroyForcibly();
            if(log.length()>262144) throw new IOException("Report too large");
            String output=new String(Files.readAllBytes(log.toPath()),StandardCharsets.UTF_8);
            append(output.trim());
            append("PF266C_SUPERVISOR_EXIT="+(done?process.exitValue():-1));
            boolean version=mode.equals("wine-version") || mode.equals("wine-handoff") || mode.equals("server-version");
            boolean proof=version ? java.util.regex.Pattern.compile("(?im)^wine[- ]11\\.0(?:[-.][^\\r\\n ]+)?\\r?$").matcher(output).find() && output.contains("PF266C_EXIT=0 EXPECTED=0") : mode.equals("server-foreground") ? output.contains("PF269A_SERVER_SOCKET_CLEANED") && output.contains("PF269B_NLS_DIR_SELECTED") && output.contains("PF270A_OWNED_SERVER_CONNECTED") && output.contains("PF270A_PROTOCOL_VERSION=930 EXPECTED=930") && output.contains("PF270A_REQUEST_PIPE_RECEIVED") && output.contains("PF271A_GREETING_OK") && output.contains("PF271A_REPLY_WAIT_PIPES_SENT") && output.contains("PF271A_INIT_FIRST_THREAD_SENT") && output.contains("PF271A_REPLY_STATUS=00000000") && output.contains("PF271A_ARM64_MACHINE_CONFIRMED") && output.contains("PF271A_INIT_FIRST_THREAD_REPLY_OK") && output.contains("PF271A_CLIENT_EXIT_OK") && output.contains("PF270A_SERVER_CLEAN_EXIT_OK") && output.contains("PF266C_TIMEOUT=0") : mode.equals("ntdll") || output.contains("PF266A_AUXV_BASIC_OK");
            if(expectMissingCore && mode.equals("wine-version")) return done && process.exitValue()==8 && output.contains(marker) && output.contains(coreDataRoot.getCanonicalPath()+"/aarch64-windows/ntdll.dll") && output.contains("PF266C_EXIT=1 EXPECTED=0") && output.contains("PF266C_TIMEOUT=0");
            if(mode.equals("wine-map")) proof=output.contains("PF273A_VIRTUAL_INIT_OK") && output.contains("PF273A_NATIVE_SERVER_INIT_OK") && output.contains("PF273A_APISET_READONLY_MAP_OK") && output.contains("PF273A_NTDLL_PE_MAP_OK") && output.contains("PF274A_RELOC_STATUS=00000000") && output.contains("PF274A_RELOC_PROTECTIONS_RESTORED") && output.contains("PF274A_DIR64_READBACK_OK") && output.contains("PF274A_EXPORT_LOOKUP_OK_NOT_CALLED") && output.contains("PF275A_EXPORT_RX_VERIFIED") && output.contains("PF275A_RESULTS same=8 partial=3 empty=0") && output.contains("PF275A_FIXED_EXPORT_CALL_OK") && output.contains("PF276A_REQUIRED_EXPORTS_OK count=12") && output.contains("PF276A_EXISTING_RW_NX_SLOTS_OK count=3") && output.contains("PF276A_STANDARD_LINKAGE_READBACK_OK count=3") && output.contains("PF276A_NATIVE_PROCESS_QUERY_STATUS=00000000") && output.contains("PF276A_NATIVE_PROCESS_ID_MATCH_OK") && output.contains("PF276A_FIXED_SERVICE_LINK_OK") && output.contains("PF277A_FIXED_STUB_AND_SERVICE_ID_OK") && output.contains("PF277A_ORIGINAL_DISPATCHER_RESTORED") && output.contains("PF277A_HOST_X18_UNCHANGED") && output.contains("PF277A_PE_QUERY_STATUS=00000000 length=48 hits=1") && output.contains("PF277A_PE_PROCESS_ID_MATCH_OK") && output.contains("PF277A_FIXED_PE_QUERY_BRIDGE_OK") && (output.contains("PF278A_EXE_MAP_STATUS=00000000") || output.contains("PF278A_EXE_MAP_STATUS=40000003")) && output.contains("PF278A_POSITION_INDEPENDENT_ENTRY_VERIFIED") && output.contains("PF278A_FIXED_EXE_HEADERS_OK_NO_IMPORTS") && output.contains("PF278A_EXE_ENTRY_RX_AND_BYTES_OK") && output.contains("PF278A_EXE_ENTRY_RESULT=42 EXPECTED=42") && output.contains("PF278A_HOST_X18_UNCHANGED") && output.contains("PF278A_FIXED_EXE_ENTRY_OK") && (output.contains("PF279A_EXE_MAP_STATUS=00000000") || output.contains("PF279A_EXE_MAP_STATUS=40000003")) && output.contains("PF279A_FIXED_IMPORT_TABLE_OK count=1") && output.contains("PF279A_IAT_RW_NX_OK") && output.contains("PF279A_IAT_BIND_READBACK_OK RtlCompareMemory") && output.contains("PF279A_IMPORTED_EXE_RESULT=42 EXPECTED=42") && output.contains("PF279A_HOST_X18_UNCHANGED") && output.contains("PF279A_FIXED_IMPORTED_EXE_OK") && (output.contains("PF280A_EXE_MAP_STATUS=00000000") || output.contains("PF280A_EXE_MAP_STATUS=40000003")) && output.contains("PF280A_FIXED_IMPORT_TABLE_OK count=2") && output.contains("PF280A_IAT_BIND_READBACK_OK count=2") && output.contains("PF280A_ORIGINAL_DISPATCHER_RESTORED") && output.contains("PF280A_HOST_X18_UNCHANGED") && output.contains("PF280A_EXE_RESULT=42 EXPECTED=42 length=48 hits=1") && output.contains("PF280A_PROCESS_ID_MATCH_OK") && output.contains("PF280A_FIXED_EXE_SERVICES_OK") && output.contains("PF281A_CORE_DLL_MAP_OK kernelbase.dll") && output.contains("PF281A_CORE_DLL_MAP_OK kernel32.dll") && output.contains("PF281A_DEPENDENCY_TARGET_OK kernelbase.dll -> ntdll.dll!") && output.contains("PF281A_DEPENDENCY_TARGET_OK kernel32.dll -> kernelbase.dll!") && output.contains("PF281A_CORE_DEPENDENCIES_OK count=2") && output.contains("PF281A_DLL_ENTRY_NOT_CALLED_IAT_NOT_WRITTEN") && output.contains("PF282A_DLL_RELOC_OK kernelbase.dll count=") && output.contains("PF282A_DLL_RELOC_OK kernel32.dll count=") && output.contains("PF282A_IAT_BIND_OK kernelbase.dll -> ntdll.dll!ApiSetQueryApiSetPresenceEx") && output.contains("PF282A_IAT_BIND_OK kernel32.dll -> kernelbase.dll!ActivateActCtx") && output.contains("PF282A_IAT_NX_PERMISSIONS_OK kernelbase.dll") && output.contains("PF282A_IAT_NX_PERMISSIONS_OK kernel32.dll") && output.contains("PF282A_FIXED_CORE_IAT_OK count=2") && output.contains("PF282A_DLL_ENTRY_NOT_CALLED") && output.contains("PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentProcess") && output.contains("PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentProcess") && output.contains("PF283A_RESULT kernelbase.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff") && output.contains("PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentProcess") && output.contains("PF283A_LEAF_RX_BYTES_OK kernelbase.dll!GetCurrentThread") && output.contains("PF283A_HOST_X18_UNCHANGED kernelbase.dll!GetCurrentThread") && output.contains("PF283A_RESULT kernelbase.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe") && output.contains("PF283A_FIXED_EXPORT_CALL_OK kernelbase.dll!GetCurrentThread") && output.contains("PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentProcess") && output.contains("PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentProcess") && output.contains("PF283A_RESULT kernel32.dll!GetCurrentProcess value=ffffffffffffffff expected=ffffffffffffffff") && output.contains("PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentProcess") && output.contains("PF283A_LEAF_RX_BYTES_OK kernel32.dll!GetCurrentThread") && output.contains("PF283A_HOST_X18_UNCHANGED kernel32.dll!GetCurrentThread") && output.contains("PF283A_RESULT kernel32.dll!GetCurrentThread value=fffffffffffffffe expected=fffffffffffffffe") && output.contains("PF283A_FIXED_EXPORT_CALL_OK kernel32.dll!GetCurrentThread") && output.contains("PF283A_FIXED_CORE_EXECUTION_OK count=4") && output.contains("PF283A_DLL_ENTRY_NOT_CALLED") && output.contains("PF284A_SERVER_QUERY process=00000000 thread=00000000") && output.contains("PF284A_TEB_SERVER_MATCH_OK pid=") && output.contains("PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentProcessId") && output.contains("PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentProcessId") && output.contains("PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentProcessId") && output.contains("PF284A_TEB_LEAF_RX_OK kernelbase.dll!GetCurrentThreadId") && output.contains("PF284A_HOST_X18_RESTORED kernelbase.dll!GetCurrentThreadId") && output.contains("PF284A_ID_MATCH_OK kernelbase.dll!GetCurrentThreadId") && output.contains("PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentProcessId") && output.contains("PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentProcessId") && output.contains("PF284A_ID_MATCH_OK kernel32.dll!GetCurrentProcessId") && output.contains("PF284A_TEB_LEAF_RX_OK kernel32.dll!GetCurrentThreadId") && output.contains("PF284A_HOST_X18_RESTORED kernel32.dll!GetCurrentThreadId") && output.contains("PF284A_ID_MATCH_OK kernel32.dll!GetCurrentThreadId") && output.contains("PF284A_FIXED_IDENTITY_OK count=4") && output.contains("PF284A_DLL_ENTRY_NOT_CALLED") && output.contains("PF285A_TEB_PEB_LINK_OK") && output.contains("PF285A_PEB_CPU_COUNT_OK count=") && output.contains("PF285A_PEB_APISET_OK version=6 count=") && output.contains("PF285A_SERVER_PEB_NOT_REGISTERED_EXPECTED") && output.contains("PF285A_PROCESS_PARAMETERS_LOADER_HEAP_NOT_INITIALIZED") && output.contains("PF285A_PEB_LEAF_RX_OK RtlGetCurrentPeb") && output.contains("PF285A_HOST_X18_RESTORED") && output.contains("PF285A_PE_PEB_POINTER_MATCH_OK") && output.contains("PF285A_FIXED_PEB_OK") && output.contains("PF286A_NATIVE_VM_RW_NX_OK") && output.contains("PF286A_PEB_PARAMS_LINK_OK") && output.contains("PF286A_FIXED_UTF16_STRINGS_OK count=5") && output.contains("PF286A_FIXED_ENVIRONMENT_OK count=2") && output.contains("PF286A_PEB_RESTORED_OK") && output.contains("PF286A_NATIVE_VM_RELEASE_OK") && output.contains("PF286A_FIXED_PROCESS_PARAMS_OK") && output.contains("PF287A_NATIVE_VM_RW_NX_OK") && output.contains("PF287A_PEB_LDR_LINK_OK") && output.contains("PF287A_LOAD_ORDER_OK count=3") && output.contains("PF287A_MEMORY_ORDER_OK count=3") && output.contains("PF287A_MODULE_METADATA_OK ntdll.dll") && output.contains("PF287A_MODULE_METADATA_OK kernelbase.dll") && output.contains("PF287A_MODULE_METADATA_OK kernel32.dll") && output.contains("PF287A_INIT_LIST_EMPTY_EXPECTED") && output.contains("PF287A_PEB_RESTORED_OK") && output.contains("PF287A_NATIVE_VM_RELEASE_OK") && output.contains("PF287A_FIXED_LOADER_DATA_OK") && output.contains("PF288A_HEAP_EXPORTS_AND_VM_STUBS_OK") && output.contains("PF288A_CREATE_HEAP_AND_PEB_LINK_OK") && output.contains("PF288A_ALLOC_ZERO_SIZE_OK bytes=128") && output.contains("PF288A_REALLOC_PRESERVE_ZERO_OK bytes=512") && output.contains("PF288A_SMALL_FREE_OK") && output.contains("PF288A_LARGE_VM_RELEASE_OK") && output.contains("PF288A_DISPATCHERS_PEB_X18_RESTORED") && output.contains("PF288A_NATIVE_VM_SERVICES_OK alloc=") && output.contains("PF288A_MAIN_HEAP_RECLAIM_ON_CHILD_EXIT") && output.contains("PF288A_FIXED_PROCESS_HEAP_OK") && output.contains("PF278A_STOP_BEFORE_NORMAL_PROCESS_START_AND_WINEBOOT") && output.contains("PF273A_WINE_CHILD_EXIT_OK") && output.contains("PF270A_SERVER_CLEAN_EXIT_OK") && output.contains("PF266C_TIMEOUT=0");
            if(mode.equals("wine-startup")) proof=output.contains("PF292A_ORIGINAL_LOADER_ENTRY_RX_OK") && output.contains("PF292A_NATIVE_DISPATCHER_RETURN_BEGIN") && output.contains("PF292A_FIRST_PE_BOUNDARY kind=") && output.contains("PF292A_PE_NTDLL_ORIGIN_RX_OK") && output.contains("PF292A_GUEST_TEB_STACK_AND_HOST_X18_OK") && output.contains("PF293A_NATIVE_ALLOCATE_SERVICE_MATCH_OK") && output.contains("PF293A_NATIVE_ALLOC_STATUS=00000000") && output.contains("PF293A_NATIVE_ALLOCATION_READBACK_OK") && output.contains("PF293A_RETURN_TO_ORIGINAL_PE_STUB") && output.contains("PF293A_NEXT_PE_BOUNDARY kind=") && output.contains("PF293A_NEXT_PE_ORIGIN_AND_CONTEXT_OK") && output.contains("PF294A_SECOND_SERVICE_MATCH_OK") && output.contains("PF294A_COMMIT_WITHIN_RESERVATION_OK") && output.contains("PF294A_NATIVE_COMMIT_STATUS=00000000") && output.contains("PF294A_COMMITTED_RW_NX_READBACK_OK") && output.contains("PF294A_RETURN_TO_ORIGINAL_PE_STUB") && output.contains("PF294A_NEXT_PE_BOUNDARY kind=") && output.contains("PF294A_NEXT_PE_ORIGIN_AND_CONTEXT_OK") && output.contains("PF295A_REQUEST index=3") && output.contains("PF295A_NATIVE_STATUS index=3 status=00000000") && output.contains("PF295B_ARGS process=") && output.contains("PF295B_OUTPUT_SLOT_OK") && output.contains("PF295B_OWNED_ALLOCATION_READBACK_OK index=3") && output.contains("PF295A_ALLOCATION_READBACK_OK index=3") && output.contains("PF295A_RETURN_TO_PE index=3") && output.contains("PF295A_PE_RESUMED count=") && output.contains("PF295A_STOP reason=") && output.contains("PF295A_FIXED_MEMORY_BATCH_OK count=") && output.contains("PF296A_NATIVE_FREE_SERVICE_MATCH_OK") && output.contains("PF296A_FREE_OWNED_RANGE_OK") && output.contains("PF296A_NATIVE_FREE_STATUS=00000000") && output.contains("PF296A_FREE_READBACK_OK") && output.contains("PF296A_RETURN_TO_PE") && output.contains("PF296A_NEXT_PE_BOUNDARY") && output.contains("PF296A_FIXED_FREE_RETURN_OK") && output.contains("PF296B_INITIAL_PARAMS_OWNED_OK") && output.contains("PF296B_PEB_REPLACEMENT_PARAMS_OK") && output.contains("PF296B_INITIAL_PARAMS_RELEASE_AUTHORIZED") && output.contains("PF296B_INITIAL_PARAMS_RELEASE_READBACK_OK") && output.contains("PF297A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF297A_READONLY_PACKAGED_PATH_OK") && output.contains("PF297A_NATIVE_OPEN_STATUS=00000000 io=00000000") && output.contains("PF297B_SYSTEM32_DIRECTORY_REQUEST_OK") && output.contains("PF297B_DIRECTORY_HANDLE_READBACK_OK") && output.contains("PF297B_DIRECTORY_RETURN_TO_PE") && output.contains("PF297A_HOST_X18_UNCHANGED") && output.contains("PF297A_RETURN_TO_PE") && output.contains("PF297A_NEXT_PE_BOUNDARY") && output.contains("PF297A_FIXED_OPEN_RETURN_OK") && output.contains("PF298A_NATIVE_VOLUME_SERVICE_MATCH_OK") && output.contains("PF298A_OWNED_DIRECTORY_AND_OUTPUTS_OK") && output.contains("PF298A_NATIVE_VOLUME_STATUS=00000000 io=00000000 bytes=8") && output.contains("PF298A_DEVICE_INFO_OK") && output.contains("PF298A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF298A_HOST_X18_UNCHANGED") && output.contains("PF298A_RETURN_TO_PE") && output.contains("PF298A_NEXT_PE_BOUNDARY") && output.contains("PF298A_FIXED_VOLUME_RETURN_OK") && output.contains("PF299A_NATIVE_KEY_SERVICE_MATCH_OK") && output.contains("PF299A_READONLY_REGISTRY_REQUEST_OK") && ((output.contains("PF299A_NATIVE_KEY_STATUS=00000000") && output.contains("PF299A_EXISTING_KEY_READBACK_OK")) || ((output.contains("PF299A_NATIVE_KEY_STATUS=c0000034") || output.contains("PF299A_NATIVE_KEY_STATUS=c000003a")) && output.contains("PF299A_MISSING_KEY_NATIVE_STATUS_OK"))) && output.contains("PF299A_GUEST_KEY_OUTPUT_READBACK_OK") && output.contains("PF299A_HOST_X18_UNCHANGED") && output.contains("PF299A_RETURN_TO_PE") && output.contains("PF299A_NEXT_PE_BOUNDARY") && output.contains("PF299A_FIXED_KEY_RETURN_OK") && output.contains("PF300A_NATIVE_SYSTEM_SERVICE_MATCH_OK") && output.contains("PF300A_NTDLL_DATA_RW_NX_OK") && output.contains("PF300A_NATIVE_SYSTEM_STATUS=00000000") && output.contains("PF300A_NATIVE_VERSION_FIELDS_OK") && output.contains("PF300A_GUEST_VERSION_READBACK_OK") && output.contains("PF300A_HOST_X18_UNCHANGED") && output.contains("PF300A_RETURN_TO_PE") && output.contains("PF300A_NEXT_PE_BOUNDARY") && output.contains("PF300A_FIXED_SYSTEM_RETURN_OK") && output.contains("PF301A_NATIVE_TOKEN_SERVICE_MATCH_OK") && output.contains("PF301A_EFFECTIVE_TOKEN_AND_OUTPUTS_OK") && output.contains("PF301A_NATIVE_TOKEN_STATUS=00000000") && output.contains("PF301A_NATIVE_SID_OK") && output.contains("PF301A_GUEST_SID_POINTER_READBACK_OK") && output.contains("PF301A_HOST_X18_UNCHANGED") && output.contains("PF301A_RETURN_TO_PE") && output.contains("PF301A_NEXT_PE_BOUNDARY") && output.contains("PF301A_FIXED_TOKEN_RETURN_OK") && output.contains("PF302A_NATIVE_KEY_SERVICE_MATCH_OK") && output.contains("PF302A_KEY_REQUEST") && output.contains("PF302A_USER_SID_PATH_SHAPE_OK") && output.contains("PF302A_KEY_ARGUMENTS_OBSERVED_OK") && output.contains("PF302A_HOST_X18_UNCHANGED") && output.contains("PF303A_EXACT_USER_SID_PATH_OK") && output.contains("PF303A_NATIVE_KEY_STATUS=") && output.contains("PF303A_GUEST_HANDLE_READBACK_OK") && output.contains("PF303A_HOST_X18_UNCHANGED") && output.contains("PF303A_RETURN_TO_PE") && output.contains("PF303A_NEXT_PE_BOUNDARY") && output.contains("PF303A_FIXED_KEY_RETURN_OK") && output.contains("PF304A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF304A_OPEN_REQUEST") && output.contains("PF304A_VERIFIED_USER_ROOT_AND_RELATIVE_PATH_OK") && output.contains("PF304A_NATIVE_OPEN_STATUS=") && output.contains("PF304A_GUEST_HANDLE_READBACK_OK") && output.contains("PF304A_HOST_X18_UNCHANGED") && output.contains("PF304A_RETURN_TO_PE") && output.contains("PF304A_NEXT_PE_BOUNDARY") && output.contains("PF304A_FIXED_CONFIG_RETURN_OK") && output.contains("PF305A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF305A_CLOSE_REQUEST") && output.contains("PF305A_VERIFIED_USER_ROOT_HANDLE_OK") && output.contains("PF305A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF305A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF305A_CLOSED_HANDLE_READBACK_OK") && output.contains("PF305A_HOST_X18_UNCHANGED") && output.contains("PF305A_RETURN_TO_PE") && output.contains("PF305A_NEXT_PE_BOUNDARY") && output.contains("PF305A_FIXED_CLOSE_RETURN_OK") && output.contains("PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=1") && output.contains("PF306A_EXACT_VERSION_PATH_OK index=1") && output.contains("PF306A_GUEST_HANDLE_READBACK_OK index=1") && output.contains("PF306A_HOST_X18_UNCHANGED index=1") && output.contains("PF306A_RETURN_TO_PE index=1") && output.contains("PF306A_NEXT_PE_BOUNDARY") && (((output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=00000000") && output.contains("PF306A_EXISTING_VERSION_KEY_OK index=1")) && output.contains("PF306A_FIXED_VERSION_BATCH_OK count=1")) || (((output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=c0000034") || output.contains("PF306A_NATIVE_OPEN_STATUS index=1 status=c000003a")) && output.contains("PF306A_MISSING_VERSION_KEY_OK index=1")) && output.contains("PF306A_NT_MISSING_FALLBACK_BOUNDARY_OK") && output.contains("PF306A_NATIVE_OPEN_SERVICE_MATCH_OK index=2") && output.contains("PF306A_EXACT_VERSION_PATH_OK index=2") && output.contains("PF306A_GUEST_HANDLE_READBACK_OK index=2") && output.contains("PF306A_HOST_X18_UNCHANGED index=2") && output.contains("PF306A_RETURN_TO_PE index=2") && ((output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=00000000") && output.contains("PF306A_EXISTING_VERSION_KEY_OK index=2")) || ((output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=c0000034") || output.contains("PF306A_NATIVE_OPEN_STATUS index=2 status=c000003a")) && output.contains("PF306A_MISSING_VERSION_KEY_OK index=2"))) && output.contains("PF306A_FIXED_VERSION_BATCH_OK count=2"))) && ((output.contains("PF304A_NATIVE_OPEN_STATUS=00000000") && output.contains("PF304A_EXISTING_CONFIG_READBACK_OK")) || ((output.contains("PF304A_NATIVE_OPEN_STATUS=c0000034") || output.contains("PF304A_NATIVE_OPEN_STATUS=c000003a")) && output.contains("PF304A_MISSING_CONFIG_NATIVE_STATUS_OK"))) && ((output.contains("PF303A_NATIVE_KEY_STATUS=00000000") && output.contains("PF303A_KEY_NAME_READBACK_OK")) || ((output.contains("PF303A_NATIVE_KEY_STATUS=c0000034") || output.contains("PF303A_NATIVE_KEY_STATUS=c000003a")) && output.contains("PF303A_NATIVE_MISSING_PATH_OK"))) && output.contains("PF294A_FIXED_SECOND_SERVICE_RETURN_OK") && output.contains("PF293A_FIXED_FIRST_SERVICE_RETURN_OK") && output.contains("PF292A_FIXED_LOADER_FIRST_BOUNDARY_OK") && output.contains("PF291A_NATIVE_SIGNAL_START_BEGIN") && output.contains("PF291A_NATIVE_SET_CONTEXT_STATUS=00000000") && output.contains("PF291A_NATIVE_STARTUP_CONTEXT_OK") && output.contains("PF291A_LOADER_HANDOFF_FRAME_OK") && output.contains("PF291A_NATIVE_CONTEXT_READBACK_OK") && output.contains("PF291A_HOST_X18_UNCHANGED") && output.contains("PF291A_STOP_BEFORE_LOADER_PE_EXECUTION") && output.contains("PF291A_FIXED_LOADER_CONTEXT_OK") && output.contains("PF289B_MAIN_IMAGE_SEARCH_STATUS=") && output.contains("PF289A_NATIVE_STARTUP_BEGIN") && output.contains("PF289A_NATIVE_SERVER_AND_ENV_OK") && output.contains("PF289A_WINEBOOT_SKIPPED_BY_TEST_DESIGN") && output.contains("PF289A_NATIVE_MAIN_IMAGE_AND_PEB_OK") && output.contains("PF289A_NATIVE_PROCESS_PARAMETERS_OK") && output.contains("PF289A_NATIVE_THREAD_STACK_OK") && output.contains("PF289A_NATIVE_KEYED_EVENT_OK") && output.contains("PF289A_UPSTREAM_NTDLL_LOAD_OK") && output.contains("PF289A_UPSTREAM_APISET_OK") && output.contains("PF290A_PREFLIGHT_BOUNDARY_NO_PE_ENTRY") && output.contains("PF290A_SERVER_REGISTRATION_BEGIN") && output.contains("PF290A_NATIVE_SIGNAL_SYSCALL_CONTEXT_OK") && output.contains("PF290A_SERVER_INIT_DONE_STATUS=00000000 suspend=0") && output.contains("PF290A_SERVER_PEB_TEB_READBACK_OK") && output.contains("PF290A_STOP_BEFORE_SIGNAL_START_THREAD") && output.contains("PF290A_FIXED_SERVER_REGISTRATION_OK") && output.contains("PF289A_NATIVE_STARTUP_PREFLIGHT_OK") && output.contains("PF273A_WINE_CHILD_EXIT_OK") && output.contains("PF270A_SERVER_CLEAN_EXIT_OK") && output.contains("PF266C_TIMEOUT=0") && (output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=1") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=1") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=1") && output.contains("PF307A_HOST_X18_UNCHANGED index=1") && output.contains("PF307A_RETURN_TO_PE index=1") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=1")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=1 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=1"))) && output.contains("PF307A_NEXT_PE_BOUNDARY") && ((output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=3") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=3") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=3") && output.contains("PF307A_HOST_X18_UNCHANGED index=3") && output.contains("PF307A_RETURN_TO_PE index=3") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=3")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=3 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=3"))) && ((output.contains("PF307A_FIXED_VALUE_BATCH_OK count=2")) || (output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=2") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=2") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=2") && output.contains("PF307A_HOST_X18_UNCHANGED index=2") && output.contains("PF307A_RETURN_TO_PE index=2") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=2")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=2"))) && output.contains("PF307A_FIXED_VALUE_BATCH_OK count=3")))) || (output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=2") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=2") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=2") && output.contains("PF307A_HOST_X18_UNCHANGED index=2") && output.contains("PF307A_RETURN_TO_PE index=2") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=2")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=2 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=2"))) && output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=4") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=4") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=4") && output.contains("PF307A_HOST_X18_UNCHANGED index=4") && output.contains("PF307A_RETURN_TO_PE index=4") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=4")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=4 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=4"))) && output.contains("PF307A_NATIVE_QUERY_SERVICE_MATCH_OK index=5") && output.contains("PF307A_EXACT_VALUE_AND_OWNED_KEY_OK index=5") && output.contains("PF307A_GUEST_VALUE_READBACK_OK index=5") && output.contains("PF307A_HOST_X18_UNCHANGED index=5") && output.contains("PF307A_RETURN_TO_PE index=5") && ((output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=00000000") && output.contains("PF307A_NATIVE_VALUE_LAYOUT_OK index=5")) || ((output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=c0000034") || output.contains("PF307A_NATIVE_QUERY_STATUS index=5 status=c000003a")) && output.contains("PF307A_MISSING_VALUE_NATIVE_STATUS_OK index=5"))) && output.contains("PF307A_FIXED_VALUE_BATCH_OK count=4")))) && (output.contains("PF308A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF308A_CLOSE_REQUEST") && output.contains("PF308A_NT_KEY_IDENTITY_OK") && output.contains("PF308A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF308A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF308A_CLOSED_HANDLE_READBACK_OK") && output.contains("PF308A_CLOSE_HOST_X18_UNCHANGED") && output.contains("PF308A_CLOSE_RETURN_TO_PE") && output.contains("PF308A_CLOSE_NEXT_PE_BOUNDARY_OK") && output.contains("PF308A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF308A_OPEN_REQUEST") && output.contains("PF308A_EXACT_FALLBACK_PATH_OK") && output.contains("PF308A_GUEST_HANDLE_READBACK_OK") && output.contains("PF308A_OPEN_HOST_X18_UNCHANGED") && output.contains("PF308A_OPEN_RETURN_TO_PE") && output.contains("PF308A_NEXT_PE_BOUNDARY") && output.contains("PF308A_FIXED_FALLBACK_BATCH_OK") && ((output.contains("PF308A_NATIVE_OPEN_STATUS=00000000") && output.contains("PF308A_EXISTING_FALLBACK_KEY_OK")) || ((output.contains("PF308A_NATIVE_OPEN_STATUS=c0000034") || output.contains("PF308A_NATIVE_OPEN_STATUS=c000003a")) && output.contains("PF308A_MISSING_FALLBACK_KEY_OK")))) && (output.contains("PF309A_NATIVE_DIRECTORY_SERVICE_MATCH_OK") && output.contains("PF309A_DIRECTORY_REQUEST") && output.contains("PF309A_EXACT_KNOWNDLLS_PATH_OK") && output.contains("PF309A_NTDLL_OUTPUT_RW_NX_OK") && output.contains("PF309A_GUEST_HANDLE_READBACK_OK") && output.contains("PF309A_HOST_X18_UNCHANGED") && output.contains("PF309A_RETURN_TO_PE") && output.contains("PF309A_NEXT_PE_BOUNDARY") && output.contains("PF309A_FIXED_DIRECTORY_RETURN_OK") && ((output.contains("PF309A_NATIVE_DIRECTORY_STATUS=00000000") && output.contains("PF309A_DIRECTORY_NAME_AND_TYPE_OK")) || ((output.contains("PF309A_NATIVE_DIRECTORY_STATUS=c0000034") || output.contains("PF309A_NATIVE_DIRECTORY_STATUS=c000003a")) && output.contains("PF309A_MISSING_DIRECTORY_NATIVE_STATUS_OK")))) && (output.contains("PF310A_NATIVE_IMAGE_SERVICE_MATCH_OK") && output.contains("PF310A_IMAGE_REQUEST") && output.contains("PF310A_CURRENT_PROCESS_AND_OUTPUT_OK") && output.contains("PF310A_NATIVE_IMAGE_STATUS=00000000") && output.contains("PF310A_IMAGE_FIELDS") && output.contains("PF310A_NATIVE_MAIN_IMAGE_MATCH_OK") && output.contains("PF310A_GUEST_IMAGE_READBACK_OK") && output.contains("PF310A_HOST_X18_UNCHANGED") && output.contains("PF310A_RETURN_TO_PE") && output.contains("PF310A_NEXT_PE_BOUNDARY") && output.contains("PF310A_FIXED_IMAGE_RETURN_OK")) && (output.contains("PF311A_NATIVE_MEMORY_SERVICE_MATCH_OK") && output.contains("PF311A_MEMORY_REQUEST") && output.contains("PF311A_ORIGINAL_NTDLL_ENTRY_AND_OUTPUT_OK") && output.contains("PF311A_NATIVE_MEMORY_STATUS=00000000") && output.contains("PF311A_MEMORY_FIELDS") && output.contains("PF311A_NTDLL_IMAGE_BASE_AND_RX_OK") && output.contains("PF311A_GUEST_MEMORY_READBACK_OK") && output.contains("PF311A_HOST_X18_UNCHANGED") && output.contains("PF311A_RETURN_TO_PE") && output.contains("PF311A_NEXT_PE_BOUNDARY") && output.contains("PF311A_FIXED_MEMORY_RETURN_OK")) && (output.contains("PF312A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF312A_OPEN_REQUEST") && output.contains("PF312A_OPEN_PATH") && output.contains("PF312A_EXACT_KERNEL32_READONLY_PATH_OK") && output.contains("PF312A_NATIVE_OPEN_STATUS=00000000 io=00000000") && output.contains("PF312A_PINNED_FILE_SIZE_OK bytes=2162688") && output.contains("PF312A_GUEST_HANDLE_AND_IO_READBACK_OK") && output.contains("PF312A_HOST_X18_UNCHANGED") && output.contains("PF312A_RETURN_TO_PE") && output.contains("PF312A_NEXT_PE_BOUNDARY") && output.contains("PF312A_FIXED_KERNEL32_OPEN_RETURN_OK")) && (output.contains("PF313A_NATIVE_FSCTL_SERVICE_MATCH_OK") && output.contains("PF313A_FSCTL_REQUEST") && output.contains("PF313A_OWNED_HANDLE_AND_TEN_ARGS_OK") && output.contains("PF313A_NATIVE_FSCTL_STATUS=00000000 io=00000000 bytes=64") && output.contains("PF313A_NATIVE_OBJECT_ID_MATCH_OK") && output.contains("PF313A_GUEST_OBJECT_ID_AND_IO_READBACK_OK") && output.contains("PF313A_HOST_X18_UNCHANGED") && output.contains("PF313A_RETURN_TO_PE") && output.contains("PF313A_NEXT_PE_BOUNDARY") && output.contains("PF313A_FIXED_OBJECT_ID_RETURN_OK")) && (output.contains("PF314A_NATIVE_SECTION_SERVICE_MATCH_OK") && output.contains("PF314A_SECTION_REQUEST") && output.contains("PF314A_OWNED_FILE_AND_IMAGE_ARGS_OK") && output.contains("PF314A_NATIVE_SECTION_STATUS=00000000") && output.contains("PF314A_NATIVE_SECTION_IMAGE_FLAG_OK") && output.contains("PF314A_NATIVE_ARM64_DLL_METADATA_OK") && output.contains("PF314A_GUEST_SECTION_HANDLE_READBACK_OK") && output.contains("PF314A_HOST_X18_UNCHANGED") && output.contains("PF314A_RETURN_TO_PE") && output.contains("PF314A_NEXT_PE_BOUNDARY") && output.contains("PF314A_FIXED_SECTION_RETURN_OK")) && (output.contains("PF315A_NATIVE_QUERY_SERVICE_MATCH_OK") && output.contains("PF315A_OWNED_SECTION_AND_OUTPUT_OK") && output.contains("PF315A_NATIVE_QUERY_STATUS=00000000") && output.contains("PF315A_NATIVE_IMAGE_METADATA_OK") && output.contains("PF315A_GUEST_IMAGE_READBACK_OK") && output.contains("PF315A_QUERY_HOST_X18_UNCHANGED") && output.contains("PF315A_QUERY_RETURN_TO_PE") && output.contains("PF315A_QUERY_NEXT_PE_BOUNDARY_OK") && output.contains("PF315A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF315A_OWNED_FILE_IDENTITY_OK") && output.contains("PF315A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF315A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF315A_CLOSED_FILE_READBACK_OK") && output.contains("PF315A_SECTION_SURVIVES_FILE_CLOSE_OK") && output.contains("PF315A_CLOSE_HOST_X18_UNCHANGED") && output.contains("PF315A_CLOSE_RETURN_TO_PE") && output.contains("PF315A_NEXT_PE_BOUNDARY") && output.contains("PF315A_FIXED_QUERY_CLOSE_BATCH_OK")) && (output.contains("PF316A_NATIVE_MAP_SERVICE_MATCH_OK") && output.contains("PF316A_OWNED_SECTION_AND_TEN_ARGS_OK") && output.contains("PF316A_MAPPED_PE_HEADERS_OK") && output.contains("PF316A_MAPPED_ENTRY_RX_OK") && output.contains("PF316A_GUEST_MAP_OUTPUT_READBACK_OK") && output.contains("PF316A_HOST_X18_UNCHANGED") && output.contains("PF316A_RETURN_TO_PE") && output.contains("PF316A_NEXT_PE_BOUNDARY") && output.contains("PF316A_FIXED_KERNEL32_MAP_RETURN_OK") && (output.contains("PF316A_NATIVE_MAP_STATUS=00000000") || output.contains("PF316A_NATIVE_MAP_STATUS=40000003")));
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF317A_NATIVE_COMPARE_SERVICE_MATCH_OK") && output.contains("PF317A_COMPARE_REQUEST") && output.contains("PF317A_VERIFIED_IMAGE_PAIR_OK") && output.contains("PF317A_NATIVE_SELF_STATUS=00000000") && output.contains("PF317A_NATIVE_COMPARE_STATUS=c00000d4") && output.contains("PF317A_DISTINCT_IMAGE_STATUS_OK") && output.contains("PF317A_HOST_X18_UNCHANGED") && output.contains("PF317A_RETURN_TO_PE") && output.contains("PF317A_NEXT_PE_BOUNDARY") && output.contains("PF317A_FIXED_COMPARE_RETURN_OK");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF318A_NATIVE_COMPARE_SERVICE_MATCH_OK index=1") && output.contains("PF318A_COMPARE_REQUEST index=1") && output.contains("PF318A_VERIFIED_IMAGE_PAIR_OK index=1") && output.contains("PF318A_NATIVE_SELF_STATUS index=1 status=00000000") && output.contains("PF318A_NATIVE_COMPARE_STATUS index=1 status=c00000d4") && output.contains("PF318A_HOST_X18_UNCHANGED index=1") && output.contains("PF318A_RETURN_TO_PE index=1") && output.contains("PF318A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF318A_FIXED_COMPARE_BATCH_OK count=") && (output.contains("PF318A_NEXT_DISTINCT_SERVICE_OBSERVED") || output.contains("PF318A_COMPARE_BUDGET_REACHED"));
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF319A_NATIVE_PROTECT_SERVICE_MATCH_OK") && output.contains("PF319A_PROTECT_REQUEST") && output.contains("PF319A_OWNED_FIRST_SECTION_OK") && output.contains("PF319A_NATIVE_PROTECT_STATUS=00000000") && output.contains("PF319A_NATIVE_RW_NX_READBACK_OK") && output.contains("PF319A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF319A_HOST_X18_UNCHANGED") && output.contains("PF319A_RETURN_TO_PE") && output.contains("PF319A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF319A_FIXED_PROTECT_RETURN_OK");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF320A_NATIVE_PROTECT_SERVICE_MATCH_OK") && output.contains("PF320A_PROTECT_REQUEST") && output.contains("PF320A_OWNED_NEXT_SECTION_OK") && output.contains("PF320A_NATIVE_PROTECT_STATUS index=2 status=00000000") && output.contains("PF320A_NATIVE_RW_NX_READBACK_OK") && output.contains("PF320A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF320A_HOST_X18_UNCHANGED") && output.contains("PF320A_RETURN_TO_PE") && output.contains("PF320A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF320A_FIXED_PROTECT_BATCH_OK") && (output.contains("PF320A_ALL_SECTIONS_WRITABLE_OK") || output.contains("PF320A_PROTECT_BUDGET_REACHED") || output.contains("PF320A_NEXT_DISTINCT_SERVICE_OBSERVED"));
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF321A_NATIVE_PROTECT_SERVICE_MATCH_OK") && output.contains("PF321A_PROTECT_REQUEST") && output.contains("PF321A_OWNED_NEXT_SECTION_OK") && output.contains("PF321A_NATIVE_RW_NX_READBACK_OK") && output.contains("PF321A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF321A_HOST_X18_UNCHANGED") && output.contains("PF321A_RETURN_TO_PE") && output.contains("PF321A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=6 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=7 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=8 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=9 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=10 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=11 status=00000000") && output.contains("PF321A_NATIVE_PROTECT_STATUS index=12 status=00000000") && output.contains("PF321A_SECTION_LEDGER_OK index=1 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=2 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=3 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=4 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=5 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=6 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=7 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=8 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=9 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=10 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=11 old=") && output.contains("PF321A_SECTION_LEDGER_OK index=12 old=") && output.contains("PF321A_ALL_SECTIONS_WRITABLE_OK total=12") && output.contains("PF321A_FIXED_PROTECT_COMPLETE_OK additional=7 total=12");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF322A_RELOCATION_SNAPSHOT_OK") && output.contains("PF322A_NATIVE_DIR64_READBACK_OK") && output.contains("PF322A_NATIVE_RESTORE_SERVICE_MATCH_OK") && output.contains("PF322A_RESTORE_REQUEST") && output.contains("PF322A_OWNED_RESTORE_RANGE_OK") && output.contains("PF322A_ORIGINAL_PROTECTION_READBACK_OK") && output.contains("PF322A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF322A_HOST_X18_UNCHANGED") && output.contains("PF322A_RETURN_TO_PE") && output.contains("PF322A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=1 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=2 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=3 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=4 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=5 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=6 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=7 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=8 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=9 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=10 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=11 status=00000000") && output.contains("PF322A_NATIVE_RESTORE_STATUS index=12 status=00000000") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=1\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=2\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=3\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=4\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=5\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=6\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=7\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=8\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=9\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=10\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=11\n") && output.contains("PF322A_FINAL_PROTECTION_LEDGER_OK index=12\n") && output.contains("PF322A_FIXED_RELOCATION_RESTORE_OK total=12");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF323A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF323A_OPEN_REQUEST") && output.contains("PF323A_OPEN_PATH") && output.contains("PF323A_EXACT_KERNELBASE_READONLY_PATH_OK") && output.contains("PF323A_NATIVE_OPEN_STATUS=00000000") && output.contains("PF323A_PINNED_FILE_SIZE_OK bytes=4456448") && output.contains("PF323A_GUEST_HANDLE_AND_IO_READBACK_OK") && output.contains("PF323A_HOST_X18_UNCHANGED") && output.contains("PF323A_RETURN_TO_PE") && output.contains("PF323A_LIVE_KERNELBASE_HANDLE_OK") && output.contains("PF323A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF323A_FIXED_KERNELBASE_OPEN_RETURN_OK");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF324A_NATIVE_FSCTL_SERVICE_MATCH_OK") && output.contains("PF324A_NATIVE_FSCTL_STATUS=00000000") && output.contains("PF324A_NATIVE_OBJECT_ID_MATCH_OK") && output.contains("PF324A_GUEST_OBJECT_ID_AND_IO_READBACK_OK") && output.contains("PF324A_NATIVE_SECTION_SERVICE_MATCH_OK") && output.contains("PF324A_NATIVE_SECTION_STATUS=00000000") && output.contains("PF324A_NATIVE_ARM64_DLL_METADATA_OK") && output.contains("PF324A_GUEST_SECTION_HANDLE_READBACK_OK") && output.contains("PF324A_NATIVE_QUERY_SERVICE_MATCH_OK") && output.contains("PF324A_NATIVE_QUERY_STATUS=00000000") && output.contains("PF324A_GUEST_IMAGE_READBACK_OK") && output.contains("PF324A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF324A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF324A_CLOSED_FILE_READBACK_OK") && output.contains("PF324A_SECTION_SURVIVES_FILE_CLOSE_OK") && output.contains("PF324A_NATIVE_MAP_SERVICE_MATCH_OK") && output.contains("PF324A_NATIVE_MAP_STATUS") && output.contains("PF324A_MAPPED_PE_HEADERS_OK") && output.contains("PF324A_MAPPED_ENTRY_RX_OK") && output.contains("PF324A_GUEST_MAP_OUTPUT_READBACK_OK") && output.contains("PF324A_HOST_X18_UNCHANGED") && output.contains("PF324A_RETURN_TO_PE") && output.contains("PF324A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF324A_FIXED_KERNELBASE_MAP_BATCH_OK") && (output.contains("PF324A_NATIVE_MAP_STATUS=00000000") || output.contains("PF324A_NATIVE_MAP_STATUS=40000003"));
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF325A_NATIVE_COMPARE_SERVICE_MATCH_OK") && output.contains("PF325A_VERIFIED_IMAGE_PAIR_OK") && output.contains("PF325A_NATIVE_SELF_STATUS") && output.contains("PF325A_NATIVE_COMPARE_STATUS") && output.contains("PF325A_NATIVE_PROTECT_SERVICE_MATCH_OK") && output.contains("PF325A_OWNED_SECTION_OK") && output.contains("PF325A_NATIVE_PROTECT_STATUS=00000000") && output.contains("PF325A_NATIVE_RW_NX_READBACK_OK") && output.contains("PF325A_WRITE_LEDGER_OK") && output.contains("PF325A_RELOCATION_SNAPSHOT_OK") && output.contains("PF325A_NATIVE_DIR64_READBACK_OK") && output.contains("PF325A_NATIVE_RESTORE_SERVICE_MATCH_OK") && output.contains("PF325A_NATIVE_RESTORE_STATUS") && output.contains("PF325A_ORIGINAL_PROTECTION_READBACK_OK") && output.contains("PF325A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF325A_HOST_X18_UNCHANGED") && output.contains("PF325A_RETURN_TO_PE") && output.contains("PF325A_FINAL_PROTECTION_LEDGER_OK") && output.contains("PF325A_FIXED_KERNELBASE_RELOCATION_RESTORE_OK") && output.contains("PF325A_NEXT_PE_BOUNDARY kind=1") && output.contains("PF325A_NATIVE_SELF_STATUS index=1 status=00000000") && output.contains("PF325A_NATIVE_COMPARE_STATUS index=1 status=c00000d4") && output.contains("PF325A_NATIVE_RESTORE_STATUS index=1 status=00000000");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF326A_NATIVE_IAT_PROTECT_SERVICE_MATCH_OK") && output.contains("PF326A_IAT_PROTECT_REQUEST") && output.contains("PF326A_IMPORT_DESCRIPTOR") && output.contains("PF326A_IAT_SNAPSHOT_OK") && output.contains("PF326A_NATIVE_PROTECT_STATUS") && output.contains("PF326A_NATIVE_IAT_READBACK_OK") && output.contains("PF326A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF326A_HOST_X18_UNCHANGED") && output.contains("PF326A_RETURN_TO_PE") && output.contains("PF326A_IAT_ORIGINAL_PROTECTION_OK") && output.contains("PF326A_FIXED_NATIVE_IAT_OK") && output.contains("PF326A_NEXT_PE_BOUNDARY") && output.contains("PF326A_NATIVE_PROTECT_STATUS stage=0 status=00000000") && output.contains("PF326A_NATIVE_PROTECT_STATUS stage=1 status=00000000") && output.contains("PF326A_NEXT_PE_BOUNDARY kind=1");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF327A_IAT_PAIR_OK") && output.contains("PF327A_NATIVE_FRONTIER kind=1") && output.contains("PF327A_BOUNDED_IAT_BATCH_OK");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF328A_NATIVE_CLOSE_SERVICE_MATCH_OK") && output.contains("PF328A_OWNED_SECTION_OK") && output.contains("PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK") && output.contains("PF328A_HOST_X18_UNCHANGED") && output.contains("PF328A_RETURN_TO_PE") && output.contains("PF328A_FIXED_SECTION_CLOSE_IAT_BATCH_OK") && output.contains("PF328A_NATIVE_CLOSE_STATUS=00000000") && output.contains("PF328A_POST_CLOSE_QUERY_STATUS=c0000008") && output.contains("PF328A_NATIVE_FRONTIER kind=1") && output.contains("PF328A_MAPPED_IMAGE_SURVIVES_CLOSE_OK module=kernelbase.dll");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF329A_FORWARD_HOP") && output.contains("PF329A_FORWARD_RESOLVED") && output.contains("PF329A_KNOWN_FORWARD_RESOLVED_OK slot=109") && output.contains("PF329A_FORWARD_IAT_READBACK_OK entries=798") && output.contains("PF329A_FIXED_FORWARD_BATCH_OK") && output.contains("PF327A_IAT_PAIR_OK pair=2 entries=798 total_entries=1225");
            if(mode.equals("wine-startup")) proof=proof && output.contains("PF331A_PERSISTENT_IAT_OK pair=1 entries=427") && output.contains("PF331A_PERSISTENT_IAT_OK pair=2 entries=798") && output.contains("PF331A_PERSISTENT_IAT_OK pair=3 entries=122") && output.contains("PF331A_ALL_IAT_READBACK_OK entries=1347") && output.contains("PF331A_NATIVE_OPEN_SERVICE_MATCH_OK") && output.contains("PF331A_OWNED_MANIFEST_LOOKUP_OK") && output.contains("PF331A_NATIVE_MISSING_HANDLE_NULL_OK") && output.contains("PF331A_NATIVE_IO_STATUS_MATCH_OK") && output.contains("PF331A_REAL_MISSING_MANIFEST_STATUS_OK") && output.contains("PF331A_GUEST_OUTPUT_READBACK_OK") && output.contains("PF331A_HOST_X18_UNCHANGED") && output.contains("PF331A_RETURN_TO_PE") && output.contains("PF331A_NATIVE_FRONTIER kind=1") && output.contains("PF331A_FIXED_ACTCTX_LOOKUP_BATCH_OK");
            if(mode.equals("wine-startup")) {
                for(String required:PF_LOCALE_REQUIRED) proof=proof && output.contains(required);
                for(String required:endProofs) proof=proof && output.contains(required);
                if(shellMap) proof=proof && !output.contains("PF334A_SECTION_RELEASED_BEFORE_MAP_OK") &&
                        !output.contains("PF335A_FAILED") && !output.contains("PF335A_RELOCATION_MISMATCH") && !output.contains("PF335B_FIXUP_MISMATCH");
                else proof=proof && !output.contains("PF335A_") && !output.contains("PF335B_");
            }
            boolean ok=done && process.exitValue()==0 && output.contains(marker) && proof;
            if(!ok) {
                append("PF327A_CASE_ERROR mode="+mode+" exit="+(done?process.exitValue():-1)+" proof="+proof+" marker="+output.contains(marker));
                if(mode.equals("wine-map")) pf327aMissingMap(output);
                if(mode.equals("wine-startup")) pf327aMissingStartup(output,endProofs);
            }
            return ok;
        } finally {
            if(process!=null && process.isAlive()) process.destroyForcibly();
            log.delete();
        }
    }
}
EOF
cat > "$root/app/src/androidTest/java/org/playforge/research/bionic266b/HandoffTest.java" <<'EOF'
package org.playforge.research.bionic266b;
import android.content.Context;
import android.os.Build;
import android.util.Log;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.File;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class HandoffTest {
    private static final String TAG="PF266B";
    private static String run(Context context, int expected, String... args) throws Exception {
        File log=File.createTempFile("pf266b-", ".log", context.getCacheDir());
        Process process=null;
        try {
            ProcessBuilder builder=new ProcessBuilder(args).directory(context.getCacheDir())
                .redirectErrorStream(true).redirectOutput(log);
            builder.environment().clear();
            builder.environment().put("PATH","/system/bin");
            process=builder.start();
            process.getOutputStream().close();
            assertTrue("Fixed test timed out",process.waitFor(15,TimeUnit.SECONDS));
            assertTrue("Diagnostic output too large",log.length()<=65536);
            String output=new String(Files.readAllBytes(log.toPath()),StandardCharsets.UTF_8);
            Log.i(TAG,output);
            Log.i(TAG,"PF266B_EXIT="+process.exitValue()+" EXPECTED="+expected);
            assertEquals(output,expected,process.exitValue());
            return output;
        } finally {
            if(process!=null && process.isAlive()) process.destroyForcibly();
            log.delete();
        }
    }
    @Test public void fixedBionicHandoff() throws Exception {
        Context context=InstrumentationRegistry.getInstrumentation().getTargetContext();
        assertEquals("org.playforge.research.bionic266b.pf335b",context.getPackageName());
        assertTrue(android.os.Process.is64Bit());
        assertEquals("aarch64",android.system.Os.uname().machine);
        assertTrue(Arrays.asList(Build.SUPPORTED_64_BIT_ABIS).contains("arm64-v8a"));
        File lib=new File(context.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
        File fixture=new File(lib,"libpf266b_fixture.so");
        File pre=new File(lib,"libpf266b_preloader.so");
        assertTrue(fixture.isFile() && pre.isFile());
        assertEquals(lib,fixture.getCanonicalFile().getParentFile());
        assertEquals(lib,pre.getCanonicalFile().getParentFile());
        String baseline=run(context,42,fixture.getAbsolutePath(),"direct");
        assertTrue(baseline.contains("PF266A_AUXV_BASIC_OK"));
        assertTrue(baseline.contains("PF266A_BIONIC_DIRECT_OK"));
        Log.i(TAG,"PF266B_DIRECT_OK");
        String handoff=run(context,43,pre.getAbsolutePath(),fixture.getAbsolutePath(),"handoff");
        assertTrue(handoff.contains("PF266A_AUXV_BASIC_OK"));
        assertTrue(handoff.contains("PF266A_BIONIC_HANDOFF_OK"));
        Log.i(TAG,"PF266B_BIONIC_HANDOFF_TEST_OK");
    }
}
EOF
sed -i "s/PF267A_PINNED_SHA/$(sha256sum "$candidate" | cut -d" " -f1)/" "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java"
sed -i "s/PF268A_LOADER_PINNED_SHA/$(sha256sum "$loader" | cut -d" " -f1)/" "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java"
sed -i "s/PF269B_SERVER_PIN/$(sha256sum "$server" | cut -d" " -f1)/;s/PF269B_NLS_PIN/$(sha256sum "$RUNNER_TEMP/server269b/l_intl.nls" | cut -d" " -f1)/" "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java"
sed -i "s/PF272A_MANIFEST_PIN/$(sha256sum "$root/app/src/main/assets/core272a/manifest.tsv" | cut -d" " -f1)/" "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java"
sed -i "s/PF273A_NTDLL_PIN/$(sha256sum "$RUNNER_TEMP/map273a/libpf273a_ntdll.so" | cut -d" " -f1)/;s/PF273A_WINE_PIN/$(sha256sum "$RUNNER_TEMP/map273a/libpf273a_wine.so" | cut -d" " -f1)/" "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java"
cd "$root"
gradle --no-daemon --stacktrace :app:assembleDebug :app:assembleDebugAndroidTest > "$out/gradle.log" 2>&1 || { tail -100 "$out/gradle.log"; exit 1; }
cp app/build/outputs/apk/debug/app-debug.apk "$out/isolated-app.apk"
cp app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk "$out/isolated-test.apk"
python3 - "$root" "$out" <<'PY'
import hashlib,pathlib,sys,zipfile
root,out=map(pathlib.Path,sys.argv[1:])
with zipfile.ZipFile(out/"isolated-app.apk") as z:
    for name in ("libpf266b_fixture.so","libpf266b_preloader.so","libpf266c_supervisor.so","libpf267a_probe.so","libplayforge_ntdll260.so","libplayforge_wine260.so","libplayforge_native_wineserver.so","libpf273a_ntdll.so","libpf273a_wine.so"):
        raw=(root/"app/src/main/jniLibs/arm64-v8a"/name).read_bytes()
        assert z.namelist().count("lib/arm64-v8a/"+name)==1
        assert z.read("lib/arm64-v8a/"+name)==raw,name
    assert hashlib.sha256(z.read("assets/core272a/aarch64-windows/shell32.dll")).hexdigest()=="fa500d0e9acc9f41845d73d9c8da5ea32a32ea15e6cdb9420ce6f411f4982da0"
    assert len(z.read("assets/core272a/manifest.tsv").splitlines())==15
    assert z.read("assets/nls/l_intl.nls")== (root/"app/src/main/assets/nls/l_intl.nls").read_bytes()
    for p in (root/"app/src/main/assets/core272a").rglob("*"):
        if p.is_file(): assert z.read("assets/core272a/"+p.relative_to(root/"app/src/main/assets/core272a").as_posix())==p.read_bytes()
    dex=b"".join(z.read(n) for n in z.namelist() if n.endswith(".dex"))
    assert b"PF334A_FIXED_SHELL32_METADATA_OK" in dex and b"shell32-before-map" in dex
    assert b"PF335A_FIXED_SHELL32_MAP_RESTORE_OK" in dex and b"shell32-relocated-next-boundary" in dex
    assert b"PF335B_DISK_TO_SERVER_TO_VIEW_OK entries=2140" in dex and b"PF335B_DYNAMIC_BASE_VERIFIED" in dex
    assert b"PF335A_SHELL32_MAP" in dex and b"SHELL32_MAP_RESTORE" in dex
print("PF334A_APK_IMPORT_BYTES_AND_PROOFS_OK")
print("PF266B_EXACT_NATIVE_BYTES_OK")
PY
tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -Vr | head -1)
for apk in "$out/"*.apk; do
  "$tools/zipalign" -c 4 "$apk"
  "$tools/apksigner" verify --verbose --print-certs "$apk" > "$apk.signing.txt"
  "$tools/aapt" dump badging "$apk" > "$apk.badging.txt"
done
grep -q "package: name='org.playforge.research.bionic266b.pf335b'" "$out/isolated-app.apk.badging.txt"
grep -q "targetPackage='org.playforge.research.bionic266b.pf335b'" "$out/isolated-test.apk.badging.txt" || "$tools/aapt" dump xmltree "$out/isolated-test.apk" AndroidManifest.xml | grep -F 'org.playforge.research.bionic266b.pf335b'
python3 - "$out" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1])
a,b=[(p/n).read_text() for n in ("isolated-app.apk.signing.txt","isolated-test.apk.signing.txt")]
def cert(s): return re.search(r"certificate SHA-256 digest: ([0-9a-f]+)",s).group(1)
assert cert(a)==cert(b)
print("PF266B_TEST_SIGNING_MATCH_OK")
PY
cp -a "$root/app/src" "$out/source"
cp "$root/"{settings.gradle,build.gradle,gradle.properties} "$out/"
cp "$root/app/build.gradle" "$out/app-build.gradle"
printf '%s\n' 'Manual isolated ARM64 diagnostic: retain 316A and previous proofs; compare only verified image mappings using the real NtAreMappedFilesTheSame status, permit at most four additional comparisons, then complete all twelve verified kernel32 section protection requests and recheck the original protection ledger; snapshot checked DIR64 relocations, verify original PE loader relocation readback, restore twelve original protections, validate kernelbase open, object identity, image section, query, file close and mapped PE headers/entry; continue kernelbase comparisons, bounded writable section pass, independent DIR64 readback and original protection restoration; verify first native kernelbase-to-ntdll IAT descriptor and up to 32 direct import pairs across pinned modules, preserve independent export readback and protection restoration, collect independent case outcomes and missing proof markers; close only owned image section handles, validate mapped image survival, continue bounded IAT checks including independent forwarder name and ordinal resolution in the three pinned images, verify all three linked IATs again after section closes; permit only bounded read-only lookup of absent associated manifests, return genuine native status and verify null failure handle and matching IO status, then validate the pinned read-only locale.nls mapping, the unchanged size slot, PE locale cache and native default user locale. Verify three fixed NtGetNlsSectionPtr views, their PEB pointers and the initialized ANSI, OEM and case tables. Open only the pinned private shell32.dll import for reading, verify its native file ID and ARM64 image section, close the file and release the section before mapping. After those 13 tests pass, repeat startup in a fresh prefix to map exactly this shell32 image, verify the Wine-assigned image base with a read-only section query, check all 2140 original, intermediate and final DIR64 values, restore 12 original section protections and close the section. Stop before dispatching the next service. No DLL entry call, WineBoot or normal CMD execution. Android result untested. Separate package; disposable test key; not an update of earlier research packages.' > "$out/SCOPE.txt"
(cd "$out"; sha256sum *.apk *.txt > SHA256SUMS)
echo PF266C_MANUAL_PACKAGE_BUILT
echo PF266C_ANDROID_RUNTIME_NOT_TESTED
