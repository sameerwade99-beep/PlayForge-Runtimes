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
ndk=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -Vr | head -1)
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang" -std=c11 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,noexecstack,-z,max-page-size=16384 .github/fixtures/handoff-supervisor-266c.c -o "$root/app/src/main/jniLibs/arm64-v8a/libpf266c_supervisor.so"
cp .github/fixtures/handoff-supervisor-266c.c "$out/"
cat > "$root/settings.gradle" <<'EOF'
pluginManagement { repositories { google(); maven { url = uri('https://repo1.maven.org/maven2/') }; gradlePluginPortal() } }
dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); maven { url = uri('https://repo1.maven.org/maven2/') } } }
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
        applicationId 'org.playforge.research.bionic266b'
        minSdk 31
        targetSdk 35
        versionCode 4
        versionName '266E-research'
        testInstrumentationRunner 'androidx.test.runner.AndroidJUnitRunner'
        ndk { abiFilters 'arm64-v8a' }
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += ['**/libpf266b_fixture.so','**/libpf266b_preloader.so','**/libpf266c_supervisor.so']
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
  <application android:label="PlayForge Research 266E" android:theme="@android:style/Theme.Material.Light.NoActionBar" android:allowBackup="false" android:extractNativeLibs="true">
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
        start.setText("Run fixed Android handoff test");
        Button copy=new Button(this);
        copy.setText("Copy report");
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
        heading.setText("PlayForge Research 266E");
        heading.setTextSize(22);
        heading.setTextColor(0xff172033);
        heading.setPadding(0,0,0,margin);
        view.addView(heading,new LinearLayout.LayoutParams(-1,-2));
        report.setTextColor(0xff172033);
        view.addView(scroll,new LinearLayout.LayoutParams(-1,0,1f));
        view.addView(start,startParams);
        view.addView(copy,copyParams);
        setContentView(view);
        view.requestApplyInsets();
        report.setText("Manual research test only. No WineBoot, ntdll or PE execution.");
        copy.setOnClickListener(v->{
            android.content.ClipboardManager clipboard=(android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("266C report",report.getText()));
        });
        start.setOnClickListener(v->{
            start.setEnabled(false);
            history.setLength(0);
            new Thread(()->{
                try { runTests(); }
                catch(Exception e) { append("PF266C_ERROR="+e); }
                finally {
                    append("PF266C_NTDLL=NOT_RUN");
                    append("PF266C_PE_MAPPING=NOT_RUN");
                    append("PF266C_PE_ENTRY=NOT_RUN");
                    append("PF266C_WINEBOOT_NOT_AUTHORIZED");
                    runOnUiThread(()->start.setEnabled(true));
                }
            }).start();
        });
    }
    private void runTests() throws Exception {
        append("PF266C_START Android="+android.os.Build.VERSION.SDK_INT);
        if(!android.os.Process.is64Bit() || !"aarch64".equals(android.system.Os.uname().machine))
            throw new IOException("Native ARM64 Android required");
        File lib=new File(getApplicationInfo().nativeLibraryDir).getCanonicalFile();
        String[] names={"libpf266b_fixture.so","libpf266b_preloader.so","libpf266c_supervisor.so"};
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
            append("PF266C_FILE "+name+" SHA256="+hex);
        }
        File supervisor=new File(lib,names[2]);
        append("PF266C_STAGE=BASELINE");
        if(!runFixed(supervisor,"direct","PF266A_BIONIC_DIRECT_OK")) { append("PF266C_STOP=BASELINE"); return; }
        append("PF266C_STAGE=PRELOADER_HANDOFF");
        if(!runFixed(supervisor,"handoff","PF266A_BIONIC_HANDOFF_OK")) { append("PF266C_STOP=PRELOADER_HANDOFF"); return; }
        append("PF266C_FIXED_NATIVE_HANDOFF_OK");
    }
    private boolean runFixed(File executable,String mode,String marker) throws Exception {
        File log=File.createTempFile("pf266c-", ".log",getCacheDir());
        Process process=null;
        try {
            ProcessBuilder b=new ProcessBuilder(executable.getAbsolutePath(),mode);
            b.directory(getCacheDir()).redirectErrorStream(true).redirectOutput(log);
            b.environment().clear();
            b.environment().put("PATH","/system/bin");
            process=b.start();
            process.getOutputStream().close();
            boolean done=process.waitFor(20,TimeUnit.SECONDS);
            if(!done) process.destroyForcibly();
            if(log.length()>65536) throw new IOException("Report too large");
            String output=new String(Files.readAllBytes(log.toPath()),StandardCharsets.UTF_8);
            append(output.trim());
            append("PF266C_SUPERVISOR_EXIT="+(done?process.exitValue():-1));
            return done && process.exitValue()==0 && output.contains(marker) && output.contains("PF266A_AUXV_BASIC_OK");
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
        assertEquals("org.playforge.research.bionic266b",context.getPackageName());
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
cd "$root"
gradle --no-daemon --stacktrace :app:assembleDebug :app:assembleDebugAndroidTest > "$out/gradle.log" 2>&1 || { tail -100 "$out/gradle.log"; exit 1; }
cp app/build/outputs/apk/debug/app-debug.apk "$out/isolated-app.apk"
cp app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk "$out/isolated-test.apk"
python3 - "$root" "$out" <<'PY'
import hashlib,pathlib,sys,zipfile
root,out=map(pathlib.Path,sys.argv[1:])
with zipfile.ZipFile(out/"isolated-app.apk") as z:
    for name in ("libpf266b_fixture.so","libpf266b_preloader.so","libpf266c_supervisor.so"):
        raw=(root/"app/src/main/jniLibs/arm64-v8a"/name).read_bytes()
        assert z.namelist().count("lib/arm64-v8a/"+name)==1
        assert z.read("lib/arm64-v8a/"+name)==raw,name
print("PF266B_EXACT_NATIVE_BYTES_OK")
PY
tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -Vr | head -1)
for apk in "$out/"*.apk; do
  "$tools/apksigner" verify --print-certs "$apk" > "$apk.signing.txt"
  "$tools/aapt" dump badging "$apk" > "$apk.badging.txt"
done
grep -q "package: name='org.playforge.research.bionic266b'" "$out/isolated-app.apk.badging.txt"
grep -q "targetPackage='org.playforge.research.bionic266b'" "$out/isolated-test.apk.badging.txt" || "$tools/aapt" dump xmltree "$out/isolated-test.apk" AndroidManifest.xml | grep -F 'org.playforge.research.bionic266b'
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
printf '%s\n' 'Manual isolated ARM64 native handoff diagnostic with child wait status; no PlayForge update, ntdll, WineBoot or PE execution, no policy change. Android result remains untested.' > "$out/SCOPE.txt"
(cd "$out"; sha256sum *.apk *.txt > SHA256SUMS)
echo PF266C_MANUAL_PACKAGE_BUILT
echo PF266C_ANDROID_RUNTIME_NOT_TESTED
