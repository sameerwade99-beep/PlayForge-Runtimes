#!/usr/bin/env bash
set -euo pipefail
root="$RUNNER_TEMP/266b-project"
out="$RUNNER_TEMP/266b-report"
mkdir -p "$root/app/src/main/jniLibs/arm64-v8a" "$root/app/src/main/java/org/playforge/research/bionic266b" "$root/app/src/androidTest/java/org/playforge/research/bionic266b" "$out"
(cd "$RUNNER_TEMP/fixture266a"; sha256sum --strict -c SHA256SUMS)
pre="$RUNNER_TEMP/preloader266b/preloader-static-pie.unexecuted"
echo "072d5b1700926cee9726831cdf94132f45952472adf0c2bd259b3d2072bf67cc  $pre" | sha256sum -c -
test "$(stat -c %s "$pre")" = 39368
cp "$RUNNER_TEMP/fixture266a/fixture.inert" "$root/app/src/main/jniLibs/arm64-v8a/libpf266b_fixture.so"
cp "$pre" "$root/app/src/main/jniLibs/arm64-v8a/libpf266b_preloader.so"
cat > "$root/settings.gradle" <<'EOF'
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }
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
        versionCode 1
        versionName '266B-research'
        testInstrumentationRunner 'androidx.test.runner.AndroidJUnitRunner'
        ndk { abiFilters 'arm64-v8a' }
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += ['**/libpf266b_fixture.so','**/libpf266b_preloader.so']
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
  <application android:label="PlayForge Bionic Research 266B" android:allowBackup="false" android:extractNativeLibs="true">
    <activity android:name=".ResearchActivity" android:exported="false" />
  </application>
</manifest>
EOF
cat > "$root/app/src/main/java/org/playforge/research/bionic266b/ResearchActivity.java" <<'EOF'
package org.playforge.research.bionic266b;
public final class ResearchActivity extends android.app.Activity {
    @Override public void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        android.widget.TextView text = new android.widget.TextView(this);
        text.setText("Isolated Android ARM64 research fixture. No automatic execution.");
        setContentView(text);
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
    for name in ("libpf266b_fixture.so","libpf266b_preloader.so"):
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
printf '%s\n' 'Isolated research app and instrumentation APK only, for an authorized ARM64 Android test environment. No deployment, no PlayForge update, no WineBoot or PE execution, no policy change. Android handoff result remains untested.' > "$out/SCOPE.txt"
(cd "$out"; sha256sum *.apk *.txt > SHA256SUMS)
echo PF266B_INSTRUMENTATION_PACKAGE_BUILT
echo PF266B_ANDROID_RUNTIME_NOT_TESTED
