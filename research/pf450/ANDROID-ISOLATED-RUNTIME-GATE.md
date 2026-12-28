# PF450 standalone Android runtime gate (source review only)

Status: **not implemented, not approved for packaging, not Android-executed**. PF448 and production keys/resources remain untouched. Candidate run 52211764699 and retained artifact 18017260995 are ARM64 PIE build/static proof, not device proof. Candidate SHA256 ff184cc1557a67bcc1412b6817aae31a96605e8859ceab41abef46df7541b068.

## Supported baseline, not OEM guarantee

- Android public manifest service documentation says isolatedProcess uses a process with no permissions of its own. A standalone test package must target 36, have no INTERNET, storage, or other privileged permissions, and declare a nonexported, bound-only isolated service; no provider, receiver or arbitrary IPC entry.
- AOSP policy main private/app.te allows appdomain to read/execute installed APK binaries in apk_data_file; public/global_macros includes execute_no_trans in x_file_perms. Package-installed ARM64 ELF execution is thus a credible baseline, not a promise for the OnePlus OEM policy or native library extraction.
- AOSP private/isolated_app_all.te allows read/map of already-open app data FDs received through Binder while explicitly forbidding direct opening of app data and creating non-UNIX sockets. Do not transport a network socket, directory FD, app database or mutable game file. Use Binder for two precisely scoped, read-only synthetic file capabilities, plus bounded control/result pipes only when permitted. Refused access is a genuine terminal result.

Primary sources:
https://developer.android.com/guide/topics/manifest/service-element
https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/app.te
https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/public/global_macros
https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/isolated_app_all.te
https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/isolated_app.te

## Mandatory source blocker before any APK

QEMU 11.1.4 linux-user/main.c opens exec_path unless a kernel-provided AT_EXECFD mode is present, then resolves realpath unconditionally. QEMU's documented CLI does not supply an app-passed descriptor loader. Do **not** forge AT_EXECFD, use proc self FD pathname reopening, or attempt binfmt registration. AOSP explicitly permits using the received already-open file itself, not re-opening a denied object. The original same-source host synthetic guest also opens fixture.bin by path. Accordingly the exact current candidate cannot be claimed ready for this Android path.

A small research-only explicit input path is proposed, not implemented: dedicated fixed descriptor invocation of loader_exec with a fixed logical guest label; no path reopening, no configurable input paths, no arbitrary command line or executable selection. Upstream linuxload.c already consumes a real descriptor via loader_exec/prepare_binprm and uses pread/target_mmap on it. Preserve all guest permission and image validation behavior and normal QEMU semantics outside this narrowly scoped standalone diagnostic. Note prepare_binprm requires regular file with guest execute mode; retain that check, disallow setuid/setgid and reject inputs not matching reviewed fixture hash/size/type. Host never executes x86 bytes natively. The fixture is data handed over through the approved Binder FD capability, not executable host code. Do not provide a fallback if the descriptor/guest mode contract cannot be validly represented using supported APIs.

The original synthetic guest's open-by-path must similarly be replaced by a fixed read-only descriptor-input variant; host must validate identical RX(42), SMC(43), NX trap and unchanged backing bytes. This is a new fixture variant requiring a new pinned hash and actual host proof; do not repurpose old host timings or claim the old fixed guest byte-identical. Consult:
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/main.c
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/linuxload.c
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/mmap.c

## One consolidated standalone diagnostic if all source gates clear

- Separate Android package, SDK36, test-only signer; original PlayForge APK and signer not involved. App package includes real ARM64 PIE under nativeLibraryDir from reviewed exact candidate (or new hash after FD loader review); verify identity before launch. No engine downloaded at runtime.
- Bound, nonexported isolated service validates caller via actual Binder UID and one-use session; parent bound only while foreground. Do not use normal app identity to run guest. Service checks separate actual UID and restricted access. Open no parent private files directly and do not pass a directory capability. No network or unreviewed environment.
- Start native version-only fixed invocation from nativeLibraryDir, a bounded stdout/stderr result, exact QEMU version, zero exit, no leftover child. Require supported public APIs and observable launch; if Android denies it stop. It is not guest proof.
- Native launcher only if reviewed: fixed argv/environment, known descriptor layout and CLOEXEC for everything else, no shell/wrapper/LD_PRELOAD, no child inherited unrelated Binder/socket/game FD. Use a supported spawn strategy with unambiguous wait identity, bounded output, positive timeout/cancellation, exact wait/exit/EOF on every path. If a reliable descendant cleanup proof cannot be implemented, gate stops before guest. Do not trust unbind alone as child cleanup.
- Parent produces only two hash-pinned synthetic fixture files; open readonly, close writable handles before handoff, compare size, SHA and identity before/after, restrict metadata to reviewed synthetic input. Isolated endpoint confirms actual fd access direction/identity and that private-path direct access is denied; no permission changes after refusal. Any descriptor capability outside this allowlist is a fatal invariant.
- Positive fixed guest returns RX(42), then writes its private guest mapping and returns RX(43), waits for exact handshake so native launcher may verify mapping state. Negative fixed guest lacks X and must trap as genuine signal (not synthetic success). Backing bytes unchanged. Host mapping evidence: guest files nonexec, genuine translator JIT split RW and RX aliases, no individual W+X mapping; if /proc child maps is denied, require a reviewed bounded in-process classification instead of bypass, or block. Guest does not access real game/network data.
- Prove denied direct synthetic app-private sentinel access and denied socket creation; no secrets, no actual external connection. Report errno and markers, not private paths. Enforce caps/deadlines, one active run, user cancellation, stop on service disconnect/death, reaped child and no leaked FDs/descendants, private temp removed. No claim based on mere kill request and no auto-restart.
- Actual OnePlus SDK36 isolated UID and policy evidence is mandatory before pursuing any Wine process. Linux-user translates host syscalls; it is NOT a self-contained sandbox. Wine under same UID needs separate reviewed process tree, private prefix/socket design and no native exec escape, and is explicitly outside this diagnostic. No PF444/Windows/FPS performance claim.

No APK generation or publication until independent archive review and the FD/identity/lifecycle implementation have passed source/host review. No installation or user download without a subsequent verified need.
