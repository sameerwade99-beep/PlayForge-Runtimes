# PF450 signed installed asset architecture — fixed host research only

The sealed memfd producer route is closed. Actual OnePlus SDK36 normal-app probe stopped at fchmod(0400) with EACCES=13; cleanup verified. No skipped mode/seal check, no alternate memfd invocation and no policy change. This separate branch investigates another *source architecture*, not a workaround for the denied syscall.

## Android platform source contract (not yet implemented or tested)

Android's public AssetManager.openFd exposes an uncompressed packaged asset's descriptor and declared offset/length; AssetFileDescriptor identifies its byte slice. A signed installed APK is package-manager-owned code/data, not application-writable cache. AOSP permits appdomain installed APK data read/open, and Android Package Manager validates APK signatures.

- Use only a fixed hardcoded asset name from the nonexported isolated service's own AssetManager. Do not request app-private storage, network, external provider, user path, shell, root, policy modification, or permission. No ordinary parent-supplied arbitrary bytes or Binder guest capabilities. Package must store the fixed asset uncompressed; existing PF450 v1/probe assets are deflated and cannot be reused for openFd.
- Verify exact package name, targetSdk36, single expected current signer digest, no split/overlay substitution, framework ApplicationInfo.sourceDir, root/system-owned immutable installed file path, regular nonexecuting O_RDONLY descriptor, and fstat dev/inode/size/mode/uid matching the installed APK. Require known declared asset offset/length with checked arithmetic, exact pinned asset SHA, stable source identity before/after. If any API/ownership/identity/policy check fails, stop. Android signer/installed identity are actual device gates; host root-owned signed ZIP is only a model.
- Native trusted service reads only that fixed slice, closes the APK descriptor **before child spawn**, and sends only exact verified bounded bytes through a read-only pipe. QEMU child accepts only fixed phase flags and LC_ALL=C, exact pipes, exact asset length + EOF + hash and ELF metadata, closes the source pipe before loader/guest entry. The whole APK descriptor is never passed to the child or guest. No hidden alternate file source.
- New fixed freestanding guest embeds the same original 4096-byte synthetic fixture data within its signed ELF; guest maps anonymous data, copies known bytes, checks guest NX or RX42 then SMC43. The signed package backing remains unchanged. No arbitrary executable, Windows PE, Wine, external games, file picker, descriptor import or production integration.
- Cache loading uses private trusted bytes, not a writable/executable host file. QEMU upstream guest target_to_host_prot remains unchanged (guest X -> host READ, not host X). Fixed cache mmap uses private anonymous target map, bounded copy+zero fill, checked target_mprotect, checked stack guard/VDSO/BSS/sigtramp. Native TCG must use genuine split-WX JIT cache, no fallback to on-disk executable temp file. Actual Android JIT and 16KiB host page behavior remain separate gates.
- Preserve proven native fixed launcher, isolated UID/no permissions, parent-death signal, PIDFD identity, timeout/cancel/EOF/reap and private/network negative controls before Android execution. No new APK before independent host proof reviewed.

Primary sources:
https://developer.android.com/reference/android/content/res/AssetManager
https://developer.android.com/reference/android/content/res/AssetFileDescriptor
https://developer.android.com/tools/aapt2
https://source.android.com/docs/security/features/apksigning
https://android.googlesource.com/platform/system/sepolicy/+/main/private/app.te
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/linuxload.c
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/elfload.c
https://github.com/qemu/qemu/blob/v11.1.4/linux-user/mmap.c

## Host proof model

Host only: ordinary CI runner, root-owned read-only model ZIP with uncompressed asset, detached CMS signature verified against exact test certificate before opening, deliberately tampered signature rejected. This is *not* an Android APK or Android policy evidence; it models independently immutable source and exact slice. Reader tests wrong offset/length/overflow/inode/size, writable FD, O_PATH symlink, untrusted owner and altered hash. Positive child only receives validated bytes; regular source FD, missing/extra descriptor, wrong hash, truncation/extra bytes, arbitrary args and environment rejected. Observe paused child maps independently using native guest-base and fixed ELF PT_LOAD ranges plus guest anonymous fixture address: no guest X host mappings, no archive/source descriptors/mappings, split-WX JIT aliases, no W+X, actual NX signal, RX/SMC output and exact backing unchanged.

This cannot by itself supply immutable external game data. A SAF read-only file descriptor is not guaranteed immutable, and ASharedMemory protection does not establish the original full seal/O_RDONLY contract. Do not claim Wine/PF444/game performance or general game compatibility. Continue existing system QEMU performance tuning while this fixed research gate is reviewed.
