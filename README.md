# PlayForge Runtimes

Public, versioned runtime packages consumed by the PlayForge Android app.

## Packages

- **Box64 (Android ARM64):** experimental native build for `arm64-v8a`.
- **Wine (Debian 12 x86_64):** experimental x86_64 Linux userspace containing Wine, intended to run through Box64 after Android-side launcher integration and device validation.

## Build workflows

- **Box64:** Actions → Build and publish Box64 runtime.
- **Wine rootfs:** Actions → Build Debian 12 Wine x86_64 runtime → Run workflow → select `bookworm`.

Each published package includes SHA-256 verification data and a manifest. The app must verify package digests before extracting runtime files.

## Verification boundaries

- Box64 has been executed successfully from PlayForge's Android native library directory on a OnePlus Pad 3.
- The Wine rootfs workflow smoke-tests Wine on an x86_64 GitHub Actions runner only.
- Wine execution through Box64 on Android, ARM64 Linux helper tools, PRoot integration, graphics translation, and Windows game compatibility remain unverified until tested on-device.

Upstream Box64: https://github.com/ptitSeb/box64  
Wine: https://www.winehq.org/
