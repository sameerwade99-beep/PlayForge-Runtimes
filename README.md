# PlayForge Runtimes

Public, versioned runtime packages consumed by the PlayForge Android app.

## Packages

- **Box64 (Android ARM64)**: experimental native build for `arm64-v8a`.
- Future packages may include Wine and supporting runtime components.

## Verification

Every published package includes a SHA-256 digest in its GitHub Release asset metadata and a package manifest. The app must verify the digest before extracting any executable.

## Important

The current Box64 package is experimental. A successful build or installation does not prove execution compatibility on Android. It does not include a Linux root filesystem, Wine, graphics drivers, or game dependencies.

Upstream Box64: https://github.com/ptitSeb/box64
