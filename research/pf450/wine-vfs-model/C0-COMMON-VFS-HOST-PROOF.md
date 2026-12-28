# PF450 C0 common VFS single authoritative provider host-only PASS

Source checkpoint f63564bc02f1340a01e3cbfd52c67d7c35ef13fc, workflow 4a892e1e387e3069ccba348a27a621aa136802eb. Actual success https://github.com/sameerwade99-beep/PlayForge-Runtimes/actions/runs/52403710930/job/162098355928.

Original exact retained artifacts fetched directly from authorized GitHub public repositories using normal read-only job token; candidate PF403 run51856387020 artifact17876306695 SHA daac51f76ae2ff4d9493ca2b6afd3560b5d87a94d31637d5949dfa536c653852, PF444 run52173931390 artifact18001508407 SHA 5e4f1ebad4bd2dc6b12f4acf25cb29eb81126cb6a2d3ba8c9aab8cf69ca180a1 (inner exact CPU ZIP SHA004f0ad6471380ab7d88cea4b01889866c4ab9fb8850e51381f78b63dcb38a8a), recovered authenticated closure run52382126104 artifact18084504619 SHA8bb7212423459ae19666e50dc7ccfa4079cb9fded1f4d5e73e5955b3b874b17a. Exact existing source exporter/model hashes verified. Reconstructed deterministic 315-row catalogue SHA3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5 and 235182484-byte pack SHA752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896. Same retained public Ed25519 key SHA80c61b20fd85bcef44d126cc48609a0de4c820e19dce8adddacf0ea0c887dcae, signature SHA3371d41009d9e4158d0ea893d708613bb3d085864d1b404f1abad8aacb49e663 and expected transcript SHA9825ac2da66deaf99d03e32db199058e10a22a57facc52c2e860e12fb7e9a869. All hash checks and actual native signature/catalogue verification passed. No private key saved/uploaded, no archive uploaded.

Source SHA:
- c0_section_provider.h 24dd670cd46ec318b7806ce6212980723f0097eb3bd9a5902ca9077580d62d53
- c0_section_provider.c adc79a560c114226b961b439664ffbdfdd244273ec48cfd3c18f0e834cc29dc0
- pfw_native.c 52fab045ab55f9cc54921d53be5ffef7f6304b232f3e2c6021ecb4f4dec76722
- pfw_c0_host_unified.h 6b543c06b7e8e802085bf249e218d5a3b6a6c74fa07602214534382b640c2ac0
- pfw_c0_host_unified.inc 4bb60e6af81158bbdeadd3891c5722e854ac56fc9d7798c02592f5cebc2faf11
- pfw_c0_host_unified_test.c ccaf9eec518cf75efe552e66ab1fe294cbef71dedcca990374a57dacbc0c07e4

Compile strict local new core/test success. Unchanged V6 direct regression compiled with opt-in macro but normal constructor/no provider and exact retained fixture; six positive gates (pipe/writev, stream half-close, epoll/deferred, lock, wait deadline, listener) plus final V6 PASS. Only existing test unused helper warning suppressed; core separately compiled strict. No local provider attempt.

Actual hosted new dedicated private noexec/nosuid/nodev 4MiB tmpfs normal runner UID1001 mode0700. Both D0=4096 and D1=1327104 kernel inert mmap RX errno1, mprotect RX errno13, maps NX. Exact same V6 namespace metadata and provider-backed data authority, early zero-grow/truncate, source probe virtual EACCES, unlink/mapping/last close lifetime, no COW page duplication (dirty=0), alias data and retired zero, wrong role/generation/offset/lease and guest X rejects; reserved family mkdir/rename/foreign-role creation/unlink rejected, generic dup/transfer/bulk/status/lock and foreign token rejected. Observed exact outputs:
- PF450_C0_COMMON_VFS_SINGLE_AUTHORITY_ALIAS_NO_COW_ALT_PATHS_CLOSED_OK
- PF450_C0_COMMON_VFS_PEER_DEATH_REVOKED_PROVIDER_WIPED_FDS_RESTORED_OK
- PF450_C0_COMMON_VFS_HOST_ONLY_NO_GUEST_NO_WINE_NO_ENGINE
- PF450_C0_PRIVATE_MOUNT_NOT_PRESENT

Scope: trusted in-process fixed-host C0 mapping/probe API only. V6 ordinary frame authentication unchanged; no guest map opcode, no native FD or host pointer on wire, no host path resolution. The native lease includes host pointer solely for trusted host fixture. Generic handle lookup excludes C0-tagged node capabilities and reserved path resolution requires exact scoped server creator/unlink. This is an opt-in compile macro and trusted constructor. Generic close of C0 session intentionally forbidden; trusted finish reports cleanup only and is required after exact worker reaping; peer_close revokes VFS and does not destroy provider before caller finishes. Actual cross-process worker aliases already separately proven in C0-TYPED-BROKER-HOST-PROOF.md, not yet integrated with this common VFS admission in one worker protocol. No production or device change; no actual QEMU, Wine handshake/PE/FPS. Unsupported ordinary read/write/lseek/dup/etc on C0 handles intentionally deny until exact traced source need, not full Linux semantics.

Next pre-engine gate is actual fixed worker map admission bound to common VFS token and generation, authenticated trusted role lifecycle/cleanup (no guest pointer forwarding), plus signed exact ELF/interpreter loading and checked target ABI/real wrapper-to-preloader role replacement. The genuine Wine930 init_first_thread observer must see actual request/reply; current synthetic proof does not mean Wine startup.
