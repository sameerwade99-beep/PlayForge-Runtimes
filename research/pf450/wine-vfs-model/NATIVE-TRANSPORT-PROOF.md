# PF450 actual native host credentialed transport milestone

**Actual targeted host test PASS, no guest execution.** Same previously verified native catalogue/core, exact authenticated 315-row Wine11/PF444+glibc/fixture data catalogue and pack hashes unchanged. No QEMU engine build, no Wine, no Android APK, no device, no guest process forwarding or mmap/guest W+X.

Source: `native/pfw_host_transport.h`, `native/pfw_host_transport.c`, `native/pfw_host_transport_test.c` on `research-450-wine-vfs-model`. Trusted fixed host harness creates exactly two UNIX SOCK_SEQPACKET pairs and trusted coordination/cancel/release pipes. It uses posix_spawn with explicit fixed self-worker role/diagnostic arguments and only fixed descriptor duplication; the new worker executable has no inherited parent broker catalogue/pack VM. Workers are trusted native fixture programs, not guest processes. Both workers check exact own inherited FD inventory through their own /proc/self/fd; no other process path is read. The native core alone knows data objects; transport only sends bounded protocol bytes. No native host FD is exported to either peer. Supervisor owns exact pidfds and reaps on normal/failure/cancel/timeout.

## Actual kernel credential nuance and narrow fix
Linux SO_PASSCRED can autobind an initially unnamed connected socketpair endpoint on first send. A separate actual host check showed getpeername empty before first send and kernel-generated abstract NUL+five hex bytes after. Initial foreign-PID negative was stopped by a too-late unnamed check rather than credential gate. Corrected the lifecycle order: validate initial exact unnamed SOCK_SEQPACKET and SO_PASSCRED **before any spawn/send**, pin exact socket fstat dev/inode, then revalidate same descriptor, type and passcred, AF_UNIX and either original unnamed or exact Linux abstract autobind NUL+5 lowercase hex shape; no pathname or arbitrary connected socket adopted. Per-message kernel SCM_CREDENTIALS still must have exact expected child PID/UID/GID on fixed channel; a parent process sending on copied peer endpoint fails with code5 before any core dispatch. No security gate removed, no policy relaxation.

Strict fixed frame length/seq/op/version/reserved parser reused unchanged; transport bounds each packet, rejects short/oversize/truncation, exact response ID and type, one request at a time, no unsolicited SCM_RIGHTS. Receive with MSG_CMSG_CLOEXEC; close every complete installed descriptor before denial (kernel closes undisclosed excess on MSG_CTRUNC), verify EBADF after close; aggregate count only. Trusted UNIX channel peer PID authenticated per message, not SO_PEERCRED creator PID. Single-thread broker handles requests sequentially and deadline/cancel; any failure calls core fixed-session revocation.

## Verified final host test
Exact prior native catalogue data fixture, compiled only native VFS + transport harness, no emulator:
```
PF450_NATIVE_TRANSPORT positive code=0 authenticated=9,4 requests=9,4 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT malformed code=4 authenticated=1,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT truncated code=4 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT oversize code=7 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT replay code=4 authenticated=2,0 requests=1,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT ancillary code=6 authenticated=0,0 requests=0,0 unsolicited=1 closed=1 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT ancillary_truncated code=6 authenticated=0,0 requests=0,0 unsolicited=8 closed=8 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT foreign_credentials code=5 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT peer_loss code=1 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT cancel code=2 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_TRANSPORT timeout code=3 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_CREDENTIALED_TRANSPORT_TYPED_OFFSET_NEGATIVES_CANCEL_PIDFD_CLEANUP_OK_NO_GUEST_EXEC
```
Exit0. Positive two trusted workers shared typed prefix open description: A COW writes fixed bytes, reads first two, issues destination-bound ticket; B reads next five at shared offset, writes one byte, A observes alias and shared offset next byte; exact requests9+4 and credentialed responses; no real FD exposure. All 11 tested branches two exact pidfds reaped, parent own FD count restored; ancillary truncate actually 8 delivered/8 closed, kernel undisclosed excess not counted. Foreign negative isolated trusted parent copies endpoint solely to test kernel identity and receives rejection. Test timeout case bounded100ms, fixed suite not a runtime performance measure.

## Limits and next gate
Only fixed host test harness; actual Android isolated UID transport, arbitrary Wine process fork/exec/FD inheritance, real guest pipe/socket SCM_RIGHTS translation, guest ABI memory copies, real process/thread/signal/futex semantics, shared sections/guest executable coherence and W+X not implemented or authorized. Trusted caller still owns peer setup and fixture resource pack; production provider and lifecycle integration separate. The next source review should be the exact bounded x86 syscall ABI adapter for file/dir/stat/etc plus actual host request fixture, without forwarding to host syscall fallback. Then separately design/review actual Wine process graph and guest memory semantics before one same-PF444 host acceptance. No game/FPS claim.
