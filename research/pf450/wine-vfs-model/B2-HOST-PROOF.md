# PF450 B2 fixed-role host proof — protocol V6 (no Wine execution)

Source checkpoint: b913f7601bbd986231e248afc2ed9995f1764102. This is isolated research only, not an APK, emulator, guest scheduler or performance benchmark. The exact authenticated 315-row catalogue/pack is unchanged (catalogue SHA256 3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5; 235182484-byte signed pack SHA256 752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896).

## Conventional native differential
native_b2_reference.py passed on a conventional trusted Linux host using synthetic pipes, sockets, epoll and a private file, not guest forwarding. Output:
- PF450_NATIVE_EXACT_POSIX_ONE_BYTE_LOCK_CONFLICT_WAIT_ALIAS_CLOSE_RELEASE_OK 11
- PF450_NATIVE_PIPE_LEVEL_MASKS_WRITEV4096_ATOMIC_ERR_HUP_OK 12
- PF450_NATIVE_STREAM_SHUT_WR_DIRECTIONAL_EOF_LEVEL_HUP_OK 21
- PF450_NATIVE_EPOLL_LEVEL_DUP_DESCRIPTION_ROUND_ROBIN_LAST_CLOSE_OK

## Virtual fixed host model
V6 is opt-in; V1–V5 unchanged at protocol level. Level readiness uses bounded virtual queues and typed descriptions; epoll stores numerical slot + description generation with 4 objects × 128 interest entries, 12-byte x86 event records, IN/OUT/ERR/HUP, no edge/oneshot. A precise one-byte WRLCK start=0 length=1 on the derived mutable private server/lock inode is role-owned, conflict EAGAIN, releasing on closure of any local handle to same inode. Active lock unlink/rename rejected as unsupported. No host file, lock, or guest FD forwarding. SHUT_WR is directional; writev 1–6 source vectors, bounded aggregate <=65536 and pipe writes <=4096 only. Fixed per-role wait ticket has monotonic time from trusted supervisor, max finite 30s or session-bounded infinite; resume response preserves exact original sequence; cancellation before resume, owner session cancellation/deadline/peer loss after deferred resume. No busy polling: trusted poll waits for channel/cancel or nearest pending deadline, then computes actual virtual state; no host fd readiness exported.

Actual direct native test output:
- PF450_V6_PIPE_ATOMIC_WRITEV_LEVEL_MASKS_OK
- PF450_V6_STREAM_SHUT_WR_DIRECTIONAL_EOF_OK
- PF450_V6_EPOLL_LEVEL_EVENT12_ALIAS_GENERATION_AND_TRUE_RESUME_OK
- PF450_V6_EXACT_ONE_BYTE_ROLE_LOCK_WAIT_ALIAS_CLOSE_OK
- PF450_V6_PENDING_EXACT_DEADLINE_CANCEL_STALE_OK
- PF450_V6_FIXED_LISTENER_PENDING_ACCEPT_LEVEL_READINESS_OK
- PF450_NATIVE_V6_B2_HOST_ONLY_OK_NO_GUEST_EXEC

Actual kernel-credentialed trusted fixed two-worker test: positive 13/3 requests, EPOLL arm/resume deferred until peer WRITEV, transaction reads exact ABCD then finite empty wait returns zero only after deadline. Both exact PIDFDs reaped and descriptor count restored. Malformed and version mismatch code4; unexpected SCM_RIGHTS code6, 1 descriptor closed; foreign credentials code5; peer death while deferred code1 (7/1 authenticated requests); owner cancel code2; owner timeout code3. No host FD passed to virtual consumer.

Compatibility regressions: original V1, V2, V3, V4 and V5 direct native authenticated fixture tests passed. ASAN/UBSAN direct V6 pass; LeakSanitizer unavailable under current tracing environment, no claim of leak-sanitizer proof. Transport tests prove exact parent FD counts and child reap.

Reproducible host direct and credentialed tests: compile pfw_native.c with pfw_v6_test.c / pfw_host_transport.c + pfw_v6_transport_test.c using C11 and libcrypto; invoke with existing authenticated fixture directory.

## Limits / next acceptance
No actual Wine or Windows PE executed; no PF444 speed. Not full Linux poll (single typed entry only), no arbitrary fd, process, lock range, signal delivery, edge/oneshot or broad syscall forwarding. Source writev requested totals not in trace, >4096 pipe deliberately unsupported rather than fabricated partial result. Guest pointer copyout transactions for ephemeral epoll event arrays, true guest thread/process scheduling, signal interruption and additional process identity semantics are unimplemented; do not call this complete Wine semantics. Before real Wine, freeze the source-verified fixed process/exec/thread graph, map exact ABI calls with no fallback, pin child identity/resources and cleanup; process and VM/W+X require their own source review and actual native host gates. Existing device ABI4 fixed two-image proof and PF452 unchanged. No Android rebuild.
