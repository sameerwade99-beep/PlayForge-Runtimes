# PF450 V5 B1 exact fixed listener and typed ancillary actual host proof

Final source [a33863ffacfabc2cb6966be76dca2c177bbd37ec](https://github.com/sameerwade99-beep/PlayForge-Runtimes/commit/a33863ffacfabc2cb6966be76dca2c177bbd37ec), separate research branch only. Exact authenticated 315-row catalogue SHA3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5 and immutable pack SHA752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896 unchanged. **Actual pure native host + actual credentialed fixed role transport. No guest/Wine/PE execution, QEMU build, Android package/device, real guest process/VM/W+X, readiness/scheduler/lock implementation.**

## Actual compiler input hashes
- pfw_native.c c7baf4f427b2fabd52e8828586e8110c8dce2e00a43491c188385622deebb9a2
- pfw_vfs_v2.inc 2abd7708b9235a15471ae4affd4e2a44d5ea2d48bff4d76b45109a264d3485bd
- pfw_vfs_v3.inc 0c5fe07d8b1a09022365f4fb4223f893b54b5395196651920ed79a390d9211d8
- pfw_vfs_v4.inc 90c0e3f296eb13ddd2fc70018c02fe12cc66e2d87506894fc3874a81880036c6
- pfw_wire_v5.h 4afbdc3136624041558173cc0c11ed7374030c7c5271096072fb65f5336831f2
- pfw_vfs_v5.inc fd7848dcc906f8d57b552fadf125ea85afa142cb44d2486aaf65014b9025b0f5
- pfw_v5_test.c b731b8e1c128fb7a6d24669ac1323d506c96f7d79f2d35d3d3591045439ee119
- pfw_v5_client_wire.h 1142f6e366dd47406fdc76e6ce4a6a8484b82c9ab579e98be42e8aeaa6a6759d
- pfw_v5_transport_test.c c2ef5f10ee7a5857d45d24a90ffa2fc5ecc03f1770eeb8303113dacf653f1b44

Original host auth/framing .c/.h byte-identical by cmp to prior V1 actual proof. Core nm -u only EVP/RAND/alloc/memory/string/qsort; no host path, xattr, socket, FD, process, VM or syscall imports. V1–V4 unchanged native original compatibility suites all passed; V5 direct tests repeated under ASan+UBSan exit0 (LeakSanitizer disabled, no LSan claim).

## Direct native test markers exit0
```
PF450_V5_FIXED_DERIVED_LISTENER_ROLE_CWD_METADATA_ACCEPT_ONE_RIGHT_PASSCRED_OK
PF450_V5_FIXED_BACKLOG5_ATOMIC_CONNECT_ACCEPT_CAP_OK
PF450_V5_CMSG_28_CAPACITY_CASES_CTRUNC_VIRTUAL_REF_RELEASE_OK
PF450_V5_STREAM_BARRIER_PARTIAL_PLAIN_READ_ABORT_TYPED_STREAM_RIGHT_PEER_DEATH_OK
PF450_V5_CONTROL_QUOTA_EAGAIN_NO_UNSENT_REF_TYPED_DIR_PIPE_CLOSE_CREDS_CYCLE_NEGATIVES_OK
PF450_V5_PASSCRED_PARTIAL_TAIL_AND_ADJACENT_RECORD_COALESCING_NATIVE_MATRIX_OK
PF450_V5_EXACT_SOURCE_WINEREPARSE_ABSENT_ONLY_OK
PF450_NATIVE_V5_EXACT_B1_ANCILLARY_LISTENER_HOST_ONLY_OK_NO_GUEST_EXEC
```
Additional conventional native PASSCRED matrix observed partial right consumption preserves credentials on remaining bytes, adjacent same-sender plain/rights records coalesce until next rights barrier. Corrected initial virtual control records to retain credential-only partial tails, scan bounded same-role adjacent records and commit exact touched mask; no host policy change. Four matrix cases actual V5 output equivalent. Existing earlier source/native ancillary and listener evidence: STAGE-B1-EXACT-SOURCE-ANCILLARY-LISTENER.md, ordinary offline trusted synthetic listener CI52391504603 success.

## Actual fixed role credentialed transport
```
PF450_V5_STRICT_CLIENT_VIRTUAL_CREDENTIAL_CONTROL_PLAN_NEGATIVES_OK
PF450_NATIVE_V5_TRANSPORT positive code=0 authenticated=20,22 requests=20,22 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_TRANSPORT malformed code=4 authenticated=1,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_TRANSPORT ancillary code=6 authenticated=0,0 requests=0,0 unsolicited=1 closed=1 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_TRANSPORT foreign_credentials code=5 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_TRANSPORT pending_peer_loss code=1 authenticated=5,2 requests=5,2 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_TRANSPORT version_mismatch code=4 authenticated=1,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V5_KERNEL_CREDENTIALED_B1_LISTENER_ANCILLARY_PENDING_DEATH_NEGATIVES_OK_NO_GUEST_EXEC
```
Initial pending-loss harness stale V4 constructor checked fresh V5 session after children already reaped; corrected only test constructor, targeted pending and version mismatch passed. Final positive and pending tests rerun after credential continuation core correction, both pass. Actual synthetic host trust worker endpoints remain fixed known PID/UID/GID authenticated, real unsolicited SCM_RIGHTS rejected, no FD exported by broker. V5 new client strict plan validates bounds/virtual creds/control flags and metadata response; invalid native credential spoof/test plan rejected.

## Actual scoped semantics
- Explicit trusted opt-in V5. Virtual prefix dev/inode derive server directory exactly from signed catalogue, actual virtual /runtime/prefix/.wineserver/server-50465732-1e. Only linked owned mode0700 exact CWD, fixed channel1, role1 bind/listen5, role0 connect, one literal socket virtual pathname node S_IFSOCK initial0755 (umask022) then exact chmod0600. Listener accept queues5, reserve child capability atomically, accepted blocking/CLOEXEC clear, exact source F_SETFL nonblock. Bound but not listening ECONNREFUSED, absent ENOENT; role/path/backlog negatives; socket pathname lifetime independent of listener close, explicit owner unlink. No native socket creation, arbitrary path, generic network address or guest process creation.
- Source exact one right per message, client role0 payload8/server role1 payload4, typed authenticated regular/dir/pipe/distinct stream capabilities; queued ref keeps original right alive after sender closes, recipient token separate per slot and shared description/offset, CLOEXEC on receive flag. Reject same-pair/self-cycle and non-fresh queued stream transfer structures. Bound control64/session and queue quota; full data or control EAGAIN no unsent ref. No credentials supplied by sender, synthetic role PID2001/2002 and virtual UID/GID1001 only; native kernel credentials stay broker-side. Enable PASSCRED only before data, disable after queue drain; measured late-enable dummy native creds never fabricated. Credentials-only plain data supported, precise tested same-sender coalescing and retained partial tails.
- Receive plan48 + bytes with actual returned CMSG control length, CTRUNC and virtual cred prefix lengths, optional one right reservation. All28 measured conventional native capacities matched; cap too small drops right **only on commit**, abort keeps exact queue/ref, plain read drops on commit, partial/prefix/barrier order exact tested. Right reservation preallocated opaque local token before commit; no raw token to guest, commit returns to trusted host client only. Peer death cancels exact session, drops pending reservation/held refs, wipes all buffers. No actual guest pointer/copyout or numeric guest slot publication yet; host abort simulates failed output only.
- Exact source-confirmed user.WINEREPARSE model ENODATA on existing readable virtual node only in V5, same DOSATTRIB policy; unknown names ENOTSUP. Prior V3/V4 unknown attr behavior unchanged. No host xattrs, reparse set/remove or path escape.
- Scope not generic Unix sockets: listener one fixed private channel only; initial fixed two-role client/server and fresh child-pair token transfers; no actual dynamic Wine process/role graph. Backlog full returns internal WOULD_BLOCK unless nonblock EAGAIN; scheduler not implemented. nscd exact absence probe future adapter not yet wired. Guest raw msghdr/guest fd copyout, real process/thread-derived PID/UID and signal semantics not implemented. No synthetic log rights kind, no arbitrary ancillary arrays, generic sendmsg partial beyond observed small exact payload, no network/host file/syscall fallback. Descriptor quota failure returns closed error before mutation, full Linux truncation on receiver FD exhaustion remains later reviewed.
- Existing production PF452 untouched. B2 exact private one-byte lock/readiness/scheduler source note separately reviewed before implementation; no process/VM/W+X or QEMU/Android build. Real Wine11/wineserver+PF444 acceptance not yet achieved, no performance/FPS claim.
