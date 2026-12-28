# PF450 Stage A V4 typed virtual FIFO + bulk actual host proof

Final source [28112ffe03866cbbd98807b1214dfb30e4329dcf](https://github.com/sameerwade99-beep/PlayForge-Runtimes/commit/28112ffe03866cbbd98807b1214dfb30e4329dcf), separate research branch only. Exact authenticated 315-row original catalogue SHA3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5 / immutable pack SHA752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896 unchanged. **No guest execution, Wine/PE run, QEMU build, device/Android package, process/VM/W+X, listener/ancillary/readiness/scheduler/lock implementation.**

## Actual compiler/test source SHA256
- pfw_native.c 152d5c4aa112e7677d1f9564306b82545ac2807e9615c5e69edb687e67987f9e
- pfw_vfs_v2.inc 220b114a302838d8f451f1f92af6778fa84beb266344b9f76edd7e224d0b9054
- pfw_wire_v4.h 4998248c7897b9c82e1571b2b37287b2afef4a651765fffb1930055e4f3728dc
- pfw_vfs_v4.inc 7627699eab36d732fbe0d93efdffe5c559b741b5c6d6b2bdadf3db5afd2ab702
- pfw_v4_test.c f24dceb4958cc87dd978892d004f42cfefdeed22e230ee52552f3ff50f257a89
- pfw_v4_client_wire.h e178aba90e73590a22e7202c4abc8e8f1237ca47c67633f3ec71ddf1f8efc307
- pfw_v4_transport_test.c 971db66bcac59b0de3ce28253eb2557d1ffef4e1953780a263cf63e966607e10
- expected_v4.py afc240209977bdf907afa108835e5f1b52001fd2bd1160e1b1eda46c62cd7b83
- independent expected-v4.txt 8714ec019629e5611b61a52d47ad33255c26391d1576fb9e006491d6576c77cd
- native_fifo_reference.py b785600eae14911225e60398cf0f660f77cb717d9698aa09d7a3a134529424fa

Original host transport auth/framing sources byte-identical (cmp) to V1 proof, SHA .c72b0e33357657391f895bab8f403ca1fd33a7f57349fc74b8a90527fc64590dd/.h94c42efdc93d1ec07cf67994a6695500b540fb5013cbdf3b0c384bcd8574aaaa. New V4 client parser checks exact version/op/sequence/flags/reserved, known typed errno/internal status, pair tokens unique/nonzero and exact response bounds. Native core object undefined symbols still only EVP/RAND/malloc/calloc/free/string/memory/qsort, no host path/FD/socket/process/syscall/VM import.

## Actual direct native test results, exit0
```
PF450_V4_PIPE_ATOMIC4096_WRAP_FIFO_ALIAS_ABORT_NONBLOCK_EOF_EPIPE_OK
PF450_V4_STREAM_PARTIAL_BACKPRESSURE_BIDIRECTIONAL_DRAIN_EOF_EPIPE_OK
PF450_V4_PAIR_NODE_QUOTA_ATOMIC_FAILURE_RECLAIM_OK
PF450_V4_BULK_794914_78336_EXACT_SIGNED_LIBC_HASH_OFFSET_ABORT_PEER_DEATH_OK
PF450_NATIVE_V4_TYPED_FIFO_BULK_HOST_ONLY_OK_NO_GUEST_EXEC
```
Same V4 markers under ASan+UBSan, exit0 (LeakSanitizer disabled; no LSan claim). Required V1, V2, V3 native compatibility suites unchanged tests passed, including original V1 version rejection and exact signed Python transcript, V2 directory transactions and V3 metadata vectors.

Actual trusted synthetic native Linux differential reference (separate conventional host pipes/socketpair, no broker/guest FD export):
```
PF450_NATIVE_SYNTHETIC_REFERENCE_PIPE_BUF4096_FIFO_NONBLOCK_EOF_EPIPE_STREAM_BACKPRESSURE_OK pipe_capacity 65536 stream_partial_observed 1
```
The reference checks real Linux atomic4096 write after partial capacity, FIFO order, nonblock EAGAIN, EOF/EPIPE, duplex stream partial/backpressure/drain/EOF. Not claiming all Linux socket semantics or arbitrary streams.

## Actual credentialed fixed-host transport tests
```
PF450_V4_STRICT_CLIENT_TYPED_PAIR_READ_BULK_REPLY_NEGATIVES_OK
PF450_NATIVE_V4_TRANSPORT positive code=0 authenticated=22,15 requests=22,15 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_TRANSPORT malformed code=4 authenticated=1,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_TRANSPORT ancillary code=6 authenticated=0,0 requests=0,0 unsolicited=1 closed=1 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_TRANSPORT foreign_credentials code=5 authenticated=0,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_TRANSPORT pending_peer_loss code=1 authenticated=3,0 requests=3,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_TRANSPORT version_mismatch code=4 authenticated=1,0 requests=0,0 unsolicited=0 closed=0 peer_pidfd_reaped=2 exact_fd_count_restored=1
PF450_NATIVE_V4_KERNEL_CREDENTIALED_FIFO_BULK_PENDING_DEATH_NEGATIVES_OK_NO_GUEST_EXEC
```
Initial pending-loss harness retained irrelevant V3 fresh-session assertion; exact children already reaped, then harness assertion failed. Corrected *only test harness* to create fresh V4 nonblocking pipe and require empty EAGAIN, reran pending-loss and version mismatch targeted, both exit0. Positive and first three negative results previously actual exit cases as recorded. No engine/core change to fix test.

## Scope and concrete semantics
- New trusted explicit V4 constructor, existing V1/V2/V3 constructors/version wire unchanged. New in-memory virtual PIPE_READ/PIPE_WRITE/STREAM_ENDPOINT capabilities only. Pre-reserve exact two node/desc/handle slots and queue budget, allocate both endpoints atomically with cleanup on failure. 64KiB per direction queue, max256 pipes/max32 stream pairs, aggregate cap16MiB. Signed 315 rows +512 global nodes cap reduces practical simultaneous pipes to98; actual test fills node budget and proves rollback/reclaim. Stream cap32 tested, partial endpoint close frees its inaccessible queue, pair slot released after both endpoints close. Aggregate cap present but not reached in this exact fixture due earlier node quota. No native pipe/socket creation in core, no arbitrary addresses, generic guest socket, host descriptor forwarding or host writable object.
- V4 pipe write <=4096 atomic, insufficient room returns target EAGAIN11 only for shared NONBLOCK, otherwise explicit INTERNAL_WOULD_BLOCK65537 (not guest errno). Larger pipe writes rejected as unsupported EINVAL, not real Linux large write completeness. Stream writes partial up to actual queue room; true EAGAIN/nonblock, EOF/EPIPE, duplex own queues. Pipe wrong direction EBADF, positional/seek ESPIPE, no fake IPC stat/metadata. Guest SIGPIPE, shutdown/options/readiness/blocked scheduler still unimplemented. Zero count independent of readiness handled. Shared open-description state via typed dup/ticket/role only; no actual guest SCM_RIGHTS. IPC read PREPARE returns exact bytes without consuming; cross-role alias busy, abort/copyout failure simulation leaves bytes intact, commit consumes exact bytes, foreign/replayed transactions fail, peer death entire session cleanup. No actual guest pointer/copyout yet.
- Bulk transaction exact signed libc6 bytes (SHA755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a), bounded 1MiB per role staging, chunks <=65536 exact order, no cursor update before successful commit; abort discards and wipes. Independent expected hashes from previously authenticated original closure ZIP: sequential first794914 SHA0ba23ec9d5ba46db7ad1e1449aabef2e6c3cd129a16d3e141bea079a64ee0dec; positional offset12345 count78336 SHA50ef2fdf65d2968bf084c266fa06c28ca528c9a669bd95184e58912f860de251; next64 bytes after committed sequential offset SHA154f249b11228d7ac189129ac3baa1e9cc75f1a3500dbc621036aee67a02fffc. Exact source attribution for original native trace's large reads unknown; these are exact signed-data shape tests, not actual trace replay. Alias read while pending blocked, early commit/duplicate chunk/foreign/death negatives, positional no shared cursor advance. Actual credentialed proof verifies positional78336 exact digest too.
- Previous V3 immutable source and metadata safeguards preserved; V4 regular immediate operations retained for host compatibility, future real guest adapter must use transactional copyout and actual lifetime locks. No actual guest fd table/guest pointer wiring.

## Next gate
Source review Stage B only after root approval: exact target virtual stream ancillary refs, bounded blocked scheduler/wakeup, listener/options, poll/epoll and process-associated private lock with source/trace argument confirmation. No real guest process/VM/W+X or QEMU/Android until separate review and actual same PF444 host acceptance. Main PF452 unchanged.
