# PF450 transactional VFS v2 native host proof

**ACTUAL native host tests passed; no QEMU engine, guest execution, Wine or Android package/device.** Source final commit [8ab315daf5c29ad6ac42034e16b8265836c6ab66](https://github.com/sameerwade99-beep/PlayForge-Runtimes/commit/8ab315daf5c29ad6ac42034e16b8265836c6ab66), same research branch. Actual exact signed 315-row catalogue and 235182484-byte immutable pack unchanged (catalogue3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5, pack752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896). Test constructor verifies signature, full pack/member hashes. No arbitrary provider.

Source SHA256 at actual compiler inputs:
- pfw_native.c 10f893711e86a362ec707d0fe5c43320a91b8b20a2a321a757a6cbee57ad96b8
- pfw_wire_v2.h 217325a04e6f34383d74fef534782079453fb60326d7840e3e66faea7d45cfdb
- pfw_vfs_v2.inc 445367c83d3af95c08d9a460ef60265fb899ce5165d4b34c3ea4bb683cfbaf1d
- pfw_virtual_fdtable.h 8f384656fdb903b78a4f3f53d86854c9bb473292e129bbcc9ad5be15139ef919
- pfw_v2_test.c de5d53a82aa88ef976ef72417bb099a19dc62ddd2333bae582114b4551f656e1
- expected_v2.py f8d589465497d371edc4897146126a3331fcd4bf3ffe0bd11dc328aebf84d2a9
- independently generated exact expected-v2.txt ac81c5e0c27cc7cb3890e2c19cbff75d3650305730f2d125581e047e5f4cc65a

## Actual test outputs (exit0)
```
PF450_V2_DIRENT64_8_EXACT_CATALOGUE_PYTHON_VECTORS_32768_EOF_OK
PF450_V2_DIRENT_ATOMIC_ABORT_ALIAS_BUSY_SNAPSHOT_REWIND_CWD_PEER_DEATH_OK
PF450_V2_VIRTUAL_FD_DUP2_REPLACEMENT_CLOEXEC_SHARED_STATUS_OFFSET_NEGATIVES_OK
PF450_V2_SNAPSHOT_BOUNDED_QUOTA_RECLAIM_OK
PF450_V2_STRICT_VERSION_AND_OLD_CURSOR_REJECTION_OK
PF450_NATIVE_V2_TRANSACTIONAL_DIR_CWD_VIRTUAL_FD_HOST_ONLY_OK_NO_GUEST_EXEC
PF450_NATIVE_SIGNED_CATALOGUE_PYTHON_TRANSCRIPT_TYPED_COW_WIRE_NEGATIVES_OK_NO_GUEST_EXEC
```
First six markers repeated under ASan+UBSan, exit0; LeakSanitizer disabled due host environment limitation, no leak-sanitizer claim. Core object nm -u only EVP_Digest*, EVP_MD_CTX*, EVP_PKEY*, EVP_sha256, RAND_bytes, calloc/free/malloc/memcmp/memcpy/memset/qsort/strchr/strcmp/strcpy/strlen/strncmp/strrchr. No host open/stat/read/write/socket/exec/mmap/process/syscall import.

Actual eight directory byte vectors (independent Python model matches C exact bytes and SHA): /160, /runtime144, /runtime/prefix248, drive_c288, windows232, system322104, fonts1840, manifests168. The latter five exact size values occur in actual prior trace; this is not a claim of identical ext4 order or cookies. Tests check dots, types, 8-byte alignment, zero padding, budget32768, repeated EOF, first-record byte-short EINVAL, exact fit, role1 alias blocked while role0 pending, foreign abort/commit rejected, abort/reprepare exact same bytes, snapshot enumeration stable over synthetic prefix mkdir and rewind sees new name, stale transaction rejected, peer death clears session. Snapshot allocation static capped 15 × snapshot <=8MiB, test quota exhaustion and reclaim. CWD independent per fixed role, fchdir ref survives closing original FD, signed relative read, traversal and foreign/nondirectory handles rejected. Directory cursor uses next snapshot entry index cookie, only rewind supported now (nonzero directory cookie seek not implemented).

Numeric FD table stores only opaque tokens. Lowest-free dup, exact dup2 valid old==new no-op, invalid source leaves old target, broker replacement reserves fresh unique token before atomic drop/reuse, old token rejected; shared offset verified reading actual /etc/hosts bytes 1,2,7,. across aliases; per-slot CLOEXEC independent; status NONBLOCK shared. Native x86 host F_GETFL independently shown for directory 0x90800 input->0x18800 and regular NOFOLLOW 0xa0800 input->0x28800; v2 preserves immutable target O_DIRECTORY/O_NOFOLLOW and auto O_LARGEFILE, omits CLOEXEC from shared status, access bits on F_SETFL ignored without widening access; unsupported bits denied, NONBLOCK metadata only for valid regular/dir. No stream status implementation. CWD special marker only V2, reserved from random token, explicit trusted V2 constructor; legacy constructor still rejects v2 and legacy wire/header/tests unchanged. V2 forbids count-based GETDENTS and protocol switching. Internal BUSY65536 never a guest errno and requires broker client scheduler handling later.

## Limits / go-no-go
The transaction tests use actual native C core and credential-bound fixed role dispatch, **not** transport over actual sockets; prior v1 actual credentialed transport proof unchanged. V2 socket transport negotiation/client reply parser is not yet wired; no actual guest copyout (host simulated failure by abort), no native guest pointer access. New source adds no process/fork/exec, guest lock, streams/pipes/epoll, mmap/VM or W+X, no host filesystem. Old bounded typed section data-only operations remain old semantics, no new mapping. Existing create/mkdir fixed modes still not exact Wine umask/mode semantics; xattr/access/statfs, server lock, virtual process tree, signal/futex, shared alias mapping and exact immutable ELF loader still separately required. V2 status metadata applies only typed regular/dir; actual Linux pipe/socket semantics not implied. Main PF452 unchanged. No further Android test or Wine perf claim before a real host acceptance.

Suggested next narrowly scoped host milestone: adapt proven credentialed transport to explicit V2 constructor and validated reply codes including BUSY (no unsolicited FDs), with actual pending transaction/peer death and typed virtual fd table client evidence. In parallel design exact Wine-required VFS mode/access/xattr/statfs and lock semantics using validated path/flag histogram; no generic host calls. Real Wine remains blocked on process/IPC/VM contracts.
