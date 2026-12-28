# PF450 opt-in V3 virtual metadata actual host proof

Final source commit [c23c3944888672b23c27e98d592ec5215281c80e](https://github.com/sameerwade99-beep/PlayForge-Runtimes/commit/c23c3944888672b23c27e98d592ec5215281c80e), research branch only. **Actual pure native host tests on authenticated exact catalogue; no QEMU build, Wine/PE execution, Android package or device actions.** Original signed catalogue 315 rows SHA256 3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5 and immutable 235182484-byte pack SHA256 752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896 rechecked exact after tests. Existing v1/v2 constructors still separate; version3 only explicit trusted constructor. V3 protocol direct credential-bound role dispatch only: no V3 socket client integration yet, existing V2 actual transport proof unchanged.

## Actual compiler inputs SHA256
- pfw_native.c bd200fb9315bf31c7da5d09e407de7570b4422b1832914186a57cc1b46e7e88f
- pfw_vfs_v2.inc 71f2479230057be7d1b44388106ce26c1d60b6ed1c528a0bba26485388cebe48 (V3-only CWD search gate)
- pfw_vfs_v3.inc 860e8b11fdce0fa8aeac669b57607076bd7c90cf5a2508aa2d717de5bf2298f1
- pfw_wire_v3.h 6f377ccdc92530c465d06b74a846f8510d7c62b41b66199177029bb9d0651b98
- pfw_v3_test.c c5e78c7b0bad733ed5832ead427d76178bd744056cd620cc79d344f4232bd4f7
- expected_v3.py 2f7cddd67ae2b01dabcbe9fec3c0ff446daed89c0214b9fa008d49306631b71a
- generated expected-v3.txt c74a4452d40a0547f97a910ca851d604505b58bd51767ceeb0bcdaf4185f4af4

## Actual exit0 outputs, exact local native tests
```
PF450_V3_STAT144_STATFS120_6_EXACT_PYTHON_CATALOGUE_VECTORS_OK
PF450_V3_UMASK_ROLE_MODE0000_ATOMIC_CREATE_CHMOD_ACCESS_IMMUTABLE_COMPONENT_NEGATIVES_OK
PF450_V3_STATFS_CONSERVATIVE_BLOCK_NODE_QUOTA_WRITE_TRUNCATE_RENAME_RECLAIM_OK
PF450_V3_FIXED_ROLE_EXE_SYMLINK_EXACT_DOSATTRIB_ENODATA_FOREIGN_NEGATIVES_OK
PF450_NATIVE_V3_VIRTUAL_METADATA_EXACT_HOST_ONLY_OK_NO_GUEST_EXEC
```
Required original v1 full native transcript/negative regression and v2 transactional directory/CWD/fd native regression passed against new core. V3 markers repeated under address+undefined-behavior sanitizers, exit0 (LeakSanitizer disabled; no LSan claim). Native core nm -u: only EVP crypto, RAND_bytes, calloc/free/malloc, memcmp/memcpy/memset/qsort/strchr/strcmp/strcpy/strcspn/strlen/strncmp/strrchr. No native path/file/exec/xattr/syscall/socket/VM/process imports.

## Concrete scope and checks
- Exact six Python independent x86 stat144/statfs120 vectors: root, runtime, prefix, fixed PF444 PE, fixed Wine, /etc/hosts. Explicit virtual dev/fsid, inode, UID/GID1001, mode, nlink (dir 2+current linked child directories; unlinked regular0), size, logical 512-byte blocks, 4096 page, deterministic synthetic timestamps, LE padding zero. Read advances virtual atime, write/truncate mtime+ctime, chmod ctime only, parent mutation logical timestamps on create/mkdir/rename/unlink; failed O_EXCL does not alter parent timestamps. No host clock, actual disk allocation or ext4 claim.
- V3 role-only umask initially022;022/0777 independent. Explicit OPEN_MODE create only0600/0666 and write-capable requested modes; mkdir0700/0777; masked creation mode. Mode0000 create handle remains valid for already opened access, future open and R_OK denied, F_OK true, chmod0600 on own newly created data restores read. Mode0666&022=0644; mode0777&022=0755 dir; chmod unknown/execute/special modes denied. Existing O_CREAT/O_TRUNC does not alter prior mode, failed O_EXCL remains atomic. Old fixed-mode creation/mkdir not callable in V3. Virtual search permission checked for every path component; exact component bound255; directory mode0000 blocks descendant create/traversal/CWD. Signed source/PE immutable, including old mutable registry metadata (chmod denied); no write/delete/rename of fixed PE. Existing COW data file write/truncate/rename/unlink within virtual prefix only; parent write/search required for mutations. No host chmod/umask.
- Virtual F_OK and R_OK only, optional AT_EACCESS (fixed same virtual UID); exact existing/missing virtual paths and real mode. Outside allowed roots policy denial, no fake host path lookup. Typed foreign FD rejected. Unknown modes/flags denied.
- Explicit synthetic filesystem magic0x50465734, not ext4/tmpfs. Immutable region counts logical catalogue bytes/objects and zero writable capacity; mutable prefix cap256MiB, f_bfree/f_bavail conservative min(logical headroom, dirty page capacity), node quota512 counts actual used, 4096 blocks, name max255, readonly flag immutable only, unused fields zero. Verified write reduces available blocks by one, truncate recovers, quota failure leaves size0, rename stable inode, unlink while open retains capacity until exact last close, quota and node counts recover.
- Fixed role0 Wine and role1 wineserver exact signed manifest ELF64 little-endian x86-64 immutable executable objects verified by trusted constructor; only literal virtual /proc/self/exe readlink returns corresponding virtual path bytes, no arbitrary host proc, /proc/self/fd or numeric pid path. Existing fixed C: link bytes unchanged; statat follow/no-follow type verified. Guest caller buffer truncation not implemented yet (wire returns exact raw path bytes).
- Exact user.DOSATTRIB only, ENODATA61 for tracked existing readable virtual regular/dir absence; foreign FD EBADF, missing path ENOENT, unreadable mode0000 EACCES, malformed/oversize invalid. user.WINEREPARSE and other name ENOTSUP95, not assumed absent; no host xattr. Prior source-only binary literal evidence insufficient for second attribute, remains blocked pending exact call-site proof.

## Remaining gate
No process/clone/exec, lock, host FD/mmap, guest pointer access, guest VM/W+X, IPC stream/pipe/epoll, host filesystem or broad path forwarding. V3 transport client needs explicit version/reply codes and new layouts before integration. Real Wine trace has unresolved proc/device/system metadata, second xattr and actual server lock/typed IPC/process/VM semantics. V3 metadata only addresses bounded virtual data requirements; do not call it Wine-ready or compare V3 speed with PF444. Existing production PF452 remains untouched. Recommended next step is one combined source review of V3 wire integration and exact guest process/IPC/VM architecture, prioritize real Wine rather than further microbenchmarks; no process or W+X implementation before independent approval.
