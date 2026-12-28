#!/usr/bin/env python3
"""PF450 Android-only target open flag correction; exact original broker retained."""
import difflib, hashlib, pathlib, subprocess, sys

def main():
    root, report, ndk = map(pathlib.Path, sys.argv[1:])
    path = root / "linux-user/pf450-capability-syscalls.inc"
    original = path.read_bytes()
    assert hashlib.sha256(original).hexdigest() == "c8a76a7836109b5b55cd470a84ac66bb5c17406ef6666ee7443e2dc74415ea57"
    text = original.decode()
    marker = '#include "pf450-fd-abi.h"\n'
    header = '''/* Guest flags are x86_64 UAPI, never the Android ARM64 host ABI. */
_Static_assert(TARGET_O_RDONLY == 0 && TARGET_O_LARGEFILE == 0x8000 &&
               TARGET_O_DIRECTORY == 0x10000 && TARGET_O_CLOEXEC == 0x80000,
               "pinned x86_64 open flags");
#define PF450_GUEST_OPEN_ALLOWED (TARGET_O_CLOEXEC | TARGET_O_DIRECTORY | TARGET_O_RDONLY | TARGET_O_LARGEFILE)
_Static_assert(PF450_GUEST_OPEN_ALLOWED == 0x98000, "fixed guest read-only allowlist");
static inline bool pf450_guest_open_flags_valid(uint64_t flags)
{
    return !(flags & ~(uint64_t)PF450_GUEST_OPEN_ALLOWED);
}
static inline bool pf450_guest_open_is_directory(uint64_t flags)
{
    return (flags & TARGET_O_DIRECTORY) != 0;
}
'''
    old_mask = 'if(c&~(O_CLOEXEC|O_DIRECTORY|O_RDONLY|O_LARGEFILE))return -TARGET_EACCES;'
    new_mask = 'if(!pf450_guest_open_flags_valid(c))return -TARGET_EACCES;'
    old_dir = 'if((c&O_DIRECTORY)&&!vc_dir(id))return -TARGET_ENOTDIR;'
    new_dir = 'if(pf450_guest_open_is_directory(c)&&!vc_dir(id))return -TARGET_ENOTDIR;'
    for old in (marker, old_mask, old_dir):
        assert text.count(old) == 1
    corrected = text.replace(marker, marker + header).replace(old_mask, new_mask).replace(old_dir, new_dir)
    assert corrected.replace(marker + header, marker).replace(new_mask, old_mask).replace(new_dir, old_dir) == text
    # Test the exact helper text inserted in the broker with the actual QEMU pinned
    # x86_64 target header, separately against native host <fcntl.h>.
    harness = report / "open-flags-test.c"
    harness.write_text('''#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <fcntl.h>
typedef int64_t abi_long, abi_llong;
typedef int16_t abi_short;
typedef int32_t abi_int;
#include "target_fcntl.h"
''' + header + '''
#ifdef __ANDROID__
_Static_assert(O_DIRECTORY == 0x4000 && O_LARGEFILE == 0x20000 &&
               O_CLOEXEC == 0x80000 && O_RDONLY == 0, "Bionic host flags");
#endif
int main(void) {
    for (uint64_t f = 0; f < (1ULL << 20); f++) {
        bool expected = f == 0 || f == 0x8000 || f == 0x10000 ||
            f == 0x18000 || f == 0x80000 || f == 0x88000 ||
            f == 0x90000 || f == 0x98000;
        assert(pf450_guest_open_flags_valid(f) == expected);
        assert(pf450_guest_open_is_directory(f) == ((f & 0x10000) != 0));
    }
    for (unsigned i = 20; i < 64; ++i)
        assert(!pf450_guest_open_flags_valid((1ULL << i) | 0x98000));
    assert(!pf450_guest_open_flags_valid(0x4000)); /* x86 O_DIRECT, ARM64 O_DIRECTORY */
    assert(!pf450_guest_open_flags_valid(0x20000)); /* x86 O_NOFOLLOW, ARM64 O_LARGEFILE */
    assert(pf450_guest_open_flags_valid(0x10000) && pf450_guest_open_is_directory(0x10000));
    assert(!pf450_guest_open_is_directory(0x4000) && !pf450_guest_open_is_directory(0x8000));
    assert(!pf450_guest_open_flags_valid(1) && !pf450_guest_open_flags_valid(2));
    assert(!pf450_guest_open_flags_valid(0x40) && !pf450_guest_open_flags_valid(0x200));
    assert(!pf450_guest_open_flags_valid(0x200000));
    return 0;
}
''')
    include = str(root / "linux-user/x86_64")
    host_test = report / "open-flags-host-test"
    target_test = report / "open-flags-android-test"
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-I"+include, str(harness), "-o", str(host_test)], check=True)
    subprocess.run([str(host_test)], check=True)
    subprocess.run([str(ndk / "aarch64-linux-android34-clang"), "-Wall", "-Wextra", "-Werror", "-O2", "-I"+include, str(harness), "-o", str(target_test)], check=True)
    host_test.unlink()
    target_test.unlink()
    (report / "open-flags.diff").write_text("".join(difflib.unified_diff(text.splitlines(True), corrected.splitlines(True), fromfile="pinned-host-broker", tofile="android-target-flag-corrected-broker")))
    path.write_text(corrected)
    (report / "open-flags.sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest() + "  linux-user/pf450-capability-syscalls.inc\n")
    (report / "open-flags-proof.txt").write_text("PF450_X86_GUEST_OPEN_TARGET_ABI_EXHAUSTIVE_HOST_AND_ANDROID_HEADER_COUNTEREXAMPLE_OK\n")
    print("PF450_X86_GUEST_OPEN_TARGET_ABI_EXHAUSTIVE_HOST_AND_ANDROID_HEADER_COUNTEREXAMPLE_OK")

if __name__ == "__main__":
    main()
