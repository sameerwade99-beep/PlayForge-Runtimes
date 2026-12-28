/* Host-only QEMU research gate: single compile-time synthetic fixture, no path loader. */
#include "qemu/osdep.h"
#include <dirent.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include "pf450-fixed-pins.h"

/* Published Linux UAPI values; unsupported kernel operations fail, never fall back. */
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif

static bool pf450_initial_guest_pending;
static bool pf450_validate_fd(int fd, size_t size, const char *sha)
{
    struct stat before, after;
    const int required = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW |
                         F_SEAL_WRITE | F_SEAL_EXEC;
    int flags = fcntl(fd, F_GETFL);
    int seals = fcntl(fd, F_GET_SEALS);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY ||
#ifdef O_PATH
        (flags & O_PATH) ||
#endif
        seals < 0 || (seals & required) != required ||
        fstat(fd, &before) || !S_ISREG(before.st_mode) ||
        (before.st_mode & 07777) != 0400 ||
        before.st_size < 0 || (uint64_t)before.st_size != size ||
        lseek(fd, 0, SEEK_CUR) != 0) {
        return false;
    }
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (sum == NULL) {
        return false;
    }
    uint8_t buf[4096];
    size_t off = 0;
    while (off < size) {
        size_t n = MIN(sizeof(buf), size - off);
        if (pread(fd, buf, n, off) != n) {
            g_checksum_free(sum);
            return false;
        }
        g_checksum_update(sum, buf, n);
        off += n;
    }
    bool ok = !strcmp(g_checksum_get_string(sum), sha) &&
              !fstat(fd, &after) && before.st_dev == after.st_dev &&
              before.st_ino == after.st_ino && before.st_mode == after.st_mode &&
              before.st_size == after.st_size &&
              fcntl(fd, F_GET_SEALS) == seals &&
              lseek(fd, 0, SEEK_CUR) == 0;
    g_checksum_free(sum);
    return ok;
}
static bool pf450_inventory(bool guest)
{
    /* Enumerate numeric inherited FDs only; do not readlink or reopen their sources. */
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return false;
    }
    int own = dirfd(d);
    int allowed_max = guest ? 4 : 2;
    unsigned seen = 0;
    bool ok = true;
    struct dirent *e;
    errno = 0;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) {
            continue;
        }
        char *end;
        long n = strtol(e->d_name, &end, 10);
        if (*end || n < 0 || n > INT_MAX) {
            ok = false;
            break;
        }
        if (n == own) {
            continue;
        }
        if (n > allowed_max || (seen & (1u << n))) {
            ok = false;
            break;
        }
        seen |= 1u << n;
        if (n <= 2) {
            struct stat st;
            if (fstat((int)n, &st) || !S_ISFIFO(st.st_mode)) {
                ok = false;
                break;
            }
        }
        errno = 0;
    }
    if (errno != 0) {
        ok = false;
    }
    if (closedir(d)) {
        ok = false;
    }
    return ok && seen == ((1u << (allowed_max + 1)) - 1);
}

static bool pf450_fixed_start(int argc, char **argv, char **envp)
{
    bool version = argc == 2 && !strcmp(argv[1], "--version");
    bool positive = argc == 2 && !strcmp(argv[1], "--pf450-fixed-positive");
    bool nx = argc == 2 && !strcmp(argv[1], "--pf450-fixed-nx");
    if (!version && !positive && !nx) {
        fprintf(stderr, "PF450_FD_DENY_ARGS\n");
        exit(64);
    }
    if (!envp || !envp[0] || strcmp(envp[0], "LC_ALL=C") || envp[1]) {
        fprintf(stderr, "PF450_FD_DENY_ENV\n");
        exit(64);
    }
    if (!pf450_inventory(!version)) {
        fprintf(stderr, "PF450_FD_DENY_INVENTORY\n");
        exit(64);
    }
    if (version) {
        return false;
    }
    struct stat a, b;
    if (!pf450_validate_fd(3, PF450_GUEST_SIZE, PF450_GUEST_SHA) ||
        !pf450_validate_fd(4, PF450_DATA_SIZE, PF450_DATA_SHA) ||
        fstat(3, &a) || fstat(4, &b) ||
        (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) {
        fprintf(stderr, "PF450_FD_DENY_INPUT\n");
        exit(64);
    }
    pf450_initial_guest_pending = true;
    fprintf(stderr, "PF450_FIXED_DATA_FD_IDENTITY_SEALS_HASH_OK\n");
    return true;
}

/* Called only in prepare_binprm for the initial pinned descriptor. The logical
 * guest executable mode is part of this one fixed synthetic test, not the host
 * FD mode and not a general switch. Consume once and verify again. */
bool pf450_claim_fixed_guest_mode(int fd)
{
    if (!pf450_initial_guest_pending || fd != 3) {
        return false;
    }
    pf450_initial_guest_pending = false;
    return pf450_validate_fd(3, PF450_GUEST_SIZE, PF450_GUEST_SHA);
}
