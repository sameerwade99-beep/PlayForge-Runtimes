/* Fixed synthetic host-only fixture. No path input, no host execution. */
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
typedef int (*fn)(void);
int main(int argc, char **argv) {
    if (argc != 2) return 10;
    if ((fcntl(4, F_GETFL) & O_ACCMODE) != O_RDONLY) return 11;
    unsigned char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, 4, 0);
    if (p == MAP_FAILED) return 12;
    close(4);
    if (!strcmp(argv[1], "nx")) {
        ((fn)p)();
        puts("PF450_FD_NX_UNEXPECTED_EXECUTION");
        return 13;
    }
    if (strcmp(argv[1], "positive")) return 14;
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) return 15;
    if (((fn)p)() != 42) return 16;
    if (mprotect(p, 4096, PROT_READ | PROT_WRITE)) return 17;
    p[1] = 43;
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) return 18;
    if (((fn)p)() != 43) return 19;
    puts("PF450_FD_GUEST_RX_AND_SMC_OK_42_43");
    fflush(stdout);
    char handshake;
    if (read(STDIN_FILENO, &handshake, 1) != 1 || handshake != 'y') return 20;
    if (munmap(p, 4096)) return 21;
    return 0;
}
