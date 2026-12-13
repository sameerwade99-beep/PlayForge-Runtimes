/* Fixed, standalone Android Bionic diagnostic. No Wine or PE execution. */
#include <android/api-level.h>
#include <elf.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

struct wine_preload_info { void *addr; size_t size; };
__attribute__((visibility("default")))
const struct wine_preload_info *wine_main_preload_info;

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    long page = sysconf(_SC_PAGESIZE);
    unsigned long phdr = getauxval(AT_PHDR);
    unsigned long base = getauxval(AT_BASE);
    unsigned long entry = getauxval(AT_ENTRY);
    unsigned long phnum = getauxval(AT_PHNUM);
    if (page <= 0 || !phdr || !base || !entry || !phnum ||
        getauxval(AT_PAGESZ) != (unsigned long)page ||
        getauxval(AT_PHENT) != sizeof(Elf64_Phdr)) return 10;
    printf("PF266A_BIONIC_API=%d PAGE_SIZE=%ld\n", android_get_device_api_level(), page);
    puts("PF266A_AUXV_BASIC_OK");
    if (!strcmp(argv[1], "direct")) {
        if (wine_main_preload_info) return 11;
        puts("PF266A_BIONIC_DIRECT_OK");
        return 42;
    }
    if (strcmp(argv[1], "handoff")) return 12;
    if (!wine_main_preload_info) return 13;
    unsigned count = 0;
    for (; count < 8 && wine_main_preload_info[count].size; ++count) {
        uintptr_t addr = (uintptr_t)wine_main_preload_info[count].addr;
        size_t bytes = wine_main_preload_info[count].size;
        if (!addr || addr % (uintptr_t)page || bytes % (size_t)page ||
            bytes > UINTPTR_MAX - addr) return 14;
        printf("PF266A_REPORTED_RESERVATION addr=%" PRIxPTR " bytes=%zu\n", addr, bytes);
    }
    if (!count || count == 8) return 15;
    puts("PF266A_BIONIC_HANDOFF_OK");
    return 43;
}
