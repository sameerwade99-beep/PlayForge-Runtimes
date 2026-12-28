from pathlib import Path

def replace(p,old,new):
    s=p.read_text()
    assert s.count(old)==1,(str(p),old[:100],s.count(old))
    p.write_text(s.replace(old,new))

# Preserve the upstream x86 guest permission model. Native translator cache
# is genuine split-WX only; no temporary-file fallback.
p=Path("linux-user/mmap.c")
s=p.read_text()
assert s.count("""return (prot & (PROT_READ | PROT_WRITE)) |
           (prot & PROT_EXEC ? PROT_READ : 0);""")==1
p=Path("linux-user/main.c")
replace(p,"        ac->init_machine(accel, NULL);",
"""        object_property_set_bool(OBJECT(accel), "split-wx",
                                 true, &error_abort);
        ac->init_machine(accel, NULL);""")
p=Path("tcg/region.c")
replace(p,
"""    buf_rw = qemu_memfd_alloc("tcg-jit", size, 0, &fd, errp);
    if (buf_rw == NULL) {
        goto fail;
    }""",
"""    /* Genuine generated native JIT cache only; never on-disk fallback. */
    fd = qemu_memfd_create("tcg-jit", size, false, 0, 0, errp);
    if (fd < 0) {
        goto fail;
    }
    buf_rw = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf_rw == MAP_FAILED) {
        buf_rw = NULL;
        error_setg_errno(errp, errno, "failed to map JIT writable cache");
        goto fail;
    }""")
assert "if (splitwx > 0) {" in p.read_text()
p=Path("linux-user/main.c")
replace(p,"int main(int argc, char **argv, char **envp)",
"""#include "pf450-fixed-cache-gate.inc"
int main(int argc, char **argv, char **envp)""")
replace(p,"    int execfd;\n","")
replace(p,"    bool preserve_argv0;\n\n    error_init(argv[0]);",
"""    bool preserve_argv0;
    uint8_t *fixed_cache = pf450_asset_start(argc, argv, envp);
    char *fixed_argv[] = {argv[0], (char *)"pf450-signed-asset-data", NULL, NULL};
    if (fixed_cache) {
        fixed_argv[2] = !strcmp(argv[1], "--pf450-asset-positive") ?
                        (char *)"positive" : (char *)"nx";
        argc = 3;
        argv = fixed_argv;
    }

    error_init(argv[0]);""")
replace(p,
"""    errno = 0;
    execfd = qemu_getauxval(AT_EXECFD);
    if (errno != 0) {
        execfd = open(exec_path, O_RDONLY);
        if (execfd < 0) {
            printf("Error while loading %s: %s\\n", exec_path, strerror(errno));
            exit(EXIT_FAILURE);
        }
    }

    /* Resolve executable file name to full path name */
    /* Keep how we started the program in exec_path, e.g. "./my_program" */
    /* Store real path in real_exec_path, e.g. "/usr/local/bin/my_program" */
    if (!realpath(exec_path, real_exec_path)) {
        printf("Could not resolve %s\\n", exec_path);
    }""",
"""    /* Only a prevalidated fixed private cache; --version has exited earlier. */
    if (!fixed_cache) {
        abort();
    }
    g_strlcpy(real_exec_path, "pf450-signed-asset-data", sizeof(real_exec_path));""")
replace(p,"    preserve_argv0 = !!(qemu_getauxval(AT_FLAGS) & AT_FLAGS_PRESERVE_ARGV0);","    preserve_argv0 = false;")
replace(p,"        cpu_model = get_elf_cpu_model(get_elf_eflags(execfd));",
"        cpu_model = get_elf_cpu_model(0); /* fixed verified x86 ELF e_flags=0 */")
replace(p,
"""    ret = loader_exec(execfd, exec_path, target_argv, target_environ,
                      info, &bprm);""",
"""    ret = pf450_loader_exec_cache(fixed_cache, PF450_ASSET_SIZE, exec_path,
                                  target_argv, target_environ, info, &bprm);
    bprm.src.cache = NULL;
    bprm.src.cache_size = 0;
    g_free(fixed_cache);
    fixed_cache = NULL;
    if (ret == 0) {
        fprintf(stderr, "PF450_ASSET_HOST_GUEST_BASE=0x%" PRIxPTR "\\n",
                (uintptr_t)guest_base);
    }""")
assert "execfd" not in p.read_text()

p=Path("linux-user/loader.h")
replace(p,
"""int loader_exec(int fdexec, const char *filename, char **argv, char **envp,
                struct image_info *infop, struct linux_binprm *);""",
"""int loader_exec(int fdexec, const char *filename, char **argv, char **envp,
                struct image_info *infop, struct linux_binprm *);
int pf450_loader_exec_cache(const uint8_t *,size_t,const char *,char **,
                            char **,struct image_info *,struct linux_binprm *);""")

# New fixed cache entry; no calls to original path/fd loader. Retain normal
# setuid/setgid semantics outside this target (which exposes no normal route).
p=Path("linux-user/linuxload.c")
replace(p,'#include "qapi/error.h"','#include "qapi/error.h"\n#include "pf450-asset-pins.h"')
replace(p,"bool imgsrc_read(void *dst, off_t offset, size_t len,",
"""int pf450_loader_exec_cache(const uint8_t *data,size_t length,
                             const char *filename,char **argv,char **envp,
                             struct image_info *infop,struct linux_binprm *bprm)
{
    if (!data || length != PF450_ASSET_SIZE || length < BPRM_BUF_SIZE ||
        length > UINT_MAX || strcmp(filename, "pf450-signed-asset-data")) {
        return -ENOEXEC;
    }
    GChecksum *sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!sum) {
        return -ENOMEM;
    }
    g_checksum_update(sum, data, length);
    bool exact = !strcmp(g_checksum_get_string(sum), PF450_ASSET_SHA);
    g_checksum_free(sum);
    if (!exact) {
        return -ENOEXEC;
    }
    bprm->src.fd = -1;
    bprm->src.cache = data;
    bprm->src.cache_size = length;
    bprm->filename = (char *)filename;
    bprm->argc = count(argv);
    bprm->argv = argv;
    bprm->envc = count(envp);
    bprm->envp = envp;
    bprm->e_uid = geteuid();
    bprm->e_gid = getegid();
    memcpy(bprm->buf, data, BPRM_BUF_SIZE);
    return load_elf_binary(bprm, infop);
}

bool imgsrc_read(void *dst, off_t offset, size_t len,""")
replace(p,
"""    if (offset + len <= img->cache_size) {
        memcpy(dst, img->cache + offset, len);
        return true;
    }""",
"""    if (offset < 0) {
        error_setg(errp, "negative image offset");
        return false;
    }
    if ((uint64_t)offset <= img->cache_size &&
        len <= img->cache_size - (uint64_t)offset) {
        memcpy(dst, (const uint8_t *)img->cache + offset, len);
        return true;
    }""")
replace(p,
"""    /*
     * This case is for the vdso; we don't expect bad images.
     * The mmap may extend beyond the end of the image, especially
     * to the end of the page.  Zero fill.
     */
    assert(offset < src->cache_size);

    ret = target_mmap(start, len, prot_write, flags | MAP_ANON, -1, 0);
    if (ret == -1) {
        return ret;
    }

    haddr = lock_user(VERIFY_WRITE, start, len, 0);
    assert(haddr != NULL);
    if (offset + len <= src->cache_size) {
        memcpy(haddr, src->cache + offset, len);
    } else {
        size_t rest = src->cache_size - offset;
        memcpy(haddr, src->cache + offset, rest);
        memset(haddr + rest, 0, len - rest);
    }
    unlock_user(haddr, start, len);

    if (prot != prot_write) {
        target_mprotect(start, len, prot);
    }""",
"""    /* Checked private cache copy: no file/source mapping and no host X for
     * x86 bytes (upstream target_to_host_prot remains unchanged). */
    if (!src->cache || !len || offset >= src->cache_size) {
        errno = EINVAL;
        return -1;
    }
    ret = target_mmap(start, len, prot_write, flags | MAP_ANON, -1, 0);
    if (ret == -1) {
        return ret;
    }
    if ((abi_ulong)ret != start) {
        fprintf(stderr, "PF450_ASSET_CACHE_MAP_IDENTITY_FAILED\\n");
        exit(EXIT_FAILURE);
    }
    haddr = lock_user(VERIFY_WRITE, start, len, 0);
    if (!haddr) {
        fprintf(stderr, "PF450_ASSET_CACHE_WRITE_ACCESS_FAILED\\n");
        exit(EXIT_FAILURE);
    }
    size_t rest = src->cache_size - offset;
    if (rest > len) {
        rest = len;
    }
    memcpy(haddr, (const uint8_t *)src->cache + offset, rest);
    memset((uint8_t *)haddr + rest, 0, len - rest);
    unlock_user(haddr, start, len);

    if (prot != prot_write) {
        int rc = target_mprotect(start, len, prot);
        if (rc != 0) {
            fprintf(stderr, "PF450_ASSET_CACHE_MPROTECT_FAILED target_rc=%d\\n", rc);
            exit(EXIT_FAILURE);
        }
    }""")
# All permission transitions reachable in fixed ELF and internal VDSO/stack
# loading are checked. Preserve the upstream general loader semantics.
p=Path("linux-user/elfload.c")
replace(p,"        target_mprotect(error, guard, PROT_NONE);",
"""        int guard_rc = target_mprotect(error, guard, PROT_NONE);
        if (guard_rc != 0) {
            fprintf(stderr, "PF450_ASSET_STACK_GUARD_FAILED target_rc=%d\\n", guard_rc);
            exit(EXIT_FAILURE);
        }""")
replace(p,
"""                if (target_mprotect(start_page_aligned,
                                    TARGET_PAGE_SIZE,
                                    prot | PAGE_WRITE) == -1) {
                    error_setg_errno(errp, errno,
                                    "Error enabling write access for bss");
                    return false;
                }""",
"""                int rc = target_mprotect(start_page_aligned,
                                         TARGET_PAGE_SIZE, prot | PAGE_WRITE);
                if (rc != 0) {
                    error_setg(errp, "Error enabling bss write target_rc=%d", rc);
                    return false;
                }""")
replace(p,
"""                if (target_mprotect(start_page_aligned,
                                    TARGET_PAGE_SIZE, prot) == -1) {
                    error_setg_errno(errp, errno,
                                    "Error restoring bss first permissions");
                    return false;
                }""",
"""                int rc = target_mprotect(start_page_aligned,
                                         TARGET_PAGE_SIZE, prot);
                if (rc != 0) {
                    error_setg(errp, "Error restoring bss permissions target_rc=%d", rc);
                    return false;
                }""")
replace(p,"    close(src->fd);\n","    if (src->fd >= 0) {\n        close(src->fd);\n    }\n")
replace(p,
"""    target_mprotect(info->start_data, info->end_data - info->start_data,
                    PROT_READ | PROT_EXEC);""",
"""    int vdso_rc = target_mprotect(info->start_data,
                                  info->end_data - info->start_data,
                                  PROT_READ | PROT_EXEC);
    if (vdso_rc != 0) {
        fprintf(stderr, "PF450_ASSET_VDSO_PROTECT_FAILED target_rc=%d\\n", vdso_rc);
        exit(EXIT_FAILURE);
    }""")
replace(p,"        target_mprotect(tramp_page, TARGET_PAGE_SIZE, PROT_READ | PROT_EXEC);",
"""        int tramp_rc = target_mprotect(tramp_page, TARGET_PAGE_SIZE, PROT_READ | PROT_EXEC);
        if (tramp_rc != 0) {
            fprintf(stderr, "PF450_ASSET_SIGTRAMP_PROTECT_FAILED target_rc=%d\\n", tramp_rc);
            exit(EXIT_FAILURE);
        }""")
replace(p,
"""            target_mmap(0, TARGET_PAGE_SIZE, PROT_READ | PROT_EXEC,
                        MAP_FIXED_NOREPLACE | MAP_PRIVATE | MAP_ANONYMOUS,
                        -1, 0);""",
"""            if (target_mmap(0, TARGET_PAGE_SIZE, PROT_READ | PROT_EXEC,
                            MAP_FIXED_NOREPLACE | MAP_PRIVATE | MAP_ANONYMOUS,
                            -1, 0) == -1) {
                return -errno;
            }""")
print("PF450_ASSET_SOURCE_FIXED_CACHE_GUEST_NX_CHECKED_PERMISSION_RETURNS_SPLIT_WX_OK")
