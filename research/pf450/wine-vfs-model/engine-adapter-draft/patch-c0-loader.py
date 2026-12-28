# SOURCE DRAFT ONLY. No executable entry point: the complete typed dispatcher
# and supervisor must be reviewed before any patch is applied to an engine.
from pathlib import Path

if __name__ == '__main__':
    raise SystemExit('C0 source draft only; do not apply')

def review_candidate_only():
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
    """#include "pf450-c0-boot.inc"
    int main(int argc, char **argv, char **envp)""")
    replace(p,"    int execfd;\n","")
    replace(p,"    bool preserve_argv0;\n\n    error_init(argv[0]);",
    """    bool preserve_argv0;
        size_t fixed_length = 0;
        uint8_t *fixed_cache = pf450_dyn_start(argc, argv, envp, &fixed_length);
        char *fixed_argv[] = {argv[0], (char *)pf450_c0_exec_path(), NULL, NULL};
        if (fixed_cache) {
            argc = 2;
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
        g_strlcpy(real_exec_path, pf450_c0_exec_path(), sizeof(real_exec_path));""")
    replace(p,"    preserve_argv0 = !!(qemu_getauxval(AT_FLAGS) & AT_FLAGS_PRESERVE_ARGV0);","    preserve_argv0 = false;")
    replace(p,"        cpu_model = get_elf_cpu_model(get_elf_eflags(execfd));",
    "        cpu_model = get_elf_cpu_model(0); /* fixed verified x86 ELF e_flags=0 */")
    replace(p,
    """    ret = loader_exec(execfd, exec_path, target_argv, target_environ,
                          info, &bprm);""",
    """    ret = pf450_loader_exec_cache(fixed_cache, fixed_length, exec_path,
                                      target_argv, target_environ, info, &bprm);
        bprm.src.cache = NULL;
        bprm.src.cache_size = 0;
        /* Pack stays pinned for virtual library/data reads. */
        fixed_cache = NULL;
        if (ret == 0) {
            fprintf(stderr, "PF450_DYN_HOST_GUEST_BASE=0x%" PRIxPTR "\\n",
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
    replace(p,'#include "qapi/error.h"','#include "qapi/error.h"\nextern unsigned c0_role;\nextern const char *pf450_c0_exec_path(void);\nextern const uint8_t *pf450_dyn_image(int,size_t *);')
    replace(p,"bool imgsrc_read(void *dst, off_t offset, size_t len,",
    """int pf450_loader_exec_cache(const uint8_t *data,size_t length,
                                 const char *filename,char **argv,char **envp,
                                 struct image_info *infop,struct linux_binprm *bprm)
    {
        size_t exact_length = 0;
        unsigned id = c0_role == 1 ? 162 : c0_role == 2 ? 163 : c0_role == 3 ? 172 : 0;
        const uint8_t *exact = pf450_dyn_image(id, &exact_length);
        /* Bootstrap verified whole pack and every member, pinned read-only. */
        if (!data || !id || data != exact || length != exact_length ||
            length < BPRM_BUF_SIZE || length > UINT_MAX ||
            strcmp(filename, pf450_c0_exec_path())) {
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
        bprm->e_uid = 1001;
        bprm->e_gid = 1001;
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
    # Dynamic interpreter is exactly the signed immutable pack cache; no host path open.
    p=Path("linux-user/elfload.c")
    replace(p,"static void load_elf_interp(const char *filename, struct image_info *info,\n                            char bprm_buf[BPRM_BUF_SIZE])\n{\n    struct elfhdr ehdr;\n    ImageSource src;\n    int fd, retval;\n    Error *err = NULL;\n\n    fd = open(path(filename), O_RDONLY);\n    if (fd < 0) {\n        error_setg_file_open(&err, errno, filename);\n        error_report_err(err);\n        exit(-1);\n    }\n\n    retval = read(fd, bprm_buf, BPRM_BUF_SIZE);\n    if (retval < 0) {\n        error_setg_errno(&err, errno, \"Error reading file header\");\n        error_reportf_err(err, \"%s: \", filename);\n        exit(-1);\n    }\n\n    src.fd = fd;\n    src.cache = bprm_buf;\n    src.cache_size = retval;\n\n    load_elf_image(filename, &src, info, &ehdr, NULL);\n}","extern const uint8_t *pf450_dyn_image(int id,size_t *length);\nstatic void load_elf_interp(const char *filename, struct image_info *info,\n                            char bprm_buf[BPRM_BUF_SIZE])\n{\n    struct elfhdr ehdr;\n    size_t length = 0;\n    const uint8_t *cache = pf450_dyn_image(9,&length);\n    (void)bprm_buf;\n    if (strcmp(filename,\"/lib64/ld-linux-x86-64.so.2\") || !cache ||\n        length < BPRM_BUF_SIZE || length > UINT_MAX) {\n        fprintf(stderr,\"PF450_DYN_DENY_INTERPRETER\\n\");\n        exit(64);\n    }\n    ImageSource src = {.fd=-1,.cache=cache,.cache_size=length};\n    load_elf_image(filename,&src,info,&ehdr,NULL);\n    fprintf(stderr,\"PF450_DYN_PINNED_INTERPRETER_CACHE_LOADED\\n\");\n}")
    replace(p,"    load_elf_image(bprm->filename, &bprm->src, info, &ehdr, &elf_interpreter);","    load_elf_image(bprm->filename, &bprm->src, info, &ehdr, &elf_interpreter);\n    fprintf(stderr,\"PF450_DYN_MAIN_BIAS=0x%\" PRIx64 \"\\n\",(uint64_t)info->load_bias);")
    replace(p,'        load_elf_interp(elf_interpreter, &interp_info, bprm->buf);',
              '        load_elf_interp(elf_interpreter, &interp_info, bprm->buf);\n        fprintf(stderr,"PF450_DYN_INTERP_BIAS=0x%" PRIx64 "\\n",(uint64_t)interp_info.load_bias);')
    
    # Replace host environment/argv and filesystem-prefix scanner in fixed scope.
    p=Path("linux-user/main.c")
    replace(p,"    int target_argc;\\n    int i;\\n","")
    replace(p,"    init_paths(interp_prefix);","    /* C0: no host prefix scan. */")
    replace(p,"    target_environ = envlist_to_environ(envlist, NULL);",
              "    target_environ = pf450_c0_env();")
    replace(p,"""    target_argc = argc - optind;
        target_argv = g_new0(char *, target_argc + 1);
    
        /*
         * If argv0 is specified (using '-0' switch) we replace
         * argv[0] pointer with the given one.
         */
        i = 0;
        if (argv0 != NULL) {
            target_argv[i++] = strdup(argv0);
        }
        for (; i < target_argc; i++) {
            target_argv[i] = strdup(argv[optind + i]);
        }
        target_argv[target_argc] = NULL;""",
              "    target_argv = pf450_c0_argv();")
    p=Path("linux-user/elfload.c")
    for name,expr in (("UID","getuid()"),("EUID","geteuid()"),("GID","getgid()"),("EGID","getegid()")):
        replace(p,f"    NEW_AUX_ENT(AT_{name}, (abi_ulong) {expr});",f"    NEW_AUX_ENT(AT_{name}, (abi_ulong) 1001);")
    replace(p,"    NEW_AUX_ENT(AT_SECURE, (abi_ulong) qemu_getauxval(AT_SECURE));",
              "    NEW_AUX_ENT(AT_SECURE, (abi_ulong) 0);")
    # This is NOT a buildable integration: the dispatch and supervisor must be
    # completed together before applying to an engine tree. No stock guest
    # dispatcher is safe for execution. Fail source integration intentionally.
    raise SystemExit("C0 SOURCE DRAFT ONLY: no typed complete dispatcher/supervisor")
    