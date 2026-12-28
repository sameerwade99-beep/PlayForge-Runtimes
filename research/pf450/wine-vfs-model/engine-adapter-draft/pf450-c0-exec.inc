/* Exact C0 worker exec snapshot. No native exec call. Trusted worker validates
 * guest source strings against fixed role constants, then asks supervisor
 * by enum only. A successful x64 request freezes and terminates OLD worker. */
static const char*const c0_exec_i386p[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader","/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
static const char*const c0_exec_i386w[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
static const char*const c0_exec_x64p[]={"/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader","/runtime/wine-wow64/lib/wine/x86_64-unix/wine","C:\\pf444.exe",NULL};
static const char*const c0_exec_env[]={
 "PATH=/runtime/wine-wow64/bin","LC_ALL=C","HOME=/home/pf401","TMPDIR=/private-tmp","USER=pf401","LOGNAME=pf401",
 "WINEPREFIX=/runtime/prefix","WINEARCH=win64","WINEDEBUG=-all","WINEDLLOVERRIDES=mscoree,mshtml=;dnsapi=;winex11.drv=",
 "LD_LIBRARY_PATH=/runtime/guest-libs","WINELOADERNOEXEC=1",NULL
};
static bool c0_exec_text(uint64_t a,const char*exact){
 size_t len=strlen(exact)+1;uint8_t s[256];
 if(len>sizeof(s)||!c0_guest_copy_in(a,s,len))return false;return !memcmp(s,exact,len);
}
static bool c0_exec_vector(uint64_t a,const char*const*expected,unsigned count){
 uint8_t p[8];if(!a||count>12||a>UINT64_MAX-8u*(count+1u))return false;
 for(unsigned i=0;i<=count;i++){
  if(!c0_guest_copy_in(a+8u*i,p,8))return false;uint64_t v=c0_u64(p);
  if(i==count)return v==0;if(!v||!c0_exec_text(v,expected[i]))return false;
 }return false;
}
static abi_long c0_worker_exec(uint64_t path,uint64_t argv,uint64_t envp){
 if(c0_role!=C0_ROLE_WRAPPER)pf450_c0_stop("EXEC_ROLE");c0_fd_init();
 for(unsigned i=0;i<3;i++)if(!pfw_fd_valid(&c0_fds,i)||memcmp(c0_fds.slot[i],c0_stdio_tokens[i],16))pf450_c0_stop("EXEC_STDIO");
 for(unsigned i=3;i<PFW_HANDLES_MAX;i++)if(pfw_fd_valid(&c0_fds,i))pf450_c0_stop("EXEC_EXTRA_FD");
 unsigned attempt=0;const char*const*expected=NULL;
 if(c0_exec_text(path,c0_exec_i386p[0])){attempt=C0_EXEC_I386_PRE;expected=c0_exec_i386p;}
 else if(c0_exec_text(path,c0_exec_i386w[0])){attempt=C0_EXEC_I386_WINE;expected=c0_exec_i386w;}
 else if(c0_exec_text(path,c0_exec_x64p[0])){attempt=C0_EXEC_X64_PRE;expected=c0_exec_x64p;}
 if(!expected||!c0_exec_vector(argv,expected,attempt==C0_EXEC_I386_WINE?2:3)||!c0_exec_vector(envp,c0_exec_env,12))pf450_c0_stop("EXEC_SNAPSHOT");
 uint8_t q[96]={0},r[96];c0_p32(q,attempt);uint32_t e=pf450_c0_control(C0_EXEC_REQUEST,q,r);
 if(attempt!=C0_EXEC_X64_PRE){if(e!=TARGET_ENOENT||!c0_zero(r+4,92))pf450_c0_stop("EXEC_I386_EXPECTED_ABSENT");return -TARGET_ENOENT;}
 if(e||c0_zero(r+4,16)||!c0_zero(r+20,76))pf450_c0_stop("EXEC_FREEZE_DENIED");
 /* Parent observes exact old channel EOF, pidfd exit73 and reaps it.
  * No guest or host execve, no worker-side launch, no old peer reuse. */
 fprintf(stderr,"PF450_C0_FIXED_WRAPPER_FROZEN\\n");_exit(C0_EXIT_FROZEN);
}
