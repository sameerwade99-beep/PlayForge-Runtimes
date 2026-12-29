/* Exact C0 host-only harness. No argument, user import, arbitrary path or
 * native engine choice at runtime. All paths provided by pinned CI build
 * metadata, exact public verification key and engine hash below. */
#include "pf450-c0-supervisor.c"
#ifndef C0_FIXED_ENGINE_PATH
#error Exact CI engine path required
#endif
#ifndef C0_FIXED_FIXTURE_PATH
#error Exact CI signed fixture path required
#endif
const char pf450_c0_fixed_native_engine_path[]=C0_FIXED_ENGINE_PATH;
const uint64_t pf450_c0_fixed_native_engine_size=UINT64_C(14422520);
const uint8_t pf450_c0_fixed_native_engine_sha[32]={
 0x54,0x61,0x85,0xfb,0x1e,0x79,0x9b,0xe7,0x99,0x6c,0x48,0xf4,0x41,0x25,0x81,0xa0,
 0x9a,0x83,0x10,0xc6,0x5e,0x12,0x3e,0xa7,0x6f,0x68,0xe6,0x1b,0x4c,0x20,0x08,0xea
};
static const uint8_t trusted_public_key[32]={
 0x30,0x0f,0xc1,0x5d,0x42,0xa7,0x7b,0xfc,0x22,0x1f,0x6a,0xe7,0xa1,0xf6,0x85,0x1f,
 0xed,0x51,0x4e,0x2d,0x14,0x81,0x6e,0xc9,0x36,0x4c,0x72,0x50,0x96,0x2b,0xbb,0xb5
};
static uint8_t*fixture_read(int dir,const char*name,size_t exact){
 int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return NULL;
 struct stat st,after;uint8_t*b=NULL;size_t at=0;bool ok=false;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||
    (st.st_mode&07777)!=0400||st.st_size!=(off_t)exact)goto done;
 b=malloc(exact);if(!b)goto done;
 while(at<exact){ssize_t n=read(fd,b+at,exact-at);if(n<0&&errno==EINTR)continue;if(n<=0)goto done;at+=(size_t)n;}
 uint8_t tail;ssize_t n;do{n=read(fd,&tail,1);}while(n<0&&errno==EINTR);
 if(n||fstat(fd,&after)||after.st_dev!=st.st_dev||after.st_ino!=st.st_ino||after.st_size!=st.st_size||
    after.st_ctim.tv_sec!=st.st_ctim.tv_sec||after.st_ctim.tv_nsec!=st.st_ctim.tv_nsec)goto done;ok=true;
done:
 if(close(fd))ok=false;if(!ok){free(b);return NULL;}return b;
}
int main(int argc,char**argv){
 (void)argv;if(argc!=1||getuid()==0){puts("PF450_C0_HOST_RUN_BLOCKED_ENTRY");return 1;}
 int dir=open(C0_FIXED_FIXTURE_PATH,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat st;
 if(dir<0||fstat(dir,&st)||st.st_uid!=getuid()||(st.st_mode&07777)!=0500){if(dir>=0)close(dir);puts("PF450_C0_HOST_RUN_BLOCKED_FIXTURE");return 1;}
 uint8_t*cat=fixture_read(dir,"catalogue.bin",37807),*pack=fixture_read(dir,"pack.bin",235182484);
 uint8_t*pub=fixture_read(dir,"catalogue.pub",32),*sig=fixture_read(dir,"catalogue.sig",64);
 bool closed=close(dir)==0;struct pfw_verified_catalogue*verified=NULL;bool ok=false;
 if(!closed||!cat||!pack||!pub||!sig||memcmp(pub,trusted_public_key,32)||
    !pfw_catalogue_verify(cat,37807,sig,64,trusted_public_key,pack,235182484,&verified)){
  puts("PF450_C0_HOST_RUN_BLOCKED_SIGNED_CATALOGUE");goto done;
 }
 puts("PF450_C0_HOST_EXACT_SIGNED_CATALOGUE_VERIFIED");
 struct c0_run_result r=c0_supervisor_run(verified);
 printf("PF450_C0_HOST_RUN_RESULT observed=%d old_reaped=%d client_terminal=%d server_terminal=%d client_owned_reaped=%d server_owned_reaped=%d provider_cleanup=%d frames=%llu last_role=%u last_op=%u complete=%d\n",
  r.observed,r.old_reaped,r.client_reaped,r.server_reaped,r.client_owned_reaped,r.server_owned_reaped,r.provider_cleanup,
  (unsigned long long)r.accepted_frames,r.last_role,r.last_op,r.complete);
 ok=r.complete&&r.observed&&r.old_reaped&&r.client_reaped&&r.server_reaped&&r.client_owned_reaped&&r.server_owned_reaped&&r.provider_cleanup;
 puts(ok?"PF450_C0_ACTUAL_WINE930_HANDSHAKE_COMPLETE_NO_PE_NO_GAME_NO_FPS":"PF450_C0_ACTUAL_WINE930_HANDSHAKE_BLOCKED_NO_PE_NO_GAME_NO_FPS");
done:
 if(verified)pfw_catalogue_close(verified);free(cat);free(pack);free(pub);free(sig);return ok?0:1;
}
