/* Exact fixed dynamic pack and typed preopened host capabilities. Android adaptation preserves host gate.
 * No Android memfd producer, generic path, arbitrary guest or native exec. */
#include "qemu/osdep.h"
#include "pf450-dynamic-pins.h"
#ifdef __ANDROID__
#include "pf450-alias-pause.h"
#endif
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <stdatomic.h>
#ifdef __ANDROID__
_Static_assert(ATOMIC_LLONG_LOCK_FREE==2,"native shared offset must be lock free");
#endif
#include <sys/prctl.h>
#include <signal.h>
int pf450_role;
uint8_t *pf450_pack;
uint64_t pf450_peer_pid,pf450_peer_uid,pf450_pipe_dev,pf450_pipe_ino,pf450_sock_dev,pf450_sock_ino;
_Atomic uint64_t *pf450_shared_offset;
static void die_cap(const char *why){fprintf(stderr,"PF450_DYN_DENY_%s errno=%d\n",why,errno);exit(64);}
static bool fifo(int n,int mode){struct stat s;int f=fcntl(n,F_GETFL);return f>=0&&(f&O_ACCMODE)==mode&&!fstat(n,&s)&&S_ISFIFO(s.st_mode);}
static bool unix_stream(int n){
    int t=0;socklen_t size=sizeof(t);struct sockaddr_storage a;socklen_t as=sizeof(a);
    return !getsockopt(n,SOL_SOCKET,SO_TYPE,&t,&size)&&t==SOCK_STREAM&&!getsockname(n,(struct sockaddr*)&a,&as)&&a.ss_family==AF_UNIX;
}
static bool inventory(int end){
    DIR *d=opendir("/proc/self/fd");if(!d)return false;
    unsigned seen=0;int own=dirfd(d);struct dirent *e;bool ok=true;errno=0;
    while((e=readdir(d))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char *p;long n=strtol(e->d_name,&p,10);
        if(*p||n<0||n>INT_MAX){ok=false;break;}
        if(n==own)continue;
        if(n>end||(seen&(1u<<n))){ok=false;break;}seen|=1u<<n;errno=0;
    }
    if(errno)ok=false;
    if(closedir(d))ok=false;
    return ok&&seen==((1u<<(end+1))-1);
}
static void exact_read(void *data,size_t length){
    uint8_t *p=data;size_t n=0;
    while(n<length){ssize_t r=read(3,p+n,length-n);if(r<0&&errno==EINTR)continue;if(r<=0)die_cap("SOURCE_TRUNCATED");n+=r;}
}
#ifdef __ANDROID__
static bool one_input(unsigned char expected){
    unsigned char x;ssize_t n;
    do{n=read(0,&x,1);}while(n<0&&errno==EINTR);
    return n==1&&x==expected;
}
static void android_alias_preflight(void){
    if(sysconf(_SC_PAGESIZE)!=PF450_ALIAS_PAGE)die_cap("ANDROID_PAGE");
    void *rx=mmap(NULL,PF450_ALIAS_PAGE,PROT_READ|PROT_EXEC,MAP_SHARED,5,0);
    if(rx!=MAP_FAILED){munmap(rx,PF450_ALIAS_PAGE);die_cap("ANDROID_RX_ALLOWED");}
    int e=errno;if(e!=EPERM&&e!=EACCES)die_cap("ANDROID_RX_UNKNOWN");
    void *p=mmap(NULL,PF450_ALIAS_SIZE,PROT_READ|PROT_WRITE,MAP_SHARED,5,0);
    if(p==MAP_FAILED||!pf450_alias_zero(p))die_cap("ANDROID_SCRATCH_INITIAL");
    fprintf(stderr,"PF450_DYN_ANDROID_PREMAP_ADDR=0x%" PRIxPTR "\n",(uintptr_t)p);
    fprintf(stderr,"PF450_DYN_ANDROID_CHILD_RX_DENIED=%d\n",e);
    if(!one_input('r')||!pf450_alias_respond(p,pf450_role-1))die_cap("ANDROID_ALIAS_RESPONSE");
    fprintf(stderr,"PF450_DYN_ANDROID_PREALIAS_READY\n");
    if(!one_input('g')||!pf450_alias_zero(p)||munmap(p,PF450_ALIAS_SIZE))die_cap("ANDROID_ALIAS_RESET");
    fprintf(stderr,"PF450_DYN_ANDROID_PREALIAS_CLEARED\n");
}
#endif
static bool match_fd(int fd,uint64_t dev,uint64_t ino){
    struct stat st;return !fstat(fd,&st)&&(uint64_t)st.st_dev==dev&&(uint64_t)st.st_ino==ino;
}
const uint8_t *pf450_dyn_image(int id,size_t *length){
    static const size_t sizes[]={0,PF_CLIENT_SIZE,PF_SERVER_SIZE,PF_INTERP_SIZE,PF_DSO_SIZE,8};
    static const size_t offsets[]={0,0,PF_CLIENT_SIZE,PF_CLIENT_SIZE+PF_SERVER_SIZE,PF_CLIENT_SIZE+PF_SERVER_SIZE+PF_INTERP_SIZE,PF_CLIENT_SIZE+PF_SERVER_SIZE+PF_INTERP_SIZE+PF_DSO_SIZE};
    if(id<1||id>5||!pf450_pack||!length)return NULL;
    *length=sizes[id];return pf450_pack+offsets[id];
}
static uint8_t *pf450_dyn_start(int argc,char **argv,char **envp,size_t *length){
    bool version=argc==2&&!strcmp(argv[1],"--version");
    if(argc!=2||(!version&&strcmp(argv[1],"--pf450-dyn-client")&&strcmp(argv[1],"--pf450-dyn-server")))die_cap("ARGS");
    if(!envp||!envp[0]||strcmp(envp[0],"LC_ALL=C")||envp[1])die_cap("ENV");
    pf450_role=version?0:(!strcmp(argv[1],"--pf450-dyn-client")?1:2);
    if(!inventory(version?2:pf450_role==1?9:5)||!fifo(0,O_RDONLY)||!fifo(1,O_WRONLY)||!fifo(2,O_WRONLY))die_cap("INVENTORY");
    if(version)return NULL;
    int ps=0;if(prctl(PR_GET_PDEATHSIG,&ps,0,0,0)||ps!=SIGKILL||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)die_cap("LIFETIME");
    if(!fifo(3,O_RDONLY)||!unix_stream(4))die_cap("PEER");
    struct stat st;int fl=fcntl(5,F_GETFL);
    if(fl<0||(fl&O_ACCMODE)!=O_RDWR||fstat(5,&st))die_cap("SCRATCH");
#ifdef __ANDROID__
    if(!S_ISCHR(st.st_mode)&&!S_ISREG(st.st_mode))die_cap("SCRATCH_TYPE");
#else
    if(!S_ISREG(st.st_mode)||st.st_size!=8192||st.st_uid!=getuid()||(st.st_mode&07777)!=0600||st.st_nlink!=0)die_cap("SCRATCH");
#endif
    uint64_t h[9];exact_read(h,sizeof(h));
    if(h[0]!=0x504634353044594eULL||h[1]<=1||h[1]>INT_MAX||h[2]!=getuid()||
       !h[5]||!h[6]||!h[7]||!h[8])die_cap("HEADER");
#ifdef __ANDROID__
    if(h[3]!=(uint64_t)(st.st_mode&S_IFMT)||h[4]!=PF450_ALIAS_SIZE)die_cap("ANDROID_HEADER");
#else
    if(h[3]!=(uint64_t)st.st_dev||h[4]!=(uint64_t)st.st_ino)die_cap("HEADER");
#endif
    pf450_peer_pid=h[1];pf450_peer_uid=h[2];pf450_pipe_dev=h[5];pf450_pipe_ino=h[6];pf450_sock_dev=h[7];pf450_sock_ino=h[8];
    if(pf450_role==1&&(!fifo(6,O_RDONLY)||!fifo(7,O_WRONLY)||!match_fd(6,h[5],h[6])||!match_fd(7,h[5],h[6])||!unix_stream(8)||!unix_stream(9)||!match_fd(8,h[7],h[8])))die_cap("CAP_IDENTITY");
    int yes=1;if(setsockopt(4,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)))die_cap("CREDENTIALS");
    #ifdef __ANDROID__
    android_alias_preflight();
#endif
    pf450_shared_offset=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,5,4096);
    if(pf450_shared_offset==MAP_FAILED)die_cap("SCRATCH_METADATA");
#ifdef __ANDROID__
    if(!atomic_is_lock_free(pf450_shared_offset)||atomic_load(pf450_shared_offset)!=0)die_cap("ANDROID_METADATA_INITIAL");
    fprintf(stderr,"PF450_DYN_ANDROID_META_ADDR=0x%" PRIxPTR "\n",(uintptr_t)pf450_shared_offset);
#endif
    pf450_pack=g_malloc(PF_PACK_SIZE);exact_read(pf450_pack,PF_PACK_SIZE);
    uint8_t extra;ssize_t n;do{n=read(3,&extra,1);}while(n<0&&errno==EINTR);
    if(n!=0||close(3))die_cap("SOURCE_END");
    GChecksum *sum=g_checksum_new(G_CHECKSUM_SHA256);if(!sum)die_cap("HASH_ALLOC");
    g_checksum_update(sum,pf450_pack,PF_PACK_SIZE);
    bool ok=!strcmp(g_checksum_get_string(sum),PF_PACK_SHA);g_checksum_free(sum);
    if(!ok)die_cap("PACK_SHA");
    fprintf(stderr,"PF450_DYN_FIXED_PACK_SOURCE_CLOSED_TYPED_CAPS_OK\n");
    return (uint8_t*)pf450_dyn_image(pf450_role,length);
}
