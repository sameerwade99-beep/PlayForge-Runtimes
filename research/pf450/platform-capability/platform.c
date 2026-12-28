#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/sharedmem.h>
#endif
#define SZ 8192
#define MAGIC 0x34504643u
struct ident{uint64_t dev,ino;};
struct handshake{uint32_t magic,pid,uid; struct ident mem,pipe,sock;};
enum {ST_PAGE=1,ST_CREATE,ST_SIZE,ST_PROTECT,ST_RX,ST_RW,ST_IPC,ST_SPAWN,ST_READY,ST_MAPS,ST_FINISH};
enum {OK=0,CANCEL=2,OWNER=3,TIMEOUT=4,BLOCKED=5,RX_ALLOWED=6};
struct fd_telemetry {int32_t magic,kind,fd,error,flags,type,stat_error;};
#define TEL_MAGIC 0x50465431
struct result {int outcome,stage,error,pid[2],status[2],reaped[2],eof[2],maps[2],closed;int shm_type,shm_size,protect_error,rx_error;struct fd_telemetry tel[2];};
typedef bool (*observe_fn)(void *,int,pid_t,int,pid_t);
static _Thread_local bool close_error;
static void cf(int *p){if(*p>=0){if(close(*p))close_error=true;*p=-1;}}
static int64_t now(void){struct timespec t;return clock_gettime(CLOCK_MONOTONIC,&t)?-1:(int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static bool ident(int fd,struct ident *i){struct stat s;if(fstat(fd,&s))return false;i->dev=s.st_dev;i->ino=s.st_ino;return i->ino!=0;}
static bool same(int fd,struct ident i){struct ident x;return ident(fd,&x)&&x.dev==i.dev&&x.ino==i.ino;}
static bool fifo_ro(int fd){struct stat s;int f=fcntl(fd,F_GETFL);return f>=0&&(f&O_ACCMODE)==O_RDONLY&&!fstat(fd,&s)&&S_ISFIFO(s.st_mode);}
static bool unix_stream(int fd){struct sockaddr_storage a;socklen_t n=sizeof(a);int v; socklen_t l=sizeof(v);return !getsockname(fd,(void*)&a,&n)&&a.ss_family==AF_UNIX&&!getsockopt(fd,SOL_SOCKET,SO_TYPE,&v,&l)&&v==SOCK_STREAM;}
static bool wr(int fd,const void *b,size_t n){sigset_t s,o,p;sigemptyset(&s);sigaddset(&s,SIGPIPE);if(pthread_sigmask(SIG_BLOCK,&s,&o))return false;bool pending=!sigpending(&p)&&sigismember(&p,SIGPIPE)==1;ssize_t r;do{r=write(fd,b,n);}while(r<0&&errno==EINTR);int e=errno;if(r<0&&e==EPIPE&&!pending){struct timespec t={0,0};sigtimedwait(&s,NULL,&t);}bool ok=!pthread_sigmask(SIG_SETMASK,&o,NULL)&&r==(ssize_t)n;errno=e;return ok;}
static bool rd(int fd,void *b,size_t n){size_t done=0;while(done<n){ssize_t x=read(fd,(char*)b+done,n-done);if(x<0&&errno==EINTR)continue;if(x<=0)return false;done+=(size_t)x;}return true;}
static size_t shm_size(int fd){
#ifdef __ANDROID__
return ASharedMemory_getSize(fd);
#else
struct stat s;return fstat(fd,&s)?0:(size_t)s.st_size;
#endif
}
#ifndef PF_CHILD
static int shm_new(void){
#ifdef __ANDROID__
return ASharedMemory_create("PF450_INERT_SCRATCH",SZ);
#else
#ifdef PF_HOST_RX_ALLOWED
char p[]="/tmp/pf450-platform-XXXXXX";
#else
char p[]="/dev/shm/pf450-platform-XXXXXX";
#endif
int f=mkostemp(p,O_CLOEXEC);if(f<0)return -1;if(unlink(p)||ftruncate(f,SZ)){int e=errno;close(f);errno=e;return -1;}return f;
#endif
}
static int shm_protect(int f){
#ifdef __ANDROID__
return ASharedMemory_setProt(f,PROT_READ|PROT_WRITE);
#else
(void)f;return 0; /* host noexec tmpfs analogue only */
#endif
}
#endif
static bool two_rights(int fd,const struct handshake *h,bool send,int *a,int *b){
    unsigned char marker=MAGIC&255;
    struct iovec io={.iov_base=&marker,.iov_len=1};
    union {struct cmsghdr hdr;unsigned char buf[CMSG_SPACE(2*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))];} c={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=c.buf,.msg_controllen=sizeof(c.buf)};
    if(send){m.msg_controllen=CMSG_SPACE(2*sizeof(int));struct cmsghdr *x=CMSG_FIRSTHDR(&m);x->cmsg_level=SOL_SOCKET;x->cmsg_type=SCM_RIGHTS;x->cmsg_len=CMSG_LEN(2*sizeof(int));int f[2]={*a,*b};memcpy(CMSG_DATA(x),f,sizeof(f));return sendmsg(fd,&m,MSG_NOSIGNAL)==1;}
    marker=0;ssize_t r=recvmsg(fd,&m,MSG_CMSG_CLOEXEC);bool creds=false,rights=false,good=r==1&&marker==(MAGIC&255)&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    *a=*b=-1;
    for(struct cmsghdr*x=CMSG_FIRSTHDR(&m);x;x=CMSG_NXTHDR(&m,x)){
        if(x->cmsg_level!=SOL_SOCKET){good=false;continue;}
        if(x->cmsg_type==SCM_RIGHTS){size_t n=(x->cmsg_len-CMSG_LEN(0))/sizeof(int);int *f=(void*)CMSG_DATA(x);
            if(n==2&&!rights){*a=f[0];*b=f[1];rights=true;}else{good=false;for(size_t j=0;j<n;j++)close(f[j]);}}
        else if(x->cmsg_type==SCM_CREDENTIALS&&x->cmsg_len==CMSG_LEN(sizeof(struct ucred))&&!creds){struct ucred u;memcpy(&u,CMSG_DATA(x),sizeof(u));creds=u.pid==(pid_t)h->pid&&u.uid==(uid_t)h->uid;}
        else good=false;
    }
    return good&&rights&&creds;
}
#ifdef PF_CHILD
static int fd_denied(int kind,int fd,int flags,int e){
    struct stat st;struct fd_telemetry t={.magic=TEL_MAGIC,.kind=kind,.fd=fd,.error=e,.flags=flags};
    if(fstat(fd,&st))t.stat_error=errno;else t.type=st.st_mode&S_IFMT;
    /* Fixed metadata only. No path, content, use of extra FD or close/ignore. */
    (void)wr(1,&t,sizeof(t));return 66;
}
int main(int argc,char **argv){
    if(argc!=3||strlen(argv[1])!=1||(argv[1][0]!='0'&&argv[1][0]!='1'))return 64;
    char *end;long pp=strtol(argv[2],&end,10);if(*end||pp<=1||getppid()!=pp||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=pp||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 65;
    int role=argv[1][0]-'0',count=role?5:7;
    for(int i=0;i<count;i++){errno=0;int v=fcntl(i,F_GETFD),e=errno;if(v<0)return fd_denied(1,i,v,e);}
    for(int i=count;i<256;i++){errno=0;int v=fcntl(i,F_GETFD),e=errno;if(v>=0)return fd_denied(2,i,v,e);if(e!=EBADF)return fd_denied(3,i,v,e);}
    struct handshake h;
    if(!rd(0,&h,sizeof(h))||h.magic!=MAGIC||h.pid<=1||h.uid!=getuid()||!same(3,h.mem)||shm_size(3)!=SZ||!unix_stream(4))return 67;
    uint32_t *p=mmap(NULL,SZ,PROT_READ|PROT_WRITE,MAP_SHARED,3,0);if(p==MAP_FAILED)return 68;
    bool ok=false;int a=-1,b=-1;char x;
    if(!role){
        a=5;b=6;
        if(!same(a,h.pipe)||!same(b,h.sock)||!fifo_ro(a)||!unix_stream(b))goto done;
        __atomic_store_n(p,0x12345678u,__ATOMIC_RELEASE);
        if(!two_rights(4,&h,true,&a,&b)||!rd(4,&x,1)||x!='R'||__atomic_load_n(p,__ATOMIC_ACQUIRE)!=0x87654321u)goto done;
    }else{
        if(!two_rights(4,&h,false,&a,&b)||!same(a,h.pipe)||!same(b,h.sock)||!fifo_ro(a)||!unix_stream(b)||!rd(a,&x,1)||x!='P'||!rd(b,&x,1)||x!='U'||__atomic_load_n(p,__ATOMIC_ACQUIRE)!=0x12345678u)goto done;
        __atomic_store_n(p,0x87654321u,__ATOMIC_RELEASE);
        if(!wr(4,"R",1))goto done;
    }
    cf(&a);cf(&b);
    if(!wr(1,"READY\n",6)||!rd(0,&x,1)||x!='y')goto done;
    ok=true;
done:cf(&a);cf(&b);if(munmap(p,SZ))ok=false;if(close(3))ok=false;if(close(4))ok=false;return ok&&!close_error?0:69;
}
#else
#include "pf_sha256.h"
#include "platform-pins.h"
static bool child_path(const char *dir,char out[PATH_MAX]){
    struct stat s,a,b;char hash[65];
    if(!dir||strstr(dir,"/../")||strstr(dir,"/./")||lstat(dir,&s)||!S_ISDIR(s.st_mode)||(s.st_mode&0022))return false;
#ifdef __ANDROID__
    const char suffix[]="/lib/arm64",needle[]="/com.playforge.pf450.platformtelemetry-";const char *pkg=strstr(dir,needle);size_t n=strlen(dir);
    if(strncmp(dir,"/data/app/",10)||!pkg||n<sizeof(suffix)-1||strcmp(dir+n-(sizeof(suffix)-1),suffix)||strchr(pkg+sizeof(needle)-1,'/')!=dir+n-(sizeof(suffix)-1)||(s.st_uid!=0&&s.st_uid!=1000)||s.st_uid==getuid())return false;
#else
    if(strcmp(dir,PF_HOST_NATIVE_DIR)||s.st_uid!=getuid())return false;
#endif
    if(snprintf(out,PATH_MAX,"%s/libpf450_platform_child.so",dir)>=(int)PATH_MAX||lstat(out,&s)||!S_ISREG(s.st_mode)||(s.st_mode&(S_ISUID|S_ISGID|0022))||!(s.st_mode&0111))return false;
#ifdef __ANDROID__
    if(s.st_uid!=0&&s.st_uid!=1000)return false;
#endif
    int fd=open(out,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return false;
    bool ok=!fstat(fd,&a)&&a.st_dev==s.st_dev&&a.st_ino==s.st_ino&&a.st_size==PF_CHILD_SIZE&&!pf_hash_fd(fd,PF_CHILD_SIZE,hash)&&!strcmp(hash,PF_CHILD_SHA)&&!fstat(fd,&b)&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_size==b.st_size;
    return close(fd)==0&&ok;
}
static bool maps(pid_t pid,struct ident id){
    char p[64];snprintf(p,sizeof(p),"/proc/%ld/maps",(long)pid);FILE *f=fopen(p,"re");if(!f)return false;
    char *line=NULL;size_t cap=0,total=0;ssize_t n;bool seen=false,ok=true;
    while((n=getline(&line,&cap,f))>=0){total+=(size_t)n;if(total>65536){ok=false;break;}unsigned long l,h,o;unsigned maj,min;unsigned long long ino;char perm[5]={0};
        if(sscanf(line,"%lx-%lx %4s %lx %x:%x %llu",&l,&h,perm,&o,&maj,&min,&ino)!=7||h<=l||(perm[1]=='w'&&perm[2]=='x')){ok=false;break;}
        if(ino==id.ino&&major((dev_t)id.dev)==maj&&minor((dev_t)id.dev)==min){if(strcmp(perm,"rw-s")||h-l!=SZ||o){ok=false;break;}seen=true;}
    }
    if(ferror(f))ok=false;free(line);if(fclose(f))ok=false;return ok&&seen;
}
static int spawn_child(const char *path,int role,const int *fds,int count,pid_t *pid){
    int held[7];for(int i=0;i<7;i++)held[i]=-1;
    posix_spawn_file_actions_t a;posix_spawnattr_t at;bool ia=false,it=false;int e=EINVAL;
    for(int i=0;i<count;i++){held[i]=fcntl(fds[i],F_DUPFD_CLOEXEC,16);if(held[i]<0){e=errno;goto end;}}
    if((e=posix_spawn_file_actions_init(&a)))goto end;ia=true;if((e=posix_spawnattr_init(&at)))goto end;it=true;
    for(int i=0;i<count;i++)if((e=posix_spawn_file_actions_adddup2(&a,held[i],i)))goto end;
#ifdef __ANDROID__
    if((e=posix_spawnattr_setflags(&at,POSIX_SPAWN_CLOEXEC_DEFAULT)))goto end;
#else
    #if defined(PF_HOST_EXTRA_FD)
    if((e=posix_spawn_file_actions_adddup2(&a,held[0],count)))goto end;
    if((e=posix_spawn_file_actions_addclosefrom_np(&a,count+1)))goto end;
#else
    if((e=posix_spawn_file_actions_addclosefrom_np(&a,count)))goto end;
#if defined(PF_HOST_MISSING_FD)
    if((e=posix_spawn_file_actions_addclose(&a,count-1)))goto end;
#endif
#endif
#endif
    char pp[32],rr[2]={(char)('0'+role),0};snprintf(pp,sizeof(pp),"%ld",(long)getpid());char *argv[]={(char*)path,rr,pp,NULL},*env[]={"LC_ALL=C",NULL};
    e=posix_spawn(pid,path,&a,&at,argv,env);
end:if(ia)posix_spawn_file_actions_destroy(&a);if(it)posix_spawnattr_destroy(&at);for(int i=0;i<7;i++)cf(&held[i]);return e;
}
static bool wait_exact(pid_t p,int *st,int timeout){int64_t end=now()+timeout;while(now()<end){pid_t w=waitpid(p,st,WNOHANG);if(w==p)return true;if(w<0&&errno!=EINTR)return false;struct timespec t={0,10000000};nanosleep(&t,NULL);}return false;}
struct result platform_run(const char *dir,int control,bool pause,int timeout,observe_fn observe,void *ctx){
    close_error=false;
    struct result r={.outcome=BLOCKED,.stage=ST_PAGE,.pid={-1,-1},.status={-1,-1}};
    int shm=-1,peer[2]={-1,-1},typed[2]={-1,-1},pp[2]={-1,-1},in[2][2]={{-1,-1},{-1,-1}},out[2][2]={{-1,-1},{-1,-1}},pidfd[2]={-1,-1},nullfd=-1;
    void *mem=MAP_FAILED;char path[PATH_MAX];struct handshake h[2]={0};int64_t deadline=now()+timeout;
    if(sysconf(_SC_PAGESIZE)!=4096||timeout<100||timeout>15000||!fifo_ro(control)||!child_path(dir,path)){r.error=EINVAL;goto done;}
    r.stage=ST_CREATE;shm=shm_new();if(shm<0){r.error=errno;goto done;}
    r.stage=ST_SIZE;struct stat shmst;if(fstat(shm,&shmst)){r.error=errno;goto done;}r.shm_type=shmst.st_mode&S_IFMT;r.shm_size=shmst.st_size>=0&&shmst.st_size<=INT_MAX?(int)shmst.st_size:-1;if(shm_size(shm)!=SZ||!ident(shm,&h[0].mem)||(fcntl(shm,F_GETFL)&O_ACCMODE)!=O_RDWR){r.error=EINVAL;goto done;}
    r.stage=ST_PROTECT;if(shm_protect(shm)){r.protect_error=r.error=errno;goto done;}
    r.stage=ST_RX;mem=mmap(NULL,4096,PROT_READ|PROT_EXEC,MAP_SHARED,shm,0);
    if(mem!=MAP_FAILED){r.outcome=RX_ALLOWED;if(munmap(mem,4096)){r.outcome=BLOCKED;r.error=errno;}mem=MAP_FAILED;goto done;}
    r.rx_error=r.error=errno;if(r.error!=EACCES&&r.error!=EPERM)goto done;
    r.stage=ST_RW;mem=mmap(NULL,SZ,PROT_READ|PROT_WRITE,MAP_SHARED,shm,0);if(mem==MAP_FAILED){r.error=errno;goto done;}memset(mem,0,SZ);
    r.stage=ST_IPC;int one=1;
    if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,peer)||setsockopt(peer[1],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))||socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,typed)||pipe2(pp,O_CLOEXEC)||!ident(pp[0],&h[0].pipe)||!ident(typed[0],&h[0].sock)||!wr(pp[1],"P",1)||!wr(typed[1],"U",1)){r.error=errno;goto done;}
    cf(&pp[1]);cf(&typed[1]);h[1]=h[0];h[0].magic=h[1].magic=MAGIC;h[0].uid=h[1].uid=getuid();
    r.stage=ST_SPAWN;nullfd=open("/dev/null",O_WRONLY|O_CLOEXEC);if(nullfd<0){r.error=errno;goto done;}
    for(int i=0;i<2;i++){
        if(pipe2(in[i],O_CLOEXEC)||pipe2(out[i],O_CLOEXEC)){r.error=errno;goto done;}
        int f[]={in[i][0],out[i][1],nullfd,shm,peer[i],pp[0],typed[0]};pid_t p;
        int e=spawn_child(path,i,f,i?5:7,&p);if(e){r.error=e;goto done;}r.pid[i]=p;pidfd[i]=pidfd_open(p,0);if(pidfd[i]<0){r.error=errno;goto done;}
        cf(&in[i][0]);cf(&out[i][1]);
    }
    cf(&peer[0]);cf(&peer[1]);cf(&pp[0]);cf(&typed[0]);cf(&nullfd);
    h[0].pid=r.pid[1];h[1].pid=r.pid[0];
#if !defined(__ANDROID__) && defined(PF_HOST_WRONG_PEER)
    h[1].pid=getpid();
#endif
    r.stage=ST_READY;char ready[2][sizeof(struct fd_telemetry)+1]={{0},{0}};size_t got[2]={0,0};bool sent=false,denied=false;int64_t drain_deadline=0;
    if(!wr(in[0][1],&h[0],sizeof(h[0]))||!wr(in[1][1],&h[1],sizeof(h[1]))){r.error=errno;denied=true;drain_deadline=now()+300;}
    for(;;){
        int64_t t=now();if(t<0||t>=deadline){r.outcome=denied?BLOCKED:TIMEOUT;goto done;}if(denied&&t>=drain_deadline){r.error=EPROTO;goto done;}
        struct pollfd p[3]={{control,POLLIN,0},{out[0][0],POLLIN,0},{out[1][0],POLLIN,0}};
        int n=poll(p,3,(int)(deadline-t)>100?100:(int)(deadline-t));if(n<0){if(errno==EINTR)continue;r.error=errno;goto done;}
        if(p[0].revents){char c;ssize_t z=read(control,&c,1);r.outcome=z==0?OWNER:z==1&&c=='c'?CANCEL:BLOCKED;goto done;}
        for(int i=0;i<2;i++)if(out[i][0]>=0&&p[i+1].revents){
            char b[sizeof(struct fd_telemetry)+1];ssize_t z=read(out[i][0],b,sizeof(b));if(z<0){r.error=errno;goto done;}
            if(z==0){cf(&out[i][0]);r.eof[i]=1;if(!sent&&!denied){denied=true;drain_deadline=now()+300;}}
            else{
                if(sent||got[i]+(size_t)z>sizeof(struct fd_telemetry)){r.error=EPROTO;goto done;}
                memcpy(ready[i]+got[i],b,(size_t)z);got[i]+=(size_t)z;
                if(got[i]==sizeof(struct fd_telemetry)){
                    struct fd_telemetry x;memcpy(&x,ready[i],sizeof(x));
                    int count=i?5:7;
                    bool expected=x.magic==TEL_MAGIC&&x.kind>=1&&x.kind<=3&&x.fd>=0&&x.fd<256&&
                        ((x.kind==1&&x.fd<count&&x.flags<0)||(x.kind==2&&x.fd>=count&&x.flags>=0)||(x.kind==3&&x.fd>=count&&x.flags<0&&x.error!=EBADF))&&
                        x.error>=0&&x.stat_error>=0&&(x.type==0||x.type==S_IFREG||x.type==S_IFCHR||x.type==S_IFBLK||x.type==S_IFDIR||x.type==S_IFIFO||x.type==S_IFSOCK||x.type==S_IFLNK);
                    if(!expected){r.error=EPROTO;goto done;}
                    r.tel[i]=x;
                    if(!denied){denied=true;drain_deadline=now()+300;}
                }
            }
        }
        if(denied&&r.eof[0]&&r.eof[1]){r.error=EPROTO;goto done;}
        if(!denied&&!sent&&got[0]==6&&got[1]==6){
            if(strcmp(ready[0],"READY\n")||strcmp(ready[1],"READY\n")||__atomic_load_n((uint32_t*)mem,__ATOMIC_ACQUIRE)!=0x87654321u){r.error=EPROTO;goto done;}
            r.stage=ST_MAPS;for(int i=0;i<2;i++)if(!(r.maps[i]=maps(r.pid[i],h[0].mem))){r.error=EACCES;goto done;}
            if(observe&&!observe(ctx,pidfd[0],r.pid[0],pidfd[1],r.pid[1])){r.error=EPROTO;goto done;}
            sent=true;if(!pause){if(!wr(in[0][1],"y",1)||!wr(in[1][1],"y",1)){r.error=EPIPE;goto done;}cf(&in[0][1]);cf(&in[1][1]);}
        }
        if(sent&&r.eof[0]&&r.eof[1]){
            for(int i=0;i<2;i++)r.reaped[i]=wait_exact(r.pid[i],&r.status[i],500);
            if(!r.reaped[0]||!r.reaped[1]||r.status[0]||r.status[1]){r.error=EPROTO;goto done;}
            r.stage=ST_FINISH;r.outcome=OK;r.error=0;goto done;
        }
    }
done:
    for(int i=0;i<2;i++){
        if(r.pid[i]>0&&!r.reaped[i]){if(pidfd[i]>=0)pidfd_send_signal(pidfd[i],SIGKILL,NULL,0);else kill(r.pid[i],SIGKILL);r.reaped[i]=wait_exact(r.pid[i],&r.status[i],2000);if(!r.reaped[i])r.outcome=BLOCKED;}
        cf(&pidfd[i]);cf(&peer[i]);cf(&typed[i]);cf(&pp[i]);cf(&in[i][0]);cf(&in[i][1]);cf(&out[i][0]);cf(&out[i][1]);
    }
    cf(&nullfd);r.closed=!close_error;if(mem!=MAP_FAILED&&munmap(mem,SZ))r.closed=0;if(shm>=0&&close(shm))r.closed=0;if(!r.closed)r.outcome=BLOCKED;return r;
}
#endif
