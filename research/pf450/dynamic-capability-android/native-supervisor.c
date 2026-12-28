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
#include <dirent.h>
#include <elf.h>
#include <inttypes.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <android/sharedmem.h>
#include "pf450-alias-pause.h"
#include "pf450-dynamic-pins.h"
#include "../lifecycle/pf_sha256.h"
#include "pf_supervisor_pins.h"
#define CAP 65536
#define LAUNCHER "libpf450_dyn_launcher.so"
#define PACKAGE "/com.playforge.pf450.dynamicresearch-"
enum outcome{OK=0,NX_OK=1,CANCEL=2,OWNER=3,TIMEOUT=4,BLOCKED=5};
enum mode{POSITIVE=0,NX=1,PAUSE=2};
enum stage{ST_INPUT=1,ST_CREATE,ST_PROTECT,ST_SPAWN,ST_PREMAP,ST_ALIAS,ST_META,ST_PACK,ST_DYNAMIC_READY,ST_MAPS,ST_FINISH};
struct identity{uint64_t dev,ino;mode_t type;};
struct dyn_result{int outcome,stage,error,pid[2],status[2],reaped[2],eof[2],maps[2],closed,alias,rx[2],api_before,api_after,typed,source_closed;};
typedef bool(*observe_fn)(void*,int,pid_t,int,pid_t);
struct child{int in[2],out[2],err[2],pack[2],pidfd;pid_t pid;size_t sent,used_out,used_err;char *ob,*eb;struct identity known[10];};
static _Thread_local bool close_error;
static void cf(int*p){if(*p>=0){if(close(*p))close_error=true;*p=-1;}}
static int64_t now(void){struct timespec t;return clock_gettime(CLOCK_MONOTONIC,&t)?-1:(int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static bool id(int fd,struct identity*i){struct stat s;if(fstat(fd,&s))return false;i->dev=s.st_dev;i->ino=s.st_ino;i->type=s.st_mode&S_IFMT;return i->ino!=0;}
static bool equal(struct identity a,struct identity b){return a.dev==b.dev&&a.ino==b.ino&&a.type==b.type;}
static bool fifo_ro(int fd){struct identity i;int f=fcntl(fd,F_GETFL);return f>=0&&(f&O_ACCMODE)==O_RDONLY&&id(fd,&i)&&i.type==S_IFIFO;}
static ssize_t write_nosig(int fd,const void*b,size_t n){
    sigset_t set,old,p;sigemptyset(&set);sigaddset(&set,SIGPIPE);if(pthread_sigmask(SIG_BLOCK,&set,&old)){errno=EIO;return -1;}
    bool pending=!sigpending(&p)&&sigismember(&p,SIGPIPE)==1;ssize_t r;do{r=write(fd,b,n);}while(r<0&&errno==EINTR);int e=errno;
    if(r<0&&e==EPIPE&&!pending){struct timespec t={0,0};sigtimedwait(&set,NULL,&t);}
    if(pthread_sigmask(SIG_SETMASK,&old,NULL)){errno=EIO;return -1;}errno=e;return r;
}
static bool wr(int fd,const void*b,size_t n){return write_nosig(fd,b,n)==(ssize_t)n;}
static bool nb(int fd){int f=fcntl(fd,F_GETFL);return f>=0&&!fcntl(fd,F_SETFL,f|O_NONBLOCK);}
static bool hash_bytes(const unsigned char*b,size_t n,const char*pin){
    pf_sha h;unsigned char out[32];char hex[65];pf_sha_init(&h);pf_sha_update(&h,b,n);pf_sha_final(&h,out);
    for(int i=0;i<32;i++)snprintf(hex+2*i,3,"%02x",out[i]);return !strcmp(hex,pin);
}
static bool exact_pack(const unsigned char*b,size_t n){
    return b&&n==PF_PACK_SIZE&&hash_bytes(b,n,PF_PACK_SHA)&&
    hash_bytes(b,PF_CLIENT_SIZE,PF_CLIENT_SHA)&&hash_bytes(b+PF_CLIENT_SIZE,PF_SERVER_SIZE,PF_SERVER_SHA)&&
    hash_bytes(b+PF_CLIENT_SIZE+PF_SERVER_SIZE,PF_INTERP_SIZE,PF_INTERP_SHA)&&
    hash_bytes(b+PF_CLIENT_SIZE+PF_SERVER_SIZE+PF_INTERP_SIZE,PF_DSO_SIZE,PF_DSO_SHA)&&hash_bytes(b+n-8,8,PF_DATA_SHA);
}
static bool launcher_path(const char*dir,char path[PATH_MAX]){
    struct stat a,b,c;char hash[65];if(!dir||strstr(dir,"/../")||strstr(dir,"/./")||lstat(dir,&a)||!S_ISDIR(a.st_mode)||(a.st_mode&0022)||(a.st_uid!=0&&a.st_uid!=1000))return false;
    const char suffix[]="/lib/arm64",*pkg=strstr(dir,PACKAGE);size_t n=strlen(dir);
    if(strncmp(dir,"/data/app/",10)||!pkg||n<sizeof(suffix)-1||strcmp(dir+n-(sizeof(suffix)-1),suffix)||strchr(pkg+sizeof(PACKAGE)-1,'/')!=dir+n-(sizeof(suffix)-1))return false;
    if(snprintf(path,PATH_MAX,"%s/%s",dir,LAUNCHER)>=(int)PATH_MAX||lstat(path,&a)||!S_ISREG(a.st_mode)||(a.st_mode&(S_ISUID|S_ISGID|0022))||!(a.st_mode&0111)||(a.st_uid!=0&&a.st_uid!=1000))return false;
    int f=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(f<0)return false;
    bool ok=!fstat(f,&b)&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&b.st_size==PF_LAUNCHER_SIZE&&!pf_hash_fd(f,PF_LAUNCHER_SIZE,hash)&&!strcmp(hash,PF_LAUNCHER_SHA)&&!fstat(f,&c)&&b.st_dev==c.st_dev&&b.st_ino==c.st_ino&&b.st_mode==c.st_mode;
    return close(f)==0&&ok;
}
static bool mkpipe(int p[2]){return pipe2(p,O_CLOEXEC)==0;}
static int launch(const char*path,int role,const int*fds,int count,pid_t*pid){
    int held[10];for(int i=0;i<10;i++)held[i]=-1;posix_spawn_file_actions_t a;posix_spawnattr_t at;bool ia=false,it=false;int e=EINVAL;
    for(int i=0;i<count;i++){held[i]=fcntl(fds[i],F_DUPFD_CLOEXEC,32);if(held[i]<0){e=errno;goto done;}}
    if((e=posix_spawn_file_actions_init(&a)))goto done;ia=true;if((e=posix_spawnattr_init(&at)))goto done;it=true;
    for(int i=0;i<count;i++)if((e=posix_spawn_file_actions_adddup2(&a,held[i],i)))goto done;
    if((e=posix_spawnattr_setflags(&at,POSIX_SPAWN_CLOEXEC_DEFAULT)))goto done;
    char pp[32];snprintf(pp,sizeof(pp),"%ld",(long)getpid());char *argv[]={(char*)path,role?(char*)"--pf450-dyn-server":(char*)"--pf450-dyn-client",pp,NULL},*env[]={"LC_ALL=C",NULL};
    e=posix_spawn(pid,path,&a,&at,argv,env);
done:if(ia)posix_spawn_file_actions_destroy(&a);if(it)posix_spawnattr_destroy(&at);for(int i=0;i<10;i++)cf(&held[i]);return e;
}
static bool wait_exact(pid_t p,int*st,int ms){int64_t end=now()+ms;while(now()<end){pid_t w=waitpid(p,st,WNOHANG);if(w==p)return true;if(w<0&&errno!=EINTR)return false;struct timespec t={0,10000000};nanosleep(&t,NULL);}return false;}
/* Read only own exact child maps; no paths or addresses exposed in report. */
struct row{uint64_t lo,hi,off,ino;unsigned maj,min;char perm[5];bool anon,jit;};
struct maps{struct row rows[512];size_t n;};
static bool getmaps(pid_t pid,struct maps*m){
    char p[64];snprintf(p,sizeof(p),"/proc/%ld/maps",(long)pid);FILE*f=fopen(p,"re");if(!f)return false;
    char*line=NULL;size_t cap=0,total=0;ssize_t n;bool ok=true;m->n=0;
    while((n=getline(&line,&cap,f))>=0){total+=(size_t)n;if(total>CAP||m->n>=512){ok=false;break;}struct row*r=&m->rows[m->n];int pos=0;
        if(sscanf(line,"%" SCNx64 "-%" SCNx64 " %4s %" SCNx64 " %x:%x %" SCNu64 "%n",&r->lo,&r->hi,r->perm,&r->off,&r->maj,&r->min,&r->ino,&pos)!=7||r->hi<=r->lo||strlen(r->perm)!=4||(r->perm[1]=='w'&&r->perm[2]=='x')){ok=false;break;}
        char*x=line+pos;while(*x==' '||*x=='\t')x++;r->anon=*x=='\n'||!*x||!strncmp(x,"[anon:",6);r->jit=!strcmp(x,"/memfd:tcg-jit (deleted)\n");
        if(strstr(x,"base.apk")||strstr(x,"fixed-pack.data")){ok=false;break;}m->n++;
    }
    if(ferror(f))ok=false;free(line);if(fclose(f))ok=false;return ok&&m->n;
}
static bool exact_rw(const struct maps*m,uint64_t addr,uint64_t len,uint64_t off){
    if(!addr||(addr&4095)||len>UINT64_MAX-addr)return false;bool found=false;for(size_t i=0;i<m->n;i++){const struct row*r=&m->rows[i];if(r->lo<addr+len&&r->hi>addr){if(found||r->lo!=addr||r->hi-addr!=len||r->off!=off||strcmp(r->perm,"rw-s"))return false;found=true;}}return found;
}
static bool data_range(const struct maps*m,uint64_t lo,uint64_t hi){
    if(hi<=lo)return false;while(lo<hi){const struct row*r=NULL;for(size_t i=0;i<m->n;i++)if(m->rows[i].lo<=lo&&lo<m->rows[i].hi){if(r)return false;r=&m->rows[i];}
        if(!r||r->perm[2]=='x'||!r->anon)return false;lo=r->hi<hi?r->hi:hi;}return true;
}
static bool split_wx(const struct maps*m){
    for(size_t i=0;i<m->n;i++)for(size_t j=0;j<m->n;j++){const struct row*a=&m->rows[i],*b=&m->rows[j];if(a->jit&&b->jit&&a->ino&&a->ino==b->ino&&a->maj==b->maj&&a->min==b->min&&a->perm[1]=='w'&&a->perm[2]!='x'&&b->perm[1]!='w'&&b->perm[2]=='x')return true;}return false;
}
static bool line_number(const char*s,const char*key,uint64_t*value){
    const char*p=s;size_t k=strlen(key);bool seen=false;while((p=strstr(p,key))!=NULL){if(p!=s&&p[-1]!='\n'){p+=k;continue;}
        if(seen)return false;char*end;errno=0;unsigned long long v=strtoull(p+k,&end,16);if(errno||end==p+k||*end!='\n')return false;*value=v;seen=true;p=end;}return seen;
}
static bool exact_line(const char*s,const char*line){const char*p=strstr(s,line);return p&&(p==s||p[-1]=='\n')&&!strstr(p+strlen(line),line);}
static bool elf_maps(const struct maps*m,const unsigned char*b,size_t n,uint64_t bias){
    Elf64_Ehdr h;if(n<sizeof(h))return false;memcpy(&h,b,sizeof(h));if(memcmp(h.e_ident,ELFMAG,SELFMAG)||h.e_ident[EI_CLASS]!=ELFCLASS64||h.e_machine!=EM_X86_64||h.e_phentsize!=sizeof(Elf64_Phdr)||!h.e_phnum||h.e_phnum>16||h.e_phoff>n||h.e_phnum>(n-h.e_phoff)/sizeof(Elf64_Phdr))return false;
    for(unsigned i=0;i<h.e_phnum;i++){Elf64_Phdr p;memcpy(&p,b+h.e_phoff+i*sizeof(p),sizeof(p));if(p.p_type==PT_LOAD&&p.p_memsz){if(p.p_vaddr>UINT64_MAX-bias||p.p_memsz>UINT64_MAX-bias-p.p_vaddr||!data_range(m,bias+p.p_vaddr,bias+p.p_vaddr+p.p_memsz))return false;}}return true;
}
static bool dso_maps(const struct maps*m,const char*s,uint64_t base){
    const char*key="PF450_DYN_DSO_MAP=0x",*p=s;size_t count=0,k=strlen(key);while((p=strstr(p,key))!=NULL){if(p!=s&&p[-1]!='\n'){p+=k;continue;}char*e;errno=0;uint64_t a=strtoull(p+k,&e,16);if(errno||e==p+k||*e!=':')return false;char*f;errno=0;uint64_t n=strtoull(e+1,&f,10);if(errno||f==e+1||*f!='\n'||!n||a>UINT64_MAX-base||n>UINT64_MAX-base-a||!data_range(m,base+a,base+a+n)||++count>16)return false;p=f;}return count>0;
}
/* Strict exact child FD inventory: known original descriptors, received
 * fixed pipe/socket identities only, bounded internal eventfd/epoll.
 * The character shared object's identity is checked by mapped alias, not inode. */
static bool post_fds(const struct child*c,int role,const struct identity*client,mode_t scratch_type){
    char dir[64];snprintf(dir,sizeof(dir),"/proc/%ld/fd",(long)c->pid);DIR*d=opendir(dir);if(!d)return false;
    unsigned known=0,imports=0,internal=0,total=0;bool ok=true;struct dirent*e;errno=0;
    while((e=readdir(d))){if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;char*end;long fd=strtol(e->d_name,&end,10);if(*end||fd<0||fd>255||++total>16){ok=false;break;}
        char p[96],target[256];snprintf(p,sizeof(p),"%s/%ld",dir,fd);ssize_t q=readlink(p,target,sizeof(target)-1);if(q<=0||q>=(ssize_t)sizeof(target)-1){ok=false;break;}target[q]=0;struct stat st;if(stat(p,&st)){ok=false;break;}struct identity x={st.st_dev,st.st_ino,st.st_mode&S_IFMT};
        if(equal(x,c->known[3])){ok=false;break;}
        if(fd==0||fd==1||fd==2||fd==4||(role==0&&fd>=6&&fd<=9)){if(!equal(x,c->known[fd])){ok=false;break;}known|=1u<<fd;}
        else if(fd==5){if(x.type!=scratch_type){ok=false;break;}known|=1u<<fd;}
        else if(role==1&&equal(x,client[6])&&!(imports&1)){imports|=1;}
        else if(role==1&&equal(x,client[8])&&!(imports&2)){imports|=2;}
        else if((!strcmp(target,"anon_inode:[eventfd]")||!strcmp(target,"anon_inode:[eventpoll]"))&&++internal<=2){}
        else{ok=false;break;}errno=0;
    }
    if(errno)ok=false;if(closedir(d))ok=false;unsigned expected=role?0x37:0x3f7;return ok&&known==expected&&imports==(role?3:0);
}
static bool dynamic_maps(const struct child*c,int role,const unsigned char*pack,const struct identity*client,mode_t scratch_type){
    uint64_t base=0,main=0,interp=0,scratch=0,meta=0;struct maps*m=calloc(1,sizeof(*m));if(!m)return false;
    bool ok=line_number(c->eb,"PF450_DYN_HOST_GUEST_BASE=0x",&base)&&line_number(c->eb,"PF450_DYN_MAIN_BIAS=0x",&main)&&line_number(c->eb,"PF450_DYN_INTERP_BIAS=0x",&interp)&&line_number(c->eb,"PF450_DYN_SCRATCH_ADDR=0x",&scratch)&&line_number(c->eb,"PF450_DYN_ANDROID_META_ADDR=0x",&meta)&&main<=UINT64_MAX-base&&interp<=UINT64_MAX-base&&scratch<=UINT64_MAX-base&&
        getmaps(c->pid,m)&&elf_maps(m,pack+(role?PF_CLIENT_SIZE:0),role?PF_SERVER_SIZE:PF_CLIENT_SIZE,base+main)&&elf_maps(m,pack+PF_CLIENT_SIZE+PF_SERVER_SIZE,PF_INTERP_SIZE,base+interp)&&dso_maps(m,c->eb,base)&&exact_rw(m,base+scratch,4096,0)&&exact_rw(m,meta,4096,4096)&&split_wx(m)&&post_fds(c,role,client,scratch_type);
    free(m);return ok;
}
static bool consume(int*fd,char*b,size_t*used){for(;;){ssize_t n=read(*fd,b+*used,CAP-*used);if(n>0){*used+=(size_t)n;b[*used]=0;if(*used==CAP)return false;continue;}if(n==0){cf(fd);return true;}if(errno==EINTR)continue;return errno==EAGAIN||errno==EWOULDBLOCK;}}
static void child_init(struct child*c){memset(c,0,sizeof(*c));for(int i=0;i<2;i++)c->in[i]=c->out[i]=c->err[i]=c->pack[i]=-1;c->pidfd=-1;c->pid=-1;}
struct dyn_result pf450_dynamic_run(const char*dir,const unsigned char*pack,size_t n,int control,int mode,int timeout,observe_fn observe,void*ctx){
    close_error=false;struct dyn_result r={.outcome=BLOCKED,.stage=ST_INPUT,.pid={-1,-1},.status={-1,-1}};struct child c[2];child_init(&c[0]);child_init(&c[1]);
    int shm=-1,peer[2]={-1,-1},typed[2]={-1,-1},pp[2]={-1,-1};void*mem=MAP_FAILED;char path[PATH_MAX];struct identity pipeid,sockid;uint64_t nonce[2]={0};struct stat st;
    if(sysconf(_SC_PAGESIZE)!=4096||mode<0||mode>2||timeout<500||timeout>30000||!fifo_ro(control)||!exact_pack(pack,n)||!launcher_path(dir,path))goto done;
    int64_t deadline=now()+timeout;
    r.stage=ST_CREATE;shm=ASharedMemory_create("PF450_DYN_INERT",8192);if(shm<0||fstat(shm,&st)||(r.api_before=ASharedMemory_getSize(shm))!=8192||(!S_ISCHR(st.st_mode)&&!S_ISREG(st.st_mode))){r.error=errno;goto done;}
    r.stage=ST_PROTECT;if(ASharedMemory_setProt(shm,PROT_READ|PROT_WRITE)){r.error=errno;goto done;}void*rx=mmap(NULL,4096,PROT_READ|PROT_EXEC,MAP_SHARED,shm,0);
    if(rx!=MAP_FAILED){munmap(rx,4096);r.error=EACCES;goto done;}if(errno!=EPERM&&errno!=EACCES){r.error=errno;goto done;}
    mem=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_SHARED,shm,0);if(mem==MAP_FAILED){r.error=errno;goto done;}memset(mem,0,8192);
    int yes=1;if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,peer)||setsockopt(peer[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))||setsockopt(peer[1],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))||socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,typed)||!mkpipe(pp)||!id(pp[0],&pipeid)||!id(typed[0],&sockid)){r.error=errno;goto done;}
    r.stage=ST_SPAWN;for(int i=0;i<2;i++){
        struct child*p=&c[i];p->ob=calloc(CAP+1,1);p->eb=calloc(CAP+1,1);if(!p->ob||!p->eb||!mkpipe(p->in)||!mkpipe(p->out)||!mkpipe(p->err)||!mkpipe(p->pack))goto done;
        int f[]={p->in[0],p->out[1],p->err[1],p->pack[0],peer[i],shm,pp[0],pp[1],typed[0],typed[1]};int count=i?6:10;
        for(int j=0;j<count;j++)if(!id(f[j],&p->known[j]))goto done;int e=launch(path,i,f,count,&p->pid);if(e){r.error=e;goto done;}r.pid[i]=p->pid;p->pidfd=pidfd_open(p->pid,0);if(p->pidfd<0)goto done;
        cf(&p->in[0]);cf(&p->out[1]);cf(&p->err[1]);cf(&p->pack[0]);if(!nb(p->out[0])||!nb(p->err[0])||!nb(p->pack[1]))goto done;
    }
    for(int i=0;i<2;i++){cf(&peer[i]);cf(&typed[i]);cf(&pp[i]);uint64_t h[]={UINT64_C(0x504634353044594e),c[1-i].pid,getuid(),st.st_mode&S_IFMT,8192,pipeid.dev,pipeid.ino,sockid.dev,sockid.ino};if(!wr(c[i].pack[1],h,sizeof(h)))goto done;}
    r.stage=ST_PREMAP;bool released=false,done_alias=false;
    for(;;){
        int64_t t=now();if(t<0||t>=deadline){r.outcome=TIMEOUT;goto done;}
        struct pollfd p[7]={{control,POLLIN,0}};for(int i=0;i<2;i++){p[1+i*3]=(struct pollfd){c[i].out[0],POLLIN,0};p[2+i*3]=(struct pollfd){c[i].err[0],POLLIN,0};p[3+i*3]=(struct pollfd){r.stage>=ST_PACK?c[i].pack[1]:-1,POLLOUT,0};}
        int q=poll(p,7,(deadline-t)>100?100:(int)(deadline-t));if(q<0){if(errno==EINTR)continue;goto done;}if(p[0].revents){char x;ssize_t z=read(control,&x,1);r.outcome=z==0?OWNER:z==1&&x=='c'?CANCEL:BLOCKED;goto done;}
        for(int i=0;i<2;i++){
            struct child*x=&c[i];if(x->out[0]>=0&&p[1+i*3].revents&&!consume(&x->out[0],x->ob,&x->used_out))goto done;if(x->err[0]>=0&&p[2+i*3].revents&&!consume(&x->err[0],x->eb,&x->used_err))goto done;
            if(r.stage<ST_MAPS&&(x->out[0]<0||x->err[0]<0||strstr(x->eb,"PF450_DYN_DENY_"))){r.error=EPROTO;goto done;}
            if(r.stage>=ST_PACK&&x->pack[1]>=0&&p[3+i*3].revents){size_t k=n-x->sent;if(k>4096)k=4096;ssize_t z=write_nosig(x->pack[1],pack+x->sent,k);if(z>0)x->sent+=(size_t)z;else if(z<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK)goto done;if(x->sent==n)cf(&x->pack[1]);}
        }
        if(r.stage==ST_PREMAP){uint64_t addr[2]={0};bool seen=true;for(int i=0;i<2;i++)seen&=line_number(c[i].eb,"PF450_DYN_ANDROID_PREMAP_ADDR=0x",&addr[i])&&(strstr(c[i].eb,"PF450_DYN_ANDROID_CHILD_RX_DENIED=1\n")||strstr(c[i].eb,"PF450_DYN_ANDROID_CHILD_RX_DENIED=13\n"));
            if(seen){struct maps*m=calloc(1,sizeof(*m));if(!m)goto done;bool ok=true;for(int i=0;i<2;i++){r.rx[i]=strstr(c[i].eb,"PF450_DYN_ANDROID_CHILD_RX_DENIED=13\n")?13:1;ok&=getmaps(c[i].pid,m)&&exact_rw(m,addr[i],8192,0);}free(m);
                if(!ok||!pf450_alias_zero(mem)||getrandom(nonce,sizeof(nonce),0)!=(ssize_t)sizeof(nonce)||!nonce[0]||!nonce[1]||nonce[0]==nonce[1])goto done;for(int j=0;j<2;j++)pf450_alias_write(mem,j,0,nonce[j]);if(!wr(c[0].in[1],"r",1)||!wr(c[1].in[1],"r",1))goto done;r.stage=ST_ALIAS;}}
        if(r.stage==ST_ALIAS&&exact_line(c[0].eb,"PF450_DYN_ANDROID_PREALIAS_READY\n")&&exact_line(c[1].eb,"PF450_DYN_ANDROID_PREALIAS_READY\n")){
            if(!pf450_alias_verify(mem,nonce)||!pf450_alias_clear(mem)||!wr(c[0].in[1],"g",1)||!wr(c[1].in[1],"g",1))goto done;done_alias=true;r.stage=ST_META;}
        if(r.stage==ST_META){uint64_t x[2]={0};if(line_number(c[0].eb,"PF450_DYN_ANDROID_META_ADDR=0x",&x[0])&&line_number(c[1].eb,"PF450_DYN_ANDROID_META_ADDR=0x",&x[1])&&exact_line(c[0].eb,"PF450_DYN_ANDROID_PREALIAS_CLEARED\n")&&exact_line(c[1].eb,"PF450_DYN_ANDROID_PREALIAS_CLEARED\n"))r.stage=ST_PACK;}
        if(r.stage==ST_PACK&&c[0].pack[1]<0&&c[1].pack[1]<0)r.stage=ST_DYNAMIC_READY;
        if(r.stage==ST_DYNAMIC_READY&&exact_line(c[0].ob,"PF450_DYNAMIC_CLIENT_CAPS_READY\n")&&exact_line(c[1].ob,"PF450_DYNAMIC_SERVER_CAPS_READY\n")){
            if(!done_alias||!exact_line(c[0].eb,"PF450_DYN_FIXED_PACK_SOURCE_CLOSED_TYPED_CAPS_OK\n")||!exact_line(c[1].eb,"PF450_DYN_FIXED_PACK_SOURCE_CLOSED_TYPED_CAPS_OK\n")||!exact_line(c[0].eb,"PF450_DYN_PINNED_INTERPRETER_CACHE_LOADED\n")||!exact_line(c[1].eb,"PF450_DYN_PINNED_INTERPRETER_CACHE_LOADED\n")||__atomic_load_n((uint64_t*)mem,__ATOMIC_ACQUIRE)!=UINT64_C(0x12345679)||__atomic_load_n((uint64_t*)((uint8_t*)mem+4096),__ATOMIC_ACQUIRE)!=7||(r.api_after=ASharedMemory_getSize(shm))!=8192)goto done;
            for(int i=0;i<2;i++)if(!(r.maps[i]=dynamic_maps(&c[i],i,pack,c[0].known,st.st_mode&S_IFMT)))goto done;r.alias=r.typed=r.source_closed=1;r.stage=ST_MAPS;
            if(observe&&!observe(ctx,c[0].pidfd,c[0].pid,c[1].pidfd,c[1].pid))goto done;
            if(mode!=PAUSE){if(!wr(c[0].in[1],mode==NX?"n":"y",1)||!wr(c[1].in[1],"y",1))goto done;cf(&c[0].in[1]);cf(&c[1].in[1]);released=true;}
        }
        if(r.stage==ST_MAPS&&released&&c[0].out[0]<0&&c[0].err[0]<0&&c[1].out[0]<0&&c[1].err[0]<0){
            for(int i=0;i<2;i++){r.eof[i]=1;r.reaped[i]=wait_exact(c[i].pid,&r.status[i],500);}
            if(!r.reaped[0]||!r.reaped[1]||r.status[1]||strstr(c[0].ob,"PF450_DYNAMIC_NX_UNEXPECTED"))goto done;
            if(mode==POSITIVE&&r.status[0]==0)r.outcome=OK;else if(mode==NX&&WIFSIGNALED(r.status[0])&&WTERMSIG(r.status[0])==SIGSEGV)r.outcome=NX_OK;else goto done;r.stage=ST_FINISH;r.error=0;goto done;
        }
    }
done:
    for(int i=0;i<2;i++){struct child*p=&c[i];if(p->pid>0&&!r.reaped[i]){if(p->pidfd>=0)pidfd_send_signal(p->pidfd,SIGKILL,NULL,0);else kill(p->pid,SIGKILL);r.reaped[i]=wait_exact(p->pid,&r.status[i],2000);if(!r.reaped[i])r.outcome=BLOCKED;}cf(&p->pidfd);cf(&peer[i]);cf(&typed[i]);cf(&pp[i]);for(int j=0;j<2;j++){cf(&p->in[j]);cf(&p->out[j]);cf(&p->err[j]);cf(&p->pack[j]);}free(p->ob);free(p->eb);}
    r.closed=!close_error;if(mem!=MAP_FAILED&&munmap(mem,8192))r.closed=0;if(shm>=0&&close(shm))r.closed=0;if(!r.closed)r.outcome=BLOCKED;return r;
}
