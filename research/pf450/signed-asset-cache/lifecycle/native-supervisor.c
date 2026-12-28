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
#include <sys/pidfd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../../lifecycle/pf_sha256.h"
#include "pf450-asset-pins.h"
#include <elf.h>
#include <dirent.h>
#include "pf_supervisor_pins.h"
#define PF_LAUNCHER "libplayforge_pf450_launcher.so"
#define CAP 65536
enum pf_mode{PF_VERSION,PF_POSITIVE,PF_NX,PF_PAUSE};
enum pf_outcome{PF_OK,PF_NX_OK,PF_CANCELLED,PF_OWNER_DIED,PF_TIMEOUT,PF_BLOCKED};
struct pf_result{enum pf_outcome outcome;int status;bool reaped,eof,maps;pid_t pid;int error;};

static int64_t now_ms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static bool fd_fifo(int fd){struct stat s;return fd>=0&&!fstat(fd,&s)&&S_ISFIFO(s.st_mode);}
static bool native_dir_ok(const char *dir){
    struct stat s;if(!dir||lstat(dir,&s)||!S_ISDIR(s.st_mode)||(s.st_mode&0022)||strstr(dir,"/../")||strstr(dir,"/./"))return false;
#ifdef __ANDROID__
    const char suffix[]="/lib/arm64", needle[]="/com.playforge.pf450.assetresearch-";
    size_t len=strlen(dir);const char *pkg=strstr(dir,needle);
    return !strncmp(dir,"/data/app/",10)&&len>=sizeof(suffix)-1&&!strcmp(dir+len-(sizeof(suffix)-1),suffix)&&pkg&&strchr(pkg+sizeof(needle)-1,'/')==dir+len-(sizeof(suffix)-1)&&(s.st_uid==0||s.st_uid==1000)&&s.st_uid!=getuid();
#else
    return !strcmp(dir,PF_HOST_NATIVE_DIR)&&s.st_uid==getuid();
#endif
}
static int pipe_make(int p[2]){return pipe2(p,O_CLOEXEC);}
static void close_fd(int *f){if(*f>=0){close(*f);*f=-1;}}
static bool source_closed(pid_t pid){
    char path[64];if(snprintf(path,sizeof(path),"/proc/%ld/fd",(long)pid)>=(int)sizeof(path))return false;
    DIR *d=opendir(path);if(!d)return false;bool ok=true;struct dirent *e;errno=0;
    while((e=readdir(d))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char *end;long n=strtol(e->d_name,&end,10);
        if(*end||n<0||n>INT_MAX){ok=false;break;}
        if(n<=2)continue;
        char link[PATH_MAX],target[PATH_MAX];
        if(snprintf(link,sizeof(link),"%s/%ld",path,n)>=(int)sizeof(link)){ok=false;break;}
        ssize_t k=readlink(link,target,sizeof(target)-1);
        if(k<0||k>=(ssize_t)sizeof(target)-1){ok=false;break;}
        target[k]=0;
        if(strstr(target,".apk")||strstr(target,"guest.data")||strstr(target,"fixture.bin")||strstr(target,"base-resource.zip")||n==3){ok=false;break;}
        errno=0;
    }
    if(errno)ok=false;
    if(closedir(d))ok=false;
    return ok;
}
struct range{uint64_t lo,hi,next;};
static bool add_range(struct range *rs,size_t *nr,uint64_t base,uint64_t va,uint64_t size){
    if(*nr>=17||!size||va>UINT64_MAX-base||size>UINT64_MAX-base-va)return false;
    rs[*nr]=(struct range){base+va,base+va+size,base+va};(*nr)++;return true;
}
static bool map_check(pid_t pid,const unsigned char *asset,uint64_t base,uint64_t addr){
    Elf64_Ehdr h;memcpy(&h,asset,sizeof(h));
    if(h.e_phentsize!=sizeof(Elf64_Phdr)||h.e_phnum>16||h.e_phoff>PF450_ASSET_SIZE||h.e_phnum>(PF450_ASSET_SIZE-h.e_phoff)/sizeof(Elf64_Phdr))return false;
    struct range ranges[17];size_t nr=0;
    for(size_t i=0;i<h.e_phnum;i++){Elf64_Phdr p;memcpy(&p,asset+h.e_phoff+i*sizeof(p),sizeof(p));if(p.p_type==PT_LOAD&&p.p_memsz&&!add_range(ranges,&nr,base,p.p_vaddr,p.p_memsz))return false;}
    if(!nr||!add_range(ranges,&nr,base,addr,4096))return false;
    char path[64];if(snprintf(path,sizeof(path),"/proc/%ld/maps",(long)pid)>=(int)sizeof(path))return false;
    FILE *f=fopen(path,"re");if(!f)return false;
    char *line=NULL;size_t alloc=0,total=0;bool ok=true,jw=false,jx=false;
    unsigned jmaj=0,jmin=0;unsigned long long jino=0;unsigned long jrw=0,jrx=0;
    ssize_t n;
    while((n=getline(&line,&alloc,f))>=0){
        total+=(size_t)n;if(total>CAP){ok=false;break;}
        unsigned long lo,hi,off;unsigned maj,min;unsigned long long ino;char perm[5]={0};int pos=0;
        if(sscanf(line,"%lx-%lx %4s %lx %x:%x %llu%n",&lo,&hi,perm,&off,&maj,&min,&ino,&pos)!=7||strlen(perm)!=4||hi<=lo){ok=false;break;}
        if(perm[1]=='w'&&perm[2]=='x'){ok=false;break;}
        const char *p=line+pos;while(*p==' '||*p=='\t')p++;
        if(strstr(p,".apk")||strstr(p,"guest.data")||strstr(p,"fixture.bin")||strstr(p,"base-resource.zip")){ok=false;break;}
        for(size_t i=0;i<nr;i++)if(lo<ranges[i].hi&&hi>ranges[i].lo){
            if(perm[2]=='x'||(strcmp(p,"\n")&&strncmp(p,"[anon:",6))||ino||lo>ranges[i].next){ok=false;break;}
            if(hi>ranges[i].next)ranges[i].next=hi<ranges[i].hi?hi:ranges[i].hi;
        }
        if(!ok)break;
        if(!strcmp(p,"/memfd:tcg-jit (deleted)\n")){
            if(!ino){ok=false;break;}
            if(!jino){jino=ino;jmaj=maj;jmin=min;}
            if(jino!=ino||jmaj!=maj||jmin!=min){ok=false;break;}
            if(perm[1]=='w'&&perm[2]!='x'){jw=true;jrw=lo;}
            if(perm[2]=='x'&&perm[1]!='w'){jx=true;jrx=lo;}
        }
    }
    if(ferror(f))ok=false;
    for(size_t i=0;i<nr;i++)if(ranges[i].next!=ranges[i].hi)ok=false;
    free(line);if(fclose(f))ok=false;return ok&&jw&&jx&&jrw!=jrx&&source_closed(pid);
}
static bool marker_u64(const char *s,const char *marker,bool fixed,uint64_t *v){
    const char *p=strstr(s,marker);if(!p)return false;p+=strlen(marker);
    const char *q=p;while((*q>='0'&&*q<='9')||(*q>='a'&&*q<='f'))q++;
    if(*q!='\n'||q==p||q-p>16||(fixed&&q-p!=16))return false;
    char *end;errno=0;unsigned long long t=strtoull(p,&end,16);
    if(errno||end!=q)return false;
    *v=t;return true;
}
static int read_output(int *fd,char *buf,size_t *used){
    for(;;){ssize_t n=read(*fd,buf+*used,CAP-*used);
        if(n>0){*used+=(size_t)n;buf[*used]=0;if(*used==CAP)return -1;continue;}
        if(n==0){close_fd(fd);return 0;}
        if(errno==EINTR)continue;
        if(errno==EAGAIN||errno==EWOULDBLOCK)return 0;
        return -1;
    }
}
static bool write_safe(int fd,const char *b,size_t n){
    sigset_t set,old,pending;sigemptyset(&set);sigaddset(&set,SIGPIPE);
    if(pthread_sigmask(SIG_BLOCK,&set,&old))return false;
    bool was_pending=false;if(!sigpending(&pending))was_pending=sigismember(&pending,SIGPIPE)==1;
    ssize_t rc=write(fd,b,n);int saved=errno;
    if(rc<0&&saved==EPIPE&&!was_pending){struct timespec z={0,0};sigtimedwait(&set,NULL,&z);}
    if(pthread_sigmask(SIG_SETMASK,&old,NULL))return false;
    errno=saved;return rc==(ssize_t)n;
}
static void kill_reap(pid_t pid,int pidfd,int *status,bool *reaped){
    if(*reaped)return;
    /* Own exact unreaped child cannot have PID reused. Fallback only emergency
       cleanup after pidfd acquisition failed; never a success or continued run. */
    if(pidfd>=0){if(pidfd_send_signal(pidfd,SIGKILL,NULL,0)&&errno!=ESRCH){}}
    else if(pid>1){kill(pid,SIGKILL);}
    int64_t start=now_ms();if(start<0)return;
    int64_t end=start+2000;
    for(;;){
        int64_t now=now_ms();if(now<0||now>=end)return;
        pid_t w=waitpid(pid,status,WNOHANG);
        if(w==pid){*reaped=true;return;}
        if(w<0&&errno!=EINTR)return;
        struct timespec delay={0,10000000};nanosleep(&delay,NULL);
    }
    /* Caller must terminate isolated supervisor if exact reap cannot be proven;
       never report normal or release it as a clean session. */
}
typedef bool (*pf_observe)(void *ctx,int borrowed_pidfd,pid_t pid);
struct pf_result pf450_run_observed(const char *dir,enum pf_mode mode,const unsigned char *asset,size_t length,int control,int timeout_ms,int notify_fd,pf_observe observe,void *ctx){
    struct pf_result r={.outcome=PF_BLOCKED,.status=-1,.pid=-1};
    if(!native_dir_ok(dir)||mode<PF_VERSION||mode>PF_PAUSE||!fd_fifo(control)||timeout_ms<100||timeout_ms>30000)return r;
    bool has_data=mode!=PF_VERSION;
    if((has_data&&(!asset||length!=PF450_ASSET_SIZE))||(!has_data&&(asset||length)))return r;
    if(has_data){pf_sha sha;char digest[65];pf_init(&sha);pf_update(&sha,asset,length);pf_final(&sha,digest);if(strcmp(digest,PF450_ASSET_SHA)){r.error=EBADMSG;return r;}}
    char launch[PATH_MAX];if(snprintf(launch,sizeof(launch),"%s/%s",dir,PF_LAUNCHER)>=(int)sizeof(launch))return r;
    struct stat ls;if(lstat(launch,&ls)||!S_ISREG(ls.st_mode)||(ls.st_mode&(S_ISUID|S_ISGID|0022))||!(ls.st_mode&0111))return r;
#ifdef __ANDROID__
    if(ls.st_uid!=0&&ls.st_uid!=1000)return r;
#else
    if(ls.st_uid!=getuid())return r;
#endif
    int launcher_fd=open(launch,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(launcher_fd<0)return r;
    struct stat initial,after;char hash[65];
    bool launcher_ok=!fstat(launcher_fd,&initial)&&initial.st_dev==ls.st_dev&&initial.st_ino==ls.st_ino&&
        initial.st_mode==ls.st_mode&&initial.st_size==PF_LAUNCHER_SIZE&&!pf_hash_fd(launcher_fd,PF_LAUNCHER_SIZE,hash)&&!strcmp(hash,PF_LAUNCHER_SHA)&&
        !fstat(launcher_fd,&after)&&initial.st_dev==after.st_dev&&initial.st_ino==after.st_ino&&initial.st_mode==after.st_mode;
    if(close(launcher_fd))launcher_ok=false;
    if(!launcher_ok)return r;
    char parent[32];snprintf(parent,sizeof(parent),"%ld",(long)getpid());
    const char *phase=mode==PF_VERSION?"--version":mode==PF_NX?"--pf450-asset-nx":"--pf450-asset-positive";
    char *args[]={launch,(char*)phase,parent,NULL};char *env[]={"LC_ALL=C",NULL};
    int in[2]={-1,-1},out[2]={-1,-1},err[2]={-1,-1},held[4]={-1,-1,-1,-1},source[2]={-1,-1};
    int pidfd=-1;pid_t pid=-1;int flags;
    posix_spawn_file_actions_t act;posix_spawnattr_t attr;bool actok=false,attrok=false;
    char stdout_buf[CAP+1]={0},stderr_buf[CAP+1]={0};size_t used_out=0,used_err=0;
    bool sent=false;size_t delivered=0;int64_t deadline=now_ms();
    if(deadline<0)goto done;
    deadline+=timeout_ms;
    if(pipe_make(in)||pipe_make(out)||pipe_make(err)||(has_data&&pipe_make(source)))goto done;
    if(has_data){flags=fcntl(source[1],F_GETFL);if(flags<0||fcntl(source[1],F_SETFL,flags|O_NONBLOCK))goto done;}
    int input[4]={in[0],out[1],err[1],source[0]}, count=has_data?4:3;
    for(int i=0;i<count;i++){held[i]=fcntl(input[i],F_DUPFD_CLOEXEC,16);if(held[i]<0)goto done;}
    if(posix_spawn_file_actions_init(&act))goto done;
    actok=true;
    if(posix_spawnattr_init(&attr))goto done;
    attrok=true;
    for(int i=0;i<count;i++)if(posix_spawn_file_actions_adddup2(&act,held[i],i))goto done;
#ifdef __ANDROID__
    if(posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT))goto done;
#else
    /* Host-only glibc analogue: close all remaining descriptors after dup actions. */
    if(posix_spawn_file_actions_addclosefrom_np(&act,count))goto done;
#endif
    r.error=posix_spawn(&pid,launch,&act,&attr,args,env);
    if(r.error){pid=-1;goto done;}
    r.pid=pid;
    for(int i=0;i<count;i++)close_fd(&held[i]);
    close_fd(&in[0]);close_fd(&out[1]);close_fd(&err[1]);close_fd(&source[0]);
    pidfd=pidfd_open(pid,0);
    if(pidfd<0){r.error=errno;goto done;}
    for(int i=0;i<2;i++){int fd=i?err[0]:out[0];flags=fcntl(fd,F_GETFL);if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK))goto done;}
    if(mode==PF_VERSION||mode==PF_NX)close_fd(&in[1]);
    while(!r.reaped||out[0]>=0||err[0]>=0){
        int64_t now=now_ms();if(now<0)goto done;
        if(now>=deadline){r.outcome=PF_TIMEOUT;goto done;}
        struct pollfd p[5]={{.fd=out[0],.events=POLLIN},{.fd=err[0],.events=POLLIN},{.fd=control,.events=POLLIN},{.fd=r.reaped?-1:pidfd,.events=POLLIN},{.fd=source[1],.events=POLLOUT}};
        int wait=(int)(deadline-now);if(wait>100)wait=100;
        int q=poll(p,5,wait);if(q<0){if(errno==EINTR)continue;goto done;}
        if(p[2].revents&(POLLIN|POLLHUP|POLLERR)){
            char c;ssize_t len=read(control,&c,1);
            if(len==1&&c=='c')r.outcome=PF_CANCELLED;
            else if(len==0)r.outcome=PF_OWNER_DIED;
            else r.outcome=PF_BLOCKED;
            goto done;
        }
        if(source[1]>=0&&p[4].revents){
            if(!(p[4].revents&POLLOUT))goto done;
            size_t n=length-delivered;if(n>4096)n=4096;
            if(!write_safe(source[1],(const char*)asset+delivered,n)){if(errno==EAGAIN||errno==EINTR)continue;goto done;}
            delivered+=n;if(delivered==length)close_fd(&source[1]);
        }
        if(out[0]>=0&&p[0].revents&&read_output(&out[0],stdout_buf,&used_out))goto done;
        if(err[0]>=0&&p[1].revents&&read_output(&err[0],stderr_buf,&used_err))goto done;
        if(used_out+used_err>=CAP)goto done;
        uint64_t base,addr;
        if(!sent&&has_data&&mode!=PF_NX&&marker_u64(stdout_buf,"PF450_ASSET_GUEST_RX_SMC_OK_42_43 addr=",true,&addr)&&marker_u64(stderr_buf,"PF450_ASSET_HOST_GUEST_BASE=0x",false,&base)){
            if(delivered!=length||source[1]>=0||!strstr(stderr_buf,"PF450_ASSET_FIXED_PIPE_SHA_ELF_OK SOURCE_PIPE_CLOSED_BEFORE_LOADER")||!map_check(pid,asset,base,addr))goto done;
            r.maps=true;sent=true;
            /* Observer can duplicate the exact held pidfd while child is paused.
               No numeric PID reopening is needed for actual service-death proof. */
            if(observe&&!observe(ctx,pidfd,pid))goto done;
            if(notify_fd>=0){char msg[80];int n=snprintf(msg,sizeof(msg),"PF450_SUPERVISOR_PAUSED pid=%ld\n",(long)pid);if(n<=0||n>=(int)sizeof(msg)||!write_safe(notify_fd,msg,(size_t)n))goto done;}
            if(mode!=PF_PAUSE){if(!write_safe(in[1],"y",1))goto done;close_fd(&in[1]);}
        }
        if(!r.reaped){pid_t w=waitpid(pid,&r.status,WNOHANG);if(w==pid)r.reaped=true;else if(w<0&&errno!=EINTR)goto done;}
    }
    r.eof=true;
    if(!strstr(stderr_buf,"PF450_LAUNCH_IDENTITY_PDEATHSIG_NO_NEW_PRIVS_OK\n"))goto done;
    if(mode==PF_VERSION&&WIFEXITED(r.status)&&WEXITSTATUS(r.status)==0&&strstr(stdout_buf,"11.1.4"))r.outcome=PF_OK;
    if(mode==PF_POSITIVE&&r.maps&&WIFEXITED(r.status)&&WEXITSTATUS(r.status)==0&&strstr(stderr_buf,"PF450_ASSET_FIXED_PIPE_SHA_ELF_OK SOURCE_PIPE_CLOSED_BEFORE_LOADER\n"))r.outcome=PF_OK;
    if(mode==PF_NX&&WIFSIGNALED(r.status)&&WTERMSIG(r.status)==SIGSEGV&&strstr(stderr_buf,"PF450_ASSET_FIXED_PIPE_SHA_ELF_OK SOURCE_PIPE_CLOSED_BEFORE_LOADER\n")&&!strstr(stdout_buf,"PF450_ASSET_NX_UNEXPECTED_EXECUTION"))r.outcome=PF_NX_OK;
done:
    close_fd(&in[0]);close_fd(&in[1]);close_fd(&out[1]);close_fd(&err[1]);close_fd(&source[0]);close_fd(&source[1]);
    if(pid>0&&!r.reaped)kill_reap(pid,pidfd,&r.status,&r.reaped);
    if(pid>0&&!r.reaped)r.outcome=PF_BLOCKED;
    /* Only a normal poll/drain path has r.eof true; cancelled/forced never
       masquerade as clean EOF even if exact child is successfully reaped. */
    close_fd(&out[0]);close_fd(&err[0]);close_fd(&pidfd);
    for(int i=0;i<4;i++)close_fd(&held[i]);
    if(actok)posix_spawn_file_actions_destroy(&act);
    if(attrok)posix_spawnattr_destroy(&attr);
    return r;
}
struct pf_result pf450_run(const char *dir,enum pf_mode mode,const unsigned char *asset,size_t length,int control,int timeout_ms,int notify_fd){
    return pf450_run_observed(dir,mode,asset,length,control,timeout_ms,notify_fd,NULL,NULL);
}
#ifdef PF_HOST_TEST_MAIN
static bool host_observe(void *ctx,int borrowed,pid_t pid){
    (void)ctx;
    if(pid<=1||borrowed<0)return false;
    int copy=fcntl(borrowed,F_DUPFD_CLOEXEC,16);
    if(copy<0)return false;
    struct pollfd p={.fd=copy,.events=POLLIN};
    bool ok=poll(&p,1,0)==0;
    if(close(copy))ok=false;
    if(ok)dprintf(1,"PF450_SUPERVISOR_EXACT_LIVE_PIDFD_OBSERVER_OK\n");
    return ok;
}
int main(int argc,char **argv){
    if(argc!=2)return 64;
    enum pf_mode mode;
    if(!strcmp(argv[1],"version"))mode=PF_VERSION;else if(!strcmp(argv[1],"positive"))mode=PF_POSITIVE;else if(!strcmp(argv[1],"nx"))mode=PF_NX;else if(!strcmp(argv[1],"pause"))mode=PF_PAUSE;else return 64;
    unsigned char bytes[PF450_ASSET_SIZE];size_t done=0;
    if(mode!=PF_VERSION){
        while(done<sizeof(bytes)){ssize_t n=read(3,bytes+done,sizeof(bytes)-done);if(n<=0)return 64;done+=(size_t)n;}
        char extra;if(read(3,&extra,1)!=0||close(3))return 64;
    }
    struct pf_result r=pf450_run_observed(PF_HOST_NATIVE_DIR,mode,mode==PF_VERSION?NULL:bytes,done,0,mode==PF_PAUSE?3000:10000,1,host_observe,NULL);
    dprintf(1,"PF450_SUPERVISOR outcome=%d reaped=%d eof=%d maps=%d status=%d pid=%ld error=%d\n",r.outcome,r.reaped,r.eof,r.maps,r.status,(long)r.pid,r.error);
    return r.outcome==PF_BLOCKED||!r.reaped?1:0;
}
#endif
