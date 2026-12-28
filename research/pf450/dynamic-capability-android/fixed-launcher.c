#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../../lifecycle/pf_sha256.h"
#include "pf_lifecycle_pins.h"
#define PF_LAUNCHER "libpf450_dyn_launcher.so"
#define PF_ENGINE "libpf450_dyn_engine.so"
static int deny(const char *category){dprintf(2,"PF450_LAUNCH_DENY_%s errno=%d\n",category,errno);return 64;}
static bool safe_owner(uid_t u){
#ifdef __ANDROID__
    return (u==0||u==1000)&&u!=getuid();
#else
    return u==getuid();
#endif
}
static bool inventory(int max){
    DIR *d=opendir("/proc/self/fd");
    if(!d)return false;
    int own=dirfd(d);unsigned seen=0;bool ok=true;
    struct dirent *e;errno=0;
    while((e=readdir(d))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char *end;long n=strtol(e->d_name,&end,10);
        if(*end||n<0||n>INT_MAX){ok=false;break;}
        if(n==own)continue;
        if(n>max||(seen&(1u<<n))){ok=false;break;}
        seen|=1u<<n;
        struct stat st;
        if(fstat((int)n,&st)||(fcntl((int)n,F_GETFD)!=0)||(n<=3&&!S_ISFIFO(st.st_mode))||(n==3&&(fcntl((int)n,F_GETFL)&O_ACCMODE)!=O_RDONLY)||(n==4&&!S_ISSOCK(st.st_mode))||(n==5&&!S_ISCHR(st.st_mode)&&!S_ISREG(st.st_mode))||((n==6||n==7)&&!S_ISFIFO(st.st_mode))||((n==8||n==9)&&!S_ISSOCK(st.st_mode))){ok=false;break;}
        errno=0;
    }
    if(errno)ok=false;
    if(closedir(d))ok=false;
    return ok&&seen==((1u<<(max+1))-1);
}
int main(int argc,char **argv,char **env){
    if(argc!=3||!env||!env[0]||strcmp(env[0],"LC_ALL=C")||env[1])return deny("ARGS");
    const char *phase=argv[1];bool client=!strcmp(phase,"--pf450-dyn-client");
    if(!client&&strcmp(phase,"--pf450-dyn-server"))return deny("ARGS");
    char *end;errno=0;long parent=strtol(argv[2],&end,10);
    if(errno||*end||parent<=1||parent>INT_MAX||getppid()!=parent)return deny("PARENT");
    if(prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent)return deny("PDEATHSIG");
    int sig=0;if(prctl(PR_GET_PDEATHSIG,&sig,0,0,0)||sig!=SIGKILL)return deny("PDEATHSIG");
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return deny("NO_NEW_PRIVS");
    if(!inventory(client?9:5))return deny("FD_INVENTORY");
    char path[PATH_MAX],engine[PATH_MAX];
    ssize_t n=readlink("/proc/self/exe",path,sizeof(path)-1);
    if(n<=0||n>=(ssize_t)sizeof(path)-1)return deny("SELF_PATH");
    path[n]=0;
    char *slash=strrchr(path,'/');
    if(!slash||strcmp(slash+1,PF_LAUNCHER)||strstr(path,"/../")||strstr(path,"/./"))return deny("SELF_PATH");
    *slash=0;
#ifdef __ANDROID__
    const char suffix[]="/lib/arm64";
    size_t len=strlen(path);
    if(strncmp(path,"/data/app/",10)||len<sizeof(suffix)-1||strcmp(path+len-(sizeof(suffix)-1),suffix))return deny("NATIVE_DIR");
    const char needle[]="/com.playforge.pf450.dynamicresearch-";
    const char *pkg=strstr(path,needle);
    if(!pkg||strchr(pkg+sizeof(needle)-1,'/')!=path+len-(sizeof(suffix)-1))return deny("PACKAGE_IDENTITY");
#else
    if(strcmp(path,PF_HOST_NATIVE_DIR))return deny("NATIVE_DIR");
#endif
    struct stat ds,before,after,check;
    if(lstat(path,&ds)||!S_ISDIR(ds.st_mode)||!safe_owner(ds.st_uid)||(ds.st_mode&0022))return deny("DIR_IDENTITY");
    if(snprintf(engine,sizeof(engine),"%s/%s",path,PF_ENGINE)>=(int)sizeof(engine))return deny("ENGINE_PATH");
    int fd=open(engine,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return deny("ENGINE_OPEN");
    char hash[65];
    bool ok=!fstat(fd,&before)&&S_ISREG(before.st_mode)&&safe_owner(before.st_uid)&&
        !(before.st_mode&(S_ISUID|S_ISGID|0022))&&(before.st_mode&0111)&&
        before.st_size==PF_ENGINE_SIZE&&
        !pf_hash_fd(fd,PF_ENGINE_SIZE,hash)&&!strcmp(hash,PF_ENGINE_SHA)&&
        !fstat(fd,&after)&&before.st_dev==after.st_dev&&before.st_ino==after.st_ino&&before.st_mode==after.st_mode&&
        !lstat(engine,&check)&&before.st_dev==check.st_dev&&before.st_ino==check.st_ino&&before.st_mode==check.st_mode;
    if(close(fd))ok=false;
    if(!ok)return deny("ENGINE_IDENTITY");
    if(getppid()!=parent)return deny("PARENT");
    char *fixed[]={engine,(char*)phase,NULL};char *fixed_env[]={"LC_ALL=C",NULL};
    dprintf(2,"PF450_LAUNCH_IDENTITY_PDEATHSIG_NO_NEW_PRIVS_OK\n");
    execve(engine,fixed,fixed_env);
    return deny("EXEC");
}
