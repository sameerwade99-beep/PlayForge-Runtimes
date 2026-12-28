#define _GNU_SOURCE
#include <jni.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
enum pf_mode{PF_VERSION,PF_POSITIVE,PF_NX,PF_PAUSE};
enum pf_outcome{PF_OK,PF_NX_OK,PF_CANCELLED,PF_OWNER_DIED,PF_TIMEOUT,PF_BLOCKED};
struct pf_result{enum pf_outcome outcome;int status;bool reaped,eof,maps;pid_t pid;int error;};
typedef bool (*pf_observe)(void *,int,pid_t);
extern struct pf_result pf450_run_observed(const char *,enum pf_mode,int,int,int,int,int,pf_observe,void *);
extern int pf450_make_fixed_data(int,const unsigned char *,size_t);
static bool isolated_uid(void){uid_t u=getuid()%100000;return u>=90000&&u<=99999;}
static jintArray arr(JNIEnv *e,const jint *v,int n){jintArray a=(*e)->NewIntArray(e,n);if(a)(*e)->SetIntArrayRegion(e,a,0,n,v);return a;}
JNIEXPORT jint JNICALL Java_com_playforge_pf450_research_NativeBridge_produce(JNIEnv *e,jclass cls,jint type,jbyteArray bytes){
    (void)cls;if(isolated_uid()||!bytes)return -EPERM;
    jsize n=(*e)->GetArrayLength(e,bytes);if(n<=0||n>2000000)return -EINVAL;
    jbyte *b=(*e)->GetByteArrayElements(e,bytes,NULL);if(!b)return -ENOMEM;
    int fd=pf450_make_fixed_data(type,(const unsigned char*)b,(size_t)n);int saved=errno;
    (*e)->ReleaseByteArrayElements(e,bytes,b,JNI_ABORT);return fd>=0?fd:-(saved?saved:EIO);
}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_research_NativeBridge_controls(JNIEnv *e,jclass cls,jstring sentinel){
    (void)cls;jint v[2]={EINVAL,EINVAL};
    if(!isolated_uid()||!sentinel)return arr(e,v,2);
    const char *p=(*e)->GetStringUTFChars(e,sentinel,NULL);if(!p)return NULL;
    const char suffix[]="/com.playforge.pf450.research/cache/pf450-sentinel";
    size_t n=strlen(p);bool ok=n>=sizeof(suffix)-1&&!strcmp(p+n-(sizeof(suffix)-1),suffix)&&
        (!strncmp(p,"/data/user/",11)||!strncmp(p,"/data/data/",11))&&!strstr(p,"/../")&&!strstr(p,"/./");
    if(ok){
        int f=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);v[0]=f<0?errno:0;if(f>=0)close(f);
        int sock=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);v[1]=sock<0?errno:0;if(sock>=0)close(sock);
    }
    (*e)->ReleaseStringUTFChars(e,sentinel,p);return arr(e,v,2);
}
struct observer_ctx{JNIEnv *e;jobject observer;jmethodID method;};
static bool observed(void *ctx,int borrowed,pid_t pid){
    struct observer_ctx *o=ctx;
    if(!o||borrowed<0||pid<=1)return false;
    jboolean b=(*o->e)->CallBooleanMethod(o->e,o->observer,o->method,(jint)borrowed,(jint)pid);
    if((*o->e)->ExceptionCheck(o->e)){(*o->e)->ExceptionClear(o->e);return false;}
    return b==JNI_TRUE;
}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_research_NativeBridge_run(JNIEnv *e,jclass cls,jstring dir,jint mode,jint guest,jint data,jint control,jint timeout,jobject observer){
    (void)cls;jint failed[7]={PF_BLOCKED,-1,0,0,0,-1,EINVAL};
    if(!isolated_uid()||!dir||!observer||mode<0||mode>3)return arr(e,failed,7);
    jclass c=(*e)->GetObjectClass(e,observer);if(!c)return NULL;
    jmethodID m=(*e)->GetMethodID(e,c,"observed","(II)Z");if(!m)return NULL;
    const char *native=(*e)->GetStringUTFChars(e,dir,NULL);if(!native)return NULL;
    struct observer_ctx ctx={e,observer,m};
    struct pf_result r=pf450_run_observed(native,(enum pf_mode)mode,guest,data,control,timeout,-1,observed,&ctx);
    (*e)->ReleaseStringUTFChars(e,dir,native);
    jint result[7]={r.outcome,r.status,r.reaped,r.eof,r.maps,r.pid,r.error};return arr(e,result,7);
}
/* Inspect only our own exact pidfd's kernel record, never another PID path. */
static int pid_record(int fd){
    char path[64],b[1025];if(snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",fd)>=(int)sizeof(path))return -2;
    int f=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(f<0)return -2;
    ssize_t n=read(f,b,sizeof(b)-1);close(f);if(n<=0||n==(ssize_t)sizeof(b)-1)return -2;b[n]=0;
    char *line=b;while(line&&*line){
        if(!strncmp(line,"Pid:",4)){
            char *end;errno=0;long v=strtol(line+4,&end,10);
            if(errno||v< -1||v>2147483647L||(*end!='\n'&&*end!='\0'))return -2;
            return (int)v;
        }
        line=strchr(line,'\n');if(line)line++;
    }
    return -2;
}
static int64_t ms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
JNIEXPORT jint JNICALL Java_com_playforge_pf450_research_NativeBridge_pidfdState(JNIEnv *e,jclass cls,jint fd,jint expected,jint timeout){
    (void)e;(void)cls;if(isolated_uid()||fd<0||expected<=1||timeout<0||timeout>12000)return -1;
    struct pollfd p={.fd=fd,.events=POLLIN};
    if(timeout==0){int r=poll(&p,1,0);return r==0&&pid_record(fd)==expected?1:-1;}
    int64_t start=ms();if(start<0)return -1;
    for(;;){
        int64_t now=ms();if(now<0||now-start>=timeout)return -1;
        int r=poll(&p,1,50);if(r<0){if(errno==EINTR)continue;return -1;}
        int state=pid_record(fd);
        if(state!=expected&&state!=-1)return -1;
        if(r>0&&(p.revents&(POLLIN|POLLHUP))&&state==-1)return 2;
        if(r>0&&(p.revents&(POLLERR|POLLNVAL)))return -1;
        struct timespec delay={0,20000000};nanosleep(&delay,NULL);
    }
}
