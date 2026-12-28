#include "platform.c"
#include <jni.h>
static bool isolated_uid(void){uid_t u=getuid()%100000;return u>=90000&&u<=99999;}
static jintArray arr(JNIEnv *e,const jint *v,int n){jintArray a=(*e)->NewIntArray(e,n);if(a)(*e)->SetIntArrayRegion(e,a,0,n,v);return a;}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_platformalias_NativeBridge_controls(JNIEnv *e,jclass cls,jstring sentinel){
    (void)cls;jint v[2]={EINVAL,EINVAL};
    if(!isolated_uid()||!sentinel)return arr(e,v,2);
    const char *p=(*e)->GetStringUTFChars(e,sentinel,NULL);if(!p)return NULL;
    const char suffix[]="/com.playforge.pf450.platformalias/cache/pf450-sentinel";
    size_t n=strlen(p);bool ok=n>=sizeof(suffix)-1&&!strcmp(p+n-(sizeof(suffix)-1),suffix)&&
        (!strncmp(p,"/data/user/",11)||!strncmp(p,"/data/data/",11))&&!strstr(p,"/../")&&!strstr(p,"/./");
    if(ok){
        int f=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);v[0]=f<0?errno:0;if(f>=0)close(f);
        int sock=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);v[1]=sock<0?errno:0;if(sock>=0)close(sock);
    }
    (*e)->ReleaseStringUTFChars(e,sentinel,p);return arr(e,v,2);
}
struct observer_ctx{JNIEnv *e;jobject o;jmethodID m;};
static bool observed(void *ctx,int a,pid_t p,int b,pid_t q){struct observer_ctx*x=ctx;jboolean z=(*x->e)->CallBooleanMethod(x->e,x->o,x->m,a,p,b,q);if((*x->e)->ExceptionCheck(x->e)){(*x->e)->ExceptionClear(x->e);return false;}return z==JNI_TRUE;}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_platformalias_NativeBridge_run(JNIEnv *e,jclass cls,jstring dir,jboolean pause,jint control,jint timeout,jobject observer){
(void)cls;jint bad[37]={5,0,0,-1,-1,-1,-1};
if(!isolated_uid()||!dir||!observer)return arr(e,bad,37);
jclass c=(*e)->GetObjectClass(e,observer);if(!c)return NULL;jmethodID m=(*e)->GetMethodID(e,c,"observed","(IIII)Z");if(!m)return NULL;
const char*p=(*e)->GetStringUTFChars(e,dir,NULL);if(!p)return NULL;struct observer_ctx ctx={e,observer,m};struct result r=platform_run(p,control,pause==JNI_TRUE,timeout,observed,&ctx);(*e)->ReleaseStringUTFChars(e,dir,p);
jint v[37]={r.outcome,r.stage,r.error,r.pid[0],r.pid[1],r.status[0],r.status[1],r.reaped[0],r.reaped[1],r.eof[0],r.eof[1],r.maps[0],r.maps[1],r.closed,r.shm_type,r.shm_size,r.protect_error,r.rx_error};for(int i=0;i<2;i++){int k=18+i*7;struct fd_telemetry t=r.tel[i];v[k]=t.magic;v[k+1]=t.kind;v[k+2]=t.fd;v[k+3]=t.error;v[k+4]=t.flags;v[k+5]=t.type;v[k+6]=t.stat_error;}v[32]=r.alias;v[33]=r.child_rx[0];v[34]=r.child_rx[1];v[35]=r.api_before;v[36]=r.api_after;return arr(e,v,37);}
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
JNIEXPORT jint JNICALL Java_com_playforge_pf450_platformalias_NativeBridge_pidfdState(JNIEnv *e,jclass cls,jint fd,jint expected,jint timeout){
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
