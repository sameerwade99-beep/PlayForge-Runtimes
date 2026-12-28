#include "native-supervisor.c"
#include <jni.h>
struct pf_asset_identity {uint64_t dev,ino,size;uint32_t mode,uid;};
extern int pf450_read_fixed_asset(int,uint64_t,uint64_t,const struct pf_asset_identity*,unsigned char*,size_t);
static bool isolated_uid(void){uid_t u=getuid()%100000;return u>=90000&&u<=99999;}
static jintArray arr(JNIEnv *e,const jint *v,int n){jintArray a=(*e)->NewIntArray(e,n);if(a)(*e)->SetIntArrayRegion(e,a,0,n,v);return a;}
JNIEXPORT jint JNICALL Java_com_playforge_pf450_dynamicresearch_NativeBridge_readAsset(JNIEnv *e,jclass cls,jstring source,jint fd,jlong offset,jlong length,jbyteArray result){
    (void)cls;
    if(!isolated_uid()||!source||fd<0||offset<=0||length!=PF_PACK_SIZE||!result||(*e)->GetArrayLength(e,result)!=PF_PACK_SIZE)return -EINVAL;
    const char *p=(*e)->GetStringUTFChars(e,source,NULL);if(!p)return -ENOMEM;
    const char prefix[]="/data/app/",suffix[]="/base.apk",needle[]="/com.playforge.pf450.dynamicresearch-";
    size_t len=strlen(p);const char *pkg=strstr(p,needle);
    bool path_ok=!strncmp(p,prefix,sizeof(prefix)-1)&&len>sizeof(suffix)-1&&!strcmp(p+len-(sizeof(suffix)-1),suffix)&&pkg&&strchr(pkg+sizeof(needle)-1,'/')==p+len-(sizeof(suffix)-1)&&!strstr(p,"/../")&&!strstr(p,"/./");
    struct stat st,after;
    unsigned char *bytes=malloc(PF_PACK_SIZE);if(!bytes){(*e)->ReleaseStringUTFChars(e,source,p);return -ENOMEM;}
    int rc=-EACCES;
    if(path_ok){
        if(lstat(p,&st))rc=-errno;
        else if(st.st_size>0){
            struct pf_asset_identity x={st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_uid};
            if(pf450_read_fixed_asset(fd,(uint64_t)offset,(uint64_t)length,&x,bytes,PF_PACK_SIZE))rc=-errno;
            else if(lstat(p,&after))rc=-errno;
            else if(st.st_dev==after.st_dev&&st.st_ino==after.st_ino&&st.st_size==after.st_size&&st.st_mode==after.st_mode&&st.st_uid==after.st_uid&&st.st_ctim.tv_sec==after.st_ctim.tv_sec&&st.st_ctim.tv_nsec==after.st_ctim.tv_nsec){
                (*e)->SetByteArrayRegion(e,result,0,PF_PACK_SIZE,(jbyte*)bytes);rc=(*e)->ExceptionCheck(e)?-EIO:0;
            }
        }
    }
    memset(bytes,0,PF_PACK_SIZE);free(bytes);(*e)->ReleaseStringUTFChars(e,source,p);return rc;
}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_dynamicresearch_NativeBridge_controls(JNIEnv *e,jclass cls,jstring sentinel){
    (void)cls;jint v[2]={EINVAL,EINVAL};
    if(!isolated_uid()||!sentinel)return arr(e,v,2);
    const char *p=(*e)->GetStringUTFChars(e,sentinel,NULL);if(!p)return NULL;
    const char suffix[]="/com.playforge.pf450.dynamicresearch/cache/pf450-sentinel";
    size_t n=strlen(p);bool ok=n>=sizeof(suffix)-1&&!strcmp(p+n-(sizeof(suffix)-1),suffix)&&
        (!strncmp(p,"/data/user/",11)||!strncmp(p,"/data/data/",11))&&!strstr(p,"/../")&&!strstr(p,"/./");
    if(ok){
        int f=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);v[0]=f<0?errno:0;if(f>=0)close(f);
        int sock=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);v[1]=sock<0?errno:0;if(sock>=0)close(sock);
    }
    (*e)->ReleaseStringUTFChars(e,sentinel,p);return arr(e,v,2);
}

struct observer_ctx{JNIEnv*e;jobject o;jmethodID m;};
static bool observed(void*ctx,int a,pid_t p,int b,pid_t q){struct observer_ctx*x=ctx;jboolean z=(*x->e)->CallBooleanMethod(x->e,x->o,x->m,a,p,b,q);if((*x->e)->ExceptionCheck(x->e)){(*x->e)->ExceptionClear(x->e);return false;}return z==JNI_TRUE;}
JNIEXPORT jintArray JNICALL Java_com_playforge_pf450_dynamicresearch_NativeBridge_run(JNIEnv*e,jclass cls,jstring dir,jint mode,jbyteArray asset,jint control,jint timeout,jobject observer){
    (void)cls;jint bad[21]={5,0,0,-1,-1,-1,-1};
    if(!isolated_uid()||!dir||!observer||!asset||(*e)->GetArrayLength(e,asset)!=PF_PACK_SIZE||mode<0||mode>2)return arr(e,bad,21);
    jclass c=(*e)->GetObjectClass(e,observer);if(!c)return NULL;jmethodID m=(*e)->GetMethodID(e,c,"observed","(IIII)Z");if(!m)return NULL;
    const char*p=(*e)->GetStringUTFChars(e,dir,NULL);if(!p)return NULL;
    jbyte *b=(*e)->GetByteArrayElements(e,asset,NULL);if(!b){(*e)->ReleaseStringUTFChars(e,dir,p);return arr(e,bad,21);}
    struct observer_ctx x={e,observer,m};struct dyn_result r=pf450_dynamic_run(p,(const unsigned char*)b,PF_PACK_SIZE,control,mode,timeout,observed,&x);
    (*e)->ReleaseByteArrayElements(e,asset,b,JNI_ABORT);(*e)->ReleaseStringUTFChars(e,dir,p);
    jint v[21]={r.outcome,r.stage,r.error,r.pid[0],r.pid[1],r.status[0],r.status[1],r.reaped[0],r.reaped[1],r.eof[0],r.eof[1],r.maps[0],r.maps[1],r.closed,r.alias,r.rx[0],r.rx[1],r.api_before,r.api_after,r.typed,r.source_closed};return arr(e,v,21);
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
JNIEXPORT jint JNICALL Java_com_playforge_pf450_dynamicresearch_NativeBridge_pidfdState(JNIEnv *e,jclass cls,jint fd,jint expected,jint timeout){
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
