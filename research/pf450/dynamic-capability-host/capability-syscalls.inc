/* Fixed, host-only, x86_64 Linux-user syscall capability boundary.
 * No host path delegation, generic descriptor forwarding, guest exec/fork,
 * arbitrary sockets, real directory descriptors or source file mappings. */
#include <stdatomic.h>
#include "pf450-fd-abi.h"
extern int pf450_role;
extern const uint8_t *pf450_dyn_image(int,size_t *);
extern uint64_t pf450_peer_pid,pf450_peer_uid,pf450_pipe_dev,pf450_pipe_ino,pf450_sock_dev,pf450_sock_ino;
extern _Atomic uint64_t *pf450_shared_offset;
#define VC_BASE 100
#define VC_N 16
#define VC_DATA 5
#define VC_DIR 6
#define VC_LIBDIR 7
#define VC_DSO 4
struct vc_obj{int id,refs;uint64_t local;bool shared;};
static struct vc_obj objects[VC_N];
static struct vc_obj *handles[VC_N];
static abi_ulong scratch_start;
static bool scratch_mapped,shared_opened,ipc_done;
static int received_pipe=-1,received_socket=-1;
static uint64_t map_budget;
static abi_ulong brk_base;
static bool brk_known;
static struct vc_obj *vc_get(abi_long fd){return fd>=VC_BASE&&fd<VC_BASE+VC_N?handles[fd-VC_BASE]:NULL;}
static int vc_handle(struct vc_obj *o){
    for(int i=0;i<VC_N;i++)if(!handles[i]){handles[i]=o;o->refs++;return VC_BASE+i;}
    return -TARGET_EMFILE;
}
static int vc_new(int id,bool shared){
    for(int i=0;i<VC_N;i++)if(!objects[i].refs){
        objects[i]=(struct vc_obj){.id=id,.shared=shared};
        return vc_handle(&objects[i]);
    }
    return -TARGET_EMFILE;
}
static bool vc_dir(int id){return id==VC_DIR||id==VC_LIBDIR;}
static uint64_t vc_offset(struct vc_obj *o){return o->shared?atomic_load(pf450_shared_offset):o->local;}
static void vc_set(struct vc_obj *o,uint64_t v){if(o->shared)atomic_store(pf450_shared_offset,v);else o->local=v;}
static bool vc_missing(const char *p){
    return !strcmp(p,"/etc/ld.so.preload")||!strcmp(p,"/etc/ld.so.cache")||
      (!strncmp(p,"/pf450/lib/",11)&&!strstr(p,".."))||
      (!strncmp(p,"/lib/",5)&&!strstr(p,".."))||(!strncmp(p,"/usr/lib/",9)&&!strstr(p,".."));
}
static int vc_path(abi_long dir,const char *p){
    if(!p||strlen(p)>255||strstr(p,"..")||strstr(p,"//"))return -TARGET_EACCES;
    if(!strcmp(p,"/pf450/lib/libpf450caps.so"))return VC_DSO;
    if(!strcmp(p,"/pf450/assets/data"))return VC_DATA;
    if(!strcmp(p,"/pf450/assets"))return VC_DIR;
    if(!strcmp(p,"/pf450/lib"))return VC_LIBDIR;
    struct vc_obj *o=vc_get(dir);
    if(o&&o->id==VC_DIR&&!strcmp(p,"data"))return VC_DATA;
    if(o&&o->id==VC_LIBDIR&&!strcmp(p,"libpf450caps.so"))return VC_DSO;
    if(vc_missing(p))return -TARGET_ENOENT;
    return -TARGET_EACCES;
}
static abi_long vc_stat(CPUArchState *env,int id,abi_ulong addr){
    struct stat s={0};size_t len=0;
    if(!vc_dir(id)&&!pf450_dyn_image(id,&len))return -TARGET_EBADF;
    s.st_dev=0x450;s.st_ino=0x4500+id;s.st_mode=vc_dir(id)?S_IFDIR|0555:S_IFREG|0444;
    s.st_uid=getuid();s.st_gid=getgid();s.st_nlink=1;s.st_size=len;s.st_blksize=4096;s.st_blocks=(len+511)/512;
    return host_to_target_stat64(env,addr,&s);
}
static abi_long vc_read(struct vc_obj *o,abi_ulong addr,abi_ulong len,uint64_t off,bool advance){
    size_t size=0;const uint8_t *bytes=pf450_dyn_image(o->id,&size);
    if(!bytes||len>65536)return -TARGET_EINVAL;
    if(off>=size)return 0;
    if(len>size-off)len=size-off;
    if(!len)return 0;
    void *p=lock_user(VERIFY_WRITE,addr,len,0);if(!p)return -TARGET_EFAULT;
    memcpy(p,bytes+off,len);unlock_user(p,addr,len);
    if(advance)vc_set(o,off+len);
    return len;
}
static bool overlaps(abi_ulong a,abi_ulong n,abi_ulong b,abi_ulong m){
    if(!n||!m||n>~(abi_ulong)0-a||m>~(abi_ulong)0-b)return true;
    return a<b+m&&b<a+n;
}
static abi_long vc_map(abi_ulong a,abi_ulong n,int p,int f,abi_long fd,abi_long off){
    if(!n||n>16*1024*1024||map_budget>64*1024*1024-n||(p&~7)||(p&6)==6||off<0||(off&4095))return -TARGET_EINVAL;
    if((f&MAP_FIXED)&&scratch_mapped&&overlaps(a,n,scratch_start,4096))return -TARGET_EACCES;
    const int flags_ok=MAP_PRIVATE|MAP_FIXED|MAP_FIXED_NOREPLACE|MAP_ANONYMOUS|MAP_DENYWRITE;
    abi_long r;
    if(fd==11){
        if(scratch_mapped||a||n!=4096||p!=3||f!=MAP_SHARED||off)return -TARGET_EACCES;
        r=target_mmap(0,n,p,MAP_SHARED,5,0);
        if(r==-1)return get_errno(r);
        scratch_start=r;scratch_mapped=true;map_budget+=n;fprintf(stderr,"PF450_DYN_SCRATCH_ADDR=0x%" PRIx64 "\\n",(uint64_t)r);return r;
    }
    if(f&~flags_ok||(f&MAP_PRIVATE)==0)return -TARGET_EACCES;
    if(f&MAP_ANONYMOUS){
        if(fd!=-1||off)return -TARGET_EACCES;
        r=target_mmap(a,n,p,f,-1,0);
        if(r==-1)return get_errno(r);
        map_budget+=n;return r;
    }
    struct vc_obj *o=vc_get(fd);if(!o||o->id!=VC_DSO)return -TARGET_EBADF;
    size_t size;const uint8_t *bytes=pf450_dyn_image(o->id,&size);
    if(!bytes||(uint64_t)off>=size||n>((size+4095)&~4095)-(uint64_t)off)return -TARGET_EINVAL;
    int temp=(p|PROT_WRITE)&~PROT_EXEC;
    r=target_mmap(a,n,temp,f|MAP_ANONYMOUS,-1,0);
    if(r==-1)return get_errno(r);
    if((f&MAP_FIXED)&&(abi_ulong)r!=a)abort();
    void *dst=lock_user(VERIFY_WRITE,r,n,0);if(!dst)abort();
    size_t rest=size-off;if(rest>n)rest=n;
    memcpy(dst,bytes+off,rest);memset((uint8_t*)dst+rest,0,n-rest);unlock_user(dst,r,n);
    if(temp!=p&&target_mprotect(r,n,p)!=0)abort();
    fprintf(stderr,"PF450_DYN_DSO_MAP=0x%" PRIx64 ":%" PRIu64 "\\n",(uint64_t)r,(uint64_t)n);
    map_budget+=n;return r;
}
static int vc_real(abi_long fd,bool write){
    if(fd==0&&!write)return 0;
    if((fd==1||fd==2)&&write)return fd;
    if(fd==10)return 4;
    if(pf450_role==1){
        if(fd==12&&!write)return 6;if(fd==13&&write)return 7;
        if(fd==14)return 8;if(fd==15)return 9;
    }else{
        if(fd==16&&!write)return received_pipe;
        if(fd==17)return received_socket;
    }
    return -1;
}
struct vc_msg {uint64_t name;uint32_t namelen,pad;uint64_t iov,iovlen,control,controllen;uint32_t flags,tail;};
struct vc_iov {uint64_t base,length;};
struct vc_cmsg {uint64_t len;int32_t level,type;int32_t fd[4];};
static bool vc_getbytes(void *out,abi_ulong a,size_t n){
    void *p=lock_user(VERIFY_READ,a,n,1);if(!p)return false;memcpy(out,p,n);unlock_user(p,a,0);return true;
}
static bool vc_putbytes(const void *in,abi_ulong a,size_t n){
    void *p=lock_user(VERIFY_WRITE,a,n,0);if(!p)return false;memcpy(p,in,n);unlock_user(p,a,n);return true;
}
static bool vc_id(int f,uint64_t dev,uint64_t ino,bool socket){
    struct stat s;int mode=fcntl(f,F_GETFL);
    if(mode<0||fstat(f,&s)||(uint64_t)s.st_dev!=dev||(uint64_t)s.st_ino!=ino)return false;
    if(socket){
        int t;socklen_t l=sizeof(t);struct sockaddr_storage a;socklen_t al=sizeof(a);
        return S_ISSOCK(s.st_mode)&&!getsockopt(f,SOL_SOCKET,SO_TYPE,&t,&l)&&t==SOCK_STREAM&&!getsockname(f,(struct sockaddr*)&a,&al)&&a.ss_family==AF_UNIX;
    }
    return S_ISFIFO(s.st_mode)&&(mode&O_ACCMODE)==O_RDONLY;
}
static abi_long vc_ipc(bool send,abi_long fd,abi_ulong ptr,abi_long flags){
    if(fd!=10||flags||ipc_done||send!=(pf450_role==1))return -TARGET_EACCES;
    struct vc_msg m;struct vc_iov v;struct vc_cmsg c;char packet[8];
    if(!vc_getbytes(&m,ptr,sizeof(m))||m.name||m.namelen||m.iovlen!=1||m.controllen!=sizeof(c)||
       !vc_getbytes(&v,m.iov,sizeof(v))||v.length!=8||!vc_getbytes(&c,m.control,sizeof(c)))return -TARGET_EINVAL;
    char control[CMSG_SPACE(2*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))];
    struct iovec i={.iov_base=packet,.iov_len=8};
    struct msghdr msg={.msg_iov=&i,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    memset(control,0,sizeof(control));
    if(send){
        struct vc_obj *file=vc_get(c.fd[0]),*dir=vc_get(c.fd[1]);
        if(c.len!=32||c.level!=1||c.type!=1||!file||file->id!=VC_DATA||!file->shared||!dir||dir->id!=VC_DIR||c.fd[2]!=12||c.fd[3]!=14||
           !vc_getbytes(packet,v.base,8)||memcmp(packet,"CAPS450",8)||!vc_id(6,pf450_pipe_dev,pf450_pipe_ino,false)||!vc_id(8,pf450_sock_dev,pf450_sock_ino,true))return -TARGET_EACCES;
        struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(2*sizeof(int));
        int native[2]={6,8};memcpy(CMSG_DATA(h),native,sizeof(native));msg.msg_controllen=CMSG_SPACE(sizeof(native));
        ssize_t r=sendmsg(4,&msg,MSG_NOSIGNAL);if(r!=8)return -TARGET_EIO;
        ipc_done=true;return 8;
    }
    ssize_t r=recvmsg(4,&msg,MSG_CMSG_CLOEXEC);int native[2]={-1,-1};bool creds=false,rights=false,ok=r==8&&!memcmp(packet,"CAPS450",8)&&!(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    for(struct cmsghdr*h=CMSG_FIRSTHDR(&msg);h;h=CMSG_NXTHDR(&msg,h)){
        if(h->cmsg_level!=SOL_SOCKET){ok=false;continue;}
        if(h->cmsg_type==SCM_RIGHTS){
            size_t n=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);
            int *a=(int*)CMSG_DATA(h);
            if(rights||n!=2){for(size_t j=0;j<n;j++)close(a[j]);ok=false;continue;}
            memcpy(native,a,sizeof(native));rights=true;
        }else if(h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
            struct ucred u;memcpy(&u,CMSG_DATA(h),sizeof(u));
            if(creds||(uint64_t)u.pid!=pf450_peer_pid||(uint64_t)u.uid!=pf450_peer_uid)ok=false;
            creds=true;
        }else ok=false;
    }
    if(!ok||!creds||!rights||!vc_id(native[0],pf450_pipe_dev,pf450_pipe_ino,false)||!vc_id(native[1],pf450_sock_dev,pf450_sock_ino,true)){
        for(int j=0;j<2;j++)if(native[j]>=0)close(native[j]);return -TARGET_EACCES;
    }
    int vf=vc_new(VC_DATA,true),vd=vc_new(VC_DIR,false);
    if(vf<0||vd<0){close(native[0]);close(native[1]);return -TARGET_EMFILE;}
    c=(struct vc_cmsg){.len=32,.level=1,.type=1,.fd={vf,vd,16,17}};
    if(!vc_putbytes(packet,v.base,8)||!vc_putbytes(&c,m.control,sizeof(c))){close(native[0]);close(native[1]);return -TARGET_EFAULT;}
    received_pipe=native[0];received_socket=native[1];ipc_done=true;return 8;
}
static abi_long pf450_dyn_dispatch(CPUArchState *env,int no,abi_long a,abi_long b,abi_long c,abi_long d,abi_long e,abi_long f,abi_long g,abi_long h){
    struct vc_obj *o=vc_get(a);
    switch(no){
    case TARGET_NR_openat:{
        if(c&~(O_CLOEXEC|O_DIRECTORY|O_RDONLY|O_LARGEFILE))return -TARGET_EACCES;
        char *p=lock_user_string(b);if(!p)return -TARGET_EFAULT;int id=vc_path(pf450_fd_int(a),p);unlock_user(p,b,0);
        if(id<0)return id;
        if((c&O_DIRECTORY)&&!vc_dir(id))return -TARGET_ENOTDIR;
        bool shared=pf450_role==1&&id==VC_DATA&&!shared_opened;
        int fd=vc_new(id,shared);if(fd>=0&&shared){shared_opened=true;atomic_store(pf450_shared_offset,0);}return fd;
    }
    case TARGET_NR_newfstatat:{
        char *p=lock_user_string(b);if(!p)return -TARGET_EFAULT;
        int id=(!*p&&d==AT_EMPTY_PATH&&o)?o->id:vc_path(pf450_fd_int(a),p);unlock_user(p,b,0);
        return id<0?id:vc_stat(env,id,c);
    }
    case TARGET_NR_fstat:return o?vc_stat(env,o->id,b):-TARGET_EBADF;
    case TARGET_NR_access:{char *p=lock_user_string(a);if(!p)return -TARGET_EFAULT;int id=vc_path(-100,p);unlock_user(p,a,0);return id<0?id:(b&2)?-TARGET_EACCES:0;}
    case TARGET_NR_read:
        if(o)return vc_read(o,b,c,vc_offset(o),true);
        break;
    case TARGET_NR_pread64:return o&&d>=0?vc_read(o,b,c,d,false):-TARGET_EBADF;
    case TARGET_NR_lseek:{
        if(!o||vc_dir(o->id))return -TARGET_EBADF;size_t n;pf450_dyn_image(o->id,&n);
        int64_t base=c==SEEK_SET?0:c==SEEK_CUR?(int64_t)vc_offset(o):c==SEEK_END?(int64_t)n:-1;
        if(base<0||b>65536||b< -65536||base+b<0||base+b>65536)return -TARGET_EINVAL;
        vc_set(o,base+b);return base+b;
    }
    case TARGET_NR_getdents64:{
        if(!o||o->id!=VC_DIR)return -TARGET_EBADF;
        if(vc_offset(o))return 0;if(c<24)return -TARGET_EINVAL;
        uint8_t dent[24]={0};uint64_t ino=0x4500+VC_DATA,off=1;uint16_t reclen=24;
        memcpy(dent,&ino,8);memcpy(dent+8,&off,8);memcpy(dent+16,&reclen,2);dent[18]=8;memcpy(dent+19,"data",5);
        if(!vc_putbytes(dent,b,sizeof(dent)))return -TARGET_EFAULT;vc_set(o,1);return 24;
    }
    case TARGET_NR_dup:return o?vc_handle(o):-TARGET_EBADF;
    case TARGET_NR_close:if(o){handles[a-VC_BASE]=NULL;o->refs--;return 0;}return -TARGET_EBADF;
    case TARGET_NR_mmap:return vc_map(a,b,c,d,pf450_fd_int(e),f); /* Linux fd argument is signed int32, including zero-extended -1. */
    case TARGET_NR_mprotect:if(b<=0||b>16*1024*1024||(c&~7)||(c&6)==6||(scratch_mapped&&overlaps(a,b,scratch_start,4096)&&(c&PROT_EXEC)))return -TARGET_EACCES;break;
    case TARGET_NR_munmap:if(b<=0||b>16*1024*1024)return -TARGET_EINVAL;if(scratch_mapped&&overlaps(a,b,scratch_start,4096)){if(a!=scratch_start||b!=4096)return -TARGET_EACCES;abi_long rc=get_errno(target_munmap(a,b));if(!rc)scratch_mapped=false;return rc;}break;
    case TARGET_NR_brk:
        if(!brk_known){brk_base=do_syscall1(env,no,0,0,0,0,0,0,0,0);brk_known=true;}
        if(a&&((abi_ulong)a<brk_base||(abi_ulong)a-brk_base>1024*1024))return brk_base;
        break;
    case TARGET_NR_sendmsg:return vc_ipc(true,a,b,c);
    case TARGET_NR_recvmsg:return vc_ipc(false,a,b,c);
    case TARGET_NR_write:break;
    case TARGET_NR_socket:case TARGET_NR_connect:case TARGET_NR_bind:case TARGET_NR_execve:case TARGET_NR_execveat:return -TARGET_EACCES;
    case TARGET_NR_exit:case TARGET_NR_exit_group:break;
    case TARGET_NR_arch_prctl:if(a!=0x1002&&a!=0x1003)return -TARGET_EACCES;break;
    case TARGET_NR_set_tid_address:case TARGET_NR_set_robust_list:case TARGET_NR_rseq:break;
    case TARGET_NR_getrandom:if(b<0||b>256||c&~3)return -TARGET_EINVAL;break;
    case TARGET_NR_getpid:case TARGET_NR_gettid:case TARGET_NR_getuid:case TARGET_NR_geteuid:case TARGET_NR_getgid:case TARGET_NR_getegid:break;
    case TARGET_NR_rt_sigaction:case TARGET_NR_rt_sigprocmask:case TARGET_NR_rt_sigreturn:break;
    case TARGET_NR_prlimit64:if(a||c)return -TARGET_EACCES;break;
    default:fprintf(stderr,"PF450_DYN_UNSUPPORTED_SYSCALL %d\n",no);return -TARGET_ENOSYS;
    }
    if(no==TARGET_NR_read||no==TARGET_NR_write){int real=vc_real(a,no==TARGET_NR_write);if(real<0)return -TARGET_EBADF;if(c<0||c>4096)return -TARGET_EINVAL;a=real;}
    return do_syscall1(env,no,a,b,c,d,e,f,g,h);
}
