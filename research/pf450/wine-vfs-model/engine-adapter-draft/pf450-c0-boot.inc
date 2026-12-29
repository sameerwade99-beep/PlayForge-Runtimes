/* Actual C0 QEMU Linux-user fixed worker bootstrap. Native operations here
 * are trusted startup/control only, never selected by guest syscall. */
#include "qemu/osdep.h"
#include "pf450-c0-control.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/un.h>
#include <linux/magic.h>
#include <poll.h>
#include <dirent.h>
#include <signal.h>
#define C0_FRAME_MAX (32u+65536u+128u)
#define C0_V6_MAGIC UINT32_C(0x50574634)
unsigned c0_role;
uint8_t c0_stdio_tokens[3][16];
uint8_t c0_epoch[16];
static uint64_t c0_rpc_seq,c0_ctl_seq=1;
static pid_t c0_parent;
static uid_t c0_uid;
static gid_t c0_gid;
static uint8_t *c0_pack;
static size_t c0_pack_len;
static uint8_t c0_txbuf[C0_FRAME_MAX],c0_rxbuf[C0_FRAME_MAX];
static const unsigned c0_wrap_ids[]={162,9,10,169,28,26,25};
static const unsigned c0_srv_ids[]={163,9,10};
static const unsigned c0_pre_ids[]={172,171,9,10,169,28,26,25};
static const size_t c0_pack_sizes[]={0,6803976,7240184,6845232};
static const char*const c0_pack_sha[]={NULL,"b55eca1238ca3cfd153aca71a204506317ac075ce6f1d3f37ee3ebeba0e107b8","bdf814d288966ed2912e0636f5cc718f82c534389d90fa3f2220892ae869ffb9","bcdfca321e1ffa5bc67b8343f978134df701cfe4bc53afd7aff033caf2da4ad7"};
static const char*const c0_original_env[]={
 "PATH=/runtime/wine-wow64/bin","LC_ALL=C","HOME=/home/pf401","TMPDIR=/private-tmp","USER=pf401","LOGNAME=pf401","WINEPREFIX=/runtime/prefix","WINEARCH=win64","WINEDEBUG=-all","WINEDLLOVERRIDES=mscoree,mshtml=;dnsapi=;winex11.drv=","LD_LIBRARY_PATH=/runtime/guest-libs","WINELOADERNOEXEC=1",NULL
};
static const char*const c0_wrap_argv[]={"/runtime/wine-wow64/bin/wine","C:\\pf444.exe",NULL};
static const char*const c0_server_argv[]={"/runtime/wine-wow64/bin/wineserver","-f","-p10",NULL};
static const char*const c0_pre_argv[]={"/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader","/runtime/wine-wow64/lib/wine/x86_64-unix/wine","C:\\pf444.exe",NULL};
const char*pf450_c0_exec_path(void){return c0_role==1?c0_wrap_argv[0]:c0_role==2?c0_server_argv[0]:c0_pre_argv[0];}
char**pf450_c0_argv(void){const char*const*a=c0_role==1?c0_wrap_argv:c0_role==2?c0_server_argv:c0_pre_argv;unsigned n=c0_role==1?2:3;char**r=g_new0(char*,n+1);for(unsigned i=0;i<n;i++)r[i]=g_strdup(a[i]);return r;}
char**pf450_c0_env(void){unsigned n=c0_role==3?12:11;char**r=g_new0(char*,n+1);for(unsigned i=0;i<n;i++)r[i]=g_strdup(c0_original_env[i]);return r;}
G_NORETURN void pf450_c0_stop(const char*reason){fprintf(stderr,"PF450_C0_BLOCKED_%s\n",reason);_exit(C0_EXIT_BLOCKED);}
static bool c0_fifo(int fd,int mode){struct stat st;int f=fcntl(fd,F_GETFL);return f>=0&&(f&O_ACCMODE)==mode&&!fstat(fd,&st)&&S_ISFIFO(st.st_mode);}
static bool c0_inventory(unsigned end){
 DIR*d=opendir("/proc/self/fd");if(!d)return false;unsigned mask=0;int own=dirfd(d);struct dirent*e;bool ok=true;errno=0;
 while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*p;long n=strtol(e->d_name,&p,10);if(*p||n<0||n>INT_MAX){ok=false;break;}if(n==own)continue;
  if(n>end||(mask&(1u<<n))){ok=false;break;}mask|=1u<<n;errno=0;}
 if(errno)ok=false;if(closedir(d))ok=false;return ok&&mask==((1u<<(end+1))-1);
}
static void c0_read_exact(void*out,size_t len){uint8_t*p=out;size_t n=0;while(n<len){ssize_t z=read(C0_NATIVE_SOURCE,p+n,len-n);if(z<0&&errno==EINTR)continue;if(z<=0)pf450_c0_stop("SOURCE_TRUNCATED");n+=(size_t)z;}}
static bool c0_hash(const void*p,size_t n,const char*hex,const uint8_t*raw){
 GChecksum*c=g_checksum_new(G_CHECKSUM_SHA256);if(!c)return false;g_checksum_update(c,p,n);bool ok;
 if(hex)ok=!strcmp(g_checksum_get_string(c),hex);else{uint8_t h[32];gsize size=sizeof(h);g_checksum_get_digest(c,h,&size);ok=size==32&&!memcmp(h,raw,32);}g_checksum_free(c);return ok;
}
static bool c0_fixed_data(int fd,size_t len,uint64_t dev,uint64_t ino){
 struct stat st;struct statfs fs;struct statvfs v;int f=fcntl(fd,F_GETFL);
 return f>=0&&(f&O_ACCMODE)==O_RDWR&&!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_size==(off_t)len&&st.st_uid==getuid()&&(st.st_mode&07777)==0600&&!st.st_nlink&&(uint64_t)st.st_dev==dev&&(uint64_t)st.st_ino==ino&&!fstatfs(fd,&fs)&&fs.f_type==(long)TMPFS_MAGIC&&!fstatvfs(fd,&v)&&(v.f_flag&ST_NOEXEC)&&!(v.f_flag&ST_RDONLY);
}
static void c0_send(const uint8_t*b,size_t n){
 ssize_t z;do{z=send(C0_NATIVE_CONTROL,b,n,MSG_NOSIGNAL);}while(z<0&&errno==EINTR);
 if(z!=(ssize_t)n)pf450_c0_stop("CONTROL_SEND");
}
static size_t c0_recv(uint8_t*b){
 struct pollfd p={C0_NATIVE_CONTROL,POLLIN,0};int rc;do{rc=poll(&p,1,30000);}while(rc<0&&errno==EINTR);if(rc<=0)pf450_c0_stop("CONTROL_TIMEOUT");
 union{struct cmsghdr a;uint8_t b[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(8*sizeof(int))];}ctl;
 memset(&ctl,0,sizeof(ctl));struct iovec i={.iov_base=b,.iov_len=C0_FRAME_MAX};struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=ctl.b,.msg_controllen=sizeof(ctl.b)};
 ssize_t z;do{z=recvmsg(C0_NATIVE_CONTROL,&m,MSG_CMSG_CLOEXEC);}while(z<0&&errno==EINTR);
 if(m.msg_controllen>sizeof(ctl.b))pf450_c0_stop("CONTROL_ANCILLARY_BOUNDS");
 bool cred=false,ok=z>0&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
 for(struct cmsghdr*h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)){
  size_t off=(size_t)((uint8_t*)h-ctl.b);if(off>m.msg_controllen||m.msg_controllen-off<sizeof(*h)||h->cmsg_len<CMSG_LEN(0)||h->cmsg_len>m.msg_controllen-off){ok=false;break;}
  size_t n=h->cmsg_len-CMSG_LEN(0);
  if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS){for(size_t j=0;j<n/sizeof(int);j++){int v;memcpy(&v,CMSG_DATA(h)+j*sizeof(v),sizeof(v));if(v>=0)close(v);}ok=false;}
  else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&n==sizeof(struct ucred)){struct ucred u;memcpy(&u,CMSG_DATA(h),sizeof(u));if(cred||u.pid!=c0_parent||u.uid!=c0_uid||u.gid!=c0_gid)ok=false;cred=true;}
  else ok=false;
 }
 if(!ok||!cred)pf450_c0_stop("CONTROL_AUTH");
 if(z==C0_CONTROL_BYTES&&c0_u32(b)==C0_CONTROL_MAGIC&&c0_u32(b+4)==C0_HANDSHAKE_STOP&&c0_u64(b+8)==0&&!memcmp(b+16,c0_epoch,16)&&c0_zero(b+32,C0_CONTROL_BYTES-32)){
  fprintf(stderr,"PF450_C0_TRUSTED_HANDSHAKE_STOP\n");_exit(C0_EXIT_HANDSHAKE);
 }
 return (size_t)z;
}
uint32_t pf450_c0_control(unsigned op,const uint8_t payload[96],uint8_t reply[96]){
 if(c0_ctl_seq==UINT64_MAX)pf450_c0_stop("CONTROL_SEQUENCE");
 memset(c0_txbuf,0,C0_CONTROL_BYTES);c0_p32(c0_txbuf,C0_CONTROL_MAGIC);c0_p32(c0_txbuf+4,op);c0_p64(c0_txbuf+8,c0_ctl_seq);memcpy(c0_txbuf+16,c0_epoch,16);if(payload)memcpy(c0_txbuf+32,payload,96);
 c0_send(c0_txbuf,C0_CONTROL_BYTES);size_t n=c0_recv(c0_rxbuf);
 if(n!=C0_CONTROL_BYTES||c0_u32(c0_rxbuf)!=C0_CONTROL_MAGIC||c0_u32(c0_rxbuf+4)!=op||c0_u64(c0_rxbuf+8)!=c0_ctl_seq++||memcmp(c0_rxbuf+16,c0_epoch,16))pf450_c0_stop("CONTROL_FRAME");
 uint32_t e=c0_u32(c0_rxbuf+32);if(e>4095)pf450_c0_stop("CONTROL_ERRNO");if(reply)memcpy(reply,c0_rxbuf+32,96);return e;
}
uint32_t pf450_c0_rpc(unsigned op,const uint8_t*b,size_t n,uint8_t*out,size_t cap,size_t*used){
 if(n>C0_FRAME_MAX-32||!used||c0_rpc_seq==UINT64_MAX)pf450_c0_stop("V6_REQUEST");
 memset(c0_txbuf,0,32);c0_p32(c0_txbuf,C0_V6_MAGIC);c0_p16(c0_txbuf+4,6);c0_p16(c0_txbuf+6,(uint16_t)op);c0_p64(c0_txbuf+8,c0_rpc_seq);c0_p32(c0_txbuf+16,(uint32_t)n);if(n)memcpy(c0_txbuf+32,b,n);
 c0_send(c0_txbuf,n+32);size_t z=c0_recv(c0_rxbuf);
 if(z<40||c0_u32(c0_rxbuf)!=C0_V6_MAGIC||c0_u16(c0_rxbuf+4)!=6||c0_u16(c0_rxbuf+6)!=op||c0_u64(c0_rxbuf+8)!=c0_rpc_seq++||c0_u32(c0_rxbuf+16)!=z-32||!c0_zero(c0_rxbuf+20,12))pf450_c0_stop("V6_RESPONSE");
 uint32_t e=c0_u32(c0_rxbuf+32),len=c0_u32(c0_rxbuf+36);if(len!=z-40||len>cap||(e&&len)||(!out&&len)||(e>4095&&e!=65536&&e!=65537&&e!=65539))pf450_c0_stop("V6_RESULT");
 if(len)memcpy(out,c0_rxbuf+40,len);*used=len;return e;
}
const uint8_t*pf450_dyn_image(int id,size_t*length){
 if(!length||!c0_pack)return NULL;unsigned n=c0_u32(c0_pack+16);
 for(unsigned i=0;i<n;i++){uint8_t*q=c0_pack+24+56u*i;if(c0_u32(q)==(unsigned)id){*length=(size_t)c0_u64(q+16);return c0_pack+c0_u64(q+8);}}
 return NULL;
}
static uint8_t*pf450_dyn_start(int argc,char**argv,char**envp,size_t*length){
 if(argc!=2||!envp||!envp[0]||strcmp(envp[0],"LC_ALL=C")||envp[1])pf450_c0_stop("ENTRY_ARGS");
 if(!strcmp(argv[1],"--pf450-c0-wrapper"))c0_role=1;else if(!strcmp(argv[1],"--pf450-c0-server"))c0_role=2;else if(!strcmp(argv[1],"--pf450-c0-preloader"))c0_role=3;else pf450_c0_stop("ENTRY_ROLE");
 pid_t owner=getppid();if(owner<=1||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=owner||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)pf450_c0_stop("LIFETIME");
 int sig=0;if(prctl(PR_GET_PDEATHSIG,&sig,0,0,0)||sig!=SIGKILL||!c0_inventory(c0_role==2?6:4)||!c0_fifo(0,O_RDONLY)||!c0_fifo(1,O_WRONLY)||!c0_fifo(2,O_WRONLY)||!c0_fifo(3,O_RDONLY))pf450_c0_stop("FD_INVENTORY");
 int t=0,yes=1,cred=0;socklen_t tl=sizeof(t),cl=sizeof(cred);struct sockaddr_un addr;socklen_t al=sizeof(addr);
 if(getsockopt(4,SOL_SOCKET,SO_TYPE,&t,&tl)||tl!=sizeof(t)||t!=SOCK_SEQPACKET||getpeername(4,(struct sockaddr*)&addr,&al)||addr.sun_family!=AF_UNIX||setsockopt(4,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))||getsockopt(4,SOL_SOCKET,SO_PASSCRED,&cred,&cl)||cred!=1)pf450_c0_stop("CONTROL_SOCKET");
 uint8_t h[C0_SOURCE_HEADER];c0_read_exact(h,sizeof(h));c0_parent=(pid_t)c0_u32(h+24);c0_uid=(uid_t)c0_u32(h+28);c0_gid=(gid_t)c0_u32(h+32);
 if(memcmp(h,"PFC0SRC1",8)||c0_u32(h+8)!=c0_role||c0_u32(h+12)!=c0_pack_sizes[c0_role]||!c0_u64(h+16)||c0_parent!=owner||c0_uid!=getuid()||c0_gid!=getgid()||!c0_zero(h+36,4)||(c0_role==3?c0_zero(h+40,16):!c0_zero(h+40,16))||!c0_zero(h+136,8))pf450_c0_stop("SOURCE_HEADER");
 c0_rpc_seq=c0_u64(h+16);memcpy(c0_epoch,h+40,16);memcpy(c0_stdio_tokens,h+56,48);for(unsigned j=0;j<3;j++)if(c0_zero(c0_stdio_tokens[j],16))pf450_c0_stop("STDIO_TOKEN");
 if(c0_role==2){if(!c0_fixed_data(5,4096,c0_u64(h+104),c0_u64(h+112))||!c0_fixed_data(6,1327104,c0_u64(h+120),c0_u64(h+128)))pf450_c0_stop("SHARED_IDENTITY");}
 else if(!c0_zero(h+104,32))pf450_c0_stop("UNEXPECTED_SHARED");
 c0_pack_len=c0_pack_sizes[c0_role];if(sysconf(_SC_PAGESIZE)!=4096)pf450_c0_stop("HOST_PAGE");size_t span=(c0_pack_len+4095)&~(size_t)4095;
 c0_pack=mmap(NULL,span,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(c0_pack==MAP_FAILED)pf450_c0_stop("PACK_ALLOC");c0_read_exact(c0_pack,c0_pack_len);
 uint8_t extra;ssize_t r;do{r=read(3,&extra,1);}while(r<0&&errno==EINTR);if(r||close(3)||!c0_hash(c0_pack,c0_pack_len,c0_pack_sha[c0_role],NULL))pf450_c0_stop("PACK_HASH_EOF");
 unsigned count=c0_role==1?7:c0_role==2?3:8;const unsigned*ids=c0_role==1?c0_wrap_ids:c0_role==2?c0_srv_ids:c0_pre_ids;
 if(memcmp(c0_pack,"PFC0ELF1",8)||c0_u32(c0_pack+8)!=1||c0_u32(c0_pack+12)!=c0_role||c0_u32(c0_pack+16)!=count||c0_u32(c0_pack+20))pf450_c0_stop("PACK_SCHEMA");
 size_t at=24+56u*count;for(unsigned j=0;j<count;j++){uint8_t*q=c0_pack+24+56u*j;uint64_t size=c0_u64(q+16);
  if(c0_u32(q)!=ids[j]||c0_u32(q+4)||c0_u64(q+8)!=at||at>c0_pack_len||!size||size>c0_pack_len-at||!c0_hash(c0_pack+at,size,NULL,q+24))pf450_c0_stop("PACK_MEMBER");at+=size;}
 if(at!=c0_pack_len||mprotect(c0_pack,span,PROT_READ))pf450_c0_stop("PACK_READONLY");
 uint8_t reply[96];if(pf450_c0_control(C0_READY,NULL,reply)||!c0_zero(reply+4,92))pf450_c0_stop("READY_DENIED");
 unsigned main_id=c0_role==1?162:c0_role==2?163:172;const uint8_t*main_image=pf450_dyn_image((int)main_id,length);if(!main_image)pf450_c0_stop("MAIN_IMAGE");
 fprintf(stderr,"PF450_C0_FIXED_BOOT_READY role=%u\n",c0_role);return (uint8_t*)main_image;
}
