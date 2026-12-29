/* C0 trusted native supervisor source increment, no engine spawn entrypoint.
 * Exact precreated children/channels only; no guest OS descriptor or path.
 * Caller is responsible for fixed authenticated engine launch and complete
 * session cancellation/reap if any routine returns false. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <spawn.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/evp.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <linux/magic.h>
#include "pf450-c0-control.h"
#include "pfw_c0_host_unified.h"
#include "pfw_host_transport_v6.h"
struct c0_supervisor_worker{
 struct pfw_channel channel;struct stat fd_pin[7];bool fd_pinned;
 int pidfd;pid_t pid;unsigned role;uint64_t seq;bool ready,frozen,reaped;uint8_t epoch[16];
};
#include "pf450-c0-observer.inc"
struct c0_supervisor{
 struct c0_observer observer;bool stop_sent,server_listening,wrapper_started;unsigned last_role,last_op;uint64_t accepted_frames;
 struct pfw_session*s;
 struct c0_supervisor_worker worker[2];
 struct stat data[2];bool data_pinned;
 struct c0_lease lease[2];uint8_t token[2][16],challenge[2][16];
 bool pending[2],mapped[2];uint64_t native_addr[2];
 uint8_t frozen_epoch[16];bool old_reaped;
};
static size_t c0_data_size(unsigned id){return id?C0_D1:C0_D0;}
static bool c0_worker_live(const struct c0_supervisor_worker*w){
 if(!w||w->pid<=1||w->pidfd<0||w->reaped)return false;
 struct pollfd p={w->pidfd,POLLIN,0};return poll(&p,1,0)==0;
}
static bool c0_channel_identity(const struct c0_supervisor_worker*w){
 struct stat st;int type=0,cred=0;socklen_t tl=sizeof(type),cl=sizeof(cred);struct sockaddr_un peer;socklen_t pl=sizeof(peer);
 if(!w->channel.prepared||w->channel.fd<0||fstat(w->channel.fd,&st)||!S_ISSOCK(st.st_mode)||
    (uint64_t)st.st_dev!=w->channel.dev||(uint64_t)st.st_ino!=w->channel.ino||
    getsockopt(w->channel.fd,SOL_SOCKET,SO_TYPE,&type,&tl)||tl!=sizeof(type)||type!=SOCK_SEQPACKET||
    getsockopt(w->channel.fd,SOL_SOCKET,SO_PASSCRED,&cred,&cl)||cl!=sizeof(cred)||cred!=1||
    getpeername(w->channel.fd,(struct sockaddr*)&peer,&pl)||peer.sun_family!=AF_UNIX)return false;
 if(pl==offsetof(struct sockaddr_un,sun_path))return true;
 if(pl!=offsetof(struct sockaddr_un,sun_path)+6||peer.sun_path[0])return false;
 for(unsigned i=1;i<6;i++){char c=peer.sun_path[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;}return true;
}
bool c0_supervisor_attach(struct c0_supervisor_worker*w,const struct pfw_channel*ch,pid_t pid,unsigned role,const uint8_t epoch[16]){
 if(!w||!ch||!ch->prepared||pid<=1||role<1||role>3||!epoch||
   (role==3?c0_zero(epoch,16):!c0_zero(epoch,16)))return false;
 *w=(struct c0_supervisor_worker){.channel=*ch,.pidfd=-1,.pid=pid,.role=role,.seq=1};
 memcpy(w->epoch,epoch,16);
 w->channel.expected=(struct pfw_kernel_peer){pid,getuid(),getgid()};
 w->pidfd=(int)syscall(SYS_pidfd_open,pid,0);
 if(w->pidfd<0||!c0_worker_live(w)||!c0_channel_identity(w)){
  if(w->pidfd>=0)close(w->pidfd);w->pidfd=-1;return false;
 }
 return true;
}
/* Fixed producer-verified D0/D1 only; caller passes retained trusted
 * descriptors, never a guest fd. Both identities distinct and exact. */
bool c0_supervisor_pin_data(struct c0_supervisor*c,const int data[2]){
 if(!c||!data||c->data_pinned||data[0]==data[1])return false;
 for(unsigned j=0;j<2;j++){struct statfs fs;struct statvfs v;
 if(fstatfs(data[j],&fs)||fs.f_type!=(long)TMPFS_MAGIC||fstatvfs(data[j],&v)||!(v.f_flag&ST_NOEXEC)||(v.f_flag&ST_RDONLY)||
  fstat(data[j],&c->data[j])||!S_ISREG(c->data[j].st_mode)||
  c->data[j].st_size!=(off_t)c0_data_size(j)||c->data[j].st_uid!=getuid()||
  (c->data[j].st_mode&07777)!=0600||c->data[j].st_nlink)return false;}
 if(c->data[0].st_dev==c->data[1].st_dev&&c->data[0].st_ino==c->data[1].st_ino)return false;
 c->data_pinned=true;return true;
}
static bool c0_worker_fds_exact(const struct c0_supervisor_worker*w){
 if(!w->fd_pinned||!c0_worker_live(w))return false;char path[80];
 if(snprintf(path,sizeof(path),"/proc/%ld/fd",(long)w->pid)>=(int)sizeof(path))return false;
 DIR*d=opendir(path);if(!d)return false;unsigned mask=0,expected=w->role==2?0x77u:0x17u;bool ok=true;struct dirent*e;errno=0;
 while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*end;long i=strtol(e->d_name,&end,10);
  if(*end||i<0||i>6||!(expected&(1u<<i))||(mask&(1u<<i))){ok=false;break;}mask|=1u<<i;
  struct stat st;if(fstatat(dirfd(d),e->d_name,&st,0)||st.st_dev!=w->fd_pin[i].st_dev||st.st_ino!=w->fd_pin[i].st_ino||
    (st.st_mode&S_IFMT)!=(w->fd_pin[i].st_mode&S_IFMT)){ok=false;break;}errno=0;
 }if(errno)ok=false;if(closedir(d))ok=false;return ok&&mask==expected&&c0_worker_live(w);
}
/* The trusted worker reported a native address for one fixed shared alias;
 * supervisor checks exact live child map, never dereferences its address.
 * Reject noncanonical/range, offset, extra overlap, W+X, wrong identity. */
static bool c0_map_exact(const struct c0_supervisor*c,const struct c0_supervisor_worker*w,unsigned id,uint64_t addr,bool absent){
 size_t len=c0_data_size(id);
 if(id>1||!c->data_pinned||!c0_worker_fds_exact(w)||addr<4096||(addr&4095)||addr>UINT64_MAX-len||!c0_worker_live(w))return false;
 char path[80];if(snprintf(path,sizeof(path),"/proc/%ld/maps",(long)w->pid)>=(int)sizeof(path))return false;
 FILE*f=fopen(path,"re");if(!f)return false;char line[4096];unsigned hits=0,lines=0;bool ok=true;
 while(fgets(line,sizeof(line),f)){
  unsigned long long a,b,off,ino;unsigned ma,mi;char perm[5]={0};
  if(++lines>4096||!strchr(line,'\n')||sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&a,&b,perm,&off,&ma,&mi,&ino)!=7||a>=b||
     (perm[1]=='w'&&perm[2]=='x')){ok=false;break;}
  if(addr>=b||a>=addr+len)continue;hits++;
  if(absent||a!=addr||b!=addr+len||off||perm[0]!=(id?'r':'-')||perm[1]!='w'||perm[2]!='-'||perm[3]!='s'||
      ino!=(uint64_t)c->data[id].st_ino||ma!=major(c->data[id].st_dev)||mi!=minor(c->data[id].st_dev)){ok=false;break;}
 }
 if(ferror(f))ok=false;if(fclose(f))ok=false;return ok&&hits==(absent?0u:1u)&&c0_worker_live(w);
}
static const char*const c0_env12[]={
 "PATH=/runtime/wine-wow64/bin","LC_ALL=C","HOME=/home/pf401","TMPDIR=/private-tmp","USER=pf401","LOGNAME=pf401",
 "WINEPREFIX=/runtime/prefix","WINEARCH=win64","WINEDEBUG=-all","WINEDLLOVERRIDES=mscoree,mshtml=;dnsapi=;winex11.drv=",
 "LD_LIBRARY_PATH=/runtime/guest-libs","WINELOADERNOEXEC=1",NULL
};
static const char*const c0_i386_pre[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader","/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
static const char*const c0_i386_wine[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
static const char*const c0_x64_pre[]={"/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader","/runtime/wine-wow64/lib/wine/x86_64-unix/wine","C:\\pf444.exe",NULL};
static bool c0_ctl_exec(struct c0_supervisor*c,struct c0_supervisor_worker*w,const uint8_t*q,uint8_t*r){
 unsigned attempt=c0_u32(q);if(w->role!=1||w->frozen||!w->ready||!c0_zero(q+4,92)||attempt<1||attempt>3)return false;
 const char*const*argv=attempt==1?c0_i386_pre:attempt==2?c0_i386_wine:c0_x64_pre;
 size_t argc=attempt==2?2:3;int e=pfw_c0_host_exec_request(c->s,w->channel.peer,argv[0],argv,argc,c0_env12,12,c->frozen_epoch);
 if(attempt!=3){if(e!=ENOENT)return false;c0_p32(r,ENOENT);return true;}
 if(e||c0_zero(c->frozen_epoch,16))return false;w->frozen=true;memcpy(r+4,c->frozen_epoch,16);return true;
}
static bool c0_ctl_map(struct c0_supervisor*c,struct c0_supervisor_worker*w,unsigned op,const uint8_t*q,uint8_t*r){
 if(w->role!=2||!w->ready||!c->data_pinned)return false;
 if(op==C0_PROBE_RX){
  if(!c0_zero(q+40,56)||c0_u64(q+16)>SIZE_MAX||c0_u64(q+32)>SIZE_MAX)return false;
  int e=pfw_c0_host_probe(c->s,w->channel.peer,q,(size_t)c0_u64(q+16),c0_u32(q+24),c0_u32(q+28),(size_t)c0_u64(q+32));
  if(e!=EACCES)return false;c0_p32(r,e);return true;
 }
 if(op==C0_MAP_PREPARE){
  unsigned id=c0_u32(q+24);if(id>1||c->pending[id]||c->mapped[id]||!c0_zero(q+52,44)||c0_u64(q+36)!=c0_data_size(id)||c0_u64(q+44))return false;
  if(pfw_c0_worker_prepare(c->s,w->channel.peer,q,c0_u64(q+16),id,c0_data_size(id),c0_u32(q+28),c0_u32(q+32),0,&c->lease[id],c->challenge[id]))return false;
  if(c0_zero(c->lease[id].token,16)||c0_zero(c->challenge[id],16))return false;
  memcpy(c->token[id],q,16);c->pending[id]=true;memcpy(r+4,c->lease[id].token,16);memcpy(r+20,c->challenge[id],16);return true;
 }
 if(op==C0_MAP_PROOF){
  unsigned id=2;for(unsigned j=0;j<2;j++)if(c->pending[j]&&!memcmp(q,c->token[j],16)&&!memcmp(q+16,c->lease[j].token,16)&&!memcmp(q+32,c->challenge[j],16))id=j;
  if(id>1||!c0_zero(q+64,32)||c0_u64(q+56)!=c0_data_size(id)||!c0_map_exact(c,w,id,c0_u64(q+48),false))return false;
  if(pfw_c0_engine_worker_commit(c->s,w->channel.peer,c->token[id],&c->lease[id],c->challenge[id]))return false;
  c->pending[id]=false;c->mapped[id]=true;c->native_addr[id]=c0_u64(q+48);memset(c->challenge[id],0,16);return true;
 }
 if(op==C0_UNMAP_PROOF){
  unsigned id=c0_u32(q+32);if(id>1||!c->mapped[id]||memcmp(q,c->lease[id].token,16)||!c0_zero(q+36,60)||
   c0_u64(q+16)!=c->native_addr[id]||c0_u64(q+24)!=c0_data_size(id)||!c0_map_exact(c,w,id,c->native_addr[id],true))return false;
  if(pfw_c0_worker_release(c->s,w->channel.peer,&c->lease[id],c0_data_size(id),0))return false;
  c->mapped[id]=false;c->native_addr[id]=0;memset(c->token[id],0,16);return true;
 }
 return false;
}
/* Called only on authenticated packet received from the pinned channel.
 * This source function is separated from polling and fixed process spawn. */
bool c0_supervisor_control(struct c0_supervisor*c,struct c0_supervisor_worker*w,const uint8_t*frame,size_t n,uint8_t out[C0_CONTROL_BYTES]){
 if(!c||!w||!frame||!out||n!=C0_CONTROL_BYTES||!c0_channel_identity(w)||!c0_worker_live(w)||
    c0_u32(frame)!=C0_CONTROL_MAGIC||c0_u64(frame+8)!=w->seq||w->seq==UINT64_MAX||memcmp(frame+16,w->epoch,16)||w->frozen)return false;
 unsigned op=c0_u32(frame+4);memset(out,0,C0_CONTROL_BYTES);memcpy(out,frame,32);
 const uint8_t*q=frame+32;uint8_t*r=out+32;
 if(op==C0_READY){
  if(w->ready||!c0_zero(q,96)||!c0_worker_fds_exact(w))return false;
  if(w->role==3){if(!c->old_reaped||memcmp(w->epoch,c->frozen_epoch,16)||!pfw_c0_host_exec_resume(c->s,w->epoch))return false;
   w->channel.peer=pfw_test_peer(c->s,0);if(!w->channel.peer)return false;}
  else if(!w->channel.peer)return false;
  w->ready=true;
 }else if(op==C0_EXEC_REQUEST){if(!c0_ctl_exec(c,w,q,r))return false;}
 else if(!c0_ctl_map(c,w,op,q,r))return false;
 w->seq++;return true;
}
/* Old role can be replaced ONLY after kernel-authenticated EOF, exact
 * live original pidfd completion and waitpid exit73. No stale PID reuse. */
bool c0_supervisor_reap_frozen(struct c0_supervisor*c,struct c0_supervisor_worker*w){
 if(!c||!w||w->role!=1||!w->frozen||w->pidfd<0||w->reaped||c->old_reaped)return false;
 struct pollfd p[2]={{w->channel.fd,POLLIN,0},{w->pidfd,POLLIN,0}};
 if(poll(p,2,2000)<=0)return false;
 uint8_t b[PFW_FRAME_MAX];size_t n=0;unsigned got=0,closed=0;
 if(pfw_receive_packet(w->channel.fd,&w->channel.expected,b,sizeof(b),&n,&got,&closed)!=PFW_TRANSPORT_PEER_LOST||got||closed||n)return false;
 struct pollfd d={w->pidfd,POLLIN,0};if(poll(&d,1,2000)<=0||!(d.revents&POLLIN))return false;
 int st;pid_t pid;do{pid=waitpid(w->pid,&st,0);}while(pid<0&&errno==EINTR);
 if(pid!=w->pid)return false;w->reaped=true;
 int cherr=close(w->channel.fd),pderr=close(w->pidfd);w->channel.fd=w->pidfd=-1;if(cherr||pderr)return false;
 if(!WIFEXITED(st)||WEXITSTATUS(st)!=C0_EXIT_FROZEN)return false;c->old_reaped=true;return true;
}

/* Actual fixed credentialed actor dispatch. Supervisor poll owns deadline,
 * exact PIDFD, cancellation and failure cleanup. No generic frame routing.
 * V6 returns zero response only for the trusted deferred WAIT_RESUME. */
static bool c0_send_terminal_stop(struct c0_supervisor_worker*w){
 if(!w->ready||w->frozen||!c0_worker_live(w)||!c0_channel_identity(w))return false;
 uint8_t stop[C0_CONTROL_BYTES]={0};c0_p32(stop,C0_CONTROL_MAGIC);c0_p32(stop+4,C0_HANDSHAKE_STOP);memcpy(stop+16,w->epoch,16);
 return pfw_send_packet(w->channel.fd,stop,sizeof(stop));
}
bool c0_supervisor_step(struct c0_supervisor*c,struct c0_supervisor_worker*w){
 if(!c||!w||c->stop_sent||w->frozen||!c0_worker_live(w)||!c0_channel_identity(w)){puts("PF450_C0_ACTOR_GATE stage=31");return false;}
 uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX];size_t n=0,z=0;unsigned got=0,closed=0;
 int rx=pfw_receive_packet(w->channel.fd,&w->channel.expected,req,sizeof(req),&n,&got,&closed);
 if(rx!=PFW_TRANSPORT_OK||got||closed||n<4){printf("PF450_C0_ACTOR_GATE role=%u stage=32 transport=%d\n",w->role,rx);return false;}
 c->last_role=w->role;c->last_op=c0_u32(req)==C0_CONTROL_MAGIC?c0_u32(req+4):n>=8?c0_u16(req+6):0;
 if(c0_u32(req)==C0_CONTROL_MAGIC){
  if(!c0_supervisor_control(c,w,req,n,resp)){printf("PF450_C0_ACTOR_GATE role=%u stage=33\n",w->role);return false;}z=C0_CONTROL_BYTES;
 }else if(c0_u32(req)==PFW_FRAME_MAGIC){
  if(!w->ready||!w->channel.peer||n<PFW_HEADER_BYTES||c0_u16(req+4)!=PFW_PROTOCOL_V6)return false;
  struct c0_obs_pre before=c0_obs_before(c->s,w->channel.peer,req,n);
  if(!pfw_dispatch_frame(c->s,w->channel.peer,req,n,resp,sizeof(resp),&z))return false;
  if(!z)return c0_u16(req+6)==PFW_V6_WAIT_RESUME;
  if(w->role==2&&c0_u16(req+6)==PFW_V5_LISTEN&&z==40&&!c0_u32(resp+32)&&!c0_u32(resp+36))c->server_listening=true;
  if(!c0_obs_after(&c->observer,c->s,w->channel.peer,w->role==2,&before,req,n,resp,z))return false;
  if(c->observer.complete){
   /* Client CLOSE has committed; terminal replaces normal syscall reply,
    * preventing any following unsupported lifecycle from executing.
    * NOT success until exact both exit74, reaps and provider cleanup. */
   if(w->role!=3||!c0_send_terminal_stop(w)||!c0_send_terminal_stop(&c->worker[1]))return false;
   c->stop_sent=true;return true;
  }
 }else return false;
 if(!pfw_send_packet(w->channel.fd,resp,z)){printf("PF450_C0_ACTOR_GATE role=%u stage=34\n",w->role);return false;}c->accepted_frames++;return true;
}
bool c0_supervisor_ready(struct c0_supervisor*c,struct c0_supervisor_worker*w,uint64_t monotonic_ns){
 if(!c||!w||c->stop_sent||!w->ready||w->frozen||!c0_worker_live(w)||!c0_channel_identity(w)||!w->channel.peer||
    !pfw_v6_advance_time(c->s,monotonic_ns))return false;
 uint8_t out[PFW_FRAME_MAX];size_t used=0;
 if(!pfw_v6_collect_ready(c->s,w->channel.peer,out,sizeof(out),&used))return false;
 return !used||pfw_send_packet(w->channel.fd,out,used);
}

/* Generated only after exact native engine build + independent static hash
 * proof. No argv, environment, native path or digest supplied by guest or
 * runtime user. Link fails until these exact reviewed constants exist. */
extern const char pf450_c0_fixed_native_engine_path[];
extern const uint8_t pf450_c0_fixed_native_engine_sha[32];
extern const uint64_t pf450_c0_fixed_native_engine_size;
struct c0_launch_io{int output[2];struct stat stdio[3],control;};
static int c0_open_native_engine(struct stat*st){
 const char*p=pf450_c0_fixed_native_engine_path;
 if(!p||p[0]!='/'||!pf450_c0_fixed_native_engine_size||pf450_c0_fixed_native_engine_size>128u*1024u*1024u||
    c0_zero(pf450_c0_fixed_native_engine_sha,32))return -1;
 int fd=open(p,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
 if(fstat(fd,st)||!S_ISREG(st->st_mode)||st->st_uid!=getuid()||st->st_nlink!=1||
    (st->st_mode&07777)!=0500||st->st_size!=(off_t)pf450_c0_fixed_native_engine_size){close(fd);return -1;}
 EVP_MD_CTX*h=EVP_MD_CTX_new();bool ok=h&&EVP_DigestInit_ex(h,EVP_sha256(),NULL)==1;uint8_t b[65536],sha[32];uint64_t count=0;unsigned hn=0;
 while(ok&&count<pf450_c0_fixed_native_engine_size){size_t k=pf450_c0_fixed_native_engine_size-count;if(k>sizeof(b))k=sizeof(b);
  ssize_t z=pread(fd,b,k,(off_t)count);if(z<0&&errno==EINTR)continue;if(z<=0||EVP_DigestUpdate(h,b,(size_t)z)!=1){ok=false;break;}count+=(uint64_t)z;}
 if(ok)ok=count==pf450_c0_fixed_native_engine_size&&EVP_DigestFinal_ex(h,sha,&hn)==1&&hn==32&&!memcmp(sha,pf450_c0_fixed_native_engine_sha,32);
 EVP_MD_CTX_free(h);struct stat after;
 if(!ok||fstat(fd,&after)||after.st_dev!=st->st_dev||after.st_ino!=st->st_ino||after.st_size!=st->st_size||
    after.st_ctim.tv_sec!=st->st_ctim.tv_sec||after.st_ctim.tv_nsec!=st->st_ctim.tv_nsec){close(fd);return -1;}
 return fd;
}
static bool c0_native_exe_identity(pid_t pid,const struct stat*expect){
 char p[80];if(snprintf(p,sizeof(p),"/proc/%ld/exe",(long)pid)>=(int)sizeof(p))return false;
 struct stat st;return !stat(p,&st)&&st.st_dev==expect->st_dev&&st.st_ino==expect->st_ino&&st.st_size==expect->st_size;
}
static uint64_t c0_mono_ms(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||(uint64_t)t.tv_sec>UINT64_MAX/1000u)return 0;return (uint64_t)t.tv_sec*1000u+(uint64_t)t.tv_nsec/1000000u;
}
static bool c0_source_write(int fd,const uint8_t*b,size_t n,uint64_t deadline){
 size_t done=0;while(done<n){uint64_t now=c0_mono_ms();if(!now||now>=deadline)return false;
  struct pollfd p={fd,POLLOUT,0};int rc=poll(&p,1,(int)(deadline-now));if(rc<0&&errno==EINTR)continue;if(rc<=0||!(p.revents&POLLOUT))return false;
  ssize_t z=write(fd,b+done,n-done);if(z<0&&(errno==EINTR||errno==EAGAIN))continue;if(z<=0)return false;done+=(size_t)z;
 }return true;
}
static void c0_closefd(int*fd){if(*fd>=0){close(*fd);*fd=-1;}}
/* Fixed launch owner must arrange signed catalogue and exact provider
 * first. This host-only routine consumes boot-pack one-shot authority.
 * Returns false on any error; caller MUST cancel and reap other live peer.
 * No host path is read from request, no root, no general exec forwarding. */
struct c0_log_line {char b[128];size_t n;bool overflow;};
static void c0_fixed_marker(struct c0_log_line*l,unsigned role){
 if(l->overflow)return;l->b[l->n]=0;
 static const char*const boot[]={NULL,"PF450_C0_FIXED_BOOT_READY role=1","PF450_C0_FIXED_BOOT_READY role=2","PF450_C0_FIXED_BOOT_READY role=3"};
 if(role>=1&&role<=3&&!strcmp(l->b,boot[role])){printf("PF450_C0_WORKER_FIXED_MARKER role=%u marker=PF450_C0_FIXED_BOOT_READY\n",role);return;}
 static const char*const exact[]={"PF450_C0_FIXED_MAIN_LOADED","PF450_C0_MAIN_LOAD_OK","PF450_C0_INTERP_LOAD_OK","PF450_DYN_PINNED_INTERPRETER_CACHE_LOADED","PF450_C0_FIXED_WRAPPER_FROZEN","PF450_C0_TRUSTED_HANDSHAKE_STOP"};
 for(unsigned i=0;i<sizeof(exact)/sizeof(*exact);i++)if(!strcmp(l->b,exact[i])){printf("PF450_C0_WORKER_FIXED_MARKER role=%u marker=%s\n",role,exact[i]);return;}
 static const char prefix[]="PF450_C0_BLOCKED_";size_t z=sizeof(prefix)-1;if(l->n<=z||l->n-z>64||memcmp(l->b,prefix,z))return;
 for(size_t j=z;j<l->n;j++){char x=l->b[j];if(!((x>='A'&&x<='Z')||(x>='0'&&x<='9')||x=='_'))return;}
 printf("PF450_C0_WORKER_FIXED_MARKER role=%u marker=%s\n",role,l->b);
}
static void c0_log_filter(struct c0_log_line*l,const uint8_t*b,size_t n,unsigned role){
 for(size_t i=0;i<n;i++){if(b[i]=='\n'){c0_fixed_marker(l,role);l->n=0;l->overflow=false;}else if(l->n<sizeof(l->b)-1&&!l->overflow)l->b[l->n++]=(char)b[i];else l->overflow=true;}
}
static bool c0_drain_io(struct c0_launch_io*io,size_t count[2],bool final,struct c0_log_line lines[2],unsigned role){
 uint8_t b[4096];for(unsigned j=0;j<2;j++){
  while(io->output[j]>=0){
   struct pollfd p={io->output[j],POLLIN,0};int rc=poll(&p,1,final?100:0);
   if(rc<0&&errno==EINTR)continue;if(rc<0)return false;if(!rc){if(final)return false;break;}
   if(!(p.revents&(POLLIN|POLLHUP)))return false;
   ssize_t n=read(io->output[j],b,sizeof(b));if(n<0&&errno==EINTR)continue;if(n<0)return false;
   if(!n){if(close(io->output[j]))return false;io->output[j]=-1;break;}
   if((size_t)n>65536u-count[j])return false;count[j]+=(size_t)n;c0_log_filter(&lines[j],b,(size_t)n,role);
  }
 }return true;
}
static void c0_launch_stage(unsigned role,unsigned stage){printf("PF450_C0_LAUNCH_STAGE role=%u stage=%u\n",role,stage);}
bool c0_supervisor_spawn_fixed(struct c0_supervisor*c,unsigned role,struct c0_launch_io*io){
 c0_launch_stage(role,1);if(!c||!c->s||!io||role<1||role>3)return false;
 struct c0_supervisor_worker*w=&c->worker[role==2?1:0];
 if(role==3?(!c->old_reaped||!w->reaped||c0_zero(c->frozen_epoch,16)):w->pid>0)return false;
 *io=(struct c0_launch_io){.output={-1,-1}};
 const struct pfw_authenticated_peer*p=role==3?NULL:pfw_test_peer(c->s,role==2?1:0);
 uint8_t epoch[16]={0},stdio_token[3][16],header[C0_SOURCE_HEADER]={0};
 if(role==3)memcpy(epoch,c->frozen_epoch,16);
 c0_launch_stage(role,2);uint64_t seq=pfw_c0_engine_peer_sequence(c->s,p,epoch);if(!seq)return false;
 c0_launch_stage(role,3);if(role==3?!pfw_c0_engine_frozen_stdio(c->s,epoch,stdio_token):!pfw_c0_engine_stdio(c->s,p,stdio_token))return false;
 static const size_t sizes[]={0,6803976,7240184,6845232};size_t size=sizes[role];
 c0_launch_stage(role,4);uint8_t*pack=malloc(size);if(!pack)return false;
 int engine=-1,source[2]={-1,-1},stdin_pipe[2]={-1,-1},stdout_pipe[2]={-1,-1},stderr_pipe[2]={-1,-1},channel[2]={-1,-1};
 int data[2]={-1,-1},high[7]={-1,-1,-1,-1,-1,-1,-1};struct stat engine_st;pid_t pid=0;
 posix_spawn_file_actions_t fa;posix_spawnattr_t attr;bool fa_ok=false,attr_ok=false,ok=false;
 c0_launch_stage(role,5);if(!pfw_c0_engine_bootpack(c->s,p,epoch,role,pack,size))goto done;
 c0_launch_stage(role,6);if(role==2&&!pfw_c0_worker_bootstrap(c->s,p,data))goto done;
 c0_launch_stage(role,7);if(role==2&&!c0_supervisor_pin_data(c,data))goto done;
 c0_launch_stage(role,8);engine=c0_open_native_engine(&engine_st);if(engine<0)goto done;
 /* Trusted supervisor SIGPIPE ignored for bounded source writes; do not
  * silently change caller state. Child gets normal SIGPIPE disposition. */
 c0_launch_stage(role,9);struct sigaction sigpipe;if(sigaction(SIGPIPE,NULL,&sigpipe)||sigpipe.sa_handler!=SIG_IGN)goto done;
 c0_launch_stage(role,10);if(pipe2(source,O_CLOEXEC)||pipe2(stdin_pipe,O_CLOEXEC)||pipe2(stdout_pipe,O_CLOEXEC)||pipe2(stderr_pipe,O_CLOEXEC)||
    socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel))goto done;
 c0_launch_stage(role,11);struct pfw_channel ch;if(!pfw_enable_credentials(channel[0])||!pfw_enable_credentials(channel[1])||!pfw_prepare_channel(channel[0],&ch))goto done;
 ch.peer=p;
 int src[]={stdin_pipe[0],stdout_pipe[1],stderr_pipe[1],source[0],channel[1],data[0],data[1]};
 unsigned n=role==2?7:5;
 c0_launch_stage(role,12);for(unsigned j=0;j<n;j++){high[j]=fcntl(src[j],F_DUPFD_CLOEXEC,64);if(high[j]<0)goto done;}
 c0_launch_stage(role,13);for(unsigned j=0;j<3;j++)if(fstat(src[j],&io->stdio[j]))goto done;
 if(fstat(channel[1],&io->control))goto done;
 c0_launch_stage(role,14);if(posix_spawn_file_actions_init(&fa))goto done;fa_ok=true;
 c0_launch_stage(role,15);if(posix_spawnattr_init(&attr))goto done;attr_ok=true;
 c0_launch_stage(role,16);sigset_t defaults;sigemptyset(&defaults);sigaddset(&defaults,SIGPIPE);
 if(posix_spawnattr_setsigdefault(&attr,&defaults)||posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETSIGDEF))goto done;
 c0_launch_stage(role,17);for(unsigned j=0;j<n;j++)if(posix_spawn_file_actions_adddup2(&fa,high[j],(int)j))goto done;
 c0_launch_stage(role,18);if(posix_spawn_file_actions_addclosefrom_np(&fa,(int)n))goto done;
 const char*arg=role==1?"--pf450-c0-wrapper":role==2?"--pf450-c0-server":"--pf450-c0-preloader";
 char*argv[]={(char*)pf450_c0_fixed_native_engine_path,(char*)arg,NULL};char*env[]={"LC_ALL=C",NULL};
 c0_launch_stage(role,19);if(posix_spawn(&pid,argv[0],&fa,&attr,argv,env))goto done;
 c0_launch_stage(role,20);if(!c0_supervisor_attach(w,&ch,pid,role,epoch)){if(w->pid==pid)w->channel.fd=-1;goto done;}
 channel[0]=-1;
 for(unsigned j=0;j<3;j++)w->fd_pin[j]=io->stdio[j];w->fd_pin[4]=io->control;
 if(role==2){w->fd_pin[5]=c->data[0];w->fd_pin[6]=c->data[1];}w->fd_pinned=true;
 /* Exact child exe identity before any source bytes or virtual authority
  * supplied, with fixed immutable source held open. */
 c0_launch_stage(role,21);if(!c0_native_exe_identity(pid,&engine_st)||!c0_worker_live(w))goto done;
 c0_closefd(&stdin_pipe[0]);c0_closefd(&stdin_pipe[1]);c0_closefd(&source[0]);
 c0_closefd(&stdout_pipe[1]);c0_closefd(&stderr_pipe[1]);c0_closefd(&channel[1]);
 for(unsigned j=0;j<n;j++)c0_closefd(&high[j]);
 memcpy(header,"PFC0SRC1",8);c0_p32(header+8,role);c0_p32(header+12,size);c0_p64(header+16,seq);
 c0_p32(header+24,(uint32_t)getpid());c0_p32(header+28,getuid());c0_p32(header+32,getgid());
 memcpy(header+40,epoch,16);memcpy(header+56,stdio_token,48);
 if(role==2){for(unsigned j=0;j<2;j++){c0_p64(header+104+16*j,c->data[j].st_dev);c0_p64(header+112+16*j,c->data[j].st_ino);}}
 c0_launch_stage(role,22);int flags=fcntl(source[1],F_GETFL);if(flags<0||fcntl(source[1],F_SETFL,flags|O_NONBLOCK))goto done;
 c0_launch_stage(role,23);uint64_t now=c0_mono_ms();if(!now||now>UINT64_MAX-10000)goto done;
 if(!c0_source_write(source[1],header,sizeof(header),now+10000))goto done;
 c0_launch_stage(role,24);if(!c0_source_write(source[1],pack,size,now+10000))goto done;
 c0_launch_stage(role,25);if(close(source[1])){source[1]=-1;goto done;}source[1]=-1;
 c0_launch_stage(role,26);io->output[0]=stdout_pipe[0];stdout_pipe[0]=-1;io->output[1]=stderr_pipe[0];stderr_pipe[0]=-1;ok=true;
done:
 if(fa_ok)posix_spawn_file_actions_destroy(&fa);if(attr_ok)posix_spawnattr_destroy(&attr);
 for(unsigned j=0;j<7;j++)c0_closefd(&high[j]);c0_closefd(&engine);
 for(unsigned j=0;j<2;j++){c0_closefd(&source[j]);c0_closefd(&stdin_pipe[j]);c0_closefd(&channel[j]);}
 c0_closefd(&stdout_pipe[1]);c0_closefd(&stderr_pipe[1]);
 memset(pack,0,size);free(pack);
 if(!ok&&pid>0){ /* owned direct child, never a user or guest-supplied PID */
  if(w->pid==pid&&w->pidfd>=0)syscall(SYS_pidfd_send_signal,w->pidfd,SIGKILL,NULL,0);else kill(pid,SIGKILL);
  int status;pid_t r;do{r=waitpid(pid,&status,0);}while(r<0&&errno==EINTR);
  if(w->pid==pid){c0_closefd(&w->channel.fd);c0_closefd(&w->pidfd);w->reaped=r==pid;}
  printf("PF450_C0_EARLY_REAP role=%u reaped=%d exited=%d exit=%d signal=%d\n",role,r==pid,r==pid&&WIFEXITED(status),r==pid&&WIFEXITED(status)?WEXITSTATUS(status):-1,r==pid&&WIFSIGNALED(status)?WTERMSIG(status):0);
  if(r==pid){struct c0_launch_io early={.output={stdout_pipe[0],stderr_pipe[0]}};size_t counts[2]={0};struct c0_log_line lines[2]={0};
   stdout_pipe[0]=stderr_pipe[0]=-1;bool drained=c0_drain_io(&early,counts,true,lines,role);
   for(unsigned z=0;z<2;z++)c0_closefd(&early.output[z]);
   printf("PF450_C0_EARLY_FIXED_MARKER_DRAIN role=%u eof=%d\n",role,drained);}
 }
 c0_closefd(&stdout_pipe[0]);c0_closefd(&stderr_pipe[0]);
 printf("PF450_C0_LAUNCH_OUTCOME role=%u ok=%d\n",role,ok);
 return ok;
}

static bool c0_reap_terminal(struct c0_supervisor_worker*w){
 if(!w||w->pid<=1||w->pidfd<0||w->reaped||!c0_channel_identity(w))return false;
 struct pollfd p={w->pidfd,POLLIN,0};if(poll(&p,1,0)<=0||!(p.revents&POLLIN))return false;
 uint8_t frame[PFW_FRAME_MAX];size_t n=0;unsigned received=0,closed=0;
 if(pfw_receive_packet(w->channel.fd,&w->channel.expected,frame,sizeof(frame),&n,&received,&closed)!=PFW_TRANSPORT_PEER_LOST||n||received||closed)return false;
 int st=0;pid_t r;do{r=waitpid(w->pid,&st,0);}while(r<0&&errno==EINTR);
 if(r!=w->pid)return false;w->reaped=true;int a=close(w->channel.fd),b=close(w->pidfd);w->channel.fd=w->pidfd=-1;
 return !a&&!b&&WIFEXITED(st)&&WEXITSTATUS(st)==C0_EXIT_HANDSHAKE;
}
static bool c0_kill_owned(struct c0_supervisor_worker*w){
 if(w->pid<=1||w->reaped)return true;if(w->pidfd<0)return false;
 struct pollfd p={w->pidfd,POLLIN,0};int rc=poll(&p,1,0);if(rc<0)return false;
 if(!rc&&syscall(SYS_pidfd_send_signal,w->pidfd,SIGKILL,NULL,0)&&errno!=ESRCH)return false;
 int st;pid_t r;do{r=waitpid(w->pid,&st,0);}while(r<0&&errno==EINTR);
 if(r!=w->pid)return false;w->reaped=true;c0_closefd(&w->channel.fd);c0_closefd(&w->pidfd);return true;
}
struct c0_run_result{bool observed,old_reaped,client_reaped,server_reaped,client_owned_reaped,server_owned_reaped,provider_cleanup,complete;unsigned last_role,last_op;uint64_t accepted_frames;};
/* Exact host-only actor. Native engine constants are supplied by a future
 * independently verified build. No invocation here, no arbitrary guest,
 * no actual Wine/PE/Android result from source compilation. */
struct c0_run_result c0_supervisor_run(const struct pfw_verified_catalogue*cat){
 struct c0_run_result result={0};struct c0_supervisor c={0};
 struct c0_launch_io io[2]={{.output={-1,-1}},{.output={-1,-1}}};size_t counts[2][2]={{0}};struct c0_log_line lines[2][2]={0};
 for(unsigned i=0;i<2;i++){c.worker[i].channel.fd=-1;c.worker[i].pidfd=-1;}
 struct sigaction old,ignore={.sa_handler=SIG_IGN};sigemptyset(&ignore.sa_mask);bool changed=false,good=false;
 if(sigaction(SIGPIPE,&ignore,&old))return result;changed=true;
 if(!pfw_c0_host_session_create(cat,&c.s))goto cleanup;
 if(!c0_supervisor_spawn_fixed(&c,2,&io[1]))goto cleanup;
 uint64_t start=c0_mono_ms();if(!start||start>UINT64_MAX-30000)goto cleanup;uint64_t deadline=start+30000;
 for(;;){
  uint64_t now=c0_mono_ms();if(!now||now>=deadline)goto cleanup;
  for(unsigned i=0;i<2;i++)if(!c0_drain_io(&io[i],counts[i],false,lines[i],c.worker[i].role))goto cleanup;
  /* Source Wine server_connect() would fork a server if listener absent.
   * Never expose that unsupported branch: wait for actual committed
   * server LISTEN on the exact virtual channel before native wrapper. */
  if(c.server_listening&&!c.wrapper_started){if(!c0_supervisor_spawn_fixed(&c,1,&io[0]))goto cleanup;c.wrapper_started=true;}
  if(c.worker[0].frozen){
   if(!c0_supervisor_reap_frozen(&c,&c.worker[0])||!c0_drain_io(&io[0],counts[0],true,lines[0],c.worker[0].role))goto cleanup;
   result.old_reaped=true;memset(counts[0],0,sizeof(counts[0]));memset(lines[0],0,sizeof(lines[0]));
   if(!c0_supervisor_spawn_fixed(&c,3,&io[0]))goto cleanup;
  }
  if(c.stop_sent){
   result.observed=c.observer.complete;
   for(unsigned i=0;i<2;i++)if(!c.worker[i].reaped){
    struct pollfd p={c.worker[i].pidfd,POLLIN,0};int rc=poll(&p,1,0);
    if(rc<0)goto cleanup;
    if(rc>0){if(!c0_reap_terminal(&c.worker[i])||!c0_drain_io(&io[i],counts[i],true,lines[i],c.worker[i].role))goto cleanup;
     if(i)result.server_reaped=true;else result.client_reaped=true;}
   }
   if(result.client_reaped&&result.server_reaped){good=result.observed&&result.old_reaped;break;}
  }else{
   /* Advance real broker scheduler time and issue only actual deferred
    * readiness on the exact precreated worker channels. */
   struct timespec ts;if(clock_gettime(CLOCK_MONOTONIC,&ts)||ts.tv_sec<0||(uint64_t)ts.tv_sec>UINT64_MAX/1000000000u)goto cleanup;
   uint64_t ns=(uint64_t)ts.tv_sec*UINT64_C(1000000000)+ts.tv_nsec;
   if(!pfw_v6_advance_time(c.s,ns))goto cleanup;
   for(unsigned i=0;i<2;i++)if(c.worker[i].ready&&!c0_supervisor_ready(&c,&c.worker[i],ns))goto cleanup;
  }
  struct pollfd p[8];for(unsigned i=0;i<2;i++){
   p[i*4]=(struct pollfd){c.stop_sent?-1:c.worker[i].channel.fd,POLLIN,0};
   p[i*4+1]=(struct pollfd){c.worker[i].pidfd,POLLIN,0};
   p[i*4+2]=(struct pollfd){io[i].output[0],POLLIN,0};p[i*4+3]=(struct pollfd){io[i].output[1],POLLIN,0};
  }
  int rc=poll(p,8,100);if(rc<0&&errno==EINTR)continue;if(rc<0)goto cleanup;
  if(!c.stop_sent)for(unsigned i=0;i<2;i++){
   if(p[i*4+1].revents){printf("PF450_C0_ACTOR_GATE role=%u stage=35\n",c.worker[i].role);goto cleanup;}
   if(p[i*4].revents){if(!(p[i*4].revents&POLLIN)||!c0_supervisor_step(&c,&c.worker[i]))goto cleanup;
    if(c.stop_sent||c.worker[0].frozen)break;}
  }
 }
cleanup:
 for(unsigned i=0;i<2;i++){
  if(!c0_kill_owned(&c.worker[i]))good=false;
  if(!c0_drain_io(&io[i],counts[i],true,lines[i],c.worker[i].role))good=false;
  for(unsigned j=0;j<2;j++)if(io[i].output[j]>=0){if(close(io[i].output[j]))good=false;io[i].output[j]=-1;}
 }
 result.client_owned_reaped=c.worker[0].pid<=1||c.worker[0].reaped;result.server_owned_reaped=c.worker[1].pid<=1||c.worker[1].reaped;
 result.last_role=c.last_role;result.last_op=c.last_op;result.accepted_frames=c.accepted_frames;
 /* Destroy provider only after all actual worker processes are reaped. */
 if(c.s&&(c.worker[0].pid<=1||c.worker[0].reaped)&&(c.worker[1].pid<=1||c.worker[1].reaped))result.provider_cleanup=pfw_c0_host_finish(c.s);
 if(changed&&sigaction(SIGPIPE,&old,NULL))good=false;
 result.complete=good&&result.provider_cleanup&&result.observed&&result.old_reaped&&result.client_reaped&&result.server_reaped;
 return result;
}
