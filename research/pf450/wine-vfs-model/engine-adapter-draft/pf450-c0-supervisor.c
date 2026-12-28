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
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include "pf450-c0-control.h"
#include "pfw_c0_host_unified.h"
#include "pfw_host_transport_v6.h"
struct c0_supervisor_worker{
 struct pfw_channel channel;
 int pidfd;pid_t pid;unsigned role;uint64_t seq;bool ready,frozen,reaped;uint8_t epoch[16];
};
struct c0_supervisor{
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
 struct stat st;return w->channel.prepared&&w->channel.fd>=0&&!fstat(w->channel.fd,&st)&&
 S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==w->channel.dev&&(uint64_t)st.st_ino==w->channel.ino;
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
 for(unsigned j=0;j<2;j++)if(fstat(data[j],&c->data[j])||!S_ISREG(c->data[j].st_mode)||
  c->data[j].st_size!=(off_t)c0_data_size(j)||c->data[j].st_uid!=getuid()||
  (c->data[j].st_mode&07777)!=0600||c->data[j].st_nlink)return false;
 if(c->data[0].st_dev==c->data[1].st_dev&&c->data[0].st_ino==c->data[1].st_ino)return false;
 c->data_pinned=true;return true;
}
/* The trusted worker reported a native address for one fixed shared alias;
 * supervisor checks exact live child map, never dereferences its address.
 * Reject noncanonical/range, offset, extra overlap, W+X, wrong identity. */
static bool c0_map_exact(const struct c0_supervisor*c,const struct c0_supervisor_worker*w,unsigned id,uint64_t addr,bool absent){
 size_t len=c0_data_size(id);
 if(id>1||!c->data_pinned||addr<4096||(addr&4095)||addr>UINT64_MAX-len||!c0_worker_live(w))return false;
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
  if(w->ready||!c0_zero(q,96))return false;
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
bool c0_supervisor_step(struct c0_supervisor*c,struct c0_supervisor_worker*w){
 if(!c||!w||w->frozen||!c0_worker_live(w)||!c0_channel_identity(w))return false;
 uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX];size_t n=0,z=0;unsigned got=0,closed=0;
 if(pfw_receive_packet(w->channel.fd,&w->channel.expected,req,sizeof(req),&n,&got,&closed)!=PFW_TRANSPORT_OK||got||closed||n<4)return false;
 if(c0_u32(req)==C0_CONTROL_MAGIC){
  if(!c0_supervisor_control(c,w,req,n,resp))return false;z=C0_CONTROL_BYTES;
 }else if(c0_u32(req)==PFW_FRAME_MAGIC){
  if(!w->ready||!w->channel.peer||n<PFW_HEADER_BYTES||c0_u16(req+4)!=PFW_PROTOCOL_V6||
      !pfw_dispatch_frame(c->s,w->channel.peer,req,n,resp,sizeof(resp),&z))return false;
  if(!z)return c0_u16(req+6)==PFW_V6_WAIT_RESUME;
 }else return false;
 return pfw_send_packet(w->channel.fd,resp,z);
}
bool c0_supervisor_ready(struct c0_supervisor*c,struct c0_supervisor_worker*w,uint64_t monotonic_ns){
 if(!c||!w||!w->ready||w->frozen||!c0_worker_live(w)||!c0_channel_identity(w)||!w->channel.peer||
    !pfw_v6_advance_time(c->s,monotonic_ns))return false;
 uint8_t out[PFW_FRAME_MAX];size_t used=0;
 if(!pfw_v6_collect_ready(c->s,w->channel.peer,out,sizeof(out),&used))return false;
 return !used||pfw_send_packet(w->channel.fd,out,used);
}
