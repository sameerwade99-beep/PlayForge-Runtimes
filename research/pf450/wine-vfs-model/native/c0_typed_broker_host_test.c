#define _GNU_SOURCE
/* Host-only C0 trusted fixed-role channel. NOT a guest wire or alternate VFS.
 * c0_provider is sole authority for its four lifecycle nodes. No native fd,
 * pointer, host path or caller-selected backing on wire. */
#include "c0_section_provider.h"
#include "pfw_host_transport.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#define C0_WIRE 64u
#define C0_MAGIC 0x43304231u
enum cop{OPEN=1,GROW,TRUNC,PROBE,CLOSE,UNLINK,MAP,READ,WRITE,UNMAP,DONE};
struct slot{struct c0_handle h;struct c0_lease l;bool opened,mapped;};
struct broker{struct c0_provider*p;struct slot s[4];uint64_t next[2];bool done[2];};
static uint32_t g32(const uint8_t*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t g64(const uint8_t*p){return g32(p)|(uint64_t)g32(p+4)<<32;}
static void p32(uint8_t*p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(8*i));}
static void p64(uint8_t*p,uint64_t v){p32(p,(uint32_t)v);p32(p+4,(uint32_t)(v>>32));}
static bool zero_bytes(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return false;return true;}
static const char*const paths[]={C0_SERVER_DIR "/tmpmap-00000001",C0_CONFIG_DIR "/tmpmap-00000002",C0_SERVER_DIR "/tmpmap-00000003",C0_SERVER_DIR "/tmpmap-00000004"};
static size_t target(unsigned i){return i<2?1:i==2?C0_D0:C0_D1;}
/* Wire: magic/op/sequence/ordinal/argument length-or-offset, value, reserved,
 * opaque capability. Strict fixed length; fields unused by op must be zero.
 * The trusted parent assigns all node/generation/section/native identities. */
static bool dispatch(struct broker*b,unsigned role,const uint8_t*r,size_t len,uint8_t o[C0_WIRE]){
 if(!b||role>1||len!=C0_WIRE||g32(r)!=C0_MAGIC||g64(r+8)!=b->next[role]||b->done[role]||!zero_bytes(r+29,3)||!zero_bytes(r+48,16))return false;
 unsigned op=g32(r+4),i=g32(r+16);uint64_t arg=g64(r+20);uint8_t v=r[28];const uint8_t*t=r+32;
 if(op<OPEN||op>DONE||i>=4)return false;
 if(op==DONE&&(i||arg||v||!zero_bytes(t,16)))return false;
 if(op==OPEN||op==UNLINK){if(arg||v||!zero_bytes(t,16))return false;}
 if(op==PROBE||op==CLOSE||op==MAP||op==UNMAP){if(arg||v)return false;}
 if((op==GROW||op==TRUNC||op==READ)&&v)return false;
 memset(o,0,C0_WIRE);p32(o,C0_MAGIC);p32(o+4,op);p64(o+8,b->next[role]++);p32(o+16,i);
 int e=0;struct slot*s=&b->s[i];size_t n=target(i);uint64_t node=100+2*i,gen=node+1;
 if(op==DONE){if(role==C0_ROLE_SERVER&&c0_logical(b->p))e=EBUSY;else b->done[role]=true;}
 else if(role!=C0_ROLE_SERVER)e=EACCES;
 else if(op!=OPEN&&op!=UNLINK&&op!=UNMAP&&(!s->opened||memcmp(s->h.token,t,16)))e=EBADF;
 else switch(op){
 case OPEN: if(s->opened)e=EEXIST;else{e=c0_open(b->p,role,paths[i],C0_OPEN,0600,node,gen,&s->h);if(!e){s->opened=true;memcpy(o+32,s->h.token,16);}}break;
 case GROW:{if(arg!=n){e=EINVAL;break;}uint8_t z=0;e=c0_pwrite_zero(b->p,role,&s->h,arg,&z,1);break;}
 case TRUNC:if(arg!=n){e=EINVAL;break;}e=c0_truncate(b->p,role,&s->h,arg);break;
 case PROBE:e=c0_probe_rx(b->p,role,&s->h,4096,C0_R|C0_X,C0_PRIVATE,0);break;
 case CLOSE:e=c0_close(b->p,role,&s->h);if(!e)s->opened=false;break;
 case UNLINK:e=c0_unlink(b->p,role,paths[i],node,gen);break;
 case MAP:
  if(i<2||s->mapped){e=EINVAL;break;}
  e=c0_map(b->p,role,&s->h,gen,i-2,c0_pinned_fd(b->p,i-2),n,i==2?C0_W:C0_R|C0_W,C0_SHARED,0,&s->l);
  if(!e){s->mapped=true;memcpy(o+32,s->l.token,16);}break;
 case READ:case WRITE:
  if(!s->mapped){e=EINVAL;break;}
  e=c0_io(b->p,role,&s->h,arg,&v,1,op==WRITE);if(!e&&op==READ)o[28]=v;break;
 case UNMAP:
  if(!s->mapped||memcmp(s->l.token,t,16)){e=EBADF;break;}
  e=c0_unmap(b->p,role,&s->l,n,0);if(!e)s->mapped=false;break;
 default:return false;
 }
 p32(o+20,(uint32_t)e);return true;
}

#include <assert.h>
#include <dirent.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
_Static_assert(sizeof(size_t)==8,"host fixture requires 64-bit size");
static uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX];
static struct pfw_kernel_peer parent;
static uint64_t seq=1;
static unsigned fd_count(void){DIR*d=opendir("/proc/self/fd");assert(d);unsigned n=0;int self=dirfd(d);struct dirent*e;errno=0;while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*q=NULL;long x=strtol(e->d_name,&q,10);assert(q&&!*q&&x>=0);if(x!=self)n++;errno=0;}assert(!errno&&!closedir(d));return n;}
static uint8_t zero[16];
static int invoke(unsigned op,unsigned i,uint64_t arg,uint8_t val,const uint8_t tok[16],uint8_t out[16]){
 memset(req,0,C0_WIRE);p32(req,C0_MAGIC);p32(req+4,op);p64(req+8,seq);p32(req+16,i);p64(req+20,arg);req[28]=val;memcpy(req+32,tok,16);
 assert(pfw_send_packet(3,req,C0_WIRE));struct pollfd p={3,POLLIN,0};assert(poll(&p,1,5000)>0);
 size_t n=0;unsigned got=0,closed=0;assert(pfw_receive_packet(3,&parent,resp,sizeof(resp),&n,&got,&closed)==PFW_TRANSPORT_OK&&!got&&!closed);
 assert(n==C0_WIRE&&g32(resp)==C0_MAGIC&&g32(resp+4)==op&&g64(resp+8)==seq++&&g32(resp+16)==i&&zero_bytes(resp+24,4)&&zero_bytes(resp+29,3)&&zero_bytes(resp+48,16));
 int e=(int)g32(resp+20);assert(e>=0&&e<256);
 if(e||!(op==OPEN||op==MAP))assert(zero_bytes(resp+32,16));
 if(e||op!=READ)assert(!resp[28]);
 if(out)memcpy(out,resp+32,16);return e;
}
static bool mapped_nx(void*ptr,size_t len,int fd){
 struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink||st.st_size!=(off_t)len||st.st_uid!=geteuid()||(st.st_mode&07777)!=0600)return false;
 struct statvfs v;if(fstatvfs(fd,&v)||!(v.f_flag&ST_NOEXEC))return false;
 FILE*f=fopen("/proc/self/maps","re");if(!f)return false;char line[4096];unsigned hits=0;bool ok=true;uintptr_t a=(uintptr_t)ptr,b=a+len;
 while(fgets(line,sizeof(line),f)){unsigned long long lo,hi,off,ino;unsigned ma,mi;char perm[5]={0};if(!strchr(line,'\n')||sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&lo,&hi,perm,&off,&ma,&mi,&ino)!=7){ok=false;break;}if(a>=hi||lo>=b)continue;hits++;if(lo!=a||hi!=b||off||perm[1]!='w'||perm[2]!='-'||perm[3]!='s'||ino!=(uint64_t)st.st_ino||ma!=major(st.st_dev)||mi!=minor(st.st_dev)){ok=false;break;}}
 if(ferror(f))ok=false;if(fclose(f))ok=false;return ok&&hits==1;
}
static int worker(unsigned role,bool loss){
 parent=(struct pfw_kernel_peer){getppid(),getuid(),getgid()};assert(getuid()!=0);
 assert(fd_count()==(role==C0_ROLE_SERVER?6u:4u));
 assert(fcntl(3,F_GETFD)>=0);
 if(role!=C0_ROLE_SERVER){
   assert(invoke(OPEN,2,0,0,zero,NULL)==EACCES);
   assert(invoke(MAP,3,0,0,zero,NULL)==EACCES);
   assert(!invoke(DONE,0,0,0,zero,NULL));return 0;
 }
 struct stat st[2];assert(!fstat(4,&st[0])&&!fstat(5,&st[1])&&(st[0].st_dev!=st[1].st_dev||st[0].st_ino!=st[1].st_ino));
 uint8_t h[4][16],lease[2][16],bad[16];uint8_t*map[2]={0};
 for(unsigned i=0;i<4;i++){
   size_t n=target(i);assert(!invoke(OPEN,i,0,0,zero,h[i]));
   memcpy(bad,h[i],16);bad[0]^=128;assert(invoke(GROW,i,n,0,bad,NULL)==EBADF);
   assert(invoke(GROW,i,n+4096,0,h[i],NULL)==EINVAL);
   assert(!invoke(GROW,i,n,0,h[i],NULL));assert(!invoke(TRUNC,i,n,0,h[i],NULL));
   if(i<2){assert(invoke(PROBE,i,0,0,h[i],NULL)==EACCES);assert(!invoke(CLOSE,i,0,0,h[i],NULL));assert(!invoke(UNLINK,i,0,0,zero,NULL));continue;}
   assert(invoke(MAP,i,0,0,h[i],NULL)==EINVAL);assert(!invoke(UNLINK,i,0,0,zero,NULL));
   assert(invoke(MAP,i,0,0,h[i-1],NULL)==EBADF);assert(!invoke(MAP,i,0,0,h[i],lease[i-2]));
   assert(invoke(MAP,i,0,0,h[i],NULL)==EINVAL);
   int fd=(int)i+2;int prot=i==2?PROT_WRITE:PROT_READ|PROT_WRITE;
   errno=0;void*x=mmap(NULL,n,PROT_READ|PROT_EXEC,MAP_SHARED,fd,0);if(x!=MAP_FAILED){munmap(x,n);return 51;}assert(errno==EACCES||errno==EPERM);
   map[i-2]=mmap(NULL,n,prot,MAP_SHARED,fd,0);assert(map[i-2]!=MAP_FAILED&&mapped_nx(map[i-2],n,fd));
   errno=0;assert(mprotect(map[i-2],n,PROT_READ|PROT_EXEC)==-1&&(errno==EACCES||errno==EPERM));assert(mapped_nx(map[i-2],n,fd));
   map[i-2][0]=(uint8_t)(0x40+i);map[i-2][n-1]=(uint8_t)(0x50+i);
   assert(!invoke(READ,i,0,0,h[i],NULL)&&resp[28]==0x40+i);
   assert(!invoke(READ,i,n-1,0,h[i],NULL)&&resp[28]==0x50+i);
   assert(invoke(READ,i,n,0,h[i],NULL)==EINVAL);
   assert(!invoke(WRITE,i,n-1,0x70+i,h[i],NULL));
   if(i==3)assert(map[i-2][n-1]==0x73);else{uint8_t q=0;assert(pread(fd,&q,1,(off_t)n-1)==1&&q==0x72);}
   if(loss&&i==2)_exit(52);
 }
 assert(map[1][0]==0x43);assert(!invoke(READ,2,0,0,h[2],NULL)&&resp[28]==0x42);
 for(unsigned i=2;i<4;i++){
   size_t n=target(i);assert(!invoke(CLOSE,i,0,0,h[i],NULL));
   map[i-2][1]=0x11;assert(!munmap(map[i-2],n));memcpy(bad,lease[i-2],16);bad[1]^=1;
   assert(invoke(UNMAP,i,0,0,bad,NULL)==EBADF);assert(!invoke(UNMAP,i,0,0,lease[i-2],NULL));assert(!close((int)i+2));
 }
 assert(fd_count()==4);assert(!invoke(DONE,0,0,0,zero,NULL));
 puts("PF450_C0_WORKER_EXACT_TWO_NX_ALIAS_BOUNDARIES_TYPED_CLOSE_UNMAP_OK");return 0;
}
static int spawn_worker(unsigned role,bool loss,int channel,struct c0_provider*p,pid_t*out){
 posix_spawn_file_actions_t a;int e=posix_spawn_file_actions_init(&a);if(e)return e;
 int high=fcntl(channel,F_DUPFD_CLOEXEC,64);if(high<0){posix_spawn_file_actions_destroy(&a);return errno;}
 e=posix_spawn_file_actions_adddup2(&a,high,3);
 if(!e&&role==1)e=posix_spawn_file_actions_adddup2(&a,c0_pinned_fd(p,0),4);
 if(!e&&role==1)e=posix_spawn_file_actions_adddup2(&a,c0_pinned_fd(p,1),5);
 if(!e)e=posix_spawn_file_actions_addclosefrom_np(&a,role==1?6:4);
 char*argv[]={"/proc/self/exe",role?"server":"client",loss?"loss":"normal",NULL};char*env[]={"LC_ALL=C",NULL};
 if(!e)e=posix_spawn(out,argv[0],&a,NULL,argv,env);posix_spawn_file_actions_destroy(&a);close(high);return e;
}
static bool pinned_channel(const struct pfw_channel*c){struct stat st;return c->prepared&&!fstat(c->fd,&st)&&S_ISSOCK(st.st_mode)&&c->ino==(uint64_t)st.st_ino&&c->dev==(uint64_t)st.st_dev;}
static uint64_t now_ms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;}
static bool run(bool loss){
 unsigned baseline=fd_count(),requests[2]={0};struct broker b={.next={1,1}};int pair[2][2]={{-1,-1},{-1,-1}},pidfd[2]={-1,-1},status[2]={0};pid_t pid[2]={0,0};struct pfw_channel ch[2];bool reaped[2]={0},ok=false,peer_lost=false;
 if(c0_create(&b.p))goto end;
 for(unsigned i=0;i<2;i++){
  if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair[i])||!pfw_enable_credentials(pair[i][0])||!pfw_enable_credentials(pair[i][1])||!pfw_prepare_channel(pair[i][0],&ch[i])||spawn_worker(i,loss,pair[i][1],b.p,&pid[i]))goto end;
  pidfd[i]=(int)syscall(SYS_pidfd_open,pid[i],0);if(pidfd[i]<0)goto end;close(pair[i][1]);pair[i][1]=-1;
  ch[i].expected=(struct pfw_kernel_peer){pid[i],getuid(),getgid()};
 }
 uint64_t deadline=now_ms()+10000;
 while(!b.done[0]||!b.done[1]){
  uint64_t now=now_ms();if(!now||now>=deadline)goto end;
  struct pollfd f[2]={{b.done[0]?-1:pair[0][0],POLLIN,0},{b.done[1]?-1:pair[1][0],POLLIN,0}};
  int ready=poll(f,2,(int)(deadline-now));if(ready<0&&errno==EINTR)continue;if(ready<=0)goto end;
  for(unsigned i=0;i<2;i++)if(f[i].revents){
   if(!pinned_channel(&ch[i]))goto end;size_t n=0;unsigned got=0,closed=0;
   enum pfw_transport_code rc=pfw_receive_packet(pair[i][0],&ch[i].expected,req,sizeof(req),&n,&got,&closed);
   if(rc!=PFW_TRANSPORT_OK){if(loss&&i==1&&rc==PFW_TRANSPORT_PEER_LOST&&b.s[2].mapped){peer_lost=true;goto end;}goto end;}
   if(got||closed||++requests[i]>80||!dispatch(&b,i,req,n,resp)||!pfw_send_packet(pair[i][0],resp,C0_WIRE))goto end;
  }
 }
 if(loss||c0_logical(b.p)||!c0_retired_zero(b.p,0)||!c0_retired_zero(b.p,1))goto end;
 ok=true;
end:
 /* On peer loss/timeout/error revoke all resources after exact worker reap.
  * No host fd/descriptor transfer ever occurs over the control channel. */
 for(unsigned i=0;i<2;i++){
  if(pair[i][0]>=0)close(pair[i][0]);if(pair[i][1]>=0)close(pair[i][1]);
  if(pid[i]>0){
    if(pidfd[i]>=0){struct pollfd f={pidfd[i],POLLIN,0};if(poll(&f,1,ok?2000:1000)<=0){if(syscall(SYS_pidfd_send_signal,pidfd[i],SIGKILL,NULL,0)&&errno!=ESRCH)ok=false;}}
    else{kill(pid[i],SIGKILL);ok=false;}
    pid_t r;do{r=waitpid(pid[i],&status[i],0);}while(r<0&&errno==EINTR);reaped[i]=r==pid[i];if(pidfd[i]>=0)close(pidfd[i]);
  }
 }
 if(loss)ok=peer_lost&&reaped[0]&&reaped[1]&&WIFEXITED(status[0])&&WEXITSTATUS(status[0])==0&&WIFEXITED(status[1])&&WEXITSTATUS(status[1])==52;
 else ok=ok&&reaped[0]&&reaped[1]&&WIFEXITED(status[0])&&WEXITSTATUS(status[0])==0&&WIFEXITED(status[1])&&WEXITSTATUS(status[1])==0;
 if(b.p&&c0_destroy(&b.p))ok=false;if(fd_count()!=baseline)ok=false;
 printf("PF450_C0_BROKER_HOST mode=%s requests=%u,%u reaped=%d,%d statuses=%d,%d inventory_restored=%d pass=%d\n",loss?"peer_loss":"normal",requests[0],requests[1],reaped[0],reaped[1],status[0],status[1],fd_count()==baseline,ok);return ok;
}
int main(int argc,char**argv){
 if(argc==3&&(!strcmp(argv[1],"server")||!strcmp(argv[1],"client"))&&(!strcmp(argv[2],"normal")||!strcmp(argv[2],"loss")))return worker(!strcmp(argv[1],"server"),!strcmp(argv[2],"loss"));
 if(argc!=1)return 2;
 if(!run(false)||!run(true))return 1;
 puts("PF450_C0_TYPED_BROKER_HOST_ONLY_NO_GUEST_NO_WINE_NO_ENGINE");return 0;
}
