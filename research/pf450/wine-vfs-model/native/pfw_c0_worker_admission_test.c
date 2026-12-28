/* Host-only: combine actual common VFS authority with exact verified native
 * worker map admission. Trusted supervisor protocol, not a guest syscall API. */
#define main c0_previous_direct_test_main
#include "pfw_c0_host_unified_test.c"
#undef main
#include "pfw_host_transport.h"
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#define WMAGIC 0x43304332u
#define WLEN 64u
enum wcmd{WMAP=1,WCHECK,WUNMAP,WDONE};
static uint8_t wbuf[PFW_FRAME_MAX],wreply[PFW_FRAME_MAX];
static bool zeros_n(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return false;return true;}
static size_t section_size(unsigned id){return id?C0_D1:C0_D0;}
static bool packet(int fd,const struct pfw_kernel_peer*k,uint8_t*b){
 struct pollfd f={fd,POLLIN,0};int rc;do{rc=poll(&f,1,5000);}while(rc<0&&errno==EINTR);if(rc<=0)return false;
 size_t n=0;unsigned got=0,closed=0;return pfw_receive_packet(fd,k,b,PFW_FRAME_MAX,&n,&got,&closed)==PFW_TRANSPORT_OK&&n==WLEN&&!got&&!closed;
}
static int worker_loop(bool stale){
 pid_t parent_pid=getppid();if(parent_pid<=1||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent_pid||inventory()!=6)return 31;
 struct pfw_kernel_peer k={parent_pid,getuid(),getgid()};uint8_t*map[2]={0};uint64_t next=1;
 for(;;){
  if(!packet(3,&k,wbuf))return 52;
  unsigned op=u32(wbuf+4),id=u32(wbuf+16);if(u32(wbuf)!=WMAGIC||u64(wbuf+8)!=next++||id>1||!zeros_n(wbuf+21,3)||!zeros_n(wbuf+40,24))return 32;
  uint8_t value=wbuf[20];size_t size=section_size(id);int fd=4+(int)id;uintptr_t addr=0;
  if(op==WMAP){
   if(map[id]||value||zeros_n(wbuf+24,16))return 33;
   errno=0;void*x=mmap(NULL,size,PROT_READ|PROT_EXEC,MAP_SHARED,fd,0);if(x!=MAP_FAILED){munmap(x,size);return 34;}if(errno!=EPERM&&errno!=EACCES)return 35;
   map[id]=mmap(NULL,size,id?(PROT_READ|PROT_WRITE):PROT_WRITE,MAP_SHARED,fd,0);if(map[id]==MAP_FAILED)return 36;
   errno=0;if(!mprotect(map[id],size,PROT_READ|PROT_EXEC)||(errno!=EACCES&&errno!=EPERM))return 37;
   memcpy(map[id],wbuf+24,16);for(unsigned j=0;j<16;j++)map[id][size-16+j]=(uint8_t)(wbuf[24+j]^0xff);
   if(stale)map[id][0]^=1;addr=(uintptr_t)map[id];
  }else if(op==WCHECK){
   if(!map[id]||!zeros_n(wbuf+24,16))return 38;uint8_t observed=0;
   if(id)observed=map[id][32];else if(pread(fd,&observed,1,32)!=1)return 39;
   if(observed!=value)return 40;addr=(uintptr_t)map[id];
  }else if(op==WUNMAP){
   if(!map[id]||value||!zeros_n(wbuf+24,16))return 41;addr=(uintptr_t)map[id];if(munmap(map[id],size))return 42;map[id]=NULL;
  }else if(op==WDONE){
   if(id||value||map[0]||map[1]||!zeros_n(wbuf+24,16)||close(4)||close(5)||inventory()!=4)return 43;
  }else return 44;
  memcpy(wreply,wbuf,WLEN);p64(wreply+40,addr);p64(wreply+48,op==WDONE?0:size);
  if(!pfw_send_packet(3,wreply,WLEN))return 45;if(op==WDONE)return 0;
 }
}
static bool worker_call(int fd,const struct pfw_kernel_peer*k,uint64_t*seqno,unsigned op,unsigned id,uint8_t value,const uint8_t challenge[16],uint64_t*addr){
 memset(wbuf,0,WLEN);p32(wbuf,WMAGIC);p32(wbuf+4,op);p64(wbuf+8,(*seqno)++);p32(wbuf+16,id);wbuf[20]=value;
 if(challenge)memcpy(wbuf+24,challenge,16);
 if(!pfw_send_packet(fd,wbuf,WLEN)||!packet(fd,k,wreply)||memcmp(wbuf,wreply,40)||!zeros_n(wreply+56,8)||u64(wreply+48)!=(op==WDONE?0:section_size(id)))return false;
 *addr=u64(wreply+40);return op==WDONE?*addr==0:(*addr>=4096&&!(*addr%4096));
}
static bool live(int pidfd){struct pollfd f={pidfd,POLLIN,0};return poll(&f,1,0)==0;}
static bool worker_fds(pid_t pid,int pidfd,const struct stat pinned[3],bool closed){
 if(!live(pidfd))return false;char pathbuf[80];if(snprintf(pathbuf,sizeof(pathbuf),"/proc/%ld/fd",(long)pid)>=(int)sizeof(pathbuf))return false;
 DIR*d=opendir(pathbuf);if(!d)return false;unsigned mask=0;bool ok=true;struct dirent*e;errno=0;
 while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*q;long n=strtol(e->d_name,&q,10);if(*q||n<0||n>(closed?3:5)||(mask&(1u<<n))){ok=false;break;}mask|=1u<<n;
  if(n>=3){struct stat st;char p[2]={(char)('0'+n),0};if(fstatat(dirfd(d),p,&st,0)||st.st_dev!=pinned[n-3].st_dev||st.st_ino!=pinned[n-3].st_ino||(st.st_mode&S_IFMT)!=(pinned[n-3].st_mode&S_IFMT)){ok=false;break;}}errno=0;
 }
 if(errno)ok=false;if(closedir(d))ok=false;return ok&&mask==(closed?15u:63u)&&live(pidfd);
}
static bool worker_map(pid_t pid,int pidfd,const struct stat*st,unsigned id,uint64_t addr,bool absent){
 size_t len=section_size(id);if(addr<4096||addr%4096||addr>UINT64_MAX-len||!live(pidfd))return false;
 char pathbuf[80];if(snprintf(pathbuf,sizeof(pathbuf),"/proc/%ld/maps",(long)pid)>=(int)sizeof(pathbuf))return false;
 FILE*f=fopen(pathbuf,"re");if(!f)return false;char line[4096];unsigned hits=0;bool ok=true;
 while(fgets(line,sizeof(line),f)){unsigned long long a,b,off,ino;unsigned ma,mi;char perm[5]={0};
  if(!strchr(line,'\n')||sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&a,&b,perm,&off,&ma,&mi,&ino)!=7){ok=false;break;}
  if(addr>=b||a>=addr+len)continue;hits++;if(absent||a!=addr||b!=addr+len||off||perm[0]!=(id?'r':'-')||perm[1]!='w'||perm[2]!='-'||perm[3]!='s'||ino!=(uint64_t)st->st_ino||ma!=major(st->st_dev)||mi!=minor(st->st_dev)){ok=false;break;}
 }
 if(ferror(f))ok=false;if(fclose(f))ok=false;return ok&&hits==(absent?0u:1u)&&live(pidfd);
}
static int spawn_fixed(bool stale,int channel,const int data[2],pid_t*out){
 posix_spawn_file_actions_t a;int e=posix_spawn_file_actions_init(&a);if(e)return e;int high=fcntl(channel,F_DUPFD_CLOEXEC,64);if(high<0){posix_spawn_file_actions_destroy(&a);return errno;}
 e=posix_spawn_file_actions_adddup2(&a,high,3);if(!e)e=posix_spawn_file_actions_adddup2(&a,data[0],4);if(!e)e=posix_spawn_file_actions_adddup2(&a,data[1],5);if(!e)e=posix_spawn_file_actions_addclosefrom_np(&a,6);
 char*argv[]={"/proc/self/exe","worker",stale?"stale":"normal",NULL};char*env[]={"LC_ALL=C",NULL};if(!e)e=posix_spawn(out,argv[0],&a,NULL,argv,env);
 posix_spawn_file_actions_destroy(&a);close(high);return e;
}
static uint64_t prepare_file(unsigned i,uint8_t h[16]){
 size_t n=section_size(i-2);assert(!create(1,paths[i],C0_OPEN,0600,h));assert(!pwritev(h,n,0)&&!truncv(h,n)&&!pathop(1,PFW_UNLINKAT,paths[i]));return statv(h,n,0);
}
#define REQUIRE(x) do{if(!(x)){fprintf(stderr,"PF450_C0_WORKER_GATE_FAIL line=%d\n",__LINE__);goto finish;}}while(0)
static bool integrated(struct pfw_verified_catalogue*c,bool stale){
 unsigned baseline=inventory();int data[2]={-1,-1},pair[2]={-1,-1},pidfd=-1,status=0;pid_t pid=0;bool ok=false,reaped=false,terminal=false;
 struct stat pin[3];struct pfw_channel channel;struct c0_lease lease[2];uint8_t h[2][16],challenge[16];uint64_t gen[2],addr[2]={0},wnext=1,answer;
 if(!pfw_c0_host_session_create(c,&s))return false;
 for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(s,i);seq[i]=1;}REQUIRE(!pfw_c0_worker_bootstrap(s,peer[0],data));REQUIRE(pfw_c0_worker_bootstrap(s,peer[1],data));REQUIRE(!pfw_c0_worker_bootstrap(s,peer[1],data));
 /* Before spawning the fixed worker, the trusted test drives the exact
  * virtual tmpmap lifecycle through ordinary authenticated V6 frames. */
 REQUIRE(!mkdirv("/runtime/prefix/.wineserver")&&!mkdirv(C0_SERVER_DIR));probe(0);probe(1);gen[0]=prepare_file(2,h[0]);gen[1]=prepare_file(3,h[1]);
 REQUIRE(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&!fstat(pair[1],&pin[0])&&!fstat(data[0],&pin[1])&&!fstat(data[1],&pin[2]));
 REQUIRE(pin[1].st_ino!=pin[2].st_ino||pin[1].st_dev!=pin[2].st_dev);
 REQUIRE(pfw_enable_credentials(pair[0])&&pfw_enable_credentials(pair[1])&&pfw_prepare_channel(pair[0],&channel));
 REQUIRE(!spawn_fixed(stale,pair[1],data,&pid));pidfd=(int)syscall(SYS_pidfd_open,pid,0);REQUIRE(pidfd>=0);close(pair[1]);pair[1]=-1;
 struct pfw_kernel_peer k={pid,getuid(),getgid()};
 for(unsigned id=0;id<2;id++){
  size_t n=section_size(id);unsigned prot=id?(C0_R|C0_W):C0_W;struct c0_lease bad={0};
  REQUIRE(pfw_c0_host_map(s,peer[1],h[id],gen[id],id,n,prot,C0_SHARED,0,&bad)==EACCES);
  REQUIRE(!pfw_c0_worker_prepare(s,peer[1],h[id],gen[id],id,n,prot,C0_SHARED,0,&lease[id],challenge));
  REQUIRE(worker_call(pair[0],&k,&wnext,WMAP,id,0,challenge,&addr[id]));
  REQUIRE(worker_fds(pid,pidfd,pin,false)&&worker_map(pid,pidfd,&pin[id+1],id,addr[id],false));
  int e=pfw_c0_worker_commit(s,peer[1],h[id],&lease[id],challenge);
  if(stale){REQUIRE(id==0&&e==EACCES&&!pfw_test_peer(s,1));terminal=true;goto finish;}
  REQUIRE(!e);REQUIRE(!preadv(h[id],0)&&outn==1&&out[0]==challenge[0]);
  REQUIRE(!pwritev(h[id],32,(uint8_t)(0x70+id))&&worker_call(pair[0],&k,&wnext,WCHECK,id,(uint8_t)(0x70+id),NULL,&answer)&&answer==addr[id]);
 }
 REQUIRE(addr[0]!=addr[1]&&worker_map(pid,pidfd,&pin[1],0,addr[0],false)&&worker_map(pid,pidfd,&pin[2],1,addr[1],false));
 for(unsigned id=0;id<2;id++){
  REQUIRE(!call(1,PFW_CLOSE,h[id],16));REQUIRE(worker_call(pair[0],&k,&wnext,WUNMAP,id,0,NULL,&answer)&&answer==addr[id]&&worker_map(pid,pidfd,&pin[id+1],id,addr[id],true));
  REQUIRE(!pfw_c0_worker_release(s,peer[1],&lease[id],section_size(id),0));
 }
 state(0,true,true);REQUIRE(worker_call(pair[0],&k,&wnext,WDONE,0,0,NULL,&answer));ok=true;
finish:
 if(pair[0]>=0)close(pair[0]);if(pair[1]>=0)close(pair[1]);
 if(pid>0){if(pidfd>=0){struct pollfd f={pidfd,POLLIN,0};if(poll(&f,1,2000)<=0){if(syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0)&&errno!=ESRCH)ok=false;}}
  else{kill(pid,SIGKILL);ok=false;}pid_t r;do{r=waitpid(pid,&status,0);}while(r<0&&errno==EINTR);reaped=r==pid;if(pidfd>=0)close(pidfd);}
 /* Disallow further use prior to destroy. Native provider cleanup is only after reap. */
 if(stale)ok=terminal&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==52;
 else ok=ok&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
 if(!pfw_c0_host_finish(s)||inventory()!=baseline)ok=false;
 printf("PF450_C0_WORKER_ADMISSION mode=%s reaped=%d status=%d descriptor_inventory_restored=%d pass=%d\n",stale?"bad_alias":"normal",reaped,status,inventory()==baseline,ok);
 return ok;
}
int main(int argc,char**argv){
 if(argc==3&&!strcmp(argv[1],"worker")&&(!strcmp(argv[2],"normal")||!strcmp(argv[2],"stale")))return worker_loop(!strcmp(argv[2],"stale"));
 assert(argc==2);size_t cn,pn,sn,kn;uint8_t*c=readfile(argv[1],"catalogue.bin",&cn),*p=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 struct pfw_verified_catalogue*cat=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(c,cn,sig,sn,key,p,pn,&cat));
 bool ok=integrated(cat,false)&&integrated(cat,true);pfw_catalogue_close(cat);free(c);free(p);free(sig);free(key);
 if(ok)puts("PF450_C0_COMMON_VFS_EXACT_WORKER_MAP_ADMISSION_NO_GUEST_NO_WINE_NO_ENGINE");return ok?0:1;
}
