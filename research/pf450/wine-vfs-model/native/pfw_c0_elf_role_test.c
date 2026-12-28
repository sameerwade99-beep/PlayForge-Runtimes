/* C0 exact ELF data allocation, sparse logical reservations and trusted
 * one-time role replacement proof. Host-only, no guest/PE bytes executed. */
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
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define PAGE 4096u
static size_t down(size_t n){return n&~(size_t)(PAGE-1);}
static size_t up(size_t n){assert(n<=SIZE_MAX-PAGE+1);return (n+PAGE-1)&~(size_t)(PAGE-1);}
static uint16_t e16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static bool coverage(void*ptr,size_t n,int prot){
 FILE*f=fopen("/proc/self/maps","re");if(!f)return false;char line[4096];uintptr_t a=(uintptr_t)ptr,b=a+n,next=a;bool ok=true;
 while(fgets(line,sizeof(line),f)){unsigned long long lo,hi;char perm[5]={0};if(!strchr(line,'\n')||sscanf(line,"%llx-%llx %4s",&lo,&hi,perm)!=3){ok=false;break;}
  if(a>=hi||lo>=b)continue;
  uintptr_t start=lo<a?a:(uintptr_t)lo,end=hi>b?b:(uintptr_t)hi;
  if(start!=next||perm[0]!=((prot&PROT_READ)?'r':'-')||perm[1]!=((prot&PROT_WRITE)?'w':'-')||perm[2]!='-'||perm[3]!='p'){ok=false;break;}next=end;
 }
 if(ferror(f))ok=false;if(fclose(f))ok=false;return ok&&next==b;
}
static bool no_replace(void*ptr){
 errno=0;void*x=mmap(ptr,PAGE,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
 if(x==MAP_FAILED)return errno==EEXIST;
 if(x!=ptr)munmap(x,PAGE);return false;
}
static bool denied_guard(void*ptr){
 /* Trusted inert child read only. Actual host SIGSEGV, NOT guest SIGBUS. */
 pid_t pid=fork();if(pid<0)return false;if(!pid){struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim))_exit(78);volatile uint8_t x=*(volatile uint8_t*)ptr;(void)x;_exit(77);}
 int fd=(int)syscall(SYS_pidfd_open,pid,0),st=0;bool ready=false;if(fd>=0){struct pollfd f={fd,POLLIN,0};ready=poll(&f,1,2000)>0;if(!ready)syscall(SYS_pidfd_send_signal,fd,SIGKILL,NULL,0);}else kill(pid,SIGKILL);
 pid_t r;do{r=waitpid(pid,&st,0);}while(r<0&&errno==EINTR);if(fd>=0)close(fd);return ready&&r==pid&&WIFSIGNALED(st)&&WTERMSIG(st)==SIGSEGV;
}
struct loadseg{size_t off,va,fs,ms;unsigned flags;};
static bool elf_data(unsigned role,unsigned id,bool guard_probe){
 size_t n=0;if(!pfw_c0_host_image_size(s,peer[role],id,&n)||n>PFW_CACHE_MAX||n<64)return false;uint8_t*data=malloc(n);if(!data)return false;
 bool ok=false;uint8_t*base=MAP_FAILED;size_t span=0;unsigned k=0;struct loadseg seg[16];unsigned interps=0,stacks=0;bool entry_found=false;
 if(!pfw_c0_host_image_copy(s,peer[role],id,data,n)||memcmp(data,"\x7f""ELF\x02\x01\x01",7)||e16(data+16)!=3||e16(data+18)!=62||u32(data+20)!=1||e16(data+52)!=64||e16(data+54)!=56)goto end;
 uint64_t phoff=u64(data+32),entry=u64(data+24);unsigned phnum=e16(data+56);
 if(!phnum||phnum>16||phoff>n||phnum*56u>n-phoff)goto end;
 for(unsigned i=0;i<phnum;i++){
  const uint8_t*p=data+phoff+56u*i;unsigned type=u32(p),flags=u32(p+4);uint64_t off=u64(p+8),va=u64(p+16),fs=u64(p+32),ms=u64(p+40),align=u64(p+48);
  if(type==3){static const char interp[]="/lib64/ld-linux-x86-64.so.2";if(off>n||fs!=sizeof(interp)||fs>n-off||memcmp(data+off,interp,sizeof(interp)))goto end;interps++;}
  if(type==0x6474e551u){if(flags!=6)goto end;stacks++;}
  if(type!=1)continue;
  if(k==16||off>n||fs>n-off||fs>ms||va>PFW_CACHE_MAX||ms>PFW_CACHE_MAX-va||align!=PAGE||(off%PAGE)!=(va%PAGE)||(flags&~7u)||(flags&3u)==3u||!ms)goto end;
  size_t start=down(va),stop=up(va+ms);if(k&&start<span)goto end;span=stop;
  seg[k++]=(struct loadseg){off,va,fs,ms,flags};if((flags&1)&&entry>=va&&entry<va+fs)entry_found=true;
 }
 if(k!=4||stacks!=1||interps!=(id==10||id==162||id==163||id==171)||(entry&&!entry_found)||span>PFW_CACHE_MAX)goto end;
 base=mmap(NULL,span,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);if(base==MAP_FAILED||!coverage(base,span,PROT_NONE)||!no_replace(base))goto end;
 size_t filepart=up(n)<span?up(n):span,copy=n<filepart?n:filepart;
 if(mprotect(base,filepart,PROT_READ|PROT_WRITE))goto end;memcpy(base,data,copy);memset(base+copy,0,filepart-copy);
 if(mprotect(base,filepart,PROT_READ)||!coverage(base,filepart,PROT_READ)||memcmp(base,data,copy))goto end;
 if(filepart<span){if(!coverage(base+filepart,span-filepart,PROT_NONE))goto end;
  if(guard_probe&&!denied_guard(base+filepart))goto end;
  printf("PF450_C0_ELF_EOF_GUARD id=%u span=%zu file_rounded=%zu whole_guard=%zu inert_host_fault_tested=%d\n",id,span,filepart,span-filepart,guard_probe);
 }
 /* Data-only allocation model of exact segment overlays. Existing owned
  * pages only, no fixed replacement or guest map claim. */
 if(mprotect(base,span,PROT_NONE))goto end;
 for(unsigned i=0;i<k;i++){
  struct loadseg*q=&seg[i];size_t a=down(q->va),b=up(q->va+q->ms),fend=up(q->va+q->fs),fo=down(q->off);
  if(a>=b||b>span||fend>b||fo>=n||mprotect(base+a,b-a,PROT_READ|PROT_WRITE))goto end;
  size_t nr=fend-a,actual=nr<n-fo?nr:n-fo;memcpy(base+a,data+fo,actual);memset(base+a+actual,0,b-a-actual);
  if(q->ms>q->fs)memset(base+q->va+q->fs,0,b-q->va-q->fs);
  if(memcmp(base+q->va,data+q->off,q->fs))goto end;
  if(q->ms>q->fs){for(size_t j=q->va+q->fs;j<q->va+q->ms;j++)if(base[j])goto end;}
  int prot=(q->flags&(4u|1u)?PROT_READ:0)|(q->flags&2u?PROT_WRITE:0);
  if(mprotect(base+a,b-a,prot)||!coverage(base+a,b-a,prot))goto end;
 }
 ok=true;printf("PF450_C0_ELF_EXACT_DATA_OVERLAYS id=%u loads=%u span=%zu host_nx=1 never_executed=1\n",id,k,span);
end:
 if(base!=MAP_FAILED&&munmap(base,span))ok=false;free(data);return ok;
}
static bool sparse(void){
 static const uint64_t logical[]={0x10000,0x110000,0x7f000000,UINT64_C(0x7ffffe000000)};
 static const size_t length[]={0x100000,0x67ef0000,0xff0000,0x1ff0000};void*owned[4]={0};uint64_t total=0;bool ok=true;
 for(unsigned i=0;i<4;i++){
  if(logical[i]%PAGE||length[i]%PAGE||(i&&logical[i]<logical[i-1]+length[i-1])){ok=false;break;}total+=length[i];
  owned[i]=mmap(NULL,length[i],PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
  if(owned[i]==MAP_FAILED||!coverage(owned[i],length[i],PROT_NONE)||!no_replace(owned[i])){ok=false;break;}
  uintptr_t a=(uintptr_t)owned[i],b=a+length[i];for(unsigned j=0;j<i;j++)if(a<(uintptr_t)owned[j]+length[j]&&(uintptr_t)owned[j]<b)ok=false;if(!ok)break;
 }
 for(unsigned i=0;i<4;i++)if(owned[i]&&owned[i]!=MAP_FAILED&&munmap(owned[i],length[i]))ok=false;
 ok=ok&&total==UINT64_C(1794965504);printf("PF450_C0_SPARSE_LOGICAL_RESERVATIONS total=%llu native_kernel_chosen_no_replace=%d\n",(unsigned long long)total,ok);return ok;
}
static const char*const env12[]={"PATH=/runtime/wine-wow64/bin","LC_ALL=C","HOME=/home/pf401","TMPDIR=/private-tmp","USER=pf401","LOGNAME=pf401","WINEPREFIX=/runtime/prefix","WINEARCH=win64","WINEDEBUG=-all","WINEDLLOVERRIDES=mscoree,mshtml=;dnsapi=;winex11.drv=","LD_LIBRARY_PATH=/runtime/guest-libs","WINELOADERNOEXEC=1",NULL};
static const char*const x64[]={"/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader","/runtime/wine-wow64/lib/wine/x86_64-unix/wine","C:\\pf444.exe",NULL};
static const char*const i386p[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader","/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
static const char*const i386w[]={"/runtime/wine-wow64/lib/wine/i386-unix/wine","C:\\pf444.exe",NULL};
#define ROLE_MAGIC 0x43305231u
#define ROLE_BYTES 32u
static uint8_t rwbuf[PFW_FRAME_MAX];
static bool role_packet(int fd,const struct pfw_kernel_peer*k,uint8_t*b){
 struct pollfd p={fd,POLLIN,0};if(poll(&p,1,5000)<=0)return false;size_t n=0;unsigned got=0,closed=0;
 return pfw_receive_packet(fd,k,b,PFW_FRAME_MAX,&n,&got,&closed)==PFW_TRANSPORT_OK&&n==ROLE_BYTES&&!got&&!closed;
}
static int role_worker(bool fresh){
 pid_t owner=getppid();if(owner<=1||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=owner||inventory()!=4)return 90;
 struct pfw_kernel_peer k={owner,getuid(),getgid()};uint8_t packet[ROLE_BYTES]={0};p32(packet,ROLE_MAGIC);p32(packet+4,fresh?2:1);
 if(!pfw_send_packet(3,packet,ROLE_BYTES)||!role_packet(3,&k,rwbuf)||u32(rwbuf)!=ROLE_MAGIC||u32(rwbuf+4)!=3)return 91;
 memcpy(packet+8,rwbuf+8,16);p32(packet+4,fresh?5:4);if(!pfw_send_packet(3,packet,ROLE_BYTES))return 92;
 if(!fresh)return 73;
 if(!role_packet(3,&k,rwbuf)||u32(rwbuf)!=ROLE_MAGIC||u32(rwbuf+4)!=6||memcmp(rwbuf+8,packet+8,16))return 93;return 0;
}
struct role_child{int chan,pidfd;pid_t pid;struct pfw_kernel_peer k;};
static bool role_spawn(bool fresh,struct role_child*c){
 *c=(struct role_child){.chan=-1,.pidfd=-1};int pair[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair))return false;
 struct pfw_channel ch;bool ok=pfw_enable_credentials(pair[0])&&pfw_enable_credentials(pair[1])&&pfw_prepare_channel(pair[0],&ch);
 int high=-1;posix_spawn_file_actions_t a;bool action=false;
 if(ok){high=fcntl(pair[1],F_DUPFD_CLOEXEC,64);ok=high>=0;}
 if(ok){ok=!posix_spawn_file_actions_init(&a);action=ok;}
 if(ok)ok=!posix_spawn_file_actions_adddup2(&a,high,3)&&!posix_spawn_file_actions_addclosefrom_np(&a,4);
 char*argv[]={"/proc/self/exe","role-worker",fresh?"new":"old",NULL};char*env[]={"LC_ALL=C",NULL};
 if(ok)ok=!posix_spawn(&c->pid,argv[0],&a,NULL,argv,env);
 if(action)posix_spawn_file_actions_destroy(&a);if(high>=0)close(high);close(pair[1]);c->chan=pair[0];
 if(!ok)return false;c->pidfd=(int)syscall(SYS_pidfd_open,c->pid,0);if(c->pidfd<0)return false;c->k=(struct pfw_kernel_peer){c->pid,getuid(),getgid()};
 return role_packet(c->chan,&c->k,rwbuf)&&u32(rwbuf)==ROLE_MAGIC&&u32(rwbuf+4)==(fresh?2u:1u);
}
static bool role_nonce(struct role_child*c,const uint8_t epoch[16],unsigned response){
 uint8_t p[ROLE_BYTES]={0};p32(p,ROLE_MAGIC);p32(p+4,3);memcpy(p+8,epoch,16);
 return pfw_send_packet(c->chan,p,sizeof(p))&&role_packet(c->chan,&c->k,rwbuf)&&u32(rwbuf)==ROLE_MAGIC&&u32(rwbuf+4)==response&&!memcmp(rwbuf+8,epoch,16);
}
static bool role_reap(struct role_child*c,int expected,bool require_eof){
 if(c->pid<=0){if(c->chan>=0)close(c->chan);return false;}bool eof=false,ready=false;
 if(require_eof&&c->chan>=0){struct pollfd f={c->chan,POLLIN,0};if(poll(&f,1,2000)>0){size_t n=0;unsigned got=0,closed=0;eof=pfw_receive_packet(c->chan,&c->k,rwbuf,sizeof(rwbuf),&n,&got,&closed)==PFW_TRANSPORT_PEER_LOST&&!got&&!closed;}}
 if(c->chan>=0){close(c->chan);c->chan=-1;}
 if(c->pidfd>=0){struct pollfd f={c->pidfd,POLLIN,0};ready=poll(&f,1,2000)>0;if(!ready)syscall(SYS_pidfd_send_signal,c->pidfd,SIGKILL,NULL,0);}else kill(c->pid,SIGKILL);
 int st=0;pid_t r;do{r=waitpid(c->pid,&st,0);}while(r<0&&errno==EINTR);if(c->pidfd>=0)close(c->pidfd);bool reaped=r==c->pid;c->pid=0;c->pidfd=-1;
 return reaped&&ready&&(!require_eof||eof)&&WIFEXITED(st)&&WEXITSTATUS(st)==expected;
}
static bool role_exe(const char*p){memcpy(body,zero,16);return !call(0,PFW_READLINKAT,body,path(16,"/proc/self/exe"))&&outn==strlen(p)&&!memcmp(out,p,outn);}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"PF450_C0_ELF_ROLE_GATE_FAIL line=%d\n",__LINE__);goto done;}}while(0)
static bool transition(struct pfw_verified_catalogue*cat){
 unsigned baseline=inventory();start(cat);uint8_t h[16],epoch[16];struct c0_lease l;struct role_child old={.chan=-1,.pidfd=-1},fresh={.chan=-1,.pidfd=-1};bool ok=false;
 const struct pfw_authenticated_peer*oldpeer=peer[0];size_t n=0;
 CHECK(sparse());unsigned wrapper[]={162,9,10,169,28,26,25};
 for(unsigned i=0;i<sizeof(wrapper)/sizeof(*wrapper);i++)CHECK(elf_data(0,wrapper[i],wrapper[i]==10));
 CHECK(elf_data(1,163,false));CHECK(!pfw_c0_host_image_size(s,peer[1],162,&n)&&!pfw_c0_host_image_size(s,peer[0],172,&n)&&!pfw_c0_host_image_size(s,peer[0],39,&n));
 CHECK(role_exe("/runtime/wine-wow64/bin/wine"));probe(0);probe(1);promote(2,C0_D0,h,&l);state(C0_D0,false,false);
 CHECK(role_spawn(false,&old));
 CHECK(pfw_c0_host_exec_request(s,oldpeer,i386p[0],i386p,3,env12,12,epoch)==ENOENT&&pfw_c0_host_exec_request(s,oldpeer,i386w[0],i386w,2,env12,12,epoch)==ENOENT);
 CHECK(!pfw_c0_host_exec_request(s,oldpeer,x64[0],x64,3,env12,12,epoch)&&!pfw_test_peer(s,0));
 CHECK(!preadv(h,0)&&out[0]==0x42); /* server lease remains live while client frozen */
 CHECK(role_nonce(&old,epoch,4)&&role_reap(&old,73,true));
 CHECK(role_spawn(true,&fresh)&&role_nonce(&fresh,epoch,5));
 CHECK(pfw_c0_host_exec_resume(s,epoch));peer[0]=pfw_test_peer(s,0);CHECK(peer[0]&&peer[0]!=oldpeer);
 size_t got=0;CHECK(!pfw_dispatch_frame(s,oldpeer,req,32,resp,sizeof(resp),&got));
 CHECK(role_exe(x64[0])&&!pfw_c0_host_image_size(s,peer[0],162,&n));
 CHECK(elf_data(0,172,false)&&elf_data(0,171,false));
 CHECK(!preadv(h,0)&&out[0]==0x42&&l.trusted_view&& !pwritev(h,C0_D0-1,0x7f));
 uint8_t packet[ROLE_BYTES]={0};p32(packet,ROLE_MAGIC);p32(packet+4,6);memcpy(packet+8,epoch,16);
 CHECK(pfw_send_packet(fresh.chan,packet,sizeof(packet))&&role_reap(&fresh,0,true));
 CHECK(!call(1,PFW_CLOSE,h,16)&&!pfw_c0_host_unmap(s,peer[1],&l,C0_D0,0));state(0,true,false);ok=true;
done:
 if(old.pid>0||old.chan>=0)role_reap(&old,-1,false);
 if(fresh.pid>0||fresh.chan>=0)role_reap(&fresh,-1,false);
 if(!pfw_c0_host_finish(s)||inventory()!=baseline)ok=false;
 if(ok)puts("PF450_C0_EXACT_ROLE_OLD_PIDFD_EOF_REAP_NEW_CREDENTIAL_EPOCH_SERVER_DATA_PRESERVED_OK");return ok;
}
static bool negatives(struct pfw_verified_catalogue*cat){
 unsigned base=inventory();uint8_t epoch[16],h[16];start(cat);
 assert(!pfw_c0_host_exec_request(s,peer[0],x64[0],x64,3,env12,12,epoch));epoch[0]^=1;
 assert(!pfw_c0_host_exec_resume(s,epoch)&&!pfw_test_peer(s,1)&&pfw_c0_host_finish(s)&&inventory()==base);
 start(cat);assert(!create(0,"/runtime/prefix/unclosed",C0_OPEN,0600,h));
 assert(pfw_c0_host_exec_request(s,peer[0],x64[0],x64,3,env12,12,epoch)==EACCES&&!pfw_test_peer(s,1)&&pfw_c0_host_finish(s)&&inventory()==base);
 puts("PF450_C0_ROLE_STALE_EPOCH_LIVE_CLIENT_HANDLE_TERMINAL_OK");return true;
}
int main(int argc,char**argv){
 if(argc==3&&!strcmp(argv[1],"role-worker")&&(!strcmp(argv[2],"old")||!strcmp(argv[2],"new")))return role_worker(!strcmp(argv[2],"new"));
 assert(argc==2);size_t cn,pn,sn,kn;uint8_t*c=readfile(argv[1],"catalogue.bin",&cn),*p=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 struct pfw_verified_catalogue*cat=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(c,cn,sig,sn,key,p,pn,&cat));bool ok=transition(cat)&&negatives(cat);
 pfw_catalogue_close(cat);free(c);free(p);free(sig);free(key);if(ok)puts("PF450_C0_ELF_DATA_GUARD_EXACT_ROLE_HOST_ONLY_NO_GUEST_NO_WINE_NO_ENGINE");return ok?0:1;
}
