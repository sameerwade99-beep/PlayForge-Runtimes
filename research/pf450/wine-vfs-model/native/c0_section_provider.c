#define _GNU_SOURCE
#include "c0_section_provider.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

enum stage{FREE,CREATED,GROWN,SIZED,PROBE_DENIED,UNLINKED,PROMOTED,RETIRED};
struct backing {int fd,worker_fd;uint8_t *view;size_t size;dev_t dev;ino_t ino;bool bound,retired;};
struct node {enum stage stage;bool linked,config,probe,claimed;uint64_t node,gen;size_t size,target;char path[256];uint8_t tokens[2][16];bool handles[2];unsigned refs,section;uint8_t lease[16];uint8_t *mapped;};
struct c0_provider {struct backing d[2];struct node n[4];size_t logical;unsigned probes,data[2];bool dead;};
static void wipe(void *v,size_t n){volatile uint8_t*p=v;while(n--)*p++=0;}
static bool zero(const void*v,size_t n){const uint8_t*p=v;uint8_t x=0;for(size_t i=0;i<n;i++)x|=p[i];return !x;}
static bool random16(uint8_t t[16]){size_t n=0;while(n<16){ssize_t r=getrandom(t+n,16-n,0);if(r<0&&errno==EINTR)continue;if(r<=0)return false;n+=(size_t)r;}return !zero(t,16);}
static int negerr(void){return errno?errno:EIO;}
static bool noexec_fd(int fd){struct statfs f;struct statvfs v;return !fstatfs(fd,&f)&&f.f_type==(long)TMPFS_MAGIC&&!fstatvfs(fd,&v)&&(v.f_flag&ST_NOEXEC)&&!(v.f_flag&ST_RDONLY);}
static bool identity(int fd,const struct backing*d){struct stat st;int f=fcntl(fd,F_GETFL);return fd>=0&&f>=0&&(f&O_ACCMODE)==O_RDWR&&!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&07777)==0600&&!st.st_nlink&&(uint64_t)st.st_size==d->size&&st.st_dev==d->dev&&st.st_ino==d->ino&&noexec_fd(fd);}
static bool nx_map(const void *ptr,size_t len,const struct backing*d,bool writable){
 FILE*f=fopen("/proc/self/maps","re");if(!f)return false;char line[4096];unsigned hits=0;bool ok=true;
 uintptr_t start=(uintptr_t)ptr,end=start+len;if(end<start){fclose(f);return false;}
 while(fgets(line,sizeof(line),f)){unsigned long long a,b,off,ino;unsigned ma,mi;char perm[5]={0};
  if(!strchr(line,'\n')||sscanf(line,"%llx-%llx %4s %llx %x:%x %llu",&a,&b,perm,&off,&ma,&mi,&ino)!=7){ok=false;break;}
  if((uint64_t)start>=b||a>=(uint64_t)end)continue;
  hits++;if(a!=(uint64_t)start||b!=(uint64_t)end||off||perm[2]!='-'||perm[3]!='s'||(writable&&perm[1]!='w')||ino!=(uint64_t)d->ino||ma!=major(d->dev)||mi!=minor(d->dev)){ok=false;break;}
 }
 if(ferror(f))ok=false;if(fclose(f))ok=false;return ok&&hits==1;
}
static int backing_new(int dir,size_t size,struct backing*d,unsigned id){
 uint8_t r[16];if(!random16(r))return EIO;char name[64],hex[33];for(unsigned i=0;i<16;i++)snprintf(hex+2*i,3,"%02x",r[i]);snprintf(name,sizeof(name),"pf450-c0-%s",hex);
 int fd=openat(dir,name,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(fd<0)return negerr();
 struct stat st;int e=0;bool unlinked=false;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&07777)!=0600||st.st_nlink!=1||st.st_size!=0){e=EACCES;goto fail;}
 if(unlinkat(dir,name,0)){e=negerr();goto fail;}unlinked=true;if(ftruncate(fd,(off_t)size)||fstat(fd,&st)){e=negerr();goto fail;}
 d->fd=fd;d->size=size;d->dev=st.st_dev;d->ino=st.st_ino;if(!identity(fd,d)){e=EACCES;goto fail;}
 errno=0;void*x=mmap(NULL,size,PROT_READ|PROT_EXEC,MAP_SHARED,fd,0);int mre=errno;
 if(x!=MAP_FAILED){munmap(x,size);e=EACCES;goto fail;}if(mre!=EPERM&&mre!=EACCES){e=mre?mre:EIO;goto fail;}
 d->view=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);if(d->view==MAP_FAILED){d->view=NULL;e=negerr();goto fail;}
 if(!zero(d->view,size)||!nx_map(d->view,size,d,true)){e=EACCES;goto fail;}
 errno=0;int mr=mprotect(d->view,size,PROT_READ|PROT_EXEC);int mpe=errno;
 if(!mr){e=EACCES;goto fail;}if(mpe!=EPERM&&mpe!=EACCES){e=mpe?mpe:EIO;goto fail;}
 if(!nx_map(d->view,size,d,true)){e=EACCES;goto fail;}
 d->worker_fd=fcntl(fd,F_DUPFD_CLOEXEC,32);
 if(d->worker_fd<0||!identity(d->worker_fd,d)){e=EACCES;goto fail;}
 printf("PF450_C0_BACKING id=%u exact_size=%zu mmap_rx_errno=%d mprotect_rx_errno=%d noexec=1 maps_nx=1 never_executed=1\n",id,size,mre,mpe);return 0;
fail:
 if(!unlinked&&unlinkat(dir,name,0)&&!e)e=negerr();
 if(d->view){if(munmap(d->view,size)&&!e)e=negerr();d->view=NULL;}
 if(d->worker_fd>=0){if(close(d->worker_fd)&&!e)e=negerr();d->worker_fd=-1;}
 if(close(fd)&&!e)e=negerr();d->fd=-1;return e?e:EIO;
}
int c0_create(struct c0_provider **out){
 if(!out)return EINVAL;*out=NULL;
#ifdef C0_TEST_PRIVATE_MOUNT
 /* Compile-time trusted research harness only; no runtime guest path. */
 if(!getuid()||getuid()!=geteuid()||getgid()!=getegid())return EACCES;
 int dir=open(C0_TEST_PRIVATE_MOUNT,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
#else
 int dir=open("/dev/shm",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
#endif
 if(dir<0){printf("PF450_C0_PREFLIGHT_BLOCKED errno=%d\n",errno);return negerr();}
 struct statfs f;struct statvfs v;bool tmpfs=!fstatfs(dir,&f)&&f.f_type==(long)TMPFS_MAGIC;
 bool statgood=!fstatvfs(dir,&v),nx=statgood&&(v.f_flag&ST_NOEXEC);
 bool rw=statgood&&!(v.f_flag&ST_RDONLY)&&!faccessat(dir,".",W_OK|X_OK,AT_EACCESS);
 printf("PF450_C0_PREFLIGHT tmpfs=%d noexec=%d writable=%d\n",tmpfs,nx,rw);
 if(!tmpfs||!nx||!rw){close(dir);return EACCES;}
#ifdef C0_TEST_PRIVATE_MOUNT
 struct stat ds;
 bool private_mount=!fstat(dir,&ds)&&S_ISDIR(ds.st_mode)&&ds.st_uid==geteuid()&&ds.st_gid==getegid()&&(ds.st_mode&07777)==0700&&(v.f_flag&ST_NOSUID)&&(v.f_flag&ST_NODEV);
 printf("PF450_C0_PRIVATE_TEST_MOUNT owner_mode_flags_ok=%d\n",private_mount);
 if(!private_mount){close(dir);return EACCES;}
#endif
 struct c0_provider*p=calloc(1,sizeof(*p));if(!p){close(dir);return ENOMEM;}
 p->d[0].fd=p->d[1].fd=p->d[0].worker_fd=p->d[1].worker_fd=-1;
 int e=backing_new(dir,C0_D0,&p->d[0],0);if(!e)e=backing_new(dir,C0_D1,&p->d[1],1);
 if(!e&&p->d[0].dev==p->d[1].dev&&p->d[0].ino==p->d[1].ino)e=EACCES;
 if(close(dir)&&!e)e=negerr();if(e){int ce=c0_destroy(&p);return ce?ce:e;}*out=p;return 0;
}
static bool authorized(const struct c0_provider*p,unsigned role){return p&&!p->dead&&role==C0_ROLE_SERVER;}
static struct node* by_handle(struct c0_provider*p,const struct c0_handle*h,unsigned*idx){
 if(!h)return NULL;for(unsigned i=0;i<4;i++){struct node*n=&p->n[i];if(n->stage==FREE||n->stage==RETIRED||n->node!=h->node||n->gen!=h->gen)continue;for(unsigned j=0;j<2;j++)if(n->handles[j]&&!memcmp(n->tokens[j],h->token,16)){if(idx)*idx=j;return n;}}return NULL;
}
static bool valid_path(const char*path,bool*config){
 if(!path||strlen(path)>=256)return false;const char*leaf;
 size_t n=strlen(C0_SERVER_DIR),m=strlen(C0_CONFIG_DIR);
 if(!strncmp(path,C0_SERVER_DIR,n)&&path[n]=='/'){leaf=path+n+1;*config=false;}
 else if(!strncmp(path,C0_CONFIG_DIR,m)&&path[m]=='/'){leaf=path+m+1;*config=true;}else return false;
 if(strlen(leaf)!=15||memcmp(leaf,"tmpmap-",7))return false;
 for(unsigned i=7;i<15;i++)if(!((leaf[i]>='0'&&leaf[i]<='9')||(leaf[i]>='a'&&leaf[i]<='f')))return false;return true;
}
static bool token_new(struct c0_provider*p,uint8_t out[16]){
 for(unsigned tries=0;tries<8;tries++){if(!random16(out))return false;bool used=false;for(unsigned i=0;i<4;i++){struct node*n=&p->n[i];if(!memcmp(n->lease,out,16))used=true;for(unsigned j=0;j<2;j++)if(n->handles[j]&&!memcmp(n->tokens[j],out,16))used=true;}if(!used)return true;}return false;
}
static void handle_put(struct node*n,unsigned at,struct c0_handle*out){out->node=n->node;out->gen=n->gen;memcpy(out->token,n->tokens[at],16);}
int c0_open(struct c0_provider*p,unsigned role,const char*path,unsigned flags,unsigned mode,uint64_t node,uint64_t gen,struct c0_handle*out){
 if(!authorized(p,role))return EACCES;bool config; if(!out||!node||!gen||!valid_path(path,&config)||flags!=C0_OPEN||mode!=0600)return EINVAL;
 unsigned slot=4;for(unsigned i=0;i<4;i++){struct node*n=&p->n[i];if(n->stage==FREE){if(slot==4)slot=i;}else if(n->node==node||n->gen==gen||!strcmp(n->path,path))return EEXIST;}
 if(slot==4)return ENOSPC;struct node*n=&p->n[slot];if(!token_new(p,n->tokens[0]))return EIO;n->stage=CREATED;n->node=node;n->gen=gen;n->config=config;n->linked=true;n->handles[0]=true;n->refs=1;strcpy(n->path,path);handle_put(n,0,out);return 0;
}
int c0_dup(struct c0_provider*p,unsigned role,const struct c0_handle*h,struct c0_handle*out){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;if(!out||n->probe||n->stage<PROMOTED)return EINVAL;
 unsigned i=0;while(i<2&&n->handles[i])i++;if(i==2)return EMFILE;if(!token_new(p,n->tokens[i]))return EIO;n->handles[i]=true;n->refs++;handle_put(n,i,out);return 0;
}
int c0_pwrite_zero(struct c0_provider*p,unsigned role,const struct c0_handle*h,size_t off,const uint8_t*data,size_t len){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;
 if(n->stage!=CREATED||!n->linked||!data||len!=1||data[0]||(off!=1&&off!=C0_D0&&off!=C0_D1))return EINVAL;
 bool probe=off==1;unsigned id=off==C0_D1?1:0;if(n->config&&!probe)return EACCES;
 if((probe&&p->probes>=2)||(!probe&&p->data[id]))return ENOSPC;if(off+1>C0_QUOTA-p->logical)return ENOSPC;
 if(probe)p->probes++;else p->data[id]++;n->probe=probe;n->section=id;n->target=off;n->size=off+1;n->stage=GROWN;p->logical+=n->size;return 0;
}
int c0_truncate(struct c0_provider*p,unsigned role,const struct c0_handle*h,size_t size){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;
 if(n->stage!=GROWN||size!=n->target||n->size!=size+1)return EINVAL;n->size=size;p->logical--;n->stage=SIZED;return 0;
}
int c0_probe_rx(struct c0_provider*p,unsigned role,const struct c0_handle*h,size_t len,unsigned prot,unsigned flags,size_t offset){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;
 if(n->stage!=SIZED||!n->probe||!n->linked||n->size!=1||len!=4096||prot!=(C0_R|C0_X)||flags!=C0_PRIVATE||offset)return EINVAL;
 n->stage=PROBE_DENIED;return EACCES; /* semantic guest NX denial, no native mmap */
}
static void retire(struct c0_provider*p,struct node*n){
 if(n->linked||n->refs||n->mapped)return;
 if(n->claimed){struct backing*d=&p->d[n->section];wipe(d->view,d->size);d->retired=true;}
 p->logical-=n->size;n->size=0;n->stage=RETIRED;
}
int c0_unlink(struct c0_provider*p,unsigned role,const char*path,uint64_t node,uint64_t gen){
 if(!authorized(p,role))return EACCES;bool cfg;if(!valid_path(path,&cfg))return EINVAL;
 for(unsigned i=0;i<4;i++){struct node*n=&p->n[i];if(n->stage==FREE||!n->linked||strcmp(n->path,path))continue;
  if(n->node!=node||n->gen!=gen||n->config!=cfg)return EACCES;
  if((n->probe&&(n->stage!=PROBE_DENIED||n->refs))||(!n->probe&&(n->stage!=SIZED||n->refs!=1)))return EINVAL;
  n->linked=false;n->stage=UNLINKED;retire(p,n);return 0;
 }return ENOENT;
}
int c0_close(struct c0_provider*p,unsigned role,struct c0_handle*h){
 if(!authorized(p,role))return EACCES;unsigned i=0;struct node*n=by_handle(p,h,&i);if(!n)return EBADF;
 if((n->probe&&n->stage!=PROBE_DENIED)||(!n->probe&&n->stage!=PROMOTED))return EINVAL;
 n->handles[i]=false;wipe(n->tokens[i],16);n->refs--;wipe(h,sizeof(*h));retire(p,n);return 0;
}
int c0_pinned_fd(const struct c0_provider*p,unsigned section){return p&&!p->dead&&section<2?p->d[section].worker_fd:-1;}
int c0_map(struct c0_provider*p,unsigned role,const struct c0_handle*h,uint64_t gen,unsigned id,int trusted_fd,size_t len,unsigned prot,unsigned flags,size_t off,struct c0_lease*out){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;
 if(prot&C0_X)return EACCES;
 if(!out||id>=2||n->gen!=gen||n->probe||n->section!=id||n->stage!=UNLINKED||n->linked||n->refs!=1||n->claimed||n->mapped||n->size!=len||off||flags!=C0_SHARED||prot!=(id?(C0_R|C0_W):C0_W))return EINVAL;
 struct backing*d=&p->d[id];if(d->bound||d->retired||len!=d->size||trusted_fd!=d->worker_fd||!identity(trusted_fd,d)||!identity(d->fd,d)||!zero(d->view,len))return EACCES;
 uint8_t lease[16];if(!token_new(p,lease))return EIO;
 int hp=id?(PROT_READ|PROT_WRITE):PROT_WRITE;uint8_t*map=mmap(NULL,len,hp,MAP_SHARED,trusted_fd,0);if(map==MAP_FAILED){p->dead=true;return negerr();}
 if(map==d->view||!nx_map(map,len,d,true)||!nx_map(d->view,len,d,true)){munmap(map,len);p->dead=true;return EACCES;}
 /* All previously admitted source data exactly zero (pwrite only zero then
  * truncate), so already-zero authoritative view is complete promotion. */
 d->bound=true;n->claimed=true;n->mapped=map;n->stage=PROMOTED;memcpy(n->lease,lease,16);
 *out=(struct c0_lease){.node=n->node,.gen=n->gen,.section=id,.length=len,.trusted_view=map};memcpy(out->token,lease,16);return 0;
}
int c0_io(struct c0_provider*p,unsigned role,const struct c0_handle*h,size_t off,uint8_t*data,size_t len,bool write){
 if(!authorized(p,role))return EACCES;struct node*n=by_handle(p,h,NULL);if(!n)return EBADF;
 if(n->stage!=PROMOTED||!n->claimed||(!data&&len)||off>n->size||len>n->size-off)return EINVAL;
 struct backing*d=&p->d[n->section];if(d->retired||!identity(d->fd,d)||!nx_map(d->view,d->size,d,true)){p->dead=true;return EACCES;}
 if(len){if(write)memcpy(d->view+off,data,len);else memcpy(data,d->view+off,len);}return 0;
}
int c0_unmap(struct c0_provider*p,unsigned role,struct c0_lease*l,size_t len,size_t off){
 if(!authorized(p,role))return EACCES;if(!l||off||l->length!=len||l->section>=2)return EINVAL;
 for(unsigned i=0;i<4;i++){struct node*n=&p->n[i];if(n->stage!=PROMOTED||!n->mapped||n->node!=l->node||n->gen!=l->gen||n->section!=l->section||n->mapped!=l->trusted_view||n->size!=len||memcmp(n->lease,l->token,16))continue;
  if(munmap(n->mapped,len)){p->dead=true;return negerr();}n->mapped=NULL;wipe(n->lease,16);wipe(l,sizeof(*l));retire(p,n);return 0;
 }return EBADF;
}
size_t c0_logical(const struct c0_provider*p){return p?p->logical:0;}
bool c0_retired_zero(const struct c0_provider*p,unsigned id){return p&&id<2&&p->d[id].retired&&zero(p->d[id].view,p->d[id].size);}
int c0_destroy(struct c0_provider**pp){
 if(!pp||!*pp)return EINVAL;struct c0_provider*p=*pp;int e=0;p->dead=true;
 for(unsigned i=0;i<4;i++)if(p->n[i].mapped&&munmap(p->n[i].mapped,p->n[i].size)&&!e)e=negerr();
 for(unsigned i=0;i<2;i++){struct backing*d=&p->d[i];if(d->view){wipe(d->view,d->size);if(munmap(d->view,d->size)&&!e)e=negerr();}
  if(d->worker_fd>=0&&close(d->worker_fd)&&!e)e=negerr();if(d->fd>=0&&close(d->fd)&&!e)e=negerr();}
 wipe(p,sizeof(*p));free(p);*pp=NULL;return e;
}
