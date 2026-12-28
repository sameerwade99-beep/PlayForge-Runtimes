#define _GNU_SOURCE
#include "c0_section_provider.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static unsigned inventory(void){DIR*d=opendir("/proc/self/fd");assert(d);unsigned n=0;int self=dirfd(d);struct dirent*e;errno=0;while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*q=NULL;long x=strtol(e->d_name,&q,10);assert(q&&!*q&&x>=0);if(x!=self)n++;errno=0;}assert(!errno&&!closedir(d));return n;}
static const unsigned server=C0_ROLE_SERVER;
static uint8_t z=0;
static void probe(struct c0_provider*p,const char*path,uint64_t node,uint64_t gen){
 struct c0_handle h={0},wrong;size_t before=c0_logical(p);
 assert(!c0_open(p,server,path,C0_OPEN,0600,node,gen,&h));wrong=h;wrong.gen++;
 assert(c0_pwrite_zero(p,server,&wrong,1,&z,1)==EBADF);
 assert(c0_pwrite_zero(p,0,&h,1,&z,1)==EACCES);
 assert(!c0_pwrite_zero(p,server,&h,1,&z,1)&&c0_logical(p)==before+2);
 assert(c0_truncate(p,server,&h,2)==EINVAL);
 assert(!c0_truncate(p,server,&h,1)&&c0_logical(p)==before+1);
 assert(c0_unlink(p,server,path,node,gen)==EINVAL);
 assert(c0_probe_rx(p,server,&h,4096,C0_R|C0_X,C0_PRIVATE,4096)==EINVAL);
 assert(c0_probe_rx(p,server,&h,4096,C0_R|C0_X,C0_PRIVATE,0)==EACCES);
 assert(!c0_close(p,server,&h));
 assert(c0_unlink(p,server,path,node,gen+1)==EACCES);
 assert(!c0_unlink(p,server,path,node,gen)&&c0_logical(p)==before);
 assert(c0_open(p,server,path,C0_OPEN,0600,node,gen,&h)==EEXIST);
}
static void map_data(struct c0_provider*p,const char*path,unsigned id,uint64_t node,uint64_t gen,struct c0_handle*h,struct c0_lease*l){
 size_t len=id?C0_D1:C0_D0;unsigned prot=id?(C0_R|C0_W):C0_W;size_t before=c0_logical(p);struct c0_handle bad;struct c0_lease rejected={0};
 assert(!c0_open(p,server,path,C0_OPEN,0600,node,gen,h));
 uint8_t one=1;
 assert(c0_pwrite_zero(p,server,h,len,&one,1)==EINVAL);
 assert(c0_pwrite_zero(p,server,h,len+4096,&z,1)==EINVAL);
 assert(!c0_pwrite_zero(p,server,h,len,&z,1)&&c0_logical(p)==before+len+1);
 assert(c0_pwrite_zero(p,server,h,len,&z,1)==EINVAL);
 assert(c0_truncate(p,server,h,len+1)==EINVAL);
 assert(!c0_truncate(p,server,h,len)&&c0_logical(p)==before+len);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,&rejected)==EINVAL);
 assert(c0_unlink(p,0,path,node,gen)==EACCES);
 assert(!c0_unlink(p,server,path,node,gen));
 bad=*h;bad.token[0]^=0x80;
 assert(c0_map(p,server,&bad,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,&rejected)==EBADF);
 assert(c0_map(p,0,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,&rejected)==EACCES);
 assert(c0_map(p,server,h,gen+1,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,&rejected)==EINVAL);
 assert(c0_map(p,server,h,gen,1-id,c0_pinned_fd(p,1-id),len,prot,C0_SHARED,0,&rejected)==EINVAL);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,1-id),len,prot,C0_SHARED,0,&rejected)==EACCES);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len+1,prot,C0_SHARED,0,&rejected)==EINVAL);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,1,&rejected)==EINVAL);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,4096,&rejected)==EINVAL);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot|C0_X,C0_SHARED,0,&rejected)==EACCES);
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_PRIVATE,0,&rejected)==EINVAL);
 int extra=fcntl(c0_pinned_fd(p,id),F_DUPFD_CLOEXEC,32);assert(extra>=0);
 assert(c0_map(p,server,h,gen,id,extra,len,prot,C0_SHARED,0,&rejected)==EACCES);assert(!close(extra));
 assert(!c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,l));
 assert(c0_map(p,server,h,gen,id,c0_pinned_fd(p,id),len,prot,C0_SHARED,0,&rejected)==EINVAL);
 assert(c0_truncate(p,server,h,len+1)==EINVAL);
 uint8_t got=0xFF;assert(!c0_io(p,server,h,len-1,&got,1,false)&&got==0);
 assert(c0_io(p,server,h,len,&got,1,false)==EINVAL);
 assert(c0_io(p,0,h,0,&got,1,false)==EACCES);
}
int main(void){
 unsigned before=inventory();
 struct c0_provider*p=NULL;int e=c0_create(&p);if(e){fprintf(stderr,"PF450_C0_SECTION_PROVIDER_BLOCKED errno=%d no_fallback=1\n",e);assert(!p);assert(inventory()==before);return 1;}
 struct c0_handle h0,h1,dup,invalid={0};struct c0_lease l0,l1;
 assert(c0_open(p,0,C0_SERVER_DIR "/tmpmap-00000000",C0_OPEN,0600,1,1,&invalid)==EACCES);
 assert(c0_open(p,server,C0_SERVER_DIR "/tmpmap-nothex!!",C0_OPEN,0600,1,1,&invalid)==EINVAL);
 assert(c0_open(p,server,C0_SERVER_DIR "/tmpmap-00000000",C0_OPEN,0666,1,1,&invalid)==EINVAL);
 assert(c0_open(p,server,"/outside/tmpmap-00000000",C0_OPEN,0600,1,1,&invalid)==EINVAL);
 probe(p,C0_SERVER_DIR "/tmpmap-00000001",100,101);
 probe(p,C0_CONFIG_DIR "/tmpmap-00000002",102,103);
 puts("PF450_C0_REAL_SOURCE_PROBE_LIFECYCLE_VIRTUAL_EACCES_NO_FAKE_RX_OK");
 map_data(p,C0_SERVER_DIR "/tmpmap-00000003",0,104,105,&h0,&l0);
 map_data(p,C0_SERVER_DIR "/tmpmap-00000004",1,106,107,&h1,&l1);
 assert(c0_logical(p)==C0_TOTAL);
 uint8_t*map0=l0.trusted_view,*map1=l1.trusted_view;assert(map0!=map1);
 map0[0]=0x42;map0[C0_D0-1]=0x43;map1[0]=0x52;map1[C0_D1-1]=0x53;
 uint8_t q=0;assert(!c0_io(p,server,&h0,0,&q,1,false)&&q==0x42);
 assert(!c0_io(p,server,&h0,C0_D0-1,&q,1,false)&&q==0x43);
 assert(!c0_io(p,server,&h1,0,&q,1,false)&&q==0x52);
 assert(!c0_io(p,server,&h1,C0_D1-1,&q,1,false)&&q==0x53);
 q=0x66;assert(!c0_io(p,server,&h1,C0_D1-1,&q,1,true)&&map1[C0_D1-1]==0x66);
 /* D0 is target write-only; verify reverse visibility through independent
  * broker view, not a read in the write-only map. D1 true bidirectional. */
 q=0x76;assert(!c0_io(p,server,&h0,0,&q,1,true));
 /* Trusted read-only check of the same fixed D0 object; not a guest map. */
 const uint8_t*view=mmap(NULL,C0_D0,PROT_READ,MAP_SHARED,c0_pinned_fd(p,0),0);assert(view!=MAP_FAILED&&view[0]==0x76);assert(!munmap((void*)view,C0_D0));
 assert(!c0_dup(p,server,&h0,&dup));q=0;assert(!c0_io(p,server,&dup,0,&q,1,false)&&q==0x76);
 assert(!c0_close(p,server,&h0)&&!c0_close(p,server,&dup));
 assert(c0_logical(p)==C0_TOTAL&&!c0_retired_zero(p,0));
 map0[32]=0x77; /* map survives last close and unlink */
 struct c0_lease fake=l0;fake.token[0]^=1;
 assert(c0_unmap(p,server,&fake,C0_D0,0)==EBADF);
 assert(c0_unmap(p,0,&l0,C0_D0,0)==EACCES);
 assert(c0_unmap(p,server,&l0,C0_D0+1,0)==EINVAL);
 assert(!c0_unmap(p,server,&l0,C0_D0,0)&&c0_retired_zero(p,0)&&c0_logical(p)==C0_D1);
 assert(!c0_unmap(p,server,&l1,C0_D1,0)&&!c0_retired_zero(p,1)&&c0_logical(p)==C0_D1);
 q=0;assert(!c0_io(p,server,&h1,C0_D1-1,&q,1,false)&&q==0x66);
 assert(!c0_close(p,server,&h1)&&c0_retired_zero(p,1)&&!c0_logical(p));
 assert(c0_open(p,server,C0_SERVER_DIR "/tmpmap-00000005",C0_OPEN,0600,108,109,&invalid)==ENOSPC);
 puts("PF450_C0_EXACT_D0_D1_DISTINCT_NATIVE_MAP_ALIAS_BOUNDARY_TYPED_DENIALS_QUOTA_UNLINK_LAST_CLOSE_LAST_MAP_OK");
 assert(!c0_destroy(&p)&&!p&&inventory()==before);
 puts("PF450_C0_PROVIDER_ONLY_ALL_GATES_OK_NO_GUEST_NO_WINE_NO_ENGINE");
 return 0;
}
