#define _GNU_SOURCE
#include "pfw_c0_host_unified.h"
#include "pfw_wire_v6.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX],body[PFW_FRAME_MAX],zero[16],z;
static const struct pfw_authenticated_peer*peer[2];
static struct pfw_session*s;static uint64_t seq[2];static uint32_t outn;static uint8_t*out;
static uint32_t u32(const uint8_t*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t u64(const uint8_t*p){return u32(p)|(uint64_t)u32(p+4)<<32;}
static void p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void p32(uint8_t*p,uint32_t v){p16(p,(uint16_t)v);p16(p+2,(uint16_t)(v>>16));}
static void p64(uint8_t*p,uint64_t v){p32(p,(uint32_t)v);p32(p+4,(uint32_t)(v>>32));}
static uint8_t*readfile(const char*root,const char*name,size_t*n){char p[1024];assert(snprintf(p,sizeof(p),"%s/%s",root,name)<(int)sizeof(p));FILE*f=fopen(p,"rb");assert(f);assert(!fseek(f,0,SEEK_END));long z=ftell(f);assert(z>=0&&!fseek(f,0,SEEK_SET));*n=(size_t)z;uint8_t*b=malloc(*n);assert(b&&fread(b,1,*n,f)==*n&&!fclose(f));return b;}
static unsigned inventory(void){DIR*d=opendir("/proc/self/fd");assert(d);unsigned n=0;struct dirent*e;int me=dirfd(d);errno=0;while((e=readdir(d))){if(e->d_name[0]=='.')continue;char*q;long x=strtol(e->d_name,&q,10);assert(!*q&&x>=0);if(x!=me)n++;errno=0;}assert(!errno&&!closedir(d));return n;}
static int call(unsigned role,unsigned op,const uint8_t*b,size_t n){
 memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V6);p16(req+6,(uint16_t)op);p64(req+8,seq[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,b,n);size_t got=0;
 if(!pfw_dispatch_frame(s,peer[role],req,n+32,resp,sizeof(resp),&got)){fprintf(stderr,"PF450_C0_UNIFIED_DISPATCH_FAILED role=%u op=%u seq=%llu\n",role,op,(unsigned long long)seq[role]);abort();}
 assert(got>=40&&u32(resp)==PFW_FRAME_MAGIC&&u64(resp+8)==seq[role]++&&u32(resp+16)==got-32);
 outn=u32(resp+36);out=resp+40;assert(outn==got-40);int e=(int)u32(resp+32);assert(!e||!outn);return e;
}
static size_t path(size_t at,const char*p){size_t n=strlen(p);assert(n<=PFW_PATH_MAX);p16(body+at,(uint16_t)n);memcpy(body+at+2,p,n);return at+n+2;}
static int create(unsigned r,const char*p,unsigned flags,unsigned mode,uint8_t h[16]){memcpy(body,zero,16);p32(body+16,flags);p32(body+20,mode);int e=call(r,PFW_V3_OPEN_MODE,body,path(24,p));if(!e){assert(outn==16);memcpy(h,out,16);}return e;}
static int pathop(unsigned r,unsigned op,const char*p){memcpy(body,zero,16);return call(r,op,body,path(16,p));}
static int mkdirv(const char*p){memcpy(body,zero,16);p32(body+16,0700);return call(1,PFW_V3_MKDIR_MODE,body,path(20,p));}
static int renamev(const char*a,const char*b){memcpy(body,zero,16);size_t n=path(16,a);memcpy(body+n,zero,16);return call(1,PFW_RENAMEAT,body,path(n+16,b));}
static int pwritev(const uint8_t*h,uint64_t off,uint8_t v){memcpy(body,h,16);p64(body+16,off);p32(body+24,1);body[28]=v;return call(1,PFW_PWRITE,body,29);}
static int preadv(const uint8_t*h,uint64_t off){memcpy(body,h,16);p64(body+16,off);p32(body+24,1);return call(1,PFW_PREAD,body,28);}
static int truncv(const uint8_t*h,uint64_t n){memcpy(body,h,16);p64(body+16,n);return call(1,PFW_FTRUNCATE,body,24);}
static uint64_t statv(const uint8_t*h,size_t size,unsigned linked){assert(!call(1,PFW_FSTAT,h,16)&&outn==PFW_META_BYTES&&u64(out+8)==size&&u32(out+24)==0600&&out[30]==linked);return u64(out);}
static void state(size_t logical,bool a,bool b){size_t n;uint32_t dirty;bool r[2];assert(pfw_c0_host_state(s,&n,&dirty,r)&&n==logical&&!dirty&&r[0]==a&&r[1]==b);}
static const char *const paths[]={C0_SERVER_DIR "/tmpmap-00000001",C0_CONFIG_DIR "/tmpmap-00000002",C0_SERVER_DIR "/tmpmap-00000003",C0_SERVER_DIR "/tmpmap-00000004"};
static void start(struct pfw_verified_catalogue*c){assert(pfw_c0_host_session_create(c,&s));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(s,i);assert(peer[i]);seq[i]=1;}assert(!mkdirv("/runtime/prefix/.wineserver")&&!mkdirv(C0_SERVER_DIR));state(0,false,false);}
static void probe(unsigned i){
 uint8_t h[16];assert(!create(1,paths[i],C0_OPEN,0600,h));assert(!pwritev(h,1,z)&&!truncv(h,1));statv(h,1,1);
 assert(pfw_c0_host_probe(s,peer[0],h,4096,C0_R|C0_X,C0_PRIVATE,0)==EACCES);
 assert(pfw_c0_host_probe(s,peer[1],h,4096,C0_R|C0_X,C0_PRIVATE,4096)==EINVAL);
 assert(pfw_c0_host_probe(s,peer[1],h,4096,C0_R|C0_X,C0_PRIVATE,0)==EACCES);
 assert(!call(1,PFW_CLOSE,h,16)&&!pathop(1,PFW_UNLINKAT,paths[i]));state(0,false,false);
}
static void blocked_aliases(const uint8_t*h){
 memcpy(body,h,16);body[16]=0;assert(call(1,PFW_DUP,body,17)==EBADF);
 memcpy(body,h,16);p16(body+16,0);p16(body+18,PFW_PREFIX);assert(call(1,PFW_TRANSFER_ISSUE,body,20)==EBADF);
 memcpy(body,h,16);body[16]=1;p64(body+17,0);p32(body+25,1);assert(call(1,PFW_V4_BULK_PREPARE,body,29)==EBADF);
 assert(call(1,PFW_V2_GET_STATUS,h,16)==EBADF);
 memcpy(body,h,16);p16(body+16,1);p16(body+18,0);p64(body+20,0);p64(body+28,1);assert(call(1,PFW_V6_LOCK_SET,body,36)==EBADF);
 assert(call(0,PFW_FSTAT,h,16)==EBADF);
}
static void promote(unsigned i,size_t n,uint8_t h[16],struct c0_lease*l){
 unsigned id=i-2,prot=id?C0_R|C0_W:C0_W;assert(!create(1,paths[i],C0_OPEN,0600,h));uint64_t gen=statv(h,0,1);struct c0_lease bad={0};
 assert(pwritev(h,n,1)==EINVAL);assert(!pwritev(h,n,0));statv(h,n+1,1);assert(!truncv(h,n));statv(h,n,1);
 blocked_aliases(h);assert(preadv(h,0)==EINVAL);assert(renamev(paths[i],"/runtime/prefix/unexpected")==EACCES);
 assert(pfw_c0_host_map(s,peer[1],h,gen,id,n,prot,C0_SHARED,0,&bad)==EINVAL);
 assert(pathop(0,PFW_UNLINKAT,paths[i])==EACCES);assert(!pathop(1,PFW_UNLINKAT,paths[i]));
 assert(statv(h,n,0)==gen);
 assert(pfw_c0_host_map(s,peer[0],h,gen,id,n,prot,C0_SHARED,0,&bad)==EACCES);
 assert(pfw_c0_host_map(s,peer[1],h,gen+1,id,n,prot,C0_SHARED,0,&bad)==EINVAL);
 assert(pfw_c0_host_map(s,peer[1],h,gen,id,n,prot|C0_X,C0_SHARED,0,&bad)==EACCES);
 assert(pfw_c0_host_map(s,peer[1],h,gen,id,n,prot,C0_SHARED,4096,&bad)==EINVAL);
 assert(!pfw_c0_host_map(s,peer[1],h,gen,id,n,prot,C0_SHARED,0,l));
 assert(pfw_c0_host_map(s,peer[1],h,gen,id,n,prot,C0_SHARED,0,&bad)==EINVAL);
 assert(truncv(h,n+1)==EINVAL);uint8_t*v=l->trusted_view;v[0]=(uint8_t)(0x40+i);v[n-1]=(uint8_t)(0x50+i);
 assert(!preadv(h,0)&&outn==1&&out[0]==0x40+i);assert(!preadv(h,n-1)&&out[0]==0x50+i);
 assert(!pwritev(h,n-1,0x66));if(id)assert(v[n-1]==0x66);
 assert(preadv(h,n)==EINVAL);
}
int main(int argc,char**argv){
 assert(argc==2);size_t cn,pn,sn,kn;uint8_t*c=readfile(argv[1],"catalogue.bin",&cn),*p=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 struct pfw_verified_catalogue*cat=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(c,cn,sig,sn,key,p,pn,&cat));
 unsigned base=inventory();start(cat);uint8_t h[2][16],normal[16];struct c0_lease l[2];assert(create(0,paths[0],C0_OPEN,0600,normal)==EACCES);
 assert(create(1,C0_SERVER_DIR "/tmpmap-invalid",C0_OPEN,0600,normal)==EACCES);
 assert(mkdirv(C0_SERVER_DIR "/tmpmap-000000ff")==EACCES);
 assert(!create(1,"/runtime/prefix/ordinary",C0_OPEN,0600,normal));assert(renamev("/runtime/prefix/ordinary",paths[0])==EACCES);
 assert(!call(1,PFW_CLOSE,normal,16)&&!pathop(1,PFW_UNLINKAT,"/runtime/prefix/ordinary"));
 probe(0);probe(1);promote(2,C0_D0,h[0],&l[0]);promote(3,C0_D1,h[1],&l[1]);state(C0_TOTAL,false,false);
 assert(l[0].trusted_view!=l[1].trusted_view);assert(!preadv(h[0],0)&&out[0]==0x42);assert(!preadv(h[1],0)&&out[0]==0x43);
 assert(!call(1,PFW_CLOSE,h[0],16));state(C0_TOTAL,false,false);struct c0_lease bad=l[0];bad.token[0]^=1;
 assert(pfw_c0_host_unmap(s,peer[1],&bad,C0_D0,0)==EBADF);assert(!pfw_c0_host_unmap(s,peer[1],&l[0],C0_D0,0));state(C0_D1,true,false);
 assert(!pfw_c0_host_unmap(s,peer[1],&l[1],C0_D1,0));assert(!preadv(h[1],C0_D1-1)&&out[0]==0x66);assert(!call(1,PFW_CLOSE,h[1],16));state(0,true,true);
 assert(pfw_c0_host_finish(s)&&inventory()==base);puts("PF450_C0_COMMON_VFS_SINGLE_AUTHORITY_ALIAS_NO_COW_ALT_PATHS_CLOSED_OK");
 start(cat);promote(2,C0_D0,h[0],&l[0]);pfw_peer_close(s,peer[1]);size_t logical;uint32_t dirty;bool ret[2];assert(!pfw_c0_host_state(s,&logical,&dirty,ret));assert(pfw_c0_host_unmap(s,peer[1],&l[0],C0_D0,0)==EACCES);assert(pfw_c0_host_finish(s)&&inventory()==base);
 puts("PF450_C0_COMMON_VFS_PEER_DEATH_REVOKED_PROVIDER_WIPED_FDS_RESTORED_OK");
 pfw_catalogue_close(cat);free(c);free(p);free(sig);free(key);puts("PF450_C0_COMMON_VFS_HOST_ONLY_NO_GUEST_NO_WINE_NO_ENGINE");return 0;
}
