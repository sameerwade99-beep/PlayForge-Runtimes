#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
#include "pfw_wire_v2.h"
#include "pfw_virtual_fdtable.h"
#include <openssl/evp.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>
#define FRAME PFW_FRAME_MAX
static uint8_t req[FRAME],resp[FRAME],payload[FRAME],zeros[16];
static struct pfw_session *session;
static const struct pfw_authenticated_peer *peer[2];
static uint64_t sequence[2];
static unsigned result_size;
static const uint8_t *result;
static uint16_t u16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static uint32_t u32(const uint8_t*p){return u16(p)|(uint32_t)u16(p+2)<<16;}
static uint64_t u64(const uint8_t*p){return u32(p)|(uint64_t)u32(p+4)<<32;}
static void p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void p32(uint8_t*p,uint32_t v){p16(p,(uint16_t)v);p16(p+2,(uint16_t)(v>>16));}
static void p64(uint8_t*p,uint64_t v){p32(p,(uint32_t)v);p32(p+4,(uint32_t)(v>>32));}
static uint8_t*readfile(const char*root,const char*name,size_t*n){
    char path[1024];assert(snprintf(path,sizeof(path),"%s/%s",root,name)<(int)sizeof(path));FILE*f=fopen(path,"rb");assert(f);
    assert(!fseek(f,0,SEEK_END));long z=ftell(f);assert(z>=0);assert(!fseek(f,0,SEEK_SET));*n=(size_t)z;
    uint8_t*b=malloc(*n+1);assert(b);assert(fread(b,1,*n,f)==*n&&!fclose(f));b[*n]=0;return b;
}
static void hexhash(const uint8_t*b,size_t n,char out[65]){
    uint8_t h[32];unsigned l=0;assert(EVP_Digest(b,n,h,&l,EVP_sha256(),NULL)==1&&l==32);
    for(unsigned i=0;i<32;i++)sprintf(out+2*i,"%02x",h[i]);
}
static void start(struct pfw_verified_catalogue*c){
    assert(pfw_session_create_v2(c,&session));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V2);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    assert(pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got));
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==PFW_PROTOCOL_V2&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
    result_size=u32(resp+36);assert(result_size==got-40);result=resp+40;unsigned err=u32(resp+32);assert(!err||!result_size);return err;
}
static size_t pathput(size_t at,const char*p){size_t n=strlen(p);assert(n<=PFW_PATH_MAX);p16(payload+at,(uint16_t)n);memcpy(payload+at+2,p,n);return at+2+n;}
static unsigned openres(unsigned role,const uint8_t*dir,const char*path,unsigned flags,uint8_t out[16]){
    memcpy(payload,dir,16);p32(payload+16,flags);unsigned e=call(role,PFW_OPENAT,payload,pathput(20,path));if(!e){assert(result_size==16);memcpy(out,result,16);}return e;
}
static void openv(unsigned role,const char*path,unsigned flags,uint8_t h[16]){assert(!openres(role,zeros,path,flags,h));}
static void closev(unsigned role,const uint8_t*h){assert(!call(role,PFW_CLOSE,h,16)&&!result_size);}
static void fstatv(unsigned role,const uint8_t*h){assert(!call(role,PFW_FSTAT,h,16)&&result_size==40);}
static unsigned readv(unsigned role,const uint8_t*h,unsigned n){memcpy(payload,h,16);p32(payload+16,n);return call(role,PFW_READ,payload,20);}
static unsigned preadv(unsigned role,const uint8_t*h,uint64_t off,unsigned n){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,n);return call(role,PFW_PREAD,payload,28);}
static unsigned writev(unsigned role,const uint8_t*h,const uint8_t*b,unsigned n){memcpy(payload,h,16);p32(payload+16,n);memcpy(payload+20,b,n);return call(role,PFW_WRITE,payload,20+n);}
static unsigned pwritev(unsigned role,const uint8_t*h,uint64_t off,const uint8_t*b,unsigned n){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,n);memcpy(payload+28,b,n);return call(role,PFW_PWRITE,payload,28+n);}
static unsigned truncv(unsigned role,const uint8_t*h,uint64_t n){memcpy(payload,h,16);p64(payload+16,n);return call(role,PFW_FTRUNCATE,payload,24);}
static void seekv(unsigned role,const uint8_t*h,uint64_t off){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,0);assert(!call(role,PFW_LSEEK,payload,28)&&u64(result)==off);}
static void issue(unsigned role,const uint8_t*h,unsigned dest,unsigned kind,uint8_t t[32]){
    memcpy(payload,h,16);p16(payload+16,dest);p16(payload+18,kind);assert(!call(role,PFW_TRANSFER_ISSUE,payload,20)&&result_size==32);memcpy(t,result,32);
}
static unsigned receive(unsigned role,const uint8_t*t,unsigned kind,uint8_t h[16]){
    memcpy(payload,t,32);p16(payload+32,kind);payload[34]=0;unsigned e=call(role,PFW_TRANSFER_RECEIVE,payload,35);if(!e){assert(result_size==16);memcpy(h,result,16);}return e;
}
static unsigned onepath(unsigned op,const char*p){
    memcpy(payload,zeros,16);return call(0,op,payload,pathput(16,p));
}
static unsigned renamev(const char*a,const char*b){
    memcpy(payload,zeros,16);size_t n=pathput(16,a);memcpy(payload+n,zeros,16);n+=16;return call(0,PFW_RENAMEAT,payload,pathput(n,b));
}
static unsigned prep(unsigned role,const uint8_t*h,uint32_t budget,uint8_t tx[16]){
 memcpy(payload,h,16);p32(payload+16,budget);unsigned e=call(role,PFW_V2_DENTS_PREPARE,payload,20);
 if(!e){assert(result_size>=20&&u32(result+16)==result_size-20&&result_size-20<=budget);memcpy(tx,result,16);}return e;
}
static void commit(unsigned role,const uint8_t*t){assert(!call(role,PFW_V2_DENTS_COMMIT,t,16)&&!result_size);}
static void abortd(unsigned role,const uint8_t*t){assert(!call(role,PFW_V2_DENTS_ABORT,t,16)&&!result_size);}
static bool hasname(const uint8_t*p,unsigned size,const char*name){
 unsigned at=0;bool found=false;while(at<size){assert(size-at>=24);unsigned n=u16(p+at+16);assert(n>=24&&!(n%8)&&n<=size-at);
 const char*s=(const char*)p+at+19;assert(memchr(s,0,n-19));if(!strcmp(s,name))found=true;
 size_t l=strlen(s);for(unsigned i=(unsigned)(20+l);i<n;i++)assert(!p[at+i]);at+=n;}
 assert(at==size);return found;
}
static unsigned getflag(unsigned op,const uint8_t*h){assert(!call(0,op,h,16)&&result_size==4);return u32(result);}
static unsigned setflag(unsigned op,const uint8_t*h,unsigned v){memcpy(payload,h,16);p32(payload+16,v);return call(0,op,payload,20);}
static bool fdcall(void*ctx,uint16_t op,const uint8_t*in,size_t n,uint8_t*out,size_t cap,size_t*used,uint32_t*err){
 (void)ctx;*err=call(0,op,in,n);if(result_size>cap)return false;memcpy(out,result,result_size);*used=result_size;return true;
}
static void cwd_eq(unsigned role,const char*p){assert(!call(role,PFW_V2_CWD_GET,NULL,0)&&result_size==strlen(p)+1&&!strcmp((const char*)result,p));}
static void signed_vectors(struct pfw_verified_catalogue*c,const char*expected){
 const char*dirs[]={"/","/runtime","/runtime/prefix","/runtime/prefix/drive_c","/runtime/prefix/drive_c/windows","/runtime/prefix/drive_c/windows/system32","/runtime/wine-wow64/share/wine/fonts","/runtime/prefix/drive_c/windows/winsxs/manifests"};
 start(c);char*txt=NULL;size_t len=0;FILE*f=open_memstream(&txt,&len);assert(f);
 for(unsigned i=0;i<sizeof(dirs)/sizeof(dirs[0]);i++){uint8_t h[16],tx[16];char hash[65];openv(0,dirs[i],PFW_O_DIRECTORY|PFW_V2_O_NONBLOCK,h);
 assert(!prep(0,h,32768,tx));assert(hasname(result+20,result_size-20,".")&&hasname(result+20,result_size-20,".."));
 hexhash(result+20,result_size-20,hash);fprintf(f,"%s %u %s\n",dirs[i],result_size-20,hash);commit(0,tx);
 assert(!prep(0,h,32768,tx)&&result_size==20);commit(0,tx);assert(!prep(0,h,32768,tx)&&result_size==20);commit(0,tx);closev(0,h);}
 assert(!fclose(f));if(strcmp(txt,expected)){fprintf(stderr,"vector differs:\n%s",txt);abort();}free(txt);end();
 puts("PF450_V2_DIRENT64_8_EXACT_CATALOGUE_PYTHON_VECTORS_32768_EOF_OK");
}
static void transactions(struct pfw_verified_catalogue*c){
 start(c);uint8_t h[16],j[16],k[16],t[16],other[16],saved[24],ticket[32],cwd[16];memset(cwd,255,16);
 openv(0,"/runtime/prefix",PFW_O_DIRECTORY|PFW_V2_O_NONBLOCK,h);assert(getflag(PFW_V2_GET_STATUS,h)==(PFW_O_DIRECTORY|PFW_O_LARGEFILE|PFW_V2_O_NONBLOCK));issue(0,h,1,PFW_DIR,ticket);assert(!receive(1,ticket,PFW_DIR,j));
 assert(prep(0,h,23,t)==22);assert(!prep(0,h,24,t)&&result_size==44);memcpy(saved,result+20,24);assert(u64(saved+8)==1&&hasname(saved,24,"."));
 assert(prep(1,j,32768,other)==PFW_V2_BUSY);assert(call(1,PFW_V2_DENTS_COMMIT,t,16)==9);assert(call(0,PFW_CLOSE,h,16)==PFW_V2_BUSY);
 /* Simulated failed guest copyout: abort, no cursor movement. */
 abortd(0,t);assert(call(0,PFW_V2_DENTS_ABORT,t,16)==9);
 assert(!prep(1,j,24,other)&&result_size==44&&!memcmp(saved,result+20,24));commit(1,other);
 assert(!prep(0,h,24,t)&&result_size==44&&u64(result+28)==2&&hasname(result+20,24,".."));commit(0,t);
 assert(!onepath(PFW_MKDIRAT,"/runtime/prefix/pf450-v2-newdir"));assert(!prep(0,h,32768,t));
 assert(!hasname(result+20,result_size-20,"pf450-v2-newdir"));commit(0,t);seekv(1,j,0);
 assert(!prep(0,h,32768,t)&&hasname(result+20,result_size-20,"pf450-v2-newdir"));commit(0,t);
 assert(!prep(1,j,32768,t)&&result_size==20);commit(1,t);
 cwd_eq(0,"/");cwd_eq(1,"/");
 openv(0,"/runtime/prefix/drive_c",PFW_O_DIRECTORY,k);assert(!call(0,PFW_V2_CWD_SET_FD,k,16));closev(0,k);
 cwd_eq(0,"/runtime/prefix/drive_c");cwd_eq(1,"/");assert(!openres(0,cwd,"pf444.exe",0,k));closev(0,k);
 assert(openres(0,cwd,"../../../../etc/hosts",0,k)==13);
 assert(call(1,PFW_V2_CWD_SET_FD,h,16)==9);
 memcpy(payload,cwd,16);assert(!call(0,PFW_V2_CWD_SET_PATH,payload,pathput(16,"windows/system32")));cwd_eq(0,"/runtime/prefix/drive_c/windows/system32");
 assert(!openres(0,cwd,"/etc/hosts",0,k));assert(call(0,PFW_V2_CWD_SET_FD,k,16)==20);closev(0,k);
 assert(!prep(0,h,32768,t));pfw_peer_close(session,peer[1]);size_t gone=99;size_t n=frame(0,PFW_V2_DENTS_COMMIT,t,16);
 assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&gone)&&gone==0);end();
 puts("PF450_V2_DIRENT_ATOMIC_ABORT_ALIAS_BUSY_SNAPSHOT_REWIND_CWD_PEER_DEATH_OK");
}
static void fds(struct pfw_verified_catalogue*c){
 start(c);uint8_t h[16],j[16],old[16];struct pfw_fdtable t={0};unsigned e;int res;
 openv(0,"/etc/hosts",PFW_V2_O_NONBLOCK|PFW_O_CLOEXEC,h);
 openv(0,"/runtime/prefix/drive_c/pf444.exe",0,j);
 assert(pfw_fd_install(&t,3,h)&&pfw_fd_install(&t,4,j));
 assert(getflag(PFW_V2_GET_FD_FLAGS,h)==1&&getflag(PFW_V2_GET_STATUS,h)==(PFW_V2_O_NONBLOCK|PFW_O_LARGEFILE));
 assert(pfw_fd_dup(&t,fdcall,NULL,3,0,false,&res,&e)&&!e&&res==0);
 assert(getflag(PFW_V2_GET_FD_FLAGS,t.slot[0])==0);
 assert(!setflag(PFW_V2_SET_FD_FLAGS,t.slot[0],1)&&getflag(PFW_V2_GET_FD_FLAGS,h)==1);
 assert(!setflag(PFW_V2_SET_FD_FLAGS,t.slot[0],0)&&getflag(PFW_V2_GET_FD_FLAGS,h)==1);
 assert(setflag(PFW_V2_SET_FD_FLAGS,h,2)==22);
 assert(!setflag(PFW_V2_SET_STATUS,t.slot[0],0)&&getflag(PFW_V2_GET_STATUS,h)==PFW_O_LARGEFILE);
 assert(setflag(PFW_V2_SET_STATUS,h,0x4000)==22&&setflag(PFW_V2_SET_STATUS,h,3)==22);
 assert(!setflag(PFW_V2_SET_STATUS,h,PFW_O_RDWR)&&getflag(PFW_V2_GET_STATUS,h)==PFW_O_LARGEFILE); /* access bits ignored, no rights upgrade */
 assert(!setflag(PFW_V2_SET_STATUS,h,PFW_V2_O_NONBLOCK)&&getflag(PFW_V2_GET_STATUS,t.slot[0])==(PFW_V2_O_NONBLOCK|PFW_O_LARGEFILE));
 assert(!readv(0,h,1)&&result_size==1&&result[0]=='1');assert(!readv(0,t.slot[0],1)&&result_size==1&&result[0]=='2');
 assert(pfw_fd_dup(&t,fdcall,NULL,99,4,true,&res,&e)&&e==9&&pfw_fd_valid(&t,4)&&!memcmp(t.slot[4],j,16));
 assert(pfw_fd_dup(&t,fdcall,NULL,3,3,true,&res,&e)&&!e&&res==3&&!memcmp(t.slot[3],h,16));
 memcpy(old,t.slot[4],16);assert(pfw_fd_dup(&t,fdcall,NULL,3,4,true,&res,&e)&&!e&&res==4);
 assert(call(0,PFW_FSTAT,old,16)==9&&getflag(PFW_V2_GET_FD_FLAGS,t.slot[4])==0);
 assert(!readv(0,t.slot[4],1)&&result_size==1&&result[0]=='7');
 assert(pfw_fd_close(&t,fdcall,NULL,3,&e)&&!e&&!pfw_fd_valid(&t,3));assert(!readv(0,t.slot[4],1)&&result_size==1);
 assert(pfw_fd_close(&t,fdcall,NULL,0,&e)&&!e);assert(pfw_fd_close(&t,fdcall,NULL,4,&e)&&!e);
 assert(pfw_fd_close(&t,fdcall,NULL,4,&e)&&e==9);
 end();puts("PF450_V2_VIRTUAL_FD_DUP2_REPLACEMENT_CLOEXEC_SHARED_STATUS_OFFSET_NEGATIVES_OK");
}
static void quota(struct pfw_verified_catalogue*c){
 start(c);uint8_t h[PFW_V2_SNAPSHOT_MAX+1][16],tx[16];
 for(unsigned i=0;i<PFW_V2_SNAPSHOT_MAX+1;i++)openv(0,"/runtime",PFW_O_DIRECTORY,h[i]);
 for(unsigned i=0;i<PFW_V2_SNAPSHOT_MAX;i++){assert(!prep(0,h[i],24,tx));abortd(0,tx);}
 assert(prep(0,h[PFW_V2_SNAPSHOT_MAX],24,tx)==28);closev(0,h[0]);
 assert(!prep(0,h[PFW_V2_SNAPSHOT_MAX],24,tx));abortd(0,tx);
 for(unsigned i=1;i<PFW_V2_SNAPSHOT_MAX+1;i++)closev(0,h[i]);
 end();puts("PF450_V2_SNAPSHOT_BOUNDED_QUOTA_RECLAIM_OK");
}
static void version_neg(struct pfw_verified_catalogue*c){
 start(c);size_t got=99,n=frame(0,PFW_CLOSE,zeros,16);p16(req+4,1);
 assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got)&&!got);end();
 start(c);n=frame(0,PFW_GETDENTS,zeros,16);assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got));end();
 puts("PF450_V2_STRICT_VERSION_AND_OLD_CURSOR_REJECTION_OK");
}
int main(int argc,char**argv){
 assert(argc==3);size_t cn,pn,sn,kn,en;uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 uint8_t*exp=readfile(argv[2],"expected-v2.txt",&en);struct pfw_verified_catalogue*c=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
 signed_vectors(c,(char*)exp);transactions(c);fds(c);quota(c);version_neg(c);pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(key);free(exp);
 puts("PF450_NATIVE_V2_TRANSACTIONAL_DIR_CWD_VIRTUAL_FD_HOST_ONLY_OK_NO_GUEST_EXEC");
 return 0;
}
