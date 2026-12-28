#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
#include "pfw_wire_v4.h"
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
    assert(pfw_session_create_v4(c,&session));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V4);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    assert(pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got));
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==PFW_PROTOCOL_V4&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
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
static unsigned makepair(unsigned role,unsigned op,unsigned flags,uint8_t a[16],uint8_t b[16]){
 p32(payload,flags);unsigned e=call(role,op,payload,4);if(!e){assert(result_size==32);memcpy(a,result,16);memcpy(b,result+16,16);}return e;
}
static unsigned prep(unsigned role,const uint8_t*h,uint32_t count,uint8_t tx[16]){
 memcpy(payload,h,16);p32(payload+16,count);unsigned e=call(role,PFW_V4_READ_PREPARE,payload,20);if(!e){assert(result_size>=20&&u32(result+16)==result_size-20);memcpy(tx,result,16);}return e;
}
static void finish(unsigned role,const uint8_t*t,bool commit){assert(!call(role,commit?PFW_V4_READ_COMMIT:PFW_V4_READ_ABORT,t,16)&&!result_size);}
static unsigned bulkprep(unsigned role,const uint8_t*h,bool positional,uint64_t off,uint32_t count,uint8_t tx[16]){
 memcpy(payload,h,16);payload[16]=positional;p64(payload+17,off);p32(payload+25,count);unsigned e=call(role,PFW_V4_BULK_PREPARE,payload,29);if(!e){assert(result_size==20);memcpy(tx,result,16);}return e;
}
static unsigned chunk(unsigned role,const uint8_t*t,uint32_t off,uint32_t count){memcpy(payload,t,16);p32(payload+16,off);p32(payload+20,count);return call(role,PFW_V4_BULK_CHUNK,payload,24);}
static unsigned statusf(unsigned role,const uint8_t*h){assert(!call(role,PFW_V2_GET_STATUS,h,16)&&result_size==4);return u32(result);}
static unsigned setstatus(unsigned role,const uint8_t*h,unsigned f){memcpy(payload,h,16);p32(payload+16,f);return call(role,PFW_V2_SET_STATUS,payload,20);}
static void assert_data(unsigned n,unsigned char ch){assert(result_size==20+n);for(unsigned i=0;i<n;i++)assert(result[20+i]==ch);}
static void pipe_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t r[16],w[16],a[16],ticket[32],tx[16],other[16],data[4096];memset(data,'A',sizeof(data));
 assert(makepair(0,PFW_V4_PIPE_NEW,0x4000,r,w)==22);
 assert(!makepair(0,PFW_V4_PIPE_NEW,PFW_V2_O_NONBLOCK|PFW_O_CLOEXEC,r,w));
 assert(statusf(0,r)==PFW_V2_O_NONBLOCK&&statusf(0,w)==(PFW_O_WRONLY|PFW_V2_O_NONBLOCK));
 assert(writev(0,r,data,1)==9&&prep(0,w,1,tx)==9&&prep(0,r,1,tx)==11);
 assert(preadv(0,r,0,1)==29&&pwritev(0,w,0,data,1)==29);
 for(unsigned i=0;i<16;i++){memset(data,'A'+i,sizeof(data));assert(!writev(0,w,data,sizeof(data))&&u32(result)==sizeof(data));}
 assert(writev(0,w,data,1)==11);assert(!prep(0,r,4095,tx));assert_data(4095,'A');finish(0,tx,false);
 issue(0,r,1,PFW_VPIPE_READ,ticket);assert(!receive(1,ticket,PFW_VPIPE_READ,a));
 assert(!prep(0,r,4095,tx));assert_data(4095,'A');assert(prep(1,a,4095,other)==PFW_V2_BUSY);
 assert(call(1,PFW_V4_READ_COMMIT,tx,16)==9);assert(call(0,PFW_CLOSE,r,16)==PFW_V2_BUSY);finish(0,tx,true);
 assert(writev(0,w,data,4096)==11);assert(!prep(1,a,1,tx));assert_data(1,'A');finish(1,tx,true);
 memset(data,'Q',sizeof(data));assert(!writev(0,w,data,4096)&&u32(result)==4096);
 for(unsigned i=1;i<17;i++){assert(!prep(1,a,4096,tx));assert_data(4096,'A'+i);finish(1,tx,true);}
 assert(prep(0,r,1,tx)==11);assert(!setstatus(1,a,0)&&statusf(0,r)==0);assert(prep(0,r,1,tx)==PFW_V4_WOULD_BLOCK);
 closev(0,w);assert(!prep(1,a,4096,tx)&&result_size==20);finish(1,tx,true);
 closev(1,a);closev(0,r);
 assert(!makepair(0,PFW_V4_PIPE_NEW,0,r,w));assert(prep(0,r,1,tx)==PFW_V4_WOULD_BLOCK);
 assert(!prep(0,r,0,tx)&&result_size==20);finish(0,tx,true);closev(0,r);
 assert(writev(0,w,data,1)==32&&!writev(0,w,data,0)&&u32(result)==0);closev(0,w);
 end();puts("PF450_V4_PIPE_ATOMIC4096_WRAP_FIFO_ALIAS_ABORT_NONBLOCK_EOF_EPIPE_OK");
}
static void stream_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[16],b[16],tx[16],d[PFW_IO_MAX];memset(d,'S',sizeof(d));
 assert(!makepair(0,PFW_V4_STREAM_PAIR,PFW_V2_O_NONBLOCK,a,b));
 assert(statusf(0,a)==(PFW_O_RDWR|PFW_V2_O_NONBLOCK));
 assert(!writev(0,a,d,65534)&&u32(result)==65534);assert(!writev(0,a,(const uint8_t*)"TEST",4)&&u32(result)==2);
 assert(writev(0,a,d,1)==11);assert(!prep(0,b,PFW_IO_MAX-20,tx));assert_data(PFW_IO_MAX-20,'S');finish(0,tx,false);
 assert(!prep(0,b,PFW_IO_MAX-20,tx));assert_data(PFW_IO_MAX-20,'S');finish(0,tx,true);
 assert(!prep(0,b,64,tx)&&result_size==40);for(unsigned i=0;i<18;i++)assert(result[20+i]=='S');assert(!memcmp(result+38,"TE",2));finish(0,tx,true);
 assert(!writev(0,b,(const uint8_t*)"reply",5)&&u32(result)==5);closev(0,b);
 assert(!prep(0,a,64,tx)&&result_size==25&&!memcmp(result+20,"reply",5));finish(0,tx,true);
 assert(!prep(0,a,1,tx)&&result_size==20);finish(0,tx,true);assert(writev(0,a,d,1)==32);closev(0,a);
 end();puts("PF450_V4_STREAM_PARTIAL_BACKPRESSURE_BIDIRECTIONAL_DRAIN_EOF_EPIPE_OK");
}
static void quotas(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[PFW_V4_STREAM_MAX][16],b[PFW_V4_STREAM_MAX][16],x[16],y[16];
 for(unsigned i=0;i<PFW_V4_STREAM_MAX;i++)assert(!makepair(0,PFW_V4_STREAM_PAIR,0,a[i],b[i]));
 assert(makepair(0,PFW_V4_STREAM_PAIR,0,x,y)==28);closev(0,a[0]);assert(makepair(0,PFW_V4_STREAM_PAIR,0,x,y)==28);closev(0,b[0]);
 assert(!makepair(0,PFW_V4_STREAM_PAIR,0,x,y));closev(0,x);closev(0,y);
 for(unsigned i=1;i<PFW_V4_STREAM_MAX;i++){closev(0,a[i]);closev(0,b[i]);}
 uint8_t pr[PFW_NODES_MAX/2][16],pw[PFW_NODES_MAX/2][16];unsigned n=0;int e=0;
 for(;n<PFW_NODES_MAX/2;n++){e=makepair(0,PFW_V4_PIPE_NEW,0,pr[n],pw[n]);if(e)break;}
 assert(n==(PFW_NODES_MAX-315)/2&&e==28);
 for(unsigned i=0;i<n;i++){closev(0,pr[i]);closev(0,pw[i]);}assert(!makepair(0,PFW_V4_PIPE_NEW,0,x,y));closev(0,x);closev(0,y);
 end();puts("PF450_V4_PAIR_NODE_QUOTA_ATOMIC_FAILURE_RECLAIM_OK");
}
static void bulk(struct pfw_verified_catalogue*c,const char*expected){
 start(c);uint8_t h[16],j[16],ticket[32],tx[16],other[16];openv(0,"/lib/x86_64-linux-gnu/libc.so.6",0,h);
 assert(!bulkprep(0,h,false,0,794914,tx)&&u32(result+16)==794914);
 assert(!chunk(0,tx,0,65536));assert(chunk(0,tx,0,1)==22&&call(0,PFW_V4_READ_COMMIT,tx,16)==22);finish(0,tx,false);
 issue(0,h,1,PFW_PINNED_GLIBC,ticket);assert(!receive(1,ticket,PFW_PINNED_GLIBC,j));
 assert(!bulkprep(0,h,false,0,794914,tx)&&u32(result+16)==794914);
 assert(bulkprep(1,j,false,0,16,other)==PFW_V2_BUSY&&readv(1,j,1)==PFW_V2_BUSY);
 uint8_t*data=malloc(794914);assert(data);uint32_t at=0;while(at<794914){uint32_t n=794914-at;if(n>65536)n=65536;assert(!chunk(0,tx,at,n)&&result_size==n);memcpy(data+at,result,n);at+=n;}
 char a[65],b[65],nex[65];hexhash(data,794914,a);finish(0,tx,true);free(data);
 assert(!bulkprep(1,j,true,12345,78336,tx)&&u32(result+16)==78336);
 data=malloc(78336);assert(data);at=0;while(at<78336){uint32_t k=78336-at;if(k>65536)k=65536;assert(!chunk(1,tx,at,k)&&result_size==k);memcpy(data+at,result,k);at+=k;}hexhash(data,78336,b);free(data);finish(1,tx,true);
 assert(!readv(0,h,64)&&result_size==64);hexhash(result,64,nex);
 char out[256];snprintf(out,sizeof(out),"%s\n%s\n%s\n",a,b,nex);if(strcmp(out,expected)){fprintf(stderr,"bulk digest mismatch\n%s",out);abort();}
 assert(!bulkprep(0,h,false,0,1,tx));pfw_peer_close(session,peer[1]);size_t got=99,n=frame(0,PFW_V4_READ_COMMIT,tx,16);assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got)&&!got);
 end();puts("PF450_V4_BULK_794914_78336_EXACT_SIGNED_LIBC_HASH_OFFSET_ABORT_PEER_DEATH_OK");
}
int main(int argc,char**argv){
 assert(argc==3);size_t cn,pn,sn,kn,en;uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 uint8_t*exp=readfile(argv[2],"expected-v4.txt",&en);struct pfw_verified_catalogue*c=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
 pipe_tests(c);stream_tests(c);quotas(c);bulk(c,(char*)exp);pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(key);free(exp);
 puts("PF450_NATIVE_V4_TYPED_FIFO_BULK_HOST_ONLY_OK_NO_GUEST_EXEC");return 0;
}
