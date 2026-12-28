#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
#include "pfw_wire_v5.h"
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
    assert(pfw_session_create_v5(c,&session));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V5);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    assert(pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got));
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==PFW_PROTOCOL_V5&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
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
static const char*serverdir="/runtime/prefix/.wineserver/server-50465732-1e";
static void mk(unsigned role,const char*p){memcpy(payload,zeros,16);p32(payload+16,0700);assert(!call(role,PFW_V3_MKDIR_MODE,payload,pathput(20,p)));}
static void cwd(unsigned role,const char*p){memcpy(payload,zeros,16);assert(!call(role,PFW_V2_CWD_SET_PATH,payload,pathput(16,p)));}
static void prepare_dir(void){mk(1,"/runtime/prefix/.wineserver");mk(1,serverdir);cwd(1,serverdir);cwd(0,serverdir);}
static void new_sock(unsigned role,uint8_t h[16]){p32(payload,0);assert(!call(role,PFW_V5_SOCKET_NEW,payload,4)&&result_size==16);memcpy(h,result,16);}
static unsigned ctl(unsigned role,unsigned op,const uint8_t*h,unsigned value){memcpy(payload,h,16);p32(payload+16,value);return call(role,op,payload,20);}
static unsigned getf(unsigned role,unsigned op,const uint8_t*h){assert(!call(role,op,h,16)&&result_size==4);return u32(result);}
static void accept_sock(uint8_t h[16],uint8_t out[16]){assert(!call(1,PFW_V5_ACCEPT,h,16)&&result_size==16);memcpy(out,result,16);}
static void sendright(unsigned role,const uint8_t*s,const uint8_t*h,const char*p,unsigned n){
 memcpy(payload,s,16);memcpy(payload+16,h,16);p32(payload+32,n);memcpy(payload+36,p,n);assert(!call(role,PFW_V5_SEND_RIGHT,payload,36+n)&&result_size==4&&u32(result)==n);
}
static unsigned senderr(unsigned role,const uint8_t*s,const uint8_t*h,const char*p,unsigned n){
 memcpy(payload,s,16);memcpy(payload+16,h,16);p32(payload+32,n);memcpy(payload+36,p,n);return call(role,PFW_V5_SEND_RIGHT,payload,36+n);
}
static unsigned recvprep(unsigned role,const uint8_t*h,unsigned count,unsigned cap,unsigned flags,uint8_t tx[16]){
 memcpy(payload,h,16);p32(payload+16,count);p32(payload+20,cap);p32(payload+24,flags);unsigned e=call(role,PFW_V5_RECV_PREPARE,payload,28);if(!e){assert(result_size>=48&&u32(result+16)==result_size-48);memcpy(tx,result,16);}return e;
}
static void recvcommit(unsigned role,const uint8_t*tx,uint8_t h[16]){
 assert(!call(role,PFW_V5_RECV_COMMIT,tx,16));assert(result_size==(h?16:0));if(h)memcpy(h,result,16);
}
static void abortrecv(unsigned role,const uint8_t*t){assert(!call(role,PFW_V5_RECV_ABORT,t,16)&&!result_size);}
static void pair(unsigned role,uint8_t a[16],uint8_t b[16]){
 p32(payload,PFW_V2_O_NONBLOCK);assert(!call(role,PFW_V4_STREAM_PAIR,payload,4)&&result_size==32);memcpy(a,result,16);memcpy(b,result+16,16);
}
static void crosspair(uint8_t a[16],uint8_t b[16]){
 uint8_t tmp[16],ticket[32];pair(0,a,tmp);issue(0,tmp,1,PFW_VSTREAM_ENDPOINT,ticket);assert(!receive(1,ticket,PFW_VSTREAM_ENDPOINT,b));closev(0,tmp);
}
static void socket_path_stat(unsigned mode){memcpy(payload,zeros,16);payload[16]=0;assert(!call(0,PFW_V3_STATAT_X86,payload,pathput(17,"/runtime/prefix/.wineserver/server-50465732-1e/socket")));assert((u32(result+24)&0170000)==0140000&&(u32(result+24)&0777)==mode);}
static void listener_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t l[16],a[16],b[16],h[16],j[16],tx[16];prepare_dir();new_sock(1,l);new_sock(0,a);
 assert(ctl(0,PFW_V5_BIND,a,1)==13&&ctl(0,PFW_V5_CONNECT,a,1)==2);
 assert(!ctl(0,PFW_V5_PASSCRED,a,1)&&ctl(0,PFW_V5_PASSCRED,a,2)==22);
 assert(!ctl(1,PFW_V5_BIND,l,1));socket_path_stat(0755);assert(ctl(0,PFW_V5_CONNECT,a,1)==111);
 memcpy(payload,zeros,16);p32(payload+16,0600);assert(!call(1,PFW_V3_CHMOD_MODE,payload,pathput(20,"/runtime/prefix/.wineserver/server-50465732-1e/socket")));socket_path_stat(0600);
 assert(ctl(1,PFW_V5_LISTEN,l,4)==22&&!ctl(1,PFW_V5_LISTEN,l,5));
 assert(call(1,PFW_V5_ACCEPT,l,16)==PFW_V4_WOULD_BLOCK);assert(!ctl(0,PFW_V5_CONNECT,a,1));accept_sock(l,b);
 assert(getf(1,PFW_V2_GET_STATUS,b)==PFW_O_RDWR&&getf(1,PFW_V2_GET_FD_FLAGS,b)==0);
 memcpy(payload,b,16);p32(payload+16,PFW_V2_O_NONBLOCK);assert(!call(1,PFW_V2_SET_STATUS,payload,20));
 openv(1,"/etc/hosts",0,h);sendright(1,b,h,"ABCD",4);closev(1,h);
 assert(!recvprep(0,a,4,256,PFW_V5_MSG_CMSG_CLOEXEC,tx)&&result_size==52&&!memcmp(result+48,"ABCD",4));
 assert(u32(result+20)==56&&!u32(result+24)&&u32(result+28)==28&&u32(result+32)==20&&u32(result+36)==2002&&u32(result+40)==1001&&u32(result+44)==1001);
 recvcommit(0,tx,h);assert(getf(0,PFW_V2_GET_FD_FLAGS,h)==1);assert(!readv(0,h,1)&&result[0]=='1');closev(0,h);
 assert(!ctl(0,PFW_V5_PASSCRED,a,0)&&ctl(0,PFW_V5_PASSCRED,a,1)==22);
 openv(0,"/etc/hosts",0,h);sendright(0,a,h,"12345678",8);
 assert(!recvprep(1,b,8,256,0,tx)&&result_size==56&&!memcmp(result+48,"12345678",8)&&u32(result+20)==24&&u32(result+28)==0);
 recvcommit(1,tx,j);assert(getf(1,PFW_V2_GET_FD_FLAGS,j)==0);assert(!readv(0,h,1)&&result[0]=='1');assert(!readv(1,j,1)&&result[0]=='2');closev(0,h);closev(1,j);
 assert(senderr(0,a,a,"12345678",8)==13&&senderr(1,b,b,"ABCD",4)==13);
 closev(0,a);closev(1,b);closev(1,l);socket_path_stat(0600);
 assert(onepath(PFW_UNLINKAT,"/runtime/prefix/.wineserver/server-50465732-1e/socket")==13);
 memcpy(payload,zeros,16);assert(!call(1,PFW_UNLINKAT,payload,pathput(16,"/runtime/prefix/.wineserver/server-50465732-1e/socket")));
 new_sock(0,a);assert(ctl(0,PFW_V5_CONNECT,a,1)==2);closev(0,a);end();puts("PF450_V5_FIXED_DERIVED_LISTENER_ROLE_CWD_METADATA_ACCEPT_ONE_RIGHT_PASSCRED_OK");
}
static void backlog(struct pfw_verified_catalogue*c){
 start(c);uint8_t l[16],a[6][16],b[6][16];prepare_dir();new_sock(1,l);assert(!ctl(1,PFW_V5_BIND,l,1)&&!ctl(1,PFW_V5_LISTEN,l,5));
 for(unsigned i=0;i<6;i++){new_sock(0,a[i]);assert(ctl(0,PFW_V5_CONNECT,a[i],1)==(i==5?PFW_V4_WOULD_BLOCK:0));}
 accept_sock(l,b[0]);assert(!ctl(0,PFW_V5_CONNECT,a[5],1));for(unsigned i=1;i<6;i++)accept_sock(l,b[i]);
 for(unsigned i=0;i<6;i++){closev(0,a[i]);closev(1,b[i]);}closev(1,l);end();puts("PF450_V5_FIXED_BACKLOG5_ATOMIC_CONNECT_ACCEPT_CAP_OK");
}
static void caps(struct pfw_verified_catalogue*c){
 static const unsigned cap[]={0,19,20,23,24,27,28,31,32,51,52,55,56,256};
 start(c);uint8_t a[16],b[16],h[16],j[16],tx[16];
 for(unsigned pc=0;pc<2;pc++)for(unsigned i=0;i<sizeof(cap)/sizeof(cap[0]);i++){
  crosspair(a,b);if(pc)assert(!ctl(0,PFW_V5_PASSCRED,a,1));openv(1,"/etc/hosts",0,h);sendright(1,b,h,"ABCD",4);closev(1,h);
  assert(!recvprep(0,a,4,cap[i],PFW_V5_MSG_CMSG_CLOEXEC,tx));unsigned cl=0,rl=0,used=0,flags=0;
  if(pc){if(cap[i]<28){flags=8;if(cap[i]>=16){cl=cap[i];used=cap[i];}}else{cl=28;used=cap[i]<32?cap[i]:32;}}
  if(cap[i]-used<20)flags|=8;else{rl=20;unsigned rem=cap[i]-used;used+=rem<24?rem:24;}
  assert(result_size==52&&u32(result+20)==used&&u32(result+24)==flags&&u32(result+28)==cl&&u32(result+32)==rl);
  if(rl){recvcommit(0,tx,j);assert(getf(0,PFW_V2_GET_FD_FLAGS,j)==1);closev(0,j);}else recvcommit(0,tx,NULL);
  closev(0,a);closev(1,b);
 }
 end();puts("PF450_V5_CMSG_28_CAPACITY_CASES_CTRUNC_VIRTUAL_REF_RELEASE_OK");
}
static void barrier(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[16],b[16],h[16],j[16],tx[16],other[16],paira[16],pairb[16];crosspair(a,b);
 openv(1,"/etc/hosts",0,h);assert(!writev(1,b,(const uint8_t*)"P",1));sendright(1,b,h,"ABCD",4);assert(!writev(1,b,(const uint8_t*)"Z",1));
 assert(!recvprep(0,a,64,256,0,tx)&&result_size==53&&!memcmp(result+48,"PABCD",5)&&u32(result+32)==20);
 assert(call(1,PFW_V5_RECV_COMMIT,tx,16)==9&&recvprep(0,a,1,256,0,other)==PFW_V2_BUSY);abortrecv(0,tx);
 assert(!recvprep(0,a,1,256,0,tx)&&result_size==49&&result[48]=='P'&&!u32(result+32));recvcommit(0,tx,NULL);
 assert(!recvprep(0,a,1,256,0,tx)&&result_size==49&&result[48]=='A'&&u32(result+32)==20);recvcommit(0,tx,j);closev(0,j);
 assert(!recvprep(0,a,64,256,0,tx)&&result_size==52&&!memcmp(result+48,"BCDZ",4)&&!u32(result+32));recvcommit(0,tx,NULL);
 sendright(1,b,h,"ABCD",4);closev(1,h);memcpy(payload,a,16);p32(payload+16,1);assert(!call(0,PFW_V4_READ_PREPARE,payload,20)&&result[20]=='A');memcpy(tx,result,16);
 assert(!call(0,PFW_V4_READ_COMMIT,tx,16)&&!result_size);
 assert(!recvprep(0,a,64,256,0,tx)&&result_size==51&&!memcmp(result+48,"BCD",3)&&!u32(result+32));recvcommit(0,tx,NULL);
 pair(1,paira,pairb);sendright(1,b,pairb,"ABCD",4);closev(1,pairb);
 assert(!recvprep(0,a,4,256,0,tx)&&u32(result+32)==20);recvcommit(0,tx,j);
 assert(!writev(1,paira,(const uint8_t*)"r",1));assert(!recvprep(0,j,1,0,0,tx)&&result_size==49&&result[48]=='r');recvcommit(0,tx,NULL);closev(0,j);closev(1,paira);
 openv(1,"/etc/hosts",0,h);sendright(1,b,h,"ABCD",4);closev(1,h);assert(!recvprep(0,a,4,256,0,tx));pfw_peer_close(session,peer[1]);
 size_t got=99,n=frame(0,PFW_V5_RECV_COMMIT,tx,16);assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got)&&!got);end();
 puts("PF450_V5_STREAM_BARRIER_PARTIAL_PLAIN_READ_ABORT_TYPED_STREAM_RIGHT_PEER_DEATH_OK");
}
static void refs_quota(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[16],b[16],h[16],j[16],r[16],w[16],tx[16],ticket[32],data[65536];crosspair(a,b);
 openv(1,"/etc/hosts",0,h);assert(senderr(1,b,h,"XYZ",3)==22&&senderr(0,a,h,"12345678",8)==9);
 memset(data,'S',sizeof(data));assert(!writev(1,b,data,sizeof(data))&&u32(result)==sizeof(data));
 assert(senderr(1,b,h,"ABCD",4)==11);
 memcpy(payload,a,16);p32(payload+16,PFW_IO_MAX-20);assert(!call(0,PFW_V4_READ_PREPARE,payload,20)&&result_size==PFW_IO_MAX);memcpy(tx,result,16);assert(!call(0,PFW_V4_READ_COMMIT,tx,16));
 assert(!recvprep(0,a,64,256,0,tx)&&result_size==68&&!u32(result+32));recvcommit(0,tx,NULL);
 for(unsigned i=0;i<PFW_V5_CONTROLS;i++)sendright(1,b,h,"ABCD",4);
 assert(senderr(1,b,h,"ABCD",4)==11);
 for(unsigned i=0;i<PFW_V5_CONTROLS;i++){assert(!recvprep(0,a,4,256,0,tx)&&u32(result+32)==20);recvcommit(0,tx,j);closev(0,j);}
 sendright(1,b,h,"ABCD",4);assert(!recvprep(0,a,4,0,0,tx)&&u32(result+24)==8);recvcommit(0,tx,NULL);closev(1,h);
 openv(1,"/runtime/prefix",PFW_O_DIRECTORY,h);sendright(1,b,h,"ABCD",4);closev(1,h);assert(!recvprep(0,a,4,256,0,tx));recvcommit(0,tx,j);
 assert(!call(0,PFW_V3_FSTAT_X86,j,16)&&(u32(result+24)&0170000)==0040000);closev(0,j);
 p32(payload,PFW_V2_O_NONBLOCK);assert(!call(1,PFW_V4_PIPE_NEW,payload,4)&&result_size==32);memcpy(r,result,16);memcpy(w,result+16,16);
 sendright(1,b,r,"ABCD",4);closev(1,r);assert(!recvprep(0,a,4,256,0,tx));recvcommit(0,tx,j);
 assert(!writev(1,w,(const uint8_t*)"P",1));memcpy(payload,j,16);p32(payload+16,1);assert(!call(0,PFW_V4_READ_PREPARE,payload,20)&&result[20]=='P');memcpy(tx,result,16);assert(!call(0,PFW_V4_READ_COMMIT,tx,16));closev(0,j);
 assert(writev(1,w,(const uint8_t*)"P",1)==32);closev(1,w);
 p32(payload,0);assert(!call(1,PFW_V4_PIPE_NEW,payload,4)&&result_size==32);memcpy(r,result,16);memcpy(w,result+16,16);
 sendright(1,b,r,"ABCD",4);closev(1,r);closev(0,a);assert(writev(1,w,(const uint8_t*)"P",1)==32);closev(1,w);closev(1,b);
 /* separate fresh pair, credential-only data write, no host credentials. */
 crosspair(a,b);assert(!ctl(0,PFW_V5_PASSCRED,a,1));assert(!writev(1,b,(const uint8_t*)"PLAIN",5));assert(!recvprep(0,a,8,256,0,tx)&&result_size==53&&u32(result+20)==32&&u32(result+28)==28&&!u32(result+32)&&u32(result+36)==2002);recvcommit(0,tx,NULL);assert(!ctl(0,PFW_V5_PASSCRED,a,0));
 issue(0,a,1,PFW_VSTREAM_ENDPOINT,ticket);assert(!receive(1,ticket,PFW_VSTREAM_ENDPOINT,j));assert(senderr(1,b,j,"ABCD",4)==13);closev(1,j);closev(0,a);closev(1,b);
 end();puts("PF450_V5_CONTROL_QUOTA_EAGAIN_NO_UNSENT_REF_TYPED_DIR_PIPE_CLOSE_CREDS_CYCLE_NEGATIVES_OK");
}
static void cred_coalesce(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[16],b[16],h[16],j[16],tx[16];
 for(unsigned k=0;k<4;k++){
  crosspair(a,b);assert(!ctl(0,PFW_V5_PASSCRED,a,1));openv(1,"/etc/hosts",0,h);
  bool r0=(k&2)!=0,r1=(k&1)!=0;
  if(r0)sendright(1,b,h,"ABCD",4);else assert(!writev(1,b,(const uint8_t*)"ABCD",4));
  if(r1)sendright(1,b,h,"EFGH",4);else assert(!writev(1,b,(const uint8_t*)"EFGH",4));
  assert(!recvprep(0,a,1,256,0,tx)&&result_size==49&&result[48]=='A'&&u32(result+28)==28&&u32(result+32)==(r0?20u:0u));
  recvcommit(0,tx,r0?j:NULL);if(r0)closev(0,j);
  assert(!recvprep(0,a,64,256,0,tx)&&result_size==55&&!memcmp(result+48,"BCDEFGH",7)&&u32(result+28)==28&&u32(result+32)==(r1?20u:0u));
  recvcommit(0,tx,r1?j:NULL);if(r1)closev(0,j);
  assert(!ctl(0,PFW_V5_PASSCRED,a,0));closev(1,h);closev(0,a);closev(1,b);
 }end();puts("PF450_V5_PASSCRED_PARTIAL_TAIL_AND_ADJACENT_RECORD_COALESCING_NATIVE_MATRIX_OK");
}
static void attrtest(struct pfw_verified_catalogue*c){start(c);memcpy(payload,zeros,16);p32(payload+16,16384);size_t at=pathput(20,"/etc/hosts");assert(call(0,PFW_V3_GETXATTR,payload,pathput(at,"user.WINEREPARSE"))==61);memcpy(payload,zeros,16);p32(payload+16,64);at=pathput(20,"/etc/hosts");assert(call(0,PFW_V3_GETXATTR,payload,pathput(at,"user.other"))==95);end();puts("PF450_V5_EXACT_SOURCE_WINEREPARSE_ABSENT_ONLY_OK");}
int main(int argc,char**argv){
 assert(argc==2);size_t cn,pn,sn,kn;uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 struct pfw_verified_catalogue*c=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
 listener_tests(c);backlog(c);caps(c);barrier(c);refs_quota(c);cred_coalesce(c);attrtest(c);pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(key);puts("PF450_NATIVE_V5_EXACT_B1_ANCILLARY_LISTENER_HOST_ONLY_OK_NO_GUEST_EXEC");return 0;
}
