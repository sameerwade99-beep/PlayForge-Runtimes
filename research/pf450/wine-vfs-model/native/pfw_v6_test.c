#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
#include "pfw_wire_v6.h"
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
    assert(pfw_session_create_v6(c,&session));assert(pfw_v6_advance_time(session,1000000000));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V6);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    if(!pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got)){fprintf(stderr,"dispatch fail role=%u op=%u seq=%llu n=%zu\n",role,op,(unsigned long long)sequence[role],n);abort();}
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==PFW_PROTOCOL_V6&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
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

static unsigned pollv(unsigned role,const uint8_t*h,unsigned mask){assert(!ctl(role,PFW_V6_POLL_ONE,h,mask)&&result_size==4);return u32(result);}
static void pipepair(uint8_t*a,uint8_t*b){p32(payload,PFW_V2_O_NONBLOCK);assert(!call(0,PFW_V4_PIPE_NEW,payload,4)&&result_size==32);memcpy(a,result,16);memcpy(b,result+16,16);}
static void epnew(uint8_t*e){p32(payload,128);assert(!call(0,PFW_V6_EPOLL_NEW,payload,4)&&result_size==16);memcpy(e,result,16);}
static unsigned epctl(const uint8_t*e,const uint8_t*h,unsigned slot,unsigned op,unsigned mask,uint64_t data){memcpy(payload,e,16);memcpy(payload+16,h,16);p32(payload+32,slot);p32(payload+36,op);p32(payload+40,mask);p64(payload+44,data);return call(0,PFW_V6_EPOLL_CTL,payload,52);}
static unsigned epnow(const uint8_t*e,unsigned max){assert(!ctl(0,PFW_V6_EPOLL_NOW,e,max)&&result_size==4+12*u32(result));return u32(result);}
static unsigned vec(unsigned role,const uint8_t*h,unsigned n){memcpy(payload,h,16);p16(payload+16,2);p32(payload+18,n/2);p32(payload+22,n-n/2);memset(payload+26,'X',n);return call(role,PFW_V6_WRITEV,payload,26+n);}
static unsigned arm(unsigned role,const uint8_t*h,unsigned kind,unsigned ev,unsigned max,uint64_t sec,uint64_t ns,uint8_t*t){memcpy(payload,h,16);p16(payload+16,kind);p16(payload+18,0);p32(payload+20,ev);p32(payload+24,max);p64(payload+28,sec);p64(payload+36,ns);unsigned e=call(role,PFW_V6_WAIT_ARM,payload,44);if(!e){assert(result_size==16);memcpy(t,result,16);}return e;}
static unsigned collect(unsigned role){size_t n=0;assert(pfw_v6_collect_ready(session,peer[role],resp,sizeof(resp),&n));if(!n)return 0;assert(n>=40&&u16(resp+4)==6&&u16(resp+6)==PFW_V6_WAIT_RESUME&&u64(resp+8)==sequence[role]-1);result_size=u32(resp+36);result=resp+40;assert(result_size==n-40);return (unsigned)n;}
static unsigned lockv(unsigned role,const uint8_t*h,uint64_t len){memcpy(payload,h,16);p16(payload+16,1);p16(payload+18,0);p64(payload+20,0);p64(payload+28,len);return call(role,PFW_V6_LOCK_SET,payload,36);}
static void pipe_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t a[16],b[16];pipepair(a,b);assert(pollv(0,a,5)==0&&pollv(0,b,5)==4);
 for(unsigned i=0;i<PFW_V4_QUEUE_BYTES/4096;i++){assert(!vec(0,b,4096)&&u32(result)==4096);}
 assert(pollv(0,a,5)==1&&pollv(0,b,5)==0&&vec(0,b,4096)==11&&vec(0,b,4097)==95);
 closev(0,b);assert(pollv(0,a,5)==17);
 end();start(c);pipepair(a,b);closev(0,b);assert(pollv(0,a,5)==16);closev(0,a);pipepair(a,b);closev(0,a);assert(pollv(0,b,5)==12&&vec(0,b,4)==32);closev(0,b);end();puts("PF450_V6_PIPE_ATOMIC_WRITEV_LEVEL_MASKS_OK");
}
static void stream_tests(struct pfw_verified_catalogue*c){start(c);uint8_t a[16],b[16],tx[16];crosspair(a,b);assert(pollv(0,a,5)==4&&pollv(1,b,5)==4);assert(!vec(0,a,8)&&u32(result)==8);assert(!ctl(0,PFW_V6_SHUT_WR,a,1));assert(pollv(1,b,5)==5&&pollv(0,a,5)==4);assert(!recvprep(1,b,8,0,0,tx)&&result_size==56);recvcommit(1,tx,NULL);assert(!recvprep(1,b,8,0,0,tx)&&result_size==48);recvcommit(1,tx,NULL);assert(vec(0,a,2)==32);assert(!vec(1,b,2)&&u32(result)==2);assert(!ctl(1,PFW_V6_SHUT_WR,b,1)&&pollv(0,a,5)==21&&pollv(1,b,5)==21);closev(0,a);closev(1,b);end();puts("PF450_V6_STREAM_SHUT_WR_DIRECTIONAL_EOF_OK");}
static void ep_tests(struct pfw_verified_catalogue*c){start(c);uint8_t a[16],b[16],e[16],j[16],t[16];pipepair(a,b);epnew(e);memcpy(payload,a,16);payload[16]=0;assert(!call(0,PFW_DUP,payload,17)&&result_size==16);memcpy(j,result,16);
 assert(!epctl(e,a,1,1,1,10)&&!epctl(e,j,2,1,1,20)&&epctl(e,a,1,1,1,10)==17&&epctl(e,a,1,3,2,10)==22&&epctl(e,a,1,3,1,UINT64_C(1)<<32)==22);
 assert(epnow(e,2)==0);assert(!vec(0,b,2));assert(epnow(e,1)==1&&u32(result+4)==1&&u64(result+8)==10);assert(epnow(e,1)==1&&u64(result+8)==20);
 closev(0,a);assert(epnow(e,2)==2);closev(0,j);assert(epnow(e,2)==0);closev(0,b);
 pipepair(a,b);uint8_t ticket[32],writer[16];issue(0,b,1,PFW_VPIPE_WRITE,ticket);assert(!receive(1,ticket,PFW_VPIPE_WRITE,writer));closev(0,b);assert(!epctl(e,a,3,1,1,30));assert(!arm(0,e,PFW_V6_WAIT_EPOLL,0,1,1,0,t));assert(call(0,PFW_V6_WAIT_RESUME,t,16)==PFW_V6_DEFERRED&&!collect(0));assert(!vec(1,writer,4));assert(collect(0)==56&&u32(result)==1&&u32(result+4)==1&&u64(result+8)==30);
 closev(0,a);closev(1,writer);closev(0,e);end();puts("PF450_V6_EPOLL_LEVEL_EVENT12_ALIAS_GENERATION_AND_TRUE_RESUME_OK");}
static void locks(struct pfw_verified_catalogue*c){start(c);uint8_t a[16],b[16],k[16],t[16];prepare_dir();memcpy(payload,zeros,16);p32(payload+16,PFW_O_CREAT|PFW_O_WRONLY|PFW_O_TRUNC);p32(payload+20,0600);assert(!call(1,PFW_V3_OPEN_MODE,payload,pathput(24,"/runtime/prefix/.wineserver/server-50465732-1e/lock")));memcpy(a,result,16);
 openv(1,"/runtime/prefix/.wineserver/server-50465732-1e/lock",PFW_O_WRONLY,k);openv(0,"/runtime/prefix/.wineserver/server-50465732-1e/lock",PFW_O_WRONLY,b);assert(!lockv(1,a,1)&&lockv(0,b,1)==11&&lockv(0,b,0)==22);assert(onepath(PFW_UNLINKAT,"/runtime/prefix/.wineserver/server-50465732-1e/lock")==95);assert(renamev("/runtime/prefix/.wineserver/server-50465732-1e/lock","/runtime/prefix/.wineserver/server-50465732-1e/lock2")==95);assert(!arm(0,b,PFW_V6_WAIT_LOCK,0,0,UINT64_MAX,0,t)&&call(0,PFW_V6_WAIT_RESUME,t,16)==PFW_V6_DEFERRED&&!collect(0));closev(1,k);assert(collect(0)==40&&!u32(resp+32));assert(lockv(1,a,1)==11);closev(0,b);assert(!lockv(1,a,1));closev(1,a);end();puts("PF450_V6_EXACT_ONE_BYTE_ROLE_LOCK_WAIT_ALIAS_CLOSE_OK");}
static void listener_ready(struct pfw_verified_catalogue*c){start(c);uint8_t l[16],a[16],b[16];prepare_dir();new_sock(1,l);new_sock(0,a);assert(!ctl(1,PFW_V5_BIND,l,1)&&!ctl(1,PFW_V5_LISTEN,l,5));assert(pollv(1,l,1)==0);assert(!ctl(0,PFW_V5_CONNECT,a,1)&&pollv(1,l,1)==1);accept_sock(l,b);assert(pollv(1,l,1)==0);closev(0,a);closev(1,b);closev(1,l);end();puts("PF450_V6_FIXED_LISTENER_PENDING_ACCEPT_LEVEL_READINESS_OK");}
static void waits(struct pfw_verified_catalogue*c){start(c);uint8_t a[16],b[16],t[16];pipepair(a,b);assert(!arm(0,a,PFW_V6_WAIT_READY,1,0,0,100000000,t));assert(call(0,PFW_V6_WAIT_RESUME,t,16)==PFW_V6_DEFERRED&&!collect(0)&&pfw_v6_next_deadline(session)==1100000000);assert(pfw_v6_advance_time(session,1099999999)&&!collect(0));assert(pfw_v6_advance_time(session,1100000000)&&collect(0)==44&&u32(result)==0&&pfw_v6_idle(session));assert(!pfw_v6_advance_time(session,1099999999));assert(!arm(0,a,1,1,0,0,1,t)&&!call(0,PFW_V6_WAIT_CANCEL,t,16)&&call(0,PFW_V6_WAIT_RESUME,t,16)==9&&pfw_v6_idle(session));closev(0,a);closev(0,b);end();puts("PF450_V6_PENDING_EXACT_DEADLINE_CANCEL_STALE_OK");}
int main(int argc,char**argv){
 assert(argc==2);size_t cn,pn,sn,kn;uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 struct pfw_verified_catalogue*c=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
 pipe_tests(c);stream_tests(c);ep_tests(c);locks(c);waits(c);listener_ready(c);pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(key);puts("PF450_NATIVE_V6_B2_HOST_ONLY_OK_NO_GUEST_EXEC");return 0;
}
