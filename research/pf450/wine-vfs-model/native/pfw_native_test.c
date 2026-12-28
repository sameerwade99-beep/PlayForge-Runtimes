#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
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
    assert(pfw_session_create(c,NULL,NULL,&session));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,1);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    assert(pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got));
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==1&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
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
static void hashline(FILE*f,const char*label,const uint8_t*b,size_t n){char h[65];hexhash(b,n,h);fprintf(f,"%s %s\n",label,h);}
static void fileprobe(FILE*f,const char*p){
    uint8_t h[16];openv(0,p,0,h);fstatv(0,h);uint64_t id=u64(result),size=u64(result+8);assert(!preadv(0,h,0,size<64?(unsigned)size:64));
    char hash[65];hexhash(result,result_size,hash);fprintf(f,"F %" PRIu64 " %" PRIu64 " %s\n",id,size,hash);closev(0,h);
}
static void compare_transcript(struct pfw_verified_catalogue*c,const char*expected){
    start(c);char*transcript=NULL;size_t tn=0;FILE*f=open_memstream(&transcript,&tn);assert(f);
    const char*paths[]={"/runtime/wine-wow64/bin/wine","/runtime/wine-wow64/bin/wineserver","/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader","/runtime/prefix/drive_c/pf444.exe","/lib64/ld-linux-x86-64.so.2","/lib/x86_64-linux-gnu/libc.so.6","/lib/x86_64-linux-gnu/libm.so.6","/etc/hosts","/etc/nsswitch.conf","/etc/resolv.conf","/etc/localtime"};
    for(unsigned i=0;i<sizeof(paths)/sizeof(paths[0]);i++)fileprobe(f,paths[i]);
    uint8_t h[16],j[16],ticket[32],regorig[16];
    openv(0,"/runtime/prefix/dosdevices/c:/pf444.exe",0,h);fstatv(0,h);fprintf(f,"ALIAS %" PRIu64 "\n",u64(result));closev(0,h);
    openv(0,"/runtime",PFW_O_DIRECTORY,h);memcpy(payload,h,16);p16(payload+16,3);assert(!call(0,PFW_GETDENTS,payload,18));
    unsigned at=2,count=u16(result);assert(count==3);fputs("DIR ",f);for(unsigned i=0;i<count;i++){unsigned n=u16(result+at);at+=2;assert(at+n+40<=result_size);fprintf(f,"%s%.*s",i?",":"",(int)n,(const char*)result+at);at+=n+40;}assert(at==result_size);fputc('\n',f);closev(0,h);
    openv(0,"/runtime/prefix/system.reg",PFW_O_RDWR,h);assert(!preadv(0,h,0,16)&&result_size==16);memcpy(regorig,result,16);hashline(f,"REG0",result,16);
    assert(!pwritev(0,h,2,(const uint8_t*)"PF450",5)&&u32(result)==5);seekv(0,h,0);
    issue(0,h,1,PFW_PREFIX,ticket);assert(receive(0,ticket,PFW_PREFIX,j)==13);assert(receive(1,ticket,PFW_RUNTIME,j)==13);assert(!receive(1,ticket,PFW_PREFIX,j));
    uint8_t bytes[7];assert(!readv(0,h,2)&&result_size==2);memcpy(bytes,result,2);assert(!readv(1,j,5)&&result_size==5);memcpy(bytes+2,result,5);hashline(f,"COW",bytes,7);
    assert(receive(1,ticket,PFW_PREFIX,j)==9);assert(readv(1,h,1)==9);closev(0,h);closev(1,j);
    openv(0,"/runtime/prefix/native-tmp",PFW_O_CREAT|PFW_O_RDWR|PFW_O_EXCL,h);
    assert(!writev(0,h,(const uint8_t*)"replacement",11)&&u32(result)==11);
    assert(!truncv(0,h,4)&&!truncv(0,h,12));assert(!preadv(0,h,0,12)&&result_size==12);hashline(f,"TRUNCATE",result,12);
    assert(!renamev("/runtime/prefix/native-tmp","/runtime/prefix/native-new"));fstatv(0,h);uint64_t id=u64(result);
    openv(0,"/runtime/prefix/native-new",0,j);fstatv(0,j);fprintf(f,"RENAME %d\n",id==u64(result));closev(0,j);
    assert(!onepath(PFW_UNLINKAT,"/runtime/prefix/native-new"));fstatv(0,h);fprintf(f,"UNLINK %u\n",(unsigned)u16(result+30));closev(0,h);
    p64(payload,1327104);assert(!call(0,PFW_SECTION_NEW,payload,8));memcpy(h,result,16);
    assert(!pwritev(0,h,1327103,(const uint8_t*)"Q",1));issue(0,h,1,PFW_NX_SECTION,ticket);assert(!receive(1,ticket,PFW_NX_SECTION,j));fstatv(1,j);uint64_t size=u64(result+8);
    assert(!preadv(1,j,1327103,1));char hash[65];hexhash(result,1,hash);fprintf(f,"SECTION %" PRIu64 " %s\n",size,hash);closev(0,h);closev(1,j);
    assert(!fclose(f));if(strcmp(transcript,expected)){fprintf(stderr,"transcript differs:\n%s",transcript);abort();}free(transcript);
    assert(openres(0,zeros,"/proc/self/maps",0,h)==13);
    assert(openres(0,zeros,"/etc/passwd",0,h)==2);
    assert(openres(0,zeros,"/runtime/prefix/drive_c/pf444.exe",PFW_O_RDWR,h)==30);
    assert(openres(0,zeros,"/runtime/wine-wow64/bin/wine",0x4000,h)==22);
    assert(openres(0,zeros,"/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader",0,h)==2);
    assert(openres(0,zeros,"/runtime/prefix/dosdevices/c:",PFW_O_NOFOLLOW,h)==40);
    assert(onepath(PFW_UNLINKAT,"/runtime/prefix/drive_c/pf444.exe")==30);
    openv(0,"/runtime",PFW_O_DIRECTORY,h);assert(openres(0,h,"../../etc/passwd",0,j)==13);closev(0,h);
    uint8_t payload64[65536];memset(payload64,'X',sizeof(payload64));
    openv(0,"/runtime/prefix/quota1",PFW_O_CREAT|PFW_O_RDWR,h);assert(!truncv(0,h,PFW_FILE_MAX));
    openv(0,"/runtime/prefix/quota2",PFW_O_CREAT|PFW_O_RDWR,j);assert(truncv(0,j,PFW_FILE_MAX)==28);fstatv(0,j);assert(u64(result+8)==0);
    assert(!onepath(PFW_UNLINKAT,"/runtime/prefix/quota1"));closev(0,h);assert(!onepath(PFW_UNLINKAT,"/runtime/prefix/quota2"));closev(0,j);
    openv(0,"/runtime/prefix/dirty",PFW_O_CREAT|PFW_O_RDWR,h);unsigned total=0;
    while(!writev(0,h,payload64,sizeof(payload64)))total+=sizeof(payload64);
    assert(total==PFW_DIRTY_MAX-65536); /* one 4K registry page already dirty */
    assert(!writev(0,h,payload64,65536-4096));fstatv(0,h);uint64_t old=u64(result+8);
    assert(writev(0,h,payload64,1)==28);fstatv(0,h);assert(u64(result+8)==old);
    issue(0,h,1,PFW_PREFIX,ticket);pfw_peer_close(session,peer[1]);size_t gone=0;
    size_t n=frame(0,PFW_FSTAT,h,16);assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&gone));end();
}
static void malformed(struct pfw_verified_catalogue*c){
    for(unsigned k=0;k<9;k++){start(c);size_t n=frame(0,PFW_CLOSE,zeros,16);
        if(k==0)p32(req,0);
        if(k==1)p16(req+4,2);
        if(k==2)p16(req+6,99);
        if(k==3)p64(req+8,2);
        if(k==4)p32(req+16,17);
        if(k==5)p32(req+20,1);
        if(k==6)p64(req+24,1);
        if(k==7)n--;
        if(k==8){req[48]=0;n++;p32(req+16,17);}
        size_t got=123;assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got)&&!got);
        n=frame(1,PFW_CLOSE,zeros,16);assert(!pfw_dispatch_frame(session,peer[1],req,n,resp,sizeof(resp),&got));end();
    }
    start(c);size_t n=frame(0,PFW_OPENAT,zeros,16),used=0;assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&used));end();
    start(c);assert(call(0,PFW_CLOSE,zeros,16)==9);n=frame(0,PFW_CLOSE,zeros,16);p64(req+8,1);
    assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&used));end();
}
int main(int argc,char**argv){
    assert(argc==2);size_t cn,pn,sn,kn,en;
    uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn),*exp=readfile(argv[1],"expected.txt",&en);
    assert(kn==32&&sn==64);struct pfw_verified_catalogue*c=NULL;
    sig[0]^=1;assert(!pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c)&&!c);sig[0]^=1;
    cat[0]^=1;assert(!pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c)&&!c);cat[0]^=1;
    pack[0]^=1;assert(!pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c)&&!c);pack[0]^=1;
    assert(pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
    compare_transcript(c,(char*)exp);malformed(c);pfw_catalogue_close(c);
    free(cat);free(pack);free(sig);free(key);free(exp);
    puts("PF450_NATIVE_SIGNED_CATALOGUE_PYTHON_TRANSCRIPT_TYPED_COW_WIRE_NEGATIVES_OK_NO_GUEST_EXEC");
    return 0;
}
