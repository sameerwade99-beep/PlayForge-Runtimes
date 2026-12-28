#define _GNU_SOURCE
#include "pfw_native_catalogue.h"
#include "pfw_wire_v3.h"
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
    assert(pfw_session_create_v3(c,&session));for(unsigned i=0;i<2;i++){peer[i]=pfw_test_peer(session,i);assert(peer[i]);sequence[i]=1;}
}
static void end(void){pfw_session_close(session);session=NULL;}
static size_t frame(unsigned role,unsigned op,const uint8_t*data,size_t n){
    assert(n<=FRAME-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V3);p16(req+6,(uint16_t)op);
    p64(req+8,sequence[role]);p32(req+16,(uint32_t)n);if(n)memcpy(req+32,data,n);return n+32;
}
static unsigned call(unsigned role,unsigned op,const uint8_t*b,size_t n){
    size_t got=0,wire=frame(role,op,b,n);
    assert(pfw_dispatch_frame(session,peer[role],req,wire,resp,sizeof(resp),&got));
    assert(got>=40&&got<=FRAME&&u32(resp)==PFW_FRAME_MAGIC&&u16(resp+4)==PFW_PROTOCOL_V3&&u16(resp+6)==op&&u64(resp+8)==sequence[role]++&&u32(resp+16)==got-32);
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
static unsigned mask(unsigned role,unsigned value){p32(payload,value);assert(!call(role,PFW_V3_UMASK,payload,4)&&result_size==4);return u32(result);}
static unsigned openmode(unsigned role,const char*p,unsigned flags,unsigned mode,uint8_t h[16]){
 memcpy(payload,zeros,16);p32(payload+16,flags);p32(payload+20,mode);unsigned e=call(role,PFW_V3_OPEN_MODE,payload,pathput(24,p));if(!e){assert(result_size==16);memcpy(h,result,16);}return e;
}
static unsigned modepath(unsigned role,unsigned op,const char*p,unsigned mode){memcpy(payload,zeros,16);p32(payload+16,mode);return call(role,op,payload,pathput(20,p));}
static unsigned acc(unsigned role,const char*p,unsigned mode,unsigned flags){memcpy(payload,zeros,16);p32(payload+16,mode);p32(payload+20,flags);return call(role,PFW_V3_ACCESS,payload,pathput(24,p));}
static void statfd(unsigned role,const uint8_t*h){assert(!call(role,PFW_V3_FSTAT_X86,h,16)&&result_size==144);}
static unsigned statp(unsigned role,const char*p,unsigned follow){memcpy(payload,zeros,16);payload[16]=(uint8_t)follow;unsigned e=call(role,PFW_V3_STATAT_X86,payload,pathput(17,p));if(!e)assert(result_size==144);return e;}
static unsigned modeof(void){return u32(result+24)&0777;}
static void statfs(unsigned role,const uint8_t*h){assert(!call(role,PFW_V3_FSTATFS,h,16)&&result_size==120);assert(u64(result)==PFW_V3_FS_TYPE&&u64(result+8)==4096&&u64(result+64)==255);}
static unsigned xa(unsigned role,const char*p,const char*attr,unsigned count){memcpy(payload,zeros,16);p32(payload+16,count);size_t at=pathput(20,p);return call(role,PFW_V3_GETXATTR,payload,pathput(at,attr));}
static unsigned xfd(unsigned role,const uint8_t*h,const char*attr,unsigned count){memcpy(payload,h,16);p32(payload+16,count);return call(role,PFW_V3_FGETXATTR,payload,pathput(20,attr));}
static unsigned linkp(unsigned role,const char*p){memcpy(payload,zeros,16);return call(role,PFW_READLINKAT,payload,pathput(16,p));}
static void exact_vectors(struct pfw_verified_catalogue*c,const char*expected){
 const char*paths[]={"/","/runtime","/runtime/prefix","/runtime/prefix/drive_c/pf444.exe","/runtime/wine-wow64/bin/wine","/etc/hosts"};
 start(c);char*txt=NULL;size_t len=0;FILE*f=open_memstream(&txt,&len);assert(f);
 for(unsigned i=0;i<sizeof(paths)/sizeof(paths[0]);i++){uint8_t h[16];char a[65],b[65];openv(0,paths[i],0,h);
 statfd(0,h);hexhash(result,result_size,a);statfs(0,h);hexhash(result,result_size,b);fprintf(f,"%s %s %s\n",paths[i],a,b);closev(0,h);}
 assert(!fclose(f));if(strcmp(txt,expected)){fprintf(stderr,"metadata vector mismatch:\n%s",txt);abort();}free(txt);end();
 puts("PF450_V3_STAT144_STATFS120_6_EXACT_PYTHON_CATALOGUE_VECTORS_OK");
}
static void mode_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t h[16],j[16];const char*p="/runtime/prefix/pf450-v3-new",*q="/runtime/prefix/pf450-v3-renamed";
 assert(mask(0,0777)==022&&mask(1,022)==022&&mask(0,0777)==0777);
 assert(!openmode(0,p,PFW_O_CREAT|PFW_O_EXCL|PFW_O_RDWR,0666,h));statfd(0,h);assert(modeof()==0);uint64_t ino=u64(result+8);
 assert(!writev(0,h,(const uint8_t*)"X",1));seekv(0,h,0);assert(!readv(0,h,1)&&result[0]=='X');
 assert(acc(0,p,0,0)==0&&acc(0,p,4,0)==13&&acc(0,p,4,0x200)==13);
 assert(openres(0,zeros,p,0,j)==13&&openres(0,zeros,p,PFW_O_RDWR,j)==13);
 assert(xfd(0,h,"user.DOSATTRIB",64)==13&&xfd(1,h,"user.DOSATTRIB",64)==9);
 statfd(0,h);uint64_t mt=u64(result+96),ct=u64(result+112);assert(mt==1&&ct==1&&u64(result+80)==1);
 assert(!modepath(0,PFW_V3_CHMOD_MODE,p,0600));statfd(0,h);assert(modeof()==0600&&u64(result+8)==ino&&u64(result+96)==mt&&u64(result+112)==ct+1);
 assert(!acc(0,p,4,0x200)&&!openres(1,zeros,p,0,j));closev(1,j);
 assert(!renamev(p,q));assert(statp(0,p,1)==2);assert(!statp(0,q,1)&&modeof()==0600&&u64(result+8)==ino);
 assert(!truncv(0,h,0));statfd(0,h);assert(u64(result+48)==0&&modeof()==0600);
 assert(!onepath(PFW_UNLINKAT,q));statfd(0,h);assert(u64(result+16)==0);closev(0,h);assert(statp(0,q,1)==2);
 assert(!modepath(0,PFW_V3_MKDIR_MODE,"/runtime/prefix/pf450-v3-zdir",0777));
 assert(!statp(0,"/runtime/prefix/pf450-v3-zdir",1)&&modeof()==0);
 assert(openmode(0,"/runtime/prefix/pf450-v3-zdir/child",PFW_O_CREAT|PFW_O_RDWR,0600,h)==13);
 assert(modepath(0,PFW_V3_MKDIR_MODE,"/runtime/prefix/pf450-v3-zdir/child-dir",0700)==13);
 assert(openres(0,zeros,"/runtime/prefix/pf450-v3-zdir",PFW_O_DIRECTORY,h)==13);
 memcpy(payload,zeros,16);assert(call(0,PFW_V2_CWD_SET_PATH,payload,pathput(16,"/runtime/prefix/pf450-v3-zdir"))==13);
 assert(!modepath(1,PFW_V3_MKDIR_MODE,"/runtime/prefix/pf450-v3-d",0777));
 assert(!statp(0,"/runtime/prefix/pf450-v3-d",1)&&modeof()==0755);
 assert(mask(0,022)==0777);
 assert(!openmode(0,"/runtime/prefix/pf450-v3-d/f",PFW_O_CREAT|PFW_O_RDWR|PFW_O_EXCL,0666,h));
 statfd(0,h);assert(modeof()==0644);closev(0,h);
 assert(!statp(0,"/runtime/prefix/pf450-v3-d",1));uint64_t parent_mt=u64(result+96),parent_ct=u64(result+112);
 assert(openmode(0,"/runtime/prefix/pf450-v3-d/f",PFW_O_CREAT|PFW_O_RDWR|PFW_O_EXCL,0666,h)==17);
 assert(!statp(0,"/runtime/prefix/pf450-v3-d",1)&&u64(result+96)==parent_mt&&u64(result+112)==parent_ct);
 assert(!openmode(0,"/runtime/prefix/pf450-v3-d/f",PFW_O_CREAT|PFW_O_WRONLY|PFW_O_TRUNC,0600,h));statfd(0,h);assert(modeof()==0644);closev(0,h);
 assert(!modepath(0,PFW_V3_CHMOD_MODE,"/runtime/prefix/pf450-v3-d/f",0600));
 assert(modepath(0,PFW_V3_CHMOD_MODE,"/runtime/prefix/pf450-v3-d/f",0700)==22);
 assert(!statp(0,"/runtime/prefix/pf450-v3-d/f",1)&&modeof()==0600);
 assert(openmode(0,"/runtime/prefix/evil",PFW_O_CREAT|PFW_O_RDWR,0777,h)==22);
 assert(openmode(0,"/runtime/prefix/evil",PFW_O_CREAT|PFW_O_RDWR,04755,h)==22);
 assert(modepath(0,PFW_V3_MKDIR_MODE,"/runtime/prefix/evil",04777)==22);
 assert(openres(0,zeros,"/runtime/prefix/evil",PFW_O_CREAT|PFW_O_RDWR,h)==22);
 assert(onepath(PFW_MKDIRAT,"/runtime/prefix/evil")==22);
 assert(openmode(0,"/etc/evil",PFW_O_CREAT|PFW_O_RDWR,0600,h)==30);
 assert(openres(0,zeros,"/runtime/prefix/drive_c/pf444.exe",PFW_O_RDWR,h)==30);
 assert(modepath(0,PFW_V3_CHMOD_MODE,"/runtime/prefix/drive_c/pf444.exe",0600)==30);
 assert(renamev("/runtime/prefix/drive_c/pf444.exe","/runtime/prefix/evil")==30);
 assert(onepath(PFW_UNLINKAT,"/runtime/prefix/drive_c/pf444.exe")==30);
 assert(modepath(0,PFW_V3_CHMOD_MODE,"/runtime/prefix/system.reg",0600)==30);
 assert(acc(0,"/etc/absent",4,0)==2&&acc(0,"/dev/absent",0,0)==13&&acc(0,"/etc/hosts",2,0)==22&&acc(0,"/etc/hosts",4,0x800)==22);
 p32(payload,01000);assert(call(0,PFW_V3_UMASK,payload,4)==22);
 char longpath[300];strcpy(longpath,"/runtime/prefix/");memset(longpath+16,'a',256);longpath[272]=0;
 assert(openmode(0,longpath,PFW_O_CREAT|PFW_O_RDWR,0600,h)==36);
 assert(openmode(0,"/runtime/prefix/../../../etc/evil",PFW_O_CREAT|PFW_O_RDWR,0600,h)==13);
 end();puts("PF450_V3_UMASK_ROLE_MODE0000_ATOMIC_CREATE_CHMOD_ACCESS_IMMUTABLE_COMPONENT_NEGATIVES_OK");
}
static void space_tests(struct pfw_verified_catalogue*c){
 start(c);uint8_t root[16],h[16],j[16],b[4096];memset(b,'J',sizeof(b));const char*p="/runtime/prefix/pf450-v3-space";
 openv(0,"/runtime/prefix",PFW_O_DIRECTORY,root);statfs(0,root);uint64_t free=u64(result+24),nodes=u64(result+48);
 assert(!openmode(0,p,PFW_O_CREAT|PFW_O_RDWR,0600,h));statfs(0,root);assert(u64(result+48)==nodes-1);
 assert(!writev(0,h,b,sizeof(b)));statfs(0,root);assert(u64(result+24)==free-1);
 statfd(0,h);assert(u64(result+48)==4096&&u64(result+64)==8);
 assert(!truncv(0,h,0));statfs(0,root);assert(u64(result+24)==free);
 assert(!truncv(0,h,PFW_FILE_MAX));statfd(0,h);assert(u64(result+48)==PFW_FILE_MAX&&u64(result+64)==PFW_FILE_MAX/512);
 assert(!openmode(0,"/runtime/prefix/pf450-v3-quota",PFW_O_CREAT|PFW_O_RDWR,0600,j));
 assert(truncv(0,j,PFW_FILE_MAX)==28);statfd(0,j);assert(u64(result+48)==0);
 assert(!onepath(PFW_UNLINKAT,"/runtime/prefix/pf450-v3-quota"));closev(0,j);
 assert(!renamev(p,"/runtime/prefix/pf450-v3-space2"));
 assert(!onepath(PFW_UNLINKAT,"/runtime/prefix/pf450-v3-space2"));statfd(0,h);assert(!u64(result+16)&&u64(result+48)==PFW_FILE_MAX);
 closev(0,h);statfs(0,root);assert(u64(result+24)==free&&u64(result+48)==nodes);closev(0,root);
 end();puts("PF450_V3_STATFS_CONSERVATIVE_BLOCK_NODE_QUOTA_WRITE_TRUNCATE_RENAME_RECLAIM_OK");
}
static void link_attr(struct pfw_verified_catalogue*c){
 start(c);uint8_t h[16];const char*w="/runtime/wine-wow64/bin/wine",*s="/runtime/wine-wow64/bin/wineserver";
 assert(!linkp(0,"/proc/self/exe")&&result_size==strlen(w)&&!memcmp(result,w,result_size));
 assert(!linkp(1,"/proc/self/exe")&&result_size==strlen(s)&&!memcmp(result,s,result_size));
 assert(linkp(0,"/proc/self/fd/3")==13&&linkp(0,"/proc/1/exe")==13);
 assert(!linkp(0,"/runtime/prefix/dosdevices/c:")&&result_size==10&&!memcmp(result,"../drive_c",10));
 assert(linkp(0,"/etc/hosts")==22);
 assert(!statp(0,"/runtime/prefix/dosdevices/c:",0)&&(u32(result+24)&0170000)==0120000);
 assert(!statp(0,"/runtime/prefix/dosdevices/c:",1)&&(u32(result+24)&0170000)==0040000);
 assert(xa(0,"/etc/hosts","user.DOSATTRIB",64)==61&&xa(0,"/etc/hosts","user.DOSATTRIB",0)==61);
 assert(xa(0,"/etc/hosts","user.WINEREPARSE",16384)==95&&xa(0,"/etc/hosts","security.capability",64)==95);
 assert(xa(0,"/etc/hosts","user.DOSATTRIB",PFW_IO_MAX+1)==22);
 assert(xa(0,"/etc/absent","user.DOSATTRIB",64)==2&&xa(0,"/proc/self/exe","user.DOSATTRIB",64)==13);
 openv(0,"/etc/hosts",0,h);assert(xfd(0,h,"user.DOSATTRIB",64)==61&&xfd(1,h,"user.DOSATTRIB",64)==9);
 assert(call(1,PFW_V3_FSTATFS,h,16)==9&&call(1,PFW_V3_FSTAT_X86,h,16)==9);closev(0,h);
 end();puts("PF450_V3_FIXED_ROLE_EXE_SYMLINK_EXACT_DOSATTRIB_ENODATA_FOREIGN_NEGATIVES_OK");
}
int main(int argc,char**argv){
 assert(argc==3);size_t cn,pn,sn,kn,en;uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*key=readfile(argv[1],"catalogue.pub",&kn);
 uint8_t*exp=readfile(argv[2],"expected-v3.txt",&en);struct pfw_verified_catalogue*c=NULL;assert(kn==32&&sn==64&&pfw_catalogue_verify(cat,cn,sig,sn,key,pack,pn,&c));
 exact_vectors(c,(char*)exp);mode_tests(c);space_tests(c);link_attr(c);
 start(c);size_t n=frame(0,PFW_CLOSE,zeros,16),got=99;p16(req+4,PFW_PROTOCOL_V2);assert(!pfw_dispatch_frame(session,peer[0],req,n,resp,sizeof(resp),&got)&&!got);end();
 pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(key);free(exp);
 puts("PF450_NATIVE_V3_VIRTUAL_METADATA_EXACT_HOST_ONLY_OK_NO_GUEST_EXEC");
 return 0;
}
