/* Fixed x86_64 research client/server. No libc dependency: actual PT_INTERP
 * performs dynamic relocation of libpf450caps.so, then fixed raw guest syscalls.
 * All paths/FDs are virtual capabilities behind the reviewed emulator gate. */
#include <stdint.h>
#include <stddef.h>
#ifndef PF_ROLE
#error role required
#endif
extern unsigned long pf450_add(unsigned long);
static long sc(long n,long a,long b,long c,long d,long e,long f){
    register long r10 __asm__("r10")=d,r8 __asm__("r8")=e,r9 __asm__("r9")=f;
    long r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;
}
#define P(x) ((long)(uintptr_t)(x))
#define S(n,a,b,c,d,e,f) sc(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define CHECK(x,n) do {if(!(x))die(n);}while(0)
static __attribute__((noreturn)) void die(int n){S(60,n,0,0,0,0,0);for(;;){}}
static void out(const char *s,size_t n){CHECK(S(1,1,P(s),n,0,0,0)==(long)n,91);}
static long op(long dir,const char *p,long flags){return S(257,dir,P(p),flags,0,0,0);}
static long rd(long fd,void *p,size_t n){return S(0,fd,P(p),n,0,0,0);}
static long wr(long fd,const void *p,size_t n){return S(1,fd,P(p),n,0,0,0);}
static long map(long fd,long flags,long prot){return S(9,0,4096,prot,flags,fd,0);}
struct iovec {void *base;uint64_t length;};
struct msg {void *name;uint32_t namelen;uint32_t pad;struct iovec *iov;uint64_t iovlen;void *control;uint64_t controllen;uint32_t flags;uint32_t tail;};
struct cmsg {uint64_t len;int32_t level,type;int32_t fd[4];};
static int eq(const char *a,const char*b,size_t n){for(size_t i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static void negative(void){
    char x;
    CHECK(op(-100,"/proc/self/maps",0)==-13,10);
    CHECK(op(-100,"/pf450/assets/../lib/libpf450caps.so",0)==-13,11);
    CHECK(op(-100,"/pf450/assets/data",2)==-13,12);
    CHECK(rd(99,&x,1)==-9,13);
    CHECK(S(41,2,1,0,0,0,0)==-13,14);
    CHECK(S(59,P("/unknown"),0,0,0,0,0)==-13,15);
    CHECK(S(101,0,0,0,0,0,0)==-38,16);
}
static void private_smc(void){
    long t=map(-1,0x22,3);CHECK(t>0,20);
    unsigned char *p=(unsigned char*)(uintptr_t)t;
    p[0]=0xb8;p[1]=42;p[2]=0;p[3]=0;p[4]=0;p[5]=0xc3;
    CHECK(S(10,t,4096,5,0,0,0)==0,21);
    int(*fn)(void)=(int(*)(void))(uintptr_t)t;
    CHECK(fn()==42,22);CHECK(S(10,t,4096,3,0,0,0)==0,23);
    p[1]=43;CHECK(S(10,t,4096,5,0,0,0)==0,24);CHECK(fn()==43,25);
    CHECK(S(11,t,4096,0,0,0,0)==0,26);
}
void _start(void){
    CHECK(pf450_add(5)==42,30);
    negative();private_smc();
    long r=map(11,1,3);CHECK(r>0,31);
    volatile uint64_t *shared=(volatile uint64_t*)(uintptr_t)r;
    CHECK(S(10,r,4096,5,0,0,0)==-13,32);
    char marker[8]="CAPS450";
    struct iovec iov={marker,8};struct cmsg c={32,1,1,{0,0,0,0}};
    struct msg m={0,0,0,&iov,1,&c,sizeof(c),0,0};
    char data[8]={0};uint64_t st[18];
    if(PF_ROLE==1){
        long directory=op(-100,"/pf450/assets",0x10000);CHECK(directory>=100,33);
        unsigned char dent[32]={0};CHECK(S(217,directory,P(dent),32,0,0,0)==24&&dent[18]==8&&eq((char*)dent+19,"data",5),47);
        CHECK(S(217,directory,P(dent),32,0,0,0)==0,48);
        long file=op(directory,"data",0);CHECK(file>=100&&file!=directory,34);
        CHECK(S(5,file,P(st),0,0,0,0)==0&&st[6]==8,35);
        CHECK(rd(file,data,2)==2&&eq(data,"AB",2),36);
        long duplicate=S(32,file,0,0,0,0,0);CHECK(duplicate>=100&&duplicate!=file,37);
        CHECK(rd(duplicate,data,1)==1&&data[0]=='C',38);
        CHECK(S(3,duplicate,0,0,0,0,0)==0,39);
        c.fd[0]=(int)file;c.fd[1]=(int)directory;c.fd[2]=12;c.fd[3]=14;
        shared[0]=0x12345678ULL;
        /* Real pipes/socketpair plus virtual file/dir handles. */
        c.fd[2]=99;CHECK(S(46,10,P(&m),0,0,0,0)==-13,49);c.fd[2]=12;
        CHECK(S(46,10,P(&m),0,0,0,0)==8,40);
        CHECK(wr(13,"P",1)==1,41);CHECK(wr(15,"U",1)==1,42);
        CHECK(rd(10,data,1)==1&&data[0]=='s',43);
        CHECK(shared[0]==0x12345679ULL,44);
        CHECK(rd(file,data,1)==1&&data[0]=='G',45); /* shared description offset */
        CHECK(S(3,file,0,0,0,0,0)==0&&S(3,directory,0,0,0,0,0)==0,46);
        out("PF450_DYNAMIC_CLIENT_CAPS_READY\n",32);
    }else{
        marker[0]=0;
        CHECK(S(47,10,P(&m),0,0,0,0)==8&&eq(marker,"CAPS450",8),50);
        CHECK(c.len==32&&c.level==1&&c.type==1,51);
        long file=c.fd[0],directory=c.fd[1];CHECK(file>=100&&directory>=100&&c.fd[2]==16&&c.fd[3]==17,52);
        CHECK(rd(file,data,3)==3&&eq(data,"DEF",3),53);
        long second=op(directory,"data",0);CHECK(second>=100&&second!=file,54);
        CHECK(rd(second,data,2)==2&&eq(data,"AB",2),55);
        CHECK(S(3,second,0,0,0,0,0)==0,56);
        CHECK(rd(16,data,1)==1&&data[0]=='P',57);CHECK(rd(17,data,1)==1&&data[0]=='U',58);
        CHECK(shared[0]==0x12345678ULL,59);shared[0]++;
        CHECK(wr(10,"s",1)==1,60);
        CHECK(S(3,file,0,0,0,0,0)==0&&S(3,directory,0,0,0,0,0)==0,61);
        out("PF450_DYNAMIC_SERVER_CAPS_READY\n",32);
    }
    CHECK(rd(0,data,1)==1,70);
    if(data[0]=='n'){
        volatile unsigned char *p=(volatile unsigned char*)(uintptr_t)r;
        p[0]=0xb8;p[1]=42;p[2]=0;p[3]=0;p[4]=0;p[5]=0xc3;
        ((int(*)(void))(uintptr_t)r)();out("PF450_DYNAMIC_NX_UNEXPECTED\\n",28);die(72);
    }
    CHECK(data[0]=='y',70);
    CHECK(S(11,r,4096,0,0,0,0)==0,71);die(0);
}
