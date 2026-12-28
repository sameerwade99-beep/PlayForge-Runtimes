#define _GNU_SOURCE
/* Actual host-only fixed trusted process harness. No emulator/guest execution.
 * Workers exec this fixed test executable in fixed roles; the broker alone
 * holds the signed catalogue and full immutable pack. */
#include "pfw_native_catalogue.h"
#include "pfw_host_transport.h"
#include "pfw_v5_client_wire.h"
#include "pfw_virtual_fdtable.h"
#include <assert.h>
#include <openssl/evp.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define FMAX PFW_FRAME_MAX
#define CHAN 3
#define COORD 4
#define ACK 5
#define GATE 6
#define EXTRA 7
enum test_case{POSITIVE=0,MALFORMED,TRUNCATED,OVERSIZE,REPLAY,ANC_FD,ANC_MANY,FOREIGN,PEER_LOSS,CANCEL,TIMEOUT,PENDING_LOSS,VERSION_MISMATCH};
static const char*case_names[]={"positive","malformed","truncated","oversize","replay","ancillary","ancillary_truncated","foreign_credentials","peer_loss","cancel","timeout","pending_peer_loss","version_mismatch"};
static uint8_t req[FMAX+1],resp[FMAX],payload[FMAX],zeros[16];
static uint64_t seq=1;
static size_t output_size;
static uint8_t*result;
static struct pfw_kernel_peer broker;
static uint16_t u16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static uint32_t u32(const uint8_t*p){return u16(p)|(uint32_t)u16(p+2)<<16;}
static uint64_t u64(const uint8_t*p){return u32(p)|(uint64_t)u32(p+4)<<32;}
static void p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void p32(uint8_t*p,uint32_t v){p16(p,(uint16_t)v);p16(p+2,(uint16_t)(v>>16));}
static void p64(uint8_t*p,uint64_t v){p32(p,(uint32_t)v);p32(p+4,(uint32_t)(v>>32));}
static size_t makeframe(unsigned op,const uint8_t*b,size_t n){
    assert(n<=FMAX-32);memset(req,0,32);p32(req,PFW_FRAME_MAGIC);p16(req+4,PFW_PROTOCOL_V5);p16(req+6,(uint16_t)op);p64(req+8,seq);p32(req+16,(uint32_t)n);
    if(n)memcpy(req+32,b,n);return n+32;
}
static bool transfer_all(int fd,void *buf,size_t n,bool write_mode){
    size_t at=0;while(at<n){
        struct pollfd p={fd,write_mode?POLLOUT:POLLIN,0};if(poll(&p,1,5000)<=0)return false;
        ssize_t z=write_mode?write(fd,(uint8_t*)buf+at,n-at):read(fd,(uint8_t*)buf+at,n-at);
        if(z<0&&errno==EINTR)continue;if(z<=0)return false;at+=(size_t)z;
    }return true;
}
static unsigned call(unsigned op,const uint8_t*b,size_t n){
    size_t length=makeframe(op,b,n);assert(pfw_send_packet(CHAN,req,length));
    struct pollfd p={CHAN,POLLIN,0};assert(poll(&p,1,5000)>0);
    size_t got=0;unsigned fds=0,closed=0;
    assert(pfw_receive_packet(CHAN,&broker,resp,sizeof(resp),&got,&fds,&closed)==PFW_TRANSPORT_OK&&!fds&&!closed);
    const uint8_t*decoded=NULL;uint32_t e=0;
    assert(pfc_response_v5(resp,got,(uint16_t)op,seq,b,n,&e,&decoded,&output_size));seq++;result=(uint8_t*)decoded;return e;
}
static size_t pathput(size_t at,const char*p){size_t n=strlen(p);assert(n<=PFW_PATH_MAX);p16(payload+at,(uint16_t)n);memcpy(payload+at+2,p,n);return at+2+n;}
static void openc(const char*p,unsigned f,uint8_t h[16]){memcpy(payload,zeros,16);p32(payload+16,f);assert(!call(PFW_OPENAT,payload,pathput(20,p))&&output_size==16);memcpy(h,result,16);}
static void closec(const uint8_t*h){assert(!call(PFW_CLOSE,h,16)&&!output_size);}
static void prec(const uint8_t*h,uint64_t off,unsigned n){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,n);assert(!call(PFW_PREAD,payload,28)&&output_size==n);}
static void readc(const uint8_t*h,unsigned n){memcpy(payload,h,16);p32(payload+16,n);assert(!call(PFW_READ,payload,20)&&output_size==n);}
static void pwrc(const uint8_t*h,uint64_t off,const char*b,unsigned n){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,n);memcpy(payload+28,b,n);assert(!call(PFW_PWRITE,payload,28+n)&&u32(result)==n);}
static void writec(const uint8_t*h,const char*b,unsigned n){memcpy(payload,h,16);p32(payload+16,n);memcpy(payload+20,b,n);assert(!call(PFW_WRITE,payload,20+n)&&u32(result)==n);}
static void seekc(const uint8_t*h,uint64_t off){memcpy(payload,h,16);p64(payload+16,off);p32(payload+24,0);assert(!call(PFW_LSEEK,payload,28)&&u64(result)==off);}
static void issuec(const uint8_t*h,unsigned dest,unsigned kind,uint8_t t[32]){memcpy(payload,h,16);p16(payload+16,dest);p16(payload+18,kind);assert(!call(PFW_TRANSFER_ISSUE,payload,20)&&output_size==32);memcpy(t,result,32);}
static void receivec(const uint8_t*t,unsigned kind,uint8_t h[16]){memcpy(payload,t,32);p16(payload+32,kind);payload[34]=0;assert(!call(PFW_TRANSFER_RECEIVE,payload,35)&&output_size==16);memcpy(h,result,16);}
static void openmode(const char*p,unsigned flags,unsigned mode,uint8_t h[16]){memcpy(payload,zeros,16);p32(payload+16,flags);p32(payload+20,mode);assert(!call(PFW_V3_OPEN_MODE,payload,pathput(24,p))&&output_size==16);memcpy(h,result,16);}
static unsigned accessc(const char*p,unsigned mode,unsigned flags){memcpy(payload,zeros,16);p32(payload+16,mode);p32(payload+20,flags);return call(PFW_V3_ACCESS,payload,pathput(24,p));}
static unsigned xattrc(const char*p,const char*attr,unsigned count){memcpy(payload,zeros,16);p32(payload+16,count);size_t at=pathput(20,p);return call(PFW_V3_GETXATTR,payload,pathput(at,attr));}
static void linkc(const char*p){memcpy(payload,zeros,16);assert(!call(PFW_READLINKAT,payload,pathput(16,"/proc/self/exe"))&&output_size==strlen(p)&&!memcmp(result,p,output_size));}
static void mkc(const char*p){memcpy(payload,zeros,16);p32(payload+16,0700);assert(!call(PFW_V3_MKDIR_MODE,payload,pathput(20,p)));}
static void cwdc(void){memcpy(payload,zeros,16);assert(!call(PFW_V2_CWD_SET_PATH,payload,pathput(16,"/runtime/prefix/.wineserver/server-50465732-1e")));}
static void newc(uint8_t h[16]){p32(payload,0);assert(!call(PFW_V5_SOCKET_NEW,payload,4)&&output_size==16);memcpy(h,result,16);}
static unsigned ctlc(unsigned op,const uint8_t*h,unsigned val){memcpy(payload,h,16);p32(payload+16,val);return call(op,payload,20);}
static void sendrc(const uint8_t*s,const uint8_t*h,const char*p,unsigned n){memcpy(payload,s,16);memcpy(payload+16,h,16);p32(payload+32,n);memcpy(payload+36,p,n);assert(!call(PFW_V5_SEND_RIGHT,payload,36+n)&&u32(result)==n);}
static unsigned recvc(const uint8_t*h,unsigned count,unsigned cap,unsigned flags,uint8_t tx[16]){memcpy(payload,h,16);p32(payload+16,count);p32(payload+20,cap);p32(payload+24,flags);unsigned e=call(PFW_V5_RECV_PREPARE,payload,28);if(!e)memcpy(tx,result,16);return e;}
static void commitc(const uint8_t*t,uint8_t h[16]){assert(!call(PFW_V5_RECV_COMMIT,t,16)&&output_size==(h?16:0));if(h)memcpy(h,result,16);}
static void pairc(unsigned op,unsigned flags,uint8_t a[16],uint8_t b[16]){p32(payload,flags);assert(!call(op,payload,4)&&output_size==32);memcpy(a,result,16);memcpy(b,result+16,16);}
static unsigned chunkc(const uint8_t*t,uint32_t off,uint32_t count){memcpy(payload,t,16);p32(payload+16,off);p32(payload+20,count);return call(PFW_V4_BULK_CHUNK,payload,24);}
static unsigned prep(const uint8_t*h,uint32_t budget,uint8_t tx[16]){
 memcpy(payload,h,16);p32(payload+16,budget);unsigned e=call(PFW_V4_READ_PREPARE,payload,20);if(!e)memcpy(tx,result,16);return e;
}
static bool adapt(void*ctx,uint16_t op,const uint8_t*in,size_t n,uint8_t*out,size_t cap,size_t*used,uint32_t*err){(void)ctx;*err=call(op,in,n);if(output_size>cap)return false;memcpy(out,result,output_size);*used=output_size;return true;}
static void wait_gate(void){unsigned char b=0;assert(transfer_all(GATE,&b,1,false)&&b=='y');}
static unsigned inventory(bool worker,bool extra){
    DIR*d=opendir("/proc/self/fd");assert(d);int held=dirfd(d);struct dirent*e;unsigned count=0,mask=0;errno=0;
    while((e=readdir(d))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char*end;long n=strtol(e->d_name,&end,10);assert(!*end&&n>=0&&n<INT32_MAX);if(n==held)continue;
        if(worker){assert(n<=7);mask|=1u<<(unsigned)n;}count++;errno=0;
    }assert(!errno&&!closedir(d));
    if(worker)assert(mask==(extra?0xffu:0x7fu));
    return count;
}
static void malformed_send(enum test_case t){
    size_t n=makeframe(PFW_CLOSE,zeros,16);
    if(t==MALFORMED){n=makeframe(PFW_V5_SEND_RIGHT,zeros,16);assert(pfw_send_packet(CHAN,req,n));}
    else if(t==TRUNCATED){assert(pfw_send_packet(CHAN,req,31));}
    else if(t==OVERSIZE){memset(req,0,sizeof(req));assert(send(CHAN,req,sizeof(req),MSG_NOSIGNAL)==(ssize_t)sizeof(req));}
    else if(t==REPLAY){assert(call(PFW_CLOSE,zeros,16)==9);n=makeframe(PFW_CLOSE,zeros,16);p64(req+8,1);assert(pfw_send_packet(CHAN,req,n));}
    else if(t==ANC_FD||t==ANC_MANY){
        unsigned count=t==ANC_FD?1:16;union{struct cmsghdr align;uint8_t data[CMSG_SPACE(16*sizeof(int))];}ctl;
        memset(&ctl,0,sizeof(ctl));struct iovec i={req,n};struct msghdr m={.msg_iov=&i,.msg_iovlen=1,.msg_control=ctl.data,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
        struct cmsghdr*c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));
        for(unsigned k=0;k<count;k++){int fd=EXTRA;memcpy(CMSG_DATA(c)+k*sizeof(fd),&fd,sizeof(fd));}
        assert(sendmsg(CHAN,&m,MSG_NOSIGNAL)==(ssize_t)n);
    }
}
static int worker(unsigned role,enum test_case t){
    assert(role<2&&t<=VERSION_MISMATCH);
    bool extra=role==0&&(t==ANC_FD||t==ANC_MANY);inventory(true,extra);
    broker=(struct pfw_kernel_peer){getppid(),getuid(),getgid()};assert(broker.pid>1);
    if(t==POSITIVE){
        uint8_t l[16],a[16],h[16],j[16],tx[16],ack;
        if(role==1){
            mkc("/runtime/prefix/.wineserver");mkc("/runtime/prefix/.wineserver/server-50465732-1e");cwdc();newc(l);
            assert(!ctlc(PFW_V5_BIND,l,1));memcpy(payload,zeros,16);p32(payload+16,0600);assert(!call(PFW_V3_CHMOD_MODE,payload,pathput(20,"/runtime/prefix/.wineserver/server-50465732-1e/socket")));
            assert(!ctlc(PFW_V5_LISTEN,l,5));ack='y';assert(transfer_all(ACK,&ack,1,true));
            assert(transfer_all(COORD,&ack,1,false)&&ack=='c');assert(!call(PFW_V5_ACCEPT,l,16)&&output_size==16);memcpy(a,result,16);
            assert(!ctlc(PFW_V2_SET_STATUS,a,PFW_V2_O_NONBLOCK));
            openc("/etc/hosts",0,h);sendrc(a,h,"ABCD",4);closec(h);ack='r';assert(transfer_all(ACK,&ack,1,true));
            assert(transfer_all(COORD,&ack,1,false)&&ack=='s');
            assert(!recvc(a,8,256,0,tx)&&output_size==56&&!memcmp(result+48,"12345678",8)&&u32(result+20)==24&&u32(result+32)==20);
            commitc(tx,j);readc(j,1);assert(result[0]=='2');closec(j);
            openc("/etc/hosts",0,h);sendrc(a,h,"EFGH",4);closec(h);ack='t';assert(transfer_all(ACK,&ack,1,true));
            assert(transfer_all(COORD,&ack,1,false)&&ack=='d');closec(a);closec(l);memcpy(payload,zeros,16);assert(!call(PFW_UNLINKAT,payload,pathput(16,"/runtime/prefix/.wineserver/server-50465732-1e/socket")));
        }else{
            assert(transfer_all(ACK,&ack,1,false)&&ack=='y');cwdc();newc(a);assert(!ctlc(PFW_V5_PASSCRED,a,1));assert(!ctlc(PFW_V5_CONNECT,a,1));
            ack='c';assert(transfer_all(COORD,&ack,1,true));assert(transfer_all(ACK,&ack,1,false)&&ack=='r');
            assert(!recvc(a,4,256,PFW_V5_MSG_CMSG_CLOEXEC,tx)&&output_size==52&&!memcmp(result+48,"ABCD",4)&&u32(result+20)==56&&u32(result+36)==2002);
            assert(!call(PFW_V5_RECV_ABORT,tx,16));assert(!recvc(a,4,256,PFW_V5_MSG_CMSG_CLOEXEC,tx)&&u32(result+32)==20);
            commitc(tx,j);assert(!call(PFW_V2_GET_FD_FLAGS,j,16)&&u32(result)==1);readc(j,1);assert(result[0]=='1');closec(j);
            assert(!ctlc(PFW_V5_PASSCRED,a,0));openc("/etc/hosts",0,h);sendrc(a,h,"12345678",8);readc(h,1);assert(result[0]=='1');ack='s';assert(transfer_all(COORD,&ack,1,true));
            assert(transfer_all(ACK,&ack,1,false)&&ack=='t');assert(!recvc(a,4,0,0,tx)&&output_size==52&&!memcmp(result+48,"EFGH",4)&&u32(result+24)==8&&!u32(result+32));commitc(tx,NULL);
            memcpy(payload,h,16);p32(payload+16,16384);assert(call(PFW_V3_FGETXATTR,payload,pathput(20,"user.WINEREPARSE"))==61);
            closec(h);closec(a);ack='d';assert(transfer_all(COORD,&ack,1,true));
        }wait_gate();return 0;
    }
    if(t==PENDING_LOSS){
        if(role==0){uint8_t a[16],b[16],h[16],ticket[32];pairc(PFW_V4_STREAM_PAIR,0,a,b);issuec(b,1,PFW_VSTREAM_ENDPOINT,ticket);closec(b);openc("/etc/hosts",0,h);
            assert(transfer_all(COORD,ticket,32,true));unsigned char ack=0;assert(transfer_all(ACK,&ack,1,false)&&ack=='c');sendrc(a,h,"12345678",8);ack='r';assert(transfer_all(COORD,&ack,1,true));}
        else{uint8_t b[16],ticket[32],tx[16];assert(transfer_all(COORD,ticket,32,false));receivec(ticket,PFW_VSTREAM_ENDPOINT,b);unsigned char ack='c';assert(transfer_all(ACK,&ack,1,true));assert(transfer_all(COORD,&ack,1,false)&&ack=='r');assert(!recvc(b,8,256,0,tx)&&u32(result+32)==20);return 0;}
        wait_gate();return 0;
    }
    if(t==VERSION_MISMATCH&&role==0){size_t n=makeframe(PFW_CLOSE,zeros,16);p16(req+4,PFW_PROTOCOL_V4);assert(pfw_send_packet(CHAN,req,n));}
    if(t==PEER_LOSS&&role==0)return 0;
    if(role==0&&t>=MALFORMED&&t<=ANC_MANY)malformed_send(t);
    wait_gate();return 0; /* negative cases owner kills exact fixed child */
}
/* All following operations belong to trusted fixed host test harness, never
 * exposed via wire or invoked on guest instructions. Exec self clears parent
 * catalogue/pack VM, children receive only verified fixed descriptor list. */
static uint8_t*readfile(const char*root,const char*name,size_t*n){
    char path[1024];assert(snprintf(path,sizeof(path),"%s/%s",root,name)<(int)sizeof(path));
    FILE*f=fopen(path,"rb");assert(f&&!fseek(f,0,SEEK_END));long z=ftell(f);assert(z>=0&&!fseek(f,0,SEEK_SET));*n=(size_t)z;
    uint8_t*b=malloc(*n+1);assert(b&&fread(b,1,*n,f)==*n&&!fclose(f));b[*n]=0;return b;
}
extern char **environ;
static pid_t spawn_worker(const char*self,unsigned role,enum test_case t,const int*fd,unsigned count){
    posix_spawn_file_actions_t a;assert(!posix_spawn_file_actions_init(&a));int held[5];assert(count>=4&&count<=5);
    for(unsigned i=0;i<count;i++){held[i]=fcntl(fd[i],F_DUPFD_CLOEXEC,32);assert(held[i]>=32&&!posix_spawn_file_actions_adddup2(&a,held[i],3+(int)i));}
    char r[16],case_id[16];snprintf(r,sizeof(r),"%u",role);snprintf(case_id,sizeof(case_id),"%u",(unsigned)t);
    char *args[]={(char*)self,(char*)"--fixed-worker",r,case_id,NULL},*env[]={(char*)"LC_ALL=C",NULL};
    pid_t pid=-1;assert(!posix_spawn(&pid,self,&a,NULL,args,env)&&pid>0);
    assert(!posix_spawn_file_actions_destroy(&a));for(unsigned i=0;i<count;i++)assert(!close(held[i]));return pid;
}
static int reap(pid_t p,int pidfd,bool kill_it){
    if(kill_it){int e=(int)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0);assert(e==0||(e<0&&errno==ESRCH));}
    struct pollfd q={pidfd,POLLIN,0};assert(poll(&q,1,5000)>0);
    int st=-1;assert(waitpid(p,&st,0)==p&&!close(pidfd));return st;
}
static void run_case(const char*self,struct pfw_verified_catalogue*cat,enum test_case t,enum pfw_transport_code expected){
    unsigned before=inventory(false,false);
    struct pfw_session*s=NULL;assert(pfw_session_create_v5(cat,&s));
    int channels[2][2],tp[2],ap[2],gp[2],cp[2],ep[2];
    for(unsigned i=0;i<2;i++){assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channels[i]));assert(pfw_enable_credentials(channels[i][0])&&pfw_enable_credentials(channels[i][1]));}
    assert(!pipe2(tp,O_CLOEXEC)&&!pipe2(ap,O_CLOEXEC)&&!pipe2(gp,O_CLOEXEC)&&!pipe2(cp,O_CLOEXEC)&&!pipe2(ep,O_CLOEXEC));
    pid_t p[2];int pidfd[2];struct pfw_channel ch[2];
    for(unsigned i=0;i<2;i++)assert(pfw_prepare_channel(channels[i][0],&ch[i]));
    for(unsigned i=0;i<2;i++){
        int fd[]={channels[i][1],tp[i?0:1],ap[i?1:0],gp[0],ep[0]};
        unsigned count=i==0&&(t==ANC_FD||t==ANC_MANY)?5:4;
        p[i]=spawn_worker(self,i,t,fd,count);pidfd[i]=(int)syscall(SYS_pidfd_open,p[i],0);assert(pidfd[i]>=0);
        ch[i].expected=(struct pfw_kernel_peer){p[i],getuid(),getgid()};ch[i].peer=pfw_test_peer(s,i);assert(ch[i].peer);
    }
    if(t==FOREIGN){seq=1;size_t n=makeframe(PFW_CLOSE,zeros,16);assert(pfw_send_packet(channels[0][1],req,n));}
    for(unsigned i=0;i<2;i++){assert(!close(channels[i][1])&&!close(tp[i])&&!close(ap[i])&&!close(ep[i]));}
    assert(!close(gp[0]));
    if(t==CANCEL){assert(write(cp[1],"c",1)==1);}
    struct pfw_transport_result r=pfw_serve_fixed(s,ch,cp[0],t==POSITIVE?20:8,t==POSITIVE?22:4,t==TIMEOUT?100:5000);
    bool matches=r.code==expected;
    if(!matches){fprintf(stderr,"transport mismatch case=%s expected=%u actual=%u role=%u creds=%u,%u requests=%u,%u fds=%u/%u\n",case_names[t],expected,r.code,r.role,r.credentials[0],r.credentials[1],r.requests[0],r.requests[1],r.unexpected_fds,r.closed_fds);}
    if(matches&&t==POSITIVE){assert(r.requests[0]==20&&r.requests[1]==22&&r.credentials[0]==20&&r.credentials[1]==22&&r.unexpected_fds==0);assert(write(gp[1],"yy",2)==2);}
    if(matches&&t==REPLAY)assert(r.requests[0]==1&&r.credentials[0]==2);
    if(matches&&t==ANC_FD)assert(r.unexpected_fds==1&&r.closed_fds==1);
    if(matches&&t==ANC_MANY)assert(r.unexpected_fds>0&&r.unexpected_fds==r.closed_fds);
    if(matches&&t==PENDING_LOSS){assert(r.requests[0]==5&&r.credentials[0]==5&&r.requests[1]==2&&r.credentials[1]==2);size_t got=99;seq=6;size_t n=makeframe(PFW_CLOSE,zeros,16);assert(!pfw_dispatch_frame(s,ch[0].peer,req,n,resp,sizeof(resp),&got)&&!got);}
    if(matches&&t==FOREIGN)assert(r.credentials[0]==0&&r.requests[0]==0);
    assert(!close(cp[0])&&!close(cp[1]));
    for(unsigned i=0;i<2;i++){int st=reap(p[i],pidfd[i],t!=POSITIVE||!matches);if(t==POSITIVE&&matches)assert(WIFEXITED(st)&&WEXITSTATUS(st)==0);else assert((WIFSIGNALED(st)&&WTERMSIG(st)==SIGKILL)||((t==PEER_LOSS&&i==0||t==PENDING_LOSS&&i==1)&&WIFEXITED(st)&&WEXITSTATUS(st)==0));assert(!close(channels[i][0]));}
    assert(!close(gp[1]));pfw_session_close(s);
    if(t==PENDING_LOSS&&matches){
        assert(pfw_session_create_v5(cat,&s));seq=1;uint8_t flags[4],readh[16];p32(flags,PFW_V2_O_NONBLOCK);
        size_t n=makeframe(PFW_V4_PIPE_NEW,flags,4),got=0,z=0;uint32_t e=0;const uint8_t*out=NULL;
        assert(pfw_dispatch_frame(s,pfw_test_peer(s,0),req,n,resp,sizeof(resp),&got)&&pfc_response_v5(resp,got,PFW_V4_PIPE_NEW,1,flags,4,&e,&out,&z)&&!e&&z==32);memcpy(readh,out,16);
        seq=2;memcpy(payload,readh,16);p32(payload+16,1);n=makeframe(PFW_V4_READ_PREPARE,payload,20);
        assert(pfw_dispatch_frame(s,pfw_test_peer(s,0),req,n,resp,sizeof(resp),&got)&&pfc_response_v5(resp,got,PFW_V4_READ_PREPARE,2,payload,20,&e,&out,&z)&&e==11&&!z);pfw_session_close(s);
    }
    assert(inventory(false,false)==before);
    printf("PF450_NATIVE_V5_TRANSPORT %s code=%u authenticated=%u,%u requests=%u,%u unsolicited=%u closed=%u peer_pidfd_reaped=2 exact_fd_count_restored=1\n",case_names[t],r.code,r.credentials[0],r.credentials[1],r.requests[0],r.requests[1],r.unexpected_fds,r.closed_fds);fflush(stdout);assert(matches);
}
static size_t response_make(uint16_t op,uint32_t status,const uint8_t*data,size_t len){
 memset(resp,0,40);p32(resp,PFW_FRAME_MAGIC);p16(resp+4,PFW_PROTOCOL_V5);p16(resp+6,op);p64(resp+8,1);
 p32(resp+16,(uint32_t)(8+len));p32(resp+32,status);p32(resp+36,(uint32_t)len);if(len)memcpy(resp+40,data,len);return 40+len;
}
static void parser_neg(void){
 uint8_t b[52]={0},r[28]={0};size_t len=0,n;uint32_t e=0;const uint8_t*out=NULL;b[0]=7;
 p32(r+16,4);p32(r+20,256);p32(b+16,4);p32(b+20,56);p32(b+28,28);p32(b+32,20);p32(b+36,2002);p32(b+40,1001);p32(b+44,1001);memcpy(b+48,"ABCD",4);
 n=response_make(PFW_V5_RECV_PREPARE,0,b,52);assert(pfc_response_v5(resp,n,PFW_V5_RECV_PREPARE,1,r,28,&e,&out,&len));
 for(unsigned k=0;k<6;k++){n=response_make(PFW_V5_RECV_PREPARE,0,b,52);if(k==0)p32(resp+76,9999);if(k==1)p32(resp+80,0);if(k==2)p32(resp+60,257);if(k==3)p32(resp+64,0x10);if(k==4)p32(resp+72,19);if(k==5)p32(resp+56,5);
  assert(!pfc_response_v5(resp,n,PFW_V5_RECV_PREPARE,1,r,28,&e,&out,&len));}
 n=response_make(PFW_V5_RECV_COMMIT,0,b,16);assert(pfc_response_v5(resp,n,PFW_V5_RECV_COMMIT,1,NULL,0,&e,&out,&len)&&len==16);
 n=response_make(PFW_V5_RECV_COMMIT,0,b,15);assert(!pfc_response_v5(resp,n,PFW_V5_RECV_COMMIT,1,NULL,0,&e,&out,&len));
 puts("PF450_V5_STRICT_CLIENT_VIRTUAL_CREDENTIAL_CONTROL_PLAN_NEGATIVES_OK");
}
int main(int argc,char**argv){
    if(argc==4&&!strcmp(argv[1],"--fixed-worker"))return worker((unsigned)strtoul(argv[2],NULL,10),(enum test_case)strtoul(argv[3],NULL,10));
    assert((argc==2||argc==3)&&argv[0]&&strchr(argv[0],'/'));size_t cn,pn,sn,kn;
    uint8_t*cat=readfile(argv[1],"catalogue.bin",&cn),*pack=readfile(argv[1],"pack.bin",&pn),*sig=readfile(argv[1],"catalogue.sig",&sn),*pub=readfile(argv[1],"catalogue.pub",&kn);
    assert(kn==32&&sn==64);struct pfw_verified_catalogue*c=NULL;assert(pfw_catalogue_verify(cat,cn,sig,sn,pub,pack,pn,&c));
    parser_neg();
    const enum pfw_transport_code expected[]={PFW_TRANSPORT_OK,PFW_TRANSPORT_FRAME,PFW_TRANSPORT_FRAME,PFW_TRANSPORT_OVERSIZE,PFW_TRANSPORT_FRAME,PFW_TRANSPORT_ANCILLARY,PFW_TRANSPORT_ANCILLARY,PFW_TRANSPORT_CREDENTIAL,PFW_TRANSPORT_PEER_LOST,PFW_TRANSPORT_CANCEL,PFW_TRANSPORT_TIMEOUT,PFW_TRANSPORT_PEER_LOST,PFW_TRANSPORT_FRAME};
    unsigned first=0,last=VERSION_MISMATCH;if(argc==3){char*end=NULL;unsigned long t=strtoul(argv[2],&end,10);assert(end&&!*end&&t<=VERSION_MISMATCH);first=last=(unsigned)t;}
    for(unsigned t=first;t<=last;t++)if(argc==3||t==POSITIVE||t==MALFORMED||t==ANC_FD||t==FOREIGN||t==PENDING_LOSS||t==VERSION_MISMATCH)run_case(argv[0],c,(enum test_case)t,expected[t]);
    pfw_catalogue_close(c);free(cat);free(pack);free(sig);free(pub);
    puts("PF450_NATIVE_V5_KERNEL_CREDENTIALED_B1_LISTENER_ANCILLARY_PENDING_DEATH_NEGATIVES_OK_NO_GUEST_EXEC");return 0;
}
