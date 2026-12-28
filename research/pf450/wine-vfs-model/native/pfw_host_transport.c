#define _GNU_SOURCE
#include "pfw_host_transport.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
/* Host transport calls only on explicitly precreated descriptors.
 * No pathname, socket creation, exec, process registration or guest syscall. */
bool pfw_enable_credentials(int fd){int yes=1;return setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))==0;}
static bool channel_meta(int fd,struct stat*st,bool initial){
    int t=-1,pass=0;socklen_t a=sizeof(t),b=sizeof(pass);struct sockaddr_un p;socklen_t n=sizeof(p);
    if(fstat(fd,st)||!S_ISSOCK(st->st_mode)||!st->st_ino||
       getsockopt(fd,SOL_SOCKET,SO_TYPE,&t,&a)||a!=sizeof(t)||t!=SOCK_SEQPACKET||
       getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&pass,&b)||b!=sizeof(pass)||pass!=1||
       getpeername(fd,(struct sockaddr*)&p,&n)||p.sun_family!=AF_UNIX)return false;
    if(n==offsetof(struct sockaddr_un,sun_path))return true;
    /* SO_PASSCRED may autobind an already connected unnamed UNIX socket on
     * first send. Accept only Linux-generated NUL+5 hex name AFTER the exact
     * initially unnamed descriptor identity has been pinned. No pathname. */
    if(initial||n!=offsetof(struct sockaddr_un,sun_path)+6||p.sun_path[0])return false;
    for(unsigned i=1;i<6;i++){char c=p.sun_path[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;}
    return true;
}
bool pfw_prepare_channel(int fd,struct pfw_channel*c){
    struct stat st;if(!c||!channel_meta(fd,&st,true))return false;
    *c=(struct pfw_channel){.fd=fd,.dev=(uint64_t)st.st_dev,.ino=(uint64_t)st.st_ino,.prepared=true};return true;
}
static bool fixed_channel(const struct pfw_channel*c){
    struct stat st;return c&&c->prepared&&channel_meta(c->fd,&st,false)&&
        c->dev==(uint64_t)st.st_dev&&c->ino==(uint64_t)st.st_ino;
}
bool pfw_send_packet(int fd,const uint8_t*b,size_t n){
    if(!b||!n||n>PFW_FRAME_MAX)return false;
    ssize_t r;do{r=send(fd,b,n,MSG_NOSIGNAL|MSG_DONTWAIT);}while(r<0&&errno==EINTR);
    return r==(ssize_t)n;
}
enum pfw_transport_code pfw_receive_packet(int fd,const struct pfw_kernel_peer*expected,uint8_t*buf,size_t capacity,size_t*len,unsigned*received,unsigned*closed){
    if(!expected||!buf||!len||!received||!closed||capacity!=PFW_FRAME_MAX)return PFW_TRANSPORT_IO;
    *len=0;*received=0;*closed=0;
    union{struct cmsghdr align;uint8_t data[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(8*sizeof(int))];}ctl;
    memset(&ctl,0,sizeof(ctl));struct iovec iov={.iov_base=buf,.iov_len=capacity};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctl.data,.msg_controllen=sizeof(ctl.data)};
    ssize_t z;do{z=recvmsg(fd,&msg,MSG_CMSG_CLOEXEC|MSG_DONTWAIT);}while(z<0&&errno==EINTR);
    if(z<0)return PFW_TRANSPORT_IO;
    bool cred=false,match=false,unexpected=false;
    if(msg.msg_controllen>sizeof(ctl.data))return PFW_TRANSPORT_ANCILLARY;
    for(struct cmsghdr*h=CMSG_FIRSTHDR(&msg);h;h=CMSG_NXTHDR(&msg,h)){
        size_t off=(size_t)((uint8_t*)h-ctl.data);
        if(off>msg.msg_controllen||msg.msg_controllen-off<sizeof(*h)||h->cmsg_len<CMSG_LEN(0)||h->cmsg_len>msg.msg_controllen-off){unexpected=true;break;}
        size_t bytes=h->cmsg_len-CMSG_LEN(0);
        if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS){
            /* Reject every unsolicited descriptor. Close every complete
             * installed integer, including those accompanying bad credentials;
             * kernel closes undisclosed descriptors if ancillary truncates. */
            unexpected=true;
            if(bytes%sizeof(int))unexpected=true;
            for(size_t j=0;j<bytes/sizeof(int);j++){
                int v;memcpy(&v,CMSG_DATA(h)+j*sizeof(v),sizeof(v));(*received)++;
                if(v>=0){int rc=close(v);int rc2=fcntl(v,F_GETFD);if(!rc&&rc2<0&&errno==EBADF)(*closed)++;}
            }
        }else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&bytes==sizeof(struct ucred)){
            if(cred)unexpected=true;
            struct ucred u;memcpy(&u,CMSG_DATA(h),sizeof(u));cred=true;
            match=u.pid==expected->pid&&u.uid==expected->uid&&u.gid==expected->gid;
        }else unexpected=true;
    }
    if(unexpected||*received!=*closed||(msg.msg_flags&MSG_CTRUNC))return PFW_TRANSPORT_ANCILLARY;
    if(msg.msg_flags&MSG_TRUNC)return PFW_TRANSPORT_OVERSIZE;
    if(z==0)return PFW_TRANSPORT_PEER_LOST;
    if(!cred||!match)return PFW_TRANSPORT_CREDENTIAL;
    if((size_t)z>capacity||z<PFW_HEADER_BYTES)return PFW_TRANSPORT_FRAME;
    *len=(size_t)z;return PFW_TRANSPORT_OK;
}
static int64_t nowms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
struct pfw_transport_result pfw_serve_fixed(struct pfw_session*s,const struct pfw_channel c[2],int cancel,unsigned m0,unsigned m1,int timeout){
    struct pfw_transport_result r={.code=PFW_TRANSPORT_IO,.role=2};
    if(!s||!c||!m0||!m1||m0>64||m1>64||timeout<10||timeout>30000||c[0].fd==c[1].fd||cancel==c[0].fd||cancel==c[1].fd||c[0].peer==c[1].peer||
       c[0].expected.pid<=0||c[1].expected.pid<=0||c[0].expected.pid==c[1].expected.pid||!fixed_channel(&c[0])||!fixed_channel(&c[1])|| (c[0].dev==c[1].dev&&c[0].ino==c[1].ino))goto done;
    struct stat st;int flags=fcntl(cancel,F_GETFL);if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||fstat(cancel,&st)||!S_ISFIFO(st.st_mode))goto done;
    unsigned max[2]={m0,m1};int64_t now=nowms();if(now<0)goto done;int64_t end=now+timeout;
    uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX];
    for(;;){
        now=nowms();if(now<0)goto done;if(now>=end){r.code=PFW_TRANSPORT_TIMEOUT;goto done;}
        bool complete=r.requests[0]==m0&&r.requests[1]==m1;
        struct pollfd p[3]={{cancel,POLLIN,0},{c[0].fd,POLLIN,0},{c[1].fd,POLLIN,0}};
        int q=poll(p,3,complete?0:(int)(end-now));if(q<0&&errno==EINTR)continue;if(q<0)goto done;
        if(p[0].revents){
            unsigned char b;ssize_t z=read(cancel,&b,1);r.code=(z==1&&b=='c')?PFW_TRANSPORT_CANCEL:PFW_TRANSPORT_IO;goto done;
        }
        if(!q){r.code=complete?PFW_TRANSPORT_OK:PFW_TRANSPORT_TIMEOUT;goto done;}
        for(unsigned i=0;i<2;i++){
            if(!p[i+1].revents)continue;
            r.role=i;
            size_t n=0,out=0;unsigned fds=0,closed=0;
            r.code=pfw_receive_packet(c[i].fd,&c[i].expected,req,sizeof(req),&n,&fds,&closed);
            r.unexpected_fds+=fds;r.closed_fds+=closed;
            if(r.code!=PFW_TRANSPORT_OK)goto done;
            r.credentials[i]++;
            if(r.requests[i]>=max[i]||!pfw_dispatch_frame(s,c[i].peer,req,n,resp,sizeof(resp),&out)){r.code=PFW_TRANSPORT_FRAME;goto done;}
            if(!pfw_send_packet(c[i].fd,resp,out)){r.code=PFW_TRANSPORT_IO;goto done;}
            r.requests[i]++;
        }
    }
done:
    if(r.code!=PFW_TRANSPORT_OK&&s&&c){
        /* Any fault ends the entire fixed session. Core revokes all peers. */
        if(c[0].peer)pfw_peer_close(s,c[0].peer);
        if(c[1].peer)pfw_peer_close(s,c[1].peer);
    }
    return r;
}

// V6 opt-in deferred control actor; all prior channel/auth code unchanged.
#include "pfw_host_transport_v6.h"
static uint64_t now_ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000|| (uint64_t)t.tv_sec>UINT64_MAX/UINT64_C(1000000000))return 0;uint64_t n=(uint64_t)t.tv_sec*UINT64_C(1000000000);return n<=UINT64_MAX-(uint64_t)t.tv_nsec?n+(uint64_t)t.tv_nsec:0;}
static uint16_t tr16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static uint32_t tr32(const uint8_t*p){return tr16(p)|(uint32_t)tr16(p+2)<<16;}
struct pfw_transport_result pfw_serve_v6(struct pfw_session*s,const struct pfw_channel c[2],int cancel,unsigned m0,unsigned m1,int timeout){
 struct pfw_transport_result r={.code=PFW_TRANSPORT_IO,.role=2};
 if(!s||!c||!m0||!m1||m0>64||m1>64||timeout<10||timeout>30000||c[0].fd==c[1].fd||cancel==c[0].fd||cancel==c[1].fd||c[0].peer==c[1].peer||
   c[0].expected.pid<=0||c[1].expected.pid<=0||c[0].expected.pid==c[1].expected.pid||!fixed_channel(&c[0])||!fixed_channel(&c[1])||(c[0].dev==c[1].dev&&c[0].ino==c[1].ino))goto done;
 struct stat st;int flags=fcntl(cancel,F_GETFL);if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||fstat(cancel,&st)||!S_ISFIFO(st.st_mode))goto done;
 uint64_t now=now_ns(),delta=(uint64_t)timeout*UINT64_C(1000000);if(!now||now>UINT64_MAX-delta)goto done;uint64_t end=now+delta;
 unsigned max[2]={m0,m1};bool pending[2]={false,false};uint8_t req[PFW_FRAME_MAX],resp[PFW_FRAME_MAX];
 for(;;){
  r.code=PFW_TRANSPORT_IO;
  now=now_ns();if(!pfw_v6_advance_time(s,now))goto done;if(now>=end){r.code=PFW_TRANSPORT_TIMEOUT;goto done;}
  for(unsigned i=0;i<2;i++)if(pending[i]){
   size_t out=0;if(!pfw_v6_collect_ready(s,c[i].peer,resp,sizeof(resp),&out))goto done;
   if(out){if(!pfw_send_packet(c[i].fd,resp,out))goto done;pending[i]=false;}
  }
  bool complete=r.requests[0]==m0&&r.requests[1]==m1&&!pending[0]&&!pending[1];
  if(complete&&!pfw_v6_idle(s)){r.code=PFW_TRANSPORT_FRAME;goto done;}
  uint64_t wake=pfw_v6_next_deadline(s);if(wake>end)wake=end;if(wake<=now)goto done; /* no spinning at expired deadline */
  int ms=complete?0:(int)((wake-now+UINT64_C(999999))/UINT64_C(1000000));
  struct pollfd p[3]={{cancel,POLLIN,0},{c[0].fd,POLLIN,0},{c[1].fd,POLLIN,0}};
  int q=poll(p,3,ms);if(q<0&&errno==EINTR)continue;if(q<0)goto done;
  if(p[0].revents){unsigned char b;ssize_t z=read(cancel,&b,1);r.code=(z==1&&b=='c')?PFW_TRANSPORT_CANCEL:PFW_TRANSPORT_IO;goto done;}
  if(!q){if(complete){r.code=PFW_TRANSPORT_OK;goto done;}continue;}
  for(unsigned i=0;i<2;i++){
   if(!p[i+1].revents)continue;r.role=i;
   size_t n=0,out=0;unsigned fds=0,closed=0;r.code=pfw_receive_packet(c[i].fd,&c[i].expected,req,sizeof(req),&n,&fds,&closed);
   r.unexpected_fds+=fds;r.closed_fds+=closed;if(r.code!=PFW_TRANSPORT_OK)goto done;r.credentials[i]++;r.code=PFW_TRANSPORT_IO;
   now=now_ns();if(!pfw_v6_advance_time(s,now))goto done;if(now>=end){r.code=PFW_TRANSPORT_TIMEOUT;goto done;}
   if(pending[i]||r.requests[i]>=max[i]||!pfw_dispatch_frame(s,c[i].peer,req,n,resp,sizeof(resp),&out)){r.code=PFW_TRANSPORT_FRAME;goto done;}
   if(out<40){r.code=PFW_TRANSPORT_FRAME;goto done;}if(tr32(resp+32)==PFW_V6_DEFERRED){
     if(out!=40||tr16(resp+6)!=PFW_V6_WAIT_RESUME){r.code=PFW_TRANSPORT_FRAME;goto done;}pending[i]=true;
   }else if(!pfw_send_packet(c[i].fd,resp,out)){r.code=PFW_TRANSPORT_IO;goto done;}
   r.requests[i]++;r.code=PFW_TRANSPORT_IO;
  }
 }
done:
 if(r.code!=PFW_TRANSPORT_OK&&s&&c){if(c[0].peer)pfw_peer_close(s,c[0].peer);if(c[1].peer)pfw_peer_close(s,c[1].peer);}return r;
}
