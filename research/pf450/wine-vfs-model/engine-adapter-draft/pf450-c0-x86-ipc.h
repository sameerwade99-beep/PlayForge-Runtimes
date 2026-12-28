#ifndef PF450_C0_X86_IPC_H
#define PF450_C0_X86_IPC_H
/* Target x86-64 ABI, not native host structs. Only the traced fixed Wine
 * stream channel, one virtual descriptor rights and bounded synthetic creds.
 * This pure layer never touches a host FD, pointer or socket. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "pf450-c0-control.h"
#define C0_XMSG_BYTES 56u
#define C0_XIOV_BYTES 16u
#define C0_XCMSG_HEADER 16u
#define C0_XCMSG_RIGHT_LEN 20u
#define C0_XCMSG_RIGHT_SPACE 24u
#define C0_XCMSG_CRED_LEN 28u
#define C0_XCMSG_CRED_SPACE 32u
#define C0_XMSG_CTRUNC 8u
#define C0_XMSG_CLOEXEC UINT32_C(0x40000000)
struct c0_xmsg {uint64_t iov,control;uint32_t cap;};
/* x86 msghdr has uninitialized C padding in the pinned Wine callsites;
 * never interpret padding as fields or copy it to the broker. */
static inline bool c0_xmsg_decode(const uint8_t b[C0_XMSG_BYTES],struct c0_xmsg*m){
 if(!m||c0_u64(b)||c0_u32(b+8)||c0_u64(b+24)!=1||
    !c0_u64(b+16)||c0_u64(b+40)>256)return false;
 m->iov=c0_u64(b+16);m->control=c0_u64(b+32);m->cap=(uint32_t)c0_u64(b+40);
 return (!!m->cap)==(!!m->control);
}
static inline bool c0_xmsg_iov(const uint8_t b[C0_XIOV_BYTES],uint64_t*addr,uint32_t*len){
 uint64_t n=c0_u64(b+8);if(!addr||!len||!n||n>64||!c0_u64(b))return false;
 *addr=c0_u64(b);*len=(uint32_t)n;return true;
}
/* struct sockaddr_un family=AF_UNIX, exact relative socket only. The
 * broker separately checks pinned role CWD and derived channel identity. */
static inline bool c0_xmsg_sockaddr(const uint8_t*b,size_t n){
 static const uint8_t name[]={1,0,'s','o','c','k','e','t',0};
 return b&&n>=sizeof(name)&&n<=110&&!memcmp(b,name,sizeof(name))&&c0_zero(b+sizeof(name),n-sizeof(name));
}
static inline bool c0_xmsg_sendright(const uint8_t*b,size_t n,int32_t*virtfd){
 if(!b||!virtfd||(n!=20&&n!=24)||c0_u64(b)!=20||c0_u32(b+8)!=1||c0_u32(b+12)!=1||
    (n==24&&!c0_zero(b+20,4))||c0_u32(b+16)>511)return false;
 *virtfd=(int32_t)c0_u32(b+16);return true;
}
/* Plan parser: exact virtual peer credentials and control ordering. Only
 * one expected right, no guest-observable host identifier. The caller
 * reserves a virtual slot BEFORE COMMIT, and copies out after exact token
 * validation; no untrusted control construction or fake credentials. */
static inline bool c0_xmsg_plan(const uint8_t*b,size_t n,uint32_t requested,uint32_t cap,
                                 unsigned receiver,uint32_t*data,uint32_t*total,
                                 uint32_t*flags,uint32_t*cred,uint32_t*right){
 if(!b||n<48||receiver>1||cap>256||c0_zero(b,16)||!data||!total||!flags||!cred||!right)return false;
 uint32_t dn=c0_u32(b+16),t=c0_u32(b+20),f=c0_u32(b+24),cl=c0_u32(b+28),rl=c0_u32(b+32);
 if(dn!=n-48||dn>requested||t>cap||(f&~C0_XMSG_CTRUNC)||(cl&&(cl<16||cl>28))||(rl&&rl!=20))return false;
 uint32_t used=0;if(cl){
  if(cl<28){if(!(f&C0_XMSG_CTRUNC)||cl!=cap||rl)return false;used=cl;}
  else{if(cap<28)return false;used=cap<32?cap:32;}
  uint8_t expected[12];c0_p32(expected,receiver?2001:2002);c0_p32(expected+4,1001);c0_p32(expected+8,1001);
  uint32_t k=cl-16;if(memcmp(b+36,expected,k)||!c0_zero(b+36+k,12-k))return false;
 }else if(!c0_zero(b+36,12))return false;
 if(rl){if(cap-used<20)return false;used+=cap-used<24?cap-used:24;}
 if(used!=t)return false;*data=dn;*total=t;*flags=f;*cred=cl;*right=rl;return true;
}
static inline bool c0_xmsg_encode(uint8_t*out,size_t cap,const uint8_t*plan,
                                   size_t plan_len,unsigned receiver,int fd){
 uint32_t data,total,flags,cred,right;
 if(cap>256||!c0_xmsg_plan(plan,plan_len,64,(uint32_t)cap,receiver,&data,&total,&flags,&cred,&right)||
    (right?(fd<0||fd>511):fd!=-1)||(!out&&total))return false;
 if(!total)return true;memset(out,0,total);uint32_t used=0;
 if(cred){c0_p64(out,cred);c0_p32(out+8,1);c0_p32(out+12,2);memcpy(out+16,plan+36,cred-16);used=cred<28?cred:cap<32?(uint32_t)cap:32;}
 if(right){c0_p64(out+used,20);c0_p32(out+used+8,1);c0_p32(out+used+12,1);c0_p32(out+used+16,(uint32_t)fd);}
 return true;
}
#endif
