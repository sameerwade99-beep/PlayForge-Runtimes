#include <assert.h>
#include <stdio.h>
#include "pf450-c0-x86-ipc.h"
int main(void){
 uint8_t hdr[56]={0},io[16]={0},right[24]={0},plan[56]={0},out[256];
 struct c0_xmsg m;uint64_t addr;uint32_t len,d,t,f,c,r;int32_t fd;
 c0_p64(hdr+16,0x1000);c0_p64(hdr+24,1);c0_p64(hdr+32,0x2000);c0_p64(hdr+40,56);
 assert(c0_xmsg_decode(hdr,&m)&&m.iov==0x1000&&m.control==0x2000&&m.cap==56);
 hdr[24]=2;assert(!c0_xmsg_decode(hdr,&m));hdr[24]=1;
 c0_p64(io,0x3000);c0_p64(io+8,8);assert(c0_xmsg_iov(io,&addr,&len)&&addr==0x3000&&len==8);
 io[8]=65;assert(!c0_xmsg_iov(io,&addr,&len));io[8]=8;
 uint8_t sa[110]={1,0,'s','o','c','k','e','t',0};assert(c0_xmsg_sockaddr(sa,9)&&c0_xmsg_sockaddr(sa,110));sa[9]=1;assert(!c0_xmsg_sockaddr(sa,110));sa[9]=0;sa[2]='/';assert(!c0_xmsg_sockaddr(sa,9));
 c0_p64(right,20);c0_p32(right+8,1);c0_p32(right+12,1);c0_p32(right+16,511);
 assert(c0_xmsg_sendright(right,24,&fd)&&fd==511);c0_p32(right+16,512);assert(!c0_xmsg_sendright(right,24,&fd));c0_p32(right+16,2);right[20]=1;assert(!c0_xmsg_sendright(right,24,&fd));
 plan[0]=1;c0_p32(plan+16,8);c0_p32(plan+20,56);c0_p32(plan+28,28);c0_p32(plan+32,20);
 c0_p32(plan+36,2002);c0_p32(plan+40,1001);c0_p32(plan+44,1001);
 assert(c0_xmsg_plan(plan,sizeof(plan),8,56,0,&d,&t,&f,&c,&r)&&d==8&&t==56&&c==28&&r==20);
 assert(c0_xmsg_encode(out,56,plan,sizeof(plan),0,27));assert(c0_u64(out)==28&&c0_u32(out+8)==1&&c0_u32(out+12)==2&&c0_u32(out+16)==2002&&c0_zero(out+28,4));
 assert(c0_u64(out+32)==20&&c0_u32(out+44)==1&&c0_u32(out+48)==27&&c0_zero(out+52,4));
 assert(!c0_xmsg_encode(out,56,plan,47,0,27));assert(!c0_xmsg_encode(out,56,plan,sizeof(plan),1,27));assert(!c0_xmsg_encode(out,56,plan,sizeof(plan),0,-1));
 c0_p32(plan+20,24);c0_p32(plan+24,8);c0_p32(plan+28,24);c0_p32(plan+32,0);c0_p32(plan+44,0);
 assert(c0_xmsg_plan(plan,sizeof(plan),8,24,0,&d,&t,&f,&c,&r)&&t==24&&f==8&&c==24&&!r);
 assert(c0_xmsg_encode(out,24,plan,sizeof(plan),0,-1));assert(c0_u64(out)==24);
 c0_p32(plan+44,1);assert(!c0_xmsg_plan(plan,sizeof(plan),8,24,0,&d,&t,&f,&c,&r));c0_p32(plan+44,0);
 c0_p32(plan+24,0);assert(!c0_xmsg_plan(plan,sizeof(plan),8,24,0,&d,&t,&f,&c,&r));
 puts("PF450_C0_X86_IPC_ABI_EXACT_CHANNEL_RIGHT_CREDENTIAL_TRUNCATION_NEGATIVES_OK");return 0;
}
