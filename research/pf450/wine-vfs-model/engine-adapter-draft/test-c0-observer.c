/* Pure source-observer test. Fabricated fixed protocol values are test
 * inputs only; does not run Wine or QEMU and never certifies a handshake. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pf450-c0-control.h"
#include "pfw_c0_host_unified.h"
#include "pfw_wire_v6.h"
static unsigned fake_kind;static uint64_t fake_node,fake_pair;
bool pfw_c0_engine_observe(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t t[16],unsigned*k,uint64_t*n,uint64_t*pair){
 (void)s;(void)p;if(c0_zero(t,16))return false;*k=fake_kind;*n=fake_node;*pair=fake_pair;return true;
}
#include "pf450-c0-observer.inc"
static uint8_t req[128],resp[128];static size_t qn,rn;
static void frame(unsigned op,const uint8_t*q,size_t n,const uint8_t*r,size_t z){
 memset(req,0,sizeof(req));memset(resp,0,sizeof(resp));c0_p16(req+6,op);memcpy(req+32,q,n);qn=32+n;
 c0_p32(resp+36,z);if(z)memcpy(resp+40,r,z);rn=40+z;
}
static bool event(struct c0_observer*o,unsigned role,struct c0_obs_pre v){
 return c0_obs_after(o,NULL,NULL,role,&v,req,qn,resp,rn);
}
static void issue(struct c0_observer*o,unsigned role,uint64_t pair,uint64_t node,uint32_t value){
 uint8_t q[44]={0},r[4];uint32_t z=role?4:8;q[0]=1;q[16]=2;c0_p32(q+32,z);c0_p32(q+36,role?value:0);if(!role)c0_p32(q+40,value);c0_p32(r,z);
 frame(PFW_V5_SEND_RIGHT,q,36+z,r,4);assert(event(o,role,(struct c0_obs_pre){PFW_VSTREAM_ENDPOINT,PFW_VPIPE_WRITE,4,node,10,pair}));
}
static void receive(struct c0_observer*o,unsigned role,uint64_t pair,uint32_t value){
 uint8_t q[28]={0},plan[56]={0},token[16]={1};uint32_t z=role?8:4;q[0]=1;c0_p32(q+16,z);plan[0]=3;c0_p32(plan+16,z);c0_p32(plan+32,20);
 c0_p32(plan+48,role?0:value);if(role)c0_p32(plan+52,value);
 frame(PFW_V5_RECV_PREPARE,q,28,plan,48+z);assert(event(o,role,(struct c0_obs_pre){.pair0=10}));
 fake_kind=PFW_VPIPE_WRITE;fake_node=5;fake_pair=pair;
 frame(PFW_V5_RECV_COMMIT,plan,16,token,16);assert(event(o,role,(struct c0_obs_pre){0}));
}
static void read_commit(struct c0_observer*o,unsigned role,uint64_t pair,const uint8_t*b,size_t z){
 uint8_t q[20]={0},plan[100]={0};q[0]=1;plan[0]=4;c0_p32(q+16,z);c0_p32(plan+16,z);memcpy(plan+20,b,z);
 frame(PFW_V4_READ_PREPARE,q,20,plan,20+z);assert(event(o,role,(struct c0_obs_pre){.pair0=pair}));
 frame(PFW_V4_READ_COMMIT,plan,16,NULL,0);assert(event(o,role,(struct c0_obs_pre){0}));
}
int main(void){
 struct c0_observer o={0};uint8_t q[100]={0},r[4],request[64]={0},reply[68]={0};
 issue(&o,1,20,21,930);assert(!o.version_received&&!o.complete);receive(&o,0,20,930);assert(o.version_received);
 issue(&o,0,30,31,7);issue(&o,0,40,41,8);receive(&o,1,30,7);receive(&o,1,40,8);
 c0_p32(request,5);c0_p32(request+8,16);c0_p32(request+12,2001);c0_p32(request+16,2001);c0_p32(request+24,7);c0_p32(request+28,8);
 c0_p32(q+16,64);memcpy(q+20,request,64);c0_p32(r,64);
 frame(PFW_WRITE,q,84,r,4);assert(event(&o,0,(struct c0_obs_pre){.pair0=20}));assert(o.request_written&&!o.request_read);
 read_commit(&o,1,20,request,64);assert(o.request_read&&!o.reply_written);
 memset(q,0,sizeof(q));c0_p16(q+16,2);c0_p32(q+18,64);c0_p32(q+22,4);c0_p32(reply+4,4);c0_p32(reply+8,42);c0_p32(reply+12,43);c0_p16(reply+64,0x8664);c0_p16(reply+66,0x14c);
 memcpy(q+26,reply,68);c0_p32(r,68);frame(PFW_V6_WRITEV,q,94,r,4);assert(event(&o,1,(struct c0_obs_pre){.pair0=30}));assert(o.reply_written&&!o.complete);
 read_commit(&o,0,30,reply,64);struct c0_observer incomplete=o;uint8_t tok[16]={1};frame(PFW_CLOSE,tok,16,NULL,0);
 assert(!event(&incomplete,0,(struct c0_obs_pre){.kind0=PFW_VPIPE_WRITE,.node0=31,.pair0=30})&&!incomplete.complete);
 read_commit(&o,0,30,reply+64,4);assert(o.consumed==68&&!o.complete);
 frame(PFW_CLOSE,tok,16,NULL,0);assert(event(&o,0,(struct c0_obs_pre){.kind0=PFW_VPIPE_WRITE,.node0=31,.pair0=30})&&o.complete);
 struct c0_observer bad={0};uint8_t version[40]={0};c0_p32(version+32,4);c0_p32(version+36,929);c0_p32(r,4);
 frame(PFW_V5_SEND_RIGHT,version,40,r,4);assert(!event(&bad,1,(struct c0_obs_pre){PFW_VSTREAM_ENDPOINT,PFW_VPIPE_WRITE,4,21,10,20})&&!bad.complete);
 puts("PF450_C0_WINE930_OBSERVER_SYNTHETIC_TRANSITION_AND_NEGATIVES_OK_NO_WINE");return 0;
}
