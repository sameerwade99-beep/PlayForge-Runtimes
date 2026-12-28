/* Wine930 observer: internal fixed protocol only. No returned data, raw
 * guest payloads, addresses, paths or FD contents outside supervisor.
 * Based on exact Wine db11d0fe server_protocol.h, ntdll/unix/server.c,
 * server/request.c and server/thread.c. No synthetic version/reply. */
struct c0_obs_pending{bool active,ancillary;uint8_t tx[16],data[80];uint64_t pair;size_t len;};
struct c0_observer{
 uint64_t stream,request,reply,wait,reply_node;
 uint32_t reply_guest,wait_guest;bool version_received,request_written,request_read,reply_written,complete;
 unsigned rights_issued,rights_received;uint8_t request_bytes[64],reply_bytes[80];size_t reply_size,consumed;
 struct c0_obs_pending pending[2];
};
struct c0_obs_pre{unsigned kind0,kind1;uint64_t node0,node1,pair0,pair1;};
static struct c0_obs_pre c0_obs_before(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t*q,size_t n){
 struct c0_obs_pre v={0};if(n<48)return v;
 unsigned op=c0_u16(q+6);
 if(op==PFW_V5_SEND_RIGHT||op==PFW_V5_RECV_PREPARE||op==PFW_V4_READ_PREPARE||op==PFW_WRITE||op==PFW_V6_WRITEV||op==PFW_CLOSE)
  (void)pfw_c0_engine_observe(s,p,q+32,&v.kind0,&v.node0,&v.pair0);
 if(op==PFW_V5_SEND_RIGHT&&n>=68)(void)pfw_c0_engine_observe(s,p,q+48,&v.kind1,&v.node1,&v.pair1);
 return v;
}
static bool c0_obs_after(struct c0_observer*o,struct pfw_session*s,const struct pfw_authenticated_peer*p,unsigned role,
 const struct c0_obs_pre*v,const uint8_t*q,size_t qn,const uint8_t*r,size_t rn){
 if(o->complete||role>1||qn<32||!rn)return !o->complete;
 if(rn<40||c0_u32(r+32)||c0_u32(r+36)!=rn-40)return rn>=40; /* no success from an error */
 unsigned op=c0_u16(q+6);const uint8_t*b=q+32,*out=r+40;size_t bn=qn-32,on=rn-40;
 if(op==PFW_V5_SEND_RIGHT&&v->kind0==PFW_VSTREAM_ENDPOINT){
  if(bn<36||c0_u32(b+32)!=bn-36||on!=4||c0_u32(out)!=bn-36||v->kind1!=PFW_VPIPE_WRITE||!v->pair0||!v->pair1)return false;
  if(role==1){
   if(o->stream||bn!=40||c0_u32(b+36)!=930)return false;
   o->stream=v->pair0;o->request=v->pair1;return true;
  }
  if(!o->version_received||v->pair0!=o->stream||bn!=44||o->rights_issued>=2||c0_u32(b+36)||c0_u32(b+40)>511||v->pair1==o->request)return false;
  if(!o->rights_issued){o->reply=v->pair1;o->reply_node=v->node1;o->reply_guest=c0_u32(b+40);}
  else{if(v->pair1==o->reply)return false;o->wait=v->pair1;o->wait_guest=c0_u32(b+40);}
  o->rights_issued++;return true;
 }
 if(op==PFW_V5_RECV_PREPARE&&v->pair0&&v->pair0==o->stream){
  if(o->pending[role].active||on<48||c0_u32(out+16)!=on-48||c0_u32(out+32)!=20||c0_u32(out+24)||c0_zero(out,16))return false;
  size_t z=on-48;if(z!=(role?8u:4u))return false;
  struct c0_obs_pending*x=&o->pending[role];*x=(struct c0_obs_pending){.active=true,.ancillary=true,.pair=v->pair0,.len=z};
  memcpy(x->tx,out,16);memcpy(x->data,out+48,z);return true;
 }
 if(op==PFW_V4_READ_PREPARE&&((role==1&&v->pair0==o->request&&o->request_written)||(role==0&&v->pair0==o->reply&&o->reply_written))){
  if(o->pending[role].active||on<20||c0_u32(out+16)!=on-20||on-20>80||!c0_u32(out+16)||c0_zero(out,16))return false;
  struct c0_obs_pending*x=&o->pending[role];*x=(struct c0_obs_pending){.active=true,.pair=v->pair0,.len=on-20};
  memcpy(x->tx,out,16);memcpy(x->data,out+20,x->len);return true;
 }
 if((op==PFW_V5_RECV_ABORT||op==PFW_V4_READ_ABORT)&&o->pending[role].active){
  if(bn!=16||memcmp(b,o->pending[role].tx,16)||on)return false;memset(&o->pending[role],0,sizeof(o->pending[role]));return true;
 }
 if((op==PFW_V5_RECV_COMMIT||op==PFW_V4_READ_COMMIT)&&o->pending[role].active){
  struct c0_obs_pending*x=&o->pending[role];if(bn!=16||memcmp(b,x->tx,16)||x->ancillary!=(op==PFW_V5_RECV_COMMIT))return false;
  if(x->ancillary){
   unsigned kind;uint64_t node,pair;if(on!=16||!pfw_c0_engine_observe(s,p,out,&kind,&node,&pair)||kind!=PFW_VPIPE_WRITE)return false;
   if(role==0){
    if(o->version_received||x->len!=4||c0_u32(x->data)!=930||pair!=o->request)return false;o->version_received=true;
   }else{
    if(o->rights_received>=o->rights_issued||x->len!=8||c0_u32(x->data)||
       pair!=(o->rights_received?o->wait:o->reply)||c0_u32(x->data+4)!=(o->rights_received?o->wait_guest:o->reply_guest))return false;
    o->rights_received++;
   }
  }else{
   if(on)return false;
   if(role==1){if(o->request_read||x->len!=64||memcmp(x->data,o->request_bytes,64))return false;o->request_read=true;}
   else{if(x->len>o->reply_size-o->consumed||memcmp(x->data,o->reply_bytes+o->consumed,x->len))return false;o->consumed+=x->len;}
  }
  memset(x,0,sizeof(*x));return true;
 }
 if(op==PFW_WRITE&&role==0&&v->pair0&&v->pair0==o->request){
  if(!o->version_received||o->rights_issued!=2||o->request_written||bn!=84||c0_u32(b+16)!=64||on!=4||c0_u32(out)!=64)return false;
  const uint8_t*x=b+20;
  if(c0_u32(x)!=5||c0_u32(x+4)||c0_u32(x+8)!=16||c0_u32(x+12)!=2001||c0_u32(x+16)!=2001||
     c0_u32(x+20)||c0_u32(x+24)!=o->reply_guest||c0_u32(x+28)!=o->wait_guest)return false;
  memcpy(o->request_bytes,x,64);o->request_written=true;return true;
 }
 if(op==PFW_V6_WRITEV&&role==1&&v->pair0&&v->pair0==o->reply){
  if(!o->request_read||o->rights_received!=2||o->reply_written||bn<26+66||c0_u16(b+16)!=2||c0_u32(b+18)!=64||on!=4)return false;
  uint32_t z=c0_u32(b+22);const uint8_t*x=b+26;if(z<2||z>16||(z&1)||bn!=26+64+z||c0_u32(out)!=64+z||
    c0_u32(x)||c0_u32(x+4)!=z||!c0_u32(x+8)||!c0_u32(x+12)||c0_u32(x+28)||c0_u16(x+64)!=0x8664)return false;
  for(unsigned j=0;j<z;j+=2)if(c0_u16(x+64+j)!=0x8664&&c0_u16(x+64+j)!=0x014c)return false;
  memcpy(o->reply_bytes,x,64+z);o->reply_size=64+z;o->reply_written=true;return true;
 }
 if(op==PFW_CLOSE&&role==0&&v->pair0&&v->pair0==o->reply&&v->node0==o->reply_node&&v->kind0==PFW_VPIPE_WRITE){
  if(bn!=16||on||!o->reply_written||o->consumed!=o->reply_size||o->pending[0].active||o->pending[1].active)return false;
  o->complete=true;return true;
 }
 return true;
}
