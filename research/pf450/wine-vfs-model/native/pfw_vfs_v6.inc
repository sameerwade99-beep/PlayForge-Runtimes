/* Fixed two-role level readiness/one-byte lock/deferred actor. Pure virtual state. */
static void v6_clear(struct pfw_session*s){wipe(s->ep,sizeof(s->ep));wipe(s->wait,sizeof(s->wait));wipe(&s->lock,sizeof(s->lock));s->now=0;}
static void v6_drop_node(struct pfw_session*s,struct node*n){if(n->kind==PFW_VEPOLL)wipe(&s->ep[n->eidx],sizeof(s->ep[n->eidx]));}
static void v6_desc_gone(struct pfw_session*s,uint32_t di,uint64_t gen){
 for(unsigned i=0;i<PFW_V6_EPOLL_MAX;i++)if(s->ep[i].used)for(unsigned j=0;j<PFW_V6_INTEREST_MAX;j++){struct interest*x=&s->ep[i].row[j];if(x->used&&x->desc==di&&x->gen==gen)wipe(x,sizeof(*x));}
}
static bool v6_wait_token_used(struct pfw_session*s,const uint8_t*t){for(unsigned i=0;i<2;i++)if(s->wait[i].active&&!memcmp(s->wait[i].token,t,16))return true;return false;}
static bool v6_ready_kind(uint16_t k){return ipc_kind(k)||k==PFW_VLISTENER;}
static uint32_t v6_ready(struct pfw_session*s,struct desc*d){
 struct node*n=&s->n[d->node];if(n->kind==PFW_VLISTENER)return s->listening&&s->pending_count?PFW_V6_IN:0;
 struct ipc_pair*p=&s->ipc[n->ipc];unsigned side=n->side,other=1u-side;uint32_t events=0;
 if(n->kind==PFW_VPIPE_READ){if(p->q[0].used)events|=PFW_V6_IN;if(!p->alive[1])events|=PFW_V6_HUP;}
 else if(n->kind==PFW_VPIPE_WRITE){if(!p->alive[0])events|=PFW_V6_OUT|PFW_V6_ERR;else if(PFW_V4_QUEUE_BYTES-p->q[0].used>=PFW_V4_PIPE_BUF)events|=PFW_V6_OUT;}
 else if(n->kind==PFW_VSTREAM_ENDPOINT){
  if(p->q[side].used||!p->alive[other]||!p->write_open[other])events|=PFW_V6_IN;
  if(!p->alive[other]||!p->write_open[side]||p->q[other].used<PFW_V4_QUEUE_BYTES)events|=PFW_V6_OUT;
  if(!p->alive[other]||(!p->write_open[side]&&!p->write_open[other]))events|=PFW_V6_HUP;
 }
 return events;
}
static bool v6_interest_mask(uint32_t ev){return !(ev&~(PFW_V6_IN|PFW_V6_OUT));}
static uint32_t ready_filter(uint32_t got,uint32_t ev){return got&(ev|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL);}
static int ep_new(struct pfw_session*s,unsigned role,uint8_t*out){
 unsigned i=0,ni=0;while(i<PFW_V6_EPOLL_MAX&&s->ep[i].used)i++;while(ni<PFW_NODES_MAX&&s->n[ni].used)ni++;
 if(i==PFW_V6_EPOLL_MAX||ni==PFW_NODES_MAX)return X_ENOSPC;
 s->ep[i].used=true;s->n[ni]=(struct node){.used=true,.kind=PFW_VEPOLL,.mode=0600,.id=s->serial++,.eidx=(uint16_t)i};
 int e=open_desc(s,role,ni,PFW_O_RDWR,out);if(e)gc(s,ni);return e;
}
static int ep_ctl(struct pfw_session*s,struct desc*ep,struct desc*target,uint32_t slot,uint32_t ctl,uint32_t ev,uint64_t data){
 struct node*n=&s->n[ep->node];if(n->kind!=PFW_VEPOLL||!v6_ready_kind(s->n[target->node].kind)||slot>=PFW_HANDLES_MAX)return X_EINVAL;
 if(ctl<1||ctl>3||(ctl!=2&&(!v6_interest_mask(ev)||data>UINT32_MAX)))return X_EINVAL;
 struct epobj*p=&s->ep[n->eidx];uint32_t di=(uint32_t)(target-s->d);int found=-1,empty=-1;
 for(unsigned i=0;i<PFW_V6_INTEREST_MAX;i++){struct interest*x=&p->row[i];if(x->used&&x->desc==di&&x->gen==target->gen&&x->slot==slot)found=(int)i;if(!x->used&&empty<0)empty=(int)i;}
 if(ctl==1){if(found>=0)return X_EEXIST;if(empty<0)return X_ENOSPC;p->row[empty]=(struct interest){.used=true,.desc=di,.gen=target->gen,.slot=slot,.events=ev,.data=data};}
 else if(found<0)return X_ENOENT;else if(ctl==2)wipe(&p->row[found],sizeof(p->row[found]));
 else{p->row[found].events=ev;p->row[found].data=data;}return 0;
}
static int ep_collect(struct pfw_session*s,struct desc*d,uint32_t max,uint8_t*out,uint32_t*sz){
 struct node*n=&s->n[d->node];if(n->kind!=PFW_VEPOLL||!max||max>PFW_V6_INTEREST_MAX)return X_EINVAL;
 struct epobj*p=&s->ep[n->eidx];unsigned used=0,last=p->cursor;
 for(unsigned j=0;j<PFW_V6_INTEREST_MAX&&used<max;j++){unsigned i=(p->cursor+j)%PFW_V6_INTEREST_MAX;struct interest*x=&p->row[i];if(!x->used)continue;
  struct desc*t=&s->d[x->desc];if(!t->used||t->gen!=x->gen){wipe(x,sizeof(*x));continue;}
  uint32_t ev=ready_filter(v6_ready(s,t),x->events);if(ev){p32(out+4+12*used,ev);p64(out+8+12*used,x->data);used++;last=(i+1)%PFW_V6_INTEREST_MAX;}}
 if(used)p->cursor=last;p32(out,used);*sz=4+12*used;return 0;
}
static bool v6_exact_lock(struct pfw_session*s,struct desc*d){
 struct node*n=&s->n[d->node];char p[PFW_PATH_CAP];strcpy(p,s->server_dir);strcat(p,"/lock");
 return n->used&&n->linked&&n->mutable&&!n->base&&n->kind==PFW_PREFIX&&n->mode==0600&&d->access!=PFW_O_RDONLY&&!strcmp(n->path,p);
}
static int lock_try(struct pfw_session*s,unsigned role,struct desc*d){
 if(!v6_exact_lock(s,d))return X_EACCES;
 if(s->lock.active){if(s->lock.node!=d->node||s->lock.id!=s->n[d->node].id)return X_EINVAL;if(s->lock.role!=role)return X_EAGAIN;return 0;}
 s->lock.active=true;s->lock.node=d->node;s->lock.id=s->n[d->node].id;s->lock.role=role;return 0;
}
static void lock_close(struct pfw_session*s,unsigned role,uint32_t ni,uint64_t id){
 if(s->lock.active&&s->lock.role==role&&s->lock.node==ni&&s->lock.id==id)wipe(&s->lock,sizeof(s->lock));
}
static bool v6_wait_owns(struct pfw_session*s,unsigned role,uint32_t di){return s->wait[role].active&&s->wait[role].desc==di;}
bool pfw_v6_advance_time(struct pfw_session*s,uint64_t now){
 if(!s||s->dead||s->protocol!=PFW_PROTOCOL_V6||!now||now<s->now)return false;s->now=now;return true;
}
bool pfw_v6_idle(const struct pfw_session*s){return s&&!s->dead&&s->protocol==PFW_PROTOCOL_V6&&!s->wait[0].active&&!s->wait[1].active;}
uint64_t pfw_v6_next_deadline(const struct pfw_session*s){
 uint64_t d=UINT64_MAX;if(!s||s->dead||s->protocol!=PFW_PROTOCOL_V6)return d;
 for(unsigned i=0;i<2;i++)if(s->wait[i].active&&s->wait[i].deferred&&s->wait[i].deadline<d)d=s->wait[i].deadline;return d;
}
static void wait_finish(struct pfw_session*s,unsigned role){struct waitrec*w=&s->wait[role];uint32_t di=w->desc;wipe(w,sizeof(*w));drop(s,di);}
static int wait_arm(struct pfw_session*s,unsigned role,const uint8_t*b,uint8_t*out){
 struct desc*d;int e=getdesc(s,role,b,&d);if(e)return e;uint16_t kind=u16(b+16);uint32_t events=u32(b+20),max=u32(b+24);uint64_t sec=u64(b+28),ns=u64(b+36),deadline;
 if(u16(b+18)||!s->now)return X_EINVAL;if(s->wait[role].active||s->iotx[role].active||s->tx[role].active)return PFW_V2_BUSY;
 if(sec==UINT64_MAX){if(ns)return X_EINVAL;deadline=UINT64_MAX;}
 else{if(sec>30||ns>=UINT64_C(1000000000)||(sec==30&&ns))return X_EINVAL;uint64_t delta=sec*UINT64_C(1000000000)+ns;if(s->now>UINT64_MAX-delta)return X_EINVAL;deadline=s->now+delta;}
 struct node*n=&s->n[d->node];
 if(kind==PFW_V6_WAIT_READY){if(!v6_ready_kind(n->kind)||!v6_interest_mask(events)||max)return X_EINVAL;}
 else if(kind==PFW_V6_WAIT_EPOLL){if(n->kind!=PFW_VEPOLL||events||!max||max>PFW_V6_INTEREST_MAX)return X_EINVAL;}
 else if(kind==PFW_V6_WAIT_LOCK){if(events||max||!v6_exact_lock(s,d))return X_EACCES;}
 else return X_EINVAL;
 struct waitrec*w=&s->wait[role];if(!random_token(s,w->token,16))return X_ENOMEM;
 w->active=true;w->kind=kind;w->desc=(uint32_t)(d-s->d);w->events=events;w->max=max;w->deadline=deadline;d->refs++;memcpy(out,w->token,16);return 0;
}
static int wait_outcome(struct pfw_session*s,unsigned role,uint8_t*out,uint32_t*sz){
 struct waitrec*w=&s->wait[role];struct desc*d=&s->d[w->desc];*sz=0;
 if(w->kind==PFW_V6_WAIT_READY){uint32_t ev=ready_filter(v6_ready(s,d),w->events);if(ev||s->now>=w->deadline){p32(out,ev);*sz=4;return 0;}}
 else if(w->kind==PFW_V6_WAIT_EPOLL){int e=ep_collect(s,d,w->max,out,sz);if(e||u32(out))return e;if(s->now>=w->deadline)return 0;*sz=0;}
 else if(w->kind==PFW_V6_WAIT_LOCK){int e=lock_try(s,role,d);if(e!=X_EAGAIN)return e;if(s->now>=w->deadline)return PFW_V6_WAIT_TIMEOUT;}
 return PFW_V6_DEFERRED;
}
bool pfw_v6_collect_ready(struct pfw_session*s,const struct pfw_authenticated_peer*p,uint8_t*out,size_t cap,size_t*used){
 if(!used)return false;*used=0;int role=peer_role(s,p);if(role<0||s->protocol!=PFW_PROTOCOL_V6||!out||cap<PFW_FRAME_MAX)return false;
 struct waitrec*w=&s->wait[role];if(!w->active||!w->deferred)return true;uint32_t size=0;int e=wait_outcome(s,(unsigned)role,out+40,&size);
 if(e==PFW_V6_DEFERRED)return true;uint64_t seq=w->seq;wait_finish(s,(unsigned)role);
 if(e)size=0;memset(out,0,40);p32(out,PFW_FRAME_MAGIC);p16(out+4,PFW_PROTOCOL_V6);p16(out+6,PFW_V6_WAIT_RESUME);p64(out+8,seq);p32(out+16,8+size);p32(out+32,(uint32_t)e);p32(out+36,size);*used=40+size;return true;
}
static bool operation_v6(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
 *sz=0;int e=0;struct desc*d=NULL,*target=NULL;struct node*node;uint32_t done,ev;
 switch(op){
 case PFW_V6_SHUT_WR:
  if(n!=20||u32(b+16)!=1)return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];if(node->kind!=PFW_VSTREAM_ENDPOINT){e=X_EINVAL;break;}
  s->ipc[node->ipc].write_open[node->side]=false;break;
 case PFW_V6_WRITEV:
  if(n<18)return false;{uint16_t cnt=u16(b+16);if(!cnt||cnt>6||n<18u+4u*cnt)return false;uint32_t total=0;for(unsigned i=0;i<cnt;i++){uint32_t z=u32(b+18+4*i);if(z>PFW_IO_MAX-total)return false;total+=z;}if(n-18u-4u*cnt!=total)return false;
  e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];if(!ipc_kind(node->kind)){e=X_ENOTSUP;break;}
  if(node->kind==PFW_VSTREAM_ENDPOINT)e=v5_send(s,role,d,b+18+4*cnt,total,UINT32_MAX,&done);
  else if(total>PFW_V4_PIPE_BUF)e=X_ENOTSUP;else e=ipc_write(s,d,b+18+4*cnt,total,&done);if(!e){p32(out,done);*sz=4;}break;}
 case PFW_V6_POLL_ONE:
  if(n!=20||!v6_interest_mask(u32(b+16)))return false;e=getdesc(s,role,b,&d);if(e==X_EBADF){e=0;ev=PFW_V6_NVAL;}
  else if(e)break;else if(!v6_ready_kind(s->n[d->node].kind)){e=X_ENOTSUP;break;}else ev=ready_filter(v6_ready(s,d),u32(b+16));p32(out,ev);*sz=4;break;
 case PFW_V6_EPOLL_NEW:if(n!=4||u32(b)!=128)return false;e=ep_new(s,role,out);if(!e)*sz=16;break;
 case PFW_V6_EPOLL_CTL:if(n!=52)return false;e=getdesc(s,role,b,&d);if(!e)e=getdesc(s,role,b+16,&target);if(!e)e=ep_ctl(s,d,target,u32(b+32),u32(b+36),u32(b+40),u64(b+44));break;
 case PFW_V6_EPOLL_NOW:if(n!=20)return false;e=getdesc(s,role,b,&d);if(!e)e=ep_collect(s,d,u32(b+16),out,sz);break;
 case PFW_V6_LOCK_SET:if(n!=36)return false;if(u16(b+16)!=1||u16(b+18)!=0||u64(b+20)!=0||u64(b+28)!=1){e=X_EINVAL;break;}e=getdesc(s,role,b,&d);if(!e)e=lock_try(s,role,d);break;
 case PFW_V6_WAIT_ARM:if(n!=44)return false;e=wait_arm(s,role,b,out);if(!e)*sz=16;break;
 case PFW_V6_WAIT_RESUME:case PFW_V6_WAIT_CANCEL:
  if(n!=16)return false;{struct waitrec*w=&s->wait[role];if(!w->active||w->deferred||memcmp(w->token,b,16)){e=X_EBADF;break;}
   if(op==PFW_V6_WAIT_CANCEL){wait_finish(s,role);break;}
   e=wait_outcome(s,role,out,sz);if(e==PFW_V6_DEFERRED){w->deferred=true;w->seq=active_peer(s,role)->next;*sz=0;}else wait_finish(s,role);break;}
 case PFW_CLOSE:
  if(n!=16)return false;e=getdesc(s,role,b,&d);if(e)break;if(v6_wait_owns(s,role,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}
  {uint32_t ni=d->node;uint64_t id=s->n[ni].id;bool ok=operation_v5(s,role,op,b,n,out,sz,err);if(ok&&!*err)lock_close(s,role,ni,id);return ok;}
 case PFW_V2_DUP_REPLACE:
  if(n!=32)return false;{int a=findhandle(s,role,b),j=findhandle(s,role,b+16);if(a<0||j<0){e=X_EBADF;break;}uint32_t di=s->h[j].desc;
  if(v6_wait_owns(s,role,di)){e=PFW_V2_BUSY;break;}uint32_t ni=s->d[di].node;uint64_t id=s->n[ni].id;
  bool ok=operation_v5(s,role,op,b,n,out,sz,err);if(ok&&!*err&&a!=j)lock_close(s,role,ni,id);return ok;}
 case PFW_READ:case PFW_WRITE:case PFW_PREAD:case PFW_PWRITE:case PFW_LSEEK:case PFW_FTRUNCATE:case PFW_FSTAT:case PFW_V3_FSTAT_X86:case PFW_V3_FSTATFS:case PFW_TRANSFER_ISSUE:
  if(n<16)return false;e=getdesc(s,role,b,&d);if(e)break;if(s->n[d->node].kind==PFW_VEPOLL){e=X_ENOTSUP;break;}
  return operation_v5(s,role,op,b,n,out,sz,err);
 default:return operation_v5(s,role,op,b,n,out,sz,err);
 }
 if(e)*sz=0;*err=e;return true;
}
