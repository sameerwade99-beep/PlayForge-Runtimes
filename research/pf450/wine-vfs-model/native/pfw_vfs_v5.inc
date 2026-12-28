/* B1 fixed virtual listener and one-right ancillary records. Pure memory. */
#define V5_NONE UINT32_MAX
static bool v5_socket_kind(uint16_t k){return k==PFW_VUNBOUND_STREAM||k==PFW_VLISTENER||k==PFW_VSTREAM_ENDPOINT;}
static size_t v5_hex(char*p,uint64_t v){static const char digits[]="0123456789abcdef";char rev[16];size_t n=0;do{rev[n++]=digits[v&15u];v>>=4;}while(v);for(size_t i=0;i<n;i++)p[i]=rev[n-1-i];return n;}
static bool v5_init_server_dir(struct pfw_session*s){
 int i=findnode(s,"/runtime/prefix");if(i<0)return false;struct node*n=&s->n[i];if(!n->base||n->kind!=PFW_DIR||!n->prefix||!n->linked)return false;
 strcpy(s->server_dir,"/runtime/prefix/.wineserver/server-");size_t at=strlen(s->server_dir);
 at+=v5_hex(s->server_dir+at,v3_dev(n));s->server_dir[at++]='-';at+=v5_hex(s->server_dir+at,n->id);s->server_dir[at]=0;return true;
}
static bool v5_server_cwd(struct pfw_session*s,unsigned role){
 struct node*n=&s->n[s->cwd[role]];
 return n->used&&n->linked&&n->kind==PFW_DIR&&n->mode==0700&&!strcmp(n->path,s->server_dir);
}
static void v5_clear(struct pfw_session*s){wipe(s->ctrl,sizeof(s->ctrl));wipe(s->pending,sizeof(s->pending));s->pending_count=0;s->listener=s->socket_path=V5_NONE;s->listening=false;wipe(s->server_dir,sizeof(s->server_dir));}
static void v5_release_control(struct pfw_session*s,unsigned i){
 struct control*c=&s->ctrl[i];if(!c->active)return;uint32_t held=c->held;wipe(c,sizeof(*c));if(held!=V5_NONE)drop(s,held);
}
static void v5_drop_controls(struct pfw_session*s,unsigned pair,unsigned side){
 for(unsigned i=0;i<PFW_V5_CONTROLS;i++)if(s->ctrl[i].active&&s->ctrl[i].pair==pair&&s->ctrl[i].side==side)v5_release_control(s,i);
}
static void v5_drop_node(struct pfw_session*s,struct node*n){
 uint32_t ni=(uint32_t)(n-s->n);
 if(n->kind==PFW_VLISTENER&&s->listener==ni){
  s->listener=V5_NONE;s->listening=false;
  while(s->pending_count){uint32_t d=s->pending[--s->pending_count];drop(s,d);}
 }else if(n->kind==PFW_VSOCKET_PATH&&s->socket_path==ni)s->socket_path=V5_NONE;
}
static int v5_new_socket(struct pfw_session*s,unsigned role,uint32_t flags,uint8_t*out){
 if(flags)return X_EINVAL;unsigned i=0;while(i<PFW_NODES_MAX&&s->n[i].used)i++;if(i==PFW_NODES_MAX)return X_ENOSPC;
 struct node*n=&s->n[i];*n=(struct node){.used=true,.kind=PFW_VUNBOUND_STREAM,.mode=0600,.id=s->serial++};
 int e=open_desc(s,role,i,PFW_O_RDWR,out);if(e)gc(s,i);return e;
}
static int v5_bind(struct pfw_session*s,unsigned role,struct desc*d,uint32_t channel){
 struct node*n=&s->n[d->node];if(role!=1||channel!=PFW_V5_CHANNEL||!v5_server_cwd(s,role))return X_EACCES;
 if(n->kind!=PFW_VUNBOUND_STREAM)return X_EINVAL;if(s->listener!=V5_NONE||s->socket_path!=V5_NONE)return X_EADDRINUSE;
 char path[PFW_PATH_CAP];strcpy(path,s->server_dir);strcat(path,"/socket");uint32_t idx;
 int e=newnode(s,path,PFW_VSOCKET_PATH,(uint16_t)(0777&~s->umask[role]),0,&idx);if(e)return e;
 parent_changed(s,path,NULL);n->kind=PFW_VLISTENER;s->listener=d->node;s->socket_path=idx;return 0;
}
static int v5_connect(struct pfw_session*s,unsigned role,struct desc*d,uint32_t channel){
 if(role!=0||channel!=PFW_V5_CHANNEL||!v5_server_cwd(s,role))return X_EACCES;
 struct node*n=&s->n[d->node];if(n->kind!=PFW_VUNBOUND_STREAM)return X_EINVAL;
 if(s->socket_path==V5_NONE||!s->n[s->socket_path].linked)return X_ENOENT;
 if(s->listener==V5_NONE||!s->listening)return X_ECONNREFUSED;
 if(s->pending_count>=PFW_V5_BACKLOG)return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 if(s->stream_count>=PFW_V4_STREAM_MAX||2u*PFW_V4_QUEUE_BYTES>PFW_V4_QUEUE_TOTAL-s->queue_bytes)return X_ENOSPC;
 unsigned ni=0,di=0,ix=0;while(ni<PFW_NODES_MAX&&s->n[ni].used)ni++;while(di<MAX_DESC&&s->d[di].used)di++;while(ix<PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX&&s->ipc[ix].used)ix++;
 if(ni==PFW_NODES_MAX||ix==PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX)return X_ENOSPC;if(di==MAX_DESC)return X_EMFILE;
 uint8_t*a=calloc(1,PFW_V4_QUEUE_BYTES),*b=calloc(1,PFW_V4_QUEUE_BYTES);if(!a||!b){free(a);free(b);return X_ENOMEM;}
 struct ipc_pair*p=&s->ipc[ix];p->used=p->stream=p->alive[0]=p->alive[1]=p->write_open[0]=p->write_open[1]=true;p->node[0]=d->node;p->node[1]=ni;p->q[0].buf=a;p->q[1].buf=b;
 s->queue_bytes+=2u*PFW_V4_QUEUE_BYTES;s->stream_count++;
 n->kind=PFW_VSTREAM_ENDPOINT;n->ipc=(uint16_t)ix;n->side=0;p->identity=n->id;
 s->n[ni]=(struct node){.used=true,.kind=PFW_VSTREAM_ENDPOINT,.mode=0600,.id=s->serial++,.ipc=(uint16_t)ix,.side=1,.refs=1};
 s->d[di]=(struct desc){.used=true,.access=PFW_O_RDWR,.node=ni,.refs=1,.gen=++s->desc_serial};s->pending[s->pending_count++]=di;return 0;
}
static int v5_accept(struct pfw_session*s,unsigned role,struct desc*d,uint8_t*out){
 if(role!=1||d->node!=s->listener||s->n[d->node].kind!=PFW_VLISTENER||!s->listening)return X_EACCES;
 if(!s->pending_count)return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 uint32_t di=s->pending[0];int e=addhandle(s,role,di,false,out);if(e)return e;
 memmove(s->pending,s->pending+1,(--s->pending_count)*sizeof(s->pending[0]));drop(s,di);return 0;
}
static int v5_control_free(struct pfw_session*s){for(unsigned i=0;i<PFW_V5_CONTROLS;i++)if(!s->ctrl[i].active)return (int)i;return -1;}
static bool v5_safe_right(struct pfw_session*s,struct node*sender,uint32_t di){
 struct node*n=&s->n[s->d[di].node];
 if(regular_dir(n)||n->kind==PFW_NX_SECTION||n->kind==PFW_VPIPE_READ||n->kind==PFW_VPIPE_WRITE)return true;
 if(n->kind!=PFW_VSTREAM_ENDPOINT||n->ipc==sender->ipc)return false;
 /* Strict distinct fresh stream pair, no queued records or outstanding
  * control ref to that pair. This forbids reference cycles. */
 struct ipc_pair*p=&s->ipc[n->ipc];if(!p->alive[0]||!p->alive[1]||p->q[0].used||p->q[1].used)return false;
 for(unsigned i=0;i<PFW_V5_CONTROLS;i++){struct control*c=&s->ctrl[i];if(!c->active)continue;if(c->pair==n->ipc)return false;
  if(c->held!=V5_NONE){struct node*x=&s->n[s->d[c->held].node];if(x->kind==PFW_VSTREAM_ENDPOINT&&x->ipc==n->ipc)return false;}}
 return true;
}
static int v5_send(struct pfw_session*s,unsigned role,struct desc*d,const uint8_t*data,uint32_t count,uint32_t held,uint32_t*done){
 struct node*n=&s->n[d->node];if(n->kind!=PFW_VSTREAM_ENDPOINT)return X_EINVAL;
 struct ipc_pair*p=&s->ipc[n->ipc];unsigned dest=1u-n->side;*done=0;
 if(!count)return held==V5_NONE?0:X_EINVAL;if(!p->alive[dest]||(s->protocol==PFW_PROTOCOL_V6&&!p->write_open[n->side]))return X_EPIPE;
 struct node*peer=&s->n[p->node[dest]];struct fifo*q=&p->q[dest];uint32_t room=PFW_V4_QUEUE_BYTES-q->used;
 if(!room||(held!=V5_NONE&&room<count))return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 bool record=held!=V5_NONE||peer->passcred;int ci=-1;
 if(record){bool recipient=false;for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(s->h[i].used&&s->h[i].role==1u-role&&s->d[s->h[i].desc].node==p->node[dest]){recipient=true;break;}if(!recipient)return X_EACCES;ci=v5_control_free(s);if(ci<0)return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;}
 uint32_t k=room<count?room:count;if(q->write_pos>UINT64_MAX-k)return X_EFBIG;
 if(record){struct control*c=&s->ctrl[ci];*c=(struct control){.active=true,.cred=peer->passcred,.pair=n->ipc,.side=(uint8_t)dest,.sender=(uint8_t)role,.held=held,.anchor=q->write_pos,.end=q->write_pos+k};
  if(held!=V5_NONE)s->d[held].refs++;}
 fifo_put(q,data,k);n->ever_data=peer->ever_data=true;*done=k;return 0;
}
static int v5_recv(struct pfw_session*s,unsigned role,struct desc*d,uint32_t count,uint32_t cap,bool recvmsg,uint32_t flags,uint8_t*out,uint32_t*sz){
 struct node*n=&s->n[d->node];if(n->kind!=PFW_VSTREAM_ENDPOINT)return X_EINVAL;
 uint32_t di=(uint32_t)(d-s->d);if(count>(recvmsg?PFW_V5_RECV_MAX:PFW_IO_MAX-20u)||cap>PFW_V5_CONTROL_MAX)return X_EINVAL;
 if(s->iotx[role].active||s->tx[role].active||io_pending(s,di))return PFW_V2_BUSY;
 struct ipc_pair*p=&s->ipc[n->ipc];struct fifo*q=&p->q[n->side];
 if(!q->used&&count&&p->alive[1u-n->side]&&(s->protocol!=PFW_PROTOCOL_V6||p->write_open[1u-n->side]))return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 if(count>q->used)count=q->used;
 uint64_t mask=0,pos=q->read_pos,end=pos+count;
 int first=-1,right=-1;
 /* Coalesce adjacent same-role credential-only ranges. Stop on first rights
  * barrier, and keep credentials for any partially consumed record tail. */
 for(unsigned rounds=0;rounds<PFW_V5_CONTROLS;rounds++){
  int ci=-1;for(unsigned i=0;i<PFW_V5_CONTROLS;i++){struct control*x=&s->ctrl[i];if((mask&(UINT64_C(1)<<i))||!x->active||x->pair!=n->ipc||x->side!=n->side||x->anchor>=end)continue;if(ci<0||x->anchor<s->ctrl[ci].anchor)ci=(int)i;}
  if(ci<0)break;struct control*x=&s->ctrl[ci];
  if(x->anchor<pos||x->end<=x->anchor||x->end>q->write_pos||(!x->cred&&x->held==V5_NONE))return X_EINVAL;
  if(x->sender==role)return X_EACCES;
  if(first>=0&&x->sender!=s->ctrl[first].sender){end=x->anchor;break;}
  if(first<0)first=ci;mask|=UINT64_C(1)<<ci;
  if(x->held!=V5_NONE){right=ci;if(end>x->end)end=x->end;break;}
 }
 count=(uint32_t)(end-pos);if(count&&n->passcred&&first<0)return X_EINVAL;
 struct control*c=first>=0?&s->ctrl[first]:NULL,*rc=right>=0?&s->ctrl[right]:NULL;
 uint32_t credlen=0,rightlen=0,used=0,msgflags=0,slot=V5_NONE;
 if(recvmsg&&c){
  if(n->passcred&&c->cred){if(cap<28){msgflags|=PFW_V5_MSG_CTRUNC;if(cap>=16){credlen=cap;used=cap;}}
   else{credlen=28;used=cap<32?cap:32;}}
  if(rc){uint32_t remain=cap-used;if(remain<20)msgflags|=PFW_V5_MSG_CTRUNC;
   else{rightlen=20;used+=remain<24?remain:24;uint8_t token[16];int e=addhandle(s,role,rc->held,(flags&PFW_V5_MSG_CMSG_CLOEXEC)!=0,token);if(e)return e;int h=findhandle(s,role,token);wipe(token,sizeof(token));if(h<0)return X_EINVAL;slot=(uint32_t)h;}}
 }
 struct io_tx*t=&s->iotx[role];if(!random_token(s,t->token,16)){if(slot!=V5_NONE){uint32_t hd=s->h[slot].desc;wipe(&s->h[slot],sizeof(s->h[slot]));drop(s,hd);}return X_ENOMEM;}
 t->active=true;t->v5=true;t->recvmsg=recvmsg;t->desc=di;t->total=count;t->start=q->head;t->control=right>=0?(uint32_t)right:V5_NONE;t->ctrl_mask=mask;t->reserved=slot;d->refs++;
 if(recvmsg){memset(out,0,PFW_V5_CTRL_PLAN);memcpy(out,t->token,16);p32(out+16,count);p32(out+20,used);p32(out+24,msgflags);p32(out+28,credlen);p32(out+32,rightlen);
  if(credlen>16){uint8_t cred[12];p32(cred,2001u+c->sender);p32(cred+4,1001);p32(cred+8,1001);uint32_t k=credlen-16;if(k>12)k=12;memcpy(out+36,cred,k);}
  if(count)fifo_copy(q,out+PFW_V5_CTRL_PLAN,count);*sz=PFW_V5_CTRL_PLAN+count;
 }else{memcpy(out,t->token,16);p32(out+16,count);if(count)fifo_copy(q,out+20,count);*sz=20+count;}return 0;
}
static int v5_end(struct pfw_session*s,unsigned role,const uint8_t*b,bool commit,bool recvmsg,uint8_t*out,uint32_t*sz){
 struct io_tx*t=&s->iotx[role];if(!t->active||!t->v5||t->recvmsg!=recvmsg||memcmp(t->token,b,16))return X_EBADF;
 uint32_t di=t->desc;struct node*n=&s->n[s->d[di].node];struct fifo*q=&s->ipc[n->ipc].q[n->side];
 if(commit){
  if(q->head!=t->start||q->used<t->total)return X_EINVAL;
  for(unsigned i=0;i<PFW_V5_CONTROLS;i++)if(t->ctrl_mask&(UINT64_C(1)<<i)){struct control*c=&s->ctrl[i];
   if(!c->active||c->pair!=n->ipc||c->side!=n->side||c->anchor<q->read_pos||c->anchor-q->read_pos>=t->total)return X_EINVAL;}
  fifo_consume(q,t->total);
  if(t->reserved!=V5_NONE){memcpy(out,s->h[t->reserved].token,16);*sz=16;}
  for(unsigned i=0;i<PFW_V5_CONTROLS;i++)if(t->ctrl_mask&(UINT64_C(1)<<i)){struct control*c=&s->ctrl[i];uint32_t held=c->held;c->held=V5_NONE;
   if(c->cred&&q->read_pos<c->end)c->anchor=q->read_pos;else wipe(c,sizeof(*c));
   if(held!=V5_NONE)drop(s,held);}

 }else if(t->reserved!=V5_NONE){uint32_t hd=s->h[t->reserved].desc;wipe(&s->h[t->reserved],sizeof(s->h[t->reserved]));drop(s,hd);}
 wipe(t,sizeof(*t));drop(s,di);return 0;
}
static bool operation_v5(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
 *sz=0;int e=0,j;uint32_t flags,held,done,count,cap;struct desc*d=NULL;struct node*node;size_t at;char path[PFW_PATH_CAP],p[PFW_PATH_CAP];
 switch(op){
 case PFW_V5_SOCKET_NEW:if(n!=4)return false;e=v5_new_socket(s,role,u32(b),out);if(!e)*sz=16;break;
 case PFW_V5_PASSCRED:
  if(n!=20)return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];flags=u32(b+16);
  if(flags>1||(node->kind!=PFW_VUNBOUND_STREAM&&node->kind!=PFW_VSTREAM_ENDPOINT)){e=X_EINVAL;break;}
  if(io_pending(s,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}
  if(flags&&!node->passcred&&node->ever_data){e=X_EINVAL;break;}
  if(!flags&&node->passcred&&node->kind==PFW_VSTREAM_ENDPOINT&&s->ipc[node->ipc].q[node->side].used){e=PFW_V2_BUSY;break;}
  node->passcred=flags!=0;break;
 case PFW_V5_BIND:case PFW_V5_CONNECT:case PFW_V5_LISTEN:
  if(n!=20)return false;e=getdesc(s,role,b,&d);if(e)break;
  if(op==PFW_V5_BIND)e=v5_bind(s,role,d,u32(b+16));else if(op==PFW_V5_CONNECT)e=v5_connect(s,role,d,u32(b+16));
  else if(role!=1||d->node!=s->listener||s->n[d->node].kind!=PFW_VLISTENER||u32(b+16)!=PFW_V5_BACKLOG)e=X_EINVAL;
  else s->listening=true;break;
 case PFW_V5_ACCEPT:if(n!=16)return false;e=getdesc(s,role,b,&d);if(!e)e=v5_accept(s,role,d,out);if(!e)*sz=16;break;
 case PFW_V5_SEND_RIGHT:
  if(n<36||u32(b+32)!=n-36)return false;count=u32(b+32);if(count!=(role?4u:8u)){e=X_EINVAL;break;}
  e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];if(node->kind!=PFW_VSTREAM_ENDPOINT){e=X_EINVAL;break;}
  j=findhandle(s,role,b+16);if(j<0){e=X_EBADF;break;}held=s->h[j].desc;
  if(!v5_safe_right(s,node,held)){e=X_EACCES;break;}
  e=v5_send(s,role,d,b+36,count,held,&done);if(!e){p32(out,done);*sz=4;}break;
 case PFW_V5_RECV_PREPARE:
  if(n!=28)return false;e=getdesc(s,role,b,&d);if(e)break;count=u32(b+16);cap=u32(b+20);flags=u32(b+24);
  if(flags!=0&&flags!=PFW_V5_MSG_CMSG_CLOEXEC){e=X_EINVAL;break;}
  e=v5_recv(s,role,d,count,cap,true,flags,out,sz);break;
 case PFW_V5_RECV_COMMIT:case PFW_V5_RECV_ABORT:
  if(n!=16)return false;e=v5_end(s,role,b,op==PFW_V5_RECV_COMMIT,true,out,sz);break;
 case PFW_V4_READ_PREPARE:
  if(n!=20)return false;e=getdesc(s,role,b,&d);if(e)break;
  if(s->n[d->node].kind==PFW_VSTREAM_ENDPOINT){e=v5_recv(s,role,d,u32(b+16),0,false,0,out,sz);break;}
  return operation_v4(s,role,op,b,n,out,sz,err);
 case PFW_V4_READ_COMMIT:case PFW_V4_READ_ABORT:
  if(n!=16)return false;if(s->iotx[role].active&&s->iotx[role].v5){e=v5_end(s,role,b,op==PFW_V4_READ_COMMIT,false,out,sz);break;}
  return operation_v4(s,role,op,b,n,out,sz,err);
 case PFW_WRITE:
  if(n<20||u32(b+16)>PFW_IO_MAX||n-20!=u32(b+16))return false;e=getdesc(s,role,b,&d);if(e)break;
  if(s->n[d->node].kind==PFW_VSTREAM_ENDPOINT){e=v5_send(s,role,d,b+20,u32(b+16),V5_NONE,&done);if(!e){p32(out,done);*sz=4;}break;}
  if(v5_socket_kind(s->n[d->node].kind)){e=X_ENOTSUP;break;}return operation_v4(s,role,op,b,n,out,sz,err);
 case PFW_V3_CHMOD_MODE:case PFW_UNLINKAT:
  at=op==PFW_UNLINKAT?16:20;if(n<at+2||!patharg(b,n,&at,p)||at!=n)return false;
  e=resolve(s,role,b,p,false,op==PFW_V3_CHMOD_MODE,path);if(e)break;j=findnode(s,path);if(j<0){e=X_ENOENT;break;}
  node=&s->n[j];if(node->kind!=PFW_VSOCKET_PATH)return operation_v4(s,role,op,b,n,out,sz,err);
  if(role!=1||!v5_server_cwd(s,role)||(uint32_t)j!=s->socket_path){e=X_EACCES;break;}
  if(op==PFW_V3_CHMOD_MODE){if(u32(b+16)!=0600){e=X_EINVAL;break;}node->mode=0600;touch_ctime(node);}
  else{node->linked=false;parent_changed(s,path,NULL);gc(s,(uint32_t)j);}break;
 case PFW_V2_GET_FD_FLAGS:case PFW_V2_SET_FD_FLAGS:case PFW_V2_GET_STATUS:case PFW_V2_SET_STATUS:
  if(n!=((op==PFW_V2_GET_FD_FLAGS||op==PFW_V2_GET_STATUS)?16u:20u))return false;
  j=findhandle(s,role,b);if(j<0){e=X_EBADF;break;}d=&s->d[s->h[j].desc];node=&s->n[d->node];
  if(node->kind!=PFW_VUNBOUND_STREAM&&node->kind!=PFW_VLISTENER)return operation_v4(s,role,op,b,n,out,sz,err);
  if(op==PFW_V2_GET_FD_FLAGS){p32(out,s->h[j].cloexec);*sz=4;}else if(op==PFW_V2_SET_FD_FLAGS){if(u32(b+16)>1)e=X_EINVAL;else s->h[j].cloexec=u32(b+16)!=0;}
  else if(op==PFW_V2_GET_STATUS){p32(out,PFW_O_RDWR|(d->nonblock?PFW_V2_O_NONBLOCK:0));*sz=4;}
  else{flags=u32(b+16);if(flags&~(3u|PFW_V2_O_NONBLOCK)||(flags&3u)==3)e=X_EINVAL;else d->nonblock=(flags&PFW_V2_O_NONBLOCK)!=0;}break;
 case PFW_READ:case PFW_PREAD:case PFW_PWRITE:case PFW_LSEEK:case PFW_FTRUNCATE:case PFW_FSTAT:case PFW_V3_FSTATFS:case PFW_V3_FSTAT_X86:
  if((op==PFW_READ&&(n!=20||u32(b+16)>PFW_IO_MAX))||(op==PFW_PREAD&&(n!=28||u32(b+24)>PFW_IO_MAX))||(op==PFW_PWRITE&&(n<28||u32(b+24)>PFW_IO_MAX||n-28!=u32(b+24)))||(op==PFW_LSEEK&&(n!=28||u32(b+24)>2))||(op==PFW_FTRUNCATE&&n!=24)||((op==PFW_FSTAT||op==PFW_V3_FSTATFS||op==PFW_V3_FSTAT_X86)&&n!=16))return false;
  e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];if(node->kind==PFW_VUNBOUND_STREAM||node->kind==PFW_VLISTENER){e=op==PFW_PREAD||op==PFW_PWRITE||op==PFW_LSEEK?X_ESPIPE:op==PFW_FTRUNCATE?X_EINVAL:X_ENOTSUP;break;}
  return operation_v4(s,role,op,b,n,out,sz,err);
 case PFW_TRANSFER_ISSUE:
  if(n!=20)return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];if(node->kind==PFW_VUNBOUND_STREAM||node->kind==PFW_VLISTENER){e=X_EACCES;break;}
  return operation_v4(s,role,op,b,n,out,sz,err);
 default:return operation_v4(s,role,op,b,n,out,sz,err);
 }
 if(e)*sz=0;*err=e;return true;
}
