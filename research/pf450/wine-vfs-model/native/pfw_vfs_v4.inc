/* V4 bounded virtual FIFO and bulk immutable output snapshots, no host IO. */
static bool ipc_kind(uint16_t k){return k==PFW_VPIPE_READ||k==PFW_VPIPE_WRITE||k==PFW_VSTREAM_ENDPOINT;}
static void ipc_free_queue(struct pfw_session*s,struct fifo*q){if(q->buf){wipe(q->buf,PFW_V4_QUEUE_BYTES);free(q->buf);s->queue_bytes-=PFW_V4_QUEUE_BYTES;}memset(q,0,sizeof(*q));}
static void ipc_drop_endpoint(struct pfw_session*s,struct node*n){
 struct ipc_pair*p=&s->ipc[n->ipc];unsigned side=n->side;
 if(!p->used||side>1||!p->alive[side])return; /* internal invariant checked by construction */
 p->alive[side]=false;if(s->protocol>=PFW_PROTOCOL_V5)v5_drop_controls(s,n->ipc,side);ipc_free_queue(s,&p->q[side]);
 if(!p->alive[0]&&!p->alive[1]){ipc_free_queue(s,&p->q[0]);ipc_free_queue(s,&p->q[1]);if(p->stream)s->stream_count--;else s->pipe_count--;memset(p,0,sizeof(*p));}
}
static void v4_clear(struct pfw_session*s){
 for(unsigned i=0;i<2;i++){struct io_tx*t=&s->iotx[i];if(t->data){wipe(t->data,t->alloc);free(t->data);}wipe(t,sizeof(*t));}
 for(unsigned i=0;i<PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX;i++){ipc_free_queue(s,&s->ipc[i].q[0]);ipc_free_queue(s,&s->ipc[i].q[1]);}
 wipe(s->ipc,sizeof(s->ipc));s->queue_bytes=s->pipe_count=s->stream_count=0;
}
static bool io_pending(struct pfw_session*s,uint32_t di){
 for(unsigned i=0;i<2;i++)if(s->iotx[i].active&&s->iotx[i].desc==di)return true;
 return false;
}
static bool v4_tx_token_used(struct pfw_session*s,const uint8_t*t){
 for(unsigned i=0;i<2;i++)if(s->iotx[i].active&&!memcmp(t,s->iotx[i].token,16))return true;
 return false;
}
static int pair_new(struct pfw_session*s,unsigned role,bool stream,uint32_t flags,uint8_t*out){
 if(flags&~(PFW_O_CLOEXEC|PFW_V2_O_NONBLOCK))return X_EINVAL;
 unsigned need=stream?2:1;
 if((stream?s->stream_count>=PFW_V4_STREAM_MAX:s->pipe_count>=PFW_V4_PIPE_MAX)||need*PFW_V4_QUEUE_BYTES>PFW_V4_QUEUE_TOTAL-s->queue_bytes)return X_ENOSPC;
 unsigned ni[2],slots=0,ds=0;for(unsigned i=0;i<PFW_NODES_MAX&&slots<2;i++)if(!s->n[i].used)ni[slots++]=i;
 if(slots!=2)return X_ENOSPC;
 slots=0;for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(!s->h[i].used)slots++;
 for(unsigned i=0;i<MAX_DESC;i++)if(!s->d[i].used)ds++;
 if(slots<2||ds<2)return X_EMFILE;
 unsigned ix=0;while(ix<PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX&&s->ipc[ix].used)ix++;
 if(ix==PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX)return X_ENOSPC;
 uint8_t*one=calloc(1,PFW_V4_QUEUE_BYTES),*two=stream?calloc(1,PFW_V4_QUEUE_BYTES):NULL;
 if(!one||(stream&&!two)){free(one);free(two);return X_ENOMEM;}
 struct ipc_pair*p=&s->ipc[ix];p->used=true;p->stream=stream;p->alive[0]=p->alive[1]=true;p->write_open[0]=p->write_open[1]=true;p->q[0].buf=one;p->q[1].buf=two;p->node[0]=ni[0];p->node[1]=ni[1];
 s->queue_bytes+=need*PFW_V4_QUEUE_BYTES;if(stream)s->stream_count++;else s->pipe_count++;
 for(unsigned i=0;i<2;i++){struct node*n=&s->n[ni[i]];*n=(struct node){.used=true,.kind=stream?PFW_VSTREAM_ENDPOINT:(i?PFW_VPIPE_WRITE:PFW_VPIPE_READ),.mode=0600,.id=s->serial++,.ipc=(uint16_t)ix,.side=(uint8_t)i};}
 p->identity=s->n[ni[0]].id;
 int e=open_desc(s,role,ni[0],flags|(stream?PFW_O_RDWR:PFW_O_RDONLY),out);
 if(!e){e=open_desc(s,role,ni[1],flags|(stream?PFW_O_RDWR:PFW_O_WRONLY),out+16);if(e){int j=findhandle(s,role,out);uint32_t di=s->h[j].desc;wipe(&s->h[j],sizeof(s->h[j]));drop(s,di);}}
 if(e){gc(s,ni[0]);gc(s,ni[1]);wipe(out,32);}
 return e;
}
static void fifo_copy(const struct fifo*q,uint8_t*out,uint32_t n){uint32_t first=PFW_V4_QUEUE_BYTES-q->head;if(first>n)first=n;memcpy(out,q->buf+q->head,first);if(n>first)memcpy(out+first,q->buf,n-first);}
static void fifo_put(struct fifo*q,const uint8_t*in,uint32_t n){uint32_t at=(q->head+q->used)%PFW_V4_QUEUE_BYTES,first=PFW_V4_QUEUE_BYTES-at;if(first>n)first=n;memcpy(q->buf+at,in,first);if(n>first)memcpy(q->buf,in+first,n-first);q->used+=n;q->write_pos+=n;}
static void fifo_consume(struct fifo*q,uint32_t n){uint32_t first=PFW_V4_QUEUE_BYTES-q->head;if(first>n)first=n;wipe(q->buf+q->head,first);if(n>first)wipe(q->buf,n-first);q->head=(q->head+n)%PFW_V4_QUEUE_BYTES;q->used-=n;q->read_pos+=n;}
static int ipc_write(struct pfw_session*s,struct desc*d,const uint8_t*in,uint32_t count,uint32_t*done){
 struct node*n=&s->n[d->node];if(n->kind==PFW_VPIPE_READ)return X_EBADF;
 struct ipc_pair*p=&s->ipc[n->ipc];unsigned dest=p->stream?(1u-n->side):0u;
 *done=0;if(!count)return 0;
 if(!p->alive[dest]||(s->protocol==PFW_PROTOCOL_V6&&p->stream&&!p->write_open[n->side]))return X_EPIPE;
 if(!p->stream&&count>PFW_V4_PIPE_BUF)return X_EINVAL; /* larger pipe writes not implemented */
 struct fifo*q=&p->q[dest];uint32_t room=PFW_V4_QUEUE_BYTES-q->used;
 if(!room||(!p->stream&&room<count))return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 uint32_t k=count<room?count:room;if(q->write_pos>UINT64_MAX-k)return X_EFBIG;fifo_put(q,in,k);*done=k;return 0;
}
static int ipc_prep(struct pfw_session*s,unsigned role,const uint8_t*b,uint8_t*out,uint32_t*sz){
 struct desc*d;int e=getdesc(s,role,b,&d);if(e)return e;struct node*n=&s->n[d->node];
 if(!ipc_kind(n->kind)||n->kind==PFW_VPIPE_WRITE)return X_EBADF;
 uint32_t di=(uint32_t)(d-s->d),count=u32(b+16);if(count>PFW_IO_MAX-20u)return X_EINVAL;
 if(s->iotx[role].active||s->tx[role].active||io_pending(s,di))return PFW_V2_BUSY;
 struct ipc_pair*p=&s->ipc[n->ipc];unsigned side=n->side;struct fifo*q=&p->q[side];
 if(!q->used&&count&&p->alive[1u-side]&&(!p->stream||s->protocol!=PFW_PROTOCOL_V6||p->write_open[1u-side]))return d->nonblock?X_EAGAIN:PFW_V4_WOULD_BLOCK;
 if(count>q->used)count=q->used;struct io_tx*t=&s->iotx[role];if(!random_token(s,t->token,16))return X_ENOMEM;
 t->active=true;t->desc=di;t->total=count;t->start=q->head;t->bulk=false;d->refs++;
 memcpy(out,t->token,16);p32(out+16,count);if(count)fifo_copy(q,out+20,count);*sz=20+count;return 0;
}
static int bulk_prep(struct pfw_session*s,unsigned role,const uint8_t*b,uint8_t*out,uint32_t*sz){
 struct desc*d;int e=getdesc(s,role,b,&d);if(e)return e;struct node*n=&s->n[d->node];
 if(!regular_dir(n)||n->kind==PFW_DIR||d->access==PFW_O_WRONLY)return X_EBADF;
 uint32_t di=(uint32_t)(d-s->d),count=u32(b+25);uint64_t off=b[16]?u64(b+17):d->off;
 if(count>PFW_V4_BULK_MAX||off>PFW_FILE_MAX||(!b[16]&&u64(b+17)))return X_EINVAL;
 if(s->iotx[role].active||s->tx[role].active||io_pending(s,di))return PFW_V2_BUSY;
 uint32_t total=0;if(off<n->size){uint64_t avail=n->size-off;total=(uint32_t)(avail<count?avail:count);}
 uint8_t*data=total?malloc(total):NULL;if(total&&!data)return X_ENOMEM;
 uint32_t at=0;while(at<total){uint32_t k=total-at;if(k>PFW_IO_MAX)k=PFW_IO_MAX;uint32_t got=0;e=readnode(s,n,off+at,k,data+at,&got);if(e||got!=k){wipe(data,total);free(data);return e?e:X_EINVAL;}at+=got;}
 struct io_tx*t=&s->iotx[role];if(!random_token(s,t->token,16)){wipe(data,total);free(data);return X_ENOMEM;}
 t->active=true;t->bulk=true;t->positional=b[16]!=0;t->desc=di;t->start=off;t->total=t->alloc=total;t->data=data;d->refs++;
 memcpy(out,t->token,16);p32(out+16,total);*sz=20;return 0;
}
static int bulk_chunk(struct pfw_session*s,unsigned role,const uint8_t*b,uint8_t*out,uint32_t*sz){
 struct io_tx*t=&s->iotx[role];if(!t->active||!t->bulk||memcmp(t->token,b,16))return X_EBADF;
 uint32_t off=u32(b+16),n=u32(b+20);if(off!=t->sent||!n||n>PFW_IO_MAX||n>t->total-off)return X_EINVAL;
 memcpy(out,t->data+off,n);t->sent+=n;*sz=n;return 0;
}
static int io_end(struct pfw_session*s,unsigned role,const uint8_t*b,bool commit){
 struct io_tx*t=&s->iotx[role];if(!t->active||memcmp(t->token,b,16))return X_EBADF;
 uint32_t di=t->desc;struct desc*d=&s->d[di];struct node*n=&s->n[d->node];
 if(commit){
  if(t->bulk){if(t->sent!=t->total||(!t->positional&&d->off!=t->start))return X_EINVAL;if(!t->positional)d->off+=t->total;if(t->total&&n->atime<UINT64_MAX)n->atime++;}
  else{struct fifo*q=&s->ipc[n->ipc].q[n->side];if(q->head!=t->start||q->used<t->total)return X_EINVAL;fifo_consume(q,t->total);}
 }
 if(t->data){wipe(t->data,t->alloc);free(t->data);}wipe(t,sizeof(*t));drop(s,di);return 0;
}
static bool operation_v4(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
 *sz=0;int e=0,h;struct desc*d=NULL;struct node*node;uint32_t count,done,flags;
 switch(op){
 case PFW_V4_PIPE_NEW:case PFW_V4_STREAM_PAIR:if(n!=4)return false;e=pair_new(s,role,op==PFW_V4_STREAM_PAIR,u32(b),out);if(!e)*sz=32;break;
 case PFW_V4_READ_PREPARE:if(n!=20)return false;e=ipc_prep(s,role,b,out,sz);break;
 case PFW_V4_BULK_PREPARE:if(n!=29||b[16]>1)return false;e=bulk_prep(s,role,b,out,sz);break;
 case PFW_V4_BULK_CHUNK:if(n!=24)return false;e=bulk_chunk(s,role,b,out,sz);break;
 case PFW_V4_READ_COMMIT:case PFW_V4_READ_ABORT:if(n!=16)return false;e=io_end(s,role,b,op==PFW_V4_READ_COMMIT);break;
 case PFW_WRITE:
  if(n<20||u32(b+16)>PFW_IO_MAX||n-20!=u32(b+16))return false;
  e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];
  if(!ipc_kind(node->kind)){if(io_pending(s,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}return operation_v3(s,role,op,b,n,out,sz,err);}
  count=u32(b+16);e=ipc_write(s,d,b+20,count,&done);if(!e){p32(out,done);*sz=4;}break;
 case PFW_READ:case PFW_PREAD:case PFW_PWRITE:case PFW_LSEEK:case PFW_FTRUNCATE:case PFW_FSTAT:case PFW_V3_FSTAT_X86:case PFW_V3_FSTATFS:
  if((op==PFW_READ&&(n!=20||u32(b+16)>PFW_IO_MAX))||(op==PFW_PREAD&&(n!=28||u32(b+24)>PFW_IO_MAX))||(op==PFW_PWRITE&&(n<28||u32(b+24)>PFW_IO_MAX||n-28!=u32(b+24)))||(op==PFW_LSEEK&&(n!=28||u32(b+24)>2))||(op==PFW_FTRUNCATE&&n!=24)||((op==PFW_FSTAT||op==PFW_V3_FSTAT_X86||op==PFW_V3_FSTATFS)&&n!=16))return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];
  if(ipc_kind(node->kind)){e=op==PFW_PREAD||op==PFW_PWRITE||op==PFW_LSEEK?X_ESPIPE:op==PFW_FTRUNCATE?X_EINVAL:X_ENOTSUP;break;}
  if(io_pending(s,(uint32_t)(d-s->d))&&(op==PFW_READ||op==PFW_PREAD||op==PFW_PWRITE||op==PFW_LSEEK||op==PFW_FTRUNCATE)){e=PFW_V2_BUSY;break;}
  return operation_v3(s,role,op,b,n,out,sz,err);
 case PFW_CLOSE:
  if(n!=16)return false;e=getdesc(s,role,b,&d);if(e)break;if(io_pending(s,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}return operation_v3(s,role,op,b,n,out,sz,err);
 case PFW_V2_GET_FD_FLAGS:case PFW_V2_SET_FD_FLAGS:case PFW_V2_GET_STATUS:case PFW_V2_SET_STATUS:
  if(n!=((op==PFW_V2_GET_FD_FLAGS||op==PFW_V2_GET_STATUS)?16u:20u))return false;
  h=findhandle(s,role,b);if(h<0){e=X_EBADF;break;}d=&s->d[s->h[h].desc];node=&s->n[d->node];
  if(!ipc_kind(node->kind))return operation_v3(s,role,op,b,n,out,sz,err);
  if(op==PFW_V2_GET_FD_FLAGS){p32(out,s->h[h].cloexec);*sz=4;}
  else if(op==PFW_V2_SET_FD_FLAGS){if(u32(b+16)>1)e=X_EINVAL;else s->h[h].cloexec=u32(b+16)!=0;}
  else if(op==PFW_V2_GET_STATUS){p32(out,d->access|(d->nonblock?PFW_V2_O_NONBLOCK:0));*sz=4;}
  else{flags=u32(b+16);if(flags&~(3u|PFW_V2_O_NONBLOCK)||(flags&3u)==3)e=X_EINVAL;else d->nonblock=(flags&PFW_V2_O_NONBLOCK)!=0;}break;
 default:return operation_v3(s,role,op,b,n,out,sz,err);
 }
 if(e)*sz=0;*err=e;return true;
}
