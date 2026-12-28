/* Included in pfw_native.c after existing native core primitives.
 * No host filesystem, syscall, socket, process, mmap or execution API. */
static bool cwd_marker(const uint8_t*t){unsigned v=0xff;for(unsigned i=0;i<16;i++)v&=t[i];return v==0xff;}
static bool regular_dir(const struct node*n){
 return n->kind==PFW_RUNTIME||n->kind==PFW_PREFIX||n->kind==PFW_FIXED_PE||n->kind==PFW_DIR||n->kind==PFW_PINNED_SYSTEM_DATA||n->kind==PFW_PINNED_GLIBC;
}
static void snapshot_free(struct pfw_session*s,struct desc*d){
 if(d->snapshot){wipe(d->snapshot,sizeof(*d->snapshot));free(d->snapshot);d->snapshot=NULL;s->snapshots--;}
}
static bool desc_pending(struct pfw_session*s,uint32_t di){
 for(unsigned i=0;i<2;i++)if(s->tx[i].active&&s->tx[i].desc==di)return true;
 return false;
}
static int snapshot_build(struct pfw_session*s,struct desc*d){
 struct node*n=&s->n[d->node];if(n->kind!=PFW_DIR)return X_ENOTDIR;
 if(!n->linked)return X_ENOENT;if(s->snapshots>=PFW_V2_SNAPSHOT_MAX)return X_ENOSPC;
 struct snapshot*p=calloc(1,sizeof(*p));if(!p)return X_ENOMEM;
 char parent[PFW_PATH_CAP];strcpy(parent,n->path);poppath(parent);
 int pi=findnode(s,parent);if(pi<0||s->n[pi].kind!=PFW_DIR){free(p);return X_ENOENT;}
 p->row[0].ino=n->id;p->row[0].type=4;strcpy(p->row[0].name,".");
 p->row[1].ino=s->n[pi].id;p->row[1].type=4;strcpy(p->row[1].name,"..");p->count=2;
 struct node*rows[PFW_NODES_MAX];unsigned total=0;size_t k=strlen(n->path);if(k==1)k=0;
 for(unsigned i=0;i<PFW_NODES_MAX;i++){
   struct node*x=&s->n[i];if(!x->used||!x->linked||x==n||strncmp(x->path,n->path,k)||x->path[k]!='/')continue;
   const char*name=x->path+k+1;if(*name&&!strchr(name,'/'))rows[total++]=x;
 }
 qsort(rows,total,sizeof(*rows),dentcmp);
 for(unsigned i=0;i<total;i++){
    struct node*x=rows[i];struct snaprow*r=&p->row[p->count++];r->ino=x->id;r->type=x->kind==PFW_DIR?4:x->kind==PFW_FIXED_SYMLINK?10:8;
    strcpy(r->name,x->path+k+1);
 }
 d->snapshot=p;s->snapshots++;return 0;
}
static int prep_dents(struct pfw_session*s,unsigned role,const uint8_t*b,uint8_t*out,uint32_t*sz){
 struct desc*d;int e=getdesc(s,role,b,&d);if(e)return e;
 if(s->n[d->node].kind!=PFW_DIR)return X_ENOTDIR;
 uint32_t di=(uint32_t)(d-s->d),budget=u32(b+16);if(budget>PFW_V2_DENTS_DATA_MAX)return X_EINVAL;
 if(s->tx[role].active||s->iotx[role].active||desc_pending(s,di))return PFW_V2_BUSY;
 if(!d->snapshot){if(budget<24)return X_EINVAL;e=snapshot_build(s,d);if(e)return e;}
 uint64_t pos=d->off;if(pos>d->snapshot->count)return X_EINVAL;
 uint32_t written=0;uint64_t next=pos;
 while(next<d->snapshot->count){
   struct snaprow*r=&d->snapshot->row[next];size_t l=strlen(r->name);
   uint16_t reclen=(uint16_t)((19u+l+1u+7u)&~7u);
   if(reclen>budget-written){if(!written)return X_EINVAL;break;}
   uint8_t*p=out+20+written;memset(p,0,reclen);p64(p,r->ino);p64(p+8,next+1);p16(p+16,reclen);p[18]=r->type;memcpy(p+19,r->name,l);
   written+=reclen;next++;
 }
 struct transaction*t=&s->tx[role];
 if(!random_token(s,t->token,16))return X_ENOMEM;
 t->active=true;t->desc=di;t->start=pos;t->end=next;d->refs++;
 memcpy(out,t->token,16);p32(out+16,written);*sz=20+written;return 0;
}
static int end_dents(struct pfw_session*s,unsigned role,const uint8_t*b,bool commit){
 struct transaction*t=&s->tx[role];if(!t->active||memcmp(t->token,b,16))return X_EBADF;
 uint32_t di=t->desc;struct desc*d=&s->d[di];if(!d->used||!d->snapshot||d->off!=t->start||t->end>d->snapshot->count)return X_EINVAL;
 if(commit)d->off=t->end;
 wipe(t,sizeof(*t));drop(s,di);return 0;
}
static int cwd_set(struct pfw_session*s,unsigned role,uint32_t ni){
 struct node*n=&s->n[ni];if(!n->used||!n->linked)return X_ENOENT;if(n->kind!=PFW_DIR)return X_ENOTDIR;if(s->protocol>=PFW_PROTOCOL_V3&&!metadata_perm(n,0100))return X_EACCES;
 if(ni==s->cwd[role])return 0;
 n->refs++;uint32_t old=s->cwd[role];s->cwd[role]=ni;s->n[old].refs--;gc(s,old);return 0;
}
static bool operation_v2(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
 *sz=0;int e=0,h,j;struct desc*d=NULL;uint32_t di,flags;size_t at;char p[PFW_PATH_CAP],path[PFW_PATH_CAP];
 switch(op){
 case PFW_GETDENTS: return false; /* v1 count-based cursor never available in v2 */
 case PFW_V2_DENTS_PREPARE:if(n!=20)return false;e=prep_dents(s,role,b,out,sz);break;
 case PFW_V2_DENTS_COMMIT:case PFW_V2_DENTS_ABORT:if(n!=16)return false;e=end_dents(s,role,b,op==PFW_V2_DENTS_COMMIT);break;
 case PFW_V2_CWD_GET:
   if(n)return false;if(!s->n[s->cwd[role]].linked){e=X_ENOENT;break;}
   *sz=(uint32_t)strlen(s->n[s->cwd[role]].path)+1;memcpy(out,s->n[s->cwd[role]].path,*sz);break;
 case PFW_V2_CWD_SET_PATH:
   at=16;if(n<18||!patharg(b,n,&at,p)||at!=n)return false;
   e=resolve(s,role,b,p,false,true,path);if(e)break;j=findnode(s,path);e=j<0?X_ENOENT:cwd_set(s,role,(uint32_t)j);break;
 case PFW_V2_CWD_SET_FD:
   if(n!=16)return false;e=getdesc(s,role,b,&d);if(!e)e=cwd_set(s,role,d->node);break;
 case PFW_V2_GET_FD_FLAGS:case PFW_V2_SET_FD_FLAGS:
   if(n!=(op==PFW_V2_GET_FD_FLAGS?16u:20u))return false;
   h=findhandle(s,role,b);if(h<0){e=X_EBADF;break;}
   d=&s->d[s->h[h].desc];if(!regular_dir(&s->n[d->node])){e=X_EINVAL;break;}
   if(op==PFW_V2_GET_FD_FLAGS){p32(out,s->h[h].cloexec?1:0);*sz=4;}
   else if(u32(b+16)>1)e=X_EINVAL;else s->h[h].cloexec=u32(b+16)!=0;break;
 case PFW_V2_GET_STATUS:case PFW_V2_SET_STATUS:
   if(n!=(op==PFW_V2_GET_STATUS?16u:20u))return false;
   e=getdesc(s,role,b,&d);if(e)break;if(!regular_dir(&s->n[d->node])){e=X_EINVAL;break;}
   if(op==PFW_V2_GET_STATUS){p32(out,d->access|(d->append?PFW_O_APPEND:0)|(d->nonblock?PFW_V2_O_NONBLOCK:0)|d->status_static);*sz=4;}
   else{flags=u32(b+16);if(flags&~(3u|PFW_O_APPEND|PFW_V2_O_NONBLOCK|PFW_O_LARGEFILE|PFW_O_DIRECTORY|PFW_O_NOFOLLOW)||(flags&3u)==3u||((flags&(PFW_O_LARGEFILE|PFW_O_DIRECTORY|PFW_O_NOFOLLOW))&~d->status_static)){e=X_EINVAL;break;}
   if((flags&PFW_O_APPEND)&&s->n[d->node].kind==PFW_DIR){e=X_EINVAL;break;}
   d->append=(flags&PFW_O_APPEND)!=0;d->nonblock=(flags&PFW_V2_O_NONBLOCK)!=0;}break;
 case PFW_V2_DUP_REPLACE:
   if(n!=32)return false;h=findhandle(s,role,b);j=findhandle(s,role,b+16);if(h<0||j<0){e=X_EBADF;break;}
   di=s->h[h].desc;if((!regular_dir(&s->n[s->d[di].node])&&!(s->protocol>=PFW_PROTOCOL_V4&&ipc_kind(s->n[s->d[di].node].kind)))||(!regular_dir(&s->n[s->d[s->h[j].desc].node])&&!(s->protocol>=PFW_PROTOCOL_V4&&ipc_kind(s->n[s->d[s->h[j].desc].node].kind)))){e=X_EINVAL;break;}
   if(h==j){memcpy(out,s->h[h].token,16);*sz=16;break;}
   if(desc_pending(s,s->h[j].desc)||io_pending(s,s->h[j].desc)){e=PFW_V2_BUSY;break;}
   /* reserve unique fresh token before any mutation; reuse exact target slot behind atomic actor. */
   uint8_t fresh[16];if(!random_token(s,fresh,sizeof(fresh))){e=X_ENOMEM;break;}
   uint32_t old=s->h[j].desc;s->d[di].refs++;wipe(&s->h[j],sizeof(s->h[j]));
   s->h[j].used=true;s->h[j].role=role;s->h[j].desc=di;memcpy(s->h[j].token,fresh,16);drop(s,old);
   memcpy(out,fresh,16);wipe(fresh,sizeof(fresh));*sz=16;break;
 case PFW_LSEEK:
   if(n!=28||u32(b+24)>2)return false;e=getdesc(s,role,b,&d);if(e)break;
   if(s->n[d->node].kind!=PFW_DIR)return operation(s,role,op,b,n,out,sz,err);
   if(desc_pending(s,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}
   if(u32(b+24)||u64(b+16)){e=X_EINVAL;break;}d->off=0;snapshot_free(s,d);p64(out,0);*sz=8;break;
 case PFW_CLOSE:
   if(n!=16)return false;e=getdesc(s,role,b,&d);if(e)break;if(desc_pending(s,(uint32_t)(d-s->d))){e=PFW_V2_BUSY;break;}
   return operation(s,role,op,b,n,out,sz,err);
 default:return operation(s,role,op,b,n,out,sz,err);
 }
 if(e)*sz=0;*err=e;return true;
}
