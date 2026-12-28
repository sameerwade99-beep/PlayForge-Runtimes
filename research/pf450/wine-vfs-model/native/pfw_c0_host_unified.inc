/* Opt-in host C0 integration in pfw_native.c. The sole VFS namespace
 * owns metadata/refcounts; actual data resides only in c0_provider.
 * No guest host FD, native pointer or mapping wire opcode. */
enum{PFW_C0_NULL=16,PFW_C0_LOG=17};
static bool c0_engine_special(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t len,uint8_t*out,uint32_t*sz,int*err,int*handled);
static bool c0_family(struct pfw_session*s,const char*p){
 if(!s->c0||!p)return false;const char*roots[]={C0_SERVER_DIR,C0_CONFIG_DIR};
 for(unsigned i=0;i<2;i++){size_t n=strlen(roots[i]);if(!strncmp(p,roots[i],n)&&p[n]=='/'&&!strncmp(p+n+1,"tmpmap-",7))return true;}return false;
}
static bool c0_exact_leaf(const char*p){
 const char*leaf=strrchr(p,'/');if(!leaf||strlen(++leaf)!=15||memcmp(leaf,"tmpmap-",7))return false;
 for(unsigned i=7;i<15;i++)if(!((leaf[i]>='0'&&leaf[i]<='9')||(leaf[i]>='a'&&leaf[i]<='f')))return false;return true;
}
static int c0_target_errno(struct pfw_session*s,int e){
 /* Fixed host test API semantic errors only. Unknown native failures are terminal. */
 switch(e){case 0:return 0;case EACCES:return X_EACCES;case EBADF:return X_EBADF;case EEXIST:return X_EEXIST;case EINVAL:return X_EINVAL;case ENOENT:return X_ENOENT;case ENOSPC:return X_ENOSPC;case EMFILE:return X_EMFILE;default:s->c0_fault=true;return X_EACCES;}
}
static int c0_scoped_resolve(struct pfw_session*s,unsigned role,const uint8_t*dir,const char*p,bool missing,bool follow,char*out){
 s->c0_scope=true;int e=resolve(s,role,dir,p,missing,follow,out);s->c0_scope=false;return e;
}
static struct node*c0_node_for_handle(struct pfw_session*s,unsigned role,const uint8_t*t,int*slot){
 int h=findhandle_raw(s,role,t);if(h<0)return NULL;struct desc*d=&s->d[s->h[h].desc];struct node*n=&s->n[d->node];
 if(!n->c0_tag)return NULL;if(slot)*slot=h;return n;
}
bool pfw_c0_host_session_create(const struct pfw_verified_catalogue*c,struct pfw_session**out){
 if(!pfw_session_create_v6(c,out))return false;struct pfw_session*s=*out;s->c0_null_node=UINT32_MAX;
 if(strcmp(s->server_dir,C0_SERVER_DIR)||c0_create(&s->c0)){pfw_session_close(s);*out=NULL;return false;}
 for(unsigned i=0;i<PFW_NODES_MAX;i++)if(s->n[i].used&&s->n[i].linked&&c0_family(s,s->n[i].path)){
  c0_destroy(&s->c0);pfw_session_close(s);*out=NULL;return false;}
 return true;
}
bool pfw_c0_host_finish(struct pfw_session*s){
 if(!s||!s->c0)return false;clear_session(s);bool ok=!c0_destroy(&s->c0);pfw_session_close(s);return ok;
}
static int c0_dispatch_special(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t len,uint8_t*out,uint32_t*sz,int*err){
 if(!s->c0)return 0;*sz=0;*err=0;int handled=0;if(!c0_engine_special(s,role,op,b,len,out,sz,err,&handled))return -1;if(handled)return 1;
 if(op==PFW_V3_OPEN_MODE||op==PFW_UNLINKAT){
  size_t at=op==PFW_UNLINKAT?16:24;char p[PFW_PATH_CAP],a[PFW_PATH_CAP];
  if(len<at+2||!patharg(b,len,&at,p)||at!=len)return -1;
  if(c0_scoped_resolve(s,role,b,p,op==PFW_V3_OPEN_MODE,false,a))return 0;
  if(!c0_family(s,a))return 0;
  if(role!=C0_ROLE_SERVER||!c0_exact_leaf(a)){*err=X_EACCES;return 1;}
  int ni=findnode(s,a);
  if(op==PFW_V3_OPEN_MODE){
   if(u32(b+16)!=C0_OPEN||u32(b+20)!=0600||(0600&~s->umask[role])!=0600){*err=X_EINVAL;return 1;}
   if(ni>=0){*err=X_EEXIST;return 1;}
   s->c0_scope=true;int e=openv(s,role,b,p,C0_OPEN,0600,out);s->c0_scope=false;
   if(e){*err=e;return 1;}
   int h=findhandle_raw(s,role,out);ni=findnode(s,a);
   if(h<0||ni<0||s->d[s->h[h].desc].node!=(uint32_t)ni){s->c0_fault=true;return -1;}
   struct node*n=&s->n[ni];
   if(n->base||n->pages||n->size||n->refs!=1||n->kind!=PFW_PREFIX||!n->linked||n->mode!=0600){s->c0_fault=true;return -1;}
   e=c0_open(s->c0,role,a,C0_OPEN,0600,n->id,n->id,&n->c0h);
   if(e){s->c0_fault=true;return -1;}n->c0_tag=true;*sz=16;return 1;
  }
  if(ni<0){*err=X_ENOENT;return 1;}struct node*n=&s->n[ni];
  if(!n->c0_tag||n->pages||!n->linked){s->c0_fault=true;return -1;}
  int e=parent_writable(s,a);if(e){*err=e;return 1;}
  e=c0_target_errno(s,c0_unlink(s->c0,role,a,n->id,n->id));if(e){*err=e;return 1;}
  touch_ctime(n);parent_changed(s,a,NULL);n->linked=false;gc(s,(uint32_t)ni);return 1;
 }
 if(op!=PFW_PWRITE&&op!=PFW_PREAD&&op!=PFW_FTRUNCATE&&op!=PFW_FSTAT&&op!=PFW_V3_FSTAT_X86&&op!=PFW_CLOSE)return 0;
 if(len<16)return -1;int slot=-1;struct node*n=c0_node_for_handle(s,role,b,&slot);if(!n)return 0;
 if(role!=C0_ROLE_SERVER||n->pages||n->base||n->c0_closed){s->c0_fault=true;return -1;}
 struct desc*d=&s->d[s->h[slot].desc];if(d->refs!=1||d->access!=PFW_O_RDWR){s->c0_fault=true;return -1;}
 if(op==PFW_PWRITE||op==PFW_PREAD){
  if(len<28)return -1;uint32_t count=u32(b+24);uint64_t off=u64(b+16);
  if(count>PFW_IO_MAX||(op==PFW_PWRITE?len!=28u+count:len!=28))return -1;
  if(n->c0_promoted){
   if(off>n->size||count>n->size-off){*err=X_EINVAL;return 1;}
   uint8_t data[PFW_IO_MAX];if(op==PFW_PWRITE)memcpy(data,b+28,count);
   int e=c0_target_errno(s,c0_io(s->c0,role,&n->c0h,(size_t)off,op==PFW_PWRITE?data:out,count,op==PFW_PWRITE));
   wipe(data,sizeof(data));if(e){s->c0_fault=true;return -1;}
   if(op==PFW_PWRITE){p32(out,count);*sz=4;if(count)touch_data(n);}else{*sz=count;if(count&&n->atime<UINT64_MAX)n->atime++;}return 1;
  }
  if(op!=PFW_PWRITE||count!=1||b[28]||off>PFW_FILE_MAX){*err=X_EINVAL;return 1;}
  int e=growcheck(s,n,off+1);if(!e)e=c0_target_errno(s,c0_pwrite_zero(s->c0,role,&n->c0h,(size_t)off,b+28,1));
  if(e){*err=e;return 1;}setsize(s,n,off+1);p32(out,1);*sz=4;return 1;
 }
 if(op==PFW_FTRUNCATE){
  if(len!=24)return -1;uint64_t size=u64(b+16);if(n->c0_promoted){*err=X_EINVAL;return 1;}
  int e=growcheck(s,n,size);if(!e)e=c0_target_errno(s,c0_truncate(s->c0,role,&n->c0h,(size_t)size));
  if(e){*err=e;return 1;}setsize(s,n,size);return 1;
 }
 if(len!=16)return -1;
 if(op==PFW_FSTAT){meta(n,out);*sz=PFW_META_BYTES;return 1;}
 if(op==PFW_V3_FSTAT_X86){stat_x86(s,n,out);*sz=PFW_V3_STAT_BYTES;return 1;}
 int e=c0_target_errno(s,c0_close(s->c0,role,&n->c0h));if(e){*err=e;return 1;}
 n->c0_closed=true;uint32_t di=s->h[slot].desc;wipe(&s->h[slot],sizeof(s->h[slot]));drop(s,di);return 1;
}
/* Trusted in-process host fixture only: no worker or guest VM admission.
 * This intentionally does not provide a generic mapping wire operation. */
int pfw_c0_host_probe(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],size_t len,unsigned prot,unsigned flags,size_t off){
 int role=peer_role(s,p);if(role!=C0_ROLE_SERVER||!s->c0||s->c0_worker_pending)return X_EACCES;
 struct node*n=c0_node_for_handle(s,(unsigned)role,h,NULL);if(!n)return X_EBADF;
 int e=c0_target_errno(s,c0_probe_rx(s->c0,(unsigned)role,&n->c0h,len,prot,flags,off));if(s->c0_fault)clear_session(s);return e;
}
static int c0_map_impl(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],uint64_t gen,unsigned id,size_t len,unsigned prot,unsigned flags,size_t off,struct c0_lease*out){
 int role=peer_role(s,p);if(role!=C0_ROLE_SERVER||!s->c0)return X_EACCES;
 struct node*n=c0_node_for_handle(s,(unsigned)role,h,NULL);if(!n)return X_EBADF;
 if(prot&C0_X)return X_EACCES;
 if(!out||n->linked||n->c0_mapped||n->c0_promoted||n->refs!=1||n->id!=gen||n->pages||n->size!=len||id>1||len!=(id?C0_D1:C0_D0)||prot!=(id?(C0_R|C0_W):C0_W)||flags!=C0_SHARED||off)return X_EINVAL;
 int e=c0_target_errno(s,c0_map(s->c0,(unsigned)role,&n->c0h,gen,id,c0_pinned_fd(s->c0,id),len,prot,flags,off,&n->c0l));
 if(e||s->c0_fault){clear_session(s);return e?e:X_EACCES;}
 n->c0_mapped=n->c0_promoted=true;n->refs++;*out=n->c0l;return 0;
}
static int c0_unmap_impl(struct pfw_session*s,const struct pfw_authenticated_peer*p,struct c0_lease*l,size_t len,size_t off){
 int role=peer_role(s,p);if(role!=C0_ROLE_SERVER||!s->c0)return X_EACCES;if(!l||off||l->length!=len)return X_EINVAL;
 for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*n=&s->n[i];if(!n->used||!n->c0_tag||!n->c0_mapped||n->id!=l->node)continue;
  if(n->c0l.gen!=l->gen||n->c0l.section!=l->section||n->c0l.length!=l->length||n->c0l.trusted_view!=l->trusted_view||memcmp(n->c0l.token,l->token,16))return X_EBADF;
  int e=c0_target_errno(s,c0_unmap(s->c0,(unsigned)role,&n->c0l,len,off));if(e||s->c0_fault){clear_session(s);return e?e:X_EACCES;}
  n->c0_mapped=false;wipe(l,sizeof(*l));n->refs--;gc(s,i);return 0;
 }return X_EBADF;
}
bool pfw_c0_host_state(struct pfw_session*s,size_t*logical,uint32_t*dirty,bool retired[2]){
 if(!s||!s->c0||s->dead||!logical||!dirty||!retired)return false;
 size_t sum=0;for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*n=&s->n[i];if(n->used&&n->c0_tag){if(n->pages||n->base)return false;sum+=n->size;}}
 if(sum!=c0_logical(s->c0))return false;*logical=sum;*dirty=s->dirty;retired[0]=c0_retired_zero(s->c0,0);retired[1]=c0_retired_zero(s->c0,1);return true;
}

int pfw_c0_host_map(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],uint64_t gen,unsigned id,size_t len,unsigned prot,unsigned flags,size_t off,struct c0_lease*out){
 if(!s||s->c0_worker_bound)return X_EACCES;return c0_map_impl(s,p,h,gen,id,len,prot,flags,off,out);
}
int pfw_c0_host_unmap(struct pfw_session*s,const struct pfw_authenticated_peer*p,struct c0_lease*l,size_t len,size_t off){
 if(!s||s->c0_worker_bound)return X_EACCES;return c0_unmap_impl(s,p,l,len,off);
}
bool pfw_c0_worker_bootstrap(struct pfw_session*s,const struct pfw_authenticated_peer*p,int out[2]){
 if(peer_role(s,p)!=C0_ROLE_SERVER||!out||!s->c0||s->c0_worker_bound||s->c0_worker_pending||p->next!=1||c0_logical(s->c0))return false;
 int a=c0_pinned_fd(s->c0,0),b=c0_pinned_fd(s->c0,1);if(a<0||b<0||a==b)return false;
 s->c0_worker_bound=true;out[0]=a;out[1]=b;return true;
}
int pfw_c0_worker_prepare(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],uint64_t gen,unsigned id,size_t len,unsigned prot,unsigned flags,size_t off,struct c0_lease*out,uint8_t challenge[16]){
 if(peer_role(s,p)!=C0_ROLE_SERVER||!s->c0||!s->c0_worker_bound||s->c0_worker_pending||!out||!challenge)return X_EACCES;
 int e=c0_map_impl(s,p,h,gen,id,len,prot,flags,off,out);if(e)return e;
 if(!random_token(s,s->c0_pending_challenge,16)){clear_session(s);return X_EACCES;}
 s->c0_pending_node=out->node;s->c0_worker_pending=true;memcpy(challenge,s->c0_pending_challenge,16);return 0;
}
int pfw_c0_worker_commit(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],const struct c0_lease*l,const uint8_t challenge[16]){
 if(peer_role(s,p)!=C0_ROLE_SERVER||!s->c0||!s->c0_worker_bound||!s->c0_worker_pending)return X_EACCES;
 struct node*n=c0_node_for_handle(s,C0_ROLE_SERVER,h,NULL);uint8_t first[16]={0},last[16]={0},inv[16];
 bool ok=n&&l&&challenge&&n->c0_mapped&&n->id==s->c0_pending_node&&l->node==n->id&&l->gen==n->c0l.gen&&l->section==n->c0l.section&&l->length==n->c0l.length&&l->trusted_view==n->c0l.trusted_view&&!memcmp(l->token,n->c0l.token,16)&&!memcmp(challenge,s->c0_pending_challenge,16)&&n->size>=32;
 if(ok){for(unsigned i=0;i<16;i++)inv[i]=(uint8_t)(challenge[i]^0xffu);ok=!c0_io(s->c0,C0_ROLE_SERVER,&n->c0h,0,first,16,false)&&!c0_io(s->c0,C0_ROLE_SERVER,&n->c0h,n->size-16,last,16,false)&&!memcmp(first,challenge,16)&&!memcmp(last,inv,16);}
 wipe(first,sizeof(first));wipe(last,sizeof(last));wipe(inv,sizeof(inv));
 if(!ok){clear_session(s);return X_EACCES;}
 s->c0_worker_pending=false;s->c0_pending_node=0;wipe(s->c0_pending_challenge,16);return 0;
}
int pfw_c0_worker_release(struct pfw_session*s,const struct pfw_authenticated_peer*p,struct c0_lease*l,size_t len,size_t off){
 if(peer_role(s,p)!=C0_ROLE_SERVER||!s->c0||!s->c0_worker_bound||s->c0_worker_pending)return X_EACCES;
 return c0_unmap_impl(s,p,l,len,off);
}

static bool c0_exact_text(const char*a,const char*b){
 if(!a||!b)return false;size_t n=strlen(b);if(n>1024)return false;for(size_t i=0;i<n;i++)if(a[i]!=b[i])return false;return a[n]==0;
}
static const char*const c0_env[]={
 "PATH=/runtime/wine-wow64/bin","LC_ALL=C","HOME=/home/pf401","TMPDIR=/private-tmp","USER=pf401","LOGNAME=pf401","WINEPREFIX=/runtime/prefix","WINEARCH=win64","WINEDEBUG=-all","WINEDLLOVERRIDES=mscoree,mshtml=;dnsapi=;winex11.drv=","LD_LIBRARY_PATH=/runtime/guest-libs","WINELOADERNOEXEC=1"
};
static const char*c0_preloader="/runtime/wine-wow64/lib/wine/x86_64-unix/wine-preloader";
static const char*c0_wine="/runtime/wine-wow64/lib/wine/x86_64-unix/wine";
static const char*c0_i386_preloader="/runtime/wine-wow64/lib/wine/i386-unix/wine-preloader";
static const char*c0_i386_wine="/runtime/wine-wow64/lib/wine/i386-unix/wine";
static bool c0_argv(const char*const argv[],size_t argc,const char*a,const char*b){
 if(!argv||argc!=(b?3u:2u)||argv[argc])return false;
 return c0_exact_text(argv[0],a)&&(!b||c0_exact_text(argv[1],b))&&c0_exact_text(argv[argc-1],"C:\\pf444.exe");
}
int pfw_c0_host_exec_request(struct pfw_session*s,const struct pfw_authenticated_peer*p,const char*path,const char*const argv[],size_t argc,const char*const env[],size_t envc,uint8_t epoch[16]){
 if(peer_role(s,p)!=0||!s->c0||s->c0_client_phase||!epoch)return X_EACCES;
 bool valid=env&&envc==sizeof(c0_env)/sizeof(*c0_env)&&!env[envc];
 for(unsigned i=0;valid&&i<envc;i++)valid=c0_exact_text(env[i],c0_env[i]);
 if(valid&&c0_exact_text(path,c0_i386_preloader)&&c0_argv(argv,argc,c0_i386_preloader,c0_i386_wine)&&findnode(s,path)<0)return X_ENOENT;
 if(valid&&c0_exact_text(path,c0_i386_wine)&&c0_argv(argv,argc,c0_i386_wine,NULL)&&findnode(s,path)<0)return X_ENOENT;
 if(!valid||!c0_exact_text(path,c0_preloader)||!c0_argv(argv,argc,c0_preloader,c0_wine)){clear_session(s);return X_EACCES;}
 /* First wrapper transition only: reject any non-bootstrap descriptor
  * until an authoritative numeric-slot ledger is separately implemented.
  * No guessed inherited FD semantics. No client IPC/pending operation. */
 bool clean=!s->tx[0].active&&!s->iotx[0].active&&!s->wait[0].active&&!s->pending_count&&!s->c0_worker_pending&&!(s->lock.active&&s->lock.role==0);
 unsigned seen_stdio=0;
 for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(s->h[i].used&&!s->h[i].role){
  bool known=false;if(s->c0_stdio_ready[0])for(unsigned j=0;j<3;j++)if(!memcmp(s->h[i].token,s->c0_stdio[0][j],16)){
   struct desc*d=&s->d[s->h[i].desc];struct node*n=&s->n[d->node];
   if((seen_stdio&(1u<<j))||s->h[i].cloexec||d->refs!=1||d->access!=(j?PFW_O_WRONLY:PFW_O_RDONLY)||n->kind!=(j?PFW_C0_LOG:PFW_C0_NULL))clean=false;
   seen_stdio|=1u<<j;known=true;break;
  }if(!known)clean=false;
 }
 if(s->c0_stdio_ready[0]&&seen_stdio!=7)clean=false;
 for(unsigned i=0;i<PFW_TICKETS_MAX;i++)if(s->t[i].used)clean=false;
 for(unsigned i=0;i<PFW_V5_CONTROLS;i++)if(s->ctrl[i].active)clean=false;
 if(!clean||!random_token(s,s->c0_exec_epoch,16)){clear_session(s);return X_EACCES;}
 s->c0_client_phase=1;s->peers[0].active=false;memcpy(epoch,s->c0_exec_epoch,16);return 0;
}
bool pfw_c0_host_exec_resume(struct pfw_session*s,const uint8_t epoch[16]){
 /* Supervisor-only after exact old PIDFD reap, EOF and new fixed worker
  * credential/epoch readiness. This function is not guest callable. */
 if(!s||!s->c0||s->dead)return false;
 if(s->c0_client_phase!=1||!epoch||memcmp(epoch,s->c0_exec_epoch,16)){clear_session(s);return false;}
 int i=findnode(s,c0_preloader);
 if(i<0||s->n[i].id!=172||s->n[i].mutable||!s->n[i].base||s->n[i].kind!=PFW_RUNTIME){clear_session(s);return false;}
 s->role_exe[0]=(uint32_t)i;s->c0_replacement=(struct pfw_authenticated_peer){0,true,s->peers[0].next};
 s->c0_client_phase=2;wipe(s->c0_exec_epoch,16);return true;
}
struct c0_image_pin{unsigned id;size_t size;const char*sha;};
static const struct c0_image_pin c0_images[]={
 {9,236616,"5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f"},
 {10,2129424,"755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a"},
 {25,125312,"2bd1552c47799ef67e701e81d4383061fd76059868e446e63560f0dd0d5ec14e"},
 {26,190456,"5de60ec1bf90cd3d699188eb9ebb333c22b531394e0b030b55048edbd729ed17"},
 {28,67992,"c66c0e877d919d0cea417cb58372884c00e529f13a9ddf78b9760a16a887dba0"},
 {162,32320,"ffff8a1f19814c2de522b36229c288022eb40604aa1cbb5367abf7226816459a"},
 {163,4873952,"1f5a8a2275d239d66a847e776670ee6ce40a423a8a176563f82171333b648b71"},
 {169,4021440,"9c7f7a3882749862ddad93482af6408dc18618008775c0260606d6f1bd7bac56"},
 {171,24160,"a07bc8d9eff5d2d4dd531eff7c134cf6661f8ea1e840dd8809933f40a2efdfaa"},
 {172,49360,"04c329926de900ef8871bec2e12161a0d47d11de7b343d5e35f1a8914e033138"}
};
static const struct catrow*c0_image(struct pfw_session*s,const struct pfw_authenticated_peer*p,unsigned id,const struct c0_image_pin**pin){
 int role=peer_role(s,p);if(role<0||!s->c0)return NULL;
 bool allowed=id==9||id==10||(role==1?id==163:(id==169||id==25||id==26||id==28||(s->c0_client_phase==0?id==162:(s->c0_client_phase==2&&(id==171||id==172)))));
 if(!allowed)return NULL;*pin=NULL;for(unsigned i=0;i<sizeof(c0_images)/sizeof(*c0_images);i++)if(c0_images[i].id==id){*pin=&c0_images[i];break;}if(!*pin)return NULL;
 for(unsigned i=0;i<s->cat->count;i++){const struct catrow*r=&s->cat->r[i];if(r->id==id&&r->size==(*pin)->size&&!(r->flags&MUTABLE)&&r->off<=s->cat->pack_len&&r->size<=s->cat->pack_len-r->off&&(r->kind==PFW_RUNTIME||r->kind==PFW_PINNED_GLIBC))return r;}
 return NULL;
}
bool pfw_c0_host_image_size(struct pfw_session*s,const struct pfw_authenticated_peer*p,unsigned id,size_t*out){
 const struct c0_image_pin*pin;if(!out||!c0_image(s,p,id,&pin))return false;*out=pin->size;return true;
}
bool pfw_c0_host_image_copy(struct pfw_session*s,const struct pfw_authenticated_peer*p,unsigned id,uint8_t*out,size_t len){
 const struct c0_image_pin*pin;const struct catrow*r=c0_image(s,p,id,&pin);if(!r||!out||len!=pin->size||len>PFW_CACHE_MAX)return false;
 uint8_t h[32];const uint8_t*data=s->cat->pack+r->off;
 if(!hash(data,len,h)||!eqhex(h,pin->sha)){clear_session(s);return false;}
 memcpy(out,data,len);if(!hash(out,len,h)||!eqhex(h,pin->sha)){wipe(out,len);clear_session(s);return false;}return true;
}

/* C0 fixed virtual device/stdio and proc metadata, never host path/FD. */
static int c0_virtual_node(struct pfw_session*s,unsigned kind,unsigned role,unsigned stream,uint32_t*out){
 if(kind==PFW_C0_NULL&&s->c0_null_node!=UINT32_MAX){*out=s->c0_null_node;return 0;}
 unsigned i=0;while(i<PFW_NODES_MAX&&s->n[i].used)i++;if(i==PFW_NODES_MAX)return X_ENOSPC;
 struct node*n=&s->n[i];*n=(struct node){.used=true,.linked=kind==PFW_C0_NULL,.kind=kind,.mode=kind==PFW_C0_NULL?0666:0600,.id=s->serial++,.c0_log_role=(uint8_t)role,.c0_log_stream=(uint8_t)stream};
 if(kind==PFW_C0_NULL)s->c0_null_node=i;*out=i;return 0;
}
bool pfw_c0_engine_stdio(struct pfw_session*s,const struct pfw_authenticated_peer*p,uint8_t out[3][16]){
 int role=peer_role(s,p);if(role<0||!s->c0||!out||s->c0_stdio_ready[role]||p->next!=1||(!role&&s->c0_client_phase))return false;
 for(unsigned j=0;j<3;j++){uint32_t ni;int e=c0_virtual_node(s,j?PFW_C0_LOG:PFW_C0_NULL,(unsigned)role,j?j-1:0,&ni);if(!e)e=open_desc(s,(unsigned)role,ni,j?PFW_O_WRONLY:PFW_O_RDONLY,s->c0_stdio[role][j]);if(e){clear_session(s);return false;}}
 s->c0_stdio_ready[role]=true;memcpy(out,s->c0_stdio[role],48);return true;
}
bool pfw_c0_engine_frozen_stdio(struct pfw_session*s,const uint8_t epoch[16],uint8_t out[3][16]){
 if(!s||!s->c0||s->dead||s->c0_client_phase!=1||!s->c0_stdio_ready[0]||!epoch||!out||memcmp(epoch,s->c0_exec_epoch,16))return false;
 memcpy(out,s->c0_stdio[0],48);return true;
}
size_t pfw_c0_engine_log(struct pfw_session*s,unsigned role,unsigned stream,uint8_t*out,size_t cap){
 if(!s||!s->c0||s->dead||role>1||stream>1||!out||cap<s->c0_log_used[role][stream])return 0;
 size_t n=s->c0_log_used[role][stream];memcpy(out,s->c0_log[role][stream],n);return n;
}
static bool c0_device_kind(unsigned k){return k==PFW_C0_NULL||k==PFW_C0_LOG;}
static bool c0_typed_stat_kind(unsigned k){return c0_device_kind(k)||k==PFW_VPIPE_READ||k==PFW_VPIPE_WRITE||k==PFW_VSTREAM_ENDPOINT||k==PFW_VUNBOUND_STREAM||k==PFW_VLISTENER;}
static void c0_typed_stat(struct pfw_session*s,struct node*n,uint8_t*out){
 memset(out,0,PFW_V3_STAT_BYTES);p64(out,UINT64_C(0x50465735));uint64_t ino=n->id;unsigned mode;
 if(n->kind==PFW_C0_NULL){mode=0020000u|0666u;p64(out+40,0x103);} /* virtual null rdev 1:3 */
 else if(n->kind==PFW_C0_LOG||n->kind==PFW_VPIPE_READ||n->kind==PFW_VPIPE_WRITE){mode=0010000u|0600u;if(n->kind==PFW_VPIPE_READ||n->kind==PFW_VPIPE_WRITE){struct ipc_pair*q=&s->ipc[n->ipc];if(q->used)ino=q->identity;}}
 else mode=0140000u|0600u;
 p64(out+8,ino);p64(out+16,1);p32(out+24,mode);p32(out+28,1001);p32(out+32,1001);p64(out+56,PFW_PAGE_BYTES);
}
static int c0_log_write(struct pfw_session*s,unsigned role,struct desc*d,const uint8_t*data,uint32_t n,uint32_t*done){
 struct node*v=&s->n[d->node];if(d->access==PFW_O_RDONLY)return X_EBADF;
 if(v->kind==PFW_C0_NULL){*done=n;return 0;}
 if(v->kind!=PFW_C0_LOG||v->c0_log_role!=role||v->c0_log_stream>1)return X_EACCES;
 unsigned k=v->c0_log_stream;uint32_t room=65536u-s->c0_log_used[role][k];if(n>room)return X_ENOSPC;
 memcpy(s->c0_log[role][k]+s->c0_log_used[role][k],data,n);s->c0_log_used[role][k]+=n;*done=n;return 0;
}
static int c0_proc_kind(unsigned role,const char*p){
 const char*pid=role?"/proc/2002":"/proc/2001",*exe=role?"/proc/2002/exe":"/proc/2001/exe";
 if(!strcmp(p,"/proc"))return 1;if(!strcmp(p,pid))return 2;if(!strcmp(p,"/proc/self"))return 3;if(!strcmp(p,exe)||!strcmp(p,"/proc/self/exe"))return 4;return 0;
}
static void c0_proc_stat(struct pfw_session*s,unsigned role,int kind,bool follow,uint8_t*out){
 if(kind==4&&follow){stat_x86(s,&s->n[s->role_exe[role]],out);return;}
 memset(out,0,PFW_V3_STAT_BYTES);p64(out,UINT64_C(0x50465736));p64(out+8,kind*2u+role+1u);p64(out+16,1);p32(out+24,(kind==1||kind==2||(kind==3&&follow))?0040555u:0120777u);p32(out+28,kind==1?0:1001);p32(out+32,kind==1?0:1001);p64(out+56,PFW_PAGE_BYTES);
 if(kind==3&&!follow)p64(out+48,4);if(kind==4)p64(out+48,strlen(s->n[s->role_exe[role]].path));
}
static bool c0_engine_special(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t len,uint8_t*out,uint32_t*sz,int*err,int*handled){
 *handled=0;if(!s->c0_stdio_ready[role])return true;
 if(op==PFW_OPENAT||op==PFW_V3_OPEN_MODE||op==PFW_READLINKAT||op==PFW_V3_STATAT_X86||op==PFW_V3_ACCESS){
  size_t at=op==PFW_OPENAT?20:op==PFW_V3_OPEN_MODE||op==PFW_V3_ACCESS?24:op==PFW_READLINKAT?16:17;char p[PFW_PATH_CAP];
  if(len<at+2||!patharg(b,len,&at,p)||at!=len)return false;
  if(p[0]!='/')return true;int k=c0_proc_kind(role,p);bool null=!strcmp(p,"/dev/null"),ntsync=!strcmp(p,"/dev/ntsync"),dev=!strcmp(p,"/dev");
  if(!k&&!null&&!ntsync&&!dev)return true;*handled=1;
  if(ntsync){*err=X_ENOENT;return true;}
  if(op==PFW_READLINKAT){const char*t=k==3?(role?"2002":"2001"):k==4?s->n[s->role_exe[role]].path:NULL;if(!t){*err=X_EINVAL;return true;}*sz=(uint32_t)strlen(t);memcpy(out,t,*sz);return true;}
  if(op==PFW_V3_STATAT_X86){if(b[16]>1)return false;if(k)c0_proc_stat(s,role,k,b[16],out);else if(null){uint32_t ni;*err=c0_virtual_node(s,PFW_C0_NULL,role,0,&ni);if(*err)return true;c0_typed_stat(s,&s->n[ni],out);}else{memset(out,0,PFW_V3_STAT_BYTES);p64(out,UINT64_C(0x50465735));p64(out+8,1);p64(out+16,2);p32(out+24,0040555u);p64(out+56,PFW_PAGE_BYTES);}*sz=PFW_V3_STAT_BYTES;return true;}
  if(op==PFW_V3_ACCESS){if((u32(b+16)!=0&&u32(b+16)!=4)||(u32(b+20)!=0&&u32(b+20)!=0x200))*err=X_EINVAL;return true;}
  if(!null||op!=PFW_OPENAT||u32(b+16)!=PFW_O_RDWR){*err=X_EACCES;return true;}
  uint32_t ni;*err=c0_virtual_node(s,PFW_C0_NULL,role,0,&ni);if(!*err)*err=open_desc(s,role,ni,PFW_O_RDWR,out);if(!*err)*sz=16;return true;
 }
 if(len<16)return true;struct desc*d=NULL;if(getdesc(s,role,b,&d))return true;struct node*n=&s->n[d->node];unsigned kind=n->kind;
 if((op==PFW_V3_FSTAT_X86||op==PFW_FSTAT)&&c0_typed_stat_kind(kind)){
  if(len!=16)return false;*handled=1;if(op==PFW_FSTAT){meta(n,out);*sz=PFW_META_BYTES;}else{c0_typed_stat(s,n,out);*sz=PFW_V3_STAT_BYTES;}return true;
 }
 if(!c0_device_kind(kind))return true;
 switch(op){
 case PFW_READ:
  if(len!=20||u32(b+16)>PFW_IO_MAX)return false;*handled=1;if(d->access==PFW_O_WRONLY)*err=X_EBADF;return true;
 case PFW_WRITE:
  if(len<20||u32(b+16)>PFW_IO_MAX||len!=20u+u32(b+16))return false;*handled=1;{uint32_t nout=0;*err=c0_log_write(s,role,d,b+20,u32(b+16),&nout);if(!*err){p32(out,nout);*sz=4;}}return true;
 case PFW_V6_WRITEV:
  if(len<18)return false;{unsigned cnt=u16(b+16);if(!cnt||cnt>6||len<18u+4u*cnt)return false;uint32_t count=0;for(unsigned i=0;i<cnt;i++){uint32_t z=u32(b+18+4*i);if(z>PFW_IO_MAX-count)return false;count+=z;}if(len-18u-4u*cnt!=count)return false;
  uint32_t nout=0;*handled=1;*err=c0_log_write(s,role,d,b+18+4*cnt,count,&nout);if(!*err){p32(out,nout);*sz=4;}}return true;
 case PFW_V2_GET_FD_FLAGS:case PFW_V2_GET_STATUS:
  if(len!=16)return false;*handled=1;{int h=findhandle(s,role,b);if(h<0){*err=X_EBADF;return true;}p32(out,op==PFW_V2_GET_FD_FLAGS?s->h[h].cloexec:d->access);*sz=4;}return true;
 case PFW_CLOSE:return true; /* normal exact VFS descriptor close */
 case PFW_DUP:case PFW_TRANSFER_ISSUE:case PFW_V2_DUP_REPLACE:case PFW_V2_SET_FD_FLAGS:case PFW_V2_SET_STATUS:case PFW_LSEEK:case PFW_FTRUNCATE:case PFW_PREAD:case PFW_PWRITE:
  *handled=1;*err=X_ENOTSUP;return true;
 default:return true;
 }
}
static const unsigned c0_wrapper_ids[]={162,9,10,169,28,26,25},c0_server_ids[]={163,9,10},c0_preloader_ids[]={172,171,9,10,169,28,26,25};
bool pfw_c0_engine_bootpack(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t epoch[16],unsigned role,uint8_t*out,size_t len){
 if(!s||s->dead||!s->c0||!out||role<1||role>3)return false;
 if(role==1&&(peer_role(s,p)!=0||s->c0_client_phase))return false;
 if(role==2&&peer_role(s,p)!=1)return false;
 if(role==3&&(s->c0_client_phase!=1||!epoch||memcmp(epoch,s->c0_exec_epoch,16)))return false;
 static const size_t sizes[]={0,6803976,7240184,6845232};
 static const char*const sums[]={NULL,"b55eca1238ca3cfd153aca71a204506317ac075ce6f1d3f37ee3ebeba0e107b8","bdf814d288966ed2912e0636f5cc718f82c534389d90fa3f2220892ae869ffb9","bcdfca321e1ffa5bc67b8343f978134df701cfe4bc53afd7aff033caf2da4ad7"};
 const unsigned*ids=role==1?c0_wrapper_ids:role==2?c0_server_ids:c0_preloader_ids;unsigned count=role==1?7:role==2?3:8;
 if(len!=sizes[role]||s->c0_boot_built[role-1])return false;memset(out,0,len);memcpy(out,"PFC0ELF1",8);p32(out+8,1);p32(out+12,role);p32(out+16,count);size_t at=24+56u*count;
 for(unsigned i=0;i<count;i++){
  const struct c0_image_pin*pin=NULL;const struct catrow*r=NULL;for(unsigned j=0;j<sizeof(c0_images)/sizeof(*c0_images);j++)if(c0_images[j].id==ids[i])pin=&c0_images[j];
  for(unsigned j=0;j<s->cat->count;j++)if(s->cat->r[j].id==ids[i])r=&s->cat->r[j];
  uint8_t h[32];if(!pin||!r||r->size!=pin->size||(r->flags&MUTABLE)||r->off>s->cat->pack_len||r->size>s->cat->pack_len-r->off||at>len||r->size>len-at||!hash(s->cat->pack+r->off,r->size,h)||!eqhex(h,pin->sha))goto fail;
  uint8_t*q=out+24+56u*i;p32(q,ids[i]);p64(q+8,at);p64(q+16,r->size);memcpy(q+24,h,32);memcpy(out+at,s->cat->pack+r->off,r->size);at+=r->size;
 }
 uint8_t h[32];if(at!=len||!hash(out,len,h)||!eqhex(h,sums[role]))goto fail;s->c0_boot_built[role-1]=true;return true;
fail:wipe(out,len);clear_session(s);return false;
}

uint64_t pfw_c0_engine_peer_sequence(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t epoch[16]){
 if(!s||!s->c0||s->dead)return 0;if(peer_role(s,p)>=0)return p->next;
 if(s->c0_client_phase==1&&epoch&&!memcmp(epoch,s->c0_exec_epoch,16))return s->peers[0].next;return 0;
}
int pfw_c0_engine_worker_commit(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t h[16],const struct c0_lease*l,const uint8_t challenge[16]){
 if(peer_role(s,p)!=1||!s->c0_stdio_ready[1])return X_EACCES;
 int e=pfw_c0_worker_commit(s,p,h,l,challenge);if(e)return e;
 struct node*n=c0_node_for_handle(s,1,h,NULL);uint8_t z[16]={0},a[16],b[16];
 if(!n||c0_io(s->c0,1,&n->c0h,0,z,16,true)||c0_io(s->c0,1,&n->c0h,n->size-16,z,16,true)||c0_io(s->c0,1,&n->c0h,0,a,16,false)||c0_io(s->c0,1,&n->c0h,n->size-16,b,16,false)||!zero(a,16)||!zero(b,16)){
  clear_session(s);return X_EACCES;
 }return 0; /* worker independently verifies fresh-zero alias before guest return */
}
bool pfw_c0_engine_observe(struct pfw_session*s,const struct pfw_authenticated_peer*p,const uint8_t token[16],unsigned*kind,uint64_t*node,uint64_t*pair){
 int role=peer_role(s,p);if(role<0||!s->c0||!kind||!node||!pair)return false;
 int h=findhandle_raw(s,(unsigned)role,token);if(h<0)return false;struct desc*d=&s->d[s->h[h].desc];struct node*n=&s->n[d->node];
 *kind=n->kind;*node=n->id;*pair=0;if(ipc_kind(n->kind)&&n->ipc<PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX&&s->ipc[n->ipc].used)*pair=s->ipc[n->ipc].identity;
 return true;
}
