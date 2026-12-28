/* Pure virtual metadata, separate opt-in version. No native path/syscalls. */
static bool metadata_perm(const struct node*n,unsigned owner){
 return (n->mode&owner)==owner;
}
static int parent_writable(struct pfw_session*s,const char*p){
 if(!prefix_path(p)||!strcmp(p,"/runtime/prefix"))return X_EROFS;
 char parent[PFW_PATH_CAP];strcpy(parent,p);poppath(parent);int i=findnode(s,parent);
 if(i<0)return X_ENOENT;struct node*n=&s->n[i];if(n->kind!=PFW_DIR||!n->linked)return X_ENOTDIR;
 return metadata_perm(n,0300)?0:X_EACCES;
}
static void touch_ctime(struct node*n){if(n->ctime<UINT64_MAX)n->ctime++;}
static void touch_data(struct node*n){if(n->mtime<UINT64_MAX)n->mtime++;touch_ctime(n);}
static void parent_changed(struct pfw_session*s,const char*a,const char*b){
 char p[PFW_PATH_CAP],q[PFW_PATH_CAP];strcpy(p,a);poppath(p);int i=findnode(s,p);if(i>=0)touch_data(&s->n[i]);
 if(b){strcpy(q,b);poppath(q);if(strcmp(p,q)){i=findnode(s,q);if(i>=0)touch_data(&s->n[i]);}}
}
static int v3_xattr(struct pfw_session*s,struct node*n,const char*attr,uint32_t count){
 if(!n->used)return X_ENOENT;if(!regular_dir(n))return X_EINVAL;
 if(count>PFW_IO_MAX)return X_EINVAL;
 if(!metadata_perm(n,0400))return X_EACCES;
 /* Only exact known tracked virtual absence; no native xattr lookup. */
 return !strcmp(attr,"user.DOSATTRIB")||(s->protocol>=PFW_PROTOCOL_V5&&!strcmp(attr,"user.WINEREPARSE"))?X_ENODATA:X_ENOTSUP;
}
static unsigned dir_links(struct pfw_session*s,const struct node*n){
 if(!n->linked)return 0;
 unsigned links=2;size_t z=strlen(n->path);if(z==1)z=0;
 for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*x=&s->n[i];if(x==n||!x->used||!x->linked||x->kind!=PFW_DIR||strncmp(x->path,n->path,z)||x->path[z]!='/')continue;
 const char*name=x->path+z+1;if(*name&&!strchr(name,'/'))links++;}
 return links;
}
static uint64_t v3_dev(const struct node*n){return n->prefix?UINT64_C(0x50465732):UINT64_C(0x50465731);}
static void stat_x86(struct pfw_session*s,struct node*n,uint8_t*out){
 memset(out,0,PFW_V3_STAT_BYTES);p64(out,v3_dev(n));p64(out+8,n->id);
 p64(out+16,n->kind==PFW_DIR?dir_links(s,n):(n->linked?1u:0u));
 p32(out+24,(n->kind==PFW_DIR?0040000u:n->kind==PFW_FIXED_SYMLINK?0120000u:n->kind==PFW_VSOCKET_PATH?0140000u:0100000u)|n->mode);
 p32(out+28,1001);p32(out+32,1001);p64(out+48,n->size);p64(out+56,PFW_PAGE_BYTES);
 /* Logical virtual 512-byte blocks, not actual disk allocation. */
 p64(out+64,(n->size+511u)/512u);
 uint64_t times[3]={n->atime,n->mtime,n->ctime};for(unsigned i=0;i<3;i++){unsigned at=72+i*16;p64(out+at,times[i]/UINT64_C(1000000000));p64(out+at+8,times[i]%UINT64_C(1000000000));}
}
static void statfs_x86(struct pfw_session*s,struct node*n,uint8_t*out){
 memset(out,0,PFW_V3_STATFS_BYTES);uint64_t blocks=0,files=0,freeblocks=0,freefiles=0;
 if(n->prefix){
   blocks=PFW_PREFIX_MAX/PFW_PAGE_BYTES;uint64_t logical=PFW_PREFIX_MAX-s->prefix_bytes,dirty=PFW_DIRTY_MAX-s->dirty;
   freeblocks=(logical<dirty?logical:dirty)/PFW_PAGE_BYTES;files=PFW_NODES_MAX;
   unsigned used=0;for(unsigned i=0;i<PFW_NODES_MAX;i++)if(s->n[i].used)used++;freefiles=PFW_NODES_MAX-used;
 }else{
   for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*x=&s->n[i];if(!x->used||!x->linked||x->prefix)continue;files++;blocks+=(x->size+PFW_PAGE_BYTES-1)/PFW_PAGE_BYTES;}
 }
 p64(out,PFW_V3_FS_TYPE);p64(out+8,PFW_PAGE_BYTES);p64(out+16,blocks);p64(out+24,freeblocks);p64(out+32,freeblocks);p64(out+40,files);p64(out+48,freefiles);
 p32(out+56,(uint32_t)v3_dev(n));p32(out+60,0);p64(out+64,PFW_V3_NAME_MAX);p64(out+72,PFW_PAGE_BYTES);p64(out+80,n->prefix?0:1);
}
static bool operation_v3(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
 *sz=0;int e=0,ni;uint32_t flags,mode,count;size_t at;char path[PFW_PATH_CAP],p[PFW_PATH_CAP],attr[PFW_PATH_CAP];struct desc*d=NULL;struct node*node;
 switch(op){
 case PFW_V3_UMASK:
  if(n!=4)return false;mode=u32(b);if(mode>0777){e=X_EINVAL;break;}p32(out,s->umask[role]);*sz=4;s->umask[role]=(uint16_t)mode;break;
 case PFW_OPENAT:
  /* Old no-mode OPENAT remains available ONLY without O_CREAT. */
  at=20;if(n<22||!patharg(b,n,&at,p)||at!=n)return false;if(u32(b+16)&PFW_O_CREAT){e=X_EINVAL;break;}return operation_v2(s,role,op,b,n,out,sz,err);
 case PFW_MKDIRAT:
  /* No old fixed mode create operation in v3. */
  if(n<18)return false;at=16;if(!patharg(b,n,&at,p)||at!=n)return false;e=X_EINVAL;break;
 case PFW_V3_OPEN_MODE:
  at=24;if(n<26||!patharg(b,n,&at,p)||at!=n)return false;flags=u32(b+16);mode=u32(b+20);
  if(!(flags&PFW_O_CREAT)||!(flags&3u)||(mode!=0600&&mode!=0666)){e=X_EINVAL;break;}
  e=openv(s,role,b,p,flags,mode&~s->umask[role],out);if(!e)*sz=16;break;
 case PFW_V3_MKDIR_MODE:case PFW_V3_CHMOD_MODE:
  at=20;if(n<22||!patharg(b,n,&at,p)||at!=n)return false;mode=u32(b+16);
  if(op==PFW_V3_MKDIR_MODE){
   if(mode!=0700&&mode!=0777){e=X_EINVAL;break;}e=resolve(s,role,b,p,true,false,path);if(e)break;
   uint32_t idx;e=newnode(s,path,PFW_DIR,(uint16_t)(mode&~s->umask[role]),0,&idx);if(!e)parent_changed(s,path,NULL);break;
  }
  if(mode!=0600){e=X_EINVAL;break;}e=resolve(s,role,b,p,false,true,path);if(e)break;ni=findnode(s,path);if(ni<0){e=X_ENOENT;break;}
  node=&s->n[ni];if(!node->mutable||node->base||!node->prefix||node->kind!=PFW_PREFIX){e=X_EROFS;break;}
  if(node->mode!=mode){node->mode=(uint16_t)mode;touch_ctime(node);}break;
 case PFW_V3_ACCESS:
  at=24;if(n<26||!patharg(b,n,&at,p)||at!=n)return false;mode=u32(b+16);flags=u32(b+20);
  if((mode!=0&&mode!=4)||(flags!=0&&flags!=0x200)){e=X_EINVAL;break;}
  e=resolve(s,role,b,p,false,true,path);if(e)break;ni=findnode(s,path);if(ni<0){e=X_ENOENT;break;}
  if(mode==4&&!metadata_perm(&s->n[ni],0400))e=X_EACCES;break;
 case PFW_READLINKAT:
  at=16;if(n<18||!patharg(b,n,&at,p)||at!=n)return false;
  if(!strcmp(p,"/proc/self/exe")){
   node=&s->n[s->role_exe[role]];if(!node->used||!node->linked||node->kind!=PFW_RUNTIME||node->mutable||!node->base){e=X_EACCES;break;}
   *sz=(uint32_t)strlen(node->path);memcpy(out,node->path,*sz);break;
  }
  return operation_v2(s,role,op,b,n,out,sz,err);
 case PFW_V3_GETXATTR:case PFW_V3_FGETXATTR:
  at=20;if(n<22)return false;count=u32(b+16);
  if(op==PFW_V3_GETXATTR){if(!patharg(b,n,&at,p)||!patharg(b,n,&at,attr)||at!=n)return false;
   e=resolve(s,role,b,p,false,true,path);if(e)break;ni=findnode(s,path);if(ni<0){e=X_ENOENT;break;}node=&s->n[ni];
  }else{if(!patharg(b,n,&at,attr)||at!=n)return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];}
  e=v3_xattr(s,node,attr,count);break;
 case PFW_V3_FSTATFS:case PFW_V3_FSTAT_X86:
  if(n!=16)return false;e=getdesc(s,role,b,&d);if(e)break;node=&s->n[d->node];
  if(!regular_dir(node)){e=X_EINVAL;break;}
  if(op==PFW_V3_FSTATFS){statfs_x86(s,node,out);*sz=PFW_V3_STATFS_BYTES;}
  else{stat_x86(s,node,out);*sz=PFW_V3_STAT_BYTES;}break;
 case PFW_V3_STATAT_X86:
  at=17;if(n<19||b[16]>1||!patharg(b,n,&at,p)||at!=n)return false;e=resolve(s,role,b,p,false,b[16],path);if(e)break;
  ni=findnode(s,path);if(ni<0){e=X_ENOENT;break;}stat_x86(s,&s->n[ni],out);*sz=PFW_V3_STAT_BYTES;break;
 default:return operation_v2(s,role,op,b,n,out,sz,err);
 }
 if(e)*sz=0;*err=e;return true;
}
