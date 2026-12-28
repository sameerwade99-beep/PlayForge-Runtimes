/* Host-only native catalogue + typed VFS core + strict wire parser.
 * No open/stat/path/syscall/exec/socket/mmap/process API in this translation unit.
 * Trusted harness owns immutable verified input buffers. */
#include "pfw_native_catalogue.h"
#include "pfw_wire_v2.h"
#include "pfw_wire_v3.h"
#include "pfw_wire_v4.h"
#include "pfw_wire_v5.h"
#include "pfw_wire_v6.h"
#ifdef PFW_C0_UNIFIED_HOST
#include "pfw_c0_host_unified.h"
#include <errno.h>
#endif
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#define PFW_PATH_CAP (PFW_PATH_MAX+1u)
#define CAT_HEADER 88u
#define CAT_ROW 72u
#define MAX_DESC PFW_HANDLES_MAX
#define FD_NONE UINT32_MAX
/* Explicit x86 Linux errno values; never depend on native host errno. */
enum { X_EACCES=13,X_EBADF=9,X_EEXIST=17,X_EFBIG=27,X_EINVAL=22,X_EISDIR=21,
 X_ELOOP=40,X_EMFILE=24,X_ENOENT=2,X_ENOSPC=28,X_ENOTDIR=20,X_EROFS=30,X_ENOMEM=12,X_ENAMETOOLONG=36,X_ENODATA=61,X_ENOTSUP=95,X_EAGAIN=11,X_EPIPE=32,X_ESPIPE=29,X_EADDRINUSE=98,X_ECONNREFUSED=111,X_ENXIO=6 };
#define MUTABLE 1u
#define PREFIX 2u
static uint16_t u16(const uint8_t*p){return (uint16_t)(p[0]|(uint16_t)p[1]<<8);}
static uint32_t u32(const uint8_t*p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t u64(const uint8_t*p){return u32(p)|((uint64_t)u32(p+4)<<32);}
static void p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void p32(uint8_t*p,uint32_t v){p16(p,(uint16_t)v);p16(p+2,(uint16_t)(v>>16));}
static void p64(uint8_t*p,uint64_t v){p32(p,(uint32_t)v);p32(p+4,(uint32_t)(v>>32));}
static void wipe(void*p,size_t n){volatile uint8_t*v=p;while(n--)*v++=0;}
static bool zero(const uint8_t*p,size_t n){uint8_t z=0;for(size_t i=0;i<n;i++)z|=p[i];return z==0;}
static bool hash(const uint8_t*p,size_t n,uint8_t out[32]){
    unsigned len=0;return EVP_Digest(p,n,out,&len,EVP_sha256(),NULL)==1&&len==32;
}
static bool eqhex(const uint8_t*b,const char*h){static const char*hex="0123456789abcdef";for(unsigned i=0;i<32;i++)if(hex[b[i]>>4]!=h[i*2]||hex[b[i]&15]!=h[i*2+1])return false;return h[64]==0;}
static bool utf8(const uint8_t*p,size_t n){
    if(!n||n>PFW_PATH_MAX)return false;
    for(size_t i=0;i<n;){
        unsigned c=p[i++];if(c<32||c==127)return false;
        if(c<128)continue;
        unsigned k,v,min;
        if(c>=0xc2&&c<=0xdf){k=1;v=c&31;min=0x80;}
        else if(c>=0xe0&&c<=0xef){k=2;v=c&15;min=0x800;}
        else if(c>=0xf0&&c<=0xf4){k=3;v=c&7;min=0x10000;}
        else return false;
        if(k>n-i)return false;
        while(k--){c=p[i++];if((c&0xc0)!=0x80)return false;v=(v<<6)|(c&63);}
        if(v<min||v>0x10ffff||(v>=0xd800&&v<=0xdfff))return false;
    }return true;
}
static bool prefix_path(const char*p){return !strcmp(p,"/runtime/prefix")||!strncmp(p,"/runtime/prefix/",16);}
static bool root_allowed(const char*p){
    static const char *const roots[]={"/runtime","/etc","/lib","/lib64"};
    if(!strcmp(p,"/"))return true;
    for(unsigned i=0;i<4;i++){size_t n=strlen(roots[i]);if(!strncmp(p,roots[i],n)&&(p[n]==0||p[n]=='/'))return true;}return false;
}
static bool canonical_path(const char*p){
    if(p[0]!='/'||!root_allowed(p))return false;
    if(!strcmp(p,"/"))return true;
    for(const char*q=p+1;*q;){const char*e=strchr(q,'/');size_t n=e?(size_t)(e-q):strlen(q);
        if(!n||(n==1&&q[0]=='.')||(n==2&&q[0]=='.'&&q[1]=='.'))return false;
        if(!e)return true;q=e+1;if(!*q)return false;
    }return false;
}
struct catrow{uint32_t id;uint16_t kind,mode;uint64_t size,mtime,off;uint32_t flags;char path[PFW_PATH_CAP],target[PFW_PATH_CAP];};
struct pfw_verified_catalogue{uint32_t users;bool close_requested;uint32_t count;const uint8_t*pack;size_t pack_len;struct catrow r[PFW_NODES_MAX];bool verified;};
static bool virtual_link(const char*p,const char*t){
 return (!strcmp(p,"/runtime/prefix/dosdevices/c:")&&!strcmp(t,"../drive_c"))||
        (!strcmp(p,"/lib64/ld-linux-x86-64.so.2")&&!strcmp(t,"../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"));
}
static bool sign_ok(const uint8_t*cat,size_t len,const uint8_t*sig,size_t slen,const uint8_t pub[32]){
    if(slen!=64)return false;EVP_PKEY*k=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,pub,32);
    EVP_MD_CTX*c=EVP_MD_CTX_new();bool ok=k&&c&&EVP_DigestVerifyInit(c,NULL,NULL,NULL,k)==1&&EVP_DigestVerify(c,sig,slen,cat,len)==1;
    EVP_MD_CTX_free(c);EVP_PKEY_free(k);return ok;
}
bool pfw_catalogue_verify(const uint8_t*cat,size_t len,const uint8_t*sig,size_t slen,const uint8_t pub[32],const uint8_t*pack,size_t plen,struct pfw_verified_catalogue**out){
    if(!out)return false;*out=NULL;
    if(!cat||!sig||!pub||!pack||len<CAT_HEADER||len>2u*1024u*1024u||plen>300u*1024u*1024u||
       memcmp(cat,"PFWCAT1\0",8)||u32(cat+12)||u64(cat+80)!=plen||!sign_ok(cat,len,sig,slen,pub))return false;
    uint32_t count=u32(cat+8);uint8_t sum[32];
    if(count!=315||plen!=235182484||!hash(cat,len,sum)||!eqhex(sum,"3f5d637874ea6b0c8f34cad2aa1d4203eed4a529be4cf71f71b1414864adb7e5")||
       !eqhex(cat+16,"1bdd819a7ad817a8289d3b5bdd7418e345b09bdcd004a6a04535c4e6a0997713")||
       !hash(pack,plen,sum)||memcmp(sum,cat+48,32)||!eqhex(sum,"752ea6914277f5629405db2ce7f8a41610b7967e13a0dbd29ed007acc0bd4896"))return false;
    struct pfw_verified_catalogue*c=calloc(1,sizeof(*c));if(!c)return false;c->count=count;c->pack=pack;c->pack_len=plen;
    size_t at=CAT_HEADER;uint64_t prefix_bytes=0;unsigned links=0;bool fixed_pe=false;
    for(uint32_t i=0;i<count;i++){
        if(len-at<CAT_ROW)goto bad;const uint8_t*q=cat+at;struct catrow*r=&c->r[i];
        r->id=u32(q);r->kind=u16(q+4);r->mode=u16(q+6);r->size=u64(q+8);r->mtime=u64(q+16);r->off=u64(q+24);
        uint16_t pn=u16(q+64),tn=u16(q+66);r->flags=u32(q+68);at+=CAT_ROW;
        if(r->id!=i+1||pn>PFW_PATH_MAX||tn>PFW_PATH_MAX||pn+tn>len-at||!utf8(cat+at,pn)||(tn&&!utf8(cat+at+pn,tn)))goto bad;
        memcpy(r->path,cat+at,pn);memcpy(r->target,cat+at+pn,tn);at+=pn+tn;
        if(!canonical_path(r->path)||(i&&strcmp(c->r[i-1].path,r->path)>=0)||r->flags&~3u||
           ((r->flags&PREFIX)!=0)!=prefix_path(r->path)||r->mode>0777)goto bad;
        bool mut=!strcmp(r->path,"/runtime/prefix/system.reg")||!strcmp(r->path,"/runtime/prefix/user.reg");
        if(((r->flags&MUTABLE)!=0)!=mut)goto bad;
        if(r->kind==PFW_DIR||r->kind==PFW_FIXED_SYMLINK){
            if(r->off||!zero(q+32,32)||(r->flags&MUTABLE))goto bad;
            if(r->kind==PFW_DIR){if(r->size||tn)goto bad;}
            else if(r->size!=tn||!virtual_link(r->path,r->target)||++links>2)goto bad;
        }else{
            if(tn||r->kind==PFW_NX_SECTION||r->kind<PFW_RUNTIME||r->kind>PFW_PINNED_GLIBC||
               r->size>PFW_FILE_MAX||r->off>plen||r->size>plen-r->off||!hash(pack+r->off,(size_t)r->size,sum)||memcmp(sum,q+32,32))goto bad;
            if(r->kind==PFW_FIXED_PE){if(strcmp(r->path,"/runtime/prefix/drive_c/pf444.exe")||fixed_pe||r->size!=252082||(r->flags&MUTABLE)||memcmp(pack+r->off,"MZ",2))goto bad;fixed_pe=true;}
            if(r->kind==PFW_PINNED_GLIBC&&(strncmp(r->path,"/lib/x86_64-linux-gnu/",22)||r->size<64||memcmp(pack+r->off,"\x7f""ELF\x02\x01",6)||u16(pack+r->off+18)!=62))goto bad;
            if(r->kind==PFW_PINNED_SYSTEM_DATA&&strncmp(r->path,"/etc/",5))goto bad;
            if(r->kind==PFW_RUNTIME&&strncmp(r->path,"/runtime/",9))goto bad;
            if(r->kind==PFW_PREFIX&&!prefix_path(r->path))goto bad;
            if(r->flags&PREFIX){prefix_bytes+=r->size;if(prefix_bytes>PFW_PREFIX_MAX)goto bad;}
        }
        if(strcmp(r->path,"/")){
            char parent[PFW_PATH_CAP];strcpy(parent,r->path);char*slash=strrchr(parent,'/');if(slash==parent)slash[1]=0;else *slash=0;
            bool found=false;for(uint32_t j=0;j<i;j++)if(c->r[j].kind==PFW_DIR&&!strcmp(c->r[j].path,parent)){found=true;break;}
            if(!found)goto bad;
        }else if(i||r->kind!=PFW_DIR)goto bad;
    }
    if(at!=len||!fixed_pe||links!=2)goto bad;c->verified=true;*out=c;return true;
bad:free(c);return false;
}
void pfw_catalogue_close(struct pfw_verified_catalogue*c){if(c){c->verified=false;c->close_requested=true;if(!c->users)free(c);}}
struct page{uint32_t index;uint8_t data[PFW_PAGE_BYTES];struct page*next;};
struct node{
#ifdef PFW_C0_UNIFIED_HOST
 bool c0_tag,c0_closed,c0_promoted,c0_mapped;struct c0_handle c0h;struct c0_lease c0l;uint8_t c0_log_role,c0_log_stream;
#endif
 bool used,linked,mutable,prefix,passcred,ever_data;uint16_t kind,mode,ipc,eidx;uint8_t side;uint64_t id,size,mtime,atime,ctime,base_limit;uint32_t refs;const struct catrow*base;struct page*pages;char path[PFW_PATH_CAP],target[PFW_PATH_CAP];};
struct snaprow{uint64_t ino;uint8_t type;char name[PFW_PATH_CAP];};
struct snapshot{uint32_t count;struct snaprow row[PFW_NODES_MAX+2u];};
_Static_assert(sizeof(struct snapshot)*PFW_V2_SNAPSHOT_MAX<=8u*1024u*1024u,"snapshot cap");
struct transaction{bool active;uint8_t token[16];uint32_t desc;uint64_t start,end;};
struct desc{bool used,append,nonblock;uint32_t node,refs,access,status_static;uint64_t off,gen;struct snapshot*snapshot;};
struct hdl{bool used,cloexec;uint8_t token[16];uint32_t desc;unsigned role;};
struct ticket{bool used;uint8_t token[32];uint32_t desc;unsigned dest;uint16_t kind;};
struct pfw_authenticated_peer{unsigned role;bool active;uint64_t next;};
struct fifo{uint8_t*buf;uint32_t head,used;uint64_t read_pos,write_pos;};
struct ipc_pair{bool used,stream,alive[2],write_open[2];uint64_t identity;uint32_t node[2];struct fifo q[2];};
struct io_tx{bool active,bulk,positional,v5,recvmsg;uint8_t token[16];uint32_t desc,total,sent,alloc,control,reserved;uint64_t start,ctrl_mask;uint8_t*data;};
struct control{bool active,cred;uint16_t pair;uint8_t side,sender;uint32_t held;uint64_t anchor,end;};
struct interest{bool used;uint32_t desc,slot,events;uint64_t gen,data;};
struct epobj{bool used;uint32_t cursor;struct interest row[PFW_V6_INTEREST_MAX];};
struct waitrec{bool active,deferred;uint8_t token[16];uint16_t kind;uint32_t desc,events,max;uint64_t deadline,seq;};
struct lockrec{bool active;unsigned role;uint32_t node;uint64_t id;};
struct pfw_session{
#ifdef PFW_C0_UNIFIED_HOST
 struct c0_provider*c0;bool c0_scope,c0_fault,c0_worker_bound,c0_worker_pending;uint64_t c0_pending_node;uint8_t c0_pending_challenge[16];
 unsigned c0_client_phase;struct pfw_authenticated_peer c0_replacement;uint8_t c0_exec_epoch[16];
 bool c0_stdio_ready[2],c0_boot_built[3];uint32_t c0_null_node,c0_log_used[2][2];uint8_t c0_stdio[2][3][16],c0_log[2][2][65536];
#endif
 const struct pfw_verified_catalogue*cat;bool dead;uint16_t protocol;uint64_t serial,prefix_bytes,section_bytes,desc_serial,now;uint32_t section_count,dirty,snapshots,cwd[2],role_exe[2];uint16_t umask[2];
 struct transaction tx[2];struct io_tx iotx[2];struct ipc_pair ipc[PFW_V4_PIPE_MAX+PFW_V4_STREAM_MAX];uint32_t pipe_count,stream_count,queue_bytes;struct control ctrl[PFW_V5_CONTROLS];uint32_t listener,socket_path,pending[PFW_V5_BACKLOG],pending_count;bool listening;char server_dir[PFW_PATH_CAP];struct epobj ep[PFW_V6_EPOLL_MAX];struct waitrec wait[2];struct lockrec lock;
 struct node n[PFW_NODES_MAX];struct desc d[MAX_DESC];struct hdl h[PFW_HANDLES_MAX];struct ticket t[PFW_TICKETS_MAX];struct pfw_authenticated_peer peers[2];
};
#ifdef PFW_C0_UNIFIED_HOST
static bool c0_family(struct pfw_session*s,const char*p);
#endif
static void snapshot_free(struct pfw_session*s,struct desc*d);
static bool cwd_marker(const uint8_t*t);
static bool regular_dir(const struct node*n);
static bool desc_pending(struct pfw_session*s,uint32_t di);
static bool metadata_perm(const struct node*n,unsigned owner);
static int parent_writable(struct pfw_session*s,const char*p);
static void parent_changed(struct pfw_session*s,const char*a,const char*b);
static void touch_ctime(struct node*n);
static void touch_data(struct node*n);
static bool ipc_kind(uint16_t k);
static void ipc_drop_endpoint(struct pfw_session*s,struct node*n);
static void v4_clear(struct pfw_session*s);
static bool io_pending(struct pfw_session*s,uint32_t di);
static bool v4_tx_token_used(struct pfw_session*s,const uint8_t*t);
static bool v5_socket_kind(uint16_t k);
static bool v5_init_server_dir(struct pfw_session*s);
static void v5_clear(struct pfw_session*s);
static void v5_drop_node(struct pfw_session*s,struct node*n);
static void v5_drop_controls(struct pfw_session*s,unsigned pair,unsigned side);
static void v6_clear(struct pfw_session*s);
static void v6_drop_node(struct pfw_session*s,struct node*n);
static void v6_desc_gone(struct pfw_session*s,uint32_t di,uint64_t gen);
static bool v6_wait_token_used(struct pfw_session*s,const uint8_t*t);
static void freepages(struct pfw_session*s,struct node*n){
    struct page*p=n->pages;while(p){struct page*q=p->next;wipe(p->data,sizeof(p->data));free(p);s->dirty-=PFW_PAGE_BYTES;p=q;}n->pages=NULL;
}
static void gc(struct pfw_session*s,uint32_t ni){
    struct node*n=&s->n[ni];if(n->used&&!n->linked&&!n->refs){
       if(n->prefix&&(n->kind==PFW_PREFIX||n->kind==PFW_FIXED_PE))s->prefix_bytes-=n->size;
       if(n->kind==PFW_NX_SECTION){s->section_bytes-=n->size;s->section_count--;}
       if(ipc_kind(n->kind))ipc_drop_endpoint(s,n);else if(s->protocol>=PFW_PROTOCOL_V5)v5_drop_node(s,n);if(s->protocol==PFW_PROTOCOL_V6)v6_drop_node(s,n);freepages(s,n);memset(n,0,sizeof(*n));
    }
}
static void drop(struct pfw_session*s,uint32_t di){
    struct desc*d=&s->d[di];if(!d->used||!d->refs)return;
    if(--d->refs==0){uint32_t ni=d->node;
#ifdef PFW_C0_UNIFIED_HOST
        if(!s->dead&&s->n[ni].c0_tag&&!s->n[ni].c0_closed)s->c0_fault=true;
#endif
        s->n[ni].refs--;if(s->protocol==PFW_PROTOCOL_V6)v6_desc_gone(s,di,d->gen);snapshot_free(s,d);memset(d,0,sizeof(*d));gc(s,ni);}
}
static void clear_session(struct pfw_session*s){
    if(s->dead)return;s->dead=true;v4_clear(s);v5_clear(s);v6_clear(s);
    for(unsigned i=0;i<PFW_NODES_MAX;i++)if(s->n[i].used)freepages(s,&s->n[i]);
    for(unsigned i=0;i<MAX_DESC;i++)snapshot_free(s,&s->d[i]);wipe(s->tx,sizeof(s->tx));wipe(s->cwd,sizeof(s->cwd));wipe(s->role_exe,sizeof(s->role_exe));wipe(s->umask,sizeof(s->umask));
    wipe(s->n,sizeof(s->n));wipe(s->d,sizeof(s->d));wipe(s->h,sizeof(s->h));wipe(s->t,sizeof(s->t));
#ifdef PFW_C0_UNIFIED_HOST
    s->c0_worker_pending=false;s->c0_pending_node=0;wipe(s->c0_pending_challenge,16);
    s->c0_replacement.active=false;wipe(s->c0_exec_epoch,16);wipe(s->c0_stdio,sizeof(s->c0_stdio));wipe(s->c0_log,sizeof(s->c0_log));wipe(s->c0_log_used,sizeof(s->c0_log_used));s->c0_stdio_ready[0]=s->c0_stdio_ready[1]=false;
#endif
    s->prefix_bytes=s->section_bytes=s->section_count=s->dirty=0;s->peers[0].active=s->peers[1].active=false;
}
bool pfw_session_create(const struct pfw_verified_catalogue*c,pfw_verified_read provider,void*trusted_state,struct pfw_session**out){
    /* This host fixture gate uses only the verified immutable in-memory pack.
     * Future signed slice provider requires separate review; reject callbacks now. */
    if(!out)return false;*out=NULL;if(!c||!c->verified||provider||trusted_state)return false;
    struct pfw_session*s=calloc(1,sizeof(*s));if(!s)return false;s->cat=c;s->serial=c->count+1;s->protocol=PFW_PROTOCOL_VERSION;
    for(unsigned i=0;i<c->count;i++){
        const struct catrow*r=&c->r[i];struct node*n=&s->n[i];n->used=n->linked=true;n->mutable=(r->flags&MUTABLE)!=0;n->prefix=(r->flags&PREFIX)!=0;
        n->kind=r->kind;n->mode=r->mode;n->id=r->id;n->size=n->base_limit=r->size;n->mtime=n->atime=n->ctime=r->mtime;n->base=r;strcpy(n->path,r->path);strcpy(n->target,r->target);
        if(n->prefix&&(n->kind==PFW_PREFIX||n->kind==PFW_FIXED_PE))s->prefix_bytes+=n->size;
    }
    s->peers[0]=(struct pfw_authenticated_peer){0,true,1};s->peers[1]=(struct pfw_authenticated_peer){1,true,1};((struct pfw_verified_catalogue*)c)->users++;*out=s;return true;
}
bool pfw_session_create_v2(const struct pfw_verified_catalogue*c,struct pfw_session**out){
    if(!pfw_session_create(c,NULL,NULL,out))return false;
    struct pfw_session*s=*out;s->protocol=PFW_PROTOCOL_V2;s->cwd[0]=s->cwd[1]=0;s->n[0].refs+=2;return true;
}
bool pfw_session_create_v3(const struct pfw_verified_catalogue*c,struct pfw_session**out){
    if(!pfw_session_create_v2(c,out))return false;
    struct pfw_session*s=*out;s->protocol=PFW_PROTOCOL_V3;s->umask[0]=s->umask[1]=022;
    static const char*const exe[2]={"/runtime/wine-wow64/bin/wine","/runtime/wine-wow64/bin/wineserver"};
    for(unsigned role=0;role<2;role++){bool found=false;
      for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*n=&s->n[i];if(n->used&&n->linked&&n->base&&!n->mutable&&n->kind==PFW_RUNTIME&&(n->mode&0100)&&n->base->size>=64&&!memcmp(c->pack+n->base->off,"\x7f""ELF\x02\x01",6)&&u16(c->pack+n->base->off+18)==62&&!strcmp(n->path,exe[role])){s->role_exe[role]=i;found=true;break;}}
      if(!found){pfw_session_close(s);*out=NULL;return false;}
    }
    /* Exact signed closure must satisfy target Linux component limit. */
    for(unsigned i=0;i<c->count;i++){const char*p=c->r[i].path;
      while(*p){if(*p=='/'){p++;continue;}size_t z=strcspn(p,"/");if(z>PFW_V3_NAME_MAX){pfw_session_close(s);*out=NULL;return false;}p+=z;}
    }
    return true;
}
bool pfw_session_create_v4(const struct pfw_verified_catalogue*c,struct pfw_session**out){
    if(!pfw_session_create_v3(c,out))return false;(*out)->protocol=PFW_PROTOCOL_V4;return true;
}
bool pfw_session_create_v5(const struct pfw_verified_catalogue*c,struct pfw_session**out){
    if(!pfw_session_create_v4(c,out))return false;
    struct pfw_session*s=*out;s->protocol=PFW_PROTOCOL_V5;s->listener=s->socket_path=UINT32_MAX;if(!v5_init_server_dir(s)){pfw_session_close(s);*out=NULL;return false;}return true;
}
bool pfw_session_create_v6(const struct pfw_verified_catalogue*c,struct pfw_session**out){
 if(!pfw_session_create_v5(c,out))return false;(*out)->protocol=PFW_PROTOCOL_V6;return true;
}
static struct pfw_authenticated_peer*active_peer(struct pfw_session*s,unsigned role){
#ifdef PFW_C0_UNIFIED_HOST
 if(!role&&s->c0&&s->c0_client_phase==2)return &s->c0_replacement;
#endif
 return &s->peers[role];
}
const struct pfw_authenticated_peer*pfw_test_peer(struct pfw_session*s,unsigned role){if(!s||s->dead||role>=2)return NULL;struct pfw_authenticated_peer*p=active_peer(s,role);return p->active?p:NULL;}
void pfw_session_close(struct pfw_session*s){
#ifdef PFW_C0_UNIFIED_HOST
 if(s&&s->c0)abort(); /* use trusted post-reap pfw_c0_host_finish */
#endif
 if(s){struct pfw_verified_catalogue*c=(struct pfw_verified_catalogue*)s->cat;clear_session(s);wipe(s,sizeof(*s));free(s);if(c&&--c->users==0&&c->close_requested)free(c);}}
static int peer_role(struct pfw_session*s,const struct pfw_authenticated_peer*p){
    if(!s||s->dead||!p)return -1;for(unsigned i=0;i<2;i++)if(p==active_peer(s,i)&&p->active)return (int)i;return -1;
}
void pfw_peer_close(struct pfw_session*s,const struct pfw_authenticated_peer*p){
    int role=peer_role(s,p);if(role<0)return;
    /* This limited fixed two-peer milestone cancels the whole session on either death. */
    clear_session(s);
}
static int findnode(struct pfw_session*s,const char*p){
    for(unsigned i=0;i<PFW_NODES_MAX;i++)if(s->n[i].used&&s->n[i].linked&&!strcmp(s->n[i].path,p))return (int)i;return -1;
}
static int findhandle_raw(struct pfw_session*s,unsigned role,const uint8_t*t){
    for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(s->h[i].used&&s->h[i].role==role&&!memcmp(s->h[i].token,t,16))return (int)i;return -1;
}
static int findhandle(struct pfw_session*s,unsigned role,const uint8_t*t){
 int h=findhandle_raw(s,role,t);
#ifdef PFW_C0_UNIFIED_HOST
 if(h>=0&&s->n[s->d[s->h[h].desc].node].c0_tag)return -1; /* no alternate handle path */
#endif
 return h;
}
static int getdesc(struct pfw_session*s,unsigned role,const uint8_t*t,struct desc**d){
    int h=findhandle(s,role,t);if(h<0)return X_EBADF;*d=&s->d[s->h[h].desc];return 0;
}
static bool random_token(struct pfw_session*s,uint8_t*t,size_t len){
    for(unsigned attempt=0;attempt<4;attempt++){
        if(RAND_bytes(t,(int)len)!=1||zero(t,len))continue;bool unique=true;
        if(len==16){if(s->protocol>=PFW_PROTOCOL_V2&&cwd_marker(t))unique=false;for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(s->h[i].used&&!memcmp(s->h[i].token,t,16)){unique=false;break;}for(unsigned i=0;i<2;i++)if(s->tx[i].active&&!memcmp(s->tx[i].token,t,16))unique=false;if(v4_tx_token_used(s,t)||v6_wait_token_used(s,t))unique=false;}
        else{for(unsigned i=0;i<PFW_TICKETS_MAX;i++)if(s->t[i].used&&!memcmp(s->t[i].token,t,32)){unique=false;break;}}
        if(unique)return true;
    }return false;
}
static int handle_slot(struct pfw_session*s){for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(!s->h[i].used)return (int)i;return -1;}
static int addhandle(struct pfw_session*s,unsigned role,uint32_t di,bool clo,uint8_t out[16]){
#ifdef PFW_C0_UNIFIED_HOST
 if(s->n[s->d[di].node].c0_tag)return X_EACCES;
#endif
    int slot=handle_slot(s);if(slot<0)return X_EMFILE;struct hdl*h=&s->h[slot];
    if(!random_token(s,h->token,16))return X_ENOMEM;
    h->used=true;h->role=role;h->desc=di;h->cloexec=clo;s->d[di].refs++;memcpy(out,h->token,16);return 0;
}
static int open_desc(struct pfw_session*s,unsigned role,uint32_t ni,unsigned flags,uint8_t out[16]){
    unsigned di;for(di=0;di<MAX_DESC&&s->d[di].used;di++){}
    if(di==MAX_DESC)return X_EMFILE;
    s->d[di]=(struct desc){.used=true,.append=(flags&PFW_O_APPEND)!=0,.nonblock=(flags&PFW_V2_O_NONBLOCK)!=0,.status_static=s->protocol>=PFW_PROTOCOL_V2?(PFW_O_LARGEFILE|(flags&(PFW_O_DIRECTORY|PFW_O_NOFOLLOW))):0,.node=ni,.access=flags&3,.gen=++s->desc_serial};
    s->n[ni].refs++;int e=addhandle(s,role,di,(flags&PFW_O_CLOEXEC)!=0,out);
    if(e){s->n[ni].refs--;memset(&s->d[di],0,sizeof(s->d[di]));}
    return e;
}
static void poppath(char*p){char*q=strrchr(p,'/');if(q==p)q[1]=0;else *q=0;}
static int resolve_inner(struct pfw_session*s,const char*base,const char*path,bool missing,bool follow,unsigned links,char out[PFW_PATH_CAP]){
    if(links>2)return X_ELOOP;char current[PFW_PATH_CAP];strcpy(current,path[0]=='/'?"/":base);
    const char*q=path;while(*q){
        if(*q=='/'){q++;continue;}
        const char*e=strchr(q,'/');size_t n=e?(size_t)(e-q):strlen(q);bool rest=e!=NULL;
        if(s->protocol>=PFW_PROTOCOL_V3){
          if(n>PFW_V3_NAME_MAX)return X_ENAMETOOLONG;
          int cur=findnode(s,current);if(cur<0)return X_ENOENT;
          if(s->n[cur].kind!=PFW_DIR)return X_ENOTDIR;if(!metadata_perm(&s->n[cur],0100))return X_EACCES;
        }
        if(n==1&&q[0]=='.'){q+=n;continue;}
        if(n==2&&q[0]=='.'&&q[1]=='.'){if(!strcmp(current,"/"))return X_EACCES;poppath(current);q+=n;continue;}
        size_t old=strlen(current);size_t add=strcmp(current,"/")?1:0;
        if(old+add+n>=PFW_PATH_CAP)return X_EINVAL;
        if(add)current[old++]='/';memcpy(current+old,q,n);current[old+n]=0;
        if(!root_allowed(current))return X_EACCES;
        int ni=findnode(s,current);
        if(ni<0){if(missing&&!rest){strcpy(out,current);return 0;}return X_ENOENT;}
        struct node*node=&s->n[ni];
        if(node->kind==PFW_FIXED_SYMLINK&&(rest||follow)){
            if(!virtual_link(current,node->target))return X_ELOOP;
            char joined[PFW_PATH_CAP];size_t a=strlen(node->target),b=e?strlen(e):0;
            if(a+b>=sizeof(joined))return X_EINVAL;memcpy(joined,node->target,a);if(b)memcpy(joined+a,e,b);joined[a+b]=0;
            poppath(current);return resolve_inner(s,current,joined,missing,follow,links+1,out);
        }
        if(rest&&node->kind!=PFW_DIR)return X_ENOTDIR;
        q+=n;
    }
    strcpy(out,current);return 0;
}
static int resolve(struct pfw_session*s,unsigned role,const uint8_t*dir,const char*p,bool missing,bool follow,char out[PFW_PATH_CAP]){
    const char*base="/";
    if(p[0]!='/'){
        if(zero(dir,16))return X_EACCES;struct node*n;
        if(s->protocol>=PFW_PROTOCOL_V2&&cwd_marker(dir))n=&s->n[s->cwd[role]];
        else{struct desc*d;int e=getdesc(s,role,dir,&d);if(e)return e;n=&s->n[d->node];}
        if(n->kind!=PFW_DIR)return X_ENOTDIR;if(!n->linked)return X_ENOENT;base=n->path;
    }
    int e=resolve_inner(s,base,p,missing,follow,0,out);
#ifdef PFW_C0_UNIFIED_HOST
    if(!e&&!s->c0_scope&&c0_family(s,out))return X_EACCES;
#endif
    return e;
}
static int newnode(struct pfw_session*s,const char*p,uint16_t kind,uint16_t mode,uint64_t size,uint32_t*result){
#ifdef PFW_C0_UNIFIED_HOST
    if(!s->c0_scope&&c0_family(s,p))return X_EACCES;
#endif
    unsigned i;for(i=0;i<PFW_NODES_MAX&&s->n[i].used;i++){}if(i==PFW_NODES_MAX)return X_ENOSPC;
    if(p){
        if(findnode(s,p)>=0)return X_EEXIST;
        if(!prefix_path(p)||!strcmp(p,"/runtime/prefix")||!strcmp(p,"/runtime/prefix/drive_c/pf444.exe"))return X_EROFS;
        char parent[PFW_PATH_CAP];strcpy(parent,p);poppath(parent);int pi=findnode(s,parent);if(pi<0)return X_ENOENT;if(s->n[pi].kind!=PFW_DIR)return X_ENOTDIR;
        if(s->protocol>=PFW_PROTOCOL_V3){int e=parent_writable(s,p);if(e)return e;}
    }else if(kind!=PFW_NX_SECTION||size>PFW_SECTION_MAX||s->section_count>=PFW_SECTION_COUNT_MAX||size>PFW_SECTION_TOTAL_MAX-s->section_bytes)return X_ENOSPC;
    struct node*n=&s->n[i];*n=(struct node){.used=true,.linked=p!=NULL,.mutable=true,.prefix=p!=NULL,.kind=kind,.mode=mode,.id=s->serial++,.size=size};
    if(p)strcpy(n->path,p);else{s->section_count++;s->section_bytes+=size;}
    *result=i;return 0;
}
static struct page*pagefind(struct node*n,uint32_t index){for(struct page*p=n->pages;p;p=p->next)if(p->index==index)return p;return NULL;}
static void pagefill(struct pfw_session*s,struct node*n,uint32_t index,uint8_t dest[PFW_PAGE_BYTES]){
    struct page*p=pagefind(n,index);if(p){memcpy(dest,p->data,PFW_PAGE_BYTES);return;}
    memset(dest,0,PFW_PAGE_BYTES);uint64_t off=(uint64_t)index*PFW_PAGE_BYTES;
    if(n->base&&off<n->base_limit){uint64_t k=n->base_limit-off;if(k>PFW_PAGE_BYTES)k=PFW_PAGE_BYTES;memcpy(dest,s->cat->pack+n->base->off+off,(size_t)k);}
}
static int readnode(struct pfw_session*s,struct node*n,uint64_t offset,uint32_t count,uint8_t*out,uint32_t*done){
#ifdef PFW_C0_UNIFIED_HOST
    if(n->c0_tag){s->c0_fault=true;return X_EACCES;}
#endif
    if(offset>PFW_FILE_MAX||count>PFW_IO_MAX)return X_EINVAL;if(n->kind==PFW_DIR)return X_EISDIR;if(n->kind==PFW_FIXED_SYMLINK)return X_EINVAL;
    uint64_t end=offset+count;if(end>n->size)end=n->size;*done=0;uint8_t page[PFW_PAGE_BYTES];
    while(offset<end){uint32_t idx=(uint32_t)(offset/PFW_PAGE_BYTES),st=(uint32_t)(offset%PFW_PAGE_BYTES),k=PFW_PAGE_BYTES-st;if(k>end-offset)k=(uint32_t)(end-offset);pagefill(s,n,idx,page);memcpy(out+*done,page+st,k);offset+=k;*done+=k;}
    wipe(page,sizeof(page));return 0;
}
static int growcheck(struct pfw_session*s,struct node*n,uint64_t end){
    if(!n->mutable||(n->kind!=PFW_PREFIX&&n->kind!=PFW_NX_SECTION))return X_EROFS;
    if(end>(n->kind==PFW_NX_SECTION?PFW_SECTION_MAX:PFW_FILE_MAX))return X_EFBIG;
    uint64_t grow=end>n->size?end-n->size:0;
    if(n->prefix&&grow>PFW_PREFIX_MAX-s->prefix_bytes)return X_ENOSPC;
    if(n->kind==PFW_NX_SECTION&&grow>PFW_SECTION_TOTAL_MAX-s->section_bytes)return X_ENOSPC;
    return 0;
}
static void setsize(struct pfw_session*s,struct node*n,uint64_t size){
    if(n->prefix){s->prefix_bytes-=n->size;s->prefix_bytes+=size;}
    if(n->kind==PFW_NX_SECTION){s->section_bytes-=n->size;s->section_bytes+=size;}
    if(n->size!=size){if(s->protocol>=PFW_PROTOCOL_V3)touch_data(n);else n->mtime++;}n->size=size;
}
static int writenode(struct pfw_session*s,struct node*n,uint64_t off,const uint8_t*data,uint32_t count,uint32_t*done){
#ifdef PFW_C0_UNIFIED_HOST
    if(n->c0_tag){s->c0_fault=true;return X_EACCES;}
#endif
    if(off>PFW_FILE_MAX||count>PFW_IO_MAX)return X_EINVAL;int e=growcheck(s,n,count?off+count:n->size);if(e)return e;*done=0;if(!count)return 0;
    uint64_t end=off+count;uint32_t first=(uint32_t)(off/PFW_PAGE_BYTES),last=(uint32_t)((end-1)/PFW_PAGE_BYTES);
    struct page*created[18]={0};unsigned nnew=0;
    for(uint32_t i=first;i<=last;i++)if(!pagefind(n,i))nnew++;
    if(nnew>18||nnew*PFW_PAGE_BYTES>PFW_DIRTY_MAX-s->dirty)return X_ENOSPC;
    unsigned j=0;for(uint32_t i=first;i<=last;i++)if(!pagefind(n,i)){
        struct page*p=malloc(sizeof(*p));if(!p){for(unsigned k=0;k<j;k++){wipe(created[k]->data,PFW_PAGE_BYTES);free(created[k]);}return X_ENOMEM;}
        p->index=i;pagefill(s,n,i,p->data);created[j++]=p;
    }
    for(unsigned k=0;k<j;k++){created[k]->next=n->pages;n->pages=created[k];s->dirty+=PFW_PAGE_BYTES;}
    while(off<end){uint32_t idx=(uint32_t)(off/PFW_PAGE_BYTES),st=(uint32_t)(off%PFW_PAGE_BYTES),k=PFW_PAGE_BYTES-st;if(k>end-off)k=(uint32_t)(end-off);struct page*p=pagefind(n,idx);memcpy(p->data+st,data+*done,k);off+=k;*done+=k;}
    if(end>n->size)setsize(s,n,end);else if(s->protocol>=PFW_PROTOCOL_V3)touch_data(n);else n->mtime++;
    return 0;
}
static int truncnode(struct pfw_session*s,struct node*n,uint64_t size){
#ifdef PFW_C0_UNIFIED_HOST
    if(n->c0_tag){s->c0_fault=true;return X_EACCES;}
#endif
    int e=growcheck(s,n,size);if(e)return e;
    if(size<n->size){
        if(n->base_limit>size)n->base_limit=size;
        struct page**q=&n->pages;while(*q){struct page*p=*q;uint64_t off=(uint64_t)p->index*PFW_PAGE_BYTES;
            if(off>=size){*q=p->next;wipe(p->data,sizeof(p->data));free(p);s->dirty-=PFW_PAGE_BYTES;}
            else{if(off+PFW_PAGE_BYTES>size)wipe(p->data+(size-off),(size_t)(off+PFW_PAGE_BYTES-size));q=&p->next;}
        }
    }setsize(s,n,size);return 0;
}
static int openv(struct pfw_session*s,unsigned role,const uint8_t*dir,const char*path,unsigned f,unsigned create_mode,uint8_t out[16]){
    uint32_t allowed=PFW_X86_OPEN_ALLOWED|(s->protocol>=PFW_PROTOCOL_V2?PFW_V2_O_NONBLOCK:0);
    if(f&~allowed||(f&3)==3||((f&PFW_O_EXCL)&&!(f&PFW_O_CREAT))||((f&PFW_O_CREAT)&&(f&PFW_O_DIRECTORY))||((f&PFW_O_TRUNC)&&!(f&3)))return X_EINVAL;
    if(handle_slot(s)<0)return X_EMFILE;
    char p[PFW_PATH_CAP];int e=resolve(s,role,dir,path,(f&PFW_O_CREAT)!=0,(f&(PFW_O_NOFOLLOW|PFW_O_EXCL))==0,p);if(e)return e;
    int ni=findnode(s,p);bool created=false;
    if(ni<0){if(!(f&PFW_O_CREAT))return X_ENOENT;uint32_t n;e=newnode(s,p,PFW_PREFIX,(uint16_t)create_mode,0,&n);if(e)return e;ni=(int)n;created=true;}
    else if((f&PFW_O_CREAT)&&(f&PFW_O_EXCL))return X_EEXIST;
    struct node*n=&s->n[ni];
    if(n->kind==PFW_FIXED_SYMLINK)e=X_ELOOP;
    else if(n->kind==PFW_VSOCKET_PATH)e=X_ENXIO;
    else if((f&PFW_V2_O_NONBLOCK)&&!regular_dir(n))e=X_EINVAL;
    else if((f&PFW_O_DIRECTORY)&&n->kind!=PFW_DIR)e=X_ENOTDIR;
    else if(n->kind==PFW_DIR&&(f&(3|PFW_O_TRUNC|PFW_O_APPEND)))e=X_EISDIR;
    else if((f&(3|PFW_O_TRUNC))&&!n->mutable)e=X_EROFS;
    else if(s->protocol>=PFW_PROTOCOL_V3&&!created&&(((f&3)!=PFW_O_WRONLY&&!metadata_perm(n,0400))||((f&3)!=PFW_O_RDONLY&&!metadata_perm(n,0200))))e=X_EACCES;
    if(!e)e=open_desc(s,role,(uint32_t)ni,f,out);
    if(!e&&(f&PFW_O_TRUNC)){e=truncnode(s,n,0);if(e){int h=findhandle(s,role,out);uint32_t di=s->h[h].desc;wipe(&s->h[h],sizeof(s->h[h]));drop(s,di);}}
    if(e&&created){n->linked=false;gc(s,(uint32_t)ni);}else if(!e&&created&&s->protocol>=PFW_PROTOCOL_V3)parent_changed(s,p,NULL);return e;
}
static void meta(struct node*n,uint8_t*out){p64(out,n->id);p64(out+8,n->size);p64(out+16,n->mtime);p32(out+24,n->mode);p16(out+28,n->kind);p16(out+30,(uint16_t)n->linked);p32(out+32,1001);p32(out+36,1001);}
static bool patharg(const uint8_t*b,size_t n,size_t*at,char p[PFW_PATH_CAP]){
    if(n-*at<2)return false;uint16_t k=u16(b+*at);*at+=2;if(k>n-*at||!utf8(b+*at,k))return false;memcpy(p,b+*at,k);p[k]=0;*at+=k;return true;
}
static int dentcmp(const void*a,const void*b){const struct node*x=*(const struct node*const*)a,*y=*(const struct node*const*)b;return strcmp(x->path,y->path);}
static int dents(struct pfw_session*s,struct desc*d,uint16_t count,uint8_t*out,uint32_t*sz){
    struct node*n=&s->n[d->node];if(n->kind!=PFW_DIR)return X_ENOTDIR;if(!count||count>128)return X_EINVAL;
    struct node*rows[PFW_NODES_MAX];unsigned total=0;size_t k=strlen(n->path);if(k==1)k=0;
    for(unsigned i=0;i<PFW_NODES_MAX;i++){struct node*x=&s->n[i];if(!x->used||!x->linked||x==n||strncmp(x->path,n->path,k)||x->path[k]!='/')continue;const char*name=x->path+k+1;if(*name&&!strchr(name,'/'))rows[total++]=x;}
    qsort(rows,total,sizeof(*rows),dentcmp);unsigned written=0;*sz=2;
    while(d->off<total&&written<count){struct node*x=rows[d->off];const char*name=x->path+k+1;size_t l=strlen(name);if(*sz+2+l+PFW_META_BYTES>PFW_IO_MAX)break;p16(out+*sz,(uint16_t)l);memcpy(out+*sz+2,name,l);meta(x,out+*sz+2+l);*sz+=(uint32_t)(2+l+PFW_META_BYTES);d->off++;written++;}
    p16(out,(uint16_t)written);return 0;
}
/* Wire parser/dispatch is below. Malformed frames return false and terminate
 * this fixed two-peer session; valid semantic errors return explicit errno. */
static bool operation(struct pfw_session*s,unsigned role,uint16_t op,const uint8_t*b,size_t n,uint8_t*out,uint32_t*sz,int*err){
    char p[PFW_PATH_CAP],q[PFW_PATH_CAP],a[PFW_PATH_CAP],z[PFW_PATH_CAP];struct desc*d=NULL;size_t at=0;uint32_t count=0,ni=0;int e=0,idx;uint64_t offset=0;*sz=0;
    switch(op){
    case PFW_OPENAT:
      if(n<22)return false;at=20;if(!patharg(b,n,&at,p)||at!=n)return false;e=openv(s,role,b,p,u32(b+16),0600,out);if(!e)*sz=16;break;
    case PFW_CLOSE:
      if(n!=16)return false;idx=findhandle(s,role,b);if(idx<0)e=X_EBADF;else{uint32_t di=s->h[idx].desc;wipe(&s->h[idx],sizeof(s->h[idx]));drop(s,di);}break;
    case PFW_DUP:
      if(n!=17||b[16]>1)return false;idx=findhandle(s,role,b);if(idx<0)e=X_EBADF;else{e=addhandle(s,role,s->h[idx].desc,b[16],out);if(!e)*sz=16;}break;
    case PFW_READ:case PFW_PREAD:
      if(n!=(op==PFW_READ?20u:28u))return false;count=u32(b+(op==PFW_READ?16:24));if(count>PFW_IO_MAX)return false;
      e=getdesc(s,role,b,&d);if(!e&&d->access==PFW_O_WRONLY)e=X_EBADF;
      if(!e){offset=op==PFW_READ?d->off:u64(b+16);e=readnode(s,&s->n[d->node],offset,count,out,sz);if(!e&&op==PFW_READ)d->off+=*sz;if(!e&&*sz&&s->protocol>=PFW_PROTOCOL_V3&&s->n[d->node].atime<UINT64_MAX)s->n[d->node].atime++;}break;
    case PFW_WRITE:case PFW_PWRITE:
      at=op==PFW_WRITE?20:28;if(n<at)return false;count=u32(b+at-4);if(count>PFW_IO_MAX||n-at!=count)return false;
      e=getdesc(s,role,b,&d);if(!e&&!d->access)e=X_EBADF;
      if(!e){offset=d->append?s->n[d->node].size:(op==PFW_WRITE?d->off:u64(b+16));e=writenode(s,&s->n[d->node],offset,b+at,count,&ni);if(!e){p32(out,ni);*sz=4;if(op==PFW_WRITE&&ni)d->off=offset+ni;}}break;
    case PFW_LSEEK:
      if(n!=28||u32(b+24)>2)return false;e=getdesc(s,role,b,&d);
      if(!e){uint32_t wh=u32(b+24);int64_t off=(int64_t)u64(b+16);uint64_t base=wh==0?0:wh==1?d->off:s->n[d->node].size;
       if(s->n[d->node].kind==PFW_DIR&&(wh||off))e=X_EINVAL;
       else if(off<-(int64_t)base||off>(int64_t)PFW_FILE_MAX-(int64_t)base)e=X_EINVAL;
       else{d->off=(uint64_t)((int64_t)base+off);p64(out,d->off);*sz=8;}}break;
    case PFW_FSTAT:
      if(n!=16)return false;e=getdesc(s,role,b,&d);if(!e){meta(&s->n[d->node],out);*sz=PFW_META_BYTES;}break;
    case PFW_STATAT:case PFW_READLINKAT:case PFW_MKDIRAT:case PFW_UNLINKAT:
      at=op==PFW_STATAT?17:16;if(n<at+2||(op==PFW_STATAT&&b[16]>1)||!patharg(b,n,&at,p)||at!=n)return false;
      e=resolve(s,role,b,p,op==PFW_MKDIRAT,op==PFW_STATAT&&b[16],a);if(e)break;
      if(op==PFW_MKDIRAT){e=newnode(s,a,PFW_DIR,0700,0,&ni);break;}
      idx=findnode(s,a);if(idx<0){e=X_ENOENT;break;}
      if(op==PFW_STATAT){meta(&s->n[idx],out);*sz=PFW_META_BYTES;}
      else if(op==PFW_READLINKAT){if(s->n[idx].kind!=PFW_FIXED_SYMLINK)e=X_EINVAL;else{*sz=(uint32_t)strlen(s->n[idx].target);memcpy(out,s->n[idx].target,*sz);}}
      else{if(s->protocol==PFW_PROTOCOL_V6&&s->lock.active&&s->lock.node==(uint32_t)idx){e=X_ENOTSUP;break;}if(s->n[idx].kind==PFW_DIR)e=X_EISDIR;else if(!s->n[idx].mutable)e=X_EROFS;else{if(s->protocol>=PFW_PROTOCOL_V3&&(e=parent_writable(s,a)))break;if(s->protocol>=PFW_PROTOCOL_V3){touch_ctime(&s->n[idx]);parent_changed(s,a,NULL);}s->n[idx].linked=false;gc(s,(uint32_t)idx);}}break;
    case PFW_GETDENTS:
      if(n!=18)return false;e=getdesc(s,role,b,&d);if(!e)e=dents(s,d,u16(b+16),out,sz);break;
    case PFW_RENAMEAT:
      if(n<36)return false;at=16;if(!patharg(b,n,&at,p)||n-at<18)return false;const uint8_t*newdir=b+at;at+=16;if(!patharg(b,n,&at,q)||at!=n)return false;
      if(memcmp(b,newdir,16)){e=X_EACCES;break;} /* reference same-dir-token semantics only */
      e=resolve(s,role,b,p,false,false,a);if(!e)e=resolve(s,role,newdir,q,true,false,z);if(e)break;
      idx=findnode(s,a);if(idx<0){e=X_ENOENT;break;}struct node*node=&s->n[idx];
      if(!node->mutable||node->kind!=PFW_PREFIX||!prefix_path(z)||!strcmp(z,"/runtime/prefix/drive_c/pf444.exe")){e=X_EROFS;break;}
      if(s->protocol>=PFW_PROTOCOL_V3){e=parent_writable(s,a);if(!e)e=parent_writable(s,z);if(e)break;}
      if(!strcmp(a,z))break;int old=findnode(s,z);
      if(s->protocol==PFW_PROTOCOL_V6&&s->lock.active&&(s->lock.node==(uint32_t)idx||(old>=0&&s->lock.node==(uint32_t)old))){e=X_ENOTSUP;break;}
      if(old>=0){if(!s->n[old].mutable||s->n[old].kind!=PFW_PREFIX){e=X_EROFS;break;}if(s->protocol>=PFW_PROTOCOL_V3)touch_ctime(&s->n[old]);s->n[old].linked=false;gc(s,(uint32_t)old);}
      if(s->protocol>=PFW_PROTOCOL_V3){touch_ctime(node);parent_changed(s,a,z);}strcpy(node->path,z);break;
    case PFW_FTRUNCATE:
      if(n!=24)return false;e=getdesc(s,role,b,&d);if(!e&&!d->access)e=X_EBADF;if(!e)e=truncnode(s,&s->n[d->node],u64(b+16));break;
    case PFW_SECTION_NEW:
      if(n!=8)return false;if(u64(b)>PFW_SECTION_MAX){e=X_EINVAL;break;}if(handle_slot(s)<0){e=X_EMFILE;break;}e=newnode(s,NULL,PFW_NX_SECTION,0600,u64(b),&ni);if(!e){e=open_desc(s,role,ni,PFW_O_RDWR,out);if(e)gc(s,ni);else *sz=16;}break;
    case PFW_TRANSFER_ISSUE:
      if(n!=20)return false;count=u16(b+16);if(count>=2||count==role||!active_peer(s,count)->active){e=X_EACCES;break;}
      idx=findhandle(s,role,b);if(idx<0){e=X_EBADF;break;}ni=s->h[idx].desc;d=&s->d[ni];if(u16(b+18)!=s->n[d->node].kind||s->n[d->node].kind==PFW_FIXED_SYMLINK){e=X_EACCES;break;}
      for(idx=0;idx<PFW_TICKETS_MAX&&s->t[idx].used;idx++){}if(idx==PFW_TICKETS_MAX){e=X_ENOSPC;break;}
      if(!random_token(s,s->t[idx].token,32)){e=X_ENOMEM;break;}s->t[idx].used=true;s->t[idx].desc=ni;s->t[idx].kind=u16(b+18);s->t[idx].dest=count;d->refs++;memcpy(out,s->t[idx].token,32);*sz=32;break;
    case PFW_TRANSFER_RECEIVE:
      if(n!=35||b[34]>1)return false;for(idx=0;idx<PFW_TICKETS_MAX;idx++)if(s->t[idx].used&&!memcmp(s->t[idx].token,b,32))break;
      if(idx==PFW_TICKETS_MAX){e=X_EBADF;break;}if(s->t[idx].dest!=role||s->t[idx].kind!=u16(b+32)){e=X_EACCES;break;}
      ni=s->t[idx].desc;e=addhandle(s,role,ni,b[34],out);if(!e){wipe(&s->t[idx],sizeof(s->t[idx]));drop(s,ni);*sz=16;}break;
    default:return false;
    }
    if(e)*sz=0;*err=e;return true;
}
 #include "pfw_vfs_v2.inc"
#include "pfw_vfs_v3.inc"
#include "pfw_vfs_v4.inc"
#include "pfw_vfs_v5.inc"
#include "pfw_vfs_v6.inc"
#ifdef PFW_C0_UNIFIED_HOST
#include "pfw_c0_host_unified.inc"
#endif
bool pfw_dispatch_frame(struct pfw_session*s,const struct pfw_authenticated_peer*peer,const uint8_t*req,size_t n,uint8_t*resp,size_t cap,size_t*used){
    if(used)*used=0;int role=peer_role(s,peer);if(role<0)return false;
    if(!req||!resp||!used||n<PFW_HEADER_BYTES||n>PFW_FRAME_MAX||cap<PFW_FRAME_MAX||u32(req)!=PFW_FRAME_MAGIC||u16(req+4)!=s->protocol||
       u64(req+8)!=peer->next||u32(req+16)!=n-PFW_HEADER_BYTES||u32(req+20)||u64(req+24)||peer->next==UINT64_MAX){clear_session(s);return false;}
    uint16_t op=u16(req+6);uint32_t size;int err;
    if(s->protocol==PFW_PROTOCOL_V6&&s->wait[role].active&&s->wait[role].deferred){clear_session(s);return false;}
    bool ok;
#ifdef PFW_C0_UNIFIED_HOST
    if(s->c0_worker_pending){clear_session(s);return false;} /* no virtual op while admission pending */
    int special=c0_dispatch_special(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err);
    if(special)ok=special>0;else
#endif
    ok=s->protocol==PFW_PROTOCOL_V6?operation_v6(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err):s->protocol==PFW_PROTOCOL_V5?operation_v5(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err):s->protocol==PFW_PROTOCOL_V4?operation_v4(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err):s->protocol>=PFW_PROTOCOL_V3?operation_v3(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err):s->protocol==PFW_PROTOCOL_V2?operation_v2(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err):operation(s,(unsigned)role,op,req+PFW_HEADER_BYTES,n-PFW_HEADER_BYTES,resp+PFW_HEADER_BYTES+PFW_RESPONSE_PREFIX,&size,&err);
#ifdef PFW_C0_UNIFIED_HOST
    if(s->c0_fault){clear_session(s);return false;}
#endif
    if(!ok||size>PFW_IO_MAX){clear_session(s);return false;}
    uint64_t seq=active_peer(s,(unsigned)role)->next++;memset(resp,0,PFW_HEADER_BYTES);p32(resp,PFW_FRAME_MAGIC);p16(resp+4,s->protocol);p16(resp+6,op);p64(resp+8,seq);p32(resp+16,PFW_RESPONSE_PREFIX+size);p32(resp+32,(uint32_t)err);p32(resp+36,size);*used=40+size;return true;
}
