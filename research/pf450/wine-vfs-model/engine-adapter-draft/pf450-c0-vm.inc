/* C0 QEMU worker, reviewed source-only VM adapter. All guest code remains
 * data at native layer. No generic host FD or host address mapping. */
extern unsigned c0_role;
extern void pf450_c0_stop(const char*) G_NORETURN;
extern const uint8_t *pf450_dyn_image(int,size_t *);
extern uint32_t pf450_c0_control(unsigned,const uint8_t[96],uint8_t[96]);
#define C0_VM_MAX 64u
#define C0_VM_BYTES (64u*1024u*1024u)
#define C0_X64_MAX UINT64_C(0x7fffffffffff)
#define XMAP_SHARED 1u
#define XMAP_PRIVATE 2u
#define XMAP_FIXED 0x10u
#define XMAP_ANON 0x20u
#define XMAP_DENYWRITE 0x800u
#define XMAP_NORESERVE 0x4000u
#define XMAP_NOREPLACE 0x100000u
enum c0_vm_kind{C0_VANON=1,C0_VSIGNED,C0_VSPARSE,C0_VSHARED,C0_VPROBE};
struct c0_vm_region{bool used,converted;unsigned kind,id;abi_ulong base,len,guard_lo,guard_hi;uint8_t lease[16];};
static struct c0_vm_region c0_regions[C0_VM_MAX];
static uint64_t c0_vm_charged;
static const uint64_t c0_sparse_addr[]={0x10000,0x110000,0x7f000000,UINT64_C(0x7ffffe000000)};
static const uint64_t c0_sparse_len[]={0x100000,0x67ef0000,0xff0000,0x1ff0000};
static unsigned c0_sparse_seen;
static bool c0_vm_range(uint64_t a,uint64_t n){
 if(!n||a>C0_X64_MAX||n-1>C0_X64_MAX-a)return false;
 if(!guest_range_valid_untagged((abi_ulong)a,(abi_ulong)n))return false;
 uintptr_t hb=(uintptr_t)guest_base;if(a>UINTPTR_MAX-hb||n-1>UINTPTR_MAX-(hb+(uintptr_t)a))return false;
 return h2g(g2h_untagged(a))==a;
}
static bool c0_round(uint64_t n,uint64_t*out){if(!n||n>UINT64_MAX-4095)return false;*out=(n+4095)&~UINT64_C(4095);return *out!=0;}
static bool c0_over(uint64_t a,uint64_t n,uint64_t b,uint64_t m){return n&&m&&a<b+m&&b<a+n;}
bool pf450_c0_eof_fault(vaddr a){for(unsigned i=0;i<C0_VM_MAX;i++){struct c0_vm_region*r=&c0_regions[i];if(r->used&&r->kind==C0_VSIGNED&&r->guard_lo<r->guard_hi&&a>=r->guard_lo&&a<r->guard_hi)return true;}return false;}
bool pf450_c0_eof_range(uint64_t a,uint64_t n){if(!n||a>UINT64_MAX-n)return false;for(unsigned i=0;i<C0_VM_MAX;i++){struct c0_vm_region*r=&c0_regions[i];if(r->used&&r->kind==C0_VSIGNED&&r->guard_lo<r->guard_hi&&c0_over(a,n,r->guard_lo,r->guard_hi-r->guard_lo))return true;}return false;}
static bool c0_guard_overlay(struct c0_vm_region*r,uint64_t a,uint64_t b){
 if(r->guard_lo>=r->guard_hi||a>=r->guard_hi||b<=r->guard_lo)return true;
 if(a<=r->guard_lo){r->guard_lo=MIN(b,r->guard_hi);return true;}
 if(b>=r->guard_hi){r->guard_hi=a;return true;}return false;
}
static struct c0_vm_region*c0_region_at(uint64_t a,uint64_t n){
 for(unsigned i=0;i<C0_VM_MAX;i++){struct c0_vm_region*r=&c0_regions[i];if(r->used&&a>=r->base&&a-r->base<=r->len&&n<=r->len-(a-r->base))return r;}return NULL;
}
static struct c0_vm_region*c0_region_new(uint64_t a,uint64_t n,unsigned kind,unsigned id){
 if(!c0_vm_range(a,n))pf450_c0_stop("VM_RANGE");
 for(unsigned i=0;i<C0_VM_MAX;i++){struct c0_vm_region*r=&c0_regions[i];if(r->used&&c0_over(a,n,r->base,r->len))pf450_c0_stop("VM_OVERLAP");}
 for(unsigned i=0;i<C0_VM_MAX;i++)if(!c0_regions[i].used){c0_regions[i]=(struct c0_vm_region){.used=true,.kind=kind,.id=id,.base=a,.len=n};return &c0_regions[i];}
 pf450_c0_stop("VM_RECORD_LIMIT");
}
/* Logical guest bits only; QEMU target_to_host_prot enforces native NX. */
static int c0_guest_prot(unsigned p){
 if(p&~7u||(p&6u)==6)return -1;return ((p&1)?PROT_READ:0)|((p&2)?PROT_WRITE:0)|((p&4)?PROT_EXEC:0);
}
static void c0_charge(uint64_t n){if(n>C0_VM_BYTES-c0_vm_charged)pf450_c0_stop("VM_BYTE_LIMIT");c0_vm_charged+=n;}
static void c0_protect_exact(uint64_t a,uint64_t n,int p){if(n&&target_mprotect(a,n,p)!=0)pf450_c0_stop("VM_MPROTECT");}
static void c0_copy(uint64_t a,uint64_t n,const uint8_t*data,size_t actual){
 if(actual>n||n>SIZE_MAX)pf450_c0_stop("VM_COPY_RANGE");void*p=lock_user(VERIFY_WRITE,a,n,0);if(!p)pf450_c0_stop("VM_COPY_PTR");
 if(actual)memcpy(p,data,actual);memset((uint8_t*)p+actual,0,n-actual);unlock_user(p,a,n);
}
static abi_long c0_sparse_map(uint64_t a,uint64_t n,unsigned prot,unsigned flags,int fd,uint64_t off){
 if(c0_role!=3||prot||flags!=(XMAP_FIXED|XMAP_PRIVATE|XMAP_ANON|XMAP_NORESERVE)||fd!=-1||off)return -TARGET_EINVAL;
 unsigned i=0;while(i<4&&(c0_sparse_addr[i]!=a||c0_sparse_len[i]!=n))i++;
 if(i==4||(c0_sparse_seen&(1u<<i))||!c0_vm_range(a,n)||!page_check_range_empty(a,a+n-1))pf450_c0_stop("SPARSE_NOT_EMPTY_OR_PINNED");
 abi_long r=target_mmap(a,n,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE|MAP_FIXED_NOREPLACE,-1,0);
 if(r!=(abi_long)a)pf450_c0_stop("SPARSE_NATIVE_COLLISION");
 c0_region_new(a,n,C0_VSPARSE,i);c0_sparse_seen|=1u<<i;return r;
}
struct c0_load{uint64_t off,va,fs,ms;unsigned prot;};
struct c0_elf{const uint8_t *data;size_t size;struct c0_load seg[16];unsigned n;uint64_t extent,rounded;};
static bool c0_parse_elf(unsigned id,struct c0_elf*e){
 memset(e,0,sizeof(*e));const uint8_t*d=pf450_dyn_image((int)id,&e->size);e->data=d;
 if(!d||e->size<64||memcmp(d,"\x7f""ELF\x02\x01\x01",7)||c0_u16(d+16)!=3||c0_u16(d+18)!=62||c0_u16(d+54)!=56)return false;
 uint64_t ph=c0_u64(d+32);unsigned count=c0_u16(d+56);if(!count||count>16||ph>e->size||count*56u>e->size-ph)return false;
 for(unsigned i=0;i<count;i++){const uint8_t*p=d+ph+56u*i;if(c0_u32(p)!=1)continue;
  unsigned f=c0_u32(p+4);struct c0_load q={.off=c0_u64(p+8),.va=c0_u64(p+16),.fs=c0_u64(p+32),.ms=c0_u64(p+40),.prot=((f&4)?1:0)|((f&2)?2:0)|((f&1)?4:0)};
  if(e->n==16||q.off>e->size||q.fs>e->size-q.off||q.fs>q.ms||q.va>C0_VM_BYTES||q.ms>C0_VM_BYTES-q.va||c0_u64(p+48)!=4096||(q.off&4095)!=(q.va&4095)||(f&~7u)||(f&3u)==3u||(e->n&&(q.va&~UINT64_C(4095))<e->rounded))return false;
  e->seg[e->n++]=q;e->extent=q.va+q.ms;if(!c0_round(e->extent,&e->rounded))return false;
 }
 return e->n==4&&e->seg[0].off==0&&e->seg[0].va==0&&e->extent&&e->rounded<=16u*1024u*1024u;
}
static abi_long c0_signed_map(uint64_t a,uint64_t len,unsigned prot,unsigned flags,unsigned id,uint64_t off){
 struct c0_elf e;if(!c0_parse_elf(id,&e))pf450_c0_stop("ELF_NOT_PINNED");
 uint64_t n;if(!c0_round(len,&n)||off&4095||c0_guest_prot(prot)<0||(flags&~(XMAP_PRIVATE|XMAP_FIXED|XMAP_DENYWRITE))||(flags&3)!=XMAP_PRIVATE)pf450_c0_stop("ELF_MAP_FLAGS");
 if(!(flags&XMAP_FIXED)){
  if(off||len!=e.extent||prot!=e.seg[0].prot||(a&&!c0_vm_range(a,n)))pf450_c0_stop("ELF_INITIAL_MAP_SHAPE");
  c0_charge(n);abi_long r=target_mmap(a,n,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(r==-1)return get_errno(r);
  struct c0_vm_region*v=c0_region_new(r,n,C0_VSIGNED,id);uint64_t fround;if(!c0_round(e.size,&fround))pf450_c0_stop("ELF_EOF_RANGE");
  uint64_t backed=MIN(fround,n);size_t bytes=MIN(e.size,(size_t)backed);
  c0_protect_exact(r,backed,PROT_READ|PROT_WRITE);c0_copy(r,backed,e.data,bytes);c0_protect_exact(r,backed,c0_guest_prot(prot));
  if(backed<n){v->guard_lo=r+backed;v->guard_hi=r+n;}return r;
 }
 struct c0_vm_region*v=c0_region_at(a,n);if(!v||v->kind!=C0_VSIGNED||v->id!=id||!c0_vm_range(a,n))pf450_c0_stop("ELF_FIXED_NOT_OWNED");
 bool match=false;for(unsigned i=0;i<e.n;i++){struct c0_load*q=&e.seg[i];uint64_t end;if(!c0_round(q->va+q->fs,&end))continue;
  uint64_t start=q->va&~UINT64_C(4095);
  if(a==v->base+start&&len==end-start&&off==(q->off&~UINT64_C(4095))&&prot==q->prot){match=true;break;}}
 uint64_t fround;if(!match||!c0_round(e.size,&fround)||off>=e.size||n>fround-off)pf450_c0_stop("ELF_FIXED_SEGMENT_SHAPE");
 /* Exact validated signed PT_LOAD overlay is the sole guard retirement path. */
 if(!c0_guard_overlay(v,a,a+n))pf450_c0_stop("ELF_EOF_SPLIT");
 c0_protect_exact(a,n,PROT_READ|PROT_WRITE);c0_copy(a,n,e.data+off,MIN((uint64_t)e.size-off,n));c0_protect_exact(a,n,c0_guest_prot(prot));return a;
}
static abi_long c0_anon_map(uint64_t a,uint64_t len,unsigned prot,unsigned flags,int fd,uint64_t off){
 uint64_t n;if(!c0_round(len,&n)||fd!=-1||off||c0_guest_prot(prot)<0||(prot&4u)||(flags&3)!=XMAP_PRIVATE)pf450_c0_stop("ANON_MAP_FLAGS");
 if(flags==(XMAP_FIXED|XMAP_PRIVATE|XMAP_ANON|XMAP_NORESERVE))return c0_sparse_map(a,len,prot,flags,fd,off);
 if(flags==(XMAP_PRIVATE|XMAP_ANON|XMAP_NOREPLACE)&&!prot&&len==4096&&c0_role==3&&a&&(a&(a-1))==0&&a>=(UINT64_C(1)<<46)){
  if(a>C0_X64_MAX)return -TARGET_ENOMEM; /* exact source address-limit probe only */
  if(!c0_vm_range(a,n)||!page_check_range_empty(a,a+n-1))return -TARGET_EEXIST;
  abi_long r=target_mmap(a,n,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
  if(r==-1)return get_errno(r);if(r!=(abi_long)a)pf450_c0_stop("ADDR_PROBE_IDENTITY");c0_region_new(a,n,C0_VPROBE,0);return r;
 }
 if(flags==(XMAP_PRIVATE|XMAP_ANON|XMAP_FIXED)){
  struct c0_vm_region*v=c0_region_at(a,n);if(!v||!c0_vm_range(a,n))pf450_c0_stop("ANON_FIXED_NOT_OWNED");
  if(v->kind==C0_VSIGNED){
   struct c0_elf e;if(!c0_parse_elf(v->id,&e))pf450_c0_stop("ELF_BSS_PIN");bool match=false;
   for(unsigned i=0;i<e.n;i++){struct c0_load*q=&e.seg[i];uint64_t from,to;if(q->ms<=q->fs||!c0_round(q->va+q->fs,&from)||!c0_round(q->va+q->ms,&to))continue;
    if(from<to&&a==v->base+from&&len==q->va+q->ms-from&&n==to-from&&prot==q->prot){match=true;break;}}
   if(!match)pf450_c0_stop("ELF_BSS_SHAPE");
   if(!c0_guard_overlay(v,a,a+n))pf450_c0_stop("ELF_BSS_GUARD_SPLIT");
   c0_protect_exact(a,n,PROT_READ|PROT_WRITE);c0_copy(a,n,NULL,0);c0_protect_exact(a,n,c0_guest_prot(prot));return a;
  }
  /* Only exact pre-handshake source overlays: DOS range and Wine virtual heap. */
  if(v->kind!=C0_VSPARSE||v->converted||prot!=3||!((v->id==0&&a==0x10000&&n==0x100000)||(v->id==3&&a==UINT64_C(0x7fffffdb0000)&&n==0x240000)))pf450_c0_stop("SPARSE_OVERLAY_SHAPE");
  c0_charge(n);c0_protect_exact(a,n,PROT_READ|PROT_WRITE);c0_copy(a,n,NULL,0);v->converted=true;return a;
 }
 if(flags!=(XMAP_PRIVATE|XMAP_ANON)||n>16u*1024u*1024u||(a&&!c0_vm_range(a,n)))pf450_c0_stop("ANON_MAP_SHAPE");
 c0_charge(n);abi_long r=target_mmap(a,n,c0_guest_prot(prot),MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(r==-1)return get_errno(r);c0_region_new(r,n,C0_VANON,0);return r;
}
static abi_long c0_probe_rx(const uint8_t token[16],uint64_t len,unsigned prot,unsigned flags,uint64_t off){
 uint8_t q[96]={0},r[96];memcpy(q,token,16);c0_p64(q+16,len);c0_p32(q+24,prot);c0_p32(q+28,flags);c0_p64(q+32,off);
 uint32_t e=pf450_c0_control(C0_PROBE_RX,q,r);if(e!=TARGET_EACCES||!c0_zero(r+4,92))pf450_c0_stop("VIRTUAL_RX_PROBE");return -TARGET_EACCES;
}
static abi_long c0_shared_map(const uint8_t token[16],uint64_t gen,uint64_t a,uint64_t len,unsigned prot,unsigned flags,uint64_t off){
 unsigned id=len==4096?0:len==1327104?1:2;if(c0_role!=2||a||id>1||prot!=(id?3:2)||flags!=XMAP_SHARED||off)pf450_c0_stop("SHARED_MAP_SHAPE");
 uint8_t q[96]={0},reply[96];memcpy(q,token,16);c0_p64(q+16,gen);c0_p32(q+24,id);c0_p32(q+28,prot);c0_p32(q+32,flags);c0_p64(q+36,len);c0_p64(q+44,off);
 uint32_t err=pf450_c0_control(C0_MAP_PREPARE,q,reply);if(err||c0_zero(reply+4,16)||c0_zero(reply+20,16)||!c0_zero(reply+36,60))pf450_c0_stop("SHARED_PREPARE");
 uint8_t lease[16],challenge[16];memcpy(lease,reply+4,16);memcpy(challenge,reply+20,16);
 c0_charge(len);abi_long r=target_mmap(0,len,c0_guest_prot(prot),MAP_SHARED,id?C0_NATIVE_D1:C0_NATIVE_D0,0);
 if(r==-1)pf450_c0_stop("SHARED_NATIVE_MAP");struct c0_vm_region*v=c0_region_new(r,len,C0_VSHARED,id);memcpy(v->lease,lease,16);
 void*p=lock_user(VERIFY_WRITE,r,len,0);if(!p)pf450_c0_stop("SHARED_ALIAS_PTR");memcpy(p,challenge,16);for(unsigned i=0;i<16;i++)((uint8_t*)p)[len-16+i]=challenge[i]^0xff;unlock_user(p,r,len);
 memset(q,0,sizeof(q));memcpy(q,token,16);memcpy(q+16,lease,16);memcpy(q+32,challenge,16);c0_p64(q+48,(uintptr_t)g2h_untagged(r));c0_p64(q+56,len);
 err=pf450_c0_control(C0_MAP_PROOF,q,reply);if(err||!c0_zero(reply+4,92))pf450_c0_stop("SHARED_PROOF");
 /* Restored fresh-zero bytes verified through trusted fixed native capability,
  * never the guest numeric fd. No challenge bytes returned to Wine. */
 uint8_t first[16],last[16];int native=id?C0_NATIVE_D1:C0_NATIVE_D0;
 if(pread(native,first,16,0)!=16||pread(native,last,16,len-16)!=16||!c0_zero(first,16)||!c0_zero(last,16))pf450_c0_stop("SHARED_ZERO_RESTORE");
 return r;
}
static abi_long c0_vm_protect(uint64_t a,uint64_t len,unsigned p){
 uint64_t n;if(!c0_round(len,&n)||n>16u*1024u*1024u||a&4095||!c0_vm_range(a,n)||c0_guest_prot(p)<0)pf450_c0_stop("MPROTECT_SHAPE");
 if(p&&pf450_c0_eof_range(a,n))pf450_c0_stop("MPROTECT_EOF_GUARD");
 for(uint64_t x=a;x<a+n;x+=4096){int f=page_get_flags(x);if(!(f&PAGE_VALID))return -TARGET_ENOMEM;
  if((p&4u)&&!(f&PAGE_EXEC))pf450_c0_stop("MPROTECT_NEW_GUEST_EXEC");}
 struct c0_vm_region*v=c0_region_at(a,n);if(v&&v->kind==C0_VSHARED)pf450_c0_stop("SHARED_MPROTECT_UNSUPPORTED");
 c0_protect_exact(a,n,c0_guest_prot(p));return 0;
}
static abi_long c0_vm_unmap(uint64_t a,uint64_t len){
 uint64_t n;if(!c0_round(len,&n)||a&4095||!c0_vm_range(a,n))pf450_c0_stop("MUNMAP_SHAPE");
 struct c0_vm_region*v=c0_region_at(a,n);if(!v||v->base!=a||v->len!=n||v->kind==C0_VSPARSE)pf450_c0_stop("MUNMAP_NOT_EXACT_OWNED");
 uintptr_t native=(uintptr_t)g2h_untagged(a);if(target_munmap(a,n))pf450_c0_stop("MUNMAP_FAILED");
 if(v->kind==C0_VSHARED){uint8_t q[96]={0},reply[96];memcpy(q,v->lease,16);c0_p64(q+16,native);c0_p64(q+24,n);c0_p32(q+32,v->id);if(pf450_c0_control(C0_UNMAP_PROOF,q,reply)||!c0_zero(reply+4,92))pf450_c0_stop("SHARED_UNMAP_PROOF");}
 memset(v,0,sizeof(*v));return 0;
}
