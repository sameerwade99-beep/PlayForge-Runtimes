/* Source-only C0 exact target x86-64 dispatch. Do NOT hook into engine until
 * complete trace coverage and reviewed supervisor terminal observer.
 * Default is terminal, never stock do_syscall1 or generic host forwarding. */
#include "pf450-c0-control.h"
#include "pf450-c0-vm.inc"
#include "pf450-c0-vfs.inc"
#include "pf450-c0-ipc.inc"
#include "pf450-c0-exec.inc"
#include "pfw_v2_client_wire.h"
static abi_long c0_vfs_positional(abi_long fd,uint64_t a,uint64_t count,abi_long off,bool write_op){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(off<0)return -TARGET_EINVAL;
 if(count>PFW_IO_MAX)pf450_c0_stop("POSITIONAL_SIZE");
 uint8_t meta[PFW_META_BYTES];size_t n;uint32_t e=c0_vfs_rpc(PFW_FSTAT,t,16,meta,sizeof(meta),&n);
 if(e)return -(abi_long)e;if(n!=sizeof(meta))pf450_c0_stop("POSITIONAL_META");
 uint16_t kind=c0_u16(meta+28);
 if(!write_op&&(kind==PFW_RUNTIME||kind==PFW_PINNED_GLIBC||kind==PFW_PINNED_SYSTEM_DATA||kind==PFW_FIXED_PE))
  return c0_vfs_bulk(fd,a,count,true,off);
 if(kind!=PFW_PREFIX)pf450_c0_stop("POSITIONAL_KIND");
 uint8_t*q=g_malloc(28+(write_op?count:0));memcpy(q,t,16);c0_p64(q+16,off);c0_p32(q+24,count);
 if(write_op){
  if(!c0_guest_copy_in(a,q+28,count)){g_free(q);return -TARGET_EFAULT;}
  uint8_t out[4];e=c0_vfs_rpc(PFW_PWRITE,q,28+count,out,4,&n);g_free(q);
  if(e)return -(abi_long)e;if(n!=4||c0_u32(out)>count)pf450_c0_stop("PWRITE_REPLY");return c0_u32(out);
 }
 void*dst=count?c0_guest_copy_out_lock(a,count):NULL;
 if(count&&!dst){g_free(q);return -TARGET_EFAULT;}
 uint8_t*out=g_malloc(count?count:1);e=c0_vfs_rpc(PFW_PREAD,q,28,out,count,&n);g_free(q);
 if(e){if(dst)unlock_user(dst,a,0);g_free(out);return -(abi_long)e;}
 if(n>count)pf450_c0_stop("PREAD_REPLY");if(n)memcpy(dst,out,n);if(dst)unlock_user(dst,a,n);g_free(out);return n;
}
static abi_long c0_vfs_truncate(abi_long fd,abi_long len){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(len<0)return -TARGET_EINVAL;
 uint8_t r[24];size_t n;memcpy(r,t,16);c0_p64(r+16,len);uint32_t e=c0_vfs_rpc(PFW_FTRUNCATE,r,24,NULL,0,&n);
 if(n)pf450_c0_stop("TRUNCATE_REPLY");return -(abi_long)e;
}
static abi_long c0_vfs_pathop(unsigned op,abi_long dir,uint64_t path,uint32_t mode,uint32_t flags){
 unsigned at=op==PFW_V3_ACCESS?24:op==PFW_V3_MKDIR_MODE||op==PFW_V3_CHMOD_MODE?20:16;
 uint8_t r[26+PFW_PATH_MAX];size_t n,z;int e=c0_path(path,r+at,&z);if(e)return -e;
 e=c0_path_dir(r,dir,r+at);if(e)return -e;if(at>=20)c0_p32(r+16,mode);if(at==24)c0_p32(r+20,flags);
 e=c0_vfs_rpc(op,r,at+z,NULL,0,&n);if(n)pf450_c0_stop("PATHOP_REPLY");return -e;
}
static abi_long c0_vfs_readlink(abi_long dir,uint64_t path,uint64_t addr,uint64_t cap){
 if(!cap)return -TARGET_EINVAL;
 uint8_t r[18+PFW_PATH_MAX],out[PFW_PATH_MAX];size_t z,n;int e=c0_path(path,r+16,&z);if(e)return -e;
 e=c0_path_dir(r,dir,r+16);if(e)return -e;e=c0_vfs_rpc(PFW_READLINKAT,r,16+z,out,sizeof(out),&n);
 if(e)return -e;if(!n||n>sizeof(out)||memchr(out,0,n))pf450_c0_stop("READLINK_REPLY");
 n=MIN(n,cap);return c0_guest_copy_out(addr,out,n)?(abi_long)n:-TARGET_EFAULT;
}
static abi_long c0_vfs_getcwd(uint64_t addr,uint64_t cap){
 uint8_t out[PFW_PATH_MAX+1];size_t n;uint32_t e=c0_vfs_rpc(PFW_V2_CWD_GET,NULL,0,out,sizeof(out),&n);
 if(e)return -(abi_long)e;if(n<2||n>sizeof(out)||out[0]!='/'||out[n-1]||memchr(out,0,n-1))pf450_c0_stop("CWD_REPLY");
 if(n>cap)return -TARGET_ERANGE;return c0_guest_copy_out(addr,out,n)?(abi_long)n:-TARGET_EFAULT;
}
static abi_long c0_vfs_newstat(abi_long dir,uint64_t path,uint64_t out,abi_long flags){
 if(flags!=0&&flags!=0x100&&flags!=0x1000)pf450_c0_stop("STATAT_FLAGS");
 uint8_t first;if(!c0_guest_copy_in(path,&first,1))return -TARGET_EFAULT;
 if(!first&&flags==0x1000)return c0_vfs_stat(dir,out);
 if(flags==0x1000)pf450_c0_stop("STATAT_EMPTY_ONLY");
 return c0_vfs_statat(dir,path,out,flags!=0x100);
}
static abi_long c0_vfs_statfs(abi_long fd,uint64_t addr){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 uint8_t out[PFW_V3_STATFS_BYTES];size_t n;uint32_t e=c0_vfs_rpc(PFW_V3_FSTATFS,t,16,out,sizeof(out),&n);
 if(e)return -(abi_long)e;if(n!=sizeof(out)||c0_u64(out)!=PFW_V3_FS_TYPE)pf450_c0_stop("STATFS_REPLY");
 return c0_guest_copy_out(addr,out,n)?0:-TARGET_EFAULT;
}
static abi_long c0_vfs_mmap(uint64_t addr,uint64_t len,unsigned prot,unsigned flags,abi_long fd,uint64_t off){
 int f;if(!c0_x86_int(fd,&f))return -TARGET_EBADF;
 if(flags&XMAP_ANON)return c0_anon_map(addr,len,prot,flags,f,off);
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;uint8_t m[PFW_META_BYTES];size_t n;
 uint32_t e=c0_vfs_rpc(PFW_FSTAT,t,16,m,sizeof(m),&n);if(e)return -(abi_long)e;if(n!=sizeof(m))pf450_c0_stop("MMAP_META");
 uint64_t id=c0_u64(m),size=c0_u64(m+8);unsigned kind=c0_u16(m+28),linked=c0_u16(m+30);
 if(kind==PFW_RUNTIME||kind==PFW_PINNED_GLIBC){
  size_t actual=0;if(id>UINT_MAX||!pf450_dyn_image((int)id,&actual)||actual!=size||!linked)pf450_c0_stop("MMAP_UNPINNED_IMAGE");
  return c0_signed_map(addr,len,prot,flags,(unsigned)id,off);
 }
 if(kind!=PFW_PREFIX||c0_role!=2)pf450_c0_stop("MMAP_NONFIXED_DATA");
 /* Wine source checks an exact linked one-byte tmpmap before unlink.
  * Broker verifies provenance and returns NX denial, no native execution. */
 if(prot&4u){if(!linked||size!=1||addr||len!=4096||prot!=5||flags!=XMAP_PRIVATE||off)pf450_c0_stop("MMAP_RX_PROBE_SHAPE");return c0_probe_rx(t,len,prot,flags,off);}
 if(linked)pf450_c0_stop("MMAP_SHARED_NOT_UNLINKED");
 if(size!=len)pf450_c0_stop("MMAP_SECTION_SIZE");return c0_shared_map(t,id,addr,len,prot,flags,off);
}
static abi_long c0_brk(uint64_t request){
 if(!request||request<initial_target_brk)return target_brk;uint64_t old,new;
 if(!c0_round(target_brk,&old)||!c0_round(request,&new)||new<initial_target_brk||new-initial_target_brk>16u*1024u*1024u)return target_brk;
 if(new==old){target_brk=request;return target_brk;}
 if(new<old){if(!c0_vm_range(new,old-new)||target_munmap(new,old-new))pf450_c0_stop("BRK_UNMAP");target_brk=request;return target_brk;}
 if(!c0_vm_range(old,new-old)||!page_check_range_empty(old,new-1))return target_brk;
 c0_charge(new-old);abi_long result=target_mmap(old,new-old,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
 if(result==-1)return target_brk;if(result!=(abi_long)old)pf450_c0_stop("BRK_IDENTITY");target_brk=request;return target_brk;
}
static abi_long c0_vfs_writev(abi_long fd,uint64_t addr,abi_long count){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;int cnt;if(!c0_x86_int(count,&cnt)||cnt<=0||cnt>6)pf450_c0_stop("WRITEV_COUNT");
 uint8_t vec[6*16];if(!c0_guest_copy_in(addr,vec,(size_t)cnt*16))return -TARGET_EFAULT;
 size_t total=0;for(int i=0;i<cnt;i++){uint64_t n=c0_u64(vec+16*i+8);if(n>PFW_IO_MAX-total)pf450_c0_stop("WRITEV_LIMIT");total+=n;}
 size_t prefix=18+4u*cnt;uint8_t*r=g_malloc(prefix+total),out[4];memcpy(r,t,16);c0_p16(r+16,cnt);size_t at=prefix;
 for(int i=0;i<cnt;i++){uint64_t n=c0_u64(vec+16*i+8);c0_p32(r+18+4*i,n);if(!c0_guest_copy_in(c0_u64(vec+16*i),r+at,n)){g_free(r);return -TARGET_EFAULT;}at+=n;}
 size_t z;uint32_t e=c0_ipc_rpc(PFW_V6_WRITEV,r,prefix+total,out,4,&z,PFW_V6_OUT);g_free(r);
 if(e)return -(abi_long)e;if(z!=4||c0_u32(out)>total)pf450_c0_stop("WRITEV_REPLY");return c0_u32(out);
}
static abi_long c0_vfs_write_typed(abi_long fd,uint64_t addr,uint64_t count){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(count>PFW_IO_MAX)pf450_c0_stop("WRITE_LIMIT");
 uint8_t*r=g_malloc(20+count),out[4];memcpy(r,t,16);c0_p32(r+16,count);
 if(!c0_guest_copy_in(addr,r+20,count)){g_free(r);return -TARGET_EFAULT;}
 size_t n;uint32_t e=c0_ipc_rpc(PFW_WRITE,r,20+count,out,4,&n,PFW_V6_OUT);g_free(r);
 if(e)return -(abi_long)e;if(n!=4||c0_u32(out)>count)pf450_c0_stop("WRITE_REPLY");return c0_u32(out);
}
static abi_long c0_vfs_fcntl(abi_long fd,abi_long cmd,abi_long value){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 unsigned op;bool set;
 if(cmd==1){op=PFW_V2_GET_FD_FLAGS;set=false;}else if(cmd==2){op=PFW_V2_SET_FD_FLAGS;set=true;}
 else if(cmd==3){op=PFW_V2_GET_STATUS;set=false;}else if(cmd==4){op=PFW_V2_SET_STATUS;set=true;}
 else if(cmd==6||cmd==7){
  uint8_t flock[32],r[36]={0};if(!c0_guest_copy_in(value,flock,sizeof(flock)))return -TARGET_EFAULT;
  if(c0_u16(flock)!=1||c0_u16(flock+2)||c0_u64(flock+8)||c0_u64(flock+16)!=1)pf450_c0_stop("LOCK_UNTRACED_SHAPE");
  memcpy(r,t,16);c0_p16(r+16,1);c0_p64(r+28,1);size_t n;uint32_t er=pf450_c0_rpc(PFW_V6_LOCK_SET,r,36,NULL,0,&n);
  if(n||er>4095)pf450_c0_stop("LOCK_INTERNAL_STATUS");
  if(er!=TARGET_EAGAIN||cmd==6)return -(abi_long)er;
  uint8_t q[44]={0},ticket[16];memcpy(q,t,16);c0_p16(q+16,PFW_V6_WAIT_LOCK);c0_p64(q+28,UINT64_MAX);
  if(pf450_c0_rpc(PFW_V6_WAIT_ARM,q,44,ticket,16,&n)||n!=16||c0_zero(ticket,16))pf450_c0_stop("LOCK_WAIT_ARM");
  er=pf450_c0_rpc(PFW_V6_WAIT_RESUME,ticket,16,NULL,0,&n);if(n||er>4095)pf450_c0_stop("LOCK_WAIT_RESUME");return -(abi_long)er;
 }else pf450_c0_stop("FCNTL_UNTRACED");
 uint8_t r[20],out[4];size_t n;memcpy(r,t,16);if(set)c0_p32(r+16,value);
 uint32_t er=c0_vfs_rpc(op,r,set?20:16,set?NULL:out,set?0:4,&n);
 if(er)return -(abi_long)er;if(n!=(set?0u:4u))pf450_c0_stop("FCNTL_REPLY");return set?0:c0_u32(out);
}
static abi_long c0_vfs_umask(abi_long mode){
 if((uint64_t)mode>0777u)return -TARGET_EINVAL;uint8_t q[4],r[4];size_t n;c0_p32(q,mode);
 uint32_t e=c0_vfs_rpc(PFW_V3_UMASK,q,4,r,4,&n);if(e)return -(abi_long)e;if(n!=4||c0_u32(r)>0777)pf450_c0_stop("UMASK_REPLY");return c0_u32(r);
}
static abi_long c0_vfs_dents(abi_long fd,uint64_t a,uint64_t cap){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(cap>PFW_V2_DENTS_DATA_MAX)pf450_c0_stop("DENTS_SIZE");
 uint8_t r[20],*out=g_malloc(20+cap);size_t n;memcpy(r,t,16);c0_p32(r+16,cap);
 uint32_t e=c0_vfs_rpc(PFW_V2_DENTS_PREPARE,r,20,out,20+cap,&n);if(e){g_free(out);return -(abi_long)e;}
 if(n<20||c0_zero(out,16)||c0_u32(out+16)!=n-20||n-20>cap||!pfc_dents(out+20,n-20))pf450_c0_stop("DENTS_REPLY");
 size_t got=n-20;void*dst=got?c0_guest_copy_out_lock(a,got):NULL;
 if(got&&!dst){if(c0_vfs_rpc(PFW_V2_DENTS_ABORT,out,16,NULL,0,&n)||n)pf450_c0_stop("DENTS_ABORT");g_free(out);return -TARGET_EFAULT;}
 if(c0_vfs_rpc(PFW_V2_DENTS_COMMIT,out,16,NULL,0,&n)||n)pf450_c0_stop("DENTS_COMMIT");
 if(got){memcpy(dst,out+20,got);unlock_user(dst,a,got);}g_free(out);return got;
}
static abi_long c0_epoll_new(abi_long hint){
 if(hint!=128)pf450_c0_stop("EPOLL_HINT");c0_fd_init();int slot=pfw_fd_free(&c0_fds);if(slot<0)return -TARGET_EMFILE;
 uint8_t q[4],out[16];size_t n;c0_p32(q,hint);uint32_t e=c0_vfs_rpc(PFW_V6_EPOLL_NEW,q,4,out,16,&n);
 if(e)return -(abi_long)e;if(n!=16||!pfw_fd_install(&c0_fds,slot,out))pf450_c0_stop("EPOLL_TOKEN");return slot;
}
static abi_long c0_epoll_ctl(abi_long ep,abi_long op,abi_long fd,uint64_t event){
 const uint8_t*t=c0_fd(ep),*f=c0_fd(fd);if(!t||!f)return -TARGET_EBADF;
 int slot,ctl;if(!c0_x86_int(fd,&slot)||!c0_x86_int(op,&ctl)||ctl<1||ctl>3)return -TARGET_EINVAL;
 uint8_t q[52]={0};memcpy(q,t,16);memcpy(q+16,f,16);c0_p32(q+32,slot);c0_p32(q+36,ctl);
 if(ctl!=2){uint8_t ev[12];if(!c0_guest_copy_in(event,ev,12))return -TARGET_EFAULT;memcpy(q+40,ev,12);}
 size_t n;uint32_t e=c0_vfs_rpc(PFW_V6_EPOLL_CTL,q,52,NULL,0,&n);if(n)pf450_c0_stop("EPOLL_CTL_REPLY");return -(abi_long)e;
}
static abi_long c0_epoll_wait_ns(abi_long ep,uint64_t events,abi_long max,uint64_t sec,uint64_t ns){
 const uint8_t*t=c0_fd(ep);if(!t)return -TARGET_EBADF;
 if(max<=0||max>PFW_V6_INTEREST_MAX||ns>=UINT64_C(1000000000)||(sec==UINT64_MAX?ns!=0:sec>30||(sec==30&&ns)))pf450_c0_stop("EPOLL_WAIT_SHAPE");
 size_t cap=(size_t)max*12;void*dst=c0_guest_copy_out_lock(events,cap);if(!dst)return -TARGET_EFAULT;
 uint8_t out[4+12*PFW_V6_INTEREST_MAX],r[44]={0},ticket[16];size_t n;memcpy(r,t,16);c0_p32(r+16,max);
 uint32_t e=c0_vfs_rpc(PFW_V6_EPOLL_NOW,r,20,out,sizeof(out),&n);
 if(e)goto done_err;
 if(n<4||c0_u32(out)>max||n!=4+12u*c0_u32(out))pf450_c0_stop("EPOLL_NOW_REPLY");
 if(!c0_u32(out)&&(sec||ns)){
  memset(r,0,44);memcpy(r,t,16);c0_p16(r+16,PFW_V6_WAIT_EPOLL);c0_p32(r+24,max);
  c0_p64(r+28,sec);c0_p64(r+36,ns);
  if(pf450_c0_rpc(PFW_V6_WAIT_ARM,r,44,ticket,16,&n)||n!=16||c0_zero(ticket,16))pf450_c0_stop("EPOLL_ARM");
  e=pf450_c0_rpc(PFW_V6_WAIT_RESUME,ticket,16,out,sizeof(out),&n);if(e>4095)pf450_c0_stop("EPOLL_INTERNAL_STATUS");if(e)goto done_err;
  if(n<4||c0_u32(out)>max||n!=4+12u*c0_u32(out))pf450_c0_stop("EPOLL_WAIT_REPLY");
 }
 unsigned got=c0_u32(out);if(got)memcpy(dst,out+4,12u*got);unlock_user(dst,events,12u*got);return got;
done_err:unlock_user(dst,events,0);return -(abi_long)e;
}
static abi_long c0_epoll_wait(abi_long ep,uint64_t events,abi_long max,abi_long ms){
 if(ms<-1||ms>30000)pf450_c0_stop("EPOLL_WAIT_MSEC");
 return c0_epoll_wait_ns(ep,events,max,ms==-1?UINT64_MAX:(uint64_t)ms/1000,ms==-1?0:(uint64_t)(ms%1000)*1000000);
}
static abi_long c0_epoll_pwait2(abi_long ep,uint64_t events,abi_long max,uint64_t timeout,uint64_t mask){
 if(mask)pf450_c0_stop("EPOLL_PWAIT2_NONEMPTY_MASK");
 uint64_t sec=UINT64_MAX,ns=0;if(timeout){uint8_t t[16];if(!c0_guest_copy_in(timeout,t,16))return -TARGET_EFAULT;sec=c0_u64(t);ns=c0_u64(t+8);if(sec==UINT64_MAX)return -TARGET_EINVAL;}
 return c0_epoll_wait_ns(ep,events,max,sec,ns);
}
/* poll(2), fixed virtual readiness only. The fallback multi-FD wait uses
 * ephemeral broker epoll, not a host FD or host socket. Exact duplicate
 * entries preserve their requested masks and returned count. */
struct c0_poll_row{int32_t fd;uint16_t requested,returned;};
static uint16_t c0_poll_filter(uint32_t actual,uint32_t requested){
 return actual&(requested|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL);
}
static abi_long c0_poll(uint64_t addr,abi_long count,abi_long ms){
 if(count<0||count>PFW_V6_INTEREST_MAX||ms<-1||ms>30000)pf450_c0_stop("POLL_SHAPE");
 size_t bytes=(size_t)count*8;uint8_t raw[PFW_V6_INTEREST_MAX*8];struct c0_poll_row rows[PFW_V6_INTEREST_MAX];
 if(bytes&&!c0_guest_copy_in(addr,raw,bytes))return -TARGET_EFAULT;
 void*dst=bytes?c0_guest_copy_out_lock(addr,bytes):NULL;if(bytes&&!dst)return -TARGET_EFAULT;
 unsigned ready=0;for(unsigned i=0;i<(unsigned)count;i++){
  struct c0_poll_row*x=&rows[i];x->fd=(int32_t)c0_u32(raw+i*8);x->requested=c0_u16(raw+i*8+4);x->returned=0;
  if(x->requested&~(PFW_V6_IN|PFW_V6_OUT|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL))pf450_c0_stop("POLL_UNTRACED_EVENTS");
  if(x->fd<0)continue;const uint8_t*t=c0_fd(x->fd);
  if(!t){x->returned=PFW_V6_NVAL;ready++;continue;}
  uint8_t q[20],out[4];size_t n;memcpy(q,t,16);c0_p32(q+16,x->requested&(PFW_V6_IN|PFW_V6_OUT));
  uint32_t e=c0_vfs_rpc(PFW_V6_POLL_ONE,q,20,out,4,&n);
  if(e||n!=4||(c0_u32(out)&~(PFW_V6_IN|PFW_V6_OUT|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL)))pf450_c0_stop("POLL_UNSUPPORTED_READY_KIND");
  x->returned=c0_poll_filter(c0_u32(out),x->requested);if(x->returned)ready++;
 }
 if(!ready&&ms){
  uint8_t q[52]={0},ep[16],ticket[16],out[4+12*PFW_V6_INTEREST_MAX];size_t n;c0_p32(q,128);
  if(c0_vfs_rpc(PFW_V6_EPOLL_NEW,q,4,ep,16,&n)||n!=16||c0_zero(ep,16))pf450_c0_stop("POLL_TEMP_EPOLL");
  unsigned unique=0;
  for(unsigned i=0;i<(unsigned)count;i++){
   struct c0_poll_row*x=&rows[i];if(x->fd<0)continue;
   bool seen=false;for(unsigned j=0;j<i;j++)if(rows[j].fd==x->fd){seen=true;break;}if(seen)continue;
   uint32_t mask=x->requested;for(unsigned j=i+1;j<(unsigned)count;j++)if(rows[j].fd==x->fd)mask|=rows[j].requested;
   const uint8_t*t=c0_fd(x->fd);if(!t)pf450_c0_stop("POLL_FD_CHANGED");
   memcpy(q,ep,16);memcpy(q+16,t,16);c0_p32(q+32,x->fd);c0_p32(q+36,1);
   c0_p32(q+40,mask&(PFW_V6_IN|PFW_V6_OUT));c0_p64(q+44,(uint32_t)x->fd);
   if(c0_vfs_rpc(PFW_V6_EPOLL_CTL,q,52,NULL,0,&n)||n)pf450_c0_stop("POLL_EPOLL_CTL");unique++;
  }
  memset(q,0,sizeof(q));memcpy(q,ep,16);c0_p16(q+16,PFW_V6_WAIT_EPOLL);c0_p32(q+24,unique?unique:1);
  c0_p64(q+28,ms==-1?UINT64_MAX:(uint64_t)ms/1000);c0_p64(q+36,ms==-1?0:(uint64_t)(ms%1000)*1000000);
  if(pf450_c0_rpc(PFW_V6_WAIT_ARM,q,44,ticket,16,&n)||n!=16||c0_zero(ticket,16))pf450_c0_stop("POLL_WAIT_ARM");
  uint32_t e=pf450_c0_rpc(PFW_V6_WAIT_RESUME,ticket,16,out,sizeof(out),&n);
  if(e||n<4||c0_u32(out)>unique||n!=4+12u*c0_u32(out))pf450_c0_stop("POLL_WAIT_REPLY");
  for(unsigned k=0;k<c0_u32(out);k++){
   uint32_t ev=c0_u32(out+4+12*k);uint64_t fd=c0_u64(out+8+12*k);bool found=false;
   if(fd>INT32_MAX||!ev||(ev&~(PFW_V6_IN|PFW_V6_OUT|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL)))pf450_c0_stop("POLL_EVENT");
   for(unsigned j=0;j<(unsigned)count;j++)if(rows[j].fd==(int32_t)fd){found=true;rows[j].returned|=c0_poll_filter(ev,rows[j].requested);}
   if(!found)pf450_c0_stop("POLL_FOREIGN_SLOT");
  }
  for(unsigned i=0;i<(unsigned)count;i++)if(rows[i].returned)ready++;
  if(c0_vfs_rpc(PFW_CLOSE,ep,16,NULL,0,&n)||n)pf450_c0_stop("POLL_CLOSE");
 }
 for(unsigned i=0;i<(unsigned)count;i++)c0_p16(raw+i*8+6,rows[i].returned);
 if(bytes){memcpy(dst,raw,bytes);unlock_user(dst,addr,bytes);}return ready;
}
static abi_long c0_guest_sigaction(abi_long sig,uint64_t a,uint64_t old,abi_long size){
 if(size!=sizeof(target_sigset_t)||sig<=0||sig>64)return -TARGET_EINVAL;
 struct target_sigaction*act=NULL,*oact=NULL;abi_long r;
 if(a&&!lock_user_struct(VERIFY_READ,act,a,1))return -TARGET_EFAULT;
 if(old&&!lock_user_struct(VERIFY_WRITE,oact,old,0))r=-TARGET_EFAULT;
 else{r=get_errno(do_sigaction(sig,act,oact,0));if(oact)unlock_user_struct(oact,old,!is_error(r));}
 if(act)unlock_user_struct(act,a,0);return r;
}
static abi_long c0_guest_sigmask(abi_long how,uint64_t a,uint64_t old,abi_long size){
 if(size!=sizeof(target_sigset_t))return -TARGET_EINVAL;
 target_sigset_t target_set;sigset_t set,oldset,*sp=NULL;
 if(a){if(!c0_guest_copy_in(a,&target_set,sizeof(target_set)))return -TARGET_EFAULT;target_to_host_sigset(&set,&target_set);sp=&set;
  if(how==TARGET_SIG_BLOCK)how=SIG_BLOCK;else if(how==TARGET_SIG_UNBLOCK)how=SIG_UNBLOCK;else if(how==TARGET_SIG_SETMASK)how=SIG_SETMASK;else return -TARGET_EINVAL;
 }else how=0;
 void*dst=old?c0_guest_copy_out_lock(old,sizeof(target_set)):NULL;if(old&&!dst)return -TARGET_EFAULT;
 abi_long ret=do_sigprocmask(how,sp,&oldset);
 if(dst){if(!is_error(ret))host_to_target_sigset(dst,&oldset);unlock_user(dst,old,is_error(ret)?0:sizeof(target_set));}return ret;
}
static abi_long c0_clock(abi_long kind,uint64_t out){
 if(kind!=0&&kind!=1)pf450_c0_stop("CLOCK_KIND");struct timespec ts;
 if(clock_gettime(kind?CLOCK_MONOTONIC:CLOCK_REALTIME,&ts))pf450_c0_stop("CLOCK_FAILURE");
 uint8_t b[16];c0_p64(b,(uint64_t)ts.tv_sec);c0_p64(b+8,(uint64_t)ts.tv_nsec);return c0_guest_copy_out(out,b,16)?0:-TARGET_EFAULT;
}
static abi_long c0_entropy(uint64_t addr,uint64_t n,abi_long flags){
 if(n>256||flags&~1u)pf450_c0_stop("ENTROPY_SHAPE");if(!n)return 0;
 uint8_t b[256];ssize_t z;do{z=getrandom(b,n,flags);}while(z<0&&errno==EINTR);
 if(z<0)return get_errno(z);if((uint64_t)z>n)pf450_c0_stop("ENTROPY_RESULT");return c0_guest_copy_out(addr,b,z)?z:-TARGET_EFAULT;
}
#include "pf450-c0-virtual-policy.h"
static abi_long c0_limit(abi_long pid,abi_long resource,uint64_t newp,uint64_t oldp){
 if(!c0_virtual_pid_valid(c0_role,pid))return -TARGET_ESRCH;
 if((uint64_t)resource>UINT_MAX)return -TARGET_EINVAL;
 uint64_t lim[2];int e=c0_rlimit_get((unsigned)resource,guest_stack_size,lim);if(e)return -e;
 uint8_t b[16];if(newp){
  if(!c0_guest_copy_in(newp,b,16))return -TARGET_EFAULT;
  uint64_t in[2]={c0_u64(b),c0_u64(b+8)};e=c0_rlimit_set(resource,guest_stack_size,in);if(e)return -e;
 }
 if(oldp){c0_p64(b,lim[0]);c0_p64(b+8,lim[1]);if(!c0_guest_copy_out(oldp,b,16))return -TARGET_EFAULT;}
 return 0;
}
static abi_long c0_sched_affinity(abi_long pid,abi_long cap,uint64_t addr,bool set){
 if(cap!=C0_X_CPUSET_BYTES)return -TARGET_EINVAL;uint8_t mask[C0_X_CPUSET_BYTES];
 if(set){if(!c0_guest_copy_in(addr,mask,sizeof(mask)))return -TARGET_EFAULT;return -c0_affinity_set(c0_role,pid,sizeof(mask),mask);}
 int e=c0_affinity_get(c0_role,pid,sizeof(mask),mask);if(e)return -e;
 /* Raw Linux sched_getaffinity returns actual one-word mask length;
  * glibc zeroes any remaining userspace buffer. */
 return c0_guest_copy_out(addr,mask,8)?8:-TARGET_EFAULT;
}
static abi_long c0_vfs_dupe(abi_long fd,abi_long dst,bool exact){
 int a,b;uint32_t e;c0_fd_init();if(!c0_x86_int(fd,&a)||(exact&&!c0_x86_int(dst,&b)))return -TARGET_EBADF;
 int result;if(!pfw_fd_dup(&c0_fds,c0_fdcall,NULL,a,exact?b:-1,exact,&result,&e))pf450_c0_stop("DUP_REPLY");return e?-(abi_long)e:result;
}
static abi_long c0_vfs_fchdir(abi_long fd){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;size_t n;uint32_t e=c0_vfs_rpc(PFW_V2_CWD_SET_FD,t,16,NULL,0,&n);
 if(n)pf450_c0_stop("FCHDIR_REPLY");return -(abi_long)e;
}
static abi_long c0_vfs_rename(abi_long olddir,uint64_t old,abi_long newdir,uint64_t newpath){
 uint8_t r[36+2*PFW_PATH_MAX];size_t z,k,n;int e=c0_path(old,r+16,&z);if(e)return -e;
 e=c0_path_dir(r,olddir,r+16);if(e)return -e;e=c0_path(newpath,r+16+z+16,&k);if(e)return -e;
 e=c0_path_dir(r+16+z,newdir,r+16+z+16);if(e)return -e;
 e=c0_vfs_rpc(PFW_RENAMEAT,r,32+z+k,NULL,0,&n);if(n)pf450_c0_stop("RENAME_REPLY");return -e;
}
static abi_long c0_vfs_xattr(abi_long fd,uint64_t path,uint64_t name,uint64_t value,uint64_t count,bool byfd){
 (void)value;if(count>16384)pf450_c0_stop("XATTR_COUNT");uint8_t r[24+2*PFW_PATH_MAX];size_t at=20,z,n;int e;
 if(byfd){const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;memcpy(r,t,16);}
 else{e=c0_path(path,r+at,&z);if(e)return -e;e=c0_path_dir(r,-100,r+at);if(e)return -e;at+=z;}
 c0_p32(r+16,count);e=c0_path(name,r+at,&z);if(e)return -e;at+=z;
 /* Exact absent user.DOSATTRIB/user.WINEREPARSE only; broker validates
  * path, type and source-backed absence. No native xattr access. */
 e=c0_vfs_rpc(byfd?PFW_V3_FGETXATTR:PFW_V3_GETXATTR,r,at,NULL,0,&n);
 if(n||!e)pf450_c0_stop("XATTR_UNEXPECTED_SUCCESS");return -e;
}
static abi_long c0_dispatch(CPUArchState*env,int num,abi_long a,abi_long b,abi_long c,abi_long d,abi_long e,abi_long f,abi_long g,abi_long h){
 (void)g;(void)h;switch(num){
 case TARGET_NR_open:return c0_vfs_open(-100,a,b,c);
 case TARGET_NR_openat:return c0_vfs_open(a,b,c,d);
 case TARGET_NR_close:return c0_vfs_close(a);
 case TARGET_NR_dup:return c0_vfs_dupe(a,0,false);
 case TARGET_NR_dup2:return c0_vfs_dupe(a,b,true);
 case TARGET_NR_fchdir:return c0_vfs_fchdir(a);
 case TARGET_NR_rename:return c0_vfs_rename(-100,a,-100,b);
 case TARGET_NR_renameat:return c0_vfs_rename(a,b,c,d);
 case TARGET_NR_getxattr:return c0_vfs_xattr(0,a,b,c,d,false);
 case TARGET_NR_fgetxattr:return c0_vfs_xattr(a,0,b,c,d,true);
 case TARGET_NR_read:return c0_ipc_read(a,b,c);
 case TARGET_NR_write:return c0_vfs_write_typed(a,b,c);
 case TARGET_NR_writev:return c0_vfs_writev(a,b,c);
 case TARGET_NR_fcntl:return c0_vfs_fcntl(a,b,c);
 case TARGET_NR_umask:return c0_vfs_umask(a);
 case TARGET_NR_getdents64:return c0_vfs_dents(a,b,c);
 case TARGET_NR_pread64:return c0_vfs_positional(a,b,c,d,false);
 case TARGET_NR_pwrite64:return c0_vfs_positional(a,b,c,d,true);
 case TARGET_NR_lseek:return c0_vfs_lseek(a,b,c);
 case TARGET_NR_ftruncate:return c0_vfs_truncate(a,b);
 case TARGET_NR_fstat:return c0_vfs_stat(a,b);
 case TARGET_NR_stat:return c0_vfs_statat(-100,a,b,true);
 case TARGET_NR_lstat:return c0_vfs_statat(-100,a,b,false);
 case TARGET_NR_newfstatat:return c0_vfs_newstat(a,b,c,d);
 case TARGET_NR_fstatfs:return c0_vfs_statfs(a,b);
 case TARGET_NR_access:return c0_vfs_pathop(PFW_V3_ACCESS,-100,a,b,0);
 case TARGET_NR_faccessat:return c0_vfs_pathop(PFW_V3_ACCESS,a,b,c,0);
 case TARGET_NR_faccessat2:return c0_vfs_pathop(PFW_V3_ACCESS,a,b,c,d);
 case TARGET_NR_chdir:return c0_vfs_pathop(PFW_V2_CWD_SET_PATH,-100,a,0,0);
 case TARGET_NR_getcwd:return c0_vfs_getcwd(a,b);
 case TARGET_NR_mkdir:return c0_vfs_pathop(PFW_V3_MKDIR_MODE,-100,a,b,0);
 case TARGET_NR_mkdirat:return c0_vfs_pathop(PFW_V3_MKDIR_MODE,a,b,c,0);
 case TARGET_NR_chmod:return c0_vfs_pathop(PFW_V3_CHMOD_MODE,-100,a,b,0);
 case TARGET_NR_unlink:return c0_vfs_pathop(PFW_UNLINKAT,-100,a,0,0);
 case TARGET_NR_unlinkat:if(c)pf450_c0_stop("UNLINKAT_FLAGS");return c0_vfs_pathop(PFW_UNLINKAT,a,b,0,0);
 case TARGET_NR_readlink:return c0_vfs_readlink(-100,a,b,c);
 case TARGET_NR_readlinkat:return c0_vfs_readlink(a,b,c,d);
 case TARGET_NR_mmap:return c0_vfs_mmap(a,b,c,d,e,f);
 case TARGET_NR_mprotect:return c0_vm_protect(a,b,c);
 case TARGET_NR_munmap:return c0_vm_unmap(a,b);
 case TARGET_NR_brk:return c0_brk(a);
 case TARGET_NR_rt_sigaction:return c0_guest_sigaction(a,b,c,d);
 case TARGET_NR_rt_sigprocmask:return c0_guest_sigmask(a,b,c,d);
 case TARGET_NR_sigaltstack:return do_sigaltstack(a,b,env);
 case TARGET_NR_rt_sigreturn:if(block_signals())return -QEMU_ERESTARTSYS;return do_rt_sigreturn(env);
 case TARGET_NR_clock_gettime:return c0_clock(a,b);
 case TARGET_NR_getrandom:return c0_entropy(a,b,c);
 case TARGET_NR_epoll_create:return c0_epoll_new(a);
 case TARGET_NR_epoll_ctl:return c0_epoll_ctl(a,b,c,d);
 case TARGET_NR_epoll_wait:return c0_epoll_wait(a,b,c,d);
 case TARGET_NR_epoll_pwait2:return c0_epoll_pwait2(a,b,c,d,e);
 case TARGET_NR_epoll_pwait:if(e)pf450_c0_stop("EPOLL_PWAIT_MASK");return c0_epoll_wait(a,b,c,d);
 case TARGET_NR_poll:return c0_poll(a,b,c);
 case TARGET_NR_arch_prctl:
  if(a!=0x1002&&a!=0x1003)pf450_c0_stop("ARCH_PRCTL_UNTRACED");
  return do_arch_prctl(env,a,b); /* exact QEMU guest FS operations only */
 case TARGET_NR_getrlimit:return c0_limit(0,a,0,b);
 case TARGET_NR_setrlimit:return c0_limit(0,a,b,0);
 case TARGET_NR_prlimit64:return c0_limit(a,b,c,d);
 case TARGET_NR_sched_getaffinity:return c0_sched_affinity(a,b,c,false);
 case TARGET_NR_sched_setaffinity:return c0_sched_affinity(a,b,c,true);
 case TARGET_NR_setpriority:return -c0_priority_set(c0_role,a,b,c);
 case TARGET_NR_prctl:if(a==0x59616d61&&b==(c0_role==2?2001:2002))return -TARGET_EACCES;pf450_c0_stop("PRCTL_UNTRACED");
 case TARGET_NR_getpid:case TARGET_NR_gettid:return c0_role==2?2002:2001;
 case TARGET_NR_getuid:case TARGET_NR_geteuid:case TARGET_NR_getgid:case TARGET_NR_getegid:return 1001;
 case TARGET_NR_set_tid_address:
  if(a&&!c0_vm_range(a,4))return -TARGET_EFAULT;
  get_task_state(env_cpu(env))->child_tidptr=a;return c0_role==2?2002:2001;
 case TARGET_NR_set_robust_list:case TARGET_NR_rseq:return -TARGET_ENOSYS; /* source-backed unsupported guest ABI */
 case TARGET_NR_socket:return c0_ipc_socket(a,b,c);
 case TARGET_NR_connect:return c0_ipc_path(a,b,c,false);
 case TARGET_NR_bind:return c0_ipc_path(a,b,c,true);
 case TARGET_NR_listen:return c0_ipc_listen(a,b);
 case TARGET_NR_accept:return c0_ipc_accept(a,b,c,0);
 case TARGET_NR_accept4:return c0_ipc_accept(a,b,c,d);
 case TARGET_NR_setsockopt:return c0_ipc_opt(a,b,c,d,e);
 case TARGET_NR_pipe:return c0_ipc_pipe(a,0);
 case TARGET_NR_pipe2:return c0_ipc_pipe(a,b);
 case TARGET_NR_sendmsg:return c0_ipc_sendmsg(a,b,c);
 case TARGET_NR_recvmsg:return c0_ipc_recvmsg(a,b,c);
 case TARGET_NR_execve:return c0_worker_exec(a,b,c);
 case TARGET_NR_userfaultfd:return -TARGET_ENOSYS; /* actual Wine source handles unsupported write-watch */
 default:pf450_c0_stop("UNIMPLEMENTED_TARGET_SYSCALL");
 }
}
