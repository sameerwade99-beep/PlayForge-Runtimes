/* C0 x86 syscall VFS binding, source-review only. Included by QEMU
 * linux-user/syscall.c after VM adapter and get_errno. No native fd is
 * selected by this layer, no host pathname/host syscall forwarding. */
#include "pfw_wire_v6.h"
#include "pfw_virtual_fdtable.h"
extern uint8_t c0_stdio_tokens[3][16];
extern uint32_t pf450_c0_rpc(unsigned,const uint8_t*,size_t,uint8_t*,size_t,size_t*);
static struct pfw_fdtable c0_fds;
static bool c0_fds_initialized;
static void c0_fd_init(void){
 if(c0_fds_initialized)return;
 for(unsigned i=0;i<3;i++)if(!pfw_fd_install(&c0_fds,(int)i,c0_stdio_tokens[i]))pf450_c0_stop("VFS_STDIO");
 c0_fds_initialized=true;
}
static uint32_t c0_vfs_rpc(unsigned op,const uint8_t*req,size_t n,uint8_t*out,size_t cap,size_t*used){
 uint32_t e=pf450_c0_rpc(op,req,n,out,cap,used);
 if(e>4095)pf450_c0_stop("VFS_NEEDS_SCHEDULER_OR_TRANSACTION"); /* no guessed errno */
 return e;
}
static bool c0_fdcall(void*ctx,uint16_t op,const uint8_t*r,size_t n,uint8_t*out,size_t cap,size_t*used,uint32_t*e){
 (void)ctx;*e=c0_vfs_rpc(op,r,n,out,cap,used);return true;
}
/* Linux syscall int arguments are truncated to target signed 32 bits.
 * Accept only canonical zero/sign extensions; reject malformed high bits. */
static bool c0_x86_int(abi_long a,int*out){
 int32_t x=(int32_t)(uint32_t)a;
 if((uint64_t)a!=(uint64_t)(uint32_t)x&&(uint64_t)a!=(uint64_t)(int64_t)x)return false;
 *out=x;return true;
}
static const uint8_t*c0_fd(abi_long a){
 int fd;c0_fd_init();return c0_x86_int(a,&fd)&&pfw_fd_valid(&c0_fds,fd)?c0_fds.slot[fd]:NULL;
}
static bool c0_guest_copy_in(uint64_t a,void*out,size_t n){
 if(!n)return true;if(!c0_vm_range(a,n))return false;
 if(pf450_c0_eof_range(a,n))pf450_c0_stop("EOF_GUARD_COPY_IN");
 void*p=lock_user(VERIFY_READ,a,n,1);if(!p)return false;memcpy(out,p,n);unlock_user(p,a,0);return true;
}
static void*c0_guest_copy_out_lock(uint64_t a,size_t n){
 if(!n||!c0_vm_range(a,n))return NULL;
 if(pf450_c0_eof_range(a,n))pf450_c0_stop("EOF_GUARD_COPY_OUT");
 return lock_user(VERIFY_WRITE,a,n,0);
}
static bool c0_guest_copy_out(uint64_t a,const void*in,size_t n){
 if(!n)return true;void*p=c0_guest_copy_out_lock(a,n);if(!p)return false;memcpy(p,in,n);unlock_user(p,a,n);return true;
}
static int c0_path(uint64_t a,uint8_t*out,size_t*used){
 for(size_t i=0;i<=PFW_PATH_MAX;i++){
  uint8_t x;if(a>UINT64_MAX-i||!c0_guest_copy_in(a+i,&x,1))return TARGET_EFAULT;
  if(!x){if(!i)return TARGET_ENOENT;c0_p16(out,(uint16_t)i);*used=i+2;return 0;}
  if(i==PFW_PATH_MAX)return TARGET_ENAMETOOLONG;out[i+2]=x;
 }return TARGET_ENAMETOOLONG;
}
static int c0_path_dir(uint8_t*out,abi_long dir,const uint8_t*path){
 if(path[2]=='/'){memset(out,0,16);return 0;}
 int d;if(!c0_x86_int(dir,&d))return TARGET_EBADF;
 if(d==-100){memset(out,0xff,16);return 0;}
 const uint8_t*t=c0_fd(dir);if(!t)return TARGET_EBADF;memcpy(out,t,16);return 0;
}
static abi_long c0_vfs_open(abi_long dir,uint64_t path,abi_long flags,abi_long mode){
 c0_fd_init();int f,m=0;if(!c0_x86_int(flags,&f)||((f&PFW_O_CREAT)&&!c0_x86_int(mode,&m)))return -TARGET_EINVAL;
 if((uint32_t)f&~(PFW_X86_OPEN_ALLOWED|PFW_V2_O_NONBLOCK)||(f&3)==3)return -TARGET_EINVAL;
 if((f&PFW_O_CREAT)&&((uint32_t)m&~0777u))return -TARGET_EINVAL;
 int fd=pfw_fd_free(&c0_fds);if(fd<0)return -TARGET_EMFILE;
 uint8_t r[24+2+PFW_PATH_MAX],t[16];size_t z,n,at=(f&PFW_O_CREAT)?24:20;int e=c0_path(path,r+at,&z);if(e)return -e;
 e=c0_path_dir(r,dir,r+at);if(e)return -e;c0_p32(r+16,(uint32_t)f);if(at==24)c0_p32(r+20,(uint32_t)m);
 e=c0_vfs_rpc(at==24?PFW_V3_OPEN_MODE:PFW_OPENAT,r,at+z,t,sizeof(t),&n);if(e)return -e;
 if(n!=16||!pfw_fd_install(&c0_fds,fd,t))pf450_c0_stop("VFS_OPEN_REPLY");
 return fd;
}
static abi_long c0_vfs_close(abi_long a){
 c0_fd_init();int fd;uint32_t e;if(!c0_x86_int(a,&fd))return -TARGET_EBADF;
 if(!pfw_fd_close(&c0_fds,c0_fdcall,NULL,fd,&e))pf450_c0_stop("VFS_CLOSE_REPLY");return -(abi_long)e;
}
static abi_long c0_vfs_stat(abi_long fd,uint64_t addr){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 uint8_t r[PFW_V3_STAT_BYTES];size_t n;uint32_t e=c0_vfs_rpc(PFW_V3_FSTAT_X86,t,16,r,sizeof(r),&n);
 if(e)return -(abi_long)e;if(n!=sizeof(r))pf450_c0_stop("VFS_STAT_REPLY");
 return c0_guest_copy_out(addr,r,n)?0:-TARGET_EFAULT;
}
static abi_long c0_vfs_statat(abi_long dir,uint64_t path,uint64_t addr,bool follow){
 uint8_t r[17+2+PFW_PATH_MAX],out[PFW_V3_STAT_BYTES];size_t z,n;int e=c0_path(path,r+17,&z);if(e)return -e;
 e=c0_path_dir(r,dir,r+17);if(e)return -e;r[16]=follow;
 e=c0_vfs_rpc(PFW_V3_STATAT_X86,r,17+z,out,sizeof(out),&n);if(e)return -e;
 if(n!=sizeof(out))pf450_c0_stop("VFS_STATAT_REPLY");return c0_guest_copy_out(addr,out,n)?0:-TARGET_EFAULT;
}
static abi_long c0_vfs_lseek(abi_long fd,abi_long offset,abi_long whence){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;int w;if(!c0_x86_int(whence,&w)||w<0||w>2)return -TARGET_EINVAL;
 uint8_t r[28],out[8];size_t n;memcpy(r,t,16);c0_p64(r+16,(uint64_t)offset);c0_p32(r+24,(uint32_t)w);
 uint32_t e=c0_vfs_rpc(PFW_LSEEK,r,sizeof(r),out,sizeof(out),&n);if(e)return -(abi_long)e;
 if(n!=8||c0_u64(out)>PFW_FILE_MAX)pf450_c0_stop("VFS_SEEK_REPLY");return (abi_long)c0_u64(out);
}
static abi_long c0_vfs_write(abi_long fd,uint64_t addr,uint64_t count){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(count>PFW_IO_MAX)pf450_c0_stop("VFS_WRITE_LIMIT");
 uint8_t*r=g_malloc(20+count);memcpy(r,t,16);c0_p32(r+16,(uint32_t)count);
 if(!c0_guest_copy_in(addr,r+20,count)){g_free(r);return -TARGET_EFAULT;}
 uint8_t out[4];size_t n;uint32_t e=c0_vfs_rpc(PFW_WRITE,r,20+count,out,sizeof(out),&n);g_free(r);
 if(e)return -(abi_long)e;if(n!=4||c0_u32(out)>count)pf450_c0_stop("VFS_WRITE_REPLY");return c0_u32(out);
}
/* Read regular signed data via actual transactional prepare/chunk/commit.
 * Copyout held across the whole operation, commit only after exact
 * validated byte count. No fd/host read path exists. */
static abi_long c0_vfs_bulk(abi_long fd,uint64_t addr,uint64_t count,bool positional,abi_long off){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 if(count>PFW_V4_BULK_MAX)pf450_c0_stop("VFS_BULK_LIMIT");
 if(positional&&off<0)return -TARGET_EINVAL;
 uint8_t r[29],out[20],tx[16];size_t n;memcpy(r,t,16);r[16]=positional;c0_p64(r+17,positional?(uint64_t)off:0);c0_p32(r+25,(uint32_t)count);
 uint32_t e=c0_vfs_rpc(PFW_V4_BULK_PREPARE,r,sizeof(r),out,sizeof(out),&n);if(e)return -(abi_long)e;
 if(n!=20||c0_zero(out,16)||c0_u32(out+16)>count)pf450_c0_stop("VFS_BULK_PREPARE");
 memcpy(tx,out,16);uint32_t total=c0_u32(out+16);void*dst=total?c0_guest_copy_out_lock(addr,total):NULL;
 if(total&&!dst){if(c0_vfs_rpc(PFW_V4_READ_ABORT,tx,16,NULL,0,&n)||n)pf450_c0_stop("VFS_BULK_ABORT");return -TARGET_EFAULT;}
 uint32_t at=0;while(at<total){uint32_t k=MIN(total-at,PFW_IO_MAX);uint8_t q[24];memcpy(q,tx,16);c0_p32(q+16,at);c0_p32(q+20,k);
  if(c0_vfs_rpc(PFW_V4_BULK_CHUNK,q,sizeof(q),(uint8_t*)dst+at,k,&n)||n!=k)pf450_c0_stop("VFS_BULK_CHUNK");at+=k;}
 if(total)unlock_user(dst,addr,total);
 if(c0_vfs_rpc(PFW_V4_READ_COMMIT,tx,16,NULL,0,&n)||n)pf450_c0_stop("VFS_BULK_COMMIT");return total;
}
