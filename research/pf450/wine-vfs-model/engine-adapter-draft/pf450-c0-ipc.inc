/* Exact C0 typed IPC binding; included after C0 VFS in syscall.c. */
#include "pf450-c0-x86-ipc.h"
/* Only broker readiness (no guest-selected host poll/socket). Deferred
 * WAIT_RESUME response is sent by trusted actor after actual readiness. */
static void c0_wait_ready(const uint8_t*t,uint32_t events){
 uint8_t r[44]={0},ticket[16],out[4];size_t n;
 memcpy(r,t,16);c0_p16(r+16,PFW_V6_WAIT_READY);c0_p32(r+20,events);c0_p64(r+28,UINT64_MAX);
 if(pf450_c0_rpc(PFW_V6_WAIT_ARM,r,sizeof(r),ticket,sizeof(ticket),&n)||n!=16||c0_zero(ticket,16))pf450_c0_stop("WAIT_ARM");
 if(pf450_c0_rpc(PFW_V6_WAIT_RESUME,ticket,16,out,sizeof(out),&n)||n!=4||!c0_u32(out)||
    (c0_u32(out)&~(events|PFW_V6_ERR|PFW_V6_HUP|PFW_V6_NVAL)))pf450_c0_stop("WAIT_RESUME");
}
/* Retry once only after a genuine readiness wake. A second WouldBlock
 * is an uncovered actor race, terminal instead of busy-looping. */
static uint32_t c0_ipc_rpc(unsigned op,const uint8_t*r,size_t rn,uint8_t*out,size_t cap,size_t*n,uint32_t events){
 uint32_t e=pf450_c0_rpc(op,r,rn,out,cap,n);
 if(e==PFW_V4_WOULD_BLOCK&&events){
  if(*n||rn<16)pf450_c0_stop("IPC_WAIT_SHAPE");
  c0_wait_ready(r,events);e=pf450_c0_rpc(op,r,rn,out,cap,n);
 }
 if(e>4095)pf450_c0_stop("IPC_UNSUPPORTED_INTERNAL_STATUS");
 return e;
}
static abi_long c0_ipc_socket(abi_long domain,abi_long type,abi_long protocol){
 if(domain!=1||type!=1||protocol)return -TARGET_EINVAL;
 c0_fd_init();int fd=pfw_fd_free(&c0_fds);if(fd<0)return -TARGET_EMFILE;
 uint8_t r[4]={0},out[16];size_t n;uint32_t e=c0_ipc_rpc(PFW_V5_SOCKET_NEW,r,4,out,sizeof(out),&n,0);
 if(e)return -(abi_long)e;if(n!=16||!pfw_fd_install(&c0_fds,fd,out))pf450_c0_stop("IPC_SOCKET_TOKEN");return fd;
}
static abi_long c0_ipc_path(abi_long fd,uint64_t a,uint64_t len,bool bind){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;uint8_t addr[110],r[20];size_t n;
 if(len<9||len>sizeof(addr))return -TARGET_EINVAL;
 if(!c0_guest_copy_in(a,addr,len))return -TARGET_EFAULT;
 if(!c0_xmsg_sockaddr(addr,len))return -TARGET_EACCES;
 memcpy(r,t,16);c0_p32(r+16,PFW_V5_CHANNEL);uint32_t e=c0_ipc_rpc(bind?PFW_V5_BIND:PFW_V5_CONNECT,r,sizeof(r),NULL,0,&n,0);
 if(n)pf450_c0_stop("IPC_PATH_REPLY");return -(abi_long)e;
}
static abi_long c0_ipc_opt(abi_long fd,abi_long level,abi_long option,uint64_t a,uint64_t len){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 if(level!=1||option!=16||len!=4)return -TARGET_EINVAL;
 uint8_t r[20];size_t n;memcpy(r,t,16);if(!c0_guest_copy_in(a,r+16,4))return -TARGET_EFAULT;
 if(c0_u32(r+16)>1)return -TARGET_EINVAL;
 uint32_t e=c0_ipc_rpc(PFW_V5_PASSCRED,r,sizeof(r),NULL,0,&n,0);if(n)pf450_c0_stop("IPC_OPTION_REPLY");return -(abi_long)e;
}
static abi_long c0_ipc_listen(abi_long fd,abi_long backlog){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(backlog!=PFW_V5_BACKLOG)return -TARGET_EINVAL;
 uint8_t r[20];size_t n;memcpy(r,t,16);c0_p32(r+16,backlog);
 uint32_t e=c0_ipc_rpc(PFW_V5_LISTEN,r,sizeof(r),NULL,0,&n,0);if(n)pf450_c0_stop("IPC_LISTEN_REPLY");return -(abi_long)e;
}
static abi_long c0_ipc_accept(abi_long fd,uint64_t a,uint64_t alen,abi_long flags){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 if(a||alen||flags)pf450_c0_stop("IPC_ACCEPT_UNTRACED_ARGS");int slot=pfw_fd_free(&c0_fds);if(slot<0)return -TARGET_EMFILE;
 uint8_t out[16];size_t n;uint32_t e=c0_ipc_rpc(PFW_V5_ACCEPT,t,16,out,sizeof(out),&n,PFW_V6_IN);
 if(e)return -(abi_long)e;if(n!=16||!pfw_fd_install(&c0_fds,slot,out))pf450_c0_stop("IPC_ACCEPT_TOKEN");return slot;
}
static abi_long c0_ipc_pipe(uint64_t a,abi_long flags){
 c0_fd_init();if(flags&~(PFW_O_CLOEXEC|PFW_V2_O_NONBLOCK))return -TARGET_EINVAL;
 int fd0=pfw_fd_free(&c0_fds),fd1=-1;
 for(int i=fd0+1;i<(int)PFW_HANDLES_MAX&&fd0>=0;i++)if(!pfw_fd_valid(&c0_fds,i)){fd1=i;break;}
 if(fd0<0||fd1<0)return -TARGET_EMFILE;void*dst=c0_guest_copy_out_lock(a,8);if(!dst)return -TARGET_EFAULT;
 uint8_t r[4],out[32];size_t n;c0_p32(r,flags);uint32_t e=c0_ipc_rpc(PFW_V4_PIPE_NEW,r,4,out,sizeof(out),&n,0);
 if(e){unlock_user(dst,a,0);return -(abi_long)e;}
 if(n!=32||!pfw_fd_install(&c0_fds,fd0,out)||!pfw_fd_install(&c0_fds,fd1,out+16))pf450_c0_stop("IPC_PIPE_TOKENS");
 c0_p32(dst,fd0);c0_p32((uint8_t*)dst+4,fd1);unlock_user(dst,a,8);return 0;
}
/* Snapshot exact target message and one iovec before touching broker state. */
static int c0_ipc_msg_read(uint64_t addr,struct c0_xmsg*m,uint64_t*data,uint32_t*count,uint8_t hdr[56]){
 uint8_t io[16];if(!c0_guest_copy_in(addr,hdr,56))return TARGET_EFAULT;
 if(!c0_xmsg_decode(hdr,m))return TARGET_EINVAL;
 if(!c0_guest_copy_in(m->iov,io,16))return TARGET_EFAULT;
 if(!c0_xmsg_iov(io,data,count))return TARGET_EINVAL;return 0;
}
static abi_long c0_ipc_sendmsg(abi_long fd,uint64_t a,abi_long flags){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;if(flags)pf450_c0_stop("IPC_SEND_FLAGS");
 struct c0_xmsg m;uint8_t hdr[56],control[24],r[44];uint64_t data;uint32_t count;size_t n;int32_t right;
 int e=c0_ipc_msg_read(a,&m,&data,&count,hdr);if(e)return -e;
 if(count!=(c0_role==2?4u:8u)||(m.cap!=20&&m.cap!=24))return -TARGET_EINVAL;
 if(!c0_guest_copy_in(m.control,control,m.cap)||!c0_guest_copy_in(data,r+36,count))return -TARGET_EFAULT;
 if(!c0_xmsg_sendright(control,m.cap,&right))return -TARGET_EINVAL;
 const uint8_t*held=c0_fd(right);if(!held)return -TARGET_EBADF;
 memcpy(r,t,16);memcpy(r+16,held,16);c0_p32(r+32,count);uint8_t out[4];
 e=c0_ipc_rpc(PFW_V5_SEND_RIGHT,r,36+count,out,4,&n,PFW_V6_OUT);if(e)return -e;
 if(n!=4||c0_u32(out)!=count)pf450_c0_stop("IPC_SEND_RIGHT_REPLY");return count;
}
static abi_long c0_ipc_recvmsg(abi_long fd,uint64_t a,abi_long flags){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 if(flags!=0&&flags!=C0_XMSG_CLOEXEC)pf450_c0_stop("IPC_RECV_FLAGS");
 struct c0_xmsg m;uint8_t hdr[56],r[28],plan[48+64],out[16],control[256];
 uint64_t data;uint32_t count,dn,total,mf,cred,right;size_t n,plan_n;int e=c0_ipc_msg_read(a,&m,&data,&count,hdr);if(e)return -e;
 /* Only disjoint fixed output ranges: avoids overlapping metadata and
  * no concurrent guest thread may modify the locked snapshots. */
 if(!c0_vm_range(a,56)||!c0_vm_range(data,count)||(m.cap&&!c0_vm_range(m.control,m.cap))||
    c0_over(a,56,data,count)||c0_over(a,56,m.control,m.cap)||c0_over(data,count,m.control,m.cap))return -TARGET_EINVAL;
 void*hp=c0_guest_copy_out_lock(a,56);if(!hp)return -TARGET_EFAULT;
 void*dp=c0_guest_copy_out_lock(data,count);void*cp=m.cap?c0_guest_copy_out_lock(m.control,m.cap):NULL;
 if(!dp||(m.cap&&!cp)){if(dp)unlock_user(dp,data,0);if(cp)unlock_user(cp,m.control,0);unlock_user(hp,a,0);return -TARGET_EFAULT;}
 memcpy(r,t,16);c0_p32(r+16,count);c0_p32(r+20,m.cap);c0_p32(r+24,flags);
 e=c0_ipc_rpc(PFW_V5_RECV_PREPARE,r,sizeof(r),plan,sizeof(plan),&plan_n,PFW_V6_IN);
 if(e)goto no_copy;
 if(!c0_xmsg_plan(plan,plan_n,count,m.cap,c0_role==2,&dn,&total,&mf,&cred,&right))pf450_c0_stop("IPC_RECV_PLAN");
 int slot=right?pfw_fd_free(&c0_fds):-1;
 if(right&&slot<0){
  if(c0_ipc_rpc(PFW_V5_RECV_ABORT,plan,16,NULL,0,&n,0)||n)pf450_c0_stop("IPC_RECV_ABORT");
  e=TARGET_EMFILE;goto no_copy;
 }
 if(!c0_xmsg_encode(control,m.cap,plan,plan_n,c0_role==2,slot))pf450_c0_stop("IPC_RECV_CONTROL");
 if(c0_ipc_rpc(PFW_V5_RECV_COMMIT,plan,16,out,sizeof(out),&n,0)||n!=(right?16u:0u)||
    (right&&!pfw_fd_install(&c0_fds,slot,out)))pf450_c0_stop("IPC_RECV_COMMIT");
 memcpy(dp,plan+48,dn);if(total)memcpy(cp,control,total);memcpy(hp,hdr,56);c0_p64((uint8_t*)hp+40,total);c0_p32((uint8_t*)hp+48,mf);
 unlock_user(dp,data,dn);if(cp)unlock_user(cp,m.control,total);unlock_user(hp,a,56);return dn;
no_copy:
 unlock_user(dp,data,0);if(cp)unlock_user(cp,m.control,0);unlock_user(hp,a,0);return -e;
}

/* Typed read: use exact broker metadata, never a native FD. Signed regular
 * and data paths use bulk transaction; stream/pipe use ordered queue plan. */
static abi_long c0_ipc_read(abi_long fd,uint64_t addr,uint64_t count){
 const uint8_t*t=c0_fd(fd);if(!t)return -TARGET_EBADF;
 uint8_t meta[PFW_META_BYTES];size_t n;uint32_t e=c0_ipc_rpc(PFW_FSTAT,t,16,meta,sizeof(meta),&n,0);
 if(e)return -(abi_long)e;if(n!=sizeof(meta))pf450_c0_stop("IPC_READ_META");
 uint16_t kind=c0_u16(meta+28);
 if(kind==PFW_RUNTIME||kind==PFW_PREFIX||kind==PFW_FIXED_PE||kind==PFW_PINNED_SYSTEM_DATA||kind==PFW_PINNED_GLIBC)
  return c0_vfs_bulk(fd,addr,count,false,0);
 if(kind==PFW_DIR)return -TARGET_EISDIR;
 if(kind==16u||kind==17u){
  /* Exact C0 virtual null/log node kinds; broker determines access. */
  if(count>PFW_IO_MAX)pf450_c0_stop("IPC_READ_LIMIT");
  uint8_t q[20],out[1];memcpy(q,t,16);c0_p32(q+16,count);
  e=c0_ipc_rpc(PFW_READ,q,20,out,sizeof(out),&n,0);
  if(e)return -(abi_long)e;if(n)pf450_c0_stop("IPC_READ_UNHANDLED_KIND");return 0;
 }
 if(kind!=PFW_VPIPE_READ&&kind!=PFW_VPIPE_WRITE&&kind!=PFW_VSTREAM_ENDPOINT)pf450_c0_stop("IPC_READ_UNSUPPORTED_KIND");
 if(count>PFW_IO_MAX-20u)pf450_c0_stop("IPC_READ_LIMIT");
 uint8_t q[20],*plan=g_malloc(20+count);memcpy(q,t,16);c0_p32(q+16,count);
 e=c0_ipc_rpc(PFW_V4_READ_PREPARE,q,20,plan,20+count,&n,PFW_V6_IN);
 if(e){g_free(plan);return -(abi_long)e;}
 if(n<20||c0_zero(plan,16)||c0_u32(plan+16)!=n-20||n-20>count)pf450_c0_stop("IPC_READ_PLAN");
 uint32_t got=c0_u32(plan+16);void*dst=got?c0_guest_copy_out_lock(addr,got):NULL;
 if(got&&!dst){if(c0_ipc_rpc(PFW_V4_READ_ABORT,plan,16,NULL,0,&n,0)||n)pf450_c0_stop("IPC_READ_ABORT");g_free(plan);return -TARGET_EFAULT;}
 if(c0_ipc_rpc(PFW_V4_READ_COMMIT,plan,16,NULL,0,&n,0)||n)pf450_c0_stop("IPC_READ_COMMIT");
 if(got){memcpy(dst,plan+20,got);unlock_user(dst,addr,got);}g_free(plan);return got;
}
