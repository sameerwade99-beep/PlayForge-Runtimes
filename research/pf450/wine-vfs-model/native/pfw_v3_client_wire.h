#ifndef PF450_V3_CLIENT_WIRE_H
#define PF450_V3_CLIENT_WIRE_H
#include "pfw_v2_client_wire.h"
#include "pfw_wire_v3.h"
/* V3 exact version and new metadata lengths/status only. Existing V2 parser
 * unchanged. Kernel per-message credentials are required by caller. */
static inline bool pfc_err_v3(uint32_t e,uint16_t op){
 if(e==61||e==95)return op==PFW_V3_GETXATTR||op==PFW_V3_FGETXATTR;
 if(e==36)return op==PFW_OPENAT||op==PFW_STATAT||op==PFW_READLINKAT||op==PFW_UNLINKAT||op==PFW_RENAMEAT||op==PFW_V2_CWD_SET_PATH||op==PFW_V3_OPEN_MODE||op==PFW_V3_MKDIR_MODE||op==PFW_V3_CHMOD_MODE||op==PFW_V3_ACCESS||op==PFW_V3_GETXATTR||op==PFW_V3_STATAT_X86;
 return pfc_err(e,op);
}
static inline bool pfc_stat_v3(const uint8_t*b){
 uint64_t dev=pfc64(b),links=pfc64(b+16),size=pfc64(b+48);uint32_t m=pfc32(b+24),type=m&0170000u;
 if((dev!=0x50465731u&&dev!=0x50465732u)||!pfc64(b+8)||m&~0170777u||
    (type!=0100000u&&type!=0040000u&&type!=0120000u)||(type==0040000u?(links<2||links>PFW_NODES_MAX+2u):(links>1))||
    pfc32(b+28)!=1001||pfc32(b+32)!=1001||pfc32(b+36)||pfc64(b+40)||size>PFW_FILE_MAX||
    pfc64(b+56)!=PFW_PAGE_BYTES||pfc64(b+64)!=(size+511u)/512u||pfc_nonzero(b+120,24))return false;
 for(unsigned i=0;i<3;i++)if(pfc64(b+80+16*i)>=UINT64_C(1000000000))return false;
 return true;
}
static inline bool pfc_statfs_v3(const uint8_t*b){
 uint64_t blocks=pfc64(b+16),f=pfc64(b+24),a=pfc64(b+32),files=pfc64(b+40),ffree=pfc64(b+48),flags=pfc64(b+80);
 uint32_t id=pfc32(b+56);
 if(pfc64(b)!=PFW_V3_FS_TYPE||pfc64(b+8)!=PFW_PAGE_BYTES||f>blocks||a!=f||ffree>files||files>PFW_NODES_MAX||blocks>(uint64_t)PFW_NODES_MAX*PFW_FILE_MAX/PFW_PAGE_BYTES||pfc32(b+60)||pfc64(b+64)!=255||pfc64(b+72)!=PFW_PAGE_BYTES||pfc_nonzero(b+88,32))return false;
 if(id==0x50465731u)return flags==1&&!f&&!a&&!ffree;
 if(id==0x50465732u)return !flags&&blocks==PFW_PREFIX_MAX/PFW_PAGE_BYTES&&files==PFW_NODES_MAX&&f<=PFW_DIRTY_MAX/PFW_PAGE_BYTES;
 return false;
}
static inline bool pfc_response_v3(const uint8_t*frame,size_t n,uint16_t op,uint64_t seq,const uint8_t*request,size_t rn,uint32_t*err,const uint8_t**out,size_t*len){
 if(op<1||op>PFW_V3_STATAT_X86||op==PFW_GETDENTS||!frame||!err||!out||!len||n<40||n>PFW_FRAME_MAX||!seq||pfc32(frame)!=PFW_FRAME_MAGIC||pfc16(frame+4)!=PFW_PROTOCOL_V3||pfc16(frame+6)!=op||pfc64(frame+8)!=seq||pfc32(frame+16)!=n-32||pfc32(frame+20)||pfc64(frame+24)||pfc32(frame+36)!=n-40)return false;
 uint32_t e=pfc32(frame+32);size_t z=n-40;const uint8_t*b=frame+40;if(z>PFW_IO_MAX)return false;
 if(e){if(z||!pfc_err_v3(e,op))return false;goto good;}
 switch(op){
 case PFW_OPENAT:if(!request||rn<22||(pfc32(request+16)&PFW_O_CREAT))return false;/* fall through */
 case PFW_V3_OPEN_MODE:case PFW_DUP:case PFW_TRANSFER_RECEIVE:case PFW_SECTION_NEW:case PFW_V2_DUP_REPLACE:if(z!=16||!pfc_token(b,16))return false;break;
 case PFW_TRANSFER_ISSUE:if(z!=32||!pfc_token(b,32))return false;break;
 case PFW_READ:case PFW_PREAD:{size_t at=op==PFW_READ?16:24;if(!request||rn!=at+4||z>pfc32(request+at))return false;break;}
 case PFW_WRITE:case PFW_PWRITE:{size_t at=op==PFW_WRITE?16:24;if(!request||rn<at+4||z!=4||pfc32(b)>pfc32(request+at))return false;break;}
 case PFW_FSTAT:case PFW_STATAT:if(z!=PFW_META_BYTES)return false;break;
 case PFW_LSEEK:if(z!=8||pfc64(b)>PFW_FILE_MAX)return false;break;
 case PFW_READLINKAT:if(!z||z>PFW_PATH_MAX||memchr(b,0,z))return false;break;
 case PFW_V2_DENTS_PREPARE:if(!request||rn!=20||z<20||!pfc_token(b,16)||pfc32(b+16)!=z-20||z-20>pfc32(request+16)||!pfc_dents(b+20,z-20))return false;break;
 case PFW_V2_CWD_GET:if(!pfc_cwd(b,z))return false;break;
 case PFW_V3_UMASK:if(z!=4||pfc32(b)>0777)return false;break;
 case PFW_V3_FSTATFS:if(z!=PFW_V3_STATFS_BYTES||!pfc_statfs_v3(b))return false;break;
 case PFW_V3_FSTAT_X86:case PFW_V3_STATAT_X86:if(z!=PFW_V3_STAT_BYTES||!pfc_stat_v3(b))return false;break;
 case PFW_V3_GETXATTR:case PFW_V3_FGETXATTR:return false; /* exact absence only */
 case PFW_V2_GET_FD_FLAGS:if(z!=4||pfc32(b)>1)return false;break;
 case PFW_V2_GET_STATUS:if(z!=4||pfc32(b)&~(3u|PFW_O_APPEND|PFW_O_DIRECTORY|PFW_O_NOFOLLOW|PFW_O_LARGEFILE|PFW_V2_O_NONBLOCK)||(pfc32(b)&3u)==3u)return false;break;
 case PFW_MKDIRAT:return false; /* v3 has explicit mode opcode */
 case PFW_V3_MKDIR_MODE:case PFW_V3_CHMOD_MODE:case PFW_V3_ACCESS:case PFW_CLOSE:case PFW_UNLINKAT:case PFW_RENAMEAT:case PFW_FTRUNCATE:case PFW_V2_DENTS_COMMIT:case PFW_V2_DENTS_ABORT:case PFW_V2_CWD_SET_PATH:case PFW_V2_CWD_SET_FD:case PFW_V2_SET_FD_FLAGS:case PFW_V2_SET_STATUS:if(z)return false;break;
 default:return false;
 }
good:*err=e;*out=b;*len=z;return true;
}
#endif
