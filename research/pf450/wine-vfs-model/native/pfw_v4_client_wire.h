#ifndef PF450_V4_CLIENT_WIRE_H
#define PF450_V4_CLIENT_WIRE_H
#include "pfw_v3_client_wire.h"
#include "pfw_wire_v4.h"
static inline bool pfc_err_v4(uint32_t e,uint16_t op){
 if(e==PFW_V4_WOULD_BLOCK||e==11)return op==PFW_WRITE||op==PFW_V4_READ_PREPARE;
 if(e==32)return op==PFW_WRITE;
 if(e==29)return op==PFW_PREAD||op==PFW_PWRITE||op==PFW_LSEEK;
 if(e==95&&(op==PFW_READ||op==PFW_FSTAT||op==PFW_V3_FSTAT_X86||op==PFW_V3_FSTATFS))return true;
 if(e==PFW_V2_BUSY&&(op==PFW_V4_READ_PREPARE||op==PFW_V4_BULK_PREPARE||op==PFW_READ||op==PFW_PREAD||op==PFW_PWRITE||op==PFW_WRITE||op==PFW_FTRUNCATE))return true;
 return pfc_err_v3(e,op);
}
static inline bool pfc_response_v4(const uint8_t*frame,size_t n,uint16_t op,uint64_t seq,const uint8_t*request,size_t rn,uint32_t*err,const uint8_t**out,size_t*len){
 if(op<1||op>PFW_V4_BULK_CHUNK||op==PFW_GETDENTS||!frame||!err||!out||!len||n<40||n>PFW_FRAME_MAX||!seq||pfc32(frame)!=PFW_FRAME_MAGIC||pfc16(frame+4)!=PFW_PROTOCOL_V4||pfc16(frame+6)!=op||pfc64(frame+8)!=seq||pfc32(frame+16)!=n-32||pfc32(frame+20)||pfc64(frame+24)||pfc32(frame+36)!=n-40)return false;
 uint32_t e=pfc32(frame+32);size_t z=n-40;const uint8_t*b=frame+40;if(z>PFW_IO_MAX)return false;
 if(e){if(z||!pfc_err_v4(e,op))return false;goto good;}
 switch(op){
 case PFW_V4_PIPE_NEW:case PFW_V4_STREAM_PAIR:if(z!=32||!request||rn!=4||!pfc_token(b,16)||!pfc_token(b+16,16)||!memcmp(b,b+16,16))return false;break;
 case PFW_V4_READ_PREPARE:if(z<20||!request||rn!=20||!pfc_token(b,16)||pfc32(b+16)!=z-20||z-20>pfc32(request+16))return false;break;
 case PFW_V4_BULK_PREPARE:if(z!=20||!request||rn!=29||!pfc_token(b,16)||pfc32(b+16)>pfc32(request+25)||pfc32(b+16)>PFW_V4_BULK_MAX)return false;break;
 case PFW_V4_BULK_CHUNK:if(!request||rn!=24||z!=pfc32(request+20)||!z)return false;break;
 case PFW_V4_READ_COMMIT:case PFW_V4_READ_ABORT:if(z)return false;break;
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
