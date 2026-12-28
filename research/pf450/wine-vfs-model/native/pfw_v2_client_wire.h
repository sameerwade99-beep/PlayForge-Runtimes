#ifndef PF450_V2_CLIENT_WIRE_H
#define PF450_V2_CLIENT_WIRE_H
#include "pfw_wire_v2.h"
#include <string.h>
/* Pure trusted client parser for exact v2 frames, no host calls or pointers
 * in wire. Reject unknown status and malformed payload before publishing. */
static inline uint16_t pfc16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static inline uint32_t pfc32(const uint8_t*p){return pfc16(p)|(uint32_t)pfc16(p+2)<<16;}
static inline uint64_t pfc64(const uint8_t*p){return pfc32(p)|(uint64_t)pfc32(p+4)<<32;}
static inline bool pfc_nonzero(const uint8_t*p,size_t n){unsigned z=0;for(size_t i=0;i<n;i++)z|=p[i];return z!=0;}
static inline bool pfc_token(const uint8_t*p,size_t n){if(!pfc_nonzero(p,n))return false;unsigned z=0xff;for(size_t i=0;i<n;i++)z&=p[i];return z!=0xff;}
static inline bool pfc_err(uint32_t e,uint16_t op){
 switch(e){case 2:case 9:case 12:case 13:case 17:case 20:case 21:case 22:case 24:case 27:case 28:case 30:case 40:return true;
 case PFW_V2_BUSY:return op==PFW_V2_DENTS_PREPARE||op==PFW_CLOSE||op==PFW_LSEEK||op==PFW_V2_DUP_REPLACE;default:return false;}
}
static inline bool pfc_utf8(const uint8_t*p,size_t n){
 for(size_t i=0;i<n;){unsigned c=p[i++],k,v,min;if(c<32||c==127)return false;if(c<128)continue;
 if(c>=0xc2&&c<=0xdf){k=1;v=c&31;min=0x80;}else if(c>=0xe0&&c<=0xef){k=2;v=c&15;min=0x800;}else if(c>=0xf0&&c<=0xf4){k=3;v=c&7;min=0x10000;}else return false;
 if(k>n-i)return false;while(k--){c=p[i++];if((c&0xc0)!=0x80)return false;v=(v<<6)|(c&63);}if(v<min||v>0x10ffff||(v>=0xd800&&v<=0xdfff))return false;}
 return true;
}
static inline bool pfc_dents(const uint8_t*b,size_t n){
 size_t at=0;uint64_t prior=0;while(at<n){
  if(n-at<24)return false;const uint8_t*p=b+at;uint16_t z=pfc16(p+16);uint64_t cookie=pfc64(p+8);
  if(!pfc64(p)||!cookie||cookie>PFW_NODES_MAX+2u||(prior&&cookie!=prior+1)||z<24||(z&7)||z>n-at||(p[18]!=4&&p[18]!=8&&p[18]!=10))return false;
  size_t l=0;while(19+l<z&&p[19+l]){if(p[19+l]=='/'||p[19+l]<32||p[19+l]==127)return false;l++;}
  if(!l||19+l>=z||l>PFW_PATH_MAX||((20+l+7)&~7u)!=z||!pfc_utf8(p+19,l)||pfc_nonzero(p+19+l,z-19-l))return false;
  prior=cookie;at+=z;
 }return at==n;
}
static inline bool pfc_cwd(const uint8_t*b,size_t n){
 if(n<2||n>PFW_PATH_MAX+1u||b[0]!='/'||b[n-1]||memchr(b,0,n-1))return false;
 if(!pfc_utf8(b,n-1))return false;if(n==2)return true;
 size_t st=1;for(size_t i=1;i<n;i++){if(b[i]=='/'||!b[i]){
  size_t z=i-st;if(!z||(z==1&&b[st]=='.')||(z==2&&b[st]=='.'&&b[st+1]=='.'))return false;st=i+1;
 }else if(b[i]<32||b[i]==127)return false;}return true;
}
static inline bool pfc_response(const uint8_t*frame,size_t n,uint16_t op,uint64_t seq,const uint8_t*request,size_t rn,uint32_t*err,const uint8_t**out,size_t*len){
 if(op<1||op>PFW_V2_DUP_REPLACE||op==PFW_GETDENTS||!frame||!err||!out||!len||n<40||n>PFW_FRAME_MAX||!seq||pfc32(frame)!=PFW_FRAME_MAGIC||pfc16(frame+4)!=PFW_PROTOCOL_V2||pfc16(frame+6)!=op||pfc64(frame+8)!=seq||pfc32(frame+16)!=n-32||pfc32(frame+20)||pfc64(frame+24)||pfc32(frame+36)!=n-40)return false;
 uint32_t e=pfc32(frame+32);size_t z=n-40;const uint8_t*b=frame+40;if(z>PFW_IO_MAX)return false;
 if(e){if(z||!pfc_err(e,op))return false;goto good;}
 switch(op){
 case PFW_OPENAT:case PFW_DUP:case PFW_TRANSFER_RECEIVE:case PFW_SECTION_NEW:case PFW_V2_DUP_REPLACE:if(z!=16||!pfc_token(b,16))return false;break;
 case PFW_TRANSFER_ISSUE:if(z!=32||!pfc_token(b,32))return false;break;
 case PFW_READ:case PFW_PREAD:{size_t at=op==PFW_READ?16:24;if(!request||rn!=at+4||z>pfc32(request+at))return false;break;}
 case PFW_WRITE:case PFW_PWRITE:{size_t at=op==PFW_WRITE?16:24;if(!request||rn<at+4||z!=4||pfc32(b)>pfc32(request+at))return false;break;}
 case PFW_FSTAT:case PFW_STATAT:if(z!=PFW_META_BYTES)return false;break;
 case PFW_LSEEK:if(z!=8||pfc64(b)>PFW_FILE_MAX)return false;break;
 case PFW_READLINKAT:if(!z||z>PFW_PATH_MAX||memchr(b,0,z))return false;break;
 case PFW_V2_DENTS_PREPARE:if(!request||rn!=20||z<20||!pfc_token(b,16)||pfc32(b+16)!=z-20||z-20>pfc32(request+16)||!pfc_dents(b+20,z-20))return false;break;
 case PFW_V2_CWD_GET:if(!pfc_cwd(b,z))return false;break;
 case PFW_V2_GET_FD_FLAGS:if(z!=4||pfc32(b)>1)return false;break;
 case PFW_V2_GET_STATUS:if(z!=4||pfc32(b)&~(3u|PFW_O_APPEND|PFW_O_DIRECTORY|PFW_O_NOFOLLOW|PFW_O_LARGEFILE|PFW_V2_O_NONBLOCK)||(pfc32(b)&3u)==3u)return false;break;
 case PFW_CLOSE:case PFW_MKDIRAT:case PFW_UNLINKAT:case PFW_RENAMEAT:case PFW_FTRUNCATE:case PFW_V2_DENTS_COMMIT:case PFW_V2_DENTS_ABORT:case PFW_V2_CWD_SET_PATH:case PFW_V2_CWD_SET_FD:case PFW_V2_SET_FD_FLAGS:case PFW_V2_SET_STATUS:if(z)return false;break;
 default:return false;
 }
good:*err=e;*out=b;*len=z;return true;
}
#endif
