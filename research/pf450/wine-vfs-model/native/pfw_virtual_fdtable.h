#ifndef PF450_VIRTUAL_FDTABLE_H
#define PF450_VIRTUAL_FDTABLE_H
#include "pfw_wire_v2.h"
#include <string.h>
/* Trusted client/adapter table only. No real host FD. The callback executes
 * exact credentialed broker call and returns false on transport corruption.
 * Caller must cancel entire session on false; never expose tokens to guest. */
typedef bool (*pfw_fd_call)(void*,uint16_t,const uint8_t*,size_t,uint8_t*,size_t,size_t*,uint32_t*);
struct pfw_fdtable{bool dead;uint8_t slot[PFW_HANDLES_MAX][16];};
static inline bool pfw_fd_nonzero(const uint8_t*t){unsigned x=0;for(unsigned i=0;i<16;i++)x|=t[i];return x!=0;}
static inline bool pfw_fd_valid(const struct pfw_fdtable*t,int fd){return !t->dead&&fd>=0&&(unsigned)fd<PFW_HANDLES_MAX&&pfw_fd_nonzero(t->slot[fd]);}
static inline int pfw_fd_free(const struct pfw_fdtable*t){for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(!pfw_fd_nonzero(t->slot[i]))return (int)i;return -1;}
static inline bool pfw_fd_install(struct pfw_fdtable*t,int fd,const uint8_t*token){
 if(t->dead||fd<0||(unsigned)fd>=PFW_HANDLES_MAX||pfw_fd_nonzero(t->slot[fd])||!pfw_fd_nonzero(token))return false;
 for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(!memcmp(t->slot[i],token,16))return false;
 memcpy(t->slot[fd],token,16);return true;
}
static inline bool pfw_fd_poison(struct pfw_fdtable*t){memset(t->slot,0,sizeof(t->slot));t->dead=true;return false;}
/* Result err is broker-target errno or internal busy; false is terminal
 * transport/protocol failure requiring cancellation, not a guest errno. */
static inline bool pfw_fd_dup(struct pfw_fdtable*t,pfw_fd_call call,void*ctx,int old,int requested,bool exact,int*result,uint32_t*err){
 *result=-1;*err=0;if(t->dead||!call)return false;if(!pfw_fd_valid(t,old)){*err=9;return true;}
 int dst=exact?requested:pfw_fd_free(t);if(dst<0||(unsigned)dst>=PFW_HANDLES_MAX){*err=exact?9:24;return true;}
 if(old==dst){if(exact){*result=dst;return true;}return pfw_fd_poison(t);}
 uint8_t req[32],reply[16];size_t used=0;uint16_t op=PFW_DUP;size_t count=17;
 memcpy(req,t->slot[old],16);req[16]=0;
 if(pfw_fd_valid(t,dst)){op=PFW_V2_DUP_REPLACE;count=32;memcpy(req+16,t->slot[dst],16);}
 if(!call(ctx,op,req,count,reply,sizeof(reply),&used,err))return pfw_fd_poison(t);
 if(*err){if(used)return pfw_fd_poison(t);return true;}
 if(used!=16||!pfw_fd_nonzero(reply))return pfw_fd_poison(t);
 for(unsigned i=0;i<PFW_HANDLES_MAX;i++)if(!memcmp(reply,t->slot[i],16))return pfw_fd_poison(t);
 memcpy(t->slot[dst],reply,16);*result=dst;return true;
}
static inline bool pfw_fd_close(struct pfw_fdtable*t,pfw_fd_call call,void*ctx,int fd,uint32_t*err){
 *err=0;if(t->dead||!call)return false;if(!pfw_fd_valid(t,fd)){*err=9;return true;}
 uint8_t unused[1];size_t used=0;if(!call(ctx,PFW_CLOSE,t->slot[fd],16,unused,sizeof(unused),&used,err)||used)return pfw_fd_poison(t);
 if(!*err)memset(t->slot[fd],0,16);return true;
}
#endif
