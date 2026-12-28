#ifndef PF450_C0_VIRTUAL_POLICY_H
#define PF450_C0_VIRTUAL_POLICY_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
/* Target x86 Linux constants; no native call, no host scheduler/rlimit data.
 * Supported virtual state is exact current policy; no rights elevation.
 * Caller must supply actual guest allocated stack bytes. */
enum c0_policy_result { C0_POLICY_OK=0,C0_POLICY_ESRCH=3,C0_POLICY_EACCES=13,C0_POLICY_EINVAL=22,C0_POLICY_ENOSYS=38 };
#define C0_X_RLIMIT_STACK 3u
#define C0_X_RLIMIT_NOFILE 7u
#define C0_X_RLIMIT_AS 9u
#define C0_X_RLIMIT_NICE 13u
#define C0_X_CPUSET_BYTES 128u
static inline uint32_t c0_virtual_pid(unsigned role){return role==2?2002u:2001u;}
static inline bool c0_virtual_pid_valid(unsigned role,uint64_t p){return (role>=1&&role<=3)&&(!p||p==c0_virtual_pid(role));}
static inline int c0_rlimit_get(unsigned resource,uint64_t stack_bytes,uint64_t out[2]){
 if(!out)return C0_POLICY_EINVAL;
 uint64_t v;switch(resource){
 case C0_X_RLIMIT_STACK:if(!stack_bytes)return C0_POLICY_ENOSYS;v=stack_bytes;break;
 case C0_X_RLIMIT_NOFILE:v=512;break; /* exact virtual FD slots */
 case C0_X_RLIMIT_NICE:v=0;break;    /* no negative nice entitlement */
 case C0_X_RLIMIT_AS:return C0_POLICY_ENOSYS; /* source handles unsupported query */
 default:return C0_POLICY_ENOSYS;
 }out[0]=out[1]=v;return C0_POLICY_OK;
}
static inline int c0_rlimit_set(unsigned resource,uint64_t stack_bytes,const uint64_t in[2]){
 uint64_t current[2];if(!in)return C0_POLICY_EINVAL;int e=c0_rlimit_get(resource,stack_bytes,current);if(e)return e;
 /* Exact unchanged setting succeeds; reduction/raise not implemented,
  * never claim a change and never call native setrlimit. */
 if(in[0]!=current[0]||in[1]!=current[1])return C0_POLICY_EACCES;return C0_POLICY_OK;
}
static inline int c0_affinity_get(unsigned role,uint64_t pid,size_t cap,uint8_t out[8]){
 if(!out||cap!=C0_X_CPUSET_BYTES)return C0_POLICY_EINVAL;
 if(!c0_virtual_pid_valid(role,pid)&&!(role==2&&pid==2001))return C0_POLICY_ESRCH;
 /* This fixed engine runs one logical target CPU per worker. Its host
  * scheduling/migration is expressly not a virtual topology report. */
 memset(out,0,8);out[0]=1;return C0_POLICY_OK;
}
static inline int c0_affinity_set(unsigned role,uint64_t pid,size_t cap,const uint8_t*in){
 if(!in||cap!=C0_X_CPUSET_BYTES)return C0_POLICY_EINVAL;
 if(!c0_virtual_pid_valid(role,pid)&&!(role==2&&pid==2001))return C0_POLICY_ESRCH;
 if(in[0]!=1)return C0_POLICY_EINVAL;for(size_t i=1;i<cap;i++)if(in[i])return C0_POLICY_EINVAL;
 return C0_POLICY_OK; /* unchanged logical mask, no physical scheduling */
}
static inline int c0_priority_set(unsigned role,uint64_t which,uint64_t who,int64_t nice){
 if(which)return C0_POLICY_EINVAL;if(!c0_virtual_pid_valid(role,who))return C0_POLICY_ESRCH;
 if(nice==0)return C0_POLICY_OK;return C0_POLICY_EACCES; /* no native priority change */
}
#endif
