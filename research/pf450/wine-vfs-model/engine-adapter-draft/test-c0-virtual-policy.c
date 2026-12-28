#include <assert.h>
#include <stdio.h>
#include "pf450-c0-virtual-policy.h"
int main(void){
 uint64_t lim[2];uint8_t m[128]={0};assert(c0_rlimit_get(C0_X_RLIMIT_NOFILE,8388608,lim)==0&&lim[0]==512&&lim[1]==512);
 assert(c0_rlimit_set(C0_X_RLIMIT_NOFILE,8388608,lim)==0);lim[0]=513;assert(c0_rlimit_set(C0_X_RLIMIT_NOFILE,8388608,lim)==13);
 assert(c0_rlimit_get(C0_X_RLIMIT_STACK,8388608,lim)==0&&lim[0]==8388608&&lim[1]==8388608);
 assert(c0_rlimit_get(C0_X_RLIMIT_AS,8388608,lim)==38);assert(c0_rlimit_get(C0_X_RLIMIT_NICE,8388608,lim)==0&&!lim[0]&&!lim[1]);
 assert(c0_affinity_get(2,2001,128,m)==0&&m[0]==1);assert(c0_affinity_get(1,2002,128,m)==3);assert(c0_affinity_get(3,0,8,m)==22);
 assert(c0_affinity_set(2,2001,128,m)==0);m[1]=1;assert(c0_affinity_set(2,2001,128,m)==22);m[1]=0;
 assert(c0_priority_set(2,0,2002,-20)==13);assert(c0_priority_set(2,0,2002,0)==0);assert(c0_priority_set(2,0,12345,0)==3);assert(c0_priority_set(2,1,0,0)==22);
 puts("PF450_C0_VIRTUAL_LIMIT_AFFINITY_NO_NATIVE_PRIVILEGE_POLICY_OK");return 0;
}
