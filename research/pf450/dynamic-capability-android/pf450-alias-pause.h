/* Fixed two-page inert capability authentication. All lengths and offsets
 * are paired with public creator getSize and independent paused maps.
 * No path, descriptor reopening, private ashmem ioctl or data execution. */
#ifndef PF450_ALIAS_PAUSE_H
#define PF450_ALIAS_PAUSE_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PF450_ALIAS_SIZE 8192u
#define PF450_ALIAS_PAGE 4096u
static uint64_t *pf450_alias_slot(void *p,int page,int which){
    static const size_t offsets[2][3]={{0,4080,4088},{8184,4096,4104}};
    return (uint64_t*)((uint8_t*)p+offsets[page][which]);
}
static uint64_t pf450_alias_read(void*p,int page,int which){
    return __atomic_load_n(pf450_alias_slot(p,page,which),__ATOMIC_ACQUIRE);
}
static void pf450_alias_write(void*p,int page,int which,uint64_t v){
    __atomic_store_n(pf450_alias_slot(p,page,which),v,__ATOMIC_RELEASE);
}
static uint64_t pf450_alias_reply(uint64_t n,int page,int role){
    return n^UINT64_C(0xcf9198fd5e24470b)^((uint64_t)(page+1)<<48)^((uint64_t)(role+1)<<32);
}
static bool pf450_alias_zero(void*p){
    for(size_t i=0;i<PF450_ALIAS_SIZE/sizeof(uint64_t);i++)if(__atomic_load_n((uint64_t*)p+i,__ATOMIC_ACQUIRE))return false;return true;
}
static bool pf450_alias_respond(void*p,int role){
    for(int page=0;page<2;page++){
        uint64_t n=pf450_alias_read(p,page,0);uint64_t r=pf450_alias_reply(n,page,role);
        if(!n||!r||pf450_alias_read(p,page,role+1))return false;
        pf450_alias_write(p,page,role+1,r);
    }
    return true;
}
static bool pf450_alias_verify(void*p,const uint64_t n[2]){
    for(int page=0;page<2;page++){
        if(!n[page]||pf450_alias_read(p,page,0)!=n[page])return false;
        for(int r=0;r<2;r++)if(pf450_alias_read(p,page,r+1)!=pf450_alias_reply(n[page],page,r))return false;
    }
    return true;
}
static bool pf450_alias_clear(void*p){
    /* Both fixed children are paused on control read; clear the whole object. */
    for(size_t i=0;i<PF450_ALIAS_SIZE/sizeof(uint64_t);i++)__atomic_store_n((uint64_t*)p+i,0,__ATOMIC_RELEASE);
    return pf450_alias_zero(p);
}
#endif
