/* Host-only regression of the NEW Android adapter's pure challenge/map
 * helpers, actual noexec tmpfs fixture. No engine or Android build. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "pf450-alias-pause.h"
#include "map-verify.h"
static int make_data(void){
    char s[]="/dev/shm/pf450-dyn-alias-XXXXXX";int fd=mkostemp(s,O_CLOEXEC);
    assert(fd>=0&&!unlink(s)&&!ftruncate(fd,8192));
    void*x=mmap(NULL,4096,PROT_READ|PROT_EXEC,MAP_SHARED,fd,0);
    assert(x==MAP_FAILED&&(errno==EPERM||errno==EACCES));return fd;
}
static void *view(int fd){void*p=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);assert(p!=MAP_FAILED);return p;}
static void two_roles(void*p){
    pid_t a=fork();assert(a>=0);if(!a)_exit(pf450_alias_respond(p,0)?0:1);
    int s;assert(waitpid(a,&s,0)==a&&s==0);
    pid_t b=fork();assert(b>=0);if(!b)_exit(pf450_alias_respond(p,1)?0:1);
    assert(waitpid(b,&s,0)==b&&s==0);
}
int main(void){
    int fd=make_data(),other=make_data();void*a=view(fd),*b=view(fd),*wrong=view(other);
    uint64_t nonce[]={UINT64_C(0xa019b4f93453ab21),UINT64_C(0x928754dcfebba199)};
    assert(pf450_alias_zero(a)&&pf450_alias_zero(b)&&pf450_alias_zero(wrong));
    for(int i=0;i<2;i++)pf450_alias_write(a,i,0,nonce[i]);
    two_roles(b);assert(pf450_alias_verify(a,nonce)&&pf450_alias_verify(b,nonce)&&!pf450_alias_verify(wrong,nonce));
    assert(!pf450_alias_respond(wrong,0)); /* same-size different backing cannot answer */
    assert(!pf450_alias_respond(b,0)); /* stale/replay cannot overwrite response */
    uint64_t stale[]={nonce[0]^1,nonce[1]};assert(!pf450_alias_verify(b,stale));
    ((unsigned char*)a)[123]=0x55;assert(!pf450_alias_zero(a));assert(pf450_alias_clear(a)&&pf450_alias_zero(b));
    void*reserved=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(reserved!=MAP_FAILED);
    assert(mmap(reserved,4096,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_SHARED,fd,0)==reserved);
    void*meta=(char*)reserved+8192;assert(mmap(meta,4096,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_SHARED,fd,4096)==meta);
    struct maps*m=calloc(1,sizeof(*m));assert(m&&getmaps(getpid(),m));
    assert(exact_rw(m,(uintptr_t)reserved,4096,0)&&exact_rw(m,(uintptr_t)meta,4096,4096));
    assert(!exact_rw(m,(uintptr_t)reserved,4096,4096)&&!exact_rw(m,(uintptr_t)meta,4096,0)&&!exact_rw(m,(uintptr_t)reserved,8192,0)&&!exact_rw(m,(uintptr_t)meta+1,4096,4096));
    free(m);assert(!munmap(reserved,12288)&&!munmap(a,8192)&&!munmap(b,8192)&&!munmap(wrong,8192)&&!close(fd)&&!close(other));
    puts("PF450_DYNAMIC_ANDROID_ADAPTER_HOST_ALIAS_WRONG_BACKING_STALE_OFFSETS_PAGE_NX_OK");
    return 0;
}
