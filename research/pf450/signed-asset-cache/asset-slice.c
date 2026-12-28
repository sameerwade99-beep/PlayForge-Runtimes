#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../lifecycle/pf_sha256.h"
#include "pf450-asset-pins.h"

/* Data from the trusted installed-package identity check, not an IPC caller. */
struct pf_asset_identity {uint64_t dev,ino,size;uint32_t mode,uid;};

static bool same_identity(const struct stat *s,const struct pf_asset_identity *x){
    return s->st_size>=0&&(uint64_t)s->st_dev==x->dev&&(uint64_t)s->st_ino==x->ino&&
           (uint64_t)s->st_size==x->size&&(uint32_t)s->st_mode==x->mode&&(uint32_t)s->st_uid==x->uid;
}
static bool immutable_source(const struct stat *s){
#ifdef __ANDROID__
    bool trusted_owner=(s->st_uid==0||s->st_uid==1000)&&s->st_uid!=getuid();
#else
    /* Host proof deliberately uses an ordinary runner and root-owned model ZIP. */
    bool trusted_owner=s->st_uid==0&&getuid()!=0;
#endif
    return trusted_owner&&S_ISREG(s->st_mode)&&!(s->st_mode&(S_ISUID|S_ISGID|0111|0022));
}

/* Exactly one compile-time pinned fixed ELF data slice; no path, mmap, reopen,
 * write, executable mapping, source descriptor exposure or arbitrary selector.
 * Android caller must independently prove the source is its signed installed APK.
 */
int pf450_read_fixed_asset(int fd,uint64_t offset,uint64_t length,
                           const struct pf_asset_identity *identity,
                           unsigned char *out,size_t capacity){
    if(!out||capacity!=PF450_ASSET_SIZE){errno=EINVAL;return -1;}
    memset(out,0,capacity);
    if(!identity||length!=PF450_ASSET_SIZE){errno=EINVAL;return -1;}
    int flags=fcntl(fd,F_GETFL);
    if(flags<0)return -1;
    if((flags&O_ACCMODE)!=O_RDONLY
#ifdef O_PATH
       ||(flags&O_PATH)
#endif
       ){errno=EACCES;return -1;}
    struct stat before,after;
    if(fstat(fd,&before))return -1;
    if(!same_identity(&before,identity)||!immutable_source(&before)){errno=EACCES;return -1;}
    if(offset>identity->size||length>identity->size-offset||offset>INT64_MAX||length>INT64_MAX-offset){errno=EINVAL;return -1;}
    size_t done=0;pf_sha sha;pf_init(&sha);char digest[65];
    while(done<capacity){
        size_t n=capacity-done;if(n>4096)n=4096;
        ssize_t r=pread(fd,out+done,n,(off_t)(offset+done));
        if(r<0&&errno==EINTR)continue;
        if(r<0)goto fail;
        if(r==0){errno=EIO;goto fail;}
        pf_update(&sha,out+done,(size_t)r);done+=(size_t)r;
    }
    pf_final(&sha,digest);
    if(strcmp(digest,PF450_ASSET_SHA)){errno=EBADMSG;goto fail;}
    if(fstat(fd,&after))goto fail;
    if(!same_identity(&after,identity)||!immutable_source(&after)||
       before.st_mtim.tv_sec!=after.st_mtim.tv_sec||before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec||
       before.st_ctim.tv_sec!=after.st_ctim.tv_sec||before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec){errno=EACCES;goto fail;}
    return 0;
fail: {int saved=errno;memset(out,0,capacity);errno=saved?saved:EIO;return -1;}
}
